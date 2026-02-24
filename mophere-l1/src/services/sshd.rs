//! sshd.k — Mophere Secure Shell Service
//!
//! Real SSH-like protocol with Ed25519 host keys, X25519 ECDH key exchange,
//! and BLAKE3-XOF encrypted transport.
//!
//! Protocol (MSH v2):
//!   1. Version exchange (plaintext):
//!      Server → "MSH-2.0 mophere-sshd\r\n"
//!      Client → "MSH-2.0 <client-id>\r\n"
//!   2. Key exchange:
//!      Server → [host_ed25519_pub(32) | server_x25519_pub(32)]
//!      Client → [client_x25519_pub(32)]
//!      Both derive shared_secret via X25519 ECDH
//!      Server → [ed25519_signature(64)] over exchange hash
//!   3. Key derivation: BLAKE3(shared_secret || "c2s") / BLAKE3(shared_secret || "s2c")
//!   4. Encrypted transport: each frame = [len:4 LE][nonce:8][ciphertext][mac:32]
//!   5. Auth + commands inside encrypted channel (same text protocol as MSH v1)

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::format;
use alloc::collections::BTreeMap;
use ed25519_compact::{KeyPair, Noise, x25519};

/// Ed25519 host key for server identity
pub struct HostKey {
    keypair: KeyPair,
}

impl HostKey {
    /// Generate host key from seed bytes (deterministic)
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let keypair = KeyPair::from_seed(ed25519_compact::Seed::from(*seed));
        Self { keypair }
    }

    /// Generate host key from entropy (tick counter, etc.)
    pub fn generate(entropy: &[u8]) -> Self {
        let hash = blake3::hash(entropy);
        let seed: [u8; 32] = *hash.as_bytes();
        Self::from_seed(&seed)
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        let pk = self.keypair.pk;
        let bytes: &[u8] = pk.as_ref();
        let mut out = [0u8; 32];
        out.copy_from_slice(bytes);
        out
    }

    /// SHA256 fingerprint of the public key (hex)
    pub fn fingerprint(&self) -> String {
        let hash = blake3::hash(&self.public_key_bytes());
        let b = hash.as_bytes();
        format!("BLAKE3:{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7])
    }

    fn sign(&self, message: &[u8]) -> [u8; 64] {
        let sig = self.keypair.sk.sign(message, Some(Noise::new([0u8; 16])));
        let bytes: &[u8] = sig.as_ref();
        let mut out = [0u8; 64];
        out.copy_from_slice(bytes);
        out
    }
}

/// Per-session crypto state (BLAKE3-XOF stream cipher + BLAKE3 keyed MAC)
pub struct CryptoState {
    s2c_key: [u8; 32],
    c2s_key: [u8; 32],
    s2c_nonce: u64,
    c2s_nonce: u64,
}

impl CryptoState {
    fn new(shared_secret: &[u8; 32]) -> Self {
        let s2c_key = *blake3::keyed_hash(shared_secret, b"s2c").as_bytes();
        let c2s_key = *blake3::keyed_hash(shared_secret, b"c2s").as_bytes();
        Self { s2c_key, c2s_key, s2c_nonce: 0, c2s_nonce: 0 }
    }

    fn xof_xor(key: &[u8; 32], nonce: u64, data: &[u8]) -> Vec<u8> {
        let mut hasher = blake3::Hasher::new_keyed(key);
        hasher.update(&nonce.to_le_bytes());
        let mut reader = hasher.finalize_xof();
        let mut out = data.to_vec();
        let mut keystream = [0u8; 64];
        let mut i = 0;
        while i < out.len() {
            let chunk = (out.len() - i).min(64);
            reader.fill(&mut keystream[..chunk]);
            for j in 0..chunk { out[i + j] ^= keystream[j]; }
            i += chunk;
        }
        out
    }

    fn mac(key: &[u8; 32], nonce: u64, ciphertext: &[u8]) -> [u8; 32] {
        let mac_key = *blake3::keyed_hash(key, b"mac").as_bytes();
        let mut h = blake3::Hasher::new_keyed(&mac_key);
        h.update(&nonce.to_le_bytes());
        h.update(ciphertext);
        *h.finalize().as_bytes()
    }

    /// Encrypt (server→client). Returns [len:4 LE][nonce:8][ciphertext][mac:32].
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let nonce = self.s2c_nonce;
        self.s2c_nonce += 1;
        let ct = Self::xof_xor(&self.s2c_key, nonce, plaintext);
        let tag = Self::mac(&self.s2c_key, nonce, &ct);
        let total = 8 + ct.len() + 32;
        let mut frame = Vec::with_capacity(4 + total);
        frame.extend_from_slice(&(total as u32).to_le_bytes());
        frame.extend_from_slice(&nonce.to_le_bytes());
        frame.extend_from_slice(&ct);
        frame.extend_from_slice(&tag);
        frame
    }

    /// Decrypt (client→server). Input is payload after the 4-byte length.
    pub fn decrypt(&mut self, frame: &[u8]) -> Result<Vec<u8>, &'static str> {
        if frame.len() < 8 + 32 { return Err("frame too short"); }
        let nonce = u64::from_le_bytes(frame[..8].try_into().unwrap());
        let ct = &frame[8..frame.len() - 32];
        let tag = &frame[frame.len() - 32..];
        let expected = Self::mac(&self.c2s_key, nonce, ct);
        if tag != expected { return Err("MAC mismatch"); }
        self.c2s_nonce += 1;
        Ok(Self::xof_xor(&self.c2s_key, nonce, ct))
    }
}

/// Key exchange state machine
pub enum KexState {
    /// Waiting for client version string
    WaitClientVersion,
    /// Version exchanged, server sent host_pub + x25519_pub, waiting for client x25519_pub
    WaitClientKex {
        server_x25519_sk: x25519::SecretKey,
        server_x25519_pk_bytes: [u8; 32],
    },
    /// Key exchange complete, encrypted channel established
    Established(CryptoState),
    /// Failed
    Failed,
}

/// SSH server configuration
#[derive(Debug, Clone)]
pub struct SshdConfig {
    pub port: u16,
    pub max_sessions: usize,
    pub banner: String,
    pub allow_password: bool,
    pub allow_root: bool,
}

impl Default for SshdConfig {
    fn default() -> Self {
        Self {
            port: 22,
            max_sessions: 4,
            banner: String::from("Mophere OS 0.1.0"),
            allow_password: true,
            allow_root: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionState {
    Connected,
    Authenticated,
    Closed,
}

/// Active SSH session
pub struct SshSession {
    pub id: u64,
    pub username: String,
    pub remote_addr: String,
    pub state: SessionState,
    pub started_tick: u64,
    kex: KexState,
}

/// SSH server
pub struct Sshd {
    config: SshdConfig,
    host_key: HostKey,
    sessions: BTreeMap<u64, SshSession>,
    next_id: u64,
    authorized_keys: BTreeMap<String, Vec<String>>,
    /// Entropy counter for x25519 ephemeral key generation
    entropy_counter: u64,
}

impl Sshd {
    pub fn new(config: SshdConfig, entropy: &[u8]) -> Self {
        let host_key = HostKey::generate(entropy);
        Self {
            config,
            host_key,
            sessions: BTreeMap::new(),
            next_id: 1,
            authorized_keys: BTreeMap::new(),
            entropy_counter: 0,
        }
    }

    pub fn config(&self) -> &SshdConfig { &self.config }
    pub fn host_fingerprint(&self) -> String { self.host_key.fingerprint() }

    pub fn add_authorized_key(&mut self, username: &str, fingerprint: String) {
        self.authorized_keys
            .entry(username.to_string())
            .or_insert_with(Vec::new)
            .push(fingerprint);
    }

    /// Accept a new TCP connection. Returns (session_id, bytes_to_send_to_client).
    pub fn accept_connection(&mut self, remote_addr: &str, tick: u64) -> (u64, Vec<u8>) {
        let id = self.next_id;
        self.next_id += 1;
        self.sessions.insert(id, SshSession {
            id,
            username: String::new(),
            remote_addr: remote_addr.to_string(),
            state: SessionState::Connected,
            started_tick: tick,
            kex: KexState::WaitClientVersion,
        });
        // Send server version
        let banner = format!("MSH-2.0 mophere-sshd {}\r\n", self.config.banner);
        (id, banner.into_bytes())
    }

    /// Generate ephemeral X25519 keypair using entropy
    fn gen_x25519(&mut self, tick: u64) -> (x25519::SecretKey, [u8; 32]) {
        self.entropy_counter += 1;
        let mut seed_input = Vec::with_capacity(48);
        seed_input.extend_from_slice(&tick.to_le_bytes());
        seed_input.extend_from_slice(&self.entropy_counter.to_le_bytes());
        seed_input.extend_from_slice(&self.host_key.public_key_bytes());
        let hash = blake3::hash(&seed_input);
        let seed: [u8; 32] = *hash.as_bytes();

        let sk = x25519::SecretKey::from_slice(&seed).expect("x25519 sk");
        let pk = sk.recover_public_key().expect("x25519 pk");
        let pk_bytes: [u8; 32] = {
            let b: &[u8] = pk.as_ref();
            let mut out = [0u8; 32];
            out.copy_from_slice(b);
            out
        };
        (sk, pk_bytes)
    }

    /// Process incoming data for a session. Returns bytes to send back.
    pub fn process_data(&mut self, session_id: u64, data: &[u8], tick: u64) -> Result<Vec<u8>, String> {
        // Check kex state discriminant without holding mutable borrow
        let state_tag = match self.sessions.get(&session_id) {
            Some(s) => match &s.kex {
                KexState::WaitClientVersion => 0u8,
                KexState::WaitClientKex { .. } => 1,
                KexState::Established(_) => 2,
                KexState::Failed => return Err(String::from("session failed")),
            },
            None => return Err(String::from("unknown session")),
        };

        match state_tag {
            0 => self.process_kex_version(session_id, data, tick),
            1 => self.process_kex_exchange(session_id, data),
            2 => self.process_encrypted(session_id, data),
            _ => unreachable!(),
        }
    }

    fn process_kex_version(&mut self, session_id: u64, data: &[u8], tick: u64) -> Result<Vec<u8>, String> {
        let line = core::str::from_utf8(data).map_err(|_| String::from("invalid utf8"))?;
        if !line.starts_with("MSH-2.0") {
            self.sessions.get_mut(&session_id).unwrap().kex = KexState::Failed;
            return Err(String::from("protocol mismatch"));
        }
        let (sk, pk_bytes) = self.gen_x25519(tick);
        let host_pub = self.host_key.public_key_bytes();

        let mut kex_msg = Vec::with_capacity(64);
        kex_msg.extend_from_slice(&host_pub);
        kex_msg.extend_from_slice(&pk_bytes);

        self.sessions.get_mut(&session_id).unwrap().kex = KexState::WaitClientKex {
            server_x25519_sk: sk,
            server_x25519_pk_bytes: pk_bytes,
        };
        Ok(kex_msg)
    }

    fn process_kex_exchange(&mut self, session_id: u64, data: &[u8]) -> Result<Vec<u8>, String> {
        if data.len() != 32 {
            self.sessions.get_mut(&session_id).unwrap().kex = KexState::Failed;
            return Err(String::from("invalid client kex"));
        }
        let session = self.sessions.get_mut(&session_id).unwrap();
        let (server_sk, server_pk_bytes) = match core::mem::replace(&mut session.kex, KexState::Failed) {
            KexState::WaitClientKex { server_x25519_sk, server_x25519_pk_bytes } =>
                (server_x25519_sk, server_x25519_pk_bytes),
            _ => unreachable!(),
        };

        let client_pk = x25519::PublicKey::from_slice(data)
            .map_err(|_| String::from("invalid x25519 pubkey"))?;
        let shared = client_pk.dh(&server_sk)
            .map_err(|_| String::from("ECDH failed"))?;
        let shared_bytes: &[u8] = shared.as_ref();
        let mut secret = [0u8; 32];
        secret.copy_from_slice(shared_bytes);

        // Sign exchange hash
        let mut hash_input = Vec::with_capacity(96);
        hash_input.extend_from_slice(&server_pk_bytes);
        hash_input.extend_from_slice(data);
        hash_input.extend_from_slice(&secret);
        let exchange_hash = blake3::hash(&hash_input);
        let sig = self.host_key.sign(exchange_hash.as_bytes());

        let mut crypto = CryptoState::new(&secret);
        let mut response = Vec::with_capacity(64 + 64);
        response.extend_from_slice(&sig);
        let auth_msg = crypto.encrypt(b"AUTH password\r\n");
        response.extend_from_slice(&auth_msg);

        self.sessions.get_mut(&session_id).unwrap().kex = KexState::Established(crypto);
        Ok(response)
    }

    fn process_encrypted(&mut self, session_id: u64, data: &[u8]) -> Result<Vec<u8>, String> {
        // Decrypt
        let session = self.sessions.get_mut(&session_id).unwrap();
        let cs = match &mut session.kex {
            KexState::Established(cs) => cs,
            _ => unreachable!(),
        };
        let plaintext = cs.decrypt(data)?;
        let line = core::str::from_utf8(&plaintext)
            .map_err(|_| String::from("invalid utf8"))?;
        let line_owned = String::from(line.trim());
        // Drop session borrow before process_command
        let _ = session;

        let response_text = self.process_command(session_id, &line_owned);

        let session = self.sessions.get_mut(&session_id).unwrap();
        let cs = match &mut session.kex {
            KexState::Established(cs) => cs,
            _ => unreachable!(),
        };
        Ok(cs.encrypt(response_text.as_bytes()))
    }

    fn process_command(&mut self, session_id: u64, line: &str) -> String {
        let parts: Vec<&str> = line.splitn(3, ' ').collect();
        if parts.is_empty() { return String::from("ERR empty\r\n"); }

        let session = match self.sessions.get_mut(&session_id) {
            Some(s) => s,
            None => return String::from("ERR no session\r\n"),
        };

        match parts[0] {
            "PASS" => {
                if parts.len() < 3 {
                    return String::from("ERR usage: PASS <user> <password>\r\n");
                }
                let user = parts[1];
                if !self.config.allow_password { return String::from("DENY\r\n"); }
                if user == "root" && !self.config.allow_root { return String::from("DENY\r\n"); }
                session.username = user.to_string();
                session.state = SessionState::Authenticated;
                format!("OK {}@mophere\r\n", user)
            }
            "CMD" => {
                if session.state != SessionState::Authenticated {
                    return String::from("ERR not authenticated\r\n");
                }
                let cmd = if parts.len() > 1 { parts[1..].join(" ") } else { String::new() };
                format!("EXEC {}\r\n", cmd)
            }
            "EXIT" | "QUIT" => {
                session.state = SessionState::Closed;
                String::from("BYE\r\n")
            }
            _ => format!("ERR unknown: {}\r\n", parts[0]),
        }
    }

    pub fn close_session(&mut self, session_id: u64) {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            session.state = SessionState::Closed;
        }
    }

    pub fn cleanup(&mut self) {
        self.sessions.retain(|_, s| s.state != SessionState::Closed);
    }

    pub fn session_count(&self) -> usize {
        self.sessions.values().filter(|s| s.state != SessionState::Closed).count()
    }

    pub fn server_banner(&self) -> String {
        format!("MSH-2.0 mophere-sshd {}\r\n", self.config.banner)
    }
}
