//! ghost.k — Certificate Revocation Sync Client
//!
//! ghost.k is a sync-only client. It fetches the revocation list from
//! the cloud authority (Cloudflare Worker) and caches locally.
//! It integrates with TOFU and mpkg for install-time checks.
//!
//! ghost.k CANNOT revoke certificates itself — only the cloud authority
//! (ghost-authority CF Worker) can revoke/unrevoke keys.
//!
//! For now (no HTTP yet): ghost.k loads revocation entries from M-Registry
//! where admin seeds them. Future: HTTP sync via netstack.k.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use crate::tofu::TofuCache;

/// Reason a key was revoked
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationReason {
    /// Private key compromised
    KeyCompromise,
    /// Replaced by a new key
    Superseded,
    /// Service ceased operations
    Cessation,
    /// Privileges withdrawn
    PrivilegeWithdrawn,
}

impl RevocationReason {
    pub fn as_str(&self) -> &str {
        match self {
            RevocationReason::KeyCompromise => "key_compromise",
            RevocationReason::Superseded => "superseded",
            RevocationReason::Cessation => "cessation",
            RevocationReason::PrivilegeWithdrawn => "privilege_withdrawn",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "key_compromise" => Some(RevocationReason::KeyCompromise),
            "superseded" => Some(RevocationReason::Superseded),
            "cessation" => Some(RevocationReason::Cessation),
            "privilege_withdrawn" => Some(RevocationReason::PrivilegeWithdrawn),
            _ => None,
        }
    }
}

/// A cached revocation entry (synced from cloud)
#[derive(Debug, Clone)]
pub struct RevocationEntry {
    /// Ed25519 public key (32 bytes)
    pub pubkey: [u8; 32],
    /// Human-readable hex of the pubkey
    pub pubkey_hex: String,
    /// Why the key was revoked
    pub reason: RevocationReason,
    /// ISO 8601 timestamp when revoked
    pub revoked_at: String,
    /// Who performed the revocation
    pub revoked_by: String,
}

/// Ghost service — sync-only revocation cache
pub struct GhostService {
    /// Local revocation cache (pubkey → entry)
    revocation_cache: BTreeMap<[u8; 32], RevocationEntry>,
    /// TOFU integration
    tofu: TofuCache,
    /// Last sync tick
    last_sync_tick: u64,
    /// Cloud endpoint URL (for future HTTP sync)
    cloud_url: String,
}

impl GhostService {
    pub fn new(cloud_url: String) -> Self {
        Self {
            revocation_cache: BTreeMap::new(),
            tofu: TofuCache::new(),
            last_sync_tick: 0,
            cloud_url,
        }
    }

    /// Check if a public key is revoked (O(1) local cache lookup)
    pub fn is_revoked(&self, pubkey: &[u8; 32]) -> bool {
        self.revocation_cache.contains_key(pubkey)
    }

    /// Get revocation entry for a public key
    pub fn get_revocation(&self, pubkey: &[u8; 32]) -> Option<&RevocationEntry> {
        self.revocation_cache.get(pubkey)
    }

    /// Check a package: TOFU cache + revocation check combined
    pub fn check_package(&self, name: &str, current_hash: &[u8; 32]) -> PackageCheckResult {
        // First check TOFU cache
        match self.tofu.check_trust(name, current_hash) {
            Ok(trust_level) => {
                // Check if the signer key is revoked
                if let Some(entry) = self.tofu.get_entry(name) {
                    if self.is_revoked(&entry.signer_pubkey) {
                        return PackageCheckResult::SignerRevoked;
                    }
                }
                PackageCheckResult::Trusted(trust_level)
            }
            Err(crate::tofu::TofuError::NotCached) => PackageCheckResult::Unknown,
            Err(crate::tofu::TofuError::HashMismatch { .. }) => PackageCheckResult::Tampered,
            Err(crate::tofu::TofuError::PreviouslyRejected) => PackageCheckResult::Rejected,
            Err(_) => PackageCheckResult::Unknown,
        }
    }

    /// Sync revocations from M-Registry (pre-HTTP method)
    ///
    /// Reads entries indexed by number:
    ///   /security/revocations/count = N
    ///   /security/revocations/0/pubkey_hex = "abc..."
    ///   /security/revocations/0/reason = "key_compromise"
    ///   /security/revocations/0/revoked_at = "2024-..."
    ///   /security/revocations/0/revoked_by = "admin"
    pub fn sync_from_registry(&mut self, registry: &crate::mreg::MRegistry) {
        let count = match registry.get(b"/security/revocations/count") {
            Ok(crate::mreg::RegistryData::Int(n)) => n as usize,
            _ => return,
        };

        for i in 0..count {
            let hex_key = alloc::format!("/security/revocations/{}/pubkey_hex", i);
            let reason_key = alloc::format!("/security/revocations/{}/reason", i);
            let at_key = alloc::format!("/security/revocations/{}/revoked_at", i);
            let by_key = alloc::format!("/security/revocations/{}/revoked_by", i);

            let pubkey_hex = match registry.get(hex_key.as_bytes()) {
                Ok(crate::mreg::RegistryData::String(s)) => s,
                _ => continue,
            };

            let reason = match registry.get(reason_key.as_bytes()) {
                Ok(crate::mreg::RegistryData::String(s)) => {
                    match RevocationReason::from_str(&s) {
                        Some(r) => r,
                        None => continue,
                    }
                }
                _ => continue,
            };

            let revoked_at = match registry.get(at_key.as_bytes()) {
                Ok(crate::mreg::RegistryData::String(s)) => s,
                _ => String::from("unknown"),
            };

            let revoked_by = match registry.get(by_key.as_bytes()) {
                Ok(crate::mreg::RegistryData::String(s)) => s,
                _ => String::from("admin"),
            };

            let pubkey = hex_to_pubkey(&pubkey_hex);

            self.revocation_cache.insert(pubkey, RevocationEntry {
                pubkey,
                pubkey_hex,
                reason,
                revoked_at,
                revoked_by,
            });
        }

        self.last_sync_tick += 1;
    }

    /// Number of cached revocations
    pub fn cache_count(&self) -> usize {
        self.revocation_cache.len()
    }

    /// Last sync tick
    pub fn last_sync_tick(&self) -> u64 {
        self.last_sync_tick
    }

    /// Cloud URL
    pub fn cloud_url(&self) -> &str {
        &self.cloud_url
    }

    /// Sync revocations from cloud via HTTP response body.
    ///
    /// Expects JSON array: [{"pubkey_hex":"...","reason":"...","revoked_at":"...","revoked_by":"..."}, ...]
    /// Call with the body bytes from `TcpIpStack::http_get("/api/v1/revocations")`.
    pub fn sync_from_http(&mut self, body: &[u8]) -> Result<usize, String> {
        let text = core::str::from_utf8(body)
            .map_err(|_| String::from("invalid UTF-8 in response"))?;
        let text = text.trim();
        if !text.starts_with('[') {
            return Err(String::from("expected JSON array"));
        }

        let mut count = 0;
        // Simple JSON array-of-objects parser (no serde in no_std)
        // Split on "},{" to get individual objects
        let inner = &text[1..text.len().saturating_sub(1)]; // strip [ ]
        if inner.trim().is_empty() {
            return Ok(0);
        }

        for obj_str in split_json_objects(inner) {
            let obj = obj_str.trim();
            if obj.is_empty() { continue; }

            let pubkey_hex = extract_json_string(obj, "pubkey_hex");
            let reason_str = extract_json_string(obj, "reason");
            let revoked_at = extract_json_string(obj, "revoked_at");
            let revoked_by = extract_json_string(obj, "revoked_by");

            if let (Some(pk), Some(rs)) = (&pubkey_hex, &reason_str) {
                if let Some(reason) = RevocationReason::from_str(rs) {
                    let pubkey = hex_to_pubkey(pk);
                    self.revocation_cache.insert(pubkey, RevocationEntry {
                        pubkey,
                        pubkey_hex: pk.clone(),
                        reason,
                        revoked_at: revoked_at.unwrap_or_else(|| String::from("unknown")),
                        revoked_by: revoked_by.unwrap_or_else(|| String::from("unknown")),
                    });
                    count += 1;
                }
            }
        }

        self.last_sync_tick += 1;
        Ok(count)
    }

    /// List all cached revocations
    pub fn list_revocations(&self) -> Vec<&RevocationEntry> {
        self.revocation_cache.values().collect()
    }

    /// TOFU cache reference
    pub fn tofu(&self) -> &TofuCache {
        &self.tofu
    }

    /// TOFU cache mutable reference
    pub fn tofu_mut(&mut self) -> &mut TofuCache {
        &mut self.tofu
    }
}

/// Result of checking a package
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageCheckResult {
    /// Package is trusted at this level
    Trusted(crate::tofu::TofuTrust),
    /// Signer's key has been revoked
    SignerRevoked,
    /// Binary has been tampered with (hash mismatch)
    Tampered,
    /// Package was previously rejected
    Rejected,
    /// Package not in TOFU cache (first use)
    Unknown,
}

/// Parse hex string to [u8; 32] pubkey (best-effort, zero-pads if short)
fn hex_to_pubkey(hex: &str) -> [u8; 32] {
    let mut result = [0u8; 32];
    let bytes: Vec<u8> = hex.as_bytes()
        .chunks(2)
        .filter_map(|chunk| {
            if chunk.len() == 2 {
                let high = hex_digit(chunk[0])?;
                let low = hex_digit(chunk[1])?;
                Some((high << 4) | low)
            } else {
                None
            }
        })
        .collect();
    let len = bytes.len().min(32);
    result[..len].copy_from_slice(&bytes[..len]);
    result
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Split a JSON array interior into individual object strings.
/// Input: `{"a":1},{"b":2}` → vec of `{"a":1}` and `{"b":2}`
fn split_json_objects(s: &str) -> Vec<&str> {
    let mut results = Vec::new();
    let mut depth = 0i32;
    let mut start = None;
    for (i, c) in s.char_indices() {
        match c {
            '{' => {
                if depth == 0 { start = Some(i); }
                depth += 1;
            }
            '}' => {
                depth -= 1;
                if depth == 0 {
                    if let Some(s_idx) = start {
                        results.push(&s[s_idx..=i]);
                    }
                    start = None;
                }
            }
            _ => {}
        }
    }
    results
}

/// Extract a string value from a JSON object by key.
/// Simple parser: finds `"key":"value"` pattern.
fn extract_json_string(obj: &str, key: &str) -> Option<String> {
    let pattern = alloc::format!("\"{}\"", key);
    let idx = obj.find(&pattern)?;
    let after_key = &obj[idx + pattern.len()..];
    // Skip optional whitespace and colon
    let after_colon = after_key.trim_start().strip_prefix(':')?;
    let after_colon = after_colon.trim_start();
    if !after_colon.starts_with('"') { return None; }
    let value_start = 1; // skip opening quote
    let rest = &after_colon[value_start..];
    let end = rest.find('"')?;
    Some(String::from(&rest[..end]))
}
