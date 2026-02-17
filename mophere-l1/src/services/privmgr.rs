//! privmgr.k — Privilege Manager Service
//!
//! Manages password hashes and issues one-time capability tokens.
//! This is the security gate for privilege escalation — no bypass without
//! a valid password hash check.
//!
//! Flow: user requests privilege → privmgr checks password hash →
//! issues one-time PrivToken → consumer validates and uses token.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use mophere_core::types::{Uid, Gid};
use core::sync::atomic::{AtomicU64, Ordering};

/// One-time privilege token — capability to assume a target identity
#[derive(Debug, Clone)]
pub struct PrivToken {
    /// Unique token ID (for lookup/consumption)
    pub id: u64,
    /// Target UID to escalate to
    pub target_uid: Uid,
    /// Target GID to escalate to
    pub target_gid: Gid,
    /// UID of the requestor (audit trail)
    pub issuer_uid: Uid,
}

/// User credential record
struct UserCred {
    uid: Uid,
    gid: Gid,
    /// Password hash (MVP: simple FNV-1a; production: BLAKE3)
    password_hash: [u8; 32],
}

/// Privilege manager errors
#[derive(Debug)]
pub enum PrivError {
    UserNotFound,
    BadPassword,
    TokenNotFound,
    PermissionDenied,
}

/// Privilege Manager Service (privmgr.k)
pub struct PrivManager {
    /// Username → credential mapping
    users: BTreeMap<String, UserCred>,
    /// Outstanding one-time tokens (consumed on use)
    tokens: BTreeMap<u64, PrivToken>,
    /// Token ID counter
    next_token_id: AtomicU64,
}

impl PrivManager {
    pub fn new() -> Self {
        Self {
            users: BTreeMap::new(),
            tokens: BTreeMap::new(),
            next_token_id: AtomicU64::new(1),
        }
    }

    /// Register or update a user's password hash
    pub fn set_password(&mut self, username: &str, uid: Uid, gid: Gid, password: &[u8]) {
        let hash = Self::hash_password(password);
        self.users.insert(username.to_string(), UserCred {
            uid,
            gid,
            password_hash: hash,
        });
    }

    /// Hash a password (MVP: FNV-1a spread to 32 bytes; production: BLAKE3)
    pub fn hash_password(password: &[u8]) -> [u8; 32] {
        let mut hash: u64 = 0xcbf29ce484222325; // FNV offset basis
        for &byte in password {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x100000001b3); // FNV prime
        }
        // Spread 64-bit hash across 32 bytes with mixing
        let mut result = [0u8; 32];
        let h1 = hash;
        let h2 = hash.wrapping_mul(0x517cc1b727220a95);
        let h3 = hash.wrapping_mul(0x6c62272e07bb0142);
        let h4 = hash.wrapping_mul(0x8ebc6af09c88c6e3);
        result[0..8].copy_from_slice(&h1.to_le_bytes());
        result[8..16].copy_from_slice(&h2.to_le_bytes());
        result[16..24].copy_from_slice(&h3.to_le_bytes());
        result[24..32].copy_from_slice(&h4.to_le_bytes());
        result
    }

    /// Check if a user has an empty password (for auto-login)
    pub fn has_empty_password(&self, username: &str) -> bool {
        if let Some(cred) = self.users.get(username) {
            let empty_hash = Self::hash_password(b"");
            cred.password_hash == empty_hash
        } else {
            false
        }
    }

    /// Verify password and issue a one-time token for target UID/GID.
    ///
    /// This is the ONLY path to privilege escalation.
    /// The token is stored internally and must be consumed via `consume_token()`.
    pub fn request_privilege(
        &mut self,
        username: &str,
        password: &[u8],
        target_uid: Uid,
        target_gid: Gid,
    ) -> Result<PrivToken, PrivError> {
        let cred = self.users.get(username).ok_or(PrivError::UserNotFound)?;
        let provided_hash = Self::hash_password(password);

        if provided_hash != cred.password_hash {
            return Err(PrivError::BadPassword);
        }

        let token_id = self.next_token_id.fetch_add(1, Ordering::Relaxed);
        let token = PrivToken {
            id: token_id,
            target_uid,
            target_gid,
            issuer_uid: cred.uid,
        };

        self.tokens.insert(token_id, token.clone());
        Ok(token)
    }

    /// Validate and consume a one-time token.
    ///
    /// Returns the token on success and removes it — tokens are single-use.
    pub fn consume_token(&mut self, token_id: u64) -> Result<PrivToken, PrivError> {
        self.tokens.remove(&token_id).ok_or(PrivError::TokenNotFound)
    }

    /// Check if a user exists
    pub fn user_exists(&self, username: &str) -> bool {
        self.users.contains_key(username)
    }

    /// Get user's UID (for lookups without password)
    pub fn get_uid(&self, username: &str) -> Option<Uid> {
        self.users.get(username).map(|c| c.uid)
    }
}
