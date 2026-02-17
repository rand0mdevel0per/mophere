//! TOFU (Trust on First Use) Signature Cache
//!
//! Verifies package signatures at install time and caches the result.
//! Runtime lookups use the cached trust level — no re-verification needed.
//! Per spec: install-time verification, runtime local cache.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// Cached trust result for a package
#[derive(Debug, Clone)]
pub struct TofuEntry {
    /// Package name
    pub name: String,
    /// Package version at verification time
    pub version: String,
    /// BLAKE3 hash of the verified binary
    pub binary_hash: [u8; 32],
    /// Ed25519 public key that signed this package
    pub signer_pubkey: [u8; 32],
    /// Verified trust level
    pub trust_level: TofuTrust,
    /// Tick when first verified
    pub first_seen_tick: u64,
}

/// Trust level from TOFU verification
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TofuTrust {
    /// Signed by root CA (S1)
    RootSigned,
    /// Signed by vendor CA, cross-signed by root (S2)
    VendorSigned,
    /// Signed by community CA (S3)
    CommunitySigned,
    /// Self-signed / first-use trust (S4)
    SelfSigned,
    /// Failed verification — blocked
    Rejected,
}

/// TOFU signature cache
pub struct TofuCache {
    /// Package name → verified entry
    entries: BTreeMap<String, TofuEntry>,
}

/// Errors from TOFU operations
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TofuError {
    /// Signature verification failed
    SignatureInvalid,
    /// Binary hash changed since first verification (tampering)
    HashMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    /// Package not in cache
    NotCached,
    /// Package was previously rejected
    PreviouslyRejected,
}

impl TofuCache {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Record a successful verification (called at install time)
    pub fn record_trust(
        &mut self,
        name: String,
        version: String,
        binary_hash: [u8; 32],
        signer_pubkey: [u8; 32],
        trust_level: TofuTrust,
        tick: u64,
    ) {
        self.entries.insert(name.clone(), TofuEntry {
            name,
            version,
            binary_hash,
            signer_pubkey,
            trust_level,
            first_seen_tick: tick,
        });
    }

    /// Record a rejection (signature failed)
    pub fn record_rejection(
        &mut self,
        name: String,
        version: String,
        binary_hash: [u8; 32],
        tick: u64,
    ) {
        self.entries.insert(name.clone(), TofuEntry {
            name,
            version,
            binary_hash,
            signer_pubkey: [0u8; 32],
            trust_level: TofuTrust::Rejected,
            first_seen_tick: tick,
        });
    }

    /// Check cached trust for a package.
    /// Verifies that the binary hash hasn't changed (tamper detection).
    pub fn check_trust(
        &self,
        name: &str,
        current_hash: &[u8; 32],
    ) -> Result<TofuTrust, TofuError> {
        let entry = self.entries.get(name).ok_or(TofuError::NotCached)?;

        if entry.trust_level == TofuTrust::Rejected {
            return Err(TofuError::PreviouslyRejected);
        }

        if &entry.binary_hash != current_hash {
            return Err(TofuError::HashMismatch {
                expected: entry.binary_hash,
                actual: *current_hash,
            });
        }

        Ok(entry.trust_level)
    }

    /// Get cached entry for a package
    pub fn get_entry(&self, name: &str) -> Option<&TofuEntry> {
        self.entries.get(name)
    }

    /// Remove a cached entry (e.g., on package removal)
    pub fn remove(&mut self, name: &str) {
        self.entries.remove(name);
    }

    /// List all cached package names
    pub fn list_cached(&self) -> Vec<&str> {
        self.entries.keys().map(|s| s.as_str()).collect()
    }

    /// Number of cached entries
    pub fn count(&self) -> usize {
        self.entries.len()
    }
}
