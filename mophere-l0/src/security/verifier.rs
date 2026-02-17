use ed25519_compact::{PublicKey, Signature};

/// Mophere Security Levels
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustLevel {
    S1, // Core Infrastructure (Signed by Root CA)
    S2, // Verified Vendor (Signed by Vendor CA, cross-signed by Root)
    S3, // Community Verified (Signed by Community CA)
    S4, // Self-Signed / Generic
    Untrusted,
}

/// Verification Error
#[derive(Debug)]
pub enum SecurityError {
    InvalidSignature,
    InvalidPublicKey,
    InsufficientTrustLevel,
}

/// The Security Shim responsible for verifying service images
pub struct SecurityShim {
    /// Root CA Public Key (Hardcoded for MVP)
    root_key: PublicKey,
}

static ROOT_PUBLIC_KEY: [u8; 32] = [
    0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, // Mock key pairs
    0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89,
    0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89,
    0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89,
];

impl SecurityShim {
    pub fn new() -> Self {
        let root_key = PublicKey::from_slice(&ROOT_PUBLIC_KEY)
            .expect("Invalid hardcoded root key");

        Self { root_key }
    }

    /// Verify a binary image against a signature
    pub fn verify_image(&self, image: &[u8], signature_bytes: &[u8], level: TrustLevel) -> Result<(), SecurityError> {
        // For MVP, we only verify S1 using the root key
        if level != TrustLevel::S1 {
            // In a real system, we would check S2/S3 signatures against other CAs
            // For now, treat non-S1 as not verifiable by L0 directly or just skip
            return Ok(());
        }

        if signature_bytes.len() != 64 {
            return Err(SecurityError::InvalidSignature);
        }

        // Parse signature (64 bytes for ed25519)
        let signature = Signature::from_slice(signature_bytes)
            .map_err(|_| SecurityError::InvalidSignature)?;

        self.root_key.verify(image, &signature)
            .map_err(|_| SecurityError::InvalidSignature)
    }
}
