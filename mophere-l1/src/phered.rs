//! phered.k - The Service Registry
//!
//! Manages L1 service registration, signature verification, and discovery.
//! Supports capability-based access control per spec Section 4.1.

use mophere_core::types::{ServiceId, Signature};
use mophere_core::memory::DeviceId;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use alloc::vec;

/// Capabilities that a service can request
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capability {
    /// Access file system
    FileSystem,
    /// Network access
    Network,
    /// PCIe device passthrough (requires S2 signature)
    PciePassthrough { device_id: DeviceId },
    /// DMA access to specific memory regions
    Dma,
    /// Hardware interrupt handling for specific IRQ
    Irq { irq_number: u8 },
    /// Access to M-Registry
    Registry { write_access: bool },
    /// Process management (spawn, kill)
    ProcessManagement,
}

/// Pool configuration for auto-scaling services
#[derive(Debug, Clone)]
pub struct PoolConfig {
    pub min_workers: u32,
    pub max_workers: u32,
    pub scale_up_threshold_pct: u32,
    pub scale_down_threshold_pct: u32,
}

#[derive(Debug, Clone)]
pub struct ServiceMetadata {
    pub id: ServiceId,
    pub name: String,
    pub signature: Signature,
    pub version: String,
    pub capabilities: Vec<Capability>,
    pub is_pool: bool,
    pub pool_config: Option<PoolConfig>,
    /// Critical services trigger kernel panic on CrashLoopBackOff;
    /// non-critical ones are silently restarted.
    pub critical: bool,
}

pub struct ServiceHandle {
    pub metadata: ServiceMetadata,
    pub hmac_key: Vec<u8>,
}

pub struct Phered {
    services: BTreeMap<ServiceId, ServiceHandle>,
    name_to_id: BTreeMap<String, ServiceId>,
    next_id: ServiceId,
}

#[derive(Debug)]
pub enum RegistryError {
    ServiceAlreadyExists,
    ServiceNotFound,
    SecurityViolation,
    InsufficientSignatureLevel,
}

impl Phered {
    pub fn new() -> Self {
        Self {
            services: BTreeMap::new(),
            name_to_id: BTreeMap::new(),
            next_id: 1, // 0 reserved for L0
        }
    }

    /// Register a new service with capability checking
    pub fn register_service(
        &mut self,
        name: String,
        version: String,
        signature: Signature,
        capabilities: Vec<Capability>,
        is_pool: bool,
        pool_config: Option<PoolConfig>,
        critical: bool,
    ) -> Result<ServiceHandle, RegistryError> {
        if self.name_to_id.contains_key(&name) {
            return Err(RegistryError::ServiceAlreadyExists);
        }

        // Enforce capability-signature rules
        self.verify_capabilities(&signature, &capabilities)?;

        let id = self.next_id;
        self.next_id += 1;

        let metadata = ServiceMetadata {
            id,
            name: name.clone(),
            signature,
            version,
            capabilities,
            is_pool,
            pool_config,
            critical,
        };

        // Generate HMAC key for L1<->L0 communication
        // In real impl, use CSPRNG. For MVP, deterministic from service ID.
        let mut hmac_key = vec![0u8; 32];
        let id_bytes = id.to_le_bytes();
        for (i, b) in id_bytes.iter().enumerate() {
            hmac_key[i] = *b;
            hmac_key[i + 8] = b.wrapping_mul(0x9E);
            hmac_key[i + 16] = b.wrapping_add(0x37);
            hmac_key[i + 24] = b ^ 0xAB;
        }

        let handle = ServiceHandle {
            metadata: metadata.clone(),
            hmac_key: hmac_key.clone(),
        };

        self.services.insert(id, ServiceHandle {
            metadata: metadata.clone(),
            hmac_key,
        });
        self.name_to_id.insert(name, id);

        Ok(handle)
    }

    /// Verify that the signature level permits the requested capabilities
    fn verify_capabilities(
        &self,
        signature: &Signature,
        capabilities: &[Capability],
    ) -> Result<(), RegistryError> {
        for cap in capabilities {
            match cap {
                // PCIe passthrough requires S1 or S2
                Capability::PciePassthrough { .. } => {
                    if *signature > Signature::S2 {
                        return Err(RegistryError::InsufficientSignatureLevel);
                    }
                }
                // DMA requires S1 or S2
                Capability::Dma => {
                    if *signature > Signature::S2 {
                        return Err(RegistryError::InsufficientSignatureLevel);
                    }
                }
                // IRQ handling requires S1 or S2
                Capability::Irq { .. } => {
                    if *signature > Signature::S2 {
                        return Err(RegistryError::InsufficientSignatureLevel);
                    }
                }
                // Process management requires at least S3
                Capability::ProcessManagement => {
                    if *signature > Signature::S3 {
                        return Err(RegistryError::InsufficientSignatureLevel);
                    }
                }
                // FileSystem, Network, Registry are available to all
                _ => {}
            }
        }
        Ok(())
    }

    /// Check if a service has a specific capability
    pub fn has_capability(&self, service_id: ServiceId, cap: &Capability) -> bool {
        self.services.get(&service_id)
            .map(|h| h.metadata.capabilities.contains(cap))
            .unwrap_or(false)
    }

    pub fn lookup(&self, name: &str) -> Option<ServiceId> {
        self.name_to_id.get(name).copied()
    }

    pub fn get_metadata(&self, id: ServiceId) -> Option<&ServiceMetadata> {
        self.services.get(&id).map(|h| &h.metadata)
    }

    pub fn unregister(&mut self, id: ServiceId) {
        if let Some(handle) = self.services.remove(&id) {
            self.name_to_id.remove(&handle.metadata.name);
        }
    }

    /// List all registered service IDs
    pub fn list_services(&self) -> Vec<ServiceId> {
        self.services.keys().copied().collect()
    }
}
