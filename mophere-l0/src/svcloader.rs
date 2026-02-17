//! Service loader — loads .k ELF binaries and creates ServiceContext.

use crate::elfloader::{self, ElfImage};
use crate::mpmc::MpmcRouter;
use mophere_core::types::ServiceId;
use alloc::string::String;

/// Context passed to each .k service at entry
#[repr(C)]
pub struct ServiceContext {
    pub service_id: ServiceId,
    /// Pointer to the shared MpmcRouter
    pub mpmc_ptr: *const MpmcRouter,
    /// BLAKE3 HMAC key for this service
    pub hmac_key: [u8; 32],
    /// Heap memory region assigned by L0
    pub heap_base: usize,
    pub heap_size: usize,
    /// Opaque pointer to boot-time resources (cast by service)
    pub boot_data: *mut core::ffi::c_void,
}

/// A loaded and ready-to-run service
pub struct LoadedService {
    pub image: ElfImage,
    pub service_id: ServiceId,
    pub context: ServiceContext,
    pub name: String,
}

/// Entry point signature for .k binaries
pub type ServiceEntry = extern "C" fn(*const ServiceContext) -> !;

/// Load a .k binary from raw bytes, assign memory, create context.
pub fn load_service(
    name: &str,
    data: &[u8],
    service_id: ServiceId,
    mpmc: *const MpmcRouter,
    hmac_key: [u8; 32],
    code_base: usize,
    heap_base: usize,
    heap_size: usize,
) -> Result<LoadedService, String> {
    let image = elfloader::load_elf(data, code_base)?;

    let context = ServiceContext {
        service_id,
        mpmc_ptr: mpmc,
        hmac_key,
        heap_base,
        heap_size,
        boot_data: core::ptr::null_mut(),
    };

    Ok(LoadedService {
        image,
        service_id,
        context,
        name: String::from(name),
    })
}
