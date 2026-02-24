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
    /// Optional callback: boot binary provides this so the .k binary can
    /// call back with the correct ABI (avoids vtable ABI mismatch).
    /// Signature: fn(boot_data) -> exit_code
    pub run_fn: Option<extern "sysv64" fn(*mut core::ffi::c_void) -> u8>,
}

/// A loaded and ready-to-run service
pub struct LoadedService {
    pub image: ElfImage,
    pub service_id: ServiceId,
    pub context: ServiceContext,
    pub name: String,
}

/// Entry point signature for .k binaries.
/// Returns: 0=normal exit, 1=reboot, 2=poweroff
pub type ServiceEntry = extern "sysv64" fn(*const ServiceContext) -> u8;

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
        run_fn: None,
    };

    Ok(LoadedService {
        image,
        service_id,
        context,
        name: String::from(name),
    })
}

/// Jump to service entry in ring 3 using IRET.
///
/// This function does not return - it transitions to ring 3 and executes the service.
pub unsafe fn enter_ring3_service(
    entry: usize,
    ctx_ptr: *const ServiceContext,
    stack: usize,
) -> ! {
    use core::arch::asm;

    asm!(
        "mov rsp, {stack}",
        "push {user_ds}",      // SS
        "push {stack}",        // RSP
        "pushfq",              // RFLAGS
        "pop rax",
        "or rax, 0x200",       // Enable interrupts
        "push rax",
        "push {user_cs}",      // CS
        "push {entry}",        // RIP
        "mov rdi, {ctx}",      // First arg: ServiceContext pointer
        "iretq",               // Jump to ring 3
        stack = in(reg) stack,
        entry = in(reg) entry,
        ctx = in(reg) ctx_ptr,
        user_cs = in(reg) 0x18u64 | 3,
        user_ds = in(reg) 0x20u64 | 3,
        options(noreturn)
    );
}
