#![no_std]
#![no_main]

extern crate alloc;

use mophere_sdk::entry::ServiceContext;
use mophere_sdk::heap::BumpAllocator;

#[global_allocator]
static ALLOC: BumpAllocator = BumpAllocator;

/// Entry point for mosh.k service binary.
/// Returns: 0=normal exit, 1=reboot, 2=poweroff
#[no_mangle]
pub extern "sysv64" fn _start(ctx: *const ServiceContext) -> u8 {
    unsafe { mophere_sdk::heap::init(ctx); }

    let ctx_ref = unsafe { &*ctx };
    let boot_data = ctx_ref.boot_data;
    if boot_data.is_null() {
        return 0;
    }

    // Use run_fn bridge to avoid vtable ABI mismatch between UEFI and none targets
    if let Some(run_fn) = ctx_ref.run_fn {
        return run_fn(boot_data);
    }
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop { core::hint::spin_loop(); }
}
