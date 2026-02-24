#![no_std]
#![no_main]

extern crate alloc;

use mophere_sdk::entry::ServiceContext;
use mophere_sdk::heap::BumpAllocator;

#[global_allocator]
static ALLOC: BumpAllocator = BumpAllocator;

#[no_mangle]
pub extern "sysv64" fn _start(ctx: *const ServiceContext) -> u8 {
    unsafe { mophere_sdk::heap::init(ctx); }

    // TODO: Register as Linux syscall handler via MPMC
    // TODO: Main loop: receive syscall requests, dispatch, respond

    0 // Normal exit
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
