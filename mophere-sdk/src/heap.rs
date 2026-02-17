//! Bump allocator for .k service heap regions.
//!
//! Each service gets a memory region from L0. This provides a GlobalAlloc
//! implementation using a simple bump allocator.

use core::alloc::{GlobalAlloc, Layout};
use core::sync::atomic::{AtomicUsize, Ordering};

static HEAP_BASE: AtomicUsize = AtomicUsize::new(0);
static HEAP_SIZE: AtomicUsize = AtomicUsize::new(0);
static HEAP_POS: AtomicUsize = AtomicUsize::new(0);

/// Initialize the heap from ServiceContext
pub unsafe fn init(ctx: *const super::entry::ServiceContext) {
    let ctx = &*ctx;
    HEAP_BASE.store(ctx.heap_base, Ordering::Release);
    HEAP_SIZE.store(ctx.heap_size, Ordering::Release);
    HEAP_POS.store(ctx.heap_base, Ordering::Release);
}

pub struct BumpAllocator;

unsafe impl GlobalAlloc for BumpAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align();
        let size = layout.size();

        loop {
            let pos = HEAP_POS.load(Ordering::Relaxed);
            let aligned = (pos + align - 1) & !(align - 1);
            let new_pos = aligned + size;
            let end = HEAP_BASE.load(Ordering::Relaxed) + HEAP_SIZE.load(Ordering::Relaxed);

            if new_pos > end {
                return core::ptr::null_mut();
            }

            if HEAP_POS.compare_exchange_weak(pos, new_pos, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                return aligned as *mut u8;
            }
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        // Bump allocator doesn't free individual allocations
    }
}
