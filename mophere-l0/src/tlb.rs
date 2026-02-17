//! Async TLB Flush Queue
//!
//! Instead of flushing TLB synchronously on every IPC permission change,
//! batch invalidation requests and flush asynchronously.
//! The IPC layer uses SoftProtection (AtomicU8) for immediate O(1) enforcement;
//! hardware TLB catches up via this queue.

use mophere_core::types::VAddr;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

/// A pending TLB invalidation request
#[derive(Debug, Clone, Copy)]
pub struct TlbFlushEntry {
    /// Virtual address to invalidate
    pub vaddr: VAddr,
    /// Number of pages to invalidate (0 = single page)
    pub page_count: u32,
}

/// Lock-free TLB flush queue
///
/// Writers push invalidation requests; the flush worker drains and
/// issues `invlpg` (or full flush if queue overflows).
pub struct TlbFlushQueue {
    /// Pending invalidation entries
    entries: spin::Mutex<Vec<TlbFlushEntry>>,
    /// Maximum entries before falling back to full flush
    capacity: usize,
    /// Set when queue overflowed — next drain does a full CR3 reload
    overflow: AtomicBool,
}

impl TlbFlushQueue {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: spin::Mutex::new(Vec::with_capacity(capacity)),
            capacity,
            overflow: AtomicBool::new(false),
        }
    }

    /// Enqueue a single-page invalidation
    pub fn invalidate_page(&self, vaddr: VAddr) {
        self.invalidate_range(vaddr, 1);
    }

    /// Enqueue a range invalidation
    pub fn invalidate_range(&self, vaddr: VAddr, page_count: u32) {
        let mut entries = self.entries.lock();
        if entries.len() >= self.capacity {
            // Queue full — mark overflow for full flush
            self.overflow.store(true, Ordering::Release);
            entries.clear();
        } else {
            entries.push(TlbFlushEntry { vaddr, page_count });
        }
    }

    /// Drain the queue and perform TLB invalidation.
    ///
    /// Called by the kernel tick handler or dedicated flush worker.
    /// Returns the number of pages invalidated (0 if nothing to do).
    pub fn flush(&self) -> usize {
        if self.overflow.swap(false, Ordering::AcqRel) {
            // Overflow: full TLB flush (CR3 reload)
            Self::full_flush();
            return usize::MAX; // sentinel for "full flush"
        }

        let mut entries = self.entries.lock();
        if entries.is_empty() {
            return 0;
        }

        let mut count = 0usize;
        for entry in entries.iter() {
            for i in 0..entry.page_count {
                let addr = entry.vaddr.wrapping_add(i as u64 * 4096);
                Self::invlpg(addr);
                count += 1;
            }
        }
        entries.clear();
        count
    }

    /// Number of pending invalidation entries
    pub fn pending_count(&self) -> usize {
        self.entries.lock().len()
    }

    /// Whether a full flush is pending due to overflow
    pub fn is_overflow(&self) -> bool {
        self.overflow.load(Ordering::Acquire)
    }

    /// Invalidate a single TLB entry (stub — real impl uses `invlpg`)
    #[inline]
    fn invlpg(_vaddr: VAddr) {
        // Phase 4: unsafe { core::arch::asm!("invlpg [{}]", in(reg) _vaddr); }
    }

    /// Full TLB flush via CR3 reload (stub)
    #[inline]
    fn full_flush() {
        // Phase 4: unsafe {
        //     let cr3: u64;
        //     core::arch::asm!("mov {}, cr3", out(reg) cr3);
        //     core::arch::asm!("mov cr3, {}", in(reg) cr3);
        // }
    }
}
