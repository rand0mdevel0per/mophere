#![no_std]
extern crate alloc;

pub mod hw;

use mophere_core::types::{Pid, VAddr};
use core::sync::atomic::{AtomicUsize, Ordering};
use alloc::boxed::Box;
use alloc::alloc::{alloc, Layout};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcError {
    BufferFull,
    BufferEmpty,
    InvalidPid,
    MemoryError,
}

/// MODE 1: Bidirectional Memory Map
///
/// Returns (local_addr, remote_addr) - both are IPC addresses (high bit set).
/// In a real OS, this would be a syscall. Here we simulate the logic.
pub fn ipc_bidir_memmap(
    _src_pid: Pid,
    _dst_pid: Pid,
    _size: usize
) -> Result<(VAddr, VAddr), IpcError> {
    // Mock addresses in IPC space (high-bit set, equivalent to -0x1000 as i64)
    let src_addr: VAddr = 0u64.wrapping_sub(0x1000);
    let dst_addr: VAddr = 0u64.wrapping_sub(0x1000);

    Ok((src_addr, dst_addr))
}

/// Handle to shared memory region
pub struct IpcHandle<T> {
    pub ptr: *mut T,
    pub size: usize,
    pub layout: Layout,
}

impl<T> IpcHandle<T> {
    /// Create a new shared memory region (Mock implementation for now)
    /// In real L0, this would use syscalls to map pages
    pub fn create(_src: Pid, _dst: Pid) -> Result<Self, IpcError> {
        let layout = Layout::new::<T>();
        // SAFETY: allocating manually
        let ptr = unsafe { alloc(layout) } as *mut T;

        if ptr.is_null() {
            return Err(IpcError::MemoryError);
        }

        Ok(Self {
            ptr,
            size: layout.size(),
            layout,
        })
    }
}

impl<T> Drop for IpcHandle<T> {
    fn drop(&mut self) {
        // Deallocate (In real impl, L0 tracks owner)
        unsafe {
            alloc::alloc::dealloc(self.ptr as *mut u8, self.layout);
        }
    }
}

/// SPSC Ring Buffer for IPC
pub struct SpscRingBuffer<T> {
    buffer: *mut T,
    capacity: usize,
    read_pos: *mut AtomicUsize,
    write_pos: *mut AtomicUsize,
}

impl<T: Copy> SpscRingBuffer<T> {
    pub fn new(_producer: Pid, _consumer: Pid, capacity: usize) -> Result<Self, IpcError> {
        let layout = Layout::array::<T>(capacity).map_err(|_| IpcError::MemoryError)?;
        let buffer = unsafe { alloc(layout) } as *mut T;
        if buffer.is_null() {
            return Err(IpcError::MemoryError);
        }

        // Allocate counters on heap (simulating shared memory location)
        let read_pos = Box::into_raw(Box::new(AtomicUsize::new(0)));
        let write_pos = Box::into_raw(Box::new(AtomicUsize::new(0)));

        Ok(Self {
            buffer,
            capacity,
            read_pos,
            write_pos,
        })
    }

    pub fn push(&mut self, item: T) -> Result<(), IpcError> {
        let write = unsafe { (*self.write_pos).load(Ordering::Acquire) };
        let read = unsafe { (*self.read_pos).load(Ordering::Acquire) };

        if write.wrapping_add(1) == read { // Full (simplified wrapping check)
            return Err(IpcError::BufferFull);
        }

        unsafe {
            // Write to buffer
            // Note: need modulo arithmetic for ring buffer
            let idx = write % self.capacity;
            core::ptr::write(self.buffer.add(idx), item);
            (*self.write_pos).store(write.wrapping_add(1), Ordering::Release);
        }

        Ok(())
    }

    pub fn pop(&mut self) -> Option<T> {
        let write = unsafe { (*self.write_pos).load(Ordering::Acquire) };
        let read = unsafe { (*self.read_pos).load(Ordering::Acquire) };

        if read == write {
            return None;
        }

        let item = unsafe {
            let idx = read % self.capacity;
            let item = core::ptr::read(self.buffer.add(idx));
            (*self.read_pos).store(read.wrapping_add(1), Ordering::Release);
            item
        };

        Some(item)
    }
}
