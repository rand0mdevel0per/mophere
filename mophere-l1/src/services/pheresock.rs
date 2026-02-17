//! pheresock.k - Socket-to-Memmap Conversion
//!
//! Converts BSD sockets into memory-mapped IPC channels.
//! This is a key innovation: socket sends/receives become zero-copy
//! memory reads/writes through the negative address space.
//! Per spec Section 4.3.3.

use mophere_core::types::{Pid, VAddr};
use alloc::collections::BTreeMap;

/// Socket file descriptor
pub type SocketFd = u64;

/// IPC mode for the memmap channel
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcMode {
    /// Both sides can read and write
    Bidirectional,
    /// Both sides read-only (immutable send)
    Immutable,
    /// Single-producer single-consumer ring buffer
    Spsc,
}

/// Default socket buffer size (64KB)
pub const DEFAULT_SOCKET_BUFFER_SIZE: usize = 64 * 1024;

/// Information about a memory-mapped socket
#[derive(Debug, Clone)]
#[repr(C)]
pub struct MemmapInfo {
    pub local_pid: Pid,
    pub remote_pid: Pid,
    /// Negative address in local process's address space
    pub local_addr: VAddr,
    /// Negative address in remote process's address space
    pub remote_addr: VAddr,
    /// Size of the shared mapping
    pub size: usize,
    /// IPC mode
    pub mode: IpcMode,
}

/// Socket mapping errors
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SockError {
    /// Socket not attached to memmap
    NotMapped,
    /// Buffer too small for data
    BufferTooSmall,
    /// Socket already mapped
    AlreadyMapped,
    /// Could not allocate shared memory
    AllocationFailed,
    /// Invalid socket fd
    InvalidSocket,
}

/// PhereSock service — converts sockets to zero-copy memmaps
pub struct PhereSock {
    /// Active socket → memmap mappings
    mappings: BTreeMap<SocketFd, MemmapInfo>,
    /// Next available negative address offset (per-process tracking)
    next_neg_offset: u64,
}

impl PhereSock {
    pub fn new() -> Self {
        Self {
            mappings: BTreeMap::new(),
            next_neg_offset: 0x1000, // Start at -4096
        }
    }

    /// Attach a socket to IPC memmap
    ///
    /// This converts the socket into a zero-copy channel.
    /// After attachment, send() becomes a memcpy to shared memory,
    /// and recv() becomes a memcpy from shared memory.
    pub fn attach(
        &mut self,
        socket_fd: SocketFd,
        local_pid: Pid,
        remote_pid: Pid,
        mode: IpcMode,
        size: usize,
    ) -> Result<VAddr, SockError> {
        if self.mappings.contains_key(&socket_fd) {
            return Err(SockError::AlreadyMapped);
        }

        // Allocate negative address space offsets
        // In real impl, this calls into L0 to set up page table mappings
        let local_addr = 0u64.wrapping_sub(self.next_neg_offset);
        let remote_addr = 0u64.wrapping_sub(self.next_neg_offset + size as u64);
        self.next_neg_offset += (size * 2) as u64;

        let info = MemmapInfo {
            local_pid,
            remote_pid,
            local_addr,
            remote_addr,
            size,
            mode,
        };

        self.mappings.insert(socket_fd, info);
        Ok(local_addr)
    }

    /// Detach a socket from memmap
    pub fn detach(&mut self, socket_fd: SocketFd) -> Result<MemmapInfo, SockError> {
        self.mappings.remove(&socket_fd).ok_or(SockError::NotMapped)
    }

    /// Get mapping info for a socket
    pub fn get_mapping(&self, socket_fd: SocketFd) -> Option<&MemmapInfo> {
        self.mappings.get(&socket_fd)
    }

    /// Check data size against buffer
    pub fn check_send_size(&self, socket_fd: SocketFd, data_len: usize) -> Result<(), SockError> {
        let mapping = self.mappings.get(&socket_fd).ok_or(SockError::NotMapped)?;
        if data_len > mapping.size {
            return Err(SockError::BufferTooSmall);
        }
        Ok(())
    }

    /// Number of active mappings
    pub fn mapping_count(&self) -> usize {
        self.mappings.len()
    }

    /// List all mapped socket FDs
    pub fn list_sockets(&self) -> alloc::vec::Vec<SocketFd> {
        self.mappings.keys().copied().collect()
    }
}
