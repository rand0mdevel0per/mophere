use crate::types::{Pid, VAddr, PhysAddr};
use crate::alloc_crate::collections::BTreeMap;
use crate::alloc_crate::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

pub mod mapping;
pub use mapping::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Permissions {
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

/// Device identifier for MMIO segments
pub type DeviceId = u32;

/// Software-level memory protection — checked immediately without TLB flush.
///
/// API soft-interception: instead of flushing TLB on every IPC permission
/// change, set this flag in O(1). The IPC layer checks this before allowing
/// writes. Hardware TLB is flushed asynchronously via TlbFlushQueue.
/// This gives sub-100ns IPC latency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SoftProtection {
    /// Normal — hardware permissions apply
    None = 0,
    /// Software readonly — writes blocked at API level before hitting TLB
    ReadOnly = 1,
    /// Frozen — no reads or writes (pending teardown)
    Frozen = 2,
}

impl SoftProtection {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::ReadOnly,
            2 => Self::Frozen,
            _ => Self::None,
        }
    }

    pub fn allows_read(self) -> bool {
        self != Self::Frozen
    }

    pub fn allows_write(self) -> bool {
        self == Self::None
    }
}

/// Segment type classification
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentType {
    /// Normal heap/stack memory
    Normal,
    /// Shared IPC memory (immutable send)
    IpcShared,
    /// Shadow PID mapping (points to another process)
    ShadowMapping { peer_pid: Pid },
    /// MMIO for hardware access
    Mmio { device_id: DeviceId },
}

/// A memory segment represents a contiguous virtual address range
#[derive(Debug)]
#[repr(C)]
pub struct MemorySegment {
    /// Virtual address start (high bit set for IPC)
    pub vaddr_start: VAddr,
    /// Virtual address end (inclusive)
    pub vaddr_end: VAddr,
    /// Physical pages backing this segment
    pub phys_pages: Vec<PhysAddr>,
    /// Access permissions
    pub permissions: Permissions,
    /// Segment size in bytes
    pub msize: usize,
    /// Position within larger object (for partial mappings)
    pub msegpos: u64,
    /// Segment type
    pub seg_type: SegmentType,
    /// Reference count (for shared memory)
    pub refcount: AtomicU32,
    /// Software protection level (atomic for O(1) lock-free updates)
    pub soft_prot: AtomicU8,
}

impl MemorySegment {
    /// Get current software protection level
    pub fn soft_protection(&self) -> SoftProtection {
        SoftProtection::from_u8(self.soft_prot.load(Ordering::Acquire))
    }

    /// Set software protection level (O(1), no TLB flush)
    pub fn set_soft_protection(&self, prot: SoftProtection) {
        self.soft_prot.store(prot as u8, Ordering::Release);
    }
}

/// Memory usage statistics per process
#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct MemoryStats {
    pub total_bytes: usize,
    pub positive_space_bytes: usize,
    pub negative_space_bytes: usize,
    pub shared_bytes: usize,
}

/// Memory errors
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemError {
    OutOfMemory,
    InvalidAddress,
    PermissionDenied,
    SegmentOverlap,
    NoFreeRange,
}

/// Unified memory descriptor per process
/// No separate page table for shadow PID!
#[derive(Debug)]
#[repr(C)]
pub struct ProcessMemory {
    pub pid: Pid,
    /// Shadow PID is automatically calculated: pid | PID_SHADOW_BASE
    pub shadow_pid: Pid,
    /// All memory segments (positive AND negative/IPC addresses)
    pub segments: BTreeMap<VAddr, MemorySegment>,
    /// Page table base (CR3 register)
    pub cr3: PhysAddr,
    /// Total memory usage statistics
    pub stats: MemoryStats,
}

impl ProcessMemory {
    /// Create a new empty process memory descriptor
    pub fn new(pid: Pid) -> Self {
        Self {
            pid,
            shadow_pid: pid.to_shadow(),
            segments: BTreeMap::new(),
            cr3: 0,
            stats: MemoryStats::default(),
        }
    }

    /// Allocate memory in positive address space (normal allocation)
    pub fn alloc_positive(
        &mut self,
        vaddr: VAddr,
        phys_pages: Vec<PhysAddr>,
        size: usize,
        perms: Permissions,
    ) -> Result<(), MemError> {
        if (vaddr as i64) < 0 {
            return Err(MemError::InvalidAddress);
        }

        self.segments.insert(vaddr, MemorySegment {
            vaddr_start: vaddr,
            vaddr_end: vaddr + size as u64 - 1,
            phys_pages,
            permissions: perms,
            msize: size,
            msegpos: 0,
            seg_type: SegmentType::Normal,
            refcount: AtomicU32::new(1),
            soft_prot: AtomicU8::new(SoftProtection::None as u8),
        });

        self.stats.total_bytes += size;
        self.stats.positive_space_bytes += size;

        Ok(())
    }

    /// Map peer's memory into IPC (high-bit) address space (zero-copy IPC)
    pub fn map_peer_memory(
        &mut self,
        peer_pid: Pid,
        neg_vaddr: VAddr,
        phys_pages: Vec<PhysAddr>,
        size: usize,
        perms: Permissions,
    ) -> Result<(), MemError> {
        if (neg_vaddr as i64) >= 0 {
            return Err(MemError::InvalidAddress);
        }

        self.segments.insert(neg_vaddr, MemorySegment {
            vaddr_start: neg_vaddr,
            vaddr_end: neg_vaddr.wrapping_sub(size as u64).wrapping_add(1),
            phys_pages,
            permissions: perms,
            msize: size,
            msegpos: 0,
            seg_type: SegmentType::ShadowMapping { peer_pid },
            refcount: AtomicU32::new(1),
            soft_prot: AtomicU8::new(SoftProtection::None as u8),
        });

        self.stats.total_bytes += size;
        self.stats.negative_space_bytes += size;
        self.stats.shared_bytes += size;

        Ok(())
    }

    /// Find the segment containing the given virtual address
    pub fn find_segment(&self, vaddr: VAddr) -> Option<&MemorySegment> {
        // Use range query: find the largest key <= vaddr
        self.segments.range(..=vaddr).next_back()
            .map(|(_, seg)| seg)
            .filter(|seg| {
                if (seg.vaddr_start as i64) >= 0 {
                    // Positive space: vaddr_start <= vaddr <= vaddr_end
                    vaddr <= seg.vaddr_end
                } else {
                    // IPC space: vaddr_end <= vaddr <= vaddr_start
                    vaddr >= seg.vaddr_end
                }
            })
    }

    /// Remove a segment and update stats
    pub fn unmap(&mut self, vaddr: VAddr) -> Option<MemorySegment> {
        if let Some(seg) = self.segments.remove(&vaddr) {
            self.stats.total_bytes -= seg.msize;
            if (seg.vaddr_start as i64) >= 0 {
                self.stats.positive_space_bytes -= seg.msize;
            } else {
                self.stats.negative_space_bytes -= seg.msize;
                self.stats.shared_bytes -= seg.msize;
            }
            Some(seg)
        } else {
            None
        }
    }
}
