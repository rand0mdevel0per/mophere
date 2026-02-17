use crate::types::{VAddr, PhysAddr};

// Offset for IPC address space mapping
// Maps physical addresses into the high (IPC) address space
pub const PHYSICAL_MEMORY_OFFSET: u64 = 1 << 63; // 2^63

pub fn phys_to_virt(paddr: PhysAddr) -> VAddr {
    // VAddr = PAddr - Offset
    // This maps physical memory into the IPC (high-bit) address space
    paddr.wrapping_sub(PHYSICAL_MEMORY_OFFSET)
}

pub fn virt_to_phys(vaddr: VAddr) -> Option<PhysAddr> {
    // PAddr = VAddr + Offset
    // Only valid if result is in positive (user) address space
    let paddr = vaddr.wrapping_add(PHYSICAL_MEMORY_OFFSET);
    if (paddr as i64) >= 0 {
        Some(paddr)
    } else {
        None
    }
}
