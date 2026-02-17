//! rump.rs — NetBSD Rump Kernel Hypercall Shim
//!
//! Implements the "anykernel" concept: NetBSD kernel components (drivers)
//! run in userspace by calling hypercall-style shims that map to
//! Mophere primitives.
//!
//! Key NetBSD abstractions shimmed:
//!   bus_space  — MMIO / I/O port access
//!   bus_dma    — DMA buffer management
//!   interrupt  — IRQ registration
//!   autoconf   — device autoconfiguration
//!   kernel     — kmem, mutex, condvar, etc.
//!
//! Reference: NetBSD rump(3), rumpuser(3)

use alloc::string::String;
use alloc::vec::Vec;
use alloc::collections::BTreeMap;
use mophere_core::memory::DeviceId;
use super::{DriverOrigin, DriverInfo, DriverState, BusType, PciId};

// ── Rump Types ──────────────────────────────────────────────────────

/// bus_space_tag_t — identifies an address space (MMIO vs I/O port)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusSpaceTag {
    Mem,   // Memory-mapped I/O
    Io,    // x86 I/O port space
}

/// bus_space_handle_t — opaque handle to a mapped region
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusSpaceHandle {
    pub base_addr: u64,
    pub size: usize,
    pub tag: BusSpaceTag,
}

/// bus_dma_tag_t — DMA constraints for a bus
#[derive(Debug, Clone, Copy)]
pub struct BusDmaTag {
    /// Maximum DMA address (e.g. 0xFFFF_FFFF for 32-bit)
    pub boundary: u64,
    /// Alignment requirement
    pub alignment: usize,
    /// Maximum segment size
    pub max_seg_size: usize,
    /// Maximum number of segments
    pub max_nseg: usize,
}

impl Default for BusDmaTag {
    fn default() -> Self {
        Self {
            boundary: u64::MAX,
            alignment: 4096,
            max_seg_size: 65536,
            max_nseg: 16,
        }
    }
}

/// A DMA-mapped buffer
#[derive(Debug, Clone)]
pub struct DmaBuffer {
    /// Virtual address (for CPU access)
    pub vaddr: u64,
    /// Physical address (for device DMA)
    pub paddr: u64,
    /// Size in bytes
    pub size: usize,
    /// Associated device
    pub device_id: DeviceId,
}

/// IRQ handler registration
#[derive(Debug, Clone)]
pub struct RumpIrqHandler {
    pub irq: u8,
    pub device_id: DeviceId,
    pub name: String,
}

/// Rump kernel error codes (mapping NetBSD errno)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RumpError {
    Ok,
    NoMem,      // ENOMEM
    Busy,       // EBUSY
    Inval,      // EINVAL
    NoEnt,      // ENOENT
    NoSys,      // ENOSYS
    Io,         // EIO
    Again,      // EAGAIN
}

// ── Rump Kernel Environment ─────────────────────────────────────────

/// The runtime environment for a Rump Kernel driver component.
///
/// Each rump driver instance gets its own RumpKernelEnv, which provides
/// the hypercall interface. The env tracks all resources allocated by
/// the driver (bus_space mappings, DMA buffers, IRQs) for cleanup.
pub struct RumpKernelEnv {
    /// Driver name
    name: String,
    /// Device this driver is attached to
    device_id: DeviceId,
    /// Mapped bus_space regions
    space_handles: BTreeMap<u64, BusSpaceHandle>,
    /// Allocated DMA buffers
    dma_buffers: Vec<DmaBuffer>,
    /// Registered IRQ handlers
    irq_handlers: Vec<RumpIrqHandler>,
    /// DMA tag for this bus
    dma_tag: BusDmaTag,
    /// Monotonic tick counter (simulated)
    tick: u64,
}

impl RumpKernelEnv {
    pub fn new(name: String, device_id: DeviceId) -> Self {
        Self {
            name,
            device_id,
            space_handles: BTreeMap::new(),
            dma_buffers: Vec::new(),
            irq_handlers: Vec::new(),
            dma_tag: BusDmaTag::default(),
            tick: 0,
        }
    }

    // ── bus_space hypercalls ─────────────────────────────────────

    /// bus_space_map — map a device register region
    pub fn bus_space_map(
        &mut self,
        tag: BusSpaceTag,
        addr: u64,
        size: usize,
    ) -> Result<BusSpaceHandle, RumpError> {
        let handle = BusSpaceHandle {
            base_addr: addr,
            size,
            tag,
        };
        self.space_handles.insert(addr, handle);
        Ok(handle)
    }

    /// bus_space_unmap — unmap a device register region
    pub fn bus_space_unmap(&mut self, handle: BusSpaceHandle) {
        self.space_handles.remove(&handle.base_addr);
    }

    /// bus_space_read_4 — read 32-bit value from MMIO
    ///
    /// In real impl: this would access hardware via MMIO segment.
    /// For now: returns 0 (stub). Hardware access requires:
    ///   1. phered verifies DMA/MMIO capability
    ///   2. IOMMU validates the access
    ///   3. Write to physical address via MemorySegment::Mmio
    pub fn bus_space_read_4(&self, handle: &BusSpaceHandle, offset: usize) -> u32 {
        if offset + 4 > handle.size {
            return 0xFFFF_FFFF; // PCI "no device" response
        }
        // Stub: in real impl, unsafe read from (handle.base_addr + offset)
        let _ = handle.base_addr + offset as u64;
        0
    }

    /// bus_space_write_4 — write 32-bit value to MMIO
    pub fn bus_space_write_4(&self, handle: &BusSpaceHandle, offset: usize, value: u32) {
        if offset + 4 > handle.size {
            return;
        }
        // Stub: in real impl, unsafe write to (handle.base_addr + offset)
        let _ = (handle.base_addr + offset as u64, value);
    }

    /// bus_space_read_1 — read 8-bit value
    pub fn bus_space_read_1(&self, handle: &BusSpaceHandle, offset: usize) -> u8 {
        if offset >= handle.size { return 0xFF; }
        let _ = handle.base_addr + offset as u64;
        0
    }

    /// bus_space_write_1 — write 8-bit value
    pub fn bus_space_write_1(&self, handle: &BusSpaceHandle, offset: usize, value: u8) {
        if offset >= handle.size { return; }
        let _ = (handle.base_addr + offset as u64, value);
    }

    // ── bus_dma hypercalls ───────────────────────────────────────

    /// bus_dmamem_alloc — allocate DMA-safe memory
    pub fn bus_dmamem_alloc(&mut self, size: usize) -> Result<DmaBuffer, RumpError> {
        if size == 0 || size > self.dma_tag.max_seg_size {
            return Err(RumpError::Inval);
        }

        // In real impl: allocate physically contiguous pages below
        // dma_tag.boundary, register with IOMMU for this device.
        // For now: generate stub addresses.
        let buf = DmaBuffer {
            vaddr: 0x4000_0000 + (self.dma_buffers.len() as u64 * 0x10000),
            paddr: 0x4000_0000 + (self.dma_buffers.len() as u64 * 0x10000),
            size,
            device_id: self.device_id,
        };
        self.dma_buffers.push(buf.clone());
        Ok(buf)
    }

    /// bus_dmamem_free — free DMA memory
    pub fn bus_dmamem_free(&mut self, paddr: u64) {
        self.dma_buffers.retain(|b| b.paddr != paddr);
    }

    /// Get DMA tag for this bus
    pub fn dma_tag(&self) -> &BusDmaTag {
        &self.dma_tag
    }

    // ── Interrupt hypercalls ────────────────────────────────────

    /// intr_establish — register an IRQ handler
    pub fn intr_establish(&mut self, irq: u8) -> Result<(), RumpError> {
        // In real impl: register via phered IRQ capability
        self.irq_handlers.push(RumpIrqHandler {
            irq,
            device_id: self.device_id,
            name: self.name.clone(),
        });
        Ok(())
    }

    /// intr_disestablish — remove IRQ handler
    pub fn intr_disestablish(&mut self, irq: u8) {
        self.irq_handlers.retain(|h| h.irq != irq);
    }

    // ── Kernel memory hypercalls ────────────────────────────────

    /// kmem_alloc — allocate kernel memory (maps to alloc)
    pub fn kmem_alloc(&self, size: usize) -> Result<u64, RumpError> {
        // In real impl: use alloc::alloc::alloc
        // For now: stub
        if size == 0 {
            return Err(RumpError::Inval);
        }
        Ok(0xDEAD_0000 + size as u64) // placeholder
    }

    /// kmem_free — free kernel memory
    pub fn kmem_free(&self, _addr: u64, _size: usize) {
        // In real impl: dealloc
    }

    // ── Clock / timing hypercalls ───────────────────────────────

    /// Get monotonic tick
    pub fn clock_gettime(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    /// Delay (busy-wait, in microseconds)
    pub fn delay(&self, _usec: u32) {
        // In real impl: spin loop with TSC
        for _ in 0..(_usec as u64 * 100) {
            core::hint::spin_loop();
        }
    }

    // ── Diagnostics ─────────────────────────────────────────────

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    pub fn mapped_regions(&self) -> usize {
        self.space_handles.len()
    }

    pub fn dma_buffer_count(&self) -> usize {
        self.dma_buffers.len()
    }

    pub fn irq_count(&self) -> usize {
        self.irq_handlers.len()
    }

    /// Cleanup all resources (called on driver detach)
    pub fn teardown(&mut self) {
        self.space_handles.clear();
        self.dma_buffers.clear();
        self.irq_handlers.clear();
    }
}

// ── Pre-seeded Rump Drivers ─────────────────────────────────────────

/// Create driver descriptors for well-known NetBSD drivers that
/// could be loaded via rump. These are stubs for demonstration —
/// real drivers would be compiled from NetBSD source against this shim.
pub fn seed_rump_drivers() -> Vec<DriverInfo> {
    alloc::vec![
        DriverInfo {
            name: "wm".into(),            // Intel e1000 (NetBSD name)
            version: "netbsd-10".into(),
            origin: DriverOrigin::Rump,
            bus_type: BusType::Pci,
            pci_ids: alloc::vec![
                PciId { vendor: 0x8086, device: 0x100E }, // 82540EM
                PciId { vendor: 0x8086, device: 0x100F }, // 82545EM
                PciId { vendor: 0x8086, device: 0x10D3 }, // 82574L
            ],
            state: DriverState::Registered,
            bound_device: None,
            description: "Intel PRO/1000 Ethernet (NetBSD wm)".into(),
        },
        DriverInfo {
            name: "mskc".into(),           // Marvell Yukon 2
            version: "netbsd-10".into(),
            origin: DriverOrigin::Rump,
            bus_type: BusType::Pci,
            pci_ids: alloc::vec![
                PciId { vendor: 0x11AB, device: 0x4320 },
                PciId { vendor: 0x11AB, device: 0x4380 },
            ],
            state: DriverState::Registered,
            bound_device: None,
            description: "Marvell Yukon 2 Ethernet (NetBSD mskc)".into(),
        },
        DriverInfo {
            name: "ahcisata".into(),       // AHCI SATA
            version: "netbsd-10".into(),
            origin: DriverOrigin::Rump,
            bus_type: BusType::Pci,
            pci_ids: alloc::vec![
                PciId { vendor: 0x8086, device: 0x2922 }, // ICH9
                PciId { vendor: 0x8086, device: 0x2829 }, // ICH8M
                PciId { vendor: 0x8086, device: 0x3A22 }, // ICH10
            ],
            state: DriverState::Registered,
            bound_device: None,
            description: "AHCI SATA controller (NetBSD ahcisata)".into(),
        },
        DriverInfo {
            name: "vioif".into(),          // VirtIO network
            version: "netbsd-10".into(),
            origin: DriverOrigin::Rump,
            bus_type: BusType::Pci,
            pci_ids: alloc::vec![
                PciId { vendor: 0x1AF4, device: 0x1000 }, // virtio-net (legacy)
                PciId { vendor: 0x1AF4, device: 0x1041 }, // virtio-net (modern)
            ],
            state: DriverState::Registered,
            bound_device: None,
            description: "VirtIO Network (NetBSD vioif)".into(),
        },
    ]
}
