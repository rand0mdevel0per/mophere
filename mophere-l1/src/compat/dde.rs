//! dde.rs — Linux DDE (Device Driver Environment) Compatibility Shim
//!
//! Provides Linux kernel API stubs so that Linux device drivers can be
//! compiled against this shim and run as Mophere L1 services.
//!
//! Based on the L4/TU Dresden DDE architecture:
//!   Linux driver source → compiled against this shim →
//!   shim translates kernel APIs → Mophere L0/L1 primitives.
//!
//! Shimmed subsystems:
//!   Memory:  kmalloc/kfree/vmalloc/vfree → alloc
//!   Locking: spinlock_t/mutex → spin crate
//!   PCI:     pci_register_driver → bus enumeration
//!   DMA:     dma_alloc_coherent → IOMMU
//!   IRQ:     request_irq/free_irq → phered
//!   I/O:     ioread32/iowrite32 → MMIO segments
//!   Timer:   jiffies/msleep → tick counter

use alloc::string::String;
use alloc::vec::Vec;
use alloc::collections::BTreeMap;
use mophere_core::memory::DeviceId;
use super::{DriverOrigin, DriverInfo, DriverState, BusType, PciId};

// ── Linux-compatible Types ──────────────────────────────────────────

/// GFP flags (memory allocation flags)
#[derive(Debug, Clone, Copy)]
pub struct GfpFlags(pub u32);

impl GfpFlags {
    pub const GFP_KERNEL: Self = Self(0x0001);
    pub const GFP_ATOMIC: Self = Self(0x0002);
    pub const GFP_DMA: Self = Self(0x0004);
    pub const GFP_DMA32: Self = Self(0x0008);
    pub const GFP_ZERO: Self = Self(0x0100);
}

/// Minimal struct resource (Linux-style MMIO/IO resource)
#[derive(Debug, Clone)]
pub struct Resource {
    pub start: u64,
    pub end: u64,
    pub flags: u32,
    pub name: String,
}

impl Resource {
    pub const IORESOURCE_MEM: u32 = 0x0200;
    pub const IORESOURCE_IO: u32  = 0x0100;
    pub const IORESOURCE_IRQ: u32 = 0x0400;

    pub fn size(&self) -> u64 {
        self.end - self.start + 1
    }
}

/// struct pci_device_id — PCI device match entry
#[derive(Debug, Clone)]
pub struct PciDeviceId {
    pub vendor: u16,
    pub device: u16,
    pub subvendor: u16,
    pub subdevice: u16,
    pub class: u32,
    pub class_mask: u32,
}

impl PciDeviceId {
    pub fn new(vendor: u16, device: u16) -> Self {
        Self {
            vendor,
            device,
            subvendor: 0xFFFF, // PCI_ANY_ID
            subdevice: 0xFFFF,
            class: 0,
            class_mask: 0,
        }
    }
}

/// struct pci_dev — simplified Linux PCI device
#[derive(Debug, Clone)]
pub struct PciDev {
    pub vendor: u16,
    pub device: u16,
    pub devfn: u8,
    pub bus_number: u8,
    pub irq: u8,
    pub device_id: DeviceId,
    pub resources: Vec<Resource>,
    pub name: String,
    /// Driver-private data pointer (opaque)
    pub driver_data: u64,
}

/// DMA address type (Linux dma_addr_t)
pub type DmaAddrT = u64;

/// A DMA-coherent allocation
#[derive(Debug, Clone)]
pub struct DmaCoherentAlloc {
    pub cpu_addr: u64,
    pub dma_addr: DmaAddrT,
    pub size: usize,
    pub device_id: DeviceId,
}

/// IRQ handler entry
#[derive(Debug, Clone)]
pub struct IrqEntry {
    pub irq: u32,
    pub device_id: DeviceId,
    pub name: String,
    pub flags: u32,
}

impl IrqEntry {
    pub const IRQF_SHARED: u32 = 0x0080;
}

/// Linux errno-style error codes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxError {
    None,
    Nomem,   // -ENOMEM
    Busy,    // -EBUSY
    Inval,   // -EINVAL
    Nodev,   // -ENODEV
    Noent,   // -ENOENT
    Io,      // -EIO
    Again,   // -EAGAIN
    Perm,    // -EPERM
    Fault,   // -EFAULT
}

// ── DDE Runtime Environment ─────────────────────────────────────────

/// The Linux DDE runtime for a single driver instance.
///
/// Provides the Linux kernel API shim. All allocations, MMIO mappings,
/// DMA buffers, and IRQ registrations are tracked for cleanup.
pub struct DdeEnvironment {
    /// Driver name
    name: String,
    /// Associated PCI device (if any)
    pci_dev: Option<PciDev>,
    /// Tracked kernel memory allocations (addr → size)
    kmalloc_tracker: BTreeMap<u64, usize>,
    /// I/O memory mappings (phys → virt)
    iomap: BTreeMap<u64, u64>,
    /// DMA coherent allocations
    dma_allocs: Vec<DmaCoherentAlloc>,
    /// Registered IRQ handlers
    irq_handlers: Vec<IrqEntry>,
    /// Simulated jiffies counter
    jiffies: u64,
    /// Next kmalloc address (stub)
    next_kmalloc_addr: u64,
}

impl DdeEnvironment {
    pub fn new(name: String) -> Self {
        Self {
            name,
            pci_dev: None,
            kmalloc_tracker: BTreeMap::new(),
            iomap: BTreeMap::new(),
            dma_allocs: Vec::new(),
            irq_handlers: Vec::new(),
            jiffies: 0,
            next_kmalloc_addr: 0xC000_0000,
        }
    }

    /// Attach a PCI device to this driver environment
    pub fn attach_pci_device(&mut self, dev: PciDev) {
        self.pci_dev = Some(dev);
    }

    // ── Memory allocation (kmalloc/kfree) ───────────────────────

    /// kmalloc — allocate kernel memory
    pub fn kmalloc(&mut self, size: usize, _flags: GfpFlags) -> Result<u64, LinuxError> {
        if size == 0 {
            return Err(LinuxError::Inval);
        }

        // In real impl: use alloc::alloc::alloc with layout
        let addr = self.next_kmalloc_addr;
        self.next_kmalloc_addr += ((size + 15) & !15) as u64; // 16-byte aligned
        self.kmalloc_tracker.insert(addr, size);
        Ok(addr)
    }

    /// kfree — free kernel memory
    pub fn kfree(&mut self, addr: u64) {
        self.kmalloc_tracker.remove(&addr);
    }

    /// kzalloc — allocate zeroed kernel memory
    pub fn kzalloc(&mut self, size: usize, flags: GfpFlags) -> Result<u64, LinuxError> {
        self.kmalloc(size, GfpFlags(flags.0 | GfpFlags::GFP_ZERO.0))
    }

    /// vmalloc — allocate virtually contiguous memory
    pub fn vmalloc(&mut self, size: usize) -> Result<u64, LinuxError> {
        self.kmalloc(size, GfpFlags::GFP_KERNEL)
    }

    /// vfree — free vmalloc memory
    pub fn vfree(&mut self, addr: u64) {
        self.kfree(addr);
    }

    // ── I/O memory mapping (ioremap) ────────────────────────────

    /// ioremap — map device physical memory into kernel virtual space
    pub fn ioremap(&mut self, phys_addr: u64, size: usize) -> Result<u64, LinuxError> {
        if size == 0 {
            return Err(LinuxError::Inval);
        }

        // In real impl: create MMIO MemorySegment via IOMMU
        // For now: identity-map (phys == virt in UEFI)
        let virt = phys_addr; // identity mapping stub
        self.iomap.insert(phys_addr, virt);
        Ok(virt)
    }

    /// iounmap — unmap device memory
    pub fn iounmap(&mut self, virt_addr: u64) {
        self.iomap.retain(|_, v| *v != virt_addr);
    }

    /// ioread32 — read 32-bit from I/O memory
    pub fn ioread32(&self, addr: u64) -> u32 {
        // In real impl: volatile read from MMIO
        // Stub: requires actual hardware access
        let _ = addr;
        0
    }

    /// iowrite32 — write 32-bit to I/O memory
    pub fn iowrite32(&self, value: u32, addr: u64) {
        // In real impl: volatile write to MMIO
        let _ = (value, addr);
    }

    /// ioread8 / iowrite8
    pub fn ioread8(&self, addr: u64) -> u8 {
        let _ = addr;
        0
    }

    pub fn iowrite8(&self, value: u8, addr: u64) {
        let _ = (value, addr);
    }

    // ── DMA (dma_alloc_coherent) ────────────────────────────────

    /// dma_alloc_coherent — allocate DMA-coherent buffer
    pub fn dma_alloc_coherent(
        &mut self,
        size: usize,
    ) -> Result<DmaCoherentAlloc, LinuxError> {
        let dev_id = self.pci_dev.as_ref()
            .map(|d| d.device_id)
            .unwrap_or(0);

        if size == 0 {
            return Err(LinuxError::Inval);
        }

        // In real impl: allocate page-aligned physically contiguous memory,
        // register with IOMMU for the device
        let alloc = DmaCoherentAlloc {
            cpu_addr: 0x5000_0000 + (self.dma_allocs.len() as u64 * 0x10000),
            dma_addr: 0x5000_0000 + (self.dma_allocs.len() as u64 * 0x10000),
            size,
            device_id: dev_id,
        };
        self.dma_allocs.push(alloc.clone());
        Ok(alloc)
    }

    /// dma_free_coherent — free DMA-coherent buffer
    pub fn dma_free_coherent(&mut self, dma_addr: DmaAddrT) {
        self.dma_allocs.retain(|a| a.dma_addr != dma_addr);
    }

    // ── IRQ (request_irq / free_irq) ────────────────────────────

    /// request_irq — register an interrupt handler
    pub fn request_irq(
        &mut self,
        irq: u32,
        flags: u32,
        name: &str,
    ) -> Result<(), LinuxError> {
        let dev_id = self.pci_dev.as_ref()
            .map(|d| d.device_id)
            .unwrap_or(0);

        // In real impl: register via phered IRQ capability
        self.irq_handlers.push(IrqEntry {
            irq,
            device_id: dev_id,
            name: String::from(name),
            flags,
        });
        Ok(())
    }

    /// free_irq — unregister interrupt handler
    pub fn free_irq(&mut self, irq: u32) {
        self.irq_handlers.retain(|h| h.irq != irq);
    }

    // ── PCI helpers ─────────────────────────────────────────────

    /// pci_resource_start — get BAR start address
    pub fn pci_resource_start(&self, bar: usize) -> Option<u64> {
        self.pci_dev.as_ref()
            .and_then(|d| d.resources.get(bar))
            .map(|r| r.start)
    }

    /// pci_resource_len — get BAR size
    pub fn pci_resource_len(&self, bar: usize) -> Option<u64> {
        self.pci_dev.as_ref()
            .and_then(|d| d.resources.get(bar))
            .map(|r| r.size())
    }

    /// pci_set_drvdata / pci_get_drvdata
    pub fn pci_set_drvdata(&mut self, data: u64) {
        if let Some(dev) = self.pci_dev.as_mut() {
            dev.driver_data = data;
        }
    }

    pub fn pci_get_drvdata(&self) -> u64 {
        self.pci_dev.as_ref().map(|d| d.driver_data).unwrap_or(0)
    }

    // ── Timer / scheduling ──────────────────────────────────────

    /// jiffies — monotonic tick counter
    pub fn jiffies(&mut self) -> u64 {
        self.jiffies += 1;
        self.jiffies
    }

    /// msleep — sleep for milliseconds (busy-wait in no_std)
    pub fn msleep(&self, _ms: u32) {
        for _ in 0..(_ms as u64 * 1000) {
            core::hint::spin_loop();
        }
    }

    /// udelay — microsecond delay
    pub fn udelay(&self, _us: u32) {
        for _ in 0..(_us as u64 * 100) {
            core::hint::spin_loop();
        }
    }

    // ── Diagnostics ─────────────────────────────────────────────

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn kmalloc_count(&self) -> usize {
        self.kmalloc_tracker.len()
    }

    pub fn kmalloc_bytes(&self) -> usize {
        self.kmalloc_tracker.values().sum()
    }

    pub fn iomap_count(&self) -> usize {
        self.iomap.len()
    }

    pub fn dma_alloc_count(&self) -> usize {
        self.dma_allocs.len()
    }

    pub fn irq_count(&self) -> usize {
        self.irq_handlers.len()
    }

    pub fn pci_device(&self) -> Option<&PciDev> {
        self.pci_dev.as_ref()
    }

    /// Cleanup all resources (called on driver removal)
    pub fn teardown(&mut self) {
        self.kmalloc_tracker.clear();
        self.iomap.clear();
        self.dma_allocs.clear();
        self.irq_handlers.clear();
        self.pci_dev = None;
    }
}

// ── Pre-seeded Linux DDE Drivers ────────────────────────────────────

/// Create driver descriptors for well-known Linux drivers.
/// These represent what could be loaded from an Arch Linux package.
pub fn seed_dde_drivers() -> Vec<DriverInfo> {
    alloc::vec![
        DriverInfo {
            name: "e1000".into(),
            version: "linux-6.x".into(),
            origin: DriverOrigin::LinuxDde,
            bus_type: BusType::Pci,
            pci_ids: alloc::vec![
                PciId { vendor: 0x8086, device: 0x100E }, // 82540EM
                PciId { vendor: 0x8086, device: 0x100F }, // 82545EM
                PciId { vendor: 0x8086, device: 0x10D3 }, // 82574L
                PciId { vendor: 0x8086, device: 0x153A }, // I217-LM
            ],
            state: DriverState::Registered,
            bound_device: None,
            description: "Intel PRO/1000 Ethernet (Linux e1000/e1000e)".into(),
        },
        DriverInfo {
            name: "ahci".into(),
            version: "linux-6.x".into(),
            origin: DriverOrigin::LinuxDde,
            bus_type: BusType::Pci,
            pci_ids: alloc::vec![
                PciId { vendor: 0x8086, device: 0x2922 }, // ICH9
                PciId { vendor: 0x8086, device: 0x2829 }, // ICH8M
                PciId { vendor: 0x8086, device: 0x3A22 }, // ICH10
                PciId { vendor: 0x1022, device: 0x7901 }, // AMD
            ],
            state: DriverState::Registered,
            bound_device: None,
            description: "AHCI SATA controller (Linux libahci)".into(),
        },
        DriverInfo {
            name: "virtio_net".into(),
            version: "linux-6.x".into(),
            origin: DriverOrigin::LinuxDde,
            bus_type: BusType::Pci,
            pci_ids: alloc::vec![
                PciId { vendor: 0x1AF4, device: 0x1000 },
                PciId { vendor: 0x1AF4, device: 0x1041 },
            ],
            state: DriverState::Registered,
            bound_device: None,
            description: "VirtIO Network (Linux virtio-net)".into(),
        },
        DriverInfo {
            name: "virtio_blk".into(),
            version: "linux-6.x".into(),
            origin: DriverOrigin::LinuxDde,
            bus_type: BusType::Pci,
            pci_ids: alloc::vec![
                PciId { vendor: 0x1AF4, device: 0x1001 },
                PciId { vendor: 0x1AF4, device: 0x1042 },
            ],
            state: DriverState::Registered,
            bound_device: None,
            description: "VirtIO Block (Linux virtio-blk)".into(),
        },
        DriverInfo {
            name: "nvme".into(),
            version: "linux-6.x".into(),
            origin: DriverOrigin::LinuxDde,
            bus_type: BusType::Pci,
            pci_ids: alloc::vec![
                PciId { vendor: 0x144D, device: 0xA808 }, // Samsung
                PciId { vendor: 0x1E0F, device: 0x0001 }, // KIOXIA
            ],
            state: DriverState::Registered,
            bound_device: None,
            description: "NVMe SSD controller (Linux nvme)".into(),
        },
        DriverInfo {
            name: "xhci_hcd".into(),
            version: "linux-6.x".into(),
            origin: DriverOrigin::LinuxDde,
            bus_type: BusType::Pci,
            pci_ids: alloc::vec![
                PciId { vendor: 0x8086, device: 0x1E31 }, // Intel 7 Series
                PciId { vendor: 0x8086, device: 0xA12F }, // Intel 100 Series
                PciId { vendor: 0x1022, device: 0x149C }, // AMD
            ],
            state: DriverState::Registered,
            bound_device: None,
            description: "USB 3.0 xHCI Host Controller (Linux xhci-hcd)".into(),
        },
    ]
}
