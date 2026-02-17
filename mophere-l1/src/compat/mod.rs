//! compat — Foreign Driver Compatibility Layers
//!
//! Provides shims for running NetBSD (Rump Kernel) and Linux (DDE)
//! device drivers as Mophere L1 services. Drivers compile against
//! the shim API instead of their native kernel; the shim translates
//! to Mophere primitives (IOMMU, phered, IPC).
//!
//! Architecture:
//!   Driver source → compiles against shim types →
//!   shim routes calls → IOMMU (DMA), phered (IRQ), MMIO segments.

pub mod rump;
pub mod dde;

use alloc::string::String;
use alloc::vec::Vec;
use alloc::collections::BTreeMap;
use mophere_core::memory::DeviceId;

// ── Bus Abstraction ─────────────────────────────────────────────────

/// Bus types supported by the driver framework
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusType {
    /// PCI / PCIe
    Pci,
    /// USB (future)
    Usb,
    /// Platform / SoC (memory-mapped, no bus enumeration)
    Platform,
    /// Virtual (software-only drivers)
    Virtual,
}

/// PCI address (bus/device/function)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PciAddress {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl PciAddress {
    pub fn new(bus: u8, device: u8, function: u8) -> Self {
        Self { bus, device, function }
    }

    /// BDF encoded as u32 for DeviceId
    pub fn to_device_id(self) -> DeviceId {
        ((self.bus as u32) << 8) | ((self.device as u32) << 3) | (self.function as u32)
    }
}

/// PCI vendor/device ID pair for driver matching
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciId {
    pub vendor: u16,
    pub device: u16,
}

/// A discovered device on a bus
#[derive(Debug, Clone)]
pub struct BusDevice {
    pub device_id: DeviceId,
    pub bus_type: BusType,
    /// PCI address (if bus_type == Pci)
    pub pci_addr: Option<PciAddress>,
    /// PCI vendor/device (if bus_type == Pci)
    pub pci_id: Option<PciId>,
    /// BAR (Base Address Register) regions for MMIO
    pub bars: Vec<BarRegion>,
    /// Assigned IRQ line (if any)
    pub irq: Option<u8>,
    /// Human-readable name
    pub name: String,
}

/// Base Address Register — MMIO region
#[derive(Debug, Clone, Copy)]
pub struct BarRegion {
    pub index: u8,
    pub phys_addr: u64,
    pub size: usize,
    pub is_io: bool, // true = I/O port, false = MMIO
}

// ── Driver Descriptor ───────────────────────────────────────────────

/// Origin of the driver (which compat layer)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverOrigin {
    /// Native Mophere driver
    Native,
    /// NetBSD Rump Kernel component
    Rump,
    /// Linux DDE driver
    LinuxDde,
}

/// Driver lifecycle state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverState {
    /// Registered but not bound to a device
    Registered,
    /// Bound to a device, initializing
    Bound,
    /// Running and servicing requests
    Running,
    /// Suspended (power management)
    Suspended,
    /// Error state
    Error,
    /// Unloaded
    Unloaded,
}

/// Describes a loaded driver
#[derive(Debug, Clone)]
pub struct DriverInfo {
    /// Unique driver name (e.g. "e1000", "ahci", "virtio-blk")
    pub name: String,
    /// Version string
    pub version: String,
    /// Which compat layer
    pub origin: DriverOrigin,
    /// Bus type this driver handles
    pub bus_type: BusType,
    /// PCI IDs this driver can bind to
    pub pci_ids: Vec<PciId>,
    /// Current state
    pub state: DriverState,
    /// Device this driver is bound to (if any)
    pub bound_device: Option<DeviceId>,
    /// Description
    pub description: String,
}

// ── Driver Manager ──────────────────────────────────────────────────

/// Driver ID (index into driver table)
pub type DriverId = u64;

/// Errors from driver operations
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverError {
    NotFound,
    AlreadyRegistered,
    AlreadyBound,
    NotBound,
    DeviceNotFound,
    NoMatchingDriver,
    InvalidState,
    InitFailed(String),
}

/// Central driver manager — tracks all loaded drivers and discovered devices.
///
/// In a real implementation, this would enumerate PCI buses and match
/// devices to drivers. For MVP, devices and drivers are registered
/// manually (or pre-seeded at boot).
pub struct DriverManager {
    /// Registered drivers
    drivers: BTreeMap<DriverId, DriverInfo>,
    /// Discovered bus devices
    devices: BTreeMap<DeviceId, BusDevice>,
    /// Next driver ID
    next_id: DriverId,
}

impl DriverManager {
    pub fn new() -> Self {
        Self {
            drivers: BTreeMap::new(),
            devices: BTreeMap::new(),
            next_id: 1,
        }
    }

    /// Register a new driver
    pub fn register_driver(&mut self, info: DriverInfo) -> Result<DriverId, DriverError> {
        // Check for duplicate name
        for existing in self.drivers.values() {
            if existing.name == info.name {
                return Err(DriverError::AlreadyRegistered);
            }
        }

        let id = self.next_id;
        self.next_id += 1;
        self.drivers.insert(id, info);
        Ok(id)
    }

    /// Unregister a driver
    pub fn unregister_driver(&mut self, id: DriverId) -> Result<(), DriverError> {
        let driver = self.drivers.get(&id).ok_or(DriverError::NotFound)?;
        if driver.state == DriverState::Running || driver.state == DriverState::Bound {
            return Err(DriverError::InvalidState);
        }
        self.drivers.remove(&id);
        Ok(())
    }

    /// Add a discovered device
    pub fn add_device(&mut self, device: BusDevice) {
        self.devices.insert(device.device_id, device);
    }

    /// Try to find a driver for a device (PCI ID matching)
    pub fn find_driver_for_device(&self, device_id: DeviceId) -> Option<DriverId> {
        let device = self.devices.get(&device_id)?;
        let pci_id = device.pci_id?;

        for (&id, driver) in &self.drivers {
            if driver.bus_type == device.bus_type
                && driver.pci_ids.contains(&pci_id)
                && driver.state == DriverState::Registered
            {
                return Some(id);
            }
        }
        None
    }

    /// Bind a driver to a device
    pub fn bind_driver(&mut self, driver_id: DriverId, device_id: DeviceId) -> Result<(), DriverError> {
        if !self.devices.contains_key(&device_id) {
            return Err(DriverError::DeviceNotFound);
        }

        let driver = self.drivers.get_mut(&driver_id).ok_or(DriverError::NotFound)?;
        if driver.state != DriverState::Registered {
            return Err(DriverError::InvalidState);
        }
        if driver.bound_device.is_some() {
            return Err(DriverError::AlreadyBound);
        }

        driver.bound_device = Some(device_id);
        driver.state = DriverState::Bound;
        Ok(())
    }

    /// Start a bound driver
    pub fn start_driver(&mut self, id: DriverId) -> Result<(), DriverError> {
        let driver = self.drivers.get_mut(&id).ok_or(DriverError::NotFound)?;
        if driver.state != DriverState::Bound {
            return Err(DriverError::InvalidState);
        }
        driver.state = DriverState::Running;
        Ok(())
    }

    /// Stop a running driver
    pub fn stop_driver(&mut self, id: DriverId) -> Result<(), DriverError> {
        let driver = self.drivers.get_mut(&id).ok_or(DriverError::NotFound)?;
        if driver.state != DriverState::Running {
            return Err(DriverError::InvalidState);
        }
        driver.state = DriverState::Bound;
        Ok(())
    }

    /// Unbind a driver from its device
    pub fn unbind_driver(&mut self, id: DriverId) -> Result<(), DriverError> {
        let driver = self.drivers.get_mut(&id).ok_or(DriverError::NotFound)?;
        if driver.state == DriverState::Running {
            return Err(DriverError::InvalidState);
        }
        driver.bound_device = None;
        driver.state = DriverState::Registered;
        Ok(())
    }

    /// List all drivers
    pub fn list_drivers(&self) -> Vec<(DriverId, &DriverInfo)> {
        self.drivers.iter().map(|(&id, info)| (id, info)).collect()
    }

    /// List all devices
    pub fn list_devices(&self) -> Vec<&BusDevice> {
        self.devices.values().collect()
    }

    /// Get driver info
    pub fn get_driver(&self, id: DriverId) -> Option<&DriverInfo> {
        self.drivers.get(&id)
    }

    /// Get device info
    pub fn get_device(&self, id: DeviceId) -> Option<&BusDevice> {
        self.devices.get(&id)
    }

    /// Pre-seed well-known virtual devices (for QEMU/testing)
    pub fn seed_qemu_devices(&mut self) {
        // QEMU VGA (virtio-vga or stdvga)
        self.add_device(BusDevice {
            device_id: PciAddress::new(0, 1, 0).to_device_id(),
            bus_type: BusType::Pci,
            pci_addr: Some(PciAddress::new(0, 1, 0)),
            pci_id: Some(PciId { vendor: 0x1234, device: 0x1111 }), // QEMU stdvga
            bars: Vec::new(),
            irq: None,
            name: "QEMU Standard VGA".into(),
        });

        // QEMU AHCI (ICH9)
        self.add_device(BusDevice {
            device_id: PciAddress::new(0, 0x1F, 2).to_device_id(),
            bus_type: BusType::Pci,
            pci_addr: Some(PciAddress::new(0, 0x1F, 2)),
            pci_id: Some(PciId { vendor: 0x8086, device: 0x2922 }), // ICH9 AHCI
            bars: Vec::new(),
            irq: Some(11),
            name: "Intel ICH9 AHCI".into(),
        });

        // QEMU virtio-net (if present)
        self.add_device(BusDevice {
            device_id: PciAddress::new(0, 3, 0).to_device_id(),
            bus_type: BusType::Pci,
            pci_addr: Some(PciAddress::new(0, 3, 0)),
            pci_id: Some(PciId { vendor: 0x1AF4, device: 0x1000 }), // virtio-net
            bars: Vec::new(),
            irq: Some(10),
            name: "VirtIO Network".into(),
        });
    }
}
