//! AHCI (SATA) driver for QEMU q35 chipset.
//!
//! Probes PCI for AHCI controller, initializes HBA, and provides BlockDevice.

use super::block::{BlockDevice, BlockError};
use alloc::boxed::Box;
use alloc::vec;

// Minimal serial debug output
fn serial_debug(s: &str) {
    const COM1: u16 = 0x3F8;
    for b in s.bytes() {
        unsafe {
            loop {
                let status: u8;
                core::arch::asm!("in al, dx", in("dx") COM1 + 5, out("al") status);
                if status & 0x20 != 0 { break; }
            }
            core::arch::asm!("out dx, al", in("dx") COM1, in("al") b, options(nomem, nostack));
        }
    }
}
// PCI config space I/O ports
const PCI_CONFIG_ADDR: u16 = 0xCF8;
const PCI_CONFIG_DATA: u16 = 0xCFC;

// AHCI HBA register offsets
const HBA_CAP: usize = 0x00;
const HBA_GHC: usize = 0x04;
const HBA_PI: usize = 0x0C;
const HBA_PORT_BASE: usize = 0x100;
const HBA_PORT_SIZE: usize = 0x80;

// Port register offsets
const PORT_CLB: usize = 0x00;
const PORT_CLBU: usize = 0x04;
const PORT_FB: usize = 0x08;
const PORT_FBU: usize = 0x0C;
const PORT_IS: usize = 0x10;
const PORT_IE: usize = 0x14;
const PORT_CMD: usize = 0x18;
const PORT_TFD: usize = 0x20;
const PORT_SIG: usize = 0x24;
const PORT_SSTS: usize = 0x28;
const PORT_CI: usize = 0x38;

// Port CMD bits
const PORT_CMD_ST: u32 = 1 << 0;
const PORT_CMD_FRE: u32 = 1 << 4;
const PORT_CMD_FR: u32 = 1 << 14;
const PORT_CMD_CR: u32 = 1 << 15;

// ATA commands
const ATA_CMD_IDENTIFY: u8 = 0xEC;
const ATA_CMD_READ_DMA_EXT: u8 = 0x25;
const ATA_CMD_WRITE_DMA_EXT: u8 = 0x35;

// FIS types
const FIS_TYPE_REG_H2D: u8 = 0x27;

/// Read PCI config dword
unsafe fn pci_read(bus: u8, dev: u8, func: u8, off: u8) -> u32 {
    let addr: u32 = 0x8000_0000
        | ((bus as u32) << 16)
        | ((dev as u32) << 11)
        | ((func as u32) << 8)
        | ((off as u32) & 0xFC);
    core::arch::asm!("out dx, eax", in("dx") PCI_CONFIG_ADDR, in("eax") addr, options(nomem, nostack));
    let val: u32;
    core::arch::asm!("in eax, dx", in("dx") PCI_CONFIG_DATA, out("eax") val, options(nomem, nostack));
    val
}

/// Write PCI config dword
unsafe fn pci_write(bus: u8, dev: u8, func: u8, off: u8, val: u32) {
    let addr: u32 = 0x8000_0000
        | ((bus as u32) << 16)
        | ((dev as u32) << 11)
        | ((func as u32) << 8)
        | ((off as u32) & 0xFC);
    core::arch::asm!("out dx, eax", in("dx") PCI_CONFIG_ADDR, in("eax") addr, options(nomem, nostack));
    core::arch::asm!("out dx, eax", in("dx") PCI_CONFIG_DATA, in("eax") val, options(nomem, nostack));
}

/// Read MMIO u32
unsafe fn mmio_read(base: usize, off: usize) -> u32 {
    core::ptr::read_volatile((base + off) as *const u32)
}

/// Write MMIO u32
unsafe fn mmio_write(base: usize, off: usize, val: u32) {
    core::ptr::write_volatile((base + off) as *mut u32, val);
}

/// AHCI command list entry (32 bytes)
#[repr(C, packed)]
struct CmdHeader {
    flags: u16,    // CFL (bits 0-4), ATAPI, Write, Prefetch, etc.
    prdtl: u16,    // PRDT entry count
    prdbc: u32,    // bytes transferred
    ctba: u64,     // command table base address
    _rsv: [u32; 4],
}

/// PRDT entry (16 bytes)
#[repr(C, packed)]
struct PrdtEntry {
    dba: u64,      // data base address
    _rsv: u32,
    dbc: u32,      // byte count (bit 31 = interrupt on completion)
}

/// AHCI disk device
pub struct AhciDisk {
    abar: usize,       // HBA MMIO base
    port: usize,       // port MMIO base
    sector_cnt: u64,
    // DMA buffers (pinned allocations)
    clb: Box<[u8; 1024]>,   // command list (32 slots × 32 bytes)
    fb: Box<[u8; 256]>,     // received FIS
    ctab: Box<[u8; 256]>,   // command table (1 CFIS + 1 PRDT)
}

unsafe impl Send for AhciDisk {}

impl AhciDisk {
    /// Scan PCI for AHCI controller, init first SATA port with a device.
    pub fn probe() -> Option<Self> {
        unsafe { Self::probe_inner() }
    }

    unsafe fn probe_inner() -> Option<Self> {
        // Scan PCI bus 0 for class 01:06 (AHCI)
        let mut abar = 0usize;
        for dev in 0..32u8 {
            for func in 0..8u8 {
                let id = pci_read(0, dev, func, 0);
                if id == 0xFFFF_FFFF { continue; }
                let class = pci_read(0, dev, func, 8) >> 8;
                if (class & 0xFFFF00) == 0x010600 {
                    // Found AHCI controller — read BAR5
                    let bar5 = pci_read(0, dev, func, 0x24) as usize;
                    abar = bar5 & !0xF;
                    // Enable bus master + memory space
                    let cmd = pci_read(0, dev, func, 4);
                    pci_write(0, dev, func, 4, cmd | 0x06);
                    break;
                }
            }
            if abar != 0 { break; }
        }
        if abar == 0 { return None; }

        // Enable AHCI mode
        let ghc = mmio_read(abar, HBA_GHC);
        mmio_write(abar, HBA_GHC, ghc | (1 << 31));

        // Find first implemented port with a device
        let pi = mmio_read(abar, HBA_PI);
        for i in 0..32u32 {
            if pi & (1 << i) == 0 { continue; }
            let port = abar + HBA_PORT_BASE + (i as usize) * HBA_PORT_SIZE;
            let ssts = mmio_read(abar, HBA_PORT_BASE + (i as usize) * HBA_PORT_SIZE + 0x28);
            let det = ssts & 0xF;
            if det != 3 { continue; } // no device

            return Self::init_port(abar, i as usize);
        }
        None
    }

    unsafe fn init_port(abar: usize, port_num: usize) -> Option<Self> {
        let port = abar + HBA_PORT_BASE + port_num * HBA_PORT_SIZE;

        // Stop port
        let cmd = mmio_read(abar, port - abar + PORT_CMD);
        mmio_write(abar, port - abar + PORT_CMD, cmd & !(PORT_CMD_ST | PORT_CMD_FRE));
        // Wait for CR and FR to clear
        for _ in 0..100_000 {
            let c = mmio_read(abar, port - abar + PORT_CMD);
            if c & (PORT_CMD_CR | PORT_CMD_FR) == 0 { break; }
            core::hint::spin_loop();
        }

        // Allocate DMA buffers
        let clb = Box::new([0u8; 1024]);
        let fb = Box::new([0u8; 256]);
        let ctab = Box::new([0u8; 256]);

        let clb_phys = clb.as_ptr() as u64;
        let fb_phys = fb.as_ptr() as u64;

        // Set CLB and FB
        let poff = port - abar;
        mmio_write(abar, poff + PORT_CLB, clb_phys as u32);
        mmio_write(abar, poff + PORT_CLBU, (clb_phys >> 32) as u32);
        mmio_write(abar, poff + PORT_FB, fb_phys as u32);
        mmio_write(abar, poff + PORT_FBU, (fb_phys >> 32) as u32);

        // Clear pending interrupts
        mmio_write(abar, poff + PORT_IS, u32::MAX);

        // Start port
        let cmd = mmio_read(abar, poff + PORT_CMD);
        mmio_write(abar, poff + PORT_CMD, cmd | PORT_CMD_FRE | PORT_CMD_ST);

        let mut disk = Self { abar, port, sector_cnt: 0, clb, fb, ctab };

        // IDENTIFY to get sector count
        let mut identify_buf = vec![0u8; 512];
        disk.issue_ata_cmd(ATA_CMD_IDENTIFY, 0, 0, identify_buf.as_mut_ptr(), 512)?;

        // LBA48 sector count at words 100-103
        let p = identify_buf.as_ptr() as *const u16;
        let lo = *p.add(100) as u64 | ((*p.add(101) as u64) << 16);
        let hi = *p.add(102) as u64 | ((*p.add(103) as u64) << 16);
        disk.sector_cnt = lo | (hi << 32);

        Some(disk)
    }

    /// Issue a single ATA command using slot 0.
    unsafe fn issue_ata_cmd(
        &mut self, cmd: u8, lba: u64, count: u16, buf: *mut u8, byte_count: usize,
    ) -> Option<()> {
        serial_debug(&alloc::format!("[AHCI] cmd={:x} lba={} count={}\n", cmd, lba, count));
        let poff = self.port - self.abar;
        let ctab_phys = self.ctab.as_ptr() as u64;

        // Clear command table
        core::ptr::write_bytes(self.ctab.as_mut_ptr(), 0, 256);

        // Build command FIS (H2D) at ctab offset 0
        let cfis = self.ctab.as_mut_ptr();
        *cfis.add(0) = FIS_TYPE_REG_H2D;
        *cfis.add(1) = 0x80; // command bit
        *cfis.add(2) = cmd;
        *cfis.add(3) = 0;    // features
        *cfis.add(4) = lba as u8;
        *cfis.add(5) = (lba >> 8) as u8;
        *cfis.add(6) = (lba >> 16) as u8;
        *cfis.add(7) = 0x40; // LBA48 mode
        *cfis.add(8) = (lba >> 24) as u8;
        *cfis.add(9) = (lba >> 32) as u8;
        *cfis.add(10) = (lba >> 40) as u8;
        *cfis.add(12) = count as u8;
        *cfis.add(13) = (count >> 8) as u8;

        // Build PRDT entry at ctab offset 0x80
        let prdt = self.ctab.as_mut_ptr().add(0x80) as *mut PrdtEntry;
        (*prdt).dba = buf as u64;
        (*prdt).dbc = ((byte_count - 1) as u32) | (1 << 31); // IOC

        // Setup command header in slot 0
        let hdr = self.clb.as_mut_ptr() as *mut CmdHeader;
        let is_write = cmd == ATA_CMD_WRITE_DMA_EXT;
        (*hdr).flags = 5 | if is_write { 1 << 6 } else { 0 }; // CFL=5 dwords, W bit
        (*hdr).prdtl = 1;
        (*hdr).prdbc = 0;
        (*hdr).ctba = ctab_phys;

        // Clear port interrupt status and issue command
        mmio_write(self.abar, poff + PORT_IS, u32::MAX);
        mmio_write(self.abar, poff + PORT_CI, 1);

        // Poll for completion
        for _ in 0..10_000_000u32 {
            let ci = mmio_read(self.abar, poff + PORT_CI);
            if ci & 1 == 0 { return Some(()); }
            let tfd = mmio_read(self.abar, poff + PORT_TFD);
            if tfd & 1 != 0 {
                serial_debug(&alloc::format!("[AHCI] Error: TFD={:x}\n", tfd));
                return None;
            }
            core::hint::spin_loop();
        }
        serial_debug("[AHCI] Timeout\n");
        None // timeout
    }
}

impl BlockDevice for AhciDisk {
    fn read_sectors(&self, lba: u64, count: u32, buf: &mut [u8]) -> Result<(), BlockError> {
        let this = self as *const Self as *mut Self;
        unsafe {
            (*this).issue_ata_cmd(
                ATA_CMD_READ_DMA_EXT, lba, count as u16,
                buf.as_mut_ptr(), count as usize * 512,
            ).ok_or(BlockError::IoError)
        }
    }

    fn write_sectors(&self, lba: u64, count: u32, buf: &[u8]) -> Result<(), BlockError> {
        let this = self as *const Self as *mut Self;
        unsafe {
            (*this).issue_ata_cmd(
                ATA_CMD_WRITE_DMA_EXT, lba, count as u16,
                buf.as_ptr() as *mut u8, count as usize * 512,
            ).ok_or(BlockError::IoError)
        }
    }

    fn sector_count(&self) -> u64 {
        self.sector_cnt
    }
}
