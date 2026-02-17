//! UEFI Simple Network Protocol (SNP) wrapper
//!
//! Raw FFI bindings for UEFI SNP since uefi crate v0.24 doesn't expose it.
//! Implements mophere-l1's RawNetDevice trait over UEFI SNP.

use mophere_l1::services::netdev::RawNetDevice;
use uefi::prelude::*;
use core::ffi::c_void;

/// EFI_SIMPLE_NETWORK_PROTOCOL GUID
/// {A19832B9-AC25-11D3-9A2D-0090273FC14D}
const SNP_GUID: uefi::Guid = uefi::Guid::from_bytes([
    0xB9, 0x32, 0x98, 0xA1,
    0x25, 0xAC,
    0xD3, 0x11,
    0x9A, 0x2D, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D,
]);

/// EFI_LOCATE_PROTOCOL boot service index in the boot services table
/// We use raw system table access to call HandleProtocol

/// SNP state enum matching UEFI spec
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum SnpState {
    Stopped = 0,
    Started = 1,
    Initialized = 2,
}

/// MAC address (6 bytes padded to 32)
#[repr(C)]
#[derive(Clone, Copy)]
struct MacAddress {
    addr: [u8; 32],
}

/// EFI_SIMPLE_NETWORK_MODE
#[repr(C)]
struct SnpMode {
    state: SnpState,
    hw_address_size: u32,
    media_header_size: u32,
    max_packet_size: u32,
    nv_ram_size: u32,
    nv_ram_access_size: u32,
    receive_filter_mask: u32,
    receive_filter_setting: u32,
    max_mcast_filter_count: u32,
    mcast_filter_count: u32,
    mcast_filter: [MacAddress; 16],
    current_address: MacAddress,
    broadcast_address: MacAddress,
    permanent_address: MacAddress,
    if_type: u8,
    mac_address_changeable: bool,
    multiple_tx_supported: bool,
    media_present_supported: bool,
    media_present: bool,
}

/// Raw SNP protocol function table
#[repr(C)]
struct SimpleNetworkProtocol {
    revision: u64,
    start: unsafe extern "efiapi" fn(this: *mut SimpleNetworkProtocol) -> usize,
    stop: unsafe extern "efiapi" fn(this: *mut SimpleNetworkProtocol) -> usize,
    initialize: unsafe extern "efiapi" fn(
        this: *mut SimpleNetworkProtocol,
        extra_rx_buf: usize,
        extra_tx_buf: usize,
    ) -> usize,
    reset: unsafe extern "efiapi" fn(this: *mut SimpleNetworkProtocol, extended: bool) -> usize,
    shutdown: unsafe extern "efiapi" fn(this: *mut SimpleNetworkProtocol) -> usize,
    receive_filters: unsafe extern "efiapi" fn(
        this: *mut SimpleNetworkProtocol,
        enable: u32, disable: u32, reset_mcast: bool,
        mcast_count: usize, mcast_filter: *const MacAddress,
    ) -> usize,
    station_address: unsafe extern "efiapi" fn(
        this: *mut SimpleNetworkProtocol,
        reset: bool, new_addr: *const MacAddress,
    ) -> usize,
    statistics: *const c_void,
    mcast_ip_to_mac: *const c_void,
    nv_data: *const c_void,
    get_status: unsafe extern "efiapi" fn(
        this: *mut SimpleNetworkProtocol,
        interrupt_status: *mut u32,
        tx_buf: *mut *mut c_void,
    ) -> usize,
    transmit: unsafe extern "efiapi" fn(
        this: *mut SimpleNetworkProtocol,
        header_size: usize,
        buffer_size: usize,
        buffer: *const c_void,
        src_addr: *const MacAddress,
        dest_addr: *const MacAddress,
        protocol: *const u16,
    ) -> usize,
    receive: unsafe extern "efiapi" fn(
        this: *mut SimpleNetworkProtocol,
        header_size: *mut usize,
        buffer_size: *mut usize,
        buffer: *mut c_void,
        src_addr: *mut MacAddress,
        dest_addr: *mut MacAddress,
        protocol: *mut u16,
    ) -> usize,
    wait_for_packet: *const c_void,
    mode: *const SnpMode,
}

const EFI_SUCCESS: usize = 0;

/// UEFI SNP device wrapper implementing RawNetDevice
pub struct UefiSnpDevice {
    snp: *mut SimpleNetworkProtocol,
    mac: [u8; 6],
    initialized: bool,
}

impl UefiSnpDevice {
    /// Try to locate and initialize the SNP protocol via raw boot services.
    /// `system_table_ptr` is the raw pointer to the UEFI system table.
    pub fn new(system_table_ptr: *const c_void) -> Option<Self> {
        unsafe {
            // Raw EFI_SYSTEM_TABLE layout (offsets for x86_64):
            // +0x60: BootServices pointer
            let st = system_table_ptr as *const u8;
            let bs_ptr = core::ptr::read_unaligned(st.add(0x60) as *const *const u8);

            // EFI_BOOT_SERVICES.LocateProtocol is at offset 0x140
            // But we need LocateHandleBuffer at offset 0x188 to find SNP handles
            // Actually, let's use LocateProtocol (simpler — returns first match)
            // LocateProtocol(Protocol, Registration, Interface) at offset 0x140
            type LocateProtocolFn = unsafe extern "efiapi" fn(
                protocol: *const uefi::Guid,
                registration: *const c_void,
                interface: *mut *mut c_void,
            ) -> usize;

            let locate_protocol: LocateProtocolFn =
                core::mem::transmute(core::ptr::read_unaligned(bs_ptr.add(0x140) as *const usize));

            let mut interface: *mut c_void = core::ptr::null_mut();
            let status = locate_protocol(
                &SNP_GUID as *const uefi::Guid,
                core::ptr::null(),
                &mut interface,
            );

            if status != EFI_SUCCESS || interface.is_null() {
                log::info!("SNP: no network device found (status=0x{:x})", status);
                return None;
            }

            let snp = interface as *mut SimpleNetworkProtocol;
            let mut dev = Self {
                snp,
                mac: [0u8; 6],
                initialized: false,
            };

            let snp_ref = &*snp;
            let mode = &*snp_ref.mode;

            // If stopped, start it
            if mode.state == SnpState::Stopped {
                let s = (snp_ref.start)(snp);
                if s != EFI_SUCCESS {
                    log::warn!("SNP start failed: 0x{:x}", s);
                    return None;
                }
            }

            // If started but not initialized, initialize it
            let mode = &*snp_ref.mode;
            if mode.state == SnpState::Started {
                let s = (snp_ref.initialize)(snp, 0, 0);
                if s != EFI_SUCCESS {
                    log::warn!("SNP initialize failed: 0x{:x}", s);
                    return None;
                }
            }

            // Enable unicast + broadcast receive filters
            let _ = (snp_ref.receive_filters)(snp, 0x01 | 0x02, 0, false, 0, core::ptr::null());

            // Read MAC address
            let mode = &*snp_ref.mode;
            dev.mac.copy_from_slice(&mode.current_address.addr[..6]);
            dev.initialized = true;

            log::info!("SNP: initialized, MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                dev.mac[0], dev.mac[1], dev.mac[2], dev.mac[3], dev.mac[4], dev.mac[5]);

            Some(dev)
        }
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized
    }
}

impl RawNetDevice for UefiSnpDevice {
    fn mac_address(&self) -> [u8; 6] {
        self.mac
    }

    fn transmit(&mut self, packet: &[u8]) -> bool {
        if !self.initialized || packet.len() < 14 {
            return false;
        }
        unsafe {
            let snp = &*self.snp;
            let status = (snp.transmit)(
                self.snp,
                0, // header_size=0: frame already includes Ethernet header
                packet.len(),
                packet.as_ptr() as *const c_void,
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null(),
            );

            if status == EFI_SUCCESS {
                // Poll for transmit completion
                for _ in 0..1000 {
                    let mut tx_buf: *mut c_void = core::ptr::null_mut();
                    let mut irq_status: u32 = 0;
                    let _ = (snp.get_status)(self.snp, &mut irq_status, &mut tx_buf);
                    if !tx_buf.is_null() {
                        return true;
                    }
                }
                true
            } else {
                false
            }
        }
    }

    fn receive(&mut self, buf: &mut [u8]) -> Option<usize> {
        if !self.initialized {
            return None;
        }
        unsafe {
            let snp = &*self.snp;
            let mut header_size: usize = 0;
            let mut buf_size: usize = buf.len();
            let mut src_addr = MacAddress { addr: [0; 32] };
            let mut dst_addr = MacAddress { addr: [0; 32] };
            let mut protocol: u16 = 0;

            let status = (snp.receive)(
                self.snp,
                &mut header_size,
                &mut buf_size,
                buf.as_mut_ptr() as *mut c_void,
                &mut src_addr,
                &mut dst_addr,
                &mut protocol,
            );

            if status == EFI_SUCCESS {
                Some(buf_size)
            } else {
                None
            }
        }
    }

    fn mtu(&self) -> usize {
        1514
    }
}
