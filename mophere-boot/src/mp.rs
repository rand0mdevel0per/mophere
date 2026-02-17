//! UEFI MP Services Protocol bindings for multi-core service execution.
//!
//! Uses EFI_MP_SERVICES_PROTOCOL to start Application Processors (APs).
//! Falls back to cooperative single-core if MP unavailable.

use core::ffi::c_void;

/// EFI_MP_SERVICES_PROTOCOL GUID
/// {3FDDA605-A76E-4F46-AD29-12F4531B3D08}
const MP_SERVICES_GUID: uefi::Guid = uefi::Guid::from_bytes([
    0x05, 0xA6, 0xDD, 0x3F,
    0x6E, 0xA7,
    0x46, 0x4F,
    0xAD, 0x29, 0x12, 0xF4, 0x53, 0x1B, 0x3D, 0x08,
]);

/// Processor info from GetProcessorInfo
#[derive(Debug, Clone)]
pub struct ProcessorInfo {
    pub id: usize,
    pub is_bsp: bool,
    pub is_enabled: bool,
}

/// MP Services wrapper
pub struct MpServices {
    protocol_ptr: *mut c_void,
    num_processors: usize,
    num_enabled: usize,
}

impl MpServices {
    /// Try to locate MP Services Protocol. Returns None if unavailable.
    pub fn new(system_table_ptr: *const c_void) -> Option<Self> {
        // In UEFI 0.24, we need raw pointer access to LocateProtocol
        // This is a simplified approach — real impl uses boot services
        let proto = unsafe { locate_mp_protocol(system_table_ptr) };
        if proto.is_null() {
            log::warn!("MP Services Protocol not available — single-core mode");
            return None;
        }

        let (num_proc, num_enabled) = unsafe { get_processor_count(proto) };
        log::info!("MP Services: {} processors, {} enabled", num_proc, num_enabled);

        Some(Self {
            protocol_ptr: proto,
            num_processors: num_proc,
            num_enabled: num_enabled,
        })
    }

    pub fn processor_count(&self) -> usize { self.num_processors }
    pub fn enabled_count(&self) -> usize { self.num_enabled }

    /// Start a function on a specific AP (Application Processor).
    pub unsafe fn start_ap(
        &self,
        ap_number: usize,
        entry: extern "efiapi" fn(*mut c_void),
        arg: *mut c_void,
    ) -> Result<(), &'static str> {
        if ap_number == 0 {
            return Err("cannot start on BSP");
        }
        if ap_number >= self.num_processors {
            return Err("AP number out of range");
        }
        start_ap_raw(self.protocol_ptr, ap_number, entry, arg)
    }

    /// Start a function on all APs simultaneously.
    pub unsafe fn start_all_aps(
        &self,
        entry: extern "efiapi" fn(*mut c_void),
        arg: *mut c_void,
    ) -> Result<(), &'static str> {
        start_all_aps_raw(self.protocol_ptr, entry, arg)
    }
}

// ── Raw UEFI FFI for MP Services Protocol ────────────────────────

/// EFI_MP_SERVICES_PROTOCOL vtable layout (partial)
#[repr(C)]
struct MpServicesProtocol {
    get_number_of_processors: unsafe extern "efiapi" fn(
        this: *mut c_void,
        num_processors: *mut usize,
        num_enabled: *mut usize,
    ) -> usize,
    _get_processor_info: *const c_void,
    startup_this_ap: unsafe extern "efiapi" fn(
        this: *mut c_void,
        procedure: extern "efiapi" fn(*mut c_void),
        processor_number: usize,
        wait_event: *mut c_void,
        timeout: usize,
        arg: *mut c_void,
        finished: *mut bool,
    ) -> usize,
    startup_all_aps: unsafe extern "efiapi" fn(
        this: *mut c_void,
        procedure: extern "efiapi" fn(*mut c_void),
        single_thread: bool,
        wait_event: *mut c_void,
        timeout: usize,
        arg: *mut c_void,
        failed_cpu: *mut usize,
    ) -> usize,
}

unsafe fn locate_mp_protocol(st_ptr: *const c_void) -> *mut c_void {
    // UEFI SystemTable → BootServices → LocateProtocol
    // SystemTable layout: Hdr(24) + FirmwareVendor(8) + FirmwareRevision(4+pad) + ...
    // BootServices is at offset 96 in EFI_SYSTEM_TABLE (UEFI 2.x)
    let st = st_ptr as *const usize;
    let boot_services = *st.add(12) as *const usize; // offset 96 = 12*8
    if boot_services.is_null() { return core::ptr::null_mut(); }

    // LocateProtocol is at index 37 in EFI_BOOT_SERVICES
    let locate_protocol: unsafe extern "efiapi" fn(
        *const uefi::Guid, *mut c_void, *mut *mut c_void
    ) -> usize = core::mem::transmute(*boot_services.add(37));

    let mut interface: *mut c_void = core::ptr::null_mut();
    let guid = MP_SERVICES_GUID;
    let status = locate_protocol(&guid, core::ptr::null_mut(), &mut interface);
    if status == 0 { interface } else { core::ptr::null_mut() }
}

unsafe fn get_processor_count(proto: *mut c_void) -> (usize, usize) {
    let mp = proto as *const MpServicesProtocol;
    let mut num_proc = 0usize;
    let mut num_enabled = 0usize;
    ((*mp).get_number_of_processors)(proto, &mut num_proc, &mut num_enabled);
    (num_proc, num_enabled)
}

unsafe fn start_ap_raw(
    proto: *mut c_void,
    ap_number: usize,
    entry: extern "efiapi" fn(*mut c_void),
    arg: *mut c_void,
) -> Result<(), &'static str> {
    let mp = proto as *const MpServicesProtocol;
    let status = ((*mp).startup_this_ap)(
        proto, entry, ap_number,
        core::ptr::null_mut(), 0, arg, core::ptr::null_mut(),
    );
    if status == 0 { Ok(()) } else { Err("StartupThisAP failed") }
}

unsafe fn start_all_aps_raw(
    proto: *mut c_void,
    entry: extern "efiapi" fn(*mut c_void),
    arg: *mut c_void,
) -> Result<(), &'static str> {
    let mp = proto as *const MpServicesProtocol;
    let status = ((*mp).startup_all_aps)(
        proto, entry, false,
        core::ptr::null_mut(), 0, arg, core::ptr::null_mut(),
    );
    if status == 0 { Ok(()) } else { Err("StartupAllAPs failed") }
}
