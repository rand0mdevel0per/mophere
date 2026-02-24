#![no_std]
#![no_main]

extern crate alloc;

mod snp;
mod mp;
mod hwdispatch;
mod bootfs;
mod serial;

use uefi::prelude::*;
use uefi::proto::console::gop::GraphicsOutput;
use mophere_core::types::{Pid, Signature};
use mophere_l1::services::ioutils::{InputBackend, FbConsole, Key, FramebufferInfo, PixelFormat};
use mophere_l1::services::fsdriver::FsDriver;
use mophere_l1::providers::ramfs::RamFs;
use mophere_l1::providers::loopback_net::LoopbackProvider;
use mophere_l1::providers::ahci::AhciDisk;
use mophere_l1::providers::gpt;
use mophere_l1::providers::ext4::Ext4Provider;
use mophere_l1::services::ghost::GhostService;
use mophere_l1::services::netdev::{RawNetDevice, TcpIpStack};
use mophere_l1::services::sshd::{Sshd, SshdConfig};
use mophere_l1::vfs::VfsManager;
use mophere_l1::mreg::{MRegistry, RegistryData};
use mophere_l1::mpkg::Mpkg;
use mophere_l1::dman::{Dman, ServiceUnit, ServiceType, RestartPolicy};
use mophere_l1::services::login::LoginService;
use mophere_l1::services::privmgr::PrivManager;
use mophere_l1::phered::{Phered, Capability};
use mophere_l0::mpmc::MpmcRouter;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

// ── UEFI Input Backend (SimpleTextInputEx for modifier keys) ────────

/// Raw EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL FFI
mod input_ex {
    /// {DD9E7534-7762-4698-8C14-F58517A625AA}
    pub const GUID: uefi::Guid = uefi::Guid::from_bytes([
        0x34, 0x75, 0x9E, 0xDD,
        0x62, 0x77,
        0x98, 0x46,
        0x8C, 0x14, 0xF5, 0x85, 0x17, 0xA6, 0x25, 0xAA,
    ]);

    #[repr(C)]
    pub struct KeyData {
        pub scan_code: u16,
        pub unicode_char: u16,
        pub shift_state: u32,
        pub toggle_state: u8,
    }

    pub const SHIFT_STATE_VALID: u32 = 0x80000000;
    pub const LEFT_CTRL: u32 = 0x08;
    pub const RIGHT_CTRL: u32 = 0x04;
    pub const LEFT_ALT: u32 = 0x20;
    pub const RIGHT_ALT: u32 = 0x10;
}

struct UefiInput {
    st: *mut SystemTable<Boot>,
    input_ex: *mut u8, // raw ptr to SimpleTextInputEx protocol
}

impl UefiInput {
    fn new(st: *mut SystemTable<Boot>, raw_st: *const core::ffi::c_void) -> Self {
        let input_ex = unsafe {
            let st_raw = raw_st as *const u8;
            let bs_ptr = core::ptr::read_unaligned(st_raw.add(0x60) as *const *const u8);
            type LocateFn = unsafe extern "efiapi" fn(
                *const uefi::Guid, *const core::ffi::c_void, *mut *mut core::ffi::c_void,
            ) -> usize;
            let locate: LocateFn =
                core::mem::transmute(core::ptr::read_unaligned(bs_ptr.add(0x140) as *const usize));
            let mut iface: *mut core::ffi::c_void = core::ptr::null_mut();
            let status = locate(&input_ex::GUID, core::ptr::null(), &mut iface);
            if status == 0 && !iface.is_null() { iface as *mut u8 } else { core::ptr::null_mut() }
        };
        Self { st, input_ex }
    }

    fn read_key_ex(&self) -> Option<Key> {
        if self.input_ex.is_null() {
            return None;
        }
        unsafe {
            // ReadKeyStrokeEx is at vtable offset 1 (after Reset)
            let vtable = self.input_ex as *const *const u8;
            let read_fn: extern "efiapi" fn(*mut u8, *mut input_ex::KeyData) -> usize =
                core::mem::transmute(*vtable.add(1));
            let mut kd = core::mem::zeroed::<input_ex::KeyData>();
            let status = read_fn(self.input_ex, &mut kd);
            if status != 0 {
                return None;
            }
            let ctrl = (kd.shift_state & input_ex::SHIFT_STATE_VALID) != 0
                && (kd.shift_state & (input_ex::LEFT_CTRL | input_ex::RIGHT_CTRL)) != 0;
            let alt = (kd.shift_state & input_ex::SHIFT_STATE_VALID) != 0
                && (kd.shift_state & (input_ex::LEFT_ALT | input_ex::RIGHT_ALT)) != 0;

            let fkey = match kd.scan_code {
                0x0B => Some(1), 0x0C => Some(2), 0x0D => Some(3), 0x0E => Some(4),
                0x0F => Some(5), 0x10 => Some(6), 0x11 => Some(7), 0x12 => Some(8),
                _ => None,
            };

            if ctrl && alt {
                if let Some(n) = fkey {
                    return Some(Key::CtrlAltF(n));
                }
            }

            // Fall back to normal key conversion
            if let Some(n) = fkey {
                return Some(Key::F(n));
            }
            convert_scan_or_char(kd.scan_code, kd.unicode_char)
        }
    }
}

fn convert_scan_or_char(scan: u16, ch: u16) -> Option<Key> {
    if scan != 0 {
        match scan {
            0x01 => Some(Key::Up),
            0x02 => Some(Key::Down),
            0x03 => Some(Key::Right),
            0x04 => Some(Key::Left),
            0x17 => Some(Key::Escape),
            _ => None,
        }
    } else if ch == 0x0D {
        Some(Key::Enter)
    } else if ch == 0x08 {
        Some(Key::Backspace)
    } else if ch == 0x09 {
        Some(Key::Tab)
    } else if ch > 0 && ch < 0x80 {
        Some(Key::Char(ch as u8))
    } else {
        None
    }
}

impl InputBackend for UefiInput {
    fn read_key(&self) -> Option<Key> {
        // Try EX protocol first (has modifier state)
        if let Some(key) = self.read_key_ex() {
            return Some(key);
        }
        // Fallback to basic SimpleTextInput
        unsafe {
            let st = &mut *self.st;
            match st.stdin().read_key() {
                Ok(Some(key)) => convert_uefi_key(key),
                _ => None,
            }
        }
    }
}

fn convert_uefi_key(key: uefi::proto::console::text::Key) -> Option<Key> {
    match key {
        uefi::proto::console::text::Key::Printable(c) => {
            let ch = u16::from(c);
            if ch == 0x0D {
                Some(Key::Enter)
            } else if ch == 0x08 {
                Some(Key::Backspace)
            } else if ch == 0x09 {
                Some(Key::Tab)
            } else if ch < 0x80 {
                Some(Key::Char(ch as u8))
            } else {
                None
            }
        }
        uefi::proto::console::text::Key::Special(scan) => {
            use uefi::proto::console::text::ScanCode;
            if scan == ScanCode::UP {
                Some(Key::Up)
            } else if scan == ScanCode::DOWN {
                Some(Key::Down)
            } else if scan == ScanCode::LEFT {
                Some(Key::Left)
            } else if scan == ScanCode::RIGHT {
                Some(Key::Right)
            } else if scan == ScanCode::ESCAPE {
                Some(Key::Escape)
            } else if scan == ScanCode::FUNCTION_1 {
                Some(Key::F(1))
            } else if scan == ScanCode::FUNCTION_2 {
                Some(Key::F(2))
            } else if scan == ScanCode::FUNCTION_3 {
                Some(Key::F(3))
            } else if scan == ScanCode::FUNCTION_4 {
                Some(Key::F(4))
            } else if scan == ScanCode::FUNCTION_5 {
                Some(Key::F(5))
            } else if scan == ScanCode::FUNCTION_6 {
                Some(Key::F(6))
            } else if scan == ScanCode::FUNCTION_7 {
                Some(Key::F(7))
            } else if scan == ScanCode::FUNCTION_8 {
                Some(Key::F(8))
            } else {
                None
            }
        }
    }
}

// ── Boot Entry ─────────────────────────────────────────────────────

#[entry]
fn main(_image_handle: Handle, mut system_table: SystemTable<Boot>) -> Status {
    uefi_services::init(&mut system_table).unwrap();
    serial::init();
    serial::write_str("[BOOT] Mophere OS Booting...\n");

    log::info!("Mophere OS Booting...");

    // Extract raw system table pointer for FFI protocols
    let raw_st_ptr = unsafe {
        core::ptr::read_unaligned(&system_table as *const _ as *const *const core::ffi::c_void)
    };

    // ── Phase 2: L0 Subsystems (UEFI ConOut for early log) ────────

    let mut scheduler = mophere_l0::scheduler::Scheduler::new();
    scheduler.add_process(Pid(0), 0, Pid(0));
    log::info!("Scheduler initialized (kernel PID 0)");

    let iommu = mophere_l0::iommu::IommuManager::new();
    log::info!("IOMMU initialized ({} hot slots)", iommu.hot_rule_count());

    let mut watchdog = mophere_l0::watchdog::WatchdogSystem::new(3);
    log::info!("Watchdog initialized ({} components)", watchdog.component_count());

    let numa_topo = mophere_l0::numa::NumaTopology::single_node(1, 256);
    let _numa = mophere_l0::numa::NumaScheduler::new(numa_topo);
    log::info!("NUMA scheduler initialized");

    let container_mgr = mophere_l0::container::ContainerManager::new();
    log::info!("Container manager initialized ({} segments)", container_mgr.available_segments());

    let _acpi = mophere_l0::acpi::AcpiHandler::new();
    log::info!("ACPI handler initialized");

    let _security = mophere_l0::security::verifier::SecurityShim::new();
    log::info!("Security shim initialized");

    // ── CPU: GDT + IDT + SYSCALL MSR + Page Tables ──────────────────
    unsafe {
        mophere_l0::cpu::init_gdt();
        mophere_l0::paging::setup_ring3_page_tables(raw_st_ptr, uefi_alloc_pages);

        // Map negative addresses to MPMC syscall trampoline functions
        let read_fn = mophere_l0::mpmc_syscall::mpmc_sys_read as usize as u64;
        let write_fn = mophere_l0::mpmc_syscall::mpmc_sys_write as usize as u64;
        let open_fn = mophere_l0::mpmc_syscall::mpmc_sys_open as usize as u64;
        let close_fn = mophere_l0::mpmc_syscall::mpmc_sys_close as usize as u64;

        mophere_l0::map_negative_addr(mophere_l0::negmap::NEG_SYS_READ, read_fn);
        mophere_l0::map_negative_addr(mophere_l0::negmap::NEG_SYS_WRITE, write_fn);
        mophere_l0::map_negative_addr(mophere_l0::negmap::NEG_SYS_OPEN, open_fn);
        mophere_l0::map_negative_addr(mophere_l0::negmap::NEG_SYS_CLOSE, close_fn);

        mophere_l0::cpu::init_idt();
        mophere_l0::cpu::init_syscall_msr();
    }
    log::info!("GDT + IDT + SYSCALL MSR + Ring3 page tables + Negative address mappings initialized");

    // ── Phase 3: Service Registration (Phered + MPMC) ──────────────

    let mut phered = Phered::new();
    let mut mpmc = MpmcRouter::new(1024);

    fn hmac_to_array(key: &[u8]) -> [u8; 32] {
        let mut arr = [0u8; 32];
        let len = key.len().min(32);
        arr[..len].copy_from_slice(&key[..len]);
        arr
    }

    // Register ioutils.k — I/O service (S1 core, owns framebuffer + keyboard)
    let io_handle = phered.register_service(
        String::from("ioutils.k"),
        String::from("0.1.0"),
        Signature::S1,
        vec![Capability::Irq { irq_number: 1 }],
        false, None, true,
    ).unwrap();
    mpmc.register_service(io_handle.metadata.id, hmac_to_array(&io_handle.hmac_key));
    watchdog.register_service(io_handle.metadata.id as u64, true, 5);
    log::info!("Registered ioutils.k (service {})", io_handle.metadata.id);

    let fs_handle = phered.register_service(
        String::from("fsdriver.k"),
        String::from("0.1.0"),
        Signature::S1,
        vec![Capability::FileSystem, Capability::Dma],
        false, None, true,
    ).unwrap();
    mpmc.register_service(fs_handle.metadata.id, hmac_to_array(&fs_handle.hmac_key));
    watchdog.register_service(fs_handle.metadata.id as u64, true, 5);
    log::info!("Registered fsdriver.k (service {})", fs_handle.metadata.id);

    let mosh_handle = phered.register_service(
        String::from("mosh.k"),
        String::from("0.1.0"),
        Signature::S1,
        vec![Capability::FileSystem, Capability::ProcessManagement,
             Capability::Registry { write_access: false }],
        false, None, false,
    ).unwrap();
    mpmc.register_service(mosh_handle.metadata.id, hmac_to_array(&mosh_handle.hmac_key));
    watchdog.register_service(mosh_handle.metadata.id as u64, false, 10);
    log::info!("Registered mosh.k (service {})", mosh_handle.metadata.id);

    let mpkg_handle = phered.register_service(
        String::from("mpkg.k"),
        String::from("0.1.0"),
        Signature::S1,
        vec![Capability::FileSystem, Capability::Registry { write_access: true }],
        false, None, false,
    ).unwrap();
    mpmc.register_service(mpkg_handle.metadata.id, hmac_to_array(&mpkg_handle.hmac_key));
    watchdog.register_service(mpkg_handle.metadata.id as u64, false, 10);
    log::info!("Registered mpkg.k (service {})", mpkg_handle.metadata.id);

    log::info!("Phered: {} services registered, MPMC queue ready", phered.list_services().len());

    // Register driver compat layers as services
    let rump_handle = phered.register_service(
        String::from("rump.k"),
        String::from("0.1.0"),
        Signature::S1,
        vec![Capability::Dma, Capability::Irq { irq_number: 0 },
             Capability::PciePassthrough { device_id: 0 }],
        false, None, false,
    ).unwrap();
    mpmc.register_service(rump_handle.metadata.id, hmac_to_array(&rump_handle.hmac_key));
    log::info!("Registered rump.k (service {}) — NetBSD Rump Kernel compat", rump_handle.metadata.id);

    let dde_handle = phered.register_service(
        String::from("dde.k"),
        String::from("0.1.0"),
        Signature::S1,
        vec![Capability::Dma, Capability::Irq { irq_number: 0 },
             Capability::PciePassthrough { device_id: 0 }],
        false, None, false,
    ).unwrap();
    mpmc.register_service(dde_handle.metadata.id, hmac_to_array(&dde_handle.hmac_key));
    log::info!("Registered dde.k (service {}) — Linux DDE compat", dde_handle.metadata.id);

    // Register ghost.k — certificate revocation sync client
    let ghost_handle = phered.register_service(
        String::from("ghost.k"),
        String::from("0.1.0"),
        Signature::S1,
        vec![Capability::Registry { write_access: false }],
        false, None, false,
    ).unwrap();
    mpmc.register_service(ghost_handle.metadata.id, hmac_to_array(&ghost_handle.hmac_key));
    log::info!("Registered ghost.k (service {}) — revocation sync client", ghost_handle.metadata.id);

    // Register netstack.k — network stack (loopback provider)
    let net_handle = phered.register_service(
        String::from("netstack.k"),
        String::from("0.1.0"),
        Signature::S2,
        vec![Capability::Network],
        false, None, false,
    ).unwrap();
    mpmc.register_service(net_handle.metadata.id, hmac_to_array(&net_handle.hmac_key));
    log::info!("Registered netstack.k (service {}) — loopback provider", net_handle.metadata.id);

    // Register acpihandler.k — power management
    let acpi_handle = phered.register_service(
        String::from("acpihandler.k"),
        String::from("0.1.0"),
        Signature::S1,
        vec![Capability::Irq { irq_number: 9 }],
        false, None, true,
    ).unwrap();
    mpmc.register_service(acpi_handle.metadata.id, hmac_to_array(&acpi_handle.hmac_key));
    log::info!("Registered acpihandler.k (service {})", acpi_handle.metadata.id);

    log::info!("Phered: {} services total", phered.list_services().len());

    // Initialize MPMC router for syscall trampoline
    let mpmc_static = Box::leak(Box::new(mpmc));
    mophere_l0::init_mpmc_router(mpmc_static);
    log::info!("MPMC router initialized for syscall trampoline");

    // ── Get Framebuffer from GOP ─────────────────────────────────

    let boot_services = system_table.boot_services();
    let gop_handle = boot_services
        .get_handle_for_protocol::<GraphicsOutput>()
        .expect("GOP not available");
    let mut gop = boot_services
        .open_protocol_exclusive::<GraphicsOutput>(gop_handle)
        .expect("Failed to open GOP");

    let mode_info = gop.current_mode_info();
    let (width, height) = mode_info.resolution();
    let stride = mode_info.stride();
    let pixel_format = match mode_info.pixel_format() {
        uefi::proto::console::gop::PixelFormat::Rgb => PixelFormat::Rgb,
        uefi::proto::console::gop::PixelFormat::Bgr => PixelFormat::Bgr,
        _ => PixelFormat::Bgr, // fallback
    };
    let fb_addr = gop.frame_buffer().as_mut_ptr() as usize;

    log::info!("GOP framebuffer: {}x{} stride={} @ {:#x}", width, height, stride, fb_addr);

    // Drop GOP handle before using framebuffer directly
    drop(gop);

    let fb_info = FramebufferInfo {
        addr: fb_addr,
        width,
        height,
        stride,
        bpp: 4,
        format: pixel_format,
    };

    // ── Phase 3: L1 Service Init ─────────────────────────────────

    // ioutils.k — framebuffer console + UEFI keyboard
    let input = UefiInput::new(&mut system_table as *mut _, raw_st_ptr);
    let console = FbConsole::new(fb_info, Box::new(input));

    // Filesystem: FsDriver + RamFs
    let mut fs_driver = FsDriver::new();
    let ramfs = RamFs::new();
    fs_driver.register_provider(Box::new(ramfs)).unwrap();

    // VFS: mount servcall to /
    let mut vfs = VfsManager::new(fs_driver);
    vfs.mount("/", "ramfs.k").unwrap();

    let _ = vfs.mkdir("/bin");
    let _ = vfs.mkdir("/etc");
    let _ = vfs.mkdir("/tmp");
    let _ = vfs.mkdir("/var");
    let _ = vfs.mkdir("/home");
    let _ = vfs.mkdir("/root");
    let _ = vfs.write_file("/etc/hostname", b"mophere");

    // ── Probe AHCI → GPT → ext4 and mount at /usr ──────────────────
    serial::write_str("[BOOT] Probing for AHCI disk...\n");
    let _ = vfs.mkdir("/usr");
    if let Some(disk) = AhciDisk::probe() {
        serial::write_str("[BOOT] AHCI disk found\n");
        if let Ok(parts) = gpt::find_linux_partitions(&disk) {
            if let Some(part) = parts.first() {
                serial::write_str(&format!("[BOOT] GPT Linux partition: LBA {}..{}\n", part.start_lba, part.end_lba));
                match Ext4Provider::new(Box::new(disk), part.start_lba) {
                    Ok(ext4) => {
                        serial::write_str("[BOOT] ext4 superblock OK\n");
                        let _ = vfs.register_provider(Box::new(ext4));
                        vfs.mount("/usr", "ext4.k").unwrap();
                        serial::write_str("[BOOT] ext4 mounted at /usr\n");
                    }
                    Err(e) => serial::write_str(&format!("[BOOT] ext4 init failed: {}\n", e)),
                }
            }
        }
    } else {
        serial::write_str("[BOOT] No AHCI disk found (loopback only)\n");
    }

    // Copy GNU toolchain binaries from /usr/bin to /bin (if ext4 mounted)
    serial::write_str("[BOOT] Attempting to copy GNU tools from /usr/bin to /bin...\n");
    let gnu_tools = [
        "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "touch",
        "grep", "sed", "awk", "head", "tail", "wc", "sort", "uniq",
        "vi", "vim", "nano", "ed",
        "bash", "sh", "dash",
        "wget", "curl",
        "tar", "gzip", "gunzip", "bzip2", "xz",
        "find", "which", "whereis",
        "ps", "top", "kill", "killall",
        "hostname", "basename", "dirname", "pwd", "echo", "printf",
        "ping", "nslookup", "dig", "host", "netstat", "ifconfig",
        "mount", "umount", "df", "du",
        "chmod", "chown", "chgrp",
        "git",
    ];

    let mut copied_count = 0;
    for tool in &gnu_tools {
        let src = format!("/usr/bin/{}", tool);
        let dst = format!("/bin/{}", tool);
        if let Ok(data) = vfs.read_file(&src) {
            if vfs.write_file(&dst, &data).is_ok() {
                copied_count += 1;
            }
        }
    }

    if copied_count > 0 {
        serial::write_str(&format!("[BOOT] Copied {} GNU tools from /usr/bin to /bin\n", copied_count));
    } else {
        serial::write_str("[BOOT] No GNU tools found in /usr/bin, using builtin commands\n");
    }

    // M-Registry + packages
    let registry = MRegistry::new();
    Mpkg::seed_base_packages(&registry);

    // Seed service critical flags into mreg (runtime queryable)
    let services: &[(&str, bool)] = &[
        ("ioutils.k", true),
        ("fsdriver.k", true),
        ("mosh.k", false),
        ("mpkg.k", false),
    ];
    for &(name, critical) in services {
        let key = alloc::format!("/services/{}/critical", name);
        registry.set(key.as_bytes(), RegistryData::Bool(critical), 0);
    }

    // Seed user accounts in mreg
    // root (uid=0, gid=0, groups=wheel)
    registry.set(b"/users/root/uid", RegistryData::Int(0), 0);
    registry.set(b"/users/root/gid", RegistryData::Int(0), 0);
    registry.set(b"/users/root/home", RegistryData::String("/root".into()), 0);
    registry.set(b"/users/root/groups", RegistryData::String("1".into()), 0); // wheel=1
    // nobody (uid=65534, gid=65534)
    registry.set(b"/users/nobody/uid", RegistryData::Int(65534), 0);
    registry.set(b"/users/nobody/gid", RegistryData::Int(65534), 0);
    registry.set(b"/users/nobody/home", RegistryData::String("/".into()), 0);
    // Next UID counter
    registry.set(b"/system/next_uid", RegistryData::Int(1000), 0);

    // Map UEFI boot partition into /boot/
    let boot_files = bootfs::populate_boot_vfs(raw_st_ptr, &vfs);
    serial::write_str(&format!("[BOOT] bootfs: mapped {} files to /boot/\n", boot_files));

    // Copy test binary from /boot/ to /bin/
    match vfs.read_file("/boot/test_hello") {
        Ok(data) => {
            serial::write_str(&format!("[BOOT] test_hello found ({} bytes), copying to /bin/\n", data.len()));
            match vfs.write_file("/bin/test_hello", &data) {
                Ok(_) => serial::write_str("[BOOT] test_hello copied to /bin/\n"),
                Err(e) => serial::write_str(&format!("[BOOT] test_hello copy failed: {:?}\n", e)),
            }
        }
        Err(e) => serial::write_str(&format!("[BOOT] test_hello not found in /boot/: {:?}\n", e)),
    }

    match vfs.read_file("/boot/loop_test") {
        Ok(data) => {
            serial::write_str(&format!("[BOOT] loop_test found ({} bytes), copying to /bin/\n", data.len()));
            match vfs.write_file("/bin/loop_test", &data) {
                Ok(_) => serial::write_str("[BOOT] loop_test copied to /bin/\n"),
                Err(e) => serial::write_str(&format!("[BOOT] loop_test copy failed: {:?}\n", e)),
            }
        }
        Err(_) => {}
    }

    // ── Phase 4: Scan /boot/system/ for .k service binaries ──────────
    let mut k_services_found: Vec<(String, usize)> = Vec::new();
    if let Ok(entries) = vfs.readdir("/boot/system") {
        for entry in &entries {
            if entry.name.ends_with(".k") {
                let path = format!("/boot/system/{}", entry.name);
                if let Ok(data) = vfs.read_file(&path) {
                    match mophere_l0::elfloader::load_elf(&data, 0x10000000) {
                        Ok(img) => {
                            serial::write_str(&format!(
                                "[BOOT] svcloader: {} validated (entry={:#x}, size={})\n",
                                entry.name, img.entry_point, img.load_size
                            ));
                            k_services_found.push((entry.name.clone(), data.len()));
                        }
                        Err(e) => {
                            serial::write_str(&format!(
                                "[BOOT] svcloader: {} INVALID: {}\n", entry.name, e
                            ));
                        }
                    }
                }
            }
        }
    }
    let k_count = k_services_found.len();

    log::info!("L1 services initialized ({} .k binaries on disk)", k_count);
    serial::write_str(&format!("[BOOT] L1 services initialized ({} .k binaries)\n", k_count));

    // Boot log — capture key messages for dmesg
    let mut boot_log: Vec<String> = vec![
        String::from("[0.00] Mophere OS Booting..."),
        String::from("[0.01] Scheduler initialized (kernel PID 0)"),
        alloc::format!("[0.02] IOMMU initialized ({} hot slots)", iommu.hot_rule_count()),
        alloc::format!("[0.03] Watchdog initialized ({} components)", watchdog.component_count()),
        String::from("[0.04] NUMA scheduler initialized"),
        alloc::format!("[0.05] Container manager initialized ({} segments)", container_mgr.available_segments()),
        String::from("[0.06] ACPI handler initialized"),
        String::from("[0.07] Security shim initialized"),
        alloc::format!("[0.08] Phered: {} services registered, MPMC queue ready", phered.list_services().len()),
        alloc::format!("[0.09] GOP framebuffer: {}x{} stride={} @ {:#x}", width, height, stride, fb_addr),
        String::from("[0.10] L1 services initialized"),
        String::from("[0.11] ghost.k: revocation sync client ready"),
        String::from("[0.12] netstack.k: loopback provider ready"),
        String::from("[0.13] acpihandler.k: power management ready"),
        alloc::format!("[0.14] bootfs: mapped {} files to /boot/", boot_files),
        alloc::format!("[0.15] svcloader: {} .k binaries validated on disk", k_count),
    ];
    for (name, size) in &k_services_found {
        boot_log.push(format!("[0.15] svcloader: {} ({} bytes)", name, size));
    }

    // Write /etc/profile
    let _ = vfs.write_file("/etc/profile", b"# Mophere default profile\nexport PATH=/bin\nexport EDITOR=cat\nexport TERM=mophere-fb\n");

    log::info!("Starting mosh.k shell...");

    // ── Register Linux Syscall Handler ─────────────────────────────────
    unsafe {
        mophere_l0::cpu::set_syscall_handler(mophere_l1::linux::linux_syscall_dispatch);
    }
    log::info!("Linux syscall handler registered");

    // ── Privilege Manager + Login Service ─────────────────────────────

    let mut privmgr = PrivManager::new();
    // Register root password (default: empty string for MVP)
    privmgr.set_password("root", 0, 0, b"");
    let login = LoginService::new(privmgr);

    // ── Launch Shell ───────────────────────────────────────────────

    // Initialize Phase 3 services
    let ghost = GhostService::new(String::from("https://ghost.mophere.dev"));
    let loopback = LoopbackProvider::new();

    // Initialize network: try to find UEFI SNP device
    let snp_device = snp::UefiSnpDevice::new(raw_st_ptr);
    let (net_device, tcp_stack) = if let Some(dev) = snp_device {
        let mac = dev.mac_address();
        boot_log.push(format!("[0.14] SNP: MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]));
        let stack = TcpIpStack::new(mac);
        (Some(Box::new(dev) as Box<dyn mophere_l1::services::netdev::RawNetDevice>), Some(stack))
    } else {
        boot_log.push(String::from("[0.14] SNP: no network device (loopback only)"));
        (None, None)
    };

    // ── dman: Service Manager ────────────────────────────────────────
    let mut dman = Dman::new();

    let svc_defs: &[(&str, &str, ServiceType, bool, bool, &[&str])] = &[
        ("ioutils.k",      "Framebuffer console + keyboard I/O",  ServiceType::Service, true,  true, &[]),
        ("fsdriver.k",     "Filesystem driver (RamFs provider)",   ServiceType::Service, true,  true, &[]),
        ("mosh.k",         "Mophere interactive shell",            ServiceType::Service, false, true, &["ioutils.k", "fsdriver.k"]),
        ("mpkg.k",         "Package manager",                      ServiceType::Service, false, true, &["fsdriver.k"]),
        ("linux.k",        "Linux syscall compatibility layer",    ServiceType::Service, false, true, &["fsdriver.k"]),
        ("ghost.k",        "Certificate revocation sync client",   ServiceType::Service, false, true, &[]),
        ("netstack.k",     "Network stack (loopback provider)",    ServiceType::Service, false, true, &[]),
        ("acpihandler.k",  "ACPI power management",                ServiceType::Service, true,  true, &[]),
        ("rump.k",         "NetBSD Rump Kernel compat layer",      ServiceType::Service, false, true, &["ioutils.k"]),
        ("dde.k",          "Linux DDE compat layer",               ServiceType::Service, false, true, &["ioutils.k"]),
    ];

    for &(name, desc, stype, critical, enabled, after) in svc_defs {
        let unit = ServiceUnit {
            name: String::from(name),
            description: String::from(desc),
            service_type: stype,
            state: mophere_l1::dman::ServiceState::Stopped,
            restart_policy: if critical { RestartPolicy::Always } else { RestartPolicy::OnFailure },
            after: after.iter().map(|s| String::from(*s)).collect(),
            critical,
            started_at: 0,
            restart_count: 0,
            enabled,
        };
        dman.register(unit);
    }
    dman.boot_all();
    boot_log.push(format!("[0.15] dman: {} services managed, boot sequence complete", dman.list().len()));

    // Initialize sshd with entropy from tick + boot state
    let mut sshd_entropy = [0u8; 32];
    sshd_entropy[..8].copy_from_slice(&(fb_addr as u64).to_le_bytes());
    sshd_entropy[8..16].copy_from_slice(&(width as u64).to_le_bytes());
    let sshd = Sshd::new(SshdConfig::default(), &sshd_entropy);
    boot_log.push(format!("[0.16] sshd: host fingerprint {}", sshd.host_fingerprint()));

    // ── HwDispatcher: L0 hardware dispatch via MPMC ────────────────
    {
        let dispatcher = hwdispatch::HwDispatcher::new(fb_info, None, None);
        unsafe {
            HW_DISPATCH_STATE = Some(HwDispatchState {
                dispatcher,
                mpmc_ptr: mpmc_static as *const MpmcRouter,
            });
        }
        serial::write_str("[BOOT] HwDispatcher initialized (MPMC cooperative dispatch)\n");
        boot_log.push(String::from("[0.17] HwDispatcher: cooperative MPMC dispatch ready"));
    }

    // ── Execute mosh.k via ELF loader ──────────────────────────────
    let action = if let Ok(elf_data) = vfs.read_file("/boot/system/mosh.k") {
        serial::write_str("[BOOT] Loading mosh.k ELF...\n");

        // Allocate executable code region via UEFI AllocatePages (EfiLoaderCode)
        let code_pages = 1024; // 4 MB
        let heap_pages = 4096; // 16 MB
        let code_base = uefi_alloc_pages(raw_st_ptr, 1, code_pages); // 1 = EfiLoaderCode
        let heap_base = uefi_alloc_pages(raw_st_ptr, 2, heap_pages); // 2 = EfiLoaderData
        let heap_size = heap_pages * 4096;
        if code_base == 0 || heap_base == 0 {
            serial::write_str("[BOOT] FATAL: AllocatePages failed\n");
            return Status::ABORTED;
        }
        serial::write_str(&format!("[BOOT] code@{:#x} heap@{:#x}\n", code_base, heap_base));

        match mophere_l0::elfloader::load_elf(&elf_data, code_base) {
            Ok(image) => {
                serial::write_str(&format!(
                    "[BOOT] mosh.k loaded: entry={:#x}, size={}, relocs={}\n",
                    image.entry_point, image.load_size, image.reloc_count
                ));

                // Leak BootResources so pointer stays valid during service execution
                let boot_res = Box::new(mosh_k::BootResources {
                    vfs, console, registry, login, container_mgr,
                    ghost, loopback, boot_log, net_device, tcp_stack, sshd, dman,
                    dispatch_fn: Some(hw_dispatch_fn),
                });
                let boot_data = Box::into_raw(boot_res) as *mut core::ffi::c_void;

                // Build ServiceContext with run_fn bridge (avoids vtable ABI mismatch)
                let ctx = mophere_l0::svcloader::ServiceContext {
                    service_id: mosh_handle.metadata.id,
                    mpmc_ptr: mpmc_static as *const MpmcRouter,
                    hmac_key: hmac_to_array(&mosh_handle.hmac_key),
                    heap_base,
                    heap_size,
                    boot_data,
                    run_fn: Some(boot_run_mosh),
                };

                // Debug: print first 16 bytes at entry point
                let ep = image.entry_point as *const u8;
                let mut dbg = alloc::format!("[BOOT] entry@{:#x} bytes: ", image.entry_point);
                for i in 0..16 {
                    let b = unsafe { core::ptr::read_volatile(ep.add(i)) };
                    dbg.push_str(&alloc::format!("{:02x} ", b));
                }
                dbg.push('\n');
                serial::write_str(&dbg);

                // Cast entry point to service entry function and call it
                let entry: mophere_l0::svcloader::ServiceEntry =
                    unsafe { core::mem::transmute(image.entry_point) };
                serial::write_str("[BOOT] Jumping to mosh.k _start...\n");
                let ret = entry(&ctx);

                match ret {
                    1 => Some(mosh_k::ShutdownAction::Reboot),
                    2 => Some(mosh_k::ShutdownAction::PowerOff),
                    _ => None,
                }
            }
            Err(e) => {
                serial::write_str(&format!("[BOOT] mosh.k ELF load FAILED: {}\n", e));
                serial::write_str("[BOOT] Falling back to static mosh_k::run()\n");
                mosh_k::run(mosh_k::BootResources {
                    vfs, console, registry, login, container_mgr,
                    ghost, loopback, boot_log, net_device, tcp_stack, sshd, dman,
                    dispatch_fn: Some(hw_dispatch_fn),
                })
            }
        }
    } else {
        serial::write_str("[BOOT] mosh.k not found on disk, using static link\n");
        mosh_k::run(mosh_k::BootResources {
            vfs, console, registry, login, container_mgr,
            ghost, loopback, boot_log, net_device, tcp_stack, sshd, dman,
            dispatch_fn: Some(hw_dispatch_fn),
        })
    };

    match action {
        Some(mosh_k::ShutdownAction::Reboot) => {
            serial::write_str("[BOOT] ACPI reset...\n");
            acpi_reboot();
        }
        Some(mosh_k::ShutdownAction::PowerOff) => {
            serial::write_str("[BOOT] ACPI S5 power off...\n");
            acpi_shutdown();
        }
        None => {}
    }

    Status::SUCCESS
}

/// ACPI shutdown for QEMU (write 0x2000 to PM1a_CNT port 0x604)
fn acpi_shutdown() -> ! {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        // QEMU PIIX4: PM1a_CNT at 0x604, SLP_TYPa=5 (S5), SLP_EN bit 13
        core::arch::asm!("out dx, ax", in("dx") 0x604u16, in("ax") 0x2000u16, options(nomem, nostack));
    }
    loop { core::hint::spin_loop(); }
}

/// ACPI reboot via reset register (port 0xCF9)
fn acpi_reboot() -> ! {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        // PCI reset control register
        core::arch::asm!("out dx, al", in("dx") 0x0CF9u16, in("al") 0x06u8, options(nomem, nostack));
    }
    loop { core::hint::spin_loop(); }
}

/// Allocate pages via UEFI Boot Services (raw FFI).
/// mem_type: 1=EfiLoaderCode (executable), 2=EfiLoaderData
fn uefi_alloc_pages(raw_st: *const core::ffi::c_void, mem_type: u32, pages: usize) -> usize {
    unsafe {
        let st = raw_st as *const u8;
        let bs = core::ptr::read_unaligned(st.add(0x60) as *const *const u8);
        type AllocPagesFn = unsafe extern "efiapi" fn(u32, u32, usize, *mut u64) -> usize;
        let alloc_pages: AllocPagesFn =
            core::mem::transmute(core::ptr::read_unaligned(bs.add(0x28) as *const usize));
        let mut addr: u64 = 0;
        let status = alloc_pages(0, mem_type, pages, &mut addr);
        if status == 0 { addr as usize } else { 0 }
    }
}

/// Bridge: runs mosh shell in boot binary context (correct ABI for vtables).
extern "sysv64" fn boot_run_mosh(boot_data: *mut core::ffi::c_void) -> u8 {
    let res = unsafe { core::ptr::read(boot_data as *const mosh_k::BootResources) };
    match mosh_k::run(res) {
        Some(mosh_k::ShutdownAction::Reboot) => 1,
        Some(mosh_k::ShutdownAction::PowerOff) => 2,
        None => 0,
    }
}

// ── HwDispatcher static state for cooperative MPMC dispatch ──────

struct HwDispatchState {
    dispatcher: hwdispatch::HwDispatcher,
    mpmc_ptr: *const MpmcRouter,
}

static mut HW_DISPATCH_STATE: Option<HwDispatchState> = None;

/// Cooperative dispatch callback — called by mosh shell during idle time.
extern "sysv64" fn hw_dispatch_fn() -> bool {
    unsafe {
        if let Some(ref mut state) = HW_DISPATCH_STATE {
            state.dispatcher.dispatch_one(&*state.mpmc_ptr)
        } else {
            false
        }
    }
}
