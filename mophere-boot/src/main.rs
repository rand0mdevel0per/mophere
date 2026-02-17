#![no_std]
#![no_main]

extern crate alloc;

mod snp;
mod mp;
mod hwdispatch;

use uefi::prelude::*;
use uefi::proto::console::gop::GraphicsOutput;
use mophere_core::types::{Pid, Signature};
use mophere_l1::services::ioutils::{InputBackend, FbConsole, Key, FramebufferInfo, PixelFormat};
use mophere_l1::services::fsdriver::FsDriver;
use mophere_l1::providers::ramfs::RamFs;
use mophere_l1::providers::loopback_net::LoopbackProvider;
use mophere_l1::services::ghost::GhostService;
use mophere_l1::services::netdev::{RawNetDevice, TcpIpStack};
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

// ── UEFI Input Backend ───────────────────────────────────────────────

struct UefiInput {
    st: *mut SystemTable<Boot>,
}

impl InputBackend for UefiInput {
    fn read_key(&self) -> Option<Key> {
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

    log::info!("Mophere OS Booting...");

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
    let input = UefiInput {
        st: &mut system_table as *mut _,
    };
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

    log::info!("L1 services initialized");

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
    ];

    // Write /etc/profile
    let _ = vfs.write_file("/etc/profile", b"# Mophere default profile\nexport PATH=/bin\nexport EDITOR=cat\nexport TERM=mophere-fb\n");

    log::info!("Starting mosh.k shell...");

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
    // SystemTable<Boot> wraps a raw *const EFI_SYSTEM_TABLE as its first field
    let raw_st_ptr = unsafe {
        core::ptr::read_unaligned(&system_table as *const _ as *const *const core::ffi::c_void)
    };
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
        ("ghost.k",        "Certificate revocation sync client",   ServiceType::Service, false, true, &[]),
        ("netstack.k",     "Network stack (loopback provider)",    ServiceType::Service, false, true, &[]),
        ("acpihandler.k",  "ACPI power management",                ServiceType::Service, true,  true, &[]),
        ("rump.k",         "NetBSD Rump Kernel compat layer",      ServiceType::Service, false, false, &[]),
        ("dde.k",          "Linux DDE compat layer",               ServiceType::Service, false, false, &[]),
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

    mosh_k::run(mosh_k::BootResources {
        vfs, console, registry, login, container_mgr,
        ghost, loopback, boot_log, net_device, tcp_stack, dman,
    });

    Status::SUCCESS
}
