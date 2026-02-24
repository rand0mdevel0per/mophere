#![no_std]
extern crate alloc;

use mophere_l1::vfs::VfsManager;
use mophere_l1::services::ioutils::FbConsole;
use mophere_l1::services::login::LoginService;
use mophere_l1::services::ghost::GhostService;
use mophere_l1::services::netdev::{RawNetDevice, TcpIpStack};
use mophere_l1::services::sshd::Sshd;
use mophere_l1::mreg::MRegistry;
use mophere_l1::providers::loopback_net::LoopbackProvider;
use mophere_l0::container::ContainerManager;
use mophere_l1::dman::Dman;
use mophere_l1::mosh::Mosh;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

/// Boot resources passed from L0 to mosh.k
#[repr(C)]
pub struct BootResources {
    pub vfs: VfsManager,
    pub console: FbConsole,
    pub registry: MRegistry,
    pub login: LoginService,
    pub container_mgr: ContainerManager,
    pub ghost: GhostService,
    pub loopback: LoopbackProvider,
    pub boot_log: Vec<String>,
    pub net_device: Option<Box<dyn RawNetDevice>>,
    pub tcp_stack: Option<TcpIpStack>,
    pub sshd: Sshd,
    pub dman: Dman,
    /// L0 hardware dispatch callback — called during idle to process MPMC requests.
    /// Returns true if a message was dispatched.
    pub dispatch_fn: Option<extern "sysv64" fn() -> bool>,
}

/// Re-export for main.rs
pub use mophere_l1::mosh::ShutdownAction;

/// Entry point for mosh.k service.
/// Returns ShutdownAction if shutdown/reboot was requested.
pub fn run(res: BootResources) -> Option<ShutdownAction> {
    let mut mosh = Mosh::new(
        res.vfs,
        res.console,
        res.registry,
        res.login,
        res.container_mgr,
        res.ghost,
        res.loopback,
        res.boot_log,
        res.net_device,
        res.tcp_stack,
        res.sshd,
        res.dman,
        res.dispatch_fn,
    );
    mosh.run()
}
