#![no_std]
extern crate alloc;

use mophere_l1::vfs::VfsManager;
use mophere_l1::services::ioutils::FbConsole;
use mophere_l1::services::login::LoginService;
use mophere_l1::services::ghost::GhostService;
use mophere_l1::services::netdev::{RawNetDevice, TcpIpStack};
use mophere_l1::mreg::MRegistry;
use mophere_l1::providers::loopback_net::LoopbackProvider;
use mophere_l0::container::ContainerManager;
use mophere_l1::dman::Dman;
use mophere_l1::mosh::Mosh;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

/// Boot resources passed from L0 to mosh.k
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
    pub dman: Dman,
}

/// Entry point for mosh.k service.
/// Takes ownership of boot resources and runs the interactive shell.
pub fn run(res: BootResources) {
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
        res.dman,
    );
    mosh.run();
}
