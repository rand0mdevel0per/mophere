//! cinitd.k — Container Init Daemon
//!
//! Runs as PID 1 inside a container. Responsibilities:
//! 1. Parse OCI config (entrypoint, env vars, working dir)
//! 2. Set up isolated VFS (mount tmpfs.k as root)
//! 3. Launch target process
//!
//! Per the Mophere architecture, cinitd.k runs inside the sandbox.
//! If it crashes parsing a malicious config, only this container dies.

use crate::vfs::VfsManager;
use crate::services::fsdriver::FsDriver;
use crate::providers::ramfs::RamFs;
use crate::mreg::{MRegistry, RegistryData};
use crate::phered::{Phered, Capability};
use mophere_core::types::Signature;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use alloc::format;

/// OCI-compatible container configuration
#[derive(Debug, Clone)]
pub struct OciConfig {
    /// Container hostname
    pub hostname: String,
    /// Entrypoint command
    pub entrypoint: Vec<String>,
    /// Environment variables (KEY=VALUE)
    pub env: Vec<String>,
    /// Working directory
    pub cwd: String,
    /// Root filesystem paths to pre-populate
    pub rootfs_dirs: Vec<String>,
}

impl OciConfig {
    /// Default minimal config
    pub fn default_shell() -> Self {
        Self {
            hostname: String::from("container"),
            entrypoint: Vec::new(),
            cwd: String::from("/"),
            env: Vec::new(),
            rootfs_dirs: Vec::new(),
        }
    }

    /// Parse from M-Registry entries under a container subtree
    pub fn from_registry(registry: &MRegistry, container_id: u64) -> Self {
        let prefix = format!("/containers/{}", container_id);

        let hostname = match registry.get(format!("{}/hostname", prefix).as_bytes()) {
            Ok(RegistryData::String(s)) => s,
            _ => String::from("container"),
        };

        let cwd = match registry.get(format!("{}/cwd", prefix).as_bytes()) {
            Ok(RegistryData::String(s)) => s,
            _ => String::from("/"),
        };

        // Entrypoint stored as /containers/<id>/entrypoint/0, /1, etc.
        let mut entrypoint = Vec::new();
        for i in 0..16 {
            match registry.get(format!("{}/entrypoint/{}", prefix, i).as_bytes()) {
                Ok(RegistryData::String(s)) => entrypoint.push(s),
                _ => break,
            }
        }

        // Env stored as /containers/<id>/env/0, /1, etc.
        let mut env = Vec::new();
        for i in 0..64 {
            match registry.get(format!("{}/env/{}", prefix, i).as_bytes()) {
                Ok(RegistryData::String(s)) => env.push(s),
                _ => break,
            }
        }

        Self {
            hostname,
            entrypoint,
            env,
            cwd,
            rootfs_dirs: Vec::new(),
        }
    }
}

/// Container init daemon instance
pub struct Cinitd {
    /// Isolated VFS for this container
    pub vfs: VfsManager,
    /// Container-local phered (service registry)
    pub phered: Phered,
    /// Container-local M-Registry
    pub registry: MRegistry,
    /// OCI configuration
    pub config: OciConfig,
}

/// Errors from container init
#[derive(Debug)]
pub enum CinitdError {
    FsSetupFailed,
    EntrypointNotFound,
}

impl Cinitd {
    /// Bootstrap a new container environment
    ///
    /// Creates isolated VFS with tmpfs.k, its own phered, and mreg.
    pub fn new(config: OciConfig) -> Self {
        // 1. Create isolated filesystem: new FsDriver + RamFs as root
        let mut fs_driver = FsDriver::new();
        let ramfs = RamFs::new();
        fs_driver.register_provider(Box::new(ramfs)).unwrap();

        let mut vfs = VfsManager::new(fs_driver);
        vfs.mount("/", "ramfs.k").unwrap();

        // 2. Set up standard directory structure
        let _ = vfs.mkdir("/bin");
        let _ = vfs.mkdir("/etc");
        let _ = vfs.mkdir("/tmp");
        let _ = vfs.mkdir("/var");
        let _ = vfs.mkdir("/home");
        let _ = vfs.mkdir("/proc");
        let _ = vfs.mkdir("/dev");

        // 3. Write hostname
        let _ = vfs.write_file("/etc/hostname", config.hostname.as_bytes());

        // 4. Create any additional rootfs dirs from config
        for dir in &config.rootfs_dirs {
            let _ = vfs.mkdir(dir);
        }

        // 5. Isolated phered — container gets its own service registry
        let phered = Phered::new();

        // 6. Isolated mreg
        let registry = MRegistry::new();

        Self { vfs, phered, registry, config }
    }

    /// Register a service inside this container's phered
    pub fn register_service(
        &mut self,
        name: &str,
        caps: Vec<Capability>,
    ) -> Result<(), ()> {
        self.phered.register_service(
            String::from(name),
            String::from("0.1.0"),
            Signature::S4, // container services run at S4 (sandboxed)
            caps,
            false, None, false,
        ).map(|_| ()).map_err(|_| ())
    }

    /// Get the isolated VFS
    pub fn vfs(&self) -> &VfsManager {
        &self.vfs
    }

    /// Get the isolated VFS mutably
    pub fn vfs_mut(&mut self) -> &mut VfsManager {
        &mut self.vfs
    }

    /// Get the container's environment variables
    pub fn env(&self) -> &[String] {
        &self.config.env
    }

    /// Get the entrypoint command
    pub fn entrypoint(&self) -> &[String] {
        &self.config.entrypoint
    }
}
