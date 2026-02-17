//! mpkg.k - Package Manager Service
//!
//! Pacman-compatible package management using M-Registry as database
//! and VFS for file operations.

use crate::vfs::VfsManager;
use crate::mreg::{MRegistry, RegistryData};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::format;

#[derive(Debug, Clone)]
pub struct PackageInfo {
    pub name: String,
    pub version: String,
    pub description: String,
    pub files: Vec<String>,
    pub deps: Vec<String>,
}

#[derive(Debug)]
pub enum MpkgError {
    NotFound,
    AlreadyInstalled,
    FsError,
    RegistryError,
}

pub struct Mpkg;

impl Mpkg {
    /// Install a package (Phase 3: from seeded registry, no network)
    pub fn install(vfs: &VfsManager, registry: &MRegistry, name: &str) -> Result<(), MpkgError> {
        let installed_key = format!("/packages/{}/installed", name);
        if registry.get(installed_key.as_bytes()).is_ok() {
            return Err(MpkgError::AlreadyInstalled);
        }

        // Check package exists in available list
        let _info = Self::get_available(registry, name).ok_or(MpkgError::NotFound)?;

        // Create stub file in /bin
        let bin_path = format!("/bin/{}", name);
        let content = format!("# {} stub\n", name);
        let _ = vfs.write_file(&bin_path, content.as_bytes());

        // Mark as installed
        registry.set(installed_key.as_bytes(), RegistryData::Bool(true), 0);

        Ok(())
    }

    /// Remove a package
    pub fn remove(vfs: &VfsManager, registry: &MRegistry, name: &str) -> Result<(), MpkgError> {
        let installed_key = format!("/packages/{}/installed", name);
        if registry.get(installed_key.as_bytes()).is_err() {
            return Err(MpkgError::NotFound);
        }

        // Remove stub file
        let bin_path = format!("/bin/{}", name);
        let _ = vfs.unlink(&bin_path);

        // Mark as removed
        let _ = registry.delete(installed_key.as_bytes(), 0);

        Ok(())
    }

    /// Search available packages by keyword
    pub fn search(registry: &MRegistry, keyword: &str) -> Vec<PackageInfo> {
        let mut results = Vec::new();
        let keys = registry.list_keys();

        let mut seen: Vec<String> = Vec::new();
        for key in &keys {
            if let Ok(key_str) = core::str::from_utf8(key) {
                if key_str.starts_with("/packages/") && key_str.ends_with("/name") {
                    let parts: Vec<&str> = key_str.split('/').collect();
                    if parts.len() >= 3 {
                        let pkg_name = parts[2];
                        if keyword.is_empty() || pkg_name.contains(keyword) {
                            let name_s = pkg_name.to_string();
                            if !seen.contains(&name_s) {
                                seen.push(name_s);
                                if let Some(info) = Self::get_available(registry, pkg_name) {
                                    results.push(info);
                                }
                            }
                        }
                    }
                }
            }
        }

        results
    }

    /// List installed packages
    pub fn list_installed(registry: &MRegistry) -> Vec<PackageInfo> {
        let mut results = Vec::new();
        let keys = registry.list_keys();

        for key in &keys {
            if let Ok(key_str) = core::str::from_utf8(key) {
                if key_str.starts_with("/packages/") && key_str.ends_with("/installed") {
                    if registry.get(key.as_slice()).is_ok() {
                        let parts: Vec<&str> = key_str.split('/').collect();
                        if parts.len() >= 3 {
                            if let Some(info) = Self::get_available(registry, parts[2]) {
                                results.push(info);
                            }
                        }
                    }
                }
            }
        }

        results
    }

    /// Get package info
    pub fn info(registry: &MRegistry, name: &str) -> Option<PackageInfo> {
        Self::get_available(registry, name)
    }

    /// Get available package metadata from registry
    fn get_available(registry: &MRegistry, name: &str) -> Option<PackageInfo> {
        let name_key = format!("/packages/{}/name", name);
        let version_key = format!("/packages/{}/version", name);
        let desc_key = format!("/packages/{}/description", name);

        let pkg_name = match registry.get(name_key.as_bytes()) {
            Ok(RegistryData::String(s)) => s,
            _ => return None,
        };

        let version = match registry.get(version_key.as_bytes()) {
            Ok(RegistryData::String(s)) => s,
            _ => "0.0.0".to_string(),
        };

        let description = match registry.get(desc_key.as_bytes()) {
            Ok(RegistryData::String(s)) => s,
            _ => String::new(),
        };

        Some(PackageInfo {
            name: pkg_name,
            version,
            description,
            files: Vec::new(),
            deps: Vec::new(),
        })
    }

    /// Seed base packages into the registry
    pub fn seed_base_packages(registry: &MRegistry) {
        let packages: &[(&str, &str, &str)] = &[
            ("mophere-core", "0.1.0", "Core OS libraries"),
            ("mosh", "0.1.0", "Mophere shell"),
            ("fsdriver", "0.1.0", "Filesystem aggregator service"),
            ("ramfs", "0.1.0", "In-memory filesystem provider"),
            ("tty", "0.1.0", "Console I/O service"),
            ("mpkg", "0.1.0", "Package manager"),
            ("phered", "0.1.0", "Service registry"),
            ("mreg", "0.1.0", "M-Registry configuration store"),
        ];

        for &(name, version, desc) in packages {
            let name_key = format!("/packages/{}/name", name);
            let version_key = format!("/packages/{}/version", name);
            let desc_key = format!("/packages/{}/description", name);
            let installed_key = format!("/packages/{}/installed", name);

            registry.set(name_key.as_bytes(), RegistryData::String(name.to_string()), 0);
            registry.set(version_key.as_bytes(), RegistryData::String(version.to_string()), 0);
            registry.set(desc_key.as_bytes(), RegistryData::String(desc.to_string()), 0);
            registry.set(installed_key.as_bytes(), RegistryData::Bool(true), 0);
        }
    }
}
