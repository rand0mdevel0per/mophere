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
        // (name, version, description, category)
        let packages: &[(&str, &str, &str, &str)] = &[
            // L0 — Kernel subsystems
            ("mophere-l0",      "0.1.0", "Kernel core (scheduler, MPMC, memory)",  "kernel"),
            ("scheduler",       "0.1.0", "Process scheduler",                       "kernel"),
            ("mpmc",            "0.1.0", "Multi-producer multi-consumer IPC router", "kernel"),
            ("iommu",           "0.1.0", "IOMMU memory protection",                 "kernel"),
            ("numa",            "0.1.0", "NUMA-aware scheduler",                    "kernel"),
            ("watchdog",        "0.1.0", "Hardware watchdog system",                "kernel"),
            ("container-rt",    "0.1.0", "Container runtime (L0 segments)",         "kernel"),
            ("acpi",            "0.1.0", "ACPI power management",                   "kernel"),
            ("security-shim",   "0.1.0", "Security verification shim",             "kernel"),
            // L1 — Core services
            ("mophere-l1",      "0.1.0", "Service mesh framework",                 "system"),
            ("ioutils",         "0.1.0", "Framebuffer console + keyboard I/O",     "system"),
            ("fsdriver",        "0.1.0", "Filesystem aggregator service",           "system"),
            ("ramfs",           "0.1.0", "In-memory filesystem provider",           "system"),
            ("vfs",             "0.1.0", "Virtual filesystem manager",              "system"),
            ("phered",          "0.1.0", "Service registry + capability manager",   "system"),
            ("mreg",            "0.1.0", "M-Registry configuration store",          "system"),
            ("mosh",            "0.1.0", "Mophere interactive shell",               "system"),
            ("mpkg",            "0.1.0", "Package manager",                         "system"),
            ("dman",            "0.1.0", "Service manager (systemd-like)",          "system"),
            ("login",           "0.1.0", "Login service + session management",      "system"),
            ("privmgr",         "0.1.0", "Privilege manager (su/sudo/passwd)",      "system"),
            // L1 — Network + security
            ("ghost",           "0.1.0", "Certificate revocation sync client",      "security"),
            ("tofu",            "0.1.0", "Trust-on-first-use certificate cache",    "security"),
            ("netstack",        "0.1.0", "TCP/IP network stack (smoltcp)",          "network"),
            ("loopback",        "0.1.0", "Loopback network provider",              "network"),
            ("snp",             "0.1.0", "UEFI SNP network device driver",         "network"),
            // L1 — Containers + compat
            ("cinitd",          "0.1.0", "Container init daemon (OCI runtime)",     "container"),
            ("podctl",          "0.1.0", "Container management CLI",                "container"),
            ("rump-compat",     "0.1.0", "NetBSD Rump Kernel compat layer",        "compat"),
            ("dde-compat",      "0.1.0", "Linux DDE compat layer",                 "compat"),
            // Utilities
            ("mophere-core",    "0.1.0", "Core type definitions + constants",      "lib"),
            ("mophere-vfs",     "0.1.0", "VFS permission + inode layer",           "lib"),
        ];

        for &(name, version, desc, category) in packages {
            let name_key = format!("/packages/{}/name", name);
            let version_key = format!("/packages/{}/version", name);
            let desc_key = format!("/packages/{}/description", name);
            let cat_key = format!("/packages/{}/category", name);
            let installed_key = format!("/packages/{}/installed", name);

            registry.set(name_key.as_bytes(), RegistryData::String(name.to_string()), 0);
            registry.set(version_key.as_bytes(), RegistryData::String(version.to_string()), 0);
            registry.set(desc_key.as_bytes(), RegistryData::String(desc.to_string()), 0);
            registry.set(cat_key.as_bytes(), RegistryData::String(category.to_string()), 0);
            registry.set(installed_key.as_bytes(), RegistryData::Bool(true), 0);
        }
    }

    /// Register a package from cloud JSON response and install it.
    /// JSON format: {"name":"...","version":"...","description":"...","category":"...","files":"[...]","dependencies":"[...]","size_bytes":N}
    pub fn install_from_remote(vfs: &VfsManager, registry: &MRegistry, json: &str) -> Result<String, MpkgError> {
        let name = json_extract_str(json, "name").ok_or(MpkgError::NotFound)?;
        let version = json_extract_str(json, "version").unwrap_or_else(|| String::from("0.0.0"));
        let description = json_extract_str(json, "description").unwrap_or_default();
        let category = json_extract_str(json, "category").unwrap_or_else(|| String::from("system"));
        let files_raw = json_extract_str(json, "files").unwrap_or_else(|| String::from("[]"));
        let deps_raw = json_extract_str(json, "dependencies").unwrap_or_else(|| String::from("[]"));

        // Check not already installed
        let installed_key = format!("/packages/{}/installed", name);
        if registry.get(installed_key.as_bytes()).is_ok() {
            return Err(MpkgError::AlreadyInstalled);
        }

        // Register package metadata in mreg
        let name_key = format!("/packages/{}/name", name);
        let version_key = format!("/packages/{}/version", name);
        let desc_key = format!("/packages/{}/description", name);
        let cat_key = format!("/packages/{}/category", name);

        registry.set(name_key.as_bytes(), RegistryData::String(name.clone()), 0);
        registry.set(version_key.as_bytes(), RegistryData::String(version.clone()), 0);
        registry.set(desc_key.as_bytes(), RegistryData::String(description), 0);
        registry.set(cat_key.as_bytes(), RegistryData::String(category), 0);

        // Parse files list and create stubs
        let files = parse_json_string_array(&files_raw);
        for file_path in &files {
            let content = format!("# {} ({})\n", name, version);
            let _ = vfs.write_file(file_path, content.as_bytes());
        }
        // If no files listed, create default /bin stub
        if files.is_empty() {
            let bin_path = format!("/bin/{}", name);
            let content = format!("# {} stub\n", name);
            let _ = vfs.write_file(&bin_path, content.as_bytes());
        }

        // Mark as installed
        registry.set(installed_key.as_bytes(), RegistryData::Bool(true), 0);

        // Store dependency info
        let deps = parse_json_string_array(&deps_raw);
        if !deps.is_empty() {
            let deps_key = format!("/packages/{}/deps", name);
            registry.set(deps_key.as_bytes(), RegistryData::String(deps_raw), 0);
        }

        Ok(format!("{} {}", name, version))
    }

    /// Sync available packages from cloud JSON array into registry (without installing).
    /// Used by `mpkg -Sy` to refresh the package database.
    pub fn sync_repo(registry: &MRegistry, json_array: &str) -> usize {
        // Parse JSON array of package objects
        let mut count = 0usize;
        let mut pos = 0;
        while let Some(start) = json_array[pos..].find('{') {
            let abs_start = pos + start;
            if let Some(end) = json_array[abs_start..].find('}') {
                let obj = &json_array[abs_start..abs_start + end + 1];
                if let Some(name) = json_extract_str(obj, "name") {
                    let version = json_extract_str(obj, "version").unwrap_or_else(|| String::from("0.0.0"));
                    let desc = json_extract_str(obj, "description").unwrap_or_default();
                    let cat = json_extract_str(obj, "category").unwrap_or_else(|| String::from("system"));

                    let name_key = format!("/packages/{}/name", name);
                    let ver_key = format!("/packages/{}/version", name);
                    let desc_key = format!("/packages/{}/description", name);
                    let cat_key = format!("/packages/{}/category", name);

                    registry.set(name_key.as_bytes(), RegistryData::String(name), 0);
                    registry.set(ver_key.as_bytes(), RegistryData::String(version), 0);
                    registry.set(desc_key.as_bytes(), RegistryData::String(desc), 0);
                    registry.set(cat_key.as_bytes(), RegistryData::String(cat), 0);
                    count += 1;
                }
                pos = abs_start + end + 1;
            } else {
                break;
            }
        }
        count
    }

    /// Check for upgradable packages (compares installed vs available)
    pub fn check_upgrades(_registry: &MRegistry) -> Vec<(String, String, String)> {
        // In a real system this would compare against the cloud repo.
        // For now, return empty (all packages are at latest version).
        Vec::new()
    }

    /// Simulate system upgrade (mpkg -Syu)
    pub fn upgrade_all(registry: &MRegistry) -> usize {
        let upgrades = Self::check_upgrades(registry);
        upgrades.len()
    }
}

// ── Minimal JSON helpers (no_std, no serde) ─────────────────────────

/// Extract a string value for a given key from a JSON object string.
/// Handles: `"key":"value"` and `"key": "value"`
fn json_extract_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let start = json.find(&needle)?;
    let after_key = start + needle.len();
    // Skip optional whitespace and colon
    let rest = json[after_key..].trim_start();
    let rest = rest.strip_prefix(':')?;
    let rest = rest.trim_start();

    if rest.starts_with('"') {
        // String value
        let inner = &rest[1..];
        let end = inner.find('"')?;
        Some(String::from(&inner[..end]))
    } else if rest.starts_with('[') {
        // Array value — return raw JSON array as string
        let mut depth = 0i32;
        for (i, ch) in rest.char_indices() {
            match ch {
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(String::from(&rest[..i + 1]));
                    }
                }
                _ => {}
            }
        }
        None
    } else {
        // Number or other — read until comma or }
        let end = rest.find(|c: char| c == ',' || c == '}').unwrap_or(rest.len());
        Some(String::from(rest[..end].trim()))
    }
}

/// Parse a JSON string array like `["a","b","c"]` into Vec<String>
fn parse_json_string_array(json: &str) -> Vec<String> {
    let mut result = Vec::new();
    let trimmed = json.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return result;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut pos = 0;
    while pos < inner.len() {
        if let Some(start) = inner[pos..].find('"') {
            let abs_start = pos + start + 1;
            if let Some(end) = inner[abs_start..].find('"') {
                result.push(String::from(&inner[abs_start..abs_start + end]));
                pos = abs_start + end + 1;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    result
}
