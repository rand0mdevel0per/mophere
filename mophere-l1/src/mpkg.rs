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
    pub repo: String,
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

        // Create #!builtin stubs in /bin for each binary the package provides
        for &(bin_name, handler) in Self::package_binaries(name) {
            let bin_path = format!("/bin/{}", bin_name);
            let content = format!("#!builtin {}\n", handler);
            let _ = vfs.write_file(&bin_path, content.as_bytes());
        }

        // Mark as installed
        registry.set(installed_key.as_bytes(), RegistryData::Bool(true), 0);

        Ok(())
    }

    /// Return list of (binary_name, builtin_handler) pairs a package provides.
    /// Arch Linux packages often provide multiple binaries.
    fn package_binaries(name: &str) -> &'static [(&'static str, &'static str)] {
        match name {
            "coreutils" => &[
                ("head", "head"), ("tail", "tail"), ("wc", "wc"),
                ("basename", "basename"), ("dirname", "dirname"),
                ("hostname", "hostname"),
            ],
            "grep" => &[("grep", "grep")],
            "vim" => &[("vi", "vi")],
            "nano" => &[("nano", "vi")],
            "ed" => &[("ed", "vi")],
            "neofetch" => &[("neofetch", "neofetch")],
            "iputils" => &[("ping", "ping")],
            "bind" => &[("nslookup", "nslookup"), ("dig", "nslookup"), ("host", "nslookup")],
            "wget" => &[("wget", "wget")],
            "curl" => &[("curl", "wget")],
            "openssh" => &[("ssh", "ssh"), ("sshd", "sshd"), ("scp", "scp")],
            _ => &[],
        }
    }

    /// Remove a package
    pub fn remove(vfs: &VfsManager, registry: &MRegistry, name: &str) -> Result<(), MpkgError> {
        let installed_key = format!("/packages/{}/installed", name);
        if registry.get(installed_key.as_bytes()).is_err() {
            return Err(MpkgError::NotFound);
        }

        // Remove all binary stubs this package provides
        for &(bin_name, _) in Self::package_binaries(name) {
            let _ = vfs.unlink(&format!("/bin/{}", bin_name));
        }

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

        let repo = match registry.get(format!("/packages/{}/repo", name).as_bytes()) {
            Ok(RegistryData::String(s)) => s,
            _ => String::from("local"),
        };

        Some(PackageInfo {
            name: pkg_name,
            version,
            description,
            files: Vec::new(),
            deps: Vec::new(),
            repo,
        })
    }

    /// Seed repo sources into the registry
    pub fn seed_repos(registry: &MRegistry) {
        // Arch Linux official repos
        let repos: &[(&str, &str)] = &[
            ("core",  "https://geo.mirror.pkgbuild.com/$repo/os/$arch"),
            ("extra", "https://geo.mirror.pkgbuild.com/$repo/os/$arch"),
        ];
        for &(name, url) in repos {
            let nk = format!("/repos/{}/name", name);
            let uk = format!("/repos/{}/url", name);
            registry.set(nk.as_bytes(), RegistryData::String(name.to_string()), 0);
            registry.set(uk.as_bytes(), RegistryData::String(url.to_string()), 0);
        }
        // Mophere native repo (always present)
        registry.set(b"/repos/mophere/name", RegistryData::String("mophere".into()), 0);
        registry.set(b"/repos/mophere/url", RegistryData::String("local://system".into()), 0);
    }

    /// Seed base packages into the registry
    pub fn seed_base_packages(registry: &MRegistry) {
        Self::seed_repos(registry);

        // (name, version, description, category, repo)
        let packages: &[(&str, &str, &str, &str, &str)] = &[
            // ── Mophere native (kernel + services) ──
            ("mophere-l0",      "0.1.0", "Kernel core (scheduler, MPMC, memory)",  "kernel",    "mophere"),
            ("scheduler",       "0.1.0", "Process scheduler",                       "kernel",    "mophere"),
            ("mpmc",            "0.1.0", "Multi-producer multi-consumer IPC router", "kernel",   "mophere"),
            ("iommu",           "0.1.0", "IOMMU memory protection",                 "kernel",    "mophere"),
            ("numa",            "0.1.0", "NUMA-aware scheduler",                    "kernel",    "mophere"),
            ("watchdog",        "0.1.0", "Hardware watchdog system",                "kernel",    "mophere"),
            ("container-rt",    "0.1.0", "Container runtime (L0 segments)",         "kernel",    "mophere"),
            ("acpi",            "0.1.0", "ACPI power management",                   "kernel",    "mophere"),
            ("security-shim",   "0.1.0", "Security verification shim",             "kernel",    "mophere"),
            ("mophere-l1",      "0.1.0", "Service mesh framework",                 "system",    "mophere"),
            ("ioutils",         "0.1.0", "Framebuffer console + keyboard I/O",     "system",    "mophere"),
            ("fsdriver",        "0.1.0", "Filesystem aggregator service",           "system",    "mophere"),
            ("ramfs",           "0.1.0", "In-memory filesystem provider",           "system",    "mophere"),
            ("vfs",             "0.1.0", "Virtual filesystem manager",              "system",    "mophere"),
            ("phered",          "0.1.0", "Service registry + capability manager",   "system",    "mophere"),
            ("mreg",            "0.1.0", "M-Registry configuration store",          "system",    "mophere"),
            ("mosh",            "0.1.0", "Mophere interactive shell",               "system",    "mophere"),
            ("mpkg",            "0.1.0", "Package manager (pacman-compatible)",     "system",    "mophere"),
            ("dman",            "0.1.0", "Service manager (systemd-like)",          "system",    "mophere"),
            ("login",           "0.1.0", "Login service + session management",      "system",    "mophere"),
            ("privmgr",         "0.1.0", "Privilege manager (su/sudo/passwd)",      "system",    "mophere"),
            ("ghost",           "0.1.0", "Certificate revocation sync client",      "security",  "mophere"),
            ("tofu",            "0.1.0", "Trust-on-first-use certificate cache",    "security",  "mophere"),
            ("netstack",        "0.1.0", "TCP/IP network stack (smoltcp)",          "network",   "mophere"),
            ("loopback",        "0.1.0", "Loopback network provider",              "network",   "mophere"),
            ("snp",             "0.1.0", "UEFI SNP network device driver",         "network",   "mophere"),
            ("cinitd",          "0.1.0", "Container init daemon (OCI runtime)",     "container", "mophere"),
            ("podctl",          "0.1.0", "Container management CLI",                "container", "mophere"),
            ("rump-compat",     "0.1.0", "NetBSD Rump Kernel compat layer",        "compat",    "mophere"),
            ("dde-compat",      "0.1.0", "Linux DDE compat layer",                 "compat",    "mophere"),
            ("mophere-core",    "0.1.0", "Core type definitions + constants",       "lib",       "mophere"),
            ("mophere-vfs",     "0.1.0", "VFS permission + inode layer",            "lib",       "mophere"),
            ("mophere-ipc",     "0.1.0", "IPC message types + protocol defs",       "lib",       "mophere"),
            ("mophere-sdk",     "0.1.0", "Service SDK for .k binaries",             "lib",       "mophere"),
            // ── Arch Linux core ──
            ("filesystem",      "2024.11.21-1", "Base Mophere filesystem",                          "base",    "core"),
            ("coreutils",       "9.5-1",   "The basic file, shell and text manipulation utilities",  "base",    "core"),
            ("util-linux",      "2.40.2-1","Miscellaneous system utilities for Linux",               "base",    "core"),
            ("grep",            "3.11-1",  "A string search utility",                                "base",    "core"),
            ("sed",             "4.9-1",   "GNU stream editor",                                      "base",    "core"),
            ("gawk",            "5.3.1-1", "GNU version of awk",                                     "base",    "core"),
            ("findutils",       "4.10.0-1","GNU utilities to locate files",                          "base",    "core"),
            ("tar",             "1.35-2",  "Utility used to store, backup, and transport files",      "base",    "core"),
            ("gzip",            "1.13-1",  "GNU compression utility",                                "base",    "core"),
            ("diffutils",       "3.10-1",  "Utility programs used for creating patch files",          "base",    "core"),
            ("iproute2",        "6.11.0-1","IP Routing Utilities",                                   "network", "core"),
            ("procps-ng",       "4.0.4-3", "Utilities for monitoring your system and its processes",  "base",    "core"),
            // ── Arch Linux extra ──
            ("openssh",         "9.9p1-2", "SSH protocol implementation for remote login",            "network", "extra"),
            ("curl",            "8.11.1-1","Command line tool and library for transferring data with URLs", "network", "extra"),
            ("wget",            "1.24.5-3","Network utility to retrieve files from the Web",          "network", "extra"),
            ("git",             "2.47.1-1","The fast distributed version control system",             "devel",   "extra"),
            ("vim",             "9.1.0877-1","Vi Improved, a highly configurable text editor",        "editor",  "extra"),
            ("nano",            "8.2-1",   "Pstrings text editor",                                   "editor",  "extra"),
            ("ed",              "1.20.2-1","A POSIX-compliant line-oriented text editor",             "editor",  "extra"),
            ("less",            "661-1",   "A terminal based program for viewing text files",         "base",    "extra"),
            ("htop",            "3.3.0-1", "Interactive process viewer",                              "system",  "extra"),
            ("lsof",            "4.99.3-1","Lists open files for running Unix processes",             "system",  "extra"),
            ("strace",          "6.12-1",  "A diagnostic, debugging and instructional userspace tracer","devel", "extra"),
            ("gdb",             "15.2-1",  "The GNU Debugger",                                       "devel",   "extra"),
            ("gcc",             "14.2.1-6","The GNU Compiler Collection - C and C++ frontends",       "devel",   "extra"),
            ("make",            "4.4.1-2", "GNU make utility to maintain groups of programs",         "devel",   "extra"),
            ("rust",            "1.83.0-1","Systems programming language focused on safety",          "devel",   "extra"),
            ("bind",            "9.20.4-1","DNS utilities (dig, host, nslookup)",                     "network", "extra"),
            ("iputils",         "20240905-1","Network monitoring tools, including ping",              "network", "extra"),
            ("traceroute",      "2.1.6-1", "Tracks the route taken by packets over an IP network",   "network", "extra"),
            ("gnu-netcat",      "0.7.1-9", "GNU rewrite of netcat, the network piping application",  "network", "extra"),
            ("neofetch",        "7.1.0-2", "A CLI system information tool written in bash",           "system",  "extra"),
            ("man-db",          "2.13.0-1","A utility for reading man pages",                         "system",  "extra"),
            ("cronie",          "1.7.2-1", "Daemon that runs specified programs at scheduled times",  "system",  "extra"),
            ("syslog-ng",       "4.8.1-3", "Next-generation syslogd with advanced networking",        "system",  "extra"),
            ("logrotate",       "3.22.0-1","Rotates system logs automatically",                       "system",  "extra"),
            ("dhcpcd",          "10.1.0-1","DHCP / DHCPv6 / IPv4LL / IPv6RA client daemon",          "network", "extra"),
            ("ntp",             "4.2.8.p18-1","Network Time Protocol reference implementation",       "network", "extra"),
        ];

        for &(name, version, desc, category, repo) in packages {
            let name_key = format!("/packages/{}/name", name);
            let version_key = format!("/packages/{}/version", name);
            let desc_key = format!("/packages/{}/description", name);
            let cat_key = format!("/packages/{}/category", name);
            let repo_key = format!("/packages/{}/repo", name);
            let installed_key = format!("/packages/{}/installed", name);

            registry.set(name_key.as_bytes(), RegistryData::String(name.to_string()), 0);
            registry.set(version_key.as_bytes(), RegistryData::String(version.to_string()), 0);
            registry.set(desc_key.as_bytes(), RegistryData::String(desc.to_string()), 0);
            registry.set(cat_key.as_bytes(), RegistryData::String(category.to_string()), 0);
            registry.set(repo_key.as_bytes(), RegistryData::String(repo.to_string()), 0);
            // Only mophere-native packages are pre-installed; Arch packages are available-only
            if repo == "mophere" {
                registry.set(installed_key.as_bytes(), RegistryData::Bool(true), 0);
            }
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

    /// List files belonging to an installed package
    pub fn list_files(vfs: &VfsManager, registry: &MRegistry, name: &str) -> Result<Vec<String>, MpkgError> {
        let installed_key = format!("/packages/{}/installed", name);
        if registry.get(installed_key.as_bytes()).is_err() {
            return Err(MpkgError::NotFound);
        }
        let mut files = Vec::new();
        // Check all binaries this package provides
        for &(bin_name, _) in Self::package_binaries(name) {
            let p = format!("/bin/{}", bin_name);
            if vfs.read_file(&p).is_ok() {
                files.push(p);
            }
        }
        Ok(files)
    }

    /// Find which package owns a file path
    pub fn file_owner(vfs: &VfsManager, registry: &MRegistry, path: &str) -> Option<String> {
        let installed = Self::list_installed(registry);
        for pkg in &installed {
            if let Ok(files) = Self::list_files(vfs, registry, &pkg.name) {
                if files.iter().any(|f| f == path) {
                    return Some(pkg.name.clone());
                }
            }
        }
        // Fallback: check if basename matches a package
        if let Some(basename) = path.rsplit('/').next() {
            if Self::get_available(registry, basename).is_some() {
                let installed_key = format!("/packages/{}/installed", basename);
                if registry.get(installed_key.as_bytes()).is_ok() {
                    return Some(basename.to_string());
                }
            }
        }
        None
    }

    /// Clean package cache (remove uninstalled package metadata)
    pub fn clean_cache(registry: &MRegistry) -> usize {
        let keys = registry.list_keys();
        let mut cleaned = 0usize;
        let mut seen: Vec<String> = Vec::new();
        for key in &keys {
            if let Ok(key_str) = core::str::from_utf8(key) {
                if key_str.starts_with("/packages/") && key_str.ends_with("/name") {
                    let parts: Vec<&str> = key_str.split('/').collect();
                    if parts.len() >= 3 {
                        let pkg_name = parts[2].to_string();
                        if !seen.contains(&pkg_name) {
                            seen.push(pkg_name.clone());
                            let installed_key = format!("/packages/{}/installed", pkg_name);
                            if registry.get(installed_key.as_bytes()).is_err() {
                                // Not installed — clean metadata
                                for suffix in &["name", "version", "description", "category", "deps"] {
                                    let k = format!("/packages/{}/{}", pkg_name, suffix);
                                    let _ = registry.delete(k.as_bytes(), 0);
                                }
                                cleaned += 1;
                            }
                        }
                    }
                }
            }
        }
        cleaned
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
pub fn json_extract_str(json: &str, key: &str) -> Option<String> {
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
