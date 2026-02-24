//! fsdriver.k - Filesystem Aggregator Service
//!
//! Routes VFS operations to registered filesystem providers (btrfs.k, ext4.k, etc.)
//! Uses mount-based routing logic on top of the generic aggregator.

use crate::aggregator::{Aggregator, Provider};
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::boxed::Box;

use mophere_core::types::{Uid, Gid, FileMode};

/// File Handle (virtual identifier)
pub type FileHandle = u64;

/// Flags for opening files
#[derive(Debug, Clone, Copy)]
pub struct OpenFlags {
    pub read: bool,
    pub write: bool,
    pub create: bool,
}

/// File metadata
#[derive(Debug, Clone)]
pub struct FileStat {
    pub size: usize,
    pub is_dir: bool,
    pub owner_uid: Uid,
    pub owner_gid: Gid,
    pub mode: FileMode,
}

/// Directory entry
#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: usize,
    pub owner_uid: Uid,
    pub owner_gid: Gid,
    pub mode: FileMode,
}

/// Trait specific to filesystem providers
pub trait FileSystemProvider: Provider {
    fn open(&self, path: &str, flags: OpenFlags) -> Result<FileHandle, FsError>;
    fn read(&self, handle: FileHandle, buf: &mut [u8]) -> Result<usize, FsError>;
    fn write(&self, handle: FileHandle, buf: &[u8]) -> Result<usize, FsError>;
    fn close(&self, handle: FileHandle) -> Result<(), FsError>;
    fn stat(&self, path: &str) -> Result<FileStat, FsError>;
    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, FsError>;
    fn mkdir(&self, path: &str) -> Result<(), FsError>;
    fn unlink(&self, path: &str) -> Result<(), FsError>;
    fn write_file(&self, path: &str, data: &[u8]) -> Result<(), FsError>;
    fn read_file(&self, path: &str) -> Result<Vec<u8>, FsError>;
    fn chmod(&self, path: &str, mode: FileMode) -> Result<(), FsError>;
    fn chown(&self, path: &str, new_uid: Uid) -> Result<(), FsError>;
}

#[derive(Debug)]
pub enum FsError {
    NotFound,
    PermissionDenied,
    IoError,
    NoProvider,
    AlreadyExists,
    NotEmpty,
    IsDirectory,
    NotDirectory,
}

/// The fsdriver.k service
pub struct FsDriver {
    aggregator: Aggregator<dyn FileSystemProvider>,
    mount_table: BTreeMap<String, String>, // path prefix -> provider name
}

impl FsDriver {
    pub fn new() -> Self {
        Self {
            aggregator: Aggregator::new(),
            mount_table: BTreeMap::new(),
        }
    }

    /// Register a filesystem provider
    pub fn register_provider(&mut self, provider: Box<dyn FileSystemProvider>) -> Result<(), crate::aggregator::AggregatorError> {
        self.aggregator.register_provider(provider)
    }

    /// Mount a specific provider to a path
    pub fn mount(&mut self, path: String, provider_name: String) -> Result<(), FsError> {
        self.mount_table.insert(path, provider_name);
        Ok(())
    }

    /// Helper: Resolve path to (Provider, RelativePath)
    fn resolve<'a>(&'a self, path: &str) -> Option<(&'a dyn FileSystemProvider, String)> {
        let mut best_match_len = 0;
        let mut best_provider_name = None;
        let mut best_mount_path = "";

        for (mount_path, provider_name) in &self.mount_table {
            if path.starts_with(mount_path.as_str()) || (mount_path == "/" && !path.is_empty()) {
                let len = mount_path.len();
                if len >= best_match_len {
                    best_match_len = len;
                    best_provider_name = Some(provider_name);
                    best_mount_path = mount_path;
                }
            }
        }

        if let Some(name) = best_provider_name {
            let rel_path = if best_mount_path == "/" {
                path.strip_prefix('/').unwrap_or(path).to_string()
            } else if path.starts_with(best_mount_path) {
                let stripped = &path[best_mount_path.len()..];
                stripped.strip_prefix('/').unwrap_or(stripped).to_string()
            } else {
                path.to_string()
            };

            if let Some(provider) = self.aggregator.get_provider(name) {
                return Some((provider, rel_path));
            }
        }

        None
    }

    pub fn open(&self, path: &str, flags: OpenFlags) -> Result<FileHandle, FsError> {
        if let Some((provider, rel_path)) = self.resolve(path) {
            provider.open(&rel_path, flags)
        } else {
            Err(FsError::NoProvider)
        }
    }

    pub fn read(&self, path: &str, handle: FileHandle, buf: &mut [u8]) -> Result<usize, FsError> {
        if let Some((provider, _)) = self.resolve(path) {
            provider.read(handle, buf)
        } else {
            Err(FsError::NoProvider)
        }
    }

    pub fn write_handle(&self, path: &str, handle: FileHandle, buf: &[u8]) -> Result<usize, FsError> {
        if let Some((provider, _)) = self.resolve(path) {
            provider.write(handle, buf)
        } else {
            Err(FsError::NoProvider)
        }
    }

    pub fn close(&self, path: &str, handle: FileHandle) -> Result<(), FsError> {
        if let Some((provider, _)) = self.resolve(path) {
            provider.close(handle)
        } else {
            Err(FsError::NoProvider)
        }
    }

    pub fn stat(&self, path: &str) -> Result<FileStat, FsError> {
        if let Some((provider, rel_path)) = self.resolve(path) {
            provider.stat(&rel_path)
        } else {
            Err(FsError::NoProvider)
        }
    }

    pub fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, FsError> {
        if let Some((provider, rel_path)) = self.resolve(path) {
            provider.readdir(&rel_path)
        } else {
            Err(FsError::NoProvider)
        }
    }

    pub fn mkdir(&self, path: &str) -> Result<(), FsError> {
        if let Some((provider, rel_path)) = self.resolve(path) {
            provider.mkdir(&rel_path)
        } else {
            Err(FsError::NoProvider)
        }
    }

    pub fn unlink(&self, path: &str) -> Result<(), FsError> {
        if let Some((provider, rel_path)) = self.resolve(path) {
            provider.unlink(&rel_path)
        } else {
            Err(FsError::NoProvider)
        }
    }

    pub fn write_file(&self, path: &str, data: &[u8]) -> Result<(), FsError> {
        if let Some((provider, rel_path)) = self.resolve(path) {
            provider.write_file(&rel_path, data)
        } else {
            Err(FsError::NoProvider)
        }
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, FsError> {
        if let Some((provider, rel_path)) = self.resolve(path) {
            provider.read_file(&rel_path)
        } else {
            Err(FsError::NoProvider)
        }
    }

    pub fn chmod(&self, path: &str, mode: FileMode) -> Result<(), FsError> {
        if let Some((provider, rel_path)) = self.resolve(path) {
            provider.chmod(&rel_path, mode)
        } else {
            Err(FsError::NoProvider)
        }
    }

    pub fn chown(&self, path: &str, new_uid: Uid) -> Result<(), FsError> {
        if let Some((provider, rel_path)) = self.resolve(path) {
            provider.chown(&rel_path, new_uid)
        } else {
            Err(FsError::NoProvider)
        }
    }
}
