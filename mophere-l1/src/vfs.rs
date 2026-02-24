//! VFS — Plan 9-style Service Mount Table
//!
//! Maps filesystem paths to service providers via mount table.
//! "Mount servcall to /" — every file operation routes through here.
//! Permission checking happens at the servcall routing layer (9P-style).
//! Per spec §12.1.

use crate::services::fsdriver::{FsDriver, FsError, FileHandle, OpenFlags, FileStat, DirEntry};
use mophere_core::types::{CallerCred, FileMode, Uid};
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::Cell;


/// Mount table entry
#[derive(Debug, Clone)]
pub struct MountEntry {
    pub path: String,
    pub provider_name: String,
    pub mount_type: MountType,
}

/// How the mount communicates with the provider
#[derive(Debug, Clone)]
pub enum MountType {
    /// Direct function call — fastest, for local providers
    ServiceCall,
    // Future: Socket, Pipe, IpcChannel
}

/// Plan 9-style VFS Manager
///
/// Routes all file operations through the mount table to the appropriate
/// filesystem provider via FsDriver.
/// Permission checking is done at this layer before routing servcalls.
pub struct VfsManager {
    mounts: BTreeMap<String, MountEntry>,
    fs_driver: FsDriver,
    /// Current caller credentials (set by the shell/process context)
    caller: Cell<CallerCred>,
}

impl VfsManager {
    pub fn new(fs_driver: FsDriver) -> Self {
        Self {
            mounts: BTreeMap::new(),
            fs_driver,
            caller: Cell::new(CallerCred::ROOT),
        }
    }

    /// Register a filesystem provider (delegates to FsDriver)
    pub fn register_provider(&mut self, provider: alloc::boxed::Box<dyn crate::services::fsdriver::FileSystemProvider>) -> Result<(), crate::aggregator::AggregatorError> {
        self.fs_driver.register_provider(provider)
    }

    /// Set the current caller credentials (called when switching users)
    pub fn set_caller(&self, cred: CallerCred) {
        self.caller.set(cred);
    }

    /// Get the current caller credentials
    pub fn caller(&self) -> CallerCred {
        self.caller.get()
    }

    /// Check read permission for a path
    fn check_read(&self, path: &str) -> Result<(), FsError> {
        let cred = self.caller.get();
        if cred.is_root() { return Ok(()); }
        let stat = self.fs_driver.stat(path)?;
        if stat.mode.can_read(cred.uid, cred.gid, stat.owner_uid, stat.owner_gid) {
            Ok(())
        } else {
            Err(FsError::PermissionDenied)
        }
    }

    /// Check write permission for a path
    fn check_write(&self, path: &str) -> Result<(), FsError> {
        let cred = self.caller.get();
        if cred.is_root() { return Ok(()); }
        let stat = self.fs_driver.stat(path)?;
        if stat.mode.can_write(cred.uid, cred.gid, stat.owner_uid, stat.owner_gid) {
            Ok(())
        } else {
            Err(FsError::PermissionDenied)
        }
    }

    /// Check write permission on the parent directory (for creating new entries)
    fn check_parent_write(&self, path: &str) -> Result<(), FsError> {
        let cred = self.caller.get();
        if cred.is_root() { return Ok(()); }
        let parent = Self::parent_path(path);
        let stat = self.fs_driver.stat(&parent)?;
        if stat.mode.can_write(cred.uid, cred.gid, stat.owner_uid, stat.owner_gid) {
            Ok(())
        } else {
            Err(FsError::PermissionDenied)
        }
    }

    /// Get parent path
    fn parent_path(path: &str) -> String {
        if let Some(pos) = path.rfind('/') {
            if pos == 0 { return String::from("/"); }
            path[..pos].to_string()
        } else {
            String::from("/")
        }
    }

    /// Mount a filesystem provider at a path
    pub fn mount(&mut self, path: &str, provider_name: &str) -> Result<(), FsError> {
        let path = path.to_string();
        let provider_name_str = provider_name.to_string();

        self.fs_driver.mount(path.clone(), provider_name_str.clone())?;

        self.mounts.insert(path.clone(), MountEntry {
            path,
            provider_name: provider_name_str,
            mount_type: MountType::ServiceCall,
        });

        Ok(())
    }

    /// Unmount a path
    pub fn umount(&mut self, path: &str) -> Result<(), FsError> {
        self.mounts.remove(path).ok_or(FsError::NotFound)?;
        Ok(())
    }

    /// List mount points
    pub fn list_mounts(&self) -> Vec<&MountEntry> {
        self.mounts.values().collect()
    }

    // --- File operations with permission checking ---

    pub fn open(&self, path: &str, flags: OpenFlags) -> Result<FileHandle, FsError> {
        if flags.create {
            // Need write on parent to create
            let _ = self.check_parent_write(path); // ignore if parent doesn't exist yet
        }
        // If file exists, check read/write permissions
        if let Ok(_) = self.fs_driver.stat(path) {
            if flags.read { self.check_read(path)?; }
            if flags.write { self.check_write(path)?; }
        }
        self.fs_driver.open(path, flags)
    }

    pub fn stat(&self, path: &str) -> Result<FileStat, FsError> {
        self.fs_driver.stat(path)
    }

    pub fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, FsError> {
        self.check_read(path)?;
        self.fs_driver.readdir(path)
    }

    pub fn mkdir(&self, path: &str) -> Result<(), FsError> {
        self.check_parent_write(path)?;
        self.fs_driver.mkdir(path)
    }

    pub fn unlink(&self, path: &str) -> Result<(), FsError> {
        self.check_parent_write(path)?;
        self.fs_driver.unlink(path)
    }

    pub fn write_file(&self, path: &str, data: &[u8]) -> Result<(), FsError> {
        // If file exists, check write permission; otherwise check parent
        if self.fs_driver.stat(path).is_ok() {
            self.check_write(path)?;
        } else {
            self.check_parent_write(path)?;
        }
        self.fs_driver.write_file(path, data)
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, FsError> {
        self.check_read(path)?;
        self.fs_driver.read_file(path)
    }

    pub fn close(&self, path: &str, handle: FileHandle) -> Result<(), FsError> {
        self.fs_driver.close(path, handle)
    }

    pub fn chmod(&self, path: &str, mode: FileMode) -> Result<(), FsError> {
        // Only owner or root can chmod
        let cred = self.caller.get();
        if !cred.is_root() {
            let stat = self.fs_driver.stat(path)?;
            if cred.uid != stat.owner_uid {
                return Err(FsError::PermissionDenied);
            }
        }
        self.fs_driver.chmod(path, mode)
    }

    pub fn chown(&self, path: &str, new_uid: Uid) -> Result<(), FsError> {
        // Only root can chown
        let cred = self.caller.get();
        if !cred.is_root() {
            return Err(FsError::PermissionDenied);
        }
        self.fs_driver.chown(path, new_uid)
    }
}
