//! VFS Manager
//!
//! Client-side VFS library that talks to fsdriver.k.
//! In a real L2 process, this would be a library wrapping IPC calls.
//! Here, we simulate it by holding a reference to FsDriver.

use mophere_l1::services::fsdriver::{FsDriver, FileHandle, OpenFlags, FsError};

use alloc::sync::Arc;
use spin::Mutex;

pub struct VfsManager {
    // In real OS, this would be a handle to the IPC channel
    // For MVP, direct reference to the service instance
    driver: Arc<Mutex<FsDriver>>,
}

impl VfsManager {
    pub fn new(driver: Arc<Mutex<FsDriver>>) -> Self {
        Self { driver }
    }

    pub fn open(&self, path: &str, flags: OpenFlags) -> Result<FileHandle, FsError> {
        // 1. Resolve path to mount point (happens in fsdriver for now)
        // 2. Wrap IPC call
        self.driver.lock().open(path, flags)
    }
}
