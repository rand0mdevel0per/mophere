//! Core types for Mophere OS
//! 
//! This module defines the fundamental types used across L0, L1, and IPC layers.

/// Process ID
/// 
/// Mophere uses a 64-bit PID space.
/// - 0..2^63-1: Real PIDs
/// - 2^63..2^64-1: Shadow PIDs (for IPC)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pid(pub u64);

/// Maximum value for a real PID
pub const PID_REAL_MAX: u64 = 0x7FFF_FFFF_FFFF_FFFF;

/// Base value for shadow PIDs (high bit set)
pub const PID_SHADOW_BASE: u64 = 0x8000_0000_0000_0000;

/// Service Identifier
/// 
/// Unique 64-bit identifier for L1 services.
pub type ServiceId = u64;

/// Virtual Address
///
/// Mophere uses 64-bit unsigned integers for virtual addresses.
/// The high bit (bit 63) distinguishes address spaces:
/// - 0x0000..0x7FFF_FFFF_FFFF_FFFF: Process private memory
/// - 0x8000..0xFFFF_FFFF_FFFF_FFFF: IPC shared memory (negative when cast to i64)
pub type VAddr = u64;

/// Physical Address
pub type PhysAddr = u64;

/// User ID (0 = root)
pub type Uid = u32;

/// Group ID (0 = root/wheel)
pub type Gid = u32;

/// Well-known UIDs
pub const UID_ROOT: Uid = 0;
pub const UID_NOBODY: Uid = 65534;

/// Well-known GIDs
pub const GID_ROOT: Gid = 0;
pub const GID_WHEEL: Gid = 1;

/// Caller credentials — flows through IPC/servcall messages
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct CallerCred {
    pub uid: Uid,
    pub gid: Gid,
    pub pid: Pid,
}

impl CallerCred {
    pub const ROOT: Self = Self { uid: 0, gid: 0, pid: Pid(0) };

    pub fn is_root(&self) -> bool {
        self.uid == UID_ROOT
    }
}

/// Unix-style file permission mode (rwxrwxrwx)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct FileMode(pub u16);

impl FileMode {
    // Permission bits
    pub const OWNER_READ:  u16 = 0o400;
    pub const OWNER_WRITE: u16 = 0o200;
    pub const OWNER_EXEC:  u16 = 0o100;
    pub const GROUP_READ:  u16 = 0o040;
    pub const GROUP_WRITE: u16 = 0o020;
    pub const GROUP_EXEC:  u16 = 0o010;
    pub const OTHER_READ:  u16 = 0o004;
    pub const OTHER_WRITE: u16 = 0o002;
    pub const OTHER_EXEC:  u16 = 0o001;
    pub const SETUID:      u16 = 0o4000;

    /// Default directory permissions: rwxr-xr-x
    pub const DIR_DEFAULT: Self = Self(0o755);
    /// Default file permissions: rw-r--r--
    pub const FILE_DEFAULT: Self = Self(0o644);
    /// Root-only: rwx------
    pub const ROOT_ONLY: Self = Self(0o700);

    /// Check if a caller with given uid/gid can read
    pub fn can_read(&self, caller_uid: Uid, caller_gid: Gid, owner_uid: Uid, owner_gid: Gid) -> bool {
        if caller_uid == UID_ROOT { return true; }
        if caller_uid == owner_uid { return self.0 & Self::OWNER_READ != 0; }
        if caller_gid == owner_gid { return self.0 & Self::GROUP_READ != 0; }
        self.0 & Self::OTHER_READ != 0
    }

    /// Check if a caller with given uid/gid can write
    pub fn can_write(&self, caller_uid: Uid, caller_gid: Gid, owner_uid: Uid, owner_gid: Gid) -> bool {
        if caller_uid == UID_ROOT { return true; }
        if caller_uid == owner_uid { return self.0 & Self::OWNER_WRITE != 0; }
        if caller_gid == owner_gid { return self.0 & Self::GROUP_WRITE != 0; }
        self.0 & Self::OTHER_WRITE != 0
    }

    /// Check if a caller with given uid/gid can execute
    pub fn can_exec(&self, caller_uid: Uid, caller_gid: Gid, owner_uid: Uid, owner_gid: Gid) -> bool {
        if caller_uid == UID_ROOT { return true; }
        if caller_uid == owner_uid { return self.0 & Self::OWNER_EXEC != 0; }
        if caller_gid == owner_gid { return self.0 & Self::GROUP_EXEC != 0; }
        self.0 & Self::OTHER_EXEC != 0
    }
}

/// Signature Level
/// 
/// Defines the trust level of a signed module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Signature {
    /// S1: Root/Internal (Kernel, Core Services) - Highest trust
    S1 = 0,
    /// S2: Enterprise/CA (Hardware Vendors)
    S2 = 1,
    /// S3: Organization (Open Source Projects)
    S3 = 2,
    /// S4: Individual (Personal Projects) - Lowest trust
    S4 = 3,
}

impl Pid {
    /// Convert a real PID to its shadow counterpart
    #[inline]
    pub const fn to_shadow(self) -> Self {
        Self(self.0 | PID_SHADOW_BASE)
    }

    /// Convert a shadow PID back to a real PID
    #[inline]
    pub const fn from_shadow(self) -> Self {
        Self(self.0 & PID_REAL_MAX)
    }

    /// Check if this is a shadow PID
    #[inline]
    pub const fn is_shadow(self) -> bool {
        (self.0 & PID_SHADOW_BASE) != 0
    }
}

impl From<u64> for Pid {
    fn from(v: u64) -> Self { Self(v) }
}
