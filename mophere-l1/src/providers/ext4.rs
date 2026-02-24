//! ext4 filesystem provider (read-only for MVP).
//!
//! Implements FileSystemProvider over a BlockDevice + partition offset.

use super::block::BlockDevice;
use crate::aggregator::Provider;
use crate::services::fsdriver::*;
use mophere_core::types::{Signature, Uid, FileMode, UID_ROOT, GID_ROOT};
use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

const EXT4_SUPER_MAGIC: u16 = 0xEF53;
const EXT4_S_IFDIR: u16 = 0x4000;
const _EXT4_S_IFREG: u16 = 0x8000;
const EXT4_ROOT_INO: u32 = 2;

/// Parsed superblock info
struct SuperBlock {
    block_size: u32,
    inodes_per_group: u32,
    inode_size: u16,
    _blocks_per_group: u32,
    _first_data_block: u32,
    /// 64-bit feature flag
    feat_incompat_64bit: bool,
    desc_size: u16,
}

/// ext4 filesystem backed by a block device partition.
pub struct Ext4Provider {
    dev: Box<dyn BlockDevice>,
    part_start: u64, // partition start in sectors
    sb: SuperBlock,
}

unsafe impl Send for Ext4Provider {}

fn le16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}
fn le32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}
fn le64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off], buf[off+1], buf[off+2], buf[off+3],
        buf[off+4], buf[off+5], buf[off+6], buf[off+7],
    ])
}

impl Ext4Provider {
    /// Create from a block device and partition start LBA.
    pub fn new(dev: Box<dyn BlockDevice>, part_start: u64) -> Result<Self, String> {
        // Read superblock at offset 1024 from partition start
        let sb_sector = part_start + 2; // 1024 bytes = 2 sectors
        let mut buf = alloc::vec![0u8; 1024];
        dev.read_sectors(sb_sector, 2, &mut buf)
            .map_err(|_| String::from("failed to read superblock"))?;

        let magic = le16(&buf, 0x38);
        if magic != EXT4_SUPER_MAGIC {
            return Err(String::from("not ext4"));
        }

        let log_block_size = le32(&buf, 0x18);
        let block_size = 1024u32 << log_block_size;
        let incompat = le32(&buf, 0x60);
        let is_64bit = incompat & 0x80 != 0;
        let desc_size = if is_64bit { le16(&buf, 0xFE).max(32) } else { 32 };

        let sb = SuperBlock {
            block_size,
            inodes_per_group: le32(&buf, 0x28),
            inode_size: le16(&buf, 0x58),
            _blocks_per_group: le32(&buf, 0x20),
            _first_data_block: le32(&buf, 0x14),
            feat_incompat_64bit: is_64bit,
            desc_size,
        };

        Ok(Self { dev, part_start, sb })
    }

    /// Read a filesystem block into buf.
    fn read_block(&self, block: u64, buf: &mut [u8]) -> Result<(), FsError> {
        let byte_off = block * self.sb.block_size as u64;
        let sector = self.part_start + byte_off / 512;
        let count = (self.sb.block_size / 512) as u32;
        self.dev.read_sectors(sector, count, buf)
            .map_err(|_| FsError::IoError)
    }

    /// Read raw bytes at a filesystem byte offset.
    fn read_bytes(&self, offset: u64, buf: &mut [u8]) -> Result<(), FsError> {
        let abs = self.part_start * 512 + offset;
        let sector = abs / 512;
        let off_in_sector = (abs % 512) as usize;
        let sectors = ((off_in_sector + buf.len() + 511) / 512) as u32;
        let mut tmp = alloc::vec![0u8; sectors as usize * 512];
        self.dev.read_sectors(sector, sectors, &mut tmp)
            .map_err(|_| FsError::IoError)?;
        buf.copy_from_slice(&tmp[off_in_sector..off_in_sector + buf.len()]);
        Ok(())
    }

    /// Read an inode by number. Returns raw inode bytes.
    fn read_inode_raw(&self, ino: u32) -> Result<Vec<u8>, FsError> {
        let group = (ino - 1) / self.sb.inodes_per_group;
        let index = (ino - 1) % self.sb.inodes_per_group;

        // Read block group descriptor
        let desc_block = if self.sb.block_size == 1024 { 2 } else { 1 };
        let desc_off = desc_block as u64 * self.sb.block_size as u64
            + group as u64 * self.sb.desc_size as u64;
        let mut desc = alloc::vec![0u8; self.sb.desc_size as usize];
        self.read_bytes(desc_off, &mut desc)?;

        // Inode table block (lo + hi for 64-bit)
        let itab_lo = le32(&desc, 8) as u64;
        let itab = if self.sb.feat_incompat_64bit && self.sb.desc_size >= 64 {
            itab_lo | ((le32(&desc, 40) as u64) << 32)
        } else {
            itab_lo
        };

        let inode_off = itab * self.sb.block_size as u64
            + index as u64 * self.sb.inode_size as u64;
        let mut raw = alloc::vec![0u8; self.sb.inode_size as usize];
        self.read_bytes(inode_off, &mut raw)?;
        Ok(raw)
    }

    /// Read all data blocks of an inode using its extent tree.
    fn read_inode_data(&self, inode: &[u8]) -> Result<Vec<u8>, FsError> {
        let size_lo = le32(inode, 4) as u64;
        let size_hi = le32(inode, 108) as u64;
        let size = size_lo | (size_hi << 32);
        if size == 0 { return Ok(Vec::new()); }

        // i_block starts at offset 40, 60 bytes
        let iblock = &inode[40..100];

        // Check extent magic
        if le16(iblock, 0) != 0xF30A {
            return Err(FsError::IoError); // not extent tree
        }

        let mut data = Vec::new();
        self.read_extents(iblock, size as usize, &mut data)?;
        data.truncate(size as usize);
        Ok(data)
    }

    /// Recursively read extent tree nodes.
    fn read_extents(&self, header: &[u8], max: usize, out: &mut Vec<u8>) -> Result<(), FsError> {
        let entries = le16(header, 2) as usize;
        let depth = le16(header, 6);
        let bs = self.sb.block_size as usize;

        if depth == 0 {
            // Leaf: extent entries at offset 12, each 12 bytes
            for i in 0..entries {
                if out.len() >= max { break; }
                let off = 12 + i * 12;
                let len = le16(header, off + 4) as usize;
                let start_lo = le32(header, off + 8) as u64;
                let start_hi = le16(header, off + 6) as u64;
                let start = start_lo | (start_hi << 32);

                for b in 0..len {
                    if out.len() >= max { break; }
                    let mut blk = alloc::vec![0u8; bs];
                    self.read_block(start + b as u64, &mut blk)?;
                    let take = (max - out.len()).min(bs);
                    out.extend_from_slice(&blk[..take]);
                }
            }
        } else {
            // Internal: index entries at offset 12, each 12 bytes
            for i in 0..entries {
                if out.len() >= max { break; }
                let off = 12 + i * 12;
                let child_lo = le32(header, off + 4) as u64;
                let child_hi = le16(header, off + 8) as u64;
                let child_block = child_lo | (child_hi << 32);

                let mut node = alloc::vec![0u8; bs];
                self.read_block(child_block, &mut node)?;
                self.read_extents(&node, max, out)?;
            }
        }
        Ok(())
    }

    /// Lookup inode number by path from root.
    fn lookup_path(&self, path: &str) -> Result<u32, FsError> {
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let mut ino = EXT4_ROOT_INO;
        for name in parts {
            let raw = self.read_inode_raw(ino)?;
            if le16(&raw, 0) & EXT4_S_IFDIR == 0 { return Err(FsError::NotDirectory); }
            let dir_data = self.read_inode_data(&raw)?;
            ino = self.find_dir_entry(&dir_data, name)?;
        }
        Ok(ino)
    }

    fn find_dir_entry(&self, data: &[u8], name: &str) -> Result<u32, FsError> {
        let mut pos = 0usize;
        while pos + 8 <= data.len() {
            let d_ino = le32(data, pos);
            let rec_len = le16(data, pos + 4) as usize;
            let name_len = data[pos + 6] as usize;
            if rec_len == 0 { break; }
            if d_ino != 0 && name_len > 0 && pos + 8 + name_len <= data.len() {
                if &data[pos + 8..pos + 8 + name_len] == name.as_bytes() {
                    return Ok(d_ino);
                }
            }
            pos += rec_len;
        }
        Err(FsError::NotFound)
    }

    fn parse_dir_entries(&self, data: &[u8]) -> Vec<DirEntry> {
        let mut entries = Vec::new();
        let mut pos = 0usize;
        while pos + 8 <= data.len() {
            let d_ino = le32(data, pos);
            let rec_len = le16(data, pos + 4) as usize;
            let name_len = data[pos + 6] as usize;
            let file_type = data[pos + 7];
            if rec_len == 0 { break; }
            if d_ino != 0 && name_len > 0 && pos + 8 + name_len <= data.len() {
                if let Ok(name) = core::str::from_utf8(&data[pos + 8..pos + 8 + name_len]) {
                    if name != "." && name != ".." {
                        entries.push(DirEntry {
                            name: name.to_string(),
                            is_dir: file_type == 2,
                            size: 0,
                            owner_uid: UID_ROOT, owner_gid: GID_ROOT,
                            mode: if file_type == 2 { FileMode::DIR_DEFAULT } else { FileMode::FILE_DEFAULT },
                        });
                    }
                }
            }
            pos += rec_len;
        }
        entries
    }
}

impl Provider for Ext4Provider {
    fn name(&self) -> &str { "ext4.k" }
    fn signature(&self) -> Signature { Signature::S1 }
    fn priority(&self) -> u8 { 40 }
}

impl FileSystemProvider for Ext4Provider {
    fn open(&self, _path: &str, _flags: OpenFlags) -> Result<FileHandle, FsError> {
        Err(FsError::PermissionDenied) // use read_file/write_file for MVP
    }
    fn read(&self, _handle: FileHandle, _buf: &mut [u8]) -> Result<usize, FsError> {
        Err(FsError::PermissionDenied)
    }
    fn write(&self, _handle: FileHandle, _buf: &[u8]) -> Result<usize, FsError> {
        Err(FsError::PermissionDenied)
    }
    fn close(&self, _handle: FileHandle) -> Result<(), FsError> { Ok(()) }

    fn stat(&self, path: &str) -> Result<FileStat, FsError> {
        let ino = self.lookup_path(path)?;
        let raw = self.read_inode_raw(ino)?;
        let mode_raw = le16(&raw, 0);
        let size = le32(&raw, 4) as u64 | ((le32(&raw, 108) as u64) << 32);
        let is_dir = mode_raw & EXT4_S_IFDIR != 0;
        let uid = le16(&raw, 2) as u32;
        let gid = le16(&raw, 24) as u32;
        Ok(FileStat {
            size: size as usize,
            is_dir,
            owner_uid: uid,
            owner_gid: gid,
            mode: if is_dir { FileMode::DIR_DEFAULT } else { FileMode::FILE_DEFAULT },
        })
    }

    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, FsError> {
        let ino = if path.is_empty() || path == "/" {
            EXT4_ROOT_INO
        } else {
            self.lookup_path(path)?
        };
        let raw = self.read_inode_raw(ino)?;
        if le16(&raw, 0) & EXT4_S_IFDIR == 0 { return Err(FsError::NotDirectory); }
        let data = self.read_inode_data(&raw)?;
        Ok(self.parse_dir_entries(&data))
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>, FsError> {
        let ino = self.lookup_path(path)?;
        let raw = self.read_inode_raw(ino)?;
        if le16(&raw, 0) & EXT4_S_IFDIR != 0 { return Err(FsError::IsDirectory); }
        self.read_inode_data(&raw)
    }

    // Read-only for MVP — write ops return errors
    fn mkdir(&self, _path: &str) -> Result<(), FsError> { Err(FsError::PermissionDenied) }
    fn unlink(&self, _path: &str) -> Result<(), FsError> { Err(FsError::PermissionDenied) }
    fn write_file(&self, _path: &str, _data: &[u8]) -> Result<(), FsError> { Err(FsError::PermissionDenied) }
    fn chmod(&self, _path: &str, _mode: FileMode) -> Result<(), FsError> { Err(FsError::PermissionDenied) }
    fn chown(&self, _path: &str, _new_uid: Uid) -> Result<(), FsError> { Err(FsError::PermissionDenied) }
}
