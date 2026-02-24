//! GPT partition table parser.

use super::block::{BlockDevice, BlockError};
use alloc::vec;

const GPT_SIGNATURE: u64 = 0x5452415020494645; // "EFI PART"
const LINUX_FS_GUID: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
    0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];

#[derive(Debug, Clone)]
pub struct GptPartition {
    pub type_guid: [u8; 16],
    pub start_lba: u64,
    pub end_lba: u64,
}

/// Parse GPT and return all Linux filesystem partitions.
pub fn find_linux_partitions(dev: &dyn BlockDevice) -> Result<alloc::vec::Vec<GptPartition>, BlockError> {
    let mut hdr = vec![0u8; 512];
    dev.read_sectors(1, 1, &mut hdr)?;

    let sig = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
    if sig != GPT_SIGNATURE {
        return Err(BlockError::IoError);
    }

    let entry_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
    let entry_count = u32::from_le_bytes(hdr[80..84].try_into().unwrap());
    let entry_size = u32::from_le_bytes(hdr[84..88].try_into().unwrap());

    let total_bytes = entry_count as usize * entry_size as usize;
    let sectors = ((total_bytes + 511) / 512) as u32;
    let mut entries_buf = vec![0u8; sectors as usize * 512];
    dev.read_sectors(entry_lba, sectors, &mut entries_buf)?;

    let mut result = alloc::vec::Vec::new();
    for i in 0..entry_count as usize {
        let off = i * entry_size as usize;
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&entries_buf[off..off + 16]);

        if type_guid == [0u8; 16] { continue; }

        let start_lba = u64::from_le_bytes(entries_buf[off + 32..off + 40].try_into().unwrap());
        let end_lba = u64::from_le_bytes(entries_buf[off + 40..off + 48].try_into().unwrap());

        if type_guid == LINUX_FS_GUID {
            result.push(GptPartition { type_guid, start_lba, end_lba });
        }
    }
    Ok(result)
}
