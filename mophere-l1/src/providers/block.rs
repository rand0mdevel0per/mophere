//! Block device abstraction.

#[derive(Debug)]
pub enum BlockError {
    IoError,
    OutOfRange,
    NotReady,
}

impl core::fmt::Display for BlockError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::IoError => write!(f, "I/O error"),
            Self::OutOfRange => write!(f, "out of range"),
            Self::NotReady => write!(f, "not ready"),
        }
    }
}

/// Sector-based block device interface.
pub trait BlockDevice: Send {
    fn read_sectors(&self, lba: u64, count: u32, buf: &mut [u8]) -> Result<(), BlockError>;
    fn write_sectors(&self, lba: u64, count: u32, buf: &[u8]) -> Result<(), BlockError>;
    fn sector_size(&self) -> u32 { 512 }
    fn sector_count(&self) -> u64;
}

/// Read arbitrary byte range from a block device.
pub fn read_bytes(
    dev: &dyn BlockDevice, offset: u64, buf: &mut [u8],
) -> Result<(), BlockError> {
    let ss = dev.sector_size() as u64;
    let start_lba = offset / ss;
    let start_off = (offset % ss) as usize;
    let total = start_off + buf.len();
    let sectors = ((total + ss as usize - 1) / ss as usize) as u32;

    let mut tmp = alloc::vec![0u8; sectors as usize * ss as usize];
    dev.read_sectors(start_lba, sectors, &mut tmp)?;
    buf.copy_from_slice(&tmp[start_off..start_off + buf.len()]);
    Ok(())
}
