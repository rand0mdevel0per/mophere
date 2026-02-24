//! Negative address space mappings for L1 service calls

// Negative address base for syscalls
pub const NEG_SYS_READ: u64 = 0xFFFF_FFFF_FFFF_F000;
pub const NEG_SYS_WRITE: u64 = 0xFFFF_FFFF_FFFF_F008;
pub const NEG_SYS_OPEN: u64 = 0xFFFF_FFFF_FFFF_F010;
pub const NEG_SYS_CLOSE: u64 = 0xFFFF_FFFF_FFFF_F018;
pub const NEG_SYS_STAT: u64 = 0xFFFF_FFFF_FFFF_F020;
pub const NEG_SYS_MMAP: u64 = 0xFFFF_FFFF_FFFF_F028;
pub const NEG_SYS_BRK: u64 = 0xFFFF_FFFF_FFFF_F030;
pub const NEG_SYS_EXIT: u64 = 0xFFFF_FFFF_FFFF_F038;

pub fn syscall_to_neg_addr(nr: u64) -> Option<u64> {
    match nr {
        0 => Some(NEG_SYS_READ),
        1 => Some(NEG_SYS_WRITE),
        2 => Some(NEG_SYS_OPEN),
        3 => Some(NEG_SYS_CLOSE),
        4 => Some(NEG_SYS_STAT),
        9 => Some(NEG_SYS_MMAP),
        12 => Some(NEG_SYS_BRK),
        60 => Some(NEG_SYS_EXIT),
        _ => None,
    }
}
