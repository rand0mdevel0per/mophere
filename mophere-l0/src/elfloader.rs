//! Minimal ELF64 loader for .k service binaries.
//!
//! Parses ELF64 headers and loads PT_LOAD segments into a provided memory region.
//! No external crate dependencies.

use alloc::string::String;

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const PT_LOAD: u32 = 1;

/// Loaded ELF image metadata
#[derive(Debug, Clone)]
pub struct ElfImage {
    pub entry_point: usize,
    pub load_base: usize,
    pub load_size: usize,
}

/// Load an ELF64 binary into memory at `memory_base`.
/// Returns entry point and load info.
pub fn load_elf(data: &[u8], memory_base: usize) -> Result<ElfImage, String> {
    if data.len() < 64 {
        return Err(String::from("ELF too small"));
    }
    if data[0..4] != ELF_MAGIC {
        return Err(String::from("bad ELF magic"));
    }
    if data[4] != ELFCLASS64 {
        return Err(String::from("not ELF64"));
    }

    let entry = u64_at(data, 24) as usize;
    let phoff = u64_at(data, 32) as usize;
    let phentsize = u16_at(data, 54) as usize;
    let phnum = u16_at(data, 56) as usize;

    let mut lowest_vaddr = usize::MAX;
    let mut highest_end = 0usize;

    // First pass: compute total memory footprint
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        if off + phentsize > data.len() { break; }
        let p_type = u32_at(data, off);
        if p_type != PT_LOAD { continue; }

        let p_vaddr = u64_at(data, off + 16) as usize;
        let p_memsz = u64_at(data, off + 40) as usize;

        if p_vaddr < lowest_vaddr { lowest_vaddr = p_vaddr; }
        let end = p_vaddr + p_memsz;
        if end > highest_end { highest_end = end; }
    }

    if lowest_vaddr == usize::MAX {
        return Err(String::from("no PT_LOAD segments"));
    }

    let load_size = highest_end - lowest_vaddr;

    // Second pass: copy segments into memory
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        if off + phentsize > data.len() { break; }
        let p_type = u32_at(data, off);
        if p_type != PT_LOAD { continue; }

        let p_offset = u64_at(data, off + 8) as usize;
        let p_vaddr = u64_at(data, off + 16) as usize;
        let p_filesz = u64_at(data, off + 32) as usize;
        let p_memsz = u64_at(data, off + 40) as usize;

        let dest_offset = p_vaddr - lowest_vaddr;
        let dest = memory_base + dest_offset;

        // Copy file content
        let copy_len = p_filesz.min(data.len().saturating_sub(p_offset));
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr().add(p_offset),
                dest as *mut u8,
                copy_len,
            );
            // Zero BSS (memsz > filesz)
            if p_memsz > p_filesz {
                core::ptr::write_bytes(
                    (dest + p_filesz) as *mut u8,
                    0,
                    p_memsz - p_filesz,
                );
            }
        }
    }

    // Relocate entry point relative to memory_base
    let relocated_entry = memory_base + (entry - lowest_vaddr);

    Ok(ElfImage {
        entry_point: relocated_entry,
        load_base: memory_base,
        load_size,
    })
}

#[inline]
fn u16_at(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

#[inline]
fn u32_at(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

#[inline]
fn u64_at(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        data[off], data[off+1], data[off+2], data[off+3],
        data[off+4], data[off+5], data[off+6], data[off+7],
    ])
}
