//! Minimal ELF64 loader for .k service binaries.
//!
//! Parses ELF64 headers and loads PT_LOAD segments into a provided memory region.
//! No external crate dependencies.

use alloc::string::String;

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const DT_SYMTAB: u64 = 6;
const DT_STRTAB: u64 = 5;
const R_X86_64_RELATIVE: u32 = 8;
const R_X86_64_GLOB_DAT: u32 = 6;

// Negative address space base for L1 service calls
const NEG_ADDR_BASE: u64 = 0xFFFF_FFFF_FFFF_0000;

/// Loaded ELF image metadata
#[derive(Debug, Clone)]
pub struct ElfImage {
    pub entry_point: usize,
    pub load_base: usize,
    pub load_size: usize,
    pub reloc_count: usize,
    pub symtab_redirects: usize,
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

    // Third pass: apply relocations for PIC binaries
    let load_delta = memory_base as i64 - lowest_vaddr as i64;
    let reloc_count = apply_relocations(data, phoff, phentsize, phnum, lowest_vaddr, memory_base, load_delta);

    // Relocate entry point relative to memory_base
    let relocated_entry = memory_base + (entry - lowest_vaddr);

    // Fourth pass: redirect syscall symbols to negative address space
    let symtab_redirects = redirect_syscall_symbols(data, phoff, phentsize, phnum, lowest_vaddr, memory_base);

    Ok(ElfImage {
        entry_point: relocated_entry,
        load_base: memory_base,
        load_size,
        reloc_count,
        symtab_redirects,
    })
}

/// Find PT_DYNAMIC, parse DT_RELA entries, apply R_X86_64_RELATIVE relocations.
/// Reads rela entries from loaded memory (not file data) to avoid offset issues.
/// Returns number of relocations applied.
fn apply_relocations(
    data: &[u8], phoff: usize, phentsize: usize, phnum: usize,
    lowest_vaddr: usize, memory_base: usize, load_delta: i64,
) -> usize {
    // Find PT_DYNAMIC segment (use p_vaddr, not p_offset)
    let mut dyn_vaddr = 0usize;
    let mut dyn_size = 0usize;
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        if off + phentsize > data.len() { break; }
        if u32_at(data, off) == PT_DYNAMIC {
            dyn_vaddr = u64_at(data, off + 16) as usize; // p_vaddr
            dyn_size = u64_at(data, off + 32) as usize;  // p_filesz
            break;
        }
    }
    if dyn_vaddr == 0 || dyn_size == 0 { return 0; }

    // Read DYNAMIC entries from loaded memory
    let dyn_mem = memory_base + (dyn_vaddr - lowest_vaddr);
    let mut rela_vaddr = 0u64;
    let mut rela_sz = 0u64;
    let mut pos = 0usize;
    while pos + 16 <= dyn_size {
        let tag = unsafe { core::ptr::read_unaligned((dyn_mem + pos) as *const u64) };
        let val = unsafe { core::ptr::read_unaligned((dyn_mem + pos + 8) as *const u64) };
        match tag {
            0 => break,
            t if t == DT_RELA => rela_vaddr = val,
            t if t == DT_RELASZ => rela_sz = val,
            _ => {}
        }
        pos += 16;
    }
    if rela_vaddr == 0 || rela_sz == 0 { return 0; }

    // Read rela entries from loaded memory and apply
    let rela_mem = memory_base + (rela_vaddr as usize - lowest_vaddr);
    let count = rela_sz as usize / 24;
    let mut applied = 0usize;

    for i in 0..count {
        let base = rela_mem + i * 24;
        let r_offset = unsafe { core::ptr::read_unaligned(base as *const u64) } as usize;
        let r_info = unsafe { core::ptr::read_unaligned((base + 8) as *const u64) };
        let r_addend = unsafe { core::ptr::read_unaligned((base + 16) as *const u64) } as i64;
        let r_type = (r_info & 0xFFFFFFFF) as u32;

        if r_type == R_X86_64_RELATIVE {
            let patch_addr = memory_base + (r_offset - lowest_vaddr);
            let value = (load_delta + r_addend) as u64;
            unsafe { core::ptr::write_unaligned(patch_addr as *mut u64, value); }
            applied += 1;
        }
    }
    applied
}

/// Redirect syscall symbols to negative address space for L1 service calls
fn redirect_syscall_symbols(
    data: &[u8], phoff: usize, phentsize: usize, phnum: usize,
    lowest_vaddr: usize, memory_base: usize,
) -> usize {
    // Find PT_DYNAMIC segment
    let mut dyn_vaddr = 0usize;
    let mut dyn_size = 0usize;
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        if off + phentsize > data.len() { break; }
        if u32_at(data, off) == PT_DYNAMIC {
            dyn_vaddr = u64_at(data, off + 16) as usize;
            dyn_size = u64_at(data, off + 32) as usize;
            break;
        }
    }
    if dyn_vaddr == 0 { return 0; }

    let dyn_mem = memory_base + (dyn_vaddr - lowest_vaddr);
    let mut symtab = 0u64;
    let mut strtab = 0u64;
    let mut pos = 0usize;
    while pos + 16 <= dyn_size {
        let tag = unsafe { core::ptr::read_unaligned((dyn_mem + pos) as *const u64) };
        let val = unsafe { core::ptr::read_unaligned((dyn_mem + pos + 8) as *const u64) };
        match tag {
            0 => break,
            t if t == DT_SYMTAB => symtab = val,
            t if t == DT_STRTAB => strtab = val,
            _ => {}
        }
        pos += 16;
    }
    if symtab == 0 || strtab == 0 { return 0; }

    let symtab_mem = memory_base + (symtab as usize - lowest_vaddr);
    let strtab_mem = memory_base + (strtab as usize - lowest_vaddr);

    let syscall_names: &[(&[u8], u64)] = &[
        (b"read\0", NEG_ADDR_BASE),
        (b"write\0", NEG_ADDR_BASE + 0x08),
        (b"open\0", NEG_ADDR_BASE + 0x10),
        (b"close\0", NEG_ADDR_BASE + 0x18),
    ];

    let mut redirected = 0;
    for i in 0..256 {
        let sym_addr = symtab_mem + i * 24;
        let st_name = unsafe { core::ptr::read_unaligned(sym_addr as *const u32) } as usize;
        let st_value_ptr = (sym_addr + 8) as *mut u64;

        if st_name == 0 { continue; }
        let name_ptr = (strtab_mem + st_name) as *const u8;

        for &(target, neg_addr) in syscall_names {
            let mut match_found = true;
            for j in 0..target.len() {
                if unsafe { *name_ptr.add(j) } != target[j] {
                    match_found = false;
                    break;
                }
            }
            if match_found {
                unsafe { core::ptr::write_unaligned(st_value_ptr, neg_addr); }
                redirected += 1;
            }
        }
    }
    redirected
}

#[inline]
pub fn u16_at(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

#[inline]
pub fn u32_at(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

#[inline]
pub fn u64_at(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        data[off], data[off+1], data[off+2], data[off+3],
        data[off+4], data[off+5], data[off+6], data[off+7],
    ])
}
