//! Linux ELF loader — extends elfloader for Linux x86_64 binaries.
//!
//! Builds the initial user stack with argc, argv, envp, and auxiliary vector
//! as expected by glibc/musl _start.

use alloc::string::String;
use alloc::vec::Vec;

use crate::elfloader::{load_elf, ElfImage, u16_at, u64_at};

const PT_LOAD: u32 = 1;
const PT_PHDR: u32 = 6;

// Auxiliary vector types
const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_RANDOM: u64 = 25;

/// Result of loading a Linux ELF binary
#[derive(Debug)]
pub struct LinuxImage {
    pub elf: ElfImage,
    /// End of last PT_LOAD segment (page-aligned) — used as brk base
    pub brk_base: usize,
    /// Program header address in loaded memory
    pub phdr_addr: usize,
    pub phent: usize,
    pub phnum: usize,
}

/// Load a Linux ELF64 binary into the given memory region.
pub fn load_linux_elf(data: &[u8], memory_base: usize) -> Result<LinuxImage, String> {
    let elf = load_elf(data, memory_base)?;

    // Parse ELF header for phdr info
    let phoff = u64_at(data, 32) as usize;
    let phentsize = u16_at(data, 54) as usize;
    let phnum = u16_at(data, 56) as usize;

    // Find lowest vaddr and highest end for brk_base
    let mut lowest_vaddr = usize::MAX;
    let mut highest_end = 0usize;
    let mut phdr_vaddr = 0usize;

    for i in 0..phnum {
        let off = phoff + i * phentsize;
        if off + phentsize > data.len() { break; }
        let p_type = u32::from_le_bytes([
            data[off], data[off+1], data[off+2], data[off+3],
        ]);
        let p_vaddr = u64_at(data, off + 16) as usize;
        let p_memsz = u64_at(data, off + 40) as usize;

        if p_type == PT_LOAD {
            if p_vaddr < lowest_vaddr { lowest_vaddr = p_vaddr; }
            let end = p_vaddr + p_memsz;
            if end > highest_end { highest_end = end; }
        }
        if p_type == PT_PHDR {
            phdr_vaddr = p_vaddr;
        }
    }

    // phdr in loaded memory
    let phdr_addr = if phdr_vaddr != 0 {
        memory_base + (phdr_vaddr - lowest_vaddr)
    } else {
        memory_base + phoff
    };

    // brk_base = page-aligned end of last PT_LOAD
    let brk_base = (memory_base + (highest_end - lowest_vaddr) + 4095) & !4095;

    Ok(LinuxImage {
        elf,
        brk_base,
        phdr_addr,
        phent: phentsize,
        phnum,
    })
}

/// Build the initial stack for a Linux process.
///
/// Stack layout (grows downward):
///   [random bytes 16]
///   [env strings NUL-terminated]
///   [arg strings NUL-terminated]
///   [padding to 16-byte align]
///   AT_NULL, 0
///   auxv entries...
///   NULL (envp terminator)
///   envp[0..n] pointers
///   NULL (argv terminator)
///   argv[0..n] pointers
///   argc (u64)          <-- RSP points here
///
/// Returns the final RSP value.
pub unsafe fn build_stack(
    stack_top: usize,
    image: &LinuxImage,
    argv: &[&[u8]],
    envp: &[&[u8]],
) -> usize {
    let mut sp = stack_top;

    // 1. Write 16 random bytes for AT_RANDOM
    sp -= 16;
    let random_addr = sp;
    let seed: u64;
    core::arch::asm!("rdtsc", out("eax") seed, out("edx") _, options(nostack));
    for i in 0..16u8 {
        *((sp + i as usize) as *mut u8) = seed.wrapping_mul(i as u64 + 1) as u8;
    }

    // 2. Write env strings, collect pointers
    let mut env_ptrs = Vec::new();
    for env in envp {
        sp -= env.len() + 1;
        core::ptr::copy_nonoverlapping(env.as_ptr(), sp as *mut u8, env.len());
        *((sp + env.len()) as *mut u8) = 0;
        env_ptrs.push(sp as u64);
    }

    // 3. Write arg strings, collect pointers
    let mut arg_ptrs = Vec::new();
    for arg in argv {
        sp -= arg.len() + 1;
        core::ptr::copy_nonoverlapping(arg.as_ptr(), sp as *mut u8, arg.len());
        *((sp + arg.len()) as *mut u8) = 0;
        arg_ptrs.push(sp as u64);
    }

    // 4. Align to 16 bytes
    sp &= !0xF;

    // 5. Compute total entries to push and ensure 16-byte alignment of final RSP
    // Total u64s: argc + argv ptrs + NULL + envp ptrs + NULL + auxv pairs + AT_NULL pair
    let auxv_count = 8; // 8 auxv entries + AT_NULL
    let total = 1 + arg_ptrs.len() + 1 + env_ptrs.len() + 1 + auxv_count * 2;
    if total % 2 != 0 { sp -= 8; } // pad for 16-byte alignment

    // 6. Push auxv (bottom of stack region, pushed first = highest address)
    let auxv: [(u64, u64); 8] = [
        (AT_NULL, 0),
        (AT_RANDOM, random_addr as u64),
        (AT_EGID, 0),
        (AT_GID, 0),
        (AT_EUID, 0),
        (AT_UID, 0),
        (AT_PAGESZ, 4096),
        (AT_PHNUM, image.phnum as u64),
    ];
    // Push in reverse so AT_PHDR..AT_ENTRY are at lower addresses (read first)
    for &(tag, val) in auxv.iter() {
        sp -= 8; *(sp as *mut u64) = val;
        sp -= 8; *(sp as *mut u64) = tag;
    }
    // Push remaining auxv that reference image
    sp -= 8; *(sp as *mut u64) = image.phent as u64;
    sp -= 8; *(sp as *mut u64) = AT_PHENT;
    sp -= 8; *(sp as *mut u64) = image.phdr_addr as u64;
    sp -= 8; *(sp as *mut u64) = AT_PHDR;
    sp -= 8; *(sp as *mut u64) = image.elf.entry_point as u64;
    sp -= 8; *(sp as *mut u64) = AT_ENTRY;

    // 7. Push envp NULL terminator + pointers
    sp -= 8; *(sp as *mut u64) = 0;
    for ptr in env_ptrs.iter().rev() {
        sp -= 8; *(sp as *mut u64) = *ptr;
    }

    // 8. Push argv NULL terminator + pointers
    sp -= 8; *(sp as *mut u64) = 0;
    for ptr in arg_ptrs.iter().rev() {
        sp -= 8; *(sp as *mut u64) = *ptr;
    }

    // 9. Push argc
    sp -= 8; *(sp as *mut u64) = argv.len() as u64;

    sp
}
