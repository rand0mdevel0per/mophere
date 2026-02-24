//! Page table setup for ring 3 support.

use core::arch::asm;

const PAGE_PRESENT: u64 = 1 << 0;
const PAGE_WRITE: u64 = 1 << 1;
const PAGE_USER: u64 = 1 << 2;
const PAGE_SIZE: u64 = 1 << 7;

static mut RING3_CR3: u64 = 0;

/// Map negative address to physical address in page tables
pub unsafe fn map_negative_addr(neg_addr: u64, phys_addr: u64) {
    if RING3_CR3 == 0 { return; }
    let pml4 = RING3_CR3 as *mut u64;
    let idx = ((neg_addr >> 39) & 0x1FF) as usize;
    let pdpt_addr = (*pml4.add(idx)) & !0xFFF;
    if pdpt_addr == 0 { return; }
    let pdpt = pdpt_addr as *mut u64;
    let pd_idx = ((neg_addr >> 30) & 0x1FF) as usize;
    let pd_addr = (*pdpt.add(pd_idx)) & !0xFFF;
    if pd_addr == 0 { return; }
    let pd = pd_addr as *mut u64;
    let pt_idx = ((neg_addr >> 21) & 0x1FF) as usize;
    *pd.add(pt_idx) = phys_addr | PAGE_PRESENT | PAGE_WRITE | PAGE_USER | PAGE_SIZE;
}

/// Set up identity-mapped page tables with user access for first 4GB.
/// Does NOT load CR3 - just prepares the page tables for later use.
pub unsafe fn setup_ring3_page_tables(
    raw_st: *const core::ffi::c_void,
    alloc_pages: unsafe fn(*const core::ffi::c_void, u32, usize) -> usize,
) {
    let pml4 = alloc_pages(raw_st, 2, 1) as *mut u64;
    let pdpt = alloc_pages(raw_st, 2, 1) as *mut u64;
    let pd0 = alloc_pages(raw_st, 2, 1) as *mut u64;
    let pd1 = alloc_pages(raw_st, 2, 1) as *mut u64;
    let pd2 = alloc_pages(raw_st, 2, 1) as *mut u64;
    let pd3 = alloc_pages(raw_st, 2, 1) as *mut u64;

    if pml4.is_null() || pdpt.is_null() || pd0.is_null() ||
       pd1.is_null() || pd2.is_null() || pd3.is_null() {
        return;
    }

    core::ptr::write_bytes(pml4, 0, 512);
    core::ptr::write_bytes(pdpt, 0, 512);
    core::ptr::write_bytes(pd0, 0, 512);
    core::ptr::write_bytes(pd1, 0, 512);
    core::ptr::write_bytes(pd2, 0, 512);
    core::ptr::write_bytes(pd3, 0, 512);

    *pml4 = pdpt as u64 | PAGE_PRESENT | PAGE_WRITE | PAGE_USER;
    *pdpt.add(0) = pd0 as u64 | PAGE_PRESENT | PAGE_WRITE | PAGE_USER;
    *pdpt.add(1) = pd1 as u64 | PAGE_PRESENT | PAGE_WRITE | PAGE_USER;
    *pdpt.add(2) = pd2 as u64 | PAGE_PRESENT | PAGE_WRITE | PAGE_USER;
    *pdpt.add(3) = pd3 as u64 | PAGE_PRESENT | PAGE_WRITE | PAGE_USER;

    let pds = [pd0, pd1, pd2, pd3];
    for (pd_idx, pd) in pds.iter().enumerate() {
        for i in 0..512 {
            let phys = (pd_idx as u64 * 0x4000_0000) + (i as u64 * 0x20_0000);
            *pd.add(i) = phys | PAGE_PRESENT | PAGE_WRITE | PAGE_USER | PAGE_SIZE;
        }
    }

    RING3_CR3 = pml4 as u64;
}

/// Switch to ring3 page tables (call before jumping to Linux binary)
pub unsafe fn switch_to_ring3_pages() -> u64 {
    let old_cr3: u64;
    asm!("mov {}, cr3", out(reg) old_cr3, options(nomem, nostack));
    if RING3_CR3 != 0 {
        asm!("mov cr3, {}", in(reg) RING3_CR3, options(nostack));
    }
    old_cr3
}

/// Restore original page tables (call after Linux binary exits)
pub unsafe fn restore_pages(old_cr3: u64) {
    asm!("mov cr3, {}", in(reg) old_cr3, options(nostack));
}
