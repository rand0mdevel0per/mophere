use crate::types::VAddr;
use crate::alloc_crate::collections::VecDeque;
use crate::alloc_crate::vec::Vec;


/// Slab Allocator for small objects of fixed size.
/// 
/// For MVP, this is a simplified implementation that grabs pages from 
/// the Buddy Allocator when empty.
#[derive(Debug)]
pub struct SlabAllocator<const SIZE: usize> {
    free_list: VecDeque<VAddr>,
    pages: Vec<VAddr>, // Track pages to deallocate later
}

impl<const SIZE: usize> SlabAllocator<SIZE> {
    pub fn new() -> Self {
        Self {
            free_list: VecDeque::new(),
            pages: Vec::new(),
        }
    }

    pub fn allocate(&mut self) -> Option<VAddr> {
        self.free_list.pop_front()
    }
    
    /// Refills the slab from a provided 4KB page
    pub fn refill(&mut self, page_addr: VAddr) {
        self.pages.push(page_addr);
        let count = 4096 / SIZE;
        for i in 0..count {
            self.free_list.push_back(page_addr + (i * SIZE) as u64);
        }
    }

    pub fn deallocate(&mut self, addr: VAddr) {
        self.free_list.push_back(addr);
    }
}
