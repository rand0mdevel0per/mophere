use crate::types::VAddr;
use crate::alloc_crate::collections::{BTreeMap, BTreeSet};

/// A simple Buddy Allocator for managing large memory blocks.
/// 
/// Manages a range of virtual addresses [base, base + size).
/// Minimal implementation for MVP.
#[derive(Debug)]
pub struct BuddyAllocator {
    #[allow(dead_code)]
    base: VAddr,
    #[allow(dead_code)]
    size: usize,
    /// Free blocks categorized by order (log2 size)
    free_blocks: BTreeMap<u8, BTreeSet<VAddr>>,
    min_order: u8,
}

impl BuddyAllocator {
    pub fn new(base: VAddr, size: usize) -> Self {
        let mut allocator = Self {
            base,
            size,
            free_blocks: BTreeMap::new(),
            min_order: 12, // 4KB page minimum
        };
        // Initialize with one large block (simplified)
        // In a real impl, we'd decompose size into power-of-two blocks
        allocator.add_free_block(base, Self::log2_floor(size));
        allocator
    }

    pub fn allocate(&mut self, size: usize) -> Option<VAddr> {
        let order = Self::log2_ceil(size);
        let order = core::cmp::max(order, self.min_order);

        // Find smallest available block >= order
        let target_order = self.free_blocks.range(order..).next()
            .map(|(k, _)| *k)?;
            
        let block = self.remove_free_block(target_order)?;

        // Split until we reach desired order
        let mut curr_order = target_order;
        let curr_addr = block;

        while curr_order > order {
            curr_order -= 1;
            let buddy = curr_addr + (1 << curr_order);
            self.add_free_block(buddy, curr_order);
        }

        Some(curr_addr)
    }

    pub fn deallocate(&mut self, addr: VAddr, size: usize) {
        let mut order = Self::log2_ceil(size);
        let mut curr_addr = addr;

        // Coalesce loop
        loop {
             let buddy = curr_addr ^ (1 << order);
             if self.remove_specific_free_block(buddy, order) {
                 curr_addr = core::cmp::min(curr_addr, buddy);
                 order += 1;
             } else {
                 break;
             }
        }
        
        self.add_free_block(curr_addr, order);
    }

    fn log2_floor(x: usize) -> u8 {
        if x == 0 { return 0; }
        (usize::BITS - x.leading_zeros() - 1) as u8
    }

    fn log2_ceil(x: usize) -> u8 {
        if x == 0 { return 0; }
        let floor = Self::log2_floor(x);
        if x > (1 << floor) {
            floor + 1
        } else {
            floor
        }
    }

    fn add_free_block(&mut self, addr: VAddr, order: u8) {
        self.free_blocks.entry(order).or_default().insert(addr);
    }

    fn remove_free_block(&mut self, order: u8) -> Option<VAddr> {
        let block = self.free_blocks.get_mut(&order)?.pop_first()?;
        if self.free_blocks[&order].is_empty() {
            self.free_blocks.remove(&order);
        }
        Some(block)
    }

    fn remove_specific_free_block(&mut self, addr: VAddr, order: u8) -> bool {
        if let Some(blocks) = self.free_blocks.get_mut(&order) {
            let removed = blocks.remove(&addr);
            if blocks.is_empty() {
                self.free_blocks.remove(&order);
            }
            removed
        } else {
            false
        }
    }
}
