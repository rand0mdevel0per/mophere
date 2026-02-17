//! Memory allocators
//! 
//! Contains Buddy and Slab allocators for managing address spaces.

pub mod buddy;
pub mod slab;

pub use buddy::BuddyAllocator;
pub use slab::SlabAllocator;
