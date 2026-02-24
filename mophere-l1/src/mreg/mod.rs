//! M-Registry: B-Link Tree + MVCC Configuration Store
//!
//! Concurrent B-Link Tree for lock-free traversal.
//! MVCC provides transaction isolation — reads never block writes.
//! Supports snapshots for rollback.
//! Per spec Section 7.1.

use alloc::sync::Arc;
use alloc::vec::Vec;
use alloc::vec;
use alloc::string::String;
use spin::RwLock;
use core::sync::atomic::{AtomicU64, Ordering};

/// Configuration key (path-like, e.g. "/apps/firefox/version")
pub type RegistryKey = Vec<u8>;

/// Registry data types (no_std compatible)
#[derive(Debug, Clone, PartialEq)]
pub enum RegistryData {
    String(String),
    Int(i64),
    Bool(bool),
    Bytes(Vec<u8>),
}

/// A versioned value for MVCC
#[derive(Debug, Clone)]
pub struct ValueVersion {
    pub txid: u64,
    pub data: RegistryData,
    pub is_deleted: bool,
    /// Monotonic tick at creation
    pub tick: u64,
}

/// MVCC value holding version history
#[derive(Debug, Clone)]
pub struct RegistryValue {
    pub versions: Vec<ValueVersion>,
}

impl RegistryValue {
    fn new(txid: u64, data: RegistryData, tick: u64) -> Self {
        Self {
            versions: vec![ValueVersion {
                txid,
                data,
                is_deleted: false,
                tick,
            }],
        }
    }

    /// Get the visible version at the given txid
    fn get_at(&self, txid: u64) -> Option<&ValueVersion> {
        // Find the latest version at or below txid — if it's a tombstone, key is deleted
        let latest = self.versions.iter().rev().find(|v| v.txid <= txid)?;
        if latest.is_deleted { None } else { Some(latest) }
    }
}

/// B-Link Tree node
///
/// The "Link" part (right sibling pointer) allows concurrent
/// traversal without holding locks across node boundaries.
#[derive(Debug)]
pub struct BLinkNode {
    /// Keys in this node (sorted)
    pub keys: Vec<RegistryKey>,
    /// Values (leaf nodes only)
    pub values: Vec<RegistryValue>,
    /// Child pointers (internal nodes only)
    pub children: Vec<Arc<RwLock<BLinkNode>>>,
    /// Right sibling link (B-Link property)
    pub right_link: Option<Arc<RwLock<BLinkNode>>>,
    /// High key (largest key routable to this node)
    pub high_key: Option<RegistryKey>,
    /// Is this a leaf node?
    pub is_leaf: bool,
    /// Maximum keys per node before split
    pub order: usize,
}

impl BLinkNode {
    pub fn new_leaf(order: usize) -> Self {
        Self {
            keys: Vec::new(),
            values: Vec::new(),
            children: Vec::new(),
            right_link: None,
            high_key: None,
            is_leaf: true,
            order,
        }
    }

    pub fn new_internal(order: usize) -> Self {
        Self {
            keys: Vec::new(),
            values: Vec::new(),
            children: Vec::new(),
            right_link: None,
            high_key: None,
            is_leaf: false,
            order,
        }
    }

    /// Find the position for a key in this node
    fn find_key_pos(&self, key: &[u8]) -> Result<usize, usize> {
        self.keys.binary_search_by(|k| k.as_slice().cmp(key))
    }

    /// Check if the key might be in the right sibling (B-Link traversal)
    fn should_move_right(&self, key: &[u8]) -> bool {
        if let Some(ref high_key) = self.high_key {
            key > high_key.as_slice()
        } else {
            false
        }
    }
}

/// Registry errors
#[derive(Debug, Clone, PartialEq)]
pub enum RegistryError {
    NotFound,
    SnapshotNotFound,
}

/// Snapshot for rollback
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub id: u64,
    pub name: String,
    pub txid: u64,
    pub tick: u64,
}

/// The M-Registry: Concurrent B-Link Tree with MVCC
pub struct MRegistry {
    /// Root of B-Link tree
    root: Arc<RwLock<BLinkNode>>,
    /// Current transaction ID (monotonically increasing)
    current_txid: AtomicU64,
    /// Tree order (max keys per node)
    #[allow(dead_code)]
    order: usize,
    /// Snapshots for rollback
    snapshots: RwLock<Vec<Snapshot>>,
    /// Next snapshot ID
    next_snapshot_id: AtomicU64,
}

impl MRegistry {
    pub fn new() -> Self {
        let order = 16; // B-tree order
        Self {
            root: Arc::new(RwLock::new(BLinkNode::new_leaf(order))),
            current_txid: AtomicU64::new(1),
            order,
            snapshots: RwLock::new(Vec::new()),
            next_snapshot_id: AtomicU64::new(1),
        }
    }

    /// Get value with MVCC isolation (reads never block)
    pub fn get(&self, key: &[u8]) -> Result<RegistryData, RegistryError> {
        let txid = self.current_txid.load(Ordering::Acquire);
        self.get_at_txid(key, txid)
    }

    /// Get value visible at a specific transaction ID
    fn get_at_txid(&self, key: &[u8], txid: u64) -> Result<RegistryData, RegistryError> {
        let mut current = self.root.clone();

        loop {
            let node = current.read();

            // B-Link: check if we should follow right link
            if node.should_move_right(key) {
                if let Some(ref right) = node.right_link {
                    let right_clone = right.clone();
                    drop(node);
                    current = right_clone;
                    continue;
                }
            }

            if node.is_leaf {
                // Search in leaf
                match node.find_key_pos(key) {
                    Ok(idx) => {
                        let value = &node.values[idx];
                        return value.get_at(txid)
                            .map(|v| v.data.clone())
                            .ok_or(RegistryError::NotFound);
                    }
                    Err(_) => return Err(RegistryError::NotFound),
                }
            } else {
                // Internal node: find child
                let child_idx = match node.find_key_pos(key) {
                    Ok(idx) => idx + 1,
                    Err(idx) => idx,
                };
                let child = if child_idx < node.children.len() {
                    node.children[child_idx].clone()
                } else if !node.children.is_empty() {
                    node.children[node.children.len() - 1].clone()
                } else {
                    return Err(RegistryError::NotFound);
                };
                drop(node);
                current = child;
            }
        }
    }

    /// Set value with MVCC (creates new version, old versions kept)
    pub fn set(&self, key: &[u8], data: RegistryData, tick: u64) {
        let txid = self.current_txid.fetch_add(1, Ordering::SeqCst);

        // Find correct leaf by following B-Link right pointers.
        // Start at root, follow right_links until we find the right leaf.
        let mut current = self.root.clone();
        loop {
            let mut node = current.write();

            // B-Link: follow right sibling if key is beyond this node's range
            if node.should_move_right(key) {
                if let Some(ref right) = node.right_link {
                    let right_clone = right.clone();
                    drop(node);
                    current = right_clone;
                    continue;
                }
            }

            if node.is_leaf {
                match node.find_key_pos(key) {
                    Ok(idx) => {
                        // Existing key: add new version
                        node.values[idx].versions.push(ValueVersion {
                            txid,
                            data,
                            is_deleted: false,
                            tick,
                        });
                    }
                    Err(idx) => {
                        // New key: insert
                        node.keys.insert(idx, key.to_vec());
                        node.values.insert(idx, RegistryValue::new(txid, data, tick));

                        // Split if needed
                        if node.keys.len() > node.order {
                            self.split_leaf(&mut node);
                        }
                    }
                }
                return;
            } else {
                // Internal node: walk down to correct leaf
                self.insert_recursive(&node, key, data, txid, tick);
                return;
            }
        }
    }

    /// Split a leaf node (creates right sibling with B-Link)
    fn split_leaf(&self, node: &mut BLinkNode) {
        let mid = node.keys.len() / 2;
        let right_keys = node.keys.split_off(mid);
        let right_values = node.values.split_off(mid);

        let right_node = BLinkNode {
            keys: right_keys,
            values: right_values,
            children: Vec::new(),
            right_link: node.right_link.take(),
            high_key: node.high_key.take(),
            is_leaf: true,
            order: node.order,
        };

        // Set high key for left node
        if let Some(last_key) = node.keys.last() {
            node.high_key = Some(last_key.clone());
        }

        // Link left → right
        node.right_link = Some(Arc::new(RwLock::new(right_node)));
    }

    /// Recursive insert for internal nodes
    fn insert_recursive(
        &self,
        node: &BLinkNode,
        key: &[u8],
        data: RegistryData,
        txid: u64,
        tick: u64,
    ) {
        let child_idx = match node.find_key_pos(key) {
            Ok(idx) => idx + 1,
            Err(idx) => idx,
        };

        if child_idx >= node.children.len() {
            return;
        }

        let child = node.children[child_idx].clone();
        let mut child_node = child.write();

        if child_node.is_leaf {
            match child_node.find_key_pos(key) {
                Ok(idx) => {
                    child_node.values[idx].versions.push(ValueVersion {
                        txid,
                        data,
                        is_deleted: false,
                        tick,
                    });
                }
                Err(idx) => {
                    child_node.keys.insert(idx, key.to_vec());
                    child_node.values.insert(idx, RegistryValue::new(txid, data, tick));
                }
            }
        } else {
            self.insert_recursive(&child_node, key, data, txid, tick);
        }
    }

    /// Delete value (MVCC: adds tombstone version)
    pub fn delete(&self, key: &[u8], tick: u64) -> Result<(), RegistryError> {
        let txid = self.current_txid.fetch_add(1, Ordering::SeqCst);

        let mut current = self.root.clone();
        loop {
            let mut node = current.write();

            if node.should_move_right(key) {
                if let Some(ref right) = node.right_link {
                    let right_clone = right.clone();
                    drop(node);
                    current = right_clone;
                    continue;
                }
            }

            return match node.find_key_pos(key) {
                Ok(idx) => {
                    node.values[idx].versions.push(ValueVersion {
                        txid,
                        data: RegistryData::Bool(false), // Tombstone
                        is_deleted: true,
                        tick,
                    });
                    Ok(())
                }
                Err(_) => Err(RegistryError::NotFound),
            };
        }
    }

    /// Create snapshot for rollback
    pub fn create_snapshot(&self, name: String, tick: u64) -> u64 {
        let txid = self.current_txid.load(Ordering::Acquire);
        let id = self.next_snapshot_id.fetch_add(1, Ordering::SeqCst);

        let snapshot = Snapshot {
            id,
            name,
            txid,
            tick,
        };

        self.snapshots.write().push(snapshot);
        id
    }

    /// Restore to snapshot (makes newer versions invisible)
    pub fn restore_snapshot(&self, snapshot_id: u64) -> Result<(), RegistryError> {
        let snapshots = self.snapshots.read();
        let snapshot = snapshots.iter()
            .find(|s| s.id == snapshot_id)
            .ok_or(RegistryError::SnapshotNotFound)?;

        // Rollback: set current_txid to snapshot's txid
        // All versions with txid > snapshot.txid become invisible
        self.current_txid.store(snapshot.txid, Ordering::Release);
        Ok(())
    }

    /// List all snapshots
    pub fn list_snapshots(&self) -> Vec<Snapshot> {
        self.snapshots.read().clone()
    }

    /// Garbage collect old versions, keeping at most `keep` versions per key
    pub fn gc(&self, keep: usize) {
        let mut root = self.root.write();
        for value in &mut root.values {
            if value.versions.len() > keep {
                let drain_count = value.versions.len() - keep;
                value.versions.drain(..drain_count);
            }
        }
    }

    /// List all keys (for debugging/enumeration)
    pub fn list_keys(&self) -> Vec<RegistryKey> {
        // Traverse to leftmost leaf, then follow right_link chain
        let mut current = self.root.clone();
        loop {
            let node = current.read();
            if node.is_leaf {
                let mut keys = node.keys.clone();
                let mut next = node.right_link.clone();
                drop(node);
                while let Some(right) = next {
                    let rnode = right.read();
                    keys.extend(rnode.keys.iter().cloned());
                    next = rnode.right_link.clone();
                }
                return keys;
            }
            let child = node.children.first().cloned();
            drop(node);
            match child {
                Some(c) => current = c,
                None => return Vec::new(),
            }
        }
    }

    /// Current transaction ID
    pub fn current_txid(&self) -> u64 {
        self.current_txid.load(Ordering::Acquire)
    }
}
