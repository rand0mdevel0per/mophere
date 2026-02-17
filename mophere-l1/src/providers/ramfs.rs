//! ramfs.k - In-Memory Filesystem Provider
//!
//! Full in-memory filesystem with directory tree, path traversal,
//! and all FileSystemProvider operations.

use crate::aggregator::Provider;
use crate::services::fsdriver::{FileSystemProvider, FileHandle, FsError, OpenFlags, FileStat, DirEntry};
use mophere_core::types::{Signature, Uid, Gid, FileMode, UID_ROOT, GID_ROOT};
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::sync::Arc;
use spin::Mutex;

/// Filesystem node — either a file or directory
#[derive(Clone)]
pub struct Node {
    pub content: Vec<u8>,
    pub is_dir: bool,
    pub children: BTreeMap<String, Node>,
    pub owner_uid: Uid,
    pub owner_gid: Gid,
    pub mode: FileMode,
}

impl Node {
    fn new_dir() -> Self {
        Self {
            content: Vec::new(),
            is_dir: true,
            children: BTreeMap::new(),
            owner_uid: UID_ROOT,
            owner_gid: GID_ROOT,
            mode: FileMode::DIR_DEFAULT,
        }
    }

    fn new_file(content: Vec<u8>) -> Self {
        Self {
            content,
            is_dir: false,
            children: BTreeMap::new(),
            owner_uid: UID_ROOT,
            owner_gid: GID_ROOT,
            mode: FileMode::FILE_DEFAULT,
        }
    }
}

/// Open file state
struct OpenFile {
    /// Path to the file (for resolving node)
    path: String,
    /// Current read/write position
    position: usize,
    /// Snapshot of content at open time (for reads)
    content: Vec<u8>,
    /// Flags
    flags: OpenFlags,
}

pub struct RamFs {
    root: Arc<Mutex<Node>>,
    open_files: Arc<Mutex<BTreeMap<FileHandle, OpenFile>>>,
    next_handle: Arc<Mutex<FileHandle>>,
}

impl RamFs {
    pub fn new() -> Self {
        Self {
            root: Arc::new(Mutex::new(Node::new_dir())),
            open_files: Arc::new(Mutex::new(BTreeMap::new())),
            next_handle: Arc::new(Mutex::new(1)),
        }
    }

    /// Split a path into components, filtering empty segments
    fn split_path(path: &str) -> Vec<&str> {
        path.split('/')
            .filter(|s| !s.is_empty())
            .collect()
    }

    /// Resolve a path to a reference to the node (immutable traversal)
    fn resolve_node<'a>(root: &'a Node, path: &str) -> Option<&'a Node> {
        let parts = Self::split_path(path);
        let mut current = root;
        for part in parts {
            if !current.is_dir {
                return None;
            }
            current = current.children.get(part)?;
        }
        Some(current)
    }

    /// Resolve a path to a mutable reference
    fn resolve_node_mut<'a>(root: &'a mut Node, path: &str) -> Option<&'a mut Node> {
        let parts = Self::split_path(path);
        let mut current = root;
        for part in parts {
            if !current.is_dir {
                return None;
            }
            current = current.children.get_mut(part)?;
        }
        Some(current)
    }

    /// Resolve parent directory and return (parent_node, child_name)
    fn resolve_parent_mut<'a>(root: &'a mut Node, path: &str) -> Option<(&'a mut Node, String)> {
        let parts = Self::split_path(path);
        if parts.is_empty() {
            return None; // Can't get parent of root
        }
        let child_name = parts[parts.len() - 1].to_string();
        let parent_parts = &parts[..parts.len() - 1];

        let mut current = root;
        for part in parent_parts {
            if !current.is_dir {
                return None;
            }
            current = current.children.get_mut(*part)?;
        }

        if current.is_dir {
            Some((current, child_name))
        } else {
            None
        }
    }
}

impl Provider for RamFs {
    fn name(&self) -> &str {
        "ramfs.k"
    }

    fn signature(&self) -> Signature {
        Signature::S1
    }

    fn priority(&self) -> u8 {
        50
    }
}

impl FileSystemProvider for RamFs {
    fn open(&self, path: &str, flags: OpenFlags) -> Result<FileHandle, FsError> {
        let mut root = self.root.lock();

        // Check if file exists
        let content = if let Some(node) = Self::resolve_node(&root, path) {
            if node.is_dir {
                return Err(FsError::IsDirectory);
            }
            node.content.clone()
        } else if flags.create {
            // Create file
            if let Some((parent, name)) = Self::resolve_parent_mut(&mut root, path) {
                parent.children.insert(name, Node::new_file(Vec::new()));
                Vec::new()
            } else {
                return Err(FsError::NotFound);
            }
        } else {
            return Err(FsError::NotFound);
        };

        let mut handle_guard = self.next_handle.lock();
        let handle = *handle_guard;
        *handle_guard += 1;

        self.open_files.lock().insert(handle, OpenFile {
            path: path.to_string(),
            position: 0,
            content,
            flags,
        });

        Ok(handle)
    }

    fn read(&self, handle: FileHandle, buf: &mut [u8]) -> Result<usize, FsError> {
        let mut files = self.open_files.lock();
        let file = files.get_mut(&handle).ok_or(FsError::NotFound)?;

        let available = file.content.len().saturating_sub(file.position);
        let to_read = core::cmp::min(available, buf.len());

        if to_read > 0 {
            buf[..to_read].copy_from_slice(&file.content[file.position..file.position + to_read]);
            file.position += to_read;
        }

        Ok(to_read)
    }

    fn write(&self, handle: FileHandle, buf: &[u8]) -> Result<usize, FsError> {
        let mut files = self.open_files.lock();
        let file = files.get_mut(&handle).ok_or(FsError::NotFound)?;

        if !file.flags.write {
            return Err(FsError::PermissionDenied);
        }

        // Extend content if needed
        let end = file.position + buf.len();
        if end > file.content.len() {
            file.content.resize(end, 0);
        }
        file.content[file.position..end].copy_from_slice(buf);
        file.position = end;

        // Write back to tree
        let path = file.path.clone();
        let content = file.content.clone();
        drop(files);

        let mut root = self.root.lock();
        if let Some(node) = Self::resolve_node_mut(&mut root, &path) {
            node.content = content;
        }

        Ok(buf.len())
    }

    fn close(&self, handle: FileHandle) -> Result<(), FsError> {
        self.open_files.lock().remove(&handle);
        Ok(())
    }

    fn stat(&self, path: &str) -> Result<FileStat, FsError> {
        let root = self.root.lock();

        // Root directory
        if path.is_empty() || path == "/" {
            return Ok(FileStat {
                size: 0, is_dir: true,
                owner_uid: root.owner_uid, owner_gid: root.owner_gid, mode: root.mode,
            });
        }

        let node = Self::resolve_node(&root, path).ok_or(FsError::NotFound)?;
        Ok(FileStat {
            size: if node.is_dir { node.children.len() } else { node.content.len() },
            is_dir: node.is_dir,
            owner_uid: node.owner_uid,
            owner_gid: node.owner_gid,
            mode: node.mode,
        })
    }

    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, FsError> {
        let root = self.root.lock();

        let node = if path.is_empty() || path == "/" {
            &*root
        } else {
            Self::resolve_node(&root, path).ok_or(FsError::NotFound)?
        };

        if !node.is_dir {
            return Err(FsError::NotDirectory);
        }

        let entries: Vec<DirEntry> = node.children.iter().map(|(name, child)| {
            DirEntry {
                name: name.clone(),
                is_dir: child.is_dir,
                size: if child.is_dir { child.children.len() } else { child.content.len() },
                owner_uid: child.owner_uid,
                owner_gid: child.owner_gid,
                mode: child.mode,
            }
        }).collect();

        Ok(entries)
    }

    fn mkdir(&self, path: &str) -> Result<(), FsError> {
        let mut root = self.root.lock();

        if let Some((parent, name)) = Self::resolve_parent_mut(&mut root, path) {
            if parent.children.contains_key(&name) {
                return Err(FsError::AlreadyExists);
            }
            parent.children.insert(name, Node::new_dir());
            Ok(())
        } else {
            Err(FsError::NotFound)
        }
    }

    fn unlink(&self, path: &str) -> Result<(), FsError> {
        let mut root = self.root.lock();

        if let Some((parent, name)) = Self::resolve_parent_mut(&mut root, path) {
            if let Some(node) = parent.children.get(&name) {
                if node.is_dir && !node.children.is_empty() {
                    return Err(FsError::NotEmpty);
                }
            }
            parent.children.remove(&name).ok_or(FsError::NotFound)?;
            Ok(())
        } else {
            Err(FsError::NotFound)
        }
    }

    fn write_file(&self, path: &str, data: &[u8]) -> Result<(), FsError> {
        let mut root = self.root.lock();

        // Try to write to existing file
        if let Some(node) = Self::resolve_node_mut(&mut root, path) {
            if node.is_dir {
                return Err(FsError::IsDirectory);
            }
            node.content = data.to_vec();
            return Ok(());
        }

        // Create new file
        if let Some((parent, name)) = Self::resolve_parent_mut(&mut root, path) {
            parent.children.insert(name, Node::new_file(data.to_vec()));
            Ok(())
        } else {
            Err(FsError::NotFound)
        }
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>, FsError> {
        let root = self.root.lock();
        let node = Self::resolve_node(&root, path).ok_or(FsError::NotFound)?;

        if node.is_dir {
            return Err(FsError::IsDirectory);
        }

        Ok(node.content.clone())
    }

    fn chmod(&self, path: &str, mode: FileMode) -> Result<(), FsError> {
        let mut root = self.root.lock();

        if path.is_empty() || path == "/" {
            root.mode = mode;
            return Ok(());
        }

        let node = Self::resolve_node_mut(&mut root, path).ok_or(FsError::NotFound)?;
        node.mode = mode;
        Ok(())
    }

    fn chown(&self, path: &str, new_uid: Uid) -> Result<(), FsError> {
        let mut root = self.root.lock();

        if path.is_empty() || path == "/" {
            root.owner_uid = new_uid;
            return Ok(());
        }

        let node = Self::resolve_node_mut(&mut root, path).ok_or(FsError::NotFound)?;
        node.owner_uid = new_uid;
        Ok(())
    }
}
