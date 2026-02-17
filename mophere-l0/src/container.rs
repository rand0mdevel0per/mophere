//! Container Support - PID Segment Isolation
//!
//! Mophere uses PID segments instead of Linux namespaces.
//! Each container gets a contiguous PID range (<1% overhead vs ~18% for namespaces).
//! Shadow PIDs work across containers for zero-copy IPC.
//! Per spec Section 8.

use mophere_core::types::Pid;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// Container identifier
pub type ContainerId = u64;

/// A contiguous PID range for a container
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct PidSegment {
    /// Base PID for this container
    pub base: Pid,
    /// Number of PIDs in this segment
    pub size: u32,
}

impl PidSegment {
    /// Check if a PID falls within this segment
    pub fn contains(&self, pid: Pid) -> bool {
        let base_val = self.base.0;
        let pid_val = pid.0;
        pid_val >= base_val && pid_val < base_val + self.size as u64
    }

    /// Convert actual PID to container-internal PID view
    pub fn to_container_pid(&self, actual_pid: Pid) -> Pid {
        Pid(actual_pid.0 - self.base.0 + 1)
    }

    /// Convert container-internal PID to actual PID
    pub fn to_actual_pid(&self, container_pid: Pid) -> Pid {
        Pid(container_pid.0 - 1 + self.base.0)
    }
}

/// Namespace isolation flags — what's separated for this container
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Namespace {
    /// PID isolation (always true — PID segment handles this)
    pub pid: bool,
    /// IPC isolation — separate MPMC route table
    pub ipc: bool,
    /// Filesystem isolation — container gets its own VFS root
    pub fs: bool,
    /// Network isolation (future)
    pub net: bool,
}

impl Namespace {
    /// Full isolation (default for OCI containers)
    pub fn full() -> Self {
        Self { pid: true, ipc: true, fs: true, net: true }
    }

    /// Host namespace (no isolation — for host services)
    pub fn host() -> Self {
        Self { pid: false, ipc: false, fs: false, net: false }
    }
}

/// Container state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerState {
    /// Created but not started
    Created,
    /// Running (cinitd.k active)
    Running,
    /// Stopped (all processes terminated)
    Stopped,
}

/// Container metadata
#[derive(Debug)]
pub struct Container {
    pub id: ContainerId,
    pub name: String,
    pub pid_segment: PidSegment,
    /// Container init process (PID 1 inside the container)
    pub root_pid: Pid,
    /// M-Registry subtree key for this container's config
    pub registry_subtree: Vec<u8>,
    /// Process count within this container
    pub process_count: u32,
    /// Namespace isolation config
    pub namespace: Namespace,
    /// Container state
    pub state: ContainerState,
    /// MPMC router ID for isolated IPC (0 = host router)
    pub mpmc_router_id: u64,
}

/// Errors from container operations
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerError {
    NotFound,
    NoSegments,
    PidOutOfRange,
    AlreadyExists,
}

/// PID segment allocator
pub struct PidSegmentAllocator {
    /// Available PID segments
    free_segments: Vec<PidSegment>,
    /// Segment size (default: 1000 PIDs)
    pub segment_size: u32,
}

impl PidSegmentAllocator {
    /// Create with a pool of segments starting from `base_pid`
    pub fn new(base_pid: Pid, num_segments: u32, segment_size: u32) -> Self {
        let mut free_segments = Vec::with_capacity(num_segments as usize);
        for i in 0..num_segments {
            free_segments.push(PidSegment {
                base: Pid(base_pid.0 + (i as u64 * segment_size as u64)),
                size: segment_size,
            });
        }
        Self {
            free_segments,
            segment_size,
        }
    }

    /// Allocate a PID segment
    pub fn allocate(&mut self) -> Result<PidSegment, ContainerError> {
        self.free_segments.pop().ok_or(ContainerError::NoSegments)
    }

    /// Free a PID segment
    pub fn free(&mut self, segment: PidSegment) {
        self.free_segments.push(segment);
    }

    /// Number of available segments
    pub fn available(&self) -> usize {
        self.free_segments.len()
    }
}

/// Container manager
pub struct ContainerManager {
    /// Active containers
    containers: BTreeMap<ContainerId, Container>,
    /// PID segment allocator
    pid_allocator: PidSegmentAllocator,
    /// Next container ID
    next_id: ContainerId,
    /// Next MPMC router ID for IPC isolation
    next_mpmc_id: u64,
}

impl ContainerManager {
    /// Create container manager with default PID pool
    ///
    /// Reserves PIDs 100_000..200_000 for containers (100 segments of 1000 PIDs)
    pub fn new() -> Self {
        Self {
            containers: BTreeMap::new(),
            pid_allocator: PidSegmentAllocator::new(Pid(100_000), 100, 1000),
            next_id: 1,
            next_mpmc_id: 1,
        }
    }

    /// Create container manager with custom PID pool
    pub fn with_pool(base_pid: Pid, num_segments: u32, segment_size: u32) -> Self {
        Self {
            containers: BTreeMap::new(),
            pid_allocator: PidSegmentAllocator::new(base_pid, num_segments, segment_size),
            next_id: 1,
            next_mpmc_id: 1,
        }
    }

    /// Create a new container with full namespace isolation
    pub fn create_container(&mut self, name: String) -> Result<ContainerId, ContainerError> {
        self.create_container_with_ns(name, Namespace::full())
    }

    /// Create a container with specific namespace config
    pub fn create_container_with_ns(
        &mut self,
        name: String,
        namespace: Namespace,
    ) -> Result<ContainerId, ContainerError> {
        // 1. Allocate PID segment
        let pid_segment = self.pid_allocator.allocate()?;

        // 2. Assign container ID
        let container_id = self.next_id;
        self.next_id += 1;

        // 3. Create registry subtree key
        let mut registry_key = Vec::new();
        registry_key.extend_from_slice(b"/containers/");
        // Simple numeric encoding for no_std
        let id_bytes = container_id.to_le_bytes();
        registry_key.extend_from_slice(&id_bytes);

        // 4. Root PID is the base of the segment
        let root_pid = pid_segment.base;

        // 5. Allocate MPMC router ID for IPC isolation
        let mpmc_router_id = if namespace.ipc {
            let id = self.next_mpmc_id;
            self.next_mpmc_id += 1;
            id
        } else {
            0 // host router
        };

        // 6. Store container
        let container = Container {
            id: container_id,
            name,
            pid_segment,
            root_pid,
            registry_subtree: registry_key,
            process_count: 1, // init process
            namespace,
            state: ContainerState::Created,
            mpmc_router_id,
        };

        self.containers.insert(container_id, container);
        Ok(container_id)
    }

    /// Destroy a container
    pub fn destroy_container(&mut self, container_id: ContainerId) -> Result<PidSegment, ContainerError> {
        let container = self.containers.remove(&container_id)
            .ok_or(ContainerError::NotFound)?;

        // Return PID segment to pool
        let segment = container.pid_segment;
        self.pid_allocator.free(segment);

        Ok(segment)
    }

    /// Get container by ID
    pub fn get_container(&self, container_id: ContainerId) -> Option<&Container> {
        self.containers.get(&container_id)
    }

    /// Get mutable container by ID
    pub fn get_container_mut(&mut self, container_id: ContainerId) -> Option<&mut Container> {
        self.containers.get_mut(&container_id)
    }

    /// Find which container owns a given PID
    pub fn find_container_for_pid(&self, pid: Pid) -> Option<ContainerId> {
        self.containers.iter()
            .find(|(_, c)| c.pid_segment.contains(pid))
            .map(|(&id, _)| id)
    }

    /// Translate actual PID to container-view PID
    pub fn to_container_view(&self, pid: Pid) -> Option<(ContainerId, Pid)> {
        for (&id, container) in &self.containers {
            if container.pid_segment.contains(pid) {
                return Some((id, container.pid_segment.to_container_pid(pid)));
            }
        }
        None
    }

    /// List all container IDs
    pub fn list_containers(&self) -> Vec<ContainerId> {
        self.containers.keys().copied().collect()
    }

    /// Number of active containers
    pub fn container_count(&self) -> usize {
        self.containers.len()
    }

    /// Available PID segments
    pub fn available_segments(&self) -> usize {
        self.pid_allocator.available()
    }

    /// Start a container (transition Created → Running)
    pub fn start_container(&mut self, container_id: ContainerId) -> Result<(), ContainerError> {
        let container = self.containers.get_mut(&container_id)
            .ok_or(ContainerError::NotFound)?;
        container.state = ContainerState::Running;
        Ok(())
    }

    /// Stop a container (transition Running → Stopped)
    pub fn stop_container(&mut self, container_id: ContainerId) -> Result<(), ContainerError> {
        let container = self.containers.get_mut(&container_id)
            .ok_or(ContainerError::NotFound)?;
        container.state = ContainerState::Stopped;
        Ok(())
    }

    /// Check if a PID's IPC message can reach another PID
    /// (same container or both on host namespace)
    pub fn can_ipc(&self, from_pid: Pid, to_pid: Pid) -> bool {
        let from_cid = self.find_container_for_pid(from_pid);
        let to_cid = self.find_container_for_pid(to_pid);

        match (from_cid, to_cid) {
            // Both in same container → allowed
            (Some(a), Some(b)) if a == b => true,
            // Both on host (not in any container) → allowed
            (None, None) => true,
            // One in container with IPC isolation, other outside → blocked
            (Some(cid), None) | (None, Some(cid)) => {
                self.containers.get(&cid)
                    .map(|c| !c.namespace.ipc)
                    .unwrap_or(false)
            }
            // Different containers → blocked
            _ => false,
        }
    }
}
