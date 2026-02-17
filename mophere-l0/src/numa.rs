//! NUMA-Aware Scheduler
//!
//! Per-NUMA-node run queues with work-stealing.
//! Shadow PIDs are always scheduled on the same node as the real PID.
//! Per spec Section 6.2.

use mophere_core::types::Pid;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use alloc::vec;
use core::sync::atomic::{AtomicU32, Ordering};

/// NUMA node identifier
pub type NodeId = u32;
/// CPU core identifier
pub type CpuId = u32;

/// Per-NUMA-node run queue
pub struct RunQueue {
    pub node_id: NodeId,
    pub tasks: VecDeque<Pid>,
    pub load: AtomicU32,
}

impl RunQueue {
    pub fn new(node_id: NodeId) -> Self {
        Self {
            node_id,
            tasks: VecDeque::new(),
            load: AtomicU32::new(0),
        }
    }
}

/// NUMA node descriptor
#[derive(Debug, Clone)]
pub struct NumaNode {
    pub id: NodeId,
    pub cpus: Vec<CpuId>,
    pub memory_mb: u64,
}

/// NUMA topology information
pub struct NumaTopology {
    pub nodes: Vec<NumaNode>,
    /// Inter-node latency matrix (distances[i][j] = latency from i to j)
    pub distances: Vec<Vec<u32>>,
}

impl NumaTopology {
    /// Create a simple single-node topology (for non-NUMA systems)
    pub fn single_node(num_cpus: u32, memory_mb: u64) -> Self {
        let cpus: Vec<CpuId> = (0..num_cpus).collect();
        Self {
            nodes: vec![NumaNode {
                id: 0,
                cpus,
                memory_mb,
            }],
            distances: vec![vec![10]], // Self-distance = 10 (ACPI convention)
        }
    }
}

/// NUMA-aware scheduler
pub struct NumaScheduler {
    /// Per-NUMA-node run queues
    run_queues: Vec<RunQueue>,
    /// Process → NUMA node mapping
    process_node_map: BTreeMap<Pid, NodeId>,
    /// Node topology
    pub topology: NumaTopology,
}

impl NumaScheduler {
    /// Create scheduler from NUMA topology
    pub fn new(topology: NumaTopology) -> Self {
        let run_queues = topology.nodes.iter()
            .map(|n| RunQueue::new(n.id))
            .collect();

        Self {
            run_queues,
            process_node_map: BTreeMap::new(),
            topology,
        }
    }

    /// Schedule process on a NUMA node
    pub fn schedule_on_node(
        &mut self,
        pid: Pid,
        preferred_node: Option<NodeId>,
    ) -> NodeId {
        let node = preferred_node.unwrap_or_else(|| self.find_least_loaded_node());
        let node_idx = node as usize;

        if node_idx < self.run_queues.len() {
            self.run_queues[node_idx].tasks.push_back(pid);
            self.run_queues[node_idx].load.fetch_add(1, Ordering::Relaxed);
            self.process_node_map.insert(pid, node);
        }

        node
    }

    /// Schedule shadow PID on same node as real PID
    pub fn schedule_shadow_pid(&mut self, real_pid: Pid) -> Option<NodeId> {
        let node = self.process_node_map.get(&real_pid).copied()?;
        let shadow_pid = real_pid.to_shadow();
        self.schedule_on_node(shadow_pid, Some(node));
        Some(node)
    }

    /// Get the next PID to run from a specific node
    pub fn next_on_node(&mut self, node_id: NodeId) -> Option<Pid> {
        let node_idx = node_id as usize;
        if node_idx < self.run_queues.len() {
            let pid = self.run_queues[node_idx].tasks.pop_front();
            if pid.is_some() {
                self.run_queues[node_idx].load.fetch_sub(1, Ordering::Relaxed);
            }
            pid
        } else {
            None
        }
    }

    /// Remove a process from the scheduler
    pub fn remove_process(&mut self, pid: Pid) {
        if let Some(node) = self.process_node_map.remove(&pid) {
            let node_idx = node as usize;
            if node_idx < self.run_queues.len() {
                self.run_queues[node_idx].tasks.retain(|&p| p != pid);
                self.run_queues[node_idx].load.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    /// Find least loaded NUMA node
    fn find_least_loaded_node(&self) -> NodeId {
        self.run_queues.iter()
            .enumerate()
            .min_by_key(|(_, rq)| rq.load.load(Ordering::Relaxed))
            .map(|(i, _)| i as NodeId)
            .unwrap_or(0)
    }

    /// Balance load across NUMA nodes via work-stealing
    pub fn balance_load(&mut self) {
        if self.run_queues.is_empty() {
            return;
        }

        let total_load: u32 = self.run_queues.iter()
            .map(|rq| rq.load.load(Ordering::Relaxed))
            .sum();
        let avg_load = total_load / self.run_queues.len() as u32;

        // Find overloaded nodes and steal tasks
        let node_count = self.run_queues.len();
        for from_node in 0..node_count {
            let load = self.run_queues[from_node].load.load(Ordering::Relaxed);
            if load > avg_load * 2 {
                self.steal_tasks(from_node as NodeId, avg_load);
            }
        }
    }

    /// Steal tasks from an overloaded node
    fn steal_tasks(&mut self, from_node: NodeId, target_load: u32) {
        let from_idx = from_node as usize;
        let current_load = self.run_queues[from_idx].load.load(Ordering::Relaxed);
        if current_load <= target_load {
            return;
        }
        let to_steal = current_load - target_load;

        for _ in 0..to_steal {
            if let Some(pid) = self.run_queues[from_idx].tasks.pop_front() {
                let to_node = self.find_closest_available_node(from_node);
                let to_idx = to_node as usize;

                self.run_queues[to_idx].tasks.push_back(pid);
                self.run_queues[to_idx].load.fetch_add(1, Ordering::Relaxed);
                self.run_queues[from_idx].load.fetch_sub(1, Ordering::Relaxed);
                self.process_node_map.insert(pid, to_node);
            }
        }
    }

    /// Find closest node with available capacity
    fn find_closest_available_node(&self, from_node: NodeId) -> NodeId {
        let from_idx = from_node as usize;
        if from_idx >= self.topology.distances.len() {
            return 0;
        }
        let distances = &self.topology.distances[from_idx];

        (0..self.run_queues.len())
            .filter(|&i| i != from_idx)
            .min_by_key(|&i| {
                let load = self.run_queues[i].load.load(Ordering::Relaxed);
                let distance = if i < distances.len() { distances[i] } else { u32::MAX };
                // Score = load * distance (prefer close AND underloaded)
                load.saturating_mul(distance)
            })
            .unwrap_or(0) as NodeId
    }

    /// Get node for a process
    pub fn get_process_node(&self, pid: Pid) -> Option<NodeId> {
        self.process_node_map.get(&pid).copied()
    }

    /// Get total load across all nodes
    pub fn total_load(&self) -> u32 {
        self.run_queues.iter()
            .map(|rq| rq.load.load(Ordering::Relaxed))
            .sum()
    }

    /// Get load on a specific node
    pub fn node_load(&self, node_id: NodeId) -> u32 {
        self.run_queues.get(node_id as usize)
            .map(|rq| rq.load.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Number of NUMA nodes
    pub fn node_count(&self) -> usize {
        self.run_queues.len()
    }
}
