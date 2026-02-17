//! Basic Round-Robin Scheduler
//!
//! Minimal implementation for MVP.
//! Handles process states, context switching logic, and shadow PID tracking.

use mophere_core::types::{Pid, Uid, Gid, UID_ROOT, GID_ROOT};
use mophere_core::memory::ProcessMemory;
use alloc::collections::{VecDeque, BTreeMap};

/// Process State
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessState {
    Ready,
    Running,
    Blocked,
    Terminated,
}

/// Process Control Block
#[derive(Debug)]
pub struct ProcessControlBlock {
    pub pid: Pid,
    pub shadow_pid: Pid,
    pub state: ProcessState,
    pub priority: u8,
    /// Memory descriptor for this process
    pub memory: ProcessMemory,
    /// Parent PID (0 for kernel processes)
    pub parent_pid: Pid,
    /// User ID (0 = root)
    pub uid: Uid,
    /// Group ID (0 = root/wheel)
    pub gid: Gid,
}

/// Round-Robin Scheduler with shadow PID awareness
pub struct Scheduler {
    /// Ready queue of PIDs
    ready_queue: VecDeque<Pid>,
    /// All processes indexed by real PID
    processes: BTreeMap<Pid, ProcessControlBlock>,
    /// Shadow PID → real PID mapping for fast lookup
    shadow_to_real: BTreeMap<Pid, Pid>,
    /// Currently running process
    current_pid: Option<Pid>,
}

impl Scheduler {
    pub fn new() -> Self {
        Self {
            ready_queue: VecDeque::new(),
            processes: BTreeMap::new(),
            shadow_to_real: BTreeMap::new(),
            current_pid: None,
        }
    }

    /// Add a new process with shadow PID tracking
    pub fn add_process(&mut self, pid: Pid, priority: u8, parent_pid: Pid) {
        self.add_process_with_cred(pid, priority, parent_pid, UID_ROOT, GID_ROOT);
    }

    /// Add a new process with explicit UID/GID
    pub fn add_process_with_cred(
        &mut self,
        pid: Pid,
        priority: u8,
        parent_pid: Pid,
        uid: Uid,
        gid: Gid,
    ) {
        let shadow_pid = pid.to_shadow();
        let memory = ProcessMemory::new(pid);

        let pcb = ProcessControlBlock {
            pid,
            shadow_pid,
            state: ProcessState::Ready,
            priority,
            memory,
            parent_pid,
            uid,
            gid,
        };

        self.shadow_to_real.insert(shadow_pid, pid);
        self.processes.insert(pid, pcb);
        self.ready_queue.push_back(pid);
    }

    /// Schedule next process (round-robin)
    pub fn schedule(&mut self) -> Option<Pid> {
        // If current process was running, put it back in ready queue
        if let Some(pid) = self.current_pid {
            if let Some(pcb) = self.processes.get_mut(&pid) {
                if pcb.state == ProcessState::Running {
                    pcb.state = ProcessState::Ready;
                    self.ready_queue.push_back(pid);
                }
            }
        }

        // Get next ready process
        if let Some(next_pid) = self.ready_queue.pop_front() {
            if let Some(pcb) = self.processes.get_mut(&next_pid) {
                pcb.state = ProcessState::Running;
                self.current_pid = Some(next_pid);
                return Some(next_pid);
            }
        }

        None // Idle
    }

    /// Block current process
    pub fn block_current(&mut self) {
        if let Some(pid) = self.current_pid {
            if let Some(pcb) = self.processes.get_mut(&pid) {
                pcb.state = ProcessState::Blocked;
            }
            self.current_pid = None;
            self.schedule();
        }
    }

    /// Unblock a process
    pub fn unblock(&mut self, pid: Pid) {
        if let Some(pcb) = self.processes.get_mut(&pid) {
            if pcb.state == ProcessState::Blocked {
                pcb.state = ProcessState::Ready;
                self.ready_queue.push_back(pid);
            }
        }
    }

    /// Terminate a process and clean up shadow PID mapping
    pub fn terminate(&mut self, pid: Pid) {
        if let Some(pcb) = self.processes.get_mut(&pid) {
            pcb.state = ProcessState::Terminated;
            self.shadow_to_real.remove(&pcb.shadow_pid);
        }
        // Remove from ready queue if present
        self.ready_queue.retain(|&p| p != pid);
        if self.current_pid == Some(pid) {
            self.current_pid = None;
        }
    }

    /// Resolve shadow PID to real PID
    pub fn resolve_shadow(&self, shadow_pid: Pid) -> Option<Pid> {
        self.shadow_to_real.get(&shadow_pid).copied()
    }

    /// Get process control block by PID
    pub fn get_process(&self, pid: Pid) -> Option<&ProcessControlBlock> {
        self.processes.get(&pid)
    }

    /// Get mutable process control block
    pub fn get_process_mut(&mut self, pid: Pid) -> Option<&mut ProcessControlBlock> {
        self.processes.get_mut(&pid)
    }

    /// Get mutable process memory by PID
    pub fn get_process_memory_mut(&mut self, pid: Pid) -> Option<&mut ProcessMemory> {
        self.processes.get_mut(&pid).map(|pcb| &mut pcb.memory)
    }

    /// Current running PID
    pub fn current(&self) -> Option<Pid> {
        self.current_pid
    }

    /// Number of active (non-terminated) processes
    pub fn process_count(&self) -> usize {
        self.processes.values()
            .filter(|p| p.state != ProcessState::Terminated)
            .count()
    }
}
