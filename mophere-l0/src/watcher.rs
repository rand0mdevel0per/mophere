//! Watcher - Pool Service Monitor
//!
//! Watchers run in L0 protected memory and monitor pool services.
//! They auto-scale worker counts based on queue depth metrics,
//! and implement CrashLoopBackOff detection per spec Section 4.2.1.

use mophere_core::types::{Pid, ServiceId};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use alloc::string::String;
use core::sync::atomic::{AtomicU32, AtomicU64};

/// Unique identifier for a watcher instance
pub type WatcherId = u64;

/// Pool configuration controlling auto-scaling behavior
#[derive(Debug, Clone)]
pub struct PoolConfig {
    pub min_workers: u32,
    pub max_workers: u32,
    /// Scale up when queue load exceeds this ratio (0.0-1.0)
    pub scale_up_threshold_pct: u32, // stored as percentage (0-100) for no_std
    /// Scale down when queue load drops below this ratio
    pub scale_down_threshold_pct: u32,
    /// Health check interval in milliseconds
    pub health_check_interval_ms: u64,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            min_workers: 1,
            max_workers: 16,
            scale_up_threshold_pct: 70,
            scale_down_threshold_pct: 30,
            health_check_interval_ms: 5000,
        }
    }
}

/// Shared metrics written by the pool service, read by the watcher
#[repr(C)]
pub struct PoolMetrics {
    pub current_workers: AtomicU32,
    pub queue_depth: AtomicU32,
    pub avg_latency_us: AtomicU32,
    pub crash_count: AtomicU32,
    pub requests_processed: AtomicU64,
}

impl PoolMetrics {
    pub fn new() -> Self {
        Self {
            current_workers: AtomicU32::new(0),
            queue_depth: AtomicU32::new(0),
            avg_latency_us: AtomicU32::new(0),
            crash_count: AtomicU32::new(0),
            requests_processed: AtomicU64::new(0),
        }
    }
}

/// Record of a worker crash for CrashLoopBackOff detection
#[derive(Debug, Clone)]
pub struct CrashEvent {
    /// Monotonic tick count at crash time (no SystemTime in no_std)
    pub tick: u64,
    pub pid: Pid,
    pub signal: i32,
}

/// Actions the watcher can take
#[derive(Debug)]
pub enum WatcherAction {
    NoAction,
    ScaleUp { target_workers: u32 },
    ScaleDown { target_workers: u32 },
    Restart,
    CrashLoopBackOff {
        reason: &'static str,
        service_id: ServiceId,
    },
}

/// Watcher monitors a single pool service and auto-scales it
pub struct Watcher {
    pub id: WatcherId,
    pub service_id: ServiceId,
    pub service_name: String,
    pub pool_config: PoolConfig,
    /// Current worker PIDs
    pub workers: Vec<Pid>,
    /// Crash history for CrashLoopBackOff detection
    pub crash_history: VecDeque<CrashEvent>,
    /// Metrics snapshot (in real impl, shared memory)
    current_workers: u32,
    current_queue_depth: u32,
}

impl Watcher {
    pub fn new(id: WatcherId, service_id: ServiceId, service_name: String, config: PoolConfig) -> Self {
        Self {
            id,
            service_id,
            service_name,
            pool_config: config,
            workers: Vec::new(),
            crash_history: VecDeque::new(),
            current_workers: 0,
            current_queue_depth: 0,
        }
    }

    /// Update metrics snapshot (called before check_and_scale)
    pub fn update_metrics(&mut self, workers: u32, queue_depth: u32) {
        self.current_workers = workers;
        self.current_queue_depth = queue_depth;
    }

    /// Check metrics and determine scaling action
    /// Called periodically by L0 watchdog (every ~100ms)
    pub fn check_and_scale(&self, current_tick: u64) -> WatcherAction {
        let workers = self.current_workers;
        let depth = self.current_queue_depth;

        // Calculate load factor (percentage * 100 to avoid floats)
        let capacity = workers * 10; // Each worker handles ~10 queued tasks
        let load_pct = if capacity > 0 {
            (depth * 100) / capacity
        } else {
            100 // No workers = max load
        };

        // Check for CrashLoopBackOff: 3+ crashes within ~60 second window
        // Using tick-based estimation (assume 10ms per tick)
        let crash_window_ticks = 6000; // ~60 seconds at 10ms/tick
        let recent_crashes = self.crash_history.iter()
            .filter(|e| current_tick.saturating_sub(e.tick) < crash_window_ticks)
            .count();

        if recent_crashes >= 3 {
            return WatcherAction::CrashLoopBackOff {
                reason: "Service crashed 3+ times in 60 seconds",
                service_id: self.service_id,
            };
        }

        // Scale up if load is high
        if load_pct > self.pool_config.scale_up_threshold_pct
            && workers < self.pool_config.max_workers
        {
            let target = (workers * 2).min(self.pool_config.max_workers);
            return WatcherAction::ScaleUp { target_workers: target };
        }

        // Scale down if load is low
        if load_pct < self.pool_config.scale_down_threshold_pct
            && workers > self.pool_config.min_workers
        {
            let target = (workers / 2).max(self.pool_config.min_workers);
            return WatcherAction::ScaleDown { target_workers: target };
        }

        WatcherAction::NoAction
    }

    /// Record a worker crash event
    pub fn on_worker_crash(&mut self, pid: Pid, signal: i32, tick: u64) {
        self.crash_history.push_back(CrashEvent {
            tick,
            pid,
            signal,
        });

        // Keep only last 10 crashes
        while self.crash_history.len() > 10 {
            self.crash_history.pop_front();
        }

        // Remove from workers list
        self.workers.retain(|&p| p != pid);
        self.current_workers = self.workers.len() as u32;
    }

    /// Add a worker PID
    pub fn add_worker(&mut self, pid: Pid) {
        self.workers.push(pid);
        self.current_workers = self.workers.len() as u32;
    }

    /// Remove a worker PID (graceful shutdown)
    pub fn remove_worker(&mut self) -> Option<Pid> {
        let pid = self.workers.pop();
        self.current_workers = self.workers.len() as u32;
        pid
    }
}
