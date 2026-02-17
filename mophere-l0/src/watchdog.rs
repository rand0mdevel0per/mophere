//! Multi-Component Watchdog System
//!
//! N watchdog components in L0 protected memory monitor each other.
//! Each component also checks all pool service watchers.
//! A hardware watchdog timer serves as the final failsafe.
//! Per spec Section 5.1.

use crate::watcher::{Watcher, WatcherAction, WatcherId};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

/// Hardware watchdog timer (stub for Phase 1 — real hardware access in Phase 2)
pub struct HardwareWatchdog {
    /// Timeout in ticks (e.g., 600_000 = 60 seconds at 10ms/tick)
    pub timeout_ticks: u64,
    /// Last pet timestamp (ticks)
    pub last_pet: AtomicU64,
}

impl HardwareWatchdog {
    pub fn new(timeout_ticks: u64) -> Self {
        Self {
            timeout_ticks,
            last_pet: AtomicU64::new(0),
        }
    }

    /// Pet the watchdog (reset timer)
    pub fn pet(&self, current_tick: u64) {
        self.last_pet.store(current_tick, Ordering::Release);
        // Phase 2: write to hardware watchdog register
        // unsafe { reset_hw_watchdog(); }
    }

    /// Check if watchdog has expired
    pub fn is_expired(&self, current_tick: u64) -> bool {
        let last = self.last_pet.load(Ordering::Acquire);
        current_tick.saturating_sub(last) > self.timeout_ticks
    }
}

/// A single watchdog component that monitors peers and pool services
pub struct WatchdogComponent {
    pub id: u8,
    /// Last heartbeat tick
    pub last_heartbeat: AtomicU64,
    /// IDs of watchers this component monitors
    pub monitored_watchers: Vec<WatcherId>,
}

impl WatchdogComponent {
    pub fn new(id: u8) -> Self {
        Self {
            id,
            last_heartbeat: AtomicU64::new(0),
            monitored_watchers: Vec::new(),
        }
    }

    /// Update heartbeat
    pub fn heartbeat(&self, tick: u64) {
        self.last_heartbeat.store(tick, Ordering::Release);
    }

    /// Check if this component is alive
    pub fn is_alive(&self, current_tick: u64, timeout_ticks: u64) -> bool {
        let last = self.last_heartbeat.load(Ordering::Acquire);
        current_tick.saturating_sub(last) < timeout_ticks
    }
}

/// Actions the watchdog system can emit
#[derive(Debug)]
pub enum WatchdogEvent {
    /// A peer watchdog component failed
    PeerDead { component_id: u8 },
    /// A pool service needs scaling
    WatcherAction { watcher_id: WatcherId, action: WatcherAction },
    /// Hardware watchdog expired (system-critical)
    HardwareTimeout,
    /// A service was restarted after failure
    ServiceRestarted { service_id: u64, restart_count: u32 },
    /// A critical service hit CrashLoopBackOff — kernel should panic
    CrashLoopBackOff { service_id: u64, restart_count: u32 },
    /// Everything is fine
    AllHealthy,
}

/// Tracks restart history for a registered service
#[derive(Debug)]
pub struct ServiceHealth {
    pub service_id: u64,
    pub critical: bool,
    /// Number of restarts since registration
    pub restart_count: u32,
    /// Tick of last restart
    pub last_restart_tick: u64,
    /// Maximum restarts before CrashLoopBackOff
    pub max_restarts: u32,
}

/// Multi-component watchdog system
pub struct WatchdogSystem {
    /// Individual watchdog components
    pub components: Vec<WatchdogComponent>,
    /// Hardware watchdog timer (final failsafe)
    pub hw_timer: HardwareWatchdog,
    /// Pool service watchers
    pub watchers: BTreeMap<WatcherId, Watcher>,
    /// Service health tracking (service_id → health)
    pub service_health: BTreeMap<u64, ServiceHealth>,
    /// Peer heartbeat timeout in ticks (default: 100 = 1 second at 10ms/tick)
    pub peer_timeout_ticks: u64,
    /// Next watcher ID
    next_watcher_id: WatcherId,
}

impl WatchdogSystem {
    /// Create a new watchdog system with `num_components` peer components
    pub fn new(num_components: usize) -> Self {
        let mut components = Vec::with_capacity(num_components);
        for i in 0..num_components {
            components.push(WatchdogComponent::new(i as u8));
        }

        Self {
            components,
            hw_timer: HardwareWatchdog::new(600_000), // 60 seconds at 10ms/tick
            watchers: BTreeMap::new(),
            service_health: BTreeMap::new(),
            peer_timeout_ticks: 100, // 1 second at 10ms/tick
            next_watcher_id: 1,
        }
    }

    /// Register a pool service watcher
    pub fn register_watcher(&mut self, watcher: Watcher) -> WatcherId {
        let id = self.next_watcher_id;
        self.next_watcher_id += 1;
        self.watchers.insert(id, watcher);
        id
    }

    /// Unregister a watcher
    pub fn unregister_watcher(&mut self, id: WatcherId) {
        self.watchers.remove(&id);
    }

    /// Run a single watchdog tick for a specific component
    ///
    /// Returns events that need to be acted upon by the kernel.
    /// Called periodically (every ~10ms) by the kernel tick handler.
    pub fn tick(&self, component_id: u8, current_tick: u64) -> Vec<WatchdogEvent> {
        let mut events = Vec::new();

        // 1. Pet hardware watchdog
        self.hw_timer.pet(current_tick);

        // 2. Check peer watchdog components
        for comp in &self.components {
            if comp.id == component_id {
                continue; // Don't check self
            }

            if !comp.is_alive(current_tick, self.peer_timeout_ticks) {
                events.push(WatchdogEvent::PeerDead {
                    component_id: comp.id,
                });
            }
        }

        // 3. Check all pool service watchers
        for (&watcher_id, watcher) in &self.watchers {
            let action = watcher.check_and_scale(current_tick);
            match action {
                WatcherAction::NoAction => {}
                _ => {
                    events.push(WatchdogEvent::WatcherAction {
                        watcher_id,
                        action,
                    });
                }
            }
        }

        // 4. Update own heartbeat
        if let Some(comp) = self.components.get(component_id as usize) {
            comp.heartbeat(current_tick);
        }

        if events.is_empty() {
            events.push(WatchdogEvent::AllHealthy);
        }

        events
    }

    /// Get a mutable watcher reference
    pub fn get_watcher_mut(&mut self, id: WatcherId) -> Option<&mut Watcher> {
        self.watchers.get_mut(&id)
    }

    /// Number of active components
    pub fn component_count(&self) -> usize {
        self.components.len()
    }

    /// Number of registered watchers
    pub fn watcher_count(&self) -> usize {
        self.watchers.len()
    }

    /// Register a service for health tracking
    pub fn register_service(&mut self, service_id: u64, critical: bool, max_restarts: u32) {
        self.service_health.insert(service_id, ServiceHealth {
            service_id,
            critical,
            restart_count: 0,
            last_restart_tick: 0,
            max_restarts,
        });
    }

    /// Record a service restart. Returns event indicating outcome.
    pub fn record_restart(&mut self, service_id: u64, current_tick: u64) -> WatchdogEvent {
        if let Some(health) = self.service_health.get_mut(&service_id) {
            health.restart_count += 1;
            health.last_restart_tick = current_tick;

            if health.restart_count >= health.max_restarts {
                if health.critical {
                    return WatchdogEvent::CrashLoopBackOff {
                        service_id,
                        restart_count: health.restart_count,
                    };
                }
                // Non-critical: still report but kernel won't panic
            }

            WatchdogEvent::ServiceRestarted {
                service_id,
                restart_count: health.restart_count,
            }
        } else {
            WatchdogEvent::ServiceRestarted {
                service_id,
                restart_count: 1,
            }
        }
    }

    /// Check if a service is in CrashLoopBackOff
    pub fn is_crash_loop(&self, service_id: u64) -> bool {
        self.service_health.get(&service_id)
            .map(|h| h.restart_count >= h.max_restarts)
            .unwrap_or(false)
    }

    /// Reset restart counter (e.g., after successful health check period)
    pub fn reset_restart_count(&mut self, service_id: u64) {
        if let Some(health) = self.service_health.get_mut(&service_id) {
            health.restart_count = 0;
        }
    }
}
