//! dman — Service Manager (systemd-like)
//!
//! Manages lifecycle of all L1 services. Provides:
//! - Service unit definitions (name, type, deps, restart policy)
//! - Start/stop/restart with dependency ordering
//! - Log collection per service (ring buffer)
//! - pherectl CLI interface
//! - syslogctl log viewer

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use alloc::format;

/// Service state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed,
}

impl ServiceState {
    pub fn as_str(&self) -> &str {
        match self {
            ServiceState::Stopped => "stopped",
            ServiceState::Starting => "starting",
            ServiceState::Running => "running",
            ServiceState::Stopping => "stopping",
            ServiceState::Failed => "failed",
        }
    }
}

/// Restart policy
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartPolicy {
    /// Never restart
    No,
    /// Restart on failure only
    OnFailure,
    /// Always restart
    Always,
}

/// Service type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceType {
    /// Core kernel service (L0)
    Kernel,
    /// L1 service (driver, daemon)
    Service,
    /// One-shot (run once at boot)
    Oneshot,
}

/// Service unit definition
pub struct ServiceUnit {
    pub name: String,
    pub description: String,
    pub service_type: ServiceType,
    pub state: ServiceState,
    pub restart_policy: RestartPolicy,
    /// Services that must start before this one
    pub after: Vec<String>,
    /// Is this service critical (system won't boot without it)?
    pub critical: bool,
    /// Monotonic tick when service was started
    pub started_at: u64,
    /// Number of restarts
    pub restart_count: u32,
    /// Whether service is enabled (starts at boot)
    pub enabled: bool,
}

/// Log entry from a service
pub struct LogEntry {
    pub tick: u64,
    pub service: String,
    pub level: LogLevel,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(&self) -> &str {
        match self {
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERR ",
        }
    }
}

const MAX_LOG_ENTRIES: usize = 512;

/// dman — the service manager
pub struct Dman {
    services: BTreeMap<String, ServiceUnit>,
    logs: Vec<LogEntry>,
    tick: u64,
}

impl Dman {
    pub fn new() -> Self {
        Self {
            services: BTreeMap::new(),
            logs: Vec::new(),
            tick: 0,
        }
    }

    /// Register a service unit
    pub fn register(&mut self, unit: ServiceUnit) {
        let name = unit.name.clone();
        self.log(LogLevel::Info, &name, &format!("registered (type={:?})", unit.service_type));
        self.services.insert(name, unit);
    }

    /// Start a service by name
    pub fn start(&mut self, name: &str) -> Result<(), String> {
        let unit = self.services.get_mut(name)
            .ok_or_else(|| format!("service '{}' not found", name))?;

        match unit.state {
            ServiceState::Running => return Err(format!("'{}' is already running", name)),
            ServiceState::Starting => return Err(format!("'{}' is already starting", name)),
            _ => {}
        }

        // Check dependencies
        let after = unit.after.clone();
        for dep in &after {
            if let Some(dep_unit) = self.services.get(dep.as_str()) {
                if dep_unit.state != ServiceState::Running {
                    return Err(format!("dependency '{}' is not running", dep));
                }
            }
        }

        let unit = self.services.get_mut(name).unwrap();
        unit.state = ServiceState::Running;
        unit.started_at = self.tick;
        self.log(LogLevel::Info, name, "started");
        Ok(())
    }

    /// Stop a service by name
    pub fn stop(&mut self, name: &str) -> Result<(), String> {
        let unit = self.services.get_mut(name)
            .ok_or_else(|| format!("service '{}' not found", name))?;

        if unit.state == ServiceState::Stopped {
            return Err(format!("'{}' is already stopped", name));
        }

        unit.state = ServiceState::Stopped;
        self.log(LogLevel::Info, name, "stopped");
        Ok(())
    }

    /// Restart a service
    pub fn restart(&mut self, name: &str) -> Result<(), String> {
        // Stop if running
        if let Some(unit) = self.services.get(name) {
            if unit.state == ServiceState::Running {
                self.stop(name)?;
            }
        }
        self.start(name)?;
        if let Some(unit) = self.services.get_mut(name) {
            unit.restart_count += 1;
        }
        Ok(())
    }

    /// Enable a service (auto-start at boot)
    pub fn enable(&mut self, name: &str) -> Result<(), String> {
        let unit = self.services.get_mut(name)
            .ok_or_else(|| format!("service '{}' not found", name))?;
        unit.enabled = true;
        self.log(LogLevel::Info, name, "enabled");
        Ok(())
    }

    /// Disable a service
    pub fn disable(&mut self, name: &str) -> Result<(), String> {
        let unit = self.services.get_mut(name)
            .ok_or_else(|| format!("service '{}' not found", name))?;
        unit.enabled = false;
        self.log(LogLevel::Info, name, "disabled");
        Ok(())
    }

    /// Check if a service is in Running state
    pub fn is_running(&self, name: &str) -> bool {
        self.services.get(name).map_or(false, |u| u.state == ServiceState::Running)
    }

    /// Get service info
    pub fn get(&self, name: &str) -> Option<&ServiceUnit> {
        self.services.get(name)
    }

    /// List all services
    pub fn list(&self) -> Vec<&ServiceUnit> {
        self.services.values().collect()
    }

    /// Start all enabled services (boot sequence, dependency-ordered)
    pub fn boot_all(&mut self) {
        let names: Vec<String> = self.services.keys().cloned().collect();
        loop {
            let mut started_any = false;
            for name in &names {
                if let Some(unit) = self.services.get(name) {
                    if unit.enabled && unit.state == ServiceState::Stopped {
                        if self.start(name).is_ok() {
                            started_any = true;
                        }
                    }
                }
            }
            if !started_any { break; }
        }
    }

    /// Advance tick
    pub fn tick(&mut self, delta: u64) {
        self.tick += delta;
    }

    /// Current tick
    pub fn current_tick(&self) -> u64 {
        self.tick
    }

    /// Add a log entry
    pub fn log(&mut self, level: LogLevel, service: &str, message: &str) {
        if self.logs.len() >= MAX_LOG_ENTRIES {
            self.logs.remove(0);
        }
        self.logs.push(LogEntry {
            tick: self.tick,
            service: String::from(service),
            level,
            message: String::from(message),
        });
    }

    /// Get logs, optionally filtered by service name
    pub fn get_logs(&self, service_filter: Option<&str>, limit: usize) -> Vec<&LogEntry> {
        let iter = self.logs.iter().rev();
        match service_filter {
            Some(name) => iter.filter(|e| e.service == name).take(limit).collect(),
            None => iter.take(limit).collect(),
        }
    }

    /// Get log count
    pub fn log_count(&self) -> usize {
        self.logs.len()
    }
}
