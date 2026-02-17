//! IOMMU Manager - DMA Access Control with Hot/Cold Path
//!
//! Phase 2: Hot/cold path separation with frequency tracking.
//! Hot rules are checked first (simulating hardware-accelerated path).
//! Cold rules are checked in software. Rules are promoted/demoted
//! based on access frequency with hysteresis to prevent oscillation.
//! Per spec Section 6.1.

use mophere_core::types::PhysAddr;
use mophere_core::memory::DeviceId;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// DMA address (physical address for device access)
pub type DmaAddr = PhysAddr;

/// Memory range for DMA permissions
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRange {
    pub start: DmaAddr,
    pub end: DmaAddr,
}

/// DMA permission flags
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaPermissions {
    pub read: bool,
    pub write: bool,
}

/// IOMMU rule: allows a device to access specific memory regions
#[derive(Debug, Clone)]
pub struct IommuRule {
    pub device_id: DeviceId,
    pub allowed_regions: Vec<MemoryRange>,
    pub permissions: DmaPermissions,
}

/// Access statistics for hot/cold promotion decisions
#[derive(Debug, Clone)]
pub struct AccessStats {
    /// Total access count
    pub access_count: u64,
    /// Access count in current window
    pub window_count: u32,
    /// Last access tick
    pub last_access_tick: u64,
    /// Tick when window started
    pub window_start_tick: u64,
}

impl AccessStats {
    fn new(tick: u64) -> Self {
        Self {
            access_count: 0,
            window_count: 0,
            last_access_tick: tick,
            window_start_tick: tick,
        }
    }

    /// Calculate accesses per window (approximate frequency)
    fn frequency(&self, current_tick: u64) -> u32 {
        let elapsed = current_tick.saturating_sub(self.window_start_tick);
        if elapsed == 0 {
            return self.window_count;
        }
        // Normalize to accesses per 100 ticks
        (self.window_count as u64 * 100 / elapsed) as u32
    }

    /// Reset the measurement window
    fn reset_window(&mut self, tick: u64) {
        self.window_count = 0;
        self.window_start_tick = tick;
    }
}

/// IOMMU errors
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IommuError {
    AccessDenied,
    DeviceNotFound,
    RuleLimitReached,
    InvalidRegion,
    HotPathFull,
}

/// Maximum number of hot rules (simulating hardware slot limit)
const MAX_HOT_RULES: usize = 100;

/// IOMMU manager with hot/cold path optimization
///
/// Hot rules: checked first, limited slots (simulates hardware IOMMU)
/// Cold rules: checked in software, unlimited
/// Rules are promoted/demoted based on access frequency with hysteresis.
pub struct IommuManager {
    /// Hot rules: hardware-accelerated (limited slots)
    hot_rules: Vec<IommuRule>,
    /// Cold rules: software-checked (unlimited), indexed by device ID
    cold_rules: BTreeMap<DeviceId, Vec<IommuRule>>,
    /// Access frequency tracker per (device, region_start)
    access_tracker: BTreeMap<(DeviceId, DmaAddr), AccessStats>,
    /// Hysteresis: promote when frequency exceeds this (accesses per 100 ticks)
    promote_threshold: u32,
    /// Hysteresis: demote when frequency drops below this
    demote_threshold: u32,
    /// Total access counter
    total_accesses: u64,
    /// Maximum rules per device in cold path
    max_cold_rules_per_device: usize,
}

impl IommuManager {
    pub fn new() -> Self {
        Self {
            hot_rules: Vec::new(),
            cold_rules: BTreeMap::new(),
            access_tracker: BTreeMap::new(),
            promote_threshold: 50,  // 50 accesses per 100 ticks
            demote_threshold: 5,    // 5 accesses per 100 ticks
            total_accesses: 0,
            max_cold_rules_per_device: 64,
        }
    }

    /// Add an IOMMU rule (starts in cold path)
    pub fn add_rule(&mut self, rule: IommuRule) -> Result<(), IommuError> {
        if rule.allowed_regions.is_empty() {
            return Err(IommuError::InvalidRegion);
        }

        let device_rules = self.cold_rules.entry(rule.device_id).or_default();
        if device_rules.len() >= self.max_cold_rules_per_device {
            return Err(IommuError::RuleLimitReached);
        }

        device_rules.push(rule);
        Ok(())
    }

    /// Add a rule directly to the hot path
    pub fn add_hot_rule(&mut self, rule: IommuRule) -> Result<(), IommuError> {
        if rule.allowed_regions.is_empty() {
            return Err(IommuError::InvalidRegion);
        }
        if self.hot_rules.len() >= MAX_HOT_RULES {
            return Err(IommuError::HotPathFull);
        }
        self.hot_rules.push(rule);
        Ok(())
    }

    /// Remove all rules for a device (both hot and cold)
    pub fn remove_device_rules(&mut self, device_id: DeviceId) {
        self.cold_rules.remove(&device_id);
        self.hot_rules.retain(|r| r.device_id != device_id);
        self.access_tracker.retain(|&(dev, _), _| dev != device_id);
    }

    /// Check if a DMA access is allowed
    ///
    /// 1. Try hot path first (fast)
    /// 2. Fall back to cold path (slower)
    /// 3. Track access frequency for promotion/demotion
    pub fn check_dma_access(
        &mut self,
        device_id: DeviceId,
        addr: DmaAddr,
        size: usize,
        write: bool,
        current_tick: u64,
    ) -> Result<(), IommuError> {
        let end_addr = addr + size as u64;

        // 1. Try hot path
        if self.check_hot_path(device_id, addr, end_addr, write) {
            self.track_access(device_id, addr, current_tick);
            self.total_accesses += 1;
            return Ok(());
        }

        // 2. Fall back to cold path
        if self.check_cold_path(device_id, addr, end_addr, write) {
            self.track_access(device_id, addr, current_tick);
            self.total_accesses += 1;

            // Maybe promote to hot path
            self.maybe_promote(device_id, addr, current_tick);

            return Ok(());
        }

        Err(IommuError::AccessDenied)
    }

    /// Check hot path (hardware-accelerated)
    fn check_hot_path(&self, device_id: DeviceId, addr: DmaAddr, end_addr: DmaAddr, write: bool) -> bool {
        for rule in &self.hot_rules {
            if rule.device_id != device_id {
                continue;
            }
            if write && !rule.permissions.write {
                continue;
            }
            if !write && !rule.permissions.read {
                continue;
            }
            for region in &rule.allowed_regions {
                if addr >= region.start && end_addr <= region.end {
                    return true;
                }
            }
        }
        false
    }

    /// Check cold path (software)
    fn check_cold_path(&self, device_id: DeviceId, addr: DmaAddr, end_addr: DmaAddr, write: bool) -> bool {
        if let Some(rules) = self.cold_rules.get(&device_id) {
            for rule in rules {
                if write && !rule.permissions.write {
                    continue;
                }
                if !write && !rule.permissions.read {
                    continue;
                }
                for region in &rule.allowed_regions {
                    if addr >= region.start && end_addr <= region.end {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Track access frequency
    fn track_access(&mut self, device_id: DeviceId, addr: DmaAddr, tick: u64) {
        let stats = self.access_tracker
            .entry((device_id, addr))
            .or_insert_with(|| AccessStats::new(tick));
        stats.access_count += 1;
        stats.window_count += 1;
        stats.last_access_tick = tick;
    }

    /// Promote a cold rule to hot if access frequency exceeds threshold
    fn maybe_promote(&mut self, device_id: DeviceId, addr: DmaAddr, tick: u64) {
        if self.hot_rules.len() >= MAX_HOT_RULES {
            return; // Hot path is full
        }

        let freq = self.access_tracker
            .get(&(device_id, addr))
            .map(|s| s.frequency(tick))
            .unwrap_or(0);

        if freq > self.promote_threshold {
            // Find the matching cold rule
            if let Some(device_rules) = self.cold_rules.get_mut(&device_id) {
                let mut promote_idx = None;
                for (i, rule) in device_rules.iter().enumerate() {
                    for region in &rule.allowed_regions {
                        if addr >= region.start && addr < region.end {
                            promote_idx = Some(i);
                            break;
                        }
                    }
                    if promote_idx.is_some() { break; }
                }

                if let Some(idx) = promote_idx {
                    let rule = device_rules.remove(idx);
                    self.hot_rules.push(rule);
                }
            }
        }
    }

    /// Demote infrequently-used hot rules to cold path
    /// Called periodically (e.g., every second)
    pub fn maybe_demote(&mut self, current_tick: u64) {
        let mut to_demote = Vec::new();

        for (i, rule) in self.hot_rules.iter().enumerate() {
            if let Some(region) = rule.allowed_regions.first() {
                let freq = self.access_tracker
                    .get(&(rule.device_id, region.start))
                    .map(|s| s.frequency(current_tick))
                    .unwrap_or(0);

                if freq < self.demote_threshold {
                    to_demote.push(i);
                }
            }
        }

        // Demote in reverse order to maintain indices
        for i in to_demote.into_iter().rev() {
            let rule = self.hot_rules.swap_remove(i);
            let device_rules = self.cold_rules.entry(rule.device_id).or_default();
            device_rules.push(rule);
        }
    }

    /// Reset measurement windows (call periodically)
    pub fn reset_windows(&mut self, tick: u64) {
        for stats in self.access_tracker.values_mut() {
            stats.reset_window(tick);
        }
    }

    /// Get total access count
    pub fn total_accesses(&self) -> u64 {
        self.total_accesses
    }

    /// Number of hot rules
    pub fn hot_rule_count(&self) -> usize {
        self.hot_rules.len()
    }

    /// Number of cold rules (across all devices)
    pub fn cold_rule_count(&self) -> usize {
        self.cold_rules.values().map(|v| v.len()).sum()
    }

    /// List all devices with rules
    pub fn device_count(&self) -> usize {
        let mut devices: alloc::collections::BTreeSet<DeviceId> = self.cold_rules.keys().copied().collect();
        for rule in &self.hot_rules {
            devices.insert(rule.device_id);
        }
        devices.len()
    }
}
