//! ACPI Power Management Handler
//!
//! Handles ACPI events: power button, sleep states, thermal events.
//! In Phase 1 MVP, provides the framework with stubs for actual hardware.
//! Phase 2 will add real ACPI table parsing and hardware control.

use alloc::vec::Vec;
use alloc::string::String;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// ACPI power state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PowerState {
    /// S0: Working
    S0Working = 0,
    /// S1: Standby (CPU stopped, RAM powered)
    S1Standby = 1,
    /// S3: Sleep (RAM powered, everything else off)
    S3Sleep = 3,
    /// S4: Hibernate (everything off, state saved to disk)
    S4Hibernate = 4,
    /// S5: Soft Off
    S5SoftOff = 5,
}

/// ACPI events
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcpiEvent {
    /// Power button pressed
    PowerButton,
    /// Sleep button pressed
    SleepButton,
    /// Lid closed (laptops)
    LidClose,
    /// Lid opened
    LidOpen,
    /// Thermal zone exceeded threshold
    ThermalAlert { zone: u8, temp_celsius: u16 },
    /// Battery low
    BatteryLow { percent: u8 },
    /// AC adapter state changed
    AcAdapter { plugged: bool },
}

/// Thermal zone information
#[derive(Debug, Clone)]
pub struct ThermalZone {
    pub id: u8,
    pub name: String,
    /// Current temperature in tenths of Celsius (e.g., 450 = 45.0°C)
    pub current_temp: u16,
    /// Critical temperature threshold
    pub critical_temp: u16,
    /// Passive cooling threshold
    pub passive_temp: u16,
}

/// Action to take in response to an ACPI event
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcpiAction {
    /// No action
    None,
    /// Transition to a power state
    TransitionTo(PowerState),
    /// Throttle CPU to reduce heat
    ThrottleCpu { percent: u8 },
    /// Emergency shutdown
    EmergencyShutdown,
    /// Wake from sleep
    Wake,
}

/// ACPI power management handler
pub struct AcpiHandler {
    /// Current power state
    current_state: AtomicU8,
    /// Thermal zones
    thermal_zones: Vec<ThermalZone>,
    /// Event counter
    events_processed: AtomicU64,
    /// Power button action
    pub power_button_action: PowerState,
    /// Sleep button action
    pub sleep_button_action: PowerState,
    /// Lid close action
    pub lid_close_action: PowerState,
    /// Critical temperature action
    pub critical_temp_action: AcpiAction,
}

impl AcpiHandler {
    pub fn new() -> Self {
        Self {
            current_state: AtomicU8::new(PowerState::S0Working as u8),
            thermal_zones: Vec::new(),
            events_processed: AtomicU64::new(0),
            power_button_action: PowerState::S5SoftOff,
            sleep_button_action: PowerState::S3Sleep,
            lid_close_action: PowerState::S3Sleep,
            critical_temp_action: AcpiAction::EmergencyShutdown,
        }
    }

    /// Handle an incoming ACPI event
    pub fn handle_event(&self, event: AcpiEvent) -> AcpiAction {
        self.events_processed.fetch_add(1, Ordering::Relaxed);

        match event {
            AcpiEvent::PowerButton => {
                AcpiAction::TransitionTo(self.power_button_action)
            }
            AcpiEvent::SleepButton => {
                AcpiAction::TransitionTo(self.sleep_button_action)
            }
            AcpiEvent::LidClose => {
                AcpiAction::TransitionTo(self.lid_close_action)
            }
            AcpiEvent::LidOpen => {
                AcpiAction::Wake
            }
            AcpiEvent::ThermalAlert { temp_celsius, .. } => {
                // Check against critical threshold
                if temp_celsius > 95 {
                    self.critical_temp_action
                } else if temp_celsius > 80 {
                    AcpiAction::ThrottleCpu { percent: 50 }
                } else {
                    AcpiAction::None
                }
            }
            AcpiEvent::BatteryLow { percent } => {
                if percent <= 5 {
                    AcpiAction::TransitionTo(PowerState::S4Hibernate)
                } else if percent <= 10 {
                    AcpiAction::TransitionTo(PowerState::S3Sleep)
                } else {
                    AcpiAction::None
                }
            }
            AcpiEvent::AcAdapter { .. } => {
                AcpiAction::None
            }
        }
    }

    /// Transition to a new power state
    pub fn transition_to(&self, state: PowerState) {
        self.current_state.store(state as u8, Ordering::Release);
        // Phase 2: actually program ACPI registers
    }

    /// Get current power state
    pub fn current_state(&self) -> PowerState {
        match self.current_state.load(Ordering::Acquire) {
            0 => PowerState::S0Working,
            1 => PowerState::S1Standby,
            3 => PowerState::S3Sleep,
            4 => PowerState::S4Hibernate,
            5 => PowerState::S5SoftOff,
            _ => PowerState::S0Working,
        }
    }

    /// Register a thermal zone
    pub fn add_thermal_zone(&mut self, zone: ThermalZone) {
        self.thermal_zones.push(zone);
    }

    /// Update thermal zone temperature
    pub fn update_temperature(&mut self, zone_id: u8, temp: u16) -> Option<AcpiEvent> {
        if let Some(zone) = self.thermal_zones.iter_mut().find(|z| z.id == zone_id) {
            zone.current_temp = temp;
            if temp >= zone.critical_temp {
                return Some(AcpiEvent::ThermalAlert {
                    zone: zone_id,
                    temp_celsius: temp / 10,
                });
            }
        }
        None
    }

    /// Get total events processed
    pub fn events_processed(&self) -> u64 {
        self.events_processed.load(Ordering::Relaxed)
    }

    /// Number of thermal zones
    pub fn thermal_zone_count(&self) -> usize {
        self.thermal_zones.len()
    }
}
