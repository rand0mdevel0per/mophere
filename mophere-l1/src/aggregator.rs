//! Generic Aggregator Service Pattern
//! 
//! Base infrastructure for services like fsdriver.k, netstack.k, audiodriver.k.
//! Supports provider registration, priority-based routing, and configuration.

use mophere_core::types::Signature;
use alloc::collections::BTreeMap;
use alloc::boxed::Box;
use alloc::vec::Vec;
use alloc::string::{String, ToString};

/// Trait implemented by specific providers (e.g., btrfs.k, ext4.k)
pub trait Provider {
    fn name(&self) -> &str;
    fn signature(&self) -> Signature;
    fn priority(&self) -> u8; // 0-255, higher is better
}

/// Generic Aggregator managing a set of providers
pub struct Aggregator<P: Provider + ?Sized> {
    providers: BTreeMap<String, Box<P>>,
    /// Maps priority -> list of provider names
    priority_map: BTreeMap<u8, Vec<String>>,
    /// Active provider override (from config)
    active_provider: Option<String>,
}

#[derive(Debug)]
pub enum AggregatorError {
    ProviderAlreadyExists,
    ProviderNotFound,
    SecurityViolation,
}

impl<P: Provider + ?Sized> Aggregator<P> {
    pub fn new() -> Self {
        Self {
            providers: BTreeMap::new(),
            priority_map: BTreeMap::new(),
            active_provider: None,
        }
    }

    /// Register a provider with the aggregator
    pub fn register_provider(&mut self, provider: Box<P>) -> Result<(), AggregatorError> {
        if self.providers.contains_key(provider.name()) {
            return Err(AggregatorError::ProviderAlreadyExists);
        }

        let name = provider.name().to_string();
        let priority = provider.priority();

        // Enforce security policy: S4 providers cannot override S1/S2 without explicit config
        if let Signature::S4 = provider.signature() {
             // In real impl, check if allowed
        }

        self.priority_map.entry(priority).or_default().push(name.clone());
        self.providers.insert(name, provider);
        
        Ok(())
    }

    /// Get the "best" provider based on priority and config
    pub fn get_best_provider(&self) -> Option<&P> {
        // 1. Check active override
        if let Some(name) = &self.active_provider {
            return self.providers.get(name).map(|p| p.as_ref());
        }

        // 2. Fallback to highest priority
        // BTreeMap is sorted by key, so iter().next_back() gives highest priority
        if let Some((_, names)) = self.priority_map.iter().next_back() {
            if let Some(name) = names.first() {
                return self.providers.get(name).map(|p| p.as_ref());
            }
        }

        None
    }

    /// Get a specific provider by name
    pub fn get_provider(&self, name: &str) -> Option<&P> {
        self.providers.get(name).map(|p| p.as_ref())
    }

    /// Set optimal provider explicitly (e.g. from M-Registry)
    pub fn set_active_provider(&mut self, name: &str) -> Result<(), AggregatorError> {
        if self.providers.contains_key(name) {
            self.active_provider = Some(name.to_string());
            Ok(())
        } else {
            Err(AggregatorError::ProviderNotFound)
        }
    }
}
