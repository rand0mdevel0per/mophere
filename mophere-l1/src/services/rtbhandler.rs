//! rtbhandler.k - Real-Time Broker Handler (Interrupt Dispatcher)
//!
//! Dispatches hardware interrupts to registered L1 service handlers.
//! Runs as a pool service with HPA based on IRQ load.
//! Per spec Section 4.3.1.

use mophere_core::types::ServiceId;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

/// Interrupt priority levels
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum IrqPriority {
    High = 0,   // Process immediately
    Normal = 1, // Normal scheduling
    Low = 2,    // Defer if busy
}

/// A registered IRQ handler
#[derive(Debug, Clone, Copy)]
pub struct IrqHandler {
    pub service_id: ServiceId,
    pub handler_fn: unsafe extern "C" fn(irq: u8),
    pub priority: IrqPriority,
}

/// Errors from IRQ registration
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrqError {
    /// IRQ number is out of valid range
    InvalidIrq,
    /// Service doesn't have the required IRQ capability
    InsufficientCapability,
    /// Too many handlers registered for this IRQ
    TooManyHandlers,
}

/// The rtbhandler.k interrupt dispatcher service
pub struct RtbHandler {
    /// Map IRQ number to registered handler functions
    irq_handlers: BTreeMap<u8, Vec<IrqHandler>>,
    /// Total interrupts processed
    interrupts_processed: AtomicU64,
    /// Maximum handlers per IRQ line
    max_handlers_per_irq: usize,
}

impl RtbHandler {
    pub fn new() -> Self {
        Self {
            irq_handlers: BTreeMap::new(),
            interrupts_processed: AtomicU64::new(0),
            max_handlers_per_irq: 16,
        }
    }

    /// Register an IRQ handler for a given interrupt line.
    /// Handlers are sorted by priority (High first).
    pub fn register_irq_handler(
        &mut self,
        irq: u8,
        service_id: ServiceId,
        handler_fn: unsafe extern "C" fn(irq: u8),
        priority: IrqPriority,
    ) -> Result<(), IrqError> {
        let handlers = self.irq_handlers.entry(irq).or_default();

        if handlers.len() >= self.max_handlers_per_irq {
            return Err(IrqError::TooManyHandlers);
        }

        handlers.push(IrqHandler {
            service_id,
            handler_fn,
            priority,
        });

        // Sort by priority (High=0 first)
        handlers.sort_by_key(|h| h.priority as u8);

        Ok(())
    }

    /// Unregister all handlers for a specific service on a given IRQ line
    pub fn unregister_service_handlers(&mut self, irq: u8, service_id: ServiceId) {
        if let Some(handlers) = self.irq_handlers.get_mut(&irq) {
            handlers.retain(|h| h.service_id != service_id);
        }
    }

    /// Called by L0 when a hardware interrupt occurs.
    /// This runs in interrupt context and must be fast!
    ///
    /// # Safety
    /// Calls registered function pointers. The caller must ensure
    /// the handler functions are still valid and mapped.
    pub unsafe fn on_interrupt(&self, irq: u8) {
        if let Some(handlers) = self.irq_handlers.get(&irq) {
            for handler in handlers {
                (handler.handler_fn)(irq);
            }
            self.interrupts_processed.fetch_add(1, Ordering::Relaxed);
        }
        // Spurious IRQs are silently ignored at this level
    }

    /// Get the number of handlers registered for an IRQ line
    pub fn handler_count(&self, irq: u8) -> usize {
        self.irq_handlers.get(&irq).map_or(0, |h| h.len())
    }

    /// Get total interrupts processed
    pub fn total_interrupts(&self) -> u64 {
        self.interrupts_processed.load(Ordering::Relaxed)
    }

    /// Check if any handler is registered for a given IRQ
    pub fn has_handler(&self, irq: u8) -> bool {
        self.irq_handlers.get(&irq).map_or(false, |h| !h.is_empty())
    }
}
