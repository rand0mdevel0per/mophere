//! Multi-Producer Multi-Consumer Message Queue
//! 
//! Critical component for L1 -> L0 communication.
//! Uses a lockless ring buffer (via crossbeam-queue) and HMAC verification.

use mophere_core::types::{Pid, ServiceId, Signature};
use crossbeam_queue::ArrayQueue;
use alloc::vec::Vec;
use alloc::collections::BTreeMap;
use log::error;

/// Message envelope sent from L1 to L0
#[repr(C)]
#[derive(Debug, Clone)]
pub struct Envelope {
    pub sender: Pid,
    pub service_id: ServiceId,
    pub payload: Vec<u8>,
    pub signature: Signature, // S1, S2, etc. (metadata, not cryptographic signature here)
    pub hmac: [u8; 32],      // BLAKE3 hash
}

/// The MPMC Queue system (renamed to MpmcRouter for clarity in the context of routing messages)
pub struct MpmcRouter {
    /// Lockless queue for messages
    queue: ArrayQueue<Envelope>,
    /// Service registry keys for verification (for MVP, local map)
    /// In real impl, this would query phered.k or a shared registry buffer
    service_keys: BTreeMap<ServiceId, [u8; 32]>, // BLAKE3 keys are 32 bytes
}

impl MpmcRouter {
    pub fn new(capacity: usize) -> Self {
        Self {
            queue: ArrayQueue::new(capacity),
            service_keys: BTreeMap::new(),
        }
    }

    pub fn register_service(&mut self, service_id: ServiceId, key: [u8; 32]) {
        self.service_keys.insert(service_id, key);
    }

    /// Push a message to the queue (called from L1 via syscall/trampoline)
    pub fn push(&self, envelope: Envelope) -> Result<(), Envelope> {
        self.queue.push(envelope)
    }

    /// Pop and verify a message (called by L0 worker)
    pub fn pop_and_verify(&self) -> Option<Envelope> {
        if let Some(envelope) = self.queue.pop() {
            // Verify HMAC
            if let Some(key) = self.service_keys.get(&envelope.service_id) {
                let computed_hash = blake3::keyed_hash(key, &envelope.payload);
                if computed_hash.as_bytes() == &envelope.hmac {
                    return Some(envelope);
                } else {
                    error!("Security violation: Invalid HMAC (BLAKE3) from service {}", envelope.service_id);
                    // In real OS, we'd log this to audit log and potentially punish service
                }
            } else {
                error!("Security violation: Unknown service {}", envelope.service_id);
            }
        }
        None
    }
}
