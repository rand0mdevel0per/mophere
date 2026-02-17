//! Bidirectional Multi-Producer Multi-Consumer Message Queue
//!
//! L1→L0 requests via shared queue, L0→L1 responses via per-service queues.
//! Uses lockless ring buffers (crossbeam-queue) and BLAKE3 HMAC verification.

use mophere_core::types::{Pid, ServiceId, Signature};
use crossbeam_queue::ArrayQueue;
use alloc::vec::Vec;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use log::error;

/// Message envelope for MPMC communication
#[repr(C)]
#[derive(Debug, Clone)]
pub struct Envelope {
    pub sender: Pid,
    pub service_id: ServiceId,
    pub opcode: u8,
    pub payload: Vec<u8>,
    pub signature: Signature,
    pub hmac: [u8; 32],
}

/// Bidirectional MPMC router with per-service response queues
pub struct MpmcRouter {
    /// L1→L0 request queue
    queue: ArrayQueue<Envelope>,
    /// L0→L1 per-service response queues
    responses: BTreeMap<ServiceId, Arc<ArrayQueue<Envelope>>>,
    /// BLAKE3 keys per service for HMAC verification
    service_keys: BTreeMap<ServiceId, [u8; 32]>,
}

impl MpmcRouter {
    pub fn new(capacity: usize) -> Self {
        Self {
            queue: ArrayQueue::new(capacity),
            responses: BTreeMap::new(),
            service_keys: BTreeMap::new(),
        }
    }

    /// Register a service with its HMAC key and create its response queue
    pub fn register_service(&mut self, service_id: ServiceId, key: [u8; 32]) {
        self.service_keys.insert(service_id, key);
        self.responses.insert(service_id, Arc::new(ArrayQueue::new(64)));
    }

    /// Get a clone of a service's response queue handle
    pub fn response_queue(&self, service_id: ServiceId) -> Option<Arc<ArrayQueue<Envelope>>> {
        self.responses.get(&service_id).cloned()
    }

    /// Push a request from L1 to L0
    pub fn push(&self, envelope: Envelope) -> Result<(), Envelope> {
        self.queue.push(envelope)
    }

    /// Pop and verify a request (called by L0 dispatcher)
    pub fn pop_and_verify(&self) -> Option<Envelope> {
        let envelope = self.queue.pop()?;
        if let Some(key) = self.service_keys.get(&envelope.service_id) {
            let computed = blake3::keyed_hash(key, &envelope.payload);
            if computed.as_bytes() == &envelope.hmac {
                return Some(envelope);
            }
            error!("HMAC mismatch from service {}", envelope.service_id);
        } else {
            error!("Unknown service {}", envelope.service_id);
        }
        None
    }

    /// Send a response from L0 back to a specific service
    pub fn respond(&self, service_id: ServiceId, envelope: Envelope) -> Result<(), Envelope> {
        if let Some(q) = self.responses.get(&service_id) {
            q.push(envelope)
        } else {
            Err(envelope)
        }
    }

    /// Check if request queue has pending messages
    pub fn has_pending(&self) -> bool {
        !self.queue.is_empty()
    }

    /// Get HMAC key for a service (used by HwBridge to sign outgoing messages)
    pub fn service_key(&self, service_id: ServiceId) -> Option<&[u8; 32]> {
        self.service_keys.get(&service_id)
    }
}
