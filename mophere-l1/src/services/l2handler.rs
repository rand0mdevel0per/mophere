//! l2handler.k - L2 Request Broker
//!
//! Handles requests from L2 (user) processes and routes them to
//! appropriate L1 services (fsdriver.k, netstack.k, etc.).
//! Runs as a pool service with auto-scaling based on queue depth.
//! Per spec Section 4.3.2.

use mophere_core::types::ServiceId;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Types of requests L2 processes can make
#[derive(Debug, Clone)]
pub enum L2Request {
    /// File operations → forwarded to fsdriver.k
    OpenFile { path: String, read: bool, write: bool, create: bool },
    ReadFile { handle: u64, size: usize },
    WriteFile { handle: u64, data: Vec<u8> },
    CloseFile { handle: u64 },

    /// Network operations → forwarded to netstack.k
    CreateSocket { protocol: u8 },
    NetworkSend { socket: u64, data: Vec<u8> },
    NetworkRecv { socket: u64, buf_size: usize },

    /// Process management
    SpawnProcess { path: String },
    ExitProcess { code: i32 },
}

/// Result sent back to L2 process
#[derive(Debug, Clone)]
pub enum L2Response {
    Ok { data: Vec<u8> },
    Handle(u64),
    Size(usize),
    Error(L2Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L2Error {
    ServiceNotFound,
    PermissionDenied,
    InvalidRequest,
    InternalError,
    QueueFull,
}

/// Queued request with sender info
#[derive(Debug, Clone)]
pub struct QueuedRequest {
    pub sender_service_id: ServiceId,
    pub request: L2Request,
    pub sequence: u64,
}

/// The l2handler.k L2 request broker
pub struct L2Handler {
    /// Pending request queue
    queue: VecDeque<QueuedRequest>,
    /// Maximum queue depth before rejecting
    max_queue_depth: usize,
    /// Next sequence number
    next_sequence: AtomicU64,
    /// Metrics for the watcher
    pub queue_depth: AtomicU32,
    pub requests_processed: AtomicU64,
    pub avg_latency_us: AtomicU32,
}

impl L2Handler {
    pub fn new(max_queue_depth: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            max_queue_depth,
            next_sequence: AtomicU64::new(1),
            queue_depth: AtomicU32::new(0),
            requests_processed: AtomicU64::new(0),
            avg_latency_us: AtomicU32::new(0),
        }
    }

    /// Enqueue a request from an L2 process
    pub fn enqueue(
        &mut self,
        sender_service_id: ServiceId,
        request: L2Request,
    ) -> Result<u64, L2Error> {
        if self.queue.len() >= self.max_queue_depth {
            return Err(L2Error::QueueFull);
        }

        let seq = self.next_sequence.fetch_add(1, Ordering::Relaxed);

        self.queue.push_back(QueuedRequest {
            sender_service_id,
            request,
            sequence: seq,
        });

        self.queue_depth.store(self.queue.len() as u32, Ordering::Relaxed);

        Ok(seq)
    }

    /// Dequeue next request for processing by a worker
    pub fn dequeue(&mut self) -> Option<QueuedRequest> {
        let req = self.queue.pop_front();
        self.queue_depth.store(self.queue.len() as u32, Ordering::Relaxed);
        req
    }

    /// Route a request to the appropriate L1 service.
    /// Returns the target service name for the dispatcher.
    pub fn route_request(request: &L2Request) -> &'static str {
        match request {
            L2Request::OpenFile { .. }
            | L2Request::ReadFile { .. }
            | L2Request::WriteFile { .. }
            | L2Request::CloseFile { .. } => "fsdriver.k",

            L2Request::CreateSocket { .. }
            | L2Request::NetworkSend { .. }
            | L2Request::NetworkRecv { .. } => "netstack.k",

            L2Request::SpawnProcess { .. }
            | L2Request::ExitProcess { .. } => "l0.process",
        }
    }

    /// Record that a request was processed (updates metrics)
    pub fn record_processed(&self, latency_us: u32) {
        self.requests_processed.fetch_add(1, Ordering::Relaxed);

        // Exponential moving average for latency
        let old_avg = self.avg_latency_us.load(Ordering::Relaxed);
        let new_avg = if old_avg == 0 {
            latency_us
        } else {
            (old_avg * 9 + latency_us) / 10
        };
        self.avg_latency_us.store(new_avg, Ordering::Relaxed);
    }

    /// Current queue depth
    pub fn pending_count(&self) -> usize {
        self.queue.len()
    }
}
