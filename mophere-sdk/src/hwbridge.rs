//! HwBridge — L1-side typed MPMC client for hardware access via L0.

use mophere_core::types::{Pid, ServiceId, Signature};
use mophere_ipc::hw;
use mophere_l0::mpmc::{Envelope, MpmcRouter};
use crossbeam_queue::ArrayQueue;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Hardware bridge for a single .k service
pub struct HwBridge {
    service_id: ServiceId,
    hmac_key: [u8; 32],
    mpmc: *const MpmcRouter,
    response_queue: Arc<ArrayQueue<Envelope>>,
}

unsafe impl Send for HwBridge {}

impl HwBridge {
    /// Create from ServiceContext pointer
    pub unsafe fn from_context(ctx: *const super::entry::ServiceContext) -> Self {
        let ctx = &*ctx;
        let mpmc = &*ctx.mpmc_ptr;
        let rq = mpmc.response_queue(ctx.service_id)
            .expect("service not registered in MPMC");
        Self {
            service_id: ctx.service_id,
            hmac_key: ctx.hmac_key,
            mpmc: ctx.mpmc_ptr,
            response_queue: rq,
        }
    }

    fn send(&self, opcode: u8, payload: Vec<u8>) {
        let hmac = blake3::keyed_hash(&self.hmac_key, &payload);
        let env = Envelope {
            sender: Pid(self.service_id),
            service_id: self.service_id,
            opcode,
            payload,
            signature: Signature::S1,
            hmac: *hmac.as_bytes(),
        };
        let mpmc = unsafe { &*self.mpmc };
        let _ = mpmc.push(env);
    }

    fn recv(&self) -> Option<Envelope> {
        self.response_queue.pop()
    }

    /// Blocking receive — spins until response arrives
    fn recv_blocking(&self) -> Envelope {
        loop {
            if let Some(env) = self.recv() {
                return env;
            }
            core::hint::spin_loop();
        }
    }

    /// Request framebuffer info
    pub fn fb_info(&self) -> Vec<u8> {
        self.send(hw::HW_FB_INFO, Vec::new());
        self.recv_blocking().payload
    }

    /// Read a keypress (blocking)
    pub fn kb_read(&self) -> Vec<u8> {
        self.send(hw::HW_KB_READ, Vec::new());
        self.recv_blocking().payload
    }

    /// Poll keyboard (non-blocking)
    pub fn kb_poll(&self) -> Option<Vec<u8>> {
        self.send(hw::HW_KB_POLL, Vec::new());
        let env = self.recv_blocking();
        if env.payload.is_empty() { None } else { Some(env.payload) }
    }

    /// Transmit raw ethernet frame
    pub fn net_tx(&self, frame: &[u8]) {
        self.send(hw::HW_NET_TX, frame.to_vec());
    }

    /// Receive raw ethernet frame
    pub fn net_rx(&self) -> Option<Vec<u8>> {
        self.send(hw::HW_NET_RX, Vec::new());
        let env = self.recv_blocking();
        if env.payload.is_empty() { None } else { Some(env.payload) }
    }

    /// Get MAC address
    pub fn net_mac(&self) -> [u8; 6] {
        self.send(hw::HW_NET_MAC, Vec::new());
        let p = self.recv_blocking().payload;
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&p[..6]);
        mac
    }

    /// Get monotonic time in milliseconds
    pub fn time_ms(&self) -> u64 {
        self.send(hw::HW_TIME, Vec::new());
        let p = self.recv_blocking().payload;
        u64::from_le_bytes([p[0],p[1],p[2],p[3],p[4],p[5],p[6],p[7]])
    }

    /// Request system shutdown
    pub fn shutdown(&self) {
        self.send(hw::HW_SHUTDOWN, Vec::new());
    }
}
