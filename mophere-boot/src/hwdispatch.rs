//! HwDispatcher — L0-side hardware dispatcher.
//!
//! Reads MPMC requests from L1 services and dispatches to hardware backends
//! (framebuffer, keyboard, network). Sends responses back via per-service queues.

use mophere_l0::mpmc::{Envelope, MpmcRouter};
use mophere_l1::services::ioutils::{InputBackend, FramebufferInfo, Key};
use mophere_l1::services::netdev::RawNetDevice;
use mophere_ipc::hw;
use mophere_core::types::{Pid, Signature};
use alloc::boxed::Box;
use alloc::vec::Vec;
use alloc::vec;

pub struct HwDispatcher {
    pub fb_info: FramebufferInfo,
    pub input: Option<Box<dyn InputBackend>>,
    pub net_device: Option<Box<dyn RawNetDevice>>,
    tick_ms: u64,
}

impl HwDispatcher {
    pub fn new(
        fb_info: FramebufferInfo,
        input: Option<Box<dyn InputBackend>>,
        net_device: Option<Box<dyn RawNetDevice>>,
    ) -> Self {
        Self { fb_info, input, net_device, tick_ms: 0 }
    }

    pub fn advance_tick(&mut self, delta_ms: u64) {
        self.tick_ms += delta_ms;
    }

    /// Process one pending MPMC request. Returns true if a message was handled.
    pub fn dispatch_one(&mut self, mpmc: &MpmcRouter) -> bool {
        let env = match mpmc.pop_and_verify() {
            Some(e) => e,
            None => return false,
        };

        let (opcode, service_id) = (env.opcode, env.service_id);
        let response_payload = self.handle_opcode(opcode, &env.payload);

        let resp = Envelope {
            sender: Pid(0),
            service_id,
            opcode,
            payload: response_payload,
            signature: Signature::S1,
            hmac: [0u8; 32], // L0→L1 responses are trusted
        };
        let _ = mpmc.respond(service_id, resp);
        true
    }

    fn handle_opcode(&mut self, opcode: u8, payload: &[u8]) -> Vec<u8> {
        match opcode {
            hw::HW_FB_INFO => {
                let fi = &self.fb_info;
                let mut r = Vec::with_capacity(32);
                r.extend_from_slice(&(fi.width as u32).to_le_bytes());
                r.extend_from_slice(&(fi.height as u32).to_le_bytes());
                r.extend_from_slice(&(fi.stride as u32).to_le_bytes());
                r.extend_from_slice(&(fi.addr as u64).to_le_bytes());
                r
            }
            hw::HW_KB_READ => {
                if let Some(ref input) = self.input {
                    loop {
                        if let Some(key) = input.read_key() {
                            return key_to_bytes(key);
                        }
                        core::hint::spin_loop();
                    }
                }
                Vec::new()
            }
            hw::HW_KB_POLL => {
                if let Some(ref input) = self.input {
                    if let Some(key) = input.read_key() {
                        return key_to_bytes(key);
                    }
                }
                Vec::new()
            }
            hw::HW_NET_TX => {
                if let Some(ref mut dev) = self.net_device {
                    dev.transmit(payload);
                }
                vec![hw::RESP_OK]
            }
            hw::HW_NET_RX => {
                if let Some(ref mut dev) = self.net_device {
                    let mut buf = vec![0u8; 1514];
                    if let Some(len) = dev.receive(&mut buf) {
                        buf.truncate(len);
                        return buf;
                    }
                }
                Vec::new()
            }
            hw::HW_NET_MAC => {
                if let Some(ref dev) = self.net_device {
                    dev.mac_address().to_vec()
                } else {
                    vec![0u8; 6]
                }
            }
            hw::HW_TIME => {
                self.tick_ms.to_le_bytes().to_vec()
            }
            _ => vec![hw::RESP_ERR],
        }
    }
}

fn key_to_bytes(key: Key) -> Vec<u8> {
    match key {
        Key::Char(c) => vec![0, c],
        Key::Enter => vec![1, 0],
        Key::Backspace => vec![2, 0],
        Key::Tab => vec![3, 0],
        Key::Escape => vec![4, 0],
        Key::Up => vec![5, 0],
        Key::Down => vec![6, 0],
        Key::Left => vec![7, 0],
        Key::Right => vec![8, 0],
        Key::F(n) => vec![9, n],
        Key::CtrlAltF(n) => vec![10, n],
    }
}
