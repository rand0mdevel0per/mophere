//! Hardware and inter-service message opcodes for MPMC communication.
//!
//! L1 services send these opcodes via MPMC to request hardware access from L0,
//! or to call other L1 services.

/// Framebuffer info request → returns width, height, stride, base_addr
pub const HW_FB_INFO: u8 = 1;
/// Framebuffer write: payload = [x:u32, y:u32, color:u32, ...]
pub const HW_FB_WRITE: u8 = 2;

/// Keyboard read → returns keycode (blocking until available)
pub const HW_KB_READ: u8 = 10;
/// Keyboard poll → returns keycode or 0 (non-blocking)
pub const HW_KB_POLL: u8 = 11;

/// Network transmit: payload = raw ethernet frame
pub const HW_NET_TX: u8 = 20;
/// Network receive → returns raw ethernet frame
pub const HW_NET_RX: u8 = 21;
/// Network MAC address query
pub const HW_NET_MAC: u8 = 22;

/// Timer / monotonic clock read → returns tick_ms as u64
pub const HW_TIME: u8 = 40;
/// Sleep for N milliseconds: payload = u64 ms
pub const HW_SLEEP: u8 = 41;

/// System shutdown
pub const HW_SHUTDOWN: u8 = 50;
/// System reboot
pub const HW_REBOOT: u8 = 51;

// ── Inter-service call opcodes (100+) ────────────────────────────

/// FS read: payload = path bytes → returns file content
pub const SVC_FS_READ: u8 = 100;
/// FS write: payload = [path_len:u16, path, data]
pub const SVC_FS_WRITE: u8 = 101;
/// FS list directory: payload = path bytes
pub const SVC_FS_LIST: u8 = 102;
/// FS stat: payload = path bytes
pub const SVC_FS_STAT: u8 = 103;
/// FS unlink: payload = path bytes
pub const SVC_FS_UNLINK: u8 = 104;
/// FS mkdir: payload = path bytes
pub const SVC_FS_MKDIR: u8 = 105;

/// Registry get: payload = key bytes
pub const SVC_REG_GET: u8 = 110;
/// Registry set: payload = [key_len:u16, key, value]
pub const SVC_REG_SET: u8 = 111;
/// Registry delete: payload = key bytes
pub const SVC_REG_DEL: u8 = 112;
/// Registry list keys
pub const SVC_REG_LIST: u8 = 113;

/// Service discovery: payload = service name
pub const SVC_DISCOVER: u8 = 120;

/// Response status codes (first byte of response payload)
pub const RESP_OK: u8 = 0;
pub const RESP_ERR: u8 = 1;
pub const RESP_NOT_FOUND: u8 = 2;
pub const RESP_DENIED: u8 = 3;
