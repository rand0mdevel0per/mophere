//! tty.k - Console I/O Service
//!
//! Terminal I/O via injectable backend.
//! Phase 3: UEFI ConIn/ConOut backend provided by mophere-boot.

use alloc::string::String;
use alloc::vec::Vec;
use alloc::boxed::Box;

/// Key input events
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Char(u8),
    Enter,
    Backspace,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Tab,
}

/// Backend trait — implemented by platform (UEFI, serial, framebuffer)
pub trait TtyBackend {
    fn write_str(&self, s: &str);
    fn write_bytes(&self, b: &[u8]);
    /// Non-blocking key read. Returns None if no key available.
    fn read_key(&self) -> Option<Key>;
    /// Blocking key read. Spins until a key is available.
    fn read_key_blocking(&self) -> Key {
        loop {
            if let Some(key) = self.read_key() {
                return key;
            }
            core::hint::spin_loop();
        }
    }
}

/// tty.k service — console I/O
pub struct TtyService {
    backend: Box<dyn TtyBackend>,
}

impl TtyService {
    pub fn new(backend: Box<dyn TtyBackend>) -> Self {
        Self { backend }
    }

    pub fn write_str(&self, s: &str) {
        self.backend.write_str(s);
    }

    pub fn write_bytes(&self, b: &[u8]) {
        self.backend.write_bytes(b);
    }

    pub fn write_line(&self, s: &str) {
        self.backend.write_str(s);
        self.backend.write_str("\r\n");
    }

    /// Read a line with echo and basic line editing (backspace)
    pub fn read_line(&self) -> String {
        let mut buf = Vec::new();

        loop {
            let key = self.backend.read_key_blocking();
            match key {
                Key::Enter => {
                    self.backend.write_str("\r\n");
                    break;
                }
                Key::Backspace => {
                    if !buf.is_empty() {
                        buf.pop();
                        self.backend.write_str("\x08 \x08");
                    }
                }
                Key::Char(c) => {
                    buf.push(c);
                    self.backend.write_bytes(&[c]);
                }
                _ => {}
            }
        }

        String::from_utf8(buf).unwrap_or_default()
    }
}
