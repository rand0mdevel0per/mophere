//! ioutils.k - Platform I/O Service
//!
//! Framebuffer text rendering + keyboard input abstraction.
//! Multi-TTY: 8 virtual terminals with F1-F8 hot switching.
//! Each TTY has its own character grid buffer — only the active TTY
//! renders to the physical framebuffer.
//!
//! Architecture:
//!   Boot (UEFI ConOut for early log) → get framebuffer from GOP →
//!   hand to ioutils.k → embedded-graphics MonoFont rendering.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use alloc::vec;
use core::cell::{Cell, UnsafeCell};

use embedded_graphics::{
    prelude::*,
    pixelcolor::Rgb888,
    primitives::{Rectangle, PrimitiveStyleBuilder},
};
use crate::font_data;

// ── Serial (COM1) ───────────────────────────────────────────────────

const COM1: u16 = 0x3F8;

#[inline]
fn serial_outb(port: u16, val: u8) {
    #[cfg(target_arch = "x86_64")]
    unsafe { core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack)); }
}

#[inline]
fn serial_inb(port: u16) -> u8 {
    let val: u8;
    #[cfg(target_arch = "x86_64")]
    unsafe { core::arch::asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack)); }
    #[cfg(not(target_arch = "x86_64"))]
    { val = 0; }
    val
}

/// Initialize COM1 (115200 baud, 8N1)
pub fn serial_init() {
    serial_outb(COM1 + 1, 0x00); // Disable interrupts
    serial_outb(COM1 + 3, 0x80); // Enable DLAB
    serial_outb(COM1 + 0, 0x01); // Baud divisor lo (115200)
    serial_outb(COM1 + 1, 0x00); // Baud divisor hi
    serial_outb(COM1 + 3, 0x03); // 8N1
    serial_outb(COM1 + 2, 0xC7); // Enable FIFO
    serial_outb(COM1 + 4, 0x0B); // RTS/DSR set
}

fn serial_write_byte(b: u8) {
    // Wait for transmit buffer empty
    while serial_inb(COM1 + 5) & 0x20 == 0 {
        core::hint::spin_loop();
    }
    serial_outb(COM1, b);
}

fn serial_write_str(s: &str) {
    for &b in s.as_bytes() {
        if b == b'\n' {
            serial_write_byte(b'\r');
        }
        serial_write_byte(b);
    }
}

// ── Key Input ────────────────────────────────────────────────────────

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
    F(u8),        // Function keys F1-F12
    CtrlAltF(u8), // Ctrl+Alt+F1-F8 (TTY switch)
}

/// Input backend trait — platform provides keyboard events.
/// UEFI backend during boot, PS/2 or USB HID driver later.
pub trait InputBackend {
    fn read_key(&self) -> Option<Key>;
    fn read_key_blocking(&self) -> Key {
        loop {
            if let Some(key) = self.read_key() {
                return key;
            }
            core::hint::spin_loop();
        }
    }
}

// ── Framebuffer ──────────────────────────────────────────────────────

/// Pixel format of the framebuffer
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    Rgb,
    Bgr,
}

// ── ANSI Color Support ──────────────────────────────────────────────

/// Packed per-cell color attribute: high nibble = bg, low nibble = fg
#[derive(Clone, Copy, PartialEq, Eq)]
struct CellAttr(u8);

impl CellAttr {
    const DEFAULT: Self = Self(0x07); // light gray on black

    fn new(fg: u8, bg: u8) -> Self { Self((bg << 4) | (fg & 0xF)) }
    fn fg(self) -> u8 { self.0 & 0xF }
    fn bg(self) -> u8 { self.0 >> 4 }
}

/// 16-color ANSI palette
const ANSI_COLORS: [Rgb888; 16] = [
    Rgb888::new(0x00, 0x00, 0x00), // 0: Black
    Rgb888::new(0xCC, 0x00, 0x00), // 1: Red
    Rgb888::new(0x4E, 0x9A, 0x06), // 2: Green
    Rgb888::new(0xC4, 0xA0, 0x00), // 3: Yellow
    Rgb888::new(0x34, 0x65, 0xA4), // 4: Blue
    Rgb888::new(0x75, 0x50, 0x7B), // 5: Magenta
    Rgb888::new(0x06, 0x98, 0x9A), // 6: Cyan
    Rgb888::new(0xCC, 0xCC, 0xCC), // 7: White (light gray)
    Rgb888::new(0x55, 0x57, 0x53), // 8: Bright black (dark gray)
    Rgb888::new(0xEF, 0x29, 0x29), // 9: Bright red
    Rgb888::new(0x8A, 0xE2, 0x34), // 10: Bright green
    Rgb888::new(0xFC, 0xE9, 0x4F), // 11: Bright yellow
    Rgb888::new(0x72, 0x9F, 0xCF), // 12: Bright blue
    Rgb888::new(0xAD, 0x7F, 0xA8), // 13: Bright magenta
    Rgb888::new(0x34, 0xE2, 0xE2), // 14: Bright cyan
    Rgb888::new(0xFF, 0xFF, 0xFF), // 15: Bright white
];

/// ANSI escape sequence parser state
#[derive(Clone, Copy, PartialEq, Eq)]
enum AnsiState {
    Normal,
    Escape,  // Got ESC (0x1B)
    Csi,     // Got ESC[, collecting params
}

/// Framebuffer descriptor — passed from bootloader after GOP init
#[derive(Debug, Clone, Copy)]
pub struct FramebufferInfo {
    pub addr: usize,
    pub width: usize,
    pub height: usize,
    /// Pixels per scanline (may be > width)
    pub stride: usize,
    /// Bytes per pixel (typically 4)
    pub bpp: usize,
    pub format: PixelFormat,
}

// ── DrawTarget impl ─────────────────────────────────────────────────

/// Raw framebuffer wrapper implementing embedded-graphics DrawTarget.
struct Framebuffer {
    info: FramebufferInfo,
}

impl DrawTarget for Framebuffer {
    type Color = Rgb888;
    type Error = core::convert::Infallible;

    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
    where
        I: IntoIterator<Item = Pixel<Self::Color>>,
    {
        for Pixel(coord, color) in pixels {
            let x = coord.x;
            let y = coord.y;
            if x >= 0 && y >= 0
                && (x as usize) < self.info.width
                && (y as usize) < self.info.height
            {
                let xu = x as usize;
                let yu = y as usize;
                let offset = (yu * self.info.stride + xu) * self.info.bpp;
                let bytes = match self.info.format {
                    PixelFormat::Bgr => [color.b(), color.g(), color.r(), 0],
                    PixelFormat::Rgb => [color.r(), color.g(), color.b(), 0],
                };
                unsafe {
                    let ptr = (self.info.addr as *mut u8).add(offset);
                    core::ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        ptr,
                        self.info.bpp.min(4),
                    );
                }
            }
        }
        Ok(())
    }
}

impl OriginDimensions for Framebuffer {
    fn size(&self) -> Size {
        Size::new(self.info.width as u32, self.info.height as u32)
    }
}

// ── TTY Buffer ──────────────────────────────────────────────────────

/// Number of virtual terminals
pub const NUM_TTYS: usize = 8;

/// Per-TTY text buffer (character grid + per-cell color + cursor state).
struct TtyBuffer {
    /// Character grid (rows * cols), ASCII bytes. b' ' = empty.
    grid: Vec<u8>,
    /// Per-cell color attributes (parallel to grid)
    attrs: Vec<CellAttr>,
    cursor_col: usize,
    cursor_row: usize,
}

impl TtyBuffer {
    fn new(cols: usize, rows: usize) -> Self {
        let size = cols * rows;
        Self {
            grid: vec![b' '; size],
            attrs: vec![CellAttr::DEFAULT; size],
            cursor_col: 0,
            cursor_row: 0,
        }
    }

    #[inline]
    fn get(&self, col: usize, row: usize, cols: usize) -> u8 {
        self.grid[row * cols + col]
    }

    #[inline]
    fn get_attr(&self, col: usize, row: usize, cols: usize) -> CellAttr {
        self.attrs[row * cols + col]
    }

    #[inline]
    fn set(&mut self, col: usize, row: usize, cols: usize, ch: u8) {
        let idx = row * cols + col;
        self.grid[idx] = ch;
        self.attrs[idx] = CellAttr::DEFAULT;
    }

    #[inline]
    fn set_with_attr(&mut self, col: usize, row: usize, cols: usize, ch: u8, attr: CellAttr) {
        let idx = row * cols + col;
        self.grid[idx] = ch;
        self.attrs[idx] = attr;
    }

    fn clear(&mut self) {
        for b in &mut self.grid {
            *b = b' ';
        }
        for a in &mut self.attrs {
            *a = CellAttr::DEFAULT;
        }
        self.cursor_col = 0;
        self.cursor_row = 0;
    }

    fn scroll_up(&mut self, cols: usize) {
        let row_len = cols;
        let total = self.grid.len();
        for i in 0..(total - row_len) {
            self.grid[i] = self.grid[i + row_len];
            self.attrs[i] = self.attrs[i + row_len];
        }
        for i in (total - row_len)..total {
            self.grid[i] = b' ';
            self.attrs[i] = CellAttr::DEFAULT;
        }
    }
}

// ── Framebuffer Console (Multi-TTY) ─────────────────────────────────

/// Multi-TTY framebuffer text console.
///
/// Manages 8 virtual terminals, each with its own character grid.
/// F1-F8 switches the active TTY. Only the active TTY renders to
/// the physical framebuffer; background TTYs update silently.
///
/// Uses `UnsafeCell` so methods can take `&self`
/// (required by Mosh shell). Safe because: single-threaded, no reentrancy.
pub struct FbConsole {
    fb: UnsafeCell<Framebuffer>,
    input: Box<dyn InputBackend>,
    ttys: UnsafeCell<Vec<TtyBuffer>>,
    active: Cell<usize>,
    pending_switch: Cell<Option<usize>>,
    cols: usize,
    rows: usize,
    char_width: usize,
    char_height: usize,
    /// ANSI parser state
    ansi_state: Cell<AnsiState>,
    /// CSI parameter buffer (e.g. "31;1")
    ansi_buf: UnsafeCell<Vec<u8>>,
    /// Current text color attributes
    cur_attr: Cell<CellAttr>,
    /// Bold flag (maps colors 0-7 to 8-15)
    bold: Cell<bool>,
    /// Whether cursor is currently visible on screen
    cursor_visible: Cell<bool>,
}

impl FbConsole {
    pub fn new(fb_info: FramebufferInfo, input: Box<dyn InputBackend>) -> Self {
        serial_init();
        let char_width = font_data::CHAR_WIDTH;
        let char_height = font_data::CHAR_HEIGHT;
        let cols = fb_info.width / char_width;
        let rows = fb_info.height / char_height;

        let mut ttys = Vec::with_capacity(NUM_TTYS);
        for _ in 0..NUM_TTYS {
            ttys.push(TtyBuffer::new(cols, rows));
        }

        let console = Self {
            fb: UnsafeCell::new(Framebuffer { info: fb_info }),
            input,
            ttys: UnsafeCell::new(ttys),
            active: Cell::new(0),
            pending_switch: Cell::new(None),
            cols,
            rows,
            char_width,
            char_height,
            ansi_state: Cell::new(AnsiState::Normal),
            ansi_buf: UnsafeCell::new(Vec::new()),
            cur_attr: Cell::new(CellAttr::DEFAULT),
            bold: Cell::new(false),
            cursor_visible: Cell::new(false),
        };
        console.clear_screen();
        console
    }

    #[inline]
    fn fb_mut(&self) -> &mut Framebuffer {
        unsafe { &mut *self.fb.get() }
    }

    /// Get mutable reference to current TTY buffer (single-threaded safety)
    #[inline]
    fn tty_mut(&self) -> &mut TtyBuffer {
        let ttys = unsafe { &mut *self.ttys.get() };
        &mut ttys[self.active.get()]
    }

    // ── Low-level framebuffer ops (no grid update) ──────────────────

    /// Draw a character to framebuffer at grid position with alpha-blended rendering
    fn draw_char_fb_colored(&self, col: usize, row: usize, ch: u8, attr: CellAttr) {
        if ch < font_data::FIRST_CHAR || ch > font_data::LAST_CHAR {
            return;
        }
        let glyph_idx = (ch - font_data::FIRST_CHAR) as usize;
        let glyph_offset = glyph_idx * font_data::CHAR_WIDTH * font_data::CHAR_HEIGHT;
        let fg = ANSI_COLORS[attr.fg() as usize];
        let bg = ANSI_COLORS[attr.bg() as usize];
        let fb = self.fb_mut();
        let px_x = col * self.char_width;
        let px_y = row * self.char_height;

        for gy in 0..font_data::CHAR_HEIGHT {
            for gx in 0..font_data::CHAR_WIDTH {
                let alpha = font_data::FONT_ATLAS[glyph_offset + gy * font_data::CHAR_WIDTH + gx] as u16;
                let inv = 255 - alpha;
                let r = ((fg.r() as u16 * alpha + bg.r() as u16 * inv) / 255) as u8;
                let g = ((fg.g() as u16 * alpha + bg.g() as u16 * inv) / 255) as u8;
                let b = ((fg.b() as u16 * alpha + bg.b() as u16 * inv) / 255) as u8;
                let fx = px_x + gx;
                let fy = px_y + gy;
                if fx < fb.info.width && fy < fb.info.height {
                    let offset = (fy * fb.info.stride + fx) * fb.info.bpp;
                    let bytes = match fb.info.format {
                        PixelFormat::Bgr => [b, g, r, 0],
                        PixelFormat::Rgb => [r, g, b, 0],
                    };
                    unsafe {
                        let ptr = (fb.info.addr as *mut u8).add(offset);
                        core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, fb.info.bpp.min(4));
                    }
                }
            }
        }
    }

    /// Clear a cell on the framebuffer
    fn clear_cell_fb(&self, col: usize, row: usize) {
        let x = (col * self.char_width) as i32;
        let y = (row * self.char_height) as i32;
        let style = PrimitiveStyleBuilder::new()
            .fill_color(Rgb888::BLACK)
            .build();
        let _ = Rectangle::new(
            Point::new(x, y),
            Size::new(self.char_width as u32, self.char_height as u32),
        )
        .into_styled(style)
        .draw(self.fb_mut());
    }

    /// Clear entire physical framebuffer (fast memset)
    fn clear_fb(&self) {
        let fb = self.fb_mut();
        let total_bytes = fb.info.stride * fb.info.bpp * fb.info.height;
        unsafe {
            core::ptr::write_bytes(fb.info.addr as *mut u8, 0, total_bytes);
        }
    }

    /// Scroll physical framebuffer up by one text row
    fn scroll_up_fb(&self) {
        let fb = self.fb_mut();
        let row_bytes = fb.info.stride * fb.info.bpp * self.char_height;
        let total_bytes = fb.info.stride * fb.info.bpp * fb.info.height;
        unsafe {
            let ptr = fb.info.addr as *mut u8;
            core::ptr::copy(ptr.add(row_bytes), ptr, total_bytes - row_bytes);
            core::ptr::write_bytes(ptr.add(total_bytes - row_bytes), 0, row_bytes);
        }
    }

    /// Redraw entire screen from a TTY's character grid
    fn redraw_from_grid(&self, tty_idx: usize) {
        self.clear_fb();
        let ttys = unsafe { &*self.ttys.get() };
        let tty = &ttys[tty_idx];
        for row in 0..self.rows {
            for col in 0..self.cols {
                let ch = tty.get(col, row, self.cols);
                let attr = tty.get_attr(col, row, self.cols);
                if ch != b' ' || attr.bg() != 0 {
                    self.draw_char_fb_colored(col, row, ch, attr);
                }
            }
        }
    }

    // ── TTY Management ──────────────────────────────────────────────

    /// Switch active TTY and redraw screen
    pub fn switch_tty(&self, idx: usize) {
        if idx >= NUM_TTYS || idx == self.active.get() {
            return;
        }
        self.active.set(idx);
        self.redraw_from_grid(idx);
    }

    /// Get active TTY index (0-based)
    pub fn active_tty(&self) -> usize {
        self.active.get()
    }

    /// Get framebuffer resolution (width, height) in pixels
    pub fn resolution(&self) -> (usize, usize) {
        let fb = unsafe { &*self.fb.get() };
        (fb.info.width, fb.info.height)
    }

    /// Check if a TTY switch is pending (set during read_line)
    pub fn pending_tty_switch(&self) -> Option<usize> {
        self.pending_switch.get()
    }

    /// Clear pending TTY switch flag
    pub fn clear_pending_switch(&self) {
        self.pending_switch.set(None);
    }

    // ── High-level text ops (grid + framebuffer) ────────────────────

    fn advance(&self) {
        let tty = self.tty_mut();
        tty.cursor_col += 1;
        if tty.cursor_col >= self.cols {
            self.newline();
        }
    }

    fn newline(&self) {
        let tty = self.tty_mut();
        tty.cursor_col = 0;
        tty.cursor_row += 1;
        if tty.cursor_row >= self.rows {
            tty.cursor_row = self.rows - 1;
            tty.scroll_up(self.cols);
            self.scroll_up_fb();
        }
    }

    /// Feed a byte through the ANSI escape sequence parser.
    /// This is the main entry point for all output — handles ESC[...m color codes.
    pub fn putc(&self, ch: u8) {
        match self.ansi_state.get() {
            AnsiState::Normal => {
                if ch == 0x1B {
                    // ESC byte — start escape sequence
                    self.ansi_state.set(AnsiState::Escape);
                } else {
                    self.put_raw(ch);
                }
            }
            AnsiState::Escape => {
                if ch == b'[' {
                    // CSI sequence start
                    self.ansi_state.set(AnsiState::Csi);
                    let buf = unsafe { &mut *self.ansi_buf.get() };
                    buf.clear();
                } else {
                    // Unknown escape — discard and return to normal
                    self.ansi_state.set(AnsiState::Normal);
                }
            }
            AnsiState::Csi => {
                if ch >= b'0' && ch <= b'9' || ch == b';' {
                    // Parameter byte — accumulate
                    let buf = unsafe { &mut *self.ansi_buf.get() };
                    if buf.len() < 32 {
                        buf.push(ch);
                    }
                } else {
                    // Final byte — dispatch
                    self.ansi_state.set(AnsiState::Normal);
                    if ch == b'm' {
                        self.apply_sgr();
                    }
                    // Other CSI commands (cursor movement etc.) ignored for now
                }
            }
        }
    }

    /// Apply SGR (Select Graphic Rendition) parameters from ansi_buf
    fn apply_sgr(&self) {
        let buf = unsafe { &*self.ansi_buf.get() };
        let param_str = core::str::from_utf8(buf).unwrap_or("");

        if param_str.is_empty() {
            // ESC[m = reset
            self.cur_attr.set(CellAttr::DEFAULT);
            self.bold.set(false);
            return;
        }

        let attr = self.cur_attr.get();
        let mut fg = attr.fg();
        let mut bg = attr.bg();

        for part in param_str.split(';') {
            let n: u8 = match part.parse() {
                Ok(v) => v,
                Err(_) => continue,
            };
            match n {
                0 => { fg = 7; bg = 0; self.bold.set(false); }
                1 => { self.bold.set(true); if fg < 8 { fg += 8; } }
                22 => { self.bold.set(false); if fg >= 8 { fg -= 8; } }
                30..=37 => { fg = n - 30; if self.bold.get() { fg += 8; } }
                39 => { fg = 7; }
                40..=47 => { bg = n - 40; }
                49 => { bg = 0; }
                90..=97 => { fg = n - 90 + 8; }
                100..=107 => { bg = n - 100 + 8; }
                _ => {}
            }
        }

        self.cur_attr.set(CellAttr::new(fg, bg));
    }

    /// Render a raw character (no ANSI parsing) with current color attributes
    fn put_raw(&self, ch: u8) {
        let attr = self.cur_attr.get();
        match ch {
            b'\n' | 0x0D => self.newline(),
            0x08 => {
                // Backspace
                let tty = self.tty_mut();
                if tty.cursor_col > 0 {
                    tty.cursor_col -= 1;
                    let col = tty.cursor_col;
                    let row = tty.cursor_row;
                    tty.set_with_attr(col, row, self.cols, b' ', CellAttr::DEFAULT);
                    self.clear_cell_fb(col, row);
                }
            }
            0x09 => {
                // Tab: advance to next 4-column boundary
                let target = {
                    let tty = self.tty_mut();
                    ((tty.cursor_col + 4) & !3).min(self.cols)
                };
                while self.tty_mut().cursor_col < target {
                    let col = self.tty_mut().cursor_col;
                    let row = self.tty_mut().cursor_row;
                    self.tty_mut().set_with_attr(col, row, self.cols, b' ', attr);
                    self.draw_char_fb_colored(col, row, b' ', attr);
                    self.advance();
                }
            }
            c if c >= 0x20 && c < 0x7F => {
                let tty = self.tty_mut();
                let col = tty.cursor_col;
                let row = tty.cursor_row;
                tty.set_with_attr(col, row, self.cols, c, attr);
                self.draw_char_fb_colored(col, row, c, attr);
                self.advance();
            }
            _ => {}
        }
    }

    // ── Cursor Drawing ──────────────────────────────────────────────

    /// Draw a thin vertical bar cursor at the current position
    fn draw_cursor(&self) {
        let tty = self.tty_mut();
        let col = tty.cursor_col;
        let row = tty.cursor_row;
        if col >= self.cols || row >= self.rows {
            return;
        }
        let x = (col * self.char_width) as i32;
        let y = (row * self.char_height) as i32;
        let style = PrimitiveStyleBuilder::new()
            .fill_color(Rgb888::new(0xCC, 0xCC, 0xCC))
            .build();
        let _ = Rectangle::new(
            Point::new(x, y),
            Size::new(2, self.char_height as u32),
        )
        .into_styled(style)
        .draw(self.fb_mut());
        self.cursor_visible.set(true);
    }

    /// Erase cursor by redrawing the character at cursor position
    fn erase_cursor(&self) {
        if !self.cursor_visible.get() {
            return;
        }
        let tty = self.tty_mut();
        let col = tty.cursor_col;
        let row = tty.cursor_row;
        if col >= self.cols || row >= self.rows {
            self.cursor_visible.set(false);
            return;
        }
        let ch = tty.get(col, row, self.cols);
        let attr = tty.get_attr(col, row, self.cols);
        if ch != b' ' || attr.bg() != 0 {
            self.draw_char_fb_colored(col, row, ch, attr);
        } else {
            self.clear_cell_fb(col, row);
        }
        self.cursor_visible.set(false);
    }

    // ── Cursor Movement (for line editing) ─────────────────────────

    fn move_cursor_left(&self) {
        let tty = self.tty_mut();
        if tty.cursor_col > 0 {
            tty.cursor_col -= 1;
        }
    }

    fn move_cursor_right(&self) {
        let tty = self.tty_mut();
        if tty.cursor_col + 1 < self.cols {
            tty.cursor_col += 1;
        }
    }

    /// Redraw buf[pos..] at current cursor position, clear trailing cell, restore cursor
    fn redraw_line_tail(&self, buf: &[u8], pos: usize) {
        let tty = self.tty_mut();
        let saved_col = tty.cursor_col;
        let saved_row = tty.cursor_row;
        for &ch in &buf[pos..] {
            let col = tty.cursor_col;
            let row = tty.cursor_row;
            if col >= self.cols { break; }
            tty.set_with_attr(col, row, self.cols, ch, CellAttr::DEFAULT);
            self.draw_char_fb_colored(col, row, ch, CellAttr::DEFAULT);
            tty.cursor_col += 1;
        }
        // Clear one trailing cell (for backspace/delete)
        let col = tty.cursor_col;
        let row = tty.cursor_row;
        if col < self.cols {
            tty.set(col, row, self.cols, b' ');
            self.clear_cell_fb(col, row);
        }
        tty.cursor_col = saved_col;
        tty.cursor_row = saved_row;
    }

    // ── Public API ───────────────────────────────────────────────────

    pub fn write_str(&self, s: &str) {
        serial_write_str(s);
        for &b in s.as_bytes() {
            self.putc(b);
        }
    }

    pub fn write_bytes(&self, data: &[u8]) {
        for &b in data {
            self.putc(b);
        }
    }

    pub fn write_line(&self, s: &str) {
        self.write_str(s);
        serial_write_byte(b'\r');
        serial_write_byte(b'\n');
        self.newline();
    }

    pub fn clear(&self) {
        self.clear_screen();
    }

    pub fn clear_screen(&self) {
        self.tty_mut().clear();
        self.clear_fb();
    }

    pub fn read_line(&self) -> String {
        let mut buf: Vec<u8> = Vec::new();
        let mut pos: usize = 0;
        self.draw_cursor();
        loop {
            let key = self.input.read_key_blocking();
            self.erase_cursor();
            match key {
                Key::Enter => {
                    self.newline();
                    break;
                }
                Key::Backspace => {
                    if pos > 0 {
                        buf.remove(pos - 1);
                        pos -= 1;
                        self.move_cursor_left();
                        self.redraw_line_tail(&buf, pos);
                    }
                }
                Key::Left => {
                    if pos > 0 {
                        pos -= 1;
                        self.move_cursor_left();
                    }
                }
                Key::Right => {
                    if pos < buf.len() {
                        pos += 1;
                        self.move_cursor_right();
                    }
                }
                Key::Char(c) => {
                    buf.insert(pos, c);
                    pos += 1;
                    self.putc(c);
                    if pos < buf.len() {
                        self.redraw_line_tail(&buf, pos);
                    }
                }
                Key::CtrlAltF(n) if n >= 1 && n <= NUM_TTYS as u8 => {
                    let target = (n - 1) as usize;
                    if target != self.active.get() {
                        self.switch_tty(target);
                        self.pending_switch.set(Some(target));
                        break;
                    }
                }
                _ => {}
            }
            self.draw_cursor();
        }
        String::from_utf8(buf).unwrap_or_default()
    }

    /// Read a line with masked echo (shows '*' for each character)
    pub fn read_line_masked(&self) -> String {
        let mut buf = Vec::new();
        self.draw_cursor();
        loop {
            let key = self.input.read_key_blocking();
            self.erase_cursor();
            match key {
                Key::Enter => {
                    self.newline();
                    break;
                }
                Key::Backspace => {
                    if !buf.is_empty() {
                        buf.pop();
                        self.putc(0x08);
                    }
                }
                Key::Char(c) => {
                    buf.push(c);
                    self.putc(b'*');
                }
                Key::CtrlAltF(n) if n >= 1 && n <= NUM_TTYS as u8 => {
                    let target = (n - 1) as usize;
                    if target != self.active.get() {
                        self.switch_tty(target);
                        self.pending_switch.set(Some(target));
                        break;
                    }
                }
                _ => {}
            }
            self.draw_cursor();
        }
        String::from_utf8(buf).unwrap_or_default()
    }

    pub fn dimensions(&self) -> (usize, usize) {
        (self.cols, self.rows)
    }

    /// Expose keyboard input for Linux syscall layer
    pub fn read_key(&self) -> Option<Key> {
        self.input.read_key()
    }
}
