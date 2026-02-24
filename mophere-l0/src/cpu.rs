//! CPU infrastructure: IDT, exception handlers, SYSCALL MSR setup.
//!
//! L0 provides the hardware trampoline only. L1 registers a callback
//! for actual syscall dispatch via `set_syscall_handler()`.

use core::arch::{asm, naked_asm};

// ── IDT structures ──────────────────────────────────────────────────

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct IdtEntry {
    offset_lo: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_hi: u32,
    _reserved: u32,
}

impl IdtEntry {
    const EMPTY: Self = Self {
        offset_lo: 0, selector: 0, ist: 0, type_attr: 0,
        offset_mid: 0, offset_hi: 0, _reserved: 0,
    };

    fn set_handler(&mut self, handler: u64, selector: u16, ist: u8, gate_type: u8) {
        self.offset_lo = handler as u16;
        self.offset_mid = (handler >> 16) as u16;
        self.offset_hi = (handler >> 32) as u32;
        self.selector = selector;
        self.ist = ist;
        // present=1, DPL=0, type=gate_type (0xE=interrupt, 0xF=trap)
        self.type_attr = 0x80 | gate_type;
        self._reserved = 0;
    }
}

#[repr(C, packed)]
struct IdtDescriptor {
    limit: u16,
    base: u64,
}

static mut IDT: [IdtEntry; 256] = [IdtEntry::EMPTY; 256];

// ── GDT structures ──────────────────────────────────────────────────

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct GdtEntry {
    limit_lo: u16,
    base_lo: u16,
    base_mid: u8,
    access: u8,
    granularity: u8,
    base_hi: u8,
}

impl GdtEntry {
    const NULL: Self = Self {
        limit_lo: 0, base_lo: 0, base_mid: 0,
        access: 0, granularity: 0, base_hi: 0,
    };

    const fn code(ring: u8) -> Self {
        Self {
            limit_lo: 0xFFFF, base_lo: 0, base_mid: 0,
            access: 0x9A | (ring << 5), granularity: 0xAF, base_hi: 0,
        }
    }

    const fn data(ring: u8) -> Self {
        Self {
            limit_lo: 0xFFFF, base_lo: 0, base_mid: 0,
            access: 0x92 | (ring << 5), granularity: 0xCF, base_hi: 0,
        }
    }
}

#[repr(C, packed)]
struct GdtDescriptor {
    limit: u16,
    base: u64,
}

static mut GDT: [GdtEntry; 5] = [
    GdtEntry::NULL,
    GdtEntry::code(0),  // 0x08: kernel CS
    GdtEntry::data(0),  // 0x10: kernel DS
    GdtEntry::data(3),  // 0x18: user DS (for SYSRET: base+8)
    GdtEntry::code(3),  // 0x20: user CS (for SYSRET: base+16)
];

pub const KERNEL_CS: u16 = 0x08;
pub const USER_CS: u16 = 0x20 | 3;

// ── Syscall handler callback ────────────────────────────────────────

/// Syscall handler function pointer — set by L1 via `set_syscall_handler()`.
/// Signature: (nr, arg1..arg6) -> result (negative = -errno)
pub type SyscallHandlerFn = extern "sysv64" fn(u64, u64, u64, u64, u64, u64, u64) -> i64;

static mut SYSCALL_HANDLER: Option<SyscallHandlerFn> = None;

/// Kernel stack for syscall entry (8 KiB)
static mut SYSCALL_STACK: [u8; 8192] = [0u8; 8192];

/// Saved user RSP during syscall
static mut USER_RSP: u64 = 0;

/// Register L1's syscall dispatch function.
pub fn set_syscall_handler(handler: SyscallHandlerFn) {
    unsafe { SYSCALL_HANDLER = Some(handler); }
}

/// Called from syscall_entry asm stub.
#[no_mangle]
pub extern "sysv64" fn syscall_dispatch(
    nr: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64,
) -> i64 {
    unsafe {
        if let Some(handler) = SYSCALL_HANDLER {
            handler(nr, a1, a2, a3, a4, a5, a6)
        } else {
            -38 // -ENOSYS
        }
    }
}

// ── Exception handlers ──────────────────────────────────────────────

/// Serial port output for exception logging (port 0x3F8)
unsafe fn serial_puts(s: &str) {
    for b in s.bytes() {
        asm!("out dx, al", in("dx") 0x3F8u16, in("al") b, options(nomem, nostack));
    }
}

/// Generic exception handler — logs and halts
unsafe fn exception_common(name: &str, error_code: u64, rip: u64) {
    serial_puts("\r\n!!! EXCEPTION: ");
    serial_puts(name);
    serial_puts(" at RIP=0x");
    serial_put_hex(rip);
    serial_puts(" err=0x");
    serial_put_hex(error_code);
    serial_puts(" !!!\r\n");
    // Halt — in future, could return to shell
    loop { asm!("hlt", options(nomem, nostack)); }
}

unsafe fn serial_put_hex(val: u64) {
    let hex = b"0123456789abcdef";
    for i in (0..16).rev() {
        let nibble = ((val >> (i * 4)) & 0xF) as usize;
        asm!("out dx, al", in("dx") 0x3F8u16, in("al") hex[nibble], options(nomem, nostack));
    }
}

// Exception handler wrappers — CPU pushes error code for #DF, #GP, #PF;
// we push a dummy 0 for #DE and #UD so the stack frame is uniform.

macro_rules! exc_no_err {
    ($name:ident, $label:expr) => {
        #[unsafe(naked)]
        unsafe extern "C" fn $name() {
            naked_asm!(
                "push 0",
                "push rax", "push rcx", "push rdx", "push rsi", "push rdi",
                "mov rdi, rsp",
                concat!("call ", $label),
                "pop rdi", "pop rsi", "pop rdx", "pop rcx", "pop rax",
                "add rsp, 8",
                "iretq",
            );
        }
    };
}

macro_rules! exc_with_err {
    ($name:ident, $label:expr) => {
        #[unsafe(naked)]
        unsafe extern "C" fn $name() {
            naked_asm!(
                "push rax", "push rcx", "push rdx", "push rsi", "push rdi",
                "mov rdi, rsp",
                concat!("call ", $label),
                "pop rdi", "pop rsi", "pop rdx", "pop rcx", "pop rax",
                "add rsp, 8",
                "iretq",
            );
        }
    };
}

exc_no_err!(exc_de, "exc_de_handler");
exc_no_err!(exc_ud, "exc_ud_handler");
exc_with_err!(exc_df, "exc_df_handler");
exc_with_err!(exc_gp, "exc_gp_handler");
exc_with_err!(exc_pf, "exc_pf_handler");

// Default handler for unhandled interrupts
#[unsafe(naked)]
unsafe extern "C" fn default_irq() {
    naked_asm!("iretq");
}

// Rust handlers called from the naked stubs.
// Stack frame: [rdi, rsi, rdx, rcx, rax, error_code, rip, cs, rflags, rsp, ss]
// rdi points to saved rdi on stack; rip is at offset 5*8 + 8 = 48

#[no_mangle]
unsafe extern "sysv64" fn exc_de_handler(frame: *const u64) {
    let rip = *frame.add(6); // skip 5 saved regs + error code
    exception_common("#DE divide-by-zero", 0, rip);
}

#[no_mangle]
unsafe extern "sysv64" fn exc_ud_handler(frame: *const u64) {
    let rip = *frame.add(6);
    exception_common("#UD invalid opcode", 0, rip);
}

#[no_mangle]
unsafe extern "sysv64" fn exc_df_handler(frame: *const u64) {
    let err = *frame.add(5);
    let rip = *frame.add(6);
    exception_common("#DF double fault", err, rip);
}

#[no_mangle]
unsafe extern "sysv64" fn exc_gp_handler(frame: *const u64) {
    let err = *frame.add(5);
    let rip = *frame.add(6);
    exception_common("#GP general protection", err, rip);
}

#[no_mangle]
unsafe extern "sysv64" fn exc_pf_handler(frame: *const u64) {
    let err = *frame.add(5);
    let rip = *frame.add(6);
    let cr2: u64;
    asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack));

    serial_puts("\r\n!!! #PF at RIP=0x");
    serial_put_hex(rip);
    serial_puts(" CR2=0x");
    serial_put_hex(cr2);
    serial_puts(" err=0x");
    serial_put_hex(err);
    serial_puts(" [");
    if err & 1 != 0 { serial_puts("PROT "); } else { serial_puts("NOT-PRESENT "); }
    if err & 2 != 0 { serial_puts("WRITE "); } else { serial_puts("READ "); }
    if err & 4 != 0 { serial_puts("USER "); } else { serial_puts("SUPERVISOR "); }
    if err & 16 != 0 { serial_puts("INSTR-FETCH"); }
    serial_puts("] !!!\r\n");
    loop { asm!("hlt", options(nomem, nostack)); }
}

// ── IDT initialization ──────────────────────────────────────────────

/// Read current CS selector via inline asm.
unsafe fn read_cs() -> u16 {
    let cs: u16;
    asm!("mov {:x}, cs", out(reg) cs, options(nomem, nostack));
    cs
}

/// Initialize IDT with exception handlers and load it.
pub unsafe fn init_idt() {
    asm!("cli", options(nomem, nostack));
    let cs = read_cs();

    // Set all entries to default handler first
    for i in 0..256 {
        IDT[i].set_handler(default_irq as u64, cs, 0, 0xE);
    }

    // Override with specific exception handlers
    IDT[0].set_handler(exc_de as u64, cs, 0, 0xE);   // #DE
    IDT[6].set_handler(exc_ud as u64, cs, 0, 0xE);   // #UD
    IDT[8].set_handler(exc_df as u64, cs, 0, 0xE);   // #DF
    IDT[13].set_handler(exc_gp as u64, cs, 0, 0xE);  // #GP
    IDT[14].set_handler(exc_pf as u64, cs, 0, 0xE);  // #PF

    let desc = IdtDescriptor {
        limit: (core::mem::size_of::<[IdtEntry; 256]>() - 1) as u16,
        base: IDT.as_ptr() as u64,
    };
    asm!("lidt [{}]", in(reg) &desc, options(nostack));
}

// ── GDT initialization ──────────────────────────────────────────────

/// Initialize GDT with ring 0 and ring 3 segments and load it.
pub unsafe fn init_gdt() {
    let desc = GdtDescriptor {
        limit: (core::mem::size_of::<[GdtEntry; 5]>() - 1) as u16,
        base: GDT.as_ptr() as u64,
    };
    asm!("lgdt [{}]", in(reg) &desc, options(nostack));

    // Reload CS via far return
    asm!(
        "push 0x08",
        "lea rax, [rip + 2f]",
        "push rax",
        "retfq",
        "2:",
        "mov ax, 0x10",
        "mov ds, ax",
        "mov es, ax",
        "mov ss, ax",
        out("rax") _,
        options(nostack)
    );
}

// ── SYSCALL MSR setup ───────────────────────────────────────────────

// MSR addresses
const MSR_STAR: u32 = 0xC000_0081;
const MSR_LSTAR: u32 = 0xC000_0082;
const MSR_SFMASK: u32 = 0xC000_0084;
const MSR_EFER: u32 = 0xC000_0080;
const EFER_SCE: u64 = 1; // syscall enable bit

unsafe fn wrmsr(msr: u32, val: u64) {
    let lo = val as u32;
    let hi = (val >> 32) as u32;
    asm!("wrmsr", in("ecx") msr, in("eax") lo, in("edx") hi, options(nostack));
}

unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nostack));
    (hi as u64) << 32 | lo as u64
}

/// Initialize SYSCALL/SYSRET MSRs.
/// Must be called after init_idt().
pub unsafe fn init_syscall_msr() {
    // Enable SCE (syscall enable) in EFER
    let efer = rdmsr(MSR_EFER);
    wrmsr(MSR_EFER, efer | EFER_SCE);

    // STAR: bits 47:32 = kernel CS (for syscall), bits 63:48 = user CS base (for sysret)
    // SYSRET loads CS = STAR[63:48] + 16, SS = STAR[63:48] + 8
    // With base=0x10: CS = 0x10+16 = 0x20, SS = 0x10+8 = 0x18
    let star = ((KERNEL_CS as u64) << 32) | ((0x10u64) << 48);
    wrmsr(MSR_STAR, star);

    // LSTAR: syscall entry point
    wrmsr(MSR_LSTAR, syscall_entry as u64);

    // SFMASK: clear IF (bit 9) on syscall entry
    wrmsr(MSR_SFMASK, 0x200);
}

/// Naked syscall entry point (LSTAR target).
///
/// On entry: RAX=nr, RDI=a1, RSI=a2, RDX=a3, R10=a4, R8=a5, R9=a6
/// CPU saved: RCX=return RIP, R11=return RFLAGS
#[unsafe(naked)]
unsafe extern "C" fn syscall_entry() {
    naked_asm!(
        // Save user RSP, switch to kernel stack
        "mov [rip + {user_rsp}], rsp",              // save user rsp to static variable
        "lea rsp, [rip + {stack} + 8192 - 8]",     // load kernel stack top

        // Save callee-saved + syscall-clobbered regs
        "push rcx",     // return RIP
        "push r11",     // return RFLAGS
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",

        // Set up sysv64 call: syscall_dispatch(nr, a1, a2, a3, a4, a5, a6)
        // RAX=nr already, RDI=a1, RSI=a2, RDX=a3 already in place
        // Linux uses R10 for arg4 (not RCX), move to RCX for sysv64 ABI
        "mov rcx, r10",  // a4: R10 → RCX
        // R8=a5, R9=a6 already in place
        // Push nr as first arg, shift others
        "push r9",       // a6 on stack (7th arg)
        "mov r9, r8",    // a6←a5
        "mov r8, rcx",   // a5←a4
        "mov rcx, rdx",  // a4←a3
        "mov rdx, rsi",  // a3←a2
        "mov rsi, rdi",  // a2←a1
        "mov rdi, rax",  // a1←nr
        "call {dispatch}",
        "add rsp, 8",    // pop pushed a6

        // RAX now has return value

        // Restore regs
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "pop r11",       // return RFLAGS
        "pop rcx",       // return RIP

        // Restore user RSP
        "mov rsp, [rip + {user_rsp}]",

        // Return to ring 3 (sysretq uses RCX=RIP, R11=RFLAGS, STAR MSR for CS/SS)
        "sysretq",

        stack = sym SYSCALL_STACK,
        user_rsp = sym USER_RSP,
        dispatch = sym syscall_dispatch,
    );
}
