//! Linux syscall compatibility layer.
//!
//! Provides a minimal Linux syscall dispatch table so real x86_64-linux
//! binaries (e.g. from Arch repos) can run on Mophere OS.
//! L0 provides the LSTAR trampoline; this module owns all dispatch logic.

pub mod syscalls;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::arch::naked_asm;
use core::sync::atomic::AtomicBool;

use crate::vfs::VfsManager;
use crate::services::ioutils::FbConsole;

/// File descriptor entry
#[derive(Debug)]
pub struct FdEntry {
    pub kind: FdKind,
    pub offset: usize,
    pub flags: u32,
}

/// What a file descriptor points to
#[derive(Debug)]
pub enum FdKind {
    Stdin,
    Stdout,
    Stderr,
    File { path: String, data: Vec<u8>, writable: bool },
    Closed,
}

/// File descriptor table for a Linux process
pub struct FdTable {
    pub fds: BTreeMap<i32, FdEntry>,
    pub next_fd: i32,
}

impl FdTable {
    pub fn new() -> Self {
        let mut fds = BTreeMap::new();
        fds.insert(0, FdEntry { kind: FdKind::Stdin, offset: 0, flags: 0 });
        fds.insert(1, FdEntry { kind: FdKind::Stdout, offset: 0, flags: 1 });
        fds.insert(2, FdEntry { kind: FdKind::Stderr, offset: 0, flags: 1 });
        Self { fds, next_fd: 3 }
    }

    pub fn alloc_fd(&mut self, entry: FdEntry) -> i32 {
        let fd = self.next_fd;
        self.fds.insert(fd, entry);
        self.next_fd += 1;
        fd
    }

    pub fn get(&self, fd: i32) -> Option<&FdEntry> {
        self.fds.get(&fd)
    }

    pub fn get_mut(&mut self, fd: i32) -> Option<&mut FdEntry> {
        self.fds.get_mut(&fd)
    }

    pub fn close(&mut self, fd: i32) -> bool {
        self.fds.remove(&fd).is_some()
    }

    pub fn dup(&mut self, old_fd: i32) -> Option<i32> {
        let entry = self.fds.get(&old_fd)?;
        let new_entry = FdEntry {
            kind: match &entry.kind {
                FdKind::Stdin => FdKind::Stdin,
                FdKind::Stdout => FdKind::Stdout,
                FdKind::Stderr => FdKind::Stderr,
                FdKind::File { path, data, writable } => FdKind::File {
                    path: path.clone(), data: data.clone(), writable: *writable,
                },
                FdKind::Closed => return None,
            },
            offset: entry.offset,
            flags: entry.flags,
        };
        Some(self.alloc_fd(new_entry))
    }

    pub fn dup2(&mut self, old_fd: i32, new_fd: i32) -> Option<i32> {
        let entry = self.fds.get(&old_fd)?;
        let new_entry = FdEntry {
            kind: match &entry.kind {
                FdKind::Stdin => FdKind::Stdin,
                FdKind::Stdout => FdKind::Stdout,
                FdKind::Stderr => FdKind::Stderr,
                FdKind::File { path, data, writable } => FdKind::File {
                    path: path.clone(), data: data.clone(), writable: *writable,
                },
                FdKind::Closed => return None,
            },
            offset: entry.offset,
            flags: entry.flags,
        };
        self.fds.insert(new_fd, new_entry);
        if new_fd >= self.next_fd { self.next_fd = new_fd + 1; }
        Some(new_fd)
    }
}

/// Per-process Linux execution context
pub struct LinuxContext {
    pub vfs: *mut VfsManager,
    pub tty: *mut FbConsole,
    pub fd_table: FdTable,
    pub brk_base: usize,
    pub brk_current: usize,
    pub cwd: String,
    pub exit_code: i32,
    pub exited: AtomicBool,
    /// Heap region for mmap MAP_ANONYMOUS
    pub mmap_next: usize,
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    /// Saved RSP for longjmp back from sys_exit
    pub return_rsp: u64,
}

/// Global context pointer — set before jumping to Linux binary, read by syscall dispatch
static mut LINUX_CTX: Option<*mut LinuxContext> = None;

pub fn set_context(ctx: *mut LinuxContext) {
    unsafe { LINUX_CTX = Some(ctx); }
}

pub fn get_context() -> Option<*mut LinuxContext> {
    unsafe { LINUX_CTX }
}

/// The syscall dispatch function registered with L0 via set_syscall_handler.
/// Signature matches SyscallHandlerFn: (nr, a1..a6) -> i64
pub extern "sysv64" fn linux_syscall_dispatch(
    nr: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64,
) -> i64 {
    let ctx_ptr = match get_context() {
        Some(p) => p,
        None => return -38, // ENOSYS
    };
    let ctx = unsafe { &mut *ctx_ptr };
    syscalls::dispatch(ctx, nr, a1, a2, a3, a4, a5, a6)
}

/// Trampoline: save callee-saved regs, store RSP at *rdx, use IRET to jump to ring 3.
/// Returns when `linux_exit_longjmp` restores the saved RSP.
#[unsafe(naked)]
pub unsafe extern "sysv64" fn linux_trampoline(
    _linux_rsp: u64, _entry: u64, _return_rsp_ptr: *mut u64,
) -> i64 {
    naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov [rdx], rsp",       // save RSP to *return_rsp_ptr
        // Set up IRET frame for ring 3
        "push 0x1b",            // SS (user DS = 0x18|3)
        "push rdi",             // RSP (Linux stack)
        "pushfq",               // RFLAGS
        "pop rax",
        "or rax, 0x200",        // Enable interrupts
        "push rax",
        "push 0x23",            // CS (user CS = 0x20|3)
        "push rsi",             // RIP (entry point)
        "iretq",                // Jump to ring 3
    );
}

/// Longjmp back from sys_exit: restore saved RSP, pop callee-saved regs, return exit_code.
#[unsafe(naked)]
pub unsafe extern "sysv64" fn linux_exit_longjmp(_return_rsp: u64, _exit_code: i64) -> ! {
    naked_asm!(
        "mov rsp, rdi",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "mov rax, rsi",
        "ret",
    );
}
