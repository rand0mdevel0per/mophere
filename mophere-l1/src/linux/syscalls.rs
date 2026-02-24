//! Linux syscall implementations.
//!
//! Minimal set for running real x86_64-linux CLI binaries.

use super::{LinuxContext, FdEntry, FdKind};
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

// Linux syscall numbers (x86_64)
const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_OPEN: u64 = 2;
const SYS_CLOSE: u64 = 3;
const SYS_STAT: u64 = 4;
const SYS_FSTAT: u64 = 5;
const SYS_LSEEK: u64 = 8;
const SYS_MMAP: u64 = 9;
const SYS_MPROTECT: u64 = 10;
const SYS_MUNMAP: u64 = 11;
const SYS_BRK: u64 = 12;
const SYS_RT_SIGACTION: u64 = 13;
const SYS_RT_SIGPROCMASK: u64 = 14;
const SYS_IOCTL: u64 = 16;
const SYS_ACCESS: u64 = 21;
const SYS_DUP: u64 = 32;
const SYS_DUP2: u64 = 33;
const SYS_GETPID: u64 = 39;
const SYS_EXIT: u64 = 60;
const SYS_UNAME: u64 = 63;
const SYS_FCNTL: u64 = 72;
const SYS_GETCWD: u64 = 79;
const SYS_GETUID: u64 = 102;
const SYS_GETGID: u64 = 104;
const SYS_GETEUID: u64 = 107;
const SYS_GETEGID: u64 = 108;
const SYS_ARCH_PRCTL: u64 = 158;
const SYS_GETDENTS64: u64 = 217;
const SYS_SET_TID_ADDRESS: u64 = 218;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_OPENAT: u64 = 257;
const SYS_NEWFSTATAT: u64 = 262;
const SYS_SET_ROBUST_LIST: u64 = 273;
const SYS_PRLIMIT64: u64 = 302;
const SYS_GETRANDOM: u64 = 318;
const SYS_RSEQ: u64 = 334;

// errno values (negated)
const ENOSYS: i64 = -38;
const EBADF: i64 = -9;
const ENOENT: i64 = -2;
const EINVAL: i64 = -22;
const EFAULT: i64 = -14;
const ENOMEM: i64 = -12;

// Helper: read user-space string (NUL-terminated) from pointer
unsafe fn read_cstr(ptr: u64) -> Option<&'static str> {
    if ptr == 0 { return None; }
    let p = ptr as *const u8;
    let mut len = 0usize;
    while *p.add(len) != 0 && len < 4096 { len += 1; }
    core::str::from_utf8(core::slice::from_raw_parts(p, len)).ok()
}

// Helper: write bytes to user buffer
unsafe fn write_user(dst: u64, src: &[u8], max: usize) -> usize {
    let n = src.len().min(max);
    core::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, n);
    n
}

/// Main dispatch — called from linux_syscall_dispatch in mod.rs
pub fn dispatch(
    ctx: &mut LinuxContext, nr: u64,
    a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, _a6: u64,
) -> i64 {
    match nr {
        SYS_READ => sys_read(ctx, a1 as i32, a2, a3 as usize),
        SYS_WRITE => sys_write(ctx, a1 as i32, a2, a3 as usize),
        SYS_OPEN => sys_open(ctx, a1, a2 as i32),
        SYS_CLOSE => sys_close(ctx, a1 as i32),
        SYS_STAT => sys_stat(ctx, a1, a2),
        SYS_FSTAT => sys_fstat(ctx, a1 as i32, a2),
        SYS_LSEEK => sys_lseek(ctx, a1 as i32, a2 as i64, a3 as i32),
        SYS_MMAP => sys_mmap(ctx, a1, a2 as usize, a4 as i32, a5 as i64),
        SYS_MPROTECT | SYS_MUNMAP => 0, // no-op stubs
        SYS_BRK => sys_brk(ctx, a1),
        SYS_RT_SIGACTION | SYS_RT_SIGPROCMASK => 0, // signal stubs
        SYS_IOCTL => sys_ioctl(ctx, a1 as i32, a2, a3),
        SYS_ACCESS => sys_access(ctx, a1),
        SYS_DUP => ctx.fd_table.dup(a1 as i32).map_or(EBADF, |fd| fd as i64),
        SYS_DUP2 => ctx.fd_table.dup2(a1 as i32, a2 as i32).map_or(EBADF, |fd| fd as i64),
        SYS_GETPID => ctx.pid as i64,
        SYS_EXIT | SYS_EXIT_GROUP => {
            ctx.exit_code = a1 as i32;
            ctx.exited.store(true, Ordering::Release);
            unsafe { super::linux_exit_longjmp(ctx.return_rsp, a1 as i64); }
        }
        SYS_UNAME => sys_uname(a1),
        SYS_FCNTL => 0, // stub
        SYS_GETCWD => sys_getcwd(ctx, a1, a2 as usize),
        SYS_GETUID | SYS_GETEUID => ctx.uid as i64,
        SYS_GETGID | SYS_GETEGID => ctx.gid as i64,
        SYS_ARCH_PRCTL => sys_arch_prctl(a1, a2),
        SYS_GETDENTS64 => sys_getdents64(ctx, a1 as i32, a2, a3 as usize),
        SYS_SET_TID_ADDRESS => ctx.pid as i64, // stub
        SYS_OPENAT => sys_openat(ctx, a1 as i32, a2, a3 as i32),
        SYS_NEWFSTATAT => sys_stat(ctx, a2, a3), // simplified
        SYS_SET_ROBUST_LIST => 0, // stub
        SYS_PRLIMIT64 => sys_prlimit64(a3, a4),
        SYS_GETRANDOM => sys_getrandom(a1, a2 as usize),
        SYS_RSEQ => ENOSYS, // not supported
        _ => {
            // Log unknown syscall via serial for debugging
            ENOSYS
        }
    }
}

// ── sys_read ────────────────────────────────────────────────────────

fn sys_read(ctx: &mut LinuxContext, fd: i32, buf: u64, count: usize) -> i64 {
    let entry = match ctx.fd_table.get_mut(fd) {
        Some(e) => e,
        None => return EBADF,
    };
    match &mut entry.kind {
        FdKind::Stdin => {
            // Read from keyboard via FbConsole
            let tty = unsafe { &*ctx.tty };
            let dst = buf as *mut u8;
            let mut n = 0usize;
            while n < count {
                if let Some(key) = tty.read_key() {
                    let b = match key {
                        crate::services::ioutils::Key::Char(c) => c,
                        crate::services::ioutils::Key::Enter => b'\n',
                        crate::services::ioutils::Key::Backspace => 0x7f,
                        crate::services::ioutils::Key::Tab => b'\t',
                        crate::services::ioutils::Key::Escape => 0x1b,
                        _ => continue,
                    };
                    unsafe { *dst.add(n) = b; }
                    n += 1;
                    if b == b'\n' { break; } // line-buffered
                } else {
                    if n > 0 { break; }
                    core::hint::spin_loop();
                }
            }
            n as i64
        }
        FdKind::File { data, .. } => {
            let off = entry.offset;
            if off >= data.len() { return 0; }
            let avail = data.len() - off;
            let n = count.min(avail);
            unsafe { write_user(buf, &data[off..off + n], n); }
            entry.offset += n;
            n as i64
        }
        _ => 0,
    }
}

// ── sys_write ───────────────────────────────────────────────────────

fn sys_write(ctx: &mut LinuxContext, fd: i32, buf: u64, count: usize) -> i64 {
    let entry = match ctx.fd_table.get_mut(fd) {
        Some(e) => e,
        None => return EBADF,
    };
    let src = unsafe { core::slice::from_raw_parts(buf as *const u8, count) };
    match &mut entry.kind {
        FdKind::Stdout | FdKind::Stderr => {
            let tty = unsafe { &*ctx.tty };
            tty.write_bytes(src);
            count as i64
        }
        FdKind::File { data, writable, .. } => {
            if !*writable { return EBADF; }
            let off = entry.offset;
            if off + count > data.len() {
                data.resize(off + count, 0);
            }
            data[off..off + count].copy_from_slice(src);
            entry.offset += count;
            count as i64
        }
        _ => EBADF,
    }
}

// ── sys_open / sys_openat ───────────────────────────────────────────

fn resolve_path(ctx: &LinuxContext, path: &str) -> String {
    if path.starts_with('/') {
        String::from(path)
    } else {
        let mut full = ctx.cwd.clone();
        if !full.ends_with('/') { full.push('/'); }
        full.push_str(path);
        full
    }
}

fn do_open(ctx: &mut LinuxContext, path_ptr: u64, flags: i32) -> i64 {
    let path_str = match unsafe { read_cstr(path_ptr) } {
        Some(s) => s,
        None => return EFAULT,
    };
    let full = resolve_path(ctx, path_str);
    let vfs = unsafe { &*ctx.vfs };
    let writable = (flags & 3) != 0; // O_WRONLY=1, O_RDWR=2

    match vfs.read_file(&full) {
        Ok(data) => {
            let fd = ctx.fd_table.alloc_fd(FdEntry {
                kind: FdKind::File { path: full, data, writable },
                offset: 0,
                flags: flags as u32,
            });
            fd as i64
        }
        Err(_) => {
            // O_CREAT = 0x40
            if flags & 0x40 != 0 {
                let fd = ctx.fd_table.alloc_fd(FdEntry {
                    kind: FdKind::File { path: full, data: Vec::new(), writable: true },
                    offset: 0,
                    flags: flags as u32,
                });
                fd as i64
            } else {
                ENOENT
            }
        }
    }
}

fn sys_open(ctx: &mut LinuxContext, path: u64, flags: i32) -> i64 {
    do_open(ctx, path, flags)
}

fn sys_openat(ctx: &mut LinuxContext, dirfd: i32, path: u64, flags: i32) -> i64 {
    // AT_FDCWD = -100; treat relative paths from cwd
    let _ = dirfd; // simplified: always resolve from cwd
    do_open(ctx, path, flags)
}

// ── sys_close ───────────────────────────────────────────────────────

fn sys_close(ctx: &mut LinuxContext, fd: i32) -> i64 {
    // Flush file data back to VFS on close
    if let Some(entry) = ctx.fd_table.get(fd) {
        if let FdKind::File { path, data, writable: true } = &entry.kind {
            let vfs = unsafe { &*ctx.vfs };
            let _ = vfs.write_file(path, data);
        }
    }
    if ctx.fd_table.close(fd) { 0 } else { EBADF }
}

// ── sys_stat / sys_fstat ────────────────────────────────────────────

/// Linux struct stat layout (x86_64), 144 bytes
/// We only fill the fields that matter: st_size, st_mode, st_uid, st_gid
fn fill_stat_buf(buf: u64, size: usize, is_dir: bool, uid: u32, gid: u32) {
    unsafe {
        let p = buf as *mut u8;
        core::ptr::write_bytes(p, 0, 144);
        // st_mode at offset 24 (u32)
        let mode: u32 = if is_dir { 0o40755 } else { 0o100644 };
        *(p.add(24) as *mut u32) = mode;
        // st_uid at offset 28
        *(p.add(28) as *mut u32) = uid;
        // st_gid at offset 32
        *(p.add(32) as *mut u32) = gid;
        // st_size at offset 48 (i64)
        *(p.add(48) as *mut i64) = size as i64;
        // st_blksize at offset 56 (i64)
        *(p.add(56) as *mut i64) = 4096;
    }
}

fn sys_stat(ctx: &mut LinuxContext, path_ptr: u64, buf: u64) -> i64 {
    let path_str = match unsafe { read_cstr(path_ptr) } {
        Some(s) => s,
        None => return EFAULT,
    };
    let full = resolve_path(ctx, path_str);
    let vfs = unsafe { &*ctx.vfs };
    match vfs.stat(&full) {
        Ok(st) => {
            fill_stat_buf(buf, st.size, st.is_dir, ctx.uid, ctx.gid);
            0
        }
        Err(_) => ENOENT,
    }
}

fn sys_fstat(ctx: &mut LinuxContext, fd: i32, buf: u64) -> i64 {
    let entry = match ctx.fd_table.get(fd) {
        Some(e) => e,
        None => return EBADF,
    };
    match &entry.kind {
        FdKind::Stdin | FdKind::Stdout | FdKind::Stderr => {
            // Character device (terminal)
            fill_stat_buf(buf, 0, false, ctx.uid, ctx.gid);
            unsafe { *((buf + 24) as *mut u32) = 0o20666; } // S_IFCHR
            0
        }
        FdKind::File { data, .. } => {
            fill_stat_buf(buf, data.len(), false, ctx.uid, ctx.gid);
            0
        }
        _ => EBADF,
    }
}

// ── sys_lseek ───────────────────────────────────────────────────────

fn sys_lseek(ctx: &mut LinuxContext, fd: i32, offset: i64, whence: i32) -> i64 {
    let entry = match ctx.fd_table.get_mut(fd) {
        Some(e) => e,
        None => return EBADF,
    };
    let size = match &entry.kind {
        FdKind::File { data, .. } => data.len(),
        _ => return EINVAL,
    };
    let new_off = match whence {
        0 => offset as usize,                          // SEEK_SET
        1 => (entry.offset as i64 + offset) as usize,  // SEEK_CUR
        2 => (size as i64 + offset) as usize,           // SEEK_END
        _ => return EINVAL,
    };
    entry.offset = new_off;
    new_off as i64
}

// ── sys_mmap ────────────────────────────────────────────────────────

fn sys_mmap(ctx: &mut LinuxContext, _addr: u64, len: usize, flags: i32, fd: i64) -> i64 {
    let aligned = (len + 4095) & !4095;
    // MAP_ANONYMOUS = 0x20
    if flags & 0x20 != 0 {
        let base = ctx.mmap_next;
        unsafe { core::ptr::write_bytes(base as *mut u8, 0, aligned); }
        ctx.mmap_next += aligned;
        return base as i64;
    }
    // File-backed mmap
    if fd >= 0 {
        if let Some(entry) = ctx.fd_table.get(fd as i32) {
            if let FdKind::File { data, .. } = &entry.kind {
                let base = ctx.mmap_next;
                unsafe {
                    core::ptr::write_bytes(base as *mut u8, 0, aligned);
                    let n = len.min(data.len());
                    core::ptr::copy_nonoverlapping(data.as_ptr(), base as *mut u8, n);
                }
                ctx.mmap_next += aligned;
                return base as i64;
            }
        }
    }
    ENOMEM
}

// ── sys_brk ─────────────────────────────────────────────────────────

fn sys_brk(ctx: &mut LinuxContext, addr: u64) -> i64 {
    if addr == 0 { return ctx.brk_current as i64; }
    let new_brk = addr as usize;
    if new_brk >= ctx.brk_base && new_brk <= ctx.brk_base + 16 * 1024 * 1024 {
        ctx.brk_current = new_brk;
    }
    ctx.brk_current as i64
}

// ── sys_ioctl ───────────────────────────────────────────────────────

fn sys_ioctl(ctx: &mut LinuxContext, fd: i32, request: u64, arg: u64) -> i64 {
    let entry = match ctx.fd_table.get(fd) {
        Some(e) => e,
        None => return EBADF,
    };
    match &entry.kind {
        FdKind::Stdin | FdKind::Stdout | FdKind::Stderr => {
            match request {
                // TIOCGWINSZ — get terminal window size
                0x5413 => {
                    let tty = unsafe { &*ctx.tty };
                    let (cols, rows) = tty.dimensions();
                    unsafe {
                        let p = arg as *mut u16;
                        *p = rows as u16;        // ws_row
                        *p.add(1) = cols as u16;  // ws_col
                        *p.add(2) = 0;            // ws_xpixel
                        *p.add(3) = 0;            // ws_ypixel
                    }
                    0
                }
                // TCGETS — get terminal attributes
                0x5401 => {
                    // Return a reasonable default termios
                    unsafe { core::ptr::write_bytes(arg as *mut u8, 0, 60); }
                    0
                }
                _ => 0, // stub other ioctls
            }
        }
        _ => EINVAL,
    }
}

// ── sys_access ──────────────────────────────────────────────────────

fn sys_access(ctx: &mut LinuxContext, path_ptr: u64) -> i64 {
    let path_str = match unsafe { read_cstr(path_ptr) } {
        Some(s) => s,
        None => return EFAULT,
    };
    let full = resolve_path(ctx, path_str);
    let vfs = unsafe { &*ctx.vfs };
    match vfs.stat(&full) {
        Ok(_) => 0,
        Err(_) => ENOENT,
    }
}

// ── sys_uname ───────────────────────────────────────────────────────

fn sys_uname(buf: u64) -> i64 {
    // struct utsname: 5 fields of 65 bytes each = 325 bytes
    unsafe {
        let p = buf as *mut u8;
        core::ptr::write_bytes(p, 0, 325);
        let fields: [&[u8]; 5] = [
            b"Linux",           // sysname
            b"mophere",         // nodename
            b"6.1.0-mophere",   // release
            b"#1 SMP",          // version
            b"x86_64",          // machine
        ];
        for (i, field) in fields.iter().enumerate() {
            let off = i * 65;
            let n = field.len().min(64);
            core::ptr::copy_nonoverlapping(field.as_ptr(), p.add(off), n);
        }
    }
    0
}

// ── sys_getcwd ──────────────────────────────────────────────────────

fn sys_getcwd(ctx: &mut LinuxContext, buf: u64, size: usize) -> i64 {
    let cwd = ctx.cwd.as_bytes();
    if cwd.len() + 1 > size { return EINVAL; }
    unsafe {
        write_user(buf, cwd, cwd.len());
        *((buf as *mut u8).add(cwd.len())) = 0; // NUL terminate
    }
    buf as i64
}

// ── sys_arch_prctl ──────────────────────────────────────────────────

fn sys_arch_prctl(code: u64, addr: u64) -> i64 {
    const ARCH_SET_FS: u64 = 0x1002;
    const ARCH_SET_GS: u64 = 0x1001;
    match code {
        ARCH_SET_FS => {
            // Write FS base MSR (0xC0000100)
            unsafe {
                let lo = addr as u32;
                let hi = (addr >> 32) as u32;
                core::arch::asm!(
                    "wrmsr",
                    in("ecx") 0xC000_0100u32,
                    in("eax") lo,
                    in("edx") hi,
                    options(nostack),
                );
            }
            0
        }
        ARCH_SET_GS => {
            unsafe {
                let lo = addr as u32;
                let hi = (addr >> 32) as u32;
                core::arch::asm!(
                    "wrmsr",
                    in("ecx") 0xC000_0101u32,
                    in("eax") lo,
                    in("edx") hi,
                    options(nostack),
                );
            }
            0
        }
        _ => EINVAL,
    }
}

// ── sys_getdents64 ──────────────────────────────────────────────────

fn sys_getdents64(ctx: &mut LinuxContext, fd: i32, buf: u64, count: usize) -> i64 {
    let dir_path = match ctx.fd_table.get(fd) {
        Some(entry) => match &entry.kind {
            FdKind::File { path, .. } => path.clone(),
            _ => return EBADF,
        },
        None => return EBADF,
    };
    let vfs = unsafe { &*ctx.vfs };
    let entries = match vfs.readdir(&dir_path) {
        Ok(e) => e,
        Err(_) => return ENOENT,
    };

    let mut offset = 0usize;
    for entry in &entries {
        let name_bytes = entry.name.as_bytes();
        // linux_dirent64: d_ino(8) + d_off(8) + d_reclen(2) + d_type(1) + d_name(...)
        let reclen = (19 + name_bytes.len() + 1 + 7) & !7;
        if offset + reclen > count { break; }
        unsafe {
            let p = (buf as *mut u8).add(offset);
            core::ptr::write_bytes(p, 0, reclen);
            *(p as *mut u64) = 1; // d_ino
            *(p.add(8) as *mut u64) = (offset + reclen) as u64; // d_off
            *(p.add(16) as *mut u16) = reclen as u16;
            *p.add(18) = if entry.is_dir { 4 } else { 8 }; // d_type
            core::ptr::copy_nonoverlapping(name_bytes.as_ptr(), p.add(19), name_bytes.len());
        }
        offset += reclen;
    }
    offset as i64
}

// ── sys_prlimit64 ───────────────────────────────────────────────────

fn sys_prlimit64(new_limit: u64, old_limit: u64) -> i64 {
    // If old_limit is non-null, return generous defaults
    if old_limit != 0 {
        unsafe {
            let p = old_limit as *mut u64;
            *p = u64::MAX;       // rlim_cur (soft)
            *p.add(1) = u64::MAX; // rlim_max (hard)
        }
    }
    let _ = new_limit;
    0
}

// ── sys_getrandom ───────────────────────────────────────────────────

fn sys_getrandom(buf: u64, count: usize) -> i64 {
    // Simple PRNG seeded from TSC — not cryptographic, but enough for libc init
    unsafe {
        let p = buf as *mut u8;
        let mut seed: u64;
        core::arch::asm!("rdtsc", out("eax") seed, out("edx") _, options(nostack));
        for i in 0..count {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            *p.add(i) = (seed >> 33) as u8;
        }
    }
    count as i64
}
