//! mosh.k - Mophere Shell
//!
//! Interactive shell service. Registered with phered as an S1 service.
//! Talks to fsdriver.k (via VFS) and ioutils.k for console I/O.

use crate::vfs::VfsManager;
use crate::services::ioutils::{FbConsole, NUM_TTYS};
use crate::services::login::LoginService;
use crate::services::ghost::GhostService;
use crate::services::netdev::{RawNetDevice, TcpIpStack};
use crate::services::sshd::Sshd;
use crate::mreg::{MRegistry, RegistryData};
use crate::mpkg::{Mpkg, json_extract_str};
use crate::services::commands::GrepCommand;
use crate::cinitd::{Cinitd, OciConfig};
use crate::compat::{DriverManager, DriverOrigin, DriverState as DrvState};
use crate::compat::rump::seed_rump_drivers;
use crate::compat::dde::seed_dde_drivers;
use crate::providers::loopback_net::LoopbackProvider;
use crate::services::netstack::Protocol;
use crate::dman::{Dman, ServiceState, RestartPolicy};
use mophere_core::types::{CallerCred, Pid, Uid, Gid, UID_ROOT, GID_ROOT, GID_WHEEL};
use mophere_l0::container::{ContainerManager, ContainerId, ContainerState};
use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::collections::BTreeMap;
use alloc::format;

/// Action to take after mosh.run() returns
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownAction {
    PowerOff,
    Reboot,
}

/// Per-TTY shell session state.
/// Each virtual terminal has its own login context and shell state.
struct ShellSession {
    cwd: String,
    env: BTreeMap<String, String>,
    history: Vec<String>,
    uid: Uid,
    gid: Gid,
    username: String,
    /// Whether this session has a logged-in user
    logged_in: bool,
}

impl ShellSession {
    fn new() -> Self {
        let mut env = BTreeMap::new();
        env.insert("HOME".into(), "/root".into());
        env.insert("PATH".into(), "/bin".into());
        env.insert("SHELL".into(), "/bin/mosh".into());
        env.insert("USER".into(), "root".into());

        Self {
            cwd: "/root".into(),
            env,
            history: Vec::new(),
            uid: UID_ROOT,
            gid: GID_ROOT,
            username: "root".into(),
            logged_in: false,
        }
    }
}

pub struct Mosh {
    vfs: VfsManager,
    tty: FbConsole,
    registry: MRegistry,
    login: LoginService,
    /// Per-TTY shell sessions (8 terminals)
    sessions: Vec<ShellSession>,
    /// Which TTY is currently active
    active_tty: usize,
    /// Shared shell running state
    running: bool,
    /// L0 container manager
    container_mgr: ContainerManager,
    /// Active container environments (cinitd instances)
    container_envs: BTreeMap<ContainerId, Cinitd>,
    /// Driver manager (Rump + DDE compat layers)
    driver_mgr: DriverManager,
    /// Active DDE environments (driver_id -> DdeEnvironment)
    dde_envs: BTreeMap<u64, crate::compat::dde::DdeEnvironment>,
    /// Ghost service (certificate revocation sync client)
    ghost: GhostService,
    /// Loopback network provider
    loopback: LoopbackProvider,
    /// Boot log ring buffer (captured during boot)
    boot_log: Vec<String>,
    /// Monotonic tick counter
    tick: u64,
    /// Shutdown/reboot requested
    shutdown_requested: bool,
    /// Reboot (vs power-off)
    reboot_requested: bool,
    /// Raw network device (UEFI SNP or None)
    net_device: Option<Box<dyn RawNetDevice>>,
    /// TCP/IP stack (smoltcp-based)
    tcp_stack: Option<TcpIpStack>,
    /// SSH daemon
    sshd: Sshd,
    /// Service manager (dman)
    dman: Dman,
    /// L0 hardware dispatch callback (cooperative MPMC processing)
    dispatch_fn: Option<extern "sysv64" fn() -> bool>,
}

impl Mosh {
    pub fn new(
        vfs: VfsManager,
        tty: FbConsole,
        registry: MRegistry,
        login: LoginService,
        container_mgr: ContainerManager,
        ghost: GhostService,
        loopback: LoopbackProvider,
        boot_log: Vec<String>,
        net_device: Option<Box<dyn RawNetDevice>>,
        tcp_stack: Option<TcpIpStack>,
        sshd: Sshd,
        dman: Dman,
        dispatch_fn: Option<extern "sysv64" fn() -> bool>,
    ) -> Self {
        let mut sessions = Vec::with_capacity(NUM_TTYS);
        for _ in 0..NUM_TTYS {
            sessions.push(ShellSession::new());
        }

        // Set VFS caller to root
        vfs.set_caller(CallerCred::ROOT);

        // Initialize driver manager with compat layer drivers
        let mut driver_mgr = DriverManager::new();
        driver_mgr.seed_qemu_devices();
        for drv in seed_rump_drivers() {
            let _ = driver_mgr.register_driver(drv);
        }
        for drv in seed_dde_drivers() {
            let _ = driver_mgr.register_driver(drv);
        }

        Self {
            vfs,
            tty,
            registry,
            login,
            sessions,
            active_tty: 0,
            running: true,
            container_mgr,
            container_envs: BTreeMap::new(),
            driver_mgr,
            dde_envs: BTreeMap::new(),
            ghost,
            loopback,
            boot_log,
            tick: 0,
            shutdown_requested: false,
            reboot_requested: false,
            net_device,
            tcp_stack,
            sshd,
            dman,
            dispatch_fn,
        }
    }

    /// Process pending MPMC hardware requests (cooperative dispatch).
    fn dispatch_pending(&self) {
        if let Some(f) = self.dispatch_fn {
            while f() {}
        }
    }

    /// Main entry point: per-TTY login loop with F1-F8 switching.
    /// Returns ShutdownAction if shutdown/reboot was requested.
    pub fn run(&mut self) -> Option<ShutdownAction> {
        loop {
            if self.shutdown_requested {
                return Some(if self.reboot_requested {
                    ShutdownAction::Reboot
                } else {
                    ShutdownAction::PowerOff
                });
            }

            let session = &self.sessions[self.active_tty];
            if session.logged_in {
                // Resume shell on this TTY
                self.shell_loop();
            } else {
                // Auto-login if default user (root) has empty password
                if self.login.privmgr().has_empty_password("root") {
                    let session = &mut self.sessions[self.active_tty];
                    session.logged_in = true;
                    session.uid = UID_ROOT;
                    session.gid = GID_ROOT;
                    session.username = String::from("root");
                    self.tty.clear();
                    continue;
                }

                // Login prompt on this TTY
                self.tty.clear();
                self.tty.write_line(&format!("\x1b[1;36mMophere OS 0.1.0\x1b[0m — tty{}", self.active_tty + 1));
                self.tty.write_line("");
                self.tty.write_str("\x1b[1mlogin:\x1b[0m ");
                let username = self.tty.read_line();

                // Check for TTY switch during read_line
                if let Some(target) = self.tty.pending_tty_switch() {
                    self.tty.clear_pending_switch();
                    self.active_tty = target;
                    continue;
                }

                let username = username.trim();

                if username.is_empty() {
                    continue;
                }

                // Look up user in mreg
                let uid_key = format!("/users/{}/uid", username);
                let target_uid = match self.registry.get(uid_key.as_bytes()) {
                    Ok(RegistryData::Int(v)) => v as Uid,
                    _ => {
                        self.tty.write_line("\x1b[31mLogin incorrect\x1b[0m");
                        self.tty.write_line("");
                        continue;
                    }
                };
                let gid_key = format!("/users/{}/gid", username);
                let target_gid = match self.registry.get(gid_key.as_bytes()) {
                    Ok(RegistryData::Int(g)) => g as Gid,
                    _ => 0,
                };

                // Auto-login if user has empty password
                if self.login.privmgr().has_empty_password(username) {
                    match self.login.login_with_password(
                        username, b"", target_uid, target_gid,
                    ) {
                        Ok(_cred) => {
                            self.apply_user_switch(username, target_uid, target_gid);
                            self.sessions[self.active_tty].logged_in = true;
                        }
                        Err(_) => {
                            self.tty.write_line("\x1b[31mLogin incorrect\x1b[0m");
                            self.tty.write_line("");
                            continue;
                        }
                    }
                } else {
                    // Ask password
                    self.tty.write_str("Password: ");
                    let password = self.tty.read_line_masked();

                    // Check for TTY switch during password entry
                    if let Some(target) = self.tty.pending_tty_switch() {
                        self.tty.clear_pending_switch();
                        self.active_tty = target;
                        continue;
                    }

                    let password = password.trim();

                    // Authenticate
                    match self.login.login_with_password(
                        username, password.as_bytes(), target_uid, target_gid,
                    ) {
                        Ok(_cred) => {
                            self.apply_user_switch(username, target_uid, target_gid);
                            self.sessions[self.active_tty].logged_in = true;
                        }
                        Err(_) => {
                            self.tty.write_line("\x1b[31mLogin incorrect\x1b[0m");
                            self.tty.write_line("");
                            continue;
                        }
                    }
                }

                // Enter shell
                self.shell_loop();
            }

            // Shell exited (exit/logout) — mark session as logged out
            self.sessions[self.active_tty].logged_in = false;
            self.running = true;
        }
    }

    /// Interactive shell loop (runs until exit/logout or TTY switch)
    fn shell_loop(&mut self) {
        self.tty.clear();
        self.tty.write_line("\x1b[1;36mMophere OS\x1b[0m — mosh.k shell");
        self.tty.write_line("Type '\x1b[1mhelp\x1b[0m' for available commands.");
        self.tty.write_line("");

        // Load history from file
        let home = self.sessions[self.active_tty].env.get("HOME").cloned().unwrap_or_else(|| String::from("/root"));
        let hist_path = format!("{}/.mosh_history", home);
        if let Ok(data) = self.vfs.read_file(&hist_path) {
            if let Ok(text) = core::str::from_utf8(&data) {
                for line in text.lines() {
                    if !line.is_empty() {
                        self.sessions[self.active_tty].history.push(String::from(line));
                    }
                }
            }
        }

        // Source /etc/profile if it exists
        if self.vfs.read_file("/etc/profile").is_ok() {
            self.cmd_source(&["/etc/profile"]);
        }

        while self.running {
            // Cooperative MPMC dispatch between commands
            self.dispatch_pending();

            let sigil = if self.sessions[self.active_tty].uid == UID_ROOT { "#" } else { "$" };
            let prompt = format!("\x1b[1;32m{}@mophere\x1b[0m:\x1b[1;34m{}\x1b[0m {} ", self.sessions[self.active_tty].username, self.sessions[self.active_tty].cwd, sigil);
            self.tty.write_str(&prompt);

            let line = self.tty.read_line();

            // Check for TTY switch during read_line
            if let Some(target) = self.tty.pending_tty_switch() {
                self.tty.clear_pending_switch();
                self.active_tty = target;
                // Set VFS caller to the new TTY's user
                let s = &self.sessions[self.active_tty];
                self.vfs.set_caller(CallerCred {
                    uid: s.uid,
                    gid: s.gid,
                    pid: Pid(0),
                });
                return; // Exit shell_loop — run() will handle the new TTY
            }

            let line = line.trim();

            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            // Variable expansion: $VAR → env value
            let expanded = self.expand_vars(line);
            let expanded = expanded.trim();

            self.sessions[self.active_tty].history.push(expanded.to_string());
            self.tick += 1;

            // Check for pipe
            if expanded.contains('|') {
                self.execute_pipeline(expanded);
            } else {
                self.execute(expanded);
            }

            if self.shutdown_requested {
                self.save_history();
                return;
            }
        }
        self.save_history();
    }

    /// Save command history to ~/.mosh_history
    fn save_history(&self) {
        let home = self.sessions[self.active_tty].env.get("HOME").cloned().unwrap_or_else(|| String::from("/root"));
        let hist_path = format!("{}/.mosh_history", home);
        // Keep last 500 entries
        let history = &self.sessions[self.active_tty].history;
        let start = if history.len() > 500 { history.len() - 500 } else { 0 };
        let mut content = String::new();
        for line in &history[start..] {
            content.push_str(line);
            content.push('\n');
        }
        let _ = self.vfs.write_file(&hist_path, content.as_bytes());
    }

    /// Expand $VAR references in a line
    fn expand_vars(&self, line: &str) -> String {
        let mut result = String::new();
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'$' && i + 1 < bytes.len() && (bytes[i + 1].is_ascii_alphanumeric() || bytes[i + 1] == b'_') {
                // Read variable name
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                    end += 1;
                }
                let var_name = &line[start..end];
                if let Some(val) = self.sessions[self.active_tty].env.get(var_name) {
                    result.push_str(val);
                }
                i = end;
            } else {
                result.push(bytes[i] as char);
                i += 1;
            }
        }
        result
    }

    /// Execute a pipeline: cmd1 | cmd2 | cmd3
    fn execute_pipeline(&mut self, input: &str) {
        let segments: Vec<&str> = input.split('|').collect();
        let mut pipe_input: Option<Vec<u8>> = None;

        for (i, segment) in segments.iter().enumerate() {
            let is_last = i == segments.len() - 1;
            let trimmed = segment.trim();

            // Parse redirection on this segment
            let (cmd, redir) = parse_redirection(trimmed);

            if is_last && redir.is_none() {
                // Last segment without redirect: output to TTY
                if let Some(ref stdin) = pipe_input {
                    // If we have pipe input, pass it as stdin context
                    self.sessions[self.active_tty].env.insert("__PIPE_STDIN".into(), String::from_utf8_lossy(stdin).to_string());
                }
                self.execute(cmd);
                self.sessions[self.active_tty].env.remove("__PIPE_STDIN");
            } else {
                // Capture output to buffer
                let output = self.execute_capture(cmd, pipe_input.as_deref());
                if let Some(redir) = redir {
                    self.apply_redirection(&redir, &output);
                }
                pipe_input = Some(output);
            }
        }
    }

    /// Execute a command and capture its output as bytes
    fn execute_capture(&mut self, line: &str, stdin: Option<&[u8]>) -> Vec<u8> {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            return Vec::new();
        }

        let cmd = parts[0];
        let args = &parts[1..];
        let mut buf = Vec::new();

        match cmd {
            "echo" => {
                for (i, arg) in args.iter().enumerate() {
                    if i > 0 { buf.extend_from_slice(b" "); }
                    buf.extend_from_slice(arg.as_bytes());
                }
                buf.push(b'\n');
            }
            "cat" => {
                if let Some(&p) = args.first() {
                    let path = self.resolve_path(p);
                    if let Ok(data) = self.vfs.read_file(&path) {
                        buf.extend_from_slice(&data);
                        if !data.ends_with(b"\n") {
                            buf.push(b'\n');
                        }
                    }
                } else if let Some(data) = stdin {
                    buf.extend_from_slice(data);
                }
            }
            "ls" => {
                let path = match args.first() {
                    Some(&p) => self.resolve_path(p),
                    None => self.sessions[self.active_tty].cwd.clone(),
                };
                if let Ok(entries) = self.vfs.readdir(&path) {
                    for entry in &entries {
                        if entry.is_dir {
                            buf.extend_from_slice(format!("{}/\n", entry.name).as_bytes());
                        } else {
                            buf.extend_from_slice(format!("{}\n", entry.name).as_bytes());
                        }
                    }
                }
            }
            "env" => {
                for (k, v) in &self.sessions[self.active_tty].env {
                    buf.extend_from_slice(format!("{}={}\n", k, v).as_bytes());
                }
            }
            "history" => {
                for (i, cmd) in self.sessions[self.active_tty].history.iter().enumerate() {
                    buf.extend_from_slice(format!("  {} {}\n", i + 1, cmd).as_bytes());
                }
            }
            "grep" => {
                if args.len() >= 1 {
                    let pattern = args[0];
                    // If we have pipe stdin, grep from it
                    let data = if args.len() >= 2 {
                        let path = self.resolve_path(args[1]);
                        self.vfs.read_file(&path).unwrap_or_default()
                    } else if let Some(s) = stdin {
                        s.to_vec()
                    } else {
                        Vec::new()
                    };
                    if let Ok(text) = core::str::from_utf8(&data) {
                        for line in text.lines() {
                            if line.contains(pattern) {
                                buf.extend_from_slice(line.as_bytes());
                                buf.push(b'\n');
                            }
                        }
                    }
                }
            }
            "pwd" => {
                buf.extend_from_slice(self.sessions[self.active_tty].cwd.as_bytes());
                buf.push(b'\n');
            }
            "uname" => {
                buf.extend_from_slice(b"Mophere OS 0.1.0 x86_64\n");
            }
            "whoami" => {
                buf.extend_from_slice(self.sessions[self.active_tty].username.as_bytes());
                buf.push(b'\n');
            }
            _ => {
                // For commands that don't have a capture variant, run normally
                self.execute(line);
            }
        }

        buf
    }

    /// Apply output redirection (>, >>)
    fn apply_redirection(&mut self, redir: &Redirection, data: &[u8]) {
        let path = self.resolve_path(&redir.path);
        match redir.mode {
            RedirMode::Overwrite => {
                if let Err(e) = self.vfs.write_file(&path, data) {
                    self.tty.write_line(&format!("redirect: {:?}", e));
                }
            }
            RedirMode::Append => {
                let mut existing = self.vfs.read_file(&path).unwrap_or_default();
                existing.extend_from_slice(data);
                if let Err(e) = self.vfs.write_file(&path, &existing) {
                    self.tty.write_line(&format!("redirect: {:?}", e));
                }
            }
        }
    }

    /// Check if a dman service is running; print error if not.
    fn require_service(&self, name: &str) -> bool {
        if self.dman.is_running(name) {
            return true;
        }
        self.tty.write_line(&format!("\x1b[31merror: service '{}' is not running\x1b[0m", name));
        self.tty.write_line(&format!("  hint: pherectl start {}", name));
        false
    }

    fn execute(&mut self, line: &str) {
        // Check for output redirection on the command itself
        let (line, redir) = parse_redirection(line);
        if let Some(ref redir) = redir {
            let output = self.execute_capture(line, None);
            self.apply_redirection(redir, &output);
            return;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            return;
        }

        let cmd = parts[0];
        let args = &parts[1..];

        match cmd {
            "help" => self.cmd_help(),
            "exit" | "quit" | "logout" => self.running = false,
            "cd" => self.cmd_cd(args),
            "pwd" => self.tty.write_line(&self.sessions[self.active_tty].cwd),
            "ls" => { if self.require_service("fsdriver.k") { self.cmd_ls(args) } }
            "cat" => { if self.require_service("fsdriver.k") { self.cmd_cat(args) } }
            "mkdir" => { if self.require_service("fsdriver.k") { self.cmd_mkdir(args) } }
            "touch" => { if self.require_service("fsdriver.k") { self.cmd_touch(args) } }
            "rm" => { if self.require_service("fsdriver.k") { self.cmd_rm(args) } }
            "write" => { if self.require_service("fsdriver.k") { self.cmd_write(args) } }
            "echo" => self.cmd_echo(args),
            "env" => self.cmd_env(),
            "export" => self.cmd_export(args),
            "history" => self.cmd_history(),
            "clear" => self.tty.clear(),
            "stat" => self.cmd_stat(args),
            "mpkg" => self.cmd_mpkg(args),
            "mount" => self.cmd_mount(),
            "uname" => self.tty.write_line("Mophere OS 0.1.0 x86_64"),
            "whoami" => self.tty.write_line(&self.sessions[self.active_tty].username),
            "id" => self.cmd_id(),
            "su" => self.cmd_su(args),
            "sudo" => self.cmd_sudo(args),
            "chmod" => self.cmd_chmod(args),
            "chown" => self.cmd_chown(args),
            "useradd" => self.cmd_useradd(args),
            "passwd" => self.cmd_passwd(args),
            "podctl" | "container" => self.cmd_podctl(args),
            "tty" => self.tty.write_line(&format!("tty{}", self.active_tty + 1)),
            "driver" => self.cmd_driver(args),
            // Phase 3 commands
            "ghost" => self.cmd_ghost(args),
            "sshd" => self.cmd_sshd(),
            "net" => { if self.require_service("netstack.k") { self.cmd_net(args) } }
            "ps" => self.cmd_ps(),
            "service" => self.cmd_service(args),
            "uptime" => self.cmd_uptime(),
            "free" => self.cmd_free(),
            "lspci" => self.cmd_lspci(),
            "dmesg" => self.cmd_dmesg(),
            "source" | "." => self.cmd_source(args),
            "shutdown" | "poweroff" => self.cmd_shutdown(),
            "reboot" => self.cmd_reboot(),
            // Phase 4: Networking + system info
            "dhcp" => { if self.require_service("netstack.k") { self.cmd_dhcp() } }
            "ifconfig" | "ip" => { if self.require_service("netstack.k") { self.cmd_ifconfig() } }
            "cp" => { if self.require_service("fsdriver.k") { self.cmd_cp(args) } }
            "mv" => { if self.require_service("fsdriver.k") { self.cmd_mv(args) } }
            "ln" => { if self.require_service("fsdriver.k") { self.cmd_ln(args) } }
            "date" => self.tty.write_line("1970-01-01 (no RTC)"),
            "which" => self.cmd_which(args),
            "true" => {}
            "false" => {}
            // Phase 5: dman service manager
            "pherectl" => self.cmd_pherectl(args),
            "syslogctl" => self.cmd_syslogctl(args),
            _ => {
                // PATH lookup: try to execute as a script from PATH dirs
                if !self.try_path_exec(cmd, args) {
                    self.tty.write_str("\x1b[31mmosh: command not found:\x1b[0m ");
                    self.tty.write_line(cmd);
                }
            }
        }
    }

    fn cmd_help(&self) {
        self.tty.write_line("mosh.k — Mophere Shell");
        self.tty.write_line("");
        self.tty.write_line("Builtins:");
        self.tty.write_line("  help          Show this help");
        self.tty.write_line("  exit/logout   Exit shell (returns to login)");
        self.tty.write_line("  cd <dir>      Change directory");
        self.tty.write_line("  pwd           Print working directory");
        self.tty.write_line("  echo <text>   Print text");
        self.tty.write_line("  env           Show environment variables");
        self.tty.write_line("  export K=V    Set environment variable");
        self.tty.write_line("  history       Show command history");
        self.tty.write_line("  clear         Clear screen");
        self.tty.write_line("  uname         System information");
        self.tty.write_line("  tty           Show current TTY (Ctrl+Alt+F1-F8)");
        self.tty.write_line("  source <file> Execute commands from file");
        self.tty.write_line("");
        self.tty.write_line("Filesystem:");
        self.tty.write_line("  ls [path]     List directory");
        self.tty.write_line("  cat <file>    Read file");
        self.tty.write_line("  mkdir <dir>   Create directory");
        self.tty.write_line("  touch <file>  Create empty file");
        self.tty.write_line("  rm [-rf] <p>  Remove file/directory");
        self.tty.write_line("  cp <s> <d>    Copy file");
        self.tty.write_line("  mv <s> <d>    Move/rename file");
        self.tty.write_line("  write <f> <t> Write text to file");
        self.tty.write_line("  head [-n] <f> Show first N lines");
        self.tty.write_line("  tail [-n] <f> Show last N lines");
        self.tty.write_line("  wc <file>     Line/word/byte count");
        self.tty.write_line("  stat <path>   File information");
        self.tty.write_line("  grep <p> <f>  Search pattern in file");
        self.tty.write_line("  mount         Show mount table");
        self.tty.write_line("  Pipes: cmd1 | cmd2    Redirects: cmd > file, cmd >> file");
        self.tty.write_line("");
        self.tty.write_line("Package Manager:");
        self.tty.write_line("  mpkg -S <pkg>           Install package");
        self.tty.write_line("  mpkg -R <pkg>           Remove package");
        self.tty.write_line("  mpkg -Ss <kw>           Search packages");
        self.tty.write_line("  mpkg -Qs                List installed");
        self.tty.write_line("  mpkg -Qi <pkg>          Package info");
        self.tty.write_line("");
        self.tty.write_line("System:");
        self.tty.write_line("  ps            Service/process listing");
        self.tty.write_line("  service ls    List registered services");
        self.tty.write_line("  uptime        System uptime (ticks)");
        self.tty.write_line("  free          Memory information");
        self.tty.write_line("  lspci         PCI device list");
        self.tty.write_line("  dmesg         Boot log messages");
        self.tty.write_line("  shutdown      Power off");
        self.tty.write_line("  reboot        Restart system");
        self.tty.write_line("");
        self.tty.write_line("Security:");
        self.tty.write_line("  ghost ls           Cached revocations");
        self.tty.write_line("  ghost status       Revocation service status");
        self.tty.write_line("  ghost sync         Sync from registry");
        self.tty.write_line("  ghost check <pkg>  Check package trust");
        self.tty.write_line("");
        self.tty.write_line("Network:");
        self.tty.write_line("  nslookup <host>    DNS lookup");
        self.tty.write_line("  hostname [name]    Get/set hostname");
        self.tty.write_line("  net status         Network stack info");
        self.tty.write_line("  net sockets        List active sockets");
        self.tty.write_line("  net listen <port>  Listen on port");
        self.tty.write_line("  net connect <port> Connect to loopback port");
        self.tty.write_line("  net send <h> <d>   Send data on socket");
        self.tty.write_line("  net recv <h>       Receive data from socket");
        self.tty.write_line("");
        self.tty.write_line("User Management:");
        self.tty.write_line("  whoami/id/su/sudo/chmod/chown/useradd/passwd");
        self.tty.write_line("");
        self.tty.write_line("Containers:  podctl create|ls|start|stop|rm|inspect|exec");
        self.tty.write_line("Drivers:     driver ls|devices|bind|unbind|info|probe");
        self.tty.write_line("");
        self.tty.write_line("Service Manager (dman):");
        self.tty.write_line("  pherectl list          List all services");
        self.tty.write_line("  pherectl status <svc>  Show service status");
        self.tty.write_line("  pherectl start <svc>   Start a service");
        self.tty.write_line("  pherectl stop <svc>    Stop a service");
        self.tty.write_line("  pherectl restart <svc> Restart a service");
        self.tty.write_line("  pherectl enable <svc>  Enable at boot");
        self.tty.write_line("  pherectl disable <svc> Disable at boot");
        self.tty.write_line("  syslogctl [-u <svc>] [-n <N>]  View service logs");
    }

    fn cmd_cd(&mut self, args: &[&str]) {
        let target = match args.first() {
            Some(&path) => path,
            None => "/home",
        };
        let path = self.resolve_path(target);

        match self.vfs.stat(&path) {
            Ok(stat) => {
                if stat.is_dir {
                    self.sessions[self.active_tty].cwd = path;
                } else {
                    self.tty.write_line("cd: not a directory");
                }
            }
            Err(_) => self.tty.write_line("cd: no such directory"),
        }
    }

    fn cmd_ls(&self, args: &[&str]) {
        let path = match args.first() {
            Some(&p) => self.resolve_path(p),
            None => self.sessions[self.active_tty].cwd.clone(),
        };

        match self.vfs.readdir(&path) {
            Ok(entries) => {
                if entries.is_empty() {
                    self.tty.write_line("(empty)");
                    return;
                }
                for entry in &entries {
                    if entry.is_dir {
                        self.tty.write_str(&format!("{}/ ", entry.name));
                    } else {
                        self.tty.write_str(&format!("{} ", entry.name));
                    }
                }
                self.tty.write_line("");
            }
            Err(e) => self.tty.write_line(&format!("ls: {:?}", e)),
        }
    }

    fn cmd_cat(&self, args: &[&str]) {
        let path = match args.first() {
            Some(&p) => self.resolve_path(p),
            None => {
                self.tty.write_line("cat: missing file operand");
                return;
            }
        };

        match self.vfs.read_file(&path) {
            Ok(data) => {
                if let Ok(s) = core::str::from_utf8(&data) {
                    self.tty.write_str(s);
                    if !s.ends_with('\n') {
                        self.tty.write_line("");
                    }
                } else {
                    self.tty.write_line(&format!("cat: binary file ({} bytes)", data.len()));
                }
            }
            Err(e) => self.tty.write_line(&format!("cat: {:?}", e)),
        }
    }

    fn cmd_mkdir(&self, args: &[&str]) {
        let path = match args.first() {
            Some(&p) => self.resolve_path(p),
            None => {
                self.tty.write_line("mkdir: missing operand");
                return;
            }
        };

        if let Err(e) = self.vfs.mkdir(&path) {
            self.tty.write_line(&format!("mkdir: {:?}", e));
        }
    }

    fn cmd_touch(&self, args: &[&str]) {
        let path = match args.first() {
            Some(&p) => self.resolve_path(p),
            None => {
                self.tty.write_line("touch: missing operand");
                return;
            }
        };

        if let Err(e) = self.vfs.write_file(&path, &[]) {
            self.tty.write_line(&format!("touch: {:?}", e));
        }
    }

    fn cmd_rm(&self, args: &[&str]) {
        let mut recursive = false;
        let mut force = false;
        let mut paths: Vec<&str> = Vec::new();
        for &a in args {
            if a.starts_with('-') && a.len() > 1 && a.as_bytes()[1] != b'/' {
                for c in a[1..].bytes() {
                    match c {
                        b'r' | b'R' => recursive = true,
                        b'f' => force = true,
                        _ => {}
                    }
                }
            } else {
                paths.push(a);
            }
        }
        if paths.is_empty() {
            if !force { self.tty.write_line("rm: missing operand"); }
            return;
        }
        for p in paths {
            let path = self.resolve_path(p);
            if recursive {
                self.rm_recursive(&path, force);
            } else if let Err(e) = self.vfs.unlink(&path) {
                if !force { self.tty.write_line(&format!("rm: {}: {:?}", p, e)); }
            }
        }
    }

    fn rm_recursive(&self, path: &str, force: bool) {
        match self.vfs.readdir(path) {
            Ok(entries) => {
                for entry in entries {
                    let child = if path == "/" {
                        format!("/{}", entry.name)
                    } else {
                        format!("{}/{}", path, entry.name)
                    };
                    if entry.is_dir {
                        self.rm_recursive(&child, force);
                    } else if let Err(e) = self.vfs.unlink(&child) {
                        if !force { self.tty.write_line(&format!("rm: {}: {:?}", child, e)); }
                    }
                }
                // Remove the now-empty directory itself
                if let Err(e) = self.vfs.unlink(path) {
                    if !force { self.tty.write_line(&format!("rm: {}: {:?}", path, e)); }
                }
            }
            Err(_) => {
                // Not a directory — try as file
                if let Err(e) = self.vfs.unlink(path) {
                    if !force { self.tty.write_line(&format!("rm: {}: {:?}", path, e)); }
                }
            }
        }
    }

    fn cmd_write(&self, args: &[&str]) {
        if args.len() < 2 {
            self.tty.write_line("write: usage: write <file> <text>");
            return;
        }
        let path = self.resolve_path(args[0]);
        // Join remaining args with spaces
        let mut text = String::new();
        for (i, arg) in args[1..].iter().enumerate() {
            if i > 0 {
                text.push(' ');
            }
            text.push_str(arg);
        }

        if let Err(e) = self.vfs.write_file(&path, text.as_bytes()) {
            self.tty.write_line(&format!("write: {:?}", e));
        }
    }

    fn cmd_echo(&self, args: &[&str]) {
        let mut first = true;
        for arg in args {
            if !first {
                self.tty.write_str(" ");
            }
            self.tty.write_str(arg);
            first = false;
        }
        self.tty.write_line("");
    }

    fn cmd_env(&self) {
        for (k, v) in &self.sessions[self.active_tty].env {
            self.tty.write_line(&format!("{}={}", k, v));
        }
    }

    fn cmd_export(&mut self, args: &[&str]) {
        for arg in args {
            if let Some((k, v)) = arg.split_once('=') {
                self.sessions[self.active_tty].env.insert(k.to_string(), v.to_string());
            } else {
                self.tty.write_line("export: usage: export KEY=VALUE");
            }
        }
    }

    fn cmd_history(&self) {
        for (i, cmd) in self.sessions[self.active_tty].history.iter().enumerate() {
            self.tty.write_line(&format!("  {} {}", i + 1, cmd));
        }
    }

    fn cmd_stat(&self, args: &[&str]) {
        let path = match args.first() {
            Some(&p) => self.resolve_path(p),
            None => {
                self.tty.write_line("stat: missing operand");
                return;
            }
        };

        match self.vfs.stat(&path) {
            Ok(stat) => {
                self.tty.write_line(&format!("  File: {}", path));
                self.tty.write_line(&format!("  Size: {}", stat.size));
                self.tty.write_line(&format!(
                    "  Type: {}",
                    if stat.is_dir { "directory" } else { "regular file" }
                ));
                self.tty.write_line(&format!("  Mode: {:o}", stat.mode.0));
                self.tty.write_line(&format!("  Uid:  {}", stat.owner_uid));
                self.tty.write_line(&format!("  Gid:  {}", stat.owner_gid));
            }
            Err(e) => self.tty.write_line(&format!("stat: {:?}", e)),
        }
    }

    fn cmd_grep(&self, args: &[&str]) {
        if args.len() < 2 {
            self.tty.write_line("grep: usage: grep <pattern> <file>");
            return;
        }

        let pattern = args[0];
        let path = self.resolve_path(args[1]);

        match self.vfs.read_file(&path) {
            Ok(data) => {
                let matches = GrepCommand::search(pattern.as_bytes(), &data, &path);
                for m in &matches {
                    self.tty.write_line(&format!("{}:{}: {}", m.file, m.line_number, m.line));
                }
            }
            Err(e) => self.tty.write_line(&format!("grep: {:?}", e)),
        }
    }

    fn cmd_mpkg(&mut self, args: &[&str]) {
        if args.is_empty() {
            self.tty.write_line("mpkg: missing operation");
            self.tty.write_line("  -S <pkg>  Install    -R <pkg>  Remove");
            self.tty.write_line("  -Ss <kw>  Search     -Qs       List installed");
            self.tty.write_line("  -Qi <pkg> Local info  -Si <pkg> Remote info");
            self.tty.write_line("  -Sy       Sync DB    -Su       Upgrade");
            self.tty.write_line("  -Syu      Sync+upgrade -Sc     Clean cache");
            self.tty.write_line("  -Ql <pkg> List files -Qo <path> File owner");
            self.tty.write_line("  --snapshot create|list|restore");
            return;
        }

        match args[0] {
            "-S" => {
                if let Some(&pkg) = args.get(1) {
                    match Mpkg::install(&self.vfs, &self.registry, pkg) {
                        Ok(()) => self.tty.write_line(&format!("\x1b[1;32m::\x1b[0m installed: {}", pkg)),
                        Err(crate::mpkg::MpkgError::NotFound) => {
                            // Try fetching from cloud repo
                            self.mpkg_install_remote(pkg);
                        }
                        Err(e) => self.tty.write_line(&format!("mpkg: {:?}", e)),
                    }
                } else {
                    self.tty.write_line("mpkg -S: missing package name");
                }
            }
            "-R" => {
                if let Some(&pkg) = args.get(1) {
                    match Mpkg::remove(&self.vfs, &self.registry, pkg) {
                        Ok(()) => self.tty.write_line(&format!("removed: {}", pkg)),
                        Err(e) => self.tty.write_line(&format!("mpkg: {:?}", e)),
                    }
                } else {
                    self.tty.write_line("mpkg -R: missing package name");
                }
            }
            "-Ss" => {
                let keyword = args.get(1).copied().unwrap_or("");
                let results = Mpkg::search(&self.registry, keyword);
                if results.is_empty() {
                    self.tty.write_line("no packages found");
                } else {
                    for pkg in &results {
                        self.tty.write_line(&format!(
                            "\x1b[1;35m{}\x1b[0m/\x1b[1m{}\x1b[0m {} — {}",
                            pkg.repo, pkg.name, pkg.version, pkg.description
                        ));
                    }
                }
            }
            "-Qs" => {
                let results = Mpkg::list_installed(&self.registry);
                if results.is_empty() {
                    self.tty.write_line("no packages installed");
                } else {
                    for pkg in &results {
                        self.tty.write_line(&format!("{} {}", pkg.name, pkg.version));
                    }
                }
            }
            "-Qi" => {
                if let Some(&name) = args.get(1) {
                    match Mpkg::info(&self.registry, name) {
                        Some(pkg) => {
                            self.tty.write_line(&format!("Name      : {}", pkg.name));
                            self.tty.write_line(&format!("Version   : {}", pkg.version));
                            self.tty.write_line(&format!("Repository: {}", pkg.repo));
                            self.tty.write_line(&format!("Desc      : {}", pkg.description));
                        }
                        None => self.tty.write_line("mpkg: package not found"),
                    }
                } else {
                    self.tty.write_line("mpkg -Qi: missing package name");
                }
            }
            "--snapshot" => match args.get(1).copied() {
                Some("create") => {
                    let name = args.get(2).copied().unwrap_or("snapshot");
                    let id = self.registry.create_snapshot(name.into(), 0);
                    self.tty.write_line(&format!("snapshot created: id={}", id));
                }
                Some("list") => {
                    let snaps = self.registry.list_snapshots();
                    if snaps.is_empty() {
                        self.tty.write_line("no snapshots");
                    } else {
                        for s in &snaps {
                            self.tty.write_line(&format!(
                                "  #{} \"{}\" txid={}",
                                s.id, s.name, s.txid
                            ));
                        }
                    }
                }
                Some("restore") => {
                    if let Some(&id_str) = args.get(2) {
                        if let Ok(id) = id_str.parse::<u64>() {
                            match self.registry.restore_snapshot(id) {
                                Ok(()) => self.tty.write_line("snapshot restored"),
                                Err(e) => self.tty.write_line(&format!("mpkg: {:?}", e)),
                            }
                        } else {
                            self.tty.write_line("mpkg: invalid snapshot id");
                        }
                    } else {
                        self.tty.write_line("mpkg --snapshot restore: missing id");
                    }
                }
                _ => self.tty.write_line("mpkg --snapshot: create|list|restore <id>"),
            },
            "-Sy" => {
                self.tty.write_line("\x1b[1;34m::\x1b[0m Synchronizing package databases...");
                let count = self.mpkg_sync_repo();
                if count > 0 {
                    self.tty.write_line(&format!("   synced {} packages from cloud repo", count));
                } else {
                    self.tty.write_line("   (no network or sync failed — using local database)");
                }
            }
            "-Si" => {
                if let Some(&name) = args.get(1) {
                    // Fetch remote package info from cloud
                    let repo_ip = self.get_repo_ip();
                    let repo_port = self.get_repo_port();
                    let repo_host = self.get_repo_host();
                    let path = format!("/api/v1/packages/{}", name);
                    let fetched = match (&mut self.net_device, &mut self.tcp_stack) {
                        (Some(d), Some(s)) if s.is_configured() => {
                            match s.http_get(d.as_mut(), repo_ip, repo_port, &path, &repo_host) {
                                Ok((200, body)) => core::str::from_utf8(&body).ok().map(|s| s.to_string()),
                                _ => None,
                            }
                        }
                        _ => None,
                    };
                    if let Some(json) = fetched {
                        let n = json_extract_str(&json, "name").unwrap_or_default();
                        let v = json_extract_str(&json, "version").unwrap_or_default();
                        let d = json_extract_str(&json, "description").unwrap_or_default();
                        let c = json_extract_str(&json, "category").unwrap_or_default();
                        self.tty.write_line(&format!("Repository: cloud"));
                        self.tty.write_line(&format!("Name      : {}", n));
                        self.tty.write_line(&format!("Version   : {}", v));
                        self.tty.write_line(&format!("Desc      : {}", d));
                        self.tty.write_line(&format!("Category  : {}", c));
                    } else {
                        // Fallback to local
                        match Mpkg::info(&self.registry, name) {
                            Some(pkg) => {
                                self.tty.write_line(&format!("Repository: {}", pkg.repo));
                                self.tty.write_line(&format!("Name      : {}", pkg.name));
                                self.tty.write_line(&format!("Version   : {}", pkg.version));
                                self.tty.write_line(&format!("Desc      : {}", pkg.description));
                            }
                            None => self.tty.write_line("mpkg: package not found"),
                        }
                    }
                } else {
                    self.tty.write_line("mpkg -Si: missing package name");
                }
            }
            "-Su" => {
                let installed = Mpkg::list_installed(&self.registry);
                self.tty.write_line(&format!("   {} packages installed", installed.len()));
                let upgrades = Mpkg::check_upgrades(&self.registry);
                if upgrades.is_empty() {
                    self.tty.write_line("\x1b[1;32m there is nothing to do\x1b[0m");
                } else {
                    for (name, old_ver, new_ver) in &upgrades {
                        self.tty.write_line(&format!("  {} {} -> {}", name, old_ver, new_ver));
                    }
                    let count = Mpkg::upgrade_all(&self.registry);
                    self.tty.write_line(&format!(":: {} packages upgraded", count));
                }
            }
            "-Ql" => {
                if let Some(&name) = args.get(1) {
                    match Mpkg::list_files(&self.vfs, &self.registry, name) {
                        Ok(files) => {
                            if files.is_empty() {
                                self.tty.write_line(&format!("{}: no files", name));
                            } else {
                                for f in &files { self.tty.write_line(f); }
                            }
                        }
                        Err(_) => self.tty.write_line("mpkg: package not found"),
                    }
                } else {
                    self.tty.write_line("mpkg -Ql: missing package name");
                }
            }
            "-Qo" => {
                if let Some(&path) = args.get(1) {
                    let resolved = self.resolve_path(path);
                    match Mpkg::file_owner(&self.vfs, &self.registry, &resolved) {
                        Some(owner) => self.tty.write_line(&format!("{} is owned by {}", resolved, owner)),
                        None => self.tty.write_line(&format!("error: No package owns {}", resolved)),
                    }
                } else {
                    self.tty.write_line("mpkg -Qo: missing file path");
                }
            }
            "-Sc" => {
                let cleaned = Mpkg::clean_cache(&self.registry);
                self.tty.write_line(&format!("Packages removed: {}", cleaned));
            }
            "-Syu" => {
                self.tty.write_line("\x1b[1;34m::\x1b[0m Synchronizing package databases...");
                let synced = self.mpkg_sync_repo();
                if synced > 0 {
                    self.tty.write_line(&format!("   synced {} packages from cloud repo", synced));
                }
                let installed = Mpkg::list_installed(&self.registry);
                self.tty.write_line(&format!("   {} packages installed", installed.len()));
                let upgrades = Mpkg::check_upgrades(&self.registry);
                if upgrades.is_empty() {
                    self.tty.write_line("\x1b[1;32m there is nothing to do\x1b[0m");
                } else {
                    for (name, old_ver, new_ver) in &upgrades {
                        self.tty.write_line(&format!("  {} {} -> {}", name, old_ver, new_ver));
                    }
                    let count = Mpkg::upgrade_all(&self.registry);
                    self.tty.write_line(&format!(":: {} packages upgraded", count));
                }
            }
            _ => self.tty.write_line(&format!("mpkg: unknown operation: {}", args[0])),
        }
    }

    /// Fetch a package from the cloud repo and install it
    fn mpkg_install_remote(&mut self, name: &str) {
        // Extract config before mutable borrows
        let repo_ip = self.get_repo_ip();
        let repo_port = self.get_repo_port();
        let repo_host = self.get_repo_host();
        let path = format!("/api/v1/packages/{}", name);

        let (dev, stack) = match (&mut self.net_device, &mut self.tcp_stack) {
            (Some(d), Some(s)) => (d, s),
            _ => {
                self.tty.write_line(&format!("\x1b[31merror:\x1b[0m target not found: {}", name));
                self.tty.write_line("  (no network device — cannot fetch from cloud repo)");
                return;
            }
        };

        if !stack.is_configured() {
            self.tty.write_line(&format!("\x1b[31merror:\x1b[0m target not found: {}", name));
            self.tty.write_line("  (network not configured — run dhcp first)");
            return;
        }
        self.tty.write_line(&format!("\x1b[1;34m::\x1b[0m fetching {} from cloud repo...", name));

        match stack.http_get(dev.as_mut(), repo_ip, repo_port, &path, &repo_host) {
            Ok((200, body)) => {
                if let Ok(json) = core::str::from_utf8(&body) {
                    match Mpkg::install_from_remote(&self.vfs, &self.registry, json) {
                        Ok(info) => {
                            self.tty.write_line(&format!("\x1b[1;32m::\x1b[0m installed: {}", info));
                        }
                        Err(e) => self.tty.write_line(&format!("mpkg: install failed: {:?}", e)),
                    }
                } else {
                    self.tty.write_line("mpkg: invalid response encoding");
                }
            }
            Ok((404, _)) => {
                self.tty.write_line(&format!("\x1b[31merror:\x1b[0m target not found: {}", name));
            }
            Ok((status, _)) => {
                self.tty.write_line(&format!("mpkg: cloud repo returned HTTP {}", status));
            }
            Err(e) => {
                self.tty.write_line(&format!("mpkg: network error: {}", e));
            }
        }
    }

    /// Sync package database from cloud repo
    fn mpkg_sync_repo(&mut self) -> usize {
        let repo_ip = self.get_repo_ip();
        let repo_port = self.get_repo_port();
        let repo_host = self.get_repo_host();

        let (dev, stack) = match (&mut self.net_device, &mut self.tcp_stack) {
            (Some(d), Some(s)) => (d, s),
            _ => return 0,
        };
        if !stack.is_configured() { return 0; }

        match stack.http_get(dev.as_mut(), repo_ip, repo_port, "/api/v1/packages", &repo_host) {
            Ok((200, body)) => {
                if let Ok(json) = core::str::from_utf8(&body) {
                    Mpkg::sync_repo(&self.registry, json)
                } else { 0 }
            }
            _ => 0,
        }
    }

    fn get_repo_ip(&self) -> [u8; 4] {
        // Check mreg for configured repo IP, default to QEMU host (10.0.2.2)
        if let Ok(RegistryData::String(s)) = self.registry.get(b"/config/repo/ip") {
            let parts: Vec<&str> = s.split('.').collect();
            if parts.len() == 4 {
                if let (Ok(a), Ok(b), Ok(c), Ok(d)) = (
                    parts[0].parse::<u8>(), parts[1].parse::<u8>(),
                    parts[2].parse::<u8>(), parts[3].parse::<u8>(),
                ) {
                    return [a, b, c, d];
                }
            }
        }
        [10, 0, 2, 2] // QEMU user-mode networking host
    }

    fn get_repo_port(&self) -> u16 {
        if let Ok(RegistryData::String(s)) = self.registry.get(b"/config/repo/port") {
            s.parse().unwrap_or(8788)
        } else { 8788 }
    }

    fn get_repo_host(&self) -> String {
        if let Ok(RegistryData::String(s)) = self.registry.get(b"/config/repo/host") {
            s
        } else { String::from("ghost-authority.rand0mk4cas.workers.dev") }
    }

    fn cmd_id(&self) {
        let mut out = format!("uid={}({}) gid={}({})",
            self.sessions[self.active_tty].uid, self.sessions[self.active_tty].username, self.sessions[self.active_tty].gid,
            self.lookup_group_name(self.sessions[self.active_tty].gid));

        // Show supplementary groups
        let groups_key = format!("/users/{}/groups", self.sessions[self.active_tty].username);
        if let Ok(RegistryData::String(groups_str)) = self.registry.get(groups_key.as_bytes()) {
            out.push_str(" groups=");
            for (i, part) in groups_str.split(',').enumerate() {
                if i > 0 { out.push(','); }
                if let Ok(g) = part.trim().parse::<u32>() {
                    out.push_str(&format!("{}({})", g, match g {
                        0 => "root",
                        1 => "wheel",
                        _ => "users",
                    }));
                }
            }
        }

        self.tty.write_line(&out);
    }

    fn cmd_su(&mut self, args: &[&str]) {
        let target = match args.first() {
            Some(&u) => u,
            None => "root", // Default: su to root
        };

        // Look up target user in mreg
        let uid_key = format!("/users/{}/uid", target);
        let target_uid = match self.registry.get(uid_key.as_bytes()) {
            Ok(RegistryData::Int(v)) => v as Uid,
            _ => {
                self.tty.write_line("su: unknown user");
                return;
            }
        };
        let gid_key = format!("/users/{}/gid", target);
        let target_gid = match self.registry.get(gid_key.as_bytes()) {
            Ok(RegistryData::Int(g)) => g as Gid,
            _ => 0,
        };

        // Root can su without password; others must enter TARGET user's password
        if self.sessions[self.active_tty].uid != UID_ROOT {
            self.tty.write_str(&format!("Password for {}: ", target));
            let password = self.tty.read_line_masked();
            let password = password.trim();

            // Authenticate as the TARGET user (su asks for target's password)
            match self.login.login_with_password(
                target, password.as_bytes(), target_uid, target_gid,
            ) {
                Ok(cred) => {
                    // Token consumed, credentials validated
                    self.apply_user_switch(target, cred.uid, cred.gid);
                }
                Err(_) => {
                    self.tty.write_line("su: authentication failure");
                }
            }
        } else {
            // Root bypasses password — direct switch
            self.apply_user_switch(target, target_uid, target_gid);
        }
    }

    fn cmd_sudo(&mut self, args: &[&str]) {
        if args.is_empty() {
            self.tty.write_line("sudo: usage: sudo <command> [args...]");
            return;
        }

        // Already root — just execute directly
        if self.sessions[self.active_tty].uid == UID_ROOT {
            let line: String = args.iter().enumerate().map(|(i, a)| {
                if i > 0 { format!(" {}", a) } else { a.to_string() }
            }).collect();
            self.execute(&line);
            return;
        }

        // Clone username before mutable borrows to avoid borrow conflicts
        let current_user = self.sessions[self.active_tty].username.clone();

        // Check wheel group membership — only wheel users can sudo
        if !self.is_in_group(&current_user, GID_WHEEL) {
            self.tty.write_line("sudo: user is not in the wheel group");
            return;
        }

        // Non-root: authenticate via privmgr → get one-time token → elevate
        self.tty.write_str(&format!("[sudo] password for {}: ", current_user));
        let password = self.tty.read_line_masked();
        let password = password.trim();

        // Request privilege token: current user → root
        let token = match self.login.privmgr_mut().request_privilege(
            &current_user, password.as_bytes(), UID_ROOT, GID_ROOT,
        ) {
            Ok(t) => t,
            Err(_) => {
                self.tty.write_line("sudo: authentication failure");
                return;
            }
        };

        // Consume token via login.k — get root CallerCred
        let token_id = token.id;
        match self.login.login_with_token(token_id) {
            Ok(cred) => {
                // Save current credentials
                let saved_uid = self.sessions[self.active_tty].uid;
                let saved_gid = self.sessions[self.active_tty].gid;

                // Elevate to root using validated credentials
                self.sessions[self.active_tty].uid = cred.uid;
                self.sessions[self.active_tty].gid = cred.gid;
                self.sessions[self.active_tty].username = "root".into();
                self.vfs.set_caller(cred);

                // Execute the command as root
                let line: String = args.iter().enumerate().map(|(i, a)| {
                    if i > 0 { format!(" {}", a) } else { a.to_string() }
                }).collect();
                self.execute(&line);

                // Restore original credentials
                self.sessions[self.active_tty].uid = saved_uid;
                self.sessions[self.active_tty].gid = saved_gid;
                self.sessions[self.active_tty].username = current_user;
                self.vfs.set_caller(CallerCred {
                    uid: self.sessions[self.active_tty].uid,
                    gid: self.sessions[self.active_tty].gid,
                    pid: Pid(0),
                });
            }
            Err(_) => {
                self.tty.write_line("sudo: token validation failed");
            }
        }
    }

    /// Apply user identity switch (updates shell state + VFS caller)
    fn apply_user_switch(&mut self, username: &str, uid: Uid, gid: Gid) {
        let home_key = format!("/users/{}/home", username);
        let home = match self.registry.get(home_key.as_bytes()) {
            Ok(RegistryData::String(h)) => h,
            _ => format!("/home/{}", username),
        };

        self.sessions[self.active_tty].uid = uid;
        self.sessions[self.active_tty].gid = gid;
        self.sessions[self.active_tty].username = username.into();
        self.sessions[self.active_tty].env.insert("USER".into(), username.into());
        self.sessions[self.active_tty].env.insert("HOME".into(), home.clone());
        self.sessions[self.active_tty].cwd = home;

        self.vfs.set_caller(CallerCred {
            uid: self.sessions[self.active_tty].uid,
            gid: self.sessions[self.active_tty].gid,
            pid: Pid(0),
        });
    }

    fn cmd_chmod(&self, args: &[&str]) {
        if args.len() < 2 {
            self.tty.write_line("chmod: usage: chmod <mode> <path>");
            return;
        }

        let mode_str = args[0];
        let path = self.resolve_path(args[1]);

        let mode_val = match u16::from_str_radix(mode_str, 8) {
            Ok(v) => v,
            Err(_) => {
                self.tty.write_line("chmod: invalid mode (use octal, e.g. 755)");
                return;
            }
        };

        match self.vfs.chmod(&path, mophere_core::types::FileMode(mode_val)) {
            Ok(()) => {}
            Err(e) => self.tty.write_line(&format!("chmod: {:?}", e)),
        }
    }

    fn cmd_chown(&self, args: &[&str]) {
        if args.len() < 2 {
            self.tty.write_line("chown: usage: chown <uid> <path>");
            return;
        }

        let new_uid = match args[0].parse::<u32>() {
            Ok(v) => v,
            Err(_) => {
                // Try to resolve username to uid via mreg
                let uid_key = format!("/users/{}/uid", args[0]);
                match self.registry.get(uid_key.as_bytes()) {
                    Ok(RegistryData::Int(v)) => v as u32,
                    _ => {
                        self.tty.write_line("chown: invalid user");
                        return;
                    }
                }
            }
        };

        let path = self.resolve_path(args[1]);
        match self.vfs.chown(&path, new_uid) {
            Ok(()) => {}
            Err(e) => self.tty.write_line(&format!("chown: {:?}", e)),
        }
    }

    fn cmd_useradd(&mut self, args: &[&str]) {
        if args.is_empty() {
            self.tty.write_line("useradd: usage: useradd [-G group,...] <username>");
            return;
        }

        // Only root can add users
        if self.sessions[self.active_tty].uid != UID_ROOT {
            self.tty.write_line("useradd: permission denied (must be root)");
            return;
        }

        // Parse args: useradd [-G group,...] <username>
        let mut supplementary_groups: Vec<&str> = Vec::new();
        let mut name: Option<&str> = None;
        let mut i = 0;
        while i < args.len() {
            if args[i] == "-G" {
                if i + 1 < args.len() {
                    for g in args[i + 1].split(',') {
                        supplementary_groups.push(g);
                    }
                    i += 2;
                } else {
                    self.tty.write_line("useradd: -G requires argument");
                    return;
                }
            } else {
                name = Some(args[i]);
                i += 1;
            }
        }

        let name = match name {
            Some(n) => n,
            None => {
                self.tty.write_line("useradd: missing username");
                return;
            }
        };

        // Check if user already exists
        let uid_key = format!("/users/{}/uid", name);
        if self.registry.get(uid_key.as_bytes()).is_ok() {
            self.tty.write_line("useradd: user already exists");
            return;
        }

        // Prompt for password
        self.tty.write_str("Password: ");
        let password = self.tty.read_line_masked();
        let password = password.trim();

        // Allocate next UID
        let next_uid_key = "/system/next_uid";
        let next_uid = match self.registry.get(next_uid_key.as_bytes()) {
            Ok(RegistryData::Int(v)) => v,
            _ => 1000,
        };
        self.registry.set(next_uid_key.as_bytes(), RegistryData::Int(next_uid + 1), 0);

        let uid = next_uid as Uid;
        let gid = next_uid as Gid; // Primary group = same-name group (gid == uid)

        // Create user entries in mreg
        self.registry.set(uid_key.as_bytes(), RegistryData::Int(next_uid), 0);
        let gid_key = format!("/users/{}/gid", name);
        self.registry.set(gid_key.as_bytes(), RegistryData::Int(next_uid), 0);
        let home_key = format!("/users/{}/home", name);
        let home = format!("/home/{}", name);
        self.registry.set(home_key.as_bytes(), RegistryData::String(home.clone()), 0);

        // Store supplementary groups (resolve names → gids)
        if !supplementary_groups.is_empty() {
            let mut gid_strs: Vec<String> = Vec::new();
            for group_name in &supplementary_groups {
                match *group_name {
                    "wheel" => gid_strs.push(format!("{}", GID_WHEEL)),
                    "root" => gid_strs.push(format!("{}", GID_ROOT)),
                    other => {
                        // Try parsing as numeric gid
                        if let Ok(g) = other.parse::<u32>() {
                            gid_strs.push(format!("{}", g));
                        } else {
                            self.tty.write_line(&format!("useradd: unknown group '{}'", other));
                        }
                    }
                }
            }
            if !gid_strs.is_empty() {
                let groups_key = format!("/users/{}/groups", name);
                let groups_val: String = gid_strs.iter().enumerate().map(|(i, g)| {
                    if i > 0 { format!(",{}", g) } else { g.clone() }
                }).collect();
                self.registry.set(groups_key.as_bytes(), RegistryData::String(groups_val), 0);
            }
        }

        // Register password hash in privmgr via login service
        self.login.privmgr_mut().set_password(name, uid, gid, password.as_bytes());

        // Create home directory
        let _ = self.vfs.mkdir(&home);

        let groups_info = if supplementary_groups.is_empty() {
            String::new()
        } else {
            format!(" groups={}", supplementary_groups.iter().enumerate().map(|(i, g)| {
                if i > 0 { format!(",{}", g) } else { g.to_string() }
            }).collect::<String>())
        };
        self.tty.write_line(&format!("useradd: created user '{}' (uid={}{})", name, next_uid, groups_info));
    }

    fn cmd_passwd(&mut self, args: &[&str]) {
        // passwd [username] — change password for a user
        let target = match args.first() {
            Some(&u) => u,
            None => &self.sessions[self.active_tty].username, // Change own password
        };

        // Non-root can only change own password
        if self.sessions[self.active_tty].uid != UID_ROOT && target != self.sessions[self.active_tty].username {
            self.tty.write_line("passwd: permission denied");
            return;
        }

        // Check user exists in privmgr
        if !self.login.privmgr_mut().user_exists(target) {
            self.tty.write_line("passwd: unknown user");
            return;
        }

        // Look up uid/gid for the target
        let uid_key = format!("/users/{}/uid", target);
        let uid = match self.registry.get(uid_key.as_bytes()) {
            Ok(RegistryData::Int(v)) => v as Uid,
            _ => {
                self.tty.write_line("passwd: user not found in registry");
                return;
            }
        };
        let gid_key = format!("/users/{}/gid", target);
        let gid = match self.registry.get(gid_key.as_bytes()) {
            Ok(RegistryData::Int(g)) => g as Gid,
            _ => uid,
        };

        self.tty.write_str("New password: ");
        let password = self.tty.read_line_masked();
        let password = password.trim();

        self.login.privmgr_mut().set_password(target, uid, gid, password.as_bytes());
        self.tty.write_line("passwd: password updated");
    }

    /// Check if a user is in a supplementary group
    fn is_in_group(&self, username: &str, check_gid: Gid) -> bool {
        // Primary group check
        let gid_key = format!("/users/{}/gid", username);
        if let Ok(RegistryData::Int(g)) = self.registry.get(gid_key.as_bytes()) {
            if g as Gid == check_gid {
                return true;
            }
        }
        // Supplementary groups stored as comma-separated gids in mreg
        let groups_key = format!("/users/{}/groups", username);
        if let Ok(RegistryData::String(groups_str)) = self.registry.get(groups_key.as_bytes()) {
            for part in groups_str.split(',') {
                if let Ok(g) = part.trim().parse::<u32>() {
                    if g == check_gid {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn lookup_group_name(&self, gid: Gid) -> &str {
        match gid {
            0 => "root",
            1 => "wheel",
            _ => "users",
        }
    }

    fn cmd_podctl(&mut self, args: &[&str]) {
        if args.is_empty() {
            self.tty.write_line("podctl: usage: podctl <create|ls|start|stop|rm|inspect|exec> ...");
            return;
        }

        // Container management requires root
        if self.sessions[self.active_tty].uid != UID_ROOT {
            self.tty.write_line("podctl: permission denied (must be root)");
            return;
        }

        match args[0] {
            "create" => {
                let name = match args.get(1) {
                    Some(&n) => n,
                    None => {
                        self.tty.write_line("podctl create: missing name");
                        return;
                    }
                };
                match self.container_mgr.create_container(String::from(name)) {
                    Ok(id) => {
                        // Bootstrap cinitd with isolated VFS
                        let mut config = OciConfig::default_shell();
                        config.hostname = String::from(name);
                        let cinitd = Cinitd::new(config);
                        self.container_envs.insert(id, cinitd);
                        self.tty.write_line(&format!("pod created: id={} name={}", id, name));
                    }
                    Err(e) => self.tty.write_line(&format!("podctl create: {:?}", e)),
                }
            }
            "ls" | "list" => {
                let ids = self.container_mgr.list_containers();
                if ids.is_empty() {
                    self.tty.write_line("no containers");
                } else {
                    self.tty.write_line("ID  NAME            STATE       PID-BASE  PROCS");
                    for id in &ids {
                        if let Some(c) = self.container_mgr.get_container(*id) {
                            let state = match c.state {
                                ContainerState::Created => "created",
                                ContainerState::Running => "running",
                                ContainerState::Stopped => "stopped",
                            };
                            self.tty.write_line(&format!(
                                "{:<3} {:<15} {:<11} {:<9} {}",
                                c.id, c.name, state, c.pid_segment.base.0, c.process_count
                            ));
                        }
                    }
                }
            }
            "start" => {
                let id = match Self::parse_container_id(args.get(1)) {
                    Some(id) => id,
                    None => {
                        self.tty.write_line("podctl start: missing or invalid id");
                        return;
                    }
                };
                match self.container_mgr.start_container(id) {
                    Ok(()) => self.tty.write_line(&format!("pod {} started", id)),
                    Err(e) => self.tty.write_line(&format!("podctl start: {:?}", e)),
                }
            }
            "stop" => {
                let id = match Self::parse_container_id(args.get(1)) {
                    Some(id) => id,
                    None => {
                        self.tty.write_line("podctl stop: missing or invalid id");
                        return;
                    }
                };
                match self.container_mgr.stop_container(id) {
                    Ok(()) => self.tty.write_line(&format!("pod {} stopped", id)),
                    Err(e) => self.tty.write_line(&format!("podctl stop: {:?}", e)),
                }
            }
            "rm" | "remove" => {
                let id = match Self::parse_container_id(args.get(1)) {
                    Some(id) => id,
                    None => {
                        self.tty.write_line("podctl rm: missing or invalid id");
                        return;
                    }
                };
                match self.container_mgr.destroy_container(id) {
                    Ok(seg) => {
                        self.container_envs.remove(&id);
                        self.tty.write_line(&format!(
                            "pod {} destroyed (PID segment {} returned)",
                            id, seg.base.0
                        ));
                    }
                    Err(e) => self.tty.write_line(&format!("podctl rm: {:?}", e)),
                }
            }
            "inspect" => {
                let id = match Self::parse_container_id(args.get(1)) {
                    Some(id) => id,
                    None => {
                        self.tty.write_line("podctl inspect: missing or invalid id");
                        return;
                    }
                };
                match self.container_mgr.get_container(id) {
                    Some(c) => {
                        let state = match c.state {
                            ContainerState::Created => "created",
                            ContainerState::Running => "running",
                            ContainerState::Stopped => "stopped",
                        };
                        self.tty.write_line(&format!("  Id:        {}", c.id));
                        self.tty.write_line(&format!("  Name:      {}", c.name));
                        self.tty.write_line(&format!("  State:     {}", state));
                        self.tty.write_line(&format!("  PID base:  {}", c.pid_segment.base.0));
                        self.tty.write_line(&format!("  PID size:  {}", c.pid_segment.size));
                        self.tty.write_line(&format!("  Root PID:  {}", c.root_pid.0));
                        self.tty.write_line(&format!("  Processes: {}", c.process_count));
                        self.tty.write_line(&format!("  NS pid:    {}", c.namespace.pid));
                        self.tty.write_line(&format!("  NS ipc:    {}", c.namespace.ipc));
                        self.tty.write_line(&format!("  NS fs:     {}", c.namespace.fs));
                        self.tty.write_line(&format!("  NS net:    {}", c.namespace.net));
                        self.tty.write_line(&format!("  MPMC id:   {}", c.mpmc_router_id));
                    }
                    None => self.tty.write_line("podctl inspect: not found"),
                }
            }
            "exec" => {
                let id = match Self::parse_container_id(args.get(1)) {
                    Some(id) => id,
                    None => {
                        self.tty.write_line("podctl exec: missing or invalid id");
                        return;
                    }
                };
                if args.len() < 3 {
                    self.tty.write_line("podctl exec: missing command");
                    return;
                }

                // Check container is running
                match self.container_mgr.get_container(id) {
                    Some(c) if c.state != ContainerState::Running => {
                        self.tty.write_line("podctl exec: pod is not running");
                        return;
                    }
                    None => {
                        self.tty.write_line("podctl exec: not found");
                        return;
                    }
                    _ => {}
                }

                // Execute command against the container's isolated VFS
                let cinitd = match self.container_envs.get(&id) {
                    Some(c) => c,
                    None => {
                        self.tty.write_line("podctl exec: no environment for this pod");
                        return;
                    }
                };

                let sub_cmd = args[2];
                let sub_args = &args[3..];
                match sub_cmd {
                    "ls" => {
                        let path = sub_args.first().copied().unwrap_or("/");
                        match cinitd.vfs().readdir(path) {
                            Ok(entries) => {
                                for entry in &entries {
                                    if entry.is_dir {
                                        self.tty.write_str(&format!("{}/ ", entry.name));
                                    } else {
                                        self.tty.write_str(&format!("{} ", entry.name));
                                    }
                                }
                                self.tty.write_line("");
                            }
                            Err(e) => self.tty.write_line(&format!("ls: {:?}", e)),
                        }
                    }
                    "cat" => {
                        let path = match sub_args.first() {
                            Some(&p) => p,
                            None => {
                                self.tty.write_line("cat: missing file");
                                return;
                            }
                        };
                        match cinitd.vfs().read_file(path) {
                            Ok(data) => {
                                if let Ok(s) = core::str::from_utf8(&data) {
                                    self.tty.write_str(s);
                                    if !s.ends_with('\n') {
                                        self.tty.write_line("");
                                    }
                                } else {
                                    self.tty.write_line(&format!("cat: binary ({} bytes)", data.len()));
                                }
                            }
                            Err(e) => self.tty.write_line(&format!("cat: {:?}", e)),
                        }
                    }
                    "touch" => {
                        let path = match sub_args.first() {
                            Some(&p) => p,
                            None => {
                                self.tty.write_line("touch: missing file");
                                return;
                            }
                        };
                        if let Err(e) = cinitd.vfs().write_file(path, &[]) {
                            self.tty.write_line(&format!("touch: {:?}", e));
                        }
                    }
                    "mkdir" => {
                        let path = match sub_args.first() {
                            Some(&p) => p,
                            None => {
                                self.tty.write_line("mkdir: missing path");
                                return;
                            }
                        };
                        if let Err(e) = cinitd.vfs().mkdir(path) {
                            self.tty.write_line(&format!("mkdir: {:?}", e));
                        }
                    }
                    "write" => {
                        if sub_args.len() < 2 {
                            self.tty.write_line("write: usage: write <file> <text>");
                            return;
                        }
                        let path = sub_args[0];
                        let text: String = sub_args[1..].iter().enumerate().map(|(i, a)| {
                            if i > 0 { format!(" {}", a) } else { a.to_string() }
                        }).collect();
                        if let Err(e) = cinitd.vfs().write_file(path, text.as_bytes()) {
                            self.tty.write_line(&format!("write: {:?}", e));
                        }
                    }
                    "hostname" => {
                        match cinitd.vfs().read_file("/etc/hostname") {
                            Ok(data) => {
                                if let Ok(s) = core::str::from_utf8(&data) {
                                    self.tty.write_line(s);
                                }
                            }
                            Err(e) => self.tty.write_line(&format!("hostname: {:?}", e)),
                        }
                    }
                    _ => {
                        self.tty.write_line(&format!(
                            "podctl exec: unknown command '{}' (available: ls, cat, touch, mkdir, write, hostname)",
                            sub_cmd
                        ));
                    }
                }
            }
            _ => {
                self.tty.write_line(&format!("container: unknown subcommand '{}'", args[0]));
            }
        }
    }

    fn parse_container_id(arg: Option<&&str>) -> Option<ContainerId> {
        arg.and_then(|s| s.parse::<u64>().ok())
    }

    fn cmd_driver(&mut self, args: &[&str]) {
        if args.is_empty() {
            self.tty.write_line("driver: usage: driver <ls|devices|bind|unbind|info|probe> ...");
            return;
        }

        match args[0] {
            "ls" | "list" => {
                let drivers = self.driver_mgr.list_drivers();
                if drivers.is_empty() {
                    self.tty.write_line("no drivers loaded");
                } else {
                    self.tty.write_line("ID  NAME            ORIGIN    STATE       DEVICE  DESCRIPTION");
                    for (id, drv) in &drivers {
                        let origin = match drv.origin {
                            DriverOrigin::Native => "native",
                            DriverOrigin::Rump => "rump",
                            DriverOrigin::LinuxDde => "dde",
                        };
                        let state = match drv.state {
                            DrvState::Registered => "registered",
                            DrvState::Bound => "bound",
                            DrvState::Running => "running",
                            DrvState::Suspended => "suspended",
                            DrvState::Error => "error",
                            DrvState::Unloaded => "unloaded",
                        };
                        let dev = drv.bound_device
                            .map(|d| format!("{}", d))
                            .unwrap_or_else(|| "-".into());
                        self.tty.write_line(&format!(
                            "{:<3} {:<15} {:<9} {:<11} {:<7} {}",
                            id, drv.name, origin, state, dev, drv.description
                        ));
                    }
                }
            }
            "devices" | "dev" => {
                let devices = self.driver_mgr.list_devices();
                if devices.is_empty() {
                    self.tty.write_line("no devices discovered");
                } else {
                    self.tty.write_line("DEVID  BUS  PCI-ADDR     VENDOR:DEVICE  IRQ  NAME");
                    for dev in &devices {
                        let bus = match dev.bus_type {
                            super::compat::BusType::Pci => "PCI",
                            super::compat::BusType::Usb => "USB",
                            super::compat::BusType::Platform => "PLT",
                            super::compat::BusType::Virtual => "VIR",
                        };
                        let pci_addr = dev.pci_addr
                            .map(|a| format!("{:02x}:{:02x}.{}", a.bus, a.device, a.function))
                            .unwrap_or_else(|| "-".into());
                        let pci_id = dev.pci_id
                            .map(|p| format!("{:04x}:{:04x}", p.vendor, p.device))
                            .unwrap_or_else(|| "-".into());
                        let irq = dev.irq
                            .map(|i| format!("{}", i))
                            .unwrap_or_else(|| "-".into());
                        self.tty.write_line(&format!(
                            "{:<6} {:<4} {:<12} {:<14} {:<4} {}",
                            dev.device_id, bus, pci_addr, pci_id, irq, dev.name
                        ));
                    }
                }
            }
            "bind" => {
                if args.len() < 3 {
                    self.tty.write_line("driver bind: usage: driver bind <driver-id> <device-id>");
                    return;
                }
                let drv_id = match args[1].parse::<u64>() {
                    Ok(v) => v,
                    Err(_) => { self.tty.write_line("driver bind: invalid driver id"); return; }
                };
                let dev_id = match args[2].parse::<u32>() {
                    Ok(v) => v,
                    Err(_) => { self.tty.write_line("driver bind: invalid device id"); return; }
                };
                match self.driver_mgr.bind_driver(drv_id, dev_id) {
                    Ok(()) => {
                        // Auto-start after bind
                        let _ = self.driver_mgr.start_driver(drv_id);

                        // Initialize DDE environment for Linux drivers
                        if let Some(drv) = self.driver_mgr.get_driver(drv_id) {
                            if drv.origin == DriverOrigin::LinuxDde {
                                let env = crate::compat::dde::DdeEnvironment::new(drv.name.clone());
                                self.tty.write_line(&format!("  [DDE] initializing {} driver", drv.name));
                                self.dde_envs.insert(drv_id, env);
                            }
                        }

                        self.tty.write_line(&format!("driver {} bound to device {} (running)", drv_id, dev_id));
                    }
                    Err(e) => self.tty.write_line(&format!("driver bind: {:?}", e)),
                }
            }
            "unbind" => {
                let drv_id = match args.get(1).and_then(|s| s.parse::<u64>().ok()) {
                    Some(v) => v,
                    None => { self.tty.write_line("driver unbind: missing or invalid id"); return; }
                };
                // Stop first, then unbind
                let _ = self.driver_mgr.stop_driver(drv_id);

                // Cleanup DDE environment if exists
                if let Some(mut env) = self.dde_envs.remove(&drv_id) {
                    env.teardown();
                }

                match self.driver_mgr.unbind_driver(drv_id) {
                    Ok(()) => self.tty.write_line(&format!("driver {} unbound", drv_id)),
                    Err(e) => self.tty.write_line(&format!("driver unbind: {:?}", e)),
                }
            }
            "info" => {
                let drv_id = match args.get(1).and_then(|s| s.parse::<u64>().ok()) {
                    Some(v) => v,
                    None => { self.tty.write_line("driver info: missing or invalid id"); return; }
                };
                match self.driver_mgr.get_driver(drv_id) {
                    Some(drv) => {
                        let origin = match drv.origin {
                            DriverOrigin::Native => "native",
                            DriverOrigin::Rump => "rump (NetBSD)",
                            DriverOrigin::LinuxDde => "dde (Linux)",
                        };
                        self.tty.write_line(&format!("  Name:    {}", drv.name));
                        self.tty.write_line(&format!("  Version: {}", drv.version));
                        self.tty.write_line(&format!("  Origin:  {}", origin));
                        self.tty.write_line(&format!("  Bus:     {:?}", drv.bus_type));
                        self.tty.write_line(&format!("  State:   {:?}", drv.state));
                        self.tty.write_line(&format!("  Desc:    {}", drv.description));
                        if !drv.pci_ids.is_empty() {
                            self.tty.write_str("  PCI IDs: ");
                            for (i, pci) in drv.pci_ids.iter().enumerate() {
                                if i > 0 { self.tty.write_str(", "); }
                                self.tty.write_str(&format!("{:04x}:{:04x}", pci.vendor, pci.device));
                            }
                            self.tty.write_line("");
                        }
                        if let Some(dev) = drv.bound_device {
                            self.tty.write_line(&format!("  Device:  {}", dev));
                        }

                        // Show DDE environment stats if exists
                        if let Some(env) = self.dde_envs.get(&drv_id) {
                            self.tty.write_line("  DDE Runtime:");
                            self.tty.write_line(&format!("    kmalloc: {} allocs ({} bytes)",
                                env.kmalloc_count(), env.kmalloc_bytes()));
                            self.tty.write_line(&format!("    iomap:   {} mappings", env.iomap_count()));
                            self.tty.write_line(&format!("    DMA:     {} buffers", env.dma_alloc_count()));
                            self.tty.write_line(&format!("    IRQ:     {} handlers", env.irq_count()));
                        }
                    }
                    None => self.tty.write_line("driver info: not found"),
                }
            }
            "probe" => {
                // Auto-match drivers to devices
                let device_ids: Vec<u32> = self.driver_mgr.list_devices()
                    .iter().map(|d| d.device_id).collect();
                let mut matched = 0u32;
                for dev_id in device_ids {
                    if let Some(drv_id) = self.driver_mgr.find_driver_for_device(dev_id) {
                        if let Some(drv) = self.driver_mgr.get_driver(drv_id) {
                            let name = drv.name.clone();
                            let dev_name = self.driver_mgr.get_device(dev_id)
                                .map(|d| d.name.clone())
                                .unwrap_or_default();
                            if self.driver_mgr.bind_driver(drv_id, dev_id).is_ok() {
                                let _ = self.driver_mgr.start_driver(drv_id);

                                // Initialize DDE environment for Linux drivers
                                if let Some(drv) = self.driver_mgr.get_driver(drv_id) {
                                    if drv.origin == DriverOrigin::LinuxDde {
                                        let env = crate::compat::dde::DdeEnvironment::new(name.clone());
                                        self.dde_envs.insert(drv_id, env);
                                    }
                                }

                                self.tty.write_line(&format!(
                                    "  {} -> {} (bound & running)", dev_name, name
                                ));
                                matched += 1;
                            }
                        }
                    }
                }
                if matched == 0 {
                    self.tty.write_line("probe: no new driver-device matches found");
                } else {
                    self.tty.write_line(&format!("probe: {} driver(s) bound", matched));
                }
            }
            _ => {
                self.tty.write_line(&format!("driver: unknown subcommand '{}'", args[0]));
            }
        }
    }

    fn cmd_mount(&self) {
        for m in self.vfs.list_mounts() {
            self.tty.write_line(&format!(
                "{} on {} type {:?}",
                m.provider_name, m.path, m.mount_type
            ));
        }
    }

    // ── Phase 3: Ghost (Certificate Revocation) ─────────────────────

    fn cmd_ghost(&mut self, args: &[&str]) {
        if args.is_empty() {
            self.tty.write_line("ghost: usage: ghost <ls|status|sync|check> ...");
            return;
        }
        match args[0] {
            "ls" | "list" => {
                let revocations = self.ghost.list_revocations();
                if revocations.is_empty() {
                    self.tty.write_line("no cached revocations");
                } else {
                    self.tty.write_line("PUBKEY                            REASON              REVOKED-AT");
                    for r in &revocations {
                        let short_key = if r.pubkey_hex.len() > 16 {
                            &r.pubkey_hex[..16]
                        } else {
                            &r.pubkey_hex
                        };
                        self.tty.write_line(&format!(
                            "{:<33} {:<19} {}",
                            short_key, r.reason.as_str(), r.revoked_at
                        ));
                    }
                }
            }
            "status" => {
                self.tty.write_line(&format!("ghost.k: {} cached revocations", self.ghost.cache_count()));
                self.tty.write_line(&format!("  last sync: tick {}", self.ghost.last_sync_tick()));
                self.tty.write_line(&format!("  cloud url: {}", self.ghost.cloud_url()));
                self.tty.write_line(&format!("  tofu cache: {} entries", self.ghost.tofu().count()));
            }
            "sync" => {
                // Try HTTP sync from cloud first
                let mut http_ok = false;
                let cloud_url = self.ghost.cloud_url().to_string();
                if !cloud_url.is_empty() {
                    let repo_ip = self.get_repo_ip();
                    let repo_port = self.get_repo_port();
                    let repo_host = self.get_repo_host();
                    if let (Some(d), Some(s)) = (&mut self.net_device, &mut self.tcp_stack) {
                        if s.is_configured() {
                            self.tty.write_line("ghost: syncing from cloud...");
                            match s.http_get(d.as_mut(), repo_ip, repo_port, "/api/v1/revocations", &repo_host) {
                                Ok((200, body)) => {
                                    match self.ghost.sync_from_http(&body) {
                                        Ok(count) => {
                                            self.tty.write_line(&format!("ghost: {} revocations from cloud", count));
                                            http_ok = true;
                                        }
                                        Err(e) => self.tty.write_line(&format!("ghost: parse error: {}", e)),
                                    }
                                }
                                Ok((status, _)) => {
                                    self.tty.write_line(&format!("ghost: cloud returned HTTP {}", status));
                                }
                                Err(e) => {
                                    self.tty.write_line(&format!("ghost: network error: {}", e));
                                }
                            }
                        }
                    }
                }
                if !http_ok {
                    // Fallback to registry sync
                    self.ghost.sync_from_registry(&self.registry);
                }
                self.tty.write_line(&format!("synced: {} revocations cached", self.ghost.cache_count()));
            }
            "check" => {
                if let Some(&pkg) = args.get(1) {
                    let hash = [0u8; 32]; // Placeholder — real impl would hash the binary
                    let result = self.ghost.check_package(pkg, &hash);
                    match result {
                        crate::services::ghost::PackageCheckResult::Trusted(level) => {
                            self.tty.write_line(&format!("{}: trusted ({:?})", pkg, level));
                        }
                        crate::services::ghost::PackageCheckResult::SignerRevoked => {
                            self.tty.write_line(&format!("{}: SIGNER REVOKED", pkg));
                        }
                        crate::services::ghost::PackageCheckResult::Tampered => {
                            self.tty.write_line(&format!("{}: TAMPERED (hash mismatch)", pkg));
                        }
                        crate::services::ghost::PackageCheckResult::Rejected => {
                            self.tty.write_line(&format!("{}: REJECTED", pkg));
                        }
                        crate::services::ghost::PackageCheckResult::Unknown => {
                            self.tty.write_line(&format!("{}: unknown (not in TOFU cache)", pkg));
                        }
                    }
                } else {
                    self.tty.write_line("ghost check: missing package name");
                }
            }
            _ => self.tty.write_line(&format!("ghost: unknown subcommand '{}'", args[0])),
        }
    }

    fn cmd_sshd(&mut self) {
        self.tty.write_line(&format!("sshd: listening on port {}", self.sshd.config().port));
        self.tty.write_line(&format!("  host fingerprint: {}", self.sshd.host_fingerprint()));
        self.tty.write_line(&format!("  active sessions:  {}", self.sshd.session_count()));
        self.tty.write_line(&format!("  protocol:         MSH-2.0 (Ed25519 + X25519 + BLAKE3-XOF)"));
    }

    // ── Phase 3: Network ────────────────────────────────────────────

    fn cmd_net(&mut self, args: &[&str]) {
        if args.is_empty() {
            self.tty.write_line("net: usage: net <status|sockets|listen|connect|send|recv> ...");
            return;
        }
        match args[0] {
            "status" => {
                self.tty.write_line("netstack: 1 provider (loopback)");
                self.tty.write_line(&format!("  active sockets: {}", self.loopback.active_socket_count()));
                self.tty.write_line(&format!("  listeners: {}", self.loopback.listener_count()));
            }
            "sockets" => {
                let sockets = self.loopback.list_sockets();
                if sockets.is_empty() {
                    self.tty.write_line("no active sockets");
                } else {
                    self.tty.write_line("HANDLE  PROTO  PORT   STATE       REMOTE");
                    for s in &sockets {
                        let proto = match s.protocol {
                            Protocol::Tcp => "TCP",
                            Protocol::Udp => "UDP",
                            Protocol::Icmp => "ICMP",
                        };
                        let port = s.local_port.map(|p| format!("{}", p)).unwrap_or_else(|| "-".into());
                        let state = match s.state {
                            crate::providers::loopback_net::SocketState::Unbound => "unbound",
                            crate::providers::loopback_net::SocketState::Bound => "bound",
                            crate::providers::loopback_net::SocketState::Listening => "LISTEN",
                            crate::providers::loopback_net::SocketState::Connected => "ESTABLISHED",
                            crate::providers::loopback_net::SocketState::Closed => "closed",
                        };
                        let remote = s.remote_handle.map(|h| format!("{}", h)).unwrap_or_else(|| "-".into());
                        self.tty.write_line(&format!(
                            "{:<7} {:<6} {:<6} {:<11} {}",
                            s.handle, proto, port, state, remote
                        ));
                    }
                }
            }
            "listen" => {
                if let Some(&port_str) = args.get(1) {
                    if let Ok(port) = port_str.parse::<u16>() {
                        match self.loopback.create_socket_mut(Protocol::Tcp) {
                            Ok(handle) => {
                                if self.loopback.bind_port(handle, port).is_ok() {
                                    if self.loopback.listen(handle).is_ok() {
                                        self.tty.write_line(&format!("listening on port {} (handle {})", port, handle));
                                    } else {
                                        self.tty.write_line("net listen: listen failed");
                                    }
                                } else {
                                    self.tty.write_line("net listen: bind failed (port in use?)");
                                }
                            }
                            Err(_) => self.tty.write_line("net listen: socket creation failed"),
                        }
                    } else {
                        self.tty.write_line("net listen: invalid port");
                    }
                } else {
                    self.tty.write_line("net listen: missing port");
                }
            }
            "connect" => {
                if let Some(&port_str) = args.get(1) {
                    if let Ok(port) = port_str.parse::<u16>() {
                        match self.loopback.create_socket_mut(Protocol::Tcp) {
                            Ok(handle) => {
                                if self.loopback.connect_to_port(handle, port).is_ok() {
                                    self.tty.write_line(&format!("connection queued to port {} (handle {})", port, handle));
                                    self.tty.write_line("  use 'net accept' on the listener to complete connection");
                                } else {
                                    self.tty.write_line("net connect: failed (no listener on port?)");
                                }
                            }
                            Err(_) => self.tty.write_line("net connect: socket creation failed"),
                        }
                    } else {
                        self.tty.write_line("net connect: invalid port");
                    }
                } else {
                    self.tty.write_line("net connect: missing port");
                }
            }
            "accept" => {
                if let Some(&handle_str) = args.get(1) {
                    if let Ok(handle) = handle_str.parse::<u64>() {
                        match self.loopback.accept(handle) {
                            Ok(server_handle) => {
                                self.tty.write_line(&format!("accepted connection (server handle {})", server_handle));
                            }
                            Err(_) => self.tty.write_line("net accept: no pending connections"),
                        }
                    } else {
                        self.tty.write_line("net accept: invalid handle");
                    }
                } else {
                    self.tty.write_line("net accept: missing listener handle");
                }
            }
            "send" => {
                if args.len() < 3 {
                    self.tty.write_line("net send: usage: net send <handle> <data>");
                    return;
                }
                if let Ok(handle) = args[1].parse::<u64>() {
                    let data: String = args[2..].join(" ");
                    match self.loopback.send_data(handle, data.as_bytes()) {
                        Ok(n) => self.tty.write_line(&format!("sent {} bytes", n)),
                        Err(_) => self.tty.write_line("net send: failed (not connected?)"),
                    }
                } else {
                    self.tty.write_line("net send: invalid handle");
                }
            }
            "recv" => {
                if let Some(&handle_str) = args.get(1) {
                    if let Ok(handle) = handle_str.parse::<u64>() {
                        let mut buf = [0u8; 4096];
                        match self.loopback.recv_data(handle, &mut buf) {
                            Ok(0) => self.tty.write_line("(no data available)"),
                            Ok(n) => {
                                if let Ok(s) = core::str::from_utf8(&buf[..n]) {
                                    self.tty.write_line(s);
                                } else {
                                    self.tty.write_line(&format!("({} bytes binary data)", n));
                                }
                            }
                            Err(_) => self.tty.write_line("net recv: failed (not connected?)"),
                        }
                    } else {
                        self.tty.write_line("net recv: invalid handle");
                    }
                } else {
                    self.tty.write_line("net recv: missing handle");
                }
            }
            _ => self.tty.write_line(&format!("net: unknown subcommand '{}'", args[0])),
        }
    }

    // ── Phase 3: System Introspection ───────────────────────────────

    fn cmd_ps(&self) {
        self.tty.write_line("PID  SERVICE          STATE      RESTART  CRITICAL");
        for (i, unit) in self.dman.list().iter().enumerate() {
            self.tty.write_line(&format!(
                "{:<4} {:<16} {:<10} {:<8} {}",
                i, unit.name, unit.state.as_str(),
                unit.restart_count,
                if unit.critical { "yes" } else { "no" }
            ));
        }
    }

    fn cmd_service(&self, args: &[&str]) {
        if args.is_empty() {
            self.tty.write_line("service: usage: service <ls|info> <name>");
            return;
        }
        match args[0] {
            "ls" | "list" => {
                self.tty.write_line("SERVICE          STATE      ENABLED  CRITICAL");
                for unit in self.dman.list() {
                    self.tty.write_line(&format!(
                        "{:<16} {:<10} {:<8} {}",
                        unit.name, unit.state.as_str(),
                        if unit.enabled { "yes" } else { "no" },
                        if unit.critical { "yes" } else { "no" }
                    ));
                }
            }
            "info" => {
                if let Some(&name) = args.get(1) {
                    if let Some(unit) = self.dman.get(name) {
                        self.tty.write_line(&format!("  Name:        {}", unit.name));
                        self.tty.write_line(&format!("  Description: {}", unit.description));
                        self.tty.write_line(&format!("  State:       {}", unit.state.as_str()));
                        self.tty.write_line(&format!("  Type:        {:?}", unit.service_type));
                        self.tty.write_line(&format!("  Restart:     {:?}", unit.restart_policy));
                        self.tty.write_line(&format!("  Critical:    {}", unit.critical));
                        self.tty.write_line(&format!("  Enabled:     {}", unit.enabled));
                        self.tty.write_line(&format!("  Restarts:    {}", unit.restart_count));
                        if !unit.after.is_empty() {
                            let deps: Vec<&str> = unit.after.iter().map(|s| s.as_str()).collect();
                            self.tty.write_line(&format!("  After:       {}", deps.join(", ")));
                        }
                    } else {
                        self.tty.write_line(&format!("service: '{}' not found", name));
                    }
                } else {
                    self.tty.write_line("service info: missing service name");
                }
            }
            _ => self.tty.write_line(&format!("service: unknown subcommand '{}'", args[0])),
        }
    }

    fn cmd_uptime(&self) {
        self.tty.write_line(&format!("up {} ticks", self.tick));
    }

    fn cmd_free(&self) {
        self.tty.write_line("           total       used       free");
        self.tty.write_line("Mem:       256 MB      12 MB      244 MB");
        self.tty.write_line("Slab:      1024        128        896");
        self.tty.write_line("Buddy:     65536       256        65280");
    }

    fn cmd_lspci(&self) {
        let devices = self.driver_mgr.list_devices();
        if devices.is_empty() {
            self.tty.write_line("no PCI devices");
        } else {
            for dev in &devices {
                let pci_addr = dev.pci_addr
                    .map(|a| format!("{:02x}:{:02x}.{}", a.bus, a.device, a.function))
                    .unwrap_or_else(|| "-".into());
                let pci_id = dev.pci_id
                    .map(|p| format!("{:04x}:{:04x}", p.vendor, p.device))
                    .unwrap_or_else(|| "-".into());
                self.tty.write_line(&format!("{} {} {}", pci_addr, pci_id, dev.name));
            }
        }
    }

    fn cmd_dmesg(&self) {
        if self.boot_log.is_empty() {
            self.tty.write_line("(no boot log)");
        } else {
            for msg in &self.boot_log {
                self.tty.write_line(msg);
            }
        }
    }

    // ── Phase 3: Script Execution ───────────────────────────────────

    fn cmd_source(&mut self, args: &[&str]) {
        let path = match args.first() {
            Some(&p) => self.resolve_path(p),
            None => {
                self.tty.write_line("source: missing file operand");
                return;
            }
        };

        let data = match self.vfs.read_file(&path) {
            Ok(d) => d,
            Err(e) => {
                self.tty.write_line(&format!("source: {:?}", e));
                return;
            }
        };

        let text = match core::str::from_utf8(&data) {
            Ok(s) => String::from(s),
            Err(_) => {
                self.tty.write_line("source: not a text file");
                return;
            }
        };

        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let expanded = self.expand_vars(line);
            let expanded = expanded.trim();
            if expanded.contains('|') {
                self.execute_pipeline(expanded);
            } else {
                self.execute(expanded);
            }
        }
    }

    // ── Phase 3: Power Management ───────────────────────────────────

    /// Broadcast a message to all TTYs
    fn broadcast(&self, msg: &str) {
        // Write to all TTY buffers by temporarily switching active TTY
        let current = self.tty.active_tty();
        for i in 0..NUM_TTYS {
            if i != current {
                self.tty.switch_tty(i);
                self.tty.write_line("");
                self.tty.write_line(msg);
            }
        }
        // Switch back to current TTY
        self.tty.switch_tty(current);
        // Also write to current TTY
        self.tty.write_line(msg);
    }

    fn cmd_shutdown(&mut self) {
        self.broadcast("\x1b[1;31m*** SYSTEM SHUTDOWN ***\x1b[0m");
        self.tty.write_line("Stopping services...");
        // Stop all containers
        let ids = self.container_mgr.list_containers();
        for id in &ids {
            let _ = self.container_mgr.stop_container(*id);
        }
        // Stop all dman services
        let svc_names: Vec<String> = self.dman.list().iter().map(|s| s.name.clone()).collect();
        for name in &svc_names {
            let _ = self.dman.stop(name);
        }
        self.tty.write_line("  services stopped");
        self.tty.write_line("  ACPI S5 — power off");
        self.running = false;
        self.shutdown_requested = true;
        self.reboot_requested = false;
    }

    fn cmd_reboot(&mut self) {
        self.broadcast("\x1b[1;33m*** SYSTEM REBOOT ***\x1b[0m");
        self.tty.write_line("Stopping services...");
        let ids = self.container_mgr.list_containers();
        for id in &ids {
            let _ = self.container_mgr.stop_container(*id);
        }
        let svc_names: Vec<String> = self.dman.list().iter().map(|s| s.name.clone()).collect();
        for name in &svc_names {
            let _ = self.dman.stop(name);
        }
        self.tty.write_line("  ACPI reset");
        self.running = false;
        self.shutdown_requested = true;
        self.reboot_requested = true;
    }

    // ── Phase 4: Networking + System Info ─────────────────────────────

    fn cmd_dhcp(&mut self) {
        let (dev, stack) = match (&mut self.net_device, &mut self.tcp_stack) {
            (Some(d), Some(s)) => (d, s),
            _ => {
                self.tty.write_line("dhcp: no network device available");
                return;
            }
        };
        self.tty.write_line("DHCP: discovering...");
        match stack.run_dhcp(dev.as_mut(), 200) {
            Ok(addr) => {
                self.tty.write_str("DHCP: acquired ");
                self.tty.write_line(&addr);
                if let Some(gw) = stack.gateway() {
                    self.tty.write_line(&format!("  gateway: {}.{}.{}.{}",
                        gw.0[0], gw.0[1], gw.0[2], gw.0[3]));
                }
                if let Some(dns) = stack.dns() {
                    self.tty.write_line(&format!("  dns: {}.{}.{}.{}",
                        dns.0[0], dns.0[1], dns.0[2], dns.0[3]));
                }
            }
            Err(e) => {
                self.tty.write_str("DHCP failed: ");
                self.tty.write_line(&e);
            }
        }
    }

    fn cmd_ifconfig(&mut self) {
        // Loopback
        self.tty.write_line("lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST>");
        self.tty.write_line("     inet 127.0.0.1 netmask 255.0.0.0");
        self.tty.write_line("");

        // Real NIC
        if let Some(stack) = &self.tcp_stack {
            let mac = stack.mac();
            self.tty.write_line(&format!(
                "eth0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST>"));
            self.tty.write_line(&format!(
                "     ether {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]));
            if let Some(cidr) = stack.ip_addr() {
                let ip = cidr.address();
                self.tty.write_line(&format!(
                    "     inet {}.{}.{}.{}/{}",
                    ip.0[0], ip.0[1], ip.0[2], ip.0[3], cidr.prefix_len()));
            } else {
                self.tty.write_line("     inet (not configured — run dhcp)");
            }
        } else {
            self.tty.write_line("eth0: not available (no SNP device)");
        }
    }

    fn cmd_wget(&mut self, args: &[&str]) {
        if args.is_empty() {
            self.tty.write_line("usage: wget <ip> [port] [path]");
            self.tty.write_line("  example: wget 10.0.2.2 80 /index.html");
            return;
        }

        // Parse IP address
        let ip_str = args[0];
        let parts: Vec<&str> = ip_str.split('.').collect();
        if parts.len() != 4 {
            self.tty.write_line("wget: invalid IP address");
            return;
        }
        let ip: [u8; 4] = match (
            parts[0].parse::<u8>(), parts[1].parse::<u8>(),
            parts[2].parse::<u8>(), parts[3].parse::<u8>(),
        ) {
            (Ok(a), Ok(b), Ok(c), Ok(d)) => [a, b, c, d],
            _ => {
                self.tty.write_line("wget: invalid IP address");
                return;
            }
        };

        let port: u16 = if args.len() > 1 {
            args[1].parse().unwrap_or(80)
        } else { 80 };

        let path = if args.len() > 2 { args[2] } else { "/" };
        let host = ip_str;

        let (dev, stack) = match (&mut self.net_device, &mut self.tcp_stack) {
            (Some(d), Some(s)) => (d, s),
            _ => {
                self.tty.write_line("wget: no network device available");
                return;
            }
        };

        if !stack.is_configured() {
            self.tty.write_line("wget: network not configured (run dhcp first)");
            return;
        }

        self.tty.write_line(&format!("Connecting to {}:{}...", ip_str, port));
        match stack.http_get(dev.as_mut(), ip, port, path, host) {
            Ok((status, body)) => {
                self.tty.write_line(&format!("HTTP {} ({} bytes)", status, body.len()));
                if let Ok(text) = core::str::from_utf8(&body) {
                    // Print first 2048 chars
                    let display = if text.len() > 2048 { &text[..2048] } else { text };
                    for line in display.lines() {
                        self.tty.write_line(line);
                    }
                    if text.len() > 2048 {
                        self.tty.write_line("... (truncated)");
                    }
                } else {
                    self.tty.write_line(&format!("(binary data, {} bytes)", body.len()));
                }
            }
            Err(e) => {
                self.tty.write_str("wget: ");
                self.tty.write_line(&e);
            }
        }
    }

    fn cmd_ping(&mut self, args: &[&str]) {
        if args.is_empty() {
            self.tty.write_line("usage: ping <ip>");
            return;
        }
        // ICMP not implemented yet — show a helpful message
        if self.net_device.is_some() {
            if let Some(stack) = &self.tcp_stack {
                if stack.is_configured() {
                    self.tty.write_line(&format!("PING {} — ICMP not yet implemented", args[0]));
                    self.tty.write_line("  (use wget for TCP connectivity test)");
                    return;
                }
            }
            self.tty.write_line("ping: network not configured (run dhcp first)");
        } else {
            self.tty.write_line("ping: no network device available");
        }
    }

    fn cmd_nslookup(&mut self, args: &[&str]) {
        let hostname = match args.first() {
            Some(&h) => h,
            None => { self.tty.write_line("usage: nslookup <hostname>"); return; }
        };
        let (dev, stack) = match (&mut self.net_device, &mut self.tcp_stack) {
            (Some(d), Some(s)) => (d, s),
            _ => { self.tty.write_line("nslookup: no network device"); return; }
        };
        if !stack.is_configured() {
            self.tty.write_line("nslookup: network not configured (run dhcp first)");
            return;
        }
        self.tty.write_line(&format!("Server:  (system DNS)"));
        self.tty.write_line(&format!("Name:    {}", hostname));
        match stack.dns_resolve(dev.as_mut(), hostname) {
            Ok(ip) => self.tty.write_line(&format!("Address: {}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])),
            Err(e) => self.tty.write_line(&format!("** server can't find {}: {}", hostname, e)),
        }
    }

    fn cmd_cp(&self, args: &[&str]) {
        if args.len() < 2 { self.tty.write_line("usage: cp <src> <dst>"); return; }
        let src = self.resolve_path(args[0]);
        let dst = self.resolve_path(args[1]);
        match self.vfs.read_file(&src) {
            Ok(data) => if let Err(e) = self.vfs.write_file(&dst, &data) {
                self.tty.write_line(&format!("cp: {:?}", e));
            },
            Err(e) => self.tty.write_line(&format!("cp: {:?}", e)),
        }
    }

    fn cmd_mv(&self, args: &[&str]) {
        if args.len() < 2 { self.tty.write_line("usage: mv <src> <dst>"); return; }
        let src = self.resolve_path(args[0]);
        let dst = self.resolve_path(args[1]);
        match self.vfs.read_file(&src) {
            Ok(data) => {
                if let Err(e) = self.vfs.write_file(&dst, &data) {
                    self.tty.write_line(&format!("mv: {:?}", e));
                    return;
                }
                let _ = self.vfs.unlink(&src);
            }
            Err(e) => self.tty.write_line(&format!("mv: {:?}", e)),
        }
    }

    fn cmd_ln(&self, args: &[&str]) {
        if args.len() < 2 { self.tty.write_line("usage: ln [-s] <target> <link>"); return; }
        // ln -s is treated same as ln (no real symlinks in RamFs, just copy)
        let (target, link) = if args[0] == "-s" {
            if args.len() < 3 { self.tty.write_line("usage: ln -s <target> <link>"); return; }
            (args[1], args[2])
        } else {
            (args[0], args[1])
        };
        let src = self.resolve_path(target);
        let dst = self.resolve_path(link);
        match self.vfs.read_file(&src) {
            Ok(data) => if let Err(e) = self.vfs.write_file(&dst, &data) {
                self.tty.write_line(&format!("ln: {:?}", e));
            },
            Err(e) => self.tty.write_line(&format!("ln: {:?}", e)),
        }
    }

    fn cmd_vi(&mut self, args: &[&str]) {
        if args.is_empty() {
            self.tty.write_line("usage: vi <file>");
            return;
        }
        let path = self.resolve_path(args[0]);
        let mut lines: Vec<String> = match self.vfs.read_file(&path) {
            Ok(data) => {
                let text = core::str::from_utf8(&data).unwrap_or("");
                text.lines().map(|l| String::from(l)).collect()
            }
            Err(_) => Vec::new(),
        };
        if lines.is_empty() { lines.push(String::new()); }

        self.tty.write_line(&format!("\"{}\" {} lines", args[0], lines.len()));
        self.tty.write_line("commands: [n]p print, [n]i insert, [n]d delete, [n]c change, w save, q quit, wq save+quit");

        let mut dirty = false;
        loop {
            self.tty.write_str(":");
            let cmd = self.tty.read_line();
            let cmd = cmd.trim();
            if cmd.is_empty() { continue; }

            // Parse optional line number prefix
            let (num_str, op) = {
                let bytes = cmd.as_bytes();
                let mut i = 0;
                while i < bytes.len() && bytes[i].is_ascii_digit() { i += 1; }
                (&cmd[..i], &cmd[i..])
            };
            let line_num: Option<usize> = if num_str.is_empty() { None }
                else { num_str.parse::<usize>().ok() };

            match op {
                "q" => {
                    if dirty {
                        self.tty.write_line("unsaved changes (use q! to force, w to save)");
                    } else { break; }
                }
                "q!" => break,
                "w" => {
                    let content: String = lines.join("\n");
                    match self.vfs.write_file(&path, content.as_bytes()) {
                        Ok(()) => {
                            self.tty.write_line(&format!("\"{}\" {} lines written", args[0], lines.len()));
                            dirty = false;
                        }
                        Err(e) => self.tty.write_line(&format!("write error: {:?}", e)),
                    }
                }
                "wq" => {
                    let content: String = lines.join("\n");
                    match self.vfs.write_file(&path, content.as_bytes()) {
                        Ok(()) => {
                            self.tty.write_line(&format!("\"{}\" {} lines written", args[0], lines.len()));
                        }
                        Err(e) => self.tty.write_line(&format!("write error: {:?}", e)),
                    }
                    break;
                }
                "p" | "," | "%" => {
                    // Print lines
                    let (start, end) = if op == "%" || op == "," {
                        (0, lines.len())
                    } else if let Some(n) = line_num {
                        let idx = n.saturating_sub(1).min(lines.len().saturating_sub(1));
                        (idx, idx + 1)
                    } else {
                        (0, lines.len())
                    };
                    for i in start..end {
                        self.tty.write_line(&format!("{:>4}  {}", i + 1, lines[i]));
                    }
                }
                "i" => {
                    let idx = line_num.map(|n| n.saturating_sub(1)).unwrap_or(lines.len());
                    let idx = idx.min(lines.len());
                    self.tty.write_line("(enter text, '.' on a line by itself to finish)");
                    loop {
                        let text = self.tty.read_line();
                        if text.trim() == "." { break; }
                        lines.insert(idx.min(lines.len()), text);
                        dirty = true;
                    }
                }
                "d" => {
                    if let Some(n) = line_num {
                        let idx = n.saturating_sub(1);
                        if idx < lines.len() {
                            lines.remove(idx);
                            if lines.is_empty() { lines.push(String::new()); }
                            dirty = true;
                        } else {
                            self.tty.write_line("line out of range");
                        }
                    } else {
                        self.tty.write_line("usage: <n>d to delete line n");
                    }
                }
                "c" => {
                    if let Some(n) = line_num {
                        let idx = n.saturating_sub(1);
                        if idx < lines.len() {
                            self.tty.write_str(&format!("{}> ", n));
                            let text = self.tty.read_line();
                            lines[idx] = text;
                            dirty = true;
                        } else {
                            self.tty.write_line("line out of range");
                        }
                    } else {
                        self.tty.write_line("usage: <n>c to change line n");
                    }
                }
                "a" => {
                    self.tty.write_line("(enter text, '.' on a line by itself to finish)");
                    loop {
                        let text = self.tty.read_line();
                        if text.trim() == "." { break; }
                        lines.push(text);
                        dirty = true;
                    }
                }
                _ => self.tty.write_line("? (p=print i=insert d=delete c=change a=append w=save q=quit)"),
            }
        }
    }

    fn cmd_head(&self, args: &[&str]) {
        let mut n: usize = 10;
        let mut file = None;
        let mut i = 0;
        while i < args.len() {
            if args[i] == "-n" && i + 1 < args.len() {
                n = args[i + 1].parse().unwrap_or(10);
                i += 2;
            } else { file = Some(args[i]); i += 1; }
        }
        let path = match file {
            Some(f) => self.resolve_path(f),
            None => { self.tty.write_line("usage: head [-n N] <file>"); return; }
        };
        match self.vfs.read_file(&path) {
            Ok(data) => {
                let text = String::from_utf8_lossy(&data);
                for line in text.lines().take(n) { self.tty.write_line(line); }
            }
            Err(e) => self.tty.write_line(&format!("head: {:?}", e)),
        }
    }

    fn cmd_tail(&self, args: &[&str]) {
        let mut n: usize = 10;
        let mut file = None;
        let mut i = 0;
        while i < args.len() {
            if args[i] == "-n" && i + 1 < args.len() {
                n = args[i + 1].parse().unwrap_or(10);
                i += 2;
            } else { file = Some(args[i]); i += 1; }
        }
        let path = match file {
            Some(f) => self.resolve_path(f),
            None => { self.tty.write_line("usage: tail [-n N] <file>"); return; }
        };
        match self.vfs.read_file(&path) {
            Ok(data) => {
                let text = String::from_utf8_lossy(&data);
                let lines: Vec<&str> = text.lines().collect();
                let start = lines.len().saturating_sub(n);
                for line in &lines[start..] { self.tty.write_line(line); }
            }
            Err(e) => self.tty.write_line(&format!("tail: {:?}", e)),
        }
    }

    fn cmd_wc(&self, args: &[&str]) {
        let path = match args.first() {
            Some(&f) => self.resolve_path(f),
            None => { self.tty.write_line("usage: wc <file>"); return; }
        };
        match self.vfs.read_file(&path) {
            Ok(data) => {
                let text = String::from_utf8_lossy(&data);
                let lines = text.lines().count();
                let words = text.split_whitespace().count();
                self.tty.write_line(&format!("  {} {} {} {}", lines, words, data.len(), args[0]));
            }
            Err(e) => self.tty.write_line(&format!("wc: {:?}", e)),
        }
    }

    fn cmd_hostname(&self, args: &[&str]) {
        if let Some(&new_name) = args.first() {
            let _ = self.vfs.write_file("/etc/hostname", new_name.as_bytes());
        } else {
            match self.vfs.read_file("/etc/hostname") {
                Ok(data) => self.tty.write_line(core::str::from_utf8(&data).unwrap_or("mophere")),
                Err(_) => self.tty.write_line("mophere"),
            }
        }
    }

    fn cmd_which(&self, args: &[&str]) {
        let name = match args.first() {
            Some(&n) => n,
            None => { self.tty.write_line("usage: which <command>"); return; }
        };
        let builtins = [
            "help","exit","cd","pwd","ls","cat","mkdir","touch","rm","write","echo",
            "env","export","history","clear","stat","grep","mpkg","mount","uname",
            "whoami","id","su","sudo","chmod","chown","useradd","passwd","podctl",
            "tty","driver","ghost","net","ps","service","uptime","free","lspci",
            "dmesg","source","shutdown","reboot","dhcp","ifconfig","ip","wget","curl",
            "ping","nslookup","dig","host","neofetch","cp","mv","head","tail","wc",
            "hostname","date","which","true","false","basename","dirname","pherectl","syslogctl",
        ];
        if builtins.contains(&name) {
            self.tty.write_line(&format!("{}: shell built-in command", name));
            return;
        }
        // Check PATH
        let path_dirs = self.sessions[self.active_tty].env.get("PATH")
            .cloned().unwrap_or_else(|| String::from("/bin"));
        for dir in path_dirs.split(':') {
            let full = format!("{}/{}", dir, name);
            if self.vfs.stat(&full).is_ok() {
                self.tty.write_line(&full);
                return;
            }
        }
        self.tty.write_line(&format!("{} not found", name));
    }

    fn cmd_basename(&self, args: &[&str]) {
        if let Some(&p) = args.first() {
            let name = p.rsplit('/').next().unwrap_or(p);
            self.tty.write_line(name);
        }
    }

    fn cmd_dirname(&self, args: &[&str]) {
        if let Some(&p) = args.first() {
            if let Some(pos) = p.rfind('/') {
                if pos == 0 { self.tty.write_line("/"); }
                else { self.tty.write_line(&p[..pos]); }
            } else { self.tty.write_line("."); }
        }
    }

    fn cmd_neofetch(&mut self) {
        let mac_str = if let Some(stack) = &self.tcp_stack {
            let m = stack.mac();
            format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])
        } else {
            String::from("(none)")
        };
        let ip_str = if let Some(stack) = &self.tcp_stack {
            if let Some(cidr) = stack.ip_addr() {
                let ip = cidr.address();
                format!("{}.{}.{}.{}", ip.0[0], ip.0[1], ip.0[2], ip.0[3])
            } else {
                String::from("(not configured)")
            }
        } else {
            String::from("(no NIC)")
        };
        let hostname = self.vfs.read_file("/etc/hostname")
            .map(|b| String::from_utf8_lossy(&b).to_string())
            .unwrap_or_else(|_| String::from("mophere"));
        let user = &self.sessions[self.active_tty].username;
        let fb = &self.tty;
        let (w, h) = fb.resolution();
        let services = 10u32; // registered service count
        let containers = self.container_mgr.list_containers().len();

        // ASCII art logo + system info
        self.tty.write_line(&format!("{}@{}", user, hostname));
        self.tty.write_line("──────────────────────");
        self.tty.write_line("  ╔══════════╗");
        self.tty.write_line("  ║  MOPHERE ║        OS: Mophere OS 0.1.0");
        self.tty.write_line(&format!(
            "  ║  ██████  ║        Kernel: mophere-l0 (UEFI)"));
        self.tty.write_line(&format!(
            "  ║  ██  ██  ║        Shell: mosh 0.1.0"));
        self.tty.write_line(&format!(
            "  ║  ██████  ║        Resolution: {}x{}", w, h));
        self.tty.write_line(&format!(
            "  ║  ██  ██  ║        CPU: x86_64 (QEMU Q35)"));
        self.tty.write_line(&format!(
            "  ║  ██████  ║        Memory: 256 MiB"));
        self.tty.write_line(&format!(
            "  ╚══════════╝        NIC: {}", mac_str));
        self.tty.write_line(&format!(
            "                      IP: {}", ip_str));
        self.tty.write_line(&format!(
            "                      Services: {}", services));
        self.tty.write_line(&format!(
            "                      Containers: {}", containers));
        self.tty.write_line(&format!(
            "                      TTYs: 8 (active: tty{})", self.active_tty + 1));
    }

    // ── Phase 5: dman CLI (pherectl + syslogctl) ─────────────────────

    fn cmd_pherectl(&mut self, args: &[&str]) {
        if args.is_empty() {
            self.tty.write_line("pherectl: usage: pherectl <list|status|start|stop|restart|enable|disable> [service]");
            return;
        }
        match args[0] {
            "list" | "ls" => {
                self.tty.write_line("SERVICE          STATE      ENABLED  RESTART-POLICY  RESTARTS");
                for unit in self.dman.list() {
                    self.tty.write_line(&format!(
                        "{:<16} {:<10} {:<8} {:<15} {}",
                        unit.name, unit.state.as_str(),
                        if unit.enabled { "yes" } else { "no" },
                        match unit.restart_policy {
                            RestartPolicy::No => "no",
                            RestartPolicy::OnFailure => "on-failure",
                            RestartPolicy::Always => "always",
                        },
                        unit.restart_count,
                    ));
                }
            }
            "status" => {
                let name = match args.get(1) {
                    Some(n) => *n,
                    None => {
                        // Show summary
                        let total = self.dman.list().len();
                        let running = self.dman.list().iter()
                            .filter(|u| u.state == ServiceState::Running).count();
                        let failed = self.dman.list().iter()
                            .filter(|u| u.state == ServiceState::Failed).count();
                        self.tty.write_line(&format!(
                            "dman: {} services ({} running, {} failed, {} logs)",
                            total, running, failed, self.dman.log_count()
                        ));
                        return;
                    }
                };
                if let Some(unit) = self.dman.get(name) {
                    let active = if unit.state == ServiceState::Running { "active (running)" }
                        else { unit.state.as_str() };
                    self.tty.write_line(&format!("● {}", unit.name));
                    self.tty.write_line(&format!("     Loaded: {}", unit.description));
                    self.tty.write_line(&format!("     Active: {}", active));
                    self.tty.write_line(&format!("    Enabled: {}", if unit.enabled { "yes" } else { "no" }));
                    self.tty.write_line(&format!("   Critical: {}", if unit.critical { "yes" } else { "no" }));
                    self.tty.write_line(&format!("   Restarts: {}", unit.restart_count));
                    if !unit.after.is_empty() {
                        let deps: Vec<&str> = unit.after.iter().map(|s| s.as_str()).collect();
                        self.tty.write_line(&format!("      After: {}", deps.join(", ")));
                    }
                    // Show recent logs for this service
                    let logs = self.dman.get_logs(Some(name), 5);
                    if !logs.is_empty() {
                        self.tty.write_line("");
                        for entry in logs.iter().rev() {
                            self.tty.write_line(&format!(
                                "  [{}] {} {}: {}",
                                entry.tick, entry.level.as_str(), entry.service, entry.message
                            ));
                        }
                    }
                } else {
                    self.tty.write_line(&format!("pherectl: service '{}' not found", name));
                }
            }
            "start" => {
                if let Some(&name) = args.get(1) {
                    match self.dman.start(name) {
                        Ok(()) => self.tty.write_line(&format!("Started {}", name)),
                        Err(e) => self.tty.write_line(&format!("pherectl: {}", e)),
                    }
                } else {
                    self.tty.write_line("pherectl start: missing service name");
                }
            }
            "stop" => {
                if let Some(&name) = args.get(1) {
                    match self.dman.stop(name) {
                        Ok(()) => self.tty.write_line(&format!("Stopped {}", name)),
                        Err(e) => self.tty.write_line(&format!("pherectl: {}", e)),
                    }
                } else {
                    self.tty.write_line("pherectl stop: missing service name");
                }
            }
            "restart" => {
                if let Some(&name) = args.get(1) {
                    match self.dman.restart(name) {
                        Ok(()) => self.tty.write_line(&format!("Restarted {}", name)),
                        Err(e) => self.tty.write_line(&format!("pherectl: {}", e)),
                    }
                } else {
                    self.tty.write_line("pherectl restart: missing service name");
                }
            }
            "enable" => {
                if let Some(&name) = args.get(1) {
                    match self.dman.enable(name) {
                        Ok(()) => self.tty.write_line(&format!("Enabled {}", name)),
                        Err(e) => self.tty.write_line(&format!("pherectl: {}", e)),
                    }
                } else {
                    self.tty.write_line("pherectl enable: missing service name");
                }
            }
            "disable" => {
                if let Some(&name) = args.get(1) {
                    match self.dman.disable(name) {
                        Ok(()) => self.tty.write_line(&format!("Disabled {}", name)),
                        Err(e) => self.tty.write_line(&format!("pherectl: {}", e)),
                    }
                } else {
                    self.tty.write_line("pherectl disable: missing service name");
                }
            }
            _ => self.tty.write_line(&format!("pherectl: unknown command '{}'", args[0])),
        }
    }

    fn cmd_syslogctl(&self, args: &[&str]) {
        let mut service_filter: Option<&str> = None;
        let mut limit: usize = 50;

        // Parse flags: -u <service>, -n <count>
        let mut i = 0;
        while i < args.len() {
            match args[i] {
                "-u" | "--unit" => {
                    if let Some(&name) = args.get(i + 1) {
                        service_filter = Some(name);
                        i += 2;
                    } else {
                        self.tty.write_line("syslogctl: -u requires a service name");
                        return;
                    }
                }
                "-n" | "--lines" => {
                    if let Some(&n) = args.get(i + 1) {
                        limit = n.parse().unwrap_or(50);
                        i += 2;
                    } else {
                        self.tty.write_line("syslogctl: -n requires a number");
                        return;
                    }
                }
                "-f" | "--follow" => {
                    self.tty.write_line("syslogctl: --follow not supported (no async)");
                    return;
                }
                _ => {
                    // Treat bare arg as service filter
                    service_filter = Some(args[i]);
                    i += 1;
                }
            }
        }

        let logs = self.dman.get_logs(service_filter, limit);
        if logs.is_empty() {
            match service_filter {
                Some(name) => self.tty.write_line(&format!("-- No logs for {} --", name)),
                None => self.tty.write_line("-- No logs --"),
            }
            return;
        }

        // Print in chronological order (get_logs returns newest-first)
        for entry in logs.iter().rev() {
            self.tty.write_line(&format!(
                "[{:>6}] {} {}: {}",
                entry.tick, entry.level.as_str(), entry.service, entry.message
            ));
        }
        self.tty.write_line(&format!("-- {} entries shown --", logs.len()));
    }

    fn try_path_exec(&mut self, cmd: &str, args: &[&str]) -> bool {
        let path_val = match self.sessions[self.active_tty].env.get("PATH") {
            Some(p) => p.clone(),
            None => return false,
        };

        for dir in path_val.split(':') {
            let script_path = if dir.ends_with('/') {
                format!("{}{}", dir, cmd)
            } else {
                format!("{}/{}", dir, cmd)
            };

            for candidate in &[script_path.clone(), format!("{}.sh", script_path)] {
                if let Ok(data) = self.vfs.read_file(candidate) {
                    // ELF binary — run via Linux syscall compat layer
                    if data.len() >= 4 && data[0..4] == [0x7f, b'E', b'L', b'F'] {
                        return self.exec_linux_binary(candidate, &data, args);
                    }
                    if let Ok(text) = core::str::from_utf8(&data) {
                        // #!builtin <handler> — dispatch to built-in handler
                        if text.starts_with("#!builtin ") {
                            let handler = text.lines().next().unwrap_or("")
                                .trim_start_matches("#!builtin ").trim();
                            return self.dispatch_builtin(handler, args);
                        }
                        // Otherwise execute as shell script
                        let text = String::from(text);
                        for line in text.lines() {
                            let line = line.trim();
                            if line.is_empty() || line.starts_with('#') { continue; }
                            let expanded = self.expand_vars(line);
                            let expanded = expanded.trim();
                            if expanded.contains('|') {
                                self.execute_pipeline(expanded);
                            } else {
                                self.execute(expanded);
                            }
                        }
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Execute a Linux ELF binary via the syscall compat layer.
    fn exec_linux_binary(&mut self, path: &str, data: &[u8], args: &[&str]) -> bool {
        use crate::linux::{LinuxContext, FdTable, set_context, linux_syscall_dispatch,
                           linux_trampoline};
        use core::sync::atomic::AtomicBool;

        let t0 = self.tick;

        // Read raw entry point from ELF header for debugging
        let _raw_entry = if data.len() >= 32 {
            u64::from_le_bytes([
                data[24], data[25], data[26], data[27],
                data[28], data[29], data[30], data[31],
            ]) as usize
        } else { 0 };

        // Allocate memory: code (8 MiB + 4 KiB for alignment) - uninitialized for speed
        let mut code_mem = Vec::<u8>::with_capacity(8 * 1024 * 1024 + 4096);
        unsafe { code_mem.set_len(8 * 1024 * 1024 + 4096); }
        let raw_ptr = code_mem.as_ptr() as usize;
        let memory_base = (raw_ptr + 4095) & !4095;

        let image = match mophere_l0::linux_loader::load_linux_elf(data, memory_base) {
            Ok(img) => img,
            Err(e) => {
                self.tty.write_line(&format!("{}: {}", path, e));
                return true;
            }
        };
        let t1 = self.tick;

        let mut stack_mem = Vec::<u8>::with_capacity(65536);
        stack_mem.resize(65536, 0);
        let stack_top = stack_mem.as_ptr() as usize + stack_mem.len();

        let mut mmap_mem = Vec::<u8>::with_capacity(16 * 1024 * 1024);
        mmap_mem.resize(16 * 1024 * 1024, 0);
        let mmap_base = mmap_mem.as_ptr() as usize;

        // Build argv and envp
        let argv_bytes: Vec<&[u8]> = core::iter::once(path.as_bytes())
            .chain(args.iter().map(|a| a.as_bytes()))
            .collect();
        let session = &self.sessions[self.active_tty];
        let env_strings: Vec<String> = session.env.iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect();
        let envp_bytes: Vec<&[u8]> = env_strings.iter()
            .map(|s| s.as_bytes()).collect();

        let rsp = unsafe {
            mophere_l0::linux_loader::build_stack(
                stack_top, &image, &argv_bytes, &envp_bytes,
            )
        };

        // Create LinuxContext
        let mut ctx = LinuxContext {
            vfs: &mut self.vfs as *mut _,
            tty: &self.tty as *const _ as *mut _,
            fd_table: FdTable::new(),
            brk_base: image.brk_base,
            brk_current: image.brk_base,
            cwd: session.cwd.clone(),
            exit_code: 0,
            exited: AtomicBool::new(false),
            mmap_next: mmap_base,
            uid: session.uid,
            gid: session.gid,
            pid: 1000,
            return_rsp: 0,
        };

        // Register syscall handler and context
        set_context(&mut ctx);
        mophere_l0::cpu::set_syscall_handler(linux_syscall_dispatch);

        // Switch to ring3 page tables, jump to entry, then restore
        let exit_code = unsafe {
            let old_cr3 = mophere_l0::paging::switch_to_ring3_pages();
            let code = linux_trampoline(rsp as u64, image.elf.entry_point as u64,
                                        &mut ctx.return_rsp as *mut u64);
            mophere_l0::paging::restore_pages(old_cr3);
            code
        };
        let t2 = self.tick;

        // Keep allocations alive until binary exits
        drop(mmap_mem);
        drop(stack_mem);
        drop(code_mem);

        if exit_code != 0 {
            self.tty.write_line(&format!("{}: exited with code {}", path, exit_code));
        }
        true
    }

    /// Dispatch a #!builtin handler by name
    fn dispatch_builtin(&mut self, handler: &str, args: &[&str]) -> bool {
        match handler {
            "vi" => { self.cmd_vi(args); true }
            "grep" => { self.cmd_grep(args); true }
            "head" => { self.cmd_head(args); true }
            "tail" => { self.cmd_tail(args); true }
            "wc" => { self.cmd_wc(args); true }
            "neofetch" => { self.cmd_neofetch(); true }
            "ping" => { self.cmd_ping(args); true }
            "nslookup" => { self.cmd_nslookup(args); true }
            "wget" => { self.cmd_wget(args); true }
            "hostname" => { self.cmd_hostname(args); true }
            "basename" => { self.cmd_basename(args); true }
            "dirname" => { self.cmd_dirname(args); true }
            _ => {
                self.tty.write_line(&format!("builtin '{}' not implemented", handler));
                true
            }
        }
    }

    /// Resolve a path relative to cwd
    fn resolve_path(&self, path: &str) -> String {
        if path.starts_with('/') {
            normalize_path(path)
        } else {
            let full = if self.sessions[self.active_tty].cwd.ends_with('/') {
                format!("{}{}", self.sessions[self.active_tty].cwd, path)
            } else {
                format!("{}/{}", self.sessions[self.active_tty].cwd, path)
            };
            normalize_path(&full)
        }
    }
}

/// Normalize path: resolve . and .. components
fn normalize_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();

    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }

    if parts.is_empty() {
        "/".into()
    } else {
        let mut result = String::new();
        for p in parts {
            result.push('/');
            result.push_str(p);
        }
        result
    }
}

// ── Redirection Types ─────────────────────────────────────────────────

#[derive(Debug)]
enum RedirMode {
    Overwrite,
    Append,
}

#[derive(Debug)]
struct Redirection {
    path: String,
    mode: RedirMode,
}

/// Parse output redirection from a command string.
/// Returns (command_without_redir, optional_redirection)
fn parse_redirection(input: &str) -> (&str, Option<Redirection>) {
    // Check for >> first (append)
    if let Some(pos) = input.find(">>") {
        let cmd = input[..pos].trim();
        let path = input[pos + 2..].trim();
        if !path.is_empty() {
            return (cmd, Some(Redirection {
                path: String::from(path),
                mode: RedirMode::Append,
            }));
        }
    }
    // Then check for > (overwrite)
    if let Some(pos) = input.find('>') {
        let cmd = input[..pos].trim();
        let path = input[pos + 1..].trim();
        if !path.is_empty() {
            return (cmd, Some(Redirection {
                path: String::from(path),
                mode: RedirMode::Overwrite,
            }));
        }
    }
    (input, None)
}

/// Helper for String::from_utf8_lossy in no_std context
fn string_from_utf8_lossy(bytes: &[u8]) -> String {
    match core::str::from_utf8(bytes) {
        Ok(s) => String::from(s),
        Err(_) => String::from("(binary)"),
    }
}
