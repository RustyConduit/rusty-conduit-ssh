//! Supervisor for the system `ssh -N -T -D` dynamic tunnel.
//!
//! [`SshSupervisor::spawn`] runs `ssh`, probes its SOCKS listener for readiness, publishes
//! [`TunnelState`] over a `watch` channel, and restarts the process with exponential backoff.
//! With `--no-reconnect` it instead cancels the application shutdown token when the tunnel
//! drops. Stdin and stderr are inherited by default so interactive SSH auth keeps working.
//! With an SSH password file nothing is interactive: [`crate::askpass`] answers `ssh`, whose
//! stderr is read here to notice a login that cannot work, which stops the application as well.

use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::BuildHasher;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{mpsc, Arc, OnceLock};
use std::time::{Duration, SystemTime};

use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::askpass::{self, Askpass, Login};
use crate::config::{Config, ConfigError, JumpPasswordFile, SshIpVersion};
use crate::logging::Logger;
use crate::net::TunnelState;

/// How long `ssh` gets to exit after `SIGTERM` before it is killed.
const TERMINATE_GRACE: Duration = Duration::from_secs(3);
const PROBE_INTERVAL: Duration = Duration::from_millis(100);
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);
/// With `-R`, the `-D` probe can pass before sshd has answered the remote bind request, so a
/// tunnel must stay up this long before a drop resets the reconnect backoff.
const REVERSE_STABLE_UPTIME: Duration = Duration::from_secs(5);
/// With `-R`, sshd can reject `tcpip-forward` just after the `-D` probe passes, so `ssh` must
/// stay alive this long before the tunnel is reported ready.
const REVERSE_READY_GRACE: Duration = Duration::from_secs(1);
/// Without `-R`, how long `ssh` must stay alive after the `-D` probe passes. If another local
/// SOCKS server took the port and answered the probe, `ssh` gets this long to fail its own bind.
const SOCKS_READY_GRACE: Duration = Duration::from_millis(150);
/// Reconnect waits are spread by this fraction either way, so many instances do not retry in
/// lockstep.
const RECONNECT_JITTER: f64 = 0.2;
/// How long to wait for the last stderr lines after `ssh` exited; a process it started may
/// still hold the pipe open.
const STDERR_DRAIN: Duration = Duration::from_secs(1);
/// How much of one stderr line of `ssh` is kept; the server chooses the length of its banner.
const MAX_STDERR_LINE: usize = 64 * 1024;
/// Why the tunnel stopped for good after a [`LoginWatch`] verdict. Retrying would only add failed
/// logins on the server.
const LOGIN_REFUSED: &str = "an SSH server refused the login after a password from a password \
                             file was sent; not retrying, to avoid an account lockout or IP ban";
const PROMPT_UNANSWERED: &str = "ssh asked for something the SSH password files cannot answer \
                                 (see above); not retrying, to avoid an account lockout or IP ban";

/// One `ssh -R` forward: `remote` is bound on the SSH target and connects back to `local`.
/// `SocketAddr` formatting brackets IPv6 as OpenSSH requires.
pub use rusty_conduit_engine::reverse::ReverseForward;

/// Settings for the supervised `ssh` process.
#[derive(Clone, PartialEq, Eq)]
pub struct SshTunnelConfig {
    pub ssh_bin: PathBuf,
    pub target: String,
    pub socks_bind: IpAddr,
    /// Local `-D` port (`0` = pick a free port for each attempt).
    pub socks_port: u16,
    pub ip_version: SshIpVersion,
    pub port: Option<u16>,
    pub identity: Option<PathBuf>,
    pub password_file: Option<PathBuf>,
    pub jump_password_files: Vec<JumpPasswordFile>,
    /// The [`check_ssh_setup`] result, which makes `ssh` log in with the password files.
    /// Without it, `ssh` asks for the passwords itself.
    pub askpass: Option<Askpass>,
    pub config_file: Option<PathBuf>,
    pub jump: Option<String>,
    pub server_alive_interval: Duration,
    pub server_alive_count_max: u32,
    pub no_reconnect: bool,
    pub reconnect_initial_delay: Duration,
    pub reconnect_max_delay: Duration,
    pub startup_timeout: Duration,
    /// Passed to `ssh` verbatim; may carry sensitive values, so never logged.
    pub extra_args: Vec<String>,
    /// Reverse forwards passed as `-R`; empty when the reverse proxy is disabled.
    pub reverse_forwards: Vec<ReverseForward>,
    /// Inherit stdin/stderr for interactive auth. When false both are discarded.
    pub inherit_stdio: bool,
}

impl fmt::Debug for SshTunnelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshTunnelConfig")
            .field("ssh_bin", &self.ssh_bin)
            .field("target", &self.target)
            .field("socks_bind", &self.socks_bind)
            .field("socks_port", &self.socks_port)
            .field("ip_version", &self.ip_version)
            .field("port", &self.port)
            .field("identity", &self.identity)
            .field("password_file", &self.password_file)
            .field("jump_password_files", &self.jump_password_files)
            .field("askpass", &self.askpass)
            .field("config_file", &self.config_file)
            .field("jump", &self.jump)
            .field("server_alive_interval", &self.server_alive_interval)
            .field("server_alive_count_max", &self.server_alive_count_max)
            .field("no_reconnect", &self.no_reconnect)
            .field("reconnect_initial_delay", &self.reconnect_initial_delay)
            .field("reconnect_max_delay", &self.reconnect_max_delay)
            .field("startup_timeout", &self.startup_timeout)
            .field(
                "extra_args",
                &format_args!("<{} redacted>", self.extra_args.len()),
            )
            .field("reverse_forwards", &self.reverse_forwards)
            .field("inherit_stdio", &self.inherit_stdio)
            .finish()
    }
}

impl SshTunnelConfig {
    /// Build tunnel settings from the merged configuration.
    pub fn from_config(cfg: &Config) -> Result<Self, ConfigError> {
        let target = cfg
            .ssh_target
            .clone()
            .ok_or(ConfigError::MissingSshTarget)?;
        if target.trim().is_empty() {
            return Err(ConfigError::EmptySshTarget);
        }
        Ok(Self {
            ssh_bin: cfg.ssh_bin.clone(),
            target,
            socks_bind: cfg.ssh_socks_bind,
            socks_port: cfg.ssh_socks_port,
            ip_version: cfg.ssh_ip_version,
            port: cfg.ssh_port,
            identity: cfg.ssh_identity.clone(),
            password_file: cfg.ssh_password_file.clone(),
            jump_password_files: cfg.ssh_jump_password_files.clone(),
            askpass: None,
            config_file: cfg.ssh_config.clone(),
            jump: cfg.ssh_jump.clone(),
            server_alive_interval: cfg.ssh_server_alive_interval,
            server_alive_count_max: cfg.ssh_server_alive_count_max,
            no_reconnect: cfg.no_reconnect,
            reconnect_initial_delay: cfg.reconnect_initial_delay,
            reconnect_max_delay: cfg.reconnect_max_delay,
            startup_timeout: cfg.ssh_startup_timeout,
            extra_args: cfg.ssh_extra_args.clone(),
            reverse_forwards: Vec::new(),
            inherit_stdio: true,
        })
    }
}

/// Errors reported while waiting for the tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SshError {
    #[error("SSH tunnel not ready after {}", humantime::format_duration(*.0))]
    StartupTimeout(Duration),
    #[error("SSH tunnel stopped: {0}")]
    Stopped(String),
}

/// Ask the OS for a free TCP port on `ip`.
///
/// The port is released before returning, so `ssh` may lose a race for it. In that case
/// `ExitOnForwardFailure=yes` makes `ssh` exit and the next attempt picks a new port.
pub fn pick_loopback_port(ip: IpAddr) -> io::Result<u16> {
    Ok(TcpListener::bind((ip, 0))?.local_addr()?.port())
}

/// Build the `ssh` argument vector. `--` always precedes the target, so a target starting
/// with `-` can never be parsed as an option.
pub fn build_ssh_args(cfg: &SshTunnelConfig, socks_addr: SocketAddr) -> Vec<String> {
    let mut args: Vec<String> = vec!["-N".into(), "-T".into()];
    match cfg.ip_version {
        SshIpVersion::V4 => args.push("-4".into()),
        SshIpVersion::V6 => args.push("-6".into()),
        SshIpVersion::Auto => {}
    }
    args.extend([
        "-D".to_owned(),
        socks_addr.to_string(),
        "-o".to_owned(),
        "ExitOnForwardFailure=yes".to_owned(),
        "-o".to_owned(),
        format!(
            "ServerAliveInterval={}",
            whole_seconds(cfg.server_alive_interval)
        ),
        "-o".to_owned(),
        format!("ServerAliveCountMax={}", cfg.server_alive_count_max),
    ]);
    if cfg.password_file.is_some() {
        // One try per login method and connection, and no `BatchMode yes` from the SSH config,
        // which would turn password login off.
        for option in ["NumberOfPasswordPrompts=1", "BatchMode=no"] {
            args.extend(["-o".to_owned(), option.to_owned()]);
        }
    }
    for forward in &cfg.reverse_forwards {
        args.extend(["-R".to_owned(), forward.spec()]);
    }
    if let Some(port) = cfg.port {
        args.extend(["-p".to_owned(), port.to_string()]);
    }
    if let Some(identity) = &cfg.identity {
        args.extend(["-i".to_owned(), identity.to_string_lossy().into_owned()]);
    }
    if let Some(config_file) = &cfg.config_file {
        args.extend(["-F".to_owned(), config_file.to_string_lossy().into_owned()]);
    }
    if let Some(jump) = &cfg.jump {
        args.extend(["-J".to_owned(), jump.clone()]);
    }
    args.extend(cfg.extra_args.iter().cloned());
    args.push("--".into());
    args.push(cfg.target.clone());
    args
}

/// How long `ssh -G` or `ssh -V` may take; a `Match exec` block in the SSH config can run
/// commands.
const SSH_CONFIG_CHECK_TIMEOUT: Duration = Duration::from_secs(10);

/// Offline checks of the `ssh` setup, run by `validate` and before the first `ssh` starts:
/// the program exists, the `-i` and `-F` files can be read, and `ssh -G` accepts the
/// configuration for the target. Nothing connects to the SSH server.
///
/// With password files, it also checks them and the OpenSSH version, and returns the value for [`SshTunnelConfig::askpass`].
pub fn check_ssh_setup(cfg: &SshTunnelConfig) -> Result<Option<Askpass>, String> {
    let program = find_program(&cfg.ssh_bin)?;
    if let Some(identity) = &cfg.identity {
        std::fs::File::open(identity)
            .map_err(|e| format!("cannot read --ssh-identity {}: {e}", identity.display()))?;
    }
    if let Some(config_file) = &cfg.config_file {
        std::fs::File::open(config_file)
            .map_err(|e| format!("cannot read --ssh-config {}: {e}", config_file.display()))?;
    }
    let jump_files = cfg.jump_password_files.iter().map(|j| &j.path);
    for path in cfg.password_file.iter().chain(jump_files) {
        askpass::check_password_file(path)?;
    }
    let target = check_ssh_config(&program, cfg)?;
    if cfg.password_file.is_none() && cfg.jump_password_files.is_empty() {
        return Ok(None);
    }
    check_askpass_support(&program)?;
    Ok(Some(Askpass {
        program: std::env::current_exe()
            .map_err(|e| format!("cannot find this program for the SSH password login: {e}"))?,
        logins: password_logins(&program, cfg, &target)?,
    }))
}

/// Which prompts each password file answers, given the `ssh -G` output for the target.
fn password_logins(
    program: &Path,
    cfg: &SshTunnelConfig,
    target: &str,
) -> Result<Vec<Login>, String> {
    let jumps = resolved_option(target, "proxyjump");
    if jumps.is_none() && resolved_option(target, "proxycommand").is_none() {
        if !cfg.jump_password_files.is_empty() {
            return Err(
                "--ssh-jump-password-file is set, but the SSH target has no jump \
                        host"
                    .into(),
            );
        }
        return Ok(cfg
            .password_file
            .iter()
            .map(|password_file| Login {
                name: None,
                password_file: password_file.clone(),
            })
            .collect());
    }

    // (what the user called it, the name in its prompts, its password file)
    let mut hosts = vec![(
        "the SSH target".to_owned(),
        prompt_name(target),
        cfg.password_file.as_ref(),
    )];
    for JumpPasswordFile { host, path } in &cfg.jump_password_files {
        let resolved = resolve_jump_host(program, cfg, host)?;
        if resolved_option(&resolved, "batchmode") == Some("yes") {
            return Err(format!(
                "the SSH configuration sets `BatchMode yes` for jump host {host}, which turns \
                 off its password login"
            ));
        }
        hosts.push((
            format!("jump host {host}"),
            prompt_name(&resolved),
            Some(path),
        ));
    }
    // Jump hosts without a file count too: their prompts must not match another host's. One
    // that is only written differently in the list above is not a second host.
    for host in jumps
        .unwrap_or_default()
        .split(',')
        .filter(|h| !h.is_empty())
    {
        let name = prompt_name(&resolve_jump_host(program, cfg, host)?);
        if !hosts[1..].iter().any(|(_, known, _)| *known == name) {
            hosts.push((format!("jump host {host}"), name, None));
        }
    }
    for (i, (a, name, file)) in hosts.iter().enumerate() {
        for (b, other, other_file) in &hosts[i + 1..] {
            let (Some(name), Some(other)) = (name, other) else {
                continue;
            };
            if file != other_file && name.eq_ignore_ascii_case(other) {
                return Err(format!(
                    "{a} and {b} are both {name} to ssh, so their password prompts cannot be \
                     told apart; give one of them a HostKeyAlias in the SSH config"
                ));
            }
        }
    }
    Ok(hosts
        .into_iter()
        .filter_map(|(_, name, file)| {
            Some(Login {
                name: Some(name?),
                password_file: file?.clone(),
            })
        })
        .collect())
}

/// The `ssh -G` output for a jump host written as for `ssh -J`.
fn resolve_jump_host(program: &Path, cfg: &SshTunnelConfig, spec: &str) -> Result<String, String> {
    let (user, host) = split_jump_host(spec);
    let mut command = std::process::Command::new(program);
    command.arg("-G");
    if let Some(config_file) = &cfg.config_file {
        command.arg("-F").arg(config_file);
    }
    if let Some(user) = user {
        command.args(["-l", user]);
    }
    command.args(["--", host]);
    resolved_ssh_config(command)
}

/// The user and host of `[ssh://][user@]host[:port]`, where an IPv6 host may be in brackets.
fn split_jump_host(spec: &str) -> (Option<&str>, &str) {
    let spec = spec.strip_prefix("ssh://").unwrap_or(spec);
    let (user, host) = match spec.rsplit_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, spec),
    };
    let host = match host.strip_prefix('[').and_then(|h| h.split_once(']')) {
        Some((ip, _)) => ip,
        None => match host.split_once(':') {
            Some((name, port)) if !port.contains(':') => name,
            _ => host,
        },
    };
    (user, host)
}

/// `SSH_ASKPASS_REQUIRE`, which makes `ssh` use the helper even in a terminal, came with
/// OpenSSH 8.4. A version that cannot be read is let through.
fn check_askpass_support(program: &Path) -> Result<(), String> {
    let mut command = std::process::Command::new(program);
    command.arg("-V");
    let (_, _, version) = run_ssh_check(command, "ssh -V")?;
    match openssh_version(&version) {
        Some(found) if found < (8, 4) => Err(format!(
            "SSH password files need OpenSSH 8.4 or newer, but {} is {}.{}",
            program.display(),
            found.0,
            found.1
        )),
        _ => Ok(()),
    }
}

/// The version in `OpenSSH_9.6p1 ...` or `OpenSSH_for_Windows_9.5p1 ...`.
fn openssh_version(text: &str) -> Option<(u32, u32)> {
    let rest = text.trim_start().strip_prefix("OpenSSH_")?;
    let rest = rest.strip_prefix("for_Windows_").unwrap_or(rest);
    let (major, rest) = rest.split_once('.')?;
    let minor = rest.split(|c: char| !c.is_ascii_digit()).next()?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// The value of `key` in `ssh -G` output; `none` counts as unset.
fn resolved_option<'a>(resolved: &'a str, key: &str) -> Option<&'a str> {
    resolved
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find(|(k, v)| *k == key && *v != "none")
        .map(|(_, v)| v.trim())
}

/// The `user@host` that `ssh` puts in its password prompts for a host, from its `ssh -G`
/// output; a `HostKeyAlias` replaces the host name there. `None` if the output has no host.
fn prompt_name(resolved: &str) -> Option<String> {
    let host = resolved_option(resolved, "hostkeyalias")
        .or_else(|| resolved_option(resolved, "hostname"))?;
    let user = resolved_option(resolved, "user")?;
    Some(format!("{user}@{host}"))
}

/// Resolve the `ssh` program the supervisor will run: a path is checked as is, and a bare
/// name is searched for on `PATH`.
fn find_program(bin: &Path) -> Result<PathBuf, String> {
    if bin.components().count() > 1 {
        return if is_executable(bin) {
            Ok(bin.to_path_buf())
        } else if bin.exists() {
            Err(format!("--ssh-bin {} is not executable", bin.display()))
        } else {
            Err(format!("--ssh-bin {} does not exist", bin.display()))
        };
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(bin);
        if is_executable(&candidate) {
            return Ok(candidate);
        }
        if cfg!(windows) && candidate.extension().is_none() {
            let exe = candidate.with_extension("exe");
            if is_executable(&exe) {
                return Ok(exe);
            }
        }
    }
    Err(format!(
        "`{}` was not found on PATH; install an OpenSSH client or set --ssh-bin",
        bin.display()
    ))
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Run `ssh -G` with the same arguments as the real launch. It evaluates the SSH config for
/// the target and exits without connecting. Returns the resolved options it prints.
fn check_ssh_config(program: &Path, cfg: &SshTunnelConfig) -> Result<String, String> {
    let placeholder = SocketAddr::new(cfg.socks_bind, 1);
    let mut command = std::process::Command::new(program);
    command.arg("-G").args(build_ssh_args(cfg, placeholder));
    resolved_ssh_config(command)
}

/// Run an `ssh -G` command and return what it prints, or its error.
fn resolved_ssh_config(command: std::process::Command) -> Result<String, String> {
    let (status, stdout, stderr) = run_ssh_check(command, "ssh -G")?;
    if status.success() {
        return Ok(stdout);
    }
    let detail = stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("; ");
    Err(if detail.is_empty() {
        format!("`ssh -G` rejected the SSH configuration ({status})")
    } else {
        format!("`ssh -G` rejected the SSH configuration: {detail}")
    })
}

/// Run an offline `ssh` command, called `name` in errors, within
/// [`SSH_CONFIG_CHECK_TIMEOUT`]. Returns its status, stdout, and stderr.
fn run_ssh_check(
    mut command: std::process::Command,
    name: &str,
) -> Result<(ExitStatus, String, String), String> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            let program = Path::new(command.get_program());
            format!("failed to start {}: {e}", program.display())
        })?;
    // Read while it runs, so a long output cannot fill a pipe and block it.
    let stdout = read_in_background(child.stdout.take());
    let stderr = read_in_background(child.stderr.take());
    let deadline = std::time::Instant::now() + SSH_CONFIG_CHECK_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "`{name}` did not finish within {}s while checking the SSH configuration",
                    SSH_CONFIG_CHECK_TIMEOUT.as_secs()
                ));
            }
            Err(e) => return Err(format!("`{name}` failed: {e}")),
        }
    };
    let text = |output: mpsc::Receiver<Vec<u8>>| {
        let bytes = output.recv_timeout(STDERR_DRAIN).unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    Ok((status, text(stdout), text(stderr)))
}

fn read_in_background(pipe: Option<impl io::Read + Send + 'static>) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut bytes);
        }
        let _ = tx.send(bytes);
    });
    rx
}

/// Round up, because `ssh` takes whole seconds and `0` would disable keepalives.
fn whole_seconds(d: Duration) -> u64 {
    d.as_secs() + u64::from(d.subsec_nanos() > 0)
}

fn next_delay(current: Duration, max: Duration) -> Duration {
    current.saturating_mul(2).min(max)
}

/// `delay` scaled by a random factor in `[1 - RECONNECT_JITTER, 1 + RECONNECT_JITTER]`. Each
/// `RandomState` is freshly keyed, which is random enough to de-synchronize retries.
fn jittered(delay: Duration) -> Duration {
    let hash = RandomState::new().hash_one(SystemTime::now());
    let frac = hash as f64 / u64::MAX as f64;
    delay.mul_f64(1.0 - RECONNECT_JITTER + 2.0 * RECONNECT_JITTER * frac)
}

/// Whether a drop after `uptime` should reset the backoff. A rejected `-R` bind exits `ssh`
/// just after the `-D` probe passes, and must not retry at the initial delay forever.
fn resets_backoff(cfg: &SshTunnelConfig, uptime: Duration) -> bool {
    cfg.reverse_forwards.is_empty() || uptime >= REVERSE_STABLE_UPTIME
}

/// Handle to a running supervisor.
#[derive(Debug)]
pub struct SshHandle {
    state: watch::Receiver<TunnelState>,
    stop: CancellationToken,
    task: JoinHandle<()>,
}

impl SshHandle {
    /// Wait until the tunnel is ready, returning its SOCKS address.
    ///
    /// Fails early if the supervisor stops (for example `--no-reconnect` after a failure).
    pub async fn wait_ready(&self, timeout: Duration) -> Result<SocketAddr, SshError> {
        let mut state = self.state.clone();
        let wait = async {
            loop {
                let current = state.borrow_and_update().clone();
                if let TunnelState::Ready(addr) = current {
                    return Ok(addr);
                }
                if state.changed().await.is_err() {
                    return match state.borrow().clone() {
                        TunnelState::Ready(addr) => Ok(addr),
                        TunnelState::Disconnected(reason) => Err(SshError::Stopped(reason)),
                        TunnelState::Connecting => {
                            Err(SshError::Stopped("supervisor exited".into()))
                        }
                    };
                }
            }
        };
        tokio::time::timeout(timeout, wait)
            .await
            .unwrap_or(Err(SshError::StartupTimeout(timeout)))
    }

    /// Whether the supervisor gave up because logging in with the password file cannot work.
    pub fn login_failed(&self) -> bool {
        matches!(
            &*self.state.borrow(),
            TunnelState::Disconnected(r) if r == LOGIN_REFUSED || r == PROMPT_UNANSWERED
        )
    }

    /// Stop the supervisor, terminate `ssh`, and wait for both to finish.
    ///
    /// This does not cancel the application token passed to [`SshSupervisor::spawn`].
    pub async fn shutdown(self) {
        self.stop.cancel();
        let _ = self.task.await;
    }
}

/// Spawns and supervises the `ssh` process.
#[derive(Debug, Clone, Copy)]
pub struct SshSupervisor;

impl SshSupervisor {
    /// Start supervising. Must be called within a Tokio runtime.
    ///
    /// Cancelling `shutdown` stops the tunnel. With `no_reconnect`, the supervisor cancels
    /// `shutdown` itself when the tunnel drops, which is how the application learns to exit. It
    /// does the same when the password login cannot work (see [`SshHandle::login_failed`]).
    pub fn spawn(
        cfg: SshTunnelConfig,
        logger: Logger,
        shutdown: CancellationToken,
    ) -> (SshHandle, watch::Receiver<TunnelState>) {
        let (tx, rx) = watch::channel(TunnelState::Connecting);
        let stop = shutdown.child_token();
        let task = tokio::spawn(supervise(cfg, logger, tx, stop.clone(), shutdown));
        let handle = SshHandle {
            state: rx.clone(),
            stop,
            task,
        };
        (handle, rx)
    }
}

enum Attempt {
    Stopped,
    LoginFailed(&'static str),
    Dropped { reason: String, was_ready: bool },
}

async fn supervise(
    cfg: SshTunnelConfig,
    logger: Logger,
    state: watch::Sender<TunnelState>,
    stop: CancellationToken,
    app_shutdown: CancellationToken,
) {
    let mut delay = cfg.reconnect_initial_delay;
    while !stop.is_cancelled() {
        state.send_replace(TunnelState::Connecting);
        let (reason, was_ready) = match run_attempt(&cfg, &logger, &state, &stop).await {
            Attempt::Stopped => break,
            Attempt::LoginFailed(reason) => {
                logger.error(format!("SSH tunnel down: {reason}"));
                state.send_replace(TunnelState::Disconnected(reason.into()));
                app_shutdown.cancel();
                return;
            }
            Attempt::Dropped { reason, was_ready } => (reason, was_ready),
        };
        state.send_replace(TunnelState::Disconnected(reason.clone()));

        if cfg.no_reconnect {
            logger.error(format!("SSH tunnel down, not reconnecting: {reason}"));
            app_shutdown.cancel();
            return;
        }
        if was_ready {
            delay = cfg.reconnect_initial_delay;
        }
        let wait = jittered(delay);
        logger.error(format!(
            "SSH tunnel down: {reason}; reconnecting in {}",
            humantime::format_duration(Duration::from_millis(wait.as_millis() as u64))
        ));
        tokio::select! {
            () = stop.cancelled() => break,
            () = tokio::time::sleep(wait) => {}
        }
        delay = next_delay(delay, cfg.reconnect_max_delay);
    }
    state.send_replace(TunnelState::Disconnected("shut down".into()));
}

async fn run_attempt(
    cfg: &SshTunnelConfig,
    logger: &Logger,
    state: &watch::Sender<TunnelState>,
    stop: &CancellationToken,
) -> Attempt {
    let dropped = |reason: String, was_ready| Attempt::Dropped { reason, was_ready };

    let port = if cfg.socks_port == 0 {
        match pick_loopback_port(cfg.socks_bind) {
            Ok(port) => port,
            Err(e) => return dropped(format!("cannot pick local SOCKS port: {e}"), false),
        }
    } else {
        cfg.socks_port
    };
    let addr = SocketAddr::new(cfg.socks_bind, port);

    let stdio = |inherit| {
        if inherit {
            Stdio::inherit()
        } else {
            Stdio::null()
        }
    };
    let mut command = Command::new(&cfg.ssh_bin);
    command
        .args(build_ssh_args(cfg, addr))
        .stdin(stdio(cfg.inherit_stdio))
        .stdout(Stdio::null())
        .stderr(stdio(cfg.inherit_stdio))
        .kill_on_drop(true);
    let mut nonce = String::new();
    if let Some(askpass) = &cfg.askpass {
        nonce = match askpass::new_nonce() {
            Ok(nonce) => nonce,
            Err(e) => return dropped(e, false),
        };
        askpass.apply(&mut command, &nonce);
        command.stderr(Stdio::piped());
    }
    crate::parent_death::guard(&mut command);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            return dropped(
                format!("failed to start {}: {e}", cfg.ssh_bin.display()),
                false,
            );
        }
    };

    // `Some` only with password files: stderr is not piped otherwise.
    let login = child
        .stderr
        .take()
        .map(|stderr| LoginWatch::start(stderr, cfg.inherit_stdio, &nonce));

    let deadline = Instant::now() + cfg.startup_timeout;
    tokio::select! {
        biased;
        () = stop.cancelled() => {
            terminate(&mut child).await;
            return Attempt::Stopped;
        }
        status = child.wait() => return failed_start(status, login).await,
        () = tokio::time::sleep_until(deadline) => {
            terminate(&mut child).await;
            return dropped(
                format!(
                    "SOCKS listener not ready within {}",
                    humantime::format_duration(cfg.startup_timeout)
                ),
                false,
            );
        }
        () = wait_for_socks(addr) => {}
    }

    // The probe can be answered by another local SOCKS server that took the port before
    // `ssh` bound it, and with `-R` it can pass before sshd rejects the remote bind. `ssh`
    // exits on its own in both cases, so only report ready while it is still running.
    let settle = if cfg.reverse_forwards.is_empty() {
        SOCKS_READY_GRACE
    } else {
        REVERSE_READY_GRACE
    };
    tokio::select! {
        biased;
        () = stop.cancelled() => {
            terminate(&mut child).await;
            return Attempt::Stopped;
        }
        status = child.wait() => return failed_start(status, login).await,
        () = tokio::time::sleep(settle) => {}
    }

    state.send_replace(TunnelState::Ready(addr));
    logger.info(format!("SSH tunnel ready on {addr}"));
    let ready_at = Instant::now();

    tokio::select! {
        biased;
        () = stop.cancelled() => {
            terminate(&mut child).await;
            Attempt::Stopped
        }
        status = child.wait() => {
            dropped(exit_reason(status), resets_backoff(cfg, ready_at.elapsed()))
        }
    }
}

/// Follows the stderr of an `ssh` that logs in with password files, passing it on to ours.
struct LoginWatch {
    /// Why logging in again would fail too.
    verdict: Arc<OnceLock<&'static str>>,
    pump: JoinHandle<()>,
}

impl LoginWatch {
    /// `nonce` is the one given to the askpass helper of this `ssh`. Lines without it, such as
    /// the server's banner, are never taken for the helper's.
    fn start(stderr: impl AsyncRead + Unpin + Send + 'static, forward: bool, nonce: &str) -> Self {
        let answered = askpass::answered_line(nonce);
        let unanswered = askpass::unanswered_line(nonce);
        let verdict = Arc::new(OnceLock::new());
        let seen = Arc::clone(&verdict);
        let pump = tokio::spawn(async move {
            let mut stderr = BufReader::new(stderr);
            let mut line = Vec::new();
            let mut password_sent = false;
            while matches!(read_stderr_line(&mut stderr, &mut line).await, Ok(true)) {
                let text = String::from_utf8_lossy(&line);
                match text.trim_end() {
                    message if message == answered => password_sent = true,
                    message if message == unanswered => {
                        let _ = seen.set(PROMPT_UNANSWERED);
                    }
                    message => {
                        // Only after a password was sent: a login refused before that is
                        // retried, as it is without a password file.
                        if password_sent && is_login_refusal(message) {
                            let _ = seen.set(LOGIN_REFUSED);
                        }
                        if forward {
                            let mut out = tokio::io::stderr();
                            let _ = out.write_all(&line).await;
                            let _ = out.flush().await;
                        }
                    }
                }
            }
        });
        Self { verdict, pump }
    }

    /// The verdict once `ssh` has exited without a tunnel.
    async fn verdict(self) -> Option<&'static str> {
        let _ = tokio::time::timeout(STDERR_DRAIN, self.pump).await;
        self.verdict.get().copied()
    }
}

/// Read the next line into `line`, replacing its content. Only the first [`MAX_STDERR_LINE`]
/// bytes are kept, line ending included; the rest of the line is dropped. `false` at the end.
async fn read_stderr_line(
    stderr: &mut (impl AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
) -> io::Result<bool> {
    line.clear();
    loop {
        let chunk = stderr.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(!line.is_empty());
        }
        let end = chunk.iter().position(|b| *b == b'\n');
        let used = end.map_or(chunk.len(), |at| at + 1);
        let room = MAX_STDERR_LINE - line.len();
        line.extend_from_slice(&chunk[..used.min(room)]);
        stderr.consume(used);
        if end.is_some() {
            if line.last() != Some(&b'\n') {
                line.truncate(MAX_STDERR_LINE - 1);
                line.push(b'\n');
            }
            return Ok(true);
        }
    }
}

/// The final messages of an `ssh` whose login failed: "user@host: Permission denied
/// (publickey,password)." or the server's "Too many authentication failures".
fn is_login_refusal(line: &str) -> bool {
    line.contains("Permission denied (") || line.contains("Too many authentication failures")
}

/// The result of an attempt whose `ssh` exited before the tunnel was ready.
async fn failed_start(status: io::Result<ExitStatus>, login: Option<LoginWatch>) -> Attempt {
    if let Some(login) = login {
        if let Some(reason) = login.verdict().await {
            return Attempt::LoginFailed(reason);
        }
    }
    Attempt::Dropped {
        reason: exit_reason(status),
        was_ready: false,
    }
}

fn exit_reason(status: io::Result<ExitStatus>) -> String {
    match status {
        Ok(status) => format!("ssh exited with {status}"),
        Err(e) => format!("failed to wait for ssh: {e}"),
    }
}

async fn wait_for_socks(addr: SocketAddr) {
    while !probe_socks5(addr).await {
        tokio::time::sleep(PROBE_INTERVAL).await;
    }
}

/// A plain TCP connect could be satisfied by an unrelated process, so require a SOCKS5
/// method-selection reply.
async fn probe_socks5(addr: SocketAddr) -> bool {
    let probe = async {
        let mut stream = TcpStream::connect(addr).await?;
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await?;
        Ok::<_, io::Error>(reply == [0x05, 0x00])
    };
    matches!(
        tokio::time::timeout(PROBE_TIMEOUT, probe).await,
        Ok(Ok(true))
    )
}

/// Stop `ssh`: `SIGTERM` first on Unix so it can restore the terminal, then kill.
async fn terminate(child: &mut Child) {
    if request_terminate(child)
        && tokio::time::timeout(TERMINATE_GRACE, child.wait())
            .await
            .is_ok()
    {
        return;
    }
    let _ = child.kill().await;
}

/// Send `SIGTERM`. The child has not been reaped while we hold it, so its PID cannot have
/// been reused.
#[cfg(unix)]
fn request_terminate(child: &Child) -> bool {
    let Some(pid) = child.id().and_then(|id| libc::pid_t::try_from(id).ok()) else {
        return false;
    };
    // `kill` treats 0 and negative values as process groups, or as every process.
    if pid <= 0 {
        return false;
    }
    // SAFETY: `kill` takes integer arguments and touches no memory.
    unsafe { libc::kill(pid, libc::SIGTERM) == 0 }
}

#[cfg(not(unix))]
fn request_terminate(_child: &Child) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn base_config() -> SshTunnelConfig {
        let cfg = Config {
            ssh_target: Some("user@host".into()),
            ..Config::default()
        };
        SshTunnelConfig::from_config(&cfg).unwrap()
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    #[test]
    fn from_config_requires_a_target() {
        assert!(matches!(
            SshTunnelConfig::from_config(&Config::default()),
            Err(ConfigError::MissingSshTarget)
        ));
        let blank = Config {
            ssh_target: Some("  ".into()),
            ..Config::default()
        };
        assert!(matches!(
            SshTunnelConfig::from_config(&blank),
            Err(ConfigError::EmptySshTarget)
        ));
    }

    #[test]
    fn from_config_copies_settings_and_inherits_stdio() {
        let cfg = Config {
            ssh_target: Some("h".into()),
            ssh_port: Some(2222),
            no_reconnect: true,
            ssh_extra_args: vec!["-v".into()],
            ..Config::default()
        };
        let t = SshTunnelConfig::from_config(&cfg).unwrap();
        assert_eq!(t.target, "h");
        assert_eq!(t.port, Some(2222));
        assert!(t.no_reconnect);
        assert_eq!(t.extra_args, ["-v"]);
        assert!(t.inherit_stdio);
    }

    #[test]
    fn debug_redacts_extra_args() {
        let mut cfg = base_config();
        cfg.extra_args = vec!["-oProxyCommand=secret".into()];
        let text = format!("{cfg:?}");
        assert!(!text.contains("secret"));
        assert!(text.contains("<1 redacted>"));
    }

    #[test]
    fn argv_defaults() {
        let mut cfg = base_config();
        cfg.ip_version = SshIpVersion::V4;
        assert_eq!(
            build_ssh_args(&cfg, addr(1081)),
            [
                "-N",
                "-T",
                "-4",
                "-D",
                "127.0.0.1:1081",
                "-o",
                "ExitOnForwardFailure=yes",
                "-o",
                "ServerAliveInterval=15",
                "-o",
                "ServerAliveCountMax=3",
                "--",
                "user@host",
            ]
        );
    }

    #[test]
    fn argv_with_all_options() {
        let mut cfg = base_config();
        cfg.ip_version = SshIpVersion::V6;
        cfg.port = Some(2222);
        cfg.identity = Some("/k/id".into());
        cfg.config_file = Some("/k/config".into());
        cfg.jump = Some("bastion".into());
        cfg.server_alive_interval = Duration::from_millis(1500);
        cfg.server_alive_count_max = 9;
        cfg.extra_args = vec!["-v".into(), "-C".into()];
        let bind = SocketAddr::new("::1".parse().unwrap(), 1081);
        assert_eq!(
            build_ssh_args(&cfg, bind),
            [
                "-N",
                "-T",
                "-6",
                "-D",
                "[::1]:1081",
                "-o",
                "ExitOnForwardFailure=yes",
                "-o",
                "ServerAliveInterval=2",
                "-o",
                "ServerAliveCountMax=9",
                "-p",
                "2222",
                "-i",
                "/k/id",
                "-F",
                "/k/config",
                "-J",
                "bastion",
                "-v",
                "-C",
                "--",
                "user@host",
            ]
        );
    }

    #[test]
    fn argv_with_a_password_file_allows_one_try_and_overrides_batch_mode() {
        let mut cfg = base_config();
        cfg.password_file = Some("/k/pw".into());
        cfg.extra_args = vec!["-oBatchMode=yes".into()];
        let args = build_ssh_args(&cfg, addr(1081));
        let at = |arg: &str| args.iter().position(|a| a == arg).unwrap();
        assert!(at("NumberOfPasswordPrompts=1") < at("-oBatchMode=yes"));
        assert!(at("BatchMode=no") < at("-oBatchMode=yes"));
        assert!(!args.iter().any(|a| a.contains("/k/pw")), "{args:?}");
    }

    #[test]
    fn openssh_versions_are_parsed() {
        for (text, version) in [
            ("OpenSSH_10.5p1, LibreSSL 3.3.6\n", Some((10, 5))),
            (
                "OpenSSH_8.4p1 Debian-5+deb11u3, OpenSSL 1.1.1w",
                Some((8, 4)),
            ),
            ("OpenSSH_for_Windows_8.1p1, LibreSSL 3.0.2", Some((8, 1))),
            ("Dropbear v2024.86", None),
            ("", None),
        ] {
            assert_eq!(openssh_version(text), version, "{text}");
        }
    }

    #[test]
    fn prompt_name_comes_from_ssh_g() {
        let resolved = "user alice\nhostname target.test\nproxyjump none\n";
        let name = |text: &str| prompt_name(text).unwrap();
        assert_eq!(name(resolved), "alice@target.test");
        assert_eq!(name(&format!("{resolved}hostkeyalias a\n")), "alice@a");
        assert_eq!(resolved_option(resolved, "proxyjump"), None);
        assert_eq!(prompt_name(""), None);
    }

    #[test]
    fn jump_hosts_are_split_like_ssh_j() {
        for (spec, user, host) in [
            ("jump", None, "jump"),
            ("bob@jump:2222", Some("bob"), "jump"),
            ("ssh://bob@jump:2222", Some("bob"), "jump"),
            ("bob@corp@jump", Some("bob@corp"), "jump"),
            ("bob@[2001:db8::1]:22", Some("bob"), "2001:db8::1"),
            ("2001:db8::1", None, "2001:db8::1"),
        ] {
            assert_eq!(split_jump_host(spec), (user, host), "{spec}");
        }
    }

    #[test]
    fn argv_auto_ip_version_has_no_family_flag() {
        let mut cfg = base_config();
        cfg.ip_version = SshIpVersion::Auto;
        let args = build_ssh_args(&cfg, addr(1081));
        assert!(!args.iter().any(|a| a == "-4" || a == "-6"));
    }

    #[test]
    fn argv_keeps_dash_target_after_separator() {
        let mut cfg = base_config();
        cfg.target = "-oProxyCommand=evil".into();
        let args = build_ssh_args(&cfg, addr(1081));
        assert_eq!(&args[args.len() - 2..], ["--", "-oProxyCommand=evil"]);
    }

    fn reverse(remote: &str, local: &str) -> ReverseForward {
        ReverseForward {
            remote: remote.parse().unwrap(),
            local: local.parse().unwrap(),
        }
    }

    fn reverse_specs(args: &[String]) -> Vec<&str> {
        args.windows(2)
            .filter(|w| w[0] == "-R")
            .map(|w| w[1].as_str())
            .collect()
    }

    #[test]
    fn argv_has_no_reverse_forward_by_default() {
        let args = build_ssh_args(&base_config(), addr(1081));
        assert!(!args.iter().any(|a| a == "-R"), "{args:?}");
    }

    #[test]
    fn argv_multiplexed_ipv4_reverse_forward() {
        let mut cfg = base_config();
        cfg.reverse_forwards = vec![reverse("127.0.0.1:8888", "127.0.0.1:54321")];
        let args = build_ssh_args(&cfg, addr(1081));
        assert_eq!(reverse_specs(&args), ["127.0.0.1:8888:127.0.0.1:54321"]);
        assert!(args.iter().any(|a| a == "ExitOnForwardFailure=yes"));
        let separator = args.iter().position(|a| a == "--").unwrap();
        let flag = args.iter().position(|a| a == "-R").unwrap();
        assert!(flag < separator, "{args:?}");
    }

    #[test]
    fn argv_separate_ipv6_reverse_forwards() {
        let mut cfg = base_config();
        cfg.reverse_forwards = vec![
            reverse("[::1]:8888", "127.0.0.1:54321"),
            reverse("[::1]:1081", "127.0.0.1:54322"),
        ];
        let args = build_ssh_args(&cfg, addr(1081));
        assert_eq!(
            reverse_specs(&args),
            ["[::1]:8888:127.0.0.1:54321", "[::1]:1081:127.0.0.1:54322"]
        );
    }

    #[test]
    fn backoff_reset_requires_stable_uptime_only_with_reverse() {
        let mut cfg = base_config();
        assert!(resets_backoff(&cfg, Duration::ZERO));
        cfg.reverse_forwards = vec![reverse("127.0.0.1:8888", "127.0.0.1:54321")];
        assert!(!resets_backoff(&cfg, Duration::from_millis(100)));
        assert!(resets_backoff(&cfg, REVERSE_STABLE_UPTIME));
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let max = Duration::from_secs(5);
        let mut d = Duration::from_secs(1);
        let mut seen = Vec::new();
        for _ in 0..5 {
            d = next_delay(d, max);
            seen.push(d.as_secs());
        }
        assert_eq!(seen, [2, 4, 5, 5, 5]);
    }

    #[test]
    fn jitter_stays_within_twenty_percent() {
        let base = Duration::from_secs(10);
        let waits: Vec<_> = (0..200).map(|_| jittered(base)).collect();
        assert!(waits
            .iter()
            .all(|w| (Duration::from_secs(8)..=Duration::from_secs(12)).contains(w)));
        assert!(waits.iter().any(|w| *w != waits[0]), "jitter never varied");
    }

    /// The [`LoginWatch`] verdict on everything `ssh` wrote to stderr.
    async fn login_verdict(stderr: impl Into<Vec<u8>>, nonce: &str) -> Option<&'static str> {
        let stderr = io::Cursor::new(stderr.into());
        LoginWatch::start(stderr, false, nonce).verdict().await
    }

    const REFUSED: &str = "user@host: Permission denied (password).";

    #[tokio::test]
    async fn login_watch_believes_the_helper() {
        let nonce = askpass::new_nonce().unwrap();
        let answered = askpass::answered_line(&nonce);
        let unanswered = askpass::unanswered_line(&nonce);
        for (stderr, verdict) in [
            (format!("{unanswered}\n"), Some(PROMPT_UNANSWERED)),
            (format!("{answered}\n{REFUSED}\r\n"), Some(LOGIN_REFUSED)),
            (format!("{answered}\n"), None),
            (format!("{REFUSED}\n{answered}\n"), None),
        ] {
            assert_eq!(
                login_verdict(stderr.clone(), &nonce).await,
                verdict,
                "{stderr}"
            );
        }
    }

    #[tokio::test]
    async fn login_watch_ignores_lines_faked_by_the_server() {
        let nonce = askpass::new_nonce().unwrap();
        let wrong = askpass::new_nonce().unwrap();
        for fake in ["", &wrong, &nonce[1..], &format!("x{nonce}")] {
            let unanswered = askpass::unanswered_line(fake);
            let answered = askpass::answered_line(fake);
            let stderr = format!("{unanswered}\n{answered}\n{REFUSED}\n");
            assert_eq!(login_verdict(stderr, &nonce).await, None, "{fake}");
        }
    }

    #[tokio::test]
    async fn stderr_lines_are_capped() {
        let max = MAX_STDERR_LINE;
        let mut input = Vec::new();
        // The longest line that fits, one byte more, and one far over the limit.
        for len in [max - 1, max, 5 * max] {
            input.resize(input.len() + len, b'x');
            input.push(b'\n');
        }
        input.extend_from_slice(b"\nnext\nno line ending");
        let mut stderr = BufReader::new(io::Cursor::new(input));
        let mut line = Vec::new();
        for _ in 0..3 {
            assert!(read_stderr_line(&mut stderr, &mut line).await.unwrap());
            assert_eq!(line.len(), max);
            assert!(line.ends_with(b"x\n"));
            assert!(line.capacity() <= 2 * max, "{}", line.capacity());
        }
        for expected in ["\n", "next\n", "no line ending"] {
            assert!(read_stderr_line(&mut stderr, &mut line).await.unwrap());
            assert_eq!(line, expected.as_bytes());
        }
        assert!(!read_stderr_line(&mut stderr, &mut line).await.unwrap());
    }

    #[tokio::test]
    async fn login_watch_survives_an_endless_line() {
        let nonce = askpass::new_nonce().unwrap();
        let banner = "x".repeat(5 * MAX_STDERR_LINE);
        let unanswered = askpass::unanswered_line(&nonce);
        let answered = askpass::answered_line(&nonce);
        assert_eq!(
            login_verdict(format!("{banner}\n{unanswered}\n"), &nonce).await,
            Some(PROMPT_UNANSWERED)
        );
        assert_eq!(
            login_verdict(
                format!("{banner}\n{answered}\n{banner}\n{REFUSED}\n"),
                &nonce
            )
            .await,
            Some(LOGIN_REFUSED)
        );
    }

    #[test]
    fn picks_a_bindable_port() {
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let port = pick_loopback_port(ip).unwrap();
        assert_ne!(port, 0);
        TcpListener::bind((ip, port)).unwrap();
    }

    #[cfg(unix)]
    mod process {
        use super::*;
        use crate::logging::LogLevel;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::path::Path;
        use std::sync::atomic::{AtomicU32, Ordering};
        use tokio::net::TcpListener as AsyncListener;

        const WAIT: Duration = Duration::from_secs(10);
        static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

        /// A fake `ssh` that records its PID, argv, and any `SIGTERM` it handles.
        struct MockSsh {
            dir: PathBuf,
        }

        impl MockSsh {
            fn new(term_handler: &str) -> Self {
                Self::with_body(term_handler, "while :; do sleep 0.05; done")
            }

            fn with_body(term_handler: &str, body: &str) -> Self {
                let dir = std::env::temp_dir().join(format!(
                    "rcs-mock-ssh-{}-{}",
                    std::process::id(),
                    NEXT_DIR.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir_all(&dir).unwrap();
                let d = dir.display();
                let script = format!(
                    "#!/bin/sh\n\
                     [ \"$1\" = \"--probe\" ] && exit 0\n\
                     trap '{term_handler}' TERM\n\
                     printf '%s\\n' \"$@\" > '{d}/args'\n\
                     echo \"$$\" >> '{d}/pids'\n\
                     {body}\n"
                );
                let bin = dir.join("ssh");
                fs::write(&bin, script).unwrap();
                fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
                let mock = Self { dir };
                mock.wait_until_executable();
                mock
            }

            fn graceful() -> Self {
                let probe = Self::new("");
                let d = probe.dir.display().to_string();
                let handler = format!("echo term >> \"{d}/terms\"; exit 0");
                let script = fs::read_to_string(probe.bin())
                    .unwrap()
                    .replace("trap '' TERM", &format!("trap '{handler}' TERM"));
                let replacement = probe.dir.join("ssh.new");
                fs::write(&replacement, script).unwrap();
                fs::set_permissions(&replacement, fs::Permissions::from_mode(0o755)).unwrap();
                fs::rename(&replacement, probe.bin()).unwrap();
                probe.wait_until_executable();
                probe
            }

            /// Another test's `fork` can briefly hold our write fd and cause `ETXTBSY`.
            fn wait_until_executable(&self) {
                for _ in 0..200 {
                    match std::process::Command::new(self.bin())
                        .arg("--probe")
                        .status()
                    {
                        Ok(_) => return,
                        Err(e) if e.raw_os_error() == Some(26) => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(e) => panic!("mock ssh cannot run: {e}"),
                    }
                }
                panic!("mock ssh stayed busy");
            }

            fn bin(&self) -> PathBuf {
                self.dir.join("ssh")
            }

            fn lines(&self, name: &str) -> Vec<String> {
                read_lines(&self.dir.join(name))
            }

            async fn wait_for_pids(&self, count: usize) -> Vec<String> {
                let deadline = Instant::now() + WAIT;
                loop {
                    let pids = self.lines("pids");
                    if pids.len() >= count {
                        return pids;
                    }
                    assert!(Instant::now() < deadline, "only {} ssh starts", pids.len());
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }

            fn config(&self, port: u16) -> SshTunnelConfig {
                let mut cfg = base_config();
                cfg.ssh_bin = self.bin();
                cfg.socks_port = port;
                cfg.inherit_stdio = false;
                cfg.reconnect_initial_delay = Duration::from_millis(20);
                cfg.reconnect_max_delay = Duration::from_millis(100);
                cfg.startup_timeout = WAIT;
                cfg
            }
        }

        impl Drop for MockSsh {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.dir);
            }
        }

        fn read_lines(path: &Path) -> Vec<String> {
            fs::read_to_string(path)
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect()
        }

        fn logger() -> Logger {
            Logger::with_writer(LogLevel::Quiet, Box::new(io::sink()))
        }

        fn kill_hard(pid: &str) {
            let status = std::process::Command::new("kill")
                .args(["-KILL", pid])
                .status()
                .unwrap();
            assert!(status.success());
        }

        fn is_alive(pid: &str) -> bool {
            std::process::Command::new("kill")
                .args(["-0", pid])
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        }

        /// In-process stand-in for the `ssh -D` listener.
        async fn socks_listener() -> (u16, JoinHandle<()>) {
            let listener = AsyncListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            (port, tokio::spawn(serve_greetings(listener)))
        }

        async fn serve_greetings(listener: AsyncListener) {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut greeting = [0u8; 3];
                    if sock.read_exact(&mut greeting).await.is_ok() {
                        let _ = sock.write_all(&[0x05, 0x00]).await;
                    }
                });
            }
        }

        #[tokio::test]
        async fn ready_only_after_socks_listener_answers() {
            let mock = MockSsh::graceful();
            let port = pick_loopback_port(IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();
            let (handle, rx) =
                SshSupervisor::spawn(mock.config(port), logger(), CancellationToken::new());
            mock.wait_for_pids(1).await;

            let short = Duration::from_millis(250);
            assert_eq!(
                handle.wait_ready(short).await,
                Err(SshError::StartupTimeout(short))
            );
            assert_eq!(*rx.borrow(), TunnelState::Connecting);

            let listener = AsyncListener::bind(addr(port)).await.unwrap();
            let server = tokio::spawn(serve_greetings(listener));
            assert_eq!(handle.wait_ready(WAIT).await, Ok(addr(port)));
            assert_eq!(*rx.borrow(), TunnelState::Ready(addr(port)));

            let args = mock.lines("args");
            assert_eq!(&args[args.len() - 2..], ["--", "user@host"]);
            handle.shutdown().await;
            server.abort();
        }

        #[tokio::test]
        async fn reverse_tunnel_that_exits_within_grace_is_never_ready() {
            // Stands in for sshd rejecting `tcpip-forward` after the `-D` probe passed.
            let mock = MockSsh::with_body("", "sleep 0.3; exit 255");
            let (port, server) = socks_listener().await;
            let mut cfg = mock.config(port);
            cfg.reverse_forwards = vec![ReverseForward {
                remote: addr(18080),
                local: addr(8080),
            }];
            let (handle, _rx) = SshSupervisor::spawn(cfg, logger(), CancellationToken::new());

            let window = Duration::from_millis(1500);
            assert_eq!(
                handle.wait_ready(window).await,
                Err(SshError::StartupTimeout(window))
            );
            assert!(mock.lines("pids").len() >= 2, "ssh was not restarted");
            handle.shutdown().await;
            server.abort();
        }

        #[tokio::test]
        async fn rogue_socks_server_on_the_port_is_never_ready() {
            // Stands in for `ssh` failing to bind `-D` just after the rogue server, which has
            // the port, passed the probe.
            let mock = MockSsh::with_body(
                "",
                "while [ ! -e \"${0%/*}/answered\" ]; do sleep 0.01; done; exit 255",
            );
            let rogue = AsyncListener::bind("127.0.0.1:0").await.unwrap();
            let cfg = mock.config(rogue.local_addr().unwrap().port());
            let (tx, rx) = watch::channel(TunnelState::Connecting);
            let (logger, stop) = (logger(), CancellationToken::new());
            let answer_one_probe = async {
                let (mut sock, _) = rogue.accept().await.unwrap();
                // So that the start of the script does not count against the settle time.
                mock.wait_for_pids(1).await;
                sock.read_exact(&mut [0u8; 3]).await.unwrap();
                sock.write_all(&[0x05, 0x00]).await.unwrap();
                fs::write(mock.dir.join("answered"), "").unwrap();
                sock
            };
            let (attempt, _sock) =
                tokio::join!(run_attempt(&cfg, &logger, &tx, &stop), answer_one_probe);

            match attempt {
                Attempt::Dropped { reason, was_ready } => {
                    assert!(reason.contains("ssh exited"), "{reason}");
                    assert!(!was_ready);
                }
                _ => panic!("the attempt did not end with the exit of ssh"),
            }
            assert!(!rx.has_changed().unwrap(), "published {:?}", *rx.borrow());
        }

        #[tokio::test]
        async fn non_socks_listener_is_not_ready() {
            let mock = MockSsh::graceful();
            let listener = AsyncListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    let _ = sock.write_all(b"SSH-2.0-nope\r\n").await;
                }
            });
            let (handle, _rx) =
                SshSupervisor::spawn(mock.config(port), logger(), CancellationToken::new());
            mock.wait_for_pids(1).await;
            assert!(matches!(
                handle.wait_ready(Duration::from_millis(300)).await,
                Err(SshError::StartupTimeout(_))
            ));
            handle.shutdown().await;
            server.abort();
        }

        #[tokio::test]
        async fn reconnects_after_forced_child_kill() {
            let mock = MockSsh::graceful();
            let (port, server) = socks_listener().await;
            let (handle, mut rx) =
                SshSupervisor::spawn(mock.config(port), logger(), CancellationToken::new());
            handle.wait_ready(WAIT).await.unwrap();
            let first = mock.wait_for_pids(1).await[0].clone();

            rx.borrow_and_update();
            kill_hard(&first);
            tokio::time::timeout(
                WAIT,
                rx.wait_for(|s| matches!(s, TunnelState::Disconnected(_))),
            )
            .await
            .unwrap()
            .unwrap();

            let pids = mock.wait_for_pids(2).await;
            assert_ne!(pids[0], pids[1]);
            assert_eq!(handle.wait_ready(WAIT).await, Ok(addr(port)));
            handle.shutdown().await;
            assert!(!is_alive(&pids[1]));
            server.abort();
        }

        #[tokio::test]
        async fn no_reconnect_cancels_app_token_and_stays_down() {
            let mock = MockSsh::graceful();
            let (port, server) = socks_listener().await;
            let mut cfg = mock.config(port);
            cfg.no_reconnect = true;
            let app = CancellationToken::new();
            let (handle, rx) = SshSupervisor::spawn(cfg, logger(), app.clone());
            handle.wait_ready(WAIT).await.unwrap();
            let pid = mock.wait_for_pids(1).await[0].clone();
            assert!(!app.is_cancelled());

            kill_hard(&pid);
            tokio::time::timeout(WAIT, app.cancelled()).await.unwrap();
            match rx.borrow().clone() {
                TunnelState::Disconnected(reason) => assert!(reason.contains("ssh exited")),
                other => panic!("unexpected state {other:?}"),
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert_eq!(mock.lines("pids").len(), 1);
            handle.shutdown().await;
            server.abort();
        }

        #[tokio::test]
        async fn no_reconnect_reports_spawn_failure() {
            let mock = MockSsh::graceful();
            let mut cfg = mock.config(1);
            cfg.ssh_bin = mock.dir.join("missing-ssh");
            cfg.no_reconnect = true;
            let app = CancellationToken::new();
            let (handle, _rx) = SshSupervisor::spawn(cfg, logger(), app.clone());
            match handle.wait_ready(WAIT).await {
                Err(SshError::Stopped(reason)) => assert!(reason.contains("failed to start")),
                other => panic!("unexpected result {other:?}"),
            }
            assert!(app.is_cancelled());
            handle.shutdown().await;
        }

        #[tokio::test]
        async fn startup_timeout_terminates_child() {
            let mock = MockSsh::graceful();
            let port = pick_loopback_port(IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();
            let mut cfg = mock.config(port);
            cfg.no_reconnect = true;
            cfg.startup_timeout = Duration::from_millis(400);
            let (handle, _rx) = SshSupervisor::spawn(cfg, logger(), CancellationToken::new());
            match handle.wait_ready(WAIT).await {
                Err(SshError::Stopped(reason)) => assert!(reason.contains("not ready")),
                other => panic!("unexpected result {other:?}"),
            }
            assert_eq!(mock.lines("terms").len(), 1);
            handle.shutdown().await;
        }

        #[tokio::test]
        async fn shutdown_sends_sigterm_and_reaps_child() {
            let mock = MockSsh::graceful();
            let (port, server) = socks_listener().await;
            let app = CancellationToken::new();
            let (handle, rx) = SshSupervisor::spawn(mock.config(port), logger(), app.clone());
            handle.wait_ready(WAIT).await.unwrap();
            let pid = mock.wait_for_pids(1).await[0].clone();

            handle.shutdown().await;
            assert_eq!(mock.lines("terms").len(), 1);
            assert!(!is_alive(&pid));
            assert!(!app.is_cancelled(), "handle shutdown must not stop the app");
            assert!(matches!(*rx.borrow(), TunnelState::Disconnected(_)));
            server.abort();
        }

        #[tokio::test]
        async fn app_token_stops_the_tunnel() {
            let mock = MockSsh::graceful();
            let (port, server) = socks_listener().await;
            let app = CancellationToken::new();
            let (handle, _rx) = SshSupervisor::spawn(mock.config(port), logger(), app.clone());
            handle.wait_ready(WAIT).await.unwrap();
            let pid = mock.wait_for_pids(1).await[0].clone();

            app.cancel();
            tokio::time::timeout(WAIT, handle.shutdown()).await.unwrap();
            assert!(!is_alive(&pid));
            server.abort();
        }

        #[tokio::test]
        async fn escalates_to_kill_when_sigterm_is_ignored() {
            let mock = MockSsh::new("");
            let (port, server) = socks_listener().await;
            let (handle, _rx) =
                SshSupervisor::spawn(mock.config(port), logger(), CancellationToken::new());
            handle.wait_ready(WAIT).await.unwrap();
            let pid = mock.wait_for_pids(1).await[0].clone();

            handle.shutdown().await;
            assert!(!is_alive(&pid));
            server.abort();
        }
    }
}
