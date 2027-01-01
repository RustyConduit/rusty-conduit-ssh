//! The built-in SSH client (`--ssh-backend russh`): a pure-Rust tunnel that needs no `ssh` program
//! and, unlike `ssh -D`, opens no local port that other users of this machine could connect to.
//!
//! [`RusshSupervisor::spawn`] connects to the target through its jump hosts (`chain`), accepting
//! only host keys on record in known_hosts (`host_key`), requests the remote ports of the reverse
//! proxy, publishes [`RusshState`], and reconnects with the same backoff as [`crate::ssh`].
//! [`RusshDialer`] opens one SSH channel per proxied connection.
//!
//! It never asks anything and never reads `~/.ssh/config`. A refused login or an untrusted host key
//! stops the application instead of being retried.

mod auth;
mod chain;
mod dialer;
mod error;
mod handler;
mod host_key;
mod nested;
mod reverse;

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use auth::HopLogin;
pub use chain::{Hop, SshChain, Transport};
pub use dialer::RusshDialer;
pub use error::TunnelError;
pub use host_key::{KnownHosts, Verdict};

use crate::askpass;
use crate::config::{Config, ConfigError, JumpPasswordFile, SshBackend};
use crate::logging::Logger;
use crate::ssh::{jittered, next_delay, ReverseForward, SshError};
use auth::KeyFile;
use reverse::ReverseRelay;

const DEFAULT_SSH_PORT: u16 = 22;

/// Settings of the built-in client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RusshTunnelConfig {
    /// The jump hosts in order, then the target.
    pub hops: Vec<Hop>,
    pub transport: Transport,
    /// `None` reads the files OpenSSH reads by default.
    pub known_hosts: Option<PathBuf>,
    pub no_reconnect: bool,
    pub reconnect_initial_delay: Duration,
    pub reconnect_max_delay: Duration,
    /// Limit for one connection attempt through all hops.
    pub startup_timeout: Duration,
    /// Remote ports of the reverse proxy; empty when it is disabled.
    pub reverse_forwards: Vec<ReverseForward>,
}

impl RusshTunnelConfig {
    /// Build tunnel settings from the merged configuration. The error is a configuration problem.
    pub fn from_config(cfg: &Config) -> Result<Self, String> {
        let target = cfg
            .ssh_target
            .as_deref()
            .ok_or(ConfigError::MissingSshTarget)
            .map_err(|e| e.to_string())?;
        let target = HostSpec::parse_target(target)?;
        let mut password_files = cfg.ssh_jump_password_files.clone();
        let mut hops = Vec::new();
        for spec in jump_specs(cfg.ssh_jump.as_deref()) {
            let spec = HostSpec::parse(spec)?;
            let user = user_or_local(spec.user)?;
            let port = spec.port.unwrap_or(DEFAULT_SSH_PORT);
            hops.push(Hop {
                login: HopLogin {
                    identity: cfg.ssh_identity.clone(),
                    password_file: take_password_file(
                        &mut password_files,
                        &user,
                        &spec.host,
                        port,
                    )?,
                    allow_kbd_interactive: cfg.ssh_allow_kbd_interactive,
                },
                user,
                host: spec.host,
                port,
            });
        }
        if let Some(unused) = password_files.first() {
            return Err(format!(
                "--ssh-jump-password-file is set for {}, which is not one of the jump hosts in \
                 --ssh-jump",
                unused.host
            ));
        }
        hops.push(Hop {
            user: user_or_local(target.user)?,
            host: target.host,
            port: cfg.ssh_port.or(target.port).unwrap_or(DEFAULT_SSH_PORT),
            login: HopLogin {
                identity: cfg.ssh_identity.clone(),
                password_file: cfg.ssh_password_file.clone(),
                allow_kbd_interactive: cfg.ssh_allow_kbd_interactive,
            },
        });
        Ok(Self {
            hops,
            transport: Transport {
                keepalive_interval: cfg.ssh_server_alive_interval,
                keepalive_max: cfg.ssh_server_alive_count_max as usize,
                ip_version: cfg.ssh_ip_version,
            },
            known_hosts: cfg.ssh_known_hosts.clone(),
            no_reconnect: cfg.no_reconnect,
            reconnect_initial_delay: cfg.reconnect_initial_delay,
            reconnect_max_delay: cfg.reconnect_max_delay,
            startup_timeout: cfg.ssh_startup_timeout,
            reverse_forwards: Vec::new(),
        })
    }

    /// The target, and the jump hosts before it, for log lines.
    fn route(&self) -> String {
        let hops: Vec<String> = self.hops.iter().map(Hop::to_string).collect();
        hops.join(" -> ")
    }
}

/// `[user@]host[:port]`, as written for `ssh -J`.
#[derive(Debug, PartialEq, Eq)]
struct HostSpec {
    user: Option<String>,
    /// Without brackets.
    host: String,
    port: Option<u16>,
}

impl HostSpec {
    /// Parse `[ssh://][user@]host[:port]`, where an IPv6 address needs brackets only with a port.
    fn parse(spec: &str) -> Result<Self, String> {
        let invalid = |why: &str| format!("invalid SSH host {spec:?}: {why}");
        let rest = spec.strip_prefix("ssh://").unwrap_or(spec);
        let (user, address) = match rest.rsplit_once('@') {
            Some(("", _)) => return Err(invalid("the user name is empty")),
            Some((user, address)) => (Some(user.to_owned()), address),
            None => (None, rest),
        };
        let (host, port) = if let Some(rest) = address.strip_prefix('[') {
            let (host, port) = rest
                .split_once(']')
                .ok_or_else(|| invalid("`]` is missing"))?;
            match port.strip_prefix(':') {
                Some(port) => (host, Some(port)),
                None if port.is_empty() => (host, None),
                None => return Err(invalid("unexpected text after `]`")),
            }
        } else {
            match address.split_once(':') {
                Some((host, port)) if !port.contains(':') => (host, Some(port)),
                _ => (address, None),
            }
        };
        if host.contains(':') && host.parse::<IpAddr>().is_err() {
            return Err(invalid("not an IPv6 address"));
        }
        let bad = |c: char| c.is_whitespace() || c.is_control() || matches!(c, '/' | ',');
        if host.is_empty() || host.contains(bad) {
            return Err(invalid("the host name is empty or has invalid characters"));
        }
        let port = port
            .map(|port| match port.parse() {
                Ok(0) | Err(_) => Err(invalid("the port must be 1 to 65535")),
                Ok(port) => Ok(port),
            })
            .transpose()?;
        Ok(Self {
            user,
            host: host.to_owned(),
            port,
        })
    }

    /// Parse TARGET, where `ssh` takes a port only in the `ssh://` form.
    fn parse_target(target: &str) -> Result<Self, String> {
        let spec = Self::parse(target.trim())?;
        if spec.port.is_some() && !target.trim().starts_with("ssh://") {
            return Err(format!(
                "invalid SSH target {target:?}: set the port with --ssh-port, or write \
                 ssh://host:port"
            ));
        }
        Ok(spec)
    }
}

/// The hosts of `--ssh-jump`, where `none` means no jump host, as for `ssh -J`.
fn jump_specs(jump: Option<&str>) -> impl Iterator<Item = &str> {
    jump.filter(|jump| !jump.trim().eq_ignore_ascii_case("none"))
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|spec| !spec.is_empty())
}

fn user_or_local(user: Option<String>) -> Result<String, String> {
    user.or_else(|| {
        ["USER", "LOGNAME", "USERNAME"]
            .iter()
            .find_map(|name| std::env::var(name).ok().filter(|user| !user.is_empty()))
    })
    .ok_or_else(|| "cannot tell the SSH user name; write it as user@host".to_owned())
}

/// Take the password file written for this jump host out of `files`. A user or port that is left
/// out there matches any.
fn take_password_file(
    files: &mut Vec<JumpPasswordFile>,
    user: &str,
    host: &str,
    port: u16,
) -> Result<Option<PathBuf>, String> {
    let mut found = None;
    let mut rest = Vec::new();
    for file in files.drain(..) {
        let spec = HostSpec::parse(&file.host)?;
        let matches = spec.host.eq_ignore_ascii_case(host)
            && spec.user.as_deref().is_none_or(|u| u == user)
            && spec.port.is_none_or(|p| p == port);
        if matches && found.is_none() {
            found = Some(file.path);
        } else {
            rest.push(file);
        }
    }
    *files = rest;
    Ok(found)
}

/// Offline checks of the built-in client's settings, run by `validate` and before the first
/// connection: the key, password, and known_hosts files can be used. Returns `WARN:` and `NOTICE:`
/// lines about what will make the connection fail, or may surprise.
pub fn check_setup(cfg: &RusshTunnelConfig, backend: SshBackend) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    let mut key_usable = false;
    // The same for every hop.
    if let Some(path) = cfg.hops.iter().find_map(|hop| hop.login.identity.as_ref()) {
        match auth::read_key(path).map_err(|e| format!("--ssh-identity: {e}"))? {
            KeyFile::Usable(_) => key_usable = true,
            KeyFile::Encrypted(_) if auth::has_agent() => {}
            KeyFile::Encrypted(_) => lines.push(format!(
                "WARN: --ssh-identity {} has a passphrase, which the built-in SSH client cannot \
                 ask for; add the key to ssh-agent, or use --ssh-backend openssh",
                path.display()
            )),
        }
    } else {
        key_usable = !auth::default_keys().is_empty();
    }
    let known_hosts = KnownHosts::load(cfg.known_hosts.as_deref()).map_err(|e| e.to_string())?;
    for hop in &cfg.hops {
        if let Some(path) = &hop.login.password_file {
            askpass::check_password_file(path)?;
            auth::read_password(path)?;
        } else if !key_usable && !auth::has_agent() {
            lines.push(format!(
                "WARN: there is no SSH key, ssh-agent, or password file to log in to {hop} with"
            ));
        }
        if !known_hosts.knows(&hop.host, hop.port) {
            lines.push(format!(
                "WARN: known_hosts has no key for {hop}, so the connection will be refused; \
                 connect once with `ssh` and check the key's fingerprint, or set \
                 --ssh-known-hosts"
            ));
        }
    }
    let user_config = std::env::home_dir().map(|home| home.join(".ssh").join("config"));
    if backend == SshBackend::Auto && user_config.is_some_and(|path| path.is_file()) {
        lines.push(
            "NOTICE: the built-in SSH client does not read ~/.ssh/config; if the SSH target or a \
             jump host needs it, use --ssh-backend openssh"
                .to_owned(),
        );
    }
    Ok(lines)
}

/// Live state of the built-in tunnel. An ended supervisor leaves the last state and closes the
/// channel.
#[derive(Debug, Clone)]
pub enum RusshState {
    Connecting,
    Ready(Arc<SshChain>),
    /// Down for the given reason; the supervisor may connect again.
    Down(String),
    /// Given up, because connecting again cannot work or could lock the account.
    Failed(String),
}

/// Handle to a running supervisor.
#[derive(Debug)]
pub struct RusshHandle {
    state: watch::Receiver<RusshState>,
    stop: CancellationToken,
    task: JoinHandle<()>,
}

impl RusshHandle {
    /// Wait until the tunnel is ready. Fails early if the supervisor stops.
    pub async fn wait_ready(&self, timeout: Duration) -> Result<(), SshError> {
        let mut state = self.state.clone();
        let wait = async {
            let ready = state.wait_for(|s| matches!(s, RusshState::Ready(_)));
            if ready.await.is_ok() {
                return Ok(());
            }
            Err(SshError::Stopped(match &*self.state.borrow() {
                RusshState::Down(reason) | RusshState::Failed(reason) => reason.clone(),
                RusshState::Connecting | RusshState::Ready(_) => "supervisor exited".into(),
            }))
        };
        tokio::time::timeout(timeout, wait)
            .await
            .unwrap_or(Err(SshError::StartupTimeout(timeout)))
    }

    /// Whether the supervisor gave up because of a refused login or an untrusted host key.
    pub fn login_failed(&self) -> bool {
        matches!(&*self.state.borrow(), RusshState::Failed(_))
    }

    /// Close the tunnel and wait for the supervisor to finish.
    ///
    /// This does not cancel the application token passed to [`RusshSupervisor::spawn`].
    pub async fn shutdown(self) {
        self.stop.cancel();
        let _ = self.task.await;
    }
}

/// Connects and supervises the built-in tunnel.
#[derive(Debug, Clone, Copy)]
pub struct RusshSupervisor;

impl RusshSupervisor {
    /// Start supervising. Must be called within a Tokio runtime.
    ///
    /// Cancelling `shutdown` closes the tunnel. With `no_reconnect`, the supervisor cancels
    /// `shutdown` itself when the tunnel drops, which is how the application learns to exit. It
    /// does the same when it gives up (see [`RusshHandle::login_failed`]).
    pub fn spawn(
        cfg: RusshTunnelConfig,
        logger: Logger,
        shutdown: CancellationToken,
    ) -> (RusshHandle, watch::Receiver<RusshState>) {
        let (tx, rx) = watch::channel(RusshState::Connecting);
        let stop = shutdown.child_token();
        let task = tokio::spawn(supervise(cfg, logger, tx, stop.clone(), shutdown));
        let handle = RusshHandle {
            state: rx.clone(),
            stop,
            task,
        };
        (handle, rx)
    }
}

/// How one connection ended.
enum Attempt {
    Stopped,
    GaveUp(String),
    Dropped { reason: String, was_ready: bool },
}

async fn supervise(
    cfg: RusshTunnelConfig,
    logger: Logger,
    state: watch::Sender<RusshState>,
    stop: CancellationToken,
    app_shutdown: CancellationToken,
) {
    let mut delay = cfg.reconnect_initial_delay;
    while !stop.is_cancelled() {
        state.send_replace(RusshState::Connecting);
        let (reason, was_ready) = match run_attempt(&cfg, &logger, &state, &stop).await {
            Attempt::Stopped => break,
            Attempt::GaveUp(reason) => {
                logger.error(format!("SSH tunnel down, not retrying: {reason}"));
                state.send_replace(RusshState::Failed(reason));
                app_shutdown.cancel();
                return;
            }
            Attempt::Dropped { reason, was_ready } => (reason, was_ready),
        };
        state.send_replace(RusshState::Down(reason.clone()));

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
    state.send_replace(RusshState::Down("shut down".into()));
}

async fn run_attempt(
    cfg: &RusshTunnelConfig,
    logger: &Logger,
    state: &watch::Sender<RusshState>,
    stop: &CancellationToken,
) -> Attempt {
    let (ended_tx, mut ended) = mpsc::unbounded_channel();
    let connected = tokio::select! {
        biased;
        () = stop.cancelled() => return Attempt::Stopped,
        connected = tokio::time::timeout(cfg.startup_timeout, connect(cfg, ended_tx)) => connected,
    };
    let (chain, relay) = match connected {
        Ok(Ok(connected)) => connected,
        Ok(Err(e)) if e.is_permanent() => return Attempt::GaveUp(e.to_string()),
        Ok(Err(e)) => {
            return Attempt::Dropped {
                reason: e.to_string(),
                was_ready: false,
            }
        }
        Err(_) => {
            return Attempt::Dropped {
                reason: format!(
                    "not connected within {}",
                    humantime::format_duration(cfg.startup_timeout)
                ),
                was_ready: false,
            }
        }
    };

    state.send_replace(RusshState::Ready(Arc::clone(&chain)));
    logger.info(format!("SSH tunnel ready: {}", cfg.route()));
    let attempt = tokio::select! {
        biased;
        () = stop.cancelled() => Attempt::Stopped,
        // Closed without a message only if every connection is gone.
        reason = ended.recv() => Attempt::Dropped {
            reason: reason.unwrap_or_else(|| "the connection ended".into()),
            was_ready: true,
        },
    };
    // No new dials, then end the connections in progress.
    state.send_replace(RusshState::Down("closing".into()));
    drop(relay);
    chain.disconnect().await;
    attempt
}

async fn connect(
    cfg: &RusshTunnelConfig,
    ended: mpsc::UnboundedSender<String>,
) -> Result<(Arc<SshChain>, ReverseRelay), TunnelError> {
    let known_hosts = Arc::new(KnownHosts::load(cfg.known_hosts.as_deref())?);
    let (policy, inbound) = reverse::policy(&cfg.reverse_forwards);
    let chain = SshChain::connect(&cfg.hops, &cfg.transport, &known_hosts, policy, &ended).await?;
    match ReverseRelay::start(&chain, &cfg.reverse_forwards, inbound).await {
        Ok(relay) => Ok((Arc::new(chain), relay)),
        Err(e) => {
            chain.disconnect().await;
            Err(e)
        }
    }
}

/// A fixed key for tests, one per `seed`.
#[cfg(test)]
pub(crate) fn test_key(seed: u8) -> russh::keys::PrivateKey {
    use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
    let pair = Ed25519Keypair::from_seed(&[seed; 32]);
    russh::keys::PrivateKey::new(KeypairData::Ed25519(pair), "").unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(target: &str) -> Config {
        Config {
            ssh_target: Some(target.into()),
            ..Config::default()
        }
    }

    fn hops(cfg: &Config) -> Result<Vec<String>, String> {
        let tunnel = RusshTunnelConfig::from_config(cfg)?;
        Ok(tunnel.hops.iter().map(Hop::to_string).collect())
    }

    #[test]
    fn targets_are_read_like_ssh_reads_them() {
        for (target, hop) in [
            ("alice@a.test", "alice@a.test:22"),
            ("bob@corp@a.test", "bob@corp@a.test:22"),
            ("ssh://alice@a.test:2200", "alice@a.test:2200"),
            ("alice@2001:db8::1", "alice@[2001:db8::1]:22"),
            ("alice@[2001:db8::1]", "alice@[2001:db8::1]:22"),
        ] {
            assert_eq!(hops(&config(target)).unwrap(), [hop], "{target}");
        }
        let mut cfg = config("ssh://alice@a.test:2200");
        cfg.ssh_port = Some(2222);
        assert_eq!(hops(&cfg).unwrap(), ["alice@a.test:2222"]);
        for bad in [
            "alice@a.test:22",
            "@a.test",
            "alice@",
            "ssh://a@h:0",
            "ssh://a@h:99999",
            "a@[::1",
            "a@[::1]x",
            "a@b c",
            "a@1:2:x",
        ] {
            assert!(hops(&config(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn jump_hosts_come_first_with_their_own_password_files() {
        let mut cfg = config("alice@target.test");
        cfg.ssh_jump = Some("bob@j1.test:2022, carol@[::1]:2023".into());
        cfg.ssh_password_file = Some("/target".into());
        cfg.ssh_jump_password_files = vec!["carol@[::1]=/j2".parse().unwrap()];
        let tunnel = RusshTunnelConfig::from_config(&cfg).unwrap();
        let shown: Vec<_> = tunnel
            .hops
            .iter()
            .map(|hop| (hop.to_string(), hop.login.password_file.clone()))
            .collect();
        assert_eq!(
            shown,
            [
                ("bob@j1.test:2022".to_owned(), None),
                ("carol@[::1]:2023".to_owned(), Some("/j2".into())),
                ("alice@target.test:22".to_owned(), Some("/target".into())),
            ]
        );

        for other in ["j3.test=/x", "eve@j1.test=/x", "j1.test:22=/x"] {
            cfg.ssh_jump_password_files = vec![other.parse().unwrap()];
            let err = hops(&cfg).unwrap_err();
            assert!(err.contains("not one of the jump hosts"), "{err}");
        }
        cfg.ssh_jump_password_files.clear();
        cfg.ssh_jump = Some("none".into());
        assert_eq!(hops(&cfg).unwrap().len(), 1);
    }
}
