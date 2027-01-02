//! rusty-conduit-ssh: HTTP/HTTPS and SOCKS4/4a/5 proxy server routed through an SSH tunnel.
//!
//! The protocol front end (listeners, multiplexing, HTTP/HTTPS, SOCKS4/4a/5, MITM, filter, logging)
//! is `rusty-conduit-engine`, re-exported here under the historical module paths. This
//! crate keeps the CLI/TOML layer ([`config`]), the two SSH clients (the built-in
//! [`russh_tunnel`], and the supervisor of the system `ssh` in [`ssh`]), their tunnel dialers
//! ([`russh_tunnel::RusshDialer`] and [`net::Socks5UpstreamDialer`], registered as the API-only
//! `external` engine profile [`TUNNEL_PROFILE`] that every forward connection routes to), and the
//! reverse proxy ([`reverse`]: a second engine server with direct egress, exposed on the SSH
//! target).

pub mod askpass;
pub mod config;
mod listener_owner;
#[cfg(all(test, unix))]
#[allow(dead_code)]
#[path = "../tests/common/mock_ssh.rs"]
mod mock_ssh;
pub mod net;
mod parent_death;
pub mod reverse;
pub mod russh_tunnel;
pub mod ssh;
#[cfg(test)]
mod test_support;

pub use rusty_conduit_engine::cli_support::shutdown_signal;
pub use rusty_conduit_engine::cli_support::{fdlimit, preflight};
pub use rusty_conduit_engine::{
    filter, http, logging, mitm, router, routing, server, socks, upstream,
};
pub use server::EngineHandlers;

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use rusty_conduit_engine::auth::InboundAuth;
use rusty_conduit_engine::blocklist::BlocklistPolicy;
use rusty_conduit_engine::cli_support::blocklists::{
    check_files, BlocklistFiles, BlocklistLoadError, REFRESH_INTERVAL,
};
use tokio_util::sync::CancellationToken;

use config::{CliInput, Command, Config};
use filter::FilterRule;
use http::{ErrorPageTemplate, HttpProxy};
use logging::{AccessLogConfig, AccessLogger, LogLevel, Logger, ProxyDirection};
use mitm::{MitmOptions, MitmState};
use net::{Socks5UpstreamDialer, UpstreamDialer, DEFAULT_CONNECT_TIMEOUT};
use reverse::{ReverseInputs, ReverseProxy};
use routing::{
    ProfileConfig, ProfileType, RoutingConfig, RoutingInput, RoutingSetupError, RoutingState,
    SharedRouting,
};
use russh_tunnel::{RusshDialer, RusshHandle, RusshSupervisor, RusshTunnelConfig};
use server::{ProtocolHandlers, Server};
use socks::SocksProxy;
use ssh::{SshError, SshHandle, SshSupervisor, SshTunnelConfig};
use upstream::DialerOptions;

/// Exit code used for `FATAL` startup errors.
pub const EXIT_FATAL: u8 = 1;

/// Name of the API-only `external` engine profile that carries all forward traffic through
/// the `ssh -D` tunnel. Never shown in logs (routing fields are disabled).
pub const TUNNEL_PROFILE: &str = "ssh-tunnel";

/// Access-log settings: the rusty-conduit-ssh schema has no `rule` / `profile` / `upstream`
/// fields (there is no user-visible routing), and tags each record with `direction`.
pub fn access_log_config(cfg: &Config) -> AccessLogConfig {
    AccessLogConfig::new(
        cfg.log_level,
        cfg.log_format,
        cfg.http_access_log.clone(),
        cfg.socks_log.clone(),
    )
    .with_routing_fields(false)
}

/// Read the `--block-list` files of the forward proxy, or `None` without any.
///
/// A missing or otherwise unusable file is an error, because its list would block nothing. With
/// `allow_missing_block_list` it is only logged. Does not start the task that re-reads changed
/// files ([`BlocklistFiles::spawn_refresh`]).
pub fn load_block_lists(
    cfg: &Config,
    logger: &Logger,
) -> Result<Option<Arc<BlocklistFiles>>, BlocklistLoadError> {
    load_lists(&cfg.block_lists, cfg.allow_missing_block_list, logger)
}

/// Like [`load_block_lists`], for the `--reverse-block-list` files of the reverse proxy.
pub fn load_reverse_block_lists(
    cfg: &Config,
    logger: &Logger,
) -> Result<Option<Arc<BlocklistFiles>>, BlocklistLoadError> {
    load_lists(
        &cfg.reverse_block_lists,
        cfg.allow_missing_block_list,
        logger,
    )
}

fn load_lists(
    paths: &[PathBuf],
    allow_missing: bool,
    logger: &Logger,
) -> Result<Option<Arc<BlocklistFiles>>, BlocklistLoadError> {
    if paths.is_empty() {
        return Ok(None);
    }
    let files = if allow_missing {
        BlocklistFiles::load(paths, logger)?
    } else {
        BlocklistFiles::load_strict(paths, logger)?
    };
    Ok(Some(files))
}

/// The engine policy for loaded list files, with `exceptions` as the hosts they never block.
pub(crate) fn blocklist_policy(
    files: &BlocklistFiles,
    exceptions: &[FilterRule],
) -> BlocklistPolicy {
    BlocklistPolicy::all(Arc::clone(files.lists())).with_exceptions(exceptions.to_vec())
}

/// Forward routing: every request goes to [`TUNNEL_PROFILE`] (served by `dialer`), with the
/// forward allow/block filter and `block_lists` (`--allow` rules are their exceptions) checked
/// on the requested name or IP literal by the router (no local DNS), the configured keepalive,
/// and the default connect timeout.
pub fn forward_routing(
    cfg: &Config,
    dialer: Arc<dyn UpstreamDialer>,
    block_lists: Option<&BlocklistFiles>,
) -> Result<RoutingState, RoutingSetupError> {
    let profiles = BTreeMap::from([(
        TUNNEL_PROFILE.to_string(),
        ProfileConfig::of_kind(ProfileType::External),
    )]);
    let mut input = RoutingInput::default();
    input.profiles = profiles;
    input.routing = RoutingConfig::all_to(TUNNEL_PROFILE);
    input.filter = cfg.forward_filter_with(block_lists);
    input.blocklists = block_lists.map(|files| blocklist_policy(files, &cfg.allow));
    input.mitm_enabled = cfg.mitm_enabled();
    input.listeners = Vec::new();
    input.keepalive = cfg.tcp_keepalive_settings();
    input.connect_timeout = DEFAULT_CONNECT_TIMEOUT;
    RoutingState::from_input(
        &input,
        DialerOptions::default().with_external(TUNNEL_PROFILE, dialer),
    )
}

/// Merge and validate configuration from parsed CLI/env input.
///
/// On failure returns the error together with the best-known log level (the merged level if
/// merging succeeded, otherwise the CLI/env level, otherwise the default `INFO`), so the
/// `FATAL` message can still honour `--log-level QUIET`.
pub fn load_config(cli: CliInput) -> Result<Config, (config::ConfigError, LogLevel)> {
    let fallback_level = cli.args.mitm_log.log_level.unwrap_or(LogLevel::Info);
    let cfg = Config::from_cli(cli).map_err(|e| (e, fallback_level))?;
    cfg.validate().map_err(|e| (e, cfg.log_level))?;
    Ok(cfg)
}

/// Emit the startup banner, configuration summary, `INFO` notices, and warnings about MITM
/// upstream TLS and exposed secrets.
pub fn log_startup(cfg: &Config, logger: &Logger) {
    logger.info(format!(
        "rusty-conduit-ssh v{} starting",
        config::app_version()
    ));
    logger.info(format!("config: {}", cfg.summary()));
    for notice in cfg.notices() {
        logger.info(notice);
    }
    for warning in tls_warnings(cfg) {
        log_line(logger, &warning);
    }
    for warning in secret_warnings(cfg, true) {
        log_line(logger, &warning);
    }
}

/// Log a line that `validate` prints: at `WARN`, without the prefix, when it starts with `WARN:`,
/// otherwise at `INFO`.
fn log_line(logger: &Logger, line: &str) {
    match line.strip_prefix("WARN: ") {
        Some(warning) => logger.warn(warning),
        None => logger.info(line),
    }
}

/// The `WARN:` lines about TLS certificates that are not verified.
fn tls_warnings(cfg: &Config) -> Vec<String> {
    cfg.mitm_tls_warnings()
}

/// The `WARN:` lines about exposed secrets. `look_at_files` adds those about the permissions of
/// secret files.
fn secret_warnings(cfg: &Config, look_at_files: bool) -> Vec<String> {
    let mut out = cfg.inline_secret_warnings();
    if look_at_files {
        out.extend(cfg.secret_file_warnings());
    }
    out
}

/// Connections the open-file limit must hold, and the flag(s) to name in the NOTICE.
fn fd_budget(cfg: &Config) -> (usize, &'static str) {
    match (cfg.forward_enabled(), cfg.reverse_enabled()) {
        (true, true) => {
            let cap = if cfg.max_connections == 0 || cfg.reverse_max_connections == 0 {
                0
            } else {
                cfg.max_connections
                    .saturating_add(cfg.reverse_max_connections)
            };
            (cap, "--max-connections + --reverse-max-connections")
        }
        (false, true) => (cfg.reverse_max_connections, "--reverse-max-connections"),
        _ => (cfg.max_connections, "--max-connections"),
    }
}

/// Run with an already-validated configuration until a process signal arrives or the tunnel
/// drops under `--no-reconnect`. Returns the process exit code. Must be called inside a Tokio
/// runtime.
pub async fn run(cfg: Config, logger: Logger) -> ExitCode {
    let interrupted = CancellationToken::new();
    let signal_token = interrupted.clone();
    let signal_logger = logger.clone();
    let signals = tokio::spawn(async move {
        shutdown_signal(&signal_logger).await;
        signal_token.cancel();
    });
    let code = run_until(cfg, logger, interrupted).await;
    signals.abort();
    code
}

/// Like [`run`], but shuts down when `interrupted` is cancelled instead of on process signals.
///
/// Shutdown order: drain the forward server while `ssh -D` is still up, stop `ssh` (ending
/// `-R` forwarding), drain the reverse server, then flush the access logs.
pub async fn run_until(cfg: Config, logger: Logger, interrupted: CancellationToken) -> ExitCode {
    log_startup(&cfg, &logger);
    let (fd_connections, fd_flag) = fd_budget(&cfg);
    fdlimit::apply(&logger, fd_connections, fd_flag);

    let access = match AccessLogger::start(access_log_config(&cfg), logger.clone()).await {
        Ok(a) => a,
        Err(e) => {
            logger.fatal(format!("failed to open access log: {e}"));
            logger.flush();
            return ExitCode::from(EXIT_FATAL);
        }
    };

    // Fail on local problems before `ssh` starts, so a bad error page, CA, key, or SSH
    // config never costs a connection attempt (or a retry loop) against the SSH server.
    let Prepared {
        error_page,
        auth,
        block_lists,
        reverse_block_lists,
        mitm,
        mut tunnel,
    } = match prepare(&cfg, &logger) {
        Ok(prepared) => prepared,
        Err(message) => return fail_startup(message, access, &logger).await,
    };
    // The refresh tasks end once these `Arc`s, held until this function returns, are gone.
    for files in block_lists.iter().chain(&reverse_block_lists) {
        files.spawn_refresh(REFRESH_INTERVAL, logger.clone());
    }
    if let Some(m) = &mitm {
        m.cache.set_logger(logger.clone());
    }

    // Bound before `ssh` starts so the `-R` targets are known and survive reconnects.
    let reverse = match ReverseProxy::start(
        &cfg,
        ReverseInputs {
            auth: auth.clone(),
            mitm: mitm.as_ref(),
            error_page: &error_page,
            block_lists: reverse_block_lists.as_deref(),
        },
        &access,
        &logger,
    )
    .await
    {
        Ok(reverse) => reverse,
        Err(message) => return fail_startup(message, access, &logger).await,
    };
    if let Some(reverse) = &reverse {
        tunnel.set_reverse_forwards(reverse.forwards().to_vec());
    }

    // Deliberately separate tokens: a signal must not stop `ssh` until the server has drained,
    // so only the supervisor cancels `tunnel_lost`, and only signals cancel `interrupted`.
    let tunnel_lost = CancellationToken::new();
    let (ssh, dialer) = tunnel.spawn(&logger, &tunnel_lost);

    let outcome = serve(
        &cfg,
        &logger,
        &access,
        &ssh,
        ForwardInputs {
            dialer,
            auth,
            error_page: &error_page,
            mitm: mitm.as_ref(),
            block_lists: block_lists.as_deref(),
        },
        &tunnel_lost,
        &interrupted,
    )
    .await;
    let login_failed = ssh.login_failed();
    ssh.shutdown().await;
    if let Some(reverse) = reverse {
        if reverse.shutdown().await.drained {
            logger.debug("all reverse proxy connections drained");
        }
    }

    logger.info("shutting down");
    // The supervisor has logged why; a restart policy must see a failure.
    let mut code = if login_failed {
        ExitCode::from(EXIT_FATAL)
    } else {
        ExitCode::SUCCESS
    };
    if let Err(message) = outcome {
        logger.fatal(message);
        code = ExitCode::from(EXIT_FATAL);
    }
    if let Err(e) = access.shutdown().await {
        logger.error(format!("failed to flush access logs: {e}"));
        code = ExitCode::from(EXIT_FATAL);
    }
    logger.flush();
    code
}

/// Everything startup reads from files before `ssh` starts.
struct Prepared {
    error_page: ErrorPageTemplate,
    /// Required from the clients of both proxies.
    auth: Option<InboundAuth>,
    /// `None` also when the forward proxy is disabled.
    block_lists: Option<Arc<BlocklistFiles>>,
    /// `None` also when the reverse proxy is disabled.
    reverse_block_lists: Option<Arc<BlocklistFiles>>,
    /// Built once and shared by both proxies instead of loading the CA for each.
    mitm: Option<MitmState>,
    tunnel: TunnelConfig,
}

/// The settings of the SSH client that runs the tunnel (`--ssh-backend`).
enum TunnelConfig {
    Openssh(Box<SshTunnelConfig>),
    Russh(RusshTunnelConfig),
}

impl TunnelConfig {
    fn set_reverse_forwards(&mut self, forwards: Vec<ssh::ReverseForward>) {
        match self {
            Self::Openssh(cfg) => cfg.reverse_forwards = forwards,
            Self::Russh(cfg) => cfg.reverse_forwards = forwards,
        }
    }

    /// Start the tunnel, and return its handle and the dialer that uses it.
    fn spawn(
        self,
        logger: &Logger,
        tunnel_lost: &CancellationToken,
    ) -> (TunnelHandle, Arc<dyn UpstreamDialer>) {
        match self {
            Self::Openssh(cfg) => {
                let (handle, state) =
                    SshSupervisor::spawn(*cfg, logger.clone(), tunnel_lost.clone());
                (
                    TunnelHandle::Openssh(handle),
                    Arc::new(Socks5UpstreamDialer::new(state)),
                )
            }
            Self::Russh(cfg) => {
                let (handle, state) =
                    RusshSupervisor::spawn(cfg, logger.clone(), tunnel_lost.clone());
                (
                    TunnelHandle::Russh(handle),
                    Arc::new(RusshDialer::new(state)),
                )
            }
        }
    }
}

/// The running tunnel.
enum TunnelHandle {
    Openssh(SshHandle),
    Russh(RusshHandle),
}

impl TunnelHandle {
    async fn wait_ready(&self, timeout: Duration) -> Result<(), SshError> {
        match self {
            Self::Openssh(handle) => handle.wait_ready(timeout).await.map(|_| ()),
            Self::Russh(handle) => handle.wait_ready(timeout).await,
        }
    }

    /// Whether the tunnel was given up because connecting again cannot work.
    fn login_failed(&self) -> bool {
        match self {
            Self::Openssh(handle) => handle.login_failed(),
            Self::Russh(handle) => handle.login_failed(),
        }
    }

    async fn shutdown(self) {
        match self {
            Self::Openssh(handle) => handle.shutdown().await,
            Self::Russh(handle) => handle.shutdown().await,
        }
    }
}

/// The same checks as [`preflight_checks`], keeping what was loaded. An `Err` is a `FATAL`
/// startup failure.
fn prepare(cfg: &Config, logger: &Logger) -> Result<Prepared, String> {
    let invalid = |e: &dyn std::fmt::Display| format!("config invalid: {e}");
    let error_page = cfg.error_page_template().map_err(|e| invalid(&e))?;
    let auth = cfg.auth.resolve().map_err(|e| invalid(&e))?;
    let block_lists = if cfg.forward_enabled() {
        load_block_lists(cfg, logger).map_err(|e| invalid(&format!("--block-list: {e}")))?
    } else {
        None
    };
    let reverse_block_lists = if cfg.reverse_enabled() {
        load_reverse_block_lists(cfg, logger)
            .map_err(|e| invalid(&format!("--reverse-block-list: {e}")))?
    } else {
        None
    };
    let mitm = MitmState::from_options(&resolved_mitm_options(cfg)?)
        .map_err(|e| format!("MITM setup failed: {e}"))?;
    let tunnel = if cfg.uses_russh() {
        let tunnel = RusshTunnelConfig::from_config(cfg)?;
        for line in russh_tunnel::check_setup(&tunnel, cfg.ssh_backend)? {
            log_line(logger, &line);
        }
        TunnelConfig::Russh(tunnel)
    } else {
        let mut tunnel = SshTunnelConfig::from_config(cfg).map_err(|e| e.to_string())?;
        let setup = ssh::check_ssh_setup(&tunnel)?;
        for line in setup.warnings {
            log_line(logger, &line);
        }
        tunnel.askpass = setup.askpass;
        TunnelConfig::Openssh(Box::new(tunnel))
    };
    Ok(Prepared {
        error_page,
        auth,
        block_lists,
        reverse_block_lists,
        mitm,
        tunnel,
    })
}

/// Report a `FATAL` startup failure and flush the logs.
async fn fail_startup(message: String, access: AccessLogger, logger: &Logger) -> ExitCode {
    logger.fatal(message);
    if let Err(e) = access.shutdown().await {
        logger.error(format!("failed to flush access logs: {e}"));
    }
    logger.flush();
    ExitCode::from(EXIT_FATAL)
}

/// What the forward engines are built from: the tunnel dialer, the inbound credentials, the loaded
/// error page, the MITM state built once at startup (shared with the reverse proxy), and the loaded
/// blocklist files.
struct ForwardInputs<'a> {
    dialer: Arc<dyn UpstreamDialer>,
    auth: Option<InboundAuth>,
    error_page: &'a ErrorPageTemplate,
    mitm: Option<&'a MitmState>,
    block_lists: Option<&'a BlocklistFiles>,
}

/// Wait for the tunnel, then bind and run the server until it has drained. An `Err` is a
/// `FATAL` startup failure; a signal during startup is a clean exit.
async fn serve(
    cfg: &Config,
    logger: &Logger,
    access: &AccessLogger,
    ssh: &TunnelHandle,
    forward: ForwardInputs<'_>,
    tunnel_lost: &CancellationToken,
    interrupted: &CancellationToken,
) -> Result<(), String> {
    let mitm = if cfg.forward_enabled() {
        forward.mitm
    } else {
        None
    };

    tokio::select! {
        biased;
        () = interrupted.cancelled() => return Ok(()),
        ready = ssh.wait_ready(cfg.ssh_startup_timeout) => {
            ready.map_err(|e| e.to_string())?;
        }
    }

    // Reverse-only mode: no forward listeners, so just keep the tunnel up.
    if !cfg.forward_enabled() {
        tokio::select! {
            () = interrupted.cancelled() => {}
            () = tunnel_lost.cancelled() => {}
        }
        return Ok(());
    }

    let routing = forward_routing(cfg, forward.dialer, forward.block_lists)
        .map_err(|e| format!("forward routing setup failed: {e}"))?
        .shared();
    let access = access.clone().with_direction(ProxyDirection::Forward);
    let (http, socks) = build_engines_with(
        cfg,
        forward.auth,
        mitm,
        &access,
        logger,
        Arc::clone(&routing),
        forward.error_page.clone(),
    );
    let handlers: Arc<dyn ProtocolHandlers> = Arc::new(EngineHandlers::new(http, socks));
    let server = Server::from_options(&cfg.server_options(), handlers, logger.clone())
        .await
        .map_err(|e| e.to_string())?;
    if let Some(guard) = routing.load().self_loop_guard() {
        server.register_self_loop_guard(guard);
    }
    // The leaf-certificate reaper runs only when MITM is enabled and stops on shutdown.
    let reaper = mitm.map(|m| {
        m.cache
            .spawn_reaper(server.shutdown_token(), logger.clone())
    });
    for (role, addr) in server.listeners() {
        logger.info(format!("{role} proxy listening on {addr}"));
    }

    let token = server.shutdown_token();
    let (lost, signal) = (tunnel_lost.clone(), interrupted.clone());
    tokio::spawn(async move {
        tokio::select! {
            () = signal.cancelled() => token.cancel(),
            () = lost.cancelled() => token.cancel(),
            () = token.cancelled() => {}
        }
    });
    let report = server.run().await;
    if report.drained {
        logger.debug("all connections drained");
    }
    if let Some(reaper) = reaper {
        let _ = reaper.await;
    }
    Ok(())
}

/// Build the forward HTTP and SOCKS engines, all dialing through `dialer` (see
/// [`forward_routing`]) and logging with `direction=forward`, requiring the configured inbound
/// credentials, enabling HTTPS interception when `mitm` is present and the SOCKS web guard when additionally
/// `--socks-block-web` is set, and the `--error-page` template (or the built-in page) for
/// proxy-generated HTTP errors. The `--block-list` files are read once and not refreshed.
///
/// # Panics
///
/// If the `--error-page` file, the inbound password, or a `--block-list` file cannot be used (see
/// [`load_block_lists`]); [`run`] reports those errors instead.
pub fn build_engines(
    cfg: &Config,
    mitm: Option<&MitmState>,
    access: &AccessLogger,
    logger: &Logger,
    dialer: Arc<dyn UpstreamDialer>,
) -> (HttpProxy, SocksProxy) {
    let block_lists = load_block_lists(cfg, logger).unwrap_or_else(|e| panic!("{e}"));
    let routing = forward_routing(cfg, dialer, block_lists.as_deref())
        .expect("the fixed single-profile forward routing always compiles")
        .shared();
    let access = access.clone().with_direction(ProxyDirection::Forward);
    let auth = cfg.auth.resolve().unwrap_or_else(|e| panic!("{e}"));
    let error_page = cfg.error_page_template().unwrap_or_else(|e| panic!("{e}"));
    build_engines_with(cfg, auth, mitm, &access, logger, routing, error_page)
}

/// Build the HTTP and SOCKS engines over `routing`, logging through `access` (already tagged
/// with its direction) in the rusty-conduit-ssh schema (no routing fields), with the resolved
/// inbound credentials, MITM, the SOCKS web guard, and the loaded `error_page` as for [`build_engines`].
pub(crate) fn build_engines_with(
    cfg: &Config,
    auth: Option<InboundAuth>,
    mitm: Option<&MitmState>,
    access: &AccessLogger,
    logger: &Logger,
    routing: SharedRouting,
    error_page: ErrorPageTemplate,
) -> (HttpProxy, SocksProxy) {
    let access = access.clone().with_routing_fields(false);
    if let Some(path) = &cfg.error_page {
        logger.info(format!("custom error page enabled: {}", path.display()));
    }
    // Only proxy-generated errors use the template; upstream responses pass through untouched.
    let mut engines =
        EngineHandlers::from_routing(routing, access, logger.clone()).with_error_page(error_page);
    if let Some(auth) = auth {
        logger.info(format!(
            "inbound authentication enabled: user {:?}; SOCKS4 clients are refused",
            auth.username()
        ));
        engines = engines.with_auth(Some(auth));
    }
    let mut http = engines.http_engine().clone();
    let mut socks = engines.socks_engine().clone();
    if let Some(m) = mitm {
        logger.info(format!(
            "MITM enabled: CA \"{}\" valid until {}; leaf certificate TTL {}",
            m.ca_subject,
            logging::format_timestamp(m.ca_not_after),
            humantime::format_duration(cfg.mitm_cert_ttl)
        ));
        http = http.with_mitm(Arc::new(m.interceptor.clone()));
    }
    if cfg.socks_block_web {
        logger.info("SOCKS web blocking enabled: HTTP/HTTPS over SOCKS is rejected");
        socks = socks.with_guard(Arc::new(socks::WebGuard));
    }
    (http, socks)
}

/// [`Config::mitm_options`] with the passphrase file already read, because the engine would read
/// one of any kind and size. Nothing is read while MITM mode is off.
fn resolved_mitm_options(cfg: &Config) -> Result<MitmOptions, String> {
    let mut options = cfg.mitm_options();
    if options.enabled() {
        options.passphrase = cfg
            .resolve_passphrase()
            .map_err(|e| format!("MITM setup failed: {e}"))?;
    }
    options.passphrase_file = None;
    Ok(options)
}

/// Every offline check startup would fail on: the access logs, the blocklist files, the
/// `--error-page` template, the inbound password, the MITM CA, and the setup of the SSH client.
/// Nothing connects to the SSH server. Returns the `WARN:` and `NOTICE:` lines about the SSH
/// client.
///
/// With OpenSSH, only `run_ssh` starts the `ssh` program for the last part of them, as startup
/// does. That runs whatever `--ssh-bin` and the SSH config name, so a configuration that is not
/// trusted yet must be checked without it.
pub fn preflight_checks(cfg: &Config, run_ssh: bool) -> Result<Vec<String>, String> {
    if let Some(path) = &cfg.http_access_log {
        preflight::check_log_path("--http-access-log", path)?;
    }
    if let Some(path) = &cfg.socks_log {
        preflight::check_log_path("--socks-log", path)?;
    }
    if !cfg.allow_missing_block_list {
        let problems = block_list_problems(cfg);
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
    }
    cfg.error_page_template()?;
    cfg.auth.resolve().map_err(|e| e.to_string())?;
    preflight::check_mitm(&resolved_mitm_options(cfg)?)?;
    if cfg.uses_russh() {
        let tunnel = RusshTunnelConfig::from_config(cfg)?;
        let mut lines = russh_tunnel::check_setup(&tunnel, cfg.ssh_backend)?;
        if run_ssh {
            lines.push(
                "NOTICE: --check-ssh has no effect, because the built-in SSH client is in use"
                    .to_owned(),
            );
        }
        return Ok(lines);
    }
    let tunnel = SshTunnelConfig::from_config(cfg).map_err(|e| e.to_string())?;
    if run_ssh {
        return Ok(ssh::check_ssh_setup(&tunnel)?.warnings);
    }
    ssh::check_ssh_files(&tunnel)?;
    Ok(vec![
        "NOTICE: ssh was not run, so the SSH config is not checked; validate --check-ssh does that"
            .to_owned(),
    ])
}

/// What is wrong with the blocklist files of both proxies.
fn block_list_problems(cfg: &Config) -> Vec<String> {
    let mut problems = check_files(&cfg.block_lists);
    problems.extend(check_files(&cfg.reverse_block_lists));
    problems
}

/// `validate [TARGET] [--settings-only | --check-ssh]`: exit 0 when the configuration is valid, 1
/// otherwise.
///
/// Without `--settings-only`, it also runs the [`preflight_checks`] and reports the
/// open-file limit as startup would. Only `--check-ssh` runs the `ssh` program.
pub fn cmd_validate(mut cli: CliInput, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let (mut settings_only, mut run_ssh) = (false, false);
    if let Some(Command::Validate {
        target,
        settings_only: only,
        check_ssh,
    }) = cli.args.command.take()
    {
        settings_only = only;
        run_ssh = check_ssh;
        if let Some(t) = target {
            cli.args.target = Some(t);
        }
    }
    match load_config(cli) {
        Ok(cfg) => {
            let mut ssh_lines = Vec::new();
            if !settings_only {
                match preflight_checks(&cfg, run_ssh) {
                    Ok(lines) => ssh_lines = lines,
                    Err(e) => {
                        let _ = writeln!(err, "config invalid: {e}");
                        return EXIT_FATAL;
                    }
                }
            }
            let path = cfg
                .config_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".to_string());
            let target = cfg.ssh_target.as_deref().unwrap_or("none");
            let _ = writeln!(out, "config OK: {path} target={target}");
            for notice in cfg.notices() {
                let _ = writeln!(out, "{notice}");
            }
            let lines = tls_warnings(&cfg)
                .into_iter()
                .chain(secret_warnings(&cfg, !settings_only))
                .chain(ssh_lines);
            for warning in lines {
                let _ = writeln!(out, "{warning}");
            }
            if !settings_only {
                // With --allow-missing-block-list, the preflight checks let these pass.
                for problem in block_list_problems(&cfg) {
                    let _ = writeln!(out, "WARN: {problem}");
                }
                let (connections, flag) = fd_budget(&cfg);
                if let Some(notice) = preflight::fd_limit_notice(connections, flag) {
                    let _ = writeln!(out, "{notice}");
                }
            }
            0
        }
        Err((e, _)) => {
            let _ = writeln!(err, "config invalid: {e}");
            EXIT_FATAL
        }
    }
}

/// Full CLI entrypoint: parse args/env (help/version/usage errors exit inside `clap`),
/// load and validate config, then run on a multi-threaded Tokio runtime.
pub fn main_entry() -> ExitCode {
    // First, because `ssh` passes its prompt where the arguments would be.
    if let Some(code) = askpass::answer_if_askpass() {
        return code;
    }
    #[cfg(windows)]
    let job = parent_death::kill_children_on_exit();
    let cli = CliInput::parse();
    if matches!(cli.args.command, Some(Command::Validate { .. })) {
        return ExitCode::from(cmd_validate(
            cli,
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        ));
    }
    let cfg = match load_config(cli) {
        Ok(cfg) => cfg,
        Err((e, level)) => {
            let logger = Logger::stderr(level);
            logger.fatal(e);
            logger.flush();
            return ExitCode::from(EXIT_FATAL);
        }
    };
    let logger = Logger::stderr(cfg.log_level);
    #[cfg(windows)]
    if let Err(e) = job {
        logger.error(format!(
            "could not create the Job Object that stops ssh with this process; \
             ssh may outlive a killed proxy: {e}"
        ));
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            logger.fatal(format!("failed to start async runtime: {e}"));
            return ExitCode::from(EXIT_FATAL);
        }
    };
    runtime.block_on(run(cfg, logger))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::ListenPlan;
    use crate::test_support::{
        capture_access, direct_dialer, echo_roundtrip, quiet_logger, spawn_echo, Buf,
    };

    use std::net::SocketAddr;

    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    /// Warnings have a level of their own, above `INFO` and below `ERROR`.
    #[test]
    fn tls_warnings_show_at_log_level_warn() {
        let cfg = Config {
            mitm_ca_p12: Some("/ca.p12".into()),
            mitm_insecure: true,
            ..Config::default()
        };
        let log_at = |level| {
            let out = SharedOut::default();
            log_startup(&cfg, &Logger::with_writer(level, Box::new(out.clone())));
            let bytes = out.0.lock().unwrap().clone();
            String::from_utf8(bytes).unwrap()
        };
        assert_eq!(log_at(LogLevel::Error), "");
        let text = log_at(LogLevel::Warn);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(" WARN    MITM blind-trust"), "{lines:?}");
    }

    #[test]
    fn engine_gets_the_passphrase_and_not_its_file() {
        let path =
            std::env::temp_dir().join(format!("rusty-conduit-ssh-ca-pass-{}", std::process::id()));
        std::fs::write(&path, "hunter2\n").unwrap();
        let mut cfg = Config {
            mitm_ca_p12: Some("ca.p12".into()),
            mitm_ca_passphrase_file: Some(path.clone()),
            ..Config::default()
        };
        let options = resolved_mitm_options(&cfg).unwrap();
        assert_eq!(
            options.passphrase.as_ref().map(|p| p.expose()),
            Some("hunter2")
        );
        assert_eq!(options.passphrase_file, None);

        std::fs::remove_file(&path).unwrap();
        let err = resolved_mitm_options(&cfg).unwrap_err();
        assert!(err.starts_with("MITM setup failed: failed to read passphrase file "));
        // Without a CA the file is not needed, so a missing one is no error.
        cfg.mitm_ca_p12 = None;
        let options = resolved_mitm_options(&cfg).unwrap();
        assert_eq!((options.passphrase, options.passphrase_file), (None, None));
    }

    /// Origin replying with a fixed HTTP/1.1 response and then closing.
    async fn spawn_origin() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                            break;
                        }
                    }
                    sock.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin",
                    )
                    .await
                    .unwrap();
                    let _ = sock.shutdown().await;
                });
            }
        });
        addr
    }

    async fn proxied_get(proxy: SocketAddr, origin: SocketAddr) -> String {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream
            .write_all(
                format!(
                    "GET http://{origin}/x HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).await.unwrap();
        out
    }

    async fn check_plan(plan: ListenPlan) {
        let origin = spawn_origin().await;
        let (server, log) = engine_server(plan).await;
        let addr = server.local_http_addr().unwrap();
        let token = server.shutdown_token();
        let run = tokio::spawn(server.run());

        let resp = proxied_get(addr, origin).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
        assert!(resp.ends_with("origin"), "{resp}");
        let lines = log.wait_lines(1).await;
        assert!(
            lines[0].contains("proto=http mitm=false method=GET"),
            "{lines:?}"
        );

        token.cancel();
        assert!(run.await.unwrap().drained);
    }

    async fn engine_server(plan: ListenPlan) -> (Server, Buf) {
        let (access, log) = capture_access().await;
        let (http, socks) = build_engines(
            &Config::default(),
            None,
            &access,
            &quiet_logger(),
            direct_dialer(),
        );
        let handlers: Arc<dyn ProtocolHandlers> = Arc::new(EngineHandlers::new(http, socks));
        let server = Server::bind(plan, handlers, quiet_logger()).await.unwrap();
        (server, log)
    }

    /// SOCKS4 (IPv4), SOCKS4a (domain), and SOCKS5 (IPv4) round trips through the server.
    async fn check_socks_plan(plan: ListenPlan) {
        let echo = spawn_echo("127.0.0.1:0").await;
        let (server, log) = engine_server(plan).await;
        let addr = server.local_socks_addr().unwrap();
        let token = server.shutdown_token();
        let run = tokio::spawn(server.run());
        let port = echo.port().to_be_bytes();

        let mut v4 = vec![4, 1, port[0], port[1], 127, 0, 0, 1, 0];
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&v4).await.unwrap();
        let mut rep = [0u8; 8];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x5A);
        assert_eq!(echo_roundtrip(s, b"four").await, b"four");

        v4.truncate(4);
        v4.extend_from_slice(&[0, 0, 0, 1, 0]);
        v4.extend_from_slice(b"localhost\0");
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&v4).await.unwrap();
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x5A);
        assert_eq!(echo_roundtrip(s, b"four-a").await, b"four-a");

        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&[5, 1, 0]).await.unwrap();
        let mut sel = [0u8; 2];
        s.read_exact(&mut sel).await.unwrap();
        assert_eq!(sel, [5, 0]);
        s.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, port[0], port[1]])
            .await
            .unwrap();
        let mut rep5 = [0u8; 10];
        s.read_exact(&mut rep5).await.unwrap();
        assert_eq!(rep5[1], 0x00);
        assert_eq!(echo_roundtrip(s, b"five").await, b"five");

        let lines = log.wait_lines(3).await;
        for proto in ["socks4", "socks4a", "socks5"] {
            let needle = format!("proto={proto} cmd=CONNECT");
            assert!(lines.iter().any(|l| l.contains(&needle)), "{lines:?}");
        }
        assert!(lines.iter().all(|l| l.contains("status=ok")), "{lines:?}");

        token.cancel();
        assert!(run.await.unwrap().drained);
    }

    #[tokio::test]
    async fn socks_active_on_dedicated_socks_listener() {
        check_socks_plan(ListenPlan::Separate {
            http: None,
            socks: Some("127.0.0.1:0".parse().unwrap()),
        })
        .await;
    }

    #[tokio::test]
    async fn socks_active_on_multiplexed_listener() {
        check_socks_plan(ListenPlan::Multiplexed("127.0.0.1:0".parse().unwrap())).await;
    }

    #[tokio::test]
    async fn http_proxy_active_on_dedicated_http_listener() {
        check_plan(ListenPlan::Separate {
            http: Some("127.0.0.1:0".parse().unwrap()),
            socks: None,
        })
        .await;
    }

    /// MITM wiring through `build_engines` + the real server on a multiplexed port.
    #[tokio::test]
    async fn mitm_active_through_server_wiring() {
        use crate::http::client_config_with_roots;
        use crate::test_support::{self as mt, test_ca};
        use http_body_util::BodyExt;

        let origin = mt::spawn_origin().await;
        let dir = std::env::temp_dir().join(format!("rc-lib-mitm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = test_ca();
        let (cert, key) = (dir.join("ca.pem"), dir.join("ca.key"));
        std::fs::write(&cert, &ca.cert_pem).unwrap();
        std::fs::write(&key, &ca.key_pem).unwrap();
        let cfg = Config {
            mitm_ca_cert: Some(cert),
            mitm_ca_key: Some(key),
            ..Config::default()
        };
        let mut roots = rustls::RootCertStore::empty();
        roots.add(origin.ca_der.clone()).unwrap();
        let provider = crate::mitm::crypto_provider();
        let upstream = client_config_with_roots(provider.clone(), roots).unwrap();
        let state = MitmState::build(
            &cfg.mitm_options(),
            &cfg.ca_source().unwrap(),
            provider,
            upstream,
        )
        .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        let (access, log) = capture_access().await;
        let (http, socks) = build_engines(
            &cfg,
            Some(&state),
            &access,
            &quiet_logger(),
            direct_dialer(),
        );
        let handlers: Arc<dyn ProtocolHandlers> = Arc::new(EngineHandlers::new(http, socks));
        let server = Server::bind(
            ListenPlan::Multiplexed("127.0.0.1:0".parse().unwrap()),
            handlers,
            quiet_logger(),
        )
        .await
        .unwrap();
        let addr = server.local_http_addr().unwrap();
        let token = server.shutdown_token();
        let reaper = state.cache.spawn_reaper(token.clone(), quiet_logger());
        let run = tokio::spawn(server.run());

        let target = format!("localhost:{}", origin.addr.port());
        let tcp = mt::connect_through(addr, &target).await;
        let tls = mt::tls_client(tcp, &ca, "localhost", &[b"http/1.1"])
            .await
            .unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .unwrap();
        tokio::spawn(conn);
        let req = hyper::Request::get("/wired")
            .header(hyper::header::HOST, &target)
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"hit 1 GET /wired 0");
        drop(sender);

        let lines = log.wait_lines(1).await;
        assert!(
            lines[0].contains(&format!(
                "proto=https mitm=true method=GET target=https://{target}/wired status=200"
            )),
            "{lines:?}"
        );
        assert_eq!(state.cache.len(), 1);

        token.cancel();
        run.await.unwrap();
        reaper.await.unwrap();
    }

    #[tokio::test]
    async fn socks_web_guard_installed_only_with_mitm_and_flag() {
        use crate::http::client_config_with_roots;
        use crate::test_support::test_ca;

        let dir = std::env::temp_dir().join(format!("rc-lib-guard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = test_ca();
        let (cert, key) = (dir.join("ca.pem"), dir.join("ca.key"));
        std::fs::write(&cert, &ca.cert_pem).unwrap();
        std::fs::write(&key, &ca.key_pem).unwrap();
        let mut cfg = Config {
            mitm_ca_cert: Some(cert),
            mitm_ca_key: Some(key),
            socks_block_web: true,
            ..Config::default()
        };
        let provider = crate::mitm::crypto_provider();
        let upstream =
            client_config_with_roots(provider.clone(), rustls::RootCertStore::empty()).unwrap();
        let state = MitmState::build(
            &cfg.mitm_options(),
            &cfg.ca_source().unwrap(),
            provider,
            upstream,
        )
        .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let (access, _log) = capture_access().await;
        let logger = quiet_logger();
        let guarded = |http: &HttpProxy, socks: &SocksProxy| {
            (
                format!("{http:?}").contains("mitm: true"),
                format!("{socks:?}").contains("guard: true"),
            )
        };

        let (h, s) = build_engines(&cfg, Some(&state), &access, &logger, direct_dialer());
        assert_eq!(guarded(&h, &s), (true, true));
        let (h, s) = build_engines(&cfg, None, &access, &logger, direct_dialer());
        assert_eq!(
            guarded(&h, &s),
            (false, true),
            "MITM off: SOCKS web guard still active when flag is set"
        );
        cfg.socks_block_web = false;
        let (h, s) = build_engines(&cfg, Some(&state), &access, &logger, direct_dialer());
        assert_eq!(guarded(&h, &s), (true, false));
    }

    #[tokio::test]
    async fn run_is_fatal_when_tunnel_exits_with_no_reconnect() {
        let cfg = Config {
            ssh_target: Some("user@example.invalid".into()),
            ssh_bin: "/nonexistent/rusty-conduit-ssh-test-ssh".into(),
            no_reconnect: true,
            ..Config::default()
        };
        assert_eq!(run(cfg, quiet_logger()).await, ExitCode::from(EXIT_FATAL));
    }

    #[tokio::test]
    async fn http_proxy_active_on_multiplexed_listener() {
        check_plan(ListenPlan::Multiplexed("127.0.0.1:0".parse().unwrap())).await;
    }

    #[test]
    fn fd_budget_forward_only_defaults() {
        let cfg = Config::default();
        assert_eq!(fd_budget(&cfg), (4096, "--max-connections"));
    }

    #[test]
    fn fd_budget_forward_and_reverse_sums_caps() {
        let cfg = Config {
            reverse_http_port: 9,
            reverse_max_connections: 10,
            ..Config::default()
        };
        assert_eq!(
            fd_budget(&cfg),
            (4106, "--max-connections + --reverse-max-connections")
        );
    }

    #[test]
    fn fd_budget_forward_and_reverse_zero_disables() {
        let cfg = Config {
            max_connections: 0,
            reverse_http_port: 9,
            reverse_max_connections: 10,
            ..Config::default()
        };
        assert_eq!(
            fd_budget(&cfg),
            (0, "--max-connections + --reverse-max-connections")
        );
    }

    #[test]
    fn fd_budget_reverse_only() {
        let cfg = Config {
            http_port: 0,
            socks_port: 0,
            reverse_socks_port: 9,
            ..Config::default()
        };
        assert_eq!(
            fd_budget(&cfg),
            (cfg.reverse_max_connections, "--reverse-max-connections")
        );
    }

    /// Write sink shared with the test, for reading back `Logger` output.
    #[derive(Clone, Default)]
    struct SharedOut(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for SharedOut {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn missing_error_page() -> std::path::PathBuf {
        std::env::temp_dir().join("rusty-conduit-ssh-missing-error-page.html")
    }

    #[test]
    fn missing_error_page_fails_preflight_naming_the_path() {
        let missing = missing_error_page();
        let cfg = Config {
            ssh_target: Some("user@example.invalid".into()),
            error_page: Some(missing.clone()),
            ..Config::default()
        };
        cfg.validate()
            .expect("settings alone stay valid (--settings-only)");
        let err = preflight_checks(&cfg, false).unwrap_err();
        assert!(
            err.starts_with(&format!("cannot read --error-page {}", missing.display())),
            "{err}"
        );
    }

    #[tokio::test]
    async fn missing_error_page_fails_startup_with_fatal_exit() {
        let missing = missing_error_page();
        let cfg = Config {
            ssh_target: Some("user@example.invalid".into()),
            ssh_bin: "/nonexistent/rusty-conduit-ssh-test-ssh".into(),
            no_reconnect: true,
            error_page: Some(missing.clone()),
            ..Config::default()
        };
        let out = SharedOut::default();
        let logger = Logger::with_writer(LogLevel::Fatal, Box::new(out.clone()));
        assert_eq!(run(cfg, logger).await, ExitCode::from(EXIT_FATAL));
        let log = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        // The error page is checked before the `ssh` setup, so it is the reported failure.
        assert!(
            log.contains(&format!(
                "config invalid: cannot read --error-page {}",
                missing.display()
            )),
            "{log}"
        );
    }

    #[tokio::test]
    async fn build_engines_installs_the_error_page() {
        let page = std::env::temp_dir().join(format!(
            "rusty-conduit-ssh-error-page-{}.html",
            std::process::id()
        ));
        std::fs::write(&page, "<p>custom {{status}} {{reason}} [{{target}}]</p>").unwrap();
        let cfg = Config {
            error_page: Some(page.clone()),
            ..Config::default()
        };
        let (access, _buf) = capture_access().await;
        let (http, _socks) = build_engines(&cfg, None, &access, &quiet_logger(), direct_dialer());
        assert!(!http.error_page().is_builtin());
        assert_eq!(
            http.error_page().as_str(),
            "<p>custom {{status}} {{reason}} [{{target}}]</p>"
        );
        let (http, _socks) = build_engines(
            &Config::default(),
            None,
            &access,
            &quiet_logger(),
            direct_dialer(),
        );
        assert!(http.error_page().is_builtin());
        let _ = std::fs::remove_file(&page);
    }

    /// The reverse proxy renders its own errors with the template; origin responses pass
    /// through untouched.
    #[tokio::test]
    async fn reverse_proxy_uses_the_error_page() {
        let origin = spawn_origin().await;
        let cfg = Config {
            reverse_http_port: 18080,
            reverse_block: vec!["blocked.invalid".parse().unwrap()],
            ..Config::default()
        };
        let template = ErrorPageTemplate::from_template("<p>custom {{status}} [{{target}}]</p>");
        let (access, _log) = capture_access().await;
        let reverse = ReverseProxy::start(
            &cfg,
            ReverseInputs {
                auth: None,
                mitm: None,
                error_page: &template,
                block_lists: None,
            },
            &access,
            &quiet_logger(),
        )
        .await
        .unwrap()
        .expect("reverse proxy enabled");
        let addr = reverse.forwards()[0].local;

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET http://blocked.invalid/x HTTP/1.1\r\nHost: blocked.invalid\r\n\
                  Connection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert!(
            resp.ends_with("<p>custom 403 [blocked.invalid]</p>"),
            "{resp}"
        );

        let resp = proxied_get(addr, origin).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
        assert!(resp.ends_with("origin"), "{resp}");
        reverse.shutdown().await;
    }
}
