//! Configuration loading and validation.
//!
//! Sources are merged with strict precedence:
//! **CLI flags > `RUSTY_CONDUIT_SSH_*` environment variables > optional `--config` TOML file > defaults**.
//!
//! CLI flags and environment variables are both handled by `clap` (each flag declares its
//! `env` fallback, and `clap` itself prefers the flag over the variable). The resulting
//! [`CliInput`] is then layered over an optional [`FileConfig`] and the built-in defaults
//! by [`Config::merge`], and checked by [`Config::validate`].

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use clap::error::ErrorKind;
use clap::parser::ValueSource;
use clap::{ArgAction, ArgMatches, CommandFactory, FromArgMatches, Parser, Subcommand};
use serde::de::{self, Deserializer, Visitor};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::filter::{private_network_rules, FilterRule, HostFilter};
use crate::http::ErrorPageTemplate;
use crate::logging::{LogFormat, LogLevel};
use crate::mitm::{MitmOptions, UpstreamTlsVerification};
use crate::net::KeepaliveSettings;
use crate::server::ServerOptions;
use rusty_conduit_engine::blocklist::{BlocklistError, MAX_LISTS};
use rusty_conduit_engine::cli_support::blocklists::BlocklistFiles;
use rusty_conduit_engine::cli_support::file::{
    merge_auth, merge_logging, merge_mitm, AuthCliValues, AuthConfigError, AuthSettings,
    FileValueError, LoggingCliValues, MitmCliValues,
};
use rusty_conduit_engine::cli_support::secrets::{
    check_secret_file_permissions, inline_secret_warning,
};
use rusty_conduit_engine::secret::Secret;

/// The largest `--config` file that is read.
const MAX_CONFIG_FILE: usize = 4 * 1024 * 1024;
/// The largest `--mitm-ca-passphrase-file` that is read.
const MAX_PASSPHRASE_FILE: usize = 64 * 1024;

/// Default bind address.
pub const DEFAULT_BIND: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// Default HTTP/HTTPS proxy port.
pub const DEFAULT_HTTP_PORT: u16 = 3128;
/// Default SOCKS4/4a/5 proxy port.
pub const DEFAULT_SOCKS_PORT: u16 = 1080;
/// Default remote bind address of the reverse proxy (`ssh -R`).
pub const DEFAULT_REVERSE_BIND: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// Default in-memory TTL for generated MITM leaf certificates.
pub const DEFAULT_MITM_CERT_TTL: Duration = Duration::from_secs(60 * 60);
/// Smallest accepted MITM leaf certificate TTL.
pub const MIN_MITM_CERT_TTL: Duration = Duration::from_secs(10);
/// Default cap on concurrent client connections (`0` = unlimited).
pub const DEFAULT_MAX_CONNECTIONS: usize = 4096;
/// Largest accepted TCP keepalive idle time / probe interval (Linux caps both at 32767s).
pub const MAX_TCP_KEEPALIVE_DURATION: Duration = Duration::from_secs(32_767);
/// Largest accepted TCP keepalive probe count (Linux caps `TCP_KEEPCNT` at 127).
pub const MAX_TCP_KEEPALIVE_RETRIES: u32 = 127;
/// Default cap on cached MITM leaf certificates (`0` = unlimited).
pub const DEFAULT_MITM_CERT_CACHE_MAX_ENTRIES: usize = 10_240;
/// Default `ssh` executable.
pub const DEFAULT_SSH_BIN: &str = "ssh";
/// Default bind address of the local `ssh -D` SOCKS listener.
pub const DEFAULT_SSH_SOCKS_BIND: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// Default `ssh -D` port (`0` = pick an ephemeral port).
pub const DEFAULT_SSH_SOCKS_PORT: u16 = 0;
/// Default `ServerAliveInterval`.
pub const DEFAULT_SSH_SERVER_ALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// Default `ServerAliveCountMax`.
pub const DEFAULT_SSH_SERVER_ALIVE_COUNT_MAX: u32 = 3;
/// Default delay before the first reconnect attempt.
pub const DEFAULT_RECONNECT_INITIAL_DELAY: Duration = Duration::from_secs(1);
/// Default upper bound of the reconnect backoff.
pub const DEFAULT_RECONNECT_MAX_DELAY: Duration = Duration::from_secs(30);
/// Default time allowed for the tunnel to become ready.
pub const DEFAULT_SSH_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Which SSH client runs the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SshBackend {
    /// The built-in client, unless an option that only OpenSSH has is set.
    #[default]
    Auto,
    /// The built-in client ([`crate::russh_tunnel`]), which opens no local tunnel port.
    Russh,
    /// The system `ssh` program ([`crate::ssh`]).
    Openssh,
}

impl SshBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Russh => "russh",
            Self::Openssh => "openssh",
        }
    }
}

impl fmt::Display for SshBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SshBackend {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "russh" => Ok(Self::Russh),
            "openssh" => Ok(Self::Openssh),
            _ => Err(format!(
                "invalid SSH backend {s:?} (expected auto, russh, or openssh)"
            )),
        }
    }
}

impl<'de> Deserialize<'de> for SshBackend {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

/// IP family used by the `ssh` client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SshIpVersion {
    /// Force IPv4 (`ssh -4`).
    V4,
    /// Force IPv6 (`ssh -6`).
    V6,
    /// Let `ssh` choose.
    Auto,
}

impl SshIpVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V4 => "4",
            Self::V6 => "6",
            Self::Auto => "auto",
        }
    }
}

impl fmt::Display for SshIpVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SshIpVersion {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "4" => Ok(Self::V4),
            "6" => Ok(Self::V6),
            "auto" => Ok(Self::Auto),
            _ => Err(format!(
                "invalid SSH IP version {s:?} (expected 4, 6, or auto)"
            )),
        }
    }
}

/// Accepts TOML `ip_version = 4`, `ip_version = "4"`, and `ip_version = "auto"`.
impl<'de> Deserialize<'de> for SshIpVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct IpVersionVisitor;

        impl Visitor<'_> for IpVersionVisitor {
            type Value = SshIpVersion;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("4, 6, or \"auto\"")
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                v.to_string().parse().map_err(E::custom)
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                v.to_string().parse().map_err(E::custom)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                v.parse().map_err(E::custom)
            }
        }

        deserializer.deserialize_any(IpVersionVisitor)
    }
}

/// `--ssh-jump-password-file HOST=PATH`: the password file of one jump host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumpPasswordFile {
    /// `[user@]host[:port]`, as it would be written for `ssh -J`.
    pub host: String,
    pub path: PathBuf,
}

impl FromStr for JumpPasswordFile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.split_once('=') {
            Some((host, path)) if !host.trim().is_empty() && !path.is_empty() => Ok(Self {
                host: host.trim().to_owned(),
                path: path.into(),
            }),
            _ => Err("expected HOST=PATH, for example alice@jump.example.com=/path".into()),
        }
    }
}

/// Errors raised while loading or validating configuration. Every variant is `FATAL`.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    ReadFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse config file {path}: {message}")]
    ParseFile { path: PathBuf, message: String },
    #[error("invalid value for `{key}` in config file: {message}")]
    InvalidFileValue { key: &'static str, message: String },
    #[error(
        "http_port, socks_port, reverse_http_port, and reverse_socks_port are all 0: at least one listener must be enabled"
    )]
    NoListeners,
    #[error(
        "ambiguous MITM CA source: --mitm-ca-p12 cannot be combined with --mitm-ca-cert or --mitm-ca-key"
    )]
    AmbiguousCaSource,
    #[error("incomplete PEM MITM CA: --mitm-ca-cert and --mitm-ca-key must be provided together")]
    IncompletePemCa,
    #[error(
        "conflicting passphrase sources: use only one of --mitm-ca-passphrase and --mitm-ca-passphrase-file"
    )]
    ConflictingPassphrase,
    #[error("--mitm-cert-ttl must be at least 10s (got {})", humantime::format_duration(*.0))]
    CertTtlTooShort(Duration),
    #[error("failed to read passphrase file {path}: {source}")]
    ReadPassphraseFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "missing SSH target: pass [TARGET], --target, RUSTY_CONDUIT_SSH_TARGET, or ssh.target"
    )]
    MissingSshTarget,
    #[error("SSH target must not be empty")]
    EmptySshTarget,
    #[error(
        "--reconnect-initial-delay ({}) must not exceed --reconnect-max-delay ({})",
        humantime::format_duration(*.initial),
        humantime::format_duration(*.max)
    )]
    ReconnectDelayOrder { initial: Duration, max: Duration },
    #[error("invalid TCP keepalive setting: {0}")]
    InvalidKeepalive(String),
    #[error("invalid --mitm-insecure-host rule {rule:?}: {message}")]
    InvalidMitmInsecureHost { rule: String, message: String },
    #[error("invalid --mitm-bypass-host rule {rule:?}: {message}")]
    InvalidMitmBypassHost { rule: String, message: String },
    #[error("--block-list: {0}")]
    BlockLists(BlocklistError),
    #[error("--reverse-block-list: {0}")]
    ReverseBlockLists(BlocklistError),
    #[error(transparent)]
    Auth(#[from] AuthConfigError),
    #[error(
        "--ssh-backend russh cannot be combined with {}, which only OpenSSH has; use --ssh-backend \
         openssh or auto",
        .0.join(", ")
    )]
    OpensshOnlyOptions(Vec<&'static str>),
    #[error(
        "--ssh-known-hosts applies only to the built-in SSH client, but this configuration uses \
         OpenSSH ({0}); set UserKnownHostsFile in the SSH config instead"
    )]
    KnownHostsNeedsRussh(String),
}

/// Subcommands. Without one, the proxy runs.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Command {
    /// Validate the configuration (flags, environment, and --config file), the files it names
    /// (MITM CA, blocklists, log paths, SSH key, password, and known_hosts files), then exit 0/1.
    /// Never connects to the SSH server, and runs no program unless --check-ssh is given
    Validate {
        /// SSH destination to validate with (same as the positional TARGET)
        #[arg(value_name = "TARGET")]
        target: Option<String>,
        /// Check the settings only; skip the files they name (for checking a config away from the
        /// host it runs on)
        #[arg(long)]
        settings_only: bool,
        /// With OpenSSH, also run `ssh -V` and `ssh -G` for the target. This runs the --ssh-bin
        /// program and any `Match exec` command in the SSH config, so use it only with a
        /// configuration you trust
        #[arg(long, conflicts_with = "settings_only")]
        check_ssh: bool,
    },
}

/// The version `--version` reports: the release tag (without its leading `v`, pre-release
/// suffix kept) when built with `CONDUIT_RELEASE_VERSION` set, else `<CARGO_PKG_VERSION>-dev`.
pub fn app_version() -> &'static str {
    rusty_conduit_engine::app_version!()
}

rusty_conduit_engine::shared_cli_flags!(env_prefix = "RUSTY_CONDUIT_SSH_", reverse_proxy = true);

/// Raw command-line / environment input (`clap` derive with `env` fallbacks).
#[derive(Debug, Clone, Default, Parser)]
#[command(
    name = "rusty-conduit-ssh",
    version = app_version(),
    about = "Lightweight HTTP/HTTPS and SOCKS4/4a/5 proxy that sends all upstream traffic and DNS through an auto-reconnecting SSH tunnel, with optional HTTPS MITM inspection",
    long_about = "Lightweight HTTP/HTTPS and SOCKS4/4a/5 proxy that sends all upstream traffic and DNS through an auto-reconnecting SSH tunnel, with optional HTTPS MITM inspection.\n\n\
                  Precedence: CLI flags > RUSTY_CONDUIT_SSH_* environment variables > --config TOML file > defaults.",
    after_help = concat!(
        "Website: ",
        env!("CARGO_PKG_HOMEPAGE"),
        "\nSource:  ",
        env!("CARGO_PKG_REPOSITORY")
    )
)]
pub struct CliArgs {
    #[command(subcommand)]
    pub command: Option<Command>,

    /// SSH destination, as accepted by `ssh` (host, user@host, or a ~/.ssh/config alias)
    #[arg(value_name = "TARGET")]
    pub target: Option<String>,

    /// SSH destination, as an option (alternative to the positional TARGET)
    #[arg(
        long = "target",
        value_name = "TARGET",
        env = "RUSTY_CONDUIT_SSH_TARGET"
    )]
    pub target_option: Option<String>,

    #[command(flatten)]
    pub config_flag: SharedConfigFlag,

    #[command(flatten)]
    pub listen: SharedListenFlags,

    #[command(flatten)]
    pub auth: SharedAuthFlags,

    #[command(flatten)]
    pub connection: SharedConnectionFlags,

    /// Start even when a --block-list file is missing or unusable; it blocks nothing until it can
    /// be read. Until every file has loaded, --allow stays an allowlist. Also applies to
    /// --reverse-block-list and --reverse-allow
    #[arg(
        long,
        env = "RUSTY_CONDUIT_SSH_ALLOW_MISSING_BLOCK_LIST",
        action = ArgAction::SetTrue,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub allow_missing_block_list: bool,

    /// Remote bind IP on the SSH target for the reverse proxy (ssh -R) [default: 127.0.0.1]
    #[arg(long, value_name = "IP", env = "RUSTY_CONDUIT_SSH_REVERSE_BIND")]
    pub reverse_bind: Option<IpAddr>,

    /// Remote HTTP/HTTPS proxy port on the SSH target (egress via this machine), 0 to disable [default: 0]
    #[arg(long, value_name = "PORT", env = "RUSTY_CONDUIT_SSH_REVERSE_HTTP_PORT")]
    pub reverse_http_port: Option<u16>,

    /// Remote SOCKS4/4a/5 proxy port on the SSH target (egress via this machine), 0 to disable [default: 0]
    #[arg(
        long,
        value_name = "PORT",
        env = "RUSTY_CONDUIT_SSH_REVERSE_SOCKS_PORT"
    )]
    pub reverse_socks_port: Option<u16>,

    /// Maximum concurrent reverse proxy client connections, 0 = unlimited [default: same as --max-connections]
    #[arg(
        long,
        value_name = "N",
        env = "RUSTY_CONDUIT_SSH_REVERSE_MAX_CONNECTIONS"
    )]
    pub reverse_max_connections: Option<usize>,

    /// Allowlist of destinations for the reverse proxy (IP, CIDR, FQDN, or *.domain); repeatable or comma-separated.
    /// When combined with --reverse-block, serves as exceptions to the reverse blocklist.
    #[arg(
        long,
        value_name = "RULE",
        value_delimiter = ',',
        env = "RUSTY_CONDUIT_SSH_REVERSE_ALLOW"
    )]
    pub reverse_allow: Vec<FilterRule>,

    /// Blocklist of destinations for the reverse proxy (IP, CIDR, FQDN, or *.domain); repeatable or comma-separated.
    /// Combine with --reverse-allow to carve out exceptions.
    #[arg(
        long,
        value_name = "RULE",
        value_delimiter = ',',
        env = "RUSTY_CONDUIT_SSH_REVERSE_BLOCK"
    )]
    pub reverse_block: Vec<FilterRule>,

    /// Blocklist file for the reverse proxy: domain list, hosts file, or AdGuard DNS filter; repeatable or comma-separated.
    /// Re-read when it changes. Use --reverse-allow for exceptions.
    #[arg(
        long,
        value_name = "PATH",
        value_delimiter = ',',
        env = "RUSTY_CONDUIT_SSH_REVERSE_BLOCK_LIST"
    )]
    pub reverse_block_list: Vec<PathBuf>,

    /// Block private, loopback, link-local, and CGNAT networks for the reverse proxy.
    /// Same as adding them to --reverse-block, so --reverse-allow then only lists exceptions.
    #[arg(
        long,
        env = "RUSTY_CONDUIT_SSH_REVERSE_BLOCK_PRIVATE",
        action = ArgAction::SetTrue,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub reverse_block_private: bool,

    #[command(flatten)]
    pub mitm_log: SharedMitmLogFlags,

    /// SSH client: russh (built in, opens no local tunnel port), openssh (the system ssh program), or
    /// auto, which is russh unless --ssh-bin, --ssh-config, --ssh-socks-bind, --ssh-socks-port, or extra
    /// SSH arguments are set [default: auto]
    #[arg(long, value_name = "BACKEND", env = "RUSTY_CONDUIT_SSH_SSH_BACKEND")]
    pub ssh_backend: Option<SshBackend>,

    /// known_hosts file with the accepted SSH host keys, for the built-in client [default:
    /// ~/.ssh/known_hosts and /etc/ssh/ssh_known_hosts]
    #[arg(long, value_name = "PATH", env = "RUSTY_CONDUIT_SSH_SSH_KNOWN_HOSTS")]
    pub ssh_known_hosts: Option<PathBuf>,

    /// Path or name of the ssh executable [default: ssh]
    #[arg(long, value_name = "PATH", env = "RUSTY_CONDUIT_SSH_SSH_BIN")]
    pub ssh_bin: Option<PathBuf>,

    /// Local bind address for the ssh -D SOCKS listener [default: 127.0.0.1]
    #[arg(long, value_name = "IP", env = "RUSTY_CONDUIT_SSH_SSH_SOCKS_BIND")]
    pub ssh_socks_bind: Option<IpAddr>,

    /// Local port for the ssh -D SOCKS listener, 0 = ephemeral [default: 0]
    #[arg(long, value_name = "PORT", env = "RUSTY_CONDUIT_SSH_SSH_SOCKS_PORT")]
    pub ssh_socks_port: Option<u16>,

    /// IP family for the ssh client: 4, 6, or auto [default: 4]
    #[arg(long, value_name = "VERSION", env = "RUSTY_CONDUIT_SSH_SSH_IP_VERSION")]
    pub ssh_ip_version: Option<SshIpVersion>,

    /// Remote SSH port (ssh -p)
    #[arg(
        short = 'p',
        long,
        value_name = "PORT",
        env = "RUSTY_CONDUIT_SSH_SSH_PORT"
    )]
    pub ssh_port: Option<u16>,

    /// SSH identity file (ssh -i)
    #[arg(
        short = 'i',
        long,
        value_name = "PATH",
        env = "RUSTY_CONDUIT_SSH_SSH_IDENTITY"
    )]
    pub ssh_identity: Option<PathBuf>,

    /// File containing the SSH login password (trailing newline is trimmed)
    #[arg(long, value_name = "PATH", env = "RUSTY_CONDUIT_SSH_SSH_PASSWORD_FILE")]
    pub ssh_password_file: Option<PathBuf>,

    /// File containing the SSH login password of one jump host; repeatable or comma-separated
    #[arg(
        long,
        value_name = "HOST=PATH",
        env = "RUSTY_CONDUIT_SSH_SSH_JUMP_PASSWORD_FILE",
        value_delimiter = ','
    )]
    pub ssh_jump_password_file: Vec<JumpPasswordFile>,

    /// Also answer keyboard-interactive password prompts from the SSH password files, for servers
    /// without plain password login
    #[arg(
        long,
        env = "RUSTY_CONDUIT_SSH_SSH_ALLOW_KBD_INTERACTIVE",
        action = ArgAction::SetTrue,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub ssh_allow_kbd_interactive: bool,

    /// SSH client config file (ssh -F)
    #[arg(
        short = 'F',
        long,
        value_name = "PATH",
        env = "RUSTY_CONDUIT_SSH_SSH_CONFIG"
    )]
    pub ssh_config: Option<PathBuf>,

    /// SSH jump host(s) (ssh -J)
    #[arg(
        short = 'J',
        long,
        value_name = "HOST",
        env = "RUSTY_CONDUIT_SSH_SSH_JUMP"
    )]
    pub ssh_jump: Option<String>,

    /// SSH ServerAliveInterval, e.g. 15s [default: 15s]
    #[arg(
        long,
        value_name = "DURATION",
        env = "RUSTY_CONDUIT_SSH_SSH_SERVER_ALIVE_INTERVAL",
        value_parser = humantime::parse_duration
    )]
    pub ssh_server_alive_interval: Option<Duration>,

    /// SSH ServerAliveCountMax [default: 3]
    #[arg(
        long,
        value_name = "N",
        env = "RUSTY_CONDUIT_SSH_SSH_SERVER_ALIVE_COUNT_MAX"
    )]
    pub ssh_server_alive_count_max: Option<u32>,

    /// Exit when the SSH tunnel drops instead of reconnecting
    #[arg(
        long,
        env = "RUSTY_CONDUIT_SSH_NO_RECONNECT",
        action = ArgAction::SetTrue,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub no_reconnect: bool,

    /// Delay before the first reconnect attempt [default: 1s]
    #[arg(
        long,
        value_name = "DURATION",
        env = "RUSTY_CONDUIT_SSH_RECONNECT_INITIAL_DELAY",
        value_parser = humantime::parse_duration
    )]
    pub reconnect_initial_delay: Option<Duration>,

    /// Upper bound of the reconnect backoff [default: 30s]
    #[arg(
        long,
        value_name = "DURATION",
        env = "RUSTY_CONDUIT_SSH_RECONNECT_MAX_DELAY",
        value_parser = humantime::parse_duration
    )]
    pub reconnect_max_delay: Option<Duration>,

    /// Time allowed for the SSH tunnel to become ready [default: 30s]
    #[arg(
        long,
        value_name = "DURATION",
        env = "RUSTY_CONDUIT_SSH_SSH_STARTUP_TIMEOUT",
        value_parser = humantime::parse_duration
    )]
    pub ssh_startup_timeout: Option<Duration>,

    /// Extra arguments passed to ssh verbatim (after `--`)
    #[arg(last = true, value_name = "SSH_ARGS")]
    pub ssh_args: Vec<String>,
}

/// Parsed CLI/env input plus the provenance details that `clap` alone does not expose.
#[derive(Debug, Clone, Default)]
pub struct CliInput {
    pub args: CliArgs,
    /// `--mitm-ca-passphrase` came from an actual command-line argument (not the env var).
    pub passphrase_from_cli: bool,
    /// `--auth-password` came from an actual command-line argument (not the env var).
    pub auth_password_from_cli: bool,
    /// `--socks-block-web` was explicitly provided (CLI or env).
    pub socks_block_web_explicit: bool,
    /// Resolved CLI/env value for `--socks-block-web` when `socks_block_web_explicit` is true.
    pub socks_block_web_value: bool,
    /// `--no-reconnect` was explicitly provided (CLI or env), so it overrides TOML.
    pub no_reconnect_explicit: bool,
    /// `--ssh-allow-kbd-interactive` was explicitly provided (CLI or env), so it overrides TOML.
    pub ssh_allow_kbd_interactive_explicit: bool,
}

impl CliInput {
    /// Parse the process arguments and environment; prints help/version or usage errors and exits.
    pub fn parse() -> Self {
        let matches = CliArgs::command().get_matches();
        Self::from_matches(&matches).unwrap_or_else(|e| e.exit())
    }

    /// Parse an explicit argument list (the environment is still consulted for `env` fallbacks).
    pub fn try_parse_from<I, T>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let matches = CliArgs::command().try_get_matches_from(args)?;
        Self::from_matches(&matches)
    }

    fn from_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        if matches.value_source("target") == Some(ValueSource::CommandLine)
            && matches.value_source("target_option") == Some(ValueSource::CommandLine)
        {
            return Err(CliArgs::command().error(
                ErrorKind::ArgumentConflict,
                "the positional TARGET cannot be combined with --target",
            ));
        }
        let args = CliArgs::from_arg_matches(matches)?;
        let passphrase_from_cli =
            matches.value_source("mitm_ca_passphrase") == Some(ValueSource::CommandLine);
        let auth_password_from_cli =
            matches.value_source("auth_password") == Some(ValueSource::CommandLine);
        let socks_block_web_explicit = matches!(
            matches.value_source("socks_block_web"),
            Some(ValueSource::CommandLine | ValueSource::EnvVariable)
        );
        let socks_block_web_value = args.mitm_log.socks_block_web;
        let no_reconnect_explicit = matches!(
            matches.value_source("no_reconnect"),
            Some(ValueSource::CommandLine | ValueSource::EnvVariable)
        );
        let ssh_allow_kbd_interactive_explicit = matches!(
            matches.value_source("ssh_allow_kbd_interactive"),
            Some(ValueSource::CommandLine | ValueSource::EnvVariable)
        );
        Ok(Self {
            args,
            passphrase_from_cli,
            auth_password_from_cli,
            socks_block_web_explicit,
            socks_block_web_value,
            no_reconnect_explicit,
            ssh_allow_kbd_interactive_explicit,
        })
    }
}

/// Top-level TOML configuration file layout.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub bind: Option<IpAddr>,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub max_connections: Option<usize>,
    /// Human-readable duration such as `60s` or `2m`; `"0"` disables keepalive.
    pub tcp_keepalive: Option<String>,
    /// Human-readable duration such as `10s`.
    pub tcp_keepalive_interval: Option<String>,
    pub tcp_keepalive_retries: Option<u32>,
    pub allow: Option<Vec<String>>,
    pub block: Option<Vec<String>>,
    /// Blocklist files for the forward proxy, used exactly as written.
    pub block_lists: Option<Vec<PathBuf>>,
    /// Start even when a file of `block_lists` or `reverse.block_lists` cannot be used.
    pub allow_missing_block_list: Option<bool>,
    /// Block private, loopback, link-local, and CGNAT networks, like `block` rules.
    pub block_private: Option<bool>,
    /// Reject HTTP/HTTPS traffic over SOCKS4/4a/5 (works with or without MITM).
    pub socks_block_web: Option<bool>,
    /// HTML template file for proxy-generated HTTP error pages.
    pub error_page: Option<PathBuf>,
    /// Credentials that clients of the forward and reverse proxies must present.
    pub auth: Option<FileAuthConfig>,
    #[serde(default)]
    pub mitm: FileMitmConfig,
    #[serde(default)]
    pub logging: FileLoggingConfig,
    #[serde(default)]
    pub ssh: FileSshConfig,
    #[serde(default)]
    pub reverse: FileReverseConfig,
}

/// `[reverse]` table of the TOML configuration file.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FileReverseConfig {
    pub bind: Option<IpAddr>,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    /// Unset means the forward `max_connections` applies.
    pub max_connections: Option<usize>,
    pub allow: Option<Vec<String>>,
    pub block: Option<Vec<String>>,
    /// Blocklist files for the reverse proxy, used exactly as written.
    pub block_lists: Option<Vec<PathBuf>>,
    /// Block private, loopback, link-local, and CGNAT networks, like `block` rules.
    pub block_private: Option<bool>,
}

/// The `[auth]`, `[mitm]`, and `[logging]` tables, shared with the other rusty-conduit CLIs.
pub use rusty_conduit_engine::cli_support::file::{
    FileAuthConfig, FileLoggingConfig, FileMitmConfig,
};

/// `[ssh]` table of the TOML configuration file.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FileSshConfig {
    pub target: Option<String>,
    /// `auto`, `russh`, or `openssh`.
    pub backend: Option<SshBackend>,
    /// known_hosts file for the built-in client.
    pub known_hosts: Option<PathBuf>,
    pub bin: Option<PathBuf>,
    pub socks_bind: Option<IpAddr>,
    pub socks_port: Option<u16>,
    pub ip_version: Option<SshIpVersion>,
    pub port: Option<u16>,
    pub identity: Option<PathBuf>,
    pub password_file: Option<PathBuf>,
    /// Jump host to password file.
    pub jump_password_files: Option<BTreeMap<String, PathBuf>>,
    /// Also answer keyboard-interactive password prompts from the password files.
    pub allow_kbd_interactive: Option<bool>,
    pub config: Option<PathBuf>,
    pub jump: Option<String>,
    /// Human-readable duration such as `15s`.
    pub server_alive_interval: Option<String>,
    pub server_alive_count_max: Option<u32>,
    pub no_reconnect: Option<bool>,
    /// Human-readable duration such as `1s`.
    pub reconnect_initial_delay: Option<String>,
    /// Human-readable duration such as `30s`.
    pub reconnect_max_delay: Option<String>,
    /// Human-readable duration such as `30s`.
    pub startup_timeout: Option<String>,
    pub extra_args: Option<Vec<String>>,
}

/// Parse an optional list of filter rules from the TOML file.
fn file_filter_rules(
    key: &'static str,
    values: Option<Vec<String>>,
) -> Result<Vec<FilterRule>, ConfigError> {
    match values {
        None => Ok(Vec::new()),
        Some(list) => list
            .into_iter()
            .map(|raw| {
                raw.parse::<FilterRule>()
                    .map_err(|message| ConfigError::InvalidFileValue { key, message })
            })
            .collect(),
    }
}

/// Parse an optional human-readable duration from the TOML file.
fn file_duration(key: &'static str, value: Option<&str>) -> Result<Option<Duration>, ConfigError> {
    value
        .map(|s| {
            humantime::parse_duration(s).map_err(|e| ConfigError::InvalidFileValue {
                key,
                message: format!("{s:?}: {e}"),
            })
        })
        .transpose()
}

/// Read a regular file of at most `max` bytes as UTF-8. The text is wiped when dropped, because
/// both files read here can hold the CA passphrase.
pub(crate) fn read_bounded(path: &Path, max: usize) -> io::Result<Zeroizing<String>> {
    let too_large = || io::Error::other(format!("larger than {} KiB", max / 1024));
    let check = |metadata: fs::Metadata| {
        if !metadata.is_file() {
            Err(io::Error::other("not a regular file"))
        } else if metadata.len() > max as u64 {
            Err(too_large())
        } else {
            Ok(())
        }
    };
    // Before opening, because that alone can block on a FIFO; and again on what was opened.
    check(fs::metadata(path)?)?;
    let file = fs::File::open(path)?;
    check(file.metadata()?)?;
    // Allocated once: a buffer that grows leaves copies behind that are not wiped.
    let mut text = Zeroizing::new(String::with_capacity(max + 1));
    // The file can have grown since the check.
    file.take(max as u64 + 1).read_to_string(&mut text)?;
    if text.len() > max {
        return Err(too_large());
    }
    Ok(text)
}

impl FileConfig {
    /// Parse TOML text.
    pub fn from_toml_str(text: &str, path: &Path) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|e| ConfigError::ParseFile {
            path: path.to_path_buf(),
            message: e.to_string(),
        })
    }

    /// Read and parse a TOML file: a regular file of at most 4 MiB.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = read_bounded(path, MAX_CONFIG_FILE).map_err(|source| ConfigError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&text, path)
    }

    /// Names of the settings that hold a secret in clear text in this file.
    fn inline_secrets(&self) -> Vec<String> {
        let auth_password = self.auth.as_ref().and_then(|a| a.password.as_ref());
        [
            ("auth.password", auth_password),
            ("mitm.ca_passphrase", self.mitm.ca_passphrase.as_ref()),
        ]
        .into_iter()
        .filter(|(_, secret)| secret.is_some())
        .map(|(key, _)| key.to_string())
        .collect()
    }
}

/// Where the MITM CA comes from (only present when MITM mode is ON).
pub use crate::mitm::CaSource;

/// Fully merged configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct Config {
    pub config_path: Option<PathBuf>,
    pub bind: IpAddr,
    pub http_port: u16,
    pub socks_port: u16,
    /// Credentials that clients of both proxies must present (off by default). `Debug` redacts
    /// the password.
    pub auth: AuthSettings,
    /// Maximum concurrent client connections (`0` = unlimited).
    pub max_connections: usize,
    /// Idle time before TCP keepalive probes start (`0` = keepalive disabled). Applies to
    /// both the forward and reverse proxies.
    pub tcp_keepalive: Duration,
    /// Time between unanswered TCP keepalive probes.
    pub tcp_keepalive_interval: Duration,
    /// Unanswered TCP keepalive probes before the OS closes the connection.
    pub tcp_keepalive_retries: u32,
    /// Forward proxy destination allowlist (exceptions to `block` when both are set).
    pub allow: Vec<FilterRule>,
    /// Forward proxy destination blocklist (combine with `allow` to carve out exceptions).
    pub block: Vec<FilterRule>,
    /// Blocklist files for the forward proxy. With at least one, `allow` holds exceptions to
    /// the lists and is never an allowlist.
    pub block_lists: Vec<PathBuf>,
    /// Start even when a file of `block_lists` or `reverse_block_lists` cannot be used.
    pub allow_missing_block_list: bool,
    /// Block [`crate::filter::private_network_rules`] as well, as if they were in `block`.
    pub block_private: bool,
    /// Remote bind address for `ssh -R` on the SSH target.
    pub reverse_bind: IpAddr,
    /// Remote HTTP/HTTPS reverse proxy port (`0` = disabled).
    pub reverse_http_port: u16,
    /// Remote SOCKS4/4a/5 reverse proxy port (`0` = disabled).
    pub reverse_socks_port: u16,
    /// Maximum concurrent reverse proxy client connections (`0` = unlimited). When no layer
    /// sets it, it takes the resolved `max_connections`.
    pub reverse_max_connections: usize,
    /// Reverse proxy destination allowlist (exceptions to `reverse_block` when both are set).
    pub reverse_allow: Vec<FilterRule>,
    /// Reverse proxy destination blocklist (combine with `reverse_allow` to carve out exceptions).
    pub reverse_block: Vec<FilterRule>,
    /// Blocklist files for the reverse proxy; `reverse_allow` holds exceptions to them.
    pub reverse_block_lists: Vec<PathBuf>,
    /// Block [`crate::filter::private_network_rules`] as well, as if they were in `reverse_block`.
    pub reverse_block_private: bool,
    pub mitm_ca_cert: Option<PathBuf>,
    pub mitm_ca_key: Option<PathBuf>,
    pub mitm_ca_p12: Option<PathBuf>,
    pub mitm_ca_passphrase: Option<Secret>,
    pub mitm_ca_passphrase_file: Option<PathBuf>,
    pub mitm_cert_ttl: Duration,
    /// Maximum cached MITM leaf certificates (`0` = unlimited).
    pub mitm_cert_cache_max_entries: usize,
    /// Upstream TLS verification is skipped for MITM targets matching these rules
    /// (`FilterRule` syntax; checked by [`Config::validate`]).
    pub mitm_insecure_hosts: Vec<String>,
    /// MITM interception is skipped (opaque `CONNECT` tunnel) for destinations matching these
    /// rules (`FilterRule` syntax; checked by [`Config::validate`]).
    pub mitm_bypass_hosts: Vec<String>,
    /// Blind trust: upstream TLS verification is skipped for every MITM target.
    pub mitm_insecure: bool,
    pub socks_block_web: bool,
    /// HTML template for proxy-generated HTTP error pages (`None` = built-in page).
    pub error_page: Option<PathBuf>,
    pub log_level: LogLevel,
    pub log_format: LogFormat,
    pub http_access_log: Option<PathBuf>,
    pub socks_log: Option<PathBuf>,
    /// The passphrase was supplied as a CLI argument (triggers an `INFO` notice).
    pub passphrase_from_cli: bool,
    /// The inbound password was supplied as a CLI argument (triggers a warning).
    pub auth_password_from_cli: bool,
    /// Settings that hold a secret in clear text in the config file (names only).
    pub file_secrets: Vec<String>,
    /// Notices produced while merging the config file (for example a deprecated key).
    pub file_notices: Vec<String>,
    /// SSH destination; required by [`Config::validate`].
    pub ssh_target: Option<String>,
    pub ssh_backend: SshBackend,
    /// known_hosts file for the built-in client (`None` = the standard files).
    pub ssh_known_hosts: Option<PathBuf>,
    /// Options only OpenSSH has that a flag, variable, or file set, even to their default value.
    /// See [`Config::openssh_only_options`].
    pub openssh_options_set: Vec<&'static str>,
    pub ssh_bin: PathBuf,
    pub ssh_socks_bind: IpAddr,
    /// Local `ssh -D` port (`0` = ephemeral).
    pub ssh_socks_port: u16,
    pub ssh_ip_version: SshIpVersion,
    pub ssh_port: Option<u16>,
    pub ssh_identity: Option<PathBuf>,
    pub ssh_password_file: Option<PathBuf>,
    pub ssh_jump_password_files: Vec<JumpPasswordFile>,
    /// Also answer keyboard-interactive password prompts from the password files.
    pub ssh_allow_kbd_interactive: bool,
    pub ssh_config: Option<PathBuf>,
    pub ssh_jump: Option<String>,
    pub ssh_server_alive_interval: Duration,
    pub ssh_server_alive_count_max: u32,
    pub no_reconnect: bool,
    pub reconnect_initial_delay: Duration,
    pub reconnect_max_delay: Duration,
    pub ssh_startup_timeout: Duration,
    /// Arguments passed to `ssh` verbatim; may carry sensitive values, so never logged.
    pub ssh_extra_args: Vec<String>,
}

// Written by hand because `ssh_extra_args` can hold secrets.
impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("config_path", &self.config_path)
            .field("bind", &self.bind)
            .field("http_port", &self.http_port)
            .field("socks_port", &self.socks_port)
            .field("auth", &self.auth)
            .field("max_connections", &self.max_connections)
            .field("tcp_keepalive", &self.tcp_keepalive)
            .field("tcp_keepalive_interval", &self.tcp_keepalive_interval)
            .field("tcp_keepalive_retries", &self.tcp_keepalive_retries)
            .field("block_lists", &self.block_lists)
            .field("allow_missing_block_list", &self.allow_missing_block_list)
            .field("block_private", &self.block_private)
            .field("reverse_bind", &self.reverse_bind)
            .field("reverse_http_port", &self.reverse_http_port)
            .field("reverse_socks_port", &self.reverse_socks_port)
            .field("reverse_max_connections", &self.reverse_max_connections)
            .field("reverse_block_lists", &self.reverse_block_lists)
            .field("reverse_block_private", &self.reverse_block_private)
            .field("mitm_ca_cert", &self.mitm_ca_cert)
            .field("mitm_ca_key", &self.mitm_ca_key)
            .field("mitm_ca_p12", &self.mitm_ca_p12)
            .field("mitm_ca_passphrase", &self.mitm_ca_passphrase)
            .field("mitm_ca_passphrase_file", &self.mitm_ca_passphrase_file)
            .field("mitm_cert_ttl", &self.mitm_cert_ttl)
            .field(
                "mitm_cert_cache_max_entries",
                &self.mitm_cert_cache_max_entries,
            )
            .field("mitm_insecure_hosts", &self.mitm_insecure_hosts)
            .field("mitm_bypass_hosts", &self.mitm_bypass_hosts)
            .field("mitm_insecure", &self.mitm_insecure)
            .field("socks_block_web", &self.socks_block_web)
            .field("error_page", &self.error_page)
            .field("log_level", &self.log_level)
            .field("log_format", &self.log_format)
            .field("http_access_log", &self.http_access_log)
            .field("socks_log", &self.socks_log)
            .field("passphrase_from_cli", &self.passphrase_from_cli)
            .field("auth_password_from_cli", &self.auth_password_from_cli)
            .field("file_secrets", &self.file_secrets)
            .field("file_notices", &self.file_notices)
            .field("ssh_target", &self.ssh_target)
            .field("ssh_backend", &self.ssh_backend)
            .field("ssh_known_hosts", &self.ssh_known_hosts)
            .field("openssh_options_set", &self.openssh_options_set)
            .field("ssh_bin", &self.ssh_bin)
            .field("ssh_socks_bind", &self.ssh_socks_bind)
            .field("ssh_socks_port", &self.ssh_socks_port)
            .field("ssh_ip_version", &self.ssh_ip_version)
            .field("ssh_port", &self.ssh_port)
            .field("ssh_identity", &self.ssh_identity)
            .field("ssh_password_file", &self.ssh_password_file)
            .field("ssh_jump_password_files", &self.ssh_jump_password_files)
            .field("ssh_allow_kbd_interactive", &self.ssh_allow_kbd_interactive)
            .field("ssh_config", &self.ssh_config)
            .field("ssh_jump", &self.ssh_jump)
            .field("ssh_server_alive_interval", &self.ssh_server_alive_interval)
            .field(
                "ssh_server_alive_count_max",
                &self.ssh_server_alive_count_max,
            )
            .field("no_reconnect", &self.no_reconnect)
            .field("reconnect_initial_delay", &self.reconnect_initial_delay)
            .field("reconnect_max_delay", &self.reconnect_max_delay)
            .field("ssh_startup_timeout", &self.ssh_startup_timeout)
            .field(
                "ssh_extra_args",
                &format_args!("<{} redacted>", self.ssh_extra_args.len()),
            )
            .finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            config_path: None,
            bind: DEFAULT_BIND,
            http_port: DEFAULT_HTTP_PORT,
            socks_port: DEFAULT_SOCKS_PORT,
            auth: AuthSettings::default(),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            tcp_keepalive: KeepaliveSettings::DEFAULT.idle,
            tcp_keepalive_interval: KeepaliveSettings::DEFAULT.interval,
            tcp_keepalive_retries: KeepaliveSettings::DEFAULT.retries,
            allow: Vec::new(),
            block: Vec::new(),
            block_lists: Vec::new(),
            allow_missing_block_list: false,
            block_private: false,
            reverse_bind: DEFAULT_REVERSE_BIND,
            reverse_http_port: 0,
            reverse_socks_port: 0,
            reverse_max_connections: DEFAULT_MAX_CONNECTIONS,
            reverse_allow: Vec::new(),
            reverse_block: Vec::new(),
            reverse_block_lists: Vec::new(),
            reverse_block_private: false,
            mitm_ca_cert: None,
            mitm_ca_key: None,
            mitm_ca_p12: None,
            mitm_ca_passphrase: None,
            mitm_ca_passphrase_file: None,
            mitm_cert_ttl: DEFAULT_MITM_CERT_TTL,
            mitm_cert_cache_max_entries: DEFAULT_MITM_CERT_CACHE_MAX_ENTRIES,
            mitm_insecure_hosts: Vec::new(),
            mitm_bypass_hosts: Vec::new(),
            mitm_insecure: false,
            socks_block_web: false,
            error_page: None,
            log_level: LogLevel::Info,
            log_format: LogFormat::Text,
            http_access_log: None,
            socks_log: None,
            passphrase_from_cli: false,
            auth_password_from_cli: false,
            file_secrets: Vec::new(),
            file_notices: Vec::new(),
            ssh_target: None,
            ssh_backend: SshBackend::Auto,
            ssh_known_hosts: None,
            openssh_options_set: Vec::new(),
            ssh_bin: PathBuf::from(DEFAULT_SSH_BIN),
            ssh_socks_bind: DEFAULT_SSH_SOCKS_BIND,
            ssh_socks_port: DEFAULT_SSH_SOCKS_PORT,
            ssh_ip_version: SshIpVersion::V4,
            ssh_port: None,
            ssh_identity: None,
            ssh_password_file: None,
            ssh_jump_password_files: Vec::new(),
            ssh_allow_kbd_interactive: false,
            ssh_config: None,
            ssh_jump: None,
            ssh_server_alive_interval: DEFAULT_SSH_SERVER_ALIVE_INTERVAL,
            ssh_server_alive_count_max: DEFAULT_SSH_SERVER_ALIVE_COUNT_MAX,
            no_reconnect: false,
            reconnect_initial_delay: DEFAULT_RECONNECT_INITIAL_DELAY,
            reconnect_max_delay: DEFAULT_RECONNECT_MAX_DELAY,
            ssh_startup_timeout: DEFAULT_SSH_STARTUP_TIMEOUT,
            ssh_extra_args: Vec::new(),
        }
    }
}

/// The filter of one proxy. `with_blocklists` makes `allow` hold only exceptions.
fn build_filter(
    allow: &[FilterRule],
    block: &[FilterRule],
    block_private: bool,
    with_blocklists: bool,
) -> Option<HostFilter> {
    let (allow, mut block) = (allow.to_vec(), block.to_vec());
    if block_private {
        block.extend(private_network_rules());
    }
    if with_blocklists {
        HostFilter::from_lists_with_blocklists(allow, block)
    } else {
        HostFilter::from_lists(allow, block)
    }
}

/// The notice for a proxy whose `allow` rules are only exceptions, which surprises users who meant
/// an allowlist.
fn exceptions_notice(
    prefix: &str,
    block_private: bool,
    block_lists: bool,
    allow_missing: bool,
) -> Option<String> {
    if block_private {
        return Some(format!(
            "NOTICE: with --{prefix}block-private, --{prefix}allow rules are exceptions to the \
             blocked networks, not an allowlist: every other destination is allowed"
        ));
    }
    if !block_lists {
        return None;
    }
    let mut notice = format!(
        "NOTICE: with --{prefix}block-list, --{prefix}allow rules are exceptions to the \
         blocklists, not an allowlist: every other destination is allowed"
    );
    if allow_missing {
        notice.push_str(
            ". If a file cannot be used at startup, they stay an allowlist until a restart finds \
             every file",
        );
    }
    Some(notice)
}

impl Config {
    /// Load the TOML file named by `--config` (if any) and merge it under the CLI/env input.
    /// Does not validate; call [`Config::validate`] afterwards.
    pub fn from_cli(cli: CliInput) -> Result<Self, ConfigError> {
        let file = match &cli.args.config_flag.config {
            Some(path) => Some(FileConfig::load(path)?),
            None => None,
        };
        Self::merge(cli, file)
    }

    /// Merge CLI/env input over an optional file config over defaults. Does not validate.
    pub fn merge(cli: CliInput, file: Option<FileConfig>) -> Result<Self, ConfigError> {
        let file = file.unwrap_or_default();
        let d = Config::default();
        let a = cli.args;
        let file_secrets = file.inline_secrets();

        // `mitm.cert_ttl`, then `logging.level` / `logging.format`: the former error order.
        let file_value = |e: FileValueError| ConfigError::InvalidFileValue {
            key: e.key,
            message: e.message,
        };
        let mut mitm_cli = MitmCliValues::default();
        mitm_cli.ca_cert = a.mitm_log.mitm_ca_cert;
        mitm_cli.ca_key = a.mitm_log.mitm_ca_key;
        mitm_cli.ca_p12 = a.mitm_log.mitm_ca_p12;
        mitm_cli.ca_passphrase = a.mitm_log.mitm_ca_passphrase;
        mitm_cli.ca_passphrase_file = a.mitm_log.mitm_ca_passphrase_file;
        mitm_cli.cert_ttl = a.mitm_log.mitm_cert_ttl;
        mitm_cli.cert_cache_max_entries = a.mitm_log.mitm_cert_cache_max_entries;
        mitm_cli.insecure_hosts = a.mitm_log.mitm_insecure_host;
        mitm_cli.bypass_hosts = a.mitm_log.mitm_bypass_host;
        mitm_cli.insecure = a.mitm_log.mitm_insecure;
        let mitm = merge_mitm(mitm_cli, Some(file.mitm)).map_err(file_value)?;
        let mut logging_cli = LoggingCliValues::default();
        logging_cli.level = a.mitm_log.log_level;
        logging_cli.format = a.mitm_log.log_format;
        logging_cli.http_access_log = a.mitm_log.http_access_log;
        logging_cli.socks_log = a.mitm_log.socks_log;
        let logging = merge_logging(logging_cli, Some(file.logging)).map_err(file_value)?;

        let socks_block_web = if cli.socks_block_web_explicit {
            cli.socks_block_web_value
        } else {
            file.socks_block_web.unwrap_or(d.socks_block_web)
        };

        let file_alive = file_duration(
            "ssh.server_alive_interval",
            file.ssh.server_alive_interval.as_deref(),
        )?;
        let file_initial = file_duration(
            "ssh.reconnect_initial_delay",
            file.ssh.reconnect_initial_delay.as_deref(),
        )?;
        let file_max = file_duration(
            "ssh.reconnect_max_delay",
            file.ssh.reconnect_max_delay.as_deref(),
        )?;
        let file_startup =
            file_duration("ssh.startup_timeout", file.ssh.startup_timeout.as_deref())?;
        let file_keepalive = file_duration("tcp_keepalive", file.tcp_keepalive.as_deref())?;
        let file_keepalive_interval = file_duration(
            "tcp_keepalive_interval",
            file.tcp_keepalive_interval.as_deref(),
        )?;
        let no_reconnect = if cli.no_reconnect_explicit {
            a.no_reconnect
        } else {
            file.ssh.no_reconnect.unwrap_or(d.no_reconnect)
        };
        let ssh_allow_kbd_interactive = if cli.ssh_allow_kbd_interactive_explicit {
            a.ssh_allow_kbd_interactive
        } else {
            file.ssh
                .allow_kbd_interactive
                .unwrap_or(d.ssh_allow_kbd_interactive)
        };
        let file_allow = file_filter_rules("allow", file.allow)?;
        let file_block = file_filter_rules("block", file.block)?;
        let file_reverse_allow = file_filter_rules("reverse.allow", file.reverse.allow)?;
        let file_reverse_block = file_filter_rules("reverse.block", file.reverse.block)?;
        let allow = if a.connection.allow.is_empty() {
            file_allow
        } else {
            a.connection.allow
        };
        let block = if a.connection.block.is_empty() {
            file_block
        } else {
            a.connection.block
        };
        let block_lists = if a.connection.block_list.is_empty() {
            file.block_lists.unwrap_or_default()
        } else {
            a.connection.block_list
        };
        let reverse_block_lists = if a.reverse_block_list.is_empty() {
            file.reverse.block_lists.unwrap_or_default()
        } else {
            a.reverse_block_list
        };
        let reverse_allow = if a.reverse_allow.is_empty() {
            file_reverse_allow
        } else {
            a.reverse_allow
        };
        let reverse_block = if a.reverse_block.is_empty() {
            file_reverse_block
        } else {
            a.reverse_block
        };

        let mut auth_cli = AuthCliValues::default();
        auth_cli.username = a.auth.auth_user;
        auth_cli.password = a.auth.auth_password;
        auth_cli.password_file = a.auth.auth_password_file;
        let auth = merge_auth(auth_cli, file.auth)?;

        let ssh_extra_args = if a.ssh_args.is_empty() {
            file.ssh.extra_args.unwrap_or_default()
        } else {
            a.ssh_args
        };

        let openssh_options_set = [
            ("--ssh-bin", a.ssh_bin.is_some() || file.ssh.bin.is_some()),
            (
                "--ssh-config",
                a.ssh_config.is_some() || file.ssh.config.is_some(),
            ),
            (
                "--ssh-socks-bind",
                a.ssh_socks_bind.is_some() || file.ssh.socks_bind.is_some(),
            ),
            (
                "--ssh-socks-port",
                a.ssh_socks_port.is_some() || file.ssh.socks_port.is_some(),
            ),
        ]
        .into_iter()
        .filter_map(|(name, set)| set.then_some(name))
        .collect();

        let max_connections = a
            .connection
            .max_connections
            .or(file.max_connections)
            .unwrap_or(d.max_connections);
        Ok(Config {
            config_path: a.config_flag.config,
            bind: a.listen.bind.or(file.bind).unwrap_or(d.bind),
            http_port: a.listen.http_port.or(file.http_port).unwrap_or(d.http_port),
            socks_port: a
                .listen
                .socks_port
                .or(file.socks_port)
                .unwrap_or(d.socks_port),
            auth,
            max_connections,
            tcp_keepalive: a
                .connection
                .tcp_keepalive
                .or(file_keepalive)
                .unwrap_or(d.tcp_keepalive),
            tcp_keepalive_interval: a
                .connection
                .tcp_keepalive_interval
                .or(file_keepalive_interval)
                .unwrap_or(d.tcp_keepalive_interval),
            tcp_keepalive_retries: a
                .connection
                .tcp_keepalive_retries
                .or(file.tcp_keepalive_retries)
                .unwrap_or(d.tcp_keepalive_retries),
            allow,
            block,
            block_lists,
            allow_missing_block_list: a.allow_missing_block_list
                || file.allow_missing_block_list.unwrap_or(false),
            block_private: a.connection.block_private || file.block_private.unwrap_or(false),
            reverse_bind: a
                .reverse_bind
                .or(file.reverse.bind)
                .unwrap_or(d.reverse_bind),
            reverse_http_port: a
                .reverse_http_port
                .or(file.reverse.http_port)
                .unwrap_or(d.reverse_http_port),
            reverse_socks_port: a
                .reverse_socks_port
                .or(file.reverse.socks_port)
                .unwrap_or(d.reverse_socks_port),
            // Each layer's own reverse value wins; otherwise follow the forward cap.
            reverse_max_connections: a
                .reverse_max_connections
                .or(file.reverse.max_connections)
                .unwrap_or(max_connections),
            reverse_allow,
            reverse_block,
            reverse_block_lists,
            reverse_block_private: a.reverse_block_private
                || file.reverse.block_private.unwrap_or(false),
            mitm_ca_cert: mitm.ca_cert,
            mitm_ca_key: mitm.ca_key,
            mitm_ca_p12: mitm.ca_p12,
            mitm_ca_passphrase: mitm.ca_passphrase,
            mitm_ca_passphrase_file: mitm.ca_passphrase_file,
            mitm_cert_ttl: mitm.cert_ttl,
            mitm_cert_cache_max_entries: mitm.cert_cache_max_entries,
            mitm_insecure_hosts: mitm.insecure_hosts,
            mitm_bypass_hosts: mitm.bypass_hosts,
            mitm_insecure: mitm.insecure,
            socks_block_web,
            error_page: a.mitm_log.error_page.or(file.error_page),
            log_level: logging.level,
            log_format: logging.format,
            http_access_log: logging.http_access_log,
            socks_log: logging.socks_log,
            passphrase_from_cli: cli.passphrase_from_cli,
            auth_password_from_cli: cli.auth_password_from_cli,
            file_secrets,
            file_notices: mitm.notices,
            ssh_target: a.target.or(a.target_option).or(file.ssh.target),
            ssh_backend: a.ssh_backend.or(file.ssh.backend).unwrap_or(d.ssh_backend),
            ssh_known_hosts: a.ssh_known_hosts.or(file.ssh.known_hosts),
            openssh_options_set,
            ssh_bin: a.ssh_bin.or(file.ssh.bin).unwrap_or(d.ssh_bin),
            ssh_socks_bind: a
                .ssh_socks_bind
                .or(file.ssh.socks_bind)
                .unwrap_or(d.ssh_socks_bind),
            ssh_socks_port: a
                .ssh_socks_port
                .or(file.ssh.socks_port)
                .unwrap_or(d.ssh_socks_port),
            ssh_ip_version: a
                .ssh_ip_version
                .or(file.ssh.ip_version)
                .unwrap_or(d.ssh_ip_version),
            ssh_port: a.ssh_port.or(file.ssh.port),
            ssh_identity: a.ssh_identity.or(file.ssh.identity),
            ssh_password_file: a.ssh_password_file.or(file.ssh.password_file),
            ssh_jump_password_files: if a.ssh_jump_password_file.is_empty() {
                file.ssh
                    .jump_password_files
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(host, path)| JumpPasswordFile { host, path })
                    .collect()
            } else {
                a.ssh_jump_password_file
            },
            ssh_allow_kbd_interactive,
            ssh_config: a.ssh_config.or(file.ssh.config),
            ssh_jump: a.ssh_jump.or(file.ssh.jump),
            ssh_server_alive_interval: a
                .ssh_server_alive_interval
                .or(file_alive)
                .unwrap_or(d.ssh_server_alive_interval),
            ssh_server_alive_count_max: a
                .ssh_server_alive_count_max
                .or(file.ssh.server_alive_count_max)
                .unwrap_or(d.ssh_server_alive_count_max),
            no_reconnect,
            reconnect_initial_delay: a
                .reconnect_initial_delay
                .or(file_initial)
                .unwrap_or(d.reconnect_initial_delay),
            reconnect_max_delay: a
                .reconnect_max_delay
                .or(file_max)
                .unwrap_or(d.reconnect_max_delay),
            ssh_startup_timeout: a
                .ssh_startup_timeout
                .or(file_startup)
                .unwrap_or(d.ssh_startup_timeout),
            ssh_extra_args,
        })
    }

    /// Apply the `FATAL` startup validation rules.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.forward_enabled() && !self.reverse_enabled() {
            return Err(ConfigError::NoListeners);
        }
        if self.mitm_ca_p12.is_some() && (self.mitm_ca_cert.is_some() || self.mitm_ca_key.is_some())
        {
            return Err(ConfigError::AmbiguousCaSource);
        }
        if self.mitm_ca_cert.is_some() != self.mitm_ca_key.is_some() {
            return Err(ConfigError::IncompletePemCa);
        }
        if self.mitm_ca_passphrase.is_some() && self.mitm_ca_passphrase_file.is_some() {
            return Err(ConfigError::ConflictingPassphrase);
        }
        if self.mitm_cert_ttl < MIN_MITM_CERT_TTL {
            return Err(ConfigError::CertTtlTooShort(self.mitm_cert_ttl));
        }
        self.mitm_insecure_rules()?;
        self.mitm_bypass_rules()?;
        if self.block_lists.len() > MAX_LISTS {
            return Err(ConfigError::BlockLists(BlocklistError::TooMany(
                self.block_lists.len(),
            )));
        }
        if self.reverse_block_lists.len() > MAX_LISTS {
            return Err(ConfigError::ReverseBlockLists(BlocklistError::TooMany(
                self.reverse_block_lists.len(),
            )));
        }
        match self.ssh_target.as_deref() {
            None => return Err(ConfigError::MissingSshTarget),
            Some(target) if target.trim().is_empty() => return Err(ConfigError::EmptySshTarget),
            Some(_) => {}
        }
        let openssh_options = self.openssh_only_options();
        if self.ssh_backend == SshBackend::Russh && !openssh_options.is_empty() {
            return Err(ConfigError::OpensshOnlyOptions(openssh_options));
        }
        if self.ssh_known_hosts.is_some() && !self.uses_russh() {
            let reason = match self.ssh_backend {
                SshBackend::Openssh => "--ssh-backend openssh".to_owned(),
                _ => format!("because of {}", openssh_options.join(", ")),
            };
            return Err(ConfigError::KnownHostsNeedsRussh(reason));
        }
        if self.reconnect_initial_delay > self.reconnect_max_delay {
            return Err(ConfigError::ReconnectDelayOrder {
                initial: self.reconnect_initial_delay,
                max: self.reconnect_max_delay,
            });
        }
        if !self.tcp_keepalive.is_zero() {
            let secs = Duration::from_secs(1)..=MAX_TCP_KEEPALIVE_DURATION;
            let fmt = |d: Duration| humantime::format_duration(d).to_string();
            if !secs.contains(&self.tcp_keepalive) {
                return Err(ConfigError::InvalidKeepalive(format!(
                    "--tcp-keepalive must be 0 (disabled) or between 1s and {}s (got {})",
                    MAX_TCP_KEEPALIVE_DURATION.as_secs(),
                    fmt(self.tcp_keepalive)
                )));
            }
            if !secs.contains(&self.tcp_keepalive_interval) {
                return Err(ConfigError::InvalidKeepalive(format!(
                    "--tcp-keepalive-interval must be between 1s and {}s (got {})",
                    MAX_TCP_KEEPALIVE_DURATION.as_secs(),
                    fmt(self.tcp_keepalive_interval)
                )));
            }
            if !(1..=MAX_TCP_KEEPALIVE_RETRIES).contains(&self.tcp_keepalive_retries) {
                return Err(ConfigError::InvalidKeepalive(format!(
                    "--tcp-keepalive-retries must be between 1 and {MAX_TCP_KEEPALIVE_RETRIES} (got {})",
                    self.tcp_keepalive_retries
                )));
            }
        }
        Ok(())
    }

    /// The configured forward destination filter, or `None` when unfiltered. The blocklist
    /// files are not part of it; with them, `allow` alone gives no filter. `block_private` counts
    /// as `block` rules.
    ///
    /// It takes the blocklist files as loaded; see [`Self::forward_filter_with`].
    pub fn forward_filter(&self) -> Option<HostFilter> {
        self.build_forward_filter(!self.block_lists.is_empty())
    }

    /// [`Self::forward_filter`] next to the blocklist files as they were loaded. While
    /// `allow_missing_block_list` lets a file be missing, `allow` stays an allowlist: exceptions
    /// to lists that block nothing would allow every destination.
    pub fn forward_filter_with(&self, files: Option<&BlocklistFiles>) -> Option<HostFilter> {
        self.build_forward_filter(self.allow_holds_exceptions(files))
    }

    fn build_forward_filter(&self, with_blocklists: bool) -> Option<HostFilter> {
        build_filter(
            &self.allow,
            &self.block,
            self.block_private,
            with_blocklists,
        )
    }

    /// The configured reverse destination filter, or `None` when unfiltered. Like
    /// [`Self::forward_filter`], with the reverse settings.
    pub fn reverse_filter(&self) -> Option<HostFilter> {
        self.build_reverse_filter(!self.reverse_block_lists.is_empty())
    }

    /// Like [`Self::forward_filter_with`], with the reverse settings.
    pub fn reverse_filter_with(&self, files: Option<&BlocklistFiles>) -> Option<HostFilter> {
        self.build_reverse_filter(self.allow_holds_exceptions(files))
    }

    fn build_reverse_filter(&self, with_blocklists: bool) -> Option<HostFilter> {
        build_filter(
            &self.reverse_allow,
            &self.reverse_block,
            self.reverse_block_private,
            with_blocklists,
        )
    }

    fn allow_holds_exceptions(&self, files: Option<&BlocklistFiles>) -> bool {
        files.is_some_and(|files| !self.allow_missing_block_list || files.all_loaded())
    }

    /// The configured MITM CA source, or `None` when MITM mode is OFF.
    pub fn ca_source(&self) -> Option<CaSource> {
        match (&self.mitm_ca_p12, &self.mitm_ca_cert, &self.mitm_ca_key) {
            (Some(path), None, None) => Some(CaSource::Pkcs12 { path: path.clone() }),
            (None, Some(cert), Some(key)) => Some(CaSource::Pem {
                cert: cert.clone(),
                key: key.clone(),
            }),
            _ => None,
        }
    }

    /// Whether HTTPS MITM inspection is enabled (a complete CA source is configured).
    pub fn mitm_enabled(&self) -> bool {
        self.ca_source().is_some()
    }

    /// The options in use that the built-in SSH client does not have.
    pub fn openssh_only_options(&self) -> Vec<&'static str> {
        let d = Config::default();
        [
            ("--ssh-bin", self.ssh_bin != d.ssh_bin),
            ("--ssh-config", self.ssh_config.is_some()),
            ("--ssh-socks-bind", self.ssh_socks_bind != d.ssh_socks_bind),
            ("--ssh-socks-port", self.ssh_socks_port != d.ssh_socks_port),
            (
                "extra SSH arguments (ssh.extra_args)",
                !self.ssh_extra_args.is_empty(),
            ),
        ]
        .into_iter()
        .filter(|(name, used)| *used || self.openssh_options_set.contains(name))
        .map(|(name, _)| name)
        .collect()
    }

    /// Whether the built-in SSH client runs the tunnel, and not the system `ssh`.
    pub fn uses_russh(&self) -> bool {
        match self.ssh_backend {
            SshBackend::Auto => self.openssh_only_options().is_empty(),
            SshBackend::Russh => true,
            SshBackend::Openssh => false,
        }
    }

    /// Whether both listeners share one port (single-port first-byte multiplexing).
    pub fn is_multiplexed(&self) -> bool {
        self.http_port > 0 && self.http_port == self.socks_port
    }

    /// Whether at least one forward (`ssh -D`) listener is enabled.
    pub fn forward_enabled(&self) -> bool {
        self.http_port != 0 || self.socks_port != 0
    }

    /// Whether at least one reverse (`ssh -R`) listener is enabled.
    pub fn reverse_enabled(&self) -> bool {
        self.reverse_http_port != 0 || self.reverse_socks_port != 0
    }

    /// Whether both reverse listeners share one port (first-byte multiplexing).
    pub fn is_reverse_multiplexed(&self) -> bool {
        self.reverse_http_port > 0 && self.reverse_http_port == self.reverse_socks_port
    }

    /// Whether the bind address is reachable beyond the local host.
    pub fn is_non_loopback_bind(&self) -> bool {
        !self.bind.is_loopback()
    }

    /// Resolve the CA passphrase from the inline value or the passphrase file
    /// (trailing `\n` / `\r\n` trimmed), which must be a regular file of at most 64 KiB.
    pub fn resolve_passphrase(&self) -> Result<Option<Secret>, ConfigError> {
        if let Some(p) = &self.mitm_ca_passphrase {
            return Ok(Some(p.clone()));
        }
        match &self.mitm_ca_passphrase_file {
            Some(path) => {
                let text = read_bounded(path, MAX_PASSPHRASE_FILE).map_err(|source| {
                    ConfigError::ReadPassphraseFile {
                        path: path.clone(),
                        source,
                    }
                })?;
                let trimmed = text
                    .strip_suffix("\r\n")
                    .or_else(|| text.strip_suffix('\n'))
                    .unwrap_or(&text);
                Ok(Some(trimmed.into()))
            }
            None => Ok(None),
        }
    }

    /// Startup `INFO` notices (security and configuration hints), in display order.
    pub fn notices(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.is_non_loopback_bind() {
            out.push(if self.auth.enabled() {
                format!(
                    "SECURITY NOTICE: binding to non-loopback address {}; clients send the proxy \
                     password in clear text, so use it only on a trusted network",
                    self.bind
                )
            } else {
                format!(
                    "SECURITY NOTICE: binding to non-loopback address {}; rusty-conduit-ssh is \
                     running with NO authentication, so anyone who can reach this address can use \
                     the proxy; set --auth-user and --auth-password-file to require a password",
                    self.bind
                )
            });
        }
        if self.reverse_enabled() && !self.reverse_bind.is_loopback() {
            out.push(if self.auth.enabled() {
                format!(
                    "SECURITY NOTICE: reverse proxy binds to non-loopback address {} on the SSH \
                     target (requires sshd GatewayPorts); clients send the proxy password in clear \
                     text, so use it only on a trusted network",
                    self.reverse_bind
                )
            } else {
                format!(
                    "SECURITY NOTICE: reverse proxy binds to non-loopback address {} on the SSH \
                     target (requires sshd GatewayPorts); it is running with NO authentication, so \
                     anyone who can reach that address can egress through this machine and reach \
                     its local services; set --auth-user and --auth-password-file to require a \
                     password",
                    self.reverse_bind
                )
            });
        }
        // `ssh -D` runs with only the reverse proxy enabled, too.
        if !self.ssh_socks_bind.is_loopback() {
            out.push(format!(
                "SECURITY NOTICE: --ssh-socks-bind is the non-loopback address {}; the SOCKS5 \
                 listener of `ssh -D` there has NO authentication, and its connections bypass the \
                 filters and logs of rusty-conduit-ssh, so anyone who can reach this address can \
                 use the SSH tunnel",
                self.ssh_socks_bind
            ));
        }
        if self.passphrase_from_cli {
            out.push(
                "NOTICE: --mitm-ca-passphrase was passed on the command line, where it may be \
                 visible to other users and shell history; prefer RUSTY_CONDUIT_SSH_MITM_CA_PASSPHRASE \
                 or --mitm-ca-passphrase-file"
                    .to_string(),
            );
        }
        if !self.forward_enabled() {
            if !self.block_lists.is_empty() {
                out.push(
                    "NOTICE: --block-list has no effect: it applies to the forward proxy, which \
                     is disabled"
                        .to_string(),
                );
            }
        } else if !self.allow.is_empty() && self.block.is_empty() {
            out.extend(exceptions_notice(
                "",
                self.block_private,
                !self.block_lists.is_empty(),
                self.allow_missing_block_list,
            ));
        }
        if !self.reverse_enabled() {
            if !self.reverse_block_lists.is_empty() {
                out.push(
                    "NOTICE: --reverse-block-list has no effect: it applies to the reverse proxy, \
                     which is disabled"
                        .to_string(),
                );
            }
        } else if !self.reverse_allow.is_empty() && self.reverse_block.is_empty() {
            out.extend(exceptions_notice(
                "reverse-",
                self.reverse_block_private,
                !self.reverse_block_lists.is_empty(),
                self.allow_missing_block_list,
            ));
        }
        out.extend(self.file_notices.iter().cloned());
        out
    }

    /// Warnings about secrets in clear text on the command line or in the config file.
    pub fn inline_secret_warnings(&self) -> Vec<String> {
        const CLI: &str = "the command line";
        let mut out = Vec::new();
        if self.auth_password_from_cli {
            out.push(inline_secret_warning(CLI, "auth.password"));
        }
        if self.passphrase_from_cli {
            out.push(inline_secret_warning(CLI, "mitm.ca_passphrase"));
        }
        for key in &self.file_secrets {
            out.push(inline_secret_warning("the config file", key));
        }
        out.iter().map(|w| format!("WARN: {w}")).collect()
    }

    /// Warnings about files with secrets that other users can access (Unix). Looks at the files.
    /// The config file counts only when it holds a secret itself.
    pub fn secret_file_warnings(&self) -> Vec<String> {
        let config = self
            .config_path
            .as_ref()
            .filter(|_| !self.file_secrets.is_empty());
        let jump_files = self
            .ssh_jump_password_files
            .iter()
            .map(|jump| (Some(&jump.path), "--ssh-jump-password-file"));
        [
            (config, "--config"),
            (self.auth.password_file.as_ref(), "auth.password_file"),
            (
                self.mitm_ca_passphrase_file.as_ref(),
                "mitm.ca_passphrase_file",
            ),
            (self.mitm_ca_key.as_ref(), "mitm.ca_key"),
            (self.mitm_ca_p12.as_ref(), "mitm.ca_p12"),
            (self.ssh_identity.as_ref(), "--ssh-identity"),
            (self.ssh_password_file.as_ref(), "--ssh-password-file"),
        ]
        .into_iter()
        .chain(jump_files)
        .filter_map(|(path, label)| check_secret_file_permissions(path?, label))
        .map(|w| format!("WARN: {w}"))
        .collect()
    }

    /// Forward (`ssh -D`) listener settings for the engine [`Server`](crate::server::Server).
    pub fn server_options(&self) -> ServerOptions {
        let mut opts = ServerOptions::default();
        opts.bind = self.bind;
        opts.http_port = self.http_port;
        opts.socks_port = self.socks_port;
        opts.max_connections = self.max_connections;
        opts.keepalive = self.tcp_keepalive_settings();
        opts
    }

    /// Load the proxy error-page template: the `--error-page` file, or the built-in page.
    ///
    /// The error names the path, for a `FATAL` startup or `validate` message.
    pub fn error_page_template(&self) -> Result<ErrorPageTemplate, String> {
        match &self.error_page {
            Some(path) => ErrorPageTemplate::from_file(path)
                .map_err(|e| format!("cannot read --error-page {}: {e}", path.display())),
            None => Ok(ErrorPageTemplate::builtin()),
        }
    }

    /// MITM settings for the engine ([`MitmState`](crate::mitm::MitmState)).
    pub fn mitm_options(&self) -> MitmOptions {
        let mut opts = MitmOptions::default();
        opts.ca = self.ca_source();
        opts.passphrase = self.mitm_ca_passphrase.clone();
        opts.passphrase_file = self.mitm_ca_passphrase_file.clone();
        opts.cert_ttl = self.mitm_cert_ttl;
        opts.cert_cache_max = self.mitm_cert_cache_max_entries;
        opts.upstream_tls = self.upstream_tls();
        // Invalid rules are rejected by [`Config::validate`]; any left on an unvalidated
        // config are skipped here.
        opts.bypass_hosts = self
            .mitm_bypass_hosts
            .iter()
            .filter_map(|rule| rule.parse::<FilterRule>().ok())
            .collect();
        opts
    }

    /// Parse `mitm_bypass_hosts` into filter rules; the first invalid rule is an error.
    pub fn mitm_bypass_rules(&self) -> Result<Vec<FilterRule>, ConfigError> {
        self.mitm_bypass_hosts
            .iter()
            .map(|rule| {
                rule.parse::<FilterRule>()
                    .map_err(|message| ConfigError::InvalidMitmBypassHost {
                        rule: rule.clone(),
                        message,
                    })
            })
            .collect()
    }

    /// Parse `mitm_insecure_hosts` into filter rules; the first invalid rule is an error.
    pub fn mitm_insecure_rules(&self) -> Result<Vec<FilterRule>, ConfigError> {
        self.mitm_insecure_hosts
            .iter()
            .map(|rule| {
                rule.parse::<FilterRule>()
                    .map_err(|message| ConfigError::InvalidMitmInsecureHost {
                        rule: rule.clone(),
                        message,
                    })
            })
            .collect()
    }

    /// Upstream TLS verification mode: blind trust wins over the host list, else strict.
    ///
    /// Invalid host rules are rejected by [`Config::validate`]; any left on an unvalidated
    /// config are skipped here, so they never widen the insecure set.
    pub fn upstream_tls(&self) -> UpstreamTlsVerification {
        if self.mitm_insecure {
            UpstreamTlsVerification::InsecureAll
        } else if !self.mitm_insecure_hosts.is_empty() {
            UpstreamTlsVerification::AllowInsecureHosts(
                self.mitm_insecure_hosts
                    .iter()
                    .filter_map(|rule| rule.parse::<FilterRule>().ok())
                    .collect(),
            )
        } else {
            UpstreamTlsVerification::Strict
        }
    }

    /// Startup warnings about relaxed upstream TLS verification (empty unless MITM is on).
    pub fn mitm_tls_warnings(&self) -> Vec<String> {
        if !self.mitm_enabled() {
            return Vec::new();
        }
        if self.mitm_insecure {
            return vec![
                "WARN: MITM blind-trust mode (--mitm-insecure) is enabled: upstream HTTPS \
                 certificates will NOT be verified for any destination"
                    .to_string(),
            ];
        }
        if !self.mitm_insecure_hosts.is_empty() {
            return vec![format!(
                "WARN: MITM upstream TLS certificate verification is skipped for {} \
                 --mitm-insecure-host rule(s): {}",
                self.mitm_insecure_hosts.len(),
                self.mitm_insecure_hosts.join(",")
            )];
        }
        Vec::new()
    }

    /// The configured TCP keepalive parameters, or `None` when keepalive is disabled.
    pub fn tcp_keepalive_settings(&self) -> Option<KeepaliveSettings> {
        (!self.tcp_keepalive.is_zero()).then_some(KeepaliveSettings::new(
            self.tcp_keepalive,
            self.tcp_keepalive_interval,
            self.tcp_keepalive_retries,
        ))
    }

    /// One-line configuration summary for the startup banner (never includes secrets).
    pub fn summary(&self) -> String {
        fn port(p: u16) -> String {
            if p == 0 {
                "disabled".to_string()
            } else {
                p.to_string()
            }
        }
        fn path(p: &Option<PathBuf>) -> String {
            p.as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".to_string())
        }
        fn cap(n: usize) -> String {
            if n == 0 {
                "unlimited".to_string()
            } else {
                n.to_string()
            }
        }
        let mitm = match self.ca_source() {
            Some(CaSource::Pem { .. }) => "on(pem)",
            Some(CaSource::Pkcs12 { .. }) => "on(pkcs12)",
            Some(_) => "on",
            None => "off",
        };
        let keepalive = match self.tcp_keepalive_settings() {
            Some(ka) => format!(
                "{}/{}x{}",
                humantime::format_duration(ka.idle),
                humantime::format_duration(ka.interval),
                ka.retries
            ),
            None => "off".to_string(),
        };
        let upstream_tls = match self.upstream_tls() {
            UpstreamTlsVerification::Strict => "strict".to_string(),
            UpstreamTlsVerification::AllowInsecureHosts(rules) => {
                format!("insecure_hosts({})", rules.len())
            }
            UpstreamTlsVerification::InsecureAll => "insecure_all".to_string(),
        };
        let filter = self
            .forward_filter()
            .map(|f| format!(" filter={}({})", f.mode_str(), f.len()))
            .unwrap_or_default();
        let blocklists = match self.block_lists.len() {
            0 => String::new(),
            n => format!(" blocklists={n}"),
        };
        let reverse = if self.reverse_enabled() {
            let reverse_blocklists = match self.reverse_block_lists.len() {
                0 => String::new(),
                n => format!(" reverse_blocklists={n}"),
            };
            let reverse_filter = self
                .reverse_filter()
                .map(|f| format!(" reverse_filter={}({})", f.mode_str(), f.len()))
                .unwrap_or_default();
            format!(
                " reverse_bind={} reverse_http_port={} reverse_socks_port={} reverse_multiplexed={} \
                 reverse_max_connections={}{reverse_filter}{reverse_blocklists}",
                self.reverse_bind,
                port(self.reverse_http_port),
                port(self.reverse_socks_port),
                self.is_reverse_multiplexed(),
                cap(self.reverse_max_connections),
            )
        } else {
            String::new()
        };
        format!(
            "bind={} http_port={} socks_port={} multiplexed={} auth={} max_connections={} tcp_keepalive={keepalive} mitm={} \
             mitm_cert_ttl={} mitm_cert_cache_max_entries={} mitm_upstream_tls={upstream_tls} mitm_bypass_hosts={} socks_block_web={} error_page={} log_level={} log_format={} http_access_log={} socks_log={} \
             config={} ssh_target={} ssh_backend={} ssh_bin={} ssh_socks_bind={} ssh_socks_port={} \
             ssh_ip_version={} ssh_server_alive_interval={} ssh_server_alive_count_max={} \
             no_reconnect={} reconnect_initial_delay={} reconnect_max_delay={} \
             ssh_startup_timeout={} ssh_extra_args={}{filter}{blocklists}{reverse}",
            self.bind,
            port(self.http_port),
            port(self.socks_port),
            self.is_multiplexed(),
            if self.auth.enabled() { "on" } else { "off" },
            cap(self.max_connections),
            mitm,
            humantime::format_duration(self.mitm_cert_ttl),
            cap(self.mitm_cert_cache_max_entries),
            self.mitm_bypass_hosts.len(),
            self.socks_block_web,
            self.error_page
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "builtin".to_string()),
            self.log_level,
            self.log_format,
            path(&self.http_access_log),
            path(&self.socks_log),
            path(&self.config_path),
            self.ssh_target.as_deref().unwrap_or("none"),
            if self.uses_russh() { "russh" } else { "openssh" },
            self.ssh_bin.display(),
            self.ssh_socks_bind,
            if self.ssh_socks_port == 0 {
                "ephemeral".to_string()
            } else {
                self.ssh_socks_port.to_string()
            },
            self.ssh_ip_version,
            humantime::format_duration(self.ssh_server_alive_interval),
            self.ssh_server_alive_count_max,
            self.no_reconnect,
            humantime::format_duration(self.reconnect_initial_delay),
            humantime::format_duration(self.reconnect_max_delay),
            humantime::format_duration(self.ssh_startup_timeout),
            self.ssh_extra_args.len(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, MutexGuard};

    /// Serializes tests that read or mutate process environment variables.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// A password that must never show up in any output.
    const CANARY: &str = "canary-secret";

    const ENV_VARS: &[&str] = &[
        "RUSTY_CONDUIT_SSH_CONFIG",
        "RUSTY_CONDUIT_SSH_BIND",
        "RUSTY_CONDUIT_SSH_HTTP_PORT",
        "RUSTY_CONDUIT_SSH_SOCKS_PORT",
        "RUSTY_CONDUIT_SSH_MAX_CONNECTIONS",
        "RUSTY_CONDUIT_SSH_TCP_KEEPALIVE",
        "RUSTY_CONDUIT_SSH_TCP_KEEPALIVE_INTERVAL",
        "RUSTY_CONDUIT_SSH_TCP_KEEPALIVE_RETRIES",
        "RUSTY_CONDUIT_SSH_ALLOW",
        "RUSTY_CONDUIT_SSH_BLOCK",
        "RUSTY_CONDUIT_SSH_BLOCK_LIST",
        "RUSTY_CONDUIT_SSH_BLOCK_PRIVATE",
        "RUSTY_CONDUIT_SSH_ALLOW_MISSING_BLOCK_LIST",
        "RUSTY_CONDUIT_SSH_AUTH_USER",
        "RUSTY_CONDUIT_SSH_AUTH_PASSWORD",
        "RUSTY_CONDUIT_SSH_AUTH_PASSWORD_FILE",
        "RUSTY_CONDUIT_SSH_REVERSE_BLOCK_LIST",
        "RUSTY_CONDUIT_SSH_REVERSE_BLOCK_PRIVATE",
        "RUSTY_CONDUIT_SSH_REVERSE_BIND",
        "RUSTY_CONDUIT_SSH_REVERSE_HTTP_PORT",
        "RUSTY_CONDUIT_SSH_REVERSE_SOCKS_PORT",
        "RUSTY_CONDUIT_SSH_REVERSE_MAX_CONNECTIONS",
        "RUSTY_CONDUIT_SSH_REVERSE_ALLOW",
        "RUSTY_CONDUIT_SSH_REVERSE_BLOCK",
        "RUSTY_CONDUIT_SSH_MITM_CERT_CACHE_MAX_ENTRIES",
        "RUSTY_CONDUIT_SSH_MITM_INSECURE_HOST",
        "RUSTY_CONDUIT_SSH_MITM_BYPASS_HOST",
        "RUSTY_CONDUIT_SSH_MITM_INSECURE",
        "RUSTY_CONDUIT_SSH_MITM_CA_CERT",
        "RUSTY_CONDUIT_SSH_MITM_CA_KEY",
        "RUSTY_CONDUIT_SSH_MITM_CA_P12",
        "RUSTY_CONDUIT_SSH_MITM_CA_PASSPHRASE",
        "RUSTY_CONDUIT_SSH_MITM_CA_PASSPHRASE_FILE",
        "RUSTY_CONDUIT_SSH_MITM_CERT_TTL",
        "RUSTY_CONDUIT_SSH_SOCKS_BLOCK_WEB",
        "RUSTY_CONDUIT_SSH_ERROR_PAGE",
        "RUSTY_CONDUIT_SSH_LOG_LEVEL",
        "RUSTY_CONDUIT_SSH_LOG_FORMAT",
        "RUSTY_CONDUIT_SSH_HTTP_ACCESS_LOG",
        "RUSTY_CONDUIT_SSH_SOCKS_LOG",
        "RUSTY_CONDUIT_SSH_TARGET",
        "RUSTY_CONDUIT_SSH_SSH_BACKEND",
        "RUSTY_CONDUIT_SSH_SSH_KNOWN_HOSTS",
        "RUSTY_CONDUIT_SSH_SSH_ALLOW_KBD_INTERACTIVE",
        "RUSTY_CONDUIT_SSH_SSH_BIN",
        "RUSTY_CONDUIT_SSH_SSH_SOCKS_BIND",
        "RUSTY_CONDUIT_SSH_SSH_SOCKS_PORT",
        "RUSTY_CONDUIT_SSH_SSH_IP_VERSION",
        "RUSTY_CONDUIT_SSH_SSH_PORT",
        "RUSTY_CONDUIT_SSH_SSH_IDENTITY",
        "RUSTY_CONDUIT_SSH_SSH_PASSWORD_FILE",
        "RUSTY_CONDUIT_SSH_SSH_JUMP_PASSWORD_FILE",
        "RUSTY_CONDUIT_SSH_SSH_CONFIG",
        "RUSTY_CONDUIT_SSH_SSH_JUMP",
        "RUSTY_CONDUIT_SSH_SSH_SERVER_ALIVE_INTERVAL",
        "RUSTY_CONDUIT_SSH_SSH_SERVER_ALIVE_COUNT_MAX",
        "RUSTY_CONDUIT_SSH_NO_RECONNECT",
        "RUSTY_CONDUIT_SSH_RECONNECT_INITIAL_DELAY",
        "RUSTY_CONDUIT_SSH_RECONNECT_MAX_DELAY",
        "RUSTY_CONDUIT_SSH_SSH_STARTUP_TIMEOUT",
    ];

    /// Holds the env lock and restores a clean `RUSTY_CONDUIT_SSH_*` environment on drop.
    struct EnvGuard {
        _lock: MutexGuard<'static, ()>,
    }

    impl EnvGuard {
        fn new(vars: &[(&str, &str)]) -> Self {
            let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            for v in ENV_VARS {
                std::env::remove_var(v);
            }
            for (k, v) in vars {
                std::env::set_var(k, v);
            }
            Self { _lock: lock }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for v in ENV_VARS {
                std::env::remove_var(v);
            }
        }
    }

    fn temp_file(contents: &str) -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "rusty-conduit-ssh-config-test-{}-{}.toml",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::write(&path, contents).unwrap();
        path
    }

    fn cli(args: &[&str]) -> CliInput {
        let mut full = vec!["rusty-conduit-ssh"];
        full.extend_from_slice(args);
        CliInput::try_parse_from(full).expect("cli parse")
    }

    /// Load with a valid `--target`, for tests about other options.
    fn load(args: &[&str]) -> Result<Config, ConfigError> {
        let mut full = vec!["--target", "test-host"];
        full.extend_from_slice(args);
        load_exact(&full)
    }

    /// Load with exactly `args`.
    fn load_exact(args: &[&str]) -> Result<Config, ConfigError> {
        let cfg = Config::from_cli(cli(args))?;
        cfg.validate()?;
        Ok(cfg)
    }

    #[test]
    fn defaults_when_nothing_is_set() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&[]).unwrap();
        assert_eq!(
            cfg,
            Config {
                ssh_target: Some("test-host".to_string()),
                ..Config::default()
            }
        );
        assert_eq!(cfg.bind, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(cfg.http_port, 3128);
        assert_eq!(cfg.socks_port, 1080);
        assert_eq!(cfg.mitm_cert_ttl, Duration::from_secs(3600));
        assert_eq!(cfg.log_level, LogLevel::Info);
        assert_eq!(cfg.log_format, LogFormat::Text);
        assert!(!cfg.socks_block_web);
        assert!(!cfg.mitm_enabled());
        assert!(!cfg.is_multiplexed());
        assert!(cfg.notices().is_empty());
    }

    const FULL_TOML: &str = r#"
bind = "10.0.0.1"
http_port = 1111
socks_port = 2222

socks_block_web = true

[mitm]
ca_p12 = "/file/ca.p12"
ca_passphrase_file = "/file/pass"
cert_ttl = "30m"

[logging]
level = "debug"
format = "json"
http_access_log = "/file/http.log"
socks_log = "/file/socks.log"
"#;

    #[test]
    fn toml_overrides_defaults() {
        let _env = EnvGuard::new(&[]);
        let path = temp_file(FULL_TOML);
        let cfg = load(&["--config", path.to_str().unwrap()]).unwrap();
        assert_eq!(cfg.bind, "10.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(cfg.http_port, 1111);
        assert_eq!(cfg.socks_port, 2222);
        assert_eq!(cfg.mitm_ca_p12, Some(PathBuf::from("/file/ca.p12")));
        assert_eq!(
            cfg.mitm_ca_passphrase_file,
            Some(PathBuf::from("/file/pass"))
        );
        assert_eq!(cfg.mitm_cert_ttl, Duration::from_secs(1800));
        assert!(cfg.socks_block_web);
        assert_eq!(cfg.log_level, LogLevel::Debug);
        assert_eq!(cfg.log_format, LogFormat::Json);
        assert_eq!(cfg.http_access_log, Some(PathBuf::from("/file/http.log")));
        assert_eq!(cfg.socks_log, Some(PathBuf::from("/file/socks.log")));
        assert_eq!(
            cfg.ca_source(),
            Some(CaSource::Pkcs12 {
                path: PathBuf::from("/file/ca.p12")
            })
        );
        fs::remove_file(path).ok();
    }

    #[test]
    fn env_overrides_toml() {
        let path = temp_file(FULL_TOML);
        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SSH_CONFIG", path.to_str().unwrap()),
            ("RUSTY_CONDUIT_SSH_BIND", "::1"),
            ("RUSTY_CONDUIT_SSH_HTTP_PORT", "3333"),
            ("RUSTY_CONDUIT_SSH_SOCKS_PORT", "4444"),
            ("RUSTY_CONDUIT_SSH_MITM_CERT_TTL", "2h"),
            ("RUSTY_CONDUIT_SSH_SOCKS_BLOCK_WEB", "false"),
            ("RUSTY_CONDUIT_SSH_LOG_LEVEL", "VERBOSE"),
            ("RUSTY_CONDUIT_SSH_LOG_FORMAT", "text"),
            ("RUSTY_CONDUIT_SSH_HTTP_ACCESS_LOG", "/env/http.log"),
            ("RUSTY_CONDUIT_SSH_SOCKS_LOG", "/env/socks.log"),
            ("RUSTY_CONDUIT_SSH_MITM_CA_P12", "/env/ca.p12"),
        ]);
        let cfg = load(&[]).unwrap();
        assert_eq!(cfg.config_path, Some(path.clone()));
        assert_eq!(cfg.bind, "::1".parse::<IpAddr>().unwrap());
        assert_eq!(cfg.http_port, 3333);
        assert_eq!(cfg.socks_port, 4444);
        assert_eq!(cfg.mitm_cert_ttl, Duration::from_secs(7200));
        assert!(!cfg.socks_block_web, "env false overrides toml true");
        assert_eq!(cfg.log_level, LogLevel::Verbose);
        assert_eq!(cfg.log_format, LogFormat::Text);
        assert_eq!(cfg.http_access_log, Some(PathBuf::from("/env/http.log")));
        assert_eq!(cfg.socks_log, Some(PathBuf::from("/env/socks.log")));
        assert_eq!(cfg.mitm_ca_p12, Some(PathBuf::from("/env/ca.p12")));
        // Not set in env: falls through to TOML.
        assert_eq!(
            cfg.mitm_ca_passphrase_file,
            Some(PathBuf::from("/file/pass"))
        );
        fs::remove_file(path).ok();
    }

    #[test]
    fn cli_overrides_env_and_toml() {
        let path = temp_file(FULL_TOML);
        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SSH_CONFIG", path.to_str().unwrap()),
            ("RUSTY_CONDUIT_SSH_BIND", "::1"),
            ("RUSTY_CONDUIT_SSH_HTTP_PORT", "3333"),
            ("RUSTY_CONDUIT_SSH_LOG_LEVEL", "VERBOSE"),
            ("RUSTY_CONDUIT_SSH_LOG_FORMAT", "text"),
            ("RUSTY_CONDUIT_SSH_MITM_CERT_TTL", "2h"),
        ]);
        let cfg = load(&[
            "--bind",
            "127.0.0.2",
            "--http-port",
            "5555",
            "--socks-port",
            "6666",
            "--log-level",
            "error",
            "--log-format",
            "JSON",
            "--mitm-cert-ttl",
            "3600s",
            "--http-access-log",
            "/cli/http.log",
        ])
        .unwrap();
        assert_eq!(cfg.bind, "127.0.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(cfg.http_port, 5555);
        assert_eq!(cfg.socks_port, 6666);
        assert_eq!(cfg.log_level, LogLevel::Error);
        assert_eq!(cfg.log_format, LogFormat::Json);
        assert_eq!(cfg.mitm_cert_ttl, Duration::from_secs(3600));
        assert_eq!(cfg.http_access_log, Some(PathBuf::from("/cli/http.log")));
        // Not on CLI or env: from TOML.
        assert_eq!(cfg.socks_log, Some(PathBuf::from("/file/socks.log")));
        fs::remove_file(path).ok();
    }

    #[test]
    fn cli_config_path_overrides_env_config_path() {
        let env_path = temp_file("http_port = 1\n");
        let cli_path = temp_file("http_port = 2\n");
        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SSH_CONFIG", env_path.to_str().unwrap())]);
        let cfg = load(&["--config", cli_path.to_str().unwrap()]).unwrap();
        assert_eq!(cfg.http_port, 2);
        fs::remove_file(env_path).ok();
        fs::remove_file(cli_path).ok();
    }

    #[test]
    fn socks_block_web_flag_and_env() {
        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SSH_SOCKS_BLOCK_WEB", "true")]);
        let c = cli(&[]);
        assert!(c.socks_block_web_explicit);
        assert!(Config::merge(c, None).unwrap().socks_block_web);
        drop(_env);

        // The retired env var is ignored.
        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SSH_SOCKS_BLOCK_WEB_IN_MITM", "true")]);
        let c = cli(&[]);
        assert!(!c.socks_block_web_explicit);
        assert!(!Config::merge(c, None).unwrap().socks_block_web);
        drop(_env);

        let _env = EnvGuard::new(&[]);
        let c = cli(&["--socks-block-web"]);
        assert!(c.socks_block_web_explicit);
        assert!(Config::merge(c, None).unwrap().socks_block_web);

        // The retired flag is rejected.
        assert!(
            CliInput::try_parse_from(["rusty-conduit-ssh", "--socks-block-web-in-mitm"]).is_err()
        );

        let c = cli(&[]);
        assert!(!c.socks_block_web_explicit);
        let file = FileConfig {
            socks_block_web: Some(true),
            ..Default::default()
        };
        assert!(Config::merge(c, Some(file)).unwrap().socks_block_web);

        // The retired `[mitm] socks_block_web` key is an unknown field.
        let err = FileConfig::from_toml_str(
            "[mitm]
socks_block_web = true
",
            Path::new("x.toml"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("socks_block_web"), "{err}");
    }

    #[test]
    fn passphrase_provenance() {
        let _env = EnvGuard::new(&[]);
        let cfg = Config::merge(cli(&["--mitm-ca-passphrase", "s3cret"]), None).unwrap();
        assert!(cfg.passphrase_from_cli);
        assert_eq!(
            cfg.mitm_ca_passphrase.as_ref().map(Secret::expose),
            Some("s3cret")
        );
        assert!(cfg
            .notices()
            .iter()
            .any(|n| n.contains("--mitm-ca-passphrase")));
        assert!(!format!("{cfg:?}").contains("s3cret"), "Debug must redact");
        drop(_env);

        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SSH_MITM_CA_PASSPHRASE", "s3cret")]);
        let cfg = Config::merge(cli(&[]), None).unwrap();
        assert!(!cfg.passphrase_from_cli);
        assert_eq!(
            cfg.mitm_ca_passphrase.as_ref().map(Secret::expose),
            Some("s3cret")
        );
        assert!(cfg.notices().is_empty());
    }

    #[test]
    fn passphrase_file_trims_trailing_newline() {
        let path = temp_file("hunter2\n");
        let cfg = Config {
            mitm_ca_passphrase_file: Some(path.clone()),
            ..Config::default()
        };
        assert_eq!(
            cfg.resolve_passphrase()
                .unwrap()
                .as_ref()
                .map(Secret::expose),
            Some("hunter2")
        );
        fs::write(&path, "hunter2\r\n").unwrap();
        assert_eq!(
            cfg.resolve_passphrase()
                .unwrap()
                .as_ref()
                .map(Secret::expose),
            Some("hunter2")
        );
        fs::write(&path, "with space ").unwrap();
        assert_eq!(
            cfg.resolve_passphrase()
                .unwrap()
                .as_ref()
                .map(Secret::expose),
            Some("with space ")
        );
        fs::remove_file(path).ok();
    }

    /// Paths that are never read: a directory and, on Unix, an endless device.
    fn irregular_files() -> Vec<PathBuf> {
        let mut paths = vec![std::env::temp_dir()];
        if cfg!(unix) {
            paths.push("/dev/zero".into());
        }
        paths
    }

    #[test]
    fn config_file_must_be_regular_and_within_the_size_limit() {
        let _env = EnvGuard::new(&[]);
        let load = |path: &Path| load(&["--config", path.to_str().unwrap()]);
        for path in irregular_files() {
            let err = load(&path).unwrap_err();
            assert!(matches!(err, ConfigError::ReadFile { .. }), "{err}");
            assert!(err.to_string().ends_with(": not a regular file"), "{err}");
        }
        let path = temp_file(&"#".repeat(MAX_CONFIG_FILE));
        load(&path).unwrap();
        fs::write(&path, "#".repeat(MAX_CONFIG_FILE + 1)).unwrap();
        let err = load(&path).unwrap_err();
        assert!(matches!(err, ConfigError::ReadFile { .. }), "{err}");
        assert!(err.to_string().ends_with(": larger than 4096 KiB"), "{err}");
        fs::remove_file(path).ok();
    }

    #[test]
    fn passphrase_file_must_be_regular_and_within_the_size_limit() {
        let resolve = |path: &Path| {
            Config {
                mitm_ca_passphrase_file: Some(path.to_path_buf()),
                ..Config::default()
            }
            .resolve_passphrase()
        };
        for path in irregular_files() {
            let err = resolve(&path).unwrap_err();
            assert!(matches!(err, ConfigError::ReadPassphraseFile { .. }));
            assert!(err.to_string().ends_with(": not a regular file"), "{err}");
        }
        let path = temp_file(&"x".repeat(MAX_PASSPHRASE_FILE));
        assert_eq!(
            resolve(&path).unwrap().unwrap().expose().len(),
            MAX_PASSPHRASE_FILE
        );
        fs::write(&path, "x".repeat(MAX_PASSPHRASE_FILE + 1)).unwrap();
        let err = resolve(&path).unwrap_err();
        assert!(matches!(err, ConfigError::ReadPassphraseFile { .. }));
        assert!(err.to_string().ends_with(": larger than 64 KiB"), "{err}");
        fs::remove_file(path).ok();
    }

    // ---- FATAL validation rules ----

    #[test]
    fn fatal_both_ports_disabled() {
        let _env = EnvGuard::new(&[]);
        let err = load(&["--http-port", "0", "--socks-port", "0"]).unwrap_err();
        assert!(matches!(err, ConfigError::NoListeners));
        // Disabling only one is fine.
        load(&["--http-port", "0"]).unwrap();
        load(&["--socks-port", "0"]).unwrap();
    }

    #[test]
    fn fatal_p12_combined_with_pem() {
        let _env = EnvGuard::new(&[]);
        let err = load(&["--mitm-ca-p12", "a.p12", "--mitm-ca-cert", "c.pem"]).unwrap_err();
        assert!(matches!(err, ConfigError::AmbiguousCaSource));
        let err = load(&["--mitm-ca-p12", "a.p12", "--mitm-ca-key", "k.pem"]).unwrap_err();
        assert!(matches!(err, ConfigError::AmbiguousCaSource));
        let err = load(&[
            "--mitm-ca-p12",
            "a.p12",
            "--mitm-ca-cert",
            "c.pem",
            "--mitm-ca-key",
            "k.pem",
        ])
        .unwrap_err();
        assert!(matches!(err, ConfigError::AmbiguousCaSource));
    }

    #[test]
    fn fatal_ambiguous_ca_across_sources() {
        let path = temp_file("[mitm]\nca_cert = \"c.pem\"\nca_key = \"k.pem\"\n");
        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SSH_MITM_CA_P12", "a.p12")]);
        let err = load(&["--config", path.to_str().unwrap()]).unwrap_err();
        assert!(matches!(err, ConfigError::AmbiguousCaSource));
        fs::remove_file(path).ok();
    }

    #[test]
    fn fatal_incomplete_pem_pair() {
        let _env = EnvGuard::new(&[]);
        let err = load(&["--mitm-ca-cert", "c.pem"]).unwrap_err();
        assert!(matches!(err, ConfigError::IncompletePemCa));
        let err = load(&["--mitm-ca-key", "k.pem"]).unwrap_err();
        assert!(matches!(err, ConfigError::IncompletePemCa));
        let cfg = load(&["--mitm-ca-cert", "c.pem", "--mitm-ca-key", "k.pem"]).unwrap();
        assert!(cfg.mitm_enabled());
        assert_eq!(
            cfg.ca_source(),
            Some(CaSource::Pem {
                cert: "c.pem".into(),
                key: "k.pem".into()
            })
        );
    }

    #[test]
    fn fatal_both_passphrase_sources() {
        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SSH_MITM_CA_PASSPHRASE_FILE", "/pass")]);
        let err = load(&["--mitm-ca-passphrase", "x"]).unwrap_err();
        assert!(matches!(err, ConfigError::ConflictingPassphrase));
    }

    #[test]
    fn fatal_cert_ttl_below_10s() {
        let _env = EnvGuard::new(&[]);
        let err = load(&["--mitm-cert-ttl", "9s"]).unwrap_err();
        assert!(matches!(err, ConfigError::CertTtlTooShort(d) if d == Duration::from_secs(9)));
        let err = load(&["--mitm-cert-ttl", "9999ms"]).unwrap_err();
        assert!(matches!(err, ConfigError::CertTtlTooShort(_)));
        let cfg = load(&["--mitm-cert-ttl", "10s"]).unwrap();
        assert_eq!(cfg.mitm_cert_ttl, Duration::from_secs(10));
    }

    #[test]
    fn fatal_cert_ttl_below_10s_from_toml() {
        let path = temp_file("[mitm]\ncert_ttl = \"5s\"\n");
        let _env = EnvGuard::new(&[]);
        let err = load(&["--config", path.to_str().unwrap()]).unwrap_err();
        assert!(matches!(err, ConfigError::CertTtlTooShort(_)));
        fs::remove_file(path).ok();
    }

    #[test]
    fn fatal_bad_config_file() {
        let _env = EnvGuard::new(&[]);
        let err = load(&["--config", "/definitely/not/here.toml"]).unwrap_err();
        assert!(matches!(err, ConfigError::ReadFile { .. }));

        let path = temp_file("unknown_key = 1\n");
        let err = load(&["--config", path.to_str().unwrap()]).unwrap_err();
        assert!(matches!(err, ConfigError::ParseFile { .. }));
        fs::remove_file(path).ok();

        let path = temp_file("[logging]\nlevel = \"loud\"\n");
        let err = load(&["--config", path.to_str().unwrap()]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidFileValue {
                key: "logging.level",
                ..
            }
        ));
        fs::remove_file(path).ok();

        let path = temp_file("[mitm]\ncert_ttl = \"forever\"\n");
        let err = load(&["--config", path.to_str().unwrap()]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidFileValue {
                key: "mitm.cert_ttl",
                ..
            }
        ));
        fs::remove_file(path).ok();
    }

    #[test]
    fn invalid_cli_values_are_rejected() {
        let _env = EnvGuard::new(&[]);
        for args in [
            &["rusty-conduit-ssh", "--log-level", "loud"][..],
            &["rusty-conduit-ssh", "--log-format", "xml"][..],
            &["rusty-conduit-ssh", "--bind", "not-an-ip"][..],
            &["rusty-conduit-ssh", "--http-port", "70000"][..],
            &["rusty-conduit-ssh", "--mitm-cert-ttl", "soon"][..],
        ] {
            assert!(CliInput::try_parse_from(args).is_err(), "{args:?}");
        }
    }

    // ---- INFO notices ----

    #[test]
    fn notice_non_loopback_bind() {
        let _env = EnvGuard::new(&[]);
        for bind in ["0.0.0.0", "192.168.1.10", "::"] {
            let cfg = load(&["--bind", bind]).unwrap();
            assert!(cfg.is_non_loopback_bind(), "{bind}");
            assert!(cfg.notices()[0].contains("NO authentication"), "{bind}");
        }
        for bind in ["127.0.0.1", "::1"] {
            let cfg = load(&["--bind", bind]).unwrap();
            assert!(!cfg.is_non_loopback_bind(), "{bind}");
            assert!(cfg.notices().is_empty(), "{bind}");
        }
    }

    #[test]
    fn socks_block_web_works_without_mitm_no_inactive_notice() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&["--socks-block-web"]).unwrap();
        assert!(cfg.socks_block_web);
        assert!(cfg.notices().is_empty());
    }

    #[test]
    fn multiplexed_when_ports_equal() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&["--http-port", "8080", "--socks-port", "8080"]).unwrap();
        assert!(cfg.is_multiplexed());
        assert!(cfg.summary().contains("multiplexed=true"));
    }

    // ---- Resource caps ----

    const CAPS_TOML: &str = "max_connections = 11\n[mitm]\ncert_cache_max_entries = 22\n";

    #[test]
    fn caps_defaults() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&[]).unwrap();
        assert_eq!(cfg.max_connections, 4096);
        assert_eq!(cfg.mitm_cert_cache_max_entries, 10_240);
        let s = cfg.summary();
        assert!(s.contains("max_connections=4096"), "{s}");
        assert!(s.contains("mitm_cert_cache_max_entries=10240"), "{s}");
    }

    #[test]
    fn caps_from_toml() {
        let path = temp_file(CAPS_TOML);
        let _env = EnvGuard::new(&[]);
        let cfg = load(&["--config", path.to_str().unwrap()]).unwrap();
        assert_eq!(cfg.max_connections, 11);
        assert_eq!(cfg.mitm_cert_cache_max_entries, 22);
        fs::remove_file(path).ok();
    }

    #[test]
    fn caps_env_overrides_toml() {
        let path = temp_file(CAPS_TOML);
        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SSH_MAX_CONNECTIONS", "33"),
            ("RUSTY_CONDUIT_SSH_MITM_CERT_CACHE_MAX_ENTRIES", "44"),
        ]);
        let cfg = load(&["--config", path.to_str().unwrap()]).unwrap();
        assert_eq!(cfg.max_connections, 33);
        assert_eq!(cfg.mitm_cert_cache_max_entries, 44);
        fs::remove_file(path).ok();
    }

    #[test]
    fn caps_cli_overrides_env_and_toml() {
        let path = temp_file(CAPS_TOML);
        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SSH_MAX_CONNECTIONS", "33"),
            ("RUSTY_CONDUIT_SSH_MITM_CERT_CACHE_MAX_ENTRIES", "44"),
        ]);
        let cfg = load(&[
            "--config",
            path.to_str().unwrap(),
            "--max-connections",
            "55",
            "--mitm-cert-cache-max-entries",
            "66",
        ])
        .unwrap();
        assert_eq!(cfg.max_connections, 55);
        assert_eq!(cfg.mitm_cert_cache_max_entries, 66);
        fs::remove_file(path).ok();
    }

    #[test]
    fn reverse_cap_follows_forward_cap_when_unset() {
        let _env = EnvGuard::new(&[]);
        assert_eq!(load(&[]).unwrap().reverse_max_connections, 4096);

        let path = temp_file(CAPS_TOML);
        let cfg = load(&["--config", path.to_str().unwrap()]).unwrap();
        assert_eq!(cfg.reverse_max_connections, 11);
        let cfg = load(&[
            "--config",
            path.to_str().unwrap(),
            "--max-connections",
            "55",
        ])
        .unwrap();
        assert_eq!(
            cfg.reverse_max_connections, 55,
            "follows the winning forward layer"
        );
        fs::remove_file(path).ok();
    }

    #[test]
    fn reverse_cap_layers_override_forward_cap() {
        let path = temp_file("max_connections = 11\n[reverse]\nmax_connections = 22\n");
        let env = EnvGuard::new(&[]);
        let cfg = load(&["--config", path.to_str().unwrap()]).unwrap();
        assert_eq!((cfg.max_connections, cfg.reverse_max_connections), (11, 22));
        drop(env);

        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SSH_REVERSE_MAX_CONNECTIONS", "33")]);
        let cfg = load(&[
            "--config",
            path.to_str().unwrap(),
            "--max-connections",
            "55",
        ])
        .unwrap();
        assert_eq!((cfg.max_connections, cfg.reverse_max_connections), (55, 33));

        let cfg = load(&[
            "--config",
            path.to_str().unwrap(),
            "--reverse-max-connections",
            "0",
        ])
        .unwrap();
        assert_eq!(
            (cfg.max_connections, cfg.reverse_max_connections),
            (11, 0),
            "CLI beats env"
        );
        fs::remove_file(path).ok();
    }

    #[test]
    fn caps_zero_means_unlimited_at_every_layer() {
        let path = temp_file("max_connections = 0\n[mitm]\ncert_cache_max_entries = 0\n");
        let _env = EnvGuard::new(&[]);
        let cfg = load(&["--config", path.to_str().unwrap()]).unwrap();
        assert_eq!(cfg.max_connections, 0);
        assert_eq!(cfg.mitm_cert_cache_max_entries, 0);
        let s = cfg.summary();
        assert!(s.contains("max_connections=unlimited"), "{s}");
        assert!(s.contains("mitm_cert_cache_max_entries=unlimited"), "{s}");
        fs::remove_file(path).ok();
        drop(_env);

        // An explicit CLI 0 beats a non-zero env value rather than falling through.
        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SSH_MAX_CONNECTIONS", "33"),
            ("RUSTY_CONDUIT_SSH_MITM_CERT_CACHE_MAX_ENTRIES", "44"),
        ]);
        let cfg = load(&[
            "--max-connections",
            "0",
            "--mitm-cert-cache-max-entries",
            "0",
        ])
        .unwrap();
        assert_eq!(cfg.max_connections, 0);
        assert_eq!(cfg.mitm_cert_cache_max_entries, 0);
    }

    #[test]
    fn caps_reject_invalid_values() {
        let _env = EnvGuard::new(&[]);
        for args in [
            &["rusty-conduit-ssh", "--max-connections", "-1"][..],
            &["rusty-conduit-ssh", "--max-connections", "many"][..],
            &["rusty-conduit-ssh", "--mitm-cert-cache-max-entries", "-1"][..],
            &["rusty-conduit-ssh", "--mitm-cert-cache-max-entries", "many"][..],
        ] {
            assert!(CliInput::try_parse_from(args).is_err(), "{args:?}");
        }
        let path = temp_file("max_connections = -1\n");
        let err = load(&["--config", path.to_str().unwrap()]).unwrap_err();
        assert!(matches!(err, ConfigError::ParseFile { .. }), "{err}");
        fs::remove_file(path).ok();
    }

    #[test]
    fn summary_never_contains_passphrase() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&["--mitm-ca-p12", "a.p12", "--mitm-ca-passphrase", "s3cret"]).unwrap();
        let s = cfg.summary();
        assert!(s.contains("mitm=on(pkcs12)"));
        assert!(!s.contains("s3cret"));
    }

    // ---- SSH tunnel options ----

    const SSH_TOML: &str = r#"
[ssh]
target = "file-host"
bin = "/file/ssh"
socks_bind = "127.0.0.2"
socks_port = 1111
ip_version = 6
port = 2201
identity = "/file/id"
password_file = "/file/pw"
config = "/file/ssh_config"
jump = "file-jump"
server_alive_interval = "20s"
server_alive_count_max = 4
no_reconnect = true
reconnect_initial_delay = "2s"
reconnect_max_delay = "40s"
startup_timeout = "50s"
extra_args = ["-o", "Compression=yes"]
"#;

    #[test]
    fn clap_definition_is_valid() {
        CliArgs::command().debug_assert();
    }

    #[test]
    fn ssh_defaults() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&[]).unwrap();
        assert_eq!(cfg.ssh_target.as_deref(), Some("test-host"));
        assert_eq!(cfg.ssh_bin, PathBuf::from("ssh"));
        assert_eq!(cfg.ssh_socks_bind, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(cfg.ssh_socks_port, 0);
        assert_eq!(cfg.ssh_ip_version, SshIpVersion::V4);
        assert_eq!(cfg.ssh_port, None);
        assert_eq!(cfg.ssh_identity, None);
        assert_eq!(cfg.ssh_password_file, None);
        assert_eq!(cfg.ssh_config, None);
        assert_eq!(cfg.ssh_jump, None);
        assert_eq!(cfg.ssh_server_alive_interval, Duration::from_secs(15));
        assert_eq!(cfg.ssh_server_alive_count_max, 3);
        assert!(!cfg.no_reconnect);
        assert_eq!(cfg.reconnect_initial_delay, Duration::from_secs(1));
        assert_eq!(cfg.reconnect_max_delay, Duration::from_secs(30));
        assert_eq!(cfg.ssh_startup_timeout, Duration::from_secs(30));
        assert!(cfg.ssh_extra_args.is_empty());
    }

    #[test]
    fn ssh_toml_overrides_defaults() {
        let path = temp_file(SSH_TOML);
        let _env = EnvGuard::new(&[]);
        let cfg = load_exact(&["--config", path.to_str().unwrap()]).unwrap();
        assert_eq!(cfg.ssh_target.as_deref(), Some("file-host"));
        assert_eq!(cfg.ssh_bin, PathBuf::from("/file/ssh"));
        assert_eq!(cfg.ssh_socks_bind, "127.0.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(cfg.ssh_socks_port, 1111);
        assert_eq!(cfg.ssh_ip_version, SshIpVersion::V6);
        assert_eq!(cfg.ssh_port, Some(2201));
        assert_eq!(cfg.ssh_identity, Some(PathBuf::from("/file/id")));
        assert_eq!(cfg.ssh_password_file, Some(PathBuf::from("/file/pw")));
        assert_eq!(cfg.ssh_config, Some(PathBuf::from("/file/ssh_config")));
        assert_eq!(cfg.ssh_jump.as_deref(), Some("file-jump"));
        assert_eq!(cfg.ssh_server_alive_interval, Duration::from_secs(20));
        assert_eq!(cfg.ssh_server_alive_count_max, 4);
        assert!(cfg.no_reconnect);
        assert_eq!(cfg.reconnect_initial_delay, Duration::from_secs(2));
        assert_eq!(cfg.reconnect_max_delay, Duration::from_secs(40));
        assert_eq!(cfg.ssh_startup_timeout, Duration::from_secs(50));
        assert_eq!(cfg.ssh_extra_args, ["-o", "Compression=yes"]);
        fs::remove_file(path).ok();
    }

    #[test]
    fn ssh_env_overrides_toml() {
        let path = temp_file(SSH_TOML);
        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SSH_CONFIG", path.to_str().unwrap()),
            ("RUSTY_CONDUIT_SSH_TARGET", "env-host"),
            ("RUSTY_CONDUIT_SSH_SSH_BIN", "/env/ssh"),
            ("RUSTY_CONDUIT_SSH_SSH_SOCKS_BIND", "::1"),
            ("RUSTY_CONDUIT_SSH_SSH_SOCKS_PORT", "2222"),
            ("RUSTY_CONDUIT_SSH_SSH_IP_VERSION", "auto"),
            ("RUSTY_CONDUIT_SSH_SSH_PORT", "2202"),
            ("RUSTY_CONDUIT_SSH_SSH_IDENTITY", "/env/id"),
            ("RUSTY_CONDUIT_SSH_SSH_PASSWORD_FILE", "/env/pw"),
            ("RUSTY_CONDUIT_SSH_SSH_CONFIG", "/env/ssh_config"),
            ("RUSTY_CONDUIT_SSH_SSH_JUMP", "env-jump"),
            ("RUSTY_CONDUIT_SSH_SSH_SERVER_ALIVE_INTERVAL", "21s"),
            ("RUSTY_CONDUIT_SSH_SSH_SERVER_ALIVE_COUNT_MAX", "5"),
            ("RUSTY_CONDUIT_SSH_NO_RECONNECT", "false"),
            ("RUSTY_CONDUIT_SSH_RECONNECT_INITIAL_DELAY", "3s"),
            ("RUSTY_CONDUIT_SSH_RECONNECT_MAX_DELAY", "41s"),
            ("RUSTY_CONDUIT_SSH_SSH_STARTUP_TIMEOUT", "51s"),
        ]);
        let cfg = load_exact(&[]).unwrap();
        assert_eq!(cfg.config_path, Some(path.clone()));
        assert_eq!(cfg.ssh_target.as_deref(), Some("env-host"));
        assert_eq!(cfg.ssh_bin, PathBuf::from("/env/ssh"));
        assert_eq!(cfg.ssh_socks_bind, "::1".parse::<IpAddr>().unwrap());
        assert_eq!(cfg.ssh_socks_port, 2222);
        assert_eq!(cfg.ssh_ip_version, SshIpVersion::Auto);
        assert_eq!(cfg.ssh_port, Some(2202));
        assert_eq!(cfg.ssh_identity, Some(PathBuf::from("/env/id")));
        assert_eq!(cfg.ssh_password_file, Some(PathBuf::from("/env/pw")));
        assert_eq!(cfg.ssh_config, Some(PathBuf::from("/env/ssh_config")));
        assert_eq!(cfg.ssh_jump.as_deref(), Some("env-jump"));
        assert_eq!(cfg.ssh_server_alive_interval, Duration::from_secs(21));
        assert_eq!(cfg.ssh_server_alive_count_max, 5);
        assert!(!cfg.no_reconnect, "env false overrides toml true");
        assert_eq!(cfg.reconnect_initial_delay, Duration::from_secs(3));
        assert_eq!(cfg.reconnect_max_delay, Duration::from_secs(41));
        assert_eq!(cfg.ssh_startup_timeout, Duration::from_secs(51));
        // No env form: falls through to TOML.
        assert_eq!(cfg.ssh_extra_args, ["-o", "Compression=yes"]);
        fs::remove_file(path).ok();
    }

    #[test]
    fn ssh_cli_overrides_env_and_toml() {
        let path = temp_file(SSH_TOML);
        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SSH_CONFIG", path.to_str().unwrap()),
            ("RUSTY_CONDUIT_SSH_TARGET", "env-host"),
            ("RUSTY_CONDUIT_SSH_SSH_BIN", "/env/ssh"),
            ("RUSTY_CONDUIT_SSH_SSH_PORT", "2202"),
            ("RUSTY_CONDUIT_SSH_SSH_IDENTITY", "/env/id"),
            ("RUSTY_CONDUIT_SSH_SSH_PASSWORD_FILE", "/env/pw"),
            ("RUSTY_CONDUIT_SSH_SSH_CONFIG", "/env/ssh_config"),
            ("RUSTY_CONDUIT_SSH_SSH_JUMP", "env-jump"),
            ("RUSTY_CONDUIT_SSH_NO_RECONNECT", "false"),
        ]);
        let cfg = load_exact(&[
            "cli-host",
            "--ssh-bin",
            "/cli/ssh",
            "--ssh-socks-bind",
            "127.0.0.3",
            "--ssh-socks-port",
            "3333",
            "--ssh-ip-version",
            "4",
            "-p",
            "2203",
            "-i",
            "/cli/id",
            "--ssh-password-file",
            "/cli/pw",
            "-F",
            "/cli/ssh_config",
            "-J",
            "cli-jump",
            "--ssh-server-alive-interval",
            "22s",
            "--ssh-server-alive-count-max",
            "6",
            "--no-reconnect",
            "--reconnect-initial-delay",
            "4s",
            "--reconnect-max-delay",
            "42s",
            "--ssh-startup-timeout",
            "52s",
            "--",
            "-o",
            "LogLevel=ERROR",
        ])
        .unwrap();
        assert_eq!(cfg.ssh_target.as_deref(), Some("cli-host"));
        assert_eq!(cfg.ssh_bin, PathBuf::from("/cli/ssh"));
        assert_eq!(cfg.ssh_socks_bind, "127.0.0.3".parse::<IpAddr>().unwrap());
        assert_eq!(cfg.ssh_socks_port, 3333);
        assert_eq!(cfg.ssh_ip_version, SshIpVersion::V4);
        assert_eq!(cfg.ssh_port, Some(2203));
        assert_eq!(cfg.ssh_identity, Some(PathBuf::from("/cli/id")));
        assert_eq!(cfg.ssh_password_file, Some(PathBuf::from("/cli/pw")));
        assert_eq!(cfg.ssh_config, Some(PathBuf::from("/cli/ssh_config")));
        assert_eq!(cfg.ssh_jump.as_deref(), Some("cli-jump"));
        assert_eq!(cfg.ssh_server_alive_interval, Duration::from_secs(22));
        assert_eq!(cfg.ssh_server_alive_count_max, 6);
        assert!(cfg.no_reconnect);
        assert_eq!(cfg.reconnect_initial_delay, Duration::from_secs(4));
        assert_eq!(cfg.reconnect_max_delay, Duration::from_secs(42));
        assert_eq!(cfg.ssh_startup_timeout, Duration::from_secs(52));
        assert_eq!(cfg.ssh_extra_args, ["-o", "LogLevel=ERROR"]);
        fs::remove_file(path).ok();
    }

    #[test]
    fn ssh_backend_precedence() {
        let path = temp_file("[ssh]\nbackend = \"openssh\"\n");
        let file = path.to_str().unwrap();
        {
            let _env = EnvGuard::new(&[]);
            let cfg = load(&[]).unwrap();
            assert_eq!(cfg.ssh_backend, SshBackend::Auto);
            assert!(cfg.uses_russh());
            assert!(cfg.summary().contains(" ssh_backend=russh "));
            let cfg = load(&["--config", file]).unwrap();
            assert_eq!(cfg.ssh_backend, SshBackend::Openssh);
            assert!(!cfg.uses_russh());
            assert!(cfg.summary().contains(" ssh_backend=openssh "));
            let args = ["rusty-conduit-ssh", "--ssh-backend", "putty"];
            assert!(CliInput::try_parse_from(args).is_err());
        }
        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SSH_SSH_BACKEND", "russh")]);
        let cfg = load(&["--config", file]).unwrap();
        assert_eq!(cfg.ssh_backend, SshBackend::Russh);
        let cfg = load(&["--config", file, "--ssh-backend", "auto"]).unwrap();
        assert_eq!(cfg.ssh_backend, SshBackend::Auto);
        fs::remove_file(path).ok();
    }

    #[test]
    fn options_of_openssh_select_it_and_exclude_russh() {
        let options: [(&[&str], &str, &str, &str); 5] = [
            (
                &["--ssh-bin", "ssh"],
                "--ssh-bin",
                "SSH_BIN",
                "bin = \"ssh\"",
            ),
            (
                &["-F", "/x"],
                "--ssh-config",
                "SSH_CONFIG",
                "config = \"/x\"",
            ),
            (
                &["--ssh-socks-bind", "127.0.0.1"],
                "--ssh-socks-bind",
                "SSH_SOCKS_BIND",
                "socks_bind = \"127.0.0.1\"",
            ),
            (
                &["--ssh-socks-port", "0"],
                "--ssh-socks-port",
                "SSH_SOCKS_PORT",
                "socks_port = 0",
            ),
            (&["--", "-4"], "ssh.extra_args", "", "extra_args = [\"-4\"]"),
        ];
        // They count even with the default value, and wherever they come from.
        for (args, name, env, toml) in options {
            let check = |args: &[&str]| {
                let cfg = load(args).unwrap();
                assert!(!cfg.uses_russh(), "{args:?}");
                let args = [&["--ssh-backend", "russh"], args].concat();
                let err = load(&args).unwrap_err().to_string();
                assert!(err.contains(name), "{args:?}: {err}");
                assert!(err.contains("which only OpenSSH has"), "{err}");
            };
            {
                let _env = EnvGuard::new(&[]);
                check(args);
                let path = temp_file(&format!("[ssh]\n{toml}\n"));
                check(&["--config", path.to_str().unwrap()]);
                fs::remove_file(path).ok();
            }
            if !env.is_empty() {
                let value = toml.split(" = ").nth(1).unwrap().trim_matches('"');
                let _env = EnvGuard::new(&[(&format!("RUSTY_CONDUIT_SSH_{env}"), value)]);
                check(&[]);
            }
        }
    }

    #[test]
    fn known_hosts_and_keyboard_interactive_settings() {
        let text = "[ssh]\nknown_hosts = \"/file/kh\"\nallow_kbd_interactive = true\n";
        let path = temp_file(text);
        let file = path.to_str().unwrap();
        {
            let _env = EnvGuard::new(&[]);
            let cfg = load(&[]).unwrap();
            assert_eq!(cfg.ssh_known_hosts, None);
            assert!(!cfg.ssh_allow_kbd_interactive);
            let cfg = load(&["--config", file]).unwrap();
            assert_eq!(cfg.ssh_known_hosts, Some(PathBuf::from("/file/kh")));
            assert!(cfg.ssh_allow_kbd_interactive);
            assert!(
                load(&["--ssh-allow-kbd-interactive"])
                    .unwrap()
                    .ssh_allow_kbd_interactive
            );
            // OpenSSH would silently not use the file.
            for args in [&["--ssh-backend", "openssh"][..], &["--ssh-bin", "ssh"]] {
                let args = [&["--ssh-known-hosts", "/x"], args].concat();
                let err = load(&args).unwrap_err().to_string();
                assert!(err.contains(args[2]), "{err}");
                assert!(err.contains("UserKnownHostsFile"), "{err}");
            }
        }
        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SSH_SSH_KNOWN_HOSTS", "/env/kh"),
            ("RUSTY_CONDUIT_SSH_SSH_ALLOW_KBD_INTERACTIVE", "false"),
        ]);
        let cfg = load(&["--config", file]).unwrap();
        assert_eq!(cfg.ssh_known_hosts, Some(PathBuf::from("/env/kh")));
        assert!(!cfg.ssh_allow_kbd_interactive);
        let cfg = load(&["--config", file, "--ssh-known-hosts", "/cli/kh"]).unwrap();
        assert_eq!(cfg.ssh_known_hosts, Some(PathBuf::from("/cli/kh")));
        fs::remove_file(path).ok();
    }

    #[test]
    fn jump_password_files_follow_the_usual_precedence() {
        let path = temp_file(
            "[ssh]\ntarget = \"h\"\n[ssh.jump_password_files]\n\"a@j1:22\" = \"/f/1\"\nj2 = \"/f/2\"\n",
        );
        let toml = path.to_str().unwrap();
        let files = |cfg: Config| -> Vec<(String, PathBuf)> {
            cfg.ssh_jump_password_files
                .into_iter()
                .map(|f| (f.host, f.path))
                .collect()
        };
        {
            let _env = EnvGuard::new(&[]);
            assert!(files(load(&[]).unwrap()).is_empty());
            assert_eq!(
                files(load_exact(&["--config", toml]).unwrap()),
                [
                    ("a@j1:22".into(), "/f/1".into()),
                    ("j2".into(), "/f/2".into())
                ]
            );
        }
        let _env = EnvGuard::new(&[(
            "RUSTY_CONDUIT_SSH_SSH_JUMP_PASSWORD_FILE",
            "j3=/e/3,j4=/e/4",
        )]);
        assert_eq!(
            files(load_exact(&["--config", toml]).unwrap()),
            [("j3".into(), "/e/3".into()), ("j4".into(), "/e/4".into())]
        );
        let cli = ["--config", toml, "--ssh-jump-password-file", "j5=/c=5"];
        assert_eq!(
            files(load_exact(&cli).unwrap()),
            [("j5".into(), "/c=5".into())]
        );
        for bad in ["j", "=/p", "j="] {
            assert!(bad.parse::<JumpPasswordFile>().is_err(), "{bad}");
        }
        fs::remove_file(path).ok();
    }

    #[test]
    fn target_forms_and_precedence() {
        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SSH_TARGET", "env-host")]);
        let positional = load_exact(&["pos-host"]).unwrap();
        assert_eq!(positional.ssh_target.as_deref(), Some("pos-host"));
        let option = load_exact(&["--target", "opt-host"]).unwrap();
        assert_eq!(option.ssh_target.as_deref(), Some("opt-host"));
        let env = load_exact(&[]).unwrap();
        assert_eq!(env.ssh_target.as_deref(), Some("env-host"));

        let err =
            CliInput::try_parse_from(["rusty-conduit-ssh", "a", "--target", "b"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn ip_version_parsing() {
        for (s, v) in [
            ("4", SshIpVersion::V4),
            ("6", SshIpVersion::V6),
            ("auto", SshIpVersion::Auto),
            ("AUTO", SshIpVersion::Auto),
        ] {
            assert_eq!(s.parse::<SshIpVersion>().unwrap(), v);
        }
        assert!("5".parse::<SshIpVersion>().is_err());

        let _env = EnvGuard::new(&[]);
        for (toml, expected) in [
            ("[ssh]\nip_version = 4\n", SshIpVersion::V4),
            ("[ssh]\nip_version = \"6\"\n", SshIpVersion::V6),
            ("[ssh]\nip_version = \"auto\"\n", SshIpVersion::Auto),
        ] {
            let path = temp_file(toml);
            let cfg = load(&["--config", path.to_str().unwrap()]).unwrap();
            assert_eq!(cfg.ssh_ip_version, expected, "{toml}");
            fs::remove_file(path).ok();
        }
        let path = temp_file("[ssh]\nip_version = 5\n");
        let err = load(&["--config", path.to_str().unwrap()]).unwrap_err();
        assert!(matches!(err, ConfigError::ParseFile { .. }), "{err}");
        fs::remove_file(path).ok();
    }

    #[test]
    fn fatal_missing_target() {
        let _env = EnvGuard::new(&[]);
        let err = load_exact(&[]).unwrap_err();
        assert!(matches!(err, ConfigError::MissingSshTarget), "{err}");
    }

    #[test]
    fn fatal_empty_target_from_every_source() {
        let _env = EnvGuard::new(&[]);
        for args in [&[""][..], &["   "][..], &["--target", ""][..]] {
            let err = load_exact(args).unwrap_err();
            assert!(matches!(err, ConfigError::EmptySshTarget), "{args:?}");
        }
        let path = temp_file("[ssh]\ntarget = \"\"\n");
        let err = load_exact(&["--config", path.to_str().unwrap()]).unwrap_err();
        assert!(matches!(err, ConfigError::EmptySshTarget), "{err}");
        fs::remove_file(path).ok();
        drop(_env);

        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SSH_TARGET", " ")]);
        let err = load_exact(&[]).unwrap_err();
        assert!(matches!(err, ConfigError::EmptySshTarget), "{err}");
    }

    #[test]
    fn fatal_reconnect_delay_order() {
        let _env = EnvGuard::new(&[]);
        let err = load(&[
            "--reconnect-initial-delay",
            "31s",
            "--reconnect-max-delay",
            "30s",
        ])
        .unwrap_err();
        assert!(
            matches!(
                err,
                ConfigError::ReconnectDelayOrder { initial, max }
                    if initial == Duration::from_secs(31) && max == Duration::from_secs(30)
            ),
            "{err}"
        );
        load(&[
            "--reconnect-initial-delay",
            "30s",
            "--reconnect-max-delay",
            "30s",
        ])
        .unwrap();
    }

    #[test]
    fn fatal_invalid_ssh_durations_in_toml() {
        let _env = EnvGuard::new(&[]);
        for (toml, expected) in [
            (
                "[ssh]\nserver_alive_interval = \"x\"\n",
                "ssh.server_alive_interval",
            ),
            (
                "[ssh]\nreconnect_initial_delay = \"x\"\n",
                "ssh.reconnect_initial_delay",
            ),
            (
                "[ssh]\nreconnect_max_delay = \"x\"\n",
                "ssh.reconnect_max_delay",
            ),
            ("[ssh]\nstartup_timeout = \"x\"\n", "ssh.startup_timeout"),
        ] {
            let path = temp_file(toml);
            let err = load(&["--config", path.to_str().unwrap()]).unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidFileValue { key, .. } if key == expected),
                "{err}"
            );
            fs::remove_file(path).ok();
        }
    }

    #[test]
    fn invalid_ssh_cli_values_are_rejected() {
        let _env = EnvGuard::new(&[]);
        for args in [
            &["rusty-conduit-ssh", "--ssh-ip-version", "5"][..],
            &["rusty-conduit-ssh", "--ssh-socks-bind", "nope"][..],
            &["rusty-conduit-ssh", "--ssh-socks-port", "70000"][..],
            &["rusty-conduit-ssh", "-p", "70000"][..],
            &["rusty-conduit-ssh", "--ssh-server-alive-count-max", "-1"][..],
            &["rusty-conduit-ssh", "--reconnect-max-delay", "soon"][..],
        ] {
            assert!(CliInput::try_parse_from(args).is_err(), "{args:?}");
        }
    }

    // ---- Reverse proxy ----

    const REVERSE_TOML: &str =
        "[reverse]\nbind = \"127.0.0.2\"\nhttp_port = 7001\nsocks_port = 7002\n";

    #[test]
    fn reverse_is_disabled_by_default() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&[]).unwrap();
        assert_eq!(cfg.reverse_bind, DEFAULT_REVERSE_BIND);
        assert_eq!((cfg.reverse_http_port, cfg.reverse_socks_port), (0, 0));
        assert!(!cfg.reverse_enabled());
        assert!(!cfg.is_reverse_multiplexed());
        assert!(!cfg.summary().contains("reverse_"));
    }

    #[test]
    fn reverse_toml_env_cli_precedence() {
        let path = temp_file(REVERSE_TOML);
        let config = path.to_str().unwrap();
        let _env = EnvGuard::new(&[]);
        let cfg = load(&["--config", config]).unwrap();
        assert_eq!(cfg.reverse_bind, "127.0.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(
            (cfg.reverse_http_port, cfg.reverse_socks_port),
            (7001, 7002)
        );
        drop(_env);

        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SSH_REVERSE_BIND", "::1"),
            ("RUSTY_CONDUIT_SSH_REVERSE_HTTP_PORT", "7101"),
        ]);
        let cfg = load(&["--config", config]).unwrap();
        assert_eq!(cfg.reverse_bind, "::1".parse::<IpAddr>().unwrap());
        assert_eq!(
            (cfg.reverse_http_port, cfg.reverse_socks_port),
            (7101, 7002)
        );

        let cfg = load(&[
            "--config",
            config,
            "--reverse-bind",
            "127.0.0.3",
            "--reverse-http-port",
            "0",
            "--reverse-socks-port",
            "7202",
        ])
        .unwrap();
        assert_eq!(cfg.reverse_bind, "127.0.0.3".parse::<IpAddr>().unwrap());
        assert_eq!((cfg.reverse_http_port, cfg.reverse_socks_port), (0, 7202));
        fs::remove_file(path).ok();
    }

    #[test]
    fn reverse_rejects_invalid_values() {
        let _env = EnvGuard::new(&[]);
        for args in [
            &["rusty-conduit-ssh", "--reverse-bind", "nope"][..],
            &["rusty-conduit-ssh", "--reverse-http-port", "70000"][..],
            &["rusty-conduit-ssh", "--reverse-socks-port", "-1"][..],
        ] {
            assert!(CliInput::try_parse_from(args).is_err(), "{args:?}");
        }
        let path = temp_file("[reverse]\nunknown = 1\n");
        let err = load(&["--config", path.to_str().unwrap()]).unwrap_err();
        assert!(matches!(err, ConfigError::ParseFile { .. }), "{err}");
        fs::remove_file(path).ok();
    }

    #[test]
    fn reverse_only_mode_passes_validation() {
        let _env = EnvGuard::new(&[]);
        for flag in ["--reverse-http-port", "--reverse-socks-port"] {
            let cfg = load(&["--http-port", "0", "--socks-port", "0", flag, "8888"]).unwrap();
            assert!(!cfg.forward_enabled());
            assert!(cfg.reverse_enabled());
        }
        let err = load(&[
            "--http-port",
            "0",
            "--socks-port",
            "0",
            "--reverse-http-port",
            "0",
            "--reverse-socks-port",
            "0",
        ])
        .unwrap_err();
        assert!(matches!(err, ConfigError::NoListeners));
    }

    #[test]
    fn reverse_multiplexing_and_summary() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&[
            "--reverse-http-port",
            "8888",
            "--reverse-socks-port",
            "8888",
        ])
        .unwrap();
        assert!(cfg.is_reverse_multiplexed());
        let s = cfg.summary();
        assert!(s.contains("reverse_bind=127.0.0.1"), "{s}");
        assert!(s.contains("reverse_http_port=8888"), "{s}");
        assert!(s.contains("reverse_max_connections=4096"), "{s}");
        assert!(s.contains("reverse_socks_port=8888"), "{s}");
        assert!(s.contains("reverse_multiplexed=true"), "{s}");

        let cfg = load(&["--reverse-socks-port", "8889"]).unwrap();
        assert!(!cfg.is_reverse_multiplexed());
        let s = cfg.summary();
        assert!(s.contains("reverse_http_port=disabled"), "{s}");
        assert!(s.contains("reverse_socks_port=8889"), "{s}");
    }

    #[test]
    fn reverse_notice_only_for_enabled_non_loopback_bind() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&["--reverse-bind", "0.0.0.0", "--reverse-http-port", "8888"]).unwrap();
        let notices = cfg.notices();
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].contains("reverse proxy"), "{notices:?}");
        assert!(notices[0].contains("NO authentication"), "{notices:?}");

        // Set but disabled, or loopback: nothing to warn about.
        assert!(load(&["--reverse-bind", "0.0.0.0"])
            .unwrap()
            .notices()
            .is_empty());
        for bind in ["127.0.0.1", "::1"] {
            let cfg = load(&["--reverse-bind", bind, "--reverse-http-port", "8888"]).unwrap();
            assert!(cfg.notices().is_empty(), "{bind}");
        }
    }

    #[test]
    fn ssh_socks_notice_only_for_non_loopback_bind() {
        let _env = EnvGuard::new(&[]);
        let reverse_only = [
            "--http-port",
            "0",
            "--socks-port",
            "0",
            "--reverse-http-port",
            "8888",
        ];
        for (mode, forward) in [(&[][..], true), (&reverse_only[..], false)] {
            let load = |bind| load(&[mode, &["--ssh-socks-bind", bind]].concat()).unwrap();
            for bind in ["0.0.0.0", "192.168.1.10", "::"] {
                let cfg = load(bind);
                assert_eq!(cfg.forward_enabled(), forward);
                let notices = cfg.notices();
                assert_eq!(notices.len(), 1, "{notices:?}");
                assert!(notices[0].starts_with("SECURITY NOTICE: "), "{notices:?}");
                for part in ["--ssh-socks-bind", bind, "NO authentication", "bypass"] {
                    assert!(notices[0].contains(part), "{part}: {notices:?}");
                }
            }
            for bind in ["127.0.0.1", "::1"] {
                assert!(load(bind).notices().is_empty(), "{bind}");
            }
        }
    }

    #[test]
    fn ssh_extra_args_are_never_logged() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&["--", "-o", "ProxyCommand=s3cret"]).unwrap();
        assert_eq!(cfg.ssh_extra_args.len(), 2);
        assert!(!format!("{cfg:?}").contains("s3cret"), "Debug must redact");
        let s = cfg.summary();
        assert!(!s.contains("s3cret"), "{s}");
        assert!(s.contains("ssh_extra_args=2"), "{s}");
        assert!(s.contains("ssh_target=test-host"), "{s}");
        assert!(s.contains("ssh_socks_port=ephemeral"), "{s}");
    }

    #[test]
    fn filter_cli_env_toml_and_conflict_validation() {
        let _env = EnvGuard::new(&[]);
        // CLI repeatable + comma-separated
        let cfg = load(&[
            "--allow",
            "*.example.com,10.0.0.0/8",
            "--allow",
            "127.0.0.1",
            "--reverse-http-port",
            "8888",
            "--reverse-block",
            "127.0.0.0/8,::1,*.internal",
        ])
        .unwrap();
        assert_eq!(cfg.allow.len(), 3);
        assert!(cfg.block.is_empty());
        assert_eq!(cfg.reverse_block.len(), 3);
        assert!(cfg.reverse_allow.is_empty());
        let s = cfg.summary();
        assert!(s.contains("filter=allow(3)"), "{s}");
        assert!(s.contains("reverse_filter=block(3)"), "{s}");

        // Combined forward allow + block: allowlist serves as exceptions to blocklist
        let cfg = load(&["--allow", "test.domain.net", "--block", "*.domain.net"]).unwrap();
        assert!(matches!(
            cfg.forward_filter(),
            Some(HostFilter::BlockExcept { .. })
        ));
        assert!(cfg.summary().contains("filter=block-except(2)"));

        // Combined reverse allow + block: allowlist serves as exceptions to blocklist
        let cfg = load(&[
            "--reverse-http-port",
            "8888",
            "--reverse-allow",
            "test.domain.net",
            "--reverse-block",
            "*.domain.net",
        ])
        .unwrap();
        assert!(matches!(
            cfg.reverse_filter(),
            Some(HostFilter::BlockExcept { .. })
        ));
        assert!(cfg.summary().contains("reverse_filter=block-except(2)"));

        // TOML parsing + env override
        let toml_path = temp_file(
            r#"
allow = ["example.com", "192.168.0.0/16"]
[ssh]
target = "toml-host"
[reverse]
http_port = 8888
block = ["127.0.0.0/8", "::1"]
"#,
        );
        let cli = CliInput::try_parse_from([
            "rusty-conduit-ssh",
            "--config",
            toml_path.to_str().unwrap(),
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.allow.len(), 2);
        assert_eq!(cfg.reverse_block.len(), 2);

        // Cross-source combination (TOML allow + CLI block) produces BlockExcept
        let cli = CliInput::try_parse_from([
            "rusty-conduit-ssh",
            "--config",
            toml_path.to_str().unwrap(),
            "--block",
            "10.0.0.0/8",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        cfg.validate().unwrap();
        assert!(matches!(
            cfg.forward_filter(),
            Some(HostFilter::BlockExcept { .. })
        ));
        let _ = fs::remove_file(&toml_path);
    }

    // ---- Blocklist files ----

    fn paths(list: &[&str]) -> Vec<PathBuf> {
        list.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn block_lists_cli_env_toml_and_precedence() {
        let _env = EnvGuard::new(&[]);
        assert!(load(&[]).unwrap().block_lists.is_empty());

        let file = temp_file("block_lists = [\"/file/a.txt\", \"rel/b.txt\"]\n");
        let p = file.to_str().unwrap();
        let cfg = load(&["--config", p]).unwrap();
        assert_eq!(cfg.block_lists, paths(&["/file/a.txt", "rel/b.txt"]));
        assert!(format!("{cfg:?}").contains("block_lists: [\"/file/a.txt\", \"rel/b.txt\"]"));

        // CLI values replace the file's list.
        let args = ["--config", p, "--block-list", "/cli/c.txt"];
        assert_eq!(load(&args).unwrap().block_lists, paths(&["/cli/c.txt"]));
        drop(_env);

        // So do env values, and CLI values replace those.
        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SSH_BLOCK_LIST", "/env/a.txt,/env/b.txt")]);
        assert_eq!(
            load(&["--config", p]).unwrap().block_lists,
            paths(&["/env/a.txt", "/env/b.txt"])
        );
        assert_eq!(load(&args).unwrap().block_lists, paths(&["/cli/c.txt"]));
        let _ = fs::remove_file(&file);
    }

    #[test]
    fn fatal_too_many_block_lists() {
        let _env = EnvGuard::new(&[]);
        let list = |n: usize| {
            let names: Vec<String> = (0..n).map(|i| format!("/lists/{i}.txt")).collect();
            load(&["--block-list", &names.join(",")])
        };
        assert_eq!(list(32).unwrap().block_lists.len(), 32);
        let err = list(33).unwrap_err();
        assert!(
            matches!(err, ConfigError::BlockLists(BlocklistError::TooMany(33))),
            "{err}"
        );
        let err = err.to_string();
        assert!(err.starts_with("--block-list: "), "{err}");
        assert!(err.contains("33") && err.contains("32"), "{err}");
    }

    #[test]
    fn allow_with_block_lists_is_not_an_allowlist() {
        let _env = EnvGuard::new(&[]);
        let filter = |args: &[&str]| load(args).unwrap().forward_filter();
        let allow = ["--allow", "ok.example.com"];
        let list = ["--block-list", "/a.txt"];
        let block = ["--block", "*.example.com"];
        assert!(matches!(filter(&allow), Some(HostFilter::Allow(_))));
        assert_eq!(filter(&[allow, list].concat()), None);
        assert_eq!(filter(&list), None);
        assert!(matches!(
            filter(&[block, list].concat()),
            Some(HostFilter::Block(_))
        ));
        assert!(matches!(
            filter(&[allow, block, list].concat()),
            Some(HostFilter::BlockExcept { .. })
        ));
    }

    #[test]
    fn block_list_notices() {
        const EXCEPTIONS: &str = "NOTICE: with --block-list, --allow rules are exceptions to the \
            blocklists, not an allowlist: every other destination is allowed";
        const NO_EFFECT: &str = "NOTICE: --block-list has no effect: it applies to the forward \
            proxy, which is disabled";
        let _env = EnvGuard::new(&[]);
        let notices = |args: &[&str]| load(args).unwrap().notices();
        let allow = ["--allow", "ok.example.com"];
        let list = ["--block-list", "/a.txt"];
        let block = ["--block", "*.example.com"];
        assert_eq!(notices(&[allow, list].concat()), [EXCEPTIONS]);
        for args in [
            &allow[..],
            &list[..],
            &[allow, block].concat(),
            &[block, list].concat(),
            &[allow, block, list].concat(),
        ] {
            assert!(notices(args).is_empty(), "{args:?}");
        }

        let reverse_only = [
            "--http-port",
            "0",
            "--socks-port",
            "0",
            "--reverse-http-port",
            "8888",
        ];
        assert!(notices(&reverse_only).is_empty());
        assert_eq!(
            notices(&[&reverse_only[..], &allow, &list].concat()),
            [NO_EFFECT]
        );
    }

    #[test]
    fn block_lists_in_summary() {
        let _env = EnvGuard::new(&[]);
        let summary = |args: &[&str]| load(args).unwrap().summary();
        assert!(!summary(&["--block", "a.test"]).contains("blocklists"));
        let s = summary(&["--block-list", "/a.txt,/b.txt"]);
        assert!(s.ends_with(" ssh_extra_args=0 blocklists=2"), "{s}");
        let s = summary(&[
            "--block",
            "a.test",
            "--block-list",
            "/a.txt",
            "--reverse-http-port",
            "8888",
        ]);
        assert!(
            s.contains(" filter=block(1) blocklists=1 reverse_bind="),
            "{s}"
        );
    }

    // ---- TCP keepalive ----

    #[test]
    fn keepalive_defaults() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&[]).unwrap();
        assert_eq!(
            cfg.tcp_keepalive_settings(),
            Some(KeepaliveSettings::DEFAULT)
        );
        assert_eq!(KeepaliveSettings::DEFAULT.idle, Duration::from_secs(60));
        assert_eq!(KeepaliveSettings::DEFAULT.interval, Duration::from_secs(10));
        assert_eq!(KeepaliveSettings::DEFAULT.retries, 5);
        let s = cfg.summary();
        assert!(s.contains("tcp_keepalive=1m/10sx5"), "{s}");
    }

    #[test]
    fn keepalive_precedence_cli_over_env_over_toml() {
        let path = temp_file(
            "tcp_keepalive = \"2m\"\ntcp_keepalive_interval = \"20s\"\ntcp_keepalive_retries = 3\n",
        );
        let p = path.to_str().unwrap();

        let _env = EnvGuard::new(&[]);
        let cfg = load(&["--config", p]).unwrap();
        assert_eq!(
            cfg.tcp_keepalive_settings(),
            Some(KeepaliveSettings::new(
                Duration::from_secs(120),
                Duration::from_secs(20),
                3
            ))
        );
        drop(_env);

        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SSH_TCP_KEEPALIVE", "90s"),
            ("RUSTY_CONDUIT_SSH_TCP_KEEPALIVE_RETRIES", "7"),
        ]);
        let cfg = load(&["--config", p, "--tcp-keepalive-retries", "9"]).unwrap();
        assert_eq!(cfg.tcp_keepalive, Duration::from_secs(90));
        assert_eq!(cfg.tcp_keepalive_interval, Duration::from_secs(20));
        assert_eq!(cfg.tcp_keepalive_retries, 9);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn keepalive_zero_disables() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&["--tcp-keepalive", "0"]).unwrap();
        assert_eq!(cfg.tcp_keepalive_settings(), None);
        assert!(cfg.summary().contains("tcp_keepalive=off"));
        // Interval / retries are not validated while keepalive is off.
        let cfg = load(&["--tcp-keepalive", "0", "--tcp-keepalive-retries", "0"]).unwrap();
        assert_eq!(cfg.tcp_keepalive_settings(), None);

        let path = temp_file("tcp_keepalive = \"0s\"\n");
        let cfg = load(&["--config", path.to_str().unwrap()]).unwrap();
        assert_eq!(cfg.tcp_keepalive_settings(), None);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn fatal_invalid_keepalive() {
        let _env = EnvGuard::new(&[]);
        for args in [
            &["--tcp-keepalive", "500ms"][..],
            &["--tcp-keepalive", "10h"][..],
            &["--tcp-keepalive-interval", "0s"][..],
            &["--tcp-keepalive-retries", "0"][..],
            &["--tcp-keepalive-retries", "128"][..],
        ] {
            let err = load(args).unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidKeepalive(_)),
                "{args:?}: {err}"
            );
        }
        let path = temp_file("tcp_keepalive = \"soon\"\n");
        let err = load(&["--config", path.to_str().unwrap()]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidFileValue {
                key: "tcp_keepalive",
                ..
            }
        ));
        let _ = fs::remove_file(&path);
    }

    fn rules(raw: &[&str]) -> Vec<FilterRule> {
        raw.iter().map(|r| r.parse().unwrap()).collect()
    }

    #[test]
    fn mitm_insecure_cli_flags() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&[]).unwrap();
        assert!(!cfg.mitm_insecure);
        assert!(cfg.mitm_insecure_hosts.is_empty());

        let cfg = load(&["--mitm-insecure"]).unwrap();
        assert!(cfg.mitm_insecure);

        let cfg = load(&[
            "--mitm-insecure-host",
            "dev.local",
            "--mitm-insecure-host",
            "10.0.0.0/8,*.lab.example",
        ])
        .unwrap();
        assert_eq!(
            cfg.mitm_insecure_hosts,
            vec!["dev.local", "10.0.0.0/8", "*.lab.example"]
        );
        assert!(!cfg.mitm_insecure);
    }

    #[test]
    fn mitm_insecure_env_vars() {
        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SSH_MITM_INSECURE", "true"),
            (
                "RUSTY_CONDUIT_SSH_MITM_INSECURE_HOST",
                "a.example,192.0.2.7",
            ),
        ]);
        let cfg = load(&[]).unwrap();
        assert!(cfg.mitm_insecure);
        assert_eq!(cfg.mitm_insecure_hosts, vec!["a.example", "192.0.2.7"]);
    }

    #[test]
    fn mitm_insecure_toml_and_precedence() {
        let _env = EnvGuard::new(&[]);
        let path = temp_file(
            "[mitm]\ninsecure = true\ninsecure_hosts = [\"file.example\", \"172.16.0.0/12\"]\n",
        );
        let p = path.to_str().unwrap();
        let cfg = load(&["--config", p]).unwrap();
        assert!(cfg.mitm_insecure);
        assert_eq!(
            cfg.mitm_insecure_hosts,
            vec!["file.example", "172.16.0.0/12"]
        );

        // CLI hosts replace the file list, as --allow / --block do.
        let cfg = load(&["--config", p, "--mitm-insecure-host", "cli.example"]).unwrap();
        assert_eq!(cfg.mitm_insecure_hosts, vec!["cli.example"]);
        let _ = fs::remove_file(&path);

        // The command line wins over the file, both ways.
        let path = temp_file("[mitm]\ninsecure = false\n");
        let p = path.to_str().unwrap();
        assert!(!load(&["--config", p]).unwrap().mitm_insecure);
        assert!(
            load(&["--config", p, "--mitm-insecure"])
                .unwrap()
                .mitm_insecure
        );
        let _ = fs::remove_file(&path);
        let path = temp_file("[mitm]\ninsecure = true\n");
        let p = path.to_str().unwrap();
        let off = load(&["--config", p, "--mitm-insecure=false"]).unwrap();
        assert!(!off.mitm_insecure);
        let _ = fs::remove_file(&path);

        let file = FileConfig::from_toml_str("[mitm]\n", Path::new("x.toml")).unwrap();
        assert!(file.mitm.insecure_hosts.is_empty());
        assert_eq!(file.mitm.insecure, None);
    }

    #[test]
    fn fatal_invalid_mitm_insecure_host() {
        let _env = EnvGuard::new(&[]);
        let err = load(&["--mitm-insecure-host", "10.0.0.0/99"]).unwrap_err();
        assert!(
            matches!(&err, ConfigError::InvalidMitmInsecureHost { rule, .. } if rule == "10.0.0.0/99"),
            "{err}"
        );

        let path = temp_file("[mitm]\ninsecure_hosts = [\"ok.example\", \"bad host!\"]\n");
        let err = load(&["--config", path.to_str().unwrap()]).unwrap_err();
        assert!(
            matches!(&err, ConfigError::InvalidMitmInsecureHost { rule, .. } if rule == "bad host!"),
            "{err}"
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn mitm_bypass_cli_flags_and_env() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&[]).unwrap();
        assert!(cfg.mitm_bypass_hosts.is_empty());

        let cfg = load(&[
            "--mitm-bypass-host",
            "bank.example",
            "--mitm-bypass-host",
            "10.0.0.0/8,*.pinned.example,192.0.2.7",
        ])
        .unwrap();
        assert_eq!(
            cfg.mitm_bypass_hosts,
            vec![
                "bank.example",
                "10.0.0.0/8",
                "*.pinned.example",
                "192.0.2.7"
            ]
        );
        drop(_env);

        let _env = EnvGuard::new(&[(
            "RUSTY_CONDUIT_SSH_MITM_BYPASS_HOST",
            "a.example,198.51.100.0/24",
        )]);
        let cfg = load(&[]).unwrap();
        assert_eq!(cfg.mitm_bypass_hosts, vec!["a.example", "198.51.100.0/24"]);
    }

    #[test]
    fn mitm_bypass_toml_and_precedence() {
        let _env = EnvGuard::new(&[]);
        let path = temp_file("[mitm]\nbypass_hosts = [\"file.example\", \"172.16.0.0/12\"]\n");
        let p = path.to_str().unwrap();
        let cfg = load(&["--config", p]).unwrap();
        assert_eq!(cfg.mitm_bypass_hosts, vec!["file.example", "172.16.0.0/12"]);

        // CLI hosts replace the file list, as --mitm-insecure-host does.
        let cfg = load(&["--config", p, "--mitm-bypass-host", "cli.example"]).unwrap();
        assert_eq!(cfg.mitm_bypass_hosts, vec!["cli.example"]);
        let _ = fs::remove_file(&path);

        let file = FileConfig::from_toml_str("[mitm]\n", Path::new("x.toml")).unwrap();
        assert!(file.mitm.bypass_hosts.is_empty());
    }

    #[test]
    fn deprecated_cert_cache_max_key_is_accepted_with_a_notice() {
        let _env = EnvGuard::new(&[]);
        let path = temp_file("[mitm]\ncert_cache_max = 77\n");
        let p = path.to_str().unwrap();
        let cfg = load(&["--config", p]).unwrap();
        assert_eq!(cfg.mitm_cert_cache_max_entries, 77);
        let notices = cfg.notices();
        assert!(
            notices
                .iter()
                .any(|n| n.contains("mitm.cert_cache_max is deprecated")),
            "{notices:?}"
        );
        let _ = fs::remove_file(&path);

        // The current key wins over the deprecated one; the notice is still shown.
        let path = temp_file("[mitm]\ncert_cache_max = 77\ncert_cache_max_entries = 88\n");
        let p = path.to_str().unwrap();
        let cfg = load(&["--config", p]).unwrap();
        assert_eq!(cfg.mitm_cert_cache_max_entries, 88);
        assert_eq!(cfg.file_notices.len(), 1);
        // And the command line wins over both.
        let cfg = load(&["--config", p, "--mitm-cert-cache-max-entries", "99"]).unwrap();
        assert_eq!(cfg.mitm_cert_cache_max_entries, 99);
        let _ = fs::remove_file(&path);

        let cfg = load(&[]).unwrap();
        assert!(cfg.file_notices.is_empty());
    }

    #[test]
    fn file_config_debug_hides_the_ca_passphrase() {
        let file = FileConfig::from_toml_str(
            "[mitm]\nca_passphrase = \"file-canary-secret\"\n",
            Path::new("x.toml"),
        )
        .unwrap();
        let rendered = format!("{file:?}");
        assert!(!rendered.contains("file-canary-secret"), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
    }

    #[test]
    fn fatal_invalid_mitm_bypass_host() {
        let _env = EnvGuard::new(&[]);
        let err = load(&["--mitm-bypass-host", "10.0.0.0/99"]).unwrap_err();
        assert!(
            matches!(&err, ConfigError::InvalidMitmBypassHost { rule, .. } if rule == "10.0.0.0/99"),
            "{err}"
        );
        assert!(err.to_string().contains("--mitm-bypass-host"), "{err}");

        let path = temp_file("[mitm]\nbypass_hosts = [\"ok.example\", \"bad host!\"]\n");
        let err = load(&["--config", path.to_str().unwrap()]).unwrap_err();
        assert!(
            matches!(&err, ConfigError::InvalidMitmBypassHost { rule, .. } if rule == "bad host!"),
            "{err}"
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn mitm_bypass_options_and_summary() {
        let cfg = Config::default();
        assert!(cfg.mitm_options().bypass_hosts.is_empty());
        assert!(cfg.mitm_bypass_rules().unwrap().is_empty());
        assert!(
            cfg.summary().contains(" mitm_bypass_hosts=0 "),
            "{}",
            cfg.summary()
        );

        let cfg = Config {
            mitm_bypass_hosts: vec!["bank.example".into(), "10.0.0.0/8".into()],
            ..Config::default()
        };
        let expected = rules(&["bank.example", "10.0.0.0/8"]);
        assert_eq!(cfg.mitm_options().bypass_hosts, expected);
        assert_eq!(cfg.mitm_bypass_rules().unwrap(), expected);
        // Bypass does not change upstream TLS verification.
        assert_eq!(
            cfg.mitm_options().upstream_tls,
            UpstreamTlsVerification::Strict
        );
        assert!(
            cfg.summary().contains(" mitm_bypass_hosts=2 "),
            "{}",
            cfg.summary()
        );
        assert!(format!("{cfg:?}").contains("mitm_bypass_hosts"));
    }

    #[test]
    fn app_version_is_release_tag_or_dev() {
        let v = app_version();
        match option_env!("CONDUIT_RELEASE_VERSION") {
            Some(tag) if !tag.is_empty() => assert_eq!(v, tag),
            _ => assert_eq!(v, concat!(env!("CARGO_PKG_VERSION"), "-dev")),
        }
        let err = CliInput::try_parse_from(["rusty-conduit-ssh", "--version"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert_eq!(err.to_string().trim(), format!("rusty-conduit-ssh {v}"));
    }

    #[test]
    fn mitm_options_upstream_tls_modes() {
        let cfg = Config::default();
        assert_eq!(
            cfg.mitm_options().upstream_tls,
            UpstreamTlsVerification::Strict
        );
        assert!(cfg.summary().contains("mitm_upstream_tls=strict"));

        let cfg = Config {
            mitm_insecure_hosts: vec!["dev.local".into(), "10.0.0.0/8".into()],
            ..Config::default()
        };
        assert_eq!(
            cfg.mitm_options().upstream_tls,
            UpstreamTlsVerification::AllowInsecureHosts(rules(&["dev.local", "10.0.0.0/8"]))
        );
        assert!(cfg
            .summary()
            .contains("mitm_upstream_tls=insecure_hosts(2)"));

        let cfg = Config {
            mitm_insecure: true,
            mitm_insecure_hosts: vec!["dev.local".into()],
            ..Config::default()
        };
        assert_eq!(
            cfg.mitm_options().upstream_tls,
            UpstreamTlsVerification::InsecureAll
        );
        assert!(cfg.summary().contains("mitm_upstream_tls=insecure_all"));
    }

    #[test]
    fn mitm_tls_warnings_only_with_mitm_enabled() {
        let mitm = Config {
            mitm_ca_p12: Some(PathBuf::from("/ca.p12")),
            ..Config::default()
        };
        assert!(mitm.mitm_tls_warnings().is_empty());

        let off = Config {
            mitm_insecure: true,
            ..Config::default()
        };
        assert!(off.mitm_tls_warnings().is_empty());

        let all = Config {
            mitm_insecure: true,
            ..mitm.clone()
        };
        let w = all.mitm_tls_warnings();
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("blind-trust mode (--mitm-insecure)"), "{w:?}");

        let hosts = Config {
            mitm_insecure_hosts: vec!["a.example".into(), "10.0.0.0/8".into()],
            ..mitm
        };
        let w = hosts.mitm_tls_warnings();
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("skipped for 2"), "{w:?}");
    }

    #[test]
    fn error_page_cli_env_toml_and_precedence() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&[]).unwrap();
        assert_eq!(cfg.error_page, None);
        assert!(
            cfg.summary().contains(" error_page=builtin "),
            "{}",
            cfg.summary()
        );
        assert!(cfg.error_page_template().unwrap().is_builtin());

        let cfg = load(&["--error-page", "/cli/page.html"]).unwrap();
        assert_eq!(cfg.error_page, Some(PathBuf::from("/cli/page.html")));
        assert!(cfg.summary().contains(" error_page=/cli/page.html "));
        assert!(format!("{cfg:?}").contains("error_page: Some(\"/cli/page.html\")"));

        let path = temp_file("error_page = \"/file/page.html\"\n");
        let p = path.to_str().unwrap();
        let cfg = load(&["--config", p]).unwrap();
        assert_eq!(cfg.error_page, Some(PathBuf::from("/file/page.html")));

        // CLI overrides the file.
        let cfg = load(&["--config", p, "--error-page", "/cli/page.html"]).unwrap();
        assert_eq!(cfg.error_page, Some(PathBuf::from("/cli/page.html")));
        drop(_env);

        // Env overrides the file; CLI overrides env.
        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SSH_ERROR_PAGE", "/env/page.html")]);
        let cfg = load(&[]).unwrap();
        assert_eq!(cfg.error_page, Some(PathBuf::from("/env/page.html")));
        let cfg = load(&["--config", p]).unwrap();
        assert_eq!(cfg.error_page, Some(PathBuf::from("/env/page.html")));
        let cfg = load(&["--config", p, "--error-page", "/cli/page.html"]).unwrap();
        assert_eq!(cfg.error_page, Some(PathBuf::from("/cli/page.html")));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn error_page_template_loads_file_or_names_missing_path() {
        let _env = EnvGuard::new(&[]);
        let page = temp_file("<h1>{{status}} {{reason}}</h1>");
        let cfg = load(&["--error-page", page.to_str().unwrap()]).unwrap();
        let template = cfg.error_page_template().unwrap();
        assert!(!template.is_builtin());
        assert_eq!(template.as_str(), "<h1>{{status}} {{reason}}</h1>");
        let _ = fs::remove_file(&page);

        let missing = std::env::temp_dir().join("rusty-conduit-ssh-no-such-error-page.html");
        let cfg = load(&["--error-page", missing.to_str().unwrap()]).unwrap();
        let err = cfg.error_page_template().unwrap_err();
        assert!(
            err.starts_with(&format!("cannot read --error-page {}", missing.display())),
            "{err}"
        );
    }
    // ---- Inbound authentication, --block-private, and secrets ----

    #[test]
    fn auth_precedence_cli_over_env_over_toml() {
        let path = temp_file("[auth]\nusername = \"file\"\npassword_file = \"/file/pw\"\n");
        let config = ["--config", path.to_str().unwrap()];
        let env = EnvGuard::new(&[]);
        assert!(!load(&[]).unwrap().auth.enabled());
        let auth = load(&config).unwrap().auth;
        assert_eq!(auth.username.as_deref(), Some("file"));
        assert_eq!(auth.password_file, Some("/file/pw".into()));
        drop(env);

        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SSH_AUTH_USER", "env"),
            ("RUSTY_CONDUIT_SSH_AUTH_PASSWORD", CANARY),
        ]);
        let cfg = load(&config).unwrap();
        assert_eq!(cfg.auth.username.as_deref(), Some("env"));
        assert!(cfg.auth.password.is_some() && cfg.auth.password_file.is_none());
        assert!(cfg
            .auth
            .resolve()
            .unwrap()
            .unwrap()
            .verify(b"env", CANARY.as_bytes()));
        // A password in the environment is not reported.
        assert!(cfg.inline_secret_warnings().is_empty());
        let cfg = load(&["--auth-user", "cli"]).unwrap();
        assert_eq!(cfg.auth.username.as_deref(), Some("cli"));
        fs::remove_file(path).ok();
    }

    #[test]
    fn half_an_auth_configuration_is_fatal() {
        let _env = EnvGuard::new(&[]);
        for args in [
            &["--auth-user", "alice"][..],
            &["--auth-password", CANARY],
            &["--auth-password-file", "/pw"],
            &[
                "--auth-user",
                "a",
                "--auth-password",
                CANARY,
                "--auth-password-file",
                "/pw",
            ],
        ] {
            let err = load(args).unwrap_err();
            assert!(matches!(err, ConfigError::Auth(_)), "{err:?}");
            assert!(!format!("{err:?} {err}").contains(CANARY));
        }
    }

    #[test]
    fn the_inbound_password_is_never_shown() {
        let _env = EnvGuard::new(&[]);
        let args = ["--auth-user", "alice", "--auth-password", CANARY];
        let input = cli(&args);
        assert!(!format!("{input:?}").contains(CANARY));
        let cfg = load(&args).unwrap();
        let shown = format!(
            "{cfg:?} {} {:?} {:?}",
            cfg.summary(),
            cfg.notices(),
            cfg.inline_secret_warnings()
        );
        assert!(!shown.contains(CANARY), "{shown}");
        assert!(cfg.summary().contains(" auth=on "), "{}", cfg.summary());
        assert!(load(&[]).unwrap().summary().contains(" auth=off "));

        let text = format!("[auth]\nusername = \"a\"\npassword = \"{CANARY}\"\n");
        let file = FileConfig::from_toml_str(&text, Path::new("x.toml")).unwrap();
        assert!(!format!("{file:?}").contains(CANARY));
    }

    #[test]
    fn non_loopback_notice_depends_on_authentication() {
        let _env = EnvGuard::new(&[]);
        let args = [
            "--bind",
            "0.0.0.0",
            "--auth-user",
            "a",
            "--auth-password-file",
            "/pw",
        ];
        let notices = load(&args).unwrap().notices();
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].contains("in clear text"), "{notices:?}");
        assert!(!notices[0].contains("NO authentication"), "{notices:?}");
    }

    #[test]
    fn block_private_adds_block_rules() {
        let env = EnvGuard::new(&[]);
        assert!(!load(&[]).unwrap().block_private);
        let private = private_network_rules();
        let cfg = load(&["--block-private"]).unwrap();
        assert_eq!(
            cfg.forward_filter(),
            Some(HostFilter::Block(private.clone()))
        );
        assert!(cfg.notices().is_empty());

        let cfg = load(&["--block-private", "--block", "a.test"]).unwrap();
        let block = [rules(&["a.test"]), private.clone()].concat();
        assert_eq!(cfg.forward_filter(), Some(HostFilter::Block(block)));

        // `--allow` holds exceptions, as next to `--block`, and a notice says so.
        for extra in [&[][..], &["--block-list", "/x.txt"]] {
            let args = [&["--block-private", "--allow", "10.0.0.5"], extra].concat();
            let cfg = load(&args).unwrap();
            let expected = HostFilter::BlockExcept {
                block: private.clone(),
                allow: rules(&["10.0.0.5"]),
            };
            assert_eq!(cfg.forward_filter(), Some(expected));
            let notices = cfg.notices();
            assert_eq!(notices.len(), 1, "{notices:?}");
            assert!(notices[0].contains("with --block-private, --allow rules are exceptions"));
        }

        let path = temp_file("block_private = true\n");
        let config = ["--config", path.to_str().unwrap()];
        assert!(load(&config).unwrap().block_private);
        fs::write(&path, "block_private = false\n").unwrap();
        assert!(!load(&config).unwrap().block_private);
        assert!(
            load(&[&config[..], &["--block-private"]].concat())
                .unwrap()
                .block_private
        );
        fs::remove_file(path).ok();
        drop(env);

        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SSH_BLOCK_PRIVATE", "true")]);
        assert!(load(&[]).unwrap().block_private);
    }

    #[test]
    fn allow_missing_block_list_flag_env_and_toml() {
        let env = EnvGuard::new(&[]);
        assert!(!load(&[]).unwrap().allow_missing_block_list);
        assert!(
            load(&["--allow-missing-block-list"])
                .unwrap()
                .allow_missing_block_list
        );
        let path = temp_file("allow_missing_block_list = true\n");
        let cfg = load(&["--config", path.to_str().unwrap()]).unwrap();
        assert!(cfg.allow_missing_block_list);
        fs::remove_file(path).ok();

        let args = [
            "--allow-missing-block-list",
            "--block-list",
            "/x",
            "--allow",
            "a.test",
        ];
        let notices = load(&args).unwrap().notices();
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(
            notices[0].contains("they stay an allowlist until"),
            "{notices:?}"
        );
        drop(env);

        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SSH_ALLOW_MISSING_BLOCK_LIST", "1")]);
        assert!(load(&[]).unwrap().allow_missing_block_list);
    }

    #[test]
    fn inline_secrets_are_reported_with_their_place() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&[
            "--auth-user",
            "a",
            "--auth-password",
            CANARY,
            "--mitm-ca-passphrase",
            CANARY,
        ])
        .unwrap();
        let expect = |place: &str| {
            ["auth.password", "mitm.ca_passphrase"]
                .map(|key| format!("WARN: {}", inline_secret_warning(place, key)))
        };
        assert_eq!(cfg.inline_secret_warnings(), expect("the command line"));

        let path = temp_file(&format!(
            "[auth]\nusername = \"a\"\npassword = \"{CANARY}\"\n\
             [mitm]\nca_passphrase = \"{CANARY}\"\n"
        ));
        let cfg = load(&["--config", path.to_str().unwrap()]).unwrap();
        assert_eq!(cfg.inline_secret_warnings(), expect("the config file"));
        fs::remove_file(path).ok();
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_open_to_others_are_reported() {
        use std::os::unix::fs::PermissionsExt;
        let file = || temp_file("http_port = 3128\n");
        let paths: [PathBuf; 8] = std::array::from_fn(|_| file());
        let [config, password, passphrase, key, p12, identity, login, jump] = paths.clone();
        let chmod = |mode| {
            for path in &paths {
                fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
            }
        };
        let mut cfg = Config {
            config_path: Some(config),
            mitm_ca_passphrase_file: Some(passphrase),
            mitm_ca_key: Some(key),
            mitm_ca_p12: Some(p12),
            ssh_identity: Some(identity),
            ssh_password_file: Some(login),
            ssh_jump_password_files: vec![JumpPasswordFile {
                host: "jump.test".into(),
                path: jump,
            }],
            file_secrets: vec!["auth.password".into()],
            ..Config::default()
        };
        cfg.auth.password_file = Some(password);
        let labels = [
            "--config",
            "auth.password_file",
            "mitm.ca_passphrase_file",
            "mitm.ca_key",
            "mitm.ca_p12",
            "--ssh-identity",
            "--ssh-password-file",
            "--ssh-jump-password-file",
        ];

        chmod(0o640);
        let warnings = cfg.secret_file_warnings();
        assert_eq!(warnings.len(), labels.len(), "{warnings:?}");
        for ((warning, label), path) in warnings.iter().zip(labels).zip(&paths) {
            let start = format!("WARN: {label} {} is accessible", path.display());
            assert!(warning.starts_with(&start), "{warning}");
        }
        // Without a secret in it, the config file may be open.
        cfg.file_secrets.clear();
        assert_eq!(cfg.secret_file_warnings(), warnings[1..]);

        chmod(0o600);
        cfg.file_secrets = vec!["auth.password".into()];
        assert!(cfg.secret_file_warnings().is_empty());
        for path in &paths {
            fs::remove_file(path).ok();
        }
    }

    #[test]
    fn reverse_notice_depends_on_authentication() {
        let _env = EnvGuard::new(&[]);
        let notices = load(&[
            "--reverse-bind",
            "0.0.0.0",
            "--reverse-http-port",
            "8888",
            "--auth-user",
            "a",
            "--auth-password-file",
            "/pw",
        ])
        .unwrap()
        .notices();
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].contains("reverse proxy"), "{notices:?}");
        assert!(notices[0].contains("in clear text"), "{notices:?}");
        assert!(!notices[0].contains("NO authentication"), "{notices:?}");
    }

    #[test]
    fn reverse_block_settings_flag_env_and_toml() {
        let env = EnvGuard::new(&[]);
        let cfg = load(&["--block-private", "--block-list", "/x"]).unwrap();
        assert_eq!(cfg.reverse_filter(), None, "forward settings only");
        assert!(cfg.reverse_block_lists.is_empty());

        let private = private_network_rules();
        let cfg = load(&["--reverse-block-private"]).unwrap();
        assert_eq!(cfg.forward_filter(), None, "reverse settings only");
        assert_eq!(
            cfg.reverse_filter(),
            Some(HostFilter::Block(private.clone()))
        );
        let cfg = load(&[
            "--reverse-block-private",
            "--reverse-block",
            "a.test",
            "--reverse-allow",
            "10.0.0.5",
        ])
        .unwrap();
        assert_eq!(
            cfg.reverse_filter(),
            Some(HostFilter::BlockExcept {
                block: [rules(&["a.test"]), private].concat(),
                allow: rules(&["10.0.0.5"]),
            })
        );

        let path = temp_file("[reverse]\nblock_private = true\nblock_lists = [\"/file\"]\n");
        let config = ["--config", path.to_str().unwrap()];
        let cfg = load(&config).unwrap();
        assert!(cfg.reverse_block_private);
        assert_eq!(cfg.reverse_block_lists, [PathBuf::from("/file")]);
        drop(env);

        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SSH_REVERSE_BLOCK_LIST", "/env1,/env2"),
            ("RUSTY_CONDUIT_SSH_REVERSE_BLOCK_PRIVATE", "true"),
        ]);
        let cfg = load(&config).unwrap();
        assert_eq!(cfg.reverse_block_lists.len(), 2);
        assert!(load(&[]).unwrap().reverse_block_private);
        let cfg = load(&["--reverse-block-list", "/cli"]).unwrap();
        assert_eq!(cfg.reverse_block_lists, [PathBuf::from("/cli")]);
        fs::remove_file(path).ok();
    }

    #[test]
    fn reverse_block_list_notices_and_summary() {
        let _env = EnvGuard::new(&[]);
        let list = ["--reverse-block-list", "/a.txt"];
        let notices = load(&list).unwrap().notices();
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].starts_with("NOTICE: --reverse-block-list has no effect"));

        let on = ["--reverse-http-port", "8888", "--reverse-allow", "a.test"];
        let cfg = load(&[&on[..], &list].concat()).unwrap();
        let notices = cfg.notices();
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(
            notices[0].contains("--reverse-allow rules are exceptions to the blocklists"),
            "{notices:?}"
        );
        assert!(cfg.summary().ends_with(" reverse_blocklists=1"));
        let notices = load(&[&on[..], &["--reverse-block-private"]].concat())
            .unwrap()
            .notices();
        assert!(
            notices[0].contains("with --reverse-block-private, --reverse-allow rules"),
            "{notices:?}"
        );
        assert!(load(&on).unwrap().notices().is_empty());

        let many = vec!["/x"; MAX_LISTS + 1].join(",");
        let err = load(&["--reverse-block-list", &many]).unwrap_err();
        assert!(matches!(err, ConfigError::ReverseBlockLists(_)), "{err:?}");
    }

    /// With `allow_missing_block_list`, `allow` is an allowlist until every file has loaded.
    #[test]
    fn allow_stays_an_allowlist_while_a_list_is_missing() {
        let _env = EnvGuard::new(&[]);
        let logger = crate::test_support::quiet_logger();
        let good = temp_file("ads.invalid\n");
        let cfg = Config {
            allow: rules(&["a.test"]),
            reverse_allow: rules(&["b.test"]),
            allow_missing_block_list: true,
            ..Config::default()
        };
        let filters = |paths: &[PathBuf]| {
            let files = BlocklistFiles::load(paths, &logger).unwrap();
            (
                cfg.forward_filter_with(Some(&files)),
                cfg.reverse_filter_with(Some(&files)),
            )
        };
        assert_eq!(filters(std::slice::from_ref(&good)), (None, None));
        assert_eq!(
            filters(&[good.clone(), "/nonexistent/list.txt".into()]),
            (
                Some(HostFilter::Allow(rules(&["a.test"]))),
                Some(HostFilter::Allow(rules(&["b.test"])))
            )
        );
        fs::remove_file(good).ok();
    }
}
