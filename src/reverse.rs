//! Reverse proxy: a local HTTP/HTTPS + SOCKS4/4a/5 server published on the SSH target with
//! `ssh -R`, so clients there egress through this machine.
//!
//! It is a second engine `Server` whose [`RoutingState`] egresses through the built-in
//! `direct` profile only. The forward path's tunnel profile must never be used here because
//! that would send traffic straight back to the SSH target. MITM therefore gets its own state
//! and certificate cache.
//!
//! The reverse allow/block filter is handed to the direct dialer only (through
//! `DialerOptions`, not `RoutingInput::filter`): the dialer checks the requested name and
//! every locally resolved IP, so an IP/CIDR-only allowlist still admits a hostname that
//! resolves into it, and DNS-to-blocked-IP bypasses are refused. The `--reverse-block-list` files
//! are checked on the requested name.
//!
//! Clients on the SSH target cannot bounce off this machine's own proxies: dials to the reverse
//! proxy's listeners, the forward proxy's listeners, and a fixed `ssh -D` port are refused.

use std::net::SocketAddr;
use std::sync::Arc;

use rusty_conduit_engine::auth::InboundAuth;
use rusty_conduit_engine::cli_support::blocklists::BlocklistFiles;
use rusty_conduit_engine::reverse::{ReverseProxy as EngineReverseProxy, ReverseProxyOptions};

use crate::config::Config;
use crate::http::ErrorPageTemplate;
use crate::logging::{AccessLogger, Logger, ProxyDirection};
use crate::mitm::MitmState;
use crate::routing::{RoutingSetupError, RoutingState};
use crate::server::{ListenPlan, ProtocolHandlers, ShutdownReport};
use crate::ssh::ReverseForward;
use crate::{blocklist_policy, build_engines_with, EngineHandlers};

/// The listeners of this process that clients of the reverse proxy must not reach: those of the
/// forward proxy, and the `ssh -D` listener when its port is fixed. Port `0` means disabled for the
/// forward listeners, so the addresses they get bound to are always the configured ones.
fn own_listeners(cfg: &Config) -> Vec<SocketAddr> {
    [
        (cfg.bind, cfg.http_port),
        (cfg.bind, cfg.socks_port),
        (cfg.ssh_socks_bind, cfg.ssh_socks_port),
    ]
    .into_iter()
    .filter(|(_, port)| *port != 0)
    .map(SocketAddr::from)
    .collect()
}

/// The engine reverse-proxy options for `cfg` and its loaded `--reverse-block-list` files.
pub fn reverse_options(cfg: &Config, block_lists: Option<&BlocklistFiles>) -> ReverseProxyOptions {
    let mut opts = ReverseProxyOptions::default();
    opts.remote_bind = cfg.reverse_bind;
    opts.http_port = cfg.reverse_http_port;
    opts.socks_port = cfg.reverse_socks_port;
    opts.max_connections = cfg.reverse_max_connections;
    opts.filter = cfg.reverse_filter_with(block_lists);
    opts.blocklists = block_lists.map(|files| blocklist_policy(files, &cfg.reverse_allow));
    opts.extra_blocked_addrs = own_listeners(cfg);
    opts.mitm_enabled = cfg.mitm_enabled();
    opts.keepalive = cfg.tcp_keepalive_settings();
    opts
}

/// Plan for the reverse proxy: ephemeral loopback ports, never reachable directly from the
/// network. They are bound once, so `ssh -R` targets stay stable across reconnects.
pub fn reverse_listen_plan(cfg: &Config) -> ListenPlan {
    reverse_options(cfg, None).listen_plan()
}

/// Reverse routing: every request egresses through `direct` (local DNS), with the reverse
/// allow/block filter enforced by the direct dialer, the blocklists, the configured keepalive,
/// and the default connect timeout.
pub fn reverse_routing(
    cfg: &Config,
    block_lists: Option<&BlocklistFiles>,
) -> Result<RoutingState, RoutingSetupError> {
    reverse_options(cfg, block_lists).routing()
}

/// What the reverse engines are built from besides the configuration: all loaded once at startup,
/// and `auth`, `mitm`, and `error_page` shared with the forward engines.
pub struct ReverseInputs<'a> {
    pub auth: Option<InboundAuth>,
    /// `None` when MITM is off.
    pub mitm: Option<&'a MitmState>,
    /// Renders the HTTP errors that the proxy generates.
    pub error_page: &'a ErrorPageTemplate,
    /// The `--reverse-block-list` files.
    pub block_lists: Option<&'a BlocklistFiles>,
}

/// A running reverse proxy server.
#[derive(Debug)]
pub struct ReverseProxy(EngineReverseProxy);

impl ReverseProxy {
    /// Bind and start serving, or return `Ok(None)` when no reverse port is configured.
    ///
    /// Call this before starting `ssh`, so [`Self::forwards`] can be passed as `-R` arguments.
    /// An `Err` is a `FATAL` startup failure.
    pub async fn start(
        cfg: &Config,
        inputs: ReverseInputs<'_>,
        access: &AccessLogger,
        logger: &Logger,
    ) -> Result<Option<Self>, String> {
        let ReverseInputs {
            auth,
            mitm,
            error_page,
            block_lists,
        } = inputs;
        let access = access.clone().with_direction(ProxyDirection::Reverse);
        let options = reverse_options(cfg, block_lists);
        let proxy = EngineReverseProxy::start(&options, mitm, logger, |routing| {
            let (http, socks) = build_engines_with(
                cfg,
                auth,
                mitm,
                &access,
                logger,
                routing,
                error_page.clone(),
            );
            Arc::new(EngineHandlers::new(http, socks)) as Arc<dyn ProtocolHandlers>
        })
        .await?;
        Ok(proxy.map(Self))
    }

    /// The `ssh -R` forwards for the bound listeners.
    pub fn forwards(&self) -> &[ReverseForward] {
        self.0.forwards()
    }

    /// Stop accepting, drain in-flight connections, and join the certificate reaper.
    pub async fn shutdown(self) -> ShutdownReport {
        self.0.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn loopback(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    #[test]
    fn forward_plan_from_config() {
        let mut cfg = Config {
            http_port: 3128,
            socks_port: 1080,
            ..Config::default()
        };
        assert_eq!(
            ListenPlan::from_options(&cfg.server_options()),
            ListenPlan::Separate {
                http: Some(SocketAddr::new(cfg.bind, 3128)),
                socks: Some(SocketAddr::new(cfg.bind, 1080)),
            }
        );
        cfg.socks_port = 0;
        assert_eq!(
            ListenPlan::from_options(&cfg.server_options()),
            ListenPlan::Separate {
                http: Some(SocketAddr::new(cfg.bind, 3128)),
                socks: None,
            }
        );
        cfg.http_port = 0;
        cfg.socks_port = 1080;
        assert_eq!(
            ListenPlan::from_options(&cfg.server_options()),
            ListenPlan::Separate {
                http: None,
                socks: Some(SocketAddr::new(cfg.bind, 1080)),
            }
        );
        cfg.http_port = 8080;
        cfg.socks_port = 8080;
        assert_eq!(
            ListenPlan::from_options(&cfg.server_options()),
            ListenPlan::Multiplexed(SocketAddr::new(cfg.bind, 8080))
        );
    }

    #[test]
    fn reverse_plan_uses_ephemeral_loopback() {
        let ephemeral = loopback(0);
        let plan = |reverse_http_port, reverse_socks_port| {
            reverse_listen_plan(&Config {
                // The remote bind must never leak into the local listener address.
                reverse_bind: "0.0.0.0".parse().unwrap(),
                reverse_http_port,
                reverse_socks_port,
                ..Config::default()
            })
        };
        assert_eq!(plan(8888, 8888), ListenPlan::Multiplexed(ephemeral));
        assert_eq!(
            plan(8888, 1081),
            ListenPlan::Separate {
                http: Some(ephemeral),
                socks: Some(ephemeral),
            }
        );
        assert_eq!(
            plan(8888, 0),
            ListenPlan::Separate {
                http: Some(ephemeral),
                socks: None,
            }
        );
        assert_eq!(
            plan(0, 1081),
            ListenPlan::Separate {
                http: None,
                socks: Some(ephemeral),
            }
        );
    }

    /// Route and dial `host:port` through `state` the way the engines do.
    async fn dial(state: &RoutingState, host: &str, port: u16) -> std::io::Result<()> {
        use crate::router::RouteRequest;
        use crate::routing::{Inbound, RouteResolver};

        let decision = state
            .resolve(&RouteRequest {
                inbound: Inbound::Http,
                host,
                port,
                scheme: None,
                url: None,
            })
            .map_err(crate::filter::access_denied_error)?;
        let chain = state.registry.chain_for(&decision.targets).unwrap();
        chain
            .dial(host, port, std::time::Duration::from_secs(5))
            .await
            .map(drop)
    }

    #[tokio::test]
    async fn reverse_filter_checks_resolved_ips_for_hostnames() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { while listener.accept().await.is_ok() {} });
        let rules = |r: &[&str]| r.iter().map(|r| r.parse().unwrap()).collect::<Vec<_>>();

        // An IP/CIDR-only allowlist admits a hostname that resolves into it.
        let allow = reverse_routing(
            &Config {
                reverse_allow: rules(&["127.0.0.0/8"]),
                ..Config::default()
            },
            None,
        )
        .unwrap();
        dial(&allow, "localhost", port).await.unwrap();
        dial(&allow, "127.0.0.1", port).await.unwrap();

        // A blocklist refuses a hostname that resolves to a blocked IP (DNS-to-loopback).
        let block = reverse_routing(
            &Config {
                reverse_block: rules(&["127.0.0.0/8", "::1"]),
                ..Config::default()
            },
            None,
        )
        .unwrap();
        let err = dial(&block, "localhost", port).await.unwrap_err();
        assert!(crate::filter::is_access_denied(&err), "{err}");
    }
}
