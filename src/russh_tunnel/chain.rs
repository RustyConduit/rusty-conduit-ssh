//! The connection to the SSH target, through its jump hosts. Each further hop runs inside a
//! `direct-tcpip` channel of the one before it and logs in end to end, so a jump host sees neither
//! the credentials nor the traffic of the next hop.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use russh::client::{self, Handle, Msg};
use russh::keys::Algorithm;
use russh::{kex, Channel, Disconnect, Preferred};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::auth::{authenticate, HopLogin};
use super::error::TunnelError;
use super::handler::{ForwardPolicy, HopHandler};
use super::host_key::KnownHosts;
use super::nested::NestedTransport;
use crate::config::SshIpVersion;

/// Time allowed for each hop to take a disconnect. A stuck session must not hang the shutdown.
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// One SSH server on the way. The last one is the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub user: String,
    /// A name or a bare IP address. Only the first hop's is resolved on this machine.
    pub host: String,
    pub port: u16,
    pub login: HopLogin,
}

impl fmt::Display for Hop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "{}@[{}]:{}", self.user, self.host, self.port)
        } else {
            write!(f, "{}@{}:{}", self.user, self.host, self.port)
        }
    }
}

/// Transport settings for every hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transport {
    /// `ServerAliveInterval`; zero disables keepalives.
    pub keepalive_interval: Duration,
    /// `ServerAliveCountMax`.
    pub keepalive_max: usize,
    /// For the connection to the first hop.
    pub ip_version: SshIpVersion,
}

impl Transport {
    fn client_config(&self, hop: &Hop, known_hosts: &KnownHosts) -> Arc<client::Config> {
        let mut config = client::Config::default();
        config.preferred = preferred_algorithms();
        config.preferred.key = known_hosts
            .prefer_recorded(&hop.host, hop.port, &config.preferred.key)
            .into();
        config.keepalive_interval = Some(self.keepalive_interval).filter(|d| !d.is_zero());
        config.keepalive_max = self.keepalive_max;
        config.inactivity_timeout = None;
        config.nodelay = true;
        // Every proxied connection is one channel. russh stops at 1024 by default and then refuses
        // the channels a server opens for the reverse proxy; the proxies have their own limits.
        config.max_channels = usize::MAX;
        Arc::new(config)
    }

    fn accepts(&self, addr: &SocketAddr) -> bool {
        match self.ip_version {
            SshIpVersion::V4 => addr.is_ipv4(),
            SshIpVersion::V6 => addr.is_ipv6(),
            SshIpVersion::Auto => true,
        }
    }
}

/// russh's default algorithms, plus the key exchanges it offered before 0.67, so that no server
/// drops out, and without SHA-1 host key signatures, which can be forged.
fn preferred_algorithms() -> Preferred {
    let mut preferred = Preferred::DEFAULT;
    // Off by default since 0.67.1 for the CPU time they cost a server. Last, so that they are used
    // only with a server that has nothing else in common with us.
    preferred.kex.to_mut().extend([
        kex::DH_G18_SHA512,
        kex::DH_G17_SHA512,
        kex::DH_G16_SHA512,
        kex::DH_G15_SHA512,
    ]);
    preferred
        .key
        .to_mut()
        .retain(|key| *key != Algorithm::Rsa { hash: None });
    preferred
}

/// A connected, logged-in chain. Dropping it closes every hop.
pub struct SshChain {
    /// From the first hop to the target; never empty.
    handles: Vec<Handle<HopHandler>>,
}

impl fmt::Debug for SshChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshChain")
            .field("hops", &self.handles.len())
            .finish()
    }
}

impl SshChain {
    /// Connect to every hop in order, stopping at the first failure. Connections that the target
    /// opens are handled as `forwards` says, and those of a jump host are refused. `ended` is told
    /// when any hop's connection ends, which breaks the chain.
    pub(super) async fn connect(
        hops: &[Hop],
        transport: &Transport,
        known_hosts: &Arc<KnownHosts>,
        forwards: ForwardPolicy,
        ended: &mpsc::UnboundedSender<String>,
    ) -> Result<Self, TunnelError> {
        let mut chain = Self {
            handles: Vec::with_capacity(hops.len()),
        };
        for (index, hop) in hops.iter().enumerate() {
            let policy = if index + 1 == hops.len() {
                forwards.clone()
            } else {
                ForwardPolicy::default()
            };
            let handler = HopHandler::new(
                hop.to_string(),
                hop.host.clone(),
                hop.port,
                Arc::clone(known_hosts),
                policy,
                ended.clone(),
            );
            let config = transport.client_config(hop, known_hosts);
            match connect_hop(hop, chain.handles.last(), transport, config, handler).await {
                Ok(handle) => chain.handles.push(handle),
                Err(error) => {
                    chain.disconnect().await;
                    return Err(error);
                }
            }
        }
        Ok(chain)
    }

    pub(super) fn target(&self) -> &Handle<HopHandler> {
        self.handles.last().expect("a chain has a target")
    }

    /// Whether the connection to any hop has ended, which breaks the chain.
    pub fn is_closed(&self) -> bool {
        self.handles.iter().any(Handle::is_closed)
    }

    /// Open a connection from the target to `host:port`, which the target resolves.
    pub(super) async fn open_direct_tcpip(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Channel<Msg>, russh::Error> {
        self.target()
            .channel_open_direct_tcpip(host, u32::from(port), "127.0.0.1", 0)
            .await
    }

    /// Say goodbye to every hop, from the target back to the first.
    pub(super) async fn disconnect(&self) {
        for handle in self.handles.iter().rev() {
            // The connection may be gone or stuck already; go on either way.
            let _ = timeout(DISCONNECT_TIMEOUT, async {
                let sent = handle.disconnect(Disconnect::ByApplication, "closing", "en");
                if sent.await.is_ok() {
                    while !handle.is_closed() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            })
            .await;
        }
    }
}

async fn connect_hop(
    hop: &Hop,
    previous: Option<&Handle<HopHandler>>,
    transport: &Transport,
    config: Arc<client::Config>,
    handler: HopHandler,
) -> Result<Handle<HopHandler>, TunnelError> {
    let failed = |detail: String| TunnelError::Connect {
        hop: hop.to_string(),
        detail,
    };
    let connected = match previous {
        None => {
            let stream = open_tcp(hop, transport).await.map_err(failed)?;
            client::connect_stream(config, stream, handler).await
        }
        Some(previous) => {
            let channel = previous
                .channel_open_direct_tcpip(hop.host.as_str(), u32::from(hop.port), "127.0.0.1", 0)
                .await
                .map_err(|e| failed(format!("the jump host before it reported: {e}")))?;
            client::connect_stream(config, NestedTransport::new(channel), handler).await
        }
    };
    let mut handle = connected.map_err(|e| match e {
        TunnelError::Protocol(e) => failed(e.to_string()),
        typed => typed,
    })?;
    authenticate(&mut handle, &hop.to_string(), &hop.user, &hop.login).await?;
    Ok(handle)
}

async fn open_tcp(hop: &Hop, transport: &Transport) -> Result<TcpStream, String> {
    let addrs = lookup_host((hop.host.as_str(), hop.port))
        .await
        .map_err(|e| format!("name resolution failed: {e}"))?;
    let mut last_error = None;
    for addr in addrs.filter(|addr| transport.accepts(addr)) {
        match TcpStream::connect(addr).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last_error = Some(format!("{addr}: {e}")),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        format!(
            "it has no address for --ssh-ip-version {}",
            transport.ip_version
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_host_key_signatures_are_never_offered() {
        let preferred = preferred_algorithms();
        assert!(!preferred.key.contains(&Algorithm::Rsa { hash: None }));
        assert!(preferred.key.contains(&Algorithm::Ed25519));
    }

    #[test]
    fn hops_are_shown_like_ssh_writes_them() {
        let mut hop = Hop {
            user: "alice".into(),
            host: "a.test".into(),
            port: 22,
            login: HopLogin::default(),
        };
        assert_eq!(hop.to_string(), "alice@a.test:22");
        hop.host = "::1".into();
        assert_eq!(hop.to_string(), "alice@[::1]:22");
    }
}
