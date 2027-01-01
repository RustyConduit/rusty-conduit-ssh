//! Dials through the SSH connection itself: one `direct-tcpip` channel per connection, so there is
//! no local tunnel port that other programs could use. Host names go to the SSH target unresolved,
//! so DNS stays remote.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use russh::ChannelOpenFailure;
use rusty_conduit_engine::upstream::{DialError, DialFuture, UpstreamDialer, UpstreamStream};
use tokio::sync::watch;
use tokio::time::Instant;

use super::chain::SshChain;
use super::RusshState;

/// Dials targets through the tunnel published by the supervisor.
///
/// Like [`Socks5UpstreamDialer`](crate::net::Socks5UpstreamDialer): a dial made while the tunnel is
/// down waits for it within its connect timeout, and fails at once when the supervisor has stopped.
#[derive(Debug, Clone)]
pub struct RusshDialer {
    state: watch::Receiver<RusshState>,
}

impl RusshDialer {
    pub fn new(state: watch::Receiver<RusshState>) -> Self {
        Self { state }
    }

    async fn ready_chain(&self, deadline: Instant) -> io::Result<Arc<SshChain>> {
        let mut state = self.state.clone();
        let usable = |s: &RusshState| matches!(s, RusshState::Ready(chain) if !chain.is_closed());
        if let Ok(Ok(current)) = tokio::time::timeout_at(deadline, state.wait_for(usable)).await {
            if let RusshState::Ready(chain) = &*current {
                return Ok(Arc::clone(chain));
            }
        }
        let message = match &*self.state.borrow() {
            RusshState::Connecting => "SSH tunnel is still connecting".to_owned(),
            RusshState::Ready(_) => "SSH tunnel has just ended".to_owned(),
            RusshState::Down(reason) | RusshState::Failed(reason) => {
                format!("SSH tunnel is disconnected: {reason}")
            }
        };
        Err(DialError::NotConnected {
            kind: io::ErrorKind::NotConnected,
            message,
        }
        .into_io())
    }
}

impl UpstreamDialer for RusshDialer {
    fn connect(&self, host: &str, port: u16, timeout: Duration) -> DialFuture<'_> {
        let host = strip_brackets(host).to_owned();
        Box::pin(async move {
            let deadline = Instant::now() + timeout;
            let chain = self.ready_chain(deadline).await?;
            let channel = tokio::time::timeout_at(deadline, chain.open_direct_tcpip(&host, port))
                .await
                .map_err(|_| timed_out(&host, port, timeout))?
                .map_err(|e| open_error(&e, &host, port))?;
            // Dropping the stream closes the channel.
            Ok(UpstreamStream::boxed(channel.into_stream()))
        })
    }

    fn redacted_upstream(&self) -> String {
        "ssh-tunnel".to_string()
    }
}

/// SSH expects a bare IPv6 address, while the engine may pass one in brackets.
fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

fn timed_out(host: &str, port: u16, timeout: Duration) -> io::Error {
    DialError::Timeout {
        message: format!(
            "connect to {host}:{port} timed out after {}",
            humantime::format_duration(timeout)
        ),
    }
    .into_io()
}

/// The error kind decides the HTTP status and SOCKS reply code.
fn open_error(error: &russh::Error, host: &str, port: u16) -> io::Error {
    let message = format!("SSH channel to {host}:{port} failed: {error}");
    let kind = match error {
        russh::Error::ChannelOpenFailure(ChannelOpenFailure::ConnectFailed) => {
            io::ErrorKind::ConnectionRefused
        }
        russh::Error::ChannelOpenFailure(ChannelOpenFailure::AdministrativelyProhibited) => {
            io::ErrorKind::PermissionDenied
        }
        russh::Error::ChannelOpenFailure(_) => io::ErrorKind::Other,
        _ => {
            return DialError::NotConnected {
                kind: io::ErrorKind::NotConnected,
                message,
            }
            .into_io()
        }
    };
    io::Error::new(kind, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_failures_map_to_error_kinds() {
        use russh::Error::{ChannelOpenFailure as Open, Disconnect};
        for (error, kind) in [
            (
                Open(ChannelOpenFailure::ConnectFailed),
                io::ErrorKind::ConnectionRefused,
            ),
            (
                Open(ChannelOpenFailure::AdministrativelyProhibited),
                io::ErrorKind::PermissionDenied,
            ),
            (
                Open(ChannelOpenFailure::ResourceShortage),
                io::ErrorKind::Other,
            ),
            (Disconnect, io::ErrorKind::NotConnected),
        ] {
            assert_eq!(open_error(&error, "a.test", 443).kind(), kind, "{error}");
        }
    }

    #[test]
    fn brackets_are_removed_only_from_a_full_literal() {
        for (host, bare) in [("[::1]", "::1"), ("::1", "::1"), ("a.test", "a.test")] {
            assert_eq!(strip_brackets(host), bare);
        }
    }

    #[tokio::test]
    async fn a_down_tunnel_is_waited_for_unless_the_supervisor_stopped() {
        let (tx, rx) = watch::channel(RusshState::Connecting);
        let dialer = RusshDialer::new(rx);
        let timeout = Duration::from_millis(150);
        let started = Instant::now();
        let err = dialer.connect("a.test", 80, timeout).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        assert!(started.elapsed() >= timeout);

        tx.send_replace(RusshState::Failed("no login".into()));
        drop(tx);
        let started = Instant::now();
        let long = Duration::from_secs(10);
        let err = dialer.connect("a.test", 80, long).await.unwrap_err();
        assert!(err.to_string().contains("no login"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
