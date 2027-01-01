//! Publishes the reverse proxy on the SSH target (`tcpip-forward`, like `ssh -R`), and passes the
//! connections that arrive there to its local listeners.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use rusty_conduit_engine::reverse::ReverseForward;
use tokio::io::copy_bidirectional;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};

use super::chain::SshChain;
use super::error::TunnelError;
use super::handler::{ForwardPolicy, InboundForward};

/// Connections waiting to be picked up; more are refused.
const QUEUE: usize = 256;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// What the target's connections are checked against, and where accepted ones arrive. Use one pair
/// per connection to the target.
pub(super) fn policy(
    forwards: &[ReverseForward],
) -> (ForwardPolicy, mpsc::Receiver<InboundForward>) {
    let routes: HashMap<_, _> = forwards
        .iter()
        .map(|forward| (remote_key(forward.remote), forward.local))
        .collect();
    let (sender, receiver) = mpsc::channel(QUEUE);
    (ForwardPolicy::new(routes, sender), receiver)
}

/// A remote address as it is sent to the server, which repeats it for each connection.
fn remote_key(remote: SocketAddr) -> (String, u32) {
    (remote.ip().to_string(), u32::from(remote.port()))
}

/// Passes connections on until dropped, which also ends those in progress.
#[derive(Debug)]
pub(super) struct ReverseRelay(JoinHandle<()>);

impl Drop for ReverseRelay {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl ReverseRelay {
    /// Request every remote port. The caller gives up the whole connection on an error, which
    /// releases the ports that were granted.
    pub async fn start(
        chain: &SshChain,
        forwards: &[ReverseForward],
        inbound: mpsc::Receiver<InboundForward>,
    ) -> Result<Self, TunnelError> {
        for forward in forwards {
            let (address, port) = remote_key(forward.remote);
            let granted = chain.target().tcpip_forward(address, port).await;
            granted.map_err(|e| TunnelError::RemoteForward {
                remote: forward.remote,
                detail: e.to_string(),
            })?;
        }
        Ok(Self(tokio::spawn(relay(inbound))))
    }
}

/// There is no limit here: the reverse proxy closes connections over its own limit at once.
async fn relay(mut inbound: mpsc::Receiver<InboundForward>) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            next = inbound.recv() => match next {
                Some(forward) => {
                    connections.spawn(relay_one(forward));
                }
                None => break,
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    while connections.join_next().await.is_some() {}
}

async fn relay_one(InboundForward { channel, local }: InboundForward) {
    let connect = TcpStream::connect(local);
    let Ok(Ok(mut proxy)) = tokio::time::timeout(CONNECT_TIMEOUT, connect).await else {
        return;
    };
    let _ = proxy.set_nodelay(true);
    let mut client = channel.into_stream();
    let _ = copy_bidirectional(&mut client, &mut proxy).await;
}
