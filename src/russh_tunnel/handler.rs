//! The client side of each SSH connection: it checks host keys, and refuses every channel a server
//! opens except connections to the reverse proxy's remote ports.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use russh::client::{self, ChannelOpenHandle, DisconnectReason, Msg, RekeyServerKey, Session};
use russh::keys::{HashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{Channel, ChannelOpenFailure};
use tokio::sync::mpsc;

use super::error::TunnelError;
use super::host_key::KnownHosts;

/// One connection that a server opened to a remote port of the reverse proxy.
#[derive(Debug)]
pub(super) struct InboundForward {
    pub channel: Channel<Msg>,
    /// The local listener it is for.
    pub local: SocketAddr,
}

/// The remote ports requested from the target and the local listeners they lead to. The default
/// accepts nothing.
#[derive(Debug, Clone, Default)]
pub(super) struct ForwardPolicy {
    routes: Arc<HashMap<(String, u32), SocketAddr>>,
    accepted: Option<mpsc::Sender<InboundForward>>,
}

impl ForwardPolicy {
    pub fn new(
        routes: HashMap<(String, u32), SocketAddr>,
        accepted: mpsc::Sender<InboundForward>,
    ) -> Self {
        Self {
            routes: Arc::new(routes),
            accepted: Some(accepted),
        }
    }

    /// Only for the exact address and port that was requested.
    fn route(
        &self,
        address: &str,
        port: u32,
    ) -> Option<(SocketAddr, &mpsc::Sender<InboundForward>)> {
        let local = self.routes.get(&(address.to_owned(), port))?;
        Some((*local, self.accepted.as_ref()?))
    }
}

/// The `russh` handler for one server.
#[derive(Debug)]
pub struct HopHandler {
    /// `user@host:port`, for messages.
    hop: String,
    host: String,
    port: u16,
    known_hosts: Arc<KnownHosts>,
    forwards: ForwardPolicy,
    /// Told why the connection ended.
    ended: mpsc::UnboundedSender<String>,
}

impl HopHandler {
    pub(super) fn new(
        hop: String,
        host: String,
        port: u16,
        known_hosts: Arc<KnownHosts>,
        forwards: ForwardPolicy,
        ended: mpsc::UnboundedSender<String>,
    ) -> Self {
        Self {
            hop,
            host,
            port,
            known_hosts,
            forwards,
            ended,
        }
    }

    fn enforce(&self, key: &PublicKey) -> Result<(), TunnelError> {
        self.known_hosts
            .enforce(&self.hop, &self.host, self.port, key)
    }
}

/// A certificate counts as its key: we never ask for one, and trust no authority.
fn public_key(key: &PublicKeyOrCertificate) -> PublicKey {
    match key {
        PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
        PublicKeyOrCertificate::Certificate(cert) => PublicKey::from(cert.public_key().clone()),
    }
}

async fn refuse(reply: ChannelOpenHandle) -> Result<(), TunnelError> {
    reply
        .reject(ChannelOpenFailure::AdministrativelyProhibited)
        .await;
    Ok(())
}

impl client::Handler for HopHandler {
    type Error = TunnelError;

    /// Runs before any credential is sent.
    async fn check_server_key(
        &mut self,
        server_key: &PublicKeyOrCertificate,
    ) -> Result<bool, TunnelError> {
        self.enforce(&public_key(server_key))?;
        Ok(true)
    }

    /// The key must still be on record, and be the one accepted before.
    async fn check_server_key_rekey(
        &mut self,
        server_key: RekeyServerKey<'_>,
    ) -> Result<bool, TunnelError> {
        let presented = public_key(server_key.presented);
        self.enforce(&presented)?;
        if presented.key_data() != public_key(server_key.previous).key_data() {
            return Err(TunnelError::HostKeyChanged {
                hop: self.hop.clone(),
                files: "use when the connection started".into(),
                algorithm: presented.algorithm().as_str().to_owned(),
                sha256: presented.fingerprint(HashAlg::Sha256).to_string(),
            });
        }
        Ok(true)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), TunnelError> {
        let Some((local, accepted)) = self.forwards.route(connected_address, connected_port) else {
            return refuse(reply).await;
        };
        match accepted.try_reserve() {
            Ok(permit) => {
                reply.accept().await;
                permit.send(InboundForward { channel, local });
            }
            Err(_) => reply.reject(ChannelOpenFailure::ResourceShortage).await,
        }
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), TunnelError> {
        refuse(reply).await
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), TunnelError> {
        refuse(reply).await
    }

    async fn server_channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), TunnelError> {
        refuse(reply).await
    }

    async fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), TunnelError> {
        refuse(reply).await
    }

    async fn server_channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), TunnelError> {
        refuse(reply).await
    }

    async fn server_channel_open_x11(
        &mut self,
        _channel: Channel<Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), TunnelError> {
        refuse(reply).await
    }

    async fn disconnected(
        &mut self,
        reason: DisconnectReason<TunnelError>,
    ) -> Result<(), TunnelError> {
        let (detail, result) = match reason {
            DisconnectReason::ReceivedDisconnect(info) => (
                format!(
                    "the server disconnected: {:?}: {}",
                    info.reason_code, info.message
                ),
                Ok(()),
            ),
            DisconnectReason::Error(e) => (e.to_string(), Err(e)),
        };
        let _ = self.ended.send(format!("{}: {detail}", self.hop));
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_requested_remote_ports_are_routed() {
        let local = SocketAddr::from(([127, 0, 0, 1], 5000));
        let routes = HashMap::from([(("127.0.0.1".to_owned(), 8080), local)]);
        let (tx, _rx) = mpsc::channel(1);
        let policy = ForwardPolicy::new(routes, tx);
        assert_eq!(policy.route("127.0.0.1", 8080).unwrap().0, local);
        assert!(policy.route("127.0.0.1", 8081).is_none());
        assert!(policy.route("0.0.0.0", 8080).is_none());
        assert!(ForwardPolicy::default().route("127.0.0.1", 8080).is_none());
    }
}
