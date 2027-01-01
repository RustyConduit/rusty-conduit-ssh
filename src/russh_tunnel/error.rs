//! Why the built-in SSH client could not connect, classified into "retry" and "stop".

use std::net::SocketAddr;

use thiserror::Error;

/// A failure while building or running the tunnel. Never contains a secret: `detail` holds method
/// names, paths, and server status only. `hop` is the `user@host:port` of the server.
#[derive(Debug, Error)]
pub enum TunnelError {
    /// known_hosts has no key for the server.
    #[error(
        "the host key of {hop} is not in {files}: {algorithm} {sha256}; check this fingerprint \
         with the server's administrator, then add the key (for example by connecting once with \
         `ssh`)"
    )]
    HostKeyUnknown {
        hop: String,
        files: String,
        algorithm: String,
        sha256: String,
    },

    /// known_hosts has another key for the server.
    #[error(
        "the host key of {hop} is not the one in {files}, got {algorithm} {sha256}; someone may \
         be intercepting the connection, or the server has a new key"
    )]
    HostKeyChanged {
        hop: String,
        files: String,
        algorithm: String,
        sha256: String,
    },

    /// known_hosts marks the key as `@revoked`.
    #[error("the host key of {hop} is marked as revoked in {files}: {algorithm} {sha256}")]
    HostKeyRevoked {
        hop: String,
        files: String,
        algorithm: String,
        sha256: String,
    },

    /// The server refused every credential, or there was none to try.
    #[error("{hop} refused the login: {detail}")]
    AuthFailed { hop: String, detail: String },

    /// A password or known_hosts file could not be read for this attempt.
    #[error("{0}")]
    LocalFile(String),

    /// The transport to the server could not be established.
    #[error("cannot connect to {hop}: {detail}")]
    Connect { hop: String, detail: String },

    /// The connection ended during the login, so the server gave no verdict.
    #[error("{hop} closed the connection during the login: {detail}")]
    Disconnected { hop: String, detail: String },

    /// The target refused a remote port for the reverse proxy.
    #[error("the SSH target refused to listen on {remote} for the reverse proxy: {detail}")]
    RemoteForward { remote: SocketAddr, detail: String },

    /// A lower-level SSH protocol error.
    #[error("SSH protocol error: {0}")]
    Protocol(#[from] russh::Error),
}

impl TunnelError {
    /// Whether trying again could lock an account or get the address banned, or would only meet
    /// the same untrusted host key.
    pub fn is_permanent(&self) -> bool {
        matches!(
            self,
            Self::AuthFailed { .. }
                | Self::HostKeyUnknown { .. }
                | Self::HostKeyChanged { .. }
                | Self::HostKeyRevoked { .. }
        )
    }
}
