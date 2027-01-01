//! The built-in SSH client end to end: the real binary against in-process SSH servers.
//!
//! The binary gets an empty home directory and no ssh-agent, so nothing of the user who runs the
//! tests is read or offered to a server.

mod common;

use std::io::{BufRead, BufReader, Read};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::ssh_key::LineEnding;
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{self, Auth, Response};
use russh::{Channel, ChannelOpenFailure, MethodKind, MethodSet};
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use common::*;

const CONNECT: u8 = 1;
const LOOPBACK: [u8; 4] = [127, 0, 0, 1];
const USER: &str = "tester";
const PASSWORD: &str = "canary pw";

/// A fixed key, one per `seed`.
fn key(seed: u8) -> PrivateKey {
    let pair = Ed25519Keypair::from_seed(&[seed; 32]);
    PrivateKey::new(KeypairData::Ed25519(pair), "").unwrap()
}

// ---------------------------------------------------------------------------
// SSH server
// ---------------------------------------------------------------------------

/// How a test server lets users in.
#[derive(Clone)]
struct Login {
    methods: Vec<MethodKind>,
    key: Option<PublicKey>,
    /// What it asks with keyboard-interactive login.
    prompt: &'static str,
    /// Wants the password after the key.
    both: bool,
}

impl Login {
    fn with_key(key: &PrivateKey) -> Self {
        Self {
            methods: vec![MethodKind::PublicKey],
            key: Some(key.public_key().clone()),
            prompt: "",
            both: false,
        }
    }

    fn with_password() -> Self {
        Self {
            methods: vec![MethodKind::Password],
            key: None,
            prompt: "",
            both: false,
        }
    }

    fn with_prompt(prompt: &'static str) -> Self {
        Self {
            methods: vec![MethodKind::KeyboardInteractive],
            prompt,
            ..Self::with_password()
        }
    }
}

/// What a server saw.
#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    passwords: Mutex<Vec<String>>,
    /// Every `direct-tcpip` destination, as the client sent it.
    hosts: Mutex<Vec<String>>,
    /// Remote ports that are listening.
    forwards: Mutex<Vec<SocketAddr>>,
    /// The latest logged-in connection.
    session: Mutex<Option<server::Handle>>,
}

struct Handler {
    login: Login,
    seen: Arc<Seen>,
    listeners: Vec<JoinHandle<()>>,
}

impl Drop for Handler {
    fn drop(&mut self) {
        for listener in &self.listeners {
            listener.abort();
        }
    }
}

impl Handler {
    fn check_password(&self, password: &[u8]) -> Auth {
        let password = String::from_utf8_lossy(password).into_owned();
        let right = password == PASSWORD;
        self.seen.passwords.lock().unwrap().push(password);
        if right {
            Auth::Accept
        } else {
            Auth::reject()
        }
    }
}

impl server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_password(&mut self, _: &str, password: &str) -> Result<Auth, russh::Error> {
        Ok(self.check_password(password.as_bytes()))
    }

    async fn auth_publickey(
        &mut self,
        _: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, russh::Error> {
        let right =
            self.login.key.as_ref().map(PublicKey::key_data) == Some(key.public_key.key_data());
        Ok(match (right, self.login.both) {
            (true, false) => Auth::Accept,
            (true, true) => Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::Password][..])),
                partial_success: true,
            },
            (false, _) => Auth::reject(),
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _: &str,
        _: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, russh::Error> {
        Ok(match response {
            None => Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: vec![(self.login.prompt.into(), false)].into(),
            },
            Some(mut answers) => match answers.next() {
                Some(answer) => self.check_password(answer.as_ref()),
                None => Auth::reject(),
            },
        })
    }

    async fn auth_succeeded(&mut self, session: &mut server::Session) -> Result<(), russh::Error> {
        *self.seen.session.lock().unwrap() = Some(session.handle());
        Ok(())
    }

    /// Every name leads to loopback, and none of them resolves outside of this server.
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), russh::Error> {
        self.seen.hosts.lock().unwrap().push(host.to_owned());
        if host == "forbidden.test" {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        match TcpStream::connect(("127.0.0.1", port as u16)).await {
            Ok(mut upstream) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = copy_bidirectional(&mut stream, &mut upstream).await;
                });
            }
            Err(_) => reply.reject(ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut server::Session,
    ) -> Result<bool, russh::Error> {
        let Ok(listener) = TcpListener::bind((address, *port as u16)).await else {
            return Ok(false);
        };
        self.seen
            .forwards
            .lock()
            .unwrap()
            .push(listener.local_addr()?);
        let (handle, address, port) = (session.handle(), address.to_owned(), *port);
        self.listeners.push(tokio::spawn(async move {
            while let Ok((mut socket, peer)) = listener.accept().await {
                let (handle, address) = (handle.clone(), address.clone());
                tokio::spawn(async move {
                    let peer = (peer.ip().to_string(), u32::from(peer.port()));
                    let opened = handle.channel_open_forwarded_tcpip(address, port, peer.0, peer.1);
                    if let Ok(channel) = opened.await {
                        let mut stream = channel.into_stream();
                        let _ = copy_bidirectional(&mut socket, &mut stream).await;
                    }
                });
            }
        }));
        Ok(true)
    }
}

/// A running SSH server.
struct SshServer {
    port: u16,
    host_key: PrivateKey,
    seen: Arc<Seen>,
}

impl SshServer {
    /// Its host key is `key(seed)`.
    async fn start(seed: u8, login: Login) -> Self {
        let host_key = key(seed);
        let mut config = server::Config::default();
        config.keys = vec![host_key.clone()];
        config.methods = MethodSet::from(&login.methods[..]);
        config.auth_rejection_time = Duration::from_millis(1);
        config.auth_rejection_time_initial = Some(Duration::ZERO);
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Seen::default());
        let shared = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                shared.connections.fetch_add(1, Ordering::SeqCst);
                let handler = Handler {
                    login: login.clone(),
                    seen: Arc::clone(&shared),
                    listeners: Vec::new(),
                };
                let config = Arc::clone(&config);
                tokio::spawn(async move {
                    if let Ok(session) = server::run_stream(config, socket, handler).await {
                        let _ = session.await;
                    }
                });
            }
        });
        Self {
            port,
            host_key,
            seen,
        }
    }

    fn known_hosts_line(&self) -> String {
        known_hosts_line(self.port, &self.host_key)
    }

    fn target(&self) -> String {
        format!("ssh://{USER}@127.0.0.1:{}", self.port)
    }

    fn hosts(&self) -> Vec<String> {
        self.seen.hosts.lock().unwrap().clone()
    }

    fn passwords(&self) -> Vec<String> {
        self.seen.passwords.lock().unwrap().clone()
    }

    fn connections(&self) -> usize {
        self.seen.connections.load(Ordering::SeqCst)
    }

    async fn drop_connection(&self) {
        let session = self.seen.session.lock().unwrap().take().unwrap();
        let reason = russh::Disconnect::ByApplication;
        session
            .disconnect(reason, "test drop".into(), "en".into())
            .await
            .unwrap();
    }
}

fn known_hosts_line(port: u16, key: &PrivateKey) -> String {
    let key = key.public_key().to_openssh().unwrap();
    format!("[127.0.0.1]:{port} {key}\n")
}

// ---------------------------------------------------------------------------
// The binary
// ---------------------------------------------------------------------------

/// A home directory for one run of the binary, with the files it is given.
struct Home(PathBuf);

impl Home {
    /// known_hosts holds the keys of `servers`.
    fn new(servers: &[&SshServer]) -> Self {
        let home = Self(temp_dir("russh-home"));
        let lines: String = servers.iter().map(|s| s.known_hosts_line()).collect();
        home.write("known_hosts", &lines);
        home
    }

    fn write(&self, name: &str, text: &str) -> String {
        let path = self.0.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path.to_str().unwrap().to_owned()
    }

    fn write_key(&self, name: &str, key: &PrivateKey) -> String {
        self.write(name, &key.to_openssh(LineEnding::LF).unwrap())
    }

    fn known_hosts(&self) -> String {
        self.0.join("known_hosts").to_str().unwrap().to_owned()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rusty-conduit-ssh"));
        for (name, _) in std::env::vars().filter(|(n, _)| n.starts_with("RUSTY_CONDUIT_SSH_")) {
            command.env_remove(name);
        }
        command
            .args(["--ssh-known-hosts", &self.known_hosts()])
            .args(["--reconnect-initial-delay", "20ms"])
            .args(["--reconnect-max-delay", "100ms"])
            .args(args)
            .env("HOME", &self.0)
            .env("USERPROFILE", &self.0)
            .env_remove("SSH_AUTH_SOCK")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        command
    }

    /// Run until the binary gives up on its own. Returns its log.
    async fn fails(&self, args: &[&str]) -> String {
        let port = closed_port().await.to_string();
        let ports = ["--http-port", &port, "--socks-port", "0"];
        let mut child = spawn_child(&mut self.command(&[&ports[..], args].concat())).unwrap();
        let waited = tokio::task::spawn_blocking(move || {
            let mut log = String::new();
            let mut stderr = child.stderr.take().unwrap();
            let deadline = std::time::Instant::now() + WAIT;
            while child.try_wait().unwrap().is_none() {
                if std::time::Instant::now() > deadline {
                    child.kill().unwrap();
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            stderr.read_to_string(&mut log).unwrap();
            (child.wait().unwrap().code(), log)
        });
        let (code, log) = waited.await.unwrap();
        assert_eq!(code, Some(1), "{log}");
        assert!(!log.contains(PASSWORD), "{log}");
        log
    }
}

/// Take `--ssh-known-hosts` out of a [`Home::command`].
fn remove_known_hosts_option(command: &mut Command) {
    let args: Vec<_> = command.get_args().map(ToOwned::to_owned).collect();
    let at = args.iter().position(|a| a == "--ssh-known-hosts").unwrap();
    let mut plain = Command::new(command.get_program());
    plain.args(&args[..at]).args(&args[at + 2..]);
    for (name, value) in command.get_envs() {
        match value {
            Some(value) => plain.env(name, value),
            None => plain.env_remove(name),
        };
    }
    plain.stdin(Stdio::null()).stdout(Stdio::null());
    plain.stderr(Stdio::piped());
    *command = plain;
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The binary with HTTP and SOCKS on one port.
struct Running {
    child: Child,
    proxy: SocketAddr,
    log: Arc<Mutex<String>>,
}

impl Running {
    async fn start(home: &Home, args: &[&str]) -> Self {
        Self::spawn(home.command(args)).await
    }

    async fn spawn(mut command: Command) -> Self {
        let port = closed_port().await;
        let arg = port.to_string();
        command.args(["--http-port", &arg, "--socks-port", &arg]);
        let mut child = spawn_child(&mut command).unwrap();
        let log = Arc::new(Mutex::new(String::new()));
        let (sink, stderr) = (Arc::clone(&log), child.stderr.take().unwrap());
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                sink.lock().unwrap().push_str(&(line + "\n"));
            }
        });
        let mut running = Self {
            child,
            proxy: SocketAddr::from((LOOPBACK, port)),
            log,
        };
        // The reverse proxy logs such a line too, before the tunnel is up.
        let listening = format!("proxy listening on {}", running.proxy);
        running.wait_for_log(&listening).await;
        running
    }

    fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    async fn wait_for_log(&mut self, text: &str) {
        let deadline = tokio::time::Instant::now() + WAIT;
        while !self.log().contains(text) {
            let exited = self.child.try_wait().unwrap();
            assert!(exited.is_none(), "exited: {}", self.log());
            assert!(
                tokio::time::Instant::now() < deadline,
                "no {text:?}: {}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn assert_forwards(proxy: SocketAddr, server: &SshServer) {
    let origin = spawn_http_origin().await;
    let echo = spawn_echo().await;
    server.seen.hosts.lock().unwrap().clear();

    let authority = format!("web.test:{}", origin.addr.port());
    let resp = http_get(proxy, &authority, "/").await;
    assert_eq!(resp.status(), 200, "{resp:?}");
    let (mut stream, status) =
        http_connect(proxy, &format!("connect.test:{}", echo.addr.port())).await;
    assert_eq!(status, 200);
    assert_eq!(roundtrip(&mut stream, b"connect").await, b"connect");
    let name = Socks5Addr::Domain("socks.test");
    let (mut stream, rep) = socks5(proxy, CONNECT, name, echo.addr.port()).await;
    assert_eq!(rep, 0);
    assert_eq!(roundtrip(&mut stream, b"socks").await, b"socks");

    // The names arrived unresolved, and none of them exists outside of the server.
    assert_eq!(server.hosts(), ["web.test", "connect.test", "socks.test"]);
}

// ---------------------------------------------------------------------------
// Forward proxy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn forwards_http_and_socks_with_a_key_file() {
    let server = SshServer::start(1, Login::with_key(&key(10))).await;
    let home = Home::new(&[&server]);
    let identity = home.write_key("id", &key(10));
    let target = server.target();
    let app = Running::start(&home, &["-i", &identity, &target]).await;
    assert!(app.log().contains("ssh_backend=russh"), "{}", app.log());
    assert_forwards(app.proxy, &server).await;

    // What the target answers decides the status.
    let closed = format!("web.test:{}", closed_port().await);
    assert_eq!(http_get(app.proxy, &closed, "/").await.status(), 502);
    let forbidden = Socks5Addr::Domain("forbidden.test");
    let (_, rep) = socks5(app.proxy, CONNECT, forbidden, 80).await;
    assert_ne!(rep, 0);
}

/// `ssh -D` would listen on a port that every user of the machine can use.
#[cfg(unix)]
#[tokio::test]
async fn the_proxy_port_is_the_only_one_it_opens() {
    let server = SshServer::start(1, Login::with_key(&key(10))).await;
    let home = Home::new(&[&server]);
    let identity = home.write_key("id", &key(10));
    let app = Running::start(&home, &["-i", &identity, &server.target()]).await;
    let pid = app.child.id().to_string();
    let Ok(out) = Command::new("lsof")
        .args(["-nP", "-Fn", "-a", "-p", &pid, "-iTCP", "-sTCP:LISTEN"])
        .output()
    else {
        return; // no lsof here
    };
    let out = String::from_utf8_lossy(&out.stdout).into_owned();
    let listeners: Vec<&str> = out.lines().filter(|l| l.starts_with('n')).collect();
    assert_eq!(listeners, [format!("n{}", app.proxy)]);
}

#[tokio::test]
async fn goes_through_two_jump_hosts_with_separate_logins() {
    let first = SshServer::start(1, Login::with_password()).await;
    let second = SshServer::start(2, Login::with_key(&key(10))).await;
    let target = SshServer::start(3, Login::with_password()).await;
    let home = Home::new(&[&first, &second, &target]);
    let identity = home.write_key("id", &key(10));
    let password = home.write("password", PASSWORD);
    let jump = format!("{USER}@127.0.0.1:{}", first.port);
    let jumps = format!("{jump},{USER}@127.0.0.1:{}", second.port);
    let jump_password = format!("{jump}={password}");
    let args = [
        "-i",
        &identity,
        "-J",
        &jumps,
        "--ssh-jump-password-file",
        &jump_password,
        "--ssh-password-file",
        &password,
        &target.target(),
    ];
    let app = Running::start(&home, &args).await;
    assert_forwards(app.proxy, &target).await;
    // The jump hosts only saw the next hop.
    assert_eq!(first.hosts(), ["127.0.0.1"]);
    assert_eq!(second.hosts(), ["127.0.0.1"]);
}

#[tokio::test]
async fn reconnects_after_the_connection_drops() {
    let server = SshServer::start(1, Login::with_key(&key(10))).await;
    let home = Home::new(&[&server]);
    let identity = home.write_key("id", &key(10));
    let mut app = Running::start(&home, &["-i", &identity, &server.target()]).await;
    assert_forwards(app.proxy, &server).await;
    server.drop_connection().await;
    app.wait_for_log("reconnecting in").await;
    // Requests are held until the tunnel is back.
    assert_forwards(app.proxy, &server).await;
    assert_eq!(server.connections(), 2, "{}", app.log());
}

#[cfg(unix)]
#[tokio::test]
async fn sigterm_closes_the_connection_and_exits_cleanly() {
    let server = SshServer::start(1, Login::with_key(&key(10))).await;
    let home = Home::new(&[&server]);
    let identity = home.write_key("id", &key(10));
    let mut app = Running::start(&home, &["-i", &identity, &server.target()]).await;
    let pid = app.child.id().to_string();
    let sent = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(sent.success());
    let deadline = tokio::time::Instant::now() + WAIT;
    let code = loop {
        if let Some(status) = app.child.try_wait().unwrap() {
            break status.code();
        }
        assert!(tokio::time::Instant::now() < deadline, "{}", app.log());
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(code, Some(0), "{}", app.log());
}

// ---------------------------------------------------------------------------
// Host keys
// ---------------------------------------------------------------------------

#[tokio::test]
async fn untrusted_host_keys_stop_it_before_any_login() {
    let server = SshServer::start(1, Login::with_password()).await;
    let home = Home::new(&[]);
    let password = home.write("password", PASSWORD);
    let target = server.target();
    let args = ["--ssh-password-file", &password, &target];
    let right = server.known_hosts_line();
    let cases = [
        (String::new(), "is not in"),
        // Recorded for another port, or as another key.
        (known_hosts_line(1, &key(1)), "is not in"),
        (known_hosts_line(server.port, &key(2)), "is not the one in"),
        (format!("{right}@revoked {right}"), "revoked"),
        (format!("@cert-authority {right}"), "is not in"),
    ];
    let count = cases.len();
    for (known_hosts, message) in cases {
        home.write("known_hosts", &known_hosts);
        let log = home.fails(&args).await;
        assert!(log.contains(message), "{message}: {log}");
        let fingerprint = server.host_key.fingerprint(Default::default()).to_string();
        assert!(log.contains(&fingerprint), "{log}");
    }
    assert!(server.passwords().is_empty(), "a password was sent");
    assert_eq!(server.connections(), count, "it connected again");
}

#[tokio::test]
async fn an_untrusted_target_behind_a_trusted_jump_host_gets_no_login() {
    let jump = SshServer::start(1, Login::with_key(&key(10))).await;
    let target = SshServer::start(2, Login::with_password()).await;
    let home = Home::new(&[&jump]);
    let identity = home.write_key("id", &key(10));
    let password = home.write("password", PASSWORD);
    let jumps = format!("{USER}@127.0.0.1:{}", jump.port);
    let args = [
        "-i",
        &identity,
        "-J",
        &jumps,
        "--ssh-password-file",
        &password,
    ];
    let log = home.fails(&[&args[..], &[&target.target()]].concat()).await;
    assert!(log.contains("is not in"), "{log}");
    assert!(target.passwords().is_empty());
}

/// Without `--ssh-known-hosts`, `~/.ssh/known_hosts` counts.
#[tokio::test]
async fn known_hosts_defaults_to_the_users_file() {
    let server = SshServer::start(1, Login::with_key(&key(10))).await;
    let home = Home::new(&[]);
    home.write(".ssh/known_hosts", &server.known_hosts_line());
    // A standard key file as well.
    home.write_key(".ssh/id_ed25519", &key(10));
    let mut command = home.command(&[&server.target()]);
    remove_known_hosts_option(&mut command);
    let app = Running::spawn(command).await;
    assert_forwards(app.proxy, &server).await;
}

// ---------------------------------------------------------------------------
// Logins
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_refused_password_is_sent_once() {
    let server = SshServer::start(1, Login::with_password()).await;
    let home = Home::new(&[&server]);
    let wrong = home.write("password", "wrong\n");
    let log = home
        .fails(&["--ssh-password-file", &wrong, &server.target()])
        .await;
    assert!(log.contains("refused the login"), "{log}");
    assert!(!log.contains("wrong"), "{log}");
    assert_eq!(server.passwords(), ["wrong"]);
    assert_eq!(server.connections(), 1, "{log}");
}

#[tokio::test]
async fn keyboard_interactive_login_is_opt_in() {
    let server = SshServer::start(1, Login::with_prompt("Password: ")).await;
    let home = Home::new(&[&server]);
    let password = home.write("password", PASSWORD);
    let target = server.target();
    let args = ["--ssh-password-file", &password, &target];
    let log = home.fails(&args).await;
    assert!(log.contains("--ssh-allow-kbd-interactive"), "{log}");
    assert!(server.passwords().is_empty(), "a password was sent");

    let allow = [&["--ssh-allow-kbd-interactive"], &args[..]].concat();
    let app = Running::start(&home, &allow).await;
    assert_forwards(app.proxy, &server).await;

    // Any other prompt still gets nothing.
    let server = SshServer::start(1, Login::with_prompt("Verification code: ")).await;
    let home = Home::new(&[&server]);
    let password = home.write("password", PASSWORD);
    let target = server.target();
    let args = ["--ssh-allow-kbd-interactive", "--ssh-password-file"];
    let log = home
        .fails(&[&args[..], &[&password, &target]].concat())
        .await;
    assert!(log.contains("no answer for the prompt"), "{log}");
    assert!(server.passwords().is_empty(), "a password was sent");
}

#[tokio::test]
async fn a_server_can_want_a_key_and_then_a_password() {
    let login = Login {
        both: true,
        ..Login::with_key(&key(10))
    };
    let server = SshServer::start(1, login).await;
    let home = Home::new(&[&server]);
    let identity = home.write_key("id", &key(10));
    let password = home.write("password", PASSWORD);
    let args = ["-i", &identity, "--ssh-password-file", &password];
    let app = Running::start(&home, &[&args[..], &[&server.target()]].concat()).await;
    assert_eq!(server.passwords(), [PASSWORD]);
    assert_forwards(app.proxy, &server).await;
}

#[tokio::test]
async fn a_refused_key_or_no_key_at_all_stops_it() {
    let server = SshServer::start(1, Login::with_key(&key(10))).await;
    let home = Home::new(&[&server]);
    let log = home.fails(&[&server.target()]).await;
    assert!(log.contains("no key or password to log in with"), "{log}");
    let other = home.write_key("id", &key(11));
    let log = home.fails(&["-i", &other, &server.target()]).await;
    assert!(log.contains("key file: refused"), "{log}");
    assert_eq!(server.connections(), 2);
}

/// With the system's `ssh-agent`, if there is one.
#[cfg(unix)]
#[tokio::test]
async fn logs_in_with_an_agent_key() {
    struct Agent(Child);
    impl Drop for Agent {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let server = SshServer::start(1, Login::with_key(&key(10))).await;
    let home = Home::new(&[&server]);
    let identity = home.write_key("id", &key(10));
    // Not in the home directory, whose path can be too long for a socket.
    let socket = PathBuf::from("/tmp").join(format!("rcs-agent-{}", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let mut agent = Command::new("ssh-agent");
    agent.args(["-D", "-a"]).arg(&socket).stdout(Stdio::null());
    let Ok(agent) = spawn_child(&mut agent) else {
        return;
    };
    let _agent = Agent(agent);
    let deadline = tokio::time::Instant::now() + WAIT;
    while !socket.exists() {
        assert!(tokio::time::Instant::now() < deadline, "no agent socket");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let added = Command::new("ssh-add")
        .arg(&identity)
        .env("SSH_AUTH_SOCK", &socket)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(added.success());

    let mut command = home.command(&[&server.target()]);
    command.env("SSH_AUTH_SOCK", &socket);
    let app = Running::spawn(command).await;
    assert_forwards(app.proxy, &server).await;
    drop(app);
    let _ = std::fs::remove_file(&socket);
}

// ---------------------------------------------------------------------------
// OpenSSH
// ---------------------------------------------------------------------------

/// The other backend against the same servers, with the system's `ssh`, if there is one. Only with
/// the real program does its `-D` listener, its prompts, and its option names count.
#[cfg(unix)]
#[tokio::test]
async fn openssh_backend_works_with_the_real_ssh() {
    if Command::new("ssh").arg("-V").output().is_err() {
        return;
    }
    let (by_key, by_password) = (Login::with_key(&key(10)), Login::with_password());
    let by_prompt = Login::with_prompt("Password: ");
    for (login, options) in [
        (by_key, &[][..]),
        (by_password, &["--ssh-password-file"][..]),
        (
            by_prompt,
            &["--ssh-allow-kbd-interactive", "--ssh-password-file"],
        ),
    ] {
        let server = SshServer::start(1, login).await;
        let home = Home::new(&[&server]);
        let identity = home.write_key("id", &key(10));
        let password = home.write("password", PASSWORD);
        // A shared connection would listen in another process.
        let config = home.write(
            "ssh_config",
            &format!(
                "UserKnownHostsFile {}\nGlobalKnownHostsFile none\nIdentitiesOnly yes\n\
                 IdentityAgent none\nControlMaster auto\nControlPath {}/%C\n",
                home.known_hosts(),
                home.0.display()
            ),
        );
        let mut args = vec!["--ssh-config", &config, "-i", &identity];
        args.extend(options);
        if !options.is_empty() {
            args.push(&password);
        }
        let target = server.target();
        args.push(&target);
        let mut command = home.command(&args);
        remove_known_hosts_option(&mut command);
        let app = Running::spawn(command).await;
        assert!(app.log().contains("ssh_backend=openssh"), "{}", app.log());
        assert_forwards(app.proxy, &server).await;
        assert_eq!(server.passwords().len(), usize::from(!options.is_empty()));
    }
}

// ---------------------------------------------------------------------------
// Reverse proxy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn publishes_the_reverse_proxy_on_the_target() {
    let server = SshServer::start(1, Login::with_key(&key(10))).await;
    let home = Home::new(&[&server]);
    let identity = home.write_key("id", &key(10));
    let (http, socks) = (closed_port().await, closed_port().await);
    let (http_arg, socks_arg) = (http.to_string(), socks.to_string());
    let args = [
        "-i",
        &identity,
        "--reverse-http-port",
        &http_arg,
        "--reverse-socks-port",
        &socks_arg,
        "--reverse-block",
        "blocked.test",
        &server.target(),
    ];
    let mut app = Running::start(&home, &args).await;
    let remote_http = SocketAddr::from((LOOPBACK, http));
    let remote_socks = SocketAddr::from((LOOPBACK, socks));
    let forwards = server.seen.forwards.lock().unwrap().clone();
    assert_eq!(forwards, [remote_http, remote_socks]);

    let origin = spawn_http_origin().await;
    let echo = spawn_echo().await;
    for round in 0..2 {
        let resp = http_get(remote_http, &origin.addr.to_string(), "/").await;
        assert_eq!(resp.status(), 200, "{resp:?}");
        assert_eq!(
            http_get(remote_http, "blocked.test", "/").await.status(),
            403
        );
        let to_echo = Socks5Addr::V4(LOOPBACK);
        let (mut stream, rep) = socks5(remote_socks, CONNECT, to_echo, echo.addr.port()).await;
        assert_eq!(rep, 0);
        assert_eq!(roundtrip(&mut stream, b"reverse").await, b"reverse");
        // Not through the tunnel, and not to our own proxy.
        assert!(server.hosts().is_empty(), "{:?}", server.hosts());
        let own = http_get(remote_http, &app.proxy.to_string(), "/").await;
        assert_eq!(own.status(), 403, "{own:?}");

        if round == 0 {
            server.seen.forwards.lock().unwrap().clear();
            server.drop_connection().await;
            app.wait_for_log("reconnecting in").await;
            let deadline = tokio::time::Instant::now() + WAIT;
            while server.seen.forwards.lock().unwrap().len() < 2 {
                assert!(tokio::time::Instant::now() < deadline, "{}", app.log());
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
}

#[tokio::test]
async fn a_refused_remote_port_is_retried_and_never_ready() {
    let server = SshServer::start(1, Login::with_key(&key(10))).await;
    let home = Home::new(&[&server]);
    let identity = home.write_key("id", &key(10));
    let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = taken.local_addr().unwrap().port().to_string();
    let args = ["-i", &identity, "--reverse-http-port", &port];
    let wait = ["--ssh-startup-timeout", "700ms", &server.target()];
    let log = home.fails(&[&args[..], &wait].concat()).await;
    assert!(log.contains("refused to listen on 127.0.0.1:"), "{log}");
    assert!(!log.contains("SSH tunnel ready"), "{log}");
    assert!(server.connections() > 1, "{log}");
}
