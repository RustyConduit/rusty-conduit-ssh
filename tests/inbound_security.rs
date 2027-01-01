//! Inbound authentication, `--block-private`, blocklist files that cannot be used, and the refusal
//! to connect to this process's own listeners, on both the forward and the reverse proxy.

#![cfg(unix)]

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use rusty_conduit_ssh::config::Config;
use rusty_conduit_ssh::run_until;

use common::*;

const CONNECT: u8 = 1;
const LOOPBACK: [u8; 4] = [127, 0, 0, 1];
/// The remote port of the reverse proxy in these tests.
const REMOTE: u16 = 8888;
/// SOCKS5 "connection not allowed by ruleset".
const NOT_ALLOWED: u8 = 2;
/// `alice:canary-pw` in Base64.
const ALICE: &str = "YWxpY2U6Y2FuYXJ5LXB3";

/// The forward and reverse proxies, each with HTTP and SOCKS on one port.
async fn start_both(tweak: impl FnOnce(&mut Config)) -> (App, SocketAddr, SocketAddr) {
    let port = closed_port().await;
    let app = App::start(MockSsh::new(), true, |cfg| {
        cfg.http_port = port;
        cfg.socks_port = port;
        cfg.reverse_http_port = REMOTE;
        cfg.reverse_socks_port = REMOTE;
        tweak(cfg);
    })
    .await;
    let forward = SocketAddr::from((LOOPBACK, port));
    wait_connectable(forward).await;
    let reverse = listener_for(&app.specs(), REMOTE);
    (app, forward, reverse)
}

struct TempFile(PathBuf);

impl TempFile {
    fn new(text: &str) -> Self {
        let path = temp_dir("inbound").join("file.txt");
        std::fs::write(&path, text).unwrap();
        Self(path)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

/// The status of a `GET` with `extra` header lines.
async fn get(proxy: SocketAddr, target: SocketAddr, extra: &str) -> u16 {
    let request = format!(
        "GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n{extra}Connection: close\r\n\r\n"
    );
    raw_exchange(proxy, &request).await.status()
}

/// The RFC 1929 status for `alice` with `password`, or the method the proxy chose if it is not
/// username/password.
async fn socks5_login(proxy: SocketAddr, methods: &[u8], password: &str) -> Result<u8, u8> {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let greeting = [&[5, methods.len() as u8], methods].concat();
    stream.write_all(&greeting).await.unwrap();
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await.unwrap();
    if reply[1] != 2 {
        return Err(reply[1]);
    }
    let mut login = vec![1, 5];
    login.extend_from_slice(b"alice");
    login.push(password.len() as u8);
    login.extend_from_slice(password.as_bytes());
    stream.write_all(&login).await.unwrap();
    stream.read_exact(&mut reply).await.unwrap();
    Ok(reply[1])
}

#[tokio::test]
async fn both_proxies_require_the_password() {
    let origin = spawn_http_origin().await;
    let password = TempFile::new("canary-pw\n");
    let (app, forward, reverse) = start_both(|cfg| {
        cfg.auth.username = Some("alice".into());
        cfg.auth.password_file = Some(password.0.clone());
    })
    .await;

    for proxy in [forward, reverse] {
        assert_eq!(get(proxy, origin.addr, "").await, 407);
        // `alice:wrong`
        let wrong = "Proxy-Authorization: Basic YWxpY2U6d3Jvbmc=\r\n";
        assert_eq!(get(proxy, origin.addr, wrong).await, 407);
        let right = format!("Proxy-Authorization: Basic {ALICE}\r\n");
        assert_eq!(get(proxy, origin.addr, &right).await, 200);

        assert_eq!(socks5_login(proxy, &[0], "").await, Err(0xFF));
        assert_ne!(socks5_login(proxy, &[0, 2], "wrong").await, Ok(0));
        assert_eq!(socks5_login(proxy, &[0, 2], "canary-pw").await, Ok(0));

        // SOCKS4 has no password.
        let port = origin.addr.port().to_be_bytes();
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        let request = [4, CONNECT, port[0], port[1], 127, 0, 0, 1, 0];
        stream.write_all(&request).await.unwrap();
        let reply = read_until_closed(&mut stream).await;
        assert_ne!(reply.get(1), Some(&0x5A), "{reply:?}");
    }
    assert_eq!(app.socks.dials().len(), 1, "only the request with a login");
    app.stop().await;
}

#[tokio::test]
async fn block_private_applies_to_the_proxy_it_is_set_for() {
    let origin = spawn_http_origin().await;
    for reverse_blocks in [false, true] {
        let (app, forward, reverse) = start_both(|cfg| {
            cfg.block_private = !reverse_blocks;
            cfg.reverse_block_private = reverse_blocks;
        })
        .await;
        let (blocking, open) = if reverse_blocks {
            (reverse, forward)
        } else {
            (forward, reverse)
        };
        assert_eq!(get(blocking, origin.addr, "").await, 403);
        assert_eq!(get(open, origin.addr, "").await, 200);
        let v4 = Socks5Addr::V4([192, 168, 1, 1]);
        assert_eq!(socks5(blocking, CONNECT, v4, 80).await.1, NOT_ALLOWED);
        if reverse_blocks {
            // The reverse proxy resolves names itself, so a name for a private address is blocked
            // as well.
            let name = format!("localhost:{}", origin.addr.port());
            assert_eq!(http_get(reverse, &name, "/").await.status(), 403);
        }
        app.stop().await;
    }
}

#[tokio::test]
async fn reverse_block_list_applies_only_to_the_reverse_proxy() {
    let origin = spawn_http_origin().await;
    let port = origin.addr.port();
    let list = TempFile::new("ads.invalid\nlocalhost\n");
    let (app, forward, reverse) = start_both(|cfg| {
        cfg.reverse_block_lists = vec![list.0.clone()];
        cfg.reverse_allow = vec!["localhost".parse().unwrap()];
    })
    .await;
    assert_eq!(http_get(reverse, "ads.invalid", "/").await.status(), 403);
    let ads = Socks5Addr::Domain("sub.ads.invalid");
    assert_eq!(socks5(reverse, CONNECT, ads, 80).await.1, NOT_ALLOWED);
    // An exception to the list, and not an allowlist.
    let listed = format!("localhost:{port}");
    assert_eq!(http_get(reverse, &listed, "/").await.status(), 200);
    assert_eq!(get(reverse, origin.addr, "").await, 200);
    let ads = format!("ads.invalid:{port}");
    assert_eq!(http_get(forward, &ads, "/").await.status(), 200);
    app.stop().await;
}

/// Clients on the SSH target must not use the reverse proxy to reach the proxies of this machine.
#[tokio::test]
async fn reverse_proxy_refuses_to_bounce_off_our_own_listeners() {
    let origin = spawn_http_origin().await;
    let (app, forward, reverse) = start_both(|_| {}).await;
    for listener in [forward, reverse, app.tunnel] {
        assert_eq!(get(reverse, listener, "").await, 403, "{listener}");
        let (_, status) = http_connect(reverse, &listener.to_string()).await;
        assert_eq!(status, 403, "{listener}");
        let port = listener.port();
        let (_, rep) = socks5(reverse, CONNECT, Socks5Addr::V4(LOOPBACK), port).await;
        assert_eq!(rep, NOT_ALLOWED, "{listener}");
        let (_, rep) = socks5(reverse, CONNECT, Socks5Addr::Domain("localhost"), port).await;
        assert_eq!(rep, NOT_ALLOWED, "{listener}");
    }
    assert!(app.socks.dials().is_empty(), "{:?}", app.socks.dials());
    // Other ports of this machine stay reachable.
    assert_eq!(get(reverse, origin.addr, "").await, 200);
    app.stop().await;
}

#[tokio::test]
async fn unusable_block_list_stops_the_start_before_ssh_runs() {
    let empty = TempFile::new("# nothing here\n");
    let missing = PathBuf::from("/nonexistent/list.txt");
    for path in [&empty.0, &missing] {
        for reverse in [false, true] {
            let mock = MockSsh::new();
            let mut cfg = Config {
                ssh_target: Some("user@tunnel.test".into()),
                ssh_bin: mock.bin(),
                http_port: closed_port().await,
                socks_port: 0,
                reverse_http_port: REMOTE,
                ..Config::default()
            };
            if reverse {
                cfg.reverse_block_lists = vec![path.clone()];
            } else {
                cfg.block_lists = vec![path.clone()];
            }
            let code = run_until(cfg, quiet_logger(), CancellationToken::new()).await;
            assert_eq!(code, ExitCode::from(1), "{path:?}");
            assert!(!mock.dir.join("args").exists(), "ssh was launched");
        }
    }
}

#[tokio::test]
async fn allow_missing_block_list_keeps_allow_an_allowlist() {
    let origin = spawn_http_origin().await;
    let missing = vec![PathBuf::from("/nonexistent/list.txt")];
    let allowed = vec!["10.9.9.9".parse().unwrap()];
    let (app, forward, reverse) = start_both(|cfg| {
        cfg.allow_missing_block_list = true;
        cfg.block_lists = missing.clone();
        cfg.reverse_block_lists = missing;
        cfg.allow = allowed.clone();
        cfg.reverse_allow = allowed;
    })
    .await;
    for proxy in [forward, reverse] {
        assert_eq!(get(proxy, origin.addr, "").await, 403);
    }
    app.stop().await;

    // Without --allow, it only starts.
    let (app, forward, reverse) = start_both(|cfg| {
        cfg.allow_missing_block_list = true;
        cfg.block_lists = vec!["/nonexistent/list.txt".into()];
        cfg.reverse_block_lists = vec!["/nonexistent/list.txt".into()];
    })
    .await;
    for proxy in [forward, reverse] {
        assert_eq!(get(proxy, origin.addr, "").await, 200);
    }
    app.stop().await;
}
