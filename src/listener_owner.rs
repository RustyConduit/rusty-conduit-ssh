//! Checks that the `ssh -D` listener belongs to the `ssh` process we started.
//!
//! Any local user can listen on the port before `ssh` does and answer like a SOCKS server. Without
//! this check, such a program would be given every request of the proxy.
//!
//! - Linux: `/proc/net/tcp`, `/proc/net/tcp6`, and the open files in `/proc/<pid>/fd`.
//! - macOS: `/usr/sbin/lsof`.
//! - Windows: `netstat -ano`.
//! - Elsewhere there is no check, which counts as an error.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// A listening TCP socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Listener {
    addr: SocketAddr,
    /// It is open in the process that was asked about.
    owned: bool,
}

/// Whether connections to `addr` arrive at process `pid`. An error means that this could not be
/// found out. Runs for some time: it may start a program.
pub(crate) fn owns_listener(pid: u32, addr: SocketAddr) -> Result<bool, String> {
    Ok(receives(&imp::listeners(pid, addr.port())?, addr))
}

/// A listener on the exact address gets its connections before one on all addresses does.
fn receives(listeners: &[Listener], addr: SocketAddr) -> bool {
    // Where a connection to "all addresses" ends up.
    let ip = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let on_port = || listeners.iter().filter(|l| l.addr.port() == addr.port());
    let mut candidates: Vec<_> = on_port().filter(|l| l.addr.ip() == ip).collect();
    if candidates.is_empty() {
        candidates = on_port().filter(|l| l.addr.ip().is_unspecified()).collect();
    }
    !candidates.is_empty() && candidates.iter().all(|l| l.owned)
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;

    pub(super) fn listeners(pid: u32, _port: u16) -> Result<Vec<Listener>, String> {
        let dir = format!("/proc/{pid}/fd");
        let fail = |e| format!("cannot read {dir}: {e}");
        let mut inodes = Vec::new();
        for entry in std::fs::read_dir(&dir).map_err(fail)? {
            // A file that was closed in the meantime is no problem.
            let Ok(link) = std::fs::read_link(entry.map_err(fail)?.path()) else {
                continue;
            };
            inodes.extend(link.to_str().and_then(socket_inode));
        }
        let table =
            std::fs::read_to_string("/proc/net/tcp").map_err(|e| format!("/proc/net/tcp: {e}"))?;
        let mut listeners = parse_proc_net(&table, &inodes);
        // Missing when IPv6 is turned off.
        if let Ok(table) = std::fs::read_to_string("/proc/net/tcp6") {
            listeners.extend(parse_proc_net(&table, &inodes));
        }
        Ok(listeners)
    }
}

/// The inode in `socket:[12345]`, which a file descriptor in `/proc/<pid>/fd` links to.
#[cfg(any(target_os = "linux", test))]
fn socket_inode(link: &str) -> Option<u64> {
    let inode = link.strip_prefix("socket:[")?.strip_suffix(']')?;
    inode.parse().ok()
}

/// The listeners in `/proc/net/tcp` or `/proc/net/tcp6`; those in `inodes` are owned.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_net(table: &str, inodes: &[u64]) -> Vec<Listener> {
    const LISTEN: &str = "0A";
    let parse = |line: &str| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if *fields.get(3)? != LISTEN {
            return None;
        }
        let inode: u64 = fields.get(9)?.parse().ok()?;
        Some(Listener {
            addr: parse_proc_addr(fields[1])?,
            owned: inodes.contains(&inode),
        })
    };
    table.lines().skip(1).filter_map(parse).collect()
}

/// `0100007F:0439`: the address as 32-bit words in the byte order of the machine, and the port.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_addr(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let mut bytes = Vec::with_capacity(16);
    for word in ip.as_bytes().chunks(8) {
        let word = u32::from_str_radix(std::str::from_utf8(word).ok()?, 16).ok()?;
        bytes.extend(word.to_ne_bytes());
    }
    let ip = if let Ok(v4) = <[u8; 4]>::try_from(&bytes[..]) {
        IpAddr::from(v4)
    } else {
        IpAddr::from(<[u8; 16]>::try_from(&bytes[..]).ok()?).to_canonical()
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;

    pub(super) fn listeners(pid: u32, port: u16) -> Result<Vec<Listener>, String> {
        let mut command = std::process::Command::new("/usr/sbin/lsof");
        command
            .args(["-nP", "-F", "pn", "-a", "-p", &pid.to_string()])
            .args([&format!("-iTCP:{port}"), "-sTCP:LISTEN"]);
        // Its status is 1 when it finds nothing, so what it prints is what counts.
        let (_, stdout, _) = crate::ssh::run_check(command, "lsof")?;
        Ok(parse_lsof(&stdout, pid))
    }
}

/// The output of `lsof -F pn`: a line for each process (`p`) and, below it, for each file (`f`) and
/// its name (`n`).
#[cfg(any(target_os = "macos", test))]
fn parse_lsof(output: &str, pid: u32) -> Vec<Listener> {
    let mut owned = false;
    let mut listeners = Vec::new();
    for line in output.lines() {
        if let Some(process) = line.strip_prefix('p') {
            owned = process.parse() == Ok(pid);
        } else if let Some(name) = line.strip_prefix('n') {
            let addrs = match name.strip_prefix("*:") {
                Some(port) => vec![format!("0.0.0.0:{port}"), format!("[::]:{port}")],
                None => vec![name.to_owned()],
            };
            let addrs = addrs.iter().filter_map(|addr| addr.parse().ok());
            listeners.extend(addrs.map(|addr| Listener { addr, owned }));
        }
    }
    listeners
}

#[cfg(windows)]
mod imp {
    use super::*;

    pub(super) fn listeners(pid: u32, _port: u16) -> Result<Vec<Listener>, String> {
        // By its full path, so no other program of that name runs.
        let system = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let program = std::path::Path::new(&system).join(r"System32\netstat.exe");
        let mut command = std::process::Command::new(program);
        command.arg("-ano");
        let (status, stdout, _) = crate::ssh::run_check(command, "netstat")?;
        if !status.success() {
            return Err(format!("netstat failed ({status})"));
        }
        Ok(parse_netstat(&stdout, pid))
    }
}

/// The listeners in the output of `netstat -ano`. The state is translated on a localized Windows,
/// so they are told by the remote address, which only a listener has as zero.
#[cfg(any(windows, test))]
fn parse_netstat(output: &str, pid: u32) -> Vec<Listener> {
    let parse = |line: &str| {
        let mut fields = line.split_whitespace();
        if fields.next()? != "TCP" {
            return None;
        }
        let addr = fields.next()?.parse().ok()?;
        if !matches!(fields.next()?, "0.0.0.0:0" | "[::]:0") {
            return None;
        }
        Some(Listener {
            addr,
            owned: fields.next_back()?.parse() == Ok(pid),
        })
    };
    output.lines().filter_map(parse).collect()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod imp {
    use super::*;

    pub(super) fn listeners(_pid: u32, _port: u16) -> Result<Vec<Listener>, String> {
        Err("this operating system is not supported".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener(addr: &str, owned: bool) -> Listener {
        Listener {
            addr: addr.parse().unwrap(),
            owned,
        }
    }

    #[test]
    fn the_process_that_gets_the_connections_counts() {
        type Listed = (&'static str, bool);
        let cases: &[(&str, &[Listed], bool)] = &[
            ("127.0.0.1:1081", &[], false),
            ("127.0.0.1:1081", &[("127.0.0.1:1081", true)], true),
            ("127.0.0.1:1081", &[("127.0.0.1:1081", false)], false),
            // Another port or address is no proof.
            ("127.0.0.1:1081", &[("127.0.0.1:1082", true)], false),
            ("127.0.0.1:1081", &[("127.0.0.2:1081", true)], false),
            ("127.0.0.1:1081", &[("[::1]:1081", true)], false),
            // Both with SO_REUSEPORT.
            (
                "127.0.0.1:1081",
                &[("127.0.0.1:1081", true), ("127.0.0.1:1081", false)],
                false,
            ),
            // The exact address is served first.
            (
                "127.0.0.1:1081",
                &[("127.0.0.1:1081", true), ("0.0.0.0:1081", false)],
                true,
            ),
            (
                "127.0.0.1:1081",
                &[("127.0.0.1:1081", false), ("0.0.0.0:1081", true)],
                false,
            ),
            ("0.0.0.0:1081", &[("0.0.0.0:1081", true)], true),
            (
                "0.0.0.0:1081",
                &[("0.0.0.0:1081", true), ("127.0.0.1:1081", false)],
                false,
            ),
            ("[::1]:1081", &[("[::1]:1081", true)], true),
        ];
        for (addr, listeners, expected) in cases {
            let list: Vec<_> = listeners.iter().map(|(a, o)| listener(a, *o)).collect();
            let received = receives(&list, addr.parse().unwrap());
            assert_eq!(received, *expected, "{addr} {listeners:?}");
        }
    }

    #[test]
    fn proc_net_tables_are_parsed() {
        // As a machine of either byte order prints them.
        let words = |ip: &[u8]| -> String {
            ip.chunks(4)
                .map(|w| format!("{:08X}", u32::from_ne_bytes(w.try_into().unwrap())))
                .collect()
        };
        let line = |ip: &[u8], state: &str, inode: u32| {
            format!(
                "   0: {}:0439 {}:0000 {state} 00000000:00000000 00:00000000 00000000  1000 \
                 0 {inode} 1 0000000000000000 100 0 0 10 0\n",
                words(ip),
                words(&vec![0; ip.len()]),
            )
        };
        let v6 = Ipv6Addr::LOCALHOST.octets();
        let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets();
        let table = [
            "  sl  local_address rem_address   st tx_queue rx_queue\n".to_owned(),
            line(&[127, 0, 0, 1], "0A", 77),
            line(&[127, 0, 0, 2], "0A", 78),
            // Connected, not listening.
            line(&[127, 0, 0, 1], "01", 77),
            line(&v6, "0A", 77),
            line(&mapped, "0A", 78),
            "garbage\n".to_owned(),
        ]
        .concat();
        assert_eq!(
            parse_proc_net(&table, &[5, 77]),
            [
                listener("127.0.0.1:1081", true),
                listener("127.0.0.2:1081", false),
                listener("[::1]:1081", true),
                listener("127.0.0.1:1081", false),
            ]
        );
        assert_eq!(socket_inode("socket:[77]"), Some(77));
        for link in ["/dev/null", "pipe:[77]", "socket:[x]"] {
            assert_eq!(socket_inode(link), None, "{link}");
        }
    }

    #[test]
    fn lsof_output_is_parsed() {
        let output = "p12\nf3\nn127.0.0.1:1081\nf4\nn[::1]:1081\np13\nf5\nn*:1081\n";
        assert_eq!(
            parse_lsof(output, 12),
            [
                listener("127.0.0.1:1081", true),
                listener("[::1]:1081", true),
                listener("0.0.0.0:1081", false),
                listener("[::]:1081", false),
            ]
        );
        assert_eq!(parse_lsof("", 12), []);
    }

    #[test]
    fn netstat_output_is_parsed() {
        let output = "\r\nAktive Verbindungen\r\n\r\n  \
             Proto  Lokale Adresse  Remoteadresse  Status  PID\r\n  \
             TCP    127.0.0.1:1081         0.0.0.0:0              ABHÖREN         12\r\n  \
             TCP    0.0.0.0:135            0.0.0.0:0              À l'écoute      120\r\n  \
             TCP    127.0.0.1:1081         127.0.0.1:50000        HERGESTELLT     12\r\n  \
             TCP    [::1]:1081             [::]:0                 ABHÖREN         12\r\n  \
             UDP    0.0.0.0:123            *:*                                    12\r\n";
        assert_eq!(
            parse_netstat(output, 12),
            [
                listener("127.0.0.1:1081", true),
                listener("0.0.0.0:135", false),
                listener("[::1]:1081", true),
            ]
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn a_listener_belongs_to_its_process_only() {
        let other = std::process::Command::new(if cfg!(windows) { "ping" } else { "sleep" })
            .args(if cfg!(windows) {
                &["-n", "60", "127.0.0.1"][..]
            } else {
                &["60"]
            })
            .stdout(std::process::Stdio::null())
            .spawn();
        let mut other = other.unwrap();
        for ip in ["127.0.0.1", "::1"] {
            let Ok(socket) = std::net::TcpListener::bind((ip, 0)) else {
                continue; // no IPv6 here
            };
            let addr = socket.local_addr().unwrap();
            assert_eq!(owns_listener(std::process::id(), addr), Ok(true), "{addr}");
            assert_eq!(owns_listener(other.id(), addr), Ok(false), "{addr}");
            drop(socket);
            assert_eq!(owns_listener(std::process::id(), addr), Ok(false), "{addr}");
        }
        other.kill().unwrap();
        other.wait().unwrap();
    }
}
