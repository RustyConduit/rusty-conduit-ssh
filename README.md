# rusty-conduit-ssh

**A single-binary HTTP/HTTPS and SOCKS4/4a/5 proxy daemon that tunnels all traffic and DNS through an auto-reconnecting SSH connection—with a built-in pure-Rust SSH client or your own OpenSSH, optional reverse proxies, and pure-Rust HTTPS MITM.**

[![Release](https://img.shields.io/github/v/release/RustyConduit/rusty-conduit-ssh)](https://github.com/RustyConduit/rusty-conduit-ssh/releases)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)
[![Website](https://img.shields.io/badge/website-rustyconduit.lazyway.io-2563eb)](https://rustyconduit.lazyway.io/)

[Releases](https://github.com/RustyConduit/rusty-conduit-ssh/releases) · [Basic Guide](docs/USER-GUIDE-BASIC.md) · [Advanced Reference](docs/USER-GUIDE-ADVANCED.md) · [Docker Guide](docs/DOCKER-GUIDE.md) · [Sizing](docs/PERFORMANCE-AND-SIZING.md) · [Desktop App](https://github.com/RustyConduit/rusty-conduit-gui)

> [!IMPORTANT]
> **For development, testing, labs, and homelabs.** These tools are well tested and built
> with care, but nothing here is promised to be production-ready, and **inbound authentication is
> off by default**. Keep them on loopback or a private network you control.

---

<p align="center">
  <img src="https://raw.githubusercontent.com/RustyConduit/rusty-conduit-series/main/site/img/flow-ssh.svg" alt="Apps connect to rusty-conduit-ssh on 127.0.0.1, which maintains an auto-reconnecting SSH tunnel to a bastion so private hosts and internal DNS names resolve on the bastion">
</p>

## Highlights

- **Built-in SSH client:** Connects with pure Rust by default: no `ssh` program, no local `ssh -D` port that other users of the machine could reach, strict `known_hosts` checks, key files, `ssh-agent`, jump hosts, and password files for unattended logins.
- **Or your real OpenSSH, unchanged:** `--ssh-backend openssh` uses the system `ssh` client, so `~/.ssh/config`, `ProxyCommand`, FIDO2 keys, and interactive 2FA all work.
- **Auto-reconnect & zero orphaned `ssh`:** Restarts dropped tunnels with jittered backoff while queuing incoming requests, and cleans up an OpenSSH process automatically even if the proxy crashes or is killed (`PR_SET_PDEATHSIG` on Linux, Job Object on Windows, watchdog on macOS).
- **Remote DNS & every local protocol:** Serves HTTP, HTTPS `CONNECT`, SOCKS4, SOCKS4a, and SOCKS5 on separate ports (`3128` / `1080`) or **auto-multiplexed on one port**, forwarding hostnames unresolved so DNS happens on the bastion.
- **Reverse proxy (`ssh -R`):** Expose an HTTP/HTTPS and SOCKS proxy on the SSH target over the same connection so air-gapped build boxes or remote VMs can egress through your machine—with independent reverse allow/block filters and blocklists.
- **Live blocklists & opt-in MITM:** Load domain, hosts, or AdGuard DNS blocklists (`--block-list`, `--reverse-block-list`) with live reload, block private networks with one flag (`--block-private`), and optionally inspect HTTPS with your own CA (`rustls` + `ring`, zero OpenSSL).
- **Optional client login:** Require one username and password (`--auth-user`, `--auth-password-file`) from HTTP and SOCKS5 clients.
- **Built for operators & Docker:** `CLI > env > TOML` config, `validate` pre-flight checks, `text` (logfmt) or `json` (NDJSON) access logs, custom error pages, and multi-arch Docker images (`amd64` / `arm64`).

## Try it in 60 seconds

Download a prebuilt binary from **[Releases](https://github.com/RustyConduit/rusty-conduit-ssh/releases)**, build with `cargo install --path .`, or run with Docker:

```sh
# The server must be in ~/.ssh/known_hosts: connect once with plain ssh if it is not
rusty-conduit-ssh deploy@bastion.example.com

# Or with your own ssh client, for a ~/.ssh/config alias
rusty-conduit-ssh --ssh-backend openssh my-bastion

# In another terminal (DNS resolves on the bastion)
curl -x http://127.0.0.1:3128 http://grafana.homelab.internal/
curl --socks5-hostname 127.0.0.1:1080 http://grafana.homelab.internal/
```

To check that a download (from v2.9.0 on) was built by this project's release workflow, which is shared from the engine repository:

```sh
gh attestation verify <file> --repo RustyConduit/rusty-conduit-ssh \
  --signer-repo RustyConduit/rusty-conduit-engine
```

With Docker (multi-arch `amd64` / `arm64`; see the [Docker Guide](docs/DOCKER-GUIDE.md) for preparing `ssh/`):

```sh
docker run --rm \
  -p 127.0.0.1:3128:3128 -p 127.0.0.1:1080:1080 \
  -v "$PWD/ssh:/ssh:ro" \
  ghcr.io/rustyconduit/rusty-conduit-ssh:2 my-bastion -F /ssh/config
```

Share your connection with the remote host while blocking your loopback services and LAN:

```sh
rusty-conduit-ssh deploy@bastion.example.com --reverse-http-port 8888 --reverse-socks-port 8888 \
  --reverse-block-private
```

*(For single-port multiplexing, jump hosts, password files, and reverse-only mode, see the [Basic User Guide](docs/USER-GUIDE-BASIC.md) and [Advanced Reference](docs/USER-GUIDE-ADVANCED.md).)*

## Security at a glance

- **Inbound authentication is off by default.** Keep the default `127.0.0.1` bind, or set `--auth-user` with a password file and firewall any non-loopback listener.
- **Host keys are checked.** The built-in client refuses a server that is not in `known_hosts`, or whose key has changed. With OpenSSH, your SSH config decides, and a `WARN:` line reports `StrictHostKeyChecking no`.
- **Reverse proxy (`ssh -R`) exposes your network** to anyone who can reach its remote port. Keep `--reverse-bind 127.0.0.1`, set `GatewayPorts clientspecified` on the SSH server, and pair it with `--reverse-block-private`.
- **MITM decrypts traffic.** Off by default; use only on authorized traffic and protect your CA key.

## Part of the RustyConduit family

- Want **visual multi-hop SSH jump chains**, 3-node `-L` / `-R` port-forward schematics, and **zero `~/.ssh` dependence**? Use the **[RustyConduit Desktop App](https://github.com/RustyConduit/rusty-conduit-gui)**.
- Need rule-based routing across direct, SSH, and corporate upstreams with failover? Put **[rusty-conduit-switch](https://github.com/RustyConduit/rusty-conduit-switch)** in front of `rusty-conduit-ssh`.
- Looking for full Docker Compose stacks and HAProxy scale-out labs? Start at **[rusty-conduit-series](https://github.com/RustyConduit/rusty-conduit-series)**.

## Documentation

| Guide | What's inside |
| :--- | :--- |
| **[Basic User Guide](docs/USER-GUIDE-BASIC.md)** | Installing, connecting browsers & CLIs, SSH login basics, everyday flags, blocklists, and reverse proxies |
| **[Advanced User Guide](docs/USER-GUIDE-ADVANCED.md)** | Complete CLI / env / TOML reference, unattended password logins, reconnect & keepalive tuning, DNS behavior, MITM, reverse proxy details, and security checklist |
| **[MITM CA Guide](docs/MITM-CA-GUIDE.md)** | Generating a PEM or PKCS#12 CA with `openssl` and trusting it on Linux, macOS, Windows, and Firefox |
| **[Performance, Footprint & Sizing](docs/PERFORMANCE-AND-SIZING.md)** | Measured CPU/RAM footprint of proxy + `ssh`, `ulimit -n` and `somaxconn` limits, and sizing |
| **[Docker Guide](docs/DOCKER-GUIDE.md)** | Images, mounting SSH keys & password files, Compose recipes, reverse proxy, MITM, and health checks |

## License

BSD-3-Clause — see [LICENSE](LICENSE).
