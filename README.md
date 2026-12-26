# rusty-conduit-ssh

**A single-binary HTTP/HTTPS and SOCKS4/4a/5 forward proxy that sends all upstream traffic and DNS through an auto-reconnecting `ssh -NT4D` tunnel, with optional pure-Rust HTTPS MITM inspection.**

[![Release](https://img.shields.io/github/v/release/RustyConduit/rusty-conduit-ssh)](https://github.com/RustyConduit/rusty-conduit-ssh/releases)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)
[![Website](https://img.shields.io/badge/website-rustyconduit.lazyway.io-2563eb)](https://rustyconduit.lazyway.io/)

> [!IMPORTANT]
> **For development, testing, labs, and homelabs.** These tools are well tested and built
> with care, but nothing here is promised to be production-ready, and the proxies have **no
> inbound authentication**. Keep them on loopback or a private network you control.

---

## Why rusty-conduit-ssh?

- **Your real `ssh`, unchanged:** It runs the system OpenSSH client, so `~/.ssh/config`, `ssh-agent`, `ProxyJump`, FIDO2 keys, and interactive password or 2FA prompts all keep working. For servers that only accept a password, `--ssh-password-file` logs in unattended; see [Password login without a terminal](docs/USER-GUIDE-ADVANCED.md#password-login-without-a-terminal).
- **Blocklists:** Block ads, trackers, and malware on the forward proxy with lists you download (`--block-list <PATH>`): plain domain lists, hosts files, or AdGuard DNS filters. Changed files apply without a restart; see [the basic guide](docs/USER-GUIDE-BASIC.md#block-ads-trackers-and-malware-with-blocklists).
- **Auto-reconnect:** A supervisor restarts `ssh` with exponential backoff whenever the tunnel drops, and keepalives detect dead links. A request that arrives while the tunnel is reconnecting waits for it, up to the 10-second connect timeout, instead of failing at once.
- **No orphaned `ssh`:** If the proxy is killed (`kill -9`, a crash, the out-of-memory killer), `ssh` is stopped too, so it can't keep holding the `-R` ports. Linux uses a parent-death signal, Windows a Job Object, and macOS a small watchdog process; see the [Advanced User Guide](docs/USER-GUIDE-ADVANCED.md#4-reconnect-and-keepalive-tuning) for the macOS `pkill -9` caveat.
- **Every protocol on your side:** Plain HTTP forwarding, HTTPS `CONNECT`, SOCKS4, SOCKS4a, and SOCKS5, on separate ports (`3128` / `1080`) or **auto-multiplexed on one port**.
- **No local DNS lookups for proxied hosts:** Hostnames are handed to the tunnel as names and resolved on the SSH target.
- **Optional reverse proxy (`ssh -R`):** The same process and SSH connection can also expose an HTTP/HTTPS and SOCKS proxy on the SSH target, so clients there egress through your machine.
- **Opt-in HTTPS MITM:** Off by default and never auto-generates a CA. Bring a PEM or PKCS#12 CA to inspect HTTP/1.1 and HTTP/2 traffic. TLS is pure Rust (`rustls` + `ring`), with no OpenSSL. Upstream certificates are verified strictly by default; for lab or self-signed origins, `--mitm-insecure-host <RULE>` (TOML `[mitm] insecure_hosts`) skips verification only for matching hosts, IPs, or CIDRs, and `--mitm-insecure` (TOML `[mitm] insecure = true`) blindly trusts every upstream — **unsafe**, and logged as a startup warning. `--mitm-bypass-host <RULE>` (TOML `[mitm] bypass_hosts`) keeps matching sites, such as certificate-pinned or banking hosts, as opaque tunnels that are never intercepted.
- **Your own error pages:** Swap the built-in HTML for proxy-generated errors (`400`, `403`, `502`, `504`, …) on the forward and reverse proxies with `--error-page <PATH>` (`RUSTY_CONDUIT_SSH_ERROR_PAGE`, TOML `error_page`), using the `{{status}}`, `{{reason}}`, `{{message}}`, and `{{target}}` placeholders (HTML-escaped). Responses from upstream origins are never altered.
- **Survives long silent connections:** No idle timeout on established connections, plus TCP keepalive on forward and reverse sockets (default `60s` idle, then `10s` × `5` probes), so NAT, firewalls, and VPNs don't drop agents waiting on slow responses.
- **Built for operators:** `CLI > env > TOML` configuration, six log levels, `text` (logfmt) or `json` (NDJSON) access logs, graceful shutdown, and connection and certificate-cache caps.

---

## Quick Start

### 1. Install

Download a prebuilt binary from **[Releases](https://github.com/RustyConduit/rusty-conduit-ssh/releases)**, run with Docker (includes `openssh-client` and `ca-certificates` on Ubuntu 26.04 LTS), or build from source with Rust (requires an OpenSSH `ssh` client at runtime):

```sh
# Docker (multi-arch: linux/amd64, linux/arm64); see the Docker Guide for the ssh/ directory
docker run --rm \
  -p 127.0.0.1:3128:3128 \
  -p 127.0.0.1:1080:1080 \
  -v "$PWD/ssh:/ssh:ro" \
  ghcr.io/rustyconduit/rusty-conduit-ssh:2 my-bastion -F /ssh/config

# Or build from source
cargo install --path .
```

### 2. Run

```sh
# Any destination ssh accepts: a ~/.ssh/config alias, host, or user@host
rusty-conduit-ssh my-bastion
```

The defaults are `127.0.0.1:3128` (HTTP/HTTPS) and `127.0.0.1:1080` (SOCKS4/4a/5), with MITM off. Listeners open once the tunnel is ready. Authentication must finish within `--ssh-startup-timeout` (default `30s`).

### 3. Test

```sh
curl -x http://127.0.0.1:3128 http://example.com/              # Plain HTTP
curl -x http://127.0.0.1:3128 https://example.com/             # Opaque HTTPS CONNECT
curl --socks5-hostname 127.0.0.1:1080 https://example.com/     # SOCKS5 (remote DNS)
curl --socks4a 127.0.0.1:1080 http://example.com/              # SOCKS4a (remote DNS)
```

> Use `--socks5-hostname` or `socks5h://`, not `--socks5`. With plain `--socks5`, `curl` resolves the name locally before the proxy ever sees it.

### Common variations

```sh
# One port for HTTP, HTTPS, and SOCKS
rusty-conduit-ssh my-bastion --http-port 8888 --socks-port 8888

# Common ssh options have their own flags
rusty-conduit-ssh user@host -p 2222 -i ~/.ssh/id_ed25519 -J jump.example.com

# Anything else goes to ssh verbatim after --
rusty-conduit-ssh my-bastion -- -v -C -o BatchMode=yes

# Log in with a password and no terminal (prefer a key where you can)
rusty-conduit-ssh user@host --ssh-password-file ~/.ssh/host.pass

# The same through a jump host that also needs a password
rusty-conduit-ssh user@host -J me@jump.example.com --ssh-password-file ~/.ssh/host.pass \
  --ssh-jump-password-file me@jump.example.com="$HOME/.ssh/jump.pass"

# Also let clients on the SSH target egress through this machine, on one remote port
rusty-conduit-ssh my-bastion --reverse-http-port 8888 --reverse-socks-port 8888

# Reverse proxy only, with no local forward listeners
rusty-conduit-ssh my-bastion --http-port 0 --socks-port 0 --reverse-http-port 8888

# Reverse proxy with a blocklist so remote clients cannot reach your loopback or LAN
rusty-conduit-ssh my-bastion --reverse-http-port 8888 --reverse-socks-port 8888 \
  --reverse-block 127.0.0.0/8,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16

# Check a configuration without starting ssh
rusty-conduit-ssh validate myhost --config proxy.toml
```

On the SSH target, use the reverse proxy like any other:

```sh
curl -x http://127.0.0.1:8888 https://example.com/
curl --socks5-hostname 127.0.0.1:8888 https://example.com/
```

---

## Architecture

```text
 clients                     rusty-conduit-ssh                     SSH target
┌────────┐   HTTP/HTTPS   ┌─────────────────────┐
│ curl   │ ─────────────► │ listeners + mux     │
│ browser│   SOCKS4/4a/5  │ HTTP / SOCKS / MITM │
│ tools  │ ─────────────► │         │           │
└────────┘                │         ▼           │   SSH    ┌─────────┐
                          │  SOCKS5 dialer ───► ssh -D ──► │  sshd   │ ─► internet
                          │  (hostnames as-is)  │          │ (DNS)   │
                          │  ssh supervisor     │          └─────────┘
                          └─────────────────────┘
```

- The **supervisor** runs `ssh -N -T -4 -D <local-port>`, confirms the SOCKS listener answers, and restarts `ssh` when it exits.
- The **listeners** accept client connections. When both ports match, the first byte of each connection selects the protocol.
- The **dialer** opens every upstream connection through the `ssh -D` listener and passes hostnames unresolved.
- The optional **reverse proxy** listens on an ephemeral local loopback port, is published on the SSH target with `ssh -R`, and dials directly from your machine. It never uses the `ssh -D` path, so traffic cannot loop.
- **Nothing is cached** except MITM leaf certificates, which are bounded by a TTL and an entry cap.

---

## Security notes

- There is **no proxy authentication**. Keep the default loopback bind, or restrict access with a firewall if you use `--bind` with another address.
- The **reverse proxy** lets anyone who can reach its remote port connect to whatever your machine can reach, **including services on your loopback interface and LAN**. Keep the default `--reverse-bind 127.0.0.1`, and enable it only on SSH targets whose local users you trust. The SSH server has the final say on the bind address: with `GatewayPorts yes` in its `sshd_config`, it listens on **all interfaces even when you request `127.0.0.1`**. Use `GatewayPorts clientspecified` on those targets. See the [Advanced User Guide](docs/USER-GUIDE-ADVANCED.md#security) for details.
- Your machine still resolves the **SSH target's own hostname**, because `ssh` must reach it before the tunnel exists.
- MITM decrypts traffic. Only use it on systems and traffic you are authorized to inspect, and protect the CA private key.

---

## Documentation

| Guide | What's inside |
| :--- | :--- |
| **[Basic User Guide](docs/USER-GUIDE-BASIC.md)** | Installing, connecting browsers and CLI tools, SSH login basics, everyday options, and sharing your connection with the SSH target |
| **[Advanced User Guide](docs/USER-GUIDE-ADVANCED.md)** | Full CLI/env/TOML reference, SSH launch details, reconnect and keepalive tuning, DNS behavior, HTTPS MITM, the reverse proxy, logging, custom error pages, and a security checklist |
| **[MITM CA Guide](docs/MITM-CA-GUIDE.md)** | Generating your own PEM or PKCS#12 CA with `openssl` and trusting it on Linux, macOS, Windows, and Firefox |
| **[Performance, Footprint & Sizing](docs/PERFORMANCE-AND-SIZING.md)** | Measured CPU/RAM footprint of the proxy and its `ssh` process, `ulimit -n` and `somaxconn` limits, sizing, and resource caps |
| **[Docker Guide](docs/DOCKER-GUIDE.md)** | Images, giving the container its SSH files, `docker run` and Compose examples, the reverse proxy, MITM, limits, and health checks |

---

## License

BSD-3-Clause. See [LICENSE](LICENSE).
