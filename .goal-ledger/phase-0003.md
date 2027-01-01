# phase-0003 — Harden ssh -D non-loopback notice, readiness settle, and bounded config/passphrase reads (F-18, F-28, F-30)

- Status: needs-human — reason: sub-task 3 bounds `Config::resolve_passphrase`, but only unit tests call it: the binary reads `--mitm-ca-passphrase-file` with the engine's unbounded `MitmOptions::resolve_passphrase` (engine v0.9.0 `src/mitm/mod.rs:120`, reached from `src/lib.rs:239` and `src/lib.rs:477`), so a 1 MiB file is still accepted and a FIFO still hangs `validate`. May this phase also change `src/lib.rs`, so that both places use the bounded reader and hand the engine the passphrase inline, or should it be fixed in the engine, or left as it is?
- Owner: executor
- Depends on: phase-0002
- Goal: Emit a `SECURITY NOTICE` for non-loopback `--ssh-socks-bind`, close the zero-settle `ssh -D` readiness race window, and bound `FileConfig::load` and `Config::resolve_passphrase` to regular files within size caps with passphrase zeroization.
- Done when: All new unit and integration tests for non-loopback `ssh_socks_bind` notice, non-zero `ssh -D` settle check, and bounded config/passphrase file reads pass under `cargo test --locked`.
- Pattern to follow: `src/config.rs:1244-1264` (`SECURITY NOTICE` for non-loopback `--bind`/`--reverse-bind`), `src/ssh.rs:766-789` (`REVERSE_READY_GRACE` settle select), and `src/askpass.rs` bounded regular-file reader from `phase-0002`.

## Context
- `Config::notices()` (`src/config.rs:1244-1290`) emits a `SECURITY NOTICE` for non-loopback `--bind` and `--reverse-bind`, but never warns when `--ssh-socks-bind` is non-loopback (which exposes an unauthenticated, unfiltered, unlogged OpenSSH `-D` SOCKS5 listener on the network).
- In `src/ssh.rs:766-789`, `pick_loopback_port()` drops the listener before spawning `ssh`, and when `reverse_forwards.is_empty()` `settle` is `Duration::ZERO`. If a local rogue SOCKS5 listener answers `wait_for_socks(addr)` while `ssh` is still authenticating/binding, `sleep(Duration::ZERO)` completes immediately and publishes `TunnelState::Ready(addr)` before `ssh` exits on `ExitOnForwardFailure=yes`. Using a short non-zero `SOCKS_READY_GRACE` (150 ms) in `run_attempt` gives `ExitOnForwardFailure=yes` a window to abort when a port collision occurs without noticeable UX delay, and keeps mock-`ssh` integration tests fast and green.
- `FileConfig::load` (`src/config.rs:636-643`) and `Config::resolve_passphrase` (`src/config.rs:1216-1234`) use unbounded `fs::read_to_string` without `is_file()` checks or zeroization of intermediate passphrase text.

## Scope
- In: `src/config.rs`, `src/ssh.rs`, `tests/validate_cmd.rs`, `tests/ssh_tunnel_proxy.rs`
- Out: `src/parent_death.rs`, `src/askpass.rs`, `Cargo.toml`, `DOX.md`, `docs/`

## Sub-tasks
1. [done] In `Config::notices()` (`src/config.rs:1244-1290`), emit a `SECURITY NOTICE` whenever `self.forward_enabled() && !self.ssh_socks_bind.is_loopback()`, warning that OpenSSH's `-D` SOCKS5 listener has no authentication and bypasses `rusty-conduit-ssh` filters and logs — done when: unit tests verify the notice appears for `0.0.0.0` (when forward is enabled), is absent for `127.0.0.1` / `::1`, and is absent when forward is disabled.
2. [done] In `src/ssh.rs:770-789`, replace `Duration::ZERO` with `const SOCKS_READY_GRACE: Duration = Duration::from_millis(150);` when `cfg.reverse_forwards.is_empty()` (keeping `REVERSE_READY_GRACE` = 1 s when reverse forwards are configured) and add a unit test verifying that if a rogue SOCKS5 server is already listening on `addr` and the `ssh` child exits within the settle window, `run_attempt` does NOT publish `TunnelState::Ready(addr)` — done when: the new test and `tests/ssh_tunnel_proxy.rs` pass cleanly.
3. [ongoing] Add a bounded regular-file reader (`is_file()` pre-open + post-open + `file.take(max + 1)`) in `src/config.rs` and apply it to `FileConfig::load` (4 MiB cap) and `Config::resolve_passphrase` (64 KiB cap, reading into `zeroize::Zeroizing` before returning the trimmed passphrase) — done when: unit tests verify oversized files, directories, and (on Unix) `/dev/zero` are rejected cleanly for both `--config` and `--mitm-ca-passphrase-file`.
4. [todo] Run phase verification — done when: every command in `## Verify` exits 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked -- config:: ssh::
cargo test --locked --test validate_cmd --test ssh_tunnel_proxy
```

## Escalate when
- Adding `SOCKS_READY_GRACE = 150ms` breaks a timing assumption in any existing test in `src/ssh.rs` or `tests/ssh_tunnel_proxy.rs` → stop, set Status: needs-human — reason: name the test and observed timing failure.

## Log
- (append-only, one line per event)
- sub-task 1: `Config::notices()` adds a `SECURITY NOTICE` for a non-loopback `--ssh-socks-bind` while the forward proxy is enabled
- sub-task 2: `run_attempt` waits `SOCKS_READY_GRACE` (150 ms) instead of zero after the `-D` probe when there are no reverse forwards
- sub-task 3: added `read_bounded` in `src/config.rs` and used it in `FileConfig::load` (4 MiB) and `Config::resolve_passphrase` (64 KiB), with unit tests and a `validate --config` binary test; left ongoing because the binary does not use the second one
- escalated: see `Status`; sub-task 4 not started as such, but the `## Verify` commands already pass on the partial work

## Evidence
- (append-only: command → observed result)
- `cargo test --locked --lib -- config::` → 75 passed (new: `ssh_socks_notice_only_for_non_loopback_bind_with_forward_proxy`)
- `cargo test --locked --lib -- rogue_socks` → passed in 15 of 15 runs; with `SOCKS_READY_GRACE` set to zero for a check it failed with `assertion failed: !was_ready`
- `cargo test --locked --lib -- ssh::` → 33 passed (new: `rogue_socks_server_on_the_port_is_never_ready`); `cargo test --locked --test ssh_tunnel_proxy` → 8 passed in each of 3 runs, no existing test changed
- `cargo test --locked --lib -- config::` → 77 passed (new: `config_file_must_be_regular_and_within_the_size_limit`, `passphrase_file_must_be_regular_and_within_the_size_limit`); `cargo test --locked --test validate_cmd` → 10 passed (new: `validate_rejects_a_config_that_is_not_a_small_regular_file`)
- `rusty-conduit-ssh --mitm-ca-p12 <missing> --mitm-ca-passphrase-file <file> validate example.test` → 1 MiB file: accepted, fails only on the missing CA file; directory: `failed to read passphrase file ...: Is a directory (os error 21)` (the engine's error, so the passphrase is read before the CA); FIFO: still blocked after 2 s, killed
- `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked -- config:: ssh::`, `cargo test --locked --test validate_cmd` and `--test ssh_tunnel_proxy` → all exit 0; all test targets (run in groups) → 0 failed; `cargo doc` with `-D warnings` → exit 0; `check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK
