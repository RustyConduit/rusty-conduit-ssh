# phase-0001 — Fix macOS parent_death watchdog PID 1 hazard, PID-reuse race, and EINTR handling (F-19)

- Status: ongoing
- Owner: executor
- Depends on: none
- Goal: Eliminate the macOS `parent_death.rs` root `kill(1)` hazard, PID-reuse race across the fd-close loop, and `EINTR` immediate `SIGKILL`, and guard `pid > 0` in `src/ssh.rs::request_terminate`.
- Done when: `cargo test --locked --test parent_death` and `cargo test --locked -- parent_death:: ssh::` pass with zero clippy/fmt warnings and new verification checks for the macOS watchdog invariants.
- Pattern to follow: `src/parent_death.rs:58-86` (Linux post-`prctl` `getppid() != expected_parent` race check) and `src/parent_death.rs:103-205` (macOS `imp`).

## Context
- In `src/parent_death.rs:132`, the macOS grandchild calls `let ssh = libc::getppid();` *after* `fork()`. If the intermediate child exits before `getppid()`, the grandchild is reparented to PID 1 (`launchd`), so under root `stop(kq, 1)` calls `kill(1, SIGTERM/SIGKILL)`.
- Between `getppid()` (`:132`) and `watch_exit(kq, ssh)` (`:149`), the grandchild runs `for fd in 3..fd_limit { libc::close(fd); }`, `setsid()`, `open("/dev/null")`, and `dup2()`. If `ssh` exits and its PID is reused during that window, `stop()` kills the unrelated process.
- In `stop()` (`:199-203`), `if wait_exit(kq, &grace) != Some(ssh)` immediately escalates to `SIGKILL` if `kevent` is interrupted by `EINTR` instead of retrying for the remaining grace duration.
- Everything inside `start_watchdog` / `watchdog` runs after `fork()` in a multithreaded process and MUST stay strictly async-signal-safe (raw `libc` syscalls only, zero Rust heap allocations).

## Scope
- In: `src/parent_death.rs`, `src/ssh.rs`, `tests/parent_death.rs`
- Out: `src/askpass.rs`, `src/config.rs`, `Cargo.toml`, `DOX.md`, `docs/`

## Sub-tasks
1. [todo] In `src/parent_death.rs` macOS `imp::start_watchdog` (`:115-126`), capture `let ssh = libc::getpid();` *before* `libc::fork()`, guard `if ssh <= 1 || expected_parent <= 1 { return Ok(()); }` (or `_exit(0)` in watchdog), and pass `ssh` into `watchdog(expected_parent, ssh, fd_limit)` instead of calling `getppid()` inside `watchdog` — done when: `watchdog` never derives `ssh` from `getppid()` and refuses `ssh <= 1` or `parent <= 1`.
2. [todo] In `src/parent_death.rs` macOS `imp::watchdog` (`:129-165`), immediately *after* `watch_exit(kq, ssh)` succeeds, verify `if libc::getppid() != ssh { libc::_exit(0); }` so a PID reused during the `3..fd_limit` close loop can never be signaled — done when: `getppid() == ssh` is checked after `EVFILT_PROC` registration for `ssh`.
3. [todo] In `src/parent_death.rs` macOS `imp::stop` (`:194-205`), retry `kevent` on `EINTR` using remaining monotonic time (`libc::clock_gettime(libc::CLOCK_MONOTONIC, ...)`) until either `ssh` exits or the full `GRACE_SECS` elapses before calling `libc::kill(ssh, libc::SIGKILL)` — done when: `wait_exit` distinguishes `EINTR` from timeout and does not skip the grace period on `EINTR`.
4. [todo] In `src/ssh.rs::request_terminate` (`:920-926`), add a defensive `if pid <= 0 { return false; }` guard before `libc::kill(pid, libc::SIGTERM)` — done when: `request_terminate` cannot pass `0` or `-1` to `libc::kill`.
5. [todo] Run `tests/parent_death.rs` and phase verification — done when: every command in `## Verify` exits 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked --test parent_death
cargo test --locked -- ssh::
```

## Escalate when
- `tests/parent_death.rs` fails or hangs on macOS after the watchdog change → stop, set Status: needs-human — reason: paste exact test failure and macOS errno/output.

## Log
- (append-only, one line per event)

## Evidence
- (append-only: command → observed result)
