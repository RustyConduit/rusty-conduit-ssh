# phase-0001 — Fix macOS parent_death watchdog PID 1 hazard, PID-reuse race, and EINTR handling (F-19)

- Status: done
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
1. [done] In `src/parent_death.rs` macOS `imp::start_watchdog` (`:115-126`), capture `let ssh = libc::getpid();` *before* `libc::fork()`, guard `if ssh <= 1 || expected_parent <= 1 { return Ok(()); }` (or `_exit(0)` in watchdog), and pass `ssh` into `watchdog(expected_parent, ssh, fd_limit)` instead of calling `getppid()` inside `watchdog` — done when: `watchdog` never derives `ssh` from `getppid()` and refuses `ssh <= 1` or `parent <= 1`.
2. [done] In `src/parent_death.rs` macOS `imp::watchdog` (`:129-165`), immediately *after* `watch_exit(kq, ssh)` succeeds, verify `if libc::getppid() != ssh { libc::_exit(0); }` so a PID reused during the `3..fd_limit` close loop can never be signaled — done when: `getppid() == ssh` is checked after `EVFILT_PROC` registration for `ssh`.
3. [done] In `src/parent_death.rs` macOS `imp::stop` (`:194-205`), retry `kevent` on `EINTR` using remaining monotonic time (`libc::clock_gettime(libc::CLOCK_MONOTONIC, ...)`) until either `ssh` exits or the full `GRACE_SECS` elapses before calling `libc::kill(ssh, libc::SIGKILL)` — done when: `wait_exit` distinguishes `EINTR` from timeout and does not skip the grace period on `EINTR`.
4. [done] In `src/ssh.rs::request_terminate` (`:920-926`), add a defensive `if pid <= 0 { return false; }` guard before `libc::kill(pid, libc::SIGTERM)` — done when: `request_terminate` cannot pass `0` or `-1` to `libc::kill`.
5. [done] Run `tests/parent_death.rs` and phase verification — done when: every command in `## Verify` exits 0.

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
- sub-task 1: `start_watchdog` captures `ssh = getpid()` before `fork()`, returns early when `ssh <= 1` or `expected_parent <= 1`, and passes `ssh` into `watchdog`
- sub-task 2: `watchdog` exits without signalling when `getppid() != ssh`, checked right after `watch_exit(kq, ssh)` succeeds
- sub-task 3: `wait_exit` returns `Exited`/`Interrupted`/`Ended`; `stop` retries on `EINTR` for the time left to a `CLOCK_MONOTONIC` deadline before `SIGKILL`; added 5 macOS unit tests in `src/parent_death.rs`
- sub-task 4: `request_terminate` returns `false` for `pid <= 0` before `libc::kill`
- sub-task 5: ran `## Verify` and the rest of the DOX pre-commit checks; DOX pass: `DOX.md` is out of scope and its parent-death entry still matches the behavior, so it is unchanged

## Evidence
- (append-only: command → observed result)
- `cargo check --locked` → Finished, no warnings; `grep -n getppid src/parent_death.rs` → `watchdog` no longer calls it to find `ssh`
- `cargo check --locked` → Finished, no warnings; `grep -n` → `watch_exit(kq, ssh)` at src/parent_death.rs:155, `getppid() != ssh` at :160
- `cargo test --locked --lib -- parent_death::` → 5 passed; 0 failed. Undoing each fix in turn made its tests fail: `getppid() != ssh` check → 1 failed, `EINTR` retry → 2 failed, PID <= 1 guard → 1 failed (file restored afterwards)
- `cargo check --locked` → Finished, no warnings; `git diff src/ssh.rs` → only the guard was added. No unit test: `Child::id` cannot be made to return 0
- `cargo fmt --check` → exit 0; `cargo clippy --all-targets --locked -- -D warnings` → exit 0; `cargo test --locked --test parent_death` → 1 passed; `cargo test --locked -- ssh::` → 28 passed; `cargo test --locked -- parent_death:: ssh::` → 33 passed; `cargo test --locked` → all targets ok, 0 failed; `cargo doc --no-deps --locked` with `-D warnings` → exit 0; `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK
