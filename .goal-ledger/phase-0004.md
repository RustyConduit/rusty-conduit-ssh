# phase-0004 — Update DOX contracts and run full verification

- Status: done
- Owner: executor
- Depends on: phase-0001, phase-0002, phase-0003
- Goal: Refresh `DOX.md` to reflect phases 1–3 accurately and run the full `rusty-conduit-ssh` CI verification suite.
- Done when: `DOX.md` reflects the hardened macOS watchdog, nonce-authenticated bounded `LoginWatch`, tightened `askpass`, `--ssh-socks-bind` notice + settle grace, and bounded config/secret reads, and every command in `## Verify` exits 0.
- Pattern to follow: `DOX.md` Feature Map entries (`SSH tunnel supervisor`, `Password login without a terminal`, `Parent-death guard`, `Configuration`).

## Context
- `DOX.md` requires a closeout doc pass whenever contracts, constraints, or feature behavior change.
- Do NOT modify `.rs` files, `Cargo.toml`, or `.github/` here; do NOT bump versions or tag a release.

## Scope
- In: `DOX.md`
- Out: `src/`, `tests/`, `Cargo.toml`, `Cargo.lock`, `.github/`

## Sub-tasks
1. [done] Review `git diff` from phases 1–3 against `DOX.md` and update the affected Feature Map / Project Contracts bullets (`Parent-death guard`, `Password login without a terminal`, `SSH tunnel supervisor`, `Configuration`) so no doc contradicts the hardened behavior — done when: every changed behavior from phases 1–3 is accurately reflected in `DOX.md`.
2. [done] Run the full `DOX.md` verification suite from the project root and record exact results in `## Evidence` — done when: every command in `## Verify` exits 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- Any command in `## Verify` fails due to a code regression from phases 1–3 → stop, set Status: needs-human — reason: paste the failing command and error output (do NOT edit `.rs` files).

## Log
- (append-only, one line per event)
- sub-task 1: `DOX.md` updated: two new Project Contracts (limits for config and secret files, untrusted `ssh` stderr) and the entries Configuration, SSH tunnel supervisor, Password login, Parent-death guard and HTTPS MITM (file list only)
- sub-task 2: ran every command in `## Verify`; afterwards only the wording of the `--bind` notice in `DOX.md` was corrected, which no build or test reads

## Evidence
- (append-only: command → observed result)
- `git diff 6b567df HEAD -- src Cargo.toml` read in full against `DOX.md`; each new statement checked in the code: limits (src/config.rs:40,42,635; src/askpass.rs:17,99; engine v0.9.0 `src/mitm/mod.rs:126` uses plain `fs::read_to_string`), notices (`Config::notices`), settle times and line cap (src/ssh.rs constants), nonce (`new_nonce`, `LoginWatch::start`), watchdog PID checks (src/parent_death.rs)
- `cargo fmt --check` → exit 0; `cargo clippy --all-targets --locked -- -D warnings` → exit 0; `cargo test --locked` → exit 0, 229 passed, 0 failed (153 unit + 76 integration in 12 test files); `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked` → exit 0; `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK, exit 0
