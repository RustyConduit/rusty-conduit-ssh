# GOAL — SSH CLI Zero-UX-Impact Security Hardening

## Goal
- Goal ID: 20270101-ssh-zero-ux-security
- Outcome: Patch all verified zero-UX-impact security vulnerabilities and hardening gaps in `rusty-conduit-ssh` (F-19, F-20, F-18, F-28, F-30) with regression tests and updated DOX contracts.
- Done when: All 4 phases pass their checks, `DOX.md` matches the updated behavior, and the full CI verification suite (`cargo fmt --check`, `clippy`, `test`, `rustdoc`, and `check-pure-rust-crypto.py`) exits 0.
- Goal status: executing
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0002

## Execution
- Execution mode: delegated
- Planner tier: Antigravity (Gemini Neon High)
- Executor tier: herdr-subagent claude (opus, effort=high)
- Full verification: cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked && python3 scripts/check-pure-rust-crypto.py

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20270101-ssh-zero-ux-security
- Baseline commit: 6b567df06dbc081db2debf629d97f93b0280e2e0
- Starting upstream at start: origin/main@6b567df06dbc081db2debf629d97f93b0280e2e0
- Work upstream at start: none

## Phases
- [done] phase-0001 — Fix macOS parent_death watchdog PID 1 hazard, PID-reuse race, and EINTR handling (F-19)
- [done] phase-0002 — Harden askpass prompt matching, LoginWatch stderr nonce/bounds, and secret zeroization (F-20, F-28, F-30)
- [needs-human — reason: sub-task 3 bounds `Config::resolve_passphrase`, but only unit tests call it: the binary reads `--mitm-ca-passphrase-file` with the engine's unbounded `MitmOptions::resolve_passphrase` (engine v0.9.0 `src/mitm/mod.rs:120`, reached from `src/lib.rs:239` and `src/lib.rs:477`), so a 1 MiB file is still accepted and a FIFO still hangs `validate`. May this phase also change `src/lib.rs`, so that both places use the bounded reader and hand the engine the passphrase inline, or should it be fixed in the engine, or left as it is?] phase-0003 — Harden ssh -D non-loopback notice, readiness settle, and bounded config/passphrase reads (F-18, F-28, F-30)
- [todo] phase-0004 — Update DOX contracts and run full verification

## Handoff
- Current position: phase-0003 needs-human
- Next role: planner
- Next action: resolve phase-0003 blocker
- Last verified evidence: planner verified phase-0002 diff (63597e8, +2 lines Cargo.lock) and re-ran verify suite (39 unit + 8 ssh_password_file tests, PURE_RUST_CRYPTO_OK)
- Blockers: sub-task 3 bounds `Config::resolve_passphrase`, but only unit tests call it: the binary reads `--mitm-ca-passphrase-file` with the engine's unbounded `MitmOptions::resolve_passphrase` (engine v0.9.0 `src/mitm/mod.rs:120`, reached from `src/lib.rs:239` and `src/lib.rs:477`), so a 1 MiB file is still accepted and a FIFO still hangs `validate`. May this phase also change `src/lib.rs`, so that both places use the bounded reader and hand the engine the passphrase inline, or should it be fixed in the engine, or left as it is?

## Review
- Reviewed by: none
- Verification result: none
- Diff reviewed: none
- Findings: none

## Log
- created ledger with 4 phases
- user approved Gates A-C; created isolated branch goal/20270101-ssh-zero-ux-security from main@6b567df06dbc081db2debf629d97f93b0280e2e0
- began execution; delegated phase-0001 to herdr-subagent claude (opus, effort=high)
- phase-0001 done: macOS watchdog and `request_terminate` PID guards, `EINTR` retry, 5 new unit tests
- planner accepted phase-0001 and delegated phase-0002 to herdr-subagent claude (opus, effort=high)
- phase-0002 done: per-attempt askpass nonce, 64 KiB caps on stderr lines and password files, stricter prompt matching, zeroized passwords
- planner accepted phase-0002 and delegated phase-0003 to herdr-subagent claude (opus, effort=high)
- phase-0003 needs-human: sub-tasks 1-2 done; the passphrase file limit of sub-task 3 does not reach the binary without a change outside the scope
