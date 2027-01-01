# GOAL — SSH CLI Zero-UX-Impact Security Hardening

## Goal
- Goal ID: 20270101-ssh-zero-ux-security
- Outcome: Patch all verified zero-UX-impact security vulnerabilities and hardening gaps in `rusty-conduit-ssh` (F-19, F-20, F-18, F-28, F-30) with regression tests and updated DOX contracts.
- Done when: All 4 phases pass their checks, `DOX.md` matches the updated behavior, and the full CI verification suite (`cargo fmt --check`, `clippy`, `test`, `rustdoc`, and `check-pure-rust-crypto.py`) exits 0.
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0004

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
- [done] phase-0003 — Harden ssh -D non-loopback notice, readiness settle, and bounded config/passphrase reads (F-18, F-28, F-30)
- [done] phase-0004 — Update DOX contracts and run full verification

## Handoff
- Current position: completed
- Next role: planner
- Next action: none
- Last verified evidence: Gate D full CI suite passed (fmt, clippy, 229 tests = 153 unit + 76 integration, rustdoc -D warnings, PURE_RUST_CRYPTO_OK)
- Blockers: none

## Review
- Reviewed by: Antigravity (Gemini Neon High, planner)
- Verification result: PASS — all 5 CI checks exit 0 (229 tests, rustdoc -D warnings, PURE_RUST_CRYPTO_OK)
- Diff reviewed: 6b567df06dbc081db2debf629d97f93b0280e2e0..HEAD (all 15 changed files reviewed; zero scope drift)
- Findings: none (note: docs/USER-GUIDE-ADVANCED.md can mention the 4 MiB/64 KiB regular-file limits and --ssh-socks-bind notice on the next release docs pass)

## Log
- created ledger with 4 phases
- user approved Gates A-C; created isolated branch goal/20270101-ssh-zero-ux-security from main@6b567df06dbc081db2debf629d97f93b0280e2e0
- began execution; delegated phase-0001 to herdr-subagent claude (opus, effort=high)
- phase-0001 done: macOS watchdog and `request_terminate` PID guards, `EINTR` retry, 5 new unit tests
- planner accepted phase-0001 and delegated phase-0002 to herdr-subagent claude (opus, effort=high)
- phase-0002 done: per-attempt askpass nonce, 64 KiB caps on stderr lines and password files, stricter prompt matching, zeroized passwords
- planner accepted phase-0002 and delegated phase-0003 to herdr-subagent claude (opus, effort=high)
- phase-0003 needs-human: sub-tasks 1-2 done; the passphrase file limit of sub-task 3 does not reach the binary without a change outside the scope
- planner resolved phase-0003 escalation (Option A: added `src/lib.rs` to Scope: In; unconditional non-loopback `--ssh-socks-bind` notice) and steered open `sub-ssh-p3` session
- phase-0003 done: notice for every non-loopback `--ssh-socks-bind`, 150 ms `ssh -D` settle, `--config` (4 MiB) and `--mitm-ca-passphrase-file` (64 KiB) limited to regular files
- planner accepted phase-0003 and delegated phase-0004 to herdr-subagent claude (opus, effort=high)
- phase-0004 done: `DOX.md` matches the hardening of phases 1-3; full verification suite exits 0
- Gate D planner review passed clean; transitioned to awaiting-acceptance
- user accepted finished goal; keeping commits and recording final goal-ledger(complete) commit
