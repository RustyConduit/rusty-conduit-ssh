# GOAL — Blocklist files in rusty-conduit-ssh

## Goal
- Goal ID: 20261225-blocklist-files
- Outcome: `rusty-conduit-ssh <host> --block-list <file>` (or TOML `block_lists`) blocks the hosts on downloaded blocklists on the forward proxy, follows file changes without a restart, and is documented.
- Done when: Full verification exits 0; and the real binary, started with a downloaded HaGeZi list, answers 403 for a listed host and its subdomain and passes an exception and an unlisted host (through a local test SSH server)
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0002

## Execution
- Execution mode: delegated
- Planner tier: Claude Opus 5.6 (Claude Code, primary session)
- Executor tier: claude --model opus --effort medium via the herdr-subagent skill
- Full verification: cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked && python3 scripts/check-pure-rust-crypto.py

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261225-blocklist-files
- Baseline commit: 49a2fe1419331e7e99f8d4aee5bda04825f6a59d
- Starting upstream at start: origin/main@49a2fe1419331e7e99f8d4aee5bda04825f6a59d
- Work upstream at start: none

## Phases
- [done] phase-0001 — Read and enforce blocklist files
- [done] phase-0002 — User guides, Docker guide and DOX

## Handoff
- Current position: completed
- Next role: planner
- Next action: none
- Last verified evidence: Full verification exits 0 (193 tests); the real binary with HaGeZi Pro through a local test sshd answers 403 for a listed host and its subdomain over HTTP and CONNECT, refuses it over SOCKS, and passes an exception and an unlisted host
- Blockers: none

## Review
- Reviewed by: planner (Claude Opus 5.6)
- Verification result: Full verification exits 0 (193 tests); the real binary with HaGeZi Pro through a local test sshd answers 403 for a listed host and its subdomain over HTTP and CONNECT, refuses it over SOCKS, and passes an exception and an unlisted host
- Diff reviewed: 49a2fe1..7ae2b78, read phase by phase in full
- Findings: none

## Log
- created ledger with 2 phases
- approved by the user, with one session per repository at the same time, `--allow` next to a list as exceptions with a notice, and one squashed commit on acceptance
- delegated phase-0001
- phase-0001 done: blocklist files read, enforced and refreshed on the forward proxy
- planner: reviewed phase-0001 (diff read in full, Verify rerun: all pass); delegated phase-0002
- phase-0002 escalated: Context and the engine differ on subdomains of hosts-file entries
- planner: answered the escalation in phase-0002; delegated phase-0002
- phase-0002 done: user guides, Docker guide, sizing guide, README and DOX cover blocklists
- planner: Gate D passed
- user accepted the goal on 2026-12-25 and chose one squashed commit; goal completed
