# GOAL — Refresh dependencies, shared workflows, and the Docker build base

## Goal
- Goal ID: 20261224-dependency-refresh
- Outcome: rusty-conduit-ssh uses engine v0.8.1, current stable dependencies, the engine's current shared workflows, and a current Docker build image, with unchanged behaviour.
- Done when: the Full verification command exits 0, and pull request CI is green, including the Linux release build in the Ubuntu 22.04 container on amd64 and arm64, without Node.js 20 warnings.
- Goal status: executing
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0002

## Execution
- Execution mode: delegated
- Planner tier: Claude Opus 5.6 (plans, reviews, accepts for the user)
- Executor tier: claude --model opus --effort medium via the herdr-subagent skill
- Full verification: cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked && python3 scripts/check-pure-rust-crypto.py && rustup target add x86_64-pc-windows-gnu && cargo check --locked --target x86_64-pc-windows-gnu && docker build -q -t rusty-conduit-ssh:goal-check . && docker run --rm rusty-conduit-ssh:goal-check --version

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261224-dependency-refresh
- Baseline commit: be3d02172ebcf1852e9062cf43c1eea88adee729
- Starting upstream at start: origin/main@be3d02172ebcf1852e9062cf43c1eea88adee729
- Work upstream at start: none

## Phases
- [done] phase-0001 — Move to engine v0.8.1 and current dependencies
- [done] phase-0002 — Pin the new shared workflows and update the Docker build image

## Handoff
- Current position: phase-0002 done
- Next role: planner
- Next action: review phase-0002 and continue
- Last verified evidence: phase-0002 Verify block exited 0 (image runs, actionlint clean)
- Blockers: none

## Review
- Reviewed by: none
- Verification result: none
- Diff reviewed: none
- Findings: none

## Log
- created ledger with 2 phases; replaces the completed ledger 20261130-docker-cache-and-glibc-floor (kept in Git history)
- user approved Gates A to C on 2026-12-24: everything upgraded to current versions (LTS where one exists), goal branch, pull request, merge by the planner once CI and Gate D pass. No release tag
- phase-0001 done: engine v0.8.1, windows-sys 0.101 and refreshed Cargo.lock; Verify passed
- planner verified phase-0001: diff read, fmt, clippy, tests, and the crypto check rerun; delegated phase-0002
- phase-0002 done: shared workflows pinned to engine 9aa1a7d, builder on rust:1-trixie; Verify passed
