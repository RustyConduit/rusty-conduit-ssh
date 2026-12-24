# GOAL — Refresh dependencies, shared workflows, and the Docker build base

## Goal
- Goal ID: 20261224-dependency-refresh
- Outcome: rusty-conduit-ssh uses engine v0.8.1, current stable dependencies, the engine's current shared workflows, and a current Docker build image, with unchanged behaviour.
- Done when: the Full verification command exits 0, and pull request CI is green, including the Linux release build in the Ubuntu 22.04 container on amd64 and arm64, without Node.js 20 warnings.
- Goal status: completed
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
- Current position: completed
- Next role: planner
- Next action: none
- Last verified evidence: fmt, clippy, 184 tests, crypto check, and the image rerun by the planner on 2026-12-24
- Blockers: none

## Review
- Reviewed by: planner (Claude Opus 5.6), 2026-12-24
- Verification result: fmt and clippy clean, 184 tests passed, PURE_RUST_CRYPTO_OK, the image builds and starts
- Diff reviewed: the whole range, read in full; Cargo.lock by package list
- Findings: none; Windows, Linux, and the container release build are proven by pull request CI

## Log
- created ledger with 2 phases; replaces the completed ledger 20261130-docker-cache-and-glibc-floor (kept in Git history)
- user approved Gates A to C on 2026-12-24: everything upgraded to current versions (LTS where one exists), goal branch, pull request, merge by the planner once CI and Gate D pass. No release tag
- phase-0001 done: engine v0.8.1, windows-sys 0.101 and refreshed Cargo.lock; Verify passed
- planner verified phase-0001: diff read, fmt, clippy, tests, and the crypto check rerun; delegated phase-0002
- phase-0002 done: shared workflows pinned to engine 9aa1a7d, builder on rust:1-trixie; Verify passed
- planner verified phase-0002 and Gate D passed
- accepted under the approval the user gave on 2026-12-24 (merge by the planner once CI and review pass); the squash merge happens only if pull request CI is green
