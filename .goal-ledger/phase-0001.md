# phase-0001 — Move to engine v0.8.1 and current dependencies

- Status: ongoing
- Owner: executor
- Depends on: none
- Goal: Every dependency is at its newest stable version on engine v0.8.1.
- Done when: the Verify block exits 0
- Pattern to follow: the previous engine bump: `git log --oneline -S'tag = "v0.8.0"' -- Cargo.toml`

## Context
Engine v0.8.1 only refreshes dependencies; it has no API change. rustls 0.23.48 and later mark `rustls::crypto::ring::default_provider` as deprecated,
because ring has no post-quantum key exchange. This project keeps ring on purpose (pure-Rust crypto; aws-lc is banned).
The version of rusty-conduit-ssh itself does not change here.

## Scope
- In: Cargo.toml, Cargo.lock, DOX.md, src/, tests/ (only what an update forces)
- Out: .github/, Dockerfile, docs/, README.md, the `version` field in Cargo.toml

## Sub-tasks
1. [ongoing] Pin rusty-conduit-engine to v0.8.1 in every entry of Cargo.toml and in the DOX.md line that names the pin — done when: `git grep -n 'v0\.8\.0' -- Cargo.toml DOX.md` finds nothing
2. [todo] Set windows-sys to 0.101 and fix src/parent_death.rs if its API changed, then run `cargo update` — done when: `cargo update --dry-run --verbose` lists only crates that another dependency holds back
3. [todo] Where this repo's own code or tests call `rustls::crypto::ring::default_provider`, put `#[allow(deprecated)]` on the smallest item, with the comment "`ring` is kept on purpose (pure-Rust crypto, no aws-lc)" — done when: clippy passes with -D warnings

## Verify
```sh
cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked && python3 scripts/check-pure-rust-crypto.py && rustup target add x86_64-pc-windows-gnu && cargo check --locked --target x86_64-pc-windows-gnu
```

## Escalate when
- a test needs its expected value changed → stop, set Status: needs-human — reason: the test, old and new value
- check-pure-rust-crypto.py reports a banned crate → stop, set Status: needs-human — reason: the crate and what pulls it in
- a library's changelog between the old and new version changes behaviour this repo relies on → stop, set Status: needs-human — reason: the entry and the file it touches

## Log
- (append-only, one line per event)

## Evidence
- (append-only: command → observed result)
