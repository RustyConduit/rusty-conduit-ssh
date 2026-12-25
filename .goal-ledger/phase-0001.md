# phase-0001 — Read and enforce blocklist files

- Status: done
- Owner: executor
- Depends on: none
- Goal: `--block-list`, `RUSTY_CONDUIT_SSH_BLOCK_LIST` and TOML `block_lists` block listed hosts on the forward proxy.
- Done when: every command in Verify exits 0
- Pattern to follow: `src/config.rs:623` (how `block` is declared) and its merge at `src/config.rs:879`; tests like `tests/filter_proxy.rs:117`

## Context
- Engine v0.9.0 (public tag) adds `--block-list <PATH>` to `SharedConnectionFlags` as `block_list: Vec<PathBuf>`. Until this phase wires it, the flag is accepted and does nothing.
- Engine API, re-exported by nothing yet: `rusty_conduit_engine::cli_support::blocklists::{BlocklistFiles, check_files, REFRESH_INTERVAL}`, `rusty_conduit_engine::blocklist::{BlocklistError, BlocklistPolicy, MAX_LISTS}`, `RoutingInput::blocklists: Option<BlocklistPolicy>`, `HostFilter::from_lists_with_blocklists(allow, block)`. Read their doc comments in the checked-out tag under `~/.cargo/git/checkouts/`; do not edit that checkout.
- Decided: the TOML key is top-level `block_lists`, an array of file paths used exactly as written (no base folder, like `error_page`). CLI/env values replace the file's list, as `allow` and `block` do. The `Config` field is `block_lists: Vec<PathBuf>`.
- Decided: with at least one list, `allow` rules are exceptions to the lists and never an allowlist (`from_lists_with_blocklists`); the policy is `BlocklistPolicy::all(Arc::clone(files.lists())).with_exceptions(self.allow.clone())`.
- Decided: a missing or bad list file never stops the proxy (the engine logs it and retries), but `validate` without `--settings-only` fails on it. The tool never downloads a list.
- The engine never blocks a name without a dot, so `localhost` cannot be used as a listed name in tests. Listed names are refused before any DNS lookup, so names under `.invalid` are safe.
- Decided: only the forward proxy uses the lists. The reverse proxy keeps `--reverse-allow` / `--reverse-block` and never sees them.
- The forward filter is checked by the router on the requested name; no local DNS lookup may be added.

## Scope
- In: `Cargo.toml`, `Cargo.lock`, `src/config.rs`, `src/lib.rs`, `tests/cli_contract.rs`, `tests/filter_proxy.rs`, `tests/validate_cmd.rs`, `tests/common/mod.rs`, `DOX.md` (engine tag only)
- Out: `src/reverse.rs`, `src/ssh.rs`, `src/net.rs`, `README.md`, `docs/`, the package version, `.github/`, `Dockerfile`, other tests

## Sub-tasks
1. [done] In `Cargo.toml` change every `tag = "v0.8.2"` of `rusty-conduit-engine` to `v0.9.0`, run `cargo update -p rusty-conduit-engine`, and change `v0.8.2` to `v0.9.0` in `DOX.md` — done when: `grep -rn 'v0.8.2' Cargo.toml DOX.md` prints nothing and `git diff Cargo.lock` changes only packages the engine needs
2. [done] In `src/config.rs` add `block_lists: Option<Vec<PathBuf>>` after `block` in `FileConfig`, `block_lists: Vec<PathBuf>` after `block` in `Config`, its `Debug` impl and `Default`, and merge it next to `block`; add `ConfigError::BlockLists(BlocklistError)` with the message `--block-list: {0}`, returned by `Config::validate` as `BlocklistError::TooMany(n)` when there are more than `MAX_LISTS` files; make `forward_filter()` call `HostFilter::from_lists_with_blocklists` when `block_lists` is not empty and `from_lists` otherwise; append ` blocklists=<n>` to `summary()` right after the `{filter}` part, only when n > 0; in `notices()` add "NOTICE: with --block-list, --allow rules are exceptions to the blocklists, not an allowlist: every other destination is allowed" when `block_lists` and `allow` are not empty and `block` is empty; and add "NOTICE: --block-list has no effect: it applies to the forward proxy, which is disabled" when `block_lists` is not empty and `forward_enabled()` is false (then without the first notice) — done when: unit tests in `src/config.rs` cover: TOML key, CLI replaces file, env var with two comma-separated paths, 33 files is an error naming 33 and 32, 32 files pass, `allow` alone with a list gives no `HostFilter`, `allow` alone without a list still gives `HostFilter::Allow`, the notice appears only in the described case, and the summary text with and without lists
3. [done] In `tests/cli_contract.rs` add the row after `block`: `("block-list", Some("PATH"), "Blocklist file for the forward proxy: domain list, hosts file, or AdGuard DNS filter; repeatable or comma-separated. Re-read when it changes. Use --allow for exceptions")` — done when: `cargo test --locked --test cli_contract` passes
4. [done] In `src/lib.rs` add `pub fn load_block_lists(cfg: &Config, logger: &Logger) -> Result<Option<Arc<BlocklistFiles>>, BlocklistError>` (`Ok(None)` without files; it does not start the refresh task); give `forward_routing` a third parameter `block_lists: Option<&BlocklistFiles>` that sets `input.blocklists`; add `block_lists: Option<&BlocklistFiles>` to `ForwardInputs`; in `run_until`, only when `cfg.forward_enabled()`, load the files right after the error page (so a problem shows before `ssh` starts), treat an error as the same `config invalid` exit as the error page, call `files.spawn_refresh(REFRESH_INTERVAL, logger.clone())`, and keep the `Arc` alive until `run_until` returns; `build_engines` loads the files itself with `expect`; every other caller passes `None` — done when: `cargo check --all-targets --locked` passes
5. [done] In `preflight_checks` in `src/lib.rs`, after the log-path checks, return `Err` with all messages of `check_files(&cfg.block_lists)` joined by `; ` — done when: tests show `validate` exits 1 and names each bad file, exits 0 with a good file, and exits 0 for a missing file with `--settings-only`
6. [done] Add end-to-end tests to `tests/filter_proxy.rs` with a real list file in a temp folder: a listed name and a subdomain of it get 403 over plain HTTP and over `CONNECT` and a rejection over SOCKS5 with a domain name; a name in `allow` is not refused by the filter; a destination that is neither listed nor in `allow` is reached (this proves that `allow` is not an allowlist); after the list file is replaced by a rename and `BlocklistFiles::refresh` is called, a newly listed name is refused without a restart; a blocked name never reaches the tunnel's fake SOCKS server; and with a reverse proxy running, a listed name is not refused there — done when: `cargo test --locked --test filter_proxy` passes

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- the engine API differs from what Context names, or a needed change belongs in the engine → stop, set Status: needs-human — reason: the missing or different item
- an existing test outside the files in scope fails, or an existing assertion would have to be weakened → stop, set Status: needs-human — reason: the test name and its output
- the same check still fails after two attempts → stop, set Status: needs-human — reason: the command and its output

## Log
- (append-only, one line per event)
- sub-task 1: engine tag v0.9.0 in Cargo.toml and DOX.md, lock updated
- sub-task 2: block_lists in FileConfig, Config, merge, validation, filter, summary and notices, with unit tests
- sub-task 3: block-list row in the CLI contract
- sub-task 4: load_block_lists, forward_routing parameter, ForwardInputs field, loading and refresh in run_until
- sub-task 5: check_files in preflight_checks after the log paths, with a validate test
- sub-task 6: three end-to-end blocklist tests; the refresh test wires forward_routing itself, because run_until keeps its BlocklistFiles private
- phase verified and closed

## Evidence
- (append-only: command → observed result)
- `grep -rn 'v0.8.2' Cargo.toml DOX.md` → no output; `git diff Cargo.lock` → only the rusty-conduit-engine version and source lines (0.8.2#ffccdbd3 → 0.9.0#338b310f)
- `cargo test --locked --lib config::` → 73 passed; 0 failed (new: block_lists_cli_env_toml_and_precedence, fatal_too_many_block_lists, allow_with_block_lists_is_not_an_allowlist, block_list_notices, block_lists_in_summary)
- `cargo test --locked --test cli_contract` → 3 passed; 0 failed
- `cargo check --all-targets --locked` → Finished, no warnings
- `cargo test --locked --test validate_cmd` → 9 passed; 0 failed (bad files → exit 1 naming both; good file → 0; bad files with --settings-only → 0)
- `cargo test --locked --test filter_proxy` → 7 passed; 0 failed
- `cargo fmt --check` → exit 0
- `cargo clippy --all-targets --locked -- -D warnings` → exit 0
- `cargo test --locked` → exit 0; 186 passed, 0 failed
- `python3 scripts/check-pure-rust-crypto.py` → exit 0, PURE_RUST_CRYPTO_OK
- correction: the `cargo test --locked` total above is 193 passed, 0 failed (186 was an adding error; same run)
