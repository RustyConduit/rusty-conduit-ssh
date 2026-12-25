# phase-0002 — User guides, Docker guide and DOX

- Status: done
- Owner: executor
- Depends on: phase-0001
- Goal: A reader can find, set up and understand blocklists in this tool's own docs.
- Done when: every command in Verify exits 0
- Pattern to follow: docs/USER-GUIDE-ADVANCED.md, the `--block <RULE>` table row: copy its column layout

## Context
- phase-0001 is done: `--block-list <PATH>`, `RUSTY_CONDUIT_SSH_BLOCK_LIST` and TOML `block_lists` work. Read `git diff` of the earlier phases of this goal before writing, and describe only what the code does.
- Text to use for facts: accepted formats are plain domain lists, hosts files and AdGuard DNS filter lists. A name in a plain domain list or an AdGuard rule also blocks its subdomains; a hosts file blocks only the exact names it lists. Blocked requests get `403` (HTTP) or a SOCKS rejection, before any DNS lookup. Files are checked for changes every 60 seconds; a missing or broken file is logged, never stops the proxy, and keeps the last good entries. At most 32 files. The tool never downloads a list itself.
- Coverage limits to state: only clients that use the proxy are covered; a client that resolves names itself and sends an IP address is not (with SOCKS, use `socks5h://`); whole hosts are blocked, so ads served from a site's own domain are not.
- Warning to state wherever `--allow` is explained: `--allow` without `--block` is an allowlist, but together with a blocklist file its rules are only exceptions and every other destination is allowed. Only host-name rules work as exceptions to a list; IP and CIDR rules do not.
- Download command: `mkdir -p lists && curl -fsSL -o lists/pro.txt https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt`
- Run command: `rusty-conduit-ssh my-bastion --block-list lists/pro.txt`
- Series guide URL: `https://github.com/RustyConduit/rusty-conduit-series/blob/main/docs/BLOCKLISTS.md` (the planner writes it in the series repository; it does not exist yet and must not be created here).
- Memory figures: 10 HaGeZi lists plus Steven Black and AdGuard hold 2,055,437 different names in 24.7 MB, at about 0.1 microseconds per lookup. The planner measured them with the engine's `examples/blocklist_bench.rs`.
- The lists apply to the forward proxy only. The reverse proxy has only `--reverse-allow` / `--reverse-block`; say so.
- Public text: no home-lab names, private addresses other than documentation examples, or personal details.

## Scope
- In: `README.md`, `docs/USER-GUIDE-BASIC.md`, `docs/USER-GUIDE-ADVANCED.md`, `docs/DOCKER-GUIDE.md`, `docs/PERFORMANCE-AND-SIZING.md`, `DOX.md`
- Out: `src/`, `tests/`, `Cargo.toml` (including the version), `docs/TODO.md`, `docs/MITM-CA-GUIDE.md`, any other repository

## Sub-tasks
1. [done] In `docs/USER-GUIDE-ADVANCED.md` add a table row after `--block`: `--block-list <PATH>`, the environment name in the same short form that table uses, `block_lists`, none, and a one-sentence description that says forward proxy only; and name `RUSTY_CONDUIT_SSH_BLOCK_LIST` in full in the new section; add `block_lists` to the sample TOML there; and add a short `Blocklist files` section after the options tables with the formats, the refresh, the order (your own filter also applies) and the `--allow` warning — done when: `grep -n 'block_lists' docs/USER-GUIDE-ADVANCED.md` shows the row, the sample and the section
2. [done] In `docs/USER-GUIDE-BASIC.md` add `### Block ads, trackers and malware with blocklists` right after the section that explains `--block` and `--allow` (it contains `rusty-conduit-ssh my-bastion --block`), with the download command and the run command given in Context, one sentence on exceptions with `--allow`, the coverage limits, and the link to the series guide — done when: the section exists and its two commands are copied exactly from Context
3. [done] In `docs/DOCKER-GUIDE.md` add a short section `Blocklists` at the end of the configuration-file section (as a `###` heading, so no section number changes) that mounts a **directory** read-only at `/etc/rusty-conduit-ssh/lists`, says why a single-file mount misses updates (the update replaces the file by a rename), and links to the series guide for a scheduled update — done when: the heading exists and the numbered headings are unchanged
4. [done] In `docs/PERFORMANCE-AND-SIZING.md` add one paragraph on blocklist memory with the figures in Context, saying that they were measured in the engine's benchmark — done when: the paragraph names 2,055,437 names and 24.7 MB
5. [done] In `README.md` add a `**Blocklists:**` bullet directly after the bullet about the allowlist and blocklist, or as the second bullet of the feature list if there is none, linking to the new section of the basic guide — done when: `grep -n 'Blocklists' README.md` shows it
6. [done] In `DOX.md` add a Feature Map entry `**Subscribed blocklists**` after the allow/block entry (or last if there is none), with its Start and Files, and a project rule: this tool reads list files and never downloads them, and `--allow` next to a list holds exceptions only — done when: both are in `DOX.md`

## Verify
```sh
grep -q 'block_lists' docs/USER-GUIDE-ADVANCED.md
grep -q 'RUSTY_CONDUIT_SSH_BLOCK_LIST' docs/USER-GUIDE-ADVANCED.md
grep -q 'pro-onlydomains.txt' docs/USER-GUIDE-BASIC.md
grep -q 'BLOCKLISTS.md' docs/DOCKER-GUIDE.md
grep -q '24.7 MB' docs/PERFORMANCE-AND-SIZING.md
grep -q 'Blocklists' README.md
grep -q 'Subscribed blocklists' DOX.md
test -z "$(git status --porcelain -- src tests Cargo.toml Cargo.lock)"
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- the code does something other than what Context says → stop, set Status: needs-human — reason: the difference
- a guide has no place that matches a sub-task → stop, set Status: needs-human — reason: the file and the heading list
- a check in Verify still fails after two attempts → stop, set Status: needs-human — reason: the command and its output

## Log
- (append-only, one line per event)
- sub-task 1: stopped before any doc edit; compared Context with the engine code and found a difference

- planner answer: use the corrected per-format sentence and the note on IP and CIDR rules, both now in Context; the figures are confirmed
- sub-task 1: table row, sample TOML and `Blocklist files` section in the advanced guide; also corrected its `validate`, startup-check and 403 sentences and the `--allow` row for blocklists
- sub-task 2: blocklist section in the basic guide, with the `--allow` warning before it
- sub-task 3: `### Blocklists` in the Docker guide
- sub-task 4: blocklist memory paragraph
- sub-task 5: README bullet, second in the feature list (there was no allowlist/blocklist bullet)
- sub-task 6: DOX Feature Map entry and project rule
- phase verified and closed

## Evidence
- (append-only: command → observed result)
- engine v0.9.0 `src/blocklist.rs:8-11`, `:495` (hosts lines → EXACT) and its test `hosts_lines_block_exact_names` (`:592`) → hosts files block exactly the names given
- probe program on engine v0.9.0, `check_host("sub.ads.example.com")` with `ads.example.com` listed → domain list: blocked; hosts file: NOT blocked; AdGuard rule: blocked
- `grep -n 'block_lists' docs/USER-GUIDE-ADVANCED.md` → lines 61 (row), 122 (section), 174 (sample)
- basic guide: section at line 204; script comparing both commands with Context → identical
- `grep -n '^## ' docs/DOCKER-GUIDE.md` → headings 1 to 10 unchanged; `### Blocklists` at line 131
- `grep -n '2,055,437' docs/PERFORMANCE-AND-SIZING.md` → line 43, with 24.7 MB
- `grep -n 'Blocklists' README.md` → line 19
- `DOX.md` → rule at line 223, Feature Map entry at line 261
- documented download command, run in a temp folder → 240,877 lines; `validate` with `--block-list lists/pro.txt` → `config OK`, exit 0
- Verify: 7 greps and the clean check of src, tests, Cargo files → exit 0; `cargo fmt --check` → 0; `cargo clippy --all-targets --locked -- -D warnings` → 0; `cargo test --locked` → 0 (193 passed, 0 failed); `python3 scripts/check-pure-rust-crypto.py` → 0
