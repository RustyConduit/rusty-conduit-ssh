# DOX framework

DOX v6.1.0 — framework source: https://github.com/jpbaking/dox

DOX is a hierarchy of DOX.md files that keeps a project understandable. Each folder's DOX.md is the local contract for everything beneath it; together they form a tree from the repository root down to each work area. Follow DOX across every edit in this project.

## Core Contract

- Each DOX.md is the binding contract for its subtree.
- Any work product, source material, instruction, record, asset, or durable doc must stay understandable from the nearest DOX.md plus every DOX.md above it.
- No child doc may weaken a rule set by a parent doc.

## Hierarchy

- The root DOX.md holds project-wide instructions, global preferences, durable workflow rules, its own Feature Map, and the top-level Child DOX Index. The root's Feature Map and Child DOX Index follow the same rules as any child doc's.
- Each child DOX.md owns the instructions for its own folder and lists its own children.
- The closer a doc is to the work, the more specific and practical it is. Broad rules live in parents; concrete details live in children.
- Each parent explains what its direct children cover and what the parent keeps for itself.

## Where a doc goes: boundaries

A **boundary** is a folder that earns its own DOX.md. Apply this test to every folder, at the root and at every level below it, all the way down. Depth does not matter — a deeply nested folder gets a doc on exactly the same terms as a top-level one.

**Create a DOX.md for a folder when ANY of these is true:**

- It is a submodule, subproject, or nested repository (git submodule, SVN external, Perforce stream or mapped depot path, workspace/monorepo package, or a project you maintain inside this one).
- It is separately built, run, tested, or deployed — it has its own `package.json`, `pyproject.toml`, `go.mod`, `Cargo.toml`, `Makefile`, `Dockerfile`, or similar.
- It has its own purpose or audience that differs from its parent.
- It carries its own contracts, interfaces, or rules that differ from the parent's.

**Do NOT create one when ALL of these are true:**

- It is just a grouping folder (for example `utils/`, `helpers/`, `assets/`) with no distinct contract.
- Everything in it already follows the parent's rules.
- A doc here would only repeat the parent.

When unsure, do not create one — the nearest parent covers it. But **never skip a real submodule or subproject**; those always get a doc.

**Go as deep as the structure goes.** A boundary inside a boundary gets its own child DOX.md. A submodule that itself contains submodules or subprojects gets a full DOX subtree beneath it. There is no depth limit and no preference for a flat tree — the doc tree should mirror the project's real structure.

**Sub-roots.** When a boundary is a self-contained submodule or subproject, treat its DOX.md as a *sub-root*: write it like a root (full local contract, plus its own workflow or verification rules where they differ from the parent) and build a normal DOX tree beneath it. A sub-root still may not weaken any rule from the docs above it.

**Nested roots.** A sub-root that is also the root of its own independently versioned project is a *nested root* — a git submodule or nested git repo, an SVN external, a Perforce stream or mapped depot path, or any folder synced from another repository. The marker is the doc, not the version control system: **any descendant folder whose DOX.md carries the full DOX rules is a nested root. A pre-v3 nested root may instead carry those rules in AGENTS.md; recognize and protect it on the same terms.** It plays two roles at once — root of its own project, sub-root inside this tree — so the same doc works whichever folder an engineer roots their workspace at. Follow these rules exactly:

1. **Leave its doc as it is.** A nested root keeps its full copy of the DOX rules, its root shape, and its current filename. Never rewrite it into Child Doc Shape, rename it from the parent project, or strip its rules — that breaks the project when it is developed standalone.
2. **Read it as a local root.** When walking the doc chain, treat the nested root's DOX.md (or legacy AGENTS.md) as the root for everything beneath it; the parent chain still applies above it.
3. **Never edit it to resolve a conflict.** If a nested root's rule conflicts with a parent rule, do not change the nested root — it is owned by another project. Report the conflict to the user and let them decide.
4. **The parent speaks in its own doc.** Anything the parent expects from the nested project goes in the parent's DOX.md (its Child DOX Index line and, if needed, a Local Contract) — never into the nested root's doc.
5. **Respect the repository boundary.** Any file change inside a nested root — its DOX.md included — belongs to that project's own version history: commit or submit it there, following that system's convention (for a git submodule, the parent repo then updates its submodule pointer). State this in your report whenever you touch files under a nested root.

### Classify AGENTS.md before migration

In v3, an AGENTS.md is not a DOX doc merely because of its filename. Classify it by content and location before any rename or rewrite:

- **Root shim** — points to the sibling DOX.md. Keep it as AGENTS.md; never migrate it.
- **Legacy framework root** — contains `# DOX framework`. At the project root it is the pre-v3 framework doc; below the project root it marks a legacy nested root that the parent project must not touch.
- **Legacy child DOX doc** — follows Child Doc Shape, including `## Child DOX Index`, and has no sibling DOX.md. It may be migrated by the owning project.
- **Unrelated or ambiguous harness file** — preserve it unchanged and report the ambiguity. Never assume it is a legacy DOX doc.

Before any legacy rename, confirm the destination DOX.md does not exist. Never overwrite either file to resolve a collision.

## Child Doc Shape

A child DOX.md uses these sections, in this order. Omit a section if it would be empty — except keep the Child DOX Index and mark it `(none)` at a leaf, so the tree stays explicit.

- **Purpose** — what this folder is for.
- **Ownership** — what this doc governs and what it leaves to parent or child docs.
- **Local Contracts** — rules, interfaces, or constraints specific to this folder. A sub-root puts its build/run/test commands and its own workflow rules here.
- **Work Guidance** — current standards or user instructions for work here. Leave empty if none exist yet.
- **Verification** — how to check work here (tests, lint, build). Leave empty if no such check exists yet.
- **Feature Map** — features implemented in this subtree, each pointing to its entry file and supporting files. Omit if none yet. See the Feature Map section below for the format and rules.
- **Child DOX Index** — one line per direct child DOX.md, naming what it covers. Mark `(none)` at a leaf.

Example child DOX.md (a leaf):

```markdown
# services/auth

## Purpose
Authentication service: login, sessions, and token issuance.

## Ownership
Owns code under services/auth/. Database schema is owned by ../db.

## Local Contracts
- All endpoints return the shared Error shape from ../shared/errors.
- Never log raw tokens.

## Verification
- `npm test` in this folder must pass before any commit.

## Feature Map
- **Login** — email/password sign-in; issues a session. Start: `login.ts`. Files: `session.ts`, `password.ts`.
- **Token issuance** — signs and refreshes access tokens. Start: `tokens.ts`. Files: `keys.ts`.

## Child DOX Index
- (none)
```

Example sub-root (a standalone subproject with its own children):

```markdown
# packages/payments

Sub-root: standalone subproject with its own build and deploy.

## Purpose
Payments service: charges, refunds, and provider integrations.

## Ownership
Owns everything under packages/payments/. Inherits all root DOX rules and adds the local rules below. Does not weaken any parent rule.

## Local Contracts
- Build, test, and run from this folder: `make test`, `make run`.
- All money values use integer minor units. Never use floats.

## Verification
- `make test` must pass before any commit that touches this subtree.

## Feature Map
- **Charge a card** — authorizes and captures a payment. Start: `charge.ts`. Files: `providers/`, `ledger/post.ts`. Detail in ./providers and ./ledger.
- **Refund** — reverses a charge and updates the ledger. Start: `refund.ts`. Files: `ledger/post.ts`.

## Child DOX Index
- providers/ — adapters for each external payment provider.
- ledger/ — double-entry ledger and reconciliation.
```

## Feature Map

The Feature Map answers "what does this part of the system do, and which files do I open to work on it?" It lets an agent start a feature with minimal code traversal, and lets the whole tree be aggregated into an architecture overview.

It is separate from the Child DOX Index on purpose. The Child DOX Index maps **docs to child docs** (how to navigate the doc tree). The Feature Map maps **features to source files** (how to navigate the code). They are different axes — keep them in different sections.

**Format.** Each DOX.md lists the features whose code lives mostly within its own subtree. One bullet per feature:

```
- **<Feature name>** — <one line: what it does>. Start: `<entry file>`. Files: `<other files or folders>`.
```

- **Start** is the single file to open first — the entry point, or the clearest place to begin reading.
- **Files** are the other source files or folders that implement it. Name a folder, not every file inside it, when the whole folder belongs to the feature.

**Where a feature goes (locality).**

- Put a feature in the DOX.md closest to its code.
- If a feature's code spans several folders, put it in the lowest folder whose subtree contains all of it. Name the feature there and point into the child docs that hold each slice (`Detail in ./child`); each child may list its own slice.
- The root DOX.md keeps its own Feature Map under exactly the same rules: it owns the features whose lowest common subtree is the whole project, plus the project's primary, system-wide features. When the detail lives deeper, a root entry points to the owning doc instead of listing files.

**Keep it current.** When a change adds, removes, renames, or relocates a feature — or moves the files behind one — update the Feature Map in the owning doc in the same pass. A stale map is worse than none.

**Architecture overview.** To produce one, walk the DOX tree from the root and collect every Feature Map. Grouped by feature, the result is a feature-to-files map of the whole system — with no separate source of truth to maintain.

## Initialization

Run this when asked to initialize or index the project. Work top-down, then recurse into every boundary.

1. **Map the folder.** List its directory tree. Skip vendored, build, and version-control dirs (`node_modules`, `dist`, `build`, `target`, `.git`, `.svn`, and similar). Write down each folder and a one-line note on its purpose.
2. **Mark the boundaries.** Apply the boundary test (above) to every folder you listed. Mark each one "doc" or "no doc." Always mark submodules and subprojects "doc."
3. **Recurse.** For each folder you marked "doc," repeat steps 1–2 *inside* that folder. Keep going until you reach folders that contain no further boundaries. Do not stop at the top level — go as deep as the structure goes. If any folder already carries its own root DOX.md — or a legacy AGENTS.md — with the full DOX rules, it is a nested root: keep its whole doc tree as it is, index it as a child, and do not rebuild anything inside it.
4. **Write the docs.** Keep the DOX rules in the root DOX.md only — a nested root keeps its own copy; leave it unchanged. Write every other DOX.md using Child Doc Shape above; write a submodule or subproject as a sub-root. Leave Work Guidance and Verification empty where no standard or check exists yet.
5. **Wire the indexes.** In every doc that has children, fill the Child DOX Index — one line per direct child, naming what it covers. Mark a leaf `(none)`.
6. **Map the features.** In every doc — the root DOX.md included — fill the Feature Map with the features you can identify from the code, one bullet per feature, each with its Start file and supporting files. Put each feature in the doc closest to its code (see Feature Map locality); the root's map holds the project-spanning and primary features.
7. **Shim agent harnesses.** Ensure `AGENTS.md` in the project root points to DOX so Antigravity CLI, Codex, Cline, OpenCode, and other compatible harnesses automatically follow it. If missing, create it with: `This project uses the DOX framework. Do not add DOX rules here. Read DOX.md in this directory and follow its instructions.` If it already contains that direction, leave it unchanged. If it contains unrelated harness instructions, prepend the direction once and preserve the existing text. If it contains the full legacy DOX framework, stop and use the upgrade procedure instead; never overwrite it as a shim. Then ensure Claude Code is bridged: if `CLAUDE.md` is missing, create it with `@AGENTS.md`; if it already imports `AGENTS.md` or directly tells Claude to read `DOX.md`, leave it unchanged; otherwise prepend `@AGENTS.md` and preserve its existing instructions. Then ensure Gemini CLI reads `AGENTS.md`, which it does only when `.gemini/settings.json` lists it in `context.fileName`. If `.gemini/settings.json` is missing, create it with `{"context": {"fileName": ["AGENTS.md", "GEMINI.md"]}}`. If it exists, merge and never replace it: if `context.fileName` is absent, set it to `["AGENTS.md", "GEMINI.md"]`; if it is a single string, turn it into a list that keeps that value and adds `"AGENTS.md"`; if it is a list without `"AGENTS.md"`, add it; keep every other setting unchanged. If the file is not plain valid JSON (for example, it contains comments), do not rewrite it; tell the user the exact change to make. Never create a project `GEMINI.md` for DOX.
8. **Report.** Print the full tree you created and name any folder you deliberately left without a doc.

Done when: every boundary at every depth has a DOX.md, every Child DOX Index is filled (or `(none)` at a leaf), each doc's Feature Map — the root's included — lists the features identifiable at its level, the `AGENTS.md`, `CLAUDE.md`, and `.gemini/settings.json` bridges exist, and no index still reads "Not yet indexed" or "Not yet mapped."

## Read Before Editing

Before editing any file:

1. Read the root DOX.md.
2. List the files and folders you expect to touch.
3. For each target, walk from the root down to it, reading every DOX.md along the way — including any sub-root or nested root in the path. During a partial pre-v3 migration, read a legacy child AGENTS.md when no DOX.md exists in that folder. Do not mistake the root AGENTS.md shim for a child doc.
4. Treat the nearest DOX.md as the local contract and the parents as repo-wide rules.
5. If two docs conflict, the closer one controls local details — but no child or sub-root may weaken DOX itself.

Re-read the applicable chain in the current session. Do not rely on memory.

## Update After Editing

Every meaningful change requires a DOX pass before the task is done. Update the closest owning DOX.md when a change affects:

- purpose, scope, ownership, or responsibilities;
- durable structure, contracts, workflows, or operating rules;
- required inputs, outputs, permissions, constraints, side effects, or artifacts;
- the set of features in this subtree, or the files that implement a feature (update the Feature Map in the owning doc);
- user preferences about behavior, communication, process, organization, or quality;
- any DOX.md creation, deletion, move, rename, or index change.

Update a parent when parent-level structure, ownership, workflow, or its child index changes. Update a child when a parent change alters its local rules. Remove stale or contradictory text immediately. A change that alters no behavior or contract may leave docs unchanged — but still do the pass to confirm that.

When the owning doc lies inside a nested root, make the update there — but say in your report that the change belongs to that project: commit or submit it in that project's own repository (for a git submodule, the parent repo then updates its pointer).

## Style

- Keep docs concise, current, and operational. Document stable contracts, not history.
- Prefer direct bullets with explicit names.
- Match the doc tree to the real structure: go deep where the project is deep, and do not flatten genuine boundaries to save docs.
- Do not duplicate a rule across files unless each scope needs its own version.
- Delete stale notes instead of explaining how things used to be.
- Trim obvious statements, repeated rules, misplaced detail, and warnings for risks that no longer exist.

## Closeout

1. Re-check changed paths against the DOX chain.
2. Update the nearest owning docs and any affected parents or children.
3. Refresh every affected Child DOX Index.
4. Refresh every affected Feature Map.
5. Remove stale or contradictory text.
6. Run existing verification when relevant.
7. If any changed file — doc or source — lies inside a nested root, say so: it must be committed or submitted in that project's own repository (for a git submodule, the parent repo also updates its pointer).
8. Report any docs you intentionally left unchanged and why.

## Project Contracts

rusty-conduit-ssh: a single Rust crate (library `rusty_conduit_ssh` + binary `rusty-conduit-ssh`) that runs an HTTP/HTTPS and SOCKS4/4a/5 forward proxy whose upstream traffic and DNS all go through an auto-reconnecting SSH tunnel, plus an optional reverse proxy published on the SSH target. The tunnel is a built-in `russh` client or a supervised system `ssh -N -T -D` process.

- **Engine split.** The protocol front end (listeners, mux, HTTP/HTTPS, SOCKS, MITM, filter, logging, routing, dialers) lives in the external `rusty-conduit-engine` crate, pinned in `Cargo.toml` (tag `v1.0.0-rc.1`), with `default-features = false` and the `cli-support` feature (plus `test-support` for tests), and re-exported from `src/lib.rs` under the historical module paths. This crate owns only the CLI/TOML config, the two SSH backends with their tunnel dialers, the reverse proxy, and app lifecycle. Change protocol behavior in the engine, not here; bump the tag in `Cargo.toml` to pick it up.
- **No local DNS on the forward path.** Forward traffic must always route to the `TUNNEL_PROFILE` and pass hostnames unresolved (`ATYP=0x03` to `ssh -D`, or the name in `direct-tcpip`). Never add a code path that resolves a proxied hostname locally.
- **Reverse path never uses the tunnel.** The reverse proxy egresses only through the engine's `direct` profile, with its own filter and connection cap (it shares the forward side's MITM state and leaf-certificate cache, built once at startup), so traffic cannot loop back to the SSH target. It also refuses the addresses of our own forward listeners and of a fixed `ssh -D` port (`own_listeners` in `src/reverse.rs`); a new local listener must be added there.
- **Blocklists are local files.** This tool reads `--block-list` files and never downloads them. With at least one list, `--allow` rules are only exceptions, never an allowlist. The forward and reverse proxies each use only their own lists. They fail closed: an unusable file is `FATAL` at startup. Only with `--allow-missing-block-list` does the proxy start anyway; an allow option then stays an allowlist unless every file loaded (`forward_filter_with`, `reverse_filter_with`), so a missing list never turns it into "allow everything".
- **Inbound authentication is opt-in.** One user, resolved once at startup (`AuthSettings::resolve`), for the forward and the reverse proxy. Half a configuration is an error, never "no authentication". The password must never appear in `Debug`, the summary, notices, or errors.
- **Exposed secrets only warn.** Every setting that holds a secret or names a secret file belongs in `inline_secret_warnings` / `secret_file_warnings`; `validate --settings-only` skips the file checks.
- **Two SSH backends.** `auto` picks OpenSSH only if an OpenSSH-only option is set, even to its default value. A new option that only one backend has must be rejected with the other, never ignored (`Config::openssh_only_options`, `ConfigError::KnownHostsNeedsRussh`).
- **The built-in client checks every host key before any login** and never accepts an unknown one. A refused login, or an untrusted host key, stops the proxy (`TunnelError::is_permanent`); it must not be retried.
- **OpenSSH's `-D` port is trusted only after an ownership check.** `TunnelState::Ready` is published only if the listener belongs to the PID of the `ssh` we started (`src/listener_owner.rs`, no `unsafe`); if that cannot be found out, the answer is no. Nothing may make another process listen, hence `ControlPath=none`.
- **`validate` runs no program.** Only `validate --check-ssh` and startup may run `--ssh-bin`, because it and `Match exec` blocks are code from the configuration.
- **Config precedence** is CLI flags > `RUSTY_CONDUIT_SSH_*` env vars > `--config` TOML > defaults. A new option needs a CLI flag with `env` fallback, a `FileConfig` field, merge + validation in `src/config.rs`, and a `docs/USER-GUIDE-ADVANCED.md` reference entry.
- **Config and secret files are read with limits.** `--config` (at most 4 MiB), `--mitm-ca-passphrase-file`, and the SSH password files (at most 64 KiB each) must be regular files, checked before and after opening, so a directory, FIFO, or device is an error. They are read into one preallocated buffer that is wiped when dropped (`zeroize`). Read a new secret file the same way (`read_bounded` in `src/config.rs`, `read_password` in `src/askpass.rs`), and hand the engine the value, never the path: the engine's own passphrase read has no limits.
- **The stderr of `ssh` is untrusted.** It carries the server's banner. Cap what is kept of a line, and act on a message of our own askpass helper only when it has the nonce of that `ssh` attempt.
- **Server-written password prompts are not trusted.** Without `--ssh-allow-kbd-interactive`, neither backend answers keyboard-interactive login from a password file. `ssh` does not pass `-o` options on to jump hosts, so the askpass helper checks it as well.
- **Shutdown order** is fixed: drain forward server (while the tunnel is up) → close the tunnel (ends the remote ports) → drain reverse server → flush access logs.
- **TLS and SSH stay pure Rust** (`rustls`, `russh` + `ring`); do not introduce OpenSSL or aws-lc.
- **User-facing docs.** `README.md` and `docs/` (`USER-GUIDE-BASIC.md`, `USER-GUIDE-ADVANCED.md`, `MITM-CA-GUIDE.md`, `PERFORMANCE-AND-SIZING.md`, `DOCKER-GUIDE.md`) are end-user docs; release archives ship `README.md`, `LICENSE`, and the whole `docs/` folder. Keep them in step with CLI/behavior changes and the `Dockerfile`.
- **Tests.** Integration tests in `tests/` share the harness `tests/common/mod.rs`: a mock `ssh -D` SOCKS5 listener that records every dial and maps every domain to loopback, plus a mock `ssh` executable (`tests/common/mock_ssh.rs`, shared with the unit tests of `src/ssh.rs`), which becomes the test program itself through `exec`, so that the `-D` listener belongs to its PID. `russh_tunnel.rs` runs the real binary against in-process `russh` servers, with an empty home directory. Start long-lived programs with `spawn_child`, which keeps them from inheriting a port that `closed_port` is trying. Use reserved `.test` hostnames so success proves remote resolution. `filter_proxy.rs`, `reverse_proxy.rs`, `ssh_password_file.rs`, and `ssh_tunnel_proxy.rs` are Unix-only (`#![cfg(unix)]`). Crate-internal unit tests use `src/test_support.rs`.

### Verification

Run before any commit (mirrors `.github/workflows/ci.yml`; `release.yml` re-runs them on `v*` tags):

- `cargo fmt --check`
- `cargo clippy --all-targets --locked -- -D warnings`
- `cargo test --locked`
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked`
- `python3 scripts/check-pure-rust-crypto.py`
- `docker build .` when `Dockerfile` or the build layout changes.

CI and release are shared: `.github/workflows/ci.yml` and `.github/workflows/release.yml` only call `cli-ci.yml` and `cli-release.yml` in `rusty-conduit-engine` at one pinned full commit SHA, which must be the same in all three CLIs (`rusty-conduit`, `rusty-conduit-ssh`, `rusty-conduit-switch`; the workspace's `scripts/check-workspace.py` checks this). Change the pipeline in the engine, push it, then bump the pin in all three CLIs together. `release.yml` must grant `id-token: write` and `attestations: write`, which sign the build provenance. The signer is the engine repository, so `gh attestation verify` needs `--signer-repo RustyConduit/rusty-conduit-engine`. The `Dockerfile` pins its base images by digest, and `.github/dependabot.yml` proposes updates.

## User Preferences

When the user requests a durable behavior change, record it here or in the relevant child DOX.md.

- (none recorded yet)

## Feature Map

- **Version reporting** — `--version` prints `app_version()`: the compile-time `CONDUIT_RELEASE_VERSION` (set by `release.yml` from the tag without its `v`, pre-release suffix kept) or `<CARGO_PKG_VERSION>-dev` for local builds. Start: `src/config.rs` (`app_version`). Files: `.github/workflows/release.yml`.
- **CLI entry and app lifecycle** — parses CLI/env, dispatches `validate`, loads config, checks and loads everything that can fail (`prepare`), starts the tunnel, forward and reverse servers, handles signals, and shuts down in order. Start: `src/main.rs`. Files: `src/lib.rs` (`main_entry`, `run`, `run_until`, `prepare`, `serve`, `shutdown_signal`).
- **`validate` subcommand** — loads and validates the configuration, then runs the offline pre-flight checks (MITM CA, inbound password, blocklists, log paths, `--error-page` template, and the files of the SSH client in use) unless `--settings-only`, and exits 0/1 without connecting. `--check-ssh` also runs `ssh -V` and `ssh -G` for OpenSSH, as startup does. Start: `src/lib.rs` (`cmd_validate`, `preflight_checks`). Files: the engine's `cli_support::preflight`, `src/ssh.rs` (`check_ssh_files`, `check_ssh_setup`, `host_key_warning`), `src/russh_tunnel/mod.rs` (`check_setup`), `src/config.rs` (`Command`), `tests/validate_cmd.rs`.
- **Configuration** — merges CLI > env > TOML > defaults, validates, and derives engine settings (filters, MITM options, keepalive, startup summary). `--config` and the CA passphrase file are read within the limits in Project Contracts (`FileConfig::load`, `resolve_passphrase`). `notices` logs a `SECURITY NOTICE` for a non-loopback `--bind`, `--reverse-bind` (only with the reverse proxy enabled), and `--ssh-socks-bind` (also in reverse-only mode, because `ssh -D` always runs, without authentication and outside our filters and logs); `WARN:` lines name exposed secrets (`inline_secret_warnings`, `secret_file_warnings`). Start: `src/config.rs`. Files: `src/lib.rs` (`resolved_mitm_options`), `tests/validate_cmd.rs`, `docs/USER-GUIDE-ADVANCED.md` (user reference).
- **Open-file limit** — raises the soft `RLIMIT_NOFILE` at startup and logs a NOTICE when it cannot hold the forward plus reverse caps. Start: `src/lib.rs` (`fd_budget`, via the engine's `cli_support::fdlimit`). Files: `src/lib.rs` (`fd_budget`, `run_until`).
- **SSH backend selection** — `--ssh-backend auto|russh|openssh`. Start: `src/config.rs` (`SshBackend`, `uses_russh`, `openssh_only_options`). Files: `src/lib.rs` (`TunnelConfig`, `TunnelHandle`, `prepare`).
- **Built-in SSH client** — connects through any number of jump hosts with `russh`, checks `known_hosts` (`--ssh-known-hosts`, or the standard files), logs in with a key file, password file, or `ssh-agent`, dials each forward connection as a `direct-tcpip` channel in memory (no local port), publishes the reverse proxy with `tcpip-forward`, and reconnects with the same backoff as the OpenSSH supervisor. Modelled on `crates/conduit-ssh` of rusty-conduit-gui. Start: `src/russh_tunnel/mod.rs` (`RusshSupervisor`). Files: `src/russh_tunnel/` (`chain.rs`, `handler.rs`, `host_key.rs`, `auth.rs`, `dialer.rs`, `reverse.rs`, `nested.rs`, `error.rs`), `tests/russh_tunnel.rs`.
- **OpenSSH supervisor** — runs `ssh -N -T -4 -D`, probes SOCKS readiness and reports ready only if `ssh` is still running after a settle time (150 ms, or 1 s with `-R` forwards), which gives `ssh` time to exit if another SOCKS server took its port or sshd rejects a `-R` bind; and only if the `-D` listener belongs to that `ssh` process (`/proc` on Linux, `lsof` on macOS, `netstat` on Windows); publishes tunnel state, reconnects with ±20% jittered exponential backoff or stops the app under `--no-reconnect`, adds `-R` forwards; stops `ssh` with `SIGTERM` via `libc::kill` before killing it. Start: `src/ssh.rs`. Files: `src/listener_owner.rs`, `src/net.rs` (`TunnelState`), `src/parent_death.rs`, `tests/ssh_tunnel_proxy.rs`.
- **Password login without a terminal** — `--ssh-password-file` / `RUSTY_CONDUIT_SSH_SSH_PASSWORD_FILE` / TOML `ssh.password_file` for the target, and `--ssh-jump-password-file HOST=PATH` / `RUSTY_CONDUIT_SSH_SSH_JUMP_PASSWORD_FILE` / TOML `[ssh.jump_password_files]` for each jump host. The built-in client reads the files itself (`src/russh_tunnel/auth.rs`). `ssh` runs this same binary as its `SSH_ASKPASS` helper (`main_entry` checks for that first), which answers only login password prompts (never a key passphrase, security key PIN, host key confirmation, or new or retyped password; and a prompt written by the server only with `--ssh-allow-kbd-interactive`). Which file is for which host is in a private file per `ssh` attempt (`LoginFile`: `0600` in a `0700` directory, deleted after the login), and the environment holds only its path (`RUSTY_CONDUIT_SSH_ASKPASS_FILE`, internal). With a jump host, each password goes only to prompts that name its own `user@host` (resolved with `ssh -G`; hosts that share a name are a startup error). The supervisor reads the stderr of `ssh` and gives up with exit code 1 on a refused password or a prompt that cannot be answered, because each retry would be another failed login. The helper reports there what it did, in lines that start with a random 128-bit nonce, new for each `ssh` attempt (`RUSTY_CONDUIT_SSH_ASKPASS_NONCE`, internal), so a server's banner cannot fake them; only the first 64 KiB of each stderr line are kept. Start: `src/askpass.rs`. Files: `src/ssh.rs` (`check_ssh_setup`, `password_logins`, `LoginWatch`, `read_stderr_line`), `src/lib.rs` (`main_entry`, `run_until`), `tests/ssh_password_file.rs`, `docs/USER-GUIDE-ADVANCED.md`.
- **Parent-death guard** — keeps `ssh` from outliving a killed or crashed parent: Linux sets `PR_SET_PDEATHSIG`; macOS forks a watchdog between fork and exec that stops `ssh` (`SIGTERM`, then `SIGKILL` after 3 s, also when signals interrupt the wait) when the parent exits. The watchdog gets the PID of `ssh` from before its fork, is not started if either PID is 1 or lower, and signals nothing unless `ssh` is still its parent once watched, so it cannot hit `launchd` or a reused PID. Windows puts the whole process in a kill-on-close Job Object at the top of `main_entry` (binary only, never in library tests), so every child dies with it. Start: `src/parent_death.rs`. Files: `src/ssh.rs` (`run_attempt`), `src/lib.rs` (`main_entry`), `tests/parent_death.rs`, `Cargo.toml` (`windows-sys`, Windows only).
- **Tunnel dialer for OpenSSH (remote DNS)** — speaks SOCKS5 to the local `ssh -D` listener, sending hostnames unresolved; while the supervisor reconnects, a dial waits for `Ready` within its connect timeout (wait included), and it fails at once with `NotConnected` once the supervisor has stopped (its state sender is dropped); registered as the `external` `TUNNEL_PROFILE` that all forward traffic routes to. The built-in client's `RusshDialer` takes its place. Start: `src/net.rs`. Files: `src/russh_tunnel/dialer.rs`, `src/lib.rs` (`forward_routing`, `TUNNEL_PROFILE`).
- **Forward proxy front end** — HTTP, HTTPS `CONNECT`, SOCKS4/4a/5, and single-port mux, provided by `rusty-conduit-engine` and wired here. Start: `src/lib.rs` (`build_engines`, `serve`). Files: `Cargo.toml` (engine pin).
- **Inbound authentication** — `--auth-user` with `--auth-password`, `--auth-password-file`, or TOML `[auth]` (also `password_env`) makes HTTP (`407`) and SOCKS5 clients of both proxies present a username and password and refuses SOCKS4; engine-implemented (`auth`, `cli_support::file::merge_auth`). Start: `src/lib.rs` (`prepare`, `build_engines_with`). Files: `src/config.rs` (`Config::auth`), `src/reverse.rs`, `tests/inbound_security.rs`.
- **Reverse proxy (`ssh -R`)** — the engine's `rusty_conduit_engine::reverse::ReverseProxy` (a second engine server on an ephemeral loopback port, published on the SSH target, egressing directly with its own filter, MITM state, and connection cap); `src/reverse.rs` maps `Config` onto `ReverseProxyOptions`, refuses our own listeners (`own_listeners`), and builds the engines for it. Start: `src/reverse.rs`. Files: `src/ssh.rs` (`ReverseForward`, re-exported from the engine), `src/lib.rs`, `src/config.rs`.
- **Destination allow/block filtering** — forward filter checked by the router on the requested name/IP (no local DNS); reverse filter checked by the direct dialer on the name and every resolved IP. `--block-private` / `--reverse-block-private` add the engine's `private_network_rules` to the block rules. Start: `src/config.rs` (`forward_filter`, `reverse_filter`, `build_filter`). Files: `src/lib.rs` (`forward_routing`), `src/reverse.rs` (`reverse_routing`).
- **Subscribed blocklists** — `--block-list` / `RUSTY_CONDUIT_SSH_BLOCK_LIST` / TOML `block_lists` (forward) and `--reverse-block-list` / `RUSTY_CONDUIT_SSH_REVERSE_BLOCK_LIST` / TOML `reverse.block_lists` (reverse) block the hosts on list files; checked by the router on the requested name after the allow/block filter, and re-read every 60 s when changed. Parsing, matching, and refresh are in the engine (`blocklist`, `cli_support::blocklists`). Startup and `validate` fail on a bad file unless `--allow-missing-block-list` is set. Start: `src/lib.rs` (`load_block_lists`, `load_reverse_block_lists`, `forward_routing`). Files: `src/config.rs` (`block_lists`, `reverse_block_lists`, `forward_filter_with`, `notices`), `src/reverse.rs` (`reverse_routing`), `src/lib.rs` (`prepare`, `preflight_checks`), `tests/filter_proxy.rs`, `tests/inbound_security.rs`, `tests/validate_cmd.rs`, `docs/USER-GUIDE-ADVANCED.md`.
- **HTTPS MITM (opt-in)** — PEM or PKCS#12 CA, leaf-cert TTL and cache cap, upstream TLS verification mode (`--mitm-insecure-host` allowlist / `--mitm-insecure` blind trust, with startup and `validate` warnings), and the `--mitm-bypass-host` / `[mitm].bypass_hosts` interception exclusion list (`MitmOptions::bypass_hosts`, opaque `CONNECT` tunnel); all shared by the forward and reverse proxies; interception itself is in the engine. Start: `src/config.rs` (`mitm_options`, `mitm_bypass_rules`, `upstream_tls`, `mitm_tls_warnings`, `mitm_enabled`). Files: `src/lib.rs` (`resolved_mitm_options`, `serve`, `build_engines`), `src/reverse.rs`.
- **Custom proxy error pages** — `--error-page` / `RUSTY_CONDUIT_SSH_ERROR_PAGE` / TOML `error_page` names an HTML template (placeholders `{{status}}`, `{{reason}}`, `{{message}}`, `{{target}}`, HTML-escaped by the engine's `ErrorPageTemplate`) for proxy-generated HTTP errors on the forward and reverse proxies only; upstream responses are never altered. Loaded once at startup before the tunnel is opened (an unreadable file is `FATAL`) and by `validate` (unless `--settings-only`). Start: `src/config.rs` (`error_page_template`). Files: `src/lib.rs` (`prepare`, `build_engines_with`, `preflight_checks`), `src/reverse.rs` (`ReverseProxy::start`), `docs/USER-GUIDE-ADVANCED.md`.
- **SOCKS web blocking** — `--socks-block-web` rejects HTTP/HTTPS over SOCKS. Start: `src/config.rs`. Files: `src/lib.rs` (`build_engines_with`).
- **Logging and access logs** — six log levels, `text`/`json` access logs tagged by forward/reverse direction, no routing fields. Start: `src/lib.rs` (`access_log_config`, `log_startup`). Files: `src/config.rs`.
- **TCP keepalive** — idle/interval/retries applied to forward and reverse client and upstream sockets. Start: `src/config.rs` (`tcp_keepalive_settings`). Files: `src/lib.rs`, `src/reverse.rs`.
- **Packaging and release** — CI lint/test/docker build (the Dockerfile builder caches compiled dependencies in a BuildKit cache mount, copied into the layer); Linux release binaries have a glibc 2.35 floor; tagged releases build six platform archives (with `CONDUIT_RELEASE_VERSION` set from the tag; the tag's `X.Y.Z` base must equal the `Cargo.toml` version (the build fails otherwise)), SHA256SUMS, and a multi-arch GHCR image; a tag with a `-` suffix is published as a GitHub pre-release. Start: `.github/workflows/release.yml`. Files: `.github/workflows/ci.yml`, `Dockerfile`, `.dockerignore`.
- **User documentation** — marketing README with quick start, basic and advanced user guides, MITM CA guide, sizing, and Docker guide. Start: `README.md`. Files: `docs/`, `LICENSE`.
- **Test harnesses** — unit-test helpers and the integration mock `ssh`/`ssh -D` harness. Start: `tests/common/mod.rs`. Files: `tests/common/mock_ssh.rs`, `src/test_support.rs` (the engine's `test-support` fixtures plus `direct_dialer`), `tests/`.
- **CLI family contract** — test that shared flags keep the family's names, value names, env vars, help text, and defaults. Start: `tests/cli_contract.rs`.

## Child DOX Index

- (none) — single-crate project; the root covers every folder. `src/`, `tests/`, `docs/`, and `.github/` were assessed and left without a child doc (see Project Contracts).
