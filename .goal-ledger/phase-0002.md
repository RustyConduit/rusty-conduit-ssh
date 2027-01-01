# phase-0002 — Harden askpass prompt matching, LoginWatch stderr nonce/bounds, and secret zeroization (F-20, F-28, F-30)

- Status: done
- Owner: executor
- Depends on: phase-0001
- Goal: Prevent remote SSH banners from spoofing `LoginWatch` sentinels or OOMing `stderr`, tighten `askpass` prompt matching against PAM password-change and PIN prompts, bound password file reads, and zeroize password buffers.
- Done when: All new unit and integration tests for banner-spoof rejection, oversized-stderr bounds, tightened prompt matching, regular-file/size-capped `read_password`, and `check-pure-rust-crypto.py` pass under `cargo test --locked`.
- Pattern to follow: `src/askpass.rs:44-148`, `src/ssh.rs:815-855` (`LoginWatch`), and `tests/ssh_password_file.rs`.

## Context
- `LoginWatch::start` (`src/ssh.rs:820-845`) reads `ssh`'s `stderr` (which also prints untrusted remote `SSH2_MSG_USERAUTH_BANNER` lines) using unbounded `stderr.read_until(b'\n', &mut line)` and matches fixed strings `askpass::ANSWERED` and `askpass::UNANSWERED`. A malicious SSH server can spoof `UNANSWERED` (causing permanent `EXIT_FATAL` DoS on disconnect), spoof `ANSWERED`, or send a giant banner without newlines (OOM).
- `is_password_prompt` (`src/askpass.rs:136-148`) rejects only `"passphrase"`, `"yes/no"`, and `"new password"`, so it still matches PAM `"New UNIX password:"`, `"Retype new UNIX password:"`, `"New LDAP password:"`, and FIDO/PKCS#11 `"Enter PIN for ... password_keys/id_ed25519_sk:"`.
- `read_password` (`src/askpass.rs:73-91`) uses unbounded `std::fs::read(path)` without `is_file()` checks or zeroization.
- Both `zeroize = "1"` (1.9.2) and `getrandom = "0.4"` (0.4.4) are already in `Cargo.lock` (pure Rust, zero new transitive crates).

## Scope
- In: `Cargo.toml`, `Cargo.lock`, `src/askpass.rs`, `src/ssh.rs`, `tests/ssh_password_file.rs`
- Out: `src/parent_death.rs`, `src/config.rs`, `src/reverse.rs`, `DOX.md`, `docs/`

## Sub-tasks
1. [done] Add `zeroize = "1"` and `getrandom = "0.4"` to `Cargo.toml` and update `Cargo.lock` offline (`cargo check --offline`) verifying only those two lines are added under `rusty-conduit-ssh` and `python3 scripts/check-pure-rust-crypto.py` prints `PURE_RUST_CRYPTO_OK` — done when: offline build and crypto check exit 0 with no new crates in `Cargo.lock`.
2. [done] In `src/askpass.rs` and `src/ssh.rs`, generate a fresh 128-bit CSPRNG hex nonce (`getrandom::fill`) per `ssh` attempt, pass it via env var `RUSTY_CONDUIT_SSH_ASKPASS_NONCE`, include the nonce in the `ANSWERED` and `UNANSWERED` stderr sentinel lines emitted by `askpass`, and have `LoginWatch::start` match ONLY the attempt's exact nonce-prefixed sentinels (treating fixed/un-nonced lines as ordinary untrusted stderr) — done when: a unit/integration test verifies a remote banner emitting the old fixed sentinel string or a wrong nonce does NOT set `PROMPT_UNANSWERED` or `password_sent`, while genuine askpass output still sets them cleanly.
3. [done] Cap `LoginWatch` line reads in `src/ssh.rs:820-845` to `MAX_STDERR_LINE = 64 * 1024` bytes per line (reading via bounded buffer/chunks and discarding overflow bytes up to the next `\n` without unbounded allocation; forwarding bounded lines when `forward` is true) — done when: a unit test feeding >256 KiB without newlines followed by a newline and a valid sentinel does not OOM and still processes subsequent lines cleanly.
4. [done] Tighten `is_password_prompt` (`src/askpass.rs:136-148`) to also reject `"pin for"`, `"enter pin"`, `"retype"`, and prompts containing both `"new "` and `"password"` (e.g. `"New UNIX password:"`, `"New LDAP password:"`), while preserving all existing valid password prompts (`"user@host's password: "`, `"(user@host) Password: "`, `"Password:"`) — done when: unit tests verify all new rejection cases and all existing acceptance cases pass.
5. [done] Bound `read_password` (`src/askpass.rs:73-91`) with pre-open `fs::metadata(path)?.is_file()`, post-open `file.metadata()?.is_file()`, and `file.take(64 * 1024 + 1)`, returning `zeroize::Zeroizing<Vec<u8>>` (and using `Zeroizing` in `answer()`) — done when: unit tests confirm oversized files, directories, and (on Unix) `/dev/zero` are rejected cleanly without leaking password contents.
6. [done] Run phase verification — done when: every command in `## Verify` exits 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked -- askpass:: ssh::
cargo test --locked --test ssh_password_file
python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- Adding `zeroize = "1"` or `getrandom = "0.4"` changes any crate version in `Cargo.lock` beyond adding those two names under `rusty-conduit-ssh` → stop, set Status: needs-human — reason: paste the `Cargo.lock` diff.
- Any existing test in `tests/ssh_password_file.rs` expects the old un-nonced `ANSWERED`/`UNANSWERED` literal strings directly → stop, set Status: needs-human — reason: name the test and assertion so the planner can decide how to update it.

## Log
- (append-only, one line per event)
- sub-task 1: added `zeroize = "1"` and `getrandom = "0.4"` to `Cargo.toml`; `Cargo.lock` updated offline
- sub-task 2: each `ssh` attempt gets a 128-bit hex nonce in `RUSTY_CONDUIT_SSH_ASKPASS_NONCE`; the askpass helper puts it in front of both sentinel lines, and `LoginWatch` matches only those exact lines
- sub-task 3: `read_stderr_line` keeps at most `MAX_STDERR_LINE` bytes of each line, drops the rest up to the line ending, and ends a cut line with `\n`, so forwarded lines are bounded too
- sub-task 4: `is_password_prompt` also rejects prompts with "new " (covers "new password"), "retype", "pin for" and "enter pin"
- sub-task 5: `read_password` accepts only regular files (checked before and after opening) of at most 64 KiB, read into one preallocated `Zeroizing<Vec<u8>>` that `answer` extends without a copy
- sub-task 6: ran `## Verify` and the other DOX pre-commit checks; DOX pass: `DOX.md` is out of scope here, its password-login entry still holds but does not mention the nonce, the line cap or the file limits (phase-0004)

## Evidence
- (append-only: command → observed result)
- `cargo check --offline` → Finished; `git diff Cargo.lock` → only `+ "getrandom 0.4.4"` and `+ "zeroize"` under `rusty-conduit-ssh`; `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK
- `cargo test --locked -- askpass:: ssh::` → 35 passed (new: `nonces_are_128_bit_hex_and_fresh`, `login_watch_believes_the_helper`, `login_watch_ignores_lines_faked_by_the_server`); `cargo test --locked --test ssh_password_file` → 8 passed (new: `banner_cannot_fake_the_askpass_lines`, with the old fixed lines and a wrong nonce; existing tests unchanged)
- `cargo test --locked --lib -- ssh::` → 32 passed (new: `stderr_lines_are_capped` checks length and buffer capacity for a 320 KiB line; `login_watch_survives_an_endless_line` finds both sentinels after one)
- `cargo test --locked --lib -- askpass::` → 5 passed; `only_login_password_prompts_are_answered` has 9 new rejection cases and keeps all earlier cases
- `cargo test --locked --lib -- askpass::` → 7 passed (new: `password_file_size_is_capped` also checks that no error shows the content and that the buffer is not reallocated; `password_file_must_be_a_regular_file` covers a directory and `/dev/zero`)
- `cargo fmt --check` → exit 0; `cargo clippy --all-targets --locked -- -D warnings` → exit 0; `cargo test --locked -- askpass:: ssh::` → 39 passed; `cargo test --locked --test ssh_password_file` → 8 passed; `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK; `cargo test --locked` → all targets ok, 0 failed; `cargo doc --no-deps --locked` with `-D warnings` → exit 0
- `cargo check --lib --target x86_64-pc-windows-gnu` → exit 0; the same for `x86_64-unknown-linux-gnu` → could not run: no `x86_64-linux-gnu-gcc` here to build a dependency
