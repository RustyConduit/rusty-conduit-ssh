# phase-0002 — Pin the new shared workflows and update the Docker build image

- Status: done
- Owner: executor
- Depends on: phase-0001
- Goal: CI and releases use the engine's workflows at commit 9aa1a7d396cfbcc099c7ee041b433ae2ecdf973a, and the image builds on current Debian.
- Done when: the Verify block exits 0
- Pattern to follow: .github/workflows/ci.yml:16

## Context
That engine commit moves the shared workflows to current actions and builds the Linux release binaries in an Ubuntu 22.04 container.
All three CLIs must pin the same commit, in ci.yml and release.yml.
The Dockerfile's builder stage compiles for the ubuntu:26.04 runtime stage, so a newer Debian (trixie, glibc 2.41) is fine: ubuntu:26.04 is newer still.

## Scope
- In: .github/workflows/ci.yml, .github/workflows/release.yml, Dockerfile, DOX.md
- Out: Cargo.toml, Cargo.lock, src/, tests/, the runtime stage's packages, users, and labels

## Sub-tasks
1. [done] Replace the pinned commit in both workflow files with 9aa1a7d396cfbcc099c7ee041b433ae2ecdf973a — done when: `grep -c 9aa1a7d396cfbcc099c7ee041b433ae2ecdf973a .github/workflows/ci.yml .github/workflows/release.yml` prints 1 for each
2. [done] Change `rust:1-bookworm` to `rust:1-trixie` in the Dockerfile — done when: the image builds and `--version` runs in it
3. [done] Update DOX.md where it names the pinned commit, bookworm, or the ubuntu-22.04 runners — done when: `grep -nE 'c9d353d|bookworm|ubuntu-22' DOX.md` finds nothing

## Verify
```sh
! git grep -nE 'c9d353d|bookworm' -- .github Dockerfile DOX.md && docker build -q -t rusty-conduit-ssh:goal-check . && docker run --rm rusty-conduit-ssh:goal-check --version && docker run --rm -v "$PWD:/repo" --workdir /repo rhysd/actionlint:latest .github/workflows/ci.yml .github/workflows/release.yml
```

## Escalate when
- the binary does not start in the runtime stage → stop, set Status: needs-human — reason: the exact error

## Log
- (append-only, one line per event)
- sub-task 1: replaced the pinned engine commit in ci.yml and release.yml
- sub-task 2: builder stage moved from rust:1-bookworm to rust:1-trixie
- sub-task 3: no edit needed; DOX.md names none of the commit, bookworm, or the ubuntu-22.04 runners

## Evidence
- (append-only: command → observed result)
- `grep -c 9aa1a7d396cfbcc099c7ee041b433ae2ecdf973a .github/workflows/ci.yml .github/workflows/release.yml` → 1 for each
- `docker build` (linux/arm64) then `docker run --rm rusty-conduit-ssh:goal-check --version` → `rusty-conduit-ssh 2.5.2-dev`
- `grep -nE 'c9d353d|bookworm|ubuntu-22' DOX.md` → no output
- Verify block → exit 0; actionlint reported nothing
