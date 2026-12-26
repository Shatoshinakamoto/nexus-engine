# `rust-toolchain.toml` (the pinned Rust release)

Pinned to one exact release on 2026-12-22. Before that day the file said `stable`.

## Overview

`rust-toolchain.toml` in the repository root names the one Rust release that builds this repository: **1.100.1**.
rustup reads the file for every `cargo` and `rustc` call made inside the checkout, so the CI runners, the owner's PC
and every development machine use the same compiler, the same clippy lints and the same rustfmt. The only other places
that name the release are the two container files, because rustup does not choose the image that a container build
starts from. A check compares them with this file.

Why an exact release: the name `stable` moves by itself every six weeks. On 2026-12-22 the clippy lint
`chunks_exact_to_as_chunks`, new in Rust 1.100, failed `main` with no code change, and a cloud machine whose
`stable` was still Rust 1.97 reported the same code as clean ([changelog](../CHANGELOG.md), 2026-12-22). With an
exact release the compiler changes only in a commit that someone makes, checks and can undo.

A pin has one cost: it does not update itself. The section "How and how often to raise it" and the command
[`scripts/rust_toolchain.py`](../commands/rust-toolchain.md) are there so that the pin does not grow old.

## Location, format, precedence and reload

- **Location:** `rust-toolchain.toml` at the repository root. It is the only toolchain file in the repository. A
  test fails when a second one appears in a sub-folder (see Tests).
- **Format:** TOML with one `[toolchain]` table
  ([rustup book, "Overrides"](https://rust-lang.github.io/rustup/overrides.html), read on 2026-12-22).
- **Precedence:** rustup uses the first of these that is set:
  1. a name on the command line, such as `cargo +nightly build`;
  2. the environment variable `RUSTUP_TOOLCHAIN`;
  3. a folder override made with `rustup override set`;
  4. this file (the toolchain file closest to the current folder wins);
  5. the machine's default toolchain.

  So 1 to 3 go around the pin. Use them only on purpose. A file named `rust-toolchain` (the old name, without
  `.toml`) in the same folder would also be used instead of this file; the check script refuses it.
- **Reload:** the file is read on every `cargo`, `rustc`, `cargo fmt` and `cargo clippy` call. Nothing has to be
  restarted.
- **A release that is not installed yet:** the first `cargo` or `rustc` call downloads it and then runs. If the
  download fails, the call fails. rustup never falls back to another compiler (both cases were tried on 2026-12-22,
  see Test evidence).

## Keys

| Key | Type | Value here | Allowed here | Required | Description | Security impact |
|---|---|---|---|---|---|---|
| `toolchain.channel` | string | `"1.100.1"` | One exact release `X.Y.Z`. rustup itself also takes `stable`, `beta`, `nightly`, `X.Y` and dated names; this repository does not. | yes | The release that rustup installs and runs. | An exact release means one known, reviewed compiler for every build (NIST SP 800-218 PO.3 and PW.6, NIST SP 800-53 CM-2 and SA-10). A moving name lets the compiler, and with it the lint rules and the generated code, change with no commit. Recommended value: the newest stable release, raised as described below (NIST SP 800-53 SI-2). |
| `toolchain.components` | list of strings | `["rustfmt", "clippy"]` | rustup component names | yes, with at least these two | Parts installed in addition to the profile. | rustfmt and clippy come from the same release as the compiler, so the format and lint rules are pinned with it. The CI steps `cargo fmt -- --check` and `cargo clippy` need both. |
| `toolchain.profile` | string | `"minimal"` | `minimal`, `default`, `complete` | no (without it rustup uses the profile set on the machine) | The base set that rustup installs. | `minimal` is rustc, cargo and rust-std only, so build machines download and keep the least (least functionality, NIST SP 800-53 CM-7). |
| `toolchain.targets` | list of strings | not set | rustup target names | no | Extra platforms for cross-compiling. | Not needed today: every workflow builds for the platform it runs on. If a cross build is added, add the target here and not in a workflow, so there is still one place. |
| `toolchain.path` | string | not set | must stay unset | no | A folder with a custom toolchain. It cannot be combined with `channel`. | Would replace the pinned release by an unchecked local compiler. The check script and the CI test refuse the key (CWE-426). |

No value in this file is a secret, and none comes from the environment or a secrets manager.

## Who reads it

| Where | How Rust gets there | Follows the pin |
|---|---|---|
| [`release.yml`](release-workflow.md) (Linux, macOS, Windows) and [`workflow-v1-smoke-once.yml`](workflow-v1-smoke-workflow.md) | `rustup toolchain install` without a name installs the release of this file. | yes |
| CI jobs `rust` and `e2e` in `ci.yml` | The step `dtolnay/rust-toolchain@stable` installs the newest stable release and sets `CARGO_INCREMENTAL=0`. Every `cargo` call then runs inside the checkout, so rustup takes the release from this file and downloads it first when it is not the installed one. | yes |
| CI job `desktop` in `ci.yml`, and `claude-desktop.yml` | No install step. The runner's own rustup follows this file. | yes |
| CI job `fuzz` in `ci.yml` | The two fuzz steps set `RUSTUP_TOOLCHAIN: nightly`, because `cargo fuzz` needs options that only the nightly compiler has. `cargo install cargo-fuzz` in that job runs without the variable and uses the pin. | no, on purpose, for the fuzz steps only |
| The owner's PC and every machine with rustup | Any `cargo` call in the checkout: `make lint`, `make test`, `scripts/windows/run-rust-validation.ps1` and so on. | yes |
| The sibling `../nexus-database`, built as a path dependency | Built by this workspace's `cargo`, so by this release. | yes |
| `Dockerfile` (engine image) and `deploy/nexus-stuns/Containerfile` (STUN server image) | The build starts from the official image `rust:1.100.1-bookworm`, pinned by digest, which brings this release. The first step of the build compares its compiler with this file and stops when they differ. | yes, by hand: change the tag and the digest together with the pin. `rust_toolchain.py check` and CI fail when somebody forgets. |
| The CI of the `nexus-database` repository itself | Its workflow names its own release (1.97.0 on 2026-12-22). | no, separate repository |

The install step of the jobs `rust` and `e2e` still says `stable`. That release is installed but not used for builds in the
checkout; the step stays because it also sets `CARGO_INCREMENTAL=0` and makes sure rustup is present. Passing the
pinned version to that step is a change to the workflow file, which the owner reviews
([CI workflow page](./ci-workflow.md), "Changing it safely").

## How and how often to raise it

Rust publishes a stable release every six weeks, on a Thursday, and point releases in between when a bug or a
security problem needs one. Counting on from 1.95.0 (2026-04-16) and 1.100.0 (2026-11-12), the next ones are
expected on **2026-12-24 (1.101.0)** and **2027-02-04 (1.102.0)**.

**How often.** Raise the pin within **14 days** of every stable release, feature release or point release. Raise
it **at once** when the release fixes a security advisory in rustc, cargo or the standard library. Advisories are
announced on the [Rust blog](https://blog.rust-lang.org/) and under the
[Rust security policy](https://www.rust-lang.org/policies/security). Do not skip a release: a pin that is two
feature releases behind is always reported as stale.

**How to see that it is time.** The workflow ["Rust pin age"](rust-pin-age-workflow.md) runs every Friday and turns
red when the pin has been behind for more than 14 days, or is two or more feature releases behind. It runs
`python3 -I scripts/rust_toolchain.py freshness`; run the same command before a local replay of the Rust CI steps
and whenever you touch this file.

**Steps** (one commit):

1. Read the announcement of the new release on the Rust blog. Note security fixes and new lints.
2. Change `channel` in `rust-toolchain.toml` to the new exact release. Update the "Pinned on" date and the "next
   expected" dates in the comments of that file and in this page.
3. Look up the digest of the official image of that release and put the new tag **and** the new digest into the `FROM`
   line of `Dockerfile` and of `deploy/nexus-stuns/Containerfile`, with the date of the look-up in the comment above it:

   ```bash
   docker buildx imagetools inspect docker.io/library/rust:X.Y.Z-bookworm   # the line "Digest: sha256:..."
   ```

   Take the digest at the top, which stands for all processor types, not one of the list below it. If Docker Hub does
   not have the image yet, wait for it: the pin, the images and the lint fixes go in together. In the same step, look for
   a newer build of the image that the STUN server runs in, and put its digest into the second `FROM` line of
   `deploy/nexus-stuns/Containerfile`:

   ```bash
   docker buildx imagetools inspect registry.access.redhat.com/ubi9/ubi-micro:latest
   ```
4. In the repository root run:

   ```bash
   python3 -I scripts/rust_toolchain.py check     # the first call downloads the new release
   cargo metadata --locked --format-version 1 > /dev/null
   cargo fmt -- --check
   cargo clippy --workspace --all-targets --keep-going -- -D warnings
   ```

   `--keep-going` shows every new lint in one pass. Fix them in the same commit, then run the tests of the crates
   you changed. Run the whole CI replay when the announcement names changes in behaviour. CI builds the engine image
   on every run; build the [STUN server image](../commands/nexus-stuns.md#container-image) yourself when you can.
5. If you changed code, check the minimum version too: `cargo +1.95.0 check -p <crate> --all-targets --locked`
   (`rust-version` in `Cargo.toml` is 1.95; install it once with `rustup toolchain install 1.95.0 --profile minimal`).
6. Add an entry to `docs/CHANGELOG.md`, and one to `docs/SECURITY-LOG.md` when the release fixes an advisory.
   Archive the run in `HistoryTest/`.

Because the same release runs everywhere, a clean local run of these commands is what CI will see.

If a release cannot be taken within 14 days, for example because a compiler bug breaks this workspace, record that
as an accepted risk in `docs/SECURITY-LOG.md` with the reason and a date to look again. Do not answer a stale pin
with a larger `--max-age-days`.

## What happens on each machine when the pin changes

- The next `cargo` or `rustc` call in the checkout downloads the new release: rustc, cargo, rust-std, rustfmt and
  clippy. It took about 10 seconds in the cloud container on 2026-12-22. Nobody has to run `rustup update`.
- The first build after that compiles everything again, because build output of another compiler version cannot be
  reused. The old output stays in `target/` until someone deletes it. On a small disk, delete `target/` first.
- The pin names a release, not a platform. rustup adds the machine's default host, as it did for `stable`; on Windows
  that is the Visual Studio (msvc) one unless somebody ran `rustup set default-host`
  ([rustup book](https://rust-lang.github.io/rustup/installation/windows.html), read 2026-12-22). When a run on a PC
  with a GNU default needs the msvc compiler, name the pinned release with its host:
  `$env:RUSTUP_TOOLCHAIN = "1.100.1-x86_64-pc-windows-msvc"`. The name `stable-x86_64-pc-windows-msvc` leaves the pin;
  `rust_toolchain.py check` reports that as soon as `stable` is another release.
- The Speed up card in NEXUS Desktop is not affected by the pin. On a Windows PC with a GNU default it sets
  `RUSTUP_TOOLCHAIN` to an installed msvc toolchain for its own run, and that variable beats this file. The card
  leaves a variable that the person set alone ([Speed up card](../features/fast-anything.md)).
- A machine that cannot reach `static.rust-lang.org` cannot fetch the release, and every `cargo` call in the
  checkout fails until it can. To install it ahead of time, run `rustup toolchain install` inside the checkout
  (with no name, rustup installs what this file asks for).
- In rustup 1.29, `rustup show` and other `rustup` commands still install a missing release, with a warning that
  this will end. The rustup team wrote on 2026-07-03 (Inside Rust blog, "Rustup update: our plans for the 1.30
  release cycle") that rustup 1.30 keeps the automatic install for `cargo` and `rustc` and drops it for the other
  `rustup` commands. `rustup toolchain install` works in both.

## How it is secure

Threat model: the compiler is part of the build's supply chain. What it builds is run by users, and its lints
decide whether CI is green. The risks are a compiler that changes without review, a compiler that stays old, and a
second, unnoticed place that decides the version.

| Threat | Control | Reference |
|---|---|---|
| The compiler changes between two builds of the same commit | One exact release in a tracked file; the same file is read by CI and by local builds. | NIST SP 800-218 PO.3 and PW.6, NIST SP 800-53 CM-2 and SA-10, SLSA (repeatable builds) |
| Someone writes `stable`, `nightly`, `1.100` or a `path` to a local compiler into the file | `tests/test_rust_toolchain.py` (run by CI on every push) accepts only `channel = "X.Y.Z"` and no `path`. | CWE-20, CWE-426, NIST SP 800-53 CM-3 |
| The pin grows old and misses compiler or standard-library fixes | The rule above (14 days; at once for an advisory) and the [weekly workflow](rust-pin-age-workflow.md), which runs `rust_toolchain.py freshness` and turns red on a stale pin. | NIST SP 800-53 SI-2, CWE-1104 |
| A second toolchain file, a legacy `rust-toolchain` file, or `RUSTUP_TOOLCHAIN` quietly overrides the pin | A test fails on a second toolchain file. `rust_toolchain.py check` refuses the legacy file and compares the compiler that really starts in the checkout with the pin. | NIST SP 800-53 CM-2 |
| A container build uses another compiler, or an image that somebody moved to other code | Both container files name the official image of this release with its SHA-256 digest, so the registry can deliver only that image. `rust_toolchain.py` refuses every other form, in CI and once a week. The build itself stops when the compiler in the image is not the pinned one. | CWE-829, NIST SP 800-161 SR-3, NIST SP 800-53 CM-2 |
| The pinned release cannot be downloaded | rustup stops with an error. It does not build with another compiler. | fail closed |
| The download is tampered with | rustup downloads over HTTPS from `static.rust-lang.org` and checks the SHA-256 that the release manifest lists for each part. This is rustup's own protection; the repository adds none. | NIST SP 800-53 SI-7 |

This page describes controls. It is not a statement that the project meets any of these standards; that needs a
formal assessment.

## Complete example

```toml
[toolchain]
# The pinned release: one exact version.
channel = "1.100.1"
# Needed by `cargo fmt -- --check` and `cargo clippy` in CI.
components = ["rustfmt", "clippy"]
# rustc, cargo and rust-std only.
profile = "minimal"
```

## Dependencies

| Name | Version | Purpose | Check |
|---|---|---|---|
| Rust (rustc, cargo, rust-std, rustfmt, clippy) | 1.100.1 | Builds, formats and lints the workspace. | 2026-12-22: the stable channel manifest names 1.100.1 (published 2026-11-27) as the newest stable release. The Rust blog announcement of 1.100.1 describes one fix, a regression in type inference for `Iterator`; the blog's feed, which goes back to 2026-10-15, lists no security advisory after it. |
| rustup | 1.29.4 in the cloud container | Reads this file and installs the release. | Released 2026-12-17 (Rust blog). Any rustup from 1.23 on reads this file format. |

## Limitations and known risks

- **The container files carry the release a second time.** They have to be changed by hand with every raise. A test, the
  check script and the weekly workflow report a file that was forgotten.
- **The builder images do not get newer Debian packages between two raises.** A digest never changes, so the image stays
  as it was on the day of the look-up. The images are used only to compile; the engine image and the STUN server image
  take their programs from it and nothing else.
- **CI does not build the STUN server image.** It builds the engine image on every run (job `container-smoke`).
- **Other images are not checked.** The Node images of `Dockerfile` have a tag that moves and no digest, and nothing says
  when the UBI image of the STUN server is old.
- **The weekly check reports; it does not raise the pin.** A red run blocks nothing, so somebody has to act on it
  ([its page](rust-pin-age-workflow.md), Limitations).
- **The freshness check knows only the date of the newest release.** A point release restarts its day count. The
  second rule (two feature releases behind is stale) bounds this: a pin can be reported as merely "behind" for one
  release cycle, about six weeks, at most.
- **The install step of the jobs `rust` and `e2e` in `ci.yml` still names `stable`**, and `dtolnay/rust-toolchain@stable` is a branch of a
  third-party action, not a commit (see the [CI workflow page](./ci-workflow.md), Known risks).
- **`cargo +name`, `RUSTUP_TOOLCHAIN` and `rustup override set` go around the pin.** `rust_toolchain.py check`
  shows the last two as a mismatch when it is run the same way as the build.
- **The fuzz job uses a moving nightly.** That is needed for the sanitizers and is outside this pin.
- **The first build after a change takes longer** and needs disk space for a second set of build output.

## Troubleshooting

| Message or symptom | Cause and fix |
|---|---|
| `error: toolchain '1.100.1-...' is not installed` | Automatic install is switched off (`RUSTUP_AUTO_INSTALL=0`) or this is a `rustup` command in a newer rustup. Run `rustup toolchain install` inside the checkout. |
| `error: could not download file from 'https://static.rust-lang.org/...'` | No network, or a proxy blocks the host. Fix the network; do not switch to another compiler to get past it. |
| `info: syncing channel updates for 1.100.1-...` on the first `cargo` call | Normal: rustup downloads the pinned release once. |
| `failed to install component: ... detected conflict: 'bin/cargo-clippy'` | Two programs made the first `cargo` call at the same moment and both installed the release. Run `cargo --version` once in the checkout, alone, and start again. The end-to-end jobs in `ci.yml` have a step for this since 2026-12-26. |
| Everything compiles again after a pull | The pin changed. This happens once per raise. |
| `rust_toolchain.py check` says `rustc in this checkout is X, not the pinned Y` | `RUSTUP_TOOLCHAIN` is set, a folder override exists (`rustup override list`), or Rust was installed without rustup. Remove the override or install rustup. |
| `ERROR ... a file named rust-toolchain lies next to rust-toolchain.toml` | Delete the file `rust-toolchain`; rustup would use it instead of the pin. |
| `tests/test_rust_toolchain.py` fails with `channel must be one exact release` | Someone wrote a moving name into the file. Write the exact release back. |
| `rust_toolchain.py freshness` prints `STALE`, or the workflow "Rust pin age" is red | A newer stable release is out for too long. Follow "How and how often to raise it". |
| clippy fails on `main` right after a raise | The new release has a new lint. Fix it in the commit that raises the pin (step 4); do not lower the pin to hide it. |
| `rust_toolchain.py check` says that an image `brings Rust X, but rust-toolchain.toml pins Y` | A container file was not raised together with the pin. Do step 3. |
| An image build stops at the step `RUN tr -d '\r' < /tmp/rust-pin.toml ...` with exit code 1 | The digest in the `FROM` line belongs to another Rust release than the pin. Look up the digest again (step 3). |

## Tests

`tests/test_rust_toolchain.py` (41 tests, run by the CI job "E2E suite validation" with `unittest discover`). The
class `PinInThisRepository` is the gate for this file: the channel is one exact release, rustfmt and clippy are
listed, the minimum Rust in `Cargo.toml` is not newer than the pin, no second toolchain file exists, both container files
build with the image of this release, no other container file uses Rust, and the step that compares the compiler in an
image with the pin stops for every other compiler.

```bash
python3 -I -m unittest discover -s tests -p "test_rust_toolchain.py"
```

## Test evidence

- [`HistoryTest/runs/2026-12-22_131800Z_ci-rust-toolchain_a959317/`](../../HistoryTest/runs/2026-12-22_131800Z_ci-rust-toolchain_a959317/RUN.md): the 30 unit tests on Python 3.11 and 3.13,
  `check` and `freshness` on the real pin, the lock check, format check and whole-workspace clippy under Rust
  1.100.1, and how rustup behaves when the pinned release is missing (it installs it on the first `cargo` call, and
  it stops when automatic install is off or the download server cannot be reached).
- [`HistoryTest/runs/2026-12-22_140326Z_ci-rust-toolchain_c0a1c1c/`](../../HistoryTest/runs/2026-12-22_140326Z_ci-rust-toolchain_c0a1c1c/RUN.md): a GitHub-hosted
  runner with no Rust install step takes the release from this file by itself (10 seconds, then 683 desktop tests
  pass), and the lock, format, clippy, Python and docs checks pass on the tree merged with `main`.
- [`HistoryTest/runs/2026-12-22_185833Z_ci-rust-toolchain_4bbd624/`](../../HistoryTest/runs/2026-12-22_185833Z_ci-rust-toolchain_4bbd624/RUN.md): both container
  files on the pinned release. The builds stop for another release, a moving channel and a missing pin file (10 of 10
  cases), and the STUN server image builds and runs as its page says.
