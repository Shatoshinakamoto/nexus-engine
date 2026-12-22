# 2026-12-22_185833Z_ci-rust-toolchain_4bbd624 — Container files on the pinned Rust release: the check, two image builds, the STUN server image run as documented, IPv4 a

- **Date (UTC) / duration:** 2026-12-22T18:58:33Z / 1500.0 s
- **Requested by / task or thread:** thread: Learn big-model speed tricks from TPU video
- **Commit / branch / PR:** 4bbd624cb8f49614b5f67be9618c8814c1c66d29 / main
- **Area / components under test:** ci-rust-toolchain (integration test)
- **Machine:** cloud container

## What was tested and why

The coordinator asked to move deploy/nexus-stuns/Containerfile from Rust 1.90 to the pinned release, by digest, and to let the weekly pin check cover container files. Tested: that the check sees a container file that is behind; that the weekly job downloads every file it needs; that the STUN server image can be built again; that a build stops when its image brings another compiler; that the image runs the way its page says; and the two problems found on the way (the missing second build context, and a documented command that did not start on Linux).

## How it was run

Container engine: a private Docker daemon in the cloud container. For the complete builds only the base image was replaced by a copy that also trusts this machine's network proxy and holds a cache of the crates; the container file itself was used unchanged. The compiler check was tried with the real base image and without any network. The Dockerfile of the engine was not built completely here: only its first steps were (CI builds it on every run). IPv6: QEMU with the Ubuntu kernel 6.8.0-163-generic and an initial ramdisk that holds the program and the test programs.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Check script: on the container files from before (main at c19457e8a) `check` and `freshness` end with exit code 1 and name both files; on the new files both pass. The weekly job's own download list, taken from the workflow and checked out from a commit, gives the four files that the script needs, and the script passes there; without one of them it ends with exit code 2.
Unit tests: Python 3.11 and 3.13, 341 tests each, 335 passed, 6 skipped, 0 failed. They contain 41 tests of the script, 15 of the workflow and 4 of the build commands. 34 of 34 forbidden changes (old Rust, moving tag, no digest, other registry, no comparison of the compiler, a forgotten file, more rights for the job, ...) are refused, and the unchanged files pass.
Image build (Docker): with the new Rust image alone the build of deploy/nexus-stuns/Containerfile stops, because Cargo cannot read the manifest of the nexus-database repository. With that folder as second build context it works: exit 0 after 61 s, 42.8 MB. Without the option the build asks Docker Hub for an image called nexus-database (image-build-without-the-second-folder.log).
Compiler check inside the builds: 10 of 10 cases. In both container files the pin as committed and a pin file with Windows line ends pass; another release, a moving channel and a missing pin file stop the build.
Image run: the three documented commands on a read-only disk, without capabilities and with no-new-privileges. User 10001, effective and bounding capabilities 0, NoNewPrivs 1, writing outside the key volume fails, the key file is 0600 and stays the same after a restart, public mode does not answer a private address, lab mode answers, SIGTERM ends it with exit code 0.
IPv4 and IPv6 on one port: this cloud machine has no IPv6, so the program from the image was started in a small virtual machine with an Ubuntu 6.8 kernel. Before the fix: 'cannot bind a --listen address', exit code 1. After: both sockets are open. The new unit test and the new test of the program pass there, with IPv4 and IPv6 clients.
Rust: cargo fmt -- --check and cargo clippy --workspace --all-targets with warnings as errors: exit 0. nexus-swarm: 163 passed, 0 failed.
Base image: the UBI 9 micro build pinned before (2026-11-12) has two open advisories in glibc according to Red Hat's catalog (CVE-2026-136270, CVE-2026-84243, fixed by RHSA-2026:110819); the new build (2026-12-16) has none. OSV.dev lists no advisory for socket2 0.6.5, tokio 1.54.1 and actions/checkout 7.0.1. zizmor 1.33.1: no findings with its normal rules.
Which log belongs to what: image-run.log and the first part of image-run-documented.log are from the image before the fix for IPv4 and IPv6 and before the new UBI build; image-run-final.log is the state of the commit named here.

passed 833, failed 0, skipped 12; duration 1500.0 s.

## Failures and analysis

None in the final runs. Found and fixed on the way: Rust 1.100.1 alone did not make the image buildable (second build context missing); the documented command with 0.0.0.0:3478 and [::]:3478 did not start on Linux; two pages said that UBI micro has no shell, but it has bash (the heading in image-run.log still shows that wrong expectation); the first version of the new program test expected one counter line for both addresses, but there is one for each.

## Verdict: pass

Every check passes on the merged code, and the image does what its page says.

## How to reproduce

python3 -I scripts/rust_toolchain.py check; python3 -m unittest tests.test_rust_toolchain tests.test_rust_pin_age_workflow tests.test_image_build_commands; docker build --build-context nexus-database=../nexus-database -f deploy/nexus-stuns/Containerfile -t nexus-stuns:dev . and the run commands of docs/commands/nexus-stuns.md; cargo test --locked -p nexus-swarm (on a computer with IPv6 the two new tests also ask over IPv6); python3 -I logs/mutate.py.txt <checkout> for the forbidden changes

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/after-the-change.log`: log of the run
- `logs/logs/before-the-change.log`: log of the run
- `logs/logs/build-commands-before.log`: log of the run
- `logs/logs/clippy-workspace.log`: log of the run
- `logs/logs/fmt.log`: log of the run
- `logs/logs/forbidden-changes.log`: log of the run
- `logs/logs/guard-step.log`: log of the run
- `logs/logs/guard.sh.txt`: log of the run
- `logs/logs/image-build-full.log`: log of the run
- `logs/logs/image-build-new-rust-only.log`: log of the run
- `logs/logs/image-build-new-ubi.log`: log of the run
- `logs/logs/image-build-without-the-second-folder.log`: log of the run
- `logs/logs/image-run-documented.log`: log of the run
- `logs/logs/image-run-final.log`: log of the run
- `logs/logs/image-run.log`: log of the run
- `logs/logs/ipv6-kernel-image-program.log`: log of the run
- `logs/logs/ipv6-kernel-tests.log`: log of the run
- `logs/logs/lookups.log`: log of the run
- `logs/logs/mutate.py.txt`: log of the run
- `logs/logs/python311_all.log`: log of the run
- `logs/logs/python313_all.log`: log of the run
- `logs/logs/swarm-tests.log`: log of the run
- `logs/logs/ubi-micro.log`: log of the run
- `logs/logs/weekly-job-files.log`: log of the run
- `logs/logs/zizmor.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_185833Z_ci-rust-toolchain_4bbd624`
