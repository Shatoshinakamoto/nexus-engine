# `.github/workflows/release.yml`: the terminal programs of a release

*Rewritten 2026-12-26. The file has a comment on every setting; this page is the reference.*

## Overview

A pushed tag `v*` builds the five terminal programs (`nexus-proxy`, `nexus-runtime`, `nexus-ollama`, `nexus-ir`,
`nexus-ternary`) for Linux, macOS and Windows, packs them with the README and the licence files, and attaches the archives
to the GitHub release of that tag. The installers of NEXUS Desktop are made by
[`claude-desktop.yml`](claude-desktop-workflow.md).

What changed on 2026-12-26, and why: the Linux job ran on `ubuntu-latest`. GitHub moved that name to Ubuntu 26.04 in
autumn 2026, so the Linux programs of `v0.1.0-alpha.4` need glibc 2.43 and start only on the newest systems. The job runs on
a fixed older image now, and a check stops the release when a program needs a newer glibc than we promise.

## Which Linux systems the files run on

The promise is **glibc 2.39 or newer**, on x86-64. It is one constant, `PROMISED` in
[`scripts/check_glibc.py`](../commands/check-glibc.md).

| Runs | glibc | Does not run | glibc |
|---|---|---|---|
| Ubuntu 24.04 and newer | 2.39 | Ubuntu 22.04 | 2.35 |
| Debian 13 | 2.41 | Debian 12 | 2.36 |
| RHEL 10 and its rebuilds | 2.39 | RHEL 9 and its rebuilds | 2.34 |
| SUSE Linux Enterprise 16.1 | 2.40 | SUSE Linux Enterprise 15 SP7 | 2.38 |

Versions from the [list of distributions by Songdongsheng](https://songdongsheng.github.io/2020/02/16/linux-kernel-and-gnu-c-library-version-of-common-linux-distributions),
read on 2026-12-26. On a system in the right half, build from source.

Ubuntu 22.04 would reach older systems, but GitHub removes that image on 2027-04-17
([announcement](https://github.com/actions/runner-images/issues/14254)). So 24.04 is the oldest image that stays.

## How it works

```mermaid
flowchart LR
  T[tag v* pushed, or started by hand for a tag] --> L[Linux: ubuntu-24.04]
  T --> M[macOS: macos-latest]
  T --> W[Windows: windows-latest]
  L --> G{glibc 2.39 enough?}
  G -- no --> X[red, nothing is published]
  G -- yes --> P[publish: SHA256SUMS.txt, upload]
  M --> P
  W --> P
```

Each build job checks out the tag and, beside it, the repository nexus-database (the crate `nexus-nxdb` takes its code from
there), installs the Rust release of [`rust-toolchain.toml`](rust-toolchain.md), builds with
`cargo build --release --locked --workspace` and packs `nexus-engine-<target>.tar.gz` or `.zip`. `publish` starts only when
all three have passed. It writes `SHA256SUMS.txt` over the three archives and uploads the four files. If the release does not
exist yet, it is made as a pre-release with generated notes.

## Location, format and reload

| Question | Answer |
|---|---|
| Where | `.github/workflows/release.yml` |
| Format | YAML (GitHub Actions workflow), with comments |
| Precedence | GitHub uses the copy **in the tag** when the tag is pushed. A start by hand uses the copy of the branch or tag chosen under "Use workflow from". |
| Reload | A change applies to tags made after it. |
| Secrets | None beyond the run's own token. |
| Privileges | GitHub-hosted runners, the runner's normal user. |

## Keys

| Key | Type | Value here | Required | What it does | Security impact |
|---|---|---|---|---|---|
| `on.push.tags` | list | `v*` | yes | A pushed tag starts the build. | Only people who may push tags can start it. Nothing runs for a pull request, so code of a fork never gets here (CWE-829). |
| `on.workflow_dispatch.inputs.tag` | string | none | yes, by hand | The tag to build again. | It reaches the shell as an environment variable, never as script text (CWE-78). |
| `permissions` (top level) | object | `contents: read` | yes | The token of the build jobs may only read. | A build script of a third-party crate cannot change a release (NIST SP 800-53 AC-6, CWE-829). Before 2026-12-26 every job could write. |
| `jobs.publish.permissions` | object | `contents: write` | yes | Lets this one job create the release and upload. | The job runs no code of the repository or of a crate. |
| `env.CARGO_INCREMENTAL` | string | `"0"` | no | No files for incremental builds. | None; saves disk space. |
| `jobs.build-binaries.timeout-minutes` | number | `180` | no | Ends a stuck build. Measured: 60 min on Windows and 21 on Linux on 2026-12-17; the Linux build alone took 34 on 2026-12-26. | Bounded use of runner time (CWE-400). |
| `matrix.include[].os` | string | `ubuntu-24.04`, `macos-latest`, `windows-latest` | yes | The machine for each system. | The Linux image decides the oldest glibc. **Never `ubuntu-latest`**: a test refuses it. |
| `matrix.include[].target`, `.archive` | string | `linux-x86_64` `tar.gz`, `macos-aarch64` `tar.gz`, `windows-x86_64` `zip` | yes | Name and form of the archive. | None. |
| checkout `ref` | string | the tag | yes | Builds the tagged commit, also when started by hand from a branch. | The files belong to the tag they are attached to. |
| checkout `persist-credentials` | boolean | `false` | yes | Leaves no token on the disk. | Build scripts cannot read it (CWE-522). |
| action pins | commit ids | `checkout` v7.0.1, `upload-artifact` v7.0.2, `download-artifact` v8.0.2 | yes | Which code the actions are. | A tag can be moved to other code, a commit id cannot (SLSA, NIST SP 800-161 SR-3). All three are GitHub's own. |
| `cargo build --locked` | flag | set | yes | Builds exactly the crates of `Cargo.lock`. | An unreviewed crate version cannot get in (CWE-494). The build stops when nexus-database needs a crate that the lock file does not have. |
| cache | | none | | Every release is built from nothing. | Nothing that another run has stored gets into a release. |
| glibc step | command | `check_glibc.py <package folder>` | yes | Stops the job when a program needs more than the promise. | Fails closed: a file it cannot judge is an error, too (CWE-636). |

No value in this file is a secret. The token comes from GitHub for each run.

## How it is secure

Threat model: what could change the files between the reviewed commit and the person who downloads them? A crate or an action
with bad code, a cache filled by another run, and a tag that is moved.

- Third-party code (crates and their build scripts) runs only in jobs whose token can read and nothing else.
- Actions are pinned to commits, crates to the lock file with its checksums, Rust to one exact release.
- There is no cache.
- `SHA256SUMS.txt` lets a person check that a download is complete. **It does not prove who made the files**: they are not
  signed, and somebody who could replace an archive could replace the list as well.

This page describes controls. It is not a statement that the project meets any of these standards; that needs a formal
assessment.

## How to use it

```bash
git tag -a v0.1.0-alpha.6 -m "NEXUS Engine v0.1.0-alpha.6"
git push origin v0.1.0-alpha.6
```

Only the owner decides about a release. Before that, a complete green run of [`ci.yml`](ci-workflow.md) on the same commit is
needed. To check a download:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

**A tag from before 2026-12-26 cannot be built again with this file**, because the check script is missing in that commit:
the glibc step stops with "No such file". Start the workflow from the old tag instead ("Use workflow from: Tags"), which
uses the old copy of this file, or make a new tag.

## Dependencies

| Name | Version | Purpose | Check |
|---|---|---|---|
| `actions/checkout` | v7.0.1, `3d3c42e5aac5ba805825da76410c181273ba90b1` | Downloads the tagged commit. | The same commit as in `ci.yml` and `claude-desktop.yml`. |
| `actions/upload-artifact` | v7.0.2, `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | Hands the archive to `publish`. | The same commit as in `claude-desktop.yml`. |
| `actions/download-artifact` | v8.0.2, `9000827ccba6bdab643e8b6fd33ac0654aef8333` | Fetches the three archives. | OSV.dev, 2026-12-26: one advisory, GHSA-cxww-7g56-2vh6, for 4.0.0 to 4.1.2 only. None for the other two actions. |
| `gh`, `git`, `rustup`, `readelf` | of the runner image | Upload, clone, Rust, glibc check. | Maintained by GitHub with the image; not pinned here. |

## Limitations and known risks

- The files are not signed, and there is no provenance statement yet. TODO(security): `actions/attest-build-provenance` for
  the archives, together with the signing decision for the installers.
- nexus-database is taken from its `main`, not from a tag. The lock file fixes its third-party crates, not its own code.
- `macos-latest` and `windows-latest` still move, and nothing checks which version of macOS or Windows the files need. The
  check is about glibc only.
- Linux files exist for x86-64 only.
- The workflow has not published a release since the change. Its YAML, the check and the Linux build were tried without
  GitHub (see Tests).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Red at "The Linux programs start with the glibc we promise" with `TOO NEW` | The runner image or a crate changed. Read which file and which version the step names. Do not raise the promise to get green: people with older systems would find out only when the program does not start. |
| The same step, exit code 2 | The script could not judge a file, or it is missing in an old tag (see "How to use it"). |
| `failed to load manifest for dependency nxdb` | The step that clones nexus-database is missing or failed. |
| `the lock file ... needs to be updated but --locked was passed` | nexus-database needs a crate that `Cargo.lock` does not have. Update the lock file on `main` and make a new tag. |
| `publish` was skipped | One of the three builds failed or was cancelled. Nothing was uploaded. Fix the cause and run the failed jobs again. |

## Tests

`tests/test_check_glibc.py` (in the CI job "E2E suite validation"): the check itself, and that this file and
`claude-desktop.yml` build Linux files on `ubuntu-24.04` and run the check before the first upload.

Run of 2026-12-26 in an Ubuntu 24.04 container, outside GitHub:
[`2026-12-26_142216Z_claude-rust-installer_0392c51`](../../HistoryTest/runs/2026-12-26_142216Z_claude-rust-installer_0392c51/RUN.md):
the last three Linux steps of `claude-desktop.yml`, with the same check: 0 of 6 installed programs need more than glibc
2.39. The `publish` job was not run, because that would change a release.
