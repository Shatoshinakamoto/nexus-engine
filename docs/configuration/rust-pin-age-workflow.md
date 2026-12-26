# `.github/workflows/rust-pin-age.yml`: a weekly check that the Rust pin is not old

*Added 2026-12-22; the container files were added the same day. The file has a comment on every setting; this page is
the reference.*

## Overview

[`rust-toolchain.toml`](rust-toolchain.md) names one exact Rust release for every build. A pin does not move by
itself, so it can grow old without anyone noticing. Once a week this workflow compares the pin with the newest
stable Rust release and turns red when the pin has been behind it for more than 14 days, or is two or more feature
releases behind.

It also turns red when a container file (`Dockerfile`, `deploy/nexus-stuns/Containerfile`) does not build with the image
of the pinned release. `rustup` does not choose that image, so each container file names the release itself and can be
left behind.

It only reports. It never changes the pin or a container file, never pushes, and never opens a pull request or an issue.
Raising the pin stays a reviewed commit (steps:
[`rust-toolchain.toml`, "How and how often to raise it"](rust-toolchain.md)).

## How it works

```mermaid
flowchart LR
  A[Friday 06:17 UTC] --> D[one short job]
  B[by hand, Actions tab] --> D
  C[pull request that changes the pin, a container file, the script or this workflow] --> D
  D --> E[rust_toolchain.py freshness]
  E -- pin new enough and container files follow it --> F[green]
  E -- pin behind for more than 14 days --> G[red: raise the pin]
  E -- a container file has another release --> I[red: bring it to the pin]
  E -- could not find out --> H[red: age unknown]
```

The job downloads four files of the repository, `rust-toolchain.toml`, `Dockerfile`, `deploy/nexus-stuns/Containerfile`
and `scripts/rust_toolchain.py`, and runs [`rust_toolchain.py freshness`](../commands/rust-toolchain.md) with its normal
limit. The script asks `static.rust-lang.org` for the newest stable release and its date, and compares the container
files with the pin. The job needs no Rust, no container engine and no Python package.

What each result looks like:

| Exit code of the script | Job | Sentence at the top of the run |
|---|---|---|
| 0: the pin is the newest release, or has been behind for 14 days or less, and the container files follow it | green | none |
| 1: the pin or a container file is out of date | red | "The pinned Rust release or a container file is out of date", with the page to follow; the log of the step says which |
| 3: the newest release could not be read | red | "Could not find the newest Rust release": the age is unknown, so run it again |
| 2 or anything else: the pin file, a container file or the check is broken | red | "The Rust pin could not be read" |

The log of the step names the pinned release, the newest release and its date, the days left or passed, and for each
container file that is behind its name, the line and the image to use.

Example with the release expected on Thursday 2026-12-24 (1.101.0) and the pin left at 1.100.1: the runs on
2026-12-25 (day 1) and 2027-01-01 (day 8) are green and say how many days are left; the run on 2027-01-08 (day 15)
is red.

## Location, format and reload

| Question | Answer |
|---|---|
| Where | `.github/workflows/rust-pin-age.yml` |
| Format | YAML (GitHub Actions workflow), with comments |
| Precedence | A scheduled run uses the copy on `main`. A pull request run uses the copy in the pull request. No other file overrides it. |
| Reload | Merge a change to `main`. It applies from the next run. |
| Switch off | Actions tab, "Rust pin age", menu "...", Disable workflow. Or delete the file. |
| Secrets | None. |
| Privileges | A GitHub-hosted runner, the runner's normal user. The run's token may read the repository and nothing else. |

## Keys

| Key | Type | Default (GitHub) | Value here | Required | What it does | Security impact |
|---|---|---|---|---|---|---|
| `name` | string | file name | `Rust pin age` | no | Name shown in the Actions tab. | None. |
| `on.schedule[0].cron` | string, 5 fields, UTC | not set | `17 6 * * 5` | yes | One run every Friday at 06:17 UTC. Rust releases come out on Thursdays, so the first run after the 14 days is on day 15. | How long an old pin can go unnoticed (NIST SP 800-53 SI-2). GitHub delays or drops scheduled runs at the full hour when it is busy, so the minute is an odd one. |
| `on.workflow_dispatch` | object | not set | empty | no | Lets a person with write access start a run from the Actions tab. | It has no inputs, so nothing a person types reaches the script (CWE-78). |
| `on.pull_request.branches` | list | all branches | `[main]` | no | Runs for pull requests into `main`. | None. |
| `on.pull_request.paths` | list | all paths | this workflow, `rust-toolchain.toml`, `Dockerfile`, `deploy/nexus-stuns/Containerfile`, `scripts/rust_toolchain.py` | no | Runs only when one of these files changes, so a change to the check, or a raise that forgets a container file, is seen before it is merged. | `pull_request`, never `pull_request_target`: code from a fork gets a read-only token and no secrets (CWE-829). |
| `permissions` (top level) | object | repository default | `{}` | yes | Grants nothing to the workflow as a whole. | Least privilege (NIST SP 800-53 AC-6). Keep it empty. |
| `jobs.freshness.name` | string | job id | `Pinned Rust release is not out of date` | no | Name of the check on a pull request. | None. |
| `jobs.freshness.runs-on` | string | none | `ubuntu-24.04` | yes | GitHub-hosted runner image with Python 3.12 (the script needs 3.11 or newer). | A fixed image version instead of `latest`. |
| `jobs.freshness.timeout-minutes` | number | 360 | `5` | no | Ends a stuck run. | Bounded use of runner time (CWE-400). |
| `jobs.freshness.permissions.contents` | string | none after `permissions: {}` | `read` | yes | Lets the job download the four files. | The only permission granted. Do not add others: the job reports and never writes. |
| `steps[0].uses` | string | none | `actions/checkout` at a full commit id (v7.0.1) | yes | Downloads the files. | A commit id cannot be moved to other code, a tag can (CWE-829, NIST SP 800-161 SR-3). The same id is used in `ci.yml`; raise both together. |
| `steps[0].with.persist-credentials` | boolean | `true` | `false` | yes | Does not leave the token in the checkout. | Later steps cannot read it from disk. |
| `steps[0].with.sparse-checkout` | text, one pattern per line | whole repository | the pin file, the two container files and the script | no | Downloads four files instead of the whole repository. It must hold every file of `CONTAINER_FILES` in the script; a missing one ends the run with exit code 2, and a test compares both lists. | Less code on the runner (NIST SP 800-53 CM-7). |
| `steps[0].with.sparse-checkout-cone-mode` | boolean | `true` | `false` | yes, with file patterns | Reads the patterns as file names; the default mode takes folders only. | None. |
| `steps[1].run` | string | none | the script | yes | Runs the check, adds one fixed sentence for each kind of failure, and ends with the check's own exit code. | No text from the network or from an event is put into the sentences (CWE-117) or into the shell (CWE-78). `python3 -I` loads no module from the folder (CWE-427). |

There is no `concurrency` key. The job takes seconds and changes nothing, so two runs at once do no harm.

No value in this file is a secret, and none comes from the environment or a secrets manager.

## How it is secure

Threat model: the workflow runs by itself and reads a file from the internet. The questions are what it could change
if something went wrong, and whether a broken check could look healthy.

- **It cannot change anything.** `permissions: {}` at the top, `contents: read` on the one job, no secret, and no
  token left on disk (NIST SP 800-53 AC-6).
- **One action, pinned to a commit.** No package is installed (CWE-829, NIST SP 800-161 SR-3).
- **The internet file is untrusted.** The script reads two fields from it through strict patterns, over HTTPS from
  one fixed address, without redirects, with a size cap and a time limit
  ([details](../commands/rust-toolchain.md), Security).
- **It fails closed.** "Could not find out", a broken pin file and a missing program all turn the run red.
- **A test keeps it that way.** `tests/test_rust_pin_age_workflow.py` fails when someone adds a permission, a secret,
  another trigger, an action that is not pinned, a second command, or an option that loosens the 14 days.

This page describes controls. It is not a statement that the project meets any of these standards; that needs a
formal assessment.

## How to use it

Nothing to do in normal weeks. When the run is red, open it and read the sentence at the top:

1. "The pinned Rust release or a container file is out of date": read the log of the step. If the pin is behind, raise it
   with the steps on the [`rust-toolchain.toml` page](rust-toolchain.md). If a line starts with `STALE`, only the container
   file named there is behind: do step 3 of the same list.
2. "Could not find the newest Rust release": start the workflow again (Actions tab, "Rust pin age", Run workflow).

GitHub notifies the person who created the workflow or last changed its schedule, as far as their own notification
settings allow it
([GitHub docs](https://docs.github.com/en/actions/concepts/workflows-and-actions/notifications-for-workflow-runs),
read on 2026-12-22). Everybody else sees the result in the Actions tab.

The same check on your own machine:

```bash
python3 -I scripts/rust_toolchain.py freshness
```

## Complete example

The settings without the comments of the real file:

```yaml
name: Rust pin age
on:
  schedule:
    - cron: "17 6 * * 5"
  workflow_dispatch:
  pull_request:
    branches: [main]
    paths:
      - ".github/workflows/rust-pin-age.yml"
      - "rust-toolchain.toml"
      - "Dockerfile"
      - "deploy/nexus-stuns/Containerfile"
      - "scripts/rust_toolchain.py"
permissions: {}
jobs:
  freshness:
    name: Pinned Rust release is not out of date
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
          sparse-checkout: |
            /rust-toolchain.toml
            /Dockerfile
            /deploy/nexus-stuns/Containerfile
            /scripts/rust_toolchain.py
          sparse-checkout-cone-mode: false
      # The real step also adds one sentence for each kind of failure.
      - run: python3 -I scripts/rust_toolchain.py freshness
```

## Dependencies

| Name | Version | Purpose | Check |
|---|---|---|---|
| `actions/checkout` | v7.0.1, commit `3d3c42e5aac5ba805825da76410c181273ba90b1` | Downloads the four files. | 2026-12-22: OSV.dev lists no advisory for `actions/checkout`. `ci.yml` and `claude-desktop.yml` use the same commit. |
| Python | 3.12 on the `ubuntu-24.04` runner image | Runs the check script, standard library only. | Maintained by GitHub with the runner image; not pinned by this repository. |

## Limitations and known risks

- **It knows only the date of the newest release.** A point release restarts the day count; the rule "two feature
  releases behind is always out of date" bounds this to one release cycle, about six weeks.
- **It does not read Rust's security advisories.** "Raise at once for an advisory" stays a rule for people.
- **It compares names, it builds nothing.** It reads the release and the digest that a container file writes down. It does
  not ask a registry whether that digest really is that release. The build checks that itself: a step right after `FROM`
  compares the compiler in the image with the pin and stops when they differ.
- **It does not cover everything that moves.** The nightly compiler of the `fuzz` job, the Node images of `Dockerfile` and
  the packages that the container builds install are outside the check (see the
  [`rust-toolchain.toml` page](rust-toolchain.md), Limitations).
- **A red run does not block anything.** It is not a required check and CI does not depend on it.
- **GitHub may start a scheduled run late or drop it when it is busy, and it switches schedules off in a public
  repository after 60 days without activity**
  ([GitHub docs](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows),
  read on 2026-12-22). One dropped run delays the report by a week.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Red, "The pinned Rust release or a container file is out of date", and the log says that the pin is behind | Follow "How and how often to raise it" on the [`rust-toolchain.toml` page](rust-toolchain.md). Do not raise the limit of 14 days. |
| The same title, and the log has a line that starts with `STALE` | That container file builds with another release than the pin, or its image has no digest. Bring it to the pinned release (step 3 of the same list). |
| Red, "Could not find the newest Rust release" | `static.rust-lang.org` did not answer or sent something unexpected. Run it again. If it stays red, run the command on your own machine and read its message. |
| Red, "The Rust pin could not be read" | `rust-toolchain.toml` or a container file is missing or malformed, or the script could not start. Run `python3 -I scripts/rust_toolchain.py check`. After adding a file to `CONTAINER_FILES`, add it to `sparse-checkout` too. |
| Red on a pull request that does not touch the pin | The pull request changes the script or this workflow, and the pin on `main` is out of date. Raise the pin in its own commit first. |
| No scheduled run for weeks | Actions tab, "Rust pin age": the workflow may be disabled. Enable it there. |

## Tests

`tests/test_rust_pin_age_workflow.py` (15 tests, no network; the CI job "E2E suite validation" runs it with
`unittest discover`): the rights, the triggers, the weekly time, the pinned action and the one command; the step's own
shell text, run with a stand-in for the script for the exit codes 0, 1, 2, 3 and 127; and the real script on made-up
release dates (day 14 passes, day 15 fails, an unreadable release file is "unknown"). Two of them compare the download
list and the pull request paths with the script's own list of container files.

```bash
python3 -m unittest tests.test_rust_pin_age_workflow
```

## Test evidence

- [`HistoryTest/runs/2026-12-22_142056Z_ci-rust-pin-age_83721bf/`](../../HistoryTest/runs/2026-12-22_142056Z_ci-rust-pin-age_83721bf/RUN.md): the 13 tests
  inside the whole Python test run on Python 3.11 and 3.13, 19 forbidden changes to the workflow that the tests refuse,
  the check against the real release list, a scan with zizmor 1.33.1 (no findings with its normal rules) and the
  documentation checks.
- [`HistoryTest/runs/2026-12-22_185833Z_ci-rust-toolchain_4bbd624/`](../../HistoryTest/runs/2026-12-22_185833Z_ci-rust-toolchain_4bbd624/RUN.md): the same check with the container files:
  the download list checked out from a commit, 15 tests of the workflow, and 34 forbidden changes that the tests refuse.
