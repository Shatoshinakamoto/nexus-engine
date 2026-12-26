# `.github/workflows/workflow-v1-smoke-once.yml`: the tests of the workflow-v1 crates alone

*Added 2026-12-23, rewritten 2026-12-26. The file has a comment on every setting; this page is the reference.*

## Overview

The workflow-v1 ledger, its API and the pack command line live in three crates: `nexus-store`, `nexus-proxy` and
`nexus-embodb`. This workflow tests only those three, for a branch without a pull request or when nothing else changed.
[`ci.yml`](ci-workflow.md) tests the same crates on every pull request and every push to `main`, so nothing depends on this
workflow and it is not a required check.

**It starts only by hand.** Until 2026-12-26 it also had a five-minute schedule. GitHub started it every four to eight hours
on `main`, often on the same commit as before, and all 12 runs failed after about two minutes: `cargo fmt --all` also
checks path dependencies, and so the files of the sibling repository nexus-database, which has format rules of its own. The
step checks this repository's files now, like the one in `ci.yml`.

## How it works

One job: check out the branch and, beside it, nexus-database; install the Rust release of
[`rust-toolchain.toml`](rust-toolchain.md); check that `Cargo.lock` is up to date; check the format; test the three crates.

## Location, format and reload

| Question | Answer |
|---|---|
| Where | `.github/workflows/workflow-v1-smoke-once.yml` |
| Format | YAML (GitHub Actions workflow), with comments |
| Precedence | A start uses the copy of the branch chosen under "Use workflow from". |
| Reload | A change applies to the next start on that branch. |
| Secrets | None. |
| Privileges | A GitHub-hosted runner, the runner's normal user. The token may read the repository and nothing else. |

## Keys

| Key | Type | Value here | Required | What it does | Security impact |
|---|---|---|---|---|---|
| `on.workflow_dispatch` | object | empty | yes | Start by hand (needs write access to the repository). | No inputs, so nothing a person types reaches a shell (CWE-78). Do not add `schedule`: it only repeats what `ci.yml` has tested. |
| `permissions` | object | `contents: read` | yes | What the token may do. | Least privilege (NIST SP 800-53 AC-6). |
| `concurrency` | object | one group for each branch, `cancel-in-progress: true` | no | A second start on the same branch replaces the first. | Bounded use of runners (CWE-400). |
| `env.CARGO_INCREMENTAL` | string | `"0"` | no | No files for incremental builds. | None; saves disk space. |
| `jobs.rust.timeout-minutes` | number | `45` | no | Ends a stuck run. | CWE-400. |
| checkout `persist-credentials` | boolean | `false` | yes | Leaves no token on the disk. | Build scripts cannot read it (CWE-522). |
| action pin | commit id | `actions/checkout` v7.0.1 | yes | Which code the action is. | A commit id cannot be moved to other code (SLSA, CWE-829). |
| `cargo ... --locked` | flag | set | yes | Exactly the crates of `Cargo.lock`. | CWE-494. |

No value in this file is a secret.

## How to use it

Actions tab, "Workflow-v1 focused validation", Run workflow, choose the branch. Or:

```bash
gh workflow run workflow-v1-smoke-once.yml --ref <branch>
```

The same on your own machine, with nexus-database beside the checkout:

```bash
cargo fmt -- --check
cargo test --locked -p nexus-store -p nexus-proxy -p nexus-embodb --no-fail-fast
```

## Limitations

- It tests on Linux only, and only three crates. A green run does not replace `ci.yml`.
- It takes nexus-database from its `main`, so a red run can come from a change there.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Red at "Cargo.lock is up to date" | nexus-database or a manifest needs a crate that the lock file does not have. Run `cargo metadata --format-version 1 > /dev/null` with the newest nexus-database beside the checkout and commit `Cargo.lock`. |
| Red at "Rust files are formatted" | Run `cargo fmt` (without `--all`) and commit. |
