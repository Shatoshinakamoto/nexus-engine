# fast-anything in NEXUS (pinned upstream fork + `nexus fast`)

Plan rows: `NTI-19` (now Native), `NTI-39` (pinned fork + sync tool), `NTI-40` (`nexus fast` and the stdin task),
`NTI-41`..`NTI-44` (next steps) in
[`roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Item review:
[`research/nti-items/02-fast-anything.md`](../research/nti-items/02-fast-anything.md).

## 1. Overview

[fast-anything](https://github.com/EL4CTEO/fast-anything) (MIT OR Apache-2.0, by EL4CTEO) finds the slowest few
functions of an app, has a coding agent rewrite only those in Rust, proves the Rust port returns the same results on
real recorded calls, and switches the app over (and back) without touching the rest of its code. It speaks Python,
Node/TypeScript, Ruby, Java (22+), Go, PHP, C, C++, CUDA, Swift, C#, R, Kotlin and PowerShell, and runs as a CLI or an
MCP server.

The owner asked on 2026-12-12 to include it natively and keep a constant fork of upstream in NEXUS's own source. NEXUS
therefore:

- carries upstream's tree in `third_party/fast-anything/`, pinned to one upstream commit with a SHA-256 manifest
  (`third_party/fast-anything.UPSTREAM.json`) and kept in step by `scripts/vendor/fast_anything_sync.py`
  ([command page](../commands/fast-anything-sync.md));
- adds `nexus fast ARGS...`, so the `nexus` CLI runs it under one name; and
- lets the local NEXUS model be fast-anything's porting agent: `nexus ... -` reads the task from standard input,
  which is how fast-anything hands its `TASK.md` to any agent command. No cloud agent is needed.

## 2. How it works

```mermaid
flowchart LR
  P[person] -->|nexus fast scan -- python3 app.py| N1[nexus fast]
  N1 -->|argv, no shell| FA[fast-anything]
  FA -->|profile, rank, record real calls| APP[(the person's app)]
  FA -->|"--agent 'nexus ... -'"; TASK.md on stdin| N2[nexus agent]
  N2 -->|OpenAI-compatible chat| M[local NEXUS model]
  N2 -->|FILE/EDIT inside .fast/ports/ID only| CRATE[(Rust port crate)]
  FA -->|cargo build, replay recorded + edge-case calls| CRATE
  FA -->|enable / disable| APP
```

1. **Pinned fork.** `fast_anything_sync.py apply` downloads one upstream commit with `git archive`, unpacks it
   with path checks into a temporary folder, applies the recorded lockfile security bumps (`LOCK_PATCHES`), writes
   the SHA-256 of every file, and replaces `third_party/fast-anything/`. `verify` re-hashes the tree; `status`
   compares the pin with upstream HEAD; `test` runs upstream's own build and tests. The fork is excluded from the
   root Cargo workspace (`exclude` in `Cargo.toml`), so its `Cargo.lock` never mixes with NEXUS's.
2. **`nexus fast`** (`claude-rust/core/src/agent_fast.rs`, `bin/nexus.rs`): finds the fast-anything program from
   `NEXUS_FAST_ANYTHING_BIN`, then next to `nexus`, then in absolute `PATH` folders, and runs it with the person's
   arguments as an argument vector. Its exit code is passed through.
3. **NEXUS as the agent.** fast-anything starts the agent command inside the port's crate folder and writes
   `TASK.md` (the function, its recorded calls, the rules) to its standard input. `nexus ... -` reads it (capped at
   256 KiB), runs the normal agent loop against the local model, writes `src/lib.rs` (or `src/port.rs`), and exits
   0 on `DONE`. fast-anything then builds the crate and replays every recorded call plus edge cases; a port that
   differs or is slower goes back to the agent with the failures (`--attempts`).

## 3. How it is secure

Threat model (STRIDE, short): the upstream code and its dependencies (tampering, supply chain); the agent command
line (injection); model output (untrusted edits and commands); recorded calls (may hold real user data); the
compiled port loaded into the person's app.

| Control | Where | Standard |
|---|---|---|
| Exact commit pin + per-file SHA-256 manifest; `verify` detects any local edit; `apply` prints every change and never commits | `fast_anything_sync.py` | NIST SP 800-161, SLSA source integrity, SSDF PS.2/PS.3 |
| Lockfile security bumps recorded with upstream and patched hashes; only `Cargo.lock` may change; re-applied on every sync | `LOCK_PATCHES` | SSDF RV.2, NIST SI-2 |
| Archive members refused when absolute, `..`, links, devices; size and file-count caps | `safe_extract` | CWE-22, CWE-59, CWE-400 |
| `git`, `cargo`, fast-anything run as argument vectors, never through a shell; `--` before URLs; refs allow-listed | sync tool, `fast_cmd` | CWE-78, CWE-88 |
| `cargo update` for lock patches runs from an empty folder, so no `.cargo/config.toml` in the downloaded tree applies | `apply_lock_patches` | CWE-15 |
| Program search: explicit path must be absolute; relative `PATH` entries skipped | `agent_fast::locate` | CWE-426, CWE-427, NIST CM-7 |
| Stdin task: 256 KiB cap, UTF-8 only, no NUL, not empty; errors never echo input | `agent_fast::read_task` | CWE-400, CWE-20, CWE-209 |
| With a stdin task every model command is refused (no terminal to approve); edits stay inside the crate folder (agent_cli path checks, secret files refused) | `TerminalApprover`, `agent_cli::inside` | NIST AC-3, AC-6, CWE-22 |
| The endpoint key is read only from `NEXUS_API_KEY` (inherited through fast-anything), never a flag | `nexus` | CWE-214 |
| No telemetry: fast-anything has no network client; it only runs local toolchains | upstream source (checked 2026-12-12) | NIST SC-7 |
| Recordings (`*.jsonl`), logs and build output are git-ignored by fast-anything's own `.fast/.gitignore` | upstream `state.rs` | CWE-532, CWE-200 |

Residual risks are in section 6.

## 4. How to use it

Build once from a NEXUS checkout (no network needed after the first `cargo fetch`):

```sh
python3 -I scripts/vendor/fast_anything_sync.py verify      # the fork is intact
cargo install --locked --path third_party/fast-anything     # puts fast-anything on PATH
nexus fast doctor                                           # Rust, your app's runtime and agents installed?
```

Port a hot function with the local model as the agent:

```sh
cd my-python-app
nexus fast scan -- python3 app.py
nexus fast port --agent "nexus --endpoint http://127.0.0.1:11436 --model qwen2.5-coder-7b --mode auto-edit -"
nexus fast enable fuzzy.find_duplicates     # and `nexus fast disable ...` to switch back
nexus fast bench                            # originals vs ports, with an A/A noise check
```

Or everything in one go: `nexus fast go --agent "nexus --endpoint ... --model ... --mode auto-edit -" -- python3 app.py`.
Keep the fork current: `python3 -I scripts/vendor/fast_anything_sync.py status`, then `apply`, `test`, review
`git diff`, commit.

## 5. Dependencies

| Name | Version | Purpose | CVE check (2026-12-12) |
|---|---|---|---|
| fast-anything (vendored) | 1.8.2 @ `b72f9e1` | the tool | upstream has no network client; licence MIT OR Apache-2.0 |
| its 51 crates.io dependencies | `third_party/fast-anything/Cargo.lock` | anyhow, clap, serde, serde_json, libloading, tree-sitter, fs2, libc ... | OSV.dev: 0 advisories after the `serde_json` 1.0.154 → 1.0.157 lock patch (RUSTSEC-2026-0649, -0650, -0659); the repo's GitHub-advisory scan could not query them from this session (HTTP 403), see SECURITY-LOG |
| Rust toolchain | 1.88+ (`rust-version`, edition 2024) | builds fast-anything and the ports | toolchain, not shipped |

No new dependency was added to NEXUS's own crates; `agent_fast.rs` uses the standard library only.

## 6. Limitations & known risks

- **A port is native code loaded into the app.** `enable` makes the app call the compiled Rust library. Review the
  port (`.fast/ports/<id>/src`) before enabling it in production; fast-anything's replay proves equal results on the
  recorded and generated calls only, not on every input.
- **Recorded calls hold real arguments** from the app run (could include personal data or secrets). They stay in
  `.fast/` and are git-ignored there. `nexus fast clean --all` deletes them, together with all ports (it disables
  enabled ports first), so commit or copy a port you want to keep before running it.
- **Local models are weaker porters than large cloud agents.** The plumbing is proven with a mock model; real
  porting quality with NEXUS models is not measured yet (NTI-PC-4 and a LiveCodeBench-style eval, per the owner's
  2026-12-12 rule). Use `--attempts` and review.
- The agent's commands are refused in stdin mode, so it cannot run `cargo check` itself; fast-anything's verify
  loop gives it the build errors on the next attempt instead.
- `--agent` is split on spaces: no spaces in the `nexus` path, URL or model name.
- Java ports need Java 22+ (multi-file source launch); two upstream Java tests fail on JDK 21.
- Upstream changes daily; the fork is only as current as the last `apply`. `status` exits 1 when behind.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `nexus: fast-anything is not installed` | `cargo install --locked --path third_party/fast-anything`, or set `NEXUS_FAST_ANYTHING_BIN` to the absolute path. |
| `NEXUS_FAST_ANYTHING_BIN must be an absolute path` | Give the full path; relative paths are refused on purpose. |
| `the task on standard input is empty` | The agent was started without a task; run it through fast-anything, or pipe a task in. |
| `--live cannot be used with a task on standard input` | Drop `--live` from the `--agent` string. |
| port keeps failing verify | Raise `--attempts`, use a larger coder model, or read `.fast/ports/<id>/agent.log`. |
| `verify` reports mismatches | Someone edited the fork by hand: re-run `apply --ref <pinned commit>` and review. |
| `lock patch failed` during `apply` | crates.io unreachable, or upstream changed the dependency; check the message, then update `LOCK_PATCHES`. |

## 8. Test evidence

| Run | What | Verdict |
|---|---|---|
| `HistoryTest/runs/2026-12-12_122815Z_fast-anything-vendor_102b0e5` | first vendor: `.agents/` wrongly excluded (plugin test failed), 2 Java tests (JDK 21) | fail (kept; note explains) |
| `HistoryTest/runs/2026-12-12_123205Z_fast-anything-vendor_74b5306` | corrected tree: verify 162/162, upstream 302 of 304 tests pass (2 need Java 22+) | partial (see note) |
| `HistoryTest/runs/2026-12-12_123946Z_fast-anything-nexus-e2e_74b5306` | `nexus fast` → fast-anything → `nexus -` agent → MOCK model → port verified 33/33; refusals | pass (plumbing) |
| `HistoryTest/runs/2026-12-12_124207Z_security-scan_74b5306` | OSV.dev: `serde_json` 1.0.154 has 3 advisories | finding (fixed next) |
| `HistoryTest/runs/2026-12-12_124342Z_fast-anything-vendor_74b5306` | patched lock: verify, upstream tests 302/304, OSV 0, e2e pass | partial (Java 22+ only) |
| `HistoryTest/runs/2026-12-12_124126Z_security-scan_74b5306` | repo-wide advisory scan; GitHub advisory API 403 from this session | see SECURITY-LOG |

The "348× faster" in the e2e log is upstream's hand-written reference port, pasted by the mock; it is not a NEXUS
model result.
