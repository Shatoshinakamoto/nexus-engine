# fast-anything in NEXUS (pinned upstream fork + `nexus fast`)

Plan rows: `NTI-19` (now Native), `NTI-39` (pinned fork + sync tool), `NTI-40` (`nexus fast` and the stdin task),
`NTI-41` (Develop "Speed up this project" card), `NTI-42` (MCP toolkit catalog entry), `NTI-43` (shipped in the
installers) and `NTI-44` (real-model porting eval) in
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
  which is how fast-anything hands its `TASK.md` to any agent command. No cloud agent is needed;
- puts it in NEXUS Desktop as Develop › Quality › **Speed up** (section 9), in the MCP toolkit catalog with
  owner approval for app-changing tools (section 10), and in the installers next to `nexus` (section 11); and
- measures how well NEXUS's own coder models port, scored the LiveCodeBench way (section 12).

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
- **Local models are weaker porters than large cloud agents.** Measured in section 12: with a 7B model
  1 of 7 example apps ported correctly in one attempt, 2 of the 5 that were run again with compiler feedback, and none
  with a 1.5B model. Larger local models are not measured yet (NTI-PC-4). Use `--attempts` and review.
- In stdin mode the agent's own commands are refused. The Speed up card therefore starts it with the fixed check
  `cargo check --offline` (`fast_kit::AGENT_CHECK`), which `nexus` runs when the model says it is done and whose errors go
  back to the model. In the terminal, add `--check '["cargo","check","--offline"]'` yourself for the same.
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
| Speed up card: "fast-anything is not installed" | Install NEXUS Desktop with the bundled program (section 11) or set `NEXUS_FAST_ANYTHING_BIN`. |
| Speed up card: "The NEXUS runtime is not running" | Start the runtime on Home; the card's port step talks to it on 127.0.0.1. |
| Speed up card: "Rust crates are not downloaded yet" | Run the `cargo fetch --manifest-path ...` line the card shows, once, with network; then port again. |
| Speed up card: the model says it verified, but the port shows Failed | Only the Verify result counts; the model's text is its own claim. Press Verify or port again. |
| Speed up card on Windows: a Node port fails with `libnode.dll not found` | The default Rust toolchain is the gnu one. Run `rustup toolchain install stable-x86_64-pc-windows-msvc` once; the card then uses it by itself (`NTI-147`). Your own `RUSTUP_TOOLCHAIN` is never replaced. |
| Speed up card: "Verify this port first" | Switch on is offered only for a port that passed every recorded call; press Verify, or port again. |
| Gateway refuses to start: `NEXUS_MCP_APPROVER_TOKEN` | The fast-anything preset holds tools for approval; set a separate approver token (32+ bytes). |
| `--fast-anything answered version ...` in package.mjs | Build it from `third_party/fast-anything` (the pin), not another copy. |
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
| `HistoryTest/runs/2026-12-12_213225Z_fast-anything-mcp_9d3d124` | NTI-42 gate: catalog entry -> real gateway + real `fast-anything mcp`; `fast_enable` and `fast_scan` held (202), gateway token cannot approve, one approved identical call runs, reuse refused | pass |
| `HistoryTest/runs/2026-12-12_213232Z_nexus-cli_9d3d124` | nexus-cli suite with the fast-anything preset assertions; 1 benchmark test fails the same at the parent commit | partial (pre-existing) |
| `HistoryTest/runs/2026-12-12_214351Z_develop-fast-card_c53961a` | NTI-41 gate (bridge, dialogs scripted): real scan, port through `nexus -` with a MOCK model, verify, enable declined then allowed with the source SHA-256, same app output, disable restores the file byte for byte | pass (plumbing) |
| `HistoryTest/runs/2026-12-12_214530Z_claude-ui-develop-preview_c53961a` | NTI-41 click-through in the browser preview: overview card, five steps, ranked list, port, verify, switch on only after verify, disable (10/10) | pass |
| `HistoryTest/runs/2026-12-12_214426Z_claude-ui_c53961a`, `..._214443Z_claude-rust_c53961a` | claude-ui 482 tests, claude-rust-core 399 lib tests after NTI-41 | pass |
| `HistoryTest/runs/2026-12-12_221744Z_claude-rust-package_b8a8bbf` | NTI-43 gate: real deb with `--fast-anything`; `nexus fast --version` answers `fast-anything 1.8.2` from PATH after `dpkg -i`; gone after `dpkg -r` | pass |
| `HistoryTest/runs/2026-12-13_034826Z_nti44-porting-eval_b8a8bbf` | NTI-44 reference ceiling: upstream ports pasted by a MOCK, 7/7 cloud-runnable apps | pass (MOCK, not a model result) |
| `HistoryTest/runs/2026-12-13_034831Z_nti44-porting-eval_b8a8bbf` | NTI-44 Qwen2.5-Coder 7B Q4_K_M as porting agent: pass@1 1/7 | fail (measured) |
| `HistoryTest/runs/2026-12-13_034831Z_nti44-porting-eval_b8a8bbf-2` | NTI-44 Qwen2.5-Coder 1.5B Q8_0: pass@1 0/7 | fail (measured) |
| `HistoryTest/runs/2026-12-13_034831Z_nti44-porting-eval_764890e` | NTI-44 7B with compiler feedback (`--check` cargo check): 2/5 run vs 1/5 without | partial (2 apps not run) |
| `HistoryTest/runs/2026-12-13_034914Z_develop-fast-card_27bc328` | Speed up card real flow with the agent's sandboxed `cargo check` | pass (plumbing) |
| `HistoryTest/runs/2026-12-13_123000Z_claude-rust-fast-card_ac8b15e` | NTI-PC-8 Speed up rerun on the owner's PC (main `ac8b15e5`): 7B port in 5 steps / 372 s, `cargo check --offline` passed, Verify 4/4 at 37.6x, Switch on + Disable byte-exact (result relayed) | pass |
| `HistoryTest/runs/2026-12-13_112946Z_claude-rust-package_50531c4` | NTI-PC-8 on the owner's PC: per-user NSIS install, `nexus fast --version` in a new terminal, uninstall removes only its PATH entry (result relayed; PC logs follow) | partial (MSI not installed) |

The "348× faster" in the e2e log is upstream's hand-written reference port, pasted by the mock; it is not a NEXUS
model result.

## 9. Develop › Quality › Speed up (`NTI-41`)

The "Speed up this project" card (`claude-ui/src/components/develop/DevelopFast.tsx`; shell side
`claude-rust/core/src/fast_bridge.rs` + `fast_kit.rs`) runs the whole loop on an attached folder:

1. **Scan**: the person types how the app runs (split into an argument list in the page, no shell). The shell shows a
   native dialog with the exact program and every argument, whole, then runs `fast-anything --json scan -- <app>`.
2. **Ranked list**: worth-porting functions first, then by share of the run's time, with fast-anything's reason when a
   function is not worth it (I/O, not deterministic, covered by another).
3. **Port with the local NEXUS model**: a second dialog names the model, the exact agent command
   (`nexus --endpoint http://127.0.0.1:<runtime port> --model <m> --mode auto-edit --no-save -`) and warns that the
   model's Rust code is built and run on the recorded calls. fast-anything then records calls, hands `TASK.md` to the
   agent and verifies.
4. **Verify** replays every recorded call (no dialog: it re-runs an approved port).
5. **Switch on** is offered only for a port that passed verify. The dialog lists the port's files and the SHA-256 of
   their bytes; the digest is computed again after the answer and a changed port is refused. `--force` is never used.
   **Disable** (the undo) needs no dialog.

Security: these actions are person-only; a model (also under Bypass permissions) may only read status (NIST AC-6).
Programs are found at absolute locations only (next to the app, its `bin/`, absolute PATH entries,
`NEXUS_FAST_ANYTHING_BIN`; CWE-426/427). Runs use the check environment without keys (CWE-526), no stdin, time limits
(scan 15 min, port 90 min), bounded output, one run at a time, and every run and decision goes to the hash-chained
activity log (AU-2, AU-10). Port digests never follow links and are capped (CWE-59, CWE-400). Function ids and model
names are allow-listed and the app command always follows `--` (CWE-88).

Since NTI-44 the porting agent always runs with `--check ["cargo","check","--offline"]` (`fast_kit::AGENT_CHECK`): NEXUS picks it, `nexus` runs it in its sandbox without network, and compiler errors go back to the model before it may finish (§12). `--offline` uses the crates already in the Cargo cache; on a computer that has never built a port, the first attempt may fail that check until fast-anything's own build has filled the cache.

Since NTI-PC-8 (2026-12-13) the card says what to do in that case and keeps the model's words apart from proof:

- **Crates not downloaded yet.** When cargo fails because `--offline` lacks a crate (cargo's own words "--offline was
  specified" or "you're using offline mode"), `nexus` tells the model it is not a fault in its code and writes a fixed
  `note: the check could not run: cargo needs crates that are not downloaded yet` line to its log. After the port the
  bridge reads `.fast/ports/<port>/agent.log` (capped at 8 MiB, real folders only, no links followed: CWE-22/59/400)
  and the card shows the one command to run once with network:
  `cargo fetch --manifest-path "<project>/.fast/ports/<port>/Cargo.toml"`. NEXUS never runs it itself (the sandbox
  stays offline, NIST SC-7); the card shows it only for an answer that starts with `cargo fetch `.
- **Windows with a gnu Rust default (`NTI-147`).** napi-build cannot build a Node port with the windows-gnu
  toolchain (it needs `libnode.dll`). When the person set no `RUSTUP_TOOLCHAIN` and rustup's `settings.toml` names a
  `...-pc-windows-gnu` default, the bridge sets `RUSTUP_TOOLCHAIN` for the card's fast-anything run to an installed
  msvc toolchain of the same processor (same channel first, then `stable`, then the first name in sorted order).
  The name comes from a folder name, so it must pass an allow-list (letters, digits, `.`, `_`, `-`, at most 80
  bytes: CWE-20); the settings file is read only as a regular file of at most 64 KiB and at most 256 folder names
  are looked at (CWE-59, CWE-400). Nothing is installed or downloaded. When no msvc toolchain is installed and the
  run's output names `libnode.dll`, the card's error ends with the one `rustup toolchain install` command to run.
  Unit tests: `HistoryTest/runs/2026-12-22_125126Z_fast-card-nti147_abcb77f`; the Windows run is PC check `NTI-PC-147`.
- **The model's summary is not proof.** The agent's closing summary is the model's own text: on the PC a 7B wrote that
  it had verified the port although its verify call had been refused. The bridge now returns it apart as
  `modelSummary`, the card shows it under "The model said (its own words, not a check)", and the toast, badges and
  Switch on follow only fast-anything's own verify (`verified`). Model text is cleaned of control characters and
  capped at 500 characters (CWE-150).

## 10. MCP toolkit catalog entry (`NTI-42`)

`registry/mcp-toolkits.json` lists `fast-anything` (`fast-anything mcp`, runtime `binary`). Like every catalog entry it
is **off until added** (`nexus-cli tools add --preset fast-anything`; the attestation policy keeps
`auto_enable_allowed: false`). Per-tool levels: `fast_status`, `fast_languages`, `fast_doctor` = readonly; the rest =
write (they write `.fast/`, build or run). `fast_scan` and `fast_cuda_trace` (run a program the caller names) and
`fast_enable` (changes the app) carry the new `requires_approval` flag: `tools add` turns it into
`NEXUS_MCP_APPROVAL_TOOLS`, so the gateway answers 202 and waits for the owner's approver token (NIST AC-5). No approver
token is ever written into the generated settings; the gateway refuses to start until one is set (fail closed).
The flag may be set on a tool of any level (until 2026-12-22 the registry and the gateway refused it on a readonly
tool). The MCP server's `path` argument is not confined by fast-anything itself: start it with `-C <project>` and
rely on the approval hold for app-changing calls.

## 11. Shipped in the installers (`NTI-43`)

`claude-rust/scripts/package.mjs --cli <folder> --fast-anything <folder>` stages `fast-anything` into `bin/` next to
`nexus` (so `nexus fast` and the card find it) and, on Linux, installs `/usr/bin/fast-anything`. Before staging it runs
`fast_anything_sync.py verify` (tree matches its SHA-256 manifest) and requires `--version` to equal the version in
`third_party/fast-anything/Cargo.toml`; the manifest records version, SHA-256 and upstream commit, and both licence
texts ship as `bin/fast-anything.LICENSE-MIT` / `.LICENSE-APACHE`. Windows (NSIS/MSI) and macOS get the program in the
same `bin/` resources folder; the Windows installers put that folder on PATH (per-user NSIS: HKCU; MSI: machine PATH;
removed on uninstall), macOS does not edit PATH, and the card finds the program next to the app either way. Windows NSIS/MSI install is a PC check (`NTI-PC-8`).

Build the program with `CARGO_TARGET_DIR=target/fast-anything` so the pinned tree stays byte-identical (a `target/`
inside `third_party/fast-anything/` makes `verify` report hundreds of mismatches).

## 12. Real-model porting eval (`NTI-44`)

**Method** (LiveCodeBench-style, owner rule 2026-12-12): `scripts/research/nti44_porting_eval.py` copies each of
upstream's example apps into a fresh temp folder, scans it with fast-anything, takes the top function fast-anything
marks worth porting, and asks the agent for one Rust port (`port --attempts 1`). **pass@1 = fast-anything's own
`verify` passes**: the port builds and matches every recorded real call (no hand-written tests, no partial credit).
The "reference" agent is a MOCK that pastes upstream's hand-written port: it is the ceiling and proves the plumbing,
not a model result. Models ran on the native `nexus-runtime serve` (CPU, 4 cores) through `nexus ... -` (NTI-40).

| App (language) | Reference (MOCK) | Qwen2.5-Coder 7B Q4_K_M | 7B + compiler feedback | Qwen2.5-Coder 1.5B Q8_0 |
|---|---|---|---|---|
| fuzzy-dedupe (Python) | pass, 226× | no build | builds, 16/33 calls | builds unchanged, 0/33 |
| fuzzy-dedupe-ts (Node) | pass, 35× | no build | timed out (40 min) | 0/35 |
| fuzzy-dedupe-go (Go) | pass, 29.9× | no build | **pass 37/37, 2.3×** | 0/37 |
| fuzzy-dedupe-php (PHP) | pass, 152× | no build | not run | 0/36 |
| fuzzy-dedupe-rb (Ruby) | pass, 1,015× | builds, 4/37 | not run | 0/37 |
| fuzzy-dedupe-cpp (C++) | pass, 4.2× | no build | builds, 0/38 | 0/38 |
| mandelbrot-c (C) | pass, 1.85× | **pass 53/53, 1.04×** | pass 53/53, 1.00× | 0/53 |
| **pass@1** | **7/7** | **1/7** | **2/5 run** (no feedback, same 5: 1/5) | **0/7** |

Speedups are per call, from fast-anything's micro-benchmark; one run each, so treat them as rough.

**What we learned**

- The 1.5B model reads the starter file and stops: it never writes a port (the "builds" are fast-anything's
  untouched starter). It is not usable as a porting agent.
- The 7B model writes plausible Rust, but in auto-edit mode the agent may not run commands, so it never saw a
  compiler error; it even claimed "compiled with `cargo check`" when that command had been refused. 5 of 7 ports did
  not build.
- Giving the agent a fixed `--check '["cargo","check","--offline"]'` (run by `nexus` in its sandbox, no network)
  sends compiler errors back before DONE. That first exposed a sandbox bug: rustup's `cargo` proxy could not see
  `~/.rustup`, so `cargo` never worked inside the `nexus` sandbox. Fixed in `mcp_stdio::home_tool_dirs` (shared
  read-only when `~/.cargo/bin` is on PATH; unit test `rustup_home_is_shared_only_with_cargo_on_path`).
- With the feedback, Go went from "no build" to verified, and Python and C++ ports now build. It costs time (the
  Go port took 27 min, TypeScript hit the 40-min cap) because each fix round re-sends the compiler output on CPU.
  Because it measured better, the Speed up card now always passes this check (`fast_kit::AGENT_CHECK`). PHP and
  Ruby were not re-run with feedback (time); the plan row records that.
- Contamination: upstream's examples and reference ports are public (MIT/Apache) and may be in the models' training
  data; the 7B still mostly failed, so this does not inflate the result much, but treat 1/7 vs 7/7 as indicative.

**Not run in the cloud** (PC check `NTI-PC-4`): Java, Java-build and Kotlin examples need Java 22+ (cloud has 21);
C#, R and PowerShell need dotnet, Rscript and pwsh; Swift and CUDA hosts need their toolchains/GPU (GPU only with the
person's yes). The PC run should also try a larger local coder model and `--attempts 3`.

Runs: see §8 (`nti44-porting-eval` rows).

