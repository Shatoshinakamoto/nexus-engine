# Item 02: fast-anything

Reviewed 2026-12-12 from the vendored source (`third_party/fast-anything`, upstream `EL4CTEO/fast-anything` at
`b72f9e1`, v1.8.2), its README, `docs/LANGUAGES.md`, its tests, and by running it in the cloud container. Owner
direction (2026-12-12): "very notable and worth including natively, whether we have to fork it or keep a constant
fork of their main in the project's source code". Built: [`features/fast-anything.md`](../../features/fast-anything.md).

## 1. What it is, in one paragraph

A Rust CLI (and MCP server) that answers "which 5% of my app is slow, and can a coding agent rewrite only that part
in Rust without changing behaviour?" It runs the app under the language's profiler, ranks functions by self time
(with verdicts such as "does I/O", "not deterministic", "covered by its caller"), records real calls of the chosen
function, sets up a Rust crate and a `TASK.md`, hands that to a coding agent, then builds the port and replays every
recorded call plus generated edge cases. A port is kept only if every answer matches and it is not slower; then
`enable` swaps it into the app at run time and `disable` swaps it back. No telemetry, no network client.

## 2. What it visibly offers (the person's view)

**Terminal screens** (from a real run here on upstream's Python example):

| Screen | What is shown | Notes for NEXUS |
|---|---|---|
| `scan` table | rank, function, total-time bar with %, self %, calls, verdict (`✓ port it`, `✗ does I/O: print`, `✗ not deterministic: random.Random`, `↳ covered by find_duplicates`), a hint line, and the next command (`→ fast-anything port fuzzy.find_duplicates`) | The best part to copy into a Develop card: a ranked, explained list with one obvious next step. |
| `port` | "recorded N real calls", "Rust crate ready: .fast/ports/<id>", "<agent> is writing the Rust port (attempt 1/3)" | Agent-agnostic: any command reading stdin. |
| `verify` | "33/33 calls give the same result (1 recorded + 7 edge cases + 25 derived)", a warning when too few calls to hold any out, per-call timing "3937.9 ms in Python, 12.0 ms in Rust: 327× faster" | Honest about held-out calls; NEXUS shows the same wording. |
| `status` | one row per port: `○ verified, off` / enabled, speedup | |
| `bench` | originals vs ports with an A/A run to measure noise | matches the owner's "benchmark first" rule |
| `report` | Markdown report plus an SVG "card" for sharing | could feed the Develop board and the Quality hub |
| `doctor`, `languages` | which runtimes are installed, roadmap (Lua next; Dart, Obj-C, Scala, F#, Julia considered) | |
| Android | rank only (simpleperf over adb); device measurements imported into the report, never ported | |
| CUDA | host functions ported; experimental `cuda-device` and `cuda-trace` (Nsight Systems) | **GPU work: NEXUS surfaces must not start these without the person's yes (GPU safety rule).** |

**Agent surfaces:** Claude Code plugin (`.claude-plugin/`, `/fast` slash command, `skills/fast-anything/SKILL.md`),
a Codex/agents marketplace entry (`.agents/plugins/marketplace.json`), and `fast-anything mcp` with 12 tools:
`fast_scan`, `fast_port`, `fast_verify`, `fast_enable`, `fast_disable`, `fast_bench`, `fast_report`, `fast_status`,
`fast_doctor`, `fast_languages`, `fast_cuda_device`, `fast_cuda_trace`.

**Languages (14):** Python 3.10+, JS/TS (Node 22+, Bun, Deno), Ruby 3.3+, Java 22+, Kotlin/JVM, Go 1.22+, PHP 8.1+,
C, C++, CUDA host, Swift 6+, C#/.NET 8+, R 4.0+, PowerShell 7+/5.1. Seven are installed in this container.

## 3. How it fits NEXUS (several angles)

- **End user (desktop):** "my script is slow" becomes a guided flow in the Develop tab: scan, pick, let the local
  model port it, see the verified speedup, switch on. No cloud account needed (`NTI-41`).
- **Developer (CLI/agents):** `nexus fast` is one command; the NEXUS model can be the agent (`nexus ... -`); MCP
  clients reach it through the NEXUS gateway with approval on `enable` (`NTI-42`).
- **NEXUS itself:** its own hot paths are already Rust, so the main gain is for the Python/Node tooling around NEXUS
  (scripts, research harnesses in arena-nexus-engine) and for users' apps.
- **Model quality / database-model work:** porting is a perfect self-checking coding task: the replay is the grader.
  That makes it a good LiveCodeBench-style eval for NEXUS coder models (`NTI-44`) and a source of verified
  (task, port) pairs for the experience memory (LRN) and for the database-LLM thread's training data, if the person's
  own code allows it.
- **P2P network:** not a network feature. Ports are code built from the person's own source; sharing them over P2P-AI
  would need consent and signing, so it stays local.
- **Security:** the port is native code in the person's app, recorded calls hold real data, and the agent edits files;
  see the feature page's controls and limits.
- **Licensing:** MIT OR Apache-2.0, so vendoring is allowed with notices (done: `NOTICE`, `CREDITS.md`,
  `third_party/licenses/`). Not AGPL; no separation needed.

## 4. Decisions (auto-decided per the owner's standing rule)

1. **Fork shape:** vendor the whole upstream tree byte-identical, pinned by commit with a SHA-256 manifest; never
   patch its source; only recorded `Cargo.lock` security bumps (one so far: `serde_json` 1.0.157). Keep it out of
   the root Cargo workspace. Reason: every sync stays a clean replace, the licence travels with the code, and
   upstream fixes arrive without merge conflicts.
2. **"Constant" fork:** `fast_anything_sync.py status` says when upstream moved (it changes daily). A scheduled check
   is possible later; for now the sync is a reviewed, manual step, because a supply-chain update should be read by
   a person before it lands on main.
3. **NEXUS as the agent:** via stdin (`-`), with commands auto-refused. fast-anything's verify loop is the check.
4. **Next rows:** `NTI-41` Develop card, `NTI-42` MCP gateway entry (cuda-* off unless the GPU rule's yes is given),
  `NTI-43` installers, `NTI-44` real-model eval (`NTI-PC-4`).

## 5. What was found while vendoring

- Upstream pins `serde_json` 1.0.154 with three RustSec advisories (fixed in 1.0.157); patched in the fork's lock.
- Two upstream Java tests need Java 22+ (multi-file source launch); this container has JDK 21.
- Upstream ships `.agents/` (needed by its plugin test) and a stray `__pycache__` (excluded).
- The GitHub advisory API is blocked from this session, so `scripts/research/osv_cargo_lock.py` (OSV.dev) was added
  for lockfile checks.

## 6. Sources

Upstream README, `docs/LANGUAGES.md`, `src/agent.rs`, `src/pipeline.rs`, `src/mcp.rs`, `src/state.rs` (vendored);
OSV records RUSTSEC-2026-0649, -0650, -0659; runs listed on the feature page.
