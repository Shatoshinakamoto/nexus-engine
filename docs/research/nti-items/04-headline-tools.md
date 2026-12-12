# Item 04: the headline tools, second look, one at a time

The first pass already reviewed each headline tool (plan §5.1–5.14). This page records only what the second reading
of each README, licence and privacy section changed or added (2026-12-12). fast-anything is item 02, agency-agents
is item 05, and the math is item 03.

## Cross-cutting findings

1. **"Depend, don't rebuild" now has real candidates.** Two of the gaps NEXUS planned to fill by hand already have
   MIT Rust crates on crates.io: `anydoc` for document conversion (`NTI-45`) and `tokensave-core`/`tokensave-mcp`
   for the code graph (`NTI-6`). Per CLAUDE.md §2 (minimise dependencies, but prefer a well-maintained library over
   re-writing a parser), each is a candidate only after an OSV/CVE check, a fuzz run under NEXUS's caps, and the row's
   benchmark gate.
2. **Several tools send usage data by default.** Any study run of these must turn it off (`NTI-59`, a rule):

   | Tool | What is sent by default (from its README) | Off switch |
   |---|---|---|
   | TokenSave | token count + country from IP ("worldwide counter"); version and pricing checks | `TOKENSAVE_TELEMETRY=off` or `DO_NOT_TRACK=1` |
   | Caveman CLI | commands run, token counts, install id, OS, IP (not prompts or code) | its opt-out (see its SECURITY.md) |
   | browser-use | anonymised events per run and at library auth | `ANONYMIZED_TELEMETRY=false` or `browser-use telemetry disable` |

   NEXUS's own rule stays: no telemetry in NEXUS; outside tools in studies run with telemetry off and, where possible,
   with network limited to what the study needs (NIST SC-7, CWE-359).
3. **URL inputs are SSRF paths.** MarkItDown's own security notes warn that `convert()` fetches remote URIs with the
   process's rights. NEXUS's converter (`NTI-1`/`NTI-45`) takes bytes or local files only; anything fetched goes through
   the existing SSRF-safe egress path (CWE-918).

## One at a time

| Tool | First-pass decision | What the second look adds | Change |
|---|---|---|---|
| **MarkItDown** (MIT) | Native conversion, `NTI-1`/`NTI-2` | Plugins, an MCP server, and Azure "Content Understanding" that writes **extracted fields as YAML front matter** (e.g. invoice vendor and date); its security notes say to restrict paths, schemes and private addresses | Build on `anydoc` (`NTI-45`); add optional structured-field front matter as a later study (`NTI-60`); expose conversion as a read-only MCP-NX tool |
| **Repomix** (MIT) | `nexus pack`, `NTI-5` | Also packs **remote repositories** (GitHub shorthand, branch, tag or commit), has a website, browser and VS Code extensions, an MCP server, a config file, and Secretlint secret filtering | `nexus pack` reads a Repomix config file if present (people already have them); remote packs only through the SSRF-safe fetch path and `git` with no credentials |
| **LLMLingua** (MIT) | Study `NTI-3`, then `NTI-4` | Nothing new that changes the study | unchanged |
| **Caveman** (Apache-2.0; name and logo are trademarks) | Study `NTI-7`/`NTI-8` | Its own measurements: "read less" cut session cost 34–53% across 31 tasks with all passing; Adobe found compressing the person's own prompt makes answers worse (so Caveman never does); "blocks / code mode" writes a script once and reuses it | The script-reuse idea maps to MCP-NX micro-tool synthesis (`CAP-296`/`297`): add it to the `NTI-8` comparison. Never compress the person's prompt (already a rule) |
| **TokenSave** (MIT, Rust) | Study `NTI-6` | Now three Rust crates on crates.io; 80+ MCP tools (call graph and impact, code health, sessions, edit primitives, git, types, porting, multi-branch); 50+ languages; local libSQL graph; **telemetry on by default** | `NTI-6` runs it with telemetry off; if it wins, depending on `tokensave-core` is an option next to extending `EMB-3` |
| **TokenEconomizer** (MIT) | Study → Native `NTI-9` | Results restated: 5–40% lower cost per repository on 277 SWE-Bench tasks, 16–21% on Web-Bench | unchanged |
| **browser-use** (MIT) | Native agent `NTI-10` | A CLI path, a hosted cloud, its own "Benchmark v2", telemetry by default; sister repo `jev-ultrafast` uses an operation + element table and lets a small model write only typed text | `NTI-10` adopts the operation/element-table design for small local models; Benchmark v2 tasks as an optional later gate |
| **Awesome MCP Servers** (MIT) / glama registry | catalog import `NTI-22` | glama.ai is a live registry with metadata | `NTI-22` reads the list; registry data only as a link, never auto-installed |
| **Awesome Self-Hosted** (CC-BY-SA-3.0) | catalog `NTI-22` | The list is generated from **`awesome-selfhosted-data`** (YAML per project with licence and platform fields) | `NTI-22` imports from the YAML data source, not the rendered page (`NTI-61`); keep the list's CC-BY-SA attribution |
| **sindresorhus/awesome** + context-awesome | catalog `NTI-22` | context-awesome is a browsable site over the lists | unchanged |
| **llama.cpp** (MIT) | reference oracle `NTI-18` | `llama-cpp.com` is not official | unchanged |
| **REA** (MIT) | Support for developers `NTI-16` | Drives Hopper, Ghidra or IDA; targets native binaries, JS/Electron apps, websites, .NET, Android, firmware and recorded network activity; showcases include rebuilding an Android app's login codes | Rule stays: only on the person's own software, open-source code, or CTF/lab targets, never against an app's terms or to extract someone else's secrets. Closed apps get the visual review (item 01) |
| **agentic-flow** (MIT) | Study `NTI-13` | Claims self-optimising routing ("SONA"), AgentDB with sparse attention, 66 agents, 213 MCP tools, "Grade A" attention benchmarks | Claims are the project's own and not reproduced; `NTI-13` compares only learned task routing against `LRN`, measured |
| **oh-my-claudecode** (MIT) | Study `NTI-13` | Team mode with tmux workers that are **other CLIs** (Codex, Gemini, Antigravity); provider advisor; rate-limit wait; autoresearch; skills learned from sessions in `.omc/skills/` | External CLIs as coordinator workers (`NTI-62` study; fast-anything's agent spec shows the shape); skill-from-session already in `NTI-38` |
| **Inkling 2 Mini** | Native model `NTI-17` | — | unchanged |

## New plan rows

`NTI-59` telemetry-off rule for third-party study runs (done as a rule), `NTI-60` structured-field front matter study,
`NTI-61` awesome-selfhosted-data import source for `NTI-22`, `NTI-62` external coding CLIs as coordinator workers.
