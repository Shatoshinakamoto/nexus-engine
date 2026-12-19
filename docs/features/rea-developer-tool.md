# REA as a supported developer tool (NTI-16)

Row `NTI-16` of [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) (§7). **Supported,
not shipped**: NEXUS does not bundle, install or call REA. This page tells NEXUS developers how to set it up next to
their coding agent (the `nexus` CLI, Claude Code, Codex) through MCP, and the rules for using it.

## 1. Overview

[REA](https://github.com/morluto/rea) (MIT, npm package `rea-agents`, version 7.1.0 on 2026-12-12) gives a coding
agent a reverse-engineering tool belt over MCP: static analysis of JavaScript/Electron apps, .NET assemblies,
websites and recorded network traffic, and native binaries through Hopper, Ghidra, IDA or Kuna. It is useful to NEXUS
for two jobs:

- learning how an **open-source** feature works when the source is large or only a build is at hand
  (llama.cpp, browser-use, MarkItDown);
- auditing **NEXUS's own** builds (what the desktop app's bundle really contains, hot paths in a release binary).

## 2. How it works

```mermaid
flowchart LR
  A[coding agent: nexus / Claude Code / Codex] -- MCP stdio --> R[REA MCP server, local]
  R --> J[JS / Electron / .NET analysers]
  R --> N[Hopper / Ghidra / IDA, local]
  R -- results --> A
  A -- prompt + results --> M[model provider]
```

REA analyses targets locally; the agent receives its results and sends them to whatever model the agent uses, under
that provider's data policy. REA's README states no telemetry (read 2026-12-12).

## 3. Rules (how it is kept safe and lawful)

These are the plan's §7 rules; they apply to every NEXUS thread and contributor.

1. **Allowed targets only:** NEXUS's own software, open-source code, and CTF or lab targets made for the purpose.
2. **Never** against closed apps (LM Studio, Bionic, any commercial app) or against an app's terms, and never to
   pull out someone else's keys, tokens or secrets. Closed apps get the visual review used in
   [item 01](../research/nti-items/01-lmstudio-and-bionic.md).
3. Before any run against a closed app the owner reads that app's licence; if it forbids reverse engineering, the run
   does not happen. Findings are written as behaviour notes and code is written from the notes (clean room, the same
   rule as ARTEX).
4. REA output is **untrusted data**: strings from a binary can carry prompt injection. The agent treats them as data,
   and edits still go through the normal approval prompts (`nexus` command tiers, NTI-81).
5. Use the model you would trust with the target: send results to a local NEXUS model when the target is private.

Security controls and standards: NIST SP 800-218 PW.4 (reuse of vetted components, review before use), SA-11
(developer testing), CWE-1357 (reliance on insufficiently trustworthy component: pin the version, check advisories),
CWE-77 / prompt injection (treat output as data).

## 4. How to use it

Install it **outside** NEXUS's repository, in a folder you trust, and pin the version:

```bash
mkdir -p ~/tools/rea && cd ~/tools/rea
npm install --ignore-scripts rea-agents@7.1.0   # pin; --ignore-scripts skips install hooks
npm audit                                        # check advisories (Section 5)
npx rea --help
```

`npx rea-agents setup` registers the MCP server with a supported agent after showing a plan you approve (it backs up
the agent's config first). For the `nexus` CLI, register it like any MCP stdio server through the MCP gateway
config; never auto-installed from a link (NTI-37).

### Example investigation: "explain how this open-source feature works"

Target: NEXUS's own desktop UI bundle (own software, so allowed).

```bash
cd ~/nexus-engine/claude-ui && npm run build                     # produces dist/
npx rea analyze-javascript-application "$HOME/nexus-engine/claude-ui/dist" --json > /tmp/ui-map.json
```

Then ask the agent: *"Using the REA map in /tmp/ui-map.json, explain how the Develop tab's Changes view decides
which edits are kept, and point to the source files."* A good answer names `DevelopChanges.tsx` and the bridge
calls it makes; check it against the source, which is the ground truth for open-source targets. The same flow works
for an open-source binary (e.g. a llama.cpp release build with Ghidra) to find where a kernel is chosen.

## 5. Dependencies

| Name | Version | Purpose | CVE status |
|---|---|---|---|
| `rea-agents` (npm, MIT) | 7.1.0 (2026-12-09) | MCP server + CLI | `npm audit` on 2026-12-12 after `npm install --ignore-scripts`: 0 critical, 0 high, 3 moderate in its dependency tree; `prebuild-install@7.1.3` flagged deprecated. Re-run `npm audit` before use. |
| Hopper / Ghidra / IDA | your own licensed copy | native analysis | outside NEXUS; follow each vendor's advisories |

## 6. Limitations and known risks

- Not run in NEXUS's cloud sessions: on 2026-12-12 the cloud agent's safety mode refused to run the REA CLI, so the
  example above is a documented walkthrough, not an archived run. Run it on a developer machine.
- Its moderate advisories and a deprecated native-build helper are accepted for a developer-only tool kept out of
  NEXUS's packages; recheck at each version bump.
- REA results go to your model provider; use a local model for private targets.

## 7. Troubleshooting

| Problem | Fix |
|---|---|
| Native analysis says no engine | install Hopper, Ghidra, IDA or Kuna; JS and .NET need none |
| macOS Hopper first-run dialog blocks | open Hopper once in the same user session |
| Agent does not list REA tools | restart the agent after `setup`; check the MCP config the setup backed up |


## How it is secure

Arm's-length developer tool boundary: no third-party code is vendored, execution is opt-in and confined to local loopback/offline artifacts (`CWE-78`, `CWE-250`, `NIST SP 800-53 CM-7`, `OWASP ASVS L2`).

## Dependencies

- Node.js / `rea-agents` pinned locally (opt-in developer tool, not bundled in runtime binaries).

## Troubleshooting

- Verify `rea-agents` is pinned to the approved version and run only against local binaries or UI bundles.
