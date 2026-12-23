# NEXUS Public Registry (MCP Toolkits & Community Quorums)

Generated deterministically by [`scripts/generate-registry.mjs`](../scripts/generate-registry.mjs) for repository `Shatoshinakamoto/nexus-engine`.

- **Public MCP Toolkits JSON**: [`mcp-toolkits.json`](./mcp-toolkits.json)
- **Community Quorums JSON**: [`community-quorums.json`](./community-quorums.json)

Pull directly from NexusEngineLLM Studio (`Tab 03 MCP Toolkit` / `Tab 05 Quorum Designer`), Electron (`Toolkits & Quorums`), or `nexus-cli tools catalog`.

## Multi-Runtime MCP Toolkits

| ID | Name | Runtime | Launch Command | Risk Profile | Description |
|---|---|---|---|---|---|
| `filesystem` | Filesystem MCP Server | `npx` | `npx -y @modelcontextprotocol/server-filesystem .` | `readonly` | Scoped local file read, directory listing, tree view, search, and controlled edits inside allowed workspace directories. |
| `github` | GitHub MCP Server (Node/npx) | `npx` | `npx -y @modelcontextprotocol/server-github` | `write` | Inspect repositories, issues, pull requests, diffs, branches, and commits via GitHub REST API. |
| `memory` | Knowledge Graph Memory MCP | `npx` | `npx -y @modelcontextprotocol/server-memory` | `write` | Persistent entity, relation, and observation knowledge graph complementing NEXUS SQLite episodic memory. |
| `sequential-thinking` | Sequential Thinking MCP | `npx` | `npx -y @modelcontextprotocol/server-sequential-thinking` | `readonly` | Iterative scratchpad tool supporting thought branching, revision, and hypothesis refinement. |
| `playwright` | Playwright Browser Automation MCP | `npx` | `npx -y @playwright/mcp@latest --headless` | `write` | Structured accessibility-tree browser navigation, DOM interaction, network inspection, and screenshots. |
| `context7` | Upstash Context7 Live Docs MCP | `npx` | `npx -y @upstash/context7-mcp` | `readonly` | Resolve up-to-date framework and library API documentation snippets cleanly into Data Airlock. |
| `postgres` | PostgreSQL Schema & Query MCP | `npx` | `npx -y @modelcontextprotocol/server-postgres postgresql://127.0.0.1:5432/postgres` | `readonly` | Read-only SQL introspection, schema inspection, and PostgreSQL query execution through NEXUS Verifier. |
| `brave-search` | Brave Web Search MCP | `npx` | `npx -y @modelcontextprotocol/server-brave-search` | `readonly` | Web and local search queries via Brave Search API with Airlock payload sizing. |
| `puppeteer` | Puppeteer Headless Chrome MCP | `npx` | `npx -y @modelcontextprotocol/server-puppeteer` | `write` | Headless Chrome page navigation, form clicks, console inspection, and element screenshots. |
| `chrome-devtools` | Chrome DevTools Protocol MCP | `npx` | `npx -y chrome-devtools-mcp@latest` | `readonly` | Inspect live performance traces, network requests, console logs, and DOM styles inside Chromium. |
| `slack` | Slack Workspace MCP | `npx` | `npx -y @modelcontextprotocol/server-slack` | `write` | Read channels, threads, search workspace history, and post gated replies. |
| `npm-global-custom` | Global / Local npm Package MCP Template | `npm` | `npm exec --yes -- @modelcontextprotocol/server-everything` | `readonly` | Launch pre-installed or workspace npm binary MCP servers cleanly with `--` argument separation. |
| `fetch-uvx` | Web Fetch & Markdown Extractor (Python/uvx) | `uvx` | `uvx mcp-server-fetch` | `readonly` | Fetch HTTP documentation/pages and extract clean Markdown chunks ideal for Data Airlock slicing. |
| `git-uvx` | Git Repository Inspector (Python/uvx) | `uvx` | `uvx mcp-server-git --repository .` | `readonly` | Read git status, commits, diffs, branches, and staged changes locally via Python uvx. |
| `sqlite-uvx` | SQLite Analyst MCP (Python/uvx) | `uvx` | `uvx mcp-server-sqlite --db-path ./nexus_state.db` | `readonly` | Inspect tables, schemas, and query local SQLite databases securely via uvx. |
| `time-uvx` | Time & IANA Timezone Converter (Python/uvx) | `uvx` | `uvx mcp-server-time` | `readonly` | Zero-secret timezone resolution and cross-timezone timestamp conversion tool. |
| `qdrant-uvx` | Qdrant Semantic Vector Memory (Python/uvx) | `uvx` | `uvx mcp-server-qdrant` | `write` | Store and semantically search vector memories with Qdrant collections via Python uvx. |
| `fastmcp-python` | Custom FastMCP Python Module Server | `python` | `python3 -m my_custom_mcp_server` | `readonly` | Run any local Python FastMCP / official Python MCP SDK module directly inside virtualenvs or uv environments. |
| `github-docker` | Official GitHub MCP Server (Docker Image) | `docker` | `docker run -i --rm -e GITHUB_PERSONAL_ACCESS_TOKEN ghcr.io/github/github-mcp-server` | `write` | Container-isolated official Go GitHub MCP server supporting code scanning alerts, PRs, Actions, and repos. |
| `native-binary-template` | Native Go / Rust / C++ Executable MCP Binary | `binary` | `mcp-grafana --transport stdio` | `readonly` | Attach compiled Go (e.g. mcp-grafana), Rust, Zig, or C++ native stdio MCP executables directly with zero Node/Python overhead. |
| `fast-anything` | fast-anything (pinned NEXUS fork) | `binary` | `fast-anything mcp` | `write` | Finds an app's hottest functions, ports them to Rust, proves the port on recorded real calls and switches the app over. Off until added; scan, CUDA trace and enable wait for the owner's approval (NTI-42). |

## Custom & Community Quorums

| ID | Name | Author | Rule | Min M | Threshold | Members |
|---|---|---|---|---|---|---|
| `red_blue_verifier_judge` | Constitutional 4-Way Triad (Builder + Red + Verifier + Judge) (Core) | NEXUS Core | `arbiter_veto` | 4 | 67% | Architect Builder, Red-Team Exploit Hunter, Formal Verifier (Blue Team) [VETO], Judge Synthesizer [VETO] |
| `parallel_sweep` | Parallel High-Throughput Sweep Council (Core) | NEXUS Core | `parallel_sweep` | 2 | 50% | Sweep Scanner Alpha, Sweep Scanner Beta |
| `epistemic_consensus` | Epistemic Consensus & JSD Divergence Ensemble (Core) | NEXUS Core | `weighted_consensus` | 3 | 70% | Conservative Fact Auditor, Analytical Synthesizer, Counterexample Skeptic |
| `single_slice` | Solo Specialist Slice (Low RAM) (Core) | NEXUS Core | `majority` | 1 | 50% | Solo Generalist |
| `community_appsec_audit_triad` | Community AppSec & Pentest Lab Council (Community) | NEXUS Open-Source Security SIG | `arbiter_veto` | 4 | 75% | Threat Modeler, Scoped Offensive Lab Reviewer, CWE/OWASP Verifier (Veto) [VETO], Audit Receipt Arbiter [VETO] |
| `community_scientific_peer_review` | Community Scientific Peer-Review Panel (Community) | NEXUS Open Science Community | `supermajority` | 4 | 75% | Roofline & Math Theorist, Methodology Skeptic, Artifact Reproducibility Auditor [VETO], Chief Peer-Review Editor |
| `community_polyglot_migration_council` | Community Polyglot Rust / TypeScript Council (Community) | NEXUS Systems Contributors | `weighted_consensus` | 3 | 70% | Rust Systems Lead, TS & CSP Security Guardian [VETO], E2E Contract Arbiter |
| `community_ultralight_edge_duo` | Community Ultralight 2×0.5B Proposer + Critic (Community) | NEXUS Edge Builders | `unanimous` | 2 | 100% | Edge Fast Proposer (0.5B), Edge Fact Critic (0.5B) [VETO] |

## Contributing a Toolkit or Custom Quorum

1. Export your validated JSON snippet from Desktop Studio **Generate Public List** / **Export Community PR JSON** or test locally with `nexus-cli tools add`.
2. Merge into `registry/mcp-toolkits.json` or `registry/community-quorums.json` via `node scripts/generate-registry.mjs --merge your-pack.json`.
3. Verify zero secret leakage or shell metacharacters using `node scripts/generate-registry.mjs --check`.


## Workflow contract schema

The versioned cross-project job, task, event, worker lease, approval, artifact, and verification envelope is defined in [workflow-v1.schema.json](schemas/workflow-v1.schema.json). A read-only example is available at [job.read-only.example.json](examples/workflow-v1/job.read-only.example.json). This is a transport contract; it does not itself implement scheduling, authorization, persistence, or worker execution. The `@nexus-engine/mcp-gateway` workspace test suite validates the schema and read-only fixture and rejects malformed identifiers/timestamps, unsafe egress values, unbounded budgets, credential-shaped extra fields, invalid event envelopes, and malformed lease/approval/verification envelopes. These tests are structural only: DAG cycle detection, tenant ownership, policy decisions, lease timing, replay protection, and state transitions remain runtime enforcement requirements.
