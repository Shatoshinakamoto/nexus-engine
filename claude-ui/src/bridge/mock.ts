/**
 * File: claude-ui/src/bridge/mock.ts
 * Purpose: In-browser stand-in for the desktop shells, used by the browser preview, documentation screenshots and
 *          UI tests. Response shapes were captured from a real `nexus-proxy` (mock upstream) on 2026-11-23 so views
 *          are exercised against the real contract. The UI shows a permanent "Demo data" banner when it runs.
 * Inputs: Bridge calls from views. Outputs: canned, in-memory data; nothing leaves the page.
 * Security: no network access, no storage outside memory; never bundled as the bridge inside a shell
 *          (transport.ts only falls back to it when neither shell transport exists).
 */

import { mockCoordAct, mockCoordGet } from "./mockCoord";
import { DEMO_BUNDLE, demoBundle, demoBundleChange } from "./mockBundle";
import { mockDocsAct, mockDocsGet } from "./mockDocs";
import { DEMO_SHEET, mockSheetsCalc } from "./mockSheets";
import { mockRosterGet } from "./mockRoster";
import { createStudioDemo } from "./mockStudio";
import { createMediaRulesDemo } from "./mockMediaRules";
import { markDemoRun, mockAuditFindings, mockAuditPlan, mockAuditGitignore, mockAuditHead, advanceDemoHead } from "./mockAudit";
import { defaultConfig, validateConfig, parseConfigJson } from "../shared/config";
import { chainEntry, requestDigest, verifyChain, webSha256Hex } from "../shared/audit";
import { configChanges } from "../shared/config-diff";
import { candidatePaths, checkFolder, checkProgramPath, downloadBytes, parseOllamaTags } from "../shared/setup";
import { mapStudioSettings } from "../shared/studio-import";
import { teachFileProblem } from "../lib/catdb";
import { STRICT_OFFLINE_SWITCH } from "../lib/safeguardSwitches";
import { SENSITIVE_PROXY_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "./types";
import { createMockHub, readLinkDemo } from "./mockHub";
import { createCommunityDemo, DEMO_KIT, DEMO_MODEL, DEMO_LISTINGS, DEMO_SHARE_CID } from "./mockCommunity";
import RT from "./fixtures/runtime.json";
import { mockDevelopAct, mockDevelopGet } from "./mockDevelop";
import { localProblem } from "../lib/localConnectors";
import { encodeWav, toBase64 } from "../lib/voice";
import type {
  AuditEntry,
  Bridge,
  BridgeEvent,
  HeldToolCall,
  IdeStatus,
  CallResult,
  DesktopConfig,
  ErrorCode,
  IntakeResult,
  LocalModel,
  ProxyAction,
  RuntimeAction,
  ServiceId,
  PendingApproval,
  ServiceStatus,
} from "./types";

/**
 * Gap between streamed demo pieces in ms (default 45). The chat render benchmark (`tests/chat-render-bench.mjs
 * --delta-ms`) sets `globalThis.__nexusDemoDeltaMs` before the page loads to imitate a fast local model.
 * SECURITY: demo bridge only; the value is clamped to 1..1000 so a bad value cannot spin or stall (CWE-20, CWE-400).
 */
function demoDeltaMs(): number {
  const v = (globalThis as { __nexusDemoDeltaMs?: unknown }).__nexusDemoDeltaMs;
  return typeof v === "number" && Number.isFinite(v) ? Math.min(1000, Math.max(1, Math.round(v))) : 45;
}


const NOW = Date.now();
const LABELS: Record<ServiceId, string> = { proxy: "NEXUS Proxy", runtime: "NEXUS Runtime", gateway: "MCP Gateway", ollama: "Ollama" };

function svc(id: ServiceId, state: ServiceStatus["state"], port: number, extra: Partial<ServiceStatus> = {}): ServiceStatus {
  return {
    id,
    label: LABELS[id],
    state,
    managed: id !== "ollama",
    port,
    url: `http://127.0.0.1:${port}`,
    pid: state === "running" ? 40000 + port % 1000 : null,
    restarts: 0,
    startedAt: state === "running" ? NOW - 42 * 60_000 : null,
    lastError: null,
    version: state === "running" || state === "external" ? "0.1.0" : null,
    adopted: false,
    ...extra,
  };
}

/** ToolCard shape from crates/nexus-store (`ToolCard`). */
function card(server: string, tool: string, purpose: string, level: string, tags: string, sig: string, props: Record<string, unknown>, required: string[]) {
  return {
    id: `${server}:${tool}`,
    server_name: server,
    tool_name: tool,
    capability_tags: tags,
    one_line_purpose: purpose,
    compact_signature: sig,
    full_schema_json: JSON.stringify({ type: "object", properties: props, required }),
    side_effect_level: level,
  };
}

const TOOLS = [
  card("filesystem", "read_file", "Read complete UTF-8 contents of an allow-listed file", "readonly", "filesystem,read,text,source", "read_file(path: string) -> string", { path: { type: "string", description: "File path inside the workspace" } }, ["path"]),
  card("filesystem", "list_directory", "List files and folders inside an allowed directory", "readonly", "filesystem,list", "list_directory(path: string) -> string[]", { path: { type: "string" } }, ["path"]),
  card("filesystem", "write_file", "Create or overwrite a file inside workspace roots", "write", "filesystem,write", "write_file(path: string, content: string)", { path: { type: "string" }, content: { type: "string" } }, ["path", "content"]),
  card("git", "git_status", "Show the working tree status of a repository", "readonly", "git,vcs,status", "git_status(repo_path: string)", { repo_path: { type: "string" } }, ["repo_path"]),
  card("git", "git_commit", "Record staged changes to the repository", "write", "git,vcs,commit", "git_commit(repo_path: string, message: string)", { repo_path: { type: "string" }, message: { type: "string" } }, ["repo_path", "message"]),
  card("fetch", "fetch", "Fetch a URL and return it as Markdown", "readonly", "web,http,fetch", "fetch(url: string, max_length?: int)", { url: { type: "string" }, max_length: { type: "integer", minimum: 1, maximum: 100000 } }, ["url"]),
  card("sqlite", "read_query", "Run a read-only SELECT against a local SQLite database", "readonly", "database,sql,read", "read_query(query: string)", { query: { type: "string" } }, ["query"]),
  card("sqlite", "drop_table", "Drop a table from the database", "destructive", "database,sql,delete", "drop_table(table: string)", { table: { type: "string" } }, ["table"]),
];

/** What the demo Ollama reports from `/api/tags` (the proxy passes the same list through). */
const OLLAMA_TAGS = { models: [{ name: "llama3.2:latest", model: "llama3.2:latest", size: 2_048_000_000, digest: "sha256:a1b2c3d4", modified_at: "2026-11-18T00:00:00Z", details: { family: "llama", parameter_size: "3.2B", quantization_level: "Q4_K_M", format: "gguf" } }, { name: "qwen2.5-coder:7b", model: "qwen2.5-coder:7b", size: 4_680_000_000, digest: "sha256:b2c3d4e5", modified_at: "2026-11-20T00:00:00Z", details: { family: "qwen2", parameter_size: "7.6B", quantization_level: "Q4_K_M", format: "gguf" } }, { name: "nomic-embed-text:latest", model: "nomic-embed-text:latest", size: 274_000_000, digest: "sha256:c3d4e5f6", modified_at: "2026-11-18T00:00:00Z", details: { family: "nomic", parameter_size: "137M", quantization_level: "F16", format: "gguf" } }] };

const MODELS: LocalModel[] = [
  { name: "qwen2.5-coder-7b-instruct-q4_k_m.gguf", path: "~/models/qwen2.5-coder-7b-instruct-q4_k_m.gguf", root: "~/models", format: "gguf", sizeBytes: 4_683_000_000, modifiedAt: NOW - 6 * 86400_000 },
  { name: "llama-3.2-3b.nexus", path: "~/.cache/nexus/models/llama-3.2-3b.nexus", root: "~/.cache/nexus/models", format: "nexus-ternary", sizeBytes: 812_000_000, modifiedAt: NOW - 2 * 86400_000 },
  { name: "phi-4-mini.nxm", path: "~/.cache/nexus/models/phi-4-mini.nxm", root: "~/.cache/nexus/models", format: "nxm", sizeBytes: 1_950_000_000, modifiedAt: NOW - 86400_000 },
  { name: DEMO_BUNDLE, path: `~/.cache/nexus/models/${DEMO_BUNDLE}`, root: "~/.cache/nexus/models", format: "nxm", sizeBytes: 21_400_000, modifiedAt: NOW - 3600_000 },
  { name: "mistral-7b-v0.3/model.safetensors", path: "~/.cache/huggingface/hub/mistral-7b-v0.3/model.safetensors", root: "~/.cache/huggingface/hub", format: "safetensors", sizeBytes: 14_480_000_000, modifiedAt: NOW - 20 * 86400_000 },
];

/** What the demo's Browse files / Browse folder dialogs and drops "find" (the real shell walks the disk). */
const PICKED_MODELS: LocalModel[] = [
  { name: "ollama · qwen2.5:0.5b", path: "~/.ollama/models/blobs/sha256-c5396e06af294bd101b30dce59131a76d2b773e76950acc870eda801d3ab0515", root: "~/.ollama/models", format: "gguf", sizeBytes: 397_807_936, modifiedAt: NOW - 3 * 86400_000, ollamaRole: "model" },
  { name: "lmstudio-community/Qwen2.5-0.5B-Instruct-GGUF/Qwen2.5-0.5B-Instruct-Q8_0.gguf", path: "~/.lmstudio/models/lmstudio-community/Qwen2.5-0.5B-Instruct-GGUF/Qwen2.5-0.5B-Instruct-Q8_0.gguf", root: "~/.lmstudio/models", format: "gguf", sizeBytes: 531_000_000, modifiedAt: NOW - 5 * 86400_000 },
  { name: "qwen2.5-0.5b-instruct/model.safetensors", path: "~/models/qwen2.5-0.5b-instruct/model.safetensors", root: "~/models", format: "safetensors", sizeBytes: 988_000_000, modifiedAt: NOW - 9 * 86400_000 },
];

/** The demo intake answer: the same shape the shell's crate::model_intake returns. */
function demoIntake(mode: "files" | "folder"): IntakeResult {
  const models = mode === "files" ? PICKED_MODELS.slice(0, 1) : PICKED_MODELS;
  return { ok: true, models, skipped: mode === "folder" ? [{ name: "downloads/readme.txt", reason: "Not a model file type." }] : [], truncated: false };
}

function delay<T>(value: T, ms = 120): Promise<T> {
  return new Promise((resolve) => setTimeout(() => resolve(value), ms));
}

function hex(n: number): string {
  const bytes = new Uint8Array(n);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Live tuning defaults reported by a real nexus-proxy 0.1.0 (`GET /nexus/config`, 2026-11-23). */
const TUNING_DEFAULTS: Record<string, unknown> = { active_model_mode: "standard_proxy", airlock_threshold: 250, episodic_recall_budget_tokens: 256, failure_loop_guard: true, quality_tier: "medium", readonly_cache_ttl_ms: 60000, require_fact_provenance: true, semantic_cache_enabled: true, semantic_cache_threshold: 0.85, strict_schema_validation: true, system_instructions_override: null, token_budget: 2048, top_k_tools: 5, vision_dedup_enabled: true, working_memory_max_words: 650 };


/** The demo's made-up Workspace folder (no real files are read in the browser preview). */
const DEMO_WS = { id: "ws_0123456789abcdef", name: "demo-project", path: "/home/you/projects/demo-project" };
const demoWorkspace = {
  attached: false,
  files: new Map<string, string>([
    ["README.md", "# Demo project\n\nA tiny project used by the NEXUS Desktop preview.\n"],
    ["src/main.py", "def greet(name):\n    # TODO: say more\n    return f\"Hello, {name}\"\n\nprint(greet(\"NEXUS\"))\n"],
    ["src/config.toml", "[app]\nname = \"demo\"\nport = 8080\n"],
    ["bench/runs.nxs", DEMO_SHEET],
  ]),
};
/**
 * NTI-38: a second demo folder standing in for another app's skills folder (`~/.claude/skills`). Typing its path in
 * Chat › Workspace attaches it next to the project; the Develop `@` palette then lists its skills ("from skills").
 */
const DEMO_SKILLS_WS = { id: "ws_fedcba9876543210", name: "skills", path: "/home/you/.claude/skills" };
const demoSkills = {
  attached: false,
  files: new Map<string, string>([
    ["review/SKILL.md", "---\nname: review\ndescription: Review a change for bugs before it is merged.\n---\n1. Read the whole diff first.\n2. Name each bug with its file and line.\n"],
    ["release-notes/SKILL.md", "---\nname: release-notes\ndescription: Write release notes from merged changes.\n---\n1. List user-visible changes.\n"],
  ]),
};
/** CSH-46: the folder that the demo "copied" its community skill to; "Attach in Develop" attaches this one folder. */
const DEMO_SKILL_WS = { id: "ws_00aa11bb22cc33dd", name: "sql-helper", path: "/home/you/.nexus/skills/sql-helper" };
const demoSkill = {
  attached: false,
  files: new Map<string, string>([["SKILL.md", "---\nname: sql-helper\ndescription: Write careful SQL and explain each query.\n---\n1. Ask for the tables first.\n2. Explain every join.\n"]]),
};
/** Every folder of the demo; any other path attaches the first one, the project. */
const DEMO_FOLDERS = [{ info: DEMO_WS, state: demoWorkspace }, { info: DEMO_SKILLS_WS, state: demoSkills }, { info: DEMO_SKILL_WS, state: demoSkill }];
/** The attached demo folder with this id, or null. */
const demoFolder = (id: string) => DEMO_FOLDERS.find((f) => f.info.id === id && f.state.attached) ?? null;
/** Connections of the demo (no network is used in the browser preview). */
const demoConnections: { enabled: boolean; items: import("./types").ConnectionInfo[] } = { enabled: false, items: [] };
/** Demo connectors the person "signed in" to (the preview opens no browser and keeps no token). */
/** Local connectors in the browser preview (plan DEV-36); nothing is ever started. */
const demoLocal: import("./types").LocalConnectorInfo[] = [];
const demoLocalRunning = new Set<string>();
const demoSignedIn = new Set<string>();
/** Demo connector tools (the preview contacts no connector). */
const DEMO_MCP_TOOLS = [
  { name: "search", description: "Search the service (demo).", inputSchema: { type: "object", properties: { query: { type: "string" } }, required: ["query"] }, readOnly: true },
  { name: "get_item", description: "Read one item by id (demo).", inputSchema: { type: "object", properties: { id: { type: "string" } }, required: ["id"] }, readOnly: true },
  { name: "create_item", description: "Create an item (demo).", inputSchema: { type: "object", properties: { title: { type: "string" } }, required: ["title"] }, readOnly: false },
];
/** A demo connector works without sign-in when its address names a public no-login server. */
const demoNeedsSignIn = (c: import("./types").ConnectionInfo) => !c.secret && !/deepwiki|learn\.microsoft|docs\.mcp\.cloudflare/.test(c.baseUrl);
const notAttached = () => ({ ok: false as const, error: "That folder is not attached.", code: "E_BAD_REQUEST" as const });

/** The same prefix/suffix line diff the shell uses (claude-rust core/src/workspace.rs line_diff). */
export function demoLineDiff(oldText: string, newText: string): { added: number; removed: number; diff: string } {
  const lines = (t: string) => (t === "" ? [] : t.replace(/\n$/, "").split("\n"));
  const a = lines(oldText);
  const b = lines(newText);
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  let end = 0;
  while (end < a.length - start && end < b.length - start && a[a.length - 1 - end] === b[b.length - 1 - end]) end++;
  const removed = a.slice(start, a.length - end);
  const added = b.slice(start, b.length - end);
  if (!removed.length && !added.length) return { added: 0, removed: 0, diff: "" };
  const out = [`@@ -${start + 1},${removed.length} +${start + 1},${added.length} @@`, ...a.slice(Math.max(0, start - 3), start).map((l) => ` ${l}`), ...removed.map((l) => `-${l}`), ...added.map((l) => `+${l}`), ...a.slice(a.length - end, a.length - end + 3).map((l) => ` ${l}`)];
  return { added: added.length, removed: removed.length, diff: `${out.join("\n")}\n` };
}

/** Whether the first demo model was "hashed" for the demo adapter in this session (CSH-44). */
let demoFitHashed = false;

/** What the browser preview says for work that only a real runtime can do. */
const ONLY_IN_THE_RUNTIME = "This runs in the NEXUS runtime on your computer; start the desktop app with the runtime to use it.";

export function createMockBridge(): Bridge {
  let tuningState: Record<string, unknown> = { ...TUNING_DEFAULTS };
  const listeners = new Set<(e: BridgeEvent) => void>();
  const emit = (e: BridgeEvent) => listeners.forEach((l) => l(e));
  /** Models "downloaded" in this demo session; Ollama's list includes them afterwards. */
  const pulledModels: (typeof OLLAMA_TAGS.models)[number][] = [];
  // `?first-run` in the address shows the first-run wizard, as a fresh install would (UI tests and screenshots).
  const query = typeof location !== "undefined" ? new URLSearchParams(location.search) : new URLSearchParams();
  const firstRun = query.has("first-run");
  // `?left-running` shows the runtime as taken over from the last session, and `?pending-approval` a confirmation
  // waiting in the approvals inbox, as the shells would (UI tests and screenshots of PR 4c).
  const leftRunning = query.has("left-running");
  // `?old-proxy` makes the demo proxy answer workflow runs like a nexus-proxy built before sandboxed runs (PRC-67,
  // 2026-12-16): it does not know the `sandboxed` field, so it confines nothing and confirms nothing (UI tests of
  // the "not sandboxed" warnings in Workflows).
  const oldProxy = query.has("old-proxy");
  let config: DesktopConfig = { ...defaultConfig(), setupDone: !firstRun, chat: { ...defaultConfig().chat, defaultModel: firstRun ? "" : "llama3.2:latest" } };

  /**
   * DR-28: the mock runtime's Offline Mode (mirrors `/v1/nexus/offline`, whose default is
   * `offline_mode: true`). While it is on, the outbound bridge calls (`models.pull`,
   * `catalog.search`, `updates.check`) refuse here exactly as the shell and the runtime
   * refuse them in a real build, and every refusal counts as a blocked outbound attempt
   * so the Connections page can show that the block is real.
   */
  let offlineMode = true;
  let demoHub: { url: string; key: boolean; last: unknown } | null = null;
  let blockedOutboundAttempts = 0;
  // Growth limits (owner 2026-11-30); same defaults as the runtime: no caps, keep 10 GiB free.
  let growthLimits: { max_parameters: number | null; max_storage_bytes: number | null; min_free_disk_bytes: number } = {
    max_parameters: null,
    max_storage_bytes: null,
    min_free_disk_bytes: 10 * 2 ** 30,
  };
  // Retrieval settings (owner 2026-11-30); same defaults as the runtime: empty profile, model defaults allowed.
  let directLoad = { enabled: true, transcode: "q8_0", max_transcoded_mb: null as number | null, ollama: true, lmstudio: true, verify_ollama_digest: false, identity: "off" };
  let retrievalSettings: { profile: Record<string, unknown>; allow_model_defaults: boolean } = { profile: {}, allow_model_defaults: true };

  /**
   * CG-01: the browser preview's Cogentic-style proof-discovery kernel, mirroring
   * crates/nexus-runtime/src/cogentic.rs (the rules, not the full cap table):
   * bounded sessions, dual verdict consensus (a draft is accepted only when the
   * individual verdict passes AND the cross-draft verdict accepts it), auditor
   * promotion of isolated-verified fragments into a deduplicated ledger with
   * content receipts, and recorded exclusions. Pure token bookkeeping: no
   * model calls, works while Offline Mode is on.
   */
  interface CgAttempt {
    id: string;
    direction_id: string;
    method: string;
    summary: string;
    proof_ref: string;
    claimed_fragments: { statement: string }[];
  }
  interface CgFragmentVerdict {
    statement: string;
    accepted: boolean;
    excludes?: string | null;
  }
  interface CgVerdict {
    attempt_id: string;
    individual_pass: boolean;
    objections: { verifier: string; step?: number; text: string }[];
    fragment_verdicts: CgFragmentVerdict[];
  }
  interface CgSession {
    session_id: string;
    problem: { statement: string; max_rounds: number; max_attempts_per_round: number };
    directions: { id: string; claim: string }[];
    status: "open" | "draft_accepted" | "budget_exhausted";
    round: number;
    record: { round: number; attempt_id: string; direction_id: string; method: string; failed_on?: string | null; accepted: boolean }[];
    ledger: { kind: "Lemma" | "Exclusion"; statement: string; source_attempt_id: string; verified_in_round: number; receipt: string; excludes?: string | null }[];
    advisor_notes: { round: number; kind: string; text: string }[];
    accepted_attempt_id: string | null;
    pending_attempts: CgAttempt[];
    pending_verdicts: CgVerdict[];
    cross_verdict: { accepted_attempt_ids: string[]; shared_blind_spots: string[] } | null;
  }
  const cgSessions = new Map<string, CgSession>();
  const cgNormalize = (s: string) => s.trim().toLowerCase().split(/\s+/).join(" ");
  const cgBad = (msg: string) => err(msg, "E_BAD_REQUEST");
  const cgUnknownSession = () => err("unknown session", "E_UNAVAILABLE");
  const services: Record<ServiceId, ServiceStatus> = {
    // Before the first-run setup nothing starts by itself (plan section 5.5), so a fresh install shows it stopped.
    proxy: svc("proxy", firstRun ? "stopped" : "running", 11435),
    runtime: leftRunning ? svc("runtime", "running", 11436, { adopted: true }) : svc("runtime", "stopped", 11436),
    gateway: svc("gateway", "stopped", 11437),
    ollama: svc("ollama", "external", 11434, { managed: false }),
  };
  // NTI-86: `?held-call` shows one MCP gateway call held for "Ask me first" (UI tests and screenshots). The demo has
  // no native dialog: "Review and run" there stands in for the person's "Run once".
  let heldCalls: HeldToolCall[] = query.has("held-call")
    ? [{ id: "0123456789abcdef0123456789abcdef", server: "filesystem", tool: "delete_file", argumentsText: JSON.stringify({ path: "notes/old-draft.md", recursive: false }, null, 2), createdAt: NOW - 30_000, expiresAt: NOW + 270_000 }]
    : [];
  // The approvals inbox: in the demo nothing asks unless `?pending-approval` is set (there are no native dialogs).
  let pendingApprovals: PendingApproval[] = query.has("pending-approval")
    ? [{ id: "demo-approval-1", action: "proxy.toolsExecute", target: "filesystem:write_file", title: "Run the tool filesystem:write_file?", since: NOW - 20_000, shown: true }]
    : [];
  const secrets = new Map<string, number>([["HF_TOKEN", NOW - 3 * 86400_000]]);
  const vault = new Map<string, unknown>();
  let memories = [
    { id: "mem_1795436805978", session_id: "default-session", entry_type: "fact", content: "The user prefers Rust for backend services and TypeScript for UI.", confidence: 0.9, created_at: NOW - 3_600_000, source_artifact_id: null },
    { id: "mem_1795436805979", session_id: "default-session", entry_type: "decision", content: "Desktop apps talk to services only through IPC; no local HTTP server.", confidence: 0.95, created_at: NOW - 7_200_000, source_artifact_id: null },
    { id: "mem_1795436805980", session_id: "default-session", entry_type: "observation", content: "Ollama is reachable on 127.0.0.1:11434 with 2 models installed.", confidence: 0.8, created_at: NOW - 9_000_000, source_artifact_id: null },
  ];
  let failures = [{ session_id: "default-session", tool_name: "filesystem:write_file", args_hash: "5d41402abc4b2a76b9719d911017c592", failure_count: 2, last_error: "Write tools are disabled (NEXUS_ALLOW_WRITE_TOOLS is not set)", failed_at_ms: NOW - 1_800_000 }];
  const artifacts = [
    { id: "49e7f0b9bbb69be4331721a5f3837fae9660460042f4f38acec70945fc8beec6", tool_name: "filesystem:read_file", byte_size: 68_000, created_at: NOW - 600_000, ttl: null, structure_map: '{"kind":"text","line_count":1421}' },
    { id: "a03f6b1e0c2f3cbd5b7a5d1f0e9c3b8d7a6e5f4c3b2a1908f7e6d5c4b3a29180", tool_name: "git:git_status", byte_size: 12_400, created_at: NOW - 1_200_000, ttl: 3600, structure_map: '{"kind":"text","line_count":212}' },
  ];
  // Newest first, like the shells return it. Entries form a real SHA-256 hash chain (shared/audit.ts), so the
  // Activity view's "Check the log" exercises the same code the Electron shell runs.
  const audit: AuditEntry[] = [];
  let auditTail: Promise<void> = Promise.resolve();
  const addAudit = (action: string, target: string, decision: AuditEntry["decision"], detail: string) => {
    auditTail = auditTail.then(async () => {
      const digest = await requestDigest(action, { target }, webSha256Hex);
      const entry = await chainEntry(audit[0] ?? null, { action, target, decision, detail, digest }, webSha256Hex);
      audit.unshift(entry);
      emit({ type: "audit", entry });
    });
  };
  addAudit("services.start", "proxy", "auto", "Auto-start at launch");
  addAudit("proxy.toolsExecute", "filesystem:read_file", "allowed", "Approved in dialog");
  addAudit("proxy.memoriesDelete", "mem_1795436805900", "declined", "Declined in dialog");

  const logs = (id: ServiceId) =>
    [
      "NEXUS proxy listening on 127.0.0.1:11435",
      "SQLite state opened (journal_mode=wal)",
      "Mock upstream enabled (NEXUS_MOCK_OLLAMA=1)",
      "POST /api/chat 200 412 packed tokens (saved 4,400)",
      "GET /nexus/tools 200",
    ].map((line, i) => ({ ts: NOW - (5 - i) * 60_000, service: id, stream: "stdout" as const, line }));

  const studio = createStudioDemo();
  const ok = <T>(data: T, headers: Record<string, string> = {}): CallResult<T> => ({ ok: true, data, headers });

  // Per-session folders of the demo (sessionRootSet); kept in memory like the real proxy.
  // Demo 9router config (crates/nexus-router9 Config shape).
  let router9Cfg = {
    providers: [
      { id: "ollama-local", format: "ollama", base_url: "http://127.0.0.1:11434", key_env: null, enabled: true },
      { id: "groq", format: "openai", base_url: "https://api.groq.com/openai/v1", key_env: "GROQ_API_KEY", enabled: false },
    ],
    combos: [{ name: "local-coding", strategy: "fallback", models: ["ollama-local/qwen3:8b", { model: "ollama-local/qwen2.5-coder:7b", tags: ["code"] }], sticky_limit: 1, smart: { policy: "smart", threshold: 0.8 }, judge: null }],
    aliases: { "claude-*": "local-coding" },
    default_model: null,
    settings: { keep_alive: "30m", load_timeout_s: 900, first_token_timeout_s: 900, stall_timeout_s: 300, min_num_ctx: 8192, max_num_ctx: 32768, heartbeat_s: 5, ollama_think: "request", local_round_robin_warm_only: true, warm_first_everywhere: false },
  };
  const sessionRoots = new Map<string, string>();

  async function proxyCall(action: ProxyAction, body: unknown): Promise<CallResult> {
    if (services.proxy.state !== "running") return { ok: false, error: "Cannot reach nexus-proxy at http://127.0.0.1:11435", code: "E_UNAVAILABLE" };
    if (SENSITIVE_PROXY_ACTIONS.includes(action)) addAudit(`proxy.${action}`, JSON.stringify(body ?? {}).slice(0, 80), "allowed", "Approved in dialog (demo)");
    const b = (body ?? {}) as Record<string, unknown>;
    switch (action) {
      case "health":
        return ok({ status: "ok", service: "nexus-proxy" });
      case "stateSummary":
        return ok({ artifacts: artifacts.length, episodic_memories: memories.length, task_edges: 3, task_nodes: 4, tool_cards: TOOLS.length });
      case "stateDetails":
        return ok({ database: { active_sessions_count: 2, freelist_count: 3, journal_mode: "wal", page_count: 412, page_size: 4096, total_artifact_bytes: 80_400 }, recent_artifacts: artifacts, sessions: ["default-session", "s1"], summary: {} });
      case "statePrune":
        return ok({ ok: true, pruned_artifacts: 1 });
      case "memoriesList":
        return ok({ count: memories.length, memories });
      case "memoriesUpsert": {
        const id = typeof b.id === "string" ? b.id : `mem_${Date.now()}`;
        memories = [{ id, session_id: String(b.session_id ?? "default-session"), entry_type: String(b.entry_type ?? "fact"), content: String(b.content ?? ""), confidence: 0.9, created_at: Date.now(), source_artifact_id: null }, ...memories.filter((m) => m.id !== id)];
        return ok({ id, ok: true });
      }
      case "memoriesDelete":
        memories = memories.filter((m) => m.id !== b.id);
        return ok({ ok: true });
      case "failuresList":
        return ok({ count: failures.length, failures });
      case "failuresClear":
        failures = [];
        return ok({ ok: true });
      case "toolsList":
        return ok({ count: TOOLS.length, tools: TOOLS });
      case "toolsRoute": {
        const q = String(b.q ?? "").toLowerCase();
        const words = q.split(/\s+/).filter(Boolean);
        const results = TOOLS.map((t) => {
          const hits = words.reduce((acc, w) => acc + (t.one_line_purpose.toLowerCase().includes(w) || t.capability_tags.includes(w) ? 1 : 0), 0);
          return { card: t, hits };
        })
          .filter((r) => r.hits > 0)
          .sort((a, c) => c.hits - a.hits)
          .slice(0, Number(b.top_k ?? 5))
          .map((r) => {
            const score = Math.round((r.hits / Math.max(1, words.length)) * 1000) / 1000;
            return { card: r.card, score, bm25_score: Math.round(score * 760) / 100, vector_score: Math.round(score * 810) / 1000, low_confidence: score < 0.5 };
          });
        return ok({ query: b.q ?? "", results, top_k: b.top_k ?? 5 });
      }
      case "toolsExecute":
        return ok({ tool_call_id: `call_${Date.now()}`, success: true, summary: `{"demo":true,"tool":"${String(b.tool_name ?? "")}"}`, extracted_facts: [], error: null, raw_artifact_id: null, next_capabilities: [], cache_hit: false });
      case "workflowsExecute": {
        // Mirrors the real pipeline: virtual and read-only tools run; write/destructive tools pause unless the proxy
        // was granted them (NEXUS_ALLOW_WRITE_TOOLS / NEXUS_ALLOW_DESTRUCTIVE_TOOLS), which the demo never is.
        // Read-only runs (PRC-67; crates/nexus-proxy/src/workflows.rs and routes/workflows.rs): with
        // `sandboxed: true` the proxy pauses at every step that is not read-only, also at virtual:task.update which
        // it otherwise runs, names its "read-only run" policy in the error and answers `sandboxed: true`. Without the
        // field, or with a proxy that does not know it (`?old-proxy`), nothing is confined and the answer has no
        // `sandboxed` field.
        // SECURITY: the demo follows that rule so the page under test never shows a write step succeeding in a
        // run it calls sandboxed, and so UI tests can check what the page says when the proxy confirms nothing
        // (CWE-451). Only a JSON `true` asks for the sandbox; the page always sends a boolean (the real proxy
        // refuses any other type).
        const sandboxed = b.sandboxed === true && !oldProxy;
        const confirmed = sandboxed ? { sandboxed: true } : {};
        const steps = Array.isArray(b.steps) ? (b.steps as { tool_name?: string; args?: Record<string, unknown> }[]) : [];
        const sid = String(b.session_id ?? "default-session");
        const results: unknown[] = [];
        for (const [i, step] of steps.entries()) {
          const name = String(step.tool_name ?? "");
          const virtual = name.replace(/^virtual:/, "");
          const level = ["capability.find", "artifact.query", "memory.recall"].includes(virtual) ? "readonly" : virtual === "task.update" ? "write" : TOOLS.find((t) => t.id === name)?.side_effect_level ?? "destructive";
          // The proxy's own grant covers only the built-in virtual:task.update; the sandbox rule overrides it.
          if (level !== "readonly" && (sandboxed || virtual !== "task.update")) {
            return ok({ status: "paused", completed_steps: i, paused_at_step: i, results, error: `Workflow paused: ${sandboxed ? "read-only run" : "server"} policy has not granted ${level} execution for ${name}`, ...confirmed });
          }
          const args = step.args ?? {};
          const summary =
            virtual === "capability.find"
              ? JSON.stringify({ description: String(args.description ?? args.query ?? ""), matched_count: 2, tools: ["filesystem:read_file", "filesystem:list_directory"] })
              : virtual === "memory.recall"
                ? JSON.stringify({ budget_tokens: Number(args.budget_tokens ?? 256), memories: memories.slice(0, 2).map((m) => m.content), query: String(args.query ?? ""), used_tokens: 31 })
                : virtual === "artifact.query"
                  ? JSON.stringify({ artifact_id: String(args.artifact_id ?? ""), query: String(args.query ?? ""), slice: "line 1: demo slice of the archived output" })
                  : JSON.stringify({ demo: true, tool: name });
          results.push({ tool_call_id: `wf-step-${sid}-${i}`, success: true, summary, extracted_facts: [], error: null, raw_artifact_id: null, next_capabilities: [], cache_hit: false });
        }
        return ok({ status: "completed", completed_steps: steps.length, results, ...confirmed });
      }
      case "artifactsList":
        return ok({ count: artifacts.length, artifacts });
      case "airlockQuery":
        return ok({ artifact_id: b.artifact_id, query: b.query, slice: "line 1: demo slice of the archived output\nline 2: …", tokens: 18 });
      case "airlockIngest":
        return ok({ artifact_id: hex(32), byte_size: String(b.payload ?? "").length, intercepted: true, original_tokens: 1600, compressed_tokens: 32, outcome: "Intercepted" });
      case "graphGet":
        return ok({ session_id: "default-session", nodes: [{ id: "goal", kind: "Goal", label: "Ship the redesigned desktop apps", status: "active" }, { id: "sg1", kind: "Subgoal", label: "Shared UI", status: "active" }, { id: "sg2", kind: "Subgoal", label: "Electron shell", status: "pending" }, { id: "f1", kind: "Fact", label: "Owner chose claude-ui/", status: "completed" }], edges: [{ from: "goal", to: "sg1" }, { from: "goal", to: "sg2" }, { from: "sg1", to: "f1" }] });
      case "packerPreview":
        return ok({ original_tokens: 4812, packed_tokens: 412, tokens_saved: 4400, prefix_hash: "9f3c2a71b0e44d1c8a5b6f7e8d9c0b1a2f3e4d5c6b7a8091a2b3c4d5e6f70812", sections: { system_instructions: "[SYSTEM_INSTRUCTIONS]\nYou are operating inside the NEXUS-CT runtime…", goal_and_constraints: "[GOAL_AND_CONSTRAINTS]\n- [Goal] (id=default, status=active)…", stable_task_graph_slice: "[STABLE_TASK_GRAPH_SLICE]\n- Shared UI (active)", episodic_concepts: "[EPISODIC_CONCEPTS]\n- The user prefers Rust…", available_tool_engrams: "[AVAILABLE_TOOL_ENGRAMS]\n- filesystem:read_file(path) …", dynamic_working_memory: "[DYNAMIC_WORKING_MEMORY]\n- [user]: " + String((b.messages as { content?: string }[] | undefined)?.at(-1)?.content ?? "") }, mounted_tool_schemas: [], working_memory_words: 9 });
      case "tags":
        return ok({ models: [...OLLAMA_TAGS.models, ...pulledModels] });
      case "ps":
        return ok({
          models: [
            { name: "llama3.2:latest", size: 3_100_000_000, size_vram: 2_400_000_000, expires_at: new Date(NOW + 240_000).toISOString() },
            // Demo of a native-runtime model with serving counters (shape of nexus-runtime /api/ps, RCR-13).
            {
              name: "qwen2.5-0.5b-q8",
              size: 529_000_000,
              nexus_serving: {
                batching: { admitted: 14, finished: 11, preempted: 0, refused: 0, peak_running: 6, running: 3, max_running: 8, injected: 2, injections_replayed: 0, kv_pages_used: 18, kv_pages_peak: 40, kv_pages_total: 4096, kv_tokens_held: 262, kv_fragmentation_permille: 90, kv_fragmentation_avg_permille: 143 },
                kv_page_tokens: 16,
                matvec_threads: 4,
              },
            },
          ],
          nexus_execution_mode: "mock",
        });
      case "modelWarm":
        return ok({ model: String(b.model ?? ""), done: true, done_reason: "load", load_ms: 0 });
      case "show":
        return ok({ modelfile: "FROM llama3.2", parameters: "temperature 0.7", details: { family: "llama" } });
      case "openaiModels":
        return ok({ data: [{ id: "llama3.2:latest" }, { id: "qwen2.5-coder:7b" }], object: "list" });
      case "embed":
        return ok({ embeddings: [[0.1, 0.2, 0.3]] });
      case "configGet":
        return ok({ ok: true, startup: { db_path: "<app data>/services/nexus_state.db", host: "127.0.0.1", mcp_gateway_enabled: false, mock_ollama: true, ollama_url: "http://127.0.0.1:11434", port: 11435 }, tuning: tuningState });
      case "configSet":
        tuningState = { ...tuningState, ...b };
        return ok({ ok: true, tuning: tuningState });
      case "configReset":
        tuningState = { ...TUNING_DEFAULTS };
        return ok({ ok: true, reset: true, tuning: tuningState });
      // PR 6 routes; shapes follow crates/nexus-proxy/src/ledger.rs, session_roots.rs and the P2P-AI profile page.
      case "metricsTokens": {
        const totals = { requests: 42, original_tokens: 96_400, packed_tokens: 18_300, saved_tokens: 78_100 };
        return ok({ since: NOW - 3_600_000, totals, by_model: { "llama3.2:latest": totals }, sessions_tracked: 2, session: typeof b.session_id === "string" ? { session_id: b.session_id, ...totals } : null });
      }
      case "sessionRootGet":
        return ok({ session_id: typeof b.session_id === "string" ? b.session_id : "default-session", root: sessionRoots.get(String(b.session_id ?? "default-session")) ?? null, enabled: true });
      case "sessionRootSet": {
        const id = typeof b.session_id === "string" ? b.session_id : "default-session";
        if (typeof b.root === "string" && b.root.trim()) sessionRoots.set(id, b.root);
        else sessionRoots.delete(id);
        return ok({ session_id: id, root: sessionRoots.get(id) ?? null });
      }
      // 9router tab (nexus-router9 under /r9). Shapes follow crates/nexus-router9/src/server.rs and status.rs.
      case "r9Status":
        return ok({
          active: [{ id: "r9_demo2", api: "anthropic", requested: "claude-sonnet-4-5", route: "local-coding [ollama-local/qwen3:8b, ollama-local/qwen2.5-coder:7b]: fallback in listed order", phase: "loading qwen3:8b (num_ctx 20480)", model: "ollama-local/qwen3:8b", attempts: [], elapsed_ms: 14_200, ok: null, tokens_in: 0, tokens_out: 0 }],
          recent: [{ id: "r9_demo1", api: "openai", requested: "local-coding", route: "local-coding [ollama-local/qwen3:8b, ollama-local/qwen2.5-coder:7b]: fallback in listed order", phase: "done", model: "ollama-local/qwen2.5-coder:7b", attempts: [{ model: "ollama-local/qwen3:8b", outcome: "prompt needs about 41000 tokens but qwen3:8b is limited to 32768 here", ms: 12 }, { model: "ollama-local/qwen2.5-coder:7b", outcome: "ok", ms: 48_300 }], elapsed_ms: 48_320, ok: true, tokens_in: 10_744, tokens_out: 212 }],
          counters: { served: 1, failed: 0, fallbacks: 1, loads: 2 },
          loaded: [{ provider: "ollama-local", model: "qwen2.5-coder:7b", context_length: 32768, vram_bytes: 6_400_000_000 }],
        });
      case "r9ConfigGet":
        return ok({ config: router9Cfg, path: "~/.nexus/router9.json", key_env_set: { GROQ_API_KEY: false } });
      case "r9ConfigSet":
        router9Cfg = structuredClone(b) as typeof router9Cfg;
        return ok({ ok: true });
      case "r9Providers":
        return ok({ schema: "nexus.router9.providers/v1", providers: [
          { id: "ollama-local", name: "Ollama Local", format: "ollama", base_url: "http://127.0.0.1:11434", key_env: null, local: true },
          { id: "lm-studio", name: "LM Studio", format: "openai", base_url: "http://127.0.0.1:1234/v1", key_env: null, local: true },
          { id: "nexus-runtime", name: "NEXUS runtime (native)", format: "openai", base_url: "http://127.0.0.1:11436/v1", key_env: null, local: true },
          { id: "groq", name: "Groq", format: "openai", base_url: "https://api.groq.com/openai/v1", key_env: "GROQ_API_KEY", local: false },
          { id: "openrouter", name: "OpenRouter", format: "openai", base_url: "https://openrouter.ai/api/v1", key_env: "OPENROUTER_API_KEY", local: false },
          { id: "anthropic", name: "Anthropic", format: "anthropic", base_url: "https://api.anthropic.com/v1", key_env: "ANTHROPIC_API_KEY", local: false },
        ] });
      case "r9Models":
        return ok({ object: "list", data: [{ id: "local-coding" }, { id: "ollama-local/qwen3:8b" }, { id: "ollama-local/qwen2.5-coder:7b" }, { id: "ollama-local/llama3.2:3b" }] });
      case "r9Test":
        return ok({ choices: [{ message: { role: "assistant", content: "Hello from the demo router!" } }] });
      // Warm pool, benchmark and auto-fill (shapes follow crates/nexus-router9/src/pool.rs, orchestra.rs, bench.rs).
      case "r9Discover":
        return ok({ servers: [
          { id: "ollama-local", name: "Ollama", format: "ollama", base_url: "http://127.0.0.1:11434", up: true, models: ["qwen3:8b", "qwen2.5-coder:7b", "llama3.2:3b", "qwen3:1.7b"], configured: true },
          { id: "nexus-runtime", name: "NEXUS runtime (native)", format: "ollama", base_url: "http://127.0.0.1:11436", up: true, models: ["qwen3.5-0.8b"], configured: false },
          { id: "lm-studio", name: "LM Studio", format: "openai", base_url: "http://127.0.0.1:1234/v1", up: false, models: [], configured: false },
        ] });
      case "r9ProviderModels":
        return ok({ provider: "ollama-local", models: ["ollama-local/qwen3:8b", "ollama-local/qwen2.5-coder:7b", "ollama-local/llama3.2:3b", "ollama-local/qwen3:1.7b"] });
      case "r9PoolGet":
        return ok({ pool: { enabled: true, members: [{ model: "ollama-local/qwen3:8b", role: "lead", num_ctx: 16384 }, { model: "ollama-local/qwen3:1.7b", role: "fast", num_ctx: 16384 }], vram_gb: 12, headroom_pct: 15, protect: true },
          keeper: { members: [{ model: "ollama-local/qwen3:8b", state: "warm", loads: 1, evictions: 0, last_load_ms: 21_400, measured_bytes: 7_900_000_000, note: "" }, { model: "ollama-local/qwen3:1.7b", state: "warm", loads: 1, evictions: 0, last_load_ms: 4_100, measured_bytes: 2_600_000_000, note: "" }], warnings: [] },
          host: { ram_total: 34_000_000_000, ram_avail: 22_000_000_000, cpus: 16, os: "windows" } });
      case "r9PoolPlan":
        return ok({ plan: { members: [
          { model: "ollama-local/qwen3:8b", role: "lead", num_ctx: 16384, est_bytes: 7_800_000_000, params_b: 8.19, tags: ["reasoning", "tools"] },
          { model: "ollama-local/qwen2.5-coder:7b", role: "code", num_ctx: 16384, est_bytes: 6_100_000_000, params_b: 7.62, tags: ["code", "tools"] },
          { model: "ollama-local/qwen3:1.7b", role: "fast", num_ctx: 16384, est_bytes: 2_700_000_000, params_b: 2.03, tags: ["reasoning", "tools"] },
        ], total_bytes: 16_600_000_000, budget_bytes: 28_900_000_000, target: 3, achieved: 3, why: "3 model(s) using about 15.5 of 26.9 GiB; lead ollama-local/qwen3:8b", warnings: [], ollama_env: ["OLLAMA_MAX_LOADED_MODELS=3", "OLLAMA_NUM_PARALLEL=1"] } });
      case "r9PoolApply":
      case "r9PoolRelease":
      case "r9BenchStart":
      case "r9BenchStop":
        return ok({ ok: true });
      case "dbTelemetryRecent":
        // Honest preview (mock audit rule): no database engine runs in the browser, so nothing publishes.
        return ok({ events: [], stats: { published: 0, delivered: 0, coalesced: 0, dropped_invalid: 0 }, last_seq: 0, ring_cap: 4096 });
      // ARTEX agent-security panel (ARX-10). Honest preview (mock audit rule): no real ARTEX is connected in the
      // browser demo, so the adapter reports itself off and the actions do nothing rather than inventing findings.
      case "artexStatus":
        return ok({ enabled: false, configured: false, endpoint_set: false, authorized: false });
      case "artexHealth":
        return ok({ ok: false, demo: true, note: "Demo data: no ARTEX connected. Turn it on in Settings › Extra features." });
      case "artexCreateEngagement":
        return ok({ created: false, demo: true, note: "Demo data: connect a real ARTEX to create engagements." });
      case "artexFindings":
        return ok({ findings: [], demo: true });
      case "registeredEnginesList":
        return ok({ engines: [] });
      // Demo answers with the shape of the real proxy, for one task that needs an approval. The three changing calls
      // check their fields as the proxy does, so a wrong field name fails in demo mode and in tests too.
      case "workflowV1Submit":
        return ok({ job_id: String(b.job_id ?? "wf_demo_job"), tenant_id: String(b.tenant_id ?? "local"), status: "queued", event_sequence: 1, task_count: 1, execution: "persisted_only" });
      case "workflowV1Status":
        return ok({
          job_id: String(b.job_id ?? "wf_demo_job"), tenant_id: String(b.tenant_id ?? "local"), status: "queued", version: 1,
          tasks: [{ task_id: "demo_write", kind: "repository.write", status: "ready", side_effect_class: "write", needs_approval: true, task_sha256: "ab".repeat(32), attempt_count: 0 }],
        });
      case "workflowV1Events":
        return ok({ job_id: String(b.job_id ?? "wf_demo_job"), tenant_id: String(b.tenant_id ?? "local"), events: [], next_after_sequence: 0 });
      case "workflowV1Cancel":
      case "workflowV1Approve":
      case "workflowV1Verify": {
        const needed = {
          workflowV1Cancel: ["event_id"],
          workflowV1Approve: ["approval_id", "operation", "args_digest_hex", "target", "ttl_ms", "event_id"],
          workflowV1Verify: ["verification_id", "outcome", "summary", "event_id"],
        }[action as "workflowV1Cancel" | "workflowV1Approve" | "workflowV1Verify"];
        const missing = needed.filter((k) => b[k] === undefined);
        if (missing.length > 0) return err(`Failed to deserialize the JSON body into the target type: missing field ${missing[0]}`, "E_BAD_REQUEST", 422);
        return ok({ demo: true, job_id: String(b.job_id ?? "wf_demo_job") });
      }
      case "r9BenchGet":
        return ok({ running: false, phase: "done", done: 12, total: 12, log: ["qwen3:1.7b tool: could (real tool call)"], error: null, report: {
          models: [
            { model: "ollama-local/qwen3:8b", params_b: 8.19, load_ms: 21_400, passed: 6, of: 6, agent_ready: true, tasks: ["follow", "math", "code", "json", "tool", "long"].map((t) => ({ task: t, what: t, could: true, reason: "correct", ms: 9_000 })) },
            { model: "ollama-local/qwen3:1.7b", params_b: 2.03, load_ms: 4_100, passed: 4, of: 6, agent_ready: true, tasks: ["follow", "math", "code", "json", "tool", "long"].map((t) => ({ task: t, what: t, could: t !== "code" && t !== "math", reason: t === "code" ? "answered 56, expected 35" : "correct", ms: 3_000 })) },
          ],
          pool_test: { ran: true, could: true, verdict: "could keep 2 model(s) loaded and answering at once", concurrent_wall_ms: 6_200, reloads: 0 },
          orchestration: [
            { setup: "lead alone (qwen3:8b)", passed: 2, of: 2, total_ms: 61_000, tasks: [] },
            { setup: "swarm (qwen3:8b + 1 helper(s))", passed: 2, of: 2, total_ms: 74_000, tasks: [] },
            { setup: "smallest alone (qwen3:1.7b)", passed: 1, of: 2, total_ms: 22_000, tasks: [] },
          ],
          recommendation: { agent_model: "ollama-local/qwen3:8b", best_setup: "lead alone (qwen3:8b)", pool: [{ model: "ollama-local/qwen3:8b", role: "lead", num_ctx: 16384 }, { model: "ollama-local/qwen3:1.7b", role: "fast", num_ctx: 16384 }], ollama_env: ["OLLAMA_MAX_LOADED_MODELS=2", "OLLAMA_NUM_PARALLEL=1"] },
        } });
      case "p2pProfile":
        // The demo proxy runs without the P2P-AI profile, so the handshake is absent, as on a real default proxy.
        return { ok: false, error: "not found", status: 404, code: "E_UPSTREAM" };
      default:
        return { ok: false, error: "Not available in demo", code: "E_NOT_ALLOWED" };
    }
  }

  // Runtime state for the demo, seeded from responses captured from a real nexus-runtime (fixtures/runtime.json).
  const rt = structuredClone(RT);
  // Media safety rules (child-safety broad screen switch), per bridge like `rt`.
  const media = createMediaRulesDemo();
  // Installed community items (CSH-46/48), per bridge; a used quorum item shows up in the demo's quorum list.
  const community = createCommunityDemo(rt.quorums.quorums);
  const peers: Record<string, unknown>[] = [];
  const demoJobs = new Map<string, string>();
  /** Demo conversions that the quality check held, with the sentence of the runtime (UIX-20). */
  const demoHeld = new Map<string, string>();
  const err = (error: string, code: ErrorCode, status?: number): CallResult => ({ ok: false, error, code, status });

  async function runtimeCall(action: RuntimeAction, body: unknown): Promise<CallResult> {
    if (services.runtime.state !== "running") return err("nexus-runtime is not running. Start it from Home or Runtime.", "E_UNAVAILABLE");
    if (SENSITIVE_RUNTIME_ACTIONS.includes(action)) addAudit(`runtime.${action}`, JSON.stringify(body ?? {}).slice(0, 80), "allowed", "Approved in dialog (demo)");
    const b = (body ?? {}) as Record<string, unknown>;
    switch (action) {
      case "health":
        return ok(rt.health);
      case "models":
        return ok({ data: [], object: "list" });
      case "safeguardsGet":
        return ok(rt.safeguards);
      case "safeguardsToggle": {
        // Shapes follow a real nexus-runtime 0.1.0 (captured 2026-11-23).
        const item = rt.safeguards.safeguards.find((x) => x.id === b.id);
        if (!item) return err("Invalid input: Unknown safeguard id", "E_UPSTREAM", 400);
        if (!item.configurable && b.enabled === false)
          return err(`Security violation: Safeguard '${item.title}' (${item.id}) is a locked runtime core invariant and cannot be disabled`, "E_UPSTREAM", 400);
        item.enabled = Boolean(b.enabled);
        // Like the runtime: Strict Offline Mode switches Offline Mode on, and leaves it on when it is switched off.
        if (item.id === STRICT_OFFLINE_SWITCH && item.enabled) offlineMode = true;
        rt.safeguards.active_profile = "custom";
        rt.safeguards.enabled_count = rt.safeguards.safeguards.filter((x) => x.enabled).length;
        return ok({
          status: "updated",
          active_profile: "custom",
          enabled_count: rt.safeguards.enabled_count,
          total_safeguards: rt.safeguards.safeguards.length,
          updated: item,
          latest_audit: { decision: item.enabled ? "enabled" : "disabled", detail: `enabled=${item.enabled}, require_confirmation=false, scopes=0`, event: "toggle", receipt_id: `nxguard_${hex(12)}`, safeguard_id: item.id, target_scope: null },
        });
      }
      case "mediaSafeguardsGet":
        return ok(media.get());
      case "mediaSafeguardsToggle":
        // The 200-with-refusal shape of the runtime (a locked rule answers { ok: false, refused }).
        return ok(media.toggle(String(b.rule_id ?? ""), b.enabled === true));
      case "safeguardsProfile": {
        const profile = rt.safeguards.profiles.find((x) => x.id === b.profile_id);
        if (!profile) return err("Failed to deserialize the JSON body into the target type: profile_id: unknown variant", "E_BAD_REQUEST", 422);
        rt.safeguards.active_profile = profile.id;
        for (const x of rt.safeguards.safeguards) x.enabled = x.configurable ? (profile.id === "authorized_pentest_lab" && x.id === "pentesting_offensive_security" ? false : x.id === STRICT_OFFLINE_SWITCH ? profile.id === "strict_airgap" : true) : true;
        if (profile.id === "strict_airgap") offlineMode = true;
        rt.safeguards.enabled_count = rt.safeguards.safeguards.filter((x) => x.enabled).length;
        return ok({ status: "profile_applied", active_profile: profile.id, total_safeguards: rt.safeguards.safeguards.length, enabled_count: rt.safeguards.enabled_count, profiles: rt.safeguards.profiles, safeguards: rt.safeguards.safeguards, audit_log: [] });
      }
      case "governorGet":
        return ok(rt.governor);
      case "governorSet":
        rt.governor.governor_config = { ...rt.governor.governor_config, ...(b as object) };
        return ok({ ok: true, persisted: true, governor_config: rt.governor.governor_config });
      case "governorEvaluate":
        return ok(rt.governorEvaluate);
      case "quorumsList":
        return ok(rt.quorums);
      case "quorumsEvaluate": {
        const q = rt.quorums.quorums.find((x) => x.id === b.quorum_id) ?? rt.quorums.quorums[0];
        return ok({ ...rt.quorumEvaluate, quorum_id: q.id, quorum_name: q.name, voting_rule: q.voting_rule });
      }
      case "sweepPeersList":
        return ok({ ok: true, count: peers.length, online_count: peers.filter((x) => x.online !== false).length, peers });
      case "sweepPeersAdd": {
        const peer = { ...b, online: true, role: "audit_worker" };
        const i = peers.findIndex((x) => x.peer_id === b.peer_id);
        if (i >= 0) peers[i] = peer;
        else peers.push(peer);
        return ok({ ok: true, persisted: true, peer, count: peers.length, online_count: peers.length, peers });
      }
      case "sweepPeersRemove": {
        const i = peers.findIndex((x) => x.peer_id === b.peer_id);
        if (i >= 0) peers.splice(i, 1);
        return ok({ ok: true, deleted: i >= 0, peer_id: b.peer_id, persisted: true, count: peers.length, peers });
      }
      case "sweepPlan": {
        if (peers.length === 0) return err(rt.sweepPlanNoPeers.error.message, "E_UPSTREAM", 400);
        // Same arithmetic as compute_p2p_audit_sweep_plan for whole-number slice sizes (enough for the demo).
        const total = Number(b.total_model_b ?? 600);
        const ctx = Number(b.context_tokens ?? 1_000_000_000);
        const wave = peers.reduce((a, x) => a + Number(x.slice_size_b ?? 1) * Number(x.concurrency_m ?? 1), 0);
        const waves = Math.ceil(total / Math.max(wave, 0.1));
        const solo = Math.ceil(total / Math.max(Number(peers[0].slice_size_b ?? 1) * Number(peers[0].concurrency_m ?? 1), 0.1));
        return ok({
          session_id: `nxsweep_p2p_${hex(8)}`,
          total_model_b: total,
          context_tokens: ctx,
          online_peers_count: peers.length,
          aggregate_wave_capacity_b: wave,
          solo_steps_without_network: solo,
          network_waves_required: waves,
          speedup_factor: Math.round((solo / waves) * 100) / 100,
          context_chunks_total: 8,
          context_chunks_per_peer: Math.ceil(8 / peers.length),
          schedule: { full_cycle_coverage_guaranteed: true, node_plans: peers.map((x) => ({ node_id: x.peer_id, slice_size_b: x.slice_size_b, concurrency_m: x.concurrency_m, total_runs_assigned: waves, local_active_ram_mb: 434.3 })) },
        });
      }
      case "formatVerify":
        return ok(rt.formatVerify);
      case "tuneForDevice":
        return ok(rt.tune);
      case "tuneForDeviceApply":
        return ok({ ...rt.tune, applied: true, persisted: true });
      case "stateCommits":
        return ok(rt.commits);
      case "runtimeConfigGet":
        return ok(rt.runtimeConfig);
      case "runtimeConfigReset": {
        const c = rt.runtimeConfig.runtime_config;
        c.threads_set = false;
        c.speculative_decoding = false;
        return ok({ ok: true, reset: true, persisted: true, runtime_config: c });
      }
      case "modelExplain":
        return ok({
          record: {
            schema_version: 1,
            primary_kind: "llm",
            format: { primary: "nxm", trust: "verified", safety_class: "S1" },
            capabilities: [
              { id: "text-generation", status: "supported", confidence: "verified" },
              { id: "chat", status: "supported", confidence: "verified" },
              { id: "tool-use", status: "supported", confidence: "derived" },
            ],
            roles: [{ id: "backbone", confidence: "verified" }],
            features: [{ id: "arch:qwen2", confidence: "verified" }],
            safety: { class: "S1", flags: [] },
            unknowns: [],
          },
          store: { kind: "nxm-composite", badge: ".nxm Bundle", member_count: 2 },
          fit: {
            level: "fits_comfortably",
            badge: "Fits in GPU memory",
            headline: "Requires ~4.2 GB (24.0 GB VRAM available)",
            estimated_weights_bytes: 3800000000,
            estimated_kv_bytes: 400000000,
            estimated_total_bytes: 4200000000,
            context_len_used: 8192,
            warnings: [],
          },
          refusal: null,
          image_hints: null,
          local_support: {
            status: "supported_now",
            badge: "Supported locally",
            detail: "Runs natively in nexus-runtime.",
          },
          derived_legacy_capabilities: ["nxm-v2", "page-aligned-4k", "text-generation", "chat", "tool-use"],
          ollama_capabilities: ["completion", "tools"],
          user_label: null,
        });
      case "modelFit":
        return ok({
          path: (body as { path?: string } | null)?.path ?? "model.nxm",
          hardware: { gpu_vram_mb: 24576, free_ram_mb: 32768, total_ram_mb: 65536 },
          fit: {
            level: "fits_comfortably",
            badge: "Fits in GPU memory",
            headline: "Requires ~4.2 GB (24.0 GB VRAM available)",
            estimated_weights_bytes: 3800000000,
            estimated_kv_bytes: 400000000,
            estimated_total_bytes: 4200000000,
            context_len_used: 8192,
            warnings: [],
          },
          local_support: { status: "supported_now", badge: "Supported locally", detail: "Ready" },
          refusal: null,
        });
      case "modelStores":
        return ok({
          models_dir: "(demo)/models",
          scanned_files: 4,
          shard_and_sidecar_groups: [],
          ollama_store_entries: [],
          variant_families: [],
        });
      case "modelLabelSet":
        return ok({ ok: true, source_badge: "You said", user_label: body ?? {} });
      case "generationSchemaGet":
        // Demo copy of the registry's shape (registry/unx-generation-params.json), trimmed to two tasks.
        return ok({
          task_id: "UNX-API-13",
          tasks: {
            "text-generation": {
              params: [
                { id: "max_tokens", type: "integer", range: { min: 1, max: 4096 }, meaning: "most tokens to generate" },
                { id: "temperature", type: "number", range: { min: 0, max: 2 }, meaning: "sampling temperature" },
                { id: "top_p", type: "number", range: { min: 0, max: 1 }, meaning: "nucleus cut-off" },
                { id: "stop_sequences", type: "string[]", range: { max_items: 16 }, meaning: "texts that end the answer" },
              ],
              samplers: ["greedy", "top_k", "top_p"],
              schedulers: [],
            },
            "text-to-image": {
              params: [
                { id: "steps", type: "integer", range: { min: 1, max: 150 }, meaning: "denoising steps" },
                { id: "scheduler", type: "name", range: { registry: "schedulers" }, meaning: "a scheduler id" },
                { id: "negative_prompt", type: "string", range: { max_bytes: 4096 }, meaning: "what to avoid" },
              ],
              samplers: [],
              schedulers: ["ddim", "euler"],
            },
          },
          samplers: [{ id: "greedy" }, { id: "top_k" }, { id: "top_p" }],
          schedulers: [{ id: "ddim" }, { id: "euler" }],
          backend_support: [
            { backend_id: "nexus-native-nxm", mapped_params: ["max_tokens", "temperature", "top_p", "stop_sequences", "steps", "scheduler", "negative_prompt"], notes: "demo" },
          ],
        });
      case "taxonomyGet":
        return ok({
          nx_taxonomy_version: 1,
          lists: {},
          capability_rules: ["chat", "tool-use", "vision-qa", "image-generation", "speech-to-text", "text-to-speech"].map((id) => ({ id, task: id })),
          formats: ["nxm", "nexus", "safetensors", "gguf", "onnx"].map((id) => ({ id, name: id.toUpperCase(), safety_class: id === "gguf" ? "S2" : "S1", default_action: "allow" })),
        });
      case "growthLimitsGet":
        return ok({ ok: true, limits: growthLimits, summary: "mock", persisted: false, models_drive_free_bytes: 500 * 2 ** 30 });
      case "growthLimitsSet": {
        // Mirrors the runtime: a present null clears a cap; 0 caps are refused.
        const b = (body ?? {}) as { max_parameters?: number | null; max_storage_bytes?: number | null; min_free_disk_bytes?: number; reset?: boolean };
        const next = b.reset ? { max_parameters: null, max_storage_bytes: null, min_free_disk_bytes: 10 * 2 ** 30 } : { ...growthLimits };
        if ("max_parameters" in b) next.max_parameters = b.max_parameters ?? null;
        if ("max_storage_bytes" in b) next.max_storage_bytes = b.max_storage_bytes ?? null;
        if (typeof b.min_free_disk_bytes === "number") next.min_free_disk_bytes = b.min_free_disk_bytes;
        if (next.max_parameters === 0 || next.max_storage_bytes === 0) return { ok: false, error: "max_parameters must be 1..=1e15 (or null for no cap)", status: 422, code: "E_UPSTREAM" };
        growthLimits = next;
        return ok({ ok: true, limits: growthLimits, summary: "mock", persisted: false, models_drive_free_bytes: 500 * 2 ** 30 });
      }
      case "directLoadGet":
        return ok({ ok: true, settings: directLoad });
      case "directLoadSet": {
        const b = (body ?? {}) as Partial<typeof directLoad>;
        directLoad = { ...directLoad, ...b };
        return ok({ ok: true, settings: directLoad });
      }
      case "directLoadModels":
        return ok({
          ok: true,
          enabled: directLoad.enabled,
          models: directLoad.enabled
            ? [
                { name: "ollama--qwen2.5--0.5b", source: "ollama", label: "qwen2.5:0.5b", size_bytes: 397807936 },
                { name: "SmolLM2-135M-Instruct", source: "safetensors", label: "SmolLM2-135M-Instruct", size_bytes: 269060552 },
              ]
            : [],
        });
      case "retrievalSettingsGet":
        return ok({ ok: true, settings: retrievalSettings, persisted: false });
      case "retrievalSettingsSet": {
        const b = (body ?? {}) as { profile?: Record<string, unknown>; allow_model_defaults?: boolean };
        retrievalSettings = { profile: { ...(b.profile ?? {}) }, allow_model_defaults: b.allow_model_defaults !== false };
        return ok({ ok: true, settings: retrievalSettings, persisted: false });
      }
      case "adaptersList":
        return ok({ models: [] });
      case "adapterLibrary":
        // One example, so the picker in Chat can be seen; adding one needs a real model.
        return ok({ models: [{ model: "llama3.2:latest", adapters: [{ update_id: "0a".repeat(32), name: "Friendly tone (demo)", projections: 48, bytes: 6_300_000 }], bytes: 6_300_000 }] });
      case "adapterLibraryRemove":
        return ok({ ok: true });
      case "passiveGet":
        // Honest preview: no runtime, so no policy (the page says how to turn passive training on).
        return ok({ ok: true, scheduler: { loop_enabled: false, running: false }, policy: null, models: [] });
      case "passiveRuns":
        return ok({ runs: [] });
      case "networkTrainingGet":
        // Honest preview (mock audit rule): no runtime, so no swarm, no loop and no model takes part.
        return ok({ ok: true, loop_enabled: false, tick_seconds: 30, swarm_running: false, models: [] });
      case "lessonsGet":
        // Honest preview: no runtime, so lessons were never set up and nothing ran.
        return ok({ ok: true, configured: false, level: "off", loop_enabled: false, running: null, recent: [] });
      case "lessonsSet":
        return { ok: false, error: "Lessons train real models; start the desktop app with the NEXUS runtime to use them.", status: 503, code: "E_UPSTREAM" };
      case "loraOrders":
        // Honest preview: no runtime, so there is no folder, no key and no job.
        return ok({ ok: true, available: false, orders: [] });
      case "loraOrderKey":
      case "loraOrderNew":
      case "loraOrderRelease":
      case "loraOrderCheck":
      case "loraOrderForget":
        return { ok: false, error: "LoRA jobs sign and send real files; start the desktop app with the NEXUS runtime to use them.", status: 503, code: "E_UPSTREAM" };
      case "generationsGet":
        return ok({ models: [] });
      case "catdbConfig":
        // Honest preview: no runtime, so the category database is off and holds nothing.
        return ok({ enabled: false, auto_bound: false });
      case "catdbList":
        return ok({ enabled: false, auto_bound: false, databases: [] });
      case "embodbStatus":
        // Honest preview: no runtime, so embodied memory is off and nothing is stored.
        return ok({ enabled: false, allow_write: false, files: {} });
      case "embodbTools":
        return ok({ tools: [] });
      case "nxdbConfig":
        // Honest preview: no runtime, so NXDB stores are off and none is registered.
        return ok({ enabled: false, auto_bound: false, budget_tokens: 1024, stores: [] });
      case "nxdbList":
        return ok({ enabled: false, auto_bound: false, budget_tokens: 1024, helper_found: false, stores: [] });
      case "nxdbConfigSet":
      case "nxdbContext":
      case "nxdbOp":
        return { ok: false, error: "NXDB stores are read by the NEXUS runtime; start the desktop app with the runtime to use them.", status: 503, code: "E_UPSTREAM" };
      case "uaclPolicyGet":
        return ok({ granted_scopes: [], fine_grained: {}, warnings: [], available_scopes: [] });
      case "decentralizedDiagnosticsGet":
        return { ok: false, error: "Decentralized diagnostics opt-in is off in browser preview.", status: 404, code: "E_UPSTREAM" };
      case "bandwidthFitGet":
        return ok({ measured_local_ram_gb_s: 0, hot_gb: 3.5, warm_gb: 4.5, cold_gb: 0.05, batch_users: 1, predicted_single_stream_tok_per_sec: 0, predicted_northpole_batched_tok_per_sec: 0 });
      case "staffBotsList":
        return ok({ bots: {} });
      case "uaclPolicySet":
      case "jarvisTurn":
      case "privacyBrokerDraft":
      case "staffBotAction":
        return { ok: false, error: "Ecosystem actions run in the NEXUS runtime; start the desktop app with the runtime to use them.", status: 503, code: "E_UPSTREAM" };
      case "handsPresenceGet":
      case "handsPresenceHere":
      case "handsPresenceAway":
        // Honest preview: no runtime, so there is no switch file to read or write.
        return { ok: false, error: "The \"I'm here\" switch is kept by the NEXUS runtime; start the desktop app with the runtime to use it.", status: 503, code: "E_UPSTREAM" };
      case "embodbConfigSet":
        return { ok: false, error: "Embodied memory runs in the NEXUS runtime; start the desktop app with the runtime to use it.", status: 503, code: "E_UPSTREAM" };
      case "sitesList":
        // Honest preview: no runtime, so site learning is off and nothing was learned.
        return ok({ config: { enabled: false, refresh_days: 30, auto_refresh: true }, sites: [], usage: { pages: 0, bytes: 0 } });
      case "sitesSettingsSet":
      case "sitesOp":
        return { ok: false, error: "Site learning runs in the NEXUS runtime; start the desktop app with the runtime to use it.", status: 503, code: "E_UPSTREAM" };
      case "catdbConfigSet":
      case "catdbOp":
        return { ok: false, error: "The category database lives in the NEXUS runtime; start the desktop app with the runtime to use it.", status: 503, code: "E_UPSTREAM" };
      case "networkTrainingSet":
      case "generationsSet":
        return { ok: false, error: "Network training and adapter generations run on real models; start the desktop app with the NEXUS runtime to use them.", status: 503, code: "E_UPSTREAM" };
      case "growScan":
      case "growStart":
      case "passiveSet":
        return { ok: false, error: "Growing models and passive training run on real models; start the desktop app with the NEXUS runtime to use them.", status: 503, code: "E_UPSTREAM" };
      case "loraTrain":
      case "adapterSet":
      case "adapterLibraryAdd":
      case "updateInspect":
      case "updateVerify":
      case "aggregateStart":
        // Honest preview: training and adapters need a real .nexus model and the native runtime (mock audit rule).
        return { ok: false, error: "LoRA training and adapters run on a real model; start the desktop app with the NEXUS runtime to use them.", status: 503, code: "E_UPSTREAM" };
      case "neuroGet":
        // Honest preview (mock audit rule): the browser preview has no loaded models, so there are no settings to show.
        return ok({ models: [] });
      case "neuroSet":
        return { ok: false, error: "Neuro-Synaptic settings apply to a model loaded by the NEXUS runtime; start the desktop app with the runtime to change them.", status: 503, code: "E_UPSTREAM" };
      case "diagnosticsGet":
        // Honest preview (mock audit rule): the browser preview records nothing, so the log is off and empty.
        return ok({ enabled: false, switch: "diagnostics_local_log", max_records: 2000, records: [] });
      case "firingRecent":
        // Honest preview (mock audit rule): no model runs in the browser, so nothing fires and capture stays off.
        return ok({ enabled: false, frame: "", events: 0, last_id: 0, oldest_id: 1, missed: 0, cell_size: 64, top_cells: 16, ring_cap: 65536, stats: { layers_seen: 0 } });
      case "firingCapture":
        return { ok: false, error: "The browser preview has no runtime to capture from.", code: "E_UNAVAILABLE" };
      case "telemetryRecent":
        // Honest preview (mock audit rule): no runtime runs in the browser, so nothing publishes.
        return ok({ events: [], stats: { published: 0, delivered: 0, coalesced: 0, dropped_invalid: 0 }, last_seq: 0, ring_cap: 4096 });
      case "meshConfig":
        return ok({ configured: false, enabled: false });
      case "meshSkillPreview":
      case "meshSkillApprove":
      case "meshSkillExport":
      case "meshSkillImport":
        // Honest preview (mock audit rule): there is no mesh node or capsule parser in the browser.
        return { ok: false, error: "The publish preview needs the NEXUS runtime (no mesh node in the browser preview).", code: "E_NOT_ALLOWED" };
      case "storageReports":
        // Honest preview: no run has happened in the browser and no drive is read.
        return ok({ read: null, write: null, integrity: null, drive: null, drive_note: "off" });
      case "diagnosticsExport":
      case "diagnosticsDelete":
        return { ok: false, error: "The diagnostics log is kept by the NEXUS runtime; start the desktop app with the runtime to export or delete it.", status: 503, code: "E_UPSTREAM" };
      // Desktop parity part 2 (owner 2026-12-01). Honest preview (mock audit rule): the swarm, big-model tools, GPU
      // checks, update signing and music/speech all need the real runtime; the preview shows the swarm as off and no
      // tasks, and refuses the rest with a clear reason instead of inventing results.
      case "swarmStatus":
        return ok({ ok: true, state: "off", kill_engaged: false, lan_listen: true, node_id: null, networking: "not running", peers: 0, swarms: [], public_address: null });
      // P2P control needs the real runtime (and its --enable-p2p-control switch); the preview says so instead of
      // inventing a result (mock audit rule).
      case "p2pControlStatus":
      case "p2pControlOptions":
      case "p2pControlArgs":
      case "p2pControlJoin":
      case "p2pNodeStatus":
      case "p2pNodePrepare":
      case "p2pNodeStart":
      case "p2pNodeStop":
      case "p2pGatewayStatus":
      case "p2pGatewayNodes":
      case "p2pGatewayApprove":
      case "p2pGatewayRevoke":
      case "p2pGatewayKeys":
      case "p2pGatewayKeyCreate":
      case "p2pGatewayKeyUpdate":
      case "p2pGatewayKeyDelete":
      case "p2pGatewayJoinFile":
      case "p2pAccountStatus":
      case "p2pAccountBegin":
      case "p2pAccountCancel":
      case "p2pAccountSignOut":
      case "p2pAccountSessions":
      case "p2pAccountEndSession":
      case "p2pFilesList":
      case "p2pSplitStatus":
      case "toolShareStatus":
      case "toolShareLocalTools":
      case "toolShareStart":
      case "toolShareStop":
      case "toolShareDecide":
        return { ok: false, error: "P2P control runs in the NEXUS runtime; start it with --enable-p2p-control.", status: 404, code: "E_UPSTREAM" };
      case "swarmPeers":
        return ok({ ok: true, running: false, peers: [] });
      case "openKnowledgeSources":
        return { ok: false, error: "Live open-knowledge catalog runs in nexus-runtime; using bundled offline catalog.", status: 404, code: "E_UPSTREAM" };
      case "openKnowledgeSearch":
        return { ok: false, error: "Live open-knowledge search runs in nexus-runtime; using bundled offline catalog.", status: 404, code: "E_UPSTREAM" };
      case "openKnowledgeSqlCheck": {
        const q = String((body as { query?: unknown } | null)?.query ?? "").trim();
        const safe = /^(select|with)\b/i.test(q) && !/;\s*\S|\b(insert|update|delete|drop|alter|create|attach|detach|pragma|truncate|grant|revoke)\b/i.test(q);
        return safe
          ? ok({ ok: true, read_only: true, normalized: q })
          : ok({ ok: false, read_only: false, error: "demo check: only single read-only SELECT/WITH queries are allowed" });
      }
      case "benchPick": {
        // NBS-47 demo answer (made up), so the card can be looked at without a runtime: one small model that
        // scored 51 % here, and one larger model without a result from this computer.
        const min = Number((body as { min?: unknown } | null)?.min);
        const refused = [{ name: "demo-large-7b", reason: "no_result" }];
        if (!(min <= 0.51)) refused.unshift({ name: "demo-small-0.5b", reason: "below_minimum" });
        return ok({
          ok: true, benchmark: "gsm8k", models: 2, hashed: 0, skipped_files: 0, refused,
          pick: min <= 0.51
            ? { name: "demo-small-0.5b", model_cid: DEMO_SHARE_CID, bytes: 491400032, met: { result_cid: DEMO_SHARE_CID, value_micro: 510000, n_items: 100, hardware: "cpu-demo", confirmed_by: 0 } }
            : null,
        });
      }
      case "shareStatus":
        return ok({ ok: true, running: false, last: null, installed: community.addresses() });
      case "sharePack": {
        // Demo answers for the publish wizard: made-up findings, nothing is read or written.
        const p = (body ?? {}) as { name?: string; version?: string; dry_run?: boolean; apply_redaction?: boolean };
        const pkg = `${String(p.name).slice(0, 64)}-${String(p.version).slice(0, 20)}`;
        if (p.dry_run)
          return ok({
            ok: true,
            package: pkg,
            review: {
              dry_run: true,
              files: [{ path: "SKILL.md", bytes: 2048 }, { path: "notes.txt", bytes: 512 }],
              bytes: 2560,
              contains_scripts: false,
              redaction: {
                removed: 2,
                files: [{ path: "notes.txt", removed: 2, findings: [{ line: 3, rule: "token" }, { line: 9, rule: "email" }] }],
                not_scanned: [],
              },
            },
          });
        if (!p.apply_redaction) return { ok: false, error: "secrets_found:2:notes.txt", status: 422, code: "E_UPSTREAM" };
        return ok({ ok: true, package: pkg, packed: { manifest_cid: "bafkreifcf7j3ayrohui6g62ge63t2yoj4jvjoiofsjeqr7f5c27pmauxmq", redacted: 2 } });
      }
      // Demo hub: remembers the address (never a key) and answers a sync with made-up counts.
      case "shareHubStatus":
        return ok({ ok: true, set: demoHub !== null, url: demoHub?.url, access_key: demoHub?.key ? "saved" : "none", mature: false, offline_mode: false, last: demoHub?.last ?? null, busy: false });
      case "shareHubSettings": {
        const p = (body ?? {}) as { url?: string; access_key?: string };
        demoHub = p.url ? { url: String(p.url).slice(0, 512), key: Boolean(p.access_key) || (demoHub?.url === p.url && demoHub.key), last: null } : null;
        return ok({ ok: true, set: demoHub !== null });
      }
      case "shareHubSync":
        if (!demoHub) return { ok: false, error: "no hub is set", status: 409, code: "E_UPSTREAM" };
        demoHub.last = { job: "sync", state: "done", result: { added: 2, known: 0, refused: 0, revoked: 0, more: false } };
        return ok({ ok: true, started: true });
      // CSH-47 demo: the demo hub has the files of one item, the newer version of the demo quorum.
      case "shareHubFetch":
        if (!demoHub) return { ok: false, error: "no hub is set", status: 409, code: "E_UPSTREAM" };
        if (!community.download(b)) return { ok: false, error: ONLY_IN_THE_RUNTIME, status: 503, code: "E_UPSTREAM" };
        demoHub.last = { job: "fetch", state: "done", result: {} };
        return ok({ ok: true, started: true });
      // Demo listing (made up), so the preview card and its buttons can be looked at without a runtime.
      case "shareSearch": {
        const f = (body ?? {}) as { kind?: string; fits?: string; tag?: string; with_proof?: boolean; trusted?: boolean };
        // The demo honours the kind, "fits my models", "only with signed test records" and "only publishers I trust", so they can be tried
        // without a runtime.
        const wanted = f.fits === "mine" ? "lora" : f.kind;
        return ok({ ok: true, running: false, listings: wanted === "collection" ? [DEMO_KIT] : wanted === "model" ? [DEMO_MODEL] : DEMO_LISTINGS.filter((l) => (!wanted || l.kind === wanted) && (!f.tag || l.tags.includes(f.tag)) && (f.with_proof !== true || (l.proofs ?? 0) > 0) && (f.trusted !== true || community.trusts(l.publisher))) });
      }
      // CSH-44 demo: one adapter graded against three made-up models; "exact match" turns the first one into Exact.
      case "shareFit":
        return ok({
          ok: true,
          adapter: { format: "nxu", rank: 16, targets: 48, base: { name: "demo-small-0.5b", family: "qwen2", architecture: "qwen2", sha256: "12".repeat(32) } },
          models: [
            { name: "demo-small-0.5b-q4", file: "demo-small-0.5b-q4.gguf", shown: "demo-small-0.5b-q4.gguf", bytes: 491400032, format: "gguf", family: "qwen2", grade: demoFitHashed ? "exact" : "compatible_variant", label: "", reason: demoFitHashed ? "trained on this exact file" : "every changed layer exists with the same sizes; this may be a different fine-tune, so results can differ", one_click: true, hashed: demoFitHashed, hash_helps: !demoFitHashed },
            { name: "demo-mid-1.5b-q4", file: "demo-mid-1.5b-q4.gguf", shown: "demo-mid-1.5b-q4.gguf", bytes: 1117320736, format: "gguf", family: "qwen2", grade: "incompatible", label: "", reason: "layer blk.0.attn_q is 1536x1536 in the model but 896x896 in the adapter", one_click: false, hashed: false, hash_helps: false },
            { name: "demo-other", file: "demo-other.nexus", shown: "demo-other.nexus", bytes: 2147483648, format: "unknown", family: null, grade: "unknown", label: "", reason: "not enough information to tell", one_click: false, hashed: false, hash_helps: true },
          ],
          more: false,
        });
      case "shareFitHash": {
        const m = String((body as { model?: unknown } | undefined)?.model ?? "");
        if (m === "demo-small-0.5b-q4.gguf") {
          demoFitHashed = true;
          return ok({ ok: true, model: { name: "demo-small-0.5b-q4", file: m, shown: m, bytes: 491400032, format: "gguf", family: "qwen2", grade: "exact", label: "", reason: "trained on this exact file", one_click: true, hashed: true, hash_helps: false } });
        }
        return ok({ ok: true, model: { name: "demo-other", file: "demo-other.nexus", shown: "demo-other.nexus", bytes: 2147483648, format: "unknown", family: null, grade: "unknown", label: "", reason: "not enough information to tell", one_click: false, hashed: true, hash_helps: false } });
      }
      // CSH-28 demo: made-up records of the demo adapter; they can be read while the adapter is installed.
      case "shareProof":
        return community.proof(b.cid);
      case "shareChanges":
        return community.changes(b);
      // CSH-54/57 demo: one trusted publisher with one new item. CSH-50 demo: votes, which need the demo hub.
      case "sharePublishers":
        return community.publishers();
      case "sharePublisher":
        return community.publisher(b.key);
      case "sharePublisherSet":
        return community.setPublisher(b);
      case "shareVotes":
        return community.votes(b.cid);
      case "shareVotesAsk":
      case "shareVote":
        if (!demoHub) return { ok: false, error: "no hub is set", status: 409, code: "E_UPSTREAM" };
        return action === "shareVote" ? community.vote(b) : community.askVotes(b.cid);
      // CSH-51/52 demo: keeping items available. Asking who else does needs the demo hub.
      case "shareKeeps":
        return community.keeps();
      case "shareKeep":
        return community.keep(b, Boolean(demoHub));
      case "shareKeepStop":
        return community.stopKeeping(b.cid);
      case "shareKeepers":
        return demoHub ? community.keepers(b.cid) : { ok: false, error: "no hub is set", status: 409, code: "E_UPSTREAM" };
      case "shareNeeded":
        return demoHub ? community.needed() : { ok: false, error: "no hub is set", status: 409, code: "E_UPSTREAM" };
      case "shareHelp":
        return community.help(b.on);
      case "shareSpace":
        return community.space(b.cap_gb);
      case "shareCollection":
        return community.collection(b.cid);
      // CSH-31 demo: made-up scores of two kinds of computers.
      case "shareHardware":
        return community.hardware(b.cid);
      // CSH-49 demo: what goes with an item, and the adapters for one of two made-up models.
      case "shareRelated":
        return community.related(b);
      // CSH-55 demo: a report is counted once per item and goes nowhere.
      case "shareReport":
        return demoHub ? community.report(b) : { ok: false, error: "no hub is set", status: 409, code: "E_UPSTREAM" };
      // CSH-46/48 demo: made-up installed items; use, stop and remove really change what the next answer shows.
      case "shareInstalled":
        return community.installed();
      case "shareUse":
        return community.use(b);
      case "shareStopUse":
        return community.stop(b);
      case "shareRemove":
        return community.remove(b);
      case "shareManifest":
        return ok({ ok: true, manifest: community.manifest(b.cid), preview: { markdown: "# SQL helper\n\nAsk for a query in plain words.", generated: false, truncated: false } });
      case "swarmSettingsGet":
        return ok({
          ok: true,
          kill_engaged: false,
          consent: { version: 1, text: "Preview only: the consent text comes from the NEXUS runtime." },
          settings: {
            enabled: false,
            consent_accepted_version: 0,
            // The same defaults as the runtime: only listening on the local network is on.
            lan_listen: true,
            seed: false,
            share_nxn: false,
            share_nxu: false,
            share_diag: false,
            share_community: false,
            share_ipfs: false,
            share_bench: false,
            inference: { enabled: false, peers: "trusted" },
            training: { enabled: false, peers: "trusted" },
            stun_servers: [],
            rendezvous: [],
            trusted_peers_count: 0,
            port: 0,
            max_disk_mb: 0,
            max_upload_kbps: 0,
          },
        });
      // UIX-13..15 demo: made-up entries; delete, stop and try again really change what the next answer shows.
      case "imageOptions":
        return ok(studio.options());
      case "trainingRows":
        return ok(studio.training(b));
      case "trainingRowsRemove":
        return ok(studio.removeTraining(b.lineage_or_peer));
      case "trainingFileCheck":
        // Honest preview: no runtime, so no file is read.
        return { ok: false, error: "Files are read by the NEXUS runtime; start the desktop app with the runtime to check one.", status: 503, code: "E_UPSTREAM" };
      case "mediaConsents":
        return ok(studio.consents.list());
      case "mediaConsentAdd":
        return ok(studio.consents.add(b));
      case "mediaConsentRevoke":
        return ok(studio.consents.revoke(b.id));
      case "ocrRead":
        // Honest preview: no model runs here, so no text is made up.
        return { ok: false, error: "Pictures are read by the NEXUS runtime; start the desktop app with the runtime to read one.", status: 503, code: "E_UPSTREAM" };
      case "tunerProfile":
        // Honest preview: nothing runs here, so no speed is made up.
        return { ok: false, error: "The NEXUS runtime measures models; start the desktop app with the runtime to measure one.", status: 503, code: "E_UPSTREAM" };
      case "verifyFile":
        // Honest preview: the mark is checked by the runtime, so no result is made up.
        return { ok: false, error: "The NEXUS runtime checks the mark; start the desktop app with the runtime to check a file.", status: 503, code: "E_UPSTREAM" };
      case "galleryList":
        return ok(studio.gallery());
      case "galleryItem":
      case "galleryVerify":
      case "galleryRemove": {
        const r = action === "galleryItem" ? studio.item(b.id) : action === "galleryVerify" ? studio.verify(b.id) : studio.remove(b.id);
        return r ? ok(r) : studio.lost;
      }
      case "jobsList":
        return ok(studio.jobs());
      case "jobCancel":
      case "jobResume": {
        const r = studio.setJob(b.job_id, action === "jobCancel" ? "cancelled" : "running");
        return r ? ok(r) : { ok: false, error: "no such job", status: 404, code: "E_UPSTREAM" };
      }
      case "tasksList":
        return ok({ tasks: [] });
      case "swarmSettingsSet":
      case "swarmKill":
      case "swarmFetch":
      case "swarmGenerate":
      case "shareSeed":
      case "shareFetch":
      case "shareList":
      case "shareIpfsStatus":
      case "shareIpfsFetch":
      case "shareIpfsPin":
      case "shareHubPublish":
      case "slicesPlan":
      case "sliceRunStart":
      case "sliceFuseStart":
      case "gpuCheckStart":
      case "gpuAdapters":
      case "gpuInventory":
      case "gpuPlacement":
      case "gpuTensors":
      case "gpuBenchStart":
      case "nxuSignStart":
      case "nxuPack":
      case "nxuUnpack":
      case "musicStart":
      case "speechStart":
      case "imageStart":
      case "mediaRecipes":
      case "mediaTurnQueue":
      case "mediaTurnGet":
      case "mediaPlan":
      case "generatorsGet":
      case "outputsList":
      case "outputGet":
      case "taskGet":
      case "taskCancel":
        return { ok: false, error: ONLY_IN_THE_RUNTIME, status: 503, code: "E_UPSTREAM" };
      case "retrievalResolve":
      case "retrievalModelDefaultsSet":
      case "sweepRun":
        // Honest preview: a sweep runs a real model, which the browser preview does not have (mock audit rule).
        return { ok: false, error: "Sweeps run a real model; start the desktop app with the NEXUS runtime to use them.", status: 503, code: "E_UPSTREAM" };
      case "offlineGet":
        return ok({ offline_mode: offlineMode, allow_loopback_backends: true, allow_lan_p2p: false, blocked_outbound_attempts: blockedOutboundAttempts });
      case "offlineSet": {
        const b = (body ?? {}) as { offline_mode?: boolean; allow_lan_p2p?: boolean };
        // Like the runtime: Offline Mode cannot be switched off while Strict Offline Mode is on.
        if (b.offline_mode === false && rt.safeguards.safeguards.some((x) => x.id === STRICT_OFFLINE_SWITCH && x.enabled))
          return err("Strict Offline Mode is on, so Offline Mode stays on. Switch Strict Offline Mode off under Safeguards first.", "E_UPSTREAM", 409);
        offlineMode = b.offline_mode ?? true;
        return ok({ offline_mode: offlineMode, allow_loopback_backends: true, allow_lan_p2p: Boolean(b.allow_lan_p2p && !offlineMode), blocked_outbound_attempts: blockedOutboundAttempts });
      }
      case "cogenticAct": {
        const req = (body ?? {}) as {
          action?: string;
          session_id?: string;
          session?: { session_id?: string; problem?: { statement?: string; max_rounds?: number; max_attempts_per_round?: number }; directions?: { id?: string; claim?: string }[] };
          attempt?: CgAttempt;
          individual?: CgVerdict[];
          cross?: { accepted_attempt_ids?: string[]; shared_blind_spots?: string[] };
        };
        const limitText = (v: unknown, max: number) => (typeof v === "string" ? v.slice(0, max) : "");
        if (req.action === "create") {
          // Parity with the Rust kernel: ids outside [A-Za-z0-9._:-] are refused, not sanitized.
          const sidRaw = limitText(req.session?.session_id, 64);
          if (!/^[A-Za-z0-9._:-]{1,64}$/.test(sidRaw)) return cgBad("session_id must be 1..=64 characters of [A-Za-z0-9._:-]");
          const sid = sidRaw;
          const stmt = limitText(req.session?.problem?.statement, 4000);
          if (!stmt.trim()) return cgBad("problem statement is empty");
          const dirs = (req.session?.directions ?? [])
            .map((d) => ({ id: limitText(d.id, 64), claim: limitText(d.claim, 4000) }))
            .filter((d) => d.id && d.claim);
          if (dirs.length === 0 || dirs.length > 16) return cgBad("at least one direction (max 16) is required");
          if (cgSessions.has(sid)) return cgBad("session id already exists");
          if (cgSessions.size >= 8) {
            const first = [...cgSessions.keys()][0];
            cgSessions.delete(first);
          }
          cgSessions.set(sid, {
            session_id: sid,
            problem: {
              statement: stmt,
              max_rounds: Math.min(64, Math.max(1, Number(req.session?.problem?.max_rounds) || 8)),
              max_attempts_per_round: Math.min(16, Math.max(1, Number(req.session?.problem?.max_attempts_per_round) || 4)),
            },
            directions: dirs,
            status: "open",
            round: 0,
            record: [],
            ledger: [],
            advisor_notes: [],
            accepted_attempt_id: null,
            pending_attempts: [],
            pending_verdicts: [],
            cross_verdict: null,
          });
          return ok({ ok: true, action: "create", session_id: sid });
        }
        const sid2 = limitText(req.session_id, 64);
        const sess = cgSessions.get(sid2);
        if (!sess) return cgUnknownSession();
        if (req.action === "inspect") return ok(structuredClone(sess));
        if (sess.status !== "open") return cgBad("session is closed");
        if (req.action === "plan") {
          if (sess.round >= sess.problem.max_rounds) {
            sess.status = "budget_exhausted";
            return cgBad("round budget exhausted");
          }
          sess.round += 1;
          sess.pending_attempts = [];
          sess.pending_verdicts = [];
          sess.cross_verdict = null;
          return ok({
            round: sess.round,
            slots: Array.from({ length: sess.problem.max_attempts_per_round }, (_, i) => [i, sess.directions[i % sess.directions.length].id]),
            briefings: Array.from({ length: sess.problem.max_attempts_per_round }, (_, i) => {
              const dir = sess.directions[i % sess.directions.length].id;
              return {
                prover_slot: i,
                direction_id: dir,
                prior_failures: sess.record.filter((r) => r.direction_id === dir && !r.accepted).slice(-4).reverse().map((r) => `round ${r.round}: ${r.method}${r.failed_on ? ` — failed on: ${r.failed_on}` : ""}`),
                ledger_available: sess.ledger.filter((e) => e.kind === "Lemma").length,
                exclusions: sess.ledger.filter((e) => e.kind === "Exclusion").map((e) => (e.excludes ? `${e.statement} (excludes: ${e.excludes})` : e.statement)),
              };
            }),
          });
        }
        if (req.action === "attempt") {
          const a = req.attempt;
          if (!a || !a.id) return cgBad("attempt requires an attempt payload");
          if (sess.round === 0) return cgBad("plan the round before submitting attempts");
          if (sess.pending_attempts.some((x) => x.id === a.id) || sess.record.some((r) => r.attempt_id === a.id)) return cgBad(`duplicate attempt id '${a.id}'`);
          if (!sess.directions.some((d) => d.id === a.direction_id)) return cgBad(`unknown direction '${a.direction_id}'`);
          if ((a.claimed_fragments?.length ?? 0) > 8) return cgBad("claimed_fragments exceed 8");
          sess.pending_attempts.push({
            id: limitText(a.id, 64),
            direction_id: limitText(a.direction_id, 64),
            method: limitText(a.method, 500),
            summary: limitText(a.summary, 4000),
            proof_ref: limitText(a.proof_ref, 4000),
            claimed_fragments: (a.claimed_fragments ?? []).slice(0, 8).map((f) => ({ statement: limitText(f.statement, 500) })),
          });
          return ok({ ok: true, action: "attempt" });
        }
        if (req.action === "verdicts") {
          const individual = req.individual ?? [];
          const crossIds = req.cross?.accepted_attempt_ids ?? [];
          if (individual.length !== sess.pending_attempts.length) return cgBad(`expected ${sess.pending_attempts.length} individual verdicts, got ${individual.length}`);
          let accepted: string | null = null;
          const roundRecord = sess.pending_attempts.map((a) => {
            const v = individual.find((x) => x.attempt_id === a.id);
            const crossOk = crossIds.includes(a.id);
            const okBoth = Boolean(v?.individual_pass) && crossOk;
            if (okBoth) accepted = a.id;
            return { round: sess.round, attempt_id: a.id, direction_id: a.direction_id, method: a.method, failed_on: okBoth ? null : v?.objections?.[0]?.text ?? null, accepted: okBoth };
          });
          sess.record.push(...roundRecord);
          sess.pending_verdicts = individual;
          sess.cross_verdict = { accepted_attempt_ids: crossIds, shared_blind_spots: req.cross?.shared_blind_spots ?? [] };
          if (accepted) {
            sess.status = "draft_accepted";
            sess.accepted_attempt_id = accepted;
          }
          return ok({ accepted_attempt_id: accepted, rejected: roundRecord.filter((r) => !r.accepted).length, fragments_accepted: individual.reduce((n, v) => n + (v.fragment_verdicts?.filter((f) => f.accepted).length ?? 0), 0) });
        }
        if (req.action === "advance") {
          if (!sess.pending_verdicts.length && !sess.cross_verdict) return cgBad("submit verdicts before closing the round");
          let promoted = 0;
          let exclusions = 0;
          for (const v of sess.pending_verdicts) {
            for (const f of v.fragment_verdicts ?? []) {
              if (!f.accepted) continue;
              const norm = cgNormalize(f.statement);
              if (!norm || sess.ledger.some((e) => cgNormalize(e.statement) === norm)) continue;
              const isExclusion = Boolean(f.excludes);
              if (isExclusion) exclusions += 1;
              else promoted += 1;
              sess.ledger.push({
                kind: isExclusion ? "Exclusion" : "Lemma",
                statement: f.statement.trim(),
                source_attempt_id: v.attempt_id,
                verified_in_round: sess.round,
                receipt: `cgl_demo_${Math.abs([...`${sess.session_id}:${v.attempt_id}:${norm}:${sess.round}`].reduce((h, c) => (h * 31 + c.charCodeAt(0)) | 0, 7)).toString(16).padStart(8, "0")}`,
                excludes: f.excludes ?? null,
              });
            }
          }
          const notes: { round: number; kind: string; text: string }[] = [];
          const byText = new Map<string, Set<number>>();
          for (const r of sess.record) {
            if (r.failed_on) {
              const k = cgNormalize(r.failed_on);
              if (!byText.has(k)) byText.set(k, new Set());
              byText.get(k)!.add(r.round);
            }
          }
          for (const [text, rounds] of byText) {
            if (rounds.size >= 2) notes.push({ round: sess.round, kind: "RepeatedMistake", text: `the objection "${text}" recurred in ${rounds.size} rounds; add a standing instruction against it` });
          }
          for (const bs of sess.cross_verdict?.shared_blind_spots ?? []) {
            if (bs.trim()) notes.push({ round: sess.round, kind: "BlindSpot", text: `shared blind spot this round: ${bs}` });
          }
          sess.advisor_notes.push(...notes);
          sess.pending_attempts = [];
          const nextOpen = !sess.accepted_attempt_id && sess.round + 1 <= sess.problem.max_rounds;
          if (!nextOpen && sess.status === "open") sess.status = "budget_exhausted";
          return ok({ closed_round: sess.round, accepted_attempt_id: sess.accepted_attempt_id, ledger_promoted: promoted, exclusions_recorded: exclusions, advisor_notes: notes.length, next_round_open: nextOpen });
        }
        return cgBad(`unknown cogentic action '${limitText(req.action, 32)}'`);
      }
      case "backendsGet":
        return ok({
          backends: [
            { id: "nexus-native-nxm", display_name: "NEXUS Native Runtime (.nxm / .nexus)", spdx_license: "Apache-2.0", connection_mode: "bundled-permissive-native", status: "ready", unlocks: ["text-generation", "tool-calling", "mamba-ssm", "fourth-mode-slicing"] },
            { id: "llama-cpp-isolated", display_name: "llama.cpp Isolated Worker (GGUF)", spdx_license: "MIT", connection_mode: "user-installed-isolated", status: "isolated-protocol-ready", unlocks: ["text-generation", "embeddings", "vision-mmproj"] },
            { id: "onnx-runtime-isolated", display_name: "ONNX Runtime CPU/DirectML Worker", spdx_license: "MIT", connection_mode: "user-installed-isolated", status: "declared-not-installed", unlocks: ["embeddings", "rerank", "speech-asr"] },
          ],
        });
      case "compositeCreate":
        return ok({ ok: true, output: `${(body as { output_name?: string } | null)?.output_name ?? "bundle"}.nxm`, composite: { active_slot: "A", locator: { generation: 1 } } });
      // UIX-38: the preview has one small bundle in memory; a change here only changes this example.
      case "compositeAdd":
      case "compositeRemove":
      case "compositeRelink":
      case "compositeUndo":
      case "compositeCompact":
        return demoBundleChange(action, (body ?? {}) as Record<string, unknown>);
      case "compositeVerify":
        if (((body ?? {}) as { container_name?: string }).container_name === DEMO_BUNDLE) return ok({ report: { valid: true }, composite: demoBundle() });
        return ok({ report: { valid: true, generation: 1, active_slot: "A", signature_verified: false, verified_blobs: 1, license_summary: "Apache-2.0", license_flags: ["commercial-allowed"] } });
      case "productionRecordsList":
        return ok({
          records: [
            {
              schema_version: 1,
              record_id: "prod_demo_01",
              modality: "text",
              job_kind: "adapter",
              tool_id: "nexus-lora-trainer",
              parent_sha256: "a".repeat(64),
              output_sha256: "b".repeat(64),
              inherited_license: "Apache-2.0",
              consent_record_id: null,
              created_at: new Date(NOW - 3_600_000).toISOString(),
            },
          ],
        });
      case "productionRecordCreate":
        return ok({ ok: true, record: body ?? {} });
      case "p2pFlowValidate":
        return ok({ valid: true, topological_order: ["edit", "test_linux", "test_win", "verdict"] });
      case "p2pFlowTraces":
        return ok({
          traces: [
            {
              trace_id: "trace-cross-platform-1",
              flow_id: "cross-platform-fix",
              title: "Edit Universal -> Test Linux/Windows -> Merge",
              topological_order: ["edit", "test_linux", "test_win", "verdict"],
              active_copies_union: ["linux", "universal", "windows"],
              stages: [
                { stage_id: "edit", role: "editor", copies: ["universal"], peer_node_id: "local-node", model: "qwen2.5-coder:7b", status: "ok", duration_ms: 820, prompt_tokens: 412, completion_tokens: 128, tool_calls_emitted: ["universal.filesystem.write_file"] },
                { stage_id: "test_linux", role: "tester", copies: ["linux"], peer_node_id: "peer-debian-01", model: "qwen2.5-coder:7b", status: "ok", duration_ms: 1410, prompt_tokens: 380, completion_tokens: 64, tool_calls_emitted: ["linux.build.run"] },
                { stage_id: "test_win", role: "tester", copies: ["windows"], peer_node_id: "peer-win11-02", model: "qwen2.5-coder:7b", status: "ok", duration_ms: 1690, prompt_tokens: 380, completion_tokens: 70, tool_calls_emitted: ["windows.build.run"] },
                { stage_id: "verdict", role: "arbiter", copies: ["universal"], peer_node_id: "local-node", model: "qwen2.5-coder:7b", status: "ok", duration_ms: 390, prompt_tokens: 510, completion_tokens: 45, tool_calls_emitted: [] },
              ],
            },
          ],
        });
      case "safeguardsEvaluate": {
        const sgId = String(b.safeguard_id ?? "pentesting_offensive_security");
        const sg = rt.safeguards.safeguards.find((x) => x.id === sgId);
        const summary = String(b.action_summary ?? "");
        const scope = typeof b.target_scope === "string" && b.target_scope.trim() ? b.target_scope.trim() : null;
        if (!sg) return err(`Invalid input: Unknown safeguard ID '${sgId}'`, "E_UPSTREAM", 400);
        if (!summary.trim() || summary.length > 1024) return err("Invalid input: action_summary must be 1..=1024 characters", "E_UPSTREAM", 400);
        // The runtime's own rule table (`evaluate_action`), with exact scope matches only. The words of the action do
        // not decide anything there, so they do not here either.
        const inScope = scope !== null && (sg.scope_allowlist as string[]).includes(scope);
        const status = !sg.configurable
          ? "blocked_locked_core"
          : sg.enabled
            ? sg.require_confirmation
              ? b.confirmed === true
                ? "allowed_with_audit"
                : "requires_confirmation"
              : "blocked"
            : sg.scope_allowlist.length > 0
              ? inScope
                ? "allowed_with_audit"
                : "blocked"
              : sg.risk_tier === "high" || sg.risk_tier === "critical"
                ? "allowed_with_audit"
                : "allowed";
        const permitted = status === "allowed" || status === "allowed_with_audit";
        const note = sg.enforcement === "recorded_only" ? " Recorded only: the program that asked must follow this answer, the runtime does not enforce it." : "";
        return ok({
          safeguard_id: sgId,
          status,
          permitted,
          enabled: sg.enabled,
          configurable: sg.configurable,
          risk_tier: sg.risk_tier,
          matched_scope: inScope ? scope : null,
          summary: sg.summary,
          explanation: `${permitted ? "Allowed" : "Not allowed"} by the stored rule '${sg.title}'.${note}`,
          audit_receipt: `nxguard_${hex(12)}`,
          enforcement: sg.enforcement,
        });
      }
      case "autoConfigure":
      case "autoConfigureApply": {
        const mode = String(b.model_mode ?? "native_nexus");
        const tier = String(b.quality_tier ?? "medium");
        const sizeB = Number(b.model_size_b ?? 7);
        const apply = action === "autoConfigureApply";
        const row = (rt.runtimeConfig.auto_matrix as { model_mode?: string; mode?: string; quality_tier?: string; tier?: string }[]).find((x) => (x.model_mode ?? x.mode) === mode && (x.quality_tier ?? x.tier) === tier)
          ?? (rt.runtimeConfig.auto_matrix as Record<string, unknown>[])[0];
        if (apply && row) {
          Object.assign(rt.runtimeConfig.runtime_config, { active_mode: mode, quality_tier: tier, model_size_b_hint: sizeB });
        }
        return ok({
          ok: true,
          applied: apply,
          persisted: apply,
          hardware: rt.runtimeConfig.hardware,
          recommended: { ...row, model_mode: mode, quality_tier: tier, model_size_b: sizeB },
          runtime_config: rt.runtimeConfig.runtime_config,
          matrix: rt.runtimeConfig.auto_matrix,
        });
      }
      case "autoPlan":
      case "autoPlanApply": {
        const quality = Math.max(0, Math.min(1, Number(b.quality ?? 0.5)));
        const speed = Math.max(0, Math.min(1, Number(b.speed ?? 0.5)));
        const memory = Math.max(0, Math.min(1, Number(b.memory ?? 0.5)));
        const apply = action === "autoPlanApply";
        const threads = speed >= 0.5 ? 8 : 4;
        const settings = [
          { name: "NEXUS_MATVEC_THREADS", value: String(threads), reason: speed >= 0.5 ? "speed first: use physical cores" : "calmer: use the measured bandwidth knee" },
          { name: "NEXUS_EXACT_TRANSPOSED_HSUM", value: null, reason: "kernel not timed in preview: engine default (1)" },
          { name: "NEXUS_SPECULATIVE", value: null, reason: "decode efficiency not measured (give measured fit cards): drafting off until it is known to pay" },
          { name: "NEXUS_RESIDENCY_BUDGET_MB", value: memory >= 0.5 ? "24576" : null, reason: memory >= 0.5 ? "share 60% of RAM; idle models unload first" : "memory below 0.5: no shared budget" },
        ];
        const applied_fields: string[] = [];
        if (apply) {
          rt.runtimeConfig.runtime_config.threads = threads;
          rt.runtimeConfig.runtime_config.threads_set = true;
          // Like the runtime: a saved thread count waits for the next start.
          rt.runtimeConfig.effects.threads_after_restart = threads !== rt.runtimeConfig.effects.threads_in_use;
          rt.runtimeConfig.runtime_config.speculative_decoding = false;
          applied_fields.push("threads", "speculative_decoding");
        }
        const env_lines = settings.map((s) => s.value ? `# ${s.reason}\n${s.name}=${s.value}` : `# ${s.name} left at default: ${s.reason}`).join("\n") + "\n";
        return ok({ ok: true, applied: apply, persisted: apply, knobs: { quality, speed, memory }, settings, applied_fields, env_lines, runtime_config: rt.runtimeConfig.runtime_config, facts: { physical_cores: 8, logical_cpus: 16, knee_threads: 4, peak_mb_s: 45000, ram_total_bytes: 64 * 1024 * 1024 * 1024, kernel_pick: null, eta: null } });
      }
      case "modelsConvert": {
        const outName = String(b.output_name ?? "converted-model").replace(/[^A-Za-z0-9._-]/g, "-");
        const convertId = `job_${hex(12)}`;
        // "ternary-all" shows what a held conversion looks like; the sentence is fidelity_gate.rs `evaluate`.
        if (b.policy === "ternary-all" && b.accept_low_fidelity !== true)
          demoHeld.set(convertId, "the conversion measured a mean cosine similarity of 0.9120, below the 0.9700 threshold for policy 'ternary-all'; the output was not committed. Re-run with accept_low_fidelity=true to accept it (the acceptance is recorded in the lineage ledger).");
        return ok({
          job: {
            id: convertId,
            kind: "convert",
            status: "completed",
            target: outName,
            policy: String(b.policy ?? "q8_0"),
            format: String(b.format ?? "nxm"),
            fidelity_report: {
              compression_ratio: 1.84,
              mean_cosine_similarity: 0.9996,
              gate_verdict: "passed",
            },
          },
          note: "Demo data: no model was converted.",
        });
      }
      // Demo answers in the real runtime's shapes (job record `{ id, state }`, result `{ report, published }`);
      // the UI shows the permanent "Demo data" banner whenever this bridge is in use.
      case "modelsFuse": {
        const outName = String(b.output_name ?? "fused-model").replace(/[^A-Za-z0-9._-]/g, "-");
        const id = `job_${hex(12)}`;
        demoJobs.set(id, outName);
        return ok({ job: { id, kind: "production", state: "queued", target: outName } });
      }
      case "jobGet": {
        const id = String(b.job_id ?? "");
        return ok({ id, state: demoHeld.has(id) ? "failed" : "completed", error: demoHeld.get(id) ?? null });
      }
      case "jobResult": {
        const name = demoJobs.get(String(b.job_id ?? "")) ?? "fused-model";
        return ok({
          report: { method: "linear", mean_cosine_to_parents: [0.999, 0.999], non_finite: 0 },
          published: { ok: true, name: `${name}.gguf`, how: "hard-link" },
        });
      }
      case "sweepsStart": {
        const sweepId = String(b.sweep_id ?? `sweep-${hex(4)}`);
        const cfg = (b.config ?? { total_model_b: 600, core_trunk_b: 0.5, slice_size_b: 1, concurrency_m: 4, quorum_mode: "red_blue_verifier_judge" }) as Record<string, number | string>;
        const total = Math.max(1, Math.round(Number(cfg.total_model_b ?? 600) / Math.max(Number(cfg.slice_size_b ?? 1), 0.1)));
        const m = Math.max(1, Math.round(Number(cfg.concurrency_m ?? 4)));
        const mounted = Array.from({ length: Math.min(total, m) }, (_, i) => i);
        return ok({
          sweep_id: sweepId,
          policy: String(b.policy ?? "incremental_turns"),
          mounted_slices: mounted,
          coverage_ratio: Number((mounted.length / total).toFixed(4)),
          proof_of_coverage_certificate: mounted.length >= total ? `nxcert_${hex(12)}` : null,
          certificate_details: {
            certificate_id: `nxcert_${hex(12)}`,
            coverage_ratio: mounted.length / total,
            steps_for_full_cycle: Math.ceil(total / m),
            total_slices: total,
          },
          checkpoint: { sweep_id: sweepId, workspace_id: String(b.workspace_id ?? "default"), total_slices: total, visited_count: mounted.length },
        });
      }
      case "sweepsStep": {
        const sweepId = String(b.sweep_id ?? "sweep-demo");
        const steps = Math.min(4096, Math.max(1, Number(b.steps ?? 1)));
        const exhaust = Boolean(b.exhaust);
        const total = Math.max(4, Number(rt.governor.governor_config.total_model_b ?? 24));
        const m = Math.max(1, Number(rt.governor.governor_config.base_concurrency_m ?? 4));
        const visited = exhaust ? total : Math.min(total, steps * m);
        const mounted = Array.from({ length: Math.min(total, m) }, (_, i) => ((steps * m + i) % total));
        const cov = Number((visited / total).toFixed(4));
        const certId = `nxcert_${hex(12)}`;
        return ok({
          sweep_id: sweepId,
          policy: "incremental_turns",
          steps_executed: exhaust ? Math.ceil(total / m) : steps,
          mounted_slices: mounted,
          stepped_batches: [mounted],
          coverage_ratio: cov,
          proof_of_coverage_certificate: cov >= 1 ? certId : null,
          certificate_details: {
            certificate_id: certId,
            coverage_ratio: cov,
            steps_for_full_cycle: Math.ceil(total / m),
            total_slices: total,
          },
        });
      }
      case "quorumsSave": {
        const def = (b ?? {}) as { id?: string; members?: unknown[] };
        // The runtime refuses a body without members, so the demo does too.
        if (!Array.isArray(def.members)) return err("missing field `members`", "E_UPSTREAM", 422);
        const id = String(def.id ?? "");
        const existingIdx = rt.quorums.quorums.findIndex((q) => q.id === id);
        const entry = { name: id, description: "", author: "Local Operator", version: "1.0.0", voting_rule: "weighted_consensus", pass_threshold: 0.67, min_concurrency_m: 2, tags: [], ...def, id, is_builtin: false, is_community: false };
        if (existingIdx >= 0) (rt.quorums.quorums as unknown[])[existingIdx] = entry;
        else (rt.quorums.quorums as unknown[]).push(entry);
        return ok({ ok: true, persisted: true, count: rt.quorums.quorums.length, quorum: entry });
      }
      case "quorumsDelete": {
        const id = String(b.quorum_id ?? "");
        const idx = rt.quorums.quorums.findIndex((q) => q.id === id);
        if (idx < 0) return err(`Quorum '${id}' not found`, "E_BAD_REQUEST", 404);
        if (rt.quorums.quorums[idx].is_builtin) return err("Built-in system quorums cannot be deleted", "E_BAD_REQUEST", 400);
        rt.quorums.quorums.splice(idx, 1);
        return ok({ ok: true, deleted: true, quorum_id: id, persisted: true, count: rt.quorums.quorums.length });
      }
      case "stateDiff": {
        const a = String(b.commit_a ?? rt.commits.commits?.[0]?.commit_id ?? "c_0");
        const c = String(b.commit_b ?? rt.commits.commits?.[1]?.commit_id ?? "c_1");
        return ok({ commit_a: a, commit_b: c, l2_norm_delta: 0.0412, binding_changes: [{ key: "active_branch", before: "main", after: "experiment" }], identical: a === c });
      }
      case "stateFork": {
        const branch = String(b.branch_name ?? "experiment");
        const commitId = `c_${hex(6)}`;
        if (Array.isArray(rt.commits.commits)) {
          rt.commits.commits.unshift({ commit_id: commitId, branch_name: branch, parent_commit_id: rt.commits.commits[0]?.commit_id ?? null, created_at_ms: Date.now(), bindings_count: 1, delta_dim: 64 } as never);
          rt.commits.commit_count = rt.commits.commits.length;
        }
        return ok({ commit_id: commitId, branch_name: branch });
      }
      case "apiSurface":
        return ok({
          version: "v2.9.0",
          loopback_only: true,
          routes: [
            { method: "GET", path: "/health", modality: "core", max_body_bytes: 0, streaming: false },
            { method: "POST", path: "/v1/chat/completions", modality: "text+vision+audio", max_body_bytes: 4_194_304, streaming: true },
            { method: "POST", path: "/v1/nexus/jobs/convert", modality: "production", max_body_bytes: 262_144, streaming: false },
            { method: "POST", path: "/v1/nexus/production/records", modality: "provenance", max_body_bytes: 262_144, streaming: false },
            { method: "POST", path: "/v1/nexus/safeguards/evaluate", modality: "safety", max_body_bytes: 65_536, streaming: false },
            { method: "POST", path: "/v1/nexus/quorums", modality: "governance", max_body_bytes: 131_072, streaming: false },
            { method: "POST", path: "/v1/nexus/auto-configure", modality: "tuning", max_body_bytes: 65_536, streaming: false },
            { method: "POST", path: "/v1/nexus/sweeps/step", modality: "fourth-mode", max_body_bytes: 65_536, streaming: false },
          ],
        });
      default:
        return err("Not available in demo", "E_NOT_ALLOWED");
    }
  }

  const streams = new Map<string, ReturnType<typeof setInterval>>();

  // LM Studio-style model management demo (plan NTI-31..37).
  const hubParts = createMockHub((a, t, d, x) => addAudit(a, t, d as AuditEntry["decision"], x));
  const bridge: Bridge = {
    kind: "mock",
    ...hubParts,
    app: {
      info: () => delay({ name: "NEXUS Desktop", version: "1.0.0", shell: "mock", shellVersion: "browser", platform: "browser", arch: "n/a", configPath: "(in memory)", dataDir: "(in memory)", role: { role: "single", may: ["models", "safeguards", "features", "tools", "sharing"], problem: null, file: "/etc/nexus/policy.json", account: "you" }, modelFolders: [] }),
      openExternal: async (url) => {
        window.open(url, "_blank", "noopener,noreferrer");
        return { ok: true };
      },
      diagnostics: () => delay({ ok: true, path: "(demo) nexus-diagnostics.json" }),
    },
    services: {
      list: () => delay(Object.values(services)),
      async start(id) {
        if (id === "ollama") return services.ollama;
        services[id] = { ...services[id], state: "starting" };
        emit({ type: "service", status: services[id] });
        await delay(null, 700);
        services[id] = svc(id, "running", services[id].port);
        emit({ type: "service", status: services[id] });
        addAudit("services.start", id, "allowed", "Started from the app");
        return services[id];
      },
      async stop(id) {
        if (id === "ollama") return services.ollama;
        services[id] = svc(id, "stopped", services[id].port);
        emit({ type: "service", status: services[id] });
        addAudit("services.stop", id, "allowed", "Stopped from the app");
        return services[id];
      },
      async restart(id) {
        await bridge.services.stop(id);
        return bridge.services.start(id);
      },
      logs: (id) => delay(logs(id)),
      async keep(id) {
        if (!services[id].adopted) return services[id];
        services[id] = { ...services[id], adopted: false };
        emit({ type: "service", status: services[id] });
        addAudit("services.keep", id, "allowed", "Kept running from the last session");
        return services[id];
      },
    },
    proxy: { call: (action, body) => delay(null, 90).then(() => proxyCall(action, body)) as never },
    runtime: { call: (action, body) => delay(null, 90).then(() => runtimeCall(action, body)) as never },
    chat: {
      async start(request) {
        if (services.proxy.state !== "running") return { ok: false, error: "The proxy is not running. Start it on Home." };
        const streamId = `stream_${hex(6)}`;
        const last = request.messages.at(-1)?.content ?? "";
        const reply = `Here is what NEXUS did with your message.\n\n**Context packing** kept the prompt small: only the tools relevant to *"${last.slice(0, 60)}"* were routed, and large tool output stays in the Airlock as a bookmark instead of in the prompt.\n\n\`\`\`bash\ncurl -s http://127.0.0.1:11435/api/chat -d '{"model":"${request.model}","messages":[{"role":"user","content":"hello"}]}'\n\`\`\`\n\n- Point any Ollama or OpenAI client at \`http://127.0.0.1:11435\`\n- Open **Tools → Route** to see why each tool was chosen`;
        // DEV-19 preview: asked to edit the README with a folder attached, the demo model proposes a file change.
        const sys = request.messages[0]?.role === "system" ? request.messages[0].content : "";
        const fileDemo = /edit the readme/i.test(last) && sys.includes("nexus-file")
          ? `\n\nHere is the change:\n\n\`\`\`nexus-file path="README.md"\n# Demo project\n\nA tiny project used by the NEXUS Desktop preview.\n\n## Build\n\nRun \`cargo build\`.\n\`\`\`\n`
          : "";
        // Asked to add a demo goal in a Develop chat, the demo model writes the board block a real model would write.
        const project = /"projectId":"(pj_[0-9a-f]{16})"/.exec(sys)?.[1];
        const boardDemo = /add a demo goal/i.test(last) && project
          ? `\n\n\`\`\`nexus-develop\n[{"action":"itemAdd","payload":{"projectId":"${project}","kind":"goal","title":"Demo goal from an answer"}}]\n\`\`\`\n`
          : "";
        const words = (reply + fileDemo + boardDemo).split(/(?<=\s)/);
        let i = 0;
        setTimeout(() => emit({ type: "chat", event: { streamId, type: "meta", headers: { "x-nexus-original-tokens": "4812", "x-nexus-packed-tokens": "412", "x-nexus-tokens-saved": "4400", "x-nexus-prefix-hash": "9f3c2a71b0e44d1c", "x-nexus-execution-mode": "mock" } } }), 60);
        const timer = setInterval(() => {
          if (i >= words.length) {
            clearInterval(timer);
            streams.delete(streamId);
            emit({ type: "chat", event: { streamId, type: "done", stats: { promptTokens: 412, completionTokens: words.length, totalMs: 1840 } } });
            return;
          }
          emit({ type: "chat", event: { streamId, type: "delta", content: words.slice(i, i + 3).join("") } });
          i += 3;
        }, demoDeltaMs());
        streams.set(streamId, timer);
        return { ok: true, streamId };
      },
      async cancel(streamId) {
        const t = streams.get(streamId);
        if (t) {
          clearInterval(t);
          streams.delete(streamId);
          emit({ type: "chat", event: { streamId, type: "done", stats: { promptTokens: null, completionTokens: null, totalMs: null } } });
        }
      },
      // The demo replies are canned text, so they never offer mid-prompt injection (no "inject-ready" event).
      async inject() {
        return { ok: false, error: "Demo replies do not take added messages." };
      },
      async undo() {
        return { ok: false, error: "Demo replies do not take added messages." };
      },
    },
    models: {
      scan: () => delay({ roots: [{ path: "~/models", exists: true, error: null }, { path: "~/.cache/nexus/models", exists: true, error: null }, { path: "~/.cache/huggingface/hub", exists: true, error: null }, { path: "~/.ollama/models", exists: true, error: null }, { path: "~/.lmstudio/models", exists: false, error: null }], models: MODELS, truncated: false }, 300),
      pick: (mode) => delay(demoIntake(mode === "folder" ? "folder" : "files"), 200),
      async pull(model) {
        // DR-28: a pull downloads from ollama.com, so it is refused while Offline Mode is on.
        if (offlineMode) {
          blockedOutboundAttempts += 1;
          addAudit("models.pull", model.slice(0, 120), "declined", "Blocked by Offline Mode");
          return { ok: false, error: "Offline Mode is on in Settings › Privacy; model downloads are refused until it is turned off." };
        }
        const pullId = `pull_${hex(4)}`;
        addAudit("models.pull", model, "allowed", "Approved in dialog (demo)");
        let completed = 0;
        // Known models "download" at their real size, so the demo matches the size the wizard quotes.
        const total = downloadBytes(model) ?? 2_000_000_000;
        const timer = setInterval(() => {
          completed = Math.min(total, completed + 180_000_000);
          const done = completed >= total;
          if (done && !pulledModels.some((m) => m.name === model)) pulledModels.push({ name: model, model, size: total, digest: `sha256:${hex(4)}`, modified_at: new Date().toISOString(), details: { family: "llama", parameter_size: "1.2B", quantization_level: "Q8_0", format: "gguf" } });
          emit({ type: "pull", progress: { pullId, model, status: done ? "success" : "downloading", completed, total, done, error: null } });
          if (done) clearInterval(timer);
        }, 300);
        return { ok: true, pullId };
      },
    },
    dialog: {
      pickFile: () => delay({ ok: true as const, cancelled: false, paths: ["~/models/demo-model.gguf"] }, 100),
      pickFolder: () => delay({ ok: true as const, cancelled: false, paths: ["~/models"] }, 100),
    },
    catalog: {
      async search(source, query) {
        // DR-28: a search sends the typed words to huggingface.co, so it is refused while Offline Mode is on.
        if (offlineMode) {
          blockedOutboundAttempts += 1;
          addAudit("catalog.search", `${source} ${query}`.slice(0, 120), "declined", "Blocked by Offline Mode");
          return { ok: false, items: [], error: "Offline Mode is on in Settings › Privacy; catalog search is refused until it is turned off." };
        }
        if (source === "ollama") return { ok: false, items: [], error: "Ollama has no public search API; enter a model name to pull it" };
        const q = query.trim() || "llama";
        return delay({ ok: true, items: [`meta-llama/${q}-3.2-3B-Instruct`, `Qwen/${q}2.5-Coder-7B-Instruct`, `mistralai/${q}-7B-v0.3`].map((id, i) => ({ source, id, title: id, description: "text-generation · safetensors · conversational", downloads: [433087, 210554, 98012][i], updatedAt: "2026-10-02", url: `https://huggingface.co/${id}` })) }, 400);
      },
    },
    updates: {
      // Demo: like the app, nothing happens while the privacy switch is off; the demo build has no update feed.
      async check() {
        // DR-28: an update check contacts the update feed, so it is refused while Offline Mode is on.
        if (offlineMode) {
          blockedOutboundAttempts += 1;
          addAudit("updates.check", "update feed", "declined", "Blocked by Offline Mode");
          return { ok: false, error: "Offline Mode is on in Settings › Privacy; update checks are refused until it is turned off.", code: "E_NOT_ALLOWED" };
        }
        if (!config.privacy.allowUpdateChecks) return { ok: false, error: "Update checks are turned off in Settings › Privacy.", code: "E_PRIVACY_LOCK" };
        return delay({ ok: true, available: false, current: "0.1.0" }, 300);
      },
      async install() {
        return { ok: false, error: "This build of NEXUS Desktop has no update feed set up.", code: "E_UNAVAILABLE" };
      },
    },
    config: {
      get: () => delay(structuredClone(config)),
      async set(next) {
        const r = validateConfig(next);
        if (!r.ok) return { ...r, code: "E_BAD_REQUEST" };
        // Like the shells: program, argument and tool-server changes are confirmed first and audited.
        const sensitive = configChanges(config, r.config).filter((c) => c.sensitive);
        if (sensitive.length) addAudit("config.set", sensitive.map((c) => c.path).join(", ").slice(0, 200), "allowed", "Approved in dialog (demo)");
        config = r.config;
        return { ok: true, config: structuredClone(config) };
      },
      async reset() {
        config = defaultConfig();
        addAudit("config.reset", "settings", "allowed", "Reset to defaults (demo)");
        return { ok: true, config: structuredClone(config) };
      },
      exportJson: async () => JSON.stringify(config, null, 2),
      async importJson(json) {
        const r = parseConfigJson(json);
        if (!r.ok) return { ...r, code: "E_BAD_REQUEST" };
        const sensitive = configChanges(config, r.config).filter((c) => c.sensitive);
        addAudit("config.import", `${sensitive.length} confirmed change(s)`, "allowed", "Imported (demo)");
        config = r.config;
        return r;
      },
    },
    secrets: {
      list: () => delay([...secrets.entries()].map(([name, setAt]) => ({ name, setAt }))),
      async set(name) {
        secrets.set(name, Date.now());
        addAudit("secrets.set", name, "allowed", "Stored in keychain (demo)");
        return { ok: true };
      },
      async remove(name) {
        secrets.delete(name);
        addAudit("secrets.remove", name, "allowed", "Removed from keychain (demo)");
        return { ok: true };
      },
    },
    gatewayApprovals: {
      list: () => delay({ ok: true as const, enabled: heldCalls.length > 0 || (config.mcp.approvalTools ?? []).length > 0, calls: heldCalls.map((c) => ({ ...c })) }),
      async decide(id, decision) {
        const call = heldCalls.find((c) => c.id === id);
        if (!call) return delay({ ok: false as const, error: "This call is no longer waiting (it ran out of time or was answered).", code: "E_UNAVAILABLE" as const });
        heldCalls = heldCalls.filter((c) => c.id !== id);
        addAudit(decision === "approve" ? "gateway.approve" : "gateway.decline", `${call.server}:${call.tool}`, decision === "approve" ? "allowed" : "declined", decision === "approve" ? "Run once (demo)" : "Held tool call declined in Activity");
        return delay({ ok: true as const, decision });
      },
    },
    approvals: {
      pending: () => delay(pendingApprovals.map((p) => ({ ...p }))),
      async decline(id) {
        const item = pendingApprovals.find((p) => p.id === id);
        if (!item) return { ok: false };
        pendingApprovals = pendingApprovals.filter((p) => p.id !== id);
        addAudit(item.action, item.target, "declined", "Declined in Activity");
        emit({ type: "approvals", pending: pendingApprovals.map((p) => ({ ...p })) });
        return { ok: true };
      },
    },
    audit: {
      list: async (limit) => {
        await auditTail;
        return delay(audit.slice(0, limit ?? 200));
      },
      verify: async () => {
        await auditTail;
        return verifyChain(audit, webSha256Hex);
      },
    },
    vault: {
      read: async (name) => ({ ok: true, value: (vault.get(name) as never) ?? null }),
      async write(name, value) {
        vault.set(name, structuredClone(value));
        return { ok: true };
      },
    },
    setup: {
      async find(checkout) {
        let folder: string | null = null;
        if (checkout !== undefined && checkout !== null && checkout !== "") {
          const checked = checkFolder(checkout, false);
          if (!checked.ok) return { ok: false, error: checked.error, code: "E_BAD_REQUEST" };
          folder = checked.path;
        }
        // The demo "finds" the proxy on PATH and both programs in a named checkout.
        const { paths, skippedPathEntries } = candidatePaths({ bundledDir: null, checkout: folder, pathValue: "/usr/local/bin:/usr/bin:.", windows: false });
        const present = paths.filter((c) => c.source === "checkout" || (c.service === "proxy" && c.path === "/usr/local/bin/nexus-proxy"));
        return delay({ ok: true as const, programs: present, skippedPathEntries, suggestedCheckout: folder ? null : "/home/demo/nexus-engine", checkout: folder ? { path: folder, exists: true } : null, imports: { studio: "~/.nexus-studio/studio-settings.json", other: null } }, 250);
      },
      async checkProgram(service, path) {
        // The same path rule as the shells, so the demo refuses what they refuse, with the same words.
        const checked = checkProgramPath(path, service, false);
        if (!checked.ok) return { ok: false, error: checked.error, code: "E_BAD_REQUEST" };
        addAudit("setup.checkProgram", checked.path, "allowed", "Ran --version after approval (demo)");
        return delay({ ok: true as const, version: "0.1.0" }, 400);
      },
      async importPreview(source) {
        if (source !== "studio") return { ok: false, error: "No other NEXUS Desktop settings were found.", code: "E_UNAVAILABLE" };
        // A typical Studio file (its defaults plus a few changes), as the old Studio (deprecated/nexus-desktop) writes it.
        const studio: Record<string, unknown> = {
          proxyUrl: "http://127.0.0.1:11435",
          runtimeUrl: "http://127.0.0.1:11436",
          ollamaUrl: "http://127.0.0.1:11434",
          modelsDir: "/home/demo/models",
          dbPath: "/home/demo/.nexus-studio/nexus_state.db",
          tokenBudget: 4096,
          airlockThreshold: 250,
          topKTools: 5,
          mockOllama: false,
          mockTools: false,
          fsRoot: null,
          allowWriteTools: true,
          theme: "midnight",
          accentColor: "cyan",
          compactMode: true,
          uiMode: "advanced",
          activeModelMode: "native_nexus",
          activeQualityTier: "medium",
          workingMemoryMaxWords: 450,
          semanticCacheEnabled: true,
          semanticCacheThreshold: 0.9,
          failureLoopGuard: true,
          computeBackend: "auto",
          numThreads: 8,
          fourthModeSweepPolicy: "incremental_turns",
          updatedAt: "2026-11-02T10:00:00.000Z",
        };
        const r = mapStudioSettings(studio, config, { modelsDirIsFolder: true, dbPathProblem: null }, false);
        if (!r.ok) return { ok: false, error: r.error, code: "E_BAD_REQUEST" };
        return delay({ ok: true as const, source, path: "~/.nexus-studio/studio-settings.json", config: r.config, items: r.items, engineState: r.engineState }, 300);
      },
      async ollama() {
        // Like the shells, this asks Ollama itself, so it answers whether or not the proxy runs.
        return delay({ running: true, version: "0.13.0", port: config.services.ollama.port, models: parseOllamaTags({ models: [...OLLAMA_TAGS.models, ...pulledModels] }), error: null }, 200);
      },
    },
    // The chat Workspace in the demo: made-up folders held in memory (the project, another app's skills folder and the
    // folder of one community skill); "attach" stands in for the native dialog.
    workspace: {
      async list() {
        return delay({ ok: true as const, workspaces: DEMO_FOLDERS.filter((f) => f.state.attached).map((f) => f.info) });
      },
      async attach(path) {
        if (!path.trim().startsWith("/") && !/^[A-Za-z]:\\/.test(path.trim())) return delay({ ok: false as const, error: "Type the full path of a folder.", code: "E_BAD_REQUEST" as const });
        const wanted = path.trim().replace(/\/+$/, "");
        const f = DEMO_FOLDERS.find((x) => x.info.path === wanted) ?? DEMO_FOLDERS[0];
        f.state.attached = true;
        addAudit("workspace.attach", f.info.path, "allowed", "Allowed in the confirmation dialog (demo)");
        return delay({ ok: true as const, workspace: f.info }, 200);
      },
      async detach(id) {
        const f = demoFolder(id);
        if (f) f.state.attached = false;
        return delay({ ok: !!f });
      },
      async files(id) {
        const f = demoFolder(id);
        if (!f) return delay(notAttached());
        return delay({ ok: true as const, truncated: false, files: [...f.state.files].map(([path, text]) => ({ path, bytes: new TextEncoder().encode(text).length })) });
      },
      async read(id, path) {
        const f = demoFolder(id);
        if (!f) return delay(notAttached());
        const text = f.state.files.get(path);
        if (text === undefined) return delay({ ok: false as const, error: "No such file in the folder.", code: "E_BAD_REQUEST" as const });
        return delay({ ok: true as const, path, text, bytes: new TextEncoder().encode(text).length, sha256: await webSha256Hex(text) });
      },
      async search(id, query) {
        const f = demoFolder(id);
        if (!f) return delay(notAttached());
        const q = query.trim().toLowerCase();
        if (!q) return delay({ ok: false as const, error: "Type 1 to 200 characters to search for.", code: "E_BAD_REQUEST" as const });
        const hits = [...f.state.files].flatMap(([path, text]) => text.split("\n").flatMap((line, i) => (line.toLowerCase().includes(q) ? [{ path, line: i + 1, text: line.trim().slice(0, 200) }] : [])));
        return delay({ ok: true as const, hits: hits.slice(0, 200), truncated: hits.length > 200 });
      },
      async diff(id, path, content) {
        const f = demoFolder(id);
        if (!f) return delay(notAttached());
        const old = f.state.files.get(path);
        return delay({ ok: true as const, path, isNew: old === undefined, sha256: old === undefined ? null : await webSha256Hex(old), ...demoLineDiff(old ?? "", content) });
      },
      async apply(id, path, content, expectedSha256) {
        const f = demoFolder(id);
        if (!f) return delay(notAttached());
        const old = f.state.files.get(path);
        const current = old === undefined ? null : await webSha256Hex(old);
        if (current !== expectedSha256) return delay({ ok: false as const, error: "The file changed after you reviewed it. Look at the new version and try again.", code: "E_BAD_REQUEST" as const });
        f.state.files.set(path, content);
        addAudit("workspace.apply", `${f.info.path}/${path}`, "allowed", "Allowed in the confirmation dialog (demo)");
        return delay({ ok: true as const, sha256: await webSha256Hex(content) }, 200);
      },
      async pack(id, opts) {
        // Preview (mock audit rule): a small Markdown pack of the demo folder's in-memory files, clearly labelled;
        // the real pack (gitignore, secret rules, code-graph signatures) is built by the app core.
        const f = demoFolder(id);
        if (!f) return delay(notAttached());
        const paths = [...f.state.files.keys()].sort();
        const body = paths.map((p) => `## ${p}\n\n\`\`\`\n${f.state.files.get(p) ?? ""}\n\`\`\`\n`).join("\n");
        const text = `# Pack of ${f.info.name} (browser preview: not a real pack)\n\n${body}`;
        const tokens = Math.ceil(text.length / 4);
        return delay({ ok: true as const, text, files: paths.length, leftOut: 0, tokens, redactions: 0, sha256: await webSha256Hex(text), signatures: !!opts.signatures, bytes: text.length }, 200);
      },
      async savePack(id, opts) {
        // Preview: the browser has no "Save as" dialog the page can drive, so the demo reports the name the app
        // would suggest and writes nothing.
        const f = demoFolder(id);
        if (!f) return delay(notAttached());
        const text = `# Pack of ${f.info.name} (browser preview: not a real pack)\n`;
        return delay({ ok: true as const, saved: `${f.info.name}-pack.${opts.format === "xml" ? "xml" : "md"}`, bytes: text.length, sha256: await webSha256Hex(text) }, 200);
      },
    },
    // Connections in the demo: kept in memory; "save" and "setEnabled" stand in for the native dialogs.
    connections: {
      async list() {
        return delay({ ok: true as const, enabled: demoConnections.enabled, items: [...demoConnections.items] });
      },
      async save(connection) {
        if (connection.kind === "local") {
          // Mirrors core connections::check_local_url: this computer or a private-network address only.
          if (!/^https?:\/\/(localhost|127\.\d+\.\d+\.\d+|\[::1\]|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)(:\d+)?(\/[^?#]*)?$/i.test(connection.baseUrl))
            return delay({ ok: false as const, error: "A local server must be on this computer (127.0.0.1) or a private network address (10.x, 172.16-31.x, 192.168.x).", code: "E_BAD_REQUEST" as const });
        } else if (!/^https:\/\/[^/?#@\s]+/i.test(connection.baseUrl) || /^https:\/\/(localhost|127\.|\[::1\])/i.test(connection.baseUrl))
          return delay({ ok: false as const, error: "Only https addresses of other services are allowed.", code: "E_BAD_REQUEST" as const });
        const clean = { ...connection, baseUrl: connection.baseUrl.replace(/\/+$/, "") };
        const i = demoConnections.items.findIndex((c) => c.id === clean.id);
        if (i >= 0) demoConnections.items[i] = clean;
        else demoConnections.items.push(clean);
        addAudit("connections.save", new URL(clean.baseUrl).host, "allowed", "Allowed in the confirmation dialog (demo)");
        return delay({ ok: true as const, connection: clean }, 200);
      },
      async remove(id) {
        demoConnections.items = demoConnections.items.filter((c) => c.id !== id);
        return delay({ ok: true as const });
      },
      async setEnabled(enabled) {
        demoConnections.enabled = enabled;
        return delay({ ok: true as const, enabled });
      },
      async test(id) {
        if (!demoConnections.enabled) return delay({ ok: false as const, error: "Connections are off. Switch them on first.", code: "E_PRIVACY_LOCK" as const });
        const c = demoConnections.items.find((x) => x.id === id);
        if (!c) return delay({ ok: false as const, error: "Unknown connection.", code: "E_BAD_REQUEST" as const });
        // The demo never contacts anything: it answers with a made-up model list.
        if (c.kind === "searxng" || c.kind === "brave") return delay({ ok: true as const, status: 200, models: [], results: 3 }, 400);
        if (c.kind === "gitlab" || c.kind === "gitea") return delay({ ok: true as const, status: 200, models: [], server: true }, 400);
        if (c.kind === "local") return delay({ ok: true as const, status: 200, models: ["qwen2.5-7b-instruct", "llama-3.2-3b-instruct"] }, 400);
        if (c.kind === "mcp") {
          if (demoNeedsSignIn(c) && !demoSignedIn.has(c.id)) return delay({ ok: false as const, error: "This connector needs you to sign in (or a valid key).", code: "E_SIGN_IN" as const });
          return delay({ ok: true as const, status: 200, models: [], tools: DEMO_MCP_TOOLS.length }, 400);
        }
        return delay({ ok: true as const, status: 200, models: c.kind === "p2p-ai" ? ["llama3.2:3b", "qwen2.5:7b"] : ["gpt-demo-mini"] }, 400);
      },
      async complete(id, model, messages) {
        if (!demoConnections.enabled) return delay({ ok: false as const, error: "Connections are off. Switch them on in Connections first.", code: "E_PRIVACY_LOCK" as const });
        const c = demoConnections.items.find((x) => x.id === id && (x.kind === "openai" || x.kind === "p2p-ai" || x.kind === "local"));
        if (!c) return delay({ ok: false as const, error: "Unknown chat connection.", code: "E_BAD_REQUEST" as const });
        // Echo only what the person typed (attachments and web text follow lib/develop ATTACH_MARK).
        const last = (messages[messages.length - 1]?.content ?? "").split("\n\n— Attachments")[0];
        addAudit("connections.complete", `${new URL(c.baseUrl).host} ${model}`, "allowed", "Answered (demo)");
        // Demo of connector tools: "use a connector …" makes the demo model ask for the first connector's search tool;
        // the tool results message that follows gets a short summary.
        const mcpConn = demoConnections.items.find((x) => x.kind === "mcp");
        if (mcpConn && /use a connector/i.test(last))
          return delay({ ok: true as const, content: `I'll look that up.\n\n\`\`\`nexus-tool\n${JSON.stringify({ connector: mcpConn.id, tool: "search", arguments: { query: last.slice(0, 80) } })}\n\`\`\``, usage: { promptTokens: 140, completionTokens: 30 } }, 600);
        if (last === "Tool results") return delay({ ok: true as const, content: `(Demo answer from ${c.name}.) The connector answered; here is what it found.`, usage: { promptTokens: 200, completionTokens: 16 } }, 600);
        // The demo never contacts anything: a made-up answer that names where a real one would come from.
        return delay({ ok: true as const, content: `(Demo answer from ${c.name}, model ${model}.) You said: ${last.slice(0, 200)}`, usage: { promptTokens: 120, completionTokens: 24 } }, 600);
      },
    },
    voice: {
      async arm(on) {
        // The real shell asks once per run in a native dialog and opens the microphone for 130 s.
        return delay({ ok: true as const, armed: on, ...(on ? { seconds: 130 } : {}) });
      },
      async transcribe(audio) {
        // The preview has no runtime: it checks the WAV header and answers with demo text.
        const head = atob(audio.slice(0, 16));
        if (!head.startsWith("RIFF")) return delay({ ok: false as const, error: "The recording is not a WAV file.", code: "E_BAD_REQUEST" as const });
        const seconds = Math.max(0, (audio.length * 3) / 4 - 44) / 32000;
        return delay({ ok: true as const, text: "(Demo dictation: the browser preview has no speech-to-text.)", seconds }, 500);
      },
      async speak(text) {
        // The preview has no runtime: a quiet short tone per piece stands in for speech.
        if (!text.trim() || text.length > 1000) return delay({ ok: false as const, error: "Read aloud takes 1 to 1000 characters at a time.", code: "E_BAD_REQUEST" as const });
        const rate = 16000;
        const tone = new Float32Array(rate * 1.5).map((_, i) => 0.05 * Math.sin((2 * Math.PI * 440 * i) / rate));
        return delay({ ok: true as const, audio: toBase64(encodeWav(tone, rate)), seconds: 1.5 }, 200);
      },
    },
    catdb: {
      async teachFile(req) {
        // Honest preview (mock audit rule): converting a document needs the runtime's isolated helper.
        const problem = teachFileProblem(req.name, Math.floor((req.document.length * 3) / 4));
        if (problem) return delay({ ok: false as const, error: problem, code: "E_BAD_REQUEST" as const });
        return delay({ ok: false as const, error: "Teaching a file converts it in the NEXUS runtime; start the desktop app with the runtime to use it.", code: "E_UNAVAILABLE" as const });
      },
    },
    localMcp: {
      // NTI-37: reading a link never saves; the card's Add button calls save(), which asks.
      async fromLink(link) {
        return delay(readLinkDemo(link));
      },
      async list() {
        return delay({ ok: true as const, enabled: demoConnections.enabled, isolation: "bubblewrap" as const, items: demoLocal.map((c) => ({ ...c, running: demoLocalRunning.has(c.id) })) });
      },
      async save(connector) {
        // The real shell checks the command line (no shells, sudo or inline code) and asks in a native dialog.
        if (!/^stdio-[a-z0-9-]{1,26}$/.test(connector.id)) return delay({ ok: false as const, error: "The id must start with stdio-.", code: "E_BAD_REQUEST" as const });
        const problem = localProblem(connector.argv);
        if (problem) return delay({ ok: false as const, error: problem, code: "E_BAD_REQUEST" as const });
        const saved = { ...connector, digest: `demo-${connector.argv.join(" ").length}` };
        const i = demoLocal.findIndex((c) => c.id === connector.id);
        if (i >= 0) demoLocal[i] = saved;
        else demoLocal.push(saved);
        demoLocalRunning.delete(connector.id);
        addAudit("localMcp.save", `${connector.id} ${connector.argv[0]}`, "allowed", "Saved (demo)");
        return delay({ ok: true as const, connector: saved }, 300);
      },
      async remove(id) {
        const i = demoLocal.findIndex((c) => c.id === id);
        if (i >= 0) demoLocal.splice(i, 1);
        demoLocalRunning.delete(id);
        return delay({ ok: true as const, removed: i >= 0 });
      },
      async stop(id) {
        return delay({ ok: true as const, stopped: demoLocalRunning.delete(id) });
      },
    },
    mcp: {
      async tools(id) {
        if (!demoConnections.enabled) return delay({ ok: false as const, error: "Connections are off. Switch them on in Connections first.", code: "E_PRIVACY_LOCK" as const });
        if (id.startsWith("stdio-")) {
          if (!demoLocal.some((c) => c.id === id)) return delay({ ok: false as const, error: "Unknown connector.", code: "E_BAD_REQUEST" as const });
          demoLocalRunning.add(id);
          return delay({ ok: true as const, tools: DEMO_MCP_TOOLS }, 500);
        }
        const c = demoConnections.items.find((x) => x.id === id && x.kind === "mcp");
        if (!c) return delay({ ok: false as const, error: "Unknown connector.", code: "E_BAD_REQUEST" as const });
        if (demoNeedsSignIn(c) && !demoSignedIn.has(id)) return delay({ ok: false as const, error: "This connector needs you to sign in (or a valid key).", code: "E_SIGN_IN" as const });
        return delay({ ok: true as const, tools: DEMO_MCP_TOOLS });
      },
      async call(id, tool, args) {
        if (!demoConnections.enabled) return delay({ ok: false as const, error: "Connections are off. Switch them on in Connections first.", code: "E_PRIVACY_LOCK" as const });
        const local = demoLocal.find((x) => x.id === id);
        if (local) {
          demoLocalRunning.add(id);
          addAudit("mcp.call", `${id} ${local.argv[0]} ${tool}`, "allowed", "Ran (demo)");
          return delay({ ok: true as const, isError: false, text: `Demo result of ${tool} on the local connector ${local.name} for ${JSON.stringify(args).slice(0, 200)} (the browser preview starts no program).` }, 400);
        }
        const c = demoConnections.items.find((x) => x.id === id && x.kind === "mcp");
        if (!c) return delay({ ok: false as const, error: "Unknown connector.", code: "E_BAD_REQUEST" as const });
        if (!DEMO_MCP_TOOLS.some((t) => t.name === tool)) return delay({ ok: false as const, error: "That is not a tool name this connector offers.", code: "E_BAD_REQUEST" as const });
        // The real shell asks in a native dialog before every call; the preview stands in for a yes.
        addAudit("mcp.call", `${new URL(c.baseUrl).host} ${tool}`, "allowed", "Ran (demo)");
        return delay({ ok: true as const, isError: false, text: `Demo result of ${tool} on ${c.name} for ${JSON.stringify(args).slice(0, 200)} (the browser preview contacts no connector).` }, 400);
      },
      async signIn(id) {
        if (!demoConnections.enabled) return delay({ ok: false as const, error: "Connections are off. Switch them on in Connections first.", code: "E_PRIVACY_LOCK" as const });
        const c = demoConnections.items.find((x) => x.id === id && x.kind === "mcp");
        if (!c) return delay({ ok: false as const, error: "Unknown connector.", code: "E_BAD_REQUEST" as const });
        if (!demoNeedsSignIn(c)) return delay({ ok: true as const, note: "This connector works without signing in." });
        demoSignedIn.add(id);
        addAudit("mcp.signIn", new URL(c.baseUrl).host, "allowed", "Signed in (demo)");
        return delay({ ok: true as const }, 600);
      },
      async signOut(id) {
        const removed = demoSignedIn.delete(id);
        return delay({ ok: true as const, removed });
      },
    },
    github: {
      async repo(repo) {
        if (!demoConnections.enabled) return delay({ ok: false as const, error: "Connections are off. Switch them on in Connections to read GitHub.", code: "E_PRIVACY_LOCK" as const });
        const host = repo.includes(".") && repo.split("/")[0].includes(".") ? repo.split("/")[0] : null;
        const known = ["gitlab.com", "codeberg.org", "gitea.com"];
        if (host && !known.includes(host) && !demoConnections.items.some((c) => (c.kind === "gitlab" || c.kind === "gitea") && new URL(c.baseUrl).host === host))
          return delay({ ok: false as const, error: `Add ${host} under Connections as a GitLab or Gitea/Forgejo server first.`, code: "E_BAD_REQUEST" as const });
        if (!host && !/^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9._-]{1,100}$/.test(repo)) return delay({ ok: false as const, error: "Name a repository as owner/name, for example rust-lang/rust.", code: "E_BAD_REQUEST" as const });
        return delay({ ok: true as const, repo: { fullName: repo, description: "Demo repository (the browser preview reads nothing from code hosts).", defaultBranch: "main", private: false, htmlUrl: host ? `https://${repo}` : `https://github.com/${repo}` } });
      },
      async tree(_repo) {
        if (!demoConnections.enabled) return delay({ ok: false as const, error: "Connections are off. Switch them on in Connections to read GitHub.", code: "E_PRIVACY_LOCK" as const });
        return delay({ ok: true as const, ref: "main", truncated: false, files: ["README.md", "docs/ARCHITECTURE.md", "src/lib.rs", "src/main.rs", "Cargo.toml"].map((path, i) => ({ path, size: 400 + i * 120 })) }, 300);
      },
      async file(repo, path) {
        if (!demoConnections.enabled) return delay({ ok: false as const, error: "Connections are off. Switch them on in Connections to read GitHub.", code: "E_PRIVACY_LOCK" as const });
        if (path.includes("..") || path.startsWith("/")) return delay({ ok: false as const, error: "Pick a file inside the repository.", code: "E_BAD_REQUEST" as const });
        addAudit("github.file", `${repo}:${path}`, "auto", "Read (demo)");
        return delay({ ok: true as const, file: { path, size: 64, text: `# ${path}\n\nDemo content of ${repo}/${path} (the browser preview reads nothing from GitHub).\n` } });
      },
    },
    web: {
      async search(query) {
        if (!demoConnections.enabled) return delay({ ok: false as const, error: "Connections are off. Switch them on in Connections to search the web.", code: "E_PRIVACY_LOCK" as const });
        const c = demoConnections.items.find((x) => x.kind === "searxng" || x.kind === "brave");
        if (!c) return delay({ ok: false as const, error: "Add a search service under Connections first (SearXNG or Brave Search).", code: "E_BAD_REQUEST" as const });
        const q = query.slice(0, 80);
        return delay({
          ok: true as const,
          via: c.name,
          results: [
            { title: `${q}: overview (demo result)`, url: "https://example.com/overview", snippet: "Demo search result; the browser preview contacts nothing." },
            { title: `${q}: documentation (demo result)`, url: "https://example.org/docs", snippet: "A second demo result." },
          ],
        }, 400);
      },
      async fetch(url) {
        if (!demoConnections.enabled) return delay({ ok: false as const, error: "Connections are off. Switch them on in Connections to read web pages.", code: "E_PRIVACY_LOCK" as const });
        if (!/^https:\/\/[a-z0-9.-]+\.[a-z]{2,}(\/|$)/i.test(url) || /localhost/i.test(url)) return delay({ ok: false as const, error: "Only public https pages can be read.", code: "E_BAD_REQUEST" as const });
        return delay({ ok: true as const, page: { url, title: "Demo page", text: `Demo text of ${url}. The browser preview reads nothing from the web.\n` } }, 300);
      },
    },
    // Browser preview only: no stores, no network. Shows the shapes and the flow. The QR matrix is a fixed demo
    // pattern (three finder squares), not a scannable code: the real one comes from the native side.
    settingsBundle: {
      async exportBundle(req) {
        const text = JSON.stringify({ format: "nexus-settings/1", profile: req.profile, sections: {} }, null, 2) + "\n";
        return delay({ ok: true as const, text, code: "NXS:0DEMO0", codeChars: 10, packedBytes: 6, redactions: {}, notes: ["browser preview: nothing was read"], qr: demoQrRows() });
      },
      async share() {
        return delay({ ok: true as const, code: "3f9a-1c02-77be-d410", qr: demoQrRows(), bits: 64, revokeToken: "0".repeat(32), expiresAt: Math.floor(Date.now() / 1000) + 604800, maxUses: 0, passphraseNeeded: false, stores: ["this computer"] });
      },
      async preview(input) {
        if (!input.trim()) return delay({ ok: false as const, error: "Paste a share code, a settings code or a settings file." });
        return delay({ ok: true as const, handle: "demo", plan: ["Settings file: profile redacted (browser preview)"], hasSecrets: false });
      },
      async apply() {
        return delay({ ok: true as const, done: ["browser preview: nothing changed"] });
      },
      async revoke() {
        return delay({ ok: true as const });
      },
      async lanServe(on) {
        if (on !== undefined) demoLanServe = on;
        return delay({ ok: true as const, on: demoLanServe });
      },
    },
    develop: {
      async get(projectId) {
        return delay(mockDevelopGet(projectId));
      },
      async act(action, payload, as) {
        const r = mockDevelopAct(action, payload, as);
        // Preview only: a run of any check stands in for the scanners writing their SARIF reports (QAH-9).
        if (action === "checkRun" && r.ok) markDemoRun();
        return delay(r);
      },
    },
    coord: {
      async get(projectId) {
        return delay(mockCoordGet(projectId));
      },
      async act(action, payload) {
        return delay(mockCoordAct(action, payload));
      },
      async exportMemory() {
        // The browser demo has no folders: answer like the app does for a project without one.
        return delay({ ok: false as const, error: "Attach a folder to this project first: the export goes to its docs/project-memory.", code: "E_BAD_REQUEST" });
      },
    },
    roster: {
      get: ((slug?: string) => delay(mockRosterGet(slug))) as Bridge["roster"]["get"],
    },
    // A2A desktop entries in the browser preview: A2A is shown as off (no network here); the list is empty.
    a2a: {
      list: () => delay({ ok: true as const, enabled: false, switch: "NEXUS_A2A_CLIENT", agents: [], max: 64 }),
      agent: (a) =>
        delay(
          a.action === "remove"
            ? { ok: false as const, error: "That agent is not on the A2A allow-list.", code: "E_BAD_REQUEST" }
            : { ok: false as const, error: "Outside agents are off. Turn them on in Settings › Extra features.", code: "E_NOT_ALLOWED" },
        ),
      directory: () => delay({ ok: false as const, error: "Outside agents are off. Turn them on in Settings › Extra features.", code: "E_NOT_ALLOWED" }),
      task: () => delay({ ok: false as const, error: "Outside agents are off. Turn them on in Settings › Extra features.", code: "E_NOT_ALLOWED" }),
    },
    // NTI-88 / NTI-89 in the browser preview: sample usage; code never runs here (no shell, no sandbox).
    schedules: {
      list: () => delay(studio.schedules.list()),
      add: (r) => {
        addAudit("schedules.add", r.folder, "allowed", "Approved in dialog (demo)");
        return delay(studio.schedules.add(r));
      },
      change: (id, action) => delay(studio.schedules.change(id, action)),
      tick: () => delay(studio.schedules.tick()),
    },
    ownAgents: {
      list: () => delay(studio.ownAgents.list()),
      save: (a) => delay(studio.ownAgents.save(a)),
      remove: (slug) => delay(studio.ownAgents.remove(slug)),
    },
    usage: {
      summary: (days) =>
        delay({
          ok: true as const,
          days: days ?? 30,
          pricesFile: false,
          summary: {
            total: { sessions: 3, modelCalls: 14, promptTokens: 41200, completionTokens: 5300, seconds: 96.4, cost: 0 },
            byModel: [{ model: "qwen2.5-coder:7b", sessions: 3, modelCalls: 14, promptTokens: 41200, completionTokens: 5300, seconds: 96.4, cost: 0 }],
            byDay: [{ day: "2026-12-12", sessions: 3, modelCalls: 14, promptTokens: 41200, completionTokens: 5300, seconds: 96.4 }],
          },
        }),
    },
    code: {
      run: () => delay({ ok: false, error: "The browser preview cannot run code. Use NEXUS Desktop." }),
    },
    // NTI-78 in the browser preview: no browser agent runs here (no native dialogs, no program).
    browse: {
      start: () => delay({ ok: false as const, error: "The browser preview cannot run the browser agent. Use NEXUS Desktop.", code: "E_UNAVAILABLE" }),
      status: () => delay({ ok: true as const, run: null }),
      stop: () => delay({ ok: false as const, error: "No browser agent run is going.", code: "E_UNAVAILABLE" }),
    },
    docs: {
      async get(id, projectId) {
        return delay(mockDocsGet(id, projectId));
      },
      async act(id, projectId, action, payload) {
        return delay(mockDocsAct(id, projectId, action, payload ?? {}));
      },
    },
    sheets: {
      async calc(text, edit) {
        return delay(mockSheetsCalc(text, edit));
      },
    },
    quality: {
      async plan(id) {
        return delay(mockAuditPlan(id));
      },
      async findings(id) {
        return delay(mockAuditFindings(id));
      },
      async head(id) {
        return delay(mockAuditHead(id));
      },
      async gitignore(id) {
        return delay(mockAuditGitignore(id));
      },
    },
    // "Choose your IDE" (plan FQK-3): the browser preview shows the tile but has no dialogs and starts no programs.
    ide: {
      get: () => delay({ ok: true as const, status: demoIdeStatus() }),
      select: (id) => delay(id === "nexus-p2p-ide" ? { ok: true as const, status: demoIdeStatus() } : IDE_PREVIEW_ONLY),
      setShowOther: () => delay(IDE_PREVIEW_ONLY),
      pickPath: () => delay(IDE_PREVIEW_ONLY),
      open: () => delay(IDE_PREVIEW_ONLY),
    },
    events: {
      on(handler) {
        listeners.add(handler);
        return () => listeners.delete(handler);
      },
    },
  };
  // UI tests and screenshots: simulate a drop of a folder on the window (the shell does this from the OS event).
  if (typeof window !== "undefined") {
    (window as unknown as { __nexusMockDrop?: () => void }).__nexusMockDrop = () => {
      emit({ type: "drag", over: false });
      emit({ type: "drop", result: demoIntake("folder") });
    };
    // Preview only: pretend a new commit landed in the demo folder (Develop › Quality after-commit re-audit).
    (window as unknown as { __nexusMockCommit?: () => void }).__nexusMockCommit = advanceDemoHead;
  }
  return bridge;
}

/** Browser preview: the "Offer my shares on this network" switch (nothing listens). */
let demoLanServe = false;

const IDE_PREVIEW_ONLY = { ok: false as const, error: "This works in NEXUS Desktop, not in the browser preview.", code: "E_BAD_REQUEST" as const };

/** Browser preview: a fresh profile without an installed IDE, as claude-rust core/src/ide_choice.rs answers it. */
function demoIdeStatus(): IdeStatus {
  return {
    chosen: "nexus-p2p-ide",
    damaged: false,
    admin: false,
    othersAllowed: false,
    showOther: false,
    tiles: [{ id: "nexus-p2p-ide", chosen: true, canChoose: false, state: "notFound", reason: null, path: "/usr/bin/p2p-ide", picked: false, canOpen: false }],
  };
}

/** A 21x21 demo matrix with the three QR finder squares, for the browser preview only (not scannable). */
function demoQrRows(): string[] {
  const n = 21;
  const finder = (x: number, y: number) => {
    for (const [ox, oy] of [[0, 0], [n - 7, 0], [0, n - 7]] as const) {
      const dx = x - ox;
      const dy = y - oy;
      if (dx >= 0 && dx < 7 && dy >= 0 && dy < 7) return dx === 0 || dx === 6 || dy === 0 || dy === 6 || (dx > 1 && dx < 5 && dy > 1 && dy < 5);
    }
    return (x * 7 + y * 3) % 5 === 0;
  };
  return Array.from({ length: n }, (_, y) => Array.from({ length: n }, (_, x) => (finder(x, y) ? "1" : "0")).join(""));
}
