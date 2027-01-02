/**
 * File: claude-ui/src/shared/endpoints.ts
 * Purpose: Maps each allow-listed proxy/runtime action name onto an HTTP method and a path on the loopback
 *          service. Used by claude-electron's main process (bundled with esbuild); claude-rust keeps the same
 *          table in `core/src/endpoints.rs` and a parity test checks both stay in sync.
 * Inputs: an action name and an optional JSON body from the renderer (untrusted).
 * Outputs: `{ method, path, body }` ready for the privileged HTTP client.
 * Security:
 *  - Only names in the table resolve; anything else throws (CWE-749, deny by default).
 *  - Query values and path segments are encoded with encodeURIComponent and length-capped, so a renderer cannot
 *    inject extra path segments or query keys (CWE-74, CWE-22).
 *  - The base URL is never taken from the renderer; it comes from the shell's own config (CWE-918).
 * Dependencies: none (pure TypeScript, runs in Node and the browser).
 */

import type { ProxyAction, RuntimeAction } from "../bridge/types";

export interface EndpointCall {
  method: "GET" | "POST" | "DELETE";
  path: string;
  body?: unknown;
}

/** Longest string accepted for a query value or path segment. */
const MAX_PARAM = 512;

/** Returns `value` as a bounded string, or the fallback for missing/non-scalar values. */
function param(value: unknown, fallback: string): string {
  if (typeof value !== "string" && typeof value !== "number") return fallback;
  const text = String(value).trim();
  // SECURITY: length cap stops oversized query strings from reaching the service (CWE-400).
  return text.length === 0 ? fallback : text.slice(0, MAX_PARAM);
}

/** Bounded positive integer used for limits/top-k. */
function intParam(value: unknown, fallback: number, max: number): number {
  const n = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(Math.max(1, Math.trunc(n)), max);
}

function obj(body: unknown): Record<string, unknown> {
  return body !== null && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : {};
}

const enc = encodeURIComponent;

/** The key of a training row's source: a lineage hash or a peer's public key, as the runtime stores them. */
const SOURCE_KEY = /^[A-Za-z0-9._:+/=-]{1,256}$/;

/** Media safety rule ids (`ms-` and lower-case words), as the runtime declares them. */
const MEDIA_RULE_ID = /^ms-[a-z0-9-]{1,60}$/;

/**
 * Body of `mediaSafeguardsToggle`: exactly `{ rule_id, enabled }`.
 * SECURITY: the id must look like a media rule id and `enabled` must be a real boolean, so a renderer cannot send
 * extra keys or a truthy string (CWE-20, CWE-915); the runtime still refuses unknown and locked rules.
 */
function mediaToggleBody(body: unknown): { rule_id: string; enabled: boolean } {
  const b = obj(body);
  if (typeof b.rule_id !== "string" || !MEDIA_RULE_ID.test(b.rule_id)) throw new Error("Invalid rule_id");
  if (typeof b.enabled !== "boolean") throw new Error("Invalid enabled");
  return { rule_id: b.rule_id, enabled: b.enabled };
}

/** 1..32 telemetry topic names (`[a-z0-9_.:-]{1,64}`) joined by commas: the runtime's own filter rule. */
const TELEMETRY_TOPICS = /^[a-z0-9_.:-]{1,64}(,[a-z0-9_.:-]{1,64}){0,31}$/;

/**
 * Path of a telemetry `/recent` page (runtime `telemetryRecent` and proxy `dbTelemetryRecent`).
 * @param base fixed route path (never window input).
 * @param b window body: `topics` 1..32 names `[a-z0-9_.:-]{1,64}` joined by commas, or absent / null / "" for all;
 *          `after` a whole number 0..2^53-1 (anything else reads as 0).
 * @throws Error("Invalid topics") for any other `topics`.
 * SECURITY: the allow-list leaves only a-z 0-9 _ . : - and commas, all legal in a query value (RFC 3986), so no
 * encoding is needed and both shells build the same path (CWE-20, CWE-74).
 */
function telemetryRecentPath(base: string, b: unknown): string {
  const o = obj(b);
  let topics = "";
  if (o.topics !== undefined && o.topics !== null && o.topics !== "") {
    if (typeof o.topics !== "string" || !TELEMETRY_TOPICS.test(o.topics)) throw new Error("Invalid topics");
    topics = `topics=${o.topics}&`;
  }
  const a = o.after;
  const after = typeof a === "number" && Number.isSafeInteger(a) && a >= 0 ? a : 0;
  return `${base}?${topics}after=${after}`;
}

/** A runtime job id (`job_` + 24..48 lowercase hex digits: a nanosecond clock and an order counter, nexus-runtime jobs.rs). */
function jobId(b: unknown): string {
  const id = param(obj(b).job_id, "");
  // SECURITY: a job id is one path segment of the runtime's own shape; anything else is refused (CWE-22).
  if (!/^job_[0-9a-f]{24,48}$/.test(id)) throw new Error("Invalid job_id");
  return id;
}

function taskId(b: unknown): string {
  const id = param(obj(b).task_id, "");
  // SECURITY: a task id is one path segment of the runtime's own shape; anything else is refused (CWE-22).
  if (!/^task_[0-9a-f]{24}$/.test(id)) throw new Error("Invalid task_id");
  return id;
}

function outputId(b: unknown): string {
  const id = param(obj(b).id, "");
  // SECURITY: an output id is one path segment of the runtime's own shape; anything else is refused (CWE-22).
  if (!/^out_[0-9a-f]{16}$/.test(id)) throw new Error("Invalid output id");
  return id;
}

/** The path that reads a media turn, or one of its jobs (LTX-E14, LTX-D1). */
function mediaTurnPath(b: unknown): string {
  const o = obj(b);
  // SECURITY: the runtime's own id shape, so nothing here can add another query field (CWE-20, CWE-74).
  if (typeof o.turn !== "string" || !/^[A-Za-z0-9._-]{1,64}$/.test(o.turn)) throw new Error("Invalid turn");
  const n = o.number;
  if (n === undefined) return `/v1/nexus/jobs/media-turn?turn=${o.turn}`;
  if (typeof n !== "number" || !Number.isInteger(n) || n < 1 || n > 64) throw new Error("Invalid number");
  return `/v1/nexus/jobs/media-turn?turn=${o.turn}&number=${n}`;
}

/** The path of one stored output (LTX-D2). */
function outputPath(b: unknown): string {
  const id = obj(b).output;
  // SECURITY: exactly the runtime's id shape, so the path can't leave the route (CWE-22).
  if (typeof id !== "string" || !/^out_[0-9a-f]{16}$/.test(id)) throw new Error("Invalid output");
  return `/v1/nexus/production/outputs/${id}`;
}

function wfJobId(b: unknown): string {
  const id = param(obj(b).job_id, "");
  // SECURITY: workflow-v1 job id must be one safe path segment without dots or slashes (CWE-22).
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(id)) throw new Error("Invalid job_id");
  return id;
}

/** Copies only the allow-listed keys of `o` (prototype keys can never be listed, so they never pass; CWE-1321). */
function pick(o: Record<string, unknown>, keys: readonly string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of keys) if (Object.hasOwn(o, k)) out[k] = o[k];
  return out;
}

/** Route of the LoRA jobs for other machines (LTS-8). */
const LORA_ORDERS_PATH = "/v1/nexus/training/orders";

/** Fields of a governor "what if" sample that cannot change stored settings (see `governorEvaluate`). */
export const GOVERNOR_SAMPLE_KEYS = ["observed_cpu_pct", "observed_gpu_pct", "observed_ram_mb", "prompt", "turn_nonce", "connected_peer_count"] as const;

/**
 * Generation changes the desktop window may ask for (NT-09). `add` (which takes a path or job id) stays with the
 * `.nxu` tools and the CLI; `chain` is read-only, so the window works it out from `generationsGet` instead of asking
 * through a confirmed action.
 */
const GENERATION_ACTIONS: readonly string[] = ["enable", "disable", "delete"];

type Builder = (body: unknown) => EndpointCall;

export const PROXY_ENDPOINTS: Record<ProxyAction, Builder> = {
  health: () => ({ method: "GET", path: "/health" }),
  stateSummary: () => ({ method: "GET", path: "/nexus/state/summary" }),
  stateDetails: () => ({ method: "GET", path: "/nexus/state/details" }),
  statePrune: (b) => ({ method: "POST", path: "/nexus/state/prune", body: obj(b) }),
  memoriesList: (b) => {
    const o = obj(b);
    const q = new URLSearchParams();
    if (o.session_id !== undefined) q.set("session_id", param(o.session_id, ""));
    q.set("limit", String(intParam(o.limit, 50, 500)));
    return { method: "GET", path: `/nexus/memories?${q.toString()}` };
  },
  memoriesUpsert: (b) => ({ method: "POST", path: "/nexus/memories", body: obj(b) }),
  memoriesDelete: (b) => ({ method: "POST", path: "/nexus/memories/delete", body: obj(b) }),
  failuresList: (b) => {
    const o = obj(b);
    return {
      method: "GET",
      path: o.session_id !== undefined ? `/nexus/failures?session_id=${enc(param(o.session_id, ""))}` : "/nexus/failures",
    };
  },
  failuresClear: (b) => ({ method: "POST", path: "/nexus/failures/clear", body: obj(b) }),
  toolsList: () => ({ method: "GET", path: "/nexus/tools" }),
  toolsRoute: (b) => {
    const o = obj(b);
    return {
      method: "GET",
      path: `/nexus/tools/route?q=${enc(param(o.q, ""))}&top_k=${intParam(o.top_k, 5, 50)}`,
    };
  },
  toolsExecute: (b) => ({ method: "POST", path: "/nexus/tools/execute", body: obj(b) }),
  workflowsExecute: (b) => ({ method: "POST", path: "/nexus/workflows/execute", body: obj(b) }),
  artifactsList: (b) => ({ method: "GET", path: `/nexus/artifacts?limit=${intParam(obj(b).limit, 50, 500)}` }),
  airlockQuery: (b) => ({ method: "POST", path: "/nexus/airlock/query", body: obj(b) }),
  airlockIngest: (b) => ({ method: "POST", path: "/nexus/airlock/ingest", body: obj(b) }),
  graphGet: (b) => ({
    method: "GET",
    path: `/nexus/graph?session_id=${enc(param(obj(b).session_id, "default-session"))}`,
  }),
  packerPreview: (b) => ({ method: "POST", path: "/nexus/packer/preview", body: obj(b) }),
  decepticonStart: (b) => ({ method: "POST", path: "/v1/nexus/decepticon/session/start", body: obj(b) }),
  decepticonApprove: (b) => ({ method: "POST", path: "/v1/nexus/decepticon/session/approve", body: obj(b) }),
  decepticonReport: (b) => {
    const raw = param(obj(b).session_id, "invalid-session");
    const safeId = /^[A-Za-z0-9_-]{1,128}$/.test(raw) ? raw : "invalid-session";
    return { method: "GET", path: `/v1/nexus/decepticon/session/${safeId}/report` };
  },
  tags: () => ({ method: "GET", path: "/api/tags" }),
  ps: () => ({ method: "GET", path: "/api/ps" }),
  show: (b) => ({ method: "POST", path: "/api/show", body: obj(b) }),
  // LC-43: load only. SECURITY: just the model name is forwarded, as a bounded string (CWE-20, CWE-915).
  modelWarm: (b) => ({ method: "POST", path: "/api/generate", body: { model: param(obj(b).model, "") } }),
  openaiModels: () => ({ method: "GET", path: "/v1/models" }),
  embed: (b) => ({ method: "POST", path: "/api/embed", body: obj(b) }),
  configGet: () => ({ method: "GET", path: "/nexus/config" }),
  configSet: (b) => ({ method: "POST", path: "/nexus/config", body: obj(b) }),
  configReset: (b) => ({ method: "POST", path: "/nexus/config/reset", body: obj(b) }),
  metricsTokens: (b) => {
    const o = obj(b);
    return {
      method: "GET",
      path: o.session_id !== undefined ? `/nexus/metrics/tokens?session_id=${enc(param(o.session_id, ""))}` : "/nexus/metrics/tokens",
    };
  },
  sessionRootGet: (b) => ({ method: "GET", path: `/nexus/sessions/fs-root?session_id=${enc(param(obj(b).session_id, "default-session"))}` }),
  // SECURITY: only the two documented keys are forwarded (CWE-915); the proxy checks the folder itself.
  sessionRootSet: (b) => ({ method: "POST", path: "/nexus/sessions/fs-root", body: pick(obj(b), ["session_id", "root"]) }),
  p2pProfile: () => ({ method: "GET", path: "/nexus/p2p/profile" }),
  // 9router port: fixed paths under /r9; the router validates the config body itself (allow-list, sizes, URLs).
  r9Status: () => ({ method: "GET", path: "/r9/api/status" }),
  r9ConfigGet: () => ({ method: "GET", path: "/r9/api/config" }),
  r9ConfigSet: (b) => ({ method: "POST", path: "/r9/api/config", body: obj(b) }),
  r9Providers: () => ({ method: "GET", path: "/r9/api/providers" }),
  r9Models: () => ({ method: "GET", path: "/r9/v1/models" }),
  // SECURITY: only model, messages and max_tokens are forwarded and streaming is forced off (CWE-915).
  r9Test: (b) => ({ method: "POST", path: "/r9/v1/chat/completions", body: { ...pick(obj(b), ["model", "messages", "max_tokens"]), stream: false } }),
  r9Discover: () => ({ method: "GET", path: "/r9/api/discover" }),
  r9ProviderModels: (b) => ({ method: "GET", path: `/r9/api/models?provider=${enc(param(obj(b).provider, "ollama-local"))}` }),
  r9PoolGet: () => ({ method: "GET", path: "/r9/api/pool" }),
  r9PoolPlan: (b) => ({ method: "POST", path: "/r9/api/pool/plan", body: pick(obj(b), ["target", "num_ctx", "models", "vram_gb", "use_cache"]) }),
  r9PoolApply: (b) => ({ method: "POST", path: "/r9/api/pool/apply", body: pick(obj(b), ["members", "combo", "vram_gb"]) }),
  r9PoolRelease: () => ({ method: "POST", path: "/r9/api/pool/release", body: {} }),
  r9BenchGet: () => ({ method: "GET", path: "/r9/api/bench" }),
  r9BenchStart: (b) => ({ method: "POST", path: "/r9/api/bench/start", body: pick(obj(b), ["models", "target", "num_ctx", "orchestration", "task_timeout_s", "confirm_gpu", "vram_gb", "use_cache", "network_models"]) }),
  r9BenchStop: () => ({ method: "POST", path: "/r9/api/bench/stop", body: {} }),
  // SQLite-NX database telemetry (CAP-1286..1293): the same page and the same checks as the runtime's telemetryRecent,
  // read from nexus-proxy's /v1/nexus/db/telemetry/recent (management read; NEXUS_SQLITE_NX=1 on the proxy).
  // SECURITY: same allow-list for `topics` and whole-number rule for `after` (CWE-20, CWE-74); no body (CWE-915).
  dbTelemetryRecent: (b) => ({ method: "GET", path: telemetryRecentPath("/v1/nexus/db/telemetry/recent", b) }),
  // ARTEX agent-security panel (ARX-10): fixed paths under /v1/nexus/artex, only live when NEXUS_ARTEX=1 on the
  // proxy (else the proxy answers 404 artex_off). The proxy adds the loopback management gate and never returns the
  // ARTEX token. SECURITY: only the three documented keys are forwarded on create (CWE-915); no window input reaches
  // the path, so no traversal or host retarget is possible (CWE-22, CWE-918).
  artexStatus: () => ({ method: "GET", path: "/v1/nexus/artex/status" }),
  artexHealth: () => ({ method: "POST", path: "/v1/nexus/artex/health", body: {} }),
  artexCreateEngagement: (b) => ({ method: "POST", path: "/v1/nexus/artex/engagements", body: pick(obj(b), ["name", "goal", "scope_targets"]) }),
  artexFindings: () => ({ method: "GET", path: "/v1/nexus/artex/findings" }),
  // ALR-2 external engine registry & WFR-4..9 workflow-v1 job records. The fields of the three changing calls are the
  // ones that the proxy's request types accept (see registry/examples/workflow-v1/desktop-calls.example.json).
  registeredEnginesList: () => ({ method: "GET", path: "/v1/nexus/engines" }),
  workflowV1Submit: (b) => ({ method: "POST", path: "/v1/nexus/workflows", body: obj(b) }),
  workflowV1Status: (b) => {
    const o = obj(b);
    return { method: "GET", path: `/v1/nexus/workflows/${wfJobId(o)}?tenant_id=${enc(param(o.tenant_id, ""))}` };
  },
  workflowV1Events: (b) => {
    const o = obj(b);
    const a = o.after_sequence;
    const after = typeof a === "number" && Number.isSafeInteger(a) && a >= 0 ? a : 0;
    return {
      method: "GET",
      path: `/v1/nexus/workflows/${wfJobId(o)}/events?tenant_id=${enc(param(o.tenant_id, ""))}&after_sequence=${after}&limit=${intParam(o.limit, 50, 500)}`,
    };
  },
  workflowV1Cancel: (b) => {
    const o = obj(b);
    return { method: "POST", path: `/v1/nexus/workflows/${wfJobId(o)}/cancel`, body: pick(o, ["tenant_id", "event_id"]) };
  },
  workflowV1Approve: (b) => {
    const o = obj(b);
    return {
      method: "POST",
      path: `/v1/nexus/workflows/${wfJobId(o)}/approvals`,
      body: pick(o, ["tenant_id", "approval_id", "operation", "args_digest_hex", "target", "ttl_ms", "event_id"]),
    };
  },
  workflowV1Verify: (b) => {
    const o = obj(b);
    return {
      method: "POST",
      path: `/v1/nexus/workflows/${wfJobId(o)}/verify`,
      body: pick(o, ["tenant_id", "verification_id", "task_id", "outcome", "summary", "evidence_sha256", "event_id"]),
    };
  },
};

/** catdb operations the window may run (the same list as CATDB_OPS in claude-rust core/src/endpoints.rs). */
export const CATDB_OPS: readonly string[] = [
  "create", "stats", "categories", "add_category", "teach", "forget", "passages", "classify", "context",
  "research_lookup", "research_remember", "bind",
  // NTI-107: the notebook view (answers from picked sources only; a citation opens its passage by id).
  "notebook_ask", "notebook_overview", "notebook_passage",
];
const CATDB_KEYS = [
  "op", "db", "category", "text", "source", "passage_id", "prompt", "beam", "k", "max_chars", "limit", "offset", "url",
  "title", "ttl_days", "model",
  // NTI-75: `teach` with a small document (base64) + its file name + passage size; the runtime converts it in its
  // isolated helper. Larger files go through the catdb.teachFile bridge method (own 3.5 MiB cap).
  "document", "name", "chunk_chars",
  // NTI-107: notebook source picks (document names as taught, category paths); the runtime caps them at 32.
  "documents", "categories",
];

/** Site-learning operations the window may run (same list as SITES_OPS in claude-rust core/src/endpoints.rs).
 *  `tick`, `export` and `import` stay CLI/API only (bundles are large; import trusts a publisher). */
export const SITES_OPS: readonly string[] = [
  "learn", "pages", "set_refresh", "pause", "resume", "forget", "changes", "suggest", "key", "stats",
];
const SITES_KEYS = ["op", "learn", "site_id", "limit", "refresh_days", "auto_refresh", "forget_passages", "generation", "text"];
/** Window-safe site-learning settings (the runtime's WindowSettings; never the network-trust keys, CWE-915). */
const SITES_SETTINGS_KEYS = [
  "enabled", "refresh_days", "auto_refresh", "max_pages_per_site", "max_depth", "min_host_delay_ms", "pages_per_tick",
  "max_pages_per_hour", "use_sitemaps", "pages_per_user_per_day",
];
// NTI-11 follow-up: `render_javascript` asks for the headless render of one site. The runtime refuses it unless the
// operator turned `render_javascript` on in sitelearn.json (not a window setting) and the render helper is installed.
const SITES_LEARN_KEYS = [
  "url", "requested_by", "catdb", "category", "whole_host", "max_pages", "max_depth", "refresh_days", "auto_refresh",
  "render_javascript",
];

/**
 * NXDB-52: operations of `nxdbOp` (`POST /v1/nexus/nxdb/op`, the runtime's OP_READ + OP_WRITE). Writes run in the
 * runtime's store-writer jail (Landlock, changes only beneath the store folder); reads in the read-only jail.
 */
export const NXDB_OPS: readonly string[] = ["stats", "passages", "research_lookup", "teach", "forget", "research_remember", "import"];
/** Keys of an `nxdbOp` body (nexus-database `nxdb store op` request fields plus the registered store name). */
const NXDB_OP_KEYS = ["store", "op", "topic", "text", "source", "id", "url", "title", "ttl_days", "name", "markdown", "chunk_chars", "limit", "offset"];

/** Keys of the runtime's NXDB config patch (crates/nexus-runtime/src/nxdb_routes.rs `ConfigPatch`). */
const NXDB_CONFIG_KEYS = ["enabled", "auto_bound", "budget_tokens", "stores"];
/** Keys of one registered NXDB store (`NxdbStore`). */
const NXDB_STORE_KEYS = ["name", "path", "model"];
/** Most stores the runtime keeps (`MAX_STORES`). */
const NXDB_MAX_STORES = 64;

/**
 * Body of `nxdbConfigSet`: the documented patch keys only; `stores`, when sent, must be a list of at most 64 objects,
 * each cut down to `name`, `path` and `model` (the same rule as nxdb_config_body in claude-rust core/src/endpoints.rs).
 * @throws Error("Invalid stores") for any other `stores`.
 * SECURITY: mass assignment is refused at both ends (CWE-915: here and the runtime's deny_unknown_fields); names,
 * paths, models and the budget are validated again by the runtime (CWE-20, CWE-22); the action is sensitive.
 */
function nxdbConfigBody(b: unknown): Record<string, unknown> {
  const body = pick(obj(b), NXDB_CONFIG_KEYS);
  if (body.stores !== undefined) {
    const list = body.stores;
    if (!Array.isArray(list) || list.length > NXDB_MAX_STORES || !list.every((e) => e !== null && typeof e === "object" && !Array.isArray(e))) {
      throw new Error("Invalid stores");
    }
    body.stores = list.map((e) => pick(e as Record<string, unknown>, NXDB_STORE_KEYS));
  }
  return body;
}

export const RUNTIME_ENDPOINTS: Record<RuntimeAction, Builder> = {
  health: () => ({ method: "GET", path: "/health" }),
  models: () => ({ method: "GET", path: "/v1/models" }),
  safeguardsGet: () => ({ method: "GET", path: "/v1/nexus/safeguards" }),
  safeguardsToggle: (b) => ({ method: "POST", path: "/v1/nexus/safeguards/toggle", body: obj(b) }),
  safeguardsProfile: (b) => ({ method: "POST", path: "/v1/nexus/safeguards/profile", body: obj(b) }),
  mediaSafeguardsGet: () => ({ method: "GET", path: "/v1/nexus/media/safeguards" }),
  mediaSafeguardsToggle: (b) => ({ method: "POST", path: "/v1/nexus/media/safeguards/toggle", body: mediaToggleBody(b) }),
  governorGet: () => ({ method: "GET", path: "/v1/nexus/governor/config" }),
  governorSet: (b) => ({ method: "POST", path: "/v1/nexus/governor/config", body: obj(b) }),
  // SECURITY: the runtime's evaluate route also accepts `config` (replaces the governor config), and
  // `model_growth_delta_b` / `active_context_tokens` (permanently grow the stored model size and context). Any of
  // those would let a non-sensitive "what if" call change settings without the native approval `governorSet`
  // needs, so only the sample fields are forwarded (allow-list against mass assignment, deny by default; CWE-915,
  // ASVS 4.0.3 V5.1.2, OWASP API3:2023).
  governorEvaluate: (b) => ({ method: "POST", path: "/v1/nexus/governor/evaluate", body: pick(obj(b), GOVERNOR_SAMPLE_KEYS) }),
  quorumsList: () => ({ method: "GET", path: "/v1/nexus/quorums" }),
  quorumsEvaluate: (b) => ({ method: "POST", path: "/v1/nexus/quorums/evaluate", body: obj(b) }),
  sweepPeersList: () => ({ method: "GET", path: "/v1/nexus/distributed/sweep/peers" }),
  sweepPeersAdd: (b) => ({ method: "POST", path: "/v1/nexus/distributed/sweep/peers", body: obj(b) }),
  sweepPeersRemove: (b) => {
    const id = param(obj(b).peer_id, "");
    // SECURITY: a peer id is a single path segment; the pattern is the runtime's own rule (`P2pSweepPeer::validate`),
    // and separators are rejected instead of encoded (CWE-22).
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(id)) throw new Error("Invalid peer_id");
    return { method: "DELETE", path: `/v1/nexus/distributed/sweep/peers/${enc(id)}` };
  },
  sweepPlan: (b) => ({ method: "POST", path: "/v1/nexus/distributed/sweep/plan", body: obj(b) }),
  formatVerify: (b) => ({ method: "POST", path: "/v1/nexus/format/verify", body: obj(b) }),
  // SECURITY: the dry run can never apply; applying is a separate, sensitive action that the shell confirms
  // (`apply` is forced here rather than trusted from the renderer).
  tuneForDevice: (b) => ({ method: "POST", path: "/v1/nexus/tune-for-device", body: { ...obj(b), apply: false } }),
  tuneForDeviceApply: (b) => ({ method: "POST", path: "/v1/nexus/tune-for-device", body: { ...obj(b), apply: true } }),
  stateCommits: () => ({ method: "GET", path: "/v1/nexus/state/commits" }),
  runtimeConfigGet: () => ({ method: "GET", path: "/v1/nexus/runtime/config" }),
  modelExplain: (b) => ({
    method: "GET",
    path: `/nexus/models/explain?path=${enc(param(obj(b).path, "model.nxm"))}`,
  }),
  modelFit: (b) => ({
    method: "GET",
    path: `/nexus/models/fit?path=${enc(param(obj(b).path, "model.nxm"))}`,
  }),
  modelStores: () => ({ method: "GET", path: "/nexus/models/stores" }),
  modelLabelSet: (b) => ({ method: "POST", path: "/nexus/models/label", body: obj(b) }),
  taxonomyGet: () => ({ method: "GET", path: "/v1/nexus/taxonomy" }),
  // UNX-API-13 (desktop half): the neutral generation-parameter schema the settings form is built from. Read only.
  generationSchemaGet: () => ({ method: "GET", path: "/nexus/generation/schema" }),
  offlineGet: () => ({ method: "GET", path: "/v1/nexus/offline" }),
  offlineSet: (b) => ({
    method: "POST",
    path: "/v1/nexus/offline",
    body: pick(obj(b), ["offline_mode", "allow_lan_p2p"]),
  }),
  backendsGet: () => ({ method: "GET", path: "/v1/nexus/backends" }),
  compositeCreate: (b) => ({ method: "POST", path: "/v1/nexus/composites/create", body: obj(b) }),
  compositeVerify: (b) => ({ method: "POST", path: "/v1/nexus/composites/verify", body: obj(b) }),
  productionRecordsList: () => ({ method: "GET", path: "/v1/nexus/production/records" }),
  productionRecordCreate: (b) => ({ method: "POST", path: "/v1/nexus/production/records", body: obj(b) }),
  p2pFlowValidate: (b) => ({ method: "POST", path: "/v1/nexus/p2p/flows/validate", body: obj(b) }),
  p2pFlowTraces: () => ({ method: "GET", path: "/v1/nexus/p2p/flows/traces" }),
  // SECURITY: the Cogentic route takes free-form agent payloads by design, so the body is
  // forwarded whole but still bounded by the runtime's own caps (the kernel validates lengths,
  // counts and ids; nothing here is confirmed as sensitive because the loop makes no model calls
  // and writes no files).
  cogenticAct: (b) => ({ method: "POST", path: "/v1/nexus/cogentic", body: obj(b) }),
  safeguardsEvaluate: (b) => ({ method: "POST", path: "/v1/nexus/safeguards/evaluate", body: obj(b) }),
  // SECURITY: the preview can never mutate stored runtime tuning; applying goes through autoConfigureApply.
  autoConfigure: (b) => ({ method: "POST", path: "/v1/nexus/auto-configure", body: { ...obj(b), apply: false } }),
  autoConfigureApply: (b) => ({ method: "POST", path: "/v1/nexus/auto-configure", body: { ...obj(b), apply: true } }),
  // RTM-16 desktop Auto switch: reasoned settings from measured machine facts + three knobs (0..1).
  // SECURITY: preview never mutates; apply touches only named runtime-config fields (CWE-20, CWE-915, NIST AC-3).
  autoPlan: (b) => ({ method: "POST", path: "/v1/nexus/auto-plan", body: { ...obj(b), apply: false } }),
  autoPlanApply: (b) => ({ method: "POST", path: "/v1/nexus/auto-plan", body: { ...obj(b), apply: true } }),
  modelsConvert: (b) => ({ method: "POST", path: "/v1/nexus/jobs/convert", body: obj(b) }),
  // SECURITY: the runtime validates every model path (absolute, no "..", no symlink, allowed suffix) and digests
  // each input; the shell confirms the job natively before it is sent (sensitive action, NIST AC-3 / AU-2).
  modelsFuse: (b) => ({ method: "POST", path: "/v1/nexus/jobs/fuse", body: obj(b) }),
  jobGet: (b) => ({ method: "GET", path: `/v1/nexus/jobs/${enc(jobId(b))}` }),
  jobResult: (b) => ({ method: "GET", path: `/v1/nexus/jobs/${enc(jobId(b))}/result` }),
  sweepsStart: (b) => ({ method: "POST", path: "/v1/nexus/sweeps/start", body: obj(b) }),
  sweepsStep: (b) => ({ method: "POST", path: "/v1/nexus/sweeps/step", body: obj(b) }),
  quorumsSave: (b) => ({ method: "POST", path: "/v1/nexus/quorums", body: obj(b) }),
  quorumsDelete: (b) => {
    const id = param(obj(b).quorum_id, "");
    // SECURITY: a quorum id is a single path segment; separators are refused instead of encoded (CWE-22).
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(id)) throw new Error("Invalid quorum_id");
    return { method: "DELETE", path: `/v1/nexus/quorums/${enc(id)}` };
  },
  stateDiff: (b) => ({ method: "POST", path: "/v1/nexus/state/diff", body: obj(b) }),
  stateFork: (b) => ({ method: "POST", path: "/v1/nexus/state/fork", body: obj(b) }),
  apiSurface: () => ({ method: "GET", path: "/v1/nexus/api/surface" }),
  // Growth limits (owner 2026-11-30): the most a growing model may reach (parameters, disk space, free space kept).
  growthLimitsGet: () => ({ method: "GET", path: "/v1/nexus/growth/limits" }),
  // SECURITY: only the policy keys are forwarded (CWE-20); the runtime refuses unknown keys too.
  growthLimitsSet: (b) => ({
    method: "POST",
    path: "/v1/nexus/growth/limits",
    body: pick(obj(b), ["max_parameters", "max_storage_bytes", "min_free_disk_bytes", "reset"]),
  }),
  // Sweep modes (owner 2026-11-30). SECURITY: only the documented keys are forwarded (CWE-20, CWE-915); the
  // runtime refuses unknown keys and bounds slices, cycles and tokens too.
  sweepRun: (b) => ({
    method: "POST",
    path: "/v1/nexus/sweep/run",
    // SWP-15/16: `source` (ingested document, dataset, approved folder); opt-in `extras` (sweep_plus.rs).
    body: pick(obj(b), ["model", "question", "slices", "text", "source", "slice_chars", "options", "extras", "state"]),
  }),
  retrievalSettingsGet: () => ({ method: "GET", path: "/v1/nexus/retrieval/settings" }),
  // SECURITY: machine-wide policy change: a SENSITIVE_RUNTIME_ACTION (native confirmation + audit).
  retrievalSettingsSet: (b) => ({
    method: "POST",
    path: "/v1/nexus/retrieval/settings",
    body: pick(obj(b), ["profile", "allow_model_defaults"]),
  }),
  retrievalResolve: (b) => ({ method: "POST", path: "/v1/nexus/retrieval/resolve", body: pick(obj(b), ["model", "options"]) }),
  // SWP-C6: writes a NEW model file carrying retrieval defaults. SECURITY: SENSITIVE_RUNTIME_ACTION (native
  // confirmation + audit), documented keys only (CWE-20, CWE-915); the runtime never overwrites a file.
  retrievalModelDefaultsSet: (b) => ({
    method: "POST",
    path: "/v1/nexus/retrieval/model-defaults",
    body: pick(obj(b), ["model", "retrieval", "out"]),
  }),
  // Direct model loading (NFL-1, owner 2026-11-30): run GGUF / safetensors / Ollama / LM Studio models without
  // converting. SECURITY: changing it is a SENSITIVE_RUNTIME_ACTION (native confirmation + audit); only the documented
  // keys are forwarded (CWE-20, CWE-915) and the runtime refuses unknown keys.
  directLoadGet: () => ({ method: "GET", path: "/v1/nexus/direct-load" }),
  directLoadSet: (b) => ({
    method: "POST",
    path: "/v1/nexus/direct-load",
    body: pick(obj(b), ["enabled", "transcode", "max_transcoded_mb", "ollama", "lmstudio", "verify_ollama_digest", "identity", "extra_dirs"]),
  }),
  directLoadModels: () => ({ method: "GET", path: "/v1/nexus/direct-load/models" }),
  // Desktop parity (owner 2026-11-30). SECURITY: only the documented keys are forwarded (CWE-20, CWE-915); the
  // runtime validates every path (absolute, no "..", no link, allowed suffix), digests inputs and needs `confirmed`.
  loraTrain: (b) => ({ method: "POST", path: "/v1/nexus/jobs/lora-train", body: pick(obj(b), ["model", "data", "eval", "output_name", "rank", "alpha", "lr", "steps", "batch", "roles", "seed", "sweep", "max_resident_mb", "export_dtype", "lifetime_hours", "dp_noise", "dp_clip", "dp_delta", "dp_max_epsilon", "confirmed"]) }),
  adaptersList: () => ({ method: "GET", path: "/v1/nexus/adapters" }),
  // SECURITY: the runtime verifies the `.nxu` against the exact base before it can change any answer (CWE-345).
  adapterSet: (b) => ({ method: "POST", path: "/v1/nexus/adapters", body: pick(obj(b), ["model", "job_id", "path"]) }),
  // UIX-23: add-ons a chat can choose. The runtime verifies each one against the model first (CWE-345).
  adapterLibrary: () => ({ method: "GET", path: "/v1/nexus/adapters/library" }),
  adapterLibraryAdd: (b) => ({ method: "POST", path: "/v1/nexus/adapters/library", body: pick(obj(b), ["model", "job_id", "path"]) }),
  adapterLibraryRemove: (b) => ({ method: "POST", path: "/v1/nexus/adapters/library/remove", body: pick(obj(b), ["model", "update_id"]) }),
  updateInspect: (b) => ({ method: "POST", path: "/v1/nexus/updates/inspect", body: pick(obj(b), ["job_id", "path"]) }),
  // Model growth (owner 2026-11-30). SECURITY: the runtime checks every path (absolute, no "..", no link, GGUF
  // only), digests the plan's models, needs `confirmed` and applies the growth limits (CWE-22, CWE-400).
  growScan: (b) => ({ method: "POST", path: "/v1/nexus/grow/scan", body: pick(obj(b), ["paths", "target_b", "ollama", "lmstudio"]) }),
  growStart: (b) => ({ method: "POST", path: "/v1/nexus/jobs/grow", body: pick(obj(b), ["plan", "output_name", "max_output_gib", "publish", "confirmed"]) }),
  // Passive training: read the policy and runs; turn a LISTED model on or off (adding one stays a local command).
  passiveGet: () => ({ method: "GET", path: "/v1/nexus/training/passive" }),
  passiveSet: (b) => ({ method: "POST", path: "/v1/nexus/training/passive", body: pick(obj(b), ["id", "enabled"]) }),
  passiveRuns: () => ({ method: "GET", path: "/v1/nexus/training/runs" }),
  // `.nxu` tools (owner 2026-11-30). SECURITY: only the documented keys are forwarded (CWE-915); the runtime checks
  // every path, digests inputs and needs `confirmed` for the job.
  updateVerify: (b) => ({ method: "POST", path: "/v1/nexus/updates/verify", body: pick(obj(b), ["model", "job_id", "path", "max_rel_norm"]) }),
  aggregateStart: (b) => ({
    method: "POST",
    path: "/v1/nexus/jobs/aggregate",
    body: pick(obj(b), ["model", "updates", "inbox", "reference", "method", "trim", "krum_f", "rank", "min_updates", "max_rel_norm", "output_name", "confirmed"]),
  }),
  // Neuro-Synaptic settings (NNS-13): read every loaded model's activation gate, expert mass and `.nxn` profile; change
  // one model's gate or expert mass. SECURITY: changing them is a SENSITIVE_RUNTIME_ACTION (native confirmation +
  // audit); only the documented keys are forwarded (CWE-20, CWE-915) and the runtime checks every value again.
  neuroGet: () => ({ method: "GET", path: "/v1/nexus/neuro" }),
  neuroSet: (b) => ({ method: "POST", path: "/v1/nexus/neuro/set", body: pick(obj(b), ["model", "gate", "expert_mass"]) }),
  // DIAG-5: the local diagnostics log (DIAG-1/DIAG-4). No body is ever forwarded (CWE-915).
  diagnosticsGet: () => ({ method: "GET", path: "/v1/nexus/diagnostics" }),
  diagnosticsExport: () => ({ method: "POST", path: "/v1/nexus/diagnostics/export", body: {} }),
  diagnosticsDelete: () => ({ method: "POST", path: "/v1/nexus/diagnostics/delete", body: {} }),
  // DRV-11: drive-health card on Runtime › Safeguards (management read, no body).
  storageReports: () => ({ method: "GET", path: "/v1/nexus/storage/reports" }),
  // Live telemetry tab (shared fourth mode telemetry quality, 2026-12-08): management read of events after `after`.
  // SECURITY: `topics` must be 1..32 names of the runtime's own shape `[a-z0-9_.:-]{1,64}` joined by commas, or
  // absent for all topics; anything else is refused here (CWE-20, CWE-74). `after` is a whole number 0..2^53-1
  // (anything else reads as 0). No body is forwarded (CWE-915).
  telemetryRecent: (b) => ({ method: "GET", path: telemetryRecentPath("/v1/nexus/telemetry/recent", b) }),
  // Neural firing tab (fourth mode CAP-114): management read of firing events after `after`.
  // SECURITY: `after` is a whole number 0..2^53-1, anything else reads as 0; no body is forwarded (CWE-20, CWE-915).
  firingRecent: (b) => {
    const a = obj(b).after;
    const after = typeof a === "number" && Number.isSafeInteger(a) && a >= 0 ? a : 0;
    return { method: "GET", path: `/v1/nexus/telemetry/firing?after=${after}` };
  },
  // Capture switch (management POST). SECURITY: only a boolean `enabled` is forwarded; anything else is refused
  // (CWE-20, CWE-915). The runtime refuses unknown keys again.
  firingCapture: (b) => {
    const e = obj(b).enabled;
    if (typeof e !== "boolean") throw new Error("Invalid enabled");
    return { method: "POST", path: "/v1/nexus/telemetry/firing/capture", body: { enabled: e } };
  },
  // CAP-215 publish-preview diff inspector. SECURITY: documented keys only (CWE-915); the runtime decodes and verifies
  // the capsule, and signs an approval only for the digest of the preview it rebuilds itself, with `confirmed: true`
  // (default deny). `meshSkillApprove` is a SENSITIVE action (native confirmation + audit).
  meshSkillPreview: (b) => ({ method: "POST", path: "/v1/nexus/skills/preview", body: pick(obj(b), ["capsule_b64"]) }),
  meshSkillApprove: (b) => ({ method: "POST", path: "/v1/nexus/skills/approve", body: pick(obj(b), ["capsule_b64", "digest", "confirmed"]) }),
  // Desktop parity part 2 (owner 2026-12-01). SECURITY: documented keys only (CWE-20, CWE-915); the runtime refuses
  // unknown keys, checks every path (absolute, no "..", no link, right type), writes only new files in its models
  // folder and needs `confirmed` for fuses and signing. Exposure lists (STUN servers, rendezvous, trusted peers) stay
  // command-line only by design (SWM-5).
  swarmStatus: () => ({ method: "GET", path: "/v1/nexus/swarm/status" }),
  swarmSettingsGet: () => ({ method: "GET", path: "/v1/nexus/swarm/settings" }),
  swarmSettingsSet: (b) => ({
    method: "POST",
    path: "/v1/nexus/swarm/settings",
    body: pick(obj(b), [
      "enabled",
      "accept_consent",
      "lan_listen",
      "seed",
      "share_nxn",
      "share_nxu",
      "share_diag",
      "share_community",
      "share_ipfs",
      "share_bench",
      "inference_enabled",
      "inference_peers",
      "training_enabled",
      "training_peers",
      "grants_accept",
      "grants_own_peering",
      "grants_require_pq",
    ]),
  }),
  swarmKill: () => ({ method: "POST", path: "/v1/nexus/swarm/kill", body: {} }),
  swarmFetch: (b) => ({ method: "POST", path: "/v1/nexus/swarm/fetch", body: pick(obj(b), ["swarm", "names"]) }),
  // SWM-10: peers this node knows about (node ids, swarms, capabilities; never addresses). Management token.
  swarmPeers: () => ({ method: "GET", path: "/v1/nexus/swarm/peers" }),
  // SWM-11: run a shared model with its layers split between this computer and peer stages. Management token; the
  // prompt's residuals go to the stage peers, so the window confirms first (sensitive action).
  swarmGenerate: (b) => ({
    method: "POST",
    path: "/v1/nexus/swarm/generate",
    body: pick(obj(b), ["model", "prompt", "messages", "temperature", "top_p", "top_k", "seed", "max_tokens", "stages", "local_layers"]),
  }),
  // CSH-10/11: community packages through the runtime (management token; share_community on). Only listed keys pass.
  shareStatus: () => ({ method: "GET", path: "/v1/nexus/swarm/share/status" }),
  shareSeed: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/seed", body: pick(obj(b), ["package"]) }),
  shareFetch: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/fetch", body: pick(obj(b), ["manifest"]) }),
  // CSH-10: local listing index. SECURITY: only these query keys are built, each length-capped and encoded (CWE-74).
  shareSearch: (b) => {
    const o = obj(b);
    const q = new URLSearchParams();
    for (const k of ["q", "kind", "category", "tag"]) if (o[k] !== undefined) q.set(k, param(o[k], ""));
    if (o.mature === true) q.set("mature", "true");
    q.set("limit", String(intParam(o.limit, 50, 100)));
    // CSH-44/45: the other index filters. SECURITY: fixed key list, capped and encoded values (CWE-74); the runtime
    // checks every value again.
    for (const k of ["licence", "publisher", "score_type", "sort", "fits"]) if (o[k] !== undefined) q.set(k, param(o[k], ""));
    if (o.max_bytes !== undefined) q.set("max_bytes", String(intParam(o.max_bytes, 1, 1_000_000_000_000_000)));
    for (const k of ["min_score", "min_type_score"]) if (o[k] !== undefined) q.set(k, String(intParam(o[k], 1, 1000)));
    for (const k of ["pq", "bench_verified", "with_proof"]) if (o[k] === true) q.set(k, "true");
    if (o.latest === false) q.set("latest", "false");
    if (o.trusted === true) q.set("trusted", "true");
    return { method: "GET", path: `/v1/nexus/swarm/share/search?${q.toString()}` };
  },
  shareManifest: (b) => ({ method: "GET", path: `/v1/nexus/swarm/share/manifest?cid=${enc(param(obj(b).cid, ""))}` }),
  // CSH-44: how a listed adapter fits the models installed here (read-only), and hashing one chosen model once.
  shareFit: (b) => ({ method: "GET", path: `/v1/nexus/swarm/share/fit?cid=${enc(param(obj(b).cid, ""))}` }),
  shareFitHash: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/fit", body: pick(obj(b), ["cid", "model"]) }),
  // CSH-28: what the signed test records of a listed or installed item say (read-only).
  shareProof: (b) => ({ method: "GET", path: `/v1/nexus/swarm/share/proof?cid=${enc(param(obj(b).cid, ""))}` }),
  // CSH-47: what a newer version of an installed item changes (read-only).
  shareChanges: (b) => ({ method: "GET", path: `/v1/nexus/swarm/share/changes?from=${enc(param(obj(b).from, ""))}&to=${enc(param(obj(b).to, ""))}` }),
  // CSH-46/48: what is installed from the community and what uses it; use an item, stop using it, remove its copy.
  // SECURITY: only the listed keys pass (CWE-915); the runtime checks every value again. shareUse and shareRemove are
  // SENSITIVE_RUNTIME_ACTIONS. `model` is the file id of a fit row in shareUse, a served model name in shareStopUse.
  shareInstalled: () => ({ method: "GET", path: "/v1/nexus/swarm/share/installed" }),
  shareUse: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/use", body: pick(obj(b), ["manifest", "model"]) }),
  shareStopUse: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/stop", body: pick(obj(b), ["cid", "model"]) }),
  shareRemove: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/remove", body: pick(obj(b), ["cid"]) }),
  // CSH-54/57: trusted publisher keys and the page of one key. CSH-50: votes. Only the listed keys pass (CWE-915); the
  // runtime checks every value again. shareVote is a SENSITIVE_RUNTIME_ACTION: a vote is public.
  sharePublishers: () => ({ method: "GET", path: "/v1/nexus/swarm/share/publishers" }),
  sharePublisherSet: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/publishers", body: pick(obj(b), ["key", "action", "name"]) }),
  sharePublisher: (b) => ({ method: "GET", path: `/v1/nexus/swarm/share/publisher?key=${enc(param(obj(b).key, ""))}${obj(b).mature === true ? "&mature=true" : ""}` }),
  shareVotes: (b) => ({ method: "GET", path: `/v1/nexus/swarm/share/votes?cid=${enc(param(obj(b).cid, ""))}` }),
  shareVotesAsk: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/votes", body: pick(obj(b), ["cid"]) }),
  shareVote: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/vote", body: pick(obj(b), ["cid", "works", "with", "note"]) }),
  // CSH-51/52: keep an item available, who else does, the space for shared items. shareKeep is a
  // SENSITIVE_RUNTIME_ACTION: it serves the item to others, and the promise can be public.
  shareKeeps: () => ({ method: "GET", path: "/v1/nexus/swarm/share/keep" }),
  shareKeep: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/keep", body: pick(obj(b), ["cid", "days", "announce"]) }),
  shareKeepStop: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/keep/stop", body: pick(obj(b), ["cid"]) }),
  shareKeepers: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/keepers", body: pick(obj(b), ["cid"]) }),
  // The installed items that too few people keep, and whether this computer may keep such items by itself.
  // shareHelp is a SENSITIVE_RUNTIME_ACTION: promises are then made and shown on the hub without a click.
  shareNeeded: () => ({ method: "POST", path: "/v1/nexus/swarm/share/needed", body: {} }),
  shareHelp: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/keep/help", body: pick(obj(b), ["on"]) }),
  shareSpace: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/space", body: pick(obj(b), ["cap_gb"]) }),
  // CSH-55: a report about an item to the authority of the person's hub. SENSITIVE_RUNTIME_ACTION: it sends their words.
  shareReport: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/report", body: pick(obj(b), ["cid", "reason", "note"]) }),
  // CSH-49: what goes with a listed item (cid) or with an installed model (model); without either, the installed models.
  shareRelated: (b) => {
    const o = obj(b);
    const q = new URLSearchParams();
    // SECURITY: only these keys, each length-capped and encoded (CWE-74); the runtime checks every value.
    if (o.cid !== undefined) q.set("cid", param(o.cid, ""));
    if (o.model !== undefined) q.set("model", param(o.model, ""));
    if (o.mature === true) q.set("mature", "true");
    const s = q.toString();
    return { method: "GET", path: `/v1/nexus/swarm/share/related${s ? `?${s}` : ""}` };
  },
  // CSH-53: the items of a collection.
  shareCollection: (b) => ({ method: "GET", path: `/v1/nexus/swarm/share/collection?cid=${enc(param(obj(b).cid, ""))}` }),
  // CSH-31: scores by kind of computer.
  shareHardware: (b) => ({ method: "GET", path: `/v1/nexus/swarm/share/hardware?cid=${enc(param(obj(b).cid, ""))}` }),
  shareList: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/list", body: pick(obj(b), ["manifest"]) }),
  // NBS-47: the smallest installed model that meets a minimum score on this computer (read-only; management token).
  // SECURITY: only these query keys are built, each length-capped and encoded (CWE-74); the runtime validates values.
  benchPick: (b) => {
    const o = obj(b);
    const q = new URLSearchParams();
    q.set("benchmark", param(o.benchmark, ""));
    q.set("min", param(o.min, ""));
    if (o.min_items !== undefined) q.set("min_items", String(intParam(o.min_items, 100, 10000000)));
    if (o.confident === true) q.set("confident", "true");
    return { method: "GET", path: `/v1/nexus/bench/pick?${q.toString()}` };
  },
  // KNOW-04 (Section A-8): management-gated open-knowledge catalog, search/plan preview, and read-only SQL check.
  openKnowledgeSources: () => ({ method: "GET", path: "/v1/nexus/open-knowledge/sources" }),
  openKnowledgeSearch: (b) => ({
    method: "POST",
    path: "/v1/nexus/open-knowledge/search",
    body: pick(obj(b), ["query", "category", "destination", "allow_non_commercial", "require_verified_license", "selected_ids"]),
  }),
  openKnowledgeSqlCheck: (b) => ({
    method: "POST",
    path: "/v1/nexus/open-knowledge/sql-check",
    body: pick(obj(b), ["query"]),
  }),
  // CSH-10 publish wizard: review or pack one local folder; the runtime checks every value and the folder.
  sharePack: (b) => ({
    method: "POST",
    path: "/v1/nexus/swarm/share/pack",
    body: pick(obj(b), [
      "source", "items", "kind", "name", "version", "title", "summary", "licence", "categories", "tags", "mature",
      "pointer_only", "source_urls", "apply_redaction", "hybrid", "dry_run",
    ]),
  }),
  // CSH-20/21: optional public IPFS (off by default, refused in Offline Mode).
  shareIpfsStatus: () => ({ method: "GET", path: "/v1/nexus/swarm/share/ipfs/status" }),
  shareIpfsFetch: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/ipfs/fetch", body: pick(obj(b), ["manifest"]) }),
  shareIpfsPin: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/ipfs/pin", body: pick(obj(b), ["package"]) }),
  // CSH-10 / CSH-18: community hub client. Only the listed keys pass (CWE-915).
  shareHubStatus: () => ({ method: "GET", path: "/v1/nexus/swarm/share/hub/status" }),
  shareHubSettings: (b) => ({
    method: "POST",
    path: "/v1/nexus/swarm/share/hub/settings",
    body: pick(obj(b), ["url", "access_key", "mature", "revocations_url", "revocations_key"]),
  }),
  shareHubSync: () => ({ method: "POST", path: "/v1/nexus/swarm/share/hub/sync", body: {} }),
  shareHubFetch: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/hub/fetch", body: pick(obj(b), ["manifest"]) }),
  shareHubPublish: (b) => ({ method: "POST", path: "/v1/nexus/swarm/share/hub/publish", body: pick(obj(b), ["package", "files"]) }),
  // P2P porting plan (Phase A step 3, Phase D): owner-local routes backed by P2P-AI's own desktop core
  // (nexus-p2p-core). Off unless the runtime runs with --enable-p2p-control; reads and checks only.
  p2pControlStatus: () => ({ method: "GET", path: "/v1/nexus/p2p/control" }),
  p2pControlOptions: () => ({ method: "GET", path: "/v1/nexus/p2p/control/options" }),
  p2pControlArgs: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/args", body: pick(obj(b), ["role", "values", "confirmed", "force"]) }),
  // The join file's text goes to the runtime's checker; the answer never contains its token.
  p2pControlJoin: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/join", body: pick(obj(b), ["text"]) }),
  // P2P porting B2: the bundled Go node under the runtime supervisor; only the listed keys pass (CWE-915).
  p2pNodeStatus: () => ({ method: "GET", path: "/v1/nexus/p2p/control/node" }),
  p2pNodePrepare: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/node/prepare", body: pick(obj(b), ["join_text", "node_name", "models", "role", "serve_public_network", "status_port", "backend", "nexus_port", "nexus_token", "native_port", "native_token", "stun"]) }),
  p2pNodeStart: () => ({ method: "POST", path: "/v1/nexus/p2p/control/node/start", body: {} }),
  p2pNodeStop: () => ({ method: "POST", path: "/v1/nexus/p2p/control/node/stop", body: {} }),
  // P2P porting A3: the owner's gateway; only the listed keys pass, never a file path (CWE-915).
  p2pGatewayStatus: () => ({ method: "GET", path: "/v1/nexus/p2p/control/gateway" }),
  p2pGatewayNodes: () => ({ method: "GET", path: "/v1/nexus/p2p/control/gateway/nodes" }),
  p2pGatewayApprove: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/gateway/nodes/approve", body: pick(obj(b), ["peer_id", "trust"]) }),
  p2pGatewayRevoke: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/gateway/nodes/revoke", body: pick(obj(b), ["peer_id"]) }),
  p2pGatewayKeys: () => ({ method: "GET", path: "/v1/nexus/p2p/control/gateway/keys" }),
  p2pGatewayKeyCreate: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/gateway/keys/create", body: pick(obj(b), ["name", "monthly_cap", "min_trust"]) }),
  p2pGatewayKeyUpdate: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/gateway/keys/update", body: pick(obj(b), ["id", "monthly_cap", "min_trust"]) }),
  p2pGatewayKeyDelete: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/gateway/keys/delete", body: pick(obj(b), ["id"]) }),
  p2pGatewayJoinFile: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/gateway/join-file", body: pick(obj(b), ["hours"]) }),
  p2pAccountStatus: () => ({ method: "GET", path: "/v1/nexus/p2p/control/account" }),
  p2pAccountBegin: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/account/begin", body: pick(obj(b), ["home"]) }),
  p2pAccountCancel: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/account/cancel", body: pick(obj(b), []) }),
  p2pAccountSignOut: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/account/sign-out", body: pick(obj(b), []) }),
  p2pAccountSessions: () => ({ method: "GET", path: "/v1/nexus/p2p/control/account/sessions" }),
  p2pAccountEndSession: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/account/sessions/end", body: pick(obj(b), ["id"]) }),
  // P2P Files page: names only, one of three runtime-chosen folders. SECURITY: `area` is a REQUIRED closed value and is
  // refused otherwise (never encoded through, CWE-20, CWE-22); no path from the page can reach the runtime.
  p2pFilesList: (b) => {
    const area = obj(b).area;
    if (area !== "node" && area !== "handout" && area !== "gateway") throw new Error("Invalid area");
    return { method: "GET", path: `/v1/nexus/p2p/control/files?area=${area}` };
  },
  p2pSplitStatus: () => ({ method: "GET", path: "/v1/nexus/p2p/control/split" }),
  // Phase 10 tool share connector: documented keys only; levels come from the local MCP gateway (CWE-915).
  toolShareStatus: () => ({ method: "GET", path: "/v1/nexus/p2p/control/tool-share" }),
  toolShareLocalTools: () => ({ method: "GET", path: "/v1/nexus/p2p/control/tool-share/local-tools" }),
  toolShareStart: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/tool-share/start", body: pick(obj(b), ["gateway_url", "api_key", "ca_pem", "project_id", "name", "tools", "ttl_s"]) }),
  toolShareStop: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/tool-share/stop", body: pick(obj(b), ["id"]) }),
  toolShareDecide: (b) => ({ method: "POST", path: "/v1/nexus/p2p/control/tool-share/decide", body: pick(obj(b), ["call_id", "approve"]) }),
  slicesPlan: (b) => ({ method: "POST", path: "/v1/nexus/slices/plan", body: pick(obj(b), ["model", "max_slice_mib"]) }),
  sliceRunStart: (b) => ({
    method: "POST",
    path: "/v1/nexus/tasks/slice-run",
    body: pick(obj(b), ["model", "budget_mib", "auto_fraction", "workers", "sweeps", "min_free_mib", "spot_elements", "limit_slices", "read_rate_mib"]),
  }),
  sliceFuseStart: (b) => ({
    method: "POST",
    path: "/v1/nexus/tasks/slice-fuse",
    body: pick(obj(b), ["a", "b", "output_name", "method", "t", "out_type", "workers", "confirmed"]),
  }),
  gpuCheckStart: (b) => ({ method: "POST", path: "/v1/nexus/tasks/gpu-check", body: pick(obj(b), ["confirmed"]) }),
  // Lists adapters only; nothing runs on any GPU (GPU safety, 2026-12-01).
  gpuAdapters: () => ({ method: "GET", path: "/v1/nexus/gpu/adapters" }),
  // MDC-6 / MDC-16: read-only multi-backend inventory and advisory MDC-9 placement report (no device created).
  gpuInventory: () => ({ method: "GET", path: "/v1/nexus/gpu/inventory" }),
  gpuPlacement: () => ({ method: "GET", path: "/v1/nexus/gpu/placement" }),
  gpuTensors: (b) => ({ method: "POST", path: "/v1/nexus/gpu/tensors", body: pick(obj(b), ["model"]) }),
  gpuBenchStart: (b) => ({
    method: "POST",
    path: "/v1/nexus/tasks/gpu-bench",
    body: pick(obj(b), ["model", "tensor", "adapter", "buffer_mb", "tokens", "prompt", "confirmed"]),
  }),
  nxuSignStart: (b) => ({
    method: "POST",
    path: "/v1/nexus/tasks/nxu-sign",
    body: pick(obj(b), ["adapter", "base", "arch", "alpha", "rows", "steps", "lifetime_days", "output_name", "confirmed"]),
  }),
  nxuPack: (b) => ({ method: "POST", path: "/v1/nexus/updates/pack", body: pick(obj(b), ["file", "against", "stride", "output_name"]) }),
  nxuUnpack: (b) => ({ method: "POST", path: "/v1/nexus/updates/unpack", body: pick(obj(b), ["file", "against", "output_name"]) }),
  musicStart: (b) => ({
    method: "POST",
    path: "/v1/nexus/tasks/music",
    body: pick(obj(b), ["prompt", "duration_secs", "seed", "temperature", "top_k", "consent_id"]),
  }),
  speechStart: (b) => ({
    method: "POST",
    path: "/v1/nexus/tasks/speech",
    // OGEC-14: `engine` (auto | vits | parler) and `speed` (VITS, 0.5..=2); the runtime checks both again.
    body: pick(obj(b), ["input", "description", "seed", "temperature", "max_seconds", "engine", "speed"]),
  }),
  // OGEC-14: one SD-Turbo picture as a task; `decode` is "preview" (quick TAESD decode) or "full", checked again by the runtime.
  imageStart: (b) => ({
    method: "POST",
    path: "/v1/nexus/tasks/image",
    // UIX-14 added everything after `decode`; the runtime refuses what the chosen kind of picture cannot use.
    // SECURITY: a picture from outside (`init_image_base64`) can show a real person. The runtime refuses it without a
    // valid consent record of the face-identity kind (`consent_id`, CWE-862, UNX-SR-22).
    body: pick(obj(b), ["prompt", "width", "height", "steps", "seed", "decode", "task", "init_output_id", "init_image_base64", "consent_id", "strength", "negative_prompt", "guidance", "picture_guidance", "sampler", "adapters"]),
  }),
  // Studio recipes and the memory plan (docs/features/studio-recipes.md, LTX-D1, LTX-E7). SECURITY: documented keys only
  // (CWE-915), also inside `ask` and `job`; the runtime checks every value again. A plan is a question: the keys that
  // would allow a Brave job (`mode`, `confirmed`) are not passed on, because the window never starts a job with them.
  mediaRecipes: () => ({ method: "GET", path: "/v1/nexus/media/recipes" }),
  mediaTurnQueue: (b) => {
    const body = pick(obj(b), ["turn", "key", "recipe", "ask", "from"]);
    body.ask = pick(obj(body.ask), ["prompt", "avoid", "seed", "strength", "settings"]);
    return { method: "POST", path: "/v1/nexus/jobs/media-turn", body };
  },
  mediaTurnGet: (b) => ({ method: "GET", path: mediaTurnPath(b) }),
  mediaPlan: (b) => {
    const body = pick(obj(b), ["job", "resident", "allow_preview", "allow_sliced"]);
    body.job = pick(obj(body.job), ["engine", "width", "height", "steps", "frames", "decode", "attention"]);
    return { method: "POST", path: "/v1/nexus/media/plan", body };
  },
  generatorsGet: () => ({ method: "GET", path: "/v1/nexus/generators" }),
  outputsList: () => ({ method: "GET", path: "/v1/nexus/production/outputs" }),
  outputGet: (b) => ({ method: "GET", path: outputPath(b) }),
  tasksList: () => ({ method: "GET", path: "/v1/nexus/tasks" }),
  taskGet: (b) => {
    const id = taskId(b);
    // `from`: first streamed chunk wanted, a whole number 0..=1000000 (anything else reads as 0).
    const f = obj(b).from;
    const from = typeof f === "number" && Number.isInteger(f) && f >= 0 && f <= 1_000_000 ? f : 0;
    return { method: "GET", path: `/v1/nexus/tasks/${id}?from=${from}` };
  },
  taskCancel: (b) => ({ method: "POST", path: `/v1/nexus/tasks/${taskId(b)}/cancel`, body: {} }),
  // UIX-14 / UIX-15: what pictures can be made here, and the gallery. Deleting is a SENSITIVE_RUNTIME_ACTION.
  imageOptions: () => ({ method: "GET", path: "/v1/nexus/image/options" }),
  galleryList: () => ({ method: "GET", path: "/v1/nexus/gallery" }),
  galleryItem: (b) => ({ method: "GET", path: `/v1/nexus/gallery/${outputId(b)}` }),
  galleryVerify: (b) => ({ method: "POST", path: "/v1/nexus/production/verify-output", body: { id: outputId(b) } }),
  // UIX-16: training rows and data files. SECURITY: only the listed keys pass, each capped and encoded (CWE-74, CWE-915);
  // a removal needs one exact source key, so an empty text can never match rows without one; the file name is checked
  // again by the runtime, which keeps it inside the models folder (CWE-22). trainingRowsRemove is a sensitive action.
  trainingRows: (b) => {
    const o = obj(b);
    const q = new URLSearchParams();
    for (const k of ["license", "domain"]) if (o[k] !== undefined) q.set(k, param(o[k], ""));
    q.set("offset", String(intParam(o.page, 1, 10_000) * 50 - 50));
    q.set("limit", "50");
    return { method: "GET", path: `/v1/nexus/datasets/ledger?${q.toString()}` };
  },
  trainingRowsRemove: (b) => {
    const key = obj(b).lineage_or_peer;
    if (typeof key !== "string" || !SOURCE_KEY.test(key)) throw new Error("Invalid source key");
    return { method: "POST", path: "/v1/nexus/datasets/unlearn", body: { lineage_or_peer: key } };
  },
  trainingFileCheck: (b) => ({ method: "POST", path: "/v1/nexus/datasets/import", body: pick(obj(b), ["format", "member"]) }),
  galleryRemove: (b) => ({ method: "POST", path: "/v1/nexus/gallery/remove", body: { id: outputId(b) } }),
  // UIX-14: consent records. SECURITY: adding and revoking are SENSITIVE_RUNTIME_ACTIONS (native question + audit); the
  // window can only add an unrevoked record of the picture kind (CWE-915), and the runtime refuses an unwritten one.
  mediaConsents: () => ({ method: "GET", path: "/v1/nexus/media/consent" }),
  mediaConsentAdd: (b) => ({ method: "POST", path: "/v1/nexus/media/consent", body: { ...pick(obj(b), ["id", "subject", "purpose", "granted_date"]), scope: "face-identity", written: obj(b).written === true } }),
  mediaConsentRevoke: (b) => ({ method: "POST", path: "/v1/nexus/media/consent/revoke", body: pick(obj(b), ["id", "date"]) }),
  // UIX-23: the printed text of one picture; the runtime checks the picture and the model name.
  ocrRead: (b) => ({ method: "POST", path: "/v1/nexus/ocr", body: pick(obj(b), ["image", "model"]) }),
  // UIX-38: the AI-generated mark of a file. The shell turns the base64 text into the raw bytes that the route takes.
  verifyFile: (b) => ({ method: "POST", path: "/v1/nexus/production/verify-file", body: pick(obj(b), ["data"]) }),
  // UIX-23: make a shared skill out of a namespace and keep one that was received. SECURITY: documented keys only
  // (CWE-915). `bench` is never sent, so the runtime keeps a received skill in quarantine (NIST SI-3). Export and import
  // are SENSITIVE actions (native confirmation + audit).
  meshConfig: () => ({ method: "GET", path: "/v1/nexus/mesh/config" }),
  meshSkillExport: (b) => ({ method: "POST", path: "/v1/nexus/skills/export", body: pick(obj(b), ["namespace", "name", "version", "tags", "include_rows", "include_claims"]) }),
  meshSkillImport: (b) => ({ method: "POST", path: "/v1/nexus/skills/import", body: pick(obj(b), ["capsule_b64"]) }),
  // UIX-17: how fast an installed model runs here with different settings. The runtime runs one at a time (CWE-400).
  tunerProfile: (b) => ({ method: "POST", path: "/v1/nexus/tuner/profile", body: pick(obj(b), ["model", "target_tok_per_sec", "max_tokens", "repeats"]) }),
  // UIX-38: the runtime's own settings back to their defaults. A SENSITIVE action; takes no values.
  runtimeConfigReset: () => ({ method: "POST", path: "/v1/nexus/runtime/config/reset", body: {} }),
  // UIX-38: change the parts of a combined model (.nxm bundle). SENSITIVE actions; documented keys only (CWE-915).
  compositeAdd: (b) => ({ method: "POST", path: "/v1/nexus/composites/add-component", body: pick(obj(b), ["container_name", "add"]) }),
  compositeRemove: (b) => ({ method: "POST", path: "/v1/nexus/composites/remove-component", body: pick(obj(b), ["container_name", "component_id"]) }),
  compositeRelink: (b) => ({ method: "POST", path: "/v1/nexus/composites/relink", body: pick(obj(b), ["container_name", "blob_sha256", "new_rel_path"]) }),
  compositeUndo: (b) => ({ method: "POST", path: "/v1/nexus/composites/rollback", body: pick(obj(b), ["container_name"]) }),
  compositeCompact: (b) => ({ method: "POST", path: "/v1/nexus/composites/compact", body: pick(obj(b), ["container_name"]) }),
  // UIX-13: the background jobs the window can list, stop and continue.
  jobsList: () => ({ method: "GET", path: "/v1/nexus/jobs" }),
  jobCancel: (b) => ({ method: "POST", path: `/v1/nexus/jobs/${jobId(b)}/cancel`, body: {} }),
  jobResume: (b) => ({ method: "POST", path: `/v1/nexus/jobs/${jobId(b)}/resume`, body: {} }),
  // Network training and adapter generations (NT-09). SECURITY: documented keys only (CWE-20, CWE-915); both
  // changes are SENSITIVE_RUNTIME_ACTIONS (native confirmation + audit). A generation change is limited to the four
  // actions the window offers; adding a generation from a file stays in Updates / the command line, so no path
  // crosses this route (least privilege, NIST AC-6). The runtime validates the model name and update id again.
  networkTrainingGet: () => ({ method: "GET", path: "/v1/nexus/network/training" }),
  networkTrainingSet: (b) => ({ method: "POST", path: "/v1/nexus/network/training", body: pick(obj(b), ["model", "enabled", "publish"]) }),
  // Lessons between models (DST-7). SECURITY: the window can change the level or ask for one lesson now, nothing else:
  // models, row files, limits and folders stay in the person's file (CWE-22, CWE-915, NIST AC-6). A sensitive action.
  lessonsGet: () => ({ method: "GET", path: "/v1/nexus/training/lessons" }),
  lessonsSet: (b) => ({ method: "POST", path: "/v1/nexus/training/lessons", body: pick(obj(b), ["level", "run"]) }),
  // LoRA jobs for other machines (LTS-8). SECURITY: `op` is fixed per action and comes first, so a body can never turn
  // one action into another (CWE-915); all that sign, send, check or remove are sensitive actions (NIST AC-3, AC-4).
  loraOrders: () => ({ method: "GET", path: LORA_ORDERS_PATH }),
  loraOrderKey: () => ({ method: "POST", path: LORA_ORDERS_PATH, body: { op: "key" } }),
  loraOrderNew: (b) => ({
    method: "POST",
    path: LORA_ORDERS_PATH,
    body: { op: "order", ...pick(obj(b), ["name", "model", "data", "heldout", "placement", "providers", "public", "rank", "alpha", "lr", "steps", "batch", "max_hours", "valid_days", "price_cap"]) },
  }),
  loraOrderRelease: (b) => ({ method: "POST", path: LORA_ORDERS_PATH, body: { op: "release", ...pick(obj(b), ["job_cid", "claim_cid", "confirmed"]) } }),
  loraOrderCheck: (b) => ({ method: "POST", path: LORA_ORDERS_PATH, body: { op: "check", ...pick(obj(b), ["job_cid", "answers", "max_resident_mb"]) } }),
  loraOrderForget: (b) => ({ method: "POST", path: LORA_ORDERS_PATH, body: { op: "forget", ...pick(obj(b), ["job_cid"]) } }),
  generationsGet: () => ({ method: "GET", path: "/v1/nexus/adapters/generations" }),
  generationsSet: (b) => {
    const o = obj(b);
    // SECURITY: allow-list of actions; "add" and anything else is refused here (CWE-20, NIST AC-6).
    if (typeof o.action !== "string" || !GENERATION_ACTIONS.includes(o.action)) throw new Error("Invalid generation action");
    return { method: "POST", path: "/v1/nexus/adapters/generations", body: pick(o, ["model", "action", "update_id"]) };
  },
  // Category database (docs/features/catdb-context.md). SECURITY: documented keys only (CWE-20, CWE-915) and an
  // allow-list of operations; the runtime is off until the person turns it on (catdbConfigSet is sensitive), checks
  // every name, size and link again, and never fetches a link (CWE-918).
  catdbConfig: () => ({ method: "GET", path: "/v1/nexus/catdb/config" }),
  catdbConfigSet: (b) => ({ method: "POST", path: "/v1/nexus/catdb/config", body: pick(obj(b), ["enabled", "auto_bound"]) }),
  catdbList: () => ({ method: "GET", path: "/v1/nexus/catdb/list" }),
  catdbOp: (b) => {
    const o = obj(b);
    if (typeof o.op !== "string" || !CATDB_OPS.includes(o.op)) throw new Error("Invalid catdb operation");
    return { method: "POST", path: "/v1/nexus/catdb/op", body: pick(o, CATDB_KEYS) };
  },
  // Site learning (docs/features/site-learning.md). SECURITY: an allow-list of operations and documented keys only
  // (CWE-20, CWE-915); settings go to the runtime's narrow merge route, which cannot touch private-host exceptions,
  // proxies, CAs or trusted bundle keys (CWE-918); turning it on is sensitive (native confirmation + audit).
  sitesList: () => ({ method: "GET", path: "/v1/nexus/catdb/sites" }),
  sitesSettingsSet: (b) => ({ method: "POST", path: "/v1/nexus/catdb/sites/settings", body: pick(obj(b), SITES_SETTINGS_KEYS) }),
  sitesOp: (b) => {
    const o = obj(b);
    if (typeof o.op !== "string" || !SITES_OPS.includes(o.op)) throw new Error("Invalid site operation");
    const body = pick(o, SITES_KEYS);
    if (body.learn !== undefined) body.learn = pick(obj(body.learn), SITES_LEARN_KEYS);
    return { method: "POST", path: "/v1/nexus/catdb/sites/op", body };
  },
  // Embodied memory (docs/features/embodied-databases.md, EMB-13b). SECURITY: the window reads status and the tool
  // list and can switch the feature and its write access, nothing else; it never runs a tool (agents do, with the
  // management token). Both switches must be booleans; a missing one is false (deny by default, NIST AC-3, CWE-20);
  // the switch is sensitive (native confirmation + audit).
  embodbStatus: () => ({ method: "GET", path: "/v1/nexus/embodb/status" }),
  embodbTools: () => ({ method: "GET", path: "/v1/nexus/embodb/tools" }),
  embodbConfigSet: (b) => {
    const o = obj(b);
    const flag = (k: string): boolean => {
      const v = o[k];
      if (v === undefined) return false;
      if (typeof v !== "boolean") throw new Error(`Invalid ${k}`);
      return v;
    };
    return { method: "POST", path: "/v1/nexus/embodb/config", body: { enabled: flag("enabled"), allow_write: flag("allow_write") } };
  },
  // Remote hands "I'm here" switch (docs/features/remote-hands-presence.md, ENW-33). SECURITY: the caller's body
  // is ignored: each action sends one fixed boolean, so the window cannot name a path or add a field (CWE-20,
  // CWE-73). "Away" is sensitive (native confirmation + audit); "here" is not, because it only stops remote work.
  handsPresenceGet: () => ({ method: "GET", path: "/v1/nexus/hands/presence" }),
  handsPresenceHere: () => ({ method: "POST", path: "/v1/nexus/hands/presence", body: { here: true } }),
  handsPresenceAway: () => ({ method: "POST", path: "/v1/nexus/hands/presence", body: { here: false } }),
  // NXDB stores as chat context (docs/features/nxdb-chat-context.md, NXDB-39b). SECURITY: documented keys only
  // (CWE-915); the config change is a patch (keys left out keep their saved values) and sensitive (native
  // confirmation + audit); the preview names a registered store, never a path (CWE-22); the runtime runs `nxdb` in
  // its read-only helper jail and validates everything again.
  nxdbConfig: () => ({ method: "GET", path: "/v1/nexus/nxdb/config" }),
  nxdbConfigSet: (b) => ({ method: "POST", path: "/v1/nexus/nxdb/config", body: nxdbConfigBody(b) }),
  nxdbList: () => ({ method: "GET", path: "/v1/nexus/nxdb/list" }),
  nxdbContext: (b) => ({ method: "POST", path: "/v1/nexus/nxdb/context", body: pick(obj(b), ["store", "question"]) }),
  // NXDB-52: one store operation (teach, forget, research, import, browse). SECURITY: an allow-list of operations and
  // documented keys only (CWE-20, CWE-915); the store is named, never a path (CWE-22); the runtime runs nxdb in a
  // jail that may change only that store's folder, and only while NXDB stores are on (nxdbConfigSet is sensitive).
  nxdbOp: (b) => {
    const o = obj(b);
    if (typeof o.op !== "string" || !NXDB_OPS.includes(o.op)) throw new Error("Invalid nxdb operation");
    return { method: "POST", path: "/v1/nexus/nxdb/op", body: pick(o, NXDB_OP_KEYS) };
  },
  // Ecosystem full-stack routes: strict documented-key projection (CWE-915).
  uaclPolicyGet: () => ({ method: "GET", path: "/v1/nexus/uacl/policy" }),
  uaclPolicySet: (b) => ({ method: "POST", path: "/v1/nexus/uacl/policy", body: pick(obj(b), ["opt_in_all", "reset", "grant_scopes", "revoke_scopes", "fine_grained"]) }),
  decentralizedDiagnosticsGet: () => ({ method: "GET", path: "/v1/nexus/diagnostics/decentralized" }),
  jarvisTurn: (b) => ({ method: "POST", path: "/v1/nexus/jarvis/turn", body: pick(obj(b), ["transcript", "screen_hash", "dy", "pinch_distance", "irreversible_action", "user_confirmed"]) }),
  bandwidthFitGet: () => ({ method: "GET", path: "/v1/nexus/physics/bandwidth-fit" }),
  privacyBrokerDraft: (b) => ({ method: "POST", path: "/v1/nexus/privacy/broker-draft", body: pick(obj(b), ["broker_id", "name", "privacy_email", "jurisdiction", "requester_name", "requester_location", "user_confirmed_send"]) }),
  staffBotsList: () => ({ method: "GET", path: "/v1/nexus/staff/bots" }),
  staffBotAction: (b) => ({ method: "POST", path: "/v1/nexus/staff/bots", body: pick(obj(b), ["action", "bot_id", "role", "provider_flavor", "tier", "task"]) }),
};

/**
 * Resolves a renderer-supplied action into an HTTP call.
 * @param table PROXY_ENDPOINTS or RUNTIME_ENDPOINTS.
 * @param action Untrusted action name.
 * @param body Untrusted JSON body.
 * @throws Error when the action is not allow-listed or a parameter is invalid.
 */
export function resolveEndpoint<A extends string>(
  table: Record<A, Builder>,
  action: unknown,
  body: unknown,
): EndpointCall {
  // SECURITY: Object.hasOwn blocks prototype keys such as "__proto__" or "constructor" (CWE-1321).
  if (typeof action !== "string" || !Object.hasOwn(table, action)) {
    throw new Error(`Action is not allowed: ${String(action).slice(0, 64)}`);
  }
  return table[action as A](body);
}
