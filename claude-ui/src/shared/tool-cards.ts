/**
 * File: claude-ui/src/shared/tool-cards.ts
 * Purpose: View models for the graphical MCP tool cards in NEXUS Desktop (fourth mode CAP-292 and its
 *          profile rows CAP-1330 frame, CAP-1338 gate, CAP-1346 provenance, CAP-1354 bounded, CAP-1362 rollback).
 *          A tool result is turned into one typed card instead of a raw JSON blob:
 *            - diff:  side-by-side code diff for file edits ({path, before, after} or a dry-run overlay preview)
 *            - table: sortable table for SQL / SQLite query results ({columns, rows} or an array of flat objects)
 *            - flame: flamegraph for benchmark/profiler output in folded-stack form ("a;b;c 12"), live-mergeable
 *            - dag:   clickable task graph ({nodes:[{id,label,status}], edges:[{from,to}]}) laid out in layers
 *            - json:  fallback, pretty JSON
 *          Results can also arrive as `nexus-binary-v1` frames (the MCP-NX binary format, see
 *          crates/nexus-proxy/src/mcp_nx/frame.rs): `decodeFrame` checks every length and the SHA-256 and returns a
 *          zero-copy view of the payload.
 * Inputs: untrusted tool output (strings, JSON, frame bytes) and user clicks.
 * Outputs: plain data view models; validated card actions.
 * Security:
 *  - Untrusted text is only ever data: components render it as React text nodes (CWE-79); nothing here builds HTML.
 *  - Card actions are allow-listed and checked against the card's own data (`checkAction`, CWE-20, NIST AC-3).
 *  - Hard caps on rows, columns, cell length, diff lines, flame frames and DAG nodes (CWE-400, CWE-770).
 *  - Frames: magic/version/kind/flag checks, bounds-checked lengths, SHA-256 over prefix+header+payload (CWE-345,
 *    CWE-130); a tampered frame yields an error, never a card.
 *  - Provenance: a card is marked verified only when its frame digest matched and, for `art_<hash12>` handles, the
 *    handle equals the first 12 hex digits of the payload's SHA-256.
 * Dependencies: Web Crypto (crypto.subtle) for SHA-256; no third-party packages.
 */

/* ----------------------------------------------------------------- caps */

export const MAX_ROWS = 500;
export const MAX_COLS = 32;
export const MAX_CELL = 2000;
export const MAX_DIFF_LINES = 5000;
export const MAX_FLAME_FRAMES = 5000;
export const MAX_DAG_NODES = 500;
export const MAX_JSON_CHARS = 200_000;

/* ----------------------------------------------------------------- frames */

export const FRAME_PREFIX = 52;
export const FRAME_MAX_HEADER = 64 * 1024;
export const FRAME_KINDS: Record<number, string> = { 1: "artifact", 2: "tool_cards", 3: "schema_pins", 4: "verdict", 5: "pipe_ref" };

export interface FrameView {
  kind: string;
  untrusted: boolean;
  header: Record<string, unknown>;
  /** Zero-copy view into the input buffer. */
  payload: Uint8Array;
  /** SHA-256 hex of the payload. */
  payloadSha256: string;
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

async function sha256(parts: Uint8Array[]): Promise<Uint8Array> {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const all = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    all.set(p, o);
    o += p.length;
  }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", all));
}

/** Decodes one nexus-binary-v1 frame. Throws on any malformed, oversized or tampered input. */
export async function decodeFrame(buf: Uint8Array, maxPayload = 64 * 1024 * 1024): Promise<FrameView> {
  if (buf.length < FRAME_PREFIX) throw new Error("frame shorter than its prefix");
  if (buf[0] !== 0x4e || buf[1] !== 0x58 || buf[2] !== 0x42 || buf[3] !== 0x31) throw new Error("bad frame magic");
  if (buf[4] !== 1) throw new Error("unsupported frame version");
  const kind = FRAME_KINDS[buf[5]];
  if (!kind) throw new Error("unknown frame kind");
  // SECURITY: unknown flag bits and a non-zero reserved byte fail closed.
  if ((buf[6] & ~1) !== 0 || buf[7] !== 0) throw new Error("unknown frame flags");
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const headerLen = dv.getUint32(8, true);
  const payloadLen = dv.getBigUint64(12, true);
  if (headerLen > FRAME_MAX_HEADER) throw new Error("frame header over 64 KiB");
  if (payloadLen > BigInt(maxPayload)) throw new Error("frame payload over the cap");
  const end = FRAME_PREFIX + headerLen + Number(payloadLen);
  if (buf.length < end) throw new Error("truncated frame");
  if (buf.length > end) throw new Error("trailing bytes after frame");
  const headerBytes = buf.subarray(FRAME_PREFIX, FRAME_PREFIX + headerLen);
  const payload = buf.subarray(FRAME_PREFIX + headerLen, end);
  const digest = await sha256([buf.subarray(0, 20), headerBytes, payload]);
  if (hex(digest) !== hex(buf.subarray(20, 52))) throw new Error("frame digest mismatch");
  const header: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(headerBytes));
  if (!header || typeof header !== "object" || Array.isArray(header)) throw new Error("frame header must be a JSON object");
  return { kind, untrusted: (buf[6] & 1) === 1, header: header as Record<string, unknown>, payload, payloadSha256: hex(await sha256([payload])) };
}

/** Encodes a frame (used by tests and by the desktop when it hands a card back to the proxy). */
export async function encodeFrame(kindCode: number, header: Record<string, unknown>, payload: Uint8Array, untrusted: boolean): Promise<Uint8Array> {
  if (!FRAME_KINDS[kindCode]) throw new Error("unknown frame kind");
  const h = new TextEncoder().encode(JSON.stringify(header));
  if (h.length > FRAME_MAX_HEADER) throw new Error("frame header over 64 KiB");
  const out = new Uint8Array(FRAME_PREFIX + h.length + payload.length);
  out.set([0x4e, 0x58, 0x42, 0x31, 1, kindCode, untrusted ? 1 : 0, 0]);
  const dv = new DataView(out.buffer);
  dv.setUint32(8, h.length, true);
  dv.setBigUint64(12, BigInt(payload.length), true);
  out.set(await sha256([out.subarray(0, 20), h, payload]), 20);
  out.set(h, FRAME_PREFIX);
  out.set(payload, FRAME_PREFIX + h.length);
  return out;
}

/* ----------------------------------------------------------------- card models */

export type DiffKind = "same" | "del" | "add" | "chg";
export interface DiffRow { left: number | null; leftText: string; right: number | null; rightText: string; kind: DiffKind }
export interface Provenance { sha256: string; handle?: string; verified: boolean }

export type ToolCardModel =
  | { type: "diff"; title: string; path: string; rows: DiffRow[]; added: number; removed: number; truncated: boolean; overlayId?: string; provenance?: Provenance }
  | { type: "table"; title: string; columns: string[]; rows: string[][]; numeric: boolean[]; hiddenRows: number; hiddenCols: number; provenance?: Provenance }
  | { type: "flame"; title: string; total: number; frames: FlameFrame[]; truncated: boolean; provenance?: Provenance }
  | { type: "dag"; title: string; nodes: DagNode[]; edges: { from: string; to: string }[]; cyclic: string[]; hiddenNodes: number; provenance?: Provenance }
  | { type: "json"; title: string; text: string; truncated: boolean; provenance?: Provenance };

export interface FlameFrame { name: string; depth: number; start: number; width: number; samples: number }
export interface DagNode { id: string; label: string; status: string; layer: number; order: number }

const clip = (s: string, n = MAX_CELL) => (s.length > n ? `${s.slice(0, n)}…` : s);
const cellText = (v: unknown): string => (v === null || v === undefined ? "" : typeof v === "string" ? clip(v) : clip(JSON.stringify(v) ?? ""));

/** Line diff (LCS) -> side-by-side rows. Inputs over MAX_DIFF_LINES lines are truncated (flagged). */
export function sideBySide(before: string, after: string): { rows: DiffRow[]; added: number; removed: number; truncated: boolean } {
  let a = before.split("\n");
  let b = after.split("\n");
  const truncated = a.length > MAX_DIFF_LINES || b.length > MAX_DIFF_LINES;
  a = a.slice(0, MAX_DIFF_LINES);
  b = b.slice(0, MAX_DIFF_LINES);
  // Trim a common prefix/suffix first so the O(n*m) table only covers the changed middle.
  let p = 0;
  while (p < a.length && p < b.length && a[p] === b[p]) p++;
  let s = 0;
  while (s < a.length - p && s < b.length - p && a[a.length - 1 - s] === b[b.length - 1 - s]) s++;
  const am = a.slice(p, a.length - s);
  const bm = b.slice(p, b.length - s);
  const ops: ("=" | "-" | "+")[] = [];
  const pairs: [number, number][] = [];
  if (am.length * bm.length <= 4_000_000) {
    const n = am.length;
    const m = bm.length;
    const L = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i][j] = am[i] === bm[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
    let i = 0;
    let j = 0;
    while (i < n || j < m) {
      if (i < n && j < m && am[i] === bm[j]) (ops.push("="), pairs.push([i++, j++]));
      else if (j < m && (i === n || L[i][j + 1] > L[i + 1][j])) (ops.push("+"), pairs.push([-1, j++]));
      else (ops.push("-"), pairs.push([i++, -1]));
    }
  } else {
    for (let i = 0; i < am.length; i++) (ops.push("-"), pairs.push([i, -1]));
    for (let j = 0; j < bm.length; j++) (ops.push("+"), pairs.push([-1, j]));
  }
  const rows: DiffRow[] = [];
  for (let k = 0; k < p; k++) rows.push({ left: k + 1, leftText: clip(a[k]), right: k + 1, rightText: clip(b[k]), kind: "same" });
  let added = 0;
  let removed = 0;
  // Pair a run of deletions with the following run of additions as changed lines.
  for (let k = 0; k < ops.length; ) {
    if (ops[k] === "=") {
      const [i, j] = pairs[k];
      rows.push({ left: p + i + 1, leftText: clip(am[i]), right: p + j + 1, rightText: clip(bm[j]), kind: "same" });
      k++;
      continue;
    }
    const dels: number[] = [];
    const adds: number[] = [];
    while (k < ops.length && ops[k] === "-") dels.push(pairs[k++][0]);
    while (k < ops.length && ops[k] === "+") adds.push(pairs[k++][1]);
    removed += dels.length;
    added += adds.length;
    for (let x = 0; x < Math.max(dels.length, adds.length); x++) {
      const i = dels[x];
      const j = adds[x];
      rows.push({
        left: i === undefined ? null : p + i + 1,
        leftText: i === undefined ? "" : clip(am[i]),
        right: j === undefined ? null : p + j + 1,
        rightText: j === undefined ? "" : clip(bm[j]),
        kind: i !== undefined && j !== undefined ? "chg" : i !== undefined ? "del" : "add",
      });
    }
  }
  for (let k = 0; k < s; k++) {
    const i = a.length - s + k;
    const j = b.length - s + k;
    rows.push({ left: i + 1, leftText: clip(a[i]), right: j + 1, rightText: clip(b[j]), kind: "same" });
  }
  return { rows, added, removed, truncated };
}

/** Builds a table model from {columns, rows} or an array of flat objects. */
export function tableModel(title: string, columns: string[], rows: unknown[][]): Extract<ToolCardModel, { type: "table" }> {
  const cols = columns.slice(0, MAX_COLS).map((c) => clip(String(c), 200));
  const body = rows.slice(0, MAX_ROWS).map((r) => cols.map((_, i) => cellText(r[i])));
  const numeric = cols.map((_, i) => rows.slice(0, MAX_ROWS).every((r) => r[i] === null || r[i] === undefined || typeof r[i] === "number"));
  return { type: "table", title, columns: cols, rows: body, numeric, hiddenRows: Math.max(0, rows.length - MAX_ROWS), hiddenCols: Math.max(0, columns.length - MAX_COLS) };
}

/** Stable sort of a table card by one column; numeric columns compare as numbers (empty last). */
export function sortTable(card: Extract<ToolCardModel, { type: "table" }>, col: number, dir: "asc" | "desc"): string[][] {
  if (!Number.isInteger(col) || col < 0 || col >= card.columns.length) throw new Error("no such column");
  const sign = dir === "asc" ? 1 : -1;
  const idx = card.rows.map((r, i) => [r, i] as const);
  idx.sort(([x, i], [y, j]) => {
    const a = x[col];
    const b = y[col];
    if (a === "" || b === "") return a === b ? i - j : a === "" ? 1 : -1;
    const c = card.numeric[col] ? Number(a) - Number(b) : a < b ? -1 : a > b ? 1 : 0;
    return c !== 0 ? c * sign : i - j;
  });
  return idx.map(([r]) => r);
}

/** Parses folded stacks ("a;b;c 12" per line) into counts; bad lines are skipped. */
export function parseFolded(text: string, into: Map<string, number> = new Map()): Map<string, number> {
  for (const line of text.split("\n").slice(0, 200_000)) {
    const m = /^(.+) (\d{1,12})$/.exec(line.trim());
    if (!m) continue;
    into.set(m[1], (into.get(m[1]) ?? 0) + Number(m[2]));
  }
  return into;
}

/** Flamegraph frames from stack counts: each frame has depth, start and width as fractions of all samples. */
export function flameFrames(stacks: Map<string, number>): { total: number; frames: FlameFrame[]; truncated: boolean } {
  interface Node { name: string; samples: number; kids: Map<string, Node> }
  const root: Node = { name: "all", samples: 0, kids: new Map() };
  for (const [stack, n] of [...stacks.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    root.samples += n;
    let cur = root;
    for (const fn of stack.split(";").slice(0, 128)) {
      let k = cur.kids.get(fn);
      if (!k) cur.kids.set(fn, (k = { name: clip(fn, 300), samples: 0, kids: new Map() }));
      k.samples += n;
      cur = k;
    }
  }
  const frames: FlameFrame[] = [];
  let truncated = false;
  const total = root.samples || 1;
  const walk = (node: Node, depth: number, start: number) => {
    if (frames.length >= MAX_FLAME_FRAMES) return void (truncated = true);
    frames.push({ name: node.name, depth, start: start / total, width: node.samples / total, samples: node.samples });
    let x = start;
    for (const k of node.kids.values()) {
      walk(k, depth + 1, x);
      x += k.samples;
    }
  };
  walk(root, 0, 0);
  return { total: root.samples, frames, truncated };
}

/** Layered DAG layout: layer = longest path from a root; nodes on a cycle are reported and put on layer 0. */
export function dagLayout(nodesIn: { id: string; label?: string; status?: string }[], edgesIn: { from: string; to: string }[]) {
  const nodes = nodesIn.slice(0, MAX_DAG_NODES).filter((n) => typeof n.id === "string" && n.id.length > 0 && n.id.length <= 128);
  const ids = new Set(nodes.map((n) => n.id));
  const edges = edgesIn.filter((e) => ids.has(e.from) && ids.has(e.to)).slice(0, MAX_DAG_NODES * 4);
  const indeg = new Map([...ids].map((i) => [i, 0]));
  const out = new Map([...ids].map((i) => [i, [] as string[]]));
  for (const e of edges) {
    indeg.set(e.to, (indeg.get(e.to) ?? 0) + 1);
    out.get(e.from)!.push(e.to);
  }
  const layer = new Map<string, number>();
  const queue = [...ids].filter((i) => indeg.get(i) === 0);
  for (const q of queue) layer.set(q, 0);
  // Kahn's algorithm: whatever is never dequeued sits on a cycle.
  for (let h = 0; h < queue.length; h++) {
    const n = queue[h];
    for (const t of out.get(n)!) {
      layer.set(t, Math.max(layer.get(t) ?? 0, layer.get(n)! + 1));
      indeg.set(t, indeg.get(t)! - 1);
      if (indeg.get(t) === 0) queue.push(t);
    }
  }
  const cyclic = [...ids].filter((i) => !queue.includes(i)).sort();
  const order = new Map<number, number>();
  const placed: DagNode[] = nodes.map((n) => {
    const l = cyclic.includes(n.id) ? 0 : layer.get(n.id) ?? 0;
    const o = order.get(l) ?? 0;
    order.set(l, o + 1);
    return { id: n.id, label: clip(String(n.label ?? n.id), 200), status: clip(String(n.status ?? ""), 40), layer: l, order: o };
  });
  return { nodes: placed, edges, cyclic, hiddenNodes: Math.max(0, nodesIn.length - MAX_DAG_NODES) };
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

/** Picks the card for a tool result. `tool` is the `server:tool` id; `result` is the parsed tool output. */
export function cardFor(tool: string, result: unknown): ToolCardModel {
  const title = clip(tool, 200);
  if (isObj(result)) {
    if (typeof result.before === "string" && typeof result.after === "string") {
      const d = sideBySide(result.before, result.after);
      return { type: "diff", title, path: clip(String(result.path ?? ""), 400), ...d, overlayId: typeof result.overlay_id === "string" ? clip(result.overlay_id, 128) : undefined };
    }
    if (Array.isArray(result.columns) && Array.isArray(result.rows) && result.rows.every(Array.isArray)) {
      return { ...tableModel(title, result.columns.map(String), result.rows as unknown[][]) };
    }
    if (typeof result.folded === "string") {
      return { type: "flame", title, ...flameFrames(parseFolded(result.folded)) };
    }
    if (Array.isArray(result.nodes) && Array.isArray(result.edges)) {
      return { type: "dag", title, ...dagLayout(result.nodes.filter(isObj) as { id: string }[], result.edges.filter(isObj) as { from: string; to: string }[]) };
    }
  }
  if (Array.isArray(result) && result.length > 0 && result.every(isObj)) {
    const cols: string[] = [];
    for (const r of result.slice(0, MAX_ROWS)) for (const k of Object.keys(r)) if (!cols.includes(k) && cols.length < MAX_COLS + 1) cols.push(k);
    const card = tableModel(title, cols, result.map((r) => cols.map((c) => r[c])));
    return { ...card, hiddenCols: Math.max(0, cols.length - MAX_COLS) };
  }
  const text = JSON.stringify(result, null, 2) ?? String(result);
  return { type: "json", title, text: text.slice(0, MAX_JSON_CHARS), truncated: text.length > MAX_JSON_CHARS };
}

/** Builds a card from a frame: payload is JSON (or folded text for `format: "folded"`); provenance is attached. */
export async function cardFromFrame(buf: Uint8Array): Promise<ToolCardModel> {
  const f = await decodeFrame(buf);
  const tool = typeof f.header.tool === "string" ? f.header.tool : "tool";
  const text = new TextDecoder("utf-8", { fatal: false }).decode(f.payload);
  const parsed: unknown = f.header.format === "folded" ? { folded: text } : JSON.parse(text);
  const card = cardFor(tool, parsed);
  const handle = typeof f.header.handle === "string" ? f.header.handle : undefined;
  // SECURITY: an art_<hash12> handle must match the payload digest (content addressing, CWE-345).
  const handleOk = handle === undefined || handle === `art_${f.payloadSha256.slice(0, 12)}`;
  return { ...card, provenance: { sha256: f.payloadSha256, handle, verified: handleOk } };
}

/* ----------------------------------------------------------------- actions */

export type CardAction =
  | { type: "sort"; column: number; dir: "asc" | "desc" }
  | { type: "open_task"; id: string }
  | { type: "copy" }
  | { type: "commit_overlay"; overlayId: string }
  | { type: "discard_overlay"; overlayId: string };

/**
 * Validates an action a click produced against the card it came from (deny by default). Returns the action to send
 * on, or throws. Overlay actions require a diff card that names that overlay; task opens require a node on the card.
 */
export function checkAction(card: ToolCardModel, action: CardAction): CardAction {
  switch (action.type) {
    case "copy":
      return action;
    case "sort":
      if (card.type !== "table" || !Number.isInteger(action.column) || action.column < 0 || action.column >= card.columns.length || (action.dir !== "asc" && action.dir !== "desc"))
        throw new Error("sort is not valid for this card");
      return action;
    case "open_task":
      if (card.type !== "dag" || !card.nodes.some((n) => n.id === action.id)) throw new Error("no such task node on this card");
      return action;
    case "commit_overlay":
    case "discard_overlay":
      if (card.type !== "diff" || !card.overlayId || card.overlayId !== action.overlayId) throw new Error("this card does not hold that overlay");
      if (action.type === "commit_overlay" && card.provenance && !card.provenance.verified) throw new Error("unverified result cannot be committed");
      return action;
    default:
      throw new Error("unknown card action");
  }
}

/** Live flamegraph: merges a new chunk of folded samples into the running counts and returns the new frames. */
export function mergeLive(counts: Map<string, number>, chunk: string) {
  parseFolded(chunk, counts);
  return flameFrames(counts);
}

/**
 * Picks the tool's own output out of a `/nexus/tools/execute` response ({summary, extracted_facts, ...}): a single
 * extracted fact object, else a JSON summary, else the whole response (shown as JSON).
 */
export function unwrapExecuteResult(r: unknown): unknown {
  if (!isObj(r)) return r;
  const facts = r.extracted_facts;
  if (Array.isArray(facts) && facts.length === 1 && (isObj(facts[0]) || Array.isArray(facts[0]))) return facts[0];
  if (typeof r.summary === "string" && r.summary.length <= 8 * 1024 * 1024) {
    const s = r.summary.trim();
    if (s.startsWith("{") || s.startsWith("[")) {
      try {
        return JSON.parse(s);
      } catch {
        /* not JSON: fall through */
      }
    }
  }
  return r;
}

/**
 * Whether a `/nexus/tools/execute` response says that the tool did its work. The proxy answers HTTP 200 also for a
 * tool that failed, was refused, or is held for the person's approval, with `success: false`. A call that the proxy's
 * own approval gate holds also says so in `status`, and a browser run that the proxy did not start says `started: false`.
 * @param r the response (untrusted).
 * @returns ok, and otherwise why, in at most 2,000 characters, for a toast or a macro's step.
 * Security: a call that did not run must never be shown, recorded or built on as if it had (CWE-451, CWE-754).
 */
export function executeOutcome(r: unknown): { ok: true } | { ok: false; error: string } {
  if (!isObj(r) || r.success === true) return { ok: true };
  if (r.status === "approval_required") return { ok: false, error: "The proxy's approval gate is holding this call until a person approves it, so it did not run." };
  if (r.success !== false && r.started !== false) return { ok: true };
  if (r.error === "approval_required") return { ok: false, error: "This tool is set to \"Ask me first\" and the MCP gateway is holding the call, so it did not run." };
  const text = [r.error, r.summary].find((t): t is string => typeof t === "string" && t.trim() !== "");
  return { ok: false, error: (text ?? "The tool did not finish and gave no reason.").slice(0, 2000) };
}
