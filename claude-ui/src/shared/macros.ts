/**
 * File: claude-ui/src/shared/macros.ts
 * Purpose: Tool workflow recorder for NEXUS Desktop (fourth mode CAP-320). Tool calls the person runs in the
 *          Tools view are recorded; "Save as macro" turns them into a sealed, parameterized `nxmacro/1` DAG that
 *          the Workflows view shows as a graph with a parameter form and runs with one click. The format is the
 *          same one crates/nexus-proxy/src/mcp_nx/macros.rs writes and reads, so a macro recorded on either side
 *          opens on the other.
 *            - Only calls that succeeded are recorded.
 *            - A later argument that is exactly a string field of an earlier result (the person copied it across)
 *              becomes a `{"$ref": "step:sN#jsonpath:$.field"}` edge, so the replay pipes the new value through.
 *            - Chosen literal values become `{{param}}` placeholders.
 *            - Every tool is pinned with the same fingerprint as the Rust side:
 *              SHA-256(canonical {"name", "description", "inputSchema"}).
 *            - The body is sealed with SHA-256 over its canonical JSON.
 * Inputs: tool calls and results from the proxy (untrusted), macro JSON pasted or imported (untrusted).
 * Outputs: Macro objects, DAG view data, step-by-step run results.
 * Security:
 *  - parseMacro checks the seal before any field is used (CWE-345), then the format, identifiers, that every
 *    step depends only on EARLIER steps (no cycles), that every `step:` reference has an edge, that every tool
 *    is pinned and every placeholder is a declared parameter (CWE-20).
 *  - Placeholders are substituted as JSON values, never evaluated (CWE-94); jsonpath is a small fixed subset.
 *  - Running re-checks each tool's pin against the CURRENT tool list (rug-pull defence) and executes each step
 *    through the caller's `exec`, which in the app is bridge.proxy.call("toolsExecute"): the shell confirms
 *    privileged tools in a native dialog and the proxy applies its own policy, so a macro never bypasses
 *    either (NIST AC-3, defence in depth).
 *  - Caps on steps, parameters, macro size and nesting (CWE-400, CWE-674).
 * Dependencies: shared/canonical.ts, Web Crypto (crypto.subtle) for SHA-256; no third-party packages.
 */

import { canonicalJson } from "./canonical";

export const MACRO_FORMAT = "nxmacro/1";
export const MAX_MACRO_STEPS = 256;
export const MAX_MACRO_PARAMS = 32;
export const MAX_MACRO_BYTES = 1024 * 1024;
const MAX_DEPTH = 32;
/** Copied values shorter than this are not auto-linked (too likely to be a coincidence). */
const MIN_LINK_CHARS = 8;

export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

export interface MacroStep {
  id: string;
  tool: string;
  args: Json;
  after: string[];
}

export interface Macro {
  name: string;
  /** Parameter -> default (null = required). */
  params: Record<string, Json>;
  steps: MacroStep[];
  /** Tool id -> schema fingerprint at record time. */
  pins: Record<string, string>;
}

/** The parts of a tool card the fingerprint covers. */
export interface PinnableTool {
  id: string;
  tool_name: string;
  description: string;
  input_schema: Json;
}

const IDENT = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/;
const TOOL_ID = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}:[A-Za-z0-9_][A-Za-z0-9_./-]{0,127}$/;
export const validIdent = (s: unknown): s is string => typeof s === "string" && IDENT.test(s);

const isObj = (v: unknown): v is Record<string, Json> => typeof v === "object" && v !== null && !Array.isArray(v);

async function sha256Hex(text: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  return Array.from(d, (x) => x.toString(16).padStart(2, "0")).join("");
}

/** Same fingerprint as mcp_nx::pinning::fingerprint. */
export function fingerprint(t: PinnableTool): Promise<string> {
  return sha256Hex(canonicalJson({ name: t.tool_name, description: t.description, inputSchema: t.input_schema }));
}

function body(m: Macro): Json {
  return {
    format: MACRO_FORMAT,
    name: m.name,
    params: m.params,
    steps: m.steps.map((s) => ({ id: s.id, tool: s.tool, args: s.args, after: s.after })),
    pins: m.pins,
  };
}

/** Sealed JSON form `{"macro": body, "sha256": seal}`. */
export async function sealMacro(m: Macro): Promise<{ macro: Json; sha256: string }> {
  const b = body(m);
  return { macro: b, sha256: await sha256Hex(canonicalJson(b)) };
}

function walk(v: Json, depth: number, f: (v: Json) => void): void {
  if (depth > MAX_DEPTH) throw new Error("macro arguments nest too deeply");
  f(v);
  if (Array.isArray(v)) v.forEach((x) => walk(x, depth + 1, f));
  else if (isObj(v)) Object.values(v).forEach((x) => walk(x, depth + 1, f));
}

function stepRefs(args: Json): Set<string> {
  const out = new Set<string>();
  walk(args, 0, (v) => {
    if (isObj(v) && typeof v.$ref === "string" && v.$ref.startsWith("step:")) out.add(v.$ref.slice(5).split("#")[0] ?? "");
  });
  return out;
}

function placeholders(args: Json): Set<string> {
  const out = new Set<string>();
  walk(args, 0, (v) => {
    if (typeof v !== "string") return;
    for (const m of v.matchAll(/\{\{([^{}]{1,64})\}\}/g)) out.add(m[1] ?? "");
  });
  return out;
}

/**
 * Parses and validates sealed macro JSON (text from a file, a paste, or the Rust recorder).
 * @throws Error with a plain-words reason; nothing is returned unless every check passed.
 */
export async function parseMacro(text: string): Promise<Macro> {
  if (text.length > MAX_MACRO_BYTES) throw new Error("macro is larger than 1 MiB");
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw new Error("macro is not JSON");
  }
  if (!isObj(v) || !isObj(v.macro)) throw new Error("macro body is missing");
  const b = v.macro;
  // SECURITY: integrity seal before any field is trusted (CWE-345).
  if (v.sha256 !== (await sha256Hex(canonicalJson(b)))) throw new Error("macro seal does not match (it was changed)");
  if (b.format !== MACRO_FORMAT) throw new Error("not an nxmacro/1 macro");
  if (!validIdent(b.name)) throw new Error("bad macro name");
  if (!isObj(b.params) || !isObj(b.pins) || !Array.isArray(b.steps)) throw new Error("macro shape");
  const params = b.params;
  if (Object.keys(params).length > MAX_MACRO_PARAMS || !Object.keys(params).every(validIdent)) throw new Error("bad parameters");
  const pins: Record<string, string> = {};
  for (const [k, p] of Object.entries(b.pins)) {
    if (typeof p !== "string") throw new Error("bad pin");
    pins[k] = p;
  }
  if (b.steps.length === 0 || b.steps.length > MAX_MACRO_STEPS) throw new Error("bad step count");
  const seen = new Set<string>();
  const used = new Set<string>();
  const steps: MacroStep[] = [];
  for (const s of b.steps) {
    if (!isObj(s) || !validIdent(s.id)) throw new Error("bad step id");
    if (typeof s.tool !== "string" || !TOOL_ID.test(s.tool)) throw new Error("bad step tool");
    if (!(s.tool in pins)) throw new Error(`${s.tool} is not pinned`);
    if (!Array.isArray(s.after) || !s.after.every((a): a is string => typeof a === "string")) throw new Error("bad step dependencies");
    // SECURITY: a step may only depend on EARLIER steps, so the graph is acyclic.
    if (s.after.some((a) => !seen.has(a))) throw new Error(`step ${s.id} depends on an unknown or later step`);
    if (!("args" in s)) throw new Error("step arguments missing");
    const args = s.args;
    for (const r of stepRefs(args)) if (!s.after.includes(r)) throw new Error(`step ${s.id} uses ${r} without a dependency`);
    placeholders(args).forEach((p) => used.add(p));
    if (seen.has(s.id)) throw new Error("duplicate step id");
    seen.add(s.id);
    steps.push({ id: s.id, tool: s.tool, args, after: [...s.after] });
  }
  for (const u of used) if (!(u in params)) throw new Error(`undefined parameter ${u}`);
  return { name: b.name, params: { ...params }, steps, pins };
}

/* ----------------------------------------------------------------- recording */

interface Recorded {
  tool: string;
  args: Json;
  result: unknown;
}

/** Records successful tool calls made in the desktop. */
export class MacroRecorder {
  private calls: Recorded[] = [];

  get length(): number {
    return this.calls.length;
  }

  /** Records one call; failed calls are dropped. Returns the step id or null. */
  record(tool: string, args: Json, ok: boolean, result: unknown): string | null {
    if (!ok) return null;
    if (this.calls.length >= MAX_MACRO_STEPS) throw new Error("a macro can have at most 256 steps");
    if (!TOOL_ID.test(tool)) throw new Error("bad tool id");
    this.calls.push({ tool, args: structuredClone(args), result });
    return `s${this.calls.length}`;
  }

  clear(): void {
    this.calls = [];
  }

  /**
   * Builds the macro: links copied values to earlier results, turns chosen literals into parameters and pins
   * every tool from the current tool list.
   * @param params parameter name -> the literal value used while recording
   * @param tools current tool list (to pin)
   */
  async finish(name: string, params: Record<string, Json>, tools: readonly PinnableTool[]): Promise<Macro> {
    if (!validIdent(name)) throw new Error("macro name: letters, digits, _ . - (max 64)");
    const names = Object.keys(params);
    if (names.length > MAX_MACRO_PARAMS || !names.every(validIdent)) throw new Error("bad parameter names");
    if (this.calls.length === 0) throw new Error("nothing recorded yet");
    const steps: MacroStep[] = [];
    const pins: Record<string, string> = {};
    for (const [i, c] of this.calls.entries()) {
      const after = new Set<string>();
      let args = linkCopies(c.args, this.calls.slice(0, i), after, 0);
      args = parameterize(args, params, 0);
      steps.push({ id: `s${i + 1}`, tool: c.tool, args, after: [...after].sort() });
      if (!(c.tool in pins)) {
        const t = tools.find((x) => x.id === c.tool);
        if (!t) throw new Error(`${c.tool} is no longer in the tool list`);
        pins[c.tool] = await fingerprint(t);
      }
    }
    return { name, params: Object.fromEntries(names.map((n) => [n, null])), steps, pins };
  }
}

function linkCopies(v: Json, earlier: Recorded[], after: Set<string>, depth: number): Json {
  if (depth > MAX_DEPTH) throw new Error("arguments nest too deeply");
  if (typeof v === "string" && v.length >= MIN_LINK_CHARS) {
    // Latest earlier result wins: that is the value the person most likely copied.
    for (let i = earlier.length - 1; i >= 0; i--) {
      const r = earlier[i]?.result;
      if (!isObj(r)) continue;
      const key = Object.keys(r).find((k) => /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(k) && r[k] === v);
      if (key) {
        after.add(`s${i + 1}`);
        return { $ref: `step:s${i + 1}#jsonpath:$.${key}` };
      }
    }
    return v;
  }
  if (Array.isArray(v)) return v.map((x) => linkCopies(x, earlier, after, depth + 1));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, linkCopies(x, earlier, after, depth + 1)]));
  return v;
}

function parameterize(v: Json, params: Record<string, Json>, depth: number): Json {
  if (depth > MAX_DEPTH) throw new Error("arguments nest too deeply");
  for (const [n, lit] of Object.entries(params)) if (canonicalJson(v) === canonicalJson(lit)) return `{{${n}}}`;
  if (Array.isArray(v)) return v.map((x) => parameterize(x, params, depth + 1));
  if (isObj(v)) {
    if (typeof v.$ref === "string" && Object.keys(v).length === 1) return v;
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, parameterize(x, params, depth + 1)]));
  }
  return v;
}

/* ----------------------------------------------------------------- running */

/** Substitutes `{{param}}` placeholders (a whole-string placeholder takes the JSON value as is). */
export function substitute(v: Json, params: Record<string, Json>, depth = 0): Json {
  if (depth > MAX_DEPTH) throw new Error("arguments nest too deeply");
  if (typeof v === "string") {
    const whole = /^\{\{([^{}]{1,64})\}\}$/.exec(v);
    if (whole) {
      const p = params[whole[1] ?? ""];
      if (p === undefined) throw new Error(`parameter ${whole[1]} missing`);
      return p;
    }
    // SECURITY: inline substitution only for scalars; values are inserted as text, never evaluated (CWE-94).
    return v.replace(/\{\{([^{}]{1,64})\}\}/g, (_, n: string) => {
      const p = params[n];
      if (typeof p === "string" || typeof p === "number" || typeof p === "boolean") return String(p);
      throw new Error(`parameter ${n} cannot be inlined`);
    });
  }
  if (Array.isArray(v)) return v.map((x) => substitute(x, params, depth + 1));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, substitute(x, params, depth + 1)]));
  return v;
}

/** Fixed jsonpath subset: `$`, `.key`, `[index]`. */
export function jsonPath(doc: unknown, path: string): Json {
  if (!path.startsWith("$") || path.length > 256) throw new Error("bad jsonpath");
  let cur: unknown = doc;
  const re = /\.([A-Za-z_][A-Za-z0-9_-]*)|\[(\d{1,6})\]/gy;
  re.lastIndex = 1;
  while (re.lastIndex < path.length) {
    const m = re.exec(path);
    if (!m) throw new Error("bad jsonpath");
    if (m[1] !== undefined) cur = isObj(cur) ? cur[m[1]] : undefined;
    else cur = Array.isArray(cur) ? cur[Number(m[2])] : undefined;
    if (cur === undefined) throw new Error(`jsonpath ${path} matches nothing`);
  }
  return cur as Json;
}

/** Replaces `{"$ref": "step:sN[#jsonpath:...]"}` with values from earlier step results. */
export function bindSteps(v: Json, outputs: ReadonlyMap<string, unknown>, depth = 0): Json {
  if (depth > MAX_DEPTH) throw new Error("arguments nest too deeply");
  if (isObj(v) && Object.keys(v).length === 1 && typeof v.$ref === "string" && v.$ref.startsWith("step:")) {
    const [step = "", frag] = v.$ref.slice(5).split("#", 2);
    if (!outputs.has(step)) throw new Error(`step ${step} has no output`);
    const out = outputs.get(step);
    if (frag === undefined) return out as Json;
    if (!frag.startsWith("jsonpath:")) throw new Error("unsupported step reference");
    return jsonPath(out, frag.slice(9));
  }
  if (Array.isArray(v)) return v.map((x) => bindSteps(x, outputs, depth + 1));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, bindSteps(x, outputs, depth + 1)]));
  return v;
}

export interface MacroStepRun {
  id: string;
  tool: string;
  args: Json;
  ok: boolean;
  result?: unknown;
  error?: string;
}

/**
 * Runs the macro one step at a time in recorded (topological) order.
 * @param exec runs one tool call (in the app: bridge.proxy.call("toolsExecute")) and returns its JSON result
 * @param tools the current tool list, to check pins before anything runs
 * @param onStep progress callback
 * @returns every step run; stops at the first failure
 */
export async function runMacro(
  m: Macro,
  params: Record<string, Json>,
  tools: readonly PinnableTool[],
  exec: (tool: string, args: Json) => Promise<unknown>,
  onStep?: (r: MacroStepRun) => void,
): Promise<MacroStepRun[]> {
  const full: Record<string, Json> = { ...m.params };
  for (const [k, v] of Object.entries(params)) {
    if (!(k in full)) throw new Error(`unknown parameter ${k}`);
    full[k] = v;
  }
  const missing = Object.entries(full).find(([, v]) => v === null || v === "");
  if (missing) throw new Error(`parameter ${missing[0]} is required`);
  // SECURITY: every tool must be exactly the one recorded, checked BEFORE the first step runs (rug-pull defence).
  for (const [tool, pin] of Object.entries(m.pins)) {
    const t = tools.find((x) => x.id === tool);
    if (!t) throw new Error(`${tool} is not available any more`);
    if ((await fingerprint(t)) !== pin) throw new Error(`${tool} changed since the macro was recorded; record it again`);
  }
  const outputs = new Map<string, unknown>();
  const runs: MacroStepRun[] = [];
  for (const s of m.steps) {
    const args = bindSteps(substitute(s.args, full), outputs);
    let r: MacroStepRun;
    try {
      const result = await exec(s.tool, args);
      outputs.set(s.id, result);
      r = { id: s.id, tool: s.tool, args, ok: true, result };
    } catch (e) {
      r = { id: s.id, tool: s.tool, args, ok: false, error: e instanceof Error ? e.message : String(e) };
    }
    runs.push(r);
    onStep?.(r);
    if (!r.ok) break;
  }
  return runs;
}

/** Graph data for the DAG card (shared/tool-cards.ts dagLayout). */
export function macroGraph(m: Macro, status: ReadonlyMap<string, string> = new Map()) {
  return {
    nodes: m.steps.map((s) => ({ id: s.id, label: `${s.id} ${s.tool}`, status: status.get(s.id) ?? "pending" })),
    edges: m.steps.flatMap((s) => s.after.map((a) => ({ from: a, to: s.id }))),
  };
}

/* ----------------------------------------------------------------- desktop session */

/** The desktop's one recorder: Tools records into it while `on`, Workflows › Macros saves it. */
export const desktopRecording: { on: boolean; recorder: MacroRecorder } = { on: false, recorder: new MacroRecorder() };

/** Maps a proxy tool card to the fields the pin covers (description = the card's published purpose). */
export function pinnableFromCard(c: { id: string; one_line_purpose: string; full_schema_json: string }): PinnableTool {
  let schema: Json = {};
  try {
    const s = JSON.parse(c.full_schema_json) as unknown;
    // The proxy stores either the bare input schema or {"inputSchema": ...}.
    schema = (isObj(s) && isObj(s.inputSchema) ? s.inputSchema : s) as Json;
  } catch {
    schema = {};
  }
  return { id: c.id, tool_name: c.id.split(":").slice(1).join(":"), description: c.one_line_purpose, input_schema: schema };
}
