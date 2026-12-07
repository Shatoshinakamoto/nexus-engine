/**
 * File: claude-ui/src/lib/generationForm.ts
 * Purpose: Turns the runtime's neutral generation-parameter schema (`GET /nexus/generation/schema`, registry
 *          `registry/unx-generation-params.json`, task UNX-API-13) into form fields, and checks values typed into that
 *          form before anything is sent. This is the desktop half of UNX-API-13 (requirement DR-34 handed over by
 *          UNX-DSK-03): one form built from the schema, never a hand-kept list of parameters.
 * Inputs:  the schema JSON from the runtime (untrusted: it crosses the HTTP boundary), a task id, a backend id and the
 *          person's typed values.
 * Outputs: plain field descriptors and per-field error strings; nothing is executed or rendered as HTML.
 * Security: every schema field is type-checked and bounded before use (CWE-20); unknown parameter types are dropped,
 *          never guessed; numbers must be finite and inside the schema's range; names must come from the schema's own
 *          sampler/scheduler registry (an allow-list), so the form can never send a name the runtime does not know;
 *          string values are capped at the schema's `max_bytes` (UTF-8 bytes, CWE-400). The runtime re-validates
 *          everything server-side (deny by default, ASVS V5.1). No dependencies beyond the TypeScript standard library.
 */

/** One form field derived from the schema. */
export interface GenField {
  id: string;
  type: "integer" | "number" | "string" | "name" | "string-list";
  meaning: string;
  min?: number;
  max?: number;
  maxBytes?: number;
  /** Most entries in a `string-list` field. */
  maxItems?: number;
  /** Allowed names for a `name` field (from the schema's sampler or scheduler registry). */
  options?: string[];
  /** True when the chosen backend maps this parameter; false means the runtime will refuse or ignore it. */
  supported: boolean;
}

/** A backend's declared support, as the schema reports it. */
export interface GenBackend {
  id: string;
  mapped: string[];
  notes: string;
}

/** The parsed schema: tasks with their fields (support not yet applied) and the backends. */
export interface GenSchema {
  tasks: Record<string, { params: Omit<GenField, "supported">[] }>;
  backends: GenBackend[];
}

type Obj = Record<string, unknown>;
const asObj = (v: unknown): Obj | undefined => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : undefined);
const asStr = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);
const asNum = (v: unknown): number | undefined => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
const asArr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
// The schema's own type words; `string[]` becomes the form's comma-separated `string-list`.
const TYPES: Record<string, GenField["type"]> = { integer: "integer", number: "number", string: "string", name: "name", "string[]": "string-list" };
// SECURITY: ids are shown and sent as JSON keys only; keep them to a plain charset (CWE-20).
const ID = /^[a-z0-9_.+-]{1,64}$/i;
const MAX_FIELDS = 64;
const MAX_TASKS = 32;

/**
 * Parses the runtime's schema answer. Returns `undefined` when it is not an object with tasks.
 * Malformed entries are skipped, never thrown on.
 */
export function parseGenSchema(raw: unknown): GenSchema | undefined {
  const d = asObj(raw);
  const tasksRaw = asObj(d?.tasks);
  if (!d || !tasksRaw) return undefined;
  const registry = (key: "samplers" | "schedulers") =>
    asArr(d[key])
      .map((x) => asStr(asObj(x)?.id))
      .filter((x): x is string => Boolean(x && ID.test(x)));
  const regs = { samplers: registry("samplers"), schedulers: registry("schedulers") };
  const tasks: GenSchema["tasks"] = {};
  for (const [task, body] of Object.entries(tasksRaw).slice(0, MAX_TASKS)) {
    if (!ID.test(task)) continue;
    const t = asObj(body);
    const taskNames = {
      samplers: asArr(t?.samplers).filter((x): x is string => typeof x === "string"),
      schedulers: asArr(t?.schedulers).filter((x): x is string => typeof x === "string"),
    };
    const params: Omit<GenField, "supported">[] = [];
    for (const p of asArr(t?.params).slice(0, MAX_FIELDS)) {
      const o = asObj(p);
      const id = asStr(o?.id);
      const type = asStr(o?.type);
      if (!o || !id || !ID.test(id) || !type || !Object.hasOwn(TYPES, type)) continue;
      const range = asObj(o.range) ?? {};
      const field: Omit<GenField, "supported"> = { id, type: TYPES[type], meaning: (asStr(o.meaning) ?? "").slice(0, 200) };
      const min = asNum(range.min);
      const max = asNum(range.max);
      if (min !== undefined) field.min = min;
      if (max !== undefined) field.max = max;
      const mb = asNum(range.max_bytes);
      if (mb !== undefined && mb > 0) field.maxBytes = Math.min(mb, 1 << 20);
      const mi = asNum(range.max_items);
      if (mi !== undefined && mi > 0) field.maxItems = Math.min(mi, 256);
      const reg = asStr(range.registry);
      // A `name` without a registry (for example a voice name) is free text bounded by `max_bytes`.
      if (type === "name" && !reg) field.type = "string";
      if (type === "name" && reg) {
        // The task's own list narrows the registry when it names one; otherwise the whole registry is allowed.
        const all = reg === "samplers" || reg === "schedulers" ? regs[reg] : [];
        const narrowed = reg === "samplers" || reg === "schedulers" ? taskNames[reg] : [];
        field.options = narrowed.length ? all.filter((n) => narrowed.includes(n)) : all;
        if (!field.options.length && narrowed.length) field.options = narrowed.filter((n) => ID.test(n));
      }
      params.push(field);
    }
    tasks[task] = { params };
  }
  const backends: GenBackend[] = asArr(d.backend_support)
    .map(asObj)
    .filter((b): b is Obj => Boolean(b && asStr(b.backend_id) && ID.test(String(b.backend_id))))
    .map((b) => ({
      id: String(b.backend_id),
      mapped: asArr(b.mapped_params).filter((x): x is string => typeof x === "string"),
      notes: (asStr(b.notes) ?? "").slice(0, 400),
    }));
  return { tasks, backends };
}

/**
 * The form fields for one task, each marked with whether the chosen backend maps it.
 * With no backend chosen every field is marked supported (the schema alone).
 */
export function fieldsFor(schema: GenSchema, task: string, backendId?: string): GenField[] {
  const t = schema.tasks[task];
  if (!t) return [];
  const backend = schema.backends.find((b) => b.id === backendId);
  return t.params.map((p) => ({ ...p, supported: backend ? backend.mapped.includes(p.id) : true }));
}

const utf8Bytes = (s: string) => new TextEncoder().encode(s).length;

/**
 * Checks typed values against the fields. Empty values are allowed (the runtime default applies).
 * Returns a map of field id to a short error; an empty map means the values may be sent.
 * Security: allow-list validation at the trust boundary (CWE-20); string size capped (CWE-400).
 */
export function validateGenValues(fields: GenField[], values: Record<string, string>): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const f of fields) {
    const raw = (values[f.id] ?? "").trim();
    if (!raw) continue;
    if (!f.supported) {
      errors[f.id] = "The chosen backend does not use this setting";
      continue;
    }
    if (f.type === "integer" || f.type === "number") {
      if (!/^-?\d+(\.\d+)?$/.test(raw)) {
        errors[f.id] = "Enter a number";
        continue;
      }
      const n = Number(raw);
      if (!Number.isFinite(n) || (f.type === "integer" && !Number.isInteger(n))) {
        errors[f.id] = f.type === "integer" ? "Enter a whole number" : "Enter a number";
      } else if (f.min !== undefined && n < f.min) {
        errors[f.id] = `At least ${f.min}`;
      } else if (f.max !== undefined && n > f.max) {
        errors[f.id] = `At most ${f.max}`;
      }
    } else if (f.type === "name") {
      if (!(f.options ?? []).includes(raw)) errors[f.id] = "Pick a name from the list";
    } else if (f.type === "string-list") {
      const items = raw.split(",").map((s) => s.trim()).filter(Boolean);
      if (f.maxItems !== undefined && items.length > f.maxItems) errors[f.id] = `At most ${f.maxItems} entries`;
      else if (items.some((s) => utf8Bytes(s) > 256)) errors[f.id] = "Each entry at most 256 bytes";
    } else if (f.maxBytes !== undefined && utf8Bytes(raw) > f.maxBytes) {
      errors[f.id] = `At most ${f.maxBytes} bytes`;
    }
  }
  return errors;
}

/**
 * Builds the request fields from valid typed values: numbers as numbers, lists split on commas, empty values left out
 * so the runtime default applies. Call only when `validateGenValues` returned no errors.
 */
export function genRequestBody(fields: GenField[], values: Record<string, string>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const f of fields) {
    const raw = (values[f.id] ?? "").trim();
    if (!raw || !f.supported) continue;
    if (f.type === "integer" || f.type === "number") out[f.id] = Number(raw);
    else if (f.type === "string-list") out[f.id] = raw.split(",").map((s) => s.trim()).filter(Boolean);
    else out[f.id] = raw;
  }
  return out;
}
