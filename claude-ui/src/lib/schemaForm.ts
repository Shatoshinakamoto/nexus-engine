/**
 * File: claude-ui/src/lib/schemaForm.ts
 * Purpose: Turns a tool's JSON Schema into form fields, and the form back into the JSON arguments of a call (roadmap
 *          UIX-08). Used by Tools › Run and by every workflow step, which asked for raw JSON before. Handles text,
 *          numbers, yes/no, fixed choices, lists and nested groups; a part that no form can show (free objects, `$ref`,
 *          several unlike types) becomes one JSON box for that part only.
 * Inputs: the schema (from a tool server: untrusted) and the arguments as JSON text (typed by the person).
 * Outputs: plain field descriptors, form text and arguments. The gateway and the tool still check the call themselves.
 * Security: the schema only decides which boxes are drawn. It is walked with a depth limit and a limit on fields, choices
 *           and text length, so a hostile schema cannot hang the page (CWE-400, CWE-674); its `pattern` is never run
 *           (CWE-1333); arguments are built with own properties only, so a field called `__proto__` cannot change an
 *           object's prototype (CWE-1321); all of its text is drawn by React as text (CWE-79).
 */

import type { Choice } from "./pickers";

export type FieldKind = "text" | "number" | "integer" | "boolean" | "choice" | "list" | "group" | "json";

/** One form field. `path` is its address in the arguments and its key in the form text. */
export interface FormField {
  path: string;
  name: string;
  label: string;
  kind: FieldKind;
  required: boolean;
  description: string;
  /** The value the tool uses when the box stays empty, for the placeholder. Never sent by the form. */
  fallback?: string;
  choices?: Choice[];
  min?: number;
  max?: number;
  maxLength?: number;
  /** For a list: what each entry is. */
  item?: "text" | "number" | "integer";
  /** For a group. */
  fields?: FormField[];
}

/** The text in each box, by field path. */
export type FormText = Record<string, string>;

const MAX_DEPTH = 4;
const MAX_FIELDS = 200;
const MAX_CHOICES = 500;
/** Longest arguments text accepted, the same limit Tools › Run had. */
export const MAX_ARGS_CHARS = 256 * 1024;
const SEP = "\u001f";

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => v !== null && typeof v === "object" && !Array.isArray(v);
const text = (v: unknown, max: number): string => (typeof v === "string" ? v.slice(0, max) : "");
const finite = (v: unknown): number | undefined => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
const isScalar = (v: unknown): v is string | number | boolean => ["string", "number", "boolean"].includes(typeof v);

/** `max_results` and `maxResults` become "Max results". */
export function labelOf(name: string): string {
  const words = name.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/[_-]+/g, " ").trim();
  return words ? words[0].toUpperCase() + words.slice(1).toLowerCase() : name;
}

/** Reads through `anyOf: [X, null]` and `type: ["string", "null"]`, the usual ways to write "optional". */
function plain(schema: Obj): Obj {
  for (const k of ["anyOf", "oneOf"] as const) {
    const parts = schema[k];
    if (!Array.isArray(parts)) continue;
    const real = parts.filter((p) => isObj(p) && p.type !== "null");
    if (real.length === 1) return { ...(real[0] as Obj), ...(schema.description ? { description: schema.description } : {}), ...(schema.default !== undefined ? { default: schema.default } : {}) };
  }
  if (Array.isArray(schema.type)) {
    const real = schema.type.filter((t) => t !== "null");
    if (real.length === 1) return { ...schema, type: real[0] };
  }
  return schema;
}

function field(name: string, raw: unknown, required: boolean, parent: string, depth: number, budget: { left: number }): FormField | null {
  if (budget.left-- <= 0) return null;
  const s = isObj(raw) ? plain(raw) : {};
  const base = {
    path: parent ? `${parent}${SEP}${name}` : name,
    name,
    label: text(s.title, 80) || labelOf(name),
    required,
    description: text(s.description, 600),
    ...(isScalar(s.default) ? { fallback: String(s.default).slice(0, 80) } : {}),
  };
  if (Array.isArray(s.enum) && s.enum.length > 0 && s.enum.length <= MAX_CHOICES && s.enum.every((v) => typeof v === "string")) {
    return { ...base, kind: "choice", choices: s.enum.map((v) => ({ value: v as string })) };
  }
  switch (s.type) {
    case "string":
      return { ...base, kind: "text", maxLength: finite(s.maxLength) };
    case "integer":
    case "number":
      return { ...base, kind: s.type, min: finite(s.minimum), max: finite(s.maximum) };
    case "boolean":
      return { ...base, kind: "boolean" };
    case "array": {
      const it = isObj(s.items) ? plain(s.items) : {};
      if (it.type === "integer" || it.type === "number") return { ...base, kind: "list", item: it.type };
      if (it.type !== "string") return { ...base, kind: "json" };
      const fixed = Array.isArray(it.enum) && it.enum.every((v) => typeof v === "string") ? (it.enum as string[]).slice(0, MAX_CHOICES) : undefined;
      return { ...base, kind: "list", item: "text", ...(fixed ? { choices: fixed.map((value) => ({ value })) } : {}) };
    }
    case "object":
      if (depth < MAX_DEPTH && isObj(s.properties) && Object.keys(s.properties).length > 0) {
        return { ...base, kind: "group", fields: props(s, base.path, depth + 1, budget) };
      }
      return { ...base, kind: "json" };
    default:
      return { ...base, kind: s.type === undefined && Object.keys(s).every((k) => ["title", "description", "default"].includes(k)) ? "text" : "json" };
  }
}

function props(schema: Obj, parent: string, depth: number, budget: { left: number }): FormField[] {
  const required = new Set(Array.isArray(schema.required) ? schema.required : []);
  const out: FormField[] = [];
  for (const [name, raw] of Object.entries(isObj(schema.properties) ? schema.properties : {})) {
    const f = field(name, raw, required.has(name), parent, depth, budget);
    if (f) out.push(f);
  }
  // What must be filled in comes first; the order of the schema is kept otherwise.
  return out.sort((a, b) => Number(b.required) - Number(a.required));
}

/**
 * The form fields of a tool.
 * @param schema The schema as JSON text or as an object.
 * @returns The fields, an empty list for a tool without arguments, or `null` when the schema cannot be read or is too
 *          large for a form; the caller then shows the JSON box.
 */
export function formFields(schema: unknown): FormField[] | null {
  let s = schema;
  if (typeof s === "string") {
    try {
      s = JSON.parse(s);
    } catch {
      return null;
    }
  }
  if (!isObj(s)) return null;
  if (s.properties === undefined) return s.type === "object" && s.additionalProperties !== true ? [] : null;
  const budget = { left: MAX_FIELDS };
  const fields = props(s, "", 1, budget);
  return budget.left < 0 ? null : fields;
}

/** Parses arguments text. Anything other than a JSON object within the size limit gives an error text. */
export function parseArgs(json: string): Obj | string {
  if (json.length > MAX_ARGS_CHARS) return "Arguments are larger than 256 KiB";
  if (json.trim() === "") return {};
  try {
    const v: unknown = JSON.parse(json);
    return isObj(v) ? v : "Arguments must be a JSON object";
  } catch {
    return "Arguments are not valid JSON";
  }
}

/** Own property only: `constructor` or `__proto__` of a plain object is never mistaken for a value. */
const own = (o: unknown, k: string): unknown => (isObj(o) && Object.hasOwn(o, k) ? o[k] : undefined);

/** Sets an own property whatever its name, so `__proto__` is a plain entry (CWE-1321). */
const put = (o: Obj, k: string, value: unknown) => Object.defineProperty(o, k, { value, enumerable: true, configurable: true, writable: true });

/** The text each box shows for the given arguments. */
export function textFrom(fields: readonly FormField[], args: Obj): FormText {
  const out: FormText = {};
  const walk = (fs: readonly FormField[], at: unknown) => {
    for (const f of fs) {
      const v = own(at, f.name);
      if (f.kind === "group") walk(f.fields ?? [], v);
      else if (v === undefined || v === null) put(out, f.path, "");
      else if (f.kind === "list" && Array.isArray(v) && v.every(isScalar)) put(out, f.path, v.join("\n"));
      else if (isScalar(v) && f.kind !== "json") put(out, f.path, String(v));
      else put(out, f.path, JSON.stringify(v, null, 2));
    }
  };
  walk(fields, args);
  return out;
}

/** Splits a list box: one entry per line; a list of numbers or of fixed choices may also use commas. */
function entries(f: FormField, raw: string): string[] {
  return raw.split(f.item === "text" && !f.choices ? /\n/ : /[\n,]/).map((x) => x.trim()).filter(Boolean);
}

function numberOf(raw: string, f: FormField, whole: boolean): number | string {
  const n = Number(raw.trim());
  if (!Number.isFinite(n) || (whole && !Number.isInteger(n))) return `${f.label} must be a ${whole ? "whole " : ""}number`;
  if (f.kind !== "list" && f.min !== undefined && n < f.min) return `${f.label} must be at least ${f.min}`;
  if (f.kind !== "list" && f.max !== undefined && n > f.max) return `${f.label} must be at most ${f.max}`;
  return n;
}

/** One field's value from its text: `undefined` when the box is empty. */
function valueOf(f: FormField, raw: string): { value?: unknown; error?: string } {
  if (raw === "" || (f.kind !== "text" && raw.trim() === "")) return {};
  switch (f.kind) {
    case "text":
    case "choice":
      return { value: raw };
    case "boolean":
      return { value: raw === "true" };
    case "number":
    case "integer": {
      const n = numberOf(raw, f, f.kind === "integer");
      return typeof n === "string" ? { error: n } : { value: n };
    }
    case "list": {
      const items = entries(f, raw);
      if (f.item === "text") return { value: items };
      const nums = items.map((x) => numberOf(x, f, f.item === "integer"));
      const bad = nums.find((n) => typeof n === "string");
      return bad === undefined ? { value: nums } : { error: bad as string };
    }
    default:
      try {
        return { value: JSON.parse(raw) };
      } catch {
        return { error: `${f.label} is not valid JSON` };
      }
  }
}


/**
 * Builds the arguments from the form.
 * @param before The arguments before this change: entries that the form has no box for are kept as they were.
 * @returns The arguments that are complete so far, and the first problem in each box (by field path).
 */
export function argsFrom(fields: readonly FormField[], form: FormText, before: Obj = {}): { args: Obj; problems: Record<string, string> } {
  const problems: Record<string, string> = {};
  const build = (fs: readonly FormField[], old: Obj): Obj => {
    const out: Obj = {};
    const known = new Set(fs.map((f) => f.name));
    for (const [k, v] of Object.entries(old)) if (!known.has(k)) put(out, k, v);
    for (const f of fs) {
      if (f.kind === "group") {
        const was = own(old, f.name);
        // "Is required" inside an optional group that is still empty does not count: leaving it out is allowed. A box
        // with a wrong value still does, so it is never dropped in silence.
        const mine = { ...problems };
        const inner = build(f.fields ?? [], isObj(was) ? was : {});
        if (Object.keys(inner).length > 0 || f.required) put(out, f.name, inner);
        else for (const k of Object.keys(problems)) if (!Object.hasOwn(mine, k) && !form[k]?.trim()) delete problems[k];
        continue;
      }
      const { value, error } = valueOf(f, (own(form, f.path) as string | undefined) ?? "");
      if (error) put(problems, f.path, error);
      else if (value !== undefined) put(out, f.name, value);
      else if (f.required) put(problems, f.path, `${f.label} is required`);
    }
    return out;
  };
  return { args: build(fields, before), problems };
}

/** The first thing wrong with arguments text for this tool, or `null` when the call can be tried. */
export function argsProblem(schema: unknown, json: string): string | null {
  const args = parseArgs(json);
  if (typeof args === "string") return args;
  const fields = formFields(schema);
  if (!fields) return null;
  return Object.values(argsFrom(fields, textFrom(fields, args), args).problems)[0] ?? null;
}
