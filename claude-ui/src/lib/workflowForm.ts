/**
 * File: claude-ui/src/lib/workflowForm.ts
 * Purpose: Turns a saved workflow into a small form that asks only for what changes from run to run (roadmap UIX-24).
 *          The person who builds the workflow marks arguments as "ask each time"; the person who runs it sees one box
 *          per marked argument, filled with the saved value, and never needs the builder.
 * Inputs: saved workflows and marks from the encrypted store (re-checked here), the tools' JSON Schemas (untrusted), and
 *          the answers as JSON text from components/SchemaForm.tsx.
 * Outputs: a JSON Schema for SchemaForm, the starting answers, and the steps with the answers filled in.
 * Security: a form changes marked arguments only, never the tool of a step or an unmarked argument, so a run does what the
 *           saved workflow shows (CWE-915). Marks are counted and checked (CWE-20, CWE-400). Arguments are read and written
 *           as own properties, so an argument called `__proto__` stays plain data (CWE-1321). The native question before
 *           each run, the gateway's policy and the size limits of a run all stay as they are.
 */

import { labelOf, parseArgs } from "./schemaForm";

/** One argument that is asked for on every run. */
export interface WorkflowInput {
  /** Which step, from 0. */
  step: number;
  /** The name of a top-level argument of that step's tool. */
  arg: string;
  /** The words above the box; the argument's own title when empty. */
  label?: string;
}

export interface FormStep {
  tool_name: string;
  args: Record<string, unknown>;
}

/** Most boxes on one form; more than this is the builder's work, not a small form. */
export const MAX_INPUTS = 24;
export const MAX_INPUT_LABEL = 80;
const MAX_ARG_NAME = 128;

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => v !== null && typeof v === "object" && !Array.isArray(v);
const own = (o: unknown, k: string): unknown => (isObj(o) && Object.hasOwn(o, k) ? o[k] : undefined);
/** SECURITY: defines an own property whatever its name, so `__proto__` cannot change the object's prototype (CWE-1321). */
const put = (o: Obj, k: string, value: unknown) => Object.defineProperty(o, k, { value, enumerable: true, configurable: true, writable: true });

/** The answer's name in the form. It ends with the argument's name, so the form picks the same helper (folder, model…). */
export const answerKey = (i: Pick<WorkflowInput, "step" | "arg">): string => `step${i.step + 1}_${i.arg}`;

/**
 * The usable marks of a workflow with `steps` steps.
 * SECURITY: marks come from a stored file; a wrong shape, an unknown step or a repeat is dropped (CWE-20).
 */
export function cleanInputs(raw: unknown, steps: number): WorkflowInput[] {
  const seen = new Set<string>();
  const out: WorkflowInput[] = [];
  for (const r of Array.isArray(raw) ? raw : []) {
    if (!isObj(r) || !Number.isInteger(r.step) || (r.step as number) < 0 || (r.step as number) >= steps) continue;
    if (typeof r.arg !== "string" || r.arg === "" || r.arg.length > MAX_ARG_NAME) continue;
    const input: WorkflowInput = { step: r.step as number, arg: r.arg };
    if (typeof r.label === "string" && r.label.trim()) input.label = r.label.slice(0, MAX_INPUT_LABEL);
    if (seen.has(answerKey(input))) continue;
    seen.add(answerKey(input));
    out.push(input);
    if (out.length >= MAX_INPUTS) break;
  }
  return out;
}

/** A tool's schema as an object; `null` when it has none or it cannot be read. */
export function schemaObject(schema: unknown): Obj | null {
  if (typeof schema !== "string") return isObj(schema) ? schema : null;
  const v = parseArgs(schema);
  return typeof v === "string" ? null : v;
}

/** The top-level arguments that can be asked for: those the tool describes, then those the step already fills. */
export function askable(schema: unknown, args: Obj): { arg: string; label: string }[] {
  const props = own(schemaObject(schema), "properties");
  const names = [...new Set([...(isObj(props) ? Object.keys(props) : []), ...Object.keys(args)])];
  return names
    .filter((n) => n !== "" && n.length <= MAX_ARG_NAME)
    .slice(0, 100)
    .map((arg) => {
      const title = own(own(props, arg), "title");
      return { arg, label: typeof title === "string" && title.trim() ? title.slice(0, MAX_INPUT_LABEL) : labelOf(arg) };
    });
}

/** A box for a value whose tool is not connected now: its kind follows the saved value. */
function guess(value: unknown): Obj {
  if (typeof value === "boolean") return { type: "boolean" };
  if (typeof value === "number") return { type: "number" };
  if (Array.isArray(value) && value.every((v) => typeof v === "string")) return { type: "array", items: { type: "string" } };
  return value === undefined || typeof value === "string" ? { type: "string" } : { type: "object" };
}

/**
 * The form of a workflow.
 * @param schemaOf Gives a tool's schema by id, or `null`.
 * @returns A schema and starting answers for SchemaForm. Both have one entry per mark.
 */
export function workflowForm(steps: readonly FormStep[], inputs: readonly WorkflowInput[], schemaOf: (tool: string) => unknown): { schema: Obj; answers: string } {
  const properties: Obj = {};
  const required: string[] = [];
  const answers: Obj = {};
  for (const i of inputs) {
    const step = steps[i.step];
    if (!step) continue;
    const key = answerKey(i);
    const schema = schemaObject(schemaOf(step.tool_name));
    const described = own(own(schema, "properties"), i.arg);
    const value = own(step.args, i.arg);
    const label = i.label ?? askable(schema, step.args).find((a) => a.arg === i.arg)?.label ?? labelOf(i.arg);
    put(properties, key, { ...(isObj(described) ? described : guess(value)), title: label });
    const must = own(schema, "required");
    if (Array.isArray(must) && must.includes(i.arg)) required.push(key);
    if (value !== undefined) put(answers, key, value);
  }
  return { schema: { type: "object", properties, required }, answers: JSON.stringify(answers, null, 2) };
}

/**
 * The steps of one run: the saved steps with the marked arguments replaced by the answers.
 * An answer left empty takes the argument out, so the tool uses its own default.
 * SECURITY: only marked arguments are read from the answers; anything else in that text is ignored (CWE-915).
 */
export function fillSteps(steps: readonly FormStep[], inputs: readonly WorkflowInput[], answers: string): { ok: true; steps: FormStep[] } | { ok: false; error: string } {
  const given = parseArgs(answers);
  if (typeof given === "string") return { ok: false, error: given };
  const out = steps.map((s) => ({ tool_name: s.tool_name, args: Object.entries(s.args).reduce<Obj>((o, [k, v]) => put(o, k, v), {}) }));
  for (const i of inputs) {
    const args = out[i.step]?.args;
    if (!args) continue;
    const value = own(given, answerKey(i));
    if (value === undefined) delete args[i.arg];
    else put(args, i.arg, value);
  }
  return { ok: true, steps: out };
}

/** Keeps marks on their steps when the builder moves or removes a step. `to[i]` is step i's new place, or -1 when gone. */
export function moveInputs(inputs: readonly WorkflowInput[], to: readonly number[]): WorkflowInput[] {
  return inputs.map((i) => ({ ...i, step: to[i.step] ?? -1 })).filter((i) => i.step >= 0);
}
