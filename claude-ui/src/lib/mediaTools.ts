/**
 * File: claude-ui/src/lib/mediaTools.ts
 * Purpose: the logic behind Studio's media tools card (DSV-50..57, docs/features/media-tools.md): read the runtime's
 *          tool list, turn one chosen tool and the person's files and settings into a flow, and read a job's results.
 * Inputs: the runtime's answers (checked for shape here); form values typed by the person.
 * Outputs: the body of `mediaFlowRun`.
 * Security: only known fields of the right type are kept from answers (CWE-20); the flow holds tool ids and port names
 *           from the runtime's own list and numbers, words and text from the form, never a path or an address
 *           (CWE-22, CWE-918). The runtime checks the whole flow again before anything runs.
 * Dependencies: none.
 */

export type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : {});
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown, max = 400): string => (typeof v === "string" ? v.slice(0, max) : "");

/** All files of one request together; the runtime has the same limit. */
export const MAX_FILE_BYTES = 16 * 1024 * 1024;

export interface ToolPort {
  name: string;
  kind: string;
  optional: boolean;
}
export interface ToolSetting {
  name: string;
  type: "number" | "whole" | "flag" | "text" | "choice" | "colour" | "numbers" | "runs" | "boxes";
  help: string;
  usual: string;
  choices: string[];
}
export interface MediaTool {
  id: string;
  label: string;
  help: string;
  needs: string;
  ready: boolean;
  takes: ToolPort[];
  gives: ToolPort[];
  settings: ToolSetting[];
}

const TYPES = ["number", "whole", "flag", "text", "choice", "colour", "numbers", "runs", "boxes"];
const ports = (v: unknown): ToolPort[] => list(v).slice(0, 8).map(obj).map((p) => ({ name: str(p.name, 32), kind: str(p.kind, 16), optional: p.optional === true }));

/** The tools this card can offer. `speech.cutlist` is not one: its cut list comes with "Edit by text". */
export function readTools(answer: unknown): MediaTool[] {
  return list(obj(answer).tools)
    .slice(0, 64)
    .map(obj)
    .map((t) => ({
      id: str(t.id, 32),
      label: str(t.label, 80),
      help: str(t.help),
      needs: str(t.needs, 32),
      ready: t.ready === true,
      takes: ports(t.in),
      gives: ports(t.out),
      settings: list(t.settings)
        .map(obj)
        // `lines` (a person's own dubbing lines) has no form here; without it the tool translates by itself.
        .filter((s) => TYPES.includes(str(s.type, 16)))
        .map((s) => ({
          name: str(s.name, 32),
          type: str(s.type, 16) as ToolSetting["type"],
          help: str(s.help),
          usual: s.usual === null || s.usual === undefined ? "" : str(String(s.usual), 40),
          choices: list(s.choices).map((c) => str(c, 40)),
        })),
    }))
    .filter((t) => /^[a-z]+\.[a-z]+$/.test(t.id) && t.id !== "speech.cutlist" && t.label);
}

/** The files a person has to choose: sounds and pictures. Words and cuts are made from the sound by earlier steps. */
export function filePorts(tool: MediaTool): ToolPort[] {
  const own = tool.takes.filter((p) => p.kind === "sound" || p.kind === "picture");
  return own.length === 0 && tool.takes.some((p) => p.kind === "words") ? [{ name: "sound", kind: "sound", optional: false }] : own;
}

const numbers = (s: string): number[] | null => {
  const parts = s.split(/[\s,]+/).filter(Boolean).map(Number);
  return parts.every((n) => Number.isInteger(n) && n >= 0) ? parts : null;
};

/** The settings as the runtime takes them; an empty field is left out. A string answer names the field that is wrong. */
export function readSettings(tool: MediaTool, form: Record<string, string>): Obj | string {
  const set: Obj = {};
  for (const s of tool.settings) {
    const raw = (form[s.name] ?? "").trim();
    if (!raw) continue;
    let v: unknown = raw;
    if (s.type === "flag") v = raw === "true";
    else if (s.type === "number" || s.type === "whole") {
      const n = Number(raw);
      if (!Number.isFinite(n) || (s.type === "whole" && !Number.isInteger(n))) return `${s.name} needs a ${s.type === "whole" ? "whole number" : "number"}.`;
      v = n;
    } else if (s.type === "numbers") {
      const n = numbers(raw);
      if (!n) return `${s.name} needs word numbers such as 0, 4, 7.`;
      v = n;
    } else if (s.type === "runs" || s.type === "boxes") {
      const size = s.type === "runs" ? 2 : 4;
      const groups = raw.split(";").map((g) => numbers(g.replace(/-/g, " "))).filter((g) => g === null || g.length > 0);
      if (!groups.every((g) => g !== null && g.length === size))
        return s.type === "runs" ? `${s.name} needs runs such as 0-12; 20-31.` : `${s.name} needs boxes such as 10 20 100 50; 0 0 32 32 (left, top, width, height).`;
      v = groups;
    }
    set[s.name] = v;
  }
  return set;
}

/**
 * One tool as a flow. `files` holds base64 content by port name; only ports with a file are connected.
 * Words are written down first when the tool needs them, and "Edit by text" also gives its cut list.
 */
export function buildRun(tool: MediaTool, files: Record<string, string>, set: Obj): Obj {
  const inputs: Obj = {};
  const sources: Obj = {};
  const kinds: Obj = {};
  for (const p of filePorts(tool)) {
    if (!files[p.name]) continue;
    kinds[p.name] = p.kind;
    sources[p.name] = { inline: files[p.name] };
    inputs[p.name] = `input.${p.name}`;
  }
  const steps: Obj[] = [];
  if (tool.takes.some((p) => p.kind === "words")) {
    steps.push({ id: "words", tool: "speech.words", in: { sound: inputs.sound }, set: {} });
    inputs.words = "words";
  }
  const takes = Object.fromEntries(tool.takes.filter((p) => inputs[p.name]).map((p) => [p.name, inputs[p.name]]));
  steps.push({ id: "it", tool: tool.id, in: takes, set });
  const outputs = tool.gives.map((p) => (tool.gives.length === 1 ? "it" : `it.${p.name}`));
  if (tool.id === "speech.edit") {
    steps.push({ id: "edl", tool: "speech.cutlist", in: { cuts: "it.cuts" }, set: {} });
    outputs.splice(outputs.indexOf("it.cuts"), 1, "edl");
  }
  return { flow: { format: "nexus-media-flow-v1", name: tool.label.slice(0, 80), inputs: kinds, steps, outputs }, inputs: sources, keep: true };
}

export interface FlowResult {
  name: string;
  /** Text to show: captions, a list of clips, a cut list, or numbered words. */
  text: string;
  /** Set when the result is a file in the stored files. */
  file: string;
  ai: boolean;
}
export interface FlowJob {
  state: "waiting" | "running" | "done" | "failed" | "cancelled";
  step: number;
  steps: number;
  error: string;
  results: FlowResult[];
}

export function readJobId(answer: unknown): string | null {
  const id = str(obj(answer).job, 40);
  return /^flow_[0-9a-f]{32}$/.test(id) ? id : null;
}

function resultText(value: unknown): string {
  if (typeof value === "string") return value.slice(0, 200_000);
  const words = obj(value).words;
  // Word numbers are what "Edit by text" takes in its remove and keep settings.
  if (Array.isArray(words)) return words.slice(0, 20_000).map((w, i) => `${i} ${str(obj(w).text, 80)}`).join("\n");
  return value === undefined ? "" : JSON.stringify(value).slice(0, 200_000);
}

export function readJob(answer: unknown): FlowJob | null {
  const o = obj(answer);
  const state = str(o.state, 16);
  if (!["waiting", "running", "done", "failed", "cancelled"].includes(state)) return null;
  return {
    state: state as FlowJob["state"],
    step: typeof o.step === "number" ? o.step : 0,
    steps: typeof o.steps === "number" ? o.steps : 0,
    error: str(o.error),
    results: list(o.results)
      .slice(0, 32)
      .map(obj)
      .map((r) => ({ name: str(r.name, 40), text: resultText(r.value), file: str(obj(r.output).file_name, 120), ai: r.ai_generated === true })),
  };
}

/** Base64 of a file's bytes, in pieces so that a large file does not overflow the call stack. */
export function toBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
