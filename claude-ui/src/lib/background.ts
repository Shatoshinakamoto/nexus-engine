/**
 * File: claude-ui/src/lib/background.ts
 * Purpose: One list of everything that runs or ran in the background (roadmap UIX-13): the runtime's jobs (convert,
 *          merge, train, download, render) and its desktop tasks (pictures, music, speech, slice runs), with plain names,
 *          progress and what a person can do about each.
 * Inputs: the runtime's `jobsList` and `tasksList` answers.
 * Outputs: rows, the running ones first, then the newest.
 * Security: answers are read field by field and capped (CWE-20, CWE-400); an id is used only in the runtime's own shape
 *           (CWE-22); texts are shown as text by the screen (CWE-79).
 * Dependencies: lib/gallery.ts (`isOutputId`).
 */

import { isOutputId } from "./gallery";

export type WorkState = "running" | "waiting" | "stopping" | "done" | "failed" | "stopped";

export interface Work {
  id: string;
  from: "job" | "task";
  title: string;
  /** What it works on (jobs), or empty. */
  subject: string;
  state: WorkState;
  done: number;
  total: number | null;
  unit: string;
  error: string;
  /** When it last changed, in milliseconds since 1970, or null when the runtime does not say. */
  at: number | null;
  /** Time it has been running (tasks). */
  elapsedMs: number | null;
  /** The finished piece in the gallery, when there is one. */
  outputId: string | null;
  canStop: boolean;
  canRetry: boolean;
}

const NAMES: Readonly<Record<string, string>> = {
  scan: "Scan for models",
  convert: "Convert a model",
  download: "Download a model",
  preview: "Preview",
  array: "Group of jobs",
  image: "Picture",
  video: "Video",
  "audio-gen": "Sound",
  train: "Train a model",
  "fine-tune": "Fine-tune a model",
  merge: "Merge models",
  quantise: "Make a model smaller",
  embed: "Index documents and memories",
  music: "Music",
  speech: "Speech",
};

const STATES: Readonly<Record<string, WorkState>> = {
  queued: "waiting",
  running: "running",
  "cancel-requested": "stopping",
  completed: "done",
  done: "done",
  failed: "failed",
  interrupted: "failed",
  cancelled: "stopped",
};

const ORDER: Record<WorkState, number> = { running: 0, stopping: 0, waiting: 1, failed: 2, done: 2, stopped: 2 };

const obj = (v: unknown): Record<string, unknown> => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown): string => (typeof v === "string" ? v.slice(0, 300) : "");
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : null);

/** "quant-convert" → "Quant convert" for kinds without a plain name. */
export function workTitle(kind: string): string {
  if (Object.hasOwn(NAMES, kind)) return NAMES[kind];
  const t = kind.replace(/[-_]+/g, " ").trim();
  return t ? t[0].toUpperCase() + t.slice(1) : "Background work";
}

/** Rows from both answers; pass `null` for one that could not be read. */
export function workRows(jobs: unknown, tasks: unknown): Work[] {
  const state = (v: unknown): WorkState => (Object.hasOwn(STATES, str(v)) ? STATES[str(v)] : "waiting");
  const rows: Work[] = [];
  for (const j of arr(obj(jobs).jobs).slice(0, 500).map(obj)) {
    const id = str(j.id);
    if (!/^job_[0-9a-f]{24,48}$/.test(id)) continue;
    const s = state(j.state);
    const at = Date.parse(str(j.updated_at));
    rows.push({
      id,
      from: "job",
      title: workTitle(str(j.kind)),
      subject: str(j.subject),
      state: s,
      done: num(j.progress_done) ?? 0,
      total: num(j.progress_total),
      unit: str(j.progress_unit),
      error: str(j.error),
      at: Number.isFinite(at) ? at : null,
      elapsedMs: null,
      outputId: isOutputId(j.output_id) ? j.output_id : null,
      canStop: s === "running" || s === "waiting",
      canRetry: s === "failed" || s === "stopped",
    });
  }
  for (const t of arr(obj(tasks).tasks).slice(0, 100).map(obj)) {
    const id = str(t.id);
    if (!/^task_[0-9a-f]{24}$/.test(id)) continue;
    const s = state(t.state);
    rows.push({ id, from: "task", title: workTitle(str(t.kind)), subject: "", state: s, done: 0, total: null, unit: "", error: "", at: null, elapsedMs: num(t.elapsed_ms), outputId: null, canStop: s === "running", canRetry: false });
  }
  return rows.sort((a, b) => ORDER[a.state] - ORDER[b.state] || (b.at ?? 0) - (a.at ?? 0));
}
