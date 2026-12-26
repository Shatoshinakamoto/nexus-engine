/**
 * File: claude-ui/src/lib/trainingRows.ts
 * Purpose: UIX-16, the training data page without a screen: reads the runtime's ledger of training rows and the check of
 *          a data file, and says in plain words what they mean.
 * Inputs: answers of `trainingRows` and `trainingFileCheck`. Outputs: checked rows and texts for TrainingData.tsx.
 * Security: every field is checked for its type and length before it is used (CWE-20, CWE-400); texts of rows come from
 *           models, tools and other people, so they are only ever shown as text (CWE-79). A path that leaves the models
 *           folder is refused here and again by the runtime (CWE-22).
 * Dependencies: types only.
 */

import type { Choice } from "./pickers";

/** Rows on one page (the shell asks the runtime for this many). */
export const PAGE_ROWS = 50;

export interface TrainingRow {
  id: string;
  tags: string[];
  answer: string;
  /** The answer that failed before, when there was one. */
  failed: string;
  licence: string;
  origin: string;
  /** What `trainingRowsRemove` takes: the row's lineage, or the peer it came from. Empty = cannot be removed from here. */
  source: string;
  /** Who sent the row; empty = made on this computer. */
  peer: string;
}

export interface TrainingPage {
  rows: TrainingRow[];
  total: number;
  matching: number;
  more: boolean;
}

const text = (v: unknown, max: number): string => (typeof v === "string" ? v.slice(0, max) : "");
const count = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? Math.trunc(v) : 0);
const KEY = /^[A-Za-z0-9._:+/=-]{1,256}$/;

const ORIGINS: Readonly<Record<string, string>> = {
  EXTERNAL_SOURCE: "From an outside source",
  DETERMINISTIC_TOOL: "Checked by a tool",
  VERIFIED_SANDBOX_TEST: "Passed a test in the sandbox",
  UNVERIFIED_MODEL_HYPOTHESIS: "Not checked",
};

/** Reads one page of the ledger; anything that is not a row is left out. */
export function readTrainingPage(v: unknown): TrainingPage {
  const o = (v !== null && typeof v === "object" ? v : {}) as Record<string, unknown>;
  const rows: TrainingRow[] = [];
  for (const r of Array.isArray(o.rows) ? o.rows.slice(0, PAGE_ROWS) : []) {
    if (r === null || typeof r !== "object") continue;
    const x = r as Record<string, unknown>;
    const id = text(x.row_id, 80);
    if (!id) continue;
    const lineage = typeof x.merkle_lineage_hash === "string" ? x.merkle_lineage_hash : "";
    const peer = typeof x.origin_peer_pubkey === "string" ? x.origin_peer_pubkey : "";
    const origin = text(x.origin_trust, 64);
    rows.push({
      id,
      tags: (Array.isArray(x.domain_tags) ? x.domain_tags : []).slice(0, 16).map((t) => text(t, 64)).filter(Boolean),
      answer: text(x.verified_solution_dpo_positive, 20_000),
      failed: text(x.failed_attempt_dpo_negative, 20_000),
      licence: x.spdx_license === "NOASSERTION" ? "" : text(x.spdx_license, 128),
      // SECURITY: own keys only, so a name such as "constructor" is not a word from this list (CWE-1321).
      origin: Object.hasOwn(ORIGINS, origin) ? ORIGINS[origin] : "Not known",
      source: KEY.test(lineage) ? lineage : KEY.test(peer) ? peer : "",
      peer: peer.slice(0, 256),
    });
  }
  return { rows, total: count(o.total_rows), matching: count(o.matching_rows), more: typeof o.next_offset === "number" };
}

/** The data file kinds the runtime can read, with the words a person would use. */
export const DATA_FORMATS: readonly Choice[] = [
  { value: "preference_jsonl", label: "Better and worse answers (JSONL)" },
  { value: "alpaca_json", label: "Instructions and answers (Alpaca JSON)" },
  { value: "sharegpt_json", label: "Conversations (ShareGPT JSON)" },
  { value: "csv", label: "Table (CSV)" },
  { value: "parquet", label: "Table (Parquet)" },
  { value: "diffusers_metadata", label: "Pictures with captions (metadata.jsonl)" },
  { value: "piper_csv", label: "Speech with text (Piper metadata.csv)" },
];

/** The kind a file name suggests, or "" when it does not say. */
export function guessFormat(path: string): string {
  const name = (path.replaceAll("\\", "/").split("/").pop() ?? "").toLowerCase();
  if (name === "metadata.jsonl") return "diffusers_metadata";
  if (name === "metadata.csv") return "piper_csv";
  const end = name.split(".").pop() ?? "";
  switch (end) {
    case "jsonl":
      return "preference_jsonl";
    case "csv":
    case "parquet":
      return end;
    case "json":
      return name.includes("sharegpt") ? "sharegpt_json" : "alpaca_json";
    default:
      return "";
  }
}

/** What is wrong with the file name, or null. */
export function dataPathProblem(path: string): string | null {
  const p = path.trim();
  if (!p) return "Enter the name of a data file.";
  if (p.length > 512) return "That name is too long.";
  if (/^([/\\~]|[A-Za-z]:)/.test(p) || p.split(/[/\\]/).includes("..")) return "The file must be inside the models folder. Enter its name from there, such as data/train.csv.";
  return null;
}

/** What a data file holds, in one sentence, or null when the answer is not a report. */
export function fileReport(v: unknown): { rows: number; columns: string[]; problems: string[] } | null {
  const r = (v as { report?: unknown } | null)?.report as Record<string, unknown> | undefined;
  if (r === undefined || r === null || typeof r !== "object" || typeof r.rows !== "number") return null;
  const problems = (Array.isArray(r.refusals) ? r.refusals : []).slice(0, 50).map((x) => {
    const p = (x ?? {}) as Record<string, unknown>;
    return [text(p.reason, 200), text(p.member, 200)].filter(Boolean).join(": ");
  });
  return { rows: count(r.rows), columns: (Array.isArray(r.columns) ? r.columns : []).slice(0, 64).map((c) => text(c, 80)).filter(Boolean), problems: problems.filter(Boolean) };
}
