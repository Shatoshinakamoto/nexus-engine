/**
 * File: claude-ui/src/lib/shareProject.ts
 * Purpose: Pure helpers of the "Share this project" card (plan FQK-42, docs/features/handoff-folder.md): the counts
 *          before a folder is written, and the open questions before a folder is taken in.
 * Inputs:  answers of `develop.act` handoffPreview / handoffOpen (claude-rust core/src/handoff.rs).
 * Outputs: sentences and flags for components/develop/ShareProject.tsx.
 * Security: the page says what was taken out by kind and count and never shows a removed value (CWE-532). The same
 *           limits are enforced again in the app (CWE-602).
 */

import type { HandoffApplied, HandoffCounts, HandoffOpened, HandoffPreview } from "../bridge/develop-types";

/** "1 task", "2 tasks". */
export function count(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** A size for people: 512 B, 12 KB, 3.4 MB. */
export function sizeText(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

/** What a folder of this project would hold. */
export function previewText(p: HandoffPreview): string {
  return `${count(p.items, "task")}, ${count(p.plans, "plan")}, ${count(p.checks, "check")}, ${count(p.notes, "note")} and ${count(p.memory, "memory note")} in ${count(p.files, "file")} (${sizeText(p.bytes)}).`;
}

/** What was taken out of the texts, by kind; null when nothing was. */
export function redactionText(redactions: Record<string, number>): string | null {
  const kinds = Object.entries(redactions).filter(([, n]) => n > 0);
  if (!kinds.length) return null;
  const total = kinds.reduce((sum, [, n]) => sum + n, 0);
  return `NEXUS takes ${count(total, "value")} out of the texts: ${kinds.map(([kind, n]) => `${kind} (${n})`).join(", ")}.`;
}

/** The choices a person made about an opened folder. Nothing is chosen for them. */
export interface HandoffChoices {
  resolve: Record<string, "local" | "incoming">;
  deletions: string[];
  memory: string[];
}

export const NO_CHOICES: HandoffChoices = { resolve: {}, deletions: [], memory: [] };

/** Conflicts that still need an answer. Taking the folder in stays off until this is zero. */
export function openConflicts(o: HandoffOpened, c: HandoffChoices): number {
  return o.conflicts.filter((x) => c.resolve[x.id] === undefined).length;
}

const sum = (k: HandoffCounts) => k.items + k.checks + k.notes;

/** What was done, for the message after it. */
export function appliedText(d: HandoffApplied): string {
  const more = [
    d.memory ? `${count(d.memory, "memory note")} saved` : "",
    d.suggestions ? `${count(d.suggestions, "suggested rule")} waiting in the Coordinator tab` : "",
    d.doneToReview ? `${count(d.doneToReview, "finished task")} back in review` : "",
    d.approvalsCleared ? `${count(d.approvalsCleared, "check")} to approve again` : "",
  ].filter(Boolean);
  return `${sum(d.added)} added, ${sum(d.updated)} replaced, ${d.deleted} deleted, ${d.kept} kept as they were.${more.length ? ` ${more.join(", ")}.` : ""}`;
}

/** True when taking the folder in would change nothing. */
export function changesNothing(o: HandoffOpened, c: HandoffChoices): boolean {
  return sum(o.added) === 0 && !c.deletions.length && !c.memory.length && !o.rules.some((r) => !r.problem) && !Object.values(c.resolve).includes("incoming");
}

/** A field of a conflict as text. */
export function fieldText(v: unknown): string {
  if (v === null || v === undefined || v === "") return "(empty)";
  return typeof v === "string" ? v : JSON.stringify(v);
}

/** Adds or removes one entry of a list. */
export function toggled(list: string[], id: string, on: boolean): string[] {
  return on ? [...list.filter((x) => x !== id), id] : list.filter((x) => x !== id);
}
