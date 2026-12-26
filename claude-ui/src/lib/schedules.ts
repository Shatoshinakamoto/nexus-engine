/**
 * File: claude-ui/src/lib/schedules.ts
 * Purpose: Words and checks for scheduled tasks (roadmap UIX-18): how often, what the agent may do, what the last run
 *          did, and what is wrong with the form.
 * Inputs: form values; schedules as the shell returns them.
 * Outputs: plain sentences; no I/O.
 * Security: the shell checks every field again and asks in a native dialog before anything is saved (CWE-20, CWE-862).
 * Dependencies: lib/pickers.ts (Choice).
 */

import type { NewSchedule, Schedule, ScheduleRun } from "../bridge/types";
import type { Choice } from "./pickers";

export const EVERY: readonly Choice[] = [
  { value: "once", label: "Only once, now" },
  { value: "30m", label: "Every 30 minutes" },
  { value: "1h", label: "Every hour" },
  { value: "6h", label: "Every 6 hours" },
  { value: "1d", label: "Every day" },
  { value: "7d", label: "Every week" },
];

/** Suggestions for the box that takes any interval. */
export const OTHER_EVERY: readonly Choice[] = [
  { value: "15m", label: "Every 15 minutes" },
  { value: "2h", label: "Every 2 hours" },
  { value: "12h", label: "Every 12 hours" },
  { value: "3d", label: "Every 3 days" },
  { value: "30d", label: "Every 30 days" },
];

/** Tasks to start from. They only read, so they are safe to try. */
export const IDEAS: readonly { title: string; task: string }[] = [
  { title: "What changed?", task: "List the files in this folder that changed most recently and say in a few sentences what they are about." },
  { title: "Find open to-dos", task: "Search this folder for TODO and FIXME notes and list the ten most important ones with their file names." },
  { title: "Summarise notes", task: "Read the text and Markdown files in this folder and write a short summary of the main points." },
  { title: "Check the documents", task: "Read README and the docs folder and list anything that looks out of date or contradicts the code." },
];

/** Seconds of `30m`, `6h`, `1d`, or null (the same form and range as the shell's `parse_every`). */
export function everySeconds(text: string): number | null {
  const m = /^(\d{1,6})(m|h|d)$/.exec(text.trim());
  if (!m) return null;
  const s = Number(m[1]) * { m: 60, h: 3600, d: 86400 }[m[2] as "m" | "h" | "d"];
  return s >= 300 && s <= 30 * 86400 ? s : null;
}

/** "every 6 hours" for seconds. */
export function everyWords(secs: number): string {
  const [n, unit] = secs % 86400 === 0 ? [secs / 86400, "day"] : secs % 3600 === 0 ? [secs / 3600, "hour"] : [Math.round(secs / 60), "minute"];
  return n === 1 ? `every ${unit}` : `every ${n} ${unit}s`;
}

/** "in 5 min", "in 3 h", "in 2 days", or "due now". Both times in seconds. */
export function dueWords(at: number, now: number): string {
  const s = at - now;
  if (s <= 0) return "due now";
  if (s < 3600) return `in ${Math.max(1, Math.round(s / 60))} min`;
  if (s < 86400) return `in ${Math.round(s / 3600)} h`;
  const d = Math.round(s / 86400);
  return `in ${d} day${d === 1 ? "" : "s"}`;
}

/** What is wrong with the form, in one sentence, or null. */
export function scheduleProblem(n: NewSchedule): string | null {
  if (!n.task.trim() || n.task.length > 2000) return "Describe the task in 1 to 2000 characters.";
  if (!n.folder.trim()) return "Choose the folder it works in.";
  if (n.every !== "once" && everySeconds(n.every) === null) return "Repeat every 5 minutes to 30 days, for example 30m, 6h or 1d.";
  if (n.maxSteps !== undefined && (!Number.isInteger(n.maxSteps) || n.maxSteps < 1 || n.maxSteps > 60)) return "Steps is a whole number from 1 to 60.";
  return null;
}

/** How a run ended. */
export function runWords(r: ScheduleRun): { tone: "ok" | "warn" | "danger"; text: string } {
  if (r.error) return { tone: "danger", text: r.error };
  if (!r.finished) return { tone: "warn", text: "It stopped at the step limit before it was done." };
  if (r.unanswered.length) return { tone: "warn", text: `Done, but ${r.unanswered.length} question${r.unanswered.length === 1 ? " was" : "s were"} answered no.` };
  return { tone: "ok", text: "Done." };
}

/** "every 6 hours", or "one time". */
export const whenWords = (s: Pick<Schedule, "once" | "everySecs">) => (s.once ? "one time" : everyWords(s.everySecs));

/** The newest run first. */
export const runsOf = (s: Schedule): ScheduleRun[] => [...s.runs].reverse();
