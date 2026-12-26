/**
 * File: claude-ui/src/lib/shareHardware.ts
 * Purpose: "On hardware like yours" for a community model or adapter (community sharing hub plan row CSH-31,
 *          docs/features/community-sharing-hub.md): reads what other computers measured, and says it in plain words.
 * Inputs:  the untyped JSON of `GET /v1/nexus/swarm/share/hardware` (crates/nexus-runtime/src/share_hardware.rs).
 * Outputs: typed rows, computers like this one first.
 * Security: strict parsing with caps (CWE-20, CWE-400); texts of strangers are cleaned (CWE-79, CWE-1007); few hosts are
 *           called few, and speed and memory are called claims (CWE-451). NIST SP 800-53 SI-10.
 * Dependencies: lib/sharePreview.ts (text cleaning), lib/communityItems.ts (refusals).
 */
import { itemRefusal } from "./communityItems";
import { cleanText } from "./sharePreview";

/** Most files and most classes of one file that are shown (the runtime keeps 64 classes). */
const MAX_FILES = 200;
const MAX_CLASSES = 64;
/** Benchmarks of one class; the registry has about a hundred. */
const MAX_BENCHES = 500;
/** From this many computers on a row is no longer called provisional. */
export const ENOUGH_HOSTS = 3;

/** One benchmark on one kind of computer. */
export interface HardwareBench {
  title: string;
  /** The middle computer's value with its unit. */
  value: string;
  hosts: number;
  /** Tokens per second, as the computers said; null when none did. */
  speed: number | null;
}

/** One kind of computer for one file. */
export interface HardwareClass {
  name: string;
  like: boolean;
  hosts: number;
  /** Peak memory in MiB, as the computers said. */
  memoryMib: number | null;
  benches: HardwareBench[];
}

export interface HardwareScores {
  /** False: this computer takes part in no sharing of benchmark records. */
  running: boolean;
  /** Records of any model that are on this computer. */
  records: number;
  ramGib: number;
  maxAgeDays: number;
  files: { path: string; classes: HardwareClass[] }[];
}

const rec = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const count = (v: unknown): number | null => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null);

/** A value in millionths of its unit, for a person. */
export function valueText(micro: number, unit: string): string {
  return unit === "fraction" ? `${(micro / 10_000).toFixed(1)} %` : `${(micro / 1_000_000).toFixed(2)} ${unit}`;
}

function parseBench(v: unknown): HardwareBench | null {
  const o = rec(v);
  const title = cleanText(o.title, 120);
  const unit = cleanText(o.unit, 40);
  const hosts = count(o.hosts);
  if (!title || !unit || !hosts || typeof o.value_micro !== "number" || !Number.isSafeInteger(o.value_micro)) return null;
  const s = o.tokens_per_second;
  if (s !== undefined && !(typeof s === "number" && Number.isFinite(s) && s >= 0)) return null;
  return { title: o.lower_is_better === true ? `${title} (less is better)` : title, value: valueText(o.value_micro, unit), hosts, speed: s ?? null };
}

function parseClass(v: unknown): HardwareClass | null {
  const o = rec(v);
  const name = cleanText(o.class, 120);
  const hosts = count(o.hosts);
  const memoryMib = o.peak_memory_mib === undefined ? null : count(o.peak_memory_mib);
  if (!name || !hosts || (o.peak_memory_mib !== undefined && memoryMib === null)) return null;
  if (!Array.isArray(o.benchmarks) || o.benchmarks.length > MAX_BENCHES) return null;
  const benches = o.benchmarks.map(parseBench);
  if (!benches.every((b) => b !== null)) return null;
  return { name, like: o.like_yours === true, hosts, memoryMib, benches };
}

/** Reads the answer about the item `cid`; null when it is not one. */
export function parseHardware(v: unknown, cid: string): HardwareScores | null {
  const o = rec(v);
  const [records, ramGib, maxAgeDays] = [count(o.records), count(o.ram_gib), count(o.max_age_days)];
  if (o.ok !== true || o.cid !== cid || typeof o.running !== "boolean" || records === null || ramGib === null || maxAgeDays === null) return null;
  if (!Array.isArray(o.files) || o.files.length > MAX_FILES) return null;
  const files = o.files.map((x) => {
    const f = rec(x);
    const path = cleanText(f.path, 300);
    if (!path || !Array.isArray(f.classes) || f.classes.length > MAX_CLASSES) return null;
    const classes = f.classes.map(parseClass);
    if (!classes.every((c) => c !== null)) return null;
    // A computer like this one first; the runtime's order (most computers first) stays inside both groups.
    return { path, classes: [...classes.filter((c) => c.like), ...classes.filter((c) => !c.like)] };
  });
  // SECURITY: an answer with one bad row is no answer; a shortened one would hide something (CWE-451).
  if (!files.every((f) => f !== null)) return null;
  return { running: o.running, records, ramGib, maxAgeDays, files };
}

/** The sentence above the rows, or instead of them. */
export function hardwareSummary(s: HardwareScores): string {
  if (!s.running)
    return "This computer collects no benchmark results. Switch on \"Share benchmark results\" and \"Share community packages\" under Swarm to see what others measured.";
  if (!s.files.length)
    return `None of the ${s.records} benchmark records on this computer is a recent result (${s.maxAgeDays} days) for a file of this item.`;
  const mine = `your computer (processor, ${s.ramGib} GB of memory)`;
  const like = s.files.some((f) => f.classes.some((c) => c.like));
  return like ? `Measured on computers like ${mine}, and on others.` : `Nobody has measured this on a computer like ${mine} yet. These are other kinds of computers.`;
}

/** How many computers stand behind a row. */
export function hostsText(hosts: number): string {
  const n = hosts === 1 ? "1 computer" : `${hosts} computers`;
  return hosts < ENOUGH_HOSTS ? `${n}, provisional` : n;
}

/** What the computers said about speed and memory; null when they said nothing. */
export function claimsText(c: HardwareClass): string | null {
  const speeds = c.benches.map((b) => b.speed).filter((s) => s !== null);
  const parts = [
    // The slowest benchmark speaks: better to promise too little.
    speeds.length ? `${Math.min(...speeds).toFixed(1)} tokens per second` : null,
    c.memoryMib !== null ? `${(c.memoryMib / 1024).toFixed(1)} GB of memory at the peak` : null,
  ].filter((p) => p !== null);
  return parts.length ? `They say: ${parts.join(", ")}.` : null;
}

/** A refusal in plain words. */
export function hardwareRefusal(error: string | null | undefined): string {
  return (cleanText(error, 300) ?? "").startsWith("busy") ? "NEXUS is reading the records for another item. Try again in a moment." : itemRefusal(error);
}
