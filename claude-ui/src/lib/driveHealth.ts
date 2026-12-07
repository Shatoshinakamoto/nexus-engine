/**
 * File: claude-ui/src/lib/driveHealth.ts
 * Purpose: DRV-11 (docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md). Shape checks and plain-text summaries for the
 *          drive-health card on Runtime › Safeguards: the runtime's `GET /v1/nexus/storage/reports` answer (last
 *          slice-run read report, last slice-fuse write report, and the models drive's temperature when the
 *          `storage_drive_health` switch is on).
 * Inputs: JSON from the local runtime (treated as untrusted: every field is type-checked before use).
 * Outputs: typed values and short strings that React renders as text.
 * Security: unknown or malformed fields are dropped (CWE-20); output is plain text, never HTML (CWE-79); no paths
 *           are shown (the reports carry none).
 * Dependencies: none.
 */

/** A reading the OS refused or does not offer (`drive_health::Missing`). */
export interface MissingReading {
  status: "not_available" | "not_permitted";
  detail: string;
}

/** NVMe health log fields (`drive_health::NvmeHealth`). */
export interface NvmeHealth {
  critical_warning: number;
  temperature_c: number;
  available_spare_pct: number;
  percentage_used: number;
  media_errors: number;
  data_read_bytes: number;
}

/** One drive reading (`drive_health::DriveHealth`); each part is a value or a missing reason. */
export interface DriveHealth {
  temperature_c: number | MissingReading;
  warning_c: number | MissingReading;
  nvme: NvmeHealth | MissingReading;
}

/** DRV-10 integrity verdicts the runtime reports (anything else is dropped). */
export type IntegrityVerdict = "baseline" | "fresh" | "unchanged" | "modified" | "changed" | "read_mismatch";

/** One model file's integrity outcome from the last checked slice run (file name only). */
export interface IntegrityItem {
  file: string;
  verdict: IntegrityVerdict;
}

/** The route's answer, after checking. */
export interface StorageReports {
  read: { finished_at: number; report: Record<string, unknown> } | null;
  write: { finished_at: number; report: Record<string, unknown> } | null;
  integrity: { finished_at: number; items: IntegrityItem[] } | null;
  drive: DriveHealth | null;
  drive_note: "off" | "read" | "unavailable";
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);

/** A missing-reading object, or null when `v` is not one. */
export function asMissing(v: unknown): MissingReading | null {
  if (!isObj(v)) return null;
  if (v.status !== "not_available" && v.status !== "not_permitted") return null;
  // SECURITY: the detail is shown as text; cap its length (CWE-400 on the page).
  return { status: v.status, detail: typeof v.detail === "string" ? v.detail.slice(0, 200) : "" };
}

function asNvme(v: unknown): NvmeHealth | null {
  if (!isObj(v)) return null;
  const keys = ["critical_warning", "temperature_c", "available_spare_pct", "percentage_used", "media_errors", "data_read_bytes"] as const;
  if (!keys.every((k) => isNum(v[k]))) return null;
  return Object.fromEntries(keys.map((k) => [k, v[k] as number])) as unknown as NvmeHealth;
}

function asTemp(v: unknown): number | MissingReading | null {
  // Same plausible range as the runtime (-40..150 °C).
  if (isNum(v)) return Number.isInteger(v) && v >= -40 && v <= 150 ? v : null;
  return asMissing(v);
}

/** Checks one drive reading; null when any part is malformed. */
export function asDriveHealth(v: unknown): DriveHealth | null {
  if (!isObj(v)) return null;
  const t = asTemp(v.temperature_c);
  const w = asTemp(v.warning_c);
  const n = asNvme(v.nvme) ?? asMissing(v.nvme);
  if (t === null || w === null || n === null) return null;
  return { temperature_c: t, warning_c: w, nvme: n };
}

function asStamped(v: unknown, ok: (r: Record<string, unknown>) => boolean): { finished_at: number; report: Record<string, unknown> } | null {
  if (!isObj(v) || !isNum(v.finished_at) || v.finished_at <= 0 || !isObj(v.report) || !ok(v.report)) return null;
  return { finished_at: v.finished_at, report: v.report };
}

/** The fields the read summary uses (`storage_guard::StorageReport`). */
const readOk = (r: Record<string, unknown>) =>
  isNum(r.bytes_read) && isNum(r.slow_windows) && isNum(r.cooldowns) && isNum(r.waited_ms) && Array.isArray(r.events) && r.events.every(isObj);
/** The fields the write summary uses (`write_guard::WriteReport`). */
const writeOk = (r: Record<string, unknown>) =>
  isNum(r.bytes_written) && isNum(r.write_s) && isNum(r.min_free_seen) && isNum(r.slow_windows) && isNum(r.cooldowns) && isObj(r.config);

const VERDICTS: readonly string[] = ["baseline", "fresh", "unchanged", "modified", "changed", "read_mismatch"];

/** Checks the integrity part: file names are plain names (no folders), at most 120 characters, at most 64 items. */
export function asIntegrity(v: unknown): { finished_at: number; items: IntegrityItem[] } | null {
  if (!isObj(v) || !isNum(v.finished_at) || v.finished_at <= 0 || !Array.isArray(v.report)) return null;
  const items: IntegrityItem[] = [];
  for (const it of v.report.slice(0, 64)) {
    if (!isObj(it) || typeof it.file !== "string" || !isObj(it.outcome)) continue;
    const verdict = it.outcome.verdict;
    // SECURITY: a name with a folder separator is not what the runtime sends; drop it (CWE-20, CWE-200).
    if (typeof verdict !== "string" || !VERDICTS.includes(verdict) || /[\\/]/.test(it.file) || it.file.length > 120) continue;
    items.push({ file: it.file, verdict: verdict as IntegrityVerdict });
  }
  return { finished_at: v.finished_at, items };
}

/** One line about the last integrity check, and whether it needs attention. */
export function integritySummary(i: { items: IntegrityItem[] } | null): { text: string; problem: "changed" | "read_mismatch" | null } {
  if (!i) return { text: "Not checked since the runtime started (turn on \u201cRe-Check Model Files Before Long Reads\u201d).", problem: null };
  const changed = i.items.filter((x) => x.verdict === "changed").map((x) => x.file);
  const mismatch = i.items.filter((x) => x.verdict === "read_mismatch").map((x) => x.file);
  if (changed.length) return { text: `Changed on the drive without being written: ${changed.join(", ")}`, problem: "changed" };
  if (mismatch.length) return { text: `One read came back different, the second matched: ${mismatch.join(", ")}`, problem: "read_mismatch" };
  const fresh = i.items.filter((x) => x.verdict === "fresh").length;
  const n = i.items.length;
  return { text: `${n} file${n === 1 ? "" : "s"} match their recorded hash${fresh ? ` (${fresh} checked within 7 days, not re-read)` : ""}`, problem: null };
}

/** Checks the whole answer; malformed parts become null rather than failing the card. */
export function readStorageReports(v: unknown): StorageReports {
  const o = isObj(v) ? v : {};
  const note = o.drive_note === "read" || o.drive_note === "unavailable" ? o.drive_note : "off";
  return {
    read: asStamped(o.read, readOk),
    write: asStamped(o.write, writeOk),
    integrity: asIntegrity(o.integrity),
    drive: asDriveHealth(o.drive),
    drive_note: note,
  };
}

function missingText(m: MissingReading): string {
  return m.status === "not_permitted" ? "needs administrator rights" : "not offered by this drive";
}

/** One line about the models drive's temperature and health. */
export function driveSummary(r: StorageReports): string {
  if (r.drive_note === "off") return "Turn on “Read drive temperature during long reads” to see the models drive's temperature here.";
  if (!r.drive) return "The drive could not be read just now.";
  const d = r.drive;
  const parts: string[] = [];
  parts.push(typeof d.temperature_c === "number" ? `${d.temperature_c} °C now` : `temperature ${missingText(d.temperature_c)}`);
  if (typeof d.warning_c === "number") parts.push(`warning level ${d.warning_c} °C`);
  if ("percentage_used" in d.nvme) {
    parts.push(`${d.nvme.percentage_used} % of rated wear used`);
    parts.push(`${d.nvme.available_spare_pct} % spare left`);
    if (d.nvme.media_errors > 0) parts.push(`${d.nvme.media_errors} media errors`);
    if (d.nvme.critical_warning !== 0) parts.push("the drive reports a critical warning");
  } else {
    parts.push(`NVMe health ${missingText(d.nvme)}`);
  }
  return parts.join(" · ");
}

/** "danger" for a critical warning or media errors, "warn" at or above the warning level, else "ok". */
export function driveTone(r: StorageReports): "ok" | "warn" | "danger" | "neutral" {
  const d = r.drive;
  if (!d) return "neutral";
  if ("critical_warning" in d.nvme && (d.nvme.critical_warning !== 0 || d.nvme.media_errors > 0)) return "danger";
  const limit = typeof d.warning_c === "number" ? d.warning_c - 5 : 70;
  if (typeof d.temperature_c === "number" && d.temperature_c >= limit) return "warn";
  return typeof d.temperature_c === "number" ? "ok" : "neutral";
}

/** "5 min ago" style age of a finished run; `now` in Unix seconds. */
export function ago(finishedAt: number, now: number): string {
  const s = Math.max(0, Math.floor(now - finishedAt));
  if (s < 90) return "just now";
  if (s < 90 * 60) return `${Math.round(s / 60)} min ago`;
  if (s < 36 * 3600) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}
