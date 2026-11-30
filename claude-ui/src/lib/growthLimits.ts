/**
 * File: claude-ui/src/lib/growthLimits.ts
 * Purpose: Pure helpers for the Model Workshop "Growth limits" settings (owner request 2026-11-30: a maximum size a
 *          growing model may reach, by parameter count and by disk space). Converts the person's billions / GiB
 *          figures to the runtime's exact `growthLimitsSet` body and back, and validates them first.
 * Inputs: text typed by the person (untrusted). Outputs: `{ max_parameters, max_storage_bytes, min_free_disk_bytes }`.
 * Trust boundary: the runtime (`POST /v1/nexus/growth/limits`, management token) re-validates every value and refuses
 *          unknown keys; these checks only give early, readable errors.
 * Security: allow-list numeric parsing (finite, non-negative, bounded) so no NaN, Infinity, negative or exponent-abuse
 *          value reaches the runtime (CWE-20, ASVS V5.1). Blank or 0 means "no cap" and is sent as an explicit null.
 * Dependencies: none.
 */

/** The runtime's growth-limits policy (bytes and parameter counts). `null` = no cap. */
export interface GrowthLimits {
  max_parameters: number | null;
  max_storage_bytes: number | null;
  min_free_disk_bytes: number;
}

const GIB = 2 ** 30;
/** Same ceilings as the runtime (`growth_limits.rs`): 1e18 parameters, 2^60 bytes. */
const MAX_PARAMS = 1e18;
const MAX_BYTES = 2 ** 60;

/** The text form the settings card shows: billions and GiB, blank for "no cap". */
export interface GrowthLimitsForm {
  paramsB: string;
  storageGiB: string;
  freeGiB: string;
}

/** Formats a number without trailing zeros (at most 3 decimals). */
function fmt(n: number): string {
  return String(Math.round(n * 1000) / 1000);
}

/** Policy -> form text. */
export function toForm(l: GrowthLimits): GrowthLimitsForm {
  return {
    paramsB: l.max_parameters == null ? "" : fmt(l.max_parameters / 1e9),
    storageGiB: l.max_storage_bytes == null ? "" : fmt(l.max_storage_bytes / GIB),
    freeGiB: fmt(l.min_free_disk_bytes / GIB),
  };
}

/**
 * Parses one figure: blank -> null; otherwise a plain decimal (no exponent, sign or hex), finite and >= 0.
 * SECURITY: strict regex allow-list instead of `Number()`, which would accept "1e400", "0x10" or " " (CWE-20).
 */
function parseFigure(text: string): number | null | "bad" {
  const t = text.trim();
  if (t === "") return null;
  if (!/^\d{1,13}(\.\d{1,6})?$/.test(t)) return "bad";
  const n = Number(t);
  return Number.isFinite(n) && n >= 0 ? n : "bad";
}

/**
 * Form text -> the exact `growthLimitsSet` body, or a readable error.
 * Blank or 0 on a cap clears it (sent as null); the free-space floor 0 turns that check off.
 */
export function fromForm(f: GrowthLimitsForm): { ok: true; body: GrowthLimits } | { ok: false; error: string } {
  const p = parseFigure(f.paramsB);
  const s = parseFigure(f.storageGiB);
  const free = parseFigure(f.freeGiB);
  if (p === "bad") return { ok: false, error: "Parameter cap must be a plain number of billions, for example 600 (blank = no cap)." };
  if (s === "bad") return { ok: false, error: "Storage cap must be a plain number of GiB, for example 400 (blank = no cap)." };
  if (free === "bad") return { ok: false, error: "Free space to keep must be a plain number of GiB, for example 10." };
  const params = p == null || p === 0 ? null : Math.round(p * 1e9);
  const bytes = s == null || s === 0 ? null : Math.round(s * GIB);
  const freeBytes = Math.round((free ?? 0) * GIB);
  if (params != null && (params < 1 || params > MAX_PARAMS)) return { ok: false, error: "Parameter cap is out of range." };
  if (bytes != null && (bytes < 1 || bytes > MAX_BYTES)) return { ok: false, error: "Storage cap is out of range." };
  if (freeBytes > MAX_BYTES) return { ok: false, error: "Free space to keep is out of range." };
  return { ok: true, body: { max_parameters: params, max_storage_bytes: bytes, min_free_disk_bytes: freeBytes } };
}

/** One-line description of a policy, e.g. "Up to 600B parameters, 400 GiB on disk, keep 10 GiB free". */
export function describe(l: GrowthLimits): string {
  const p = l.max_parameters == null ? "no parameter cap" : `up to ${fmt(l.max_parameters / 1e9)}B parameters`;
  const s = l.max_storage_bytes == null ? "no disk cap" : `${fmt(l.max_storage_bytes / GIB)} GiB on disk`;
  const free = l.min_free_disk_bytes === 0 ? "no free-space floor" : `keep ${fmt(l.min_free_disk_bytes / GIB)} GiB free`;
  const text = `${p}, ${s}, ${free}`;
  return text.charAt(0).toUpperCase() + text.slice(1);
}
