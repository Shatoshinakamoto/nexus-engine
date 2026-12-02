/**
 * File: claude-ui/src/lib/runtimeLoad.ts
 * Purpose: The runtime service's load options in Settings (owner request 2026-11-30: "all the model loading
 *          methods ... possible in the desktop"). `nexus-runtime serve --ram-budget-mb N` keeps at most N MiB of
 *          model layers in memory and pages the rest per request (hardware-adaptive layer tiering). The desktop stores
 *          it as an ordinary extra argument of the runtime service, so the launch code and the settings file stay as
 *          they are; these helpers read and rewrite that one flag.
 * Inputs: the runtime service's `args` (from the validated settings file) and a typed number (untrusted).
 * Outputs: a new args list.
 * Security: only `--ram-budget-mb` and its value are touched; other arguments are kept in order. The value must be a
 *           whole number from 256 to 16,777,216 MiB (CWE-20). The flag is not a reserved flag: it cannot change where
 *           the service listens. Every args change still asks for confirmation in the shell.
 * Dependencies: none.
 */

/** Smallest and largest accepted budget in MiB (16 TiB). */
export const RAM_BUDGET_RANGE = { min: 256, max: 16 * 1024 * 1024 } as const;

const FLAG = "--ram-budget-mb";

/**
 * The budget set in `args`, or null when there is none (or it is not a valid whole number).
 * Accepts `--ram-budget-mb N` and `--ram-budget-mb=N`.
 */
export function ramBudgetFromArgs(args: readonly string[]): number | null {
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    let v: string | undefined;
    if (a === FLAG) v = args[i + 1];
    else if (a.startsWith(`${FLAG}=`)) v = a.slice(FLAG.length + 1);
    else continue;
    return v !== undefined && /^\d{1,9}$/.test(v) ? Number(v) : null;
  }
  return null;
}

/**
 * Parses a typed budget. Empty means "no budget".
 * @returns the number, null for empty, or an error text.
 */
export function parseRamBudget(text: string): { ok: true; value: number | null } | { ok: false; error: string } {
  const t = text.trim();
  if (!t) return { ok: true, value: null };
  // SECURITY: plain digits only (no exponent, hex, sign or separators; CWE-20).
  if (!/^\d{1,9}$/.test(t)) return { ok: false, error: "Use whole MiB, for example 8192, or leave it empty." };
  const n = Number(t);
  if (n < RAM_BUDGET_RANGE.min || n > RAM_BUDGET_RANGE.max) return { ok: false, error: `Use ${RAM_BUDGET_RANGE.min} to ${RAM_BUDGET_RANGE.max} MiB.` };
  return { ok: true, value: n };
}

/**
 * Returns `args` without any `--ram-budget-mb` (both spellings, with its value), plus the new budget when given.
 * @param args current runtime args. @param mb a valid budget or null to remove it.
 */
export function withRamBudget(args: readonly string[], mb: number | null): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    if (a === FLAG) {
      i += 1; // drop the value too
      continue;
    }
    if (a.startsWith(`${FLAG}=`)) continue;
    out.push(a);
  }
  if (mb !== null) out.push(FLAG, String(mb));
  return out;
}

/* ------------------------------------------------------------ chats at once (RCR-13) */

/** Range `nexus-runtime serve --max-sessions` accepts (the batching scheduler's running set). */
export const MAX_SESSIONS_RANGE = { min: 1, max: 64 } as const;

const SESSIONS_FLAG = "--max-sessions";

/**
 * How many chats the runtime serves at once, as set in `args` (`--max-sessions N` or `--max-sessions=N`), or null
 * when the flag is absent or its value is not a whole number in range (then the runtime serves one at a time,
 * unless its environment turns batching on).
 */
export function maxSessionsFromArgs(args: readonly string[]): number | null {
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    let v: string | undefined;
    if (a === SESSIONS_FLAG) v = args[i + 1];
    else if (a.startsWith(`${SESSIONS_FLAG}=`)) v = a.slice(SESSIONS_FLAG.length + 1);
    else continue;
    if (v === undefined || !/^\d{1,2}$/.test(v)) return null;
    const n = Number(v);
    return n >= MAX_SESSIONS_RANGE.min && n <= MAX_SESSIONS_RANGE.max ? n : null;
  }
  return null;
}

/**
 * Parses a typed number of chats at once. Empty means "one at a time" (flag removed).
 * Security: plain digits only, 1 to 64 (CWE-20); the runtime checks the same range again.
 */
export function parseMaxSessions(text: string): { ok: true; value: number | null } | { ok: false; error: string } {
  const t = text.trim();
  if (!t) return { ok: true, value: null };
  if (!/^\d{1,2}$/.test(t)) return { ok: false, error: `Use a whole number from ${MAX_SESSIONS_RANGE.min} to ${MAX_SESSIONS_RANGE.max}, or leave it empty.` };
  const n = Number(t);
  if (n < MAX_SESSIONS_RANGE.min || n > MAX_SESSIONS_RANGE.max) return { ok: false, error: `Use ${MAX_SESSIONS_RANGE.min} to ${MAX_SESSIONS_RANGE.max}.` };
  return { ok: true, value: n };
}

/**
 * Returns `args` without any `--max-sessions` (both spellings, with its value), plus the new value when given.
 * Other arguments keep their order.
 */
export function withMaxSessions(args: readonly string[], n: number | null): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    if (a === SESSIONS_FLAG) {
      i += 1;
      continue;
    }
    if (a.startsWith(`${SESSIONS_FLAG}=`)) continue;
    out.push(a);
  }
  if (n !== null) out.push(SESSIONS_FLAG, String(n));
  return out;
}
