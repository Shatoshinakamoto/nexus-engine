/**
 * File: claude-ui/src/lib/runtimeLoad.ts
 * Purpose: The runtime service's load options in Settings (owner request 2026-11-30: "all the model loading
 *          methods ... possible in the desktop"). `nexus-runtime serve --ram-budget-mb N` keeps at most N MiB of
 *          model layers in memory and pages the rest per request (hardware-adaptive layer tiering). The desktop stores
 *          it as an ordinary extra argument of the runtime service, so the launch code and the settings file stay as
 *          they are; these helpers read and rewrite that one flag.
 * Inputs: the runtime service's `args` (from the validated settings file) and a typed number (untrusted).
 * Outputs: a new args list. The same helpers exist for the other options of `nexus-runtime serve` that Settings offers.
 * Security: each helper touches only its own option and value; other arguments are kept in order. The value must be a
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

/* ------------------------------------------------------------ loaded components (DR-14) */

/** One model or component currently resident in GPU memory or main memory (`DR-14`). */
export interface LoadedComponent {
  id: string;
  role: string;
  vramBytes: number;
  ramBytes: number;
  pinned: boolean;
  lastUsedMs: number;
}

export interface LoadedMemorySummary {
  totalVramBytes: number;
  totalRamBytes: number;
  pinnedCount: number;
  nextEvictionId: string | null;
}

/**
 * `DR-14`: Summarizes what is resident in GPU memory and main memory and identifies the next
 * unpinned least-recently-used component that will be evicted when memory pressure rises.
 */
export function summarizeLoadedComponents(items: readonly LoadedComponent[]): LoadedMemorySummary {
  let totalVramBytes = 0;
  let totalRamBytes = 0;
  let pinnedCount = 0;
  let nextEviction: LoadedComponent | null = null;
  for (const item of items) {
    totalVramBytes += Math.max(0, item.vramBytes);
    totalRamBytes += Math.max(0, item.ramBytes);
    if (item.pinned) {
      pinnedCount += 1;
    } else if (!nextEviction || item.lastUsedMs < nextEviction.lastUsedMs) {
      nextEviction = item;
    }
  }
  return { totalVramBytes, totalRamBytes, pinnedCount, nextEvictionId: nextEviction?.id ?? null };
}

/** `DR-14`: Toggles the pin state of a loaded component without mutating the input list. */
export function setComponentPinned(items: readonly LoadedComponent[], id: string, pinned: boolean): LoadedComponent[] {
  return items.map((item) => (item.id === id ? { ...item, pinned } : item));
}

/** `DR-14`: Builds a validated unload payload for a single loaded component id (CWE-20, CWE-22). */
export function buildUnloadRequest(id: string): { ok: true; body: { component_id: string } } | { ok: false; error: string } {
  const trimmed = id.trim();
  if (!/^[A-Za-z0-9._:@-]{1,128}$/.test(trimmed) || trimmed.includes("..")) {
    return { ok: false, error: "Invalid component id." };
  }
  return { ok: true, body: { component_id: trimmed } };
}

/** CLI-only runtime switches exposed in Settings (NED-05, CCR-2; all off by default). */
export const P2P_CONTROL_FLAG = "--enable-p2p-control";
export const EPHEMERAL_FLAG = "--ephemeral-zero-retention";

/** True when a boolean CLI switch is present in `args`. */
export function hasRuntimeFlag(args: readonly string[], flag: string): boolean {
  return args.includes(flag);
}

/** Returns `args` with `flag` either added (if missing) or removed (all occurrences). */
export function withRuntimeFlag(args: readonly string[], flag: string, enabled: boolean): string[] {
  const filtered = args.filter((a) => a !== flag);
  return enabled ? [...filtered, flag] : filtered;
}

/* ------------------------------------------------------------ NED-10 CPU threads */

/** Range `nexus-runtime serve --cpu-threads` really uses (it accepts up to 256 and counts more than 64 as 64). */
export const CPU_THREADS_RANGE = { min: 1, max: 64 } as const;

const CPU_THREADS_FLAG = "--cpu-threads";

/** The thread count set in `args` (`--cpu-threads N` or `--cpu-threads=N`), or null when absent or not in range. */
export function cpuThreadsFromArgs(args: readonly string[]): number | null {
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    let v: string | undefined;
    if (a === CPU_THREADS_FLAG) v = args[i + 1];
    else if (a.startsWith(`${CPU_THREADS_FLAG}=`)) v = a.slice(CPU_THREADS_FLAG.length + 1);
    else continue;
    if (v === undefined || !/^\d{1,3}$/.test(v)) return null;
    const n = Number(v);
    return n >= CPU_THREADS_RANGE.min && n <= CPU_THREADS_RANGE.max ? n : null;
  }
  return null;
}

/**
 * Parses a typed thread count. Empty means "the runtime decides" (option removed).
 * Security: plain digits only, 1 to 64 (CWE-20); the runtime checks its range again.
 */
export function parseCpuThreads(text: string): { ok: true; value: number | null } | { ok: false; error: string } {
  const t = text.trim();
  if (!t) return { ok: true, value: null };
  const n = /^\d{1,3}$/.test(t) ? Number(t) : 0;
  if (n < CPU_THREADS_RANGE.min || n > CPU_THREADS_RANGE.max) {
    return { ok: false, error: `Use a whole number from ${CPU_THREADS_RANGE.min} to ${CPU_THREADS_RANGE.max}, or leave it empty.` };
  }
  return { ok: true, value: n };
}

/** Returns `args` without any `--cpu-threads` (both spellings, with its value), plus the new value when given. */
export function withCpuThreads(args: readonly string[], n: number | null): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    if (a === CPU_THREADS_FLAG) i += 1;
    else if (!a.startsWith(`${CPU_THREADS_FLAG}=`)) out.push(a);
  }
  if (n !== null) out.push(CPU_THREADS_FLAG, String(n));
  return out;
}

/* ------------------------------------------------------------ sharing datasets, scoring on this computer */

/** Allows packages with training or test data in community sharing; off by default (NIST CM-7). */
export const SHARE_DATASETS_FLAG = "--share-datasets";
/** The public key that signed this computer's benchmark results. */
export const BENCH_KEY_FLAG = "--bench-pick-key";
/** The folder that holds this computer's signed benchmark results. */
export const BENCH_RESULTS_FLAG = "--bench-pick-results";

/** The text value of `flag` in `args` (`--flag VALUE` or `--flag=VALUE`), or "" when it is not there. */
export function textOptionFromArgs(args: readonly string[], flag: string): string {
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    if (a === flag) return args[i + 1] ?? "";
    if (a.startsWith(`${flag}=`)) return a.slice(flag.length + 1);
  }
  return "";
}

/** Returns `args` without any `flag` (both spellings, with its value), plus the new value unless it is empty. */
export function withTextOption(args: readonly string[], flag: string, value: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    if (a === flag) i += 1;
    else if (!a.startsWith(`${flag}=`)) out.push(a);
  }
  // One item with "=": a value can never be read as an option of its own (CWE-88).
  if (value !== "") out.push(`${flag}=${value}`);
  return out;
}

/** Checks a typed benchmark key: empty (not set) or 64 hex characters, as the runtime does (CWE-20). */
export function parseBenchKey(text: string): { ok: true; value: string } | { ok: false; error: string } {
  const t = text.trim();
  if (t === "" || /^[0-9a-f]{64}$/i.test(t)) return { ok: true, value: t.toLowerCase() };
  return { ok: false, error: "A public benchmark key has 64 characters, 0 to 9 and a to f." };
}

/**
 * Checks the typed results folder: empty (not set) or a full path. A relative path would depend on where the runtime
 * starts, so the runtime refuses it (CWE-73). The length leaves room for the option name in one argument (512).
 */
export function parseBenchResults(text: string): { ok: true; value: string } | { ok: false; error: string } {
  const t = text.trim();
  if (t === "") return { ok: true, value: "" };
  if (!/^(?:\/|[A-Za-z]:[\\/]|\\\\)/.test(t)) return { ok: false, error: "Use the full path of the folder, for example /data/results or C:\\results." };
  if (t.length > 480 || /[\u0000-\u001f\u007f]/.test(t)) return { ok: false, error: "This path is too long or has characters that no folder name has." };
  return { ok: true, value: t };
}
