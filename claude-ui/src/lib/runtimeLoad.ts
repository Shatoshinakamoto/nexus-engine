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

/* ------------------------------------------------------------ NED-10 resource caps & live meter */

export const CPU_THREADS_RANGE = { min: 1, max: 256 } as const;
export const GPU_SHARE_RANGE = { min: 0, max: 100 } as const;
export const MAX_CONCURRENT_MODELS_RANGE = { min: 1, max: 16 } as const;

const CPU_THREADS_FLAG = "--cpu-threads";
const GPU_SHARE_FLAG = "--gpu-share-pct";
const CONCURRENT_MODELS_FLAG = "--max-concurrent-models";

function intFlagFromArgs(args: readonly string[], flag: string, min: number, max: number): number | null {
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    let v: string | undefined;
    if (a === flag) v = args[i + 1];
    else if (a.startsWith(`${flag}=`)) v = a.slice(flag.length + 1);
    else continue;
    if (v === undefined || !/^\d{1,4}$/.test(v)) return null;
    const n = Number(v);
    return n >= min && n <= max ? n : null;
  }
  return null;
}

function parseIntCap(
  text: string,
  min: number,
  max: number,
  label: string,
): { ok: true; value: number | null } | { ok: false; error: string } {
  const t = text.trim();
  if (!t) return { ok: true, value: null };
  if (!/^\d{1,4}$/.test(t)) return { ok: false, error: `Use a whole number from ${min} to ${max}, or leave empty.` };
  const n = Number(t);
  if (n < min || n > max) return { ok: false, error: `${label} must be ${min} to ${max}.` };
  return { ok: true, value: n };
}

function withIntFlag(args: readonly string[], flag: string, value: number | null): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    if (a === flag) {
      i += 1;
      continue;
    }
    if (a.startsWith(`${flag}=`)) continue;
    out.push(a);
  }
  if (value !== null) out.push(flag, String(value));
  return out;
}

export const cpuThreadsFromArgs = (args: readonly string[]): number | null =>
  intFlagFromArgs(args, CPU_THREADS_FLAG, CPU_THREADS_RANGE.min, CPU_THREADS_RANGE.max);
export const parseCpuThreads = (text: string) =>
  parseIntCap(text, CPU_THREADS_RANGE.min, CPU_THREADS_RANGE.max, "CPU threads");
export const withCpuThreads = (args: readonly string[], n: number | null): string[] =>
  withIntFlag(args, CPU_THREADS_FLAG, n);

export const gpuShareFromArgs = (args: readonly string[]): number | null =>
  intFlagFromArgs(args, GPU_SHARE_FLAG, GPU_SHARE_RANGE.min, GPU_SHARE_RANGE.max);
export const parseGpuShare = (text: string) =>
  parseIntCap(text, GPU_SHARE_RANGE.min, GPU_SHARE_RANGE.max, "GPU share %");
export const withGpuShare = (args: readonly string[], pct: number | null): string[] =>
  withIntFlag(args, GPU_SHARE_FLAG, pct);

export const maxConcurrentModelsFromArgs = (args: readonly string[]): number | null =>
  intFlagFromArgs(args, CONCURRENT_MODELS_FLAG, MAX_CONCURRENT_MODELS_RANGE.min, MAX_CONCURRENT_MODELS_RANGE.max);
export const parseMaxConcurrentModels = (text: string) =>
  parseIntCap(text, MAX_CONCURRENT_MODELS_RANGE.min, MAX_CONCURRENT_MODELS_RANGE.max, "Concurrent models");
export const withMaxConcurrentModels = (args: readonly string[], n: number | null): string[] =>
  withIntFlag(args, CONCURRENT_MODELS_FLAG, n);

export interface ResourceMeterInput {
  ramUsedMb: number;
  ramBudgetMb: number | null;
  ramTotalMb: number;
  vramUsedMb: number;
  vramTotalMb: number;
  gpuSharePct: number | null;
  cpuThreadsCap: number | null;
  loadedModels: number;
  maxConcurrentModels: number | null;
}

export interface ResourceMeterState {
  ramPercent: number;
  gpuPercent: number;
  modelsRatioLabel: string;
  threadsLabel: string;
  status: "idle" | "within_budget" | "near_cap" | "over_cap";
}

/**
 * `NED-10`: Computes a live resource meter summary from current hardware usage and configured caps.
 */
export function computeResourceMeter(input: ResourceMeterInput): ResourceMeterState {
  const ramDenom = Math.max(1, input.ramBudgetMb ?? input.ramTotalMb);
  const ramPercent = Math.min(200, Math.round((Math.max(0, input.ramUsedMb) / ramDenom) * 100));
  const effectiveGpuTotal =
    input.gpuSharePct !== null && input.gpuSharePct > 0
      ? Math.max(1, Math.round((input.vramTotalMb * input.gpuSharePct) / 100))
      : Math.max(1, input.vramTotalMb);
  const gpuPercent =
    input.vramTotalMb <= 0 ? 0 : Math.min(200, Math.round((Math.max(0, input.vramUsedMb) / effectiveGpuTotal) * 100));
  const modelCap = input.maxConcurrentModels ?? 1;
  const modelsRatioLabel = `${input.loadedModels} / ${modelCap} models`;
  const threadsLabel = input.cpuThreadsCap !== null ? `${input.cpuThreadsCap} threads cap` : "auto threads";

  let status: ResourceMeterState["status"] = "within_budget";
  if (input.loadedModels === 0 && input.ramUsedMb <= 0 && input.vramUsedMb <= 0) {
    status = "idle";
  } else if (ramPercent > 100 || gpuPercent > 100 || input.loadedModels > modelCap) {
    status = "over_cap";
  } else if (ramPercent >= 85 || gpuPercent >= 85 || input.loadedModels === modelCap) {
    status = "near_cap";
  }
  return { ramPercent, gpuPercent, modelsRatioLabel, threadsLabel, status };
}


