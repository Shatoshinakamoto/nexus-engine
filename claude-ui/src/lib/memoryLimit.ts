/**
 * File: claude-ui/src/lib/memoryLimit.ts
 * Purpose: Reads the runtime's memory budget and offers sensible limits (roadmap UIX-17; components/MemoryLimit.tsx).
 * Inputs: a `memoryState` answer (crates/nexus-runtime/src/memory_arbiter.rs); the computer's memory. Outputs: plain values.
 * Security: every field is checked and lists are capped, so a wrong answer shows as "none" (CWE-20, CWE-400).
 * Dependencies: none.
 */

const GIB = 1024 ** 3;
const obj = (v: unknown): Record<string, unknown> => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const rows = (v: unknown): Record<string, unknown>[] => (Array.isArray(v) ? v.slice(0, 1024).map(obj) : []);
const size = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) && v > 0 ? v : 0);

/** The runtime has no way to forget a limit, so "no limit" is one that no computer reaches. */
export const NO_LIMIT_GIB = 4096;

/** The limit for main memory in bytes (`null` for none) and what counts towards it. */
export function readMemory(v: unknown): { limit: number | null; used: number; models: string[] } {
  const limit = size(rows(obj(v).budgets).find((b) => b.device === "cpu")?.ceiling_bytes);
  const held = rows(obj(v).reservations).filter((r) => r.device === "cpu");
  return {
    limit: limit > 0 && limit < NO_LIMIT_GIB * GIB ? limit : null,
    used: held.reduce((n, r) => n + size(r.bytes), 0),
    models: held.map((r) => String(r.owner ?? "").slice(0, 200)),
  };
}

/** What is wrong with a typed limit, or `null`. */
export function limitProblem(text: string): string | null {
  const n = Number(text.trim());
  return /^\d{1,4}$/.test(text.trim()) && n >= 1 && n < NO_LIMIT_GIB ? null : `The limit is a whole number of GB from 1 to ${NO_LIMIT_GIB - 1}.`;
}

/** A quarter, half and three quarters of this computer's memory; common sizes while it is not known. */
export function limitChoices(total: number | undefined): { value: string; label: string }[] {
  if (!total || total < 4 * GIB) return [4, 8, 16, 32].map((n) => ({ value: String(n), label: `${n} GB` }));
  return ([[0.25, "a quarter"], [0.5, "half"], [0.75, "three quarters"]] as const).map(([k, word]) => {
    const n = Math.max(1, Math.floor((total * k) / GIB));
    return { value: String(n), label: `${n} GB, ${word} of this computer` };
  });
}
