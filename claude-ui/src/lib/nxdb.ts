/**
 * File: claude-ui/src/lib/nxdb.ts
 * Purpose: Pure helpers for the Model Workshop "NXDB stores" step (components/NxdbStores.tsx, NXDB-39b): the same
 *          name, path, model and budget rules the runtime applies to `nxdb.json` (crates/nexus-runtime/src/
 *          nxdb_routes.rs `validate_config`), and the exact `nxdbConfigSet` / `nxdbContext` request bodies, so the
 *          window refuses bad input before a request is built and tests can check the bodies without a runtime.
 * Inputs: text the person typed and the store list the runtime returned. Outputs: request bodies or a readable
 *         problem.
 * Security: allow-lists mirror the runtime (store names `[a-z0-9_-]{1,48}`, model names `[A-Za-z0-9._:-]{1,128}`,
 *           absolute store paths of at most 4,096 bytes with no `..` part and no control characters, budget
 *           64..8192, at most 64 stores, questions of at most 64 KiB; CWE-20, CWE-22, CWE-400). A store is always
 *           named, never addressed by path, in a preview or chat. The runtime checks everything again; the window
 *           never opens a store folder.
 * Dependencies: none.
 */

/** Most stores the runtime keeps (`MAX_STORES`). */
export const MAX_STORES = 64;
/** Longest store path, in UTF-8 bytes (`MAX_PATH_BYTES`). */
export const MAX_PATH_BYTES = 4096;
/** Largest question the runtime passes on (`MAX_QUESTION_BYTES`). */
export const MAX_QUESTION_BYTES = 64 * 1024;
/** Allowed context budget, in estimated tokens (`BUDGET_RANGE`). */
export const MIN_BUDGET = 64;
export const MAX_BUDGET = 8192;

const NAME = /^[a-z0-9_-]{1,48}$/;
const MODEL = /^[A-Za-z0-9._:-]{1,128}$/;
// SECURITY: C0 controls, DEL and the C1 range (the runtime refuses any Unicode control character).
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

/** One registered store, as `nxdb.json` keeps it. */
export interface StoreEntry {
  name: string;
  path: string;
  model?: string;
}

/** UTF-8 size of a text. */
function utf8Bytes(text: string): number {
  return new TextEncoder().encode(text).length;
}

/** A readable problem with a store name, or null. */
export function storeNameProblem(name: string): string | null {
  return NAME.test(name) ? null : "Use 1-48 lowercase letters, digits, _ or - for the store name.";
}

/**
 * A readable problem with a store folder path, or null. Absolute paths only: `/...` (Linux, macOS), `C:\...` or
 * `\\server\share\...` (Windows); no `..` part (CWE-22) and no control characters.
 */
export function storePathProblem(path: string): string | null {
  if (!path) return "Type the full path of the store folder (the one holding router.nxdbp).";
  if (utf8Bytes(path) > MAX_PATH_BYTES) return "That path is longer than 4,096 bytes.";
  if (CONTROL.test(path)) return "The path holds a control character.";
  const absolute = path.startsWith("/") || /^[A-Za-z]:[\\/]/.test(path) || path.startsWith("\\\\");
  if (!absolute) return "Use the full path of the folder, e.g. /home/you/stores/wiki or C:\\stores\\wiki.";
  if (path.split(/[\\/]/).some((part) => part === "..")) return "The path may not contain a .. part.";
  return null;
}

/** Bare model name the runtime binds to ("qwen.nxm" -> "qwen"); the runtime strips the same suffixes. */
export function bareModelName(name: string): string {
  return (name.split(/[\\/]/).pop() ?? name).trim().replace(/\.(nexus|nxm|dbrt)$/i, "");
}

/** A readable problem with a budget, or null. */
export function budgetProblem(budget: number): string | null {
  return Number.isInteger(budget) && budget >= MIN_BUDGET && budget <= MAX_BUDGET ? null : "Use a whole number of tokens from 64 to 8,192.";
}

/** Keeps only the keys the runtime accepts for a store (anything else would be refused there). */
function cleanEntry(s: StoreEntry): StoreEntry {
  return s.model ? { name: s.name, path: s.path, model: s.model } : { name: s.name, path: s.path };
}

/**
 * `nxdbConfigSet` body that adds a store to `stores` (the runtime's current list), or a problem.
 * @param model optional model whose chats get this store with automatic use on ("" for none).
 */
export function addStoreBody(stores: readonly StoreEntry[], name: string, path: string, model: string): { body: { stores: StoreEntry[] } } | { problem: string } {
  const n = name.trim();
  const p = path.trim();
  const nameProblem = storeNameProblem(n);
  if (nameProblem) return { problem: nameProblem };
  const pathProblem = storePathProblem(p);
  if (pathProblem) return { problem: pathProblem };
  if (stores.some((s) => s.name === n)) return { problem: `A store named ${n} is already registered.` };
  if (stores.length >= MAX_STORES) return { problem: "64 stores are registered already; remove one first." };
  const m = model ? bareModelName(model) : "";
  if (m && !MODEL.test(m)) return { problem: "That model name cannot be bound (letters, digits, . _ : - only)." };
  const entry: StoreEntry = m ? { name: n, path: p, model: m } : { name: n, path: p };
  return { body: { stores: [...stores.map(cleanEntry), entry] } };
}

/** `nxdbConfigSet` body that removes the store `name` (the folder itself is never touched). */
export function removeStoreBody(stores: readonly StoreEntry[], name: string): { stores: StoreEntry[] } {
  return { stores: stores.filter((s) => s.name !== name).map(cleanEntry) };
}

/** `nxdbContext` body for a preview, or a problem. */
export function previewBody(store: string, question: string): { body: { store: string; question: string } } | { problem: string } {
  if (storeNameProblem(store)) return { problem: "Choose a registered store first." };
  if (!question.trim()) return { problem: "Type a question to preview." };
  if (utf8Bytes(question) > MAX_QUESTION_BYTES) return { problem: "That question is larger than 64 KiB." };
  return { body: { store, question } };
}

/** The runtime's NXDB error codes the card explains (nxdb_routes.rs `status_of`). */
const KNOWN_CODES = ["store_missing", "nxdb_unavailable", "nxdb_disabled", "nxdb_timeout", "nxdb_failed", "bad_answer", "bad_config", "not_found"];

/** Plain words for a bridge error that carries one of the runtime's fixed NXDB codes; other errors pass unchanged. */
export function explainNxdbError(error: string): string {
  const code = KNOWN_CODES.find((c) => error.includes(c));
  return code ? nxdbErrorText(code) : error;
}

/** Plain words for the runtime's fixed NXDB error codes (nxdb_routes.rs `status_of`). */
export function nxdbErrorText(code: string): string {
  switch (code) {
    case "store_missing":
      return "The folder is gone or is not an NXDB store (it needs a router.nxdbp file that is not a link).";
    case "nxdb_unavailable":
      return "The nxdb program was not found. Put nxdb next to nexus-runtime, or set NEXUS_NXDB_BIN to its full path.";
    case "nxdb_disabled":
      return "NXDB stores are off. Turn them on first.";
    case "nxdb_timeout":
      return "The store took more than 20 seconds to answer. Try again, or lower the budget.";
    case "nxdb_failed":
    case "bad_answer":
      return "nxdb could not read this store. Run `nxdb compose STORE - --chat` by hand to see why.";
    case "bad_config":
      return "nxdb.json is damaged. Save the store list again from here to repair it.";
    case "not_found":
      return "No store of that name is registered.";
    default:
      return code;
  }
}
