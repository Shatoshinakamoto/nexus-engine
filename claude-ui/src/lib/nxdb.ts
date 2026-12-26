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
 * NXDB-52 store changes (teach, forget, research, "Teach a file", browse) build `nxdbOp` bodies here with the rules of
 * nexus-database `nxdb store op`: topics `[A-Za-z0-9_/]`, 1-6 non-empty levels, at most 256 bytes; taught text at
 * most 64 KiB with a word in it; document ids whole numbers; links http(s) only; files Markdown or plain text of at
 * most 200 KiB (the bridge carries 256 KiB per call; larger files go through `nxdb store import`).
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
      return "The nxdb program was not found. Put nxdb next to nexus-runtime. A runtime that you start by hand also takes its full path from NEXUS_NXDB_BIN.";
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

/** NXDB-52: largest text `teach` accepts (nexus-database `MAX_TEXT_BYTES`). */
export const MAX_TEACH_BYTES = 64 * 1024;
/** NXDB-52: largest file the card sends to `import` (the bridge's runtime.call payload is 256 KiB). */
export const MAX_FILE_BYTES = 200 * 1024;
/** NXDB-52: most documents one page of `passages` lists. */
export const PAGE_SIZE = 20;

const TOPIC = /^[A-Za-z0-9_/]{1,256}$/;

/** A readable problem with an NXDB topic, or null (nexus-database `router::valid_topic`). */
export function topicProblem(topic: string): string | null {
  const levels = topic.split("/");
  if (!TOPIC.test(topic) || levels.length > 6 || levels.some((l) => !l)) {
    return "Use a topic of 1-6 levels made of letters, digits and _, separated by / (for example docs/setup).";
  }
  return null;
}

/** `nxdbOp` teach body, or a problem. `source` (optional) is the link or file name cited for the text. */
export function teachBody(store: string, topic: string, text: string, source: string): { body: Record<string, unknown> } | { problem: string } {
  if (storeNameProblem(store)) return { problem: "Choose a registered store first." };
  const t = topic.trim();
  const tp = topicProblem(t);
  if (tp) return { problem: tp };
  if (!/[\p{L}\p{N}]/u.test(text)) return { problem: "Type the text to teach (it needs at least one word)." };
  if (utf8Bytes(text) > MAX_TEACH_BYTES) return { problem: "That text is larger than 64 KiB; use Teach a file instead." };
  const src = source.trim();
  if (src && (utf8Bytes(src) > 2048 || CONTROL.test(src))) return { problem: "The source must be one line of at most 2,048 bytes." };
  const body: Record<string, unknown> = { store, op: "teach", topic: t, text };
  if (src) body.source = src;
  return { body };
}

/** `nxdbOp` forget body for document `id` (a whole number), or a problem. */
export function forgetBody(store: string, id: number): { body: Record<string, unknown> } | { problem: string } {
  if (storeNameProblem(store)) return { problem: "Choose a registered store first." };
  if (!Number.isSafeInteger(id) || id < 0) return { problem: "A document id is a whole number." };
  return { body: { store, op: "forget", id } };
}

/** `nxdbOp` passages body: one page of documents, optionally of one topic. */
export function passagesBody(store: string, topic: string, page: number): { body: Record<string, unknown> } | { problem: string } {
  if (storeNameProblem(store)) return { problem: "Choose a registered store first." };
  const t = topic.trim();
  if (t && topicProblem(t)) return { problem: topicProblem(t) as string };
  const body: Record<string, unknown> = { store, op: "passages", limit: PAGE_SIZE, offset: Math.max(0, Math.floor(page)) * PAGE_SIZE };
  if (t) body.topic = t;
  return { body };
}

/** A readable problem with a link, or null: http(s) only, no credentials, at most 2,048 bytes (CWE-20). */
export function urlProblem(url: string): string | null {
  if (!url || utf8Bytes(url) > 2048 || CONTROL.test(url)) return "Type a link of at most 2,048 characters.";
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return "That is not a link.";
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return "Only http and https links can be remembered.";
  if (u.username || u.password) return "A link with a user name or password is refused.";
  return null;
}

/** `nxdbOp` research_lookup body (nothing is fetched: the store answers from what it remembered), or a problem. */
export function lookupBody(store: string, url: string): { body: Record<string, unknown> } | { problem: string } {
  if (storeNameProblem(store)) return { problem: "Choose a registered store first." };
  const p = urlProblem(url.trim());
  if (p) return { problem: p };
  return { body: { store, op: "research_lookup", url: url.trim() } };
}

/** `nxdbOp` research_remember body: the text the person pasted for a link, kept as that link's one current copy. */
export function rememberBody(store: string, url: string, title: string, text: string, topic: string): { body: Record<string, unknown> } | { problem: string } {
  const look = lookupBody(store, url);
  if ("problem" in look) return look;
  const t = topic.trim();
  const tp = topicProblem(t);
  if (tp) return { problem: tp };
  if (!/[\p{L}\p{N}]/u.test(text)) return { problem: "Paste the page text to remember." };
  if (utf8Bytes(text) > MAX_TEACH_BYTES) return { problem: "That text is larger than 64 KiB." };
  if (utf8Bytes(title) > 512 || CONTROL.test(title)) return { problem: "The title must be one line of at most 512 bytes." };
  return { body: { store, op: "research_remember", url: url.trim(), title: title.trim(), text, topic: t } };
}

/** `nxdbOp` import body for a Markdown or plain-text file the person picked, or a problem. */
export function importBody(store: string, topic: string, fileName: string, content: string): { body: Record<string, unknown> } | { problem: string } {
  if (storeNameProblem(store)) return { problem: "Choose a registered store first." };
  const t = topic.trim();
  const tp = topicProblem(t);
  if (tp) return { problem: tp };
  // SECURITY: only the base name is sent (never a local path, CWE-200); Markdown and text only (no converter here).
  const name = (fileName.split(/[\\/]/).pop() ?? "").trim();
  if (!/^[^\u0000-\u001f\u007f-\u009f]{1,200}\.(md|markdown|txt)$/i.test(name)) return { problem: "Pick a .md or .txt file." };
  if (utf8Bytes(content) > MAX_FILE_BYTES) return { problem: "That file is larger than 200 KiB; import it with `nxdb store import` instead." };
  if (!/[\p{L}\p{N}]/u.test(content)) return { problem: "That file holds no words." };
  return { body: { store, op: "import", topic: t, name, markdown: content } };
}

/** Plain words for the fixed codes `nxdb store op` and the op route answer with. */
export function nxdbOpErrorText(error: string): string {
  const codes: Record<string, string> = {
    jail_unavailable: "This computer cannot confine store writes (Linux needs Landlock; Windows needs AppContainer support, Windows 8 or later), so changes are refused.",
    read_only: "The store was opened read-only.",
    bad_topic: "The store refused that topic name.",
    bad_text: "The store refused that text (it needs words and no NUL characters).",
    bad_url: "The store refused that link.",
    unknown_id: "No document with that id is in the store.",
    store_busy: "Another program is changing this store. Try again in a moment.",
    document_too_large: "That document is too large.",
    request_too_large: "That request is too large.",
    missing_field: "A required field is missing.",
    not_a_store: "That folder is not an NXDB store.",
    research_unavailable: "This store has no research cache yet; remember a link first.",
    edit_refused: "The store refused the change.",
  };
  const code = Object.keys(codes).find((c) => error.includes(c));
  return code ? codes[code] : explainNxdbError(error);
}
