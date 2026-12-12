/**
 * File: claude-ui/src/lib/catdb.ts
 * Purpose: Pure helpers for the Model Workshop "Category database" step (components/CategoryDatabase.tsx): the same
 *          name and category rules the runtime's catdb crate applies, and the exact `catdbOp` request bodies, so the
 *          window refuses bad input before a request is built and tests can check the bodies without a runtime.
 * Inputs: text the person typed. Outputs: request bodies or a readable problem.
 * Security: allow-lists mirror crates/nexus-catdb (database names `[a-z0-9_-]{1,48}`, category segments
 *           `[a-z0-9_-]{1,48}`, at most 6 levels, CWE-20 / CWE-22); text caps mirror the runtime (CWE-400). The
 *           runtime checks everything again; links are never fetched by the window or the runtime (CWE-918).
 * Dependencies: none.
 */

/** Largest passage the runtime accepts (bytes). */
export const MAX_TEXT_BYTES = 256 * 1024;
const NAME = /^[a-z0-9_-]{1,48}$/;
const SEGMENT = /^[a-z0-9_-]{1,48}$/;

/** A readable problem with a database name, or null. */
export function dbNameProblem(name: string): string | null {
  return NAME.test(name) ? null : "Use 1-48 lowercase letters, digits, _ or -.";
}

/** Normalises a category path ("Science/Space/" -> "science/space") or returns null when it breaks the rules. */
export function normalizeCategory(path: string): string | null {
  const p = path.trim().replace(/^\/+|\/+$/g, "").toLowerCase();
  if (!p) return null;
  const segs = p.split("/");
  if (segs.length > 6 || !segs.every((s) => SEGMENT.test(s))) return null;
  return segs.join("/");
}

/** UTF-8 size of a text. */
export function utf8Bytes(text: string): number {
  return new TextEncoder().encode(text).length;
}

/** `teach` body, or a problem. */
export function teachBody(db: string, category: string, text: string, source: string): { body: Record<string, unknown> } | { problem: string } {
  const cat = normalizeCategory(category);
  if (dbNameProblem(db)) return { problem: "Choose a database first." };
  if (!cat) return { problem: "Category: up to 6 levels like science/space, each 1-48 lowercase letters, digits, _ or -." };
  if (!text.trim()) return { problem: "Paste the text to teach." };
  if (utf8Bytes(text) > MAX_TEXT_BYTES) return { problem: "That text is larger than 256 KiB; split it into parts." };
  return { body: { op: "teach", db, category: cat, text, source: source.trim().slice(0, 2048) || "desktop" } };
}

/** `research_remember` body, or a problem. Only http(s) links; the window never opens them. */
export function rememberBody(db: string, url: string, title: string, category: string, text: string, ttlDays: number): { body: Record<string, unknown> } | { problem: string } {
  const t = teachBody(db, category, text, url);
  if ("problem" in t) return t;
  if (!/^https?:\/\/[^\s@]+$/i.test(url.trim())) return { problem: "Use an http or https link without a user name or password." };
  const ttl = Number.isInteger(ttlDays) && ttlDays >= 0 && ttlDays <= 3650 ? ttlDays : 0;
  return { body: { op: "research_remember", db, url: url.trim(), title: title.trim().slice(0, 300), category: t.body.category, text, ttl_days: ttl } };
}

/** Bare model name the runtime binds to ("qwen.dbrt" -> "qwen"). */
export function bareModelName(name: string): string {
  return (name.split(/[\\/]/).pop() ?? name).replace(/\.(nexus|nxm|dbrt)$/i, "");
}

/** File extensions "Teach a file" accepts (the same list as TEACH_FILE_EXTENSIONS in claude-rust core/src/catdb_bridge.rs). */
export const TEACH_FILE_EXTENSIONS: readonly string[] = [
  "doc", "docx", "docm", "odt", "pdf", "ppt", "pps", "pot", "pptx", "pptm", "ppsx", "ppsm", "odp", "xls", "xlsx",
  "xlsm", "xlsb", "ods", "rtf", "epub", "csv", "html", "htm", "xhtml", "json", "md",
];
/** Largest file "Teach a file" sends (2.5 MiB; the same as MAX_TEACH_FILE_BYTES in catdb_bridge.rs). */
export const MAX_TEACH_FILE_BYTES = 2560 * 1024;

/**
 * Checks a picked file before it is read: a bare name with an allow-listed extension, at most 2.5 MiB.
 * SECURITY: the name is only a citation label, never a path (CWE-22); the native side checks again.
 */
export function teachFileProblem(name: string, size: number): string | null {
  if (!name || name.length > 255) return "The file name is empty or too long.";
  if (/[\/\\]/.test(name) || name === "." || name === ".." || /[\u0000-\u001f\u007f]/.test(name)) return "Pick a file, not a path.";
  const dot = name.lastIndexOf(".");
  if (dot <= 0) return "The file needs an extension such as .docx or .pdf.";
  if (!TEACH_FILE_EXTENSIONS.includes(name.slice(dot + 1).toLowerCase())) {
    return "That kind of file cannot be taught. Use an office file, PDF, e-book, HTML, JSON or Markdown.";
  }
  if (size <= 0) return "The file is empty.";
  if (size > MAX_TEACH_FILE_BYTES) return "The file is larger than 2.5 MiB. Teach it with `nexus-catdb teach FILE` instead.";
  return null;
}
