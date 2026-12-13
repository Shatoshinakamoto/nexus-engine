/**
 * File: claude-ui/tests/catdb.test.ts
 * Purpose: Checks the Category database helpers (src/lib/catdb.ts): the window applies the runtime's name and
 *          category allow-lists and builds exact `catdbOp` bodies; hostile input (paths, traversal, credentials in
 *          links, oversized text) is refused before any request is built.
 * Security: CWE-20 / CWE-22 allow-lists, CWE-400 caps, CWE-522 credential links.
 * Dependencies: node:test, node:assert (run with tsx, see package.json "test").
 */
import test from "node:test";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { bareModelName, dbNameProblem, MAX_TEACH_FILE_BYTES, normalizeCategory, rememberBody, teachBody, teachFileProblem } from "../src/lib/catdb";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";

test("database names and categories follow the runtime's allow-lists", () => {
  assert.equal(dbNameProblem("notes_1-a"), null);
  for (const bad of ["", "Notes", "../x", "a/b", "x".repeat(49), "a.catdb"]) assert.notEqual(dbNameProblem(bad), null, bad);
  assert.equal(normalizeCategory(" /Science/Space/ "), "science/space");
  for (const bad of ["", "a//b", "../etc", "a b", "a/b/c/d/e/f/g", "a/%"]) assert.equal(normalizeCategory(bad), null, bad);
});

test("teach and research bodies are exact and refuse hostile input", () => {
  const t = teachBody("notes", "Science/Space", "orbit text", " ");
  assert.deepEqual(t, { body: { op: "teach", db: "notes", category: "science/space", text: "orbit text", source: "desktop" } });
  assert.ok("problem" in teachBody("notes", "a", "x".repeat(256 * 1024 + 1), "s"));
  assert.ok("problem" in teachBody("", "a", "x", "s"));
  const r = rememberBody("notes", "https://example.org/a", "T", "science", "page text", 30);
  assert.deepEqual(r, { body: { op: "research_remember", db: "notes", url: "https://example.org/a", title: "T", category: "science", text: "page text", ttl_days: 30 } });
  for (const bad of ["file:///etc/passwd", "https://u:p@example.org/", "javascript:alert(1)"]) assert.ok("problem" in rememberBody("notes", bad, "", "a", "x", 0), bad);
  assert.equal((rememberBody("notes", "https://e.org/", "", "a", "x", 99999) as { body: { ttl_days: number } }).body.ttl_days, 0);
  assert.equal(bareModelName("/m/qwen.dbrt"), "qwen");
});

test("NTI-75: Teach a file checks the picked file and catdbOp passes the document keys only", () => {
  for (const ok of ["report.docx", "Budget 2026.PDF", "notes.md", "a.b.epub"]) assert.equal(teachFileProblem(ok, 10), null, ok);
  for (const bad of ["", "../x.pdf", "dir/x.pdf", "c:\\x.pdf", "x.exe", "x", ".pdf", "..", "a\u0000.pdf", "x".repeat(300)]) {
    assert.notEqual(teachFileProblem(bad, 10), null, bad);
  }
  assert.notEqual(teachFileProblem("a.pdf", 0), null);
  assert.notEqual(teachFileProblem("a.pdf", MAX_TEACH_FILE_BYTES + 1), null);
  assert.equal(teachFileProblem("a.pdf", MAX_TEACH_FILE_BYTES), null);
  const call = resolveEndpoint(RUNTIME_ENDPOINTS as never, "catdbOp", {
    op: "teach", db: "notes", category: "a", document: "UEsDBA==", name: "r.docx", chunk_chars: 4000, path: "/etc/passwd", __proto__x: 1,
  }) as { body: Record<string, unknown> };
  assert.deepEqual(call.body, { op: "teach", db: "notes", category: "a", document: "UEsDBA==", name: "r.docx", chunk_chars: 4000 });
});

test("NTI-107: notebook ops are allow-listed, pass the picks only, and document picks are parsed and capped", async () => {
  const { parseDocumentPicks } = await import("../src/components/NotebookView");
  assert.deepEqual(parseDocumentPicks(" a.pdf, b.docx\n\n c.md ,"), ["a.pdf", "b.docx", "c.md"]);
  assert.equal(parseDocumentPicks(Array.from({ length: 40 }, (_, i) => `d${i}.md`).join(",")).length, 32);
  const call = resolveEndpoint(RUNTIME_ENDPOINTS as never, "catdbOp", {
    op: "notebook_ask", db: "notes", prompt: "q", model: "m", documents: ["a.pdf"], categories: ["docs"], endpoint: "http://evil", path: "/etc",
  }) as { body: Record<string, unknown> };
  assert.deepEqual(call.body, { op: "notebook_ask", db: "notes", prompt: "q", model: "m", documents: ["a.pdf"], categories: ["docs"] });
  for (const op of ["notebook_overview", "notebook_passage"]) assert.doesNotThrow(() => resolveEndpoint(RUNTIME_ENDPOINTS as never, "catdbOp", { op, db: "notes" }));
  assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS as never, "catdbOp", { op: "notebook_speak", db: "notes" }));
});

test("PC check 2026-12-13: every change re-reads the database list, so the counters move after teaching", () => {
  const src = readFileSync(new URL("../src/components/CategoryDatabase.tsx", import.meta.url), "utf8");
  // The counters come from catdbList; only refresh() reads it. refreshDb() alone left them at 0.
  assert.equal((src.match(/await refreshDb\(db\)/g) ?? []).length, 0);
  assert.ok((src.match(/await refresh\(db\)/g) ?? []).length >= 4);
});
