/**
 * File: claude-ui/tests/file-changes.test.ts
 * Purpose: Task cards with diffs (plan DEV-19): proposed files are read from ```nexus-file blocks (longer fences
 *          allowed), unsafe paths and oversized or excess files are skipped, and linked checks are found from the
 *          board items of a chat.
 * Security: malicious inputs: traversal (`..`), absolute and drive paths, backslashes, control characters, more than
 *           MAX_FILES files, oversized content (CWE-22, CWE-400).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { MAX_FILE_CHARS, MAX_FILES, linkedCheckIds, parseFileChanges, safeRelPath } from "../src/lib/fileChanges.ts";
import type { DevBoard } from "../src/bridge/develop-types.ts";

test("reads whole files from nexus-file blocks, longer fences included", () => {
  const reply = [
    "Here:",
    '```nexus-file path="src/a.ts"',
    "export const a = 1;",
    "```",
    '````nexus-file path="docs/b.md"',
    "Example:",
    "```sh",
    "ls",
    "```",
    "````",
    '```nexus-file path="src/a.ts"',
    "export const a = 2;",
    "```",
  ].join("\n");
  const { changes, skipped } = parseFileChanges(reply);
  assert.deepEqual(skipped, []);
  assert.deepEqual(changes, [
    { path: "src/a.ts", content: "export const a = 2;\n" },
    { path: "docs/b.md", content: "Example:\n```sh\nls\n```\n" },
  ]);
  assert.deepEqual(parseFileChanges("```ts\nnot a file block\n```").changes, []);
});

test("unsafe paths, oversized files and too many files are skipped", () => {
  for (const bad of ["../x", "a/../../x", "/etc/passwd", "C:/x", "C:\\x", "a\\b", "a//b", "./a", "a\u0001b", ""]) assert.equal(safeRelPath(bad), false, bad);
  for (const ok of ["a", "src/a.ts", ".github/workflows/ci.yml", "a b/c.txt"]) assert.equal(safeRelPath(ok), true, ok);
  const block = (p: string, c = "x") => `\`\`\`nexus-file path="${p}"\n${c}\n\`\`\``;
  const r = parseFileChanges([block("../evil"), block("big.txt", "y".repeat(MAX_FILE_CHARS + 1)), ...Array.from({ length: MAX_FILES + 2 }, (_, i) => block(`f${i}.txt`))].join("\n"));
  assert.equal(r.changes.length, MAX_FILES);
  assert.equal(r.skipped.length, 4);
  assert.ok(r.skipped[0].includes("not a safe path"));
  assert.ok(r.skipped[1].includes("KiB"));
});

test("linked checks come from the chat's board items", () => {
  const board = {
    items: [
      { threadIds: ["th_a"], checkIds: ["ck_1", "ck_gone"] },
      { threadIds: ["th_b"], checkIds: ["ck_2"] },
      { threadIds: ["th_a", "th_b"], checkIds: ["ck_1", "ck_3"] },
    ],
    checks: [{ id: "ck_1" }, { id: "ck_2" }, { id: "ck_3" }],
  } as unknown as DevBoard;
  assert.deepEqual(linkedCheckIds(board, "th_a"), ["ck_1", "ck_3"]);
  assert.deepEqual(linkedCheckIds(board, "th_x"), []);
});

test("file blocks are shown as a pointer to the Changes card", async () => {
  const { stripFileBlocks } = await import("../src/lib/fileChanges.ts");
  assert.equal(stripFileBlocks('Done.\n```nexus-file path="a.md"\nx\n```\nBye'), "Done.\n*Proposed change to a.md, shown under Changes.*\nBye");
});
