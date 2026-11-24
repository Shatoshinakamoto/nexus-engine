/**
 * File: claude-ui/tests/approval-pages.test.ts
 * Purpose: Unit tests for shared/approval-pages.ts, the layout of native confirmation dialogs (PR 4c): long lines
 *          are wrapped, never cut; long requests go on pages; a request that needs more than 8 pages is refused.
 * Security: these are the checks that nothing deciding what runs is hidden from the person (CWE-451), and that
 *           a dialog cannot be made endless (CWE-400). Invisible characters are built from code points, so this
 *           file holds none.
 * Dependencies: node:test, node:assert.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { cleanDialogText, DIALOG_LINE_CHARS, DIALOG_MAX_PAGES, DIALOG_PAGE_LINES, dialogPageLine, layoutDialogDetail, tooLongToShow, wrapDialogLine } from "../src/shared/approval-pages.ts";

test("lines up to 300 characters stay whole; longer ones continue, indented, with nothing cut", () => {
  assert.deepEqual(wrapDialogLine("x".repeat(300)), ["x".repeat(300)]);
  const long = wrapDialogLine("x".repeat(700));
  assert.deepEqual(long.map((l) => l.length), [300, 300, 104]);
  assert.ok(long.slice(1).every((l) => l.startsWith("  ")));
  assert.equal(long.map((l, i) => (i ? l.slice(2) : l)).join(""), "x".repeat(700), "every character is kept");
  // A space in the second half of the piece is the break; the space itself is dropped.
  assert.deepEqual(wrapDialogLine(`${"a".repeat(200)} ${"b".repeat(200)}`), ["a".repeat(200), `  ${"b".repeat(200)}`]);
  // A space early in the piece is not used, so pieces are not tiny.
  assert.equal(wrapDialogLine(`a ${"b".repeat(400)}`)[0].length, 300);
});

test("a line is never split inside a character outside the Basic Multilingual Plane", () => {
  const face = String.fromCodePoint(0x1f600);
  const pieces = wrapDialogLine("x".repeat(299) + face);
  assert.deepEqual(pieces, ["x".repeat(299), `  ${face}`]);
  for (const p of wrapDialogLine((face + "y").repeat(300))) assert.doesNotThrow(() => encodeURIComponent(p), "no lone surrogate");
});

test("control, separator and bidi characters cannot add lines or reverse text", () => {
  const evil = `evil${String.fromCharCode(0x202e)}reversed${String.fromCharCode(0x2028)}line\nAllow?\u0000`;
  assert.equal(cleanDialogText(evil), "evil reversed line Allow?");
  assert.deepEqual(layoutDialogDetail([evil]), { ok: true, pages: [["evil reversed line Allow?"]] });
});

test("12 lines a page, at most 8 pages; more is refused with a plain reason", () => {
  const lines = (n: number) => Array.from({ length: n }, (_, i) => `line ${i + 1}`);
  assert.deepEqual(layoutDialogDetail([]), { ok: true, pages: [[]] });
  const one = layoutDialogDetail(lines(12));
  assert.ok(one.ok && one.pages.length === 1);
  const two = layoutDialogDetail(lines(13));
  assert.ok(two.ok && two.pages.length === 2 && two.pages[1][0] === "line 13");
  const full = layoutDialogDetail(lines(DIALOG_PAGE_LINES * DIALOG_MAX_PAGES));
  assert.ok(full.ok && full.pages.length === DIALOG_MAX_PAGES);
  assert.deepEqual(layoutDialogDetail(lines(97)), { ok: false, lines: 97 });
  // Wrapped pieces count as lines too.
  assert.deepEqual(layoutDialogDetail(["x".repeat(DIALOG_LINE_CHARS * 97)]).ok, false);
  assert.equal(dialogPageLine(1, 1), null);
  assert.equal(dialogPageLine(2, 3), "Page 2 of 3");
  assert.match(tooLongToShow(97), /97 lines; at most 96 fit on 8 pages/);
});
