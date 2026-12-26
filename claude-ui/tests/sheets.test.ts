/**
 * File: claude-ui/tests/sheets.test.ts
 * Purpose: the Sheets panel (plan OMS-E8): the grid shows inputs as fields and calculated cells as read-only text,
 *          marks what a formula reads, and escapes file text; the browser preview keeps the core's edit rules.
 * Security: covers markup from a sheet file (CWE-79) and refused formulas and calculated cells (CWE-94).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { DEMO_SHEET, mockSheetsCalc } from "../src/bridge/mockSheets";
import type { SheetTable } from "../src/bridge/sheets-types";
import { SheetGrid } from "../src/components/develop/DevelopSheets";

const grid = (sheet: SheetTable, picked: string[] = []) => renderToStaticMarkup(createElement(SheetGrid, { sheet, picked, pick: () => {}, edit: () => {}, busy: false }));

test("preview calculator: edits inputs, refuses calculated cells and formulas", () => {
  const first = mockSheetsCalc(DEMO_SHEET);
  assert.ok(first.ok);
  if (!first.ok) return;
  assert.equal(first.book.sheets[0]!.rows[0]!.cells[3]!.value, "20 tok/s");
  const set = (column: string, value: string) => mockSheetsCalc(DEMO_SHEET, { action: "setCell", sheet: "Runs", row: 0, column, value });
  const changed = set("Seconds", "25.6");
  assert.ok(changed.ok && changed.book.sheets[0]!.rows[0]!.cells[3]!.value === "10 tok/s");
  for (const [column, value] of [["Rate", "1"], ["Seconds", "=1"], ["Seconds", "1 | 2"], ["Nope", "1"]] as const) assert.equal(set(column, value).ok, false, `${column} ${value}`);
  const added = mockSheetsCalc(DEMO_SHEET, { action: "addRow", sheet: "Runs", row: 2 });
  assert.ok(added.ok && added.book.sheets[0]!.rowCount === 4 && added.book.diagnostics.length === 1);
  assert.equal(mockSheetsCalc("sheet Other\n").ok, false);
});

test("grid: inputs are fields, calculated cells are not, read columns are marked, markup is text", () => {
  const r = mockSheetsCalc(DEMO_SHEET);
  assert.ok(r.ok);
  if (!r.ok) return;
  const sheet = r.book.sheets[0]!;
  const html = grid(sheet, sheet.columns[3]!.reads);
  assert.equal((html.match(/<input/g) ?? []).length, 9);
  assert.equal((html.match(/aria-readonly/g) ?? []).length, 3);
  assert.equal((html.match(/data-read/g) ?? []).length, 2);
  assert.match(html, /Tokens \/ Seconds/);
  const hostile = structuredClone(sheet);
  hostile.name = hostile.columns[0]!.name = hostile.rows[0]!.cells[3]!.value = "<img src=x onerror=alert(1)>";
  assert.ok(!grid(hostile).includes("<img"));
  const long = { ...sheet, rowCount: 900 };
  assert.match(grid(long), /The first 3 of 900 rows/);
});
