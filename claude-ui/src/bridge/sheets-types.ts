/**
 * File: claude-ui/src/bridge/sheets-types.ts
 * Purpose: shapes of the Sheets panel's bridge call `sheets.calc` (plan OMS-E8). They mirror `nxs-book-v1` of the
 *          Rust crate nexus-sheet (src/inspect.rs) plus the `rowCount` that claude-rust core/src/sheets_bridge.rs adds.
 * Security: types only. Every text comes from a file and is untrusted: render it as text only (CWE-79).
 */

/** One value as text, or null when it could not be calculated (the reason is in `diagnostics`). */
export type SheetValue = string | null;

export interface SheetCell {
  /** The text in the file. */
  text: string | null;
  /** `input` may be edited; `calc` follows the column formula; `formula` is written in this cell. */
  kind: "input" | "calc" | "formula";
  value: SheetValue;
  /** What the cell's own formula reads, for example `Runs.Rate`. */
  reads: string[];
}

export interface SheetColumn {
  name: string;
  type: "Number" | "Text" | "Bool" | null;
  unit: string | null;
  /** The column formula, or null for inputs. */
  formula: string | null;
  line: number | null;
  reads: string[];
}

export interface SheetTable {
  name: string;
  columns: SheetColumn[];
  rows: { line: number; cells: SheetCell[] }[];
  /** Rows in the file; `rows` holds at most the first 500. */
  rowCount: number;
}

export interface SheetConst {
  name: string;
  line: number;
  formula: string;
  value: SheetValue;
  reads: string[];
}

export interface SheetProblem {
  line: number;
  col: number;
  message: string;
  help: string | null;
}

export interface SheetBook {
  format: "nxs-book-v1";
  consts: SheetConst[];
  sheets: SheetTable[];
  diagnostics: SheetProblem[];
}

/** One change of the text; rows count from 0. The core refuses formulas and calculated cells. */
export type SheetEdit =
  | { action: "setCell"; sheet: string; row: number; column: string; value: string }
  | { action: "addRow" | "removeRow"; sheet: string; row: number };

export type SheetCalc = { ok: true; text: string; book: SheetBook } | { ok: false; error: string; code: string };
