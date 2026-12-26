// =============================================================================
// File: crates/nexus-sheet/src/inspect.rs
// Purpose: looks inside a calculated book (rows OMS-E8, OMS-I1, OMS-I2, OMS-D6 of
//          docs/roadmap/OMASHEET-CONCEPTS-PLAN.md): what each formula reads (its precedents) and the whole book as
//          JSON (`nexus-sheet print --json`) for the desktop's Sheets panel, the IDE and other tools.
// Inputs:  `.nxs` text (UNTRUSTED).
// Outputs: serde_json values: names, cells as written, calculated values as text, precedents, diagnostics.
// Security controls: nothing is executed (CWE-94); the sheet caps of crate::sheet bound the output (CWE-400);
//          values are JSON strings, the reader must still escape them for its own page (CWE-79).
// Dependencies: serde_json (already in the workspace).
// =============================================================================

use crate::expr::Expr;
use crate::sheet::{Book, Cell, Diag, Style, Ty};
use serde_json::{json, Value as Json};

/// Format id of the JSON output.
pub const FORMAT: &str = "nxs-book-v1";

/// Names a formula reads directly: constants by name, columns as `Sheet.Col`, each once, in the order written.
/// `sheet` is the sheet the formula is in (`None` for a constant).
pub fn precedents(book: &Book, sheet: Option<usize>, x: &Expr) -> Vec<String> {
    let mut out = vec![];
    collect(book, sheet, x, &mut out);
    out
}

/// Walks the tree. Its depth is capped by the parser (CWE-674).
fn collect(book: &Book, sheet: Option<usize>, x: &Expr, out: &mut Vec<String>) {
    let mut push = |s: String| {
        if !out.contains(&s) {
            out.push(s);
        }
    };
    match x {
        Expr::Num(..) | Expr::Text(..) | Expr::Bool(..) => {}
        Expr::Name(n, _) => {
            // Same lookup order as the evaluator: a column of this sheet, then a constant.
            match sheet.map(|si| &book.sheets[si]) {
                Some(s) if s.cols.iter().any(|c| &c.name == n) => push(format!("{}.{n}", s.name)),
                _ => push(n.clone()),
            }
        }
        Expr::Field(s, c, _) => push(format!("{s}.{c}")),
        Expr::Neg(a, _) | Expr::Not(a, _) => collect(book, sheet, a, out),
        Expr::Index(a, b, _) | Expr::Bin(_, a, b, _) => {
            collect(book, sheet, a, out);
            collect(book, sheet, b, out);
        }
        Expr::Call(_, args, _) => args.iter().for_each(|a| collect(book, sheet, a, out)),
        Expr::Method(on, _, args, _) => {
            collect(book, sheet, on, out);
            args.iter().for_each(|a| collect(book, sheet, a, out));
        }
    }
}

/// Diagnostics as JSON objects `{line, col, message, help}`.
pub fn diags_json(diags: &[Diag]) -> Json {
    diags
        .iter()
        .map(|d| json!({"line": d.line, "col": d.col, "message": d.msg, "help": d.help}))
        .collect()
}

/// Reads and calculates `src` and describes everything in it. Cells carry `text` (as written), `kind`
/// (`input`, `calc`, `formula`) and `value` (calculated, `null` when it failed).
pub fn book_json(src: &str) -> Json {
    let mut b = Book::parse(src);
    let diags = b.calculate();
    let lines: Vec<&str> = src.lines().collect();
    // The text after the sign that starts a formula, taken from the line it was written on.
    let after = |line: usize, sign: &str| -> String {
        lines
            .get(line - 1)
            .and_then(|l| l.split_once(sign))
            .map(|(_, f)| f.trim().to_string())
            .unwrap_or_default()
    };
    let mut consts = vec![];
    for i in 0..b.consts.len() {
        let (name, x, line, _) = b.consts[i].clone();
        let value = b.eval(&x, None).ok().map(|v| Style::Plain.write(&v));
        consts.push(json!({
            "name": name, "line": line, "formula": after(line, "="), "value": value,
            "reads": precedents(&b, None, &x),
        }));
    }
    let mut sheets = vec![];
    for si in 0..b.sheets.len() {
        let cols = b.sheets[si].cols.len();
        let values: Vec<_> = (0..cols).map(|ci| b.column(si, ci)).collect();
        let s = &b.sheets[si];
        let columns: Vec<Json> = s
            .cols
            .iter()
            .map(|c| {
                let f = c.formula.as_ref();
                json!({
                    "name": c.name,
                    "type": c.ty.map(|t| match t { Ty::Number => "Number", Ty::Text => "Text", Ty::Bool => "Bool" }),
                    "unit": c.unit.as_ref().map(|u| u.text.clone()),
                    "formula": f.map(|(_, line, _)| after(*line, ":=")),
                    "line": f.map(|(_, line, _)| *line),
                    "reads": f.map(|(x, _, _)| precedents(&b, Some(si), x)).unwrap_or_default(),
                })
            })
            .collect();
        let rows: Vec<Json> = s
            .rows
            .iter()
            .enumerate()
            .map(|(ri, (cells, line))| {
                let written = lines
                    .get(line - 1)
                    .map(|l| crate::sheet::split_row(l))
                    .unwrap_or_default();
                let cells: Vec<Json> = cells
                    .iter()
                    .enumerate()
                    .map(|(ci, c)| {
                        let reads = match c {
                            Cell::Formula(x, _, _) => precedents(&b, Some(si), x),
                            _ => vec![],
                        };
                        json!({
                            "text": written.get(ci),
                            "kind": match c { Cell::Lit(_) => "input", Cell::Calc => "calc", Cell::Formula(..) => "formula" },
                            "value": values[ci][ri].as_ref().ok().map(|v| Style::Plain.write(v)),
                            "reads": reads,
                        })
                    })
                    .collect();
                json!({"line": line, "cells": cells})
            })
            .collect();
        sheets.push(json!({"name": s.name, "columns": columns, "rows": rows}));
    }
    json!({"format": FORMAT, "consts": consts, "sheets": sheets, "diagnostics": diags_json(&diags)})
}
