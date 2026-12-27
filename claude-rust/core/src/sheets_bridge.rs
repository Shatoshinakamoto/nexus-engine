//! File: claude-rust/core/src/sheets_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the one bridge handler of the Sheets panel (Develop › Quality › Sheets, plan OMS-E8,
//! docs/roadmap/OMASHEET-CONCEPTS-PLAN.md): `sheets.calc {text, edit?}` calculates the text of a `.nxs` sheet and
//! describes it (values, formulas, what each formula reads, every problem). With `edit` it first changes one input
//! cell or adds or removes one row, and returns the new text.
//! Inputs: window payloads (untrusted): the sheet's text and one edit. Outputs: `{ok, text, book}` envelopes.
//!
//! Security controls:
//! - Text in, text out: this handler opens and writes no file. The panel reads with `workspace.read` and saves with
//!   `workspace.apply`, so the attached-folder rule and the native dialog with the diff stay the only way to a file
//!   (CWE-862, CWE-22, NIST AC-3).
//! - An edit can only store data: nexus-sheet refuses formulas and line breaks in a cell (CWE-94, CWE-116).
//! - Bounded work and answers (CWE-400, CWE-770): the text cap of the workspace, the size, row, depth and number
//!   limits of nexus-sheet, and [`MAX_ROWS_SHOWN`] rows per sheet in the answer. Calculation runs off the main loop.
//!
//! Dependencies: nexus-sheet (the shared sheet engine, no I/O in its calculation), crate::workspace (text cap).

use super::*;
use nexus_sheet::{edit, inspect};

/// Rows of one sheet that cross the bridge; `rowCount` always says how many there are.
pub(super) const MAX_ROWS_SHOWN: usize = 500;

fn bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

/// One checked edit from the payload applied to `text`.
///
/// # Errors
/// An unknown action, a missing field, or what [`nexus_sheet::edit`] refuses (calculated cells, formulas).
fn edited(text: &str, e: &Value) -> Result<String, String> {
    // Shape first: every field is named, typed and bounded before the sheet is touched (CWE-20).
    let s = |k: &str| field(e, k).and_then(Value::as_str);
    let sheet = s("sheet").ok_or("Name the sheet.")?;
    let row = field(e, "row")
        .and_then(Value::as_u64)
        .and_then(|r| usize::try_from(r).ok())
        .ok_or("Name the row.")?;
    match s("action") {
        Some("setCell") => edit::set_cell(
            text,
            sheet,
            row,
            s("column").ok_or("Name the column.")?,
            s("value").ok_or("There is no new value.")?,
        ),
        Some("addRow") => edit::add_row(text, sheet, row),
        Some("removeRow") => edit::remove_row(text, sheet, row),
        _ => Err("Unknown sheet action.".into()),
    }
}

/// The calculated sheet as JSON with at most [`MAX_ROWS_SHOWN`] rows per sheet.
fn described(text: &str) -> Value {
    let mut book = inspect::book_json(text);
    if let Some(sheets) = book.get_mut("sheets").and_then(Value::as_array_mut) {
        for sheet in sheets {
            let mut count = 0;
            if let Some(rows) = sheet.get_mut("rows").and_then(Value::as_array_mut) {
                count = rows.len();
                rows.truncate(MAX_ROWS_SHOWN);
            }
            sheet["rowCount"] = json!(count);
        }
    }
    book
}

impl Bridge {
    /// `sheets.calc {text, edit?: {action, sheet, row, column?, value?}}`.
    pub(super) async fn sheets_calc(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(text) = field(p, "text").and_then(Value::as_str) else {
            return Ok(bad("There is no sheet to calculate."));
        };
        // SECURITY: the same cap as reading and saving a workspace file (CWE-400).
        if text.len() > crate::workspace::MAX_READ_BYTES {
            return Ok(bad("The sheet is larger than 1 MiB."));
        }
        let text = text.to_string();
        let change = field(p, "edit").filter(|e| !e.is_null()).cloned();
        blocking(move || {
            let text = match &change {
                None => text,
                Some(e) => match edited(&text, e) {
                    Ok(t) => t,
                    Err(why) => return Ok(bad(why)),
                },
            };
            let book = described(&text);
            Ok(json!({ "ok": true, "text": text, "book": book }))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHEET: &str = "sheet Runs\n\nTokens : Number tok\nSeconds : Number s\n\n| Run | Tokens | Seconds | Rate |\n| --- | --- | --- | --- |\n| 1 | 100 | 4 | * |\n\nRate := Tokens / Seconds\n";

    #[test]
    fn edits_are_checked_and_only_store_data() {
        let e = |v: Value| edited(SHEET, &v);
        let t = e(json!({"action": "setCell", "sheet": "Runs", "row": 0, "column": "Seconds", "value": "5"})).unwrap();
        assert_eq!(described(&t)["sheets"][0]["rows"][0]["cells"][3]["value"], "20 tok/s");
        assert_eq!(described(&e(json!({"action": "addRow", "sheet": "Runs", "row": 0})).unwrap())["sheets"][0]["rowCount"], 2);
        for bad in [
            json!({"action": "setCell", "sheet": "Runs", "row": 0, "column": "Rate", "value": "5"}),
            json!({"action": "setCell", "sheet": "Runs", "row": 0, "column": "Seconds", "value": "= 1 + 1"}),
            json!({"action": "setCell", "sheet": "Runs", "row": 0, "column": "Seconds", "value": "1 |\n| 2"}),
            json!({"action": "setCell", "sheet": "Runs", "row": -1, "column": "Seconds", "value": "1"}),
            json!({"action": "setCell", "sheet": "Runs", "row": 9, "column": "Seconds", "value": "1"}),
            json!({"action": "removeRow", "sheet": "Other", "row": 0}),
            json!({"action": "write", "sheet": "Runs", "row": 0}),
            json!("setCell"),
        ] {
            assert!(edited(SHEET, &bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn long_sheets_are_cut_with_their_real_length() {
        let mut t = String::from("sheet A\n\n| X |\n| --- |\n");
        for i in 0..MAX_ROWS_SHOWN + 7 {
            t.push_str(&format!("| {i} |\n"));
        }
        let b = described(&t);
        assert_eq!(b["sheets"][0]["rowCount"], MAX_ROWS_SHOWN + 7);
        assert_eq!(b["sheets"][0]["rows"].as_array().unwrap().len(), MAX_ROWS_SHOWN);
    }
}
