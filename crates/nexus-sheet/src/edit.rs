// =============================================================================
// File: crates/nexus-sheet/src/edit.rs
// Purpose: changes one input of an `.nxs` file and leaves every other byte as it was (rows OMS-E8 and OMS-I2 of
//          docs/roadmap/OMASHEET-CONCEPTS-PLAN.md): the grid editors of the desktop and the IDE set a cell, add a row
//          or remove a row through these functions, so a file edited in the grid still diffs line by line.
// Inputs:  `.nxs` text and a cell position and text from a window (UNTRUSTED).
// Outputs: the new file text, or a message. Nothing is written here.
// Security controls: calculated cells are read-only and a grid input can't become a formula (CWE-94 class: the
//          person sees a value, not code); `|`, `\` and line breaks can't forge cells or lines (CWE-116); caps of
//          crate::sheet (CWE-400).
// Dependencies: crate::sheet.
// =============================================================================

use crate::sheet::{Book, Cell, MAX_FILE, MAX_ROWS};

/// Longest text of one edited cell.
pub const MAX_CELL: usize = 4_096;

/// Byte ranges of the raw cells of a table line, between its pipes (escaped pipes belong to a cell).
fn raw_cells(line: &str) -> Vec<(usize, usize)> {
    let mut out = vec![];
    let mut esc = false;
    let mut start = None;
    for (i, c) in line.char_indices() {
        if esc {
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == '|' {
            if let Some(s) = start {
                out.push((s, i));
            }
            start = Some(i + 1);
        }
    }
    // A last cell without its closing pipe is legal in the format.
    if let Some(s) = start {
        if !line[s..].trim().is_empty() {
            out.push((s, line.trim_end().len()));
        }
    }
    out
}

/// Text as one cell of a table that a program writes: one line, no forged cells, never a formula or a `*` mark (a
/// leading apostrophe is put in front of those).
///
/// SECURITY: model names, citations and command lines from outside go through here (CWE-94, CWE-116).
pub fn cell_text(text: &str) -> String {
    let one: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_CELL / 4)
        .collect();
    let t = one.trim().replace('\\', "\\\\").replace('|', "\\|");
    if t.starts_with('=') || t == "*" {
        format!("'{t}")
    } else {
        t
    }
}

fn find(book: &Book, sheet: &str, row: usize) -> Result<(usize, usize), String> {
    let si = book.sheet_index(sheet).ok_or("no such sheet")?;
    let line = book.sheets[si].rows.get(row).ok_or("no such row")?.1;
    Ok((si, line))
}

/// Replaces line `line` (1-based) through `f`; the line ending is kept.
fn map_line(src: &str, line: usize, f: impl Fn(&str) -> String) -> Result<String, String> {
    let mut out = String::with_capacity(src.len() + 64);
    for (i, l) in src.split_inclusive('\n').enumerate() {
        if i + 1 == line {
            let body = l.trim_end_matches(['\n', '\r']);
            out.push_str(&f(body));
            out.push_str(&l[body.len()..]);
        } else {
            out.push_str(l);
        }
    }
    if out.len() > MAX_FILE {
        return Err(format!("the file would be larger than {MAX_FILE} bytes"));
    }
    Ok(out)
}

/// Sets one input cell. `row` counts from 0. The text may be empty; it is stored as a value, never as a formula.
///
/// # Errors
/// Unknown sheet, row or column; a calculated cell; text that starts a formula, holds a line break or is too long.
pub fn set_cell(
    src: &str,
    sheet: &str,
    row: usize,
    column: &str,
    text: &str,
) -> Result<String, String> {
    let text = text.trim();
    // SECURITY: a grid input stays data: no formula, no calculated mark, no new line (CWE-94, CWE-116).
    if text.len() > MAX_CELL || text.chars().any(char::is_control) {
        return Err("a cell is one line of at most 4,096 bytes".into());
    }
    if text.starts_with('=') || text == "*" {
        return Err("write formulas in the file itself, not in a cell of the grid".into());
    }
    let book = Book::parse(src);
    let (si, line) = find(&book, sheet, row)?;
    let s = &book.sheets[si];
    let ci = s
        .cols
        .iter()
        .position(|c| c.name == column)
        .ok_or("no such column")?;
    if s.cols[ci].formula.is_some() || !matches!(s.rows[row].0[ci], Cell::Lit(_)) {
        return Err(format!("`{column}` is calculated here, so it is read-only"));
    }
    let esc = text.replace('\\', "\\\\").replace('|', "\\|");
    map_line(src, line, |l| {
        let Some(&(a, b)) = raw_cells(l).get(ci) else {
            return l.to_string();
        };
        // Keep the column's width when the new text fits, so the diff is one cell.
        let width = l[a..b]
            .trim_end_matches(' ')
            .len()
            .max(b - a)
            .saturating_sub(2);
        let pad = width.saturating_sub(esc.chars().count());
        format!("{} {esc}{} {}", &l[..a], " ".repeat(pad), &l[b..])
    })
}

/// Adds an empty row under row `row` (or as the first row when the table has none): inputs empty, calculated
/// columns `*`.
pub fn add_row(src: &str, sheet: &str, row: usize) -> Result<String, String> {
    let book = Book::parse(src);
    let si = book.sheet_index(sheet).ok_or("no such sheet")?;
    let s = &book.sheets[si];
    if s.rows.len() >= MAX_ROWS {
        return Err(format!("more than {MAX_ROWS} rows"));
    }
    let line = s.rows.get(row).ok_or("no such row")?.1;
    let cells: Vec<&str> = s
        .cols
        .iter()
        .map(|c| if c.formula.is_some() { "*" } else { "" })
        .collect();
    let nl = if src.contains("\r\n") { "\r\n" } else { "\n" };
    map_line(src, line, |l| {
        let ranges = raw_cells(l);
        let new: Vec<String> = cells
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let w = ranges
                    .get(i)
                    .map(|(a, b)| l[*a..*b].chars().count().saturating_sub(2))
                    .unwrap_or(0);
                format!(" {c:<w$} ")
            })
            .collect();
        format!("{l}{nl}|{}|", new.join("|"))
    })
}

/// Removes one row. The last row of a table stays (an empty table has no place for the next one).
pub fn remove_row(src: &str, sheet: &str, row: usize) -> Result<String, String> {
    let book = Book::parse(src);
    let (si, line) = find(&book, sheet, row)?;
    if book.sheets[si].rows.len() < 2 {
        return Err("the last row of a table can't be removed".into());
    }
    Ok(src
        .split_inclusive('\n')
        .enumerate()
        .filter(|(i, _)| i + 1 != line)
        .map(|(_, l)| l)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: &str = "// note\nsheet S\n\nT : Number s\n\n| Name | T   | R |\n| ---- | --- | - |\n| a    | 1   | * |\n| b    | 2.5 | * |\n\nR := T * 2\n";

    #[test]
    fn one_cell_changes_and_nothing_else() {
        let out = set_cell(SRC, "S", 1, "T", "3").unwrap();
        assert_eq!(out, SRC.replace("| 2.5 |", "| 3   |"));
        let out = set_cell(SRC, "S", 0, "Name", "x|y").unwrap();
        assert!(out.contains("| x\\|y | 1   | * |"), "{out}");
        assert_eq!(Book::parse(&out).sheets[0].rows.len(), 2);
        assert!(Book::parse(&out).diags.is_empty());
    }

    #[test]
    fn windows_line_ends_are_kept() {
        let win = SRC.replace('\n', "\r\n");
        let out = set_cell(&win, "S", 1, "T", "3").unwrap();
        assert_eq!(out, win.replace("| 2.5 |", "| 3   |"));
        assert!(add_row(&win, "S", 0).unwrap().contains("|\r\n|"));
    }

    #[test]
    fn calculated_cells_and_hostile_text_are_refused() {
        assert!(set_cell(SRC, "S", 0, "R", "1")
            .unwrap_err()
            .contains("read-only"));
        for bad in ["= 1+1", "*", "a\nsheet X", "a\u{1b}[2J"] {
            assert!(set_cell(SRC, "S", 0, "Name", bad).is_err(), "{bad:?}");
        }
        assert!(set_cell(SRC, "S", 9, "Name", "x").is_err());
        assert!(set_cell(SRC, "X", 0, "Name", "x").is_err());
    }

    #[test]
    fn rows_come_and_go() {
        let out = add_row(SRC, "S", 1).unwrap();
        assert!(
            out.contains("| b    | 2.5 | * |\n|      |     | * |\n"),
            "{out}"
        );
        let back = remove_row(&out, "S", 2).unwrap();
        assert_eq!(back, SRC);
        let one = remove_row(SRC, "S", 1).unwrap();
        assert!(remove_row(&one, "S", 0).is_err());
    }
}
