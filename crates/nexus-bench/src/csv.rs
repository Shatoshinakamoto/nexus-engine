// =============================================================================
// File: crates/nexus-bench/src/csv.rs
// Purpose: a small RFC 4180 CSV reader for importer inputs (plan row NBS-21: Epoch AI publishes its benchmark
//          data as CSV files with quoted, multi-line fields). No third-party crate needed for this one format.
// Inputs / trust boundaries: bytes of a downloaded file (UNTRUSTED).
// Outputs: rows of string fields; the first row is the header.
// Security controls: CWE-400 (caps on rows, columns and field size, checked while reading, so a hostile file cannot
//          make it allocate without bound), CWE-20 (UTF-8 required, unterminated quotes refused), NIST SI-10.
// Dependencies: none.
// =============================================================================

//! Bounded RFC 4180 CSV reader.

/// Most rows (header included).
pub const MAX_ROWS: usize = 200_000;
/// Most columns in one row.
pub const MAX_COLS: usize = 256;
/// Largest field in bytes.
pub const MAX_FIELD: usize = 64 * 1024;

/// Parses CSV text into rows. Accepts `\n` and `\r\n` line ends, `""` as an escaped quote inside quoted fields,
/// and a leading UTF-8 byte order mark. Empty lines are skipped.
///
/// # Errors
/// `bad_utf8`, `too_many_rows`, `too_many_columns`, `field_too_big`, `unterminated_quote`, `bad_quote`.
pub fn parse(bytes: &[u8]) -> Result<Vec<Vec<String>>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "bad_utf8")?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut was_quoted = false;
    let mut chars = text.chars().peekable();

    // Ends the current field (and checks the column cap).
    fn end_field(row: &mut Vec<String>, field: &mut String) -> Result<(), String> {
        if row.len() >= MAX_COLS {
            return Err("too_many_columns".into());
        }
        row.push(std::mem::take(field));
        Ok(())
    }

    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.is_empty() && !was_quoted => {
                    quoted = true;
                    was_quoted = true;
                }
                // SECURITY: a quote in the middle of an unquoted field is malformed; refuse rather than guess.
                '"' => return Err("bad_quote".into()),
                ',' => {
                    end_field(&mut row, &mut field)?;
                    was_quoted = false;
                }
                '\r' if chars.peek() == Some(&'\n') => {}
                '\n' => {
                    end_field(&mut row, &mut field)?;
                    was_quoted = false;
                    if !(row.len() == 1 && row[0].is_empty()) {
                        if rows.len() >= MAX_ROWS {
                            return Err("too_many_rows".into());
                        }
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                _ => field.push(c),
            }
        }
        // SECURITY: bound one field (CWE-400).
        if field.len() > MAX_FIELD {
            return Err("field_too_big".into());
        }
    }
    if quoted {
        return Err("unterminated_quote".into());
    }
    if !field.is_empty() || !row.is_empty() || was_quoted {
        end_field(&mut row, &mut field)?;
        if rows.len() >= MAX_ROWS {
            return Err("too_many_rows".into());
        }
        rows.push(row);
    }
    Ok(rows)
}

/// Rows as header-keyed records; rows shorter than the header get empty strings, longer rows are refused.
///
/// # Errors
/// As [`parse`], plus `empty` and `ragged_row`.
pub fn records(bytes: &[u8]) -> Result<(Vec<String>, Vec<Vec<String>>), String> {
    let mut rows = parse(bytes)?;
    if rows.is_empty() {
        return Err("empty".into());
    }
    let header = rows.remove(0);
    for r in &mut rows {
        if r.len() > header.len() {
            return Err("ragged_row".into());
        }
        r.resize(header.len(), String::new());
    }
    Ok((header, rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_multiline_and_escapes() {
        let t = "a,b,c\r\n1,\"x, \"\"y\"\"\nz\",3\n\n4,,\n";
        let r = parse(t.as_bytes()).unwrap();
        assert_eq!(r[0], vec!["a", "b", "c"]);
        assert_eq!(r[1], vec!["1", "x, \"y\"\nz", "3"]);
        assert_eq!(r[2], vec!["4", "", ""]);
        assert_eq!(r.len(), 3);
        // No final newline and a byte order mark.
        assert_eq!(
            parse("\u{feff}a,\"b\"".as_bytes()).unwrap(),
            vec![vec!["a", "b"]]
        );
        assert_eq!(parse(b"a,\"\"").unwrap(), vec![vec!["a", ""]]);
    }

    #[test]
    fn hostile_input_is_refused() {
        assert_eq!(parse(b"a,\"open").unwrap_err(), "unterminated_quote");
        assert_eq!(parse(b"a,b\"c").unwrap_err(), "bad_quote");
        assert_eq!(parse(&[0xff, 0xfe]).unwrap_err(), "bad_utf8");
        let wide = ",".repeat(MAX_COLS + 1);
        assert_eq!(parse(wide.as_bytes()).unwrap_err(), "too_many_columns");
        let big = "x".repeat(MAX_FIELD + 1);
        assert_eq!(parse(big.as_bytes()).unwrap_err(), "field_too_big");
        assert_eq!(records(b"a\n1,2\n").unwrap_err(), "ragged_row");
        let (h, rows) = records(b"a,b\n1\n").unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(rows[0], vec!["1", ""]);
    }
}
