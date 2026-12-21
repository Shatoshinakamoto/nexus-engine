// =============================================================================
// Security references in this file: CWE-400, CWE-1333 (cited in the comments below).
//
// File: crates/nexus-runtime/src/pdf_table_repair.rs
// Purpose: NTI-72 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). pdf-inspector's layout heuristic sometimes
//          pulls the list or paragraph that FOLLOWS a table into the table: either as extra trailing rows
//          (`|1.|Rotate the beds.||`) or merged into the last row (`|Tools 1. 2. 3.|Rotate ... Add ...|150|120|`),
//          and in both cases it adds a "ghost" column that the header and the real rows never use. This module
//          repairs the Markdown the PDF converter produced: it moves that spilled text back out below the table
//          (as a list when the markers and sentences line up, otherwise as a paragraph) and drops the ghost column.
//
// Rule (structural, not a guess about wording): a column with an EMPTY header cell that is empty in every body
// row except a trailing run of rows is a ghost column; the run is spilled text. Each spilled row must have one of
// two exact shapes (a lone list marker + text, or the last row ending in a run of markers + text); if any row in
// the run has another shape the table is left exactly as it was. A table is never changed otherwise, apart from
// columns that are empty in every row including the header (they carry nothing).
//
// Inputs:  Markdown produced by the PDF converter inside the imprisoned `nexus-docconv` helper (UNTRUSTED text).
// Outputs: Markdown with repaired tables and the number of repairs.
// Trust boundary: runs inside the helper after the converter (same sandbox), on text only.
// Security controls:
//   - CWE-400: one linear pass per table; at most MAX_COLS columns are examined (wider tables are left as they
//     are); output grows by at most a few bytes per spilled row and the caller re-checks its output cap.
//   - CWE-1333 (ReDoS): no regular expressions; markers are matched with bounded hand-written scanners.
//   - No text is invented or dropped: every word of the input appears in the output (a property the unit tests
//     check), only its place changes.
// Dependencies: standard library only.
// =============================================================================

/// Tables wider than this are left untouched (cost bound; real tables in documents are far narrower).
const MAX_COLS: usize = 256;

/// Repairs every pipe table in `md`; returns the new Markdown and how many tables were changed.
///
/// # Security
/// Pure text transform with linear cost (see the module header); never panics on any input (fuzzed in tests).
pub fn repair(md: &str) -> (String, usize) {
    let lines: Vec<&str> = md.split('\n').collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut repaired = 0usize;
    let mut i = 0;
    while i < lines.len() {
        // A table is a row line followed by a separator line, then row lines.
        if is_row(lines[i]) && i + 1 < lines.len() && is_separator(lines[i + 1]) {
            let mut end = i + 2;
            while end < lines.len() && is_row(lines[end]) {
                end += 1;
            }
            let header = split_row(lines[i]);
            let body: Vec<Vec<String>> = lines[i + 2..end].iter().map(|l| split_row(l)).collect();
            match repair_table(header, body) {
                Some((table, spilled)) => {
                    repaired += 1;
                    out.extend(table);
                    if !spilled.is_empty() {
                        out.push(String::new());
                        out.extend(spilled);
                        // Keep the next block separate (unless a blank line already follows).
                        if end < lines.len() && !lines[end].trim().is_empty() {
                            out.push(String::new());
                        }
                    }
                }
                None => out.extend(lines[i..end].iter().map(|s| s.to_string())),
            }
            i = end;
        } else {
            out.push(lines[i].to_string());
            i += 1;
        }
    }
    (out.join("\n"), repaired)
}

/// True for a pipe-table row line (`|a|b|`).
fn is_row(line: &str) -> bool {
    let t = line.trim();
    t.len() >= 2 && t.starts_with('|') && t.ends_with('|')
}

/// True for a separator line (`|---|:--:|`).
fn is_separator(line: &str) -> bool {
    if !is_row(line) {
        return false;
    }
    let cells = split_row(line);
    !cells.is_empty()
        && cells.iter().all(|c| {
            let c = c.trim_matches(':');
            c.len() >= 3 && c.bytes().all(|b| b == b'-')
        })
}

/// Splits a row into trimmed cells, honouring `\|` escapes (kept escaped in the cell text).
fn split_row(line: &str) -> Vec<String> {
    let t = line.trim();
    let inner = &t[1..t.len() - 1];
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut esc = false;
    for ch in inner.chars() {
        if esc {
            cur.push(ch);
            esc = false;
        } else if ch == '\\' {
            cur.push(ch);
            esc = true;
        } else if ch == '|' {
            cells.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    cells.push(cur.trim().to_string());
    cells
}

/// Writes one row back as `|a|b|`.
fn join_row(cells: &[String]) -> String {
    let mut s = String::from("|");
    for c in cells {
        s.push_str(c);
        s.push('|');
    }
    s
}

/// A list marker kind found in a spilled row.
#[derive(Clone, Debug, PartialEq)]
enum Marker {
    /// `1.` / `12)` and so on; the number as written.
    Number(String),
    /// A bullet glyph.
    Bullet,
}

/// Parses a cell that is exactly one list marker (`1.`, `2)`, `•`, `-`, `–`, `*`, `◦`, `▪`).
fn parse_marker(tok: &str) -> Option<Marker> {
    match tok {
        "•" | "-" | "–" | "*" | "◦" | "▪" | "·" => return Some(Marker::Bullet),
        _ => {}
    }
    let b = tok.as_bytes();
    if (2..=4).contains(&b.len()) {
        let (num, end) = b.split_at(b.len() - 1);
        if (end == b"." || end == b")") && num.iter().all(u8::is_ascii_digit) {
            return Some(Marker::Number(tok[..tok.len() - 1].to_string()));
        }
    }
    None
}

/// Splits `Tools 1. 2. 3.` into (`Tools`, [1, 2, 3]): the longest run of whitespace-separated markers at the end.
fn trailing_markers(cell: &str) -> (String, Vec<Marker>) {
    let toks: Vec<&str> = cell.split_whitespace().collect();
    let mut k = toks.len();
    while k > 0 && parse_marker(toks[k - 1]).is_some() {
        k -= 1;
    }
    let markers = toks[k..].iter().filter_map(|t| parse_marker(t)).collect();
    (toks[..k].join(" "), markers)
}

/// Splits running text into sentences at `. `, `! ` or `? ` followed by an upper-case letter or digit.
fn sentences(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut start = 0;
    for i in 0..chars.len() {
        let end_mark = matches!(chars[i], '.' | '!' | '?');
        let next_starts = i + 2 < chars.len()
            && chars[i + 1] == ' '
            && (chars[i + 2].is_uppercase() || chars[i + 2].is_ascii_digit());
        if end_mark && next_starts {
            out.push(
                chars[start..=i]
                    .iter()
                    .collect::<String>()
                    .trim()
                    .to_string(),
            );
            start = i + 2;
        }
    }
    let rest: String = chars[start..].iter().collect::<String>().trim().to_string();
    if !rest.is_empty() {
        out.push(rest);
    }
    out
}

/// Renders list items for markers + texts (`1. text` / `- text`).
fn list_lines(markers: &[Marker], texts: &[String]) -> Vec<String> {
    markers
        .iter()
        .zip(texts)
        .map(|(m, t)| match m {
            Marker::Number(n) => format!("{n}. {t}"),
            Marker::Bullet => format!("- {t}"),
        })
        .collect()
}

/// Repairs one table; `None` when nothing needs (or may safely be) changed.
fn repair_table(
    header: Vec<String>,
    mut body: Vec<Vec<String>>,
) -> Option<(Vec<String>, Vec<String>)> {
    let ncols = header.len();
    if !(2..=MAX_COLS).contains(&ncols) || body.iter().any(|r| r.len() != ncols) {
        return None;
    }
    let mut header = header;
    let mut spilled: Vec<String> = Vec::new();
    let mut changed = false;

    // Ghost column: empty header, empty in every body row except a non-empty trailing run.
    let ghost = (1..ncols).find(|&g| {
        if !header[g].is_empty() {
            return false;
        }
        let first = body.iter().position(|r| !r[g].is_empty());
        match first {
            Some(f) => f >= 1 && body[f..].iter().all(|r| !r[g].is_empty()),
            None => false,
        }
    });
    if let Some(g) = ghost {
        let first = body.iter().position(|r| !r[g].is_empty())?;
        let run_len = body.len() - first;
        let mut keep_last: Option<Vec<String>> = None;
        let mut items: Vec<String> = Vec::new();
        for (k, row) in body[first..].iter().enumerate() {
            let others_empty = row
                .iter()
                .enumerate()
                .all(|(c, v)| c == 0 || c == g || v.is_empty());
            if let (Some(m), true) = (parse_marker(&row[0]), others_empty) {
                // Shape A: a lone marker row.
                items.extend(list_lines(&[m], std::slice::from_ref(&row[g])));
            } else if k == run_len - 1 && run_len == 1 {
                // Shape B: the last real row swallowed the list: `Tools 1. 2. 3.` + joined text.
                let (prefix, markers) = trailing_markers(&row[0]);
                if markers.is_empty() || prefix.is_empty() {
                    return None;
                }
                let sents = sentences(&row[g]);
                if sents.len() == markers.len() {
                    items.extend(list_lines(&markers, &sents));
                } else {
                    // Counts do not line up: keep every word, as one paragraph with its markers in front.
                    let marks: Vec<String> = markers
                        .iter()
                        .map(|m| match m {
                            Marker::Number(n) => format!("{n}."),
                            Marker::Bullet => "-".to_string(),
                        })
                        .collect();
                    items.push(format!("{} {}", marks.join(" "), row[g]));
                }
                let mut fixed = row.clone();
                fixed[0] = prefix;
                fixed[g] = String::new();
                keep_last = Some(fixed);
            } else {
                return None;
            }
        }
        body.truncate(first);
        if let Some(r) = keep_last {
            body.push(r);
        }
        spilled = items;
        changed = true;
    }

    // Drop every column that is now empty in all rows, header included.
    let empty_cols: Vec<usize> = (0..ncols)
        .filter(|&c| header[c].is_empty() && body.iter().all(|r| r[c].is_empty()))
        .collect();
    if !empty_cols.is_empty() && empty_cols.len() < ncols {
        let keep = |row: &Vec<String>| -> Vec<String> {
            row.iter()
                .enumerate()
                .filter(|(c, _)| !empty_cols.contains(c))
                .map(|(_, v)| v.clone())
                .collect()
        };
        // False positive: `keep` is used twice (header here, then every body row below).
        #[allow(clippy::redundant_closure_call)]
        {
            header = keep(&header);
        }
        body = body.iter().map(keep).collect();
        changed = true;
    }
    if !changed {
        return None;
    }
    let mut table = vec![
        join_row(&header),
        join_row(&vec!["---".to_string(); header.len()]),
    ];
    table.extend(body.iter().map(|r| join_row(r)));
    Some((table, spilled))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Multiset of words (letters/digits), used to prove no text is lost or invented.
    fn bag(s: &str) -> HashMap<String, usize> {
        let mut m = HashMap::new();
        for w in s
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
        {
            *m.entry(w.to_lowercase()).or_insert(0) += 1;
        }
        m
    }

    #[test]
    fn merged_last_row_becomes_a_list_after_the_table() {
        // The NTI-45 fixture as pdf-inspector 1.27.2 converted it.
        let md = "## Budget\n\n|Item||Planned|Spent|\n|---|---|---|---|\n|Seeds||320|295|\n|Rainwater tank||900|948|\n|Tools 1. 2. 3.|Rotate the tomato beds away from the blight area. Add a second compost bay before March. Run the seed swap on the last Saturday of February.|150|120|\n\n## Next steps\n";
        let (out, n) = repair(md);
        assert_eq!(n, 1);
        assert!(out.contains("|Item|Planned|Spent|\n|---|---|---|\n|Seeds|320|295|\n|Rainwater tank|900|948|\n|Tools|150|120|\n\n1. Rotate the tomato beds away from the blight area.\n2. Add a second compost bay before March.\n3. Run the seed swap on the last Saturday of February.\n\n## Next steps"), "{out}");
        assert_eq!(bag(md), bag(&out));
    }

    #[test]
    fn trailing_marker_rows_become_list_items() {
        let md = "|North0||Bridge1|\n|---|---|---|\n|umber 0||649|\n|linen 1||172|\n|•|Thyme garden dune.||\n|•|Juniper dune bridge.||\nAfter.";
        let (out, n) = repair(md);
        assert_eq!(n, 1);
        assert_eq!(out, "|North0|Bridge1|\n|---|---|\n|umber 0|649|\n|linen 1|172|\n\n- Thyme garden dune.\n- Juniper dune bridge.\n\nAfter.");
        let md2 = "|A||B|\n|---|---|---|\n|x||1|\n|1.|One.||\n|2.|Two.||\n";
        assert_eq!(
            repair(md2).0,
            "|A|B|\n|---|---|\n|x|1|\n\n1. One.\n2. Two.\n"
        );
    }

    #[test]
    fn sentence_count_mismatch_keeps_every_word_as_a_paragraph() {
        let md = "|A||B|\n|---|---|---|\n|x||1|\n|y 1. 2.|only one sentence here|2|\n";
        let (out, n) = repair(md);
        assert_eq!(n, 1);
        assert!(out.contains("|y|2|"), "{out}");
        assert!(out.contains("1. 2. only one sentence here"), "{out}");
        assert_eq!(bag(md), bag(&out));
    }

    #[test]
    fn real_tables_are_left_alone() {
        for md in [
            // Normal table.
            "|A|B|\n|---|---|\n|1|2|\n",
            // Empty header cell but used by every row (a real row-label column).
            "||Q1|Q2|\n|---|---|---|\n|North|1|2|\n|South|3|4|\n",
            // Ghost-like column but the spilled row has another shape (two filled cells): untouched.
            "|A||B|\n|---|---|---|\n|x||1|\n|y|text|2|\n|z|more|3|\n",
            // Numbered first column of a real table (all rows numbered, header named).
            "|No|Item|\n|---|---|\n|1.|Seeds|\n|2.|Tools|\n",
            // Ragged rows: refuse.
            "|A||B|\n|---|---|---|\n|x||1|\n|1.|t|\n",
        ] {
            assert_eq!(repair(md), (md.to_string(), 0), "{md}");
        }
    }

    #[test]
    fn fully_empty_columns_are_dropped() {
        assert_eq!(
            repair("|A||B|\n|---|---|---|\n|1||2|\n").0,
            "|A|B|\n|---|---|\n|1|2|\n"
        );
    }

    #[test]
    fn escaped_pipes_survive() {
        let md = "|A||B|\n|---|---|---|\n|a \\| b||1|\n|1.|One.||\n";
        let (out, _) = repair(md);
        assert!(out.starts_with("|A|B|\n|---|---|\n|a \\| b|1|\n"), "{out}");
    }

    #[test]
    fn fuzz_never_panics_and_never_loses_words() {
        // Deterministic xorshift fuzz over table-like inputs.
        let alphabet = [
            "|", "||", "---", "1.", "2)", "•", "-", " ", "\n", "Ab", "cd. Ef", "\\|", "x", ":", "é",
        ];
        let mut s: u64 = 0x9e3779b97f4a7c15;
        for _ in 0..20_000 {
            let mut md = String::new();
            let n = (s % 40) as usize;
            for _ in 0..n {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                md.push_str(alphabet[(s % alphabet.len() as u64) as usize]);
            }
            let (out, _) = repair(&md);
            assert_eq!(bag(&md), bag(&out), "{md:?} -> {out:?}");
        }
    }
}
