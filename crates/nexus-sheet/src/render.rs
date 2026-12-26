// =============================================================================
// File: crates/nexus-sheet/src/render.rs
// Purpose: Markdown reports with live values (row OMS-E3, concept C8 of docs/roadmap/OMASHEET-CONCEPTS-PLAN.md). A
//          template holds `{{ formula }}` and `{{ table Sheet }}` places and names its sheets; rendering fills them,
//          so a measured number in a page is calculated from its inputs instead of copied by hand. Any mistake fails
//          the whole render.
// Inputs:  template text and `.nxs` texts (UNTRUSTED); an optional date for `Now`, given by the caller.
// Outputs: the finished Markdown, or every problem at once as `file:line:col: error: ...` lines.
// Security controls: CWE-94 (closed formula language), CWE-22 (a template can only name plain relative files, the
//          caller resolves them under one folder), CWE-79 / CWE-116 (`<`, `&`, pipes and line breaks in values are
//          escaped), CWE-400 (template size, places and include caps). Deterministic: no clock, no randomness, no
//          network; the same input always gives the same bytes.
// Dependencies: crate::sheet, crate::expr.
// =============================================================================

use crate::expr;
use crate::sheet::{print_table, Book, Diag, Style, MAX_FILE};

/// Most `{{ }}` places in one template.
pub const MAX_PLACES: usize = 2_000;
/// Most sheet files one template names.
pub const MAX_INCLUDES: usize = 16;
/// The line that names a sheet file: `<!-- nxs: runs.nxs -->`.
const INCLUDE: &str = "<!-- nxs:";

/// A problem, with the file it is in.
pub type Problem = (String, Diag);

fn diag(line: usize, col: usize, msg: impl Into<String>, help: Option<&str>) -> Diag {
    Diag {
        line,
        col,
        msg: msg.into(),
        help: help.map(str::to_string),
    }
}

/// True for a relative path of plain names, such as `runs.nxs` or `data/runs.nxs`.
/// SECURITY: no `..`, no absolute path, no drive letter, no backslash (CWE-22).
pub fn plain_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 200
        && p.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        })
}

/// Escapes a value for running Markdown text or a table. SECURITY: values can't open HTML (CWE-79, CWE-116).
fn html(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;")
}

/// The date `Now` stands for: `YYYY-MM-DD`, optionally with `THH:MM:SSZ`.
pub fn now_ok(s: &str) -> bool {
    let shape = |s: &str, pat: &str| {
        s.len() == pat.len()
            && s.bytes().zip(pat.bytes()).all(|(c, p)| match p {
                b'0' => c.is_ascii_digit(),
                p => c == p,
            })
    };
    shape(s, "0000-00-00") || shape(s, "0000-00-00T00:00:00Z")
}

/// Fills a template. `name` is the template's file name for messages, `load` reads an included sheet file by its
/// plain relative path, `now` is the value of the constant `Now` (without it, using `Now` is an error, so a page can't
/// change by itself from one day to the next).
///
/// # Errors
/// Every problem of the sheets and the template, in file order. Nothing is rendered then.
pub fn render(
    name: &str,
    template: &str,
    now: Option<&str>,
    load: &mut dyn FnMut(&str) -> Result<String, String>,
) -> Result<String, Vec<Problem>> {
    let one = |d: Diag| vec![(name.to_string(), d)];
    if template.len() > MAX_FILE {
        return Err(one(diag(1, 1, "template too large", None)));
    }
    let mut problems: Vec<Problem> = vec![];
    // All sheets become one book. `parts` remembers which file each stretch of its lines came from.
    let mut src = String::new();
    let mut parts: Vec<(usize, String, usize)> = vec![]; // first book line, file, first line in that file
    let mut at = 1usize;
    let mut push = |file: &str, first: usize, text: &str, src: &mut String| {
        parts.push((at, file.to_string(), first));
        for l in text.lines() {
            src.push_str(l);
            src.push('\n');
            at += 1;
        }
    };
    if let Some(n) = now {
        if !now_ok(n) {
            return Err(one(diag(
                1,
                1,
                "`--now` needs YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ",
                None,
            )));
        }
        push("--now", 1, &format!("const Now = '{n}'"), &mut src);
    }
    // First pass: sheet files and ```nxs blocks. `skip` marks template lines that don't reach the page.
    let lines: Vec<&str> = template.lines().collect();
    let mut skip = vec![false; lines.len()];
    let mut code = vec![false; lines.len()];
    let mut includes = 0;
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        if let Some(rest) = t.strip_prefix(INCLUDE) {
            skip[i] = true;
            includes += 1;
            let file = rest.trim_end_matches("-->").trim();
            if includes > MAX_INCLUDES {
                return Err(one(diag(
                    i + 1,
                    1,
                    format!("more than {MAX_INCLUDES} sheet files"),
                    None,
                )));
            }
            if !plain_path(file) {
                problems.push((
                    name.into(),
                    diag(
                        i + 1,
                        1,
                        "not a plain relative file name",
                        Some("write `<!-- nxs: runs.nxs -->`; the file sits beside the template"),
                    ),
                ));
            } else {
                match load(file) {
                    Ok(text) => push(file, 1, &text, &mut src),
                    Err(e) => {
                        problems.push((name.into(), diag(i + 1, 1, format!("{file}: {e}"), None)))
                    }
                }
            }
        } else if let Some(fence) = ["```", "~~~"].iter().find(|f| t.starts_with(**f)) {
            // ```nxs is calculated and shown; ```nxs hidden is calculated only.
            let hidden = t[3..].trim() == "nxs hidden";
            let sheet = hidden || t[3..].trim() == "nxs";
            let end = (i + 1..lines.len())
                .find(|&j| lines[j].trim().starts_with(fence))
                .unwrap_or(lines.len());
            if sheet {
                push(name, i + 2, &lines[i + 1..end].join("\n"), &mut src);
            }
            for j in i..(end + 1).min(lines.len()) {
                skip[j] = hidden;
                code[j] = true;
            }
            i = end;
        }
        i += 1;
    }
    let mut book = Book::parse(&src);
    for d in book.calculate() {
        let (first, file, line0) = parts
            .iter()
            .rev()
            .find(|p| p.0 <= d.line)
            .cloned()
            .unwrap_or((1, name.to_string(), 1));
        problems.push((
            file,
            Diag {
                line: d.line - first + line0,
                ..d
            },
        ));
    }
    // Second pass: fill the places. Code fences are copied as they are.
    let mut out = String::new();
    let mut places = 0;
    for (ln, l) in lines.iter().enumerate() {
        if skip[ln] {
            continue;
        }
        if code[ln] {
            out.push_str(l);
            out.push('\n');
            continue;
        }
        let mut pos = 0;
        while let Some(p) = l[pos..].find("{{") {
            let open = pos + p;
            // `\{{` writes the braces themselves.
            if l[..open].ends_with('\\') {
                out.push_str(&l[pos..open - 1]);
                out.push_str("{{");
                pos = open + 2;
                continue;
            }
            out.push_str(&l[pos..open]);
            let Some(q) = l[open..].find("}}") else {
                problems.push((
                    name.into(),
                    diag(
                        ln + 1,
                        open + 1,
                        "`{{` without `}}` on the same line",
                        Some("write `\\{{` for plain braces"),
                    ),
                ));
                pos = l.len();
                break;
            };
            let inner = &l[open + 2..open + q];
            pos = open + q + 2;
            places += 1;
            if places > MAX_PLACES {
                return Err(one(diag(
                    ln + 1,
                    open + 1,
                    format!("more than {MAX_PLACES} places"),
                    None,
                )));
            }
            match place(&mut book, inner, now.is_some()) {
                Ok(s) => out.push_str(&s),
                Err((off, msg, help)) => problems.push((
                    name.into(),
                    Diag {
                        line: ln + 1,
                        col: open + 3 + off,
                        msg,
                        help,
                    },
                )),
            }
        }
        out.push_str(&l[pos..]);
        out.push('\n');
    }
    if problems.is_empty() {
        Ok(out)
    } else {
        Err(problems)
    }
}

/// One `{{ }}` place: `table Sheet`, a formula, or a formula with ` as concise` / ` as exact` after it.
fn place(
    book: &mut Book,
    inner: &str,
    has_now: bool,
) -> Result<String, (usize, String, Option<String>)> {
    let lead = inner.len() - inner.trim_start().len();
    let t = inner.trim();
    let (t, style) = match t.rsplit_once(" as ") {
        Some((f, "concise")) => (f, Style::Concise),
        Some((f, "exact")) => (f, Style::Exact),
        _ => (t, Style::Plain),
    };
    if let Some(sheet) = t.strip_prefix("table ") {
        let si = book
            .sheet_index(sheet.trim())
            .ok_or((lead, "no such sheet".to_string(), None))?;
        return Ok(html(print_table(book, si, style).trim_end()));
    }
    let x = expr::parse(t).map_err(|e| (lead + e.at, e.msg, e.help))?;
    match book.eval(&x, None) {
        Ok(v) => Ok(html(&crate::sheet::md_cell(&style.write(&v)))),
        Err(e) => {
            let help = (e.contains("`Now`") && !has_now)
                .then(|| "give the date with `--now YYYY-MM-DD`".to_string());
            Err((
                lead + x.at(),
                e.trim_start_matches('\u{1}').to_string(),
                help,
            ))
        }
    }
}
