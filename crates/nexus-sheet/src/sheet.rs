// =============================================================================
// File: crates/nexus-sheet/src/sheet.rs
// Purpose: the `.nxs` file format and its evaluator (row OMS-E1; concepts C1, C6, C10 of
//          docs/roadmap/OMASHEET-CONCEPTS-PLAN.md; format spec docs/files/nxs-sheet-format.md).
//          A book holds constants and named sheets; a sheet has typed columns (optionally with a unit), a
//          Markdown pipe table of rows, and column formulas (`Col := expr`) applied down every row. Cells may
//          also hold their own formula (`= expr`). Columns are calculated on demand; a column may read its own
//          previous row through `prev(Col, default)`, any other loop is reported as a cycle with its path.
// Inputs:  `.nxs` text (UNTRUSTED).
// Outputs: calculated values, diagnostics (`line:col: error: msg` + `help:`), Markdown tables.
// Security controls: input size, sheet, column, row and recursion caps checked before work (CWE-20, CWE-400,
//          CWE-674); no code execution (closed formula language, CWE-94); cell text written to Markdown has `|`
//          and newlines escaped so a value cannot forge table structure (CWE-116).
// Dependencies: crate::expr, crate::value, crate::units.
// =============================================================================

use crate::expr::{self, Expr, Op};
use crate::units::{self, Dim, Unit};
use crate::value::{self, Num, Value};
use num_bigint::BigInt;
use num_rational::BigRational;
use num_traits::{Signed, ToPrimitive, Zero};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::Arc;

/// Largest file accepted (bytes). SECURITY: CWE-400.
pub const MAX_FILE: usize = 4 * 1024 * 1024;
/// Most sheets per book.
pub const MAX_SHEETS: usize = 64;
/// Most columns per sheet.
pub const MAX_COLS: usize = 256;
/// Most rows per sheet.
pub const MAX_ROWS: usize = 100_000;
/// Deepest chain of column/constant lookups. SECURITY: CWE-674.
const MAX_CHAIN: usize = 256;

/// A diagnostic: 1-based line and column, message, optional hint.
#[derive(Debug, Clone, PartialEq)]
pub struct Diag {
    pub line: usize,
    pub col: usize,
    pub msg: String,
    pub help: Option<String>,
}

impl Diag {
    /// `file:line:col: error: msg` and, when present, a `help:` line.
    pub fn render(&self, file: &str) -> String {
        let mut s = format!("{file}:{}:{}: error: {}", self.line, self.col, self.msg);
        if let Some(h) = &self.help {
            s.push_str(&format!("\n  help: {h}"));
        }
        s
    }
}

/// Declared column type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    Number,
    Text,
    Bool,
}

/// A column: name, declared type and unit (if any), formula (if any) and the line it was written on.
#[derive(Debug, Clone)]
pub struct Column {
    pub name: String,
    pub ty: Option<Ty>,
    pub unit: Option<Unit>,
    pub formula: Option<(Expr, usize, usize)>,
}

/// One cell as written.
#[derive(Debug, Clone)]
pub enum Cell {
    /// A literal value.
    Lit(Value),
    /// `*`: calculated by the column formula.
    Calc,
    /// `= expr`: a formula for this cell only (expr, line, column offset).
    Formula(Expr, usize, usize),
}

/// A sheet.
#[derive(Debug, Clone)]
pub struct Sheet {
    pub name: String,
    pub cols: Vec<Column>,
    /// Rows of cells and the line each row is on.
    pub rows: Vec<(Vec<Cell>, usize)>,
}

/// A parsed book plus everything calculated so far.
#[derive(Debug)]
pub struct Book {
    pub consts: Vec<(String, Expr, usize, usize)>,
    pub sheets: Vec<Sheet>,
    /// Syntax and declaration errors found while reading.
    pub diags: Vec<Diag>,
    /// Calculated columns. Shared, not copied, so a formula that reads a column costs one look-up per row.
    done: HashMap<Key, Arc<Vec<Result<Value, String>>>>,
    /// The rows calculated so far of the columns being worked on, read by `prev()`.
    partial: HashMap<Key, Vec<Result<Value, String>>>,
    /// Finished aggregates (`Col.sum()`): the same answer for every row that asks (CWE-407).
    aggregates: HashMap<(Key, String), Result<Value, String>>,
    busy: Vec<Key>,
    const_done: HashMap<usize, Result<Value, String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Col(usize, usize),
    Const(usize),
}

fn d(line: usize, col: usize, msg: impl Into<String>, help: Option<&str>) -> Diag {
    Diag {
        line,
        col,
        msg: msg.into(),
        help: help.map(str::to_string),
    }
}

pub(crate) fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.starts_with(|c: char| c.is_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// Reads a literal cell: empty, `true`/`false`, a number with an optional unit (`57`, `57 ms`, `1.5GB`), or text.
fn literal(text: &str, col: &Column) -> Result<Value, String> {
    let t = text.trim();
    if t.is_empty() {
        return Ok(Value::Empty);
    }
    if col.ty == Some(Ty::Text) {
        return Ok(Value::Text(t.to_string()));
    }
    if t == "true" || t == "false" {
        return Ok(Value::Bool(t == "true"));
    }
    let (neg, body) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t),
    };
    if let Some((mut n, used)) = expr::number_prefix(body, true)? {
        if used == body.len() {
            if neg {
                n.v = -n.v;
            }
            if let Some(u) = &col.unit {
                if n.dim == Dim::NONE && n.hint.is_none() {
                    let unc = n.unc.map(|x| x * u.factor.to_f64().unwrap_or(1.0));
                    n = Num {
                        unc,
                        ..Num::with_unit(n.v, u)
                    };
                } else if n.dim != u.dim {
                    return Err(format!(
                        "this cell measures {} but column `{}` holds {}",
                        n.dim.name(),
                        col.name,
                        u.text
                    ));
                } else {
                    n.hint = Some(u.clone());
                }
            }
            return Ok(Value::Num(n));
        }
    }
    if col.ty == Some(Ty::Number) {
        return Err(format!("`{t}` is not a number"));
    }
    Ok(Value::Text(t.to_string()))
}

/// Splits a Markdown table row into trimmed cells, honouring `\|` escapes.
pub(crate) fn split_row(line: &str) -> Vec<String> {
    let inner = line.trim().trim_start_matches('|');
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    let mut cells = vec![String::new()];
    let mut esc = false;
    for c in inner.chars() {
        if esc {
            cells.last_mut().unwrap().push(c);
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == '|' {
            cells.push(String::new());
        } else {
            cells.last_mut().unwrap().push(c);
        }
    }
    cells.into_iter().map(|c| c.trim().to_string()).collect()
}

impl Book {
    /// Reads `.nxs` text. Never fails: problems are collected in `diags`, all at once.
    ///
    /// # Security
    /// Size, sheet, column and row caps (CWE-400) before any per-line work.
    pub fn parse(src: &str) -> Book {
        let mut b = Book {
            consts: vec![],
            sheets: vec![],
            diags: vec![],
            done: HashMap::new(),
            partial: HashMap::new(),
            aggregates: HashMap::new(),
            busy: vec![],
            const_done: HashMap::new(),
        };
        if src.len() > MAX_FILE {
            b.diags.push(d(
                1,
                1,
                format!("file larger than {MAX_FILE} bytes"),
                Some("keep big data in a separate file"),
            ));
            return b;
        }
        // Table header of the current sheet, once seen; `sep` once the `---` row is seen.
        let mut header: Option<Vec<String>> = None;
        let mut sep = false;
        let mut decls: Vec<(String, Option<Ty>, Option<Unit>, usize)> = vec![];
        let mut formulas: Vec<(String, Expr, usize, usize)> = vec![];
        let mut raw_rows: Vec<(Vec<String>, usize)> = vec![];
        let mut name: Option<(String, usize)> = None;
        let finish = |b: &mut Book,
                      name: Option<(String, usize)>,
                      header: Option<Vec<String>>,
                      decls: Vec<(String, Option<Ty>, Option<Unit>, usize)>,
                      formulas: Vec<(String, Expr, usize, usize)>,
                      rows: Vec<(Vec<String>, usize)>| {
            let Some((name, nline)) = name else { return };
            let header = header.unwrap_or_default();
            let mut cols: Vec<Column> = header
                .iter()
                .map(|h| Column {
                    name: h.clone(),
                    ty: None,
                    unit: None,
                    formula: None,
                })
                .collect();
            let mut declared: Vec<String> = vec![];
            for (cname, ty, unit, line) in decls {
                if declared.contains(&cname) {
                    b.diags.push(d(
                        line,
                        1,
                        format!("the type of column `{cname}` is given twice"),
                        None,
                    ));
                    continue;
                }
                declared.push(cname.clone());
                match cols.iter_mut().find(|c| c.name == cname) {
                    Some(c) => {
                        c.ty = ty;
                        c.unit = unit;
                    }
                    None => b.diags.push(d(
                        line,
                        1,
                        format!("column `{cname}` is declared but not in the table of `{name}`"),
                        Some("add it to the header row"),
                    )),
                }
            }
            for (cname, e, line, off) in formulas {
                match cols.iter_mut().find(|c| c.name == cname) {
                    Some(c) if c.formula.is_some() => b.diags.push(d(
                        line,
                        1,
                        format!("column `{cname}` has two formulas"),
                        None,
                    )),
                    Some(c) => c.formula = Some((e, line, off)),
                    None => b.diags.push(d(
                        line,
                        1,
                        format!("formula for `{cname}`, which is not a column of `{name}`"),
                        Some("add the column to the header row with `*` in its cells"),
                    )),
                }
            }
            let mut rows_out = vec![];
            for (cells, line) in rows {
                if cells.len() != cols.len() {
                    b.diags.push(d(
                        line,
                        1,
                        format!(
                            "row has {} cells but the header has {}",
                            cells.len(),
                            cols.len()
                        ),
                        None,
                    ));
                    continue;
                }
                let mut out = vec![];
                for (ci, text) in cells.iter().enumerate() {
                    let col = &cols[ci];
                    let cell = if text == "*" {
                        if col.formula.is_none() {
                            b.diags.push(d(
                                line,
                                1,
                                format!("`*` in column `{}`, which has no formula", col.name),
                                Some(&format!("write `{} := ...` below the table", col.name)),
                            ));
                        }
                        Cell::Calc
                    } else if let Some(f) = text.strip_prefix('=') {
                        match expr::parse(f) {
                            Ok(e) => Cell::Formula(e, line, 0),
                            Err(e) => {
                                b.diags.push(Diag {
                                    line,
                                    col: 1,
                                    msg: format!("in a cell of `{}`: {}", col.name, e.msg),
                                    help: e.help,
                                });
                                Cell::Lit(Value::Empty)
                            }
                        }
                    } else if col.formula.is_some() && !text.is_empty() {
                        b.diags.push(d(
                            line,
                            1,
                            format!("a value in column `{}`, which is calculated", col.name),
                            Some("write `*` in calculated cells"),
                        ));
                        Cell::Calc
                    } else if col.formula.is_some() {
                        Cell::Calc
                    } else {
                        match literal(text, col) {
                            Ok(v) => Cell::Lit(v),
                            Err(e) => {
                                b.diags.push(d(
                                    line,
                                    1,
                                    format!("in column `{}`: {e}", col.name),
                                    None,
                                ));
                                Cell::Lit(Value::Empty)
                            }
                        }
                    };
                    out.push(cell);
                }
                rows_out.push((out, line));
            }
            if b.sheets.iter().any(|s| s.name == name) {
                b.diags.push(d(
                    nline,
                    1,
                    format!("sheet `{name}` is defined twice"),
                    None,
                ));
            }
            b.sheets.push(Sheet {
                name,
                cols,
                rows: rows_out,
            });
        };

        for (ln0, raw) in src.lines().enumerate() {
            let ln = ln0 + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with("//") || line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("sheet ") {
                finish(
                    &mut b,
                    name.take(),
                    header.take(),
                    std::mem::take(&mut decls),
                    std::mem::take(&mut formulas),
                    std::mem::take(&mut raw_rows),
                );
                sep = false;
                let n = rest.trim();
                if !valid_name(n) {
                    b.diags.push(d(
                        ln,
                        7,
                        format!("`{n}` is not a sheet name"),
                        Some("use letters, digits and `_`, starting with a letter"),
                    ));
                }
                if b.sheets.len() >= MAX_SHEETS {
                    b.diags
                        .push(d(ln, 1, format!("more than {MAX_SHEETS} sheets"), None));
                    return b;
                }
                name = Some((n.to_string(), ln));
                continue;
            }
            if let Some(rest) = line.strip_prefix("const ") {
                let Some((n, e)) = rest.split_once('=') else {
                    b.diags.push(d(
                        ln,
                        1,
                        "a constant needs `=`",
                        Some("write `const Name = value`"),
                    ));
                    continue;
                };
                let n = n.trim();
                if !valid_name(n) {
                    b.diags
                        .push(d(ln, 7, format!("`{n}` is not a constant name"), None));
                    continue;
                }
                if b.consts.iter().any(|c| c.0 == n) {
                    b.diags.push(d(
                        ln,
                        7,
                        format!("constant `{n}` is defined twice"),
                        Some("the first one would be used; remove or rename one of them"),
                    ));
                    continue;
                }
                let off = raw.find('=').map(|i| i + 1).unwrap_or(0);
                match expr::parse(e) {
                    Ok(x) => b.consts.push((n.to_string(), x, ln, off)),
                    Err(er) => b.diags.push(Diag {
                        line: ln,
                        col: off + er.at + 1,
                        msg: er.msg,
                        help: er.help,
                    }),
                }
                continue;
            }
            if line.starts_with('|') {
                if name.is_none() {
                    b.diags.push(d(
                        ln,
                        1,
                        "a table before any `sheet` line",
                        Some("write `sheet Name` above it"),
                    ));
                    continue;
                }
                let cells = split_row(line);
                if header.is_none() {
                    if cells.len() > MAX_COLS {
                        b.diags
                            .push(d(ln, 1, format!("more than {MAX_COLS} columns"), None));
                    }
                    for (i, c) in cells.iter().enumerate() {
                        if cells[..i].contains(c) {
                            b.diags.push(d(
                                ln,
                                1,
                                format!("column `{c}` is in the header twice"),
                                Some("rename one of them"),
                            ));
                        }
                        if !valid_name(c) {
                            b.diags.push(d(
                                ln,
                                1,
                                format!("`{c}` is not a column name"),
                                Some("use letters, digits and `_`, starting with a letter"),
                            ));
                        }
                    }
                    header = Some(cells.into_iter().take(MAX_COLS).collect());
                } else if !sep {
                    if !cells
                        .iter()
                        .all(|c| !c.is_empty() && c.chars().all(|x| x == '-' || x == ':'))
                    {
                        b.diags.push(d(
                            ln,
                            1,
                            "expected the `| --- |` row under the header",
                            None,
                        ));
                    }
                    sep = true;
                } else if raw_rows.len() >= MAX_ROWS {
                    b.diags.push(d(
                        ln,
                        1,
                        format!("more than {MAX_ROWS} rows"),
                        Some("keep big data in a separate file"),
                    ));
                    return b;
                } else {
                    raw_rows.push((cells, ln));
                }
                continue;
            }
            if let Some((n, e)) = line.split_once(":=") {
                let off = raw.find(":=").unwrap_or(0) + 2;
                match expr::parse(e) {
                    Ok(x) => formulas.push((n.trim().to_string(), x, ln, off)),
                    Err(er) => b.diags.push(Diag {
                        line: ln,
                        col: off + er.at + 1,
                        msg: er.msg,
                        help: er.help,
                    }),
                }
                continue;
            }
            if let Some((n, t)) = line.split_once(':') {
                let mut parts = t.split_whitespace();
                let ty = match parts.next() {
                    Some("Number") => Some(Ty::Number),
                    Some("Text") => Some(Ty::Text),
                    Some("Bool") => Some(Ty::Bool),
                    other => {
                        b.diags.push(d(ln, 1, format!("unknown type `{}`", other.unwrap_or("")), Some("use Number, Text or Bool, then an optional unit: `Cold : Number ms`")));
                        continue;
                    }
                };
                let unit = match parts.next() {
                    None => None,
                    Some(u) => match units::parse(u) {
                        Ok(u) if ty == Some(Ty::Number) => Some(u),
                        Ok(_) => {
                            b.diags
                                .push(d(ln, 1, "only Number columns have a unit", None));
                            None
                        }
                        Err(e) => {
                            b.diags.push(d(
                                ln,
                                1,
                                e,
                                Some(&format!("known units: {}", units::ATOMS)),
                            ));
                            None
                        }
                    },
                };
                decls.push((n.trim().to_string(), ty, unit, ln));
                continue;
            }
            b.diags.push(d(ln, 1, "this line is not part of the format", Some("lines are `sheet`, `const`, `Col : Type unit`, `| table |`, `Col := formula` or `// comment`")));
        }
        finish(&mut b, name, header, decls, formulas, raw_rows);
        b
    }

    /// Calculates every column and constant. Returns all errors (read errors first), each once.
    pub fn calculate(&mut self) -> Vec<Diag> {
        let mut out = self.diags.clone();
        for i in 0..self.consts.len() {
            if let Err(e) = self.constant(i) {
                let (_, x, line, off) = &self.consts[i];
                out.push(d(*line, off + x.at() + 1, e, None));
            }
        }
        for si in 0..self.sheets.len() {
            for ci in 0..self.sheets[si].cols.len() {
                let vals = self.column(si, ci);
                for (ri, v) in vals.iter().enumerate() {
                    if let Err(e) = v {
                        if e.starts_with('\u{1}') {
                            continue; // an error copied from another cell, reported there
                        }
                        let (line, col) = self.where_of(si, ci, ri);
                        out.push(d(
                            line,
                            col,
                            format!(
                                "{}.{} row {}: {e}",
                                self.sheets[si].name,
                                self.sheets[si].cols[ci].name,
                                ri + 1
                            ),
                            None,
                        ));
                    }
                }
            }
        }
        out.dedup();
        out
    }

    fn where_of(&self, si: usize, ci: usize, ri: usize) -> (usize, usize) {
        let s = &self.sheets[si];
        match &s.rows[ri].0[ci] {
            Cell::Formula(_, l, _) => (*l, 1),
            _ => match &s.cols[ci].formula {
                Some((x, l, off)) => (*l, off + x.at() + 1),
                None => (s.rows[ri].1, 1),
            },
        }
    }

    fn constant(&mut self, i: usize) -> Result<Value, String> {
        if let Some(v) = self.const_done.get(&i) {
            return v.clone();
        }
        let key = Key::Const(i);
        self.enter(key)?;
        let x = self.consts[i].1.clone();
        let r = self.eval(&x, None);
        self.busy.pop();
        self.const_done.insert(i, r.clone());
        r
    }

    fn enter(&mut self, key: Key) -> Result<(), String> {
        if let Some(p) = self.busy.iter().position(|k| *k == key) {
            let path: Vec<String> = self.busy[p..]
                .iter()
                .chain(std::iter::once(&key))
                .map(|k| self.key_name(*k))
                .collect();
            return Err(format!("circular reference: {}", path.join(" -> ")));
        }
        if self.busy.len() >= MAX_CHAIN {
            return Err(format!("references nested deeper than {MAX_CHAIN}"));
        }
        self.busy.push(key);
        Ok(())
    }

    fn key_name(&self, k: Key) -> String {
        match k {
            Key::Col(s, c) => format!("{}.{}", self.sheets[s].name, self.sheets[s].cols[c].name),
            Key::Const(i) => self.consts[i].0.clone(),
        }
    }

    /// All values of one column, calculating it (and what it reads) first if needed.
    pub fn column(&mut self, si: usize, ci: usize) -> Arc<Vec<Result<Value, String>>> {
        let key = Key::Col(si, ci);
        if let Some(v) = self.done.get(&key) {
            return Arc::clone(v);
        }
        if let Err(e) = self.enter(key) {
            let n = self.sheets[si].rows.len();
            return Arc::new(vec![Err(e); n]);
        }
        let n = self.sheets[si].rows.len();
        // The rows done so far are visible to `prev()` while the column is being calculated.
        self.partial.insert(key, Vec::with_capacity(n));
        let formula = self.sheets[si].cols[ci].formula.clone();
        for ri in 0..n {
            let r = match self.sheets[si].rows[ri].0[ci].clone() {
                Cell::Lit(v) => Ok(v),
                Cell::Formula(x, _, _) => self.eval(&x, Some((si, ri))),
                Cell::Calc => match &formula {
                    Some((x, _, _)) => self.eval(x, Some((si, ri))),
                    None => Ok(Value::Empty),
                },
            };
            let r = r.and_then(|v| self.conform(si, ci, v));
            if let Some(p) = self.partial.get_mut(&key) {
                p.push(r);
            }
        }
        let vals = Arc::new(self.partial.remove(&key).unwrap_or_default());
        self.busy.pop();
        self.done.insert(key, Arc::clone(&vals));
        vals
    }

    /// Checks a calculated value against the column's declared type and unit, and applies the display unit.
    fn conform(&self, si: usize, ci: usize, v: Value) -> Result<Value, String> {
        let col = &self.sheets[si].cols[ci];
        match (col.ty, &v) {
            (_, Value::Empty) => return Ok(v),
            (Some(Ty::Bool), Value::Bool(_))
            | (Some(Ty::Text), Value::Text(_))
            | (None, _)
            | (Some(Ty::Number), Value::Num(_)) => {}
            (Some(t), _) => {
                return Err(format!(
                    "column `{}` is {:?} but this is {}",
                    col.name,
                    t,
                    kind(&v)
                ))
            }
        }
        match (&col.unit, v) {
            (Some(u), Value::Num(n)) => value::to_unit(&n, u).map(Value::Num),
            (_, v) => Ok(v),
        }
    }

    /// Position of the sheet called `name`.
    pub fn sheet_index(&self, name: &str) -> Option<usize> {
        self.sheets.iter().position(|s| s.name == name)
    }

    /// Finds the column an aggregate or an index names: `Col` (current sheet) or `Sheet.Col`. `None` when the
    /// expression is not a column.
    fn column_of(
        &self,
        x: &Expr,
        row: Option<(usize, usize)>,
    ) -> Result<Option<(usize, usize)>, String> {
        let (si, cname) = match x {
            Expr::Name(n, _) => match row {
                Some((si, _)) if self.sheets[si].cols.iter().any(|c| &c.name == n) => (si, n),
                _ => return Ok(None),
            },
            Expr::Field(s, c, _) => (
                self.sheet_index(s)
                    .ok_or_else(|| format!("no sheet `{s}`"))?,
                c,
            ),
            _ => return Ok(None),
        };
        let ci = self.sheets[si]
            .cols
            .iter()
            .position(|c| &c.name == cname)
            .ok_or_else(|| format!("sheet `{}` has no column `{cname}`", self.sheets[si].name))?;
        Ok(Some((si, ci)))
    }

    /// An aggregate over a whole column, calculated once however many rows ask for it.
    fn aggregate_of(&mut self, si: usize, ci: usize, m: &str) -> Result<Value, String> {
        let key = (Key::Col(si, ci), m.to_string());
        if let Some(v) = self.aggregates.get(&key) {
            return v.clone();
        }
        let vals = self.column(si, ci);
        let r = match vals.iter().find_map(|v| v.as_ref().err()) {
            Some(e) => Err(copied(e)),
            None => {
                let ok: Vec<Value> = vals.iter().filter_map(|v| v.clone().ok()).collect();
                aggregate(m, &ok)
            }
        };
        // A column that is still being calculated answers with "circular": that answer is not the final one.
        if self.done.contains_key(&key.0) {
            self.aggregates.insert(key, r.clone());
        }
        r
    }

    /// Evaluates a formula; `row` is `(sheet, row)` for column formulas and `None` for constants and `eval`.
    pub fn eval(&mut self, x: &Expr, row: Option<(usize, usize)>) -> Result<Value, String> {
        match x {
            Expr::Num(n, _) => Ok(Value::Num(n.clone())),
            Expr::Text(t, _) => Ok(Value::Text(t.clone())),
            Expr::Bool(b, _) => Ok(Value::Bool(*b)),
            Expr::Name(n, _) => {
                if let Some((si, ri)) = row {
                    if let Some(ci) = self.sheets[si].cols.iter().position(|c| &c.name == n) {
                        let vals = self.column(si, ci);
                        return vals[ri].clone().map_err(|e| copied(&e));
                    }
                }
                if let Some(i) = self.consts.iter().position(|c| &c.0 == n) {
                    return self.constant(i);
                }
                Err(format!("unknown name `{n}`"))
            }
            Expr::Field(s, c, _) => Err(format!("`{s}.{c}` is a whole column: use an aggregate such as `.sum()` or a row such as `[0]`")),
            Expr::Index(col, i, _) => {
                let (si, ci) = self.column_of(col, row)?.ok_or("only a column can be indexed")?;
                let vals = self.column(si, ci);
                if let Some(e) = vals.iter().find_map(|v| v.as_ref().err()) {
                    return Err(copied(e));
                }
                let i = self.eval(i, row)?;
                let Value::Num(n) = i else { return Err("an index must be a number".into()) };
                let k = n.v.to_integer().to_i64().filter(|_| n.v.is_integer() && n.dim == Dim::NONE).ok_or("an index must be a whole plain number")?;
                let idx = if k < 0 { vals.len() as i64 + k } else { k };
                vals.get(usize::try_from(idx).map_err(|_| "index out of range")?).cloned().ok_or_else(|| format!("index {k} out of range ({} rows)", vals.len()))?
            }
            Expr::Method(on, m, args, _) => {
                if let Some((si, ci)) = self.column_of(on, row)? {
                    return self.aggregate_of(si, ci, m);
                }
                let mut all = vec![(**on).clone()];
                all.extend(args.iter().cloned());
                self.call(m, &all, row)
            }
            Expr::Call(f, args, _) => self.call(f, args, row),
            Expr::Neg(e, _) => match self.eval(e, row)? {
                Value::Num(mut n) => {
                    n.v = -n.v;
                    Ok(Value::Num(n))
                }
                v => Err(format!("cannot negate {}", kind(&v))),
            },
            Expr::Not(e, _) => match self.eval(e, row)? {
                Value::Bool(b) => Ok(Value::Bool(!b)),
                v => Err(format!("`not` needs a boolean, not {}", kind(&v))),
            },
            Expr::Bin(op, l, r, _) => {
                if matches!(op, Op::And | Op::Or) {
                    let Value::Bool(a) = self.eval(l, row)? else { return Err("`and`/`or` need booleans".into()) };
                    if (*op == Op::And && !a) || (*op == Op::Or && a) {
                        return Ok(Value::Bool(a));
                    }
                    let Value::Bool(b) = self.eval(r, row)? else { return Err("`and`/`or` need booleans".into()) };
                    return Ok(Value::Bool(b));
                }
                let a = self.eval(l, row)?;
                let b = self.eval(r, row)?;
                binary(*op, a, b)
            }
        }
    }

    fn call(
        &mut self,
        f: &str,
        args: &[Expr],
        row: Option<(usize, usize)>,
    ) -> Result<Value, String> {
        let want = |n: usize| {
            if args.len() == n {
                Ok(())
            } else {
                Err(format!("`{f}` takes {n} argument(s)"))
            }
        };
        match f {
            "prev" => {
                // A column's own (or another column's) value on the row above; the default on the first row.
                if args.is_empty() || args.len() > 2 {
                    return Err("`prev` takes a column and an optional default".into());
                }
                let Expr::Name(cn, _) = &args[0] else {
                    return Err("`prev` needs a column name".into());
                };
                let (si, ri) = row.ok_or("`prev` only works in a column")?;
                let ci = self.sheets[si]
                    .cols
                    .iter()
                    .position(|c| &c.name == cn)
                    .ok_or_else(|| format!("unknown column `{cn}`"))?;
                if ri == 0 {
                    return match args.get(1) {
                        Some(x) => self.eval(x, row),
                        None => Ok(Value::Empty),
                    };
                }
                let key = Key::Col(si, ci);
                let own = match self.busy.last() {
                    Some(k) if *k == key => self.partial.get(&key).and_then(|p| p.get(ri - 1)),
                    _ => None,
                };
                let v = match own {
                    Some(v) => v.clone(),
                    None => self.column(si, ci)[ri - 1].clone(),
                };
                v.map_err(|e| format!("\u{1}{e}"))
            }
            "if" => {
                want(3)?;
                match self.eval(&args[0], row)? {
                    Value::Bool(true) => self.eval(&args[1], row),
                    Value::Bool(false) => self.eval(&args[2], row),
                    v => Err(format!("`if` needs a boolean, not {}", kind(&v))),
                }
            }
            "to" => {
                want(2)?;
                let v = self.eval(&args[0], row)?;
                let Value::Text(u) = self.eval(&args[1], row)? else {
                    return Err("`to` needs a unit in quotes: `x.to('ms')`".into());
                };
                let unit = units::parse(&u)?;
                match v {
                    Value::Num(n) => value::to_unit(&n, &unit).map(Value::Num),
                    v => Err(format!("cannot convert {}", kind(&v))),
                }
            }
            "abs" => {
                want(1)?;
                match self.eval(&args[0], row)? {
                    Value::Num(mut n) => {
                        n.v = n.v.abs();
                        Ok(Value::Num(n))
                    }
                    v => Err(format!("`abs` needs a number, not {}", kind(&v))),
                }
            }
            "round" => {
                if args.is_empty() || args.len() > 2 {
                    return Err("`round` takes a number and optional places".into());
                }
                let Value::Num(mut n) = self.eval(&args[0], row)? else {
                    return Err("`round` needs a number".into());
                };
                let places = match args.get(1) {
                    Some(p) => match self.eval(p, row)? {
                        Value::Num(p) if p.v.is_integer() => {
                            p.v.to_integer()
                                .to_u32()
                                .filter(|p| *p <= 18)
                                .ok_or("places must be 0..18")?
                        }
                        _ => return Err("places must be 0..18".into()),
                    },
                    None => 0,
                };
                // Rounds in the display unit, so `round(1234ms, 0)` keeps ms.
                let factor = n
                    .hint
                    .as_ref()
                    .map(|u| u.factor.clone())
                    .unwrap_or_else(|| BigRational::from_integer(1.into()));
                let scale = BigRational::from_integer(BigInt::from(10).pow(places));
                n.v = (&n.v / &factor * &scale).round() / scale * factor;
                Ok(Value::Num(n))
            }
            "min" | "max" => {
                if args.len() < 2 {
                    return Err(format!(
                        "`{f}` takes two or more values (use `.{f}()` on a column)"
                    ));
                }
                let mut vals = vec![];
                for a in args {
                    vals.push(self.eval(a, row)?);
                }
                aggregate(f, &vals)
            }
            _ => Err(format!("unknown function `{f}`")),
        }
    }
}

/// Marks an error taken over from another cell, which is reported there and not again. A circular reference keeps its
/// own text.
fn copied(e: &str) -> String {
    if e.starts_with("circular") {
        e.to_string()
    } else {
        format!("\u{1}{e}")
    }
}

fn kind(v: &Value) -> &'static str {
    match v {
        Value::Num(_) => "a number",
        Value::Bool(_) => "a boolean",
        Value::Text(_) => "text",
        Value::Empty => "an empty cell",
    }
}

fn binary(op: Op, a: Value, b: Value) -> Result<Value, String> {
    match (op, &a, &b) {
        (Op::Eq, Value::Text(x), Value::Text(y)) => return Ok(Value::Bool(x == y)),
        (Op::Ne, Value::Text(x), Value::Text(y)) => return Ok(Value::Bool(x != y)),
        (Op::Eq, Value::Bool(x), Value::Bool(y)) => return Ok(Value::Bool(x == y)),
        (Op::Ne, Value::Bool(x), Value::Bool(y)) => return Ok(Value::Bool(x != y)),
        _ => {}
    }
    let (Value::Num(x), Value::Num(y)) = (&a, &b) else {
        return Err(format!(
            "cannot use {:?} on {} and {}",
            op,
            kind(&a),
            kind(&b)
        ));
    };
    let n = match op {
        Op::Add => value::add(x, y, false)?,
        Op::Sub => value::add(x, y, true)?,
        Op::Mul => value::mul(x, y, false)?,
        Op::Div => value::mul(x, y, true)?,
        Op::Pow => value::pow(x, y)?,
        Op::Pm => {
            if x.unc.is_some() || y.unc.is_some() {
                return Err("`±` takes two exact values".into());
            }
            if y.dim != x.dim && y.dim != Dim::NONE {
                return Err(format!(
                    "the uncertainty measures {} but the value {}",
                    y.dim.name(),
                    x.dim.name()
                ));
            }
            // A plain uncertainty on a quantity is in the value's display unit.
            let f = if y.dim == Dim::NONE {
                x.hint
                    .as_ref()
                    .map(|u| u.factor.clone())
                    .unwrap_or_else(|| BigRational::from_integer(1.into()))
            } else {
                BigRational::from_integer(1.into())
            };
            let u = (&y.v * f)
                .abs()
                .to_f64()
                .ok_or("uncertainty out of range")?;
            Num {
                unc: Some(u),
                ..x.clone()
            }
        }
        _ => {
            let o = value::cmp(x, y)?;
            let t = match op {
                Op::Eq => o == Ordering::Equal,
                Op::Ne => o != Ordering::Equal,
                Op::Lt => o == Ordering::Less,
                Op::Le => o != Ordering::Greater,
                Op::Gt => o == Ordering::Greater,
                Op::Ge => o != Ordering::Less,
                _ => unreachable!("arithmetic handled above"),
            };
            return Ok(Value::Bool(t));
        }
    };
    Ok(Value::Num(n))
}

/// Aggregates over a column (empty cells skipped): sum, mean, estimate (mean ± standard error), min, max, count,
/// trues (booleans that are true), stdev, stderr.
pub fn aggregate(m: &str, vals: &[Value]) -> Result<Value, String> {
    let nums: Vec<&Num> = vals
        .iter()
        .filter_map(|v| if let Value::Num(n) = v { Some(n) } else { None })
        .collect();
    if m == "trues" {
        let t = vals
            .iter()
            .filter(|v| matches!(v, Value::Bool(true)))
            .count();
        return Ok(Value::Num(Num::plain(BigRational::from_integer(
            BigInt::from(t),
        ))));
    }
    if m == "count" {
        return Ok(Value::Num(Num::plain(BigRational::from_integer(
            BigInt::from(vals.iter().filter(|v| !matches!(v, Value::Empty)).count()),
        ))));
    }
    if nums.len() != vals.iter().filter(|v| !matches!(v, Value::Empty)).count() {
        return Err(format!("`{m}` needs numbers only"));
    }
    let first = nums
        .first()
        .ok_or_else(|| format!("`{m}` of an empty column"))?;
    let mut sum = Num {
        v: BigRational::zero(),
        unc: None,
        dim: first.dim,
        hint: first.hint.clone(),
    };
    for n in &nums {
        sum = value::add(&sum, n, false)?;
    }
    let k = BigRational::from_integer(BigInt::from(nums.len()));
    let mean = Num {
        v: &sum.v / &k,
        unc: sum.unc.map(|u| u / nums.len() as f64),
        ..sum.clone()
    };
    let spread = || -> Result<f64, String> {
        if nums.len() < 2 {
            return Err(format!("`{m}` needs at least two values"));
        }
        let mf = mean.v.to_f64().unwrap_or(f64::NAN);
        let ss: f64 = nums
            .iter()
            .map(|n| (n.v.to_f64().unwrap_or(f64::NAN) - mf).powi(2))
            .sum();
        Ok((ss / (nums.len() as f64 - 1.0)).sqrt())
    };
    let pick = |want: Ordering| -> Result<Value, String> {
        let mut best = nums[0];
        for n in &nums[1..] {
            if value::cmp(n, best)? == want {
                best = n;
            }
        }
        Ok(Value::Num(best.clone()))
    };
    match m {
        "sum" => Ok(Value::Num(sum)),
        "mean" => Ok(Value::Num(mean)),
        "min" => pick(Ordering::Less),
        "max" => pick(Ordering::Greater),
        "stdev" | "stderr" => {
            let s = spread()?;
            let s = if m == "stderr" { s / (nums.len() as f64).sqrt() } else { s };
            let v = BigRational::from_float(s).ok_or("spread out of range")?;
            Ok(Value::Num(Num { v, unc: None, ..mean.clone() }))
        }
        "estimate" => {
            let se = spread()? / (nums.len() as f64).sqrt();
            Ok(Value::Num(Num { unc: Some(se), ..mean.clone() }))
        }
        _ => Err(format!("unknown aggregate `{m}`; use sum, mean, estimate, min, max, count, trues, stdev or stderr")),
    }
}

/// Escapes text for a Markdown table cell. SECURITY: a value cannot add cells or rows (CWE-116).
pub fn md_cell(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\n', '\r'], " ")
}

/// How numbers are written in tables and reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Style {
    /// Rounded decimals, `21.3 ± 1.8 tok/s`.
    #[default]
    Plain,
    /// Exact fractions.
    Exact,
    /// Rounded decimals with the uncertainty in the last digits, `21.3(18) tok/s`.
    Concise,
}

impl Style {
    /// Writes one value in this style.
    pub fn write(self, v: &Value) -> String {
        match (self, v) {
            (Style::Concise, Value::Num(n)) => value::format_concise(n),
            _ => value::format_value(v, self == Style::Exact),
        }
    }
}

/// Writes every sheet as a Markdown table of calculated values (`#ERROR` where a cell failed).
pub fn print(book: &mut Book, style: Style) -> String {
    let mut out = String::new();
    for si in 0..book.sheets.len() {
        out.push_str(&format!("sheet {}\n\n", book.sheets[si].name));
        out.push_str(&print_table(book, si, style));
        out.push('\n');
    }
    out
}

/// Writes one sheet (by index) as a Markdown table, without its name.
pub fn print_table(book: &mut Book, si: usize, style: Style) -> String {
    let mut out = String::new();
    {
        let cols: Vec<Arc<Vec<Result<Value, String>>>> = (0..book.sheets[si].cols.len())
            .map(|ci| book.column(si, ci))
            .collect();
        let s = &book.sheets[si];
        let mut grid: Vec<Vec<String>> = vec![s.cols.iter().map(|c| c.name.clone()).collect()];
        for ri in 0..s.rows.len() {
            grid.push(
                cols.iter()
                    .map(|c| match &c[ri] {
                        Ok(v) => md_cell(&style.write(v)),
                        Err(_) => "#ERROR".to_string(),
                    })
                    .collect(),
            );
        }
        let widths: Vec<usize> = (0..s.cols.len())
            .map(|c| {
                grid.iter()
                    .map(|r| r[c].chars().count())
                    .max()
                    .unwrap_or(3)
                    .max(3)
            })
            .collect();
        for (i, r) in grid.iter().enumerate() {
            let cells: Vec<String> = r
                .iter()
                .zip(&widths)
                .map(|(c, w)| format!("{c:<w$}"))
                .collect();
            out.push_str(&format!("| {} |\n", cells.join(" | ")));
            if i == 0 {
                let dashes: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
                out.push_str(&format!("| {} |\n", dashes.join(" | ")));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Faults found in the 2026-12-26 review: overflow of unit exponents, `0 ± u`, names defined twice, slow columns.
    #[test]
    fn long_unit_products_are_refused_not_wrapped() {
        let chain = vec!["x"; 200].join(" * ");
        let mut b = Book::parse(&format!("const x = 2s\nconst y = {chain}\n"));
        let e = b.calculate();
        assert!(
            e.iter().any(|d| d.msg.contains("unit power too large")),
            "{e:?}"
        );
    }

    #[test]
    fn zero_with_an_uncertainty_can_be_multiplied() {
        let mut b =
            Book::parse("const z = 0 ± 2\nconst y = z * 3\nconst q = z / 4\nconst p = z ^ 2\n");
        assert_eq!(b.calculate(), vec![]);
        for (i, want) in [(1, 6.0), (2, 0.5), (3, 0.0)] {
            let Ok(Value::Num(n)) = b.constant(i) else {
                panic!()
            };
            assert!(n.v.is_zero());
            assert_eq!(n.unc, Some(want));
        }
    }

    #[test]
    fn a_name_defined_twice_is_said() {
        let b = Book::parse(
            "const a = 1\nconst a = 2\nsheet S\nx : Number\nx : Text\n| x | x |\n|---|---|\n| 1 | 2 |\n",
        );
        let m: Vec<&str> = b.diags.iter().map(|d| d.msg.as_str()).collect();
        assert!(m.contains(&"constant `a` is defined twice"), "{m:?}");
        assert!(m.contains(&"column `x` is in the header twice"), "{m:?}");
        assert!(
            m.contains(&"the type of column `x` is given twice"),
            "{m:?}"
        );
    }

    /// 20,000 rows that read another column, a whole-column sum and the row above. Copying the columns for every row
    /// took 400 million value copies per column; now each row costs three look-ups.
    #[test]
    fn work_grows_with_the_rows_not_their_square() {
        let n = 20_000;
        let mut src = String::from("sheet S\n| a | share | run |\n|---|---|---|\n");
        for _ in 0..n {
            src.push_str("| 1 | * | * |\n");
        }
        src.push_str("share := a / a.sum()\nrun := prev(run, 0) + a\n");
        let mut b = Book::parse(&src);
        let t = std::time::Instant::now();
        assert_eq!(b.calculate(), vec![]);
        assert!(t.elapsed().as_secs() < 20, "{:?}", t.elapsed());
        let run = b.column(0, 2);
        assert!(
            matches!(&run[n - 1], Ok(Value::Num(x)) if x.v == BigRational::from_integer(BigInt::from(n)))
        );
    }
}
