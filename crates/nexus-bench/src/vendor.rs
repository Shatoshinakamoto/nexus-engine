// =============================================================================
// File: crates/nexus-bench/src/vendor.rs
// Security summary: CWE-20, CWE-117, CWE-400, CWE-345, CWE-918; NIST SI-10, CM-3, SA-9 (details below).
// Purpose: vendor-page importer (plan row NBS-22). A vendor's model card, system card, technical report or blog
//          states benchmark scores in tables. This module reads an already-downloaded copy of such a page (Markdown
//          or HTML), finds its tables, and turns the cells that a reviewed mapping names into unsigned
//          `nexus-bench-import-v1` records: tier I2 (self-reported) for the publisher's own models, I3 (shown, never
//          scored) for anything else the mapping chooses to keep. Everything the mapping does not cover (an unknown
//          benchmark row, an unknown model column, a cell that is not a plain number) goes to a review queue instead
//          of being guessed.
// Inputs / trust boundaries: the page bytes are UNTRUSTED (fetched from the internet by
//          scripts/research/nbs_fetch_vendor.py); the mapping file is reviewed data. The mapping pins the page's
//          SHA-256, so a page that changed after review is refused (`page_changed`) and has to be re-reviewed.
// Outputs: a `Batch` of records (every record cites the URL, the page digest and the table cell) and a review list.
// Security controls: CWE-400 (page, table, row, column and cell caps; linear scanners, no regex), CWE-20 (numbers
//          parsed strictly, ranges checked against the registry unit, mapping validated against the registry),
//          CWE-117 (record text cleaned of control characters), CWE-345 (page digest pinned; record digest = page
//          digest), CWE-918 (no network access here), NIST CM-3 (mapping changes are reviewed data; the importer
//          never invents a mapping), SA-9 (publisher, licence and locator kept per record).
// Dependencies: serde, serde_json, sha2 (already used by the crate).
// =============================================================================

//! Vendor-page importer: tables of self-reported scores -> cited import records + a review queue.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::importers::{clean, Batch, MAX_BATCH};
use crate::record::{to_micro, ImportRecord, ImportTier, Source, StatedConfig, IMPORT_FORMAT};

/// Mapping file format id.
pub const VENDOR_MAP_FORMAT: &str = "nexus-bench-vendor-map-v1";
/// Largest page read (CWE-400).
pub const MAX_PAGE: usize = 8 * 1024 * 1024;
/// Most tables, rows per table, columns per row and characters per cell kept from one page (CWE-400).
pub const MAX_TABLES: usize = 200;
pub const MAX_ROWS: usize = 2_000;
pub const MAX_COLS: usize = 64;
pub const MAX_CELL: usize = 500;
/// Most table mappings, model columns and benchmark rows in one mapping file.
const MAX_MAPS: usize = 32;
const MAX_ENTRIES: usize = 256;

/// One page table: rows of cell texts (row 0 is the header).
pub type Table = Vec<Vec<String>>;

/// How a mapped table is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Layout {
    /// One row per benchmark, one column per model.
    BenchmarksInRows,
    /// One row per model, one column per benchmark.
    ModelsInRows,
}

/// How a page writes a benchmark's numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scale {
    /// `87.3` means 0.873.
    Percent,
    /// `0.873` means 0.873.
    Fraction,
    /// Kept as written (ratings, scores out of 10, ...).
    Raw,
}

/// A model as the page names it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelEntry {
    /// The column header (or row label) on the page.
    pub name: String,
    /// Model id recorded in the import (vendor id and version as the vendor names it).
    pub model_id: String,
    /// `I2` for the publisher's own models; `I3` for numbers it reports about others (shown, never scored).
    pub tier: ImportTier,
    /// Thinking / effort setting the page states for this model, if any.
    #[serde(default)]
    pub thinking: Option<String>,
}

/// A benchmark as the page names it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchEntry {
    pub name: String,
    pub benchmark: String,
    pub version: String,
    pub scale: Scale,
    #[serde(default)]
    pub shots: Option<u32>,
    #[serde(default)]
    pub pass_k: Option<u32>,
    #[serde(default)]
    pub notes: Option<String>,
}

/// One reviewed table mapping.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableMap {
    /// Header text of the column that holds the row labels (benchmark names or model names).
    pub label_header: String,
    pub layout: Layout,
    pub models: Vec<ModelEntry>,
    pub benchmarks: Vec<BenchEntry>,
    /// Row labels and column headers that are known not to be scores (parameter counts, categories, models the
    /// mapping chose not to import). They are not sent to review.
    #[serde(default)]
    pub ignore: Vec<String>,
}

/// A reviewed mapping for one vendor page.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VendorMap {
    pub format: String,
    /// Short id (`deepseek-r1-readme`), used in file names.
    pub id: String,
    pub url: String,
    pub publisher: String,
    pub title: String,
    #[serde(default)]
    pub published: Option<String>,
    pub licence: String,
    /// SHA-256 of the page copy the mapping was reviewed against.
    pub page_sha256: String,
    pub tables: Vec<TableMap>,
}

/// Something a reviewer has to look at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReviewItem {
    /// Which mapped table (its label header).
    pub table: String,
    /// `table_not_found`, `unmapped_benchmark`, `unmapped_model`, `row_not_found`, `column_not_found`, `bad_value`,
    /// `value_out_of_range`.
    pub kind: String,
    /// The page text concerned (cleaned, capped).
    pub text: String,
}

/// Lower-case letters and digits only: the form names are compared in (`**DeepSeek R1**` = `deepseek-r1`).
pub fn norm(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn slug_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn text_ok(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
}

/// Units whose values are fractions in [0, 1] (written as percent or fraction on pages).
fn fraction_unit(unit: &str) -> bool {
    unit.starts_with("fraction") || unit.starts_with("win rate")
}

impl VendorMap {
    /// Parses and checks a mapping against the benchmark registry.
    ///
    /// # Errors
    /// `bad_vendor_map` (not JSON / unknown field), `bad_vendor_map_format`, `bad_vendor_map_id`,
    /// `bad_vendor_map_url`, `bad_vendor_map_text`, `bad_vendor_map_sha256`, `bad_vendor_map_size`,
    /// `unknown_benchmark:<id>`, `bad_scale_for_unit:<id>`, `bad_vendor_map_tier`, `duplicate_name:<name>`.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let m: VendorMap = serde_json::from_slice(bytes).map_err(|_| "bad_vendor_map")?;
        m.check()?;
        Ok(m)
    }

    fn check(&self) -> Result<(), String> {
        let e = |c: &str| Err(c.to_string());
        if self.format != VENDOR_MAP_FORMAT {
            return e("bad_vendor_map_format");
        }
        if !slug_ok(&self.id) {
            return e("bad_vendor_map_id");
        }
        // SECURITY: the URL is cited in public records; https only, no user info (same rule as record check).
        if !nexus_share::manifest::https_url_ok(&self.url) {
            return e("bad_vendor_map_url");
        }
        if !text_ok(&self.publisher, 120)
            || !text_ok(&self.title, 300)
            || !text_ok(&self.licence, 64)
            || self
                .published
                .as_deref()
                .is_some_and(|d| !crate::quality::date_ok(d))
        {
            return e("bad_vendor_map_text");
        }
        if self.page_sha256.len() != 64
            || !self
                .page_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return e("bad_vendor_map_sha256");
        }
        if self.tables.is_empty() || self.tables.len() > MAX_MAPS {
            return e("bad_vendor_map_size");
        }
        let reg = crate::registry::Registry::builtin();
        for t in &self.tables {
            if !text_ok(&t.label_header, 120)
                || t.models.is_empty()
                || t.benchmarks.is_empty()
                || t.models.len() > MAX_ENTRIES
                || t.benchmarks.len() > MAX_ENTRIES
                || t.ignore.len() > MAX_ENTRIES
                || norm(&t.label_header).is_empty()
            {
                return e("bad_vendor_map_size");
            }
            let mut seen = std::collections::BTreeSet::new();
            for m in &t.models {
                if !text_ok(&m.name, 120)
                    || !text_ok(&m.model_id, 200)
                    || m.thinking.as_deref().is_some_and(|s| !text_ok(s, 32))
                {
                    return e("bad_vendor_map_text");
                }
                // SECURITY: a vendor page can only be self-reported (I2) or a claim about others (I3); it can
                // never make itself an independent result (I1) (plan 7.1).
                if m.tier == ImportTier::I1 {
                    return e("bad_vendor_map_tier");
                }
                if norm(&m.name).is_empty() || !seen.insert(norm(&m.name)) {
                    return Err(format!("duplicate_name:{}", clean(&m.name, 60)));
                }
            }
            for b in &t.benchmarks {
                if !text_ok(&b.name, 120)
                    || b.notes.as_deref().is_some_and(|s| !text_ok(s, 300))
                    || b.shots.is_some_and(|s| s > 1_000)
                    || b.pass_k.is_some_and(|k| k == 0 || k > 1_000)
                {
                    return e("bad_vendor_map_text");
                }
                let Some(reg_b) = reg.get(&b.benchmark).filter(|r| r.version == b.version) else {
                    return Err(format!("unknown_benchmark:{}", clean(&b.benchmark, 60)));
                };
                // SECURITY: the scale must fit the unit, so a percent can never be read as a rating (CWE-20).
                let fits = if fraction_unit(&reg_b.unit) {
                    b.scale != Scale::Raw
                } else {
                    b.scale == Scale::Raw
                };
                if !fits {
                    return Err(format!("bad_scale_for_unit:{}", b.benchmark));
                }
                if norm(&b.name).is_empty() || !seen.insert(norm(&b.name)) {
                    return Err(format!("duplicate_name:{}", clean(&b.name, 60)));
                }
            }
            if t.ignore.iter().any(|s| !text_ok(s, 120)) {
                return e("bad_vendor_map_text");
            }
        }
        Ok(())
    }
}

/// Lower-case SHA-256 of the page bytes.
pub fn page_sha256(page: &[u8]) -> String {
    hex::encode(Sha256::digest(page))
}

// ----------------------------------------------------------------------------------------------------------------
// Table extraction (Markdown pipe tables and HTML <table>), bounded and regex-free.
// ----------------------------------------------------------------------------------------------------------------

/// Removes Markdown emphasis and links from a cell: `**90.8**` -> `90.8`, `[x](https://..)` -> `x`.
fn md_cell(s: &str) -> String {
    let mut out = String::new();
    let cs: Vec<char> = s.chars().take(MAX_CELL * 4).collect();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if c == '[' {
            // `[text](target)` -> text; anything else stays literal.
            if let Some(close) = cs[i + 1..].iter().position(|&x| x == ']') {
                let j = i + 1 + close;
                if cs.get(j + 1) == Some(&'(') {
                    if let Some(end) = cs[j + 2..].iter().position(|&x| x == ')') {
                        out.extend(&cs[i + 1..j]);
                        i = j + 3 + end;
                        continue;
                    }
                }
            }
        }
        if !matches!(c, '*' | '`') && !(c == '_' && cs.get(i + 1) == Some(&'_')) {
            out.push(c);
        } else if c == '_' {
            i += 1; // skip both underscores of `__`
        }
        i += 1;
    }
    clean(&out, MAX_CELL)
}

fn split_pipe_row(line: &str) -> Vec<String> {
    let t = line.trim();
    let t = t.strip_prefix('|').unwrap_or(t);
    let t = t.strip_suffix('|').unwrap_or(t);
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut esc = false;
    for c in t.chars() {
        if esc {
            cur.push(c);
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == '|' {
            cells.push(md_cell(&cur));
            cur.clear();
            if cells.len() >= MAX_COLS {
                return cells;
            }
        } else {
            cur.push(c);
        }
    }
    cells.push(md_cell(&cur));
    cells
}

fn is_separator(cells: &[String]) -> bool {
    !cells.is_empty()
        && cells.iter().all(|c| {
            let c = c.trim();
            !c.is_empty() && c.contains('-') && c.chars().all(|x| matches!(x, '-' | ':' | ' '))
        })
}

fn markdown_tables(text: &str, out: &mut Vec<Table>) {
    let mut cur: Table = Vec::new();
    let flush = |cur: &mut Table, out: &mut Vec<Table>| {
        // A pipe table needs a header and a separator line.
        if cur.len() >= 2 && is_separator(&cur[1]) && out.len() < MAX_TABLES {
            let mut t = std::mem::take(cur);
            t.remove(1);
            out.push(t);
        }
        cur.clear();
    };
    for line in text.lines() {
        if line.trim_start().starts_with('|') {
            if cur.len() < MAX_ROWS {
                cur.push(split_pipe_row(line));
            }
        } else {
            flush(&mut cur, out);
        }
    }
    flush(&mut cur, out);
}

/// Decodes the few HTML entities that appear in score tables; anything else stays literal.
fn decode_entities(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(p) = rest.find('&') {
        out.push_str(&rest[..p]);
        let tail = &rest[p..];
        let Some(end) = tail[..tail.len().min(12)].find(';') else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let ent = &tail[1..end];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" | "#39" => Some('\''),
            "nbsp" => Some(' '),
            "plusmn" => Some('±'),
            _ => ent
                .strip_prefix('#')
                .and_then(|n| n.parse::<u32>().ok())
                .and_then(char::from_u32),
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &tail[end + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Reads `colspan="N"` from a tag (1..=MAX_COLS; anything else = 1).
fn colspan(tag: &str) -> usize {
    let l = tag.to_ascii_lowercase();
    let Some(p) = l.find("colspan") else { return 1 };
    let v: String = l[p + 7..]
        .chars()
        .skip_while(|c| matches!(c, '=' | '"' | '\'' | ' '))
        .take_while(char::is_ascii_digit)
        .take(3)
        .collect();
    v.parse::<usize>()
        .ok()
        .filter(|n| (1..=MAX_COLS).contains(n))
        .unwrap_or(1)
}

fn html_tables(text: &str, out: &mut Vec<Table>) {
    // A flat scan over tags: `<table>` starts a table, `<tr>` a row, `<td>`/`<th>` a cell; text between a cell's
    // start and the next cell/row/table tag is its content. Nested tables are flattened into the outer one.
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut table: Option<Table> = None;
    let mut cell: Option<(String, usize)> = None;
    let finish_cell = |table: &mut Option<Table>, cell: &mut Option<(String, usize)>| {
        if let (Some(t), Some((txt, span))) = (table.as_mut(), cell.take()) {
            if t.is_empty() {
                t.push(Vec::new());
            }
            let row = t.last_mut().expect("row exists");
            let v = clean(&decode_entities(&txt), MAX_CELL);
            for _ in 0..span {
                if row.len() < MAX_COLS {
                    row.push(v.clone());
                }
            }
        }
    };
    while i < bytes.len() {
        if bytes[i] != b'<' {
            let next = lower[i..].find('<').map_or(bytes.len(), |p| i + p);
            if let Some((txt, _)) = cell.as_mut() {
                if txt.len() < MAX_CELL * 4 {
                    txt.push_str(&text[i..next]);
                }
            }
            i = next;
            continue;
        }
        let end = lower[i..].find('>').map_or(bytes.len(), |p| i + p + 1);
        let tag = &lower[i..end];
        let name: String = tag
            .trim_start_matches('<')
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '/')
            .collect();
        match name.as_str() {
            "table" => {
                finish_cell(&mut table, &mut cell);
                if table.is_none() {
                    table = Some(Vec::new());
                }
            }
            "/table" => {
                finish_cell(&mut table, &mut cell);
                if let Some(t) = table.take() {
                    let t: Table = t.into_iter().filter(|r| !r.is_empty()).collect();
                    if t.len() >= 2 && out.len() < MAX_TABLES {
                        out.push(t);
                    }
                }
            }
            "tr" => {
                finish_cell(&mut table, &mut cell);
                if let Some(t) = table.as_mut() {
                    if t.len() < MAX_ROWS {
                        t.push(Vec::new());
                    }
                }
            }
            "td" | "th" => {
                finish_cell(&mut table, &mut cell);
                if table.is_some() {
                    cell = Some((String::new(), colspan(&text[i..end])));
                }
            }
            "/td" | "/th" | "/tr" => finish_cell(&mut table, &mut cell),
            "br" | "p" | "/p" | "div" | "/div" => {
                if let Some((txt, _)) = cell.as_mut() {
                    txt.push(' ');
                }
            }
            _ => {}
        }
        i = end;
    }
}

/// Every table on the page, Markdown pipe tables first, then HTML tables (row 0 = header).
pub fn tables(page: &str) -> Vec<Table> {
    let mut out = Vec::new();
    markdown_tables(page, &mut out);
    html_tables(page, &mut out);
    out
}

// ----------------------------------------------------------------------------------------------------------------
// Cell values.
// ----------------------------------------------------------------------------------------------------------------

/// What a score cell holds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Cell {
    /// No result (`-`, `—`, `n/a`, empty).
    Empty,
    /// A number and an optional ± half-width, as written.
    Num(f64, Option<f64>),
    /// Anything else (two numbers, words, ranges): goes to review.
    Unclear,
}

fn plain_number(s: &str) -> Option<f64> {
    let s = s.trim();
    let digits = s.strip_prefix('-').unwrap_or(s);
    // SECURITY: digits and one dot only (no exponent, inf, nan, hex), at most 16 characters (CWE-20).
    if digits.is_empty()
        || digits.len() > 16
        || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || digits.bytes().filter(|&b| b == b'.').count() > 1
        || digits.starts_with('.')
        || digits.ends_with('.')
    {
        return None;
    }
    s.parse::<f64>().ok().filter(|v| v.is_finite())
}

/// Reads a score cell: footnote marks, `%` and emphasis are dropped; `a ± b` keeps the half-width.
pub fn parse_cell(s: &str) -> Cell {
    let t: String = s
        .chars()
        .filter(|c| {
            !matches!(
                c,
                '*' | '†'
                    | '‡'
                    | '§'
                    | '%'
                    | '¹'
                    | '²'
                    | '³'
                    | '⁴'
                    | '⁵'
                    | '⁶'
                    | '⁷'
                    | '⁸'
                    | '⁹'
                    | '⁰'
            )
        })
        .collect();
    let t = t.trim();
    if t.is_empty() || matches!(t, "-" | "—" | "–" | "/") || t.eq_ignore_ascii_case("n/a") {
        return Cell::Empty;
    }
    let t = t.replace("+/-", "±").replace("+-", "±");
    if let Some((a, b)) = t.split_once('±') {
        let b = b.trim().trim_start_matches('(').trim_end_matches(')');
        let a = a.trim().trim_end_matches('(').trim();
        return match (plain_number(a), plain_number(b)) {
            (Some(v), Some(h)) if h >= 0.0 => Cell::Num(v, Some(h)),
            _ => Cell::Unclear,
        };
    }
    plain_number(&t).map_or(Cell::Unclear, |v| Cell::Num(v, None))
}

// ----------------------------------------------------------------------------------------------------------------
// Import.
// ----------------------------------------------------------------------------------------------------------------

fn review(list: &mut Vec<ReviewItem>, table: &str, kind: &str, text: &str) {
    if list.len() < MAX_BATCH {
        list.push(ReviewItem {
            table: clean(table, 120),
            kind: kind.into(),
            text: clean(text, 200),
        });
    }
}

/// Finds the first page table whose header has the label column and names at least one mapped column.
fn find_table<'a>(page_tables: &'a [Table], t: &TableMap) -> Option<(usize, &'a Table, usize)> {
    let label = norm(&t.label_header);
    let col_names: Vec<String> = match t.layout {
        Layout::BenchmarksInRows => t.models.iter().map(|m| norm(&m.name)).collect(),
        Layout::ModelsInRows => t.benchmarks.iter().map(|b| norm(&b.name)).collect(),
    };
    page_tables.iter().enumerate().find_map(|(i, tab)| {
        let head = tab.first()?;
        let lc = head.iter().position(|h| norm(h) == label)?;
        head.iter()
            .any(|h| col_names.contains(&norm(h)))
            .then_some((i, tab, lc))
    })
}

/// Imports the mapped cells of a vendor page.
///
/// `page` is the downloaded page; its SHA-256 must equal the mapping's `page_sha256`. Returns the records (unsigned)
/// and the review queue. Per model and benchmark only the first mapped cell is kept (`duplicate` otherwise).
///
/// # Errors
/// `page_too_big`, `page_not_utf8`, `page_changed` (re-review the mapping against the new page), `batch_too_big`.
pub fn import_vendor(
    map: &VendorMap,
    page: &[u8],
    retrieved_at: &str,
) -> Result<(Batch, Vec<ReviewItem>), String> {
    if page.len() > MAX_PAGE {
        return Err("page_too_big".into());
    }
    let digest = page_sha256(page);
    // SECURITY: the mapping was reviewed against one exact page; a changed page must be reviewed again (CWE-345,
    // NIST CM-3), otherwise a moved row or column could silently attach a number to the wrong model or benchmark.
    if digest != map.page_sha256 {
        return Err("page_changed".into());
    }
    let text = std::str::from_utf8(page).map_err(|_| "page_not_utf8")?;
    let page_tables = tables(text);
    let reg = crate::registry::Registry::builtin();
    let mut batch = Batch::default();
    let mut queue = Vec::new();
    let mut done = std::collections::BTreeSet::new();
    for tm in &map.tables {
        let Some((ti, tab, lc)) = find_table(&page_tables, tm) else {
            review(
                &mut queue,
                &tm.label_header,
                "table_not_found",
                &tm.label_header,
            );
            continue;
        };
        let ignore: Vec<String> = tm.ignore.iter().map(|s| norm(s)).collect();
        let head = &tab[0];
        // Columns: header position -> page text, skipping the label column and ignored headers.
        let mut cols = Vec::new();
        for (ci, h) in head.iter().enumerate() {
            let n = norm(h);
            if ci == lc || n.is_empty() || ignore.contains(&n) {
                continue;
            }
            cols.push((ci, h.clone(), n));
        }
        // The two name lists, by layout: rows name one kind, columns the other.
        let model_of = |n: &str| tm.models.iter().find(|m| norm(&m.name) == n);
        let bench_of = |n: &str| tm.benchmarks.iter().find(|b| norm(&b.name) == n);
        let col_kind = match tm.layout {
            Layout::BenchmarksInRows => "unmapped_model",
            Layout::ModelsInRows => "unmapped_benchmark",
        };
        let row_kind = match tm.layout {
            Layout::BenchmarksInRows => "unmapped_benchmark",
            Layout::ModelsInRows => "unmapped_model",
        };
        let col_known = |n: &str| match tm.layout {
            Layout::BenchmarksInRows => model_of(n).is_some(),
            Layout::ModelsInRows => bench_of(n).is_some(),
        };
        let row_known = |n: &str| match tm.layout {
            Layout::BenchmarksInRows => bench_of(n).is_some(),
            Layout::ModelsInRows => model_of(n).is_some(),
        };
        for (_, h, n) in &cols {
            if !col_known(n) {
                review(&mut queue, &tm.label_header, col_kind, h);
            }
        }
        let mut rows_seen = std::collections::BTreeSet::new();
        for row in tab.iter().skip(1) {
            let Some(label) = row.get(lc) else { continue };
            let ln = norm(label);
            if ln.is_empty() || ignore.contains(&ln) {
                continue;
            }
            if !row_known(&ln) {
                review(&mut queue, &tm.label_header, row_kind, label);
                continue;
            }
            rows_seen.insert(ln.clone());
            for (ci, h, cn) in &cols {
                let (m, b) = match tm.layout {
                    Layout::BenchmarksInRows => (model_of(cn), bench_of(&ln)),
                    Layout::ModelsInRows => (model_of(&ln), bench_of(cn)),
                };
                let (Some(m), Some(b)) = (m, b) else { continue };
                let cell_text = row.get(*ci).map_or("", String::as_str);
                let (raw, half) = match parse_cell(cell_text) {
                    Cell::Empty => {
                        batch.skip("no_value");
                        continue;
                    }
                    Cell::Unclear => {
                        review(
                            &mut queue,
                            &tm.label_header,
                            "bad_value",
                            &format!("{label} / {h}: {cell_text}"),
                        );
                        continue;
                    }
                    Cell::Num(v, h) => (v, h),
                };
                let k = match b.scale {
                    Scale::Percent => 0.01,
                    Scale::Fraction | Scale::Raw => 1.0,
                };
                let value = raw * k;
                let unit = reg.get(&b.benchmark).map_or("", |r| r.unit.as_str());
                // SECURITY: a fraction outside [0, 1] after scaling means a wrong scale or column (CWE-20).
                if fraction_unit(unit) && !(0.0..=1.0).contains(&value) {
                    review(
                        &mut queue,
                        &tm.label_header,
                        "value_out_of_range",
                        &format!("{label} / {h}: {cell_text}"),
                    );
                    continue;
                }
                if !done.insert((m.model_id.clone(), b.benchmark.clone())) {
                    batch.skip("duplicate");
                    continue;
                }
                let Ok(value_micro) = to_micro(value) else {
                    batch.skip("bad_value");
                    continue;
                };
                let (row_name, col_name) = (clean(label, 60), clean(h, 60));
                let mut r = ImportRecord {
                    format: IMPORT_FORMAT.into(),
                    model_id: m.model_id.clone(),
                    model_cid: None,
                    source_benchmark: clean(&b.name, 120),
                    benchmark: b.benchmark.clone(),
                    benchmark_version: b.version.clone(),
                    value_micro,
                    ci_low_micro: None,
                    ci_high_micro: None,
                    n_items: None,
                    config: StatedConfig {
                        shots: b.shots,
                        tools: None,
                        thinking: m.thinking.clone(),
                        pass_k: b.pass_k,
                        judge: None,
                        notes: b.notes.clone(),
                    },
                    source: Source {
                        url: map.url.clone(),
                        publisher: clean(&map.publisher, 120),
                        title: clean(&map.title, 300),
                        published: map.published.clone(),
                        retrieved_at: retrieved_at.to_string(),
                        sha256: digest.clone(),
                        locator: clean(
                            &format!(
                                "table {} ({}), row \"{row_name}\", column \"{col_name}\"",
                                ti + 1,
                                tm.label_header
                            ),
                            300,
                        ),
                        licence: map.licence.clone(),
                    },
                    tier: m.tier,
                    created_at: retrieved_at.to_string(),
                    sig: None,
                };
                if let Some(h) = half.map(|h| h * k) {
                    if let (Ok(l), Ok(hi)) = (to_micro(value - h), to_micro(value + h)) {
                        r.ci_low_micro = Some(l);
                        r.ci_high_micro = Some(hi);
                    }
                }
                if batch.records.len() >= MAX_BATCH {
                    return Err("batch_too_big".into());
                }
                batch.records.push(r);
            }
        }
        // Mapped rows the page no longer has: the reviewer should know the mapping is stale.
        let row_names: Vec<&str> = match tm.layout {
            Layout::BenchmarksInRows => tm.benchmarks.iter().map(|b| b.name.as_str()).collect(),
            Layout::ModelsInRows => tm.models.iter().map(|m| m.name.as_str()).collect(),
        };
        for n in row_names {
            if !rows_seen.contains(&norm(n)) {
                review(&mut queue, &tm.label_header, "row_not_found", n);
            }
        }
        let col_names: Vec<&str> = match tm.layout {
            Layout::BenchmarksInRows => tm.models.iter().map(|m| m.name.as_str()).collect(),
            Layout::ModelsInRows => tm.benchmarks.iter().map(|b| b.name.as_str()).collect(),
        };
        for n in col_names {
            if !cols.iter().any(|(_, _, cn)| *cn == norm(n)) {
                review(&mut queue, &tm.label_header, "column_not_found", n);
            }
        }
    }
    Ok((batch, queue))
}

/// A short listing of a page's tables for writing a mapping: header row and first-column labels per table.
pub fn describe(page: &[u8]) -> Result<serde_json::Value, String> {
    if page.len() > MAX_PAGE {
        return Err("page_too_big".into());
    }
    let text = std::str::from_utf8(page).map_err(|_| "page_not_utf8")?;
    let list: Vec<serde_json::Value> = tables(text)
        .iter()
        .enumerate()
        .map(|(i, t)| {
            serde_json::json!({
                "table": i + 1,
                "header": t[0],
                "rows": t.len() - 1,
                "row_labels": t.iter().skip(1).take(60).map(|r| r.iter().find(|c| !c.is_empty()).cloned().unwrap_or_default()).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(serde_json::json!({"sha256": page_sha256(page), "tables": list}))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = "# Model X card\n\n| | Benchmark (Metric) | Rival-1 | **Model X** |\n|---|---|---|---|\n\
| | # Params | - | 7B |\n| Math | MATH-500 (Pass@1) | 78.3 | **97.3** |\n| | GPQA-Diamond (Pass@1) | 65.0 | 71.5% |\n\
| | DROP (F1) | 88.3 | 92.2 |\n| | AIME 2024 | 9.3 | 79.8 ± 1.2 |\n| | MMLU | 80 | 90.8 (91.0) |\n\
| | IFEval | 80 | 183.3 |\n\n<table><tr><th>Model</th><th>MMLU-Pro</th></tr>\n\
<tr><td>Model X&nbsp;Mini</td><td><b>84.0</b></td></tr><tr><td>Other</td><td>1</td></tr></table>\n";

    fn map_json(sha: &str) -> String {
        format!(
            r##"{{"format":"nexus-bench-vendor-map-v1","id":"model-x-card","url":"https://example.org/model-x",
            "publisher":"Vendor X","title":"Model X card","published":"2026-10-02","licence":"quote-with-citation",
            "page_sha256":"{sha}","tables":[
             {{"label_header":"Benchmark (Metric)","layout":"benchmarks_in_rows",
               "models":[{{"name":"Model X","model_id":"vendor/model-x","tier":"I2"}}],
               "benchmarks":[
                 {{"name":"MATH-500 (Pass@1)","benchmark":"math-500","version":"1","scale":"percent","pass_k":1}},
                 {{"name":"GPQA-Diamond (Pass@1)","benchmark":"gpqa-diamond","version":"1","scale":"percent"}},
                 {{"name":"AIME 2024","benchmark":"aime","version":"1","scale":"percent","notes":"AIME 2024"}},
                 {{"name":"MMLU","benchmark":"mmlu","version":"1","scale":"percent"}},
                 {{"name":"IFEval","benchmark":"ifeval","version":"1","scale":"percent"}},
                 {{"name":"SimpleQA","benchmark":"simpleqa","version":"1","scale":"percent"}}],
               "ignore":["# Params","Rival-1"]}},
             {{"label_header":"Model","layout":"models_in_rows",
               "models":[{{"name":"Model X Mini","model_id":"vendor/model-x-mini","tier":"I2"}}],
               "benchmarks":[{{"name":"MMLU-Pro","benchmark":"mmlu-pro","version":"1","scale":"percent"}}],
               "ignore":["Other"]}}]}}"##
        )
    }

    #[test]
    fn imports_mapped_cells_and_queues_the_rest() {
        let sha = page_sha256(PAGE.as_bytes());
        let map = VendorMap::parse(map_json(&sha).as_bytes()).unwrap();
        let (b, q) = import_vendor(&map, PAGE.as_bytes(), "2026-12-22T05:00:00Z").unwrap();
        let got: Vec<(String, String, i64)> = b
            .records
            .iter()
            .map(|r| (r.model_id.clone(), r.benchmark.clone(), r.value_micro))
            .collect();
        assert_eq!(
            got,
            vec![
                ("vendor/model-x".into(), "math-500".into(), 973_000),
                ("vendor/model-x".into(), "gpqa-diamond".into(), 715_000),
                ("vendor/model-x".into(), "aime".into(), 798_000),
                ("vendor/model-x-mini".into(), "mmlu-pro".into(), 840_000),
            ]
        );
        let aime = &b.records[2];
        assert_eq!(
            (aime.ci_low_micro, aime.ci_high_micro),
            (Some(786_000), Some(810_000))
        );
        assert_eq!(b.records[0].config.pass_k, Some(1));
        assert_eq!(b.records[0].tier, ImportTier::I2);
        assert_eq!(b.records[0].source.sha256, sha);
        assert_eq!(
            b.records[0].source.locator,
            "table 1 (Benchmark (Metric)), row \"MATH-500 (Pass@1)\", column \"Model X\""
        );
        // Every record passes the signed-record checks.
        let k = crate::record::tests::key();
        for r in &b.records {
            r.clone().sign(&k, None).unwrap();
        }
        let kinds: Vec<(&str, &str)> = q
            .iter()
            .map(|r| (r.kind.as_str(), r.text.as_str()))
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("unmapped_benchmark", "DROP (F1)"),
                ("bad_value", "MMLU / Model X: 90.8 (91.0)"),
                ("value_out_of_range", "IFEval / Model X: 183.3"),
                ("row_not_found", "SimpleQA"),
            ]
        );
    }

    #[test]
    fn changed_page_and_bad_maps_are_refused() {
        let sha = page_sha256(PAGE.as_bytes());
        let map = VendorMap::parse(map_json(&sha).as_bytes()).unwrap();
        let changed = PAGE.replace("97.3", "99.3");
        assert_eq!(
            import_vendor(&map, changed.as_bytes(), "2026-12-22T05:00:00Z").unwrap_err(),
            "page_changed"
        );
        let bad = |from: &str, to: &str| {
            VendorMap::parse(map_json(&sha).replacen(from, to, 1).as_bytes()).unwrap_err()
        };
        assert_eq!(
            bad("\"tier\":\"I2\"", "\"tier\":\"I1\""),
            "bad_vendor_map_tier"
        );
        assert_eq!(
            bad("https://example.org", "http://example.org"),
            "bad_vendor_map_url"
        );
        assert_eq!(
            bad("\"benchmark\":\"mmlu\"", "\"benchmark\":\"nope\""),
            "unknown_benchmark:nope"
        );
        assert_eq!(
            bad("\"scale\":\"percent\"", "\"scale\":\"raw\""),
            "bad_scale_for_unit:math-500"
        );
        assert_eq!(bad("model-x-card", "Model X"), "bad_vendor_map_id");
        assert_eq!(bad("\"licence\"", "\"licence_x\""), "bad_vendor_map");
        assert_eq!(bad(&sha, "00"), "bad_vendor_map_sha256");
        assert_eq!(
            bad("\"AIME 2024\",\"benchmark\"", "\"MMLU\",\"benchmark\""),
            "duplicate_name:MMLU"
        );
    }

    #[test]
    fn cells_parse_strictly() {
        assert_eq!(parse_cell("**97.3**"), Cell::Num(97.3, None));
        assert_eq!(parse_cell("71.5%†"), Cell::Num(71.5, None));
        assert_eq!(parse_cell("79.8 ± 1.2"), Cell::Num(79.8, Some(1.2)));
        assert_eq!(parse_cell("79.8 (±1.2)"), Cell::Num(79.8, Some(1.2)));
        assert_eq!(parse_cell("—"), Cell::Empty);
        assert_eq!(parse_cell("N/A"), Cell::Empty);
        for bad in [
            "1e9",
            "inf",
            "NaN",
            "0x10",
            "90.8 (91.0)",
            "1.2.3",
            ".5",
            "37B",
            "12345678901234567",
        ] {
            assert_eq!(parse_cell(bad), Cell::Unclear, "{bad}");
        }
    }

    #[test]
    fn tables_are_bounded_and_html_is_read() {
        let t = tables(PAGE);
        assert_eq!(t.len(), 2);
        assert_eq!(
            t[1],
            vec![
                vec!["Model", "MMLU-Pro"],
                vec!["Model X Mini", "84.0"],
                vec!["Other", "1"]
            ]
        );
        // Markdown links keep their text; colspan repeats a cell.
        let t = tables("| a | [b](https://x) |\n|-|-|\n| 1 | 2 |\n<table><tr><th colspan=\"2\">h</th></tr><tr><td>1</td><td>2</td></tr></table>");
        assert_eq!(t[0][0], vec!["a", "b"]);
        assert_eq!(t[1][0], vec!["h", "h"]);
        // Hostile sizes stay capped.
        let wide = format!("|{}\n|{}\n", "x|".repeat(10_000), "-|".repeat(10_000));
        let t = tables(&wide);
        assert!(t.iter().all(|t| t.iter().all(|r| r.len() <= MAX_COLS)));
        let many = "<table><tr><td>1</td></tr><tr><td>2</td></tr></table>".repeat(MAX_TABLES + 50);
        assert_eq!(tables(&many).len(), MAX_TABLES);
        assert!(tables("<table><tr><td>&#99999999;&amp</td></tr>").is_empty());
    }
}
