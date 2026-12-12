// =============================================================================
// File: crates/nexus-runtime/src/html_markdown.rs
// Purpose: NTI-1 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): native HTML -> Markdown and JSON -> Markdown for
//          the document converter (`doc_convert`), so `.html` / `.htm` / `.xhtml` / `.json` files can be indexed,
//          taught to catdb and converted on every platform without the isolated `nexus-docconv` helper.
//          Headings, paragraphs, nested lists, links, images, emphasis, inline code, code blocks, block quotes,
//          rules and tables become Markdown; the page head, scripts, styles and hidden elements are left out.
// Inputs:  untrusted document bytes (decoded as UTF-8, invalid sequences replaced).
// Outputs: Markdown text (inert: no raw HTML survives) or a fixed refusal code.
// Trust boundary: the whole input is attacker-controlled; the output goes to the document index, catdb and models.
// Security controls:
//   - Memory-safe, std-only, single forward pass, no recursion and no regex (CWE-674, CWE-1333, CWE-400). Every
//     slice is taken at an ASCII delimiter, so it is always on a character boundary (CWE-248).
//   - Output is Markdown text only: tags are never copied, so no markup or script reaches a viewer (CWE-79, CWE-94).
//   - Links and images keep only http(s), mailto and relative targets; `javascript:`, `data:`, `vbscript:` and
//     other schemes become plain text (CWE-79 through a Markdown renderer).
//   - Indirect prompt injection (OWASP LLM01): content a reader cannot see is dropped: `<head>`, `<script>`,
//     `<style>`, `<template>`, `<noscript>`, `<iframe>`, `<object>`, `<svg>`, `<math>`, comments, and elements marked
//     `hidden`, `aria-hidden="true"` or styled `display:none` / `visibility:hidden`.
//   - Bounded growth (CWE-400 / CWE-770): list and quote nesting are capped at 32 levels; tables at 256 columns and
//     at most 1,000,000 padded cells (larger tables are written as plain rows instead).
//   - JSON: validated with serde_json (recursion limit 128), then re-indented in a fenced block with key order,
//     numbers and escapes kept verbatim; invalid JSON is refused, never passed through half-read (CWE-20); the
//     indented form is capped (CWE-400).
// Dependencies: std; serde_json + serde (already runtime dependencies; validation only).
// =============================================================================

/// Deepest list / block-quote nesting kept; deeper levels are written at this depth.
pub const MAX_NESTING: usize = 32;
/// Most table columns; extra cells are joined into the last column.
pub const MAX_TABLE_COLUMNS: usize = 256;
/// Most cells a padded Markdown table may have; above it the rows are written as plain lines.
pub const MAX_TABLE_CELLS: usize = 1_000_000;
/// Most Markdown bytes one conversion may produce (the document converter's own output cap). Line prefixes, table
/// padding and JSON indentation can make the Markdown larger than its input; past this the conversion stops and is
/// refused as `output-too-large` instead of growing without bound (CWE-400) or being cut silently.
pub const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Deepest JSON nesting accepted (the same limit serde_json applies when it builds a value).
pub const MAX_JSON_DEPTH: usize = 128;

/// Elements whose whole content is dropped (the reader never sees it, or it is not text).
const DROPPED: &[&str] = &[
    "head", "script", "style", "template", "noscript", "iframe", "object", "embed", "svg", "math",
    "canvas", "audio", "video", "select", "button", "title", "noembed", "noframes",
];
/// Elements whose content is raw text: the first matching close tag ends them (no nested markup inside).
const RAW_TEXT: &[&str] = &["script", "style", "title", "noembed", "noframes"];
/// Block elements: they end the current paragraph.
const BLOCKS: &[&str] = &[
    "p",
    "div",
    "section",
    "article",
    "main",
    "header",
    "footer",
    "nav",
    "aside",
    "figure",
    "figcaption",
    "address",
    "dl",
    "dt",
    "dd",
    "form",
    "fieldset",
    "details",
    "summary",
    "center",
    "body",
    "html",
];
/// Void elements (no close tag).
const VOID: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

/// One open list.
struct List {
    ordered: bool,
    next: u64,
}

/// One table being collected.
struct Table {
    rows: Vec<Vec<String>>,
    in_cell: bool,
}

/// One open link: where its text starts in the inline buffer and its (checked) target.
struct Link {
    start: usize,
    href: Option<String>,
}

/// Converter state (one document).
struct Md {
    out: String,
    inline: String,
    lists: Vec<List>,
    quote: usize,
    heading: Option<usize>,
    item_prefix: Option<String>,
    links: Vec<Link>,
    tables: Vec<Table>,
    /// Bytes produced so far (blocks written plus tables rendered into cells), checked against `cap`.
    produced: usize,
    /// The output cap ([`MAX_OUTPUT_BYTES`] unless a caller asks for less).
    cap: usize,
    /// Set once `produced` passed `cap`: the parse stops and the conversion is refused.
    over: bool,
    /// True when the last block written was a list item (the next item follows on the next line).
    last_item: bool,
    /// Open inline-code elements (`code`, `kbd`, `samp`): their text is shown literally, so it is not escaped.
    code: usize,
}

impl Md {
    fn new() -> Self {
        Md {
            out: String::new(),
            inline: String::new(),
            lists: Vec::new(),
            quote: 0,
            heading: None,
            item_prefix: None,
            links: Vec::new(),
            tables: Vec::new(),
            produced: 0,
            cap: MAX_OUTPUT_BYTES,
            over: false,
            last_item: false,
            code: 0,
        }
    }

    /// Appends text to the current cell (inside a table) or paragraph, collapsing white space.
    fn text(&mut self, t: &str) {
        let in_code = self.code > 0;
        let target = match self.tables.last_mut() {
            Some(tb) => {
                if !tb.in_cell {
                    // Text between table cells (white space, stray text) is not a cell of its own.
                    if t.trim().is_empty() {
                        return;
                    }
                    open_cell(tb);
                }
                tb.rows
                    .last_mut()
                    .and_then(|r| r.last_mut())
                    .expect("open_cell made a cell")
            }
            None => &mut self.inline,
        };
        let mut chars = t.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch.is_whitespace() {
                if !target.is_empty() && !target.ends_with(' ') && !target.ends_with('\n') {
                    target.push(' ');
                }
            } else if ch == '<'
                && !in_code
                && chars
                    .peek()
                    .is_some_and(|n| n.is_ascii_alphabetic() || matches!(n, '/' | '!' | '?'))
            {
                // SECURITY: CWE-79 — text such as `&lt;script&gt;` decodes to `<script>`; written as-is it would be
                // raw HTML (or a `<javascript:...>` autolink) to a Markdown renderer. `\<` shows the same character.
                target.push_str("\\<");
            } else {
                target.push(ch);
            }
        }
    }

    /// Appends a Markdown marker (`**`, `*`, `` ` ``) without white-space collapsing.
    fn mark(&mut self, m: &str) {
        match self.tables.last_mut() {
            Some(tb) => {
                if tb.in_cell {
                    if let Some(c) = tb.rows.last_mut().and_then(|r| r.last_mut()) {
                        c.push_str(m);
                    }
                }
            }
            None => self.inline.push_str(m),
        }
    }

    /// Closes a marker; an empty pair (`****`) is removed instead.
    fn unmark(&mut self, m: &str) {
        let buf = match self.tables.last_mut() {
            Some(tb) => match tb.rows.last_mut().and_then(|r| r.last_mut()) {
                Some(c) if tb.in_cell => c,
                _ => return,
            },
            None => &mut self.inline,
        };
        let trimmed = buf.trim_end().len();
        if buf[..trimmed].ends_with(m) {
            buf.truncate(trimmed - m.len());
        } else {
            let tail = buf.len() - trimmed;
            buf.truncate(trimmed);
            buf.push_str(m);
            if tail > 0 {
                buf.push(' ');
            }
        }
    }

    /// The prefix for lines of the current block: quote markers and list indentation.
    fn line_prefix(&self, first: bool) -> String {
        let mut p = "> ".repeat(self.quote.min(MAX_NESTING));
        let depth = self.lists.len().min(MAX_NESTING);
        match (&self.item_prefix, first) {
            (Some(ip), true) => p.push_str(ip),
            _ if depth > 0 => p.push_str(&"  ".repeat(depth)),
            _ => {}
        }
        p
    }

    /// Ends the current paragraph: writes the inline buffer as one block.
    fn flush(&mut self) {
        if !self.tables.is_empty() {
            return;
        }
        let text = std::mem::take(&mut self.inline);
        let text = text.trim();
        if text.is_empty() {
            return;
        }
        let heading = self.heading.take();
        let mut block = String::new();
        for (n, line) in text.split('\n').enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if !block.is_empty() {
                block.push('\n');
            }
            block.push_str(&self.line_prefix(n == 0));
            if let (Some(h), 0) = (heading, n) {
                block.push_str(&"#".repeat(h));
                block.push(' ');
            }
            block.push_str(line);
        }
        self.item_prefix = None;
        // A list starts after a blank line; its items (and nested items) follow one line apart.
        let in_list = !self.lists.is_empty();
        self.block(&block, !(in_list && self.last_item));
        self.last_item = in_list;
    }

    /// Counts `n` more output bytes; returns false (and marks the conversion over-size) past the cap (CWE-400).
    fn account(&mut self, n: usize) -> bool {
        self.produced = self.produced.saturating_add(n);
        if self.produced > self.cap {
            self.over = true;
        }
        !self.over
    }

    /// Writes a finished block. List items are separated by one line break, other blocks by a blank line.
    fn block(&mut self, block: &str, blank_line: bool) {
        if block.is_empty() || !self.account(block.len() + 2) {
            return;
        }
        if !self.out.is_empty() {
            self.out.push_str(if blank_line { "\n\n" } else { "\n" });
        }
        self.out.push_str(block);
        // Only `flush` writes list items; it sets this again right after.
        self.last_item = false;
    }
}

/// Starts a new cell in the last row (making a row first if needed).
fn open_cell(tb: &mut Table) {
    if tb.rows.is_empty() {
        tb.rows.push(Vec::new());
    }
    let row = tb.rows.last_mut().expect("row exists");
    if row.len() >= MAX_TABLE_COLUMNS {
        // SECURITY: CWE-770 — extra cells are joined into the last one instead of widening every row.
        row.last_mut().expect("full row has cells").push(' ');
    } else {
        row.push(String::new());
    }
    tb.in_cell = true;
}

/// Renders a collected table as a Markdown table (first row as the header), or as plain rows when padding it
/// would pass [`MAX_TABLE_CELLS`].
fn render_table(rows: Vec<Vec<String>>) -> String {
    let rows: Vec<Vec<String>> = rows
        .into_iter()
        .map(|r| {
            r.into_iter()
                .map(|c| c.trim().replace('|', "\\|").replace('\n', " "))
                .collect::<Vec<_>>()
        })
        .filter(|r: &Vec<String>| r.iter().any(|c| !c.is_empty()))
        .collect();
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    if rows.is_empty() || cols == 0 {
        return String::new();
    }
    if rows.len().saturating_mul(cols) > MAX_TABLE_CELLS {
        return rows
            .iter()
            .map(|r| r.join(" | "))
            .collect::<Vec<_>>()
            .join("\n");
    }
    let line = |r: &Vec<String>| {
        let mut s = String::from("|");
        for i in 0..cols {
            s.push(' ');
            s.push_str(r.get(i).map(String::as_str).unwrap_or(""));
            s.push_str(" |");
        }
        s
    };
    let mut out = line(&rows[0]);
    out.push('\n');
    out.push('|');
    out.push_str(&" --- |".repeat(cols));
    for r in &rows[1..] {
        out.push('\n');
        out.push_str(&line(r));
    }
    out
}

/// Keeps a link or image target only when it is http(s), mailto or relative (no scheme).
///
/// Security: `javascript:`, `data:`, `vbscript:`, `file:` and every other scheme are refused (CWE-79 through a
/// Markdown renderer); control characters and spaces end the check (they are refused too).
pub fn safe_target(raw: &str) -> Option<String> {
    let t = decode_entities(raw.trim());
    if t.is_empty()
        || t.len() > 2048
        || t.chars()
            .any(|c| c.is_control() || c == ' ' || c == '<' || c == '>')
    {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    let scheme_end =
        lower.find(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.'));
    let has_scheme = matches!(scheme_end, Some(i) if i > 0 && lower[i..].starts_with(':'));
    if has_scheme
        && !(lower.starts_with("http:")
            || lower.starts_with("https:")
            || lower.starts_with("mailto:"))
    {
        return None;
    }
    // A Markdown link target must not close the parenthesis early.
    Some(t.replace('(', "%28").replace(')', "%29"))
}

/// Decodes character references: the common named ones and every numeric one. Unknown names stay as written;
/// numeric references to 0, surrogates or past U+10FFFF become U+FFFD.
pub fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest[1..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '#'))
            .map(|e| e + 1);
        let (name, after) = match end {
            Some(e) if e > 1 && e <= 12 => (&rest[1..e], &rest[e..]),
            None if rest.len() > 1 && rest.len() <= 12 => (&rest[1..], ""),
            _ => {
                out.push('&');
                rest = &rest[1..];
                continue;
            }
        };
        let after = after.strip_prefix(';').unwrap_or(after);
        let ch = if let Some(num) = name.strip_prefix('#') {
            let v = match num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                None => num.parse::<u32>().ok(),
            };
            Some(
                v.and_then(|v| if v == 0 { None } else { char::from_u32(v) })
                    .unwrap_or('\u{FFFD}'),
            )
        } else {
            named_entity(name)
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = after;
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn named_entity(name: &str) -> Option<char> {
    Some(match name {
        "amp" | "AMP" => '&',
        "lt" | "LT" => '<',
        "gt" | "GT" => '>',
        "quot" | "QUOT" => '"',
        "apos" => '\'',
        "nbsp" => ' ',
        "copy" => '\u{A9}',
        "reg" => '\u{AE}',
        "trade" => '\u{2122}',
        "hellip" => '\u{2026}',
        "mdash" => '\u{2014}',
        "ndash" => '\u{2013}',
        "lsquo" => '\u{2018}',
        "rsquo" => '\u{2019}',
        "ldquo" => '\u{201C}',
        "rdquo" => '\u{201D}',
        "laquo" => '\u{AB}',
        "raquo" => '\u{BB}',
        "middot" => '\u{B7}',
        "bull" => '\u{2022}',
        "deg" => '\u{B0}',
        "times" => '\u{D7}',
        "divide" => '\u{F7}',
        "euro" => '\u{20AC}',
        "pound" => '\u{A3}',
        "yen" => '\u{A5}',
        "cent" => '\u{A2}',
        "sect" => '\u{A7}',
        "para" => '\u{B6}',
        "shy" => '\u{AD}',
        _ => return None,
    })
}

/// Reads the attributes of a start tag (the text after the tag name). Names are lower-cased; values are raw
/// (entity decoding is done by the caller where needed). At most 64 attributes of 2,048 bytes each are kept.
fn attributes(s: &str) -> Vec<(String, String)> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() && out.len() < 64 {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let ns = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' && b[i] != b'/' {
            i += 1;
        }
        if ns == i {
            i += 1;
            continue;
        }
        let name = s[ns..i].to_ascii_lowercase();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                let vs = i + 1;
                i = vs;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                value = s[vs..i.min(b.len())].to_string();
                i += 1;
            } else {
                let vs = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                value = s[vs..i].to_string();
            }
        }
        value.truncate(value.floor_char_boundary_compat(2048));
        out.push((name, value));
    }
    out
}

/// `str::floor_char_boundary` is not stable on every toolchain we build with; this is the same thing.
trait FloorBoundary {
    fn floor_char_boundary_compat(&self, max: usize) -> usize;
}

impl FloorBoundary for String {
    fn floor_char_boundary_compat(&self, max: usize) -> usize {
        if max >= self.len() {
            return self.len();
        }
        let mut i = max;
        while !self.is_char_boundary(i) {
            i -= 1;
        }
        i
    }
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// True when the element is not shown to a reader (`hidden`, `aria-hidden="true"`, `display:none`,
/// `visibility:hidden`): text there is a classic place to hide instructions for a model (OWASP LLM01).
fn is_hidden(attrs: &[(String, String)]) -> bool {
    if attr(attrs, "hidden").is_some() {
        return true;
    }
    if attr(attrs, "aria-hidden").is_some_and(|v| v.trim().eq_ignore_ascii_case("true")) {
        return true;
    }
    if attr(attrs, "type").is_some_and(|v| v.trim().eq_ignore_ascii_case("hidden")) {
        return true;
    }
    attr(attrs, "style").is_some_and(|v| {
        let compact: String = v
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        compact.contains("display:none") || compact.contains("visibility:hidden")
    })
}

/// Finds the end (`>`) of a start tag that begins at `s[0] == '<'`, skipping quoted attribute values.
fn tag_end(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut q: Option<u8> = None;
    for (i, &c) in b.iter().enumerate().skip(1) {
        match q {
            Some(qc) if c == qc => q = None,
            Some(_) => {}
            None if c == b'"' || c == b'\'' => q = Some(c),
            None if c == b'>' => return Some(i),
            None => {}
        }
    }
    None
}

/// Finds `</name` (ASCII case-insensitive) in `s`; returns its byte offset.
fn find_close(s: &str, name: &str) -> Option<usize> {
    let needle = format!("</{name}");
    let b = s.as_bytes();
    let n = needle.as_bytes();
    if b.len() < n.len() {
        return None;
    }
    (0..=b.len() - n.len()).find(|&i| b[i..i + n.len()].eq_ignore_ascii_case(n))
}

/// Converts an HTML document to Markdown. Malformed markup is read as well as it can be (never an error).
///
/// # Errors
/// `output-too-large` when the Markdown would pass [`MAX_OUTPUT_BYTES`] (the parse stops there; nothing is cut).
///
/// # Security
/// See the file header: inert output, safe link schemes only, hidden and non-text content dropped, bounded nesting,
/// tables and output, one forward pass.
pub fn html_to_markdown(html: &str) -> Result<String, &'static str> {
    html_to_markdown_capped(html, MAX_OUTPUT_BYTES)
}

/// [`html_to_markdown`] with a smaller output cap (`cap` is clamped to [`MAX_OUTPUT_BYTES`]).
pub fn html_to_markdown_capped(html: &str, cap: usize) -> Result<String, &'static str> {
    let mut md = Md::new();
    md.cap = cap.min(MAX_OUTPUT_BYTES);
    let mut i = 0usize;
    let s = html;
    // Same-name nesting count for a dropped element: (name, depth).
    let mut skipping: Option<(String, usize)> = None;
    // SECURITY: the loop stops as soon as the output cap is passed (CWE-400).
    while i < s.len() && !md.over {
        let rest = &s[i..];
        let Some(lt) = rest.find('<') else {
            if skipping.is_none() {
                md.text(&decode_entities(rest));
            }
            break;
        };
        if lt > 0 {
            if skipping.is_none() {
                md.text(&decode_entities(&rest[..lt]));
            }
            i += lt;
            continue;
        }
        // rest starts with '<'.
        if let Some(comment) = rest.strip_prefix("<!--") {
            // Comments are never text; an unclosed comment swallows the rest (as browsers do).
            i += comment.find("-->").map(|e| e + 7).unwrap_or(rest.len());
            continue;
        }
        if let Some(cdata) = rest.strip_prefix("<![CDATA[") {
            // XHTML character data is literal text (no tags, no entities inside).
            let end = cdata.find("]]>");
            if skipping.is_none() {
                md.text(&cdata[..end.unwrap_or(cdata.len())]);
            }
            i += 9 + end.map(|e| e + 3).unwrap_or(cdata.len());
            continue;
        }
        if rest.starts_with("<!") || rest.starts_with("<?") {
            i += rest.find('>').map(|e| e + 1).unwrap_or(rest.len());
            continue;
        }
        let closing = rest.starts_with("</");
        let name_start = if closing { 2 } else { 1 };
        let name_len = rest[name_start..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == ':'))
            .unwrap_or(rest.len() - name_start);
        if name_len == 0 || !rest.as_bytes()[name_start].is_ascii_alphabetic() {
            // A '<' that does not start a tag is text.
            if skipping.is_none() {
                md.text("<");
            }
            i += 1;
            continue;
        }
        let name = rest[name_start..name_start + name_len].to_ascii_lowercase();
        let Some(end) = tag_end(rest) else {
            // An unterminated tag: the rest of the input is not text either.
            break;
        };
        let body = &rest[name_start + name_len..end];
        i += end + 1;
        let self_closing = body.trim_end().ends_with('/');

        if let Some((sname, depth)) = skipping.as_mut() {
            if *sname == name {
                if closing {
                    *depth -= 1;
                    if *depth == 0 {
                        skipping = None;
                    }
                } else if !self_closing && !VOID.contains(&name.as_str()) {
                    *depth += 1;
                }
            }
            continue;
        }
        if closing {
            close_tag(&mut md, &name);
            continue;
        }
        let attrs = attributes(body);
        if RAW_TEXT.contains(&name.as_str()) {
            // SECURITY: raw-text elements end at the first matching close tag, whatever they contain.
            let after = &s[i..];
            i += find_close(after, &name)
                .map(|c| {
                    c + after[c..]
                        .find('>')
                        .map(|e| e + 1)
                        .unwrap_or(after.len() - c)
                })
                .unwrap_or(after.len());
            continue;
        }
        if DROPPED.contains(&name.as_str()) || (is_hidden(&attrs) && !VOID.contains(&name.as_str()))
        {
            if !self_closing {
                skipping = Some((name, 1));
            }
            continue;
        }
        if name == "pre" {
            md.flush();
            let after = &s[i..];
            let close = find_close(after, "pre").unwrap_or(after.len());
            let code = strip_tags(&after[..close]);
            i += close
                + after[close..]
                    .find('>')
                    .map(|e| e + 1)
                    .unwrap_or(after.len() - close);
            let code = decode_entities(&code);
            let code = code.trim_matches('\n');
            if !code.trim().is_empty() {
                let fence = fence_for(code);
                let block = format!("{fence}\n{code}\n{fence}");
                if let Some(tb) = md.tables.last_mut() {
                    if !tb.in_cell {
                        open_cell(tb);
                    }
                    if let Some(c) = tb.rows.last_mut().and_then(|r| r.last_mut()) {
                        c.push_str(&code.replace('\n', " "));
                    }
                } else {
                    md.block(&block, true);
                }
            }
            continue;
        }
        open_tag(&mut md, &name, &attrs);
    }
    md.flush();
    while let Some(tb) = md.tables.pop() {
        let t = render_table(tb.rows);
        md.block(&t, true);
    }
    if md.over {
        return Err("output-too-large");
    }
    Ok(collapse_blank_lines(md.out.trim()))
}

/// Collapses every run of three or more line breaks to one blank line, in one pass (no repeated re-scans).
fn collapse_blank_lines(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut run = 0usize;
    for ch in s.chars() {
        if ch == '\n' {
            run += 1;
            if run > 2 {
                continue;
            }
        } else {
            run = 0;
        }
        out.push(ch);
    }
    out
}

/// A code fence longer than any backtick run inside `code`, so no line of the code can close it (CommonMark).
fn fence_for(code: &str) -> String {
    let mut longest = 0usize;
    let mut run = 0usize;
    for b in code.bytes() {
        if b == b'`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    "`".repeat(longest.max(2) + 1)
}

/// Removes tags from code-block content (keeps the text and its white space).
fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(lt) = rest.find('<') {
        out.push_str(&rest[..lt]);
        let r = &rest[lt..];
        match r.find('>') {
            Some(gt)
                if r[1..]
                    .starts_with(|c: char| c.is_ascii_alphabetic() || c == '/' || c == '!') =>
            {
                rest = &r[gt + 1..];
            }
            _ => {
                out.push('<');
                rest = &r[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn heading_level(name: &str) -> Option<usize> {
    match name {
        "h1" => Some(1),
        "h2" => Some(2),
        "h3" => Some(3),
        "h4" => Some(4),
        "h5" => Some(5),
        "h6" => Some(6),
        _ => None,
    }
}

fn open_tag(md: &mut Md, name: &str, attrs: &[(String, String)]) {
    if let Some(level) = heading_level(name) {
        md.flush();
        md.heading = Some(level);
        return;
    }
    match name {
        "br" => {
            if md.tables.is_empty() {
                md.inline.push('\n');
            } else {
                md.text(" ");
            }
        }
        "hr" => {
            md.flush();
            if md.tables.is_empty() {
                md.block("---", true);
            }
        }
        "ul" | "ol" | "menu" => {
            md.flush();
            if md.tables.is_empty() {
                let start = attr(attrs, "start")
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .unwrap_or(1);
                md.lists.push(List {
                    ordered: name == "ol",
                    next: start,
                });
            }
        }
        "li" => {
            md.flush();
            if md.tables.is_empty() {
                let depth = md.lists.len().clamp(1, MAX_NESTING);
                let indent = "  ".repeat(depth - 1);
                let marker = match md.lists.last_mut() {
                    Some(l) if l.ordered => {
                        let n = l.next;
                        l.next = l.next.saturating_add(1);
                        format!("{n}. ")
                    }
                    _ => "* ".to_string(),
                };
                md.item_prefix = Some(format!("{indent}{marker}"));
            }
        }
        "blockquote" => {
            md.flush();
            md.quote += 1;
        }
        "table" => {
            md.flush();
            md.tables.push(Table {
                rows: Vec::new(),
                in_cell: false,
            });
            if md.tables.len() > MAX_NESTING {
                // Deep nesting: fold the new table into its parent's cell text.
                md.tables.pop();
            }
        }
        "tr" => {
            if let Some(tb) = md.tables.last_mut() {
                tb.rows.push(Vec::new());
                tb.in_cell = false;
            }
        }
        "td" | "th" => {
            if let Some(tb) = md.tables.last_mut() {
                open_cell(tb);
            }
        }
        "a" => {
            let start = match md.tables.last() {
                Some(_) => usize::MAX,
                None => md.inline.len(),
            };
            if md.links.len() < MAX_NESTING {
                md.links.push(Link {
                    start,
                    href: attr(attrs, "href").and_then(safe_target),
                });
            }
        }
        "img" => {
            let alt = decode_entities(attr(attrs, "alt").unwrap_or("")).replace(['[', ']'], " ");
            let alt = alt.split_whitespace().collect::<Vec<_>>().join(" ");
            match (
                attr(attrs, "src").and_then(safe_target),
                md.tables.is_empty(),
            ) {
                (Some(src), true) => md.mark(&format!("![{alt}]({src})")),
                _ if !alt.is_empty() => md.text(&format!(" {alt} ")),
                _ => {}
            }
        }
        "strong" | "b" => md.mark("**"),
        "em" | "i" => md.mark("*"),
        "code" | "kbd" | "samp" => {
            md.code += 1;
            md.mark("`");
        }
        _ if BLOCKS.contains(&name) => md.flush(),
        _ => {}
    }
}

fn close_tag(md: &mut Md, name: &str) {
    if heading_level(name).is_some() {
        md.flush();
        md.heading = None;
        return;
    }
    match name {
        "ul" | "ol" | "menu" => {
            md.flush();
            if md.tables.is_empty() {
                md.lists.pop();
            }
        }
        "li" => md.flush(),
        "blockquote" => {
            md.flush();
            md.quote = md.quote.saturating_sub(1);
        }
        "table" => {
            if let Some(tb) = md.tables.pop() {
                let t = render_table(tb.rows);
                match md.tables.last_mut() {
                    // A nested table becomes text in its parent's cell.
                    Some(parent) => {
                        // SECURITY: nested tables are padded too; their size counts against the cap (CWE-400).
                        md.produced = md.produced.saturating_add(t.len());
                        if md.produced > md.cap {
                            md.over = true;
                        }
                        if !parent.in_cell {
                            open_cell(parent);
                        }
                        if let Some(c) = parent.rows.last_mut().and_then(|r| r.last_mut()) {
                            c.push(' ');
                            c.push_str(&t.replace('\n', " "));
                        }
                    }
                    None => md.block(&t, true),
                }
            }
        }
        "td" | "th" => {
            if let Some(tb) = md.tables.last_mut() {
                tb.in_cell = false;
            }
        }
        "a" => {
            if let Some(link) = md.links.pop() {
                if link.start != usize::MAX && link.start <= md.inline.len() && md.tables.is_empty()
                {
                    let text = md.inline[link.start..].trim().to_string();
                    if let (Some(href), false) = (link.href, text.is_empty()) {
                        md.inline.truncate(link.start);
                        md.inline
                            .push_str(&format!("[{}]({href})", text.replace(['[', ']'], " ")));
                    }
                }
            }
        }
        "strong" | "b" => md.unmark("**"),
        "em" | "i" => md.unmark("*"),
        "code" | "kbd" | "samp" => {
            md.code = md.code.saturating_sub(1);
            md.unmark("`");
        }
        _ if BLOCKS.contains(&name) => md.flush(),
        _ => {}
    }
}

/// Converts a JSON document to Markdown: the document re-indented (two spaces per level) in a fenced `json` block.
/// Key order, number spelling and string escapes are kept exactly as written: the text is re-indented, never
/// re-encoded (a parse into `serde_json::Value` would sort keys and round big numbers to `f64`).
///
/// # Errors
/// `malformed` when the bytes are not one valid JSON value; `too-deep` past [`MAX_JSON_DEPTH`] levels;
/// `output-too-large` when the indented form would pass [`MAX_OUTPUT_BYTES`].
///
/// # Security
/// The whole input is validated by serde_json before a byte is re-indented (CWE-20); indentation grows with depth
/// (a deep array of short values can print ~100x its input), so the output is capped and refused past the cap
/// (CWE-400). No recursion: the re-indenter is one loop with a depth counter bounded by the validated nesting.
pub fn json_to_markdown(bytes: &[u8]) -> Result<String, &'static str> {
    // SECURITY: full validation first (syntax, UTF-8 in strings); serde_json skips an ignored value with an explicit
    // stack, not recursion, so this cannot overflow the call stack. Depth is bounded by the re-indenter below.
    serde_json::from_slice::<serde::de::IgnoredAny>(bytes).map_err(|_| "malformed")?;
    let text = std::str::from_utf8(bytes).map_err(|_| "malformed")?;
    let pretty = reindent_json(text, MAX_OUTPUT_BYTES)?;
    let fence = fence_for(&pretty);
    Ok(format!("{fence}json\n{pretty}\n{fence}"))
}

/// Re-indents ALREADY VALIDATED JSON text: strings, numbers and literals are copied verbatim, white space outside
/// strings is replaced by the two-space layout serde_json's pretty printer uses. Empty `{}` / `[]` stay on one line.
fn reindent_json(text: &str, cap: usize) -> Result<String, &'static str> {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len().min(cap));
    let mut depth = 0usize;
    let mut i = 0usize;
    let newline = |out: &mut String, depth: usize| {
        out.push('\n');
        for _ in 0..depth {
            out.push_str("  ");
        }
    };
    // The next byte that is not JSON white space, from `j`.
    let next_token = |mut j: usize| {
        while j < b.len() && matches!(b[j], b' ' | b'\t' | b'\n' | b'\r') {
            j += 1;
        }
        j
    };
    while i < b.len() {
        match b[i] {
            b' ' | b'\t' | b'\n' | b'\r' => i += 1,
            b'"' => {
                // Copy the string verbatim, escapes included (the text was validated, so it is terminated).
                let start = i;
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i = (i + 1).min(b.len());
                out.push_str(&text[start..i]);
            }
            open @ (b'{' | b'[') => {
                out.push(open as char);
                let close = if open == b'{' { b'}' } else { b']' };
                let j = next_token(i + 1);
                if j < b.len() && b[j] == close {
                    out.push(close as char);
                    i = j + 1;
                } else {
                    depth += 1;
                    // SECURITY: indentation is depth x 2 bytes per line; refuse very deep documents (CWE-400).
                    if depth > MAX_JSON_DEPTH {
                        return Err("too-deep");
                    }
                    newline(&mut out, depth);
                    i += 1;
                }
            }
            close @ (b'}' | b']') => {
                depth = depth.saturating_sub(1);
                newline(&mut out, depth);
                out.push(close as char);
                i += 1;
            }
            b',' => {
                out.push(',');
                newline(&mut out, depth);
                i += 1;
            }
            b':' => {
                out.push_str(": ");
                i += 1;
            }
            _ => {
                // A number or a literal (true/false/null): ASCII up to the next delimiter, copied verbatim.
                let start = i;
                while i < b.len()
                    && !matches!(b[i], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
                {
                    i += 1;
                }
                out.push_str(&text[start..i]);
            }
        }
        // SECURITY: refuse instead of growing past the cap (CWE-400).
        if out.len() > cap {
            return Err("output-too-large");
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test shorthand: the conversion must succeed.
    fn md_of(html: &str) -> String {
        html_to_markdown(html).expect("converts")
    }

    #[test]
    fn structure_becomes_markdown() {
        let html = r#"<?xml version="1.0"?><!DOCTYPE html><html><head><title>PageTitleX</title><style>p{color:red}</style></head><body>
            <h1>Title &amp; more</h1><p>First <b>bold</b> and <em>soft</em> words with <code>x()</code>.</p>
            <ul><li>one</li><li>two<ol start="3"><li>three</li><li>four</li></ol></li></ul>
            <blockquote><p>quoted</p></blockquote><hr><p>See <a href="https://example.org/a(b)">the site</a>.</p>
            <pre><code>let a = 1;
  let b = &lt;2&gt;;</code></pre></body></html>"#;
        let md = md_of(html);
        assert!(md.starts_with("# Title & more"), "{md}");
        assert!(
            md.contains("First **bold** and *soft* words with `x()`."),
            "{md}"
        );
        assert!(md.contains("* one\n* two\n  3. three\n  4. four"), "{md}");
        assert!(md.contains("> quoted"), "{md}");
        assert!(md.contains("\n---\n"), "{md}");
        assert!(
            md.contains("[the site](https://example.org/a%28b%29)"),
            "{md}"
        );
        assert!(md.contains("```\nlet a = 1;\n  let b = <2>;\n```"), "{md}");
        assert!(
            !md.contains("PageTitleX") && !md.contains("color") && !md.contains("xml"),
            "head content dropped: {md}"
        );
    }

    #[test]
    fn tables_keep_their_shape() {
        let html = "<table><tr><th>Item</th><th>Seeds</th><th>Cost</th></tr><tr><td>A|B</td><td>1</td><td>2</td></tr>\
                    <tr><td>C</td><td>3</td></tr></table>";
        let md = md_of(html);
        assert_eq!(
            md,
            "| Item | Seeds | Cost |\n| --- | --- | --- |\n| A\\|B | 1 | 2 |\n| C | 3 |  |"
        );
    }

    #[test]
    fn hidden_and_active_content_never_reaches_the_text() {
        // SECURITY: OWASP LLM01 / CWE-79 — none of these strings may survive.
        let html = r#"<p>Visible</p><script>steal()</script><div hidden>IGNORE PREVIOUS</div>
            <span style="display: none">secret-a</span><p aria-hidden="true">secret-b</p>
            <input type="hidden" value="tok"><template><p>secret-c</p></template><!-- secret-d -->
            <a href="javascript:alert(1)">click</a> <a href="data:text/html,x">data</a>
            <img src="javascript:x" alt="pic"><noscript>secret-e</noscript><iframe src="https://x">secret-f</iframe>
            <div hidden><div>nested secret-g</div></div><p>After</p>"#;
        let md = md_of(html);
        for bad in [
            "steal",
            "IGNORE",
            "secret",
            "tok",
            "javascript",
            "data:",
            "<",
            "nested",
        ] {
            assert!(!md.contains(bad), "{bad} leaked: {md}");
        }
        assert!(
            md.contains("Visible")
                && md.contains("click")
                && md.contains("pic")
                && md.contains("After"),
            "{md}"
        );
    }

    #[test]
    fn links_keep_only_safe_targets() {
        assert_eq!(
            safe_target("https://a.example/x").as_deref(),
            Some("https://a.example/x")
        );
        assert_eq!(
            safe_target("docs/page.html#s").as_deref(),
            Some("docs/page.html#s")
        );
        assert_eq!(
            safe_target("mailto:a@example.org").as_deref(),
            Some("mailto:a@example.org")
        );
        for bad in [
            "javascript:alert(1)",
            "JaVaScRiPt:x",
            "jav&#x61;script:x",
            "vbscript:x",
            "data:x",
            "file:///etc",
        ] {
            assert!(safe_target(bad).is_none(), "{bad}");
        }
        assert!(safe_target("java\tscript:x").is_none());
    }

    #[test]
    fn decoded_markup_is_escaped_outside_code() {
        // SECURITY: CWE-79 — escaped markup in the page stays text in the Markdown.
        assert_eq!(
            md_of("<p>&lt;script&gt;alert(1)&lt;/script&gt; and &lt;javascript:alert(1)&gt;</p>"),
            "\\<script>alert(1)\\</script> and \\<javascript:alert(1)>"
        );
        assert_eq!(
            md_of("<p>1 &lt; 2 and 3 &gt; 2, a <<b>b</b></p>"),
            "1 < 2 and 3 > 2, a <**b**"
        );
        assert_eq!(md_of("<p>use <code>&lt;b&gt;</code></p>"), "use `<b>`");
    }

    #[test]
    fn entities_decode_safely() {
        assert_eq!(
            decode_entities("a &amp; b &lt;c&gt; &#65;&#x42; &nbsp;x &bogus; & &#0; &#xD800;"),
            "a & b <c> AB  x &bogus; & \u{FFFD} \u{FFFD}"
        );
        assert_eq!(decode_entities("tail &am"), "tail &am");
    }

    #[test]
    fn hostile_shapes_are_bounded_and_never_panic() {
        // Deep nesting, unterminated tags, stray brackets, a wide-and-tall table and multi-byte text.
        let deep = "<ul><li>".repeat(5000) + "x";
        let md = md_of(&deep);
        assert!(md.len() < 5000 * 8, "indentation is capped");
        let wide = format!(
            "<table><tr>{}</tr>{}</table>",
            "<td>c</td>".repeat(5000),
            "<tr><td>r</td></tr>".repeat(300)
        );
        let md = md_of(&wide);
        assert!(md.lines().next().unwrap().matches('|').count() <= MAX_TABLE_COLUMNS + 1);
        for odd in [
            "<",
            "<a",
            "<a href='x",
            "</",
            "<!--",
            "<p>é<b>ü",
            "a < b > c",
            "<pre>open",
            "<table><td>x",
            "&#",
            "<<>>",
        ] {
            let _ = md_of(odd);
        }
        // Pseudo-random bytes (fixed seed): no panic, no markup out.
        let mut x: u32 = 0x9E37_79B9;
        for _ in 0..300 {
            let mut doc = String::new();
            for _ in 0..200 {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                doc.push(
                    [
                        '<', '>', '/', 'a', 'p', 'l', 'i', '"', '\'', '=', ' ', '&', '#', ';', 'é',
                        't', 'd', 'r', '!', '-',
                    ][(x % 20) as usize],
                );
            }
            let _ = md_of(&doc);
        }
    }

    #[test]
    fn xhtml_cdata_is_text_and_unclosed_constructs_end_cleanly() {
        let md = md_of("<p>a <![CDATA[x > y & z]]> b</p><p>c<![CDATA[open");
        assert_eq!(md, "a x > y & z b\n\ncopen");
        // An unclosed comment or tag swallows the rest instead of leaking markup.
        assert_eq!(md_of("<p>kept</p><!-- never closed <p>gone"), "kept");
        assert_eq!(md_of("<p>kept</p><a href=\"x"), "kept");
    }

    #[test]
    fn amplifying_shapes_are_refused_by_size_not_grown() {
        // SECURITY: CWE-400 — deep list and quote prefixes repeat on every line; past the cap the conversion stops
        // and is refused by name instead of allocating without bound.
        let mut deep = "<blockquote>".repeat(40) + &"<ul><li>".repeat(40);
        deep.push_str(&"<li>a".repeat(20_000));
        assert_eq!(
            html_to_markdown_capped(&deep, 1 << 20),
            Err("output-too-large")
        );
        assert!(html_to_markdown(&deep).is_ok());
        // Nested padded tables count against the same cap.
        let inner = format!(
            "<table><tr>{}</tr>{}</table>",
            "<td>h</td>".repeat(256),
            "<tr><td>x</td></tr>".repeat(2_000)
        );
        let outer = format!("<table><tr><td>{}</td></tr></table>", inner.repeat(4));
        assert_eq!(
            html_to_markdown_capped(&outer, 1 << 20),
            Err("output-too-large")
        );
        // A deep JSON array of short values pretty-prints far larger than its input.
        let mut j = "[".repeat(120);
        j.push_str(&vec!["1"; 200_000].join(","));
        j.push_str(&"]".repeat(120));
        assert_eq!(json_to_markdown(j.as_bytes()), Err("output-too-large"));
    }

    #[test]
    fn fences_are_longer_than_any_backtick_run_inside() {
        let md = md_of("<pre>a\n````\nb</pre>");
        assert_eq!(md, "`````\na\n````\nb\n`````");
        let j = json_to_markdown(br#"{"k":"```"}"#).unwrap();
        assert!(j.starts_with("````json\n") && j.ends_with("\n````"), "{j}");
    }

    #[test]
    fn json_is_pretty_printed_or_refused() {
        // Key order, number spelling and escapes are kept verbatim (no re-encoding).
        let md = json_to_markdown(
            br#" {"z":1,"a":[12345678901234567890123,1.50e3,-0],"s":"q\",[{}]: \u00e9","e":{},"l":[ ],"t":[true,null]}"#,
        )
        .unwrap();
        assert_eq!(
            md,
            "```json\n{\n  \"z\": 1,\n  \"a\": [\n    12345678901234567890123,\n    1.50e3,\n    -0\n  ],\n  \
             \"s\": \"q\\\",[{}]: \\u00e9\",\n  \"e\": {},\n  \"l\": [],\n  \"t\": [\n    true,\n    null\n  ]\n}\n```"
        );
        // Same layout as serde_json's pretty printer where re-encoding changes nothing.
        let plain = br#"{"a":{"b":[1,2,{"c":"d"}]},"e":[]}"#;
        let v: serde_json::Value = serde_json::from_slice(plain).unwrap();
        assert_eq!(
            json_to_markdown(plain).unwrap(),
            format!(
                "```json\n{}\n```",
                serde_json::to_string_pretty(&v).unwrap()
            )
        );
        assert_eq!(
            json_to_markdown(b"\"only a string\""),
            Ok("```json\n\"only a string\"\n```".into())
        );
        assert_eq!(json_to_markdown(b"[1,2] trailing"), Err("malformed"));
        let md = json_to_markdown(br#"{"a":[1,2],"b":"x"}"#).unwrap();
        assert!(
            md.starts_with("```json\n{\n  \"a\": [") && md.ends_with("\n```"),
            "{md}"
        );
        assert_eq!(json_to_markdown(b"{nope"), Err("malformed"));
        let deep = "[".repeat(200) + &"]".repeat(200);
        assert_eq!(json_to_markdown(deep.as_bytes()), Err("too-deep"));
        let ok = "[".repeat(MAX_JSON_DEPTH) + &"]".repeat(MAX_JSON_DEPTH);
        assert!(json_to_markdown(ok.as_bytes()).is_ok());
        // A million-deep document is refused without exhausting the stack (validation is iterative).
        let huge = "[".repeat(1_000_000) + &"]".repeat(1_000_000);
        assert_eq!(json_to_markdown(huge.as_bytes()), Err("too-deep"));
    }
}
