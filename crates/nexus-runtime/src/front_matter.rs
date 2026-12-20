// =============================================================================
// File: crates/nexus-runtime/src/front_matter.rs
// Purpose: NTI-105 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md; study docs/research/nti60-front-matter-study.md):
//          opt-in, grounded YAML front matter for converted documents. A LOCAL model (any OpenAI-compatible
//          NEXUS runtime on loopback) proposes six fields - title, authors, date, document type, organisation,
//          language - and NEXUS keeps a value only if the document itself supports it: names, titles and
//          organisations must appear in the text, a date must parse from a span of the text. Everything else is
//          dropped and listed under `dropped:`, so the block never says something the document does not.
// Inputs:  converted Markdown (untrusted document text) and the model's answer (untrusted model output).
// Outputs: `FrontMatter` and its YAML rendering; the HTTP call lives in `ask_local_model`.
// Trust boundary: document text goes to the model; the model's answer comes back. Both are data.
// Security controls:
//   - NIST SC-7 / plan rule "local model only": the endpoint must be a loopback address (`check_loopback`); the
//     HTTP client is the workspace TLS client (`nexus_tls::http_client`) with a timeout and a capped body.
//   - CWE-20 / OWASP LLM05: the answer is parsed with serde_json only, every field is shape-checked against an
//     allow-list (lengths, ISO date, type enum, ISO 639-1 language), then grounded in the document.
//   - CWE-116 / CWE-117: YAML is written with double-quoted, escaped strings and control characters removed, so a
//     hostile title cannot add keys or end the block.
//   - OWASP LLM09 (overreliance): the block says `generated: local-model <id>`; dropped fields are named.
// Dependencies: serde_json, reqwest via nexus-tls (both already runtime dependencies).
// =============================================================================

use serde::Serialize;

/// Document types the model may choose from.
pub const DOC_TYPES: &[&str] = &[
    "memo",
    "letter",
    "report",
    "invoice",
    "minutes",
    "paper",
    "press_release",
    "policy",
    "manual",
    "other",
];
/// Characters of the document shown to the model (the head carries the metadata).
pub const PROMPT_CHARS: usize = 3000;
/// Largest model answer read (bytes).
pub const MAX_ANSWER: usize = 64 * 1024;
/// Longest kept string value (chars).
pub const MAX_VALUE: usize = 300;

/// The six fields, after shape checks (and, from [`ground`], after grounding).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FrontMatter {
    pub title: Option<String>,
    pub authors: Vec<String>,
    /// ISO `YYYY-MM-DD`.
    pub date: Option<String>,
    pub doc_type: Option<String>,
    pub organization: Option<String>,
    /// ISO 639-1 code.
    pub language: Option<String>,
    /// Fields the model filled but the document does not support (dropped).
    pub dropped: Vec<String>,
}

/// The instruction sent with the document head.
///
/// v3 (2026-12-14, NTI-113): authors are names only (no titles, job titles or companies) and a press release's media
/// contact counts as its signer. Set 3 was written before this change.
///
/// v2 (2026-12-13, after the first gate set): field hints for the misses seen there (title = heading or subject
/// line, a specific headline under a generic one; authors from From/Prepared by/minutes-taker/contact/signature
/// lines, never recipients or attendees; organisation name without department; language always given).
pub fn prompt(markdown: &str) -> String {
    let head: String = markdown.chars().take(PROMPT_CHARS).collect();
    format!(
        "Extract metadata from the document below. Answer with ONE JSON object and nothing else, with these keys:\n\
         - title: the document's title as written: its main heading, or its subject line (keep a prefix such as \
         \"Re:\"). If the first heading is only a generic word such as \"Press release\", \"Newsletter\" or \
         \"Memorandum\", use the more specific headline or subject below it. null only if there is none.\n\
         - authors: list of the people who wrote or signed it: names after From:, Author:, Prepared by, Minutes \
         taken by, Recorded by, Signed, Media contact, Press contact, Enquiries, or in the signature at the end \
         (a press release is usually signed by its media contact). Give the person's name only: leave out titles \
         such as Dr., Prof., Mr, Mrs, Ms, Herr, Frau, Arch., Ing., Dott., and leave out the job title, the department \
         and the company. Never a company or a team, never recipients, attendees or people only mentioned. [] if \
         none.\n\
         - date: the document's own date as YYYY-MM-DD (not dates of events it mentions), or null.\n\
         - doc_type: one of: {}.\n\
         - organization: the organisation that issued it (letterhead, sender, publisher, company, school or \
         university named in the header, affiliation or footer), its name only without department or address; \
         null if none.\n\
         - language: ISO 639-1 code of the language it is written in (always give one).\n\
         Copy names and titles exactly as written in the document.\n\nDOCUMENT:\n{head}",
        DOC_TYPES.join(", ")
    )
}

/// First Markdown heading line of the document (`#` .. `######`), trimmed, or None.
///
/// Used as the title when the model gives none (the NTI-60 hybrid: the model first, a document rule only for a
/// gap). It is a line of the document, so it is grounded by construction.
pub fn first_heading(markdown: &str) -> Option<String> {
    markdown.lines().find_map(|l| {
        let t = l.trim_start();
        let rest = t.trim_start_matches('#');
        let level = t.len() - rest.len();
        if (1..=6).contains(&level) && rest.starts_with(' ') {
            let h = rest.trim().trim_matches('*').trim();
            (!h.is_empty()).then(|| h.chars().take(MAX_VALUE).collect())
        } else {
            None
        }
    })
}

fn clean_value(v: &serde_json::Value) -> Option<String> {
    let s = v.as_str()?;
    let s: String = crate::doc_convert::strip_controls(s).replace(['\n', '\t'], " ");
    let s = s.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("null") || s.eq_ignore_ascii_case("none") {
        return None;
    }
    Some(s.chars().take(MAX_VALUE).collect())
}

/// Parses and shape-checks a model answer (the first `{...}` object in it). Never fails: bad parts become empty.
pub fn parse_answer(text: &str) -> FrontMatter {
    let text = &text[..text.len().min(MAX_ANSWER)];
    let obj = match (text.find('{'), text.rfind('}')) {
        (Some(a), Some(b)) if b > a => serde_json::from_str::<serde_json::Value>(&text[a..=b]).ok(),
        _ => None,
    };
    let Some(serde_json::Value::Object(o)) = obj else {
        return FrontMatter::default();
    };
    let null = serde_json::Value::Null;
    let get = |k: &str| o.get(k).unwrap_or(&null);
    let authors = match get("authors") {
        serde_json::Value::Array(a) => a.iter().filter_map(clean_value).take(10).collect(),
        v => clean_value(v).into_iter().collect(),
    };
    let date = clean_value(get("date")).filter(|d| iso_date(d).is_some());
    let doc_type = clean_value(get("doc_type"))
        .map(|t| t.to_ascii_lowercase().replace([' ', '-'], "_"))
        .map(|t| {
            if DOC_TYPES.contains(&t.as_str()) {
                t
            } else {
                "other".into()
            }
        });
    let language = clean_value(get("language"))
        .map(|l| l.to_ascii_lowercase())
        .filter(|l| l.len() == 2 && l.bytes().all(|b| b.is_ascii_lowercase()));
    FrontMatter {
        title: clean_value(get("title")),
        authors,
        date,
        doc_type,
        organization: clean_value(get("organization")),
        language,
        dropped: Vec::new(),
    }
}

/// `(y, m, d)` of a valid ISO date string.
fn iso_date(s: &str) -> Option<(i32, u32, u32)> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let y: i32 = s[..4].parse().ok()?;
    let m: u32 = s[5..7].parse().ok()?;
    let d: u32 = s[8..].parse().ok()?;
    valid(y, m, d).then_some((y, m, d))
}

fn valid(y: i32, m: u32, d: u32) -> bool {
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    (1000..=2999).contains(&y) && (1..=12).contains(&m) && d >= 1 && d <= days[(m - 1) as usize]
}

/// Month names (English, German, French, Spanish, Italian; lower case) to month numbers.
fn month(word: &str) -> Option<u32> {
    const NAMES: &[(&str, u32)] = &[
        ("january", 1),
        ("february", 2),
        ("march", 3),
        ("april", 4),
        ("may", 5),
        ("june", 6),
        ("july", 7),
        ("august", 8),
        ("september", 9),
        ("october", 10),
        ("november", 11),
        ("december", 12),
        ("januar", 1),
        ("februar", 2),
        ("märz", 3),
        ("mai", 5),
        ("juni", 6),
        ("juli", 7),
        ("oktober", 10),
        ("dezember", 12),
        ("janvier", 1),
        ("février", 2),
        ("mars", 3),
        ("avril", 4),
        ("juin", 6),
        ("juillet", 7),
        ("août", 8),
        ("septembre", 9),
        ("octobre", 10),
        ("novembre", 11),
        ("décembre", 12),
        ("enero", 1),
        ("febrero", 2),
        ("marzo", 3),
        ("abril", 4),
        ("mayo", 5),
        ("junio", 6),
        ("julio", 7),
        ("agosto", 8),
        ("septiembre", 9),
        ("octubre", 10),
        ("noviembre", 11),
        ("diciembre", 12),
        ("gennaio", 1),
        ("febbraio", 2),
        ("aprile", 4),
        ("maggio", 5),
        ("giugno", 6),
        ("luglio", 7),
        ("settembre", 9),
        ("ottobre", 10),
        ("dicembre", 12),
    ];
    let w = word.trim_end_matches(['.', ',']).to_lowercase();
    NAMES.iter().find(|(n, _)| *n == w).map(|(_, m)| *m)
}

/// Every date that can be read from the text, as ISO strings (both readings of an ambiguous `a/b/yyyy`).
///
/// Forms: `2025-03-04`, `4.3.2025`, `04/03/2025` (day/month and month/day), `4 March 2025`, `4. März 2025`,
/// `4 de marzo de 2025`, `March 4, 2025`. A hand-written tokenizer (no regular expressions, no ReDoS; CWE-1333).
pub fn dates_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let toks: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, '|' | '(' | ')' | '*' | '—' | '–' | ';'))
        .filter(|t| !t.is_empty())
        .collect();
    let num = |t: &str| -> Option<u32> {
        let t = t.trim_end_matches(['.', ',']);
        (!t.is_empty() && t.len() <= 4 && t.bytes().all(|b| b.is_ascii_digit()))
            .then(|| t.parse().ok())
            .flatten()
    };
    let mut push = |y: i32, m: u32, d: u32| {
        if valid(y, m, d) {
            out.push(format!("{y:04}-{m:02}-{d:02}"));
        }
    };
    for (i, t) in toks.iter().enumerate() {
        let t = t.trim_end_matches([',', '.', ':']);
        // Numeric forms inside one token.
        if t.len() == 10 && iso_date(t).is_some() {
            let (y, m, d) = iso_date(t).unwrap_or_default();
            push(y, m, d);
        }
        for sep in ['.', '/'] {
            let parts: Vec<&str> = t.split(sep).collect();
            if parts.len() == 3 && parts[2].len() == 4 {
                if let (Some(a), Some(b), Some(y)) = (num(parts[0]), num(parts[1]), num(parts[2])) {
                    push(y as i32, b, a); // day/month
                    if sep == '/' {
                        push(y as i32, a, b); // month/day
                    }
                }
            }
        }
        // `4 March 2025`, `4. März 2025`, `4 de marzo de 2025`.
        if let Some(d) = num(t) {
            let mut j = i + 1;
            if toks.get(j) == Some(&"de") {
                j += 1;
            }
            if let Some(m) = toks.get(j).and_then(|w| month(w)) {
                let mut k = j + 1;
                if toks.get(k) == Some(&"de") {
                    k += 1;
                }
                if let Some(y) = toks.get(k).and_then(|w| num(w)) {
                    push(y as i32, m, d);
                }
            }
        }
        // `March 4, 2025`.
        if let Some(m) = month(t) {
            if let (Some(d), Some(y)) = (
                toks.get(i + 1).and_then(|w| num(w)),
                toks.get(i + 2).and_then(|w| num(w)),
            ) {
                if toks[i + 1].ends_with(',') {
                    push(y as i32, m, d);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Titles and honorifics that may stand before a person's name (compared lower case, without dots or commas).
const HONORIFICS: &[&str] = &[
    "dr", "drs", "prof", "professor", "dame", "sir", "lord", "lady", "mr", "mrs", "ms", "miss", "mx", "mme", "mlle", "m",
    "herr", "frau", "hr", "fr", "arch", "ing", "dipl-ing", "dipling", "dott", "dottssa", "dott.ssa", "dr.ssa", "drssa",
    "mevrouw", "mevr", "heer", "sra", "sr", "srta", "rev", "sister", "councillor", "cllr", "mag", "msc", "ir", "mw",
];
/// Words that make a "name" a company, team or mailbox rather than a person.
const NOT_A_PERSON: &[&str] = &[
    "gmbh", "ltd", "plc", "inc", "llc", "ag", "bv", "sa", "srl", "spa", "kg", "ab", "oy", "partners", "partner",
    "desk", "team", "department", "office", "committee", "council", "bank", "university", "company", "group",
];

fn honorific_token(t: &str) -> bool {
    let k: String = t.trim_matches(|c: char| c == '.' || c == ',').to_lowercase().replace('.', "");
    HONORIFICS.iter().any(|h| h.replace('.', "") == k)
}

/// NTI-113: removes leading honorifics ("Dr.", "Prof. Dame", "Arch.", "de heer", "Frau Dr.") and trailing degrees
/// ("PhD") from a person's name, so what is left is a span of the document. Never reduces a name below two words.
pub fn strip_honorifics(name: &str) -> String {
    let mut parts: Vec<&str> = name.split_whitespace().collect();
    loop {
        if parts.len() > 2 && parts[0].eq_ignore_ascii_case("de") && parts[1].eq_ignore_ascii_case("heer") {
            parts.drain(..2);
        } else if parts.len() > 2 && honorific_token(parts[0]) {
            parts.remove(0);
        } else {
            break;
        }
    }
    while parts.len() > 2 {
        let last = parts[parts.len() - 1].trim_matches(|c: char| c == '.' || c == ',').to_lowercase();
        if matches!(last.as_str(), "phd" | "md" | "msc" | "mba" | "jr" | "sr") {
            parts.pop();
        } else {
            break;
        }
    }
    let mut out = parts.join(" ");
    while out.ends_with(',') {
        out.pop();
    }
    out
}

/// True when `name` looks like a company, team or mailbox (a company suffix or a team word), or is the organisation.
fn not_a_person(name: &str, organization: Option<&str>) -> bool {
    if organization.is_some_and(|o| norm(o) == norm(name)) {
        return true;
    }
    name.split(|c: char| !c.is_alphanumeric()).any(|w| NOT_A_PERSON.contains(&w.to_lowercase().as_str()))
}

/// NTI-113: tidies the model's authors before grounding: honorifics stripped, the organisation removed when the model
/// glued it onto a name ("Selin Arslan Bluefinch Payments"), companies / teams / mailboxes dropped, duplicates removed.
pub fn tidy_authors(authors: Vec<String>, organization: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for a in authors {
        let mut n = strip_honorifics(&a);
        if let Some(o) = organization {
            let (ln, lo) = (n.to_lowercase(), o.to_lowercase());
            if !lo.is_empty() && ln.len() > lo.len() && ln.ends_with(&lo) {
                n = n[..n.len() - o.len()].trim().to_string();
            }
        }
        if n.is_empty() || not_a_person(&n, organization) || out.iter().any(|x| x.eq_ignore_ascii_case(&n)) {
            continue;
        }
        out.push(n);
    }
    out
}

/// Labels that introduce the person who wrote or signed a document (lower case; matched at the start of a line,
/// after Markdown marks, up to an optional colon).
const SIGNER_LABELS: &[&str] = &[
    "media contact", "media contacts", "media enquiries", "press contact", "press enquiries", "contact", "enquiries to",
    "for more information contact", "further information from", "for more information", "pressekontakt",
    "ansprechpartner", "ansprechpartnerin", "ihr ansprechpartner", "contact presse", "contacto de imprensa", "contacto",
    "referente stampa", "voor meer informatie", "prepared by", "author", "authors", "verfasser", "opgesteld door",
    "rédigé par", "elaborado por", "minutes taken by", "minutes by", "notes taken by", "recorded by", "issued by",
    "signed", "written by", "invoiced by", "approved by", "from",
];
/// Labels that are phrases ("Prepared by Ann Lee") and need no colon; every other label needs one.
const SIGNER_PHRASES: &[&str] = &[
    "prepared by", "minutes taken by", "minutes by", "notes taken by", "recorded by", "issued by", "written by",
    "invoiced by", "approved by", "opgesteld door", "rédigé par", "elaborado por", "further information from",
    "for more information contact",
];
/// Lower-case name particles that may sit inside a name ("Sanne de Vries").
const PARTICLES: &[&str] = &["de", "van", "von", "der", "den", "da", "di", "del", "la", "le", "el", "ter", "ten"];

fn name_token(t: &str) -> bool {
    let t = t.trim_matches(|c: char| c == '.' || c == ',');
    if PARTICLES.contains(&t) {
        return true;
    }
    let mut ch = t.chars();
    ch.next().is_some_and(|c| c.is_uppercase())
        && t.chars().all(|c| c.is_alphabetic() || c == '-' || c == '\'' || c == '\u{2019}')
}

/// NTI-113 fallback, used only when the model named nobody: the people on a labelled signer line of the document
/// ("Media contact: Tomasz Wrona, Head of Communications"). Each name is a span of the document, so it is grounded
/// by construction. Names are 2 to 4 capitalised words after honorifics; the rest of the line (job title, company)
/// is ignored; a label alone on its line takes the next non-empty line.
pub fn signer_names(markdown: &str, organization: Option<&str>) -> Vec<String> {
    let lines: Vec<&str> = markdown.lines().collect();
    let mut out: Vec<String> = Vec::new();
    for (i, raw) in lines.iter().enumerate() {
        let line = raw.trim().trim_matches(|c: char| c == '*' || c == '_' || c == '#' || c == '>').trim();
        let low = line.to_lowercase();
        let Some(label) = SIGNER_LABELS.iter().filter(|l| low.starts_with(**l)).max_by_key(|l| l.len()) else {
            continue;
        };
        let Some(after) = line.get(label.len()..) else { continue };
        let has_colon = after.trim_start_matches(|c: char| c == '*' || c == '_').starts_with(':');
        // A label must end at a word boundary, and needs a colon unless it is a phrase such as "Prepared by".
        if !(has_colon || (SIGNER_PHRASES.contains(label) && (after.is_empty() || after.starts_with(' ')))) {
            continue;
        }
        let rest = after.trim_start_matches(|c: char| c == ':' || c == '*' || c == '_' || c == ' ');
        let rest = if rest.is_empty() {
            lines[i + 1..].iter().map(|l| l.trim().trim_matches('*').trim()).find(|l| !l.is_empty()).unwrap_or("")
        } else {
            rest
        };
        let rest = rest.replace(" and ", "|").replace(" und ", "|").replace(" en ", "|").replace(" et ", "|")
            .replace(" e ", "|").replace(" y ", "|").replace(" & ", "|");
        for seg in rest.split('|') {
            let seg = seg.split(',').next().unwrap_or("").split('(').next().unwrap_or("").trim();
            let name = strip_honorifics(seg);
            let words: Vec<&str> = name.split_whitespace().collect();
            if (2..=4).contains(&words.len())
                && words.iter().all(|w| name_token(w))
                && words.iter().any(|w| !PARTICLES.contains(w))
                && !not_a_person(&name, organization)
                && !out.iter().any(|x| x.eq_ignore_ascii_case(&name))
            {
                out.push(name);
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    out.truncate(10);
    out
}

/// Text normalised for "does the document say this": lower case, typographic quotes made plain, Markdown marks
/// and runs of whitespace collapsed.
fn norm(s: &str) -> String {
    let s: String = s
        .chars()
        .map(|c| match c {
            '\u{2018}' | '\u{2019}' => '\'',
            '\u{201c}' | '\u{201d}' | '\u{201e}' => '"',
            '*' | '#' | '_' | '|' | '`' => ' ',
            c => c,
        })
        .collect::<String>()
        .to_lowercase();
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Keeps only values the document supports; the others are moved to `dropped`.
pub fn ground(mut fm: FrontMatter, markdown: &str) -> FrontMatter {
    let body = norm(markdown);
    let says = |v: &str| {
        let n = norm(v);
        !n.is_empty() && body.contains(&n)
    };
    if fm.title.as_deref().is_some_and(|t| !says(t)) {
        fm.title = None;
        fm.dropped.push("title".into());
    }
    if fm.organization.as_deref().is_some_and(|t| !says(t)) {
        fm.organization = None;
        fm.dropped.push("organization".into());
    }
    let before = fm.authors.len();
    fm.authors.retain(|a| says(a));
    if fm.authors.len() < before {
        fm.dropped.push("authors".into());
    }
    if let Some(d) = &fm.date {
        if !dates_in(markdown).contains(d) {
            fm.date = None;
            fm.dropped.push("date".into());
        }
    }
    fm
}

/// Double-quoted YAML scalar (escapes `\` and `"`, no control characters; CWE-116).
fn q(s: &str) -> String {
    let s = crate::doc_convert::strip_controls(s).replace(['\n', '\t'], " ");
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Renders the YAML front matter block (`---` lines included). `model` is shown as provenance.
pub fn render_yaml(fm: &FrontMatter, model: &str) -> String {
    let mut y = String::from("---\n");
    let opt = |v: &Option<String>| v.as_deref().map(q).unwrap_or_else(|| "null".into());
    y.push_str(&format!("title: {}\n", opt(&fm.title)));
    y.push_str(&format!(
        "authors: [{}]\n",
        fm.authors
            .iter()
            .map(|a| q(a))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    y.push_str(&format!("date: {}\n", opt(&fm.date)));
    y.push_str(&format!("type: {}\n", opt(&fm.doc_type)));
    y.push_str(&format!("organization: {}\n", opt(&fm.organization)));
    y.push_str(&format!("language: {}\n", opt(&fm.language)));
    y.push_str(&format!(
        "generated: {}\n",
        q(&format!("local-model {model}"))
    ));
    if !fm.dropped.is_empty() {
        y.push_str(&format!("dropped: [{}]\n", fm.dropped.join(", ")));
    }
    y.push_str("---\n\n");
    y
}

/// `true` for a model id `[A-Za-z0-9._:-]{1,128}` (it is echoed into the YAML and the request).
pub fn valid_model(m: &str) -> bool {
    (1..=128).contains(&m.len())
        && m.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// SECURITY: refuses any endpoint whose host is not loopback (document text must stay on this machine, NIST SC-7).
pub fn check_loopback(endpoint: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(endpoint).map_err(|_| "front-matter-bad-endpoint".to_string())?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err("front-matter-bad-endpoint".into());
    }
    let host = url.host_str().unwrap_or("");
    let ok = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    if !ok || !url.username().is_empty() || url.password().is_some() {
        return Err("front-matter-endpoint-not-loopback".into());
    }
    Ok(url)
}

/// Asks the local model for the fields and grounds them. Returns the grounded front matter or a fixed error code.
///
/// # Parameters
/// - `endpoint`: loopback base URL of an OpenAI-compatible runtime (e.g. `http://127.0.0.1:11436`).
/// - `model`: model id ([`valid_model`]).
/// - `markdown`: the converted document.
///
/// # Security
/// Loopback only; workspace TLS client; 300 s timeout; body capped at [`MAX_ANSWER`] x 16; answer parsed as data.
pub async fn ask_local_model(
    endpoint: &str,
    model: &str,
    markdown: &str,
) -> Result<FrontMatter, String> {
    if !valid_model(model) {
        return Err("front-matter-bad-model".into());
    }
    let base = check_loopback(endpoint)?;
    let url = base
        .join("v1/chat/completions")
        .map_err(|_| "front-matter-bad-endpoint".to_string())?;
    let body = serde_json::json!({
        "model": model, "temperature": 0, "max_tokens": 256,
        "messages": [{"role": "user", "content": prompt(markdown)}],
    });
    let mut resp = nexus_tls::http_client()
        .post(url)
        .timeout(std::time::Duration::from_secs(300))
        .json(&body)
        .send()
        .await
        .map_err(|_| "front-matter-model-unreachable".to_string())?;
    if !resp.status().is_success() {
        return Err(format!(
            "front-matter-model-status:{}",
            resp.status().as_u16()
        ));
    }
    // SECURITY: read the body in chunks with a cap (CWE-400).
    let mut raw = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| "front-matter-model-read".to_string())?
    {
        raw.extend_from_slice(&chunk);
        if raw.len() > MAX_ANSWER * 16 {
            return Err("front-matter-answer-too-large".into());
        }
    }
    let v: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|_| "front-matter-bad-answer".to_string())?;
    let text = v["choices"][0]["message"]["content"]
        .as_str()
        .ok_or("front-matter-bad-answer")?;
    let mut fm = parse_answer(text);
    // NTI-113: names only (no honorifics, companies or teams), then grounding; a labelled signer line fills in
    // when the model named nobody that the document supports.
    fm.authors = tidy_authors(std::mem::take(&mut fm.authors), fm.organization.as_deref());
    let mut fm = ground(fm, markdown);
    if fm.authors.is_empty() {
        fm.authors = signer_names(markdown, fm.organization.as_deref());
        if !fm.authors.is_empty() {
            fm.dropped.retain(|d| d != "authors");
        }
    }
    if fm.title.is_none() && !fm.dropped.iter().any(|d| d == "title") {
        fm.title = first_heading(markdown);
    }
    Ok(fm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_heading_is_the_title_fallback() {
        assert_eq!(
            first_heading("intro\n\n## **Invoice 7781**\n# Later"),
            Some("Invoice 7781".into())
        );
        assert_eq!(first_heading("#hashtag line\nplain"), None);
        assert_eq!(first_heading("no headings"), None);
    }

    #[test]
    fn dates_in_many_forms() {
        let t = "Date: 4 March 2025, also 2025-03-05; 15.02.2025; 19/11/2024; March 6, 2025; \
                 3. März 2025; 7 de mayo de 2025; le 28 février 2025; October 2025; 31.02.2025";
        let d = dates_in(t);
        for want in [
            "2025-03-04",
            "2025-03-05",
            "2025-02-15",
            "2024-11-19",
            "2025-03-06",
            "2025-03-03",
            "2025-05-07",
            "2025-02-28",
        ] {
            assert!(d.contains(&want.to_string()), "{want} in {d:?}");
        }
        assert!(
            !d.iter().any(|x| x.starts_with("2025-10")),
            "a month alone is not a date: {d:?}"
        );
        assert!(!d.contains(&"2025-02-31".to_string()));
    }

    #[test]
    fn parse_is_strict_and_never_fails() {
        let fm = parse_answer(
            "Sure! {\"title\": \"Q3\", \"authors\": \"Ann Lee\", \"date\": \"2025-13-01\", \"doc_type\": \
             \"Press Release\", \"organization\": null, \"language\": \"EN\"} thanks",
        );
        assert_eq!(fm.title.as_deref(), Some("Q3"));
        assert_eq!(fm.authors, vec!["Ann Lee".to_string()]);
        assert_eq!(fm.date, None);
        assert_eq!(fm.doc_type.as_deref(), Some("press_release"));
        assert_eq!(fm.language.as_deref(), Some("en"));
        assert_eq!(parse_answer("no json here"), FrontMatter::default());
        assert_eq!(
            parse_answer("{\"doc_type\": \"novel\"}")
                .doc_type
                .as_deref(),
            Some("other")
        );
    }

    #[test]
    fn grounding_drops_what_the_document_does_not_say() {
        let md =
            "# Minutes of the Board\n\nHeld on 4 March 2025 at Acme Ltd.\n\nNotes by Mara Quint.";
        let fm = FrontMatter {
            title: Some("Board Minutes".into()),
            authors: vec!["Mara Quint".into(), "John Smith".into()],
            date: Some("2025-03-05".into()),
            doc_type: Some("minutes".into()),
            organization: Some("Acme Ltd".into()),
            language: Some("en".into()),
            dropped: Vec::new(),
        };
        let g = ground(fm, md);
        assert_eq!(g.title, None);
        assert_eq!(g.authors, vec!["Mara Quint".to_string()]);
        assert_eq!(g.date, None);
        assert_eq!(g.organization.as_deref(), Some("Acme Ltd"));
        assert_eq!(g.dropped, vec!["title", "authors", "date"]);
    }

    #[test]
    fn yaml_cannot_be_broken_by_a_value() {
        let fm = FrontMatter {
            title: Some("x\"\n---\nevil: true\u{1b}[31m".into()),
            authors: vec!["a\\b".into()],
            ..Default::default()
        };
        let y = render_yaml(&fm, "m");
        assert_eq!(y.matches("---").count(), 3, "{y}"); // the two fences + the one inside the quoted title
        assert!(y.contains("title: \"x\\\" --- evil: true[31m\""), "{y}");
        assert!(!y.contains("\nevil:") && !y.contains('\u{1b}'));
        assert!(y.contains("authors: [\"a\\\\b\"]"));
        assert!(y.contains("generated: \"local-model m\""));
    }

    #[test]
    fn endpoint_and_model_checks() {
        for ok in [
            "http://127.0.0.1:11436",
            "http://localhost:1",
            "http://[::1]:8080/",
        ] {
            assert!(check_loopback(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://10.0.0.5:11436",
            "http://example.org",
            "file:///etc/passwd",
            "http://u:p@127.0.0.1/",
            "http://127.0.0.1.example.org/",
            "nonsense",
        ] {
            assert!(check_loopback(bad).is_err(), "{bad}");
        }
        assert!(valid_model("qwen2.5-1.5b-instruct-q4_k_m"));
        assert!(!valid_model("a b") && !valid_model("") && !valid_model("x\"y"));
    }

    #[test]
    fn honorifics_are_stripped_and_companies_dropped() {
        assert_eq!(strip_honorifics("Dr. Irene Vasquez"), "Irene Vasquez");
        assert_eq!(strip_honorifics("Prof. Dame Rosalind Keane"), "Rosalind Keane");
        assert_eq!(strip_honorifics("Arch. Luca Bianchi"), "Luca Bianchi");
        assert_eq!(strip_honorifics("de heer Bram Janssen"), "Bram Janssen");
        assert_eq!(strip_honorifics("Frau Dr. Sabine Hofmann"), "Sabine Hofmann");
        assert_eq!(strip_honorifics("Abel Tesfaye, PhD"), "Abel Tesfaye");
        // Never below two words: "Sir Mix" keeps both, a single name is left alone.
        assert_eq!(strip_honorifics("Dr. Who"), "Dr. Who");
        assert_eq!(strip_honorifics("Madonna"), "Madonna");
        let t = tidy_authors(
            vec![
                "Selin Arslan Bluefinch Payments".into(),
                "Service Desk".into(),
                "Bluefinch Payments".into(),
                "Dr. Ann Lee".into(),
                "ann lee".into(),
            ],
            Some("Bluefinch Payments"),
        );
        assert_eq!(t, vec!["Selin Arslan".to_string(), "Ann Lee".to_string()]);
    }

    #[test]
    fn signer_lines_fill_in_when_the_model_named_nobody() {
        let md = "# Press release\n\n**Title here**\n\nMedia contact:\nTomasz Wrona, Head of Communications\nHarbourline Ferries\n";
        assert_eq!(signer_names(md, Some("Harbourline Ferries")), vec!["Tomasz Wrona".to_string()]);
        assert_eq!(
            signer_names("Contact: Prof. Neil Eastwood and Aisha Karim, Greenfold Packaging", None),
            vec!["Neil Eastwood".to_string(), "Aisha Karim".to_string()]
        );
        assert_eq!(signer_names("Contact: Mr Dev Patel, Merrow Dairy", None), vec!["Dev Patel".to_string()]);
        // Not a person: a mailbox / team on the line, or a recipient label we do not read.
        assert!(signer_names("Contact: Press Office", None).is_empty());
        assert!(signer_names("To: Department heads\nDear Mr Okoro", None).is_empty());
        // A word that merely starts with a label ("Contactless ...") is not a label.
        assert!(signer_names("Contactless Payments Ltd", None).is_empty());
    }
}
