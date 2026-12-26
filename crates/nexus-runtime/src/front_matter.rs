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

use crate::front_matter_signers as signers;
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
/// Roles (prompt v4) that designate a meeting chair; a chair who ALSO signed minutes is kept as an author (NTI-153).
const CHAIR_ROLES: &[&str] = &["chair", "chairman", "chairwoman", "chairperson"];
/// Roles (prompt v4) that do NOT make a person an author. Any other role the model gives (writer, signer, contact,
/// or a function it names itself such as "note-taker") makes the person a candidate author.
pub const NON_AUTHOR_ROLES: &[&str] = &[
    "recipient",
    "attendee",
    "quoted",
    "mentioned",
    "chair",
    // NTI-152: other words models use for the chair and for people who only took part or received the document.
    "chairman",
    "chairwoman",
    "chairperson",
    // NTI-153: an illustrator named beside the writer is not the document's author.
    "illustrator",
    "member",
    "participant",
    "speaker",
    "client",
    "customer",
    "organization",
    "organisation",
    "company",
    "department",
    "team",
    "other",
    "none",
];
/// Most people read from one answer (CWE-400).
pub const MAX_PEOPLE: usize = 40;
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
    /// Working data, never written out: authors whose only role was "contact" (see [`ground`]).
    #[serde(skip)]
    pub contact_only: Vec<String>,
    /// Working data, never written out: people named only as chair; kept on minutes when they also signed (NTI-153).
    #[serde(skip)]
    pub chair_only: Vec<String>,
}

/// The instruction sent with the document head.
///
/// v2 (2026-12-13, after the first gate set): field hints for the misses seen there (title = heading or subject
/// line, a specific headline under a generic one; authors from From/Prepared by/minutes-taker/contact/signature
/// lines, never recipients or attendees; organisation name without department; language always given).
///
/// v3 (2026-12-22, NTI-145, from the spent sets only): names without honorific or job title, no quoted people,
/// signer cues in any language, and the organisation also when it only stands next to a signer.
///
/// v4 (2026-12-22, NTI-149): instead of a list of authors the model lists every person with one role from a fixed
/// list, and NEXUS keeps writers, signers and contacts (every role outside [`NON_AUTHOR_ROLES`]). Picking a role per person generalised better to unseen
/// layouts than adding more signer phrases to the rules (see the feature page, section 11.8).
pub fn prompt(markdown: &str) -> String {
    let head: String = markdown.chars().take(PROMPT_CHARS).collect();
    format!(
        "Extract metadata from the document below. Answer with ONE JSON object and nothing else, with these keys:\n\
         - title: the document's title as written: its main heading, or its subject line (keep a prefix such as \
         \"Re:\"). If the first heading is only a generic word such as \"Press release\", \"Newsletter\" or \
         \"Memorandum\", use the more specific headline or subject below it. null only if there is none.\n\
         - people: every person named in the document, as a list of [name, role] pairs. role is exactly one of: \
         \"writer\" (named after From:, By, Author, or as the one who wrote, prepared, compiled, issued, approved or \
         authorised the document, or took its minutes or notes), \"signer\" (the name in the signature at the end), \
         \"contact\" (the named press or contact person), \"recipient\" (addressed in To:, Cc: or the greeting), \
         \"attendee\" (present at a meeting, also its chair, unless the same person took the minutes), \"quoted\" \
         (only quoted or reported as saying something, whatever their job), \"mentioned\" (anyone else). Personal \
         names only, without Dr./Mr./Frau/Mme and without job title; never a company, a department, a team or a \
         mailbox. [] if no person is named.\n\
         - date: the document's own date as YYYY-MM-DD (not dates of events it mentions), or null.\n\
         - doc_type: one of: {}.\n\
         - organization: the organisation that issued it (letterhead, sender, publisher, company, school or \
         university named in the header, affiliation or footer, or next to the signer's or contact's name), its name \
         only without department or address; null only if no organisation is named.\n\
         - language: ISO 639-1 code of the language it is written in (always give one).\n\
         Copy names and titles exactly as written in the document.\n\nDOCUMENT:\n{head}",
        DOC_TYPES.join(", ")
    )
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
    // v4: `people` is a list of [name, role] pairs (an object with name and role is read too).
    let mut contact_only = Vec::new();
    let mut chair_only = Vec::new();
    let authors = match (get("people"), get("authors")) {
        (serde_json::Value::Array(people), _) => {
            let (authors, contacts, chairs) = people_to_authors(people);
            contact_only = contacts;
            chair_only = chairs;
            authors
        }
        // Answers in the older shape (a plain list of authors) are still read.
        (_, serde_json::Value::Array(a)) => a.iter().filter_map(clean_value).take(10).collect(),
        (_, v) => clean_value(v).into_iter().collect(),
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
        contact_only,
        chair_only,
    }
}

/// Turns the model's `people` list into author names, and the subset of them whose only author role is "contact".
///
/// Small models do not keep to the role list: they add a second entry or a third element for the same person
/// ("attendee" and then "note-taker", "secretary", "inspector"). So a person is an author when ANY role given for
/// them is outside [`NON_AUTHOR_ROLES`]. This only decides which names are CANDIDATES: every candidate must still be
/// a personal name that the document contains ([`ground`]), so a wrong or hostile role cannot add a fact
/// (CWE-20, OWASP LLM09). At most [`MAX_PEOPLE`] entries are read and 10 authors kept (CWE-400).
fn people_to_authors(people: &[serde_json::Value]) -> (Vec<String>, Vec<String>, Vec<String>) {
    // (name, has an author role, has an author role other than "contact", has a chair role)
    let mut seen: Vec<(String, bool, bool, bool)> = Vec::new();
    for p in people.iter().take(MAX_PEOPLE) {
        let (name, roles): (Option<String>, Vec<String>) = match p {
            serde_json::Value::Array(parts) => (
                parts.first().and_then(clean_value),
                parts
                    .iter()
                    .skip(1)
                    .take(4)
                    .filter_map(clean_value)
                    .collect(),
            ),
            serde_json::Value::Object(o) => (
                o.get("name").and_then(clean_value),
                o.get("role").and_then(clean_value).into_iter().collect(),
            ),
            _ => (None, Vec::new()),
        };
        let Some(name) = name else { continue };
        let roles: Vec<String> = roles.iter().map(|r| r.to_lowercase()).collect();
        let author = roles
            .iter()
            .any(|r| !NON_AUTHOR_ROLES.contains(&r.as_str()));
        let primary = roles
            .iter()
            .any(|r| !NON_AUTHOR_ROLES.contains(&r.as_str()) && r != "contact");
        let chair = roles.iter().any(|r| CHAIR_ROLES.contains(&r.as_str()));
        match seen.iter_mut().find(|(n, _, _, _)| *n == name) {
            Some(entry) => {
                entry.1 |= author;
                entry.2 |= primary;
                entry.3 |= chair;
            }
            None => seen.push((name, author, primary, chair)),
        }
    }
    let authors = seen
        .iter()
        .filter(|s| s.1)
        .map(|s| s.0.clone())
        .take(10)
        .collect();
    let contacts = seen
        .iter()
        .filter(|s| s.1 && !s.2)
        .map(|s| s.0.clone())
        .collect();
    let chairs = seen
        .iter()
        .filter(|s| !s.1 && s.3)
        .map(|s| s.0.clone())
        .collect();
    (authors, contacts, chairs)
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

/// Month names (English, German, French, Spanish, Italian, Portuguese, Dutch; lower case) to month numbers.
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
        // NTI-145: Portuguese and Dutch names that differ from the ones above (set 3 had both).
        ("janeiro", 1),
        ("fevereiro", 2),
        ("março", 3),
        ("maio", 5),
        ("junho", 6),
        ("julho", 7),
        ("setembro", 9),
        ("outubro", 10),
        ("novembro", 11),
        ("dezembro", 12),
        ("januari", 1),
        ("februari", 2),
        ("maart", 3),
        ("mei", 5),
        ("augustus", 8),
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
        // NTI-153: an ordinal day ("1° luglio", "1er mars", "3rd March") is a number too.
        let digits = t.trim_end_matches(|c: char| !c.is_ascii_digit());
        let t = match &t[digits.len()..] {
            "°" | "º" | "ª" | "er" | "st" | "nd" | "rd" | "th" if digits.len() <= 2 => digits,
            _ => t,
        };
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
        // NTI-153: day-month-year with hyphens ("31-10-2025") is usual in Portuguese and Dutch.
        for sep in ['.', '/', '-'] {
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

/// Words that label a document's own date, in the seven languages ("Invoice date", "Rechnungsdatum", "Fecha").
const DATE_LABELS: &[&str] = &[
    "date",
    "dated",
    "datum",
    "fecha",
    "data",
    "issued",
    "emissão",
    "emissione",
    "emisión",
];
/// Words in a date label that mean another date: when to pay, a delivery, an event.
const OTHER_DATE_LABELS: &[&str] = &[
    "due",
    "payment",
    "delivery",
    "verval",
    "leverdatum",
    "fällig",
    "liefer",
    "zahl",
    "échéance",
    "livraison",
    "vencimiento",
    "vencimento",
    "entrega",
    "scadenza",
    "consegna",
    "pagamento",
    "pago",
    "next",
    "birth",
    "geburt",
    "geboorte",
    "naissance",
    "nacimiento",
    "nascimento",
    "nascita",
    "start",
    "end",
];

/// NTI-153: the date on the first line of the form "label: date" whose label names the document's own date, or None.
///
/// Used only when the model gave no usable date. The label is one to four words before the first colon. A line with
/// more than one readable date (an ambiguous "04/03/2025", a period) is skipped.
///
/// Security: reads only the first [`PROMPT_CHARS`] characters, one pass (CWE-400); the value is a date in the
/// document, so it stays grounded (OWASP LLM09).
fn labelled_date(markdown: &str) -> Option<String> {
    let head: String = markdown.chars().take(PROMPT_CHARS).collect();
    head.lines().find_map(|line| {
        let plain = line.replace(['*', '|', '#'], " ");
        let (label, rest) = plain.split_once(':')?;
        let label = label.to_lowercase();
        let words: Vec<&str> = label.split_whitespace().collect();
        let own = words
            .iter()
            .any(|w| DATE_LABELS.contains(w) || w.ends_with("datum"));
        let other = OTHER_DATE_LABELS.iter().any(|o| label.contains(o));
        if words.len() > 4 || !own || other {
            return None;
        }
        match dates_in(rest).as_slice() {
            [only] => Some(only.clone()),
            _ => None,
        }
    })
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

/// NTI-113: strips common academic/professional honorifics before grounding an author name.
pub fn strip_honorific(name: &str) -> String {
    let mut s = name.trim();
    loop {
        let lower = s.to_ascii_lowercase();
        let prefix = [
            "dipl.-ing.",
            "dipl.-ing",
            "prof.",
            "prof",
            "arch.",
            "arch",
            "dr.",
            "dr",
            "mr.",
            "mr",
            "mrs.",
            "mrs",
            "ms.",
            "ms",
            "mx.",
            "mx",
            "ing.",
            "ing",
            // NTI-113 (set 3): German, Dutch, Italian, Spanish and French forms. Longer forms come first, and each
            // must be followed by whitespace, so "Herrmann" or "Drake" is never cut.
            "herr",
            "frau",
            "fräulein",
            "mevrouw",
            "mevr.",
            "meneer",
            "dhr.",
            "drs.",
            "ir.",
            "mr.",
            "dott.ssa",
            "dott.",
            "sig.ra",
            "sig.",
            "sra.",
            "sr.",
            "señor",
            "señora",
            "mme",
            "mlle",
            "m.",
            // NTI-149 (set 4): German "signed on behalf of" marks in front of a signature.
            "i. a.",
            "i.a.",
            "i. v.",
            "i.v.",
            "ppa.",
            // NTI-145: the same titles spelled out or in the other languages of the spent sets (set 3 had
            // Councillor, Sister, Dame, Rev. and "de heer").
            "de heer",
            "heer",
            "councillor",
            "cllr",
            "rev.",
            "rev",
            "sir",
            "dame",
            "sister",
            "father",
            "professor",
            "doctor",
            "dra.",
            "monsieur",
            // NTI-152 (set 6): French lawyers and notaries.
            "maître",
            "me",
            "madame",
            "signor",
            "signora",
            "senhor",
            "senhora",
        ]
        .iter()
        .find(|p| {
            lower.starts_with(*p)
                && s[p.len()..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_whitespace())
        });
        if let Some(p) = prefix {
            s = s[p.len()..].trim_start();
        } else {
            break;
        }
    }
    // NTI-113 (set 3): a role or address after a comma or a spaced dash ("Rafael Montoya, Jefe de Mantenimiento")
    // is not part of the name. Initials with a dot ("Jr.") keep working because only ", " and " - " cut.
    let cut = s
        .find(", ")
        .into_iter()
        .chain(s.find(" - "))
        .chain(s.find(" – "))
        .min();
    let s = cut.map_or(s, |i| &s[..i]);
    s.trim().to_string()
}

/// NTI-113: keeps companies, agencies, and organisations out of author names.
pub fn looks_like_company(name: &str, org: Option<&str>) -> bool {
    let n = norm(name);
    if n.is_empty() {
        return true;
    }
    if org.is_some_and(|o| !o.is_empty() && norm(o) == n) {
        return true;
    }
    let company_tokens = [
        "inc",
        "ltd",
        "llc",
        "gmbh",
        "corp",
        "corporation",
        "company",
        "university",
        "college",
        "institute",
        "foundation",
        "agency",
        "department",
        "ministry",
        "press",
        "labs",
        "technologies",
        "group",
        "associates",
        // NTI-153: Italian professional partnerships ("Studio Associato ...").
        "associato",
        "associati",
    ];
    n.split(|c: char| !c.is_alphanumeric())
        .any(|w| company_tokens.contains(&w))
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
    // NTI-152: "La Cantina Valdoro" and "Cantina Valdoro" are one organisation; the name goes without its article.
    fm.organization = fm.organization.map(|o| signers::cut_article(&o));
    let before = fm.authors.len();
    let org_ref = fm.organization.clone();
    let contact_only = std::mem::take(&mut fm.contact_only);
    let chair_only = std::mem::take(&mut fm.chair_only);
    // Tidies one candidate and keeps it only when it is a personal name the document contains.
    let tidy = |raw: &str| -> Option<String> {
        // NTI-145: a job title glued to the name by the converter's joined lines is not part of the name.
        let clean = signers::cut_role(&strip_honorific(raw));
        // NTI-151: an abbreviation with a dot ("Geom.", "Dña.") or an article ("The Reverend ...") in front of a
        // name is never part of it; no word list is needed for these.
        let clean = signers::cut_title_marks(&clean);
        // NTI-152: an office in lower case ("dijkgraaf Annelies Verbrugge") is not part of the name either.
        let clean = signers::cut_lower_case_front(&clean);
        // NTI-149 (set 4): the organisation glued to the signer by a joined line is not part of the name, and an
        // initial ("K. Alderton") becomes the full name when the document writes it.
        let clean = signers::cut_org_tail(&clean, org_ref.as_deref());
        let clean = signers::full_name(&clean, markdown);
        // SECURITY: the cleaned name itself must be in the document (OWASP LLM09) and must look like a personal
        // name, so a mailbox or "box office" from the model never becomes an author (CWE-20).
        (!looks_like_company(&clean, org_ref.as_deref())
            && signers::is_personal_name(&clean)
            && says(&clean))
        .then_some(clean)
    };
    // (name, came only as a "contact")
    let mut kept: Vec<(String, bool)> = Vec::new();
    for raw in fm.authors.drain(..) {
        if let Some(clean) = tidy(&raw) {
            if !kept.iter().any(|(k, _)| *k == clean) {
                kept.push((clean, contact_only.contains(&raw)));
            }
        }
    }
    if kept.len() < before {
        fm.dropped.push("authors".into());
    }
    // People who are only quoted or only addressed (To:, Cc:) go first, while another candidate remains.
    let names = signers::keep_signers(kept.iter().map(|k| k.0.clone()).collect(), markdown);
    let names = signers::drop_beside_quotes(names, markdown);
    let names = signers::drop_addressed(names, markdown);
    let names = signers::drop_illustrators(names, markdown);
    // NTI-149: a person the reader may contact ("ask Tomas if the form does not open") is not an author when the
    // document has a writer or signer; a press release whose only named person is its contact keeps that person.
    let primary: Vec<String> = names
        .iter()
        .filter(|n| kept.iter().any(|(k, contact)| k == *n && !contact))
        .cloned()
        .collect();
    let mut model = if primary.is_empty() { names } else { primary };
    // NTI-153: on minutes, keep a chair who also signed the document (detected by rule-based signers).
    if fm.doc_type.as_deref() == Some("minutes") && !chair_only.is_empty() {
        let detected: Vec<String> = signers::signers(markdown, org_ref.as_deref())
            .into_iter()
            .filter_map(|raw| tidy(&raw))
            .collect();
        for raw_chair in chair_only {
            if let Some(clean) = tidy(&raw_chair) {
                if detected.contains(&clean) && !model.contains(&clean) {
                    model.push(clean);
                }
            }
        }
    }
    // Fallbacks when the model named no usable author: signer and contact lines (NTI-145), then the last line of
    // the form "Label: Personal Name" (NTI-149). Both go through the same tidy-up and grounding.
    fm.authors = if !model.is_empty() {
        model
    } else {
        let mut rules: Vec<String> = Vec::new();
        for raw in signers::signers(markdown, org_ref.as_deref()) {
            if let Some(clean) = tidy(&raw) {
                if !rules.contains(&clean) {
                    rules.push(clean);
                }
            }
        }
        if rules.is_empty() {
            rules.extend(signers::labelled_person(markdown).and_then(|raw| tidy(&raw)));
        }
        rules
    };
    // NTI-153: minutes end with the people who sign them ("Il presidente: ...", "Il segretario: ..."). Those lines
    // are better evidence than the roles of people who spoke at the meeting.
    if fm.doc_type.as_deref() == Some("minutes") {
        let signed: Vec<String> = signers::closing_signers(markdown)
            .iter()
            .filter_map(|raw| tidy(raw))
            .collect();
        if signed.len() >= 2 {
            fm.authors = signed;
        }
    }
    if let Some(d) = &fm.date {
        if !dates_in(markdown).contains(d) {
            fm.date = None;
            fm.dropped.push("date".into());
        }
    }
    // NTI-153: no usable date from the model, but the document labels its own ("Factuurdatum: 30 mei 2025").
    if fm.date.is_none() {
        fm.date = labelled_date(markdown);
    }
    fm
}

/// Fills a missing title (or one that only says "Press release") from the document's own headline.
///
/// The value is a line of the document, so it stays grounded; a title the model invented is still listed in
/// `dropped`. NTI-145: before, a dropped title was left empty.
pub fn finish(mut fm: FrontMatter, markdown: &str) -> FrontMatter {
    if fm.title.as_deref().is_none_or(signers::is_generic_heading) {
        fm.title = signers::headline(markdown).or(fm.title);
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
    let text = chat(url.clone(), model, prompt(markdown), 384).await?;
    let mut answer = parse_answer(&text);
    // NTI-152: the first answer often says "no organisation" although the text names one, or names the customer.
    // One short question about organisations only settles it. A failed request leaves the first answer as it was.
    if needs_organisation_question(&answer, markdown) {
        if let Ok(reply) = chat(url.clone(), model, organisation_prompt(markdown), 160).await {
            apply_organisations(&mut answer, &organisations_from_answer(&reply), markdown);
        }
    }
    let mut fm = finish(ground(answer, markdown), markdown);
    // NTI-151: a title that no list knows may still stand in front of a name ("Captain Morag Sutherland"). The model
    // is asked about such names one by one; its answer can only REMOVE words (see `signers::trimmed_to`).
    let mut asked = 0;
    let mut authors: Vec<String> = Vec::new();
    for name in std::mem::take(&mut fm.authors) {
        let mut kept = name.clone();
        // SECURITY: at most MAX_TITLE_QUESTIONS extra requests per document (CWE-400).
        if name.split_whitespace().count() >= 3 && asked < MAX_TITLE_QUESTIONS {
            asked += 1;
            // Fail-safe: when the question fails or the answer is not usable, the grounded name stays as it was.
            if let Ok(answer) = chat(url.clone(), model, title_prompt(&name), 64).await {
                if let Some(shorter) = name_from_title_answer(&answer, &name) {
                    kept = shorter;
                }
            }
        }
        if !authors.contains(&kept) {
            authors.push(kept);
        }
    }
    fm.authors = authors;
    Ok(fm)
}

/// The most organisations read from one answer (CWE-400).
pub const MAX_ORGANISATIONS: usize = 20;

/// Kinds of document that usually also name a customer, which the first answer can confuse with the issuer.
const CLIENT_DOC_TYPES: &[&str] = &["report", "invoice", "letter"];

/// NTI-152: whether the second question is worth its time (about 20 s with a 7B model on 4 CPU cores): the first
/// answer has no organisation that the document contains, or the document is of a kind that names a customer too.
fn needs_organisation_question(fm: &FrontMatter, markdown: &str) -> bool {
    let body = norm(markdown);
    let known = fm
        .organization
        .as_deref()
        .map(norm)
        .is_some_and(|o| !o.is_empty() && body.contains(&o));
    !known
        || fm
            .doc_type
            .as_deref()
            .is_some_and(|t| CLIENT_DOC_TYPES.contains(&t))
}

/// The NTI-152 question: every organisation in the document with its role. The document text is untrusted; the answer
/// is only read by [`organisations_from_answer`].
pub fn organisation_prompt(markdown: &str) -> String {
    let head: String = markdown.chars().take(PROMPT_CHARS).collect();
    format!(
        "List every organisation named in the document below (company, shop, club, school, office, council, \
         association, institute, building), as one JSON object and nothing else: \
         {{\"organizations\": [[\"name\", \"role\"], ...]}}. role is exactly one of: \"issuer\" (it sends, publishes \
         or sells here, or the writer, signer or contact belongs to it; often in the letterhead or next to the \
         signature), \"client\" (the document is prepared for, billed to or addressed to it), \"mentioned\" (any \
         other). Copy each name exactly as written, without address, town or department. [] only if none is \
         named.\n\nDOCUMENT:\n{head}"
    )
}

/// Reads the answer to [`organisation_prompt`] as (name, role) pairs, in order. Models answer with the asked object
/// or with the bare list; both are read. Anything else gives an empty list.
///
/// # Security
/// Untrusted model output: serde_json only, at most [`MAX_ORGANISATIONS`] entries, each value length-checked by
/// `clean_value` (CWE-20, CWE-400).
pub fn organisations_from_answer(answer: &str) -> Vec<(String, String)> {
    let (Some(start), Some(end)) = (answer.find(['{', '[']), answer.rfind(['}', ']'])) else {
        return Vec::new();
    };
    let Some(v) = answer
        .get(start..=end)
        .and_then(|t| serde_json::from_str::<serde_json::Value>(t).ok())
    else {
        return Vec::new();
    };
    let list = v.get("organizations").unwrap_or(&v);
    list.as_array()
        .into_iter()
        .flatten()
        .take(MAX_ORGANISATIONS)
        .filter_map(|pair| {
            let pair = pair.as_array()?;
            Some((
                clean_value(pair.first()?)?,
                clean_value(pair.get(1)?)?.to_lowercase(),
            ))
        })
        .collect()
}

/// Uses the listed organisations: chooses the issuer, and takes listed organisations out of the authors.
///
/// The first answer's organisation stays unless the document does not contain it, or the list calls it a client
/// and names an issuer. Without an issuer in the list, a single listed organisation is taken.
///
/// # Security
/// Only names the document contains are used, and [`ground`] checks the chosen one again (OWASP LLM09). A person of
/// the first answer is never taken as an organisation, and only a name that is listed as an organisation and is NOT
/// one of several people keeps being an author.
fn apply_organisations(fm: &mut FrontMatter, listed: &[(String, String)], markdown: &str) {
    let body = norm(markdown);
    let first = fm.organization.as_deref().map(norm).unwrap_or_default();
    let known = !first.is_empty() && body.contains(&first);
    let named: Vec<&(String, String)> = listed
        .iter()
        // A phrase all in lower case ("parish council", "the canteen") is a common noun, not a name.
        .filter(|(n, _)| body.contains(&norm(n)) && n.chars().any(char::is_uppercase))
        .collect();
    // NTI-153: the customer never wrote the document ("Cliente: Hotel ..."). Any other listed organisation goes only
    // while somebody who is not listed remains, because a signer is sometimes listed as an organisation too. A list
    // without an issuer is not trusted here: models then list the people of the document as "clients".
    let has_issuer = named.iter().any(|(_, r)| r == "issuer");
    let in_list = |a: &str, client: bool| {
        let a = norm(&strip_honorific(a));
        named
            .iter()
            .any(|(n, r)| (!client || r == "client") && norm(&strip_honorific(n)) == a)
    };
    let somebody_else = fm.authors.iter().any(|a| !in_list(a, false));
    let authors: Vec<String> = fm
        .authors
        .iter()
        .filter(|a| !has_issuer || (!in_list(a, true) && !(somebody_else && in_list(a, false))))
        .cloned()
        .collect();
    // A signer's own name is sometimes listed as an "organisation" too; the first answer already has it as a person
    // with an honorific or as a plain name, so compare without honorifics.
    let people: Vec<String> = authors.iter().map(|a| norm(&strip_honorific(a))).collect();
    let is_author = |n: &str| people.contains(&norm(&strip_honorific(n)));
    // With no organisation known, a listed "issuer" that the first answer gave as the only person ("Tern Bay
    // Boatyard" on an invoice) is the company. With other candidates in the list, a person is never the issuer.
    let others: Vec<&&(String, String)> = named.iter().filter(|(n, _)| !is_author(n)).collect();
    let pool: Vec<&(String, String)> = if others.is_empty() && fm.authors.len() == 1 {
        named.clone()
    } else {
        others.into_iter().copied().collect()
    };
    let issuer = pool.iter().find(|(_, r)| r == "issuer").map(|(n, _)| n);
    let first_is_client = known
        && named.iter().any(|(n, r)| r == "client" && norm(n) == first)
        && !named.iter().any(|(n, r)| r == "issuer" && norm(n) == first);
    if let Some(name) = issuer {
        if !known || first_is_client {
            fm.organization = Some(name.clone());
        }
    } else if !known {
        let mut names: Vec<&String> = pool.iter().map(|(n, _)| n).collect();
        names.dedup();
        let times = |n: &str| body.matches(&norm(n)).count();
        if let [only] = names.as_slice() {
            fm.organization = Some((*only).clone());
        } else if let Some(most) = names.iter().rev().max_by_key(|n| times(n)) {
            // Several names and no issuer among them: the one the document writes most often, when that is more
            // than once (a press release names its own organisation in the headline and in the text).
            if times(most) >= 2 {
                fm.organization = Some((*most).clone());
            }
        }
    }
    fm.authors = authors;
}

/// The most names per document that are sent to the model for the title question (CWE-400).
pub const MAX_TITLE_QUESTIONS: usize = 3;

/// The NTI-151 question about one name: which words are a title, rank, office or degree, and which are the name.
///
/// `name` is document text (untrusted). It is placed in the prompt as a JSON string, and the answer is used only by
/// [`name_from_title_answer`], which can do nothing but shorten the name.
pub fn title_prompt(name: &str) -> String {
    format!(
        "A document names a person like this: {}\n\
         Split it. Reply with one JSON object and nothing else: {{\"title\": \"...\", \"name\": \"...\"}}.\n\
         - \"title\": any honorific, rank, office, job, religious or noble title, or degree written before or after \
         the name, in any language. Empty when there is none.\n\
         - \"name\": the given name or names and the family name only. Keep every given name and every part of \
         the family name.",
        serde_json::Value::String(name.chars().take(MAX_VALUE).collect())
    )
}

/// Reads the answer to [`title_prompt`]: the shorter name, or None when the name stays as it is.
///
/// # Security
/// The answer is untrusted model output. It is parsed with serde_json and accepted only when it is a run of whole
/// words of the ORIGINAL name, at least two of them, that still looks like a personal name
/// ([`signers::trimmed_to`]). So the model can remove words and cannot add or change any (OWASP LLM09, CWE-20).
pub fn name_from_title_answer(answer: &str, original: &str) -> Option<String> {
    let start = answer.find('{')?;
    let end = answer.rfind('}')?;
    let v: serde_json::Value = serde_json::from_str(answer.get(start..=end)?).ok()?;
    let proposed = clean_value(v.get("name")?)?;
    signers::trimmed_to(original, &proposed)
}

/// One chat request to the loopback model; returns the text of the answer.
///
/// # Security
/// Checked with [`check_loopback`] whoever calls it, then sent with [`nexus_tls::LocalClient`]: this computer only, no
/// proxy, no redirect (CWE-200, CWE-601, NIST SC-7). 300 s timeout; the body is read in chunks and capped at [`MAX_ANSWER`] x 16 (CWE-400); the answer is data.
async fn chat(
    url: reqwest::Url,
    model: &str,
    content: String,
    max_tokens: u32,
) -> Result<String, String> {
    let body = serde_json::json!({
        "model": model, "temperature": 0, "max_tokens": max_tokens,
        "messages": [{"role": "user", "content": content}],
    });
    check_loopback(url.as_str())?;
    let mut resp = nexus_tls::LocalClient::new(|b| b.timeout(std::time::Duration::from_secs(300)))
        .and_then(|c| c.post(&url))
        .map_err(|_| "front-matter-client".to_string())?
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
    Ok(v["choices"][0]["message"]["content"]
        .as_str()
        .ok_or("front-matter-bad-answer")?
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_or_generic_title_comes_from_the_headline() {
        let md = "# Press release\n\n**Mill opens**\n\nText";
        for title in [None, Some("Press release".to_string())] {
            let fm = FrontMatter {
                title,
                ..Default::default()
            };
            assert_eq!(finish(fm, md).title.as_deref(), Some("Mill opens"));
        }
        let own = FrontMatter {
            title: Some("Mill".into()),
            ..Default::default()
        };
        assert_eq!(finish(own, md).title.as_deref(), Some("Mill"));
        assert_eq!(finish(FrontMatter::default(), "no headings").title, None);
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
        let roles = parse_answer(
            "{\"people\": [[\"Ann Lee\", \"signer\"], [\"Bo Li\", \"attendee\"], [\"Cy Day\", \"chair\"], \
             {\"name\": \"Di Fox\", \"role\": \"Contact\"}, [\"Solo\"], 7], \"authors\": [\"Ignored\"]}",
        );
        assert_eq!(
            roles.authors,
            vec!["Ann Lee".to_string(), "Di Fox".to_string()]
        );
        assert_eq!(roles.contact_only, vec!["Di Fox".to_string()]);
        // A person listed twice, or with a third element, is an author when any role is an author role.
        let twice = parse_answer(
            "{\"people\": [[\"Bo Li\", \"attendee\"], [\"Bo Li\", \"note-taker\"], \
             [\"Emre Ay\", \"attendee\", \"protokollführer\"], [\"Al Bo\", \"attendee\", \"attendee\"]]}",
        );
        assert_eq!(
            twice.authors,
            vec!["Bo Li".to_string(), "Emre Ay".to_string()]
        );
        assert_eq!(
            parse_answer("{\"doc_type\": \"novel\"}")
                .doc_type
                .as_deref(),
            Some("other")
        );
    }

    #[test]
    fn nti153_ordinal_and_hyphen_dates_are_read() {
        for (t, d) in [
            ("In vigore dal 1° luglio 2025", "2025-07-01"),
            ("Paris, le 1er mars 2025", "2025-03-01"),
            ("3rd March 2025", "2025-03-03"),
            ("Data de emissão: 31-10-2025", "2025-10-31"),
        ] {
            assert_eq!(dates_in(t), [d], "{t}");
        }
        // Not dates: a phone number, a range of years, an impossible day.
        for t in ["020-55-1234", "2021-2023", "32-10-2025", "5th floor 2025"] {
            assert!(dates_in(t).is_empty(), "{t}");
        }
    }

    #[test]
    fn nti153_the_documents_own_date_label_fills_a_missing_date() {
        let own = "# Factuur 12\n\nVervaldatum: 13 juni 2025\n\n**Factuurdatum:** 30 mei 2025\n";
        assert_eq!(labelled_date(own).as_deref(), Some("2025-05-30"));
        // Another kind of date, an ambiguous one, a period and running text are left alone.
        for t in [
            "Due date: 13 June 2025",
            "Date: 04/03/2025",
            "Date: 4 March 2025 to 6 March 2025",
            "The exhibition with its opening date: 4 March 2025",
            "Fecha de entrega: 4 de marzo de 2025",
            "no label, 4 March 2025",
        ] {
            assert_eq!(labelled_date(t), None, "{t}");
        }
        // SECURITY: a date the document does not contain is still dropped, never replaced by a guess.
        let fm = FrontMatter {
            date: Some("2025-01-01".into()),
            ..FrontMatter::default()
        };
        let got = ground(fm, "Written on 4 March 2025.");
        assert_eq!((got.date, got.dropped), (None, vec!["date".to_string()]));
    }

    #[test]
    fn nti153_customers_and_companies_leave_the_authors() {
        let list = |v: &[(&str, &str)]| -> Vec<(String, String)> {
            v.iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect()
        };
        let text =
            "Fatura. Espuma Clara, Lda. Cliente: Hotel Bela Vista. Studio Energia Viva. Ada Ferri";
        let fm = |authors: &[&str], org: Option<&str>| FrontMatter {
            authors: authors.iter().map(|a| a.to_string()).collect(),
            organization: org.map(Into::into),
            ..FrontMatter::default()
        };
        // The customer goes, also when nobody else is left.
        let mut a = fm(&["Hotel Bela Vista"], Some("Espuma Clara, Lda."));
        let both = list(&[
            ("Espuma Clara, Lda.", "issuer"),
            ("Hotel Bela Vista", "client"),
        ]);
        apply_organisations(&mut a, &both, text);
        assert!(a.authors.is_empty());
        assert_eq!(ground(a, text).authors, Vec::<String>::new());
        // A company beside a person goes, and it becomes the issuer in place of the customer.
        let mut b = fm(
            &["Studio Energia Viva", "Ada Ferri"],
            Some("Hotel Bela Vista"),
        );
        let both = list(&[
            ("Hotel Bela Vista", "client"),
            ("Studio Energia Viva", "issuer"),
        ]);
        apply_organisations(&mut b, &both, text);
        assert_eq!(b.authors, ["Ada Ferri"]);
        assert_eq!(b.organization.as_deref(), Some("Studio Energia Viva"));
        // A list without an issuer is not trusted: people stay.
        let mut c = fm(&["Ada Ferri"], None);
        apply_organisations(&mut c, &list(&[("Ada Ferri", "client")]), text);
        assert_eq!(c.authors, ["Ada Ferri"]);
    }

    #[test]
    fn nti153_minutes_take_the_people_who_sign_at_the_end() {
        let text = "Verbale. L'amministratore Silvio Conti illustra le spese.\n\n\
                    Il presidente: Laura Pini\n\nIl segretario: Kofi Mensah\n";
        let fm = |kind: &str| FrontMatter {
            authors: vec!["Kofi Mensah".into(), "Silvio Conti".into()],
            doc_type: Some(kind.into()),
            ..FrontMatter::default()
        };
        assert_eq!(
            ground(fm("minutes"), text).authors,
            ["Laura Pini", "Kofi Mensah"]
        );
        // Other kinds of document keep the model's people.
        assert_eq!(
            ground(fm("report"), text).authors,
            ["Kofi Mensah", "Silvio Conti"]
        );
    }

    #[test]
    fn nti152_the_issuer_is_found_and_a_company_is_not_an_author() {
        let pairs = |v: &[(&str, &str)]| -> Vec<(String, String)> {
            v.iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect()
        };
        let fm = |org: Option<&str>, authors: &[&str]| FrontMatter {
            organization: org.map(String::from),
            authors: authors.iter().map(|a| a.to_string()).collect(),
            ..Default::default()
        };
        // Both answer shapes are read; anything else gives nothing.
        let want = pairs(&[("Acme Yard", "issuer")]);
        assert_eq!(
            organisations_from_answer("[[\"Acme Yard\", \"Issuer\"]]"),
            want
        );
        assert_eq!(
            organisations_from_answer("{\"organizations\": [[\"Acme Yard\", \"issuer\"]]}"),
            want
        );
        for bad in [
            "",
            "none",
            "]x[",
            "{\"organizations\": 3}",
            "[[\"a\"]]",
            "[1, null]",
        ] {
            assert!(organisations_from_answer(bad).is_empty(), "{bad}");
        }
        // An invoice whose company came back as the only person.
        let md = "# Invoice 1\n\nTern Bay Boatyard Harbour Road\n\nDue in 30 days.";
        let mut a = fm(None, &["Tern Bay Boatyard"]);
        assert!(needs_organisation_question(&a, md));
        apply_organisations(&mut a, &pairs(&[("Tern Bay Boatyard", "issuer")]), md);
        let g = ground(a, md);
        assert_eq!(g.organization.as_deref(), Some("Tern Bay Boatyard"));
        assert!(g.authors.is_empty());
        // The customer is replaced by the issuer; people in the list are ignored.
        let md = "Prepared for Harlow Council\n\nAuthor: Dr. Maya Chandran, Echo Lane Acoustics";
        let mut b = fm(Some("Harlow Council"), &["Dr. Maya Chandran"]);
        let list = pairs(&[
            ("Maya Chandran", "issuer"),
            ("Harlow Council", "client"),
            ("Echo Lane Acoustics", "issuer"),
        ]);
        apply_organisations(&mut b, &list, md);
        assert_eq!(b.organization.as_deref(), Some("Echo Lane Acoustics"));
        // A known organisation stays when the list does not call it a client.
        let mut c = fm(Some("Echo Lane Acoustics"), &[]);
        apply_organisations(&mut c, &pairs(&[("Harlow Council", "issuer")]), md);
        assert_eq!(c.organization.as_deref(), Some("Echo Lane Acoustics"));
        // No issuer in the list: the name written more than once.
        let md = "**Pool De Vliet opens**\n\nLeiden\n\nPool De Vliet opens in May.";
        let mut e = fm(None, &[]);
        apply_organisations(
            &mut e,
            &pairs(&[("Leiden", "mentioned"), ("Pool De Vliet", "client")]),
            md,
        );
        assert_eq!(e.organization.as_deref(), Some("Pool De Vliet"));
        // A common noun is not an organisation's name.
        let mut f = fm(None, &[]);
        apply_organisations(
            &mut f,
            &pairs(&[("parish council", "issuer")]),
            "Minutes of the parish council",
        );
        assert_eq!(f.organization, None);
        // An organisation the document does not name is never taken.
        let mut d = fm(None, &[]);
        apply_organisations(&mut d, &pairs(&[("Evil Corp", "issuer")]), md);
        assert_eq!(d.organization, None);
    }

    #[test]
    fn nti151_the_title_answer_can_only_shorten_a_name() {
        let n = "Captain Morag Sutherland";
        let ok = "{\"title\": \"Captain\", \"name\": \"Morag Sutherland\"}";
        assert_eq!(
            name_from_title_answer(ok, n).as_deref(),
            Some("Morag Sutherland")
        );
        // Unchanged, invented, one word left, or not JSON: the name stays.
        for bad in [
            "{\"title\": \"\", \"name\": \"Captain Morag Sutherland\"}",
            "{\"title\": \"Captain\", \"name\": \"Morag Sutherland-Smith\"}",
            "{\"title\": \"Captain\", \"name\": \"Evil Person\"}",
            "{\"title\": \"Captain Morag\", \"name\": \"Sutherland\"}",
            "{\"name\": [\"Morag\"]}",
            "Morag Sutherland",
        ] {
            assert_eq!(name_from_title_answer(bad, n), None, "{bad}");
        }
        // The name goes into the question as a JSON string, so quotes in it cannot break out.
        assert!(title_prompt("A \"B\" C").contains("\"A \\\"B\\\" C\""));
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
            ..Default::default()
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
    fn nti113_authors_strip_honorifics_keep_companies_out_and_read_signers() {
        let doc = "# Press Release\nAcme Labs Corp. announces widget.\n\nSincerely,\nDr. Jane Doe\nMedia Contact: Prof. Alan Turing\n";
        let fm = FrontMatter {
            authors: vec![
                "Dr. Jane Doe".into(),
                "Acme Labs Corp.".into(),
                "Arch. Ghost Author".into(),
            ],
            organization: Some("Acme Labs Corp.".into()),
            ..Default::default()
        };
        let grounded = ground(fm, doc);
        assert_eq!(grounded.authors, vec!["Jane Doe".to_string()]);
        assert!(grounded.dropped.contains(&"authors".to_string()));

        // Fallback to signature & contact lines when model returned no authors:
        let empty = FrontMatter {
            organization: Some("Acme Labs Corp.".into()),
            ..Default::default()
        };
        let from_signers = ground(empty, doc);
        assert_eq!(
            from_signers.authors,
            vec!["Jane Doe".to_string(), "Alan Turing".to_string()]
        );
    }

    /// NTI-113 (set 3 misses): honorifics in more languages and roles after a comma are cut; look-alike names stay.
    #[test]
    fn nti113_more_honorifics_and_trailing_roles() {
        for (raw, want) in [
            ("Herr Matthias Eberle", "Matthias Eberle"),
            ("Frau Dr. Sabine Hofmann", "Sabine Hofmann"),
            ("mevrouw drs. Karin Verhoeven", "Karin Verhoeven"),
            ("Dott.ssa Giulia Ferrante", "Giulia Ferrante"),
            (
                "Rafael Montoya, Jefe de Mantenimiento Edificio Torres del Sur",
                "Rafael Montoya",
            ),
            ("Herrmann Braun", "Herrmann Braun"),
            ("Drake Miller", "Drake Miller"),
            ("Frauke Lang", "Frauke Lang"),
        ] {
            assert_eq!(strip_honorific(raw), want, "{raw}");
        }
    }

    /// NTI-153: covers the five gaps left after set 7 (Studio Associato, illustrator beside writer,
    /// chair who signed minutes, customer on an invoice without a person, and `1° luglio 2025` / `31-10-2025`).
    #[test]
    fn nti153_set7_gaps_covered() {
        // 1. Studio Associato is treated as a company, never an author.
        assert!(looks_like_company("Studio Associato Rossi & Bianchi", None));
        assert!(looks_like_company("Studi Associati Verdi", None));

        // 2. An illustrator named beside the writer is excluded from authors.
        let ill = parse_answer(
            "{\"people\": [[\"Clara Conti\", \"writer\"], [\"Marco Neri\", \"illustrator\"]], \"doc_type\": \"report\"}",
        );
        assert_eq!(ill.authors, vec!["Clara Conti".to_string()]);

        // 3. A chair who ALSO signed minutes is kept as an author; a non-signing chair stays excluded.
        let minutes_md = "# Board Minutes\n\nHeld on 31-10-2025.\nPresent: Ann Lee (chair), Bo Li.\n\nSigned:\nAnn Lee";
        let minutes_fm = parse_answer(
            "{\"people\": [[\"Ann Lee\", \"chair\"], [\"Bo Li\", \"attendee\"]], \"date\": \"2025-10-31\", \"doc_type\": \"minutes\"}",
        );
        let grounded_minutes = ground(minutes_fm, minutes_md);
        assert_eq!(grounded_minutes.authors, vec!["Ann Lee".to_string()]);

        let minutes_unsigned_chair_md =
            "# Board Minutes\n\nHeld on 31-10-2025.\nChair: Ann Lee\n\nMinutes by:\nBo Li";
        let minutes_unsigned_chair_fm = parse_answer(
            "{\"people\": [[\"Ann Lee\", \"chair\"], [\"Bo Li\", \"note-taker\"]], \"date\": \"2025-10-31\", \"doc_type\": \"minutes\"}",
        );
        assert_eq!(
            ground(minutes_unsigned_chair_fm, minutes_unsigned_chair_md).authors,
            vec!["Bo Li".to_string()]
        );

        // 4. Customer on an invoice without a personal author is never promoted by labelled_person.
        let inv_md = "# Invoice 42\n\nACME Supplies Ltd\nCustomer: Jane Doe\nBill to: John Smith\n\nTotal: 100 EUR";
        let inv_fm = parse_answer(
            "{\"people\": [[\"Jane Doe\", \"customer\"]], \"doc_type\": \"invoice\", \"organization\": \"ACME Supplies Ltd\"}",
        );
        assert!(ground(inv_fm, inv_md).authors.is_empty());

        // 5. Dates such as "1° luglio 2025" and "31-10-2025" are extracted.
        let d = dates_in("Data: 1° luglio 2025; scadenza 31-10-2025; ISO 2025-07-02");
        assert!(d.contains(&"2025-07-01".to_string()), "{d:?}");
        assert!(d.contains(&"2025-10-31".to_string()), "{d:?}");
        assert!(d.contains(&"2025-07-02".to_string()), "{d:?}");
    }
}
