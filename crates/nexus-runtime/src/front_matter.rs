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
/// Roles (prompt v4) that do NOT make a person an author. Any other role the model gives (writer, signer, contact,
/// or a function it names itself such as "note-taker") makes the person a candidate author.
pub const NON_AUTHOR_ROLES: &[&str] = &[
    "recipient",
    "attendee",
    "quoted",
    "mentioned",
    "chair",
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
    let authors = match (get("people"), get("authors")) {
        (serde_json::Value::Array(people), _) => {
            let (authors, contacts) = people_to_authors(people);
            contact_only = contacts;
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
    }
}

/// Turns the model's `people` list into author names, and the subset of them whose only author role is "contact".
///
/// Small models do not keep to the role list: they add a second entry or a third element for the same person
/// ("attendee" and then "note-taker", "secretary", "inspector"). So a person is an author when ANY role given for
/// them is outside [`NON_AUTHOR_ROLES`]. This only decides which names are CANDIDATES: every candidate must still be
/// a personal name that the document contains ([`ground`]), so a wrong or hostile role cannot add a fact
/// (CWE-20, OWASP LLM09). At most [`MAX_PEOPLE`] entries are read and 10 authors kept (CWE-400).
fn people_to_authors(people: &[serde_json::Value]) -> (Vec<String>, Vec<String>) {
    // (name, has an author role, has an author role other than "contact")
    let mut seen: Vec<(String, bool, bool)> = Vec::new();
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
        match seen.iter_mut().find(|(n, _, _)| *n == name) {
            Some(entry) => {
                entry.1 |= author;
                entry.2 |= primary;
            }
            None => seen.push((name, author, primary)),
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
    (authors, contacts)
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
    let before = fm.authors.len();
    let org_ref = fm.organization.clone();
    let contact_only = std::mem::take(&mut fm.contact_only);
    // Tidies one candidate and keeps it only when it is a personal name the document contains.
    let tidy = |raw: &str| -> Option<String> {
        // NTI-145: a job title glued to the name by the converter's joined lines is not part of the name.
        let clean = signers::cut_role(&strip_honorific(raw));
        // NTI-151: an abbreviation with a dot ("Geom.", "Dña.") or an article ("The Reverend ...") in front of a
        // name is never part of it; no word list is needed for these.
        let clean = signers::cut_title_marks(&clean);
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
    let names = signers::drop_addressed(names, markdown);
    // NTI-149: a person the reader may contact ("ask Tomas if the form does not open") is not an author when the
    // document has a writer or signer; a press release whose only named person is its contact keeps that person.
    let primary: Vec<String> = names
        .iter()
        .filter(|n| kept.iter().any(|(k, contact)| k == *n && !contact))
        .cloned()
        .collect();
    let model = if primary.is_empty() { names } else { primary };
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
    if let Some(d) = &fm.date {
        if !dates_in(markdown).contains(d) {
            fm.date = None;
            fm.dropped.push("date".into());
        }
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
    let mut fm = finish(ground(parse_answer(&text), markdown), markdown);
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

/// The HTTP client for document text: it can reach only the loopback address in `url`.
///
/// # Security
/// A default client follows `HTTP_PROXY`/`ALL_PROXY` and redirects, and both sent the whole document to another
/// address (found 2026-12-22; CWE-200, CWE-441, CWE-601, NIST SC-7). So this client:
/// - checks the address again with [`check_loopback`], whoever calls it;
/// - uses no proxy, whatever the environment or system settings say;
/// - follows no redirect: a 3xx answer is a failed request;
/// - pins the name `localhost` to 127.0.0.1 and ::1, so a changed hosts file or resolver cannot move it (CWE-350).
fn local_client(url: &reqwest::Url) -> Result<reqwest::Client, String> {
    check_loopback(url.as_str())?;
    let port = url.port_or_known_default().unwrap_or(80);
    let local = [
        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
        std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
    ];
    nexus_tls::http_client_builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs("localhost", &local)
        .timeout(std::time::Duration::from_secs(300))
        .build()
        .map_err(|_| "front-matter-client".to_string())
}

/// One chat request to the loopback model; returns the text of the answer.
///
/// # Security
/// Sent with [`local_client`]: loopback only, no proxy, no redirect. 300 s timeout; the body is read in
/// chunks and capped at [`MAX_ANSWER`] x 16 (CWE-400); the answer is data.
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
    let mut resp = local_client(&url)?
        .post(url)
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
}
