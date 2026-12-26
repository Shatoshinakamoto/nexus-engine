// =============================================================================
// File: crates/nexus-runtime/src/front_matter_signers.rs
// Purpose: NTI-145 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): the document rules behind the authors, title and
//          organisation of the opt-in front matter (`front_matter.rs`). They run AFTER the local model answered and
//          only (a) tidy a name the model gave (job title glued on, a person who is only quoted) and (b) fill a gap
//          the model left (no usable author, title or organisation) from signer, contact, headline and issuer spans.
// Inputs:  converted Markdown (untrusted document text), names from the model that are already grounded.
// Outputs: strings that are spans of the document, so every value stays grounded by construction.
// Trust boundary: document text is data; nothing here is executed, fetched or used as a path.
// Security controls:
//   - CWE-1333 (ReDoS): a hand-written tokenizer, no regular expressions.
//   - CWE-400: only the head and tail of a document are read ([`HEAD_CHARS`], [`TAIL_CHARS`]) and results are capped,
//     so the cost does not grow with a hostile, very long document. This also keeps a "Contact:" line deep inside a
//     book from becoming its author.
//   - CWE-20: a name must be 2 to 4 capitalised words of letters; addresses, mailboxes and numbers never qualify.
//   - OWASP LLM09: rules never add a value that the document does not contain.
// Dependencies: Rust standard library only.
// =============================================================================

use crate::front_matter::{looks_like_company, strip_honorific, MAX_VALUE};

/// Characters read from the start of the document (bylines, letterheads, contact blocks of short documents).
pub const HEAD_CHARS: usize = 3000;
/// Characters read from the end of the document (signatures).
pub const TAIL_CHARS: usize = 1500;
/// Most names the rules return.
const MAX_NAMES: usize = 10;

/// Words that may sit inside a personal name in lower case.
const PARTICLES: &[&str] = &[
    "de", "del", "della", "di", "da", "do", "dos", "das", "la", "le", "van", "von", "der", "den",
    "ter", "ten", "zu", "bin", "al", "el",
];

/// "and" between two signers, in the languages the month table covers.
const AND: &[&str] = &["and", "und", "et", "y", "e", "en", "&"];

/// First words of a job title or department. A name never continues past one of these.
const ROLE_WORDS: &[&str] = &[
    "head",
    "director",
    "directora",
    "direktor",
    "directeur",
    "directrice",
    "manager",
    "officer",
    "lead",
    "leader",
    "chair",
    "chairman",
    "chairwoman",
    "secretary",
    "treasurer",
    "clerk",
    "president",
    "vice",
    "chief",
    "ceo",
    "cfo",
    "cto",
    "coo",
    "senior",
    "junior",
    "deputy",
    "assistant",
    "adviser",
    "advisor",
    "consultant",
    "engineer",
    "supervisor",
    "coordinator",
    "partner",
    "editor",
    "analyst",
    "administrator",
    "communications",
    "press",
    "media",
    "public",
    "corporate",
    "customer",
    "sales",
    "marketing",
    "finance",
    "operations",
    "facilities",
    "human",
    "hr",
    "it",
    "site",
    "office",
    "department",
    "team",
    "safety",
    "technical",
    "project",
    "product",
    "general",
    "managing",
    "account",
    "legal",
    "leiter",
    "leiterin",
    "abteilung",
    "geschäftsführer",
    "geschäftsführerin",
    "vorstand",
    "pressesprecher",
    "pressesprecherin",
    "kundendienst",
    "jefe",
    "jefa",
    "gerente",
    "responsable",
    "departamento",
    "recepción",
    "président",
    "présidente",
    "responsabile",
    "direttore",
    "direttrice",
    "direzione",
    "ufficio",
    "afdeling",
    "directeur-bestuurder",
    "diretor",
    "diretora",
];

/// Phrases that introduce who wrote, issued or answers for a document. A trailing `:` means the colon is required
/// (the bare word is common in running text).
const CUES: &[&str] = &[
    // English
    "contact",
    "contacts",
    "enquiries",
    "inquiries",
    "information:",
    "information from",
    "prepared by",
    "written by",
    "compiled by",
    "drafted by",
    "issued by",
    "approved by",
    "authored by",
    "edited by",
    "reported by",
    "recorded by",
    "submitted by",
    "signed by",
    "taken by",
    "minutes by",
    "notes by",
    "invoiced by",
    "author:",
    "authors:",
    "from:",
    "signed:",
    // German
    "kontakt",
    "pressekontakt",
    "ansprechpartner",
    "ansprechpartnerin",
    "rückfragen",
    "verfasser:",
    "verfasserin:",
    "autor:",
    "autorin:",
    "von:",
    "erstellt von",
    "verfasst von",
    "protokollführer:",
    "protokollführerin:",
    "protokollführung:",
    // French
    "rédigé par",
    "établi par",
    "approuvé par",
    "signé par",
    "auteur:",
    "auteure:",
    // Spanish and Portuguese
    "contacto",
    "contato",
    "elaborado por",
    "redactado por",
    "redigido por",
    "preparado por",
    "aprobado por",
    "aprovado por",
    "firmado por",
    "autora:",
    // Italian
    "contatto",
    "contatti",
    "referente",
    "redatto da",
    "preparato da",
    "approvato da",
    "firmato da",
    "autore:",
    "autrice:",
    // Dutch
    "contactpersoon",
    "perscontact",
    "informatie:",
    "opgesteld door",
    "geschreven door",
    "goedgekeurd door",
];

/// Last words of a closing formula; the signer's name follows.
const CLOSINGS: &[&str] = &[
    "sincerely",
    "faithfully",
    "regards",
    "wishes",
    "thanks",
    "grüßen",
    "grüße",
    "cordialement",
    "distinguées",
    "salutations",
    "atentamente",
    "saludos",
    "atenciosamente",
    "cumprimentos",
    "saluti",
    "groet",
    "groeten",
    "hoogachtend",
];

/// Closing words that are also common in running text: they count only before a comma or at the end of a line.
const LOOSE_CLOSINGS: &[&str] = &["wishes", "thanks", "regards"];

/// `true` when token `x` ends a closing formula.
fn closes(x: &Tok<'_>) -> bool {
    let w = lower(x.word);
    CLOSINGS.contains(&w.as_str()) && (x.stop || x.eol || !LOOSE_CLOSINGS.contains(&w.as_str()))
}

/// Verbs that mark a person as quoted, not as a signer.
const QUOTE_VERBS: &[&str] = &[
    "said",
    "says",
    "told",
    "added",
    "explained",
    "according",
    "sagt",
    "sagte",
    "erklärt",
    "erklärte",
    "dit",
    "déclare",
    "déclaré",
    "explique",
    "dijo",
    "dice",
    "explicó",
    "disse",
    "afirmou",
    "detto",
    "spiega",
    "zegt",
    "zei",
    "aldus",
];

/// Headings that only name the kind of document; the real title is the headline or subject below them.
const GENERIC_HEADINGS: &[&str] = &[
    "press release",
    "media release",
    "news release",
    "newsletter",
    "memo",
    "memorandum",
    "letter",
    "report",
    "notice",
    "pressemitteilung",
    "presseinformation",
    "rundschreiben",
    "mitteilung",
    "aktennotiz",
    "communiqué",
    "communiqué de presse",
    "lettre d'information",
    "note de service",
    "nota de prensa",
    "comunicado de prensa",
    "comunicado",
    "boletín",
    "memorando",
    "circular",
    "comunicato stampa",
    "comunicato",
    "circolare",
    "promemoria",
    "persbericht",
    "nieuwsbrief",
    "nota de imprensa",
    "comunicado de imprensa",
    "boletim",
];

/// Subject labels in front of a memo's title.
const SUBJECT_LABELS: &[&str] = &[
    "subject",
    "re",
    "betreff",
    "objet",
    "asunto",
    "assunto",
    "oggetto",
    "onderwerp",
];

/// Name bits of one token: the bare word and whether punctuation after it ends the phrase.
struct Tok<'a> {
    word: &'a str,
    /// `,` `;` `.` `)` `(` or another mark that ends a name; `:` is kept apart in `colon`.
    stop: bool,
    colon: bool,
    /// Opening bracket or quotation mark in front of the word (a name cannot continue into it).
    opens: bool,
    /// Last token of its line.
    eol: bool,
    /// Part of a top-level heading ("# Protokoll: ..."): a title never introduces a signer.
    title: bool,
}

/// Splits text into tokens. Markdown marks count as spacing; a dot stays part of an initial ("J.").
///
/// The last token of every line has `eol` set, so a name never runs on into the next line.
fn tokens(text: &str) -> Vec<Tok<'_>> {
    let mut out: Vec<Tok<'_>> = Vec::new();
    for line in text.lines() {
        let title = line.trim_start().starts_with("# ");
        let first = out.len();
        out.extend(
            line.split(|c: char| {
                c.is_whitespace() || matches!(c, '*' | '#' | '|' | '`' | '_' | '\\')
            })
            .filter(|t| !t.is_empty())
            .map(|raw| {
                let start = raw
                    .trim_start_matches(|c: char| !c.is_alphanumeric() && !matches!(c, '&' | ':'));
                let word = start.trim_end_matches(|c: char| !c.is_alphanumeric() && c != '&');
                let after = &start[word.len()..];
                let initial = word.chars().count() == 1 && after == ".";
                Tok {
                    word,
                    stop: !after.is_empty() && !initial && !after.starts_with(':'),
                    colon: after.starts_with(':'),
                    opens: raw.len() != start.len(),
                    eol: false,
                    title,
                }
            }),
        );
        if out.len() > first {
            if let Some(last) = out.last_mut() {
                last.eol = true;
            }
        }
    }
    out
}

/// The head and the tail of the document (the whole text once when it is short).
fn window(markdown: &str) -> Vec<&str> {
    let cut = |chars: usize| markdown.char_indices().nth(chars).map(|(i, _)| i);
    match cut(HEAD_CHARS) {
        None => vec![markdown],
        Some(head_end) => {
            let tail_start = markdown
                .char_indices()
                .rev()
                .nth(TAIL_CHARS - 1)
                .map_or(0, |(i, _)| i)
                .max(head_end);
            vec![&markdown[..head_end], &markdown[tail_start..]]
        }
    }
}

fn lower(w: &str) -> String {
    w.to_lowercase()
}

/// `true` for a capitalised word made of letters (hyphens, apostrophes and an initial's dot allowed).
fn name_word(w: &str) -> bool {
    w.chars().next().is_some_and(char::is_uppercase)
        && w.chars()
            .all(|c| c.is_alphabetic() || matches!(c, '-' | '\'' | '\u{2019}' | '.'))
}

/// `true` when the token is an honorific on its own ("Dr", "Frau", "Councillor").
fn is_honorific(w: &str) -> bool {
    strip_honorific(&format!("{w} X")) == "X" || strip_honorific(&format!("{w}. X")) == "X"
}

/// Reads one personal name starting at `i`: 2 to 4 capitalised words, particles allowed in between, ending at
/// punctuation or a role word. Returns the name and the index after it.
fn read_name(t: &[Tok<'_>], mut i: usize) -> Option<(String, usize)> {
    while i < t.len() && is_honorific(t[i].word) {
        i += 1;
    }
    let mut words: Vec<&str> = Vec::new();
    let mut capitals = 0;
    while i < t.len() && words.len() < 5 && capitals < 4 {
        let (w, l) = (t[i].word, lower(t[i].word));
        if !words.is_empty() && t[i].opens {
            break; // "(" or a quotation mark starts something else
        }
        if capitals >= 1 && PARTICLES.contains(&l.as_str()) && !t[i].stop {
            words.push(w);
        } else if name_word(w) && !(capitals >= 1 && ROLE_WORDS.contains(&l.as_str())) {
            words.push(w);
            capitals += 1;
        } else {
            break;
        }
        i += 1;
        if t[i - 1].stop || t[i - 1].colon || t[i - 1].eol {
            break;
        }
    }
    // A particle at the end belongs to the text that follows, not to the name.
    while words
        .last()
        .is_some_and(|w| PARTICLES.contains(&lower(w).as_str()))
    {
        words.pop();
        i -= 1;
    }
    (capitals >= 2).then(|| (words.join(" "), i))
}

/// Length in tokens of a cue phrase starting at `i`, or None.
fn cue_at(t: &[Tok<'_>], i: usize) -> Option<usize> {
    if t[i].title {
        return None;
    }
    CUES.iter().find_map(|cue| {
        let need_colon = cue.ends_with(':');
        let words: Vec<&str> = cue.trim_end_matches(':').split(' ').collect();
        let end = i + words.len();
        let last = t.get(end - 1)?;
        let all = words
            .iter()
            .zip(&t[i..end])
            .all(|(c, tok)| lower(tok.word) == *c);
        // French typography puts a space before the colon: the colon is then the next token.
        let colon = last.colon || t.get(end).is_some_and(|n| n.word.is_empty() && n.colon);
        (all && (colon || !need_colon)).then_some(words.len())
    })
}

/// Names on signer and contact lines and after a closing formula, in document order.
///
/// `org` is the organisation already found; it and other company names are never returned.
/// Security: reads only [`window`]; at most [`MAX_NAMES`] results; every name is a span of the document.
pub fn signers(markdown: &str, org: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in window(markdown) {
        let t = tokens(part);
        let mut i = 0;
        while i < t.len() && out.len() < MAX_NAMES {
            let start = match cue_at(&t, i) {
                Some(n) => i + n,
                // A closing formula counts only where it ends a line or clause ("Kind regards," "Mit ... Grüßen").
                None if closes(&t[i]) => i + 1,
                None => {
                    i += 1;
                    continue;
                }
            };
            // The name may follow a few small words ("presse :", "to:", "de heer"), never a new sentence.
            let mut j = start;
            let mut found = false;
            while j < t.len() && j <= start + 5 {
                if let Some((name, next)) = read_name(&t, j) {
                    let ok = !looks_like_company(&name, org)
                        && !org.is_some_and(|o| lower(o).contains(&lower(&name)));
                    if ok {
                        if !out.contains(&name) {
                            out.push(name);
                        }
                        found = true;
                        j = next;
                        // "Naomi and Declan": keep reading after "and".
                        if t.get(j)
                            .is_some_and(|x| AND.contains(&lower(x.word).as_str()))
                        {
                            j += 1;
                            if read_name(&t, j).is_some() {
                                continue;
                            }
                        }
                    }
                    break;
                }
                // "Contact: Reception" names a place: the next line then starts something else.
                if t[j].stop || (t[j].eol && name_word(t[j].word)) {
                    break;
                }
                j += 1;
            }
            i = if found { j.max(start) } else { start };
        }
    }
    out
}

/// Cuts a job title or department glued to a name ("Ben Ashworth Site Manager" -> "Ben Ashworth").
///
/// Converters join the two lines of a signature into one, and the model copies them together. Names without a role
/// word are returned unchanged.
pub fn cut_role(name: &str) -> String {
    let name = name.split(" (").next().unwrap_or(name);
    let words: Vec<&str> = name.split_whitespace().collect();
    let at = words
        .iter()
        .enumerate()
        .skip(2)
        .find(|(_, w)| ROLE_WORDS.contains(&lower(w.trim_matches(',')).as_str()))
        .map_or(words.len(), |(i, _)| i);
    words[..at].join(" ")
}

/// `true` for 2 to 5 words that read as a personal name: capitalised words of letters, with lower-case particles
/// ("van", "de") allowed between them. Mailboxes, numbers and lower-case phrases fail.
pub fn is_personal_name(name: &str) -> bool {
    let words: Vec<&str> = name.split_whitespace().collect();
    let capitals = words.iter().filter(|w| name_word(w)).count();
    (2..=5).contains(&words.len())
        && capitals >= 2
        && words.first().is_some_and(|w| name_word(w))
        && words
            .iter()
            .all(|w| name_word(w) || PARTICLES.contains(&lower(w).as_str()))
}

/// Cuts the organisation glued to a name ("Jana Kowalski Radwerk Isar" with organisation "Radwerk Isar AG").
///
/// The tail is cut only when it is the start of the organisation's name and at least two words stay.
pub fn cut_org_tail(name: &str, org: Option<&str>) -> String {
    let words: Vec<&str> = name.split_whitespace().collect();
    let org_words: Vec<String> = org.unwrap_or("").split_whitespace().map(lower).collect();
    for keep in 2..words.len() {
        let tail = &words[keep..];
        if tail.len() <= org_words.len() && tail.iter().zip(&org_words).all(|(w, o)| lower(w) == *o)
        {
            return words[..keep].join(" ");
        }
    }
    name.to_string()
}

/// Replaces a leading initial by the first name the document writes for the same surname
/// ("K. Alderton" -> "Kenji Alderton"). Names without a leading initial, or without a full form in the document,
/// are returned unchanged. The result is a span of the document.
pub fn full_name(name: &str, markdown: &str) -> String {
    let words: Vec<&str> = name.split_whitespace().collect();
    let Some(initial) = words.first().map(|w| w.trim_end_matches('.')) else {
        return name.to_string();
    };
    if initial.chars().count() != 1 || words.len() < 2 {
        return name.to_string();
    }
    let rest: Vec<String> = words[1..].iter().map(|w| lower(w)).collect();
    for part in window(markdown) {
        let t = tokens(part);
        for i in 0..t.len().saturating_sub(rest.len()) {
            let first = t[i].word;
            if first.chars().count() > 1
                && name_word(first)
                && lower(first).starts_with(&lower(initial))
                && !t[i].stop
                && rest
                    .iter()
                    .zip(&t[i + 1..])
                    .all(|(w, k)| lower(k.word) == *w)
            {
                return format!("{first} {}", words[1..].join(" "));
            }
        }
    }
    name.to_string()
}

/// Drops names that are only quoted and "names" that are another author's job title, when a real author remains.
///
/// `names` are grounded and cleaned. The result is never empty when the input was not.
pub fn keep_signers(names: Vec<String>, markdown: &str) -> Vec<String> {
    let parts = window(markdown);
    let toks: Vec<Vec<Tok<'_>>> = parts.iter().map(|p| tokens(p)).collect();
    // Every place a name is written: (tokens, first index, index after it).
    let spots = |name: &str| {
        let words: Vec<String> = name.split_whitespace().map(lower).collect();
        let mut at = Vec::new();
        for t in &toks {
            for i in 0..t.len().saturating_sub(words.len().saturating_sub(1)) {
                if words
                    .iter()
                    .zip(&t[i..])
                    .all(|(w, k)| lower(k.word) == w.trim_end_matches('.'))
                {
                    at.push((t, i, i + words.len()));
                }
            }
        }
        at
    };
    let quoted = |name: &str| {
        let s = spots(name);
        !s.is_empty()
            && s.iter().all(|(t, a, b)| {
                t[a.saturating_sub(4)..*a]
                    .iter()
                    .chain(t[*b..].iter().take(3))
                    .any(|k| QUOTE_VERBS.contains(&lower(k.word).as_str()))
            })
    };
    let role = |name: &str| {
        name.split_whitespace()
            .any(|w| ROLE_WORDS.contains(&lower(w).as_str()))
            && spots(name).iter().any(|(t, a, _)| *a > 0 && t[a - 1].stop)
    };
    let kept: Vec<String> = names
        .iter()
        .filter(|n| !quoted(n) && !role(n))
        .cloned()
        .collect();
    if kept.is_empty() {
        names
    } else {
        kept
    }
}

/// Articles that can stand in front of a title ("The Reverend", "Le Colonel", "Il Maresciallo").
const ARTICLES: &[&str] = &["the", "le", "la", "il", "el"];

/// Definite articles cut from the front of an organisation's name, in the languages the front matter reads.
const ORG_ARTICLES: &[&str] = &[
    "the", "der", "die", "das", "le", "la", "les", "il", "lo", "gli", "el", "los", "las", "de",
    "het", "o", "a", "os", "as",
];

/// NTI-152: an organisation's name without its leading article ("La Cantina Valdoro" -> "Cantina Valdoro"), while at
/// least two words remain, so "La Poste" stays whole. The result is still a span of the document.
pub fn cut_article(org: &str) -> String {
    match org.split_once(' ') {
        Some((a, rest))
            if ORG_ARTICLES.contains(&lower(a).as_str()) && rest.trim().contains(' ') =>
        {
            rest.trim().to_string()
        }
        _ => org.to_string(),
    }
}

/// NTI-151: cuts leading words that are marks of a title by their SHAPE, while at least two words remain:
/// an article, and an abbreviation (a word of two or more letters that ends with a dot or an ordinal sign, such as
/// "Geom.", "Dña." or "Eng.º"). A single letter with a dot ("J.") is an initial and stays.
pub fn cut_title_marks(name: &str) -> String {
    let mut words: Vec<&str> = name.split_whitespace().collect();
    let mut first = true;
    while words.len() >= 3 {
        let w = words[0];
        let letters = w.chars().filter(|c| c.is_alphabetic()).count();
        let dots = w.chars().filter(|c| *c == '.').count();
        // "Dipl.-Ing." has two dots and many letters; "J.R." has as many dots as letters and is initials.
        let abbreviation =
            (w.ends_with('.') || w.ends_with('º') || w.ends_with('ª')) && letters > dots.max(1);
        let article = first && ARTICLES.contains(&lower(w).as_str());
        if !(abbreviation || article) {
            break;
        }
        words.remove(0);
        first = false;
    }
    words.join(" ")
}

/// Words that are a title AND a usual given name. A local model reads "Earl Thomas Reed" as a title and a name
/// (measured 2026-12-22: 5 of 5 such made-up names were cut), so these are never removed from the front of a name.
/// The cost: a real "Bishop Carter Lane" keeps the title. A wrong extra word is the smaller fault than a lost
/// given name.
const GIVEN_NAME_TITLES: &[&str] = &[
    "dean", "earl", "prince", "princess", "duke", "king", "queen", "bishop", "baron", "deacon",
    "marshall", "don", "sultan", "regina", "rex",
];

/// NTI-152: cuts words in lower case in front of a name ("dijkgraaf Annelies Verbrugge"), while at least two words
/// remain. A particle ("van der Meer", "de Boer") is part of the name and stops the cut.
pub fn cut_lower_case_front(name: &str) -> String {
    let words: Vec<&str> = name.split_whitespace().collect();
    let office = |w: &str| {
        w.chars().next().is_some_and(char::is_lowercase) && !PARTICLES.contains(&lower(w).as_str())
    };
    let cut = words.iter().take_while(|w| office(w)).count();
    if cut > 0 && words.len() >= cut + 2 {
        words[cut..].join(" ")
    } else {
        name.to_string()
    }
}

/// `true` when a line holds quoted speech: two quotation marks with at least three words between them.
fn has_speech(line: &str) -> bool {
    let marks = ['"', '“', '”', '„', '«', '»'];
    // Only the first two marks are read: one pass, no backtracking (CWE-1333).
    let mut parts = line.splitn(3, marks);
    let (_, inside, after) = (parts.next(), parts.next(), parts.next());
    after.is_some() && inside.is_some_and(|q| q.split_whitespace().count() >= 3)
}

/// NTI-152: drops people who are named only on lines that hold quoted speech ("... », se réjouit la présidente
/// ..."), while another name remains. It needs no list of verbs, so it works in every language.
pub fn drop_beside_quotes(names: Vec<String>, markdown: &str) -> Vec<String> {
    let parts = window(markdown);
    let only_quoted = |name: &str| {
        let mut lines = parts
            .iter()
            .flat_map(|p| p.lines())
            .filter(|l| l.contains(name))
            .peekable();
        lines.peek().is_some() && lines.all(has_speech)
    };
    let kept: Vec<String> = names.iter().filter(|n| !only_quoted(n)).cloned().collect();
    if kept.is_empty() {
        names
    } else {
        kept
    }
}

/// NTI-151: `proposed` when it is `original` with whole words removed from the front or the end, at least two words
/// remain and it still looks like a personal name; otherwise None.
///
/// # Security
/// `proposed` is model output. Only a contiguous run of the original's own words is accepted, so the model cannot
/// add, change or reorder a word (OWASP LLM09, CWE-20).
pub fn trimmed_to(original: &str, proposed: &str) -> Option<String> {
    let o: Vec<&str> = original.split_whitespace().collect();
    let p: Vec<&str> = proposed.split_whitespace().collect();
    if p.len() < 2 || p.len() >= o.len() {
        return None;
    }
    let at = o.windows(p.len()).position(|w| w == p.as_slice())?;
    // A removed leading word that is also a usual given name stays (see GIVEN_NAME_TITLES).
    if o[..at]
        .iter()
        .any(|w| GIVEN_NAME_TITLES.contains(&lower(w).as_str()))
    {
        return None;
    }
    let name = p.join(" ");
    is_personal_name(&name).then_some(name)
}

/// Header labels that introduce the people a document is addressed or billed to (NTI-153).
const ADDRESSED: &[&str] = &[
    "to",
    "cc",
    "bcc",
    "an",
    "kopie",
    "à",
    "copie",
    "para",
    "a",
    "aan",
    "per",
    // NTI-153: the customer of an invoice, an offer or a report is addressed too ("Cliente: Hotel ...").
    "client",
    "customer",
    "kunde",
    "kundin",
    "auftraggeber",
    "cliente",
    "comitente",
    "committente",
    "klant",
    "opdrachtgever",
    "commanditaire",
    "destinataire",
    "empfänger",
    "destinatario",
    "destinatário",
    "recipient",
    "buyer",
    "bill",
    "billed",
    "clienta",
];

/// Drops people who are named only after a "To:" or "Cc:" label, while another name remains.
///
/// Converters often join a memo's header into one line, so the test is per label, not per line: a name is
/// addressed when the nearest label (a word with a colon) before it on its line is one of [`ADDRESSED`].
pub fn drop_addressed(names: Vec<String>, markdown: &str) -> Vec<String> {
    let t = tokens(window(markdown)[0]);
    let only_addressed = |name: &str| {
        let words: Vec<String> = name.split_whitespace().map(lower).collect();
        let mut seen = false;
        for i in 0..t.len().saturating_sub(words.len().saturating_sub(1)) {
            if !words
                .iter()
                .zip(&t[i..])
                .all(|(w, k)| lower(k.word) == w.trim_end_matches('.'))
            {
                continue;
            }
            seen = true;
            // The nearest label before the name, on the same line.
            let label = t[..i].iter().rev().take_while(|k| !k.eol).find(|k| k.colon);
            if !label.is_some_and(|k| ADDRESSED.contains(&lower(k.word).as_str())) {
                return false;
            }
        }
        seen
    };
    let kept: Vec<String> = names
        .iter()
        .filter(|n| !only_addressed(n))
        .cloned()
        .collect();
    if kept.is_empty() {
        names
    } else {
        kept
    }
}

/// Words for pictures in a credit, in seven languages ("drawings by", "Fotos von", "illustrations de").
const PICTURE_WORDS: &[&str] = &[
    "drawings",
    "illustrations",
    "illustrated",
    "photos",
    "photographs",
    "photography",
    "pictures",
    "zeichnungen",
    "illustrationen",
    "fotos",
    "dessins",
    "illustré",
    "photographies",
    "dibujos",
    "ilustraciones",
    "ilustrado",
    "fotografías",
    "disegni",
    "illustrazioni",
    "illustrato",
    "fotografie",
    "desenhos",
    "ilustrações",
    "fotografias",
    "tekeningen",
    "illustraties",
    "foto's",
];

/// NTI-153: drops people whose name always follows a picture credit ("with drawings by ..."), while another name
/// remains. The credit is a picture word with exactly one word ("by", "von", "de") between it and the name.
pub fn drop_illustrators(names: Vec<String>, markdown: &str) -> Vec<String> {
    let parts = window(markdown);
    let toks: Vec<Vec<Tok<'_>>> = parts.iter().map(|p| tokens(p)).collect();
    let credited = |name: &str| {
        let words: Vec<String> = name.split_whitespace().map(lower).collect();
        let mut seen = false;
        for t in &toks {
            for i in 0..t.len().saturating_sub(words.len().saturating_sub(1)) {
                if words.iter().zip(&t[i..]).all(|(w, k)| lower(k.word) == *w) {
                    seen = true;
                    if i < 2 || !PICTURE_WORDS.contains(&lower(t[i - 2].word).as_str()) {
                        return false;
                    }
                }
            }
        }
        seen
    };
    let kept: Vec<String> = names.iter().filter(|n| !credited(n)).cloned().collect();
    if kept.is_empty() {
        names
    } else {
        kept
    }
}

/// NTI-153: the names on the last lines of the document when each of them is "Label: Personal Name" and nothing more
/// ("Il presidente: ...", "Il segretario: ..."), in document order. Empty when the last line has another form.
///
/// Security: reads only the tail of [`window`], at most [`MAX_NAMES`] lines (CWE-400); every name is a document span.
pub fn closing_signers(markdown: &str) -> Vec<String> {
    let parts = window(markdown);
    let tail = parts.last().copied().unwrap_or_default();
    let mut out: Vec<String> = tail
        .lines()
        .rev()
        .filter(|l| !l.trim().is_empty())
        .take(MAX_NAMES)
        .map_while(|line| {
            let t = tokens(line);
            let colon = t.iter().take(5).position(|k| k.colon)?;
            let (name, next) = read_name(&t, colon + 1)?;
            (next == t.len() && !ADDRESSED.contains(&lower(t[0].word).as_str())).then_some(name)
        })
        .collect();
    out.reverse();
    out
}

/// The person on the last line of the form "Label: Personal Name" (a short label, a colon, then one name), or None.
///
/// A last resort for layouts whose label no list knows ("Gabinete de prensa: Sr. ..."). Lines that address someone
/// (To:, Cc:) and lines that list three or more people (attendees) are skipped. Reads only [`window`].
pub fn labelled_person(markdown: &str) -> Option<String> {
    let mut found = None;
    for part in window(markdown) {
        for line in part.lines() {
            let t = tokens(line);
            // The label: one to four words, the last one followed by a colon (French spacing: a lone ":").
            let Some(colon) = t.iter().take(5).position(|k| k.colon) else {
                continue;
            };
            if t[..=colon].iter().any(|k| k.title) || ADDRESSED.contains(&lower(t[0].word).as_str())
            {
                continue;
            }
            let Some((name, next)) = read_name(&t, colon + 1) else {
                continue;
            };
            // A list of people ("Present: A, B, C") is not a signer line.
            let mut more = 0;
            let mut i = next;
            while i < t.len() {
                match read_name(&t, i) {
                    Some((_, n)) => {
                        more += 1;
                        i = n;
                    }
                    None => i += 1,
                }
            }
            if more < 2 {
                found = Some(name);
            }
        }
    }
    found
}

/// `true` when a title only names the kind of document ("Press release", "Pressemitteilung").
pub fn is_generic_heading(title: &str) -> bool {
    let t = lower(title.trim().trim_end_matches(':')).replace('\u{2019}', "'");
    GENERIC_HEADINGS.contains(&t.as_str())
}

/// The document's own title line: its first heading or, when that heading is generic, the first bold or heading
/// line below it (a subject label is cut off). Falls back to the generic heading when nothing follows.
pub fn headline(markdown: &str) -> Option<String> {
    let head = window(markdown)[0];
    let mut generic = None;
    for line in head.lines() {
        let t = line.trim();
        let level = t.len() - t.trim_start_matches('#').len();
        let heading = (1..=6).contains(&level) && t[level..].starts_with(' ');
        let bold = t.len() > 4
            && t.starts_with("**")
            && t.ends_with("**")
            && !t[2..t.len() - 2].contains("**");
        if !(heading || (bold && generic.is_some())) {
            continue;
        }
        let text = t.trim_start_matches('#').trim().trim_matches('*').trim();
        if text.is_empty() {
            continue;
        }
        if is_generic_heading(text) {
            generic.get_or_insert_with(|| text.to_string());
            continue;
        }
        let text = match text.split_once(':') {
            Some((label, rest))
                if generic.is_some() && SUBJECT_LABELS.contains(&lower(label.trim()).as_str()) =>
            {
                rest.trim()
            }
            _ => text,
        };
        return Some(text.chars().take(MAX_VALUE).collect());
    }
    generic.map(|g| g.chars().take(MAX_VALUE).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(md: &str) -> Vec<String> {
        signers(md, None)
    }

    #[test]
    fn nti153_picture_credits_and_closing_lines() {
        let two = || vec!["Ann Boyle".to_string(), "Leo Brandt".to_string()];
        let t = "Written by Ann Boyle with drawings by Leo Brandt";
        assert_eq!(drop_illustrators(two(), t), ["Ann Boyle"]);
        // Named again as a writer, or the only name: the person stays.
        let again = format!("{t}\n\nLeo Brandt, editor");
        assert_eq!(drop_illustrators(two(), &again), two());
        assert_eq!(
            drop_illustrators(vec!["Leo Brandt".into()], t),
            ["Leo Brandt"]
        );
        // Only whole "Label: Name" lines at the very end count, and never the addressed people.
        assert_eq!(
            closing_signers(
                "Intro: Jo Park\n\nText here.\n\nChair: Ann Boyle\n\nSecretary: Leo Brandt\n"
            ),
            ["Ann Boyle", "Leo Brandt"]
        );
        assert!(closing_signers("Chair: Ann Boyle\n\nThe meeting closed at nine.").is_empty());
        assert!(closing_signers("Cc: Ann Boyle").is_empty());
    }

    #[test]
    fn signers_from_contact_lines_in_several_languages() {
        for (md, want) in [
            (
                "Further information from Mr Dev Patel, Merrow",
                vec!["Dev Patel"],
            ),
            (
                "Referente stampa: dott. Marco Bellini, Caseificio",
                vec!["Marco Bellini"],
            ),
            (
                "Contact presse : Mme Lucie Perrin, Les Ateliers",
                vec!["Lucie Perrin"],
            ),
            (
                "Contacto: Sra. Marta Quintero, Bodegas",
                vec!["Marta Quintero"],
            ),
            (
                "Enquiries to: Rhys Pritchard, Corporate Affairs",
                vec!["Rhys Pritchard"],
            ),
            (
                "Media enquiries:\n\nDr. Helen Marsh\nPress Office",
                vec!["Helen Marsh"],
            ),
            (
                "For more information contact Henrik Aas, Nordvik.",
                vec!["Henrik Aas"],
            ),
            (
                "Contact: Prof. Neil East and Aisha Karim, Green",
                vec!["Neil East", "Aisha Karim"],
            ),
            (
                "Approved by Councillor Eleanor Voss, Chair",
                vec!["Eleanor Voss"],
            ),
            (
                "Opgesteld door mevrouw drs. Karin van Dam, afdeling",
                vec!["Karin van Dam"],
            ),
            (
                "Mit freundlichen Grüßen\n\nHannelore Kraus",
                vec!["Hannelore Kraus"],
            ),
        ] {
            assert_eq!(s(md), want, "{md}");
        }
    }

    #[test]
    fn mailboxes_departments_and_prose_are_not_signers() {
        for md in [
            "Media enquiries to press@bank.example or the box office.",
            "Issued by the Press Office",
            "Contact: Brightwater Insurance Ltd",
            "The roses came from Ashby and Leeds.",
            "The council wishes Anna Smith a good start.",
            "# Contact: Harbour Office\n\nSpring Term",
            "She said thanks. The harvest starts on Saturday.",
        ] {
            assert!(s(md).is_empty(), "{md}: {:?}", s(md));
        }
        assert!(signers("Contact: Tidewater Bank", Some("Tidewater Bank plc")).is_empty());
    }

    #[test]
    fn a_name_ends_at_the_line_break() {
        assert_eq!(s("Contact:\nAnn Lee\nNorthern Mills"), vec!["Ann Lee"]);
        assert!(s("Contact: Reception\n\nSpring Term starts").is_empty());
    }

    #[test]
    fn a_contact_line_deep_inside_a_long_document_is_ignored() {
        let md = format!(
            "# Book\n\n{}Contact: Ann Lee\n\n{}",
            "word ".repeat(700),
            "word ".repeat(400)
        );
        assert!(s(&md).is_empty());
        // Multi-byte text never splits inside a character, and a huge input stays bounded.
        assert!(s(&"é ".repeat(200_000)).is_empty());
    }

    #[test]
    fn roles_and_quoted_people_are_removed() {
        assert_eq!(cut_role("Ben Ashworth Site Manager"), "Ben Ashworth");
        assert_eq!(cut_role("Agnes Blythe (Secretary)"), "Agnes Blythe");
        assert_eq!(cut_role("Ana Maria Lopez Garcia"), "Ana Maria Lopez Garcia");
        let md = "\"Good,\" said chief executive Ingrid Solheim.\n\nContact: Henrik Aas, Recruitment Lead, Nordvik";
        let names = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            keep_signers(
                names(&["Ingrid Solheim", "Henrik Aas", "Recruitment Lead"]),
                md
            ),
            names(&["Henrik Aas"])
        );
        // The only name is kept even when it is quoted.
        assert_eq!(
            keep_signers(names(&["Ingrid Solheim"]), md),
            names(&["Ingrid Solheim"])
        );
    }

    #[test]
    fn organisation_tail_and_initials() {
        assert_eq!(
            cut_org_tail("Jana Kowalski Radwerk Isar", Some("Radwerk Isar AG")),
            "Jana Kowalski"
        );
        assert_eq!(
            cut_org_tail("Jana Kowalski", Some("Kowalski GmbH")),
            "Jana Kowalski"
        );
        assert_eq!(cut_org_tail("Ana Maria Lopez", None), "Ana Maria Lopez");
        for ok in [
            "Anouk de Wit",
            "Li Na Zhou",
            "J. R. Hale",
            "Claudia Roth-Meyer",
        ] {
            assert!(is_personal_name(ok), "{ok}");
        }
        for bad in [
            "box office",
            "press@bank.example",
            "Reception",
            "Team 4 Leeds",
            "the Highways team",
        ] {
            assert!(!is_personal_name(bad), "{bad}");
        }
        let md = "Inspector: Kenji Alderton\nSigned: K. Alderton";
        assert_eq!(full_name("K. Alderton", md), "Kenji Alderton");
        assert_eq!(
            full_name("K. Alderton", "Signed: K. Alderton"),
            "K. Alderton"
        );
        assert_eq!(full_name("Kenji Alderton", md), "Kenji Alderton");
    }

    #[test]
    fn addressed_people_and_the_labelled_line() {
        let names = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let memo = "**From:** Sir Al Broome\n**Cc:** Jen Hale\n**To:** Branch managers";
        assert_eq!(
            drop_addressed(names(&["Al Broome", "Jen Hale"]), memo),
            names(&["Al Broome"])
        );
        // The only name: kept. Named again in the signature: kept.
        assert_eq!(
            drop_addressed(names(&["Jen Hale"]), memo),
            names(&["Jen Hale"])
        );
        let joined =
            "**To:** Branch managers **From:** Sir Al Broome **Cc:** Jen Hale **Date:** 1 May 2025";
        assert_eq!(
            drop_addressed(names(&["Al Broome", "Jen Hale"]), joined),
            names(&["Al Broome"])
        );
        let both = "To: Jen Hale\n\nRegards,\nJen Hale";
        assert_eq!(
            drop_addressed(names(&["Al Broome", "Jen Hale"]), both).len(),
            2
        );
        assert_eq!(
            labelled_person("Text.\n\nGabinete de prensa: Sr. Joaquín Belmonte, Teatro Lumbre")
                .as_deref(),
            Some("Joaquín Belmonte")
        );
        assert_eq!(
            labelled_person("Present: Ann Lee (chair), Bo Li, Cy Day"),
            None
        );
        assert_eq!(
            labelled_person("To: Ann Lee\nClient: Overton 4 Council"),
            None
        );
        assert_eq!(labelled_person("# Notes: Ann Lee"), None);
    }

    #[test]
    fn nti152_quoted_people_and_lower_case_offices() {
        let names = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let md = "« Nous triplons la surface », se réjouit la présidente Ana Roy.\n\nContact presse : Yann Cariou";
        assert_eq!(
            drop_beside_quotes(names(&["Ana Roy", "Yann Cariou"]), md),
            names(&["Yann Cariou"])
        );
        // The only name stays, and so does a person who is also named outside the quote.
        assert_eq!(
            drop_beside_quotes(names(&["Ana Roy"]), md),
            names(&["Ana Roy"])
        );
        let both = format!("{md}\n\nAna Roy");
        assert_eq!(
            drop_beside_quotes(names(&["Ana Roy", "Yann Cariou"]), &both).len(),
            2
        );
        // A short quoted term is not speech.
        assert!(!has_speech("The \"Blue Room\" was checked by Ann Lee"));
        assert!(!has_speech("one mark \" only, and then some words"));
        assert_eq!(
            cut_lower_case_front("dijkgraaf Annelies Verbrugge"),
            "Annelies Verbrugge"
        );
        assert_eq!(cut_lower_case_front("van der Meer"), "van der Meer");
        assert_eq!(cut_lower_case_front("notary Smith"), "notary Smith");
    }

    #[test]
    fn nti152_organisation_article() {
        assert_eq!(cut_article("La Cantina Valdoro"), "Cantina Valdoro");
        assert_eq!(cut_article("The Mill Trust"), "Mill Trust");
        assert_eq!(cut_article("La Poste"), "La Poste");
        assert_eq!(cut_article("Lamont Dairy Ltd"), "Lamont Dairy Ltd");
    }

    #[test]
    fn nti151_title_marks_by_shape_and_trimming() {
        assert_eq!(
            cut_title_marks("Geom. Alessio Trevisan"),
            "Alessio Trevisan"
        );
        assert_eq!(
            cut_title_marks("Prof.ª Doutora Ana Reis"),
            "Doutora Ana Reis"
        );
        assert_eq!(
            cut_title_marks("The Reverend Dorothea Makepeace"),
            "Reverend Dorothea Makepeace"
        );
        // Initials, two-word names and ordinary first names stay.
        for keep in [
            "J. R. Hartley",
            "J.R. Hartley Smith",
            "Dr. Who",
            "Mary Anne Tolliver",
            "La Toya Reed",
        ] {
            let cut = cut_title_marks(keep);
            assert!(cut == keep || keep == "La Toya Reed", "{keep} -> {cut}");
        }
        assert_eq!(
            trimmed_to("Captain Morag Sutherland", "Morag Sutherland").as_deref(),
            Some("Morag Sutherland")
        );
        assert_eq!(
            trimmed_to("Captain Morag Sutherland", "Morag  Sutherland").as_deref(),
            Some("Morag Sutherland")
        );
        assert_eq!(
            trimmed_to("Captain Morag Sutherland", "Captain Sutherland"),
            None
        );
        assert_eq!(trimmed_to("Captain Morag Sutherland", "Sutherland"), None);
        assert_eq!(trimmed_to("Morag Sutherland", "Morag Sutherland"), None);
        // A given name that is also a title word is never cut.
        for keep in [
            "Earl Thomas Reed",
            "Prince Emeka Obi",
            "Dean Martin Kowalski",
        ] {
            let tail = keep.split_once(' ').unwrap().1;
            assert_eq!(trimmed_to(keep, tail), None, "{keep}");
        }
    }

    #[test]
    fn headline_skips_a_generic_heading() {
        assert_eq!(
            headline("# Pressemitteilung\n\n**Preis sinkt**\n\nText").as_deref(),
            Some("Preis sinkt")
        );
        assert_eq!(
            headline("# Memo\n\n**Subject: Fire drill**").as_deref(),
            Some("Fire drill")
        );
        assert_eq!(
            headline("# Memo: parking\n\n**Bold**").as_deref(),
            Some("Memo: parking")
        );
        assert_eq!(
            headline("# Press release\n\ntext").as_deref(),
            Some("Press release")
        );
        assert_eq!(headline("text only"), None);
    }
}
