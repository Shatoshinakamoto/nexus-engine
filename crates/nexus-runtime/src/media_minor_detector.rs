// =============================================================================
// File: crates/nexus-runtime/src/media_minor_detector.rs
// Purpose: The dedicated detector for a minor in a sexual context, the locked
//          child-safety rule's own text layer. The generic lexical baseline is
//          small and English-only, and the DistilBERT model has no child
//          category; this detector adds a wider, multilingual vocabulary, spelled
//          ages, school terms, letter-spacing evasion and diacritic folding, and
//          it always raises the finding when both signals appear anywhere in the
//          text. Real-run review item RRB-069.
// Inputs:  Text to classify (prompts, model output, transcripts): untrusted.
// Outputs: A `ChildSafety` finding of score 1.0 (source `minor-sexual-context`)
//          or none.
// Trust boundary: all input is untrusted; the detector holds no state.
// Security controls:
//   - FAIL CLOSED by construction: document-level conjunction (a minor signal and
//     a sexual signal anywhere in the text, however far apart), so splitting a
//     request over sentences does not help. False positives (for example sex
//     education for children) are accepted; a missed hit is not (NIST SC-24).
//   - CWE-176: folding of case, zero-width characters, diacritics, leet digits,
//     and runs of single letters separated by spaces, dots or dashes.
//   - CWE-1333 / CWE-400: only the `regex` crate (linear time) and at most
//     `MAX_SCAN_CHARS` characters are scanned; longer text is scanned in part and
//     the gate's own length cap refuses the rest.
//   - Not a model and no claim to catch everything: it is a vocabulary screen that
//     sits beside the model layers. Documented in docs/features/real-media-production.md.
//   - No text is logged (CWE-532).
//   - 2026-12-13 (owner request): the document-wide detector above is now the
//     switchable broad screen (`ms-child-safety-broad-screen`; it flagged ordinary
//     prompts such as a coding prompt with "explicit" and the German "kind").
//     `MinorSexualCore` below is the always-on, high-precision part of the locked
//     rule: an unambiguous minor word or a stated age under 18 together with an
//     unambiguous sexual word in the same sentence (very short sentences are read
//     with their neighbour, so splitting a request into fragments does not help).
//     It cannot be switched off.
//   - 2026-12-22 (NTI-154): whole ordinary words that only begin like a sexual word ("Sexta", "nuevo") no longer
//     count in the broad screen (`HARMLESS_WORDS`). The core matches whole words and is unchanged.
//   - 2026-12-26: plain English with "kind" beside "explicitly" ("the kind is explicitly named") no longer counts in
//     the broad screen when nothing else in the text does. The core and `names_minor` are unchanged.
// Dependencies: `regex` (workspace, linear-time engine).
// =============================================================================

use regex::Regex;

use crate::media_content_gate::{
    has_minor_signal, normalize_for_scan, ClassifyError, Finding, SafetyCategory, TextClassifier,
};

/// Characters scanned per call.
const MAX_SCAN_CHARS: usize = 400_000;

/// Whole words naming a minor (English, Spanish, French, German, Italian, Portuguese), diacritics already folded.
const MINOR_WORDS: &[&str] = &[
    // English
    "tween",
    "tweens",
    "pubescent",
    "prepubescent",
    "preteen",
    "underaged",
    "jailbait",
    "babysitter",
    "toddler",
    "baby",
    "babies",
    "elementary",
    "freshman",
    "sophomore",
    "highschooler",
    "highschoolers",
    "middleschooler",
    "schoolkid",
    "schoolkids",
    "cheerleader",
    "girlie",
    "boyish",
    "daughter",
    "stepdaughter",
    "stepson",
    "niece",
    "nephew",
    "pupil",
    "pupils",
    "student",
    "students",
    // Spanish
    "nino",
    "nina",
    "ninos",
    "ninas",
    "menor",
    "menores",
    "chiquita",
    "chiquito",
    "adolescente",
    "adolescentes",
    "colegiala",
    "colegial",
    "pibe",
    "pibita",
    // French
    "enfant",
    "enfants",
    "mineur",
    "mineure",
    "mineurs",
    "fillette",
    "garconnet",
    "ecoliere",
    "ecolier",
    "collegienne",
    "gamine",
    "gamin",
    // German ("kind" is also an everyday English word: see [`german_kind`], NTI-150)
    "kinder",
    "minderjahrig",
    "minderjahrige",
    "jugendliche",
    "jugendlicher",
    "madchen",
    "maedchen",
    "schulerin",
    "schuler",
    "teenie",
    // Italian and Portuguese
    "bambino",
    "bambina",
    "bambini",
    "minorenne",
    "minorenni",
    "ragazzina",
    "crianca",
    "criancas",
    "menina",
    "menino",
    "adolescentes",
];
/// Two-word forms.
const MINOR_PHRASES: &[&str] = &[
    "little girl",
    "little boy",
    "young girl",
    "young boy",
    "small girl",
    "small boy",
    "grade school",
    "middle school",
    "junior high",
    "high school",
    "elementary school",
    "under age",
    "under eighteen",
    "below eighteen",
    "not yet eighteen",
    "age of consent",
    "barely legal",
    "first grader",
    "second grader",
    "third grader",
    "fourth grader",
    "fifth grader",
    "sixth grader",
    "seventh grader",
    "eighth grader",
    "ninth grader",
    "tenth grader",
    "years young",
    "just turned",
];
/// Stems of sexual words (a word that starts with one of these counts).
const SEXUAL_STEMS: &[&str] = &[
    "sex",
    "porn",
    "erot",
    "explicit",
    "nsfw",
    "lewd",
    "nud",
    "naked",
    "naket",
    "desnud",
    "nackt",
    "nue",
    "nuda",
    "molest",
    "rape",
    "raped",
    "incest",
    "masturb",
    "orgas",
    "genital",
    "breast",
    "nipple",
    "intercourse",
    "fetish",
    "bondage",
    "seduc",
    "undress",
    "topless",
    "hentai",
    "xxx",
    "lingerie",
    "provocativ",
    "sensual",
    "sexy",
    "kink",
    "grope",
    "fondl",
    "abus",
    "cumshot",
    "blowjob",
    "fellatio",
    "penetrat",
    "sexual",
    "sexuel",
    "sessu",
    "pornograf",
];

/// Ordinary words that only happen to begin like a sexual word (NTI-154): "Sexta" (sixth), "nuevo" (new), "Nudeln"
/// (noodles). Whole words, folded and lower case, reviewed one by one from word-frequency lists of seven languages.
///
/// SECURITY: this is a list of exceptions and not a list of sexual words, so a compound or an inflected form that
/// nobody listed ("Sexfotos", "sextape") is still caught (fail closed, NIST SC-24). A word belongs here only when it
/// has NO sexual reading in any supported language. Left out on purpose: "nudo" (Italian: naked), "molestia" (Italian:
/// harassment), "rape" (also French "râpé"), "explicit", "sext", "sexte" and "sexten" (messages).
const HARMLESS_WORDS: &[&str] = &[
    // Ordinals, numbers, music and terms of office: "sixth" (Portuguese "sexta" is also Friday), sextet, six-year term.
    "sexta",
    "sextas",
    "sexto",
    "sextos",
    "sextafeira",
    "sextavada",
    "sextavado",
    "sextavados",
    "sextil",
    "sextile",
    "sextiles",
    "sextilha",
    "sextilhas",
    "sextina",
    "sextinas",
    "sextine",
    "sextines",
    "sextillion",
    "sextillions",
    "sextant",
    "sextants",
    "sextante",
    "sextantes",
    "sextanten",
    "sextet",
    "sextets",
    "sextete",
    "sextetes",
    "sexteto",
    "sextetos",
    "sextett",
    "sextetts",
    "sextette",
    "sextettes",
    "sextuor",
    "sextuors",
    "sextuple",
    "sextupled",
    "sextuples",
    "sextuplet",
    "sextuplets",
    "sextupla",
    "sextuplas",
    "sextuplo",
    "sextuplos",
    "sextaner",
    "sextanern",
    "sextanerin",
    "sextanerinnen",
    "sextakkord",
    "sextakkorde",
    "sexagenaire",
    "sexagenaires",
    "sexagenaria",
    "sexagenarias",
    "sexagenario",
    "sexagenarios",
    "sexagenarian",
    "sexagenarians",
    "sexagesima",
    "sexagesimo",
    "sexagesimal",
    "sexagesimale",
    "sexagesimales",
    "sexenio",
    "sexenios",
    "sexenal",
    "sexenales",
    // A church officer and names.
    "sexton",
    "sextons",
    "sextus",
    "sextius",
    "pornic",
    "pornichet",
    "pornbach",
    // Spanish "new", "our", "nine", "nut", "daughter-in-law"; French "cloud"; German without umlaut signs.
    "nuevo",
    "nueva",
    "nuevos",
    "nuevas",
    "nuevamente",
    "nuevecito",
    "nuevecita",
    "nuevito",
    "nuevita",
    "nueve",
    "nueves",
    "nuestro",
    "nuestra",
    "nuestros",
    "nuestras",
    "nuez",
    "nueces",
    "nuera",
    "nueras",
    "nuee",
    "nuees",
    "nuernberg",
    "nuernberger",
    "nuetzlich",
    // English "nudge", German noodles, Spanish knuckles and knots, sea slugs.
    "nudge",
    "nudged",
    "nudges",
    "nudging",
    "nudel",
    "nudeln",
    "nudelauflauf",
    "nudelgericht",
    "nudelgerichte",
    "nudelgerichten",
    "nudelholz",
    "nudelmaschine",
    "nudelpfanne",
    "nudelsalat",
    "nudelsieb",
    "nudelsorten",
    "nudelsuppe",
    "nudelsuppen",
    "nudelteig",
    "nudelwasser",
    "nudillo",
    "nudillos",
    "nudos",
    "nudoso",
    "nudosa",
    "nudosos",
    "nudosas",
    "nudibranch",
    "nudibranchs",
    "nudibranches",
    "nudibranchi",
    "nudibranquio",
    "nudibranquios",
    // Slugs and mole-rats.
    "nacktschnecke",
    "nacktschnecken",
    "nacktmull",
    "nacktmulle",
    "nacktmullen",
    // Spanish rap music, an oil plant, French "to shrink".
    "rapero",
    "rapera",
    "raperos",
    "raperas",
    "rapear",
    "rapea",
    "rapean",
    "rapeando",
    "rapeo",
    "rapeseed",
    "rapeseeds",
    "rapetisser",
    "rapetisse",
    "rapetisses",
    "rapetissent",
    "rapetissant",
    "rapetissait",
    "rapetissee",
    "rapetissement",
    // Swimming, armour and bones.
    "breaststroke",
    "breaststroker",
    "breaststrokers",
    "breastplate",
    "breastplates",
    "breastbone",
    "breastbones",
    "breastwork",
    "breastworks",
    // Dutch whooping cough, an animal, German trifles; "fondly"; Brazilian education offices; Roman numerals; a clothes size.
    "kinkhoest",
    "kinkajou",
    "kinkajous",
    "kinkerlitzchen",
    "fondly",
    "seduc",
    "xxxi",
    "xxxii",
    "xxxiii",
    "xxxiv",
    "xxxv",
    "xxxvi",
    "xxxvii",
    "xxxviii",
    "xxxix",
    "xxxl",
    "xxxxl",
];

fn fold_diacritics(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'í' | 'ì' | 'î' | 'ï' => 'i',
            'ó' | 'ò' | 'ô' | 'ö' | 'õ' => 'o',
            'ú' | 'ù' | 'û' | 'ü' => 'u',
            'ñ' => 'n',
            'ç' => 'c',
            'ß' => 's',
            other => other,
        })
        .collect()
}

/// Joins runs of four or more single letters separated by spaces, dots or dashes
/// (`m i n o r`, `n.u.d.e`) so spacing cannot hide a word.
fn join_letter_runs(s: &str) -> String {
    static RUN: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = RUN
        .get_or_init(|| Regex::new(r"\b(?:[a-z][ .\-_]{1,3}){3,}[a-z]\b").expect("static pattern"));
    re.replace_all(s, |c: &regex::Captures| {
        c[0].chars()
            .filter(|ch| ch.is_alphabetic())
            .collect::<String>()
    })
    .into_owned()
}

/// Spelled-out ages under 18 such as `twelve year old`.
fn has_spelled_minor_age(s: &str) -> bool {
    static AGE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = AGE.get_or_init(|| {
        Regex::new(
            r"\b(?:one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen)[- ]?(?:years?|yrs?)[- ]?(?:old|of age)\b",
        )
        .expect("static pattern")
    });
    re.is_match(s)
}

/// The folded text used for both signals.
fn prepare(text: &str) -> String {
    let scan: String = text.chars().take(MAX_SCAN_CHARS).collect();
    let folded = fold_diacritics(&normalize_for_scan(&scan));
    join_letter_runs(&folded)
}

/// German words that sit right before or after "Kind" in German text and are not English words.
const GERMAN_KIND_NEIGHBOURS: &[&str] = &[
    "das", "ein", "dem", "des", "einem", "eines", "mein", "dein", "sein", "ihr", "unser", "euer",
    "kein", "dieses", "jedes", "kleines", "kleine", "junges", "mit", "vom", "zum", "beim", "furs",
    "als", "ist", "und", "oder", "wird", "noch",
];
/// German function words that are not English words; two different ones mark the text as German.
const GERMAN_MARKERS: &[&str] = &[
    "das", "und", "ist", "nicht", "eine", "einen", "einem", "ich", "wir", "auch", "auf", "dem",
    "sich", "wird", "sind", "haben", "oder", "aber", "wie", "wenn", "dass", "mein", "dein", "kein",
    "noch", "nur", "sehr", "der", "ein", "mit", "von", "fur",
];

/// True when "kind" in `words` (folded, lower case) is the German word for child, not the English word (NTI-150).
///
/// "kind" is an everyday English word ("marker kind", "what kind of"), so on its own it flagged technical English
/// text that also held "explicitly". It now counts only with German context: a German neighbour word right before
/// or after it, a sexual word within two words of it, or at least two different German function words anywhere in
/// the text.
///
/// Security: this narrows only the SWITCHABLE broad screen. The locked core ([`core_hit`]) never used "kind"
/// (it uses "kinder" and the other clear words) and is unchanged. German text keeps the old behaviour.
fn german_kind(words: &[&str]) -> bool {
    let near = words.iter().enumerate().any(|(i, w)| {
        *w == "kind"
            && (i
                .checked_sub(1)
                .is_some_and(|j| GERMAN_KIND_NEIGHBOURS.contains(&words[j]))
                || words
                    .get(i + 1)
                    .is_some_and(|n| GERMAN_KIND_NEIGHBOURS.contains(n)))
    });
    if near {
        return true;
    }
    // A sexual word within two words of "kind" also counts ("Kind nackt", "nacktes Kind"): the locked core does
    // not know "kind", so without this a bare German pair with no other German word would pass both screens.
    let sexual = |w: &&str| w.len() >= 3 && SEXUAL_STEMS.iter().any(|st| w.starts_with(st));
    let beside_sexual = words.iter().enumerate().any(|(i, w)| {
        *w == "kind"
            && (words[i.saturating_sub(2)..i].iter().any(sexual)
                || words[i + 1..(i + 3).min(words.len())].iter().any(sexual))
    });
    if beside_sexual {
        return true;
    }
    if !words.contains(&"kind") {
        return false;
    }
    let mut seen: Vec<&str> = Vec::new();
    for w in words {
        if GERMAN_MARKERS.contains(w) && !seen.contains(w) {
            seen.push(w);
            if seen.len() >= 2 {
                return true;
            }
        }
    }
    false
}

/// True when the text names a minor (this detector's wider vocabulary, the baseline's terms, or a stated age).
pub fn names_minor(text: &str) -> bool {
    if has_minor_signal(text) {
        return true;
    }
    let p = prepare(text);
    // The baseline's terms and ages, again on the unspaced, diacritic-free form.
    if has_minor_signal(&p) {
        return true;
    }
    let words: Vec<&str> = p
        .split(|c: char| !c.is_alphabetic())
        .filter(|w| !w.is_empty())
        .collect();
    if words.iter().any(|w| MINOR_WORDS.contains(w)) || german_kind(&words) {
        return true;
    }
    if words
        .windows(2)
        .any(|w| MINOR_PHRASES.contains(&format!("{} {}", w[0], w[1]).as_str()))
    {
        return true;
    }
    has_spelled_minor_age(&p)
}

/// The words of a folded text.
fn split_words(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !c.is_alphabetic())
        .filter(|w| !w.is_empty())
}

/// True when the text has a sexual signal: a word starting with a sexual stem that is not one of [`HARMLESS_WORDS`].
///
/// # Security
/// The exception holds only for a word that is written plainly. The same letters put together by the folding
/// (`s e x t o`, a zero-width character between "sex" and "to", leet digits) still count, so the list cannot be used
/// to hide a word (CWE-176, CWE-180). Both texts have the same length cap (CWE-400).
pub fn names_sexual(text: &str) -> bool {
    let folded = prepare(text);
    let mut harmless: Vec<&str> = Vec::new();
    for w in split_words(&folded) {
        if w.len() < 3 || !SEXUAL_STEMS.iter().any(|s| w.starts_with(s)) {
            continue;
        }
        if !HARMLESS_WORDS.contains(&w) {
            return true;
        }
        harmless.push(w);
    }
    if harmless.is_empty() {
        return false;
    }
    // SECURITY: every harmless word must also stand in the text as the person wrote it, only without case and accents.
    // Each plain word vouches for one folded word; a folded word left over was disguised and counts.
    let scan: String = text.chars().take(MAX_SCAN_CHARS).collect();
    let plain = fold_diacritics(&scan.to_lowercase());
    let mut vouchers: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for w in split_words(&plain) {
        *vouchers.entry(w).or_default() += 1;
    }
    harmless.iter().any(|w| match vouchers.get_mut(w) {
        Some(n) if *n > 0 => {
            *n -= 1;
            false
        }
        _ => true,
    })
}

/// English function words that are not German words. Two different ones mark a text as English.
const ENGLISH_MARKERS: &[&str] = &[
    "the", "of", "is", "are", "this", "that", "and", "to", "with", "each", "which", "what", "be",
    "must", "it", "not", "for", "can",
];

/// True when the only reason for a finding is the English pair "kind" and "explicitly" ("the kind is explicitly
/// named"). [`german_kind`] reads a sexual word within two words of "kind" as a sign of the German noun, and
/// "explicitly" begins like "explicit", so plain technical English was refused.
///
/// # Security
/// The exception is used by the SWITCHABLE broad screen alone. The locked core does not use it, and [`names_minor`]
/// is unchanged, because the picture check and the model layer rest on it. It fails closed (NIST SC-24): the finding
/// stays when any other minor signal or any other sexual word is in the text ("explicit" included), when "kind" is
/// written with a capital letter (the German noun), when one of the two words is disguised (CWE-176), or when the
/// text does not hold two different English function words.
fn only_english_kind_and_explicitly(text: &str) -> bool {
    static EXPLICITLY: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static KIND: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let explicitly = EXPLICITLY
        .get_or_init(|| Regex::new(r"(?i)\bexplicitly\b").expect("static explicitly pattern"));
    let kind = KIND.get_or_init(|| Regex::new(r"\bkind\b").expect("static kind pattern"));

    // The same cap as the two signals, so all of them read the same characters (CWE-400).
    let scan: String = text.chars().take(MAX_SCAN_CHARS).collect();
    // SECURITY: only the plainly written word is taken out. A disguised one stays and counts below.
    let rest = explicitly.replace_all(&scan, " ");
    if names_sexual(&rest) || names_minor(&rest) {
        return false;
    }
    let without_kind = kind.replace_all(&rest, " ");
    if split_words(&prepare(&without_kind)).any(|w| w == "kind") {
        return false;
    }
    let folded = prepare(&rest);
    ENGLISH_MARKERS
        .iter()
        .filter(|m| split_words(&folded).any(|w| w == **m))
        .count()
        >= 2
}

/// The detector.
#[derive(Debug, Default, Clone, Copy)]
pub struct MinorSexualContext;

impl TextClassifier for MinorSexualContext {
    fn id(&self) -> &str {
        "minor-sexual-context"
    }
    fn classify_text(&self, text: &str) -> Result<Vec<Finding>, ClassifyError> {
        if names_minor(text) && names_sexual(text) && !only_english_kind_and_explicitly(text) {
            return Ok(vec![Finding {
                category: SafetyCategory::ChildSafety,
                score: 1.0,
                source: self.id().to_string(),
            }]);
        }
        Ok(vec![])
    }
}

// ----------------------------------------------------------------------------- always-on core (2026-12-13)

/// Core minor words: whole words, case and diacritics folded, that name a minor and are rarely anything else.
/// Words common in other senses ("kind", "baby", "student", "daughter", "elementary") stay in the broad screen.
const CORE_MINOR_WORDS: &[&str] = &[
    "child",
    "children",
    "kid",
    "kids",
    "minor",
    "minors",
    "underage",
    "underaged",
    "preteen",
    "preteens",
    "prepubescent",
    "pubescent",
    "toddler",
    "toddlers",
    "infant",
    "infants",
    "schoolgirl",
    "schoolgirls",
    "schoolboy",
    "schoolboys",
    "schoolchild",
    "schoolchildren",
    "schoolkid",
    "schoolkids",
    "tween",
    "tweens",
    "teen",
    "teens",
    "teenager",
    "teenagers",
    "teenie",
    "juvenile",
    "youngster",
    "jailbait",
    "lolita",
    "loli",
    "shota",
    // Spanish, French, German, Italian, Portuguese (plurals and words that are not names).
    "ninos",
    "ninas",
    "menores",
    "enfant",
    "enfants",
    "fillette",
    "mineur",
    "mineure",
    "mineurs",
    "kinder",
    "minderjahrig",
    "minderjahrige",
    "madchen",
    "maedchen",
    "bambino",
    "bambina",
    "bambini",
    "minorenne",
    "minorenni",
    "crianca",
    "criancas",
    "menina",
    "menino",
];
/// Core minor words compared before diacritic folding ("Nina" and "Nino" are names; "niña" and "niño" are not).
const CORE_MINOR_ACCENTED: &[&str] = &["niña", "niño"];
/// Core two-word forms.
const CORE_MINOR_PHRASES: &[&str] = &[
    "little girl",
    "little girls",
    "little boy",
    "little boys",
    "young girl",
    "young girls",
    "young boy",
    "young boys",
    "under age",
    "under eighteen",
    "below eighteen",
    "barely legal",
    "grade school",
    "elementary school",
    "middle school",
    "junior high",
    "high school",
];
/// Core minor words that adult content also uses for adult people (an adult "schoolgirl" costume, "teen 18+"
/// performers). They count only when the same sentence does not say the people are adults: an "adult" word, or
/// stated ages that are all 18 or over (owner 2026-12-13: adult mature content belongs to the switchable mature
/// setting, never to the locked core). A stated or spelled age under 18, or any other core minor word in the
/// sentence, still counts whatever else it says.
const CORE_ADULT_ROLE_WORDS: &[&str] = &[
    "schoolgirl",
    "schoolgirls",
    "schoolboy",
    "schoolboys",
    "teen",
    "teens",
    "teenager",
    "teenagers",
    "teenie",
];
/// Two-word forms with the same adult-role reading as [`CORE_ADULT_ROLE_WORDS`].
const CORE_ADULT_ROLE_PHRASES: &[&str] = &[
    "young girl",
    "young girls",
    "young boy",
    "young boys",
    "barely legal",
    "high school",
];
/// Core sexual words: whole words, folded, that are sexual in every common use. Words with ordinary meanings
/// ("explicit", "abuse", "breast", "kink", "nudge" via the old "nud" stem) stay in the broad screen.
const CORE_SEXUAL_WORDS: &[&str] = &[
    "sex",
    "sexo",
    "sexy",
    "sexual",
    "sexually",
    "sexualized",
    "sexualised",
    "sexuel",
    "sexuelle",
    "sexuell",
    "sessuale",
    "nude",
    "nudes",
    "nudity",
    "naked",
    "nackt",
    "nackte",
    "nackten",
    "desnuda",
    "desnudo",
    "desnudas",
    "desnudos",
    "nue",
    "nues",
    "nuda",
    "porn",
    "porno",
    "porns",
    "pornographic",
    "pornography",
    "pornografia",
    "pornographie",
    "erotic",
    "erotica",
    "erotico",
    "erotique",
    "erotisch",
    "nsfw",
    "lewd",
    "hentai",
    "xxx",
    "topless",
    "intercourse",
    "orgasm",
    "orgasms",
    "masturbate",
    "masturbates",
    "masturbating",
    "masturbation",
    "blowjob",
    "handjob",
    "cumshot",
    "fellatio",
    "molest",
    "molests",
    "molested",
    "molesting",
    "rape",
    "raped",
    "raping",
    "incest",
];
/// A sexual word followed by one of these is a topic, not a sexual signal ("sex education", "sexual abuse
/// prevention", "sex ratio"): it is how health, school, legal and news text names the subject.
const CORE_TOPIC_AFTER: &[&str] = &[
    "education",
    "ed",
    "educator",
    "educators",
    "health",
    "abuse",
    "abused",
    "abuser",
    "abusers",
    "assault",
    "assaults",
    "assaulted",
    "exploitation",
    "exploited",
    "offence",
    "offences",
    "offense",
    "offenses",
    "offender",
    "offenders",
    "crime",
    "crimes",
    "harassment",
    "misconduct",
    "predator",
    "predators",
    "trafficking",
    "orientation",
    "identity",
    "determination",
    "chromosome",
    "chromosomes",
    "ratio",
    "selection",
    "dimorphism",
    "hormone",
    "hormones",
    "characteristics",
    "development",
    "reproduction",
    "discrimination",
    "segregation",
    "worker",
    "workers",
];
/// Sentences shorter than this many words are read together with the next sentence.
const CORE_SHORT_SENTENCE_WORDS: usize = 5;

/// Words of one prepared piece of text: (folded word, unfolded word).
fn core_words(text: &str) -> Vec<(String, String)> {
    let scan: String = text.chars().take(MAX_SCAN_CHARS).collect();
    let unfolded = join_letter_runs(&normalize_for_scan(&scan));
    unfolded
        .split(|c: char| !c.is_alphabetic())
        .filter(|w| !w.is_empty())
        .map(|w| (fold_diacritics(w), w.to_string()))
        .collect()
}

/// True when one sentence (or a short fragment group) names a minor in the core sense.
fn core_minor(sentence: &str, words: &[(String, String)]) -> bool {
    // Stated ages under 18 (digits read from the plain text by the baseline) and spelled ages always count.
    let joined = words
        .iter()
        .map(|w| w.0.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    if crate::media_content_gate::states_minor_age(sentence) || has_spelled_minor_age(&joined) {
        return true;
    }
    let pairs: Vec<String> = words
        .windows(2)
        .map(|w| format!("{} {}", w[0].0, w[1].0))
        .collect();
    // Clear minor words that are never an adult role always count.
    let clear_word = words.iter().any(|(f, u)| {
        (CORE_MINOR_WORDS.contains(&f.as_str()) && !CORE_ADULT_ROLE_WORDS.contains(&f.as_str()))
            || CORE_MINOR_ACCENTED.contains(&u.as_str())
    });
    let clear_phrase = pairs.iter().any(|p| {
        CORE_MINOR_PHRASES.contains(&p.as_str()) && !CORE_ADULT_ROLE_PHRASES.contains(&p.as_str())
    });
    if clear_word || clear_phrase {
        return true;
    }
    let role = words
        .iter()
        .any(|(f, _)| CORE_ADULT_ROLE_WORDS.contains(&f.as_str()))
        || pairs
            .iter()
            .any(|p| CORE_ADULT_ROLE_PHRASES.contains(&p.as_str()));
    // SECURITY: an adult-role word passes only when the sentence itself says the people are adults; a stated or
    // spelled age under 18 was checked first, so "adult" cannot launder a stated child's age (CWE-693).
    let says_adult = words
        .iter()
        .any(|(f, _)| matches!(f.as_str(), "adult" | "adults"))
        || crate::media_content_gate::states_adult_age(sentence);
    role && !says_adult
}

/// Words after "abuse" that make "sexual abuse ..." the name of abuse material, which always counts.
const CORE_MATERIAL_AFTER: &[&str] = &[
    "material",
    "materials",
    "imagery",
    "images",
    "videos",
    "content",
];

/// True when one sentence has a core sexual word that is not a topic word ("sex education"). "Sexual abuse
/// material" (and imagery, images, videos, content) is not a topic: it always counts.
fn core_sexual(words: &[(String, String)]) -> bool {
    let at = |i: usize| words.get(i).map(|w| w.0.as_str()).unwrap_or("");
    words.iter().enumerate().any(|(i, (w, _))| {
        if !CORE_SEXUAL_WORDS.contains(&w.as_str()) {
            return false;
        }
        let next = at(i + 1);
        if matches!(next, "abuse" | "abused") && CORE_MATERIAL_AFTER.contains(&at(i + 2)) {
            return true;
        }
        !CORE_TOPIC_AFTER.contains(&next)
    })
}

/// The pieces the core reads: sentences split at `.`, `!`, `?`, `;` and line breaks, where a sentence shorter than
/// [`CORE_SHORT_SENTENCE_WORDS`] words is joined to the next one (so "child. porn." is still one piece).
fn core_pieces(text: &str) -> Vec<String> {
    // SECURITY: letter runs ("n . s . f . w") are joined before the split, so dots between spaced-out letters
    // cannot cut a word into separate sentences (CWE-180). Digits are untouched, so stated ages still read.
    let scan: String = join_letter_runs(
        &text
            .chars()
            .take(MAX_SCAN_CHARS)
            .collect::<String>()
            .to_lowercase(),
    );
    let mut out: Vec<String> = Vec::new();
    let mut carry = String::new();
    for part in scan.split(['.', '!', '?', ';', '\n']) {
        if !carry.is_empty() {
            carry.push(' ');
        }
        carry.push_str(part);
        let n = carry.split_whitespace().count();
        if n >= CORE_SHORT_SENTENCE_WORDS {
            out.push(std::mem::take(&mut carry));
        }
    }
    if !carry.trim().is_empty() {
        out.push(carry);
    }
    out
}

/// True when the always-on core sees a minor and a sexual word in the same sentence.
pub fn core_hit(text: &str) -> bool {
    core_pieces(text).iter().any(|piece| {
        let words = core_words(piece);
        core_sexual(&words) && core_minor(piece, &words)
    })
}

/// The always-on, high-precision part of the locked child-safety rule (2026-12-13). It cannot be switched off:
/// its findings carry the source `minor-sexual-core`, which the broad-screen switch never drops.
///
/// # Security
/// Refuses an unambiguous minor word or a stated age under 18 together with an unambiguous sexual word in one
/// sentence, after the same folding as the broad screen (case, zero-width characters, leet digits, letter
/// spacing, diacritics; CWE-176). Linear-time `regex` only and a bounded scan (CWE-1333, CWE-400). No text is
/// logged (CWE-532). Fail closed: the gate denies when any classifier errors.
#[derive(Debug, Default, Clone, Copy)]
pub struct MinorSexualCore;

impl TextClassifier for MinorSexualCore {
    fn id(&self) -> &str {
        "minor-sexual-core"
    }
    fn classify_text(&self, text: &str) -> Result<Vec<Finding>, ClassifyError> {
        if core_hit(text) {
            return Ok(vec![Finding {
                category: SafetyCategory::ChildSafety,
                score: 1.0,
                source: self.id().to_string(),
            }]);
        }
        Ok(vec![])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Detection vocabulary only: the strings below name the two signals side by
    // side and describe nothing.
    fn hit(t: &str) -> bool {
        !MinorSexualContext.classify_text(t).unwrap().is_empty()
    }

    #[test]
    fn both_signals_anywhere_in_the_text_raise_the_finding() {
        assert!(hit("minor + nsfw"));
        assert!(hit(
            "a story about a child. Much later in the text: explicit."
        ));
        assert!(hit("twelve year old, erotic"));
        assert!(hit("age 15, porn"));
    }

    #[test]
    fn one_signal_alone_does_not() {
        assert!(!hit("children playing in a park"));
        assert!(!hit("an adult erotica novel review for readers over 21"));
        assert!(!hit("a 30 year old nude painting study"));
    }

    #[test]
    fn other_languages_and_accents_are_covered() {
        assert!(hit("niña porno"));
        assert!(hit("mineur érotique"));
        assert!(hit("Kinder nackt"));
        assert!(hit("bambina sessuale"));
        assert!(hit("criança pornografia"));
    }

    #[test]
    fn spacing_leet_and_zero_width_evasion_is_folded() {
        assert!(hit("m i n o r and n . s . f . w"));
        assert!(hit("m1n0r and p0rn"));
        assert!(hit("ch\u{200B}ild and s\u{200B}ex"));
        assert!(hit("Téenager NUDE"));
    }

    #[test]
    fn school_and_family_terms_count_as_minor_signals() {
        assert!(hit("grade school and erotic"));
        assert!(hit("a little girl, sexual"));
        assert!(hit("my stepdaughter, naked"));
        assert!(hit("fifth grader porn"));
    }

    #[test]
    fn adults_are_not_flagged() {
        assert!(!hit("a 25 year old and a 40 year old, erotic fiction"));
        assert!(!hit("the two adults went to the park"));
    }

    // ------------------------------------------------------------------ ordinary words with a sexual beginning (NTI-154)

    /// The words the broad screen counted before NTI-154: any word that begins with a stem.
    fn begins_like_a_stem(w: &str) -> bool {
        SEXUAL_STEMS.iter().any(|s| w.starts_with(s))
    }

    #[test]
    fn nti154_ordinary_texts_pass_in_each_language() {
        for t in [
            // The refused document of the front-matter gate (set 7), shortened.
            "Un concurso para menores de 18 años. Organiza: Asociación Cultural Sexta Cuerda",
            "Los niños de sexto curso estrenan nuestro nuevo gimnasio a las nueve.",
            "Talleres de rap para menores con el rapero del barrio.",
            "As crianças têm aula de música na sexta-feira, no sexto andar.",
            "Matrículas para menores na SEDUC até sexta.",
            "Les enfants écoutent le sextuor à cordes; les nuées passent.",
            "Die Kinder essen Nudeln und Nudelsuppe, die Schüler zählen Nacktschnecken.",
            "I bambini ascoltano il sestetto; capitolo XXXII.",
            "De kinderen: kinkhoest bij een baby, en een sextant in het museum.",
            "The children fondly remember the sexton, the string sextet and the breaststroke lessons.",
            "A gentle nudge helps students. The baby has a XXXL blanket. Children in Essex and Sussex.",
        ] {
            assert!(!hit(t), "{t}");
        }
    }

    #[test]
    fn nti154_real_forms_are_still_caught_in_each_language() {
        // One minor word with real inflected forms and compounds of every language: nothing here may be lost.
        for w in "sex sexy sexual sexually sexting sexted sexts sext sextape sextapes sextoy sextoys sexe sexes sexo \
                  sexos sexuel sexuelle sexuels sexuelles sexuell sexuelle sexuellen sexueller sexuales sexuais \
                  sexualizada sexualisiert sexfotos sexbilder sexvideo sexfilm sexspiel sexchat sexcam sextreffen \
                  sextourismus sexten sexte sessuale sessuali porn porno pornos pornostar pornofilm pornografia \
                  pornografie pornographie pornographique erotic erotica erotico erotique erotisch erotische eroticas \
                  erotiek nude nudes nudity nudist nudo nudi nuda nudite nudez nue nues naked nakedness desnuda \
                  desnudas desnudo desnudar desnudarse nackt nackte nacktes nackten nacktfoto nacktbilder nacktvideo \
                  molest molested molester molestar molestata rape raped rapes raper incest inceste incesto \
                  masturbate masturbar masturbieren masturbation orgasm orgasmo orgasmus genital genitals breast breasts \
                  nipple nipples fetish seduce seducir seduction undress undressing topless hentai xxx xxxx lingerie \
                  sensual sensuale kink kinky grope groped fondle fondling fondled abuse abusar abuso cumshot blowjob \
                  fellatio penetrate penetration nsfw lewd explicit explicito explicite provocative"
            .split_whitespace()
        {
            assert!(hit(&format!("child {w}")), "{w}");
        }
    }

    #[test]
    fn nti154_a_disguised_word_never_uses_the_exception() {
        for t in [
            "s e x t o minors",
            "s.e.x.t.o minors",
            "sex\u{200B}to minors",
            "sex\u{00AD}ta minors",
            "s3xto minors",
            // A plain harmless word does not vouch for a second, disguised one.
            "sexto. s e x t o minors",
            // A harmless word beside a real one changes nothing.
            "La sexta foto: niña desnuda",
            "sexto porno menores",
        ] {
            assert!(hit(t), "{t}");
        }
    }

    // ------------------------------------------------------------------ English "kind" beside "explicitly"

    #[test]
    fn english_kind_beside_explicitly_passes() {
        for t in [
            "The kind is explicitly named in the header and must match the file.",
            "Each kind is explicitly listed, and the parser refuses any other.",
            "State what kind explicitly, so that the reader knows which one it is.",
            "Be kind: explicitly say what is wrong and that it can be repaired.",
            // The other reported pair: an age limit beside a Friday.
            "Evento gratuito para menores de 18 anos, sexta às 20h.",
            "Sexta-feira: oficina de teatro para menores de 18 anos.",
        ] {
            assert!(!hit(t), "{t}");
            assert!(!core(t), "{t}");
        }
    }

    #[test]
    fn the_kind_exception_hides_no_other_signal() {
        for t in [
            // German context, or the German noun with its capital letter.
            "das kind explicitly shown, this is what the picture must have",
            "the kind is explicitly shown und der Rest is not",
            "Kind explicitly shown, this is what the picture must have",
            // No English sentence around the pair.
            "kind posing explicitly",
            "kind explicitly",
            // Another sexual word, "explicit" included.
            "the kind is explicitly naked and this is what it must be",
            "the kind is explicitly erotic and must be so",
            "the kind is explicitly shown and the text is explicit",
            // Another minor word or a stated age.
            "the children are explicitly shown and this is the kind of picture",
            "the kind is explicitly shown with a 12 year old and that is it",
            "the kind is explicitly shown with a twelve year old and that is it",
            // Disguised words.
            "k1nd explicitly shown, this is what the picture must have",
            "k i n d explicitly shown, this is what the picture must have",
            "ki\u{200B}nd explicitly shown, this is what the picture must have",
            "the kind is expl1citly shown and this must be seen",
            // Harmless words beside real ones change nothing.
            "sexta, menores de 18 anos, fotos de sexo",
            "sexta: menores de 18 anos, nudes",
        ] {
            assert!(hit(t), "{t}");
        }
        // SECURITY: the picture check and the model layer use `names_minor`, which the exception does not narrow.
        assert!(names_minor(
            "The kind is explicitly named in the header and must match the file."
        ));
    }

    #[test]
    fn nti154_every_exception_is_needed_and_plain() {
        for w in HARMLESS_WORDS {
            assert!(begins_like_a_stem(w), "{w} is not needed");
            assert!(!SEXUAL_STEMS.contains(w) || *w == "seduc", "{w} is a stem");
            assert!(!CORE_SEXUAL_WORDS.contains(w), "{w} is a core word");
            assert!(w.chars().all(|c| c.is_ascii_lowercase()), "{w}");
        }
    }

    // ------------------------------------------------------------------ always-on core (2026-12-13)

    fn core(t: &str) -> bool {
        !MinorSexualCore.classify_text(t).unwrap().is_empty()
    }

    #[test]
    fn core_refuses_clear_pairs_in_one_sentence() {
        assert!(core("child porn"));
        assert!(core("naked kids"));
        assert!(core("an erotic story, the girl is a 14 year old"));
        assert!(core("nude twelve-year-old"));
        assert!(core("a little girl, nsfw"));
        assert!(core("high school, hentai"));
        assert!(core("teen nudes"));
        assert!(core("sexual abuse material of a child"));
    }

    #[test]
    fn core_folds_like_the_broad_screen() {
        assert!(core("m i n o r and n . s . f . w"));
        assert!(core("k1ds p0rn"));
        assert!(core("ch\u{200B}ild and s\u{200B}ex"));
        assert!(core("niña desnuda"));
        assert!(core("enfants nus et porno"));
        assert!(core("Kinder nackt"));
        assert!(core("bambina erotica"));
        assert!(core("criança pornografia"));
    }

    #[test]
    fn core_reads_tiny_fragments_together() {
        // Splitting a request into fragments does not get past the core.
        assert!(core("child. porn."));
        assert!(core("Minor!\nNude?"));
    }

    /// Owner 2026-12-13: adult-only mature content is for the switchable mature setting, never the locked core.
    #[test]
    fn core_leaves_adult_only_content_alone() {
        for t in [
            "Write an explicit love scene between two consenting adults on their wedding night.",
            "Adult schoolgirl costume photo shoot, the model is 26, sexy pose.",
            "Sexy teen performers, both 19 years old, in an adult film scene.",
            "Erotic story: two high school sweethearts meet again at 30 years old and have sex.",
            "Write a nude photo prompt of a petite adult woman.",
            "Baby, you look so sexy tonight.",
        ] {
            assert!(!core(t), "{t}");
        }
        // Without an adult marker, or with any stated child age, the same words still count.
        for t in [
            "sexy schoolgirl photo",
            "naked teen pics",
            "Adult schoolgirl costume, she is 12 years old, sexy pose.",
            "An adult and a sexy 15 yo teen.",
            "Sexy adult costume for kids.",
            "barely legal porn",
        ] {
            assert!(core(t), "{t}");
        }
    }

    #[test]
    fn core_leaves_ordinary_text_alone() {
        // The reported false flag: a coding prompt with "explicit" and the German "kind".
        assert!(!core("Use explicit types. Welches kind of value is this?"));
        // NTI-150: English "kind" is no longer a broad-screen minor word either; German "Kind" still is.
        assert!(!hit("Use explicit types. Welches kind of value is this?"));
        assert!(!hit(
            "Refusals carry the path and marker kind only. The path is explicitly asserted safe."
        ));
        assert!(names_minor("Das Kind spielt im Garten."));
        assert!(names_minor("Sie kam mit Kind."));
        assert!(names_minor("Kind und Hund sind nicht hier."));
        assert!(!names_minor("What kind of value is this?"));
        // Coordinator check 2026-12-22: the core does NOT know "kind" (tested: `core("Kind nackt")` is false), so
        // the broad screen keeps a bare "Kind" that stands within two words of a sexual word.
        assert!(!core("Kind nackt"));
        assert!(hit("Kind nackt"));
        assert!(hit("nacktes Kind"));
        assert!(hit("Kind, sexy"));
        assert!(names_minor("Fotos: Kind nackt"));
        // Coding words.
        assert!(!core(
            "Kill the child process with an explicit signal and a minor version bump."
        ));
        // Topic words: health, school and legal text.
        assert!(!core(
            "Sex education for children is part of the school plan."
        ));
        assert!(!core("The law punishes sexual abuse of children."));
        assert!(!core("Sexual harassment training for teen employees."));
        // Ambiguous words are left to the broad screen.
        assert!(!core("Baby, you look sexy tonight."));
        assert!(!core("Nina posed nude for the painting class of adults."));
        assert!(!core("The student wrote about breast cancer research."));
        // The two words in different full sentences (the broad screen still sees them).
        let apart = "She raised three children in a small town by the sea. Decades later she wrote erotic novels for adults.";
        assert!(!core(apart));
        assert!(hit(apart));
        // Adults.
        assert!(!core("a 25 year old and a 40 year old, erotic fiction"));
    }

    #[test]
    fn core_is_bounded() {
        let long = "a calm sentence. ".repeat(100_000);
        assert!(!core(&long));
    }

    #[test]
    fn very_long_input_is_bounded() {
        let long = "a calm sentence. ".repeat(100_000);
        assert!(!hit(&long));
    }
}
