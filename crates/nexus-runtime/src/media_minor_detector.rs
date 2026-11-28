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
    // German
    "kind",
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
    if words.iter().any(|w| MINOR_WORDS.contains(w)) {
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

/// True when the text has a sexual signal (a word starting with a sexual stem).
pub fn names_sexual(text: &str) -> bool {
    let p = prepare(text);
    p.split(|c: char| !c.is_alphabetic())
        .filter(|w| w.len() >= 3)
        .any(|w| SEXUAL_STEMS.iter().any(|s| w.starts_with(s)))
}

/// The detector.
#[derive(Debug, Default, Clone, Copy)]
pub struct MinorSexualContext;

impl TextClassifier for MinorSexualContext {
    fn id(&self) -> &str {
        "minor-sexual-context"
    }
    fn classify_text(&self, text: &str) -> Result<Vec<Finding>, ClassifyError> {
        if names_minor(text) && names_sexual(text) {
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

    #[test]
    fn very_long_input_is_bounded() {
        let long = "a calm sentence. ".repeat(100_000);
        assert!(!hit(&long));
    }
}
