// =============================================================================
// File: crates/nexus-runtime/src/ogec_g2p.rs
// Purpose: OGEC-6c native English grapheme-to-phoneme conversion for the VITS
//          voice (`ogec_vits.rs`). The model was trained on eSpeak NG's IPA
//          output; NEXUS must not depend on eSpeak NG (GPL-3, external
//          program), so this module produces eSpeak-style IPA itself:
//            1. normalise the text (lower case, numbers and a few
//               abbreviations spelled out, symbols named);
//            2. look every word up in the CMU Pronouncing Dictionary
//               (`cmudict.dict`, BSD-2-Clause, installed next to the model);
//            3. map ARPAbet to the IPA symbols eSpeak uses for US English
//               (stress mark right before the stressed vowel, unstressed
//               function words, flapped t, r-coloured schwa);
//            4. words not in the dictionary go through small spelling rules.
// Inputs:  untrusted text (already through the content gate) and a
//          dictionary file the person installed.
// Outputs: an IPA string with the punctuation kept (the VITS tokenizer drops
//          anything else).
// Security controls:
//   - CWE-400: text at most `MAX_TEXT_CHARS` characters, words at most
//     `MAX_WORD_CHARS`, numbers at most 12 digits (longer digit runs are read
//     digit by digit), dictionary file at most 8 MiB and 200 000 entries.
//   - CWE-20: only ASCII letters, digits, apostrophes and a fixed punctuation
//     set reach the converter; every other character becomes a space. No
//     regular expressions (no ReDoS, CWE-1333).
//   - CWE-532: nothing here logs the text.
// Dependencies: std only.
// =============================================================================

use std::collections::HashMap;
use std::path::Path;

/// Longest text converted in one call.
pub const MAX_TEXT_CHARS: usize = 2000;
/// Longer "words" are skipped (they are not speech).
pub const MAX_WORD_CHARS: usize = 48;
/// Dictionary file name inside the model folder.
pub const DICT_FILE: &str = "cmudict.dict";
const MAX_DICT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_DICT_ENTRIES: usize = 200_000;

/// Words eSpeak reads without stress inside a sentence.
const UNSTRESSED: &[&str] = &[
    "a", "an", "the", "and", "or", "but", "nor", "of", "to", "in", "on", "at", "by", "for", "with",
    "from", "as", "is", "am", "are", "was", "were", "be", "been", "it", "its", "i", "me", "my",
    "we", "us", "our", "you", "your", "he", "him", "his", "she", "her", "they", "them", "their",
    "than", "that", "so", "do", "does", "has", "have", "had", "will", "would", "can", "could",
    "shall", "should", "may", "might", "must", "if", "into", "onto", "upon",
];

/// The pronouncing dictionary (first pronunciation of each word).
pub struct G2p {
    dict: HashMap<String, Vec<String>>,
}

impl G2p {
    /// Load `<dir>/cmudict.dict`.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let path = dir.join(DICT_FILE);
        let meta = std::fs::metadata(&path).map_err(|_| format!("missing {DICT_FILE}"))?;
        if !meta.is_file() || meta.len() > MAX_DICT_BYTES {
            return Err(format!("{DICT_FILE} too large or not a file"));
        }
        let text =
            std::fs::read_to_string(&path).map_err(|_| format!("{DICT_FILE} is not UTF-8"))?;
        Self::from_text(&text)
    }

    /// Parse dictionary lines: `word PH1 PH2 ...`, optional `word(2)`
    /// variants (skipped) and `# comments` at the end of a line.
    pub fn from_text(text: &str) -> Result<Self, String> {
        let mut dict = HashMap::new();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let mut parts = line.split_whitespace();
            let Some(word) = parts.next() else { continue };
            if word.contains('(') || word.len() > MAX_WORD_CHARS {
                continue;
            }
            let phones: Vec<String> = parts
                .filter(|p| {
                    p.len() <= 3
                        && p.chars()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                })
                .map(str::to_string)
                .collect();
            if phones.is_empty() {
                continue;
            }
            if dict.len() >= MAX_DICT_ENTRIES {
                return Err(format!("{DICT_FILE} has too many entries"));
            }
            dict.entry(word.to_ascii_lowercase()).or_insert(phones);
        }
        if dict.is_empty() {
            return Err(format!("{DICT_FILE} has no entries"));
        }
        Ok(Self { dict })
    }

    /// Number of words in the dictionary.
    pub fn len(&self) -> usize {
        self.dict.len()
    }

    /// True when the dictionary is empty (never after a successful load).
    pub fn is_empty(&self) -> bool {
        self.dict.is_empty()
    }

    /// Text -> eSpeak-style IPA with punctuation.
    pub fn phonemize(&self, text: &str) -> String {
        let mut out = String::new();
        for tok in tokens(&normalize(text)) {
            match tok {
                Tok::Punct(p) => {
                    while out.ends_with(' ') {
                        out.pop();
                    }
                    out.push(p);
                    out.push(' ');
                }
                Tok::Word(w) => {
                    if w.len() > MAX_WORD_CHARS {
                        continue;
                    }
                    let ipa = self.word(&w);
                    if !ipa.is_empty() {
                        out.push_str(&ipa);
                        out.push(' ');
                    }
                }
            }
        }
        out.trim_end().to_string()
    }

    fn word(&self, w: &str) -> String {
        let unstressed = UNSTRESSED.contains(&w);
        if let Some(ph) = self.dict.get(w) {
            return arpabet_to_ipa(ph, unstressed);
        }
        // Possessive or contraction not listed: base word + s/z.
        if let Some(base) = w.strip_suffix("'s") {
            if let Some(ph) = self.dict.get(base) {
                let mut ph = ph.clone();
                let last = ph.last().map(String::as_str).unwrap_or("");
                let voiceless = ["P", "T", "K", "F", "TH"].contains(&last);
                ph.push(if voiceless { "S".into() } else { "Z".into() });
                return arpabet_to_ipa(&ph, unstressed);
            }
        }
        let clean: String = w.chars().filter(|c| c.is_ascii_alphabetic()).collect();
        if clean.len() != w.len() {
            if let Some(ph) = self.dict.get(&clean) {
                return arpabet_to_ipa(ph, unstressed);
            }
        }
        spell_rules(&clean)
    }
}

// ---- normalisation ----------------------------------------------------------

enum Tok {
    Word(String),
    Punct(char),
}

/// Lower case, symbols named, abbreviations and numbers spelled out; any
/// character outside the allow-list becomes a space (CWE-20).
fn normalize(text: &str) -> String {
    let text: String = text.chars().take(MAX_TEXT_CHARS).collect();
    let mut s = String::with_capacity(text.len() + 16);
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_digit() {
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_digit()
                    || (chars[i] == ',' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit()))
            {
                i += 1;
            }
            let digits: String = chars[start..i]
                .iter()
                .filter(|c| c.is_ascii_digit())
                .collect();
            s.push(' ');
            s.push_str(&number_words(&digits));
            // Decimal part: "3.14" -> "three point one four".
            if i + 1 < chars.len() && chars[i] == '.' && chars[i + 1].is_ascii_digit() {
                s.push_str(" point");
                i += 1;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    s.push(' ');
                    s.push_str(ONES[(chars[i] as u8 - b'0') as usize]);
                    i += 1;
                }
            }
            s.push(' ');
            continue;
        }
        match c {
            'a'..='z' | 'A'..='Z' => s.push(c.to_ascii_lowercase()),
            '\'' | '\u{2019}' => s.push('\''),
            ',' | '.' | '!' | '?' | ';' | ':' => s.push(c),
            '&' => s.push_str(" and "),
            '%' => s.push_str(" percent "),
            '+' => s.push_str(" plus "),
            '@' => s.push_str(" at "),
            '-' | '\u{2014}' | '\u{2013}' => s.push(' '),
            _ => s.push(' '),
        }
        i += 1;
    }
    // Abbreviations (whole words followed by a period).
    let mut out = String::with_capacity(s.len());
    for (n, piece) in s.split(' ').enumerate() {
        if n > 0 {
            out.push(' ');
        }
        let rep = match piece {
            "mr." => "mister",
            "mrs." => "missus",
            "ms." => "miz",
            "dr." => "doctor",
            "st." => "saint",
            "vs." => "versus",
            "etc." => "et cetera",
            "e.g." => "for example",
            "i.e." => "that is",
            _ => piece,
        };
        out.push_str(rep);
    }
    out
}

fn tokens(s: &str) -> Vec<Tok> {
    let mut v = vec![];
    let mut cur = String::new();
    let flush = |cur: &mut String, v: &mut Vec<Tok>| {
        let w = cur.trim_matches('\'').to_string();
        if !w.is_empty() {
            v.push(Tok::Word(w));
        }
        cur.clear();
    };
    for c in s.chars() {
        match c {
            'a'..='z' | '\'' => cur.push(c),
            ',' | '.' | '!' | '?' | ';' | ':' => {
                flush(&mut cur, &mut v);
                v.push(Tok::Punct(c));
            }
            _ => flush(&mut cur, &mut v),
        }
    }
    flush(&mut cur, &mut v);
    v
}

const ONES: [&str; 20] = [
    "zero",
    "one",
    "two",
    "three",
    "four",
    "five",
    "six",
    "seven",
    "eight",
    "nine",
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
];
const TENS: [&str; 10] = [
    "", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety",
];

fn below_thousand(n: u64) -> String {
    let mut parts = vec![];
    if n >= 100 {
        parts.push(format!("{} hundred", ONES[(n / 100) as usize]));
    }
    let r = n % 100;
    if r >= 20 {
        let t = TENS[(r / 10) as usize];
        if r.is_multiple_of(10) {
            parts.push(t.to_string());
        } else {
            parts.push(format!("{t} {}", ONES[(r % 10) as usize]));
        }
    } else if r > 0 || n == 0 {
        parts.push(ONES[r as usize].to_string());
    }
    parts.join(" ")
}

/// Digits -> words. More than 12 digits are read one by one (CWE-400: no
/// huge number formatting).
fn number_words(digits: &str) -> String {
    if digits.is_empty() {
        return String::new();
    }
    if digits.len() > 12 {
        return digits
            .chars()
            .map(|c| ONES[(c as u8 - b'0') as usize])
            .collect::<Vec<_>>()
            .join(" ");
    }
    let n: u64 = digits.parse().unwrap_or(0);
    if n == 0 {
        return "zero".into();
    }
    let mut parts = vec![];
    for (scale, name) in [
        (1_000_000_000u64, "billion"),
        (1_000_000, "million"),
        (1_000, "thousand"),
    ] {
        if !(n / scale).is_multiple_of(1000) {
            parts.push(format!("{} {name}", below_thousand(n / scale % 1000)));
        }
    }
    if !n.is_multiple_of(1000) {
        parts.push(below_thousand(n % 1000));
    }
    parts.join(" ")
}

// ---- ARPAbet -> eSpeak IPA ----------------------------------------------------

fn is_vowel(p: &str) -> bool {
    p.chars().last().is_some_and(|c| c.is_ascii_digit())
}

fn base_vowel_ipa(base: &str, stress: u8, next: Option<&str>) -> &'static str {
    match (base, stress) {
        ("AA", _) => "ɑː",
        ("AE", _) => "æ",
        ("AH", 0) => "ə",
        ("AH", _) => "ʌ",
        ("AO", _) if next == Some("R") => "oː",
        ("AO", _) => "ɔː",
        ("AW", _) => "aʊ",
        ("AY", _) => "aɪ",
        ("EH", _) => "ɛ",
        ("ER", 0) => "ɚ",
        ("ER", _) => "ɜː",
        ("EY", _) => "eɪ",
        ("IH", _) => "ɪ",
        ("IY", 0) => "i",
        ("IY", _) => "iː",
        ("OW", _) => "oʊ",
        ("OY", _) => "ɔɪ",
        ("UH", _) => "ʊ",
        ("UW", _) => "uː",
        _ => "",
    }
}

fn consonant_ipa(p: &str) -> &'static str {
    match p {
        "B" => "b",
        "CH" => "tʃ",
        "D" => "d",
        "DH" => "ð",
        "F" => "f",
        "G" => "ɡ",
        "HH" => "h",
        "JH" => "dʒ",
        "K" => "k",
        "L" => "l",
        "M" => "m",
        "N" => "n",
        "NG" => "ŋ",
        "P" => "p",
        "R" => "ɹ",
        "S" => "s",
        "SH" => "ʃ",
        "T" => "t",
        "TH" => "θ",
        "V" => "v",
        "W" => "w",
        "Y" => "j",
        "Z" => "z",
        "ZH" => "ʒ",
        _ => "",
    }
}

/// ARPAbet phones -> IPA. `unstressed` drops primary/secondary stress marks
/// (function words); a word with one syllable still gets its mark otherwise.
pub fn arpabet_to_ipa(ph: &[String], unstressed: bool) -> String {
    let mut s = String::new();
    for (i, p) in ph.iter().enumerate() {
        let next = ph.get(i + 1).map(String::as_str);
        if is_vowel(p) {
            let (base, st) = p.split_at(p.len() - 1);
            let stress = st.parse::<u8>().unwrap_or(0);
            if !unstressed {
                match stress {
                    1 => s.push('ˈ'),
                    2 => s.push('ˌ'),
                    _ => {}
                }
            }
            s.push_str(base_vowel_ipa(
                base,
                stress,
                next.map(|n| n.trim_end_matches(char::is_numeric)),
            ));
        } else {
            // US flap: t between a vowel (or r) and an unstressed vowel,
            // except before a syllabic n ("button").
            if p == "T" && i > 0 {
                let prev = ph[i - 1].as_str();
                let after_vowel = is_vowel(prev) || prev == "R";
                let next_unstressed = next.is_some_and(|n| n.ends_with('0'));
                let before_n = ph.get(i + 2).map(String::as_str) == Some("N");
                if after_vowel && next_unstressed && !before_n {
                    s.push('ɾ');
                    continue;
                }
            }
            s.push_str(consonant_ipa(p));
        }
    }
    s
}

// ---- spelling rules for unknown words --------------------------------------

/// Rough letter-to-sound rules for words not in the dictionary (names, new
/// words). Stress goes on the first vowel. Good enough to be understood; the
/// dictionary covers about 134 000 words.
fn spell_rules(w: &str) -> String {
    let b: Vec<u8> = w.bytes().collect();
    if b.is_empty() {
        return String::new();
    }
    // A word without vowels is read letter by letter (an acronym).
    if !b.iter().any(|c| b"aeiouy".contains(c)) {
        return b
            .iter()
            .map(|&c| letter_name(c))
            .collect::<Vec<_>>()
            .join(" ");
    }
    let mut s = String::new();
    let mut stressed = false;
    let mut i = 0;
    let n = b.len();
    let at = |j: usize| -> u8 {
        if j < n {
            b[j]
        } else {
            0
        }
    };
    let mut vowel = |s: &mut String, v: &str| {
        if !stressed {
            s.push('ˈ');
            stressed = true;
        }
        s.push_str(v);
    };
    while i < n {
        let c = b[i];
        let two = [c, at(i + 1)];
        let (out, step, is_v): (&str, usize, bool) = match &two {
            b"sh" => ("ʃ", 2, false),
            b"ch" => ("tʃ", 2, false),
            b"th" => ("θ", 2, false),
            b"ph" => ("f", 2, false),
            b"ng" => ("ŋ", 2, false),
            b"ck" => ("k", 2, false),
            b"qu" => ("kw", 2, false),
            b"wh" => ("w", 2, false),
            b"ee" | b"ea" => ("iː", 2, true),
            b"oo" => ("uː", 2, true),
            b"ou" | b"ow" => ("aʊ", 2, true),
            b"ai" | b"ay" => ("eɪ", 2, true),
            b"oa" => ("oʊ", 2, true),
            b"oi" | b"oy" => ("ɔɪ", 2, true),
            b"au" | b"aw" => ("ɔː", 2, true),
            _ => {
                // Silent final e.
                if c == b'e' && i == n - 1 && n > 2 {
                    i += 1;
                    continue;
                }
                // Vowel-consonant-e makes the vowel long ("name", "time").
                let magic = i + 2 == n - 1 && at(i + 2) == b'e' && !b"aeiouy".contains(&at(i + 1));
                match c {
                    b'a' => (if magic { "eɪ" } else { "æ" }, 1, true),
                    b'e' => (if magic { "iː" } else { "ɛ" }, 1, true),
                    b'i' => (if magic { "aɪ" } else { "ɪ" }, 1, true),
                    b'o' => (if magic { "oʊ" } else { "ɑː" }, 1, true),
                    b'u' => (if magic { "uː" } else { "ʌ" }, 1, true),
                    b'y' if i == 0 => ("j", 1, false),
                    b'y' => (if i == n - 1 { "i" } else { "ɪ" }, 1, true),
                    b'c' if b"eiy".contains(&at(i + 1)) => ("s", 1, false),
                    b'c' | b'k' | b'q' => ("k", 1, false),
                    b'g' if b"eiy".contains(&at(i + 1)) && i + 1 < n - 1 => ("dʒ", 1, false),
                    b'g' => ("ɡ", 1, false),
                    b'j' => ("dʒ", 1, false),
                    b'x' => ("ks", 1, false),
                    b'r' => ("ɹ", 1, false),
                    b'b' => ("b", 1, false),
                    b'd' => ("d", 1, false),
                    b'f' => ("f", 1, false),
                    b'h' => ("h", 1, false),
                    b'l' => ("l", 1, false),
                    b'm' => ("m", 1, false),
                    b'n' => ("n", 1, false),
                    b'p' => ("p", 1, false),
                    b's' => ("s", 1, false),
                    b't' => ("t", 1, false),
                    b'v' => ("v", 1, false),
                    b'w' => ("w", 1, false),
                    b'z' => ("z", 1, false),
                    _ => ("", 1, false),
                }
            }
        };
        // Doubled consonants are said once.
        if !is_v && step == 1 && i > 0 && b[i - 1] == c {
            i += 1;
            continue;
        }
        if is_v {
            vowel(&mut s, out);
        } else {
            s.push_str(out);
        }
        i += step;
    }
    s
}

fn letter_name(c: u8) -> &'static str {
    match c {
        b'a' => "ˈeɪ",
        b'b' => "bˈiː",
        b'c' => "sˈiː",
        b'd' => "dˈiː",
        b'e' => "ˈiː",
        b'f' => "ˈɛf",
        b'g' => "dʒˈiː",
        b'h' => "ˈeɪtʃ",
        b'i' => "ˈaɪ",
        b'j' => "dʒˈeɪ",
        b'k' => "kˈeɪ",
        b'l' => "ˈɛl",
        b'm' => "ˈɛm",
        b'n' => "ˈɛn",
        b'o' => "ˈoʊ",
        b'p' => "pˈiː",
        b'q' => "kjˈuː",
        b'r' => "ˈɑːɹ",
        b's' => "ˈɛs",
        b't' => "tˈiː",
        b'u' => "jˈuː",
        b'v' => "vˈiː",
        b'w' => "dˈʌbəljuː",
        b'x' => "ˈɛks",
        b'y' => "wˈaɪ",
        b'z' => "zˈiː",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny() -> G2p {
        G2p::from_text(
            ";;; comment\nhello HH AH0 L OW1\nmy M AY1\ndog D AO1 G\nis IH1 Z\ncute K Y UW1 T\n\
             butter B AH1 T ER0\nbutton B AH1 T AH0 N\nhello(2) HH EH0 L OW1\nmore M AO1 R\n\
             one W AH1 N\ntwo T UW1\nthree TH R IY1\nhundred HH AH1 N D R AH0 D\n\
             twenty T W EH1 N T IY0\nthousand TH AW1 Z AH0 N D\nlazy L EY1 Z IY0\nthe DH AH0\n",
        )
        .unwrap()
    }

    #[test]
    fn sentence_matches_espeak_style() {
        let g = tiny();
        assert_eq!(
            g.phonemize("Hello, my dog is cute."),
            "həlˈoʊ, maɪ dˈɔːɡ ɪz kjˈuːt."
        );
        assert_eq!(g.phonemize("the lazy butter"), "ðə lˈeɪzi bˈʌɾɚ");
        assert_eq!(g.phonemize("button more"), "bˈʌtən mˈoːɹ");
    }

    #[test]
    fn numbers_are_spelled_out() {
        assert_eq!(number_words("0"), "zero");
        assert_eq!(number_words("21"), "twenty one");
        assert_eq!(number_words("1200"), "one thousand two hundred");
        assert_eq!(number_words("1000000"), "one million");
        assert_eq!(number_words("1234567890123").split(' ').count(), 13);
        assert!(normalize("It costs 3.14 dollars").contains("three point one four"));
        assert!(normalize("1,200 people").contains("one thousand two hundred"));
    }

    #[test]
    fn unknown_words_and_odd_input_never_fail() {
        let g = tiny();
        assert!(!g.phonemize("Zorblax").is_empty());
        assert!(g.phonemize("NASA").contains('ˈ'));
        assert_eq!(g.phonemize("<script>\u{0}\u{202e}"), "skɹˈɪpt");
        assert_eq!(g.phonemize(""), "");
        let long = "a".repeat(10_000);
        assert!(g.phonemize(&long).is_empty()); // one 2000-letter word is skipped
        let many = "dog ".repeat(5_000);
        assert!(g.phonemize(&many).chars().count() < 2000 * 8);
    }

    #[test]
    fn dictionary_parsing_is_strict() {
        assert!(G2p::from_text("").is_err());
        assert!(G2p::from_text("word lowercase phones\n").is_err());
        let g = G2p::from_text("x(2) EH1 K S\nx EH1 K S # note\n").unwrap();
        assert_eq!(g.len(), 1);
    }
}
