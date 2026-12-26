// =============================================================================
// File: crates/nexus-runtime/src/media_edit.rs
// @security NIST SP 800-53 SI-10 / SC-5 / AU-10, CWE-20 / CWE-74 / CWE-129 / CWE-400 (detail below)
// Purpose: Edit a recording by editing its text (DSV-51). The words of a transcript and their times
//          (`speech_word_times`) become an edit list: which parts of the recording stay, and in which order. The list is
//          what is saved; the recording itself is never changed. From the same words come captions and clips.
// Inputs:  timed words, the sound, and what the person wants gone (word numbers, filler words, long pauses): all
//          UNTRUSTED, they come over HTTP.
// Outputs: `EditList` (JSON, format `nexus-edit-list-v1`), the cut sound, the words with their new times, caption cues,
//          clip suggestions, and the list as a CMX 3600 file that video editors read.
// Security controls:
//   - CWE-129 / CWE-20: word numbers and times are checked against the transcript and the recording; an edit list is
//     only used on the recording it was made for (SHA-256, NIST AU-10).
//   - CWE-400 / NIST SC-5: words, parts and the length of the result are capped before any sound is copied.
//   - CWE-74: names and caption text cannot add lines or timing marks to the files written from them.
// Dependencies: std, serde; `media_pcm` for the sound type.
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::media_pcm::Pcm;
use crate::speech_asr_candle::{Segment, MAX_AUDIO_SECS};
use crate::speech_word_times::Word;

/// Format tag of a saved edit list.
pub const FORMAT: &str = "nexus-edit-list-v1";
/// Most words one transcript may have (ten minutes of very fast speech is about 3,500).
pub const MAX_WORDS: usize = 20_000;
/// Most parts one edit list may keep.
pub const MAX_PARTS: usize = 5_000;
/// Longest pause that stays on each side of a cut, in ms, so a join sounds like breathing and not like a jump.
const AIR_MS: u64 = 80;
/// Length of the cross-fade at a join.
const FADE_SECS: f64 = 0.008;

/// Sounds people make while they think. Only when they stand alone as a word.
const FILLERS: &[&str] = &[
    "um", "umm", "uh", "uhh", "uhm", "erm", "er", "hm", "hmm", "mhm", "äh", "ähm", "öhm", "euh",
];

/// A part of the recording, in ms from its start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Part {
    pub start_ms: u64,
    pub end_ms: u64,
}

/// What stays of one recording, in the order it is played.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditList {
    /// Always [`FORMAT`].
    pub format: String,
    /// SHA-256 of the recording file this list belongs to.
    pub source_sha256: String,
    pub source_ms: u64,
    pub keep: Vec<Part>,
}

/// What the person wants. Everything is optional; with nothing set, all of it stays.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Wish {
    /// Numbers of the words to take out (0 is the first word).
    pub remove_words: Vec<usize>,
    /// Only these runs of words, first and last included, in this order.
    pub keep_words: Option<Vec<[usize; 2]>>,
    /// Take out "um", "uh" and the like.
    pub remove_fillers: bool,
    /// Cut every pause down to this many ms (100..=5000).
    pub max_pause_ms: Option<u64>,
}

fn ms(secs: f32) -> u64 {
    (secs.max(0.0) as f64 * 1000.0).round() as u64
}

/// A word without marks and capitals, for comparing.
fn bare(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric() || *c == '\'')
        .flat_map(char::to_lowercase)
        .collect()
}

/// True for a word that is only a thinking sound.
pub fn is_filler(s: &str) -> bool {
    FILLERS.contains(&bare(s).as_str())
}

/// Checks words that came from outside: count, order and times inside the recording.
///
/// # Errors
/// `too-many-words`, `word-time-invalid:<number>` or `word-text-invalid:<number>`.
pub fn check_words(words: &[Word], source_ms: u64) -> Result<(), String> {
    if words.len() > MAX_WORDS {
        return Err("too-many-words".into());
    }
    let mut last = 0.0f32;
    for (i, w) in words.iter().enumerate() {
        // SECURITY: NaN fails every comparison, so the checks are written to pass only for good numbers (CWE-20).
        let ok = w.start >= last - 0.001 && w.end >= w.start && ms(w.end) <= source_ms + 50;
        if !ok || !w.end.is_finite() {
            return Err(format!("word-time-invalid:{i}"));
        }
        if w.text.chars().count() > 200 || w.text.chars().any(char::is_control) {
            return Err(format!("word-text-invalid:{i}"));
        }
        last = w.start;
    }
    Ok(())
}

/// Turns a wish into an edit list.
///
/// # Errors
/// A reason naming the setting: `word-number-unknown:<n>`, `pause-out-of-range:100..=5000`, `nothing-left`, ...
pub fn plan(
    words: &[Word],
    source_ms: u64,
    source_sha256: &str,
    wish: &Wish,
) -> Result<EditList, String> {
    check_words(words, source_ms)?;
    if let Some(p) = wish.max_pause_ms {
        if !(100..=5_000).contains(&p) {
            return Err("pause-out-of-range:100..=5000".into());
        }
    }
    let mut gone = vec![false; words.len()];
    for &i in &wish.remove_words {
        *gone
            .get_mut(i)
            .ok_or_else(|| format!("word-number-unknown:{i}"))? = true;
    }
    if wish.remove_fillers {
        for (g, w) in gone.iter_mut().zip(words) {
            *g |= is_filler(&w.text);
        }
    }
    // The runs to play: everything, or the runs the person chose.
    let whole = [0, words.len().saturating_sub(1)];
    let runs: Vec<([usize; 2], bool)> = match &wish.keep_words {
        None => vec![(whole, true)],
        Some(r) => {
            if r.len() > MAX_PARTS {
                return Err("too-many-parts".into());
            }
            for &[a, b] in r {
                if a > b || b >= words.len() {
                    return Err(format!("word-number-unknown:{b}"));
                }
            }
            r.iter().map(|x| (*x, false)).collect()
        }
    };
    let mut keep: Vec<Part> = Vec::new();
    for ([a, b], all) in runs {
        // The borders of this run: the whole recording, or the words with a little air.
        let (from, to) = if all || words.is_empty() {
            (0, source_ms)
        } else {
            (
                border(words, a.checked_sub(1), Some(a), source_ms).1,
                border(
                    words,
                    Some(b),
                    (b + 1 < words.len()).then_some(b + 1),
                    source_ms,
                )
                .0,
            )
        };
        let mut cuts: Vec<(u64, u64)> = Vec::new();
        if !words.is_empty() {
            let mut i = a;
            while i <= b {
                if !gone[i] {
                    i += 1;
                    continue;
                }
                let first = i;
                while i <= b && gone[i] {
                    i += 1;
                }
                // From just after the word before to just before the word after.
                let start = if first == a {
                    from
                } else {
                    border(words, Some(first - 1), Some(first), source_ms).0
                };
                let end = if i > b {
                    to
                } else {
                    border(words, Some(i - 1), Some(i), source_ms).1
                };
                cuts.push((start, end));
            }
            if let Some(most) = wish.max_pause_ms {
                // Pauses between the words that stay, and before the first and after the last one.
                let mut last_end = from;
                let stay = (a..=b).filter(|i| !gone[*i]);
                let ends = stay
                    .map(|i| (ms(words[i].start), ms(words[i].end)))
                    .chain([(to, to)]);
                for (start, end) in ends {
                    if start > last_end + most {
                        cuts.push((last_end + most / 2, start - (most - most / 2)));
                    }
                    last_end = last_end.max(end);
                }
            }
        }
        cuts.sort_unstable();
        let mut at = from;
        for (s, e) in cuts {
            if s > at {
                keep.push(Part {
                    start_ms: at,
                    end_ms: s.min(to),
                });
            }
            at = at.max(e);
        }
        if at < to {
            keep.push(Part {
                start_ms: at,
                end_ms: to,
            });
        }
    }
    // Pieces shorter than a cross-fade are crumbs between two cuts.
    keep.retain(|p| p.end_ms > p.start_ms + 20);
    let list = EditList {
        format: FORMAT.into(),
        source_sha256: source_sha256.into(),
        source_ms,
        keep,
    };
    check(&list)?;
    Ok(list)
}

/// Where to cut between two neighbouring words: `(end of the left side, start of the right side)`.
fn border(words: &[Word], left: Option<usize>, right: Option<usize>, source_ms: u64) -> (u64, u64) {
    let l = left.map(|i| ms(words[i].end)).unwrap_or(0);
    let r = right
        .map(|i| ms(words[i].start))
        .unwrap_or(source_ms)
        .max(l);
    let air = AIR_MS.min(r - l);
    (l + air, r - air)
}

/// Checks an edit list, also one that came back from a client.
///
/// # Errors
/// `edit-list-format-unknown`, `source-digest-invalid`, `too-many-parts`, `part-invalid:<number>`, `nothing-left`
/// or `result-too-long`.
pub fn check(list: &EditList) -> Result<(), String> {
    if list.format != FORMAT {
        return Err("edit-list-format-unknown".into());
    }
    if !crate::production_consent::is_sha256_hex(&list.source_sha256) {
        return Err("source-digest-invalid".into());
    }
    if list.keep.is_empty() {
        return Err("nothing-left".into());
    }
    if list.keep.len() > MAX_PARTS {
        return Err("too-many-parts".into());
    }
    let mut total = 0u64;
    for (i, p) in list.keep.iter().enumerate() {
        if p.end_ms <= p.start_ms || p.end_ms > list.source_ms {
            return Err(format!("part-invalid:{i}"));
        }
        total += p.end_ms - p.start_ms;
    }
    // SECURITY: a part can be used many times, so the result is measured before memory is taken (CWE-400).
    if total as f64 / 1000.0 > MAX_AUDIO_SECS {
        return Err("result-too-long".into());
    }
    Ok(())
}

/// Moves every cut to the quietest spot within 40 ms, so no cut goes through a sound. Borders of the recording stay.
pub fn settle(list: &mut EditList, p: &Pcm) {
    let mono = p.mono();
    let piece = (p.rate as usize / 200).max(1);
    let quiet = |at: u64| -> u64 {
        if at == 0 || at >= list.source_ms {
            return at;
        }
        (at.saturating_sub(40)..=(at + 40).min(list.source_ms))
            .step_by(5)
            .min_by(|a, b| {
                let e = |t: u64| {
                    let f = p.frame_at_ms(t);
                    let s = &mono[f.saturating_sub(piece / 2)..(f + piece / 2).min(mono.len())];
                    s.iter().map(|v| v * v).sum::<f32>()
                };
                // Between equally quiet spots the nearest one wins.
                e(*a)
                    .total_cmp(&e(*b))
                    .then(a.abs_diff(at).cmp(&b.abs_diff(at)))
            })
            .unwrap_or(at)
    };
    let moved: Vec<Part> = list
        .keep
        .iter()
        .map(|k| Part {
            start_ms: quiet(k.start_ms),
            end_ms: quiet(k.end_ms),
        })
        .collect();
    for (k, m) in list.keep.iter_mut().zip(moved) {
        if m.end_ms > m.start_ms {
            *k = m;
        }
    }
}

/// Plays the edit list: joins the kept parts with a short cross-fade. The length is exactly the sum of the parts.
///
/// # Errors
/// Any reason of [`check`], or `edit-list-of-another-recording`.
pub fn render(list: &EditList, p: &Pcm, sha256: &str) -> Result<Pcm, String> {
    check(list)?;
    // SECURITY: a list for another recording would cut at meaningless places (NIST AU-10).
    if list.source_sha256 != sha256 || list.source_ms > ms(p.secs() as f32) + 50 {
        return Err("edit-list-of-another-recording".into());
    }
    let ch = p.channels;
    let half = (p.rate as f64 * FADE_SECS / 2.0) as usize;
    let mut out: Vec<f32> = Vec::new();
    let mut last_end: Option<usize> = None;
    for k in &list.keep {
        let (a, b) = (p.frame_at_ms(k.start_ms), p.frame_at_ms(k.end_ms));
        let join = out.len() / ch;
        out.extend_from_slice(&p.samples[a * ch..b * ch]);
        let Some(e) = last_end.replace(b) else {
            continue;
        };
        if e == a {
            continue; // the parts follow each other in the recording, there is nothing to hide
        }
        // Around the join both sides play on past their cut while one fades out and the other fades in.
        for i in 0..2 * half {
            let t = (i as f32 + 0.5) / (2 * half) as f32;
            let d = i as isize - half as isize;
            let o = join as isize + d;
            if o < 0 || o as usize >= out.len() / ch {
                continue;
            }
            for c in 0..ch {
                let get = |f: isize| {
                    if f < 0 {
                        0.0
                    } else {
                        p.samples.get(f as usize * ch + c).copied().unwrap_or(0.0)
                    }
                };
                out[o as usize * ch + c] =
                    get(e as isize + d) * (1.0 - t) + get(a as isize + d) * t;
            }
        }
    }
    Ok(Pcm {
        samples: out,
        rate: p.rate,
        channels: ch,
    })
}

/// The words that are still heard, with their times in the new recording.
pub fn retime(list: &EditList, words: &[Word]) -> Vec<Word> {
    let mut out = Vec::new();
    let mut at = 0u64;
    for k in &list.keep {
        for w in words {
            let mid = (ms(w.start) + ms(w.end)) / 2;
            if (k.start_ms..k.end_ms).contains(&mid) {
                let new =
                    |t: f32| (at + ms(t).clamp(k.start_ms, k.end_ms) - k.start_ms) as f32 / 1000.0;
                out.push(Word {
                    start: new(w.start),
                    end: new(w.end),
                    ..w.clone()
                });
            }
        }
        at += k.end_ms - k.start_ms;
    }
    out
}

fn ends_sentence(s: &str) -> bool {
    s.trim_end_matches(['"', '\'', ')', '”', '»'])
        .ends_with(['.', '!', '?', '。', '！', '？'])
}

/// Caption cues from words: at most two lines of `line_chars`, at most six seconds, a new cue after a sentence or a
/// pause, and at least one second on screen when the next cue leaves room.
///
/// # Errors
/// `line-length-out-of-range:16..=80`.
pub fn captions(words: &[Word], line_chars: usize) -> Result<Vec<Segment>, String> {
    if !(16..=80).contains(&line_chars) {
        return Err("line-length-out-of-range:16..=80".into());
    }
    // Two lines hold a little less than twice one line, because words do not split.
    let room = |group: &[Word]| lines(group, line_chars).len() <= 2;
    let mut cues: Vec<Segment> = Vec::new();
    let mut from = 0;
    for i in 0..words.len() {
        let next = words.get(i + 1);
        let stop = match next {
            None => true,
            Some(n) => {
                ends_sentence(&words[i].text)
                    || n.start - words[i].end > 0.7
                    || n.end - words[from].start > 6.0
                    || !room(&words[from..=i + 1])
            }
        };
        if stop {
            cues.push(Segment {
                start: words[from].start,
                end: words[i].end,
                text: lines(&words[from..=i], line_chars).join("\n"),
            });
            from = i + 1;
        }
    }
    for i in 0..cues.len() {
        let limit = cues.get(i + 1).map(|c| c.start).unwrap_or(f32::MAX);
        cues[i].end = cues[i].end.max((cues[i].start + 1.0).min(limit));
    }
    Ok(cues)
}

fn lines(words: &[Word], most: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in words {
        match out.last_mut() {
            Some(l) if l.chars().count() + 1 + w.text.chars().count() <= most => {
                l.push(' ');
                l.push_str(&w.text);
            }
            _ => out.push(w.text.clone()),
        }
    }
    out
}

/// A stretch of whole sentences that could stand alone.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Clip {
    /// First and last word, ready for `Wish::keep_words`.
    pub words: [usize; 2],
    pub start_ms: u64,
    pub end_ms: u64,
    pub text: String,
}

/// Finds stretches of whole sentences between `min_s` and `max_s` seconds, in the order they are spoken and without
/// overlap. With `find`, only stretches that contain those words. It does not judge which clip is better: nothing here
/// can know that, so no score is shown.
///
/// # Errors
/// `clip-length-out-of-range:2..=600` or `find-invalid`.
pub fn clips(
    words: &[Word],
    min_s: f32,
    max_s: f32,
    find: Option<&str>,
) -> Result<Vec<Clip>, String> {
    if !(2.0..=600.0).contains(&min_s) || !(min_s..=600.0).contains(&max_s) {
        return Err("clip-length-out-of-range:2..=600".into());
    }
    let look: Vec<String> = find
        .unwrap_or("")
        .split_whitespace()
        .map(bare)
        .filter(|w| !w.is_empty())
        .collect();
    if find.is_some() && (look.is_empty() || look.len() > 20) {
        return Err("find-invalid".into());
    }
    let plain: Vec<String> = words.iter().map(|w| bare(&w.text)).collect();
    // Sentence ends: a mark, or a long pause in text without marks.
    let ends: Vec<usize> = (0..words.len())
        .filter(|i| {
            ends_sentence(&words[*i].text)
                || words
                    .get(i + 1)
                    .is_none_or(|n| n.start - words[*i].end > 1.2)
        })
        .collect();
    let mut out = Vec::new();
    let mut s = 0; // index into `ends`: the sentence a clip could start with
    while s < ends.len() && out.len() < 200 {
        let a = if s == 0 { 0 } else { ends[s - 1] + 1 };
        let fits = |e: &usize| {
            let d = words[*e].end - words[a].start;
            d >= min_s
                && d <= max_s
                && (look.is_empty() || plain[a..=*e].windows(look.len()).any(|w| w == look))
        };
        match (s..ends.len())
            .take_while(|j| words[ends[*j]].end - words[a].start <= max_s)
            .find(|j| fits(&ends[*j]))
        {
            Some(j) => {
                let b = ends[j];
                out.push(Clip {
                    words: [a, b],
                    start_ms: ms(words[a].start),
                    end_ms: ms(words[b].end),
                    text: words[a..=b]
                        .iter()
                        .map(|w| w.text.as_str())
                        .collect::<Vec<_>>()
                        .join(" "),
                });
                s = j + 1;
            }
            None => s += 1,
        }
    }
    Ok(out)
}

/// The edit list as a CMX 3600 file, which video editors import, so the same cuts can be made in a video whose sound
/// was transcribed here. `fps` is 24, 25 or 30.
///
/// # Errors
/// `frame-rate-unsupported:24,25,30`, `too-many-parts-for-cmx:999` or any reason of [`check`].
pub fn cmx3600(list: &EditList, title: &str, fps: u64) -> Result<String, String> {
    check(list)?;
    if !matches!(fps, 24 | 25 | 30) {
        return Err("frame-rate-unsupported:24,25,30".into());
    }
    if list.keep.len() > 999 {
        return Err("too-many-parts-for-cmx:999".into());
    }
    let code = |f: u64| {
        format!(
            "{:02}:{:02}:{:02}:{:02}",
            f / fps / 3600,
            f / fps / 60 % 60,
            f / fps % 60,
            f % fps
        )
    };
    // SECURITY: the title is one line of plain characters, so it cannot add events (CWE-74).
    let title: String = title
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
        .take(60)
        .collect();
    let mut out = format!("TITLE: {}\nFCM: NON-DROP FRAME\n\n", title.trim());
    let mut rec = 0;
    for (i, k) in list.keep.iter().enumerate() {
        let (a, b) = (k.start_ms * fps / 1000, k.end_ms * fps / 1000);
        let b = b.max(a + 1);
        out.push_str(&format!(
            "{:03}  AX       AA/V  C        {} {} {} {}\n",
            i + 1,
            code(a),
            code(b),
            code(rec),
            code(rec + b - a)
        ));
        rec += b - a;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// Words of 300 ms with a 200 ms pause between them.
    fn words(text: &str) -> Vec<Word> {
        text.split_whitespace()
            .enumerate()
            .map(|(i, t)| Word {
                text: t.into(),
                start: i as f32 * 0.5 + 0.2,
                end: i as f32 * 0.5 + 0.5,
                confidence: 0.9,
            })
            .collect()
    }

    fn total(l: &EditList) -> u64 {
        l.keep.iter().map(|k| k.end_ms - k.start_ms).sum()
    }

    #[test]
    fn taking_words_out_leaves_the_others_whole() {
        let w = words("well um this is uh good news");
        let wish = Wish {
            remove_words: vec![5],
            remove_fillers: true,
            ..Wish::default()
        };
        let l = plan(&w, 3_600, SHA, &wish).unwrap();
        let left: Vec<_> = retime(&l, &w).into_iter().map(|w| w.text).collect();
        assert_eq!(left, ["well", "this", "is", "news"]);
        // Every word that stays is inside one part from its first to its last ms.
        for i in [0, 2, 3, 6] {
            let (a, b) = (ms(w[i].start), ms(w[i].end));
            assert!(
                l.keep.iter().any(|k| k.start_ms <= a && k.end_ms >= b),
                "{i} {l:?}"
            );
        }
        assert!(total(&l) < 3_600 - 900);
    }

    #[test]
    fn nothing_asked_means_nothing_changed() {
        let w = words("a b c");
        let l = plan(&w, 1_800, SHA, &Wish::default()).unwrap();
        assert_eq!(
            l.keep,
            [Part {
                start_ms: 0,
                end_ms: 1_800
            }]
        );
        let p = Pcm {
            samples: (0..1_800 * 16).map(|i| (i % 100) as f32 / 200.0).collect(),
            rate: 16_000,
            channels: 1,
        };
        assert_eq!(render(&l, &p, SHA).unwrap(), p);
        assert_eq!(retime(&l, &w), w);
        // A recording without speech can still be passed through.
        assert_eq!(total(&plan(&[], 500, SHA, &Wish::default()).unwrap()), 500);
    }

    #[test]
    fn pauses_become_shorter_but_do_not_vanish() {
        let mut w = words("one two");
        w[1].start = 5.0;
        w[1].end = 5.3;
        let wish = Wish {
            max_pause_ms: Some(400),
            ..Wish::default()
        };
        let l = plan(&w, 9_000, SHA, &wish).unwrap();
        let t = retime(&l, &w);
        assert!((t[1].start - t[0].end - 0.4).abs() < 0.002, "{t:?}");
        // 200 before, 300, 400, 300, 400 after.
        assert_eq!(total(&l), 1_600);
    }

    #[test]
    fn runs_can_be_played_in_another_order() {
        let w = words("first second third");
        let wish = Wish {
            keep_words: Some(vec![[2, 2], [0, 0]]),
            ..Wish::default()
        };
        let l = plan(&w, 1_800, SHA, &wish).unwrap();
        let t = retime(&l, &w);
        assert_eq!((t[0].text.as_str(), t[1].text.as_str()), ("third", "first"));
        assert!(t[0].end <= t[1].start);
    }

    #[test]
    fn the_result_has_the_length_of_its_parts_and_no_click_at_the_join() {
        let rate = 16_000;
        let p = Pcm {
            samples: (0..rate * 2)
                .flat_map(|i| {
                    let v = (std::f64::consts::TAU * 200.0 * i as f64 / rate as f64).sin() as f32;
                    [v * 0.5, v * -0.5]
                })
                .collect(),
            rate: rate as u32,
            channels: 2,
        };
        let list = EditList {
            format: FORMAT.into(),
            source_sha256: SHA.into(),
            source_ms: 2_000,
            // The second part starts where the wave stands elsewhere: a hard cut would jump.
            keep: vec![
                Part {
                    start_ms: 0,
                    end_ms: 501,
                },
                Part {
                    start_ms: 903,
                    end_ms: 2_000,
                },
            ],
        };
        let out = render(&list, &p, SHA).unwrap();
        assert_eq!(out.frames(), (501 + 1_097) * 16);
        let left: Vec<f32> = out.samples.iter().step_by(2).copied().collect();
        let step = left
            .windows(2)
            .map(|w| (w[1] - w[0]).abs())
            .fold(0f32, f32::max);
        assert!(step < 0.06, "{step}");
        assert_eq!(
            render(&list, &p, &"b".repeat(64)),
            Err("edit-list-of-another-recording".into())
        );
    }

    #[test]
    fn hostile_wishes_and_lists_are_refused_by_name() {
        let w = words("a b c");
        let bad = |wish: Wish| plan(&w, 1_800, SHA, &wish).unwrap_err();
        assert_eq!(
            bad(Wish {
                remove_words: vec![usize::MAX],
                ..Wish::default()
            }),
            format!("word-number-unknown:{}", usize::MAX)
        );
        assert_eq!(
            bad(Wish {
                keep_words: Some(vec![[2, 1]]),
                ..Wish::default()
            }),
            "word-number-unknown:1"
        );
        assert_eq!(
            bad(Wish {
                keep_words: Some(vec![]),
                ..Wish::default()
            }),
            "nothing-left"
        );
        assert_eq!(
            bad(Wish {
                max_pause_ms: Some(1),
                ..Wish::default()
            }),
            "pause-out-of-range:100..=5000"
        );
        let mut nan = w.clone();
        nan[1].end = f32::NAN;
        assert_eq!(
            plan(&nan, 1_800, SHA, &Wish::default()),
            Err("word-time-invalid:1".into())
        );
        let long = EditList {
            format: FORMAT.into(),
            source_sha256: SHA.into(),
            source_ms: 600_000,
            keep: vec![
                Part {
                    start_ms: 0,
                    end_ms: 600_000
                };
                2
            ],
        };
        assert_eq!(check(&long), Err("result-too-long".into()));
        assert!(serde_json::from_str::<Wish>(r#"{"remove_word":[1]}"#).is_err());
    }

    #[test]
    fn captions_fit_and_break_at_sentences() {
        let w = words("This is a short one. And this sentence is so long that it can never fit on two lines of a small screen.");
        let c = captions(&w, 24).unwrap();
        assert_eq!(c[0].text, "This is a short one.");
        for q in &c {
            assert!(q.text.lines().count() <= 2, "{q:?}");
            assert!(q.text.lines().all(|l| l.chars().count() <= 24), "{q:?}");
            assert!(q.end - q.start <= 6.01);
        }
        assert!(c.windows(2).all(|x| x[0].end <= x[1].start + 1e-4));
        let all: Vec<&str> = c.iter().flat_map(|q| q.text.split_whitespace()).collect();
        assert_eq!(all.len(), w.len());
        assert!(captions(&w, 3).is_err());
    }

    #[test]
    fn clips_are_whole_sentences_and_can_be_searched() {
        let w = words("One two three four five. Six seven eight nine ten. The price is right here now. Last words go here ok.");
        let c = clips(&w, 4.0, 6.0, None).unwrap();
        assert_eq!(
            c.iter().map(|c| c.words).collect::<Vec<_>>(),
            [[0, 9], [10, 20]]
        );
        let f = clips(&w, 2.0, 3.5, Some("PRICE is")).unwrap();
        assert_eq!(f.len(), 1);
        assert!(f[0].text.starts_with("The price"));
        assert!(clips(&w, 2.0, 3.0, Some("...")).is_err());
        assert!(clips(&w, f32::NAN, 3.0, None).is_err());
    }

    #[test]
    fn the_cmx_file_has_one_line_per_part_and_no_injected_ones() {
        let l = EditList {
            format: FORMAT.into(),
            source_sha256: SHA.into(),
            source_ms: 10_000,
            keep: vec![
                Part {
                    start_ms: 0,
                    end_ms: 1_000,
                },
                Part {
                    start_ms: 4_000,
                    end_ms: 6_040,
                },
            ],
        };
        let s = cmx3600(&l, "My cut\n003  AX", 25).unwrap();
        assert!(
            s.starts_with("TITLE: My cut003  AX\nFCM: NON-DROP FRAME\n"),
            "{s}"
        );
        assert!(s.ends_with(
            "002  AX       AA/V  C        00:00:04:00 00:00:06:01 00:00:01:00 00:00:03:01\n"
        ));
        assert_eq!(s.lines().filter(|l| l.contains(" C ")).count(), 2);
        assert!(cmx3600(&l, "x", 29).is_err());
    }
}
