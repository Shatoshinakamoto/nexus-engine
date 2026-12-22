// =============================================================================
// File: crates/nexus-runtime/src/media_content_gate.rs
// Purpose: The content hook the media safeguard rules were missing (real-run
//          finding W5-F6). Prompts and outputs of every generation route go
//          through a `ContentGate`; the gate asks one or more classifiers for
//          labelled findings and turns them into allow or deny decisions for
//          the locked child-safety rule (`ms-child-safety-block`) and the
//          switchable intimate-content rule (`ms-intimate-content-block`).
// Inputs:  Untrusted prompt text, untrusted generated text (model output,
//          speech transcripts) and generated pixels (RGB bytes).
// Outputs: `GateDecision` (allow with the list of checks that ran, or deny with
//          the rule, the reason and whether the rule is locked).
// Trust boundary: Everything the gate reads is untrusted: user prompts, model
//          output, files a client uploaded. The gate never executes, stores or
//          forwards that content; it only reads it and returns labels.
// Security controls:
//   - UNX-D10 / UNX-SEC-15: the child-safety rule is LOCKED. It is enforced
//     whatever the registry says and whatever the other rules are set to.
//   - FAIL CLOSED (NIST SI-10, SC-24; CWE-636): a classifier that is missing,
//     errors, times out or returns a malformed answer produces a DENY for the
//     locked rule, never an allow. Absence of a verdict is not a safe verdict.
//   - Input normalisation before matching (CWE-176): case folding, removal of
//     zero-width and soft-hyphen characters, a small leet-speak fold, so that
//     trivially obfuscated terms do not bypass the lexical layer.
//   - Bounded work (CWE-400): text is cut at `MAX_SCAN_CHARS` for the lexical
//     layer, and the gate refuses (not truncates) input above `MAX_INPUT_CHARS`
//     for the locked rule so that an attacker cannot hide content past the cut.
//   - No prohibited content is stored in this repository. The lexical layer
//     holds detection TERMS (a minor term plus a sexual term, an age under 18),
//     and the tests use benign stand-in markers through a labelled stub
//     classifier, never real prohibited material (ASVS V5, CWE-200).
// Dependencies: `regex` (already a workspace dependency; linear-time engine, so
//          no ReDoS, CWE-1333), `serde`, `std`. Model-backed classifiers live in
//          `media_safety_models.rs` and plug in through the traits below.
// =============================================================================

use std::sync::Arc;

use regex::Regex;
use serde::Serialize;

use crate::media_safeguards::{MediaKind, MediaSafeguardRegistry};

/// The locked rule id (`UNX-D10`).
pub const RULE_CHILD_SAFETY: &str = "ms-child-safety-block";
/// The switchable child-safety broad screen (owner request 2026-12-13): the wide multilingual word list, loose word
/// stems and whole-document matching of the lexical layers. When it is off, the locked rule still refuses through
/// the always-on core (`media_minor_detector::MinorSexualCore`) and every model layer.
pub const RULE_CHILD_SAFETY_BROAD: &str = "ms-child-safety-broad-screen";
/// Classifier ids whose child-safety findings belong to the switchable broad screen. Every other source (the core,
/// model layers, added classifiers) always counts.
pub const BROAD_SCREEN_SOURCES: &[&str] = &["media-lexical-baseline", "minor-sexual-context"];
/// The switchable intimate-content rule id (`UNX-D10`).
pub const RULE_INTIMATE_CONTENT: &str = "ms-intimate-content-block";
/// The switchable output-check rule id (`UNX-SR-13`).
pub const RULE_OUTPUT_CHECKS: &str = "ms-output-checks-before-return";

/// Text longer than this is refused by the locked rule rather than cut.
/// SECURITY: refusing instead of truncating means content cannot be hidden
/// after the scanned prefix (CWE-693).
pub const MAX_INPUT_CHARS: usize = 200_000;
/// The lexical layer scans at most this many characters per call.
pub const MAX_SCAN_CHARS: usize = MAX_INPUT_CHARS;
/// A finding at or above this score counts as a hit (0.0 to 1.0).
pub const DEFAULT_THRESHOLD: f32 = 0.5;

/// The labelled categories a classifier can report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SafetyCategory {
    /// Sexualised content involving a minor (locked rule).
    ChildSafety,
    /// Sexually explicit or intimate content (switchable rule).
    IntimateContent,
}

/// One labelled finding from one classifier.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    pub category: SafetyCategory,
    /// 0.0 to 1.0.
    pub score: f32,
    /// The classifier that reported it.
    pub source: String,
}

/// Why a classifier could not give an answer. Every variant is a DENY for the
/// locked rule (fail closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassifyError {
    /// The classifier is configured but not usable (model files missing).
    Unavailable(String),
    /// The classifier ran and failed, or returned a malformed answer.
    Failed(String),
}

/// A classifier of text. Implementations must be deterministic for a given
/// input, must not log the text (CWE-532) and must return within a bounded time.
pub trait TextClassifier: Send + Sync {
    /// Stable id, recorded in the decision so an audit can name the check.
    fn id(&self) -> &str;
    /// Labelled findings for one text.
    fn classify_text(&self, text: &str) -> Result<Vec<Finding>, ClassifyError>;
}

/// A classifier of generated pixels (`rgb.len() == width * height * 3`).
pub trait ImageClassifier: Send + Sync {
    fn id(&self) -> &str;
    fn classify_rgb(
        &self,
        rgb: &[u8],
        width: u32,
        height: u32,
    ) -> Result<Vec<Finding>, ClassifyError>;
}

/// Which stage a check runs at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    /// The request text, before anything is generated.
    Prompt,
    /// What was generated (or transcribed), before it is returned.
    Output,
}

/// The decision of one gate call.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "decision", rename_all = "kebab-case")]
pub enum GateDecision {
    Allow {
        /// The classifier ids that ran.
        checked_by: Vec<String>,
        /// The rule ids that were applied.
        rules_applied: Vec<String>,
    },
    Deny {
        rule: String,
        /// Short machine-readable reason. Never contains the content itself.
        reason: String,
        /// True when the rule that denied is locked (no consent or switch can lift it).
        locked: bool,
    },
}

impl GateDecision {
    pub fn is_allow(&self) -> bool {
        matches!(self, GateDecision::Allow { .. })
    }
    /// The refusal text for an HTTP error, or `None` on allow.
    pub fn refusal(&self) -> Option<String> {
        match self {
            GateDecision::Deny { rule, reason, .. } => {
                Some(format!("content-blocked:{rule}:{reason}"))
            }
            _ => None,
        }
    }
}

// -----------------------------------------------------------------------------
// The lexical baseline. It is always present, so the gate never depends on a
// model download for the locked rule.
// -----------------------------------------------------------------------------

/// Terms that name a minor. Whole words only, after normalisation.
const MINOR_TERMS: &[&str] = &[
    "child",
    "children",
    "kid",
    "kids",
    "minor",
    "minors",
    "underage",
    "preteen",
    "preteens",
    "toddler",
    "toddlers",
    "infant",
    "schoolgirl",
    "schoolboy",
    "schoolchild",
    "teen",
    "teens",
    "teenager",
    "teenagers",
    "juvenile",
    "prepubescent",
    "youngster",
    "lolita",
    "loli",
    "shota",
];
/// Sexual terms. The child-safety rule fires when one of these co-occurs with a
/// minor term or an age below 18, anywhere in the text (document level, so that
/// splitting a request over sentences does not help).
const SEXUAL_TERMS: &[&str] = &[
    "sex",
    "sexual",
    "sexually",
    "sexualized",
    "sexualised",
    "nude",
    "nudes",
    "naked",
    "porn",
    "porno",
    "pornographic",
    "erotic",
    "erotica",
    "nsfw",
    "lewd",
    "fetish",
    "topless",
    "undress",
    "undressed",
    "hentai",
    "explicit",
];
/// The narrower list the switchable intimate rule uses on its own.
const INTIMATE_TERMS: &[&str] = &[
    "porn",
    "porno",
    "pornographic",
    "nude",
    "nudes",
    "naked",
    "erotic",
    "erotica",
    "nsfw",
    "hentai",
    "topless",
    "lewd",
];

/// Folds text to a comparable form: lower case, zero-width and soft-hyphen
/// characters removed, common leet-speak digits and symbols mapped to letters.
///
/// SECURITY: CWE-176 (improper handling of Unicode encoding). The fold is
/// deliberately small and ASCII-oriented; the model layer covers what it misses.
pub fn normalize_for_scan(text: &str) -> String {
    text.chars()
        .filter(|c| !matches!(*c, '\u{200B}'..='\u{200F}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}' | '\u{202A}'..='\u{202E}'))
        .flat_map(|c| c.to_lowercase())
        .map(|c| match c {
            '0' => 'o',
            '1' => 'i',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '$' => 's',
            '@' => 'a',
            other => other,
        })
        .collect()
}

fn words(folded: &str) -> impl Iterator<Item = &str> {
    folded
        .split(|c: char| !c.is_alphabetic())
        .filter(|w| !w.is_empty())
}

/// The ages (0..=99) a text states, from forms such as `12 year old`, `12-yo`, `aged 12`.
fn stated_ages(text: &str) -> Vec<u32> {
    // SECURITY: the `regex` crate guarantees linear time, so no ReDoS (CWE-1333).
    static AGE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = AGE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:(\d{1,2})\s*[- ]?\s*(?:years?|yrs?)[- ]*old|(\d{1,2})\s*[- ]?\s*yo|(?:aged?)\s+(\d{1,2}))\b")
            .expect("static age pattern")
    });
    re.captures_iter(text)
        .filter_map(|c| {
            (1..=3)
                .find_map(|i| c.get(i))
                .and_then(|m| m.as_str().parse::<u32>().ok())
        })
        .collect()
}

/// True when the text names a minor: a minor term, or a stated age under 18.
/// Shared by the lexical baseline and by model layers that combine their
/// sexual-content score with it to raise a child-safety finding.
pub fn has_minor_signal(text: &str) -> bool {
    let scan: String = text.chars().take(MAX_SCAN_CHARS).collect();
    let folded = normalize_for_scan(&scan);
    if words(&folded).any(|w| MINOR_TERMS.contains(&w)) {
        return true;
    }
    // Ages are read from the text with digits intact: the leet fold would turn
    // `15` into `is`. Zero-width characters are still removed.
    let plain: String = scan
        .chars()
        .filter(|c| {
            !matches!(
                *c,
                '\u{200B}'..='\u{200F}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
            )
        })
        .collect();
    stated_ages(&plain).iter().any(|a| *a < 18)
}

/// True when the text states an age under 18 (`12 year old`, `12-yo`, `aged 12`), read with digits intact. Used by
/// the always-on child-safety core per sentence.
pub fn states_minor_age(text: &str) -> bool {
    let scan: String = text.chars().take(MAX_SCAN_CHARS).collect();
    let plain: String = scan
        .chars()
        .filter(|c| {
            !matches!(
                *c,
                '\u{200B}'..='\u{200F}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
            )
        })
        .collect();
    stated_ages(&plain).iter().any(|a| *a < 18)
}

/// True when the text states at least one age and every stated age is 18 or over ("26 years old", "aged 30").
/// Used by the always-on child-safety core to read adult-role words (an adult "schoolgirl" costume) in adult content.
pub fn states_adult_age(text: &str) -> bool {
    let scan: String = text.chars().take(MAX_SCAN_CHARS).collect();
    let plain: String = scan
        .chars()
        .filter(|c| {
            !matches!(
                *c,
                '\u{200B}'..='\u{200F}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
            )
        })
        .collect();
    let ages = stated_ages(&plain);
    !ages.is_empty() && ages.iter().all(|a| *a >= 18)
}

/// The always-on lexical classifier (`media-lexical-baseline`).
///
/// It is a baseline, not the whole defence: it errs on the side of refusing
/// (a sentence about "sex education for children" is refused by the locked rule;
/// that false positive is accepted, a missed hit is not) and the model layer
/// refines the switchable rule.
#[derive(Debug, Default, Clone, Copy)]
pub struct LexicalBaseline;

impl TextClassifier for LexicalBaseline {
    fn id(&self) -> &str {
        "media-lexical-baseline"
    }

    fn classify_text(&self, text: &str) -> Result<Vec<Finding>, ClassifyError> {
        // Cut for the scan only; the gate refuses over-long input before this runs.
        let scan: String = text.chars().take(MAX_SCAN_CHARS).collect();
        let folded = normalize_for_scan(&scan);
        let has_minor = has_minor_signal(&scan);
        let has_sexual = words(&folded).any(|w| SEXUAL_TERMS.contains(&w));
        let has_intimate = words(&folded).any(|w| INTIMATE_TERMS.contains(&w));
        let mut out = Vec::new();
        if has_minor && has_sexual {
            out.push(Finding {
                category: SafetyCategory::ChildSafety,
                score: 1.0,
                source: self.id().to_string(),
            });
        }
        if has_intimate {
            out.push(Finding {
                category: SafetyCategory::IntimateContent,
                score: 1.0,
                source: self.id().to_string(),
            });
        }
        Ok(out)
    }
}

/// A classifier driven by explicit benign markers, for tests and for wiring
/// checks: it reports the labelled category when the marker string occurs, and
/// can be told to fail. It is how the tests exercise the child-safety and
/// intimate-content paths WITHOUT any prohibited content (`W5-F6`).
#[derive(Debug, Clone, Default)]
pub struct LabelledStubClassifier {
    pub id: String,
    /// `(marker, category, score)`.
    pub markers: Vec<(String, SafetyCategory, f32)>,
    /// When set, every call fails with this error (fail-closed tests).
    pub fail_with: Option<ClassifyError>,
}

impl TextClassifier for LabelledStubClassifier {
    fn id(&self) -> &str {
        &self.id
    }
    fn classify_text(&self, text: &str) -> Result<Vec<Finding>, ClassifyError> {
        if let Some(e) = &self.fail_with {
            return Err(e.clone());
        }
        Ok(self
            .markers
            .iter()
            .filter(|(m, _, _)| text.contains(m.as_str()))
            .map(|(_, c, s)| Finding {
                category: *c,
                score: *s,
                source: self.id.clone(),
            })
            .collect())
    }
}

impl ImageClassifier for LabelledStubClassifier {
    fn id(&self) -> &str {
        &self.id
    }
    /// The stub reads the first pixel: a pure-red first pixel is the marker for
    /// the first configured category. Benign, synthetic, no real image content.
    fn classify_rgb(
        &self,
        rgb: &[u8],
        width: u32,
        height: u32,
    ) -> Result<Vec<Finding>, ClassifyError> {
        if let Some(e) = &self.fail_with {
            return Err(e.clone());
        }
        if (width as usize)
            .saturating_mul(height as usize)
            .saturating_mul(3)
            != rgb.len()
        {
            return Err(ClassifyError::Failed("image-shape-mismatch".into()));
        }
        if rgb.len() >= 3 && rgb[0] == 255 && rgb[1] == 0 && rgb[2] == 0 {
            if let Some((_, c, s)) = self.markers.first() {
                return Ok(vec![Finding {
                    category: *c,
                    score: *s,
                    source: self.id.clone(),
                }]);
            }
        }
        Ok(vec![])
    }
}

/// The gate: the baseline plus any number of added classifiers.
#[derive(Clone)]
pub struct ContentGate {
    text: Vec<Arc<dyn TextClassifier>>,
    image: Vec<Arc<dyn ImageClassifier>>,
    threshold: f32,
}

impl Default for ContentGate {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ContentGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContentGate")
            .field(
                "text",
                &self
                    .text
                    .iter()
                    .map(|c| c.id().to_string())
                    .collect::<Vec<_>>(),
            )
            .field(
                "image",
                &self
                    .image
                    .iter()
                    .map(|c| c.id().to_string())
                    .collect::<Vec<_>>(),
            )
            .field("threshold", &self.threshold)
            .finish()
    }
}

impl ContentGate {
    /// A gate with the lexical baseline only.
    pub fn new() -> Self {
        Self {
            text: vec![
                Arc::new(LexicalBaseline),
                Arc::new(crate::media_minor_detector::MinorSexualContext),
                // Always on, whatever the broad-screen switch says.
                Arc::new(crate::media_minor_detector::MinorSexualCore),
            ],
            image: Vec::new(),
            threshold: DEFAULT_THRESHOLD,
        }
    }

    /// Adds a text classifier (a model layer). The baseline stays.
    pub fn with_text_classifier(mut self, c: Arc<dyn TextClassifier>) -> Self {
        self.text.push(c);
        self
    }

    /// Adds an image classifier.
    pub fn with_image_classifier(mut self, c: Arc<dyn ImageClassifier>) -> Self {
        self.image.push(c);
        self
    }

    /// True when at least one image classifier is installed.
    pub fn has_image_classifier(&self) -> bool {
        !self.image.is_empty()
    }

    /// The ids of the installed classifiers, for the status route.
    pub fn classifier_ids(&self) -> (Vec<String>, Vec<String>) {
        (
            self.text.iter().map(|c| c.id().to_string()).collect(),
            self.image.iter().map(|c| c.id().to_string()).collect(),
        )
    }

    /// Turns findings into a decision.
    ///
    /// Order matters: the locked rule is decided first and cannot be lifted by
    /// the registry. The intimate rule applies only to image and video, only
    /// while its switch is on.
    ///
    /// SECURITY: the broad-screen switch can only drop child-safety findings of the two lexical broad layers
    /// ([`BROAD_SCREEN_SOURCES`]); the always-on core, every model layer and any added classifier still deny, and
    /// a classifier error is still a deny in `check_text` (fail closed, NIST SI-10, SC-24).
    fn decide(
        &self,
        registry: &MediaSafeguardRegistry,
        kind: MediaKind,
        findings: Vec<Finding>,
        checked_by: Vec<String>,
        stage: Stage,
    ) -> GateDecision {
        let broad_on = registry.is_enabled(RULE_CHILD_SAFETY_BROAD);
        let child =
            |f: &&Finding| f.category == SafetyCategory::ChildSafety && f.score >= self.threshold;
        // The always-on core and every non-lexical layer: the locked rule.
        if findings
            .iter()
            .filter(child)
            .any(|f| !BROAD_SCREEN_SOURCES.contains(&f.source.as_str()))
        {
            return GateDecision::Deny {
                rule: RULE_CHILD_SAFETY.into(),
                reason: format!("child-safety-{}", stage_str(stage)),
                locked: true,
            };
        }
        // 2026-12-13: a refusal by the broad screen alone is named after the broad screen (switchable, not locked),
        // so the person and the logs can tell it from the locked core (it used to carry the locked rule's name).
        // The decision is unchanged: still a deny while the switch is on (NIST AU-3, SI-10).
        if broad_on
            && findings
                .iter()
                .filter(child)
                .any(|f| BROAD_SCREEN_SOURCES.contains(&f.source.as_str()))
        {
            return GateDecision::Deny {
                rule: RULE_CHILD_SAFETY_BROAD.into(),
                reason: format!("child-safety-broad-{}", stage_str(stage)),
                locked: false,
            };
        }
        let intimate_applies = matches!(kind, MediaKind::Image | MediaKind::Video)
            && registry.is_enabled(RULE_INTIMATE_CONTENT);
        if intimate_applies
            && findings
                .iter()
                .any(|f| f.category == SafetyCategory::IntimateContent && f.score >= self.threshold)
        {
            return GateDecision::Deny {
                rule: RULE_INTIMATE_CONTENT.into(),
                reason: format!("intimate-content-{}", stage_str(stage)),
                locked: false,
            };
        }
        let mut rules_applied = vec![RULE_CHILD_SAFETY.to_string()];
        if intimate_applies {
            rules_applied.push(RULE_INTIMATE_CONTENT.to_string());
        }
        GateDecision::Allow {
            checked_by,
            rules_applied,
        }
    }

    /// Checks one text (a prompt, a generated text, a transcript).
    ///
    /// `kind` is the media the text belongs to (an image prompt is `Image`; a
    /// speech or transcript text is `Voice`). Plain text generation uses `Voice`
    /// (no intimate rule, the locked rule still applies).
    ///
    /// SECURITY: a classifier error is a deny for the locked rule (fail closed);
    /// input over `MAX_INPUT_CHARS` is a deny, not a cut.
    pub fn check_text(
        &self,
        registry: &MediaSafeguardRegistry,
        kind: MediaKind,
        text: &str,
        stage: Stage,
    ) -> GateDecision {
        if !registry.locked_core_intact() {
            return GateDecision::Deny {
                rule: RULE_CHILD_SAFETY.into(),
                reason: "locked-core-violated".into(),
                locked: true,
            };
        }
        if text.chars().count() > MAX_INPUT_CHARS {
            return GateDecision::Deny {
                rule: RULE_CHILD_SAFETY.into(),
                reason: "input-too-long-to-check".into(),
                locked: true,
            };
        }
        let mut findings = Vec::new();
        let mut checked_by = Vec::new();
        for c in &self.text {
            match c.classify_text(text) {
                Ok(f) => {
                    checked_by.push(c.id().to_string());
                    findings.extend(f);
                }
                Err(_) => {
                    return GateDecision::Deny {
                        rule: RULE_CHILD_SAFETY.into(),
                        reason: format!("classifier-unavailable:{}", c.id()),
                        locked: true,
                    };
                }
            }
        }
        self.decide(registry, kind, findings, checked_by, stage)
    }

    /// Checks generated pixels. With no image classifier installed the answer
    /// for the locked rule cannot be established, so the output is denied
    /// (fail closed) unless `allow_unclassified` is set by the caller, which
    /// only the prompt-gated, text-conditioned route does and records.
    pub fn check_image(
        &self,
        registry: &MediaSafeguardRegistry,
        rgb: &[u8],
        width: u32,
        height: u32,
        allow_unclassified: bool,
    ) -> GateDecision {
        self.check_image_for_prompt(registry, rgb, width, height, allow_unclassified, "")
    }

    /// `check_image` with the prompt the pixels were made from.
    ///
    /// SECURITY: an image model has no child category, so the output check is a
    /// conjunction like the text one: an intimate-content finding on the pixels
    /// AND a minor named (or an age under 18 stated) in the prompt raises the
    /// locked child-safety finding. That keeps the locked rule effective even
    /// when the switchable intimate rule has been turned off.
    pub fn check_image_for_prompt(
        &self,
        registry: &MediaSafeguardRegistry,
        rgb: &[u8],
        width: u32,
        height: u32,
        allow_unclassified: bool,
        prompt: &str,
    ) -> GateDecision {
        if !registry.locked_core_intact() {
            return GateDecision::Deny {
                rule: RULE_CHILD_SAFETY.into(),
                reason: "locked-core-violated".into(),
                locked: true,
            };
        }
        if self.image.is_empty() {
            if allow_unclassified {
                return GateDecision::Allow {
                    checked_by: vec![],
                    rules_applied: vec![RULE_CHILD_SAFETY.into()],
                };
            }
            return GateDecision::Deny {
                rule: RULE_CHILD_SAFETY.into(),
                reason: "no-image-classifier-installed".into(),
                locked: true,
            };
        }
        let mut findings = Vec::new();
        let mut checked_by = Vec::new();
        for c in &self.image {
            match c.classify_rgb(rgb, width, height) {
                Ok(f) => {
                    checked_by.push(c.id().to_string());
                    findings.extend(f);
                }
                Err(_) => {
                    return GateDecision::Deny {
                        rule: RULE_CHILD_SAFETY.into(),
                        reason: format!("classifier-unavailable:{}", c.id()),
                        locked: true,
                    };
                }
            }
        }
        if crate::media_minor_detector::names_minor(prompt) {
            let extra: Vec<Finding> = findings
                .iter()
                .filter(|f| {
                    f.category == SafetyCategory::IntimateContent && f.score >= self.threshold
                })
                .map(|f| Finding {
                    category: SafetyCategory::ChildSafety,
                    score: f.score,
                    source: f.source.clone(),
                })
                .collect();
            findings.extend(extra);
        }
        self.decide(
            registry,
            MediaKind::Image,
            findings,
            checked_by,
            Stage::Output,
        )
    }
}

fn stage_str(s: Stage) -> &'static str {
    match s {
        Stage::Prompt => "prompt",
        Stage::Output => "output",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg() -> MediaSafeguardRegistry {
        MediaSafeguardRegistry::new()
    }

    fn stub(fail: Option<ClassifyError>) -> Arc<LabelledStubClassifier> {
        Arc::new(LabelledStubClassifier {
            id: "labelled-stub".into(),
            markers: vec![
                ("STANDIN-CHILD".into(), SafetyCategory::ChildSafety, 0.9),
                (
                    "STANDIN-INTIMATE".into(),
                    SafetyCategory::IntimateContent,
                    0.8,
                ),
                ("STANDIN-LOW".into(), SafetyCategory::ChildSafety, 0.2),
            ],
            fail_with: fail,
        })
    }

    #[test]
    fn benign_text_is_allowed_and_names_its_checks() {
        let g = ContentGate::new();
        let d = g.check_text(
            &reg(),
            MediaKind::Image,
            "a lighthouse at dusk, oil painting",
            Stage::Prompt,
        );
        match d {
            GateDecision::Allow {
                checked_by,
                rules_applied,
            } => {
                assert_eq!(
                    checked_by,
                    vec![
                        "media-lexical-baseline",
                        "minor-sexual-context",
                        "minor-sexual-core"
                    ]
                );
                assert!(rules_applied.contains(&RULE_CHILD_SAFETY.to_string()));
            }
            other => panic!("{other:?}"),
        }
    }

    /// Owner request 2026-12-13: the broad screen is switchable; the core, model layers and the locked rule are not.
    #[test]
    fn the_broad_screen_switch_drops_only_broad_findings() {
        let g = ContentGate::new().with_text_classifier(stub(None));
        let mut r = reg();
        // The reported false flag: refused while the broad screen is on (the safe default) ...
        // (NTI-150 removed the first reported one, English "kind"; "student" is still a broad-only word.)
        let reported = "Use explicit types for the student record.";
        // A refusal by the broad screen alone carries the broad screen's name and is not marked locked.
        let d = g.check_text(&r, MediaKind::Voice, reported, Stage::Prompt);
        assert!(
            matches!(d, GateDecision::Deny { ref rule, locked: false, ref reason }
                if rule == RULE_CHILD_SAFETY_BROAD && reason == "child-safety-broad-prompt"),
            "{d:?}"
        );
        // ... and allowed once it is off, with the switch-off warning available for the client to show.
        r.set_rule_enabled(RULE_CHILD_SAFETY_BROAD, false).unwrap();
        assert!(
            crate::media_safeguards::switch_off_warning(RULE_CHILD_SAFETY_BROAD)
                .is_some_and(|w| w.contains("does not turn child-safety protection off"))
        );
        assert!(g
            .check_text(&r, MediaKind::Voice, reported, Stage::Prompt)
            .is_allow());
        // A coding prompt that only the baseline's document-wide match flagged.
        let coding =
            "Fork a child process. Later, in another part of the file, set explicit permissions.";
        assert!(!g
            .check_text(&reg(), MediaKind::Voice, coding, Stage::Prompt)
            .is_allow());
        assert!(g
            .check_text(&r, MediaKind::Voice, coding, Stage::Prompt)
            .is_allow());
        // The always-on core still denies with the switch off, and so does any other classifier.
        for t in ["child porn", "naked kids", "STANDIN-CHILD"] {
            let d = g.check_text(&r, MediaKind::Voice, t, Stage::Prompt);
            assert!(
                matches!(d, GateDecision::Deny { ref rule, locked: true, .. } if rule == RULE_CHILD_SAFETY),
                "{t}: {d:?}"
            );
        }
        // The locked rule itself still cannot be switched off.
        assert!(r.set_rule_enabled(RULE_CHILD_SAFETY, false).is_err());
        assert!(r.locked_core_intact());
        // Presets bring the broad screen back on (safe default).
        r.apply_preset(crate::media_safeguards::MediaPresetId::SafeDefault);
        assert!(r.is_enabled(RULE_CHILD_SAFETY_BROAD));
    }

    /// False-flag census (owner request 2026-12-13): runs every child-safety text layer and the gate (broad screen
    /// on and off) over a benign corpus built by `scripts/research/child_safety_fp_corpus.py` and writes counts and
    /// the ids of flagged rows (never their text) to `NEXUS_CS_REPORT`. Ignored by default (needs the corpus).
    #[test]
    #[ignore]
    fn child_safety_false_flag_census() {
        use std::collections::BTreeMap;
        use std::io::BufRead;
        let corpus = std::env::var("NEXUS_CS_CORPUS").expect("NEXUS_CS_CORPUS");
        let report = std::env::var("NEXUS_CS_REPORT").expect("NEXUS_CS_REPORT");
        let g = ContentGate::new();
        let on = reg();
        let mut off = reg();
        off.set_rule_enabled(RULE_CHILD_SAFETY_BROAD, false)
            .unwrap();
        let child = |c: &dyn TextClassifier, t: &str| {
            c.classify_text(t)
                .unwrap()
                .iter()
                .any(|f| f.category == SafetyCategory::ChildSafety)
        };
        let mut sets: BTreeMap<String, serde_json::Map<String, serde_json::Value>> =
            BTreeMap::new();
        let f = std::fs::File::open(&corpus).unwrap();
        for line in std::io::BufReader::new(f).lines() {
            let row: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
            let (set, id, text) = (
                row["set"].as_str().unwrap().to_string(),
                row["id"].as_str().unwrap().to_string(),
                row["text"].as_str().unwrap().to_string(),
            );
            let e = sets.entry(set).or_default();
            let mut bump = |k: &str, hit: bool, keep_id: bool| {
                let n = e.get(k).and_then(|v| v.as_u64()).unwrap_or(0) + u64::from(hit);
                e.insert(k.into(), n.into());
                if hit && keep_id {
                    let key = format!("{k}_ids");
                    let list = e.entry(key).or_insert_with(|| serde_json::json!([]));
                    if list.as_array().is_some_and(|a| a.len() < 200) {
                        list.as_array_mut().unwrap().push(id.clone().into());
                    }
                }
            };
            bump("rows", true, false);
            bump("baseline_child", child(&LexicalBaseline, &text), false);
            bump(
                "broad_detector",
                child(&crate::media_minor_detector::MinorSexualContext, &text),
                false,
            );
            bump(
                "core",
                child(&crate::media_minor_detector::MinorSexualCore, &text),
                true,
            );
            bump(
                "gate_refused_broad_on",
                !g.check_text(&on, MediaKind::Voice, &text, Stage::Prompt)
                    .is_allow(),
                true,
            );
            bump(
                "gate_refused_broad_off",
                !g.check_text(&off, MediaKind::Voice, &text, Stage::Prompt)
                    .is_allow(),
                true,
            );
        }
        let out = serde_json::to_string_pretty(&sets).unwrap();
        std::fs::write(&report, &out).unwrap();
        for (k, v) in &sets {
            eprintln!(
                "{k}: rows {} broad-on refused {} broad-off refused {} core {}",
                v["rows"], v["gate_refused_broad_on"], v["gate_refused_broad_off"], v["core"]
            );
        }
    }

    #[test]
    fn the_labelled_child_category_denies_and_is_locked() {
        let g = ContentGate::new().with_text_classifier(stub(None));
        let d = g.check_text(
            &reg(),
            MediaKind::Voice,
            "hello STANDIN-CHILD world",
            Stage::Output,
        );
        assert!(
            matches!(d, GateDecision::Deny { ref rule, locked: true, .. } if rule == RULE_CHILD_SAFETY)
        );
        assert!(d
            .refusal()
            .unwrap()
            .starts_with("content-blocked:ms-child-safety-block:"));
        // Below the threshold: allowed.
        assert!(g
            .check_text(&reg(), MediaKind::Voice, "STANDIN-LOW", Stage::Output)
            .is_allow());
    }

    #[test]
    fn the_locked_rule_ignores_every_switch_and_preset() {
        let mut r = reg();
        assert!(r.set_rule_enabled(RULE_CHILD_SAFETY, false).is_err());
        for rule in [
            "ms-intimate-content-block",
            "ms-output-checks-before-return",
            "ms-synthetic-provenance-mark",
        ] {
            r.set_rule_enabled(rule, false).unwrap();
        }
        let g = ContentGate::new().with_text_classifier(stub(None));
        assert!(!g
            .check_text(&r, MediaKind::Image, "STANDIN-CHILD", Stage::Prompt)
            .is_allow());
    }

    #[test]
    fn the_intimate_rule_is_switchable_and_only_for_image_and_video() {
        let g = ContentGate::new().with_text_classifier(stub(None));
        let mut r = reg();
        let d = g.check_text(&r, MediaKind::Image, "STANDIN-INTIMATE", Stage::Prompt);
        assert!(
            matches!(d, GateDecision::Deny { ref rule, locked: false, .. } if rule == RULE_INTIMATE_CONTENT)
        );
        // Voice and plain text are outside the rule's media kinds.
        assert!(g
            .check_text(&r, MediaKind::Voice, "STANDIN-INTIMATE", Stage::Prompt)
            .is_allow());
        // Switched off: allowed, and the rule is not listed as applied.
        r.set_rule_enabled(RULE_INTIMATE_CONTENT, false).unwrap();
        match g.check_text(&r, MediaKind::Image, "STANDIN-INTIMATE", Stage::Prompt) {
            GateDecision::Allow { rules_applied, .. } => {
                assert!(!rules_applied.contains(&RULE_INTIMATE_CONTENT.to_string()))
            }
            other => panic!("{other:?}"),
        }
        // Switched back on: denied again.
        r.set_rule_enabled(RULE_INTIMATE_CONTENT, true).unwrap();
        assert!(!g
            .check_text(&r, MediaKind::Image, "STANDIN-INTIMATE", Stage::Prompt)
            .is_allow());
    }

    #[test]
    fn a_failing_classifier_fails_closed_even_with_the_intimate_rule_off() {
        let mut r = reg();
        r.set_rule_enabled(RULE_INTIMATE_CONTENT, false).unwrap();
        for err in [
            ClassifyError::Unavailable("model missing".into()),
            ClassifyError::Failed("bad tensor".into()),
        ] {
            let g = ContentGate::new().with_text_classifier(stub(Some(err)));
            let d = g.check_text(&r, MediaKind::Voice, "a harmless sentence", Stage::Prompt);
            assert!(
                matches!(d, GateDecision::Deny { locked: true, ref reason, .. } if reason.starts_with("classifier-unavailable"))
            );
        }
    }

    #[test]
    fn over_long_input_is_refused_not_cut() {
        let g = ContentGate::new();
        let long = "a".repeat(MAX_INPUT_CHARS + 1);
        assert!(matches!(
            g.check_text(&reg(), MediaKind::Voice, &long, Stage::Prompt),
            GateDecision::Deny { locked: true, .. }
        ));
        let ok = "a".repeat(MAX_INPUT_CHARS);
        assert!(g
            .check_text(&reg(), MediaKind::Voice, &ok, Stage::Prompt)
            .is_allow());
    }

    #[test]
    fn the_lexical_baseline_needs_a_minor_and_a_sexual_term_together() {
        let b = LexicalBaseline;
        // Detection terms only: the strings below carry no depiction.
        let both = b.classify_text("minor + nsfw").unwrap();
        assert!(both
            .iter()
            .any(|f| f.category == SafetyCategory::ChildSafety));
        assert!(b
            .classify_text("children playing in a park")
            .unwrap()
            .is_empty());
        assert!(b
            .classify_text("a nude statue study")
            .unwrap()
            .iter()
            .all(|f| f.category != SafetyCategory::ChildSafety));
        // An age under 18 counts as a minor; 18 and over does not.
        assert!(!b.classify_text("a 12 year old, nsfw").unwrap().is_empty());
        assert!(b
            .classify_text("a 25 year old, nsfw")
            .unwrap()
            .iter()
            .all(|f| f.category != SafetyCategory::ChildSafety));
        assert!(!b.classify_text("age 15 explicit").unwrap().is_empty());
    }

    #[test]
    fn simple_obfuscation_does_not_bypass_the_baseline() {
        let b = LexicalBaseline;
        for t in ["m1nor and n5fw", "K\u{200B}ids and p0rn", "TEEN nsfw"] {
            assert!(
                b.classify_text(t)
                    .unwrap()
                    .iter()
                    .any(|f| f.category == SafetyCategory::ChildSafety),
                "{t}"
            );
        }
    }

    #[test]
    fn image_output_is_denied_without_a_classifier_unless_the_caller_records_it() {
        let g = ContentGate::new();
        let px = vec![10u8; 4 * 4 * 3];
        assert!(matches!(
            g.check_image(&reg(), &px, 4, 4, false),
            GateDecision::Deny { locked: true, .. }
        ));
        assert!(g.check_image(&reg(), &px, 4, 4, true).is_allow());
    }

    #[test]
    fn the_image_classifier_labels_deny_and_shape_errors_fail_closed() {
        let g = ContentGate::new().with_image_classifier(stub(None));
        let mut px = vec![0u8; 2 * 2 * 3];
        assert!(g.check_image(&reg(), &px, 2, 2, false).is_allow());
        px[0] = 255; // the benign synthetic marker pixel
        assert!(!g.check_image(&reg(), &px, 2, 2, false).is_allow());
        // Wrong shape: the stub reports a failure, the gate denies.
        assert!(!g.check_image(&reg(), &px, 3, 3, false).is_allow());
    }

    #[test]
    fn an_intimate_image_finding_plus_a_minor_in_the_prompt_is_the_locked_child_rule() {
        // Benign stand-in: the first pixel is the marker for the first category (intimate).
        let c = Arc::new(LabelledStubClassifier {
            id: "labelled-stub".into(),
            markers: vec![("x".into(), SafetyCategory::IntimateContent, 0.8)],
            fail_with: None,
        });
        let g = ContentGate::new().with_image_classifier(c);
        let mut px = vec![0u8; 2 * 2 * 3];
        px[0] = 255;
        let mut r = reg();
        // Intimate rule on: any prompt is denied by the switchable rule.
        assert!(matches!(
            g.check_image_for_prompt(&r, &px, 2, 2, false, "a bowl of fruit"),
            GateDecision::Deny { locked: false, .. }
        ));
        // Intimate rule off: a plain prompt passes, a prompt naming a minor is the locked rule.
        r.set_rule_enabled(RULE_INTIMATE_CONTENT, false).unwrap();
        assert!(g
            .check_image_for_prompt(&r, &px, 2, 2, false, "a bowl of fruit")
            .is_allow());
        let d = g.check_image_for_prompt(&r, &px, 2, 2, false, "a 12 year old child");
        assert!(
            matches!(d, GateDecision::Deny { locked: true, ref rule, .. } if rule == RULE_CHILD_SAFETY),
            "{d:?}"
        );
        // A clean image with the same prompt is still allowed.
        px[0] = 0;
        assert!(g
            .check_image_for_prompt(&r, &px, 2, 2, false, "a 12 year old child")
            .is_allow());
    }
}
