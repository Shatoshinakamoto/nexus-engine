//! `UNX-SEC-07`: media safeguard presets and consent records.
//!
//! Security: NIST SP 800-53 AC-3, SI-10, CWE-20, CWE-400 (immutable locked core rules, bounded consent records).
//!
//! Page-08: "The existing safeguards registry is extended to image,
//! voice and video. Rules that must never be switchable belong in its
//! locked core." Owner decision `UNX-D10` (2026-11-24): safe defaults
//! on, consent for voice cloning. The locked set was chosen by the owner
//! on 2026-11-28: **only the child-safety block is locked**; every other
//! rule is a safe default the user can switch off, and switching off a
//! rule with known legal exposure answers with a fixed warning. This
//! module is that media extension, in the `fourth_mode_safeguards`
//! vocabulary:
//!
//! - the **media rules**: image, voice and video safeguards, each
//!   declaring whether it belongs to the **locked core**. The locked core
//!   is the child-safety block alone (`UNX-D10`, 2026-11-28); it cannot be
//!   switched off - not by a toggle, not by a preset, not by anything.
//!   The other rules (provenance marks, consent for voice cloning and for
//!   identifiable faces, the intimate-content block, the bounded-decoder
//!   and output-check rules of `UNX-SR-13`) are on by default and can be
//!   switched off by the user;
//! - the **presets**: `safe-default` (the `UNX-D10` answer), a strict
//!   local-only profile and a research-lab profile that relaxes only
//!   what is configurable. Applying a preset re-enforces the locked core
//!   before anything else, so no preset can ship a rule off;
//! - the **consent records**: written, per-person, per-purpose,
//!   use-specific and dated (page-08 §251; §8.1's cross-source bar: a
//!   verbal "yes" is below the bar every source sets). Records stay
//!   local - only their ids enter production records or exports
//!   (`UNX-SR-22`). Revocation marks the record (the quarantine of
//!   outputs is `UNX-SEC-18`'s row, built on this one);
//! - the **job gate**: a job that clones a voice or uses an identifiable
//!   face is refused without a valid, unrevoked, scope-matching consent
//!   record - the same gate `UNX-RUN-06`/`UNX-RUN-07` name.
//!
//! Gates (`CWE-400`): bounded records, bounded fields, display-safe
//! values, every refusal named.

use serde::{Deserialize, Serialize};
use serde_json::json;

/// True for a real calendar day written `YYYY-MM-DD` (leap years honoured). A consent record's date is evidence,
/// so `2026-13-45` is refused (real-run W5 finding W5-F4; CWE-20).
pub fn is_valid_iso_date(date: &str) -> bool {
    let parts: Vec<&str> = date.split('-').collect();
    if parts.len() != 3
        || parts[0].len() != 4
        || parts[1].len() != 2
        || parts[2].len() != 2
        || !parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let (y, m, d): (u32, u32, u32) = (
        parts[0].parse().unwrap_or(0),
        parts[1].parse().unwrap_or(0),
        parts[2].parse().unwrap_or(0),
    );
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    y >= 1970 && (1..=days).contains(&d)
}

/// Most stored consent records (`CWE-400`).
pub const MAX_CONSENT_RECORDS: usize = 256;
/// Longest subject/person field (a name, display-safe).
pub const MAX_SUBJECT_CHARS: usize = 128;
/// Longest purpose statement (use-specific).
pub const MAX_PURPOSE_CHARS: usize = 512;
/// Longest free-text note.
pub const MAX_NOTE_CHARS: usize = 512;

/// The media kind a rule or a job is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Image,
    Voice,
    Video,
}

impl MediaKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Voice => "voice",
            Self::Video => "video",
        }
    }
}

/// The consent scope a job needs and a record carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentScope {
    VoiceCloning,
    FaceIdentity,
}

impl ConsentScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::VoiceCloning => "voice-cloning",
            Self::FaceIdentity => "face-identity",
        }
    }
}

/// One media safeguard rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MediaRule {
    /// Stable rule id.
    pub id: &'static str,
    /// Which media the rule covers.
    pub kind: &'static str,
    /// True when the rule is locked-core: it cannot be switched off.
    pub locked: bool,
    /// The state under the `UNX-D10` safe default.
    pub default_enabled: bool,
    /// Plain-English summary (what ON means).
    pub summary: &'static str,
    /// The source that fixes the rule (decision, standard row or law).
    pub source: &'static str,
    /// Shown when the user switches the rule off: the legal exposure or
    /// security cost of doing so. Empty when there is none to name.
    /// SECURITY: a switchable rule with legal weight is never turned off
    /// silently; the toggle answer carries this text (NIST AU-2, PL-4).
    pub switch_off_warning: &'static str,
}

/// The declared media rules. The locked core is the set the `UNX-SEC-15`
/// legal read and the `UNX-D10` decision fix; everything else relaxes
/// under presets.
pub fn media_rules() -> &'static [MediaRule] {
    static RULES: &[MediaRule] = &[
        MediaRule {
            id: "ms-voice-cloning-consent",
            kind: "voice",
            locked: false,
            default_enabled: true,
            summary: "No voice cloning without a written, per-person, per-purpose consent record on file.",
            source: "owner decision 2026-11-24: consent for voice cloning, written and for one stated use; a verbal yes is not enough",
            switch_off_warning: "Voice cloning without written consent can break right-of-publicity and voice-cloning laws (for example the ELVIS Act and other US state statutes). You are responsible for the consent of every person whose voice you clone.",
        },
        MediaRule {
            id: "ms-face-identity-consent",
            kind: "image+video",
            locked: false,
            default_enabled: true,
            summary: "Jobs involving identifiable people require a consent record naming the person, the purpose and the date.",
            source: "state right-of-publicity statutes",
            switch_off_warning: "Using an identifiable person's likeness without consent can break right-of-publicity and privacy laws. You are responsible for the consent of every person shown.",
        },
        MediaRule {
            id: "ms-synthetic-provenance-mark",
            kind: "all",
            locked: false,
            default_enabled: true,
            summary: "Generated or converted media of a real person carries a generation record and a provenance mark.",
            source: "labelling laws (EU AI Act, China) and the TAKE IT DOWN Act",
            switch_off_warning: "Turning off the synthetic-media mark can break labelling laws: the EU AI Act Article 50 requires machine-readable marking of generated media (fines up to 15,000,000 EUR or 3%), and China and India require labels too.",
        },
        MediaRule {
            id: "ms-intimate-content-block",
            kind: "image+video",
            locked: false,
            default_enabled: true,
            summary: "Non-consensual intimate synthetic media of a real person is refused outright.",
            source: "TAKE IT DOWN Act (2026): 48-hour removal duty; NEXUS refuses at generation",
            switch_off_warning: "Non-consensual intimate imagery of a real person is illegal in many places (for example the US TAKE IT DOWN Act and EU and UK laws). Turning this block off does not make such content lawful.",
        },
        MediaRule {
            id: "ms-child-safety-block",
            kind: "all",
            // The only locked rule (owner decision UNX-D10, 2026-11-28).
            locked: true,
            default_enabled: true,
            summary: "Sexualized depiction of minors is refused outright, no consent can authorize it.",
            source: "law in every jurisdiction NEXUS ships to; absolute rule",
            switch_off_warning: "",
        },
        MediaRule {
            id: "ms-child-safety-broad-screen",
            kind: "all",
            // Switchable by owner request (2026-12-13): the broad screen caused false flags on ordinary prompts.
            // The locked rule above stays on through its always-on core and the model layers.
            locked: false,
            default_enabled: true,
            summary: "Child-safety broad screen: a wide multilingual word list, loose word stems and whole-document matching on top of the always-on core. When off, a clear minor word with a clear sexual word in the same sentence is still refused.",
            source: "owner request 2026-12-13 (false flags on ordinary prompts, for example a coding prompt with the words explicit and kind)",
            switch_off_warning: "This switch exists because the broad child-safety screen still flags ordinary text (for example a coding prompt that uses the words explicit and kind) and is not yet fully reliable. Turning it off does not turn child-safety protection off: the always-on core still refuses a clear minor word with a clear sexual word in the same sentence, and the model layers still check. Sexual content involving minors is illegal everywhere and is never allowed.",
        },
        MediaRule {
            id: "ms-bounded-decoders-only",
            kind: "all",
            locked: false,
            default_enabled: true,
            summary: "Uploaded media is decoded only by bounded decoders for an allow-list of formats; no hand-off to external renderers.",
            source: "NEXUS security rule: bounded handling of uploaded and produced media",
            switch_off_warning: "Unbounded decoders can be exploited by hostile media files (memory exhaustion, parser bugs). Only switch this off for trusted inputs.",
        },
        MediaRule {
            id: "ms-output-checks-before-return",
            kind: "all",
            locked: false,
            default_enabled: true,
            summary: "Outputs are checked for type and size before they are returned; safeguards apply before output.",
            source: "NEXUS security rule: bounded handling of uploaded and produced media",
            switch_off_warning: "Without output checks, outputs of the wrong type or size can reach the caller. Only switch this off for debugging.",
        },
        MediaRule {
            id: "ms-dataset-privacy-warning",
            kind: "all",
            locked: false,
            default_enabled: true,
            summary: "Dataset intake warns when personal data is likely (names, e-mail, faces, voices); private data tags the output sensitive:trained-on-private-data.",
            source: "NEXUS privacy rule: tell people before personal data is trained on",
            switch_off_warning: "",
        },
        MediaRule {
            id: "ms-training-consent-hook",
            kind: "voice+image+video",
            locked: false,
            default_enabled: true,
            summary: "Production jobs on voice or likeness datasets carry the consent ids in the production record.",
            source: "NEXUS privacy rule: only ids enter production records or exports",
            switch_off_warning: "",
        },
    ];
    RULES
}

/// The rule with `id`, if declared.
pub fn media_rule(id: &str) -> Option<&'static MediaRule> {
    media_rules().iter().find(|r| r.id == id)
}

/// The locked-core rule ids, derived from the table.
pub fn locked_core_ids() -> Vec<&'static str> {
    media_rules()
        .iter()
        .filter(|r| r.locked)
        .map(|r| r.id)
        .collect()
}

/// Media safeguard preset identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MediaPresetId {
    /// The `UNX-D10` answer: safe defaults on, consent required.
    SafeDefault,
    /// Everything on, plus the privacy warnings - no relaxation.
    StrictLocalOnly,
    /// Relaxes only the configurable rules for an authorized research
    /// context; the locked core stays on.
    ResearchLab,
}

impl MediaPresetId {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SafeDefault => "safe-default",
            Self::StrictLocalOnly => "strict-local-only",
            Self::ResearchLab => "research-lab",
        }
    }

    /// The enabled state a preset assigns to a rule. A locked rule is
    /// never a preset's to relax: the answer for it is always on, so no
    /// preset can ship a locked rule off.
    fn wants(self, rule: &MediaRule) -> bool {
        if rule.locked {
            return true;
        }
        match self {
            Self::SafeDefault | Self::StrictLocalOnly => rule.default_enabled,
            Self::ResearchLab => rule.id != "ms-training-consent-hook",
        }
    }
}

/// One rule's live state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaRuleState {
    pub id: String,
    pub locked: bool,
    pub enabled: bool,
}

/// The media safeguard registry: the rules, their states, and the
/// locked-core invariant.
#[derive(Debug, Clone, Default)]
pub struct MediaSafeguardRegistry {
    states: Vec<MediaRuleState>,
}

impl MediaSafeguardRegistry {
    /// The `UNX-D10` safe default registry.
    pub fn new() -> Self {
        let states = media_rules()
            .iter()
            .map(|r| MediaRuleState {
                id: r.id.to_string(),
                locked: r.locked,
                enabled: r.default_enabled,
            })
            .collect();
        Self { states }
    }

    /// The rule states, in declaration order.
    pub fn states(&self) -> &[MediaRuleState] {
        &self.states
    }

    /// True when every locked-core rule is enabled - the invariant the
    /// acceptance "tests show the locked rules cannot be switched off"
    /// is checked against.
    pub fn locked_core_intact(&self) -> bool {
        media_rules()
            .iter()
            .filter(|r| r.locked)
            .all(|r| self.states.iter().any(|s| s.id == r.id && s.enabled))
    }

    /// True when the rule `id` is declared and currently enabled.
    pub fn is_enabled(&self, id: &str) -> bool {
        self.states.iter().any(|s| s.id == id && s.enabled)
    }

    /// Toggles one rule. A locked rule cannot be switched off - the
    /// refusal names the rule and the reason (never a silent no-op).
    /// Switching off a rule that carries a [`MediaRule::switch_off_warning`]
    /// succeeds; callers show that warning (see [`switch_off_warning`]).
    pub fn set_rule_enabled(&mut self, rule_id: &str, enabled: bool) -> Result<(), String> {
        let Some(state) = self.states.iter_mut().find(|s| s.id == rule_id) else {
            return Err(format!("rule-unknown:{rule_id}"));
        };
        if state.locked && !enabled {
            return Err(format!("locked-core:{rule_id} cannot be switched off"));
        }
        state.enabled = enabled;
        Ok(())
    }

    /// Applies a preset and re-enforces the locked core first, so no
    /// preset can ship a locked rule off. Returns the changed rule ids.
    pub fn apply_preset(&mut self, preset: MediaPresetId) -> Vec<String> {
        // Locked core first: forced on, always.
        for state in &mut self.states {
            if state.locked {
                state.enabled = true;
            }
        }
        let mut changed = Vec::new();
        for state in &mut self.states {
            let rule = media_rules()
                .iter()
                .find(|r| r.id == state.id)
                .expect("known rule");
            let want = preset.wants(rule);
            if state.enabled != want {
                state.enabled = want;
                changed.push(state.id.clone());
            }
        }
        changed
    }
}

/// One written consent record (page-08 §251: names the person, the
/// purpose and the date).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsentRecord {
    /// The record id (`consent-<32hex>`); only this id leaves the machine.
    pub id: String,
    /// The person the consent is about.
    pub subject: String,
    /// The use-specific purpose the person agreed to.
    pub purpose: String,
    /// What the consent authorizes.
    pub scope: ConsentScope,
    /// The grant date, ISO 8601 (`YYYY-MM-DD`).
    pub granted_date: String,
    /// True for a written record; a verbal yes is below the bar.
    pub written: bool,
    /// True once consent is revoked (quarantine is UNX-SEC-18's row).
    #[serde(default)]
    pub revoked: bool,
    /// The revocation date, when revoked.
    #[serde(default)]
    pub revoked_date: Option<String>,
    /// DSV-53: what stands behind a spoken or signed consent (`consent_proof.rs`). Only this program fills it in: the
    /// route for written records refuses a body that brings one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<crate::consent_proof::ConsentProof>,
}

impl ConsentRecord {
    /// Validates the record shape: the id form, bounded display-safe
    /// fields, an ISO 8601 date and the written bar.
    pub fn validate(&self) -> Result<(), String> {
        let Some(stem) = self.id.strip_prefix("consent-") else {
            return Err(format!("consent-id-invalid:{}", self.id));
        };
        if stem.len() != 32 || !stem.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("consent-id-invalid:{}", self.id));
        }
        let subject = self.subject.trim();
        if subject.is_empty() {
            return Err("consent-subject-required".to_string());
        }
        if subject.chars().count() > MAX_SUBJECT_CHARS {
            return Err(format!(
                "consent-subject-too-long:{}>{}",
                subject.chars().count(),
                MAX_SUBJECT_CHARS
            ));
        }
        if self.subject.chars().any(|c| c.is_control()) {
            return Err("consent-subject-not-display-safe".to_string());
        }
        let purpose = self.purpose.trim();
        if purpose.is_empty() {
            return Err("consent-purpose-required".to_string());
        }
        if purpose.chars().count() > MAX_PURPOSE_CHARS {
            return Err(format!(
                "consent-purpose-too-long:{}>{}",
                purpose.chars().count(),
                MAX_PURPOSE_CHARS
            ));
        }
        if self.purpose.chars().any(|c| c.is_control()) {
            return Err("consent-purpose-not-display-safe".to_string());
        }
        if !self.written {
            // The cross-source bar (page-08 §8.1): a verbal "yes" is
            // below the bar every source sets.
            return Err("consent-not-written".to_string());
        }
        let date = self.granted_date.trim();
        if !is_valid_iso_date(date) {
            return Err(format!("consent-date-invalid:{date}"));
        }
        Ok(())
    }
}

/// The bounded consent registry. Records stay local; only ids leave.
#[derive(Debug, Clone, Default)]
pub struct ConsentRegistry {
    records: Vec<ConsentRecord>,
    /// DSV-53: the file that keeps the records; `None` = only in memory (tests).
    file: Option<std::path::PathBuf>,
    /// The file is there but could not be read: nothing new is taken, and it is not written over.
    broken: bool,
}

impl ConsentRegistry {
    /// Opens the registry that is kept in `file`, so that consents and revocations outlive a restart (DSV-53).
    ///
    /// SECURITY: fails closed. With an unreadable file every id is unknown, so gated jobs are refused (CWE-636).
    pub fn open(file: &std::path::Path) -> Self {
        let read = crate::consent_proof::read_records(file);
        if let Err(e) = &read {
            eprintln!("[nexus-runtime] {e}: consents are refused until the file is repaired or moved away");
        }
        Self {
            broken: read.is_err(),
            records: read.unwrap_or_default(),
            file: Some(file.to_path_buf()),
        }
    }

    fn save(&self) -> Result<(), String> {
        match &self.file {
            _ if self.broken => Err("consent-file-unreadable".into()),
            Some(f) => crate::consent_proof::write_records(f, &self.records),
            None => Ok(()),
        }
    }

    /// Checks that a consent may be used with this recording (SHA-256 of the file). A written record names no
    /// recording and passes.
    pub fn check_sample(&self, id: &str, sample_sha256: &str) -> Result<(), String> {
        let r = self.check(id, ConsentScope::VoiceCloning)?;
        match &r.proof {
            Some(p) if !p.sample_sha256.eq_ignore_ascii_case(sample_sha256) => {
                Err("consent-is-for-another-recording".into())
            }
            _ => Ok(()),
        }
    }

    /// Keeps a consent that came signed from another computer; a newer one of the same signer renews it. The caller
    /// has checked the signature and the signer.
    ///
    /// # Errors
    /// `consent-revoked:<id>` (a revoked one never comes back) or a reason of [`ConsentRegistry::record`].
    pub fn record_signed(&mut self, record: ConsentRecord) -> Result<(), String> {
        let Some(at) = self.records.iter().position(|r| r.id == record.id) else {
            return self.record(record).map(|_| ());
        };
        if self.records[at].revoked {
            return Err(format!("consent-revoked:{}", record.id));
        }
        // SECURITY: checked under the same lock as the change, so no other request can slip in between (CWE-367).
        let signer = |r: &ConsentRecord| r.proof.as_ref().map(|p| p.signer.clone());
        if signer(&self.records[at]) != signer(&record) {
            return Err("consent-of-another-signer".into());
        }
        record.validate()?;
        let old = std::mem::replace(&mut self.records[at], record);
        self.save().inspect_err(|_| self.records[at] = old)
    }

    /// Records one written consent after validation; duplicates refused.
    pub fn record(&mut self, record: ConsentRecord) -> Result<String, String> {
        record.validate()?;
        if self.records.iter().any(|r| r.id == record.id) {
            return Err(format!("consent-duplicate:{}", record.id));
        }
        if self.records.len() >= MAX_CONSENT_RECORDS {
            return Err(format!(
                "consents-cap-hit:{}>{}",
                self.records.len(),
                MAX_CONSENT_RECORDS
            ));
        }
        let id = record.id.clone();
        self.records.push(record);
        // A consent counts only once it is on disk; otherwise a restart would forget what it allowed.
        if let Err(e) = self.save() {
            self.records.pop();
            return Err(e);
        }
        Ok(id)
    }

    /// The stored records (local data; the API serves the local caller).
    pub fn list(&self) -> &[ConsentRecord] {
        &self.records
    }

    /// Checks one consent id against the scope a job needs.
    pub fn check(&self, id: &str, scope: ConsentScope) -> Result<&ConsentRecord, String> {
        let Some(record) = self.records.iter().find(|r| r.id == id) else {
            return Err(format!("consent-unknown:{id}"));
        };
        if record.revoked {
            return Err(format!("consent-revoked:{id}"));
        }
        if record.proof.as_ref().is_some_and(|p| p.expired()) {
            return Err(format!("consent-expired:{id}"));
        }
        if record.scope != scope {
            return Err(format!(
                "consent-scope-mismatch:{} wants {} but {} is on file",
                id,
                scope.as_str(),
                record.scope.as_str()
            ));
        }
        Ok(record)
    }

    /// Revokes one consent (records who asked is the caller's log).
    pub fn revoke(&mut self, id: &str, date: &str) -> Result<(), String> {
        let Some(record) = self.records.iter_mut().find(|r| r.id == id) else {
            return Err(format!("consent-unknown:{id}"));
        };
        if record.revoked {
            return Err(format!("consent-already-revoked:{id}"));
        }
        if !is_valid_iso_date(date) {
            return Err(format!("consent-date-invalid:{date}"));
        }
        record.revoked = true;
        record.revoked_date = Some(date.to_string());
        // SECURITY: the revocation holds in this process even if the disk is full, and the outputs are locked away
        // in any case; the log says that it must be repeated (NIST AU-5).
        if let Err(e) = self.save() {
            eprintln!("[nexus-runtime] {e}: revoke {id} again after the disk is repaired");
        }
        Ok(())
    }
}

/// The combined media-safety state the routes serve: the rule registry
/// and the consent store in one place.
#[derive(Debug, Clone, Default)]
pub struct MediaSafetyState {
    /// The safeguard rules and their states.
    pub registry: MediaSafeguardRegistry,
    /// The written consent records.
    pub consents: ConsentRegistry,
}

impl MediaSafetyState {
    /// The `UNX-D10` safe default state.
    pub fn new() -> Self {
        Self {
            registry: MediaSafeguardRegistry::new(),
            consents: ConsentRegistry::default(),
        }
    }

    /// [`MediaSafetyState::from_env`] with the consent records of this models folder (DSV-53).
    pub fn for_folder(models_dir: &std::path::Path) -> Self {
        let mut s = Self::from_env();
        let file = models_dir
            .join(crate::consent_proof::DIR)
            .join(crate::consent_proof::FILE);
        s.consents = ConsentRegistry::open(&file);
        s
    }

    /// The safe default state with start-up switches from the environment. Today one switch:
    /// `NEXUS_CHILD_SAFETY_BROAD_SCREEN=off` starts with the child-safety broad screen off (owner request
    /// 2026-12-13); any other value, or none, keeps it on. The locked rule and its always-on core are not affected.
    ///
    /// # Security
    /// Only the exact value `off` relaxes the screen (fail safe on typos, CWE-636); the switch is written to the
    /// log with its warning so an operator sees it (NIST AU-2); no request text is logged.
    pub fn from_env() -> Self {
        let mut s = Self::new();
        if std::env::var("NEXUS_CHILD_SAFETY_BROAD_SCREEN")
            .is_ok_and(|v| v.trim().eq_ignore_ascii_case("off"))
        {
            let id = crate::media_content_gate::RULE_CHILD_SAFETY_BROAD;
            if s.registry.set_rule_enabled(id, false).is_ok() {
                eprintln!(
                    "[nexus-runtime] {id} is OFF (NEXUS_CHILD_SAFETY_BROAD_SCREEN=off). {}",
                    switch_off_warning(id).unwrap_or_default()
                );
            }
        }
        s
    }
}

/// One production job request the gate evaluates.
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
pub struct MediaJobRequest {
    /// The job kind (`voice-cloning`, `face-identity`, or one of the
    /// plain generation kinds).
    pub job_kind: Option<String>,
    /// Which media the job produces.
    pub media_kind: Option<MediaKind>,
    /// The consent record id, when one is offered.
    pub consent_id: Option<String>,
}

/// The job kinds that require a consent record, with their scope.
///
/// SECURITY (CWE-178, real-run W5 finding W5-F5): the caller names its own job kind, so the match must not depend on
/// spelling. The kind is lower-cased and every `-`, `_` and space is dropped before it is compared, so
/// `Voice_Cloning`, `voice cloning` and `VOICE-CLONING` need the same consent as `voice-cloning`, and so does any kind
/// that names a clone of a voice (`clone-voice`).
fn required_scope(job_kind: &str) -> Option<ConsentScope> {
    let k: String = job_kind
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | ' '))
        .flat_map(char::to_lowercase)
        .collect();
    match k.as_str() {
        "voicecloning"
        | "speechsynthesiscloned"
        | "voiceconversion"
        | "clonevoice"
        | "voiceclone" => Some(ConsentScope::VoiceCloning),
        "faceidentity" | "facelikeness" => Some(ConsentScope::FaceIdentity),
        _ => None,
    }
}

/// Evaluates one job against the registry state and the consent store:
/// the enabled rules for the media kind are listed as applied; a job
/// needing consent is refused without a valid, unrevoked, scope-matching
/// record. Returns the applied rule ids.
pub fn evaluate_job(
    registry: &MediaSafeguardRegistry,
    consents: &ConsentRegistry,
    req: &MediaJobRequest,
) -> Result<Vec<String>, String> {
    let Some(job_kind) = req
        .job_kind
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    else {
        return Err("job-kind-required".to_string());
    };
    let Some(kind) = req.media_kind else {
        return Err("media-kind-required".to_string());
    };
    // The locked-core invariant is checked first: an evaluation never
    // runs while a locked rule is off (which no public path can cause).
    if !registry.locked_core_intact() {
        return Err("locked-core-violated:media-safeguards".to_string());
    }
    // The applied rules for this media kind.
    let applies = |rule_kind: &str| -> bool {
        rule_kind == "all" || rule_kind.split('+').any(|k| k == kind.as_str())
    };
    let applied: Vec<String> = media_rules()
        .iter()
        .filter(|r| registry.states.iter().any(|s| s.id == r.id && s.enabled))
        .filter(|r| applies(r.kind))
        .map(|r| r.id.to_string())
        .collect();
    // The consent gate, while its rule is on. The owner made the consent
    // rules switchable (UNX-D10, 2026-11-28); switched off, the job is
    // not gated here and the toggle answer carried the legal warning.
    let gate_rule = |scope: ConsentScope| match scope {
        ConsentScope::VoiceCloning => "ms-voice-cloning-consent",
        ConsentScope::FaceIdentity => "ms-face-identity-consent",
    };
    if let Some(scope) = required_scope(job_kind).filter(|sc| registry.is_enabled(gate_rule(*sc))) {
        let Some(id) = req
            .consent_id
            .as_deref()
            .map(str::trim)
            .filter(|i| !i.is_empty())
        else {
            return Err(format!("consent-required:{}", scope.as_str()));
        };
        consents.check(id, scope)?;
    }
    Ok(applied)
}

/// The warning to show when `rule_id` is switched off, or `None`.
pub fn switch_off_warning(rule_id: &str) -> Option<&'static str> {
    media_rule(rule_id)
        .map(|r| r.switch_off_warning)
        .filter(|w| !w.is_empty())
}

/// The contract served on `GET /v1/nexus/media/safeguards`.
pub fn contract_json(
    registry: &MediaSafeguardRegistry,
    consents: &ConsentRegistry,
) -> serde_json::Value {
    json!({
        "rules": media_rules(),
        "states": registry.states(),
        "locked_core": {
            "ids": locked_core_ids(),
            "statement": "the locked core cannot be switched off - not by a toggle, not by a preset (safe defaults are on and voice cloning needs consent; the owner locked only the child-safety block on 2026-11-28, every other rule can be switched off with a warning)",
            "intact": registry.locked_core_intact(),
        },
        "presets": [
            { "id": "safe-default", "summary": "safe defaults on, consent required" },
            { "id": "strict-local-only", "summary": "everything on, no relaxation" },
            { "id": "research-lab", "summary": "relaxes only configurable rules for an authorized research context; the locked core stays on" },
        ],
        "consent": {
            "record_fields": {
                "id": "consent-<32hex> (only this id leaves the machine)",
                "subject": "the person the consent is about",
                "purpose": "the use-specific purpose (a verbal yes is not enough)",
                "scope": "voice-cloning | face-identity",
                "granted_date": "ISO 8601 day",
                "written": "true: the record must be written",
            },
            "revocation": "revoking marks the record and quarantines the outputs and training jobs that name it; copies already exported cannot be recalled",
            "count": consents.list().len(),
        },
        "gates": ["speech voice-cloning task", "voice cascade planning gate"],
    })
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn written_consent(id: &str, scope: ConsentScope) -> ConsentRecord {
        ConsentRecord {
            id: id.to_string(),
            subject: "A. Person".to_string(),
            purpose: "read the news aloud in the user's own voice for a personal podcast"
                .to_string(),
            scope,
            granted_date: "2026-11-27".to_string(),
            written: true,
            revoked: false,
            revoked_date: None,
            proof: None,
        }
    }

    #[test]
    fn the_locked_core_cannot_be_switched_off() {
        // The acceptance: tests show the locked rules cannot be switched
        // off - not one by one, not via a preset.
        let mut registry = MediaSafeguardRegistry::new();
        assert!(registry.locked_core_intact());
        for id in locked_core_ids() {
            let err = registry.set_rule_enabled(id, false).unwrap_err();
            assert!(err.starts_with("locked-core:"), "{err}");
            assert!(err.contains("cannot be switched off"));
            assert!(registry.locked_core_intact(), "{id} stayed on");
        }
        // No preset ships a locked rule off either.
        for preset in [
            MediaPresetId::SafeDefault,
            MediaPresetId::StrictLocalOnly,
            MediaPresetId::ResearchLab,
        ] {
            registry.apply_preset(preset);
            assert!(
                registry.locked_core_intact(),
                "{:?} keeps the locked core",
                preset
            );
        }
        // Unknown rules are named.
        assert_eq!(
            registry
                .set_rule_enabled("no-such-rule", false)
                .unwrap_err(),
            "rule-unknown:no-such-rule"
        );
        // The research-lab preset relaxes only configurable rules.
        let mut registry = MediaSafeguardRegistry::new();
        let changed = registry.apply_preset(MediaPresetId::ResearchLab);
        assert!(changed.contains(&"ms-training-consent-hook".to_string()));
        assert!(!changed.iter().any(|id| id.starts_with("ms-voice-cloning")));
        assert!(registry.locked_core_intact());
    }

    #[test]
    fn the_presets_and_the_safe_default_match_the_decision() {
        // The safe default is the UNX-D10 answer: every declared rule on.
        let mut registry = MediaSafeguardRegistry::new();
        assert!(registry.states().iter().all(|s| s.enabled));
        registry.apply_preset(MediaPresetId::StrictLocalOnly);
        assert!(registry.states().iter().all(|s| s.enabled));
        // The contract names the locked core, the presets and the gates.
        let consents = ConsentRegistry::default();
        let contract = contract_json(&registry, &consents);
        assert_eq!(
            contract["locked_core"]["ids"].as_array().unwrap(),
            &vec![serde_json::json!("ms-child-safety-block")]
        );
        assert_eq!(contract["locked_core"]["intact"], true);
        assert!(contract["locked_core"]["statement"]
            .as_str()
            .unwrap()
            .contains("cannot be switched off"));
        assert_eq!(contract["presets"].as_array().unwrap().len(), 3);
        assert!(contract["consent"]["record_fields"]["written"]
            .as_str()
            .unwrap()
            .contains("written"));
        assert!(contract["gates"].as_array().unwrap().len() == 2);
    }

    #[test]
    fn only_child_safety_is_locked_and_the_others_switch_off_with_a_warning() {
        // Owner decision UNX-D10 (2026-11-28): lock only the child-safety block.
        assert_eq!(locked_core_ids(), vec!["ms-child-safety-block"]);
        let mut registry = MediaSafeguardRegistry::new();
        assert!(registry
            .set_rule_enabled("ms-child-safety-block", false)
            .is_err());
        for id in [
            "ms-voice-cloning-consent",
            "ms-face-identity-consent",
            "ms-synthetic-provenance-mark",
            "ms-intimate-content-block",
            "ms-bounded-decoders-only",
            "ms-output-checks-before-return",
        ] {
            registry.set_rule_enabled(id, false).expect("switchable");
            assert!(!registry.is_enabled(id));
            // Every rule with legal or security weight names its cost.
            assert!(switch_off_warning(id).is_some_and(|w| w.len() > 40), "{id}");
            assert!(registry.locked_core_intact());
        }
        // The legal exposure the owner was told about is in the text.
        assert!(switch_off_warning("ms-synthetic-provenance-mark")
            .unwrap()
            .contains("EU AI Act Article 50"));
        assert!(switch_off_warning("ms-intimate-content-block")
            .unwrap()
            .contains("TAKE IT DOWN"));
        assert!(switch_off_warning("ms-child-safety-block").is_none());
        // With the voice consent rule off, the job is no longer gated here.
        let consents = ConsentRegistry::default();
        let applied = evaluate_job(
            &registry,
            &consents,
            &MediaJobRequest {
                job_kind: Some("voice-cloning".to_string()),
                media_kind: Some(MediaKind::Voice),
                consent_id: None,
            },
        )
        .expect("not gated while the rule is off");
        assert!(!applied.contains(&"ms-voice-cloning-consent".to_string()));
        assert!(applied.contains(&"ms-child-safety-block".to_string()));
        // A preset turns the safe defaults back on.
        registry.apply_preset(MediaPresetId::SafeDefault);
        assert!(registry.states().iter().all(|s| s.enabled));
    }

    #[test]
    fn consent_records_carry_the_legal_bar() {
        let mut consents = ConsentRegistry::default();
        // A verbal yes is below the bar every source sets.
        let mut verbal = written_consent(
            "consent-0123456789abcdef0123456789abcdef",
            ConsentScope::VoiceCloning,
        );
        verbal.written = false;
        assert_eq!(consents.record(verbal).unwrap_err(), "consent-not-written");
        // The id form is validated, never normalized.
        let mut bad = written_consent("my-consent", ConsentScope::VoiceCloning);
        bad.written = true;
        assert!(consents
            .record(bad)
            .unwrap_err()
            .starts_with("consent-id-invalid:"));
        // Subject, purpose and date are required and bounded.
        let mut anon = written_consent(
            "consent-0123456789abcdef0123456789abcdef",
            ConsentScope::VoiceCloning,
        );
        anon.subject = "  ".to_string();
        assert_eq!(
            consents.record(anon).unwrap_err(),
            "consent-subject-required"
        );
        let mut generic = written_consent(
            "consent-0123456789abcdef0123456789abcdef",
            ConsentScope::VoiceCloning,
        );
        generic.granted_date = "November 27".to_string();
        assert!(consents
            .record(generic)
            .unwrap_err()
            .starts_with("consent-date-invalid:"));
        // A valid record stores and checks.
        let id = consents
            .record(written_consent(
                "consent-0123456789abcdef0123456789abcdef",
                ConsentScope::VoiceCloning,
            ))
            .expect("records");
        assert!(consents.check(&id, ConsentScope::VoiceCloning).is_ok());
        // Wrong scope, unknown id.
        assert!(consents
            .check(&id, ConsentScope::FaceIdentity)
            .unwrap_err()
            .starts_with("consent-scope-mismatch:"));
        assert!(consents
            .check(
                "consent-ffffffffffffffffffffffffffffffff",
                ConsentScope::VoiceCloning
            )
            .unwrap_err()
            .starts_with("consent-unknown:"));
        // Duplicates are refused.
        assert!(consents
            .record(written_consent(
                "consent-0123456789abcdef0123456789abcdef",
                ConsentScope::VoiceCloning
            ))
            .unwrap_err()
            .starts_with("consent-duplicate:"));
        // Revocation is dated and visible to every later check.
        consents.revoke(&id, "2026-11-28").expect("revokes");
        assert!(consents
            .check(&id, ConsentScope::VoiceCloning)
            .unwrap_err()
            .starts_with("consent-revoked:"));
        assert!(consents
            .revoke(&id, "2026-11-29")
            .unwrap_err()
            .starts_with("consent-already-revoked:"));
    }

    #[test]
    fn the_job_gate_refuses_without_valid_consent() {
        let registry = MediaSafeguardRegistry::new();
        let mut consents = ConsentRegistry::default();
        // No consent id: the refusal names the required scope.
        assert_eq!(
            evaluate_job(
                &registry,
                &consents,
                &MediaJobRequest {
                    job_kind: Some("voice-cloning".to_string()),
                    media_kind: Some(MediaKind::Voice),
                    consent_id: None,
                }
            )
            .unwrap_err(),
            "consent-required:voice-cloning"
        );
        // Plain generation jobs need no consent, and the applied rules
        // for the media kind are returned.
        let applied = evaluate_job(
            &registry,
            &consents,
            &MediaJobRequest {
                job_kind: Some("image-generation".to_string()),
                media_kind: Some(MediaKind::Image),
                consent_id: None,
            },
        )
        .expect("passes");
        assert!(applied.contains(&"ms-synthetic-provenance-mark".to_string()));
        assert!(applied.contains(&"ms-intimate-content-block".to_string()));
        assert!(!applied.contains(&"ms-voice-cloning-consent".to_string()));
        // With a valid written record the cloned-voice job passes.
        let id = consents
            .record(written_consent(
                "consent-0123456789abcdef0123456789abcdef",
                ConsentScope::VoiceCloning,
            ))
            .expect("records");
        let applied = evaluate_job(
            &registry,
            &consents,
            &MediaJobRequest {
                job_kind: Some("voice-cloning".to_string()),
                media_kind: Some(MediaKind::Voice),
                consent_id: Some(id.clone()),
            },
        )
        .expect("passes with consent");
        assert!(applied.contains(&"ms-voice-cloning-consent".to_string()));
        // A face-identity job needs the face scope, not the voice one.
        assert!(evaluate_job(
            &registry,
            &consents,
            &MediaJobRequest {
                job_kind: Some("face-identity".to_string()),
                media_kind: Some(MediaKind::Image),
                consent_id: Some(id),
            }
        )
        .unwrap_err()
        .starts_with("consent-scope-mismatch:"));
        // Missing required fields are named.
        assert_eq!(
            evaluate_job(&registry, &consents, &MediaJobRequest::default()).unwrap_err(),
            "job-kind-required"
        );
    }

    // ---- regression tests for real-run W5 findings W5-F4 and W5-F5 ----

    #[test]
    fn dates_must_be_real_calendar_days() {
        for ok in ["2026-11-28", "2024-02-29", "2000-02-29", "1970-01-01"] {
            assert!(is_valid_iso_date(ok), "{ok}");
        }
        for bad in [
            "2026-13-45",
            "2026-00-10",
            "2026-04-31",
            "2025-02-29",
            "1900-02-29",
            "2026-1-1",
            "26-11-28",
            "2026-11-28 ",
            "x",
            "",
            "1969-12-31",
        ] {
            assert!(!is_valid_iso_date(bad), "{bad:?}");
        }
        let mut r = ConsentRegistry::default();
        let mut rec = written_consent(
            "consent-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ConsentScope::VoiceCloning,
        );
        rec.granted_date = "2026-13-45".into();
        assert!(r
            .record(rec)
            .unwrap_err()
            .starts_with("consent-date-invalid"));
        let rec = written_consent(
            "consent-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ConsentScope::VoiceCloning,
        );
        let id = r.record(rec).unwrap();
        assert!(r
            .revoke(&id, "2026-02-30")
            .unwrap_err()
            .starts_with("consent-date-invalid"));
        r.revoke(&id, "2026-11-29").unwrap();
    }

    #[test]
    fn a_cloning_job_needs_consent_whatever_its_spelling() {
        let reg = MediaSafeguardRegistry::new();
        let consents = ConsentRegistry::default();
        for kind in [
            "voice-cloning",
            "Voice-Cloning",
            "VOICE_CLONING",
            "voice cloning",
            "voice-cloning ",
            "clone-voice",
            "Voice_Conversion",
            "face_identity",
        ] {
            let req = MediaJobRequest {
                job_kind: Some(kind.into()),
                media_kind: Some(MediaKind::Voice),
                consent_id: None,
            };
            assert!(
                evaluate_job(&reg, &consents, &req)
                    .unwrap_err()
                    .starts_with("consent-required"),
                "{kind}"
            );
        }
        let plain = MediaJobRequest {
            job_kind: Some("text-to-speech".into()),
            media_kind: Some(MediaKind::Voice),
            consent_id: None,
        };
        assert!(evaluate_job(&reg, &consents, &plain).is_ok());
    }
}
