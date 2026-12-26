//! File: crates/nexus-embodb/src/pack_v2.rs
//!
//! Security references in this file: CWE-345, NIST SI-7, CWE-200, CWE-359, NIST AC-3, CWE-400, CWE-770, CWE-209 (cited in the comments below).
//!
//! Purpose: version 2 of the signed embodied pack (`nexus-embodb-pack-v2`), asked for by the embodied network
//! (P2P-AI `docs/roadmap/EMBODIED-NETWORK-PLAN.md`): ENW-11 app version fingerprints in the signed head, EMB-45
//! errand recipes, ENW-14 sound and vocal gesture segments with signed consent for anything made from a voice.
//! The container, signature and Merkle rules are those of `pack.rs` (v1); v1 packs stay readable.
//!
//! Head addition: `app_fps: [{"app", "version_label", "kind", "value"}]`, at most one per app in `apps`.
//! `kind` = `sha256-main-binary` (value: 64 lower-case hex) or `package-id` (value: `[A-Za-z0-9._+-]{1,128}`).
//!
//! Segments (all optional, JSON, strict):
//! - `recipes`: `{"recipes": [{"name", "title", "app"?, "doc_kinds": [..], "steps": [{"text", "needs": [..],
//!   "checkpoint"}], "contributors"}]}`: step lists with the kinds of documents they need, never values.
//! - `sounds`: `{"events": [{"label", "masks": [u32..], "voice_derived", "consent"?}]}`: band masks as
//!   `episodes.rs` stores them (no audio).
//! - `vocal`: `{"gestures": [{"program": GestureProgram, "voice_derived", "consent"?}]}`: parametric programs.
//!
//! Inputs: a publisher's own files (export) or a peer's pack (untrusted, checked here after the signature).
//! Outputs: a signed pack; counts of checked v2 items.
//!
//! Security controls:
//! - Provenance (ENW-11): the fingerprint is inside the signed head, so "app X version Y" can't be relabelled by a
//!   gateway (CWE-345, NIST SI-7).
//! - No values in recipes (EMB-45, CWE-200/CWE-359): step text refuses e-mail-like `@`, runs of 6+ digits (card,
//!   phone, account, id numbers) and anything that looks like a value; vault handles `{vault:<name>}` are allowed
//!   because they carry no value. A guard, not a proof: the commons still applies k-anonymity (`contributors`).
//! - Consent (ENW-14 / EMB-47, NIST AC-3): an item marked `voice_derived` must carry the speaker's Ed25519-signed
//!   consent (`voice.rs` record) that lists the `share` use and has not expired; it is verified on export and import.
//! - Bounds (CWE-400, CWE-770): item counts, string lengths and mask counts capped; `deny_unknown_fields` everywhere.
//! - Errors are fixed codes (CWE-209).
//!
//! Dependencies: serde/serde_json, ring (via `pack.rs` and `voice.rs`); nothing new.

use std::collections::BTreeMap;

use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};

use crate::pack::{
    digest_bytes, merkle_root, Head, Pack, SegmentRef, FORMAT_V2, MAX_PACK_BYTES, MERKLE_SCHEME,
};
use crate::store::{now_ms, printable, sha256_hex, EmbError};
use crate::vocal_gestures::GestureProgram;
use crate::voice::Consent;

/// Most recipes / sound events / vocal gestures in one segment.
pub const MAX_ITEMS: usize = 2_000;
/// Most steps in one recipe.
pub const MAX_STEPS: usize = 200;
/// Most band-mask frames in one sound event (as `episodes.rs` keeps).
pub const MAX_MASK_FRAMES: usize = crate::episodes::MAX_REF_FRAMES;

const BAD: EmbError = EmbError("bad_pack");

/// One signed app version fingerprint (ENW-11).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppFp {
    pub app: String,
    /// Human label such as `16.89`; informative, the fingerprint is what matches.
    pub version_label: String,
    /// `sha256-main-binary` or `package-id`.
    pub kind: String,
    pub value: String,
}

/// A recipe step.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RecipeStep {
    pub text: String,
    /// Document kinds this step needs (subset of the recipe's `doc_kinds`).
    #[serde(default)]
    pub needs: Vec<String>,
    /// Stop and check with the person (or a done-criterion) before going on.
    #[serde(default)]
    pub checkpoint: bool,
}

/// An errand recipe (EMB-45).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    pub name: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    pub doc_kinds: Vec<String>,
    pub steps: Vec<RecipeStep>,
    /// Distinct contributors behind this recipe (the commons publishes only above its k).
    pub contributors: u32,
}

/// The `recipes` segment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct RecipesSegment {
    pub recipes: Vec<Recipe>,
}

/// A speaker's consent as signed (see `voice.rs`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SignedConsent {
    pub consent: Consent,
    /// Ed25519 signature over `consent.signing_bytes()`, 128 hex characters.
    pub signature: String,
}

/// A sound event (EMB-8 band masks).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SoundItem {
    pub label: String,
    pub masks: Vec<u32>,
    pub voice_derived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent: Option<SignedConsent>,
}

/// The `sounds` segment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct SoundsSegment {
    pub events: Vec<SoundItem>,
}

/// A vocal gesture (EMB-28 program).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct VocalItem {
    pub program: GestureProgram,
    pub voice_derived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent: Option<SignedConsent>,
}

/// The `vocal` segment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct VocalSegment {
    pub gestures: Vec<VocalItem>,
}

/// Counts of v2 items that passed their checks.
#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct V2Counts {
    pub recipes: usize,
    pub sounds: usize,
    pub vocal: usize,
}

/// Optional v2 content for [`export`].
#[derive(Debug, Clone, Default)]
pub struct V2Content {
    pub app_fps: Vec<AppFp>,
    pub recipes: Option<RecipesSegment>,
    pub sounds: Option<SoundsSegment>,
    pub vocal: Option<VocalSegment>,
}

fn ident(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.')
        })
}

/// Checks the head's fingerprints: known kind, well-formed value, app listed, one per app.
pub fn check_app_fps(apps: &[String], fps: &[AppFp]) -> Result<(), EmbError> {
    let mut seen = std::collections::BTreeSet::new();
    for f in fps {
        let value_ok = match f.kind.as_str() {
            "sha256-main-binary" => {
                f.value.len() == 64
                    && f.value
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            }
            "package-id" => {
                !f.value.is_empty()
                    && f.value.len() <= 128
                    && f.value.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')
                    })
            }
            _ => false,
        };
        if !value_ok
            || !apps.contains(&f.app)
            || !printable(&f.version_label, 64)
            || !seen.insert(f.app.clone())
        {
            return Err(BAD);
        }
    }
    Ok(())
}

/// True when `text` looks free of personal values. Allows `{vault:<name>}` handles.
///
/// Security: refuses `@` (e-mail addresses), runs of 6 or more digits once spaces, dots, slashes and dashes are
/// ignored (card, phone, account, passport, tax numbers) (CWE-359). A heuristic guard, documented as such.
pub fn no_values(text: &str) -> bool {
    if !printable(text, 256) || text.contains('@') {
        return false;
    }
    // Handles carry no value; strip them before the digit check, but they must be well-formed.
    let stripped = match crate::vault::handles(text) {
        Ok(_) => {
            let mut out = String::new();
            let mut rest = text;
            while let Some(i) = rest.find("{vault:") {
                out.push_str(&rest[..i]);
                let end = rest[i..].find('}').map_or(rest.len(), |e| i + e + 1);
                rest = &rest[end..];
            }
            out.push_str(rest);
            out
        }
        Err(_) => return false,
    };
    let mut run = 0;
    for c in stripped.chars() {
        if c.is_ascii_digit() {
            run += 1;
            if run >= 6 {
                return false;
            }
        } else if !matches!(c, ' ' | '-' | '.' | '/') {
            run = 0;
        }
    }
    true
}

fn check_consent(voice_derived: bool, c: &Option<SignedConsent>, now: i64) -> Result<(), EmbError> {
    match (voice_derived, c) {
        (false, None) => Ok(()),
        (false, Some(_)) => Err(BAD),
        (true, None) => Err(EmbError("needs_consent")),
        (true, Some(sc)) => {
            // SECURITY: the speaker signed these terms, they include sharing, and they have not expired (AC-3).
            sc.consent.verify(&sc.signature, now)?;
            if !sc.consent.uses.iter().any(|u| u == "share") {
                return Err(EmbError("consent_not_share"));
            }
            Ok(())
        }
    }
}

/// Checks a recipes segment. `apps`: the head's apps (a recipe's `app`, when set, must be one of them).
pub fn check_recipes(seg: &RecipesSegment, apps: &[String]) -> Result<usize, EmbError> {
    if seg.recipes.len() > MAX_ITEMS {
        return Err(EmbError("too_large"));
    }
    for r in &seg.recipes {
        if !ident(&r.name, 64)
            || !no_values(&r.title)
            || r.app.as_ref().is_some_and(|a| !apps.iter().any(|x| x == a))
            || r.doc_kinds.len() > 32
            || r.doc_kinds.iter().any(|d| !ident(d, 48))
            || r.steps.is_empty()
            || r.steps.len() > MAX_STEPS
            || r.contributors == 0
        {
            return Err(BAD);
        }
        for s in &r.steps {
            if !no_values(&s.text)
                || s.needs.len() > 32
                || s.needs.iter().any(|n| !r.doc_kinds.contains(n))
            {
                return Err(EmbError("recipe_has_values_or_bad_step"));
            }
        }
    }
    Ok(seg.recipes.len())
}

/// Checks a sounds segment.
pub fn check_sounds(seg: &SoundsSegment, now: i64) -> Result<usize, EmbError> {
    if seg.events.len() > MAX_ITEMS {
        return Err(EmbError("too_large"));
    }
    for e in &seg.events {
        if !printable(&e.label, 64) || e.masks.is_empty() || e.masks.len() > MAX_MASK_FRAMES {
            return Err(BAD);
        }
        check_consent(e.voice_derived, &e.consent, now)?;
    }
    Ok(seg.events.len())
}

/// Checks a vocal segment: program ranges are refused (not clamped) when out of the renderer's range.
pub fn check_vocal(seg: &VocalSegment, now: i64) -> Result<usize, EmbError> {
    if seg.gestures.len() > MAX_ITEMS {
        return Err(EmbError("too_large"));
    }
    for g in &seg.gestures {
        let p = &g.program;
        let in_range = |v: f64, lo: f64, hi: f64| v.is_finite() && (lo..=hi).contains(&v);
        if !ident(&p.name, 64)
            || (!p.notes.is_empty() && !printable(&p.notes, 256))
            || !(20..=5_000).contains(&p.duration_ms)
            || !(8_000..=48_000).contains(&p.sample_rate)
            || !in_range(p.f0_start_hz, 50.0, 8_000.0)
            || !in_range(p.f0_end_hz, 50.0, 8_000.0)
            || !in_range(p.am_hz, 0.0, 40.0)
            || !in_range(p.noise_mix, 0.0, 1.0)
            || !in_range(p.gain, 0.05, 1.0)
        {
            return Err(BAD);
        }
        check_consent(g.voice_derived, &g.consent, now)?;
    }
    Ok(seg.gestures.len())
}

/// Checks every v2 segment present in a pack whose head was already verified. A v1 pack has none.
pub fn check_segments(p: &Pack) -> Result<V2Counts, EmbError> {
    // SECURITY: NXDB-101: named fields only, at every depth, as nxdb and the Go reader do (CWE-436).
    let h: Head = nexus_nxdb::named_json::read(p.head.as_bytes()).map_err(|_| BAD)?;
    let now = now_ms();
    let mut c = V2Counts::default();
    if let Some(t) = p.segments.get("recipes") {
        let seg: RecipesSegment = nexus_nxdb::named_json::read(t.as_bytes()).map_err(|_| BAD)?;
        c.recipes = check_recipes(&seg, &h.apps)?;
    }
    if let Some(t) = p.segments.get("sounds") {
        let seg: SoundsSegment = nexus_nxdb::named_json::read(t.as_bytes()).map_err(|_| BAD)?;
        c.sounds = check_sounds(&seg, now)?;
    }
    if let Some(t) = p.segments.get("vocal") {
        let seg: VocalSegment = nexus_nxdb::named_json::read(t.as_bytes()).map_err(|_| BAD)?;
        c.vocal = check_vocal(&seg, now)?;
    }
    Ok(c)
}

/// Signs a v2 pack from the v1 segments `base` (as `pack::export` built them, may be empty) plus `v2` content.
/// `created_at` is normally `now_ms()`; tests pass a fixed time for the cross-language vector. `pq` is this
/// machine's ML-DSA-65 key: `Some` writes the hybrid envelope v2 (NTI-106), `None` the Ed25519-only envelope v1.
///
/// Errors: `bad_app`, `bad_pack` (a v2 item failed its check), `needs_consent`, `consent_not_share`,
/// `nothing_to_pack`, `too_large`, `store`, `bad_key`.
pub fn export(
    apps: &[String],
    base: BTreeMap<String, String>,
    v2: &V2Content,
    key: &Ed25519KeyPair,
    pq: Option<&nexus_pq_sign::PqSigningKey>,
    created_at: i64,
) -> Result<Pack, EmbError> {
    if apps.is_empty()
        || apps.len() > 64
        || apps.iter().any(|a| crate::atlas::check_app(a).is_err())
    {
        return Err(EmbError("bad_app"));
    }
    check_app_fps(apps, &v2.app_fps)?;
    let now = now_ms();
    let mut segs = base;
    segs.retain(|k, _| k == "atlas" || k == "skills");
    if let Some(r) = &v2.recipes {
        check_recipes(r, apps)?;
        segs.insert(
            "recipes".into(),
            serde_json::to_string(r).map_err(|_| EmbError("store"))?,
        );
    }
    if let Some(s) = &v2.sounds {
        check_sounds(s, now)?;
        segs.insert(
            "sounds".into(),
            serde_json::to_string(s).map_err(|_| EmbError("store"))?,
        );
    }
    if let Some(v) = &v2.vocal {
        check_vocal(v, now)?;
        segs.insert(
            "vocal".into(),
            serde_json::to_string(v).map_err(|_| EmbError("store"))?,
        );
    }
    if segs.is_empty() {
        return Err(EmbError("nothing_to_pack"));
    }
    let refs: Vec<SegmentRef> = segs
        .iter()
        .map(|(n, t)| SegmentRef {
            name: n.clone(),
            bytes: t.len() as u64,
            sha256: sha256_hex(t.as_bytes()),
        })
        .collect();
    let leaves: Vec<(String, [u8; 32])> = refs
        .iter()
        .map(|r| (r.name.clone(), digest_bytes(&r.sha256).unwrap_or([0; 32])))
        .collect();
    let head = Head {
        format: FORMAT_V2.into(),
        created_at,
        apps: apps.to_vec(),
        segments: refs,
        merkle_scheme: MERKLE_SCHEME.into(),
        merkle_root: hex::encode(merkle_root(&leaves)),
        app_fps: v2.app_fps.clone(),
    };
    let head_text = serde_json::to_string(&head).map_err(|_| EmbError("store"))?;
    let total: u64 = head_text.len() as u64 + segs.values().map(|t| t.len() as u64).sum::<u64>();
    if total > MAX_PACK_BYTES {
        return Err(EmbError("too_large"));
    }
    // NTI-106: `pq = Some(..)` signs envelope v2 (Ed25519 + ML-DSA-65 over the same domain-separated bytes).
    crate::pack::sign_pack(head_text, segs, key, pq)
}
