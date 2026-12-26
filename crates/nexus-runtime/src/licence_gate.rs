//! LIC-6: opt-in licence gate for the runtime model loader.
//!
//! Purpose: when an operator sets `NEXUS_LICENCE_ACCEPTED`, the runtime refuses
//! to load a model whose licence is not in that set, on its own, before any
//! weight is read. Without the variable nothing changes (the gate is off), so
//! this file is the "unstable code in a separate opt-in file" the owner asked
//! for on 2026-12-05. Plan: docs/features/licence-detection-and-pools.md §9.
//!
//! Inputs (trust boundaries):
//! - `NEXUS_LICENCE_ACCEPTED`: comma-separated registry ids
//!   (`registry/unx-license-flags.json`), set by the operator. Untrusted text:
//!   every entry must be a registry id, at most 64 entries; anything else makes
//!   the gate refuse EVERY load (fail closed) instead of silently widening.
//! - `NEXUS_LICENCE_ALLOW_UNKNOWN`: `1`/`true` lets models whose licence cannot
//!   be identified load. Off by default.
//! - The model file the server's loader is about to open (already resolved
//!   inside the models directory by `resolve_model_path`, CWE-22).
//! - The model named on the command line of `nexus-runtime run`.
//!
//! Who asks the gate: `serve` for each model that a request wants an answer
//! from, `run`, and the search of `decide --next-models-dir`. Nothing else asks
//! it: not `bench`, `guard`, training, distillation, growth, the swarm's model
//! parts, or the models that `decide` is given by name.
//!
//! Outputs: a [`GateDecision`] (allowed or not, the licence found, the outcome
//! and, for `.nxm` composites, the optional components left out).
//!
//! How a licence is decided:
//! - `.nxm` v2.1 composite: every component's licence record
//!   (`runtime_license_manifest`) through `select_licence_pool`; `routed` and
//!   `routed_partial` (only optional components left out) load, a required
//!   component that does not fit (`licence_pool_denied`) refuses the model.
//! - Any other file (`.nexus`, compiled `.nxm`, GGUF, safetensors, ONNX):
//!   `nexus_detect::licence_detect::detect_model_licence` (weight header, model
//!   card, licence files next to it).
//!
//! Security controls: deny by default once enabled (NIST AC-3, AC-6); unknown
//! and conflicting licences refused unless explicitly allowed (CWE-20,
//! CWE-863); bounded policy (CWE-770); reads are bounded and links refused by
//! the detector (CWE-22/59/400); refusal messages name the licence id only, no
//! paths (CWE-200, CWE-532).
//!
//! Dependencies: `nexus-detect` (detector + registry vocabulary) and
//! `nexus-ollama` (composite reader + licence pools), both in this workspace.

use std::path::Path;
use std::sync::OnceLock;

use nexus_detect::acquire::Limits;
use nexus_detect::licence_detect::detect_model_licence;
use nexus_detect::record::Vocabulary;
use nexus_ollama::licence_pool::{select_licence_pool, LicencePoolPolicy, MAX_POLICY_ENTRIES};

use crate::error::{Result as RuntimeResult, RuntimeError};

/// Environment variable naming the accepted licence ids (gate on when set).
pub const ENV_ACCEPTED: &str = "NEXUS_LICENCE_ACCEPTED";
/// Environment variable allowing models whose licence is `unknown`.
pub const ENV_ALLOW_UNKNOWN: &str = "NEXUS_LICENCE_ALLOW_UNKNOWN";

/// The operator's licence policy for loading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatePolicy {
    /// Gate on: only these registry ids load.
    Enforce {
        /// Accepted registry ids (validated, de-duplicated, sorted).
        accepted: Vec<String>,
        /// Whether `unknown` licences may load.
        allow_unknown: bool,
    },
    /// The variable was set but invalid: refuse every load (fail closed).
    Invalid(String),
}

/// The gate's answer for one model.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct GateDecision {
    /// Whether the loader may open the model.
    pub allowed: bool,
    /// The model's licence: a registry id, `unknown`, or for a composite the
    /// sorted, de-duplicated ids of its components joined with ` AND `.
    pub licence: String,
    /// `routed`, `routed_partial`, `licence_denied`, `licence_unknown`,
    /// `licence_pool_denied` or `invalid_policy`.
    pub outcome: String,
    /// Optional composite components left out (empty for single models).
    pub excluded: Vec<String>,
    /// Plain-language reason (no paths).
    pub reason: String,
}

/// Parses the two environment values into a policy.
///
/// `accepted = None` (variable unset) means the gate is off and `None` is
/// returned. An empty, oversized or unrecognised list returns
/// [`GatePolicy::Invalid`], which refuses every load.
///
/// # Security
/// Only registry ids are accepted (allow-list, CWE-20); at most
/// [`MAX_POLICY_ENTRIES`] entries (CWE-770). `unknown` may not be listed as an
/// accepted id: it is only enabled through the separate allow flag, so a typo
/// in the list cannot let unidentified models through.
pub fn parse_policy(
    vocab: &Vocabulary,
    accepted: Option<&str>,
    allow_unknown: Option<&str>,
) -> Option<GatePolicy> {
    let raw = accepted?;
    let parts: Vec<String> = raw
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Some(GatePolicy::Invalid(format!(
            "{ENV_ACCEPTED} is set but lists no licence"
        )));
    }
    if parts.len() > MAX_POLICY_ENTRIES {
        return Some(GatePolicy::Invalid(format!(
            "{ENV_ACCEPTED} lists more than {MAX_POLICY_ENTRIES} licences"
        )));
    }
    let mut ids = Vec::with_capacity(parts.len());
    for p in parts {
        // SECURITY: registry ids only (an SPDX spelling maps to its id);
        // `unknown` only through the allow flag.
        let id = Some(nexus_detect::licence_detect::resolve_declared(vocab, &p));
        let Some(id) = id.filter(|id| id != "unknown") else {
            // The entry is operator text: show at most 40 safe characters (CWE-117).
            let shown: String = p
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
                .take(40)
                .collect();
            return Some(GatePolicy::Invalid(format!(
                "{ENV_ACCEPTED} names an unknown licence id `{shown}`"
            )));
        };
        ids.push(id);
    }
    ids.sort();
    ids.dedup();
    let allow = allow_unknown
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    Some(GatePolicy::Enforce {
        accepted: ids,
        allow_unknown: allow,
    })
}

/// The process-wide policy, read once from the environment.
///
/// The environment is read at first use and never again, so a running server
/// cannot be widened by a later change to its environment (NIST CM-6).
pub fn policy_from_env() -> Option<&'static GatePolicy> {
    static POLICY: OnceLock<Option<GatePolicy>> = OnceLock::new();
    POLICY
        .get_or_init(|| {
            let acc = std::env::var(ENV_ACCEPTED).ok();
            let unk = std::env::var(ENV_ALLOW_UNKNOWN).ok();
            parse_policy(Vocabulary::builtin(), acc.as_deref(), unk.as_deref())
        })
        .as_ref()
}

fn is_nxm(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("nxm"))
}

/// Decides whether `path` may load under `policy`.
///
/// Pure apart from bounded reads of the model file and its folder.
pub fn check_path(vocab: &Vocabulary, path: &Path, policy: &GatePolicy) -> GateDecision {
    let (accepted, allow_unknown) = match policy {
        GatePolicy::Invalid(reason) => return invalid(reason),
        GatePolicy::Enforce {
            accepted,
            allow_unknown,
        } => (accepted, *allow_unknown),
    };
    // Composite: per-component pools (LIC-4 rules).
    if is_nxm(path) {
        if let Ok(opened) = nexus_ollama::composite_v21::open_composite(path) {
            let identity = &opened.directory.identity;
            let sel = select_licence_pool(
                vocab,
                identity,
                &LicencePoolPolicy {
                    accepted: accepted.clone(),
                    allow_unknown,
                    uses: vec![],
                },
            );
            let mut lic: Vec<String> = sel
                .units
                .iter()
                .flat_map(|u| u.licences.iter().cloned())
                .collect();
            lic.sort();
            lic.dedup();
            let allowed = sel.outcome == "routed" || sel.outcome == "routed_partial";
            return GateDecision {
                allowed,
                licence: if lic.is_empty() {
                    "unknown".into()
                } else {
                    lic.join(" AND ")
                },
                outcome: sel.outcome,
                excluded: sel.excluded,
                reason: sel.reason,
            };
        }
        // Not a v2.1 composite (a compiled `.nxm`): fall through to detection.
    }
    let det = detect_model_licence(vocab, path, &Limits::default());
    decide(det.id, det.conflict, accepted, allow_unknown)
}

/// Decides an Ollama model by its licence layer text (`application/vnd.ollama.image.license`),
/// identified with the same fingerprints as licence files. No text means `unknown`.
pub fn check_ollama_text(text: Option<&str>, policy: &GatePolicy) -> GateDecision {
    match policy {
        GatePolicy::Invalid(r) => invalid(r),
        GatePolicy::Enforce {
            accepted,
            allow_unknown,
        } => {
            let id = text
                .map(|t| nexus_detect::licence_detect::ollama_layer_evidence(t).id)
                .unwrap_or_else(|| "unknown".to_string());
            decide(id, false, accepted, *allow_unknown)
        }
    }
}

fn invalid(reason: &str) -> GateDecision {
    GateDecision {
        allowed: false,
        licence: "unknown".into(),
        outcome: "invalid_policy".into(),
        excluded: vec![],
        reason: reason.to_string(),
    }
}

/// The single-licence rule: accepted id loads; `unknown` only with the allow flag.
fn decide(id: String, conflict: bool, accepted: &[String], allow_unknown: bool) -> GateDecision {
    let (allowed, outcome, reason) = if id == "unknown" {
        if allow_unknown {
            (
                true,
                "routed",
                format!("licence unknown, allowed by {ENV_ALLOW_UNKNOWN}"),
            )
        } else {
            (
                false,
                "licence_unknown",
                format!(
                    "the model's licence could not be identified{}; add a model card or LICENSE next to it, or set {ENV_ALLOW_UNKNOWN}=1",
                    if conflict { " (sources disagree)" } else { "" }
                ),
            )
        }
    } else if accepted.iter().any(|a| a == &id) {
        (true, "routed", format!("licence {id} is accepted"))
    } else {
        (
            false,
            "licence_denied",
            format!("licence {id} is not in {ENV_ACCEPTED}"),
        )
    };
    GateDecision {
        allowed,
        licence: id,
        outcome: outcome.into(),
        excluded: vec![],
        reason,
    }
}

/// LIC-7: the licence this node reports for a model in `/api/show`
/// (`nexus_licence`), so P2P-AI can show it as an advisory record.
///
/// Returns `{id, spdx, source, conflict, components}`: for a `.nxm` v2.1
/// composite `id` is `composite` and `components` lists each component's
/// licence ids; otherwise `id` is a registry id or `unknown` and `source` is
/// the evidence that decided it. Registry ids only, no paths or raw licence
/// text (CWE-200). It is a report, not a permission: the gateway never routes
/// on it unless an operator trusts this node for licence attestations.
pub fn describe(vocab: &Vocabulary, path: &Path) -> serde_json::Value {
    if is_nxm(path) {
        if let Ok(opened) = nexus_ollama::composite_v21::open_composite(path) {
            let man = nexus_ollama::runtime_license_manifest(&opened.directory.identity);
            let comps: Vec<serde_json::Value> = man
                .units
                .iter()
                .take(nexus_ollama::licence_pool::MAX_POOL_COMPONENTS)
                .map(|u| {
                    // The declared expression resolved to one registry id, or `unknown`
                    // for a multi-licence expression (kept whole by the pool route).
                    let id = nexus_detect::licence_detect::resolve_declared(vocab, &u.declared);
                    serde_json::json!({ "component": u.id, "licence": id, "scope": u.scope })
                })
                .collect();
            return serde_json::json!({
                "id": "composite",
                "source": "nxm_component",
                "conflict": false,
                "complete": man.complete,
                "components": comps,
            });
        }
    }
    let det = detect_model_licence(vocab, path, &Limits::default());
    serde_json::json!({
        "id": det.id,
        "spdx": det.spdx,
        "source": det.decided_by.map(|s| s.label()),
        "conflict": det.conflict,
        "components": [],
    })
}

/// Loader hook for a file in the models folder: `Ok(None)` when the gate is
/// off, `Ok(Some(decision))` when the model may load, `Err(reason)` when it
/// must not.
pub fn enforce(path: &Path) -> Result<Option<GateDecision>, String> {
    let Some(policy) = policy_from_env() else {
        return Ok(None);
    };
    finish(check_path(Vocabulary::builtin(), path, policy))
}

/// Loader hook for a direct (GGUF / safetensors / Ollama / LM Studio) model.
/// Ollama models are decided by their licence layer; the others by the
/// detector on the file or folder.
pub fn enforce_direct(
    path: &Path,
    ollama_licence_text: Option<&str>,
    is_ollama: bool,
) -> Result<Option<GateDecision>, String> {
    let Some(policy) = policy_from_env() else {
        return Ok(None);
    };
    let d = if is_ollama {
        check_ollama_text(ollama_licence_text, policy)
    } else {
        check_path(Vocabulary::builtin(), path, policy)
    };
    finish(d)
}

/// Command-line hook for the model of `nexus-runtime run`: `Ok(())` when the gate is off or the model may load.
///
/// * `model` - what the person typed: a file, a model folder, `ollama:<name:tag>` or `lmstudio:<id>`.
///
/// # Errors
/// `Security` with the gate's reason when the licence is refused; `ModelNotFound` when there is no such model.
///
/// # Security
/// Call it before the model is opened, so that no weight of a refused model is read (NIST AC-3, CWE-863).
pub fn enforce_named(model: &Path) -> RuntimeResult<()> {
    match policy_from_env() {
        Some(policy) => check_named(Vocabulary::builtin(), model, policy),
        None => Ok(()),
    }
}

/// The rule behind [`enforce_named`], with the policy as an argument.
fn check_named(vocab: &Vocabulary, model: &Path, policy: &GatePolicy) -> RuntimeResult<()> {
    let spec = model.to_str().unwrap_or("");
    // The same order as the loader (`direct_load::open_if_direct`): a file that exists wins over a store name.
    let decision = if model.exists() {
        // The model card is looked for in the folder of the file, so a bare file name needs its folder first.
        check_path(vocab, &std::path::absolute(model)?, policy)
    } else if let Some(name) = spec.strip_prefix("ollama:") {
        let dir = nexus_ollama::discover_models_dir(None)
            .ok_or_else(|| RuntimeError::ModelNotFound("no Ollama models folder found".into()))?;
        let entry = nexus_ollama::resolve_ollama_model(&dir, name)?;
        check_ollama_text(entry.license.as_deref(), policy)
    } else if let Some(id) = spec.strip_prefix("lmstudio:") {
        let entry = crate::direct_load::find_lmstudio_model(id)?;
        check_path(vocab, &entry.path, policy)
    } else {
        return Err(RuntimeError::ModelNotFound(
            "there is no model file or folder with this name".into(),
        ));
    };
    finish(decision).map_err(RuntimeError::Security)?;
    Ok(())
}

fn finish(d: GateDecision) -> Result<Option<GateDecision>, String> {
    if d.allowed {
        Ok(Some(d))
    } else {
        Err(format!("licence gate ({}): {}", d.outcome, d.reason))
    }
}

/// Fixed refusal when a licence pool names parts the model cannot leave out (CWE-209: no ids or paths echoed).
pub const POOL_MISMATCH: &str =
    "licence pool: this model has no such optional parts to leave out, so it cannot run inside the requested pool";

/// LIC-10b: checks a request's licence-pool exclusions against the model it is about to run.
///
/// * `path` - the model file inside the models folder (`resolve_model_path`), or `None` for a direct model
///   (GGUF / safetensors / Ollama / LM Studio), which has no parts that can be left out.
/// * `exclude` - part ids already shape-checked by `nexus_p2p_profile::parse_licence_pool`.
///
/// Returns `Ok(())` only when the model is a `.nxm` v2.1 composite and every excluded id is one of its OPTIONAL
/// components, and none of them is the packed text model that the run itself would load (RRB-013). The chat and
/// generate paths load only that model or the compiled / embedded text weights, so after this check the run cannot use
/// an excluded part. Any other case (unknown id, a required component, a non-composite model) is refused with
/// [`POOL_MISMATCH`].
///
/// # Security
/// Fails closed (NIST AC-3, CWE-863): a pool the runtime cannot prove it honours is refused, never ignored.
/// Bounded work: at most 64 ids against the composite's bounded component list (CWE-400). The reader is the
/// verified composite reader (`open_composite`, bounded and digest-checked).
pub fn check_pool_exclude(path: Option<&Path>, exclude: &[String]) -> Result<(), &'static str> {
    if exclude.is_empty() {
        return Ok(());
    }
    let Some(path) = path.filter(|p| is_nxm(p)) else {
        return Err(POOL_MISMATCH);
    };
    let opened = nexus_ollama::composite_v21::open_composite(path).map_err(|_| POOL_MISMATCH)?;
    let comps = &opened.directory.identity.components;
    // SECURITY: every id must name an optional component; a required one can never be left out.
    let ok = exclude
        .iter()
        .all(|id| comps.iter().any(|c| &c.id == id && !c.required));
    // SECURITY: a composite's packed text model is what runs, optional or not, so it cannot be left out (CWE-863).
    let runs = nexus_ollama::composite_v21::runnable_component(&opened)
        .map_err(|_| POOL_MISMATCH)?
        .is_some_and(|(c, _)| exclude.contains(&c.id));
    if ok && !runs {
        Ok(())
    } else {
        Err(POOL_MISMATCH)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn v() -> &'static Vocabulary {
        Vocabulary::builtin()
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-licgate-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn enforce_policy(ids: &str, unk: Option<&str>) -> GatePolicy {
        parse_policy(v(), Some(ids), unk).unwrap()
    }

    #[test]
    fn unset_means_gate_off() {
        assert_eq!(parse_policy(v(), None, Some("1")), None);
    }

    #[test]
    fn invalid_lists_fail_closed() {
        for bad in ["", " , ", "mit,not-a-licence", "unknown", "mit,unknown"] {
            assert!(
                matches!(
                    parse_policy(v(), Some(bad), None),
                    Some(GatePolicy::Invalid(_))
                ),
                "{bad:?} should be invalid"
            );
        }
        let many = vec!["mit"; MAX_POLICY_ENTRIES + 1].join(",");
        assert!(matches!(
            parse_policy(v(), Some(&many), None),
            Some(GatePolicy::Invalid(_))
        ));
        let d = tmpdir("inv");
        let p = d.join("m.gguf");
        fs::write(&p, b"x").unwrap();
        let dec = check_path(v(), &p, &GatePolicy::Invalid("x".into()));
        assert!(!dec.allowed);
        assert_eq!(dec.outcome, "invalid_policy");
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn valid_list_is_normalised() {
        assert_eq!(
            enforce_policy(" MIT , apache-2.0,mit,qwen ", Some("true")),
            GatePolicy::Enforce {
                accepted: vec!["apache-2.0".into(), "mit".into(), "qwen".into()],
                allow_unknown: true
            }
        );
    }

    #[test]
    fn card_licence_accepted_denied_and_unknown() {
        let d = tmpdir("card");
        let p = d.join("model.gguf");
        fs::write(&p, b"not really gguf").unwrap();
        // No evidence at all: unknown -> refused unless allowed.
        let dec = check_path(v(), &p, &enforce_policy("mit", None));
        assert_eq!(
            (dec.allowed, dec.outcome.as_str()),
            (false, "licence_unknown")
        );
        let dec = check_path(v(), &p, &enforce_policy("mit", Some("1")));
        assert!(dec.allowed);
        // A card next to the file decides it.
        fs::write(
            d.join("README.md"),
            "---\nlicense: other\nlicense_name: qwen-research\n---\n",
        )
        .unwrap();
        let dec = check_path(v(), &p, &enforce_policy("apache-2.0,mit", Some("1")));
        assert_eq!(
            (dec.allowed, dec.outcome.as_str(), dec.licence.as_str()),
            (false, "licence_denied", "qwen-research")
        );
        let dec = check_path(v(), &p, &enforce_policy("qwen-research", None));
        assert!(dec.allowed);
        // The refusal names the licence, never the path.
        let dec = check_path(v(), &p, &enforce_policy("mit", None));
        assert!(!dec.reason.contains(d.to_str().unwrap()));
        fs::remove_dir_all(&d).ok();
    }

    /// `nexus-runtime run` follows the same rule as the server, and a wrong name is not reported as a licence fault.
    #[test]
    fn a_model_named_on_the_command_line_follows_the_rule() {
        let d = tmpdir("named");
        let p = d.join("model.gguf");
        fs::write(&p, b"not really gguf").unwrap();
        fs::write(d.join("README.md"), "---\nlicense: llama3.1\n---\n").unwrap();
        assert!(check_named(v(), &p, &enforce_policy("llama3.1", None)).is_ok());
        let refused = check_named(v(), &p, &enforce_policy("mit", None)).unwrap_err();
        assert!(matches!(refused, RuntimeError::Security(_)), "{refused}");
        assert!(refused.to_string().contains("licence_denied"), "{refused}");
        // A list with a mistake refuses every model.
        assert!(check_named(v(), &p, &GatePolicy::Invalid("bad".into())).is_err());
        let missing = check_named(v(), &d.join("no.gguf"), &enforce_policy("mit", None));
        assert!(matches!(missing, Err(RuntimeError::ModelNotFound(_))));
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn ollama_layer_text_decides_ollama_models() {
        let p = enforce_policy("llama3.1", None);
        assert!(check_ollama_text(Some("LLAMA 3.1 COMMUNITY LICENSE AGREEMENT ..."), &p).allowed);
        let d = check_ollama_text(Some("LLAMA 3.2 COMMUNITY LICENSE AGREEMENT"), &p);
        assert_eq!((d.allowed, d.outcome.as_str()), (false, "licence_denied"));
        assert_eq!(check_ollama_text(None, &p).outcome, "licence_unknown");
        assert!(check_ollama_text(None, &enforce_policy("mit", Some("yes"))).allowed);
        assert_eq!(
            check_ollama_text(Some("x"), &GatePolicy::Invalid("bad".into())).outcome,
            "invalid_policy"
        );
    }

    #[test]
    fn describe_reports_registry_id_and_source_without_paths() {
        let d = tmpdir("describe");
        let p = d.join("model.gguf");
        fs::write(&p, b"x").unwrap();
        fs::write(d.join("README.md"), "---\nlicense: llama3.1\n---\n").unwrap();
        let v = describe(v(), &p);
        assert_eq!(v["id"], "llama3.1");
        assert_eq!(v["source"], "model_card");
        assert!(!v.to_string().contains(d.to_str().unwrap()));
        fs::remove_dir_all(&d).ok();
    }

    /// LIC-10b: a pool may leave out only optional components of a v2.1 composite; anything else is refused.
    #[test]
    fn pool_exclude_only_optional_composite_parts() {
        use nexus_ollama::composite_v21::{
            create_composite, ComponentAddInput, ComponentSource, ComponentStore,
        };
        use std::collections::BTreeMap;
        let d = tmpdir("pool");
        let store = ComponentStore::open(d.join("store")).unwrap();
        let blob = |n: &str, b: u8| {
            let p = d.join(n);
            fs::write(&p, vec![b; 4096]).unwrap();
            p
        };
        let comp = |id: &str, role: &str, required: bool, src: PathBuf| ComponentAddInput {
            id: id.into(),
            name: id.into(),
            role: role.into(),
            format: "gguf".into(),
            required,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::PackedFile(src),
        };
        let nxm = d.join("pool.nxm");
        create_composite(
            &nxm,
            "01234567-89ab-4cde-8f01-23456789abcf",
            vec![
                comp("backbone", "backbone", true, blob("a.bin", 1)),
                comp("nc-expert", "adapter", false, blob("b.bin", 2)),
            ],
            vec![],
            vec![],
            serde_json::json!({"schema_version": 1}),
            &store,
            None,
        )
        .unwrap();
        let ids = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(check_pool_exclude(Some(&nxm), &ids(&["nc-expert"])), Ok(()));
        assert_eq!(check_pool_exclude(Some(&nxm), &[]), Ok(()));
        // SECURITY: required parts, unknown ids, direct models and plain files are refused (CWE-863).
        for bad in [
            ids(&["backbone"]),
            ids(&["missing"]),
            ids(&["nc-expert", "backbone"]),
        ] {
            assert_eq!(
                check_pool_exclude(Some(&nxm), &bad),
                Err(POOL_MISMATCH),
                "{bad:?}"
            );
        }
        assert_eq!(
            check_pool_exclude(None, &ids(&["nc-expert"])),
            Err(POOL_MISMATCH)
        );
        let plain = d.join("plain.nexus");
        fs::write(&plain, b"x").unwrap();
        assert_eq!(
            check_pool_exclude(Some(&plain), &ids(&["nc-expert"])),
            Err(POOL_MISMATCH)
        );
        let fake = d.join("fake.nxm");
        fs::write(&fake, b"not a composite").unwrap();
        assert_eq!(
            check_pool_exclude(Some(&fake), &ids(&["nc-expert"])),
            Err(POOL_MISMATCH)
        );
        fs::remove_dir_all(&d).ok();
    }
}
