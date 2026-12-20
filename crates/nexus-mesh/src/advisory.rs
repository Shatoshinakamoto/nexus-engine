// =============================================================================
// File: crates/nexus-mesh/src/advisory.rs
// Purpose: Security-advisory feed ingestion into the private mesh (encyclopedia CAP-227): a
//          designated sentinel node takes OSV-format advisories (the schema used by OSV.dev,
//          GitHub Advisory Database, RustSec, PyPI, Go), passes them through quarantine
//          (strict schema, size caps, id and ecosystem allow-lists, markup and control-character
//          stripping, pre-egress scrubber), compiles them into engram claims in the
//          `advisories` namespace and signs the batch; the claims then replicate to offline
//          workstations through the normal mesh sync or a `.nxbundle`. Workstations answer
//          "is package P version V affected?" offline from those claims.
// Inputs:  OSV JSON bytes (untrusted feed content), sentinel signature.
// Outputs: claims in the store; [`IngestReport`]; [`affected`] answers.
// Security controls: CWE-20 strict validation; CWE-79/CWE-116 markup stripped from summaries;
//          CWE-400 caps (256 KiB per advisory, 2 000 per batch); CWE-345 batch signature by an
//          allow-listed sentinel (Purpose::Advisory); future-dated or unknown-ecosystem entries
//          are quarantined, not ingested.
//          [`ingest_via_airlock`] first passes every raw document through the NEXUS Data
//          Airlock (`nexus_airlock::Airlock::intercept`, threshold 0): the raw bytes are archived
//          losslessly in the Airlock's `artifacts` table under a SHA-256 artifact id, invisible
//          Unicode controls are stripped (CVE-2021-42574 class, CWE-1007), and each compiled
//          advisory records its `airlock_artifact` id as a claim for provenance (NIST AU-10).
// Limits: OSV entries are unsigned at the source, so trust starts at the sentinel.
// Dependencies: serde_json, store.rs, nexus-airlock (workspace crate).
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::identity::{verify, MeshIdentity, Purpose};
use crate::store::{Claim, Store};
use crate::{MeshError, Result};

/// Namespace the advisory claims live in.
pub const NAMESPACE: &str = "advisories";
/// Ecosystems accepted (OSV names).
pub const ECOSYSTEMS: &[&str] = &[
    "crates.io",
    "PyPI",
    "npm",
    "Go",
    "Maven",
    "NuGet",
    "RubyGems",
    "Packagist",
    "Debian",
    "Alpine",
    "Red Hat",
];
const MAX_ADVISORY: usize = 256 * 1024;
const MAX_BATCH: usize = 2000;

#[derive(Debug, Deserialize)]
struct Event {
    #[serde(default)]
    introduced: Option<String>,
    #[serde(default)]
    fixed: Option<String>,
}
#[derive(Debug, Deserialize)]
struct Range {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<Event>,
}
#[derive(Debug, Deserialize)]
struct Package {
    ecosystem: String,
    name: String,
}
#[derive(Debug, Deserialize)]
struct Affected {
    package: Package,
    #[serde(default)]
    ranges: Vec<Range>,
}
#[derive(Debug, Deserialize)]
struct Osv {
    id: String,
    modified: String,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    affected: Vec<Affected>,
}

/// A signed batch from the sentinel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    /// Feed label (e.g. `osv:crates.io`).
    pub source: String,
    /// Raw OSV JSON documents.
    pub advisories: Vec<String>,
    /// Sentinel key (hex).
    pub sentinel: String,
    /// Signature over source + every document (hex).
    pub sig: String,
}

fn batch_body(source: &str, docs: &[String]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = vec![source.as_bytes()];
    parts.extend(docs.iter().map(|d| d.as_bytes()));
    crate::sha256(&parts).to_vec()
}

impl Batch {
    /// Signs a batch on the sentinel node.
    pub fn sign(sentinel: &MeshIdentity, source: &str, advisories: Vec<String>) -> Self {
        let sig = hex::encode(sentinel.sign(Purpose::Advisory, &batch_body(source, &advisories)));
        Self {
            source: source.into(),
            advisories,
            sentinel: sentinel.public_hex(),
            sig,
        }
    }
}

/// Result of one ingest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct IngestReport {
    /// Advisories compiled into claims.
    pub ingested: u32,
    /// Advisories held back with their reason (id or `#index`, reason).
    pub quarantined: Vec<(String, String)>,
    /// Claims written.
    pub claims: u32,
    /// Airlock artifact ids of the archived raw documents (label, artifact id); empty for
    /// [`ingest`], filled by [`ingest_via_airlock`].
    pub airlock_artifacts: Vec<(String, String)>,
}

fn valid_id(id: &str) -> bool {
    let (p, rest) = match id.split_once('-') {
        Some(x) => x,
        None => return false,
    };
    (2..=10).contains(&p.len())
        && p.bytes().all(|b| b.is_ascii_uppercase())
        && !rest.is_empty()
        && rest.len() <= 40
        && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn clean_text(s: &str) -> String {
    // SECURITY: drop markup and control characters (CWE-79 / CWE-116); cap length.
    let mut out = String::new();
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            c if in_tag || c.is_control() => {}
            c => out.push(c),
        }
    }
    out.chars().take(300).collect()
}

fn valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+~:_".contains(&b))
}

/// Ingests a signed batch on the sentinel (or any node that trusts it) into `advisories`.
///
/// Errors: `batch_sig`, `sentinel_not_trusted`, `batch_too_large`, store errors.
pub fn ingest(
    store: &mut Store,
    b: &Batch,
    sentinels: &[[u8; 32]],
    now_ms: u64,
) -> Result<IngestReport> {
    ingest_inner(store, b, sentinels, now_ms, None)
}

/// Like [`ingest`], but every raw advisory document first goes through the Data Airlock
/// quarantine: archived byte-exact in `archive` (an Airlock artifact store, separate from the
/// mesh store) and cleaned of invisible controls before parsing.
///
/// # Security
/// The signature and sentinel checks run BEFORE anything is archived, so an unsigned feed
/// cannot fill the archive (CWE-400). The archived raw bytes are never put in a model's
/// context; only the compiled, validated claims replicate (OWASP LLM01).
pub fn ingest_via_airlock(
    store: &mut Store,
    archive: &nexus_store::NexusStore,
    b: &Batch,
    sentinels: &[[u8; 32]],
    now_ms: u64,
) -> Result<IngestReport> {
    ingest_inner(store, b, sentinels, now_ms, Some(archive))
}

fn ingest_inner(
    store: &mut Store,
    b: &Batch,
    sentinels: &[[u8; 32]],
    now_ms: u64,
    archive: Option<&nexus_store::NexusStore>,
) -> Result<IngestReport> {
    let pk: [u8; 32] = crate::parse_hex(&b.sentinel).map_err(|_| MeshError("batch_sig"))?;
    let sig = hex::decode(&b.sig).map_err(|_| MeshError("batch_sig"))?;
    if !verify(
        &pk,
        Purpose::Advisory,
        &batch_body(&b.source, &b.advisories),
        &sig,
    ) {
        return Err(MeshError("batch_sig"));
    }
    if !sentinels.contains(&pk) {
        return Err(MeshError("sentinel_not_trusted"));
    }
    if b.advisories.len() > MAX_BATCH {
        return Err(MeshError("batch_too_large"));
    }
    let mut rep = IngestReport::default();
    for (i, doc) in b.advisories.iter().enumerate() {
        let label = format!("#{i}");
        if doc.len() > MAX_ADVISORY {
            rep.quarantined.push((label, "too_large".into()));
            continue;
        }
        // Airlock quarantine (CAP-227): threshold 0 means every document is intercepted and
        // archived; the text we parse has invisible controls removed.
        let mut artifact: Option<String> = None;
        let cleaned;
        let doc: &str = match archive {
            Some(a) => {
                let args = serde_json::json!({"source": b.source, "index": i}).to_string();
                match nexus_airlock::Airlock::with_threshold(0).intercept(
                    "mesh.advisory_feed",
                    &args,
                    doc.as_bytes(),
                    None,
                    a,
                ) {
                    Ok(nexus_airlock::AirlockOutcome::Intercepted { artifact_id, .. }) => {
                        rep.airlock_artifacts
                            .push((label.clone(), artifact_id.clone()));
                        artifact = Some(artifact_id);
                    }
                    Ok(_) => {}
                    Err(_) => {
                        rep.quarantined.push((label, "airlock".into()));
                        continue;
                    }
                }
                cleaned = nexus_airlock::strip_invisible_controls(doc);
                &cleaned
            }
            None => doc,
        };
        let osv: Osv = match serde_json::from_str(doc) {
            Ok(o) => o,
            Err(_) => {
                rep.quarantined.push((label, "schema".into()));
                continue;
            }
        };
        if !valid_id(&osv.id) || osv.aliases.iter().any(|a| !valid_id(a)) {
            rep.quarantined.push((label, "bad_id".into()));
            continue;
        }
        // RFC 3339 date prefix check and no far-future timestamps (feed poisoning).
        let year: u64 = osv
            .modified
            .get(0..4)
            .and_then(|y| y.parse().ok())
            .unwrap_or(0);
        let this_year = 1970 + now_ms / (365_250 * 86_400);
        if osv.modified.len() < 10 || year < 1990 || year > this_year + 1 {
            rep.quarantined
                .push((osv.id.clone(), "bad_modified".into()));
            continue;
        }
        if osv.affected.is_empty()
            || osv.affected.iter().any(|a| {
                !ECOSYSTEMS.contains(&a.package.ecosystem.as_str())
                    || a.package.name.is_empty()
                    || a.package.name.len() > 214
            })
        {
            rep.quarantined.push((osv.id.clone(), "ecosystem".into()));
            continue;
        }
        let mut claims = Vec::new();
        if let Some(s) = &osv.summary {
            claims.push(Claim {
                subject: osv.id.clone(),
                predicate: "summary".into(),
                object: clean_text(s),
                valid_from_ms: now_ms,
                tags: vec![],
            });
        }
        for al in &osv.aliases {
            claims.push(Claim {
                subject: osv.id.clone(),
                predicate: "alias".into(),
                object: al.clone(),
                valid_from_ms: now_ms,
                tags: vec![],
            });
        }
        let mut ok = true;
        for a in &osv.affected {
            let pkg = format!("{}|{}", a.package.ecosystem, a.package.name);
            claims.push(Claim {
                subject: pkg.clone(),
                predicate: "affected_by".into(),
                object: osv.id.clone(),
                valid_from_ms: now_ms,
                tags: vec![],
            });
            for r in &a.ranges {
                if !(r.kind == "SEMVER" || r.kind == "ECOSYSTEM") {
                    continue;
                }
                let mut intro = "0".to_string();
                for ev in &r.events {
                    if let Some(v) = &ev.introduced {
                        intro = v.clone();
                    }
                    if let Some(f) = &ev.fixed {
                        if !valid_version(&intro) || !valid_version(f) {
                            ok = false;
                        }
                        claims.push(Claim {
                            subject: osv.id.clone(),
                            predicate: "range".into(),
                            object: format!("{pkg}|{intro}|{f}"),
                            valid_from_ms: now_ms,
                            tags: vec![],
                        });
                    }
                }
            }
        }
        if !ok {
            rep.quarantined.push((osv.id.clone(), "bad_version".into()));
            continue;
        }
        if let Some(id) = &artifact {
            // Provenance: which archived raw document this advisory was compiled from.
            claims.push(Claim {
                subject: osv.id.clone(),
                predicate: "airlock_artifact".into(),
                object: id.clone(),
                valid_from_ms: now_ms,
                tags: vec![],
            });
        }
        for c in &claims {
            store.add_claim(NAMESPACE, c, None)?;
        }
        rep.ingested += 1;
        rep.claims += claims.len() as u32;
    }
    store.audit("advisories_ingested", &b.sentinel, NAMESPACE, serde_json::json!({"source": b.source, "ingested": rep.ingested, "quarantined": rep.quarantined.len()}))?;
    Ok(rep)
}

/// Compares dotted versions numerically where possible (1.10.0 > 1.9.9).
fn cmp_version(a: &str, b: &str) -> std::cmp::Ordering {
    let pa: Vec<&str> = a.split(['.', '-', '+']).collect();
    let pb: Vec<&str> = b.split(['.', '-', '+']).collect();
    for i in 0..pa.len().max(pb.len()) {
        let (x, y) = (
            pa.get(i).copied().unwrap_or("0"),
            pb.get(i).copied().unwrap_or("0"),
        );
        let o = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(m), Ok(n)) => m.cmp(&n),
            _ => x.cmp(y),
        };
        if o != std::cmp::Ordering::Equal {
            return o;
        }
    }
    std::cmp::Ordering::Equal
}

/// Advisory ids affecting `ecosystem|name` at `version`, answered offline from local claims.
pub fn affected(store: &Store, ecosystem: &str, name: &str, version: &str) -> Result<Vec<String>> {
    let pkg = format!("{ecosystem}|{name}");
    let mut out = Vec::new();
    for (_, c) in store.claims(NAMESPACE)? {
        if c.predicate != "range" {
            continue;
        }
        let parts: Vec<&str> = c.object.split('|').collect();
        if parts.len() != 4 || format!("{}|{}", parts[0], parts[1]) != pkg {
            continue;
        }
        let (intro, fixed) = (parts[2], parts[3]);
        if cmp_version(version, intro) != std::cmp::Ordering::Less
            && cmp_version(version, fixed) == std::cmp::Ordering::Less
            && !out.contains(&c.subject)
        {
            out.push(c.subject.clone());
        }
    }
    out.sort();
    Ok(out)
}
