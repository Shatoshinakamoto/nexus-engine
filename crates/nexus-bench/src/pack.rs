// =============================================================================
// File: crates/nexus-bench/src/pack.rs
// Purpose: benchmark pack format `nexus-bench-pack-v1` (plan row NBS-2). A pack is what a provider fetches by CID
//          before a benchmark job (plan 8.3 step 2): a signed manifest naming the benchmark and version, the
//          dataset (source, revision, digest, licence), the pinned harness (name, version, commit, licence), the
//          scorer, the items file (UnixFS CID + SHA-256 + count) and, optionally, a commitment to a sealed
//          held-out share that is never published (plan 6.6 / 8.4).
//          Also the licence gate (data/pack-licences-v1.json): a dataset licence decides whether items may be
//          carried in the pack ("redistribute") or only pointed to ("pointer"); an unknown licence is refused.
// Inputs / trust boundaries: the pack spec and the items JSONL come from the pack builder (local, but the items are
//          third-party data: UNTRUSTED); pack manifests and items files fetched from peers are UNTRUSTED until
//          `verify_manifest` and `check_items` pass.
// Outputs: canonical, signed manifest bytes; normalised JSONL items; summaries (count, SHA-256, bytes).
// Security controls:
//   - CWE-347 / NIST SI-7: hybrid Ed25519 (+ optional ML-DSA-65) signature over the canonical manifest; only the
//     canonical text is accepted; items are bound by SHA-256 and by their UnixFS CID.
//   - CWE-20 / CWE-400 / NIST SI-10: every manifest field shape-checked; line, item-count and byte caps on items;
//     every item must be a JSON object with a unique, clean `id`.
//   - CWE-918: URLs are only checked (`https`, no user info or port), never fetched here.
//   - Licence compliance (NIST SA-9 / SR-3): fail closed on unknown licences; pointer-only data is never packed or
//     sealed; the harness licence must be on the harness allow-list.
//   - Sealed share: chosen with a fresh random salt (ring CSPRNG) that is never stored, so nobody can predict or
//     recompute which items were held out; the sealed file is created owner-only (CWE-732) and only its SHA-256
//     and count are published.
// Dependencies: serde/serde_json, sha2, hex, ring (CSPRNG, Ed25519), nexus-pq-sign (hybrid envelope),
//          nexus-share (canonical JSON, CID, UnixFS DAG builder, https URL check).
// =============================================================================

//! Benchmark packs and the licence gate.

use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, Read, Write};

use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use nexus_pq_sign::hybrid::Policy;
use nexus_pq_sign::mldsa::PqSigningKey;
use nexus_share::canonical::canonical;
use nexus_share::manifest::https_url_ok;

use crate::record::{hex_ok, parse_canonical, sign_into, text_ok, time_ok, verify_sig, SigFields};
use crate::registry::{id_ok, Registry};

/// Pack manifest format id and signature domain.
pub const PACK_FORMAT: &str = "nexus-bench-pack-v1";
/// Licence policy format id.
pub const LICENCE_FORMAT: &str = "nexus-bench-pack-licences-v1";
/// File names inside a pack folder.
pub const MANIFEST_FILE: &str = "pack.json";
pub const ITEMS_FILE: &str = "items.jsonl";
/// Written next to the pack only when a sealed share is asked for; goes to the sealed vault, never to peers.
pub const SEALED_FILE: &str = "sealed.jsonl";
/// Largest item line (bytes, without the newline).
pub const MAX_LINE: usize = 1024 * 1024;
/// Most items in one pack.
pub const MAX_PACK_ITEMS: u64 = 1_000_000;
/// Largest items file (8 GiB).
pub const MAX_ITEMS_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Largest sealed share in thousandths of the items.
pub const MAX_SEALED_PERMILLE: u16 = 500;

const BUILTIN_LICENCES: &str = include_str!("../data/pack-licences-v1.json");

/// What a dataset licence allows a pack to do with the items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatasetUse {
    /// Items may be carried in the pack and seeded by peers (attribution kept in the manifest).
    Redistribute,
    /// Items stay at the source: the pack holds only digests; providers fetch from the source and rebuild.
    Pointer,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LicenceEntry {
    spdx: String,
    dataset: DatasetUse,
    harness: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LicenceFile {
    format: String,
    licences: Vec<LicenceEntry>,
}

/// The licence allow-list.
#[derive(Debug, Clone)]
pub struct Licences {
    by: BTreeMap<String, LicenceEntry>,
}

impl Licences {
    /// Parses a policy file.
    ///
    /// # Errors
    /// `bad_licence_file`, `duplicate_licence`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let f: LicenceFile = serde_json::from_str(text).map_err(|_| "bad_licence_file")?;
        if f.format != LICENCE_FORMAT {
            return Err("bad_licence_file".into());
        }
        let mut by = BTreeMap::new();
        for l in f.licences {
            if !spdx_ok(&l.spdx) {
                return Err("bad_licence_file".into());
            }
            if by.insert(l.spdx.clone(), l).is_some() {
                return Err("duplicate_licence".into());
            }
        }
        Ok(Self { by })
    }

    /// The compiled-in policy.
    ///
    /// # Panics
    /// Never in a released build: the unit tests load the same text.
    pub fn builtin() -> Self {
        Self::parse(BUILTIN_LICENCES).expect("built-in licence policy is valid")
    }

    /// What `spdx` allows for a dataset; `None` = not on the list (refuse).
    pub fn dataset_use(&self, spdx: &str) -> Option<DatasetUse> {
        self.by.get(spdx).map(|l| l.dataset)
    }

    /// Whether a harness under `spdx` may be pinned and run by providers.
    pub fn harness_ok(&self, spdx: &str) -> bool {
        self.by.get(spdx).is_some_and(|l| l.harness)
    }
}

fn spdx_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'+')
}

/// Where the items come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dataset {
    /// Source download page or file (`https`).
    pub source_url: String,
    /// Source revision (git commit, dataset revision, release tag).
    pub revision: String,
    /// SHA-256 of the source file as downloaded, so providers can check a pointer-only fetch.
    pub sha256: String,
    /// SPDX id; must be on the licence list.
    pub licence: String,
    pub licence_url: String,
}

/// The pinned harness that runs and scores the items.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Harness {
    /// Must equal the registry's `harness` for the benchmark.
    pub name: String,
    pub version: String,
    pub source_url: String,
    /// Git commit (40 or 64 hex characters).
    pub commit: String,
    /// SPDX id; must be allowed for harnesses.
    pub licence: String,
}

/// How a single item is scored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScorerKind {
    ExactMatch,
    Choice,
    Numeric,
    Regex,
    CodeTests,
    Judge,
    Metric,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scorer {
    pub kind: ScorerKind,
    /// Scorer settings as text (canonical JSON has no floats), at most 32 entries.
    #[serde(default)]
    pub params: BTreeMap<String, String>,
}

/// Whether items travel in the pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemsMode {
    Included,
    Pointer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Items {
    pub mode: ItemsMode,
    pub count: u64,
    pub bytes: u64,
    /// SHA-256 of the normalised JSONL (also what a pointer-mode rebuild must produce).
    pub sha256: String,
    /// UnixFS CID of `items.jsonl` (included mode only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
}

/// Commitment to the held-out share; the items themselves are never in the pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sealed {
    pub count: u64,
    pub sha256: String,
}

/// The fields the pack builder writes by hand (`nexus-bench pack build SPEC`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackSpec {
    pub benchmark: String,
    pub benchmark_version: String,
    pub title: String,
    pub dataset: Dataset,
    pub harness: Harness,
    pub scorer: Scorer,
}

/// The signed pack manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackManifest {
    pub format: String,
    pub benchmark: String,
    pub benchmark_version: String,
    pub title: String,
    pub dataset: Dataset,
    pub harness: Harness,
    pub scorer: Scorer,
    pub items: Items,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<Sealed>,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<SigFields>,
}

impl PackManifest {
    /// Checks every field against the registry and the licence policy.
    ///
    /// # Errors
    /// A short code naming the first problem (`unknown_benchmark`, `licence_not_allowed`, ...).
    pub fn check(&self, reg: &Registry, lic: &Licences) -> Result<(), String> {
        let e = |c: &str| Err(c.to_string());
        if self.format != PACK_FORMAT {
            return e("bad_format");
        }
        let Some(b) = reg.get(&self.benchmark) else {
            return e("unknown_benchmark");
        };
        // SECURITY: a pack must test exactly the version the registry's floor and ceiling were set for.
        if self.benchmark_version != b.version {
            return e("version_mismatch");
        }
        if b.harness == "import-only" {
            return e("import_only_benchmark");
        }
        if !text_ok(&self.title, 1, 200) {
            return e("bad_title");
        }
        let d = &self.dataset;
        // SECURITY: URLs are checked, never fetched (CWE-918).
        if !https_url_ok(&d.source_url) || !https_url_ok(&d.licence_url) {
            return e("bad_dataset_url");
        }
        if !text_ok(&d.revision, 1, 128) || !hex_ok(&d.sha256, 64) {
            return e("bad_dataset");
        }
        // SECURITY: fail closed on licences that are not on the reviewed list (NIST SA-9).
        let Some(use_) = lic.dataset_use(&d.licence) else {
            return e("licence_not_allowed");
        };
        let h = &self.harness;
        if h.name != b.harness {
            return e("harness_mismatch");
        }
        if !text_ok(&h.version, 1, 64)
            || !https_url_ok(&h.source_url)
            || !(hex_ok(&h.commit, 40) || hex_ok(&h.commit, 64))
        {
            return e("bad_harness");
        }
        if !lic.harness_ok(&h.licence) {
            return e("harness_licence_not_allowed");
        }
        if self.scorer.params.len() > 32
            || self
                .scorer
                .params
                .iter()
                .any(|(k, v)| !id_ok(k, 48) || !text_ok(v, 0, 512))
        {
            return e("bad_scorer");
        }
        let it = &self.items;
        if it.count == 0
            || it.count > MAX_PACK_ITEMS
            || it.bytes > MAX_ITEMS_BYTES
            || !hex_ok(&it.sha256, 64)
        {
            return e("bad_items");
        }
        match (it.mode, &it.cid) {
            (ItemsMode::Included, Some(c)) if nexus_share::cid::Cid::parse(c).is_ok() => {}
            (ItemsMode::Pointer, None) => {}
            _ => return e("bad_items"),
        }
        // SECURITY: data the licence does not let us redistribute is never packed or sealed.
        if use_ == DatasetUse::Pointer && (it.mode == ItemsMode::Included || self.sealed.is_some())
        {
            return e("licence_forbids_packing");
        }
        if let Some(s) = &self.sealed {
            if s.count == 0 || s.count > MAX_PACK_ITEMS || !hex_ok(&s.sha256, 64) {
                return e("bad_sealed");
            }
        }
        if !time_ok(&self.created_at) {
            return e("bad_created_at");
        }
        Ok(())
    }

    /// Signs in place and returns the canonical bytes.
    ///
    /// # Errors
    /// Check failures, canonical-form errors, signing errors.
    pub fn sign(
        &mut self,
        reg: &Registry,
        lic: &Licences,
        ed: &Ed25519KeyPair,
        pq: Option<&PqSigningKey>,
    ) -> Result<Vec<u8>, String> {
        self.sig = None;
        self.check(reg, lic)?;
        self.sig = Some(sign_into(PACK_FORMAT, self, ed, pq)?);
        canonical(&serde_json::to_value(&*self).map_err(|_| "encode_failed")?).map_err(String::from)
    }
}

/// A verified manifest and its signer key.
#[derive(Debug, Clone)]
pub struct VerifiedPack {
    pub manifest: PackManifest,
    pub publisher_key: String,
}

/// Parses and verifies a pack manifest.
///
/// # Errors
/// `too_big`, `bad_json`, `not_canonical`, `unsigned`, check codes, signature refusal codes.
pub fn verify_manifest(
    bytes: &[u8],
    policy: Policy,
    reg: &Registry,
    lic: &Licences,
) -> Result<VerifiedPack, String> {
    let m: PackManifest = parse_canonical(bytes)?;
    let sig = m.sig.clone().ok_or("unsigned")?;
    m.check(reg, lic)?;
    let publisher_key = verify_sig(PACK_FORMAT, &m, &sig, policy)?;
    Ok(VerifiedPack {
        manifest: m,
        publisher_key,
    })
}

/// Count, size and digest of one JSONL stream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    pub count: u64,
    pub bytes: u64,
    pub sha256: String,
}

struct Tally {
    count: u64,
    bytes: u64,
    hash: Sha256,
}

impl Tally {
    fn new() -> Self {
        Self {
            count: 0,
            bytes: 0,
            hash: Sha256::new(),
        }
    }
    fn add<W: Write>(&mut self, out: &mut W, line: &[u8]) -> Result<(), String> {
        out.write_all(line).map_err(|_| "write_failed")?;
        self.hash.update(line);
        self.count += 1;
        self.bytes += line.len() as u64;
        if self.count > MAX_PACK_ITEMS || self.bytes > MAX_ITEMS_BYTES {
            return Err("too_many_items".into());
        }
        Ok(())
    }
    fn done(self) -> Summary {
        Summary {
            count: self.count,
            bytes: self.bytes,
            sha256: hex::encode(self.hash.finalize()),
        }
    }
}

/// Reads one line of at most [`MAX_LINE`] bytes (without the newline). `Ok(None)` at end of input.
fn next_line<R: BufRead>(r: &mut R, buf: &mut Vec<u8>) -> Result<Option<()>, String> {
    buf.clear();
    // SECURITY: never buffer more than one capped line (CWE-400).
    let n = r
        .by_ref()
        .take(MAX_LINE as u64 + 2)
        .read_until(b'\n', buf)
        .map_err(|_| "read_failed")?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    if buf.len() > MAX_LINE {
        return Err("line_too_long".into());
    }
    Ok(Some(()))
}

/// Parses one item line into its normal form (compact JSON, sorted keys, one trailing newline) and its id.
fn normalise(line: &[u8]) -> Result<(Vec<u8>, String), String> {
    let v: Value = serde_json::from_slice(line).map_err(|_| "bad_item_json")?;
    let Value::Object(m) = &v else {
        return Err("item_not_object".into());
    };
    let id = match m.get("id") {
        Some(Value::String(s)) if text_ok(s, 1, 128) => s.clone(),
        _ => return Err("bad_item_id".into()),
    };
    let mut out = serde_json::to_vec(&v).map_err(|_| "encode_failed")?;
    out.push(b'\n');
    Ok((out, id))
}

/// Normalises an items JSONL stream and splits it into the public part and an optional sealed share.
///
/// An item is sealed when the first 8 bytes of SHA-256(`salt` || id), as a big-endian number, modulo 1000 are below
/// `sealed_permille`. Blank lines are skipped. Ids must be unique.
///
/// # Errors
/// `line_too_long`, `bad_item_json`, `item_not_object`, `bad_item_id`, `duplicate_item_id`, `too_many_items`,
/// `bad_sealed_permille`, `no_items`, read/write failures.
pub fn split_items<R: BufRead, P: Write, S: Write>(
    mut r: R,
    public: &mut P,
    sealed: &mut S,
    sealed_permille: u16,
    salt: &[u8; 32],
) -> Result<(Summary, Summary), String> {
    if sealed_permille > MAX_SEALED_PERMILLE {
        return Err("bad_sealed_permille".into());
    }
    let (mut pt, mut st) = (Tally::new(), Tally::new());
    let mut seen = HashSet::new();
    let mut buf = Vec::new();
    while next_line(&mut r, &mut buf)?.is_some() {
        if buf.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let (line, id) = normalise(&buf)?;
        let h = Sha256::new()
            .chain_update(salt)
            .chain_update(id.as_bytes())
            .finalize();
        let n = u64::from_be_bytes(h[..8].try_into().unwrap_or_default());
        if !seen.insert(id) {
            return Err("duplicate_item_id".into());
        }
        if (n % 1000) < u64::from(sealed_permille) {
            st.add(sealed, &line)?;
        } else {
            pt.add(public, &line)?;
        }
    }
    if pt.count == 0 {
        return Err("no_items".into());
    }
    Ok((pt.done(), st.done()))
}

/// Checks a normalised items file (as fetched from a peer): every line already in normal form, unique ids.
///
/// # Errors
/// `not_normalised` plus the [`split_items`] codes.
pub fn check_items<R: BufRead>(mut r: R) -> Result<Summary, String> {
    let mut t = Tally::new();
    let mut seen = HashSet::new();
    let mut buf = Vec::new();
    let mut sink = std::io::sink();
    loop {
        buf.clear();
        let n = r
            .by_ref()
            .take(MAX_LINE as u64 + 2)
            .read_until(b'\n', &mut buf)
            .map_err(|_| "read_failed")?;
        if n == 0 {
            break;
        }
        // SECURITY: the bytes must equal their own normal form, so one item set has one digest (CWE-347).
        let body = buf.strip_suffix(b"\n").ok_or("not_normalised")?;
        if body.len() > MAX_LINE {
            return Err("line_too_long".into());
        }
        let (line, id) = normalise(body)?;
        if line != buf {
            return Err("not_normalised".into());
        }
        if !seen.insert(id) {
            return Err("duplicate_item_id".into());
        }
        t.add(&mut sink, &buf)?;
    }
    Ok(t.done())
}

/// The UnixFS CID (CIDv1, Kubo defaults) of everything `r` yields.
///
/// # Errors
/// Read errors.
pub fn unixfs_cid<R: Read>(r: R) -> Result<String, String> {
    let built = nexus_share::unixfs::add_file(r, &mut nexus_share::unixfs::NullSink)?;
    Ok(built.cid.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::tests::key;

    fn spec_manifest(mode: ItemsMode, licence: &str) -> PackManifest {
        let reg = Registry::builtin();
        let b = reg.get("gpqa-diamond").unwrap();
        PackManifest {
            format: PACK_FORMAT.into(),
            benchmark: b.id.clone(),
            benchmark_version: b.version.clone(),
            title: "GPQA Diamond test pack".into(),
            dataset: Dataset {
                source_url: "https://example.org/gpqa.zip".into(),
                revision: "v1".into(),
                sha256: "ab".repeat(32),
                licence: licence.into(),
                licence_url: "https://example.org/licence".into(),
            },
            harness: Harness {
                name: b.harness.clone(),
                version: "0.4.9".into(),
                source_url: "https://example.org/harness".into(),
                commit: "cd".repeat(20),
                licence: "MIT".into(),
            },
            scorer: Scorer {
                kind: ScorerKind::Choice,
                params: BTreeMap::from([("choices".into(), "4".into())]),
            },
            items: Items {
                mode,
                count: 2,
                bytes: 10,
                sha256: "ef".repeat(32),
                cid: (mode == ItemsMode::Included).then(|| unixfs_cid(&b"x"[..]).unwrap()),
            },
            sealed: None,
            created_at: "2026-12-21T10:00:00Z".into(),
            sig: None,
        }
    }

    #[test]
    fn builtin_licences_load() {
        let l = Licences::builtin();
        assert_eq!(l.dataset_use("MIT"), Some(DatasetUse::Redistribute));
        assert_eq!(l.dataset_use("CC-BY-NC-4.0"), Some(DatasetUse::Pointer));
        assert_eq!(l.dataset_use("LicenseRef-custom"), None);
        assert!(!l.harness_ok("CC-BY-4.0"));
    }

    #[test]
    fn sign_verify_and_tamper() {
        let (reg, lic) = (Registry::builtin(), Licences::builtin());
        let mut m = spec_manifest(ItemsMode::Included, "CC-BY-4.0");
        let bytes = m.sign(&reg, &lic, &key(), None).unwrap();
        let v = verify_manifest(&bytes, Policy::default(), &reg, &lic).unwrap();
        assert_eq!(v.manifest.items.count, 2);
        let bad = String::from_utf8(bytes)
            .unwrap()
            .replace("\"count\":2", "\"count\":3");
        assert!(verify_manifest(bad.as_bytes(), Policy::default(), &reg, &lic).is_err());
    }

    #[test]
    fn licence_gate() {
        let (reg, lic) = (Registry::builtin(), Licences::builtin());
        let k = key();
        // Unknown licence: refused.
        let mut m = spec_manifest(ItemsMode::Included, "LicenseRef-vendor");
        assert_eq!(
            m.sign(&reg, &lic, &k, None).unwrap_err(),
            "licence_not_allowed"
        );
        // Non-commercial data may not be packed, only pointed to, and never sealed.
        let mut m = spec_manifest(ItemsMode::Included, "CC-BY-NC-4.0");
        assert_eq!(
            m.sign(&reg, &lic, &k, None).unwrap_err(),
            "licence_forbids_packing"
        );
        let mut m = spec_manifest(ItemsMode::Pointer, "CC-BY-NC-4.0");
        assert!(m.sign(&reg, &lic, &k, None).is_ok());
        m.sealed = Some(Sealed {
            count: 1,
            sha256: "00".repeat(32),
        });
        assert_eq!(
            m.sign(&reg, &lic, &k, None).unwrap_err(),
            "licence_forbids_packing"
        );
        // Harness under a data-only licence: refused.
        let mut m = spec_manifest(ItemsMode::Included, "MIT");
        m.harness.licence = "CC-BY-4.0".into();
        assert_eq!(
            m.sign(&reg, &lic, &k, None).unwrap_err(),
            "harness_licence_not_allowed"
        );
    }

    #[test]
    fn registry_binding() {
        let (reg, lic) = (Registry::builtin(), Licences::builtin());
        let k = key();
        let mut m = spec_manifest(ItemsMode::Included, "MIT");
        m.benchmark_version = "99".into();
        assert_eq!(
            m.sign(&reg, &lic, &k, None).unwrap_err(),
            "version_mismatch"
        );
        let mut m = spec_manifest(ItemsMode::Included, "MIT");
        m.harness.name = "other".into();
        assert_eq!(
            m.sign(&reg, &lic, &k, None).unwrap_err(),
            "harness_mismatch"
        );
        let mut m = spec_manifest(ItemsMode::Included, "MIT");
        m.dataset.source_url = "http://example.org/x".into();
        assert_eq!(m.sign(&reg, &lic, &k, None).unwrap_err(), "bad_dataset_url");
    }

    #[test]
    fn split_normalises_and_seals_deterministically_per_salt() {
        let input = b"{\"b\":1.5,\"id\":\"q1\"}\n\n{ \"id\" : \"q2\", \"a\": [1,2] }\r\n";
        let mut items = String::new();
        for i in 0..200 {
            items.push_str(&format!("{{\"id\":\"x{i}\",\"q\":\"what is {i}?\"}}\n"));
        }
        let (mut p, mut s) = (Vec::new(), Vec::new());
        let (ps, ss) = split_items(&input[..], &mut p, &mut s, 0, &[0; 32]).unwrap();
        assert_eq!((ps.count, ss.count), (2, 0));
        assert_eq!(
            p,
            b"{\"b\":1.5,\"id\":\"q1\"}\n{\"a\":[1,2],\"id\":\"q2\"}\n"
        );
        assert_eq!(check_items(&p[..]).unwrap(), ps);
        let (mut p, mut s) = (Vec::new(), Vec::new());
        let (ps, ss) = split_items(items.as_bytes(), &mut p, &mut s, 200, &[7; 32]).unwrap();
        assert_eq!(ps.count + ss.count, 200);
        assert!(ss.count > 15 && ss.count < 70, "{}", ss.count);
        assert_eq!(check_items(&s[..]).unwrap(), ss);
        // Another salt picks another share.
        let (mut p2, mut s2) = (Vec::new(), Vec::new());
        split_items(items.as_bytes(), &mut p2, &mut s2, 200, &[8; 32]).unwrap();
        assert_ne!(s, s2);
    }

    #[test]
    fn hostile_items_are_refused() {
        let mut sink = (Vec::new(), Vec::new());
        let mut run = |b: &[u8]| split_items(b, &mut sink.0, &mut sink.1, 0, &[0; 32]).unwrap_err();
        assert_eq!(run(b"[1,2]\n"), "item_not_object");
        assert_eq!(run(b"{\"q\":1}\n"), "bad_item_id");
        assert_eq!(run(b"{\"id\":\"a\\u0007b\"}\n"), "bad_item_id");
        assert_eq!(
            run(b"{\"id\":\"a\"}\n{\"id\":\"a\"}\n"),
            "duplicate_item_id"
        );
        assert_eq!(run(b"not json\n"), "bad_item_json");
        assert_eq!(run(b"\n\n"), "no_items");
        let long = format!("{{\"id\":\"a\",\"x\":\"{}\"}}\n", "y".repeat(MAX_LINE));
        assert_eq!(run(long.as_bytes()), "line_too_long");
        assert_eq!(
            check_items(&b"{\"id\": \"a\"}\n"[..]).unwrap_err(),
            "not_normalised"
        );
        assert_eq!(
            check_items(&b"{\"id\":\"a\"}"[..]).unwrap_err(),
            "not_normalised"
        );
    }
}
