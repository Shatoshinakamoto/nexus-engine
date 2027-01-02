//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_world_docs.rs
// @security NIST SP 800-53 SI-7 / SI-10 / AU-10 / AC-3 / SC-13, NIST SSDF PW.5,
//           CWE-20 / CWE-125 / CWE-190 / CWE-295 / CWE-347 / CWE-400 / CWE-409
// Purpose: Fourth Model Mode Domain XII document + media-provenance + sensor rows (thread
//          "Build fourth-mode world state and software agents", 2026-12-08). OPT-IN: nothing in
//          the default runtime calls this.
//            CAP-478 C2PA content-credential verification for JPEG: JUMBF in APP11 segments,
//                    CBOR claim, assertion hash links, c2pa.hash.data with exclusions,
//                    COSE_Sign1 (ES256 / ES384 / PS256 / PS384 / EdDSA) with an x5chain,
//                    certificate-chain signature checks, pinned trust anchors -> trust level
//                    recorded as an evidence-ledger line. Also a minimal C2PA signer (used by
//                    the tests and by NEXUS-made media).
//            CAP-448 multi-page PDF spatial layout indexer: xref-free object scan,
//                    FlateDecode content streams, text operators with positions, column /
//                    table / figure detection, stable `art_pdf_<12hex>#page:N:...` ids.
//            CAP-465 camera / microphone / screen-capture permission interlock: default deny,
//                    per-session grants with expiry, a capture is only admitted while the
//                    hardware/OS indicator reports ON, every decision is logged.
//          Honest limits: the C2PA reader does not check certificate validity dates, OCSP or
//          RFC 3161 time-stamps, and reads JPEG only. The PDF reader handles unencrypted PDFs
//          with simple fonts (literal / hex strings, no CMaps). The interlock is a library gate;
//          the physical LED check needs real hardware (PC pass FM-PC-XII-2).
// Inputs:  untrusted media / PDF bytes, certificates, OS indicator readings.
// Outputs: reports, ledger lines, layout indexes, gate decisions.
// Security controls:
//   - CWE-409 / CWE-400: inflate output, object counts, box depth, segment counts and string
//     lengths are capped; CBOR is decoded only from length-bounded boxes.
//   - CWE-347 / CWE-295: a credential is "trusted" only when the COSE signature verifies with the
//     leaf key, every chain link verifies with its issuer key, and a chain certificate's SHA-256
//     is in the caller's pinned anchor set. Hash mismatches downgrade to "tampered".
//   - AC-3: sensors are deny-by-default; a grant is scoped to one session and one sensor.
// Dependencies: ring (signatures), ciborium (CBOR), miniz_oxide (inflate), sha2, hex, serde —
//               all already in nexus-runtime. No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use ciborium::value::Value;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use std::collections::BTreeMap;

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

// =============================================================================
// Minimal DER reader (certificates)
// =============================================================================

/// One DER TLV: tag byte, header length, content slice.
#[derive(Debug, Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    whole: &'a [u8],
    body: &'a [u8],
}

fn der_one(b: &[u8]) -> Result<(Tlv<'_>, &[u8])> {
    if b.len() < 2 {
        return Err(bad("der: short"));
    }
    let tag = b[0];
    let (len, hl) = if b[1] < 0x80 {
        (b[1] as usize, 2)
    } else {
        let n = (b[1] & 0x7f) as usize;
        if n == 0 || n > 4 || b.len() < 2 + n {
            return Err(bad("der: length"));
        }
        (
            b[2..2 + n]
                .iter()
                .fold(0usize, |a, x| (a << 8) | *x as usize),
            2 + n,
        )
    };
    let end = hl.checked_add(len).ok_or_else(|| bad("der: overflow"))?;
    if end > b.len() {
        return Err(bad("der: truncated"));
    }
    Ok((
        Tlv {
            tag,
            whole: &b[..end],
            body: &b[hl..end],
        },
        &b[end..],
    ))
}

fn der_seq(b: &[u8]) -> Result<Vec<Tlv<'_>>> {
    let mut v = Vec::new();
    let mut r = b;
    while !r.is_empty() {
        let (t, rest) = der_one(r)?;
        v.push(t);
        r = rest;
        if v.len() > 256 {
            return Err(bad("der: too many elements"));
        }
    }
    Ok(v)
}

/// The parts of an X.509 certificate this module needs.
#[derive(Debug, Clone)]
pub struct CertInfo {
    pub der: Vec<u8>,
    pub sha256: String,
    pub subject_cn: String,
    pub issuer_cn: String,
    /// SPKI algorithm OID (dotted).
    pub key_alg: String,
    /// SPKI BIT STRING content (RSAPublicKey DER, EC point, or Ed25519 key).
    pub public_key: Vec<u8>,
    tbs: Vec<u8>,
    sig_alg: String,
    signature: Vec<u8>,
}

fn oid_str(b: &[u8]) -> String {
    let mut parts = Vec::new();
    if let Some(f) = b.first() {
        parts.push((f / 40) as u64);
        parts.push((f % 40) as u64);
    }
    let mut acc = 0u64;
    for x in b.iter().skip(1) {
        acc = (acc << 7) | (x & 0x7f) as u64;
        if x & 0x80 == 0 {
            parts.push(acc);
            acc = 0;
        }
    }
    parts
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

fn name_cn(name: &[u8]) -> String {
    // Name = SEQUENCE OF SET OF SEQUENCE { OID, value }
    let Ok(sets) = der_seq(name) else {
        return String::new();
    };
    for s in sets {
        for atv in der_seq(s.body).unwrap_or_default() {
            if let Ok(f) = der_seq(atv.body) {
                if f.len() == 2 && f[0].tag == 0x06 && oid_str(f[0].body) == "2.5.4.3" {
                    return String::from_utf8_lossy(f[1].body)
                        .chars()
                        .take(128)
                        .collect();
                }
            }
        }
    }
    String::new()
}

/// Parses a DER certificate (bounded; no extensions are interpreted).
pub fn parse_cert(der: &[u8]) -> Result<CertInfo> {
    if der.len() > 64 * 1024 {
        return Err(bad("cert: too large"));
    }
    let (cert, _) = der_one(der)?;
    let top = der_seq(cert.body)?;
    if top.len() != 3 {
        return Err(bad("cert: shape"));
    }
    let tbs = der_seq(top[0].body)?;
    let off = usize::from(tbs.first().map(|t| t.tag == 0xA0).unwrap_or(false));
    let get = |i: usize| {
        tbs.get(off + i)
            .copied()
            .ok_or_else(|| bad("cert: tbs shape"))
    };
    let issuer = get(2)?;
    let subject = get(4)?;
    let spki = der_seq(get(5)?.body)?;
    if spki.len() != 2 || spki[1].tag != 0x03 || spki[1].body.is_empty() {
        return Err(bad("cert: spki"));
    }
    let alg = der_seq(spki[0].body)?;
    let key_alg = alg.first().map(|o| oid_str(o.body)).unwrap_or_default();
    let sig_alg = der_seq(top[1].body)?
        .first()
        .map(|o| oid_str(o.body))
        .unwrap_or_default();
    if top[2].tag != 0x03 || top[2].body.is_empty() {
        return Err(bad("cert: signature"));
    }
    Ok(CertInfo {
        der: der.to_vec(),
        sha256: hex::encode(Sha256::digest(der)),
        subject_cn: name_cn(subject.body),
        issuer_cn: name_cn(issuer.body),
        key_alg,
        public_key: spki[1].body[1..].to_vec(),
        tbs: top[0].whole.to_vec(),
        sig_alg,
        signature: top[2].body[1..].to_vec(),
    })
}

/// Verifies that `child` was signed by `issuer`'s key (X.509 signature algorithms used by C2PA
/// certificate profiles).
pub fn verify_cert_link(child: &CertInfo, issuer: &CertInfo) -> bool {
    use ring::signature as s;
    let alg: &dyn s::VerificationAlgorithm = match (child.sig_alg.as_str(), issuer.key_alg.as_str())
    {
        ("1.2.840.113549.1.1.11", _) => &s::RSA_PKCS1_2048_8192_SHA256,
        ("1.2.840.113549.1.1.12", _) => &s::RSA_PKCS1_2048_8192_SHA384,
        ("1.2.840.113549.1.1.10", _) => &s::RSA_PSS_2048_8192_SHA256,
        ("1.2.840.10045.4.3.2", "1.2.840.10045.2.1") if issuer.public_key.len() == 65 => {
            &s::ECDSA_P256_SHA256_ASN1
        }
        ("1.2.840.10045.4.3.3", "1.2.840.10045.2.1") if issuer.public_key.len() == 97 => {
            &s::ECDSA_P384_SHA384_ASN1
        }
        ("1.2.840.10045.4.3.3", "1.2.840.10045.2.1") if issuer.public_key.len() == 65 => {
            &s::ECDSA_P256_SHA384_ASN1
        }
        ("1.3.101.112", _) => &s::ED25519,
        _ => return false,
    };
    s::UnparsedPublicKey::new(alg, &issuer.public_key)
        .verify(&child.tbs, &child.signature)
        .is_ok()
}

// =============================================================================
// JUMBF boxes
// =============================================================================

/// A parsed JUMBF box tree node.
#[derive(Debug, Clone)]
pub struct Jbox {
    pub btype: [u8; 4],
    /// For `jumb` superboxes: the description label and 4-char type prefix.
    pub label: String,
    pub uuid4: [u8; 4],
    /// Superbox payload from the `jumd` box onwards (what assertion hash links cover).
    pub payload: Vec<u8>,
    /// Raw content for data boxes.
    pub data: Vec<u8>,
    pub children: Vec<Jbox>,
}

fn parse_boxes(b: &[u8], depth: usize, out: &mut Vec<Jbox>, budget: &mut usize) -> Result<()> {
    if depth > 16 {
        return Err(bad("jumbf: too deep"));
    }
    let mut i = 0usize;
    while i + 8 <= b.len() {
        *budget = budget
            .checked_sub(1)
            .ok_or_else(|| bad("jumbf: too many boxes"))?;
        let mut len = u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) as usize;
        let t = [b[i + 4], b[i + 5], b[i + 6], b[i + 7]];
        let mut hl = 8;
        if len == 1 {
            if i + 16 > b.len() {
                return Err(bad("jumbf: xl length"));
            }
            len =
                u64::from_be_bytes(b[i + 8..i + 16].try_into().map_err(|_| bad("jumbf"))?) as usize;
            hl = 16;
        } else if len == 0 {
            len = b.len() - i;
        }
        let end = i
            .checked_add(len)
            .filter(|e| *e <= b.len() && len >= hl)
            .ok_or_else(|| bad("jumbf: box length"))?;
        let body = &b[i + hl..end];
        let mut node = Jbox {
            btype: t,
            label: String::new(),
            uuid4: [0; 4],
            payload: Vec::new(),
            data: Vec::new(),
            children: Vec::new(),
        };
        if &t == b"jumb" {
            let mut kids = Vec::new();
            parse_boxes(body, depth + 1, &mut kids, budget)?;
            let d = kids
                .first()
                .filter(|k| &k.btype == b"jumd")
                .ok_or_else(|| bad("jumbf: superbox without jumd"))?;
            if d.data.len() < 17 {
                return Err(bad("jumbf: jumd"));
            }
            node.uuid4 = [d.data[0], d.data[1], d.data[2], d.data[3]];
            let toggles = d.data[16];
            if toggles & 0x02 != 0 {
                let lab = &d.data[17..];
                let n = lab.iter().position(|c| *c == 0).unwrap_or(lab.len());
                node.label = String::from_utf8_lossy(&lab[..n])
                    .chars()
                    .take(256)
                    .collect();
            }
            node.payload = body.to_vec();
            node.children = kids.into_iter().skip(1).collect();
        } else {
            node.data = body.to_vec();
        }
        out.push(node);
        i = end;
    }
    Ok(())
}

fn find_label<'a>(boxes: &'a [Jbox], label: &str) -> Option<&'a Jbox> {
    boxes.iter().find(|b| b.label == label)
}

// =============================================================================
// JPEG APP11 handling
// =============================================================================

/// Locates JUMBF APP11 segments ("JP" common identifier) before SOS. Returns the reassembled
/// JUMBF bytes and the byte ranges (start, length) of those segments in the file.
pub fn jpeg_jumbf(jpeg: &[u8]) -> Result<Option<(Vec<u8>, Vec<(usize, usize)>)>> {
    if jpeg.len() < 4 || jpeg[0] != 0xFF || jpeg[1] != 0xD8 {
        return Err(bad("c2pa: not a JPEG"));
    }
    let mut i = 2usize;
    let mut parts: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut ranges = Vec::new();
    while i + 4 <= jpeg.len() {
        if jpeg[i] != 0xFF {
            return Err(bad("c2pa: bad marker"));
        }
        let m = jpeg[i + 1];
        if m == 0xD9 || m == 0xDA {
            break;
        }
        let l = u16::from_be_bytes([jpeg[i + 2], jpeg[i + 3]]) as usize;
        let end = i
            .checked_add(2 + l)
            .filter(|e| *e <= jpeg.len() && l >= 2)
            .ok_or_else(|| bad("c2pa: segment length"))?;
        let p = &jpeg[i + 4..end];
        if m == 0xEB && p.len() >= 8 && &p[..2] == b"JP" {
            let z = u32::from_be_bytes([p[4], p[5], p[6], p[7]]);
            if parts.len() > 4096 {
                return Err(bad("c2pa: too many APP11 segments"));
            }
            // Continuation segments repeat the superbox LBox + TBox (8 bytes): drop them.
            let data = if z == 1 {
                p[8..].to_vec()
            } else {
                p.get(16..).unwrap_or_default().to_vec()
            };
            parts.insert(z, data);
            ranges.push((i, end - i));
        }
        i = end;
    }
    if parts.is_empty() {
        return Ok(None);
    }
    Ok(Some((parts.into_values().flatten().collect(), ranges)))
}

// =============================================================================
// CAP-478 verification
// =============================================================================

/// Trust level of a media credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum C2paTrust {
    /// No manifest.
    Absent,
    /// Manifest present but unreadable.
    Malformed,
    /// Signature OK but the media bytes or an assertion no longer match their hashes.
    Tampered,
    /// The claim signature (or a chain link) does not verify.
    InvalidSignature,
    /// Everything verifies but no chain certificate is a pinned anchor.
    ValidUntrusted,
    /// Everything verifies and the chain reaches a pinned anchor.
    Trusted,
}

/// Verification report for one asset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct C2paReport {
    pub trust: C2paTrust,
    pub reason: String,
    pub manifest: String,
    pub title: String,
    pub claim_generator: String,
    pub cose_alg: i64,
    pub signer: String,
    pub chain_sha256: Vec<String>,
    pub data_hash_ok: bool,
    pub assertion_links: Vec<(String, bool)>,
    pub actions: Vec<String>,
}

impl C2paReport {
    fn new(trust: C2paTrust, reason: &str) -> Self {
        Self {
            trust,
            reason: reason.into(),
            manifest: String::new(),
            title: String::new(),
            claim_generator: String::new(),
            cose_alg: 0,
            signer: String::new(),
            chain_sha256: Vec::new(),
            data_hash_ok: false,
            assertion_links: Vec::new(),
            actions: Vec::new(),
        }
    }
    /// One evidence-ledger line (canonical JSON: sorted keys) binding the asset hash to the
    /// trust level.
    pub fn ledger_line(&self, asset: &[u8]) -> Result<String> {
        let v = serde_json::json!({
            "asset_sha256": hex::encode(Sha256::digest(asset)),
            "kind": "c2pa_provenance",
            "manifest": self.manifest,
            "signer": self.signer,
            "trust": self.trust,
        });
        Ok(serde_json::to_string(&v)?)
    }
}

fn cbor(b: &[u8]) -> Result<Value> {
    if b.len() > 16 * 1024 * 1024 {
        return Err(bad("c2pa: cbor too large"));
    }
    ciborium::de::from_reader(b).map_err(|_| bad("c2pa: bad CBOR"))
}

fn map_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

fn map_get_int(v: &Value, key: i64) -> Option<&Value> {
    v.as_map()?
        .iter()
        .find(|(k, _)| k.as_integer().map(i128::from) == Some(key as i128))
        .map(|(_, v)| v)
}

fn hash_alg(name: &str, data: &[&[u8]]) -> Option<Vec<u8>> {
    match name {
        "sha256" => {
            let mut h = Sha256::new();
            data.iter().for_each(|d| h.update(d));
            Some(h.finalize().to_vec())
        }
        "sha384" => {
            let mut h = Sha384::new();
            data.iter().for_each(|d| h.update(d));
            Some(h.finalize().to_vec())
        }
        _ => None,
    }
}

/// Verifies the active C2PA manifest of a JPEG. `anchors` are SHA-256 hex digests of pinned
/// certificates (a chain certificate must match one for `Trusted`).
pub fn verify_c2pa_jpeg(jpeg: &[u8], anchors: &[String]) -> C2paReport {
    match verify_inner(jpeg, anchors) {
        Ok(r) => r,
        Err(e) => C2paReport::new(
            C2paTrust::Malformed,
            &e.to_string().chars().take(200).collect::<String>(),
        ),
    }
}

fn verify_inner(jpeg: &[u8], anchors: &[String]) -> Result<C2paReport> {
    let Some((jumbf, _ranges)) = jpeg_jumbf(jpeg)? else {
        return Ok(C2paReport::new(C2paTrust::Absent, "no manifest"));
    };
    let mut top = Vec::new();
    let mut budget = 100_000usize;
    parse_boxes(&jumbf, 0, &mut top, &mut budget)?;
    let store = top
        .iter()
        .find(|b| &b.uuid4 == b"c2pa")
        .ok_or_else(|| bad("c2pa: no manifest store"))?;
    // The active manifest is the last one in the store.
    let man = store
        .children
        .iter()
        .rev()
        .find(|b| &b.uuid4 == b"c2ma")
        .ok_or_else(|| bad("c2pa: no manifest"))?;
    let claim_box = man
        .children
        .iter()
        .find(|b| &b.uuid4 == b"c2cl")
        .ok_or_else(|| bad("c2pa: no claim"))?;
    let claim_bytes = &claim_box
        .children
        .iter()
        .find(|b| &b.btype == b"cbor")
        .ok_or_else(|| bad("c2pa: claim content"))?
        .data;
    let claim = cbor(claim_bytes)?;
    let sig_box = man
        .children
        .iter()
        .find(|b| &b.uuid4 == b"c2cs")
        .ok_or_else(|| bad("c2pa: no signature"))?;
    let sig_bytes = &sig_box
        .children
        .iter()
        .find(|b| &b.btype == b"cbor")
        .ok_or_else(|| bad("c2pa: signature content"))?
        .data;
    let assertions = man
        .children
        .iter()
        .find(|b| &b.uuid4 == b"c2as")
        .ok_or_else(|| bad("c2pa: no assertion store"))?;
    let mut rep = C2paReport::new(C2paTrust::Malformed, "");
    rep.manifest = man.label.clone();
    rep.title = map_get(&claim, "dc:title")
        .and_then(|v| v.as_text())
        .unwrap_or("")
        .chars()
        .take(256)
        .collect();
    rep.claim_generator = map_get(&claim, "claim_generator")
        .and_then(|v| v.as_text())
        .unwrap_or("")
        .chars()
        .take(256)
        .collect();
    let claim_alg = map_get(&claim, "alg")
        .and_then(|v| v.as_text())
        .unwrap_or("sha256")
        .to_string();

    // 1. COSE_Sign1 over the claim (detached payload).
    let cose = cbor(sig_bytes)?;
    let arr = match &cose {
        Value::Tag(18, inner) => inner.as_array().cloned(),
        other => other.as_array().cloned(),
    }
    .ok_or_else(|| bad("c2pa: COSE_Sign1 shape"))?;
    if arr.len() != 4 {
        return Err(bad("c2pa: COSE_Sign1 arity"));
    }
    let prot_bytes = arr[0]
        .as_bytes()
        .ok_or_else(|| bad("c2pa: protected header"))?
        .clone();
    let prot = if prot_bytes.is_empty() {
        Value::Map(vec![])
    } else {
        cbor(&prot_bytes)?
    };
    let alg = map_get_int(&prot, 1)
        .and_then(|v| v.as_integer())
        .map(i128::from)
        .ok_or_else(|| bad("c2pa: no alg"))? as i64;
    rep.cose_alg = alg;
    let x5 = map_get_int(&prot, 33)
        .or_else(|| map_get_int(&arr[1], 33))
        .or_else(|| map_get(&arr[1], "x5chain"))
        .ok_or_else(|| bad("c2pa: no x5chain"))?;
    let chain_der: Vec<Vec<u8>> = match x5 {
        Value::Bytes(b) => vec![b.clone()],
        Value::Array(a) => a.iter().filter_map(|c| c.as_bytes().cloned()).collect(),
        _ => return Err(bad("c2pa: x5chain type")),
    };
    if chain_der.is_empty() || chain_der.len() > 8 {
        return Err(bad("c2pa: chain length"));
    }
    let chain: Vec<CertInfo> = chain_der
        .iter()
        .map(|d| parse_cert(d))
        .collect::<Result<_>>()?;
    rep.signer = chain[0].subject_cn.clone();
    rep.chain_sha256 = chain.iter().map(|c| c.sha256.clone()).collect();
    let signature = arr[3]
        .as_bytes()
        .ok_or_else(|| bad("c2pa: signature bytes"))?;
    let mut tbs = Vec::new();
    ciborium::ser::into_writer(
        &Value::Array(vec![
            Value::Text("Signature1".into()),
            Value::Bytes(prot_bytes.clone()),
            Value::Bytes(vec![]),
            Value::Bytes(claim_bytes.clone()),
        ]),
        &mut tbs,
    )
    .map_err(|_| bad("c2pa: Sig_structure"))?;
    use ring::signature as s;
    let valg: &dyn s::VerificationAlgorithm = match alg {
        -7 => &s::ECDSA_P256_SHA256_FIXED,
        -35 => &s::ECDSA_P384_SHA384_FIXED,
        -37 => &s::RSA_PSS_2048_8192_SHA256,
        -38 => &s::RSA_PSS_2048_8192_SHA384,
        -8 => &s::ED25519,
        _ => return Err(bad("c2pa: unsupported COSE alg")),
    };
    // SECURITY: the leaf key must verify the claim, and every chain link must verify with the
    // next certificate's key (CWE-347, CWE-295).
    let sig_ok = s::UnparsedPublicKey::new(valg, &chain[0].public_key)
        .verify(&tbs, signature)
        .is_ok();
    let links_ok = chain.windows(2).all(|w| verify_cert_link(&w[0], &w[1]));
    if !sig_ok || !links_ok {
        rep.trust = C2paTrust::InvalidSignature;
        rep.reason = if !sig_ok {
            "claim signature does not verify".into()
        } else {
            "certificate chain link does not verify".into()
        };
        return Ok(rep);
    }

    // 2. Assertion hash links.
    let mut all_links_ok = true;
    for a in map_get(&claim, "assertions")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
        .iter()
        .take(1024)
    {
        let url = map_get(a, "url")
            .and_then(|v| v.as_text())
            .unwrap_or("")
            .to_string();
        let want = map_get(a, "hash")
            .and_then(|v| v.as_bytes())
            .cloned()
            .unwrap_or_default();
        let alg_name = map_get(a, "alg")
            .and_then(|v| v.as_text())
            .unwrap_or(&claim_alg)
            .to_string();
        let label = url.rsplit('/').next().unwrap_or("").to_string();
        let ok = find_label(&assertions.children, &label)
            .and_then(|b| hash_alg(&alg_name, &[&b.payload]))
            .map(|h| h == want)
            .unwrap_or(false);
        all_links_ok &= ok;
        rep.assertion_links.push((label, ok));
    }
    // 3. Hard binding: c2pa.hash.data over the file minus the exclusions.
    let dh_box = find_label(&assertions.children, "c2pa.hash.data")
        .ok_or_else(|| bad("c2pa: no data hash"))?;
    let dh = cbor(
        &dh_box
            .children
            .iter()
            .find(|b| &b.btype == b"cbor")
            .ok_or_else(|| bad("c2pa: data hash content"))?
            .data,
    )?;
    let mut excl: Vec<(usize, usize)> = Vec::new();
    for e in map_get(&dh, "exclusions")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
        .iter()
        .take(64)
    {
        let st = map_get(e, "start")
            .and_then(|v| v.as_integer())
            .and_then(|i| usize::try_from(i).ok())
            .ok_or_else(|| bad("c2pa: exclusion"))?;
        let ln = map_get(e, "length")
            .and_then(|v| v.as_integer())
            .and_then(|i| usize::try_from(i).ok())
            .ok_or_else(|| bad("c2pa: exclusion"))?;
        excl.push((st, ln));
    }
    excl.sort();
    let mut pieces: Vec<&[u8]> = Vec::new();
    let mut pos = 0usize;
    for (st, ln) in &excl {
        let st = (*st).min(jpeg.len());
        if st > pos {
            pieces.push(&jpeg[pos..st]);
        }
        pos = pos.max(st.saturating_add(*ln).min(jpeg.len()));
    }
    pieces.push(&jpeg[pos..]);
    let dh_alg = map_get(&dh, "alg")
        .and_then(|v| v.as_text())
        .unwrap_or(&claim_alg)
        .to_string();
    let want = map_get(&dh, "hash")
        .and_then(|v| v.as_bytes())
        .cloned()
        .unwrap_or_default();
    rep.data_hash_ok = hash_alg(&dh_alg, &pieces)
        .map(|h| h == want)
        .unwrap_or(false);
    if let Some(act) = find_label(&assertions.children, "c2pa.actions")
        .and_then(|b| b.children.iter().find(|c| &c.btype == b"cbor"))
        .and_then(|c| cbor(&c.data).ok())
    {
        for a in map_get(&act, "actions")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
            .iter()
            .take(256)
        {
            if let Some(t) = map_get(a, "action").and_then(|v| v.as_text()) {
                rep.actions.push(t.chars().take(64).collect());
            }
        }
    }
    if !rep.data_hash_ok || !all_links_ok {
        rep.trust = C2paTrust::Tampered;
        rep.reason = if !rep.data_hash_ok {
            "media bytes do not match c2pa.hash.data".into()
        } else {
            "an assertion does not match its hash link".into()
        };
        return Ok(rep);
    }
    let anchored = chain
        .iter()
        .any(|c| anchors.iter().any(|a| a.eq_ignore_ascii_case(&c.sha256)));
    rep.trust = if anchored {
        C2paTrust::Trusted
    } else {
        C2paTrust::ValidUntrusted
    };
    rep.reason = if anchored {
        "signature, chain, hashes verify; chain reaches a pinned anchor".into()
    } else {
        "signature, chain, hashes verify; signer not pinned".into()
    };
    Ok(rep)
}

// =============================================================================
// CAP-478 minimal signer (NEXUS-made media, tests)
// =============================================================================

const C2PA_UUID_SUFFIX: [u8; 12] = [
    0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

fn jbox(t: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut v = ((body.len() + 8) as u32).to_be_bytes().to_vec();
    v.extend_from_slice(t);
    v.extend_from_slice(body);
    v
}

fn superbox(uuid4: &[u8; 4], label: &str, children: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
    let mut d = uuid4.to_vec();
    d.extend_from_slice(&C2PA_UUID_SUFFIX);
    d.push(0x03);
    d.extend_from_slice(label.as_bytes());
    d.push(0);
    let mut payload = jbox(b"jumd", &d);
    for c in children {
        payload.extend_from_slice(c);
    }
    (jbox(b"jumb", &payload), payload)
}

fn cbor_bytes(v: &Value) -> Result<Vec<u8>> {
    let mut o = Vec::new();
    ciborium::ser::into_writer(v, &mut o).map_err(|_| bad("c2pa: cbor encode"))?;
    Ok(o)
}

fn t(s: &str) -> Value {
    Value::Text(s.into())
}

/// Signing key for the minimal signer.
pub enum C2paKey<'a> {
    /// PKCS#8 ECDSA P-256 key -> COSE ES256 (-7).
    Es256(&'a [u8]),
    /// PKCS#8 Ed25519 key -> COSE EdDSA (-8).
    Ed25519(&'a [u8]),
}

/// Embeds a C2PA manifest (c2pa.actions "c2pa.created" + c2pa.hash.data, claim signed with
/// COSE_Sign1 and the given x5chain) right after the JPEG SOI. Returns the new JPEG.
pub fn sign_c2pa_jpeg(
    jpeg: &[u8],
    title: &str,
    generator: &str,
    key: C2paKey<'_>,
    chain_der: &[Vec<u8>],
) -> Result<Vec<u8>> {
    if jpeg.len() < 4 || jpeg[..2] != [0xFF, 0xD8] {
        return Err(bad("c2pa sign: not a JPEG"));
    }
    if jpeg_jumbf(jpeg)?.is_some() {
        return Err(bad("c2pa sign: asset already has a manifest"));
    }
    let rng = ring::rand::SystemRandom::new();
    let label = format!(
        "nexus:urn:uuid:{}",
        hex::encode(&Sha256::digest(jpeg)[..16])
    );
    let mut excl_len = 0usize;
    for _ in 0..6 {
        // Data hash: the whole original file = the new file minus the inserted segments.
        let dh = Value::Map(vec![
            (
                t("exclusions"),
                Value::Array(vec![Value::Map(vec![
                    (t("start"), Value::Integer(2.into())),
                    (t("length"), Value::Integer((excl_len as u64).into())),
                ])]),
            ),
            (t("name"), t("jumbf manifest")),
            (t("alg"), t("sha256")),
            (t("hash"), Value::Bytes(Sha256::digest(jpeg).to_vec())),
        ]);
        let actions = Value::Map(vec![(
            t("actions"),
            Value::Array(vec![Value::Map(vec![
                (t("action"), t("c2pa.created")),
                (t("softwareAgent"), t(generator)),
            ])]),
        )]);
        let (a1, a1p) = superbox(
            b"cbor",
            "c2pa.actions",
            &[jbox(b"cbor", &cbor_bytes(&actions)?)],
        );
        let (a2, a2p) = superbox(
            b"cbor",
            "c2pa.hash.data",
            &[jbox(b"cbor", &cbor_bytes(&dh)?)],
        );
        let link = |name: &str, p: &[u8]| {
            Value::Map(vec![
                (t("url"), t(&format!("self#jumbf=c2pa.assertions/{name}"))),
                (t("hash"), Value::Bytes(Sha256::digest(p).to_vec())),
            ])
        };
        let claim = Value::Map(vec![
            (t("dc:title"), t(title)),
            (t("dc:format"), t("image/jpeg")),
            (
                t("instanceID"),
                t(&format!(
                    "xmp:iid:{}",
                    hex::encode(&Sha256::digest(jpeg)[..16])
                )),
            ),
            (t("claim_generator"), t(generator)),
            (
                t("signature"),
                t(&format!("self#jumbf=/c2pa/{label}/c2pa.signature")),
            ),
            (
                t("assertions"),
                Value::Array(vec![
                    link("c2pa.actions", &a1p),
                    link("c2pa.hash.data", &a2p),
                ]),
            ),
            (t("alg"), t("sha256")),
        ]);
        let claim_b = cbor_bytes(&claim)?;
        let alg: i64 = match key {
            C2paKey::Es256(_) => -7,
            C2paKey::Ed25519(_) => -8,
        };
        let prot = cbor_bytes(&Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(alg.into())),
            (
                Value::Integer(33.into()),
                Value::Array(chain_der.iter().map(|c| Value::Bytes(c.clone())).collect()),
            ),
        ]))?;
        let tbs = cbor_bytes(&Value::Array(vec![
            t("Signature1"),
            Value::Bytes(prot.clone()),
            Value::Bytes(vec![]),
            Value::Bytes(claim_b.clone()),
        ]))?;
        let sig = match key {
            C2paKey::Es256(k) => {
                let kp = ring::signature::EcdsaKeyPair::from_pkcs8(
                    &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    k,
                    &rng,
                )
                .map_err(|_| bad("c2pa sign: key"))?;
                kp.sign(&rng, &tbs)
                    .map_err(|_| bad("c2pa sign: sign"))?
                    .as_ref()
                    .to_vec()
            }
            C2paKey::Ed25519(k) => {
                let kp = ring::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(k)
                    .map_err(|_| bad("c2pa sign: key"))?;
                kp.sign(&tbs).as_ref().to_vec()
            }
        };
        let cose = cbor_bytes(&Value::Tag(
            18,
            Box::new(Value::Array(vec![
                Value::Bytes(prot),
                Value::Map(vec![]),
                Value::Null,
                Value::Bytes(sig),
            ])),
        ))?;
        let (asb, _) = superbox(b"c2as", "c2pa.assertions", &[a1, a2]);
        let (clb, _) = superbox(b"c2cl", "c2pa.claim", &[jbox(b"cbor", &claim_b)]);
        let (csb, _) = superbox(b"c2cs", "c2pa.signature", &[jbox(b"cbor", &cose)]);
        let (manb, _) = superbox(b"c2ma", &label, &[asb, clb, csb]);
        let (store, _) = superbox(b"c2pa", "c2pa", &[manb]);
        // APP11 segments: JP, En=0x0211, Z; continuation segments repeat LBox+TBox.
        let max = 65_533 - 8;
        let mut segs = Vec::new();
        let mut z = 1u32;
        let mut rest: &[u8] = &store;
        let head8 = store[..8].to_vec();
        let mut first = true;
        while !rest.is_empty() {
            let room = if first { max } else { max - 8 };
            let n = rest.len().min(room);
            let mut p = b"JP".to_vec();
            p.extend_from_slice(&0x0211u16.to_be_bytes());
            p.extend_from_slice(&z.to_be_bytes());
            if !first {
                p.extend_from_slice(&head8);
            }
            p.extend_from_slice(&rest[..n]);
            segs.extend_from_slice(&[0xFF, 0xEB]);
            segs.extend_from_slice(&((p.len() + 2) as u16).to_be_bytes());
            segs.extend_from_slice(&p);
            rest = &rest[n..];
            z += 1;
            first = false;
            if z > 1024 {
                return Err(bad("c2pa sign: manifest too large"));
            }
        }
        if segs.len() == excl_len {
            let mut out = jpeg[..2].to_vec();
            out.extend_from_slice(&segs);
            out.extend_from_slice(&jpeg[2..]);
            return Ok(out);
        }
        excl_len = segs.len();
    }
    Err(bad("c2pa sign: exclusion length did not settle"))
}

// =============================================================================
// CAP-448 PDF spatial layout indexer
// =============================================================================

/// One positioned text run on a page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfText {
    pub x: f64,
    pub y: f64,
    pub size: f64,
    pub text: String,
}

/// A table found on a page (rows of cells, top to bottom).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfTable {
    pub id: String,
    pub rows: Vec<Vec<String>>,
    pub bbox: [f64; 4],
}

/// Layout index of one page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfPage {
    pub number: usize,
    pub runs: Vec<PdfText>,
    /// Column x-starts (text columns), left to right.
    pub columns: Vec<f64>,
    /// Paragraph text per column.
    pub column_text: Vec<String>,
    pub tables: Vec<PdfTable>,
    /// Figures: image XObjects placed with `cm ... Do` -> (id, bbox).
    pub figures: Vec<(String, [f64; 4])>,
}

/// Whole-document index.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfIndex {
    pub artifact: String,
    pub pages: Vec<PdfPage>,
}

impl PdfIndex {
    /// Resolves an id like `art_pdf_<12hex>#page:2:table:0` to its table.
    pub fn table(&self, id: &str) -> Option<&PdfTable> {
        self.pages
            .iter()
            .flat_map(|p| p.tables.iter())
            .find(|t| t.id == id)
    }
    /// Pages whose text contains `needle` (case-insensitive) with the matching run ids.
    pub fn search(&self, needle: &str) -> Vec<String> {
        let n = needle.to_lowercase();
        let mut v = Vec::new();
        for p in &self.pages {
            for (i, r) in p.runs.iter().enumerate() {
                if r.text.to_lowercase().contains(&n) {
                    v.push(format!("{}#page:{}:run:{}", self.artifact, p.number, i));
                }
            }
        }
        v
    }
}

const PDF_MAX_OBJECTS: usize = 100_000;
const PDF_MAX_INFLATE: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
struct PdfObj {
    dict: String,
    stream: Option<Vec<u8>>,
}

fn find_from(h: &[u8], n: &[u8], from: usize) -> Option<usize> {
    if from >= h.len() || n.is_empty() {
        return None;
    }
    h[from..]
        .windows(n.len())
        .position(|w| w == n)
        .map(|p| p + from)
}

/// ASCII85 decoding (PDF `ASCII85Decode`), bounded by the inflate cap.
fn ascii85(b: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut group = [0u32; 5];
    let mut n = 0usize;
    for &c in b {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'~' {
            break;
        }
        if c == b'z' && n == 0 {
            out.extend_from_slice(&[0, 0, 0, 0]);
            continue;
        }
        if !(b'!'..=b'u').contains(&c) {
            return Err(bad("pdf: bad ASCII85"));
        }
        group[n] = (c - b'!') as u32;
        n += 1;
        if n == 5 {
            let v = group.iter().fold(0u64, |a, d| a * 85 + *d as u64);
            if v > u32::MAX as u64 {
                return Err(bad("pdf: bad ASCII85 group"));
            }
            out.extend_from_slice(&(v as u32).to_be_bytes());
            n = 0;
        }
        if out.len() > PDF_MAX_INFLATE {
            return Err(bad("pdf: ASCII85 output too large"));
        }
    }
    if n > 1 {
        for g in group.iter_mut().skip(n) {
            *g = 84;
        }
        let v = group.iter().fold(0u64, |a, d| a * 85 + *d as u64);
        out.extend_from_slice(&(v as u32).to_be_bytes()[..n - 1]);
    }
    Ok(out)
}

/// Applies the stream's `/Filter` chain (ASCII85Decode, ASCIIHexDecode, FlateDecode). Returns
/// None for other filters (image codecs), which this indexer never needs to decode.
fn decode_filters(dict: &str, raw: Vec<u8>) -> Result<Option<Vec<u8>>> {
    let Some(p) = dict.find("/Filter") else {
        return Ok(Some(raw));
    };
    let rest = dict[p + 7..].trim_start();
    let spec = if let Some(r) = rest.strip_prefix('[') {
        &r[..r.find(']').unwrap_or(r.len())]
    } else {
        rest.split(|c: char| c.is_whitespace() || c == '>')
            .find(|x| !x.is_empty())
            .unwrap_or("")
    };
    let mut data = raw;
    for f in spec
        .split('/')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .take(8)
    {
        data = match f {
            "ASCII85Decode" | "A85" => ascii85(&data)?,
            "FlateDecode" | "Fl" => {
                miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&data, PDF_MAX_INFLATE)
                    .map_err(|_| bad("pdf: inflate failed or exceeded the size cap"))?
            }
            "ASCIIHexDecode" | "AHx" => {
                let h: Vec<u8> = data
                    .iter()
                    .copied()
                    .take_while(|c| *c != b'>')
                    .filter(u8::is_ascii_hexdigit)
                    .collect();
                h.chunks(2)
                    .map(|c| {
                        u8::from_str_radix(&String::from_utf8_lossy(c), 16).unwrap_or(0)
                            * if c.len() == 1 { 16 } else { 1 }
                    })
                    .collect()
            }
            _ => return Ok(None),
        };
    }
    Ok(Some(data))
}

/// Scans `N G obj ... endobj` blocks (no xref needed; later definitions win, which matches
/// incremental updates).
fn pdf_objects(pdf: &[u8]) -> Result<BTreeMap<u32, PdfObj>> {
    let mut out = BTreeMap::new();
    let mut i = 0usize;
    while let Some(p) = find_from(pdf, b" obj", i) {
        // Walk back over "N G".
        let mut s = p;
        let mut spaces = 0;
        while s > 0 && (pdf[s - 1].is_ascii_digit() || (pdf[s - 1] == b' ' && spaces == 0)) {
            if pdf[s - 1] == b' ' {
                spaces += 1;
            }
            s -= 1;
        }
        let head = String::from_utf8_lossy(&pdf[s..p]).to_string();
        let num: Option<u32> = head.split_whitespace().next().and_then(|x| x.parse().ok());
        let end = find_from(pdf, b"endobj", p).ok_or_else(|| bad("pdf: unterminated object"))?;
        let body = &pdf[p + 4..end];
        if let Some(n) = num {
            let (dict, stream) = match find_from(body, b"stream", 0) {
                Some(sp) => {
                    let dict = String::from_utf8_lossy(&body[..sp]).to_string();
                    let mut ds = sp + 6;
                    if body.get(ds) == Some(&b'\r') {
                        ds += 1;
                    }
                    if body.get(ds) == Some(&b'\n') {
                        ds += 1;
                    }
                    let de = body
                        .windows(9)
                        .rposition(|w| w == b"endstream")
                        .unwrap_or(body.len());
                    let mut raw = body[ds.min(de)..de].to_vec();
                    while raw
                        .last()
                        .map(|c| *c == b'\n' || *c == b'\r')
                        .unwrap_or(false)
                    {
                        raw.pop();
                    }
                    // Unsupported filters (e.g. DCTDecode images) leave the stream undecoded;
                    // only page content streams are needed.
                    let data = decode_filters(&dict, raw)?;
                    (dict, data)
                }
                None => (String::from_utf8_lossy(body).to_string(), None),
            };
            out.insert(n, PdfObj { dict, stream });
            if out.len() > PDF_MAX_OBJECTS {
                return Err(bad("pdf: too many objects"));
            }
        }
        i = end + 6;
    }
    if out.is_empty() {
        return Err(bad("pdf: no objects"));
    }
    Ok(out)
}

fn refs_after(dict: &str, key: &str) -> Vec<u32> {
    let Some(p) = dict.find(key) else {
        return vec![];
    };
    let rest = &dict[p + key.len()..];
    let rest = rest.trim_start();
    let body = if let Some(r) = rest.strip_prefix('[') {
        &r[..r.find(']').unwrap_or(r.len())]
    } else {
        &rest[..rest.find('R').map(|i| i + 1).unwrap_or(0)]
    };
    let toks: Vec<&str> = body.split_whitespace().collect();
    toks.windows(3)
        .filter(|w| w[2] == "R")
        .filter_map(|w| w[0].parse().ok())
        .collect()
}

fn pdf_string(tok: &[u8]) -> String {
    // Literal (...) with escapes, or hex <...>.
    if tok.first() == Some(&b'<') {
        let h: Vec<u8> = tok[1..tok.len().saturating_sub(1)]
            .iter()
            .copied()
            .filter(|c| c.is_ascii_hexdigit())
            .collect();
        return h
            .chunks(2)
            .filter_map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok())
            .map(|b| b as char)
            .collect();
    }
    let inner = &tok[1..tok.len().saturating_sub(1)];
    let mut s = String::new();
    let mut i = 0;
    while i < inner.len() {
        let c = inner[i];
        if c == b'\\' && i + 1 < inner.len() {
            let n = inner[i + 1];
            let mapped = match n {
                b'n' => Some('\n'),
                b'r' => Some('\r'),
                b't' => Some('\t'),
                b'(' => Some('('),
                b')' => Some(')'),
                b'\\' => Some('\\'),
                _ => None,
            };
            if let Some(m) = mapped {
                s.push(m);
                i += 2;
                continue;
            }
            if n.is_ascii_digit() {
                let mut v = 0u32;
                let mut k = 0;
                while k < 3 && i + 1 + k < inner.len() && inner[i + 1 + k].is_ascii_digit() {
                    v = v * 8 + (inner[i + 1 + k] - b'0') as u32;
                    k += 1;
                }
                s.push(char::from_u32(v & 0xff).unwrap_or('?'));
                i += 1 + k;
                continue;
            }
            i += 1;
            continue;
        }
        s.push(c as char);
        i += 1;
    }
    s
}

/// Tokenises a content stream into operands + operators (bounded).
fn content_tokens(c: &[u8]) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    let mut i = 0;
    while i < c.len() && v.len() < 2_000_000 {
        let b = c[i];
        if b.is_ascii_whitespace() {
            i += 1;
        } else if b == b'(' {
            let s = i;
            let mut depth = 0;
            while i < c.len() {
                match c[i] {
                    b'\\' => i += 1,
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            v.push(c[s..(i + 1).min(c.len())].to_vec());
            i += 1;
        } else if b == b'<' && c.get(i + 1) != Some(&b'<') {
            let s = i;
            while i < c.len() && c[i] != b'>' {
                i += 1;
            }
            v.push(c[s..(i + 1).min(c.len())].to_vec());
            i += 1;
        } else if b == b'[' || b == b']' {
            v.push(vec![b]);
            i += 1;
        } else if b == b'%' {
            while i < c.len() && c[i] != b'\n' {
                i += 1;
            }
        } else {
            let s = i;
            while i < c.len() && !c[i].is_ascii_whitespace() && !b"()[]<>%".contains(&c[i])
                || (i == s && c[i] == b'/')
            {
                i += 1;
                if i > s && i < c.len() && c[i] == b'/' {
                    break;
                }
            }
            if i == s {
                i += 1;
            }
            v.push(c[s..i].to_vec());
        }
    }
    v
}

fn num(t: &[u8]) -> Option<f64> {
    std::str::from_utf8(t).ok()?.parse().ok()
}

fn page_runs(content: &[u8]) -> (Vec<PdfText>, Vec<(String, [f64; 4])>) {
    let toks = content_tokens(content);
    let mut runs = Vec::new();
    let mut figs = Vec::new();
    let mut stack: Vec<Vec<u8>> = Vec::new();
    let (mut tx, mut ty, mut size, mut lead) = (0.0f64, 0.0f64, 12.0f64, 0.0f64);
    let (mut lx, mut ly) = (0.0f64, 0.0f64);
    let mut cm = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0f64];
    let mut arr: Option<Vec<Vec<u8>>> = None;
    for t in toks {
        if t == b"[" {
            arr = Some(Vec::new());
            continue;
        }
        if t == b"]" {
            if let Some(a) = arr.take() {
                let s: String = a
                    .iter()
                    .filter(|x| x.first() == Some(&b'(') || x.first() == Some(&b'<'))
                    .map(|x| pdf_string(x))
                    .collect();
                stack.push(
                    format!(
                        "({})",
                        s.replace('\\', "\\\\")
                            .replace('(', "\\(")
                            .replace(')', "\\)")
                    )
                    .into_bytes(),
                );
            }
            continue;
        }
        if let Some(a) = arr.as_mut() {
            a.push(t);
            continue;
        }
        let op = String::from_utf8_lossy(&t).to_string();
        let n = |k: usize| -> f64 {
            stack
                .len()
                .checked_sub(k)
                .and_then(|i| stack.get(i))
                .and_then(|x| num(x))
                .unwrap_or(0.0)
        };
        match op.as_str() {
            "BT" => {
                tx = 0.0;
                ty = 0.0;
                lx = 0.0;
                ly = 0.0;
            }
            "Tf" => size = n(1).abs().max(0.1),
            "TL" => lead = n(1),
            "Td" | "TD" => {
                lx += n(2);
                ly += n(1);
                tx = lx;
                ty = ly;
                if op == "TD" {
                    lead = -n(1);
                }
            }
            "Tm" => {
                lx = n(2);
                ly = n(1);
                tx = lx;
                ty = ly;
            }
            "T*" => {
                ly -= lead;
                tx = lx;
                ty = ly;
            }
            "Tj" | "TJ" | "'" => {
                if op == "'" {
                    ly -= lead;
                    tx = lx;
                    ty = ly;
                }
                if let Some(s) = stack.last() {
                    let text = pdf_string(s);
                    if !text.trim().is_empty() && runs.len() < 1_000_000 {
                        runs.push(PdfText {
                            x: tx,
                            y: ty,
                            size,
                            text: text.trim().to_string(),
                        });
                    }
                    tx += text.len() as f64 * size * 0.5;
                }
            }
            "cm" => cm = [n(6), n(5), n(4), n(3), n(2), n(1)],
            "q" => cm = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0],
            "Do" => {
                if let Some(name) = stack.last() {
                    let nm = String::from_utf8_lossy(name)
                        .trim_start_matches('/')
                        .to_string();
                    figs.push((nm, [cm[4], cm[5], cm[0].abs(), cm[3].abs()]));
                }
            }
            _ => {
                stack.push(t);
                if stack.len() > 64 {
                    stack.remove(0);
                }
                continue;
            }
        }
        stack.clear();
    }
    (runs, figs)
}

fn layout(
    number: usize,
    art: &str,
    mut runs: Vec<PdfText>,
    figs: Vec<(String, [f64; 4])>,
) -> PdfPage {
    runs.sort_by(|a, b| b.y.total_cmp(&a.y).then(a.x.total_cmp(&b.x)));
    // Table rows: y-lines holding >= 3 runs whose x positions repeat on >= 2 consecutive lines.
    let mut lines: Vec<(f64, Vec<&PdfText>)> = Vec::new();
    for r in &runs {
        match lines.last_mut() {
            Some((y, v)) if (*y - r.y).abs() < 1.0 => v.push(r),
            _ => lines.push((r.y, vec![r])),
        }
    }
    let xs = |v: &Vec<&PdfText>| {
        v.iter()
            .map(|r| (r.x / 2.0).round() as i64)
            .collect::<Vec<_>>()
    };
    let mut tables = Vec::new();
    let mut in_table = vec![false; lines.len()];
    let mut i = 0;
    while i < lines.len() {
        if lines[i].1.len() >= 3 {
            let key = xs(&lines[i].1);
            let mut j = i + 1;
            while j < lines.len() && xs(&lines[j].1) == key {
                j += 1;
            }
            if j - i >= 2 {
                let rows: Vec<Vec<String>> = lines[i..j]
                    .iter()
                    .map(|(_, v)| v.iter().map(|r| r.text.clone()).collect())
                    .collect();
                let x0 = lines[i].1.first().map(|r| r.x).unwrap_or(0.0);
                let x1 = lines[i].1.last().map(|r| r.x).unwrap_or(0.0);
                tables.push(PdfTable {
                    id: format!("{art}#page:{number}:table:{}", tables.len()),
                    rows,
                    bbox: [x0, lines[j - 1].0, x1 - x0, lines[i].0 - lines[j - 1].0],
                });
                in_table[i..j].iter_mut().for_each(|f| *f = true);
                i = j;
                continue;
            }
        }
        i += 1;
    }
    // Columns: cluster the x-starts of non-table runs (gap > 100 pt starts a new column).
    let mut starts: Vec<f64> = lines
        .iter()
        .enumerate()
        .filter(|(k, _)| !in_table[*k])
        .flat_map(|(_, (_, v))| v.iter().map(|r| r.x))
        .collect();
    starts.sort_by(f64::total_cmp);
    let mut columns: Vec<f64> = Vec::new();
    for x in starts {
        if columns.last().map(|c| x - c > 100.0).unwrap_or(true) {
            columns.push(x);
        }
    }
    let mut column_text = vec![String::new(); columns.len()];
    for (k, (_, v)) in lines.iter().enumerate() {
        if in_table[k] {
            continue;
        }
        for r in v {
            let c = columns.iter().rposition(|cx| r.x + 0.5 >= *cx).unwrap_or(0);
            if !column_text[c].is_empty() {
                column_text[c].push(' ');
            }
            column_text[c].push_str(&r.text);
        }
    }
    let figures = figs
        .into_iter()
        .enumerate()
        .map(|(k, (n, b))| (format!("{art}#page:{number}:figure:{k}:{n}"), b))
        .collect();
    PdfPage {
        number,
        runs,
        columns,
        column_text,
        tables,
        figures,
    }
}

/// Indexes a PDF: walks Catalog -> Pages -> Kids in order, inflates each page's content
/// streams and builds the layout index. Ids are `art_pdf_<12hex of SHA-256>#page:N:...`.
pub fn index_pdf(pdf: &[u8]) -> Result<PdfIndex> {
    if !pdf.starts_with(b"%PDF-") {
        return Err(bad("pdf: missing header"));
    }
    if pdf.len() > 512 * 1024 * 1024 {
        return Err(bad("pdf: too large"));
    }
    let objs = pdf_objects(pdf)?;
    if objs.values().any(|o| o.dict.contains("/Encrypt")) {
        return Err(bad("pdf: encrypted documents are not indexed"));
    }
    let art = format!("art_pdf_{}", &hex::encode(Sha256::digest(pdf))[..12]);
    let root = objs
        .values()
        .find(|o| o.dict.contains("/Type /Catalog") || o.dict.contains("/Type/Catalog"))
        .ok_or_else(|| bad("pdf: no catalog"))?;
    let pages_root = *refs_after(&root.dict, "/Pages")
        .first()
        .ok_or_else(|| bad("pdf: no page tree"))?;
    let mut order = Vec::new();
    let mut todo = vec![pages_root];
    let mut guard = 0;
    while let Some(n) = todo.pop() {
        guard += 1;
        if guard > PDF_MAX_OBJECTS {
            return Err(bad("pdf: page tree loop"));
        }
        let Some(o) = objs.get(&n) else { continue };
        if o.dict.contains("/Kids") {
            let kids = refs_after(&o.dict, "/Kids");
            todo.extend(kids.into_iter().rev());
        } else if o.dict.contains("/Type /Page") || o.dict.contains("/Type/Page") {
            order.push(n);
        }
    }
    let mut pages = Vec::new();
    for (k, pn) in order.iter().enumerate() {
        let o = &objs[pn];
        let mut content = Vec::new();
        for c in refs_after(&o.dict, "/Contents") {
            if let Some(s) = objs.get(&c).and_then(|x| x.stream.as_ref()) {
                content.extend_from_slice(s);
                content.push(b'\n');
            }
        }
        let (runs, figs) = page_runs(&content);
        pages.push(layout(k + 1, &art, runs, figs));
    }
    Ok(PdfIndex {
        artifact: art,
        pages,
    })
}

// =============================================================================
// CAP-465 sensor permission interlock
// =============================================================================

/// Capture sensors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensor {
    Camera,
    Microphone,
    Screen,
}

/// One logged gate decision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensorDecision {
    pub at_ms: u64,
    pub session: String,
    pub sensor: Sensor,
    pub allowed: bool,
    pub reason: String,
}

/// Deny-by-default capture gate. A frame / sample is admitted only when (1) the person granted
/// this sensor to this session, (2) the grant has not expired, and (3) the OS / hardware
/// indicator for the sensor reads ON at capture time (so capture can never be silent).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SensorInterlock {
    grants: BTreeMap<(String, Sensor), u64>,
    pub log: Vec<SensorDecision>,
}

impl SensorInterlock {
    /// Records a person's grant (`until_ms` absolute). Session ids are 1..64 safe characters.
    pub fn grant(&mut self, session: &str, sensor: Sensor, until_ms: u64) -> Result<()> {
        if session.is_empty()
            || session.len() > 64
            || !session
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(bad("interlock: bad session id"));
        }
        self.grants.insert((session.to_string(), sensor), until_ms);
        Ok(())
    }
    /// Revokes a grant at once.
    pub fn revoke(&mut self, session: &str, sensor: Sensor) {
        self.grants.remove(&(session.to_string(), sensor));
    }
    /// Gate for one capture. `indicator_on` is read from the OS (e.g. the camera LED / the
    /// privacy indicator API); the PC pass checks the real LED.
    pub fn admit(
        &mut self,
        session: &str,
        sensor: Sensor,
        indicator_on: bool,
        now_ms: u64,
    ) -> bool {
        let (allowed, reason) = match self.grants.get(&(session.to_string(), sensor)) {
            None => (false, "no grant (deny by default)"),
            Some(u) if now_ms > *u => (false, "grant expired"),
            Some(_) if !indicator_on => (false, "indicator off: silent capture refused"),
            Some(_) => (true, "granted, indicator on"),
        };
        if self.log.len() >= 100_000 {
            self.log.remove(0);
        }
        self.log.push(SensorDecision {
            at_ms: now_ms,
            session: session.chars().take(64).collect(),
            sensor,
            allowed,
            reason: reason.into(),
        });
        allowed
    }
}

/// Linux indicator probe: true when any process holds a video device open (/proc/*/fd ->
/// /dev/video*). Used as `indicator_on` for the camera on Linux; other OSes and the physical
/// LED are PC-pass checks.
#[cfg(target_os = "linux")]
pub fn linux_camera_in_use() -> bool {
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return false;
    };
    for p in procs.flatten().take(100_000) {
        let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten().take(10_000) {
            if std::fs::read_link(fd.path())
                .map(|l| l.to_string_lossy().starts_with("/dev/video"))
                .unwrap_or(false)
            {
                return true;
            }
        }
    }
    false
}
