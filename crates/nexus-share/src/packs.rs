// =============================================================================
// File: crates/nexus-share/src/packs.rs
// Purpose: the `embodied-pack` and `nxdb-pack` package kinds (plan row CSH-24): a share package that carries one
//          signed embodied pack (screen atlas, motor skills, v2 recipes / sounds / vocal) is checked with the
//          existing verifiers before it can be packed or installed: nexus-embodb's `pack` + `pack_v2` for
//          `embodied-pack`, and the NXDB body's `body_pack::verify` (nexus-database) for `nxdb-pack`. Both read the
//          same `nexus-embodb-pack-v1` / `-v2` file format, byte for byte.
// Inputs / trust boundaries: one pack file inside a package content folder (UNTRUSTED until verified).
// Outputs: a compat block for the manifest: pack format, the pack's own signing key, apps, segments, signature
//          kind, Merkle root and v2 item counts.
// Security controls:
//   - CWE-345 / CWE-347 / NIST SI-7: signatures (Ed25519, or Ed25519 AND ML-DSA-65 for envelope v2), the Merkle
//     root and the SHA-256 of every segment present are checked by the existing verifiers, and v2 items in full
//     (values guard, signed consents), before the package is accepted. `NEXUS_REQUIRE_PQ` applies (fail closed).
//   - Trust stays with the importer (NIST AC-3): here the pack is checked against its OWN key (integrity only);
//     the key is shown in the compat block, and importing into an embodied database or an NXDB body still needs
//     the person to trust that key there (nexus-embodb / nxdb trust lists). A share manifest signature never makes
//     an untrusted pack key trusted.
//   - CWE-400 / CWE-59: the verifiers' own caps (64 MiB pack, regular files only, 1 MiB head).
// Dependencies: nexus-embodb (pack, pack_v2), nxdb (body_pack), serde_json.
// =============================================================================

//! Checks for the `embodied-pack` and `nxdb-pack` kinds.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The manifest `compat` block of a pack kind (what [`check_embodied`] / [`check_nxdb`] return).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackCompat {
    pub pack_format: String,
    pub pack_key: String,
    pub pack_post_quantum: bool,
    pub apps: Vec<String>,
    pub segments: Vec<String>,
    pub merkle_root: String,
    pub recipes: u64,
    pub sounds: u64,
    pub vocal: u64,
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl PackCompat {
    /// Shape check of a compat block read from a manifest (the pack itself was verified when it was packed and is
    /// verified again on install).
    ///
    /// # Errors
    /// `bad_compat`.
    pub fn check(&self) -> Result<(), String> {
        const SEGS: &[&str] = &["atlas", "recipes", "skills", "sounds", "vocal"];
        // SECURITY: allow-listed shape so a hostile manifest cannot smuggle text into readers (CWE-20, CWE-117).
        let ok = matches!(
            self.pack_format.as_str(),
            "nexus-embodb-pack-v1" | "nexus-embodb-pack-v2"
        ) && hex64(&self.pack_key)
            && hex64(&self.merkle_root)
            && !self.apps.is_empty()
            && self.apps.len() <= 64
            && self.apps.iter().all(|a| {
                !a.is_empty() && a.chars().count() <= 128 && !a.chars().any(char::is_control)
            })
            && !self.segments.is_empty()
            && self.segments.len() <= SEGS.len()
            && self.segments.iter().all(|s| SEGS.contains(&s.as_str()))
            && self.recipes.max(self.sounds).max(self.vocal) <= 1_000_000;
        if ok {
            Ok(())
        } else {
            Err("bad_compat".into())
        }
    }
}

/// The search tag of a word of the skill menu: `can-create-file` for `create_file` (CSH-36).
pub fn can_tag(word: &str) -> String {
    format!("can-{}", word.replace('_', "-"))
}

/// True for a tag that says what the skills of a pack do, right or wrong. Another tag that begins with `can-` is the
/// publisher's own word.
pub fn is_can_tag(tag: &str) -> bool {
    nexus_embodb::skills::SKILL_INTENTS
        .iter()
        .any(|w| can_tag(w) == tag)
}

/// The tags for what the skills of a pack do. Call it only for a file that [`check_embodied`] or [`check_nxdb`]
/// accepted: both formats are the same file, and only then the segment is covered by the pack's signature.
///
/// # Errors
/// `pack_bad_pack` and the other codes of the reader.
pub fn can_tags(path: &Path) -> Result<Vec<String>, String> {
    let p = nexus_embodb::pack::read_file(path).map_err(|e| format!("pack_{}", e.0))?;
    let Some(skills) = p.segments.get("skills") else {
        return Ok(Vec::new());
    };
    #[derive(Deserialize)]
    struct Head {
        apps: Vec<String>,
    }
    let head: Head = serde_json::from_str(&p.head).map_err(|_| "pack_bad_pack")?;
    let words = nexus_embodb::skills::segment_intents(skills, &head.apps);
    Ok(words.into_iter().map(can_tag).collect())
}

/// File extensions a pack file may have inside a package.
pub const PACK_EXT: &[&str] = &["nxemb", "json"];

/// Checks an embodied pack with nexus-embodb's verifier and returns the compat block.
///
/// # Errors
/// `bad_pack`, `too_large`, `pq_required`, `io` (codes of the verifier, prefixed `pack_`).
pub fn check_embodied(path: &Path) -> Result<Value, String> {
    use nexus_embodb::pack;
    let e = |x: nexus_embodb::store::EmbError| format!("pack_{}", x.0);
    let p = pack::read_file(path).map_err(e)?;
    let own = p.public_key.to_ascii_lowercase();
    // SECURITY: integrity against the pack's own key; trust is decided by the importer (see header).
    let h = pack::verify_head_with(
        &p,
        &[],
        Some(own.as_str()),
        nexus_pq_sign::hybrid::Policy::from_env(),
    )
    .map_err(e)?;
    // SECURITY: every segment present must match the signed head before any is used (no partial trust).
    for (name, text) in &p.segments {
        pack::verify_segment(&h, name, text).map_err(e)?;
    }
    let v2 = nexus_embodb::pack_v2::check_segments(&p).map_err(e)?;
    Ok(json!({
        "pack_format": h.format,
        "pack_key": own,
        "pack_post_quantum": p.pq_signature.is_some(),
        "apps": h.apps,
        "segments": p.segments.keys().collect::<Vec<_>>(),
        "merkle_root": h.merkle_root,
        "recipes": v2.recipes,
        "sounds": v2.sounds,
        "vocal": v2.vocal,
    }))
}

/// Checks an NXDB body pack with nxdb's `body_pack::verify` and returns the compat block.
///
/// # Errors
/// The verifier's codes, prefixed `pack_`.
pub fn check_nxdb(path: &Path) -> Result<Value, String> {
    use nxdb::body_pack;
    let e = |x: String| format!("pack_{x}");
    let p = body_pack::read_file(path).map_err(e)?;
    let own = p.public_key.to_ascii_lowercase();
    // SECURITY: full verify (signatures, head, every segment, v2 items) against the pack's own key.
    let (h, v2) =
        body_pack::verify(&p, &[], Some(own.as_str()), body_pack::Policy::from_env()).map_err(e)?;
    Ok(json!({
        "pack_format": h.format,
        "pack_key": own,
        "pack_post_quantum": p.pq_signature.is_some(),
        "apps": h.apps,
        "segments": p.segments.keys().collect::<Vec<_>>(),
        "merkle_root": h.merkle_root,
        "recipes": v2.recipes,
        "sounds": v2.sounds,
        "vocal": v2.vocal,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(name: &str, text: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nexus-share-packs-{}-{name}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }

    const EMB_V2: &str = include_str!("../../nexus-embodb/testdata/pack-v2-vector.json");
    const NXDB: &str =
        include_str!("../../../../nexus-database/crates/nxdb/tests/data/nxdb-pack-vectors.json");

    #[test]
    fn real_vectors_verify_with_both_verifiers() {
        let p = write("emb.nxemb", EMB_V2);
        let c = check_embodied(&p).unwrap();
        assert_eq!(c["pack_format"], "nexus-embodb-pack-v2");
        let pc: PackCompat = serde_json::from_value(c.clone()).unwrap();
        pc.check().unwrap();
        let mut bad = pc.clone();
        bad.segments.push("payload".into());
        assert_eq!(bad.check().unwrap_err(), "bad_compat");
        assert_eq!(c["pack_key"].as_str().unwrap().len(), 64);
        // The same file format: the NXDB verifier accepts it too.
        assert_eq!(check_nxdb(&p).unwrap()["merkle_root"], c["merkle_root"]);
        let v: Value = serde_json::from_str(NXDB).unwrap();
        for which in ["ed25519", "hybrid"] {
            let p = write("nx.json", &v[which].to_string());
            let c = check_nxdb(&p).unwrap();
            assert_eq!(c["pack_key"], v["publisher"], "{which}");
            assert_eq!(c["pack_post_quantum"], which == "hybrid");
            assert!(check_embodied(&p).is_ok(), "{which}");
        }
    }

    /// CSH-36: the shared vector of the skill word (written by nexus-database) gives its tag; a skill whose word was
    /// changed, or which is for an app the head does not name, gives none.
    #[test]
    fn the_words_of_a_pack_come_from_its_checked_skills() {
        let v: Value = serde_json::from_str(include_str!(
            "../../../../nexus-database/crates/nxdb/tests/data/enw29-intent-pack-vectors.json"
        ))
        .unwrap();
        let p = write("tagged.nxemb", &v["pack"].to_string());
        check_embodied(&p).unwrap();
        assert_eq!(can_tags(&p).unwrap(), ["can-create-file"]);
        assert!(can_tags(&write("none.nxemb", EMB_V2)).unwrap().is_empty());
        let seg = v["pack"]["segments"]["skills"].as_str().unwrap();
        let words =
            |seg: &str, app: &str| nexus_embodb::skills::segment_intents(seg, &[app.to_string()]);
        assert_eq!(words(seg, "ed"), ["create_file"]);
        assert!(words(seg, "other").is_empty());
        assert!(words(&seg.replace("create_file", "print"), "ed").is_empty());
        assert!(words("[]", "ed").is_empty() && words("", "ed").is_empty());
        // Every word makes a tag that a manifest accepts.
        for w in nexus_embodb::skills::SKILL_INTENTS {
            let t = can_tag(w);
            assert!(is_can_tag(&t) && crate::manifest::slug_ok(&t, 32), "{t}");
        }
        assert!(!is_can_tag("can-opener") && !is_can_tag("print"));
    }

    #[test]
    fn tampered_pack_refused() {
        // Change one character inside a segment: the segment digest no longer matches the signed head.
        let mut v: Value = serde_json::from_str(EMB_V2).unwrap();
        let segs = v["segments"].as_object_mut().unwrap();
        let (k, t) = segs
            .iter()
            .map(|(k, t)| (k.clone(), t.as_str().unwrap().to_string()))
            .next()
            .unwrap();
        segs.insert(k, Value::String(t.replacen('"', "\"x", 1)));
        let p = write("bad.nxemb", &v.to_string());
        assert!(check_embodied(&p).unwrap_err().starts_with("pack_"));
        assert!(check_nxdb(&p).unwrap_err().starts_with("pack_"));
        // A signature over another head.
        let mut v: Value = serde_json::from_str(EMB_V2).unwrap();
        let h = v["head"]
            .as_str()
            .unwrap()
            .replacen("\"apps\":[", "\"apps\":[\"x\",", 1);
        v["head"] = Value::String(h);
        let p = write("bad2.nxemb", &v.to_string());
        assert_eq!(check_embodied(&p).unwrap_err(), "pack_bad_pack");
        assert!(check_nxdb(&p).is_err());
    }
}
