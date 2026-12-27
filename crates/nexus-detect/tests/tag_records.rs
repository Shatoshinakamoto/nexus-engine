// =============================================================================
// File: crates/nexus-detect/tests/tag_records.rs
// Purpose: End-to-end tests for the Tag Record writer (`UNX-DET-07`): sniff a
//          real safetensors and GGUF file, build records, check them against
//          the schema's field lists, round-trip them through the cache, and
//          exercise the local status overlay. Sample records are written to
//          `CARGO_TARGET_TMPDIR/tag-record-samples/` so that an external JSON
//          Schema validator can check them as well.
// Inputs:  Synthetic files built here; the pinned schema in `registry/schemas/`.
// Outputs: Test results and sample records under the target folder.
// Security controls exercised: no local details in records (UNX-SR-11),
//          tampered cache files treated as misses (CWE-20), links refused for
//          cache and overlay files (CWE-59), verified probes expiring with the
//          backend version (UNX-SR-09).
// Dependencies: nexus-detect, serde_json (dev, already pinned).
// =============================================================================

use std::collections::BTreeSet;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_detect::acquire::Limits;
use nexus_detect::gguf::read_gguf_header;
use nexus_detect::record::{
    build_record, content_digest, facts_from_gguf, facts_from_safetensors, Integrity, LocalOverlay,
    LocalState, Provenance, RecordCache, RecordInput, SubjectKind, Vocabulary,
};
use nexus_detect::registry::FormatRegistry;
use nexus_detect::rules::{apply, PackOrigin, RulePack};
use nexus_detect::safetensors::read_safetensors_header;
use nexus_detect::sniff::sniff_reader;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(name: &str) -> Scratch {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nexus_detect_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    Scratch(p)
}

fn samples_dir() -> PathBuf {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("tag-record-samples");
    fs::create_dir_all(&p).unwrap();
    p
}

const SCHEMA: &str = include_str!("../../../registry/schemas/unx-tag-record.schema.json");

const PACK: &str = r#"{"pack_id":"e2e","version":"0.1.0","rules":[
  {"id":"text.llama.declared","family":"text","explain":"general.architecture is llama",
   "when":{"metadata_equals":[{"key":"general.architecture","equals":"llama"}]},
   "emit":[{"layer":"arch","value":"llama"},{"layer":"role","value":"llm"},
           {"layer":"task","value":"text-generation"},
           {"layer":"modality-in","value":"text"},{"layer":"modality-out","value":"text"}],
   "confidence":0.7},
  {"id":"image.lora.kohya","family":"image","explain":"kohya LoRA down and up pairs",
   "when":{"key_matches":["^lora_unet_.*\\.lora_down\\.weight$"],
           "count":[{"pattern":"\\.lora_up\\.weight$","op":">=","value":1}]},
   "emit":[{"layer":"role","value":"lora"}],"confidence":0.8}]}"#;

fn safetensors_lora() -> Vec<u8> {
    let header = r#"{"__metadata__":{"ss_output_name":"cat","ss_dataset_dirs":"{\"/home/alice/cats\":1}","modelspec.title":"Cat LoRA","modelspec.license":"MIT"},
"lora_unet_down_blocks_0.lora_down.weight":{"dtype":"F16","shape":[4,8],"data_offsets":[0,64]},
"lora_unet_down_blocks_0.lora_up.weight":{"dtype":"F16","shape":[8,4],"data_offsets":[64,128]}}"#;
    let mut h = header.as_bytes().to_vec();
    while !h.len().is_multiple_of(8) {
        h.push(b' ');
    }
    let mut f = (h.len() as u64).to_le_bytes().to_vec();
    f.extend_from_slice(&h);
    f.extend(std::iter::repeat_n(0u8, 128));
    f
}

fn gguf_llama() -> Vec<u8> {
    fn s(out: &mut Vec<u8>, v: &str) {
        out.extend_from_slice(&(v.len() as u64).to_le_bytes());
        out.extend_from_slice(v.as_bytes());
    }
    let mut f = b"GGUF".to_vec();
    f.extend_from_slice(&3u32.to_le_bytes());
    f.extend_from_slice(&0u64.to_le_bytes()); // tensors
    f.extend_from_slice(&9u64.to_le_bytes()); // kv
    s(&mut f, "general.architecture");
    f.extend_from_slice(&8u32.to_le_bytes());
    s(&mut f, "llama");
    s(&mut f, "general.name");
    f.extend_from_slice(&8u32.to_le_bytes());
    s(&mut f, "Tiny Llama\u{200B}");
    s(&mut f, "general.license");
    f.extend_from_slice(&8u32.to_le_bytes());
    s(&mut f, "apache-2.0");
    s(&mut f, "general.file_type");
    f.extend_from_slice(&4u32.to_le_bytes());
    f.extend_from_slice(&15u32.to_le_bytes());
    s(&mut f, "llama.context_length");
    f.extend_from_slice(&4u32.to_le_bytes());
    f.extend_from_slice(&4096u32.to_le_bytes());
    s(&mut f, "general.size_label");
    f.extend_from_slice(&8u32.to_le_bytes());
    s(&mut f, "8B");
    s(&mut f, "general.languages");
    f.extend_from_slice(&9u32.to_le_bytes()); // array
    f.extend_from_slice(&8u32.to_le_bytes()); // of strings
    f.extend_from_slice(&1u64.to_le_bytes()); // one item
    s(&mut f, "en");
    s(&mut f, "general.base_model.count");
    f.extend_from_slice(&4u32.to_le_bytes());
    f.extend_from_slice(&1u32.to_le_bytes());
    s(&mut f, "general.base_model.0.name");
    f.extend_from_slice(&8u32.to_le_bytes());
    s(&mut f, "Tiny Base");
    f.resize(f.len().div_ceil(32) * 32, 0);
    f
}

fn when() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_795_000_000)
}

#[test]
fn records_from_real_headers_match_the_schema_and_round_trip_the_cache() {
    let limits = Limits::default();
    let reg = FormatRegistry::builtin();
    let vocab = Vocabulary::builtin();
    let pack = RulePack::from_json(PACK, PackOrigin::Builtin).unwrap();
    let schema: serde_json::Value = serde_json::from_str(SCHEMA).unwrap();
    let required: BTreeSet<String> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let allowed: BTreeSet<String> = schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let dir = scratch("cache");
    let cache = RecordCache::open(&dir.0).unwrap();

    for (name, bytes, ext) in [
        ("lora", safetensors_lora(), "safetensors"),
        ("llama", gguf_llama(), "gguf"),
    ] {
        let mut cur = Cursor::new(&bytes);
        let report = sniff_reader(
            &mut cur,
            bytes.len() as u64,
            std::path::Path::new(&format!("{name}.{ext}")),
            reg,
            &limits,
        )
        .unwrap();
        let fmt = report.format.clone();
        let (st, gg);
        let facts = if ext == "safetensors" {
            st = Some(
                read_safetensors_header(&mut Cursor::new(&bytes), bytes.len() as u64, &limits)
                    .unwrap(),
            );
            gg = None;
            facts_from_safetensors(st.as_ref().unwrap(), fmt.as_deref())
        } else {
            gg = Some(
                read_gguf_header(&mut Cursor::new(&bytes), bytes.len() as u64, &limits).unwrap(),
            );
            st = None;
            facts_from_gguf(gg.as_ref().unwrap(), &[], fmt.as_deref())
        };
        let outcome = apply(&pack, &facts);
        let id = content_digest(&mut Cursor::new(&bytes)).unwrap();
        let input = RecordInput {
            kind: SubjectKind::Component,
            subject_id: &id,
            display_name: None,
            sniff: &report,
            gguf: gg.as_ref(),
            gguf_tensors: &[],
            safetensors: st.as_ref(),
            rules: Some(&outcome),
            integrity: Integrity::NotCovered,
            provenance: Provenance::Imported,
            total_bytes: Some(bytes.len() as u64),
            location: None,
            generated_at: when(),
        };
        let (record, _dropped) = build_record(&input, vocab).unwrap();
        let json = serde_json::to_value(&record).unwrap();
        let keys: BTreeSet<String> = json.as_object().unwrap().keys().cloned().collect();
        assert!(required.is_subset(&keys), "{name}: required keys present");
        assert!(keys.is_subset(&allowed), "{name}: no extra keys");
        let text = json.to_string();
        // SECURITY: the kohya dataset folder must never reach a record (UNX-SR-11).
        assert!(
            !text.contains("alice") && !text.contains("/home"),
            "{name}: {text}"
        );
        assert!(!text.contains('\u{200B}'), "{name}: zero-width removed");
        fs::write(
            samples_dir().join(format!("{name}.json")),
            serde_json::to_vec_pretty(&record).unwrap(),
        )
        .unwrap();

        if name == "lora" {
            assert_eq!(record.roles[0].role, "lora");
            assert_eq!(record.subject.display_name, "Cat LoRA");
            assert_eq!(record.governance.license, "mit");
        } else {
            assert_eq!(record.architecture.arch, "arch:llama");
            assert_eq!(record.architecture.context, Some(4096));
            let d = record.declared.as_ref().expect("declared block");
            assert_eq!(d.languages, vec!["en"]);
            assert_eq!(d.base_models, vec!["Tiny Base"]);
            assert_eq!(d.size_label.as_deref(), Some("8B"));
            assert_eq!(record.format.encoding, "q4_k_m");
            assert_eq!(record.subject.display_name, "Tiny Llama");
            assert_eq!(record.tasks[0].id, "text-generation");
            // SECURITY: a rule that read only metadata cannot claim `derived` (UNX-SR-09).
            assert_eq!(record.tasks[0].trust, nexus_detect::record::Trust::Declared);
            assert_eq!(record.roles[0].trust, nexus_detect::record::Trust::Declared);
        }

        // Cache round trip by content digest and rule-pack digest.
        assert!(cache.get(&id, &pack.sha256, vocab).is_none());
        cache.put(&record, vocab).unwrap();
        assert_eq!(cache.get(&id, &pack.sha256, vocab).as_ref(), Some(&record));
        // Another rule pack is a different cache entry.
        assert!(cache.get(&id, &"0".repeat(64), vocab).is_none());
    }

    // A tampered cache file is a miss, not an error and not a trusted record.
    let entry = fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "json"))
        .unwrap();
    let name = entry.file_name().unwrap().to_str().unwrap().to_string();
    let (subject, pack_sha) = name.trim_end_matches(".json").split_once('-').unwrap();
    let subject = format!("sha256:{subject}");
    let text = fs::read_to_string(&entry).unwrap();
    fs::write(&entry, text.replace("\"S0\"", "\"S9\"")).unwrap();
    assert!(cache.get(&subject, pack_sha, vocab).is_none());
    fs::write(
        &entry,
        text.replace(
            "\"tag_record_version\"",
            "\"evil\": 1, \"tag_record_version\"",
        ),
    )
    .unwrap();
    assert!(cache.get(&subject, pack_sha, vocab).is_none());
    // A key that is not hex never becomes a file name.
    assert!(cache.get("sha256:../../x", pack_sha, vocab).is_none());
}

#[cfg(unix)]
#[test]
fn cache_and_overlay_refuse_links() {
    let dir = scratch("links");
    let vocab = Vocabulary::builtin();
    let outside = dir.0.join("outside.json");
    fs::write(&outside, "{}").unwrap();
    let id = format!("sha256:{}", "a".repeat(64));
    let pack = "b".repeat(64);
    std::os::unix::fs::symlink(
        &outside,
        dir.0.join(format!("{}-{pack}.json", "a".repeat(64))),
    )
    .unwrap();
    let cache = RecordCache::open(&dir.0).unwrap();
    assert!(cache.get(&id, &pack, vocab).is_none());
    let link = dir.0.join("overlay.json");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    assert!(LocalOverlay::load(&link).is_err());
}

#[test]
fn overlay_keeps_status_apart_and_expires_verified_probes() {
    let dir = scratch("overlay");
    let path = dir.0.join("overlay.json");
    let id = format!("sha256:{}", "c".repeat(64));
    let mut o = LocalOverlay::load(&path).unwrap();
    o.set_state(&id, LocalState::Available).unwrap();
    o.record_verification(&id, "text-generation", "llama.cpp", "b5000", when())
        .unwrap();
    o.set_user_label(&id, "task", "chat helper", when())
        .unwrap();
    assert!(o
        .set_user_label(&id, "task", "/home/alice/x", when())
        .is_err());
    assert!(o.set_state("not-a-digest", LocalState::Blocked).is_err());
    o.save(&path).unwrap();

    let mut o = LocalOverlay::load(&path).unwrap();
    assert_eq!(
        o.verified_tasks(&id, "llama.cpp", "b5000"),
        vec!["text-generation"]
    );
    // SECURITY: a probe from another backend version does not count (UNX-SR-09).
    assert!(o.verified_tasks(&id, "llama.cpp", "b5100").is_empty());
    assert_eq!(o.expire_backend("llama.cpp", "b5100"), 1);
    assert!(o.verified_tasks(&id, "llama.cpp", "b5000").is_empty());
    assert_eq!(o.entries[&id].state, Some(LocalState::Available));

    // A malformed overlay is refused rather than half-read.
    fs::write(&path, r#"{"overlay_version":1,"entries":{"../x":{}}}"#).unwrap();
    assert!(LocalOverlay::load(&path).is_err());
    fs::write(&path, r#"{"overlay_version":1,"entries":{},"extra":true}"#).unwrap();
    assert!(LocalOverlay::load(&path).is_err());
}
