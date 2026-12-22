// =============================================================================
// File: crates/nexus-bench/src/evidence.rs
// Security summary: CWE-345, CWE-347, CWE-20, CWE-400, CWE-436, CWE-367; NIST SI-7, SI-10, AU-10 (details below).
// Purpose: evidence lines (plan row NBS-48, first half; nexus-database row NXDB-73). A store that keeps its own
//          records about models (the NXDB lineage of a merged or grown model, a catalog, a notebook) wants to say
//          "this model scored X on benchmark Y, and here is the signed record". It must not copy the signature
//          check. `nexus-bench evidence` verifies each signed result with the one verifier of this crate and prints
//          one short JSON line per record (`nexus-bench-evidence-v1`): which record (its SHA-256 and id), who
//          signed it, which model, which benchmark, the value, how many items, on what hardware and when. With a
//          model file it also prints that file's plain SHA-256, after checking that the file is the model the
//          record names, so a store that knows its files by SHA-256 can bind the entry to a file.
// Inputs / trust boundaries: result bytes are UNTRUSTED until `HostResult::verify` passes. The model file is the
//          caller's own file; it is hashed here, never trusted by name. A line is DERIVED and UNSIGNED: whoever
//          stores it must have made it with their own `nexus-bench`, or must keep the signed record and check
//          again. A line read back is untrusted text and goes through `EvidenceLine::parse`.
// Outputs: `EvidenceLine` (serde) and its one-line text of at most `MAX_LINE` bytes.
// Security controls:
//   - CWE-347 / CWE-345, NIST SI-7: a line exists only for bytes that verified; the public constructor takes the
//     bytes, not an already parsed record, so no caller can pair a record with another file's hash.
//   - CWE-345: the model's SHA-256 is printed only when the file's content id equals the record's `model_cid`;
//     another file is refused (`model_mismatch`), never printed as if it were the model.
//   - CWE-20 / NIST SI-10: the writer runs the reader's checks before it returns; the reader refuses another
//     format value, an unknown kind, values that are not whole numbers, hashes that are not 64 lower-case hex
//     digits and a record id that does not carry the stated SHA-256.
//   - CWE-400: a line is at most 4 KiB; every text field has a fixed length limit.
//   - CWE-436: one known field given twice is refused, so two readers can't take two different values.
//   - CWE-367: `ModelFile::read` hashes the bytes it reads in ONE pass for both ids.
//   - CWE-400: `EvidenceLine::bind` lets a caller verify every (small) record before it reads a large model.
//   - NIST AU-10: the line names the signed record by hash, so anyone holding the record can check the claim.
// Dependencies: serde / serde_json (line), sha2 + hex (FIPS 180-4 SHA-256), nexus-share (content ids, canonical
//          JSON), nexus-pq-sign (signature policy). No new dependency.
// =============================================================================

//! `nexus-bench-evidence-v1`: one line per verified result, for records kept outside this crate.

use std::io::Read;

use nexus_pq_sign::hybrid::Policy;
use nexus_share::canonical::canonical;
use nexus_share::cid::{Cid, CODEC_RAW};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::decentral::unix_secs;
use crate::host::HostResult;
use crate::record::{cid_ok, hex_ok, text_ok, ResultRecord, MAX_MICRO};
use crate::registry::{id_ok, MetricKind, Registry};

/// Format id of a line.
pub const EVIDENCE_FORMAT: &str = "nexus-bench-evidence-v1";
/// Longest line in bytes, without the line break (CWE-400).
pub const MAX_LINE: usize = 4096;
/// `kind` of a line made from a signed result record measured by its signer.
pub const KIND_RESULT: &str = "result";
/// Domain tag inside the hashed settings text, so the hash can't equal the hash of another object.
const SETTINGS_FORMAT: &str = "nexus-bench-settings-v1";
/// 9999-12-31T23:59:59Z in milliseconds: the last time a record can state.
const MAX_TIME_MS: i64 = 253_402_300_799_000;
/// Most items a result can state (the limit of `ResultRecord::check`).
const MAX_ITEMS_PER_RESULT: u32 = 10_000_000;

/// One evidence line. Field order is the printed order.
///
/// Readers ignore fields they do not know, so a later version of this crate may add a field. A field is never
/// removed or given another meaning without a new format name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceLine {
    /// Always [`EVIDENCE_FORMAT`].
    pub format: String,
    /// [`KIND_RESULT`]. Other kinds may follow under the same format; a reader refuses a kind it does not know.
    pub kind: String,
    /// SHA-256 of the signed record file, 64 lower-case hex digits.
    pub record_sha256: String,
    /// The record's id as the rest of nexus-bench names it (raw content id of the same bytes).
    pub record_id: String,
    /// Ed25519 public key that signed the record, 64 lower-case hex digits.
    pub signer: String,
    /// Content id of the benchmarked model file (the value `nexus-share cid` prints).
    pub model_cid: String,
    /// Registry id of the benchmark.
    pub benchmark: String,
    /// Raw value in whole millionths of the benchmark's unit (`510000` = 0.51). Never a fraction.
    pub value_micro: i64,
    /// `higher` when a larger value is better, `lower` for error metrics.
    pub direction: String,
    /// Number of items the value was measured on.
    pub items: u32,
    /// Hardware class as the signer stated it. It is the signer's own text, not something this crate measured.
    pub hardware_class: String,
    /// Time the record states, in milliseconds since 1970-01-01T00:00:00Z (always whole seconds).
    pub time_ms: i64,
    /// Version of the benchmark the value belongs to.
    pub benchmark_version: String,
    /// SHA-256 over the run settings (benchmark, version, item data hash and run configuration). Two lines with
    /// the same value here were measured the same way on the same items; only such values are fair to compare.
    pub settings_sha256: String,
    /// Plain SHA-256 of the model file, present only when the caller gave the file and it is the record's model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_sha256: Option<String>,
}

/// A model file read once: both of its ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelFile {
    /// Content id (the value `nexus-share cid` prints and a result's `model_cid` holds).
    pub cid: String,
    /// Plain SHA-256 of the same bytes, 64 lower-case hex digits.
    pub sha256: String,
    /// Number of bytes read.
    pub bytes: u64,
}

/// Feeds every byte that passes through to a SHA-256 state.
struct Tee<'a, R> {
    inner: R,
    hasher: &'a mut Sha256,
}

impl<R: Read> Read for Tee<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

impl ModelFile {
    /// Reads `r` to its end once and returns the content id and the plain SHA-256 of what was read.
    ///
    /// # Errors
    /// `read_failed` (as text) when the reader fails.
    ///
    /// Security: both ids come from the SAME pass over the bytes, so a file that changes between two reads cannot
    /// get the content id of one version and the SHA-256 of another (CWE-367). Reading is streamed: a large model
    /// costs time, not memory (CWE-400). The caller opens the file (and refuses links there, CWE-59).
    pub fn read<R: Read>(r: R) -> Result<ModelFile, String> {
        let mut hasher = Sha256::new();
        let built = nexus_share::unixfs::add_file(
            Tee {
                inner: r,
                hasher: &mut hasher,
            },
            &mut nexus_share::unixfs::NullSink,
        )?;
        Ok(ModelFile {
            cid: built.cid.to_string(),
            sha256: hex::encode(hasher.finalize()),
            bytes: built.filesize,
        })
    }
}

/// The hash that says "measured the same way on the same items": SHA-256 over the canonical JSON of the benchmark
/// id, its version, the item data hash and the run configuration.
///
/// It uses the same equality as the confirmation rule in `host.rs` (same `data_sha256`, same `config`), so two
/// results a peer could confirm against each other have the same value here.
///
/// # Errors
/// `encode_failed` when the settings can't be written in canonical form (not possible for a checked record).
pub fn settings_sha256(r: &ResultRecord) -> Result<String, &'static str> {
    let v = serde_json::json!({
        "format": SETTINGS_FORMAT,
        "benchmark": r.benchmark,
        "benchmark_version": r.benchmark_version,
        "data_sha256": r.data_sha256,
        "config": serde_json::to_value(&r.config).map_err(|_| "encode_failed")?,
    });
    let text = canonical(&v).map_err(|_| "encode_failed")?;
    Ok(hex::encode(Sha256::digest(&text)))
}

impl EvidenceLine {
    /// Verifies the signed result in `bytes` and builds its line.
    ///
    /// Parameters: `reg` = the benchmark registry (gives the direction and the current version); `bytes` = the
    /// whole record file; `policy` = the signature policy (`Policy::default()` or one that requires the
    /// post-quantum half); `model` = the caller's model file, already read with [`ModelFile::read`], or `None`.
    ///
    /// # Errors
    /// The codes of `verify_result` (shape, canonical form, signature); `unknown_benchmark`; `other_version` (the
    /// record is for another version of the benchmark than this registry scores, so its value can't be compared);
    /// `bad_time`; `model_mismatch` (the file given is not the model the record names).
    ///
    /// Security: the record is verified HERE, from the bytes whose hash goes into the line (CWE-347, CWE-345).
    /// With `model`, the SHA-256 is printed only for the file whose content id the signed record names (CWE-345).
    /// The finished line passes the reader's checks before it is returned (NIST SI-10).
    pub fn from_signed(
        reg: &Registry,
        bytes: &[u8],
        policy: Policy,
        model: Option<&ModelFile>,
    ) -> Result<EvidenceLine, String> {
        let h = HostResult::verify(bytes, policy)?;
        let x = &h.result.record;
        let b = reg.get(&x.benchmark).ok_or("unknown_benchmark")?;
        // SECURITY: a value of another benchmark version is not comparable with today's values; refusing it here
        // keeps a reader from setting the two side by side (CWE-345). Same rule as `host check` and the exports.
        if b.version != x.benchmark_version {
            return Err("other_version".into());
        }
        // A well-formed time that is no real date (30 February) has no number of seconds.
        let secs = unix_secs(&x.created_at)
            .filter(|s| *s >= 0)
            .ok_or("bad_time")?;
        let line = EvidenceLine {
            format: EVIDENCE_FORMAT.into(),
            kind: KIND_RESULT.into(),
            record_sha256: hex::encode(Sha256::digest(bytes)),
            record_id: h.cid.clone(),
            signer: h.result.producer_key.clone(),
            model_cid: x.model_cid.clone(),
            benchmark: x.benchmark.clone(),
            value_micro: x.value_micro,
            direction: if b.metric == MetricKind::Error {
                "lower"
            } else {
                "higher"
            }
            .into(),
            items: x.n_items,
            hardware_class: x.hardware.clone(),
            time_ms: secs.checked_mul(1000).ok_or("bad_time")?,
            benchmark_version: x.benchmark_version.clone(),
            settings_sha256: settings_sha256(x)?,
            model_sha256: None,
        };
        line.check()?;
        match model {
            Some(m) => Ok(line.bind(m)?),
            None => Ok(line),
        }
    }

    /// Binds the line to the model file `model`: returns the line with `model_sha256` set to the file's plain
    /// SHA-256.
    ///
    /// A caller with many records and one large model verifies the records first (cheap) and reads the model
    /// only when all of them passed; `from_signed` with a model is the same as `from_signed` without one followed
    /// by this.
    ///
    /// # Errors
    /// `model_mismatch` when the file's content id is not the line's `model_cid`, or when the line already
    /// carries another SHA-256; the codes of [`Self::check`].
    ///
    /// Security: fail closed. The caller asked to bind the entry to this file; a different file is an error,
    /// never a line without the binding and never a line with the wrong file's hash (CWE-345, CWE-636). The hash
    /// can only come from a [`ModelFile`], which is made by reading the bytes.
    pub fn bind(mut self, model: &ModelFile) -> Result<EvidenceLine, &'static str> {
        if model.cid != self.model_cid {
            return Err("model_mismatch");
        }
        // One file has one SHA-256: a line that already states another one contradicts itself.
        if self
            .model_sha256
            .as_deref()
            .is_some_and(|h| h != model.sha256)
        {
            return Err("model_mismatch");
        }
        self.model_sha256 = Some(model.sha256.clone());
        self.check()?;
        Ok(self)
    }

    /// Checks every field of a line.
    ///
    /// # Errors
    /// `bad_evidence_format`, `unknown_evidence_kind`, `bad_evidence_entry`.
    ///
    /// Security: allow-lists and ranges only (CWE-20). The record id must be the raw content id of the stated
    /// SHA-256, so the two names of the record can't point at different files (CWE-345).
    pub fn check(&self) -> Result<(), &'static str> {
        if self.format != EVIDENCE_FORMAT {
            return Err("bad_evidence_format");
        }
        if self.kind != KIND_RESULT {
            return Err("unknown_evidence_kind");
        }
        let id_matches = Cid::parse(&self.record_id)
            .is_ok_and(|c| c.codec == CODEC_RAW && c.digest_hex() == self.record_sha256);
        let ok = hex_ok(&self.record_sha256, 64)
            && id_matches
            && hex_ok(&self.signer, 64)
            && cid_ok(&self.model_cid)
            && id_ok(&self.benchmark, 64)
            && (-MAX_MICRO..=MAX_MICRO).contains(&self.value_micro)
            && matches!(self.direction.as_str(), "higher" | "lower")
            && (1..=MAX_ITEMS_PER_RESULT).contains(&self.items)
            && id_ok(&self.hardware_class, 48)
            && (0..=MAX_TIME_MS).contains(&self.time_ms)
            && text_ok(&self.benchmark_version, 1, 32)
            && hex_ok(&self.settings_sha256, 64)
            && self.model_sha256.as_deref().is_none_or(|h| hex_ok(h, 64));
        if ok {
            Ok(())
        } else {
            Err("bad_evidence_entry")
        }
    }

    /// The reference reader: parses and checks one line (without its line break).
    ///
    /// # Errors
    /// `evidence_line_too_long`, `bad_evidence_line` (not a JSON object, a field missing or of the wrong type, a
    /// fraction where a whole number belongs, a known field given twice), then the codes of [`Self::check`].
    ///
    /// Security: the length is checked before any parsing (CWE-400). The format value is looked at first, so a
    /// line of another format is refused as such and never half-read (NIST SI-10). Unknown fields are ignored on
    /// purpose (see the struct), but a known field given twice is refused (CWE-436).
    pub fn parse(line: &[u8]) -> Result<EvidenceLine, &'static str> {
        if line.len() > MAX_LINE {
            return Err("evidence_line_too_long");
        }
        let v: serde_json::Value = serde_json::from_slice(line).map_err(|_| "bad_evidence_line")?;
        let format = v
            .as_object()
            .ok_or("bad_evidence_line")?
            .get("format")
            .and_then(|f| f.as_str())
            .ok_or("bad_evidence_line")?;
        if format != EVIDENCE_FORMAT {
            return Err("bad_evidence_format");
        }
        // Parsed again from the bytes, not from `v`: only this pass sees a field that is given twice.
        let e: EvidenceLine = serde_json::from_slice(line).map_err(|_| "bad_evidence_line")?;
        e.check()?;
        Ok(e)
    }

    /// The line as text, without a line break.
    ///
    /// # Errors
    /// `encode_failed`; `evidence_line_too_long` (not reachable for a checked line, kept as a guard).
    ///
    /// Security: the 4 KiB limit is enforced on the way out as well, so a reader with that limit never meets a
    /// line this writer made and has to refuse it (CWE-400).
    pub fn to_line(&self) -> Result<String, &'static str> {
        let s = serde_json::to_string(self).map_err(|_| "encode_failed")?;
        if s.len() > MAX_LINE || s.contains('\n') {
            return Err("evidence_line_too_long");
        }
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{RunConfig, RESULT_FORMAT};
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const CID_A: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    const AT: &str = "2026-12-21T00:00:00Z";
    /// 2026-12-21T00:00:00Z in seconds.
    const AT_SECS: i64 = 1_797_811_200;

    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    /// The bytes of a signed 100-item gsm8k result with `ok` right answers, changed by `f` before signing.
    fn signed(seed: u8, ok: usize, f: &dyn Fn(&mut ResultRecord)) -> Vec<u8> {
        let mut r = ResultRecord {
            format: RESULT_FORMAT.into(),
            model_cid: CID_A.into(),
            model_name: "m".into(),
            benchmark: "gsm8k".into(),
            benchmark_version: "1".into(),
            data_sha256: "a".repeat(64),
            config: RunConfig {
                shots: 0,
                chain_of_thought: true,
                tools: false,
                thinking: "off".into(),
                temperature_milli: 0,
                seed: 1,
                harness: "h".into(),
                harness_version: "1".into(),
            },
            value_micro: ok as i64 * 10_000,
            ci_low_micro: None,
            ci_high_micro: None,
            n_items: 100,
            item_scores_micro: (0..100)
                .map(|i| if i < ok { 1_000_000 } else { 0 })
                .collect(),
            hardware: "gpu-24g".into(),
            created_at: AT.into(),
            usage: None,
            sig: None,
        };
        f(&mut r);
        r.sign(&key(seed), None).unwrap()
    }

    fn line_of(bytes: &[u8]) -> EvidenceLine {
        EvidenceLine::from_signed(&Registry::builtin(), bytes, Policy::default(), None).unwrap()
    }

    fn refused(bytes: &[u8], model: Option<&ModelFile>) -> String {
        EvidenceLine::from_signed(&Registry::builtin(), bytes, Policy::default(), model)
            .unwrap_err()
    }

    /// Replaces the value of one field in a good line's JSON object and returns the new line.
    fn with(line: &str, field: &str, value: serde_json::Value) -> Vec<u8> {
        let mut v: serde_json::Value = serde_json::from_str(line).unwrap();
        v[field] = value;
        serde_json::to_vec(&v).unwrap()
    }

    #[test]
    fn a_verified_result_gives_its_line() {
        let bytes = signed(1, 51, &|_| {});
        let e = line_of(&bytes);
        assert_eq!(e.format, EVIDENCE_FORMAT);
        assert_eq!(e.kind, "result");
        assert_eq!(e.record_sha256, hex::encode(Sha256::digest(&bytes)));
        assert_eq!(e.record_id, Cid::of(CODEC_RAW, &bytes).to_string());
        assert_eq!(
            e.signer,
            hex::encode(key(1).public_key().as_ref()),
            "the signer is the key that signed, taken from the checked signature"
        );
        assert_eq!(e.model_cid, CID_A);
        assert_eq!(
            (e.benchmark.as_str(), e.benchmark_version.as_str()),
            ("gsm8k", "1")
        );
        assert_eq!(
            (e.value_micro, e.direction.as_str(), e.items),
            (510_000, "higher", 100)
        );
        assert_eq!(e.hardware_class, "gpu-24g");
        assert_eq!(e.time_ms, AT_SECS * 1000);
        assert_eq!(e.model_sha256, None);
        // The text has the fields in the stated order, no model hash, and reads back to the same line.
        let text = e.to_line().unwrap();
        assert!(text.starts_with(
            "{\"format\":\"nexus-bench-evidence-v1\",\"kind\":\"result\",\"record_sha256\":\""
        ));
        assert!(!text.contains("model_sha256") && !text.contains('\n'));
        assert_eq!(EvidenceLine::parse(text.as_bytes()).unwrap(), e);
    }

    #[test]
    fn an_error_metric_is_marked_lower() {
        let reg = Registry::builtin();
        let wer = reg
            .iter()
            .find(|b| b.metric == MetricKind::Error)
            .expect("the registry has an error metric");
        let (id, version) = (wer.id.clone(), wer.version.clone());
        let bytes = signed(1, 5, &|r| {
            r.benchmark = id.clone();
            r.benchmark_version = version.clone();
        });
        assert_eq!(line_of(&bytes).direction, "lower");
    }

    #[test]
    fn what_does_not_verify_gets_no_line() {
        let good = signed(1, 51, &|_| {});
        // One changed digit of the value: the signature no longer fits.
        let text = String::from_utf8(good.clone()).unwrap();
        let changed = text.replace("\"value_micro\":510000", "\"value_micro\":990000");
        assert_ne!(changed, text);
        assert!(!refused(changed.as_bytes(), None).is_empty());
        // Not a record at all, and an unsigned record.
        assert_eq!(refused(b"{}", None), "bad_json");
        assert!(!refused(b"not json", None).is_empty());
        // A benchmark the registry does not know, and another version of a known one.
        assert_eq!(
            refused(
                &signed(1, 51, &|r| r.benchmark = "no-such-bench".into()),
                None
            ),
            "unknown_benchmark"
        );
        assert_eq!(
            refused(&signed(1, 51, &|r| r.benchmark_version = "0".into()), None),
            "other_version"
        );
        // A well-formed time that is no real date.
        assert_eq!(
            refused(
                &signed(1, 51, &|r| r.created_at = "2026-02-30T00:00:00Z".into()),
                None
            ),
            "bad_time"
        );
    }

    #[test]
    fn the_model_hash_is_printed_only_for_the_records_own_model() {
        // A small file is one raw block: its content id is the raw id of its bytes.
        let model = b"model bytes".to_vec();
        let m = ModelFile::read(&model[..]).unwrap();
        assert_eq!(m.cid, Cid::of(CODEC_RAW, &model).to_string());
        assert_eq!(m.sha256, hex::encode(Sha256::digest(&model)));
        assert_eq!(m.bytes, model.len() as u64);
        let cid = m.cid.clone();
        let bytes = signed(1, 51, &|r| r.model_cid = cid.clone());
        let e =
            EvidenceLine::from_signed(&Registry::builtin(), &bytes, Policy::default(), Some(&m))
                .unwrap();
        assert_eq!(e.model_sha256.as_deref(), Some(m.sha256.as_str()));
        let text = e.to_line().unwrap();
        assert!(text.ends_with(&format!(",\"model_sha256\":\"{}\"}}", m.sha256)));
        assert_eq!(EvidenceLine::parse(text.as_bytes()).unwrap(), e);
        // Another file is refused; no line without the binding comes back.
        let other = ModelFile::read(&b"other bytes"[..]).unwrap();
        assert_eq!(refused(&bytes, Some(&other)), "model_mismatch");
        // Verifying first and binding afterwards gives the same line, and the same refusal.
        let plain = line_of(&bytes);
        assert_eq!(plain.model_sha256, None);
        assert_eq!(plain.clone().bind(&m).unwrap(), e);
        assert_eq!(plain.clone().bind(&other), Err("model_mismatch"));
        // Binding again to the same file changes nothing.
        assert_eq!(e.clone().bind(&m).unwrap(), e);
        // A line that already states another SHA-256 for this content id contradicts the file: refused.
        let mut lying = e.clone();
        lying.model_sha256 = Some("0".repeat(64));
        assert_eq!(lying.bind(&m), Err("model_mismatch"));
        // A file that claims the right content id with a text that is no hash can't be bound either.
        let broken = ModelFile {
            cid: m.cid.clone(),
            sha256: "not a hash".into(),
            bytes: 1,
        };
        assert_eq!(plain.bind(&broken), Err("bad_evidence_entry"));
    }

    #[test]
    fn a_large_model_is_read_once_for_both_ids() {
        // More than one chunk: the content id is a tree id, the SHA-256 stays the plain hash of the bytes.
        let big: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
        let m = ModelFile::read(&big[..]).unwrap();
        let direct =
            nexus_share::unixfs::add_file(&big[..], &mut nexus_share::unixfs::NullSink).unwrap();
        assert_eq!(m.cid, direct.cid.to_string());
        assert_ne!(m.cid, Cid::of(CODEC_RAW, &big).to_string());
        assert_eq!(m.sha256, hex::encode(Sha256::digest(&big)));
        assert_eq!(m.bytes, 700_000);
    }

    #[test]
    fn the_settings_hash_follows_the_confirmation_rule() {
        let base = line_of(&signed(1, 51, &|_| {})).settings_sha256;
        // Another signer, another value, another time, other hardware: still the same way of measuring.
        assert_eq!(line_of(&signed(2, 80, &|_| {})).settings_sha256, base);
        assert_eq!(
            line_of(&signed(1, 51, &|r| {
                r.hardware = "cpu-avx2-32g".into();
                r.created_at = "2026-12-22T00:00:00Z".into();
            }))
            .settings_sha256,
            base
        );
        // Other items or another setting: not the same.
        for f in [
            (&|r: &mut ResultRecord| r.data_sha256 = "b".repeat(64)) as &dyn Fn(&mut ResultRecord),
            &|r| r.config.seed = 2,
            &|r| r.config.shots = 5,
            &|r| r.config.chain_of_thought = false,
            &|r| r.config.harness_version = "2".into(),
        ] {
            assert_ne!(line_of(&signed(1, 51, f)).settings_sha256, base);
        }
    }

    #[test]
    fn the_reader_refuses_what_is_not_a_good_line() {
        let line = line_of(&signed(1, 51, &|_| {}));
        let good = line.to_line().unwrap();
        let code = |b: &[u8]| EvidenceLine::parse(b).unwrap_err();
        // Another format value is named as such, even when the rest is fine or missing.
        assert_eq!(
            code(&with(&good, "format", "nexus-bench-evidence-v2".into())),
            "bad_evidence_format"
        );
        assert_eq!(
            code(br#"{"format":"something-else"}"#),
            "bad_evidence_format"
        );
        // Not an object, no format, a missing field.
        assert_eq!(code(b"[]"), "bad_evidence_line");
        assert_eq!(code(b"{}"), "bad_evidence_line");
        assert_eq!(code(b""), "bad_evidence_line");
        assert_eq!(
            code(br#"{"format":"nexus-bench-evidence-v1"}"#),
            "bad_evidence_line"
        );
        // A fraction where whole millionths belong, and a number as text.
        let fraction = good.replace("\"value_micro\":510000", "\"value_micro\":510000.0");
        assert_ne!(fraction, good);
        assert_eq!(code(fraction.as_bytes()), "bad_evidence_line");
        assert_eq!(
            code(&with(&good, "value_micro", "510000".into())),
            "bad_evidence_line"
        );
        // A known field twice.
        let twice = good.replacen('{', "{\"items\":5,", 1);
        assert_eq!(code(twice.as_bytes()), "bad_evidence_line");
        // An unknown kind.
        assert_eq!(
            code(&with(&good, "kind", "import".into())),
            "unknown_evidence_kind"
        );
        // Field values out of their lists and ranges.
        // Hex digits are lower case only: one hash has one spelling.
        let upper = line.signer.to_ascii_uppercase();
        assert_ne!(upper, line.signer);
        for bad in [
            with(&good, "direction", "up".into()),
            with(&good, "items", 0.into()),
            with(&good, "items", 10_000_001.into()),
            with(&good, "time_ms", (-1).into()),
            with(&good, "time_ms", (MAX_TIME_MS + 1).into()),
            with(&good, "value_micro", (MAX_MICRO + 1).into()),
            with(&good, "signer", "ab".into()),
            with(&good, "signer", "G".repeat(64).into()),
            with(&good, "model_cid", "not-a-cid".into()),
            with(&good, "benchmark", "Bad Id".into()),
            with(&good, "benchmark_version", "".into()),
            with(&good, "hardware_class", "gpu 24g".into()),
            with(&good, "settings_sha256", "a".repeat(63).into()),
            with(&good, "model_sha256", "zz".into()),
            // The record id and the record hash must name the same bytes.
            with(&good, "record_sha256", "a".repeat(64).into()),
            with(&good, "record_id", CID_A.into()),
            with(&good, "signer", upper.into()),
        ] {
            assert_eq!(
                code(&bad),
                "bad_evidence_entry",
                "{}",
                String::from_utf8_lossy(&bad)
            );
        }
    }

    #[test]
    fn unknown_fields_are_ignored_and_long_lines_refused() {
        let good = line_of(&signed(1, 51, &|_| {}));
        let text = good.to_line().unwrap();
        // A field this version does not know: the line still reads, to the same values.
        let more = with(&text, "added_later", "x".into());
        assert_eq!(EvidenceLine::parse(&more).unwrap(), good);
        // One byte over the limit is refused before parsing; exactly the limit is read.
        let pad = |total: usize| {
            let base = with(&text, "pad", "".into()).len();
            with(&text, "pad", "p".repeat(total - base).into())
        };
        assert_eq!(pad(MAX_LINE).len(), MAX_LINE);
        assert_eq!(EvidenceLine::parse(&pad(MAX_LINE)).unwrap(), good);
        assert_eq!(
            EvidenceLine::parse(&pad(MAX_LINE + 1)).unwrap_err(),
            "evidence_line_too_long"
        );
    }

    #[test]
    fn the_longest_line_this_writer_can_make_fits() {
        // Every text field at its longest: far below 4 KiB, so the guard in `to_line` never fires for real lines.
        let bytes = signed(1, 51, &|r| r.hardware = "h".repeat(48));
        let mut e = line_of(&bytes);
        e.benchmark = "b".repeat(64);
        e.benchmark_version = "v".repeat(32);
        e.value_micro = -MAX_MICRO;
        e.items = MAX_ITEMS_PER_RESULT;
        e.time_ms = MAX_TIME_MS;
        e.model_sha256 = Some("a".repeat(64));
        e.check().unwrap();
        assert!(e.to_line().unwrap().len() < 1024);
    }
}
