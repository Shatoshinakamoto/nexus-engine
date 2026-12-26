// =============================================================================
// File: crates/nexus-distil/src/handover.rs
// Purpose: the encrypted hand-over of training data from a requester to ONE provider (plan section 6.3 step 2, row
//          LTS-2). A provider publishes a signed data key (`nexus-lora-datakey-v1`). The requester seals the data
//          file of a signed LoRA job to that key (`nexus-lora-data-v1` package). The provider opens it, trains, and
//          deletes its copy. Used by `nexus-distil data-key | data-seal | data-open | data-wipe`.
// Inputs / trust boundaries:
//   - requester side: its own job record and data file (local), the provider's key statement (UNTRUSTED until its
//     signature is checked and its signer is named by the job);
//   - provider side: the job record and the package (both UNTRUSTED), its own key files (local, owner-only).
// Outputs: a package file (ciphertext), the plain data file on the provider (owner-only), fixed error codes.
// Security controls:
//   - NIST SC-8 / SC-28, CWE-311 / CWE-319: the data is encrypted on the way and at rest, to one key.
//   - NIST SC-12 / SC-13, CWE-327: vetted primitives only, all from aws-lc-rs (the workspace's crypto provider):
//     ML-KEM-768 (FIPS 203) and X25519 (RFC 7748) both feed HKDF-SHA256 (RFC 5869; the shared-secret order follows
//     NIST SP 800-56C Rev. 2 section 2, as the TLS group X25519MLKEM768 does), then AES-256-GCM (SP 800-38D) in
//     64 KiB chunks with counter nonces and a last-chunk flag (the STREAM construction). No cipher, key exchange or
//     hash is written here; this file only joins them. See TODO(security) below.
//   - CWE-323: every package has a fresh key, so a (key, nonce) pair is never used twice.
//   - NIST AC-3 / AC-4, CWE-200 / CWE-359, CWE-862: `private` data and `local` jobs never produce a package; the
//     provider's signing key must be allowed by the signed job (`LoraJob::may_train`) on BOTH sides.
//   - NIST SI-7 / AU-10, CWE-345 / CWE-347 / CWE-353: the header is signed by the requester; job, sender,
//     recipient, recipient data key, both key-exchange messages and the size are part of the derived key and of
//     every chunk's authenticated data; the opened file must have the SHA-256 that the signed job names.
//   - CWE-400 / CWE-770: header size, package size and the provider's own data cap are checked before decryption.
//   - CWE-732 / CWE-59 / CWE-367: private key, plain data and package are created new and owner-only; links are
//     refused; a refused package leaves no plain data behind (CWE-459).
//   - CWE-316 / CWE-226: secret buffers are wiped after use (zeroize; aws-lc-rs wipes its own).
//   - CWE-209 / CWE-532: fixed error codes; no key bytes and no data in errors or output.
// What it does NOT do: it does not hide the data from the provider that trains (plan 6.2), it does not hide who
//          works with whom (job id and both signing keys are readable in the header), it gives no forward secrecy
//          beyond replacing the data key, and deleting a file cannot be proven to anyone.
// Dependencies: aws-lc-rs (ML-KEM, X25519, HKDF, AES-GCM; pinned =1.20.0 in the workspace), zeroize (wipes
//          buffers; pinned =1.9.2, already in the lock through aws-lc-rs), sha2, hex, serde, nexus-pq-sign
//          (signatures, owner-only files), nexus-share (canonical JSON, content ids), nexus-bench (time).
// TODO(security): joining two key exchanges and chunking an AEAD are constructions, not primitives. Both follow
//          published designs, but this exact wire format has had no outside review. Get one before the open
//          network carries data that matters (plan row LTS-2 note).
// TODO(security): X25519 is not a FIPS 140-3 approved key agreement. A FIPS deployment needs a P-256 suite id next
//          to this one and the FIPS build of aws-lc-rs. Writing code to these standards is not a certification.
// =============================================================================

//! Sealed training data for one provider key.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::agreement::{self, UnparsedPublicKey, X25519};
use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
use aws_lc_rs::hkdf::{Salt, HKDF_SHA256};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use nexus_bench::decentral::{unix_secs, utc_text};
use nexus_bench::record::SigFields;
use nexus_pq_sign::hybrid::{self, Policy, Presented};
use nexus_pq_sign::key_file;
use nexus_pq_sign::mldsa::PqSigningKey;
use nexus_share::canonical::canonical;
use nexus_share::cid::{Cid, CODEC_RAW};

use crate::record::{self, cid_ok, hex_ok, Body};
use crate::service::{DataClass, LoraJob, Placement};

/// Format and signature domain of a provider's data key statement.
pub const DATAKEY_FORMAT: &str = "nexus-lora-datakey-v1";
/// Format and signature domain of a package header.
pub const DATA_FORMAT: &str = "nexus-lora-data-v1";
/// The one accepted set of algorithms. A new set gets a new name; an unknown name is refused (CWE-757).
pub const SUITE: &str = "mlkem768-x25519-hkdfsha256-aes256gcm-64k-v1";
/// Private data key file inside the key folder.
pub const DATA_KEY_FILE: &str = "distil-data-key.bin";
/// The signed public statement beside it; this is the file a provider gives to requesters.
pub const DATA_KEY_STATEMENT: &str = "distil-data-key.json";
/// Plain bytes per chunk.
pub const CHUNK: usize = 64 * 1024;
/// Longest life of a data key statement, in days.
pub const MAX_KEY_DAYS: u32 = 366;
/// Life of a data key statement when the person names none.
pub const DEFAULT_KEY_DAYS: u32 = 30;
/// Largest data set a provider opens when the person names no cap: 4 GiB.
pub const DEFAULT_MAX_BYTES: u64 = 4 << 30;

/// First bytes of a package file.
const MAGIC: &[u8; 12] = b"NXLORADATA1\n";
/// First bytes of a private data key file.
const KEY_MAGIC: &[u8; 7] = b"NXLDK1\n";
/// Largest signed statement or header (a hybrid signature and an ML-KEM value are about 13 KiB as hex).
const MAX_SIGNED: usize = 32 * 1024;
/// AES-GCM tag.
const TAG: usize = 16;
/// X25519 key and shared secret size.
const X_LEN: usize = 32;
/// ML-KEM-768 sizes (FIPS 203 table 3): encapsulation key, decapsulation key, ciphertext, shared secret.
const EK_LEN: usize = 1184;
const DK_LEN: usize = 2400;
const CT_LEN: usize = 1088;
const SS_LEN: usize = 32;
/// HKDF salt: a fixed public label, so keys of this format never equal keys of another use (domain separation).
const KDF_SALT: &[u8] = b"NEXUS-LORA-DATA-V1 salt";
/// HKDF info prefix; the SHA-256 of the signed header follows it.
const KDF_INFO: &[u8] = b"NEXUS-LORA-DATA-V1 aes-256-gcm key\n";
/// Clocks of two machines may differ by this many seconds.
const SKEW: i64 = 300;
/// Largest data set, as in the job record (64 GiB).
const MAX_DATA: u64 = 64 << 30;

fn ensure(ok: bool, code: &str) -> Result<(), String> {
    ok.then_some(()).ok_or_else(|| code.to_string())
}

fn lower_hex(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Lowercase hex of an Ed25519 public key.
pub fn key_hex(ed: &Ed25519KeyPair) -> String {
    hex::encode(ed.public_key().as_ref())
}

// ---------------------------------------------------------------------------------------------------------------
// Signed documents: `{format, body, sig}` in canonical JSON, the shape of every other record but without a chain.
// ---------------------------------------------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    format: String,
    body: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig: Option<SigFields>,
}

fn canonical_of(s: &Signed) -> Result<Vec<u8>, String> {
    let v = serde_json::to_value(s).map_err(|_| "encode_failed")?;
    canonical(&v).map_err(String::from)
}

/// Signs `body` as a document of `format`. Returns the signed bytes and the bytes the signature covers.
pub(crate) fn sign_doc<T: Serialize>(
    format: &str,
    body: &T,
    ed: &Ed25519KeyPair,
    pq: Option<&PqSigningKey>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut s = Signed {
        format: format.into(),
        body: serde_json::to_value(body).map_err(|_| "encode_failed")?,
        sig: None,
    };
    let payload = canonical_of(&s)?;
    // SECURITY: the format is the signature domain AND part of the signed text, so a signature for one kind of
    // document never passes as another, also for Ed25519-only signatures (CWE-347).
    let g = hybrid::sign(format, ed, pq, &payload)?;
    s.sig = Some(SigFields {
        public_key: g.public_key,
        signature: g.signature,
        pq_alg: g.pq_alg,
        pq_public_key: g.pq_public_key,
        pq_signature: g.pq_signature,
    });
    let out = canonical_of(&s)?;
    ensure(out.len() <= MAX_SIGNED, "too_big")?;
    Ok((out, payload))
}

/// A verified document: who signed it, its body, and the bytes the signature covers.
pub(crate) struct Doc<T> {
    pub(crate) signer: String,
    pub(crate) body: T,
    payload: Vec<u8>,
}

/// Parses and verifies a signed document of exactly `format`.
///
/// # Errors
/// `too_big`, `bad_json`, `not_canonical`, `unknown_format`, `unsigned`, signature refusal codes.
pub(crate) fn open_doc<T: DeserializeOwned>(
    format: &str,
    bytes: &[u8],
    policy: Policy,
) -> Result<Doc<T>, String> {
    // SECURITY: size before parsing (CWE-400).
    ensure(bytes.len() <= MAX_SIGNED, "too_big")?;
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
    // SECURITY: one accepted text per document, so one id per meaning (CWE-347).
    ensure(
        canonical(&v).map_err(String::from)? == bytes,
        "not_canonical",
    )?;
    let mut s: Signed = serde_json::from_value(v).map_err(|_| "bad_json")?;
    ensure(s.format == format, "unknown_format")?;
    let sig = s.sig.take().ok_or("unsigned")?;
    let payload = canonical_of(&s)?;
    let checked = hybrid::verify(
        format,
        Presented {
            public_key: &sig.public_key,
            signature: &sig.signature,
            pq_alg: sig.pq_alg.as_deref(),
            pq_public_key: sig.pq_public_key.as_deref(),
            pq_signature: sig.pq_signature.as_deref(),
        },
        &payload,
        policy,
    )
    .map_err(|r| r.code().to_string())?;
    Ok(Doc {
        signer: checked.public_key.to_ascii_lowercase(),
        body: serde_json::from_value(s.body).map_err(|_| "bad_json")?,
        payload,
    })
}

// ---------------------------------------------------------------------------------------------------------------
// The provider's data key.
// ---------------------------------------------------------------------------------------------------------------

/// Body of `nexus-lora-datakey-v1`: the two public keys a requester encrypts to, and how long they may be used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyBody {
    pub suite: String,
    /// X25519 public key, 64 lowercase hex characters.
    pub x25519: String,
    /// ML-KEM-768 encapsulation key, 2,368 lowercase hex characters.
    pub mlkem768: String,
    pub created_at: String,
    pub expires_at: String,
}

impl KeyBody {
    /// Checks every field.
    ///
    /// # Errors
    /// `unknown_suite`, `bad_data_key`.
    pub fn check(&self) -> Result<(), String> {
        // SECURITY: an unknown set of algorithms is refused, never guessed or downgraded (CWE-757).
        ensure(self.suite == SUITE, "unknown_suite")?;
        ensure(
            lower_hex(&self.x25519, X_LEN) && lower_hex(&self.mlkem768, EK_LEN),
            "bad_data_key",
        )?;
        let life = unix_secs(&self.created_at)
            .zip(unix_secs(&self.expires_at))
            .map(|(a, b)| b - a);
        // SECURITY: a short life bounds what a later theft of the private key can open (NIST SC-12).
        ensure(
            life.is_some_and(|d| (1..=i64::from(MAX_KEY_DAYS) * 86_400).contains(&d)),
            "bad_data_key",
        )
    }
}

/// A verified data key statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyStatement {
    /// Content id of the signed bytes; a package names it, so a replaced key cannot be mistaken for this one.
    pub cid: String,
    /// The provider's Ed25519 signing key, lowercase hex: the key a job names in `providers`.
    pub signer: String,
    pub body: KeyBody,
}

impl KeyStatement {
    /// Whether the key may be used at `now` (unix seconds).
    pub fn valid_at(&self, now: i64) -> bool {
        let (from, to) = (
            unix_secs(&self.body.created_at),
            unix_secs(&self.body.expires_at),
        );
        from.is_some_and(|t| t - SKEW <= now) && to.is_some_and(|t| now < t)
    }
}

/// Parses and verifies a data key statement.
///
/// # Errors
/// The codes of [`KeyBody::check`], `too_big`, `bad_json`, `not_canonical`, `unknown_format`, `unsigned`, signature
/// refusal codes (`bad_signature`, `malformed_signature`, `pq_required`).
///
/// # Security
/// The statement only proves which signing key published the data key. Whether that signing key may have the data
/// is decided by the job (`LoraJob::may_train`), never by this function.
pub fn open_statement(bytes: &[u8], policy: Policy) -> Result<KeyStatement, String> {
    let d: Doc<KeyBody> = open_doc(DATAKEY_FORMAT, bytes, policy)?;
    d.body.check()?;
    Ok(KeyStatement {
        cid: Cid::of(CODEC_RAW, bytes).to_string(),
        signer: d.signer,
        body: d.body,
    })
}

/// A provider's private data key: one X25519 key and one ML-KEM-768 key. It only ever decrypts; signing stays with
/// the Ed25519 / ML-DSA keys, so one key has one job (NIST SP 800-57 part 1, section 5.2).
pub struct DataKey {
    x: agreement::PrivateKey,
    x_public: [u8; X_LEN],
    kem: DecapsulationKey,
    kem_public: Vec<u8>,
}

impl DataKey {
    /// Makes a new key from the system's random source.
    ///
    /// # Errors
    /// `data_key_generation`.
    pub fn generate() -> Result<Self, String> {
        let bad = |_| "data_key_generation".to_string();
        // SECURITY: both keys come from the library's CSPRNG (CWE-338).
        let x = agreement::PrivateKey::generate(&X25519).map_err(bad)?;
        let kem = DecapsulationKey::generate(&ML_KEM_768).map_err(bad)?;
        let kem_public = kem
            .encapsulation_key()
            .and_then(|k| k.key_bytes())
            .map_err(bad)?
            .as_ref()
            .to_vec();
        Self::assemble(x, kem, kem_public).map_err(|_| "data_key_generation".into())
    }

    fn assemble(
        x: agreement::PrivateKey,
        kem: DecapsulationKey,
        kem_public: Vec<u8>,
    ) -> Result<Self, String> {
        let public = x.compute_public_key().map_err(|_| "data_key_malformed")?;
        let x_public: [u8; X_LEN] = public
            .as_ref()
            .try_into()
            .map_err(|_| "data_key_malformed")?;
        ensure(kem_public.len() == EK_LEN, "data_key_malformed")?;
        Ok(DataKey {
            x,
            x_public,
            kem,
            kem_public,
        })
    }

    /// The private file's bytes: magic, X25519 seed, ML-KEM decapsulation key, ML-KEM encapsulation key.
    fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let bad = |_| "data_key_write_failed".to_string();
        let seed: Curve25519SeedBin = self.x.as_be_bytes().map_err(bad)?;
        let dk = self.kem.key_bytes().map_err(bad)?;
        // SECURITY: the buffer holding private key bytes is wiped when dropped (CWE-316).
        let mut out = Zeroizing::new(Vec::with_capacity(
            KEY_MAGIC.len() + X_LEN + DK_LEN + EK_LEN,
        ));
        out.extend_from_slice(KEY_MAGIC);
        out.extend_from_slice(seed.as_ref());
        out.extend_from_slice(dk.as_ref());
        out.extend_from_slice(&self.kem_public);
        ensure(
            out.len() == KEY_MAGIC.len() + X_LEN + DK_LEN + EK_LEN,
            "data_key_write_failed",
        )?;
        Ok(out)
    }

    fn from_bytes(b: &[u8]) -> Result<Self, String> {
        let bad = || "data_key_malformed".to_string();
        // SECURITY: exact length and magic before any byte is used as a key (CWE-20).
        ensure(
            b.len() == KEY_MAGIC.len() + X_LEN + DK_LEN + EK_LEN && b.starts_with(KEY_MAGIC),
            "data_key_malformed",
        )?;
        let b = &b[KEY_MAGIC.len()..];
        let (seed, rest) = b.split_at(X_LEN);
        let (dk, ek) = rest.split_at(DK_LEN);
        let x = agreement::PrivateKey::from_private_key(&X25519, seed).map_err(|_| bad())?;
        let kem = DecapsulationKey::new(&ML_KEM_768, dk).map_err(|_| bad())?;
        let key = Self::assemble(x, kem, ek.to_vec())?;
        // SECURITY: the library accepts any bytes of the right length as a decapsulation key. One round trip proves
        // that the stored private and public halves belong together, so a damaged file fails here and not in the
        // middle of a job (fail closed, CWE-354).
        let ek = EncapsulationKey::new(&ML_KEM_768, &key.kem_public).map_err(|_| bad())?;
        let (ct, there) = ek.encapsulate().map_err(|_| bad())?;
        let back = key
            .kem
            .decapsulate(Ciphertext::from(ct.as_ref()))
            .map_err(|_| bad())?;
        aws_lc_rs::constant_time::verify_slices_are_equal(there.as_ref(), back.as_ref())
            .map_err(|_| bad())?;
        Ok(key)
    }

    /// Writes the private key to a NEW owner-only file.
    ///
    /// # Errors
    /// `data_key_write_failed`, and the permission codes of `nexus_pq_sign::key_file`.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let bytes = self.to_bytes()?;
        // SECURITY: owner-only before the first key byte is written; never reuses an existing entry (CWE-732, CWE-59).
        let mut f = key_file::create_private(path)?;
        f.write_all(&bytes)
            .and_then(|()| f.sync_all())
            .map_err(|_| "data_key_write_failed".into())
    }

    /// Loads the private key file.
    ///
    /// # Errors
    /// `data_key_unreadable`, `data_key_malformed`, `key-file-not-private`.
    pub fn load(path: &Path) -> Result<Self, String> {
        let m = fs::symlink_metadata(path).map_err(|_| "data_key_unreadable")?;
        // SECURITY: a regular file of the exact size that only this account can read (CWE-59, CWE-732).
        ensure(m.is_file(), "data_key_unreadable")?;
        ensure(
            m.len() == (KEY_MAGIC.len() + X_LEN + DK_LEN + EK_LEN) as u64,
            "data_key_malformed",
        )?;
        key_file::check_private(path)?;
        let mut b = Zeroizing::new(Vec::new());
        File::open(path)
            .and_then(|f| f.take(m.len() + 1).read_to_end(&mut b))
            .map_err(|_| "data_key_unreadable")?;
        Self::from_bytes(&b)
    }

    /// The signed public statement of this key, valid from `created_at` for `days` days.
    ///
    /// # Errors
    /// `bad_created_at`, `bad_data_key` (days outside 1..=[`MAX_KEY_DAYS`]), signing errors.
    pub fn statement(
        &self,
        ed: &Ed25519KeyPair,
        pq: Option<&PqSigningKey>,
        created_at: &str,
        days: u32,
    ) -> Result<Vec<u8>, String> {
        ensure((1..=MAX_KEY_DAYS).contains(&days), "bad_data_key")?;
        let from = unix_secs(created_at).ok_or("bad_created_at")?;
        let body = KeyBody {
            suite: SUITE.into(),
            x25519: hex::encode(self.x_public),
            mlkem768: hex::encode(&self.kem_public),
            created_at: created_at.into(),
            expires_at: utc_text(from + i64::from(days) * 86_400).ok_or("bad_created_at")?,
        };
        body.check()?;
        Ok(sign_doc(DATAKEY_FORMAT, &body, ed, pq)?.0)
    }

    /// Whether `body` names this key's public halves.
    pub fn matches(&self, body: &KeyBody) -> bool {
        body.x25519 == hex::encode(self.x_public) && body.mlkem768 == hex::encode(&self.kem_public)
    }
}

/// The data key of a key folder: its private half, its signed statement, and whether this call made it.
pub struct LocalKey {
    pub key: DataKey,
    pub statement_bytes: Vec<u8>,
    pub statement: KeyStatement,
    pub created: bool,
}

/// Loads the data key of `dir` and its statement. Never creates one.
///
/// # Errors
/// `no_data_key`, `data_key_mismatch` (key and statement do not belong together, or the statement is not signed by
/// `ed`), the codes of [`DataKey::load`] and [`open_statement`].
pub fn load_local(dir: &Path, ed: &Ed25519KeyPair, policy: Policy) -> Result<LocalKey, String> {
    let private = dir.join(DATA_KEY_FILE);
    ensure(fs::symlink_metadata(&private).is_ok(), "no_data_key")?;
    let key = DataKey::load(&private)?;
    let statement_bytes = record_like(&dir.join(DATA_KEY_STATEMENT))?;
    let statement = open_statement(&statement_bytes, policy)?;
    // SECURITY: a statement for another private key, or signed by another machine, is never handed out (CWE-345).
    ensure(
        key.matches(&statement.body) && statement.signer == key_hex(ed),
        "data_key_mismatch",
    )?;
    Ok(LocalKey {
        key,
        statement_bytes,
        statement,
        created: false,
    })
}

/// Loads the data key of `dir`, or makes one. With `renew` a new key REPLACES the old one.
///
/// # Errors
/// The codes of [`load_local`], [`DataKey::save`] and [`DataKey::statement`].
///
/// # Security
/// Replacing the key is the only forward secrecy here: packages sealed to the old key can no longer be opened by
/// anyone, including someone who steals this machine later. The old file is replaced by a rename, which does not
/// overwrite its blocks on disk.
pub fn local_key(
    dir: &Path,
    ed: &Ed25519KeyPair,
    pq: Option<&PqSigningKey>,
    now: &str,
    days: u32,
    renew: bool,
    policy: Policy,
) -> Result<LocalKey, String> {
    let (private, public) = (dir.join(DATA_KEY_FILE), dir.join(DATA_KEY_STATEMENT));
    if !renew && fs::symlink_metadata(&private).is_ok() {
        return load_local(dir, ed, policy);
    }
    let key = DataKey::generate()?;
    let statement_bytes = key.statement(ed, pq, now, days)?;
    let statement = open_statement(&statement_bytes, policy)?;
    // New files first, then two renames: a crash in between leaves a pair that fails `data_key_mismatch`, never a
    // statement that names a key this machine cannot use without noticing.
    let (private_new, public_new) = (suffixed(&private, ".new"), suffixed(&public, ".new"));
    let _ = fs::remove_file(&private_new);
    let _ = fs::remove_file(&public_new);
    key.save(&private_new)?;
    let wrote = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&public_new)
        .and_then(|mut f| f.write_all(&statement_bytes).and_then(|()| f.sync_all()));
    let moved = wrote
        .and_then(|()| crate::files::replace(&private_new, &private))
        .and_then(|()| crate::files::replace(&public_new, &public));
    if moved.is_err() {
        let _ = fs::remove_file(&private_new);
        let _ = fs::remove_file(&public_new);
        return Err("data_key_write_failed".into());
    }
    Ok(LocalKey {
        key,
        statement_bytes,
        statement,
        created: true,
    })
}

/// Reads a small signed file; links, folders and large files are refused.
fn record_like(path: &Path) -> Result<Vec<u8>, String> {
    let m = fs::symlink_metadata(path).map_err(|_| "unreadable")?;
    ensure(m.is_file(), "not_a_file")?;
    let mut out = Vec::new();
    // SECURITY: the cap holds even when the file grows between the check and the read (CWE-367, CWE-400).
    File::open(path)
        .and_then(|f| f.take(MAX_SIGNED as u64 + 1).read_to_end(&mut out))
        .map_err(|_| "unreadable")?;
    ensure(out.len() <= MAX_SIGNED, "too_big")?;
    Ok(out)
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

// ---------------------------------------------------------------------------------------------------------------
// The package.
// ---------------------------------------------------------------------------------------------------------------

/// Body of `nexus-lora-data-v1`: everything the provider needs to find the key, and nothing about the data except
/// its size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub suite: String,
    /// Content id of the signed job record.
    pub job_cid: String,
    /// The requester's Ed25519 key; must be the header's signer and the job's signer.
    pub from: String,
    /// The provider's Ed25519 key.
    pub to: String,
    /// Content id of the provider's data key statement.
    pub data_key: String,
    /// The requester's one-time X25519 public key, hex.
    pub epk: String,
    /// The ML-KEM-768 ciphertext, hex.
    pub ct: String,
    /// Plain size; must equal the job's `data.bytes`.
    pub bytes: u64,
    pub created_at: String,
}

impl Header {
    fn check(&self) -> Result<(), String> {
        ensure(self.suite == SUITE, "unknown_suite")?;
        ensure(
            cid_ok(&self.job_cid)
                && cid_ok(&self.data_key)
                && hex_ok(&self.from)
                && hex_ok(&self.to)
                && lower_hex(&self.epk, X_LEN)
                && lower_hex(&self.ct, CT_LEN)
                && (1..=MAX_DATA).contains(&self.bytes)
                && unix_secs(&self.created_at).is_some(),
            "bad_package",
        )
    }
}

/// What a hand-over did. No key material, no data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Receipt {
    pub job_cid: String,
    /// The requester's signing key.
    pub from: String,
    /// The provider's signing key.
    pub to: String,
    /// The provider data key the package is sealed to.
    pub data_key: String,
    pub bytes: u64,
    pub sha256: String,
}

/// The job inside a signed job record, with its id and signer.
struct SignedJob {
    cid: String,
    signer: String,
    job: LoraJob,
}

fn open_job(job_record: &[u8], policy: Policy) -> Result<SignedJob, String> {
    let e = record::open(job_record, policy)?;
    match e.body {
        Body::Job(job) => Ok(SignedJob {
            cid: e.cid,
            signer: e.key,
            job,
        }),
        _ => Err("not_a_job".into()),
    }
}

/// The rule both sides run before any data moves: the data may leave, and this provider may have it now.
///
/// # Errors
/// `data_may_not_leave` (private data or a local job), `job_expired`, `not_named`, check codes of the job.
fn may_hand_over(j: &SignedJob, provider: &str, now: i64) -> Result<(), String> {
    // SECURITY: private data stays on its machine and a local job has no other machine. Refused here even when the
    // "provider" is the requester's own key, because a package is a file that can be carried away (CWE-200, AC-4).
    ensure(
        j.job.data.class != DataClass::Private && j.job.placement != Placement::Local,
        "data_may_not_leave",
    )?;
    // SECURITY: the signed job names who may train; both sides run the same rule (CWE-862).
    j.job.may_train(&j.signer, provider, now)
}

/// The content key of one package and the header hash that every chunk is bound to.
struct Keys {
    aead: LessSafeKey,
    header_hash: [u8; 32],
}

/// Joins the two shared secrets and the signed header into the AES-256-GCM key.
///
/// # Security
/// - ML-KEM secret first, X25519 secret second: the order NIST SP 800-56C Rev. 2 (section 2, `Z' = Z || T`) gives
///   for a FIPS-approved secret followed by an extra one. The key stays safe while EITHER exchange is unbroken, so
///   recorded packages are not opened by a later quantum computer (FIPS 203), nor by a flaw in ML-KEM alone.
/// - HKDF-SHA256 extract-then-expand (RFC 5869). The info holds the hash of the signed header, which names the job,
///   both parties, the recipient's data key (so both of its public keys), the one-time key, the ML-KEM ciphertext
///   and the size. A package moved to another job, key or sender therefore gets another key (CWE-345).
/// - The joined secret is wiped; the derived key never leaves the library's own zeroizing types (CWE-316).
fn content_key(kem_secret: &[u8], x_secret: &[u8], payload: &[u8]) -> Result<Keys, String> {
    ensure(
        kem_secret.len() == SS_LEN && x_secret.len() == X_LEN,
        "crypto_failed",
    )?;
    let mut joined = Zeroizing::new([0u8; SS_LEN + X_LEN]);
    joined[..SS_LEN].copy_from_slice(kem_secret);
    joined[SS_LEN..].copy_from_slice(x_secret);
    let header_hash: [u8; 32] = Sha256::digest(payload).into();
    let prk = Salt::new(HKDF_SHA256, KDF_SALT).extract(&joined[..]);
    let info = [KDF_INFO, &header_hash[..]];
    let okm = prk
        .expand(&info, &AES_256_GCM)
        .map_err(|_| "crypto_failed")?;
    Ok(Keys {
        aead: LessSafeKey::new(UnboundKey::from(okm)),
        header_hash,
    })
}

/// X25519 between `mine` and `theirs`, then [`content_key`].
///
/// # Errors
/// `crypto_failed` (also for a peer key of small order, which the library refuses).
fn agree_key(
    mine: &agreement::PrivateKey,
    theirs: &[u8],
    kem_secret: &[u8],
    payload: &[u8],
) -> Result<Keys, String> {
    agreement::agree(
        mine,
        UnparsedPublicKey::new(&X25519, theirs),
        "crypto_failed".to_string(),
        |x_secret| content_key(kem_secret, x_secret, payload),
    )
}

/// The nonce of chunk `i`: three zero bytes, the chunk number, and 1 for the last chunk.
///
/// # Security
/// The key is used for one package only and the counter never repeats inside it, so no (key, nonce) pair is used
/// twice (SP 800-38D section 8, CWE-323). The last-chunk flag makes a cut-off or lengthened package fail its tag
/// (the STREAM construction of Hoang, Reyhanitabar, Rogaway and Vizar, 2015).
fn nonce(i: u64, last: bool) -> Nonce {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&i.to_be_bytes());
    n[11] = u8::from(last);
    Nonce::assume_unique_for_key(n)
}

/// True at the end of `r`.
fn at_end(r: &mut impl Read) -> std::io::Result<bool> {
    let mut one = [0u8; 1];
    loop {
        match r.read(&mut one) {
            Ok(n) => return Ok(n == 0),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Encrypts exactly `bytes` bytes of `plain` into `out` and returns the SHA-256 of what was read.
///
/// # Errors
/// `data_differs` (the source is shorter or longer than `bytes`), `data_unreadable`, `write_failed`,
/// `crypto_failed`.
fn encrypt_stream(
    keys: &Keys,
    plain: &mut impl Read,
    out: &mut impl Write,
    bytes: u64,
) -> Result<[u8; 32], String> {
    let chunks = bytes.div_ceil(CHUNK as u64);
    // SECURITY: the plain buffer is wiped when dropped (CWE-226).
    let mut buf = Zeroizing::new(vec![0u8; CHUNK]);
    let mut hash = Sha256::new();
    let mut left = bytes;
    for i in 0..chunks {
        let n = left.min(CHUNK as u64) as usize;
        plain
            .read_exact(&mut buf[..n])
            .map_err(|e| match e.kind() {
                ErrorKind::UnexpectedEof => "data_differs",
                _ => "data_unreadable",
            })?;
        // The hash is taken from the very bytes that are encrypted, so a file changed during the run cannot be
        // sealed under the old digest (CWE-367).
        hash.update(&buf[..n]);
        let tag = keys
            .aead
            .seal_in_place_separate_tag(
                nonce(i, i + 1 == chunks),
                Aad::from(&keys.header_hash[..]),
                &mut buf[..n],
            )
            .map_err(|_| "crypto_failed")?;
        out.write_all(&buf[..n])
            .and_then(|()| out.write_all(tag.as_ref()))
            .map_err(|_| "write_failed")?;
        left -= n as u64;
    }
    // More bytes than the signed job names: not the data that was signed.
    ensure(
        at_end(plain).map_err(|_| "data_unreadable")?,
        "data_differs",
    )?;
    Ok(hash.finalize().into())
}

/// Decrypts exactly `bytes` plain bytes from `sealed` into `out` and returns their SHA-256.
///
/// # Errors
/// `bad_package` (a tag fails, the package is cut off or has extra bytes), `write_failed`.
fn decrypt_stream(
    keys: &Keys,
    sealed: &mut impl Read,
    out: &mut impl Write,
    bytes: u64,
) -> Result<[u8; 32], String> {
    let chunks = bytes.div_ceil(CHUNK as u64);
    let mut buf = Zeroizing::new(vec![0u8; CHUNK + TAG]);
    let mut hash = Sha256::new();
    let mut left = bytes;
    for i in 0..chunks {
        let n = left.min(CHUNK as u64) as usize;
        sealed
            .read_exact(&mut buf[..n + TAG])
            .map_err(|_| "bad_package")?;
        // SECURITY: nothing of a chunk is written before its tag has verified (CWE-353).
        let plain = keys
            .aead
            .open_in_place(
                nonce(i, i + 1 == chunks),
                Aad::from(&keys.header_hash[..]),
                &mut buf[..n + TAG],
            )
            .map_err(|_| "bad_package")?;
        hash.update(&*plain);
        out.write_all(plain).map_err(|_| "write_failed")?;
        left -= n as u64;
    }
    ensure(at_end(sealed).map_err(|_| "bad_package")?, "bad_package")?;
    Ok(hash.finalize().into())
}

/// Writes zeros over the whole of an open file. Best effort: see [`wipe_file`].
///
/// # Security
/// Works on the handle, never on a path, so the bytes overwritten belong to the file this code opened or created
/// itself, whatever happens to the folder meanwhile (CWE-367, CWE-59).
fn zero_fill(f: &mut File) -> std::io::Result<()> {
    let mut left = f.metadata()?.len();
    f.seek(SeekFrom::Start(0))?;
    let zeros = vec![0u8; CHUNK];
    while left > 0 {
        let n = left.min(CHUNK as u64) as usize;
        f.write_all(&zeros[..n])?;
        left -= n as u64;
    }
    f.sync_all()
}

/// Creates `out` as a NEW owner-only file through `<out>.part`, so `out` appears whole or not at all.
///
/// When `fill` fails, the part file is overwritten with zeros and removed: a refused package leaves no plain data
/// behind (CWE-459). A program that is killed half-way cannot do that: its `<out>.part` stays (owner-only) and the next
/// call for the same `out` stops with `part_exists`, so the leftover is noticed and removed by the person. The file is written without a buffer of its own, so no copy of the data stays in memory here.
///
/// # Errors
/// `out_exists`, `part_exists`, `write_failed`, the permission codes of `nexus_pq_sign::key_file`, and what `fill`
/// returns.
fn write_new<T>(
    out: &Path,
    fill: impl FnOnce(&mut File) -> Result<T, String>,
) -> Result<T, String> {
    // SECURITY: never overwrites and never follows a link at the target (CWE-59).
    ensure(fs::symlink_metadata(out).is_err(), "out_exists")?;
    let part = suffixed(out, ".part");
    ensure(fs::symlink_metadata(&part).is_err(), "part_exists")?;
    // SECURITY: owner-only before the first byte (CWE-732). `create_new` fails if the part file exists.
    let mut f = key_file::create_private(&part).map_err(|c| match c.as_str() {
        "key-write-failed" => "write_failed".to_string(),
        _ => c,
    })?;
    let done = fill(&mut f).and_then(|v| {
        f.sync_all().map_err(|_| "write_failed".to_string())?;
        // The handle stays open over the rename, so a failed rename can still be cleaned through it.
        crate::files::replace(&part, out).map_err(|_| "write_failed".to_string())?;
        Ok(v)
    });
    if done.is_err() {
        let _ = zero_fill(&mut f);
        drop(f);
        let _ = fs::remove_file(&part);
    }
    done
}

/// Writes `bytes` to a NEW owner-only file, whole or not at all: a part of a job's data that a provider's own trainer
/// reads from disk. [`wipe_own`] removes it again.
///
/// # Errors
/// `out_exists`, `part_exists`, `write_failed`, permission codes.
///
/// # Security
/// Owner-only before the first byte (CWE-732); links and existing files are refused (CWE-59).
pub fn write_private(out: &Path, bytes: &[u8]) -> Result<(), String> {
    write_new(out, |f| {
        f.write_all(bytes).map_err(|_| "write_failed".to_string())
    })
}

/// Overwrites and removes a file that THIS program made in its own private folder. No file there is fine.
///
/// Unlike [`wipe_file`] it does not compare the content with a job, because it is also used for parts of the data and
/// for what an interrupted run left behind. Never call it with a path that somebody else chose.
///
/// # Errors
/// `wipe_failed`; the caller then must not say that the data is gone.
///
/// # Security
/// A link is removed, never followed (CWE-59). Best effort like [`wipe_file`].
pub fn wipe_own(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err("wipe_failed".into()),
        Ok(m) if m.is_file() => {
            let wiped = OpenOptions::new()
                .write(true)
                .open(path)
                .and_then(|mut f| zero_fill(&mut f));
            // Removed even when the overwrite failed part-way, as in `wipe_file`.
            let removed = fs::remove_file(path);
            ensure(wiped.is_ok() && removed.is_ok(), "wipe_failed")
        }
        Ok(m) if m.is_dir() => Err("wipe_failed".into()),
        Ok(_) => fs::remove_file(path).map_err(|_| "wipe_failed".into()),
    }
}

/// Requester side: seals the data file of a signed job to one provider's data key.
///
/// * `job_record`: the requester's own signed `nexus-lora-job-v1` record.
/// * `statement`: the provider's `nexus-lora-datakey-v1` statement (untrusted until checked here).
/// * `data`: the training data file; must have exactly the size and SHA-256 the job names.
/// * `out`: the package to write; must not exist.
/// * `ed`, `pq`: the requester's signing keys (the ones that signed the job).
/// * `now`: current UTC time, `YYYY-MM-DDTHH:MM:SSZ`.
///
/// # Errors
/// `not_a_job`, `not_your_job`, `data_may_not_leave`, `job_expired`, `not_named`, `data_key_expired`,
/// `data_unreadable`, `data_differs`, `out_exists`, `write_failed`, `crypto_failed`, and the codes of
/// [`open_statement`] and `record::open`.
///
/// # Security
/// Refuses before any byte is read: private data, local jobs, a provider the job does not name, an expired job, an
/// expired or wrongly signed data key. The package is removed again when the data is not what the job signed.
/// The provider that opens the package can read the data (plan section 6.2).
#[allow(clippy::too_many_arguments)]
pub fn seal_file(
    job_record: &[u8],
    statement: &[u8],
    data: &Path,
    out: &Path,
    ed: &Ed25519KeyPair,
    pq: Option<&PqSigningKey>,
    now: &str,
    policy: Policy,
) -> Result<Receipt, String> {
    let now_secs = unix_secs(now).ok_or("bad_created_at")?;
    let j = open_job(job_record, policy)?;
    // SECURITY: only the requester hands out the data of a job (CWE-862).
    ensure(j.signer == key_hex(ed), "not_your_job")?;
    let st = open_statement(statement, policy)?;
    may_hand_over(&j, &st.signer, now_secs)?;
    ensure(st.valid_at(now_secs), "data_key_expired")?;

    let m = fs::symlink_metadata(data).map_err(|_| "data_unreadable")?;
    // SECURITY: a regular file, no link (CWE-59); the size is checked again while reading (CWE-367).
    ensure(m.is_file(), "data_unreadable")?;
    ensure(m.len() == j.job.data.bytes, "data_differs")?;

    // One-time X25519 key and one ML-KEM encapsulation, both fresh for this package.
    let crypto = |_| "crypto_failed".to_string();
    let bad_key = || "bad_data_key".to_string();
    let their_x = hex::decode(&st.body.x25519).map_err(|_| bad_key())?;
    let their_kem = hex::decode(&st.body.mlkem768).map_err(|_| bad_key())?;
    let ek = EncapsulationKey::new(&ML_KEM_768, &their_kem).map_err(|_| bad_key())?;
    let (ct, kem_secret) = ek.encapsulate().map_err(|_| bad_key())?;
    let mine = agreement::PrivateKey::generate(&X25519).map_err(crypto)?;
    let epk = mine.compute_public_key().map_err(crypto)?;

    let header = Header {
        suite: SUITE.into(),
        job_cid: j.cid.clone(),
        from: j.signer.clone(),
        to: st.signer.clone(),
        data_key: st.cid.clone(),
        epk: hex::encode(epk.as_ref()),
        ct: hex::encode(ct.as_ref()),
        bytes: j.job.data.bytes,
        created_at: now.into(),
    };
    header.check()?;
    let (signed, payload) = sign_doc(DATA_FORMAT, &header, ed, pq)?;
    let keys = agree_key(&mine, &their_x, kem_secret.as_ref(), &payload)?;

    // No read buffer: chunks are read whole, so no second copy of the plain data sits in memory.
    let mut src = File::open(data).map_err(|_| "data_unreadable")?;
    let digest = write_new(out, |w| {
        w.write_all(MAGIC)
            .and_then(|()| w.write_all(&(signed.len() as u32).to_be_bytes()))
            .and_then(|()| w.write_all(&signed))
            .map_err(|_| "write_failed".to_string())?;
        let digest = hex::encode(encrypt_stream(&keys, &mut src, w, header.bytes)?);
        // SECURITY: the package only exists when its content is the data the job signed (CWE-345).
        ensure(digest == j.job.data.sha256, "data_differs")?;
        Ok(digest)
    })?;
    Ok(Receipt {
        job_cid: j.cid,
        from: j.signer,
        to: st.signer,
        data_key: st.cid,
        bytes: header.bytes,
        sha256: digest,
    })
}

/// Provider side: opens a package into a NEW owner-only file.
///
/// * `job_record`: the signed job the package claims to belong to (untrusted until checked here).
/// * `package`: the package file (untrusted).
/// * `local`: this machine's data key and its statement ([`local_key`]).
/// * `me`: this machine's Ed25519 signing key, lowercase hex.
/// * `out`: where the plain data goes; must not exist.
/// * `max_bytes`: the largest data set this machine accepts.
/// * `now`: current UTC time.
///
/// # Errors
/// `not_a_job`, `bad_package`, `not_from_requester`, `wrong_job`, `not_for_this_key`, `data_key_mismatch`,
/// `data_may_not_leave`, `job_expired`, `not_named`, `data_too_big`, `data_differs`, `out_exists`, `write_failed`,
/// `unknown_suite`, and signature refusal codes.
///
/// # Security
/// Order of checks: the header's size, the signatures, sender / job / recipient, the job's own rule, the exact
/// package size and this machine's cap, and only then decryption. A chunk is written only after its tag verified,
/// and the file gets its name only after the whole content has the SHA-256 of the signed job. On any refusal the
/// partly written file is overwritten and removed.
#[allow(clippy::too_many_arguments)]
pub fn open_file(
    job_record: &[u8],
    package: &Path,
    local: &LocalKey,
    me: &str,
    out: &Path,
    max_bytes: u64,
    now: &str,
    policy: Policy,
) -> Result<Receipt, String> {
    let now_secs = unix_secs(now).ok_or("bad_created_at")?;
    let j = open_job(job_record, policy)?;
    // SECURITY: a regular file, no link (CWE-59). The size used below is the size of the OPENED file, so the file
    // that is measured is the file that is read (CWE-367).
    let m = fs::symlink_metadata(package).map_err(|_| "unreadable")?;
    ensure(m.is_file(), "not_a_file")?;
    let mut src = File::open(package).map_err(|_| "unreadable")?;
    let package_len = src.metadata().map_err(|_| "unreadable")?.len();

    let mut prefix = [0u8; MAGIC.len() + 4];
    src.read_exact(&mut prefix).map_err(|_| "bad_package")?;
    ensure(prefix.starts_with(MAGIC), "bad_package")?;
    let header_len = u32::from_be_bytes([prefix[12], prefix[13], prefix[14], prefix[15]]) as usize;
    // SECURITY: the length field is checked before anything is allocated for it (CWE-789, CWE-400).
    ensure((2..=MAX_SIGNED).contains(&header_len), "bad_package")?;
    let mut signed = vec![0u8; header_len];
    src.read_exact(&mut signed).map_err(|_| "bad_package")?;
    let d: Doc<Header> = open_doc(DATA_FORMAT, &signed, policy)?;
    let h = d.body;
    h.check()?;

    // SECURITY: the package must come from the job's requester, be for this job, and be sealed to the data key this
    // machine holds now (CWE-345, CWE-862). Any other package is refused before its content is touched.
    ensure(
        d.signer == j.signer && h.from == d.signer,
        "not_from_requester",
    )?;
    ensure(h.job_cid == j.cid, "wrong_job")?;
    ensure(
        local.key.matches(&local.statement.body) && local.statement.signer == me,
        "data_key_mismatch",
    )?;
    ensure(
        h.to == me && h.data_key == local.statement.cid,
        "not_for_this_key",
    )?;
    may_hand_over(&j, me, now_secs)?;

    // SECURITY: exact sizes before any decryption: the signed job fixes the plain size, so it fixes the package
    // size; a longer or shorter file is not read further, and this machine's own cap holds (CWE-400, CWE-770).
    ensure(h.bytes == j.job.data.bytes, "bad_package")?;
    ensure(h.bytes <= max_bytes, "data_too_big")?;
    let chunks = h.bytes.div_ceil(CHUNK as u64);
    let expect = (MAGIC.len() + 4 + header_len) as u64 + h.bytes + chunks * TAG as u64;
    ensure(package_len == expect, "bad_package")?;

    let epk = hex::decode(&h.epk).map_err(|_| "bad_package")?;
    let ct = hex::decode(&h.ct).map_err(|_| "bad_package")?;
    // ML-KEM never reports a wrong ciphertext: it returns an unrelated secret, and the first chunk's tag fails.
    let kem_secret = local
        .key
        .kem
        .decapsulate(Ciphertext::from(&ct[..]))
        .map_err(|_| "bad_package")?;
    let keys = agree_key(&local.key.x, &epk, kem_secret.as_ref(), &d.payload)
        .map_err(|_| "bad_package")?;

    let digest = write_new(out, |w| {
        let digest = hex::encode(decrypt_stream(&keys, &mut src, w, h.bytes)?);
        // SECURITY: the signed job is the anchor: only its data gets a file name here (CWE-345, CWE-353).
        ensure(digest == j.job.data.sha256, "data_differs")?;
        Ok(digest)
    })?;
    Ok(Receipt {
        job_cid: j.cid,
        from: j.signer,
        to: me.into(),
        data_key: h.data_key,
        bytes: h.bytes,
        sha256: digest,
    })
}

/// Provider side, after the job: overwrites and removes this job's plain data file. Returns the bytes removed.
///
/// # Errors
/// `not_a_job`, `unreadable`, `not_a_file`, `not_this_jobs_data` (size or SHA-256 differs; the file is left
/// alone), `wipe_failed`.
///
/// # Security
/// - The file is only touched when its content is exactly the data of `job_record`, so the command cannot be
///   pointed at another file by mistake. Hash and overwrite use ONE open handle, so what is overwritten is what
///   was hashed (CWE-367); a link at `path` is refused (CWE-59).
/// - Best effort only (NIST SP 800-88 calls for more on such media): on SSDs, copy-on-write or compressed file systems, snapshots and
///   backups, old blocks can survive an overwrite. And nobody else can check that a provider ran this at all:
///   deletion on someone else's machine is a promise (plan section 6.2).
pub fn wipe_file(job_record: &[u8], path: &Path, policy: Policy) -> Result<u64, String> {
    let j = open_job(job_record, policy)?;
    let m = fs::symlink_metadata(path).map_err(|_| "unreadable")?;
    ensure(m.is_file(), "not_a_file")?;
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|_| "unreadable")?;
    let len = f.metadata().map_err(|_| "unreadable")?.len();
    ensure(len == j.job.data.bytes, "not_this_jobs_data")?;
    let mut hash = Sha256::new();
    let mut buf = Zeroizing::new(vec![0u8; CHUNK]);
    let mut left = len;
    while left > 0 {
        let n = left.min(CHUNK as u64) as usize;
        f.read_exact(&mut buf[..n]).map_err(|_| "unreadable")?;
        hash.update(&buf[..n]);
        left -= n as u64;
    }
    ensure(
        at_end(&mut f).map_err(|_| "unreadable")?,
        "not_this_jobs_data",
    )?;
    ensure(
        hex::encode(hash.finalize()) == j.job.data.sha256,
        "not_this_jobs_data",
    )?;

    let wiped = zero_fill(&mut f);
    drop(f);
    // The name is removed even when the overwrite failed part-way: a half-wiped copy is not kept.
    let removed = fs::remove_file(path);
    ensure(wiped.is_ok() && removed.is_ok(), "wipe_failed")?;
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::tests::link;
    use crate::select::tests::key;
    use crate::service::tests::job;

    const NOW: &str = "2026-12-22T12:00:00Z";

    fn folder(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-handover-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// Data with a marker that must never show up in a package.
    fn data(len: usize) -> Vec<u8> {
        let mut v: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
        let marker = b"SECRET-TRAINING-ROW";
        if len >= marker.len() {
            v[..marker.len()].copy_from_slice(marker);
        }
        v
    }

    /// A signed trusted job of requester key 9 for `plain`, naming provider keys 1 and 2.
    fn signed_job(plain: &[u8], edit: impl FnOnce(&mut LoraJob)) -> Vec<u8> {
        let mut j = job(DataClass::Trusted, Placement::Trusted);
        j.providers = vec![key_hex(&key(1)), key_hex(&key(2))];
        j.providers.sort();
        j.data.bytes = plain.len() as u64;
        j.data.rows = 1;
        j.data.sha256 = hex::encode(Sha256::digest(plain));
        edit(&mut j);
        record::seal(&Body::Job(j), link(0, None), &key(9), None).unwrap()
    }

    fn provider(dir: &Path, seed: u8) -> LocalKey {
        local_key(
            dir,
            &key(seed),
            None,
            NOW,
            DEFAULT_KEY_DAYS,
            false,
            Policy::default(),
        )
        .unwrap()
    }

    struct Case {
        dir: PathBuf,
        plain: Vec<u8>,
        job: Vec<u8>,
        local: LocalKey,
        package: PathBuf,
    }

    /// A sealed package of `len` bytes for provider 1.
    fn case(tag: &str, len: usize) -> Case {
        let dir = folder(tag);
        let plain = data(len);
        fs::write(dir.join("data.jsonl"), &plain).unwrap();
        let job = signed_job(&plain, |_| {});
        let local = provider(&dir, 1);
        let package = dir.join("data.nxl");
        let r = seal_file(
            &job,
            &local.statement_bytes,
            &dir.join("data.jsonl"),
            &package,
            &key(9),
            None,
            NOW,
            Policy::default(),
        )
        .unwrap();
        assert_eq!(
            (r.bytes, r.to.as_str()),
            (len as u64, key_hex(&key(1)).as_str())
        );
        Case {
            dir,
            plain,
            job,
            local,
            package,
        }
    }

    fn open(c: &Case, package: &Path, out: &str) -> Result<Receipt, String> {
        open_file(
            &c.job,
            package,
            &c.local,
            &key_hex(&key(1)),
            &c.dir.join(out),
            DEFAULT_MAX_BYTES,
            NOW,
            Policy::default(),
        )
    }

    /// The statements the Go reader in nexus-p2p-network is tested with (`sharepkg/testdata/lora-*`).
    /// `NEXUS_DISTIL_VECTORS=<folder>` writes them there.
    #[test]
    fn statements_for_the_go_reader() {
        // More than one chunk, so the reader's size formula is tested too.
        let c = case("vectors", CHUNK + 100);
        let mut a = crate::advert::tests::advert();
        a.data_key = c.local.statement.cid.clone();
        let pq = PqSigningKey::generate().unwrap();
        let files = [
            ("lora-offer.json", a.sign(&key(1), None).unwrap()),
            (
                "lora-offer-hybrid.json",
                a.sign(&key(1), Some(&pq)).unwrap(),
            ),
            ("lora-datakey.json", c.local.statement_bytes.clone()),
            ("lora-sealed-job.json", c.job.clone()),
            ("lora-package.nxl", fs::read(&c.package).unwrap()),
        ];
        for (name, bytes) in &files[..2] {
            let got = crate::advert::open_advert(bytes, Policy::default()).unwrap();
            assert_eq!(got.body, a, "{name}");
        }
        if let Some(dir) = std::env::var_os("NEXUS_DISTIL_VECTORS") {
            for (name, bytes) in files {
                fs::write(Path::new(&dir).join(name), bytes).unwrap();
            }
        }
    }

    /// No plain data and no part file may be left after a refusal.
    fn nothing_left(c: &Case, out: &str) {
        assert!(!c.dir.join(out).exists(), "{out} exists");
        assert!(
            !suffixed(&c.dir.join(out), ".part").exists(),
            "{out}.part exists"
        );
    }

    #[test]
    fn round_trip_at_every_chunk_edge() {
        for (i, len) in [1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17]
            .into_iter()
            .enumerate()
        {
            let c = case(&format!("round{i}"), len);
            let sealed = fs::read(&c.package).unwrap();
            let chunks = len.div_ceil(CHUNK);
            assert!(sealed.len() > len + chunks * TAG);
            // SECURITY: the plain marker is not in the package.
            assert!(!sealed.windows(19).any(|w| w == b"SECRET-TRAINING-ROW"));
            let r = open(&c, &c.package, "out.jsonl").unwrap();
            assert_eq!(fs::read(c.dir.join("out.jsonl")).unwrap(), c.plain);
            assert_eq!(r.sha256, hex::encode(Sha256::digest(&c.plain)));
            assert!(!suffixed(&c.dir.join("out.jsonl"), ".part").exists());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // SECURITY: plain data and private key are owner-only.
                for f in ["out.jsonl", DATA_KEY_FILE] {
                    let mode = fs::metadata(c.dir.join(f)).unwrap().permissions().mode();
                    assert_eq!(mode & 0o077, 0, "{f}");
                }
            }
            // An existing output is never overwritten.
            assert_eq!(open(&c, &c.package, "out.jsonl").unwrap_err(), "out_exists");
            // What a killed program left behind is reported and left for the person to look at.
            let left = c.dir.join("later.jsonl.part");
            fs::write(&left, b"leftover").unwrap();
            assert_eq!(
                open(&c, &c.package, "later.jsonl").unwrap_err(),
                "part_exists"
            );
            assert_eq!(fs::read(&left).unwrap(), b"leftover");
            fs::remove_dir_all(&c.dir).unwrap();
        }
    }

    #[test]
    fn two_packages_of_the_same_data_share_no_key() {
        let c = case("fresh", 5000);
        let again = c.dir.join("again.nxl");
        seal_file(
            &c.job,
            &c.local.statement_bytes,
            &c.dir.join("data.jsonl"),
            &again,
            &key(9),
            None,
            NOW,
            Policy::default(),
        )
        .unwrap();
        let (a, b) = (fs::read(&c.package).unwrap(), fs::read(&again).unwrap());
        assert_eq!(a.len(), b.len());
        // Fresh one-time keys: the encrypted parts differ everywhere, not only in the header.
        assert_ne!(a[a.len() - 5000 - TAG..], b[b.len() - 5000 - TAG..]);
        open(&c, &again, "again.jsonl").unwrap();
        fs::remove_dir_all(&c.dir).unwrap();
    }

    #[test]
    fn every_changed_byte_region_is_refused_and_leaves_nothing() {
        let len = 2 * CHUNK + 100;
        let c = case("tamper", len);
        let good = fs::read(&c.package).unwrap();
        let header_len = u32::from_be_bytes(good[12..16].try_into().unwrap()) as usize;
        let body = 16 + header_len;
        let one = CHUNK + TAG;
        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        let flip = |at: usize| {
            let mut v = good.clone();
            v[at] ^= 1;
            v
        };
        cases.push(("magic", flip(0)));
        cases.push(("header length", flip(15)));
        cases.push(("header text", flip(16 + header_len / 2)));
        cases.push(("first chunk", flip(body + 5)));
        cases.push(("first tag", flip(body + CHUNK + 3)));
        cases.push(("middle chunk", flip(body + one + 9)));
        cases.push(("last chunk", flip(good.len() - TAG - 1)));
        cases.push(("last tag", flip(good.len() - 1)));
        cases.push(("cut by one byte", good[..good.len() - 1].to_vec()));
        cases.push(("last chunk dropped", good[..body + 2 * one].to_vec()));
        cases.push(("only the header", good[..body].to_vec()));
        cases.push(("one byte added", [good.clone(), vec![0]].concat()));
        cases.push((
            "a chunk added",
            [good.clone(), good[body..body + one].to_vec()].concat(),
        ));
        // Two whole chunks swapped: each tag is right for its own place only.
        let mut swapped = good.clone();
        let (a, b) = swapped[body..body + 2 * one].split_at_mut(one);
        a.swap_with_slice(b);
        cases.push(("chunks swapped", swapped));
        for (what, bytes) in cases {
            let p = c.dir.join("bad.nxl");
            fs::write(&p, &bytes).unwrap();
            let err = open(&c, &p, "bad.jsonl").unwrap_err();
            assert!(
                ["bad_package", "bad_signature", "bad_json", "not_canonical"]
                    .contains(&err.as_str()),
                "{what}: {err}"
            );
            nothing_left(&c, "bad.jsonl");
        }
        // The untouched package still opens: the refusals above were caused by the changes.
        open(&c, &c.package, "good.jsonl").unwrap();
        fs::remove_dir_all(&c.dir).unwrap();
    }

    #[test]
    fn a_huge_header_length_is_refused_before_it_is_read() {
        let c = case("hugeheader", 100);
        let mut v = fs::read(&c.package).unwrap();
        v[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
        let p = c.dir.join("huge.nxl");
        fs::write(&p, &v).unwrap();
        assert_eq!(open(&c, &p, "huge.jsonl").unwrap_err(), "bad_package");
        v[12..16].copy_from_slice(&(MAX_SIGNED as u32 + 1).to_be_bytes());
        fs::write(&p, &v).unwrap();
        assert_eq!(open(&c, &p, "huge.jsonl").unwrap_err(), "bad_package");
        nothing_left(&c, "huge.jsonl");
        fs::remove_dir_all(&c.dir).unwrap();
    }

    #[test]
    fn a_package_for_another_key_job_or_sender_is_refused() {
        let c = case("address", 3000);
        // Another named provider (key 2) cannot open what was sealed to provider 1.
        let dir2 = folder("address2");
        let other = provider(&dir2, 2);
        let err = open_file(
            &c.job,
            &c.package,
            &other,
            &key_hex(&key(2)),
            &dir2.join("out.jsonl"),
            DEFAULT_MAX_BYTES,
            NOW,
            Policy::default(),
        )
        .unwrap_err();
        assert_eq!(err, "not_for_this_key");
        assert!(!dir2.join("out.jsonl").exists());
        // After provider 1 replaced its data key, the old package no longer opens.
        let renewed = local_key(&c.dir, &key(1), None, NOW, 30, true, Policy::default()).unwrap();
        assert!(renewed.created && renewed.statement.cid != c.local.statement.cid);
        let err = open_file(
            &c.job,
            &c.package,
            &renewed,
            &key_hex(&key(1)),
            &c.dir.join("late.jsonl"),
            DEFAULT_MAX_BYTES,
            NOW,
            Policy::default(),
        )
        .unwrap_err();
        assert_eq!(err, "not_for_this_key");
        // The same package offered with another job of the same requester and the same data.
        let other_job = signed_job(&c.plain, |j| j.price_cap = 7);
        let mut c2 = Case {
            job: other_job,
            ..c
        };
        assert_eq!(open(&c2, &c2.package, "x.jsonl").unwrap_err(), "wrong_job");
        // A job signed by somebody else (key 8) for the same data: the package is not from that requester.
        let mut j = job(DataClass::Trusted, Placement::Trusted);
        j.providers = vec![key_hex(&key(1))];
        j.data.bytes = c2.plain.len() as u64;
        j.data.rows = 1;
        j.data.sha256 = hex::encode(Sha256::digest(&c2.plain));
        c2.job = record::seal(&Body::Job(j), link(0, None), &key(8), None).unwrap();
        assert_eq!(
            open(&c2, &c2.package, "x.jsonl").unwrap_err(),
            "not_from_requester"
        );
        nothing_left(&c2, "x.jsonl");
        fs::remove_dir_all(&c2.dir).unwrap();
        fs::remove_dir_all(&dir2).unwrap();
    }

    #[test]
    fn the_requester_refuses_before_reading_the_data() {
        let dir = folder("refuse");
        let plain = data(2000);
        let file = dir.join("data.jsonl");
        fs::write(&file, &plain).unwrap();
        let named = provider(&dir, 1);
        let dir3 = folder("refuse3");
        let stranger = provider(&dir3, 3);
        let seal = |job: &[u8], st: &[u8], signer: u8, now: &str| {
            let out = dir.join("p.nxl");
            let r = seal_file(
                job,
                st,
                &file,
                &out,
                &key(signer),
                None,
                now,
                Policy::default(),
            );
            // A refused hand-over writes no package.
            assert!(r.is_ok() || (!out.exists() && !suffixed(&out, ".part").exists()));
            let _ = fs::remove_file(&out);
            r.map(|_| ())
        };
        let trusted = signed_job(&plain, |_| {});
        seal(&trusted, &named.statement_bytes, 9, NOW).unwrap();
        // A provider the job does not name.
        assert_eq!(
            seal(&trusted, &stranger.statement_bytes, 9, NOW).unwrap_err(),
            "not_named"
        );
        // Somebody who is not the requester.
        assert_eq!(
            seal(&trusted, &named.statement_bytes, 8, NOW).unwrap_err(),
            "not_your_job"
        );
        // After the job's end.
        assert_eq!(
            seal(&trusted, &named.statement_bytes, 9, "2026-12-23T00:00:00Z").unwrap_err(),
            "job_expired"
        );
        // After the data key's end (a job that lasts longer than the key).
        let long = signed_job(&plain, |j| j.expires_at = "2027-06-01T00:00:00Z".into());
        assert_eq!(
            seal(&long, &named.statement_bytes, 9, "2027-01-22T12:00:00Z").unwrap_err(),
            "data_key_expired"
        );
        // Private data, and a local job, never leave: not even sealed to the requester's own key.
        let own_dir = folder("refuse9");
        let own = provider(&own_dir, 9);
        let private = signed_job(&plain, |j| {
            j.data.class = DataClass::Private;
            j.placement = Placement::Local;
            j.providers.clear();
        });
        let local = signed_job(&plain, |j| {
            j.placement = Placement::Local;
            j.providers.clear();
        });
        for j in [&private, &local] {
            assert_eq!(
                seal(j, &named.statement_bytes, 9, NOW).unwrap_err(),
                "data_may_not_leave"
            );
            assert_eq!(
                seal(j, &own.statement_bytes, 9, NOW).unwrap_err(),
                "data_may_not_leave"
            );
        }
        // Public data on the open network goes to any provider.
        let open_job = signed_job(&plain, |j| {
            j.data.class = DataClass::Public;
            j.placement = Placement::Open;
            j.providers.clear();
        });
        seal(&open_job, &stranger.statement_bytes, 9, NOW).unwrap();
        // A statement that was edited after signing.
        let mut edited = named.statement_bytes.clone();
        let at = edited.windows(6).position(|w| w == b"x25519").unwrap() + 10;
        edited[at] = if edited[at] == b'0' { b'1' } else { b'0' };
        assert_eq!(
            seal(&trusted, &edited, 9, NOW).unwrap_err(),
            "bad_signature"
        );
        // A statement in place of the job record, and a job record in place of the statement.
        assert_eq!(
            seal(&named.statement_bytes, &named.statement_bytes, 9, NOW).unwrap_err(),
            "bad_json"
        );
        assert_eq!(seal(&trusted, &trusted, 9, NOW).unwrap_err(), "bad_json");
        for d in [dir, dir3, own_dir] {
            fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn data_that_is_not_what_the_job_signed_is_never_sealed_or_kept() {
        let dir = folder("differs");
        let plain = data(CHUNK + 500);
        let job = signed_job(&plain, |_| {});
        let local = provider(&dir, 1);
        let file = dir.join("data.jsonl");
        let out = dir.join("p.nxl");
        let seal = |bytes: &[u8]| {
            fs::write(&file, bytes).unwrap();
            let r = seal_file(
                &job,
                &local.statement_bytes,
                &file,
                &out,
                &key(9),
                None,
                NOW,
                Policy::default(),
            );
            assert!(!out.exists() && !suffixed(&out, ".part").exists());
            r.unwrap_err()
        };
        // Longer (oversized), shorter, and the same size with one changed byte.
        assert_eq!(seal(&[plain.clone(), vec![b'x']].concat()), "data_differs");
        assert_eq!(seal(&plain[..plain.len() - 1]), "data_differs");
        let mut changed = plain.clone();
        changed[CHUNK + 7] ^= 0x40;
        assert_eq!(seal(&changed), "data_differs");
        // A link in place of the data file is refused.
        #[cfg(unix)]
        {
            fs::write(dir.join("real.jsonl"), &plain).unwrap();
            fs::remove_file(&file).unwrap();
            std::os::unix::fs::symlink(dir.join("real.jsonl"), &file).unwrap();
            let r = seal_file(
                &job,
                &local.statement_bytes,
                &file,
                &out,
                &key(9),
                None,
                NOW,
                Policy::default(),
            );
            assert_eq!(r.unwrap_err(), "data_unreadable");
            fs::remove_file(&file).unwrap();
        }

        // Provider side: a package that is correctly sealed and signed by the requester, but whose content is not
        // the data of the signed job (a requester's mistake). Built with the stream function directly.
        let j = open_job(&job, Policy::default()).unwrap();
        let ek = EncapsulationKey::new(
            &ML_KEM_768,
            &hex::decode(&local.statement.body.mlkem768).unwrap(),
        )
        .unwrap();
        let (ct, secret) = ek.encapsulate().unwrap();
        let mine = agreement::PrivateKey::generate(&X25519).unwrap();
        let header = Header {
            suite: SUITE.into(),
            job_cid: j.cid.clone(),
            from: j.signer.clone(),
            to: key_hex(&key(1)),
            data_key: local.statement.cid.clone(),
            epk: hex::encode(mine.compute_public_key().unwrap().as_ref()),
            ct: hex::encode(ct.as_ref()),
            bytes: plain.len() as u64,
            created_at: NOW.into(),
        };
        let (signed, payload) = sign_doc(DATA_FORMAT, &header, &key(9), None).unwrap();
        // A signed header is not a data key statement: the format is part of what is signed and checked.
        assert_eq!(
            open_statement(&signed, Policy::default()).unwrap_err(),
            "unknown_format"
        );
        let keys = agree_key(
            &mine,
            &hex::decode(&local.statement.body.x25519).unwrap(),
            secret.as_ref(),
            &payload,
        )
        .unwrap();
        let mut pkg = [&MAGIC[..], &(signed.len() as u32).to_be_bytes(), &signed].concat();
        encrypt_stream(&keys, &mut &changed[..], &mut pkg, plain.len() as u64).unwrap();
        fs::write(&out, &pkg).unwrap();
        let got = dir.join("got.jsonl");
        let me = key_hex(&key(1));
        let open = |cap: u64| open_file(&job, &out, &local, &me, &got, cap, NOW, Policy::default());
        assert_eq!(open(DEFAULT_MAX_BYTES).unwrap_err(), "data_differs");
        // SECURITY: the wrong content was decrypted to a part file and then overwritten and removed.
        assert!(!got.exists() && !suffixed(&got, ".part").exists());
        // The provider's own cap is checked before any decryption.
        assert_eq!(open(plain.len() as u64 - 1).unwrap_err(), "data_too_big");
        assert!(!got.exists() && !suffixed(&got, ".part").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_job_rules_hold_on_the_provider_side_too() {
        let c = case("provider", 1000);
        let me = key_hex(&key(1));
        let open_at = |job: &[u8], now: &str| {
            open_file(
                job,
                &c.package,
                &c.local,
                &me,
                &c.dir.join("o.jsonl"),
                DEFAULT_MAX_BYTES,
                now,
                Policy::default(),
            )
        };
        assert_eq!(
            open_at(&c.job, "2026-12-23T00:00:00Z").unwrap_err(),
            "job_expired"
        );
        // A machine that holds the right data key but claims another signing key.
        let err = open_file(
            &c.job,
            &c.package,
            &c.local,
            &key_hex(&key(2)),
            &c.dir.join("o.jsonl"),
            DEFAULT_MAX_BYTES,
            NOW,
            Policy::default(),
        )
        .unwrap_err();
        assert_eq!(err, "data_key_mismatch");
        assert_eq!(
            open_at(&c.local.statement_bytes, NOW).unwrap_err(),
            "bad_json"
        );
        nothing_left(&c, "o.jsonl");
        fs::remove_dir_all(&c.dir).unwrap();
    }

    #[test]
    fn hybrid_signatures_work_and_the_pq_policy_is_enforced() {
        let dir = folder("pq");
        let plain = data(700);
        let file = dir.join("data.jsonl");
        fs::write(&file, &plain).unwrap();
        let (pq_requester, pq_provider) = (
            PqSigningKey::generate().unwrap(),
            PqSigningKey::generate().unwrap(),
        );
        let strict = Policy { require_pq: true };
        let mut j = job(DataClass::Trusted, Placement::Trusted);
        j.providers = vec![key_hex(&key(1))];
        j.data.bytes = plain.len() as u64;
        j.data.rows = 1;
        j.data.sha256 = hex::encode(Sha256::digest(&plain));
        let job = record::seal(&Body::Job(j), link(0, None), &key(9), Some(&pq_requester)).unwrap();
        let local = local_key(&dir, &key(1), Some(&pq_provider), NOW, 30, false, strict).unwrap();
        let out = dir.join("p.nxl");
        seal_file(
            &job,
            &local.statement_bytes,
            &file,
            &out,
            &key(9),
            Some(&pq_requester),
            NOW,
            strict,
        )
        .unwrap();
        let me = key_hex(&key(1));
        open_file(
            &job,
            &out,
            &local,
            &me,
            &dir.join("o.jsonl"),
            DEFAULT_MAX_BYTES,
            NOW,
            strict,
        )
        .unwrap();
        assert_eq!(fs::read(dir.join("o.jsonl")).unwrap(), plain);
        // A package whose header carries only the Ed25519 signature is refused under the strict policy.
        let weak = dir.join("weak.nxl");
        seal_file(
            &job,
            &local.statement_bytes,
            &file,
            &weak,
            &key(9),
            None,
            NOW,
            Policy::default(),
        )
        .unwrap();
        let err = open_file(
            &job,
            &weak,
            &local,
            &me,
            &dir.join("w.jsonl"),
            DEFAULT_MAX_BYTES,
            NOW,
            strict,
        )
        .unwrap_err();
        assert_eq!(err, "pq_required");
        // So is an Ed25519-only data key statement.
        let dir2 = folder("pq2");
        let plain_key = provider(&dir2, 1);
        assert_eq!(
            open_statement(&plain_key.statement_bytes, strict).unwrap_err(),
            "pq_required"
        );
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&dir2).unwrap();
    }

    #[test]
    fn the_data_key_file_is_private_whole_and_tied_to_its_statement() {
        let dir = folder("keyfile");
        let first = provider(&dir, 1);
        assert!(first.created);
        // The same key comes back on the next call, with the same statement.
        let again = provider(&dir, 1);
        assert!(!again.created);
        assert_eq!(again.statement, first.statement);
        assert!(again.key.matches(&first.statement.body));
        assert!(first.statement.valid_at(unix_secs(NOW).unwrap()));
        assert!(!first
            .statement
            .valid_at(unix_secs("2027-01-22T12:00:00Z").unwrap()));
        assert!(!first
            .statement
            .valid_at(unix_secs("2026-12-22T11:00:00Z").unwrap()));
        // The private file holds neither public half as text, and is exactly the documented size.
        let private = dir.join(DATA_KEY_FILE);
        assert_eq!(
            fs::metadata(&private).unwrap().len(),
            (7 + X_LEN + DK_LEN + EK_LEN) as u64
        );
        // Another machine's signing key with this folder: refused.
        let err = local_key(&dir, &key(2), None, NOW, 30, false, Policy::default())
            .err()
            .unwrap();
        assert_eq!(err, "data_key_mismatch");
        // A statement life outside 1..=366 days.
        for days in [0, MAX_KEY_DAYS + 1] {
            let d = folder("keydays");
            let err = local_key(&d, &key(1), None, NOW, days, false, Policy::default())
                .err()
                .unwrap();
            assert_eq!(err, "bad_data_key");
            assert!(!d.join(DATA_KEY_FILE).exists());
            fs::remove_dir_all(&d).unwrap();
        }
        // A damaged private key: one flipped bit in the ML-KEM part fails the round trip at load.
        let good = fs::read(&private).unwrap();
        let rewrite = |bytes: &[u8]| {
            fs::remove_file(&private).unwrap();
            let mut f = key_file::create_private(&private).unwrap();
            f.write_all(bytes).unwrap();
        };
        let mut bad = good.clone();
        bad[7 + X_LEN + 100] ^= 1;
        rewrite(&bad);
        assert_eq!(DataKey::load(&private).err().unwrap(), "data_key_malformed");
        // Wrong size and wrong magic.
        rewrite(&good[..good.len() - 1]);
        assert_eq!(DataKey::load(&private).err().unwrap(), "data_key_malformed");
        let mut bad = good.clone();
        bad[0] = b'X';
        rewrite(&bad);
        assert_eq!(DataKey::load(&private).err().unwrap(), "data_key_malformed");
        // A changed X25519 seed is a valid key, but no longer the one the statement names.
        let mut other = good.clone();
        // (Not the lowest bits of the first byte: X25519 clears them, so they do not change the key.)
        other[7 + 5] ^= 0x10;
        rewrite(&other);
        let err = local_key(&dir, &key(1), None, NOW, 30, false, Policy::default())
            .err()
            .unwrap();
        assert_eq!(err, "data_key_mismatch");
        rewrite(&good);
        provider(&dir, 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // SECURITY: a private key that others can read is refused, not quietly fixed.
            fs::set_permissions(&private, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                DataKey::load(&private).err().unwrap(),
                key_file::ACL_TOO_OPEN
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_weak_one_time_key_is_refused() {
        // An all-zero X25519 public key (small order) gives an all-zero secret; the library refuses it.
        let k = DataKey::generate().unwrap();
        assert!(agree_key(&k.x, &[0u8; X_LEN], &[1u8; SS_LEN], b"x").is_err());
        assert!(agree_key(&k.x, &[9u8; X_LEN], &[1u8; SS_LEN], b"x").is_ok());
        // Secrets of the wrong size never reach the key derivation.
        assert!(content_key(&[1u8; 31], &[2u8; 32], b"x").is_err());
        assert!(content_key(&[1u8; 32], &[2u8; 33], b"x").is_err());
    }

    #[test]
    fn the_key_depends_on_both_secrets_and_on_the_header() {
        // Same inputs give the same key; a change in either secret or in the header gives another one. Checked by
        // sealing one block with each key and comparing the outputs.
        let seal = |kem: &[u8], x: &[u8], payload: &[u8]| {
            let keys = content_key(kem, x, payload).unwrap();
            let mut out = Vec::new();
            encrypt_stream(&keys, &mut &b"sixteen byte msg"[..], &mut out, 16).unwrap();
            out
        };
        let base = seal(&[1; 32], &[2; 32], b"header");
        assert_eq!(base, seal(&[1; 32], &[2; 32], b"header"));
        assert_ne!(base, seal(&[3; 32], &[2; 32], b"header"));
        assert_ne!(base, seal(&[1; 32], &[3; 32], b"header"));
        assert_ne!(base, seal(&[1; 32], &[2; 32], b"other header"));
        // The two secrets are not interchangeable.
        assert_ne!(base, seal(&[2; 32], &[1; 32], b"header"));
    }

    #[test]
    fn wipe_only_removes_the_data_of_its_job() {
        let c = case("wipe", CHUNK + 10);
        open(&c, &c.package, "out.jsonl").unwrap();
        let out = c.dir.join("out.jsonl");
        // Another file of the same size, and a file of another size: left alone.
        let other = c.dir.join("other.bin");
        let mut changed = c.plain.clone();
        changed[3] ^= 1;
        fs::write(&other, &changed).unwrap();
        assert_eq!(
            wipe_file(&c.job, &other, Policy::default()).unwrap_err(),
            "not_this_jobs_data"
        );
        assert_eq!(fs::read(&other).unwrap(), changed);
        fs::write(&other, b"short").unwrap();
        assert_eq!(
            wipe_file(&c.job, &other, Policy::default()).unwrap_err(),
            "not_this_jobs_data"
        );
        assert_eq!(fs::read(&other).unwrap(), b"short");
        assert_eq!(
            wipe_file(&c.job, &c.dir, Policy::default()).unwrap_err(),
            "not_a_file"
        );
        assert_eq!(
            wipe_file(&c.local.statement_bytes, &out, Policy::default()).unwrap_err(),
            "bad_json"
        );
        #[cfg(unix)]
        {
            // A link to the data is refused; the data stays.
            let l = c.dir.join("link.jsonl");
            std::os::unix::fs::symlink(&out, &l).unwrap();
            assert_eq!(
                wipe_file(&c.job, &l, Policy::default()).unwrap_err(),
                "not_a_file"
            );
            assert_eq!(fs::read(&out).unwrap(), c.plain);
        }
        assert_eq!(
            wipe_file(&c.job, &out, Policy::default()).unwrap(),
            c.plain.len() as u64
        );
        assert!(!out.exists());
        assert_eq!(
            wipe_file(&c.job, &out, Policy::default()).unwrap_err(),
            "unreadable"
        );
        fs::remove_dir_all(&c.dir).unwrap();
    }
}
