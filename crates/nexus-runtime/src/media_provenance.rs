// =============================================================================
// File: crates/nexus-runtime/src/media_provenance.rs
// Purpose: The EU AI Act Article 50 machine-readable "AI-generated" mark that
//          every produced output carries while the rule
//          `ms-synthetic-provenance-mark` is on (`UNX-SEC-08` record format).
//          One mark per output, written INTO the file for WAV, PNG and GIF and
//          into a sidecar JSON for every format. Plain text has no place for a
//          mark, so its mark is in the sidecar only.
// Inputs:  The produced bytes (WAV, PNG, GIF, UTF-8 text), the generator facts,
//          and this installation's signing key (`media_signing.rs`).
// Outputs: The marked bytes and the sidecar record; `read_mark` and
//          `verify_sidecar` read them back, `SyntheticMark::signature_status`
//          checks the signature.
// Trust boundary: `read_mark` parses files that may have been edited by anyone
//          (bounded, no allocation from untrusted lengths beyond the file size).
// Security controls:
//   - EU AI Act Art. 50(2) (machine-readable marking), UNX-SEC-08, NIST AU-10.
//   - Integrity: the mark carries the SHA-256 of the unmarked payload, and the
//     sidecar carries the SHA-256 of the marked file, so a swapped or altered
//     payload is detected (NIST SI-7, CWE-345). The mark is signed with the
//     installation's Ed25519 key, so an edited mark is reported as invalid. If
//     that key cannot be loaded, the mark is written without a signature.
//   - CWE-20 / CWE-125: chunk walkers are bounds-checked and refuse a length
//     that runs past the buffer.
//   - SECURITY-WARNING: the mark is metadata. Anyone who re-encodes the file
//     can strip it. It labels honest use and lets this installation recognise
//     its own output. The sidecar file around the mark is not signed: only the
//     mark inside it is. A signed C2PA manifest is a separate layer that
//     `c2pa_manifest.rs` adds after this mark when the runtime is built with the
//     `c2pa` feature (off in the default build).
//   - No personal data: the record names the model and the tool, never the
//     prompt, the user, a path or a host (CWE-200).
// Dependencies: `serde_json`, `sha2`, `hex` (workspace). No new crates; the PNG
//          CRC is a short bitwise loop in this file (`crc32`).
// =============================================================================

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

/// Schema tag written into every mark.
pub const MARK_SCHEMA: &str = "nexus-synthetic-mark/1";
/// The PNG tEXt keyword and the WAV INFO/chunk id the mark uses.
pub const PNG_KEYWORD: &str = "NexusProvenance";
pub const WAV_CHUNK_ID: &[u8; 4] = b"nxPV";
/// A mark is at most this many bytes (it is JSON of a few facts).
pub const MAX_MARK_BYTES: usize = 4096;

/// The facts a mark states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntheticMark {
    pub schema: String,
    /// Always true: the output is AI generated or AI transformed.
    pub ai_generated: bool,
    /// For example `text`, `speech`, `transcript`, `image` or `video`.
    pub media: String,
    /// The generator, for example `nexus-engine 2.9.0`.
    pub generator: String,
    /// The model id, for example `openai/whisper-tiny`.
    pub model: String,
    /// SHA-256 of the model file(s) when known, else empty.
    pub model_sha256: String,
    /// The backend id, for example `candle-whisper`.
    pub backend: String,
    /// RFC 3339 UTC time of creation.
    pub created_utc: String,
    /// SHA-256 of the payload before the mark was embedded.
    pub payload_sha256: String,
    /// Ed25519 signature over the mark without this field (`media_signing.rs`);
    /// absent on marks made before signing existed or when no key could be used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<crate::media_signing::MarkSignature>,
}

impl SyntheticMark {
    pub fn new(
        media: &str,
        model: &str,
        model_sha256: &str,
        backend: &str,
        created_utc: &str,
        payload: &[u8],
    ) -> Self {
        Self {
            schema: MARK_SCHEMA.into(),
            ai_generated: true,
            media: media.into(),
            generator: format!("nexus-engine {}", env!("CARGO_PKG_VERSION")),
            model: model.into(),
            model_sha256: model_sha256.into(),
            backend: backend.into(),
            created_utc: created_utc.into(),
            payload_sha256: sha256_hex(payload),
            signature: None,
        }
    }

    /// The bytes the signature covers: the mark serialised without the signature.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = self.clone();
        c.signature = None;
        c.to_bytes()
    }

    /// Signs the mark in place.
    pub fn sign_with(&mut self, key: &crate::media_signing::SigningKey) {
        self.signature = None;
        let sig = key.sign(&self.canonical_bytes());
        self.signature = Some(sig);
    }

    /// The signature verdict of this mark: unsigned, valid, or invalid (with the reason).
    pub fn signature_status(&self) -> SignatureStatus {
        match &self.signature {
            None => SignatureStatus::Unsigned,
            Some(sig) => match crate::media_signing::verify(sig, &self.canonical_bytes()) {
                Ok(key_id) => SignatureStatus::Valid {
                    key_id,
                    public_key: sig.public_key.clone(),
                },
                Err(reason) => SignatureStatus::Invalid(reason),
            },
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        // Serialising a flat struct of strings cannot fail.
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Parses and validates a mark found in a file.
    fn from_bytes(b: &[u8]) -> Result<Self, &'static str> {
        if b.len() > MAX_MARK_BYTES {
            return Err("mark-too-large");
        }
        let m: SyntheticMark = serde_json::from_slice(b).map_err(|_| "mark-malformed")?;
        if m.schema != MARK_SCHEMA || !m.ai_generated {
            return Err("mark-schema-or-flag-invalid");
        }
        Ok(m)
    }
}

/// The signature verdict of a mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStatus {
    Unsigned,
    /// Valid for the key it carries; whether that is this installation's key is the caller's check.
    Valid {
        key_id: String,
        public_key: String,
    },
    Invalid(&'static str),
}

/// SHA-256 as lower-case hex.
pub fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// The container format of a payload, from its first bytes (never the name).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadFormat {
    Wav,
    Png,
    /// Animated GIF (UNX-RUN-10 video output, 2026-12-08).
    Gif,
    Text,
}

/// Sniffs the format. Text means valid UTF-8 without NUL bytes.
pub fn sniff_format(b: &[u8]) -> Option<PayloadFormat> {
    if b.len() >= 12 && &b[0..4] == b"RIFF" && &b[8..12] == b"WAVE" {
        Some(PayloadFormat::Wav)
    } else if b.len() >= 8 && b[0..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        Some(PayloadFormat::Png)
    } else if b.len() >= 13 && (&b[0..6] == b"GIF89a" || &b[0..6] == b"GIF87a") {
        Some(PayloadFormat::Gif)
    } else if std::str::from_utf8(b).is_ok() && !b.contains(&0) {
        Some(PayloadFormat::Text)
    } else {
        None
    }
}

// ---- PNG -------------------------------------------------------------------

fn crc32(data: &[u8]) -> u32 {
    // Bitwise CRC-32 (IEEE), used by PNG chunks. Small inputs only (a mark).
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

pub(crate) fn png_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut c = Vec::with_capacity(12 + body.len());
    c.extend_from_slice(&(body.len() as u32).to_be_bytes());
    let mut crc_in = Vec::with_capacity(4 + body.len());
    crc_in.extend_from_slice(kind);
    crc_in.extend_from_slice(body);
    c.extend_from_slice(&crc_in);
    c.extend_from_slice(&crc32(&crc_in).to_be_bytes());
    c
}

/// Inserts `tEXt AIGenerated=true` and `tEXt NexusProvenance=<json>` before `IEND`.
fn embed_png(png: &[u8], mark: &SyntheticMark) -> Result<Vec<u8>, &'static str> {
    // Find IEND by walking the chunks (bounds-checked, CWE-125).
    let mut pos = 8usize;
    let mut iend = None;
    while pos + 12 <= png.len() {
        let len = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
        let end = pos
            .checked_add(12)
            .and_then(|v| v.checked_add(len))
            .ok_or("png-chunk-length-invalid")?;
        if end > png.len() {
            return Err("png-chunk-runs-past-end");
        }
        if &png[pos + 4..pos + 8] == b"IEND" {
            iend = Some(pos);
            break;
        }
        pos = end;
    }
    let iend = iend.ok_or("png-has-no-iend")?;
    let mut text_flag = Vec::new();
    text_flag.extend_from_slice(b"AIGenerated\0true");
    let mut text_mark = Vec::new();
    text_mark.extend_from_slice(PNG_KEYWORD.as_bytes());
    text_mark.push(0);
    text_mark.extend_from_slice(&mark.to_bytes());
    let mut out = Vec::with_capacity(png.len() + text_flag.len() + text_mark.len() + 24);
    out.extend_from_slice(&png[..iend]);
    out.extend_from_slice(&png_chunk(b"tEXt", &text_flag));
    out.extend_from_slice(&png_chunk(b"tEXt", &text_mark));
    out.extend_from_slice(&png[iend..]);
    Ok(out)
}

fn read_png(png: &[u8]) -> Result<SyntheticMark, &'static str> {
    let mut pos = 8usize;
    while pos + 12 <= png.len() {
        let len = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
        let end = pos
            .checked_add(12)
            .and_then(|v| v.checked_add(len))
            .ok_or("png-chunk-length-invalid")?;
        if end > png.len() {
            return Err("png-chunk-runs-past-end");
        }
        if &png[pos + 4..pos + 8] == b"tEXt" {
            let body = &png[pos + 8..pos + 8 + len];
            if let Some(nul) = body.iter().position(|b| *b == 0) {
                if &body[..nul] == PNG_KEYWORD.as_bytes() {
                    return SyntheticMark::from_bytes(&body[nul + 1..]);
                }
            }
        }
        pos = end;
    }
    Err("no-mark")
}

// ---- WAV -------------------------------------------------------------------

/// Appends a `nxPV` chunk and a `LIST/INFO` chunk (`ICMT`, `ISFT`) and fixes the RIFF size.
fn embed_wav(wav: &[u8], mark: &SyntheticMark) -> Result<Vec<u8>, &'static str> {
    if wav.len() < 12 || wav.len() > u32::MAX as usize - 8192 {
        return Err("wav-size-invalid");
    }
    let mut out = wav.to_vec();
    let push_chunk = |out: &mut Vec<u8>, id: &[u8; 4], body: &[u8]| {
        out.extend_from_slice(id);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(body);
        if body.len() % 2 == 1 {
            out.push(0); // RIFF chunks are word aligned
        }
    };
    // A RIFF file must have an even length before another chunk is appended.
    if out.len() % 2 == 1 {
        out.push(0);
    }
    push_chunk(&mut out, WAV_CHUNK_ID, &mark.to_bytes());
    let mut info = Vec::new();
    info.extend_from_slice(b"INFO");
    for (id, text) in [
        (b"ICMT", "AI-generated audio (EU AI Act Art. 50 mark)"),
        (b"ISFT", mark.generator.as_str()),
    ] {
        info.extend_from_slice(id);
        let mut t = text.as_bytes().to_vec();
        t.push(0);
        info.extend_from_slice(&(t.len() as u32).to_le_bytes());
        info.extend_from_slice(&t);
        if t.len() % 2 == 1 {
            info.push(0);
        }
    }
    push_chunk(&mut out, b"LIST", &info);
    let riff_size = (out.len() - 8) as u32;
    out[4..8].copy_from_slice(&riff_size.to_le_bytes());
    Ok(out)
}

fn read_wav(wav: &[u8]) -> Result<SyntheticMark, &'static str> {
    let mut pos = 12usize;
    while pos + 8 <= wav.len() {
        let len =
            u32::from_le_bytes([wav[pos + 4], wav[pos + 5], wav[pos + 6], wav[pos + 7]]) as usize;
        let body_start = pos + 8;
        let body_end = body_start
            .checked_add(len)
            .ok_or("wav-chunk-length-invalid")?;
        if body_end > wav.len() {
            return Err("wav-chunk-runs-past-end");
        }
        if &wav[pos..pos + 4] == WAV_CHUNK_ID {
            return SyntheticMark::from_bytes(&wav[body_start..body_end]);
        }
        pos = body_end + (len % 2);
    }
    Err("no-mark")
}

// ---- GIF (UNX-RUN-10, 2026-12-08) -----------------------------------------------
//
// The mark rides in an application extension `NEXUSMRK` + `1.0` (data sub-blocks of at most 255 bytes) followed by a
// comment extension with the plain-language label, inserted right after the global colour table. Viewers skip
// unknown extensions. The file must be GIF89a (extensions need it).

const GIF_APP_ID: &[u8; 11] = b"NEXUSMRK1.0";

/// Length of the header, logical screen descriptor and global colour table (checked against the file).
fn gif_prefix_len(gif: &[u8]) -> Result<usize, &'static str> {
    if gif.len() < 13 || &gif[0..6] != b"GIF89a" {
        return Err("gif-not-89a");
    }
    let packed = gif[10];
    let gct = if packed & 0x80 != 0 {
        3usize << ((packed & 0x07) + 1)
    } else {
        0
    };
    let end = 13 + gct;
    if end > gif.len() {
        return Err("gif-truncated");
    }
    Ok(end)
}

fn push_sub_blocks(out: &mut Vec<u8>, data: &[u8]) {
    for c in data.chunks(255) {
        out.push(c.len() as u8);
        out.extend_from_slice(c);
    }
    out.push(0);
}

fn embed_gif(gif: &[u8], mark: &SyntheticMark) -> Result<Vec<u8>, &'static str> {
    let at = gif_prefix_len(gif)?;
    let mut ext = vec![0x21, 0xFF, 11];
    ext.extend_from_slice(GIF_APP_ID);
    push_sub_blocks(&mut ext, &mark.to_bytes());
    ext.extend_from_slice(&[0x21, 0xFE]);
    push_sub_blocks(&mut ext, b"AI-generated video (EU AI Act Art. 50 mark)");
    let mut out = Vec::with_capacity(gif.len() + ext.len());
    out.extend_from_slice(&gif[..at]);
    out.extend_from_slice(&ext);
    out.extend_from_slice(&gif[at..]);
    Ok(out)
}

/// Reads sub-blocks from `pos`; returns (data, position after the terminator). Bounded by `MAX_MARK_BYTES`.
fn read_sub_blocks(
    gif: &[u8],
    mut pos: usize,
    keep: bool,
) -> Result<(Vec<u8>, usize), &'static str> {
    let mut data = Vec::new();
    loop {
        let n = *gif.get(pos).ok_or("gif-truncated")? as usize;
        pos += 1;
        if n == 0 {
            return Ok((data, pos));
        }
        let end = pos.checked_add(n).ok_or("gif-truncated")?;
        if end > gif.len() {
            return Err("gif-truncated");
        }
        if keep {
            if data.len() + n > MAX_MARK_BYTES {
                return Err("mark-too-large");
            }
            data.extend_from_slice(&gif[pos..end]);
        }
        pos = end;
    }
}

fn read_gif(gif: &[u8]) -> Result<SyntheticMark, &'static str> {
    let mut pos = gif_prefix_len(gif)?;
    // Walk the extensions before the first image (the mark is written there); stop at an image or the trailer.
    while let Some(&b) = gif.get(pos) {
        if b != 0x21 {
            break;
        }
        let label = *gif.get(pos + 1).ok_or("gif-truncated")?;
        if label == 0xFF
            && gif.get(pos + 2) == Some(&11)
            && gif.get(pos + 3..pos + 14) == Some(&GIF_APP_ID[..])
        {
            let (data, _) = read_sub_blocks(gif, pos + 14, true)?;
            return SyntheticMark::from_bytes(&data);
        }
        let (_, next) = read_sub_blocks(gif, pos + 2, false)?;
        pos = next;
    }
    Err("no-mark")
}

// ---- text ------------------------------------------------------------------

/// Text carries its mark in the sidecar and in the API answer only; the
/// bytes of the text are returned unchanged so that it stays usable.
fn read_text_unmarked() -> Result<SyntheticMark, &'static str> {
    Err("no-embedded-mark-for-text")
}

// ---- public API ---------------------------------------------------------------

/// The result of marking one output.
#[derive(Debug, Clone)]
pub struct MarkedOutput {
    /// The bytes to write (PNG, WAV and GIF: with the embedded mark; text: unchanged).
    pub bytes: Vec<u8>,
    /// The sidecar JSON text (`<file>.provenance.json`).
    pub sidecar: String,
    pub mark: SyntheticMark,
    /// True when the mark is inside the file itself.
    pub embedded: bool,
    /// SHA-256 of `bytes`.
    pub output_sha256: String,
}

/// Marks one output without a signature. `payload` must already be a valid WAV, PNG, GIF or UTF-8 text.
pub fn mark_output(
    payload: &[u8],
    media: &str,
    model: &str,
    model_sha256: &str,
    backend: &str,
    created_utc: &str,
) -> Result<MarkedOutput, &'static str> {
    mark_output_signed(
        payload,
        media,
        model,
        model_sha256,
        backend,
        created_utc,
        None,
    )
}

/// Marks one output and signs the mark with the installation key when one is given.
pub fn mark_output_signed(
    payload: &[u8],
    media: &str,
    model: &str,
    model_sha256: &str,
    backend: &str,
    created_utc: &str,
    signer: Option<&crate::media_signing::SigningKey>,
) -> Result<MarkedOutput, &'static str> {
    let fmt = sniff_format(payload).ok_or("unknown-payload-format")?;
    let mut mark = SyntheticMark::new(media, model, model_sha256, backend, created_utc, payload);
    if let Some(k) = signer {
        mark.sign_with(k);
    }
    let (bytes, embedded) = match fmt {
        PayloadFormat::Png => (embed_png(payload, &mark)?, true),
        PayloadFormat::Wav => (embed_wav(payload, &mark)?, true),
        PayloadFormat::Gif => (embed_gif(payload, &mark)?, true),
        PayloadFormat::Text => (payload.to_vec(), false),
    };
    let output_sha256 = sha256_hex(&bytes);
    let sidecar = sidecar_json(&mark, embedded, &bytes, false)?;
    Ok(MarkedOutput {
        bytes,
        sidecar,
        mark,
        embedded,
        output_sha256,
    })
}

/// Builds the sidecar JSON that binds `mark` to the final file `bytes` (their SHA-256).
/// `c2pa` says whether the file also carries a signed C2PA manifest (UNX-SEC-08).
pub fn sidecar_json(
    mark: &SyntheticMark,
    embedded: bool,
    bytes: &[u8],
    c2pa: bool,
) -> Result<String, &'static str> {
    let limitations = if c2pa {
        "the NEXUS mark is metadata, removable by re-encoding; the file also carries a C2PA manifest signed by this installation's local certificate (untrusted until its root is on a trust list; see docs/features/c2pa-content-credentials.md)"
    } else {
        "metadata only; removable by re-encoding; the Ed25519 signature is a tamper seal by this installation's key, not a C2PA manifest (see docs/features/real-media-production.md)"
    };
    serde_json::to_string_pretty(&json!({
        "schema": "nexus-provenance-sidecar/1",
        "mark": mark,
        "embedded_in_file": embedded,
        "output_sha256": sha256_hex(bytes),
        "c2pa_manifest": c2pa,
        "limitations": limitations,
    }))
    .map_err(|_| "sidecar-serialise-failed")
}

/// Reads the mark embedded in a file.
pub fn read_mark(bytes: &[u8]) -> Result<SyntheticMark, &'static str> {
    match sniff_format(bytes) {
        Some(PayloadFormat::Png) => read_png(bytes),
        Some(PayloadFormat::Wav) => read_wav(bytes),
        Some(PayloadFormat::Gif) => read_gif(bytes),
        Some(PayloadFormat::Text) => read_text_unmarked(),
        None => Err("unknown-payload-format"),
    }
}

/// The parts of a file that marking added, as byte ranges in order, and whether a C2PA manifest is there as well.
fn added_parts(bytes: &[u8]) -> Result<(Vec<std::ops::Range<usize>>, bool), &'static str> {
    let (mut cut, mut c2pa) = (Vec::new(), false);
    match sniff_format(bytes) {
        Some(PayloadFormat::Png) => {
            let mut pos = 8usize;
            while let Some(head) = bytes.get(pos..pos + 8) {
                let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
                let end = pos
                    .checked_add(12)
                    .and_then(|v| v.checked_add(len))
                    .filter(|e| *e <= bytes.len());
                let end = end.ok_or("png-chunk-runs-past-end")?;
                let body = &bytes[pos + 8..end - 4];
                let ours = &head[4..] == b"tEXt"
                    && (body == b"AIGenerated\0true"
                        || body
                            .strip_prefix(PNG_KEYWORD.as_bytes())
                            .is_some_and(|r| r.first() == Some(&0)));
                let manifest = &head[4..] == b"caBX";
                c2pa |= manifest;
                if ours || manifest {
                    cut.push(pos..end);
                }
                pos = end;
            }
        }
        Some(PayloadFormat::Wav) => {
            let (mut pos, mut after_mark) = (12usize, false);
            while let Some(head) = bytes.get(pos..pos + 8) {
                let len = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
                let end = pos
                    .checked_add(8)
                    .and_then(|v| v.checked_add(len))
                    .filter(|e| *e <= bytes.len());
                let end = (end.ok_or("wav-chunk-runs-past-end")? + len % 2).min(bytes.len());
                let (mark, manifest) = (&head[..4] == WAV_CHUNK_ID, &head[..4] == b"C2PA");
                c2pa |= manifest;
                // The plain-language label is the LIST chunk right behind the mark; another LIST is the sound's own.
                if mark || manifest || (after_mark && &head[..4] == b"LIST") {
                    cut.push(pos..end);
                }
                after_mark = mark;
                pos = end;
            }
        }
        Some(PayloadFormat::Gif) => {
            let (mut pos, mut after_mark) = (gif_prefix_len(bytes)?, false);
            while bytes.get(pos) == Some(&0x21) {
                let label = *bytes.get(pos + 1).ok_or("gif-truncated")?;
                let mark = label == 0xFF && bytes.get(pos + 3..pos + 14) == Some(&GIF_APP_ID[..]);
                let manifest =
                    label == 0xFF && bytes.get(pos + 3..pos + 11) == Some(&b"C2PA_GIF"[..]);
                let (_, end) = read_sub_blocks(bytes, pos + 2, false)?;
                c2pa |= manifest;
                if mark || manifest || (after_mark && label == 0xFE) {
                    cut.push(pos..end);
                }
                after_mark = mark;
                pos = end;
            }
        }
        _ => {}
    }
    Ok((cut, c2pa))
}

/// Does `mark` belong to the content of this file? A signature covers the mark alone, and the mark names the SHA-256 of
/// the content before it was marked; so the added parts are taken out and what is left is compared.
/// @returns `Some(true)` or `Some(false)`; `None` when a C2PA manifest is in the file as well and the rest differs,
/// because the manifest writer may have moved other bytes.
/// Security: without this, a genuine mark copied into another picture counted as intact (CWE-345, CWE-354).
pub fn content_matches(bytes: &[u8], mark: &SyntheticMark) -> Option<bool> {
    // A file that cannot be taken apart is not the file that was marked.
    let Ok((cut, c2pa)) = added_parts(bytes) else {
        return Some(false);
    };
    let mut rest = Vec::with_capacity(bytes.len());
    let mut from = 0;
    for part in &cut {
        rest.extend_from_slice(&bytes[from..part.start]);
        from = part.end;
    }
    rest.extend_from_slice(&bytes[from..]);
    let same = |b: &[u8]| sha256_hex(b) == mark.payload_sha256;
    let mut ok = same(&rest);
    if !ok && !cut.is_empty() && sniff_format(&rest) == Some(PayloadFormat::Wav) {
        // Marking wrote the new length into the RIFF head, and filled an odd length up with one zero byte.
        let mut tries = vec![rest.clone()];
        if rest.last() == Some(&0) {
            tries.push(rest[..rest.len() - 1].to_vec());
        }
        ok = tries.iter_mut().any(|t| {
            let size = (t.len() - 8) as u32;
            // Some encoders do not count the filling byte.
            [size, size.saturating_sub(1)].iter().any(|n| {
                t[4..8].copy_from_slice(&n.to_le_bytes());
                same(t)
            })
        });
    }
    if ok || !c2pa {
        Some(ok)
    } else {
        None
    }
}

/// Checks a file against its sidecar: the digest of the file must equal the
/// sidecar's `output_sha256`, and an embedded mark (when the sidecar says there
/// is one) must equal the sidecar's mark.
pub fn verify_sidecar(
    file_bytes: &[u8],
    sidecar_json: &str,
) -> Result<SyntheticMark, &'static str> {
    let v: serde_json::Value =
        serde_json::from_str(sidecar_json).map_err(|_| "sidecar-malformed")?;
    let digest = v
        .get("output_sha256")
        .and_then(|d| d.as_str())
        .ok_or("sidecar-digest-missing")?;
    if digest != sha256_hex(file_bytes) {
        return Err("output-digest-mismatch");
    }
    let mark: SyntheticMark =
        serde_json::from_value(v.get("mark").cloned().ok_or("sidecar-mark-missing")?)
            .map_err(|_| "sidecar-mark-malformed")?;
    if v.get("embedded_in_file")
        .and_then(|b| b.as_bool())
        .unwrap_or(false)
        && read_mark(file_bytes)? != mark
    {
        return Err("embedded-mark-differs");
    }
    Ok(mark)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny_wav() -> Vec<u8> {
        let data = [0u8, 0, 1, 0, 2, 0, 3, 0];
        let mut w = Vec::new();
        w.extend_from_slice(b"RIFF");
        w.extend_from_slice(&(36 + data.len() as u32).to_le_bytes());
        w.extend_from_slice(b"WAVEfmt ");
        w.extend_from_slice(&16u32.to_le_bytes());
        w.extend_from_slice(&1u16.to_le_bytes());
        w.extend_from_slice(&1u16.to_le_bytes());
        w.extend_from_slice(&16000u32.to_le_bytes());
        w.extend_from_slice(&32000u32.to_le_bytes());
        w.extend_from_slice(&2u16.to_le_bytes());
        w.extend_from_slice(&16u16.to_le_bytes());
        w.extend_from_slice(b"data");
        w.extend_from_slice(&(data.len() as u32).to_le_bytes());
        w.extend_from_slice(&data);
        w
    }

    fn tiny_png() -> Vec<u8> {
        let mut p = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
        p.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
        p.extend_from_slice(&png_chunk(b"IDAT", &[0x78, 0x01, 0x01, 0, 0, 0xFF, 0xFF]));
        p.extend_from_slice(&png_chunk(b"IEND", &[]));
        p
    }

    #[test]
    fn crc32_matches_the_known_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn a_wav_is_marked_in_the_file_and_the_riff_size_stays_correct() {
        let w = tiny_wav();
        let m = mark_output(
            &w,
            "speech",
            "test/model",
            "",
            "test-backend",
            "2026-11-28T00:00:00Z",
        )
        .unwrap();
        assert!(m.embedded);
        assert_eq!(&m.bytes[0..4], b"RIFF");
        let riff = u32::from_le_bytes([m.bytes[4], m.bytes[5], m.bytes[6], m.bytes[7]]) as usize;
        assert_eq!(riff, m.bytes.len() - 8);
        let read = read_mark(&m.bytes).unwrap();
        assert_eq!(read, m.mark);
        assert!(read.ai_generated);
        assert_eq!(read.payload_sha256, sha256_hex(&w));
        // The original data chunk is untouched and still first.
        assert!(m.bytes.windows(4).any(|x| x == b"data"));
        verify_sidecar(&m.bytes, &m.sidecar).unwrap();
    }

    /// UIX-38: a genuine mark in a file that it was not made for, or in a changed file, is told apart.
    #[test]
    fn a_mark_belongs_to_one_content_only() {
        let mark =
            |b: &[u8]| mark_output(b, "image", "m", "", "t", "2026-12-26T00:00:00Z").unwrap();
        // A sound with an odd number of bytes and without the filling byte: marking adds one.
        let mut odd = tiny_wav();
        odd.push(7);
        for at in [4usize, 40] {
            let n = u32::from_le_bytes(odd[at..at + 4].try_into().unwrap()) + 1;
            odd[at..at + 4].copy_from_slice(&n.to_le_bytes());
        }
        let gif = b"GIF89a\x01\0\x01\0\0\0\0\x21\xFE\x02hi\0\x2C\0\0\0\0\x01\0\x01\0\0\x02\0\x3B"
            .to_vec();
        for payload in [tiny_png(), tiny_wav(), odd, gif] {
            let m = mark(&payload);
            assert_eq!(content_matches(&m.bytes, &m.mark), Some(true));
            // One changed byte of the content: byte 44 is before the mark in PNG and WAV; in a GIF the mark is in front.
            let at = if payload.starts_with(b"GIF") {
                m.bytes.len() - 3
            } else {
                44
            };
            let mut changed = m.bytes.clone();
            changed[at] ^= 1;
            assert_eq!(content_matches(&changed, &m.mark), Some(false));
            assert_eq!(
                content_matches(&m.bytes[..m.bytes.len() - 1], &m.mark),
                Some(false),
                "cut off"
            );
        }
        // The mark of one picture, copied into another one.
        let mut other = tiny_png();
        let iend = other.len() - 12;
        other.splice(iend..iend, png_chunk(b"tIME", &[1; 7]));
        let copied = embed_png(&other, &mark(&tiny_png()).mark).unwrap();
        let read = read_mark(&copied).unwrap();
        assert_eq!(content_matches(&copied, &read), Some(false));
        // Text is not changed by marking.
        let t = mark(b"hello");
        assert_eq!(content_matches(b"hello", &t.mark), Some(true));
        assert_eq!(content_matches(b"hallo", &t.mark), Some(false));
    }

    #[test]
    fn a_png_gets_ai_generated_text_chunks_with_valid_crcs() {
        let p = tiny_png();
        let m = mark_output(
            &p,
            "image",
            "test/model",
            "ab",
            "test-backend",
            "2026-11-28T00:00:00Z",
        )
        .unwrap();
        assert!(m.embedded);
        assert_eq!(read_mark(&m.bytes).unwrap(), m.mark);
        // The file still ends with IEND and every chunk CRC is valid.
        let mut pos = 8;
        let mut kinds = Vec::new();
        while pos + 12 <= m.bytes.len() {
            let len = u32::from_be_bytes([
                m.bytes[pos],
                m.bytes[pos + 1],
                m.bytes[pos + 2],
                m.bytes[pos + 3],
            ]) as usize;
            let crc_in = &m.bytes[pos + 4..pos + 8 + len];
            let crc = u32::from_be_bytes([
                m.bytes[pos + 8 + len],
                m.bytes[pos + 9 + len],
                m.bytes[pos + 10 + len],
                m.bytes[pos + 11 + len],
            ]);
            assert_eq!(crc, crc32(crc_in));
            kinds.push(String::from_utf8_lossy(&m.bytes[pos + 4..pos + 8]).to_string());
            pos += 12 + len;
        }
        assert_eq!(kinds, vec!["IHDR", "IDAT", "tEXt", "tEXt", "IEND"]);
        assert!(m.bytes.windows(16).any(|w| w == b"AIGenerated\0true"));
    }

    #[test]
    fn text_is_unchanged_and_marked_by_sidecar_only() {
        let m = mark_output(
            b"once upon a time",
            "text",
            "m",
            "",
            "b",
            "2026-11-28T00:00:00Z",
        )
        .unwrap();
        assert!(!m.embedded);
        assert_eq!(m.bytes, b"once upon a time");
        assert_eq!(verify_sidecar(&m.bytes, &m.sidecar).unwrap(), m.mark);
    }

    #[test]
    fn a_changed_output_fails_sidecar_verification() {
        let mut m =
            mark_output(&tiny_wav(), "speech", "m", "", "b", "2026-11-28T00:00:00Z").unwrap();
        let last = m.bytes.len() - 1;
        m.bytes[last] ^= 1;
        assert_eq!(
            verify_sidecar(&m.bytes, &m.sidecar),
            Err("output-digest-mismatch")
        );
    }

    #[test]
    fn hostile_files_are_refused_without_panicking() {
        assert_eq!(
            mark_output(&[0xFF, 0xFE, 0x00, 0x01], "text", "m", "", "b", "t").unwrap_err(),
            "unknown-payload-format"
        );
        // A PNG whose chunk length runs past the end.
        let mut p = tiny_png();
        p[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(mark_output(&p, "image", "m", "", "b", "t").is_err());
        assert!(read_mark(&p).is_err());
        // A WAV whose chunk length runs past the end.
        let mut w = tiny_wav();
        let n = w.len();
        w.extend_from_slice(b"nxPV");
        w.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(read_mark(&w).is_err());
        let _ = n;
        // A mark with the flag false is refused.
        assert!(SyntheticMark::from_bytes(br#"{"schema":"nexus-synthetic-mark/1","ai_generated":false,"media":"","generator":"","model":"","model_sha256":"","backend":"","created_utc":"","payload_sha256":""}"#).is_err());
    }

    #[test]
    fn a_signed_mark_survives_embedding_and_any_edit_invalidates_it() {
        let d = std::env::temp_dir().join(format!("nexus_prov_sign_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let key = crate::media_signing::SigningKey::load_or_create(&d).unwrap();
        let wav = tiny_wav();
        let m = mark_output_signed(
            &wav,
            "speech",
            "voice",
            "",
            "piper",
            "2026-11-28T00:00:00Z",
            Some(&key),
        )
        .unwrap();
        let read = read_mark(&m.bytes).unwrap();
        assert_eq!(
            read, m.mark,
            "the embedded mark equals the sidecar mark, signature included"
        );
        assert!(matches!(
            read.signature_status(),
            SignatureStatus::Valid { .. }
        ));
        // Edits to any signed field invalidate the signature.
        for edit in [
            |m: &mut SyntheticMark| m.model = "other".into(),
            |m: &mut SyntheticMark| m.created_utc = "2000-01-01T00:00:00Z".into(),
            |m: &mut SyntheticMark| m.payload_sha256 = "0".repeat(64),
            |m: &mut SyntheticMark| m.media = "image".into(),
        ] {
            let mut t = read.clone();
            edit(&mut t);
            assert!(
                matches!(
                    t.signature_status(),
                    SignatureStatus::Invalid("signature-invalid")
                ),
                "{:?}",
                t.signature_status()
            );
        }
        // Stripping the signature is visible as `unsigned`, not as valid.
        let mut stripped = read.clone();
        stripped.signature = None;
        assert_eq!(stripped.signature_status(), SignatureStatus::Unsigned);
        // An unsigned mark (no key) still round-trips.
        let u = mark_output(&wav, "speech", "voice", "", "piper", "2026-11-28T00:00:00Z").unwrap();
        assert_eq!(
            read_mark(&u.bytes).unwrap().signature_status(),
            SignatureStatus::Unsigned
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
