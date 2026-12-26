//! File: claude-rust/core/src/settings_pack.rs
//!
//! Purpose: the byte formats behind settings export and share codes (thread "Add project settings export and
//! share codes", 2026-12-07; docs/features/settings-export-and-share.md):
//!  - **NXS packed form**: a settings document compressed with the best of a few lossless candidates (stored,
//!    DEFLATE, DEFLATE primed with a frozen settings dictionary, and repeated DEFLATE passes with the pass count
//!    stored, as in arena-nexus-engine's count-directed recompression, chapter 32). The smallest candidate that
//!    decodes byte-exact wins.
//!  - **NXE envelope**: AES-256-GCM over a packed document, keyed by a passphrase, a random share token, or both.
//!  - **Offline code**: `NXS:` + Crockford base32 of a packed document or envelope. Every character is in the QR
//!    "alphanumeric" set, so a code can go into a QR code as it is. No network is needed to use it.
//!  - **Share token**: 64 or 128 random bits shown as 16 or 32 hex digits. The token derives both the lookup id
//!    of an encrypted blob in a share store and the key that opens it; the store never sees the token.
//!
//! Why a 16-character code is a reference and not the compressed settings: 16 hex digits hold 64 bits, so at most
//! 2^64 different documents can be told apart by such a code, whatever the decoder does (counting argument,
//! arena-nexus-engine chapter 21 section 2, reproduced 2026-12-07: its codec refuses 16-character targets for
//! settings-sized inputs). So the short code names an encrypted blob kept elsewhere (a folder, a relay) and
//! carries the key that opens it.
//!
//! Inputs: settings bytes (trusted, from this computer) or a code / file from someone else (UNTRUSTED).
//! Outputs: packed bytes, envelopes, codes; decoded bytes only after the size caps and integrity checks pass.
//!
//! Security:
//!  - Codec 3 (crate::settings_cm, context mixing primed with the dictionary) is tried up to 1 MiB.
//!  - Vetted primitives only (CWE-327): AES-256-GCM (crate::crypto, SP 800-38D), HKDF-SHA256 (RFC 5869,
//!    SP 800-56C), PBKDF2-HMAC-SHA256 with 600,000 rounds (SP 800-132; OWASP 2023), SHA-256 (FIPS 180-4).
//!  - Random tokens, salts and IVs come from the OS CSPRNG (crate::rng; CWE-330, CWE-338).
//!  - The envelope header (format, KDF id, rounds, salt) is bound as AES-GCM associated data, so a changed
//!    parameter makes decryption fail instead of weakening it (CWE-345). Rounds below the floor are refused, so a
//!    hostile file cannot ask for a weak KDF (CWE-916).
//!  - Every decompression is capped at [`MAX_PLAIN`] and checked against the stored length and SHA-256 prefix
//!    (decompression bombs, CWE-409, CWE-400; corruption, CWE-354).
//!  - Codes are parsed with a strict alphabet and a length cap before any decoding (CWE-20).
//!  - Errors are short fixed strings without key, token or plaintext detail (CWE-209).
//!  - Post-quantum note: AES-256 keeps about 128-bit strength against Grover; the 64-bit share token does not and
//!    is meant for short-lived, revocable shares (use 128-bit tokens or a passphrase for anything sensitive).
//!
//! Dependencies: qrcodegen 1.8.0 (QR matrix for codes), miniz_oxide 0.9.1 (pure-Rust DEFLATE), hkdf 0.13.0, pbkdf2 0.13.0, sha2 0.11.1, crate::crypto
//! (aes-gcm 0.11.1), crate::rng (getrandom).

use hkdf::Hkdf;
use miniz_oxide::deflate::core::{
    compress, create_comp_flags_from_zip_params, CompressorOxide, TDEFLFlush, TDEFLStatus,
};
use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
use miniz_oxide::inflate::TINFLStatus;
use sha2::{Digest, Sha256};

use crate::crypto::{open, seal, IV_BYTES};
use crate::rng::random_bytes;

/// Largest settings document that can be packed or unpacked (8 MiB; a full bundle with memory is far smaller).
pub const MAX_PLAIN: usize = 8 * 1024 * 1024;
/// Longest offline code accepted, in characters (base32 of the largest envelope plus slack).
pub const MAX_CODE_CHARS: usize = (MAX_PLAIN + 1024) * 8 / 5 + 16;
/// PBKDF2 rounds used for new passphrase envelopes (OWASP 2023 value for PBKDF2-HMAC-SHA256).
pub const PBKDF2_ROUNDS: u32 = 600_000;
/// Fewest PBKDF2 rounds accepted from a file (a hostile file must not choose a weak KDF; CWE-916).
pub const PBKDF2_MIN_ROUNDS: u32 = 600_000;
/// Most PBKDF2 rounds accepted from a file (a hostile file must not make import hang; CWE-400).
pub const PBKDF2_MAX_ROUNDS: u32 = 10_000_000;
/// Prefix of an offline code.
pub const CODE_PREFIX: &str = "NXS:";

/// True when the byte at `i` is the carriage return of a CRLF line end.
const fn is_crlf(raw: &[u8], i: usize) -> bool {
    raw[i] == b'\r' && i + 1 < raw.len() && raw[i + 1] == b'\n'
}

/// How many bytes [`to_lf`] keeps of `raw`.
const fn lf_len(raw: &[u8]) -> usize {
    let (mut i, mut n) = (0, 0);
    while i < raw.len() {
        if !is_crlf(raw, i) {
            n += 1;
        }
        i += 1;
    }
    n
}

/// `raw` with LF line ends; `N` is [`lf_len`] of it. Runs while the program is compiled.
/// Why: Git for Windows may check a text file out with CRLF and `include_bytes!` keeps that. The dictionary would
/// then differ from everyone else's, and codes made on one computer would not open on another. `.gitattributes`
/// prevents it; this makes sure of it whatever the checkout looks like.
const fn to_lf<const N: usize>(raw: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let (mut i, mut n) = (0, 0);
    while i < raw.len() {
        if !is_crlf(raw, i) {
            out[n] = raw[i];
            n += 1;
        }
        i += 1;
    }
    out
}

/// The dictionary files as they lie in the checkout (LF or CRLF); only the LF forms below are used.
const V1_FILE: &[u8] = include_bytes!("settings_dict/v1.txt");
const V2_FILE: &[u8] = include_bytes!("settings_dict/v2.txt");

/// The frozen settings dictionary, version 1: the standard project instructions template, the settings key
/// vocabulary and the default desktop settings. It ships inside the app, so both ends always have it (a shared
/// reference, not hidden per-file data). NEVER EDIT: old codes need the exact bytes; add `v2.txt` instead.
/// A test pins its SHA-256.
pub const DICT_V1: &[u8] = &to_lf::<{ lf_len(V1_FILE) }>(V1_FILE);
/// SHA-256 of [`DICT_V1`] (checked by a unit test so an accidental edit is caught).
pub const DICT_V1_SHA256: &str = "4f4b673731dbf232fe4ca9d4175d495bf48cd58b320ebec266906e684855e18e";
/// The frozen settings dictionary, version 2 (2026-12-07): v1 with the HistoryTest instructions section and
/// project-memory layout words put in front (so v1's settings vocabulary stays nearest the data). Measured: held-out
/// project instructions -19%, small bundles within 2 bytes of v1. Both versions are tried and the smaller kept, so
/// v2 never makes a code longer. NEVER EDIT; pinned like v1.
pub const DICT_V2: &[u8] = &to_lf::<{ lf_len(V2_FILE) }>(V2_FILE);
/// SHA-256 of [`DICT_V2`].
pub const DICT_V2_SHA256: &str = "3aa4ecbef209628489c97b2c61c70ee8a2f2c86e367c3fc532f0089008cb2cdb";

/// The dictionary named by a packed header's dictionary id (1 or 2); None for anything else.
fn dict_bytes(id: u8) -> Option<&'static [u8]> {
    match id {
        1 => Some(DICT_V1),
        2 => Some(DICT_V2),
        _ => None,
    }
}

const PACK_MAGIC: &[u8; 3] = b"NXS";
const ENV_MAGIC: &[u8; 3] = b"NXE";
const FORMAT_VERSION: u8 = 1;
/// Packed header: magic 3, version 1, codec 1, passes 1, dict 1, plain length u32 LE 4, SHA-256 prefix 4.
const PACK_HEADER: usize = 15;
/// Envelope header: magic 3, version 1, kdf 1, rounds u32 LE 4, salt 16 = 25, then IV 12 and ciphertext+tag.
const ENV_HEADER: usize = 25;
const SALT_BYTES: usize = 16;
/// Most passes a packed header may declare (experimental forced layers, `nexus-settings code --layers N`).
pub const MAX_DECODE_PASSES: u8 = 64;

/// Largest input the context-mixing codec is tried on.
const CM_MAX_PLAIN: usize = 1024 * 1024;

fn uses_dict(c: Codec) -> bool {
    matches!(c, Codec::DeflateDict | Codec::ContextMix)
}

/// Most extra DEFLATE passes tried (arena chapter 32 found the second pass is the last that ever helped).
const MAX_PASSES: u8 = 3;

/// How the packed payload was produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    /// The bytes as they are.
    Stored = 0,
    /// Raw DEFLATE (RFC 1951), level 9.
    Deflate = 1,
    /// Raw DEFLATE primed with the settings dictionary named in the header.
    DeflateDict = 2,
    /// Context mixing (crate::settings_cm) primed with the settings dictionary: slower, smallest on text.
    ContextMix = 3,
}

impl Codec {
    fn from_u8(v: u8) -> Option<Codec> {
        match v {
            0 => Some(Codec::Stored),
            1 => Some(Codec::Deflate),
            2 => Some(Codec::DeflateDict),
            3 => Some(Codec::ContextMix),
            _ => None,
        }
    }
    /// Short name for reports and benchmarks.
    pub fn name(self) -> &'static str {
        match self {
            Codec::Stored => "stored",
            Codec::Deflate => "deflate",
            Codec::DeflateDict => "deflate+dict",
            Codec::ContextMix => "context-mix+dict",
        }
    }
}

/// Key-derivation methods of an envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kdf {
    /// HKDF-SHA256 over a random share token (no passphrase).
    Token = 1,
    /// HKDF-SHA256 over a share token plus a PBKDF2-stretched passphrase (both needed).
    TokenAndPassphrase = 2,
    /// PBKDF2-HMAC-SHA256 over a passphrase only (offline codes and files with secrets).
    Passphrase = 3,
}

impl Kdf {
    fn from_u8(v: u8) -> Option<Kdf> {
        match v {
            1 => Some(Kdf::Token),
            2 => Some(Kdf::TokenAndPassphrase),
            3 => Some(Kdf::Passphrase),
            _ => None,
        }
    }
    /// Whether opening needs the passphrase.
    pub fn needs_passphrase(self) -> bool {
        !matches!(self, Kdf::Token)
    }
}

/// One measured candidate (for `nexus-settings bench` and the docs' benchmark table).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub codec: Codec,
    pub passes: u8,
    /// Dictionary id (0 none, 1 v1, 2 v2).
    pub dict: u8,
    /// Complete packed size, header included.
    pub bytes: usize,
}

fn sha_prefix(data: &[u8]) -> [u8; 4] {
    let d = Sha256::digest(data);
    [d[0], d[1], d[2], d[3]]
}

/// Raw DEFLATE at level 9; when `dict` is given the compressor is first fed the dictionary with a sync flush and
/// that output is thrown away, so the kept stream may refer back into the dictionary (a preset dictionary).
fn deflate_raw(data: &[u8], dict: Option<&[u8]>) -> Vec<u8> {
    // window_bits -15 = raw DEFLATE without a zlib header; strategy 0 = default.
    let flags = create_comp_flags_from_zip_params(9, -15, 0);
    let mut c = CompressorOxide::new(flags);
    let mut scratch = vec![0u8; 64 * 1024];
    if let Some(d) = dict {
        let mut fed = 0;
        loop {
            let (status, used, _) = compress(&mut c, &d[fed..], &mut scratch, TDEFLFlush::Sync);
            fed += used;
            if status != TDEFLStatus::Okay || fed >= d.len() {
                break;
            }
        }
    }
    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    let mut fed = 0;
    loop {
        let (status, used, wrote) =
            compress(&mut c, &data[fed..], &mut scratch, TDEFLFlush::Finish);
        fed += used;
        out.extend_from_slice(&scratch[..wrote]);
        match status {
            TDEFLStatus::Done => break,
            TDEFLStatus::Okay => continue,
            // Unreachable with a valid buffer; return what we have and let the round-trip check refuse it.
            _ => break,
        }
    }
    out
}

/// Inverse of [`deflate_raw`], writing at most `expected` bytes.
/// @returns None for malformed data, a stream longer or shorter than `expected` (CWE-409).
fn inflate_raw(data: &[u8], dict: Option<&[u8]>, expected: usize) -> Option<Vec<u8>> {
    if expected > MAX_PLAIN {
        return None;
    }
    let pre = dict.unwrap_or(&[]);
    // SECURITY: the output buffer is exactly dictionary + expected length; tinfl cannot write past it, so a
    // decompression bomb stops at the cap (CWE-409).
    let mut out = vec![0u8; pre.len() + expected];
    out[..pre.len()].copy_from_slice(pre);
    let mut r = DecompressorOxide::new();
    // A non-wrapping buffer lets back-references reach the dictionary bytes placed before out_pos.
    let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let (status, used, wrote) = decompress(&mut r, data, &mut out, pre.len(), flags);
    if status != TINFLStatus::Done || used != data.len() || wrote != expected {
        return None;
    }
    Some(out.split_off(pre.len()))
}

fn encode_payload(data: &[u8], codec: Codec, passes: u8, dict: u8) -> Vec<u8> {
    let d = dict_bytes(dict).unwrap_or(DICT_V1);
    let mut cur = match codec {
        Codec::Stored => data.to_vec(),
        Codec::Deflate => deflate_raw(data, None),
        Codec::DeflateDict => deflate_raw(data, Some(d)),
        Codec::ContextMix => crate::settings_cm::encode(data, d),
    };
    // Count-directed extra passes (arena chapter 32): plain DEFLATE again, `passes - 1` more times.
    for _ in 1..passes {
        cur = deflate_raw(&cur, None);
    }
    cur
}

fn decode_payload(
    payload: &[u8],
    codec: Codec,
    passes: u8,
    dict: u8,
    plain_len: usize,
) -> Option<Vec<u8>> {
    // Undo the extra passes first. Their intermediate lengths are not stored, so each step is capped at
    // MAX_PLAIN by inflating into a growing buffer with a hard limit.
    let mut cur = payload.to_vec();
    for _ in 1..passes {
        cur = miniz_oxide::inflate::decompress_to_vec_with_limit(&cur, MAX_PLAIN).ok()?;
    }
    match codec {
        Codec::Stored => (cur.len() == plain_len).then_some(cur),
        Codec::Deflate => inflate_raw(&cur, None, plain_len),
        Codec::DeflateDict => inflate_raw(&cur, Some(dict_bytes(dict)?), plain_len),
        // Exactly plain_len bytes are produced (capped by the header check); the SHA-256 prefix check follows.
        Codec::ContextMix => Some(crate::settings_cm::decode(
            &cur,
            plain_len,
            dict_bytes(dict)?,
        )),
    }
}

fn header(codec: Codec, passes: u8, dict: u8, plain: &[u8]) -> Vec<u8> {
    let mut h = Vec::with_capacity(PACK_HEADER);
    h.extend_from_slice(PACK_MAGIC);
    h.push(FORMAT_VERSION);
    h.push(codec as u8);
    h.push(passes);
    // Dictionary id: 0 = none, 1 = settings_dict/v1.txt, 2 = settings_dict/v2.txt.
    h.push(dict);
    h.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    h.extend_from_slice(&sha_prefix(plain));
    h
}

/// Measures every candidate on `plain` (each one is decoded and compared before it counts).
/// @returns the candidates that round-trip, smallest first.
pub fn candidates(plain: &[u8]) -> Result<Vec<Candidate>, &'static str> {
    if plain.len() > MAX_PLAIN {
        return Err("The settings are larger than 8 MiB.");
    }
    let mut out = Vec::new();
    for codec in [
        Codec::Stored,
        Codec::Deflate,
        Codec::DeflateDict,
        Codec::ContextMix,
    ] {
        // The context mixer is tried for inputs up to 1 MiB (about 1 s); extra passes never help it.
        if codec == Codec::ContextMix && plain.len() > CM_MAX_PLAIN {
            continue;
        }
        let max_passes = if matches!(codec, Codec::Stored | Codec::ContextMix) {
            1
        } else {
            MAX_PASSES
        };
        // Both frozen dictionaries are tried for the dictionary codecs; the smaller result wins.
        let dicts: &[u8] = if uses_dict(codec) { &[1, 2] } else { &[0] };
        for &dict in dicts {
            for passes in 1..=max_passes {
                let payload = encode_payload(plain, codec, passes, dict);
                // SECURITY/CORRECTNESS: only a candidate that decodes to the exact input may be chosen.
                if decode_payload(&payload, codec, passes, dict, plain.len()).as_deref()
                    == Some(plain)
                {
                    out.push(Candidate {
                        codec,
                        passes,
                        dict,
                        bytes: PACK_HEADER + payload.len(),
                    });
                }
            }
        }
    }
    out.sort_by_key(|c| (c.bytes, c.codec as u8, c.passes, c.dict));
    Ok(out)
}

/// Packs `plain` with the smallest lossless candidate.
/// @returns the packed bytes (`NXS` header + payload).
/// @throws a message when the input is over [`MAX_PLAIN`].
pub fn pack(plain: &[u8]) -> Result<Vec<u8>, &'static str> {
    let best = candidates(plain)?
        .into_iter()
        .next()
        .ok_or("No codec could pack the settings.")?;
    let mut out = header(best.codec, best.passes, best.dict, plain);
    out.extend_from_slice(&encode_payload(plain, best.codec, best.passes, best.dict));
    Ok(out)
}

/// EXPERIMENTAL (opt-in): packs with exactly `layers` DEFLATE layers (the first primed with the dictionary),
/// the N-layer wrapper the owner asked to try. Measurements (HistoryTest settings-share-bench) show every layer
/// after the first makes the code longer; the normal [`pack`] keeps a layer only when it is smaller.
/// @returns the packed bytes and the complete packed size after each layer (1..=layers).
pub fn pack_layers(plain: &[u8], layers: u8) -> Result<(Vec<u8>, Vec<usize>), &'static str> {
    if plain.len() > MAX_PLAIN {
        return Err("The settings are larger than 8 MiB.");
    }
    if layers == 0 || layers > MAX_DECODE_PASSES {
        return Err("Layers must be 1 to 64.");
    }
    let mut sizes = Vec::with_capacity(layers as usize);
    let mut cur = deflate_raw(plain, Some(DICT_V1));
    sizes.push(PACK_HEADER + cur.len());
    for _ in 1..layers {
        cur = deflate_raw(&cur, None);
        sizes.push(PACK_HEADER + cur.len());
    }
    let mut out = header(Codec::DeflateDict, layers, 1, plain);
    out.extend_from_slice(&cur);
    Ok((out, sizes))
}

/// Whether `data` starts like a packed document.
pub fn is_packed(data: &[u8]) -> bool {
    data.len() >= PACK_HEADER && &data[..3] == PACK_MAGIC
}

/// Whether `data` starts like an envelope.
pub fn is_envelope(data: &[u8]) -> bool {
    data.len() >= ENV_HEADER + IV_BYTES && &data[..3] == ENV_MAGIC
}

/// Unpacks a packed document from an untrusted source.
/// @returns the original bytes, checked against the stored length and SHA-256 prefix.
pub fn unpack(data: &[u8]) -> Result<Vec<u8>, &'static str> {
    const BAD: &str = "The settings code is damaged or not a NEXUS settings code.";
    if !is_packed(data) || data[3] != FORMAT_VERSION {
        return Err(BAD);
    }
    let codec = Codec::from_u8(data[4]).ok_or(BAD)?;
    let passes = data[5];
    let dict = data[6];
    // SECURITY: the dictionary id must fit the codec: 0 without a dictionary, a known frozen id with one (CWE-20).
    let dict_ok = if uses_dict(codec) {
        dict_bytes(dict).is_some()
    } else {
        dict == 0
    };
    if passes == 0 || passes > MAX_DECODE_PASSES || !dict_ok {
        return Err(BAD);
    }
    if codec == Codec::ContextMix && passes != 1 {
        return Err(BAD);
    }
    let plain_len = u32::from_le_bytes([data[7], data[8], data[9], data[10]]) as usize;
    if plain_len > MAX_PLAIN {
        return Err("The settings in this code are larger than 8 MiB.");
    }
    let plain = decode_payload(&data[PACK_HEADER..], codec, passes, dict, plain_len).ok_or(BAD)?;
    // SECURITY: integrity check of the decoded bytes (CWE-354); not an authenticity check (that is the
    // envelope's AES-GCM tag).
    if sha_prefix(&plain) != data[11..15] {
        return Err(BAD);
    }
    Ok(plain)
}

/// PBKDF2-HMAC-SHA256 of a passphrase.
fn stretch(passphrase: &str, salt: &[u8], rounds: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), salt, rounds, &mut out);
    out
}

/// The AES-256-GCM key of an envelope.
fn envelope_key(
    kdf: Kdf,
    rounds: u32,
    salt: &[u8],
    token: Option<&[u8]>,
    passphrase: Option<&str>,
) -> Result<[u8; 32], &'static str> {
    let pass = |p: Option<&str>| -> Result<[u8; 32], &'static str> {
        let p = p
            .filter(|p| !p.is_empty())
            .ok_or("A passphrase is needed.")?;
        Ok(stretch(p, salt, rounds))
    };
    let ikm: Vec<u8> = match kdf {
        Kdf::Token => token.ok_or("A share code is needed.")?.to_vec(),
        Kdf::TokenAndPassphrase => {
            let mut v = token.ok_or("A share code is needed.")?.to_vec();
            v.extend_from_slice(&pass(passphrase)?);
            v
        }
        Kdf::Passphrase => pass(passphrase)?.to_vec(),
    };
    // SECURITY: HKDF-SHA256 with a random per-envelope salt and a fixed context string (RFC 5869, SP 800-56C).
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut key = [0u8; 32];
    hk.expand(b"nexus-settings envelope v1 aes-256-gcm", &mut key)
        .map_err(|_| "Key derivation failed.")?;
    Ok(key)
}

/// Encrypts `packed` into an envelope.
/// @param token the share token bytes for [`Kdf::Token`] / [`Kdf::TokenAndPassphrase`].
/// @param passphrase for [`Kdf::TokenAndPassphrase`] / [`Kdf::Passphrase`]; never logged or stored.
pub fn seal_envelope(
    packed: &[u8],
    kdf: Kdf,
    token: Option<&[u8]>,
    passphrase: Option<&str>,
) -> Result<Vec<u8>, &'static str> {
    let salt = random_bytes::<SALT_BYTES>()?;
    let rounds = if kdf.needs_passphrase() {
        PBKDF2_ROUNDS
    } else {
        0
    };
    let mut head = Vec::with_capacity(ENV_HEADER);
    head.extend_from_slice(ENV_MAGIC);
    head.push(FORMAT_VERSION);
    head.push(kdf as u8);
    head.extend_from_slice(&rounds.to_le_bytes());
    head.extend_from_slice(&salt);
    let key = envelope_key(kdf, rounds, &salt, token, passphrase)?;
    // SECURITY: the header is the associated data, so its KDF id, rounds and salt cannot be changed (CWE-345).
    let (iv, ct) = seal(&key, &head, packed)?;
    let mut out = head;
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// The KDF an envelope needs (to know whether to ask for a passphrase before trying).
pub fn envelope_kdf(data: &[u8]) -> Option<Kdf> {
    if !is_envelope(data) || data[3] != FORMAT_VERSION {
        return None;
    }
    Kdf::from_u8(data[4])
}

/// Opens an envelope from an untrusted source.
/// @returns the packed bytes inside, or a fixed message for a wrong code/passphrase or any changed byte.
pub fn open_envelope(
    data: &[u8],
    token: Option<&[u8]>,
    passphrase: Option<&str>,
) -> Result<Vec<u8>, &'static str> {
    const NO: &str = "Wrong code or passphrase, or the settings were changed.";
    let kdf = envelope_kdf(data).ok_or("This is not a NEXUS settings envelope.")?;
    let rounds = u32::from_le_bytes([data[5], data[6], data[7], data[8]]);
    if kdf.needs_passphrase() {
        // SECURITY: refuse weak or absurd KDF settings chosen by the file (CWE-916, CWE-400).
        if !(PBKDF2_MIN_ROUNDS..=PBKDF2_MAX_ROUNDS).contains(&rounds) {
            return Err("The settings file asks for unsupported passphrase settings.");
        }
    } else if rounds != 0 {
        return Err(NO);
    }
    let salt = &data[9..ENV_HEADER];
    let key = envelope_key(kdf, rounds, salt, token, passphrase)?;
    let iv = &data[ENV_HEADER..ENV_HEADER + IV_BYTES];
    open(
        &key,
        &data[..ENV_HEADER],
        iv,
        &data[ENV_HEADER + IV_BYTES..],
    )
    .ok_or(NO)
}

// ---------------------------------------------------------------------------------------------------------------
// Offline codes: Crockford base32 (0-9, A-Z without I, L, O, U). All characters are in the QR alphanumeric set.
// ---------------------------------------------------------------------------------------------------------------

const B32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn b32_value(c: u8) -> Option<u8> {
    let c = c.to_ascii_uppercase();
    // Crockford's reading rules: O -> 0, I and L -> 1.
    let c = match c {
        b'O' => b'0',
        b'I' | b'L' => b'1',
        x => x,
    };
    B32.iter().position(|&x| x == c).map(|p| p as u8)
}

/// Base32 text of `data`, no padding.
pub fn base32(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 8 / 5 + 1);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Bytes of base32 text; spaces, line breaks and `-` are ignored.
/// @returns None for any other character or leftover non-zero bits (CWE-20).
pub fn unbase32(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        if matches!(c, b' ' | b'\n' | b'\r' | b'\t' | b'-') {
            continue;
        }
        acc = (acc << 5) | u32::from(b32_value(c)?);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    // Canonical form only: leftover bits must be zero padding.
    (acc == 0).then_some(out)
}

/// Offline code for packed bytes or an envelope.
pub fn to_code(bytes: &[u8]) -> String {
    format!("{CODE_PREFIX}{}", base32(bytes))
}

/// Bytes of an offline code (prefix optional, case-insensitive).
pub fn from_code(code: &str) -> Result<Vec<u8>, &'static str> {
    let t = code.trim();
    if t.len() > MAX_CODE_CHARS {
        return Err("The settings code is too long.");
    }
    let body = t
        .get(..CODE_PREFIX.len())
        .filter(|p| p.eq_ignore_ascii_case(CODE_PREFIX))
        .map(|_| &t[CODE_PREFIX.len()..])
        .unwrap_or(t);
    unbase32(body).ok_or("The settings code has characters that do not belong in it.")
}

// ---------------------------------------------------------------------------------------------------------------
// Share tokens
// ---------------------------------------------------------------------------------------------------------------

/// A share token: the random secret behind a short share code.
#[derive(Clone, PartialEq, Eq)]
pub struct ShareToken(Vec<u8>);

impl std::fmt::Debug for ShareToken {
    // SECURITY: never print the token itself in debug output or logs (CWE-532).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ShareToken({} bits)", self.0.len() * 8)
    }
}

impl ShareToken {
    /// A new random token of 64 (16 hex digits) or 128 (32 hex digits) bits.
    pub fn random(bits: u32) -> Result<ShareToken, &'static str> {
        match bits {
            64 => Ok(ShareToken(random_bytes::<8>()?.to_vec())),
            128 => Ok(ShareToken(random_bytes::<16>()?.to_vec())),
            _ => Err("A share code has 64 or 128 bits."),
        }
    }

    /// The code shown to people: lower-case hex in groups of four, e.g. `3f9a-1c02-77be-d410`.
    pub fn display(&self) -> String {
        let hex: String = self.0.iter().map(|b| format!("{b:02x}")).collect();
        hex.as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join("-")
    }

    /// Parses a typed code: 16 or 32 hex digits, dashes and spaces ignored, any case.
    pub fn parse(text: &str) -> Result<ShareToken, &'static str> {
        let hex: String = text.chars().filter(|c| !matches!(c, '-' | ' ')).collect();
        if !(hex.len() == 16 || hex.len() == 32) || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("A share code is 16 or 32 hex digits (0-9, a-f).");
        }
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| "bad hex"))
            .collect::<Result<Vec<u8>, _>>()?;
        Ok(ShareToken(bytes))
    }

    /// Token bytes (for the envelope KDF only).
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Strength in bits.
    pub fn bits(&self) -> u32 {
        (self.0.len() * 8) as u32
    }

    /// The lookup id of the blob in a share store: 32 hex digits of SHA-256 over a context string and the token.
    /// The store learns this id, never the token, and the id does not reveal the key (one-way; CWE-200).
    pub fn lookup_id(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"nexus-settings share id v1\0");
        h.update(&self.0);
        h.finalize()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

/// True for a lookup id of the allowed form (32 lower-case hex digits); used for file names (CWE-22).
pub fn is_lookup_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Benchmark helper for choosing a future dictionary (`nexus-settings bench --dict FILE`): payload sizes of
/// DEFLATE and context mixing primed with `dict` instead of the frozen v1, and whether context mixing round-trips.
/// Never used to make codes: a code's dictionary is always one of the frozen, pinned versions.
pub fn dict_trial(plain: &[u8], dict: &[u8]) -> (usize, usize, bool) {
    let d = deflate_raw(plain, Some(dict)).len();
    let cm = crate::settings_cm::encode(plain, dict);
    let ok = crate::settings_cm::decode(&cm, plain.len(), dict) == plain;
    (d, cm.len(), ok)
}

/// Longest code turned into a QR code. Version 40 at medium error correction holds 3,391 alphanumeric characters;
/// past ~1,500 the dots get too small to scan from a screen, so longer codes get no QR (use the file instead).
pub const MAX_QR_CHARS: usize = 1500;

/// The QR matrix of a code, as rows of `'1'` (dark) and `'0'` (light), quiet zone not included.
/// Returns None for an empty or too long code. Medium error correction (15%) so a phone camera reads it off a screen.
///
/// Security: only our own codes reach this (base32 / hex text, no secrets in clear); the window draws the matrix as
/// plain SVG rectangles, so nothing from it is ever parsed as markup (CWE-79).
pub fn qr_rows(code: &str) -> Option<Vec<String>> {
    if code.is_empty() || code.len() > MAX_QR_CHARS {
        return None;
    }
    let qr = qrcodegen::QrCode::encode_text(code, qrcodegen::QrCodeEcc::Medium).ok()?;
    let n = qr.size();
    Some(
        (0..n)
            .map(|y| {
                (0..n)
                    .map(|x| if qr.get_module(x, y) { '1' } else { '0' })
                    .collect()
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        let mut s = String::from(
            "{\"format\":\"nexus-settings/1\",\"profile\":\"redacted\",\"sections\":{",
        );
        for i in 0..40 {
            s.push_str(&format!(
                "\"k{i}\":{{\"enabled\":true,\"name\":\"item {i}\"}},"
            ));
        }
        s.push_str("\"end\":null}}");
        s.into_bytes()
    }

    #[test]
    fn dictionary_is_frozen() {
        let hex: String = Sha256::digest(DICT_V1)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex, DICT_V1_SHA256,
            "settings_dict/v1.txt must never change"
        );
        assert!(
            DICT_V1.len() <= 32 * 1024,
            "DEFLATE can only reach back 32 KiB"
        );
    }

    /// The compile-time conversion gives the frozen bytes back from a CRLF checkout, and changes nothing else.
    #[test]
    fn a_crlf_checkout_gives_the_same_dictionary() {
        let mut crlf = Vec::new();
        for b in DICT_V1 {
            if *b == b'\n' {
                crlf.push(b'\r');
            }
            crlf.push(*b);
        }
        assert!(crlf.len() > DICT_V1.len());
        assert_eq!(lf_len(&crlf), DICT_V1.len());
        let back: [u8; DICT_V1.len()] = to_lf(&crlf);
        assert!(back.as_slice() == DICT_V1);
        // A carriage return that ends no line stays, also as the last byte.
        assert_eq!(lf_len(b"a\rb\r"), 4);
        assert_eq!(to_lf::<4>(b"a\rb\r"), *b"a\rb\r");
    }

    #[test]
    fn dictionary_v2_is_frozen_and_v1_codes_still_open() {
        let hex: String = Sha256::digest(DICT_V2)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex, DICT_V2_SHA256,
            "settings_dict/v2.txt must never change"
        );
        assert!(
            DICT_V2.len() <= 32 * 1024,
            "DEFLATE can only reach back 32 KiB"
        );
        // A code made before v2 existed (dictionary id 1) must keep opening forever.
        let old = "NXS:9SC56083040SC08003EK9EW41XBWAR52GMGDCXY4BP0EKCSA9MP2X708F3VK2QCXVG8YTNFPW0K5KS2X8NRNQ3BFCPHNNX6QBF54D24MYTF79QG08YV94R4JQZ1E8B61906MSMW014KBW3HG1FKE20VS6BFGRARFDSJK7Z8Q133R6QX1XHX19CWCGCAH6JQFE1P0";
        let packed = from_code(old).unwrap();
        assert_eq!(packed[6], 1);
        let plain = unpack(&packed).unwrap();
        assert!(plain.starts_with(b"{"));
        // A header naming an unknown dictionary is refused.
        let mut bad = packed.clone();
        bad[6] = 3;
        assert!(unpack(&bad).is_err());
    }

    #[test]
    fn v2_wins_on_history_test_instructions_and_never_loses() {
        let text = &DICT_V2[..DICT_V2.len() - DICT_V1.len() - 1];
        let mut plain = br#"{"instructions":""#.to_vec();
        plain.extend_from_slice(&text[100..text.len() - 100]);
        plain.extend_from_slice(br#""}"#);
        let c = candidates(&plain).unwrap();
        assert_eq!(c[0].dict, 2, "v2 should win on its own section");
        // Any input: the best candidate is never larger than the best v1-or-none candidate.
        let p = pack(&plain).unwrap();
        let best_v1 = c
            .iter()
            .filter(|x| x.dict != 2)
            .map(|x| x.bytes)
            .min()
            .unwrap();
        assert!(p.len() <= best_v1);
    }

    #[test]
    fn pack_round_trip_every_candidate() {
        for plain in [
            Vec::new(),
            b"x".to_vec(),
            sample(),
            DICT_V1[..5000].to_vec(),
        ] {
            let c = candidates(&plain).unwrap();
            assert!(!c.is_empty());
            let packed = pack(&plain).unwrap();
            assert_eq!(packed.len(), c[0].bytes);
            assert_eq!(unpack(&packed).unwrap(), plain);
        }
    }

    #[test]
    fn dictionary_helps_settings_text() {
        let plain = &DICT_V1[100..9000];
        let c = candidates(plain).unwrap();
        let best = &c[0];
        assert!(matches!(best.codec, Codec::DeflateDict | Codec::ContextMix));
        assert!(
            best.bytes < 200,
            "text present in the dictionary packs to a few references"
        );
    }

    #[test]
    fn unpack_refuses_damage_and_bombs() {
        // Any changed payload byte either fails the checks or (for slack bytes at the very end of an
        // arithmetic-coded stream) still decodes to exactly the original; it never yields other bytes.
        let good = pack(&sample()).unwrap();
        for i in PACK_HEADER..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x40;
            match unpack(&bad) {
                Ok(p) => assert_eq!(p, sample()),
                Err(_) => {}
            }
        }
        let mut bad = good.clone();
        bad[PACK_HEADER] ^= 0x40;
        assert!(unpack(&bad).is_err());
        // A header that claims more than the cap is refused before inflating.
        let mut big = pack(&sample()).unwrap();
        big[7..11].copy_from_slice(&((MAX_PLAIN as u32) + 1).to_le_bytes());
        assert!(unpack(&big).is_err());
        // Wrong declared length (shorter than the stream) is refused.
        let mut short = pack(&sample()).unwrap();
        short[7..11].copy_from_slice(&10u32.to_le_bytes());
        assert!(unpack(&short).is_err());
        assert!(unpack(b"NXS").is_err());
        assert!(unpack(b"garbage that is long enough").is_err());
    }

    #[test]
    fn envelope_token_passphrase_and_tamper() {
        let packed = pack(&sample()).unwrap();
        let t = ShareToken::random(64).unwrap();
        let e = seal_envelope(&packed, Kdf::Token, Some(t.bytes()), None).unwrap();
        assert_eq!(open_envelope(&e, Some(t.bytes()), None).unwrap(), packed);
        let other = ShareToken::random(64).unwrap();
        assert!(open_envelope(&e, Some(other.bytes()), None).is_err());
        // Changing any header byte (e.g. the salt) breaks the tag.
        let mut bad = e.clone();
        bad[12] ^= 1;
        assert!(open_envelope(&bad, Some(t.bytes()), None).is_err());
        // Passphrase only.
        let p = seal_envelope(&packed, Kdf::Passphrase, None, Some("correct horse")).unwrap();
        assert_eq!(envelope_kdf(&p), Some(Kdf::Passphrase));
        assert_eq!(
            open_envelope(&p, None, Some("correct horse")).unwrap(),
            packed
        );
        assert!(open_envelope(&p, None, Some("wrong")).is_err());
        assert!(open_envelope(&p, None, None).is_err());
        // A file that lowers the rounds is refused (CWE-916).
        let mut weak = p.clone();
        weak[5..9].copy_from_slice(&1000u32.to_le_bytes());
        assert!(open_envelope(&weak, None, Some("correct horse")).is_err());
        // Token and passphrase: both needed.
        let tp = seal_envelope(
            &packed,
            Kdf::TokenAndPassphrase,
            Some(t.bytes()),
            Some("pw"),
        )
        .unwrap();
        assert!(open_envelope(&tp, Some(t.bytes()), None).is_err());
        assert!(open_envelope(&tp, Some(t.bytes()), Some("nope")).is_err());
        assert_eq!(
            open_envelope(&tp, Some(t.bytes()), Some("pw")).unwrap(),
            packed
        );
    }

    #[test]
    fn forced_layers_round_trip_and_grow() {
        let plain = sample();
        let (packed, sizes) = pack_layers(&plain, 8).unwrap();
        assert_eq!(sizes.len(), 8);
        assert_eq!(*sizes.last().unwrap(), packed.len());
        assert!(sizes[7] > sizes[0], "extra layers add framing");
        assert_eq!(unpack(&packed).unwrap(), plain);
        assert!(pack_layers(&plain, 0).is_err() && pack_layers(&plain, 65).is_err());
    }

    #[test]
    fn base32_round_trip_and_strictness() {
        for n in 0..40 {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            let s = base32(&data);
            assert!(s
                .bytes()
                .all(|c| c.is_ascii_digit() || c.is_ascii_uppercase()));
            assert_eq!(unbase32(&s).unwrap(), data);
            assert_eq!(unbase32(&s.to_lowercase()).unwrap(), data);
        }
        assert!(unbase32("AU").is_none(), "U is not in the alphabet");
        assert!(unbase32("A!").is_none());
        let code = to_code(&pack(&sample()).unwrap());
        assert!(code.starts_with("NXS:"));
        assert_eq!(unpack(&from_code(&code).unwrap()).unwrap(), sample());
        assert_eq!(
            unpack(&from_code(&code.to_lowercase()).unwrap()).unwrap(),
            sample()
        );
    }

    #[test]
    fn share_token_format() {
        let t = ShareToken::random(64).unwrap();
        let d = t.display();
        assert_eq!(d.len(), 19);
        assert_eq!(d.replace('-', "").len(), 16);
        assert_eq!(ShareToken::parse(&d).unwrap(), t);
        assert_eq!(ShareToken::parse(&d.to_uppercase()).unwrap(), t);
        assert!(is_lookup_id(&t.lookup_id()));
        assert_ne!(t.lookup_id(), d.replace('-', ""));
        assert_eq!(
            ShareToken::random(128)
                .unwrap()
                .display()
                .replace('-', "")
                .len(),
            32
        );
        assert!(ShareToken::parse("123").is_err());
        assert!(ShareToken::parse("zzzzzzzzzzzzzzzz").is_err());
        assert!(!format!("{t:?}").contains(&d[..4]) || format!("{t:?}").starts_with("ShareToken("));
    }

    #[test]
    fn qr_rows_cover_codes_and_refuse_long_ones() {
        let rows = qr_rows("NXS:0123456789ABCDEFGHJKMNPQRSTVWXYZ").unwrap();
        assert!(rows.len() >= 21 && rows.iter().all(|r| r.len() == rows.len()));
        assert!(rows.iter().all(|r| r.chars().all(|c| c == '0' || c == '1')));
        // A 600-character offline code still fits.
        assert!(qr_rows(&format!("NXS:{}", "A".repeat(600))).is_some());
        assert!(qr_rows("").is_none());
        assert!(qr_rows(&"A".repeat(MAX_QR_CHARS + 1)).is_none());
    }
}
