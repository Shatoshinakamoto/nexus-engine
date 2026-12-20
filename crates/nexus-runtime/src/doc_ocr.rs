// =============================================================================
// Security references in this file: CWE-209, NIST SC-39, CWE-426, CWE-427, CWE-400, CWE-409, CWE-88, CWE-117 (cited in the comments below).
//
// File: crates/nexus-runtime/src/doc_ocr.rs
// Purpose: NTI-104 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md, study docs/research/nti47-ocr-study.md):
//          scanned-PDF OCR fallback for `nexus-docconv`. A PDF page without a text layer used to make the whole
//          conversion fail with `docconv-needs-ocr`. Now:
//            1. HELPER side (feature `docconv`, inside the imprisoned CPU-parser helper, after seccomp): for the
//               pages anydoc names, take the largest image on each page straight out of the PDF (no renderer:
//               JPEG passes through, 8-bit or 1-bit Flate/raw pixels become a grey PNG), plus the text-layer
//               Markdown of every page; all of it goes back in the helper's JSON answer.
//            2. PARENT side (always compiled; never parses a document byte): for each page image, run Tesseract 5
//               as a separate, hardened child process (image on stdin, text on stdout) and stitch the pages back
//               together in order, each OCR page marked `<!-- page N: OCR (tesseract) -->`.
// Inputs:  helper - the untrusted PDF bytes (already capped by doc_convert); parent - the helper's answer
//          (untrusted data, re-validated) and the Tesseract program found by `OcrTool::from_env`.
// Outputs: helper - `PageText` / `OcrImage` / `OcrSkip` lists; parent - the stitched Markdown or a refusal code.
// Trust boundary: page images come from an untrusted document and go to a third-party image decoder (Leptonica
//          inside Tesseract). That decoder never runs in the runtime: Tesseract is a child process with
//          no-new-privs, die-with-parent, a seccomp filter denying the whole network family and every file
//          delete/rename/link/mkdir/truncate/chmod/chown call plus ptrace (isolation::OCR_TOOL_DENIED), best-effort
//          user+network namespaces, RLIMIT_FSIZE 0 (it cannot write a single byte to any file), RLIMIT_AS 2 GiB,
//          RLIMIT_CPU 120 s, an empty environment (only OMP_THREAD_LIMIT), cwd `/`, a wall-clock kill, and a
//          capped stdout. Its stderr is discarded (it can echo input names, CWE-209).
// Security controls:
//   - UNX-SR-07 / NIST SC-39: no image or PDF byte is parsed in the runtime; pixel unpacking happens in the
//     imprisoned helper, decoding in the jailed Tesseract.
//   - CWE-426 / CWE-427: the Tesseract path is absolute (NEXUS_TESSERACT_BIN) or one of two fixed system paths;
//     PATH is never searched.
//   - CWE-400 / CWE-409: page count, pixel count, decompressed bytes, per-image and total encoded bytes, OCR time
//     and OCR output are all capped; a page over a cap is named in the output (`skipped: <reason>`), never
//     dropped silently.
//   - CWE-88: the OCR language comes from a fixed allow-list syntax (`[a-z_]{3,16}` joined by `+`).
//   - CWE-117 / CWE-150: OCR text has control characters removed before it reaches the Markdown.
// Dependencies: pdf-inspector =1.27.2 and lopdf =0.45.0 (already in the lock through anydoc; helper side only),
//          miniz_oxide (zlib for PNG, already a runtime dependency), base64 (already a runtime dependency).
// =============================================================================

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Converter id written when at least one page was read by OCR (no `+`: the documents note sanitiser strips it).
pub const CONVERTER_ID_OCR: &str = "anydoc-0.2.5-nexus-1-ocr-tesseract";
/// Most pages the helper prepares for OCR in one document.
pub const MAX_OCR_IMAGES: usize = 300;
/// Largest encoded page image (bytes).
pub const MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;
/// Largest total of encoded page images in one answer (bytes; base64 adds a third).
pub const MAX_IMAGES_TOTAL: usize = 24 * 1024 * 1024;
/// Largest page image in pixels (a 600 dpi A3 page is about 70 M).
pub const MAX_PIXELS: u64 = 80_000_000;
/// Largest OCR text per page (bytes).
pub const MAX_OCR_TEXT: usize = 1024 * 1024;
/// Wall-clock limit per page.
pub const PAGE_TIMEOUT: Duration = Duration::from_secs(120);
/// Environment variable: absolute path of the Tesseract program.
pub const BIN_ENV: &str = "NEXUS_TESSERACT_BIN";
/// Environment variable: `off` / `0` turns the OCR fallback off.
pub const SWITCH_ENV: &str = "NEXUS_DOCCONV_OCR";
/// Environment variable: Tesseract language(s), e.g. `eng` or `eng+deu` (default `eng`).
pub const LANG_ENV: &str = "NEXUS_DOCCONV_OCR_LANG";
/// Fixed places searched when [`BIN_ENV`] is not set (never PATH).
pub const SYSTEM_PATHS: &[&str] = &["/usr/bin/tesseract", "/usr/local/bin/tesseract"];

/// Text-layer Markdown of one page (1-based page number).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageText {
    pub page: u32,
    pub markdown: String,
}

/// One page image for OCR.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OcrImage {
    pub page: u32,
    /// `png`, `jpeg` or `tiff` (CCITT G4 wrapped, not decoded).
    pub format: String,
    /// Standard base64 of the encoded image.
    pub data: String,
}

/// A page that needs OCR but has no image NEXUS can hand to Tesseract, with a fixed reason code.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OcrSkip {
    pub page: u32,
    pub reason: String,
}

// =============================================================================
// Helper side (feature `docconv`): runs inside the imprisoned helper only
// =============================================================================

/// What [`collect_pages`] returns: `(page texts, page images, skipped pages)`.
pub type CollectedPages = (Vec<PageText>, Vec<OcrImage>, Vec<OcrSkip>);

/// Collects, for an imprisoned helper, the per-page text and the page images of the pages that need OCR.
///
/// # Parameters
/// - `bytes`: the PDF (untrusted, already capped by the caller).
/// - `ocr_pages`: 1-based pages anydoc named as needing OCR.
///
/// # Returns
/// `(texts, images, skipped)`; `Err(code)` with a fixed code when the PDF cannot be read again.
///
/// # Security
/// Runs after `self_imprison` (no files, no network, no exec). Every size is checked before allocation
/// (CWE-400/409); panics are caught by the caller (`convert_in_process`).
#[cfg(feature = "docconv")]
pub fn collect_pages(bytes: &[u8], ocr_pages: &[u32]) -> Result<CollectedPages, String> {
    use base64::Engine as _;
    let texts = pdf_inspector::extract_pages_markdown_mem(bytes, None)
        .map_err(|_| "ocr-text-pages".to_string())?
        .pages
        .into_iter()
        .map(|p| PageText {
            page: p.page + 1,
            // Kept even when the page is flagged: a page with no image to OCR then still shows its (doubtful)
            // text layer, marked as such by `stitch`, instead of nothing.
            markdown: p.markdown,
        })
        .collect::<Vec<_>>();
    let doc = lopdf::Document::load_mem(bytes).map_err(|_| "ocr-load".to_string())?;
    let page_ids = doc.get_pages();
    let mut images = Vec::new();
    let mut skipped = Vec::new();
    let mut total = 0usize;
    for (n, &page) in ocr_pages.iter().enumerate() {
        if n >= MAX_OCR_IMAGES {
            skipped.push(OcrSkip {
                page,
                reason: "too-many-pages".into(),
            });
            continue;
        }
        let Some(&id) = page_ids.get(&page) else {
            skipped.push(OcrSkip {
                page,
                reason: "no-such-page".into(),
            });
            continue;
        };
        match page_image(&doc, id) {
            Ok((format, data)) => {
                if data.len() > MAX_IMAGE_BYTES {
                    skipped.push(OcrSkip {
                        page,
                        reason: "image-too-large".into(),
                    });
                } else if total + data.len() > MAX_IMAGES_TOTAL {
                    skipped.push(OcrSkip {
                        page,
                        reason: "images-total-too-large".into(),
                    });
                } else {
                    total += data.len();
                    images.push(OcrImage {
                        page,
                        format: format.into(),
                        data: base64::engine::general_purpose::STANDARD.encode(&data),
                    });
                }
            }
            Err(reason) => skipped.push(OcrSkip {
                page,
                reason: reason.into(),
            }),
        }
    }
    Ok((texts, images, skipped))
}

/// The largest image of a page, encoded for Tesseract (`jpeg` passed through, else a grey `png`).
#[cfg(feature = "docconv")]
fn page_image(
    doc: &lopdf::Document,
    id: lopdf::ObjectId,
) -> Result<(&'static str, Vec<u8>), &'static str> {
    let imgs = doc.get_page_images(id).map_err(|_| "no-image")?;
    let img = imgs
        .into_iter()
        .filter(|i| i.width > 0 && i.height > 0)
        .max_by_key(|i| (i.width as i128) * (i.height as i128))
        .ok_or("no-image")?;
    let (w, h) = (img.width as u64, img.height as u64);
    // SECURITY: bound the pixel count before any allocation (CWE-400, CWE-409).
    if w > 60_000 || h > 60_000 || w * h > MAX_PIXELS {
        return Err("image-too-large");
    }
    let filters: Vec<String> = img.filters.clone().unwrap_or_default();
    let last = filters.last().map(String::as_str).unwrap_or("");
    if last == "DCTDecode" {
        if filters.len() != 1 {
            return Err("unsupported-image-filter");
        }
        return Ok(("jpeg", img.content.to_vec()));
    }
    if last == "CCITTFaxDecode" {
        if filters.len() != 1 {
            return Err("unsupported-image-filter");
        }
        return ccitt_g4_tiff(img.origin_dict, w, h, img.content).map(|t| ("tiff", t));
    }
    if !(filters.is_empty() || filters.iter().all(|f| f == "FlateDecode")) {
        // CCITT G4, JBIG2, JPX, LZW ...: no decoder in the helper (yet), named instead of guessed.
        return Err("unsupported-image-filter");
    }
    let bpc = img.bits_per_component.unwrap_or(8);
    let comps = components(doc, img.origin_dict).ok_or("unsupported-color-space")?;
    let raw_len = match bpc {
        8 => w * h * comps,
        1 if comps == 1 => w.div_ceil(8) * h,
        _ => return Err("unsupported-bit-depth"),
    } as usize;
    let stream = doc
        .get_object(img.id)
        .and_then(|o| o.as_stream())
        .map_err(|_| "no-image")?;
    let raw = if filters.is_empty() {
        stream.content.clone()
    } else {
        // SECURITY: inflate with an output cap (zlib bomb, CWE-409); predictors are not supported (refused below
        // when the size does not match).
        if stream.dict.get(b"DecodeParms").is_ok() {
            return Err("unsupported-image-filter");
        }
        miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&stream.content, raw_len)
            .map_err(|_| "image-inflate")?
    };
    if raw.len() < raw_len {
        return Err("image-truncated");
    }
    // Decode array [1 0] inverts grey; 1-bit DeviceGray: 0 = black.
    let inverted = matches!(stream.dict.get(b"Decode").and_then(|d| d.as_array()), Ok(a)
        if a.first().and_then(|x| x.as_float().ok()) == Some(1.0));
    let mut grey = Vec::with_capacity((w * h) as usize);
    for y in 0..h as usize {
        for x in 0..w as usize {
            let v = match (bpc, comps) {
                (1, _) => {
                    let row = w.div_ceil(8) as usize;
                    let bit = (raw[y * row + x / 8] >> (7 - (x % 8))) & 1;
                    if bit == 1 {
                        255u8
                    } else {
                        0u8
                    }
                }
                (_, 1) => raw[y * w as usize + x],
                (_, 3) => {
                    let i = (y * w as usize + x) * 3;
                    ((raw[i] as u32 * 299 + raw[i + 1] as u32 * 587 + raw[i + 2] as u32 * 114)
                        / 1000) as u8
                }
                _ => {
                    let i = (y * w as usize + x) * 4;
                    let k = raw[i + 3] as u32;
                    let avg = (raw[i] as u32 + raw[i + 1] as u32 + raw[i + 2] as u32) / 3;
                    255u32.saturating_sub((avg + k).min(255)) as u8
                }
            };
            grey.push(if inverted { 255 - v } else { v });
        }
    }
    Ok(("png", encode_png_grey(w as u32, h as u32, &grey)))
}

/// Number of colour components of an image's colour space: a name (`DeviceGray`, `DeviceRGB`, `DeviceCMYK`, Cal*),
/// possibly behind a reference, or `[/ICCBased stream]` (its `N`). Indexed, Separation, Lab ... give `None`.
#[cfg(feature = "docconv")]
fn components(doc: &lopdf::Document, dict: &lopdf::Dictionary) -> Option<u64> {
    let mut cs = dict.get(b"ColorSpace").ok()?;
    // SECURITY: follow at most two references (a reference loop cannot spin, CWE-835).
    for _ in 0..2 {
        if let Ok(r) = cs.as_reference() {
            cs = doc.get_object(r).ok()?;
        }
    }
    if let Ok(name) = cs.as_name() {
        return match name {
            b"DeviceGray" | b"CalGray" => Some(1),
            b"DeviceRGB" | b"CalRGB" => Some(3),
            b"DeviceCMYK" => Some(4),
            _ => None,
        };
    }
    let arr = cs.as_array().ok()?;
    match arr.first()?.as_name().ok()? {
        b"ICCBased" => {
            let s = doc
                .get_object(arr.get(1)?.as_reference().ok()?)
                .ok()?
                .as_stream()
                .ok()?;
            match s.dict.get(b"N").ok()?.as_i64().ok()? {
                n @ (1 | 3 | 4) => Some(n as u64),
                _ => None,
            }
        }
        b"CalGray" => Some(1),
        b"CalRGB" => Some(3),
        _ => None,
    }
}

/// Wraps CCITT Group 4 data (PDF `K < 0`) into a one-strip TIFF so Tesseract's decoder reads it; the helper does
/// not decode it. Group 3 (`K >= 0`) and byte-aligned or end-of-block variants are named unsupported.
#[cfg(feature = "docconv")]
fn ccitt_g4_tiff(
    dict: &lopdf::Dictionary,
    w: u64,
    h: u64,
    data: &[u8],
) -> Result<Vec<u8>, &'static str> {
    // DecodeParms is a dictionary, or an array with one entry per filter (one filter here).
    let parms = match dict.get(b"DecodeParms") {
        Ok(lopdf::Object::Array(a)) => a.first().and_then(|p| p.as_dict().ok()),
        Ok(p) => p.as_dict().ok(),
        Err(_) => None,
    };
    let int = |k: &[u8], d: i64| {
        parms
            .and_then(|p| p.get(k).ok())
            .and_then(|v| v.as_i64().ok())
            .unwrap_or(d)
    };
    let flag = |k: &[u8]| {
        parms
            .and_then(|p| p.get(k).ok())
            .and_then(|v| v.as_bool().ok())
            .unwrap_or(false)
    };
    if int(b"K", 0) >= 0 || flag(b"EncodedByteAlign") {
        return Err("unsupported-image-filter");
    }
    let cols = int(b"Columns", 1728) as u64;
    let rows = match int(b"Rows", 0) {
        0 => h,
        r => r as u64,
    };
    if cols != w || rows == 0 || rows > 60_000 {
        return Err("unsupported-image-filter");
    }
    // PDF BlackIs1=false (default): 0 bits are black -> TIFF Photometric 1 (BlackIsZero); else 0 (WhiteIsZero).
    let photometric: u32 = if flag(b"BlackIs1") { 0 } else { 1 };
    Ok(tiff_g4(cols as u32, rows as u32, photometric, data))
}

/// Minimal little-endian TIFF 6.0 holding one CCITT G4 strip (tags in ascending order, as the spec requires).
pub fn tiff_g4(w: u32, h: u32, photometric: u32, data: &[u8]) -> Vec<u8> {
    let tags: [(u16, u16, u32); 9] = [
        (256, 4, w),                 // ImageWidth (LONG)
        (257, 4, h),                 // ImageLength
        (258, 3, 1),                 // BitsPerSample (SHORT)
        (259, 3, 4),                 // Compression: CCITT T.6 (Group 4)
        (262, 3, photometric),       // PhotometricInterpretation
        (273, 4, 0),                 // StripOffsets (filled below)
        (277, 3, 1),                 // SamplesPerPixel
        (278, 4, h),                 // RowsPerStrip
        (279, 4, data.len() as u32), // StripByteCounts
    ];
    let ifd_len = 2 + tags.len() * 12 + 4;
    let data_off = (8 + ifd_len) as u32;
    let mut out = Vec::with_capacity(data_off as usize + data.len());
    out.extend_from_slice(b"II*\0");
    out.extend_from_slice(&8u32.to_le_bytes());
    out.extend_from_slice(&(tags.len() as u16).to_le_bytes());
    for (tag, typ, val) in tags {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&typ.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        let v = if tag == 273 { data_off } else { val };
        if typ == 3 {
            out.extend_from_slice(&(v as u16).to_le_bytes());
            out.extend_from_slice(&[0, 0]);
        } else {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(data);
    out
}

/// Minimal PNG writer: 8-bit greyscale, filter 0 on every row, one zlib IDAT (RFC 2083 / ISO 15948).
pub fn encode_png_grey(w: u32, h: u32, grey: &[u8]) -> Vec<u8> {
    let mut rows = Vec::with_capacity(grey.len() + h as usize);
    for r in grey.chunks(w as usize).take(h as usize) {
        rows.push(0u8);
        rows.extend_from_slice(r);
    }
    let z = miniz_oxide::deflate::compress_to_vec_zlib(&rows, 6);
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 0, 0, 0, 0]); // depth 8, greyscale, deflate, filter 0, no interlace
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    out
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut c = crc32_update(0xffff_ffff, kind);
    c = crc32_update(c, data);
    out.extend_from_slice(&(c ^ 0xffff_ffff).to_be_bytes());
}

/// CRC-32 (IEEE, PNG chunk checksum; an integrity check, not a security primitive).
fn crc32_update(mut c: u32, data: &[u8]) -> u32 {
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    c
}

// =============================================================================
// Parent side: runs Tesseract in a jail and stitches the pages
// =============================================================================

/// The Tesseract program and language used for the fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcrTool {
    pub bin: PathBuf,
    pub lang: String,
}

/// `true` when a language string is `[a-z_]{3,16}` items joined by `+` (at most 4), so it can never become a flag.
pub fn valid_lang(s: &str) -> bool {
    let parts: Vec<&str> = s.split('+').collect();
    !s.is_empty()
        && parts.len() <= 4
        && parts.iter().all(|p| {
            (3..=16).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        })
}

impl OcrTool {
    /// Resolves the tool from explicit values (testable): `switch` off/0 disables; `bin` must be absolute and a
    /// regular file; otherwise the first existing [`SYSTEM_PATHS`] entry. `None` when OCR is off or not installed.
    pub fn resolve(switch: Option<&str>, bin: Option<&str>, lang: Option<&str>) -> Option<OcrTool> {
        if matches!(
            switch.map(str::trim),
            Some("off") | Some("0") | Some("false")
        ) {
            return None;
        }
        let lang = match lang {
            Some(l) if valid_lang(l) => l.to_string(),
            Some(_) => return None, // SECURITY: a bad language value disables OCR instead of reaching argv (CWE-88)
            None => "eng".to_string(),
        };
        let is_file = |p: &Path| std::fs::metadata(p).map(|m| m.is_file()).unwrap_or(false);
        let bin = match bin {
            // SECURITY: absolute only, never resolved through PATH or the working directory (CWE-426/427).
            Some(b) => {
                let p = PathBuf::from(b);
                if !p.is_absolute() || !is_file(&p) {
                    return None;
                }
                p
            }
            None => SYSTEM_PATHS
                .iter()
                .map(PathBuf::from)
                .find(|p| is_file(p))?,
        };
        Some(OcrTool { bin, lang })
    }

    /// [`OcrTool::resolve`] from the process environment ([`SWITCH_ENV`], [`BIN_ENV`], [`LANG_ENV`]).
    pub fn from_env() -> Option<OcrTool> {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        Self::resolve(
            get(SWITCH_ENV).as_deref(),
            get(BIN_ENV).as_deref(),
            get(LANG_ENV).as_deref(),
        )
    }

    /// Reads one page image with Tesseract in a jail. Returns the text (controls stripped) or a fixed code.
    ///
    /// # Security
    /// Fixed argv (`stdin stdout -l LANG --psm 3`), empty environment except `OMP_THREAD_LIMIT=1`, cwd `/`,
    /// pre-exec hardening (no-new-privs, die-with-parent, seccomp: no network, rlimits incl. FSIZE 0), wall-clock
    /// kill, stdout capped, stderr discarded. Fails closed where the hardening cannot be enforced.
    pub fn read_page(&self, image: &[u8]) -> Result<String, String> {
        crate::isolation::require_spawn_hardening(Some(
            crate::isolation::IsolationTarget::GpuHelper,
        ))
        .map_err(|_| "ocr-unavailable:platform".to_string())?;
        let mut cmd = std::process::Command::new(&self.bin);
        cmd.args(["stdin", "stdout", "-l", &self.lang, "--psm", "3"])
            .env_clear()
            .env("OMP_THREAD_LIMIT", "1")
            .current_dir("/")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // The OCR tool profile: the helper-style namespaces/no-new-privs/die-with-parent, the OCR seccomp list
            // (network, file deletes/renames/links/mkdir/truncate/chmod/chown, ptrace denied; exec allowed because it
            // is installed before execve) and the OCR rlimits below (FSIZE 0: no file content can be written).
            let plan = crate::isolation::pre_exec_plan_denying(
                crate::isolation::IsolationTarget::GpuHelper,
                crate::isolation::OCR_TOOL_DENIED,
            )
            .with_extra_rlimits(OCR_RLIMITS);
            // SAFETY: the closure only makes async-signal-safe syscalls on data built before fork.
            unsafe {
                cmd.pre_exec(move || crate::isolation::pre_exec_hardening(&plan));
            }
        }
        let mut child = cmd
            .spawn()
            .map_err(|_| "ocr-unavailable:spawn".to_string())?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "ocr-unavailable:stdin".to_string())?;
        let body = image.to_vec();
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(&body);
        });
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "ocr-unavailable:stdout".to_string())?;
        let reader = std::thread::spawn(move || {
            let mut out = Vec::new();
            let _ = (&mut stdout)
                .take(MAX_OCR_TEXT as u64 + 1)
                .read_to_end(&mut out);
            out
        });
        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) if start.elapsed() > PAGE_TIMEOUT => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = writer.join();
                    let _ = reader.join();
                    return Err("ocr-timeout".into());
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(_) => return Err("ocr-unavailable:wait".into()),
            }
        };
        let _ = writer.join();
        let out = reader.join().map_err(|_| "ocr-bad-output".to_string())?;
        if !status.success() {
            return Err("ocr-failed".into());
        }
        if out.len() > MAX_OCR_TEXT {
            return Err("ocr-output-too-large".into());
        }
        Ok(
            crate::doc_convert::strip_controls(&String::from_utf8_lossy(&out))
                .trim()
                .to_string(),
        )
    }
}

/// OCR child limits on top of the tool profile: RLIMIT_AS 2 GiB, RLIMIT_CPU 120 s, RLIMIT_FSIZE 0 (no file writes),
/// RLIMIT_NOFILE 64 (`resource, cur, max`; Linux numbers).
pub const OCR_RLIMITS: &[(i32, u64, u64)] =
    &[(9, 2 << 30, 2 << 30), (0, 120, 120), (1, 0, 0), (7, 64, 64)];

/// Stitches the text pages and the OCR'd pages in page order.
///
/// # Parameters
/// - `texts`: text-layer Markdown per page (empty for OCR pages).
/// - `ocr`: `(page, Ok(text) | Err(code))` for each page that was read by OCR.
/// - `skipped`: pages that had no usable image.
///
/// # Returns
/// The Markdown, or `None` when no page has any text at all.
pub fn stitch(
    texts: &[PageText],
    ocr: &[(u32, Result<String, String>)],
    skipped: &[OcrSkip],
) -> Option<String> {
    let mut pages: Vec<u32> = texts.iter().map(|t| t.page).collect();
    pages.extend(ocr.iter().map(|(p, _)| *p));
    pages.extend(skipped.iter().map(|s| s.page));
    pages.sort_unstable();
    pages.dedup();
    let mut out = String::new();
    let mut any = false;
    for p in pages {
        if let Some((_, r)) = ocr.iter().find(|(q, _)| *q == p) {
            match r {
                Ok(t) if !t.is_empty() => {
                    any = true;
                    out.push_str(&format!("<!-- page {p}: OCR (tesseract) -->\n\n{t}\n\n"));
                }
                Ok(_) => out.push_str(&format!("<!-- page {p}: OCR found no text -->\n\n")),
                Err(code) => out.push_str(&format!(
                    "<!-- page {p}: OCR failed ({}) -->\n\n",
                    safe(code)
                )),
            }
        } else if let Some(s) = skipped.iter().find(|s| s.page == p) {
            let layer = texts
                .iter()
                .find(|t| t.page == p)
                .map(|t| t.markdown.trim())
                .unwrap_or("");
            if layer.is_empty() {
                out.push_str(&format!(
                    "<!-- page {p}: no text layer; skipped ({}) -->\n\n",
                    safe(&s.reason)
                ));
            } else {
                // The converter doubted this page's text layer, but there is no image to OCR: keep the text, marked.
                any = true;
                out.push_str(&format!(
                    "<!-- page {p}: text layer flagged unreliable, no image to OCR ({}) -->\n\n{layer}\n\n",
                    safe(&s.reason)
                ));
            }
        } else if let Some(t) = texts.iter().find(|t| t.page == p) {
            if !t.markdown.trim().is_empty() {
                any = true;
                out.push_str(t.markdown.trim_end());
                out.push_str("\n\n");
            }
        }
    }
    any.then(|| out.trim_end().to_string() + "\n")
}

/// Display-safe code: `[a-z0-9:_-]`, at most 48 chars (CWE-117).
fn safe(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, ':' | '_' | '-'))
        .take(48)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_signature_and_crc() {
        let png = encode_png_grey(2, 2, &[0, 255, 255, 0]);
        assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
        // Known CRC of the IEND chunk type with no data.
        assert_eq!(
            crc32_update(0xffff_ffff, b"IEND") ^ 0xffff_ffff,
            0xae42_6082
        );
        assert!(png.ends_with(&[0xae, 0x42, 0x60, 0x82]));
    }

    #[test]
    fn language_allow_list() {
        assert!(valid_lang("eng"));
        assert!(valid_lang("eng+deu"));
        assert!(valid_lang("chi_sim"));
        for bad in [
            "",
            "en",
            "-l",
            "eng+",
            "eng;rm",
            "ENG",
            "eng deu",
            "a+b+c+d+e",
            "../x",
        ] {
            assert!(!valid_lang(bad), "{bad}");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn resolve_refuses_relative_and_bad_values() {
        assert_eq!(OcrTool::resolve(Some("off"), Some("/bin/sh"), None), None);
        assert_eq!(OcrTool::resolve(None, Some("tesseract"), None), None);
        assert_eq!(
            OcrTool::resolve(None, Some("/nonexistent/tesseract"), None),
            None
        );
        assert_eq!(OcrTool::resolve(None, Some("/bin/sh"), Some("--psm")), None);
        let t = OcrTool::resolve(None, Some("/bin/sh"), None).unwrap();
        assert_eq!(t.lang, "eng");
    }

    #[test]
    fn stitch_keeps_page_order_and_names_gaps() {
        let texts = vec![
            PageText {
                page: 1,
                markdown: "# Intro\n".into(),
            },
            PageText {
                page: 2,
                markdown: String::new(),
            },
            PageText {
                page: 3,
                markdown: String::new(),
            },
            PageText {
                page: 4,
                markdown: "end".into(),
            },
            PageText {
                page: 5,
                markdown: "doubtful table".into(),
            },
        ];
        let ocr = vec![(2, Ok("scanned words".to_string()))];
        let skipped = vec![
            OcrSkip {
                page: 3,
                reason: "unsupported-image-filter".into(),
            },
            OcrSkip {
                page: 5,
                reason: "no-image".into(),
            },
        ];
        let md = stitch(&texts, &ocr, &skipped).unwrap();
        let a = md.find("# Intro").unwrap();
        let b = md.find("page 2: OCR (tesseract)").unwrap();
        let c = md
            .find("page 3: no text layer; skipped (unsupported-image-filter)")
            .unwrap();
        let d = md.find("end").unwrap();
        assert!(a < b && b < c && c < d, "{md}");
        let e = md
            .find("page 5: text layer flagged unreliable, no image to OCR (no-image)")
            .unwrap();
        assert!(d < e && md.contains("doubtful table"), "{md}");
        assert_eq!(stitch(&[], &[(1, Err("ocr-failed".into()))], &[]), None);
        // A hostile reason code cannot inject Markdown or a comment end.
        let md = stitch(
            &texts[..1],
            &[],
            &[OcrSkip {
                page: 2,
                reason: "x --> <script>".into(),
            }],
        )
        .unwrap();
        assert!(
            !md.contains("<script>") && md.matches("-->").count() == 1,
            "{md}"
        );
    }
}
