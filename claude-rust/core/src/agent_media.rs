//! File: claude-rust/core/src/agent_media.rs
//!
//! Purpose: CLI-5 (docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md): `nexus image | music | voice | video "PROMPT"`
//! make one file from a prompt on the native NEXUS runtime and check its provenance mark.
//! - image: `POST /v1/nexus/image/generate` (SD-Turbo, or SD 2.1 for more than 8 steps), PNG;
//! - music: `POST /v1/nexus/audio/generate` with `task: text-to-audio` (MusicGen small), WAV;
//! - voice: `POST /v1/audio/speech` (Piper worker, or the native VITS / Parler engine), WAV;
//! - video: `POST /v1/nexus/video/generate` (SD 2.1), animated GIF. Without the `sd21-base` folder the runtime
//!   refuses and the refusal is shown as is.
//! The runtime runs its own gates (prompt and output content gate, locked child-safety rule, consent) and writes the
//! EU AI Act Art. 50 "AI-generated" mark into the PNG/WAV/GIF, signed with the installation key (media_provenance.rs).
//! This client then asks `POST /v1/nexus/production/verify-file` to verify the mark and signature of the exact bytes
//! it received, and writes `<file>.provenance.json` next to the file with the output record and that verdict.
//!
//! Inputs and trust boundaries:
//! - The prompt is the person's text (at most 16,000 characters, the runtime's own cap).
//! - The runtime's answer is untrusted: JSON at most 64 MiB, base64 decoded with a size cap, the file type sniffed
//!   from its first bytes (PNG, RIFF/WAVE or GIF, and only the one that fits the command) before anything is written
//!   (CWE-434).
//! - The output path is the person's choice or a generated name in the current folder; the file is created new and
//!   never overwrites (CWE-73); a link is refused (`create_new` does not follow a dangling one, CWE-59).
//! - Endpoint rule as for the agent: https, or http to loopback only (CWE-319); the management token, when the
//!   runtime needs one, comes from `NEXUS_MANAGEMENT_TOKEN` only and is never printed (CWE-214, CWE-532).
//!
//! Security references: CWE-20, CWE-73, CWE-319, CWE-400, CWE-434, NIST SI-7 / AU-10 (provenance verified), EU AI Act
//! Art. 50(2).
//!
//! Dependencies: reqwest + tokio, base64 (already in this crate).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use serde_json::{json, Value};

/// Longest prompt (the runtime's `MAX_PROMPT_CHARS`).
pub const MAX_PROMPT_CHARS: usize = 16_000;
/// Largest answer read from the runtime.
const MAX_ANSWER_BYTES: usize = 64 << 20;
/// Largest file written (the runtime's own output cap is smaller).
const MAX_FILE_BYTES: usize = 48 << 20;

/// What to make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaKind {
    Image,
    Music,
    Voice,
    Video,
}

impl MediaKind {
    /// `image`, `music`, `voice` or `video`.
    pub fn parse(s: &str) -> Option<MediaKind> {
        match s {
            "image" => Some(MediaKind::Image),
            "music" => Some(MediaKind::Music),
            "voice" => Some(MediaKind::Voice),
            "video" => Some(MediaKind::Video),
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        match self {
            MediaKind::Image => "image",
            MediaKind::Music => "music",
            MediaKind::Voice => "voice",
            MediaKind::Video => "video",
        }
    }
    /// The one file type each command writes, as the file name ending.
    fn file_ext(self) -> &'static str {
        match self {
            MediaKind::Image => "png",
            MediaKind::Music | MediaKind::Voice => "wav",
            MediaKind::Video => "gif",
        }
    }
}

/// The person's options (each range-checked by [`request`]; the runtime checks them again).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MediaOptions {
    /// Image `WxH`, multiples of 64, 64..=768.
    pub size: Option<(u32, u32)>,
    /// Image steps 1..=100.
    pub steps: Option<u32>,
    /// Music seconds 1..=30.
    pub seconds: Option<f64>,
    pub seed: Option<u64>,
    /// Voice name (`default` or an installed voice).
    pub voice: Option<String>,
    /// A consent record id, for outputs that need one.
    pub consent_id: Option<String>,
}

/// Parses `WxH`.
pub fn parse_size(s: &str) -> Option<(u32, u32)> {
    let (w, h) = s.split_once('x')?;
    let (w, h) = (w.parse::<u32>().ok()?, h.parse::<u32>().ok()?);
    let ok = |v: u32| (64..=768).contains(&v) && v % 64 == 0;
    (ok(w) && ok(h)).then_some((w, h))
}

/// The route and JSON body for one request.
pub fn request(kind: MediaKind, prompt: &str, o: &MediaOptions) -> Result<(&'static str, Value), String> {
    let prompt = prompt.trim();
    if prompt.is_empty() || prompt.chars().count() > MAX_PROMPT_CHARS {
        return Err(format!("Give a prompt of at most {MAX_PROMPT_CHARS} characters."));
    }
    if o.steps.is_some_and(|s| !(1..=100).contains(&s)) {
        return Err("--steps must be 1..100".into());
    }
    if o.seconds.is_some_and(|s| !(1.0..=30.0).contains(&s)) {
        return Err("--seconds must be 1..30".into());
    }
    if o.voice.as_deref().is_some_and(|v| v.is_empty() || v.len() > 64 || !v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))) {
        return Err("--voice must be a voice name (letters, digits, - _ .)".into());
    }
    if o.consent_id.as_deref().is_some_and(|c| c.is_empty() || c.len() > 80 || !c.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))) {
        return Err("--consent must be a consent record id".into());
    }
    let mut body = match kind {
        MediaKind::Image => {
            let (w, h) = o.size.unwrap_or((512, 512));
            let mut b = json!({"task": "text-to-image", "prompt": prompt, "width": w, "height": h});
            if let Some(s) = o.steps {
                b["steps"] = json!(s);
            }
            b
        }
        MediaKind::Music => json!({"task": "text-to-audio", "prompt": prompt, "duration_secs": o.seconds.unwrap_or(10.0)}),
        MediaKind::Voice => json!({"model": "tts", "input": prompt, "voice": o.voice.clone().unwrap_or_else(|| "default".into()), "response_format": "wav"}),
        MediaKind::Video => json!({"task": "text-to-video", "prompt": prompt}),
    };
    if let Some(s) = o.seed {
        body["seed"] = json!(s);
    }
    if let Some(c) = &o.consent_id {
        body["consent_id"] = json!(c);
    }
    let route = match kind {
        MediaKind::Image => "/v1/nexus/image/generate",
        MediaKind::Music => "/v1/nexus/audio/generate",
        MediaKind::Voice => "/v1/audio/speech",
        MediaKind::Video => "/v1/nexus/video/generate",
    };
    Ok((route, body))
}

/// `png`, `wav` or `gif` from the first bytes; anything else is refused. A GIF needs its whole 13-byte header.
pub fn sniff(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("png")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        Some("wav")
    } else if bytes.len() >= 13 && (bytes.starts_with(b"GIF89a") || bytes.starts_with(b"GIF87a")) {
        Some("gif")
    } else {
        None
    }
}

/// The file name ending for the bytes the runtime sent, when they are the file type of this command.
///
/// Security: decided from the bytes, never from a name or type the runtime claims, so nothing but a PNG, WAV or GIF
/// is ever written (CWE-434).
fn checked_ext(kind: MediaKind, bytes: &[u8]) -> Result<&'static str, String> {
    let ext = sniff(bytes).ok_or("The runtime sent a file that is not a PNG, WAV or GIF; nothing was written.")?;
    let want = kind.file_ext();
    if ext != want {
        return Err(format!("Expected a {want} file but got {ext}; nothing was written."));
    }
    Ok(ext)
}

/// Decodes the base64 file of an answer. A file over `max` bytes is refused before it is decoded (CWE-400).
fn decode_file(b64: &str, max: usize) -> Result<Vec<u8>, String> {
    if b64.len() > max / 3 * 4 + 4 {
        return Err("The file is too large.".into());
    }
    base64::engine::general_purpose::STANDARD.decode(b64).map_err(|_| "The file in the answer is not base64.".to_string())
}

/// The file bytes and the output record from a runtime answer: JSON with `image_base64`, `audio_base64` or
/// `video_base64`, or raw WAV (the speech route). A refusal becomes an error with the runtime's short reason.
pub fn extract(status: u16, content_type: &str, body: &[u8]) -> Result<(Vec<u8>, Value), String> {
    if (200..300).contains(&status) && !content_type.contains("json") {
        return Ok((body.to_vec(), Value::Null));
    }
    let v: Value = serde_json::from_slice(body).map_err(|_| format!("The runtime answered HTTP {status} without JSON."))?;
    let reason = v
        .get("refused")
        .and_then(Value::as_str)
        .or_else(|| v.pointer("/error/message").and_then(Value::as_str))
        .or_else(|| v.get("error").and_then(Value::as_str));
    if !(200..300).contains(&status) || v.get("ok") == Some(&Value::Bool(false)) {
        let r: String = reason.unwrap_or("no reason given").chars().filter(|c| !c.is_control()).take(400).collect();
        return Err(format!("The runtime did not make it (HTTP {status}): {r}"));
    }
    let b64 = ["image_base64", "audio_base64", "video_base64"]
        .iter()
        .find_map(|field| v.get(*field))
        .and_then(Value::as_str)
        .ok_or("The runtime's answer has no file in it.")?;
    Ok((decode_file(b64, MAX_FILE_BYTES)?, v.get("output").cloned().unwrap_or(Value::Null)))
}

/// Picks the output path: the person's `--out`, else `nexus-<kind>-<n>.<ext>` in the current folder.
pub fn out_path(out: Option<&Path>, kind: MediaKind, ext: &str) -> Result<PathBuf, String> {
    if let Some(p) = out {
        if p.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).as_deref() != Some(ext) {
            return Err(format!("--out must end in .{ext} for this output"));
        }
        return Ok(p.to_path_buf());
    }
    let suffix = crate::rng::random_hex(4).map_err(|e| e.to_string())?;
    Ok(PathBuf::from(format!("nexus-{}-{suffix}.{ext}", kind.name())))
}

/// Writes a new file (never overwrites, never follows a link).
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("{}: {}", path.display(), if e.kind() == std::io::ErrorKind::AlreadyExists { "already exists (not overwritten)".to_string() } else { e.to_string() }))?;
    f.write_all(bytes).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())
}

/// What `nexus image|music|voice|video` produced.
#[derive(Clone, Debug, PartialEq)]
pub struct MediaResult {
    pub file: PathBuf,
    pub bytes: usize,
    /// `valid`, `unsigned`, `invalid`, `no-mark` or `not-checked`.
    pub signature: String,
    pub made_here: bool,
    pub output_id: Option<String>,
    pub seconds: f64,
}

impl MediaResult {
    pub fn to_json(&self) -> Value {
        json!({"file": self.file.display().to_string(), "bytes": self.bytes, "signature": self.signature,
            "madeByThisInstallation": self.made_here, "outputId": self.output_id,
            "seconds": (self.seconds * 10.0).round() / 10.0})
    }
}

/// Makes one file. `base` follows the endpoint rule; `token` is the runtime's management token, if any.
pub fn make(base: &str, token: Option<&str>, kind: MediaKind, prompt: &str, o: &MediaOptions, out: Option<&Path>) -> Result<MediaResult, String> {
    let url = reqwest::Url::parse(base).map_err(|_| "The endpoint is not a URL.".to_string())?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]" | "::1"));
    // SECURITY: no plain-text http off this computer (CWE-319).
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback)) {
        return Err("The endpoint must be https, or http on this computer (127.0.0.1 / localhost).".into());
    }
    let base = crate::work_loop::server_base(url.as_str()).to_string();
    let (route, body) = request(kind, prompt, o)?;
    // Refuse before the (possibly long) generation when the chosen file has the wrong ending or is already there (it is
    // never overwritten).
    if let Some(p) = out {
        out_path(Some(p), kind, kind.file_ext())?;
        if std::fs::symlink_metadata(p).is_ok() {
            return Err(format!("{}: already exists (not overwritten)", p.display()));
        }
    }
    // SECURITY: a server on this computer: no proxy and no redirects (CWE-200, CWE-601).
    let client =
        crate::local_http::client_for(&url, |b| b.timeout(Duration::from_secs(3600)).connect_timeout(Duration::from_secs(20)))
            .map_err(|e| e.to_string())?;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    let auth = |r: reqwest::RequestBuilder| match token {
        Some(t) => r.bearer_auth(t),
        None => r,
    };
    let t0 = std::time::Instant::now();
    let (status, ctype, answer, hdr_id) = rt.block_on(async {
        let r = auth(client.post(format!("{base}{route}")).header(reqwest::header::CONTENT_TYPE, "application/json"))
            .body(serde_json::to_vec(&body).map_err(|e| e.to_string())?)
            .send()
            .await
            .map_err(|_| "The runtime did not answer.".to_string())?;
        let status = r.status().as_u16();
        let ctype = r.headers().get(reqwest::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        // The speech route sends raw WAV and names the stored output in a header (`out_` + 16 hex, checked below).
        let hdr_id = r.headers().get("x-nexus-output-id").and_then(|v| v.to_str().ok()).map(str::to_string);
        let bytes = r.bytes().await.map_err(|_| "The runtime's answer was cut off.".to_string())?;
        if bytes.len() > MAX_ANSWER_BYTES {
            return Err("The runtime's answer is too large.".to_string());
        }
        Ok::<_, String>((status, ctype, bytes.to_vec(), hdr_id))
    })?;
    let seconds = t0.elapsed().as_secs_f64();
    let (bytes, record) = extract(status, &ctype, &answer)?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err("The file is too large.".into());
    }
    // SECURITY: only the expected media type is written (CWE-434).
    let ext = checked_ext(kind, &bytes)?;
    // NIST SI-7 / AU-10: verify the mark and signature of exactly these bytes before saving them.
    let verdict: Value = rt
        .block_on(async {
            let r = auth(client.post(format!("{base}/v1/nexus/production/verify-file")).header(reqwest::header::CONTENT_TYPE, "application/octet-stream"))
                .body(bytes.clone())
                .send()
                .await
                .ok()?;
            if !r.status().is_success() {
                return None;
            }
            let b = r.bytes().await.ok()?;
            (b.len() <= 1 << 20).then(|| serde_json::from_slice::<Value>(&b).ok()).flatten()
        })
        .unwrap_or(Value::Null);
    let signature = verdict.get("signature").and_then(Value::as_str).unwrap_or("not-checked").chars().take(40).collect::<String>();
    let made_here = verdict.get("made_by_this_installation").and_then(Value::as_bool).unwrap_or(false);
    let path = out_path(out, kind, ext)?;
    write_new(&path, &bytes)?;
    let side = path.with_extension(format!("{ext}.provenance.json"));
    let sidecar = json!({
        "schema": "nexus-cli-media/1", "media": kind.name(), "sha256": crate::audit::sha256_hex_bytes(&bytes),
        "output": record, "verify": verdict,
    });
    // The sidecar is a convenience copy; the mark inside the file is what counts. A failure is reported, not fatal.
    if let Err(e) = write_new(&side, serde_json::to_string_pretty(&sidecar).unwrap_or_default().as_bytes()) {
        eprintln!("nexus: provenance file not written: {e}");
    }
    Ok(MediaResult {
        file: path,
        bytes: bytes.len(),
        signature,
        made_here,
        output_id: record
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or(hdr_id)
            .filter(|id| id.len() <= 40 && id.starts_with("out_") && id[4..].chars().all(|c| c.is_ascii_hexdigit())),
        seconds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_checked_and_shaped_per_kind() {
        let o = MediaOptions { size: parse_size("256x320"), steps: Some(10), seed: Some(7), ..Default::default() };
        let (r, b) = request(MediaKind::Image, " a red apple ", &o).unwrap();
        assert_eq!(r, "/v1/nexus/image/generate");
        assert_eq!(b, json!({"task": "text-to-image", "prompt": "a red apple", "width": 256, "height": 320, "steps": 10, "seed": 7}));
        assert_eq!(request(MediaKind::Voice, "hi", &MediaOptions::default()).unwrap().1["response_format"], "wav");
        assert_eq!(request(MediaKind::Music, "drums", &MediaOptions::default()).unwrap().1["task"], "text-to-audio");
        assert!(request(MediaKind::Image, "  ", &MediaOptions::default()).is_err());
        assert!(request(MediaKind::Music, "x", &MediaOptions { seconds: Some(31.0), ..Default::default() }).is_err());
        assert!(request(MediaKind::Voice, "x", &MediaOptions { voice: Some("../v".into()), ..Default::default() }).is_err());
        assert_eq!(parse_size("100x64"), None);
        assert_eq!(parse_size("832x64"), None);
    }

    #[test]
    fn answers_are_sniffed_and_refusals_reported() {
        let png = b"\x89PNG\r\n\x1a\n....".to_vec();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&png);
        let ans = serde_json::to_vec(&json!({"ok": true, "output": {"id": "out_0123456789abcdef"}, "image_base64": b64})).unwrap();
        let (bytes, rec) = extract(200, "application/json", &ans).unwrap();
        assert_eq!(sniff(&bytes), Some("png"));
        assert_eq!(rec["id"], "out_0123456789abcdef");
        let wav = b"RIFF\x24\0\0\0WAVEfmt ".to_vec();
        assert_eq!(sniff(&extract(200, "audio/wav", &wav).unwrap().0), Some("wav"));
        assert_eq!(sniff(b"<html>"), None);
        // `nexus video`: the clip comes as an animated GIF in `video_base64`.
        let gif = b"GIF89a\x40\0\x40\0\xf7\0\0....".to_vec();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&gif);
        let ans = serde_json::to_vec(&json!({"ok": true, "output": {"id": "out_0123456789abcdef"}, "video_base64": b64})).unwrap();
        let (bytes, rec) = extract(200, "application/json", &ans).unwrap();
        assert_eq!(bytes, gif);
        assert_eq!(rec["id"], "out_0123456789abcdef");
        let refused = serde_json::to_vec(&json!({"ok": false, "refused": "backend-unavailable"})).unwrap();
        assert!(extract(501, "application/json", &refused).unwrap_err().contains("backend-unavailable"));
        let oe = serde_json::to_vec(&json!({"error": {"message": "no speech backend\u{1b}[31m"}})).unwrap();
        assert!(!extract(503, "application/json", &oe).unwrap_err().contains('\u{1b}'));
    }

    #[test]
    fn only_the_file_type_of_the_command_is_taken() {
        let png: &[u8] = b"\x89PNG\r\n\x1a\n....";
        let wav: &[u8] = b"RIFF\x24\0\0\0WAVEfmt ";
        let gif: &[u8] = b"GIF89a\x40\0\x40\0\xf7\0\0....";
        assert_eq!(checked_ext(MediaKind::Image, png), Ok("png"));
        assert_eq!(checked_ext(MediaKind::Music, wav), Ok("wav"));
        assert_eq!(checked_ext(MediaKind::Voice, wav), Ok("wav"));
        assert_eq!(checked_ext(MediaKind::Video, gif), Ok("gif"));
        assert_eq!(checked_ext(MediaKind::Video, b"GIF87a\x40\0\x40\0\xf7\0\0...."), Ok("gif"));
        // A real file of another kind, a cut-off or wrong GIF header, and a file that is no picture at all.
        assert!(checked_ext(MediaKind::Video, png).unwrap_err().contains("Expected a gif file but got png"));
        assert!(checked_ext(MediaKind::Image, gif).unwrap_err().contains("Expected a png file but got gif"));
        for bad in [&b"GIF89a"[..], b"GIF88a\x40\0\x40\0\xf7\0\0....", b"MZ\x90\0\x03\0\0\0\x04\0\0\0\xff\xff", b""] {
            assert!(checked_ext(MediaKind::Video, bad).unwrap_err().contains("nothing was written"));
        }
    }

    #[test]
    fn a_file_over_the_size_cap_is_refused_before_it_is_decoded() {
        let encode = |n: usize| base64::engine::general_purpose::STANDARD.encode(vec![0u8; n]);
        assert_eq!(decode_file(&encode(300), 300).map(|b| b.len()), Ok(300));
        assert_eq!(decode_file(&encode(310), 300), Err("The file is too large.".to_string()));
        assert_eq!(decode_file("not base64!", 300), Err("The file in the answer is not base64.".to_string()));
    }

    #[test]
    fn files_are_new_and_typed() {
        let d = std::env::temp_dir().join(format!("agent-media-{}", crate::rng::random_hex(6).unwrap()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("a.png");
        assert!(out_path(Some(&p), MediaKind::Image, "wav").is_err());
        assert_eq!(out_path(Some(&d.join("a.GIF")), MediaKind::Video, "gif"), Ok(d.join("a.GIF")));
        assert!(out_path(None, MediaKind::Video, "gif").unwrap().to_string_lossy().ends_with(".gif"));
        // The wrong ending is refused before the runtime is asked, so no clip is made for nothing.
        let mp4 = d.join("clip.mp4");
        let e = make("http://127.0.0.1:9", None, MediaKind::Video, "x", &MediaOptions::default(), Some(&mp4)).unwrap_err();
        assert!(e.contains(".gif"), "{e}");
        write_new(&p, b"x").unwrap();
        assert!(write_new(&p, b"y").unwrap_err().contains("not overwritten"));
        assert_eq!(std::fs::read(&p).unwrap(), b"x");
        assert!(out_path(None, MediaKind::Music, "wav").unwrap().to_string_lossy().starts_with("nexus-music-"));
        assert!(make("http://example.com", None, MediaKind::Image, "x", &MediaOptions::default(), None).is_err());
    }
}
