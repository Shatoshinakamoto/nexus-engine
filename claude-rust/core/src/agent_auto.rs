//! File: claude-rust/core/src/agent_auto.rs
//!
//! Purpose: CLI-7 (docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md): `nexus --auto` picks the model and settings for
//! this computer. It reads the endpoint's model list (`/api/tags`, served by nexus-runtime, the NEXUS proxy and
//! Ollama), reads this computer's memory, keeps the chat models that fit, prefers coder models and then the largest,
//! and measures the chosen model once with a short call (tokens per second). The result is cached per endpoint and
//! model list in `<data dir>/cli/auto.json`, so the measurement runs once ("benchmark the machine once").
//!
//! Inputs and trust boundaries: the endpoint's answer is untrusted JSON (bounded: 4 MiB, 2,000 models, names of
//! at most 200 characters); the endpoint follows the same rule as the agent's model client (https, or http to
//! loopback only, CWE-319); the cache is owner-only app data read with a size cap and parsed as bounded JSON
//! (CWE-400, CWE-502). Nothing here runs a command or writes outside the data folder.
//!
//! Dependencies: reqwest + tokio (already in this crate), libc on Unix and windows-sys on Windows for the memory
//! size (no new crates).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::work_loop::{HttpModel, Model};

/// Memory of this computer, bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Memory {
    pub total: u64,
    pub available: u64,
}

/// Available bytes from macOS `vm_stat` output: free, inactive and speculative pages times the page size named in its
/// first line. None for any other text. The same rule as `nexus-ollama` `mac_memory.rs`.
#[cfg_attr(not(any(test, target_os = "macos")), allow(dead_code))]
fn vm_stat_available(out: &str) -> Option<u64> {
    let page: u64 = out.lines().next()?.split("page size of ").nth(1)?.split_whitespace().next()?.parse().ok()?;
    let pages = out
        .lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| matches!(k.trim(), "Pages free" | "Pages inactive" | "Pages speculative"))
        .filter_map(|(_, v)| v.trim().trim_end_matches('.').parse::<u64>().ok())
        .reduce(u64::saturating_add)?;
    Some(pages.saturating_mul(page)).filter(|b| *b > 0)
}

/// Reads this computer's total and available memory. None when the OS does not say.
pub fn memory() -> Option<Memory> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/meminfo").ok()?;
        let field = |k: &str| -> Option<u64> {
            text.lines()
                .find(|l| l.starts_with(k))?
                .split_whitespace()
                .nth(1)?
                .parse::<u64>()
                .ok()
                .map(|kb| kb * 1024)
        };
        let total = field("MemTotal:")?;
        let available = field("MemAvailable:").unwrap_or(total / 2);
        return Some(Memory { total, available });
    }
    #[cfg(target_os = "macos")]
    {
        let mut total: u64 = 0;
        let mut len = std::mem::size_of::<u64>();
        // SAFETY: the name is NUL-terminated, the output buffer is a u64 and its size is passed.
        let rc = unsafe {
            libc::sysctlbyname(c"hw.memsize".as_ptr(), (&mut total as *mut u64).cast(), &mut len, std::ptr::null_mut(), 0)
        };
        if rc != 0 || total == 0 {
            return None;
        }
        // SECURITY: fixed absolute program path, no arguments, no shell (CWE-78, CWE-426).
        let available = std::process::Command::new("/usr/bin/vm_stat")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| vm_stat_available(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or(total / 2);
        return Some(Memory { total, available: available.min(total) });
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        // SAFETY: the structure is zeroed and its length field set before the call, as the API requires.
        unsafe {
            let mut st: MEMORYSTATUSEX = std::mem::zeroed();
            st.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
            if GlobalMemoryStatusEx(&mut st) == 0 {
                return None;
            }
            return Some(Memory { total: st.ullTotalPhys, available: st.ullAvailPhys });
        }
    }
    #[allow(unreachable_code)]
    None
}

/// True for a name that is not a chat model the agent can use (embeddings, speech, pictures, music).
fn not_chat(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["embed", "rerank", "whisper", "tts", "parler", "musicgen", "diffusion", "sd-turbo", "sdxl", "stable-diffusion", "vae", "clip", "bge-", "e5-", "voxtral"]
        .iter()
        .any(|k| n.contains(k))
}

/// The memory a model needs: its file plus about a fifth for the KV cache and buffers, plus 512 MiB.
pub fn needed(size: u64) -> u64 {
    size + size / 5 + (512 << 20)
}

/// Picks from (name, bytes): chat models that fit in `mem.available`, coder models first, then the largest.
/// Returns them in order of preference (the caller measures the first and may fall back to the next).
pub fn rank(models: &[(String, u64)], mem: Memory) -> Vec<(String, u64)> {
    let mut fit: Vec<(String, u64)> = models
        .iter()
        .filter(|(n, s)| *s > 0 && !not_chat(n) && needed(*s) <= mem.available)
        .cloned()
        .collect();
    fit.sort_by(|a, b| {
        let coder = |n: &str| n.to_ascii_lowercase().contains("coder") || n.to_ascii_lowercase().contains("code");
        coder(&b.0).cmp(&coder(&a.0)).then(b.1.cmp(&a.1)).then(a.0.cmp(&b.0))
    });
    fit
}

/// Settings that follow from the pick: answer length by model size; warm KV when the endpoint is nexus-runtime.
pub fn settings(size: u64, is_runtime: bool) -> (u32, bool) {
    (if size < (3u64 << 30) { 1024 } else { 2048 }, is_runtime)
}

fn check_endpoint(base: &str) -> Result<(reqwest::Url, bool), String> {
    let url = reqwest::Url::parse(base).map_err(|_| "The endpoint is not a URL.".to_string())?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]" | "::1"));
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback)) {
        return Err("The endpoint must be https, or http on this computer (127.0.0.1 / localhost).".into());
    }
    Ok((url, loopback))
}

/// Reads `/api/tags`: (name, bytes) per model and whether the server is nexus-runtime.
/// Security: the answer is bounded (4 MiB, 2,000 models, 200-character names) and parsed as JSON only.
pub fn list_models(base: &str, key: Option<&str>) -> Result<(Vec<(String, u64)>, bool), String> {
    let (url, _) = check_endpoint(base)?;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    // SECURITY: a server on this computer: no proxy and no redirects (CWE-200, CWE-601).
    let client = crate::local_http::client_for(&url, |b| b.timeout(Duration::from_secs(20))).map_err(|e| e.to_string())?;
    let mut req = client.get(format!("{}/api/tags", crate::work_loop::server_base(url.as_str())));
    if let Some(k) = key {
        req = req.bearer_auth(k);
    }
    let v: Value = rt.block_on(async {
        let r = req.send().await.map_err(|e| format!("The endpoint did not answer: {e}"))?;
        if !r.status().is_success() {
            return Err(format!("The endpoint's model list said {}.", r.status()));
        }
        let bytes = r.bytes().await.map_err(|e| e.to_string())?;
        if bytes.len() > 4 << 20 {
            return Err("The model list is larger than 4 MiB.".to_string());
        }
        serde_json::from_slice::<Value>(&bytes).map_err(|_| "The model list is not JSON.".to_string())
    })?;
    let arr = v.get("models").and_then(Value::as_array).ok_or("The endpoint has no model list at /api/tags.")?;
    let mut runtime = false;
    let mut out = Vec::new();
    for m in arr.iter().take(2000) {
        let Some(name) = m.get("name").or_else(|| m.get("model")).and_then(Value::as_str) else { continue };
        if name.is_empty() || name.len() > 200 || name.chars().any(char::is_control) {
            continue;
        }
        runtime |= m.pointer("/details/nexus_direct_label").is_some() || m.pointer("/details/format").and_then(Value::as_str).is_some_and(|f| f.starts_with("gguf-direct") || f.starts_with("nexus"));
        out.push((name.to_string(), m.get("size").and_then(Value::as_u64).unwrap_or(0)));
    }
    Ok((out, runtime))
}

/// What `--auto` chose.
#[derive(Clone, Debug, PartialEq)]
pub struct AutoPick {
    pub model: String,
    pub size: u64,
    pub max_tokens: u32,
    pub warm: bool,
    pub tokens_per_sec: f64,
    pub cached: bool,
}

impl AutoPick {
    pub fn to_json(&self) -> Value {
        json!({"model": self.model, "bytes": self.size, "maxTokens": self.max_tokens, "warm": self.warm,
            "tokensPerSecond": (self.tokens_per_sec * 10.0).round() / 10.0, "cached": self.cached})
    }
}

/// Slowest speed accepted for the agent (tokens/s): below this a smaller model is tried.
pub const MIN_TOKENS_PER_SEC: f64 = 1.5;

/// Measures one short answer: tokens per second (completion tokens if reported, else words).
fn probe(model: &mut HttpModel) -> Result<f64, String> {
    let t = Instant::now();
    let before = model.usage().1;
    let a = model.chat("You are a test.", "Count from 1 to 20 separated by spaces.")?;
    let secs = t.elapsed().as_secs_f64().max(0.001);
    let toks = model.usage().1.saturating_sub(before);
    let toks = if toks > 0 { toks as f64 } else { a.split_whitespace().count() as f64 };
    Ok(toks / secs)
}

/// The cache key: endpoint plus the sorted model list (a new model or a removed one means a new pick).
fn cache_key(base: &str, models: &[(String, u64)]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(base.as_bytes());
    let mut m: Vec<_> = models.to_vec();
    m.sort();
    for (n, s) in m {
        h.update(format!("\n{n}\t{s}").as_bytes());
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Chooses (or reuses) the pick for `base`. `cache` is `<data dir>/cli/auto.json` (None = no cache).
pub fn pick(base: &str, key: Option<String>, cache: Option<&Path>, refresh: bool, log: &mut dyn std::io::Write) -> Result<AutoPick, String> {
    let (models, runtime) = list_models(base, key.as_deref())?;
    let mem = memory().ok_or("This computer did not report its memory; pass --model instead of --auto.")?;
    let ck = cache_key(base, &models);
    if let (Some(c), false) = (cache, refresh) {
        if let Ok(Some(text)) = crate::fsutil::read_text_capped(c, 64 * 1024) {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                if v.get("key").and_then(Value::as_str) == Some(ck.as_str()) {
                    let p = v.get("pick").cloned().unwrap_or(Value::Null);
                    let name = p.get("model").and_then(Value::as_str).unwrap_or("").to_string();
                    if let Some((n, s)) = models.iter().find(|(n, _)| *n == name) {
                        let (mt, warm) = settings(*s, runtime);
                        return Ok(AutoPick { model: n.clone(), size: *s, max_tokens: mt, warm, tokens_per_sec: p.get("tokensPerSecond").and_then(Value::as_f64).unwrap_or(0.0), cached: true });
                    }
                }
            }
        }
    }
    let ranked = rank(&models, mem);
    let _ = writeln!(log, "auto: {} GiB available of {} GiB; {} of {} models fit", mem.available >> 30, mem.total >> 30, ranked.len(), models.len());
    if ranked.is_empty() {
        return Err("No chat model on this endpoint fits in this computer's free memory.".into());
    }
    let mut last = None;
    for (name, size) in ranked.iter().take(3) {
        let (mt, warm) = settings(*size, runtime);
        let mut m = HttpModel::new(base, name, key.clone(), 64)?;
        let tps = match probe(&mut m) {
            Ok(t) => t,
            Err(e) => {
                let _ = writeln!(log, "auto: {name} did not answer ({e}); trying the next");
                continue;
            }
        };
        let _ = writeln!(log, "auto: {name} ({:.1} GiB) {tps:.1} tokens/s", *size as f64 / (1u64 << 30) as f64);
        let p = AutoPick { model: name.clone(), size: *size, max_tokens: mt, warm, tokens_per_sec: tps, cached: false };
        if tps >= MIN_TOKENS_PER_SEC {
            last = Some(p);
            break;
        }
        last.get_or_insert(p);
    }
    let p = last.ok_or("No model on this endpoint answered.")?;
    if let Some(c) = cache {
        if let Some(dir) = c.parent() {
            if crate::fsutil::ensure_private_dir(dir).is_ok() {
                let v = json!({"v": 1, "key": ck, "pick": p.to_json(), "memoryTotal": mem.total});
                let _ = crate::fsutil::write_file_atomic(c, v.to_string().as_bytes());
            }
        }
    }
    Ok(p)
}

/// `<data dir>/cli/auto.json`.
pub fn cache_path(data_dir: &Path) -> PathBuf {
    data_dir.join("cli").join("auto.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_memory_counts_the_pages_that_can_be_used() {
        let vm = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:  100.\nPages active:  999.\nPages inactive:  50.\nPages speculative:  10.\n";
        assert_eq!(vm_stat_available(vm), Some(160 * 16384));
        assert_eq!(vm_stat_available("nonsense"), None);
        assert_eq!(vm_stat_available("(page size of 4096 bytes)\nPages active: 5."), None);
    }

    #[test]
    fn ranks_fitting_coder_models_first_then_largest() {
        let g = 1u64 << 30;
        let models = vec![
            ("llama3.2:3b".to_string(), 2 * g),
            ("qwen2.5-coder:7b".to_string(), 5 * g),
            ("qwen2.5-coder:32b".to_string(), 20 * g),
            ("nomic-embed-text".to_string(), g / 4),
            ("gpt-oss:20b".to_string(), 13 * g),
            ("cloud-only".to_string(), 0),
        ];
        let r = rank(&models, Memory { total: 32 * g, available: 18 * g });
        let names: Vec<&str> = r.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["qwen2.5-coder:7b", "gpt-oss:20b", "llama3.2:3b"]);
        assert!(rank(&models, Memory { total: 4 * g, available: g }).is_empty());
        assert_eq!(settings(2 * g, true), (1024, true));
        assert_eq!(settings(5 * g, false), (2048, false));
    }

    #[test]
    fn memory_is_read_and_endpoints_follow_the_rule() {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let m = memory().expect("memory");
            assert!(m.total > 0 && m.available <= m.total);
        }
        assert!(check_endpoint("http://example.com:1").is_err());
        assert!(check_endpoint("http://127.0.0.1:1").is_ok());
        assert!(check_endpoint("https://example.com").is_ok());
    }
}
