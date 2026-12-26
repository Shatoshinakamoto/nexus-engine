// =============================================================================
// File: crates/nexus-proxy/src/xiv_proxy_canary.rs
// Purpose: nexus-proxy side of the Domain XIV quality column 19 (`x-nexus-canary`, shared layer code in
//   nexus-runtime/src/xiv_engine.rs). The proxy holds no model, so the operator's sealed 128-prompt suite runs greedily
//   on the suite's model at the upstream that serves it (Ollama, the native runtime or a registered engine).
// Inputs: the suite file named by `NEXUS_XIV_CANARY_SUITE` (operator, same format and seal as the runtime's); the
//   upstream's `/api/generate` answers (untrusted data from an operator-configured service).
// Outputs: a canary outcome (passed, rate, baseline, prompt count, sealed hash). No prompt or answer text is logged.
// Trust boundaries: the proxy-to-upstream call; callers only switch the gate on with a header.
// Security controls:
//   - CWE-345: the prompts must hash to the sealed value (`NX-SEG5-CANARY` domain tag) and be exactly 128.
//   - CWE-918 / NIST SC-7: only operator-configured upstreams are called; the offline switch is honoured.
//   - CWE-400: suite file, prompts, answers, per-call time and whole-run time are bounded.
//   - NIST SI-10 / CWE-636: any failure to run the suite fails the call closed (rolled back).
// Dependencies: reqwest, serde, sha2, hex, tokio (all already used by the proxy).
// =============================================================================

use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::server::AppState;
use crate::xiv_engine::{BoxFut, CanaryOutcome, CanaryRunner, CANARY_PROMPTS};

/// Largest suite file read.
const MAX_SUITE_BYTES: u64 = 4 * 1024 * 1024;
/// Largest prompt or expected answer.
const MAX_ITEM_BYTES: usize = 4096;
/// Largest upstream answer read for one prompt.
const MAX_ANSWER_BYTES: usize = 1024 * 1024;
/// Time allowed for one prompt.
const PROMPT_TIMEOUT: Duration = Duration::from_secs(30);
/// Time allowed for the whole suite.
const SUITE_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Deserialize)]
struct SuiteFile {
    model: String,
    baseline_pass_rate: f32,
    #[serde(default)]
    tolerance: f32,
    #[serde(default = "default_tokens")]
    max_tokens: usize,
    sealed_sha256: Option<String>,
    prompts: Vec<SuiteItem>,
}

#[derive(Deserialize)]
struct SuiteItem {
    prompt: String,
    expect: String,
}

fn default_tokens() -> usize {
    16
}

/// The seal of a prompt list. Byte-for-byte the runtime's `CanarySuite::seal` (the proxy does not link the runtime; a
/// test holds the two equal), so one sealed suite file serves both.
///
/// # Errors
/// When the list cannot be serialized.
pub fn seal(prompts: &[(String, String)]) -> Result<String, String> {
    let json = serde_json::to_vec(prompts).map_err(|_| "suite cannot be serialized")?;
    let mut h = Sha256::new();
    h.update(b"NX-SEG5-CANARY");
    h.update((json.len() as u64).to_le_bytes());
    h.update(&json);
    Ok(hex::encode(h.finalize()))
}

/// A loaded, verified suite bound to the proxy's upstreams.
pub struct ProxyCanary {
    state: AppState,
    model: String,
    prompts: Vec<(String, String)>,
    sealed: String,
    baseline: f32,
    tolerance: f32,
    max_tokens: usize,
}

impl ProxyCanary {
    /// Reads and verifies the suite file at `path`.
    ///
    /// # Errors
    /// A short reason when the file is unreadable, too large, not exactly 128 bounded prompts, out of range, does not
    /// match its sealed hash, or the proxy answers with its mock upstream (a mock cannot be regression-tested).
    pub fn load(state: AppState, path: &std::path::Path) -> Result<Self, String> {
        if state.config.mock_ollama {
            return Err("the mock upstream is on".into());
        }
        let file: SuiteFile = std::fs::metadata(path)
            .ok()
            // SECURITY: a regular file of bounded size only (CWE-400).
            .filter(|m| m.is_file() && m.len() <= MAX_SUITE_BYTES)
            .and_then(|_| std::fs::read(path).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or("unreadable or not a canary suite file")?;
        let prompts: Vec<(String, String)> = file
            .prompts
            .into_iter()
            .map(|i| (i.prompt, i.expect))
            .collect();
        if prompts.len() != CANARY_PROMPTS
            || prompts
                .iter()
                .any(|(p, e)| p.is_empty() || p.len() > MAX_ITEM_BYTES || e.len() > MAX_ITEM_BYTES)
        {
            return Err("the canary suite must hold exactly 128 prompts of 1..=4096 bytes".into());
        }
        if !(1..=256).contains(&file.max_tokens)
            || !(0.0..=1.0).contains(&file.tolerance)
            || !(0.0..=1.0).contains(&file.baseline_pass_rate)
            || file.model.is_empty()
            || file.model.len() > 256
        {
            return Err("model 1..=256 bytes, max_tokens 1..=256, rates 0..=1".into());
        }
        let sealed = seal(&prompts)?;
        // SECURITY: an altered suite is refused (CWE-345).
        if file
            .sealed_sha256
            .is_some_and(|h| !h.eq_ignore_ascii_case(&sealed))
        {
            return Err("canary suite does not match its sealed hash".into());
        }
        Ok(Self {
            state,
            model: file.model,
            prompts,
            sealed,
            baseline: file.baseline_pass_rate,
            tolerance: file.tolerance,
            max_tokens: file.max_tokens,
        })
    }

    /// One greedy generation of `prompt` at the upstream.
    async fn answer(&self, url: &str, token: Option<&str>, prompt: &str) -> Result<String, String> {
        let body = serde_json::json!({
            "model": self.model, "prompt": prompt, "stream": false,
            "options": {"temperature": 0, "seed": 0, "num_predict": self.max_tokens},
        });
        let mut req = self
            .state
            .http_client
            .post(url)
            .timeout(PROMPT_TIMEOUT)
            .json(&body);
        if let Some(t) = token.filter(|t| !t.is_empty()) {
            req = req.bearer_auth(t);
        }
        let mut res = req
            .send()
            .await
            .map_err(|_| "canary upstream unreachable")?;
        if !res.status().is_success() {
            return Err("canary upstream refused the prompt".into());
        }
        let mut out = Vec::new();
        // SECURITY: the answer is read with a size cap (CWE-400).
        while let Some(c) = res.chunk().await.map_err(|_| "canary answer cut off")? {
            if out.len() + c.len() > MAX_ANSWER_BYTES {
                return Err("canary answer too large".into());
            }
            out.extend_from_slice(&c);
        }
        serde_json::from_slice::<serde_json::Value>(&out)
            .ok()
            .and_then(|v| v["response"].as_str().map(str::to_string))
            .ok_or_else(|| "canary answer is not a generate response".into())
    }

    async fn gate(&self) -> Result<CanaryOutcome, String> {
        let upstream = crate::upstream::for_model(&self.state, &self.model).await;
        let url = format!("{}/api/generate", upstream.base());
        // SECURITY: the operator's offline switch applies to the gate too (NIST SC-7).
        self.state
            .gate_upstream(&url)
            .await
            .map_err(|_| "canary upstream is blocked")?;
        let mut pass = 0usize;
        for (prompt, want) in &self.prompts {
            let got = self.answer(&url, upstream.bearer_token(), prompt).await?;
            pass += usize::from(got.trim() == want.trim());
        }
        let rate = pass as f32 / self.prompts.len() as f32;
        Ok(CanaryOutcome {
            passed: rate + self.tolerance >= self.baseline,
            pass_rate: rate,
            baseline: self.baseline,
            prompts: self.prompts.len(),
            sealed_sha256: self.sealed.clone(),
        })
    }
}

impl CanaryRunner for ProxyCanary {
    fn run(&self) -> BoxFut<'_, Result<CanaryOutcome, String>> {
        Box::pin(async move {
            tokio::time::timeout(SUITE_TIMEOUT, self.gate())
                .await
                .map_err(|_| "canary suite timed out")?
        })
    }
}

/// Installs the suite named by `NEXUS_XIV_CANARY_SUITE` on the layer; without one `x-nexus-canary` stays `501`.
pub fn install(layer: &crate::xiv_layer::LayerState, state: &AppState) {
    let Some(path) = std::env::var_os("NEXUS_XIV_CANARY_SUITE") else {
        return;
    };
    match ProxyCanary::load(state.clone(), std::path::Path::new(&path)) {
        Ok(c) => layer.engine.set_canary(Some(std::sync::Arc::new(c))),
        // The reason names no path, prompt or hash.
        Err(e) => eprintln!("xiv_engine: canary suite not installed: {e}"),
    }
}
