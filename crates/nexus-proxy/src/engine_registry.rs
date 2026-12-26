// =============================================================================
// File: crates/nexus-proxy/src/engine_registry.rs
// Purpose: ALR-2 — N registered model engines (loopback-only URLs by default,
//          label, optional bearer token, and model-name routing while keeping
//          legacy Ollama and native runtime routing intact).
// Inputs:  the JSON list from `--registered-engines` (no tokens allowed there) or
//          from the environment variable NEXUS_REGISTERED_ENGINES.
// Security references: NIST SP 800-53 SC-7 / AC-3 / IA-5, OWASP ASVS V5/V13,
//                      CWE-20, CWE-214 (no token on a command line), CWE-319 (no
//                      plain HTTP to another computer without a word that says
//                      so), CWE-532, CWE-918.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::OnceLock;

static CLI_REGISTERED_ENGINES: OnceLock<String> = OnceLock::new();

/// Which addresses beyond this computer an operator allows for model servers: Ollama, the runtime and every
/// registered engine. The choice comes from `NEXUS_ALLOW_REMOTE_OLLAMA`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RemoteUpstreams {
    /// Only this computer (the default, and the meaning of every value that is not listed here).
    #[default]
    Refused,
    /// `1`, `true` or `yes`: also other computers, over HTTPS only.
    HttpsOnly,
    /// `plain-http`: also other computers over unencrypted HTTP. For a network that nobody else can read, such as the
    /// private network between two containers of one computer.
    PlainHttpToo,
}

impl RemoteUpstreams {
    /// The operator's choice from the environment.
    pub fn from_env() -> Self {
        Self::parse(&std::env::var("NEXUS_ALLOW_REMOTE_OLLAMA").unwrap_or_default())
    }

    /// Reads one value of the variable. SECURITY: an unknown value allows nothing (CWE-636).
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => Self::HttpsOnly,
            "plain-http" => Self::PlainHttpToo,
            _ => Self::Refused,
        }
    }

    /// Whether chats may be sent to `url`.
    ///
    /// # Errors
    /// A fixed text that says what is missing and how to allow it.
    ///
    /// # Security
    /// Questions, answers and an engine's token travel to this address. Over plain HTTP everyone on the way can read
    /// and change them, so that needs its own word and does not come along with "remote is allowed" (CWE-319, NIST
    /// SC-8). Without any permission only this computer can be named (CWE-918, NIST SC-7).
    pub fn check(self, url: &reqwest::Url) -> Result<(), &'static str> {
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        if matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]") {
            return Ok(());
        }
        match self {
            Self::Refused => Err(
                "must target loopback (NEXUS_ALLOW_REMOTE_OLLAMA=1 allows another computer over https, \
                 plain-http also over http in a network that nobody else can read)",
            ),
            Self::HttpsOnly if url.scheme() != "https" => Err(
                "must use https for another computer, because chats would travel unencrypted; \
                 NEXUS_ALLOW_REMOTE_OLLAMA=plain-http allows http in a network that nobody else can read",
            ),
            Self::HttpsOnly | Self::PlainHttpToo => Ok(()),
        }
    }
}

/// Redacted public view of one registered engine (`token` never serialized).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegisteredEngineSummary {
    pub label: String,
    pub url: String,
    pub models: Vec<String>,
    pub has_token: bool,
}

/// One registered inference engine endpoint (`ALR-2`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredEngine {
    pub label: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default)]
    pub models: Vec<String>,
}

impl std::fmt::Debug for RegisteredEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisteredEngine")
            .field("label", &self.label)
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("models", &self.models)
            .finish()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EngineRegistry {
    engines: Vec<RegisteredEngine>,
}

/// Validates an engine URL: HTTP(S) without credentials, query or fragment, on this computer unless `remote` allows
/// more (CWE-918, CWE-319).
pub fn validate_engine_url(raw_url: &str, remote: RemoteUpstreams) -> Result<(), String> {
    let parsed =
        reqwest::Url::parse(raw_url.trim()).map_err(|_| "invalid engine URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("engine URL must be HTTP(S) without credentials, query, or fragment".into());
    }
    remote
        .check(&parsed)
        .map_err(|why| format!("engine URL {why}"))
}

impl EngineRegistry {
    pub fn new(engines: Vec<RegisteredEngine>, remote: RemoteUpstreams) -> Result<Self, String> {
        let mut labels = BTreeSet::new();
        for eng in &engines {
            let lbl = eng.label.trim();
            if lbl.is_empty() || lbl.len() > 64 {
                return Err("engine label must be 1..=64 bytes".into());
            }
            if !labels.insert(lbl.to_string()) {
                return Err(format!("duplicate engine label: {lbl}"));
            }
            validate_engine_url(&eng.url, remote)?;
        }
        Ok(Self { engines })
    }

    pub fn engines(&self) -> &[RegisteredEngine] {
        &self.engines
    }

    /// Installs an explicit CLI `--registered-engines` override (`CCR-2`: CLI flag > env > default).
    pub fn install_cli_override(raw: Option<String>) {
        if let Some(val) = raw {
            let trimmed = val.trim().to_string();
            if !trimmed.is_empty() {
                let _ = CLI_REGISTERED_ENGINES.set(trimmed);
            }
        }
    }

    /// Parses and validates raw JSON into an `EngineRegistry` (fail closed on malformed JSON, duplicate labels, or SSRF).
    ///
    /// # Errors
    /// What is wrong with the list. The caller names where the list came from (variable or option), so that the name
    /// stands in the message once.
    pub fn from_raw(raw: &str, remote: RemoteUpstreams) -> Result<Option<Self>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let engines: Vec<RegisteredEngine> = serde_json::from_str(trimmed)
            .map_err(|e| format!("not a JSON list of engines: {e}"))?;
        if engines.len() > 64 {
            return Err("more than 64 engines".into());
        }
        Self::new(engines, remote).map(Some)
    }

    /// Parses the value of the `--registered-engines` option: like [`Self::from_raw`], but an entry with a `token` is
    /// refused.
    ///
    /// # Errors
    /// Those of [`Self::from_raw`], or a fixed text that names the environment variable to use instead. The token is
    /// never repeated in it (CWE-532).
    ///
    /// # Security
    /// Every user of the computer can read the command line of a running program, so a secret does not belong there
    /// (CWE-214, NIST IA-5).
    pub fn from_command_line(raw: &str, remote: RemoteUpstreams) -> Result<Option<Self>, String> {
        let registry = Self::from_raw(raw, remote)?;
        let has_token = registry
            .as_ref()
            .is_some_and(|r| r.summaries().iter().any(|e| e.has_token));
        if has_token {
            return Err(
                "an entry holds a token, and other users of this computer can read command lines; \
                 put the list into the environment variable NEXUS_REGISTERED_ENGINES instead and \
                 replace the token, because it was already visible"
                    .into(),
            );
        }
        Ok(registry)
    }

    /// Loads and validates `--registered-engines` CLI override or `NEXUS_REGISTERED_ENGINES` env JSON array.
    /// Returns `Ok(None)` when unset or blank; fails closed on invalid JSON, duplicate labels, or SSRF URLs.
    ///
    /// # Errors
    /// `invalid <option or variable>: <what is wrong>`, ready to be shown.
    pub fn from_env() -> Result<Option<Self>, String> {
        let raw_owned;
        let (source, raw) = if let Some(cli) = CLI_REGISTERED_ENGINES.get() {
            ("--registered-engines", cli.as_str())
        } else if let Ok(env_val) = std::env::var("NEXUS_REGISTERED_ENGINES") {
            raw_owned = env_val;
            ("NEXUS_REGISTERED_ENGINES", raw_owned.as_str())
        } else {
            return Ok(None);
        };
        Self::from_raw(raw, RemoteUpstreams::from_env())
            .map_err(|e| format!("invalid {source}: {e}"))
    }

    /// Returns a redacted list of engines (safe for Desktop Settings UI; tokens never returned).
    pub fn summaries(&self) -> Vec<RegisteredEngineSummary> {
        self.engines
            .iter()
            .map(|e| RegisteredEngineSummary {
                label: e.label.clone(),
                url: e.url.clone(),
                models: e.models.clone(),
                has_token: e.token.as_ref().is_some_and(|t| !t.trim().is_empty()),
            })
            .collect()
    }

    /// Routes a requested model name to the first registered engine advertising it.
    pub fn route_model(&self, model: &str) -> Option<&RegisteredEngine> {
        let target = model.trim();
        if target.is_empty() {
            return None;
        }
        self.engines
            .iter()
            .find(|eng| eng.models.iter().any(|m| m.trim() == target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alr2_registry_validates_loopback_redacts_tokens_and_routes_by_model() {
        let eng_a = RegisteredEngine {
            label: "ollama-local".into(),
            url: "http://127.0.0.1:11434".into(),
            token: Some("secret-tok-1".into()),
            models: vec!["qwen2.5:7b".into()],
        };
        let eng_b = RegisteredEngine {
            label: "nexus-runtime".into(),
            url: "http://127.0.0.1:11436".into(),
            token: None,
            models: vec!["nexus-3b.nexus".into()],
        };
        let reg = EngineRegistry::new(vec![eng_a, eng_b], RemoteUpstreams::Refused)
            .expect("valid registry");
        assert_eq!(
            reg.route_model("nexus-3b.nexus").map(|e| e.label.as_str()),
            Some("nexus-runtime")
        );
        assert_eq!(reg.route_model("unknown"), None);
        let dbg = format!("{:?}", reg.engines()[0]);
        assert!(!dbg.contains("secret-tok-1"));
        assert!(dbg.contains("[REDACTED]"));

        // Off-box SSRF URL refused by default.
        let remote = RegisteredEngine {
            label: "remote".into(),
            url: "http://169.254.169.254/latest".into(),
            token: None,
            models: vec![],
        };
        assert!(EngineRegistry::new(vec![remote], RemoteUpstreams::Refused).is_err());

        // Summaries redact bearer tokens (has_token only).
        let summaries = reg.summaries();
        assert_eq!(summaries.len(), 2);
        assert!(summaries[0].has_token);
        assert!(!summaries[1].has_token);
        let json_out = serde_json::to_string(&summaries).unwrap();
        assert!(!json_out.contains("secret-tok-1"));
    }

    /// CWE-214: a token is accepted from the environment form of the list and refused on the command line.
    #[test]
    fn a_token_is_refused_on_the_command_line_only() {
        let with_token = r#"[{"label":"a","url":"http://127.0.0.1:8000","token":"secret-tok-2"}]"#;
        let env = EngineRegistry::from_raw(with_token, RemoteUpstreams::Refused)
            .unwrap()
            .unwrap();
        assert!(env.summaries()[0].has_token);
        let refused =
            EngineRegistry::from_command_line(with_token, RemoteUpstreams::Refused).unwrap_err();
        assert!(refused.contains("NEXUS_REGISTERED_ENGINES"));
        assert!(!refused.contains("secret-tok-2"));
        // The list itself does not name the variable: `from_env` and the command line put their own name in front.
        let broken = EngineRegistry::from_raw("[{", RemoteUpstreams::Refused).unwrap_err();
        assert!(broken.starts_with("not a JSON list of engines"), "{broken}");
        // The same list without a token, or with an empty one, stays fine; other refusals stay the same.
        for ok in [
            r#"[{"label":"a","url":"http://127.0.0.1:8000","models":["m"]}]"#,
            r#"[{"label":"a","url":"http://127.0.0.1:8000","token":"","models":["m"]}]"#,
        ] {
            let list = EngineRegistry::from_command_line(ok, RemoteUpstreams::Refused)
                .unwrap()
                .unwrap();
            assert_eq!(list.engines().len(), 1);
        }
        assert_eq!(
            EngineRegistry::from_command_line("  ", RemoteUpstreams::Refused),
            Ok(None)
        );
        assert!(EngineRegistry::from_command_line(
            r#"[{"label":"a","url":"http://169.254.169.254/x","models":[]}]"#,
            RemoteUpstreams::Refused
        )
        .is_err());
    }

    /// CWE-319: "remote is allowed" means HTTPS; plain HTTP to another computer needs its own word; this computer is
    /// always allowed; a value that nobody knows allows nothing.
    #[test]
    fn plain_http_to_another_computer_needs_its_own_word() {
        for v in ["1", "true", " YES "] {
            assert_eq!(RemoteUpstreams::parse(v), RemoteUpstreams::HttpsOnly, "{v}");
        }
        for v in ["", "0", "no", "http", "2", "https"] {
            assert_eq!(RemoteUpstreams::parse(v), RemoteUpstreams::Refused, "{v}");
        }
        assert_eq!(
            RemoteUpstreams::parse("Plain-HTTP"),
            RemoteUpstreams::PlainHttpToo
        );
        let http = "http://192.0.2.7:11434";
        let https = "https://models.example:11434";
        for (choice, http_ok, https_ok) in [
            (RemoteUpstreams::Refused, false, false),
            (RemoteUpstreams::HttpsOnly, false, true),
            (RemoteUpstreams::PlainHttpToo, true, true),
        ] {
            assert_eq!(validate_engine_url(http, choice).is_ok(), http_ok);
            assert_eq!(validate_engine_url(https, choice).is_ok(), https_ok);
            assert!(validate_engine_url("http://127.0.0.1:11434", choice).is_ok());
            assert!(validate_engine_url("http://[::1]:11434", choice).is_ok());
            // Names that only look like this computer stay another computer.
            assert_eq!(
                validate_engine_url("http://localhost.example:1", choice).is_ok(),
                http_ok
            );
        }
        let why = validate_engine_url(http, RemoteUpstreams::HttpsOnly).unwrap_err();
        assert!(why.contains("https") && why.contains("plain-http"), "{why}");
    }
}
