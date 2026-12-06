//! File: claude-rust/core/src/github_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the bridge handlers for GitHub repository support in the Develop tab (plan DEV-25): `github.repo`
//! (facts about one repository), `github.tree` (its file list) and `github.file` (one text file). The rules and
//! parsers live in crate::github; this file adds the Connections switch, the optional token and the requests.
//! Inputs: window payloads (untrusted). Outputs: `{ok, ...}` envelopes; one activity-log entry per file read.
//!
//! Security controls:
//! - Refused while Connections are switched off (the one switch for contacting other services; NIST AC-4).
//! - Requests go only to `https://api.github.com/repos/...` built by crate::github from allow-listed parts, checked
//!   again right before sending; https only, no redirects, 10 s, capped answers (CWE-918, CWE-601, CWE-400).
//! - The stored key `GITHUB_TOKEN`, when present, is sent only with these requests and never returned or logged
//!   (CWE-522, CWE-532).
//! - File reads are written to the activity log with the repository and path (NIST AU-2).
//!
//! Dependencies: crate::github, crate::catalog_search (the shared https fetcher), crate::secrets.

use super::*;

/// Time limit of one GitHub request.
const GITHUB_TIMEOUT: Duration = Duration::from_secs(10);

fn gh_bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

impl Bridge {
    /// One GET to the GitHub API with the stored token when there is one. Returns the answer text or a window
    /// envelope describing the failure.
    async fn github_get(&self, url: String) -> Result<Result<String, Value>, BridgeError> {
        // SECURITY: the address must still be a GitHub API address this crate built (CWE-918).
        if !crate::github::is_api_url(&url) {
            return Ok(Err(gh_bad("Not a GitHub address.")));
        }
        let st = self.connections_state().await?;
        if !st.enabled {
            return Ok(Err(
                json!({ "ok": false, "error": "Connections are off. Switch them on in Connections to read GitHub.", "code": "E_PRIVACY_LOCK" }),
            ));
        }
        let secrets = Arc::clone(&self.deps.secrets);
        let token = blocking(move || secrets.get(crate::github::TOKEN_NAME)).await?;
        let max = crate::github::MAX_REPLY_BYTES;
        let reply = match token {
            Some(t) => self.deps.catalog.get_bearer(url, t, GITHUB_TIMEOUT, max).await,
            None => self.deps.catalog.get(url, GITHUB_TIMEOUT, max).await,
        };
        Ok(match reply {
            Ok(r) if (200..300).contains(&r.status) => Ok(r.text),
            Ok(r) if r.status == 404 => Err(gh_bad(
                "Not found on GitHub. Check the name; a private repository needs a GITHUB_TOKEN key (Settings › Keys).",
            )),
            Ok(r) if r.status == 401 || r.status == 403 => Err(gh_bad(
                "GitHub refused the request (token, permissions or rate limit). A GITHUB_TOKEN key raises the limit.",
            )),
            Ok(_) => Err(gh_bad("GitHub answered with an error.")),
            Err(crate::catalog_search::FetchError::Timeout) => {
                Err(json!({ "ok": false, "error": "GitHub did not answer within 10 seconds.", "code": "E_TIMEOUT" }))
            }
            Err(crate::catalog_search::FetchError::TooLarge) => {
                Err(json!({ "ok": false, "error": "GitHub's answer was too large.", "code": "E_TOO_LARGE" }))
            }
            Err(crate::catalog_search::FetchError::Unreachable) => {
                Err(json!({ "ok": false, "error": "GitHub could not be reached.", "code": "E_UNAVAILABLE" }))
            }
        })
    }

    fn github_repo_field(p: &Value) -> Result<String, Value> {
        crate::github::check_repo(field(p, "repo").and_then(Value::as_str).unwrap_or(""))
            .map_err(gh_bad)
    }

    fn github_ref_field(p: &Value) -> Result<String, Value> {
        crate::github::check_ref(field(p, "ref").and_then(Value::as_str).unwrap_or(""))
            .map_err(gh_bad)
    }

    /// `github.repo {repo}`.
    pub(super) async fn github_repo(&self, p: &Value) -> Result<Value, BridgeError> {
        let repo = match Self::github_repo_field(p) {
            Ok(r) => r,
            Err(v) => return Ok(v),
        };
        Ok(match self.github_get(crate::github::repo_url(&repo)).await? {
            Ok(text) => match crate::github::parse_repo(&text) {
                Some(v) => json!({ "ok": true, "repo": v }),
                None => gh_bad("GitHub's answer was not readable."),
            },
            Err(v) => v,
        })
    }

    /// `github.tree {repo, ref?}`: the repository's files (the default branch when `ref` is empty).
    pub(super) async fn github_tree(&self, p: &Value) -> Result<Value, BridgeError> {
        let repo = match Self::github_repo_field(p) {
            Ok(r) => r,
            Err(v) => return Ok(v),
        };
        let mut git_ref = match Self::github_ref_field(p) {
            Ok(r) => r,
            Err(v) => return Ok(v),
        };
        if git_ref.is_empty() {
            match self.github_get(crate::github::repo_url(&repo)).await? {
                Ok(text) => match crate::github::parse_repo(&text) {
                    Some(v) => git_ref = v["defaultBranch"].as_str().unwrap_or("").to_string(),
                    None => return Ok(gh_bad("GitHub's answer was not readable.")),
                },
                Err(v) => return Ok(v),
            }
        }
        if git_ref.is_empty() {
            return Ok(gh_bad("The repository has no default branch."));
        }
        Ok(match self.github_get(crate::github::tree_url(&repo, &git_ref)).await? {
            Ok(text) => match crate::github::parse_tree(&text) {
                Some(mut v) => {
                    v["ref"] = json!(git_ref);
                    v["ok"] = json!(true);
                    v
                }
                None => gh_bad("GitHub's answer was not readable."),
            },
            Err(v) => v,
        })
    }

    /// `github.file {repo, path, ref?}`: one text file (512 KiB at most).
    pub(super) async fn github_file(&self, p: &Value) -> Result<Value, BridgeError> {
        let repo = match Self::github_repo_field(p) {
            Ok(r) => r,
            Err(v) => return Ok(v),
        };
        let git_ref = match Self::github_ref_field(p) {
            Ok(r) => r,
            Err(v) => return Ok(v),
        };
        let path = match crate::github::check_path(field(p, "path").and_then(Value::as_str).unwrap_or("")) {
            Ok(x) => x,
            Err(e) => return Ok(gh_bad(e)),
        };
        let out = match self.github_get(crate::github::file_url(&repo, &path, &git_ref)).await? {
            Ok(text) => match crate::github::parse_file(&text) {
                Ok(v) => json!({ "ok": true, "file": v }),
                Err(e) => gh_bad(e),
            },
            Err(v) => v,
        };
        self.audit(NewAuditEntry {
            action: "github.file".into(),
            target: utf16_prefix(&format!("{repo}:{path}"), 200),
            decision: "auto".into(),
            detail: if out["ok"] == true { "Read".into() } else { "Not read".into() },
            digest: NO_DIGEST.into(),
        })
        .await;
        Ok(out)
    }
}
