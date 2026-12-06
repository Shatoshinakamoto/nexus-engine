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
//! - GitHub alternatives (owner request 2026-12-06): a repository named `host/path` goes to GitLab or Gitea /
//!   Forgejo through crate::forge: only the known public hosts (gitlab.com, codeberg.org, gitea.com) or a server the
//!   person saved under Connections (kind `gitlab` / `gitea`); its token goes only to that server.
//!
//! Dependencies: crate::github, crate::forge, crate::catalog_search (the shared https fetcher), crate::secrets.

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

    /// Finds the server for a non-GitHub repository: (API kind, API root, token). Known public hosts use their
    /// stored key (`GITLAB_TOKEN`, `CODEBERG_TOKEN`, `GITEA_TOKEN`); other hosts need a saved Connection of kind
    /// `gitlab` or `gitea` whose address has the same host and port, and use that connection's key.
    /// Security: the API root must be https on exactly the repository's host (CWE-918, CWE-522).
    async fn forge_server(
        &self,
        repo: &crate::forge::ForgeRepo,
    ) -> Result<Result<(crate::forge::ForgeKind, String, Option<String>), Value>, BridgeError> {
        let st = self.connections_state().await?;
        if !st.enabled {
            return Ok(Err(
                json!({ "ok": false, "error": "Connections are off. Switch them on in Connections to read repositories.", "code": "E_PRIVACY_LOCK" }),
            ));
        }
        let (kind, base, key) = if let Some((kind, key)) = crate::forge::known(&repo.host) {
            (kind, format!("https://{}", repo.host), Some(key.to_string()))
        } else {
            let found = st.items.iter().find(|c| {
                c.kind.is_forge()
                    && url::Url::parse(&c.base_url)
                        .ok()
                        .map(|u| {
                            let hp = match u.port() {
                                Some(port) => format!("{}:{port}", u.host_str().unwrap_or("")),
                                None => u.host_str().unwrap_or("").to_string(),
                            };
                            hp.eq_ignore_ascii_case(&repo.host)
                        })
                        .unwrap_or(false)
            });
            let Some(c) = found else {
                return Ok(Err(gh_bad(format!(
                    "Add {} under Connections as a GitLab or Gitea/Forgejo server first.",
                    repo.host
                ))));
            };
            let kind = if c.kind == crate::connections::Kind::Gitlab {
                crate::forge::ForgeKind::Gitlab
            } else {
                crate::forge::ForgeKind::Gitea
            };
            (kind, c.base_url.clone(), c.secret.clone())
        };
        // SECURITY: re-check the root: https, and the same host the person named (CWE-918).
        let ok = url::Url::parse(&base)
            .map(|u| u.scheme() == "https" && crate::connections::check_base_url(&base).is_ok())
            .unwrap_or(false);
        if !ok {
            return Ok(Err(gh_bad("That server's address is not allowed.")));
        }
        let token = match key {
            Some(name) => {
                let secrets = Arc::clone(&self.deps.secrets);
                blocking(move || secrets.get(&name)).await?
            }
            None => None,
        };
        Ok(Ok((kind, crate::forge::api_root(&base, kind), token)))
    }

    /// One GET to a GitLab or Gitea/Forgejo API, only under `api` (checked again here), with the token if any.
    async fn forge_get(&self, url: String, api: &str, token: Option<String>, max: usize) -> Result<String, Value> {
        // SECURITY: only addresses under the checked API root (CWE-918).
        if !url.starts_with(&format!("{api}/")) {
            return Err(gh_bad("Not a repository server address."));
        }
        let reply = match token {
            Some(t) => self.deps.catalog.get_bearer(url, t, GITHUB_TIMEOUT, max).await,
            None => self.deps.catalog.get(url, GITHUB_TIMEOUT, max).await,
        };
        match reply {
            Ok(r) if (200..300).contains(&r.status) => Ok(r.text),
            Ok(r) if r.status == 404 => Err(gh_bad("Not found on that server. Check the name; a private repository needs that server's key.")),
            Ok(r) if r.status == 401 || r.status == 403 => Err(gh_bad("The server refused the request (key, permissions or rate limit).")),
            Ok(_) => Err(gh_bad("The server answered with an error.")),
            Err(crate::catalog_search::FetchError::Timeout) => {
                Err(json!({ "ok": false, "error": "The server did not answer within 10 seconds.", "code": "E_TIMEOUT" }))
            }
            Err(crate::catalog_search::FetchError::TooLarge) => {
                Err(json!({ "ok": false, "error": "The answer was too large (files are limited to 512 KiB).", "code": "E_TOO_LARGE" }))
            }
            Err(crate::catalog_search::FetchError::Unreachable) => {
                Err(json!({ "ok": false, "error": "The server could not be reached.", "code": "E_UNAVAILABLE" }))
            }
        }
    }

    /// The repository name as a non-GitHub repository, None for GitHub, or an error envelope.
    fn forge_field(p: &Value) -> Result<Option<crate::forge::ForgeRepo>, Value> {
        crate::forge::split(field(p, "repo").and_then(Value::as_str).unwrap_or("")).map_err(gh_bad)
    }

    /// `github.repo` for GitLab / Gitea / Forgejo.
    async fn forge_repo(&self, repo: &crate::forge::ForgeRepo) -> Result<Value, BridgeError> {
        let (kind, api, token) = match self.forge_server(repo).await? {
            Ok(x) => x,
            Err(v) => return Ok(v),
        };
        let url = crate::forge::repo_url(&api, kind, &repo.path);
        Ok(match self.forge_get(url, &api, token, crate::github::MAX_REPLY_BYTES).await {
            Ok(text) => match crate::forge::parse_repo(&text, kind, repo) {
                Some(v) => json!({ "ok": true, "repo": v }),
                None => gh_bad("The server's answer was not readable."),
            },
            Err(v) => v,
        })
    }

    /// `github.tree` for GitLab / Gitea / Forgejo.
    async fn forge_tree(&self, repo: &crate::forge::ForgeRepo, git_ref: String) -> Result<Value, BridgeError> {
        let (kind, api, token) = match self.forge_server(repo).await? {
            Ok(x) => x,
            Err(v) => return Ok(v),
        };
        let mut git_ref = git_ref;
        if git_ref.is_empty() {
            let url = crate::forge::repo_url(&api, kind, &repo.path);
            match self.forge_get(url, &api, token.clone(), crate::github::MAX_REPLY_BYTES).await {
                Ok(text) => match crate::forge::parse_repo(&text, kind, repo) {
                    Some(v) => git_ref = v["defaultBranch"].as_str().unwrap_or("").to_string(),
                    None => return Ok(gh_bad("The server's answer was not readable.")),
                },
                Err(v) => return Ok(v),
            }
        }
        if git_ref.is_empty() {
            return Ok(gh_bad("The repository has no default branch."));
        }
        let mut out = match kind {
            crate::forge::ForgeKind::Gitea => {
                let url = crate::forge::tree_url(&api, kind, &repo.path, &git_ref, 1);
                match self.forge_get(url, &api, token, crate::github::MAX_REPLY_BYTES).await {
                    // Gitea / Forgejo answer in GitHub's shape.
                    Ok(text) => match crate::github::parse_tree(&text) {
                        Some(v) => v,
                        None => return Ok(gh_bad("The server's answer was not readable.")),
                    },
                    Err(v) => return Ok(v),
                }
            }
            crate::forge::ForgeKind::Gitlab => {
                let mut files = Vec::new();
                let mut more = false;
                for page in 1..=crate::forge::MAX_GITLAB_PAGES {
                    let url = crate::forge::tree_url(&api, kind, &repo.path, &git_ref, page);
                    let (got, n) = match self.forge_get(url, &api, token.clone(), crate::github::MAX_REPLY_BYTES).await {
                        Ok(text) => match crate::forge::parse_gitlab_tree_page(&text) {
                            Some(x) => x,
                            None => return Ok(gh_bad("The server's answer was not readable.")),
                        },
                        Err(v) => return Ok(v),
                    };
                    files.extend(got);
                    // SECURITY: bounded paging (CWE-400).
                    if n < 100 || files.len() >= crate::github::MAX_TREE_ENTRIES {
                        break;
                    }
                    more = page == crate::forge::MAX_GITLAB_PAGES;
                }
                crate::forge::cap_files(files, more)
            }
        };
        out["ref"] = json!(git_ref);
        out["ok"] = json!(true);
        Ok(out)
    }

    /// `github.file` for GitLab / Gitea / Forgejo.
    async fn forge_file(&self, repo: &crate::forge::ForgeRepo, path: &str, git_ref: &str) -> Result<Value, BridgeError> {
        let (kind, api, token) = match self.forge_server(repo).await? {
            Ok(x) => x,
            Err(v) => return Ok(v),
        };
        let url = crate::forge::file_url(&api, kind, &repo.path, path, git_ref);
        let max = match kind {
            crate::forge::ForgeKind::Gitlab => crate::github::MAX_FILE_BYTES,
            crate::forge::ForgeKind::Gitea => crate::github::MAX_REPLY_BYTES,
        };
        Ok(match self.forge_get(url, &api, token, max).await {
            Ok(text) => {
                let parsed = match kind {
                    crate::forge::ForgeKind::Gitlab => crate::forge::parse_raw_file(path, &text),
                    crate::forge::ForgeKind::Gitea => crate::github::parse_file(&text),
                };
                match parsed {
                    Ok(v) => json!({ "ok": true, "file": v }),
                    Err(e) => gh_bad(e),
                }
            }
            Err(v) => v,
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
        match Self::forge_field(p) {
            Ok(Some(f)) => return self.forge_repo(&f).await,
            Ok(None) => {}
            Err(v) => return Ok(v),
        }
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
        match Self::forge_field(p) {
            Ok(Some(f)) => {
                return match Self::github_ref_field(p) {
                    Ok(r) => self.forge_tree(&f, r).await,
                    Err(v) => Ok(v),
                }
            }
            Ok(None) => {}
            Err(v) => return Ok(v),
        }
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
        if let Ok(Some(f)) = Self::forge_field(p) {
            let git_ref = match Self::github_ref_field(p) {
                Ok(r) => r,
                Err(v) => return Ok(v),
            };
            let path = match crate::github::check_path(field(p, "path").and_then(Value::as_str).unwrap_or("")) {
                Ok(x) => x,
                Err(e) => return Ok(gh_bad(e)),
            };
            let out = self.forge_file(&f, &path, &git_ref).await?;
            self.audit(NewAuditEntry {
                action: "github.file".into(),
                target: utf16_prefix(&format!("{}/{}:{path}", f.host, f.path), 200),
                decision: "auto".into(),
                detail: if out["ok"] == true { "Read".into() } else { "Not read".into() },
                digest: NO_DIGEST.into(),
            })
            .await;
            return Ok(out);
        }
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
