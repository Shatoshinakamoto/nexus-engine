//! File: claude-rust/core/src/web_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the bridge handlers for web search and page reading in Develop chats (plan DEV-26): `web.search`
//! (ask the person's search connection, SearXNG or Brave) and `web.fetch` (read one public https page as text).
//! The rules live in crate::web; this file adds the Connections switch, the key lookup and the activity log.
//! Inputs: window payloads (untrusted). Outputs: `{ok, results}` / `{ok, page: {url, title, text}}` envelopes.
//!
//! Security controls:
//! - Refused while Connections are off (NIST AC-4); a search goes only to a search connection the person added
//!   and confirmed (its host and key were shown in a native dialog; crate::connections), Brave only to its fixed
//!   API host (CWE-522, CWE-918).
//! - Pages: public https addresses only, DNS pinned, redirects re-checked (crate::catalog_search fetch_page;
//!   CWE-918); text only, capped (crate::web; CWE-79, CWE-400).
//! - Each search and page read is written to the activity log with the host only, not the query (the query can
//!   hold private words; CWE-532, NIST AU-2).
//!
//! Dependencies: crate::web, crate::connections, crate::catalog_search, crate::secrets.

use super::*;

const WEB_TIMEOUT: Duration = Duration::from_secs(15);

fn web_bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

fn fetch_failure(e: crate::catalog_search::FetchError, what: &str) -> Value {
    match e {
        crate::catalog_search::FetchError::Timeout => {
            json!({ "ok": false, "error": format!("{what} did not answer in time."), "code": "E_TIMEOUT" })
        }
        crate::catalog_search::FetchError::TooLarge => {
            json!({ "ok": false, "error": format!("{what} sent more than 2 MiB."), "code": "E_TOO_LARGE" })
        }
        crate::catalog_search::FetchError::Unreachable => json!({
            "ok": false,
            "error": format!("{what} could not be reached (only public https addresses are read)."),
            "code": "E_UNAVAILABLE"
        }),
    }
}

impl Bridge {
    /// `web.search {query, connectionId?}`: the first search connection, or the one named.
    pub(super) async fn web_search(&self, p: &Value) -> Result<Value, BridgeError> {
        let q = match crate::web::check_query(field(p, "query").and_then(Value::as_str).unwrap_or("")) {
            Ok(q) => q,
            Err(e) => return Ok(web_bad(e)),
        };
        let st = self.connections_state().await?;
        if !st.enabled {
            return Ok(
                json!({ "ok": false, "error": "Connections are off. Switch them on in Connections to search the web.", "code": "E_PRIVACY_LOCK" }),
            );
        }
        let wanted = field(p, "connectionId").and_then(Value::as_str);
        let Some(c) = st
            .items
            .into_iter()
            .filter(|c| c.kind.is_search())
            .find(|c| wanted.is_none_or(|w| w == c.id))
        else {
            return Ok(web_bad(
                "Add a search service under Connections first (SearXNG or Brave Search).",
            ));
        };
        let key = match &c.secret {
            Some(name) => {
                let secrets = Arc::clone(&self.deps.secrets);
                let n = name.clone();
                match blocking(move || secrets.get(&n)).await? {
                    Some(k) => Some(k),
                    None => {
                        return Ok(web_bad(
                            "The key this search connection uses is not stored. Add it under Settings › Keys.",
                        ))
                    }
                }
            }
            None => None,
        };
        let max = crate::web::MAX_PAGE_BYTES;
        let reply = match (c.kind, key) {
            (crate::connections::Kind::Brave, Some(k)) => {
                self.deps
                    .catalog
                    .get_header(crate::web::brave_url(&q), "x-subscription-token", k, WEB_TIMEOUT, max)
                    .await
            }
            (crate::connections::Kind::Brave, None) => return Ok(web_bad("A Brave connection needs its API key.")),
            (_, Some(k)) => {
                self.deps
                    .catalog
                    .get_bearer(crate::web::searxng_url(&c.base_url, &q), k, WEB_TIMEOUT, max)
                    .await
            }
            (_, None) => {
                self.deps
                    .catalog
                    .get(crate::web::searxng_url(&c.base_url, &q), WEB_TIMEOUT, max)
                    .await
            }
        };
        let out = match reply {
            Ok(r) if (200..300).contains(&r.status) => {
                let parsed = if c.kind == crate::connections::Kind::Brave {
                    crate::web::parse_brave(&r.text)
                } else {
                    crate::web::parse_searxng(&r.text)
                };
                match parsed {
                    Some(results) => json!({ "ok": true, "results": results, "via": c.name }),
                    None => web_bad("The search service answered, but not with results this app can read (SearXNG needs format=json enabled)."),
                }
            }
            Ok(r) if r.status == 401 || r.status == 403 || r.status == 429 => {
                web_bad("The search service refused the request (key, permissions or rate limit).")
            }
            Ok(_) => web_bad("The search service answered with an error."),
            Err(e) => fetch_failure(e, "The search service"),
        };
        self.audit(NewAuditEntry {
            action: "web.search".into(),
            target: utf16_prefix(&c.host(), 200),
            decision: "auto".into(),
            detail: if out["ok"] == true { "Searched".into() } else { "Search failed".into() },
            digest: NO_DIGEST.into(),
        })
        .await;
        Ok(out)
    }

    /// `web.fetch {url}`: one public https page as plain text.
    pub(super) async fn web_fetch(&self, p: &Value) -> Result<Value, BridgeError> {
        let url = match crate::web::check_page_url(field(p, "url").and_then(Value::as_str).unwrap_or("")) {
            Ok(u) => u,
            Err(e) => return Ok(web_bad(e)),
        };
        let st = self.connections_state().await?;
        if !st.enabled {
            return Ok(
                json!({ "ok": false, "error": "Connections are off. Switch them on in Connections to read web pages.", "code": "E_PRIVACY_LOCK" }),
            );
        }
        let host = url.host_str().unwrap_or("").to_string();
        let out = match self
            .deps
            .catalog
            .fetch_page(url.to_string(), WEB_TIMEOUT, crate::web::MAX_PAGE_BYTES)
            .await
        {
            Ok(r) if r.status == 415 => web_bad("That address is not a web page with text."),
            Ok(r) if (200..300).contains(&r.status) => {
                let (title, text) = crate::web::html_to_text(&r.text);
                json!({ "ok": true, "page": { "url": url.to_string(), "title": title, "text": text } })
            }
            Ok(r) => web_bad(format!("The site answered with HTTP {}.", r.status)),
            Err(e) => fetch_failure(e, "The page"),
        };
        self.audit(NewAuditEntry {
            action: "web.fetch".into(),
            target: utf16_prefix(&host, 200),
            decision: "auto".into(),
            detail: if out["ok"] == true { "Read".into() } else { "Not read".into() },
            digest: NO_DIGEST.into(),
        })
        .await;
        Ok(out)
    }
}
