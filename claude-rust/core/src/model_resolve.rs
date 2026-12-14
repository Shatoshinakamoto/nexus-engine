//! File: claude-rust/core/src/model_resolve.rs
//! Purpose: the source-side half of a model download shared by Models › Discover (crate::hub_bridge) and the
//!          `nexus get` command (plan row NTI-129, crate::model_get): read a source's JSON answer, list a
//!          repository's download options (variants) for any supported source, and turn one option into the
//!          checked file list a download job takes. Keeping one copy means the terminal and the window apply the
//!          very same checks ("same checks as Discover").
//! Inputs: source answers (untrusted JSON) read through a [`Fetcher`] (no redirects, size-capped) and, for Docker
//!         Hub manifests, the download transport's [`RangeSource::docker_manifest`].
//! Outputs: variant JSON values (crate::hub::variants shape) and [`JobFile`] lists.
//! Security controls:
//!  - Every address is re-checked against that source's own hosts right before the request; Hugging Face must
//!    be `huggingface.co` itself (CWE-918, NIST SC-7).
//!  - Answers are size-capped by the fetcher (CWE-400) and parsed with serde only (CWE-502).
//!  - File lists come from a fresh source answer (or the Docker manifest), never from the caller; pickle options
//!    are refused here (CWE-20, CWE-502, CWE-639).
//!  - Gated / private repositories are refused instead of asking for credentials (no secrets handled here).
//!
//! Dependencies: crate::catalog_search (Fetcher), crate::hub, crate::hub_downloads (JobFile, RangeSource),
//! crate::source_* parsers, crate::agent_auto (available memory for fit badges).

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use crate::catalog_search::{FetchError, Fetcher};
use crate::hub::{self, RepoId};
use crate::hub_downloads::{JobFile, RangeSource};
use crate::model_sources::SourceId;

/// Time allowed for one source answer.
pub const TIMEOUT: Duration = Duration::from_secs(15);
/// Largest file-tree / tag-list answer read.
pub const TREE_MAX_BYTES: usize = 8 << 20;
/// Largest model card read (returned as text, not JSON).
pub const CARD_MAX_BYTES: usize = 512 << 10;

/// A refusal or failure, with the same codes the bridge uses (`E_BAD_REQUEST`, `E_NOT_FOUND`, ...).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolveError {
    pub code: &'static str,
    pub message: String,
}

impl ResolveError {
    /// A refusal of the request itself.
    pub fn bad(message: impl Into<String>) -> Self {
        ResolveError {
            code: "E_BAD_REQUEST",
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// The source side of one download: a fetcher for JSON answers and the download transport (Docker manifests).
pub struct Resolver<'a> {
    pub fetcher: &'a dyn Fetcher,
    pub transport: Arc<dyn RangeSource>,
    /// The person's mature-content switch (Civitai; D10 switchable default, off unless they turned it on).
    pub mature: bool,
}

impl Resolver<'_> {
    /// GETs a JSON answer (or, for model cards read with [`CARD_MAX_BYTES`], text) from one source.
    /// Security: https on that source's own hosts only, checked right before the request (CWE-918).
    pub async fn json(&self, source: SourceId, url: String, max: usize) -> Result<Value, ResolveError> {
        let name = source.label();
        let ok = source.allows_url(&url)
            && (source != SourceId::HuggingFace
                || url::Url::parse(&url).is_ok_and(|u| u.host_str() == Some(hub::HUB_HOST)));
        if !ok {
            return Err(ResolveError::bad(format!("Refused an address outside {name}.")));
        }
        // NTI-126: with a Hugging Face mirror set, the request goes to the mirror (hash answers stay on
        // huggingface.co unless the person chose otherwise); the mirror's name must resolve to public addresses.
        let routed = if source == SourceId::HuggingFace {
            crate::model_sources::route_hf(&url)
        } else {
            url.clone()
        };
        let mut reply = if routed != url {
            crate::model_sources::check_mirror_resolves_public(&routed)
                .await
                .map_err(|m| ResolveError {
                    code: "E_NOT_ALLOWED",
                    message: m,
                })?;
            self.fetcher.get(routed, TIMEOUT, max).await
        } else {
            self.fetcher.get(url.clone(), TIMEOUT, max).await
        };
        // A mirror that redirects (hf-mirror.com sends clients outside its region to huggingface.co) is followed
        // by asking the canonical Hub address directly; JSON fetches never follow redirects themselves (CWE-601).
        if crate::model_sources::route_hf(&url) != url && matches!(&reply, Ok(r) if (300..400).contains(&r.status)) {
            reply = self.fetcher.get(url, TIMEOUT, max).await;
        }
        let reply = reply.map_err(|e| match e {
            FetchError::Timeout => ResolveError {
                code: "E_TIMEOUT",
                message: format!("{name} did not answer in time."),
            },
            FetchError::TooLarge => ResolveError {
                code: "E_TOO_LARGE",
                message: format!("{name}'s answer was too large."),
            },
            FetchError::Unreachable => ResolveError {
                code: "E_UNAVAILABLE",
                message: format!("{name} could not be reached."),
            },
        })?;
        match reply.status {
            401 | 403 => {
                return Err(ResolveError {
                    code: "E_NOT_ALLOWED",
                    message: "This repository is gated or private; NEXUS only opens public repositories.".into(),
                })
            }
            404 => {
                return Err(ResolveError {
                    code: "E_NOT_FOUND",
                    message: format!("{name} has no such repository."),
                })
            }
            429 => {
                return Err(ResolveError {
                    code: "E_BUSY",
                    message: format!("{name} asked to slow down. Try again in a minute."),
                })
            }
            s if !(200..300).contains(&s) => {
                return Err(ResolveError {
                    code: "E_UNAVAILABLE",
                    message: format!("{name} answered HTTP {s}."),
                })
            }
            _ => {}
        }
        if max == CARD_MAX_BYTES {
            return Ok(Value::String(reply.text));
        }
        serde_json::from_str(&reply.text).map_err(|_| ResolveError::bad(format!("{name}'s answer was not JSON.")))
    }

    /// A Civitai model's details, screened again by the safe-content lock wherever they are used (NTI-122).
    pub async fn civitai_model(&self, repo: &RepoId) -> Result<Value, ResolveError> {
        let url = crate::source_civitai::info_url(repo).ok_or_else(|| ResolveError::bad("Unknown Civitai model."))?;
        self.json(SourceId::Civitai, url, 4 << 20).await
    }

    /// The files and digests of one Docker Hub tag, read from its manifest (NTI-121).
    pub async fn docker_files(
        &self,
        repo: &RepoId,
        tag: &str,
    ) -> Result<Vec<crate::source_docker::ManifestFile>, ResolveError> {
        let tag = crate::source_docker::check_tag(tag).ok_or_else(|| ResolveError::bad("Unknown tag."))?;
        let m = self
            .transport
            .docker_manifest(repo.clone(), tag.to_string())
            .await
            .map_err(|e| ResolveError {
                code: "E_UNAVAILABLE",
                message: e,
            })?;
        crate::source_docker::manifest_files(&m, repo, tag).map_err(ResolveError::bad)
    }

    /// Every download option of `repo` at `rev` on `source`, with fit badges for this machine.
    pub async fn variants(&self, source: SourceId, repo: &RepoId, rev: &str) -> Result<Vec<Value>, ResolveError> {
        let avail = crate::agent_auto::memory().map(|m| m.available);
        let files = match source {
            SourceId::Ollama => {
                // NTI-120: the revision is the tag; one option built from that tag's manifest.
                let tag = crate::source_docker::check_tag(rev).ok_or_else(|| ResolveError::bad("Unknown tag."))?;
                let m = self
                    .json(source, crate::source_ollama::manifest_url(repo, tag), 1 << 20)
                    .await?;
                return crate::source_ollama::variant(&m, repo, tag, avail, crate::hub_shelf::SHELF_CTX)
                    .map(|v| vec![v])
                    .map_err(ResolveError::bad);
            }
            SourceId::Civitai => {
                // NTI-122: one option per safe model version; the fresh answer is screened again here.
                let m = self.civitai_model(repo).await?;
                return Ok(crate::source_civitai::variants(&m, self.mature));
            }
            SourceId::DockerHub => {
                // NTI-121: one option per tag; files come from the tag's manifest when it is picked.
                if !crate::source_docker::in_namespace(repo) {
                    return Err(ResolveError::bad(
                        "NEXUS offers Docker Hub models from the ai/ namespace only.",
                    ));
                }
                let v = self
                    .json(source, crate::source_docker::tags_url(repo), TREE_MAX_BYTES)
                    .await?;
                return Ok(crate::source_docker::variants(&v, avail, crate::hub_shelf::SHELF_CTX));
            }
            SourceId::ModelScope => crate::source_modelscope::parse_files(
                &self
                    .json(source, crate::source_modelscope::files_url(repo, rev), TREE_MAX_BYTES)
                    .await?,
            ),
            _ => hub::parse_tree(
                &self
                    .json(SourceId::HuggingFace, hub::tree_url(repo, rev), TREE_MAX_BYTES)
                    .await?,
            ),
        };
        Ok(hub::variants(&files, avail, crate::hub_shelf::SHELF_CTX))
    }

    /// The checked file list of one option (`variant` from [`Resolver::variants`], picked by id `vid`).
    /// Security: pickle options are refused; Docker files and digests come from the manifest (CWE-502, CWE-20).
    pub async fn job_files(
        &self,
        source: SourceId,
        repo: &RepoId,
        variant: &Value,
        vid: &str,
    ) -> Result<Vec<JobFile>, ResolveError> {
        if variant["loadable"] != true {
            return Err(ResolveError::bad(
                "Pickle files are never downloaded: they can run code when loaded.",
            ));
        }
        let mut list: Vec<JobFile> = Vec::new();
        if source == SourceId::DockerHub {
            list.extend(self.docker_files(repo, vid).await?.into_iter().map(|f| JobFile {
                path: f.path,
                size: f.size,
                sha256: f.digest.strip_prefix("sha256:").map(str::to_string),
                done_sha256: None,
                remote: Some(f.digest),
            }));
        }
        for f in variant["files"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(variant["projectors"].as_array().into_iter().flatten())
        {
            list.push(JobFile {
                path: f["path"].as_str().unwrap_or("").to_string(),
                size: f["size"].as_u64().unwrap_or(0),
                sha256: f["sha256"].as_str().map(str::to_string),
                done_sha256: None,
                // NTI-120: digest-addressed sources (Ollama) carry the layer digest.
                remote: f["remote"].as_str().map(str::to_string),
            });
        }
        Ok(list)
    }
}
