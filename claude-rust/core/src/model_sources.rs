//! File: claude-rust/core/src/model_sources.rs
//!
//! Purpose: NTI-118 (2026-12-13): the list of places Discover can search and download models from, and, for each,
//! the exact hosts NEXUS may talk to and how a file's address is built. The download manager
//! (crate::hub_downloads) asks this module for every file address and every redirect hop, so adding a source means
//! adding one entry here plus its search module, never loosening a shared rule. Sources and the reasons for each
//! are in docs/research/nti-items/13-model-sources.md.
//!
//! Inputs: a source id from the window or from saved download state (untrusted text), repository ids and file
//! references already checked by the caller.
//! Outputs: https addresses on the source's fixed hosts.
//!
//! Security:
//!  - One allow-list of hosts per source, exact names or one fixed parent domain, https only; redirects are checked
//!    against the same list (CWE-918, CWE-601). Two sources hand files to shared cloud storage (Cloudflare R2): only
//!    their own bucket host is allowed, not the whole storage domain.
//!  - Remote file references are allow-listed per source (`sha256:<64 hex>` digests, digits-only version ids,
//!    checked repository paths), so nothing from the network can choose a URL path (CWE-22, CWE-74).
//!  - Integrity: every source used for downloads gives a SHA-256 per file (Hub LFS oid, ModelScope Sha256, OCI
//!    digest, Civitai SHA256), and crate::hub_downloads keeps no file without a match (CWE-494, NIST SI-7).
//!
//! Dependencies: url (already pinned), crate::hub.

use crate::hub::{check_repo_path, check_revision, RepoId};

/// A model source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum SourceId {
    /// huggingface.co (NTI-31).
    #[default]
    HuggingFace,
    /// modelscope.cn (NTI-119).
    ModelScope,
    /// Docker Hub `ai/` models through the OCI registry (NTI-121).
    DockerHub,
    /// Ollama's registry, pull by name only (NTI-120).
    Ollama,
    /// civitai.com image models (NTI-122).
    Civitai,
}

/// Every source, in the order the window shows them.
pub const ALL_SOURCES: [SourceId; 5] = [
    SourceId::HuggingFace,
    SourceId::ModelScope,
    SourceId::DockerHub,
    SourceId::Ollama,
    SourceId::Civitai,
];

/// Ollama's blob bucket (registry.ollama.ai redirects blob reads there; seen 2026-12-13).
const OLLAMA_BUCKET: &str = "dd20bb891979d25aebc8bec07b2b3bbc.r2.cloudflarestorage.com";
/// Civitai's own Backblaze B2 front, where older model files live (civitai.com/api/download redirects there for
/// them; seen 2026-12-13 for version 89026).
const CIVITAI_B2: &str = "b2.civitai.com";
/// Civitai's delivery bucket (civitai.com/api/download redirects there; seen 2026-12-13).
const CIVITAI_BUCKET: &str = "civitai-delivery-worker-prod.5ac0637cfd0766c97916cefa3764fbdf.r2.cloudflarestorage.com";

impl SourceId {
    /// Stable name used by the window and in saved state.
    pub fn as_str(self) -> &'static str {
        match self {
            SourceId::HuggingFace => "huggingface",
            SourceId::ModelScope => "modelscope",
            SourceId::DockerHub => "dockerhub",
            SourceId::Ollama => "ollama",
            SourceId::Civitai => "civitai",
        }
    }

    /// Name shown to the person.
    pub fn label(self) -> &'static str {
        match self {
            SourceId::HuggingFace => "Hugging Face",
            SourceId::ModelScope => "ModelScope",
            SourceId::DockerHub => "Docker Hub",
            SourceId::Ollama => "Ollama",
            SourceId::Civitai => "Civitai",
        }
    }

    /// Reads a source name; `""` means Hugging Face (older saved state and older windows send none).
    pub fn parse(s: &str) -> Option<SourceId> {
        match s {
            "" | "huggingface" => Some(SourceId::HuggingFace),
            "modelscope" => Some(SourceId::ModelScope),
            "dockerhub" => Some(SourceId::DockerHub),
            "ollama" => Some(SourceId::Ollama),
            "civitai" => Some(SourceId::Civitai),
            _ => None,
        }
    }

    /// True for a host this source serves API answers or files from (including redirect targets).
    ///
    /// Security: exact names or a subdomain of one fixed parent; compared lower-case (CWE-918).
    pub fn allows_host(self, host: &str) -> bool {
        let h = host.to_ascii_lowercase();
        let under = |parent: &str| h == parent || h.ends_with(&format!(".{parent}"));
        match self {
            SourceId::HuggingFace => under("huggingface.co") || under("hf.co"),
            SourceId::ModelScope => under("modelscope.cn"),
            SourceId::DockerHub => {
                matches!(
                    h.as_str(),
                    "hub.docker.com"
                        | "registry-1.docker.io"
                        | "auth.docker.io"
                        | "production.cloudfront.docker.com"
                        | "production.cloudflare.docker.com"
                )
            }
            SourceId::Ollama => h == "registry.ollama.ai" || h == OLLAMA_BUCKET,
            SourceId::Civitai => h == "civitai.com" || h == CIVITAI_B2 || h == CIVITAI_BUCKET,
        }
    }

    /// True for an https address on this source's hosts, without credentials or an explicit port.
    pub fn allows_url(self, url: &str) -> bool {
        url::Url::parse(url).is_ok_and(|u| {
            u.scheme() == "https"
                && u.username().is_empty()
                && u.password().is_none()
                && u.port().is_none()
                && u.host_str().is_some_and(|h| self.allows_host(h))
        })
    }
}

/// Checks a per-source remote file reference (what a job stores besides the destination path).
///
/// - Hugging Face, ModelScope: none (the address comes from the checked repository path).
/// - Docker Hub, Ollama: an OCI blob digest `sha256:<64 lowercase hex>`.
/// - Civitai: a model-version id (1 to 12 digits).
pub fn check_remote(source: SourceId, remote: Option<&str>) -> Option<Option<String>> {
    match (source, remote) {
        (SourceId::HuggingFace | SourceId::ModelScope, None) => Some(None),
        (SourceId::DockerHub | SourceId::Ollama, Some(r)) => {
            let hex = r.strip_prefix("sha256:")?;
            (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
                .then(|| Some(r.to_string()))
        }
        (SourceId::Civitai, Some(r)) => {
            (!r.is_empty() && r.len() <= 12 && r.bytes().all(|b| b.is_ascii_digit())).then(|| Some(r.to_string()))
        }
        _ => None,
    }
}

fn enc(seg: &str) -> String {
    url::form_urlencoded::byte_serialize(seg.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

fn enc_path(path: &str) -> String {
    path.split('/').map(enc).collect::<Vec<_>>().join("/")
}

/// The address of one file of a job.
///
/// @param repo the job's repository (`owner/name`; for Docker Hub the namespace is `ai`, for Ollama `library` or
/// a user namespace).
/// @param revision branch or commit (Hugging Face, ModelScope); ignored by digest-addressed sources.
/// @param path the file's path in the repository (Hugging Face, ModelScope).
/// @param remote the checked remote reference ([`check_remote`]).
/// @returns None when an argument fails its check.
pub fn file_url(source: SourceId, repo: &RepoId, revision: &str, path: &str, remote: Option<&str>) -> Option<String> {
    let rev = check_revision(revision)?;
    match source {
        SourceId::HuggingFace => Some(crate::hub::resolve_url(repo, &rev, &check_repo_path(path)?)),
        SourceId::ModelScope => {
            let p = check_repo_path(path)?;
            Some(format!(
                "https://www.modelscope.cn/models/{}/{}/resolve/{}/{}",
                enc(&repo.owner),
                enc(&repo.name),
                enc(&rev),
                enc_path(&p)
            ))
        }
        SourceId::DockerHub => {
            let d = check_remote(source, remote)??;
            Some(format!(
                "https://registry-1.docker.io/v2/{}/{}/blobs/{d}",
                enc(&repo.owner),
                enc(&repo.name)
            ))
        }
        SourceId::Ollama => {
            let d = check_remote(source, remote)??;
            Some(format!(
                "https://registry.ollama.ai/v2/{}/{}/blobs/{d}",
                enc(&repo.owner),
                enc(&repo.name)
            ))
        }
        SourceId::Civitai => {
            let id = check_remote(source, remote)??;
            Some(format!("https://civitai.com/api/download/models/{id}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nti118_hosts_are_exact_per_source() {
        assert!(SourceId::HuggingFace.allows_host("cdn-lfs.huggingface.co"));
        assert!(SourceId::ModelScope.allows_host("cdn-lfs-cn-1.modelscope.cn"));
        assert!(SourceId::Ollama.allows_host(OLLAMA_BUCKET));
        assert!(SourceId::Civitai.allows_host(CIVITAI_BUCKET));
        assert!(SourceId::Civitai.allows_host(CIVITAI_B2));
        assert!(!SourceId::Civitai.allows_host("evil.b2.civitai.com"));
        assert!(SourceId::DockerHub.allows_host("production.cloudfront.docker.com"));
        // SECURITY: no cross-source reuse, no look-alikes, no whole shared-storage domain (CWE-918).
        for (s, h) in [
            (SourceId::HuggingFace, "modelscope.cn"),
            (SourceId::ModelScope, "modelscope.cn.evil.example"),
            (SourceId::ModelScope, "evilmodelscope.cn"),
            (SourceId::Ollama, "other.r2.cloudflarestorage.com"),
            (SourceId::Civitai, "r2.cloudflarestorage.com"),
            (SourceId::DockerHub, "evil.docker.com"),
            (SourceId::Ollama, "ollama.com"),
        ] {
            assert!(!s.allows_host(h), "{s:?} {h}");
        }
        assert!(!SourceId::Civitai.allows_url("http://civitai.com/x"));
        assert!(!SourceId::Civitai.allows_url("https://u:p@civitai.com/x"));
        assert!(!SourceId::Civitai.allows_url("https://civitai.com:8443/x"));
        for s in ALL_SOURCES {
            assert_eq!(SourceId::parse(s.as_str()), Some(s));
        }
        assert_eq!(SourceId::parse(""), Some(SourceId::HuggingFace));
        assert_eq!(SourceId::parse("lmstudio"), None);
    }

    #[test]
    fn nti118_file_urls_and_remote_refs() {
        let r = RepoId::parse("Qwen/Qwen3-0.6B-GGUF").unwrap();
        assert_eq!(
            file_url(SourceId::ModelScope, &r, "master", "Qwen3-0.6B-Q8_0.gguf", None).unwrap(),
            "https://www.modelscope.cn/models/Qwen/Qwen3-0.6B-GGUF/resolve/master/Qwen3-0.6B-Q8_0.gguf"
        );
        let d = format!("sha256:{}", "a".repeat(64));
        let o = RepoId::parse("library/qwen3").unwrap();
        assert_eq!(
            file_url(SourceId::Ollama, &o, "main", "model.gguf", Some(&d)).unwrap(),
            format!("https://registry.ollama.ai/v2/library/qwen3/blobs/{d}")
        );
        assert_eq!(
            file_url(SourceId::Civitai, &r, "main", "x.safetensors", Some("128078")).unwrap(),
            "https://civitai.com/api/download/models/128078"
        );
        // SECURITY: hostile references never shape a URL (CWE-22, CWE-74).
        for bad in [
            "sha256:../../x",
            "sha256:ABC",
            "md5:00",
            &format!("sha256:{}", "g".repeat(64)),
        ] {
            assert_eq!(check_remote(SourceId::DockerHub, Some(bad)), None, "{bad}");
        }
        assert_eq!(check_remote(SourceId::Civitai, Some("12a")), None);
        assert_eq!(check_remote(SourceId::Civitai, None), None);
        assert_eq!(check_remote(SourceId::HuggingFace, Some("x")), None);
        assert!(file_url(SourceId::ModelScope, &r, "main", "../etc", None).is_none());
        for s in ALL_SOURCES {
            let rem = match s {
                SourceId::DockerHub | SourceId::Ollama => Some(d.as_str()),
                SourceId::Civitai => Some("1"),
                _ => None,
            };
            let u = file_url(s, &r, "main", "a.gguf", rem).unwrap();
            assert!(s.allows_url(&u), "{u}");
        }
    }
}
