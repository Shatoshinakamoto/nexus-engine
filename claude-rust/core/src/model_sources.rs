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
    /// One dictionary on GitHub that a Studio voice needs (UIX-25). Not a catalog: only the pinned files of
    /// [`GITHUB_REPO`] have an address, and the window cannot ask for it.
    GitHub,
}

/// The only GitHub repository, commit and files a download may name (CMU Pronouncing Dictionary, BSD-2-Clause; its owners
/// do not publish it on the Hub).
/// SECURITY: a fixed list, because raw.githubusercontent.com serves anybody's files (CWE-829, CWE-918).
pub const GITHUB_REPO: (&str, &str) = ("cmusphinx", "cmudict");
const GITHUB_COMMIT: &str = "74790861f652b15e4ac49015a90074ad62a27690";
const GITHUB_FILES: [&str; 2] = ["cmudict.dict", "LICENSE"];

/// Every source, in the order the window shows them.
pub const ALL_SOURCES: [SourceId; 6] = [
    SourceId::HuggingFace,
    SourceId::ModelScope,
    SourceId::DockerHub,
    SourceId::Ollama,
    SourceId::Civitai,
    SourceId::GitHub,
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
            SourceId::GitHub => "github",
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
            SourceId::GitHub => "GitHub",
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
            "github" => Some(SourceId::GitHub),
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
            // NTI-126: plus the exact host of the person's Hugging Face mirror, when one is set.
            SourceId::HuggingFace => under("huggingface.co") || under("hf.co") || mirror_host_is(&h),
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
            SourceId::GitHub => h == "raw.githubusercontent.com",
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

/// NTI-126 (2026-12-14): a Hugging Face mirror or Hugging Face-compatible hub (hf-mirror.com, a CSGHub `/hf`
/// endpoint, a self-hosted hub) that serves the Hub's own paths (`/api/models`, `/api/models/<repo>/tree/<rev>`,
/// `/<repo>/resolve/<rev>/<path>`) under a person-set https base, like the `HF_ENDPOINT` convention of the
/// Hugging Face tools. Never LM Studio's proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HfMirror {
    /// `https://host[/prefix]` without a trailing slash.
    pub base: url::Url,
    /// False (default): file hashes are read from huggingface.co itself, so a mirror can only serve bytes that
    /// match the Hub's SHA-256. True (`NEXUS_HF_MIRROR_HASHES=mirror`, for places where huggingface.co cannot be
    /// reached): the mirror's own file list is trusted for the hashes.
    pub trust_mirror_hashes: bool,
}

/// Hosts never accepted as a mirror (they are the Hub itself, or LM Studio's model proxy: owner rule, NTI-126).
const NOT_A_MIRROR: [&str; 4] = ["huggingface.co", "hf.co", "lmstudio.ai", "model.lmstudio.ai"];

#[cfg(not(test))]
static HF_MIRROR: std::sync::RwLock<Option<HfMirror>> = std::sync::RwLock::new(None);

// Tests run in parallel threads of one process: each test thread gets its own mirror setting so a test that sets
// one cannot change what another test's Hub addresses look like.
#[cfg(test)]
thread_local! {
    static HF_MIRROR: std::cell::RefCell<Option<HfMirror>> = const { std::cell::RefCell::new(None) };
}

fn store_mirror(m: Option<HfMirror>) {
    #[cfg(not(test))]
    {
        *HF_MIRROR.write().unwrap_or_else(|e| e.into_inner()) = m;
    }
    #[cfg(test)]
    HF_MIRROR.with(|c| *c.borrow_mut() = m);
}

/// Checks a mirror base typed by the person (or `HF_ENDPOINT`).
///
/// Rules: https, a public host name (not an IP literal, `localhost`, `*.local`, `*.internal` or a one-label name),
/// port 443 only, no user name or password, no query or fragment, an optional path prefix of plain segments.
///
/// Security: refuses private and loopback targets by name here; their resolved addresses are checked again right
/// before every request ([`check_mirror_resolves_public`]) (CWE-918, OWASP API7).
/// @errors a short message for the person.
pub fn parse_hf_mirror(text: &str) -> Result<url::Url, &'static str> {
    let t = text.trim().trim_end_matches('/');
    if t.len() > 300 {
        return Err("That mirror address is too long.");
    }
    let u = crate::web::check_page_url(t)?;
    if u.query().is_some() || u.fragment().is_some() {
        return Err("A mirror address has no ? or # part.");
    }
    let host = u.host_str().unwrap_or_default().to_ascii_lowercase();
    if NOT_A_MIRROR
        .iter()
        .any(|n| host == *n || host.ends_with(&format!(".{n}")))
    {
        return Err("That is not a mirror (Hugging Face itself, or LM Studio's proxy, which NEXUS does not use).");
    }
    if u.path_segments()
        .is_some_and(|mut s| s.any(|seg| seg == ".." || seg == "." || seg.contains('%')))
    {
        return Err("The mirror path may hold plain folder names only.");
    }
    Ok(u)
}

/// Sets (or clears) the mirror for this process. @errors as [`parse_hf_mirror`].
pub fn set_hf_mirror(base: Option<&str>, trust_mirror_hashes: bool) -> Result<(), &'static str> {
    let m = match base {
        Some(b) if !b.trim().is_empty() => Some(HfMirror {
            base: parse_hf_mirror(b)?,
            trust_mirror_hashes,
        }),
        _ => None,
    };
    store_mirror(m);
    Ok(())
}

/// Reads `HF_ENDPOINT` (and `NEXUS_HF_MIRROR_HASHES=mirror`) once at start-up. An unset or `https://huggingface.co`
/// value means no mirror. @errors a bad value is reported and no mirror is used (fail closed to the real Hub).
pub fn init_hf_mirror_from_env() -> Result<Option<String>, String> {
    let raw = std::env::var("HF_ENDPOINT").unwrap_or_default();
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("https://huggingface.co") {
        set_hf_mirror(None, false).ok();
        return Ok(None);
    }
    let trust = std::env::var("NEXUS_HF_MIRROR_HASHES").is_ok_and(|v| v == "mirror");
    set_hf_mirror(Some(trimmed), trust).map_err(|e| format!("HF_ENDPOINT ignored: {e}"))?;
    Ok(hf_mirror().map(|m| m.base.to_string()))
}

/// The mirror in use, if any.
pub fn hf_mirror() -> Option<HfMirror> {
    #[cfg(not(test))]
    {
        HF_MIRROR.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
    #[cfg(test)]
    {
        HF_MIRROR.with(|c| c.borrow().clone())
    }
}

fn mirror_host_is(host: &str) -> bool {
    hf_mirror().is_some_and(|m| m.base.host_str().is_some_and(|b| b.eq_ignore_ascii_case(host)))
}

/// True for a Hub address whose answer carries the file hashes (`/api/models/<o>/<n>/tree/...` or `paths-info`).
pub fn is_hash_request(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|u| {
        let p = u.path();
        p.starts_with("/api/models/") && (p.contains("/tree/") || p.contains("/paths-info/"))
    })
}

/// NTI-126: where a canonical `https://huggingface.co/...` address is actually requested. With a mirror set, the
/// same path and query under the mirror base; hash answers stay on huggingface.co unless the person chose to trust
/// the mirror's hashes. Other addresses come back unchanged.
pub fn route_hf(url: &str) -> String {
    let Some(m) = hf_mirror() else { return url.to_string() };
    let Ok(u) = url::Url::parse(url) else {
        return url.to_string();
    };
    if u.host_str() != Some(crate::hub::HUB_HOST) || (is_hash_request(url) && !m.trust_mirror_hashes) {
        return url.to_string();
    }
    let mut out = m.base.as_str().trim_end_matches('/').to_string();
    out.push_str(u.path());
    if let Some(q) = u.query() {
        out.push('?');
        out.push_str(q);
    }
    out
}

/// True when `url` is on the mirror's host.
pub fn is_mirror_url(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|u| u.host_str().is_some_and(mirror_host_is))
}

/// Checks right before a request that every address the mirror's name resolves to is public.
///
/// Security: stops a mirror name that points (or is re-pointed) at a private, loopback or link-local address
/// (CWE-918, DNS rebinding). Behind an HTTP proxy the proxy connects; the check still runs on local resolution.
/// TODO(security): pin the connection to the checked addresses as `Fetcher::fetch_page` does.
/// @errors a short message when the name does not resolve or resolves to a non-public address.
pub async fn check_mirror_resolves_public(url: &str) -> Result<(), String> {
    let Ok(u) = url::Url::parse(url) else {
        return Err("Bad mirror address.".into());
    };
    let Some(host) = u.host_str() else {
        return Err("Bad mirror address.".into());
    };
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, 443))
        .await
        .map_err(|_| "The mirror's name could not be resolved.".to_string())?
        .collect();
    if addrs.is_empty() || addrs.iter().any(|a| !crate::web::is_public_ip(a.ip())) {
        return Err("The mirror resolves to a private or local address; NEXUS does not use it.".into());
    }
    Ok(())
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
        // SECURITY: one of the two pinned files, never another path (CWE-22, CWE-829).
        (SourceId::GitHub, Some(r)) => GITHUB_FILES.contains(&r).then(|| Some(r.to_string())),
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
        SourceId::GitHub => {
            let file = check_remote(source, remote)??;
            // SECURITY: repository and commit must be the pinned ones as well (CWE-829).
            ((repo.owner.as_str(), repo.name.as_str()) == GITHUB_REPO && rev == GITHUB_COMMIT)
                .then(|| format!("https://raw.githubusercontent.com/{}/{}/{rev}/{file}", GITHUB_REPO.0, GITHUB_REPO.1))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uix25_github_serves_two_pinned_files_only() {
        let repo = RepoId::parse("cmusphinx/cmudict").unwrap();
        let url = |repo: &RepoId, rev: &str, remote: Option<&str>| file_url(SourceId::GitHub, repo, rev, "x", remote);
        let ok = url(&repo, GITHUB_COMMIT, Some("cmudict.dict")).expect("the pinned file");
        assert!(SourceId::GitHub.allows_url(&ok));
        // SECURITY: another file, commit or repository has no address (CWE-829).
        assert!(url(&repo, GITHUB_COMMIT, Some("../../evil/x")).is_none());
        assert!(url(&repo, GITHUB_COMMIT, None).is_none());
        assert!(url(&repo, "main", Some("LICENSE")).is_none());
        assert!(url(&RepoId::parse("evil/cmudict").unwrap(), GITHUB_COMMIT, Some("LICENSE")).is_none());
    }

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
        // UIX-25: GitHub serves two pinned files only, never a model file (its own test covers what it does serve).
        assert!(file_url(SourceId::GitHub, &r, "main", "a.gguf", None).is_none());
        for s in ALL_SOURCES.into_iter().filter(|s| *s != SourceId::GitHub) {
            let rem = match s {
                SourceId::DockerHub | SourceId::Ollama => Some(d.as_str()),
                SourceId::Civitai => Some("1"),
                _ => None,
            };
            let u = file_url(s, &r, "main", "a.gguf", rem).unwrap();
            assert!(s.allows_url(&u), "{u}");
        }
    }

    /// NTI-126: mirror bases are public https names only; never the Hub itself or LM Studio's proxy.
    #[test]
    fn nti126_mirror_addresses_are_checked() {
        for ok in [
            "https://hf-mirror.com",
            "https://hf-mirror.com/",
            "https://hub.example.org/hf",
        ] {
            assert!(parse_hf_mirror(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://hf-mirror.com",
            "https://10.0.0.5",
            "https://[::1]",
            "https://localhost",
            "https://mirror.local",
            "https://hub.internal",
            "https://intranet",
            "https://user:pw@hf-mirror.com",
            "https://hf-mirror.com:8443",
            "https://hf-mirror.com/?x=1",
            "https://hf-mirror.com/#x",
            "https://hf-mirror.com/a%2Fb",
            "https://huggingface.co",
            "https://cdn.hf.co",
            "https://model.lmstudio.ai",
            "https://lmstudio.ai/hf",
        ] {
            assert!(parse_hf_mirror(bad).is_err(), "{bad}");
        }
        // Dot segments are resolved by the URL parser before any check, so they cannot climb out of the base.
        assert_eq!(parse_hf_mirror("https://hf-mirror.com/a/../b").unwrap().path(), "/b");
    }

    /// NTI-126: with a mirror, Hub requests go to it except hash answers (unless trusted); hosts follow.
    #[test]
    fn nti126_routing_keeps_hashes_on_the_hub() {
        let search = "https://huggingface.co/api/models?search=smol&limit=5";
        let tree = "https://huggingface.co/api/models/a/b/tree/main?recursive=true";
        let file = "https://huggingface.co/a/b/resolve/main/m.gguf";
        assert_eq!(route_hf(file), file, "no mirror: unchanged");
        set_hf_mirror(Some("https://hub.example.org/hf/"), false).unwrap();
        assert_eq!(
            route_hf(search),
            "https://hub.example.org/hf/api/models?search=smol&limit=5"
        );
        assert_eq!(route_hf(file), "https://hub.example.org/hf/a/b/resolve/main/m.gguf");
        assert_eq!(route_hf(tree), tree, "hashes come from huggingface.co");
        assert_eq!(route_hf("https://civitai.com/api/x"), "https://civitai.com/api/x");
        assert!(SourceId::HuggingFace.allows_url("https://hub.example.org/hf/a/b/resolve/main/m.gguf"));
        assert!(!SourceId::HuggingFace.allows_url("https://hub.example.org:444/x"));
        assert!(!SourceId::HuggingFace.allows_url("https://evil.hub.example.org/x"));
        assert!(!SourceId::ModelScope.allows_url("https://hub.example.org/x"));
        assert!(is_mirror_url("https://hub.example.org/x"));
        set_hf_mirror(Some("https://hub.example.org"), true).unwrap();
        assert_eq!(
            route_hf(tree),
            "https://hub.example.org/api/models/a/b/tree/main?recursive=true"
        );
        assert!(set_hf_mirror(Some("https://127.0.0.1"), false).is_err());
        set_hf_mirror(None, false).unwrap();
        assert!(!SourceId::HuggingFace.allows_url("https://hub.example.org/x"));
    }

    /// NTI-126: a mirror name that resolves to a private or loopback address is refused before any request.
    #[tokio::test]
    async fn nti126_private_resolution_is_refused() {
        // `localhost` cannot be set as a mirror, so ask the resolver check directly.
        assert!(check_mirror_resolves_public("https://localhost/x").await.is_err());
    }
}
