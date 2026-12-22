//! File: crates/nexus-runtime/src/share_ipfs.rs
//!
//! Security summary: CWE-918, CWE-345, CWE-400, CWE-522, CWE-636, CWE-306, NIST SC-7, NIST AC-3, NIST AU-2.
//!
//! Purpose: optional public IPFS for community packages (plan rows CSH-20 / CSH-21). With `NEXUS_SHARE_IPFS=on`
//! and Offline Mode off, a package can be fetched from IPFS trustless gateways (found through Delegated Routing V1
//! or configured), and a packed package can be pinned on the person's own pinning service (IPFS Pinning Service
//! API) and/or imported into and announced by the person's own local Kubo node. IPFS is never required: every
//! other path (community seeders, hubs, the original source) works with it off.
//!
//! Routes (management token; POSTs refuse cross-origin calls):
//! - `GET  /v1/nexus/swarm/share/ipfs/status`: settings (no token, only whether one is set), Offline Mode, last
//!   fetch result.
//! - `POST /v1/nexus/swarm/share/ipfs/fetch` `{"manifest": "<signed manifest JSON>"}`: answers 202, fetches the
//!   content CAR from gateways and installs it into `swarm/share/installed/<manifest CID>/`.
//! - `POST /v1/nexus/swarm/share/ipfs/pin` `{"package": "<folder in swarm/share/packages>"}`: pins / imports it.
//!
//! Inputs/outputs and trust boundaries: request bodies (owner's app), settings from the environment (owner), routing
//! answers and CAR bytes from the internet (UNTRUSTED), the pinning service and the local Kubo (trusted by the
//! owner's choice, but their answers are still parsed strictly).
//!
//! Security controls:
//! - Off by default, and refused under Offline Mode (CWE-636, NIST SC-7).
//! - SSRF (CWE-918): URLs come only from validated settings (https DNS names, or loopback http) and from routing
//!   answers filtered to DNS names on 443 with TLS (nexus_share::ipfs); redirects are never followed; CIDs are
//!   re-parsed before they go into a URL.
//! - Integrity (CWE-345): nothing from a gateway is trusted. The CAR is written to a temporary file and installed
//!   with `nexus_share::publish::install`, which verifies the manifest signature, every block hash, the signed
//!   root and every file; a failed install leaves nothing behind and the next gateway is tried.
//! - Resource limits (CWE-400, CWE-770): one IPFS fetch at a time; CAR downloads capped by the size limits derived
//!   from the signed manifest (licence::limits_for) plus block framing; routing answers 1 MiB; 30 s idle timeout per
//!   read, 10 s connect timeout; at most 8 gateways per fetch.
//! - Licence (CSH-22): pointer-only and no-redistribute packages are never pinned or imported (licence::may_seed).
//! - Secrets (CWE-522, CWE-532): the pinning token is read from `NEXUS_SHARE_PINNING_TOKEN` per request, sent only
//!   as a Bearer header to the configured pinning service, never logged or returned.
//! - Audit (NIST AU-2, CWE-117): start and result of fetches and pins are fixed-text security events.
//!
//! Dependencies: nexus-share (ipfs settings/parsers, install, licence), reqwest (HTTP, rustls via nexus-tls),
//! axum, serde_json, tokio.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_share::ipfs::{self, IpfsConfig};
use serde::Deserialize;
use serde_json::{json, Value};

/// At most this many gateways are tried for one fetch.
const MAX_GATEWAYS_PER_FETCH: usize = 8;
/// Idle timeout for one read of an HTTP answer.
const IDLE: Duration = Duration::from_secs(30);

static BUSY: AtomicBool = AtomicBool::new(false);
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn last() -> &'static Mutex<Option<Value>> {
    static LAST: OnceLock<Mutex<Option<Value>>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(None))
}

fn set_last(v: Value) {
    *last().lock().unwrap_or_else(|p| p.into_inner()) = Some(v);
}

fn record(cause: &str) {
    // SECURITY: fixed event text only; no URLs, CIDs or tokens in the audit line (CWE-117, CWE-532).
    crate::security_events::record(
        crate::security_events::EventKind::ExposureChange,
        "share-ipfs",
        cause,
        "",
    );
}

fn err(code: StatusCode, e: &str) -> Response {
    (code, Json(json!({"ok": false, "error": e}))).into_response()
}

/// The swarm state folder (`<settings dir>/swarm`), whether or not the swarm runs.
pub(crate) fn swarm_dir() -> Option<PathBuf> {
    let p = crate::swarm_api::default_settings_path()?;
    crate::swarm_api::identity_path(&p)
        .parent()
        .map(Path::to_path_buf)
}

/// The HTTP client for sharing: no redirects and bounded connects (rustls through nexus-tls).
///
/// Security: a Kubo server or hub on this computer gets the protected local client, so the hub's access key and the
/// package never meet a proxy (CWE-200, NIST SC-7); internet gateways and hubs keep the person's proxy.
///
/// # Errors
/// `client_failed`.
pub fn client() -> Result<nexus_tls::RoutedClient, String> {
    nexus_tls::RoutedClient::new(|b| {
        // SECURITY: never follow redirects; a gateway cannot bounce the node to another host (CWE-918, CWE-601).
        b.redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .user_agent("nexus-share")
    })
    .map_err(|_| "client_failed".to_string())
}

/// True when this process sends its HTTPS through a proxy (then the proxy, not this computer, connects out).
fn through_proxy() -> bool {
    ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
        .iter()
        .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
}

/// Judges the addresses a learned gateway name resolves to: all of them must be public internet addresses.
///
/// # Errors
/// `gateway_unresolved`, `gateway_private_address`.
///
/// Security: a routing answer is untrusted, and a DNS name in it may point at this computer or its private
/// network. One private, loopback or link-local address refuses the whole name (CWE-918, NIST SC-7).
pub fn public_addrs_only(addrs: &[std::net::SocketAddr]) -> Result<(), String> {
    if addrs.is_empty() {
        return Err("gateway_unresolved".into());
    }
    if addrs
        .iter()
        .all(|a| nexus_swarm::addr::is_public_ip(a.ip()))
    {
        Ok(())
    } else {
        Err("gateway_private_address".into())
    }
}

/// The client for a gateway that a routing answer named (not one the owner configured): the name is resolved
/// once, refused unless every address is public, and the client is pinned to those addresses so a second DNS
/// answer cannot move the connection elsewhere (DNS rebinding, CWE-350, CWE-918).
///
/// Behind an HTTPS proxy the proxy resolves and connects, so this computer's own network is not reachable
/// through the name; the ordinary client is used then.
///
/// # Errors
/// `gateway_unresolved`, `gateway_private_address`, `client_failed`.
async fn learned_gateway_client(gateway: &str) -> Result<nexus_tls::RoutedClient, String> {
    if through_proxy() {
        return client();
    }
    let host = gateway
        .strip_prefix("https://")
        .map(|h| h.split(['/', ':']).next().unwrap_or(""))
        .filter(|h| !h.is_empty())
        .ok_or("gateway_unresolved")?
        .to_string();
    let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::lookup_host((host.as_str(), 443)),
    )
    .await
    .map_err(|_| "gateway_unresolved")?
    .map_err(|_| "gateway_unresolved")?
    .collect();
    public_addrs_only(&addrs)?;
    nexus_tls::RoutedClient::new(|b| {
        b.redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .user_agent("nexus-share")
            // SECURITY: pinned to the addresses that were just checked.
            .resolve_to_addrs(&host, &addrs)
    })
    .map_err(|_| "client_failed".to_string())
}

/// GETs `url` and returns at most `cap` bytes of a 200 answer.
///
/// # Errors
/// `http_failed`, `http_status:<n>`, `answer_too_large`, `timeout`.
pub async fn get_bounded(
    c: &nexus_tls::RoutedClient,
    url: &str,
    accept: &str,
    cap: usize,
) -> Result<Vec<u8>, String> {
    let resp = tokio::time::timeout(IDLE, c.get(url).header("Accept", accept).send())
        .await
        .map_err(|_| "timeout")?
        .map_err(|_| "http_failed")?;
    if resp.status() != reqwest::StatusCode::OK {
        return Err(format!("http_status:{}", resp.status().as_u16()));
    }
    let mut resp = resp;
    let mut out = Vec::new();
    loop {
        let chunk = tokio::time::timeout(IDLE, resp.chunk())
            .await
            .map_err(|_| "timeout")?
            .map_err(|_| "http_failed")?;
        let Some(b) = chunk else { break };
        // SECURITY: bounded body (CWE-400).
        if out.len() + b.len() > cap {
            return Err("answer_too_large".into());
        }
        out.extend_from_slice(&b);
    }
    Ok(out)
}

/// Downloads a trustless CAR answer into `dst` (created new), at most `cap` bytes.
///
/// # Errors
/// As [`get_bounded`], plus `not_a_car` (wrong content type) and `write_failed`.
pub async fn download_car(
    c: &nexus_tls::RoutedClient,
    url: &str,
    cap: u64,
    dst: &Path,
) -> Result<u64, String> {
    download_car_request(c.get(url), cap, dst).await
}

/// Most bytes a CAR of a package with these limits may have: block bytes plus a varint and CID per block and the
/// header.
pub(crate) fn car_cap(lim: &nexus_share::publish::InstallLimits) -> u64 {
    lim.max_total_bytes
        .saturating_add((lim.max_blocks as u64).saturating_mul(128))
        .saturating_add(1 << 20)
}

/// [`download_car`] for a prepared request (the community hub adds its access key, share_hub.rs).
pub(crate) async fn download_car_request(
    req: reqwest::RequestBuilder,
    cap: u64,
    dst: &Path,
) -> Result<u64, String> {
    let resp = tokio::time::timeout(IDLE, req.header("Accept", ipfs::CAR_ACCEPT).send())
        .await
        .map_err(|_| "timeout")?
        .map_err(|_| "http_failed")?;
    if resp.status() != reqwest::StatusCode::OK {
        return Err(format!("http_status:{}", resp.status().as_u16()));
    }
    let ct = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    // SECURITY: a trustless gateway answers with a CAR; anything else (an HTML page) is refused early (CWE-345).
    if !ct
        .to_ascii_lowercase()
        .starts_with("application/vnd.ipld.car")
    {
        return Err("not_a_car".into());
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|_| "write_failed")?;
    let mut resp = resp;
    let mut n = 0u64;
    loop {
        let chunk = tokio::time::timeout(IDLE, resp.chunk())
            .await
            .map_err(|_| "timeout")?
            .map_err(|_| "http_failed")?;
        let Some(b) = chunk else { break };
        n += b.len() as u64;
        // SECURITY: never more than the signed sizes allow (CWE-400, CWE-409).
        if n > cap {
            return Err("answer_too_large".into());
        }
        f.write_all(&b).map_err(|_| "write_failed")?;
    }
    f.sync_all().map_err(|_| "write_failed")?;
    Ok(n)
}

/// Gateways that routing says hold `root` (errors from single routers are ignored; IPFS is best effort).
async fn routed_gateways(c: &nexus_tls::RoutedClient, cfg: &IpfsConfig, root: &str) -> Vec<String> {
    let mut found = Vec::new();
    for r in &cfg.routers {
        let Ok(url) = ipfs::providers_url(r, root) else {
            continue;
        };
        if let Ok(b) = get_bounded(c, &url, "application/json", ipfs::MAX_ROUTING_BYTES).await {
            if let Ok(g) = ipfs::parse_providers(&b) {
                for x in g {
                    if !found.contains(&x) {
                        found.push(x);
                    }
                }
            }
        }
    }
    found
}

/// Fetches the package of a signed manifest from IPFS gateways and installs it into `to`.
///
/// # Errors
/// Manifest codes, `pointer_only`, `no_gateway`, `ipfs_fetch_failed:<last error>`.
///
/// # Security
/// The manifest is verified first; each CAR is verified in full by `install` (CWE-345); see the file header.
pub async fn fetch_package(
    cfg: &IpfsConfig,
    manifest: Vec<u8>,
    to: PathBuf,
    policy: nexus_pq_sign::hybrid::Policy,
) -> Result<Value, String> {
    let v = nexus_share::manifest::verify_bytes(&manifest, policy)?;
    if v.manifest.pointer_only {
        return Err("pointer_only".into());
    }
    let root = ipfs::cid_text(&v.manifest.root_cid)?;
    let lim = nexus_share::licence::limits_for(&v.manifest);
    let cap = car_cap(&lim);
    let c = client()?;
    let found = routed_gateways(&c, cfg, &root).await;
    let gateways = ipfs::gateways_to_try(cfg, &found);
    if gateways.is_empty() {
        return Err("no_gateway".into());
    }
    let parent = to.parent().ok_or("bad_target")?.to_path_buf();
    std::fs::create_dir_all(&parent).map_err(|_| "write_failed")?;
    let mut last_err = String::from("no_gateway");
    for g in gateways.iter().take(MAX_GATEWAYS_PER_FETCH) {
        let url = ipfs::car_url(g, &root)?;
        let tmp = parent.join(format!(
            ".ipfs-{}-{}.car",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        // SECURITY: a gateway the owner configured is used as is; one that only a routing answer named must
        // resolve to public addresses and is pinned to them (CWE-918).
        let got = if cfg.gateways.contains(g) {
            download_car(&c, &url, cap, &tmp).await
        } else {
            match learned_gateway_client(g).await {
                Ok(pinned) => download_car(&pinned, &url, cap, &tmp).await,
                Err(e) => Err(e),
            }
        };
        let r = match got {
            Ok(bytes) => {
                let (m, t, dst) = (manifest.clone(), tmp.clone(), to.clone());
                let inst = tokio::task::spawn_blocking(move || {
                    let f = std::fs::File::open(&t).map_err(|_| "read_failed".to_string())?;
                    // SECURITY: full verification of what the gateway sent (CWE-345).
                    nexus_share::publish::install(&m, f, &dst, policy, lim)
                })
                .await
                .map_err(|_| "install_failed".to_string())
                .and_then(|r| r);
                inst.map(|vv| (bytes, vv))
            }
            Err(e) => Err(e),
        };
        let _ = std::fs::remove_file(&tmp);
        match r {
            Ok((bytes, vv)) => {
                return Ok(json!({
                    "manifest_cid": vv.manifest_cid.to_string(),
                    "root_cid": root,
                    "gateway": g,
                    "car_bytes": bytes,
                    "installed_to": to.display().to_string(),
                }))
            }
            Err(e) => last_err = e,
        }
    }
    Err(format!("ipfs_fetch_failed:{last_err}"))
}

/// Pins a verified package folder: Pinning Service API (if set) and/or local Kubo import + provide (if set).
///
/// # Errors
/// Manifest/licence codes, `no_pin_target`, `pinning_token_missing`, `pin_failed:<why>`, `kubo_failed:<why>`.
pub async fn pin_package(
    cfg: &IpfsConfig,
    dir: &Path,
    token: Option<String>,
) -> Result<Value, String> {
    if cfg.pinning_url.is_none() && cfg.kubo_rpc.is_none() {
        return Err("no_pin_target".into());
    }
    let mbytes = std::fs::read(dir.join("manifest.json")).map_err(|_| "read_failed")?;
    let v =
        nexus_share::manifest::verify_bytes(&mbytes, nexus_pq_sign::hybrid::Policy::from_env())?;
    // SECURITY: pinning is redistribution; the licence rules apply (CSH-22).
    nexus_share::licence::may_seed(&v.manifest)?;
    let root = ipfs::cid_text(&v.manifest.root_cid)?;
    let name = format!("{}-{}", v.manifest.name, v.manifest.version);
    let c = client()?;
    let mut out = json!({"root_cid": root});
    if let Some(base) = &cfg.pinning_url {
        let token = token.ok_or("pinning_token_missing")?;
        let (url, body) = ipfs::pin_request(base, &root, &name)?;
        let resp = tokio::time::timeout(
            IDLE,
            c.post(&url)
                // SECURITY: the token goes only to the configured pinning service, as a Bearer header (CWE-522).
                .bearer_auth(token)
                .json(&body)
                .send(),
        )
        .await
        .map_err(|_| "pin_failed:timeout")?
        .map_err(|_| "pin_failed:http")?;
        let st = resp.status().as_u16();
        if !(200..300).contains(&st) {
            return Err(format!("pin_failed:status_{st}"));
        }
        let b = resp.bytes().await.map_err(|_| "pin_failed:http")?;
        if b.len() > 64 * 1024 {
            return Err("pin_failed:answer_too_large".into());
        }
        let (id, status) = ipfs::parse_pin_answer(&b)?;
        out["pinning"] = json!({"requestid": id, "status": status});
    }
    if let Some(rpc) = &cfg.kubo_rpc {
        let (import, provide) = ipfs::kubo_urls(rpc, &root)?;
        let car_path = dir.join("content.car");
        let lim = nexus_share::licence::limits_for(&v.manifest);
        let meta = std::fs::symlink_metadata(&car_path).map_err(|_| "read_failed")?;
        // SECURITY: a regular file within the signed size (CWE-59, CWE-400).
        if !meta.is_file() || meta.len() > lim.max_total_bytes.saturating_add(64 << 20) {
            return Err("kubo_failed:bad_car".into());
        }
        let car = std::fs::read(&car_path).map_err(|_| "read_failed")?;
        let (ct, body) = ipfs::multipart_car(&car)?;
        let resp = c
            .post(&import)
            .header(reqwest::header::CONTENT_TYPE, ct)
            .body(body)
            .send()
            .await
            .map_err(|_| "kubo_failed:http")?;
        if !resp.status().is_success() {
            return Err(format!("kubo_failed:import_{}", resp.status().as_u16()));
        }
        let resp = tokio::time::timeout(IDLE, c.post(&provide).send())
            .await
            .map_err(|_| "kubo_failed:timeout")?
            .map_err(|_| "kubo_failed:http")?;
        let provided = resp.status().is_success();
        out["kubo"] = json!({"imported": true, "provided": provided});
    }
    Ok(out)
}

/// Settings plus the gate: IPFS must be on and Offline Mode off.
/// IPFS settings: `NEXUS_SHARE_IPFS` from the environment when set, otherwise the `share_ipfs` switch in `swarm.json`
/// (the desktop's Community card); every other setting comes from the environment.
///
/// # Security
/// Off when neither says on, and off when the settings file cannot be read (CWE-636).
fn ipfs_config() -> Result<IpfsConfig, String> {
    let saved = crate::swarm_api::default_settings_path()
        .and_then(|p| nexus_swarm::settings::load(&p).ok())
        .is_some_and(|s| s.share_ipfs);
    config_with(&|k| std::env::var(k).ok(), saved)
}

/// [`ipfs_config`] over a variable lookup and the saved switch (tests).
fn config_with(get: &dyn Fn(&str) -> Option<String>, saved: bool) -> Result<IpfsConfig, String> {
    IpfsConfig::from_vars(&|k| {
        let v = get(k);
        if k == ipfs::SWITCH_ENV && v.as_deref().is_none_or(|x| x.trim().is_empty()) {
            return saved.then(|| "on".to_string());
        }
        v
    })
}

async fn gate(state: &Arc<crate::server::RuntimeAppState>) -> Result<IpfsConfig, Response> {
    let cfg = ipfs_config().map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, &e))?;
    if !cfg.enabled {
        return Err(err(StatusCode::CONFLICT, "ipfs is off"));
    }
    // SECURITY: Offline Mode means nothing leaves this machine (NIST SC-7).
    if crate::remote_records::offline_mode(state).await {
        return Err(err(StatusCode::CONFLICT, "offline mode is on"));
    }
    Ok(cfg)
}

/// `GET /v1/nexus/swarm/share/ipfs/status` (management token).
pub async fn handle_status(State(state): State<Arc<crate::server::RuntimeAppState>>) -> Response {
    let offline = crate::remote_records::offline_mode(&state).await;
    let last = last().lock().unwrap_or_else(|p| p.into_inner()).clone();
    let token_set = std::env::var(ipfs::PINNING_TOKEN_ENV).is_ok_and(|t| !t.trim().is_empty());
    match ipfs_config() {
        Ok(c) => Json(json!({"ok": true, "settings": c.status(token_set), "offline_mode": offline, "last": last}))
            .into_response(),
        Err(e) => err(StatusCode::UNPROCESSABLE_ENTITY, &e),
    }
}

/// Body of `POST /v1/nexus/swarm/share/ipfs/fetch`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpfsFetchRequest {
    pub manifest: String,
}

/// `POST /v1/nexus/swarm/share/ipfs/fetch` (management token): answers 202 and fetches in the background.
pub async fn handle_fetch(
    State(state): State<Arc<crate::server::RuntimeAppState>>,
    Json(req): Json<IpfsFetchRequest>,
) -> Response {
    let cfg = match gate(&state).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if req.manifest.len() > nexus_share::manifest::MAX_MANIFEST {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "manifest too large");
    }
    let bytes = req.manifest.into_bytes();
    let policy = nexus_pq_sign::hybrid::Policy::from_env();
    // SECURITY: verified before any network or disk use (CWE-345).
    let v = match nexus_share::manifest::verify_bytes(&bytes, policy) {
        Ok(v) => v,
        Err(e) => return err(StatusCode::UNPROCESSABLE_ENTITY, &e),
    };
    let Some(sd) = swarm_dir() else {
        return err(StatusCode::CONFLICT, "no settings folder");
    };
    // SECURITY: items the hub authority revoked are refused on every path (CSH-18).
    if let Err(e) = crate::share_hub::check_revoked_fresh(
        &sd,
        &v.manifest_cid.to_string(),
        &v.publisher_key,
        false,
    )
    .await
    {
        return err(StatusCode::UNPROCESSABLE_ENTITY, &e);
    }
    // SECURITY: one IPFS fetch at a time (CWE-770).
    if BUSY.swap(true, Ordering::SeqCst) {
        return err(
            StatusCode::TOO_MANY_REQUESTS,
            "an ipfs fetch is already running",
        );
    }
    let cid = v.manifest_cid.to_string();
    // SECURITY: the folder is named by the manifest's own CID, never by gateway data (CWE-22).
    let to = crate::share_routes::share_root(&sd)
        .join("installed")
        .join(&cid);
    record("ipfs-fetch-started");
    set_last(json!({"state": "running", "manifest_cid": cid}));
    tokio::spawn(async move {
        let listed = bytes.clone();
        match fetch_package(&cfg, bytes, to, policy).await {
            Ok(o) => {
                let d = sd.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    crate::share_routes::index_add(&d, &listed)
                })
                .await;
                record("ipfs-fetch-complete");
                set_last(json!({"state": "done", "result": o}));
            }
            Err(e) => {
                record("ipfs-fetch-failed");
                set_last(json!({"state": "failed", "manifest_cid": cid, "error": e}));
            }
        }
        BUSY.store(false, Ordering::SeqCst);
    });
    (
        StatusCode::ACCEPTED,
        Json(json!({"ok": true, "started": true, "manifest_cid": v.manifest_cid.to_string()})),
    )
        .into_response()
}

/// Body of `POST /v1/nexus/swarm/share/ipfs/pin`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpfsPinRequest {
    /// A folder name in `swarm/share/packages/`.
    pub package: String,
}

/// `POST /v1/nexus/swarm/share/ipfs/pin` (management token).
pub async fn handle_pin(
    State(state): State<Arc<crate::server::RuntimeAppState>>,
    Json(req): Json<IpfsPinRequest>,
) -> Response {
    let cfg = match gate(&state).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    // SECURITY: a plain folder name inside the fixed packages folder (CWE-22).
    if !crate::share_routes::plain_name(&req.package) {
        return err(StatusCode::BAD_REQUEST, "bad package name");
    }
    let Some(sd) = swarm_dir() else {
        return err(StatusCode::CONFLICT, "no settings folder");
    };
    let dir = crate::share_routes::share_root(&sd)
        .join("packages")
        .join(&req.package);
    // SECURITY: a real folder, not a link (CWE-59).
    if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
        return err(StatusCode::NOT_FOUND, "not_found");
    }
    let token = std::env::var(ipfs::PINNING_TOKEN_ENV)
        .ok()
        .filter(|t| !t.trim().is_empty());
    record("ipfs-pin-started");
    match pin_package(&cfg, &dir, token).await {
        Ok(v) => {
            record("ipfs-pin-complete");
            Json(json!({"ok": true, "result": v})).into_response()
        }
        Err(e) => {
            record("ipfs-pin-failed");
            err(StatusCode::BAD_GATEWAY, &e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A gateway name from a routing answer is refused when any of its addresses is not on the public internet.
    #[test]
    fn learned_gateways_must_resolve_to_public_addresses_only() {
        let a = |s: &str| -> std::net::SocketAddr { s.parse().unwrap() };
        assert_eq!(
            public_addrs_only(&[a("1.1.1.1:443"), a("[2606:4700:4700::1111]:443")]),
            Ok(())
        );
        for bad in [
            "127.0.0.1:443",
            "10.0.0.5:443",
            "192.168.1.10:443",
            "169.254.169.254:443",
            "[::1]:443",
            "[fd00::1]:443",
            "[::ffff:10.0.0.5]:443",
        ] {
            let r = public_addrs_only(&[a("1.1.1.1:443"), a(bad)]);
            assert_eq!(r, Err("gateway_private_address".into()), "{bad}");
        }
        assert_eq!(public_addrs_only(&[]), Err("gateway_unresolved".into()));
    }

    #[test]
    fn the_environment_wins_over_the_saved_switch() {
        let with = |env: Option<&str>, saved: bool| {
            let v = env.map(String::from);
            config_with(
                &|k| (k == ipfs::SWITCH_ENV).then(|| v.clone()).flatten(),
                saved,
            )
            .unwrap()
            .enabled
        };
        assert!(!with(None, false));
        assert!(with(None, true));
        assert!(with(Some(" "), true));
        // An operator who sets it off keeps it off, whatever the desktop saved (CWE-636).
        assert!(!with(Some("off"), true));
        assert!(with(Some("on"), false));
    }
}
