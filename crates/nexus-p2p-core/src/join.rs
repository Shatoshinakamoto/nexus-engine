//! join -- read a join file (`p2p-join/1`, docs/restructure/desktop-app.md section 6) and turn it into setup choices.
//!
//! A gateway operator hands a volunteer one join file. It holds the gateway id, its node URL, its Ed25519 public key,
//! one to four TLS pins, optionally the local CA's public certificate, the enrollment token and an expiry. The Node
//! view imports it: this module checks every field, writes the token and the CA certificate into owner-only files in
//! the setup folder, and returns the `node`-role choices for [`crate::args::build_args`].
//!
//! Trust boundary: the file comes from another person over some channel, so every field is untrusted (CWE-20).
//! Security: fixed field shapes and sizes (CWE-20, CWE-400); `https://` only (NIST SC-8); expired files refused;
//! the token is never returned, logged or shown, only written to a 0600 file and passed as `--token-file`
//! (CWE-214, CWE-532, CWE-522); errors name the field, never its value (CWE-117); the CA must be a single PEM
//! certificate, never a key (NIST SC-12). Checking the pin and key against the live gateway before saving is the
//! Tauri shell's job (CWE-295), since it needs the network.
//!
//! ADR-039 M4: an optional `role` is `gateway` (default) or `dev-orchestrator`. Only a Dev-Orchestrator's file may leave
//! out the token (a slot invitation: public trust, measured before work, NIST AC-6). Such a file joins a node as an
//! extra upstream (setup.sh `--also-join`, with the owner's `--help-dev-orchestrators` opt-in), never as its main
//! gateway, so [`JoinFile::write_and_choices`] refuses it (fail closed). The same rules as the Go checker
//! (P2P-AI-Nodes/Go/internal/node/joinfile.go).

use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// The only format this crate reads.
pub const FORMAT: &str = "p2p-join/1";
/// Largest join file accepted. SECURITY: a CA certificate is a few KB; this bounds memory (CWE-400).
pub const MAX_BYTES: usize = 64 << 10;
/// Longest validity a join file may claim, in seconds (30 days; the default the gateway writes is 24 hours).
pub const MAX_VALIDITY_S: i64 = 30 * 24 * 3600;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    format: String,
    gateway_id: String,
    gateway_url: String,
    gateway_pubkey_hex: String,
    tls_pins: Vec<String>,
    #[serde(default)]
    ca_pem: Option<String>,
    /// Relays of a gateway behind NAT (ADR-026), 1 to 4 https URLs; only with a relay-name `gateway_url`.
    #[serde(default)]
    reach_relays: Option<Vec<String>>,
    /// Rendezvous services of that gateway (ADR-026 phase 3b), 1 to 4 https URLs; only with a relay-name
    /// `gateway_url`. Beside relays a fallback; alone (rendezvous-only, 2026-12-07) the node punches to the gateway.
    #[serde(default)]
    reach_rendezvous: Option<Vec<String>>,
    #[serde(default)]
    enroll_token: Option<String>,
    /// ADR-039 M4: `gateway` (default) or `dev-orchestrator`.
    #[serde(default)]
    role: Option<String>,
    created: String,
    expires: String,
}

/// A checked join file. The token is held privately and only ever written to a file.
pub struct JoinFile {
    pub gateway_id: String,
    pub gateway_url: String,
    pub gateway_pubkey_hex: String,
    pub tls_pins: Vec<String>,
    pub ca_pem: Option<String>,
    /// The relays of a gateway behind NAT; empty for an ordinary gateway.
    pub reach_relays: Vec<String>,
    /// Its rendezvous services: a fallback for the punch signaling beside relays, or (rendezvous-only, no relays)
    /// the only signaling; empty when none.
    pub reach_rendezvous: Vec<String>,
    pub expires_unix: i64,
    /// `gateway` or `dev-orchestrator` (ADR-039 M4).
    pub role: String,
    /// Empty only for a Dev-Orchestrator's slot invitation.
    token: String,
}

impl fmt::Debug for JoinFile {
    // SECURITY: the token is never printed, even in debug output (CWE-532).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinFile")
            .field("gateway_id", &self.gateway_id)
            .field("gateway_url", &self.gateway_url)
            .field("tls_pins", &self.tls_pins.len())
            .field("ca_pem", &self.ca_pem.is_some())
            .field("expires_unix", &self.expires_unix)
            .field("role", &self.role)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Why a join file was refused. Names the field only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinError {
    TooLarge,
    Parse,
    Format,
    Field(&'static str),
    Expired,
    Write(&'static str),
}

impl fmt::Display for JoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JoinError::TooLarge => write!(f, "the join file is larger than {MAX_BYTES} bytes"),
            JoinError::Parse => write!(f, "the file is not a join file"),
            JoinError::Format => write!(f, "the join file has another format than {FORMAT}"),
            JoinError::Field(n) => write!(f, "the join file's {n} is not valid"),
            JoinError::Expired => write!(
                f,
                "the join file has expired; ask the gateway operator for a new one"
            ),
            JoinError::Write(n) => write!(f, "writing {n} failed"),
        }
    }
}

impl std::error::Error for JoinError {}

fn all(s: &str, max: usize, ok: impl Fn(u8) -> bool) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(ok)
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The same shape as setup.sh's `https_re`: `https://host[:port][/]`.
fn https_url(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    let host_ok = all(host, 253, |b| {
        b.is_ascii_alphanumeric() || b == b'.' || b == b'-'
    });
    let port_ok = port.is_none_or(|p| {
        all(p, 5, |b| b.is_ascii_digit())
            && p.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n))
    });
    host_ok && port_ok
}

/// True for a relay URL: an https URL with no path (a relay with a public certificate), or a volunteer relay's
/// pinned URL `https://host[:port]/pin/<64 lowercase hex>` (2026-12-07, `p2preach relay --self-signed`), and in both
/// cases not itself a relay name.
///
/// Security: the pin is the SHA-256 of the relay's self-signed certificate; the Go dialer and gateway agent accept
/// that certificate and no other (CWE-295). Any other path, query or character is refused, the same allow-list as
/// the Go `ParseRelayURL` and setup.sh `relay_url_re` (CWE-20, CWE-918).
fn relay_url(s: &str) -> bool {
    let (base, pin_ok) = match s.split_once("/pin/") {
        Some((base, pin)) => (base, hex64(pin.strip_suffix('/').unwrap_or(pin))),
        None => (s, true),
    };
    pin_ok && https_url(base) && !is_reach_host(url_host(base))
}

/// The suffix of a relay name, `<40 hex gateway id>.reach.p2p-ai.invalid` (ADR-026; ".invalid" never resolves).
pub const REACH_SUFFIX: &str = ".reach.p2p-ai.invalid";

/// True when `host` is a relay name: 40 lowercase hex characters and [`REACH_SUFFIX`] (setup.sh `reach_name_re`).
pub fn is_reach_host(host: &str) -> bool {
    host.strip_suffix(REACH_SUFFIX).is_some_and(|id| {
        id.len() == 40
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// The host of an `https://host[:port][/]` URL that [`https_url`] accepted.
fn url_host(s: &str) -> &str {
    let rest = s.strip_prefix("https://").unwrap_or(s);
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    rest.rsplit_once(':').map_or(rest, |(h, _)| h)
}

/// Parses `YYYY-MM-DDTHH:MM:SSZ` (UTC) into Unix seconds; anything else is None.
pub fn parse_utc(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let n = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r)?.parse::<i64>().ok() };
    let (y, mo, d, h, mi, se) = (
        n(0..4)?,
        n(5..7)?,
        n(8..10)?,
        n(11..13)?,
        n(14..16)?,
        n(17..19)?,
    );
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&mo) || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let mdays = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if d < 1 || d > mdays[(mo - 1) as usize] {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm), valid for the whole range above.
    let (yy, m) = if mo <= 2 {
        (y - 1, mo + 9)
    } else {
        (y, mo - 3)
    };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * m + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + h * 3600 + mi * 60 + se)
}

/// True for one PEM certificate and nothing else (no private key, no second block).
fn single_cert_pem(s: &str) -> bool {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let t = s.trim();
    if t.len() > 16 << 10
        || !t.starts_with(BEGIN)
        || !t.ends_with(END)
        || t.matches("-----BEGIN").count() != 1
    {
        return false;
    }
    let body = &t[BEGIN.len()..t.len() - END.len()];
    !body.trim().is_empty()
        && body.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b == b'+'
                || b == b'/'
                || b == b'='
                || b == b'\n'
                || b == b'\r'
        })
}

impl JoinFile {
    /// Parses and checks a join file.
    ///
    /// * `text` -- the file's content, at most [`MAX_BYTES`].
    /// * `now_unix` -- the current time in Unix seconds (passed in so tests and the UI agree on "now").
    ///
    /// Errors: [`JoinError`] naming the first invalid field, or `Expired`.
    pub fn parse(text: &str, now_unix: i64) -> Result<JoinFile, JoinError> {
        if text.len() > MAX_BYTES {
            return Err(JoinError::TooLarge);
        }
        let r: Raw = serde_json::from_str(text).map_err(|_| JoinError::Parse)?;
        if r.format != FORMAT {
            return Err(JoinError::Format);
        }
        // SECURITY: the same shapes as setup.sh's name, https, hex64 and pin_list patterns (CWE-20).
        if !all(&r.gateway_id, 64, |b| {
            b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-'
        }) || r.gateway_id.starts_with('-')
        {
            return Err(JoinError::Field("gateway id"));
        }
        if !https_url(&r.gateway_url) {
            return Err(JoinError::Field("gateway URL"));
        }
        if !hex64(&r.gateway_pubkey_hex) {
            return Err(JoinError::Field("gateway public key"));
        }
        if r.tls_pins.is_empty() || r.tls_pins.len() > 4 || !r.tls_pins.iter().all(|p| hex64(p)) {
            return Err(JoinError::Field("TLS pins"));
        }
        if r.ca_pem.as_deref().is_some_and(|c| !single_cert_pem(c)) {
            return Err(JoinError::Field("CA certificate"));
        }
        // SECURITY: relays come only with a relay-name gateway URL; each is an https URL (or a volunteer relay's
        // pinned URL) that is not itself a relay name (CWE-20, CWE-918). A relay-name URL needs relays or (below,
        // rendezvous-only, 2026-12-07) rendezvous services. setup.sh checks them again.
        let reach_relays = r.reach_relays.unwrap_or_default();
        let relayed = is_reach_host(url_host(&r.gateway_url));
        if (!relayed && !reach_relays.is_empty())
            || reach_relays.len() > 4
            || !reach_relays.iter().all(|u| relay_url(u))
        {
            return Err(JoinError::Field("gateway relays"));
        }
        // SECURITY: rendezvous services only for a relay-name gateway URL, same URL rules as relays (CWE-20,
        // CWE-918); an explicitly empty list is refused, like relays. Without relays they are the only signaling
        // and the node punches (it needs STUN servers: setup.sh refuses --stun off for it).
        let reach_rendezvous = match r.reach_rendezvous {
            None => Vec::new(),
            Some(list) => {
                if !relayed
                    || list.is_empty()
                    || list.len() > 4
                    || !list
                        .iter()
                        .all(|u| https_url(u) && !is_reach_host(url_host(u)))
                {
                    return Err(JoinError::Field("gateway rendezvous"));
                }
                list
            }
        };
        // A relay-name gateway needs a way in: relays, rendezvous services, or both.
        if relayed && reach_relays.is_empty() && reach_rendezvous.is_empty() {
            return Err(JoinError::Field("gateway relays"));
        }
        // SECURITY: the role is allow-listed, and only a Dev-Orchestrator's slot invitation may omit the token
        // (CWE-20, NIST AC-6).
        let role = r.role.unwrap_or_else(|| "gateway".to_string());
        if role != "gateway" && role != "dev-orchestrator" {
            return Err(JoinError::Field("role"));
        }
        // The token is opaque text from the gateway: printable ASCII without spaces, bounded.
        let token = match r.enroll_token {
            Some(t) => {
                if !all(&t, 512, |b| b.is_ascii_graphic()) || t.len() < 16 {
                    return Err(JoinError::Field("enrollment token"));
                }
                t
            }
            None if role == "dev-orchestrator" => String::new(),
            None => return Err(JoinError::Field("enrollment token")),
        };
        let created = parse_utc(&r.created).ok_or(JoinError::Field("creation time"))?;
        let expires = parse_utc(&r.expires).ok_or(JoinError::Field("expiry"))?;
        if expires <= created || expires - created > MAX_VALIDITY_S {
            return Err(JoinError::Field("expiry"));
        }
        if now_unix >= expires {
            return Err(JoinError::Expired);
        }
        Ok(JoinFile {
            gateway_id: r.gateway_id,
            gateway_url: r.gateway_url,
            gateway_pubkey_hex: r.gateway_pubkey_hex,
            tls_pins: r.tls_pins,
            ca_pem: r.ca_pem,
            reach_relays,
            reach_rendezvous,
            expires_unix: expires,
            role,
            token,
        })
    }

    /// Writes the token (and the CA certificate, when there is one) into `dir` and returns the `node`-role choices.
    ///
    /// * `dir` -- the app's private folder for this setup (absolute; created by the app, owner-only).
    ///
    /// Returns option id to value for `gateway-url`, `gateway-id`, `pubkey`, `pin`, `token` (the file's path) and
    /// `ca-file` (when a CA is present). Security: files are created new with mode 0600 on Unix, replacing nothing
    /// that is a link (CWE-59); on Windows the app's folder is in the user's profile, which only that user can read.
    pub fn write_and_choices(&self, dir: &Path) -> Result<BTreeMap<String, Value>, JoinError> {
        if !dir.is_absolute() || !dir.is_dir() {
            return Err(JoinError::Write("the setup folder"));
        }
        // SECURITY: a Dev-Orchestrator is never a node's main gateway; its file goes in the Upstreams list (fail
        // closed, NIST AC-6).
        if self.role != "gateway" {
            return Err(JoinError::Field("role"));
        }
        let token_path = dir.join("enroll_token");
        write_private(&token_path, self.token.as_bytes())
            .map_err(|_| JoinError::Write("the enrollment token"))?;
        let mut out = BTreeMap::new();
        out.insert("gateway-url".to_string(), json!(self.gateway_url));
        out.insert("gateway-id".to_string(), json!(self.gateway_id));
        out.insert("pubkey".to_string(), json!(self.gateway_pubkey_hex));
        out.insert("pin".to_string(), json!(self.tls_pins.join(",")));
        if !self.reach_relays.is_empty() {
            out.insert(
                "gateway-relays".to_string(),
                json!(self.reach_relays.join(",")),
            );
        }
        if !self.reach_rendezvous.is_empty() {
            out.insert(
                "gateway-rendezvous".to_string(),
                json!(self.reach_rendezvous.join(",")),
            );
        }
        out.insert("token".to_string(), json!(path_str(&token_path)?));
        if let Some(ca) = &self.ca_pem {
            let ca_path = dir.join("gateway-ca.pem");
            write_private(&ca_path, ca.trim().as_bytes())
                .map_err(|_| JoinError::Write("the CA certificate"))?;
            out.insert("ca-file".to_string(), json!(path_str(&ca_path)?));
        }
        Ok(out)
    }
}

fn path_str(p: &Path) -> Result<String, JoinError> {
    p.to_str()
        .map(str::to_string)
        .ok_or(JoinError::Write("a path that is not UTF-8"))
}

/// Replaces `path` with `data` through a new temporary file, owner-only on Unix.
///
/// SECURITY: the temporary file is created with `create_new` (no following an attacker's link, CWE-59) and mode 0600
/// (CWE-522), then renamed over the target (no half-written token, CWE-367).
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp: PathBuf = path.with_extension("tmp-join");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}
