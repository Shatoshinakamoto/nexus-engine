//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/browser_agent_loop_guards.rs
// Purpose: Pure-Rust, bounded browser-agent safety and navigation guards
//          (`NTI-87`, `NTI-132`, `NTI-133`, `NTI-134`):
//            - Relative URL resolver with strict host allow-list, scheme,
//              authority, and private/metadata-IP SSRF re-check (`CWE-918`).
//            - 3rd-identical-action refusal preventing stuck retry loops.
//            - `A -> B -> A -> B` URL cycle detector with early warning on
//              `A -> B -> A`.
//            - Post-navigation `Look`/`Extract` requirement before `Done`.
//            - Top-level menu / `More` site-map expander resolving and
//              filtering every link through the same `CWE-918` guard.
// Inputs / Trust Boundaries:
//   URLs, menu labels, selectors, and action sequences come from untrusted web
//   pages and model tool calls.
// Security Controls:
//   - CWE-918 (SSRF): rejects non-`http`/`https`, userinfo (`@`), backslashes,
//     control characters, percent-encoded authorities, IP literals, loopback,
//     RFC1918/link-local/metadata hosts, scheme downgrades, and off-allow-list
//     destinations on every resolved link.
//   - CWE-400 / CWE-835 (unbounded loops & memory): bounded action/URL history
//     (`64`), menu depth (`3`), site-map entries (`128`), and 3rd-action refusal.
// Dependencies: `std`, `serde`, `thiserror`.
// =============================================================================

//! Relative URL resolver (`CWE-918`), identical-action & A-B cycle guards,
//! post-navigation look/extract gate, and top-level menu/`More` site-map
//! expander (`NTI-87`, `NTI-132`, `NTI-133`, `NTI-134`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use thiserror::Error;

/// Maximum URL length accepted by the resolver (`CWE-400`).
pub const MAX_URL_BYTES: usize = 2_048;
/// Maximum selector/label/target length recorded in action history (`CWE-400`).
pub const MAX_FIELD_BYTES: usize = 512;
/// Maximum action history entries retained (`CWE-400`).
pub const MAX_ACTION_HISTORY: usize = 64;
/// Maximum normalized URL history entries retained for cycle checks (`CWE-400`).
pub const MAX_URL_HISTORY: usize = 64;
/// Refuse on the 3rd identical consecutive action (`NTI-87`).
pub const IDENTICAL_ACTION_LIMIT: usize = 3;
/// Maximum menu recursion depth accepted by [`expand_site_map`].
pub const MAX_SITEMAP_DEPTH: usize = 3;
/// Maximum resolved links emitted by [`expand_site_map`] (`CWE-400`).
pub const MAX_SITEMAP_ENTRIES: usize = 128;

/// Errors returned by browser URL resolution and loop-guard checks.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BrowserGuardError {
    #[error("invalid URL: {0}")]
    InvalidUrl(&'static str),
    #[error("forbidden URL scheme")]
    ForbiddenScheme,
    #[error("scheme downgrade refused (https -> http)")]
    SchemeDowngrade,
    #[error("host is blocked by SSRF policy: {0}")]
    BlockedHost(&'static str),
    #[error("host is not on the allow-list")]
    HostNotAllowed,
    #[error("port is not permitted by policy")]
    PortNotAllowed,
    #[error("refused 3rd identical consecutive action: {action_key}")]
    IdenticalActionRefused { action_key: String },
    #[error("detected A-B URL navigation cycle between {url_a} and {url_b}")]
    UrlCycleDetected { url_a: String, url_b: String },
    #[error("post-navigation look or extract is required before done")]
    ObservationRequiredBeforeDone,
    #[error("bounded capacity exceeded: {0}")]
    LimitExceeded(&'static str),
}

/// Allow-list and SSRF policy enforced on every base and resolved URL (`CWE-918`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlAllowPolicy {
    /// Exact hostnames permitted (lowercase ASCII). Empty denies everything (fail closed).
    pub allowed_hosts: BTreeSet<String>,
    /// Permit dot-boundary subdomains of entries in `allowed_hosts`.
    pub allow_subdomains: bool,
    /// Allowed TCP ports when explicit (defaults to 80/443 only when empty).
    pub allowed_ports: BTreeSet<u16>,
    /// Reject `https -> http` resolution when true (default `true`).
    pub forbid_scheme_downgrade: bool,
    /// Permit bare IP literals if explicitly listed (default `false`, SSRF guard).
    pub allow_ip_literals: bool,
}

impl Default for UrlAllowPolicy {
    fn default() -> Self {
        Self {
            allowed_hosts: BTreeSet::new(),
            allow_subdomains: false,
            allowed_ports: BTreeSet::new(),
            forbid_scheme_downgrade: true,
            allow_ip_literals: false,
        }
    }
}

impl UrlAllowPolicy {
    /// Builds a strict fail-closed policy allowing the given hostnames.
    pub fn for_hosts<I, S>(hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let allowed_hosts = hosts
            .into_iter()
            .map(|h| h.as_ref().trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        Self {
            allowed_hosts,
            ..Self::default()
        }
    }
}

/// Parsed and normalized HTTP(S) URL (fragment stripped).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    scheme: String,
    host: String,
    port: Option<u16>,
    path: String,
    query: Option<String>,
}

impl ParsedUrl {
    fn format_normalized(&self) -> String {
        let mut out =
            String::with_capacity(self.scheme.len() + self.host.len() + self.path.len() + 24);
        out.push_str(&self.scheme);
        out.push_str("://");
        if self.host.contains(':') {
            out.push('[');
            out.push_str(&self.host);
            out.push(']');
        } else {
            out.push_str(&self.host);
        }
        if let Some(p) = self.port {
            let is_default =
                (self.scheme == "http" && p == 80) || (self.scheme == "https" && p == 443);
            if !is_default {
                out.push(':');
                out.push_str(&p.to_string());
            }
        }
        out.push_str(&self.path);
        if let Some(q) = &self.query {
            out.push('?');
            out.push_str(q);
        }
        out
    }
}

fn check_raw_url_bytes(raw: &str) -> Result<&str, BrowserGuardError> {
    if raw.is_empty() {
        return Err(BrowserGuardError::InvalidUrl("empty"));
    }
    if raw.len() > MAX_URL_BYTES {
        return Err(BrowserGuardError::InvalidUrl("exceeds MAX_URL_BYTES"));
    }
    if raw
        .bytes()
        .any(|b| b <= 0x1f || b == 0x7f || b == b'\\' || b.is_ascii_whitespace())
    {
        return Err(BrowserGuardError::InvalidUrl(
            "contains control, whitespace, or backslash",
        ));
    }
    Ok(raw)
}

fn parse_authority(auth: &str) -> Result<(String, Option<u16>), BrowserGuardError> {
    if auth.is_empty() {
        return Err(BrowserGuardError::InvalidUrl("empty authority"));
    }
    if auth.contains('@') {
        return Err(BrowserGuardError::BlockedHost("userinfo_not_allowed"));
    }
    if auth.contains('%') {
        return Err(BrowserGuardError::InvalidUrl(
            "percent-encoding forbidden in authority",
        ));
    }
    if let Some(rest) = auth.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or(BrowserGuardError::InvalidUrl("unclosed IPv6 bracket"))?;
        let host = rest[..end].to_ascii_lowercase();
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(p_str) = after.strip_prefix(':') {
            Some(parse_port(p_str)?)
        } else {
            return Err(BrowserGuardError::InvalidUrl("trailing authority bytes"));
        };
        if host.is_empty() {
            return Err(BrowserGuardError::InvalidUrl("empty IPv6 host"));
        }
        return Ok((host, port));
    }
    if auth.contains('[') || auth.contains(']') {
        return Err(BrowserGuardError::InvalidUrl("malformed host brackets"));
    }
    match auth.split_once(':') {
        None => Ok((auth.to_ascii_lowercase(), None)),
        Some((h, p_str)) => {
            if h.is_empty() || p_str.contains(':') {
                return Err(BrowserGuardError::InvalidUrl("malformed host:port"));
            }
            Ok((h.to_ascii_lowercase(), Some(parse_port(p_str)?)))
        }
    }
}

fn parse_port(p_str: &str) -> Result<u16, BrowserGuardError> {
    if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BrowserGuardError::InvalidUrl("invalid port"));
    }
    let port: u16 = p_str
        .parse()
        .map_err(|_| BrowserGuardError::InvalidUrl("port out of range"))?;
    if port == 0 {
        return Err(BrowserGuardError::InvalidUrl("port zero"));
    }
    Ok(port)
}

fn is_numeric_or_alt_ip(host: &str) -> bool {
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    if host.contains(':') {
        return true;
    }
    // Reject decimal/hex/octal single-integer or short-form IPv4 (e.g. `2130706433`, `0x7f000001`).
    let labels: Vec<&str> = host.split('.').collect();
    labels.iter().all(|l| {
        !l.is_empty()
            && (l.bytes().all(|b| b.is_ascii_digit())
                || l.strip_prefix("0x")
                    .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit())))
    })
}

fn check_ssrf_host(host: &str, policy: &UrlAllowPolicy) -> Result<(), BrowserGuardError> {
    if host.is_empty() || host.ends_with('.') || host.starts_with('.') || host.contains("..") {
        return Err(BrowserGuardError::InvalidUrl("malformed hostname"));
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".arpa")
        || host == "metadata.google.internal"
    {
        return Err(BrowserGuardError::BlockedHost("local_or_internal_domain"));
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        if ip.is_loopback()
            || ip.is_private()
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.octets() == [169, 254, 169, 254]
        {
            return Err(BrowserGuardError::BlockedHost("non_public_ipv4"));
        }
        if !policy.allow_ip_literals {
            return Err(BrowserGuardError::BlockedHost("ip_literal_disallowed"));
        }
        return Ok(());
    }
    if is_numeric_or_alt_ip(host) {
        return Err(BrowserGuardError::BlockedHost("ip_or_obfuscated_ip"));
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(BrowserGuardError::InvalidUrl("invalid hostname character"));
    }
    Ok(())
}

fn host_matches_allowlist(host: &str, policy: &UrlAllowPolicy) -> bool {
    if policy.allowed_hosts.is_empty() {
        return false;
    }
    if policy.allowed_hosts.contains(host) {
        return true;
    }
    if policy.allow_subdomains {
        for allowed in &policy.allowed_hosts {
            if let Some(prefix) = host.strip_suffix(allowed.as_str()) {
                if prefix.ends_with('.') {
                    return true;
                }
            }
        }
    }
    false
}

fn remove_dot_segments(raw_path: &str) -> String {
    let mut input = raw_path;
    let mut output: Vec<&str> = Vec::new();
    let trailing_slash =
        raw_path.ends_with('/') || raw_path.ends_with("/.") || raw_path.ends_with("/..");

    if input.starts_with('/') {
        input = &input[1..];
    }
    for seg in input.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                output.pop();
            }
            s => output.push(s),
        }
    }
    if output.is_empty() {
        "/".to_string()
    } else if trailing_slash {
        format!("/{}/", output.join("/"))
    } else {
        format!("/{}", output.join("/"))
    }
}

fn split_path_query_strip_frag(rest: &str) -> (&str, Option<String>) {
    let without_frag = rest.split_once('#').map_or(rest, |(before, _)| before);
    match without_frag.split_once('?') {
        Some((p, q)) => (p, Some(q.to_string())),
        None => (without_frag, None),
    }
}

fn parse_absolute_url(raw: &str) -> Result<ParsedUrl, BrowserGuardError> {
    let raw = check_raw_url_bytes(raw)?;
    let (scheme_raw, after_colon) = raw
        .split_once(':')
        .ok_or(BrowserGuardError::InvalidUrl("missing scheme"))?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(BrowserGuardError::ForbiddenScheme);
    }
    let after_slashes = after_colon
        .strip_prefix("//")
        .ok_or(BrowserGuardError::InvalidUrl("missing authority slashes"))?;
    let (auth, rest) = match after_slashes.find(['/', '?', '#']) {
        Some(idx) => (&after_slashes[..idx], &after_slashes[idx..]),
        None => (after_slashes, ""),
    };
    let (host, port) = parse_authority(auth)?;
    let (raw_path, query) = split_path_query_strip_frag(rest);
    let path = if raw_path.is_empty() {
        "/".to_string()
    } else {
        remove_dot_segments(raw_path)
    };
    Ok(ParsedUrl {
        scheme,
        host,
        port,
        path,
        query,
    })
}

fn validate_parsed_against_policy(
    parsed: &ParsedUrl,
    base_scheme: Option<&str>,
    policy: &UrlAllowPolicy,
) -> Result<(), BrowserGuardError> {
    if parsed.scheme != "http" && parsed.scheme != "https" {
        return Err(BrowserGuardError::ForbiddenScheme);
    }
    if policy.forbid_scheme_downgrade && base_scheme == Some("https") && parsed.scheme == "http" {
        return Err(BrowserGuardError::SchemeDowngrade);
    }
    check_ssrf_host(&parsed.host, policy)?;
    if !host_matches_allowlist(&parsed.host, policy) {
        return Err(BrowserGuardError::HostNotAllowed);
    }
    if let Some(port) = parsed.port {
        let default_port = if parsed.scheme == "http" { 80 } else { 443 };
        let port_ok = if policy.allowed_ports.is_empty() {
            port == default_port
        } else {
            policy.allowed_ports.contains(&port)
        };
        if !port_ok {
            return Err(BrowserGuardError::PortNotAllowed);
        }
    }
    Ok(())
}

/// Resolves a relative or absolute `candidate` against `base_url` and re-checks
/// scheme, SSRF rules, port, and host allow-list (`NTI-132`, `CWE-918`).
pub fn resolve_and_check_url(
    base_url: &str,
    candidate: &str,
    policy: &UrlAllowPolicy,
) -> Result<String, BrowserGuardError> {
    let base = parse_absolute_url(base_url)?;
    validate_parsed_against_policy(&base, None, policy)?;

    let candidate = check_raw_url_bytes(candidate)?;

    // Determine whether candidate carries an explicit scheme (`^[A-Za-z][A-Za-z0-9+.-]*:`).
    let has_scheme = candidate.split_once(':').is_some_and(|(prefix, _)| {
        !prefix.is_empty()
            && !prefix.contains(['/', '?', '#'])
            && prefix.as_bytes()[0].is_ascii_alphabetic()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    });

    let resolved = if has_scheme {
        parse_absolute_url(candidate)?
    } else if let Some(after_slashes) = candidate.strip_prefix("//") {
        let (auth, rest) = match after_slashes.find(['/', '?', '#']) {
            Some(idx) => (&after_slashes[..idx], &after_slashes[idx..]),
            None => (after_slashes, ""),
        };
        let (host, port) = parse_authority(auth)?;
        let (raw_path, query) = split_path_query_strip_frag(rest);
        ParsedUrl {
            scheme: base.scheme.clone(),
            host,
            port,
            path: if raw_path.is_empty() {
                "/".into()
            } else {
                remove_dot_segments(raw_path)
            },
            query,
        }
    } else if candidate.starts_with('#') {
        base.clone()
    } else if let Some(q) = candidate.strip_prefix('?') {
        let q = q.split_once('#').map_or(q, |(before, _)| before);
        ParsedUrl {
            query: Some(q.to_string()),
            ..base.clone()
        }
    } else if candidate.starts_with('/') {
        let (raw_path, query) = split_path_query_strip_frag(candidate);
        ParsedUrl {
            path: remove_dot_segments(raw_path),
            query,
            ..base.clone()
        }
    } else {
        let (rel_path, query) = split_path_query_strip_frag(candidate);
        let base_dir = match base.path.rfind('/') {
            Some(idx) => &base.path[..=idx],
            None => "/",
        };
        let merged = format!("{base_dir}{rel_path}");
        ParsedUrl {
            path: remove_dot_segments(&merged),
            query,
            ..base.clone()
        }
    };

    validate_parsed_against_policy(&resolved, Some(&base.scheme), policy)?;
    Ok(resolved.format_normalized())
}

// =============================================================================
// Loop, cycle, and post-navigation look/extract guards (`NTI-87`, `NTI-133`, `NTI-134`)
// =============================================================================

/// One browser-agent action validated by [`BrowserLoopGuard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowserAction {
    Navigate { url: String },
    Click { selector: String, label: String },
    Type { selector: String, text_hash: String },
    Scroll { direction: String, amount: u32 },
    Look,
    Extract { target: String },
    ExpandMenu { menu_label: String },
    Done { summary: String },
}

/// Decision returned when an action is permitted by [`BrowserLoopGuard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardDecision {
    pub allowed: bool,
    pub resolved_url: Option<String>,
    pub warning: Option<String>,
    pub needs_observation: bool,
}

/// Stateful guard tracking consecutive identical actions, A-B URL cycles, and
/// post-navigation observation requirements.
#[derive(Debug, Clone)]
pub struct BrowserLoopGuard {
    url_policy: UrlAllowPolicy,
    current_url: String,
    needs_observation: bool,
    last_action_key: Option<String>,
    consecutive_action_count: usize,
    action_history: Vec<String>,
    url_history: Vec<String>,
}

fn bound_field(s: &str) -> Result<String, BrowserGuardError> {
    if s.len() > MAX_FIELD_BYTES {
        return Err(BrowserGuardError::LimitExceeded(
            "action field exceeds MAX_FIELD_BYTES",
        ));
    }
    Ok(s.trim().to_ascii_lowercase())
}

impl BrowserLoopGuard {
    /// Creates a guard anchored at `start_url`, requiring an initial
    /// `Look`/`Extract` before `Done`.
    pub fn new(start_url: &str, url_policy: UrlAllowPolicy) -> Result<Self, BrowserGuardError> {
        let parsed = parse_absolute_url(start_url)?;
        validate_parsed_against_policy(&parsed, None, &url_policy)?;
        let normalized = parsed.format_normalized();
        Ok(Self {
            url_policy,
            url_history: vec![normalized.clone()],
            current_url: normalized,
            needs_observation: true,
            last_action_key: None,
            consecutive_action_count: 0,
            action_history: Vec::new(),
        })
    }

    /// Returns the currently active normalized URL.
    pub fn current_url(&self) -> &str {
        &self.current_url
    }

    /// Validates and records the next action, failing closed on SSRF, 3rd
    /// identical consecutive action, A-B URL cycles, or unverified `Done`.
    pub fn check_and_record(
        &mut self,
        action: &BrowserAction,
    ) -> Result<GuardDecision, BrowserGuardError> {
        let (action_key, resolved_url) = match action {
            BrowserAction::Navigate { url } => {
                let resolved = resolve_and_check_url(&self.current_url, url, &self.url_policy)?;
                (format!("navigate:{resolved}"), Some(resolved))
            }
            BrowserAction::Click { selector, label } => (
                format!("click:{}:{}", bound_field(selector)?, bound_field(label)?),
                None,
            ),
            BrowserAction::Type {
                selector,
                text_hash,
            } => (
                format!(
                    "type:{}:{}",
                    bound_field(selector)?,
                    bound_field(text_hash)?
                ),
                None,
            ),
            BrowserAction::Scroll { direction, amount } => {
                (format!("scroll:{}:{amount}", bound_field(direction)?), None)
            }
            BrowserAction::Look => ("look".to_string(), None),
            BrowserAction::Extract { target } => {
                (format!("extract:{}", bound_field(target)?), None)
            }
            BrowserAction::ExpandMenu { menu_label } => {
                (format!("expand_menu:{}", bound_field(menu_label)?), None)
            }
            BrowserAction::Done { summary } => {
                if self.needs_observation {
                    return Err(BrowserGuardError::ObservationRequiredBeforeDone);
                }
                (format!("done:{}", bound_field(summary)?), None)
            }
        };

        // 3rd-identical-action refusal (`NTI-87`).
        let next_repeat_count = if self.last_action_key.as_deref() == Some(action_key.as_str()) {
            self.consecutive_action_count + 1
        } else {
            1
        };
        if next_repeat_count >= IDENTICAL_ACTION_LIMIT {
            return Err(BrowserGuardError::IdenticalActionRefused { action_key });
        }

        let mut warning = if next_repeat_count == IDENTICAL_ACTION_LIMIT - 1 {
            Some("repeated_action_2_of_2".to_string())
        } else {
            None
        };

        // A-B URL cycle check (`NTI-133`) before committing navigation state.
        if let Some(ref target_url) = resolved_url {
            if let Some(prev) = self.url_history.last() {
                if prev != target_url {
                    let n = self.url_history.len();
                    if n >= 3
                        && self.url_history[n - 3] == self.url_history[n - 1]
                        && self.url_history[n - 2] == *target_url
                    {
                        return Err(BrowserGuardError::UrlCycleDetected {
                            url_a: self.url_history[n - 3].clone(),
                            url_b: target_url.clone(),
                        });
                    }
                    if n >= 2 && self.url_history[n - 2] == *target_url && warning.is_none() {
                        warning = Some("possible_ab_url_cycle".to_string());
                    }
                }
            }
        }

        // Commit state updates only after every guard passed.
        self.last_action_key = Some(action_key.clone());
        self.consecutive_action_count = next_repeat_count;
        if self.action_history.len() >= MAX_ACTION_HISTORY {
            self.action_history.remove(0);
        }
        self.action_history.push(action_key);

        if let Some(ref target_url) = resolved_url {
            if self.url_history.last().map(String::as_str) != Some(target_url.as_str()) {
                if self.url_history.len() >= MAX_URL_HISTORY {
                    self.url_history.remove(0);
                }
                self.url_history.push(target_url.clone());
            }
            self.current_url = target_url.clone();
            self.needs_observation = true;
        } else {
            match action {
                BrowserAction::Look | BrowserAction::Extract { .. } => {
                    self.needs_observation = false;
                }
                BrowserAction::ExpandMenu { .. } => {
                    self.needs_observation = true;
                }
                _ => {}
            }
        }

        Ok(GuardDecision {
            allowed: true,
            resolved_url,
            warning,
            needs_observation: self.needs_observation,
        })
    }
}

// =============================================================================
// Top-level menu / `More` site-map expander (`NTI-134`)
// =============================================================================

/// One navigation menu node discovered on the current page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavMenuItem {
    pub label: String,
    pub href: Option<String>,
    pub is_overflow_trigger: bool,
    pub children: Vec<NavMenuItem>,
}

/// Resolved safe link extracted from a navigation menu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteMapLink {
    pub label: String,
    pub url: String,
    pub depth: usize,
    pub from_overflow_menu: bool,
}

/// Menu link blocked by URL / SSRF policy validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedMenuLink {
    pub label: String,
    pub raw_href: String,
    pub reason: String,
}

/// Bounded site-map expansion summary including unexpanded `More` triggers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteMapExpansion {
    pub links: Vec<SiteMapLink>,
    pub pending_overflow_triggers: Vec<String>,
    pub rejected_links: Vec<RejectedMenuLink>,
    pub truncated: bool,
}

/// Returns true when a top-level menu label represents an overflow / `More` trigger.
pub fn is_more_menu_label(label: &str) -> bool {
    let trimmed = label.trim().to_ascii_lowercase();
    let stripped = trimmed
        .trim_end_matches(['▾', '▼', '›', '»', '⌄', '+'])
        .trim();
    matches!(
        stripped,
        "more"
            | "menu"
            | "more links"
            | "more options"
            | "all"
            | "navigation"
            | "nav"
            | "..."
            | "⋯"
            | "≡"
    )
}

/// Expands top-level menus and `More` overflow sections into a deduplicated,
/// SSRF-filtered, depth- and count-bounded site map.
pub fn expand_site_map(
    base_url: &str,
    top_level: &[NavMenuItem],
    policy: &UrlAllowPolicy,
    max_depth: usize,
) -> Result<SiteMapExpansion, BrowserGuardError> {
    if max_depth > MAX_SITEMAP_DEPTH {
        return Err(BrowserGuardError::LimitExceeded(
            "max_depth exceeds MAX_SITEMAP_DEPTH",
        ));
    }
    let base = parse_absolute_url(base_url)?;
    validate_parsed_against_policy(&base, None, policy)?;
    let normalized_base = base.format_normalized();

    struct WalkCtx<'a> {
        base_url: &'a str,
        policy: &'a UrlAllowPolicy,
        max_depth: usize,
        seen_urls: BTreeSet<String>,
        links: Vec<SiteMapLink>,
        pending_overflow: Vec<String>,
        rejected: Vec<RejectedMenuLink>,
        truncated: bool,
    }

    fn walk(ctx: &mut WalkCtx<'_>, items: &[NavMenuItem], depth: usize, in_overflow: bool) {
        for item in items {
            let label = item.label.trim().to_string();
            let trigger = item.is_overflow_trigger || is_more_menu_label(&label);
            if let Some(ref href) = item.href {
                match resolve_and_check_url(ctx.base_url, href, ctx.policy) {
                    Ok(url) => {
                        if ctx.seen_urls.insert(url.clone()) {
                            if ctx.links.len() >= MAX_SITEMAP_ENTRIES {
                                ctx.truncated = true;
                                return;
                            }
                            ctx.links.push(SiteMapLink {
                                label: label.clone(),
                                url,
                                depth,
                                from_overflow_menu: in_overflow || trigger,
                            });
                        }
                    }
                    Err(err) => {
                        if ctx.rejected.len() < MAX_SITEMAP_ENTRIES {
                            ctx.rejected.push(RejectedMenuLink {
                                label: label.clone(),
                                raw_href: href.clone(),
                                reason: err.to_string(),
                            });
                        } else {
                            ctx.truncated = true;
                        }
                    }
                }
            }
            if trigger
                && item.children.is_empty()
                && ctx.pending_overflow.len() < MAX_SITEMAP_ENTRIES
            {
                ctx.pending_overflow.push(label.clone());
            }
            if !item.children.is_empty() {
                if depth < ctx.max_depth {
                    walk(ctx, &item.children, depth + 1, in_overflow || trigger);
                } else {
                    ctx.truncated = true;
                }
            }
            if ctx.truncated && ctx.links.len() >= MAX_SITEMAP_ENTRIES {
                return;
            }
        }
    }

    let mut ctx = WalkCtx {
        base_url: &normalized_base,
        policy,
        max_depth,
        seen_urls: BTreeSet::new(),
        links: Vec::new(),
        pending_overflow: Vec::new(),
        rejected: Vec::new(),
        truncated: false,
    };

    walk(&mut ctx, top_level, 0, false);

    Ok(SiteMapExpansion {
        links: ctx.links,
        pending_overflow_triggers: ctx.pending_overflow,
        rejected_links: ctx.rejected,
        truncated: ctx.truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn docs_policy() -> UrlAllowPolicy {
        UrlAllowPolicy::for_hosts(["docs.example.com"])
    }

    #[test]
    fn resolves_relative_and_blocks_ssrf_variants() {
        let policy = docs_policy();
        let resolved = resolve_and_check_url(
            "https://docs.example.com/guide/intro/index.html",
            "../ref/../api.html?v=1#top",
            &policy,
        )
        .unwrap();
        assert_eq!(resolved, "https://docs.example.com/guide/api.html?v=1");

        assert_eq!(
            resolve_and_check_url(
                "https://docs.example.com/",
                "http://docs.example.com/plain",
                &policy
            ),
            Err(BrowserGuardError::SchemeDowngrade)
        );
        assert_eq!(
            resolve_and_check_url(
                "https://docs.example.com/",
                "https://docs.example.com@evil.com/",
                &policy
            ),
            Err(BrowserGuardError::BlockedHost("userinfo_not_allowed"))
        );
        assert_eq!(
            resolve_and_check_url(
                "https://docs.example.com/",
                "https://169.254.169.254/latest/meta-data/",
                &policy
            ),
            Err(BrowserGuardError::BlockedHost("non_public_ipv4"))
        );
        assert_eq!(
            resolve_and_check_url("https://docs.example.com/", "javascript:alert(1)", &policy),
            Err(BrowserGuardError::ForbiddenScheme)
        );
        assert_eq!(
            resolve_and_check_url("https://docs.example.com/", "//evil.com/x", &policy),
            Err(BrowserGuardError::HostNotAllowed)
        );
        assert_eq!(
            resolve_and_check_url("https://docs.example.com/", "https://2130706433/", &policy),
            Err(BrowserGuardError::BlockedHost("ip_or_obfuscated_ip"))
        );
    }

    #[test]
    fn refuses_third_identical_action() {
        let mut guard = BrowserLoopGuard::new("https://docs.example.com/", docs_policy()).unwrap();
        let click = BrowserAction::Click {
            selector: "#next".into(),
            label: "Next".into(),
        };
        assert!(guard.check_and_record(&click).unwrap().warning.is_none());
        assert_eq!(
            guard.check_and_record(&click).unwrap().warning.as_deref(),
            Some("repeated_action_2_of_2")
        );
        assert!(matches!(
            guard.check_and_record(&click),
            Err(BrowserGuardError::IdenticalActionRefused { .. })
        ));
    }

    #[test]
    fn detects_ab_url_cycle_and_enforces_look_before_done() {
        let mut guard = BrowserLoopGuard::new("https://docs.example.com/a", docs_policy()).unwrap();
        assert_eq!(
            guard.check_and_record(&BrowserAction::Done {
                summary: "finished".into()
            }),
            Err(BrowserGuardError::ObservationRequiredBeforeDone)
        );
        guard.check_and_record(&BrowserAction::Look).unwrap();
        let nav_b = BrowserAction::Navigate { url: "/b".into() };
        let nav_a = BrowserAction::Navigate { url: "/a".into() };
        assert!(guard.check_and_record(&nav_b).unwrap().needs_observation);
        assert_eq!(
            guard.check_and_record(&nav_a).unwrap().warning.as_deref(),
            Some("possible_ab_url_cycle")
        );
        assert!(matches!(
            guard.check_and_record(&nav_b),
            Err(BrowserGuardError::UrlCycleDetected { .. })
        ));
    }

    #[test]
    fn site_map_expander_flags_more_and_filters_unsafe_links() {
        let items = vec![
            NavMenuItem {
                label: "Docs".into(),
                href: Some("/docs".into()),
                is_overflow_trigger: false,
                children: vec![],
            },
            NavMenuItem {
                label: "More ▼".into(),
                href: None,
                is_overflow_trigger: false,
                children: vec![
                    NavMenuItem {
                        label: "Pricing".into(),
                        href: Some("/pricing".into()),
                        is_overflow_trigger: false,
                        children: vec![],
                    },
                    NavMenuItem {
                        label: "Metadata".into(),
                        href: Some("https://169.254.169.254/".into()),
                        is_overflow_trigger: false,
                        children: vec![],
                    },
                ],
            },
            NavMenuItem {
                label: "Menu".into(),
                href: None,
                is_overflow_trigger: false,
                children: vec![],
            },
        ];
        let expansion =
            expand_site_map("https://docs.example.com/", &items, &docs_policy(), 2).unwrap();
        assert_eq!(expansion.links.len(), 2);
        assert!(expansion.links[1].from_overflow_menu);
        assert_eq!(
            expansion.pending_overflow_triggers,
            vec!["Menu".to_string()]
        );
        assert_eq!(expansion.rejected_links.len(), 1);
        assert!(!expansion.truncated);
    }
}
