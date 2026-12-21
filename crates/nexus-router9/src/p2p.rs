//! File: crates/nexus-router9/src/p2p.rs
//!
//! Purpose: NSR-40 (nexus-p2p-network docs/features/network-selection-and-9router-plan.md): lets the 9router tab
//! send chat to a nexus-p2p-network gateway and steer which peers answer. A network provider (`network: true`)
//! accepts a model written `model#selector`, for example `qwen2.5:7b#tier=apex,engine=nexus-native`; this module
//! parses the selector and turns it into the gateway's `X-P2P-*` request headers. Written for this crate from the
//! gateway's own rules (route_ladder.go, engine_routing.go, trust.go); the separate 9Router fork has its own code and
//! nothing is shared with it (owner rule 2026-12-19).
//! Inputs: model names from clients (untrusted) and the provider's saved default selector (the person's config).
//! Outputs: the bare model name for the request body and a short list of header pairs.
//! Security:
//!  - Fail closed: an unknown key, a bad value, a repeated key or a contradiction is an error, never silently
//!    dropped (CWE-20; OWASP ASVS V5.1).
//!  - Every value is allow-listed (fixed word lists, tier names `[A-Za-z0-9_-]{1,32}`) before it becomes a header,
//!    so no CR/LF or other header-breaking bytes can reach the request (CWE-113; NIST SI-10).
//!  - Input length is capped before splitting (selector 200 chars, 8 tiers, route header 256 bytes), matching the
//!    gateway's limits so a long string cannot cost memory or CPU (CWE-400).
//!  - The trust level only asks; the gateway can raise it but never lowers it for a caller.
//! Dependencies: none beyond std.

/// Separator between the model name and the selector. Gateway model names never contain `#`.
pub const SELECTOR_SEP: char = '#';
const MAX_SELECTOR_LEN: usize = 200;
const MAX_TIERS: usize = 8;
const MAX_ROUTE_HEADER: usize = 256;

/// Engine lanes the gateway accepts in `X-P2P-Engine-Policy`.
pub const ENGINES: [&str; 7] = [
    "auto",
    "ollama",
    "nexus",
    "nexus-proxy",
    "nexus-native",
    "nexus-slice",
    "mixed",
];
/// Lanes allowed inside one custom route step (the gateway refuses `auto` and `mixed` there).
const STEP_ENGINES: [&str; 5] = [
    "ollama",
    "nexus",
    "nexus-proxy",
    "nexus-native",
    "nexus-slice",
];
const ROUTES: [&str; 2] = ["climb-up", "climb-down"];
const MODES: [&str; 2] = ["climb", "tiered"];
const TRUSTS: [&str; 3] = ["public", "trusted", "private"];

/// A parsed selector. Every field is optional; `None` lets the gateway decide.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selector {
    pub tiers: Option<Vec<String>>,
    pub engine: Option<&'static str>,
    pub route: Option<&'static str>,
    pub mode: Option<&'static str>,
    pub trust: Option<&'static str>,
    pub distributed: bool,
}

/// Splits `model#selector`; the selector part is `""` when there is none.
pub fn split_model(model: &str) -> (&str, &str) {
    match model.find(SELECTOR_SEP) {
        Some(i) => (&model[..i], &model[i + 1..]),
        None => (model, ""),
    }
}

/// Returns the entry of `list` equal to `v`, as a `'static` str (so header values come only from fixed lists).
fn pick(list: &[&'static str], v: &str) -> Option<&'static str> {
    list.iter().copied().find(|x| *x == v)
}

fn tier_ok(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 32
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Parses a selector: comma-separated `key=value` items or the bare word `distributed`.
///
/// Keys: `tier` (`a|b|…`, at most 8), `engine`, `route` (`climb-up` | `climb-down`), `mode` (`climb` | `tiered`),
/// `trust` (`public` | `trusted` | `private`), `pool=distributed`.
///
/// # Errors
/// A message naming the problem, for any input the gateway would refuse (see module security notes).
pub fn parse_selector(text: &str) -> Result<Selector, String> {
    let text = text.trim();
    let mut out = Selector::default();
    if text.is_empty() {
        return Ok(out);
    }
    // SECURITY: bound the input before splitting it (CWE-400).
    if text.chars().count() > MAX_SELECTOR_LEN {
        return Err(format!(
            "network selector is longer than {MAX_SELECTOR_LEN} characters"
        ));
    }
    let mut seen: Vec<&str> = Vec::new();
    let mut once = |k: &'static str| -> Result<(), String> {
        if seen.contains(&k) {
            return Err(format!("network selector names {k} twice"));
        }
        seen.push(k);
        Ok(())
    };
    for raw in text.split(',') {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        if item == "distributed" {
            once("distributed")?;
            out.distributed = true;
            continue;
        }
        let (k, v) = item
            .split_once('=')
            .filter(|(k, _)| !k.trim().is_empty())
            .ok_or_else(|| "network selector items must be key=value".to_string())?;
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        match k.as_str() {
            "tier" | "tiers" => {
                once("tier")?;
                let tiers: Vec<String> = v
                    .split('|')
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(str::to_string)
                    .collect();
                if tiers.is_empty() || tiers.len() > MAX_TIERS {
                    return Err(format!("network tier takes 1 to {MAX_TIERS} names"));
                }
                // SECURITY: allow-listed characters only, so the names are header-safe (CWE-113).
                if !tiers.iter().all(|t| tier_ok(t)) {
                    return Err("network tier names use letters, digits, _ and - only".into());
                }
                let mut sorted = tiers.clone();
                sorted.sort();
                sorted.dedup();
                if sorted.len() != tiers.len() {
                    return Err("network tier names repeat".into());
                }
                out.tiers = Some(tiers);
            }
            "engine" => {
                once("engine")?;
                out.engine = Some(pick(&ENGINES, v).ok_or_else(|| {
                    format!("network engine must be one of {}", ENGINES.join(", "))
                })?);
            }
            "route" => {
                once("route")?;
                out.route =
                    Some(pick(&ROUTES, v).ok_or_else(|| {
                        "network route must be climb-up or climb-down".to_string()
                    })?);
            }
            "mode" => {
                once("mode")?;
                out.mode = Some(
                    pick(&MODES, v)
                        .ok_or_else(|| "network mode must be climb or tiered".to_string())?,
                );
            }
            "trust" => {
                once("trust")?;
                out.trust = Some(pick(&TRUSTS, v).ok_or_else(|| {
                    "network trust must be public, trusted or private".to_string()
                })?);
            }
            "pool" => {
                once("distributed")?;
                if v != "distributed" {
                    return Err("network pool must be distributed".into());
                }
                out.distributed = true;
            }
            _ => {
                return Err(
                    "network selector key must be tier, engine, route, mode, trust or pool".into(),
                )
            }
        }
    }
    check_conflicts(&out)?;
    Ok(out)
}

fn check_conflicts(s: &Selector) -> Result<(), String> {
    // A tier list is a custom route, so it cannot also be a climb route.
    if s.tiers.is_some() && s.route.is_some() {
        return Err("network selector: use tier or route, not both".into());
    }
    // The distributed pool is its own tier.
    if s.distributed && (s.tiers.is_some() || s.route.is_some()) {
        return Err("network selector: distributed cannot be combined with tier or route".into());
    }
    Ok(())
}

/// Merges two selectors: `over` (the model suffix) wins key by key over `base` (the provider default). A tier list,
/// a route and the distributed pool replace each other as one choice.
pub fn merge(base: &Selector, over: &Selector) -> Selector {
    let mut out = base.clone();
    if over.tiers.is_some() || over.route.is_some() || over.distributed {
        out.tiers = over.tiers.clone();
        out.route = over.route;
        out.distributed = over.distributed;
    }
    out.engine = over.engine.or(out.engine);
    out.mode = over.mode.or(out.mode);
    out.trust = over.trust.or(out.trust);
    out
}

/// Turns a selector into gateway request headers.
///
/// The gateway narrows to tiers only through a custom route (`X-P2P-Route: custom:TIER[/lane],…`); `X-P2P-Cluster`
/// is read solely for `distributed`. A lane that is allowed inside a step goes into each step so tier and lane
/// apply together.
///
/// # Errors
/// When the custom route would exceed the gateway's 256-byte header limit.
pub fn headers(s: &Selector) -> Result<Vec<(&'static str, String)>, String> {
    let mut h = Vec::new();
    if let Some(e) = s.engine {
        h.push(("X-P2P-Engine-Policy", e.to_string()));
    }
    if let Some(m) = s.mode {
        h.push(("X-P2P-Mode", m.to_string()));
    }
    if let Some(t) = s.trust {
        h.push(("X-P2P-Trust", t.to_string()));
    }
    if s.distributed {
        h.push(("X-P2P-Cluster", "distributed".to_string()));
    }
    if let Some(r) = s.route {
        h.push(("X-P2P-Route", r.to_string()));
    }
    if let Some(tiers) = &s.tiers {
        let step = s
            .engine
            .filter(|e| STEP_ENGINES.contains(e))
            .map(|e| format!("/{e}"))
            .unwrap_or_default();
        let v = format!(
            "custom:{}",
            tiers
                .iter()
                .map(|t| format!("{t}{step}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        if v.len() > MAX_ROUTE_HEADER {
            return Err("network tier list is too long".into());
        }
        h.push(("X-P2P-Route", v));
    }
    Ok(h)
}

/// Resolves one request: the bare model name for the body and the headers from the provider default merged with
/// the model's own selector.
///
/// # Errors
/// A message for a bad selector (the attempt fails; nothing is sent).
pub fn resolve<'a>(
    model: &'a str,
    default_selector: Option<&str>,
) -> Result<(&'a str, Vec<(&'static str, String)>), String> {
    let (bare, sel) = split_model(model);
    if bare.is_empty() {
        return Err("network model name is empty".into());
    }
    let base = parse_selector(default_selector.unwrap_or(""))?;
    let over = parse_selector(sel)?;
    let merged = merge(&base, &over);
    check_conflicts(&merged)?;
    Ok((bare, headers(&merged)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_model_has_no_headers() {
        let (m, h) = resolve("qwen2.5:7b", None).unwrap();
        assert_eq!(m, "qwen2.5:7b");
        assert!(h.is_empty());
    }

    #[test]
    fn tiers_and_lane_become_a_custom_route() {
        let (m, h) = resolve(
            "qwen2.5:7b#tier=apex|mid,engine=nexus-native,trust=trusted",
            None,
        )
        .unwrap();
        assert_eq!(m, "qwen2.5:7b");
        assert!(h.contains(&(
            "X-P2P-Route",
            "custom:apex/nexus-native,mid/nexus-native".into()
        )));
        assert!(h.contains(&("X-P2P-Engine-Policy", "nexus-native".into())));
        assert!(h.contains(&("X-P2P-Trust", "trusted".into())));
    }

    #[test]
    fn auto_lane_stays_out_of_route_steps() {
        let (_, h) = resolve("m#tier=apex,engine=auto", None).unwrap();
        assert!(h.contains(&("X-P2P-Route", "custom:apex".into())));
    }

    #[test]
    fn distributed_and_climb_routes() {
        let (_, h) = resolve("m#distributed", None).unwrap();
        assert_eq!(h, vec![("X-P2P-Cluster", "distributed".to_string())]);
        let (_, h) = resolve("m#route=climb-down,mode=tiered", None).unwrap();
        assert!(h.contains(&("X-P2P-Route", "climb-down".into())));
        assert!(h.contains(&("X-P2P-Mode", "tiered".into())));
    }

    #[test]
    fn model_suffix_wins_over_provider_default() {
        let (_, h) = resolve("m#route=climb-up", Some("tier=apex,trust=private")).unwrap();
        assert!(h.contains(&("X-P2P-Route", "climb-up".into())));
        assert!(h.contains(&("X-P2P-Trust", "private".into())));
        assert!(!h.iter().any(|(_, v)| v.starts_with("custom:")));
    }

    #[test]
    fn hostile_or_bad_selectors_fail_closed() {
        for bad in [
            "m#tier=a\r\nX-Evil: 1",
            "m#tier=a b",
            "m#tier=a|a",
            "m#tier=a,tier=b",
            "m#engine=gpu",
            "m#route=sideways",
            "m#trust=root",
            "m#tier=a,route=climb-up",
            "m#distributed,tier=a",
            "m#pool=everything",
            "m#color=blue",
            "m#justaword",
            "#tier=a",
            "m#tier=1|2|3|4|5|6|7|8|9",
        ] {
            assert!(resolve(bad, None).is_err(), "{bad} should be refused");
        }
        let long = format!("m#tier={}", "a".repeat(201));
        assert!(resolve(&long, None).is_err());
    }

    #[test]
    fn route_header_cap() {
        let tiers: Vec<String> = (0..8).map(|i| format!("{}{i}", "t".repeat(19))).collect();
        let sel = format!("m#tier={},engine=nexus-native", tiers.join("|"));
        // The selector fits its 200-character cap, but the route would be 7 + 8 x 33 + 7 = 278 bytes: refused
        // rather than truncated.
        assert!(sel.len() - 2 <= 200);
        let err = resolve(&sel, None).unwrap_err();
        assert!(err.contains("too long"), "{err}");
    }
}
