// =============================================================================
// File: crates/nexus-runtime/src/model_ttl.rs
// Purpose: per-model idle TTL (plan NTI-34, docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md; LM Studio's public
//          "idle TTL" load setting): a client that loads a model can ask the runtime to unload it after it has
//          not been used for N seconds. NEXUS Desktop sends the per-model TTL from Models › My Models as
//          `nexus_ttl_secs` on its load request (`POST /api/generate` with an empty prompt). Every use of the model
//          (`get_or_load_engine`) resets its clock; a background task unloads expired models every few seconds.
//          `GET /api/ps` shows each model's `expires_at` (Ollama shape) when a TTL is set.
//
//          Ollama's own `keep_alive` keeps its old meaning here (only "unload now" is acted on), so existing Ollama
//          clients that send `keep_alive: "5m"` by habit do not start unloading models: only NEXUS's explicit
//          field sets a TTL. A model that nobody gave a TTL gets the runtime's default idle time when it loads
//          (`memory_release::default_idle`, 2026-12-26); an explicit `nexus_ttl_secs: 0` keeps it until it is ejected.
// Inputs:  the TTL from the load request (bounded); model names (already validated by the server).
// Outputs: unload calls on the server state; `expires_at` strings.
// Trust boundaries: request field `nexus_ttl_secs` (untrusted, range-checked).
// Security controls:
//   - CWE-20: TTL accepted only as 0 (no TTL) or 60..=604,800 seconds; anything else is refused with 400.
//   - CWE-400 / NIST SC-6: idle models give their memory back without a person having to eject them; at most
//     4,096 tracked names.
//   - The unload uses the server's own `unload_engine` (same path as Ollama `keep_alive: 0`): an in-flight request
//     keeps its engine `Arc` and finishes normally.
// Dependencies: std only (tokio already in the crate for the sweep task).
// Removal: delete this file, its `pub mod` line, the `nexus_ttl_secs` field and the two calls in server.rs.
// =============================================================================

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

/// Shortest TTL accepted (shorter would unload between two messages).
pub const MIN_TTL_SECS: u64 = 60;
/// Longest TTL accepted (one week).
pub const MAX_TTL_SECS: u64 = 7 * 24 * 3600;
/// Most models tracked.
pub const MAX_TRACKED: usize = 4096;
/// How often expired models are looked for.
pub const SWEEP_EVERY: Duration = Duration::from_secs(5);

struct Entry {
    ttl: Duration,
    last: Instant,
}

static TTLS: Mutex<Option<HashMap<String, Entry>>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut HashMap<String, Entry>) -> R) -> R {
    let mut g = TTLS.lock().unwrap_or_else(|p| p.into_inner());
    f(g.get_or_insert_with(HashMap::new))
}

/// Checks a requested TTL. `0` clears it.
/// @returns Err with the message for a 400 answer.
pub fn check(secs: u64) -> Result<Option<Duration>, String> {
    match secs {
        0 => Ok(None),
        s if (MIN_TTL_SECS..=MAX_TTL_SECS).contains(&s) => Ok(Some(Duration::from_secs(s))),
        _ => Err(format!(
            "nexus_ttl_secs must be 0 or {MIN_TTL_SECS}..={MAX_TTL_SECS}"
        )),
    }
}

/// Sets (Some) or clears (None) the TTL of a loaded model; its clock starts now.
pub fn set(name: &str, ttl: Option<Duration>) {
    with(|m| match ttl {
        Some(ttl) => {
            if m.len() < MAX_TRACKED || m.contains_key(name) {
                m.insert(
                    name.to_string(),
                    Entry {
                        ttl,
                        last: Instant::now(),
                    },
                );
            }
        }
        None => {
            m.remove(name);
        }
    });
}

/// Gives a model the default idle time when it has no TTL of its own (called once, when it loads).
pub fn set_default(name: &str, ttl: Duration) {
    if !with(|m| m.contains_key(name)) {
        set(name, Some(ttl));
    }
}

/// Records a use of the model (resets its idle clock).
pub fn touch(name: &str) {
    with(|m| {
        if let Some(e) = m.get_mut(name) {
            e.last = Instant::now();
        }
    });
}

/// Forgets a model (it was unloaded some other way).
pub fn forget(name: &str) {
    with(|m| {
        m.remove(name);
    });
}

/// Names whose idle time passed their TTL at `now`; they are removed from the table.
pub fn take_expired(now: Instant) -> Vec<String> {
    with(|m| {
        let gone: Vec<String> = m
            .iter()
            .filter(|(_, e)| now.saturating_duration_since(e.last) >= e.ttl)
            .map(|(k, _)| k.clone())
            .collect();
        for k in &gone {
            m.remove(k);
        }
        gone
    })
}

/// When the model will unload if it stays idle, as RFC 3339 UTC; None without a TTL.
pub fn expires_at(name: &str) -> Option<String> {
    with(|m| {
        m.get(name).map(|e| {
            let left = e.ttl.saturating_sub(e.last.elapsed());
            let at = SystemTime::now() + left;
            let secs = at
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            rfc3339(secs)
        })
    })
}

/// Seconds since 1970 as `YYYY-MM-DDTHH:MM:SSZ` (civil-from-days, no extra crate).
fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

/// Starts the sweep task: unloads models whose TTL passed.
pub fn spawn_sweep(state: std::sync::Arc<crate::server::RuntimeAppState>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(SWEEP_EVERY).await;
            // A long answer is use, not idle time: its model's clock restarts when the answer ends.
            for name in state.engines_in_use().await {
                touch(&name);
            }
            for name in take_expired(Instant::now()) {
                state.unload_engine(&name).await;
                // Names are validated model names (no paths, CWE-532).
                eprintln!("[nexus-runtime] model TTL: unloaded idle model {name}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_rules() {
        assert_eq!(check(0), Ok(None));
        assert!(check(59).is_err());
        assert!(check(MAX_TTL_SECS + 1).is_err());
        assert_eq!(check(600), Ok(Some(Duration::from_secs(600))));
        set("ttl-test-a", Some(Duration::from_secs(60)));
        set("ttl-test-b", Some(Duration::from_secs(120)));
        assert!(expires_at("ttl-test-a").unwrap().ends_with('Z'));
        assert!(take_expired(Instant::now())
            .iter()
            .all(|n| !n.starts_with("ttl-test")));
        let later = Instant::now() + Duration::from_secs(90);
        let gone = take_expired(later);
        assert!(gone.contains(&"ttl-test-a".to_string()));
        assert!(!gone.contains(&"ttl-test-b".to_string()));
        touch("ttl-test-b");
        set("ttl-test-b", None);
        assert!(expires_at("ttl-test-b").is_none());
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_797_114_587), "2026-12-12T22:29:47Z");
    }
}
