// =============================================================================
// residency.rs — one memory budget across every loaded model (RTM-9)
// =============================================================================
//
// Purpose: the server keeps every model it has loaded (`RuntimeAppState::engines`), so a
//          desktop that tries five models holds all five until restart. RTM-9 puts them
//          under one budget: when a new model would push the estimated resident bytes of
//          all loaded models over `NEXUS_RESIDENCY_BUDGET_MB`, the least recently used
//          models that are idle (no request holds them) and not pinned are unloaded first.
//          Models that fit together stay loaded and answer alternately with no reload.
//
// Inputs:  env NEXUS_RESIDENCY_BUDGET_MB (64..=16_777_216; unset = no budget, the old
//          behaviour), NEXUS_RESIDENCY_PIN (comma list of model names never evicted).
//          Per-model resident bytes come from the engine's own tier plan estimate.
// Outputs: an eviction list or a refusal (`plan_evictions`); counters for diagnostics.
//
// Security controls:
//   - CWE-400 / CWE-770: bounds total model memory; refuses (fails closed) instead of
//     loading past the budget when nothing idle can be unloaded.
//   - CWE-362: decisions are made under the engines write lock by the caller; a model in
//     use by a request (shared handle held elsewhere) is never evicted mid-answer.
//   - NIST SI-10: env values parsed against ranges and the model-name allow-list; invalid
//     values turn the feature off (the previous, unbounded behaviour) with a log line.
//
// Dependencies: std only. Removal: delete this file, its `pub mod` line in lib.rs and the
//               `residency` calls in server.rs (`get_or_load_engine` / `load_engine_uncached`).
// =============================================================================

use std::collections::BTreeSet;

/// Most pinned names read from the environment.
const MAX_PINS: usize = 64;

/// Budget and pins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResidencyPolicy {
    /// Total resident bytes allowed across loaded models; `None` = unbounded (default).
    pub budget_bytes: Option<u64>,
    /// Models never evicted.
    pub pinned: BTreeSet<String>,
}

/// One loaded model as the planner sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resident {
    pub name: String,
    /// Estimated resident bytes (engine tier plan).
    pub bytes: u64,
    /// Larger = used more recently.
    pub last_used: u64,
    /// A request currently holds this engine.
    pub in_use: bool,
}

/// Why a load was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoRoom {
    pub needed_bytes: u64,
    pub budget_bytes: u64,
    /// Bytes held by models that could not be unloaded (in use or pinned).
    pub held_bytes: u64,
}

impl std::fmt::Display for NoRoom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "model needs ~{} MiB but the residency budget is {} MiB with {} MiB held by models in use or pinned (NEXUS_RESIDENCY_BUDGET_MB)",
            self.needed_bytes >> 20,
            self.budget_bytes >> 20,
            self.held_bytes >> 20
        )
    }
}

impl ResidencyPolicy {
    /// Reads `NEXUS_RESIDENCY_BUDGET_MB` and `NEXUS_RESIDENCY_PIN`.
    pub fn from_env() -> Self {
        let budget_bytes = match std::env::var("NEXUS_RESIDENCY_BUDGET_MB") {
            Err(_) => None,
            // SECURITY: range check (CWE-20); a bad value leaves the feature off, loudly.
            // A bare number is MiB; `24GiB` is read with its unit and `24s` is refused (OMS-E4, CWE-1284).
            Ok(v) => match nexus_sheet::quantity::whole(&v, "MiB", "MiB", 64, 16_777_216) {
                Ok(mb) => Some(mb << 20),
                Err(e) => {
                    eprintln!(
                        "[nexus-runtime] NEXUS_RESIDENCY_BUDGET_MB: {e}; residency budget off"
                    );
                    None
                }
            },
        };
        let pinned = std::env::var("NEXUS_RESIDENCY_PIN")
            .ok()
            .map(|v| parse_pins(&v))
            .unwrap_or_default();
        Self {
            budget_bytes,
            pinned,
        }
    }

    /// Chooses which loaded models to unload so `incoming_bytes` fits.
    ///
    /// Least recently used idle, unpinned models go first. `incoming` is excluded from the
    /// candidates. Returns the names to unload (possibly empty) or [`NoRoom`] when even
    /// unloading every candidate would not make room.
    pub fn plan_evictions(
        &self,
        residents: &[Resident],
        incoming: &str,
        incoming_bytes: u64,
    ) -> Result<Vec<String>, NoRoom> {
        let Some(budget) = self.budget_bytes else {
            return Ok(Vec::new());
        };
        let others: Vec<&Resident> = residents.iter().filter(|r| r.name != incoming).collect();
        let mut total: u64 = others
            .iter()
            .map(|r| r.bytes)
            .fold(incoming_bytes, u64::saturating_add);
        if total <= budget {
            return Ok(Vec::new());
        }
        let mut candidates: Vec<&&Resident> = others
            .iter()
            .filter(|r| !r.in_use && !self.pinned.contains(&r.name))
            .collect();
        candidates.sort_by_key(|r| (r.last_used, r.name.clone()));
        let mut out = Vec::new();
        for r in candidates {
            if total <= budget {
                break;
            }
            total = total.saturating_sub(r.bytes);
            out.push(r.name.clone());
        }
        if total <= budget {
            Ok(out)
        } else {
            let held = others
                .iter()
                .filter(|r| !out.contains(&r.name))
                .map(|r| r.bytes)
                .fold(0u64, u64::saturating_add);
            Err(NoRoom {
                needed_bytes: incoming_bytes,
                budget_bytes: budget,
                held_bytes: held,
            })
        }
    }
}

/// Per-server residency bookkeeping: policy, last-use ticks and an eviction counter.
#[derive(Debug, Default)]
pub struct ResidencyState {
    policy: std::sync::RwLock<ResidencyPolicy>,
    last_used: std::sync::Mutex<std::collections::HashMap<String, u64>>,
    tick: std::sync::atomic::AtomicU64,
    evictions: std::sync::atomic::AtomicU64,
}

impl ResidencyState {
    /// State with the policy from the environment.
    pub fn from_env() -> Self {
        let s = Self::default();
        s.set_policy(ResidencyPolicy::from_env());
        s
    }

    /// Replaces the policy (tests, future settings UI).
    pub fn set_policy(&self, p: ResidencyPolicy) {
        *self.policy.write().unwrap_or_else(|e| e.into_inner()) = p;
    }

    /// Current policy.
    pub fn policy(&self) -> ResidencyPolicy {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Marks `name` as just used.
    pub fn touch(&self, name: &str) {
        let t = self.tick.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        let mut m = self.last_used.lock().unwrap_or_else(|e| e.into_inner());
        // SECURITY: one entry per loaded model; entries are removed on unload (CWE-400).
        m.insert(name.to_string(), t);
    }

    /// Last-use tick of `name` (0 = never).
    pub fn last_used(&self, name: &str) -> u64 {
        self.last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .copied()
            .unwrap_or(0)
    }

    /// Records that `name` was unloaded by the budget.
    pub fn evicted(&self, name: &str) {
        self.last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
        self.evictions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Models unloaded by the budget since start.
    pub fn evictions(&self) -> u64 {
        self.evictions.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Comma list of model names; invalid names dropped (same allow-list as model names).
fn parse_pins(v: &str) -> BTreeSet<String> {
    v.split(',')
        .map(str::trim)
        .filter(|s| {
            // SECURITY: allow-list [A-Za-z0-9._:-], bounded length (CWE-20).
            !s.is_empty()
                && s.len() <= 128
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
        })
        .take(MAX_PINS)
        .map(String::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(name: &str, mb: u64, last: u64, in_use: bool) -> Resident {
        Resident {
            name: name.into(),
            bytes: mb << 20,
            last_used: last,
            in_use,
        }
    }

    fn policy(mb: u64, pins: &[&str]) -> ResidencyPolicy {
        ResidencyPolicy {
            budget_bytes: Some(mb << 20),
            pinned: pins.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn no_budget_never_evicts() {
        let p = ResidencyPolicy::default();
        assert_eq!(
            p.plan_evictions(&[r("a", 9000, 1, false)], "b", 9000 << 20),
            Ok(vec![])
        );
    }

    #[test]
    fn fits_together_keeps_both() {
        let p = policy(1000, &[]);
        assert_eq!(
            p.plan_evictions(&[r("a", 400, 1, false)], "b", 500 << 20),
            Ok(vec![])
        );
    }

    #[test]
    fn evicts_least_recently_used_idle_first() {
        let p = policy(1000, &[]);
        let res = [
            r("old", 300, 1, false),
            r("mid", 300, 2, false),
            r("new", 300, 3, false),
        ];
        // 900 + 400 = 1300 > 1000: unloading `old` (300) is enough.
        assert_eq!(
            p.plan_evictions(&res, "x", 400 << 20),
            Ok(vec!["old".to_string()])
        );
        // 900 + 650 needs two.
        assert_eq!(
            p.plan_evictions(&res, "x", 650 << 20),
            Ok(vec!["old".to_string(), "mid".to_string()])
        );
    }

    #[test]
    fn in_use_and_pinned_are_kept_or_refused() {
        let p = policy(1000, &["pinned"]);
        let res = [
            r("busy", 500, 1, true),
            r("pinned", 400, 2, false),
            r("idle", 100, 3, false),
        ];
        // Only `idle` may go: 1000 - 100 + 200 = 1100 > 1000 -> refused.
        let e = p.plan_evictions(&res, "x", 200 << 20).unwrap_err();
        assert_eq!(e.held_bytes, 900 << 20);
        assert!(e.to_string().contains("NEXUS_RESIDENCY_BUDGET_MB"));
        // 100 fits after unloading `idle`.
        assert_eq!(
            p.plan_evictions(&res, "x", 100 << 20),
            Ok(vec!["idle".to_string()])
        );
    }

    #[test]
    fn reloading_the_same_name_does_not_count_twice() {
        let p = policy(1000, &[]);
        assert_eq!(
            p.plan_evictions(&[r("a", 800, 1, false)], "a", 800 << 20),
            Ok(vec![])
        );
    }

    #[test]
    fn pins_are_allow_listed_and_bounded() {
        let pins = parse_pins("qwen,../etc,a b, ,ok-1.nexus");
        assert_eq!(
            pins.into_iter().collect::<Vec<_>>(),
            vec!["ok-1.nexus", "qwen"]
        );
        let many: String = (0..200).map(|i| format!("m{i},")).collect();
        assert_eq!(parse_pins(&many).len(), MAX_PINS);
    }
}
