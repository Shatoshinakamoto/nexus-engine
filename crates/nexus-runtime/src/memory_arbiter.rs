//! `UNX-RUN-25`: the memory arbiter - the memory budget across several
//! loaded backends.
//! Security: CWE-400 (bounded reservations, 1..=2^62 byte budgets, named refusals).
//!
//! `UNX-RUN-04`'s capability router plans loads and evictions over its
//! own byte budget (bookkeeping only). This module is the arbiter the
//! router's row points at: it owns the **device budgets** (a ceiling per
//! device - `cpu` and each `gpu:<n>`), takes the **resource estimate per
//! component** (`UNX-DET-13`'s header-derived estimate, always labelled
//! an estimate) as the reservation size, and runs the **pre-load fit
//! check** the row's acceptance needs: a load that would not fit is
//! refused, or evicts by policy - and the answer always carries the
//! numbers, so the desktop is told why.
//!
//! - the **fit check** is a pure dry run (`plan_fit`): fits without
//!   eviction, or names the unpinned victims in policy order, or refuses
//!   with the arithmetic in the reason (reserved, ceiling, requested,
//!   the pinned bytes that block the way). Applying a reservation
//!   (`reserve`) runs the same check and records the winner;
//! - the **eviction rule** honors pins (a pinned reservation is never a
//!   victim) and the policy (`lru` by last-use order, `largest-first` by
//!   size); the policy is the caller's choice per check, defaulting to
//!   `lru` - the same policy names the `UNX-RUN-04` router accepts;
//! - the **why record** is data, not prose in a client: every plan and
//!   every refusal carries `explain` with the device, the ceiling, the
//!   reserved bytes, the request and (for a refusal) the pinned bytes
//!   that could not be evicted;
//! - the arbiter is **process-local bookkeeping**: no weights are
//!   loaded or freed here - the release travels with the supervisor's
//!   process lifecycle (`UNX-RUN-02`) and the real ceiling comes from
//!   the host figures (`UNX-RUN-03`'s health evaluation reads the same
//!   ceiling).
//!
//! Gates (`CWE-400`): bounded reservations, budgets of 1..=2^62 bytes,
//! display-safe ids (the `UNX-RUN-04` charset), every refusal named.

use serde::{Deserialize, Serialize};
use serde_json::json;

/// Most reservations one arbiter holds (`CWE-400`).
pub const MAX_RESERVATIONS: usize = 256;
/// Most devices one arbiter knows (`CWE-400`).
pub const MAX_DEVICES: usize = 16;

/// The eviction policies the fit check accepts (the `UNX-RUN-04` names).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArbiterPolicy {
    Lru,
    LargestFirst,
}

impl ArbiterPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lru => "lru",
            Self::LargestFirst => "largest-first",
        }
    }

    pub fn parse(s: &str) -> std::result::Result<Self, String> {
        match s {
            "lru" => Ok(Self::Lru),
            "largest-first" => Ok(Self::LargestFirst),
            other => Err(format!(
                "unknown eviction policy '{other}' (allowed: lru, largest-first)"
            )),
        }
    }
}

/// Display-safe label check, the `UNX-RUN-04` charset (`CWE-20`/`CWE-117`).
fn valid_label(v: &str, field: &str) -> Result<(), String> {
    if v.is_empty() || v.len() > 128 {
        return Err(format!("{field} is empty or longer than 128 characters"));
    }
    if !v
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-' | ':'))
    {
        return Err(format!(
            "{field} may only contain lowercase letters, digits and '.-_:'"
        ));
    }
    Ok(())
}

/// One reservation: bytes a loaded backend or component holds on one
/// device, recorded from the header-derived estimate (`UNX-DET-13`,
/// labelled an estimate - never presented as a measured figure).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reservation {
    /// Display-safe owner (backend or component id).
    pub owner: String,
    /// The device the bytes sit on (`cpu` or `gpu:<n>`).
    pub device: String,
    /// The estimated bytes.
    pub bytes: u64,
    /// Pinned reservations are never eviction victims.
    #[serde(default)]
    pub pinned: bool,
    /// Last-use order (the LRU rule); bumped by `touch`.
    #[serde(default)]
    pub last_used_seq: u64,
}

/// One device budget.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceBudget {
    /// The device (`cpu` or `gpu:<n>`).
    pub device: String,
    /// The ceiling in bytes (1..=2^62).
    pub ceiling_bytes: u64,
}

/// The fit answer for one pre-load check.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FitPlan {
    /// The device the check ran against.
    pub device: String,
    /// The requested bytes.
    pub requested_bytes: u64,
    /// True when the load fits without evicting anyone.
    pub fits_without_eviction: bool,
    /// The victims in eviction order (empty when it fits directly or is refused).
    pub evict: Vec<String>,
    /// Bytes freed by the planned evictions.
    pub freed_bytes: u64,
    /// True when the load cannot fit even after every eviction.
    pub refused: bool,
    /// The why, with the numbers (the desktop renders this as data).
    pub explain: String,
}

/// The memory arbiter.
#[derive(Debug, Clone, Default)]
pub struct MemoryArbiter {
    budgets: Vec<DeviceBudget>,
    reservations: Vec<Reservation>,
    op_counter: u64,
}

impl MemoryArbiter {
    /// A fresh arbiter: no budgets configured, so every plan and every
    /// reservation is refused until a ceiling is set (fail closed, the
    /// `UNX-RUN-04` rule). The server asks for a reservation only when the
    /// `cpu` ceiling is set (`arbiter_admit`), so models load without one.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets one device's ceiling; the device label is validated.
    pub fn set_budget(&mut self, device: &str, ceiling_bytes: u64) -> Result<(), String> {
        valid_label(device, "device")?;
        if ceiling_bytes == 0 || ceiling_bytes > (1u64 << 62) {
            return Err(format!(
                "budget for '{device}' must be 1..=2^62 bytes, got {ceiling_bytes}"
            ));
        }
        if self.budgets.len() >= MAX_DEVICES && !self.budgets.iter().any(|b| b.device == device) {
            return Err(format!(
                "devices-cap-hit:{}>{}",
                self.budgets.len(),
                MAX_DEVICES
            ));
        }
        if let Some(b) = self.budgets.iter_mut().find(|b| b.device == device) {
            b.ceiling_bytes = ceiling_bytes;
        } else {
            self.budgets.push(DeviceBudget {
                device: device.to_string(),
                ceiling_bytes,
            });
        }
        Ok(())
    }

    /// The configured ceiling for one device, if any.
    pub fn budget_of(&self, device: &str) -> Option<u64> {
        self.budgets
            .iter()
            .find(|b| b.device == device)
            .map(|b| b.ceiling_bytes)
    }

    /// The reservations on one device.
    pub fn reservations_on(&self, device: &str) -> Vec<&Reservation> {
        self.reservations
            .iter()
            .filter(|r| r.device == device)
            .collect()
    }

    /// The reserved bytes on one device.
    pub fn reserved_bytes(&self, device: &str) -> u64 {
        self.reservations_on(device).iter().map(|r| r.bytes).sum()
    }

    fn next_seq(&mut self) -> u64 {
        self.op_counter += 1;
        self.op_counter
    }

    #[allow(clippy::unnecessary_sort_by)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    /// The pure pre-load fit check: does `bytes` fit on `device`, and if
    /// not, which unpinned reservations are the victims in policy order?
    /// The explain always carries the arithmetic.
    pub fn plan_fit(
        &self,
        owner: &str,
        device: &str,
        bytes: u64,
        policy: ArbiterPolicy,
    ) -> Result<FitPlan, String> {
        valid_label(owner, "owner")?;
        valid_label(device, "device")?;
        if bytes == 0 || bytes > (1u64 << 62) {
            return Err(format!(
                "the estimate for '{owner}' must be 1..=2^62 bytes, got {bytes}"
            ));
        }
        let Some(ceiling) = self.budget_of(device) else {
            return Err(format!(
                "no ceiling is configured for device '{device}' (set one via the memory policy route); refusing fail-closed"
            ));
        };
        let reserved = self.reserved_bytes(device);
        let free = ceiling.saturating_sub(reserved);
        // Signed headroom: negative when the ceiling was lowered below what is already reserved, so evicting a
        // victim first pays off that overage before any of it counts toward the new load (UNX-RUN-25 engine
        // wiring; a saturating zero here would let an over-ceiling device admit a load it cannot hold).
        let headroom = i128::from(ceiling) - i128::from(reserved);
        let want = i128::from(bytes);
        let (mut evict, mut freed) = (Vec::new(), 0u64);
        if want > headroom {
            // Victims: same-device, unpinned, in policy order.
            let mut candidates: Vec<&Reservation> = self
                .reservations_on(device)
                .into_iter()
                .filter(|r| !r.pinned)
                .collect();
            match policy {
                ArbiterPolicy::Lru => candidates.sort_by_key(|r| r.last_used_seq),
                ArbiterPolicy::LargestFirst => candidates.sort_by(|a, b| b.bytes.cmp(&a.bytes)),
            }
            for victim in candidates {
                if headroom + i128::from(freed) >= want {
                    break;
                }
                evict.push(victim.owner.clone());
                freed += victim.bytes;
            }
        }
        let fits_without_eviction = want <= headroom;
        let after = headroom + i128::from(freed);
        let total_free = u64::try_from(after.max(0)).unwrap_or(u64::MAX);
        let refused = !fits_without_eviction && after < want;
        let pinned_bytes: u64 = self
            .reservations_on(device)
            .into_iter()
            .filter(|r| r.pinned)
            .map(|r| r.bytes)
            .sum();
        let explain = if refused {
            format!(
                "device '{device}' has {} of {} bytes reserved; a load of {} bytes needs {} free but only {} would remain after evicting every unpinned reservation; {} pinned bytes cannot be evicted",
                reserved,
                ceiling,
                bytes,
                bytes.saturating_sub(free),
                total_free,
                pinned_bytes
            )
        } else if fits_without_eviction {
            format!(
                "device '{device}' has {} free of {} bytes ({} reserved); a load of {} bytes fits without eviction",
                free, ceiling, reserved, bytes
            )
        } else {
            format!(
                "device '{device}' has {} free of {} bytes; a load of {} bytes fits after evicting {} reservation(s) freeing {} bytes",
                free, ceiling, bytes, evict.len(), freed
            )
        };
        Ok(FitPlan {
            device: device.to_string(),
            requested_bytes: bytes,
            fits_without_eviction,
            evict,
            freed_bytes: freed,
            refused,
            explain,
        })
    }

    /// Applies the fit: records the reservation when it fits (evicting
    /// the planned victims first), or refuses with the why. The
    /// reservation is recorded from the estimate and marked as such.
    pub fn reserve(
        &mut self,
        owner: &str,
        device: &str,
        bytes: u64,
        pinned: bool,
        policy: ArbiterPolicy,
    ) -> Result<FitPlan, String> {
        if self.reservations.len() >= MAX_RESERVATIONS
            && !self.reservations.iter().any(|r| r.owner == owner)
        {
            return Err(format!(
                "reservations-cap-hit:{}>{}",
                self.reservations.len(),
                MAX_RESERVATIONS
            ));
        }
        let plan = self.plan_fit(owner, device, bytes, policy)?;
        if plan.refused {
            return Err(format!("fit-refused:{}", plan.explain));
        }
        // Evict the planned victims, then record.
        self.reservations
            .retain(|r| !(r.device == device && plan.evict.iter().any(|v| v == &r.owner)));
        let seq = self.next_seq();
        if let Some(existing) = self.reservations.iter_mut().find(|r| r.owner == owner) {
            existing.device = device.to_string();
            existing.bytes = bytes;
            existing.pinned = pinned;
            existing.last_used_seq = seq;
        } else {
            self.reservations.push(Reservation {
                owner: owner.to_string(),
                device: device.to_string(),
                bytes,
                pinned,
                last_used_seq: seq,
            });
        }
        Ok(plan)
    }

    /// Releases one owner's reservation (the loader's unload path).
    pub fn release(&mut self, owner: &str) -> Result<u64, String> {
        let before = self.reservations.len();
        let bytes = self
            .reservations
            .iter()
            .filter(|r| r.owner == owner)
            .map(|r| r.bytes)
            .sum();
        self.reservations.retain(|r| r.owner != owner);
        if self.reservations.len() == before {
            return Err(format!("reservation-unknown:{owner}"));
        }
        Ok(bytes)
    }

    /// Bumps an owner's last-use order (the LRU rule's input).
    pub fn touch(&mut self, owner: &str) -> Result<(), String> {
        let seq = self.next_seq();
        let Some(r) = self.reservations.iter_mut().find(|r| r.owner == owner) else {
            return Err(format!("reservation-unknown:{owner}"));
        };
        r.last_used_seq = seq;
        Ok(())
    }

    /// Sets (or clears) an owner's pin.
    pub fn set_pin(&mut self, owner: &str, pinned: bool) -> Result<(), String> {
        let Some(r) = self.reservations.iter_mut().find(|r| r.owner == owner) else {
            return Err(format!("reservation-unknown:{owner}"));
        };
        r.pinned = pinned;
        Ok(())
    }

    /// The state summary the desktop renders (every figure is an
    /// estimate, stated).
    pub fn state_json(&self) -> serde_json::Value {
        json!({
            "budgets": self.budgets,
            "reservations": self.reservations,
            "note": "every reservation figure is an estimate derived from the model header, labelled an estimate - never a measured figure; the real ceiling comes from the host figures (the backend health check reads the same one)",
        })
    }
}

/// The contract served on `GET /v1/nexus/memory/state`.
pub fn contract_json() -> serde_json::Value {
    json!({
        "role": "the memory arbiter: the memory budget across several loaded backends",
        "fit_check": "plan_fit is the pure pre-load check; reserve applies it - a load that would not fit is refused or evicts by policy, and the answer carries the numbers (the desktop is told why)",
        "policies": ["lru", "largest-first"],
        "pin_rule": "a pinned reservation is never an eviction victim; the refusal names the pinned bytes",
        "fail_closed": "a plan or a reservation is refused until a ceiling is configured for its device; a model that the server loads itself is held to the cpu ceiling once one is set, and without one it loads with no limit from here",
        "devices": "cpu and gpu:<n> ceilings are configured separately; the host CPU ceiling and the GPU VRAM figures come from the host (the backend health check reads the same ceiling)",
        "estimate_source": "an estimate derived from the model header (labelled an estimate, never presented as measured)",
        "relationship": "the capability router plans routes over its own budget; this arbiter owns the device ceilings and the pre-load fit admission; process lifecycle stays with the supervisor",
        "caps": { "max_reservations": MAX_RESERVATIONS, "max_devices": MAX_DEVICES },
    })
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_closed_until_a_ceiling_is_set() {
        let mut arbiter = MemoryArbiter::new();
        // No ceiling configured: the fit check is refused, never guessed.
        let err = arbiter
            .plan_fit("chat-llm", "cpu", 4_000_000_000, ArbiterPolicy::Lru)
            .unwrap_err();
        assert!(
            err.contains("no ceiling is configured for device 'cpu'"),
            "{err}"
        );
        assert!(err.contains("fail-closed"));
        // A ceiling is set and the same load now fits.
        arbiter.set_budget("cpu", 8_000_000_000).expect("sets");
        let plan = arbiter
            .plan_fit("chat-llm", "cpu", 4_000_000_000, ArbiterPolicy::Lru)
            .expect("plans");
        assert!(plan.fits_without_eviction);
        assert!(plan.evict.is_empty());
        assert!(plan.explain.contains("fits without eviction"));
        // Budget bounds and device labels are validated.
        assert!(arbiter.set_budget("cpu", 0).is_err());
        assert!(arbiter.set_budget("Bad Device", 8).is_err());
    }

    #[test]
    fn a_load_that_would_not_fit_refuses_or_evicts_by_policy() {
        let mut arbiter = MemoryArbiter::new();
        arbiter.set_budget("gpu:0", 10_000_000_000).expect("sets");
        // Two residents: the first touched more recently than the second.
        arbiter
            .reserve("llm-a", "gpu:0", 4_000_000_000, false, ArbiterPolicy::Lru)
            .expect("reserves");
        arbiter
            .reserve("llm-b", "gpu:0", 3_000_000_000, false, ArbiterPolicy::Lru)
            .expect("reserves");
        arbiter.touch("llm-b").expect("touches");
        // A third load of 4 GB needs 2 GB freed: LRU picks llm-a (the
        // older last-use), largest-first picks llm-a too (the bigger).
        let plan = arbiter
            .plan_fit("vision", "gpu:0", 4_000_000_000, ArbiterPolicy::Lru)
            .expect("plans");
        assert!(!plan.fits_without_eviction);
        assert_eq!(plan.evict, vec!["llm-a".to_string()]);
        assert_eq!(plan.freed_bytes, 4_000_000_000);
        assert!(!plan.refused);
        assert!(plan
            .explain
            .contains("after evicting 1 reservation(s) freeing 4000000000 bytes"));
        // Applying the reservation evicts the victim and records the new one.
        let plan = arbiter
            .reserve("vision", "gpu:0", 4_000_000_000, false, ArbiterPolicy::Lru)
            .expect("reserves");
        assert_eq!(plan.evict, vec!["llm-a".to_string()]);
        assert!(arbiter
            .reservations_on("gpu:0")
            .iter()
            .all(|r| r.owner != "llm-a"));
        // largest-first orders by size: with a bigger victim available it
        // is picked first.
        let mut arbiter = MemoryArbiter::new();
        arbiter.set_budget("gpu:1", 10_000_000_000).expect("sets");
        arbiter
            .reserve("small", "gpu:1", 1_000_000_000, false, ArbiterPolicy::Lru)
            .expect("reserves");
        arbiter
            .reserve("big", "gpu:1", 8_000_000_000, false, ArbiterPolicy::Lru)
            .expect("reserves");
        let plan = arbiter
            .plan_fit("next", "gpu:1", 3_000_000_000, ArbiterPolicy::LargestFirst)
            .expect("plans");
        assert_eq!(plan.evict, vec!["big".to_string()]);
    }

    #[test]
    fn pins_block_eviction_and_the_refusal_carries_the_arithmetic() {
        let mut arbiter = MemoryArbiter::new();
        arbiter.set_budget("cpu", 8_000_000_000).expect("sets");
        arbiter
            .reserve("pinned-llm", "cpu", 6_000_000_000, true, ArbiterPolicy::Lru)
            .expect("reserves");
        arbiter
            .reserve("loose", "cpu", 1_000_000_000, false, ArbiterPolicy::Lru)
            .expect("reserves");
        // A 4 GB load: only 1 GB free, the only victim candidate frees
        // 1 GB - not enough, and the 6 pinned GB cannot be evicted.
        let plan = arbiter
            .plan_fit("next", "cpu", 4_000_000_000, ArbiterPolicy::Lru)
            .expect("plans");
        assert!(plan.refused);
        assert!(plan.evict.is_empty() || plan.freed_bytes < 4_000_000_000);
        assert!(
            plan.explain
                .contains("6000000000 pinned bytes cannot be evicted"),
            "{}",
            plan.explain
        );
        // Reserving it refuses with the same why.
        let err = arbiter
            .reserve("next", "cpu", 4_000_000_000, false, ArbiterPolicy::Lru)
            .unwrap_err();
        assert!(err.starts_with("fit-refused:device 'cpu' has"), "{err}");
        // An over-ceiling load is refused outright.
        let plan = arbiter
            .plan_fit("huge", "cpu", 16_000_000_000, ArbiterPolicy::LargestFirst)
            .expect("plans");
        assert!(plan.refused);
        // Pins are set and cleared by name; an unknown owner is named.
        arbiter.set_pin("loose", true).expect("pins");
        let plan = arbiter
            .plan_fit("next2", "cpu", 4_000_000_000, ArbiterPolicy::Lru)
            .expect("plans");
        assert!(plan.refused, "every byte is pinned now");
        assert!(arbiter.set_pin("no-such-owner", true).is_err());
    }

    #[test]
    fn release_and_state_round_trip() {
        let mut arbiter = MemoryArbiter::new();
        arbiter.set_budget("cpu", 16_000_000_000).expect("sets");
        arbiter
            .reserve("llm", "cpu", 4_000_000_000, false, ArbiterPolicy::Lru)
            .expect("reserves");
        assert_eq!(arbiter.reserved_bytes("cpu"), 4_000_000_000);
        let freed = arbiter.release("llm").expect("releases");
        assert_eq!(freed, 4_000_000_000);
        assert_eq!(arbiter.reserved_bytes("cpu"), 0);
        assert!(arbiter
            .release("llm")
            .unwrap_err()
            .starts_with("reservation-unknown:"));
        // The state summary carries the estimate disclaimer.
        arbiter
            .reserve("llm", "cpu", 4_000_000_000, false, ArbiterPolicy::Lru)
            .expect("reserves");
        let state = arbiter.state_json();
        assert!(state["note"]
            .as_str()
            .unwrap()
            .contains("labelled an estimate"));
        assert_eq!(state["budgets"].as_array().unwrap().len(), 1);
        assert_eq!(state["reservations"].as_array().unwrap().len(), 1);
        // The contract names the role and the acceptance.
        let contract = contract_json();
        assert!(contract["fit_check"]
            .as_str()
            .unwrap()
            .contains("the desktop is told why"));
        assert!(contract["fail_closed"]
            .as_str()
            .unwrap()
            .contains("without one it loads with no limit"));
        assert!(contract["relationship"]
            .as_str()
            .unwrap()
            .contains("capability router"));
    }

    #[test]
    fn qa06_switching_component_kinds_under_pressure_never_fails() {
        // `UNX-QA-06`: the engine's component kinds (the page-03
        // taxonomy) switch on the same devices while the memory is under
        // pressure. The arbiter is kind-agnostic - a kind is an owner
        // label and its `UNX-DET-13` estimate - so the storm reserves,
        // touches, pins, releases and re-reserves five kinds over two
        // devices with both policies and asserts, after every single
        // operation, that the state stays consistent and every refusal
        // is named. A panic is the only way this test can fail.
        let _kinds: [(&str, u64); 5] = [
            ("transformer:q4k:qa06", 4_000_000_000),
            ("embedding:bge:qa06", 500_000_000),
            ("audio-encoder:whisper:qa06", 1_000_000_000),
            ("image-diffusion:sd:qa06", 2_000_000_000),
            ("mmproj:projector:qa06", 600_000_000),
        ];
        let known_prefix = [
            "fit-refused:",
            "reservations-cap-hit:",
            "devices-cap-hit:",
            "no ceiling",
            "the estimate",
        ];
        for policy in [ArbiterPolicy::Lru, ArbiterPolicy::LargestFirst] {
            let mut arb = MemoryArbiter::new();
            arb.set_budget("cpu", 5_000_000_000).unwrap();
            arb.set_budget("gpu:0", 3_000_000_000).unwrap();
            let mut oks = 0usize;
            let mut refusals = 0usize;
            let assert_state = |arb: &MemoryArbiter| {
                for device in ["cpu", "gpu:0"] {
                    let ceiling = arb.budget_of(device).unwrap();
                    assert!(
                        arb.reserved_bytes(device) <= ceiling,
                        "{device} over its ceiling under pressure"
                    );
                    for r in arb.reservations_on(device) {
                        assert!(r.bytes >= 1, "reservation with no bytes");
                    }
                }
            };
            // The chat transformer loads and pins on cpu.
            match arb.reserve("transformer:q4k:qa06", "cpu", 4_000_000_000, true, policy) {
                Ok(_) => oks += 1,
                Err(reason) => panic!("the pinned transformer must fit: {reason}"),
            }
            assert_state(&arb);
            // The embedder joins it.
            match arb.reserve("embedding:bge:qa06", "cpu", 500_000_000, false, policy) {
                Ok(_) => oks += 1,
                Err(reason) => panic!("the embedder must fit next to the pin: {reason}"),
            }
            assert_state(&arb);
            // The audio encoder switches in: the unpinned embedder is the
            // only victim, the pin survives, whatever the policy.
            let plan = arb
                .reserve(
                    "audio-encoder:whisper:qa06",
                    "cpu",
                    1_000_000_000,
                    false,
                    policy,
                )
                .expect("the audio encoder fits after evicting the embedder");
            oks += 1;
            assert_eq!(plan.evict, vec!["embedding:bge:qa06".to_string()]);
            assert_state(&arb);
            assert!(arb.reservations_on("cpu").iter().any(|r| r.pinned));
            // The image model switches onto gpu:0, then the projector.
            arb.reserve(
                "image-diffusion:sd:qa06",
                "gpu:0",
                2_000_000_000,
                false,
                policy,
            )
            .expect("the image model fits on gpu:0");
            oks += 1;
            arb.reserve("mmproj:projector:qa06", "gpu:0", 600_000_000, false, policy)
                .expect("the projector fits on gpu:0");
            oks += 1;
            assert_state(&arb);
            // Switching the transformer to gpu:0 cannot fit even after
            // every eviction: refused with the arithmetic, state intact.
            match arb.reserve(
                "transformer:q4k:qa06",
                "gpu:0",
                4_000_000_000,
                false,
                policy,
            ) {
                Ok(_) => panic!("a 4GB transformer must not fit a 3GB gpu under load"),
                Err(reason) => {
                    refusals += 1;
                    assert!(
                        known_prefix.iter().any(|p| reason.starts_with(p)),
                        "{reason}"
                    );
                }
            }
            assert_state(&arb);
            // Switch back: release the audio encoder, the embedder
            // returns, the pin still holds.
            let freed = arb.release("audio-encoder:whisper:qa06").unwrap();
            oks += 1;
            assert_eq!(freed, 1_000_000_000);
            arb.reserve("embedding:bge:qa06", "cpu", 500_000_000, false, policy)
                .expect("the embedder returns after the audio encoder left");
            oks += 1;
            assert_state(&arb);
            // The unknown owner releases to a named error, not a panic.
            match arb.release("audio-encoder:whisper:qa06") {
                Ok(_) => panic!("a double release must be refused"),
                Err(reason) => {
                    refusals += 1;
                    assert!(!reason.is_empty());
                }
            }
            // The storm ran real work under both policies: no failure.
            assert!(oks >= 7, "the storm performed its reservations");
            assert_eq!(oks + refusals, 9, "every operation answered definitely");
            assert_eq!(arb.reserved_bytes("cpu"), 4_500_000_000);
            assert_eq!(arb.reserved_bytes("gpu:0"), 2_600_000_000);
        }
    }
}
