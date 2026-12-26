// =============================================================================
// File: crates/nexus-runtime/src/capability_router.rs
// Purpose: Capability router and load policy across component kinds
//          (`UNX-RUN-04`): route a request (a task plus its media kinds) to
//          the component that serves it, and plan loads/evictions under a
//          configured policy so requests reach the right component and
//          eviction follows the policy. This module is the routing brain:
//          it keeps descriptors and load *bookkeeping* only - no weights are
//          loaded here. Actual admission against the memory ceiling stays
//          with the memory arbiter (`UNX-RUN-03`), process lifecycle with
//          the supervisor (`UNX-RUN-02`), and real loads with the engine.
// Security controls:
//   - `CWE-20`: ids and task labels are validated against a strict charset
//     and length bound before they are stored; media kinds come from a fixed
//     set. Every refusal names the offending value - which is therefore
//     display-safe by construction.
//   - `CWE-400`/`CWE-789`: the registry is bounded (component count, budget,
//     `max_loaded`), memory estimates are bounded, and the planner is
//     deterministic (BTreeMap ordering + an internal operation counter
//     instead of wall-clock time).
//   - Fail closed: with no configured budget no load is ever planned, and a
//     plan that cannot fit is refused with the policy named - never clamped.
// Dependencies: `serde`, `serde_json`, std collections only.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The media kinds a request or a component may name (`UNX-RUN-04`).
pub const MEDIA_KINDS: &[&str] = &["text", "image", "audio", "video"];

/// Registry bound (`CWE-400`): at most this many components.
pub const ROUTER_MAX_COMPONENTS: usize = 64;

/// Eviction policy (`UNX-RUN-04`): which loaded component gives way when a
/// load does not fit. `lru` evicts the least recently used, `largest-first`
/// evicts the largest estimate first (frees the most per eviction),
/// `priority-then-lru` evicts the lowest priority first and the least
/// recently used within equal priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvictionPolicy {
    #[serde(rename = "lru")]
    Lru,
    #[serde(rename = "largest-first")]
    LargestFirst,
    #[serde(rename = "priority-then-lru")]
    PriorityThenLru,
}

impl EvictionPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            EvictionPolicy::Lru => "lru",
            EvictionPolicy::LargestFirst => "largest-first",
            EvictionPolicy::PriorityThenLru => "priority-then-lru",
        }
    }

    pub fn parse(s: &str) -> std::result::Result<Self, String> {
        match s {
            "lru" => Ok(EvictionPolicy::Lru),
            "largest-first" => Ok(EvictionPolicy::LargestFirst),
            "priority-then-lru" => Ok(EvictionPolicy::PriorityThenLru),
            other => Err(format!(
                "unknown eviction policy '{other}' (allowed: lru, largest-first, priority-then-lru)"
            )),
        }
    }
}

/// A routable component descriptor (`UNX-RUN-04`): what task it serves, which
/// media kinds it takes, what it costs and how it ranks against peers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComponentDescriptor {
    /// Display-safe identifier (charset `[a-z0-9._:-]`, 1..=128 chars).
    pub id: String,
    /// Task label the component serves (same charset rules).
    pub task: String,
    /// Media kinds the component takes; a subset of [`MEDIA_KINDS`].
    pub media_takes: Vec<String>,
    /// Memory estimate in bytes (1..=2^62); the budget math uses this.
    pub memory_estimate_bytes: u64,
    /// Higher wins when several components serve the same task.
    pub priority: i32,
    /// Pinned components are never evicted and always routable.
    #[serde(default)]
    pub pinned: bool,
}

impl ComponentDescriptor {
    /// Validates the descriptor (`CWE-20`, `CWE-400`); refusals name the field.
    pub fn validate(&self) -> std::result::Result<(), String> {
        valid_label(&self.id, "component id")?;
        valid_label(&self.task, "task")?;
        if self.media_takes.is_empty() {
            return Err(format!("component '{}' takes no media kinds", self.id));
        }
        for m in &self.media_takes {
            if !MEDIA_KINDS.contains(&m.as_str()) {
                return Err(format!(
                    "component '{}' names unknown media kind '{m}' (allowed: {})",
                    self.id,
                    MEDIA_KINDS.join(", ")
                ));
            }
        }
        if self.memory_estimate_bytes == 0 || self.memory_estimate_bytes > (1u64 << 62) {
            return Err(format!(
                "component '{}' has a memory estimate of {} bytes; expected 1..=2^62",
                self.id, self.memory_estimate_bytes
            ));
        }
        Ok(())
    }
}

/// Display-safe label check (`CWE-20`/`CWE-117`): a bounded charset so a
/// stored value can always be echoed back in a refusal or a state dump.
fn valid_label(v: &str, field: &str) -> std::result::Result<(), String> {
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

/// One registry entry: the descriptor plus load bookkeeping.
#[derive(Debug, Clone)]
pub struct RouterEntry {
    pub descriptor: ComponentDescriptor,
    /// The component is recorded as loaded (bookkeeping only).
    pub loaded: bool,
    /// Operation stamp of the last route that used it (LRU ordering).
    pub last_used_op: u64,
    /// Operation stamp of the load that brought it in.
    pub load_op: u64,
}

/// The plan the router produces for one request (`UNX-RUN-04`): which
/// component serves it, what to load and what to evict. Applying a plan
/// records bookkeeping only - no weights are loaded by this module.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadPlan {
    /// The component to load (empty when it is already loaded).
    pub to_load: String,
    /// Ordered eviction list per the configured policy.
    pub to_evict: Vec<String>,
    /// Bytes freed by the evictions.
    pub evicted_bytes: u64,
}

/// The routing outcome (`UNX-RUN-04`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteDecision {
    /// `routed` | `no-route`.
    pub outcome: String,
    /// The serving component (empty for `no-route`).
    pub component_id: String,
    /// Whether the component was already loaded.
    pub already_loaded: bool,
    /// The load plan for the request (`None` for `no-route`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_plan: Option<LoadPlan>,
    /// Fixed reason; names the offending value (display-safe by validation).
    pub reason: String,
}

/// The composition note a router over separate models carries (page 03
/// §9, `UNX-CMP-09`): the surface names the individual capabilities and
/// is marked `orchestrated`, never the Hub id `any-to-any`.
pub const ORCHESTRATED: &str = "orchestrated";

#[allow(clippy::doc_lazy_continuation)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// The capability surface under the strict any-to-any rule
/// (`UNX-CMP-09`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CompositionSurface {
    /// The individual capability ids, sorted and deduplicated. The Hub id
    /// `any-to-any` appears here **only** when the surface is one single
    /// component whose own task is `any-to-any` (a jointly trained model
    /// - declared or derived - with its encoders and decoders bound; the
    /// binding half stays with the composite tables, `UNX-CMP-03`).
    pub capabilities: Vec<String>,
    /// `orchestrated` when the surface comes from a router over separate
    /// models (a cascade), empty for a single component.
    pub composition: String,
    /// One-line why, with the rule spelled out.
    pub explain: String,
}

/// Computes the strict capability surface of a routed set (`UNX-CMP-09`):
///
/// - one component: its own task - `any-to-any` included when the
///   component itself declares it (the jointly trained case);
/// - several components (a router over separate models): the individual
///   tasks plus the composition note `orchestrated`; the Hub id
///   `any-to-any` is **stripped** so nobody mistakes the cascade for a
///   jointly trained model.
///
/// Empty input is refused; unknown ids are refused with the id named.
pub fn strict_capability_surface(
    components: &[&ComponentDescriptor],
) -> std::result::Result<CompositionSurface, String> {
    if components.is_empty() {
        return Err("a capability surface needs at least one component".to_string());
    }
    let mut capabilities: Vec<String> = Vec::new();
    let (composition, explain) = if components.len() == 1 {
        // The capability taxonomy (page 03 section 9): one jointly trained component keeps its own task.
        let only = components[0];
        capabilities.push(only.task.clone());
        (
            String::new(),
            format!(
                "single component '{}' with its own task '{}': the surface is the component's own capability, `any-to-any` included when the component itself declares it",
                only.id, only.task
            ),
        )
    } else {
        for c in components {
            // The strict rule: a cascade never carries the Hub id.
            if c.task == "any-to-any" {
                continue;
            }
            capabilities.push(c.task.clone());
        }
        capabilities.sort();
        capabilities.dedup();
        (
            ORCHESTRATED.to_string(),
            format!(
                "a router over {} separate models yields the individual capabilities plus the composition note 'orchestrated' - never the Hub id 'any-to-any', so nobody mistakes the cascade for a jointly trained model",
                components.len()
            ),
        )
    };
    Ok(CompositionSurface {
        capabilities,
        composition,
        explain,
    })
}

/// The capability router (`UNX-RUN-04`): a bounded registry of component
/// descriptors, the configured load policy, and the load bookkeeping.
#[derive(Debug)]
pub struct CapabilityRouter {
    components: BTreeMap<String, RouterEntry>,
    pub policy: EvictionPolicy,
    /// Load budget in bytes; `0` is "not configured" and refuses every load.
    pub budget_bytes: u64,
    /// How many components may be loaded at once (1..=`ROUTER_MAX_COMPONENTS`).
    pub max_loaded: usize,
    /// Internal monotonic operation counter (deterministic LRU ordering).
    op: u64,
}

impl Default for CapabilityRouter {
    fn default() -> Self {
        Self {
            components: BTreeMap::new(),
            policy: EvictionPolicy::Lru,
            budget_bytes: 0,
            max_loaded: 4,
            op: 0,
        }
    }
}

impl CapabilityRouter {
    /// Configures the load policy; refusals name the offending value.
    pub fn set_policy(
        &mut self,
        policy: EvictionPolicy,
        budget_bytes: u64,
        max_loaded: usize,
    ) -> std::result::Result<(), String> {
        if max_loaded == 0 || max_loaded > ROUTER_MAX_COMPONENTS {
            return Err(format!(
                "max_loaded must be 1..={ROUTER_MAX_COMPONENTS}, got {max_loaded}"
            ));
        }
        self.policy = policy;
        self.budget_bytes = budget_bytes;
        self.max_loaded = max_loaded;
        Ok(())
    }

    /// Registers (or replaces) a component descriptor. Replacing resets the
    /// load bookkeeping for that id - a changed descriptor is a different
    /// component as far as the loaded set is concerned.
    pub fn register(&mut self, desc: ComponentDescriptor) -> std::result::Result<(), String> {
        desc.validate()?;
        if !self.components.contains_key(&desc.id) && self.components.len() >= ROUTER_MAX_COMPONENTS
        {
            return Err(format!(
                "the router registry is full at {ROUTER_MAX_COMPONENTS} components"
            ));
        }
        self.components.insert(
            desc.id.clone(),
            RouterEntry {
                descriptor: desc,
                loaded: false,
                last_used_op: 0,
                load_op: 0,
            },
        );
        Ok(())
    }

    /// Removes a component; the id must exist.
    /// Whether an exact component id is registered (`UNX-RUN-18`'s graph
    /// executor resolves `component` nodes through this exact-id check).
    pub fn has_component(&self, id: &str) -> bool {
        self.components.contains_key(id)
    }

    pub fn remove(&mut self, id: &str) -> std::result::Result<(), String> {
        if self.components.remove(id).is_none() {
            return Err(format!("unknown component '{id}'"));
        }
        Ok(())
    }

    /// Pins or unpins a component (`UNX-RUN-04`): pinned components are never
    /// evicted.
    pub fn pin(&mut self, id: &str, pinned: bool) -> std::result::Result<(), String> {
        let Some(entry) = self.components.get_mut(id) else {
            return Err(format!("unknown component '{id}'"));
        };
        entry.descriptor.pinned = pinned;
        Ok(())
    }

    fn entry(&self, id: &str) -> std::result::Result<&RouterEntry, String> {
        self.components
            .get(id)
            .ok_or_else(|| format!("unknown component '{id}'"))
    }

    /// Whether the request's media kinds are all taken by the descriptor.
    fn takes_all_media(desc: &ComponentDescriptor, media: &[String]) -> bool {
        media
            .iter()
            .all(|m| desc.media_takes.iter().any(|t| t == m))
    }

    /// Routes a request (`UNX-RUN-04`): candidates are components whose task
    /// matches and which take every requested media kind; among them the
    /// router prefers a loaded component, then the higher priority, then the
    /// lower id - fully deterministic. If the winner is not loaded, a load
    /// plan is computed under the configured policy. The chosen component's
    /// use stamp is refreshed; nothing else changes unless `apply` is set.
    /// The strict capability surface over registered component ids
    /// (`UNX-CMP-09`): the ids must exist in the registry; the rule is
    /// [`strict_capability_surface`].
    pub fn capability_surface_of(
        &self,
        ids: &[&str],
    ) -> std::result::Result<CompositionSurface, String> {
        if ids.is_empty() {
            return Err("a capability surface needs at least one component id".to_string());
        }
        if ids.len() > 64 {
            return Err(format!(
                "a capability surface covers at most 64 components, got {}",
                ids.len()
            ));
        }
        let mut refs = Vec::with_capacity(ids.len());
        for id in ids {
            let entry = self.components.get(*id).ok_or_else(|| {
                format!("component-unknown:{id} is not registered with the router")
            })?;
            refs.push(&entry.descriptor);
        }
        strict_capability_surface(&refs)
    }

    pub fn route(
        &mut self,
        task: &str,
        media: &[String],
        apply: bool,
    ) -> std::result::Result<RouteDecision, String> {
        valid_label(task, "task")?;
        for m in media {
            if !MEDIA_KINDS.contains(&m.as_str()) {
                return Err(format!(
                    "unknown media kind '{m}' (allowed: {})",
                    MEDIA_KINDS.join(", ")
                ));
            }
        }
        // Candidates in deterministic order: task match, media match.
        let mut candidates: Vec<&RouterEntry> = self
            .components
            .values()
            .filter(|e| e.descriptor.task == task && Self::takes_all_media(&e.descriptor, media))
            .collect();
        candidates.sort_by(|a, b| {
            b.descriptor
                .priority
                .cmp(&a.descriptor.priority)
                .then_with(|| a.descriptor.id.cmp(&b.descriptor.id))
        });
        if candidates.is_empty() {
            let any_task = self.components.values().any(|e| e.descriptor.task == task);
            let reason = if any_task {
                format!(
                    "no component serving task '{task}' takes the requested media kinds ({})",
                    media.join(", ")
                )
            } else {
                format!("no component declares task '{task}'")
            };
            return Ok(RouteDecision {
                outcome: "no-route".to_string(),
                component_id: String::new(),
                already_loaded: false,
                load_plan: None,
                reason,
            });
        }
        // Loaded first, then the priority order above.
        let chosen = candidates
            .iter()
            .position(|e| e.loaded)
            .map(|pos| candidates[pos].descriptor.id.clone())
            .unwrap_or_else(|| candidates[0].descriptor.id.clone());
        let already_loaded = self.entry(&chosen)?.loaded;
        self.op += 1;
        let op = self.op;
        let entry = self.components.get_mut(&chosen).expect("checked above");
        entry.last_used_op = op;
        let load_plan = if already_loaded {
            None
        } else {
            Some(self.plan_load(&chosen)?)
        };
        if apply {
            if let Some(plan) = &load_plan {
                self.apply_plan(plan)?;
            }
        }
        Ok(RouteDecision {
            outcome: "routed".to_string(),
            component_id: chosen,
            already_loaded,
            load_plan,
            reason: if already_loaded {
                "the component is loaded".to_string()
            } else {
                "the component is planned for load under the configured policy".to_string()
            },
        })
    }

    /// Plans the load of one component (`UNX-RUN-04`): evict per policy until
    /// the budget fits and the `max_loaded` cap holds. Refusals (no configured
    /// budget, a component over budget, no evictable victim) are `Err` with
    /// the reason named; pinned components are never victims.
    fn plan_load(&mut self, id: &str) -> std::result::Result<LoadPlan, String> {
        let desc = self.entry(id)?.descriptor.clone();
        if self.budget_bytes == 0 {
            return Err("the router budget is not configured; set a policy first".to_string());
        }
        if desc.memory_estimate_bytes > self.budget_bytes {
            return Err(format!(
                "component '{id}' needs {} bytes and exceeds the configured budget of {} bytes",
                desc.memory_estimate_bytes, self.budget_bytes
            ));
        }
        let mut to_evict: Vec<String> = Vec::new();
        let mut evicted_bytes = 0u64;
        loop {
            let used: u64 = self
                .components
                .values()
                .filter(|e| e.loaded && !to_evict.contains(&e.descriptor.id))
                .map(|e| e.descriptor.memory_estimate_bytes)
                .sum();
            let loaded_count = self
                .components
                .values()
                .filter(|e| e.loaded && !to_evict.contains(&e.descriptor.id))
                .count();
            let fits_bytes = used + desc.memory_estimate_bytes <= self.budget_bytes;
            let fits_count = if self.components.get(id).map(|e| e.loaded).unwrap_or(false) {
                true
            } else {
                loaded_count < self.max_loaded
            };
            if fits_bytes && fits_count {
                break;
            }
            // Pick the next victim per the configured policy among loaded,
            // unpinned components other than the candidate.
            let victim = self
                .components
                .values()
                .filter(|e| {
                    e.loaded
                        && !e.descriptor.pinned
                        && e.descriptor.id != id
                        && !to_evict.contains(&e.descriptor.id)
                })
                .min_by(|a, b| match self.policy {
                    EvictionPolicy::Lru => a.last_used_op.cmp(&b.last_used_op),
                    EvictionPolicy::LargestFirst => b
                        .descriptor
                        .memory_estimate_bytes
                        .cmp(&a.descriptor.memory_estimate_bytes)
                        .then_with(|| a.last_used_op.cmp(&b.last_used_op)),
                    EvictionPolicy::PriorityThenLru => a
                        .descriptor
                        .priority
                        .cmp(&b.descriptor.priority)
                        .then_with(|| a.last_used_op.cmp(&b.last_used_op)),
                })
                .map(|e| e.descriptor.id.clone());
            let Some(victim_id) = victim else {
                return Err(format!(
                    "no evictable victim under the '{}' policy frees room for component '{id}' (loaded components are pinned, active or the candidate itself)",
                    self.policy.as_str()
                ));
            };
            evicted_bytes += self.entry(&victim_id)?.descriptor.memory_estimate_bytes;
            to_evict.push(victim_id);
        }
        Ok(LoadPlan {
            to_load: id.to_string(),
            to_evict,
            evicted_bytes,
        })
    }

    /// Applies a plan: records the load and the evictions in the bookkeeping
    /// (`UNX-RUN-04`). No weights are loaded or freed here - this is the
    /// router's view of the topology, not the engine's.
    pub fn apply_plan(&mut self, plan: &LoadPlan) -> std::result::Result<(), String> {
        self.op += 1;
        let op = self.op;
        for victim in &plan.to_evict {
            let entry = self
                .components
                .get_mut(victim)
                .ok_or_else(|| format!("unknown component '{victim}' in the plan"))?;
            entry.loaded = false;
        }
        let entry = self
            .components
            .get_mut(&plan.to_load)
            .ok_or_else(|| format!("unknown component '{}' in the plan", plan.to_load))?;
        entry.loaded = true;
        entry.load_op = op;
        entry.last_used_op = op;
        Ok(())
    }

    /// Display-safe summary of the registry (`UNX-RUN-04`): ids, tasks,
    /// media kinds, sizes, pins and load stamps - all validated at
    /// registration, so every field is safe to render.
    pub fn state_summary(&self) -> serde_json::Value {
        serde_json::json!({
            "policy": self.policy.as_str(),
            "budget_bytes": self.budget_bytes,
            "max_loaded": self.max_loaded,
            "loaded_count": self.components.values().filter(|e| e.loaded).count(),
            "components": self.components.values().map(|e| serde_json::json!({
                "id": e.descriptor.id,
                "task": e.descriptor.task,
                "media_takes": e.descriptor.media_takes,
                "memory_estimate_bytes": e.descriptor.memory_estimate_bytes,
                "priority": e.descriptor.priority,
                "pinned": e.descriptor.pinned,
                "loaded": e.loaded,
                "last_used_op": e.last_used_op,
                "load_op": e.load_op,
            })).collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desc(
        id: &str,
        task: &str,
        media: &[&str],
        bytes: u64,
        priority: i32,
    ) -> ComponentDescriptor {
        ComponentDescriptor {
            id: id.to_string(),
            task: task.to_string(),
            media_takes: media.iter().map(|s| s.to_string()).collect(),
            memory_estimate_bytes: bytes,
            priority,
            pinned: false,
        }
    }

    fn seeded() -> CapabilityRouter {
        let mut r = CapabilityRouter::default();
        r.set_policy(EvictionPolicy::Lru, 1_000, 4).unwrap();
        r.register(desc("embed-a", "embedding", &["text"], 200, 5))
            .unwrap();
        r.register(desc("embed-b", "embedding", &["text"], 300, 10))
            .unwrap();
        r.register(desc("llm-text", "text-generation", &["text"], 500, 1))
            .unwrap();
        r.register(desc("vision-enc", "image-encoding", &["image"], 400, 3))
            .unwrap();
        r
    }

    #[test]
    fn route_reaches_the_right_component_and_prefers_loaded() {
        let mut r = seeded();
        // The highest-priority embedder wins the first route.
        let d1 = r.route("embedding", &["text".to_string()], false).unwrap();
        assert_eq!(d1.outcome, "routed");
        assert_eq!(d1.component_id, "embed-b");
        assert!(!d1.already_loaded);
        // Applying the plan makes it loaded; the next route keeps it despite
        // the lower-priority alternative.
        r.apply_plan(d1.load_plan.as_ref().unwrap()).unwrap();
        let d2 = r.route("embedding", &["text".to_string()], false).unwrap();
        assert_eq!(d2.component_id, "embed-b");
        assert!(d2.already_loaded);
        assert!(d2.load_plan.is_none());
        // Determinism: an equal-priority pair resolves by the lower id.
        let mut r2 = CapabilityRouter::default();
        r2.set_policy(EvictionPolicy::Lru, 2_000, 4).unwrap();
        r2.register(desc("zeta", "rerank", &["text"], 100, 7))
            .unwrap();
        r2.register(desc("alpha", "rerank", &["text"], 100, 7))
            .unwrap();
        assert_eq!(
            r2.route("rerank", &["text".to_string()], false)
                .unwrap()
                .component_id,
            "alpha"
        );
    }

    #[test]
    fn unknown_tasks_and_media_mismatches_are_named_refusals() {
        let mut r = seeded();
        let d = r.route("ocr", &["text".to_string()], false).unwrap();
        assert_eq!(d.outcome, "no-route");
        assert!(
            d.reason.contains("no component declares task 'ocr'"),
            "{}",
            d.reason
        );
        // A task that exists but does not take the requested media.
        let d = r.route("embedding", &["image".to_string()], false).unwrap();
        assert_eq!(d.outcome, "no-route");
        assert!(
            d.reason.contains("takes the requested media kinds"),
            "{}",
            d.reason
        );
        // Invalid media kind and an invalid task label are refused outright.
        assert!(r
            .route("embedding", &["hologram".to_string()], false)
            .is_err());
        assert!(r.route("BAD TASK", &["text".to_string()], false).is_err());
    }

    #[test]
    fn eviction_follows_each_policy_and_never_evicts_pinned() {
        // Three residents with distinct stamps, sizes and priorities:
        // audio-enc (op 1, bytes 500, priority 4), vision-enc (op 2, 600, 3),
        // llm-text (op 3, 400, 2). Budget 1500 = exactly their sum; every
        // single eviction frees room for embed-b (300).
        let mut r = CapabilityRouter::default();
        r.set_policy(EvictionPolicy::Lru, 1500, 4).unwrap();
        r.register(desc("embed-a", "embedding", &["text"], 200, 5))
            .unwrap();
        r.register(desc("embed-b", "embedding", &["text"], 300, 10))
            .unwrap();
        r.register(desc("llm-text", "text-generation", &["text"], 400, 2))
            .unwrap();
        r.register(desc("vision-enc", "image-encoding", &["image"], 600, 3))
            .unwrap();
        r.register(desc("audio-enc", "audio-encoding", &["audio"], 500, 4))
            .unwrap();
        r.route("audio-encoding", &["audio".to_string()], true)
            .unwrap();
        r.route("image-encoding", &["image".to_string()], true)
            .unwrap();
        r.route("text-generation", &["text".to_string()], true)
            .unwrap();
        // LRU: the oldest stamp goes first.
        let plan = r
            .route("embedding", &["text".to_string()], false)
            .unwrap()
            .load_plan
            .unwrap();
        assert_eq!(plan.to_evict, vec!["audio-enc".to_string()]);
        assert_eq!(plan.evicted_bytes, 500);
        // Largest-first: the largest resident goes first.
        let mut r = seeded_three();
        r.set_policy(EvictionPolicy::LargestFirst, 1500, 4).unwrap();
        let plan = r
            .route("embedding", &["text".to_string()], false)
            .unwrap()
            .load_plan
            .unwrap();
        assert_eq!(plan.to_evict, vec!["vision-enc".to_string()]);
        assert_eq!(plan.evicted_bytes, 600);
        // Priority-then-lru: the lowest priority goes first.
        let mut r = seeded_three();
        r.set_policy(EvictionPolicy::PriorityThenLru, 1500, 4)
            .unwrap();
        let plan = r
            .route("embedding", &["text".to_string()], false)
            .unwrap()
            .load_plan
            .unwrap();
        assert_eq!(plan.to_evict, vec!["llm-text".to_string()]);
        assert_eq!(plan.evicted_bytes, 400);
        // Pinned residents are never victims, whatever the policy prefers.
        let mut r = seeded_three();
        r.set_policy(EvictionPolicy::Lru, 1500, 4).unwrap();
        r.pin("audio-enc", true).unwrap();
        let plan = r
            .route("embedding", &["text".to_string()], false)
            .unwrap()
            .load_plan
            .unwrap();
        assert_eq!(
            plan.to_evict,
            vec!["vision-enc".to_string()],
            "next oldest when the LRU victim is pinned"
        );
        let mut r = seeded_three();
        r.set_policy(EvictionPolicy::PriorityThenLru, 1500, 4)
            .unwrap();
        r.pin("llm-text", true).unwrap();
        let plan = r
            .route("embedding", &["text".to_string()], false)
            .unwrap()
            .load_plan
            .unwrap();
        assert_eq!(
            plan.to_evict,
            vec!["vision-enc".to_string()],
            "next lowest priority when it is pinned"
        );
    }

    /// The three-resident fixture: audio-enc loaded first, then vision-enc,
    /// then llm-text; the budget is exactly the sum of the three estimates.
    fn seeded_three() -> CapabilityRouter {
        let mut r = CapabilityRouter::default();
        r.set_policy(EvictionPolicy::Lru, 1500, 4).unwrap();
        r.register(desc("embed-a", "embedding", &["text"], 200, 5))
            .unwrap();
        r.register(desc("embed-b", "embedding", &["text"], 300, 10))
            .unwrap();
        r.register(desc("llm-text", "text-generation", &["text"], 400, 2))
            .unwrap();
        r.register(desc("vision-enc", "image-encoding", &["image"], 600, 3))
            .unwrap();
        r.register(desc("audio-enc", "audio-encoding", &["audio"], 500, 4))
            .unwrap();
        r.route("audio-encoding", &["audio".to_string()], true)
            .unwrap();
        r.route("image-encoding", &["image".to_string()], true)
            .unwrap();
        r.route("text-generation", &["text".to_string()], true)
            .unwrap();
        r
    }

    #[test]
    fn fit_refusals_name_the_reason_and_the_cap_holds() {
        let mut r = seeded();
        // Without a configured budget nothing is planned.
        r.set_policy(EvictionPolicy::Lru, 0, 4).unwrap();
        assert!(r
            .route("embedding", &["text".to_string()], false)
            .unwrap_err()
            .contains("budget is not configured"));
        // A component bigger than the whole budget is refused by name.
        r.set_policy(EvictionPolicy::Lru, 100, 4).unwrap();
        r.register(desc("huge", "embedding", &["text"], 150, 20))
            .unwrap();
        let err = r
            .route("embedding", &["text".to_string()], false)
            .unwrap_err();
        assert!(err.contains("exceeds the configured budget"), "{err}");
        assert!(err.contains("huge"), "{err}");
        // max_loaded is respected: loading a third needs a victim.
        let mut r = seeded();
        r.set_policy(EvictionPolicy::Lru, 5_000, 2).unwrap();
        r.route("text-generation", &["text".to_string()], true)
            .unwrap();
        r.route("image-encoding", &["image".to_string()], true)
            .unwrap();
        let plan = r
            .route("embedding", &["text".to_string()], false)
            .unwrap()
            .load_plan
            .unwrap();
        assert_eq!(
            plan.to_evict,
            vec!["llm-text".to_string()],
            "the cap forces one eviction, LRU victim"
        );
        r.apply_plan(&plan).unwrap();
        let loaded = r.components.values().filter(|e| e.loaded).count();
        assert_eq!(loaded, 2, "max_loaded holds after apply");
    }

    #[test]
    fn registry_validation_bounds_every_field() {
        let mut r = CapabilityRouter::default();
        // Bad ids and tasks.
        assert!(r.register(desc("Bad Id", "t", &["text"], 1, 0)).is_err());
        assert!(r.register(desc("ok-id", "", &["text"], 1, 0)).is_err());
        assert!(r.register(desc("ok-id", "t", &[], 1, 0)).is_err());
        assert!(r.register(desc("ok-id", "t", &["hologram"], 1, 0)).is_err());
        assert!(r.register(desc("ok-id", "t", &["text"], 0, 0)).is_err());
        // Unknown component for pin/remove.
        assert!(r.pin("ghost", true).is_err());
        assert!(r.remove("ghost").is_err());
        // The registry is bounded.
        for i in 0..ROUTER_MAX_COMPONENTS {
            r.register(desc(&format!("c{i}"), "t", &["text"], 1, 0))
                .unwrap();
        }
        assert!(r
            .register(desc("overflow", "t", &["text"], 1, 0))
            .unwrap_err()
            .contains("registry is full"));
        // Policy bounds.
        let mut r = CapabilityRouter::default();
        assert!(r.set_policy(EvictionPolicy::Lru, 100, 0).is_err());
        assert!(r
            .set_policy(EvictionPolicy::Lru, 100, ROUTER_MAX_COMPONENTS + 1)
            .is_err());
        assert!(EvictionPolicy::parse("random").is_err());
    }

    #[test]
    fn apply_records_bookkeeping_only_and_state_stays_display_safe() {
        let mut r = seeded();
        let d = r.route("embedding", &["text".to_string()], true).unwrap();
        assert!(!d.already_loaded);
        let s = r.state_summary();
        assert_eq!(s["loaded_count"], 1);
        // The chosen component is loaded with fresh stamps (route op 1, the
        // apply stamps op 2); the alternative is untouched.
        let chosen: serde_json::Value = s["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "embed-b")
            .unwrap()
            .clone();
        assert_eq!(chosen["loaded"], true);
        assert_eq!(chosen["last_used_op"], 2);
        assert_eq!(chosen["load_op"], 2);
        // Removing a loaded component drops its bookkeeping with it.
        r.remove("embed-b").unwrap();
        assert_eq!(r.state_summary()["loaded_count"], 0);
        // Summary values are all validated charset strings - nothing leaks.
        for c in r.state_summary()["components"].as_array().unwrap() {
            let id = c["id"].as_str().unwrap();
            assert!(id.chars().all(|ch| ch.is_ascii_lowercase()
                || ch.is_ascii_digit()
                || matches!(ch, '.' | '_' | '-' | ':')));
        }
    }
}

// =============================================================================
// Tests (`UNX-CMP-09`: the strict any-to-any rule)
// =============================================================================

#[cfg(test)]
mod cmp09_tests {
    use super::*;

    fn desc(id: &str, task: &str, media: &[&str]) -> ComponentDescriptor {
        ComponentDescriptor {
            id: id.to_string(),
            task: task.to_string(),
            media_takes: media.iter().map(|m| m.to_string()).collect(),
            memory_estimate_bytes: 1_000,
            priority: 1,
            pinned: false,
        }
    }

    #[test]
    fn a_single_jointly_trained_component_keeps_any_to_any() {
        let omni = desc("qwen-omni", "any-to-any", &["text", "audio", "image"]);
        let surface = strict_capability_surface(&[&omni]).expect("surfaces");
        assert_eq!(surface.capabilities, vec!["any-to-any".to_string()]);
        assert!(surface.composition.is_empty());
        assert!(surface.explain.contains("the component's own capability"));
    }

    #[test]
    fn a_router_over_separate_models_never_produces_any_to_any() {
        // The cascade covers everything an any-to-any model would: asr +
        // llm + tts. The surface still never says any-to-any.
        let asr = desc("ear", "automatic-speech-recognition", &["audio"]);
        let llm = desc("brain", "chat", &["text"]);
        let tts = desc("mouth", "text-to-speech", &["text"]);
        let surface = strict_capability_surface(&[&asr, &llm, &tts]).expect("surfaces");
        assert_eq!(
            surface.capabilities,
            vec![
                "automatic-speech-recognition".to_string(),
                "chat".to_string(),
                "text-to-speech".to_string()
            ]
        );
        assert_eq!(surface.composition, ORCHESTRATED);
        assert!(surface.explain.contains("never the Hub id 'any-to-any'"));
        assert!(!surface.capabilities.contains(&"any-to-any".to_string()));
        // Even a declared any-to-any model inside a cascade is stripped:
        // the cascade is not a jointly trained model.
        let omni = desc("qwen-omni", "any-to-any", &["text", "audio"]);
        let surface = strict_capability_surface(&[&omni, &llm]).expect("surfaces");
        assert_eq!(surface.capabilities, vec!["chat".to_string()]);
        assert_eq!(surface.composition, ORCHESTRATED);
    }

    #[allow(clippy::field_reassign_with_default)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[test]
    fn the_router_method_refuses_unknown_and_empty_ids() {
        let mut router = CapabilityRouter::default();
        router.budget_bytes = 1_000_000;
        let d = desc("ear", "automatic-speech-recognition", &["audio"]);
        router.register(d).expect("registers");
        let surface = router.capability_surface_of(&["ear"]).expect("surfaces");
        assert_eq!(
            surface.capabilities,
            vec!["automatic-speech-recognition".to_string()]
        );
        let err = router.capability_surface_of(&["ghost"]).unwrap_err();
        assert!(err.contains("component-unknown:ghost"), "{err}");
        let err = router.capability_surface_of(&[]).unwrap_err();
        assert!(err.contains("at least one"), "{err}");
        let err = router
            .capability_surface_of(&(0..65).map(|_i| "ear").collect::<Vec<_>>())
            .unwrap_err();
        assert!(err.contains("at most 64"), "{err}");
    }
}
