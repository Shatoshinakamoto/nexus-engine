//! Adapter components and draft-model validation (`UNX-RUN-15`).
//!
//! Purpose: adapter components (`lora` role) are applied to and removed
//! from a loaded engine **without a reload** - the adapter set is a
//! swapped-in state layer validated against the base engine before it is
//! allowed to attach - and a `draft-model` component is refused when its
//! vocabulary does not match the base. An adapter that does not fit its
//! base is refused with a named reason; a draft model with a different
//! vocabulary is refused.
//!
//! # What is validated (with reasons)
//! - **Rank fit**: `lora_A` is `[rank, in]`, `lora_B` is `[out, rank]`;
//!   the rank must not exceed the module's input or output dimension and
//!   the workspace rank cap (CWE-400).
//! - **Target existence**: every adapter target module must name a real
//!   projection in the base engine's tensor list (suffix match on the
//!   engine's tensor names).
//! - **Width match**: when the adapter declares its dimensions, they must
//!   agree with the base `hidden_size` / `intermediate_size`.
//! - **Draft vocabulary**: the draft model's `vocab_size` must equal the
//!   base's - draft and base emit token ids into the same logits space,
//!   so a different vocabulary is refused outright (`N3` drafts). A
//!   narrower draft width is allowed and recorded.
//!
//! # Application without a reload
//! The adapter set is swapped atomically under the runtime's existing
//! state lock; the engine is never re-loaded. The decode-loop hook calls
//! [`apply_lora_delta`] for each active target - the pure math core is
//! unit-tested here, and the loop wiring lands with the `N3`
//! speculative-decoding integration (the row stays Partial on that hook,
//! not on the validation or the swap state).

use serde::{Deserialize, Serialize};

use nexus_ollama::arch::ArchitectureConfig;

/// The workspace rank cap for one adapter (CWE-400).
pub const MAX_ADAPTER_RANK: usize = 1024;

/// The base architecture facts the fit checks need, viewed from a loaded
/// engine's manifest ([`ArchitectureConfig`]) or supplied by a caller
/// that already holds the manifest numbers (the desktop validates against
/// the figures `/nexus/models/explain` reported).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchFacts {
    /// Vocabulary size (`token_embd` row count).
    pub vocab_size: usize,
    /// Hidden model dimension (`d_model`).
    pub hidden_size: usize,
    /// FFN / SwiGLU intermediate dimension.
    pub intermediate_size: usize,
    /// Number of transformer layers (optional in external JSON payloads).
    #[serde(default)]
    pub num_layers: usize,
}

impl From<&ArchitectureConfig> for ArchFacts {
    fn from(a: &ArchitectureConfig) -> Self {
        Self {
            vocab_size: a.vocab_size,
            hidden_size: a.hidden_size,
            intermediate_size: a.intermediate_size,
            num_layers: a.num_layers,
        }
    }
}

/// One adapter target module with the dimensions its LoRA pair declares.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdapterTarget {
    /// The module the adapter modifies, as the base names the projection
    /// (for example `model.layers.0.self_attn.q_proj`).
    pub module: String,
    /// `lora_A` input dimension (the base's module input width).
    pub in_dim: usize,
    /// `lora_B` output dimension (the base's module output width).
    pub out_dim: usize,
}

/// The validated shape of an adapter component.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdapterPlan {
    /// Display-safe adapter name (the component's file stem).
    pub name: String,
    /// The LoRA rank, from the `lora_A` shapes.
    pub rank: usize,
    /// The LoRA alpha (scaling); defaults to the rank when undeclared.
    pub alpha: f32,
    /// One target per paired `lora_A`/`lora_B` module.
    pub targets: Vec<AdapterTarget>,
    /// The adapter's declared vocabulary size, when it ships its own
    /// embedding (refused against a different base vocabulary).
    pub vocab_size: Option<usize>,
    /// The adapter's declared hidden width, when declared.
    pub hidden_size: Option<usize>,
}

/// A refusal with the named reason the acceptance demands.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AdapterRefusal {
    /// What did not fit (`rank`, `target`, `width`, `vocabulary`, `state`).
    pub field: &'static str,
    /// The named reason, safe to show the user.
    pub reason: String,
}

/// Builds an adapter plan from a parsed safetensors header: pairs
/// `<module>.lora_A.weight` with `<module>.lora_B.weight`, takes the rank
/// from the A shape and the dims from both shapes. Non-LoRA tensors are
/// ignored; unpaired halves are refused with a reason.
///
/// The header comes from `nexus_detect::safetensors::read_safetensors_header`,
/// which already bounds names, dtypes and shapes.
pub fn plan_from_tensors(
    name: &str,
    tensors: &[(String, Vec<u64>)],
) -> Result<AdapterPlan, AdapterRefusal> {
    let mut a: std::collections::BTreeMap<String, Vec<u64>> = Default::default();
    let mut b: std::collections::BTreeMap<String, Vec<u64>> = Default::default();
    for (tensor_name, shape) in tensors {
        if let Some(module) = tensor_name.strip_suffix(".lora_A.weight") {
            a.insert(module.to_string(), shape.clone());
        } else if let Some(module) = tensor_name.strip_suffix(".lora_B.weight") {
            b.insert(module.to_string(), shape.clone());
        }
    }
    if a.is_empty() {
        return Err(AdapterRefusal {
            field: "state",
            reason: "no lora_A tensors found: this file is not a LoRA adapter".into(),
        });
    }
    let mut rank: Option<usize> = None;
    let mut alpha: Option<f32> = None;
    let mut targets = Vec::new();
    for (module, a_shape) in &a {
        let b_shape = b.get(module).ok_or_else(|| AdapterRefusal {
            field: "state",
            reason: format!(
                "unpaired LoRA half: {module} has lora_A without lora_B"
            ),
        })?;
        if a_shape.len() != 2 || b_shape.len() != 2 {
            return Err(AdapterRefusal {
                field: "rank",
                reason: format!(
                    "LoRA tensors must be 2-D [rank, dim]; {module} has A {:?} and B {:?}",
                    a_shape, b_shape
                ),
            });
        }
        let r = a_shape[0] as usize;
        let in_dim = a_shape[1] as usize;
        let out_dim = b_shape[0] as usize;
        let b_rank = b_shape[1] as usize;
        if r != b_rank || r == 0 {
            return Err(AdapterRefusal {
                field: "rank",
                reason: format!(
                    "LoRA ranks disagree: {module} lora_A rank {r} vs lora_B rank {b_rank}"
                ),
            });
        }
        rank = Some(match rank {
            Some(prev) if prev != r => {
                return Err(AdapterRefusal {
                    field: "rank",
                    reason: format!(
                        "mixed LoRA ranks in one adapter: {prev} vs {r} ({module})"
                    ),
                });
            }
            other => other.unwrap_or(r),
        });
        if alpha.is_none() {
            alpha = Some(r as f32);
        }
        targets.push(AdapterTarget {
            module: module.clone(),
            in_dim,
            out_dim,
        });
    }
    for module in b.keys() {
        if !a.contains_key(module) {
            return Err(AdapterRefusal {
                field: "state",
                reason: format!("unpaired LoRA half: {module} has lora_B without lora_A"),
            });
        }
    }
    targets.sort_by(|x, y| x.module.cmp(&y.module));
    Ok(AdapterPlan {
        name: name.to_string(),
        rank: rank.unwrap_or(0),
        alpha: alpha.unwrap_or(0.0),
        targets,
        vocab_size: None,
        hidden_size: None,
    })
}

/// Maps an adapter target module to the base dimension its input must
/// match, by projection kind. Unknown projections fall back to the hidden
/// width.
fn expected_in_dim(target: &AdapterTarget, base: &ArchFacts) -> usize {
    let module = target.module.rsplit('.').next().unwrap_or("");
    match module {
        "gate_proj" | "up_proj" => base.intermediate_size,
        _ => base.hidden_size,
    }
}

/// Validates an adapter plan against the loaded base engine. Every
/// refusal names the field and the reason.
pub fn validate_adapter_fit(
    plan: &AdapterPlan,
    base: &ArchFacts,
    engine_tensor_names: &[String],
) -> Result<(), AdapterRefusal> {
    if plan.rank > MAX_ADAPTER_RANK {
        return Err(AdapterRefusal {
            field: "rank",
            reason: format!(
                "LoRA rank {rank} exceeds the workspace cap {MAX_ADAPTER_RANK}",
                rank = plan.rank
            ),
        });
    }
    if let Some(vocab) = plan.vocab_size {
        if vocab != base.vocab_size {
            return Err(AdapterRefusal {
                field: "vocabulary",
                reason: format!(
                    "adapter vocabulary {vocab} does not match the base vocabulary {base_v}: embeddings do not share the token space",
                    base_v = base.vocab_size
                ),
            });
        }
    }
    if let Some(hidden) = plan.hidden_size {
        if hidden != base.hidden_size {
            return Err(AdapterRefusal {
                field: "width",
                reason: format!(
                    "adapter hidden width {hidden} does not match the base hidden width {base_h}",
                    base_h = base.hidden_size
                ),
            });
        }
    }
    for target in &plan.targets {
        let expected = expected_in_dim(target, base);
        if target.in_dim != expected {
            return Err(AdapterRefusal {
                field: "width",
                reason: format!(
                    "target {module} input width {got} does not fit the base's {expected}",
                    module = target.module,
                    got = target.in_dim
                ),
            });
        }
        // The target module must exist in the engine's tensor list: the
        // adapter names a projection like `...layers.0.self_attn.q_proj`
        // and the engine carries `...layers.0.self_attn.q_proj.weight`.
        let wants = format!("{}.weight", target.module);
        let matched = engine_tensor_names
            .iter()
            .any(|t| t == &wants || t.ends_with(&format!(".{wants}")));
        if !matched {
            return Err(AdapterRefusal {
                field: "target",
                reason: format!(
                    "target {module} does not exist in the loaded engine (no tensor {wants})",
                    module = target.module
                ),
            });
        }
        if target.out_dim < plan.rank || target.in_dim < plan.rank {
            return Err(AdapterRefusal {
                field: "rank",
                reason: format!(
                    "LoRA rank {r} exceeds the target's dimensions ({module}: in {i}, out {o})",
                    r = plan.rank,
                    module = target.module,
                    i = target.in_dim,
                    o = target.out_dim
                ),
            });
        }
    }
    if plan.targets.is_empty() {
        return Err(AdapterRefusal {
            field: "target",
            reason: "the adapter names no target modules".into(),
        });
    }
    Ok(())
}

/// One attached adapter (post-validation).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ActiveAdapter {
    pub plan: AdapterPlan,
    /// `alpha / rank`, the scaling the delta application uses.
    pub scale: f32,
}

/// The adapter set of a loaded engine. Attach and detach swap this state
/// under the runtime's existing lock - the engine is never re-loaded
/// (`UNX-RUN-15`). An attached adapter that targets the same module as an
/// earlier one overrides it; `snapshot` preserves the order for the
/// decode-loop hook.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AdapterSet {
    active: Vec<ActiveAdapter>,
}

impl AdapterSet {
    /// Validates and attaches an adapter. A refusal is returned as the
    /// named reason; nothing is attached on refusal.
    pub fn attach(
        &mut self,
        plan: AdapterPlan,
        base: &ArchFacts,
        engine_tensor_names: &[String],
    ) -> Result<(), AdapterRefusal> {
        validate_adapter_fit(&plan, base, engine_tensor_names)?;
        let scale = plan.alpha / plan.rank.max(1) as f32;
        // Later adapters override earlier ones on the same target module.
        self.active.retain(|a| {
            a.plan
                .targets
                .iter()
                .all(|t| !plan.targets.iter().any(|nt| nt.module == t.module))
        });
        self.active.push(ActiveAdapter { plan, scale });
        Ok(())
    }

    /// Detaches an adapter by name. Removing an adapter that is not
    /// attached is refused with a reason.
    pub fn detach(&mut self, name: &str) -> Result<(), AdapterRefusal> {
        let before = self.active.len();
        self.active.retain(|a| a.plan.name != name);
        if self.active.len() == before {
            return Err(AdapterRefusal {
                field: "state",
                reason: format!("adapter {name} is not attached"),
            });
        }
        Ok(())
    }

    /// The active adapters, in attach order, for the decode-loop hook.
    pub fn snapshot(&self) -> &[ActiveAdapter] {
        &self.active
    }
}

/// Applies one LoRA delta to an input vector: `y = B (A x) * scale`.
/// Pure, allocation-bounded, refusing shape mismatches with a reason -
/// this is the math the decode-loop hook calls per active target
/// (`UNX-RUN-15`; the loop wiring lands with the `N3` integration).
pub fn apply_lora_delta(
    x: &[f32],
    a: &[f32],
    b: &[f32],
    in_dim: usize,
    out_dim: usize,
    rank: usize,
    scale: f32,
) -> Result<Vec<f32>, String> {
    if x.len() != in_dim {
        return Err(format!(
            "input width {got} does not match the target's {in_dim}",
            got = x.len()
        ));
    }
    if a.len() != rank * in_dim || b.len() != out_dim * rank {
        return Err(format!(
            "LoRA pair does not match rank {rank} x ({in_dim} -> {out_dim})"
        ));
    }
    // y_r = sum_i a[r, i] * x_i, then y_o = scale * sum_r b[o, r] * y_r.
    let mut mid = vec![0.0f32; rank];
    for r in 0..rank {
        let row = &a[r * in_dim..(r + 1) * in_dim];
        let mut acc = 0.0f32;
        for (i, xi) in x.iter().enumerate() {
            acc += row[i] * xi;
        }
        mid[r] = acc;
    }
    let mut y = vec![0.0f32; out_dim];
    for (o, y_o) in y.iter_mut().enumerate() {
        let row = &b[o * rank..(o + 1) * rank];
        let mut acc = 0.0f32;
        for (r, m) in mid.iter().enumerate() {
            acc += row[r] * m;
        }
        *y_o = acc * scale;
    }
    Ok(y)
}

/// Validates a draft model against its base (`N3`): the vocabularies must
/// match (draft and base share the token-id space - a different
/// vocabulary is refused with the numbers), the draft must carry the
/// `draft-model` role, and a malformed draft (zero vocab) is refused. A
/// narrower draft width is allowed and recorded, not refused.
pub fn validate_draft_model(
    base: &ArchFacts,
    draft: &ArchFacts,
    draft_roles: &[String],
) -> Result<(), String> {
    if draft.vocab_size == 0 {
        return Err("the draft model declares no vocabulary (vocab_size 0)".into());
    }
    if draft.vocab_size != base.vocab_size {
        return Err(format!(
            "draft vocabulary {} does not match the base vocabulary {}: token ids do not share the vocabulary space",
            draft.vocab_size, base.vocab_size
        ));
    }
    if !draft_roles.iter().any(|r| r == "draft-model") {
        return Err(
            "the component is not tagged with the draft-model role; speculative decoding needs a draft, not another decoder".into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_view() -> ArchFacts {
        ArchFacts {
            vocab_size: 32000,
            hidden_size: 2048,
            intermediate_size: 5632,
            num_layers: 32,
        }
    }

    fn engine_tensors() -> Vec<String> {
        vec![
            "model.embed_tokens.weight".into(),
            "model.layers.0.self_attn.q_proj.weight".into(),
            "model.layers.0.self_attn.k_proj.weight".into(),
            "model.layers.0.mlp.gate_proj.weight".into(),
        ]
    }

    fn good_plan() -> AdapterPlan {
        AdapterPlan {
            name: "style-lora".into(),
            rank: 8,
            alpha: 16.0,
            targets: vec![AdapterTarget {
                module: "model.layers.0.self_attn.q_proj".into(),
                in_dim: 2048,
                out_dim: 2048,
            }],
            vocab_size: None,
            hidden_size: None,
        }
    }

    #[test]
    fn plans_are_built_from_paired_lora_tensors() {
        let tensors = vec![
            (
                "base_model.model.layers.0.self_attn.q_proj.lora_A.weight".to_string(),
                vec![8, 2048],
            ),
            (
                "base_model.model.layers.0.self_attn.q_proj.lora_B.weight".to_string(),
                vec![2048, 8],
            ),
        ];
        let plan = plan_from_tensors("style-lora", &tensors).unwrap();
        assert_eq!(plan.rank, 8);
        assert_eq!(plan.targets.len(), 1);
        assert_eq!(plan.targets[0].module, "base_model.model.layers.0.self_attn.q_proj");
        assert_eq!(plan.targets[0].in_dim, 2048);
        assert_eq!(plan.targets[0].out_dim, 2048);
    }

    #[test]
    fn unpaired_and_mismatched_halves_are_refused_with_reasons() {
        let unpaired = vec![(
            "m.lora_A.weight".to_string(),
            vec![8, 2048],
        )];
        let err = plan_from_tensors("x", &unpaired).unwrap_err();
        assert_eq!(err.field, "state");
        assert!(err.reason.contains("unpaired LoRA half"));

        let disagree = vec![
            ("m.lora_A.weight".to_string(), vec![8, 2048]),
            ("m.lora_B.weight".to_string(), vec![2048, 16]),
        ];
        let err = plan_from_tensors("x", &disagree).unwrap_err();
        assert_eq!(err.field, "rank");
        assert!(err.reason.contains("ranks disagree"));
    }

    #[test]
    fn adapter_that_does_not_fit_is_refused_with_a_reason() {
        let base = base_view();
        let names = engine_tensors();
        // Wrong target: the module does not exist in the engine.
        let mut plan = good_plan();
        plan.targets[0].module = "model.layers.31.self_attn.v_proj".into();
        let err = validate_adapter_fit(&plan, &base, &names).unwrap_err();
        assert_eq!(err.field, "target");
        assert!(err.reason.contains("does not exist in the loaded engine"));

        // Wrong width: the target's declared input does not fit the base.
        let mut plan = good_plan();
        plan.targets[0].in_dim = 1024;
        let err = validate_adapter_fit(&plan, &base, &names).unwrap_err();
        assert_eq!(err.field, "width");
        assert!(err.reason.contains("does not fit the base's 2048"));

        // Rank above the target's dimensions.
        let mut plan = good_plan();
        plan.rank = 4096;
        plan.alpha = 4096.0;
        let err = validate_adapter_fit(&plan, &base, &names).unwrap_err();
        assert_eq!(err.field, "rank");
        assert!(err.reason.contains("exceeds"));

        // A declared vocabulary that differs is refused.
        let mut plan = good_plan();
        plan.vocab_size = Some(128256);
        let err = validate_adapter_fit(&plan, &base, &names).unwrap_err();
        assert_eq!(err.field, "vocabulary");
        assert!(err.reason.contains("do not share the token space"));

        // The declared hidden width must match.
        let mut plan = good_plan();
        plan.hidden_size = Some(3072);
        let err = validate_adapter_fit(&plan, &base, &names).unwrap_err();
        assert_eq!(err.field, "width");
        assert!(err.reason.contains("hidden width"));

        // The good plan passes against the real engine tensors.
        assert!(validate_adapter_fit(&good_plan(), &base, &names).is_ok());
    }

    #[test]
    fn attach_and_detach_swap_without_a_reload() {
        let base = base_view();
        let names = engine_tensors();
        let mut set = AdapterSet::default();
        set.attach(good_plan(), &base, &names).unwrap();
        assert_eq!(set.snapshot().len(), 1);
        assert!((set.snapshot()[0].scale - 2.0).abs() < 1e-6); // alpha / rank

        // A second adapter on the same target overrides the first.
        let mut other = good_plan();
        other.name = "second-lora".into();
        set.attach(other, &base, &names).unwrap();
        assert_eq!(set.snapshot().len(), 1);
        assert_eq!(set.snapshot()[0].plan.name, "second-lora");

        // Detach works and detaching an unknown name is refused.
        set.detach("second-lora").unwrap();
        assert!(set.snapshot().is_empty());
        let err = set.detach("second-lora").unwrap_err();
        assert_eq!(err.field, "state");
        assert!(err.reason.contains("not attached"));
    }

    #[test]
    fn lora_delta_math_is_exact_for_a_known_case() {
        // rank 2, in 3, out 4: A = [[1,0,0],[0,1,0]], B = identity-ish.
        let x = [1.0f32, 2.0, 3.0];
        let a = [1.0, 0.0, 0.0, 0.0, 1.0, 0.0];
        let b = [
            1.0, 0.0, 0.0, 2.0, 0.0, 1.0, 0.0, 0.0,
        ];
        let y = apply_lora_delta(&x, &a, &b, 3, 4, 2, 0.5).unwrap();
        // mid = [x0, x1] = [1, 2]; y_o = 0.5 * (b[o,0]*1 + b[o,1]*2) =
        // 0.5*(1, 0*1+2*2, 0*1+1*2, 0) = (0.5, 2.0, 1.0, 0.0).
        let expected = [0.5, 2.0, 1.0, 0.0];
        for (got, want) in y.iter().zip(expected.iter()) {
            assert!((got - want).abs() < 1e-6);
        }
        // Shape mismatches are refused with reasons.
        assert!(apply_lora_delta(&[1.0], &a, &b, 3, 4, 2, 1.0).is_err());
        assert!(apply_lora_delta(&x, &[0.0; 5], &b, 3, 4, 2, 1.0).is_err());
    }

    #[test]
    fn draft_model_with_a_different_vocabulary_is_refused() {
        let base = base_view();
        let mut draft_arch = base_view();
        draft_arch.vocab_size = 128256;
        let roles = vec!["draft-model".to_string()];
        let err = validate_draft_model(&base, &draft_arch, &roles).unwrap_err();
        assert!(err.contains("token ids do not share the vocabulary space"));
        assert!(err.contains("128256") && err.contains("32000"));

        // Matching vocabulary without the role is refused too.
        let mut draft_arch = base_view();
        draft_arch.num_layers = 8;
        let other_roles = vec!["llm".to_string()];
        let err = validate_draft_model(&base, &draft_arch, &other_roles).unwrap_err();
        assert!(err.contains("draft-model role"));

        // Matching vocabulary with the role passes; narrower width is fine.
        let roles = vec!["draft-model".to_string()];
        let mut draft_arch = base_view();
        draft_arch.num_layers = 4;
        draft_arch.hidden_size = 1024;
        assert!(validate_draft_model(&base, &draft_arch, &roles).is_ok());

        // Zero vocabulary is malformed.
        let mut empty = base_view();
        empty.vocab_size = 0;
        assert!(validate_draft_model(&base, &empty, &roles).is_err());
    }
}
