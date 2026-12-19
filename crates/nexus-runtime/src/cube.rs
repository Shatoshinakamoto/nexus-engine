// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/cube.rs
// Purpose: Rubik's Cube runtime, task RCR-1: the depth axis (Z) of the slice lattice described in
//          docs/architecture/rubiks-cube-runtime/. A loaded model's layers are cut into contiguous layer slices
//          over the ONE resident weight mapping, and a batch of tokens (a "tile") is carried from slice to slice
//          with its residual stream in between. Several tiles of different sessions can sit at different slices
//          at the same time; that is what lets a scheduler rotate sessions through stationary weights (RCR-2) and
//          inject new tokens between slice sweeps (RCR-4).
//          Plan: docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md. Feature page: docs/features/rubiks-cube-runtime.md.
//
// How it works:
//   - `plan_layer_slices` cuts `0..L` into N contiguous ranges balanced by weight bytes (read from the manifest,
//     no weight is touched).
//   - `cube_begin` validates a batch (like `forward_batch`) and builds the residuals from the token embeddings.
//   - `cube_advance` runs a tile through ONE slice. Slices must be visited in order; each layer reads only the
//     tile's residuals and its own per-layer KV / SSM state, so cutting the pass is bit-identical to a whole
//     pass (asserted by tests/cube_slices.rs for dense, MoE, Mamba and hybrid models).
//   - `cube_finish` applies the output norm and LM head once the tile has crossed every slice.
//
// Inputs / trust boundaries: token ids, positions and state indices come from callers (HTTP handlers, sessions)
//   and are untrusted; the slice count comes from configuration. The model file was verified at load.
// Outputs: logits per item (only for items that ask for them); per-state KV / SSM caches are updated in place.
//
// Security controls:
//   - CWE-20 / CWE-125 / NIST SI-10: every id, position, state index, slice coordinate and residual length is
//     validated before any weight read; a slice applied out of order or twice fails closed with a fixed message.
//   - CWE-400 / NIST SC-5: tile size is capped at `MAX_BATCH_ITEMS`, slice count at `MAX_LAYER_SLICES`.
//   - CWE-362: a tile owns its residuals; per-session state is passed in by `&mut`, so the borrow checker rules
//     out two slices writing one session's KV cache at once. No `unsafe`, no raw pointers (the spec's
//     `WeightSliceDescriptor { tensor_ptr: *const u8 }` is replaced by layer indexes into the verified mapping).
// Dependencies: crate::engine only; no new crates.
// =============================================================================

//! Rubik's Cube runtime: layer-slice lattice and tiles (RCR-1).

use crate::engine::{BatchToken, InferenceState, NexusEngine};
use crate::error::{Result, RuntimeError};

/// Most layer slices one plan may hold (`CWE-400`). Real models have at most a few hundred layers.
pub const MAX_LAYER_SLICES: usize = 1024;

/// One contiguous range of layers of the loaded model: a "face" of the cube on the depth axis.
///
/// It names layers by index into the already-verified memory mapping, so it holds no pointer and copies no
/// weight (the spec's zero-copy `WeightSliceDescriptor`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LayerSlice {
    /// Position of this slice in the plan, `0..n`.
    pub index: usize,
    /// First layer (inclusive).
    pub layer_start: usize,
    /// Last layer (exclusive).
    pub layer_end: usize,
    /// Bytes of weights stored for these layers (from the manifest; what a sweep must read to run the slice).
    pub weight_bytes: u64,
}

impl LayerSlice {
    /// Layers in this slice.
    pub fn len(&self) -> usize {
        self.layer_end - self.layer_start
    }

    /// Always false for a slice from [`plan_layer_slices`]; present for clippy's `len_without_is_empty`.
    pub fn is_empty(&self) -> bool {
        self.layer_end <= self.layer_start
    }
}

/// Cuts the model's layers into `slices` contiguous ranges with roughly equal weight bytes.
///
/// # Arguments
/// * `engine` - the loaded model.
/// * `slices` - wanted slice count, `1..=min(L, MAX_LAYER_SLICES)`.
///
/// # Errors
/// `InvalidInput` when `slices` is 0, larger than the layer count, or larger than [`MAX_LAYER_SLICES`].
///
/// # Security
/// Reads only manifest sizes (already validated at load); bounded loop over layers (`CWE-400`).
pub fn plan_layer_slices(engine: &NexusEngine, slices: usize) -> Result<Vec<LayerSlice>> {
    let layers = &engine.manifest().layers;
    let total_layers = layers.len();
    // SECURITY: allow-list the slice count before allocating (CWE-20, CWE-400).
    if slices == 0 || slices > total_layers || slices > MAX_LAYER_SLICES {
        return Err(RuntimeError::InvalidInput(format!(
            "slice count must be 1..={}",
            total_layers.min(MAX_LAYER_SLICES)
        )));
    }
    let file = engine.file();
    let layer_bytes: Vec<u64> = layers
        .iter()
        .map(|l| {
            l.tensors
                .values()
                .filter_map(|name| file.tensor_entry(name))
                .fold(0u64, |acc, e| acc.saturating_add(e.byte_len))
        })
        .collect();
    let total: u64 = layer_bytes.iter().fold(0u64, |a, b| a.saturating_add(*b));
    let mut plan = Vec::with_capacity(slices);
    let mut start = 0usize;
    let mut acc = 0u64;
    for (i, &b) in layer_bytes.iter().enumerate() {
        acc = acc.saturating_add(b);
        let made = plan.len();
        let remaining_slices = slices - made - 1;
        let remaining_layers = total_layers - (i + 1);
        // Cut after layer i when the running byte share reached this slice's target, but always leave at least
        // one layer for every slice still to come, and cut whenever only that many layers remain.
        let target = (total / slices as u64).saturating_mul(made as u64 + 1);
        let must_cut = remaining_layers == remaining_slices;
        let may_cut = remaining_layers >= remaining_slices;
        if made + 1 < slices && may_cut && (must_cut || acc >= target) {
            plan.push(LayerSlice {
                index: made,
                layer_start: start,
                layer_end: i + 1,
                weight_bytes: layer_bytes[start..=i].iter().sum(),
            });
            start = i + 1;
        }
    }
    plan.push(LayerSlice {
        index: plan.len(),
        layer_start: start,
        layer_end: total_layers,
        weight_bytes: layer_bytes[start..].iter().sum(),
    });
    debug_assert_eq!(plan.len(), slices);
    Ok(plan)
}

/// A batch of tokens travelling through the cube: the residual stream of every item between two slices.
///
/// Items follow the `forward_batch` rules: they name a state by index into the `states` slice passed to every
/// call, and items of one sequence appear in position order.
#[derive(Debug, Clone)]
pub struct CubeTile {
    items: Vec<BatchToken>,
    hidden: Vec<Vec<f32>>,
    next_layer: usize,
    total_layers: usize,
    batched: bool,
}

impl CubeTile {
    /// First layer this tile has not run yet (`0` right after [`NexusEngine::cube_begin`]).
    pub fn next_layer(&self) -> usize {
        self.next_layer
    }

    /// True once the tile crossed every layer and can be finished.
    pub fn is_through(&self) -> bool {
        self.next_layer == self.total_layers
    }

    /// Items in this tile.
    pub fn items(&self) -> &[BatchToken] {
        &self.items
    }

    /// Bytes held by the residuals (what a slice hand-off between workers would move).
    pub fn residual_bytes(&self) -> usize {
        self.hidden.len() * self.hidden.first().map_or(0, |h| h.len()) * std::mem::size_of::<f32>()
    }
}

impl NexusEngine {
    /// Starts a tile: validates the batch and builds every item's residual from its token embedding.
    ///
    /// # Errors
    /// `InvalidInput` for an empty or oversized batch, an unknown state index, a token id outside the vocabulary,
    /// a position past `max_seq_len` or the RoPE limit, or a state built for a different model.
    ///
    /// # Security
    /// Same checks as `forward_batch`, all before any weight read (`CWE-20`, `CWE-125`, `CWE-400`).
    pub fn cube_begin(
        &self,
        states: &[&mut InferenceState],
        items: &[BatchToken],
    ) -> Result<CubeTile> {
        let manifest = self.manifest();
        let arch = &manifest.architecture;
        // NRT-3: Gemma 4 per-layer embeddings are built per token by `forward_token`; sliced tiles do not build them
        // yet, so such models are refused here rather than run without them (fail closed, CWE-754).
        if arch.variant.ple_dim.is_some() {
            return Err(RuntimeError::InvalidInput(
                "sliced passes do not support per-layer-embedding models (Gemma 4 E2B/E4B) yet"
                    .into(),
            ));
        }
        if items.is_empty() || items.len() > crate::MAX_BATCH_ITEMS {
            return Err(RuntimeError::InvalidInput(format!(
                "tile must hold 1..={} items",
                crate::MAX_BATCH_ITEMS
            )));
        }
        for it in items {
            if it.state >= states.len() {
                return Err(RuntimeError::InvalidInput(
                    "tile item names an unknown state".into(),
                ));
            }
            if (it.token as usize) >= arch.vocab_size {
                return Err(RuntimeError::InvalidInput(format!(
                    "token_id {} out of range for vocab_size {}",
                    it.token, arch.vocab_size
                )));
            }
            if it.pos >= arch.max_seq_len {
                return Err(RuntimeError::InvalidInput(format!(
                    "sequence position {} exceeds max_seq_len {}",
                    it.pos, arch.max_seq_len
                )));
            }
            self.check_rope_limit(it.pos)?;
        }
        for st in states.iter() {
            if st.kv_caches.len() != manifest.layers.len()
                || st.ssm_states.len() != manifest.layers.len()
            {
                return Err(RuntimeError::InvalidInput(
                    "InferenceState layer count does not match model manifest".into(),
                ));
            }
        }
        let mut hidden = Vec::with_capacity(items.len());
        for it in items {
            hidden.push(self.token_embedding(it.token)?);
        }
        Ok(CubeTile {
            items: items.to_vec(),
            hidden,
            next_layer: 0,
            total_layers: manifest.layers.len(),
            // Same path choice as `forward_batch`, so a sliced tile runs the same kernels as a whole pass.
            batched: crate::engine::batched_forward_enabled()
                && self.batched_forward_supported()
                && items.len() > 1,
        })
    }

    /// Runs `tile` through one slice. The slice must start where the tile stopped.
    ///
    /// # Errors
    /// `InvalidInput` when the slice is out of order (skipped or repeated layers), outside the model, or the
    /// states do not match the ones the tile was started with (wrong count).
    ///
    /// # Security
    /// Order check prevents a layer's KV append running twice or never (`CWE-664` state corruption), range and
    /// shape checks prevent out-of-bounds reads (`CWE-125`).
    pub fn cube_advance(
        &self,
        states: &mut [&mut InferenceState],
        tile: &mut CubeTile,
        slice: &LayerSlice,
    ) -> Result<()> {
        // SECURITY: slices are applied strictly in order, each exactly once (CWE-664).
        if slice.layer_start != tile.next_layer
            || slice.layer_end <= slice.layer_start
            || slice.layer_end > tile.total_layers
        {
            return Err(RuntimeError::InvalidInput(format!(
                "slice {}..{} does not continue the tile at layer {}",
                slice.layer_start, slice.layer_end, tile.next_layer
            )));
        }
        if tile.items.iter().any(|it| it.state >= states.len()) {
            return Err(RuntimeError::InvalidInput(
                "tile item names an unknown state".into(),
            ));
        }
        let range = slice.layer_start..slice.layer_end;
        if tile.batched {
            self.forward_batch_layers(states, &tile.items, &mut tile.hidden, range)?;
        } else {
            // Layer-major over items in order: at every layer item k appends its KV after item k-1, exactly as a
            // token-by-token run does, so the result is identical.
            for (it, h) in tile.items.iter().zip(tile.hidden.iter_mut()) {
                self.forward_token_layers(it.pos, states[it.state], h, range.clone())?;
            }
        }
        tile.next_layer = slice.layer_end;
        Ok(())
    }

    /// Finishes a tile that crossed every slice: output norm and LM head for items with `want_logits`.
    ///
    /// # Errors
    /// `InvalidInput` when the tile has not crossed every layer yet.
    pub fn cube_finish(
        &self,
        states: &mut [&mut InferenceState],
        tile: CubeTile,
    ) -> Result<Vec<Option<Vec<f32>>>> {
        if !tile.is_through() {
            return Err(RuntimeError::InvalidInput(format!(
                "tile stopped at layer {} of {}",
                tile.next_layer, tile.total_layers
            )));
        }
        if tile.items.iter().any(|it| it.state >= states.len()) {
            return Err(RuntimeError::InvalidInput(
                "tile item names an unknown state".into(),
            ));
        }
        if tile.batched {
            return self.forward_batch_head(states, &tile.items, &tile.hidden);
        }
        let mut out = Vec::with_capacity(tile.items.len());
        for (it, h) in tile.items.iter().zip(&tile.hidden) {
            let st = &mut *states[it.state];
            let logits = if it.want_logits {
                Some(self.logits_from_hidden(h, st)?)
            } else {
                None
            };
            st.tokens_processed += 1;
            out.push(logits);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_len_and_empty() {
        let s = LayerSlice {
            index: 0,
            layer_start: 2,
            layer_end: 5,
            weight_bytes: 9,
        };
        assert_eq!(s.len(), 3);
        assert!(!s.is_empty());
    }
}
