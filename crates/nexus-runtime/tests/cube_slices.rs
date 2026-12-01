// =============================================================================
// File: crates/nexus-runtime/tests/cube_slices.rs
// Purpose: Proves task RCR-1 of the Rubik's Cube runtime: running a model cut into layer slices, with several
//          sessions sitting at different slices at the same time, gives bit-identical logits to the ordinary
//          whole forward pass, for every native layer family (dense, sparse MoE, Mamba SSM, hybrid attention+SSM).
// Inputs/Outputs: Deterministic synthetic models compiled by `nexus_ollama` into a per-test scratch directory
//                 under CARGO_TARGET_TMPDIR (removed on drop). No network, no real weights.
// Security controls exercised: fail-closed validation of slice order, slice range, slice count and tile state
//   indices (CWE-20, CWE-125, CWE-664, CWE-400).
// Dependencies: `nexus_runtime`, `nexus_ollama` (synthetic fixture builders already used by other tests).
// =============================================================================

use nexus_ollama::{
    build_synthetic_hybrid_safetensors, build_synthetic_mamba_safetensors,
    build_synthetic_moe_safetensors, build_synthetic_transformer_gguf, compile_gguf,
    compile_safetensors, CompileOptions, QuantPolicy,
};
use nexus_runtime::{plan_layer_slices, BatchToken, InferenceState, LayerSlice, NexusEngine};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(1);

/// Per-test scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("cube_{label}_{}_{id}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn opts() -> CompileOptions {
    CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    }
}

/// Dense (GGUF), MoE, Mamba and hybrid synthetic models, compiled to `.nexus`.
fn models(dir: &Path) -> Vec<(&'static str, PathBuf)> {
    let dense_src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&dense_src).unwrap();
    let dense = dir.join("dense.nexus");
    compile_gguf(&dense_src, &dense, &opts()).unwrap();
    let mut out = vec![("dense", dense)];
    for (label, build) in [
        ("moe", build_synthetic_moe_safetensors as fn(&Path) -> _),
        ("mamba", build_synthetic_mamba_safetensors),
        ("hybrid", build_synthetic_hybrid_safetensors),
    ] {
        let src = dir.join(format!("{label}_st"));
        build(&src).unwrap();
        let p = dir.join(format!("{label}.nexus"));
        compile_safetensors(&src, &p, &opts()).unwrap();
        out.push((label, p));
    }
    out
}

fn bits(v: &[f32]) -> Vec<u32> {
    v.iter().map(|x| x.to_bits()).collect()
}

/// Reference: each session's tokens through the ordinary whole-model path, one token at a time.
fn reference(engine: &NexusEngine, seqs: &[Vec<u32>]) -> Vec<Vec<Vec<u32>>> {
    seqs.iter()
        .map(|seq| {
            let mut st = engine.new_state().unwrap();
            seq.iter()
                .enumerate()
                .map(|(pos, &t)| bits(&engine.forward_token(t, pos, &mut st).unwrap()))
                .collect()
        })
        .collect()
}

/// Runs every session's tokens through `plan`, one decode token per session per tile, with session k's tile
/// started k slices later than session 0's (the staggered Mode A ring of the spec), and returns the logits.
#[allow(clippy::needless_range_loop)] // `step` and `k` index several parallel vectors on purpose
fn staggered(engine: &NexusEngine, seqs: &[Vec<u32>], plan: &[LayerSlice]) -> Vec<Vec<Vec<u32>>> {
    let n = seqs.len();
    let mut states: Vec<InferenceState> = (0..n).map(|_| engine.new_state().unwrap()).collect();
    let mut out: Vec<Vec<Vec<u32>>> = vec![Vec::new(); n];
    let steps = seqs[0].len();
    for step in 0..steps {
        // One tile per session; tile k waits k ticks, so at a given tick the sessions sit at different slices.
        let mut tiles: Vec<Option<nexus_runtime::CubeTile>> = Vec::with_capacity(n);
        let mut cursor: Vec<usize> = vec![0; n];
        for k in 0..n {
            let refs: Vec<&mut InferenceState> = vec![&mut states[k]];
            let item = BatchToken {
                state: 0,
                token: seqs[k][step],
                pos: step,
                want_logits: true,
            };
            tiles.push(Some(engine.cube_begin(&refs, &[item]).unwrap()));
        }
        let mut tick = 0usize;
        while tiles.iter().any(|t| t.is_some()) {
            for k in 0..n {
                if tick < k || tiles[k].is_none() {
                    continue;
                }
                let mut refs: Vec<&mut InferenceState> = vec![&mut states[k]];
                let tile = tiles[k].as_mut().unwrap();
                engine
                    .cube_advance(&mut refs, tile, &plan[cursor[k]])
                    .unwrap();
                cursor[k] += 1;
                if tile.is_through() {
                    let t = tiles[k].take().unwrap();
                    let logits = engine.cube_finish(&mut refs, t).unwrap();
                    out[k].push(bits(logits[0].as_ref().unwrap()));
                }
            }
            tick += 1;
        }
    }
    out
}

/// RCR-1 core property: any slice count, any stagger, every layer family -> bit-identical logits.
#[test]
fn sliced_staggered_sessions_match_whole_pass_for_every_layer_family() {
    let scratch = Scratch::new("families");
    for (label, path) in models(scratch.path()) {
        let engine = NexusEngine::load(&path, Some(512)).unwrap();
        let layers = engine.manifest().layers.len();
        assert!(layers >= 2, "{label}: fixture needs at least two layers");
        let seqs: Vec<Vec<u32>> = vec![vec![4, 9, 3, 7], vec![5, 5, 2, 8], vec![6, 1, 10, 4]];
        let want = reference(&engine, &seqs);
        for n in 1..=layers {
            let plan = plan_layer_slices(&engine, n).unwrap();
            assert_eq!(plan.len(), n);
            assert_eq!(plan[0].layer_start, 0);
            assert_eq!(plan[n - 1].layer_end, layers);
            for w in plan.windows(2) {
                assert_eq!(
                    w[0].layer_end, w[1].layer_start,
                    "{label}: slices must be contiguous"
                );
            }
            let got = staggered(&engine, &seqs, &plan);
            assert_eq!(got, want, "{label}: {n} slices differ from the whole pass");
        }
    }
}

/// A multi-session tile (the batched weight pass, read once per slice for all sessions) through slices equals
/// `forward_batch` on the same items.
#[test]
fn sliced_multi_session_tile_matches_forward_batch() {
    let scratch = Scratch::new("batch");
    for (label, path) in models(scratch.path()) {
        let engine = NexusEngine::load(&path, Some(512)).unwrap();
        let layers = engine.manifest().layers.len();
        // Two sessions; session 0 gets a 3-token prefill chunk, session 1 one token.
        let items = [
            BatchToken {
                state: 0,
                token: 4,
                pos: 0,
                want_logits: false,
            },
            BatchToken {
                state: 0,
                token: 9,
                pos: 1,
                want_logits: false,
            },
            BatchToken {
                state: 0,
                token: 3,
                pos: 2,
                want_logits: true,
            },
            BatchToken {
                state: 1,
                token: 7,
                pos: 0,
                want_logits: true,
            },
        ];
        let mut a0 = engine.new_state().unwrap();
        let mut a1 = engine.new_state().unwrap();
        let want = engine
            .forward_batch(&mut [&mut a0, &mut a1], &items)
            .unwrap();
        for n in [1, layers] {
            let plan = plan_layer_slices(&engine, n).unwrap();
            let mut b0 = engine.new_state().unwrap();
            let mut b1 = engine.new_state().unwrap();
            let mut refs: Vec<&mut InferenceState> = vec![&mut b0, &mut b1];
            let mut tile = engine.cube_begin(&refs, &items).unwrap();
            for s in &plan {
                engine.cube_advance(&mut refs, &mut tile, s).unwrap();
            }
            let got = engine.cube_finish(&mut refs, tile).unwrap();
            assert_eq!(got.len(), want.len());
            for (g, w) in got.iter().zip(&want) {
                assert_eq!(
                    g.as_deref().map(bits),
                    w.as_deref().map(bits),
                    "{label}: {n} slices"
                );
            }
        }
    }
}

/// Fail-closed validation: bad slice counts, out-of-order slices, early finish, unknown states.
#[test]
fn slice_misuse_fails_closed() {
    let scratch = Scratch::new("misuse");
    let src = scratch.path().join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let path = scratch.path().join("dense.nexus");
    compile_gguf(&src, &path, &opts()).unwrap();
    let engine = NexusEngine::load(&path, Some(512)).unwrap();
    let layers = engine.manifest().layers.len();
    assert!(plan_layer_slices(&engine, 0).is_err());
    assert!(plan_layer_slices(&engine, layers + 1).is_err());

    let plan = plan_layer_slices(&engine, layers).unwrap();
    let mut st = engine.new_state().unwrap();
    let item = BatchToken {
        state: 0,
        token: 4,
        pos: 0,
        want_logits: true,
    };
    let mut refs: Vec<&mut InferenceState> = vec![&mut st];
    // Unknown state index and out-of-vocabulary token are refused at begin.
    assert!(engine
        .cube_begin(&refs, &[BatchToken { state: 1, ..item }])
        .is_err());
    assert!(engine
        .cube_begin(
            &refs,
            &[BatchToken {
                token: u32::MAX,
                ..item
            }]
        )
        .is_err());
    let mut tile = engine.cube_begin(&refs, &[item]).unwrap();
    // Skipping the first slice is refused; so is finishing early.
    assert!(engine.cube_advance(&mut refs, &mut tile, &plan[1]).is_err());
    assert!(engine.cube_finish(&mut refs, tile.clone()).is_err());
    engine.cube_advance(&mut refs, &mut tile, &plan[0]).unwrap();
    // Repeating a slice is refused (its KV append must not run twice).
    assert!(engine.cube_advance(&mut refs, &mut tile, &plan[0]).is_err());
    // A forged slice outside the model is refused.
    let forged = LayerSlice {
        index: 9,
        layer_start: 1,
        layer_end: layers + 5,
        weight_bytes: 0,
    };
    assert!(engine.cube_advance(&mut refs, &mut tile, &forged).is_err());
    for s in &plan[1..] {
        engine.cube_advance(&mut refs, &mut tile, s).unwrap();
    }
    assert!(engine.cube_finish(&mut refs, tile).unwrap()[0].is_some());
}

/// The plan balances weight bytes and covers every layer exactly once.
#[test]
fn slice_plan_covers_all_layers_with_byte_totals() {
    let scratch = Scratch::new("plan");
    let src = scratch.path().join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let path = scratch.path().join("dense.nexus");
    compile_gguf(&src, &path, &opts()).unwrap();
    let engine = NexusEngine::load(&path, Some(512)).unwrap();
    let layers = engine.manifest().layers.len();
    let whole = plan_layer_slices(&engine, 1).unwrap();
    assert_eq!(whole.len(), 1);
    assert!(whole[0].weight_bytes > 0);
    for n in 1..=layers {
        let plan = plan_layer_slices(&engine, n).unwrap();
        let sum: u64 = plan.iter().map(|s| s.weight_bytes).sum();
        assert_eq!(
            sum, whole[0].weight_bytes,
            "{n} slices must add up to the whole model"
        );
        assert!(plan.iter().all(|s| !s.is_empty()));
    }
}

fn argmax(v: &[f32]) -> u32 {
    let mut best = 0usize;
    for (i, x) in v.iter().enumerate() {
        if *x > v[best] {
            best = i;
        }
    }
    best as u32
}

/// Serial greedy decode: prompt prefill then `n` tokens, ordinary whole passes.
fn serial_greedy(engine: &NexusEngine, prompt: &[u32], n: usize) -> Vec<u32> {
    let mut st = engine.new_state().unwrap();
    let mut logits = Vec::new();
    for (pos, &t) in prompt.iter().enumerate() {
        logits = engine.forward_token(t, pos, &mut st).unwrap();
    }
    let mut out = Vec::new();
    let mut pos = prompt.len();
    for i in 0..n {
        let t = argmax(&logits);
        out.push(t);
        if i + 1 < n {
            logits = engine.forward_token(t, pos, &mut st).unwrap();
            pos += 1;
        }
    }
    out
}

/// RCR-2: the cube scheduler (both modes) drives several sessions of different lengths through a sliced model,
/// with all sessions at a slice run as one tile; greedy outputs equal serial runs.
#[test]
fn cube_scheduler_drives_sessions_to_the_same_greedy_output_as_serial_runs() {
    use nexus_runtime::{CubeConfig, CubeMode, CubeOutcome, CubeScheduler, CubeTile};
    use std::collections::BTreeMap;
    let scratch = Scratch::new("sched");
    for (label, path) in models(scratch.path()) {
        let engine = NexusEngine::load(&path, Some(512)).unwrap();
        let layers = engine.manifest().layers.len();
        let prompts: Vec<Vec<u32>> = vec![vec![4, 9, 3], vec![5], vec![6, 1, 10, 4, 2], vec![7, 7]];
        let gen = [3usize, 5, 2, 4];
        let want: Vec<Vec<u32>> = prompts
            .iter()
            .zip(gen)
            .map(|(p, n)| serial_greedy(&engine, p, n))
            .collect();
        for mode in [CubeMode::Ring, CubeMode::WorkStealing] {
            for slices in [1, layers] {
                let plan = plan_layer_slices(&engine, slices).unwrap();
                let mut sched = CubeScheduler::new(CubeConfig {
                    slices,
                    max_sessions: 3,
                    max_queued: 8,
                    max_per_slice: 8,
                    mode,
                })
                .unwrap();
                let mut states: Vec<InferenceState> = prompts
                    .iter()
                    .map(|_| engine.new_state().unwrap())
                    .collect();
                let mut pos: Vec<usize> = vec![0; prompts.len()];
                let mut next_tok: Vec<Option<u32>> = vec![None; prompts.len()];
                let mut out: Vec<Vec<u32>> = vec![Vec::new(); prompts.len()];
                for id in 0..prompts.len() as u64 {
                    sched.submit(id).unwrap();
                }
                // Tile in flight at each slice: (sessions, tile).
                let mut at: BTreeMap<usize, (Vec<u64>, CubeTile)> = BTreeMap::new();
                for _ in 0..10_000 {
                    if sched.is_idle() {
                        break;
                    }
                    let work = sched.tick().unwrap();
                    // Run the deepest slice first so a tile moving from s to s+1 is not overwritten.
                    let mut moved: BTreeMap<usize, (Vec<u64>, CubeTile)> = BTreeMap::new();
                    for w in work.iter().rev() {
                        let mut refs: Vec<&mut InferenceState> = states.iter_mut().collect();
                        let (ids, mut tile) = if w.slice == 0 {
                            // New tile: prefill the whole prompt, or the one sampled token.
                            let mut items = Vec::new();
                            for &id in &w.sessions {
                                let k = id as usize;
                                match next_tok[k] {
                                    None => {
                                        for (i, &t) in prompts[k].iter().enumerate() {
                                            items.push(BatchToken {
                                                state: k,
                                                token: t,
                                                pos: i,
                                                want_logits: i + 1 == prompts[k].len(),
                                            });
                                        }
                                    }
                                    Some(t) => items.push(BatchToken {
                                        state: k,
                                        token: t,
                                        pos: pos[k],
                                        want_logits: true,
                                    }),
                                }
                            }
                            (
                                w.sessions.clone(),
                                engine.cube_begin(&refs, &items).unwrap(),
                            )
                        } else {
                            let (ids, tile) =
                                at.remove(&(w.slice - 1)).expect("tile from previous slice");
                            assert_eq!(ids, w.sessions, "{label}: sessions moved together");
                            (ids, tile)
                        };
                        engine
                            .cube_advance(&mut refs, &mut tile, &plan[w.slice])
                            .unwrap();
                        if w.completes {
                            let items = tile.items().to_vec();
                            let logits = engine.cube_finish(&mut refs, tile).unwrap();
                            for (it, l) in items.iter().zip(logits) {
                                let Some(l) = l else { continue };
                                let k = it.state;
                                pos[k] = it.pos + 1;
                                let t = argmax(&l);
                                out[k].push(t);
                                next_tok[k] = Some(t);
                                let o = if out[k].len() == gen[k] {
                                    CubeOutcome::Finished
                                } else {
                                    CubeOutcome::Continue
                                };
                                sched.report(k as u64, o).unwrap();
                            }
                        } else {
                            moved.insert(w.slice, (ids, tile));
                        }
                    }
                    at = moved;
                }
                assert!(sched.is_idle(), "{label}: scheduler drained");
                assert_eq!(out, want, "{label} {mode:?} {slices} slices");
            }
        }
    }
}

/// RCR-15 (formats hand-off): models loaded directly from GGUF files and safetensors folders, with no `.nexus`
/// compile (NFL-1), take the same layer-range entry points: sliced passes equal their whole pass bit for bit.
#[test]
fn directly_loaded_models_slice_like_compiled_ones() {
    let scratch = Scratch::new("direct");
    let gguf = scratch.path().join("dense.gguf");
    build_synthetic_transformer_gguf(&gguf).unwrap();
    let mut sources = vec![("gguf-direct", gguf)];
    for (label, build) in [
        (
            "moe-st-direct",
            build_synthetic_moe_safetensors as fn(&Path) -> _,
        ),
        ("hybrid-st-direct", build_synthetic_hybrid_safetensors),
    ] {
        let d = scratch.path().join(label);
        build(&d).unwrap();
        sources.push((label, d));
    }
    for (label, src) in sources {
        let engine = NexusEngine::load(&src, Some(512)).unwrap();
        assert!(
            engine.manifest().source.format.ends_with("-direct"),
            "{label}: not loaded directly ({})",
            engine.manifest().source.format
        );
        let layers = engine.manifest().layers.len();
        let seqs: Vec<Vec<u32>> = vec![vec![4, 9, 3, 7], vec![5, 5, 2, 8]];
        let want = reference(&engine, &seqs);
        for n in [1, layers] {
            let plan = plan_layer_slices(&engine, n).unwrap();
            assert_eq!(
                staggered(&engine, &seqs, &plan),
                want,
                "{label}: {n} slices"
            );
        }
    }
}

/// RCR-3 part 2: an embedding block (an image's soft tokens) run through the model in layer slices gives the
/// same logits, and leaves the same state for the next token, as one whole `forward_embeddings_block`, causal and
/// bidirectional, on a plain and a Gemma 2 style model.
#[test]
fn embedding_blocks_slice_like_whole_blocks() {
    let scratch = Scratch::new("embslices");
    let dense_src = scratch.path().join("dense.gguf");
    build_synthetic_transformer_gguf(&dense_src).unwrap();
    let gemma_src = scratch.path().join("gemma2.gguf");
    nexus_ollama::build_synthetic_variant_gguf(&gemma_src, "gemma2").unwrap();
    for src in [dense_src, gemma_src] {
        let engine = NexusEngine::load(&src, Some(512)).unwrap();
        let hs = engine.manifest().architecture.hidden_size;
        let layers = engine.manifest().layers.len();
        // Deterministic image-like vectors, preceded by two text tokens.
        let block: Vec<Vec<f32>> = (0..5)
            .map(|i| {
                (0..hs)
                    .map(|j| (((i * 31 + j * 7) % 13) as f32 - 6.0) * 0.05)
                    .collect()
            })
            .collect();
        for bidirectional in [false, true] {
            let mut a = engine.new_state().unwrap();
            engine.forward_token(4, 0, &mut a).unwrap();
            engine.forward_token(9, 1, &mut a).unwrap();
            let want = engine
                .forward_embeddings_block(&block, 2, &mut a, bidirectional)
                .unwrap();
            let want_next = engine.forward_token(3, 7, &mut a).unwrap();
            for n in [1, layers] {
                let plan = plan_layer_slices(&engine, n).unwrap();
                let mut b = engine.new_state().unwrap();
                engine.forward_token(4, 0, &mut b).unwrap();
                engine.forward_token(9, 1, &mut b).unwrap();
                let mut hidden = block.clone();
                for s in &plan {
                    engine
                        .embeddings_block_layers(
                            &mut hidden,
                            2,
                            &mut b,
                            bidirectional,
                            s.layer_start..s.layer_end,
                        )
                        .unwrap();
                }
                let got = engine.finish_embeddings_block(&hidden, &mut b).unwrap();
                assert_eq!(
                    bits(&got),
                    bits(&want),
                    "{src:?} bidi={bidirectional} {n} slices"
                );
                assert_eq!(b.tokens_processed, a.tokens_processed - 1);
                let got_next = engine.forward_token(3, 7, &mut b).unwrap();
                assert_eq!(
                    bits(&got_next),
                    bits(&want_next),
                    "{src:?} next token, {n} slices"
                );
            }
        }
        // Misuse fails closed: empty or out-of-range layers, empty block, wrong width, non-finite values.
        let mut s = engine.new_state().unwrap();
        let mut h = block.clone();
        assert!(engine
            .embeddings_block_layers(&mut h, 0, &mut s, true, 0..0)
            .is_err());
        assert!(engine
            .embeddings_block_layers(&mut h, 0, &mut s, true, 0..layers + 1)
            .is_err());
        assert!(engine
            .embeddings_block_layers(&mut [], 0, &mut s, true, 0..1)
            .is_err());
        let mut narrow = vec![vec![0.0f32; hs - 1]];
        assert!(engine
            .embeddings_block_layers(&mut narrow, 0, &mut s, true, 0..1)
            .is_err());
        let mut nan = vec![vec![f32::NAN; hs]];
        assert!(engine
            .embeddings_block_layers(&mut nan, 0, &mut s, true, 0..1)
            .is_err());
        assert!(engine.finish_embeddings_block(&[], &mut s).is_err());
    }
}
