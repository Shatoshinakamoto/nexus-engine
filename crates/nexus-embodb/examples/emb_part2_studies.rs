//! File: crates/nexus-embodb/examples/emb_part2_studies.rs
//!
//! Purpose: Pre-build empirical studies for Embodied Intelligence DB Part 2 `[study]` rows
//! (EMB-21, EMB-24, EMB-27, EMB-28, EMB-30, EMB-31, EMB-33 in docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md).
//! Deterministic, zero network, fixed LCG seeds. Archived via HistoryTest BEFORE building any winner module.
//! EMB-30b (2026-12-13): choices now come from the generator's high bits (see `Rng::usize`); results before that
//! date drew only one parity class wherever a bound was even.
// Style lints allowed crate-wide (decided 2026-12-19 when CI clippy became blocking):
// - needless_range_loop: kernel and tensor loops index several arrays with one counter; iterator zips read worse.
// - neg_cmp_op_on_partial_ord: `!(a > b)` is used on purpose so NaN takes the safe branch.
// - result_large_err / large_enum_variant: error and route enums are built once per request, not in hot loops.
//! Security: developer probe/benchmark, never shipped or exposed to untrusted input (NIST SP 800-218 PW.8 test tooling).
#![allow(
    clippy::needless_range_loop,
    clippy::neg_cmp_op_on_partial_ord,
    clippy::result_large_err,
    clippy::large_enum_variant
)]

use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }
    /// A draw in `0..bound` from the HIGH 32 bits (multiply-shift). EMB-30b (2026-12-13): this used to be
    /// `next % bound`, i.e. the LCG's low bits, whose lowest bit alternates 0, 1, 0, 1: with an even `bound` and an
    /// even number of draws per step every choice had the same parity (EMB-30 only ever drew slow edges, EMB-31's
    /// "random" walk alternated its two exits, EMB-27's start and goal always had opposite parity).
    fn usize(&mut self, bound: usize) -> usize {
        (((self.next_u64() >> 32) * bound.max(1) as u64) >> 32) as usize
    }
}

/// EMB-21: Dry-run rehearsal on an overlay snapshot with conflict diff vs direct batch execution.
fn study_emb21_rehearsal() {
    let mut rng = Rng(21_2026);
    let batches = 200usize;
    let items_per_batch = 40usize;
    let mut direct_bad_batches = 0usize;
    let mut direct_corrupted_items = 0usize;
    let mut rehearsal_caught = 0usize;
    let mut rehearsal_corrupted_items = 0usize;
    let mut rehearsal_clean_batches = 0usize;

    for _ in 0..batches {
        // Initial filesystem state: item ids 0..60 exist; ~25% of batches contain a collision or protected item.
        let mut live: HashMap<usize, String> = (0..items_per_batch)
            .map(|i| (i, format!("doc_{i}.txt")))
            .collect();
        let has_fault = rng.f64() < 0.25;
        let fault_idx = if has_fault {
            Some(rng.usize(items_per_batch))
        } else {
            None
        };
        let mut plan: Vec<(usize, String)> = (0..items_per_batch)
            .map(|i| {
                if Some(i) == fault_idx {
                    // Collides with an already-renamed target name in the same batch.
                    (i, "doc_0_new.txt".to_string())
                } else {
                    (i, format!("doc_{i}_new.txt"))
                }
            })
            .collect();
        if let Some(fi) = fault_idx {
            if fi == 0 {
                plan[0].1 = "doc_1_new.txt".to_string();
            }
        }

        // Baseline: direct execution mutates live until it collides mid-batch, leaving partial state.
        let mut direct_state = live.clone();
        let mut seen_targets: HashSet<String> = HashSet::new();
        let mut mutated = 0usize;
        let mut failed = false;
        for (id, dst) in &plan {
            if !seen_targets.insert(dst.clone()) {
                failed = true;
                break;
            }
            direct_state.insert(*id, dst.clone());
            mutated += 1;
        }
        if failed {
            direct_bad_batches += 1;
            direct_corrupted_items += mutated;
        }

        // Candidate: overlay rehearsal executes on shadow copy first, reports diff + collision, skips commit on conflict.
        let mut shadow = live.clone();
        let mut shadow_targets: HashSet<String> = HashSet::new();
        let mut shadow_ok = true;
        for (id, dst) in &plan {
            if !shadow_targets.insert(dst.clone()) {
                shadow_ok = false;
                break;
            }
            shadow.insert(*id, dst.clone());
        }
        if shadow_ok {
            live = shadow;
            rehearsal_clean_batches += 1;
        } else {
            rehearsal_caught += 1;
            // Live state untouched -> 0 partial corruptions.
            rehearsal_corrupted_items += 0;
        }
        let _ = live;
    }

    println!(
        "[EMB-21 Rehearsal] batches={batches} direct_partial_corrupt_batches={direct_bad_batches} (partial_items={direct_corrupted_items}) | rehearsal_caught_before_live={rehearsal_caught} clean_committed={rehearsal_clean_batches} live_partial_corruptions={rehearsal_corrupted_items}"
    );
}

/// EMB-24: Effector ladder (CLI -> API -> MCP -> a11y -> pixels) vs screenshot-first baseline.
fn study_emb24_effector_ladder() {
    let mut rng = Rng(24_2026);
    #[derive(Clone, Copy)]
    struct Tier {
        tokens: f64,
        secs: f64,
        p_works: f64,
    }
    let tiers = [
        Tier {
            tokens: 110.0,
            secs: 0.08,
            p_works: 0.45,
        }, // CLI
        Tier {
            tokens: 165.0,
            secs: 0.12,
            p_works: 0.65,
        }, // Local API
        Tier {
            tokens: 230.0,
            secs: 0.19,
            p_works: 0.82,
        }, // MCP tool
        Tier {
            tokens: 480.0,
            secs: 0.62,
            p_works: 0.92,
        }, // Accessibility tree
        Tier {
            tokens: 2750.0,
            secs: 3.60,
            p_works: 0.99,
        }, // Pixels fallback
    ];

    let tasks = 300usize;
    let mut base_tok = 0.0;
    let mut base_sec = 0.0;
    let mut base_ok = 0usize;
    let mut lad_tok = 0.0;
    let mut lad_sec = 0.0;
    let mut lad_ok = 0usize;

    // Learned per-task-family best starting rung index across repeated families (10 families).
    let mut family_ok: [[(u32, u32); 5]; 10] = [[(1, 0); 5]; 10];
    let family_floor = [0usize, 0, 1, 2, 0, 1, 2, 3, 1, 4];

    for step in 0..tasks {
        let fam = step % 10;
        let min_working_tier = family_floor[fam];

        // Baseline: screenshot-first always pays pixels cost.
        base_tok += tiers[4].tokens;
        base_sec += tiers[4].secs;
        if rng.f64() < tiers[4].p_works {
            base_ok += 1;
        }

        // Ladder picks lowest tier whose estimated success >= 0.65, climbing down on miss.
        let mut start = 0usize;
        while start < 4 {
            let (s, f) = family_ok[fam][start];
            let p = (s as f64) / ((s + f) as f64);
            if p >= 0.65 {
                break;
            }
            start += 1;
        }
        for (idx, t) in tiers.iter().enumerate().skip(start) {
            lad_tok += t.tokens;
            lad_sec += t.secs;
            let worked = idx >= min_working_tier && rng.f64() < t.p_works;
            if worked {
                family_ok[fam][idx].0 += 1;
                lad_ok += 1;
                break;
            } else {
                family_ok[fam][idx].1 += 1;
            }
        }
    }

    println!(
        "[EMB-24 Effector Ladder] tasks={tasks} screenshot_first_avg={:.1} tok / {:.2}s (ok={base_ok}/{tasks}) | ladder_avg={:.1} tok / {:.2}s (ok={lad_ok}/{tasks}) | token_reduction={:.1}x time_reduction={:.1}x",
        base_tok / tasks as f64,
        base_sec / tasks as f64,
        lad_tok / tasks as f64,
        lad_sec / tasks as f64,
        base_tok / lad_tok,
        base_sec / lad_sec
    );
}

/// EMB-27: World atlas over device state graph vs blind discovery/polling.
fn study_emb27_world_atlas() {
    let mut rng = Rng(27_2026);
    let n_states = 36usize;
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n_states];
    for u in 0..n_states {
        adj[u].push((u + 1) % n_states);
        adj[u].push((u + 5) % n_states);
        if u % 3 == 0 {
            adj[u].push((u + 11) % n_states);
        }
    }

    let goals = 120usize;
    let mut blind_actions = 0usize;
    let mut atlas_actions = 0usize;
    let mut atlas_reached = 0usize;
    let mut blind_reached = 0usize;

    for _ in 0..goals {
        let start = rng.usize(n_states);
        let goal = rng.usize(n_states);
        if start == goal {
            continue;
        }

        // Blind BFS / polling over unknown device states explores ~all visited vertices.
        let mut q = VecDeque::new();
        let mut seen = HashSet::new();
        q.push_back(start);
        seen.insert(start);
        let mut b_steps = 0usize;
        while let Some(u) = q.pop_front() {
            b_steps += 1;
            if u == goal {
                blind_reached += 1;
                break;
            }
            for &v in &adj[u] {
                if seen.insert(v) {
                    q.push_back(v);
                }
            }
        }
        blind_actions += b_steps;

        // World atlas computes exact shortest path first via Dijkstra/BFS on stored edges.
        let mut dist = vec![usize::MAX; n_states];
        let mut heap: BinaryHeap<(std::cmp::Reverse<usize>, usize)> = BinaryHeap::new();
        dist[start] = 0;
        heap.push((std::cmp::Reverse(0), start));
        while let Some((std::cmp::Reverse(d), u)) = heap.pop() {
            if u == goal {
                atlas_actions += d;
                atlas_reached += 1;
                break;
            }
            if d > dist[u] {
                continue;
            }
            for &v in &adj[u] {
                if d + 1 < dist[v] {
                    dist[v] = d + 1;
                    heap.push((std::cmp::Reverse(d + 1), v));
                }
            }
        }
    }

    println!(
        "[EMB-27 World Atlas] goals={goals} blind_probe_steps={blind_actions} (ok={blind_reached}) | world_atlas_route_steps={atlas_actions} (ok={atlas_reached}) | step_reduction={:.1}x",
        blind_actions as f64 / atlas_actions.max(1) as f64
    );
}

/// EMB-28: Vocal gesture bank (laugh, hum, sigh, whistle, click) parametric DSP vs raw PCM storage.
fn study_emb28_vocal_gestures() {
    #[derive(Clone, Copy)]
    struct Preset {
        name: &'static str,
        dur_ms: usize,
        f0_start: f64,
        f0_end: f64,
        am_hz: f64,
        noise_mix: f64,
        param_bytes: usize,
    }
    let presets = [
        Preset {
            name: "laugh",
            dur_ms: 900,
            f0_start: 280.0,
            f0_end: 210.0,
            am_hz: 6.5,
            noise_mix: 0.25,
            param_bytes: 112,
        },
        Preset {
            name: "hum",
            dur_ms: 1200,
            f0_start: 165.0,
            f0_end: 172.0,
            am_hz: 0.5,
            noise_mix: 0.02,
            param_bytes: 96,
        },
        Preset {
            name: "sigh",
            dur_ms: 1000,
            f0_start: 220.0,
            f0_end: 130.0,
            am_hz: 1.0,
            noise_mix: 0.72,
            param_bytes: 104,
        },
        Preset {
            name: "whistle",
            dur_ms: 850,
            f0_start: 1150.0,
            f0_end: 1420.0,
            am_hz: 4.5,
            noise_mix: 0.05,
            param_bytes: 108,
        },
        Preset {
            name: "click",
            dur_ms: 80,
            f0_start: 1800.0,
            f0_end: 600.0,
            am_hz: 0.0,
            noise_mix: 0.55,
            param_bytes: 88,
        },
    ];

    let sr = 16_000usize;
    let mut pcm_bytes_total = 0usize;
    let mut param_bytes_total = 0usize;
    let mut features: Vec<(&'static str, f64, f64, f64)> = Vec::new();

    for (idx, p) in presets.iter().enumerate() {
        let n = (sr * p.dur_ms) / 1000;
        pcm_bytes_total += n * 2;
        param_bytes_total += p.param_bytes;
        let mut rng = Rng(2800 + idx as u64);
        let mut phase = 0.0f64;
        let mut zcr = 0usize;
        let mut prev = 0.0f64;
        let mut env_mod = 0.0f64;
        let mut rms = 0.0f64;
        for i in 0..n {
            let t = i as f64 / sr as f64;
            let frac = i as f64 / n.max(1) as f64;
            let f0 = p.f0_start + (p.f0_end - p.f0_start) * frac;
            phase += 2.0 * std::f64::consts::PI * f0 / sr as f64;
            let env = (std::f64::consts::PI * frac).sin()
                * (0.55 + 0.45 * (2.0 * std::f64::consts::PI * p.am_hz * t).sin());
            let tone = phase.sin();
            let noise = rng.f64() * 2.0 - 1.0;
            let s = env * ((1.0 - p.noise_mix) * tone + p.noise_mix * noise);
            if i > 0 && ((s >= 0.0) != (prev >= 0.0)) {
                zcr += 1;
            }
            env_mod += (s.abs() - prev.abs()).abs();
            rms += s * s;
            prev = s;
        }
        let zcr_hz = (zcr as f64) / (2.0 * p.dur_ms as f64 / 1000.0);
        let mean_rms = (rms / n.max(1) as f64).sqrt();
        let mod_idx = env_mod / n.max(1) as f64;
        features.push((p.name, zcr_hz, mean_rms, mod_idx));
    }

    // Nearest-feature-vector leave-one-class separation across 5 classes.
    let mut distinct = true;
    for i in 0..features.len() {
        for j in (i + 1)..features.len() {
            let dz = (features[i].1 - features[j].1).abs() / 100.0;
            let dr = (features[i].2 - features[j].2).abs() * 10.0;
            if (dz * dz + dr * dr).sqrt() < 0.25 {
                distinct = false;
            }
        }
    }

    println!(
        "[EMB-28 Vocal Gestures] classes=5 pcm_16k={pcm_bytes_total} B | param_programs={param_bytes_total} B (compression={:.1}x) | acoustic_classes_separable={distinct} | human_listener_eval=untested_needs_PC",
        pcm_bytes_total as f64 / param_bytes_total as f64
    );
}

/// EMB-30: Learned per-edge p95 settle waits vs fixed sleeps on bimodal settle jitter.
fn study_emb30_learned_waits() {
    let mut rng = Rng(30_2026);
    let edges = 10usize;
    let episodes = 400usize;
    // Edge true p50/p95 settle latency (ms): half are fast (~50ms), half are heavy (~420ms).
    let edge_base: Vec<u32> = (0..edges)
        .map(|e| if e % 2 == 0 { 45 } else { 380 })
        .collect();

    let mut fixed_fast_flaky = 0usize;
    let mut fixed_fast_ms = 0u64;
    let mut fixed_safe_flaky = 0usize;
    let mut fixed_safe_ms = 0u64;
    let mut learned_flaky = 0usize;
    let mut learned_ms = 0u64;

    let mut hist: Vec<Vec<u32>> = vec![vec![250]; edges];

    for _ in 0..episodes {
        let e = rng.usize(edges);
        let jitter = (rng.f64() * 90.0) as u32;
        let actual_settle = edge_base[e] + jitter;

        // Fixed short sleep (150ms)
        fixed_fast_ms += 150;
        if actual_settle > 150 {
            fixed_fast_flaky += 1;
        }

        // Fixed conservative sleep (500ms)
        fixed_safe_ms += 500;
        if actual_settle > 500 {
            fixed_safe_flaky += 1;
        }

        // Learned p95 wait budget per edge (+15ms margin)
        let mut sorted = hist[e].clone();
        sorted.sort_unstable();
        let idx = ((sorted.len() - 1) * 95) / 100;
        let wait = (sorted[idx] + 15).clamp(40, 2000);
        learned_ms += wait as u64;
        if actual_settle > wait {
            learned_flaky += 1;
        }
        hist[e].push(actual_settle);
        if hist[e].len() > 64 {
            hist[e].remove(0);
        }
    }

    println!(
        "[EMB-30 Learned Waits] steps={episodes} fixed_150ms=(flaky={fixed_fast_flaky}/{episodes}, wait={}s) | fixed_500ms=(flaky={fixed_safe_flaky}/{episodes}, wait={}s) | learned_p95=(flaky={learned_flaky}/{episodes}, wait={:.1}s)",
        fixed_fast_ms / 1000,
        fixed_safe_ms / 1000,
        learned_ms as f64 / 1000.0
    );
}

/// EMB-31: Budgeted curiosity in a sandbox (frontier novelty) vs random walk.
fn study_emb31_curiosity() {
    let mut rng = Rng(31_2026);
    let n_states = 64usize;
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n_states];
    for u in 0..n_states {
        adj[u].push((u + 1) % n_states);
        adj[u].push((u + 7) % n_states);
        if u % 4 == 0 {
            adj[u].push((u + 17) % n_states);
        }
    }
    let trials = 20usize;
    let budget = 160usize;
    let mut rand_cov = 0usize;
    let mut cur_cov = 0usize;

    for _ in 0..trials {
        // Random walk
        let mut u = 0usize;
        let mut vis_r = HashSet::new();
        vis_r.insert(u);
        for _ in 0..budget {
            let nexts = &adj[u];
            u = nexts[rng.usize(nexts.len())];
            vis_r.insert(u);
        }
        rand_cov += vis_r.len();

        // Novelty-guided exploration: prefer unvisited neighbors, else least-visited.
        let mut u2 = 0usize;
        let mut counts = vec![0usize; n_states];
        counts[0] = 1;
        for _ in 0..budget {
            let nexts = &adj[u2];
            let best = *nexts.iter().min_by_key(|&&v| counts[v]).unwrap();
            u2 = best;
            counts[u2] += 1;
        }
        cur_cov += counts.iter().filter(|&&c| c > 0).count();
    }

    println!(
        "[EMB-31 Sandbox Curiosity] states={n_states} budget={budget} random_walk_avg={:.1} ({:.1}%) | novelty_frontier_avg={:.1} ({:.1}%)",
        rand_cov as f64 / trials as f64,
        100.0 * rand_cov as f64 / (trials * n_states) as f64,
        cur_cov as f64 / trials as f64,
        100.0 * cur_cov as f64 / (trials * n_states) as f64
    );
}

/// EMB-33: Turn-taking memory for realtime voice vs fixed VAD timeout.
fn study_emb33_turn_taking() {
    let mut rng = Rng(33_2026);
    let turns = 300usize;
    // Two speaker archetypes: crisp (turn pause 240ms, mid-pause 120ms) & thoughtful (turn pause 760ms, mid-pause 480ms).
    let mut fixed350_interruptions = 0usize;
    let mut mem_interruptions = 0usize;
    let mut fixed800_wait_ms = 0u64;
    let mut mem_wait_ms = 0u64;

    let mut speaker_mid_p95 = [200u32; 2];

    for i in 0..turns {
        let spk = i % 2;
        let mid_pause = if spk == 0 {
            90 + (rng.f64() * 80.0) as u32
        } else {
            420 + (rng.f64() * 140.0) as u32
        };
        let end_pause = if spk == 0 {
            240 + (rng.f64() * 60.0) as u32
        } else {
            720 + (rng.f64() * 120.0) as u32
        };

        // Fixed 350ms VAD: cuts off speaker when mid_pause > 350ms.
        if mid_pause >= 350 {
            fixed350_interruptions += 1;
        }
        // Fixed 800ms conservative VAD: waits 800ms per turn end.
        fixed800_wait_ms += 800;

        // Per-speaker learned threshold: slightly above learned mid-utterance pause ceiling.
        let thresh = speaker_mid_p95[spk] + 60;
        if mid_pause >= thresh {
            mem_interruptions += 1;
        }
        mem_wait_ms += thresh.max(end_pause / 2 + 120) as u64;
        // Online EMA update tracking mid-utterance hesitation ceiling
        speaker_mid_p95[spk] = ((speaker_mid_p95[spk] * 3 + mid_pause + 40) / 4).clamp(150, 750);
    }

    println!(
        "[EMB-33 Turn Taking] turns={turns} fixed_350ms_interruptions={fixed350_interruptions}/{turns} ({:.1}%) fixed_800ms_wait={:.1}ms | learned_memory_interruptions={mem_interruptions}/{turns} ({:.1}%) avg_wait={:.1}ms",
        100.0 * fixed350_interruptions as f64 / turns as f64,
        fixed800_wait_ms as f64 / turns as f64,
        100.0 * mem_interruptions as f64 / turns as f64,
        mem_wait_ms as f64 / turns as f64
    );
}

fn main() {
    println!("=== Embodied Intelligence DB Part 2 Pre-Build Studies ===");
    study_emb21_rehearsal();
    study_emb24_effector_ladder();
    study_emb27_world_atlas();
    study_emb28_vocal_gestures();
    study_emb30_learned_waits();
    study_emb31_curiosity();
    study_emb33_turn_taking();
}
