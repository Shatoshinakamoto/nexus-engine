// =============================================================================
// Security references in this file: CWE-400, CWE-770, CWE-362 (cited in the comments below).
//
// shared_prefix_attn_lab.rs — does Hydragen-style shared-prefix attention pay on CPU? (RTM-10)
// =============================================================================
//
// Purpose: RTM-10 proposes that chats forked from one long prefix (a shared system prompt or
//          document) compute their prefix attention ONCE per step: stack every session's query
//          heads, read the prefix K/V once, then merge with each session's own suffix by
//          log-sum-exp (LSE). The owner's rule (2026-12-06) is to build only what a benchmark
//          shows to be faster, so this lab measures it before any engine change.
//
//          Baseline: each session owns a copy of the prefix KV (as the engine's per-session
//          KvLayerCache does today) and attends over prefix + suffix in one softmax, with its
//          group's query heads stacked per KV head (the best per-session form).
//          Shared:   one prefix KV; per KV head, all sessions' queries are stacked over the prefix;
//          each session's suffix is attended separately; the two parts are merged by LSE.
//
// Usage:   cargo run --release -p nexus-runtime --example shared_prefix_attn_lab -- \
//              [--sessions 8] [--prefix 4096] [--suffix 64] [--layers 24] [--threads N] [--reps 5]
//          Defaults model Qwen2.5 0.5B attention (14 query heads, 2 KV heads, head_dim 64).
//
// Inputs:  numeric flags only (range-checked). Outputs: timings and the max difference between the
//          two methods on stdout (JSON with --json).
// Security: CWE-400 / CWE-770: every size is clamped (sessions <= 64, prefix <= 32768, suffix <=
//          4096, layers <= 64, threads <= 64) and the total KV allocation is capped at 4 GiB; scoped
//          threads write disjoint outputs (CWE-362). Synthetic data only; no files, no network.
// Dependencies: std only. Removal: delete this file (examples are not part of the product).
// =============================================================================

use std::time::Instant;

/// Deterministic pseudo-random f32 in [-1, 1) (xorshift; data, not security).
fn fill(buf: &mut [f32], seed: &mut u64) {
    for x in buf.iter_mut() {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *x = ((*seed >> 40) as f32 / (1u64 << 24) as f32) * 2.0 - 1.0;
    }
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    // 8 accumulators so the compiler vectorizes it; same order in both methods.
    let mut acc = [0.0f32; 8];
    let chunks = a.len() / 8;
    for c in 0..chunks {
        for l in 0..8 {
            acc[l] += a[c * 8 + l] * b[c * 8 + l];
        }
    }
    let mut s = ((acc[0] + acc[4]) + (acc[1] + acc[5])) + ((acc[2] + acc[6]) + (acc[3] + acc[7]));
    for i in chunks * 8..a.len() {
        s += a[i] * b[i];
    }
    s
}

/// Attention of `m` stacked queries over `len` keys/values (row-major `len x d`).
/// Writes un-normalised outputs `m x d`, and per query the max score and the sum of exp.
#[allow(clippy::too_many_arguments)]
fn attend_part(
    q: &[f32],
    m: usize,
    k: &[f32],
    v: &[f32],
    len: usize,
    d: usize,
    scale: f32,
    scores: &mut Vec<f32>,
    out: &mut [f32],
    mx: &mut [f32],
    sum: &mut [f32],
) {
    scores.clear();
    scores.resize(m * len, 0.0);
    // One pass over K: every key row is read once for all m queries (the point of stacking).
    for j in 0..len {
        let kr = &k[j * d..(j + 1) * d];
        for i in 0..m {
            scores[i * len + j] = dot(&q[i * d..(i + 1) * d], kr) * scale;
        }
    }
    for i in 0..m {
        let row = &mut scores[i * len..(i + 1) * len];
        let mut best = f32::NEG_INFINITY;
        for &s in row.iter() {
            best = best.max(s);
        }
        let mut z = 0.0f32;
        for s in row.iter_mut() {
            *s = (*s - best).exp();
            z += *s;
        }
        mx[i] = best;
        sum[i] = z;
    }
    out[..m * d].iter_mut().for_each(|x| *x = 0.0);
    // One pass over V, again shared by all m queries.
    for j in 0..len {
        let vr = &v[j * d..(j + 1) * d];
        for i in 0..m {
            let p = scores[i * len + j];
            let o = &mut out[i * d..(i + 1) * d];
            for t in 0..d {
                o[t] += p * vr[t];
            }
        }
    }
}

struct Cfg {
    sessions: usize,
    prefix: usize,
    suffix: usize,
    layers: usize,
    n_q: usize,
    n_kv: usize,
    d: usize,
    threads: usize,
    reps: usize,
}

/// Per layer: one (shared) prefix KV, per-session prefix copies, per-session suffix KV, queries.
struct Data {
    prefix_k: Vec<Vec<f32>>, // [layer] -> n_kv * prefix * d
    prefix_v: Vec<Vec<f32>>,
    copies_k: Vec<Vec<Vec<f32>>>, // [layer][session]
    copies_v: Vec<Vec<Vec<f32>>>,
    suffix_k: Vec<Vec<Vec<f32>>>, // [layer][session] -> n_kv * suffix * d
    suffix_v: Vec<Vec<Vec<f32>>>,
    q: Vec<Vec<Vec<f32>>>, // [layer][session] -> n_q * d
}

fn build(c: &Cfg) -> Data {
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let (pk, sk) = (c.n_kv * c.prefix * c.d, c.n_kv * c.suffix * c.d);
    let mut d = Data {
        prefix_k: vec![],
        prefix_v: vec![],
        copies_k: vec![],
        copies_v: vec![],
        suffix_k: vec![],
        suffix_v: vec![],
        q: vec![],
    };
    for _ in 0..c.layers {
        let mut k = vec![0.0; pk];
        let mut v = vec![0.0; pk];
        fill(&mut k, &mut seed);
        fill(&mut v, &mut seed);
        let mut sks = vec![];
        let mut svs = vec![];
        let mut qs = vec![];
        let (mut ck, mut cv) = (vec![], vec![]);
        for _ in 0..c.sessions {
            let mut a = vec![0.0; sk];
            let mut b = vec![0.0; sk];
            let mut q = vec![0.0; c.n_q * c.d];
            fill(&mut a, &mut seed);
            fill(&mut b, &mut seed);
            fill(&mut q, &mut seed);
            // Each session's own cache, as today: per KV head one contiguous [prefix | suffix] run, a real
            // separate allocation holding a copy of the shared prefix.
            let (mut fk, mut fv) = (
                Vec::with_capacity(c.n_kv * (c.prefix + c.suffix) * c.d),
                Vec::new(),
            );
            for h in 0..c.n_kv {
                fk.extend_from_slice(&k[h * c.prefix * c.d..(h + 1) * c.prefix * c.d]);
                fk.extend_from_slice(&a[h * c.suffix * c.d..(h + 1) * c.suffix * c.d]);
                fv.extend_from_slice(&v[h * c.prefix * c.d..(h + 1) * c.prefix * c.d]);
                fv.extend_from_slice(&b[h * c.suffix * c.d..(h + 1) * c.suffix * c.d]);
            }
            ck.push(fk);
            cv.push(fv);
            sks.push(a);
            svs.push(b);
            qs.push(q);
        }
        d.copies_k.push(ck);
        d.copies_v.push(cv);
        d.prefix_k.push(k);
        d.prefix_v.push(v);
        d.suffix_k.push(sks);
        d.suffix_v.push(svs);
        d.q.push(qs);
    }
    d
}

/// Baseline for one layer: per session, per KV head, the group's queries over [own prefix copy | suffix].
fn baseline_layer(c: &Cfg, d: &Data, l: usize, out: &mut [Vec<f32>]) {
    let g = c.n_q / c.n_kv;
    let len = c.prefix + c.suffix;
    let scale = 1.0 / (c.d as f32).sqrt();
    let work: Vec<(usize, usize)> = (0..c.sessions)
        .flat_map(|s| (0..c.n_kv).map(move |h| (s, h)))
        .collect();
    let per = work.len().div_ceil(c.threads);
    let results: Vec<Vec<(usize, usize, Vec<f32>)>> = std::thread::scope(|sc| {
        let hs: Vec<_> = work
            .chunks(per.max(1))
            .map(|chunk| {
                sc.spawn(move || {
                    let mut res = vec![];
                    let mut scores = vec![];
                    for &(s, h) in chunk {
                        // This session's own contiguous [prefix | suffix] for head h.
                        let kk = &d.copies_k[l][s][h * len * c.d..(h + 1) * len * c.d];
                        let vv = &d.copies_v[l][s][h * len * c.d..(h + 1) * len * c.d];
                        let q = &d.q[l][s][h * g * c.d..(h + 1) * g * c.d];
                        let mut o = vec![0.0f32; g * c.d];
                        let (mut mx, mut sm) = (vec![0.0; g], vec![0.0; g]);
                        attend_part(
                            q,
                            g,
                            kk,
                            vv,
                            len,
                            c.d,
                            scale,
                            &mut scores,
                            &mut o,
                            &mut mx,
                            &mut sm,
                        );
                        for i in 0..g {
                            for t in 0..c.d {
                                o[i * c.d + t] /= sm[i];
                            }
                        }
                        res.push((s, h, o));
                    }
                    res
                })
            })
            .collect();
        hs.into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    for (s, h, o) in results.into_iter().flatten() {
        out[s][h * g * c.d..(h + 1) * g * c.d].copy_from_slice(&o);
    }
}

/// Shared for one layer: per KV head, all sessions' group queries stacked over the one prefix; suffix per
/// session; LSE merge.
fn shared_layer(c: &Cfg, d: &Data, l: usize, out: &mut [Vec<f32>]) {
    let g = c.n_q / c.n_kv;
    let m = c.sessions * g;
    let scale = 1.0 / (c.d as f32).sqrt();
    // Split work over KV heads and, inside a head, over query blocks so all threads are busy.
    let blocks = c.threads.div_ceil(c.n_kv).max(1);
    let qb = m.div_ceil(blocks);
    let work: Vec<(usize, usize)> = (0..c.n_kv)
        .flat_map(|h| (0..blocks).map(move |b| (h, b)))
        .collect();
    let per = work.len().div_ceil(c.threads);
    let results: Vec<Vec<(usize, Vec<(usize, Vec<f32>)>)>> = std::thread::scope(|sc| {
        let hs: Vec<_> = work
            .chunks(per.max(1))
            .map(|chunk| {
                sc.spawn(move || {
                    let mut res = vec![];
                    let mut scores = vec![];
                    for &(h, b) in chunk {
                        let lo = b * qb;
                        let hi = ((b + 1) * qb).min(m);
                        if lo >= hi {
                            continue;
                        }
                        let mm = hi - lo;
                        // Stack queries lo..hi (query i = session i / g, head h*g + i % g).
                        let mut q = vec![0.0f32; mm * c.d];
                        for (r, i) in (lo..hi).enumerate() {
                            let (s, j) = (i / g, i % g);
                            let src = &d.q[l][s][(h * g + j) * c.d..(h * g + j + 1) * c.d];
                            q[r * c.d..(r + 1) * c.d].copy_from_slice(src);
                        }
                        let pk = &d.prefix_k[l][h * c.prefix * c.d..(h + 1) * c.prefix * c.d];
                        let pv = &d.prefix_v[l][h * c.prefix * c.d..(h + 1) * c.prefix * c.d];
                        let mut po = vec![0.0f32; mm * c.d];
                        let (mut pm, mut ps) = (vec![0.0; mm], vec![0.0; mm]);
                        attend_part(
                            &q,
                            mm,
                            pk,
                            pv,
                            c.prefix,
                            c.d,
                            scale,
                            &mut scores,
                            &mut po,
                            &mut pm,
                            &mut ps,
                        );
                        let mut outs = vec![];
                        for (r, i) in (lo..hi).enumerate() {
                            let (s, j) = (i / g, i % g);
                            let sk =
                                &d.suffix_k[l][s][h * c.suffix * c.d..(h + 1) * c.suffix * c.d];
                            let sv =
                                &d.suffix_v[l][s][h * c.suffix * c.d..(h + 1) * c.suffix * c.d];
                            let mut so = vec![0.0f32; c.d];
                            let (mut sm, mut ss) = ([0.0f32], [0.0f32]);
                            let mut sc2 = vec![];
                            attend_part(
                                &q[r * c.d..(r + 1) * c.d],
                                1,
                                sk,
                                sv,
                                c.suffix,
                                c.d,
                                scale,
                                &mut sc2,
                                &mut so,
                                &mut sm,
                                &mut ss,
                            );
                            // LSE merge of the two partial softmaxes.
                            let mx = pm[r].max(sm[0]);
                            let (a, bb) = ((pm[r] - mx).exp(), (sm[0] - mx).exp());
                            let z = ps[r] * a + ss[0] * bb;
                            let o: Vec<f32> = (0..c.d)
                                .map(|t| (po[r * c.d + t] * a + so[t] * bb) / z)
                                .collect();
                            outs.push((s * c.n_q + h * g + j, o));
                        }
                        res.push((h, outs));
                    }
                    res
                })
            })
            .collect();
        hs.into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    for (_, outs) in results.into_iter().flatten() {
        for (idx, o) in outs {
            let (s, head) = (idx / c.n_q, idx % c.n_q);
            out[s][head * c.d..(head + 1) * c.d].copy_from_slice(&o);
        }
    }
}

fn arg(args: &[String], f: &str, def: usize, lo: usize, hi: usize) -> usize {
    args.windows(2)
        .find(|w| w[0] == f)
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(def)
        // SECURITY: clamp every size (CWE-400).
        .clamp(lo, hi)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let c = Cfg {
        sessions: arg(&args, "--sessions", 8, 1, 64),
        prefix: arg(&args, "--prefix", 4096, 16, 32_768),
        suffix: arg(&args, "--suffix", 64, 1, 4096),
        layers: arg(&args, "--layers", 24, 1, 64),
        n_q: arg(&args, "--n-q", 14, 1, 128),
        n_kv: arg(&args, "--n-kv", 2, 1, 128),
        d: arg(&args, "--head-dim", 64, 8, 256),
        threads: arg(&args, "--threads", cpus, 1, 64),
        reps: arg(&args, "--reps", 5, 1, 50),
    };
    if !c.n_q.is_multiple_of(c.n_kv) {
        eprintln!("--n-q must be a multiple of --n-kv");
        std::process::exit(2);
    }
    // SECURITY: total allocation cap (prefix copies + shared + suffixes), CWE-770.
    let kv_bytes = 4u64
        * 2
        * c.layers as u64
        * c.n_kv as u64
        * c.d as u64
        * ((c.sessions as u64 + 1) * c.prefix as u64 + c.sessions as u64 * c.suffix as u64);
    if kv_bytes > 4 << 30 {
        eprintln!(
            "configuration needs {} MiB of KV; cap is 4096 MiB",
            kv_bytes >> 20
        );
        std::process::exit(2);
    }
    let data = build(&c);
    let mut a: Vec<Vec<f32>> = vec![vec![0.0; c.n_q * c.d]; c.sessions];
    let mut b = a.clone();
    let (mut ta, mut tb) = (vec![], vec![]);
    // Alternate the methods so drift hits both alike.
    for _ in 0..c.reps {
        let t = Instant::now();
        for l in 0..c.layers {
            baseline_layer(&c, &data, l, &mut a);
        }
        ta.push(t.elapsed().as_secs_f64() * 1e3);
        let t = Instant::now();
        for l in 0..c.layers {
            shared_layer(&c, &data, l, &mut b);
        }
        tb.push(t.elapsed().as_secs_f64() * 1e3);
    }
    let med = |v: &mut Vec<f64>| {
        v.sort_by(|x, y| x.total_cmp(y));
        v[v.len() / 2]
    };
    let (ma, mb) = (med(&mut ta), med(&mut tb));
    // Last layer outputs compared (both methods computed every layer).
    let mut max_diff = 0.0f32;
    for s in 0..c.sessions {
        for (x, y) in a[s].iter().zip(&b[s]) {
            max_diff = max_diff.max((x - y).abs());
        }
    }
    let json = args.iter().any(|x| x == "--json");
    if json {
        println!(
            "{{\"sessions\":{},\"prefix\":{},\"suffix\":{},\"layers\":{},\"n_q\":{},\"n_kv\":{},\"head_dim\":{},\"threads\":{},\"reps\":{},\"baseline_ms\":{:.2},\"shared_ms\":{:.2},\"speedup\":{:.3},\"max_abs_diff\":{:e}}}",
            c.sessions, c.prefix, c.suffix, c.layers, c.n_q, c.n_kv, c.d, c.threads, c.reps, ma, mb, ma / mb, max_diff
        );
    } else {
        println!(
            "{} sessions x {} prefix + {} suffix, {} layers, {}q/{}kv x {}, {} threads: per-session {:.1} ms, shared {:.1} ms, speedup {:.2}x, max diff {:e}",
            c.sessions, c.prefix, c.suffix, c.layers, c.n_q, c.n_kv, c.d, c.threads, ma, mb, ma / mb, max_diff
        );
    }
}
