// =============================================================================
// Security references in this file: CWE-400, CWE-129, CWE-20 (cited in the comments below).
//
// bsl9_tier_replay.rs — BSL-9 / BSL-10 offline study: replays a real MoE routing trace through expert-keeping
// policies and prints how often the routed expert was already kept (a hit) at the same number of places per layer.
// =============================================================================
//
// Purpose: the tier only changes where weights live, so its value on a model larger than RAM is the share of routed
//          experts found in memory. That share can be measured in the cloud from a trace of a small MoE model
//          (`NEXUS_EXPERT_TRACE`), before the owner's PC measures wall time on Qwen3-30B-A3B / 671B slices.
//          Policies, all with the same places per MoE layer:
//            lru      — least recently used expert leaves (what an OS page cache approximates);
//            drv5     — DRV-5: an expert is kept on its 3rd read and never leaves (first come, first kept);
//            tier     — BSL-9 `expert_tier::TierPolicy` (the engine's own code, not a copy);
//            tier+pf  — BSL-9 seeded from a BSL-10 profile built from a DIFFERENT trace (held out).
// Inputs:  --trace FILE (lines "layer e1 e2 ..."), --profile-trace FILE (optional, builds the held-out profile),
//          --slots LIST (places per layer, e.g. 8,16,32), --promote N, --half-life N. Operator-chosen local files.
// Outputs: one JSON object per (policy, slots) on stdout. Nothing is written to disk.
// Security controls: CWE-400 — input read up to 2 GiB and 50 M lines; ids above 65,535 or layers above 4,095 are
//          skipped (CWE-129); numbers parsed with fixed error messages (CWE-20). Read-only.
// Dependencies: nexus_runtime::expert_tier, serde_json (workspace). No new crates.
// Attribution: tier policy design after Basalt (https://github.com/jesdga95/basalt, MIT, (c) 2026 Jesús Gulfo);
//          see crates/nexus-runtime/src/expert_tier.rs.
// =============================================================================

use nexus_runtime::expert_tier::TierPolicy;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};

const MAX_BYTES: u64 = 2 << 30;
const MAX_LINES: usize = 50_000_000;

type Trace = Vec<(usize, Vec<usize>)>;

fn read_trace(path: &str) -> Trace {
    let f = std::fs::File::open(path).unwrap_or_else(|_| panic!("cannot open trace"));
    let mut out = Vec::new();
    for line in BufReader::new(f.take(MAX_BYTES)).lines().take(MAX_LINES) {
        let Ok(line) = line else { break };
        let mut it = line
            .split_ascii_whitespace()
            .map(|t| t.parse::<usize>().ok());
        let Some(Some(layer)) = it.next() else {
            continue;
        };
        let ids: Vec<usize> = it.flatten().filter(|e| *e <= 65_535).collect();
        // SECURITY: bounded layer and id ranges before they size any array (CWE-129 / CWE-400).
        if layer <= 4_095 && !ids.is_empty() {
            out.push((layer, ids));
        }
    }
    out
}

/// Experts per layer seen in a trace (largest id + 1).
fn shape(trace: &Trace) -> Vec<usize> {
    let mut n = Vec::new();
    for (l, ids) in trace {
        if n.len() <= *l {
            n.resize(l + 1, 0);
        }
        let m = ids.iter().max().copied().unwrap_or(0) + 1;
        n[*l] = n[*l].max(m);
    }
    n
}

/// Per-layer ranking by routing frequency (BSL-10 profile), most routed first; ties to the lower id.
fn profile(trace: &Trace) -> HashMap<usize, Vec<usize>> {
    let mut counts: HashMap<usize, HashMap<usize, u64>> = HashMap::new();
    for (l, ids) in trace {
        for e in ids {
            *counts.entry(*l).or_default().entry(*e).or_default() += 1;
        }
    }
    counts
        .into_iter()
        .map(|(l, c)| {
            let mut v: Vec<(usize, u64)> = c.into_iter().collect();
            v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            (l, v.into_iter().map(|(e, _)| e).collect())
        })
        .collect()
}

fn lru(trace: &Trace, slots: usize) -> (u64, u64) {
    let mut kept: HashMap<usize, Vec<(usize, u64)>> = HashMap::new();
    let (mut hits, mut total, mut clock) = (0u64, 0u64, 0u64);
    for (l, ids) in trace {
        clock += 1;
        let k = kept.entry(*l).or_default();
        for e in ids {
            total += 1;
            if let Some(slot) = k.iter_mut().find(|(x, _)| x == e) {
                hits += 1;
                slot.1 = clock;
            } else if k.len() < slots {
                k.push((*e, clock));
            } else if let Some(i) = (0..k.len())
                .filter(|&i| !ids.contains(&k[i].0))
                .min_by_key(|&i| k[i].1)
            {
                k[i] = (*e, clock);
            }
        }
    }
    (hits, total)
}

fn drv5(trace: &Trace, slots: usize) -> (u64, u64) {
    let mut reads: HashMap<(usize, usize), u32> = HashMap::new();
    let mut kept: HashMap<usize, Vec<usize>> = HashMap::new();
    let (mut hits, mut total) = (0u64, 0u64);
    for (l, ids) in trace {
        let k = kept.entry(*l).or_default();
        for e in ids {
            total += 1;
            if k.contains(e) {
                hits += 1;
                continue;
            }
            let r = reads.entry((*l, *e)).or_default();
            *r += 1;
            if *r >= 3 && k.len() < slots {
                k.push(*e);
            }
        }
    }
    (hits, total)
}

fn tier(
    trace: &Trace,
    experts: &[usize],
    slots: usize,
    promote: u16,
    half: u64,
    seed: Option<&HashMap<usize, Vec<usize>>>,
) -> (u64, u64) {
    let per: Vec<usize> = experts
        .iter()
        .map(|&n| if n > 0 { slots } else { 0 })
        .collect();
    let mut p = TierPolicy::new(experts, &per, promote, half);
    if let Some(s) = seed {
        for (l, ranked) in s {
            p.seed(*l, ranked);
        }
    }
    let base = p.stats().hits;
    for (l, ids) in trace {
        p.observe(*l, ids);
    }
    let s = p.stats();
    (s.hits - base, s.hits - base + s.misses)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |k: &str| {
        args.iter()
            .position(|a| a == k)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let trace = read_trace(&arg("--trace").expect("--trace FILE"));
    let held = arg("--profile-trace").map(|p| profile(&read_trace(&p)));
    let slots: Vec<usize> = arg("--slots")
        .unwrap_or_else(|| "4,8,16,32".into())
        .split(',')
        .map(|s| s.trim().parse().expect("--slots: whole numbers"))
        .collect();
    let promote: u16 = arg("--promote")
        .map(|v| v.parse().expect("--promote: 1..=1000"))
        .unwrap_or(12);
    let half: u64 = arg("--half-life")
        .map(|v| v.parse().expect("--half-life: whole number"))
        .unwrap_or(128);
    let experts = shape(&trace);
    let steps = trace.len();
    for &s in &slots {
        let mut rows = vec![
            ("lru", lru(&trace, s)),
            ("drv5", drv5(&trace, s)),
            ("tier", tier(&trace, &experts, s, promote, half, None)),
        ];
        if let Some(h) = &held {
            rows.push(("tier+pf", tier(&trace, &experts, s, promote, half, Some(h))));
        }
        for (name, (hits, total)) in rows {
            println!(
                "{}",
                serde_json::json!({
                    "policy": name, "slots": s, "promote": promote, "half_life": half, "steps": steps,
                    "routed": total, "hits": hits,
                    "hit_rate": if total > 0 { hits as f64 / total as f64 } else { 0.0 },
                })
            );
        }
    }
}
