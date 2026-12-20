// alloc_lab.rs — per-token heap allocation count for greedy decode (latency plan, "per-token buffers").
//
// Purpose: before changing any decode buffer, count how many heap allocations (and bytes) one decoded token
// costs, so a change is only made where the count is real. It loads a local GGUF model, generates N and 2N
// greedy tokens, and reports (allocs(2N) - allocs(N)) / N, which removes the load and prefill cost.
//
// Inputs: argv[1] = path to a local GGUF file the operator chose (read only), optional argv[2] = N (default 32).
// Outputs: one JSON line on stdout. No network, no files written.
// Security: development tool, not shipped. The counting allocator only wraps the system allocator with relaxed
// atomic counters (no unsafe logic beyond forwarding, CWE-119 not applicable); the model path is passed to the
// engine's own loader, which validates the GGUF (CWE-20). Dependencies: the nexus-runtime crate only.

use nexus_runtime::{GenParams, NexusEngine};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};

/// Counts allocations and bytes, then forwards to the system allocator unchanged.
struct Counting;
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
/// Allocation counts by size class (log2 of the size), for finding the large per-token buffers.
static CLASSES: [AtomicU64; 40] = [const { AtomicU64::new(0) }; 40];

fn note(size: usize) {
    ALLOCS.fetch_add(1, Ordering::Relaxed);
    BYTES.fetch_add(size as u64, Ordering::Relaxed);
    let c = (usize::BITS - size.max(1).leading_zeros()) as usize;
    CLASSES[c.min(39)].fetch_add(1, Ordering::Relaxed);
}

// SAFETY: every call is forwarded to `System` with the caller's own layout and pointer; the counters do not
// touch the memory.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        note(l.size());
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        note(l.size());
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        note(n);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Greedy parameters with a token cap. The prompt asks for a long list so the model rarely stops early; the
/// per-token figure divides by the real token difference, so an early stop only shortens the sample.
fn greedy(max_tokens: usize) -> GenParams {
    GenParams {
        temperature: 0.0,
        max_tokens,
        ..GenParams::default()
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).expect("usage: alloc_lab <model.gguf> [N]");
    let n: usize = args
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(32)
        .clamp(4, 4096);
    let engine = NexusEngine::load(path, None).expect("load");
    let prompt = "Count from 1 to 300, separated by commas:";
    let count = |max: usize| {
        let (a0, b0) = (
            ALLOCS.load(Ordering::Relaxed),
            BYTES.load(Ordering::Relaxed),
        );
        let r = engine
            .generate(prompt, &greedy(max), |_, _| true)
            .expect("generate");
        (
            ALLOCS.load(Ordering::Relaxed) - a0,
            BYTES.load(Ordering::Relaxed) - b0,
            r.generated_tokens,
        )
    };
    let _ = count(n); // warm-up: lazily built caches are not per-token costs
    let c0: Vec<u64> = CLASSES.iter().map(|c| c.load(Ordering::Relaxed)).collect();
    let (a1, b1, g1) = count(n);
    let c1: Vec<u64> = CLASSES.iter().map(|c| c.load(Ordering::Relaxed)).collect();
    let (a2, b2, g2) = count(2 * n);
    let c2: Vec<u64> = CLASSES.iter().map(|c| c.load(Ordering::Relaxed)).collect();
    let dt = g2.saturating_sub(g1).max(1) as f64;
    let per_tok = (a2.saturating_sub(a1)) as f64 / dt;
    let bytes_tok = (b2.saturating_sub(b1)) as f64 / dt;
    // Per-token allocations by size class: key "<2^k" means sizes in [2^(k-1), 2^k).
    let mut classes = serde_json::Map::new();
    // The second run covers both windows, so the per-token delta is (count(2N) run) - (count(N) run).
    let run1: Vec<u64> = c1.iter().zip(&c0).map(|(a, b)| a - b).collect();
    let run2: Vec<u64> = c2.iter().zip(&c1).map(|(a, b)| a - b).collect();
    for k in 0..40 {
        let d = run2[k].saturating_sub(run1[k]) as f64 / dt;
        if d >= 0.5 {
            classes.insert(
                format!("<2^{k}"),
                serde_json::json!((d * 10.0).round() / 10.0),
            );
        }
    }
    println!(
        "{}",
        serde_json::json!({"tokens": [g1, g2], "allocs_per_token": per_tok, "bytes_per_token": bytes_tok, "by_size": classes})
    );
}
