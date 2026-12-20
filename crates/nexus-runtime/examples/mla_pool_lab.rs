// =============================================================================
// File: crates/nexus-runtime/examples/mla_pool_lab.rs
// Purpose: LAT-9 lab (docs/roadmap/LATENCY-PLAN.md): decode cost per token of the synthetic DeepSeek-V2 fixture at
//          a long context, to compare `NEXUS_MLA_POOL=0` (MLA heads on scoped OS threads per layer) with the
//          default (persistent matvec pool). Prints one JSON line with the median time per token over the second
//          half of the context and an FNV-1a hash of the first logits of every step (equal hashes = same output).
// Usage:   NEXUS_MLA_POOL=0|1 cargo run --release -p nexus-runtime --example mla_pool_lab
// Inputs:  none (builds the fixture into a private temporary folder and deletes it afterwards).
// Security: no network, no user files; positions bounded by the model's max_seq_len (at most 1,024, CWE-400).
// Dependencies: nexus_ollama fixture builder (already a dependency).
// =============================================================================
use std::time::Instant;
fn main() {
    let dir = std::env::temp_dir().join(format!("mla_lab_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("ds.gguf");
    nexus_ollama::build_synthetic_deepseek2_gguf(&src, false).unwrap();
    let engine = nexus_runtime::NexusEngine::load(&src, Some(512)).unwrap();
    let max = engine.manifest().architecture.max_seq_len.min(1024);
    let mut st = engine.new_state().unwrap();
    let mut times = Vec::new();
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for p in 0..max {
        let t = Instant::now();
        let l = engine
            .forward_token((p % 7) as u32 + 1, p, &mut st)
            .unwrap();
        if p >= max / 2 {
            times.push(t.elapsed().as_secs_f64() * 1e6);
        }
        for v in l.iter().take(8) {
            h = (h ^ u64::from(v.to_bits())).wrapping_mul(0x100_0000_01b3);
        }
    }
    times.sort_by(|a, b| a.total_cmp(b));
    println!(
        "{{\"positions\":{max},\"median_us_second_half\":{:.1},\"logits_fnv\":\"{h:016x}\"}}",
        times[times.len() / 2]
    );
    let _ = std::fs::remove_dir_all(&dir);
}
