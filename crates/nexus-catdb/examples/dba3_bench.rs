//! File: crates/nexus-catdb/examples/dba3_bench.rs
//!
//! Purpose: DBA-3 `[study]` Rust benchmark (docs/roadmap/DBRT-ARCHITECTURE-PLAN.md):
//! measures query latency (p50 / p95 in microseconds), recall@5, and disk size across:
//!   1. Single SQLite FTS5 (`CatDb::context_with_routing`: `full`, `top1`, `gated`)
//!   2. Partitioned SQLite FTS5 (`PartitionedCatDb::context_with_routing`: `full`, `top1`, `gated`)
//!   3. Rust `memmap2` aligned extents (`MmapExtentStore`: text BM25 `full`, `top1`, `gated`,
//!      plus exact F32 & Q8_0 vectors `full` vs `top1`)
//!      over 4,000 passages across 20 balanced categories (deterministic corpus).
//!
//! Security: developer probe/benchmark, never shipped or exposed to untrusted input (NIST SP 800-218 PW.8 test tooling).

use std::collections::BTreeMap;
use std::fs;
use std::time::Instant;

use nexus_catdb::extents::{write_extents_file, ExtentDocInput, MmapExtentStore};
use nexus_catdb::partitions::{PartitionConfig, PartitionedCatDb};
use nexus_catdb::routing::RoutingMode;
use nexus_catdb::CatDb;

fn percentile_us(samples: &mut [f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let idx = (((samples.len() - 1) as f64) * p).round() as usize;
    samples[idx]
}

fn dir_size(p: &std::path::Path) -> u64 {
    let mut sum = 0u64;
    if let Ok(rd) = fs::read_dir(p) {
        for e in rd.flatten() {
            let path = e.path();
            if path.is_dir() {
                sum += dir_size(&path);
            } else if let Ok(m) = e.metadata() {
                sum += m.len();
            }
        }
    }
    sum
}

fn main() {
    let base = std::env::temp_dir().join(format!("nexus_dba3_bench_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let n_cats = 20usize;
    let docs_per_cat = 200usize;
    let dim = 64usize;

    let mut categories = Vec::new();
    let mut docs_owned: Vec<(i64, String, String, String, Vec<f32>)> =
        Vec::with_capacity(n_cats * docs_per_cat);
    let mut id_counter = 1i64;

    for c in 0..n_cats {
        let cat = format!("domain_{:02}/topic_{:02}", c / 4, c);
        categories.push(cat.clone());
        let mut cat_vec = vec![0.05f32; dim];
        cat_vec[c % dim] = 1.0;
        let norm: f32 = cat_vec.iter().map(|x| x * x).sum::<f32>().sqrt();
        for x in &mut cat_vec {
            *x /= norm;
        }
        for d in 0..docs_per_cat {
            let mut v = cat_vec.clone();
            v[(c * 3 + d) % dim] += 0.15;
            let vn: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
            for x in &mut v {
                *x /= vn;
            }
            let text = format!(
                "catkey_{c:02} anchor_{c:02}_{:02} metric_{d} engine shard telemetry vector_{}",
                d % 17,
                c * 13 + (d % 7)
            );
            docs_owned.push((id_counter, cat.clone(), format!("src_{c}_{d}"), text, v));
            id_counter += 1;
        }
    }

    // 1. Build Single CatDb
    let single_path = base.join("single.catdb");
    let mut single = CatDb::open(&single_path).unwrap();
    for (_, cat, src, text, _) in &docs_owned {
        single.teach(cat, text, src).unwrap();
    }
    let single_bytes = fs::metadata(&single_path).unwrap().len();

    // 2. Build Partitioned CatDb (allow 24 hot handles so warm benchmarks isolate search speed cleanly)
    let part_dir = base.join("part");
    let mut part = PartitionedCatDb::open(
        &part_dir,
        PartitionConfig {
            max_hot_handles: 24,
            demote_after_prompts: 0,
            split_max_passages: 0,
            split_max_bytes: 0,
        },
    )
    .unwrap();
    for (_, cat, src, text, _) in &docs_owned {
        part.teach(cat, text, src).unwrap();
    }
    let part_bytes = dir_size(&part_dir);

    // 3. Build Aligned Extents (1 combined for full + 20 per-partition `.dbex` files for routed)
    let ext_dir = base.join("extents");
    fs::create_dir_all(&ext_dir).unwrap();
    let all_inputs: Vec<ExtentDocInput<'_>> = docs_owned
        .iter()
        .map(|(id, cat, src, text, vec)| ExtentDocInput {
            id: *id,
            category: cat,
            source: src,
            text,
            vector: Some(vec.as_slice()),
        })
        .collect();
    let ext_full_path = ext_dir.join("all.dbex");
    write_extents_file(&ext_full_path, &all_inputs).unwrap();

    let mut by_cat: BTreeMap<String, Vec<ExtentDocInput<'_>>> = BTreeMap::new();
    for inp in &all_inputs {
        by_cat
            .entry(inp.category.to_string())
            .or_default()
            .push(inp.clone());
    }
    let mut ext_parts: BTreeMap<String, MmapExtentStore> = BTreeMap::new();
    for (cat, list) in &by_cat {
        let fp = ext_dir.join(format!("{}.dbex", cat.replace('/', "__")));
        write_extents_file(&fp, list).unwrap();
        ext_parts.insert(cat.clone(), MmapExtentStore::open(&fp, true).unwrap());
    }
    let ext_full_store = MmapExtentStore::open(&ext_full_path, true).unwrap();
    let ext_bytes = ext_parts
        .keys()
        .map(|c| {
            fs::metadata(ext_dir.join(format!("{}.dbex", c.replace('/', "__"))))
                .unwrap()
                .len()
        })
        .sum::<u64>();

    // Queries: 100 known-item queries (5 per category)
    let mut queries = Vec::with_capacity(100);
    for c in 0..n_cats {
        for q in 0..5 {
            let d = q * 31 + 3;
            let mut qvec = vec![0.05f32; dim];
            qvec[c % dim] = 1.0;
            qvec[(c * 3 + d) % dim] += 0.15;
            let norm: f32 = qvec.iter().map(|x| x * x).sum::<f32>().sqrt();
            for x in &mut qvec {
                *x /= norm;
            }
            let prompt = format!("catkey_{c:02} anchor_{c:02}_{:02} metric_{d}", d % 17);
            let target_src = format!("src_{c}_{d}");
            queries.push((categories[c].clone(), prompt, qvec, target_src));
        }
    }

    println!("=== DBA-3 Rust Hot Read Path Benchmark (4,000 docs, 20 categories, 100 queries) ===");
    println!(
        "Disk footprint: single_sqlite={:.2} MB | partitioned_sqlite={:.2} MB | mmap_extents={:.2} MB",
        single_bytes as f64 / (1024.0 * 1024.0),
        part_bytes as f64 / (1024.0 * 1024.0),
        ext_bytes as f64 / (1024.0 * 1024.0)
    );

    // Helper to time modes cleanly
    for (label, mode) in [
        ("full", RoutingMode::Full),
        ("route1", RoutingMode::Top1),
        (
            "gated",
            RoutingMode::Gated {
                margin_threshold: 0.25,
                top_k: 2,
            },
        ),
    ] {
        // Warm single SQLite
        let mut t_single = Vec::with_capacity(queries.len());
        let mut r5_single = 0usize;
        for (_, prompt, _, target) in &queries {
            let t0 = Instant::now();
            let res = single.context_with_routing(prompt, 5, 4000, mode).unwrap();
            t_single.push(t0.elapsed().as_secs_f64() * 1e6);
            if res.passages.iter().any(|p| &p.source == target) {
                r5_single += 1;
            }
        }
        println!(
            "engine=sqlite-one-file   mode={:<6} p50={:8.1} us p95={:8.1} us recall@5={:.2}",
            label,
            percentile_us(&mut t_single, 0.50),
            percentile_us(&mut t_single, 0.95),
            r5_single as f64 / queries.len() as f64
        );

        // Warm partitioned SQLite
        let mut t_part = Vec::with_capacity(queries.len());
        let mut r5_part = 0usize;
        for (_, prompt, _, target) in &queries {
            let t0 = Instant::now();
            let res = part.context_with_routing(prompt, 5, 4000, mode).unwrap();
            t_part.push(t0.elapsed().as_secs_f64() * 1e6);
            if res.passages.iter().any(|p| &p.source == target) {
                r5_part += 1;
            }
        }
        println!(
            "engine=sqlite-partition  mode={:<6} p50={:8.1} us p95={:8.1} us recall@5={:.2}",
            label,
            percentile_us(&mut t_part, 0.50),
            percentile_us(&mut t_part, 0.95),
            r5_part as f64 / queries.len() as f64
        );

        // Mmap extents (text BM25, routing via catalog then mmap extent read)
        let mut t_ext_bm25 = Vec::with_capacity(queries.len());
        let mut r5_ext = 0usize;
        for (cat, prompt, _, target) in &queries {
            let t0 = Instant::now();
            let hits = if label == "full" {
                ext_full_store.search_bm25(prompt, 5).unwrap()
            } else {
                let cls = part.classify(prompt, 2).unwrap();
                let target_cat = cls
                    .paths
                    .first()
                    .map(|p| p.category.as_str())
                    .unwrap_or(cat.as_str());
                ext_parts
                    .get(target_cat)
                    .unwrap()
                    .search_bm25(prompt, 5)
                    .unwrap()
            };
            t_ext_bm25.push(t0.elapsed().as_secs_f64() * 1e6);
            if hits.iter().any(|h| &h.source == target) {
                r5_ext += 1;
            }
        }
        println!(
            "engine=mmap-extents-bm25 mode={:<6} p50={:8.1} us p95={:8.1} us recall@5={:.2}",
            label,
            percentile_us(&mut t_ext_bm25, 0.50),
            percentile_us(&mut t_ext_bm25, 0.95),
            r5_ext as f64 / queries.len() as f64
        );
    }

    // Vector scan F32 & Q8 full vs routed
    for (name, quant) in [("mmap-vec-f32", false), ("mmap-vec-q8", true)] {
        let mut t_full = Vec::with_capacity(queries.len());
        let mut t_route = Vec::with_capacity(queries.len());
        for (cat, _, qvec, _) in &queries {
            let t0 = Instant::now();
            let _ = ext_full_store.search_vector(qvec, 5, quant).unwrap();
            t_full.push(t0.elapsed().as_secs_f64() * 1e6);

            let t1 = Instant::now();
            let _ = ext_parts
                .get(cat)
                .unwrap()
                .search_vector(qvec, 5, quant)
                .unwrap();
            t_route.push(t1.elapsed().as_secs_f64() * 1e6);
        }
        println!(
            "engine={:<17} full_p50={:7.1} us | route1_p50={:7.1} us (speedup={:.1}x)",
            name,
            percentile_us(&mut t_full.clone(), 0.50),
            percentile_us(&mut t_route.clone(), 0.50),
            percentile_us(&mut t_full, 0.50) / percentile_us(&mut t_route, 0.50).max(0.1)
        );
    }

    let _ = fs::remove_dir_all(&base);
}
