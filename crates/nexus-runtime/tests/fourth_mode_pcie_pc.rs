//! PC-pass checks for fourth mode CAP-021, CAP-022 and grid topic 9 on real hardware (FM-PC-33), added 2026-12-12.
//! The ids were ticked in the cloud on scripted stand-ins (see docs/features/fourth-mode-pcie-lan-swarm.md); these
//! tests run the same code against the real adapters, a real GPU round trip and a real VRAM L1 tier.
//!
//! Every test is `#[ignore]`: run them on the PC with `NEXUS_GPU_CELLS=1`. Listing adapters creates no device; the
//! CAP-022 and topic 9 tests create one device through the gpu_safety-bounded page pool (one job at a time, capped
//! submissions, bounded waits). SECURITY: no secrets; results print adapter names and timings only.
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use nexus_runtime::fourth_mode_pcie::*;
use nexus_runtime::fourth_mode_webgpu_paging::{GpuPagePool, GpuTier, PAGE_BYTES};
use std::time::Instant;

/// CAP-021 on real hardware: the real adapter list (listing only, no device) and NUMA nodes become a placement.
#[ignore = "PC pass FM-PC-33: lists the real GPU adapters"]
#[test]
fn pc_cap021_placement_from_real_adapters() {
    let adapters = nexus_ternary_kernels::gpu_safety::enumerate_adapters().unwrap();
    let mut engines: Vec<Engine> = Vec::new();
    for a in &adapters {
        let info = a.get_info();
        println!(
            "adapter: {} ({:?}, {:?})",
            info.name, info.device_type, info.backend
        );
        match info.device_type {
            wgpu::DeviceType::DiscreteGpu => engines.push(Engine::DGpu),
            wgpu::DeviceType::IntegratedGpu => engines.push(Engine::IGpu),
            _ => {}
        }
    }
    let nodes = nexus_fm_sys::numa::topology(std::path::Path::new("/sys"));
    if nodes.is_empty() {
        engines.push(Engine::Cpu { numa: 0 });
    }
    for (i, _) in nodes.iter().enumerate() {
        engines.push(Engine::Cpu { numa: i as u8 });
    }
    engines.sort();
    engines.dedup();
    let p = plan_placement(&engines).unwrap();
    println!("engines {engines:?} -> placement {p:?}");
    assert!(
        engines
            .iter()
            .any(|e| matches!(e, Engine::DGpu | Engine::IGpu)),
        "the PC has a hardware GPU"
    );
    if engines.contains(&Engine::DGpu) {
        assert_eq!(p.attention, Engine::DGpu);
    }
    assert!(!p.cold.is_empty());
}

/// Real DMA-latency probe: times one 4 KiB host-visible upload plus a one-page gather round trip on the GPU.
struct RoundTripProbe {
    pool: GpuPagePool,
    page: Vec<u8>,
    n: u32,
    pub samples: Vec<f64>,
}

impl DmaQueueProbe for RoundTripProbe {
    fn queue_latency_ms(&mut self) -> f64 {
        let id = self.n % 4;
        self.n += 1;
        self.pool.table.forget(id);
        let t = Instant::now();
        let page = self.page.clone();
        let ok = self.pool.page_in(&[id], &|_| Ok(page.clone())).is_ok()
            && self.pool.gather(id as usize * PAGE_BYTES / 4, 16).is_ok();
        let ms = t.elapsed().as_secs_f64() * 1e3;
        self.samples.push(ms);
        if ok {
            ms
        } else {
            f64::NAN
        }
    }
}

/// CAP-022 on real hardware: the valve reads real GPU round-trip latency; the route it picks moves the right bytes.
#[ignore = "PC pass FM-PC-33: needs NEXUS_GPU_CELLS=1 and a hardware adapter"]
#[test]
fn pc_cap022_valve_on_real_round_trip_latency() {
    let pool = GpuPagePool::open(4).unwrap();
    println!("adapter: {}", pool.adapter_name);
    let mut probe = RoundTripProbe {
        pool,
        page: vec![7u8; PAGE_BYTES],
        n: 0,
        samples: Vec::new(),
    };
    let mut valve = CongestionValve::new(2.0).unwrap();
    let cell = nexus_runtime::fourth_mode_grid::build_topic_tile(
        nexus_runtime::fourth_mode_grid::GridTopic::CellMajorTile,
        7,
    )
    .unwrap();
    let x: Vec<f32> = (0..cell.cols).map(|i| i as f32 * 0.01).collect();
    let mut link = LinkMeter::default();
    let mut reference = None;
    for _ in 0..32 {
        let route = valve.observe(&mut probe);
        let y = execute_cold_cell(&cell, &x, route, &mut link).unwrap();
        assert_eq!(*reference.get_or_insert_with(|| y.clone()), y);
    }
    let mut s = probe.samples.clone();
    s.sort_by(f64::total_cmp);
    println!(
        "round trip ms: p50 {:.3} p95 {:.3} max {:.3}; routes device {} host {}",
        s[s.len() / 2],
        s[s.len() * 95 / 100],
        s[s.len() - 1],
        link.cells_on_device,
        link.cells_on_host
    );
    assert!(
        s.iter().all(|v| v.is_finite() && *v < 1500.0),
        "every round trip finished inside the bounded wait"
    );
    assert_eq!(
        link.bytes_over_link,
        link.cells_on_host * (cell.rows * 2) as u64
            + link.cells_on_device * (cell.rows * cell.cols * 4) as u64
    );
}

/// Grid topic 9 on real hardware: the waterfall cache's L1 tier is a GPU storage-buffer page pool (real VRAM).
#[ignore = "PC pass FM-PC-33: needs NEXUS_GPU_CELLS=1 and a hardware adapter"]
#[test]
fn pc_topic9_waterfall_with_vram_l1() {
    let tier = GpuTier::open(4).unwrap();
    println!("adapter: {}", tier.adapter_name());
    let mut c =
        WaterfallCache::with_device_tier(2, 3, Box::new(MemColdStore::default()), Box::new(tier))
            .unwrap();
    let cell = |i: u32| -> Vec<u8> { (0..4096u32).map(|j| ((i * 131 + j) % 251) as u8).collect() };
    for i in 0..8u32 {
        c.insert_cold(i, &cell(i)).unwrap();
    }
    for _ in 0..4 {
        for i in 0..8u32 {
            c.observe(
                i,
                if i < 2 {
                    1.0
                } else if i < 5 {
                    0.4
                } else {
                    0.01
                },
            );
            assert_eq!(
                c.get(i).unwrap(),
                cell(i),
                "cell {i} reads back exactly through every tier"
            );
        }
    }
    assert_eq!(c.tier_of(0), Some(Tier::L1Device));
    assert_eq!(c.tier_of(1), Some(Tier::L1Device));
    // L1 hits are served from VRAM by the gather kernel.
    let t = Instant::now();
    for _ in 0..16 {
        assert_eq!(c.get(0).unwrap(), cell(0));
    }
    println!(
        "16 L1 (VRAM) reads in {:.3} ms",
        t.elapsed().as_secs_f64() * 1e3
    );
}
