//! Fourth mode Domains I-II rows that sit next to a GPU but are checked without one (2026-12-12):
//! CAP-021 placement map, CAP-022 PCIe congestion controller, CAP-057 LAN swarm sweeping.
//! The grid column (PCIe valve per topic) and the waterfall topic are in fourth_mode_swarm_sweep_caps.rs.
//!
//! HONEST SCOPE: the DMA probe and the iGPU / dGPU / NPU engines are scripted stand-ins that run the same
//! math on the CPU. No GPU device is created. Real driver counters and adapters are PC check FM-PC-33.
//! SECURITY: loopback sockets only, temporary directories, no secrets.
// Index loops mirror the numbered steps of the CAP contracts they check (allowed, 2026-12-19).
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
#![allow(clippy::needless_range_loop)]

use nexus_runtime::fourth_mode::SweepFinding;
use nexus_runtime::fourth_mode_grid::{build_topic_tile, GridTopic};
use nexus_runtime::fourth_mode_pcie::*;
use nexus_runtime::fourth_mode_sweep_engine::SweepAuditLedger;
use std::collections::HashSet;
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::sync::Mutex;
use std::time::{Duration, Instant};

fn tmpdir(label: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("nexus_fm_pcie_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Script(Vec<f64>, usize);
impl DmaQueueProbe for Script {
    fn queue_latency_ms(&mut self) -> f64 {
        let v = self.0[self.1 % self.0.len()];
        self.1 += 1;
        v
    }
}

/// CAP-022: PCIe bandwidth congestion controller: a 2 ms DMA queue latency threshold with hysteresis flips cold
/// cells to host-CPU execution, and then only the d_model * 2 byte f16 output vector crosses the link.
#[test]
fn cap022_pcie_congestion_controller_and_cpu_fallback() {
    // Link facts from real sysfs text.
    let l = PcieLink::parse_sysfs("16.0 GT/s PCIe\n", "16\n").unwrap();
    assert_eq!((l.generation(), l.lanes), (4, 16));
    assert!(
        (l.gb_per_s() - 31.5).abs() < 0.1,
        "gen4 x16 is about 31.5 GB/s, got {}",
        l.gb_per_s()
    );
    assert!(PcieLink::parse_sysfs("banana", "16").is_err());
    assert!(PcieLink::parse_sysfs("16.0 GT/s", "7").is_err());

    // Valve: stays on device under 2 ms, flips above, and only returns after a clear drop (hysteresis).
    let mut v = CongestionValve::new(2.0).unwrap();
    let mut probe = Script(vec![0.5, 0.6, 5.0, 5.0, 0.2, 0.2, 0.2, 0.2], 0);
    let routes: Vec<Route> = (0..8).map(|_| v.observe(&mut probe)).collect();
    use Route::*;
    assert_eq!(
        routes,
        vec![Device, Device, Host, Host, Host, Host, Device, Device]
    );
    // A broken counter (NaN / negative) fails closed to the host.
    let mut v2 = CongestionValve::new(2.0).unwrap();
    assert_eq!(v2.observe(&mut Script(vec![f64::NAN], 0)), Host);
    assert!(CongestionValve::new(0.0).is_err());

    // Cells: both routes give the same f16 vector, equal to an independent f64 reference.
    let cell = build_topic_tile(GridTopic::CellMajorTile, 7).unwrap();
    let d_model = cell.rows;
    let x: Vec<f32> = (0..cell.cols).map(|i| (i as f32 * 0.37).sin()).collect();
    let mut dev = LinkMeter::default();
    let mut host = LinkMeter::default();
    let yd = execute_cold_cell(&cell, &x, Route::Device, &mut dev).unwrap();
    let yh = execute_cold_cell(&cell, &x, Route::Host, &mut host).unwrap();
    assert_eq!(yd, yh);
    for r in 0..cell.rows {
        let want: f64 = cell
            .row(r)
            .iter()
            .zip(&x)
            .map(|(a, b)| f64::from(*a) * f64::from(*b))
            .sum();
        let got = f64::from(f16_bits_to_f32(yh[r]));
        assert!(
            (got - want).abs() <= 1e-3 * want.abs().max(1.0),
            "row {r}: {got} vs {want}"
        );
    }
    // Only d_model * 2 bytes cross the link on the host route; the whole cell on the device route.
    assert_eq!(host.bytes_over_link, (d_model * 2) as u64);
    assert_eq!(dev.bytes_over_link, (cell.rows * cell.cols * 4) as u64);
    assert!(host.bytes_over_link * 16 <= dev.bytes_over_link);
    // Bad input is refused.
    assert!(execute_cold_cell(&cell, &x[..3], Route::Host, &mut host).is_err());
    let mut nan = x.clone();
    nan[0] = f32::NAN;
    assert!(execute_cold_cell(&cell, &nan, Route::Host, &mut host).is_err());
    // f16 round trip against known bit patterns.
    for (f, bits) in [
        (1.0f32, 0x3C00u16),
        (-2.0, 0xC000),
        (0.5, 0x3800),
        (65504.0, 0x7BFF),
        (0.0, 0),
        (f32::INFINITY, 0x7C00),
    ] {
        assert_eq!(f32_to_f16_bits(f), bits);
        assert_eq!(f16_bits_to_f32(bits), f);
    }
    assert_eq!(
        f32_to_f16_bits(1e9),
        0x7C00,
        "overflow saturates to infinity"
    );
    assert!(f16_bits_to_f32(f32_to_f16_bits(f32::NAN)).is_nan());
}

/// CAP-021: NUMA-aware hybrid CPU + iGPU + dGPU + NPU placement: attention on the dGPU, SSM scans on the NPU,
/// cold cells on CPU groups by home NUMA node, all in parallel inside one layer pass with no engine idle.
#[test]
fn cap021_numa_hybrid_placement_runs_all_engines_in_parallel() {
    let full = [
        Engine::Cpu { numa: 0 },
        Engine::Cpu { numa: 1 },
        Engine::IGpu,
        Engine::DGpu,
        Engine::Npu,
    ];
    let p = plan_placement(&full).unwrap();
    assert_eq!((p.attention, p.ssm), (Engine::DGpu, Engine::Npu));
    assert_eq!(
        p.cold,
        vec![Engine::Cpu { numa: 0 }, Engine::Cpu { numa: 1 }]
    );
    // Degraded machines fall back in order.
    let no_npu = plan_placement(&[Engine::Cpu { numa: 0 }, Engine::IGpu, Engine::DGpu]).unwrap();
    assert_eq!((no_npu.attention, no_npu.ssm), (Engine::DGpu, Engine::IGpu));
    let igpu_only = plan_placement(&[Engine::Cpu { numa: 0 }, Engine::IGpu]).unwrap();
    assert_eq!(
        (igpu_only.attention, igpu_only.ssm),
        (Engine::IGpu, Engine::Cpu { numa: 0 })
    );
    let cpu_only = plan_placement(&[Engine::Cpu { numa: 0 }]).unwrap();
    assert_eq!(
        (cpu_only.attention, cpu_only.ssm),
        (Engine::Cpu { numa: 0 }, Engine::Cpu { numa: 0 })
    );
    assert!(
        plan_placement(&[Engine::DGpu]).is_err(),
        "no CPU node, no machine"
    );

    // Run: every engine must be inside its closure at the same moment, or the 2 s wait expires and the test fails.
    let seen: Mutex<HashSet<Engine>> = Mutex::new(HashSet::new());
    let rendezvous = |e: Engine| {
        seen.lock().unwrap().insert(e);
        let t = Instant::now();
        while seen.lock().unwrap().len() < 4 && t.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            seen.lock().unwrap().len(),
            4,
            "engines did not run concurrently"
        );
    };
    let handled: Mutex<Vec<(Engine, usize)>> = Mutex::new(Vec::new());
    let cells: Vec<Vec<f32>> = (0..10).map(|i| vec![i as f32, 1.0, 2.0]).collect();
    let rep = run_layer_parallel(
        &p,
        &|e| {
            rendezvous(e);
            vec![1.0, 2.0, 3.0]
        },
        &|e| {
            rendezvous(e);
            vec![4.0, 5.0]
        },
        &cells,
        &|e, c| {
            rendezvous(e);
            handled.lock().unwrap().push((e, c[0] as usize));
            c.iter().sum()
        },
    );
    // Same outputs as a serial reference.
    assert_eq!(rep.attention_out, vec![1.0, 2.0, 3.0]);
    assert_eq!(rep.ssm_out, vec![4.0, 5.0]);
    let want: Vec<f32> = cells.iter().map(|c| c.iter().sum()).collect();
    assert_eq!(rep.cold_out, want);
    // Cells stayed on their home NUMA node.
    for (e, i) in handled.lock().unwrap().iter() {
        assert_eq!(
            *e,
            Engine::Cpu {
                numa: (i % 2) as u8
            },
            "cell {i} ran on the wrong node"
        );
    }
    assert_eq!(
        rep.busy.len(),
        4,
        "dGPU, NPU and both CPU nodes are all busy"
    );
}

fn finding(slice: usize) -> SweepFinding {
    SweepFinding {
        slice_id: slice,
        target_symbol: format!("sym_{slice}"),
        cwe_or_category: "CWE-89".into(),
        summary: format!("finding in slice {slice}"),
        epistemic_confidence: 0.75,
        proof_artifact_id: format!("proof_{slice}"),
    }
}

/// The audit a node does on its own slices: deterministic, so a single machine can recompute the reference.
fn sweep_range(first: usize, last: usize) -> Vec<SweepFinding> {
    (first..=last)
        .filter(|s| s % 7 == 0 || s % 50 == 0)
        .map(finding)
        .collect()
}

/// CAP-057: Parallel heterogeneous LAN swarm sweeping: 600 slices split 1..200 / 201..400 / 401..600 over three
/// nodes (and by weight for unequal ones), swept in parallel with zero per-token traffic, ledgers merged at the
/// end by Merkle-CRDT over real TCP sockets; the merge equals one machine sweeping all 600.
#[test]
fn cap057_parallel_lan_swarm_sweeping() {
    let parts = plan_lan_partition(&[("pc1", 1), ("laptop2", 1), ("minipc3", 1)], 600).unwrap();
    let spans: Vec<(usize, usize)> = parts.iter().map(|p| (p.first, p.last)).collect();
    assert_eq!(spans, vec![(1, 200), (201, 400), (401, 600)]);
    // Weighted: contiguous, disjoint, complete, nobody empty, even with a tiny weight.
    for (w, total) in [
        (vec![4u32, 2, 1], 600usize),
        (vec![1, 1000], 5),
        (vec![3, 3, 3, 3], 13),
    ] {
        let nodes: Vec<(&str, u32)> = w
            .iter()
            .enumerate()
            .map(|(i, w)| (["a", "b", "c", "d"][i], *w))
            .collect();
        let p = plan_lan_partition(&nodes, total).unwrap();
        assert_eq!(p[0].first, 1);
        assert_eq!(p.last().unwrap().last, total);
        for pair in p.windows(2) {
            assert_eq!(pair[0].last + 1, pair[1].first);
        }
        assert!(p.iter().all(|r| r.last >= r.first));
    }
    assert!(plan_lan_partition(&[("a", 0)], 10).is_err());
    assert!(plan_lan_partition(&[("a", 1), ("b", 1)], 1).is_err());

    // Every node sweeps its own range into its own SQLite ledger, in parallel (no token ever leaves the node).
    let dir = tmpdir("lan");
    let exports: Vec<LedgerExport> = std::thread::scope(|sc| {
        let hs: Vec<_> = parts
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let dir = &dir;
                sc.spawn(move || {
                    let ledger =
                        SweepAuditLedger::open(&dir.join(format!("node{i}.sqlite"))).unwrap();
                    for f in sweep_range(p.first, p.last) {
                        ledger.record("lan-sweep-1", &f).unwrap();
                    }
                    LedgerExport::from_findings(&ledger.findings("lan-sweep-1", None).unwrap())
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    // Ship each ledger over a real loopback socket; the only bytes on the wire are the three ledger frames.
    let mut wire_bytes = 0u64;
    let mut fetched = Vec::new();
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
    for ex in &exports {
        let (addr, server) = serve_export(loopback, ex.clone()).unwrap();
        let (got, n) = fetch_export(addr).unwrap();
        assert_eq!(
            server.join().unwrap(),
            n,
            "server and client agree on the bytes sent"
        );
        assert_eq!(&got, ex);
        wire_bytes += n;
        fetched.push(got);
    }
    let total_rows: usize = exports.iter().map(|e| e.rows.len()).sum();
    assert!(
        wire_bytes < total_rows as u64 * 400 + 3 * 64,
        "traffic is only the ledgers: {wire_bytes} bytes for {total_rows} rows"
    );

    // Merge in every order: same root (commutative + associative); merging twice changes nothing (idempotent).
    let reference = LedgerExport::from_findings(&sweep_range(1, 600));
    let orders = [[0, 1, 2], [2, 1, 0], [1, 0, 2], [1, 2, 0]];
    let mut roots = HashSet::new();
    for o in orders {
        let mut m = LedgerExport::default();
        for i in o {
            m.merge(&fetched[i]);
        }
        let before = m.root();
        m.merge(&fetched[o[0]]);
        assert_eq!(m.root(), before);
        assert_eq!(
            m, reference,
            "merged ledger equals one machine sweeping all 600 slices"
        );
        roots.insert(m.root());
    }
    assert_eq!(roots.len(), 1);

    // Hostile peers: a flipped byte, a lying length and a forged row key are all refused.
    let serve_raw = |frame: Vec<u8>| -> SocketAddr {
        let l = TcpListener::bind(loopback).unwrap();
        let a = l.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let _ = s.write_all(&frame);
            }
        });
        a
    };
    use sha2::{Digest, Sha256};
    let body = serde_json::to_vec(&exports[0]).unwrap();
    let frame = |len: u64, digest: [u8; 32], body: &[u8]| {
        let mut f = len.to_be_bytes().to_vec();
        f.extend_from_slice(&digest);
        f.extend_from_slice(body);
        f
    };
    let good: [u8; 32] = Sha256::digest(&body).into();
    let mut flipped = body.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 1;
    assert!(
        fetch_export(serve_raw(frame(body.len() as u64, good, &flipped))).is_err(),
        "digest mismatch"
    );
    assert!(
        fetch_export(serve_raw(frame(u64::MAX, good, &[]))).is_err(),
        "length above the cap"
    );
    let mut forged = exports[0].clone();
    let (k, _) = forged
        .rows
        .iter()
        .next()
        .map(|(k, v)| (k.clone(), v.clone()))
        .unwrap();
    forged.rows.get_mut(&k).unwrap().summary = "tampered".into();
    let fb = serde_json::to_vec(&forged).unwrap();
    let fd: [u8; 32] = Sha256::digest(&fb).into();
    assert!(
        fetch_export(serve_raw(frame(fb.len() as u64, fd, &fb))).is_err(),
        "row key does not match its row"
    );
}

/// Waterfall cache unit rules (the grid topic rows 741..760 use the same cache): exclusive tiers, hot cells rise to
/// the device tier, the cold tier is a real file store, and the DRAM tier clamps to free pages without losing data.
#[test]
fn waterfall_cache_tiers_clamp_and_file_store() {
    let dir = tmpdir("wf");
    let mut c = WaterfallCache::new(2, 3, Box::new(FileColdStore::new(&dir).unwrap())).unwrap();
    for i in 0..8u32 {
        c.insert_cold(i, &[i as u8; 4096]).unwrap();
        assert_eq!(c.tier_of(i), Some(Tier::L3Nvme));
    }
    for round in 0..4 {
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
                vec![i as u8; 4096],
                "round {round} cell {i} bytes"
            );
        }
    }
    assert_eq!(c.tier_of(0), Some(Tier::L1Device));
    assert_eq!(c.tier_of(1), Some(Tier::L1Device));
    assert!(matches!(c.tier_of(7), Some(Tier::L3Nvme)));
    let (l1, l2) = c.resident();
    assert!(l1 <= 2 && l2 <= 3, "capacities hold: {l1} {l2}");
    // Clamp DRAM to 1 page = one 4 KiB cell: the rest drops to the file store and still reads back.
    let cap = c.clamp_to_free_pages(1, 4096).unwrap();
    assert_eq!(cap, 1);
    assert!(c.resident().1 <= 1);
    for i in 0..8u32 {
        assert_eq!(c.get(i).unwrap(), vec![i as u8; 4096]);
    }
    assert!(c.get(99).is_err());
    assert!(WaterfallCache::new(0, 1, Box::new(MemColdStore::default())).is_err());
}
