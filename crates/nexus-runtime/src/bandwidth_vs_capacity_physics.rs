//! Memory-Bandwidth-Over-Capacity Physics Engine & Live Local RAM Bandwidth Benchmark
//! (Video `26oVpZpUFmg` "The $350 GPU That Runs DeepSeek 763B" + IBM NorthPole `JIRjEr_0W7U`).
//!
//! Demonstrates quantitatively why a device with LESS RAM/VRAM but HIGHER memory bandwidth
//! (e.g., 12 GB 192-bit RTX 3060 @ 360 GB/s) outperforms a device with MORE RAM/VRAM but
//! LOWER memory bandwidth (e.g., 16 GB 128-bit GPU @ 288 GB/s) on autoregressive MoE decode.

use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareBandwidthProfile {
    pub name: String,
    pub vram_gb: f64,
    pub vram_bw_gb_s: f64,
    pub ram_gb: f64,
    pub ram_bw_gb_s: f64,
    pub nvme_bw_gb_s: f64,
}

/// Predict autoregressive MoE tokens/sec across Colibri's 3-tier VRAM / RAM / NVMe split.
pub fn predict_three_tier_tok_per_sec(
    hw: &HardwareBandwidthProfile,
    hot_vram_gb: f64,
    warm_ram_gb: f64,
    cold_nvme_gb: f64,
    batch_users: usize,
) -> f64 {
    let b = (batch_users.max(1)) as f64;
    let t_vram = (hot_vram_gb / b) / hw.vram_bw_gb_s.max(1.0);
    let t_ram = (warm_ram_gb / b) / hw.ram_bw_gb_s.max(1.0);
    let t_nvme = (cold_nvme_gb / b) / hw.nvme_bw_gb_s.max(0.1);
    let t_total = (t_vram + t_ram + t_nvme).max(1e-9);
    1.0 / t_total
}

/// Run a real bounded sequential memory-read bandwidth probe on this host machine (CWE-400 safe: 8 MiB).
pub fn measure_local_ram_bandwidth_gb_s() -> f64 {
    const BYTES: usize = 8 * 1024 * 1024;
    let buf = vec![0xA5u8; BYTES];
    let t0 = Instant::now();
    let mut acc = 0u64;
    for chunk in buf.as_chunks::<8>().0 {
        acc = acc.wrapping_add(u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]));
    }
    std::hint::black_box(acc);
    let secs = t0.elapsed().as_secs_f64().max(1e-6);
    (BYTES as f64) / secs / 1e9
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn higher_bandwidth_less_ram_beats_lower_bandwidth_more_ram_and_local_probe_works() {
        let rtx3060_12gb = HardwareBandwidthProfile {
            name: "RTX 3060 12GB (192-bit)".into(),
            vram_gb: 12.0,
            vram_bw_gb_s: 360.0,
            ram_gb: 64.0,
            ram_bw_gb_s: 80.0, // DDR5 dual-channel
            nvme_bw_gb_s: 6.5,
        };
        let narrow_16gb = HardwareBandwidthProfile {
            name: "Narrow 16GB (128-bit + slow DDR4)".into(),
            vram_gb: 16.0,
            vram_bw_gb_s: 288.0,
            ram_gb: 128.0,
            ram_bw_gb_s: 38.0, // single/slow DDR4
            nvme_bw_gb_s: 3.5,
        };

        // 763B MoE active per-token footprint: 3.5 GB hot VRAM + 4.5 GB warm RAM + 0.05 GB cold Engram NVMe
        let tps_3060 = predict_three_tier_tok_per_sec(&rtx3060_12gb, 3.5, 4.5, 0.05, 1);
        let tps_narrow = predict_three_tier_tok_per_sec(&narrow_16gb, 3.5, 4.5, 0.05, 1);

        // Smaller-RAM, higher-bandwidth machine decisively beats larger-RAM, lower-bandwidth machine!
        assert!(
            tps_3060 > tps_narrow * 1.5,
            "3060={tps_3060:.2} vs narrow={tps_narrow:.2}"
        );
        assert!(tps_3060 > 10.0 && tps_narrow < 8.0);

        let local_gb_s = measure_local_ram_bandwidth_gb_s();
        println!("Measured local RAM sequential probe: {local_gb_s:.2} GB/s | 3060_12GB={tps_3060:.2} tok/s vs Narrow_16GB={tps_narrow:.2} tok/s");
        assert!(local_gb_s > 0.1);
    }
}
