// =============================================================================
// Security references in this file: CWE-400, NIST SC-5, CWE-770, CWE-20, CWE-200, CWE-532, CWE-59 (cited in the comments below).
//
// File: crates/nexus-ollama/src/stall_probe.rs
// Purpose: DRV-16 follow-up (2026-12-12): tell SSD stalls apart from RAM faults.
//
//          On the owner's PC some slice-run sweeps read a few slices wrong
//          once (every re-read was right), which pointed at RAM. On
//          2026-12-12 the PC showed the 4 TB NVMe holding A: and C: pausing
//          I/O for about 5 s (reads) and 7 s (writes), and a crash dump that
//          failed to write to it. Two tools separate the two causes:
//
//          1. `drive_latency`: reads files in fixed blocks with positional
//             reads, timing every read and hashing every block. Stalls (reads
//             at or over a limit) are listed with their offset and time; a
//             stalled block is re-read once at once and compared. Two passes
//             can be compared block by block: a wrong block that coincides
//             with a stall points at the drive or its path (controller, link,
//             driver); wrong blocks with normal latency point at memory.
//          2. `mem_soak`: fills large RAM buffers with a seeded pattern from
//             several threads and checks them again and again, with no drive
//             involved, at the same buffer sizes slice-run uses. Errors here
//             point at RAM (or CPU/memory controller); a clean soak of the
//             same volume as a failing slice-run weakens the RAM lead. It is a
//             user-mode check, not a replacement for MemTest86/TestMem5.
//
// Inputs/Outputs: file paths and limits from the CLI in; JSON reports out.
// Trust Boundaries: files are read only (never written); a previous report
//                   given for comparison is untrusted JSON (size-capped).
// Security Controls:
//   - CWE-400 / NIST SC-5: block size 1..=64 MiB, at most 262,144 blocks per
//     run, at most 1,000 stall records, soak size checked against free RAM
//     and the commit limit (DRV-9 paging guard) before allocating, soak time
//     1..=1440 minutes, workers 1..=64; allocations are fallible (CWE-770).
//   - CWE-20: every limit is range-checked and refused, never clamped.
//   - CWE-200 / CWE-532: reports name files by file name only, never by
//     path (paths can carry user names).
//   - CWE-59: links resolve to their target and only regular files are read.
//   - Read-only on model files; nothing is sent anywhere.
// Dependencies: std, sha2, hex, serde (already used by this crate).
// =============================================================================

use crate::error::{fmt_err, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::path::Path;
use std::time::{Duration, Instant};

/// Most blocks recorded in one run (2 TiB at 8 MiB blocks).
pub const MAX_BLOCKS: usize = 262_144;
/// Most stall records kept.
pub const MAX_STALLS: usize = 1000;
/// Most bytes of a previous report read for comparison.
pub const MAX_PREV_REPORT: u64 = 256 << 20;
/// Latency buckets, upper bounds in ms (the last bucket is everything above).
pub const BUCKETS_MS: [f64; 6] = [1.0, 10.0, 100.0, 1000.0, 5000.0, f64::INFINITY];

/// Settings of a latency probe.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LatencyConfig {
    /// Block size in MiB (1..=64).
    pub block_mib: u32,
    /// A read at or over this many ms is a stall (10..=60000).
    pub stall_ms: u64,
    /// Stop after this many GiB in total (0 = all files, still at most `MAX_BLOCKS` blocks).
    pub max_gib: u64,
}

impl Default for LatencyConfig {
    fn default() -> Self {
        Self {
            block_mib: 8,
            stall_ms: 1000,
            max_gib: 0,
        }
    }
}

impl LatencyConfig {
    /// Range-checks the settings (CWE-20).
    pub fn validate(&self) -> Result<()> {
        if !(1..=64).contains(&self.block_mib) {
            return fmt_err("block size must be 1 to 64 MiB");
        }
        if !(10..=60_000).contains(&self.stall_ms) {
            return fmt_err("stall limit must be 10 to 60000 ms");
        }
        if self.max_gib > 1 << 20 {
            return fmt_err("max GiB must be at most 1048576");
        }
        Ok(())
    }
}

/// One timed block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BlockRead {
    /// File name (no path).
    pub file: String,
    pub offset: u64,
    pub len: u64,
    /// Seconds since the probe started.
    pub at_s: f64,
    pub ms: f64,
    /// SHA-256 of the block, hex.
    pub sha256: String,
}

/// A read at or over the stall limit.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Stall {
    pub file: String,
    pub offset: u64,
    pub at_s: f64,
    pub ms: f64,
    /// The immediate re-read gave the same digest (`None` when the re-read failed).
    pub reread_matches: Option<bool>,
}

/// What a probe measured.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LatencyReport {
    pub schema: String,
    pub config: Option<LatencyConfig>,
    pub files: Vec<String>,
    pub bytes_read: u64,
    pub wall_s: f64,
    pub gib_per_s: f64,
    /// Reads per bucket of [`BUCKETS_MS`] (`<1`, `<10`, `<100`, `<1000`, `<5000`, `>=5000` ms).
    pub histogram: [u64; 6],
    pub p50_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub stalls: Vec<Stall>,
    pub stalls_total: u64,
    /// Stalled blocks whose immediate re-read gave a different digest.
    pub stall_reread_mismatches: u64,
    /// Read errors (the probe stops at the first one and reports it).
    pub error: Option<String>,
    pub truncated: bool,
    pub blocks: Vec<BlockRead>,
}

fn file_label(p: &Path) -> String {
    // SECURITY: file name only (CWE-200); a path can carry the person's user name.
    p.file_name()
        .map(|n| n.to_string_lossy().chars().take(200).collect())
        .unwrap_or_default()
}

fn read_exact_at(f: &File, buf: &mut [u8], off: u64) -> std::io::Result<()> {
    let mut done = 0usize;
    while done < buf.len() {
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_read(f, &mut buf[done..], off + done as u64)?;
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::read_at(f, &mut buf[done..], off + done as u64)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "file ended",
            ));
        }
        done += n;
    }
    Ok(())
}

fn bucket(ms: f64) -> usize {
    BUCKETS_MS
        .iter()
        .position(|b| ms < *b)
        .unwrap_or(BUCKETS_MS.len() - 1)
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[i.min(sorted.len() - 1)]
}

/// Reads `files` front to back in blocks, timing and hashing each one. `stop` is polled between blocks.
///
/// Use files that are larger than RAM or were not read recently: a block that comes from the OS file cache
/// measures RAM, not the drive.
pub fn drive_latency(
    files: &[std::path::PathBuf],
    cfg: &LatencyConfig,
    stop: &dyn Fn() -> bool,
) -> Result<LatencyReport> {
    cfg.validate()?;
    if files.is_empty() || files.len() > 4096 {
        return fmt_err("give 1 to 4096 files");
    }
    let block = u64::from(cfg.block_mib) << 20;
    let cap = if cfg.max_gib == 0 {
        u64::MAX
    } else {
        cfg.max_gib << 30
    };
    let mut buf: Vec<u8> = Vec::new();
    // SECURITY: fallible reservation (CWE-770).
    buf.try_reserve_exact(block as usize)
        .map_err(|_| crate::error::Error::Format("cannot reserve the read buffer".into()))?;
    buf.resize(block as usize, 0);
    let mut again: Vec<u8> = Vec::new();
    let mut rep = LatencyReport {
        schema: "nexus-drive-latency/1".into(),
        config: Some(cfg.clone()),
        ..Default::default()
    };
    let mut times: Vec<f64> = Vec::new();
    let started = Instant::now();
    'files: for path in files {
        // SECURITY: links resolve to their target; only regular files are read (CWE-59).
        let meta = std::fs::metadata(path).map_err(|_| {
            crate::error::Error::Format(format!("cannot read '{}'", file_label(path)))
        })?;
        if !meta.is_file() {
            return fmt_err(format!("'{}' is not a regular file", file_label(path)));
        }
        let label = file_label(path);
        rep.files.push(label.clone());
        let f = File::open(path)
            .map_err(|_| crate::error::Error::Format(format!("cannot open '{label}'")))?;
        let size = meta.len();
        let mut off = 0u64;
        while off < size {
            if stop() {
                rep.error = Some("stopped".into());
                break 'files;
            }
            if rep.bytes_read >= cap || rep.blocks.len() >= MAX_BLOCKS {
                rep.truncated = true;
                break 'files;
            }
            let len = block.min(size - off);
            let dst = &mut buf[..len as usize];
            let at = started.elapsed().as_secs_f64();
            let t0 = Instant::now();
            if let Err(e) = read_exact_at(&f, dst, off) {
                rep.error = Some(format!(
                    "read failed in '{label}' at offset {off}: {}",
                    e.kind()
                ));
                break 'files;
            }
            let ms = t0.elapsed().as_secs_f64() * 1e3;
            let sha = hex::encode(Sha256::digest(&*dst));
            rep.histogram[bucket(ms)] += 1;
            times.push(ms);
            rep.bytes_read += len;
            if ms >= cfg.stall_ms as f64 {
                rep.stalls_total += 1;
                // Re-read the stalled block once, right away (it may come from the OS cache: that still shows
                // whether the bytes handed over during the stall were the same).
                again.clear();
                let reread = if again.try_reserve_exact(len as usize).is_ok() {
                    again.resize(len as usize, 0);
                    read_exact_at(&f, &mut again, off)
                        .ok()
                        .map(|_| hex::encode(Sha256::digest(&again)) == sha)
                } else {
                    None
                };
                if reread == Some(false) {
                    rep.stall_reread_mismatches += 1;
                }
                if rep.stalls.len() < MAX_STALLS {
                    rep.stalls.push(Stall {
                        file: label.clone(),
                        offset: off,
                        at_s: at,
                        ms,
                        reread_matches: reread,
                    });
                }
            }
            rep.blocks.push(BlockRead {
                file: label.clone(),
                offset: off,
                len,
                at_s: at,
                ms,
                sha256: sha,
            });
            off += len;
        }
    }
    rep.wall_s = started.elapsed().as_secs_f64();
    if rep.wall_s > 0.0 {
        rep.gib_per_s = rep.bytes_read as f64 / (1u64 << 30) as f64 / rep.wall_s;
    }
    times.sort_by(|a, b| a.total_cmp(b));
    rep.p50_ms = percentile(&times, 0.5);
    rep.p99_ms = percentile(&times, 0.99);
    rep.max_ms = times.last().copied().unwrap_or(0.0);
    Ok(rep)
}

/// One block whose digest differs between two passes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BlockMismatch {
    pub file: String,
    pub offset: u64,
    pub ms_before: f64,
    pub ms_now: f64,
    /// Either read was at or over the stall limit of its pass.
    pub with_stall: bool,
}

/// Block-by-block comparison of two passes over the same files.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Comparison {
    pub compared: u64,
    pub mismatches: Vec<BlockMismatch>,
    pub with_stall: u64,
    pub without_stall: u64,
    /// Plain-language reading of the result.
    pub reading: String,
}

/// Loads a previous report (size-capped, CWE-400).
pub fn load_report(path: &Path) -> Result<LatencyReport> {
    use std::io::Read;
    let f = File::open(path)
        .map_err(|_| crate::error::Error::Format("cannot open the previous report".into()))?;
    let mut s = String::new();
    f.take(MAX_PREV_REPORT + 1).read_to_string(&mut s)?;
    if s.len() as u64 > MAX_PREV_REPORT {
        return fmt_err("the previous report is over 256 MiB");
    }
    let r: LatencyReport = serde_json::from_str(&s).map_err(|_| {
        crate::error::Error::Format("the previous report is not a drive-latency report".into())
    })?;
    if r.schema != "nexus-drive-latency/1" || r.blocks.len() > MAX_BLOCKS {
        return fmt_err("the previous report is not a drive-latency report");
    }
    Ok(r)
}

/// Compares two passes by (file name, offset, length).
pub fn compare(before: &LatencyReport, now: &LatencyReport) -> Comparison {
    let lim = |r: &LatencyReport| {
        r.config
            .as_ref()
            .map(|c| c.stall_ms as f64)
            .unwrap_or(1000.0)
    };
    let (lb, ln) = (lim(before), lim(now));
    let index: std::collections::HashMap<(&str, u64, u64), &BlockRead> = before
        .blocks
        .iter()
        .map(|b| ((b.file.as_str(), b.offset, b.len), b))
        .collect();
    let mut c = Comparison::default();
    for b in &now.blocks {
        let Some(p) = index.get(&(b.file.as_str(), b.offset, b.len)) else {
            continue;
        };
        c.compared += 1;
        if p.sha256 != b.sha256 {
            let with_stall = p.ms >= lb || b.ms >= ln;
            if with_stall {
                c.with_stall += 1;
            } else {
                c.without_stall += 1;
            }
            if c.mismatches.len() < MAX_STALLS {
                c.mismatches.push(BlockMismatch {
                    file: b.file.clone(),
                    offset: b.offset,
                    ms_before: p.ms,
                    ms_now: b.ms,
                    with_stall,
                });
            }
        }
    }
    c.reading = if c.compared == 0 {
        "no blocks in common: compare passes over the same files with the same block size".into()
    } else if c.with_stall + c.without_stall == 0 {
        "all compared blocks read the same in both passes".into()
    } else if c.without_stall == 0 {
        "every wrong block came with a stall: points at the drive or its path (controller, link, driver)".into()
    } else if c.with_stall == 0 {
        "wrong blocks came at normal speed: points at memory (RAM, memory controller) rather than the drive".into()
    } else {
        "wrong blocks both with and without stalls: both causes possible; run mem-soak to test RAM alone".into()
    };
    c
}

/// Settings of a RAM soak.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SoakConfig {
    /// Total RAM to test, GiB (1..=1024), split across workers.
    pub gib: u64,
    /// Threads (1..=64), each with its own buffer (slice-run uses 4 workers with 6-7 GB buffers).
    pub workers: u32,
    /// Run time in minutes (1..=1440).
    pub minutes: u64,
}

impl SoakConfig {
    /// Range-checks the settings (CWE-20).
    pub fn validate(&self) -> Result<()> {
        if !(1..=1024).contains(&self.gib) {
            return fmt_err("soak size must be 1 to 1024 GiB");
        }
        if !(1..=64).contains(&self.workers) {
            return fmt_err("workers must be 1 to 64");
        }
        if !(1..=1440).contains(&self.minutes) {
            return fmt_err("soak time must be 1 to 1440 minutes");
        }
        Ok(())
    }
}

/// One wrong word found by the soak.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SoakError {
    pub worker: u32,
    pub pass: u64,
    /// Byte offset inside the worker's buffer.
    pub offset: u64,
    /// Bits that differed (hex); one set bit = a single-bit flip.
    pub xor: String,
    pub bits: u32,
}

/// What the soak found.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SoakReport {
    pub schema: String,
    pub config: Option<SoakConfig>,
    pub bytes_checked: u64,
    pub passes: u64,
    pub wall_s: f64,
    pub gib_per_s: f64,
    pub errors_total: u64,
    pub errors: Vec<SoakError>,
    pub stopped: bool,
}

/// Most error records kept.
const MAX_SOAK_ERRORS: usize = 256;

fn splitmix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn pattern(seed: u64, i: u64) -> u64 {
    splitmix64(seed ^ i.wrapping_mul(0xD6E8_FEB8_6659_FD93))
}

/// Writes and checks a seeded pattern in `cfg.gib` GiB of RAM until the time is up or `stop()` says so.
/// Refuses when the buffers would not fit in free RAM with headroom (DRV-9 paging guard), so the soak tests RAM,
/// not the page file.
pub fn mem_soak(cfg: &SoakConfig, stop: &(dyn Fn() -> bool + Sync)) -> Result<SoakReport> {
    cfg.validate()?;
    let total = cfg.gib << 30;
    if !crate::paging_guard::decide_now(total) {
        return fmt_err(
            "not enough free RAM for this soak size without paging; choose a smaller --gib",
        );
    }
    let per = (total / u64::from(cfg.workers)) / 8;
    let deadline = Instant::now() + Duration::from_secs(cfg.minutes * 60);
    let started = Instant::now();
    let results: Vec<Result<(u64, u64, u64, Vec<SoakError>, bool)>> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..cfg.workers)
            .map(|w| {
                sc.spawn(move || -> Result<(u64, u64, u64, Vec<SoakError>, bool)> {
                    let n = usize::try_from(per)
                        .map_err(|_| crate::error::Error::Format("soak buffer too large".into()))?;
                    let mut buf: Vec<u64> = Vec::new();
                    // SECURITY: fallible reservation (CWE-770).
                    buf.try_reserve_exact(n).map_err(|_| {
                        crate::error::Error::Format("cannot reserve the soak buffer".into())
                    })?;
                    buf.resize(n, 0);
                    let (mut checked, mut passes, mut total_err) = (0u64, 0u64, 0u64);
                    let mut errs = Vec::new();
                    let stopped;
                    let chunk = 1 << 20;
                    'run: loop {
                        let seed =
                            (u64::from(w) << 40) ^ passes.wrapping_mul(0x2545_F491_4F6C_DD1D);
                        for (ci, part) in buf.chunks_mut(chunk).enumerate() {
                            let base = (ci * chunk) as u64;
                            for (j, v) in part.iter_mut().enumerate() {
                                *v = pattern(seed, base + j as u64);
                            }
                        }
                        for (ci, part) in buf.chunks(chunk).enumerate() {
                            if stop() || Instant::now() >= deadline {
                                stopped = stop();
                                break 'run;
                            }
                            let base = (ci * chunk) as u64;
                            for (j, v) in part.iter().enumerate() {
                                let i = base + j as u64;
                                // Read through a volatile load so the compiler cannot reuse the value it wrote.
                                // SAFETY: `v` is a valid, aligned reference into `buf` for the whole loop.
                                let got = unsafe { std::ptr::read_volatile(v) };
                                let want = pattern(seed, i);
                                if got != want {
                                    total_err += 1;
                                    if errs.len() < MAX_SOAK_ERRORS {
                                        let x = got ^ want;
                                        errs.push(SoakError {
                                            worker: w,
                                            pass: passes,
                                            offset: i * 8,
                                            xor: format!("{x:016x}"),
                                            bits: x.count_ones(),
                                        });
                                    }
                                }
                            }
                            checked += (part.len() * 8) as u64;
                        }
                        passes += 1;
                    }
                    Ok((checked, passes, total_err, errs, stopped))
                })
            })
            .collect();
        hs.into_iter()
            .map(|h| h.join().unwrap_or_else(|_| fmt_err("a soak worker failed")))
            .collect()
    });
    let mut rep = SoakReport {
        schema: "nexus-mem-soak/1".into(),
        config: Some(cfg.clone()),
        ..Default::default()
    };
    for r in results {
        let (c, p, t, e, s) = r?;
        rep.bytes_checked += c;
        rep.passes += p;
        rep.errors_total += t;
        rep.stopped |= s;
        for x in e {
            if rep.errors.len() < MAX_SOAK_ERRORS {
                rep.errors.push(x);
            }
        }
    }
    rep.wall_s = started.elapsed().as_secs_f64();
    if rep.wall_s > 0.0 {
        rep.gib_per_s = rep.bytes_checked as f64 / (1u64 << 30) as f64 / rep.wall_s;
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-stall-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn bad_settings_are_refused() {
        for c in [
            LatencyConfig {
                block_mib: 0,
                ..Default::default()
            },
            LatencyConfig {
                block_mib: 65,
                ..Default::default()
            },
            LatencyConfig {
                stall_ms: 5,
                ..Default::default()
            },
        ] {
            assert!(c.validate().is_err());
        }
        for s in [
            SoakConfig {
                gib: 0,
                workers: 1,
                minutes: 1,
            },
            SoakConfig {
                gib: 1,
                workers: 0,
                minutes: 1,
            },
            SoakConfig {
                gib: 1,
                workers: 1,
                minutes: 0,
            },
            SoakConfig {
                gib: 1,
                workers: 65,
                minutes: 1,
            },
        ] {
            assert!(s.validate().is_err());
        }
    }

    #[test]
    fn probe_times_hashes_and_names_files_without_paths() {
        let d = tmp("probe");
        let f = d.join("shard-1.bin");
        std::fs::write(&f, vec![7u8; (2 << 20) + 5]).unwrap();
        let cfg = LatencyConfig {
            block_mib: 1,
            stall_ms: 10,
            max_gib: 0,
        };
        let r = drive_latency(std::slice::from_ref(&f), &cfg, &|| false).unwrap();
        assert_eq!(r.blocks.len(), 3);
        assert_eq!(r.blocks[2].len, 5);
        assert_eq!(r.bytes_read, (2 << 20) + 5);
        assert_eq!(r.histogram.iter().sum::<u64>(), 3);
        assert_eq!(r.files, vec!["shard-1.bin".to_string()]);
        assert!(
            !serde_json::to_string(&r)
                .unwrap()
                .contains(&d.display().to_string()),
            "no paths in the report"
        );
        // Same file again: every block matches.
        let r2 = drive_latency(std::slice::from_ref(&f), &cfg, &|| false).unwrap();
        let c = compare(&r, &r2);
        assert_eq!((c.compared, c.with_stall, c.without_stall), (3, 0, 0));
        // A folder is refused; stop is honoured.
        assert!(drive_latency(std::slice::from_ref(&d), &cfg, &|| false).is_err());
        let s = drive_latency(&[f], &cfg, &|| true).unwrap();
        assert_eq!(s.error.as_deref(), Some("stopped"));
    }

    #[test]
    fn comparison_splits_wrong_blocks_by_stall() {
        let b = |off: u64, ms: f64, sha: &str| BlockRead {
            file: "a".into(),
            offset: off,
            len: 8,
            at_s: 0.0,
            ms,
            sha256: sha.into(),
        };
        let mk = |blocks: Vec<BlockRead>| LatencyReport {
            schema: "nexus-drive-latency/1".into(),
            config: Some(LatencyConfig::default()),
            blocks,
            ..Default::default()
        };
        let before = mk(vec![b(0, 2.0, "x"), b(8, 2.0, "y"), b(16, 2.0, "z")]);
        let now = mk(vec![b(0, 5000.0, "X"), b(8, 2.0, "Y"), b(16, 2.0, "z")]);
        let c = compare(&before, &now);
        assert_eq!((c.compared, c.with_stall, c.without_stall), (3, 1, 1));
        assert!(c.reading.contains("both"));
        let only_stall = compare(&before, &mk(vec![b(0, 5000.0, "X")]));
        assert!(only_stall.reading.contains("drive"));
        let only_normal = compare(&before, &mk(vec![b(8, 2.0, "Y")]));
        assert!(only_normal.reading.contains("memory"));
    }

    #[test]
    fn previous_report_is_checked() {
        let d = tmp("prev");
        let p = d.join("r.json");
        std::fs::write(&p, "{\"schema\":\"other\"}").unwrap();
        assert!(load_report(&p).is_err());
        std::fs::write(&p, "not json").unwrap();
        assert!(load_report(&p).is_err());
        let ok = LatencyReport {
            schema: "nexus-drive-latency/1".into(),
            ..Default::default()
        };
        std::fs::write(&p, serde_json::to_string(&ok).unwrap()).unwrap();
        assert!(load_report(&p).is_ok());
    }

    #[test]
    fn pattern_check_finds_a_planted_flip_and_soak_runs_clean() {
        // The check logic on a small buffer with one flipped bit.
        let seed = 42;
        let mut v: Vec<u64> = (0..1000).map(|i| pattern(seed, i)).collect();
        v[123] ^= 1 << 17;
        let bad: Vec<u64> = (0..1000u64)
            .filter(|&i| v[i as usize] != pattern(seed, i))
            .collect();
        assert_eq!(bad, vec![123]);
        assert_eq!((v[123] ^ pattern(seed, 123)).count_ones(), 1);
        // A real one-minute soak would be too long for a unit test; stop it after the first chunk check.
        let calls = std::sync::atomic::AtomicU32::new(0);
        let stop = || calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) > 3;
        let r = mem_soak(
            &SoakConfig {
                gib: 1,
                workers: 2,
                minutes: 1,
            },
            &stop,
        );
        if let Ok(r) = r {
            assert_eq!(r.errors_total, 0);
            assert!(r.bytes_checked > 0);
        }
    }
}
