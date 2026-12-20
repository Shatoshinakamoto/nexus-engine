//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! File: crates/nexus-swarm/examples/manifest_seeds.rs
//!
//! Purpose: writes fuzz seeds for `fuzz_swarm_manifest` (peer swarm plan SWM-4) into the folder given as the only
//! argument: a valid manifest over two small in-memory files and malformed variants. No real model data is used.

use nexus_swarm::manifest::{self, Range, Shard, SourceFormat};

fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("output folder"));
    std::fs::create_dir_all(&dir).expect("create folder");
    let files: Vec<Vec<u8>> = vec![
        (0..600u32).map(|i| i as u8).collect(),
        (0..200u32).map(|i| (i * 3) as u8).collect(),
    ];
    let shards = files
        .iter()
        .map(|f| Shard {
            bytes: f.len() as u64,
            sha256: [1u8; 32],
        })
        .collect();
    let tensors = vec![
        (
            "head".to_string(),
            vec![Range {
                shard: 0,
                offset: 64,
                len: 100,
            }],
        ),
        (
            "blk.0.experts[0..4)".to_string(),
            vec![
                Range {
                    shard: 0,
                    offset: 200,
                    len: 300,
                },
                Range {
                    shard: 1,
                    offset: 0,
                    len: 20,
                },
            ],
        ),
        (
            "tail".to_string(),
            vec![Range {
                shard: 1,
                offset: 40,
                len: 100,
            }],
        ),
    ];
    let m = manifest::build(
        SourceFormat::Gguf,
        [2u8; 32],
        shards,
        tensors,
        |s, off, buf| {
            buf.copy_from_slice(&files[s as usize][off as usize..off as usize + buf.len()]);
            Ok(())
        },
    )
    .expect("build");
    let good = m.encode();
    let write = |name: &str, b: &[u8]| std::fs::write(dir.join(name), b).expect("write");
    write("01_valid", &good);
    write("02_truncated", &good[..good.len() - 7]);
    let mut gap = m.clone();
    gap.slices.pop();
    write("03_gap", &gap.encode());
    let mut dup = m.clone();
    let s = dup.slices[0].clone();
    dup.slices.push(s);
    write("04_overlap", &dup.encode());
    let mut huge = good[..57].to_vec();
    huge.extend_from_slice(&u32::MAX.to_be_bytes());
    write("05_huge_count", &huge);
    write("06_prefix_only", b"NEXUS-SWARM-V1\nmanifest\n");
    write("07_empty", b"");
}
