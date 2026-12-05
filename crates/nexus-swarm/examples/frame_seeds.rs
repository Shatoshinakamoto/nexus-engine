//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! Writes the seed corpus for `fuzz_swarm_frame` (peer swarm plan SWM-6).
//!
//! Usage: `cargo run -p nexus-swarm --example frame_seeds -- fuzz/corpus/fuzz_swarm_frame`
//!
//! Seeds: stored and compressed frames from the real encoder, plus refusals the decoder must handle (a bomb over the
//! fuzz cap, a lying length, an unknown kind, a short header). Test data only; no secrets.

use nexus_swarm::frame::encode;

fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("output folder"));
    std::fs::create_dir_all(&dir).expect("create folder");
    let text = b"layer.0.attn_q slice ".repeat(60);
    let deflated = encode(&text).unwrap();
    let mut lying = deflated.clone();
    lying[1..5].copy_from_slice(&100u32.to_be_bytes());
    let seeds: Vec<(&str, Vec<u8>)> = vec![
        ("stored_empty", encode(b"").unwrap()),
        ("stored_text", encode(b"hello slice").unwrap()),
        ("deflate_text", deflated),
        ("deflate_zeros", encode(&vec![0u8; 60_000]).unwrap()),
        ("bomb_over_cap", encode(&vec![0u8; 1 << 20]).unwrap()),
        ("lying_length", lying),
        ("bad_kind", vec![9, 0, 0, 0, 3, b'a', b'b', b'c']),
        ("short", vec![2, 0, 0]),
    ];
    for (name, bytes) in &seeds {
        std::fs::write(dir.join(name), bytes).expect("write seed");
    }
    println!("wrote {} seeds", seeds.len());
}
