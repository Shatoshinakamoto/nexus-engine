//! Developer micro-profile (not shipped): times tile decode vs SHA-256 vs container overhead on one file.
//!
//! Security: developer probe/benchmark, never shipped or exposed to untrusted input (NIST SP 800-218 PW.8 test tooling).
use nexus_weightpack::{decode_tile, encode_tile, layout::Kind};
use sha2::{Digest, Sha256};
use std::time::Instant;
fn main() {
    let p = std::env::args().nth(1).expect("file");
    let d = std::fs::read(p).expect("read");
    let body = &d[d.len() - 8_000_000..];
    let body = &body[..body.len() / 2 * 2];
    let (c, pl) = encode_tile(body, Some(Kind::Bf16));
    let t = Instant::now();
    for _ in 0..5 {
        let _ = decode_tile(c, &pl, body.len()).unwrap();
    }
    let dt = t.elapsed().as_secs_f64() / 5.0;
    let t = Instant::now();
    for _ in 0..5 {
        let _ = Sha256::digest(body);
    }
    let st = t.elapsed().as_secs_f64() / 5.0;
    let mb = body.len() as f64 / 1e6;
    println!(
        "decode_tile {:.0} MB/s, sha256 {:.0} MB/s",
        mb / dt,
        mb / st
    );
    let n = body.len() / 2;
    let e: Vec<u8> = body
        .as_chunks::<2>()
        .0
        .iter()
        .map(|w| ((u16::from_le_bytes([w[0], w[1]]) >> 7) & 0xFF) as u8)
        .collect();
    let enc = nexus_weightpack::rans::encode(&e);
    let t = Instant::now();
    for _ in 0..5 {
        let _ = nexus_weightpack::rans::decode(&enc, n).unwrap();
    }
    println!(
        "rans exponent stream {:.0} Msym/s",
        n as f64 / 1e6 / (t.elapsed().as_secs_f64() / 5.0)
    );
}
