//! File: crates/nexus-catdb/examples/dba12_server_study.rs
//!
//! Purpose: DBA-12 `[study]` (docs/roadmap/DBRT-ARCHITECTURE-PLAN.md §6):
//! measures genuine TCP loopback RPC latency (`std::net::TcpListener`/`TcpStream`, `TCP_NODELAY`)
//! comparing:
//!   (A) Per-prompt category retrieval (1 RPC per prompt returning top-k passages)
//!   (B) Per-token remote MoE expert serving across batch sizes 1, 4, 16, 32
//!       (quantifying per-token decode cost when a dense client fetches/executes MoE experts remotely)
//!
//! Security: developer probe/benchmark, never shipped or exposed to untrusted input (NIST SP 800-218 PW.8 test tooling).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Instant;

fn pct(samples: &mut [f64], p: f64) -> f64 {
    samples.sort_by(|a, b| a.total_cmp(b));
    let i = (((samples.len() - 1) as f64) * p).round() as usize;
    samples[i]
}

fn spawn_echo_rpc_server() -> (std::net::SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_nodelay(true);
            let mut hdr = [0u8; 8];
            while stream.read_exact(&mut hdr).is_ok() {
                let op = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
                let req_len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
                let mut req = vec![0u8; req_len];
                if req_len > 0 && stream.read_exact(&mut req).is_err() {
                    break;
                }
                if op == 0xffff_ffff {
                    return;
                }
                // op 1 = prompt context retrieval (~2 KB context block)
                // op 2 = batched MoE expert projection for B tokens * 4096 bytes activation
                let reply_len: usize = match op {
                    1 => 2048,
                    2 => req_len.max(64),
                    _ => 64,
                };
                // Simulate tiny compute work proportional to reply size
                let mut acc = 0u64;
                for (idx, b) in req.iter().enumerate() {
                    acc = acc.wrapping_add((*b as u64).wrapping_mul(idx as u64 + 1));
                }
                let mut resp = vec![0u8; 4 + reply_len];
                resp[..4].copy_from_slice(&(reply_len as u32).to_le_bytes());
                resp[4] = (acc & 0xff) as u8;
                if stream.write_all(&resp).is_err() {
                    break;
                }
            }
        }
    });
    (addr, handle)
}

fn rpc_call(stream: &mut TcpStream, op: u32, payload: &[u8]) -> Vec<u8> {
    let mut hdr = [0u8; 8];
    hdr[..4].copy_from_slice(&op.to_le_bytes());
    hdr[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    stream.write_all(&hdr).unwrap();
    if !payload.is_empty() {
        stream.write_all(payload).unwrap();
    }
    let mut rlen_buf = [0u8; 4];
    stream.read_exact(&mut rlen_buf).unwrap();
    let rlen = u32::from_le_bytes(rlen_buf) as usize;
    let mut out = vec![0u8; rlen];
    stream.read_exact(&mut out).unwrap();
    out
}

fn main() {
    let (addr, server_thread) = spawn_echo_rpc_server();
    let mut client = TcpStream::connect(addr).unwrap();
    client.set_nodelay(true).unwrap();

    println!("=== DBA-12 Database-Server Model Runtime Study (Real TCP Loopback) ===");

    // (A) Per-prompt retrieval: 1 RPC per prompt (400 prompts)
    let prompt_req = vec![42u8; 256];
    let mut prompt_us = Vec::with_capacity(400);
    for _ in 0..400 {
        let t0 = Instant::now();
        let _ = rpc_call(&mut client, 1, &prompt_req);
        prompt_us.push(t0.elapsed().as_secs_f64() * 1e6);
    }
    let p50_prompt = pct(&mut prompt_us.clone(), 0.50);
    let p95_prompt = pct(&mut prompt_us, 0.95);
    println!(
        "Per-prompt retrieval (1 RPC/prompt): p50={:.1} us p95={:.1} us (amortized over 128-tok reply = {:.2} us/tok)",
        p50_prompt,
        p95_prompt,
        p50_prompt / 128.0
    );

    // (B) Per-token remote MoE experts across 32 layers per token vs batched [1, 4, 16, 32]
    let n_layers = 32usize;
    let act_dim_bytes = 2048usize;
    for batch in [1usize, 4, 16, 32] {
        let payload = vec![7u8; batch * act_dim_bytes];
        let mut step_ms = Vec::with_capacity(20);
        for _ in 0..20 {
            let t0 = Instant::now();
            for _layer in 0..n_layers {
                let _ = rpc_call(&mut client, 2, &payload);
            }
            step_ms.push(t0.elapsed().as_secs_f64() * 1e3);
        }
        let step_p50 = pct(&mut step_ms, 0.50);
        let tok_per_sec = (batch as f64) * 1000.0 / step_p50.max(1e-6);
        let eff_ms_per_tok = step_p50 / (batch as f64);
        println!(
            "Remote MoE 32-layer step batch={:<2}: loopback_step_p50={:.3} ms (per-tok={:.3} ms, {:.1} agg tok/s) | WAN +15ms RTT estimate = {:.1} ms/step",
            batch,
            step_p50,
            eff_ms_per_tok,
            tok_per_sec,
            step_p50 + (n_layers as f64) * 15.0
        );
    }

    // Shutdown cleanly
    let _ = client.write_all(&[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
    drop(client);
    let _ = TcpStream::connect(addr);
    let _ = server_thread.join();
}
