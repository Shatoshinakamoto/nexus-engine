//! File: crates/nexus-swarm/examples/stun_probe.rs
//!
//! Purpose: manual and archived check for task `SWM-1`: query the default NEXUS STUN list (or `host:port`
//! arguments) from one UDP socket, print what each server saw and the NAT mapping class.
//!
//! Usage: `cargo run -p nexus-swarm --example stun_probe [host:port ...]`
//!
//! Security: uses the client's public-address rules (never lab mode). The machine's own public address is printed
//! fully redacted (only the port is kept, `addr::redact_for_log`) unless `NEXUS_STUN_PROBE_SHOW_IP=1`, so logs do not carry the
//! tester's address (CWE-532, CWE-200).

use std::net::SocketAddr;

use nexus_swarm::client::{self, QueryOptions};
use nexus_swarm::servers::DEFAULT_STUN_SERVERS;
use tokio::net::UdpSocket;

/// Hide the whole address for logs unless the tester opts in.
fn redact(a: SocketAddr) -> String {
    if std::env::var("NEXUS_STUN_PROBE_SHOW_IP").as_deref() == Ok("1") {
        return a.to_string();
    }
    nexus_swarm::addr::redact_for_log(a)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let names: Vec<String> = if args.is_empty() {
        DEFAULT_STUN_SERVERS.iter().map(|s| s.to_string()).collect()
    } else {
        args
    };
    let opts = QueryOptions::default();
    let sock = UdpSocket::bind("0.0.0.0:0").await.expect("bind");
    let mut servers = Vec::new();
    for n in &names {
        match client::resolve_server(n, false).await {
            // IPv4 only, to match the IPv4 socket.
            Ok(addrs) => match addrs.into_iter().find(|a| a.is_ipv4()) {
                Some(a) => {
                    println!("server {n} -> {a}");
                    servers.push(a);
                }
                None => println!("server {n}: no IPv4 address"),
            },
            Err(e) => println!("server {n}: {e}"),
        }
    }
    let report = client::probe_mapping(&sock, &servers, &opts).await;
    let mut ok = 0;
    for o in &report.observations {
        match &o.result {
            Ok(m) => {
                ok += 1;
                println!("answer from {}: reflexive {}", o.server, redact(*m));
            }
            Err(e) => println!("answer from {}: error: {e}", o.server),
        }
    }
    println!("mapping: {:?}", report.behaviour);
    println!("answered: {ok} of {}", report.observations.len());
    std::process::exit(if ok > 0 { 0 } else { 1 });
}
