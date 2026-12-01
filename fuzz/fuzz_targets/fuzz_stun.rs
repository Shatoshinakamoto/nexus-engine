//! Fuzz target: NEXUS's STUN codec and responder (peer swarm plan SWM-1,
//! `nexus_swarm::stun` and `nexus_swarm::responder`). Every byte is
//! attacker-controlled: a UDP datagram from anywhere on the internet.
//! Properties: `parse` answers every input with `Ok` or a `ParseError`, never
//! a panic (CWE-20, CWE-125); the responder answers at most 24 bytes more
//! than the request (anti-amplification, CWE-406); any answer parses and
//! carries the request's transaction id and the source address.

#![no_main]

use std::time::Instant;

use libfuzzer_sys::fuzz_target;
use nexus_swarm::responder::{Responder, ResponderConfig, MAX_GROWTH};
use nexus_swarm::stun;

fuzz_target!(|data: &[u8]| {
    let parsed = stun::parse(data);
    let mut r = Responder::new(ResponderConfig::default());
    let src = "8.8.8.8:4242".parse().unwrap();
    if let Some(answer) = r.handle(src, data, Instant::now()) {
        assert!(answer.len() <= data.len() + MAX_GROWTH);
        let a = stun::parse(&answer).expect("our own answer parses");
        assert_eq!(a.xor_mapped, Some(src));
        assert_eq!(Some(a.txid), parsed.ok().map(|p| p.txid));
    }
});
