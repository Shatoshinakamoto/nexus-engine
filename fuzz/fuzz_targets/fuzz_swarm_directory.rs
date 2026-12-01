//! Fuzz target: swarm directory and exchange wire parsers (peer swarm plan
//! SWM-7 / SWM-8): `discovery::parse_lookup` (a rendezvous or peer's lookup
//! answer), `discovery::parse_lan_packet`, `exchange::Request::decode` and
//! `exchange::decode_answer`. Every byte is attacker-controlled. Properties:
//! a result or a refusal, never a panic or an out-of-bounds read (CWE-125,
//! CWE-20); a decoded request re-encodes to exactly the input.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nexus_swarm::discovery::{parse_lan_packet, parse_lookup, MAX_LOOKUP};
use nexus_swarm::exchange::{decode_answer, Request};

fuzz_target!(|data: &[u8]| {
    if let Some(v) = parse_lookup(data) {
        assert!(v.len() <= MAX_LOOKUP);
    }
    let _ = parse_lan_packet(data);
    if let Some(r) = Request::decode(data) {
        assert_eq!(r.encode(), data);
    }
    let _ = decode_answer(data);
});
