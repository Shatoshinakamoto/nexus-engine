//! Fuzz target: swarm session frames (peer swarm plan SWM-6, decision SWM-D11,
//! `nexus_swarm::frame::decode`). Every byte is attacker-controlled: one message
//! read from a peer's stream after TLS decryption. Properties: a result or a
//! fixed refusal, never a panic; the output is never larger than the cap
//! (decompression bombs refused, CWE-409, CWE-400); an accepted message
//! re-encodes and decodes to itself.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nexus_swarm::frame::{decode, encode};

/// A small cap keeps bombs visible to the fuzzer quickly.
const CAP: usize = 1 << 16;

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = decode(data, CAP) {
        assert!(msg.len() <= CAP);
        let again = encode(&msg).expect("an accepted message is within the cap");
        assert_eq!(decode(&again, CAP).expect("own frames decode"), msg);
    }
});
