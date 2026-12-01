//! Fuzz target: swarm slice manifests and have-maps (peer swarm plan SWM-4,
//! `nexus_swarm::manifest::decode`, `HaveMap::from_bytes`). Every byte is
//! attacker-controlled: a manifest or bitmap sent by a peer. Properties: a
//! result or a fixed refusal, never a panic or a huge allocation (CWE-400,
//! CWE-789, CWE-190); a decoded manifest re-encodes to exactly the input
//! (one encoding per manifest) and its ranges tile every file.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nexus_swarm::manifest::{decode, HaveMap};

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = decode(data) {
        assert_eq!(m.encode(), data);
        let covered: u64 = m.slices.iter().map(|s| s.bytes).sum();
        assert_eq!(covered, m.total_bytes());
        let _ = m.swarm_id();
    }
    if let Some((&n, rest)) = data.split_first() {
        if let Some(h) = HaveMap::from_bytes(n as usize * 8 + 3, rest) {
            assert_eq!(h.to_bytes(), rest);
        }
    }
});
