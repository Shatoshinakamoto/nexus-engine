//! Fuzz target: the `.nxz` compressed-update decoder (roadmap NT-13,
//! `nexus_runtime::nxu_wire`). Every byte is attacker-controlled: a packed
//! update from any peer. `read_header` and `unpack` must answer every input
//! with `Ok` or a `WireRefusal`, never a panic, a hang, or an allocation
//! larger than the cap (CWE-409 decompression bomb, CWE-400, CWE-20). As a
//! second property, packing the input and unpacking it again must give the
//! same bytes back (lossless, both codecs, every stride).

#![no_main]

use libfuzzer_sys::fuzz_target;
use nexus_runtime::nxu_wire::{pack, read_header, unpack, Codec};

/// Decode cap for this target: 1 MiB, so a lying header cannot allocate more.
const CAP: u64 = 1 << 20;

fuzz_target!(|data: &[u8]| {
    // A fixed "previous update" the receiver holds, for round deltas.
    let prev: Vec<u8> = (0..512u32).map(|i| (i * 7 % 251) as u8).collect();
    let _ = read_header(data, CAP);
    if let Ok(out) = unpack(data, CAP, |_| Some(prev.clone())) {
        assert!(out.len() as u64 <= CAP);
    }
    // Round trip: lossless for any non-empty bytes (an empty update is
    // refused by both sides), with and without a previous update.
    if data.is_empty() {
        assert!(pack(data, Codec::Shuffle { stride: 1 }, None).is_err());
    } else if data.len() <= 64 * 1024 {
        let stride = [1u8, 2, 4][data.first().map_or(0, |b| (*b % 3) as usize)];
        for (codec, p) in [
            (Codec::Shuffle { stride }, None),
            (Codec::DeltaShuffle { stride }, Some(prev.as_slice())),
        ] {
            let z = pack(data, codec, p).expect("pack");
            let back = unpack(&z, CAP, |_| Some(prev.clone())).expect("unpack");
            assert_eq!(back, data);
        }
    }
});
