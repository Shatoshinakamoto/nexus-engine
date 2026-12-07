#![no_main]
//! ADR-038 E4: hostile bytes into the `P2PG` frame decoder. Accepted frames must re-encode to the same bytes.

use libfuzzer_sys::fuzz_target;
use nexus_p2pg::frame::{decode, encode};

/// A small cap keeps oversize lengths visible to the fuzzer quickly.
const CAP: usize = 1 << 16;

fuzz_target!(|data: &[u8]| {
    if let Ok((f, used)) = decode(data, CAP) {
        assert!(f.payload.len() <= CAP && used <= data.len());
        let again = encode(f.header.msg_type, f.header.session_id, f.header.sequence, &f.payload, CAP).expect("within cap");
        assert_eq!(&again[..], &data[..used]);
    }
});
