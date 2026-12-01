//! Fuzz target: signed swarm envelopes and adverts (peer swarm plan SWM-3,
//! `nexus_swarm::envelope::open`, `nexus_swarm::advert::verify`,
//! `AdvertBook::accept`). Every byte is attacker-controlled: an advert from
//! the LAN, a rendezvous or a peer. Property: an answer or a fixed refusal,
//! never a panic or unbounded work (CWE-20, CWE-400); canonical encoding of
//! any parsed value never panics.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nexus_swarm::advert::{self, AdvertBook};
use nexus_swarm::envelope::{self, MessageType};

fuzz_target!(|data: &[u8]| {
    let _ = envelope::open(data, MessageType::Advert);
    let _ = advert::verify(data, 1_000);
    let mut book = AdvertBook::new(4);
    let _ = book.accept(data, 1_000);
    if data.len() <= envelope::MAX_ENVELOPE_LEN {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) {
            let _ = envelope::canonical(&v);
        }
    }
});
