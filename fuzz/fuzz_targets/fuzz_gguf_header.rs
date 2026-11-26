//! Fuzz target: `nexus_detect::gguf::read_gguf_header` (`UNX-SR-18`).
//! Every malformed GGUF header must come back as `Err`, never a panic or an
//! allocation driven by an unvalidated length (`UNX-SR-03`).

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let mut cur = Cursor::new(data);
    let _ = nexus_detect::gguf::read_gguf_header(
        &mut cur,
        data.len() as u64,
        &nexus_detect::acquire::Limits::default(),
    );
});
