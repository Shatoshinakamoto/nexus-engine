//! Fuzz target: `nexus_detect::gguf::read_gguf_tensors` (`UNX-SR-18`).
//! The tensor-list section is parsed only inside the metadata budget and
//! relative to a parsed header; a hostile count, a truncated list or a
//! lying offset must end in `Err`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let mut cur = Cursor::new(data);
    let Ok(header) = nexus_detect::gguf::read_gguf_header(
        &mut cur,
        data.len() as u64,
        &nexus_detect::acquire::Limits::default(),
    ) else {
        // A hostile header is refused before tensors are even looked at.
        return;
    };
    let mut cur = Cursor::new(data);
    let _ = nexus_detect::gguf::read_gguf_tensors(
        &mut cur,
        data.len() as u64,
        &header,
        &nexus_detect::acquire::Limits::default(),
    );
});
