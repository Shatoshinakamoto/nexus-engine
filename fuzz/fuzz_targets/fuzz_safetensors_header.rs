//! Fuzz target: `nexus_detect::safetensors::read_safetensors_header`
//! (`UNX-SR-18`). The 8-byte length prefix is the classic hostile input: a
//! huge or lying length must be refused before any allocation (CWE-400).

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let mut cur = Cursor::new(data);
    let _ = nexus_detect::safetensors::read_safetensors_header(
        &mut cur,
        data.len() as u64,
        &nexus_detect::acquire::Limits::default(),
    );
});
