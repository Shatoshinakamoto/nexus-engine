//! Fuzz target: `nexus_detect::sniff::sniff_reader` (`UNX-SR-18`). One target
//! over the dispatcher covers every magic check plus the ZIP and tar listing
//! readers (declared-count lies, EOCD games, truncated members).

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    let mut cur = Cursor::new(data);
    let _ = nexus_detect::sniff::sniff_reader(
        &mut cur,
        data.len() as u64,
        Path::new("fuzz.bin"),
        &nexus_detect::registry::FormatRegistry::builtin(),
        &nexus_detect::acquire::Limits::default(),
    );
});
