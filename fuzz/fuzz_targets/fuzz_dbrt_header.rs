//! Fuzz target: `nexus_ollama::dbrt::parse_dbrt_header` (`DBRT-NX-1`, rule `UNX-SR-18`: no parser without hostile
//! tests). The 8-byte header length, the JSON tensor table (dtype, shape, offset, nbytes, sha256) and the extents'
//! relation to the file length are the hostile inputs: every malformed file must come back as `Err`, never a panic,
//! a hang, an overflow or an allocation sized from an unvalidated length (CWE-20, CWE-190, CWE-400).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The input is the file's leading bytes; also try a claimed length larger than the data so extents that
    // point past the prefix are exercised.
    let _ = nexus_ollama::dbrt::parse_dbrt_header(data, data.len() as u64);
    let _ = nexus_ollama::dbrt::parse_dbrt_header(data, (data.len() as u64).saturating_mul(4).saturating_add(4096));
});
