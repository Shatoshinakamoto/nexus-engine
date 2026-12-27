//! Fuzz target: `nexus_runtime::fuzz_whisper_ggml` (`NFL-7`, rule `UNX-SR-18`: no parser without hostile tests).
//! The sizes, word list and tensor table of a whisper.cpp `ggml-*.bin` file are the hostile input.
//! Every malformed file must come back as an error, never a panic, a hang, an overflow or an allocation sized from an
//! unchecked length (CWE-20, CWE-125, CWE-190, CWE-400; NIST SI-10).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = nexus_runtime::fuzz_whisper_ggml(data);
});
