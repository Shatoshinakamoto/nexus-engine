//! Fuzz target: `nexus_detect::onnx::parse_piper_onnx_json` (`UNX-SR-18`).
//! Hostile JSON (deep nesting, huge strings, duplicate keys) must be refused
//! inside the metadata budget.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = nexus_detect::onnx::parse_piper_onnx_json(data);
});
