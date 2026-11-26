//! Fuzz target: `nexus_detect::onnx::read_onnx_reader` and
//! `nexus_detect::onnx::sniff_onnx_prefix` (`UNX-SR-18`). Protobuf wire
//! chaos: overflowing varints, wrong wire types and truncated fields must
//! all end in `Err`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let mut cur = Cursor::new(data);
    let _ = nexus_detect::onnx::read_onnx_reader(
        &mut cur,
        data.len() as u64,
        &nexus_detect::acquire::Limits::default(),
    );
    let prefix_len = data.len().min(64);
    let _ = nexus_detect::onnx::sniff_onnx_prefix(&data[..prefix_len]);
});
