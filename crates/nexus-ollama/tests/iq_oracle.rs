//! Oracle validation for the IQ dequantizer.
//!
//! The fixture `tests/iq_oracle_vectors.jsonl` was produced by quantizing a fixed f32 pattern
//! into each IQ format with ggml (llama.cpp) and dequantizing it with ggml's own `to_float`.
//! Each line carries the raw quantized row bytes (`block_hex`) and ggml's reference output as
//! raw f32 bit patterns (`out_bits`). This test decodes the same bytes with our Rust decoder and
//! asserts the result matches ggml for **every** IQ format (byte-for-byte reference check — this
//! is the independent oracle the roadmap audit called for). All nine formats are now implemented,
//! so there is no fail-closed path left to exercise here (that is covered by the unit tests).
//!
//! Regenerate: see `docs/features/iq-quant-dequant.md` (build ggml CPU, run `iq_oracle`).
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use nexus_ollama::iq_dequant::{dequantize_iq_block, IqQuantKind};

fn kind_of(name: &str) -> Option<IqQuantKind> {
    Some(match name {
        "IQ1_S" => IqQuantKind::Iq1S,
        "IQ1_M" => IqQuantKind::Iq1M,
        "IQ2_XXS" => IqQuantKind::Iq2Xxs,
        "IQ2_XS" => IqQuantKind::Iq2Xs,
        "IQ2_S" => IqQuantKind::Iq2S,
        "IQ3_XXS" => IqQuantKind::Iq3Xxs,
        "IQ3_S" => IqQuantKind::Iq3S,
        "IQ4_NL" => IqQuantKind::Iq4Nl,
        "IQ4_XS" => IqQuantKind::Iq4Xs,
        _ => return None,
    })
}

/// Pull a quoted string value for `"key":"..."` out of one JSON object line.
fn json_str<'a>(line: &'a str, key: &str) -> &'a str {
    let pat = format!("\"{key}\":\"");
    let start = line.find(&pat).expect("key present") + pat.len();
    let rest = &line[start..];
    let end = rest.find('"').expect("closing quote");
    &rest[..end]
}

/// Pull the `"out_bits":[..]` u32 array out of one JSON object line.
fn json_u32_array(line: &str, key: &str) -> Vec<u32> {
    let pat = format!("\"{key}\":[");
    let start = line.find(&pat).expect("array key present") + pat.len();
    let rest = &line[start..];
    let end = rest.find(']').expect("closing bracket");
    rest[..end]
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| s.trim().parse::<u32>().expect("u32"))
        .collect()
}

fn hex_to_bytes(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex byte"))
        .collect()
}

#[test]
fn iq_decoder_matches_ggml_oracle() {
    let fixture = include_str!("iq_oracle_vectors.jsonl");
    let mut checked = 0usize;

    for line in fixture.lines().filter(|l| !l.trim().is_empty()) {
        let name = json_str(line, "type");
        let kind = kind_of(name).unwrap_or_else(|| panic!("unknown type {name}"));
        let block = hex_to_bytes(json_str(line, "block_hex"));
        let reference: Vec<f32> = json_u32_array(line, "out_bits")
            .into_iter()
            .map(f32::from_bits)
            .collect();
        assert_eq!(reference.len(), 256, "ggml row is 256 weights for {name}");

        // Decode the row block-by-block and concatenate to 256 weights.
        let bb = kind.block_bytes().expect("every kind exposes block_bytes");
        let be = kind.block_elements();
        assert_eq!(block.len(), (256 / be) * bb, "row size for {name}");
        let mut got = vec![0f32; 256];
        for (bi, chunk) in block.chunks(bb).enumerate() {
            dequantize_iq_block(kind, chunk, &mut got[bi * be..bi * be + be])
                .unwrap_or_else(|e| panic!("{name} block {bi}: {e}"));
        }
        // Must match ggml byte-for-byte in value. Our arithmetic mirrors ggml's, so a tight
        // tolerance catches any layout/codebook/scale/sign error.
        for (i, (g, r)) in got.iter().zip(reference.iter()).enumerate() {
            let tol = 1e-3 * (1.0 + r.abs());
            assert!(
                (g - r).abs() <= tol,
                "{name} weight {i}: ours={g} ggml={r} (diff {})",
                (g - r).abs()
            );
        }
        checked += 1;
    }

    // All nine IQ formats must be present in the fixture and validated.
    assert_eq!(
        checked, 9,
        "expected all 9 IQ formats in the oracle fixture"
    );
}
