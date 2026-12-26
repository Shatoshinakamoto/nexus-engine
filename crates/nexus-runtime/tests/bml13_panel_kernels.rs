// =============================================================================
// @security NIST SP 800-218 PW.8, CWE-20.
// File: crates/nexus-runtime/tests/bml13_panel_kernels.rs
// Purpose: BML-13 with `NEXUS_PANEL_KERNELS=1`: the engine lays the inputs of a product out once and runs the panel
//          kernels of `nexus-ternary-kernels` on them. The switch may only change the speed: every product must have the
//          bits of the default kernels. What is checked and with which data: `bml13_common/mod.rs`.
// Inputs/Outputs, trust boundaries, security controls, dependencies: see `bml13_common/mod.rs`.
// =============================================================================

mod bml13_common;

use bml13_common as common;
use nexus_ollama::NexusTensorDtype;
use std::sync::Once;

/// The switch under test, set before anything reads it.
fn setup() {
    static ENV: Once = Once::new();
    ENV.call_once(|| {
        common::common_switches();
        std::env::set_var("NEXUS_PANEL_KERNELS", "1");
    });
}

#[test]
fn batched_products_have_the_bits_of_single_ones() {
    setup();
    common::batched_products_have_the_bits_of_single_ones(|dtype, inputs| match dtype {
        NexusTensorDtype::Q4_K | NexusTensorDtype::Q5_K | NexusTensorDtype::Q6_K => true,
        // Q8_0 keeps its present kernel for one input and for groups of 7 and 8.
        NexusTensorDtype::Q8_0 => (2..=6).contains(&inputs),
        _ => false,
    });
}

#[test]
fn grouped_products_have_the_bits_of_single_ones() {
    setup();
    common::grouped_products_have_the_bits_of_single_ones();
}

#[test]
fn products_have_the_bits_of_the_default_kernels() {
    setup();
    common::against_the_default_kernels(|dtype, got, want| {
        let bits = |v: &[f32]| v.iter().map(|x| x.to_bits()).collect::<Vec<_>>();
        assert_eq!(bits(got), bits(want), "{}", dtype.as_str());
    });
}

#[test]
fn a_prompt_in_blocks_gives_the_logits_of_one_token_at_a_time() {
    setup();
    common::a_prompt_in_blocks_gives_the_logits_of_one_token_at_a_time();
}
