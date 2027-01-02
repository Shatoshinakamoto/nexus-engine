// =============================================================================
// @security NIST SP 800-218 PW.8, CWE-20.
// File: crates/nexus-runtime/tests/bml13_int16_kernels.rs
// Purpose: BML-13 with `NEXUS_CPU_KERNELS=int16`: Q4_K, Q5_K, Q6_K and Q8_0 products run in whole numbers on inputs that
//          were rounded to 16 bits (`panel_int16.rs`). Results differ a little from the default kernels, so two things
//          matter: the difference is as small as documented, and a result never depends on how the product was run
//          (batch size, groups, threads). What is checked and with which data: `bml13_common/mod.rs`.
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
        std::env::set_var("NEXUS_CPU_KERNELS", "int16");
    });
}

#[test]
fn batched_products_have_the_bits_of_single_ones() {
    setup();
    // The mode rounds the inputs, so it must be in use for every number of inputs, or results would depend on it.
    common::batched_products_have_the_bits_of_single_ones(|dtype, _| {
        matches!(
            dtype,
            NexusTensorDtype::Q4_K
                | NexusTensorDtype::Q5_K
                | NexusTensorDtype::Q6_K
                | NexusTensorDtype::Q8_0
        )
    });
}

#[test]
fn grouped_products_have_the_bits_of_single_ones() {
    setup();
    common::grouped_products_have_the_bits_of_single_ones();
}

#[test]
fn products_stay_close_to_the_default_kernels() {
    setup();
    common::against_the_default_kernels(|dtype, got, want| {
        let sum = |v: &mut dyn Iterator<Item = f64>| v.map(|x| x * x).sum::<f64>();
        let size = sum(&mut want.iter().map(|&x| f64::from(x)));
        let off = sum(&mut got
            .iter()
            .zip(want)
            .map(|(a, b)| f64::from(*a) - f64::from(*b)));
        let relative = (off / size).sqrt();
        // Zero would mean that the mode was not in use.
        assert!(
            relative > 0.0 && relative < 2e-4,
            "{}: {relative:e} of the root mean square",
            dtype.as_str()
        );
    });
}

#[test]
fn a_prompt_in_blocks_gives_the_logits_of_one_token_at_a_time() {
    setup();
    common::a_prompt_in_blocks_gives_the_logits_of_one_token_at_a_time();
}
