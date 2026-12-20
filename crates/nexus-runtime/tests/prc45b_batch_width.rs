// =============================================================================
// prc45b_batch_width.rs — RTM-6 / PRC-45b: measured c(W), batch-width search and seeding on a real engine
// =============================================================================
// Purpose: on a synthetic compiled model, `measure_width_costs` and `choose_batch_width` return bounded, positive
//          measurements; the chosen width is one the search actually measured; `seed_width_costs` fills only
//          unmeasured widths and ignores bad values (CWE-20). Timing values are not asserted (machine dependent).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::batch_width::{choose_batch_width, measure_batch_step_us, measure_width_costs};
use nexus_runtime::NexusEngine;
use std::fs;
use std::path::PathBuf;

#[test]
fn measurements_are_bounded_and_seeding_respects_existing_values() {
    let dir =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("prc45b_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let model = dir.join("dense.nexus");
    compile_gguf(
        &src,
        &model,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let engine = NexusEngine::load(&model, Some(512)).unwrap();

    let c = measure_width_costs(&engine, 4, 2).unwrap();
    assert_eq!(c.len(), 5);
    assert_eq!(c[0], 0);
    assert!(c[1..].iter().all(|&us| us > 0));
    // SECURITY: out-of-range requests are refused, not clamped (CWE-20, CWE-400).
    assert!(measure_width_costs(&engine, 17, 2).is_err());
    assert!(measure_width_costs(&engine, 4, 0).is_err());
    assert!(measure_batch_step_us(&engine, 65, 2).is_err());

    let choice = choose_batch_width(&engine, 8, 2).unwrap();
    assert!((1..=8).contains(&choice.width));
    assert!(choice
        .measured_step_us
        .iter()
        .any(|(b, _)| *b == choice.width));
    assert!(choice.measured_step_us.len() <= nexus_runtime::batch_width::MAX_EVALS);

    let mut table = [0.0; nexus_runtime::spec_adaptive::MAX_WIDTH + 1];
    table[1] = 2.5;
    table[2] = f64::NAN;
    table[3] = -1.0;
    engine.seed_width_costs(&table);
    let got = engine.width_costs();
    assert_eq!(got[1], 2.5);
    assert_eq!((got[2], got[3]), (0.0, 0.0), "bad entries ignored");
    table[1] = 9.0;
    engine.seed_width_costs(&table);
    assert_eq!(engine.width_costs()[1], 2.5, "existing measurement kept");
    let _ = fs::remove_dir_all(&dir);
}
