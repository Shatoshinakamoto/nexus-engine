//! Fourth mode deep-grid column 16 (WebGPU / Vulkan host-visible buffer co-execution) for Domains III, IV, V, IX, X, XI
//! and XIII in nexus-runtime (the other domains' cells live next to their engines: VII and VIII in nexus-proxy tests).
//!
//! GENERATED cell tests (one literal test per topic, covering copies #1..#8) because the FM-V evidence script reads
//! literal `/// CAP-...:` doc lines. Every test is `#[ignore]`: a cloud run shows `ignored` (never `ok`), so no id can be
//! ticked without a real GPU. On the owner's PC (after the owner's yes, see docs/security/gpu-safety-rules.md):
//!   NEXUS_GPU_CELLS=1 cargo test -p nexus-runtime --test fourth_mode_gpu_cells -- --ignored --test-threads=1
//! Safety: all GPU work goes through `nexus_runtime::fourth_mode_gpu_coexec` -> `nexus_ternary_kernels::gpu_safety`
//! (primary backends only, one job at a time, 1.5 s bounded waits, size caps, cancellable). A run with no hardware
//! adapter FAILS (it never silently passes). Engines are left exactly as they started.
//!
//! Security references in this file: CWE-190, CWE-362 (cited in the comments below).

use nexus_runtime::fourth_mode_deep_grid::{deep_cap_id, DeepColumn, DeepEngine};
use nexus_runtime::fourth_mode_deep_record::{record_stream, RecordEngine, RecordTopic};
use nexus_runtime::fourth_mode_gpu_coexec::check_gpu_coexec;
use nexus_runtime::fourth_mode_iii_v_deep::IiiVDeepTopic;
use nexus_runtime::fourth_mode_ix_x_deep::IxXDeepTopic;
use nexus_runtime::fourth_mode_world_swe_deep::{deep_stream, WsDeepEngine, WsDeepTopic};
use nexus_runtime::fourth_mode_xi_deep::XiDeepTopic;

/// Runs column 16 for copies #1..#8 of one record-engine topic and asserts the ids.
fn rec_topic<T: RecordTopic>(t: T, want: [u32; 8]) {
    for copy in 1..=8u8 {
        let mut e = RecordEngine::new(t, copy).unwrap();
        let cfg = e.config().clone();
        let x = record_stream(t, &cfg, 0, 2).unwrap();
        let before = e.save_state();
        let ev = check_gpu_coexec(&mut e, &x).unwrap_or_else(|x| panic!("{t:?} copy {copy}: {x}"));
        let (d, tp) = t.domain_topic();
        assert_eq!(ev.cap_id, want[copy as usize - 1], "{t:?} copy {copy}");
        assert_eq!(
            ev.cap_id,
            deep_cap_id(d, tp, copy, DeepColumn::GpuCoExec).unwrap()
        );
        assert_eq!((ev.copy, ev.config_sha256.len()), (copy, 64));
        assert_eq!(e.save_state(), before, "engine left as it started");
    }
}

/// Same for the world-state / software-agent engines (Domain XIII).
fn ws_topic(t: WsDeepTopic, want: [u32; 8]) {
    for copy in 1..=8u8 {
        let mut e = WsDeepEngine::new(t, copy).unwrap();
        let cfg = e.config().clone();
        let x = deep_stream(t, &cfg, 0, 2).unwrap();
        let before = e.save_state();
        let ev = check_gpu_coexec(&mut e, &x).unwrap_or_else(|x| panic!("{t:?} copy {copy}: {x}"));
        let (d, tp) = t.domain_topic();
        assert_eq!(ev.cap_id, want[copy as usize - 1], "{t:?} copy {copy}");
        assert_eq!(
            ev.cap_id,
            deep_cap_id(d, tp, copy, DeepColumn::GpuCoExec).unwrap()
        );
        assert_eq!(ev.copy, copy);
        assert_eq!(e.save_state(), before, "engine left as it started");
    }
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-3877 CAP-3902 CAP-3927 CAP-3952 CAP-3977 CAP-4002 CAP-4027 CAP-4052: Meta BLT entropy-patched byte-latent codec copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d3_t0_blt() {
    rec_topic(
        IiiVDeepTopic::Blt,
        [3877, 3902, 3927, 3952, 3977, 4002, 4027, 4052],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-4077 CAP-4102 CAP-4127 CAP-4152 CAP-4177 CAP-4202 CAP-4227 CAP-4252: Coconut continuous latent thought BFS reasoner copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d3_t1_coconut() {
    rec_topic(
        IiiVDeepTopic::Coconut,
        [4077, 4102, 4127, 4152, 4177, 4202, 4227, 4252],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-4277 CAP-4302 CAP-4327 CAP-4352 CAP-4377 CAP-4402 CAP-4427 CAP-4452: Titans / MIRAS (YAAD/MONETA/MEMORA) surprise memory copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d3_t2_titans() {
    rec_topic(
        IiiVDeepTopic::Titans,
        [4277, 4302, 4327, 4352, 4377, 4402, 4427, 4452],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-4477 CAP-4502 CAP-4527 CAP-4552 CAP-4577 CAP-4602 CAP-4627 CAP-4652: TTT-MLP fast-weight & Gated DeltaNet-2 recurrence copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d3_t3_tttgdn() {
    rec_topic(
        IiiVDeepTopic::TttGdn,
        [4477, 4502, 4527, 4552, 4577, 4602, 4627, 4652],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-4677 CAP-4702 CAP-4727 CAP-4752 CAP-4777 CAP-4802 CAP-4827 CAP-4852: Native Sparse Attention, MLA & Diff-Attention block copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d3_t4_nsamla() {
    rec_topic(
        IiiVDeepTopic::NsaMla,
        [4677, 4702, 4727, 4752, 4777, 4802, 4827, 4852],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-4877 CAP-4902 CAP-4927 CAP-4952 CAP-4977 CAP-5002 CAP-5027 CAP-5052: Append-only Cell Allocation Table grower copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d4_t0_cat() {
    rec_topic(
        IiiVDeepTopic::Cat,
        [4877, 4902, 4927, 4952, 4977, 5002, 5027, 5052],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-5077 CAP-5102 CAP-5127 CAP-5152 CAP-5177 CAP-5202 CAP-5227 CAP-5252: surprise-driven expert mitosis & null-space splitter copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d4_t1_mitosis() {
    rec_topic(
        IiiVDeepTopic::Mitosis,
        [5077, 5102, 5127, 5152, 5177, 5202, 5227, 5252],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-5277 CAP-5302 CAP-5327 CAP-5352 CAP-5377 CAP-5402 CAP-5427 CAP-5452: verifier-gated .nxdataset self-training ledger copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d4_t2_ledger() {
    rec_topic(
        IiiVDeepTopic::Ledger,
        [5277, 5302, 5327, 5352, 5377, 5402, 5427, 5452],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-5477 CAP-5502 CAP-5527 CAP-5552 CAP-5577 CAP-5602 CAP-5627 CAP-5652: System-2 to System-1 reflex micro-cell compiler copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d4_t3_reflex() {
    rec_topic(
        IiiVDeepTopic::Reflex,
        [5477, 5502, 5527, 5552, 5577, 5602, 5627, 5652],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-5677 CAP-5702 CAP-5727 CAP-5752 CAP-5777 CAP-5802 CAP-5827 CAP-5852: sub-64MB single-cell Lion-4bit trainer copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d4_t4_lion4() {
    rec_topic(
        IiiVDeepTopic::Lion4,
        [5677, 5702, 5727, 5752, 5777, 5802, 5827, 5852],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-5877 CAP-5902 CAP-5927 CAP-5952 CAP-5977 CAP-6002 CAP-6027 CAP-6052: Ollama sha256-blob & GGUF v2/v3 streaming transcoder copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d5_t0_transcoder() {
    rec_topic(
        IiiVDeepTopic::Transcoder,
        [5877, 5902, 5927, 5952, 5977, 6002, 6027, 6052],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-6077 CAP-6102 CAP-6127 CAP-6152 CAP-6177 CAP-6202 CAP-6227 CAP-6252: dense-to-sparse k-means Cell-Major FFN decomposer copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d5_t1_kmeans() {
    rec_topic(
        IiiVDeepTopic::KMeans,
        [6077, 6102, 6127, 6152, 6177, 6202, 6227, 6252],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-6277 CAP-6302 CAP-6327 CAP-6352 CAP-6377 CAP-6402 CAP-6427 CAP-6452: attention-to-SSM hybrid linearization compiler copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d5_t2_linearizer() {
    rec_topic(
        IiiVDeepTopic::Linearizer,
        [6277, 6302, 6327, 6352, 6377, 6402, 6427, 6452],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-6477 CAP-6502 CAP-6527 CAP-6552 CAP-6577 CAP-6602 CAP-6627 CAP-6652: failure-driven on-demand teacher harvester copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d5_t3_harvester() {
    rec_topic(
        IiiVDeepTopic::Harvester,
        [6477, 6502, 6527, 6552, 6577, 6602, 6627, 6652],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-6677 CAP-6702 CAP-6727 CAP-6752 CAP-6777 CAP-6802 CAP-6827 CAP-6852: cross-architecture chimera subspace grafter copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d5_t4_grafter() {
    rec_topic(
        IiiVDeepTopic::Grafter,
        [6677, 6702, 6727, 6752, 6777, 6802, 6827, 6852],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-9877 CAP-9902 CAP-9927 CAP-9952 CAP-9977 CAP-10002 CAP-10027 CAP-10052: 6-Port Parallel Typed Output Head Multiplexer copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d9_t0_typedheads() {
    rec_topic(
        IxXDeepTopic::TypedHeads,
        [9877, 9902, 9927, 9952, 9977, 10002, 10027, 10052],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-10077 CAP-10102 CAP-10127 CAP-10152 CAP-10177 CAP-10202 CAP-10227 CAP-10252: Mid-Pass COMPUTE_TRAP AST Math, BigRat & Unit Solver copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d9_t1_mathtrap() {
    rec_topic(
        IxXDeepTopic::MathTrap,
        [10077, 10102, 10127, 10152, 10177, 10202, 10227, 10252],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-10277 CAP-10302 CAP-10327 CAP-10352 CAP-10377 CAP-10402 CAP-10427 CAP-10452: Embedded SAT/SMT Constraint & Regex DFA Verifier Trap copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d9_t2_satregex() {
    rec_topic(
        IxXDeepTopic::SatRegex,
        [10277, 10302, 10327, 10352, 10377, 10402, 10427, 10452],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-10477 CAP-10502 CAP-10527 CAP-10552 CAP-10577 CAP-10602 CAP-10627 CAP-10652: Zero-Hallucination COPY_SPAN Byte & AST-Subtree Pointer copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d9_t3_copyspan() {
    rec_topic(
        IxXDeepTopic::CopySpan,
        [10477, 10502, 10527, 10552, 10577, 10602, 10627, 10652],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-10677 CAP-10702 CAP-10727 CAP-10752 CAP-10777 CAP-10802 CAP-10827 CAP-10852: Live Incremental Compiler Type-Trap & Contrastive Decoder copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d9_t4_contrast() {
    rec_topic(
        IxXDeepTopic::Contrast,
        [10677, 10702, 10727, 10752, 10777, 10802, 10827, 10852],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-10877 CAP-10902 CAP-10927 CAP-10952 CAP-10977 CAP-11002 CAP-11027 CAP-11052: Aleatoric/Epistemic Uncertainty & ABSTAIN_AND_ASK Gate copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d10_t0_uncertainty() {
    rec_topic(
        IxXDeepTopic::Uncertainty,
        [10877, 10902, 10927, 10952, 10977, 11002, 11027, 11052],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-11077 CAP-11102 CAP-11127 CAP-11152 CAP-11177 CAP-11202 CAP-11227 CAP-11252: Mandatory EC-05 Provenance & Contradiction Graph Preserver copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d10_t1_ec05ledger() {
    rec_topic(
        IxXDeepTopic::Ec05Ledger,
        [11077, 11102, 11127, 11152, 11177, 11202, 11227, 11252],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-11277 CAP-11302 CAP-11327 CAP-11352 CAP-11377 CAP-11402 CAP-11427 CAP-11452: Recursive Self-Contamination & Echo-Chamber Firewall copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d10_t2_echofirewall() {
    rec_topic(
        IxXDeepTopic::EchoFirewall,
        [11277, 11302, 11327, 11352, 11377, 11402, 11427, 11452],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-11477 CAP-11502 CAP-11527 CAP-11552 CAP-11577 CAP-11602 CAP-11627 CAP-11652: Log-Structured .nxdelta Weight Bisect & Surgical Unlearner copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d10_t3_bisectunlearn() {
    rec_topic(
        IxXDeepTopic::BisectUnlearn,
        [11477, 11502, 11527, 11552, 11577, 11602, 11627, 11652],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-11677 CAP-11702 CAP-11727 CAP-11752 CAP-11777 CAP-11802 CAP-11827 CAP-11852: Slopsquatting Package Guard & Trojan-Unicode Sanitizer copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d10_t4_sloptrojan() {
    rec_topic(
        IxXDeepTopic::SlopTrojan,
        [11677, 11702, 11727, 11752, 11777, 11802, 11827, 11852],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-11877 CAP-11902 CAP-11927 CAP-11952 CAP-11977 CAP-12002 CAP-12027 CAP-12052: Cognitive Git fork() / revert() / merge() / diff() Engine copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d11_t0_gitcycle() {
    rec_topic(
        XiDeepTopic::GitCycle,
        [11877, 11902, 11927, 11952, 11977, 12002, 12027, 12052],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-12077 CAP-12102 CAP-12127 CAP-12152 CAP-12177 CAP-12202 CAP-12227 CAP-12252: Binary Latent Thought Packet Bus (100x Text Speed) copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d11_t1_latentbus() {
    rec_topic(
        XiDeepTopic::LatentBus,
        [12077, 12102, 12127, 12152, 12177, 12202, 12227, 12252],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-12277 CAP-12302 CAP-12327 CAP-12352 CAP-12377 CAP-12402 CAP-12427 CAP-12452: 1B-Core-Drafts / 600B-Verifies Speculative Self-Drafter copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d11_t2_selfdraft() {
    rec_topic(
        XiDeepTopic::SelfDraft,
        [12277, 12302, 12327, 12352, 12377, 12402, 12427, 12452],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-12477 CAP-12502 CAP-12527 CAP-12552 CAP-12577 CAP-12602 CAP-12627 CAP-12652: Sleep-Cycle Counterfactual Dreaming & 0MB Idle Mmap copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d11_t3_dream() {
    rec_topic(
        XiDeepTopic::Dream,
        [12477, 12502, 12527, 12552, 12577, 12602, 12627, 12652],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-12677 CAP-12702 CAP-12727 CAP-12752 CAP-12777 CAP-12802 CAP-12827 CAP-12852: deterministic 6-Section ContextPacker & ~500-Word Budgeter copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d11_t4_packer() {
    rec_topic(
        XiDeepTopic::Packer,
        [12677, 12702, 12727, 12752, 12777, 12802, 12827, 12852],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-13877 CAP-13902 CAP-13927 CAP-13952 CAP-13977 CAP-14002 CAP-14027 CAP-14052: property-based fuzz-harness synthesizer copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d13_t0_xiiifuzzsynth() {
    ws_topic(
        WsDeepTopic::XiiiFuzzSynth,
        [13877, 13902, 13927, 13952, 13977, 14002, 14027, 14052],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-14077 CAP-14102 CAP-14127 CAP-14152 CAP-14177 CAP-14202 CAP-14227 CAP-14252: differential scalar-oracle vs SIMD (AVX2) kernel checker copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d13_t1_xiiidifferential() {
    ws_topic(
        WsDeepTopic::XiiiDifferential,
        [14077, 14102, 14127, 14152, 14177, 14202, 14227, 14252],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-14277 CAP-14302 CAP-14327 CAP-14352 CAP-14377 CAP-14402 CAP-14427 CAP-14452: CSR taint-flow CWE Top-25 & lock-order deadlock auditor copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d13_t2_xiiitaintlock() {
    ws_topic(
        WsDeepTopic::XiiiTaintLock,
        [14277, 14302, 14327, 14352, 14377, 14402, 14427, 14452],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-14477 CAP-14502 CAP-14527 CAP-14552 CAP-14577 CAP-14602 CAP-14627 CAP-14652: CWE-190 checked-alloc & CWE-362 atomic-file verifier copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d13_t3_xiiiallocatomic() {
    ws_topic(
        WsDeepTopic::XiiiAllocAtomic,
        [14477, 14502, 14527, 14552, 14577, 14602, 14627, 14652],
    );
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-14677 CAP-14702 CAP-14727 CAP-14752 CAP-14777 CAP-14802 CAP-14827 CAP-14852: AST comment preservation & differential git-diff re-sweeper copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn gpu_cell_d13_t4_xiiicommentresweep() {
    ws_topic(
        WsDeepTopic::XiiiCommentResweep,
        [14677, 14702, 14727, 14752, 14777, 14802, 14827, 14852],
    );
}
