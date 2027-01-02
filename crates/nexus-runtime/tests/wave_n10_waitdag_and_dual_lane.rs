// =============================================================================
// File: crates/nexus-runtime/tests/wave_n10_waitdag_and_dual_lane.rs
// Purpose: Integration tests for Wave N10 (`NXH-W8-08`, `NXH-W9-01..05`):
//   - Canonical `nexus.wait_state.v1` golden & 4 negative vectors (901 s, 0 s,
//     33rd timer, duplicate timer ID)
//   - `WaitDagSessionStore` atomic disk checkpoint save/restore survival
//   - Dual-Lane `FastSingleChat` vs `SharedPrefixMultiAgentSwarm` (`4..=64`
//     agents, `3B-8B`), honest crossover across `1/8/16/64`, and
//     `Llama-Blood >= 0.0.30` gate
//   - Hardware/Model/KV Advisor `<8..48+ GB` x 7 workloads matrix, `FLM-05`
//     `1 GiB` floor, non-QAT `Q4_0` refusal, Gemma 4 / Agnes 3.1 / KVBits
//     safety guards, and opt-in `LastKV` `(1.81, 2.50)` prefill penalty
//   - `UMFS-v1` backward compatibility, `CWE-94` rejection, and warnings
//   - Compression Retention Gate (savings-only refusal + drop threshold flag)
// Security: self-contained inside `projects/nexus-engine/`; zero hardcoded user
//           or drive paths (`T2-F01-03`).
// =============================================================================

use std::sync::atomic::{AtomicU64, Ordering};

use nexus_runtime::umfs_v1::{
    summarize_umfs_warnings, validate_umfs_manifest, UmfsLoopedCalibration, UmfsManifest,
    UMFS_SCHEMA_V1,
};
use nexus_runtime::wait_dag_live_executor::{WaitDagExecutorDiskV1, WaitDagLiveExecutor};
use nexus_runtime::wait_dag_mcp::WaitDagSessionStore;
use nexus_runtime::wait_dag_scheduler::{
    plan_parallel_wait_workflow, validate_wait_state_envelope, ParallelSubtask, SubtaskKind,
    WaitTimerSpec, WorkflowPlanRequest, MAX_PARALLEL_TIMERS_PER_SESSION,
};
use nexus_runtime::wave_n10_dual_lane_advisor::{
    build_advisor_matrix, estimate_standard_lane_crossover, evaluate_compression_retention,
    recommend_hardware_model_kv, AdvisorRequest, AdvisorWorkload, CompressionEvalReceipt,
    HardwareTier, LaneMode, LlamaBloodCompanionSpec, SwarmLaneConfig, SwarmWorkload, WaveN10Error,
    NOTE_LAST_KV_SUITE_D_KL, WARN_AGNES_FLASH_PLUGIN, WARN_FLM05_FLOOR_BREACH,
    WARN_GEMMA4_Q8_DRIFT, WARN_KVBITS_QUARANTINED,
};
use serde_json::json;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

#[test]
fn canonical_wait_state_v1_golden_and_four_negative_vectors() {
    // Golden parallel WaitDAG case matching nexus.wait_state.v1 canonical vector.
    let mut exec = WaitDagLiveExecutor::new("sess-alpha-01").unwrap();
    exec.add_timer(WaitTimerSpec {
        timer_id: "t-ci-build".into(),
        duration_secs: 300,
        remaining_secs: 180,
        wake_on: vec!["ci_build_done".into()],
        active: true,
    })
    .unwrap();
    exec.add_timer(WaitTimerSpec {
        timer_id: "t-mcp-scrape".into(),
        duration_secs: 900,
        remaining_secs: 840,
        wake_on: vec!["scrape_ready".into(), "user_abort".into()],
        active: true,
    })
    .unwrap();
    exec.add_subtask(ParallelSubtask {
        subtask_id: "sub-blocked-merge".into(),
        kind: SubtaskKind::P2pMapMerge,
        depends_on: vec![],
        blocked_by_timers: vec!["t-ci-build".into()],
        priority: 100,
        interrupts_foreground: false,
        completed: false,
    })
    .unwrap();
    exec.add_subtask(ParallelSubtask {
        subtask_id: "sub-fg-noisy".into(),
        kind: SubtaskKind::DagRoute,
        depends_on: vec![],
        blocked_by_timers: vec![],
        priority: 99,
        interrupts_foreground: true,
        completed: false,
    })
    .unwrap();
    exec.add_subtask(ParallelSubtask {
        subtask_id: "sub-ready-docs".into(),
        kind: SubtaskKind::DagRoute,
        depends_on: vec![],
        blocked_by_timers: vec![],
        priority: 50,
        interrupts_foreground: false,
        completed: false,
    })
    .unwrap();

    let first = exec.advance_and_dispatch(0, &[]);
    assert_eq!(first.selected_subtask_id.as_deref(), Some("sub-ready-docs"));
    assert_eq!(first.skipped_interrupting, 1);
    assert!(!first.stalls_llm_generation);

    let after_wake = exec.advance_and_dispatch(1, &["ci_build_done"]);
    assert_eq!(
        after_wake.selected_subtask_id.as_deref(),
        Some("sub-blocked-merge")
    );
    assert_eq!(after_wake.woken_timer_ids, vec!["t-ci-build"]);

    let snap = exec.export_snapshot(1_798_814_000_000, 4);
    assert!(validate_wait_state_envelope(&snap).is_ok());

    // Negative 1: 901 s timer exceeds 15 min cap.
    assert_eq!(
        exec.add_timer(WaitTimerSpec {
            timer_id: "t-too-long".into(),
            duration_secs: 901,
            remaining_secs: 901,
            wake_on: vec![],
            active: true,
        }),
        Err("duration_exceeds_max_900s".into())
    );

    // Negative 2: 0 s timer rejected.
    assert_eq!(
        exec.add_timer(WaitTimerSpec {
            timer_id: "t-zero".into(),
            duration_secs: 0,
            remaining_secs: 0,
            wake_on: vec![],
            active: true,
        }),
        Err("duration_must_be_positive".into())
    );

    // Negative 3: 33rd parallel active timer rejected.
    let mut full = WaitDagLiveExecutor::new("sess-cap-32").unwrap();
    for i in 0..MAX_PARALLEL_TIMERS_PER_SESSION {
        full.add_timer(WaitTimerSpec {
            timer_id: format!("t-{i:02}"),
            duration_secs: 60,
            remaining_secs: 60,
            wake_on: vec![],
            active: true,
        })
        .unwrap();
    }
    assert_eq!(
        full.add_timer(WaitTimerSpec {
            timer_id: "t-33".into(),
            duration_secs: 60,
            remaining_secs: 60,
            wake_on: vec![],
            active: true,
        }),
        Err("parallel_timer_limit_exceeded_32".into())
    );

    // Negative 4: duplicate timer ID rejected in both planner and disk restore.
    let dup_timer = WaitTimerSpec {
        timer_id: "t-dup".into(),
        duration_secs: 60,
        remaining_secs: 60,
        wake_on: vec![],
        active: true,
    };
    let dup_plan_err = plan_parallel_wait_workflow(
        &WorkflowPlanRequest {
            session_id: "sess-dup".into(),
            timers: vec![dup_timer.clone(), dup_timer.clone()],
            subtasks: vec![],
            arrival_rate_per_hour: 100.0,
            planner_service_ms: 100.0,
            writer_service_ms: 100.0,
            test_runner_service_ms: 100.0,
            station_concurrency: 1,
        },
        1_798_814_000_000,
    )
    .unwrap_err();
    assert!(dup_plan_err.contains("duplicate timer_id"));

    let dup_restore_err = WaitDagLiveExecutor::from_disk_entry(WaitDagExecutorDiskV1 {
        session_id: "sess-dup".into(),
        timers: vec![dup_timer.clone(), dup_timer],
        subtasks: vec![],
    })
    .unwrap_err();
    assert_eq!(dup_restore_err, "duplicate_timer_id");
}

#[test]
fn wait_dag_session_store_disk_checkpoint_survives_reload() {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_root =
        std::env::temp_dir().join(format!("nexus_n10_waitdag_{}_{}", std::process::id(), seq));
    std::fs::create_dir_all(&temp_root).unwrap();
    let checkpoint = temp_root.join("sessions.json");

    let mut store = WaitDagSessionStore::new();
    store
        .dispatch(
            "sess-persist-n10",
            "nexus_wait_dag_plan",
            json!({
                "timers": [{
                    "timer_id": "t-build-n10",
                    "duration_secs": 300,
                    "remaining_secs": 300,
                    "wake_on": ["n10_ready"],
                    "active": true
                }],
                "subtasks": [
                    {
                        "subtask_id": "sub-wait",
                        "kind": "p2p_map_merge",
                        "depends_on": [],
                        "blocked_by_timers": ["t-build-n10"],
                        "priority": 100,
                        "interrupts_foreground": false,
                        "completed": false
                    },
                    {
                        "subtask_id": "sub-bg",
                        "kind": "dag_route",
                        "depends_on": [],
                        "blocked_by_timers": [],
                        "priority": 20,
                        "interrupts_foreground": false,
                        "completed": false
                    }
                ]
            }),
        )
        .unwrap();
    store.save_to_file(&checkpoint).unwrap();

    let mut restored = WaitDagSessionStore::load_from_file(&checkpoint).unwrap();
    assert!(restored.contains("sess-persist-n10"));
    let step = restored
        .dispatch(
            "sess-persist-n10",
            "nexus_wait_dag_step",
            json!({ "elapsed_secs": 45 }),
        )
        .unwrap();
    assert_eq!(step["dispatch"]["selected_subtask_id"], "sub-bg");
    assert_eq!(step["dispatch"]["active_timer_ids"], json!(["t-build-n10"]));

    let wake = restored
        .dispatch(
            "sess-persist-n10",
            "nexus_wait_dag_wake",
            json!({ "event_id": "n10_ready" }),
        )
        .unwrap();
    assert_eq!(wake["dispatch"]["selected_subtask_id"], "sub-wait");
    assert_eq!(wake["dispatch"]["woken_timer_ids"], json!(["t-build-n10"]));

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[test]
fn dual_lane_crossover_swarm_bounds_and_blood_security_gate() {
    let points = estimate_standard_lane_crossover(4_096, 256).unwrap();
    assert_eq!(points.len(), 4);
    assert_eq!(points[0].agent_count, 1);
    assert_eq!(points[0].recommended_mode, LaneMode::FastSingleChat);
    assert!(points[0].estimated_only);
    assert_eq!(points[1].agent_count, 8);
    assert_eq!(
        points[1].recommended_mode,
        LaneMode::SharedPrefixMultiAgentSwarm
    );
    assert!(points[3].estimated_read_reduction_ratio > points[2].estimated_read_reduction_ratio);

    let valid_swarm = SwarmLaneConfig {
        mode: LaneMode::SharedPrefixMultiAgentSwarm,
        default_enabled: false,
        agent_count: 64,
        model_size_b: 8,
        shared_prefix_tokens: 8_192,
        private_suffix_tokens: 512,
        gqa_group_size: 2,
        workloads: vec![
            SwarmWorkload::WebBrowsing,
            SwarmWorkload::Crawling,
            SwarmWorkload::VideoAnalysis,
            SwarmWorkload::TranscriptPulling,
            SwarmWorkload::Research,
            SwarmWorkload::DevSwarm,
        ],
    };
    let step = valid_swarm
        .execute_shared_prefix_step(
            &[1.0, 0.0, 0.0, 1.0],
            &[2.0, 0.0],
            &[1.0, 3.0],
            5.0,
            &[5.0, 7.0],
            5.0,
        )
        .unwrap();
    assert_eq!(step.group_scores.len(), 2);
    assert!((step.merged_output[0] - 3.0).abs() < 1e-5);

    let mut too_many_agents = valid_swarm;
    too_many_agents.agent_count = 65;
    assert!(too_many_agents.validate().is_err());

    let blood_ok = LlamaBloodCompanionSpec::default();
    assert!(!blood_ok.default_enabled);
    assert!(blood_ok.requires_loopback_auth);
    assert!(blood_ok.requires_dotnet_seal_check);
    assert_eq!(blood_ok.blood_version_min, "0.0.30");
    assert!(blood_ok.validate().is_ok());

    for bad_ver in ["0.0.28", "0.0.29", "0.0.1", "latest"] {
        let mut b = blood_ok.clone();
        b.blood_version = bad_ver.into();
        assert!(b.validate().is_err(), "expected refusal for {bad_ver}");
    }
    let mut no_auth = blood_ok.clone();
    no_auth.requires_loopback_auth = false;
    assert!(no_auth.validate().is_err());
    let mut no_seal = blood_ok;
    no_seal.requires_dotnet_seal_check = false;
    assert!(no_seal.validate().is_err());
}

#[test]
fn advisor_matrix_quarantines_last_kv_and_retention_gate() {
    let matrix = build_advisor_matrix();
    assert_eq!(matrix.len(), 35);
    assert!(matrix.iter().all(|r| r.flm05_ok));
    assert!(matrix.iter().all(|r| r.flm05_ram_floor_mib == 1_024));
    assert!(matrix
        .iter()
        .filter(|r| matches!(
            r.workload,
            AdvisorWorkload::LongCtxRag100k1m | AdvisorWorkload::FactualQa
        ))
        .all(|r| r.recommended_quant != "Q4_0"));

    // FLM-05 floor breach flagged when free RAM < 1 GiB.
    let low_ram = recommend_hardware_model_kv(&AdvisorRequest {
        tier: HardwareTier::Under8Gb,
        workload: AdvisorWorkload::FastChat,
        available_os_ram_mib: 512,
        requested_quant: None,
        requested_model_id: None,
        enable_last_kv: false,
    })
    .unwrap();
    assert!(!low_ram.flm05_ok);
    assert_eq!(low_ram.max_usable_ram_bytes, 0);
    assert!(low_ram.warnings.contains(&WARN_FLM05_FLOOR_BREACH));

    // Non-QAT Q4_0 rejected on both long_ctx_rag_100k_1m and factual_qa.
    for w in [
        AdvisorWorkload::LongCtxRag100k1m,
        AdvisorWorkload::FactualQa,
    ] {
        assert_eq!(
            recommend_hardware_model_kv(&AdvisorRequest {
                tier: HardwareTier::Gb16,
                workload: w,
                available_os_ram_mib: 16_384,
                requested_quant: Some("Q4_0".into()),
                requested_model_id: None,
                enable_last_kv: false,
            }),
            Err(WaveN10Error::Rejected(
                "non_qat_q4_0_rejected_0_of_10_needles"
            ))
        );
    }

    // KVBits hard-quarantined.
    assert_eq!(
        recommend_hardware_model_kv(&AdvisorRequest {
            tier: HardwareTier::Gb24,
            workload: AdvisorWorkload::Coding,
            available_os_ram_mib: 24_576,
            requested_quant: Some("kvbits-2".into()),
            requested_model_id: None,
            enable_last_kv: false,
        }),
        Err(WaveN10Error::Rejected(
            "kvbits_hard_quarantined_mit_no_claude"
        ))
    );

    // Gemma 4 Q8_0 drift, Agnes 3.1 Flash plugin warning, KVBits notice, and LastKV (1.81, 2.50).
    let gemma = recommend_hardware_model_kv(&AdvisorRequest {
        tier: HardwareTier::Gb48Plus,
        workload: AdvisorWorkload::FactualQa,
        available_os_ram_mib: 49_152,
        requested_quant: Some("Q8_0".into()),
        requested_model_id: Some("gemma-4-27b".into()),
        enable_last_kv: true,
    })
    .unwrap();
    assert!(gemma.warnings.contains(&WARN_GEMMA4_Q8_DRIFT));
    assert!(gemma.warnings.contains(&WARN_KVBITS_QUARANTINED));
    assert!(gemma.warnings.contains(&NOTE_LAST_KV_SUITE_D_KL));
    let lkv = gemma.last_kv.unwrap();
    assert!(!lkv.default_enabled);
    assert_eq!(
        (lkv.prefill_penalty_min_x, lkv.prefill_penalty_max_x),
        (1.81, 2.50)
    );
    assert!(lkv.projected_kv_buckets.hot_kv_bytes < lkv.baseline_kv_buckets.hot_kv_bytes);

    let agnes = recommend_hardware_model_kv(&AdvisorRequest {
        tier: HardwareTier::Gb16,
        workload: AdvisorWorkload::WebVideoResearch,
        available_os_ram_mib: 16_384,
        requested_quant: Some("Q4_K_M".into()),
        requested_model_id: Some("agnes-3.1-flash".into()),
        enable_last_kv: false,
    })
    .unwrap();
    assert!(agnes.warnings.contains(&WARN_AGNES_FLASH_PLUGIN));

    // Compression Retention Gate.
    assert_eq!(
        evaluate_compression_retention(&CompressionEvalReceipt {
            method_id: "savings-only".into(),
            baseline_pass_at_1_bps: None,
            compressed_pass_at_1_bps: None,
            token_savings_bps: 5_000,
            max_allowed_drop_bps: 150,
        }),
        Err(WaveN10Error::Rejected(
            "paired_pass_at_1_required_savings_only_rejected"
        ))
    );
    let too_lossy = evaluate_compression_retention(&CompressionEvalReceipt {
        method_id: "over-pruned".into(),
        baseline_pass_at_1_bps: Some(8_500),
        compressed_pass_at_1_bps: Some(7_800),
        token_savings_bps: 4_000,
        max_allowed_drop_bps: 200,
    })
    .unwrap();
    assert!(!too_lossy.accepted);
    assert_eq!(too_lossy.pass_at_1_drop_bps, 700);
    assert_eq!(too_lossy.reason, "accuracy_drop_exceeds_threshold");

    let ok_retention = evaluate_compression_retention(&CompressionEvalReceipt {
        method_id: "balanced-kv".into(),
        baseline_pass_at_1_bps: Some(8_500),
        compressed_pass_at_1_bps: Some(8_400),
        token_savings_bps: 3_200,
        max_allowed_drop_bps: 200,
    })
    .unwrap();
    assert!(ok_retention.accepted);
    assert_eq!(ok_retention.pass_at_1_drop_bps, 100);
}

#[test]
fn umfs_v1_backward_compat_cwe94_rejection_and_warnings() {
    let h = "b".repeat(64);
    let legacy_json = json!({
        "schema": UMFS_SCHEMA_V1,
        "model_id": "legacy-model-8b",
        "file_sha256": h,
        "chunk_merkle_root": h,
        "tail_4k_nonzero": true,
        "output_norm_check_ok": true,
        "serialization_safety": "tensors_only_no_pickle",
        "license_spdx": "Apache-2.0",
        "commercial_ok": true,
        "required_notices": ["LICENSE"],
        "modification_receipt": {
            "kind": "none",
            "refusal_rate_bps": 0,
            "kl_divergence_milli": 0,
            "tool_version": "",
            "super_weights_preserved": true
        }
    });
    let legacy: UmfsManifest = serde_json::from_value(legacy_json).unwrap();
    assert!(legacy.looped_calibration.is_none());
    assert!(validate_umfs_manifest(&legacy).is_ok());
    assert!(summarize_umfs_warnings(&legacy).is_empty());

    let mut bad_plugin = legacy.clone();
    bad_plugin.looped_calibration = Some(UmfsLoopedCalibration {
        unrolled_loop_passes: 2,
        maker_run_benchmark_only: false,
        conditional_factual_precision_bps: 9_000,
        closed_runtime_license: false,
        custom_python_plugin_required: true,
    });
    assert!(validate_umfs_manifest(&bad_plugin).is_err());

    let mut bad_bps = legacy.clone();
    bad_bps.looped_calibration = Some(UmfsLoopedCalibration {
        unrolled_loop_passes: 1,
        maker_run_benchmark_only: false,
        conditional_factual_precision_bps: 10_001,
        closed_runtime_license: false,
        custom_python_plugin_required: false,
    });
    assert!(validate_umfs_manifest(&bad_bps).is_err());

    let mut warned = legacy;
    warned.looped_calibration = Some(UmfsLoopedCalibration {
        unrolled_loop_passes: 3,
        maker_run_benchmark_only: true,
        conditional_factual_precision_bps: 8_200,
        closed_runtime_license: true,
        custom_python_plugin_required: false,
    });
    assert!(validate_umfs_manifest(&warned).is_ok());
    let warnings = summarize_umfs_warnings(&warned);
    assert_eq!(warnings.len(), 4);
    assert!(warnings.iter().any(|w| w.contains("Neutrino-2")));
    assert!(warnings.iter().any(|w| w.contains("Dory 2.0")));
    assert!(warnings.iter().any(|w| w.contains("8500")));
    assert!(warnings
        .iter()
        .any(|w| w.contains("maker_run_benchmark_only")));
}
