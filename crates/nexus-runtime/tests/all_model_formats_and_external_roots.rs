// =============================================================================
// File: crates/nexus-runtime/tests/all_model_formats_and_external_roots.rs
// Purpose: Comprehensive Wave N4 integration test covering:
//   1. Container/layout recognition across `.gguf`, `.safetensors`, `.nexus` v1,
//      `.onnx`, Ollama (`manifests/` + `blobs/sha256-*`), and LM Studio.
//   2. Zero false-positive traversal conflicts on legitimate cross-drive / spaced
//      external model roots (`A:\OllamaModels`, `C:\Users\john1\.lmstudio\models`,
//      `C:\Users\john1\AppData\Local\NEXUS Desktop\models`).
//   3. Fail-closed refusal of 12+ hostile `CWE-22`/`CWE-59`/`CWE-918`/UNC/ADS/NUL/
//      `> 8` `extra_dirs` vectors and pickle files (`.pkl`, `.pt`, `.bin`).
//   4. Live multi-timer (`3` parallel timers `<= 900 s`) `WaitDagLiveExecutor` +
//      `nexus_wait_dag_*` MCP flow proving non-interrupting sibling route progress
//      and early `wake_on` cancellation.
// Security: pure temp/in-memory fixtures; zero network calls; zero focus steal.
// =============================================================================

use nexus_runtime::direct_load::DirectLoadSettings;
use nexus_runtime::external_model_audit::{
    audit_external_model_candidate_text, classify_model_layout, ExternalModelFormat,
};
use nexus_runtime::wait_dag_live_executor::WaitDagLiveExecutor;
use nexus_runtime::wait_dag_mcp::{dispatch_wait_dag_mcp_tool, wait_dag_mcp_tools};
use nexus_runtime::wait_dag_scheduler::SubtaskKind;
use serde_json::json;

#[test]
fn recognizes_supported_model_formats_and_excludes_non_llm_and_pickle_files() {
    assert_eq!(
        classify_model_layout("qwen/qwen2.5-0.5b.gguf"),
        Some(ExternalModelFormat::Gguf)
    );
    assert_eq!(
        classify_model_layout("llama/model.safetensors"),
        Some(ExternalModelFormat::Safetensors)
    );
    assert_eq!(
        classify_model_layout("custom/tiny.nexus"),
        Some(ExternalModelFormat::NexusV1)
    );
    assert_eq!(
        classify_model_layout("vision/encoder.onnx"),
        Some(ExternalModelFormat::Onnx)
    );
    let hex64 = "a".repeat(64);
    assert_eq!(
        classify_model_layout(&format!("blobs/sha256-{hex64}")),
        Some(ExternalModelFormat::Ollama)
    );
    assert_eq!(
        classify_model_layout("manifests/registry.ollama.ai/library/qwen2.5/latest"),
        Some(ExternalModelFormat::Ollama)
    );
    // Reject non-LLM asset directories and unsafe pickle-bearing suffixes.
    assert_eq!(classify_model_layout("images/cat.gguf"), None);
    assert_eq!(classify_model_layout("node_modules/pkg/model.onnx"), None);
    assert_eq!(classify_model_layout("unsafe/weights.pkl"), None);
    assert_eq!(classify_model_layout("unsafe/weights.pt"), None);
    assert_eq!(classify_model_layout("unsafe/weights.bin"), None);
}

#[test]
fn accepts_cross_drive_external_roots_and_rejects_hostile_traversal_vectors() {
    // Legitimate host-native cross-drive / spaced folders must never trigger false positives.
    let valid_dirs = if cfg!(windows) {
        vec![
            r"A:\OllamaModels".to_string(),
            r"C:\Users\john1\.lmstudio\models".to_string(),
            r"C:\Users\john1\AppData\Local\NEXUS Desktop\models".to_string(),
        ]
    } else {
        vec![
            "/mnt/ollama/models".to_string(),
            "/home/dev/.lmstudio/models".to_string(),
            "/opt/NEXUS Desktop/models".to_string(),
        ]
    };
    let valid_settings = DirectLoadSettings {
        extra_dirs: valid_dirs,
        ..DirectLoadSettings::default()
    };
    assert!(
        valid_settings.validate().is_ok(),
        "legitimate external model roots must validate cleanly"
    );

    let ok_ollama = audit_external_model_candidate_text(
        &[r"A:\OllamaModels".to_string()],
        r"A:\OllamaModels\manifests\registry.ollama.ai\library\qwen2.5\latest",
    );
    assert!(ok_ollama.accepted, "expected accepted: {:?}", ok_ollama);
    assert_eq!(ok_ollama.format, Some(ExternalModelFormat::Ollama));

    let ok_lms = audit_external_model_candidate_text(
        &[r"C:\Users\john1\.lmstudio\models".to_string()],
        r"C:\Users\john1\.lmstudio\models\org\repo\model-q4.gguf",
    );
    assert!(ok_lms.accepted, "expected accepted: {:?}", ok_lms);

    // Reject > 8 extra_dirs (`CWE-400`).
    let too_many = DirectLoadSettings {
        extra_dirs: (0..9)
            .map(|i| {
                if cfg!(windows) {
                    format!(r"A:\models_{i}")
                } else {
                    format!("/models_{i}")
                }
            })
            .collect(),
        ..DirectLoadSettings::default()
    };
    assert!(too_many.validate().is_err());

    // Reject 12 hostile CWE-22 / CWE-918 / UNC / device / ADS / NUL vectors.
    let hostile_candidates = [
        r"\\attacker\share\evil.gguf",
        r"//attacker/share/evil.gguf",
        r"\\?\UNC\attacker\share\evil.gguf",
        r"\\.\C:\Windows\System32\cmd.exe",
        r"A:\OllamaModels\..\..\Windows\win.ini",
        r"A:\OllamaModels\%2e%2e\secret.gguf",
        r"A:\OllamaModels\sub\..\/escape.gguf",
        r"C:relative\model.gguf",
        r"\root-relative\model.gguf",
        r"A:\OllamaModels\model.gguf:ads",
        "A:\\OllamaModels\\bad\0name.gguf",
        r"D:\OutsideRoot\model.gguf",
    ];
    for bad in hostile_candidates {
        let res = audit_external_model_candidate_text(&[r"A:\OllamaModels".to_string()], bad);
        assert!(
            !res.accepted,
            "hostile candidate unexpectedly accepted: {bad} -> {res:?}"
        );
    }

    // DirectLoadSettings must also refuse UNC, traversal, relative, and NUL extra_dirs.
    for bad_dir in [
        r"\\attacker\share",
        r"\\?\UNC\server\models",
        r"A:\OllamaModels\..\other",
        r"relative\models",
        "A:\\models\0x",
    ] {
        let s = DirectLoadSettings {
            extra_dirs: vec![bad_dir.to_string()],
            ..DirectLoadSettings::default()
        };
        assert!(s.validate().is_err(), "expected refusal for {bad_dir}");
    }
}

#[test]
fn wait_dag_mcp_handles_three_parallel_timers_without_stalling_generation() {
    assert_eq!(wait_dag_mcp_tools().len(), 3);
    let mut exec = WaitDagLiveExecutor::new("sess-n4-parallel").unwrap();

    let plan = dispatch_wait_dag_mcp_tool(
        &mut exec,
        "nexus_wait_dag_plan",
        json!({
            "timers": [
                { "timer_id": "t-mcp-1", "duration_secs": 120, "remaining_secs": 120, "wake_on": ["mcp_1_ready"], "active": true },
                { "timer_id": "t-mcp-2", "duration_secs": 300, "remaining_secs": 300, "wake_on": ["mcp_2_ready"], "active": true },
                { "timer_id": "t-mcp-3", "duration_secs": 900, "remaining_secs": 900, "wake_on": ["mcp_3_ready"], "active": true }
            ],
            "subtasks": [
                { "subtask_id": "merge-all", "kind": SubtaskKind::P2pMapMerge, "depends_on": [], "blocked_by_timers": ["t-mcp-1", "t-mcp-2", "t-mcp-3"], "priority": 100, "interrupts_foreground": false, "completed": false },
                { "subtask_id": "noisy-fg", "kind": SubtaskKind::DagRoute, "depends_on": [], "blocked_by_timers": [], "priority": 95, "interrupts_foreground": true, "completed": false },
                { "subtask_id": "work-while-waiting", "kind": SubtaskKind::DagRoute, "depends_on": [], "blocked_by_timers": [], "priority": 60, "interrupts_foreground": false, "completed": false }
            ]
        }),
    )
    .unwrap();
    assert_eq!(
        plan["dispatch"]["selected_subtask_id"],
        "work-while-waiting"
    );
    assert_eq!(plan["dispatch"]["skipped_interrupting"], 1);
    assert_eq!(plan["dispatch"]["stalls_llm_generation"], false);

    // Advance 120s: t-mcp-1 expires naturally, t-mcp-2 & t-mcp-3 stay active.
    let step = dispatch_wait_dag_mcp_tool(
        &mut exec,
        "nexus_wait_dag_step",
        json!({ "elapsed_secs": 120 }),
    )
    .unwrap();
    assert_eq!(step["dispatch"]["expired_timer_ids"], json!(["t-mcp-1"]));
    assert_eq!(
        step["dispatch"]["selected_subtask_id"],
        "work-while-waiting"
    );

    // Wake t-mcp-2 early; merge-all remains blocked by t-mcp-3.
    let w2 = dispatch_wait_dag_mcp_tool(
        &mut exec,
        "nexus_wait_dag_wake",
        json!({ "event_id": "mcp_2_ready" }),
    )
    .unwrap();
    assert_eq!(w2["dispatch"]["woken_timer_ids"], json!(["t-mcp-2"]));
    assert_eq!(w2["dispatch"]["selected_subtask_id"], "work-while-waiting");

    // Wake t-mcp-3 early; merge-all immediately unblocks!
    let w3 = dispatch_wait_dag_mcp_tool(
        &mut exec,
        "nexus_wait_dag_wake",
        json!({ "event_id": "mcp_3_ready" }),
    )
    .unwrap();
    assert_eq!(w3["dispatch"]["selected_subtask_id"], "merge-all");
    assert_eq!(w3["dispatch"]["active_timer_ids"], json!([]));
}
