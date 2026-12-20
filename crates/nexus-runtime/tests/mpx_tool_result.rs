// =============================================================================
// File: crates/nexus-runtime/tests/mpx_tool_result.rs
// Purpose: MPX-8 "late tool result" of docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md on a real tool-calling model.
//          With NEXUS_REAL_TOOL_MODEL (a GGUF path of a ChatML model with a Hermes tool template, e.g. Qwen 2.5
//          0.5B Instruct): the model is given one tool (get_weather) and asked for the weather. While it writes its
//          `<tool_call>`, the tool's result is queued with `when: after_answer`. The test checks that:
//   - the model wrote a tool call naming get_weather;
//   - the result entered after the tool-call turn ended, in the same stream (no re-prefill);
//   - the continuation equals a fresh session whose prompt already held the tool-call turn and the tool turn,
//     token for token (greedy);
//   - the answer uses the result (mentions 21).
//          Skips when the variable is unset. `MPX-TOOL` lines on stderr carry the texts.
// Inputs / trust: an operator-supplied local model path; fixed prompt and tool output; no network.
// Outputs: test verdict and `MPX-TOOL` lines (archived by the HistoryTest recorder).
// Security controls exercised: the tool output is encoded as text inside the template's own tool turn (CWE-74);
//   the follow-up is attached only after a stop-token end (CWE-754).
// Dependencies: nexus_runtime.
// =============================================================================

use nexus_runtime::serving::{InjectBudget, InjectKind, InjectWhen};
use nexus_runtime::tool_calls::{
    format_tools_prompt_block_hermes, NormalizedToolChoice, ToolDefinition,
};
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine, SpecOptions};

#[test]
fn late_tool_result_is_answered_in_the_same_stream() {
    let Ok(path) = std::env::var("NEXUS_REAL_TOOL_MODEL") else {
        eprintln!("SKIP: NEXUS_REAL_TOOL_MODEL not set");
        return;
    };
    let engine = NexusEngine::load_universal(&path, None).expect("load model");
    let tok = engine.tokenizer();
    assert!(
        tok.supports_hermes_tools(),
        "{path}: not a Hermes tool template"
    );
    let tool: ToolDefinition = serde_json::from_value(serde_json::json!({
        "type": "function",
        "function": {
            "name": "get_weather",
            "description": "Get the current temperature in a city, in degrees Celsius.",
            "parameters": {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]}
        }
    }))
    .unwrap();
    let system = format!(
        "{}{}",
        tok.chatml_default_system()
            .unwrap_or("You are a helpful assistant."),
        format_tools_prompt_block_hermes(&[tool], &NormalizedToolChoice::Auto)
    );
    let msgs = vec![
        ChatMessageInput {
            role: "system".into(),
            content: system,
        },
        ChatMessageInput {
            role: "user".into(),
            content: "What is the temperature in Paris right now?".into(),
        },
    ];
    let result = "{\"city\": \"Paris\", \"temp_c\": 21}";
    let inj = tok.tool_result_injection(result).expect("tool turn");
    let params = GenParams {
        max_tokens: 96,
        temperature: 0.0,
        ..GenParams::default()
    };
    let injector = engine.new_injector();
    // Queued at once: it waits for the tool-call turn to end on the model's stop token.
    injector
        .inject_kind(
            &inj,
            Vec::new(),
            InjectKind::Turn,
            InjectWhen::AfterAnswer,
            InjectBudget::default(),
        )
        .unwrap();
    let mut ids = Vec::new();
    let r = engine
        .generate_chat_injectable(&msgs, &params, &injector, |t, _| {
            ids.push(t);
            true
        })
        .unwrap();
    let at = injector.follow_ups_applied_at();
    eprintln!(
        "MPX-TOOL model={path} finish={} applied_at={at:?}",
        r.finish_reason
    );
    assert_eq!(at.len(), 1, "tool result not attached; text={:?}", r.text);
    let n = at[0];
    let call = tok.decode(&ids[..n], false);
    let answer = tok.decode(&ids[n..], true);
    eprintln!("MPX-TOOL call={call:?}");
    eprintln!("MPX-TOOL answer={answer:?}");
    assert!(call.contains("get_weather"), "no tool call: {call:?}");
    // Exactness: the same context as one prompt continues with the same tokens.
    let mut long = engine.chat_prompt_token_ids(&msgs).unwrap();
    long.extend_from_slice(&ids[..n]);
    long.extend_from_slice(&inj);
    let mut b = engine
        .begin_session(long, &params, SpecOptions::off())
        .unwrap();
    while b.needs_prefill() {
        b.prefill(64).unwrap();
    }
    let mut want = Vec::new();
    while !b.is_done() {
        b.step(&mut |t: u32, _: &str| {
            want.push(t);
            true
        })
        .unwrap();
    }
    assert_eq!(
        &ids[n..],
        &want[..],
        "answer differs from the one-prompt conversation"
    );
    let uses = answer.contains("21");
    eprintln!("MPX-TOOL uses_result={uses}");
    assert!(uses, "the answer does not use the tool result: {answer:?}");
}
