//! Fourth mode contract tests for the context packer (FM-V, 2026-12-07).
//!
//! Each test's first doc line names the CAP ids it verifies (read by
//! `scripts/fourth_mode_cap_evidence.py`). Uses an in-memory `NexusStore`; no files or network.
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use nexus_packer::{ContextPacker, WorkingMemoryTurn};
use nexus_store::{NexusStore, TaskNode};

fn words(p: &ContextPacker) -> usize {
    p.working_memory()
        .iter()
        .filter(|t| !t.role.eq_ignore_ascii_case("system"))
        .map(|t| t.content.split_whitespace().count())
        .sum()
}

fn turn(id: &str, role: &str, content: String, subgoal: Option<&str>) -> WorkingMemoryTurn {
    WorkingMemoryTurn {
        id: id.into(),
        role: role.into(),
        content,
        subgoal_id: subgoal.map(String::from),
    }
}

/// CAP-414: strict ~500-word / ~650-token active working memory, with raw payloads offloaded to
/// Airlock artifacts and completed subgoals moved to episodic memory.
/// (Related, NOT verified by this test: CAP-415 summary pyramids, CAP-417 cross-session transfer.)
/// 80 ordinary turns never push the budget over 500 words or 650 tokens; a 3,000-word tool output
/// pushed through `push_turn_offloading` is stored whole as a content-addressed Airlock artifact (bytes recoverable) and the
/// budget still holds (the plain `push_turn` path compacts a lone huge turn and loses its tail);
/// the packed `[DYNAMIC_WORKING_MEMORY]` section stays within 500 words; a completed subgoal leaves
/// working memory and is recallable as an episodic memory.
#[test]
fn cap414_strict_working_memory_budget_with_offload() {
    let store = NexusStore::open_in_memory().unwrap();
    store
        .upsert_task_node(&TaskNode {
            id: "sub-parse".into(),
            session_id: "s1".into(),
            node_type: "Subgoal".into(),
            status: "active".into(),
            summary: "Find why the header parser fails".into(),
            provenance_id: None,
        })
        .unwrap();
    let mut p = ContextPacker::default();
    for i in 0..80 {
        let c = format!(
            "step {i}: checked src/parser/header_{i}.rs line {} where let len_{i} = buf.len() - {i}; result still wrong for the frame at offset {}",
            i * 7,
            i * 4096
        );
        p.push_message(
            format!("t{i}"),
            if i % 2 == 0 { "user" } else { "assistant" },
            c,
            Some("sub-parse".into()),
        );
        assert!(words(&p) <= 500, "turn {i}: {} words", words(&p));
        let tokens: usize = p
            .working_memory()
            .iter()
            .filter(|t| !t.role.eq_ignore_ascii_case("system"))
            .map(|t| nexus_airlock::estimate_tokens(&t.content))
            .sum();
        assert!(tokens <= 650 + 64, "turn {i}: {tokens} tokens");
    }

    // A huge tool output: offloaded whole, budget kept.
    let huge: String = (0..3000)
        .map(|i| format!("row{i}=v{}", i * 3))
        .collect::<Vec<_>>()
        .join(" ");
    let art = p
        .push_turn_offloading(
            turn("tool-big", "tool", huge.clone(), Some("sub-parse")),
            &store,
        )
        .unwrap()
        .expect("must offload");
    // Airlock ids are content-addressed SHA-256 hex (the encyclopedia's `art_<hash12>` names the same idea).
    assert!(
        art.len() == 64 && art.bytes().all(|b| b.is_ascii_hexdigit()),
        "{art}"
    );
    assert!(words(&p) <= 500, "{} words after offload", words(&p));
    let last = p.working_memory().last().unwrap();
    assert!(last.content.contains(&art) && last.content.contains("3000 words"));
    let stored = store
        .get_artifact(&art, i64::MAX / 2)
        .unwrap()
        .expect("artifact stored");
    assert_eq!(
        stored.raw_payload,
        huge.as_bytes(),
        "raw payload recoverable byte-for-byte"
    );
    // Small turns are not offloaded.
    assert_eq!(
        p.push_turn_offloading(turn("t-small", "user", "ok, next".into(), None), &store)
            .unwrap(),
        None
    );

    // Contrast: without a store, a lone huge turn is compacted to fit, losing the tail for good;
    // the offload path keeps every byte retrievable.
    let mut plain = ContextPacker::default();
    plain.push_turn(turn("tool-big", "tool", huge, None));
    assert!(words(&plain) <= 500);
    assert!(
        plain
            .working_memory()
            .iter()
            .all(|t| !t.content.contains("row2999=")),
        "control: tail dropped"
    );
    assert!(String::from_utf8(stored.raw_payload.clone())
        .unwrap()
        .contains("row2999=v8997"));

    // Packed prompt: the dynamic section stays within budget.
    let packed = p
        .pack_prompt("s1", "why does the header parser fail", &store)
        .unwrap();
    let dyn_words = packed.dynamic_working_memory.split_whitespace().count();
    assert!(dyn_words <= 500 + 40, "dynamic section {dyn_words} words");

    // Completed subgoal: out of working memory, into episodic memory.
    let (fact, mem) = p
        .scrub_subgoal_to_memory(
            "s1",
            "sub-parse",
            "Header parser subtracts the frame index from len; fixed by using buf.len()",
            &art,
            &store,
        )
        .unwrap();
    assert!(!fact.is_empty());
    assert!(p
        .working_memory()
        .iter()
        .all(|t| t.subgoal_id.as_deref() != Some("sub-parse")));
    let recalled = store
        .recall_memories(Some("s1"), "header parser len", None, 256)
        .unwrap();
    let hit = recalled
        .iter()
        .find(|m| m.memory.id == mem)
        .expect("summary recallable");
    assert_eq!(hit.memory.source_artifact_id.as_deref(), Some(art.as_str()));
    assert!(p
        .scrub_subgoal_to_memory("s1", "sub-x", "no provenance", "  ", &store)
        .is_err());
}

/// CAP-417: cross-session episodic skill transfer ("remember how we solved this class of bug 3 weeks ago").
/// A subgoal solved in session `s-old` (21 days earlier, provenance-backed summary) is recalled at the start
/// of a new task in session `s-new` by its error signature and pushed into working memory; unverified
/// episodes, episodes of the same session and unrelated signatures do not cross over.
#[test]
fn cap417_cross_session_skill_transfer() {
    use nexus_store::EpisodicMemory;
    let store = NexusStore::open_in_memory().unwrap();
    store
        .upsert_task_node(&TaskNode {
            id: "sub-old".into(),
            session_id: "s-old".into(),
            node_type: "Subgoal".into(),
            status: "active".into(),
            summary: "Fix frame decoder".into(),
            provenance_id: None,
        })
        .unwrap();
    let mut old = ContextPacker::default();
    let big: String = (0..2000)
        .map(|i| format!("frame{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let art = old
        .push_turn_offloading(turn("log", "tool", big, Some("sub-old")), &store)
        .unwrap()
        .unwrap();
    let (_, verified) = old
        .scrub_subgoal_to_memory(
            "s-old",
            "sub-old",
            "FrameDecodeError checksum mismatch: the decoder read the length field as big-endian; switched to u32::from_le_bytes",
            &art,
            &store,
        )
        .unwrap();
    // The same lesson recorded three weeks earlier in another old session (insert with an old timestamp).
    let three_weeks_ms: i64 = 21 * 24 * 3600 * 1000;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    store
        .insert_memory(&EpisodicMemory {
            id: "mem-3w".into(),
            session_id: "s-3w".into(),
            entry_type: "decision".into(),
            content:
                "FrameDecodeError checksum mismatch in the v2 codec: length field is little-endian"
                    .into(),
            source_artifact_id: Some(art.clone()),
            confidence: 1.0,
            embedding: None,
            created_at: now_ms - three_weeks_ms,
        })
        .unwrap();
    // An unverified note (no provenance) about the same error, and one from the new session itself.
    for (id, sid) in [("mem-unverified", "s-other"), ("mem-same", "s-new")] {
        store
            .insert_memory(&EpisodicMemory {
                id: id.into(),
                session_id: sid.into(),
                entry_type: "summary".into(),
                content: "FrameDecodeError checksum mismatch: maybe retry the request".into(),
                source_artifact_id: None,
                confidence: 0.5,
                embedding: None,
                created_at: 0,
            })
            .unwrap();
    }

    let mut new = ContextPacker::default();
    let got = new
        .start_task_with_skill_transfer("s-new", "FrameDecodeError checksum mismatch", &store)
        .unwrap();
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(got.contains(&verified) && got.contains(&"mem-3w".to_string()));
    let t = new.working_memory().last().unwrap();
    assert!(
        t.content.contains("[SKILL_TRANSFER]")
            && t.content.contains("from_le_bytes")
            && t.content.contains("s-old")
    );
    // Unrelated signature: nothing transfers.
    let mut other = ContextPacker::default();
    assert!(other
        .start_task_with_skill_transfer("s-new", "TlsHandshakeTimeout", &store)
        .unwrap()
        .is_empty());
    assert!(other.working_memory().is_empty());
    // The ordinary pack never mixes sessions.
    let packed = other
        .pack_prompt("s-new", "FrameDecodeError checksum mismatch", &store)
        .unwrap();
    assert!(!packed.episodic_concepts.contains("from_le_bytes"));
}

/// CAP-413: deterministic KV-cache prefix stabilizer with a fixed 6-section order.
/// Over 25 turns whose queries carry timestamps, whose working memory changes every turn, and whose
/// recalled memories and tools differ, the first three sections (system instructions, goals and
/// constraints, stable task graph slice) stay byte-identical as a literal prefix of the full prompt,
/// so an engine's prefix KV cache keeps hitting; `prefix_hash` is the SHA-256 of that prefix; the
/// section order never changes; and the task graph renders the same regardless of insertion order.
/// (Related, NOT verified by this test: CAP-425 self-tuning compression; the encyclopedia also lists
/// episodic memory and tool cards in the invariant part, but they follow the query and sit after it here.)
#[test]
fn cap413_kv_prefix_stabilizer() {
    use sha2::{Digest, Sha256};
    let nodes = |order: &[usize]| {
        let store = NexusStore::open_in_memory().unwrap();
        let all = [
            ("goal-1", "Goal", "active", "Ship the parser fix"),
            ("con-1", "Constraint", "active", "No API changes"),
            ("sub-1", "Subgoal", "active", "Reproduce the failure"),
            ("fact-1", "Fact", "completed", "Fails at 4096 bytes"),
        ];
        for &i in order {
            let (id, ty, st, sum) = all[i];
            store
                .upsert_task_node(&TaskNode {
                    id: id.into(),
                    session_id: "kv".into(),
                    node_type: ty.into(),
                    status: st.into(),
                    summary: sum.into(),
                    provenance_id: None,
                })
                .unwrap();
        }
        store
    };
    let store = nodes(&[0, 1, 2, 3]);
    let mut p = ContextPacker::default();
    let first = p.pack_prompt("kv", "start", &store).unwrap();
    let prefix = format!(
        "{}\n\n{}\n\n{}",
        first.system_instructions, first.goal_and_constraints, first.stable_task_graph_slice
    );
    let hashed = format!(
        "{}\n{}\n{}",
        first.system_instructions, first.goal_and_constraints, first.stable_task_graph_slice
    );
    assert_eq!(
        first.prefix_hash,
        hex::encode(Sha256::digest(hashed.as_bytes()))
    );
    let order = [
        "[SYSTEM_INSTRUCTIONS]",
        "[GOAL_AND_CONSTRAINTS]",
        "[STABLE_TASK_GRAPH_SLICE]",
        "[EPISODIC_CONCEPTS]",
        "[AVAILABLE_TOOL_ENGRAMS]",
        "[DYNAMIC_WORKING_MEMORY]",
    ];
    let mut tails = std::collections::BTreeSet::new();
    for turn_no in 0..25 {
        p.push_message(
            format!("t{turn_no}"),
            "user",
            format!(
                "turn {turn_no} at 2026-12-07T22:{turn_no:02}:00Z: check offset {}",
                turn_no * 512
            ),
            None,
        );
        let q = format!("query {turn_no} at unix time {}", 1_765_000_000 + turn_no);
        let packed = p.pack_prompt("kv", &q, &store).unwrap();
        assert!(
            packed.full_prompt.starts_with(&prefix),
            "turn {turn_no}: prefix changed"
        );
        assert_eq!(packed.prefix_hash, first.prefix_hash);
        let pos: Vec<usize> = order
            .iter()
            .map(|h| packed.full_prompt.find(h).expect(h))
            .collect();
        assert!(
            pos.windows(2).all(|w| w[0] < w[1]),
            "section order changed: {pos:?}"
        );
        tails.insert(packed.full_prompt[prefix.len()..].to_string());
    }
    assert_eq!(tails.len(), 25, "the tail must actually change every turn");
    // Insertion order of the task graph does not change the prefix.
    let shuffled = nodes(&[3, 1, 0, 2]);
    let again = ContextPacker::default()
        .pack_prompt("kv", "other", &shuffled)
        .unwrap();
    assert_eq!(again.prefix_hash, first.prefix_hash);
}

/// CAP-260: sub-goal working-memory scrubber & episodic compaction (ContextPacker::scrub_subgoal_compact).
/// A finished sub-goal with provenance leaves working memory completely (all its verbose tool turns),
/// its task node becomes `completed` with one `Fact` node, and exactly ONE episodic summary of at most
/// 25 words is stored in SQLite (a 60-word summary is cut to 25); turns of other sub-goals stay; a
/// sub-goal without provenance is refused and its turns are kept.
#[test]
fn cap260_subgoal_scrubber_episodic_compaction() {
    let store = NexusStore::open_in_memory().unwrap();
    for (id, sum) in [("sg-a", "Parse the config"), ("sg-b", "Run the tests")] {
        store
            .upsert_task_node(&TaskNode {
                id: id.into(),
                session_id: "s1".into(),
                node_type: "Subgoal".into(),
                status: "active".into(),
                summary: sum.into(),
                provenance_id: None,
            })
            .unwrap();
    }
    let mut p = ContextPacker::default();
    for i in 0..6 {
        p.push_turn(turn(
            &format!("a{i}"),
            "tool",
            format!("verbose tool output {i} for config parsing step"),
            Some("sg-a"),
        ));
    }
    p.push_turn(turn(
        "b0",
        "tool",
        "test runner output".into(),
        Some("sg-b"),
    ));
    p.push_turn(turn("u0", "user", "please continue".into(), None));
    let before = p.working_memory().len();
    assert_eq!(before, 8);

    // No provenance: refused, nothing removed.
    assert!(p
        .scrub_subgoal_compact("s1", "sg-a", "done", "  ", &store)
        .is_err());
    assert_eq!(p.working_memory().len(), 8);

    let long: String = (0..60)
        .map(|i| format!("w{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let (fact, mem, compact) = p
        .scrub_subgoal_compact("s1", "sg-a", &long, "art-proof-1", &store)
        .unwrap();
    assert_eq!(compact.split_whitespace().count(), 25);
    assert!(compact.starts_with("w0 w1") && compact.ends_with("w24"));
    // All six sg-a turns are gone; sg-b and the user turn stay.
    let ids: Vec<&str> = p.working_memory().iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ids, vec!["b0", "u0"]);
    // Task graph: sg-a completed, one Fact derived from it.
    let (nodes, edges) = store.get_session_task_graph("s1").unwrap();
    let sg = nodes.iter().find(|n| n.id == "sg-a").unwrap();
    assert_eq!(sg.status, "completed");
    let facts: Vec<_> = nodes.iter().filter(|n| n.node_type == "Fact").collect();
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].id, fact);
    assert!(edges
        .iter()
        .any(|e| e.relation == "derived_from" && (e.source_id == fact || e.target_id == fact)));
    // Exactly one episodic memory with the 25-word text.
    let rec = store
        .recall_memories(Some("s1"), "w0 w1 w2", None, 10_000)
        .unwrap();
    let ours: Vec<_> = rec.iter().filter(|m| m.memory.id == mem).collect();
    assert_eq!(ours.len(), 1);
    assert_eq!(ours[0].memory.content.split_whitespace().count(), 25);
    assert!(!ours[0].memory.content.contains("w25"));
}

/// CAP-425: self-tuning context-packing budget: a short question scores near 0 complexity and gets the 250-word Working Memory budget, a multi-file refactor request scores high and gets up to 2,000 words, the packed Section 6 follows the tuned budget (more history kept for the complex task), while Sections 1-4 and prefix_hash are byte-identical across the two budgets, and nonsense scores are clamped into [250, 2000].
#[test]
fn cap425_self_tuning_packing_budget() {
    use nexus_packer::budget::*;
    let store = NexusStore::open_in_memory().unwrap();
    store
        .upsert_task_node(&TaskNode {
            id: "g425".into(),
            session_id: "s425".into(),
            node_type: "Subgoal".into(),
            status: "active".into(),
            summary: "Refactor the request pipeline".into(),
            provenance_id: None,
        })
        .unwrap();
    let simple = "What does parse_header return?";
    let complex = "Refactor the auth flow across crates/nexus-proxy/src/auth.rs, crates/nexus-proxy/src/server.rs, crates/nexus-runtime/src/server.rs, crates/nexus-store/src/lib.rs and docs/features/auth.md:\n1. migrate the token check\n2. rename the session type everywhere in the codebase\n3. update every file's tests\n```rust\nfn check(t: &Token) -> bool { t.valid() }\n```\n```rust\nstruct Session;\n```";
    let cs = task_complexity(simple, "");
    let cc = task_complexity(complex, "");
    assert!(cs < 0.1, "simple scored {cs}");
    assert!(cc > 0.8, "complex scored {cc}");
    assert_eq!(budget_for(cs).0, 250);
    assert!(budget_for(cc).0 >= 1700);
    assert_eq!(budget_for(f32::NAN).0, MIN_WORDS);
    assert_eq!(budget_for(7.0).0, MAX_WORDS);
    assert_eq!(budget_for(-3.0).0, MIN_WORDS);
    let fill = |p: &mut ContextPacker| {
        for i in 0..120 {
            p.push_turn(turn(&format!("t{i}"), if i % 2 == 0 { "user" } else { "assistant" }, format!("turn {i}: looked at handler_{i} and its error path, the retry counter was {i} and the log said ok"), None));
        }
    };
    let big = nexus_packer::PackerConfig {
        working_memory_word_budget: 5000,
        working_memory_token_budget: 7000,
        ..Default::default()
    };
    let mut a = ContextPacker::new(big.clone());
    let mut b = ContextPacker::new(big);
    fill(&mut a);
    fill(&mut b);
    let (_, wa) = a.retune_budget(simple);
    let (_, wb) = b.retune_budget(complex);
    assert_eq!(wa, 250);
    assert!(wb >= 1700);
    let pa = a.pack_prompt("s425", "continue", &store).unwrap();
    let pb = b.pack_prompt("s425", "continue", &store).unwrap();
    assert!(
        pa.working_memory_words <= 250,
        "{}",
        pa.working_memory_words
    );
    assert!(pb.working_memory_words > 4 * pa.working_memory_words && pb.working_memory_words <= wb);
    // Sections 1-4 and the prefix hash do not depend on the budget.
    assert_eq!(pa.system_instructions, pb.system_instructions);
    assert_eq!(pa.goal_and_constraints, pb.goal_and_constraints);
    assert_eq!(pa.stable_task_graph_slice, pb.stable_task_graph_slice);
    assert_eq!(pa.episodic_concepts, pb.episodic_concepts);
    assert_eq!(pa.prefix_hash, pb.prefix_hash);
    assert_ne!(pa.dynamic_working_memory, pb.dynamic_working_memory);
    assert!(mentioned_paths(complex).len() >= 5);
}
