// =============================================================================
// File: crates/nexus-runtime/tests/fm_ix_x_common/mod.rs
// @security CWE-20 / CWE-345 (test fixture only)
// Purpose: shared fixture for the fourth mode Domain IX / X profile tests: one HONEST typed
//          event per base primitive, each built by running the primitive itself, and the same
//          events with one claim FORGED. The first 11 are copied from
//          fourth_mode_ix_x_contracts.rs (profiles_fixture); `honest16` / `forged16` add the six
//          bases added on 2026-12-08 (interrupt, type trap, contrastive step, abstention, EC-05,
//          unlearning).
// Dependencies: the crate under test only.
// =============================================================================
#![allow(dead_code)]

    use nexus_runtime::fourth_mode::{OriginTrustClass, TypedOutputPorts};
    use nexus_runtime::fourth_mode_domains::{
        sanitize_trojan_unicode, BigRat64, DimensionalUnitVector,
    };
    use nexus_runtime::fourth_mode_profiles::TypedEvent;
    use nexus_runtime::fourth_mode_provenance::{bisect_generations, Claim, Contradiction};
    use nexus_runtime::fourth_mode_typed_output::{
        decompose_uncertainty, sha256_hex, CopySpanTag, NxSigner, ProofReceipt,
    };
    use std::collections::BTreeMap;

    pub const ART: &str = "art_0123abcd";
    pub const ART_BYTES: &[u8] = b"fn main() { println!(\"hi\"); }\n";

    pub fn artifacts() -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([(ART.to_string(), ART_BYTES.to_vec())])
    }

    /// One honest event per base, built by running the base primitive itself.
    pub fn honest(signer: &NxSigner) -> Vec<TypedEvent> {
        let ports = TypedOutputPorts::evaluate_step(
            &[0.5; 8],
            "yes",
            Some("2*21"),
            BTreeMap::new(),
            None,
            0.5,
        )
        .unwrap();
        let tag = CopySpanTag {
            artifact_id: ART.into(),
            start: 3,
            len: 4,
        };
        let receipt = ProofReceipt::issue(
            signer,
            true,
            "cargo_check",
            ART,
            ART_BYTES,
            "0 errors",
            1_765_000_000,
        )
        .unwrap();
        let members = vec![
            vec![0.7, 0.2, 0.1],
            vec![0.5, 0.3, 0.2],
            vec![0.6, 0.3, 0.1],
        ];
        let split = decompose_uncertainty(&members).unwrap();
        let c = Contradiction {
            subject: "paris".into(),
            attribute: "population".into(),
            a: Claim {
                subject: "paris".into(),
                attribute: "population".into(),
                value: "2.1M".into(),
                citation: "art_aaaa0001".into(),
            },
            b: Claim {
                subject: "paris".into(),
                attribute: "population".into(),
                value: "2.2M".into(),
                citation: "art_bbbb0002".into(),
            },
        };
        let gens: Vec<String> = (0..37).map(|g| format!("gen{g:02}")).collect();
        let mut probes = Vec::new();
        let (first_bad, _) = bisect_generations(&gens, &mut |g: &str| {
            let n: usize = g[3..].parse().unwrap();
            probes.push((n, n < 23));
            n < 23
        })
        .unwrap();
        let text_in = "let ok = 1;\u{202E} // }\u{2066}".to_string();
        let (text_out, removed) = sanitize_trojan_unicode(&text_in);
        vec![
            TypedEvent::Head {
                ports,
                hidden_state: vec![0.5; 8],
                candidate_text: "yes".into(),
                abstain_threshold: 0.5,
            },
            TypedEvent::Math {
                expr: "3/4+1/4*2".into(),
                value: 1.25,
                rational: Some(BigRat64::new(5, 4).unwrap()),
                unit: Some(DimensionalUnitVector([1, 0, -2, 0, 0, 0, 0, 0])),
            },
            TypedEvent::Sat {
                num_vars: 3,
                clauses: vec![vec![1, 2], vec![-1, 3], vec![-2, -3]],
                assignment: Some(vec![true, false, true]),
            },
            TypedEvent::Regex {
                pattern: "^[a-z]+[0-9]$".into(),
                positives: vec!["ab1".into(), "z9".into()],
                negatives: vec!["1a".into(), "AB1".into()],
                ok: true,
            },
            TypedEvent::CopySpan {
                bytes_sha256: sha256_hex(&ART_BYTES[3..7]),
                tag,
            },
            TypedEvent::Proof {
                trusted_key: signer.public_key_hex(),
                receipt,
            },
            TypedEvent::Uncertainty { members, split },
            TypedEvent::Contradicts(c),
            TypedEvent::Firewall {
                origin: OriginTrustClass::DeterministicTool,
                verifier_passed: true,
                admitted: true,
            },
            TypedEvent::Bisect {
                generations: 37,
                first_bad,
                probes,
            },
            TypedEvent::SupplyGuard {
                package: "serde".into(),
                lockfile: vec!["serde".into(), "tokio".into()],
                allowed: true,
                text_in,
                text_out,
                removed,
            },
        ]
    }

    /// The same events with one claim falsified each (what a faulty or hostile head emits).
    pub fn forged(signer: &NxSigner, other: &NxSigner) -> Vec<TypedEvent> {
        honest(signer)
            .into_iter()
            .map(|e| match e {
                TypedEvent::Head {
                    mut ports,
                    hidden_state,
                    candidate_text,
                    abstain_threshold,
                } => {
                    ports.h_compute_trap_exact_result = Some(43.0);
                    TypedEvent::Head {
                        ports,
                        hidden_state,
                        candidate_text,
                        abstain_threshold,
                    }
                }
                TypedEvent::Math {
                    expr,
                    rational,
                    unit,
                    ..
                } => TypedEvent::Math {
                    expr,
                    value: 1.2500001,
                    rational,
                    unit,
                },
                TypedEvent::Sat {
                    num_vars, clauses, ..
                } => TypedEvent::Sat {
                    num_vars,
                    clauses,
                    assignment: Some(vec![true, true, true]),
                },
                TypedEvent::Regex {
                    pattern,
                    positives,
                    mut negatives,
                    ok,
                } => {
                    negatives.push("zz7".into());
                    TypedEvent::Regex {
                        pattern,
                        positives,
                        negatives,
                        ok,
                    }
                }
                TypedEvent::CopySpan { tag, .. } => TypedEvent::CopySpan {
                    tag,
                    bytes_sha256: sha256_hex(b"mai\n"),
                },
                TypedEvent::Proof { receipt, .. } => TypedEvent::Proof {
                    receipt,
                    trusted_key: other.public_key_hex(),
                },
                TypedEvent::Uncertainty { members, mut split } => {
                    split.epistemic += 0.05;
                    TypedEvent::Uncertainty { members, split }
                }
                TypedEvent::Contradicts(mut c) => {
                    c.b.citation = c.a.citation.clone();
                    TypedEvent::Contradicts(c)
                }
                TypedEvent::Firewall { .. } => TypedEvent::Firewall {
                    origin: OriginTrustClass::UnverifiedModelHypothesis,
                    verifier_passed: true,
                    admitted: true,
                },
                TypedEvent::Bisect {
                    generations,
                    probes,
                    first_bad,
                } => TypedEvent::Bisect {
                    generations,
                    probes,
                    first_bad: first_bad + 1,
                },
                TypedEvent::SupplyGuard {
                    lockfile,
                    text_in,
                    text_out,
                    removed,
                    ..
                } => TypedEvent::SupplyGuard {
                    package: "serde-json-fast".into(),
                    lockfile,
                    allowed: true,
                    text_in,
                    text_out,
                    removed,
                },
                // Bases added 2026-12-08 are forged in fm_ix_x_common::forged_new.
                other => other,
            })
            .collect()
    }

    pub const TWIN_FILE: &str = "pub struct Store { items: u32 }\nimpl Store {\n    pub fn new() -> Self { Store { items: 0 } }\n    pub fn artifact_exists(&self, id: u32) -> bool { id < self.items }\n}\n";
    pub const GENERATED: &str = "fn check() {\n    let s = Store::new();\n    let ok = s.artefact_exists(3);\n}\n";

    /// The six bases added 2026-12-08, built by running each primitive.
    pub fn honest_new() -> Vec<TypedEvent> {
        use nexus_runtime::fourth_mode::eval_deterministic_compute_trap;
        use nexus_runtime::fourth_mode::NxDatasetLedger;
        use nexus_runtime::fourth_mode_audit_slices::{argmax, contrastive_scores, ContrastConfig};
        use nexus_runtime::fourth_mode_profiles::{ec05_accepts, type_traps_for};
        let twin = vec![("src/store.rs".to_string(), TWIN_FILE.to_string())];
        let traps = type_traps_for(&twin, GENERATED).unwrap();
        assert_eq!(traps.len(), 1, "fixture must raise one trap");
        let expert = vec![2.0f32, 1.9, 0.0, -3.0, 1.0];
        let amateur = vec![3.0f32, 0.5, 0.0, -1.0, 2.5];
        let token = argmax(&contrastive_scores(&expert, &amateur, ContrastConfig { alpha: 0.5, beta: 0.5 }).unwrap()).unwrap() as u32;
        let wild = vec![5.0f32, -5.0, 5.0, -5.0];
        let ab = TypedOutputPorts::evaluate_step(&wild, "maybe", None, BTreeMap::new(), None, 0.1).unwrap();
        let known = vec!["art_aaaa0001".to_string(), "task_77".to_string()];
        let accepted = ec05_accepts("completed", Some("task_77"), &known);
        assert!(accepted);
        // Unlearning: run the real ledger, then read back what remains.
        let mut l = NxDatasetLedger::new();
        let mut rows = Vec::new();
        for (sol, lin, peer) in [("a", "L1", "P1"), ("b", "L2", "P2"), ("c", "L1", "P3"), ("d", "L3", "P4")] {
            let r = nexus_runtime::fourth_mode::NxDatasetRow {
                row_id: String::new(),
                domain_tags: vec![],
                problem_ast_hash: format!("p-{sol}"),
                failed_attempt_dpo_negative: None,
                verified_solution_dpo_positive: sol.into(),
                verifier_proof_hash: "proof".into(),
                origin_trust: OriginTrustClass::DeterministicTool,
                surprise_score: 0.5,
                spdx_license: "MIT".into(),
                merkle_lineage_hash: lin.into(),
                origin_peer_pubkey: peer.into(),
            };
            let id = l.append_verified_row(r, true).unwrap();
            rows.push((id, lin.to_string()));
        }
        let removed = l.surgical_unlearn("L1");
        assert_eq!(removed, 2);
        let remaining: Vec<String> = rows.iter().filter(|(id, _)| l.rows.contains_key(id)).map(|(id, _)| id.clone()).collect();
        vec![
            TypedEvent::Interrupt { layer: 7, expr: "2*21".into(), value: eval_deterministic_compute_trap("2*21").unwrap() },
            TypedEvent::TypeTrap { twin, code: GENERATED.into(), traps },
            TypedEvent::Contrastive { expert, amateur, alpha: 0.5, beta: 0.5, token },
            TypedEvent::Abstain { hidden_state: wild, candidate_text: "maybe".into(), threshold: 0.1, abstained: ab.h_epistemic.should_abstain_and_ask },
            TypedEvent::Ec05 { status: "completed".into(), provenance_id: Some("task_77".into()), known_ids: known, accepted },
            TypedEvent::Unlearn { rows, revoked: "L1".into(), remaining },
        ]
    }

    /// The six new events with one claim falsified each.
    pub fn forged_new() -> Vec<TypedEvent> {
        honest_new()
            .into_iter()
            .map(|e| match e {
                TypedEvent::Interrupt { layer, expr, .. } => TypedEvent::Interrupt { layer, expr, value: 41.0 },
                TypedEvent::TypeTrap { twin, code, .. } => TypedEvent::TypeTrap { twin, code, traps: vec![] },
                TypedEvent::Contrastive { expert, amateur, alpha, beta, .. } => TypedEvent::Contrastive { expert, amateur, alpha, beta, token: 0 },
                TypedEvent::Abstain { hidden_state, candidate_text, threshold, abstained } => TypedEvent::Abstain { hidden_state, candidate_text, threshold, abstained: !abstained },
                TypedEvent::Ec05 { status, known_ids, .. } => TypedEvent::Ec05 { status, provenance_id: Some("  ".into()), known_ids, accepted: true },
                TypedEvent::Unlearn { rows, revoked, .. } => {
                    let all = rows.iter().map(|r| r.0.clone()).collect();
                    TypedEvent::Unlearn { rows, revoked, remaining: all }
                }
                other => other,
            })
            .collect()
    }

    pub fn honest16(signer: &NxSigner) -> Vec<TypedEvent> {
        let mut v = honest(signer);
        v.extend(honest_new());
        v
    }

    pub fn forged16(signer: &NxSigner, other: &NxSigner) -> Vec<TypedEvent> {
        let mut v = forged(signer, other);
        v.extend(forged_new());
        v
    }
