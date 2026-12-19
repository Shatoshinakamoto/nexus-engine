// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_ix_x_slices.rs
// @security NIST SP 800-53 SA-11 / SI-10, NIST SSDF PW.8, CWE-20 / CWE-400 / CWE-657 / CWE-1059
// Purpose: FM-V contract tests for CAP-340 (contrastive decoding with an expert / amateur model
//          pair) and CAP-382 (devil's advocate assumption audit) on synthetic data. The
//          real-model halves are in fourth_mode_ix_x_real.rs (run with --release).
// Dependencies: the crate under test only.
// =============================================================================

use nexus_runtime::fourth_mode_audit_slices::*;

/// CAP-340: contrastive scores follow (1+beta)*L_expert - beta*L_amateur over the alpha-plausible set, are shift-invariant, reduce to expert greedy at beta 0, and reject bad settings.
#[test]
fn cap340_contrastive_score_formula() {
    let e = [2.0f32, 1.9, 0.0, -3.0, 1.0];
    let a = [3.0f32, 0.5, 0.0, -1.0, 2.5];
    let cfg = ContrastConfig {
        alpha: 0.5,
        beta: 0.5,
    };
    let s = contrastive_scores(&e, &a, cfg).unwrap();
    // Plausible set: p_e(i) >= 0.5 * max p_e  <=>  e_i >= 2.0 + ln 0.5 = 1.307
    let plaus: Vec<bool> = s.iter().map(|x| x.is_finite()).collect();
    assert_eq!(plaus, vec![true, true, false, false, false]);
    // The expert's top token (0) is the amateur's favourite too, so it is demoted; token 1 wins.
    assert_eq!(argmax(&s), Some(1));
    // Title formula on raw logits gives the same ranking inside the plausible set.
    let raw: Vec<f32> = (0..5).map(|i| 1.5 * e[i] - 0.5 * a[i]).collect();
    assert!(raw[1] > raw[0]);
    // Shift invariance: adding constants to either model's logits changes nothing.
    let e2: Vec<f32> = e.iter().map(|x| x + 17.0).collect();
    let a2: Vec<f32> = a.iter().map(|x| x - 4.0).collect();
    let s2 = contrastive_scores(&e2, &a2, cfg).unwrap();
    for (x, y) in s.iter().zip(&s2) {
        assert!((x.is_infinite() && y.is_infinite()) || (x - y).abs() < 1e-4);
    }
    // beta = 0 is plain expert greedy.
    let s0 = contrastive_scores(
        &e,
        &a,
        ContrastConfig {
            alpha: 0.1,
            beta: 0.0,
        },
    )
    .unwrap();
    assert_eq!(argmax(&s0), Some(0));
    // An amateur -inf never produces +inf.
    let s3 = contrastive_scores(&e, &[f32::NEG_INFINITY; 5], cfg).unwrap();
    assert!(s3.iter().all(|x| !x.is_nan() && *x != f32::INFINITY));
    // Bad input.
    assert!(contrastive_scores(&e, &a[..4], cfg).is_err());
    assert!(contrastive_scores(
        &e,
        &a,
        ContrastConfig {
            alpha: 0.0,
            beta: 0.5
        }
    )
    .is_err());
    assert!(contrastive_scores(
        &e,
        &a,
        ContrastConfig {
            alpha: f32::NAN,
            beta: 0.5
        }
    )
    .is_err());
    assert!(contrastive_scores(
        &e,
        &a,
        ContrastConfig {
            alpha: 0.1,
            beta: -1.0
        }
    )
    .is_err());
    assert!(contrastive_scores(&[f32::NAN; 3], &[0.0; 3], cfg).is_err());
    // Degeneration measure.
    assert_eq!(repeated_ngram_rate(&[1, 2, 3, 4], 2), 0.0);
    assert!(repeated_ngram_rate(&[1, 2, 1, 2, 1, 2], 2) > 0.5);
}

const PROPOSAL: &str = include_str!("fixtures/fm_cap382_proposal.txt");

/// CAP-382: the devil's advocate pass finds the unstated assumptions in a design proposal (SPOF, remote-call failure, durability, implicit trust, missing auth, scale, framing), ignores mitigated ones, and the gate only passes a revision that addresses every high-severity one.
#[test]
fn cap382_assumption_audit_and_gate() {
    let rep = devils_advocate(PROPOSAL, None, None).unwrap();
    let kinds: Vec<&str> = rep.assumptions.iter().map(|a| a.kind.as_str()).collect();
    for k in [
        "single_point_of_failure",
        "remote_call_failure",
        "storage_durability",
        "implicit_trust",
        "missing_auth",
        "untested_scale",
        "absolute",
        "framing",
    ] {
        assert!(kinds.contains(&k), "{k} not found in {kinds:?}");
    }
    // Every assumption quotes a real sentence of the proposal.
    for a in &rep.assumptions {
        assert!(
            PROPOSAL.contains(a.quote.trim_end_matches('.').trim()),
            "{}",
            a.quote
        );
    }
    // A proposal that states its mitigations raises none of those kinds.
    let mitigated = "Two PostgreSQL replicas with automatic failover store uploads; nightly backups are restored in a monthly drill. \
The upload endpoint requires OAuth tokens with RBAC permissions. Calls to the virus scanning API use a 5 s timeout with retries and a fallback queue. \
Services use mTLS (zero trust). Load tests measured 3x peak traffic.";
    let m = extract_assumptions(mitigated).unwrap();
    let mk: Vec<&str> = m.iter().map(|a| a.kind.as_str()).collect();
    for k in [
        "single_point_of_failure",
        "remote_call_failure",
        "storage_durability",
        "implicit_trust",
        "missing_auth",
        "untested_scale",
    ] {
        assert!(
            !mk.contains(&k),
            "{k} wrongly raised for a mitigated proposal: {mk:?}"
        );
    }
    // Gate: the original fails with every high-severity kind open; the mitigated text passes;
    // an explicit accepted risk closes one kind.
    let g = audit_gate(&rep, PROPOSAL);
    assert!(!g.pass && g.open.len() == 5, "{g:?}");
    assert!(
        audit_gate(&rep, mitigated).pass,
        "{:?}",
        audit_gate(&rep, mitigated)
    );
    let partial = format!("{mitigated} ");
    let partial = partial.replace("mTLS (zero trust)", "plain HTTP");
    let g = audit_gate(&rep, &partial);
    assert_eq!(g.open, vec!["implicit_trust".to_string()]);
    assert!(
        audit_gate(
            &rep,
            &format!("{partial} Accepted risk: implicit_trust (lab only).")
        )
        .pass
    );
    // Bounds.
    assert!(extract_assumptions(&"a".repeat(MAX_AUDIT_TEXT + 1)).is_err());
}

/// CAP-376: citation extraction pairs each cited sentence with exactly the cited file lines, and refuses paths outside the project, symlinks and oversized files (the model half of CAP-376 is in fourth_mode_ix_x_real.rs).
#[test]
fn cap376_cited_claims_extraction_is_path_safe() {
    use nexus_runtime::fourth_mode_nli::*;
    let d = std::env::temp_dir().join(format!("fm376s_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("src")).unwrap();
    std::fs::write(d.join("src/a.rs"), "line one\nline two\nline three\n").unwrap();
    let c = cited_claims("Two lines are cited [a](src/a.rs#L2-L3). One is cited [a](src/a.rs#L1).\nNo citation here.", &d).unwrap();
    assert_eq!(c.len(), 2);
    assert_eq!(c[0].source, "line two\nline three");
    assert_eq!(c[0].claim, "Two lines are cited.");
    assert_eq!(c[1].lines, (1, 1));
    for bad in [
        "x [a](../etc/passwd#L1).",
        "x [a](/etc/passwd#L1).",
        "x [a](src/missing.rs#L1).",
        "x [a](src/a.rs#L0-L1).",
        "x [a](src/a.rs#L1-L900).",
    ] {
        assert!(cited_claims(bad, &d).is_err(), "{bad}");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/hostname", d.join("src/link.rs")).unwrap();
        assert!(cited_claims("x [a](src/link.rs#L1).", &d).is_err());
    }
    std::fs::write(
        d.join("src/big.rs"),
        vec![b'a'; (MAX_CITED_FILE + 1) as usize],
    )
    .unwrap();
    assert!(cited_claims("x [a](src/big.rs#L1).", &d).is_err());
    // A model directory without a tokenizer / checkpoint, or of another architecture, is refused.
    std::fs::write(d.join("config.json"), r#"{"model_type":"roberta","hidden_size":8,"num_attention_heads":2,"num_hidden_layers":1,"max_position_embeddings":16,"intermediate_size":16,"id2label":{"0":"contradiction","1":"entailment","2":"neutral"}}"#).unwrap();
    assert!(NliModel::load(&d).is_err());
    std::fs::write(d.join("config.json"), r#"{"model_type":"gpt2"}"#).unwrap();
    assert!(NliModel::load(&d).is_err());
    let _ = std::fs::remove_dir_all(&d);
}

/// Confidence stream span rules (library part of CAP-358): verbatim runs of 24+ bytes from the given context turn green over the whole run, each released piece takes the lowest probability of the tokens it overlaps (yellow / red), unknown or non-finite probabilities fail closed to red, and positions are code points.
#[test]
fn confidence_stream_span_rules() {
    use nexus_runtime::fourth_mode_confidence_stream::*;
    let ctx = context_of([
        ("system", "Be brief."),
        (
            "user",
            "Quote: the quick brown fox jumps over the lazy dog.",
        ),
        ("assistant", "secret earlier answer text that is long"),
    ]);
    assert!(
        !ctx.contains("secret earlier"),
        "assistant turns are not given context"
    );
    let mut s = EpistemicStream::new(&ctx, YELLOW_MIN);
    s.observe("Sure: ", Some(0.9));
    let a = s.push("Sure: ");
    assert_eq!(
        (
            a[0]["h"].as_str(),
            a[0]["start"].as_u64(),
            a[0]["end"].as_u64()
        ),
        (Some("yellow"), Some(0), Some(6))
    );
    s.observe("the quick ", Some(0.95));
    assert_eq!(
        s.push("the quick ")[0]["h"],
        "yellow",
        "a short run is not yet a copy"
    );
    s.observe("brown fox", Some(0.99));
    s.observe(" jumps", Some(0.97));
    let g = s.push("brown fox jumps");
    assert_eq!(
        (g[0]["h"].as_str(), g[0]["o"].as_str()),
        (Some("green"), Some("copy_span"))
    );
    assert_eq!(
        (g[0]["start"].as_u64(), g[0]["end"].as_u64()),
        (Some(6), Some(31)),
        "the span re-colours the whole run"
    );
    s.observe(" — wow", Some(0.2));
    let r = s.push(" — wow");
    assert_eq!(
        (
            r[0]["h"].as_str(),
            r[0]["start"].as_u64(),
            r[0]["end"].as_u64()
        ),
        (Some("red"), Some(31), Some(37))
    );
    assert!((r[0]["p"].as_f64().unwrap() - 0.2).abs() < 1e-6);
    // The gate may cut text inside a token: both pieces get that token's probability.
    s.observe("beauty", Some(0.8));
    assert_eq!(
        s.push("beaut")[0]["p"]
            .as_f64()
            .map(|v| (v * 100.0).round()),
        Some(80.0)
    );
    assert_eq!(s.push("y")[0]["h"], "yellow");
    // A token with no text yet (part of a UTF-8 character) passes its probability to the next one.
    s.observe("", Some(0.3));
    s.observe("é", Some(0.9));
    assert_eq!(s.push("é")[0]["h"], "red");
    s.observe("x", None);
    let u = s.push("x");
    assert_eq!(u[0]["h"], "red");
    assert!(u[0].get("p").is_none(), "no probability is invented");
    s.observe("y", Some(f32::NAN));
    assert_eq!(s.push("y")[0]["h"], "red");
    assert_eq!(
        s.push("unobserved")[0]["h"],
        "red",
        "text without observed tokens fails closed"
    );
    assert!(s.push("").is_empty());
    let big = "z".repeat(MAX_CONTEXT_BYTES + 10);
    let mut b = EpistemicStream::new(&big, 7.0);
    b.observe("q", Some(0.6));
    assert_eq!(
        b.push("q")[0]["h"],
        "yellow",
        "an out-of-range threshold falls back to the default"
    );
}
