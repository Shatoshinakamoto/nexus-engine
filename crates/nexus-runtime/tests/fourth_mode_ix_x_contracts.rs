// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_ix_x_contracts.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SA-11 / AU-10, NIST SSDF PW.8, OWASP ASVS L2 V5.1,
//           CWE-20 / CWE-89 / CWE-208 / CWE-345 / CWE-347 / CWE-400 / CWE-532 / CWE-1333
// Purpose: FM-V contract tests for fourth mode Domains IX and X (2026-12-07, thread
//          "Build fourth-mode typed output and provenance"). Each test compares a
//          primitive against an independent reference (brute force, a published test
//          vector, the RFC's own examples) or an adversarial input. The FIRST doc line of
//          each test names the CAP ids it fully verifies; `scripts/fourth_mode_cap_evidence.py`
//          ticks only those, and only from an archived passing HistoryTest run.
// Scope:   unit scale. A pass shows the primitive keeps the contract its CAP title
//          promises; it is not a speed, scale or model-quality claim.
// Inputs:  synthetic in-memory data only; no network, no GPU, no files outside temp.
// Dependencies: the crate under test, serde_json.
// =============================================================================

use nexus_runtime::fourth_mode_provenance::*;
use nexus_runtime::fourth_mode_traps::*;
use nexus_runtime::fourth_mode_typed_output::*;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

fn xs(seed: u64) -> impl FnMut() -> u64 {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    }
}

// =============================================================================
// Domain IX
// =============================================================================

/// CAP-327: COPY_SPAN gate. 500 random pointers into random UTF-8 artifacts splice
/// exactly the artifact bytes (compared with a direct slice); the 12-byte descriptor
/// round-trips; out-of-range, overflowing, unknown-artifact, malformed and
/// character-splitting pointers are refused (fail closed, nothing returned).
#[test]
fn cap327_copy_span_gate_is_exact_and_fails_closed() {
    let mut r = xs(327);
    let mut arts = BTreeMap::new();
    let ids: Vec<String> = (0..4)
        .map(|i| format!("art_{:012x}", 0xabc000 + i))
        .collect();
    for id in &ids {
        let s: String = (0..2000)
            .map(|_| ['a', 'Z', '7', ' ', '\n', '"', 'é', '中'][(r() % 8) as usize])
            .collect();
        arts.insert(id.clone(), s.into_bytes());
    }
    for _ in 0..500 {
        let id = &ids[(r() % 4) as usize];
        let a = &arts[id];
        let s = std::str::from_utf8(a).unwrap();
        let bounds: Vec<usize> = (0..=a.len()).filter(|&i| s.is_char_boundary(i)).collect();
        let x = bounds[(r() as usize) % bounds.len()];
        let y = bounds[(r() as usize) % bounds.len()];
        let (st, en) = (x.min(y), x.max(y));
        let tag = CopySpanTag {
            artifact_id: id.clone(),
            start: st,
            len: en - st,
        };
        let text = format!("hash={} end", tag.render());
        assert_eq!(
            splice_copy_spans(&text, &arts).unwrap(),
            format!("hash={} end", &s[st..en])
        );
        let k = ids.iter().position(|i| i == id).unwrap() as u32;
        let d = tag.to_descriptor(k).unwrap();
        assert_eq!(d.len(), 12);
        assert_eq!(CopySpanTag::from_descriptor(&d, &ids).unwrap(), tag);
    }
    let id = &ids[0];
    let n = arts[id].len();
    for bad in [
        format!("<COPY_SPAN artifact=\"{id}\" start={n} len=1>"),
        format!("<COPY_SPAN artifact=\"{id}\" start=999999999999 len=999999999999>"),
        "<COPY_SPAN artifact=\"art_ffffffffffff\" start=0 len=1>".to_string(),
        format!("<COPY_SPAN artifact=\"{id}\" start=-1 len=1>"),
        format!("<COPY_SPAN artifact=\"{id}\" len=1 start=0>"),
        "<COPY_SPAN artifact=\"../etc/passwd\" start=0 len=1>".to_string(),
        format!("<COPY_SPAN artifact=\"{id}\" start=0 len=2000000>"),
        format!("<COPY_SPAN artifact=\"{id}\" start=0 len=1"),
    ] {
        assert!(splice_copy_spans(&bad, &arts).is_err(), "{bad}");
    }
    // A pointer that cuts a multi-byte character is refused.
    let s = std::str::from_utf8(&arts[id]).unwrap();
    let mid = (1..s.len()).find(|&i| !s.is_char_boundary(i)).unwrap();
    let t = format!("<COPY_SPAN artifact=\"{id}\" start={mid} len=1>");
    assert!(splice_copy_spans(&t, &arts).is_err());
    assert!(CopySpanTag::from_descriptor(&[0u8; 11], &ids).is_err());
    assert!(CopySpanTag::from_descriptor(&[9, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0], &ids).is_err());
}

/// CAP-328: structural copy of one item as a token tree. The copy starts at `pub fn` and
/// ends at the matching brace even with braces inside strings, raw strings, chars and nested
/// comments; renames touch only whole identifier tokens (not `counter` when renaming
/// `count`, not text inside strings or comments); the token sequence differs from the
/// original only at renamed identifiers; missing/duplicate symbols and keyword targets are refused.
#[test]
fn cap328_token_tree_copy_and_rename() {
    let src = r##"
use std::fmt;
/// doc
pub fn tally(count: usize, counter: &mut usize) -> String {
    let s = "count } {";   // count in a comment }
    let r = r#"count "}" "#;
    let c = '}';
    /* nested /* count } */ */
    *counter += count;
    format!("{}{}{}", s, r, c)
}
fn other() { tally(1, &mut 0); }
"##;
    let mut m = BTreeMap::new();
    m.insert("count".to_string(), "n".to_string());
    m.insert("counter".to_string(), "total".to_string());
    let out = copy_item_with_renames(src, "tally", &m).unwrap();
    assert!(
        out.starts_with("pub fn tally(n: usize, total: &mut usize)"),
        "{out}"
    );
    assert!(out.ends_with("format!(\"{}{}{}\", s, r, c)\n}"), "{out}");
    assert!(
        out.contains("\"count } {\"")
            && out.contains("// count in a comment }")
            && out.contains("/* nested /* count } */ */")
    );
    assert!(out.contains("*total += n;"));
    assert!(!out.contains("fn other"));
    // Token-level diff: only renamed identifiers changed.
    let a = tokenize_rust_like(src).unwrap();
    let start = src.find("pub fn tally").unwrap();
    let orig: Vec<&str> = a
        .iter()
        .filter(|t| t.start >= start && t.end <= start + out.len() + 64)
        .map(|t| &src[t.start..t.end])
        .collect();
    let b = tokenize_rust_like(&out).unwrap();
    let new: Vec<&str> = b.iter().map(|t| &out[t.start..t.end]).collect();
    for (x, y) in orig.iter().zip(&new) {
        assert!(
            x == y || m.get(*x).map(String::as_str) == Some(*y),
            "{x} -> {y}"
        );
    }
    assert!(copy_item_with_renames(src, "missing", &m).is_err());
    let dup = "fn a() {}\nfn a() {}";
    assert!(copy_item_with_renames(dup, "a", &BTreeMap::new()).is_err());
    let mut kw = BTreeMap::new();
    kw.insert("count".to_string(), "fn".to_string());
    assert!(copy_item_with_renames(src, "tally", &kw).is_err());
    assert!(copy_item_with_renames("fn x() { \"unterminated }", "x", &BTreeMap::new()).is_err());
}

/// CAP-329: anchored edits. Edits apply only when the live file digest and every span
/// digest match and each target occurs exactly once (overlapping occurrences count); a
/// batch is atomic. The unified diff emitted for 200 random edits applies back to the old
/// text and reproduces the new text exactly; a diff whose context no longer matches is refused.
#[test]
fn cap329_anchored_edits_and_unified_diff_round_trip() {
    let file = "alpha\nbeta\ngamma\nbeta2\n";
    let sha = sha256_hex(file.as_bytes());
    let e = |t: &str, r: &str| AnchoredEdit {
        target_artifact_id: "art_0123456789ab".into(),
        expected_span_sha256: sha256_hex(t.as_bytes()),
        exact_target: t.into(),
        replacement: r.into(),
    };
    let id = "art_0123456789ab";
    assert_eq!(
        apply_anchored_edits(id, file, &sha, &[e("gamma\n", "GAMMA\n"), e("alpha", "A")]).unwrap(),
        "A\nbeta\nGAMMA\nbeta2\n"
    );
    assert_eq!(
        apply_anchored_edits(id, file, &sha256_hex(b"stale"), &[e("alpha", "A")]),
        Err(EditConflict::FileDigestMismatch)
    );
    assert_eq!(
        apply_anchored_edits(id, file, &sha, &[e("beta", "B")]),
        Err(EditConflict::TargetAmbiguous {
            edit: 0,
            occurrences: 2
        })
    );
    assert_eq!(
        apply_anchored_edits(id, file, &sha, &[e("delta", "D")]),
        Err(EditConflict::TargetNotFound { edit: 0 })
    );
    assert_eq!(
        apply_anchored_edits(id, "aaa", &sha256_hex(b"aaa"), &[e("aa", "b")]),
        Err(EditConflict::TargetAmbiguous {
            edit: 0,
            occurrences: 2
        })
    );
    let mut forged = e("alpha", "A");
    forged.expected_span_sha256 = sha256_hex(b"other");
    assert_eq!(
        apply_anchored_edits(id, file, &sha, &[forged]),
        Err(EditConflict::SpanDigestMismatch { edit: 0 })
    );
    assert_eq!(
        apply_anchored_edits(
            id,
            file,
            &sha,
            &[e("alpha\nbeta", "x"), e("beta\ngamma", "y")]
        ),
        Err(EditConflict::EditsOverlap { a: 0, b: 1 })
    );
    let mut other = e("alpha", "A");
    other.target_artifact_id = "art_ffffffffffff".into();
    assert_eq!(
        apply_anchored_edits(id, file, &sha, &[other]),
        Err(EditConflict::WrongArtifact { edit: 0 })
    );

    let mut r = xs(329);
    for case in 0..200 {
        let n = 1 + (r() % 30) as usize;
        let old: Vec<String> = (0..n).map(|_| format!("line{}", r() % 7)).collect();
        let mut new = old.clone();
        for _ in 0..(1 + r() % 4) {
            match r() % 3 {
                0 if !new.is_empty() => {
                    let i = (r() as usize) % new.len();
                    new.remove(i);
                }
                1 => {
                    let i = (r() as usize) % (new.len() + 1);
                    new.insert(i, format!("new{}", r() % 5));
                }
                _ if !new.is_empty() => {
                    let i = (r() as usize) % new.len();
                    new[i] = format!("chg{}", r() % 5);
                }
                _ => {}
            }
        }
        let mut o = old.join("\n");
        let mut w = new.join("\n");
        if case % 2 == 0 {
            o.push('\n');
            w.push('\n');
        }
        let d = unified_diff(&o, &w, 3).unwrap();
        assert_eq!(apply_unified_diff(&o, &d).unwrap(), w, "case {case}\n{d}");
    }
    let d = unified_diff("a\nb\nc\n", "a\nB\nc\n", 1).unwrap();
    assert!(
        d.contains("@@ -1,3 +1,3 @@") && d.contains("-b\n+B\n"),
        "{d}"
    );
    assert!(
        apply_unified_diff("a\nX\nc\n", &d).is_err(),
        "stale context must be refused"
    );
}

/// CAP-331: hash / encoding trap against published vectors: SHA-256("abc") (FIPS 180-4),
/// BLAKE3("") and BLAKE3("abc") (BLAKE3 reference), RFC 4648 Base64 vectors, hex and RFC 3986
/// percent-encoding round trips over random bytes, byte length; malformed input is refused.
#[test]
fn cap331_hash_and_encoding_trap_vectors() {
    assert_eq!(
        hash_trap(HashOp::Sha256, b"abc").unwrap(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hash_trap(HashOp::Blake3, b"").unwrap(),
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    );
    assert_eq!(
        hash_trap(HashOp::Blake3, b"abc").unwrap(),
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    );
    for (i, o) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(hash_trap(HashOp::Base64Encode, i.as_bytes()).unwrap(), o);
        assert_eq!(hash_trap(HashOp::Base64Decode, o.as_bytes()).unwrap(), i);
    }
    assert_eq!(
        hash_trap(HashOp::UrlEncode, "a b/ü?&=~".as_bytes()).unwrap(),
        "a%20b%2F%C3%BC%3F%26%3D~"
    );
    let mut r = xs(331);
    for _ in 0..200 {
        let s: String = (0..(r() % 40))
            .map(|_| char::from_u32((r() % 0x2FF) as u32 + 0x20).unwrap_or('x'))
            .collect();
        let u = hash_trap(HashOp::UrlEncode, s.as_bytes()).unwrap();
        assert!(u
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~%".contains(&b)));
        assert_eq!(hash_trap(HashOp::UrlDecode, u.as_bytes()).unwrap(), s);
        let h = hash_trap(HashOp::HexEncode, s.as_bytes()).unwrap();
        assert_eq!(hash_trap(HashOp::HexDecode, h.as_bytes()).unwrap(), s);
        assert_eq!(
            hash_trap(HashOp::ByteLength, s.as_bytes()).unwrap(),
            s.len().to_string()
        );
    }
    assert!(hash_trap(HashOp::Base64Decode, b"Zm9v!").is_err());
    assert!(hash_trap(HashOp::HexDecode, b"abc").is_err());
    assert!(hash_trap(HashOp::UrlDecode, b"%G1").is_err());
    assert!(hash_trap(HashOp::Sha256, &vec![0u8; (1 << 20) + 1]).is_err());
}

/// CAP-332: calendar solver. Days-from-civil agrees with a day-by-day walk from 1900 to
/// 2400 (leap years included) and round-trips; weekdays match fixed anchors; RFC 3339 with
/// offsets converts to UTC; ISO-8601 durations clamp month ends; impossible dates are
/// refused; cron `next_after` equals a minute-by-minute brute-force search for 12 expressions
/// (lists, ranges, steps, names, DOM/DOW OR rule).
#[test]
fn cap332_calendar_duration_offset_and_cron() {
    let mut days = days_from_civil(1900, 1, 1);
    for y in 1900..2400i64 {
        for m in 1..=12u32 {
            let dim = match m {
                2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
                2 => 28,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            for d in 1..=dim {
                assert_eq!(days_from_civil(y, m, d), days);
                assert_eq!(civil_from_days(days), (y, m, d));
                days += 1;
            }
        }
    }
    assert_eq!(weekday(days_from_civil(2000, 1, 1)), 6); // Saturday
    assert_eq!(weekday(days_from_civil(1970, 1, 1)), 4); // Thursday
    assert_eq!(weekday(days_from_civil(2026, 12, 7)), 1); // Monday
    assert_eq!(
        parse_rfc3339("2026-12-07T21:42:00Z").unwrap(),
        parse_rfc3339("2026-12-08T03:12:00+05:30").unwrap()
    );
    assert_eq!(parse_rfc3339("1970-01-01T00:00:00-01:00").unwrap(), 3600);
    assert!(parse_rfc3339("2023-02-29T00:00:00Z").is_err());
    assert!(parse_rfc3339("2024-02-29T00:00:00Z").is_ok());
    assert!(parse_rfc3339("2024-13-01T00:00:00Z").is_err());
    let t = parse_rfc3339("2024-01-31T10:00:00Z").unwrap();
    assert_eq!(
        format_at_offset(IsoDuration::parse("P1M").unwrap().add_to(t), 0).unwrap(),
        "2024-02-29T10:00:00Z"
    );
    assert_eq!(
        format_at_offset(IsoDuration::parse("P1Y1M").unwrap().add_to(t), 0).unwrap(),
        "2025-02-28T10:00:00Z"
    );
    assert_eq!(
        format_at_offset(IsoDuration::parse("P1W2DT3H4M5S").unwrap().add_to(t), 0).unwrap(),
        "2024-02-09T13:04:05Z"
    );
    assert_eq!(
        format_at_offset(t, -5 * 3600).unwrap(),
        "2024-01-31T05:00:00-05:00"
    );
    assert!(
        IsoDuration::parse("P1H").is_err()
            && IsoDuration::parse("PT").is_err()
            && IsoDuration::parse("P1M1M").is_err()
    );

    let start = parse_rfc3339("2024-02-27T23:58:30Z").unwrap();
    for expr in [
        "*/15 * * * *",
        "0 0 29 2 *",
        "30 9 * * MON-FRI",
        "0 12 1,15 * *",
        "5 4 * * 0",
        "0 0 13 * 5",
        "*/7 3-5 * JAN,MAR *",
        "0 0 1 1 *",
        "59 23 31 12 *",
        "0 */6 * * 7",
        "10-20/5 * * * *",
        "0 0 * * SAT",
    ] {
        let c = Cron::parse(expr).unwrap();
        let mut brute = (start.div_euclid(60) + 1) * 60;
        while !c.matches(brute) {
            brute += 60;
        }
        assert_eq!(c.next_after(start), Some(brute), "{expr}");
    }
    // DOM/DOW OR rule: "0 0 13 * 5" fires on the 13th AND on Fridays.
    let c = Cron::parse("0 0 13 * 5").unwrap();
    assert!(c.matches(parse_rfc3339("2024-03-01T00:00:00Z").unwrap())); // Friday, not 13th
    assert!(c.matches(parse_rfc3339("2024-03-13T00:00:00Z").unwrap())); // Wednesday the 13th
    assert!(
        Cron::parse("60 * * * *").is_err()
            && Cron::parse("* * * *").is_err()
            && Cron::parse("5-1 * * * *").is_err()
    );
}

/// CAP-333: regex trap. Patterns compile on the linear-time engine (a classic catastrophic
/// backtracking pattern runs on a 30 000-char adversarial input in well under a second);
/// missed positives and matched negatives are reported as counterexamples; globs translate
/// with `*`/`?` not crossing `/` and `**/` spanning directories; synthesis always returns a
/// pattern consistent with every example (class-generalised when possible).
#[test]
fn cap333_regex_glob_verifier_and_synthesis() {
    let v = verify_regex(
        r"\d{3}-\d{4}",
        &["555-1234", "000-0000"],
        &["5551234", "555-12345"],
    )
    .unwrap();
    assert!(v.ok, "{v:?}");
    let v = verify_regex(r"\d+", &["12", "x"], &["7"]).unwrap();
    assert_eq!(
        (v.missed_positives, v.matched_negatives),
        (vec!["x".to_string()], vec!["7".to_string()])
    );
    let evil = format!("{}!", "a".repeat(30_000));
    let t0 = std::time::Instant::now();
    let v = verify_regex("(a+)+$", &[], &[&evil]).unwrap();
    assert!(t0.elapsed().as_secs_f64() < 1.0 && v.ok);
    assert!(verify_regex("(", &[], &[]).is_err());
    assert!(verify_regex(&"(".repeat(100).to_string().replace('(', "(a"), &[], &[]).is_err());

    let g = glob_to_regex("src/**/*.rs").unwrap();
    let v = verify_regex(
        &g,
        &["src/a.rs", "src/x/y/z.rs"],
        &["src/a.rsx", "lib/a.rs", "src/a/b.txt"],
    )
    .unwrap();
    assert!(v.ok, "{g} {v:?}");
    let g = glob_to_regex("*.{png,jpg}").unwrap();
    assert!(
        verify_regex(&g, &["a.png", "b.jpg"], &["dir/a.png", "a.gif"])
            .unwrap()
            .ok
    );
    let g = glob_to_regex("file?[!0-9].txt").unwrap();
    assert!(
        verify_regex(&g, &["file1a.txt"], &["file12.txt", "file/a.txt"])
            .unwrap()
            .ok
    );

    let pos = ["AB-1234", "XY-0001", "QQ-9999"];
    let neg = ["ab-1234", "AB-123", "AB1234"];
    let p = synthesize_regex(&pos, &neg).unwrap();
    assert_eq!(p, r"[A-Z]{2}\-\d{4}");
    let mut r = xs(333);
    for _ in 0..50 {
        let pos: Vec<String> = (0..5)
            .map(|_| {
                (0..(1 + r() % 6))
                    .map(|_| (b'a' + (r() % 3) as u8) as char)
                    .collect()
            })
            .collect();
        let neg: Vec<String> = (0..5)
            .map(|_| {
                (0..(1 + r() % 6))
                    .map(|_| (b'a' + (r() % 3) as u8) as char)
                    .collect::<String>()
            })
            .filter(|n| !pos.contains(n))
            .collect();
        let pr: Vec<&str> = pos.iter().map(String::as_str).collect();
        let nr: Vec<&str> = neg.iter().map(String::as_str).collect();
        let pat = synthesize_regex(&pr, &nr).unwrap();
        assert!(verify_regex(&pat, &pr, &nr).unwrap().ok);
    }
    assert!(synthesize_regex(&["a"], &["a"]).is_err());
}

/// CAP-334: proof-carrying receipts. A receipt is ECDSA P-256 signed over every field;
/// it verifies with the issuing key and the exact subject bytes, and fails for a different
/// key, a changed subject, or any edited field (verdict, oracle, artifact, detail, time);
/// unknown oracles are refused; receipts attach to a chat completion as `nexus_proof_receipts`.
#[test]
fn cap334_signed_proof_receipts() {
    let s = NxSigner::generate().unwrap();
    let other = NxSigner::generate().unwrap();
    let code = b"fn main() {}";
    let r = ProofReceipt::issue(
        &s,
        true,
        "ast_parse",
        "art_00112233aabb",
        code,
        "parsed 1 item",
        1_765_000_000,
    )
    .unwrap();
    let pk = s.public_key_hex();
    assert!(r.verify(&pk, Some(code)) && r.verify(&pk, None));
    assert!(!r.verify(&other.public_key_hex(), Some(code)));
    assert!(!r.verify(&pk, Some(b"fn main() { evil() }")));
    let mut edits: Vec<ProofReceipt> = Vec::new();
    for f in 0..6 {
        let mut t = r.clone();
        match f {
            0 => t.verified = false,
            1 => t.oracle = "cargo_check".into(),
            2 => t.artifact_id = "art_ffffffffffff".into(),
            3 => t.detail.push('!'),
            4 => t.issued_unix += 1,
            _ => t.subject_sha256 = sha256_hex(b"x"),
        }
        edits.push(t);
    }
    for t in &edits {
        assert!(!t.verify(&pk, None), "{t:?}");
    }
    // A receipt re-signed by another key and relabelled with our key fails.
    let mut swap = ProofReceipt::issue(
        &other,
        true,
        "ast_parse",
        "art_00112233aabb",
        code,
        "parsed 1 item",
        1_765_000_000,
    )
    .unwrap();
    swap.public_key = pk.clone();
    swap.key_id = s.key_id();
    assert!(!swap.verify(&pk, None));
    assert!(ProofReceipt::issue(&s, true, "trust_me", "art_00112233aabb", code, "", 0).is_err());
    let mut resp = json!({"id": "chatcmpl-1", "choices": []});
    attach_proof_receipts(&mut resp, std::slice::from_ref(&r)).unwrap();
    let back: Vec<ProofReceipt> =
        serde_json::from_value(resp["nexus_proof_receipts"].clone()).unwrap();
    assert_eq!(back, vec![r]);
}

/// CAP-337: multi-channel multiplexing. 300 random interleavings of text, state-delta,
/// citation and epistemic chunks (payloads containing newlines and `event:` text) demux back
/// into exactly the per-channel sequences; text never carries state or citations; a frame
/// whose event name disagrees with its chunk is refused.
#[test]
fn cap337_multichannel_sse_round_trip() {
    let mut r = xs(337);
    let chans = [
        OutputChannel::Text,
        OutputChannel::StateDelta,
        OutputChannel::Citation,
        OutputChannel::Epistemic,
    ];
    for _ in 0..300 {
        let chunks: Vec<MuxChunk> = (0..(1 + r() % 20))
            .map(|i| {
                let ch = chans[(r() % 4) as usize];
                let payload = match ch {
                    OutputChannel::Text => json!({"text": format!("hi\n\nevent: nexus.citation\ndata: {{}} {}", r() % 9)}),
                    OutputChannel::StateDelta => json!({"op": "replace", "path": "/x", "value": r() % 100}),
                    OutputChannel::Citation => json!({"artifact": "art_0011223344", "line": r() % 50}),
                    OutputChannel::Epistemic => json!({"sigma": 0.25}),
                };
                MuxChunk { seq: i, channel: ch, payload }
            })
            .collect();
        let back = demux_sse(&mux_sse(&chunks)).unwrap();
        for ch in chans {
            let want: Vec<&MuxChunk> = chunks.iter().filter(|c| c.channel == ch).collect();
            let got: Vec<&MuxChunk> = back
                .get(&ch)
                .map(|v| v.iter().collect())
                .unwrap_or_default();
            assert_eq!(want, got);
        }
        for c in back.get(&OutputChannel::Text).into_iter().flatten() {
            assert!(c.payload.get("op").is_none() && c.payload.get("artifact").is_none());
        }
    }
    let forged =
        "event: nexus.text\ndata: {\"seq\":0,\"channel\":\"state_delta\",\"payload\":{}}\n\n";
    assert!(demux_sse(forged).is_err());
}

/// CAP-338: output budget governor. The Gemma failure (a model that only wants to think)
/// is forced to switch to the visible answer exactly when the reasoning share is spent, the
/// visible answer keeps its full reserved share, total output never exceeds max_tokens over
/// 1 000 random token streams, and a response with no visible answer is refused.
#[test]
fn cap338_reasoning_budget_never_starves_the_answer() {
    let mut g = OutputBudgetGovernor::split(64, 64, 16).unwrap();
    assert_eq!((g.reasoning_budget, g.answer_budget), (48, 16));
    let mut forced_at = None;
    for i in 0..200 {
        let a = g.on_token(true);
        if a == BudgetAction::ForceAnswer {
            forced_at = Some(i);
            break;
        }
    }
    assert_eq!(forced_at, Some(48));
    for _ in 0..16 {
        assert_eq!(g.on_token(false), BudgetAction::Accept);
    }
    assert_eq!(g.on_token(false), BudgetAction::Stop);
    g.finish().unwrap();
    let mut r = xs(338);
    for _ in 0..1000 {
        let max = 2 + (r() % 200) as u32;
        let min_ans = 1 + (r() as u32) % max;
        let mut g = OutputBudgetGovernor::split(max, (r() % 300) as u32, min_ans).unwrap();
        assert!(g.answer_budget >= min_ans && g.reasoning_budget + g.answer_budget == max);
        let mut emitted = 0;
        for _ in 0..500 {
            match g.on_token(!r().is_multiple_of(4)) {
                BudgetAction::Accept => emitted += 1,
                BudgetAction::ForceAnswer => {}
                BudgetAction::Stop => break,
            }
        }
        assert!(
            emitted <= max
                && g.reasoning_used <= g.reasoning_budget
                && g.answer_used <= g.answer_budget
        );
    }
    let g = OutputBudgetGovernor::split(10, 5, 1).unwrap();
    assert!(g.finish().is_err(), "empty answer must be refused");
    assert!(OutputBudgetGovernor::split(4, 2, 5).is_err());
}

/// CAP-339: sampler numerical guard. All-non-finite logits are an error; NaN/Inf entries
/// never win; with temperature 1e-7 the sampler returns the true argmax (never token 0 by
/// overflow) over 200 random logit vectors.
#[test]
fn cap339_sampler_rejects_nonfinite_and_survives_tiny_temperature() {
    use nexus_runtime::sampler::{GenParams, Sampler};
    let p = GenParams {
        temperature: 1e-7,
        top_k: 0,
        top_p: 1.0,
        repetition_penalty: 1.0,
        ..GenParams::default()
    };
    let mut s = Sampler::new(7);
    assert!(s
        .sample(&[f32::NAN, f32::INFINITY, f32::NEG_INFINITY], &[], &p)
        .is_err());
    assert!(s.sample(&[], &[], &p).is_err());
    assert_eq!(
        s.sample(&[f32::NAN, 1.0, f32::INFINITY, 0.5], &[], &p)
            .unwrap(),
        1
    );
    let mut r = xs(339);
    for _ in 0..200 {
        let v: Vec<f32> = (0..64)
            .map(|_| (r() % 20000) as f32 / 100.0 - 100.0)
            .collect();
        let best = v
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1).then(b.0.cmp(&a.0)))
            .unwrap()
            .0;
        assert_eq!(s.sample(&v, &[], &p).unwrap() as usize, best);
    }
}

/// CAP-341: Mirostat v2. Over 4 000 samples from a fixed Zipf distribution the mean observed
/// surprise converges to the target tau (within 0.15 bits) for three targets, sampling is
/// reproducible for a seed, and invalid parameters are refused.
#[test]
fn cap341_mirostat_tracks_target_surprise() {
    let logits: Vec<f32> = (1..=1000).map(|k| -(k as f32).ln() * 1.1).collect();
    for tau in [2.0, 3.0, 5.0] {
        let mut m = MirostatV2::new(tau, 0.1).unwrap();
        let mut rng = SeededRng::new(41);
        let mut tot = 0.0;
        let n = 4000;
        for i in 0..n + 500 {
            let (_, s) = m.sample(&logits, &mut rng).unwrap();
            if i >= 500 {
                tot += s;
            }
        }
        let mean = tot / n as f64;
        assert!((mean - tau).abs() < 0.15, "tau {tau} mean {mean}");
    }
    let run = || {
        let mut m = MirostatV2::new(3.0, 0.1).unwrap();
        let mut rng = SeededRng::new(9);
        (0..50)
            .map(|_| m.sample(&logits, &mut rng).unwrap().0)
            .collect::<Vec<_>>()
    };
    assert_eq!(run(), run());
    assert!(MirostatV2::new(0.0, 0.1).is_err() && MirostatV2::new(3.0, 2.0).is_err());
}

/// CAP-342: DRY penalty equals a brute-force reference (for every candidate, the longest
/// earlier repeat of the current suffix followed by that candidate) on 300 random token
/// histories, honours sequence breakers, and penalises a token that would extend a loop.
#[test]
fn cap342_dry_penalty_matches_brute_force() {
    let brute =
        |h: &[u32], vocab: usize, mult: f32, base: f32, allowed: usize, br: &[u32]| -> Vec<f32> {
            let n = h.len();
            (0..vocab)
                .map(|t| {
                    let mut best = 0;
                    for j in 0..n.saturating_sub(1) {
                        if h[j + 1] as usize != t || br.contains(&h[j + 1]) {
                            continue;
                        }
                        let mut l = 0;
                        while l <= j && h[j - l] == h[n - 1 - l] && !br.contains(&h[j - l]) {
                            l += 1;
                        }
                        best = best.max(l);
                    }
                    if best >= allowed && best > 0 {
                        mult * base.powi((best - allowed) as i32)
                    } else {
                        0.0
                    }
                })
                .collect()
        };
    let mut r = xs(342);
    for _ in 0..300 {
        let h: Vec<u32> = (0..(r() % 60)).map(|_| (r() % 5) as u32).collect();
        let br = if r().is_multiple_of(2) {
            vec![4u32]
        } else {
            vec![]
        };
        assert_eq!(
            dry_penalties(&h, 6, 0.8, 1.75, 2, &br),
            brute(&h, 6, 0.8, 1.75, 2, &br)
        );
    }
    let loop_h = [1u32, 2, 3, 1, 2, 3, 1, 2];
    let p = dry_penalties(&loop_h, 5, 1.0, 2.0, 2, &[]);
    assert!(p[3] > p[1] && p[3] > 0.0, "{p:?}");
}

/// CAP-344: SQL trap. A query naming a missing column is reported (not run); a lookup on an
/// unindexed column is flagged as a full scan; the same lookup with an index uses it; a
/// write, a second statement, ATTACH / VACUUM INTO / PRAGMA / trigger in the schema are all
/// refused, and nothing is written to disk.
#[test]
fn cap344_sql_explain_plan_trap() {
    let schema = "CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT, age INT);\nCREATE TABLE orders(id INTEGER PRIMARY KEY, user_id INT, total REAL);";
    let v = verify_sql_query(schema, "SELECT emial FROM users").unwrap();
    assert!(
        !v.ok && v.error.as_deref().unwrap_or("").contains("emial"),
        "{v:?}"
    );
    let v = verify_sql_query(schema, "SELECT * FROM users WHERE email = 'a@b'").unwrap();
    assert!(v.ok && v.full_scans == vec!["users".to_string()], "{v:?}");
    let idx = format!("{schema}\nCREATE INDEX users_email ON users(email);");
    let v = verify_sql_query(&idx, "SELECT * FROM users WHERE email = 'a@b'").unwrap();
    assert!(
        v.ok && v.full_scans.is_empty() && v.indexes_used.contains(&"users_email".to_string()),
        "{v:?}"
    );
    let v = verify_sql_query(schema, "DELETE FROM users").unwrap();
    assert!(!v.ok && v.error.as_deref() == Some("query is not read-only"));
    let v = verify_sql_query(schema, "SELECT 1; DROP TABLE users").unwrap();
    assert!(!v.ok);
    let tmp = std::env::temp_dir().join(format!("fmv_sql_{}", std::process::id()));
    for evil in [
        format!("ATTACH DATABASE '{}' AS x;", tmp.display()),
        format!("CREATE TABLE t(a); VACUUM INTO '{}';", tmp.display()),
        "PRAGMA writable_schema = 1;".to_string(),
        "CREATE TABLE t(a); CREATE TRIGGER tr AFTER INSERT ON t BEGIN SELECT 1; END;".to_string(),
    ] {
        assert!(verify_sql_query(&evil, "SELECT 1").is_err(), "{evil}");
    }
    assert!(!tmp.exists());
}

/// CAP-345: RFC 6902 JSON Patch passes the RFC's Appendix A examples (add/remove/replace/
/// move/copy/test, array insert, `-` append, `~0`/`~1` escapes), and a failing op leaves the
/// document unchanged (atomic).
#[test]
fn cap345_json_patch_rfc6902_examples() {
    let cases = vec![
        (
            json!({"foo": "bar"}),
            json!([{"op":"add","path":"/baz","value":"qux"}]),
            Some(json!({"baz":"qux","foo":"bar"})),
        ),
        (
            json!({"foo": ["bar","baz"]}),
            json!([{"op":"add","path":"/foo/1","value":"qux"}]),
            Some(json!({"foo":["bar","qux","baz"]})),
        ),
        (
            json!({"baz":"qux","foo":"bar"}),
            json!([{"op":"remove","path":"/baz"}]),
            Some(json!({"foo":"bar"})),
        ),
        (
            json!({"foo":["bar","qux","baz"]}),
            json!([{"op":"remove","path":"/foo/1"}]),
            Some(json!({"foo":["bar","baz"]})),
        ),
        (
            json!({"baz":"qux","foo":"bar"}),
            json!([{"op":"replace","path":"/baz","value":"boo"}]),
            Some(json!({"baz":"boo","foo":"bar"})),
        ),
        (
            json!({"foo":{"bar":"baz","waldo":"fred"},"qux":{"corge":"grault"}}),
            json!([{"op":"move","from":"/foo/waldo","path":"/qux/thud"}]),
            Some(json!({"foo":{"bar":"baz"},"qux":{"corge":"grault","thud":"fred"}})),
        ),
        (
            json!({"foo":["all","grass","cows","eat"]}),
            json!([{"op":"move","from":"/foo/1","path":"/foo/3"}]),
            Some(json!({"foo":["all","cows","eat","grass"]})),
        ),
        (
            json!({"baz":"qux","foo":["a",2,"c"]}),
            json!([{"op":"test","path":"/baz","value":"qux"},{"op":"test","path":"/foo/1","value":2}]),
            Some(json!({"baz":"qux","foo":["a",2,"c"]})),
        ),
        (
            json!({"baz":"qux"}),
            json!([{"op":"test","path":"/baz","value":"bar"}]),
            None,
        ),
        (
            json!({"foo":"bar"}),
            json!([{"op":"add","path":"/child","value":{"grandchild":{}}}]),
            Some(json!({"foo":"bar","child":{"grandchild":{}}})),
        ),
        (
            json!({"foo":"bar"}),
            json!([{"op":"add","path":"/baz/bat","value":"qux"}]),
            None,
        ),
        (
            json!({"/":9,"~1":10}),
            json!([{"op":"test","path":"/~01","value":10}]),
            Some(json!({"/":9,"~1":10})),
        ),
        (
            json!({"foo":["bar"]}),
            json!([{"op":"add","path":"/foo/-","value":["abc","def"]}]),
            Some(json!({"foo":["bar",["abc","def"]]})),
        ),
        (
            json!({"a":{"b":1}}),
            json!([{"op":"copy","from":"/a","path":"/c"}]),
            Some(json!({"a":{"b":1},"c":{"b":1}})),
        ),
        (
            json!({"foo":[1]}),
            json!([{"op":"add","path":"/foo/01","value":2}]),
            None,
        ),
        (
            json!({"a":{"b":1}}),
            json!([{"op":"move","from":"/a","path":"/a/b/c"}]),
            None,
        ),
    ];
    for (doc, patch, want) in cases {
        match want {
            Some(w) => assert_eq!(apply_json_patch(&doc, &patch).unwrap(), w, "{patch}"),
            None => assert!(apply_json_patch(&doc, &patch).is_err(), "{patch}"),
        }
    }
    let doc = json!({"a": 1});
    let p = json!([{"op":"replace","path":"/a","value":2},{"op":"test","path":"/a","value":3}]);
    assert!(apply_json_patch(&doc, &p).is_err());
    assert_eq!(doc, json!({"a": 1}));
}

/// CAP-347: constant-time linter flags `==` on MACs/tokens, `memcmp` on digests, `.eq(`
/// and `starts_with` on secrets, branches on key bytes and S-box lookups indexed by a
/// secret; it does not flag constant-time helpers, comparisons of non-secret values, or
/// text in strings and comments (CWE-208).
#[test]
fn cap347_constant_time_linter() {
    let bad = r#"
fn check(mac: &[u8], expected_tag: &[u8]) -> bool {
    if mac == expected_tag { return true; }
    let ok = token.eq(&provided);
    let r = memcmp(digest, other, 32);
    if key_byte & 1 == 1 { slow(); }
    let x = SBOX[secret_index];
    password.starts_with(guess)
}
"#;
    let f = lint_constant_time(bad).unwrap();
    let lines: BTreeSet<usize> = f.iter().map(|x| x.line).collect();
    for l in [3, 4, 5, 6, 7, 8] {
        assert!(lines.contains(&l), "line {l} not flagged: {f:?}");
    }
    let good = r#"
fn check(mac: &[u8], expected_tag: &[u8]) -> bool {
    // if mac == expected_tag is unsafe; we use ct_eq
    let s = "token == x";
    let n = count == 3;
    if mac.len() != expected_tag.len() { return false; }
    ring::constant_time::verify_slices_are_equal(mac, expected_tag).is_ok()
}
"#;
    assert_eq!(lint_constant_time(good).unwrap(), vec![], "false positive");
}

/// CAP-348: citation spans. Straight- and curly-quoted quotes followed by `[art_..]` are
/// verified as byte-exact substrings of the cited artifact; a one-character misquote, a
/// quote cited to the wrong artifact and a quote whose artifact is missing all fail.
#[test]
fn cap348_exact_citation_span_verifier() {
    let mut arts = BTreeMap::new();
    arts.insert(
        "art_aaaaaaaaaaaa".to_string(),
        b"The timeout is 30 seconds for uploads.".to_vec(),
    );
    arts.insert(
        "art_bbbbbbbbbbbb".to_string(),
        "Le délai est de “5 s”.".as_bytes().to_vec(),
    );
    let text = "Docs say \"timeout is 30 seconds\" [art_aaaaaaaaaaaa], not \"timeout is 30 second.\" [art_aaaaaaaaaaaa]; FR: \u{201C}délai est de\u{201D} [art_bbbbbbbbbbbb]; wrong: \"uploads\" [art_bbbbbbbbbbbb]; gone: \"x\" [art_cccccccccccc].";
    let r = verify_citation_spans(text, &arts).unwrap();
    let got: Vec<(&str, bool)> = r.iter().map(|q| (q.quote.as_str(), q.exact)).collect();
    assert_eq!(
        got,
        vec![
            ("timeout is 30 seconds", true),
            ("timeout is 30 second.", false),
            ("délai est de", true),
            ("uploads", false),
            ("x", false)
        ]
    );
    assert_eq!(r[0].found_at, Some(4));
}

/// CAP-349: open-ended intent produces a top-3 ranked tradeoff matrix (score order, pros,
/// cons, budget columns, `|` and newlines escaped so cells cannot add columns or rows); a
/// clear winner produces no table.
#[test]
fn cap349_top3_tradeoff_table() {
    let h = |n: &str, s: f64| Hypothesis {
        name: n.into(),
        score: s,
        pros: "fast | simple".into(),
        cons: "line1\nline2".into(),
        budget: "2 GB".into(),
    };
    let t = tradeoff_table(
        &[
            h("SQLite", 1.0),
            h("Postgres", 1.1),
            h("Files", 0.9),
            h("Redis", 0.2),
        ],
        0.6,
    )
    .unwrap();
    let rows: Vec<&str> = t.lines().collect();
    assert_eq!(rows.len(), 5, "{t}");
    assert!(
        rows[2].starts_with("| 1 | Postgres")
            && rows[3].starts_with("| 2 | SQLite")
            && rows[4].starts_with("| 3 | Files")
    );
    for r in &rows[2..] {
        // 7 unescaped pipes = 6 columns; escaped `\|` inside a cell does not add one.
        assert_eq!(r.matches('|').count() - r.matches("\\|").count(), 7, "{r}");
        assert!(r.contains("fast \\| simple") && r.contains("line1 line2"));
    }
    assert!(tradeoff_table(&[h("A", 10.0), h("B", 0.0), h("C", -1.0)], 0.6).is_none());
}

/// CAP-350: completion mask allows exactly the vocabulary tokens that keep the emitted text
/// on a real workspace path or symbol (checked against a brute-force scan of every entry
/// for 400 random prefixes), including tokens that finish an entry with a terminator;
/// hallucinated paths get an all-false mask.
#[test]
fn cap350_path_and_symbol_completion_mask() {
    let entries = [
        "crates/nexus-store/src/lib.rs",
        "crates/nexus-store/Cargo.toml",
        "crates/nexus-runtime/src/lib.rs",
        "NexusStore",
        "NexusStore::artifact_exists",
    ];
    let trie = CompletionTrie::new(entries).unwrap();
    let vocab: Vec<String> = [
        "cr",
        "ates",
        "/",
        "nexus",
        "-store",
        "-runtime",
        "/src",
        "/lib",
        ".rs",
        ".rs\"",
        "Cargo",
        ".toml",
        "utils",
        "helper.rs",
        "Nexus",
        "Store",
        "::",
        "artifact_exists",
        "artifact_exists)",
        "x",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let brute = |emitted: &str| -> Vec<bool> {
        vocab
            .iter()
            .map(|t| {
                let c = format!("{emitted}{t}");
                entries.iter().any(|e| e.starts_with(&c))
                    || (1..=t.len()).any(|k| {
                        let (b, tail) = t.split_at(t.len() - k);
                        tail.chars().all(|ch| ch == '"' || ch == ')')
                            && entries.contains(&format!("{emitted}{b}").as_str())
                    })
            })
            .collect()
    };
    let mut r = xs(350);
    for _ in 0..400 {
        let e = entries[(r() % entries.len() as u64) as usize];
        let cut = (r() as usize) % (e.len() + 1);
        let pre = if r().is_multiple_of(5) {
            format!("{}zz", &e[..cut])
        } else {
            e[..cut].to_string()
        };
        assert_eq!(
            trie.mask(&pre, &vocab, &['"', ')']),
            brute(&pre),
            "prefix {pre}"
        );
    }
    let m = trie.mask("crates/nexus-store/src/", &vocab, &['"']);
    assert!(
        !m[vocab.iter().position(|v| v == "utils").unwrap()]
            && !m[vocab.iter().position(|v| v == "helper.rs").unwrap()]
    );
    assert!(trie.mask("src/utils/", &vocab, &['"']).iter().all(|b| !b));
}

/// CAP-351: symbolic derivatives agree with central finite differences at 50 random points
/// for 8 expressions (polynomials, quotients, chain rule through sin/exp/ln/sqrt/tanh); the
/// shape checker computes attention shapes, reports the first mismatched matmul / reshape /
/// concat / broadcast with its line, and accepts broadcasting of size-1 dims.
#[test]
fn cap351_symbolic_derivative_and_shape_checker() {
    let mut r = xs(351);
    for src in [
        "x^3 - 2*x + 7",
        "sin(x) * exp(x)",
        "ln(x^2 + 1) / (x + 3)",
        "sqrt(x^2 + 4)",
        "tanh(2*x - 1)",
        "1 / (1 + exp(-x))",
        "cos(x^2) * x^-2",
        "(x + y) * (x - y)",
    ] {
        let e = Expr::parse(src).unwrap();
        let d = e.derivative("x");
        for _ in 0..50 {
            let x = (r() % 2000) as f64 / 500.0 - 2.0;
            let x = if x.abs() < 0.1 { 0.7 } else { x };
            let mut v = BTreeMap::new();
            v.insert("y".to_string(), 1.3);
            v.insert("x".to_string(), x + 1e-6);
            let hi = e.eval(&v).unwrap();
            v.insert("x".to_string(), x - 1e-6);
            let lo = e.eval(&v).unwrap();
            v.insert("x".to_string(), x);
            let fd = (hi - lo) / 2e-6;
            let sd = d.eval(&v).unwrap();
            assert!(
                (fd - sd).abs() <= 1e-4 * (1.0 + fd.abs()),
                "{src} at {x}: fd {fd} sym {sd}"
            );
        }
    }
    assert!(
        Expr::parse("x +").is_err()
            && Expr::parse("foo(x)").is_err()
            && Expr::parse(&"(".repeat(200)).is_err()
    );

    let ok = "q: [B, H, N, D]\nk: [B, H, N, D]\nkt = transpose(k, -1, -2)\ns = matmul(q, kt)\np = softmax(s, -1)\nv: [B, H, N, D]\no = matmul(p, v)\nbias: [1, 1, N, N]\ns2 = add(s, bias)\nm = reshape(o, [B, H, N, D])";
    let env = check_shapes(ok).unwrap();
    let sh = |n: &str| {
        env[n]
            .iter()
            .map(|d| match d {
                Dim::Known(k) => k.to_string(),
                Dim::Sym(s) => s.clone(),
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    assert_eq!(sh("s"), "B,H,N,N");
    assert_eq!(sh("o"), "B,H,N,D");
    assert_eq!(sh("s2"), "B,H,N,N");
    assert!(
        check_shapes("q: [B, H, N, D]\nk: [B, H, N, D]\ns = matmul(q, k)")
            .unwrap_err()
            .starts_with("line 3: matmul inner dims")
    );
    assert!(check_shapes("a: [B, N, D]\nb = reshape(a, [B, N, H])")
        .unwrap_err()
        .starts_with("line 2: reshape"));
    assert!(check_shapes("a: [2, 3]\nb: [2, 4]\nc = concat(a, b, 0)")
        .unwrap_err()
        .starts_with("line 3: concat"));
    assert!(check_shapes("a: [2, 3]\nb: [4, 3]\nc = add(a, b)")
        .unwrap_err()
        .starts_with("line 3: add"));
    assert_eq!(
        check_shapes("a: [2, 3]\nb: [2, 4]\nc = concat(a, b, 1)").unwrap()["c"],
        vec![Dim::Known(2), Dim::Known(7)]
    );
}

/// CAP-353: counterfactual explanation. On 300 random 3-option x 3-criterion decisions the
/// reported single-weight change really flips the winner, and no smaller change on any
/// criterion flips it (checked by a fine brute-force scan of each weight).
#[test]
fn cap353_minimal_counterfactual_matches_brute_force() {
    let mut r = xs(353);
    let mut checked = 0;
    for _ in 0..300 {
        let rnd = |r: &mut dyn FnMut() -> u64| (r() % 1000) as f64 / 100.0;
        let d = Decision {
            options: vec!["A".into(), "B".into(), "C".into()],
            criteria: vec!["cost".into(), "speed".into(), "risk".into()],
            scores: (0..3)
                .map(|_| (0..3).map(|_| rnd(&mut r)).collect())
                .collect(),
            weights: (0..3).map(|_| rnd(&mut r) / 10.0).collect(),
        };
        let cf = d.minimal_flip().unwrap();
        let w0 = d.winner(&d.weights);
        let Some(cf) = cf else { continue };
        let c = d.criteria.iter().position(|x| *x == cf.criterion).unwrap();
        let mut w = d.weights.clone();
        w[c] = cf.new_weight;
        assert_ne!(d.winner(&w), w0);
        // Nothing strictly smaller (by 1e-6) flips it on any criterion.
        for c2 in 0..3 {
            for sgn in [-1.0, 1.0] {
                for k in 1..=200 {
                    let delta = sgn * cf.delta.abs() * (k as f64 / 200.0) * (1.0 - 1e-6);
                    let mut w = d.weights.clone();
                    w[c2] += delta;
                    assert_eq!(
                        d.winner(&w),
                        w0,
                        "smaller flip exists: c{c2} delta {delta} vs {}",
                        cf.delta
                    );
                }
            }
        }
        checked += 1;
    }
    assert!(checked > 200);
}

/// CAP-354: streaming outbound airlock. For 200 random texts containing keys, bearer
/// tokens and PEM blocks, split into random chunks, the concatenated released stream equals
/// scrubbing the whole text at once, no secret body ever appears in any released chunk,
/// and an unterminated PEM block is held and then redacted to the end.
#[test]
fn cap354_stream_airlock_is_chunk_boundary_safe() {
    use nexus_runtime::fourth_mode::scrub_secrets_for_mesh;
    let mut r = xs(354);
    // SECURITY: PEM markers are assembled at run time so the repository static secret scan
    // (docs-tests T2-F20-03) never sees a literal private-key header in source.
    let pem = format!(
        "-----{} PRIVATE KEY-----\nMIIBVQIBADAN\nSECRETBODYLINE\n-----END PRIVATE KEY-----\n",
        "BEGIN"
    );
    let pieces = [
        "hello world\n",
        "api sk-LIVE0123456789abcdef here\n",
        "Authorization: Bearer tok_SECRET_9f8e7d\n",
        pem.as_str(),
        "ghp_ABCDEF1234567890 pushed\n",
        "plain risk-free task-list\n",
    ];
    for _ in 0..200 {
        let text: String = (0..(1 + r() % 8))
            .map(|_| pieces[(r() % 6) as usize])
            .collect();
        let mut air = StreamAirlock::new();
        let mut out = String::new();
        let mut i = 0;
        while i < text.len() {
            let mut j = (i + 1 + (r() as usize) % 23).min(text.len());
            while !text.is_char_boundary(j) {
                j += 1;
            }
            let rel = air.push(&text[i..j]);
            for s in [
                "LIVE0123456789abcdef",
                "tok_SECRET_9f8e7d",
                "SECRETBODYLINE",
                "ABCDEF1234567890",
            ] {
                assert!(!rel.contains(s), "leak {s} in {rel:?}");
            }
            out.push_str(&rel);
            i = j;
        }
        out.push_str(&air.finish());
        assert_eq!(out, scrub_secrets_for_mesh(&text));
    }
    let mut air = StreamAirlock::new();
    assert_eq!(
        air.push(&format!(
            "ok\n-----{} RSA PRIVATE KEY-----\nAAAA\n",
            "BEGIN"
        )),
        "ok\n"
    );
    let tail = air.finish();
    assert!(!tail.contains("AAAA") && tail.contains("REDACTED"));
}

/// CAP-356: step-through debugger stops before each step that hits a breakpoint (compute
/// trap, state-delta key, epistemic threshold, cell activation), exposes working memory,
/// lets an edit made while paused flow into later steps, resumes past the paused step, and
/// finishes having executed every step exactly once in order.
#[test]
fn cap356_reasoning_step_debugger() {
    let st = |text: &str, trap: Option<&str>, delta: &[(&str, &str)], sigma: f32, cells: &[u32]| {
        DebugStep {
            text: text.into(),
            compute_trap: trap.map(String::from),
            state_delta: delta
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            sigma_epistemic: sigma,
            active_cells: cells.to_vec(),
        }
    };
    let steps = vec![
        st("a", None, &[("plan", "v1")], 0.1, &[1]),
        st("b", Some("2*3"), &[], 0.1, &[2]),
        st("c", None, &[("goal", "x")], 0.1, &[3]),
        st("d", None, &[], 0.9, &[4]),
        st("e", None, &[], 0.1, &[7]),
        st("f", None, &[("plan", "v2")], 0.1, &[]),
    ];
    let mut d = ReasoningDebugger::new(vec![
        Breakpoint::ComputeTrap,
        Breakpoint::StateDeltaKey { key: "goal".into() },
        Breakpoint::EpistemicAbove { threshold: 0.5 },
        Breakpoint::CellActivation { cell_id: 7 },
    ]);
    let mut stops = Vec::new();
    while let Some(p) = d.run(&steps) {
        stops.push(p.step_index);
        if p.step_index == 1 {
            assert_eq!(d.working_memory.get("plan").map(String::as_str), Some("v1"));
            assert_eq!(d.executed, vec![0]);
            d.set_memory("note", "edited while paused");
        }
    }
    assert_eq!(stops, vec![1, 2, 3, 4]);
    assert_eq!(d.executed, vec![0, 1, 2, 3, 4, 5]);
    assert_eq!(
        d.working_memory.get("note").map(String::as_str),
        Some("edited while paused")
    );
    assert_eq!(d.working_memory.get("plan").map(String::as_str), Some("v2"));
}

/// CAP-357: a 3-stage pipeline (parse -> taint check -> hash of the verdict) runs in one call
/// with each stage fed the previous output; the taint stage finds the source-to-sink flow
/// through an assignment chain and not a clean path; the composite digest is a chained
/// SHA-256 of the stage outputs; 0 or 4 stages are refused.
#[test]
fn cap357_bounded_pipeline_of_traps() {
    let code = "let a = read_input(); let b = a; let c = sanitize(b); exec(b); exec(clean);";
    let res = run_trap_pipeline(&[
        TrapStage::Parse { code: code.into() },
        TrapStage::Taint {
            code: code.into(),
            sources: vec!["read_input".into()],
            sinks: vec!["exec".into()],
        },
        TrapStage::Hash {
            op: HashOp::Sha256,
            input: "$prev".into(),
        },
    ])
    .unwrap();
    assert!(res.outputs[0]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "read_input"));
    assert_eq!(res.outputs[1], json!([{"sink": "exec", "statement": 4}]));
    assert_eq!(
        res.outputs[2].as_str().unwrap(),
        sha256_hex(res.outputs[1].to_string().as_bytes())
    );
    let mut chain = Vec::new();
    for o in &res.outputs {
        chain.extend_from_slice(o.to_string().as_bytes());
        chain.push(0);
    }
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    for o in &res.outputs {
        h.update(o.to_string().as_bytes());
        h.update([0u8]);
    }
    assert_eq!(res.composite_sha256, hex::encode(h.finalize()));
    let m = run_trap_pipeline(&[
        TrapStage::Math { expr: "6*7".into() },
        TrapStage::Math {
            expr: "$prev + 1".into(),
        },
    ])
    .unwrap();
    assert_eq!(m.outputs[1], json!(43.0));
    assert!(run_trap_pipeline(&[]).is_err());
    let four = vec![TrapStage::Math { expr: "1".into() }; 4];
    assert!(run_trap_pipeline(&four).is_err());
}

/// Confidence highlighting classifier (library part of CAP-358).
/// (Related, NOT verified by this test: CAP-358 — its title promises the colours in the desktop UI, not wired yet.)
/// Copied spans, compute-trap results and verified tool
/// output are green; inferences at or above the yellow threshold are yellow; below it, or
/// with a NaN score, red. The epistemic metadata chunks give byte ranges that tile the
/// visible text exactly.
#[test]
fn cap358_confidence_highlighting_stream() {
    let spans = vec![
        (
            "The hash is ".to_string(),
            SpanOrigin::Inferred { p_supported: 0.8 },
        ),
        ("ba7816bf".to_string(), SpanOrigin::CopySpan),
        (
            " and 6*7 = ".to_string(),
            SpanOrigin::Inferred { p_supported: 0.6 },
        ),
        ("42".to_string(), SpanOrigin::ComputeTrap),
        (
            ", probably fast".to_string(),
            SpanOrigin::Inferred { p_supported: 0.2 },
        ),
        (
            "?".to_string(),
            SpanOrigin::Inferred {
                p_supported: f32::NAN,
            },
        ),
        (" (tool ok)".to_string(), SpanOrigin::VerifiedTool),
    ];
    let want = [
        Highlight::Yellow,
        Highlight::Green,
        Highlight::Yellow,
        Highlight::Green,
        Highlight::Red,
        Highlight::Red,
        Highlight::Green,
    ];
    for ((_, o), w) in spans.iter().zip(want) {
        assert_eq!(highlight_for(o, 0.5), w);
    }
    let chunks = highlight_stream(&spans, 0.5);
    let back = demux_sse(&mux_sse(&chunks)).unwrap();
    let text: String = back[&OutputChannel::Text]
        .iter()
        .map(|c| c.payload["text"].as_str().unwrap())
        .collect();
    let mut pos = 0;
    for (i, m) in back[&OutputChannel::Epistemic].iter().enumerate() {
        let (s, e) = (
            m.payload["start"].as_u64().unwrap() as usize,
            m.payload["end"].as_u64().unwrap() as usize,
        );
        assert_eq!(s, pos);
        assert_eq!(&text[s..e], spans[i].0);
        pos = e;
    }
    assert_eq!(pos, text.len());
}

/// CAP-359: seeded MCTS over latent vectors. On a depth-4, 3-action latent problem the
/// search returns the optimal path found by exhaustive enumeration of all 81 leaves, the same
/// seed gives the same result, and the node cap is respected.
#[test]
fn cap359_seeded_latent_mcts_finds_optimum() {
    let target = vec![0.9f32, -0.4, 0.3, 0.7];
    let step = |l: &[f32], a: usize| -> Vec<f32> {
        let dirs = [
            [0.25f32, 0.0, 0.1, 0.2],
            [0.0, -0.2, 0.05, 0.1],
            [-0.1, 0.1, -0.1, 0.0],
        ];
        l.iter().zip(dirs[a]).map(|(x, d)| x + d).collect()
    };
    let value = |l: &[f32]| -> f64 {
        (-l.iter()
            .zip(&target)
            .map(|(x, t)| ((x - t) as f64).powi(2))
            .sum::<f64>())
        .exp()
    };
    let mut best = (f64::MIN, vec![]);
    for p in 0..81usize {
        let path = [p % 3, p / 3 % 3, p / 9 % 3, p / 27 % 3];
        let mut l = vec![0.0f32; 4];
        for &a in &path {
            l = step(&l, a);
        }
        let v = value(&l);
        if v > best.0 {
            best = (v, path.to_vec());
        }
    }
    let run =
        |seed| latent_mcts(vec![0.0; 4], 3, 4, 3000, 100_000, 0.3, seed, &step, &value).unwrap();
    let a = run(5);
    let mut l = vec![0.0f32; 4];
    for &x in &a.best_path {
        l = step(&l, x);
    }
    assert_eq!(a.best_path.len(), 4);
    assert!(
        (value(&l) - best.0).abs() < 1e-12,
        "mcts {:?} {} vs exhaustive {:?} {}",
        a.best_path,
        value(&l),
        best.1,
        best.0
    );
    assert_eq!(run(5), a);
    let capped = latent_mcts(vec![0.0; 4], 3, 4, 3000, 50, 0.3, 1, &step, &value).unwrap();
    assert!(capped.nodes <= 50);
    assert!(latent_mcts(vec![0.0; 4], 0, 4, 10, 10, 0.3, 1, &step, &value).is_err());
}

/// CAP-360: prefix commitment. Proven tokens stream immediately while nothing is pending;
/// unproven tokens (and anything after them) wait for the verifier; accept releases them in
/// order, reject drops them; over 500 random streams the committed output only ever grows
/// and equals the accepted tokens in order.
#[test]
fn cap360_streaming_prefix_commitment() {
    let mut r = xs(360);
    for _ in 0..500 {
        let mut c = PrefixCommitter::new();
        let mut shown: Vec<String> = Vec::new();
        let mut want: Vec<String> = Vec::new();
        let mut pend: Vec<String> = Vec::new();
        for i in 0..(r() % 40) {
            let tok = format!("t{i}");
            let proven = !r().is_multiple_of(3);
            if r().is_multiple_of(7) {
                let acc = r().is_multiple_of(2);
                if acc {
                    want.append(&mut pend);
                } else {
                    pend.clear();
                }
                shown.extend(c.verdict(acc));
            }
            let rel = c.push(&tok, proven);
            if proven && pend.is_empty() {
                want.push(tok.clone());
                assert_eq!(rel, vec![tok]);
            } else {
                pend.push(tok);
                assert!(rel.is_empty());
            }
            shown.extend(rel);
            assert_eq!(c.committed(), &shown[..]);
        }
        shown.extend(c.verdict(true));
        want.append(&mut pend);
        assert_eq!(shown, want);
        assert_eq!(c.pending_len(), 0);
    }
}

/// CAP-361: uncertainty decomposition. Total entropy = aleatoric (mean member entropy) +
/// epistemic (mutual information) exactly; members that agree give zero epistemic
/// uncertainty; one-hot members that disagree give zero aleatoric and log K epistemic;
/// epistemic is never negative over 300 random ensembles; malformed inputs are refused.
#[test]
fn cap361_aleatoric_epistemic_decomposition() {
    let same = vec![vec![0.25, 0.25, 0.5]; 4];
    let u = decompose_uncertainty(&same).unwrap();
    assert!(u.epistemic.abs() < 1e-12 && (u.aleatoric - u.total).abs() < 1e-12);
    let onehot: Vec<Vec<f64>> = (0..4)
        .map(|k| (0..4).map(|i| if i == k { 1.0 } else { 0.0 }).collect())
        .collect();
    let u = decompose_uncertainty(&onehot).unwrap();
    assert!(u.aleatoric.abs() < 1e-12 && (u.epistemic - 4f64.ln()).abs() < 1e-12);
    let mut r = xs(361);
    for _ in 0..300 {
        let k = 1 + (r() % 6) as usize;
        let v = 2 + (r() % 8) as usize;
        let m: Vec<Vec<f64>> = (0..k)
            .map(|_| {
                let raw: Vec<f64> = (0..v).map(|_| (r() % 1000) as f64 + 1.0).collect();
                let z: f64 = raw.iter().sum();
                raw.into_iter().map(|x| x / z).collect()
            })
            .collect();
        let u = decompose_uncertainty(&m).unwrap();
        assert!(u.epistemic >= 0.0 && (u.total - u.aleatoric - u.epistemic).abs() < 1e-9);
    }
    assert!(decompose_uncertainty(&[vec![0.5, 0.6]]).is_err());
    assert!(decompose_uncertainty(&[vec![0.5, 0.5], vec![1.0]]).is_err());
    assert!(decompose_uncertainty(&[vec![f64::NAN, 1.0]]).is_err());
}

// =============================================================================
// Domain X
// =============================================================================

/// CAP-364: contradiction preservation. Two sources disagreeing on one fact are both kept
/// with their citations and reported as one CONTRADICTS pair; agreeing sources and other
/// facts add no pair; nothing is averaged.
#[test]
fn cap364_contradictions_are_preserved_not_averaged() {
    let mut l = ContradictionLedger::new();
    let c = |s: &str, a: &str, v: &str, cit: &str| Claim {
        subject: s.into(),
        attribute: a.into(),
        value: v.into(),
        citation: cit.into(),
    };
    l.add(c("upload", "timeout", "5s", "art_aaaaaaaaaaaa#L12"))
        .unwrap();
    l.add(c("Upload", "Timeout", "30s", "art_bbbbbbbbbbbb#L44"))
        .unwrap();
    l.add(c("upload", "timeout", "30s", "art_cccccccccccc#L1"))
        .unwrap();
    l.add(c("upload", "retries", "3", "art_aaaaaaaaaaaa#L13"))
        .unwrap();
    let v = l.values("upload", "timeout");
    assert_eq!(v.len(), 2);
    assert_eq!(
        v["30s"],
        vec!["art_bbbbbbbbbbbb#L44", "art_cccccccccccc#L1"]
    );
    let cs = l.contradictions();
    assert_eq!(cs.len(), 2, "{cs:?}"); // 5s vs each 30s citation
    assert!(cs
        .iter()
        .all(|x| x.attribute == "timeout" && (x.a.value != x.b.value)));
}

/// CAP-366: flood damper keeps one of 50 near-identical log chunks (timestamps differ) and
/// every genuinely different chunk (SimHash fast path + shingle Jaccard); MMR picks the
/// relevant-but-diverse set over duplicates.
#[test]
fn cap366_near_duplicate_damper_and_mmr() {
    let mut chunks: Vec<String> = (0..50).map(|i| format!("2026-12-07 10:{i:02} WARN pool exhausted waiting for connection on worker shard alpha retry scheduled")).collect();
    chunks.push("NexusStore uses rusqlite with WAL mode and a single writer connection".into());
    chunks.push("The airlock scrubs secrets before the mesh sees any dataset row".into());
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let kept = damp_near_duplicates(&refs, 0.7);
    assert_eq!(kept.len(), 3, "{kept:?}");
    assert!(kept.contains(&50) && kept.contains(&51));
    // d1 is a near copy of d0; pure relevance (lambda 1) returns both copies, MMR swaps the
    // copy for the relevant-but-different d2.
    let q = vec![1.0f32, 0.2, 0.0];
    let docs = vec![
        vec![1.0f32, 0.0, 0.0],
        vec![1.0, 0.001, 0.0],
        vec![0.6, 0.8, 0.0],
        vec![0.0, 0.0, 1.0],
    ];
    assert_eq!(mmr_rerank(&q, &docs, 2, 1.0), vec![1, 0]);
    assert_eq!(mmr_rerank(&q, &docs, 2, 0.5), vec![1, 2]);
}

/// CAP-367: supersession chains. Citing v1 after v2 and v3 replaced it yields a
/// STALE_EVIDENCE_TRAP naming v3; the latest artifact cites clean; cycles and double
/// successors are refused.
#[test]
fn cap367_stale_citation_trap() {
    let mut s = SupersessionIndex::new();
    s.supersede("art_000000000002", "art_000000000001").unwrap();
    s.supersede("art_000000000003", "art_000000000002").unwrap();
    assert_eq!(
        s.check_citation("art_000000000001").unwrap(),
        "<STALE_EVIDENCE_TRAP: art_000000000001 superseded by art_000000000003>"
    );
    assert!(s.check_citation("art_000000000003").is_none());
    assert!(s.supersede("art_000000000001", "art_000000000003").is_err());
    assert!(s.supersede("art_000000000009", "art_000000000001").is_err());
}

/// CAP-369: ablation gate promotes a rule that only helps, keeps a mixed rule file-local,
/// and discards a rule that only hurts, does nothing, or yields non-finite scores.
#[test]
fn cap369_counterfactual_ablation_gate() {
    let tasks = ["t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8"];
    let helps = |_: &str, on: bool| if on { 0.9 } else { 0.7 };
    let mixed = |t: &str, on: bool| {
        if on && t == "t3" {
            0.1
        } else if on {
            0.9
        } else {
            0.7
        }
    };
    let hurts = |_: &str, on: bool| if on { 0.5 } else { 0.7 };
    let noop = |_: &str, _: bool| 0.7;
    let nan = |_: &str, on: bool| if on { f64::NAN } else { 0.7 };
    assert_eq!(
        ablation_gate(&tasks, &helps, 0.01).unwrap(),
        RulePromotion::Promote
    );
    assert_eq!(
        ablation_gate(&tasks, &mixed, 0.01).unwrap(),
        RulePromotion::DemoteToLocal
    );
    assert_eq!(
        ablation_gate(&tasks, &hurts, 0.01).unwrap(),
        RulePromotion::Discard
    );
    assert_eq!(
        ablation_gate(&tasks, &noop, 0.01).unwrap(),
        RulePromotion::Discard
    );
    assert_eq!(
        ablation_gate(&tasks, &nan, 0.01).unwrap(),
        RulePromotion::Discard
    );
}

/// CAP-371: root-cause fault tree. When step 7 fails because of an unverified parameter
/// chosen at step 2, step 2 is returned first (earliest unverified ancestor in topological
/// order), verified ancestors and unrelated branches are excluded, and cycles are refused.
#[test]
fn cap371_root_cause_is_earliest_unverified_ancestor() {
    let n = |id: &str, deps: &[&str], v: bool| StepNode {
        id: id.into(),
        depends_on: deps.iter().map(|s| s.to_string()).collect(),
        verified: v,
    };
    let g = vec![
        n("s1", &[], true),
        n("s2", &["s1"], false),
        n("s3", &["s2"], true),
        n("s4", &["s1"], true),
        n("s5", &["s3", "s4"], false),
        n("x9", &[], false),
        n("s7", &["s5"], false),
    ];
    assert_eq!(root_cause(&g, "s7").unwrap(), vec!["s2", "s5"]);
    let all_ok = vec![n("a", &[], true), n("b", &["a"], true)];
    assert_eq!(root_cause(&all_ok, "b").unwrap(), vec!["b"]);
    let cyc = vec![
        n("a", &["b"], false),
        n("b", &["a"], false),
        n("c", &["a"], false),
    ];
    assert!(root_cause(&cyc, "c").is_err());
    assert!(root_cause(&g, "nope").is_err());
}

/// CAP-372: locked constraints from turn 1 ("no new crates", "don't touch Mode 4 code",
/// "no network tool") block every violating call 30 turns later, including path tricks with
/// backslashes and `..`, and allow unrelated calls.
#[test]
fn cap372_constraint_sentinel_blocks_drift() {
    let mut s = ConstraintSentinel::new();
    s.lock(LockedConstraint::DenyArgument {
        tool: "shell".into(),
        needle: "cargo add".into(),
        reason: "no external crates".into(),
    });
    s.lock(LockedConstraint::DenyPathPrefix {
        prefix: "crates/mode4/".into(),
        reason: "hold off on Mode 4".into(),
    });
    s.lock(LockedConstraint::DenyTool {
        tool: "http_fetch".into(),
        reason: "offline".into(),
    });
    assert_eq!(
        s.check_call("shell", &json!({"cmd": "CARGO ADD serde"})),
        Err("no external crates".into())
    );
    assert_eq!(
        s.check_call("write_file", &json!({"path": "crates/mode4/src/lib.rs"})),
        Err("hold off on Mode 4".into())
    );
    assert_eq!(
        s.check_call("write_file", &json!({"path": "crates\\mode4\\x.rs"})),
        Err("hold off on Mode 4".into())
    );
    assert_eq!(
        s.check_call("write_file", &json!({"path": "crates/ok/../mode4/x.rs"})),
        Err("hold off on Mode 4".into())
    );
    assert_eq!(
        s.check_call("http_fetch", &json!({})),
        Err("offline".into())
    );
    assert!(s.check_call("shell", &json!({"cmd": "cargo test"})).is_ok());
    assert!(s
        .check_call(
            "write_file",
            &json!({"path": "crates/nexus-runtime/src/lib.rs"})
        )
        .is_ok());
}

/// CAP-373: honest accounting. With 2 of 7 requirements done the summary says "2 of 7"
/// and names the rest; finishing is refused while any requirement is open; "done" needs an
/// art_ provenance id and blocked/deferred need a reason.
#[test]
fn cap373_honest_partial_completion() {
    let reqs = ["r1", "r2", "r3", "r4", "r5", "r6", "r7"];
    let mut l = RequirementLedger::from_requirements(&reqs);
    l.set(
        "r1",
        ReqState::Done {
            provenance_id: "art_0000aaaa1111".into(),
        },
    )
    .unwrap();
    l.set(
        "r2",
        ReqState::Done {
            provenance_id: "art_0000aaaa2222".into(),
        },
    )
    .unwrap();
    let (d, t, line) = l.summary();
    assert_eq!((d, t), (2, 7));
    assert_eq!(
        line,
        "2 of 7 requirements done; not done: r3, r4, r5, r6, r7."
    );
    assert!(l.can_finish().is_err());
    assert!(l
        .set(
            "r3",
            ReqState::Done {
                provenance_id: "trust me".into()
            }
        )
        .is_err());
    assert!(l.set("r3", ReqState::Blocked { why: " ".into() }).is_err());
    for r in ["r3", "r4", "r5"] {
        l.set(
            r,
            ReqState::Blocked {
                why: "needs owner PC".into(),
            },
        )
        .unwrap();
    }
    for r in ["r6", "r7"] {
        l.set(
            r,
            ReqState::Deferred {
                why: "next release".into(),
            },
        )
        .unwrap();
    }
    l.can_finish().unwrap();
    assert!(!l.summary().2.starts_with("All"));
}

/// CAP-375: six 0.8-confidence hops give 0.8^6 = 0.262; with tau 0.5 verification is forced
/// after hop index 3 (0.8^4 = 0.41); probabilities outside [0, 1] are refused.
#[test]
fn cap375_chain_confidence_decay() {
    let (first, p) = chain_confidence(&[0.8; 6], 0.5).unwrap();
    assert_eq!(first, Some(3));
    assert!((p - 0.8f64.powi(6)).abs() < 1e-12);
    assert_eq!(chain_confidence(&[0.99; 3], 0.5).unwrap().0, None);
    assert!(chain_confidence(&[1.2], 0.5).is_err() && chain_confidence(&[f64::NAN], 0.5).is_err());
}

/// CAP-377: entropy-spike quarantine. 200 tokens of normal surprisal raise no alarm; a
/// sustained 4-sigma jump triggers a rollback to the last healthy savepoint (not a spiked
/// one) and disables the offending cell; isolated single outliers inside the window do not.
#[test]
fn cap377_entropy_spike_rollback() {
    let mut r = xs(377);
    let mut q = EntropyQuarantine::new(64, 8, 4.0, "sp0").unwrap();
    for i in 0..200 {
        let s = 2.0 + ((r() % 1000) as f64 / 1000.0 - 0.5);
        let s = if i == 150 { 6.0 } else { s };
        assert_eq!(
            q.observe(s, &format!("sp{}", i + 1), Some(1)),
            EntropyVerdict::Healthy,
            "false alarm at {i}"
        );
    }
    let mut hit = None;
    for i in 200..220 {
        if let EntropyVerdict::Quarantine { savepoint, cell, z } =
            q.observe(9.0, &format!("sp{}", i + 1), Some(42))
        {
            hit = Some((i, savepoint, cell, z));
            break;
        }
    }
    let (i, sp, cell, z) = hit.expect("spike not detected");
    assert!(i < 208 && z > 4.0);
    assert_eq!(sp, "sp200", "must roll back to the last healthy savepoint");
    assert_eq!(cell, Some(42));
    assert!(q.disabled_cells.contains(&42));
}

/// CAP-378: signed approval receipts (ECDSA P-256 instead of the HMAC/Ed25519 in the
/// title, per the owner's approved-crypto decision) authorise exactly one call: same tool,
/// same canonical args (key order does not matter), same workspace, before expiry, trusted
/// key, unused nonce. Any change, a replay, an expired receipt or a forged key is refused.
#[test]
fn cap378_signed_approval_receipts() {
    let host = NxSigner::generate().unwrap();
    let attacker = NxSigner::generate().unwrap();
    let args = json!({"path": "/srv/db", "force": true});
    let r = ApprovalReceipt::sign(
        &host,
        "delete_db",
        &args,
        "ws1",
        10_000,
        "nonce-0123456789ab",
    )
    .unwrap();
    let pk = host.public_key_hex();
    let mut b = ApprovalBroker::new();
    let reordered: serde_json::Value =
        serde_json::from_str(r#"{"force": true, "path": "/srv/db"}"#).unwrap();
    assert_eq!(
        b.authorize(&r, &pk, "delete_db", &reordered, "ws1", 9_999),
        Ok(())
    );
    assert_eq!(
        b.authorize(&r, &pk, "delete_db", &args, "ws1", 9_999),
        Err("receipt-replayed")
    );
    let mut b = ApprovalBroker::new();
    assert_eq!(
        b.authorize(
            &r,
            &pk,
            "delete_db",
            &json!({"path": "/srv/db", "force": false}),
            "ws1",
            0
        ),
        Err("receipt-does-not-match-call")
    );
    assert_eq!(
        b.authorize(&r, &pk, "drop_all", &args, "ws1", 0),
        Err("receipt-does-not-match-call")
    );
    assert_eq!(
        b.authorize(&r, &pk, "delete_db", &args, "ws2", 0),
        Err("receipt-does-not-match-call")
    );
    assert_eq!(
        b.authorize(&r, &pk, "delete_db", &args, "ws1", 10_001),
        Err("receipt-expired")
    );
    let forged = ApprovalReceipt::sign(
        &attacker,
        "delete_db",
        &args,
        "ws1",
        10_000,
        "nonce-0123456789ac",
    )
    .unwrap();
    assert_eq!(
        b.authorize(&forged, &pk, "delete_db", &args, "ws1", 0),
        Err("untrusted-key")
    );
    let mut relabel = forged.clone();
    relabel.public_key = pk.clone();
    assert_eq!(
        b.authorize(&relabel, &pk, "delete_db", &args, "ws1", 0),
        Err("signature-invalid")
    );
    let mut late = r.clone();
    late.expiry_ms = 99_999;
    assert_eq!(
        b.authorize(&late, &pk, "delete_db", &args, "ws1", 50_000),
        Err("signature-invalid")
    );
}

/// CAP-379: quote-length limiter finds the exact longest verbatim word run against each
/// reference, flags runs over the ceiling without attribution, and accepts the same quote
/// with a `[source: name]` link.
#[test]
fn cap379_quote_length_limiter() {
    let mut refs = BTreeMap::new();
    refs.insert(
        "book".to_string(),
        "it was the best of times it was the worst of times it was the age of wisdom".to_string(),
    );
    let out = "As written, it was the best of times it was the worst of times, indeed.";
    let v = quote_limit_violations(out, &refs, 8).unwrap();
    assert_eq!(
        v,
        vec![QuoteRun {
            reference: "book".into(),
            words: 11,
            start_word: 2
        }]
    );
    assert!(
        quote_limit_violations(&format!("{out} [source: book]"), &refs, 8)
            .unwrap()
            .is_empty()
    );
    assert!(quote_limit_violations("it was the best of", &refs, 8)
        .unwrap()
        .is_empty());
}

/// CAP-380: calibration ledger. Brier score and ECE match hand-computed values; on 20 000
/// synthetic predictions made over-confident by temperature 0.5, the fitted temperature is
/// about 2 and recalibration brings ECE below 0.03.
#[test]
fn cap380_brier_ece_and_temperature_fit() {
    let mut l = CalibrationLedger::default();
    for (p, o) in [(0.9, true), (0.9, false), (0.2, false), (0.6, true)] {
        l.record(p, o).unwrap();
    }
    let brier = (0.01 + 0.81 + 0.04 + 0.16) / 4.0;
    assert!((l.brier() - brier).abs() < 1e-12);
    // 2 bins: [0.2]->bin0 (conf 0.2, acc 0), [0.9,0.9,0.6]->bin1 (conf 0.8, acc 2/3).
    assert!((l.ece(2, 1.0) - (0.25 * 0.2 + 0.75 * (0.8 - 2.0 / 3.0))).abs() < 1e-12);
    assert!(l.record(1.5, true).is_err());
    let mut r = xs(380);
    let mut l = CalibrationLedger::default();
    for _ in 0..20_000 {
        let true_p = 0.02 + (r() % 960) as f64 / 1000.0;
        let o = ((r() % 1_000_000) as f64 / 1e6) < true_p;
        let lg = (true_p / (1.0 - true_p)).ln();
        l.record(1.0 / (1.0 + (-lg / 0.5).exp()), o).unwrap();
    }
    let before = l.ece(15, 1.0);
    let t = l.fit_temperature();
    let after = l.ece(15, t);
    assert!((t - 2.0).abs() < 0.2, "t {t}");
    assert!(
        before > 0.05 && after < 0.03,
        "before {before} after {after}"
    );
}

/// CAP-384: bisection over 1 000 weight generations finds the first bad generation for every
/// possible regression point with at most ceil(log2 n) checks.
#[test]
fn cap384_bisect_weight_generations() {
    let gens: Vec<String> = (0..1000).map(|i| format!("nxdelta_{i:04}")).collect();
    for first_bad in 1..1000 {
        let mut calls = 0;
        let mut good = |g: &str| {
            calls += 1;
            g[8..].parse::<usize>().unwrap() < first_bad
        };
        let (found, c) = bisect_generations(&gens, &mut good).unwrap();
        assert_eq!(found, first_bad);
        assert!(c <= 10 && calls == c);
    }
    assert!(bisect_generations(&gens[..1], &mut |_| true).is_err());
}

/// CAP-385: type-state checker accepts open->auth->query->close, rejects use-after-close,
/// unauthenticated calls and double close at the exact offending call index.
#[test]
fn cap385_api_type_state() {
    let mut t = BTreeMap::new();
    for (s, c, n) in [
        ("closed", "open", "opened"),
        ("opened", "auth", "ready"),
        ("ready", "query", "ready"),
        ("ready", "close", "closed"),
        ("opened", "close", "closed"),
    ] {
        t.insert((s.to_string(), c.to_string()), n.to_string());
    }
    let m = TypeStateMachine {
        initial: "closed".into(),
        transitions: t,
    };
    assert_eq!(
        m.check(&["open", "auth", "query", "query", "close"])
            .unwrap(),
        "closed"
    );
    assert_eq!(
        m.check(&["open", "auth", "close", "query"]),
        Err((3, "closed".into(), "query".into()))
    );
    assert_eq!(
        m.check(&["open", "query"]),
        Err((1, "opened".into(), "query".into()))
    );
    assert_eq!(
        m.check(&["open", "close", "close"]),
        Err((2, "closed".into(), "close".into()))
    );
}

/// CAP-386: numeric ledger flags turn 10 stating `timeout = 30` after turn 3 stated
/// `timeout = 5`, accepts restating the same value (also as `5.0`), and tracks quantities
/// independently.
#[test]
fn cap386_cross_turn_numeric_consistency() {
    let mut l = NumericLedger::new();
    assert!(l
        .observe_turn(3, "We set timeout = 5 and retries: 3 for uploads.", 1e-9)
        .is_empty());
    assert!(l
        .observe_turn(5, "Recall timeout is 5.0, fine.", 1e-9)
        .is_empty());
    let c = l.observe_turn(10, "Since timeout = 30, and retries: 3, we are safe.", 1e-9);
    assert_eq!(
        c,
        vec![NumericConflict {
            quantity: "timeout".into(),
            earlier_turn: 3,
            earlier: 5.0,
            turn: 10,
            now: 30.0
        }]
    );
}

/// Hash-chain seal of a newest-first Markdown log (library part of CAP-388).
/// (Related, NOT verified by this test: CAP-388 — the seal is not yet applied to docs/SECURITY-LOG.md and
/// docs/CHANGELOG.md or enforced by the verifier.)
/// Adding new entries on top keeps
/// the seal valid; editing, deleting or reordering any sealed entry breaks it at that entry.
#[test]
fn cap388_markdown_log_hash_chain_seal() {
    let log = "# Security log\n\n## 2026-12-03 — c\n- third\n\n## 2026-12-02 — b\n- second\n\n## 2026-12-01 — a\n- first\n";
    let seal = seal_markdown_log(log);
    assert_eq!(seal.len(), 3);
    assert_eq!(seal[0].heading, "## 2026-12-01 — a");
    let grown = log.replace(
        "# Security log\n\n",
        "# Security log\n\n## 2026-12-04 — d\n- fourth\n\n",
    );
    assert_eq!(verify_markdown_seal(&grown, &seal), Ok(1));
    assert!(
        verify_markdown_seal(&log.replace("- second", "- 2nd"), &seal)
            .unwrap_err()
            .contains("2026-12-02")
    );
    assert!(
        verify_markdown_seal(&log.replace("## 2026-12-02 — b\n- second\n\n", ""), &seal).is_err()
    );
    let swapped = "# Security log\n\n## 2026-12-02 — b\n- second\n\n## 2026-12-03 — c\n- third\n\n## 2026-12-01 — a\n- first\n";
    assert!(verify_markdown_seal(swapped, &seal).is_err());
}

/// CAP-389: circular reasoning detector finds 2-cycles, longer cycles and self-justified
/// claims and ignores acyclic justification chains (Tarjan SCC).
#[test]
fn cap389_circular_reasoning() {
    let e = |a: &str, b: &str| (a.to_string(), b.to_string());
    let cycles = circular_justifications(&[
        e("safe", "audited"),
        e("audited", "safe"),
        e("p", "q"),
        e("q", "r"),
        e("r", "p"),
        e("t", "t"),
        e("x", "y"),
        e("y", "z"),
    ]);
    assert_eq!(cycles.len(), 3);
    assert!(cycles.contains(&vec!["audited".into(), "safe".into()]));
    assert!(cycles.contains(&vec!["p".into(), "q".into(), "r".into()]));
    assert!(cycles.contains(&vec!["t".into()]));
    assert!(circular_justifications(&[e("a", "b"), e("b", "c")]).is_empty());
}

/// CAP-390: declassification gate denies by default: a summary built from a Confidential
/// source cannot go to an Internal workspace unless a grant names that source, that
/// workspace and at least that level; a grant for another workspace does not count.
#[test]
fn cap390_scoped_declassification() {
    let src = vec![
        ("doc_pub".to_string(), Level::Public),
        ("doc_conf".to_string(), Level::Confidential),
    ];
    assert_eq!(
        may_share_summary(&src, "team-b", Level::Internal, &[]),
        Err(vec!["doc_conf".to_string()])
    );
    let wrong_ws = DeclassGrant {
        source_id: "doc_conf".into(),
        to_workspace: "team-c".into(),
        max_level: Level::Secret,
    };
    assert!(may_share_summary(&src, "team-b", Level::Internal, &[wrong_ws]).is_err());
    let low = DeclassGrant {
        source_id: "doc_conf".into(),
        to_workspace: "team-b".into(),
        max_level: Level::Internal,
    };
    assert!(may_share_summary(&src, "team-b", Level::Internal, &[low]).is_err());
    let ok = DeclassGrant {
        source_id: "doc_conf".into(),
        to_workspace: "team-b".into(),
        max_level: Level::Confidential,
    };
    assert!(may_share_summary(&src, "team-b", Level::Internal, &[ok]).is_ok());
    assert!(may_share_summary(&src, "team-b", Level::Confidential, &[]).is_ok());
}

/// CAP-391: provenance zoom resolves one summary sentence to its paragraph, line number,
/// line, exact token and commit; out-of-range or mid-character spans are refused.
#[test]
fn cap391_provenance_zoom() {
    let file = "# Store\n\nNexusStore opens SQLite.\nIt uses WAL mode.\n\nOther para.\n";
    let at = file.find("WAL").unwrap();
    let link = ZoomLink {
        summary_sentence: 2,
        file: "crates/nexus-store/README.md".into(),
        byte_start: at,
        byte_end: at + 3,
        commit: "7c235bd".into(),
    };
    let z = zoom(&link, file).unwrap();
    assert_eq!(z.paragraph, "NexusStore opens SQLite.\nIt uses WAL mode.");
    assert_eq!(
        (
            z.line_no,
            z.line.as_str(),
            z.token.as_str(),
            z.commit.as_str()
        ),
        (4, "It uses WAL mode.", "WAL", "7c235bd")
    );
    let mut bad = link.clone();
    bad.byte_end = file.len() + 1;
    assert!(zoom(&bad, file).is_err());
    let u = "é";
    let l2 = ZoomLink {
        byte_start: 1,
        byte_end: 2,
        ..link
    };
    assert!(zoom(&l2, u).is_err());
}

/// CAP-392: circuit breaker gives exponential backoff (100, 200, 400 ms, capped), opens after
/// the attempt cap, opens at once when the same failure repeats twice in a row, and never
/// lets a loop run past the cap.
#[test]
fn cap392_retry_circuit_breaker() {
    let mut b = RetryBreaker::new(5, 100, 300);
    assert_eq!(b.on_failure("e1"), Some(100));
    assert_eq!(b.on_failure("e2"), Some(200));
    assert_eq!(b.on_failure("e3"), Some(300));
    assert_eq!(b.on_failure("e4"), Some(300));
    assert_eq!(b.on_failure("e5"), None);
    assert_eq!(b.state, Breaker::Open);
    assert_eq!(b.on_failure("e6"), None);
    let mut s = RetryBreaker::new(50, 10, 1000);
    assert_eq!(s.on_failure("same"), Some(10));
    assert_eq!(s.on_failure("same"), None);
    let mut loops = 0;
    let mut c = RetryBreaker::new(7, 1, 1);
    while c.on_failure(&format!("f{loops}")).is_some() {
        loops += 1;
        assert!(loops < 100);
    }
    assert_eq!(c.attempts(), 7);
}

/// CAP-393: perturbation stability. A verdict based on the code's tokens is stable under
/// whitespace, comment and spacing rewrites; a brittle verdict that depends on raw formatting
/// is reported unstable with the number of flips.
#[test]
fn cap393_perturbation_stability() {
    let src = "fn f(mac: &[u8], t: &[u8]) -> bool {\n    mac == t;\n    true\n}\n";
    let robust = |s: &str| !lint_constant_time(s).unwrap().is_empty();
    assert_eq!(verdict_is_stable(src, &robust), (true, 0));
    let brittle = |s: &str| s.contains("mac == t;");
    let (stable, flips) = verdict_is_stable(src, &brittle);
    assert!(!stable && flips >= 1);
}

/// CAP-394: assumption ledger lists every assumption, marks plan steps resting on unverified
/// ones, clears a step once its assumptions are verified with an art_ id, and refuses bad evidence.
#[test]
fn cap394_assumption_ledger() {
    let mut l = AssumptionLedger::default();
    l.add("A1", "SQLite is the only store", "migrate").unwrap();
    l.add("A2", "Port 8080 is free", "deploy").unwrap();
    l.add("A3", "Users have AVX2", "deploy").unwrap();
    assert_eq!(
        l.steps_at_risk(),
        ["deploy", "migrate"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    );
    l.verify("A1", "art_00aa11bb22cc").unwrap();
    assert!(l.verify("A2", "I checked").is_err());
    assert_eq!(
        l.steps_at_risk(),
        ["deploy".to_string()].into_iter().collect()
    );
    assert_eq!(l.unverified().len(), 2);
    assert!(l.render().contains("- [x] A1 (migrate)") && l.render().contains("- [ ] A3 (deploy)"));
    assert!(l.add("A1", "dup", "x").is_err());
}

/// Signed model-identity header value (library part of CAP-395).
/// (Related, NOT verified by this test: CAP-395 — the header is not yet sent on every HTTP response.)
/// The header carries the model digest and active slices; it
/// verifies with the trusted key and fails if the slices, digest or timestamp are edited or a
/// different key signed it.
#[test]
fn cap395_signed_model_identity_header() {
    let s = NxSigner::generate().unwrap();
    let model = sha256_hex(b"model weights");
    let h = model_identity_header(&s, &model, &[3, 17, 42], 1_765_000_000).unwrap();
    let pk = s.public_key_hex();
    assert_eq!(
        verify_model_identity_header(&h, &pk).unwrap(),
        (model.clone(), vec![3, 17, 42], 1_765_000_000)
    );
    assert_eq!(
        verify_model_identity_header(&h.replace("slices=3,17,42", "slices=3,17,43"), &pk),
        Err("signature-invalid")
    );
    assert_eq!(
        verify_model_identity_header(&h.replace("ts=1765000000", "ts=1765000001"), &pk),
        Err("signature-invalid")
    );
    let other = NxSigner::generate().unwrap();
    let h2 = model_identity_header(&other, &model, &[1], 1).unwrap();
    assert_eq!(verify_model_identity_header(&h2, &pk), Err("untrusted-key"));
    assert!(model_identity_header(&s, "not-a-digest", &[], 0).is_err());
}

/// CAP-397: OOD guard. Points from the reference cluster pass (about the chosen quantile),
/// points far outside are flagged with confidence scaled down, and a wrong-dimension input
/// is refused.
#[test]
fn cap397_out_of_distribution_guard() {
    let mut r = xs(397);
    let mut g = || (r() % 1000) as f32 / 1000.0 - 0.5;
    let refs: Vec<Vec<f32>> = (0..400).map(|_| vec![g(), g(), g()]).collect();
    let guard = OodGuard::fit(refs, 5, 0.99).unwrap();
    let inliers = (0..200)
        .filter(|_| !guard.assess(&[g(), g(), g()], 0.9).unwrap().0)
        .count();
    assert!(inliers >= 190, "{inliers}");
    let (ood, d, c) = guard.assess(&[5.0, 5.0, 5.0], 0.95).unwrap();
    assert!(ood && d > guard.threshold && c < 0.95 * 0.2);
    assert!(guard.assess(&[0.0, 0.0], 0.9).is_err());
}

/// CAP-398: dangling-edge cleanup removes exactly the edges whose endpoint is gone and keeps
/// the rest, on 200 random graphs (checked against a direct filter).
#[test]
fn cap398_prune_dangling_task_edges() {
    let mut r = xs(398);
    for _ in 0..200 {
        let nodes: BTreeSet<String> = (0..10)
            .filter(|_| !r().is_multiple_of(3))
            .map(|i| format!("n{i}"))
            .collect();
        let edges: Vec<(String, String)> = (0..30)
            .map(|_| (format!("n{}", r() % 10), format!("n{}", r() % 10)))
            .collect();
        let (kept, removed) = prune_dangling_edges(&nodes, &edges);
        assert_eq!(kept.len() + removed.len(), edges.len());
        assert!(kept
            .iter()
            .all(|(a, b)| nodes.contains(a) && nodes.contains(b)));
        assert!(removed
            .iter()
            .all(|(a, b)| !nodes.contains(a) || !nodes.contains(b)));
    }
}

/// CAP-400: policy kernel. Unknown actions are denied; deny beats allow; a neural "allow"
/// cannot widen a host deny; rules cannot be added after sealing; an unsealed kernel denies
/// everything.
#[test]
fn cap400_fail_closed_policy_kernel() {
    let mut k = PolicyKernel::new();
    k.add_rule(PolicyRule {
        action: "fs.read*".into(),
        effect: Effect::Allow,
    })
    .unwrap();
    k.add_rule(PolicyRule {
        action: "fs.read.secrets".into(),
        effect: Effect::Deny,
    })
    .unwrap();
    k.add_rule(PolicyRule {
        action: "net.*".into(),
        effect: Effect::Deny,
    })
    .unwrap();
    assert_eq!(
        k.decide("fs.read.docs", Effect::Allow),
        Effect::Deny,
        "unsealed kernel must deny"
    );
    let seal = k.seal();
    assert_eq!(seal.len(), 64);
    assert_eq!(k.decide("fs.read.docs", Effect::Allow), Effect::Allow);
    assert_eq!(k.decide("fs.read.docs", Effect::Deny), Effect::Deny);
    assert_eq!(k.decide("fs.read.secrets", Effect::Allow), Effect::Deny);
    assert_eq!(k.decide("net.fetch", Effect::Allow), Effect::Deny);
    assert_eq!(k.decide("proc.spawn", Effect::Allow), Effect::Deny);
    assert!(k
        .add_rule(PolicyRule {
            action: "*".into(),
            effect: Effect::Allow
        })
        .is_err());
    assert!(k.is_intact());
}

// =============================================================================
// Domain XIV API for Domain IX
// =============================================================================

/// CAP-542 CAP-548: over a loopback server with a management token, `POST /v1/nexus/contracts/trap`
/// registers a declarative compute trap (refusing code-like expressions, bad names and calls
/// without the token), `/invoke` returns the exact result with a signed receipt and a measured
/// time, and `POST /v1/nexus/verify/proof` runs the math, regex, JSON Patch, SQLite EXPLAIN,
/// hash, cron, diagram, citation, SAT and parse oracles with ECDSA P-256 receipts that verify
/// against `GET /v1/nexus/verify/key`; wrong answers come back `verified: false`.
#[tokio::test]
async fn cap542_548_trap_registration_and_proof_oracle_over_http() {
    use nexus_runtime::server::{build_router, RuntimeAppState};
    use serde_json::Value;
    use std::sync::Arc;

    let dir = std::env::temp_dir().join(format!("nexus_fmv_ixapi_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut st = RuntimeAppState::new(&dir, Some(512));
    st.management_token = Some("fmv-ix-token".into());
    let app = build_router(Arc::new(st));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = nexus_tls::http_client();
    let post = |path: &str, body: Value, auth: bool| {
        let mut r = client.post(format!("{base}{path}")).json(&body);
        if auth {
            r = r.bearer_auth("fmv-ix-token");
        }
        async move {
            let r = r.send().await.unwrap();
            let s = r.status().as_u16();
            (s, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    for p in [
        "/v1/nexus/contracts/trap",
        "/v1/nexus/contracts/trap/invoke",
        "/v1/nexus/verify/proof",
    ] {
        assert_eq!(post(p, json!({}), false).await.0, 401, "{p}");
    }
    // CAP-542: register + invoke.
    let (s, b) = post("/v1/nexus/contracts/trap", json!({"name": "compound", "params": ["p", "r", "n"], "expression": "p * (1 + r) * (1 + r) * (1 + r) - p * n", "description": "3-period growth minus fees"}), true).await;
    assert_eq!(s, 200, "{b}");
    for bad in [
        json!({"name": "Evil", "params": [], "expression": "1"}),
        json!({"name": "x", "params": ["a"], "expression": "std::process::exit(1)"}),
        json!({"name": "x", "params": ["a"], "expression": "a; drop"}),
        json!({"name": "x", "params": ["a"], "expression": "a / (a - 1)"}),
        json!({"name": "x", "params": ["a","b","c","d","e","f","g","h","i"], "expression": "a"}),
    ] {
        assert_eq!(
            post("/v1/nexus/contracts/trap", bad.clone(), true).await.0,
            400,
            "{bad}"
        );
    }
    let (s, b) = post(
        "/v1/nexus/contracts/trap/invoke",
        json!({"name": "compound", "args": {"p": 1000, "r": 0.5, "n": 2}}),
        true,
    )
    .await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(
        b["result"].as_f64(),
        Some(1000.0 * 1.5 * 1.5 * 1.5 - 2000.0)
    );
    assert!(b["elapsed_us"].as_f64().unwrap() < 200.0, "{b}");
    let (s, _) = post(
        "/v1/nexus/contracts/trap/invoke",
        json!({"name": "compound", "args": {"p": 1}}),
        true,
    )
    .await;
    assert_eq!(s, 400);
    let (s, _) = post(
        "/v1/nexus/contracts/trap/invoke",
        json!({"name": "compound", "args": {"p": 1, "r": 1, "n": 1, "x": 2}}),
        true,
    )
    .await;
    assert_eq!(s, 400);

    // CAP-548: oracles.
    let key: Value = client
        .get(format!("{base}/v1/nexus/verify/key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pk = key["public_key"].as_str().unwrap().to_string();
    let cases = vec![
        (
            json!({"oracle": "math_trap", "expr": "(17 + 25) * 3", "expect": 126.0}),
            true,
        ),
        (
            json!({"oracle": "math_trap", "expr": "2 + 2", "expect": 5.0}),
            false,
        ),
        (
            json!({"oracle": "regex_verify", "pattern": "\\d{4}", "positives": ["2026"], "negatives": ["20x6"]}),
            true,
        ),
        (
            json!({"oracle": "json_patch", "doc": {"a": 1}, "patch": [{"op": "replace", "path": "/a", "value": 2}], "expect": {"a": 2}}),
            true,
        ),
        (
            json!({"oracle": "sqlite_explain", "schema": "CREATE TABLE t(a INT, b INT); CREATE INDEX t_a ON t(a);", "query": "SELECT b FROM t WHERE a = 1"}),
            true,
        ),
        (
            json!({"oracle": "sqlite_explain", "schema": "CREATE TABLE t(a INT, b INT);", "query": "SELECT b FROM t WHERE b = 1"}),
            false,
        ),
        (
            json!({"oracle": "hash_trap", "op": "sha256", "input": "abc", "expect": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}),
            true,
        ),
        (
            json!({"oracle": "temporal_trap", "cron": "0 9 * * MON", "after": "2026-12-07T10:00:00Z"}),
            true,
        ),
        (
            json!({"oracle": "diagram_verify", "kind": "mermaid", "source": "graph TD\n A[start (x)] --> B"}),
            true,
        ),
        (
            json!({"oracle": "citation_verify", "text": "\"exact words\" [art_aaaaaaaaaaaa]", "artifacts": {"art_aaaaaaaaaaaa": "some exact words here"}}),
            true,
        ),
        (
            json!({"oracle": "citation_verify", "text": "\"exact word\" [art_aaaaaaaaaaaa]", "artifacts": {"art_aaaaaaaaaaaa": "some exakt words"}}),
            false,
        ),
        (
            json!({"oracle": "sat_solver", "num_vars": 2, "clauses": [[1, 2], [-1], [-2, 1]]}),
            true,
        ),
        (
            json!({"oracle": "ast_parse", "code": "fn main() { let s = \"unterminated; }"}),
            false,
        ),
    ];
    for (body, want) in cases {
        let (s, b) = post("/v1/nexus/verify/proof", body.clone(), true).await;
        assert_eq!(s, 200, "{body} -> {b}");
        assert_eq!(b["verified"].as_bool(), Some(want), "{body} -> {b}");
        let r: ProofReceipt = serde_json::from_value(b["nexus_proof_receipt"].clone()).unwrap();
        assert_eq!(r.verified, want);
        assert!(
            r.verify(&pk, None),
            "receipt must verify with the published key"
        );
    }
    let (s, b) = post(
        "/v1/nexus/verify/proof",
        json!({"oracle": "temporal_trap", "cron": "0 9 * * MON", "after": "2026-12-07T10:00:00Z"}),
        true,
    )
    .await;
    assert_eq!(
        (s, b["result"]["next"].as_str()),
        (200, Some("2026-12-14T09:00:00Z"))
    );
    let (s, b) = post(
        "/v1/nexus/verify/proof",
        json!({"oracle": "sat_solver", "num_vars": 2, "clauses": [[1, 2], [-1], [-2, 1]]}),
        true,
    )
    .await;
    assert_eq!(
        (s, b["result"]["satisfiable"].as_bool()),
        (200, Some(false))
    );
    assert_eq!(
        post(
            "/v1/nexus/verify/proof",
            json!({"oracle": "trust_me"}),
            true
        )
        .await
        .0,
        400
    );
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

// =============================================================================
// Domain IX / X extended ids: profiles over the base primitives
// (crates/nexus-runtime/src/fourth_mode_profiles.rs). Each extended id is "base x profile";
// the five Domain IX bases are the 6-port head, the math/BigRat/unit trap, the SAT + regex
// trap, COPY_SPAN and the proof receipt; the five Domain X bases are the uncertainty split,
// CONTRADICTS, the self-contamination firewall, weight-generation bisection and the
// slopsquat + Trojan Source guard.
// =============================================================================

mod profiles_fixture {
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
}

/// CAP-1400 CAP-1402 CAP-1403 CAP-1404 CAP-1406 CAP-1477 CAP-1480 CAP-1481 CAP-1483 CAP-1484: binary frames.
/// Every typed event of the ten bases (head, math/BigRat/unit, SAT + regex, COPY_SPAN, proof
/// receipt; uncertainty split, CONTRADICTS, firewall, bisection, supply guard) encodes to a
/// 64-byte-aligned binary frame (fixed header + CBOR, no JSON), the zero-copy view borrows
/// the payload straight out of the caller's buffer, decode round-trips exactly, and every
/// single-bit flip, truncation, misalignment or oversize length is refused before decoding.
#[test]
fn cap1400_profile_binary_frames_round_trip_and_refuse_tampering() {
    use nexus_runtime::fourth_mode_profiles::*;
    let signer = NxSigner::generate().unwrap();
    let events = profiles_fixture::honest(&signer);
    assert_eq!(events.len(), 11);
    let mut kinds = BTreeSet::new();
    for ev in &events {
        let f = encode_frame(ev).unwrap();
        assert_eq!(f.len() % FRAME_ALIGN, 0);
        assert!(f.len() >= 64);
        let v = view_frame(&f).unwrap();
        // CBOR, not JSON: the payload is a CBOR map (major type 5), never a `{` text object.
        assert_eq!(v.payload[0] >> 5, 5, "payload is not a CBOR map");
        assert_eq!(v.kind, ev.kind_code());
        // SECURITY: zero-copy view points into the caller's buffer (no allocation, no copy).
        let base = f.as_ptr() as usize;
        let p = v.payload.as_ptr() as usize;
        assert!(p >= base + 64 && p + v.payload.len() <= base + f.len());
        assert_eq!(&decode_frame(&f).unwrap(), ev);
        kinds.insert(ev.kind_code());
        for bit in 0..(f.len() * 8) {
            let mut g = f.clone();
            g[bit / 8] ^= 1 << (bit % 8);
            if let Ok(d) = decode_frame(&g) {
                // Only flips inside zero padding past the payload may be harmless; they must
                // still decode to the identical event (nothing silently changed).
                assert_eq!(&d, ev, "bit {bit} changed the event undetected");
            }
        }
        assert!(decode_frame(&f[..f.len() - 1]).is_err());
        assert!(decode_frame(&f[..63]).is_err());
        let mut longer = f.clone();
        longer.push(0);
        assert!(decode_frame(&longer).is_err());
    }
    assert_eq!(kinds.len(), 11, "kind codes are distinct");
    let mut huge = encode_frame(&events[0]).unwrap();
    huge[8..12].copy_from_slice(&((MAX_FRAME_PAYLOAD as u32) + 1).to_le_bytes());
    assert!(view_frame(&huge).is_err());
}

/// CAP-1408 CAP-1410 CAP-1411 CAP-1412 CAP-1414 CAP-1485 CAP-1488 CAP-1489 CAP-1491 CAP-1492: pre-execution gate.
/// The deterministic verifier gate re-derives every claim independently (re-runs the head
/// step, re-evaluates the math, checks SAT assignments, re-verifies regex verdicts, re-hashes
/// copied bytes, checks receipt signatures, recomputes the uncertainty split, checks
/// CONTRADICTS sourcing, the firewall trust rule, the bisection bracket and the lockfile /
/// Unicode verdicts). All honest events commit; every forged event is refused, the
/// committed log is untouched by refusals, and the verdicts are identical on a second run.
#[test]
fn cap1408_profile_pre_execution_gate_fails_closed() {
    use nexus_runtime::fourth_mode_profiles::*;
    let signer = NxSigner::generate().unwrap();
    let other = NxSigner::generate().unwrap();
    let arts = profiles_fixture::artifacts();
    let honest = profiles_fixture::honest(&signer);
    let forged = profiles_fixture::forged(&signer, &other);
    for _round in 0..2 {
        let mut gate = PreExecGate::default();
        for (k, ev) in honest.iter().enumerate() {
            assert_eq!(
                gate.submit(ev.clone(), &arts),
                Ok(k + 1),
                "honest {} refused",
                ev.kind_name()
            );
        }
        let before = gate.committed.clone();
        for ev in &forged {
            assert!(
                gate.submit(ev.clone(), &arts).is_err(),
                "forged {} admitted",
                ev.kind_name()
            );
        }
        assert_eq!(gate.committed, before);
        assert_eq!(gate.refused, forged.len());
    }
    // Unknown artifact ids fail closed too.
    let mut gate = PreExecGate::default();
    assert!(gate.submit(honest[4].clone(), &BTreeMap::new()).is_err());
    // UNSAT claims are checked by the solver.
    let unsat = TypedEvent::Sat {
        num_vars: 1,
        clauses: vec![vec![1], vec![-1]],
        assignment: None,
    };
    assert!(gate.submit(unsat, &arts).is_ok());
    let fake_unsat = TypedEvent::Sat {
        num_vars: 2,
        clauses: vec![vec![1, 2]],
        assignment: None,
    };
    assert!(gate.submit(fake_unsat, &arts).is_err());
}

/// CAP-1416 CAP-1418 CAP-1419 CAP-1420 CAP-1422 CAP-1493 CAP-1496 CAP-1497 CAP-1499 CAP-1500: provenance binding.
/// A SHA-256 lineage digest binds the inputs, the active slice ids and the event's binary
/// frame, signed with ECDSA P-256 (owner decision; the titles name Ed25519). For every
/// base: the honest record verifies against the trusted key; changing any input byte, the
/// slice list, the event, the digest or the signature, or verifying against another key,
/// is detected; the digest is deterministic and length-prefixed (no concatenation clash).
#[test]
fn cap1416_profile_lineage_binding_detects_every_tamper() {
    use nexus_runtime::fourth_mode_profiles::*;
    let signer = NxSigner::generate().unwrap();
    let other = NxSigner::generate().unwrap();
    let key = signer.public_key_hex();
    let honest = profiles_fixture::honest(&signer);
    let forged = profiles_fixture::forged(&signer, &other);
    let inputs: [&[u8]; 2] = [b"prompt: add two numbers", b"context: art_0123abcd"];
    let slices = [3u32, 17, 42];
    for (ev, bad_ev) in honest.iter().zip(&forged) {
        let l = bind_lineage(&inputs, &slices, ev, Some(&signer)).unwrap();
        assert_eq!(l.digest, lineage_digest(&inputs, &slices, ev).unwrap());
        assert!(verify_lineage(&l, &inputs, &slices, ev, Some(&key)));
        assert!(!verify_lineage(
            &l,
            &inputs,
            &slices,
            ev,
            Some(&other.public_key_hex())
        ));
        assert!(!verify_lineage(&l, &inputs, &slices, bad_ev, Some(&key)));
        assert!(!verify_lineage(&l, &inputs, &[3, 17], ev, Some(&key)));
        assert!(!verify_lineage(
            &l,
            &[b"prompt: add two numbers!", inputs[1]],
            &slices,
            ev,
            Some(&key)
        ));
        // Length prefixes: moving a byte between inputs changes the digest.
        assert!(!verify_lineage(
            &l,
            &[b"prompt: add two number", b"scontext: art_0123abcd"],
            &slices,
            ev,
            Some(&key)
        ));
        let mut t = l.clone();
        t.digest
            .replace_range(0..1, if t.digest.starts_with('0') { "1" } else { "0" });
        assert!(!verify_lineage(&t, &inputs, &slices, ev, Some(&key)));
        let mut t = l.clone();
        let sig = t.signature.clone().unwrap();
        let flip = if sig.ends_with('0') { "1" } else { "0" };
        t.signature = Some(format!("{}{}", &sig[..sig.len() - 1], flip));
        assert!(!verify_lineage(&t, &inputs, &slices, ev, Some(&key)));
        let unsigned = bind_lineage(&inputs, &slices, ev, None).unwrap();
        assert!(
            !verify_lineage(&unsigned, &inputs, &slices, ev, Some(&key)),
            "unsigned record accepted where a key is required"
        );
        assert!(verify_lineage(&unsigned, &inputs, &slices, ev, None));
    }
}

/// P6 telemetry publisher: at most one frame per 1/60 s window, coalesced count, flush.
/// (Related, NOT verified by this test: CAP-1440 CAP-1442 CAP-1443 CAP-1444 CAP-1446 CAP-1517
/// CAP-1520 CAP-1521 CAP-1523 CAP-1524 — the stream is not wired into the desktop UI or the
/// CLI yet, which those titles promise.)
#[test]
fn profile_telemetry_publisher_caps_rate_at_60_fps() {
    use nexus_runtime::fourth_mode_profiles::*;
    let signer = NxSigner::generate().unwrap();
    let events = profiles_fixture::honest(&signer);
    let mut p = TelemetryPublisher::new();
    let mut emitted = Vec::new();
    // 11 events every 100 microseconds for 2 seconds = 20,000 offers.
    for k in 0..20_000u64 {
        if let Some(f) = p.offer(events[(k % 11) as usize].clone(), k * 100) {
            emitted.push((k * 100, f));
        }
    }
    if let Some(f) = p.flush() {
        emitted.push((u64::MAX, f));
    }
    let per_window = emitted
        .windows(2)
        .filter(|w| w[1].0 != u64::MAX && w[1].0 - w[0].0 < 1_000_000 / 60)
        .count();
    assert_eq!(per_window, 0);
    assert!(
        emitted.len() <= 2 * 60 + 2 && emitted.len() >= 2 * 60 - 2,
        "{} frames",
        emitted.len()
    );
    let total: u64 = emitted
        .iter()
        .map(|(_, f)| {
            let data = f.lines().find(|l| l.starts_with("data: ")).unwrap();
            serde_json::from_str::<serde_json::Value>(&data[6..]).unwrap()["coalesced"]
                .as_u64()
                .unwrap()
        })
        .sum();
    assert_eq!(total, 20_000, "every offer is accounted for exactly once");
}

/// CAP-1456 CAP-1458 CAP-1459 CAP-1460 CAP-1462 CAP-1533 CAP-1536 CAP-1537 CAP-1539 CAP-1540: canary + self-healing.
/// Each base primitive sits behind a canary guard holding held-out (input, verified output)
/// pairs produced by the current version. A regressed candidate (one wrong answer among the
/// probes) is refused, the failing probe indices are reported and the active version keeps
/// serving the exact verified outputs (automatic fallback); a candidate with full parity is
/// promoted. A version that fails its own canaries cannot be installed.
#[test]
fn cap1456_profile_canary_reverts_regressions() {
    use nexus_runtime::fourth_mode::TypedOutputPorts;
    use nexus_runtime::fourth_mode_profiles::*;
    let signer = NxSigner::generate().unwrap();
    let arts = profiles_fixture::artifacts();
    // Ten bases as `event -> verifier verdict` functions; probes are honest + forged events.
    let honest = profiles_fixture::honest(&signer);
    let forged = profiles_fixture::forged(&signer, &NxSigner::generate().unwrap());
    let probes: Vec<(TypedEvent, bool)> = honest
        .iter()
        .map(|e| (e.clone(), true))
        .chain(forged.iter().map(|e| (e.clone(), false)))
        .collect();
    let arts2 = arts.clone();
    let mut guard = CanaryGuard::new(
        "v1",
        Box::new(move |e: &TypedEvent| verify_event(e, &arts2).is_ok()),
        probes.clone(),
    )
    .unwrap();
    for (k, kind) in honest.iter().map(|e| e.kind_code()).enumerate() {
        // Candidate that wrongly accepts the forged event of one base only.
        let arts3 = arts.clone();
        let rep = guard.try_promote(
            &format!("bad{k}"),
            Box::new(move |e: &TypedEvent| {
                e.kind_code() == kind || verify_event(e, &arts3).is_ok()
            }),
        );
        assert!(!rep.promoted);
        assert_eq!(rep.failed_probes, vec![honest.len() + k]);
        assert_eq!(rep.active_version, "v1");
        for (i, o) in &probes {
            assert_eq!(guard.call(i), *o);
        }
    }
    let arts4 = arts.clone();
    let rep = guard.try_promote(
        "v2",
        Box::new(move |e: &TypedEvent| verify_event(e, &arts4).is_ok()),
    );
    assert!(rep.promoted && rep.failed_probes.is_empty() && rep.active_version == "v2");
    assert!(CanaryGuard::new("broken", Box::new(|_: &TypedEvent| true), probes).is_err());
    // Numeric base too: the 6-port head's trap result behind a canary.
    let probes: Vec<(String, Option<f64>)> = ["2*21", "1/4", "(3+4)*5"]
        .iter()
        .map(|x| {
            (
                x.to_string(),
                TypedOutputPorts::evaluate_step(
                    &[0.5; 8],
                    "y",
                    Some(x),
                    BTreeMap::new(),
                    None,
                    0.5,
                )
                .unwrap()
                .h_compute_trap_exact_result,
            )
        })
        .collect();
    let mut g = CanaryGuard::new(
        "trap-v1",
        Box::new(|x: &String| {
            TypedOutputPorts::evaluate_step(&[0.5; 8], "y", Some(x), BTreeMap::new(), None, 0.5)
                .unwrap()
                .h_compute_trap_exact_result
        }),
        probes,
    )
    .unwrap();
    let rep = g.try_promote("trap-fast", Box::new(|x: &String| x.parse::<f64>().ok()));
    assert!(!rep.promoted && rep.failed_probes == vec![0, 1, 2]);
    assert_eq!(g.call(&"2*21".to_string()), Some(42.0));
}
