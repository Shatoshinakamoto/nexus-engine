// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_ix_x_hoare.rs
// @security NIST SP 800-53 SA-11 / SI-10, NIST SSDF PW.8, CWE-190 / CWE-345 / CWE-400 / CWE-617
// Purpose: FM-V contract tests for CAP-399 (Hoare-triple verification of code edits). The
//          prover is checked against independent references:
//            * the CDCL SAT solver against brute force over every assignment and against the
//              older DPLL solver, plus a known-unsatisfiable pigeonhole family;
//            * 300 random u8 functions against EXHAUSTIVE native evaluation of all 65,536
//              inputs, using Rust's own `checked_*` arithmetic (not the module's interpreter);
//            * 32-bit functions whose answer is known (overflow-free average);
//            * an edit scenario over a small call graph with unit assertions.
// Scope:   contract level on synthetic source; not a claim about arbitrary Rust programs (the
//          supported subset is documented in docs/features/fourth-mode-typed-output-provenance.md).
// Dependencies: the crate under test only.
// =============================================================================

use nexus_runtime::fourth_mode_domains::solve_sat_cnf_checked;
use nexus_runtime::fourth_mode_hoare::*;

fn xs(seed: u64) -> impl FnMut() -> u64 {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    }
}

/// Random expression over u8 parameters `a`, `b`, kept both as source text and as a tree that
/// the test evaluates natively.
#[derive(Clone, Debug)]
enum G {
    A,
    B,
    K(u8),
    Op(&'static str, Box<G>, Box<G>),
    M(&'static str, Box<G>, Box<G>),
    Shr(Box<G>, u8),
    If(&'static str, Box<G>, Box<G>, Box<G>, Box<G>),
}

fn gen(r: &mut impl FnMut() -> u64, d: u32) -> G {
    let k = if d == 0 { r() % 3 } else { r() % 7 };
    match k {
        0 => G::A,
        1 => G::B,
        2 => G::K((r() % 256) as u8),
        3 => {
            let ops = ["+", "-", "*", "&", "|", "^"];
            G::Op(
                ops[(r() % 6) as usize],
                Box::new(gen(r, d - 1)),
                Box::new(gen(r, d - 1)),
            )
        }
        4 => {
            let ms = [
                "wrapping_add",
                "saturating_sub",
                "saturating_add",
                "min",
                "max",
                "wrapping_mul",
            ];
            G::M(
                ms[(r() % 6) as usize],
                Box::new(gen(r, d - 1)),
                Box::new(gen(r, d - 1)),
            )
        }
        5 => G::Shr(Box::new(gen(r, d - 1)), (r() % 8) as u8),
        _ => {
            let cs = ["<", "<=", "==", "!=", ">"];
            G::If(
                cs[(r() % 5) as usize],
                Box::new(gen(r, d - 1)),
                Box::new(gen(r, d - 1)),
                Box::new(gen(r, d - 1)),
                Box::new(gen(r, d - 1)),
            )
        }
    }
}

fn src(g: &G) -> String {
    match g {
        G::A => "a".into(),
        G::B => "b".into(),
        G::K(k) => format!("{k}u8"),
        G::Op(o, x, y) => format!("({} {o} {})", src(x), src(y)),
        G::M(m, x, y) => format!("({}).{m}({})", src(x), src(y)),
        G::Shr(x, k) => format!("({} >> {k})", src(x)),
        G::If(c, l, r, t, e) => format!(
            "(if {} {c} {} {{ {} }} else {{ {} }})",
            src(l),
            src(r),
            src(t),
            src(e)
        ),
    }
}

/// Native evaluation with Rust debug semantics; None = panic.
fn ev(g: &G, a: u8, b: u8) -> Option<u8> {
    Some(match g {
        G::A => a,
        G::B => b,
        G::K(k) => *k,
        G::Op(o, x, y) => {
            let (x, y) = (ev(x, a, b)?, ev(y, a, b)?);
            match *o {
                "+" => x.checked_add(y)?,
                "-" => x.checked_sub(y)?,
                "*" => x.checked_mul(y)?,
                "&" => x & y,
                "|" => x | y,
                _ => x ^ y,
            }
        }
        G::M(m, x, y) => {
            let (x, y) = (ev(x, a, b)?, ev(y, a, b)?);
            match *m {
                "wrapping_add" => x.wrapping_add(y),
                "saturating_sub" => x.saturating_sub(y),
                "saturating_add" => x.saturating_add(y),
                "min" => x.min(y),
                "max" => x.max(y),
                _ => x.wrapping_mul(y),
            }
        }
        G::Shr(x, k) => ev(x, a, b)? >> k,
        G::If(c, l, r, t, e) => {
            let (l, r) = (ev(l, a, b)?, ev(r, a, b)?);
            let cond = match *c {
                "<" => l < r,
                "<=" => l <= r,
                "==" => l == r,
                "!=" => l != r,
                _ => l > r,
            };
            if cond {
                ev(t, a, b)?
            } else {
                ev(e, a, b)?
            }
        }
    })
}

/// CAP-399: the CDCL SAT solver matches brute force on random CNF, agrees with the older DPLL solver, and refutes pigeonhole instances.
#[test]
fn cap399_cdcl_solver_matches_brute_force() {
    let mut r = xs(399);
    let (mut sat, mut unsat) = (0, 0);
    for _ in 0..600 {
        let n = 3 + (r() % 12) as usize;
        let m = (r() % (5 * n as u64)) as usize + 1;
        let clauses: Vec<Vec<i32>> = (0..m)
            .map(|_| {
                let k = 1 + (r() % 3) as usize;
                (0..k)
                    .map(|_| {
                        let v = 1 + (r() % n as u64) as i32;
                        if r() % 2 == 0 {
                            v
                        } else {
                            -v
                        }
                    })
                    .collect()
            })
            .collect();
        let brute = (0u32..(1 << n)).any(|bits| {
            clauses.iter().all(|c| {
                c.iter()
                    .any(|&l| ((bits >> (l.unsigned_abs() - 1)) & 1 == 1) == (l > 0))
            })
        });
        let ans = solve_cdcl(n, &clauses, 1_000_000).unwrap();
        match &ans {
            SatAnswer::Sat(m) => {
                assert!(brute, "CDCL said SAT on an UNSAT instance");
                assert!(clauses.iter().all(|c| c
                    .iter()
                    .any(|&l| m[l.unsigned_abs() as usize - 1] == (l > 0))));
                sat += 1;
            }
            SatAnswer::Unsat => {
                assert!(!brute, "CDCL said UNSAT on a SAT instance: {clauses:?}");
                unsat += 1;
            }
            SatAnswer::Unknown => panic!("budget exhausted on a tiny instance"),
        }
        let dpll = solve_sat_cnf_checked(n, &clauses).unwrap();
        assert_eq!(dpll.is_some(), brute);
    }
    assert!(
        sat > 100 && unsat > 100,
        "both outcomes exercised: {sat} sat / {unsat} unsat"
    );

    // Pigeonhole PHP(p, p-1): p pigeons, p-1 holes, always unsatisfiable.
    for p in 3..=7usize {
        let h = p - 1;
        let var = |i: usize, j: usize| (i * h + j + 1) as i32;
        let mut cl: Vec<Vec<i32>> = (0..p)
            .map(|i| (0..h).map(|j| var(i, j)).collect())
            .collect();
        for j in 0..h {
            for i in 0..p {
                for k in i + 1..p {
                    cl.push(vec![-var(i, j), -var(k, j)]);
                }
            }
        }
        assert_eq!(
            solve_cdcl(p * h, &cl, 5_000_000).unwrap(),
            SatAnswer::Unsat,
            "PHP({p},{h})"
        );
    }
    // Bad input fails closed.
    assert!(solve_cdcl(2, &[vec![3]], 10).is_err());
    assert!(solve_cdcl(2, &[vec![0]], 10).is_err());
}

/// CAP-399: `{requires} fn {ensures}` proofs on 300 random u8 functions agree with exhaustive native evaluation of all 65,536 inputs, and every counterexample replays.
#[test]
fn cap399_hoare_proofs_match_exhaustive_u8_evaluation() {
    let mut r = xs(0x399);
    let (mut proved, mut violated) = (0, 0);
    for case in 0..300 {
        let g = gen(&mut r, 3);
        let ra = (r() % 256) as u8;
        let rb = (r() % 256) as u8;
        let c = (r() % 256) as u8;
        let (post_src, post): (String, Box<dyn Fn(u8, u8, u8) -> bool>) = match r() % 4 {
            0 => (format!("result <= {c}"), Box::new(move |_, _, x| x <= c)),
            1 => ("result >= a".into(), Box::new(|a, _, x| x >= a)),
            2 => (format!("result != {c}"), Box::new(move |_, _, x| x != c)),
            _ => ("result == result".into(), Box::new(|_, _, _| true)),
        };
        let body = src(&g);
        let program = format!(
            "/// requires: a <= {ra} && b <= {rb}\n/// ensures: {post_src}\nfn f(a: u8, b: u8) -> u8 {{ {body} }}\n"
        );
        let prog = parse_program(&program).unwrap();
        let verdict = verify_fn(&prog, "f", 2_000_000).unwrap();
        // Oracle: exists input in Pre where the native run panics or Post is false.
        let mut witness = None;
        'o: for a in 0..=ra {
            for b in 0..=rb {
                let ok = match ev(&g, a, b) {
                    None => false,
                    Some(x) => post(a, b, x),
                };
                if !ok {
                    witness = Some((a, b));
                    break 'o;
                }
            }
        }
        match (&verdict, witness) {
            (Verdict::Proved, None) => proved += 1,
            (
                Verdict::Violated {
                    inputs, replayed, ..
                },
                Some(_),
            ) => {
                assert!(
                    replayed,
                    "case {case}: counterexample did not replay\n{program}"
                );
                let (a, b) = (inputs["a"] as u8, inputs["b"] as u8);
                assert!(a <= ra && b <= rb, "counterexample outside Pre");
                let native_bad = match ev(&g, a, b) {
                    None => true,
                    Some(x) => !post(a, b, x),
                };
                assert!(
                    native_bad,
                    "case {case}: counterexample {a},{b} is not a real failure\n{program}"
                );
                violated += 1;
            }
            (v, w) => panic!("case {case}: prover {v:?} but exhaustive witness {w:?}\n{program}"),
        }
    }
    assert!(
        proved > 40 && violated > 40,
        "both outcomes exercised: {proved} proved / {violated} violated"
    );
}

/// CAP-399: 32-bit proofs: the overflow-free average is proved within bounds for all 2^64 inputs, the naive `(a + b) >> 1` is caught overflowing, and unsupported syntax is never reported proved.
#[test]
fn cap399_wide_proofs_and_fail_closed() {
    let good = "/// ensures: result <= a.max(b) && result >= a.min(b)\nfn avg(a: u32, b: u32) -> u32 { (a & b) + ((a ^ b) >> 1) }";
    let prog = parse_program(good).unwrap();
    assert_eq!(verify_fn(&prog, "avg", 5_000_000).unwrap(), Verdict::Proved);

    let naive = "/// ensures: result <= a.max(b)\nfn avg(a: u32, b: u32) -> u32 { (a + b) >> 1 }";
    let prog = parse_program(naive).unwrap();
    match verify_fn(&prog, "avg", 5_000_000).unwrap() {
        Verdict::Violated {
            inputs,
            failure,
            replayed,
        } => {
            assert!(replayed);
            assert!(failure.contains("overflow"), "{failure}");
            assert!(inputs["a"] as u64 + inputs["b"] as u64 > u32::MAX as u64);
        }
        v => panic!("{v:?}"),
    }
    // A requires clause that rules the overflow out makes it provable.
    let guarded = "/// requires: a <= 2147483647 && b <= 2147483647\n/// ensures: result <= a.max(b)\nfn avg(a: u32, b: u32) -> u32 { (a + b) >> 1 }";
    assert_eq!(
        verify_fn(&parse_program(guarded).unwrap(), "avg", 5_000_000).unwrap(),
        Verdict::Proved
    );

    // 16-bit multiply: x*x with x <= 255 never overflows u16; x <= 256 does (256*256 = 65536).
    let sq = |lim: u32| format!("/// requires: x <= {lim}\nfn sq(x: u16) -> u16 {{ x * x }}");
    assert_eq!(
        verify_fn(&parse_program(&sq(255)).unwrap(), "sq", 5_000_000).unwrap(),
        Verdict::Proved
    );
    match verify_fn(&parse_program(&sq(256)).unwrap(), "sq", 5_000_000).unwrap() {
        Verdict::Violated {
            inputs, replayed, ..
        } => {
            assert!(replayed);
            assert_eq!(inputs["x"], 256);
        }
        v => panic!("{v:?}"),
    }

    // Fail closed: division, loops, signed types and unknown calls are `unsupported`.
    for (name, s) in [
        ("d", "fn d(a: u8) -> u8 { a / 2 }"),
        ("l", "fn l(a: u8) -> u8 { loop { } }"),
        ("s", "fn s(a: i32) -> i32 { a }"),
        ("u", "fn u(a: u8) -> u8 { missing(a) }"),
        ("v", "fn v(a: u8, k: u8) -> u8 { a << k }"),
    ] {
        let prog = parse_program(s).unwrap();
        let v = verify_fn(&prog, name, 100_000).unwrap();
        assert!(matches!(v, Verdict::Unsupported { .. }), "{name}: {v:?}");
    }
    // Hostile input bounds.
    assert!(parse_program(&"a".repeat(2 << 20)).is_err());
    let deep = format!(
        "fn z(a: u8) -> u8 {{ {}a{} }}",
        "(".repeat(500),
        ")".repeat(500)
    );
    let prog = parse_program(&deep).unwrap();
    assert!(matches!(
        verify_fn(&prog, "z", 1000).unwrap(),
        Verdict::Unsupported { .. }
    ));
}

const OLD: &str = r#"
/// requires: p <= 1000
/// ensures: result <= 100
fn clamp_percent(p: u16) -> u16 { p.min(100) }

/// ensures: result <= 60000
fn scale(p: u16) -> u16 { clamp_percent(p.min(1000)) * 600 }

fn report(p: u16) -> u16 { let s = scale(p); s / 1 }

fn total(a: u16, b: u16) -> u16 { (scale(a) >> 1) + (scale(b) >> 1) }

#[test]
fn clamp_works() {
    assert_eq!(clamp_percent(250), 100);
    assert!(scale(50) == 30000);
}
"#;

/// CAP-399: an edit is re-proved against its new and old contract, every transitive caller in the call graph is re-proved, and unit assertions are re-run; a contract-weakening edit is caught at the caller.
#[test]
fn cap399_edit_check_over_call_graph() {
    // Callers found transitively (report -> scale -> clamp_percent).
    let prog = parse_program(OLD).unwrap();
    let callers = transitive_callers(&prog, "clamp_percent");
    assert!(callers.contains("scale") && callers.contains("total"));
    assert!(prog.tests.len() == 2);

    // Safe edit: same contract, different body (`if` instead of `min`).
    let safe = OLD.replace(
        "fn clamp_percent(p: u16) -> u16 { p.min(100) }",
        "fn clamp_percent(p: u16) -> u16 { if p > 100 { 100 } else { p } }",
    );
    let rep = check_edit(OLD, &safe, "clamp_percent", 2_000_000).unwrap();
    // `report` uses `/`, so it is unsupported: the whole edit is therefore NOT marked safe.
    assert!(!rep.safe);
    let rep_caller = |rep: &EditReport, f: &str| {
        rep.obligations
            .iter()
            .find(|o| o.function == f && o.kind == "caller")
            .unwrap()
            .verdict
            .clone()
    };
    assert!(matches!(
        rep_caller(&rep, "report"),
        Verdict::Unsupported { .. }
    ));
    assert_eq!(rep_caller(&rep, "scale"), Verdict::Proved);
    assert!(rep
        .obligations
        .iter()
        .filter(|o| o.kind == "unit_assert")
        .all(|o| o.verdict.is_proved()));
    let without_report =
        |s: &str| s.replace("fn report(p: u16) -> u16 { let s = scale(p); s / 1 }", "");
    let rep = check_edit(
        &without_report(OLD),
        &without_report(&safe),
        "clamp_percent",
        2_000_000,
    )
    .unwrap();
    assert!(rep.safe, "{:#?}", rep.obligations);

    // Weakening edit: clamp to 110 and change the contract to match. The function itself is
    // fine, but callers relied on <= 100: `scale` (110 * 600 = 66000 overflows u16) fails, and
    // the old-contract check names the broken promise.
    let weak = without_report(OLD)
        .replace("p.min(100)", "p.min(110)")
        .replace("/// ensures: result <= 100", "/// ensures: result <= 110");
    let rep = check_edit(&without_report(OLD), &weak, "clamp_percent", 2_000_000).unwrap();
    assert!(!rep.safe);
    let by = |k: &str, f: &str| {
        rep.obligations
            .iter()
            .find(|o| o.kind == k && o.function == f)
            .unwrap()
            .verdict
            .clone()
    };
    assert_eq!(by("contract", "clamp_percent"), Verdict::Proved);
    match by("old_contract", "clamp_percent") {
        Verdict::Violated {
            inputs,
            failure,
            replayed,
        } => {
            assert!(replayed && failure.contains("ensures"));
            assert!(inputs["p"] > 100 && inputs["p"] <= 1000);
        }
        v => panic!("{v:?}"),
    }
    match by("caller", "scale") {
        Verdict::Violated {
            inputs,
            failure,
            replayed,
        } => {
            assert!(failure.contains("overflow"), "{failure}");
            assert!(
                replayed,
                "the real clamp body returns 110 for p > 110, so the overflow replays"
            );
            assert!(inputs["p"] > 109);
        }
        v => panic!("{v:?}"),
    }
    // The unit assertion clamp_percent(250) == 100 now fails concretely.
    assert!(rep
        .obligations
        .iter()
        .any(|o| o.kind == "unit_assert" && matches!(o.verdict, Verdict::Violated { .. })));

    // A caller that violates the callee's `requires` is caught.
    let bad_call = without_report(OLD).replace("clamp_percent(p.min(1000))", "clamp_percent(p)");
    let rep = check_edit(&without_report(OLD), &bad_call, "scale", 2_000_000).unwrap();
    match &rep.obligations[0].verdict {
        Verdict::Violated {
            failure, inputs, ..
        } => {
            assert!(failure.contains("requires"), "{failure}");
            assert!(inputs["p"] > 1000);
        }
        v => panic!("{v:?}"),
    }
}
