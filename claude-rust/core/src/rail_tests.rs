//! File: claude-rust/core/src/rail_tests.rs
//!
//! Purpose: unit tests of crate::rail (SHP-8): one per output format, with lines as the real runners print them (go
//! 1.2x, pytest 9, Node 22, vitest 5, jest 30, cargo), plus hostile output (CWE-150, CWE-400, CWE-1333), the state
//! file's caps and redaction (CWE-532), run ids (CWE-22) and the refusal of agents (NIST AC-6).
//! Trust boundary: all input is fixed text in this file; files go to a private temp folder.

use super::*;

fn read(format: Option<Format>, text: &str) -> Rail {
    let mut r = Rail::new(format);
    let mut l = Lines::default();
    l.push(text.as_bytes(), &mut |s| r.line(s));
    l.flush(&mut |s| r.line(s));
    r.finish();
    r
}

/// "suite|name|state|count" of every kept line.
fn rows(r: &Rail) -> Vec<String> {
    r.tests
        .iter()
        .filter(|t| t.count > 0)
        .map(|t| format!("{}|{}|{}|{}", t.suite, t.name, t.state.name(), t.count))
        .collect()
}

const CARGO: &str = "\u{1b}[1m\u{1b}[32m     Running\u{1b}[0m unittests src/lib.rs (target/debug/deps/demo-0123456789abcdef)\n
running 4 tests
test a::ok ... ok
test a::slow has been running for over 60 seconds
test a::later ... ignored, needs a server
test a::bad ... FAILED
test a::boom - should panic ... ok

failures:

---- a::bad stdout ----
thread 'a::bad' panicked at src/lib.rs:3:5:
assertion failed: 1 == 2

failures:
    a::bad

test result: FAILED. 2 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s
     Running tests/two.rs (target/debug/deps/two-0123456789abcdef.exe)
test noisy ... hello from the test
ok
   Doc-tests demo
test src/lib.rs - f (line 3) ... ok
";

#[test]
fn cargo_output() {
    for f in [None, Some(Format::Cargo)] {
        let r = read(f, CARGO);
        assert_eq!(
            rows(&r),
            [
                "demo src/lib.rs|a::ok|passed|1",
                "demo src/lib.rs|a::later|skipped|1",
                "demo src/lib.rs|a::bad|failed|1",
                "demo src/lib.rs|a::boom|passed|1",
                "tests/two.rs|noisy|passed|1",
                "doc-tests demo|src/lib.rs - f (line 3)|passed|1",
            ]
        );
        assert_eq!(r.counts, [4, 1, 1, 0]);
        assert!(
            r.tests[2].detail.contains("assertion failed: 1 == 2"),
            "{}",
            r.tests[2].detail
        );
        assert_eq!(r.format(), Some(Format::Cargo));
    }
}

#[test]
fn go_text_output() {
    let v = "=== RUN   TestOk\n--- PASS: TestOk (0.00s)\n=== RUN   TestBad\n    a_test.go:4: boom\n--- FAIL: TestBad (0.25s)\n\
             === RUN   TestSkip\n    a_test.go:5: later\n--- SKIP: TestSkip (0.00s)\n=== RUN   TestSub\n=== RUN   TestSub/one\n\
             --- PASS: TestSub (0.00s)\n    --- PASS: TestSub/one (0.00s)\nFAIL\nexit status 1\nFAIL\tex.org/g\t0.003s\n\
             === RUN   TestOk\n--- PASS: TestOk (0.00s)\nPASS\nok  \tex.org/h\t0.001s\n\
             FAIL\tex.org/i [build failed]\n?   \tex.org/j\t[no test files]\n";
    let r = read(None, v);
    assert_eq!(
        rows(&r),
        [
            "ex.org/g|TestOk|passed|1",
            "ex.org/g|TestBad|failed|1",
            "ex.org/g|TestSkip|skipped|1",
            "ex.org/g|TestSub|passed|1",
            "ex.org/g|TestSub/one|passed|1",
            "ex.org/h|TestOk|passed|1",
            "ex.org/i|(build failed)|failed|1",
        ]
    );
    assert_eq!(r.tests[1].ms, Some(250.0));
    assert!(r.tests[1].detail.contains("a_test.go:4: boom"));
    // Without -v only failures have names; a package that passed counts as one line.
    let r = read(None, "--- FAIL: TestBad (0.00s)\n    a_test.go:4: boom\nFAIL\nFAIL\tex.org/g\t0.003s\nok  \tex.org/h\t(cached)\nFAIL\n");
    assert_eq!(
        rows(&r),
        ["ex.org/g|TestBad|failed|1", "ex.org/h|(package)|passed|1"]
    );
    assert!(r.tests[0].detail.contains("boom"));
}

#[test]
fn go_json_output() {
    let e = |a: &str, t: &str, more: &str| {
        format!("{{\"Action\":\"{a}\",\"Package\":\"p\",\"Test\":\"{t}\"{more}}}\n")
    };
    let text = [
        "{\"Action\":\"start\",\"Package\":\"p\"}\n".to_string(),
        e("run", "A", ""),
        e("pass", "A", ",\"Elapsed\":0.5"),
        e("run", "B", ""),
        e("output", "B", ",\"Output\":\"=== RUN   B\\n\""),
        e("output", "B", ",\"Output\":\"    b.go:1: \\u001b[31mboom\\u001b[0m\\n\""),
        e("fail", "B", ""),
        e("run", "C", ""),
        "{\"Action\":\"fail\",\"Package\":\"p\"}\n{\"Action\":\"fail\",\"Package\":\"q\"}\n{\"not\":\"go\"}\n{broken\n".into(),
    ]
    .concat();
    let r = read(None, &text);
    assert_eq!(
        rows(&r),
        [
            "p|A|passed|1",
            "p|B|failed|1",
            "p|C|unfinished|1",
            "q|(package)|failed|1"
        ]
    );
    assert_eq!(r.tests[0].ms, Some(500.0));
    assert_eq!(r.tests[1].detail, "    b.go:1: boom");
    assert_eq!(r.counts, [1, 2, 0, 0]);
}

#[test]
fn pytest_output() {
    let v = "collected 5 items\n\ntest_a.py::test_ok PASSED                       [ 20%]\n\
             test_a.py::test_bad FAILED                      [ 40%]\n\
             test_a.py::test_skip SKIPPED (unconditional skip)  [ 60%]\n\
             test_a.py::test_p[a b] PASSED                   [ 80%]\n[gw1] [100%] PASSED t/test_b.py::TestX::test_x \n\
             FAILED test_a.py::test_bad - assert 1 == 2\n===== 1 failed, 3 passed, 1 skipped in 0.05s =====\n";
    let r = read(None, v);
    assert_eq!(
        rows(&r),
        [
            "test_a.py|test_ok|passed|1",
            "test_a.py|test_bad|failed|1",
            "test_a.py|test_skip|skipped|1",
            "test_a.py|test_p[a b]|passed|1",
            "t/test_b.py|TestX::test_x|passed|1",
        ]
    );
    assert_eq!(r.tests[1].detail, "assert 1 == 2");
    // Quiet output has only letters; the summary gives the failures their names.
    let r = read(None, "test_a.py .Fs..      [ 50%]\n....F                [100%]\nFAILED test_a.py::test_bad - assert 1 == 2\nERROR test_c.py - ImportError: x\n");
    assert_eq!(
        rows(&r),
        [
            "test_a.py|(passed)|passed|7",
            "test_a.py|(failed)|failed|1",
            "test_a.py|(skipped)|skipped|1",
            "test_a.py|test_bad|failed|1",
            "test_c.py|(file)|failed|1",
        ]
    );
    assert_eq!(r.counts, [7, 3, 1, 0]);
}

#[test]
fn node_tap_output() {
    let t = "TAP version 13\n# Subtest: ok one\nok 1 - ok one\n  ---\n  duration_ms: 0.877909\n  type: 'test'\n  ...\n\
        # Subtest: bad one\nnot ok 2 - bad one\n  ---\n  duration_ms: 1\n  type: 'test'\n  error: '1 == 2'\n  ...\n\
        # Subtest: skipped\nok 3 - skipped # SKIP\n  ---\n  type: 'test'\n  ...\n# Subtest: suite a\n    # Subtest: in a\n\
        \x20   ok 1 - in a\n      ---\n      type: 'test'\n      ...\n    # Subtest: deep\n        # Subtest: in deep\n\
        \x20       not ok 1 - in deep\n          ---\n          type: 'test'\n          error: 'boom'\n          ...\n        1..1\n\
        \x20   not ok 2 - deep\n      ---\n      type: 'suite'\n      ...\n    1..2\nnot ok 4 - suite a\n  ---\n  type: 'suite'\n  ...\n1..4\n# pass 2\n";
    let r = read(None, t);
    assert_eq!(
        rows(&r),
        [
            "|ok one|passed|1",
            "|bad one|failed|1",
            "|skipped|skipped|1",
            "suite a|in a|passed|1",
            "suite a › deep|in deep|failed|1",
        ]
    );
    assert_eq!(r.counts, [2, 2, 1, 0]);
    assert_eq!(r.tests[1].detail, "1 == 2");
    assert_eq!(r.tests[0].ms, Some(0.877909));
}

#[test]
fn node_spec_output() {
    let t = "✔ ok one (0.908969ms)\n✖ bad one (0.759169ms)\n﹣ skipped (0.176599ms) # SKIP\n▶ suite a\n  ✔ in a (1.5ms)\n  ▶ deep\n\
             \x20   ✖ in deep (0.18ms)\n  ✖ deep (0.37ms)\n✖ suite a (2.27ms)\nℹ tests 5\nℹ pass 2\n\n✖ failing tests:\n\n\
             test at a.test.mjs:2:24\n✖ bad one (0.759169ms)\n  AssertionError: 1 == 2\n";
    let r = read(None, t);
    assert_eq!(
        rows(&r),
        [
            "|ok one|passed|1",
            "|bad one|failed|1",
            "|skipped|skipped|1",
            "suite a|in a|passed|1",
            "suite a › deep|in deep|failed|1",
        ]
    );
}

#[test]
fn vitest_output() {
    let plain = " RUN  v5.1.2 /x\n\n ❯ v/a.test.mjs (3 tests | 1 failed | 1 skipped) 14ms\n   ❯ suite a (2)\n     × bad 10ms\n\n\
        ⎯⎯⎯ Failed Tests 1 ⎯⎯⎯\n\n FAIL  v/a.test.mjs > suite a > bad\nAssertionError: expected 1 to be 2\n\n Test Files  1 failed | 1 passed (2)\n\
        \x20     Tests  1 failed | 3 passed | 1 skipped (5)\n   Start at  13:59:37\n";
    let r = read(None, plain);
    assert_eq!(
        rows(&r),
        [
            "v/a.test.mjs|(passed)|passed|1",
            "v/a.test.mjs|(skipped)|skipped|1",
            "v/a.test.mjs|bad|failed|1",
            "|(passed, not listed)|passed|2",
        ]
    );
    assert_eq!(r.counts, [3, 1, 1, 0]);
    assert!(r.tests[2].detail.contains("expected 1 to be 2"));
    let verbose = " ✓ v/b.test.mjs > x 2ms\n × v/a.test.mjs > suite a > bad 11ms\n   → expected 1 to be 2\n ↓ v/a.test.mjs > suite a > later\n\
        \n      Tests  1 failed | 1 passed | 1 skipped (3)\n";
    let r = read(None, verbose);
    assert_eq!(
        rows(&r),
        [
            "v/b.test.mjs|x|passed|1",
            "v/a.test.mjs|suite a > bad|failed|1",
            "v/a.test.mjs|suite a > later|skipped|1"
        ]
    );
    assert_eq!(r.tests[1].detail, "expected 1 to be 2");
}

#[test]
fn jest_output() {
    let t = "FAIL t/c.test.js\n  ● suite a › bad\n\n    expect(received).toBe(expected)\n\nPASS t/d.test.js\n\n\
        Test Suites: 1 failed, 1 passed, 2 total\nTests:       1 failed, 1 skipped, 2 passed, 4 total\nTime:        0.6 s\n";
    let r = read(None, t);
    assert_eq!(
        rows(&r),
        [
            "t/c.test.js|suite a › bad|failed|1",
            "t/d.test.js|(file)|passed|1",
            "|(skipped, not listed)|skipped|1",
            "|(passed, not listed)|passed|1",
        ]
    );
    assert!(r.tests[0].detail.contains("expect(received)"));
    let t = "PASS t/d.test.js\n  ✓ x (2 ms)\nFAIL t/c.test.js\n  suite a\n    ✕ bad (3 ms)\n    ○ skipped later\n\n  ● suite a › bad\n\n    why\n\n\
        Tests:       1 failed, 1 skipped, 1 passed, 3 total\n";
    let r = read(None, t);
    assert_eq!(
        rows(&r),
        [
            "t/d.test.js|x|passed|1",
            "t/c.test.js|bad|failed|1",
            "t/c.test.js|later|skipped|1"
        ]
    );
    assert!(r.tests[1].detail.contains("why"));
}

#[test]
fn format_from_the_command() {
    let f = |s: &str| Format::from_argv(&s.split(' ').map(String::from).collect::<Vec<_>>());
    assert_eq!(f("cargo +nightly test -p x"), Some(Format::Cargo));
    assert_eq!(f("cargo build"), None);
    assert_eq!(f("go test -json ./..."), Some(Format::GoJson));
    assert_eq!(f("/usr/local/go/bin/go test ./..."), Some(Format::Go));
    assert_eq!(f("python3 -m pytest -q"), Some(Format::Pytest));
    assert_eq!(f("npx vitest run"), Some(Format::Js));
    assert_eq!(f(r"C:\n\node.exe --test"), Some(Format::Node));
    assert_eq!(f("npm test"), None);
    assert!(Format::parse("exec").is_err());
}

#[test]
fn hostile_output_is_cleaned_and_bounded() {
    assert_eq!(
        clean(
            "a\u{1b}]0;title\u{7}b\u{1b}[2Jc\u{202e}d\r\0e\u{1b}Pq\u{1b}\\f",
            100
        ),
        "abcdef"
    );
    assert_eq!(clean("abcdef", 3), "abc…");
    // Unended escapes swallow the rest and do not hang.
    assert_eq!(clean("x\u{1b}[", 9), "x");
    assert_eq!(clean("x\u{1b}]never ends", 9), "x");
    let r = read(
        None,
        "test \u{1b}[2J\u{1b}]8;;http://x\u{7}evil\u{202e} ... FAILED\n",
    );
    assert_eq!(r.tests[0].name, "evil");

    // More tests than the cap: counted, not kept. One endless line: cut. Invalid UTF-8: read anyway.
    let many: String = (0..MAX_TESTS + 50)
        .map(|i| format!("test t{i} ... ok\n"))
        .collect();
    let r = read(None, &many);
    assert_eq!(
        (r.tests.len(), r.counts[0], r.cut),
        (MAX_TESTS, MAX_TESTS as u64 + 50, 50)
    );
    let mut l = Lines::default();
    let mut seen = Vec::new();
    for _ in 0..100 {
        l.push(&[b'x'; 64 * 1024], &mut |s| seen.push(s.len()));
    }
    assert!(l.buf.len() <= MAX_LINE);
    l.push(b"\xff\nnext\n", &mut |s| seen.push(s.len()));
    assert_eq!(seen, [MAX_LINE, 4]);
    // The same name again and again must not make the search for a free name slow.
    let r = read(None, &"test same ... ok\n".repeat(20_000));
    assert!(r.tests.len() <= 60);
    // Lines made to backtrack.
    let t = Instant::now();
    read(
        None,
        &format!("test_a.py::{}\n", "a ".repeat(30_000)).repeat(5),
    );
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    // Results that contradict each other keep the counters in order.
    for f in [
        Format::Node,
        Format::Pytest,
        Format::Js,
        Format::Go,
        Format::Cargo,
        Format::GoJson,
    ] {
        let r = read(Some(f), "  type: 'suite'\nok 1 - a\n  type: 'suite'\n  type: 'suite'\nFAILED a.py::b\nFAILED a.py::b\n--- PASS: X (9e999s)\nok\n ✓ a.test.js (0 tests | 9 failed)\n ✓ b\nTests: 99999999999999999999 failed, 1 total\n");
        assert!(r.counts.iter().all(|c| *c < 2_000_000));
    }
}

#[test]
fn state_file_is_capped_redacted_and_private() {
    let dir = crate::fsutil::test_dir("rail-state");
    let st = RailStore::new(&dir);
    let mut r = Rail::new(None);
    let long = "n".repeat(290);
    for i in 0..MAX_TESTS {
        r.line(&format!("test {long}{i} ... ok"));
    }
    r.line("test needs_key ... FAILED");
    r.line("---- needs_key stdout ----");
    let key = format!("sk-ant-api03-{}", "Ab1".repeat(20));
    r.line(&format!("key was {key}"));
    r.finish();
    let id = "r_0123456789ab01234567";
    let s = Status {
        state: "failed",
        exit: Some(101),
        ended: Some(1),
    };
    let v = state_json(
        id,
        &format!("tool --key {key}"),
        1,
        &r,
        &format!("x {key}\n"),
        &s,
    );
    let text = v.to_string();
    assert!(text.len() <= MAX_STATE_BYTES, "{}", text.len());
    assert!(!text.contains(&key));
    // The failure is past the cap on kept tests here, so only the count tells; every left-out test is counted.
    let kept = v["tests"].as_array().unwrap().len() as u64;
    assert_eq!(
        kept + v["testsLeftOut"].as_u64().unwrap(),
        MAX_TESTS as u64 + 1
    );
    st.save(id, &v).unwrap();
    assert_eq!(st.load(id).unwrap()["exitCode"], 101);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(dir.join("rail").join(format!("{id}.json"))).unwrap();
        assert_eq!(m.permissions().mode() & 0o077, 0);
    }
    for bad in [
        "",
        "../x",
        "r_0123456789AB01234567",
        "r_0123456789ab0123456",
        "r_0123456789ab0123456/",
    ] {
        assert!(st.load(bad).is_err(), "{bad}");
    }
    // Damaged or foreign files are left out, and an old "running" one is not running any more.
    let put =
        |id: &str, t: &str| std::fs::write(dir.join("rail").join(format!("{id}.json")), t).unwrap();
    put("r_1123456789ab01234567", "{");
    put(
        "r_2123456789ab01234567",
        "{\"id\":\"r_0123456789ab01234567\",\"tests\":[]}",
    );
    put(
        "r_3123456789ab01234567",
        "{\"id\":\"r_3123456789ab01234567\",\"tests\":[],\"state\":\"running\",\"updatedAt\":5}",
    );
    let l = st.list();
    assert_eq!(l.len(), 2);
    assert_eq!(l[0]["state"], "lost");
    assert!(l[1].get("tests").is_none());
    // Only the newest stay.
    for i in 0..30 {
        put(&format!("r_4123456789ab012345{i:02}"), "{}");
    }
    st.prune();
    assert_eq!(st.ids().len(), MAX_RUNS - 1);
    assert_eq!(st.ids()[0], "r_4123456789ab01234529");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn tail_starts_at_a_whole_line() {
    let raw: VecDeque<u8> = b"half of a secret\nnext\rlast version\nend"
        .iter()
        .copied()
        .collect();
    assert_eq!(tail_lines(&raw, true), "last version\nend\n");
    assert_eq!(
        tail_lines(&raw, false),
        "half of a secret\nlast version\nend\n"
    );
}

#[test]
fn agents_may_not_start_a_rail() {
    let v = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
    for bad in [
        "nexus rail run -- sh -c x",
        "/opt/nexus/nexus rail run -- rm -rf x",
        r"C:\n\NEXUS.EXE rail list",
    ] {
        assert!(agent_refusal(&v(bad)).is_some(), "{bad}");
        assert!(crate::develop::program_refusal(&v(bad)).is_some(), "{bad}");
    }
    assert!(agent_refusal(&v("cargo test rail")).is_none());
}
