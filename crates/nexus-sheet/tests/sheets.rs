// =============================================================================
// File: crates/nexus-sheet/tests/sheets.rs
// Purpose: behaviour tests for `.nxs` sheets (row OMS-E1): golden output of the example, dimension errors,
//          cycles with their path, running totals through prev(), every error reported at once, hostile input
//          (huge numbers, deep nesting, table-forging text) refused or escaped.
// Security: covers CWE-20, CWE-400, CWE-674 and CWE-116 controls in src/.
// =============================================================================

use nexus_sheet::{print, Book, Style};

fn run(src: &str) -> (String, Vec<String>) {
    let mut b = Book::parse(src);
    let diags = b.calculate();
    (
        print(&mut b, Style::Plain),
        diags.iter().map(|d| d.render("t.nxs")).collect(),
    )
}

#[test]
fn golden_example() {
    let src = include_str!("../examples/bench.nxs");
    let want = include_str!("../examples/bench.expected");
    let (out, diags) = run(src);
    assert!(diags.is_empty(), "{diags:?}");
    assert_eq!(
        out, want,
        "regenerate with: nexus-sheet print examples/bench.nxs > examples/bench.expected"
    );
}

#[test]
fn unit_mismatch_names_both_dimensions() {
    let (_, diags) = run("sheet S\n\nA : Number ms\nB : Number GB\n\n| A | B | C |\n| - | - | - |\n| 5 | 1 | * |\n\nC := A + B\n");
    assert_eq!(diags.len(), 1);
    assert!(
        diags[0].starts_with(
            "t.nxs:10:8: error: S.C row 1: cannot add ms and GB: they measure Time and Data"
        ),
        "{}",
        diags[0]
    );
}

#[test]
fn cycle_reports_path_and_prev_is_allowed() {
    let (_, diags) = run("sheet S\n\n| A | B | R |\n| - | - | - |\n| * | * | * |\n| * | * | * |\n\nA := B + 1\nB := A + 1\nR := prev(R, 0) + 1\n");
    assert!(
        diags
            .iter()
            .any(|d| d.contains("circular reference: S.A -> S.B -> S.A")),
        "{diags:?}"
    );
    assert!(!diags.iter().any(|d| d.contains("S.R")), "{diags:?}");
    let (out, _) = run("sheet S\n\n| R |\n| - |\n| * |\n| * |\n| * |\n\nR := prev(R, 0) + 1\n");
    assert!(out.contains("| 3   |"), "{out}");
}

#[test]
fn all_errors_at_once_with_help() {
    let src =
        "sheet S\n\nX : Numbr\n\n| A | B |\n| - | - |\n| 1 | 2 |\n| 3 |\n\nC := A\nB := A = 1\n";
    let (_, diags) = run(src);
    assert_eq!(diags.len(), 4, "{diags:?}");
    assert!(diags
        .iter()
        .any(|d| d.contains("unknown type `Numbr`") && d.contains("help:")));
    assert!(diags.iter().any(|d| d.contains("row has 1 cells")));
    assert!(diags.iter().any(|d| d.contains("formula for `C`")));
    assert!(diags
        .iter()
        .any(|d| d.contains("t.nxs:11:8") && d.contains("`==`")));
}

#[test]
fn exact_arithmetic_and_money_like_sums() {
    let mut b = Book::parse("const A = 0.1\nconst B = 0.2\n");
    b.calculate();
    let x = nexus_sheet::expr::parse("A + B == 0.3").unwrap();
    assert_eq!(
        b.eval(&x, None).unwrap(),
        nexus_sheet::value::Value::Bool(true)
    );
}

#[test]
fn hostile_input_is_bounded_or_escaped() {
    // Big numbers stop at the cap instead of growing.
    let (_, diags) = run("const A = 10^16\nconst B = A^16\nconst C = B^16\n");
    assert!(
        diags
            .iter()
            .any(|d| d.contains("too large") || d.contains("exponents")),
        "{diags:?}"
    );
    // Deep nesting refused.
    let deep = format!("const A = {}1{}\n", "(".repeat(200), ")".repeat(200));
    assert!(run(&deep).1.iter().any(|d| d.contains("nested")));
    // A text cell cannot forge extra columns in the printed table.
    let (out, _) = run("sheet S\n\n| T |\n| - |\n| a \\| b |\n");
    assert!(out.contains("a \\| b"), "{out}");
    // A long chain of constants stops at the chain cap, not the stack.
    let mut chain = String::from("const C0 = 1\n");
    for i in 1..400 {
        chain.push_str(&format!("const C{i} = C{} + 1\n", i - 1));
    }
    // Evaluated last-first, so nothing is cached yet and the whole chain is walked.
    let mut b = Book::parse(&chain);
    let x = nexus_sheet::expr::parse("C399").unwrap();
    let e = b.eval(&x, None).unwrap_err();
    assert!(e.contains("nested deeper"), "{e}");
}
