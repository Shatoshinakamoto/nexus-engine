// =============================================================================
// File: crates/nexus-sheet/tests/reports.rs
// Purpose: tests of Markdown reports and of the JSON view (rows OMS-E3 and OMS-E8 of
//          docs/roadmap/OMASHEET-CONCEPTS-PLAN.md), and the check that every committed report under docs/sheets/ still
//          matches its template, so a stale number in a page fails `cargo test`.
// Security: covers the CWE-22, CWE-79, CWE-94 and CWE-400 controls of src/render.rs.
// Inputs: templates in this file and docs/sheets/*.md.in. Outputs: test results only.
// =============================================================================

use nexus_sheet::{inspect, render};
use std::path::Path;

fn page(template: &str, now: Option<&str>) -> Result<String, Vec<String>> {
    let mut load = |f: &str| {
        match f {
        "runs.nxs" => Ok("const Limit = 20tok/s\nsheet Runs\n\nRate : Number tok/s\n\n| Who | Rate |\n| --- | ---- |\n| <b>a | 21 |\n| b | 23 |\n".to_string()),
        "bad.nxs" => Ok("sheet Bad\n\n| A | B |\n| - | - |\n| 1ms | * |\n\nB := A + 1GB\n".to_string()),
        _ => Err("not found".to_string()),
    }
    };
    render::render("t.md.in", template, now, &mut load)
        .map_err(|v| v.iter().map(|(f, d)| d.render(f)).collect())
}

#[test]
fn places_are_filled_and_code_is_left_alone() {
    let out = page("<!-- nxs: runs.nxs -->\nMean {{ Runs.Rate.estimate() }}, short {{ Runs.Rate.estimate() as concise }}, \\{{ plain }}.\n\n{{ table Runs }}\n\n```sh\necho {{ x }}\n```\n", None).unwrap();
    assert_eq!(out, "Mean 22 ± 1 tok/s, short 22.0(10) tok/s, {{ plain }}.\n\n| Who  | Rate     |\n| ---- | -------- |\n| &lt;b>a | 21 tok/s |\n| b    | 23 tok/s |\n\n```sh\necho {{ x }}\n```\n");
}

#[test]
fn every_mistake_is_reported_with_its_own_file_and_line() {
    let e = page("<!-- nxs: runs.nxs -->\n<!-- nxs: bad.nxs -->\n{{ Runs.Nope.sum() }} {{ 1 + }}\n{{ open\n{{ table No }}\n", None).unwrap_err();
    assert_eq!(e.len(), 5, "{e:#?}");
    assert!(
        e[0].starts_with("bad.nxs:7:8: error: Bad.B row 1: cannot add ms and GB"),
        "{}",
        e[0]
    );
    assert!(
        e.iter()
            .any(|m| m.starts_with("t.md.in:3:14: error: ") && m.contains("no column `Nope`")),
        "{e:#?}"
    );
    assert!(e.iter().any(|m| m.contains("without `}}`")));
}

#[test]
fn only_plain_files_beside_the_template() {
    for bad in [
        "../x.nxs",
        "/etc/passwd",
        "C:\\x.nxs",
        ".hidden",
        "a//b",
        "a/../b",
    ] {
        let e = page(&format!("<!-- nxs: {bad} -->\n"), None).unwrap_err();
        assert!(
            e[0].contains("not a plain relative file name"),
            "{bad}: {e:?}"
        );
    }
}

#[test]
fn the_date_comes_from_the_caller_only() {
    let e = page("{{ Now }}\n", None).unwrap_err();
    assert!(e[0].contains("--now"), "{e:?}");
    assert_eq!(
        page("{{ Now }}\n", Some("2026-12-26")).unwrap(),
        "2026-12-26\n"
    );
    assert!(page("x\n", Some("2026-12-26'\nsheet X")).is_err());
}

#[test]
fn json_view_names_inputs_formulas_and_precedents() {
    let v = inspect::book_json(include_str!("../examples/bench.nxs"));
    assert_eq!(v["format"], inspect::FORMAT);
    assert_eq!(v["diagnostics"].as_array().unwrap().len(), 0);
    let runs = &v["sheets"][0];
    let col = |n: &str| {
        runs["columns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == n)
            .unwrap()
            .clone()
    };
    assert_eq!(col("Beats")["formula"], "Rate >= Target");
    assert_eq!(
        col("Beats")["reads"],
        serde_json::json!(["Runs.Rate", "Target"])
    );
    assert_eq!(col("Seconds")["unit"], "s");
    assert_eq!(runs["rows"][0]["cells"][3]["text"], "13.9");
    assert_eq!(runs["rows"][0]["cells"][3]["kind"], "input");
    assert_eq!(runs["rows"][0]["cells"][4]["kind"], "calc");
    assert_eq!(
        v["sheets"][1]["rows"][0]["cells"][1]["reads"],
        serde_json::json!(["Runs.Rate"])
    );
    assert_eq!(v["consts"][0]["formula"], "20tok/s");
}

/// OMS-E3: each `docs/sheets/X.md.in` names the page it makes in its first line (`<!-- page: ../features/x.md -->`).
#[test]
fn committed_reports_match_their_templates() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/sheets");
    let mut seen = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_str().unwrap().to_string();
        if !name.ends_with(".md.in") {
            continue;
        }
        let text = std::fs::read_to_string(&p).unwrap().replace("\r\n", "\n");
        let first = text.lines().next().unwrap_or("");
        let target = first
            .strip_prefix("<!-- page: ")
            .and_then(|r| r.strip_suffix(" -->"))
            .unwrap_or_else(|| panic!("{name}: the first line must be `<!-- page: ... -->`"));
        let mut load = |f: &str| std::fs::read_to_string(dir.join(f)).map_err(|e| e.to_string());
        let out = render::render(&name, &text, None, &mut load).unwrap_or_else(|v| {
            panic!(
                "{:#?}",
                v.iter().map(|(f, d)| d.render(f)).collect::<Vec<_>>()
            )
        });
        let have = std::fs::read_to_string(dir.join(target))
            .unwrap()
            .replace("\r\n", "\n");
        assert!(
            have == out,
            "{target} is stale: run `nexus-sheet render docs/sheets/{name} --out <page>`"
        );
        seen += 1;
    }
    assert!(seen > 0, "no report templates in docs/sheets");
}
