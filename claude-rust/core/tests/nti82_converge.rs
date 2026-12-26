//! NTI-82 gate: the Develop board's "Converge" against a fixture project with planted unbuilt items.
//!
//! Purpose: converge compares a project's plan, todo, goal and roadmap items (their acceptance lines) with the code in
//! the attached folder and adds what is left as new triage items. The plan's gate: on a fixture project with three
//! planted unbuilt items, converge adds all three and nothing that is built. These tests copy the fixture shop
//! (tests/fixtures/nti82-shop: Rust, Python and TypeScript files, a config file, a usage guide) to a scratch folder,
//! put 7 built items, 3 planted unbuilt items, 2 items without acceptance lines, 1 cancelled item and 1 item of
//! another project on a fresh board, and check the report and the board after each run. They also check that a second
//! run adds nothing, a dry run writes nothing, a finished item turns "built", the failing-test option, that a
//! symbolic link out of the folder is not followed, and the `nexus-develop converge` command.
//!
//! Inputs: the fixture folder (test data only, never compiled or run) and a scratch data folder per test.
//! Security checks covered: no command runs (a `check:` line counts only the board's person-approved run, CWE-78);
//! links are not followed (CWE-59); paths with `..` are not acceptance lines (CWE-22); converge never changes or
//! closes an existing item (NIST AC-3).
//! Dependencies: claude-rust-core and serde_json only.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use claude_rust_core::develop::{self, Actor, CheckRun, DevelopStore};
use claude_rust_core::develop_converge::{converge, Options};
use serde_json::{json, Value};

static SEQ: AtomicUsize = AtomicUsize::new(0);

/// A fresh scratch folder (removed first if a previous run left it), in the canonical form that both callers of
/// `converge` hand over: the file checks compare with it, and Windows writes a canonical path in another way.
fn scratch(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!("nti82-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p.canonicalize().unwrap()
}

/// Copies a folder of plain files (the fixture has no links).
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let t = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_tree(&e.path(), &t);
        } else {
            std::fs::copy(e.path(), &t).unwrap();
        }
    }
}

/// The fixture project on a fresh board.
struct Shop {
    base: PathBuf,
    folder: PathBuf,
    store: DevelopStore,
    project: String,
    /// title -> item id
    ids: Vec<(String, String)>,
}

impl Shop {
    fn id(&self, title: &str) -> &str {
        &self
            .ids
            .iter()
            .find(|(t, _)| t == title)
            .unwrap_or_else(|| panic!("no item {title}"))
            .1
    }

    /// Adds an item as the person, then moves it to `state` directly on the board (the queue's own move rules are
    /// not what this test is about).
    fn item(&mut self, project: &str, kind: &str, title: &str, detail: &str, checklist: &[&str], state: &str) {
        let (v, _) = self
            .store
            .act(
                Actor::Person,
                "itemAdd",
                &json!({ "projectId": project, "kind": kind, "title": title, "detail": detail, "checklist": checklist }),
            )
            .unwrap();
        let id = v["id"].as_str().unwrap().to_string();
        let want = state.to_string();
        let set = id.clone();
        self.store
            .update(move |b, _| {
                b.items.iter_mut().find(|x| x.id == set).unwrap().state = want;
                Ok(())
            })
            .unwrap();
        self.ids.push((title.to_string(), id));
    }

    fn run(&self, opt: Options) -> (Value, u64) {
        converge(&self.store, Actor::Person, &self.project, &self.folder, opt).unwrap()
    }

    fn rev(&self) -> u64 {
        self.store.load().unwrap().rev
    }
}

impl Drop for Shop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

/// Builds the fixture board: 7 built, 3 planted unbuilt, 2 without lines, 1 cancelled, 1 in another project.
fn shop(tag: &str) -> Shop {
    let base = scratch(tag);
    let folder = base.join("shop");
    copy_tree(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nti82-shop"),
        &folder,
    );
    let store = DevelopStore::new(base.join("data/develop"));
    let (p, _) = store
        .act(Actor::Person, "projectCreate", &json!({ "name": "Fixture shop" }))
        .unwrap();
    let project = p["id"].as_str().unwrap().to_string();
    let (q, _) = store
        .act(Actor::Person, "projectCreate", &json!({ "name": "Other project" }))
        .unwrap();
    let other = q["id"].as_str().unwrap().to_string();

    // The CI check: approved by the person and last passed with that exact command (as the bridge records it).
    let argv = vec!["cargo".to_string(), "test".to_string()];
    let (c, _) = store
        .act(
            Actor::Person,
            "checkAdd",
            &json!({ "projectId": project, "name": "unit tests", "argv": argv }),
        )
        .unwrap();
    let cid = c["id"].as_str().unwrap().to_string();
    store
        .update(move |b, now| {
            let ck = b.checks.iter_mut().find(|x| x.id == cid).unwrap();
            let d = develop::check_digest(&ck.argv, &ck.workdir);
            ck.approved_digest = Some(d.clone());
            ck.last_run = Some(CheckRun {
                at: now,
                exit_code: Some(0),
                passed: true,
                timed_out: false,
                duration_ms: 1200,
                digest: d,
                output_tail: "test result: ok".into(),
            });
            Ok(())
        })
        .unwrap();

    let mut s = Shop {
        base,
        folder,
        store,
        project: project.clone(),
        ids: Vec::new(),
    };
    // Built: every acceptance line holds in the fixture.
    s.item(
        &project,
        "plan",
        "Cart",
        "The cart type.\nfile: src/cart.rs\nsymbol: Cart",
        &[],
        "done",
    );
    s.item(
        &project,
        "todo",
        "Add items",
        "",
        &["symbol: add_item", "- [x] test: adds_one_item"],
        "done",
    );
    s.item(
        &project,
        "plan",
        "Discounts",
        "symbol: apply_discount\nfile: src/pricing.py",
        &[],
        "review",
    );
    s.item(
        &project,
        "goal",
        "Checkout",
        "symbol: checkoutTotal\ntest: \"sums the cart\"",
        &[],
        "now",
    );
    s.item(
        &project,
        "todo",
        "Retries",
        "text: \"retries = 3\" in config/app.toml",
        &[],
        "done",
    );
    s.item(
        &project,
        "roadmap",
        "Usage guide",
        "* file: docs/USAGE.md",
        &[],
        "queued",
    );
    s.item(&project, "goal", "CI", "check: unit tests", &[], "done");
    // Planted unbuilt: one marked done on the board although the code is missing, one queued, one half built.
    s.item(
        &project,
        "plan",
        "Refunds",
        "symbol: refund_order\nfile: src/refunds.rs",
        &[],
        "done",
    );
    s.item(
        &project,
        "todo",
        "Coupons",
        "test: applies_coupon\nsymbol: apply_coupon",
        &[],
        "queued",
    );
    s.item(
        &project,
        "todo",
        "Rate limit",
        "file: config/app.toml\ntext: \"rate_limit\" in config/app.toml",
        &[],
        "now",
    );
    // No acceptance lines: never added. The second one only has lines outside the grammar (a `..` path, a name
    // with a dash), which are not acceptance lines.
    s.item(&project, "plan", "Polish the look", "Make it nicer.", &[], "triage");
    s.item(
        &project,
        "plan",
        "Outside",
        "file: ../secret.txt\nsymbol: not-a-name",
        &[],
        "queued",
    );
    // Cancelled: not checked.
    s.item(&project, "plan", "Old idea", "file: src/old.rs", &[], "cancelled");
    // Another project: never part of this report.
    s.item(&other, "plan", "Other", "file: nowhere.rs", &[], "queued");
    s
}

fn titles(v: &Value) -> Vec<String> {
    let mut t: Vec<String> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["title"].as_str().unwrap().to_string())
        .collect();
    t.sort();
    t
}

#[test]
fn gate_adds_the_three_planted_items_and_nothing_built() {
    let s = shop("gate");
    let before = s.store.load().unwrap();
    let (r, rev) = s.run(Options::default());

    assert_eq!(r["checked"], json!(12), "{r}");
    assert_eq!(
        titles(&r["built"]),
        ["Add items", "CI", "Cart", "Checkout", "Discounts", "Retries", "Usage guide"],
        "{r}"
    );
    assert_eq!(titles(&r["left"]), ["Coupons", "Rate limit", "Refunds"], "{r}");
    assert_eq!(titles(&r["unchecked"]), ["Outside", "Polish the look"], "{r}");
    assert_eq!(r["added"], json!(3));
    assert_eq!(r["lane"], json!("full"));
    assert_eq!(r["size"], json!({ "items": 3, "files": 2 }));
    assert_eq!(r["dryRun"], json!(false));
    assert_eq!(r["truncated"], json!(false));
    assert_eq!(r["codeNotRead"], json!(0));
    assert!(
        !r.to_string().contains("Old idea") && !r.to_string().contains("\"Other\""),
        "{r}"
    );

    // Only the missing lines are listed: "Rate limit" keeps its file line out.
    let left = r["left"].as_array().unwrap();
    let row = |t: &str| left.iter().find(|x| x["title"] == json!(t)).unwrap();
    let lines = |t: &str| -> Vec<String> {
        row(t)["missing"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["line"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(lines("Refunds"), ["symbol: refund_order", "file: src/refunds.rs"]);
    assert_eq!(lines("Coupons"), ["test: applies_coupon", "symbol: apply_coupon"]);
    assert_eq!(lines("Rate limit"), ["text: \"rate_limit\" in config/app.toml"]);
    assert_eq!(row("Rate limit")["missing"][0]["why"], json!("text not in the file"));

    // The board: exactly three new items, each a triage todo under its planted item, listing the missing lines;
    // every item that was there before is unchanged (converge never changes or closes an item).
    let after = s.store.load().unwrap();
    assert_eq!(rev, after.rev);
    assert_eq!(after.items.len(), before.items.len() + 3);
    for old in &before.items {
        assert_eq!(
            after.items.iter().find(|x| x.id == old.id),
            Some(old),
            "item {} changed",
            old.title
        );
    }
    for t in ["Refunds", "Coupons", "Rate limit"] {
        let added = row(t)["added"].as_str().unwrap();
        let it = after.items.iter().find(|x| x.id == added).unwrap();
        assert_eq!(it.title, format!("Left: {t}"));
        assert_eq!((it.kind.as_str(), it.state.as_str()), ("todo", "triage"));
        assert_eq!(it.parent_id.as_deref(), Some(s.id(t)));
        assert_eq!(
            it.checklist.iter().map(|l| l.text.clone()).collect::<Vec<_>>(),
            lines(t)
        );
        assert!(it.checklist.iter().all(|l| !l.done));
        assert_eq!(it.author, "person");
    }
}

#[test]
fn second_run_and_dry_run_add_nothing() {
    let s = shop("again");
    let (first, _) = s.run(Options::default());
    assert_eq!(first["added"], json!(3));
    let n = s.store.load().unwrap().items.len();

    // A second run finds the open "Left:" items and adds nothing; the "Left:" items are not checked themselves.
    let (second, _) = s.run(Options::default());
    assert_eq!(second["added"], json!(0), "{second}");
    assert_eq!(second["checked"], json!(12));
    for l in second["left"].as_array().unwrap() {
        assert!(l["alreadyListed"].is_string() && l["added"].is_null(), "{l}");
    }
    assert_eq!(s.store.load().unwrap().items.len(), n);

    // A dry run reports and writes nothing (same revision, same items).
    let rev = s.rev();
    let (dry, dry_rev) = s.run(Options {
        dry_run: true,
        ..Options::default()
    });
    assert_eq!((dry["dryRun"].clone(), dry["added"].clone()), (json!(true), json!(0)));
    assert_eq!((dry_rev, s.rev()), (rev, rev));
    assert_eq!(s.store.load().unwrap().items.len(), n);
}

#[test]
fn a_dry_run_on_a_fresh_board_writes_nothing() {
    let s = shop("dry");
    let rev = s.rev();
    let n = s.store.load().unwrap().items.len();
    let (r, r_rev) = s.run(Options {
        dry_run: true,
        ..Options::default()
    });
    assert_eq!(titles(&r["left"]), ["Coupons", "Rate limit", "Refunds"]);
    assert_eq!((r["added"].clone(), r_rev, s.rev()), (json!(0), rev, rev));
    assert_eq!(s.store.load().unwrap().items.len(), n);
}

#[test]
fn building_the_code_turns_an_item_built_and_names_its_open_left_item() {
    let s = shop("built");
    let (first, _) = s.run(Options::default());
    let refunds_left = first["left"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["title"] == json!("Refunds"))
        .unwrap()["added"]
        .clone();
    std::fs::write(
        s.folder.join("src/refunds.rs"),
        "/// Refunds an order.\npub fn refund_order(id: u64) {}\n",
    )
    .unwrap();

    let (r, _) = s.run(Options::default());
    assert_eq!(titles(&r["left"]), ["Coupons", "Rate limit"], "{r}");
    let refunds = r["built"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["title"] == json!("Refunds"))
        .unwrap();
    // The earlier "Left: Refunds" stays open for the person to close; the report points at it.
    assert_eq!(refunds["openLeft"], refunds_left);
    assert_eq!(r["lane"], json!("fast"));
    assert_eq!(r["size"], json!({ "items": 2, "files": 1 }));
    assert_eq!(r["added"], json!(0));
}

#[test]
fn require_failing_test_asks_for_a_test_first() {
    let mut s = shop("tdd");
    let project = s.project.clone();
    s.item(
        &project,
        "plan",
        "Gift cards",
        "symbol: redeem_gift_card",
        &[],
        "queued",
    );
    let (r, _) = s.run(Options {
        require_failing_test: true,
        ..Options::default()
    });
    let b = s.store.load().unwrap();
    let checklist = |t: &str| -> Vec<String> {
        let added = r["left"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["title"] == json!(t))
            .unwrap()["added"]
            .as_str()
            .unwrap()
            .to_string();
        b.items
            .iter()
            .find(|x| x.id == added)
            .unwrap()
            .checklist
            .iter()
            .map(|l| l.text.clone())
            .collect()
    };
    // No test line: the failing test comes first.
    assert_eq!(
        checklist("Gift cards"),
        [
            "Write a test that fails until this is built, and add a test: line for it",
            "symbol: redeem_gift_card"
        ]
    );
    // Coupons already names a test: its lines are left as they are.
    assert_eq!(checklist("Coupons"), ["test: applies_coupon", "symbol: apply_coupon"]);
    assert_eq!(r["added"], json!(4));
}

/// Unix only: making a link needs a special right on Windows. No Windows test covers this yet.
#[cfg(unix)]
#[test]
fn a_link_out_of_the_folder_is_not_followed() {
    let mut s = shop("link");
    let outside = s.base.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(
        outside.join("linked.rs"),
        "pub fn linked_fn() {}\n#[test]\nfn linked_test() {}\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.join("linked.rs"), s.folder.join("src/linked.rs")).unwrap();
    std::os::unix::fs::symlink(&outside, s.folder.join("vendor")).unwrap();
    let project = s.project.clone();
    s.item(
        &project,
        "plan",
        "Linked",
        "symbol: linked_fn\nfile: src/linked.rs\ntest: linked_test",
        &[],
        "queued",
    );
    s.item(
        &project,
        "plan",
        "Vendored",
        "file: vendor/linked.rs\ntext: \"linked_fn\" in vendor/linked.rs",
        &[],
        "now",
    );
    let (r, _) = s.run(Options::default());
    let left = r["left"].as_array().unwrap();
    let missing = |t: &str| {
        left.iter().find(|x| x["title"] == json!(t)).unwrap()["missing"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(missing("Linked"), 3, "{r}");
    assert_eq!(missing("Vendored"), 2, "{r}");
}

#[test]
fn a_code_file_too_large_to_read_is_counted() {
    let mut s = shop("large");
    // Just over the 1 MiB per-file read cap: its definition is not seen, and the report says one file was not read.
    let big = format!("pub fn huge_fn() {{}}\n{}", "// padding line\n".repeat(70_000));
    std::fs::write(s.folder.join("src/huge.rs"), big).unwrap();
    let project = s.project.clone();
    s.item(
        &project,
        "plan",
        "Huge",
        "file: src/huge.rs\nsymbol: huge_fn",
        &[],
        "queued",
    );
    let (r, _) = s.run(Options {
        dry_run: true,
        ..Options::default()
    });
    assert_eq!(r["codeNotRead"], json!(1), "{r}");
    let huge = r["left"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["title"] == json!("Huge"))
        .unwrap();
    assert_eq!(
        huge["missing"],
        json!([{ "line": "symbol: huge_fn", "why": "no definition found" }])
    );
}

#[test]
fn a_model_converge_adds_items_as_the_model() {
    let s = shop("model");
    let (r, _) = converge(&s.store, Actor::Model, &s.project, &s.folder, Options::default()).unwrap();
    assert_eq!(r["added"], json!(3));
    let b = s.store.load().unwrap();
    let added: Vec<_> = b.items.iter().filter(|x| x.title.starts_with("Left: ")).collect();
    assert_eq!(added.len(), 3);
    assert!(added.iter().all(|x| x.author == "model"));
}

#[test]
fn unknown_projects_are_refused() {
    let s = shop("unknown");
    let e = converge(
        &s.store,
        Actor::Person,
        "pj_0123456789abcdef",
        &s.folder,
        Options::default(),
    )
    .unwrap_err();
    assert!(!e.is_empty());
}

/// Runs `nexus-develop` with a data folder; returns (exit code, stdout, stderr).
fn cli(data: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_nexus-develop"))
        .arg(format!("--nexus-data-dir={}", data.display()))
        .args(args)
        .output()
        .expect("start nexus-develop");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn the_command_reports_and_adds_like_the_window() {
    let s = shop("cli");
    let data = s.base.join("data");
    let folder = s.folder.to_str().unwrap().to_string();
    let (code, out, err) = cli(
        &data,
        &["converge", "--project", &s.project, "--folder", &folder, "--dry-run"],
    );
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("12 checked, 7 built, 3 left (0 added), 2 without acceptance lines; change size: full"),
        "{out}"
    );
    assert!(
        out.contains("left: Refunds") && out.contains("- file: src/refunds.rs (file not found)"),
        "{out}"
    );

    let (code, out, err) = cli(
        &data,
        &["converge", "--project", &s.project, "--folder", &folder, "--json"],
    );
    assert_eq!(code, 0, "{err}");
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["converge"]["added"], json!(3), "{v}");

    // Refusals: unknown flag (2), bad project id (2), missing folder (2), unknown project (1).
    assert_eq!(
        cli(
            &data,
            &["converge", "--project", &s.project, "--folder", &folder, "--run"]
        )
        .0,
        2
    );
    assert_eq!(cli(&data, &["converge", "--project", "../x", "--folder", &folder]).0, 2);
    assert_eq!(
        cli(
            &data,
            &["converge", "--project", &s.project, "--folder", "/no/such/folder"]
        )
        .0,
        2
    );
    assert_eq!(
        cli(
            &data,
            &["converge", "--project", "pj_0123456789abcdef", "--folder", &folder]
        )
        .0,
        1
    );
}
