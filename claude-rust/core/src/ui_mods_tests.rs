//! File: claude-rust/core/src/ui_mods_tests.rs
//! Purpose: tests of crate::ui_mods (SHP-21): the closed format, hostile mods, and that only the approved text is on.
//! Security: CWE-749 (commands outside the catalog), CWE-20, CWE-400, CWE-59, CWE-1007, CWE-345. Temp folders only.

use super::*;

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp() -> Tmp {
    let d = std::env::temp_dir().join(format!("nexus-mods-{}", crate::rng::random_hex(6).unwrap()));
    std::fs::create_dir_all(d.join("mods")).unwrap();
    Tmp(d)
}

fn put(d: &Tmp, name: &str, text: &str) {
    std::fs::write(d.0.join("mods").join(name), text).unwrap();
}

/// A mod with the given parts.
fn with(parts: Value) -> String {
    let mut m = json!({ "version": 1, "title": "T" });
    for (k, v) in parts.as_object().unwrap() {
        m[k] = v.clone();
    }
    m.to_string()
}

#[test]
fn the_example_is_a_valid_mod_and_says_what_its_buttons_really_open() {
    let m = Mod::parse(EXAMPLE).unwrap();
    let words = m.describe().join("\n");
    let real = find("itemAdd").unwrap().title;
    assert_eq!(words.matches(real).count(), 2, "{words}");
    assert!(words.contains("Release list"));
}

#[test]
fn only_commands_of_the_palette_with_their_own_arguments() {
    let ok =
        with(json!({"commands": [{"label": "L", "command": "itemAdd", "with": {"title": "x"}}]}));
    Mod::parse(&ok).unwrap();
    for bad in [
        json!({"label": "L", "command": "rm -rf /"}),
        json!({"label": "L", "command": "constructor"}),
        // In the catalog, but not in the palette.
        json!({"label": "L", "command": "runner"}),
        json!({"label": "L", "command": "itemAdd", "with": {"nope": "x"}}),
        json!({"label": "L", "command": "itemAdd", "with": {"title": {"a": 1}}}),
        json!({"label": "L", "command": "itemAdd", "with": {"title": 5}}),
        // Opens a panel, so there is nothing to fill in.
        json!({"label": "L", "command": "needsYou", "with": {"all": true}}),
        json!({"label": "L", "command": "itemAdd", "run": true}),
    ] {
        for text in [
            with(json!({ "commands": [bad.clone()] })),
            with(
                json!({"panels": [{"id": "p", "title": "P", "blocks": [{"button": bad.clone()}]}]}),
            ),
        ] {
            assert!(Mod::parse(&text).is_err(), "{text}");
        }
    }
}

#[test]
fn the_format_is_closed_and_bounded() {
    let block = |b: Value| with(json!({"panels": [{"id": "p", "title": "P", "blocks": [b]}]}));
    Mod::parse(&block(json!({"text": "two\nlines <script>"}))).unwrap();
    let many = |n: usize| vec![json!({"text": "x"}); n];
    for bad in [
        "[]".to_string(),
        with(json!({})),
        with(json!({"version": 2, "status": [{"text": "x"}]})),
        with(json!({"script": "alert(1)", "status": [{"text": "x"}]})),
        block(json!({"html": "<b>x</b>"})),
        block(json!({"text": "x", "heading": "y"})),
        block(json!({"text": "a\u{1b}[2Jb"})),
        // Hides the end of a label or turns it round.
        block(json!({"heading": "safe\u{202e}elif"})),
        block(json!({"heading": "two\nlines"})),
        block(json!({"text": "x".repeat(MAX_TEXT + 1)})),
        block(json!({ "list": Vec::<String>::new() })),
        block(json!({ "list": vec!["x"; MAX_LIST + 1] })),
        block(json!({"rail": {"path": "/etc/passwd"}})),
        with(json!({ "status": many(MAX_STATUS + 1) })),
        with(json!({"status": [{"text": "x", "show": "keys"}]})),
        with(json!({"status": [{"text": "x", "with": {"a": "b"}}]})),
        with(json!({"panels": [{"id": "p", "title": "P", "blocks": many(MAX_BLOCKS + 1)}]})),
        with(json!({"panels": [{"id": "../x", "title": "P", "blocks": many(1)}]})),
        with(
            json!({"panels": [{"id": "p", "title": "P", "blocks": many(1)}, {"id": "p", "title": "P", "blocks": many(1)}]}),
        ),
        " ".repeat(MAX_FILE + 1),
        "[".repeat(5_000),
    ] {
        assert!(
            Mod::parse(&bad).is_err(),
            "{}",
            &bad.chars().take(200).collect::<String>()
        );
    }
}

#[test]
fn off_by_default_and_off_again_when_the_file_changes() {
    let d = tmp();
    put(&d, "team.json", EXAMPLE);
    put(&d, "broken.json", "{");
    put(&d, "Bad Name.json", EXAMPLE);
    let one = |name: &str| {
        list(&d.0)["mods"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["name"] == name)
            .unwrap()
            .clone()
    };
    let v = list(&d.0);
    assert_eq!(
        (v["mods"].as_array().unwrap().len(), v["leftOut"].as_u64()),
        (2, Some(1))
    );
    assert_eq!(one("team")["on"], false);
    assert!(
        one("team")["mod"].is_null(),
        "nothing to draw while it is off"
    );
    assert_ne!(one("broken")["error"], "");

    let sha = get(&d.0, "team").unwrap().1;
    assert!(set(&d.0, "team", Some("0000")).is_err());
    assert!(set(&d.0, "broken", Some(&crate::audit::sha256_hex("{"))).is_err());
    assert!(set(&d.0, "../team", None).is_err());
    set(&d.0, "team", Some(&sha)).unwrap();
    assert_eq!(one("team")["mod"]["title"], "Release week");

    put(&d, "team.json", &EXAMPLE.replace("Release week", "Other"));
    let m = one("team");
    assert_eq!(
        (m["on"].clone(), m["changed"].clone()),
        (json!(false), json!(true))
    );
    assert!(m["mod"].is_null());

    // The old text is on again only because the yes was for that text; off forgets it.
    put(&d, "team.json", EXAMPLE);
    assert_eq!(one("team")["on"], true);
    set(&d.0, "team", None).unwrap();
    assert_eq!(one("team")["on"], false);
}

#[test]
fn a_damaged_choice_file_switches_everything_off() {
    let d = tmp();
    put(&d, "team.json", EXAMPLE);
    let sha = get(&d.0, "team").unwrap().1;
    set(&d.0, "team", Some(&sha)).unwrap();
    std::fs::write(d.0.join("develop").join(FILE), "{\"on\": 5}").unwrap();
    assert_eq!(list(&d.0)["mods"][0]["on"], false);
}

#[cfg(unix)]
#[test]
fn a_link_is_not_followed() {
    let d = tmp();
    let secret = d.0.join("secret.txt");
    std::fs::write(&secret, EXAMPLE).unwrap();
    std::os::unix::fs::symlink(&secret, d.0.join("mods").join("link.json")).unwrap();
    let v = list(&d.0);
    assert_eq!(v["mods"][0]["on"], false);
    assert!(v["mods"][0]["error"]
        .as_str()
        .unwrap()
        .contains("plain file"));
}

#[test]
fn the_command_checks_without_switching_on() {
    let d = tmp();
    let run = |args: &[&str], stdin: &str| {
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let code = cli(args, &d.0, &mut stdin.as_bytes(), &mut o, &mut e);
        (
            code,
            String::from_utf8(o).unwrap() + &String::from_utf8(e).unwrap(),
        )
    };
    assert_eq!(run(&["check", "-"], EXAMPLE).0, 0);
    assert_eq!(run(&["check", "-"], "{}").0, 1);
    assert_eq!(run(&["nope"], "").0, 2);
    assert!(run(&[], "").1.contains("no mods"));
    assert!(!d.0.join("develop").exists());
}
