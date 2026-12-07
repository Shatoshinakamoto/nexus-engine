//! Tests for nexus_p2p_core against the real deploy/volunteer/options.json.
//!
//! Purpose: show that the list the app ships loads, that every allowed value of every option becomes the right
//! arguments, and that malicious or broken input is refused before it can reach setup.sh.
//! Trust boundaries exercised: the options file (fail closed, NIST SI-10), webview input (CWE-20, CWE-78, CWE-88),
//! secrets (CWE-214), error text (CWE-532), second confirmation for `opens` (NIST CM-7).
//! Security: no secret is used; paths are dummies that are only checked, never opened.

use nexus_p2p_core::{build_args, ArgError, Catalog, CatalogError, Kind, Request};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn list_text() -> String {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/volunteer/options.json"
    );
    std::fs::read_to_string(p).expect("deploy/volunteer/options.json")
}

fn catalog() -> Catalog {
    Catalog::from_json(&list_text()).expect("the shipped options list is valid")
}

fn req(role: &str, values: &[(&str, Value)]) -> Request {
    Request {
        role: role.into(),
        values: values
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
        ..Default::default()
    }
}

fn confirmed(mut r: Request, ids: &[&str]) -> Request {
    r.confirmed = ids.iter().map(|s| s.to_string()).collect();
    r
}

#[test]
fn shipped_list_loads_and_defaults_give_only_the_role() {
    let c = catalog();
    assert!(c.options.len() >= 28);
    for role in ["both", "node", "gateway"] {
        assert_eq!(
            build_args(&c, &req(role, &[])).unwrap(),
            vec!["--role", role]
        );
        // Every offered option sent at its default is left out too.
        let defaults: Vec<(&str, Value)> = c
            .options
            .iter()
            .filter(|o| o.id != "role" && o.offered_in(role))
            .map(|o| (o.id.as_str(), o.default.clone()))
            .collect();
        assert_eq!(
            build_args(&c, &req(role, &defaults)).unwrap(),
            vec!["--role", role],
            "role {role}"
        );
    }
}

/// A valid value for option `id` that differs from `not`: what a "not" rule in `requires` asks for.
fn sample_other(c: &Catalog, id: &str, not: Option<&Value>) -> Value {
    let o = c
        .options
        .iter()
        .find(|o| o.id == id)
        .unwrap_or_else(|| panic!("requires names unknown option {id}"));
    let v = match o.kind {
        Kind::Bool => json!(true),
        Kind::Number => json!(1),
        // An absolute path, as the catalog's path check wants (options.rs path_ok).
        Kind::File | Kind::Secret => json!("/srv/p2p/sample.json"),
        Kind::Text | Kind::List => json!("sample"),
        Kind::Choice => json!(o.choices[0].value),
    };
    if Some(&v) == not && o.kind == Kind::Choice {
        return json!(o.choices[1].value);
    }
    v
}

#[test]
fn every_choice_value_becomes_its_flag() {
    let c = catalog();
    for o in c
        .options
        .iter()
        .filter(|o| o.kind == Kind::Choice && o.id != "role")
    {
        let role = if o.offered_in("both") {
            "both"
        } else {
            o.roles[0].as_str()
        };
        for ch in &o.choices {
            if Value::String(ch.value.clone()) == o.default {
                continue;
            }
            // Satisfy this option's own requires rules with the values they ask for.
            let mut vals: Vec<(&str, Value)> = vec![(o.id.as_str(), json!(ch.value))];
            for r in &o.requires {
                if let Some(v) = &r.is {
                    vals.push((r.option.as_str(), v.clone()));
                } else if r.not.is_some() {
                    // A "not" rule (upstream-mode needs also-join to be set, ADR-039 M1c) asks for any other value:
                    // use a valid sample of the required option's own kind.
                    vals.push((
                        r.option.as_str(),
                        sample_other(&c, &r.option, r.not.as_ref()),
                    ));
                }
            }
            // Options it requires may open something too (split-backend needs split-model): confirm those as well.
            let mut ok: Vec<&str> = vec![o.id.as_str(), "windows", "web"];
            ok.extend(o.requires.iter().map(|r| r.option.as_str()));
            let a = build_args(&c, &confirmed(req(role, &vals), &ok))
                .unwrap_or_else(|e| panic!("{} = {}: {e}", o.id, ch.value));
            let i = a.iter().position(|x| x == &o.flag).expect("flag present");
            assert_eq!(a[i + 1], ch.value);
        }
    }
}

#[test]
fn bools_numbers_and_requires() {
    let c = catalog();
    let a = build_args(
        &c,
        &confirmed(
            req(
                "both",
                &[("windows", json!(true)), ("windows-ram", json!(16))],
            ),
            &["windows"],
        ),
    )
    .unwrap();
    assert_eq!(
        a,
        vec!["--role", "both", "--windows-auto", "--windows-ram", "16"]
    );
    // Out of range, wrong type, and a number without the option it needs.
    for v in [json!(3), json!(257), json!("16"), json!(16.5)] {
        let r = confirmed(
            req("both", &[("windows", json!(true)), ("windows-ram", v)]),
            &["windows"],
        );
        assert_eq!(
            build_args(&c, &r),
            Err(ArgError::BadValue("windows-ram".into()))
        );
    }
    assert_eq!(
        build_args(&c, &req("both", &[("windows-ram", json!(16))])),
        Err(ArgError::Requires("windows-ram".into()))
    );
    // Applying settings to the volunteer's own Ollama is refused with the bundled Ollama, and needs confirming.
    let apply = [
        ("apply-ollama-settings", json!(true)),
        ("ollama", json!("bundled")),
    ];
    assert_eq!(
        build_args(
            &c,
            &confirmed(req("both", &apply), &["apply-ollama-settings"])
        ),
        Err(ArgError::Requires("apply-ollama-settings".into()))
    );
    assert_eq!(
        build_args(&c, &req("both", &[("apply-ollama-settings", json!(true))])),
        Err(ArgError::NeedsConfirmation("apply-ollama-settings".into()))
    );
    let a = build_args(
        &c,
        &confirmed(
            req(
                "both",
                &[
                    ("apply-ollama-settings", json!(true)),
                    ("hardware", json!("gpu-large")),
                ],
            ),
            &["apply-ollama-settings"],
        ),
    )
    .unwrap();
    assert_eq!(
        a,
        vec![
            "--role",
            "both",
            "--hardware",
            "gpu-large",
            "--apply-ollama-settings"
        ]
    );
}

#[test]
fn every_opens_option_needs_a_second_confirmation() {
    let c = catalog();
    let opens: Vec<_> = c.options.iter().filter(|o| o.opens.is_some()).collect();
    assert!(opens.len() >= 5);
    for o in opens {
        let role = if o.offered_in("both") {
            "both"
        } else {
            o.roles[0].as_str()
        };
        let v = match o.kind {
            Kind::Bool => json!(true),
            Kind::Choice => json!(
                o.choices
                    .iter()
                    .find(|ch| json!(ch.value) != o.default)
                    .unwrap()
                    .value
            ),
            _ => continue,
        };
        let mut vals = vec![(o.id.as_str(), v)];
        for r in &o.requires {
            if let Some(w) = &r.is {
                vals.push((r.option.as_str(), w.clone()));
            }
        }
        assert_eq!(
            build_args(&c, &req(role, &vals)),
            Err(ArgError::NeedsConfirmation(o.id.clone())),
            "{}",
            o.id
        );
    }
}

#[test]
fn injection_and_option_smuggling_are_refused() {
    let c = catalog();
    let evil = [
        "x; rm -rf /",
        "$(id)",
        "`id`",
        "a b",
        "--force",
        "-rf",
        "name\nsecond",
        "../../etc",
        "x|y",
        &"a".repeat(65),
    ];
    for v in evil {
        assert_eq!(
            build_args(&c, &req("both", &[("name", json!(v))])),
            Err(ArgError::BadValue("name".into())),
            "{v:?}"
        );
    }
    for v in ["llama3.2:1b;id", "--models", ",x", "a,b,c,d,e,f,g,h,i"] {
        assert_eq!(
            build_args(&c, &req("both", &[("models", json!(v))])),
            Err(ArgError::BadValue("models".into())),
            "{v:?}"
        );
    }
    assert_eq!(
        build_args(
            &c,
            &req("node", &[("gateway-url", json!("http://gw.example.org"))])
        ),
        Err(ArgError::BadValue("gateway-url".into()))
    );
    // Unknown ids, internal flags given as ids, the role twice, a bad role.
    assert_eq!(
        build_args(&c, &req("both", &[("force", json!(true))])),
        Err(ArgError::UnknownOption("force".into()))
    );
    assert_eq!(
        build_args(&c, &req("both", &[("no-probe", json!(true))])),
        Err(ArgError::UnknownOption("no-probe".into()))
    );
    assert_eq!(
        build_args(&c, &req("both", &[("role", json!("gateway"))])),
        Err(ArgError::UnknownOption("role".into()))
    );
    assert_eq!(
        build_args(&c, &req("relay", &[])),
        Err(ArgError::BadValue("role".into()))
    );
    assert_eq!(
        build_args(&c, &req("both; id", &[])),
        Err(ArgError::BadValue("role".into()))
    );
    // Every argument stays one element: a value with a space would be refused above, and none is ever joined.
    let a = build_args(&c, &req("both", &[("name", json!("my-node"))])).unwrap();
    assert_eq!(a, vec!["--role", "both", "--name", "my-node"]);
}

#[test]
fn options_are_limited_to_their_roles() {
    let c = catalog();
    assert_eq!(
        build_args(
            &c,
            &req("gateway", &[("models", json!("qwen2.5-coder:7b"))])
        ),
        Err(ArgError::NotForRole("models".into()))
    );
    assert_eq!(
        build_args(
            &c,
            &req(
                "both",
                &[("gateway-url", json!("https://gw.example.org:8090"))]
            )
        ),
        Err(ArgError::NotForRole("gateway-url".into()))
    );
    let a = build_args(
        &c,
        &req("gateway", &[("public-host", json!("gw.example.org"))]),
    )
    .unwrap();
    assert_eq!(
        a,
        vec!["--role", "gateway", "--public-host", "gw.example.org"]
    );
}

#[test]
fn the_token_is_passed_only_as_a_file_path() {
    let c = catalog();
    let a = build_args(
        &c,
        &req(
            "node",
            &[
                ("token", json!("/home/v/enroll_token")),
                ("ca-file", json!("C:\\Users\\v\\ca.pem")),
            ],
        ),
    )
    .unwrap();
    assert_eq!(
        a,
        vec![
            "--role",
            "node",
            "--token-file",
            "/home/v/enroll_token",
            "--ca-file",
            "C:\\Users\\v\\ca.pem"
        ]
    );
    assert!(!a.iter().any(|x| x == "--token" || x == "--token-stdin"));
    for p in [
        "enroll_token",
        "-x",
        "--token=abc",
        "/tmp/a\nb",
        "\\\\server\\share\\t",
        "relative/path",
    ] {
        let e = build_args(&c, &req("node", &[("token", json!(p))])).unwrap_err();
        assert_eq!(e, ArgError::BadValue("token".into()), "{p:?}");
        // SECURITY: the error text names the option, never the value (CWE-532).
        assert!(!e.to_string().contains(p) || p.len() < 3, "{p:?}");
    }
}

#[test]
fn force_is_added_only_when_asked() {
    let c = catalog();
    let mut r = req("both", &[]);
    r.force = true;
    assert_eq!(
        build_args(&c, &r).unwrap(),
        vec!["--role", "both", "--force"]
    );
}

#[test]
fn broken_lists_fail_closed() {
    let text = list_text();
    let mut v: Value = serde_json::from_str(&text).unwrap();
    let mutate = |f: &dyn Fn(&mut Value)| -> Result<Catalog, CatalogError> {
        let mut w = v.clone();
        f(&mut w);
        Catalog::from_json(&w.to_string())
    };
    assert_eq!(
        mutate(&|w| w["schema"] = json!("p2p-volunteer-options/2")).unwrap_err(),
        CatalogError::Schema
    );
    assert!(matches!(
        mutate(&|w| w["patterns"]["name"] = json!("[a-z]+")),
        Err(CatalogError::Invalid(_))
    ));
    assert!(matches!(
        mutate(&|w| w["patterns"]["name"] = json!("^(unclosed$")),
        Err(CatalogError::Invalid(_))
    ));
    assert!(matches!(
        mutate(&|w| w["options"][1]["flag"] = json!("--role")),
        Err(CatalogError::Invalid(_))
    ));
    assert!(matches!(
        mutate(&|w| w["options"][1]["flag"] = json!("-o;x")),
        Err(CatalogError::Invalid(_))
    ));
    assert!(matches!(
        mutate(&|w| w["options"][1]["roles"] = json!(["admin"])),
        Err(CatalogError::Invalid(_))
    ));
    assert!(matches!(
        mutate(&|w| w["options"][1]["default"] = json!("not-a-choice")),
        Err(CatalogError::Invalid(_))
    ));
    assert!(matches!(
        mutate(&|w| w["options"][1]["choices"][0]["value"] = json!("a b")),
        Err(CatalogError::Invalid(_))
    ));
    // A secret with a default value, and a requires rule to an option that does not exist.
    let tok = v["options"]
        .as_array()
        .unwrap()
        .iter()
        .position(|o| o["type"] == "secret")
        .unwrap();
    assert!(matches!(
        mutate(&|w| w["options"][tok]["default"] = json!("abc")),
        Err(CatalogError::Invalid(_))
    ));
    assert!(matches!(
        mutate(&|w| w["options"][3]["requires"] = json!([{"option": "nope", "is": true}])),
        Err(CatalogError::Invalid(_))
    ));
    assert_eq!(Catalog::from_json("{").unwrap_err(), CatalogError::Parse);
    assert_eq!(
        Catalog::from_json(&" ".repeat(nexus_p2p_core::options::MAX_BYTES + 1)).unwrap_err(),
        CatalogError::TooLarge
    );
    v["options"].as_array_mut().unwrap().clear();
    assert!(matches!(
        Catalog::from_json(&v.to_string()),
        Err(CatalogError::Invalid(_))
    ));
    let _ = BTreeMap::<String, Value>::new();
}

/// ADR-032 phase 1: the STUN servers option and its "Use TandemForge template" preset.
#[test]
fn stun_servers_preset_and_refusals() {
    let c = catalog();
    let o = c.get("stun-servers").expect("stun-servers option");
    assert_eq!(o.kind, Kind::Text);
    let tf = &o.presets[0];
    assert_eq!(tf.label, "Use TandemForge template");
    // ADR-037: the typed list is for STUN "custom" only; the preset is a value the app sends like any typed one (it
    // needs the same second confirmation: it opens UDP).
    let r = confirmed(
        req(
            "both",
            &[
                ("stun", json!("custom")),
                ("stun-servers", json!(tf.value.clone())),
            ],
        ),
        &["stun", "stun-servers"],
    );
    assert_eq!(
        build_args(&c, &r).unwrap(),
        vec![
            "--role",
            "both",
            "--stun",
            "custom",
            "--stun-servers",
            tf.value.as_str()
        ]
    );
    // A list while STUN is public (the default) breaks its requires rule and is refused, not silently sent.
    let r = confirmed(
        req("both", &[("stun-servers", json!(tf.value.clone()))]),
        &["stun-servers"],
    );
    assert!(build_args(&c, &r).is_err());
    // SECURITY: option smuggling, schemes, paths and shell characters are refused (CWE-20, CWE-88).
    for bad in [
        "--force",
        "stun:stun.l.google.com:19302",
        "stun.example.org",
        "a.example.org:1;id",
        "a.example.org:3478/x",
        "a:1,b:2,c:3,d:4,e:5",
    ] {
        let r = confirmed(
            req(
                "both",
                &[("stun", json!("custom")), ("stun-servers", json!(bad))],
            ),
            &["stun", "stun-servers"],
        );
        assert!(build_args(&c, &r).is_err(), "{bad} accepted");
    }
}

/// A preset whose value breaks the option's pattern, or with markup in its label, fails the whole list (fail closed).
#[test]
fn broken_presets_fail_closed() {
    let v: Value = serde_json::from_str(&list_text()).unwrap();
    let i = v["options"]
        .as_array()
        .unwrap()
        .iter()
        .position(|o| o["id"] == "stun-servers")
        .unwrap();
    let b = v["options"]
        .as_array()
        .unwrap()
        .iter()
        .position(|o| o["type"] == "bool")
        .unwrap();
    let mutate = |f: &dyn Fn(&mut Value)| {
        let mut w = v.clone();
        f(&mut w);
        Catalog::from_json(&w.to_string())
    };
    for f in [
        &(|w: &mut Value| {
            w["options"][i]["presets"][0]["value"] = json!("stun.example.org:1;rm -rf /")
        }) as &dyn Fn(&mut Value),
        &|w: &mut Value| w["options"][i]["presets"][0]["value"] = json!("--force"),
        &|w: &mut Value| w["options"][i]["presets"][0]["label"] = json!("<img src=x>"),
        &|w: &mut Value| w["options"][b]["presets"] = json!([{"label": "On", "value": "1"}]),
    ] {
        assert!(matches!(mutate(f), Err(CatalogError::Invalid(_))));
    }
}

/// ADR-037 (2026-11-30): the master switch is off by default (opt in). "on" becomes `--master on` only after the
/// second confirmation (it sends the gateway's advert to the master), and the warning is checked like everything else.
#[test]
fn master_switch_and_its_warning() {
    let c = catalog();
    let o = c.get("master").expect("master option");
    assert_eq!(o.default, json!("off"));
    assert_eq!(o.warns.len(), 1);
    assert_eq!(o.warns[0].is, json!("off"));
    assert!(o.opens.is_some());
    for role in ["both", "node", "gateway"] {
        // Off is the default: nothing to send.
        assert_eq!(
            build_args(&c, &req(role, &[("master", json!("off"))])).unwrap(),
            vec!["--role", role]
        );
        assert!(build_args(&c, &req(role, &[("master", json!("on"))])).is_err());
        assert_eq!(
            build_args(
                &c,
                &confirmed(req(role, &[("master", json!("on"))]), &["master"])
            )
            .unwrap(),
            vec!["--role", role, "--master", "on"]
        );
    }
    assert!(build_args(&c, &req("both", &[("master", json!("maybe"))])).is_err());
    let v: Value = serde_json::from_str(&list_text()).unwrap();
    let i = v["options"]
        .as_array()
        .unwrap()
        .iter()
        .position(|o| o["id"] == "master")
        .unwrap();
    for bad in [
        json!({"is": "maybe", "text": "x"}),
        json!({"is": "off", "text": "<b>x</b>"}),
    ] {
        let mut w = v.clone();
        w["options"][i]["warns"][0] = bad;
        assert!(matches!(
            Catalog::from_json(&w.to_string()),
            Err(CatalogError::Invalid(_))
        ));
    }
}

/// The all-in-one layout (2026-11-23): the app preselects the Linux toolkit image, docs-only web, the Playwright
/// browser and the Windows VM "when this computer can run it", with its toolkits; setup.sh's defaults stay minimal.
#[test]
fn recommended_values_are_the_all_in_one_layout() {
    let c = catalog();
    let rec = |id: &str| c.get(id).and_then(|o| o.recommended.clone());
    assert_eq!(rec("linux"), Some(json!("desktop-commander-debian12")));
    assert_eq!(rec("web"), Some(json!("docs")));
    assert_eq!(rec("browser"), Some(json!(true)));
    assert_eq!(rec("windows"), Some(json!(true)));
    for t in [
        "windows-git",
        "windows-python",
        "windows-node",
        "windows-pwsh",
    ] {
        assert_eq!(rec(t), Some(json!(true)), "{t}");
    }
    // SECURITY: the Windows VM opens something, so even preselected it needs the two confirmations (NIST CM-7).
    let r = req("both", &[("windows", json!(true))]);
    assert!(build_args(&c, &r).is_err());
    // A preselected value on a secret, or one the option refuses, makes the whole list invalid (CWE-20).
    let text = include_str!("../../../deploy/volunteer/options.json").replacen(
        "\"recommended\": \"docs\"",
        "\"recommended\": \"everything\"",
        1,
    );
    assert!(nexus_p2p_core::Catalog::from_json(&text).is_err());
}
