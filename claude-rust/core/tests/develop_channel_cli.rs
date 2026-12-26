//! End-to-end checks of `nexus-develop mcp` with the real program.
//! - DEV-20: a local "channel bot" reaches the Develop board only through `--channel=NAME`, and only after the person
//!   ran `nexus-develop channel allow NAME`.
//! - FQK-7: `--read-only` refuses every action, `budgetTokens`, the rate limit on disk, and what waits for the person.
//! - FQK-13: a secret sent over MCP is in no file and no answer.
//!
//! Inputs: the real `nexus-develop` binary (built by cargo for this test) and a fresh temporary data folder.
//! Trust boundary: the bot's JSON-RPC lines on stdin are untrusted.
//! Security checks covered (NIST AC-3/AC-6, CWE-862): a channel that was never allowed is refused, an allowed
//! channel can add a goal but not remove items, and a revoked channel stops working. CWE-770 and CWE-532 for FQK-7/13.
//! Dependencies: std, serde_json, and the action lists of the crate itself, so that a new action is tested as well.

use claude_rust_core::{coord, develop};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Runs `nexus-develop` with the given arguments and data folder; returns (exit ok, stdout, stderr).
fn run(dir: &Path, args: &[&str], stdin: &str) -> (bool, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-develop"))
        .arg(format!("--nexus-data-dir={}", dir.display()))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start nexus-develop");
    // Commands such as `channel allow` never read stdin and may exit before the write: a broken pipe then only
    // means the input was not needed (the exit status and output below still decide the test).
    match child.stdin.take().unwrap().write_all(stdin.as_bytes()) {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        other => other.unwrap(),
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// One JSON-RPC line for the bot.
fn rpc(id: u64, method: &str, params: Value) -> String {
    format!("{}\n", json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
}

#[test]
fn channel_bot_adds_a_goal_only_when_allowed() {
    let tmp = std::env::temp_dir().join(format!("nexus-dev20-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    // The person makes a project.
    let (ok, out, err) = run(&tmp, &["act", "projectCreate", r#"{"name":"Chat goals"}"#], "");
    assert!(ok, "projectCreate failed: {err}");
    let project: Value = serde_json::from_str(out.trim()).unwrap();
    let pid = project["value"]["id"].as_str().unwrap().to_string();

    // SECURITY: a channel that was never allowed is refused before any message is read.
    let (ok, _, err) = run(&tmp, &["mcp", "--channel=bot"], &rpc(1, "initialize", json!({})));
    assert!(!ok, "unallowed channel must be refused");
    assert!(err.contains("bot"), "refusal should name the channel: {err}");

    // The person allows it with the default actions.
    let (ok, out, err) = run(&tmp, &["channel", "allow", "bot"], "");
    assert!(ok, "allow failed: {err}");
    assert!(out.contains("itemAdd"), "{out}");

    // The bot adds a goal, then tries to remove it.
    let add = json!({ "name": "develop_act", "arguments": { "action": "itemAdd", "payload": {
        "projectId": pid, "kind": "goal", "title": "Ship the release notes", "priority": 1 } } });
    let mut input = rpc(1, "initialize", json!({}));
    input += &rpc(2, "tools/list", json!({}));
    input += &rpc(3, "tools/call", add);
    input += &rpc(4, "tools/call", json!({ "name": "develop_act", "arguments": { "action": "itemRemove", "payload": { "id": "x" } } }));
    input += &rpc(5, "tools/call", json!({ "name": "develop_read", "arguments": {} }));
    let (ok, out, err) = run(&tmp, &["mcp", "--channel=bot"], &input);
    assert!(ok, "mcp channel failed: {err}");
    let lines: Vec<Value> = out.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 5, "{out}");
    let tools = lines[1]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 2);
    let added = &lines[2]["result"];
    assert_eq!(added["isError"], json!(false), "{added}");
    assert!(added["content"][0]["text"].as_str().unwrap().contains("Ship the release notes"));
    let removed = &lines[3]["result"];
    assert_eq!(removed["isError"], json!(true), "itemRemove must be refused: {removed}");
    assert!(lines[4]["result"]["content"][0]["text"].as_str().unwrap().contains("Ship the release notes"));

    // The goal is on the board for the person too.
    let (ok, out, _) = run(&tmp, &["show", "--json"], "");
    assert!(ok);
    assert!(out.contains("Ship the release notes"), "{out}");

    // The log has the calls but not the goal text.
    let log = std::fs::read_to_string(tmp.join("develop").join("channel-log.jsonl")).unwrap();
    assert!(log.contains("itemAdd") && log.contains("itemRemove"));
    assert!(!log.contains("Ship the release notes"), "log must not hold payloads");

    // SECURITY: after revoke the bot is refused again.
    let (ok, _, _) = run(&tmp, &["channel", "revoke", "bot"], "");
    assert!(ok);
    let (ok, _, _) = run(&tmp, &["mcp", "--channel=bot"], &rpc(1, "initialize", json!({})));
    assert!(!ok, "revoked channel must be refused");

    // SECURITY: --channel and --thread together are refused.
    let (ok, _, _) = run(&tmp, &["mcp", "--channel=bot", "--thread=th_00000000000000c0"], "");
    assert!(!ok);

    let _ = std::fs::remove_dir_all(&tmp);
}

/// A fresh data folder, removed at the end of the test.
struct Data(PathBuf);

impl Data {
    fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("nexus-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Data(d)
    }

    /// One action as the person; returns its value.
    fn person(&self, args: &[&str], payload: Value) -> Value {
        let payload = payload.to_string();
        let (ok, out, err) = run(&self.0, &[args, &[&payload]].concat(), "");
        assert!(ok, "{args:?}: {err}");
        serde_json::from_str::<Value>(out.trim()).unwrap()["value"].clone()
    }

    /// Sends tool calls to one `mcp` process and returns (is error, text of all parts) for each.
    fn mcp(&self, flags: &[&str], calls: &[(&str, Value)]) -> Vec<(bool, String)> {
        let input: String = calls
            .iter()
            .map(|(name, args)| rpc(1, "tools/call", json!({"name": name, "arguments": args})))
            .collect();
        let (ok, out, err) = run(&self.0, &[&["mcp"], flags].concat(), &input);
        assert!(ok, "mcp {flags:?}: {err}");
        let answers: Vec<(bool, String)> = out
            .lines()
            .map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                let Some(parts) = v["result"]["content"].as_array() else {
                    return (true, v["error"]["message"].as_str().unwrap().to_string());
                };
                let text = parts.iter().map(|p| p["text"].as_str().unwrap()).collect();
                (v["result"]["isError"] == json!(true), text)
            })
            .collect();
        assert_eq!(answers.len(), calls.len(), "{out}");
        answers
    }

    /// Every file of the folder with its content.
    fn files(&self) -> BTreeMap<PathBuf, String> {
        std::fs::read_dir(self.0.join("develop"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .map(|p| (p.clone(), std::fs::read_to_string(p).unwrap()))
            .collect()
    }

    /// A project of the person with a worker thread; returns their ids.
    fn project(&self) -> (String, &'static str) {
        let id = self.person(&["act", "projectCreate"], json!({"name": "FQK"}))["id"].as_str().unwrap().to_string();
        let thread = "th_00000000000000a1";
        self.person(
            &["coord", "act", "roleSet"],
            json!({"projectId": id, "threadId": thread, "role": "worker", "title": "w"}),
        );
        (id, thread)
    }
}

impl Drop for Data {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Every action of both stores, by looping over their lists, in every way to start the server.
#[test]
fn read_only_refuses_every_board_and_coordinator_action() {
    let d = Data::new("fqk7-ro");
    let (pj, th) = d.project();
    d.person(&["coord", "act", "personSay"], json!({"projectId": pj, "to": th, "text": "hello there"}));
    let (ok, _, _) = run(&d.0, &["channel", "allow", "bot", "--actions=itemAdd,itemUpdate,itemMove,noteAdd,noteUpdate"], "");
    assert!(ok);

    // A payload that would work: without the switch each of these lists has accepted actions (see the end).
    let payload = json!({"projectId": pj, "title": "t", "text": "t", "name": "n", "description": "d", "body": "b"});
    let call = |tool: &'static str, action: &str| (tool, json!({"action": action, "payload": payload}));
    let board: Vec<_> = develop::ACTIONS.iter().map(|a| call("develop_act", a)).collect();
    let coordinator: Vec<_> = coord::ACTIONS.iter().map(|a| call("coord_act", a)).collect();
    let thread = format!("--thread={th}");
    let log = d.0.join("develop").join("channel-log.jsonl");
    let mut before = d.files();
    before.remove(&log);
    let mut refused = 0;
    for (flags, calls) in [
        (vec!["--read-only"], board.clone()),
        (vec!["--read-only", &thread], [board.clone(), coordinator.clone()].concat()),
        (vec!["--read-only", "--channel=bot"], board.clone()),
    ] {
        for (error, text) in d.mcp(&flags, &calls) {
            assert!(error && text.contains("read-only"), "{flags:?}: {text}");
            refused += 1;
        }
    }
    assert_eq!(refused, 3 * develop::ACTIONS.len() + coord::ACTIONS.len());

    // Reading works, and the inbox shows the message without marking it as read.
    let reads = d.mcp(&["--read-only", &thread], &[("develop_read", json!({})), ("coord_read", json!({"what": "inbox"}))]);
    assert!(reads.iter().all(|r| !r.0) && reads[1].1.contains("hello there"), "{reads:?}");
    let mut after = d.files();
    after.remove(&log);
    assert_eq!(before, after, "nothing on disk changed");

    // The same calls without the switch: some are accepted, so the refusals above came from the switch.
    let open = d.mcp(&[&thread], &[board, coordinator].concat());
    for action in ["itemAdd", "noteAdd"] {
        let i = develop::ACTIONS.iter().position(|a| *a == action).unwrap();
        assert!(!open[i].0, "{action}: {}", open[i].1);
    }
    let i = coord::ACTIONS.iter().position(|a| *a == "ruleSuggest").unwrap();
    assert!(!open[develop::ACTIONS.len() + i].0);

    // The switch exists only for mcp: elsewhere it would promise something it does not do.
    let (ok, _, err) = run(&d.0, &["act", "noteAdd", &payload.to_string(), "--read-only"], "");
    assert!(!ok && err.contains("only with mcp"), "{err}");
}

/// The limit holds over a restart, for the board and the coordinator together, and apart from it for a channel.
#[test]
fn mcp_rate_limit_survives_restart() {
    let d = Data::new("fqk7-rate");
    let (pj, th) = d.project();
    let thread = format!("--thread={th}");
    let note = ("develop_act", json!({"action": "noteAdd", "payload": {"projectId": pj, "title": "n", "body": "b"}}));
    let say = ("coord_act", json!({"action": "statusSet", "payload": {"status": "working"}}));
    let calls = [vec![note.clone(); 30], vec![say.clone(); 29]].concat();
    assert!(d.mcp(&[&thread], &calls).iter().all(|a| !a.0));
    // New processes: one place is left of 60, whichever tool asks.
    let next = d.mcp(&[], &[note.clone(), note.clone()]);
    assert!(!next[0].0 && next[1].0 && next[1].1.contains("60 changes a minute"), "{next:?}");
    assert!(d.mcp(&[&thread], &[say])[0].0);
    assert!(!d.mcp(&[&thread], &[("develop_read", json!({}))])[0].0, "reading is not limited");

    assert!(run(&d.0, &["channel", "allow", "bot"], "").0);
    let bot = ["--channel=bot"];
    assert!(d.mcp(&bot, &vec![note.clone(); 20]).iter().all(|a| !a.0));
    let last = &d.mcp(&bot, &[note])[0];
    assert!(last.0 && last.1.contains("20 changes a minute"), "{last:?}");
}

/// A budget limits the whole answer, and a wrong one is an error instead of an answer without a limit.
#[test]
fn budgets_limit_the_whole_answer() {
    let d = Data::new("fqk7-budget");
    let (pj, th) = d.project();
    let steps: String = (0..60).map(|i| format!("Step {i}: ask before you change the schema.\n")).collect();
    d.person(&["act", "projectUpdate"], json!({"id": pj, "instructions": steps}));
    d.person(&["coord", "act", "ruleAdd"], json!({"projectId": pj, "text": "Answer in German."}));
    d.person(&["coord", "act", "personSay"], json!({"projectId": pj, "to": th, "text": "hello there"}));
    let thread = format!("--thread={th}");
    for budget in [32, 200, 500] {
        let args = json!({ "budgetTokens": budget });
        let calls = [("develop_read", args.clone()), ("coord_read", args)];
        for (error, text) in d.mcp(&[&thread], &calls) {
            assert!(!error && text.chars().count() <= budget * 4, "{budget}: {text}");
            assert!(text.ends_with("more lines not shown]\n"), "{text}");
            assert!(!text.contains("hello there"));
        }
    }
    // The person's instructions and the rules both get their share, and the message came to nobody yet.
    let context = &d.mcp(&[&thread], &[("coord_read", json!({"budgetTokens": 600}))])[0].1;
    assert!(context.contains("Step 0:") && context.contains("Answer in German."), "{context}");
    assert!(context.contains("[inbox] 1 new message"), "{context}");
    assert!(d.mcp(&[&thread], &[("develop_read", json!({}))])[0].1.contains("hello there"));

    let mut wrong = Vec::new();
    for budget in [json!(31), json!(32_001), json!(-1), json!(100.5), json!("100")] {
        wrong.push(("develop_read", json!({ "budgetTokens": budget })));
        wrong.push(("coord_read", json!({ "budgetTokens": budget })));
    }
    wrong.push(("develop_read", json!({"budgetTokens": 100, "full": true})));
    for what in ["inbox", "memory", "full"] {
        wrong.push(("coord_read", json!({"budgetTokens": 100, "what": what})));
    }
    for (error, text) in d.mcp(&[&thread], &wrong) {
        assert!(error && text.contains("budgetTokens"), "{text}");
    }
}

/// Instructions in one long paragraph are shown up to a word, and the open items still have their place.
#[test]
fn one_paragraph_instructions_are_cut_and_leave_room() {
    let d = Data::new("fqk7-paragraph");
    let (pj, th) = d.project();
    d.person(&["act", "projectUpdate"], json!({"id": pj, "instructions": "Always write tests. ".repeat(105)}));
    let item = |title: &str, pj: &str| json!({"projectId": pj, "kind": "todo", "title": title});
    d.person(&["act", "itemAdd"], item("Zebra item", &pj));
    let thread = format!("--thread={th}");
    let calls = [
        ("coord_read", json!({})),
        ("coord_read", json!({"budgetTokens": 300})),
        ("develop_read", json!({})),
        ("develop_read", json!({"budgetTokens": 400})),
        ("develop_read", json!({"budgetTokens": 100})),
    ];
    let answers = d.mcp(&[&thread], &calls);
    for (_, text) in &answers {
        assert!(text.contains("Always write tests. Always write"), "{text}");
        assert!(text.contains(" tests. [...]\n") || text.contains(" write [...]\n") || text.contains(" Always [...]\n"), "{text}");
    }
    assert!(answers[0].1.matches("Always").count() > 90, "{}", answers[0].1);
    assert!(answers[2..].iter().all(|a| a.1.contains("Zebra item")), "{answers:?}");

    // With several projects each list says whose it is.
    let second = d.person(&["act", "projectCreate"], json!({"name": "Second"}))["id"].as_str().unwrap().to_string();
    d.person(&["act", "itemAdd"], item("Quagga item", &second));
    let text = &d.mcp(&[&thread], &[("develop_read", json!({"budgetTokens": 200}))])[0].1;
    for (id, title) in [(&pj, "Zebra item"), (&second, "Quagga item")] {
        let list = text.split(&format!("[{id}]\n")).nth(1).unwrap_or_else(|| panic!("{text}"));
        assert!(list.split("\n[pj_").next().unwrap().contains(title), "{text}");
    }
}

/// Suggestions and notes over MCP: in no answer a model gets, until the person accepts them.
#[test]
fn outside_writes_wait_for_the_person() {
    let d = Data::new("fqk7-wait");
    let (pj, th) = d.project();
    let thread = format!("--thread={th}");
    let act = |action: &str, payload: Value| ("coord_act", json!({"action": action, "payload": payload}));
    let wrote = d.mcp(
        &[&thread],
        &[
            act("ruleSuggest", json!({"text": "Zebra rule"})),
            act("memoryWrite", json!({"name": "plan", "description": "Zebra index", "body": "Zebra body"})),
        ],
    );
    assert!(wrote.iter().all(|a| !a.0), "{wrote:?}");
    let reads = [
        ("develop_read", json!({})),
        ("develop_read", json!({"full": true})),
        ("coord_read", json!({})),
        ("coord_read", json!({"budgetTokens": 2_000})),
        ("coord_read", json!({"what": "full"})),
        ("coord_read", json!({"what": "memory", "name": "plan"})),
    ];
    for (_, text) in d.mcp(&[&thread], &reads) {
        assert!(!text.contains("Zebra"), "{text}");
    }
    let flag = [thread.as_str()];
    let context = || run(&d.0, &[&["coord", "context"], &flag[..]].concat(), "").1;
    assert!(!context().contains("Zebra"));

    // The person sees both, with the commands' ids, and accepts them.
    let (_, shown, _) = run(&d.0, &["coord", "show"], "");
    assert!(shown.contains("remote agent: Zebra rule") && shown.contains("Zebra index"), "{shown}");
    let rule = serde_json::from_str::<Value>(&wrote[0].1).unwrap()["value"]["id"].clone();
    d.person(&["coord", "act", "ruleAccept"], json!({ "id": rule }));
    assert!(shown.contains("  | Zebra body"), "the person sees the whole note: {shown}");
    let hash = shown.split(" hash ").nth(1).unwrap().split(' ').next().unwrap();
    d.person(&["coord", "act", "memoryAccept"], json!({"projectId": pj, "name": "plan", "hash": hash}));
    assert!(context().contains("Zebra rule") && context().contains("Zebra index"));
    assert!(d.mcp(&[&thread], &reads)[5].1.contains("Zebra body"));
}

/// A secret in any field, also where a name is expected, is in no answer and in no file, the channel log included.
#[test]
fn a_secret_over_mcp_reaches_no_file_and_no_answer() {
    let d = Data::new("fqk13-mcp");
    let (pj, th) = d.project();
    assert!(run(&d.0, &["channel", "allow", "bot"], "").0);
    // Put together here, so that no secret scanner stops at this file.
    let secret = format!("ghp_{}", "a1B2c3D4".repeat(5));
    let thread = format!("--thread={th}");
    let note = json!({"action": "noteAdd", "payload": {"projectId": pj, "title": "n", "body": format!("use {secret}")}});
    let calls = [
        ("develop_act", note),
        ("develop_act", json!({"action": "itemAdd", "payload": {"projectId": pj, "title": secret}})),
        ("develop_act", json!({"action": secret, "payload": {}})),
        ("develop_act", json!({"action": "itemAdd", "payload": {"projectId": secret, "title": "t"}})),
    ];
    let coordinator = [
        ("coord_act", json!({"action": "statusSet", "payload": {"waitingOn": secret}})),
        ("coord_act", json!({"action": secret, "payload": {}})),
    ];
    let all = [&calls[..], &coordinator[..]].concat();
    for (flags, calls) in [([thread.as_str()], &all[..]), (["--channel=bot"], &calls[..])] {
        for (error, text) in d.mcp(&flags, calls) {
            assert!(error && !text.contains(&secret), "{text}");
        }
    }
    let files = d.files();
    assert!(files.keys().any(|f| f.ends_with("channel-log.jsonl")));
    for (name, text) in files {
        assert!(!text.contains(&secret), "{}", name.display());
    }
}

/// Each option the help names works as the help says; docs/commands/nexus-develop.md repeats the numbers.
#[test]
fn the_help_names_the_limits_of_the_code() {
    use claude_rust_core::develop_channel::{MCP_RATE_PER_MINUTE, RATE_PER_MINUTE};
    let d = Data::new("fqk7-help");
    let (ok, help, _) = run(&d.0, &["--help"], "");
    assert!(ok);
    for part in [
        format!("{MCP_RATE_PER_MINUTE} changes a minute over MCP, {RATE_PER_MINUTE} from one channel"),
        "32 to 32000".into(),
        "guard rail, not a wall".into(),
        "exit codes: 0 ok, 1 refused or failed, 2 wrong usage".into(),
    ] {
        assert!(help.contains(&part), "{part}");
    }
}

/// The tools that came with path locks and the merge queue follow the same rules as the board's: read-only refuses each
/// change, an offer holds no secret, and `--class=automation` cannot be talked out of its class (SHP-1, SHP-17, SHP-24).
#[test]
fn lock_and_queue_tools_follow_the_rules_of_the_server() {
    let d = Data::new("shp-ro");
    let (pj, th) = d.project();
    let resource = d.person(&["coord", "act", "resourceCreate"], json!({"projectId": pj, "name": "pc", "capacity": 1}));
    let thread = format!("--thread={th}");
    let calls = [
        ("path_locks", json!({"op": "claim", "paths": ["a.txt"]})),
        ("path_locks", json!({"op": "release"})),
        ("path_locks", json!({})),
        ("overlap", json!({"op": "announce", "paths": ["a.txt"]})),
        ("overlap", json!({"op": "withdraw"})),
        ("overlap", json!({})),
        ("merge_queue", json!({"action": "offer", "commit": "HEAD", "title": "t"})),
        ("merge_queue", json!({"action": "withdraw", "offerId": "of_0123456789abcdef"})),
        ("merge_queue", json!({"action": 7})),
    ];
    let before = d.files();
    for (error, text) in d.mcp(&["--read-only", &thread], &calls) {
        assert!(error && text.contains("read-only"), "{text}");
    }
    let (error, text) = d.mcp(&["--read-only", &thread], &[("merge_queue", json!({"action": "list"}))]).remove(0);
    assert!(!error, "looking is allowed: {text}");
    assert_eq!(before, d.files(), "nothing on disk changed");

    // SECURITY: refused before the repository is even looked at, and the answer does not repeat it (CWE-312).
    let secret = ["ghp", "_", &"a1B2".repeat(9)].concat();
    let offer = json!({"action": "offer", "commit": "HEAD", "title": format!("use {secret}")});
    let (error, text) = d.mcp(&[&thread], &[("merge_queue", offer)]).remove(0);
    assert!(error && text.contains("Not saved") && !text.contains(&secret), "{text}");

    // An unattended model that asks for a better class still waits as automation.
    let join = json!({"action": "queueJoin", "payload": {"resourceId": resource["id"], "class": "agent"}});
    let (error, text) = d.mcp(&["--class=automation", &thread], &[("coord_act", join)]).remove(0);
    assert!(!error, "{text}");
    let (_, out, _) = run(&d.0, &["coord", "queue", "--project", &pj, "--json"], "");
    let view: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(view["resources"][0]["holders"][0]["class"], "automation", "{out}");

    // The event file names the thread that acted over MCP, not the person.
    let (_, out, _) = run(&d.0, &["events", "list", "--json"], "");
    let events: Value = serde_json::from_str(&out).unwrap();
    let joined = events["events"].as_array().unwrap().iter().find(|e| e["action"] == "queueJoin").unwrap().clone();
    assert!(joined["ids"].as_array().unwrap().contains(&json!(th)), "{joined}");
}

/// SHP-10: a bound agent and an allowed channel read the Quality hub and hand in findings; the findings wait for the
/// person, nothing is started, and without the permission or the right project there is no answer.
#[test]
fn outside_reviewers_read_the_quality_hub_and_their_findings_wait() {
    let d = Data::new("shp-review");
    let (pj, th) = d.project();
    let code = d.0.join("code");
    std::fs::create_dir_all(&code).unwrap();
    std::fs::write(code.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
    d.person(&["act", "projectUpdate"], json!({"id": pj, "workspaces": [code.to_string_lossy()]}));
    let thread = format!("--thread={th}");
    let one = json!({"reviewer": "Rev", "findings": [{"title": "Shell gets user text", "severity": "high", "path": "src/a.rs", "line": 7}]});

    // Read-only: looking is allowed and writes nothing, handing in is refused.
    let before = std::fs::read(d.0.join("develop").join("board.json")).ok();
    let r = d.mcp(
        &["--read-only", &thread],
        &[("quality", json!({"op": "plan"})), ("quality", json!({"op": "findings"})), ("review_findings", one.clone())],
    );
    assert!(!r[0].0 && r[0].1.contains("rust"), "{r:?}");
    assert!(!r[1].0 && r[1].1.contains("not instructions"), "{r:?}");
    assert!(r[2].0 && r[2].1.contains("read-only"), "{r:?}");
    assert_eq!(before, std::fs::read(d.0.join("develop").join("board.json")).ok());

    // The bound agent hands one in, and cannot start it. Another folder is refused.
    let r = d.mcp(&[&thread], &[("review_findings", one.clone()), ("quality", json!({"op": "plan", "folder": "/etc"}))]);
    assert!(!r[0].0 && r[0].1.contains("\"added\":1"), "{r:?}");
    assert!(r[1].0, "{r:?}");
    let (ok, out, err) = run(&d.0, &["findings", "list", "--project", &pj, "--json"], "");
    assert!(ok, "{err}");
    let list: Value = serde_json::from_str(&out).unwrap();
    let id = list["findings"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(list["findings"][0]["origin"], json!("remote agent"));
    let start = json!({"action": "itemMove", "payload": {"id": id, "state": "now"}});
    let (error, text) = d.mcp(&[&thread], &[("develop_act", start)]).remove(0);
    assert!(error && text.contains("waits for the person"), "{text}");

    // A channel: not with the default actions, only with the two by name.
    let mut theirs = one.clone();
    theirs["projectId"] = json!(pj);
    let calls = [("quality", json!({"op": "plan", "projectId": pj})), ("review_findings", theirs)];
    assert!(run(&d.0, &["channel", "allow", "rev"], "").0);
    for (error, text) in d.mcp(&["--channel=rev"], &calls) {
        assert!(error && text.contains("channel allow rev"), "{text}");
    }
    assert!(run(&d.0, &["channel", "allow", "rev", "--actions=quality,reviewFindings"], "").0);
    let r = d.mcp(&["--channel=rev"], &calls);
    assert!(!r[0].0 && !r[1].0 && r[1].1.contains("\"known\":1"), "{r:?}");
    let r = d.mcp(
        &["--channel=rev"],
        &[
            ("quality", json!({"op": "plan", "projectId": "pj_0000000000000000"})),
            ("develop_act", json!({"action": "itemAdd", "payload": {"projectId": pj, "title": "x"}})),
        ],
    );
    assert!(r[0].0 && r[1].0, "{r:?}");

    // The command takes JSON from standard input and refuses what is not a report.
    let add = ["findings", "add", "--project", &pj];
    let (ok, out, err) = run(&d.0, &add, "[{\"title\": \"From a script\", \"severity\": \"low\"}]");
    assert!(ok && out.contains("\"waiting\":2"), "{out} {err}");
    for bad in ["", "not json", "{}", "[]", "[{\"title\": \"x\"}]", "[1]"] {
        assert!(!run(&d.0, &add, bad).0, "{bad}");
    }
}

/// SHP-25: what a thread wrote down becomes a proposal, and only the person makes it a note.
#[test]
fn the_days_notes_become_proposals() {
    let d = Data::new("shp-dream");
    let (pj, th) = d.project();
    let send = json!({"action": "send", "payload": {"to": "person", "text": "Lesson: run the slow test alone."}});
    let (error, text) = d.mcp(&[&format!("--thread={th}")], &[("coord_act", send)]).remove(0);
    assert!(!error, "{text}");
    let (ok, out, err) = run(&d.0, &["dream", "run", "--project", &pj], "");
    assert!(ok && out.contains("lessons-") && out.contains("\"by\":\"rules\""), "{out} {err}");
    let coord: Value = serde_json::from_str(&run(&d.0, &["coord", "show", "--json"], "").1).unwrap();
    let text = coord.to_string();
    assert!(text.contains("slow test") && text.contains("proposedMemory"), "{text}");
    for bad in [
        &["dream", "run", "--project", "../x"][..],
        &["dream", "run", "--project", &pj, "--hours", "0"],
        &["dream", "set", "--project", &pj, "--daily", "25:00"],
        &["dream", "set", "--project", &pj, "--endpoint", "https://example.com", "--model", "m"],
        &["dream", "nope", "--project", &pj],
    ] {
        assert!(!run(&d.0, bad, "").0, "{bad:?}");
    }
    let (ok, out, _) = run(&d.0, &["dream", "set", "--project", &pj, "--daily", "03:30"], "");
    assert!(ok && out.contains("\"minute\":210"), "{out}");
    let (ok, out, err) = run(&d.0, &["dream", "run-due"], "");
    assert!(ok && out.is_empty(), "nothing is due yet: {out} {err}");
}
