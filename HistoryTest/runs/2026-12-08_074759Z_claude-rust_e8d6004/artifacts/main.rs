//! Scratch driver (G-20 cross-repo check): builds a real IDE Agent board with the IDE's own actions and prints
//! `export_develop` for a Develop project id given as the first argument.
use p2p_ide_core::ade::{apply, export_develop, Actor, Board};
use serde_json::json;
fn main() {
    let pj = std::env::args().nth(1).expect("project id");
    let mut b = Board::default();
    let g = apply(&mut b, Actor::Person, "itemAdd", &json!({"kind": "goal", "title": "Ship the IDE bridge"}), 1_765_000_000).unwrap();
    let gid = g["item"]["id"].as_str().unwrap().to_string();
    let c = apply(&mut b, Actor::Model, "checkAdd", &json!({"title": "unit tests", "argv": ["cargo", "test"]}), 1_765_000_001).unwrap();
    let cid = c["check"]["id"].as_str().unwrap().to_string();
    apply(&mut b, Actor::Model, "itemLinkCheck", &json!({"id": gid, "check": cid}), 1_765_000_002).unwrap();
    apply(&mut b, Actor::Person, "checkApprove", &json!({"id": cid}), 1_765_000_003).unwrap();
    apply(&mut b, Actor::Model, "itemAdd", &json!({"kind": "todo", "title": "Write the import docs"}), 1_765_000_004).unwrap();
    apply(&mut b, Actor::Person, "itemAdd", &json!({"kind": "note", "title": "Idea: share runs too", "body": "Later."}), 1_765_000_005).unwrap();
    println!("{}", serde_json::to_string_pretty(&export_develop(&b, &pj).unwrap()).unwrap());
}
