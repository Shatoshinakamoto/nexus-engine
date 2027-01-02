// File: crates/nexus-embodb/tests/twf12_call_chain.rs
// @security CWE-400: the chain is bounded in depth and size; NIST SI-10.
//! TWF-12: `code_callers` with a depth returns the whole chain above a function in one answer.

use nexus_embodb::codegraph::CodeGraph;

#[test]
fn the_chain_is_followed_once_per_name_and_stays_bounded() {
    let dir = std::env::temp_dir().join(format!("twf12-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // leaf <- middle <- top, and top <- middle closes a cycle.
    std::fs::write(
        dir.join("lib.rs"),
        "fn leaf() {}\nfn middle() {\n    leaf();\n    top();\n}\nfn top() {\n    middle();\n}\n",
    )
    .unwrap();
    let graph = CodeGraph::open(&dir, None).unwrap();
    graph.index().unwrap();
    let chain = graph.call_chain("leaf", 4, 100).unwrap();
    let seen: Vec<(usize, &str, &str)> = chain
        .iter()
        .map(|(d, of, c)| (*d, of.as_str(), c.in_symbol.as_deref().unwrap()))
        .collect();
    assert_eq!(
        seen,
        [
            (1, "leaf", "middle"),
            (2, "middle", "top"),
            (3, "top", "middle")
        ]
    );
    assert_eq!(graph.call_chain("leaf", 1, 100).unwrap().len(), 1);
    assert_eq!(graph.call_chain("leaf", 99, 2).unwrap().len(), 2);
    std::fs::remove_dir_all(&dir).unwrap();
}
