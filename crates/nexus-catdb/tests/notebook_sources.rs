//! File: crates/nexus-catdb/tests/notebook_sources.rs
//!
//! Purpose: an answer from picked sources gets a source mark only when that source really holds what the sentence
//! says, seen from outside through [`CatDb::notebook_ask`]. The rules sentence by sentence are tested inside
//! `src/notebook.rs`.
//!
//! - A wrong number never gets a source because its digits are a piece of a right number.
//! - A sentence that makes a claim is never dropped because it also says that something is not in the sources.
//! - The numbers of a list are not facts, so a true list keeps its sources.
//!
//! Security tests: OWASP LLM09 (misinformation: a false statement shown as sourced), CWE-345.
//!
//! Dependencies: nexus-catdb (workspace crate) only; the model is a fixed answer.

use nexus_catdb::model_summary::Summarizer;
use nexus_catdb::notebook::{NotebookAnswer, Sources};
use nexus_catdb::{CatDb, CatDbError};

/// A model that always gives the same answer.
struct Fixed(&'static str);
impl Summarizer for Fixed {
    fn model(&self) -> String {
        "test-model".into()
    }
    fn complete(&self, _prompt: &str) -> Result<String, CatDbError> {
        Ok(self.0.to_string())
    }
}

/// Asks `question` of one small manual and lets the model answer `said`.
fn ask(name: &str, question: &str, said: &'static str) -> NotebookAnswer {
    let d = std::env::temp_dir().join(format!("catdb-sources-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let mut db = CatDb::open(d.join("t.catdb")).unwrap();
    nexus_catdb::docs::teach_markdown(
        &mut db,
        "docs/pump",
        "pump.md",
        "# Pump\n\nThe gauge shows 1.8 bar. The order number is 42137. The pump weighs 1,200 kg.\n",
        4000,
    )
    .unwrap();
    let sources = Sources {
        documents: vec!["pump.md".into()],
        categories: vec![],
    };
    db.notebook_ask(&sources, question, &Fixed(said)).unwrap()
}

/// The sentences of an answer with whether each has a source.
fn marks(a: &NotebookAnswer) -> Vec<(&str, bool)> {
    a.sentences
        .iter()
        .map(|s| (s.text.as_str(), s.cite.is_some()))
        .collect()
}

#[test]
fn a_piece_of_a_number_is_not_that_number() {
    let a = ask(
        "piece",
        "What does the manual say about the pump?",
        "The order number is 4213. The pump weighs 200 kg. The gauge shows 8 bar. The gauge shows 1.8 bar.",
    );
    assert_eq!(
        marks(&a),
        [
            ("The order number is 4213.", false),
            ("The pump weighs 200 kg.", false),
            ("The gauge shows 8 bar.", false),
            ("The gauge shows 1.8 bar.", true),
        ]
    );
}

#[test]
fn a_claim_beside_the_refusal_phrase_is_kept_and_marked() {
    let a = ask(
        "claim",
        "How much does the pump weigh?",
        "The pump weighs 9 kg, which is not in the sources.",
    );
    assert!(!a.refused);
    assert_eq!(
        marks(&a),
        [("The pump weighs 9 kg, which is not in the sources.", false)]
    );
    // The bare refusal still ends in a refused answer.
    let a = ask(
        "bare",
        "How much does the pump weigh?",
        "Not in the sources.",
    );
    assert!(a.refused && a.sentences.is_empty());
}

#[test]
fn a_true_list_keeps_its_sources() {
    let a = ask(
        "list",
        "What is known about the pump?",
        "1. The gauge shows 1.8 bar.\n2. The order number is 42137.\n3. The pump weighs 1,200 kg.",
    );
    assert_eq!(
        marks(&a),
        // Nothing that the model wrote disappears, so the numbers of the list stay readable.
        [
            ("1. The gauge shows 1.8 bar.", true),
            ("2. The order number is 42137.", true),
            ("3. The pump weighs 1,200 kg.", true),
        ]
    );
}
