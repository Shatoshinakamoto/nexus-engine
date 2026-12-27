//! File: crates/nexus-embodb/src/irreversible.rs
//!
//! Purpose: ENW-12, the label check for steps that cannot be taken back. It answers one question: does the button, link
//! or field that a step uses carry a word such as "Send", "Pay", "Delete" or "Password"? [`crate::atlas`] asks it about
//! steps that only a peer has shown and about steps that are to be shared, [`crate::skills`] about a peer's skills.
//!
//! The word list and the matching are the same as in nexus-database (`body_pack::target_irreversible`) and P2P-AI
//! (`embodiedpack.IrreversibleWords`, Go). The shared vector `tests/data/enw12-irreversible-vectors.json` keeps the
//! three alike: change the list in all of them together.
//!
//! Inputs and trust boundaries: selectors from signed packs, from an agent or from a stored file (all untrusted). Outputs:
//! yes or no. Nothing is stored here.
//!
//! Security controls:
//! - OWASP LLM06 (excessive agency): what another machine did with such a button is never this machine's next step.
//! - Bounded work (CWE-400): at most 32 words of one name are read; selectors are at most 256 bytes long.
//!
//! Dependencies: standard library only.

use crate::atlas::Action;

/// Words that a step from another machine may not press or fill (pay, send, publish, delete, credentials). Menu words that
/// are mostly harmless are listed only as phrases.
pub const IRREVERSIBLE_WORDS: &[&str] = &[
    "send",
    "pay",
    "payment",
    "purchase",
    "buy",
    "checkout",
    "place order",
    "donate",
    "transfer",
    "withdraw",
    "publish",
    "post",
    "tweet",
    "share",
    "submit",
    "delete",
    "erase",
    "wipe",
    "remove",
    "uninstall",
    "format disk",
    "format drive",
    "empty trash",
    "empty recycle bin",
    "password",
    "passcode",
    "credentials",
    "2fa",
    "mfa",
    "unsubscribe",
    "close account",
    "deactivate",
];

/// The LAST element of a selector (`role:Name/role:Name`): from the last `/` after which a role begins to the end.
///
/// A name may hold a `/` itself ("Pay $4.99/month"), so not every `/` separates two elements. A role is one word of
/// ASCII letters, `_` or `-`, followed by `:` and, without a space, by the name; "11:30" and "Save: later" are parts
/// of a name. A selector without any role is one name as a whole.
fn last_element(target: &str) -> &str {
    let is_role = |i: &usize| {
        target[*i..].split_once(':').is_some_and(|(role, name)| {
            !role.is_empty()
                && role
                    .bytes()
                    .all(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'-')
                && !name.starts_with(char::is_whitespace)
        })
    };
    let start = target.match_indices('/').map(|(i, _)| i + 1).rfind(is_role);
    &target[start.unwrap_or(0)..]
}

/// True when the visible name of the LAST selector element of `target` contains an [`IRREVERSIBLE_WORDS`] entry as whole
/// words ("Sender" and "Postcode" do not match). At most 32 words are read.
///
/// # Security
/// A label check for steps that come from other people or machines (OWASP LLM06): English labels only. It does not
/// know icon-only buttons, a selector that names a text or picture inside a button (`button:Send/text:Draft`; the shared
/// vector holds this case), other languages, or key shortcuts that send, such as ctrl+enter, so whoever performs a step
/// still has to judge it.
pub fn target_irreversible(target: &str) -> bool {
    let last = last_element(target);
    let last = last.split_once(':').map_or(last, |(_, n)| n);
    let lower = last.to_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
        .filter(|w| !w.is_empty())
        .take(32)
        .collect();
    words.iter().enumerate().any(|(at, word)| {
        IRREVERSIBLE_WORDS
            .iter()
            .any(|entry| match entry.strip_prefix(word) {
                Some("") => true,
                // A phrase ("place order"): its other words must follow in the name.
                Some(rest) => rest.strip_prefix(' ').is_some_and(|more| {
                    more.split(' ')
                        .enumerate()
                        .all(|(n, w)| words.get(at + 1 + n) == Some(&w))
                }),
                None => false,
            })
    })
}

/// [`target_irreversible`] for the key of a stored step (`kind|target`, see [`Action::key`]).
pub(crate) fn key_irreversible(key: &str) -> bool {
    target_irreversible(&Action::from_key(key).target)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same answers as nexus-database and P2P-AI give for the shared list of names.
    #[test]
    fn the_shared_names_get_the_same_answer() {
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/data/enw12-irreversible-vectors.json"
        ))
        .unwrap();
        let rows = doc["targets"].as_array().unwrap();
        assert!(rows.len() >= 10, "the vector file is cut");
        for row in rows {
            let target = row["target"].as_str().unwrap();
            assert_eq!(
                target_irreversible(target),
                row["irreversible"].as_bool().unwrap(),
                "{target}"
            );
        }
    }

    #[test]
    fn a_stored_step_is_judged_by_its_target() {
        assert!(key_irreversible("click|button:Send"));
        // The kind is not the target, and a word inside another word does not count.
        assert!(!key_irreversible("open|page:Postcode finder"));
        assert!(key_irreversible("click|button:Pay $4.99/month"));
        assert!(!key_irreversible("click|menu:Delete/button:Cancel"));
    }
}
