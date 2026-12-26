//! File: crates/nexus-distil/src/demand.rs
//!
//! Purpose: which skills are asked for most, from the answer of a gateway's `GET /v1/training/demand` (nexus-p2p-network,
//! plan row DST-10c), so that a lesson goes where it saves the most work. `p2pai train demand > demand.json` writes the
//! file; this program has no network code.
//!
//! Inputs / trust boundaries: the file's bytes (UNTRUSTED: a gateway wrote them). Outputs: a share of 0..=1 per skill.
//!
//! Security: ordering only. A share multiplies the priority of a pair that signed benchmarks already proved; it can never
//! let a pair train that the scores, the licence or a limit refuse (NIST AC-3). CWE-20: numbers are range-checked, task
//! classes come from a closed list. CWE-400: a cap on classes; the caller caps the file.
//!
//! Dependencies: serde_json.

use std::collections::BTreeMap;

use serde::Deserialize;

/// Most task classes in it; a gateway has six.
const MAX_CLASSES: usize = 64;

/// The skill whose benchmarks measure a gateway's task class. Classes that are measured by none (`docs`, `any`) are left
/// out here and count for every skill.
fn skill(class: &str) -> Option<&'static str> {
    match class {
        "code" | "test" => Some("coding"),
        "tool_call" => Some("agents"),
        "research" => Some("knowledge"),
        _ => None,
    }
}

#[derive(Deserialize)]
struct Answer {
    data: Vec<Class>,
}

#[derive(Deserialize)]
struct Class {
    task_class: String,
    share: f64,
}

/// Shares for `skills`. A skill that no class of the file stands for gets the part of the work whose skill is unknown.
///
/// # Errors
/// `bad_demand_file` for anything that is not such an answer, also when it has no class yet.
pub fn shares<'a>(
    bytes: &[u8],
    skills: impl Iterator<Item = &'a String>,
) -> Result<BTreeMap<String, f64>, String> {
    let bad = || "bad_demand_file".to_string();
    let a: Answer = serde_json::from_slice(bytes).map_err(|_| bad())?;
    let sum: f64 = a.data.iter().map(|c| c.share).sum();
    // Each share is rounded to two digits, so the sum may be a little off. NaN fails every comparison.
    let ok = a.data.iter().all(|c| (0.0..=1.0).contains(&c.share)) && (0.5..=1.5).contains(&sum);
    if a.data.len() > MAX_CLASSES || !ok {
        return Err(bad());
    }
    let mut known: BTreeMap<&str, f64> = BTreeMap::new();
    for c in &a.data {
        if let Some(s) = skill(&c.task_class) {
            *known.entry(s).or_default() += c.share / sum;
        }
    }
    let rest = (1.0 - known.values().sum::<f64>()).clamp(0.0, 1.0);
    Ok(skills
        .map(|s| {
            let share = known.get(s.as_str()).copied().unwrap_or(rest);
            (s.clone(), share.clamp(0.0, 1.0))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Result<Vec<(String, f64)>, String> {
        let skills = ["agents", "coding", "math"].map(String::from);
        shares(text.as_bytes(), skills.iter()).map(|m| m.into_iter().collect())
    }

    #[test]
    fn a_gateways_answer_becomes_shares_of_skills() {
        // The shape of `trainDemand` in nexus-p2p-network, with a class that has no benchmark.
        let got = read(
            r#"{"object":"list","min_results":50,"data":[
            {"task_class":"code","share":0.25,"tiers":[{"tier":"small","pass":0.4}]},
            {"task_class":"test","share":0.35,"tiers":[]},{"task_class":"docs","share":0.4,"tiers":[]}]}"#,
        )
        .unwrap();
        let want = [("agents", 0.4), ("coding", 0.6), ("math", 0.4)];
        for ((skill, share), (s, w)) in got.iter().zip(want) {
            assert!(skill == s && (share - w).abs() < 1e-9, "{got:?}");
        }
    }

    #[test]
    fn anything_else_is_refused() {
        for bad in [
            "",
            "[]",
            r#"{"data":[]}"#,
            r#"{"data":[{"task_class":"code","share":1.5}]}"#,
            r#"{"data":[{"task_class":"code","share":-0.1},{"task_class":"test","share":1}]}"#,
            r#"{"data":[{"task_class":"code"}]}"#,
            r#"{"data":[{"task_class":"code","share":1},{"task_class":"docs","share":1}]}"#,
        ] {
            assert_eq!(read(bad).unwrap_err(), "bad_demand_file", "{bad}");
        }
        let many = format!(
            r#"{{"data":[{}]}}"#,
            vec![r#"{"task_class":"x","share":0.01}"#; 65].join(",")
        );
        assert_eq!(read(&many).unwrap_err(), "bad_demand_file");
    }
}
