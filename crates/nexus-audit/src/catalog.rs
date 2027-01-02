//! File: crates/nexus-audit/src/catalog.rs
//!
//! Purpose: the audit catalogue: project types, tools and built-in rules, compiled in from
//! `catalog/audit-playbooks-v1.json`. nexus-p2p-network carries the same bytes; [`CATALOG_SHA256`] is pinned in both
//! repositories, so a change on one side alone fails a test.
//! Inputs: the compiled-in file only (no path or network input). Outputs: [`Catalog`].
//! Security: commands come only from this reviewed file, never from the project under audit (CWE-78, NIST CM-7).
//! Dependencies: serde, regex.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::LazyLock;

const CATALOG_JSON: &str = include_str!("../catalog/audit-playbooks-v1.json");

/// SHA-256 of the catalogue file; the same constant is in nexus-p2p-network.
pub const CATALOG_SHA256: &str = "1905c797a5f44801baa51d0776c342fdb85b3ca1400d61be78024504698b299a";

/// One scanner or built-in check.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub id: String,
    pub name: String,
    /// Program name; empty for a built-in check.
    pub bin: String,
    /// Arguments. `{src}`, `{out}`, `{db}`, `{rules}` are folders inside the sandbox; `{files:.c,.h}` becomes the
    /// matching files.
    pub argv: Vec<String>,
    /// How the output is read, see [`crate::parse`].
    pub parser: String,
    pub finds: String,
    pub licence: String,
    pub homepage: String,
    /// `none`, `rules` or `advisory-db`: a folder the person must supply because runs have no network.
    pub needs: String,
    /// Exit codes that mean "the tool worked" (many scanners exit 1 when they find something).
    pub ok_exit: Vec<i32>,
    /// The step executes code of the project (build scripts, the kernel): a person must approve it.
    pub runs_project_code: bool,
    pub env: BTreeMap<String, String>,
    /// Smallest audit depth that includes the tool: `quick`, `standard` or `deep`.
    pub depth: String,
}

/// A text pattern that marks a project type.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentMarker {
    pub file: String,
    pub pattern: String,
}

/// One kind of project.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectType {
    pub id: String,
    pub name: String,
    pub group: String,
    /// File names, `*.ext` endings or `folder/name` paths.
    pub files: Vec<String>,
    pub content: Vec<ContentMarker>,
    pub tools: Vec<String>,
    /// Weakest isolation for steps that run the project's code: `process`, `container` or `vm`.
    pub isolation: String,
    /// Questions for the person or model that reviews by reading.
    pub review: Vec<String>,
}

/// One built-in line rule.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    /// File endings, whole file names, or `*`.
    pub exts: Vec<String>,
    pub pattern: String,
    /// When this also matches the line, the rule stays quiet.
    pub unless: String,
    pub cwe: String,
    pub level: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub schema: String,
    pub version: String,
    /// Tools for every project.
    pub always: Vec<String>,
    pub tools: Vec<Tool>,
    pub types: Vec<ProjectType>,
    pub rules: Vec<Rule>,
}

impl Catalog {
    pub fn tool(&self, id: &str) -> Option<&Tool> {
        self.tools.iter().find(|t| t.id == id)
    }
    pub fn project_type(&self, id: &str) -> Option<&ProjectType> {
        self.types.iter().find(|t| t.id == id)
    }
}

static CATALOG: LazyLock<Catalog> = LazyLock::new(|| {
    // The file is compiled in and covered by a test, so a parse failure is a build mistake, not a runtime input.
    serde_json::from_str(CATALOG_JSON).expect("the compiled-in audit catalogue is valid")
});

/// The catalogue.
pub fn catalog() -> &'static Catalog {
    &CATALOG
}

/// A rule with its patterns compiled.
pub struct CompiledRule {
    pub rule: &'static Rule,
    pub pattern: Regex,
    pub unless: Option<Regex>,
}

static RULES: LazyLock<Vec<CompiledRule>> = LazyLock::new(|| {
    catalog()
        .rules
        .iter()
        .map(|rule| CompiledRule {
            rule,
            pattern: Regex::new(&rule.pattern).expect("catalogue rule compiles"),
            unless: (!rule.unless.is_empty())
                .then(|| Regex::new(&rule.unless).expect("catalogue exception compiles")),
        })
        .collect()
});

/// The built-in rules, compiled once.
pub fn compiled_rules() -> &'static [CompiledRule] {
    &RULES
}

/// Whether a file path matches a marker: `*.ext`, `folder/name`, `folder/*` or a plain file name (no case folding).
pub fn name_matches(marker: &str, rel: &str) -> bool {
    let base = rel.rsplit('/').next().unwrap_or(rel);
    if let Some(ext) = marker.strip_prefix('*') {
        return base.len() > ext.len() && base.ends_with(ext);
    }
    if let Some(dir) = marker.strip_suffix("/*") {
        return rel
            .rsplit_once('/')
            .is_some_and(|(d, _)| d == dir || d.ends_with(&format!("/{dir}")));
    }
    if marker.contains('/') {
        return rel == marker || rel.ends_with(&format!("/{marker}"));
    }
    base == marker
}

/// Whether a file belongs to a list of endings or whole names (`.c`, `Dockerfile`, `*`).
pub fn ext_matches(exts: &[String], rel: &str) -> bool {
    let base = rel.rsplit('/').next().unwrap_or(rel);
    exts.iter().any(|e| {
        e == "*"
            || base == e
            || (e.starts_with('.') && base.len() > e.len() && base.ends_with(e.as_str()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn catalogue_bytes_are_the_pinned_ones() {
        assert_eq!(
            crate::sha256_hex(CATALOG_JSON.as_bytes()),
            CATALOG_SHA256,
            "change both repositories together"
        );
    }

    #[test]
    fn catalogue_is_consistent() {
        let c = catalog();
        assert_eq!(c.schema, "nexus-audit-playbooks/v1");
        assert!(c.types.len() >= 50, "{}", c.types.len());
        let tools: BTreeSet<&str> = c.tools.iter().map(|t| t.id.as_str()).collect();
        let types: BTreeSet<&str> = c.types.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(tools.len(), c.tools.len(), "duplicate tool");
        assert_eq!(types.len(), c.types.len(), "duplicate type");
        for id in c.always.iter().chain(c.types.iter().flat_map(|t| &t.tools)) {
            assert!(tools.contains(id.as_str()), "unknown tool {id}");
        }
        for t in &c.types {
            assert!(
                !t.files.is_empty() || !t.content.is_empty(),
                "{} has no marker",
                t.id
            );
            assert!(matches!(
                t.isolation.as_str(),
                "process" | "container" | "vm"
            ));
            assert_eq!(t.review.len(), 3, "{}", t.id);
            for m in &t.content {
                Regex::new(&m.pattern).unwrap_or_else(|e| panic!("{}: {e}", t.id));
            }
        }
        for t in &c.tools {
            assert!(matches!(t.needs.as_str(), "none" | "rules" | "advisory-db"));
            assert!(matches!(t.depth.as_str(), "quick" | "standard" | "deep"));
            // SECURITY: no catalogue command may start a shell (CWE-78).
            assert!(!matches!(
                t.bin.as_str(),
                "sh" | "bash" | "cmd" | "powershell"
            ));
        }
        for r in &c.rules {
            assert!(
                matches!(r.level.as_str(), "error" | "warning" | "note"),
                "{}",
                r.id
            );
            assert!(r.cwe.starts_with("CWE-"), "{}", r.id);
        }
        assert_eq!(compiled_rules().len(), c.rules.len());
    }

    #[test]
    fn markers_match_names_endings_and_folders() {
        assert!(name_matches("Cargo.toml", "a/b/Cargo.toml"));
        assert!(!name_matches("Cargo.toml", "a/xCargo.toml"));
        assert!(name_matches("*.bpf.c", "src/x.bpf.c"));
        assert!(!name_matches("*.c", ".c"));
        assert!(name_matches(
            ".github/workflows/*",
            ".github/workflows/ci.yml"
        ));
        assert!(!name_matches(
            ".github/workflows/*",
            "github/workflows/ci.yml"
        ));
        assert!(name_matches("debian/control", "pkg/debian/control"));
        assert!(ext_matches(
            &["Dockerfile".into(), ".sh".into()],
            "x/Dockerfile"
        ));
        assert!(!ext_matches(&[".sh".into()], "x/push"));
    }
}
