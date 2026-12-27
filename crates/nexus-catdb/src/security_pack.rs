//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
//!
//! File: crates/nexus-catdb/src/security_pack.rs
//!
//! Purpose: NTI-142 — NXDB + CatDB security knowledge pack.
//!          Indexes Kali Linux tool flags, CWE/CVE audit patterns, and language-specific rules into
//!          queryable `PartitionedCatDb` partitions (`security/tools`, `security/cwe`,
//!          `security/languages`) so NEXUS agents select tools and safe CLI flags deterministically
//!          with zero hallucination.
//!
//! Security controls:
//! - Passive-by-default fail-closed selection: `allow_active == false` never unlocks
//!   `ActiveProbe` or `ExploitValidation` tools even when a CWE query mentions them.
//! - Uses parameterized `PartitionedCatDb::teach` and `context_with_routing` (CWE-89, CWE-74).

use nexus_codescan::pentest_catalog::{
    select_tools_for_project, PentestRecommendation, RiskClass, ScopeRequirement, ToolDomain,
    KALI_PENTEST_CATALOG,
};
use serde::Serialize;

use crate::partitions::{PartitionQueryResult, PartitionedCatDb};
use crate::routing::RoutingMode;
use crate::CatDbError;

/// Deterministic CWE audit rule indexed into `security/cwe`.
#[derive(Debug, Clone, Serialize)]
pub struct CweAuditRule {
    pub cwe_id: &'static str,
    pub title: &'static str,
    pub languages: &'static [&'static str],
    pub recommended_tools: &'static [&'static str],
    pub remediation: &'static str,
}

/// Curated CWE-to-Kali-tool audit rules for zero-hallucination triage.
pub const CWE_AUDIT_RULES: &[CweAuditRule] = &[
    CweAuditRule {
        cwe_id: "CWE-89",
        title: "SQL Injection",
        languages: &["sql", "python", "js", "ts", "php", "java", "rust", "go"],
        recommended_tools: &["semgrep", "sqlmap"],
        remediation: "Use parameterized queries / prepared statements; never interpolate untrusted input into SQL.",
    },
    CweAuditRule {
        cwe_id: "CWE-78",
        title: "OS Command Injection",
        languages: &["python", "js", "ts", "php", "go", "rust", "c", "cpp", "shell"],
        recommended_tools: &["semgrep", "bandit"],
        remediation: "Pass argv arrays directly without shell invocation; validate all arguments against allow-lists.",
    },
    CweAuditRule {
        cwe_id: "CWE-798",
        title: "Hardcoded Credentials & Secrets",
        languages: &["rust", "python", "js", "ts", "go", "c", "cpp", "java", "php", "shell"],
        recommended_tools: &["gitleaks", "bandit", "trivy"],
        remediation: "Remove embedded tokens/keys, rotate exposed credentials, and load secrets from the OS key store.",
    },
    CweAuditRule {
        cwe_id: "CWE-295",
        title: "Improper Certificate & TLS Validation",
        languages: &["rust", "python", "js", "ts", "go", "java"],
        recommended_tools: &["testssl", "nmap"],
        remediation: "Enforce TLS 1.2/1.3 with strict certificate and hostname verification; disable weak ciphers.",
    },
    CweAuditRule {
        cwe_id: "CWE-119",
        title: "Memory Corruption / Buffer Bounds",
        languages: &["c", "cpp", "rust", "go"],
        recommended_tools: &["checksec", "radare2", "semgrep"],
        remediation: "Enable RELRO, NX, PIE, stack canaries, and bounds-checked slices; audit unsafe blocks.",
    },
    CweAuditRule {
        cwe_id: "CWE-1104",
        title: "Use of Unmaintained or Vulnerable Third-Party Components",
        languages: &["rust", "python", "js", "ts", "go", "java"],
        recommended_tools: &["cargo-audit", "trivy"],
        remediation: "Upgrade lockfile dependencies to patched versions and verify container base image digests.",
    },
];

/// Summary of passages indexed by [`index_security_knowledge_pack`].
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct SecurityPackStats {
    pub tool_passages: usize,
    pub cwe_passages: usize,
    pub language_passages: usize,
    pub partitions_created: usize,
}

fn domain_label(d: ToolDomain) -> &'static str {
    match d {
        ToolDomain::StaticSourceAudit => "static_source_audit",
        ToolDomain::DependencyAndSecretScan => "dependency_secret_scan",
        ToolDomain::WebAndApiPentest => "web_api_pentest",
        ToolDomain::NetworkAndProtocolScan => "network_protocol_scan",
        ToolDomain::BinaryAndReverseEngineering => "binary_reverse_engineering",
        ToolDomain::ContainerAndInfraAudit => "container_infra_audit",
    }
}

fn risk_label(r: RiskClass) -> &'static str {
    match r {
        RiskClass::PassiveAudit => "passive_audit",
        RiskClass::ActiveProbe => "active_probe",
        RiskClass::ExploitValidation => "exploit_validation",
    }
}

fn scope_label(s: ScopeRequirement) -> &'static str {
    match s {
        ScopeRequirement::LocalProjectOnly => "local_project_only",
        ScopeRequirement::LoopbackOrSandbox => "loopback_or_sandbox",
        ScopeRequirement::ExplicitAuthorizedTarget => "explicit_authorized_target",
    }
}

/// Indexes Kali tool flags, CWE/CVE audit patterns, and language rules into queryable
/// `PartitionedCatDb` partitions (`security/tools`, `security/cwe`, `security/languages`).
pub fn index_security_knowledge_pack(
    store: &mut PartitionedCatDb,
) -> Result<SecurityPackStats, CatDbError> {
    let mut stats = SecurityPackStats::default();

    for prefix in ["security/tools", "security/cwe", "security/languages"] {
        let existing = store.partitions()?;
        if !existing.iter().any(|p| p.category_prefix == prefix) {
            store.create_partition(prefix, false)?;
            stats.partitions_created += 1;
        }
    }

    for tool in KALI_PENTEST_CATALOG {
        let flags = tool.safe_flags.join(" ");
        let cwes = tool.cwe_patterns.join(", ");
        let langs = if tool.languages.is_empty() {
            "agnostic".to_string()
        } else {
            tool.languages.join(", ")
        };
        let archs = if tool.architectures.is_empty() {
            "source".to_string()
        } else {
            tool.architectures.join(", ")
        };
        let text = format!(
            "tool_id: {id} binary: {bin} kali_package: {pkg} domain: {dom} risk: {risk} scope: {scope}. \
             languages: {langs}. architectures: {archs}. cwe_patterns: {cwes}. \
             safe_flags: {flags}. summary: {sum} use_case: {uc}",
            id = tool.id,
            bin = tool.binary,
            pkg = tool.kali_package,
            dom = domain_label(tool.domain),
            risk = risk_label(tool.risk),
            scope = scope_label(tool.scope),
            sum = tool.summary,
            uc = tool.strategic_use_case,
        );
        let cat = format!("security/tools/{}", tool.id);
        let src = format!("kali:{}", tool.id);
        store.teach(&cat, &text, &src)?;
        stats.tool_passages += 1;

        for lang in tool.languages {
            let ltext = format!(
                "language: {lang} audit_tool: {id} binary: {bin} risk: {risk} safe_flags: {flags} cwe_patterns: {cwes}",
                id = tool.id,
                bin = tool.binary,
                risk = risk_label(tool.risk),
            );
            let lcat = format!("security/languages/{lang}");
            store.teach(&lcat, &ltext, &src)?;
            stats.language_passages += 1;
        }
    }

    for rule in CWE_AUDIT_RULES {
        let cwe_slug = rule.cwe_id.to_ascii_lowercase().replace('-', "_");
        let text = format!(
            "{id} {title}. languages: {langs}. recommended_tools: {tools}. remediation: {rem}",
            id = rule.cwe_id,
            title = rule.title,
            langs = rule.languages.join(", "),
            tools = rule.recommended_tools.join(", "),
            rem = rule.remediation,
        );
        let cat = format!("security/cwe/{cwe_slug}");
        let src = format!("cwe:{}", rule.cwe_id);
        store.teach(&cat, &text, &src)?;
        stats.cwe_passages += 1;
    }

    Ok(stats)
}

/// Queries the partitioned security knowledge pack using `RoutingMode::Top2`.
pub fn query_security_knowledge_pack(
    store: &mut PartitionedCatDb,
    query: &str,
    k: usize,
) -> Result<PartitionQueryResult, CatDbError> {
    store.context_with_routing(query, k, 4096, RoutingMode::Top2)
}

/// Result of grounded tool selection combining `PartitionedCatDb` retrieval with
/// deterministic `select_tools_for_project` policy gating.
#[derive(Debug, Clone, Serialize)]
pub struct GroundedToolSelection {
    pub recommendations: Vec<PentestRecommendation>,
    pub knowledge_passages: Vec<String>,
    pub partitions_touched: Vec<String>,
}

/// Selects Kali/security tools grounded in the NXDB/CatDB security knowledge pack.
///
/// Queries the partitioned store for `languages`, `architectures`, and optional `cwe_hint`,
/// then runs [`select_tools_for_project`] with fail-closed `allow_active` gating so active
/// probes never execute without explicit approval.
pub fn select_tools_grounded(
    store: &mut PartitionedCatDb,
    languages: &[&str],
    architectures: &[&str],
    cwe_hint: Option<&str>,
    allow_active: bool,
) -> Result<GroundedToolSelection, CatDbError> {
    let mut query_parts: Vec<String> = Vec::new();
    for l in languages {
        query_parts.push((*l).to_string());
    }
    for a in architectures {
        query_parts.push((*a).to_string());
    }
    if let Some(cwe) = cwe_hint {
        query_parts.push(cwe.to_string());
    }
    let query = if query_parts.is_empty() {
        "security audit".to_string()
    } else {
        query_parts.join(" ")
    };

    let qr = query_security_knowledge_pack(store, &query, 6)?;
    let recommendations = select_tools_for_project(languages, architectures, allow_active);
    let knowledge_passages = qr.passages.into_iter().map(|p| p.text).collect();

    Ok(GroundedToolSelection {
        recommendations,
        knowledge_passages,
        partitions_touched: qr.partitions_touched,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::partitions::PartitionConfig;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        let pid = std::process::id();
        p.push(format!("nexus_catdb_secpack_{name}_{pid}"));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create temp dir");
        p
    }

    #[test]
    fn nti142_security_pack_indexes_and_grounds_benchmark_fixtures() {
        let dir = temp_dir("bench");
        let mut store = PartitionedCatDb::open(&dir, PartitionConfig::default()).expect("open");

        let stats = index_security_knowledge_pack(&mut store).expect("index pack");
        assert_eq!(stats.partitions_created, 3);
        assert_eq!(stats.tool_passages, KALI_PENTEST_CATALOG.len());
        assert_eq!(stats.cwe_passages, CWE_AUDIT_RULES.len());
        assert!(stats.language_passages > 10);

        // Fixture 1: Python web app with SQLi concern (passive default must exclude sqlmap)
        let py_passive =
            select_tools_grounded(&mut store, &["python"], &["http"], Some("CWE-89"), false)
                .expect("grounded python passive");
        let ids_passive: Vec<&str> = py_passive
            .recommendations
            .iter()
            .map(|r| r.tool.id)
            .collect();
        assert!(ids_passive.contains(&"semgrep"));
        assert!(ids_passive.contains(&"bandit"));
        assert!(!ids_passive.contains(&"sqlmap"));
        assert!(!py_passive.knowledge_passages.is_empty());
        assert!(!py_passive.partitions_touched.is_empty());

        // Fixture 1b: With allow_active = true, sqlmap is included with requires_approval = true
        let py_active =
            select_tools_grounded(&mut store, &["python"], &["http"], Some("CWE-89"), true)
                .expect("grounded python active");
        let sqlmap_rec = py_active
            .recommendations
            .iter()
            .find(|r| r.tool.id == "sqlmap")
            .expect("sqlmap present when active");
        assert!(sqlmap_rec.requires_approval);
        assert!(sqlmap_rec.tool.safe_flags.contains(&"--batch"));
        assert!(sqlmap_rec.tool.cwe_patterns.contains(&"CWE-89"));

        // Fixture 2: Rust + Docker container build -> cargo-audit, gitleaks, trivy
        let rust_docker =
            select_tools_grounded(&mut store, &["rust"], &["docker"], Some("CWE-1104"), false)
                .expect("grounded rust docker");
        let rust_ids: Vec<&str> = rust_docker
            .recommendations
            .iter()
            .map(|r| r.tool.id)
            .collect();
        assert!(rust_ids.contains(&"cargo-audit"));
        assert!(rust_ids.contains(&"trivy"));
        assert!(rust_ids.contains(&"gitleaks"));

        // Fixture 3: Direct CWE-295 TLS query retrieves testssl / TLS guidance
        let tls_q = query_security_knowledge_pack(&mut store, "CWE-295 TLS certificate", 4)
            .expect("query CWE-295");
        assert!(tls_q
            .passages
            .iter()
            .any(|p| p.text.contains("testssl") || p.text.contains("CWE-295")));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
