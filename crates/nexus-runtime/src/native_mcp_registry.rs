// =============================================================================
// File: crates/nexus-runtime/src/native_mcp_registry.rs
// Purpose: NMCP-02 (U37) — toggleable `nexus-native-mcp-tools` catalog,
//          OS/license/risk/sandbox policy gate, `CCR-2` precedence resolver,
//          and deferred `mcp.search_tools` anti-token-bloat loader derived
//          from the 54-repo reference catalog (`mcp-reference-catalog.json`).
// Inputs/Outputs: Pure in-memory policy validation and bounded search over
//                 static tool metadata; performs NO subprocess spawning, NO
//                 network calls, and NO filesystem access.
// Trust Boundaries: User/CLI toggle overrides, untrusted search queries,
//                   restricted-license reference entries (`GPLv3`/`AGPL-3.0`/
//                   `FSL-1.1`/`MPL-2.0`), and host OS mismatch.
// Security Controls:
//   - CCR-2 / OWASP LLM06 / NIST AC-3, CM-7: deny-by-default (every pack
//     defaults to `enabled = false`); `flag > setting > default` precedence.
//   - CCR-6 / CWE-94: high/critical or sandbox-required packs reject
//     `SandboxBoundary::HostUnisolated`.
//   - License isolation: GPLv3, AGPL-3.0, FSL-1.1, and MPL-2.0 references
//     never allow in-process linking (`LicenseIsolationDenied`).
//   - CWE-400: query length, result count (`MAX_SEARCH_RESULTS = 5`), and
//     turn-0 catalog token budget (`TURN0_TOKEN_BUDGET = 500`) are capped.
// Dependencies: `serde`, `thiserror`, `crate::cad_3d_interchange::SandboxBoundary`
//               (zero new crates; zero third-party source vendored).
// =============================================================================

//! Toggleable native MCP tool registry and deferred discovery (`NMCP-02`, `U37`).

use crate::cad_3d_interchange::SandboxBoundary;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Hard cap on deferred `mcp.search_tools` query characters (`CWE-400`).
pub const MAX_SEARCH_QUERY_CHARS: usize = 200;
/// Hard cap on full tool schemas injected into a single turn (`NMCP-02` anti-bloat).
pub const MAX_SEARCH_RESULTS: usize = 5;
/// Target turn-0 overhead budget in estimated tokens (compact index vs. 15K-50K eager).
pub const TURN0_TOKEN_BUDGET: usize = 500;

/// Target operating system for OS-specific MCP packs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpOsTarget {
    Any,
    Windows,
    Linux,
    MacOs,
}

impl McpOsTarget {
    /// Returns `true` when this pack may run on `host_os`.
    pub fn matches_host(self, host_os: Self) -> bool {
        self == Self::Any || self == host_os
    }
}

/// Risk tier shown to users in Settings toggles (`CCR-2`, `OWASP LLM06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpRiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl McpRiskLevel {
    /// High and critical packs require explicit risk acknowledgment before enabling.
    pub fn requires_risk_ack(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }
}

/// License isolation class verified against the cloned reference `LICENSE` files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpLicenseClass {
    /// Permissive (MIT / Apache-2.0 / BSD-3-Clause) — clean-room native port allowed.
    Permissive,
    /// Copyleft CLI subprocess boundary only (e.g. GPLv2/GPLv3/LGPL tools).
    CopyleftSubprocessOnly,
    /// Non-permissive / non-OSI reference only (AGPL-3.0, FSL-1.1, MPL-2.0, unverified).
    RestrictedReferenceOnly,
}

/// Candidate runtime family to benchmark under `NMCP-03` (Abrash rule: measure cold & warm).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpRuntimeKind {
    RustNative,
    TypeScriptStdio,
    PythonStdio,
    GoStdio,
    ArmsLengthCli,
}

/// Functional category mirroring the 54-repo `mcp-reference-catalog.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpToolCategory {
    SdkCore,
    RegistryMeta,
    OsControl,
    DocsContext,
    CodeIntel,
    DocsConvert,
    Diagrams,
    Security,
    SandboxExec,
    CloudIac,
    Infra,
    Observability,
    Data,
    MemoryVector,
    Productivity,
    SearchScience,
    Scraping,
    Browser,
    Design,
    IotMobile,
    Swarm,
    Cad3D,
    GameDev,
}

/// Static descriptor for one toggleable native/adapter MCP pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NativeMcpToolEntry {
    pub id: &'static str,
    pub name: &'static str,
    pub category: McpToolCategory,
    pub summary: &'static str,
    pub os_target: McpOsTarget,
    pub runtime: McpRuntimeKind,
    pub license: McpLicenseClass,
    pub license_label: &'static str,
    pub risk: McpRiskLevel,
    pub requires_sandbox: bool,
    /// Always `false` in the shipping catalog (`CCR-2` deny-by-default).
    pub default_enabled: bool,
    /// Approximate eager JSON-schema tokens avoided when using deferred search.
    pub eager_schema_tokens: usize,
    pub keywords: &'static [&'static str],
    pub reference_repo: &'static str,
}

impl NativeMcpToolEntry {
    /// Returns `true` only when linking or porting directly in-process is permitted.
    pub fn in_process_allowed(&self) -> bool {
        matches!(self.license, McpLicenseClass::Permissive)
    }
}

/// Per-pack user setting stored in desktop configuration (`CCR-2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToggleState {
    pub enabled: bool,
    #[serde(default)]
    pub risk_acknowledged: bool,
    pub sandbox: SandboxBoundary,
    #[serde(default)]
    pub network_allowed: bool,
    #[serde(default)]
    pub request_in_process_link: bool,
}

impl Default for McpToggleState {
    fn default() -> Self {
        Self {
            enabled: false,
            risk_acknowledged: false,
            sandbox: SandboxBoundary::Bubblewrap,
            network_allowed: false,
            request_in_process_link: false,
        }
    }
}

/// User-configured toggle map (`pack_id -> state`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeMcpSettings {
    #[serde(default)]
    pub toggles: BTreeMap<String, McpToggleState>,
}

/// Proof of a policy-checked MCP activation (never spawns a process).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidatedMcpActivation {
    pub id: String,
    pub category: McpToolCategory,
    pub runtime: McpRuntimeKind,
    pub sandbox: SandboxBoundary,
    pub network_allowed: bool,
    pub arms_length_only: bool,
}

/// Compact per-category count emitted at turn 0 instead of full tool JSON schemas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CategoryDigest {
    pub category: McpToolCategory,
    pub total: usize,
    pub enabled: usize,
}

/// Turn-0 catalog digest enforcing `TURN0_TOKEN_BUDGET`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Turn0CatalogSummary {
    pub total_packs: usize,
    pub enabled_packs: usize,
    pub categories: Vec<CategoryDigest>,
    pub estimated_turn0_tokens: usize,
    pub estimated_eager_tokens: usize,
    pub token_budget: usize,
    pub within_budget: bool,
}

/// Bounded result of deferred `mcp.search_tools(query)` lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct McpSearchResult {
    pub query: String,
    pub matches: Vec<&'static NativeMcpToolEntry>,
    pub total_matched: usize,
    pub truncated: bool,
    pub estimated_loaded_tokens: usize,
    pub estimated_eager_tokens: usize,
    pub saved_tokens: usize,
}

/// Fail-closed policy errors for `NMCP-02`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NativeMcpError {
    #[error("unknown MCP pack id `{0}`")]
    UnknownPack(String),
    #[error("MCP pack `{id}` requires OS `{required:?}`, host is `{host:?}`")]
    OsMismatch {
        id: String,
        required: McpOsTarget,
        host: McpOsTarget,
    },
    #[error("MCP pack `{0}` requires explicit risk acknowledgment before enabling")]
    RiskNotAcknowledged(String),
    #[error("MCP pack `{0}` requires an isolated sandbox boundary (CCR-6)")]
    SandboxRequired(String),
    #[error(
        "MCP pack `{id}` carries restricted license `{license}` and cannot be linked in-process"
    )]
    LicenseIsolationDenied { id: String, license: String },
    #[error("search query exceeds {MAX_SEARCH_QUERY_CHARS} characters")]
    QueryTooLong,
    #[error("search query contains control characters")]
    QueryControlChars,
    #[error("max_results must be between 1 and {MAX_SEARCH_RESULTS}")]
    InvalidResultLimit,
}

/// Static curated pack catalog derived from `mcp-reference-catalog.json` (54 cloned repos).
static CATALOG: &[NativeMcpToolEntry] = &[
    NativeMcpToolEntry {
        id: "core-fs",
        name: "Core Filesystem (allow-list)",
        category: McpToolCategory::SdkCore,
        summary: "Read/search/edit allow-listed workspace folders with CWE-22 guards.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::RustNative,
        license: McpLicenseClass::Permissive,
        license_label: "Apache-2.0/MIT",
        risk: McpRiskLevel::Medium,
        requires_sandbox: false,
        default_enabled: false,
        eager_schema_tokens: 780,
        keywords: &["file", "filesystem", "read", "write", "workspace", "fs"],
        reference_repo: "modelcontextprotocol/servers",
    },
    NativeMcpToolEntry {
        id: "core-git-github",
        name: "Git & GitHub API Adapter",
        category: McpToolCategory::SdkCore,
        summary: "Inspect diffs, PRs, issues, and CI runs via scoped tokens.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::GoStdio,
        license: McpLicenseClass::Permissive,
        license_label: "MIT",
        risk: McpRiskLevel::Medium,
        requires_sandbox: false,
        default_enabled: false,
        eager_schema_tokens: 1120,
        keywords: &["git", "github", "pr", "issue", "diff", "actions"],
        reference_repo: "github/github-mcp-server",
    },
    NativeMcpToolEntry {
        id: "registry-discover",
        name: "MCP Registry Indexer",
        category: McpToolCategory::RegistryMeta,
        summary: "Search curated MCP registry manifests offline before installing.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::RustNative,
        license: McpLicenseClass::Permissive,
        license_label: "Apache-2.0/MIT",
        risk: McpRiskLevel::Low,
        requires_sandbox: false,
        default_enabled: false,
        eager_schema_tokens: 420,
        keywords: &["registry", "catalog", "discover", "awesome", "manifest"],
        reference_repo: "modelcontextprotocol/registry",
    },
    NativeMcpToolEntry {
        id: "os-exec-commander",
        name: "Cross-OS Command Runner",
        category: McpToolCategory::OsControl,
        summary: "Bounded argv command runner and file search across desktop OSes.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::RustNative,
        license: McpLicenseClass::Permissive,
        license_label: "MIT",
        risk: McpRiskLevel::Critical,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 960,
        keywords: &["shell", "exec", "command", "terminal", "ripgrep", "process"],
        reference_repo: "wonderwhy-er/DesktopCommanderMCP",
    },
    NativeMcpToolEntry {
        id: "os-control-windows",
        name: "Windows UIA Control",
        category: McpToolCategory::OsControl,
        summary: "Accessibility-first Windows UI Automation with kill-switch hotkey.",
        os_target: McpOsTarget::Windows,
        runtime: McpRuntimeKind::RustNative,
        license: McpLicenseClass::Permissive,
        license_label: "MIT/Apache-2.0",
        risk: McpRiskLevel::Critical,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 890,
        keywords: &["windows", "uia", "desktop", "mouse", "keyboard", "remote"],
        reference_repo: "munim-computer-use",
    },
    NativeMcpToolEntry {
        id: "os-control-linux",
        name: "Linux AT-SPI2 / Wayland Control",
        category: McpToolCategory::OsControl,
        summary: "Semantic AT-SPI2 desktop inspection and consented input on Linux.",
        os_target: McpOsTarget::Linux,
        runtime: McpRuntimeKind::RustNative,
        license: McpLicenseClass::Permissive,
        license_label: "MIT/Apache-2.0",
        risk: McpRiskLevel::Critical,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 860,
        keywords: &["linux", "wayland", "x11", "at-spi", "desktop", "remote"],
        reference_repo: "linux-desktop-mcp",
    },
    NativeMcpToolEntry {
        id: "os-control-macos",
        name: "macOS AX / Automator Control",
        category: McpToolCategory::OsControl,
        summary: "Accessibility & TCC-gated automation adapter for macOS.",
        os_target: McpOsTarget::MacOs,
        runtime: McpRuntimeKind::TypeScriptStdio,
        license: McpLicenseClass::Permissive,
        license_label: "MIT",
        risk: McpRiskLevel::Critical,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 810,
        keywords: &["macos", "applescript", "jxa", "ax", "tcc", "desktop"],
        reference_repo: "macos-automator-mcp",
    },
    NativeMcpToolEntry {
        id: "docs-context7",
        name: "Version-Exact Library Docs",
        category: McpToolCategory::DocsContext,
        summary: "Retrieve pinned framework/API docs to cut hallucinated calls.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::TypeScriptStdio,
        license: McpLicenseClass::Permissive,
        license_label: "MIT",
        risk: McpRiskLevel::Low,
        requires_sandbox: false,
        default_enabled: false,
        eager_schema_tokens: 460,
        keywords: &["docs", "library", "api", "context7", "version", "sdk"],
        reference_repo: "upstash/context7",
    },
    NativeMcpToolEntry {
        id: "code-intel-pack",
        name: "Repo Packer & Symbol Graph",
        category: McpToolCategory::CodeIntel,
        summary: "Token-budgeted repository packing and semantic symbol lookup.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::RustNative,
        license: McpLicenseClass::Permissive,
        license_label: "MIT",
        risk: McpRiskLevel::Low,
        requires_sandbox: false,
        default_enabled: false,
        eager_schema_tokens: 680,
        keywords: &["lsp", "ast", "repomix", "pack", "symbol", "graph"],
        reference_repo: "yamadashy/repomix",
    },
    NativeMcpToolEntry {
        id: "docs-convert-md",
        name: "Document-to-Markdown Converter",
        category: McpToolCategory::DocsConvert,
        summary: "Convert PDF/DOCX/XLSX/PPTX into compact Markdown inside sandbox.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::ArmsLengthCli,
        license: McpLicenseClass::Permissive,
        license_label: "MIT",
        risk: McpRiskLevel::Medium,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 520,
        keywords: &["pdf", "docx", "xlsx", "pptx", "markdown", "markitdown"],
        reference_repo: "microsoft/markitdown",
    },
    NativeMcpToolEntry {
        id: "diagrams-excalidraw",
        name: "Architecture Diagram Builder",
        category: McpToolCategory::Diagrams,
        summary: "Generate editable Excalidraw/SVG architecture sketches.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::TypeScriptStdio,
        license: McpLicenseClass::Permissive,
        license_label: "MIT",
        risk: McpRiskLevel::Low,
        requires_sandbox: false,
        default_enabled: false,
        eager_schema_tokens: 540,
        keywords: &["diagram", "excalidraw", "flowchart", "svg", "sketch"],
        reference_repo: "yctimlin/mcp_excalidraw",
    },
    NativeMcpToolEntry {
        id: "security-semgrep",
        name: "Static Analysis Scanner (Semgrep)",
        category: McpToolCategory::Security,
        summary: "Run allow-listed SAST rules inside sandbox for audit loops.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::PythonStdio,
        license: McpLicenseClass::Permissive,
        license_label: "MIT",
        risk: McpRiskLevel::High,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 640,
        keywords: &["security", "semgrep", "sast", "audit", "cwe", "scan"],
        reference_repo: "semgrep/mcp",
    },
    NativeMcpToolEntry {
        id: "sandbox-exec-e2b",
        name: "Isolated Sandbox Exec",
        category: McpToolCategory::SandboxExec,
        summary: "OpenSandbox-compatible ephemeral exec & file transfer (CCR-6).",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::RustNative,
        license: McpLicenseClass::Permissive,
        license_label: "Apache-2.0",
        risk: McpRiskLevel::High,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 720,
        keywords: &["sandbox", "microvm", "e2b", "container", "repl", "exec"],
        reference_repo: "e2b-dev/mcp-server",
    },
    NativeMcpToolEntry {
        id: "cloud-terraform-ref",
        name: "Terraform Schema Reference (MPL-2.0)",
        category: McpToolCategory::CloudIac,
        summary: "Arm's-length HCL schema lookup; never linked into MIT/Apache crates.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::ArmsLengthCli,
        license: McpLicenseClass::RestrictedReferenceOnly,
        license_label: "MPL-2.0",
        risk: McpRiskLevel::High,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 690,
        keywords: &["terraform", "iac", "cloud", "hcl", "schema"],
        reference_repo: "hashicorp/terraform-mcp-server",
    },
    NativeMcpToolEntry {
        id: "infra-containers-ro",
        name: "Docker/Podman Socket (GPLv3 Ref)",
        category: McpToolCategory::Infra,
        summary: "Reference-only GPLv3; Nexus implements native rootless socket API.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::ArmsLengthCli,
        license: McpLicenseClass::CopyleftSubprocessOnly,
        license_label: "GPLv3",
        risk: McpRiskLevel::High,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 740,
        keywords: &["docker", "podman", "container", "compose", "infra"],
        reference_repo: "ckreiling/mcp-server-docker",
    },
    NativeMcpToolEntry {
        id: "infra-kubernetes-ro",
        name: "Kubernetes Read-Only Inspector",
        category: McpToolCategory::Infra,
        summary: "Read-only-first K8s/OpenShift resource inspection.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::GoStdio,
        license: McpLicenseClass::Permissive,
        license_label: "Apache-2.0",
        risk: McpRiskLevel::High,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 830,
        keywords: &["kubernetes", "k8s", "pods", "cluster", "openshift"],
        reference_repo: "containers/kubernetes-mcp-server",
    },
    NativeMcpToolEntry {
        id: "obs-grafana-ro",
        name: "Grafana Metrics & Logs (RO)",
        category: McpToolCategory::Observability,
        summary: "Query dashboards, alerts, and Prometheus metrics read-only.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::GoStdio,
        license: McpLicenseClass::Permissive,
        license_label: "Apache-2.0",
        risk: McpRiskLevel::Medium,
        requires_sandbox: false,
        default_enabled: false,
        eager_schema_tokens: 610,
        keywords: &["grafana", "metrics", "logs", "alerts", "prometheus"],
        reference_repo: "grafana/mcp-grafana",
    },
    NativeMcpToolEntry {
        id: "obs-sentry-ref",
        name: "Sentry Error Triage (FSL-1.1 Ref)",
        category: McpToolCategory::Observability,
        summary: "Non-OSI FSL-1.1 design reference only; do not copy code.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::ArmsLengthCli,
        license: McpLicenseClass::RestrictedReferenceOnly,
        license_label: "FSL-1.1-Apache-2.0",
        risk: McpRiskLevel::Medium,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 580,
        keywords: &["sentry", "trace", "error", "triage", "observability"],
        reference_repo: "getsentry/sentry-mcp",
    },
    NativeMcpToolEntry {
        id: "data-sql-readonly",
        name: "Read-Only SQL / DuckDB",
        category: McpToolCategory::Data,
        summary: "Schema inspection & bounded SELECT queries (nexus-database aligned).",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::RustNative,
        license: McpLicenseClass::Permissive,
        license_label: "MIT",
        risk: McpRiskLevel::Medium,
        requires_sandbox: false,
        default_enabled: false,
        eager_schema_tokens: 560,
        keywords: &["sql", "duckdb", "motherduck", "query", "analytics", "data"],
        reference_repo: "motherduckdb/mcp-server-motherduck",
    },
    NativeMcpToolEntry {
        id: "data-jupyter-sandbox",
        name: "Sandboxed Jupyter Kernel",
        category: McpToolCategory::Data,
        summary: "Execute notebook cells strictly inside isolated sandbox (CCR-6).",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::PythonStdio,
        license: McpLicenseClass::Permissive,
        license_label: "BSD-3-Clause",
        risk: McpRiskLevel::High,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 620,
        keywords: &["jupyter", "notebook", "python", "data", "analysis"],
        reference_repo: "datalayer/jupyter-mcp-server",
    },
    NativeMcpToolEntry {
        id: "memory-basic-ref",
        name: "Markdown Memory (AGPL-3.0 Ref)",
        category: McpToolCategory::MemoryVector,
        summary: "Reference-only AGPL-3.0; Nexus uses native nexus-catdb memory.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::ArmsLengthCli,
        license: McpLicenseClass::RestrictedReferenceOnly,
        license_label: "AGPL-3.0",
        risk: McpRiskLevel::Low,
        requires_sandbox: false,
        default_enabled: false,
        eager_schema_tokens: 510,
        keywords: &["memory", "knowledge", "markdown", "notes", "graph"],
        reference_repo: "basicmachines-co/basic-memory",
    },
    NativeMcpToolEntry {
        id: "memory-vector-qdrant",
        name: "Vector Memory Adapter (Qdrant)",
        category: McpToolCategory::MemoryVector,
        summary: "Semantic store/recall adapter with tenant namespace scoping.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::RustNative,
        license: McpLicenseClass::Permissive,
        license_label: "Apache-2.0",
        risk: McpRiskLevel::Low,
        requires_sandbox: false,
        default_enabled: false,
        eager_schema_tokens: 470,
        keywords: &["vector", "qdrant", "embedding", "memory", "recall"],
        reference_repo: "qdrant/mcp-server-qdrant",
    },
    NativeMcpToolEntry {
        id: "productivity-obsidian",
        name: "Local Markdown Vault",
        category: McpToolCategory::Productivity,
        summary: "Search/edit allow-listed Obsidian vault folders locally.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::RustNative,
        license: McpLicenseClass::Permissive,
        license_label: "MIT",
        risk: McpRiskLevel::Medium,
        requires_sandbox: false,
        default_enabled: false,
        eager_schema_tokens: 480,
        keywords: &["obsidian", "notes", "vault", "markdown", "productivity"],
        reference_repo: "MarkusPfundstein/mcp-obsidian",
    },
    NativeMcpToolEntry {
        id: "search-arxiv-searxng",
        name: "Academic & Self-Hosted Search",
        category: McpToolCategory::SearchScience,
        summary: "SSRF-guarded arXiv preprint and local SearXNG web lookup.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::RustNative,
        license: McpLicenseClass::Permissive,
        license_label: "Apache-2.0/MIT",
        risk: McpRiskLevel::Low,
        requires_sandbox: false,
        default_enabled: false,
        eager_schema_tokens: 510,
        keywords: &["arxiv", "paper", "search", "searxng", "science", "web"],
        reference_repo: "blazickjp/arxiv-mcp-server",
    },
    NativeMcpToolEntry {
        id: "scraping-firecrawl",
        name: "SSRF-Guarded HTML Crawler",
        category: McpToolCategory::Scraping,
        summary: "Clean HTML-to-Markdown crawler with strict CWE-918 IP blocks.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::RustNative,
        license: McpLicenseClass::Permissive,
        license_label: "MIT",
        risk: McpRiskLevel::High,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 650,
        keywords: &["scrape", "crawl", "html", "markdown", "firecrawl"],
        reference_repo: "firecrawl/firecrawl-mcp-server",
    },
    NativeMcpToolEntry {
        id: "browser-playwright",
        name: "Sandboxed Browser Worker",
        category: McpToolCategory::Browser,
        summary: "Headless browser automation with zero host cookies by default.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::TypeScriptStdio,
        license: McpLicenseClass::Permissive,
        license_label: "Apache-2.0",
        risk: McpRiskLevel::High,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 920,
        keywords: &["browser", "playwright", "cdp", "devtools", "web"],
        reference_repo: "microsoft/playwright-mcp",
    },
    NativeMcpToolEntry {
        id: "design-figma-context",
        name: "Design Tokens & Layout Reader",
        category: McpToolCategory::Design,
        summary: "Read-only Figma frames & style tokens via vault key.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::TypeScriptStdio,
        license: McpLicenseClass::Permissive,
        license_label: "MIT",
        risk: McpRiskLevel::Low,
        requires_sandbox: false,
        default_enabled: false,
        eager_schema_tokens: 460,
        keywords: &["figma", "design", "ui", "tokens", "layout"],
        reference_repo: "GLips/Figma-Context-MCP",
    },
    NativeMcpToolEntry {
        id: "iot-home-assistant",
        name: "Home Assistant & Mobile Device",
        category: McpToolCategory::IotMobile,
        summary: "Opt-in local device/smart-home control requiring write confirmation.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::PythonStdio,
        license: McpLicenseClass::Permissive,
        license_label: "MIT/Apache-2.0",
        risk: McpRiskLevel::Critical,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 680,
        keywords: &["iot", "home", "assistant", "mobile", "android", "ios"],
        reference_repo: "voska/hass-mcp",
    },
    NativeMcpToolEntry {
        id: "swarm-coordinator",
        name: "Swarm Task Board Bridge",
        category: McpToolCategory::Swarm,
        summary: "Coordinates WFR-5/6 workers over bounded peer task boards.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::RustNative,
        license: McpLicenseClass::Permissive,
        license_label: "MIT",
        risk: McpRiskLevel::Medium,
        requires_sandbox: false,
        default_enabled: false,
        eager_schema_tokens: 590,
        keywords: &["swarm", "agents", "workflow", "p2p", "board"],
        reference_repo: "stiege/swarm-mcp",
    },
    NativeMcpToolEntry {
        id: "cad-3dcraft-rust",
        name: "Pure-Rust B-Rep CAD (3dcraft)",
        category: McpToolCategory::Cad3D,
        summary: "Parametric B-Rep solids, STEP/DXF export, and sketch constraints.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::RustNative,
        license: McpLicenseClass::Permissive,
        license_label: "MIT",
        risk: McpRiskLevel::Medium,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 840,
        keywords: &["cad", "step", "dxf", "brep", "3d", "3dcraft", "blueprint"],
        reference_repo: "johancoppens/3dcraft",
    },
    NativeMcpToolEntry {
        id: "cad-blender-cli",
        name: "Blender Headless CLI (GPLv3 Ref)",
        category: McpToolCategory::Cad3D,
        summary: "Strictly arm's-length `blender --background --factory-startup`.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::ArmsLengthCli,
        license: McpLicenseClass::CopyleftSubprocessOnly,
        license_label: "GPLv3",
        risk: McpRiskLevel::High,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 770,
        keywords: &["blender", "bpy", "3d", "render", "rig", "geometry-nodes"],
        reference_repo: "ahujasid/blender-mcp",
    },
    NativeMcpToolEntry {
        id: "gamedev-unreal-ue5",
        name: "Unreal Engine 5 Blueprint Bridge",
        category: McpToolCategory::GameDev,
        summary: "Opt-in UE5 Blueprint, PCG, Material, and Level Remote Control.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::TypeScriptStdio,
        license: McpLicenseClass::Permissive,
        license_label: "MIT",
        risk: McpRiskLevel::High,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 1080,
        keywords: &["unreal", "ue5", "blueprint", "pcg", "gamedev", "nanite"],
        reference_repo: "ChiR24/Unreal_mcp",
    },
    NativeMcpToolEntry {
        id: "gamedev-unity-godot",
        name: "Unity 6 & Godot 4 Editor Bridge",
        category: McpToolCategory::GameDev,
        summary: "Scene trees, prefabs, C#/GDScript editing, and headless checks.",
        os_target: McpOsTarget::Any,
        runtime: McpRuntimeKind::TypeScriptStdio,
        license: McpLicenseClass::Permissive,
        license_label: "MIT/Apache-2.0",
        risk: McpRiskLevel::High,
        requires_sandbox: true,
        default_enabled: false,
        eager_schema_tokens: 880,
        keywords: &["unity", "godot", "gamedev", "scene", "prefab", "gdscript"],
        reference_repo: "Coding-Solo/godot-mcp",
    },
];

/// Returns the static curated native MCP pack catalog.
pub fn default_native_mcp_catalog() -> &'static [NativeMcpToolEntry] {
    CATALOG
}

/// Resolves a single boolean toggle under `CCR-2` precedence: `CLI flag > Setting > Default (false)`.
pub fn resolve_toggle_precedence(cli_flag: Option<bool>, setting: Option<bool>) -> bool {
    cli_flag.or(setting).unwrap_or(false)
}

/// Validates enabling a single MCP pack fail-closed without spawning any process.
pub fn validate_enable_request(
    pack_id: &str,
    toggle: &McpToggleState,
    host_os: McpOsTarget,
) -> Result<ValidatedMcpActivation, NativeMcpError> {
    let entry = CATALOG
        .iter()
        .find(|e| e.id == pack_id)
        .ok_or_else(|| NativeMcpError::UnknownPack(pack_id.to_string()))?;

    if !entry.os_target.matches_host(host_os) {
        return Err(NativeMcpError::OsMismatch {
            id: entry.id.to_string(),
            required: entry.os_target,
            host: host_os,
        });
    }

    // SECURITY: never allow GPLv3 / AGPL-3.0 / FSL-1.1 / MPL-2.0 references to link in-process.
    if toggle.request_in_process_link && !entry.in_process_allowed() {
        return Err(NativeMcpError::LicenseIsolationDenied {
            id: entry.id.to_string(),
            license: entry.license_label.to_string(),
        });
    }

    if entry.risk.requires_risk_ack() && !toggle.risk_acknowledged {
        return Err(NativeMcpError::RiskNotAcknowledged(entry.id.to_string()));
    }

    // CCR-6 / CWE-94: untrusted, high-risk, or sandbox-required packs cannot run unisolated.
    if (entry.requires_sandbox || entry.risk.requires_risk_ack()) && !toggle.sandbox.is_isolated() {
        return Err(NativeMcpError::SandboxRequired(entry.id.to_string()));
    }

    Ok(ValidatedMcpActivation {
        id: entry.id.to_string(),
        category: entry.category,
        runtime: entry.runtime,
        sandbox: toggle.sandbox,
        network_allowed: toggle.network_allowed,
        arms_length_only: !entry.in_process_allowed(),
    })
}

/// Builds the compact turn-0 catalog digest so full JSON schemas stay out of the base prompt.
pub fn turn0_category_summary(
    settings: &NativeMcpSettings,
    host_os: McpOsTarget,
) -> Turn0CatalogSummary {
    let mut by_cat: BTreeMap<McpToolCategory, (usize, usize)> = BTreeMap::new();
    let mut total_packs = 0usize;
    let mut enabled_packs = 0usize;
    let mut estimated_eager_tokens = 0usize;

    for entry in CATALOG {
        if !entry.os_target.matches_host(host_os) {
            continue;
        }
        total_packs += 1;
        estimated_eager_tokens += entry.eager_schema_tokens;
        let on = settings
            .toggles
            .get(entry.id)
            .map(|t| t.enabled)
            .unwrap_or(entry.default_enabled);
        if on {
            enabled_packs += 1;
        }
        let slot = by_cat.entry(entry.category).or_insert((0, 0));
        slot.0 += 1;
        if on {
            slot.1 += 1;
        }
    }

    let categories: Vec<CategoryDigest> = by_cat
        .into_iter()
        .map(|(category, (total, enabled))| CategoryDigest {
            category,
            total,
            enabled,
        })
        .collect();

    // Compact prompt footprint: ~32-token header/instructions + ~12 tokens per category line.
    let estimated_turn0_tokens = 32 + categories.len() * 12;

    Turn0CatalogSummary {
        total_packs,
        enabled_packs,
        categories,
        estimated_turn0_tokens,
        estimated_eager_tokens,
        token_budget: TURN0_TOKEN_BUDGET,
        within_budget: estimated_turn0_tokens <= TURN0_TOKEN_BUDGET,
    }
}

/// Deferred `mcp.search_tools` lookup returning at most `MAX_SEARCH_RESULTS` matching packs.
pub fn deferred_search_tools(
    query: &str,
    host_os: McpOsTarget,
    settings: &NativeMcpSettings,
    only_enabled: bool,
    max_results: usize,
) -> Result<McpSearchResult, NativeMcpError> {
    if query.chars().count() > MAX_SEARCH_QUERY_CHARS {
        return Err(NativeMcpError::QueryTooLong);
    }
    if query.chars().any(|c| c.is_control()) {
        return Err(NativeMcpError::QueryControlChars);
    }
    if max_results == 0 || max_results > MAX_SEARCH_RESULTS {
        return Err(NativeMcpError::InvalidResultLimit);
    }

    let terms: Vec<String> = query
        .split_whitespace()
        .map(|t| t.to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();

    let mut estimated_eager_tokens = 0usize;
    let mut scored: Vec<(usize, &'static NativeMcpToolEntry)> = Vec::new();

    for entry in CATALOG {
        if !entry.os_target.matches_host(host_os) {
            continue;
        }
        estimated_eager_tokens += entry.eager_schema_tokens;
        let is_on = settings
            .toggles
            .get(entry.id)
            .map(|t| t.enabled)
            .unwrap_or(entry.default_enabled);
        if only_enabled && !is_on {
            continue;
        }
        if terms.is_empty() {
            scored.push((1, entry));
            continue;
        }
        let id_lc = entry.id.to_ascii_lowercase();
        let name_lc = entry.name.to_ascii_lowercase();
        let sum_lc = entry.summary.to_ascii_lowercase();
        let mut score = 0usize;
        for term in &terms {
            if id_lc.contains(term) {
                score += 4;
            }
            if entry.keywords.iter().any(|k| k.contains(term.as_str())) {
                score += 3;
            }
            if name_lc.contains(term) {
                score += 2;
            }
            if sum_lc.contains(term) {
                score += 1;
            }
        }
        if score > 0 {
            scored.push((score, entry));
        }
    }

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(b.1.id)));
    let total_matched = scored.len();
    let truncated = total_matched > max_results;
    let matches: Vec<&'static NativeMcpToolEntry> = scored
        .into_iter()
        .take(max_results)
        .map(|(_, e)| e)
        .collect();
    let estimated_loaded_tokens: usize = matches.iter().map(|e| e.eager_schema_tokens).sum();
    let saved_tokens = estimated_eager_tokens.saturating_sub(estimated_loaded_tokens);

    Ok(McpSearchResult {
        query: query.trim().to_string(),
        matches,
        total_matched,
        truncated,
        estimated_loaded_tokens,
        estimated_eager_tokens,
        saved_tokens,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_packs_default_disabled_ccr2() {
        assert!(default_native_mcp_catalog().len() >= 30);
        for entry in default_native_mcp_catalog() {
            assert!(
                !entry.default_enabled,
                "pack {} must default off (CCR-2)",
                entry.id
            );
        }
    }

    #[test]
    fn ccr2_precedence_flag_over_setting_over_default() {
        assert!(!resolve_toggle_precedence(None, None));
        assert!(resolve_toggle_precedence(None, Some(true)));
        assert!(!resolve_toggle_precedence(Some(false), Some(true)));
        assert!(resolve_toggle_precedence(Some(true), Some(false)));
    }

    #[test]
    fn restricted_and_copyleft_licenses_deny_in_process_link() {
        for restricted_id in [
            "cloud-terraform-ref",
            "infra-containers-ro",
            "obs-sentry-ref",
            "memory-basic-ref",
            "cad-blender-cli",
        ] {
            let toggle = McpToggleState {
                enabled: true,
                risk_acknowledged: true,
                sandbox: SandboxBoundary::RootlessContainer,
                network_allowed: false,
                request_in_process_link: true,
            };
            let err = validate_enable_request(restricted_id, &toggle, McpOsTarget::Linux)
                .expect_err("restricted license must refuse in-process linking");
            assert!(matches!(err, NativeMcpError::LicenseIsolationDenied { .. }));
        }
    }

    #[test]
    fn os_risk_and_sandbox_gates_fail_closed() {
        let mut t = McpToggleState {
            enabled: true,
            risk_acknowledged: true,
            sandbox: SandboxBoundary::Bubblewrap,
            network_allowed: false,
            request_in_process_link: false,
        };
        // OS mismatch
        assert!(matches!(
            validate_enable_request("os-control-windows", &t, McpOsTarget::Linux),
            Err(NativeMcpError::OsMismatch { .. })
        ));
        // Unacknowledged risk
        t.risk_acknowledged = false;
        assert!(matches!(
            validate_enable_request("os-control-windows", &t, McpOsTarget::Windows),
            Err(NativeMcpError::RiskNotAcknowledged(_))
        ));
        // Host unisolated denied (CCR-6)
        t.risk_acknowledged = true;
        t.sandbox = SandboxBoundary::HostUnisolated;
        assert!(matches!(
            validate_enable_request("os-control-windows", &t, McpOsTarget::Windows),
            Err(NativeMcpError::SandboxRequired(_))
        ));
        // Valid isolated activation succeeds
        t.sandbox = SandboxBoundary::MicroVm;
        let ok = validate_enable_request("os-control-windows", &t, McpOsTarget::Windows).unwrap();
        assert_eq!(ok.sandbox, SandboxBoundary::MicroVm);
        assert!(!ok.arms_length_only);
        // Unknown pack fails
        assert!(matches!(
            validate_enable_request("does-not-exist", &t, McpOsTarget::Windows),
            Err(NativeMcpError::UnknownPack(_))
        ));
    }

    #[test]
    fn turn0_digest_stays_under_500_token_budget() {
        let settings = NativeMcpSettings::default();
        let digest = turn0_category_summary(&settings, McpOsTarget::Windows);
        assert!(
            digest.within_budget,
            "turn0 tokens: {}",
            digest.estimated_turn0_tokens
        );
        assert!(digest.estimated_turn0_tokens <= TURN0_TOKEN_BUDGET);
        assert!(digest.estimated_eager_tokens > 15_000);
        assert_eq!(digest.enabled_packs, 0);
    }

    #[test]
    fn deferred_search_caps_results_and_guards_query() {
        let mut settings = NativeMcpSettings::default();
        settings.toggles.insert(
            "gamedev-unreal-ue5".to_string(),
            McpToggleState {
                enabled: true,
                risk_acknowledged: true,
                sandbox: SandboxBoundary::RootlessContainer,
                network_allowed: false,
                request_in_process_link: false,
            },
        );
        let res = deferred_search_tools(
            "unreal blueprint",
            McpOsTarget::Windows,
            &settings,
            false,
            3,
        )
        .unwrap();
        assert_eq!(res.matches[0].id, "gamedev-unreal-ue5");
        assert!(res.saved_tokens > 10_000);

        let only_on = deferred_search_tools("", McpOsTarget::Windows, &settings, true, 5).unwrap();
        assert_eq!(only_on.matches.len(), 1);
        assert_eq!(only_on.matches[0].id, "gamedev-unreal-ue5");

        let capped = deferred_search_tools("", McpOsTarget::Linux, &settings, false, 5).unwrap();
        assert_eq!(capped.matches.len(), 5);
        assert!(capped.truncated);

        assert_eq!(
            deferred_search_tools(
                &"a".repeat(MAX_SEARCH_QUERY_CHARS + 1),
                McpOsTarget::Linux,
                &settings,
                false,
                3
            ),
            Err(NativeMcpError::QueryTooLong)
        );
        assert_eq!(
            deferred_search_tools("bad\nquery", McpOsTarget::Linux, &settings, false, 3),
            Err(NativeMcpError::QueryControlChars)
        );
        assert_eq!(
            deferred_search_tools("cad", McpOsTarget::Linux, &settings, false, 6),
            Err(NativeMcpError::InvalidResultLimit)
        );
    }
}
