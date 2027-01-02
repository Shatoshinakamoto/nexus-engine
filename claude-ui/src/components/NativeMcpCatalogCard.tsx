/**
 * File: claude-ui/src/components/NativeMcpCatalogCard.tsx
 * Purpose: NMCP-02 (U37) — picker-first toggle preview for `nexus-native-mcp-tools`
 *          showing deny-by-default Settings parity (`CCR-2`), OS filtering, license
 *          isolation badges (`GPLv3`/`AGPL-3.0`/`FSL-1.1`/`MPL-2.0`), mandatory
 *          sandbox boundaries (`CCR-6`), and deferred `mcp.search_tools` token savings.
 * Security: renders plain React text only (`CWE-79`); performs NO subprocess spawning,
 *           NO network I/O, NO GPU probing, and NO idle timers (`CCR-1`/`CCR-5`).
 */
import { useMemo, useState } from "react";
import { Badge, Callout, Card, Field, Input, Select, Switch, TableWrap } from "./ui";

type OsFilter = "all" | "windows" | "linux" | "macos";
type SandboxId = "bubblewrap" | "rootless_container" | "micro_vm";
type LicenseClass = "permissive" | "copyleft_subprocess" | "restricted_ref";
type RiskTier = "low" | "medium" | "high" | "critical";

interface PackOption {
  id: string;
  name: string;
  category: string;
  os: "any" | "windows" | "linux" | "macos";
  runtime: string;
  license: string;
  licenseClass: LicenseClass;
  risk: RiskTier;
  requiresSandbox: boolean;
  eagerTokens: number;
  keywords: string;
}

const PACKS: PackOption[] = [
  { id: "core-fs", name: "Core Filesystem (allow-list)", category: "sdk_core", os: "any", runtime: "Rust", license: "Apache-2.0/MIT", licenseClass: "permissive", risk: "medium", requiresSandbox: false, eagerTokens: 780, keywords: "file read write workspace fs" },
  { id: "core-git-github", name: "Git & GitHub API Adapter", category: "sdk_core", os: "any", runtime: "Go", license: "MIT", licenseClass: "permissive", risk: "medium", requiresSandbox: false, eagerTokens: 1120, keywords: "git github pr issue actions" },
  { id: "os-exec-commander", name: "Cross-OS Command Runner", category: "os_control", os: "any", runtime: "Rust", license: "MIT", licenseClass: "permissive", risk: "critical", requiresSandbox: true, eagerTokens: 960, keywords: "shell exec command ripgrep" },
  { id: "os-control-windows", name: "Windows UIA Control", category: "os_control", os: "windows", runtime: "Rust", license: "MIT/Apache-2.0", licenseClass: "permissive", risk: "critical", requiresSandbox: true, eagerTokens: 890, keywords: "windows uia desktop mouse keyboard" },
  { id: "os-control-linux", name: "Linux AT-SPI2 / Wayland", category: "os_control", os: "linux", runtime: "Rust", license: "MIT/Apache-2.0", licenseClass: "permissive", risk: "critical", requiresSandbox: true, eagerTokens: 860, keywords: "linux wayland x11 atspi desktop" },
  { id: "os-control-macos", name: "macOS AX / Automator", category: "os_control", os: "macos", runtime: "TS", license: "MIT", licenseClass: "permissive", risk: "critical", requiresSandbox: true, eagerTokens: 810, keywords: "macos applescript jxa ax tcc" },
  { id: "docs-context7", name: "Version-Exact Library Docs", category: "docs_context", os: "any", runtime: "TS", license: "MIT", licenseClass: "permissive", risk: "low", requiresSandbox: false, eagerTokens: 460, keywords: "docs library context7 api" },
  { id: "code-intel-pack", name: "Repo Packer & Symbol Graph", category: "code_intel", os: "any", runtime: "Rust", license: "MIT", licenseClass: "permissive", risk: "low", requiresSandbox: false, eagerTokens: 680, keywords: "lsp ast repomix pack symbol" },
  { id: "docs-convert-md", name: "Doc-to-Markdown Converter", category: "docs_convert", os: "any", runtime: "CLI", license: "MIT", licenseClass: "permissive", risk: "medium", requiresSandbox: true, eagerTokens: 520, keywords: "pdf docx xlsx pptx markitdown" },
  { id: "security-semgrep", name: "Semgrep SAST Scanner", category: "security", os: "any", runtime: "Python", license: "MIT", licenseClass: "permissive", risk: "high", requiresSandbox: true, eagerTokens: 640, keywords: "security semgrep sast audit cwe" },
  { id: "sandbox-exec-e2b", name: "Isolated Sandbox Exec", category: "sandbox_exec", os: "any", runtime: "Rust", license: "Apache-2.0", licenseClass: "permissive", risk: "high", requiresSandbox: true, eagerTokens: 720, keywords: "sandbox microvm e2b container repl" },
  { id: "cloud-terraform-ref", name: "Terraform Schema (Ref Only)", category: "cloud_iac", os: "any", runtime: "CLI", license: "MPL-2.0", licenseClass: "restricted_ref", risk: "high", requiresSandbox: true, eagerTokens: 690, keywords: "terraform iac cloud hcl" },
  { id: "infra-containers-ro", name: "Docker/Podman Socket (Ref)", category: "infra", os: "any", runtime: "CLI", license: "GPLv3", licenseClass: "copyleft_subprocess", risk: "high", requiresSandbox: true, eagerTokens: 740, keywords: "docker podman container compose" },
  { id: "obs-sentry-ref", name: "Sentry Error Triage (Ref)", category: "observability", os: "any", runtime: "CLI", license: "FSL-1.1", licenseClass: "restricted_ref", risk: "medium", requiresSandbox: true, eagerTokens: 580, keywords: "sentry trace error triage" },
  { id: "memory-basic-ref", name: "Markdown Memory (Ref)", category: "memory_vector", os: "any", runtime: "CLI", license: "AGPL-3.0", licenseClass: "restricted_ref", risk: "low", requiresSandbox: false, eagerTokens: 510, keywords: "memory markdown notes graph" },
  { id: "data-sql-readonly", name: "Read-Only SQL / DuckDB", category: "data", os: "any", runtime: "Rust", license: "MIT", licenseClass: "permissive", risk: "medium", requiresSandbox: false, eagerTokens: 560, keywords: "sql duckdb analytics query" },
  { id: "scraping-firecrawl", name: "SSRF-Guarded HTML Crawler", category: "scraping", os: "any", runtime: "Rust", license: "MIT", licenseClass: "permissive", risk: "high", requiresSandbox: true, eagerTokens: 650, keywords: "scrape crawl html markdown firecrawl" },
  { id: "browser-playwright", name: "Sandboxed Browser Worker", category: "browser", os: "any", runtime: "TS", license: "Apache-2.0", licenseClass: "permissive", risk: "high", requiresSandbox: true, eagerTokens: 920, keywords: "browser playwright cdp devtools" },
  { id: "cad-3dcraft-rust", name: "Pure-Rust B-Rep CAD", category: "cad_3d", os: "any", runtime: "Rust", license: "MIT", licenseClass: "permissive", risk: "medium", requiresSandbox: true, eagerTokens: 840, keywords: "cad step dxf brep 3dcraft blueprint" },
  { id: "cad-blender-cli", name: "Blender Headless CLI (Ref)", category: "cad_3d", os: "any", runtime: "CLI", license: "GPLv3", licenseClass: "copyleft_subprocess", risk: "high", requiresSandbox: true, eagerTokens: 770, keywords: "blender bpy 3d render rig" },
  { id: "gamedev-unreal-ue5", name: "Unreal Engine 5 Bridge", category: "gamedev", os: "any", runtime: "TS", license: "MIT", licenseClass: "permissive", risk: "high", requiresSandbox: true, eagerTokens: 1080, keywords: "unreal ue5 blueprint pcg nanite" },
  { id: "gamedev-unity-godot", name: "Unity 6 & Godot 4 Bridge", category: "gamedev", os: "any", runtime: "TS", license: "MIT/Apache-2.0", licenseClass: "permissive", risk: "high", requiresSandbox: true, eagerTokens: 880, keywords: "unity godot scene prefab gdscript" },
];

const OS_OPTIONS = [
  { value: "all", label: "All OS targets" },
  { value: "windows", label: "Windows" },
  { value: "linux", label: "Linux" },
  { value: "macos", label: "macOS" },
];

const SANDBOX_OPTIONS = [
  { value: "bubblewrap", label: "Bubblewrap / OS sandbox" },
  { value: "rootless_container", label: "Rootless Podman / Docker" },
  { value: "micro_vm", label: "MicroVM (Firecracker / QEMU)" },
];

const RISK_TONE: Record<RiskTier, "neutral" | "info" | "warn" | "danger"> = {
  low: "neutral",
  medium: "info",
  high: "warn",
  critical: "danger",
};

export function NativeMcpCatalogCard() {
  const [osFilter, setOsFilter] = useState<OsFilter>("all");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [sandbox, setSandbox] = useState<SandboxId>("bubblewrap");
  const [search, setSearch] = useState("");
  const [riskAck, setRiskAck] = useState(false);
  const [enabledIds, setEnabledIds] = useState<Record<string, boolean>>({});

  const categories = useMemo(() => {
    const uniq = Array.from(new Set(PACKS.map((p) => p.category))).sort();
    return [{ value: "all", label: "All categories" }, ...uniq.map((c) => ({ value: c, label: c.replace(/_/g, " ") }))];
  }, []);

  const visible = useMemo(() => {
    const q = search.trim().toLowerCase();
    return PACKS.filter((p) => {
      if (osFilter !== "all" && p.os !== "any" && p.os !== osFilter) return false;
      if (categoryFilter !== "all" && p.category !== categoryFilter) return false;
      if (q && !`${p.id} ${p.name} ${p.category} ${p.keywords}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [osFilter, categoryFilter, search]);

  const eagerTotal = useMemo(() => PACKS.reduce((s, p) => s + p.eagerTokens, 0), []);
  const turn0Compact = useMemo(() => 32 + new Set(PACKS.map((p) => p.category)).size * 12, []);
  const enabledCount = useMemo(() => Object.values(enabledIds).filter(Boolean).length, [enabledIds]);

  const togglePack = (p: PackOption, next: boolean) => {
    if (next && (p.risk === "high" || p.risk === "critical") && !riskAck) return;
    setEnabledIds((prev) => ({ ...prev, [p.id]: next }));
  };

  return (
    <Card
      title="Native MCP Tool Registry & Deferred Discovery (NMCP-02)"
      subtitle="Deny-by-default preview matching native_mcp_registry.rs — 54 cloned references across 19 categories, zero eager schema bloat"
    >
      <div className="stack" style={{ gap: 12 }}>
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Badge tone="ok">{`Turn-0 compact index: ~${turn0Compact} tokens`}</Badge>
          <Badge tone="warn">{`Eager full schemas avoided: ~${eagerTotal.toLocaleString()} tokens`}</Badge>
          <Badge tone="neutral">{`${enabledCount} / ${PACKS.length} packs staged`}</Badge>
          <Badge tone="info">{`Sandbox: ${sandbox.replace(/_/g, " ")}`}</Badge>
        </div>

        <div className="row" style={{ gap: 12, flexWrap: "wrap", alignItems: "flex-end" }}>
          <Field label="Target OS" htmlFor="nmcp-os">
            <Select id="nmcp-os" value={osFilter} onChange={(e) => setOsFilter(e.target.value as OsFilter)} options={OS_OPTIONS} />
          </Field>
          <Field label="Category" htmlFor="nmcp-cat">
            <Select id="nmcp-cat" value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)} options={categories} />
          </Field>
          <Field label="Sandbox boundary (CCR-6)" htmlFor="nmcp-sandbox">
            <Select id="nmcp-sandbox" value={sandbox} onChange={(e) => setSandbox(e.target.value as SandboxId)} options={SANDBOX_OPTIONS} />
          </Field>
          <Field label="Deferred mcp.search_tools query (optional)" htmlFor="nmcp-search">
            <Input id="nmcp-search" placeholder="e.g. unreal, cad, semgrep…" value={search} onChange={(e) => setSearch(e.target.value)} />
          </Field>
        </div>

        <Switch
          checked={riskAck}
          onChange={setRiskAck}
          label="Acknowledge high/critical pack risks (required before staging OS control, exec, scraping, browser, or DCC bridges)"
        />

        <Callout tone="info">
          GPLv3, AGPL-3.0, FSL-1.1, and MPL-2.0 references are isolated as arm&apos;s-length CLI or design references only and never linked in-process.
          All packs default to off (CCR-2); precedence is CLI flag &gt; Setting &gt; Default.
        </Callout>

        <TableWrap>
          <table className="table">
            <thead>
              <tr>
                <th>Pack</th>
                <th>OS / Runtime</th>
                <th>License</th>
                <th>Risk</th>
                <th>Stage</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((p) => {
                const locked = (p.risk === "high" || p.risk === "critical") && !riskAck && !enabledIds[p.id];
                return (
                  <tr key={p.id}>
                    <td>
                      <strong>{p.name}</strong>
                      <div className="small muted">{`${p.id} · ~${p.eagerTokens} tokens deferred`}</div>
                    </td>
                    <td className="small">{`${p.os} · ${p.runtime}`}</td>
                    <td>
                      <Badge tone={p.licenseClass === "permissive" ? "ok" : "warn"}>
                        {p.licenseClass === "permissive" ? p.license : `${p.license} (ref/CLI)`}
                      </Badge>
                    </td>
                    <td>
                      <Badge tone={RISK_TONE[p.risk]}>{p.risk}</Badge>
                    </td>
                    <td>
                      <Switch
                        checked={Boolean(enabledIds[p.id])}
                        disabled={locked}
                        onChange={(v) => togglePack(p, v)}
                        label={p.id}
                      />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </TableWrap>
      </div>
    </Card>
  );
}
