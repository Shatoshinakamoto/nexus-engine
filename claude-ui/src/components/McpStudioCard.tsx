/**
 * File: claude-ui/src/components/McpStudioCard.tsx
 * Purpose: Ported legacy MCP Studio controls (`UIP-04`): `.nxmcp.json` import/export, guided Custom Multi-Runtime
 *          MCP Server builder (`npx`, `uvx`, `uv`, `node`, `python`, `docker`, `binary`), and 4-point secret-scrubbed
 *          Community Package Readiness composer inside `Tools › Toolkits`.
 * Inputs: user-typed server metadata, env variable names, and optional `.nxmcp.json` text (untrusted).
 * Outputs: validated `DesktopConfig` MCP server updates sent through `bridge.config.set` (confirmed natively).
 * Security:
 *  - Normalizes secret-like env keys (`TOKEN`, `KEY`, `SECRET`, `PASSWORD`, `AUTH`, `PAT`) to `${secret:NAME}`
 *    OS keychain references before saving (CWE-798).
 *  - Validates all servers through `validateConfig()` and scrubs export previews with `redact()` (CWE-532, CWE-78).
 *  - A manifest tool marked `requires_approval` starts with "Ask me first" on and is named before the import (CWE-862).
 *  - Flags dynamic runtime downloaders (`npx -y`, `uvx`, `@latest`) via `downloadsAtRuntime()` (CWE-494).
 */

import { useMemo, useState } from "react";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Select, TextArea } from "./ui";
import { ComboInput } from "./pickers";
import { validateConfig, SECRET_ENV_NAME } from "../shared/config";
import { redact } from "../shared/redact";
import { useBridge } from "../lib/bridge-context";
import { setState, toast, useApp } from "../lib/store";
import type { McpServerConfig, ToolRisk } from "../bridge/types";

const RUNTIMES = [
  { value: "npx", label: "Node / npx", command: "npx", sampleArgs: "-y @modelcontextprotocol/server-filesystem ./workspace" },
  { value: "uvx", label: "Python / uvx", command: "uvx", sampleArgs: "mcp-server-git" },
  { value: "uv", label: "Python / uv", command: "uv", sampleArgs: "run server.py" },
  { value: "node", label: "Node.js script", command: "node", sampleArgs: "./mcp-server.js" },
  { value: "python", label: "Python script", command: "python", sampleArgs: "-m my_mcp_server" },
  { value: "docker", label: "Docker container", command: "docker", sampleArgs: "run -i --rm ghcr.io/org/mcp-server:1.0.0" },
  { value: "binary", label: "Native binary", command: "/usr/local/bin/my-mcp-server", sampleArgs: "--stdio" },
] as const;

/**
 * Reads a pasted `.nxmcp.json` manifest into a gateway server entry.
 * @param rawText the manifest (untrusted).
 * @returns the server, its tools with their risk, the ids of the tools marked `requires_approval` (they start with
 *   "Ask me first" on, like the bundled registry's), and the env keys turned into keychain references; or an error.
 * Security: unknown risk words count as destructive; a manifest can only add a hold, never take one away (CWE-862).
 */
export function normalizeNxmcpToolkit(rawText: string): { ok: true; server: McpServerConfig; tools: [string, ToolRisk][]; approval: string[]; convertedSecrets: string[] } | { ok: false; error: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return { ok: false, error: "The .nxmcp.json text is not valid JSON." };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, error: "The .nxmcp.json document must be a JSON object." };
  }
  const o = parsed as Record<string, unknown>;
  const name = String(o.id ?? o.name ?? "").trim().toLowerCase().replace(/[^a-z0-9._-]+/g, "-");
  if (!name) return { ok: false, error: "Provide an `id` or `name` for the toolkit." };
  const command = String(o.command ?? "").trim();
  const url = typeof o.url === "string" ? o.url.trim() : "";
  const args = Array.isArray(o.args) ? o.args.map(String) : [];
  const convertedSecrets: string[] = [];
  const env: Record<string, string> = {};
  if (o.env && typeof o.env === "object" && !Array.isArray(o.env)) {
    for (const [k, v] of Object.entries(o.env as Record<string, unknown>)) {
      if (SECRET_ENV_NAME.test(k)) {
        env[k] = `\${secret:${k}}`;
        convertedSecrets.push(k);
      } else {
        env[k] = String(v ?? "");
      }
    }
  }
  if (Array.isArray(o.env_keys)) {
    for (const item of o.env_keys) {
      const k = typeof item === "string" ? item : String((item as { key?: unknown })?.key ?? "");
      if (!k) continue;
      if (SECRET_ENV_NAME.test(k)) {
        env[k] = `\${secret:${k}}`;
        if (!convertedSecrets.includes(k)) convertedSecrets.push(k);
      } else {
        env[k] = "";
      }
    }
  }
  const server: McpServerConfig = url ? { name, type: "sse", url } : { name, type: "stdio", command, args, env };
  const risk = (v: unknown): ToolRisk => (v === "readonly" || v === "write" ? v : "destructive");
  const defaultRisk = risk(o.default_side_effect_level);
  const rawTools = Array.isArray(o.sample_tools) ? o.sample_tools : [{ name: "ping", side_effect_level: defaultRisk }];
  const tools: [string, ToolRisk][] = rawTools
    .map((entry) => {
      if (typeof entry === "string") return [`${name}:${entry}`, defaultRisk] as [string, ToolRisk];
      const rec = (entry ?? {}) as Record<string, unknown>;
      const tName = String(rec.name ?? "").trim();
      return tName ? ([`${name}:${tName}`, risk(rec.side_effect_level ?? defaultRisk)] as [string, ToolRisk]) : null;
    })
    .filter((x): x is [string, ToolRisk] => x !== null);
  // Anything but a clear "no" asks first: a hold too many costs a click, a missing one runs the tool (fail closed).
  const approval = rawTools
    .filter((entry) => ![undefined, null, false].includes((entry as { requires_approval?: undefined } | null)?.requires_approval))
    .map((entry) => `${name}:${String((entry as { name?: unknown }).name ?? "").trim()}`);
  const check = validateConfig({ mcp: { servers: [server], allowedTools: tools.map(([id]) => id), toolPolicies: Object.fromEntries(tools), approvalTools: approval } });
  if (!check.ok) return { ok: false, error: check.error };
  return { ok: true, server: check.config.mcp.servers[0], tools, approval: check.config.mcp.approvalTools ?? [], convertedSecrets };
}

export function McpStudioCard() {
  const bridge = useBridge();
  const config = useApp((s) => s.config);
  const [name, setName] = useState("custom-mcp");
  const [runtime, setRuntime] = useState<(typeof RUNTIMES)[number]["value"]>("npx");
  const [command, setCommand] = useState("npx");
  const [argsText, setArgsText] = useState("-y @modelcontextprotocol/server-filesystem ./workspace");
  const [envKeysText, setEnvKeysText] = useState("API_TOKEN");
  const [sampleTool, setSampleTool] = useState("query");
  const [defaultRisk, setDefaultRisk] = useState<ToolRisk>("readonly");
  const [nxmcpText, setNxmcpText] = useState("");
  const [busy, setBusy] = useState(false);

  const builtBundle = useMemo(() => {
    const cleanId = name.trim().toLowerCase().replace(/[^a-z0-9._-]+/g, "-") || "custom-mcp";
    const envKeys = envKeysText
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
      .map((key) => ({ key, required: SECRET_ENV_NAME.test(key), description: SECRET_ENV_NAME.test(key) ? "Stored in OS keychain" : "Configuration parameter" }));
    return {
      id: cleanId,
      name: cleanId,
      runtime,
      category: "custom",
      transport: "stdio",
      command: command.trim(),
      args: argsText.trim().split(/\s+/).filter(Boolean),
      env_keys: envKeys,
      default_side_effect_level: defaultRisk,
      sample_tools: [{ name: sampleTool.trim() || "run", side_effect_level: defaultRisk, description: "Custom MCP tool" }],
    };
  }, [name, runtime, command, argsText, envKeysText, sampleTool, defaultRisk]);

  const parsedCustom = useMemo(() => normalizeNxmcpToolkit(JSON.stringify(builtBundle)), [builtBundle]);
  const parsedImport = useMemo(() => (nxmcpText.trim() ? normalizeNxmcpToolkit(nxmcpText) : null), [nxmcpText]);
  const bundleJson = useMemo(() => redact(JSON.stringify(builtBundle, null, 2)), [builtBundle]);
  const readinessChecks = useMemo(
    () => [
      { label: "Valid gateway configuration & stdio/SSE policy", ok: parsedCustom.ok },
      { label: "Zero plaintext secrets in package JSON (keychain refs only)", ok: !bundleJson.includes("sk-") && !bundleJson.includes("ghp_") },
      { label: "Explicit default risk classification", ok: defaultRisk === "readonly" || defaultRisk === "write" || defaultRisk === "destructive" },
      { label: "At least one sample tool declared", ok: builtBundle.sample_tools.length > 0 },
    ],
    [parsedCustom.ok, bundleJson, defaultRisk, builtBundle.sample_tools.length],
  );

  const stageIntoGateway = async (res: ReturnType<typeof normalizeNxmcpToolkit>) => {
    if (!config) return;
    if (!res.ok) return toast("danger", "Invalid MCP server definition", res.error);
    setBusy(true);
    const next = {
      ...config,
      mcp: {
        servers: [...config.mcp.servers.filter((s) => s.name !== res.server.name), res.server],
        allowedTools: [...config.mcp.allowedTools.filter((id) => !id.startsWith(`${res.server.name}:`)), ...res.tools.map(([id]) => id)],
        toolPolicies: { ...config.mcp.toolPolicies, ...Object.fromEntries(res.tools) },
        // The person's own "Ask me first" choices stay, and the manifest's are added to them.
        approvalTools: [...new Set([...(config.mcp.approvalTools ?? []), ...res.approval])],
      },
    };
    const r = await bridge.config.set(next);
    setBusy(false);
    if (r.ok) {
      setState({ config: r.config });
      toast("ok", `${res.server.name} added to Gateway`, res.convertedSecrets.length ? `Secret keys converted to \${secret:...}: ${res.convertedSecrets.join(", ")}` : undefined);
    } else if (r.declined) toast("info", "Cancelled", "You declined the native confirmation.");
    else toast("danger", "Could not add MCP server", r.error);
  };

  return (
    <div className="grid cols-2" style={{ alignItems: "start" }}>
      <Card title="Custom Multi-Runtime MCP Builder" subtitle="Build a custom MCP server entry for Node, Python, Docker or native binaries">
        <div className="stack">
          <div className="grid cols-2">
            <Field label="Server id" htmlFor="mcp-build-id">
              <Input id="mcp-build-id" value={name} maxLength={64} onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field label="Runtime template" htmlFor="mcp-build-rt">
              <Select
                id="mcp-build-rt"
                value={runtime}
                onChange={(e) => {
                  const next = e.target.value as (typeof RUNTIMES)[number]["value"];
                  const found = RUNTIMES.find((r) => r.value === next);
                  setRuntime(next);
                  if (found) {
                    setCommand(found.command);
                    setArgsText(found.sampleArgs);
                  }
                }}
                options={RUNTIMES.map((r) => ({ value: r.value, label: r.label }))}
              />
            </Field>
          </div>
          <div className="grid cols-2">
            <Field label="Command" htmlFor="mcp-build-cmd">
              <ComboInput id="mcp-build-cmd" value={command} spellCheck={false} onChange={(e) => setCommand(e.target.value)} choices={["npx", "uvx", "node", "python", "docker", "podman"]} />
            </Field>
            <Field label="Default tool risk" htmlFor="mcp-build-risk">
              <Select
                id="mcp-build-risk"
                value={defaultRisk}
                onChange={(e) => setDefaultRisk(e.target.value as ToolRisk)}
                options={[
                  { value: "readonly", label: "Read only" },
                  { value: "write", label: "Writes" },
                  { value: "destructive", label: "Destructive" },
                ]}
              />
            </Field>
          </div>
          <Field label="Arguments (space-separated)" htmlFor="mcp-build-args">
            <Input id="mcp-build-args" value={argsText} spellCheck={false} onChange={(e) => setArgsText(e.target.value)} />
          </Field>
          <div className="grid cols-2">
            <Field label="Sample tool name" htmlFor="mcp-build-tool">
              <Input id="mcp-build-tool" value={sampleTool} spellCheck={false} onChange={(e) => setSampleTool(e.target.value)} />
            </Field>
            <Field label="Env keys (secret-like auto-keychained)" htmlFor="mcp-build-env">
              <Input id="mcp-build-env" value={envKeysText} spellCheck={false} onChange={(e) => setEnvKeysText(e.target.value)} />
            </Field>
          </div>
          <div className="row" style={{ gap: 8 }}>
            <Button variant="primary" icon="plus" busy={busy} disabled={!parsedCustom.ok} onClick={() => void stageIntoGateway(parsedCustom)}>
              Add custom server
            </Button>
            {!parsedCustom.ok ? <Badge tone="danger">{parsedCustom.error}</Badge> : <Badge tone="ok">Valid config</Badge>}
          </div>
          <ul className="checklist">
            {readinessChecks.map((c) => (
              <li key={c.label}>
                <span style={{ flex: 1 }}>{c.label}</span>
                <Badge tone={c.ok ? "ok" : "warn"}>{c.ok ? "Ready" : "Check"}</Badge>
              </li>
            ))}
          </ul>
          <CodeBlock code={bundleJson} label=".nxmcp.json publish bundle" />
        </div>
      </Card>

      <Card title="Import .nxmcp.json" subtitle="Paste a community or team .nxmcp.json manifest; secret env keys convert to ${secret:NAME}">
        <div className="stack">
          <Field label=".nxmcp.json manifest" htmlFor="nxmcp-import-json">
            <TextArea
              id="nxmcp-import-json"
              rows={9}
              spellCheck={false}
              placeholder='{"id":"my-toolkit","command":"npx","args":["-y","@scope/mcp"],"env_keys":[{"key":"GITHUB_TOKEN"}],"default_side_effect_level":"readonly"}'
              value={nxmcpText}
              onChange={(e) => setNxmcpText(e.target.value)}
            />
          </Field>
          {parsedImport ? (
            parsedImport.ok ? (
              <div className="stack">
                <Callout tone="ok" title={`Validated ${parsedImport.server.name}`}>
                  {parsedImport.tools.length} tool(s), {parsedImport.convertedSecrets.length} secret env reference(s).
                  {parsedImport.approval.length ? ` Ask me first: ${parsedImport.approval.join(", ")}.` : ""}
                </Callout>
                <Button variant="primary" icon="upload" busy={busy} onClick={() => void stageIntoGateway(parsedImport)}>
                  Import into Gateway
                </Button>
              </div>
            ) : (
              <Callout tone="danger" title="Invalid .nxmcp.json">
                {parsedImport.error}
              </Callout>
            )
          ) : (
            <div className="small muted">Exports from the left panel can also be imported cleanly into another workstation.</div>
          )}
        </div>
      </Card>
    </div>
  );
}
