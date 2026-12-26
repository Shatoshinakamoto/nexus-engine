/**
 * File: claude-ui/src/views/Tools.tsx
 * Purpose: Tools: registered ToolCards with risk levels, the "Why these tools?" router explainer, a schema-driven
 *          form to run one tool, the public toolkit registry with one-click "Add toolkit" into the MCP gateway
 *          configuration, the gateway's allowed tools and policies (plan §5.4 Tools, P18, P37), and the tool-share
 *          connector (desktop phase 10, P28; components/ToolShare.tsx, P2P-AI N6). Tool
 *          results render as graphical cards (diff, sortable table, flamegraph, task DAG; CAP-292, ToolCards.tsx).
 * Inputs: proxy `/nexus/tools`, `/nexus/tools/route`, `/nexus/tools/execute`; bundled `registry/mcp-toolkits.json`.
 * Security:
 *  - Running a tool goes through bridge.proxy.call("toolsExecute"), which the shell confirms in a native dialog
 *    and records in the audit log; the proxy and gateway re-check the tool's policy (defence in depth).
 *  - Arguments are validated as a JSON object of at most 256 KiB before sending (CWE-20, CWE-400).
 *  - "Add toolkit" never stores credentials: env keys that look like secrets become `${secret:NAME}` references
 *    to the OS keychain (CWE-798); runtime downloaders (`npx -y`, `uvx`, `@latest`) are flagged (CWE-494).
 *  - New toolkit tools default to the registry's stated risk level, and unknown levels fail closed to destructive.
 */

import { useEffect, useMemo, useState } from "react";
import registry from "../../../registry/mcp-toolkits.json";
import { Badge, Button, Callout, Card, CodeBlock, Dialog, EmptyState, Field, Input, Page, Select, Skeleton, Switch, Tabs, TextArea, fmtNumber, TableWrap } from "../components/ui";
import { McpStudioCard } from "../components/McpStudioCard";
import { EmbodiedMemory } from "../components/EmbodiedMemory";
import { RemoteHands } from "../components/RemoteHands";
import { ServerWalls } from "../components/ServerWalls";
import { ToolShare } from "../components/ToolShare";
import { BrowserAgent } from "../components/BrowserAgent";
import { DecepticonPanel } from "../components/DecepticonPanel";
import { RustyFilesPolicyPanel } from "../components/RustyFilesPolicyPanel";
import { ToolResultCard } from "../components/ToolCards";
import { cardFor, executeOutcome, unwrapExecuteResult } from "../shared/tool-cards";
import { desktopRecording, type Json } from "../shared/macros";
import { asLoad, useBridge } from "../lib/bridge-context";
import { fuzzyFilter } from "../lib/fuzzy";
import { setState, toast, useApp, useAsync } from "../lib/store";
import { SECRET_ENV_NAME, validateConfig } from "../shared/config";
import type { Bridge, DesktopConfig, McpServerConfig, ToolRisk } from "../bridge/types";

interface ToolCard {
  id: string;
  server_name: string;
  tool_name: string;
  capability_tags: string;
  one_line_purpose: string;
  compact_signature: string;
  full_schema_json: string;
  side_effect_level: string;
}

const RISK_TONE: Record<string, "ok" | "warn" | "danger"> = { readonly: "ok", write: "warn", destructive: "danger" };
const RISK_LABEL: Record<string, string> = { readonly: "Read only", write: "Writes", destructive: "Destructive" };

function RiskBadge({ level }: { level: string }) {
  return <Badge tone={RISK_TONE[level] ?? "danger"}>{RISK_LABEL[level] ?? level}</Badge>;
}

function useTools() {
  const bridge = useBridge();
  return useAsync(() => asLoad(bridge.proxy.call<{ count: number; tools: ToolCard[] }>("toolsList")), []);
}

function Registered({ onRun }: { onRun: (t: ToolCard) => void }) {
  const tools = useTools();
  const [q, setQ] = useState("");
  if (tools.loading && !tools.data) return <Skeleton lines={5} />;
  if (tools.error && !tools.data) return <Callout tone="danger" title="Could not load tools.">{tools.error}</Callout>;
  const list = fuzzyFilter(tools.data?.tools ?? [], q, (t) => `${t.id} ${t.one_line_purpose} ${t.capability_tags}`, 500);
  return (
    <Card title="Registered tools" subtitle={`${tools.data?.count ?? 0} ToolCards compiled from your MCP servers`} actions={<Input aria-label="Filter tools" placeholder="Filter" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 220 }} />}>
      {list.length === 0 ? (
        <EmptyState icon="wrench" title="No tools registered">Add a toolkit (Toolkits tab) and start the MCP gateway, or register tools with `nexus-cli tools register`.</EmptyState>
      ) : (
        <TableWrap>
          <table className="table">
            <thead>
              <tr>
                <th>Tool</th>
                <th>What it does</th>
                <th>Risk</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {list.map((t) => (
                <tr key={t.id}>
                  <td>
                    <div className="mono small">{t.id}</div>
                    <div className="small muted mono truncate">{t.compact_signature}</div>
                  </td>
                  <td className="truncate" title={t.one_line_purpose}>
                    {t.one_line_purpose}
                  </td>
                  <td>
                    <RiskBadge level={t.side_effect_level} />
                  </td>
                  <td style={{ textAlign: "right" }}>
                    <Button size="sm" icon="play" onClick={() => onRun(t)}>
                      Run
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      )}
    </Card>
  );
}

function Route() {
  const bridge = useBridge();
  const initial = useApp((s) => s.routeQuery);
  const [q, setQ] = useState(initial ?? "");
  const [topK, setTopK] = useState(5);
  const [result, setResult] = useState<{ query: string; results: { card: ToolCard; score: number; bm25_score: number; vector_score: number; low_confidence: boolean }[] } | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async (query = q) => {
    if (!query.trim()) return;
    setBusy(true);
    const r = await bridge.proxy.call<typeof result>("toolsRoute", { q: query.slice(0, 1024), top_k: topK });
    setBusy(false);
    if (r.ok) setResult(r.data);
    else toast("danger", "Routing failed", r.error);
  };
  useEffect(() => {
    if (initial) {
      setState({ routeQuery: null });
      void run(initial);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <Card title="Why these tools?" subtitle="A dry run of the ToolCard router: which tools a prompt would get, and why. Nothing runs.">
      <div className="stack">
        <div className="row">
          <Input aria-label="Prompt to route" placeholder="e.g. read the config file and summarise it" value={q} maxLength={1024} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === "Enter" && void run()} style={{ flex: 1 }} />
          <Select aria-label="How many tools" value={String(topK)} onChange={(e) => setTopK(Number(e.target.value))} options={[3, 5, 8, 12].map((n) => ({ value: String(n), label: `Top ${n}` }))} style={{ width: 100 }} />
          <Button variant="primary" icon="search" busy={busy} onClick={() => void run()}>
            Route
          </Button>
        </div>
        {result ? (
          result.results.length === 0 ? (
            <EmptyState icon="search" title="No tools matched">The model would get only the four built-in virtual tools for this prompt.</EmptyState>
          ) : (
            <TableWrap>
              <table className="table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Tool</th>
                    <th>Score</th>
                    <th>Keyword (BM25)</th>
                    <th>Meaning (cosine)</th>
                    <th>Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {result.results.map((r, i) => (
                    <tr key={r.card.id}>
                      <td className="num">{i + 1}</td>
                      <td>
                        <div className="mono small">{r.card.id}</div>
                        <div className="small muted">{r.card.one_line_purpose}</div>
                      </td>
                      <td className="num">
                        {r.score.toFixed(3)} {r.low_confidence ? <Badge tone="warn">Low confidence</Badge> : null}
                      </td>
                      <td className="num">{r.bm25_score.toFixed(2)}</td>
                      <td className="num">{r.vector_score.toFixed(3)}</td>
                      <td>
                        <RiskBadge level={r.card.side_effect_level} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          )
        ) : null}
      </div>
    </Card>
  );
}

/** Field descriptors read from a ToolCard's JSON Schema (top-level scalar properties only). */
function schemaFields(card: ToolCard | null): { name: string; type: string; required: boolean; description: string }[] | null {
  if (!card) return null;
  try {
    const schema = JSON.parse(card.full_schema_json) as { properties?: Record<string, { type?: string; description?: string }>; required?: string[] };
    const props = schema.properties ?? {};
    const fields = Object.entries(props).map(([name, p]) => ({ name, type: String(p.type ?? "string"), required: (schema.required ?? []).includes(name), description: String(p.description ?? "") }));
    return fields.every((f) => ["string", "integer", "number", "boolean"].includes(f.type)) ? fields : null;
  } catch {
    return null;
  }
}

function RunTool({ card, onClose }: { card: ToolCard | null; onClose: () => void }) {
  const bridge = useBridge();
  const fields = useMemo(() => schemaFields(card), [card]);
  const [values, setValues] = useState<Record<string, string>>({});
  const [raw, setRaw] = useState("{}");
  const [result, setResult] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [recording, setRecording] = useState(desktopRecording.on);
  useEffect(() => {
    setValues({});
    setRaw("{}");
    setResult(null);
  }, [card?.id]);
  const buildArgs = (): Record<string, unknown> | string => {
    if (!fields) {
      if (raw.length > 256 * 1024) return "Arguments are larger than 256 KiB";
      try {
        const v: unknown = JSON.parse(raw);
        return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : "Arguments must be a JSON object";
      } catch {
        return "Arguments are not valid JSON";
      }
    }
    const args: Record<string, unknown> = {};
    for (const f of fields) {
      const v = values[f.name] ?? "";
      if (v === "") {
        if (f.required) return `${f.name} is required`;
        continue;
      }
      if (f.type === "integer" || f.type === "number") {
        const n = Number(v);
        if (!Number.isFinite(n) || (f.type === "integer" && !Number.isInteger(n))) return `${f.name} must be a ${f.type}`;
        args[f.name] = n;
      } else if (f.type === "boolean") args[f.name] = v === "true";
      else args[f.name] = v;
    }
    return args;
  };
  const run = async () => {
    if (!card) return;
    const args = buildArgs();
    if (typeof args === "string") return toast("danger", "Check the arguments", args);
    setBusy(true);
    const r = await bridge.proxy.call("toolsExecute", { tool_name: card.id, args });
    setBusy(false);
    const data = r.ok ? r.data : null;
    // The proxy answers also for a tool that failed or did not run, so its own word decides, not the HTTP answer.
    const outcome = r.ok ? executeOutcome(r.data) : { ok: false as const, error: r.error };
    if (outcome.ok) toast("ok", `${card.id} finished`);
    else if (!r.ok && r.declined) toast("info", "Cancelled", r.error);
    else toast("danger", `${card.id} did not finish`, outcome.error);
    if (data !== null) setResult(data);
    // CAP-320: record successful calls for Workflows › Macros (failed calls are dropped by the recorder).
    if (desktopRecording.on) {
      try {
        desktopRecording.recorder.record(card.id, args as Json, outcome.ok, unwrapExecuteResult(data));
      } catch (e) {
        toast("danger", "Not recorded", e instanceof Error ? e.message : String(e));
      }
    }
  };
  return (
    <Dialog
      open={card !== null}
      title={card ? `Run ${card.id}` : "Run tool"}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Close</Button>
          <Button variant={card?.side_effect_level === "readonly" ? "primary" : "danger"} icon="play" busy={busy} onClick={() => void run()}>
            {card?.side_effect_level === "readonly" ? "Run" : "Run (asks to confirm)"}
          </Button>
        </>
      }
    >
      {card ? (
        <div className="stack">
          <div className="row">
            <RiskBadge level={card.side_effect_level} />
            <span className="small muted">{card.one_line_purpose}</span>
          </div>
          <Switch
            label={`Record into a macro (${desktopRecording.recorder.length} recorded; save it in Workflows › Macros)`}
            checked={recording}
            onChange={(v) => {
              desktopRecording.on = v;
              setRecording(v);
            }}
          />
          {card.side_effect_level !== "readonly" ? <Callout tone="warn">This tool can change things. NEXUS Desktop will ask you to confirm in a system dialog, and the MCP gateway checks its own policy too.</Callout> : null}
          {fields ? (
            fields.map((f) => (
              <Field key={f.name} label={`${f.name}${f.required ? " *" : ""}`} hint={f.description || f.type}>
                {f.type === "boolean" ? (
                  <Select aria-label={f.name} value={values[f.name] ?? ""} onChange={(e) => setValues({ ...values, [f.name]: e.target.value })} options={[{ value: "", label: "(not set)" }, { value: "true", label: "true" }, { value: "false", label: "false" }]} />
                ) : (
                  <Input aria-label={f.name} value={values[f.name] ?? ""} inputMode={f.type === "string" ? "text" : "decimal"} onChange={(e) => setValues({ ...values, [f.name]: e.target.value })} />
                )}
              </Field>
            ))
          ) : (
            <Field label="Arguments (JSON object)" hint="This tool's schema has nested fields, so arguments are entered as JSON.">
              <TextArea aria-label="Arguments JSON" className="mono" rows={8} value={raw} onChange={(e) => setRaw(e.target.value)} />
            </Field>
          )}
          {result !== null ? <ToolResultCard card={cardFor(card.id, unwrapExecuteResult(result))} onAction={(a) => (a.type === "copy" ? void navigator.clipboard?.writeText(JSON.stringify(result, null, 2)) : toast("info", "Card action", a.type))} /> : null}
        </div>
      ) : null}
    </Dialog>
  );
}

interface RegistryToolkit {
  id: string;
  name: string;
  runtime: string;
  category: string;
  package_or_repo: string;
  homepage: string;
  transport: string;
  command: string;
  args: string[];
  env_keys: { key: string; required: boolean; description: string }[];
  default_side_effect_level: string;
  description: string;
  popularity_tier?: string;
  /** `requires_approval` (NTI-42): the catalog asks for every call of this tool to wait for the person's yes. */
  sample_tools: { name: string; side_effect_level: string; description: string; requires_approval?: boolean }[];
}

const TEMPLATE_IDS = new Set(["npm-global-custom", "fastmcp-python", "github-docker", "native-binary-template"]);

/**
 * Saves a settings change made in this view and updates the app state.
 * A declined native confirmation (sensitive change, plan §4.6) is reported as information, not as an error.
 * @returns true when the change was saved.
 */
async function saveConfig(bridge: Bridge, next: DesktopConfig, success?: string): Promise<boolean> {
  const r = await bridge.config.set(next);
  if (r.ok) {
    setState({ config: r.config });
    if (success) toast("ok", success);
    return true;
  }
  if (r.declined) toast("info", "Not saved", "You declined the confirmation.");
  else toast("danger", "Could not save", r.error);
  return false;
}

/** True when the command fetches and runs code from a registry at start-up (supply-chain risk to flag). */
export function downloadsAtRuntime(t: { command: string; args: string[] }): boolean {
  return t.command === "uvx" || (t.command === "npx" && t.args.includes("-y")) || t.args.some((a) => a.endsWith("@latest")) || (t.command === "npm" && t.args.includes("--yes"));
}

/** Builds the gateway server entry for a registry toolkit (exported for tests). */
export function toolkitToServer(t: RegistryToolkit): { server: McpServerConfig; tools: [string, ToolRisk][]; needsValues: string[]; approval: string[] } {
  const env: Record<string, string> = {};
  const needsValues: string[] = [];
  for (const e of t.env_keys) {
    if (SECRET_ENV_NAME.test(e.key)) env[e.key] = `\${secret:${e.key}}`;
    else needsValues.push(e.key);
  }
  const level = (l: string): ToolRisk => (l === "readonly" || l === "write" ? l : "destructive");
  return {
    server: { name: t.id, type: "stdio", command: t.command, args: [...t.args], env },
    tools: t.sample_tools.map((s) => [`${t.id}:${s.name}`, level(s.side_effect_level)]),
    needsValues,
    // NTI-86: catalog tools marked requires_approval start with "Ask me first" on (the person can turn it off).
    approval: t.sample_tools.filter((s) => s.requires_approval === true).map((s) => `${t.id}:${s.name}`),
  };
}

function Toolkits() {
  const bridge = useBridge();
  const config = useApp((s) => s.config);
  const [q, setQ] = useState("");
  const [confirm, setConfirm] = useState<RegistryToolkit | null>(null);
  const toolkits = (registry as { toolkits: RegistryToolkit[] }).toolkits;
  const list = fuzzyFilter(toolkits, q, (t) => `${t.name} ${t.category} ${t.description} ${t.runtime}`, 100);
  const installed = new Set(config?.mcp.servers.map((s) => s.name) ?? []);

  const add = async (t: RegistryToolkit) => {
    if (!config) return;
    const { server, tools, needsValues, approval } = toolkitToServer(t);
    const next = {
      ...config,
      mcp: {
        servers: [...config.mcp.servers.filter((s) => s.name !== server.name), server],
        allowedTools: [...config.mcp.allowedTools.filter((id) => !id.startsWith(`${t.id}:`)), ...tools.map(([id]) => id)],
        toolPolicies: { ...config.mcp.toolPolicies, ...Object.fromEntries(tools) },
        approvalTools: [...(config.mcp.approvalTools ?? []).filter((id) => !id.startsWith(`${t.id}:`)), ...approval],
      },
    };
    const check = validateConfig(next);
    if (!check.ok) return toast("danger", "Could not add toolkit", check.error);
    if (!(await saveConfig(bridge, check.config))) return;
    const secrets = t.env_keys.filter((e) => SECRET_ENV_NAME.test(e.key)).map((e) => e.key);
    toast("ok", `${t.name} added to the gateway`, [secrets.length ? `Add ${secrets.join(", ")} in Settings › Keys.` : "", needsValues.length ? `Set ${needsValues.join(", ")} in Settings › Services.` : "", "Restart the gateway to load it."].filter(Boolean).join(" "));
  };

  return (
    <>
      <Card title="Toolkit registry" subtitle={`${toolkits.length} MCP toolkits from registry/mcp-toolkits.json`} actions={<Input aria-label="Search toolkits" placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 220 }} />}>
        <div className="grid cols-3">
          {list.map((t) => (
            <div key={t.id} className="card flat" style={{ padding: 14, display: "flex", flexDirection: "column", gap: 8 }}>
              <div className="row">
                <strong>{t.name}</strong>
                <span style={{ flex: 1 }} />
                <Badge>{t.runtime}</Badge>
              </div>
              <div className="small muted" style={{ flex: 1 }}>
                {t.description}
              </div>
              <div className="row">
                <RiskBadge level={t.default_side_effect_level} />
                {TEMPLATE_IDS.has(t.id) ? <Badge tone="info">Template</Badge> : null}
                {downloadsAtRuntime(t) ? <Badge tone="warn">Downloads at start</Badge> : null}
                {t.env_keys.length ? <Badge>{t.env_keys.length} settings</Badge> : null}
              </div>
              <div className="row">
                {installed.has(t.id) ? (
                  <Badge tone="ok" icon="check">
                    Added
                  </Badge>
                ) : (
                  <Button size="sm" variant="primary" icon="plus" onClick={() => setConfirm(t)}>
                    Add toolkit
                  </Button>
                )}
                <Button size="sm" variant="ghost" icon="external" label="Homepage" onClick={() => void bridge.app.openExternal(t.homepage)} />
              </div>
            </div>
          ))}
        </div>
      </Card>
      <Dialog
        open={confirm !== null}
        title={confirm ? `Add ${confirm.name}?` : ""}
        onClose={() => setConfirm(null)}
        footer={
          <>
            <Button onClick={() => setConfirm(null)}>Cancel</Button>
            <Button
              variant="primary"
              onClick={() => {
                if (confirm) void add(confirm);
                setConfirm(null);
              }}
            >
              Add to gateway
            </Button>
          </>
        }
      >
        {confirm ? (
          <div className="stack">
            <div className="small">The MCP gateway will start this program when it starts:</div>
            <CodeBlock code={[confirm.command, ...confirm.args].join(" ")} label="Command" />
            {downloadsAtRuntime(confirm) ? (
              <Callout tone="warn" title="Downloads code when it starts.">
                This command fetches the newest package from a public registry each time. For production, pin an exact version (for example <code>package@1.2.3</code>) in Settings › Services.
              </Callout>
            ) : null}
            <div className="small">Tools it allows, with their risk level:</div>
            <ul className="checklist">
              {confirm.sample_tools.map((s) => (
                <li key={s.name}>
                  <span className="mono small" style={{ flex: 1 }}>
                    {confirm.id}:{s.name}
                  </span>
                  {s.requires_approval === true ? <Badge tone="info">Ask me first</Badge> : null}
                  <RiskBadge level={s.side_effect_level} />
                </li>
              ))}
            </ul>
            {confirm.env_keys.length ? (
              <div className="small muted">
                Settings it needs: {confirm.env_keys.map((e) => e.key).join(", ")}. Credentials are stored in the system keychain, never in the settings file.
              </div>
            ) : null}
          </div>
        ) : null}
      </Dialog>
      <McpStudioCard />
      <EmbodiedMemory />
      <RemoteHands />
    </>
  );
}

function Gateway() {
  const bridge = useBridge();
  const config = useApp((s) => s.config);
  const gw = useApp((s) => s.services.find((x) => x.id === "gateway"));
  if (!config) return <Skeleton />;
  const setPolicy = async (tool: string, risk: ToolRisk) => {
    const next = { ...config, mcp: { ...config.mcp, toolPolicies: { ...config.mcp.toolPolicies, [tool]: risk } } };
    await saveConfig(bridge, next);
  };
  // NTI-86: "Ask me first" holds every call of the tool at the gateway until the person approves it in Activity
  // and then in the native dialog. The gateway and proxy read the list when they start, so both are restarted.
  const setAsk = async (tool: string, ask: boolean) => {
    const others = (config.mcp.approvalTools ?? []).filter((t) => t !== tool);
    const approvalTools = ask ? config.mcp.allowedTools.filter((t) => t === tool || others.includes(t)) : others;
    const next = { ...config, mcp: { ...config.mcp, approvalTools } };
    await saveConfig(bridge, next, ask ? `${tool} now waits for your yes (restart the gateway and the proxy to apply)` : `${tool} no longer waits for your yes (restart the gateway and the proxy to apply)`);
  };
  // TRC-4: the gateway reads where a server runs when it starts, so a change applies after its restart.
  const setWalls = (server: McpServerConfig) => {
    const servers = config.mcp.servers.map((s) => (s.name === server.name ? server : s));
    return saveConfig(bridge, { ...config, mcp: { ...config.mcp, servers } }, `${server.name}: saved where it runs (restart the gateway to apply)`);
  };
  const remove = async (name: string) => {
    const next = {
      ...config,
      mcp: {
        servers: config.mcp.servers.filter((s) => s.name !== name),
        allowedTools: config.mcp.allowedTools.filter((t) => !t.startsWith(`${name}:`)),
        toolPolicies: Object.fromEntries(Object.entries(config.mcp.toolPolicies).filter(([t]) => !t.startsWith(`${name}:`))),
        approvalTools: (config.mcp.approvalTools ?? []).filter((t) => !t.startsWith(`${name}:`)),
      },
    };
    await saveConfig(bridge, next, `${name} removed from the gateway`);
  };
  return (
    <div className="stack">
      <Card
        title="MCP gateway"
        subtitle={`Status: ${gw?.state ?? "unknown"} · port ${config.services.gateway.port}`}
        actions={
          config.services.gateway.enabled ? (
            <Button size="sm" icon={gw?.state === "running" ? "refresh" : "play"} onClick={() => void (gw?.state === "running" ? bridge.services.restart("gateway") : bridge.services.start("gateway"))}>
              {gw?.state === "running" ? "Restart" : "Start"}
            </Button>
          ) : (
            <Badge>Disabled in Settings › Services</Badge>
          )
        }
      >
        <p className="small muted" style={{ marginTop: 0 }}>
          The gateway gets a fresh 32-byte access token from the system random generator every time it starts; the token is passed only to the gateway and the proxy and is never written to disk.
          {" "}A tool set to <strong>Ask me first</strong> never runs on its own: each call waits in Activity › Held tool calls, where you read its full arguments and approve it in a system dialog. Destructive tools can run only this way.
        </p>
        {config.mcp.servers.length === 0 ? (
          <EmptyState icon="wrench" title="No MCP servers configured">Add one from the Toolkits tab.</EmptyState>
        ) : (
          <div className="stack">
            {config.mcp.servers.map((s) => (
              <div key={s.name} className="card flat" style={{ padding: 14 }}>
                <div className="row">
                  <strong>{s.name}</strong>
                  <Badge>{s.type}</Badge>
                  <span className="mono small muted truncate" style={{ flex: 1 }}>
                    {s.type === "stdio" ? [s.command, ...s.args].join(" ") : s.url}
                  </span>
                  <Button size="sm" variant="danger" icon="trash" label={`Remove ${s.name}`} onClick={() => void remove(s.name)} />
                </div>
                {s.type === "stdio" ? <ServerWalls server={s} onSave={setWalls} /> : null}
                <div className="table-wrap" style={{ marginTop: 10 }}>
                  <table className="table">
                    <tbody>
                      {config.mcp.allowedTools
                        .filter((t) => t.startsWith(`${s.name}:`))
                        .map((t) => (
                          <tr key={t}>
                            <td className="mono small">{t}</td>
                            <td style={{ width: 180 }}>
                              <Select
                                aria-label={`Risk level for ${t}`}
                                value={config.mcp.toolPolicies[t] ?? "destructive"}
                                onChange={(e) => void setPolicy(t, e.target.value as ToolRisk)}
                                options={[
                                  { value: "readonly", label: "Read only" },
                                  { value: "write", label: "Writes" },
                                  { value: "destructive", label: "Destructive" },
                                ]}
                              />
                            </td>
                            <td style={{ width: 170 }}>
                              <div className="row">
                                <Switch
                                  label={`Ask me first before ${t} runs`}
                                  checked={(config.mcp.approvalTools ?? []).includes(t)}
                                  onChange={(next) => void setAsk(t, next)}
                                />
                                <span className="small">Ask me first</span>
                              </div>
                            </td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

export function ToolsView() {
  const initialRoute = useApp((s) => s.routeQuery);
  const [tab, setTab] = useState<"registered" | "route" | "toolkits" | "gateway" | "share" | "browser" | "decepticon" | "rustyfiles">(initialRoute ? "route" : "registered");
  const [running, setRunning] = useState<ToolCard | null>(null);
  const tools = useTools();
  return (
    <Page title="Tools" description="The MCP tools NEXUS can route to, why a prompt gets the tools it gets, and where they come from.">
      <Tabs
        label="Tool sections"
        value={tab}
        onChange={setTab}
        tabs={[
          { value: "registered", label: "Registered", count: tools.data?.count },
          { value: "route", label: "Why these tools?" },
          { value: "toolkits", label: "Toolkits" },
          { value: "rustyfiles", label: "RustyFiles MCP" },
          { value: "gateway", label: "Gateway" },
          { value: "share", label: "Share" },
          { value: "browser", label: "Browser agent" },
          { value: "decepticon", label: "Security audit" },
        ]}
      />
      {tab === "registered" ? <Registered onRun={setRunning} /> : tab === "route" ? <Route /> : tab === "toolkits" ? <Toolkits /> : tab === "rustyfiles" ? <RustyFilesPolicyPanel /> : tab === "share" ? <ToolShare /> : tab === "browser" ? <BrowserAgent /> : tab === "decepticon" ? <DecepticonPanel /> : <Gateway />}
      <RunTool card={running} onClose={() => setRunning(null)} />
      <div className="small muted">{fmtNumber(tools.data?.count ?? 0)} tools registered · write and destructive tools always ask before they run.</div>
    </Page>
  );
}
