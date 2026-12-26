/**
 * File: claude-ui/src/components/ToolShare.tsx
 * Purpose: Tools › Share (desktop redesign plan Phase 10, P2P-AI N6 Mode 2): share some of this computer's MCP
 *          tools into one project on a P2P-AI gateway, approve or decline the calls that wait for the owner, and stop
 *          the share. Backed by the runtime routes `/v1/nexus/p2p/control/tool-share/*` (tool_share_connector.rs),
 *          which run every call on the local NEXUS MCP gateway; tools never leave this computer.
 * Inputs: `toolShare*` bridge actions; the person's choices (gateway address, API key, project, tools).
 * Outputs: the same actions.
 * Security:
 *  - Start, stop and decide are SENSITIVE_RUNTIME_ACTIONS: native confirmation and audit (NIST AC-3, AU-2); the
 *    audit keeps a digest of the request, never the API key.
 *  - The API key field is a password input, cleared once the share starts (the runtime keeps it in memory only;
 *    CWE-522).
 *  - Levels are the local MCP gateway's (shown, never sent); write and destructive tools wait for the owner here.
 *  - Arguments of waiting calls come from another member's model: shown as plain React text (CWE-79), bounded by
 *    the runtime, so the owner sees what would run before approving (OWASP LLM06).
 * Dependencies: React, the shared component kit, the bridge.
 */

import { useState } from "react";
import { asLoad, useBridge } from "../lib/bridge-context";
import { useAsync } from "../lib/store";
import { Badge, Button, Callout, Card, Field, Input, KeyValues, TableWrap, TextArea } from "./ui";

export interface LocalTool {
  server: string;
  tool: string;
  level: "readonly" | "write" | "destructive";
  purpose: string;
  shareable: boolean;
  /** Where the local MCP gateway runs it; `host` also when it did not say. */
  runsIn: "host" | "container" | "vm";
}

interface PendingCall {
  call_id: string;
  tool: string;
  level: string;
  run_id: string;
  caller_key_id: string;
  ask_owner: boolean;
  arguments_preview: string;
}

interface ShareRow {
  id: string;
  name: string;
  project_id: string;
  gateway: string;
  state: string;
  expires_at: number;
  answered: number;
  declined: number;
  failed: number;
  tools: { server: string; tool: string; level: string }[];
  /** The weakest walls of its tools, as the local MCP gateway enforces them. */
  runs_in?: string;
}

interface Status {
  mcp_configured?: boolean;
  shares?: ShareRow[];
  pending?: PendingCall[];
  history?: { at: number; call: string; tool: string; outcome: string }[];
}

/** Keeps only well-formed local tool rows (bounded for display). */
export function localToolRows(v: unknown): LocalTool[] {
  const tools = (v as { tools?: unknown } | null)?.tools;
  if (!Array.isArray(tools)) return [];
  return tools
    .filter((t): t is Record<string, unknown> => typeof t === "object" && t !== null)
    .filter((t) => typeof t.server === "string" && typeof t.tool === "string" && ["readonly", "write", "destructive"].includes(t.level as string))
    .slice(0, 512)
    .map((t) => ({
      server: (t.server as string).slice(0, 64),
      tool: (t.tool as string).slice(0, 64),
      level: t.level as LocalTool["level"],
      purpose: typeof t.purpose === "string" ? t.purpose.slice(0, 300) : "",
      shareable: t.shareable === true,
      runsIn: t.runs_in === "container" || t.runs_in === "vm" ? t.runs_in : "host",
    }));
}

/** The share form's checks before the call (the runtime checks again); "" when fine. */
export function shareFormProblem(f: { gatewayUrl: string; apiKey: string; projectId: string; name: string; picked: number }): string {
  const url = f.gatewayUrl.trim();
  if (!/^https:\/\/[^\s/?#@]+\/?$/.test(url) && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?\/?$/.test(url))
    return "The gateway address must start with https:// (plain http only for 127.0.0.1), with no path.";
  if (!/^[\x21-\x7e]{16,512}$/.test(f.apiKey)) return "Paste your API key for this gateway (16 or more characters, no spaces).";
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(f.projectId.trim())) return "Give the project id from the gateway.";
  if (!/^[a-z][a-z0-9_]{0,15}$/.test(f.name)) return "The share name uses a-z, 0-9 and _ (up to 16, starting with a letter).";
  if (f.picked < 1 || f.picked > 32) return "Pick 1 to 32 tools to share.";
  return "";
}

/** Where shared tools run, in words; anything not known to be contained is "directly" (CWE-451). */
export const wallWords = (v: string | undefined): string => (v === "vm" ? "In a virtual machine" : v === "container" ? "In a container" : "Directly on this computer");

const key = (t: { server: string; tool: string }) => `${t.server}.${t.tool}`;

export function ToolShare() {
  const bridge = useBridge();
  const [status, setStatus] = useState<Status | null>(null);
  const [tools, setTools] = useState<LocalTool[] | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [gatewayUrl, setGatewayUrl] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [caPem, setCaPem] = useState("");
  const [projectId, setProjectId] = useState("");
  const [name, setName] = useState("my_tools");
  const [problem, setProblem] = useState("");
  const first = useAsync(() => asLoad(bridge.runtime.call<Status>("toolShareStatus")), []);
  const st = status ?? first.data ?? null;

  const refresh = async () => {
    const r = await bridge.runtime.call<Status>("toolShareStatus");
    if (r.ok) setStatus(r.data ?? null);
    else setProblem(r.error);
  };
  const loadTools = async () => {
    setProblem("");
    const r = await bridge.runtime.call<unknown>("toolShareLocalTools");
    if (!r.ok) return setProblem(r.error);
    const rows = localToolRows(r.data);
    setTools(rows);
    // Read-only tools are suggested; write and destructive ones must be ticked on purpose.
    setPicked(new Set(rows.filter((t) => t.shareable && t.level === "readonly").map(key)));
  };
  const start = async () => {
    setProblem("");
    const chosen = (tools ?? []).filter((t) => t.shareable && picked.has(key(t)));
    const p = shareFormProblem({ gatewayUrl, apiKey, projectId, name, picked: chosen.length });
    if (p) return setProblem(p);
    const r = await bridge.runtime.call<unknown>("toolShareStart", {
      gateway_url: gatewayUrl.trim(),
      api_key: apiKey,
      ca_pem: caPem.trim() === "" ? undefined : caPem,
      project_id: projectId.trim(),
      name,
      tools: chosen.map((t) => ({ server: t.server, tool: t.tool })),
    });
    // SECURITY: the key now lives only in the runtime's memory; drop the typed copy (CWE-522).
    setApiKey("");
    if (!r.ok) return setProblem(r.error);
    await refresh();
  };
  const stop = async (id: string) => {
    setProblem("");
    const r = await bridge.runtime.call<unknown>("toolShareStop", { id });
    if (!r.ok) setProblem(r.error);
    await refresh();
  };
  const decide = async (call_id: string, approve: boolean) => {
    setProblem("");
    const r = await bridge.runtime.call<unknown>("toolShareDecide", { call_id, approve });
    if (!r.ok) setProblem(r.error);
    await refresh();
  };

  const running = (st?.shares ?? []).filter((s) => s.state === "running" || s.state === "stopping");
  return (
    <div className="grid cols-2" style={{ alignItems: "start" }}>
      <Card
        title="Share tools into a P2P-AI project"
        subtitle="Members' agent runs in one project can call the tools you pick. The tools run here; only results leave."
        actions={<Badge tone={running.length ? "ok" : "neutral"}>{running.length ? `${running.length} sharing` : "Not sharing"}</Badge>}
      >
        <div className="stack">
          {st && st.mcp_configured === false ? (
            <Callout tone="warn" title="Needs a gateway and a runtime that you start yourself">
              A runtime that this app starts never gets access to the MCP gateway, so it cannot share tools. Start the MCP gateway by hand with a token of your own, and nexus-runtime
              by hand with --enable-p2p-control, NEXUS_MCP_GATEWAY_URL (the address of the gateway on this computer) and NEXUS_MCP_GATEWAY_TOKEN (the same token).
            </Callout>
          ) : null}
          <ul className="checklist">
            <li>
              <span style={{ flex: 1 }}>Read-only tools run when a member's run calls them</span>
              <Badge tone="ok">Automatic</Badge>
            </li>
            <li>
              <span style={{ flex: 1 }}>Write and destructive calls, and calls the gateway flags, wait for you here (4 minutes)</span>
              <Badge tone="warn">Each time</Badge>
            </li>
            <li>
              <span style={{ flex: 1 }}>Results that look like they hold a key or password are withheld</span>
              <Badge tone="ok">Always</Badge>
            </li>
          </ul>
          <Field label="Gateway address" htmlFor="ts-gw" hint="Your P2P-AI gateway's API address, https://...">
            <Input id="ts-gw" value={gatewayUrl} onChange={(e) => setGatewayUrl(e.target.value)} placeholder="https://gateway.example.org" />
          </Field>
          <Field label="Your API key for that gateway" htmlFor="ts-key" hint="Kept in the runtime's memory only; ask the gateway owner for a key.">
            <Input id="ts-key" type="password" autoComplete="off" value={apiKey} onChange={(e) => setApiKey(e.target.value)} />
          </Field>
          <Field label="Gateway CA certificate (optional)" htmlFor="ts-ca" hint="For a gateway with its own certificate authority: paste its ca.pem.">
            <TextArea id="ts-ca" rows={3} value={caPem} onChange={(e) => setCaPem(e.target.value)} />
          </Field>
          <Field label="Project id" htmlFor="ts-project">
            <Input id="ts-project" value={projectId} onChange={(e) => setProjectId(e.target.value)} />
          </Field>
          <Field label="Share name" htmlFor="ts-name" hint="Runs see tools as <name>.<server>.<tool>.">
            <Input id="ts-name" value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <div className="row">
            <Button onClick={loadTools}>Show my tools</Button>
            <Button variant="primary" onClick={start} disabled={!tools}>
              Start sharing
            </Button>
            <Button onClick={refresh}>Refresh</Button>
          </div>
          {tools ? (
            tools.length === 0 ? (
              <div className="muted small">The MCP gateway offers no tools.</div>
            ) : (
              <TableWrap label="Local tools">
                <table>
                  <thead>
                    <tr>
                      <th>Share</th>
                      <th>Tool</th>
                      <th>Level</th>
                      <th>Runs</th>
                      <th>What it does</th>
                    </tr>
                  </thead>
                  <tbody>
                    {tools.map((t) => (
                      <tr key={key(t)}>
                        <td>
                          <input
                            type="checkbox"
                            aria-label={`Share ${key(t)}`}
                            disabled={!t.shareable}
                            checked={picked.has(key(t))}
                            onChange={(e) => {
                              const next = new Set(picked);
                              if (e.target.checked) next.add(key(t));
                              else next.delete(key(t));
                              setPicked(next);
                            }}
                          />
                        </td>
                        <td>{key(t)}{t.shareable ? null : <span className="muted small"> (name not shareable)</span>}</td>
                        <td>
                          <Badge tone={t.level === "readonly" ? "ok" : t.level === "write" ? "warn" : "danger"}>{t.level}</Badge>
                        </td>
                        <td>
                          <Badge tone={t.runsIn === "host" ? "warn" : "ok"}>{wallWords(t.runsIn)}</Badge>
                        </td>
                        <td className="small">{t.purpose}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableWrap>
            )
          ) : null}
          {problem ? <Callout tone="danger">{problem}</Callout> : null}
        </div>
      </Card>
      <div className="stack">
        <Card title="Waiting for you" subtitle="Calls that need your yes before they run on this computer.">
          {(st?.pending ?? []).length === 0 ? (
            <div className="muted small">Nothing is waiting.</div>
          ) : (
            <div className="stack">
              {(st?.pending ?? []).map((p) => (
                <div key={p.call_id} className="stack">
                  <KeyValues
                    items={[
                      ["Tool", `${p.tool} (${p.level})`],
                      ["Asked by", `run ${p.run_id}, key ${p.caller_key_id}`],
                      ["Why it waits", p.ask_owner ? "the run's owner approved it; the gateway asks you too" : `a ${p.level} tool`],
                    ]}
                  />
                  <pre className="code small" style={{ whiteSpace: "pre-wrap" }}>{p.arguments_preview}</pre>
                  <div className="row">
                    <Button variant="primary" onClick={() => decide(p.call_id, true)}>
                      Run it
                    </Button>
                    <Button onClick={() => decide(p.call_id, false)}>Decline</Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
        <Card title="Your shares" subtitle="Stop a share at any time; it also ends when this app stops polling.">
          {(st?.shares ?? []).length === 0 ? (
            <div className="muted small">No share yet.</div>
          ) : (
            <div className="stack">
              {(st?.shares ?? []).map((s) => (
                <div key={s.id} className="stack">
                  <KeyValues
                    items={[
                      ["Share", `${s.name} (${s.id}), ${s.state}`],
                      ["Project", `${s.project_id} on ${s.gateway}`],
                      ["Tools", s.tools.map((t) => `${t.server}.${t.tool}`).join(", ")],
                      ["Runs", wallWords(s.runs_in)],
                      ["Calls", `${s.answered} answered, ${s.declined} declined, ${s.failed} failed`],
                      ["Ends", s.expires_at ? new Date(s.expires_at * 1000).toLocaleString() : "with the gateway's default"],
                    ]}
                  />
                  {s.state === "running" ? (
                    <div>
                      <Button onClick={() => stop(s.id)}>Stop sharing</Button>
                    </div>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
