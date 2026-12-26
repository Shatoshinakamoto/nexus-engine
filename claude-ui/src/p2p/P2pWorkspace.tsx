/**
 * File: claude-ui/src/p2p/P2pWorkspace.tsx
 * Purpose: The "P2P-AI Network" workspace of NEXUS Desktop (roadmap E6/E7; choice X5 option A, decided 2026-12-12
 *          under the owner's auto-decide rule): its own sidebar menu with the role switch (Node / Both / Gateway) and
 *          the 15 pages, plus the status pill. Each built page is a real page over the owner-local runtime routes
 *          `/v1/nexus/p2p/control/*` (crates/nexus-p2p-core inside nexus-runtime, the recorded copy of P2P-AI's
 *          desktop core, choice X3); a planned page says what it waits for.
 * Inputs: bridge actions `p2pControl*`, `p2pNode*`, `p2pGateway*`, `toolShare*`; the app's audit list.
 * Outputs: the same actions. Writes, starts, stops, approvals and key changes are SENSITIVE_RUNTIME_ACTIONS, so the
 *          shell asks for native confirmation and records an audit entry for each (NIST AC-3, AU-2).
 * Security: the runtime answers only with --enable-p2p-control and never on the volunteer profile (NIST AC-3, CM-7);
 *          all runtime text renders as React text (CWE-79); lists are bounded (CWE-400); no secret passes through the
 *          webview: keys and join files are written by the runtime to owner-only files and only the path is shown
 *          (CWE-522, CWE-532); page and role ids are allow-listed (CWE-20).
 * Dependencies: React, the shared component kit, the bridge, ./model, ./rows, and the existing cards ShareCompute,
 *          GatewayAdmin and ToolShare.
 */

import { useEffect, useState, type ReactNode } from "react";
import { KeyLimits } from "../components/KeyLimits";
import { Icon, type IconName } from "../components/Icon";
import { GatewayAdmin, certWarning, nodeRows, parseCap } from "../components/GatewayAdmin";
import { ShareCompute, isolationText, liveLines } from "../components/ShareCompute";
import { ToolShare } from "../components/ToolShare";
import { Badge, Button, Callout, Card, Dot, Field, KeyValues, Segmented, Select, TableWrap, Input } from "../components/ui";
import { NumberInput } from "../components/pickers";
import { asLoad, useBridge } from "../lib/bridge-context";
import { openP2pPage, setP2pRole, setWorkspace, useApp, useAsync } from "../lib/store";
import { P2P_PAGES, P2P_ROLES, p2pPage, pagesForRole, roleLabel, statusPillText, type P2pPageId, type P2pRole } from "./model";
import { FILES_AREA_TEXT, accountView, bytesText, clientName, sessionRows, commandLine, engineName, filesAreas, filesView, keyTotals, keyUseRows, nodeView, p2pAuditRows, splitView, type FilesArea } from "./rows";

const PAGE_ICON: Record<P2pPageId, IconName> = {
  setup: "settings", models: "cube", split: "layers", nodes: "users", keys: "key", gateway: "globe", network: "link",
  connectivity: "graph", containers: "shield", activity: "activity", insight: "gauge", files: "folder", security: "lock",
  account: "users", other: "wrench",
};

/** The two-way switch at the top of the window's sidebar (X5): NEXUS / P2P-AI Network. */
export function WorkspaceSwitch() {
  const workspace = useApp((s) => s.workspace);
  return (
    <div style={{ padding: "0 10px 10px" }}>
      <Segmented<"nexus" | "p2p">
        label="Workspace"
        value={workspace}
        onChange={setWorkspace}
        options={[
          { value: "nexus", label: "NEXUS" },
          { value: "p2p", label: "P2P-AI Network" },
        ]}
      />
    </div>
  );
}

/** The sidebar body while the P2P-AI Network workspace is on: the role switch, then the role's pages. */
export function P2pMenu() {
  const role = useApp((s) => s.p2pRole);
  const page = useApp((s) => s.p2pPage);
  return (
    <>
      <div className="nav-group-label">This computer is a</div>
      <div style={{ padding: "0 10px 8px" }}>
        <Segmented<P2pRole>
          label="P2P-AI role"
          value={role}
          onChange={setP2pRole}
          options={P2P_ROLES.map((r) => ({ value: r, label: roleLabel(r) }))}
        />
      </div>
      <div className="nav-group-label">P2P-AI Network</div>
      {pagesForRole(role).map((p) => (
        <button key={p.id} type="button" className="nav-item" aria-current={page === p.id ? "page" : undefined} title={p.sub} onClick={() => openP2pPage(p.id)}>
          <Icon name={PAGE_ICON[p.id]} />
          <span className="nav-label">{p.label}</span>
          {p.built ? null : (
            <span className="nav-badge">
              <Badge tone="neutral">Soon</Badge>
            </span>
          )}
        </button>
      ))}
    </>
  );
}

/** Status-bar pill: the P2P-AI role and whether the node runs, shown from either workspace (X5). */
export function P2pStatusPill() {
  const bridge = useBridge();
  const role = useApp((s) => s.p2pRole);
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const node = useAsync(
    () => (runtimeUp ? asLoad(bridge.runtime.call<unknown>("p2pNodeStatus")) : Promise.resolve({ ok: false as const, error: "runtime stopped" })),
    [runtimeUp, bridge],
    15_000,
  );
  // Nothing to show until the control routes answer (they are off by default), so the bar stays quiet for most people.
  if (!node.data) return null;
  const state = nodeView(node.data).state;
  return (
    <button type="button" className="status-pill" onClick={() => openP2pPage("network")} title="Open the P2P-AI Network pages">
      <Dot tone={state === "running" ? "ok" : "neutral"} />
      {statusPillText(role, state)}
    </button>
  );
}

/** Shown when the control routes answer an error (off, or the volunteer profile): says how to turn them on. */
function Off({ error }: { error: string }) {
  return (
    <Callout tone="info" title="The P2P-AI control routes are not available">
      {error} Turn on the P2P-AI control routes in Settings › Services › NEXUS Runtime, then restart the runtime. They are off by default and are never on with the P2P-AI volunteer profile.
    </Callout>
  );
}

function SetupPage() {
  const bridge = useBridge();
  const role = useApp((s) => s.p2pRole);
  const status = useAsync(() => asLoad(bridge.runtime.call<{ enabled?: boolean; options?: number; options_sha256?: string }>("p2pControlStatus")), []);
  const [line, setLine] = useState("");
  const [problem, setProblem] = useState("");
  const build = async () => {
    setProblem("");
    // SECURITY: the runtime builds the array from the allow-listed options list and returns it; this page never runs it (CWE-78).
    const r = await bridge.runtime.call<{ args?: string[]; program?: string }>("p2pControlArgs", { role: role === "both" ? "both" : role });
    if (!r.ok) return setProblem(r.error);
    setLine(commandLine(r.data?.program, r.data?.args));
  };
  if (status.error) return <Off error={status.error} />;
  return (
    <Card title="Setup command" subtitle={`For the ${roleLabel(role)} role, from P2P-AI's own options list (${status.data?.options ?? "…"} options).`}>
      <div className="stack">
        <div>
          <Button variant="primary" onClick={build}>Show the setup command</Button>
        </div>
        {line ? <pre className="mono small" aria-label="Setup command">{line}</pre> : null}
        <div className="muted small">The command is shown, never run here. To join a gateway with this computer's bundled node, use Network.</div>
        {problem ? <Callout tone="danger">{problem}</Callout> : null}
      </div>
    </Card>
  );
}

function ModelsPage() {
  const bridge = useBridge();
  const node = useAsync(() => asLoad(bridge.runtime.call<unknown>("p2pNodeStatus")), [], 10_000);
  if (node.error) return <Off error={node.error} />;
  const v = nodeView(node.data);
  return (
    <Card title="Models this node serves" actions={<Badge tone={v.state === "running" ? "ok" : "neutral"}>{v.state}</Badge>}>
      <KeyValues
        items={[
          ["Allowed models", v.models.join(", ") || "none: the node is not set up yet (Network)"],
          ["Loaded now", v.loaded.join(", ") || "none"],
          ["Engine", v.modelEngine || "ollama"],
          ["Native NEXUS lane", v.nativeLane ? "on (parity-listed models only)" : "off"],
        ]}
      />
    </Card>
  );
}

/** Split (read-only): starting the helper fills both GPUs, so it stays a GPU job the person starts in P2P-AI's own app. */
function SplitPage() {
  const bridge = useBridge();
  const split = useAsync(() => asLoad(bridge.runtime.call<unknown>("p2pSplitStatus")), [], 15_000);
  if (split.error) return <Off error={split.error} />;
  const v = splitView(split.data);
  if (!v.configured) {
    return (
      <Callout tone="info" title="No split model is set up">
        Your gateway's setup has no "Split a big model across my GPUs" choice. Run setup with --split-model (Setup shows the command) and this page shows the model and where it is split.
      </Callout>
    );
  }
  return (
    <div className="stack">
      <Card title="Split model" subtitle="One model on two GPUs of this computer, served by your gateway under the name below." actions={v.helperFound ? <Badge tone="neutral">helper found</Badge> : <Badge tone="warn">split helper missing in split-bin</Badge>}>
        <KeyValues
          items={[
            ["Model", `${v.modelName || "unnamed"} (${v.arch || "unknown"}, ${bytesText(v.modelBytes)})`],
            ["First GPU", `GPU ${v.headGpu}: layers 0-${Math.max(v.split - 1, 0)} (${v.backend || "unknown"})`],
            ["Second GPU", `GPU ${v.tailGpu}: layers ${v.split}-${Math.max(v.layers - 1, 0)}`],
            ["Engine", v.lastEngine ? `${engineName(v.lastEngine)} (last start: ${v.lastEngineReason || "chosen"})` : `${engineName(v.engine)} (setting)`],
          ]}
        />
        <p className="muted small">This page only reads. Starting the split fills both GPUs and may stall the display, so it is started on purpose in P2P-AI's own app, never from here.</p>
      </Card>
      {v.logs.map((l) => (
        <Card key={l.title} title={l.title}>
          <pre className="mono small" aria-label={l.title}>{l.lines.join("\n")}</pre>
        </Card>
      ))}
    </div>
  );
}

/** Files (read-only): names, sizes and dates of three folders the runtime chooses; contents are never read. */
function FilesPage() {
  const bridge = useBridge();
  const role = useApp((s) => s.p2pRole);
  const areas = filesAreas(role);
  const [picked, setPicked] = useState<FilesArea>(areas[0]);
  // A role change can remove the picked folder (node role has only its own); fall back to the first the role has.
  const area = areas.includes(picked) ? picked : areas[0];
  const list = useAsync(() => asLoad(bridge.runtime.call<unknown>("p2pFilesList", { area })), [area], 20_000);
  // The runtime's own "control is off" answer gets the same how-to-turn-it-on message as every page; other errors (for example no gateway folder) stay on the page beside the folder switch.
  if (list.error && /control is off|enable-p2p-control/i.test(list.error)) return <Off error={list.error} />;
  const v = filesView(list.data);
  const text = FILES_AREA_TEXT[area];
  return (
    <Card title={text.label} subtitle={text.about} actions={<Button onClick={list.refresh}>Refresh</Button>}>
      <div className="stack">
        {areas.length > 1 ? (
          <Segmented<FilesArea> label="Folder" value={area} onChange={setPicked} options={areas.map((a) => ({ value: a, label: FILES_AREA_TEXT[a].label }))} />
        ) : null}
        {list.error ? <Callout tone="warn">{list.error}</Callout> : null}
        {!list.error && !v.exists ? <div className="muted small">This folder does not exist yet. It appears after setup.</div> : null}
        {v.exists && v.rows.length === 0 ? <div className="muted small">The folder is empty.</div> : null}
        {v.rows.length > 0 ? (
          <TableWrap label="Files">
            <table>
              <thead><tr><th>Name</th><th>Kind</th><th>Size</th><th>Changed</th><th>Private</th></tr></thead>
              <tbody>
                {v.rows.map((r) => (
                  <tr key={r.name}>
                    <td className="mono">{r.name}{r.kind === "dir" ? "/" : ""}</td>
                    <td>{r.kind}</td>
                    <td>{r.kind === "file" ? bytesText(r.bytes) : ""}</td>
                    <td>{r.modified > 0 ? new Date(r.modified * 1000).toLocaleString() : ""}</td>
                    <td>{r.ownerOnly ? "owner only" : ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        ) : null}
        {v.truncated ? <div className="muted small">Only the first 500 names are shown.</div> : null}
        <p className="muted small">Names, sizes and dates only. A link is shown as a link and never followed. Nothing here opens or changes a file.</p>
      </div>
    </Card>
  );
}

/** Account: sign in at the account service in the browser (PKCE); no token ever reaches this page. */
function AccountPage() {
  const bridge = useBridge();
  const [home, setHome] = useState("");
  const [fast, setFast] = useState(false);
  const [problem, setProblem] = useState("");
  const [note, setNote] = useState("");
  const [copied, setCopied] = useState(false);
  const [sessions, setSessions] = useState<ReturnType<typeof sessionRows> | null>(null);
  // While a browser sign-in waits, ask every 2 s; otherwise once a minute.
  const acct = useAsync(() => asLoad(bridge.runtime.call<unknown>("p2pAccountStatus")), [fast], fast ? 2_000 : 60_000);
  const v = accountView(acct.data);
  useEffect(() => {
    if (fast && acct.data && !v.waiting) setFast(false);
    if (!home && v.suggestedHome) setHome(v.suggestedHome);
  }, [fast, acct.data, v.waiting, v.suggestedHome, home]);
  if (acct.error) return <Off error={acct.error} />;
  const begin = async () => {
    setProblem("");
    setNote("");
    // SECURITY: the runtime checks the address (https, or http only for 127.0.0.1 / [::1] with a port) before anything starts.
    const r = await bridge.runtime.call<unknown>("p2pAccountBegin", { home: home.trim() });
    if (!r.ok) return setProblem(r.error);
    setFast(true);
    acct.refresh();
  };
  const cancel = async () => {
    await bridge.runtime.call<unknown>("p2pAccountCancel", {});
    setFast(false);
    acct.refresh();
  };
  const signOut = async () => {
    setProblem("");
    const r = await bridge.runtime.call<unknown>("p2pAccountSignOut", {});
    if (!r.ok) return setProblem(r.error);
    setSessions(null);
    setNote("Signed out.");
    acct.refresh();
  };
  const loadSessions = async () => {
    setProblem("");
    const r = await bridge.runtime.call<unknown>("p2pAccountSessions");
    if (!r.ok) return setProblem(r.error);
    setSessions(sessionRows(r.data));
  };
  const end = async (id: string) => {
    setProblem("");
    const r = await bridge.runtime.call<unknown>("p2pAccountEndSession", { id });
    if (!r.ok) return setProblem(r.error);
    await loadSessions();
  };
  const copy = () => {
    void navigator.clipboard?.writeText(v.signInUrl).then(() => setCopied(true), () => setProblem("The clipboard is not available. Select the address and copy it."));
  };
  return (
    <div className="stack">
      {v.notice ? <Callout tone="warn">{v.notice}</Callout> : null}
      {v.signedIn ? (
        <Card title="Signed in" subtitle={`At ${v.host}`} actions={<Button onClick={signOut}>Sign out</Button>}>
          <KeyValues
            items={[
              ["E-mail", v.profile?.email || "not loaded (the account service did not answer)"],
              ["Name", v.profile?.name || "none"],
              ["Second factor", v.profile ? (v.profile.totp || v.profile.passkeys > 0 ? "on" : "off") : "unknown"],
            ]}
          />
          {v.mustChange ? <Callout tone="warn">The operator gave you a one-time password. Pick your own at your account service before you use the account elsewhere.</Callout> : null}
          <div className="stack">
            <div><Button onClick={loadSessions}>Where am I signed in?</Button></div>
            {sessions && sessions.length === 0 ? <div className="muted small">No sessions listed.</div> : null}
            {sessions && sessions.length > 0 ? (
              <TableWrap label="Sessions">
                <table>
                  <thead><tr><th>App</th><th>Device</th><th>Last used</th><th /></tr></thead>
                  <tbody>
                    {sessions.map((s) => (
                      <tr key={s.id}>
                        <td>{clientName(s.client)}{s.current ? " (this one)" : ""}</td>
                        <td>{s.device || "unknown"}</td>
                        <td>{s.lastUsed > 0 ? new Date(s.lastUsed * 1000).toLocaleString() : "never"}</td>
                        <td>{s.current ? null : <Button onClick={() => end(s.id)}>End</Button>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableWrap>
            ) : null}
          </div>
        </Card>
      ) : (
        <Card title="Sign in with a P2P-AI account" subtitle="You sign in at your account service in your own browser; this app never sees your password.">
          <div className="stack">
            <Field label="Account service address" htmlFor="p2p-account-home" hint="https://host[:port][/path]">
              <Input id="p2p-account-home" value={home} onChange={(e) => setHome(e.target.value)} placeholder="https://accounts.example.org" disabled={v.waiting} />
            </Field>
            {v.waiting ? (
              <div className="stack">
                <Callout tone="info" title="Finish the sign-in in your browser">
                  Open this address in your browser and sign in. The page below updates by itself. It waits up to 5 minutes.
                </Callout>
                {v.signInUrl ? <pre className="mono small" aria-label="Sign-in address" style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{v.signInUrl}</pre> : null}
                <div>
                  <Button onClick={copy}>{copied ? "Copied" : "Copy the address"}</Button> <Button onClick={cancel}>Cancel</Button>
                </div>
              </div>
            ) : (
              <div><Button variant="primary" onClick={begin} disabled={home.trim() === ""}>Sign in</Button></div>
            )}
          </div>
        </Card>
      )}
      {note ? <Callout tone="ok">{note}</Callout> : null}
      {problem ? <Callout tone="danger">{problem}</Callout> : null}
      <Card title="Done in P2P-AI's own app">
        <p className="muted small">Changing your password, filling in your gateway's account sign-in option, the gateway check, and the operator and contributor sign-ins stay in P2P-AI's desktop app. The sign-in kept here lives in this runtime's memory only and ends when the runtime restarts.</p>
      </Card>
    </div>
  );
}

function NodesPage() {
  const bridge = useBridge();
  const [trust, setTrust] = useState("private");
  const [problem, setProblem] = useState("");
  const nodes = useAsync(() => asLoad(bridge.runtime.call<unknown>("p2pGatewayNodes")), [], 15_000);
  if (nodes.error) return <Off error={nodes.error} />;
  const rows = nodeRows(nodes.data);
  const act = async (action: "p2pGatewayApprove" | "p2pGatewayRevoke", peer_id: string) => {
    setProblem("");
    const r = await bridge.runtime.call<unknown>(action, action === "p2pGatewayApprove" ? { peer_id, trust } : { peer_id });
    if (!r.ok) setProblem(r.error);
    nodes.refresh();
  };
  return (
    <Card title="Attached nodes" subtitle="Names and models are claims made by other people's nodes.">
      <div className="stack">
        <Field label="Trust given to nodes you approve" htmlFor="p2p-nodes-trust">
          <Select id="p2p-nodes-trust" value={trust} onChange={(e) => setTrust(e.target.value)} options={[{ value: "private", label: "Private (my own computer)" }, { value: "trusted", label: "Trusted" }, { value: "public", label: "Public" }]} />
        </Field>
        {rows.length === 0 ? (
          <div className="muted small">No node has attached yet.</div>
        ) : (
          <TableWrap label="Attached nodes">
            <table>
              <thead><tr><th>Node</th><th>Models</th><th>Approved</th><th /></tr></thead>
              <tbody>
                {rows.map((n) => (
                  <tr key={n.peer_id}>
                    <td title={n.peer_id}>{n.node_name || n.peer_id.slice(0, 12)}</td>
                    <td>{n.models.join(", ") || "none"}</td>
                    <td>{n.approved === null ? "not required" : n.approved ? "yes" : "waiting"}</td>
                    <td>
                      {n.approved === false ? <Button onClick={() => act("p2pGatewayApprove", n.peer_id)}>Approve</Button> : null}
                      {n.approved === true ? <Button onClick={() => act("p2pGatewayRevoke", n.peer_id)}>Revoke</Button> : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
        {problem ? <Callout tone="danger">{problem}</Callout> : null}
      </div>
    </Card>
  );
}

function KeysPage() {
  const bridge = useBridge();
  const keys = useAsync(() => asLoad(bridge.runtime.call<unknown>("p2pGatewayKeys")), []);
  const [name, setName] = useState("");
  const [cap, setCap] = useState("");
  const [trust, setTrust] = useState("private");
  const [note, setNote] = useState("");
  const [problem, setProblem] = useState("");
  if (keys.error) return <Off error={keys.error} />;
  const rows = keyUseRows(keys.data);
  const create = async () => {
    setProblem("");
    setNote("");
    const c = parseCap(cap);
    if (c === null) return setProblem("The monthly token cap must be a whole number, or empty for the gateway's default.");
    const r = await bridge.runtime.call<{ file?: string }>("p2pGatewayKeyCreate", { name, monthly_cap: c, min_trust: trust });
    if (!r.ok) return setProblem(r.error);
    setNote(`The key was written to ${String(r.data?.file ?? "")}. Send that file over a private channel.`);
    setName("");
    keys.refresh();
  };
  const del = async (id: string) => {
    setProblem("");
    const r = await bridge.runtime.call<unknown>("p2pGatewayKeyDelete", { id });
    if (!r.ok) setProblem(r.error);
    keys.refresh();
  };
  const join = async () => {
    setProblem("");
    setNote("");
    const r = await bridge.runtime.call<{ file?: string; expires?: string }>("p2pGatewayJoinFile", { hours: 24 });
    if (!r.ok) return setProblem(r.error);
    setNote(`Join file written to ${String(r.data?.file ?? "")} (valid until ${String(r.data?.expires ?? "")}). Send it over a private channel.`);
  };
  return (
    <Card title="API keys and join files" actions={<Button onClick={join}>Issue a join file (24 h)</Button>}>
      <div className="stack">
        {rows.length === 0 ? <div className="muted small">No keys yet.</div> : null}
        {rows.map((k) => (
          <KeyValues key={k.id} items={[["Key", `${k.name} (${k.id})`], ["Monthly cap", k.monthly_cap === null ? "none" : String(k.monthly_cap)], ["Use this month", `${k.total_tokens} tokens, ${k.requests} requests`], ["Lowest node trust", k.min_trust || "default"], ["", <div className="row" key="d"><KeyLimits of={k} onSaved={keys.refresh} /><Button onClick={() => del(k.id)}>Delete key</Button></div>]]} />
        ))}
        <Field label="New key for" htmlFor="p2p-key-name"><Input id="p2p-key-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="name or email" /></Field>
        <Field label="Monthly token cap" htmlFor="p2p-key-cap" hint="Empty for the gateway's default."><NumberInput id="p2p-key-cap" value={cap} onChange={(e) => setCap(e.target.value)} min={1} step={1} /></Field>
        <Field label="Lowest node trust for this key's prompts" htmlFor="p2p-key-trust">
          <Select id="p2p-key-trust" value={trust} onChange={(e) => setTrust(e.target.value)} options={[{ value: "private", label: "Private (my own nodes)" }, { value: "trusted", label: "Trusted" }, { value: "public", label: "Public" }]} />
        </Field>
        <div><Button variant="primary" onClick={create} disabled={name.trim() === ""}>Create key</Button></div>
        {note ? <Callout tone="ok">{note}</Callout> : null}
        {problem ? <Callout tone="danger">{problem}</Callout> : null}
      </div>
    </Card>
  );
}

function GatewayPage() {
  return <GatewayAdmin />;
}

function NetworkPage() {
  return <ShareCompute />;
}

function ConnectivityPage() {
  const bridge = useBridge();
  const node = useAsync(() => asLoad(bridge.runtime.call<unknown>("p2pNodeStatus")), [], 10_000);
  if (node.error) return <Off error={node.error} />;
  const v = nodeView(node.data);
  const live = liveLines((node.data as { live?: unknown } | null)?.live);
  return (
    <Card title="How this node reaches its gateway">
      <KeyValues
        items={[
          ["Gateway", v.gatewayUrl || "not joined yet (Network)"],
          ["Gateway id", v.gatewayId || "none"],
          ["Serves the public network", v.servePublic ? "yes" : "no"],
          ["Node", v.state],
          ...live,
        ]}
      />
    </Card>
  );
}

function ContainersPage() {
  const bridge = useBridge();
  const node = useAsync(() => asLoad(bridge.runtime.call<{ running?: { isolation?: unknown } }>("p2pNodeStatus")), [], 15_000);
  if (node.error) return <Off error={node.error} />;
  return (
    <Card title="Isolation of the node">
      <KeyValues items={[["Node process", nodeView(node.data).state], ["Isolation", isolationText(node.data?.running?.isolation)]]} />
      <p className="muted small">P2P-AI's Docker setup lists containers on its own app. The node bundled here is a supervised native process with an owner-only folder.</p>
    </Card>
  );
}

function ActivityPage() {
  const audit = useApp((s) => s.audit);
  const rows = p2pAuditRows(audit);
  return (
    <Card title="P2P-AI actions you confirmed" subtitle="From this app's tamper-evident audit log. Never contents.">
      {rows.length === 0 ? (
        <div className="muted small">Nothing yet.</div>
      ) : (
        <TableWrap label="P2P-AI actions">
          <table>
            <thead><tr><th>When</th><th>Action</th><th>Result</th></tr></thead>
            <tbody>
              {rows.map((a) => (
                <tr key={a.seq}><td>{new Date(a.ts).toLocaleString()}</td><td>{a.action}</td><td>{a.decision}</td></tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      )}
    </Card>
  );
}

function InsightPage() {
  const bridge = useBridge();
  const keys = useAsync(() => asLoad(bridge.runtime.call<unknown>("p2pGatewayKeys")), [], 30_000);
  if (keys.error) return <Off error={keys.error} />;
  const rows = keyUseRows(keys.data);
  const t = keyTotals(rows);
  return (
    <Card title="Use this month">
      <KeyValues items={[["Keys", String(t.keys)], ["Tokens", String(t.tokens)], ["Requests", String(t.requests)], ["Keys at their cap", t.overCap.join(", ") || "none"]]} />
    </Card>
  );
}

function SecurityPage() {
  const bridge = useBridge();
  const status = useAsync(() => asLoad(bridge.runtime.call<{ enabled?: boolean; options_sha256?: string; options?: number }>("p2pControlStatus")), []);
  const gw = useAsync(() => asLoad(bridge.runtime.call<{ configured?: boolean; tls_certificate?: unknown; ca_certificate?: unknown }>("p2pGatewayStatus")), []);
  if (status.error) return <Off error={status.error} />;
  const warns = [certWarning("TLS certificate", gw.data?.tls_certificate), certWarning("certificate authority", gw.data?.ca_certificate)].filter((w) => w !== "");
  return (
    <div className="stack">
      {warns.map((w) => <Callout key={w} tone="warn">{w}</Callout>)}
      <Card title="Control routes">
        <KeyValues
          items={[
            ["Routes on", status.data?.enabled ? "yes (this computer only, no token)" : "no"],
            ["Options list", `${status.data?.options ?? "?"} options, SHA-256 ${String(status.data?.options_sha256 ?? "").slice(0, 16)}`],
            ["Gateway set up here", gw.data?.configured ? "yes" : "no"],
          ]}
        />
      </Card>
    </div>
  );
}

function OtherPage() {
  return <ToolShare />;
}

function PlannedPage({ id }: { id: P2pPageId }) {
  const def = p2pPage(id);
  return (
    <Callout tone="info" title={`${def.label} is planned`}>
      {def.sub} It waits for: {def.needs ?? "a route in the control routes"}
    </Callout>
  );
}

const BUILT: Partial<Record<P2pPageId, () => ReactNode>> = {
  setup: () => <SetupPage />, models: () => <ModelsPage />, split: () => <SplitPage />, files: () => <FilesPage />, account: () => <AccountPage />, nodes: () => <NodesPage />, keys: () => <KeysPage />,
  gateway: () => <GatewayPage />, network: () => <NetworkPage />, connectivity: () => <ConnectivityPage />,
  containers: () => <ContainersPage />, activity: () => <ActivityPage />, insight: () => <InsightPage />,
  security: () => <SecurityPage />, other: () => <OtherPage />,
};

/** The content area for the current page. A page the role does not have falls back to Setup (allow-list). */
export function P2pWorkspace() {
  const role = useApp((s) => s.p2pRole);
  const page = useApp((s) => s.p2pPage);
  const allowed = pagesForRole(role).some((p) => p.id === page) ? page : "setup";
  const def = p2pPage(allowed);
  const render = def.built ? BUILT[allowed] : undefined;
  return (
    <div className="stack">
      <p className="muted">{def.sub}</p>
      {render ? render() : <PlannedPage id={allowed} />}
    </div>
  );
}

export const P2P_PAGE_COUNT = P2P_PAGES.length;
