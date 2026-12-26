/**
 * File: claude-ui/src/components/GatewayAdmin.tsx
 * Purpose: The owner's own P2P-AI gateway, run from NEXUS Desktop (p2p porting plan, Phase A step 3; Phase D):
 *          see the nodes that attached and approve or revoke each, give people user API keys (limits and use shown,
 *          never the secret), and issue join files. Backed by the runtime routes `/v1/nexus/p2p/control/gateway/*`,
 *          which use P2P-AI's own desktop core (crates/nexus-p2p-core) against the gateway's admin API on 127.0.0.1.
 * Inputs: `p2pGateway*` bridge actions; the person's clicks and form values.
 * Outputs: the same actions; nothing is written by the page itself.
 * Security:
 *  - Approve, revoke, key create/update/delete and join-file issue are SENSITIVE_RUNTIME_ACTIONS: native
 *    confirmation and an audit entry for each (NIST AC-3, AU-2).
 *  - A new key's secret and a new join file are written by the runtime into an owner-only file; the page only
 *    shows the file's path, so no secret passes through the webview (CWE-522, CWE-532).
 *  - Node names and models are claims by other people's nodes: shown as React text only (CWE-79); peer ids are
 *    checked by the runtime (40 lowercase hex) before any call to the gateway (CWE-20).
 * Dependencies: React, the shared component kit, the bridge.
 */

import { useState } from "react";
import { KeyLimits } from "./KeyLimits";
import { useBridge, asLoad } from "../lib/bridge-context";
import { useAsync } from "../lib/store";
import { TurnOn } from "./TurnOn";
import { Badge, Button, Callout, Card, Field, Input, KeyValues, Select, TableWrap } from "./ui";
import { NumberInput } from "./pickers";

interface AttachedNode {
  peer_id: string;
  node_name: string;
  approved: boolean | null;
  routed: boolean;
  models: string[];
  claimed?: { ram_gb?: number; vram_gb?: number; cpu_cores?: number };
}

interface KeyRow {
  id: string;
  name: string;
  monthly_cap: number | null;
  min_trust: string;
  total_tokens: number;
  requests: number;
}

/** Keeps only well-formed node rows from the runtime's answer (other people's claims, bounded for display). */
export function nodeRows(v: unknown): AttachedNode[] {
  const nodes = (v as { nodes?: unknown } | null)?.nodes;
  if (!Array.isArray(nodes)) return [];
  return nodes
    .filter((n): n is Record<string, unknown> => typeof n === "object" && n !== null && typeof (n as { peer_id?: unknown }).peer_id === "string")
    .filter((n) => /^[0-9a-f]{40}$/.test(n.peer_id as string))
    .slice(0, 500)
    .map((n) => ({
      peer_id: n.peer_id as string,
      node_name: typeof n.node_name === "string" ? n.node_name.slice(0, 80) : "",
      approved: typeof n.approved === "boolean" ? n.approved : null,
      routed: n.routed === true,
      models: Array.isArray(n.models) ? n.models.filter((m): m is string => typeof m === "string").slice(0, 16).map((m) => m.slice(0, 80)) : [],
    }));
}

interface CertExpiry {
  not_after_unix: number;
  days_left: number;
}

/**
 * The warning for the gateway's TLS or CA certificate, or "" when it has 30 days or more left (Phase D banner).
 * Node joins fail once the TLS certificate expires, so the owner is told well before.
 */
export function certWarning(what: string, c: unknown): string {
  if (typeof c !== "object" || c === null) return "";
  const d = (c as CertExpiry).days_left;
  if (typeof d !== "number" || !Number.isFinite(d)) return "";
  if (d < 0) return `The gateway's ${what} has expired. Renew it with setup.sh before nodes can join.`;
  if (d < 30) return `The gateway's ${what} expires in ${d} day${d === 1 ? "" : "s"}. Renew it with setup.sh soon.`;
  return "";
}

/** A whole-number monthly cap from the form, or undefined for the gateway's default; null when not a number. */
export function parseCap(text: string): number | undefined | null {
  const t = text.trim();
  if (t === "") return undefined;
  return /^\d{1,13}$/.test(t) ? Number(t) : null;
}

export function GatewayAdmin() {
  const bridge = useBridge();
  const status = useAsync(() => asLoad(bridge.runtime.call<{ configured?: boolean; tls_certificate?: unknown; ca_certificate?: unknown }>("p2pGatewayStatus")), []);
  const [nodes, setNodes] = useState<AttachedNode[] | null>(null);
  const [keys, setKeys] = useState<KeyRow[] | null>(null);
  const [problem, setProblem] = useState("");
  const [note, setNote] = useState("");
  const [keyName, setKeyName] = useState("");
  const [keyCap, setKeyCap] = useState("");
  const [keyTrust, setKeyTrust] = useState("private");
  const [approveTrust, setApproveTrust] = useState("private");

  const loadNodes = async () => {
    const r = await bridge.runtime.call<unknown>("p2pGatewayNodes");
    if (!r.ok) return setProblem(r.error);
    setNodes(nodeRows(r.data));
  };
  const loadKeys = async () => {
    const r = await bridge.runtime.call<{ keys?: KeyRow[] }>("p2pGatewayKeys");
    if (!r.ok) return setProblem(r.error);
    setKeys(Array.isArray(r.data?.keys) ? r.data.keys.slice(0, 500) : []);
  };
  const act = async (action: "p2pGatewayApprove" | "p2pGatewayRevoke", peer_id: string) => {
    setProblem("");
    const r = await bridge.runtime.call<unknown>(action, action === "p2pGatewayApprove" ? { peer_id, trust: approveTrust } : { peer_id });
    if (!r.ok) setProblem(r.error);
    await loadNodes();
  };
  const createKey = async () => {
    setProblem("");
    setNote("");
    const cap = parseCap(keyCap);
    if (cap === null) return setProblem("The monthly token cap must be a whole number, or empty for the gateway's default.");
    const r = await bridge.runtime.call<{ file?: string }>("p2pGatewayKeyCreate", { name: keyName, monthly_cap: cap, min_trust: keyTrust });
    if (!r.ok) return setProblem(r.error);
    setNote(`The key was written to ${String(r.data?.file ?? "")}. Send that file over a private channel.`);
    setKeyName("");
    await loadKeys();
  };
  const deleteKey = async (id: string) => {
    setProblem("");
    const r = await bridge.runtime.call<unknown>("p2pGatewayKeyDelete", { id });
    if (!r.ok) setProblem(r.error);
    await loadKeys();
  };
  const issueJoin = async () => {
    setProblem("");
    setNote("");
    const r = await bridge.runtime.call<{ file?: string; expires?: string }>("p2pGatewayJoinFile", { hours: 24 });
    if (!r.ok) return setProblem(r.error);
    setNote(`Join file written to ${String(r.data?.file ?? "")} (valid until ${String(r.data?.expires ?? "")}). Send it over a private channel.`);
  };

  if (status.data?.configured !== true) {
    return (
      <Callout tone="info">
        To run your gateway from here, choose its setup folder (deploy/volunteer after setup.sh --role gateway) and turn on the
        P2P-AI control routes in Services. <TurnOn />
      </Callout>
    );
  }
  return (
    <Card title="Your gateway" subtitle="Approve nodes, give people API keys, issue join files." actions={<Badge tone="ok">Connected</Badge>}>
      <div className="stack">
        {[certWarning("TLS certificate", status.data?.tls_certificate), certWarning("certificate authority", status.data?.ca_certificate)]
          .filter((w) => w !== "")
          .map((w) => (
            <Callout key={w} tone="warn">
              {w}
            </Callout>
          ))}
        <div className="row">
          <Button onClick={loadNodes}>Show nodes</Button>
          <Button onClick={loadKeys}>Show API keys</Button>
          <Button variant="primary" onClick={issueJoin}>
            Issue a join file (24 h)
          </Button>
        </div>
        {nodes ? (
          nodes.length === 0 ? (
            <div className="muted small">No node has attached yet.</div>
          ) : (
            <>
            <Field label="Trust given to nodes you approve" htmlFor="gw-approve-trust" hint="Private: your own computers. Keys only send prompts to nodes at or above their trust.">
              <Select
                id="gw-approve-trust"
                value={approveTrust}
                onChange={(e) => setApproveTrust(e.target.value)}
                options={[
                  { value: "private", label: "Private (my own computer)" },
                  { value: "trusted", label: "Trusted" },
                  { value: "public", label: "Public" },
                ]}
              />
            </Field>
            <TableWrap label="Attached nodes">
              <table>
                <thead>
                  <tr>
                    <th>Node</th>
                    <th>Models</th>
                    <th>Approved</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {nodes.map((n) => (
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
            </>
          )
        ) : null}
        {keys ? (
          <div className="stack">
            {keys.map((k) => (
              <KeyValues
                key={k.id}
                items={[
                  ["Key", `${k.name} (${k.id})`],
                  ["Monthly cap", k.monthly_cap === null ? "none" : String(k.monthly_cap)],
                  ["Lowest node trust", k.min_trust || "default"],
                  ["Use this month", `${k.total_tokens} tokens, ${k.requests} requests`],
                  ["", <div className="row"><KeyLimits of={k} onSaved={() => void loadKeys()} /><Button onClick={() => deleteKey(k.id)}>Delete key</Button></div>],
                ]}
              />
            ))}
            <Field label="New key for" htmlFor="gw-key-name">
              <Input id="gw-key-name" value={keyName} onChange={(e) => setKeyName(e.target.value)} placeholder="name or email" />
            </Field>
            <Field label="Monthly token cap" htmlFor="gw-key-cap" hint="Empty for the gateway's default.">
              <NumberInput id="gw-key-cap" value={keyCap} onChange={(e) => setKeyCap(e.target.value)} min={1} step={1} />
            </Field>
            <Field label="Lowest node trust for this key's prompts" htmlFor="gw-key-trust">
              <Select
                id="gw-key-trust"
                value={keyTrust}
                onChange={(e) => setKeyTrust(e.target.value)}
                options={[
                  { value: "private", label: "Private (my own nodes)" },
                  { value: "trusted", label: "Trusted" },
                  { value: "public", label: "Public" },
                ]}
              />
            </Field>
            <div>
              <Button variant="primary" onClick={createKey} disabled={keyName.trim() === ""}>
                Create key
              </Button>
            </div>
          </div>
        ) : null}
        {note ? <Callout tone="ok">{note}</Callout> : null}
        {problem ? <Callout tone="danger">{problem}</Callout> : null}
      </div>
    </Card>
  );
}
