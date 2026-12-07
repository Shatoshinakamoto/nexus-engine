/**
 * File: claude-ui/src/components/ShareCompute.tsx
 * Purpose: The simple "Share compute / Team sweep" card on the Swarm page (p2p porting plan, Phase D simple mode):
 *          one choice between Off (private, local only), Join a team sweep (check a `.p2pjoin` file) and Host a team
 *          coordinator (see the exact setup command for a gateway). Everything is checked by P2P-AI's own desktop
 *          core inside the NEXUS runtime (`/v1/nexus/p2p/control/*`, crates/nexus-p2p-core), so NEXUS Desktop cannot
 *          accept a join file or a choice that P2P-AI would refuse.
 * Inputs: `p2pControlStatus` (is the runtime's switch on), the person's choice, pasted join-file text, the role.
 * Outputs: `p2pControlJoin` and `p2pControlArgs` calls; after a checked join file, `p2pNodePrepare` + `p2pNodeStart`
 *          run the bundled P2P-AI Go node under the runtime supervisor, and `p2pNodeStop` stops it (plan Phase B 2).
 * Security:
 *  - Off by default; the runtime routes answer only with --enable-p2p-control and never on the volunteer profile
 *    (NIST AC-3, CM-7). Checking needs no confirmation; writing the node setup, starting and stopping the node are
 *    SENSITIVE_RUNTIME_ACTIONS (native confirmation + audit).
 *  - Node name and model names are checked here for a quick answer and again by the runtime (CWE-20); the node never
 *    downloads models and serves the public network only when the person ticks it (off by default).
 *  - The join file's token is never shown: the runtime returns public fields only (CWE-532), and the pasted text is
 *    kept in this card's memory and cleared when the person leaves the Join choice.
 *  - Runtime text renders as React text only (CWE-79); the argument list is shown, never run (CWE-78).
 *  - Hosting (p2p-gateway) still uses the P2P-AI setup; the card says so plainly.
 * Dependencies: React, the shared component kit, the bridge.
 */

import { useState } from "react";
import { useBridge, asLoad } from "../lib/bridge-context";
import { useAsync } from "../lib/store";
import { Badge, Button, Callout, Card, Field, Input, KeyValues, Select, TextArea } from "./ui";

/** The three simple-mode choices. */
export type ShareChoice = "off" | "join" | "host";

interface ControlStatus {
  enabled: boolean;
  options_sha256: string;
  options: number;
}

/** Public fields of a checked join file (the runtime never returns the token). */
export interface JoinSummary {
  gateway_id: string;
  gateway_url: string;
  tls_pins: string[];
  has_ca: boolean;
  reach_relays: string[];
  expires_unix: number;
  role: string;
}

/**
 * Keeps only well-formed public fields of the runtime's join answer (CWE-20); anything else becomes null.
 * @param v the runtime's JSON answer (untrusted shape). @returns the summary or null.
 */
export function joinSummary(v: unknown): JoinSummary | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  const strs = (x: unknown) => (Array.isArray(x) ? x.filter((s): s is string => typeof s === "string").slice(0, 16) : []);
  if (typeof o.gateway_id !== "string" || typeof o.gateway_url !== "string" || typeof o.expires_unix !== "number") return null;
  return {
    gateway_id: o.gateway_id,
    gateway_url: o.gateway_url,
    tls_pins: strs(o.tls_pins),
    has_ca: o.has_ca === true,
    reach_relays: strs(o.reach_relays),
    expires_unix: o.expires_unix,
    role: typeof o.role === "string" ? o.role : "gateway",
  };
}

/**
 * The setup arguments as one display line. Each argument is quoted when it holds anything but safe characters, so
 * the person sees exactly the separate arguments (display only; nothing runs it).
 * @param args the argument array from the runtime. @returns a single line.
 */
export function argsLine(args: unknown): string {
  if (!Array.isArray(args)) return "";
  return args
    .filter((a): a is string => typeof a === "string")
    .map((a) => (/^[A-Za-z0-9_./:=,@+-]+$/.test(a) ? a : `'${a.replace(/'/g, "'\\''")}'`))
    .join(" ");
}

/** The Share compute card on the Swarm page. */
/** Splits the model field (commas or new lines) into Ollama names the runtime will accept, or null when one is
 *  not allowed (same rule as the runtime: 1-128 of A-Z a-z 0-9 . _ : / -, no leading . / -, no ".."; 1-32 names). */
export function parseModels(text: string): string[] | null {
  const names = text.split(/[\n,]/).map((m) => m.trim()).filter((m) => m !== "");
  if (names.length === 0 || names.length > 32) return null;
  const ok = (m: string) => /^[A-Za-z0-9._:/-]{1,128}$/.test(m) && !/^[./-]/.test(m) && !m.includes("..");
  return names.every(ok) ? names : null;
}

/** The node name rule shared with the runtime: 1-64 of A-Z a-z 0-9 . _ -. */
export function validNodeName(name: string): boolean {
  return /^[A-Za-z0-9._-]{1,64}$/.test(name);
}

interface NodeStatus {
  prepared?: boolean;
  supervisor_enabled?: boolean;
  running?: { state?: string; restarts?: number } | null;
}

export function ShareCompute() {
  const bridge = useBridge();
  const status = useAsync(() => asLoad(bridge.runtime.call<ControlStatus>("p2pControlStatus")), []);
  const [choice, setChoice] = useState<ShareChoice>("off");
  const [joinText, setJoinText] = useState("");
  const [join, setJoin] = useState<JoinSummary | null>(null);
  const [problem, setProblem] = useState("");
  const [hostArgs, setHostArgs] = useState("");
  const [nodeName, setNodeName] = useState("nexus-desktop");
  const [models, setModels] = useState("");
  const [servePublic, setServePublic] = useState(false);
  const [node, setNode] = useState<NodeStatus | null>(null);

  const refreshNode = async () => {
    const r = await bridge.runtime.call<NodeStatus>("p2pNodeStatus");
    if (r.ok) setNode(r.data ?? null);
  };

  const startNode = async () => {
    setProblem("");
    const list = parseModels(models);
    if (!validNodeName(nodeName)) return setProblem("The node name may use letters, digits, dot, dash and underscore (up to 64).");
    if (!list) return setProblem("List 1 to 32 installed Ollama model names, separated by commas.");
    const p = await bridge.runtime.call<unknown>("p2pNodePrepare", {
      join_text: joinText,
      node_name: nodeName,
      models: list,
      serve_public_network: servePublic,
    });
    if (!p.ok) return setProblem(p.error);
    // SECURITY: the token now lives in the runtime's owner-only node folder; drop the pasted copy here.
    setJoinText("");
    const r = await bridge.runtime.call<unknown>("p2pNodeStart");
    if (!r.ok) setProblem(r.error);
    await refreshNode();
  };

  const stopNode = async () => {
    setProblem("");
    const r = await bridge.runtime.call<unknown>("p2pNodeStop");
    if (!r.ok) setProblem(r.error);
    await refreshNode();
  };

  const choose = (c: ShareChoice) => {
    setChoice(c);
    setProblem("");
    setJoin(null);
    setHostArgs("");
    // SECURITY: the pasted join file (which holds an enrolment token) is dropped when leaving the Join choice.
    if (c !== "join") setJoinText("");
  };

  const checkJoin = async () => {
    setProblem("");
    setJoin(null);
    const r = await bridge.runtime.call<unknown>("p2pControlJoin", { text: joinText });
    if (!r.ok) return setProblem(r.error);
    const s = joinSummary(r.data);
    if (!s) return setProblem("The runtime's answer was not understood.");
    setJoin(s);
  };

  const showHost = async () => {
    setProblem("");
    setHostArgs("");
    const r = await bridge.runtime.call<{ args?: unknown }>("p2pControlArgs", { role: "gateway" });
    if (!r.ok) return setProblem(r.error);
    setHostArgs(argsLine((r.data as { args?: unknown } | undefined)?.args));
  };

  const on = status.data?.enabled === true;
  return (
    <Card
      title="Share compute"
      subtitle="Work alone, join a team sweep with a join file, or host a team coordinator."
      actions={on ? <Badge tone="ok">Checker ready</Badge> : <Badge tone="neutral">Off</Badge>}
    >
      {!on ? (
        <Callout tone="info">
          Sharing is off and this computer stays private. To check join files and setup choices here, start the NEXUS
          runtime with --enable-p2p-control.
        </Callout>
      ) : (
        <div className="stack">
          <Field label="Sharing" htmlFor="share-choice">
            <Select
              id="share-choice"
              value={choice}
              onChange={(e) => choose(e.target.value as ShareChoice)}
              options={[
                { value: "off", label: "Off (private, this computer only)" },
                { value: "join", label: "Join a team sweep (join file)" },
                { value: "host", label: "Host a team coordinator" },
              ]}
            />
          </Field>
          {choice === "off" ? <div className="muted small">Nothing is shared. Models and prompts stay on this computer.</div> : null}
          {choice === "join" ? (
            <div className="stack">
              <Field label="Join file" htmlFor="share-join">
                <TextArea id="share-join" rows={6} value={joinText} onChange={(e) => setJoinText(e.target.value)} placeholder="Paste the .p2pjoin file you were given" />
              </Field>
              <div>
                <Button variant="primary" onClick={checkJoin} disabled={joinText.trim() === ""}>
                  Check join file
                </Button>
              </div>
              {join ? (
                <KeyValues
                  items={[
                    ["Coordinator", join.gateway_id],
                    ["Address", join.gateway_url],
                    ["Certificate pins", String(join.tls_pins.length)],
                    ["Relays", join.reach_relays.length ? join.reach_relays.join(", ") : "none"],
                    ["Valid until", new Date(join.expires_unix * 1000).toLocaleString()],
                  ]}
                />
              ) : null}
              {join ? (
                <div className="stack">
                  <Field label="Node name" htmlFor="share-node-name">
                    <Input id="share-node-name" value={nodeName} onChange={(e) => setNodeName(e.target.value)} />
                  </Field>
                  <Field label="Models to offer" htmlFor="share-models" hint="Installed Ollama models, separated by commas. Nothing is downloaded.">
                    <Input id="share-models" value={models} onChange={(e) => setModels(e.target.value)} placeholder="qwen2.5:0.5b" />
                  </Field>
                  <label className="small">
                    <input type="checkbox" checked={servePublic} onChange={(e) => setServePublic(e.target.checked)} /> Also run work from the
                    public network (off: only this team's coordinator)
                  </label>
                  <div className="row">
                    <Button variant="primary" onClick={startNode}>
                      Join with this computer
                    </Button>
                    <Button onClick={stopNode}>Stop node</Button>
                    <Button onClick={refreshNode}>Refresh</Button>
                  </div>
                </div>
              ) : null}
              {node ? (
                <KeyValues
                  items={[
                    ["Node set up", node.prepared ? "yes" : "no"],
                    ["Node", node.running?.state ?? "not running"],
                    ["Restarts", String(node.running?.restarts ?? 0)],
                    ["Program folder", node.supervisor_enabled ? "configured" : "not configured (NEXUS_SUPERVISOR_DIR)"],
                  ]}
                />
              ) : null}
              <div className="muted small">
                Checked with P2P-AI's own rules. Joining runs the bundled P2P-AI node from the program folder, using this
                computer's Ollama.
              </div>
            </div>
          ) : null}
          {choice === "host" ? (
            <div className="stack">
              <div>
                <Button onClick={showHost}>Show the setup command</Button>
              </div>
              {hostArgs ? <pre className="code small">deploy/volunteer/setup.sh {hostArgs}</pre> : null}
              <div className="muted small">
                Hosting gives other people a way to send work to this computer. Run the command in the P2P-AI folder to set
                up the coordinator; it then issues 24-hour join files.
              </div>
            </div>
          ) : null}
          {problem ? <Callout tone="danger">{problem}</Callout> : null}
        </div>
      )}
    </Card>
  );
}
