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
import { GatewayAdmin } from "./GatewayAdmin";
import { useLocalModelSpecs, formatModelOptionLabel } from "./ModelPicker";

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
  running?: { state?: string; restarts?: number; isolation?: unknown } | null;
  model_engine?: string;
  native_lane?: boolean;
  live?: unknown;
}

/** Advanced join choices (Phase D): which local engine serves the node, and how it reaches the coordinator. */
export interface AdvancedJoin {
  backend: "ollama" | "nexus-proxy";
  nexusPort: string;
  nexusToken: string;
  nativePort: string;
  nativeToken: string;
  stun: string;
}

/**
 * Turns the advanced form into prepare-body fields, or an error sentence. The runtime checks the same rules again
 * (it is the trust boundary); this only gives a clear message before the call (CWE-20).
 */
export function advancedFields(a: AdvancedJoin): Record<string, unknown> | string {
  const port = (t: string): number | undefined | null => {
    const v = t.trim();
    if (v === "") return undefined;
    if (!/^\d{1,5}$/.test(v)) return null;
    const n = Number(v);
    return n >= 1024 && n <= 65535 ? n : null;
  };
  const token = (t: string) => /^[\x21-\x7e]{32,4096}$/.test(t);
  const out: Record<string, unknown> = {};
  if (a.backend === "nexus-proxy") {
    const p = port(a.nexusPort);
    if (p === null) return "The NEXUS proxy port must be a number from 1024 to 65535.";
    if (!token(a.nexusToken)) return "The NEXUS proxy token must be 32 or more visible characters.";
    out.backend = "nexus-proxy";
    if (p !== undefined) out.nexus_port = p;
    out.nexus_token = a.nexusToken;
  }
  const np = port(a.nativePort);
  if (np === null) return "The native runtime port must be a number from 1024 to 65535.";
  if (np !== undefined) {
    if (np === 11434) return "Port 11434 is Ollama's; give the native runtime's own port.";
    if (!token(a.nativeToken)) return "The native runtime token must be 32 or more visible characters.";
    out.native_port = np;
    out.native_token = a.nativeToken;
  } else if (a.nativeToken !== "") {
    return "Give the native runtime's port with its token.";
  }
  const stun = a.stun
    .split(",")
    .map((x) => x.trim())
    .filter((x) => x !== "");
  if (stun.length > 8 || stun.some((x) => !/^[A-Za-z0-9.-]{1,253}:\d{1,5}$/.test(x))) return "STUN servers are host:port, separated by commas (up to 8).";
  if (stun.length) out.stun = stun;
  return out;
}

/**
 * The isolation readout (Phase D): the supervisor's isolation profile when one is set, otherwise the plain fact
 * that the bundled node runs as a native process (P2P-AI's container isolation applies to its Docker setup only).
 */
export function isolationText(v: unknown): string {
  if (typeof v === "string") return /^[A-Za-z0-9 ._:-]{1,60}$/.test(v) ? v : "profile set";
  if (typeof v === "object" && v !== null) {
    const name = (v as { name?: unknown; profile?: unknown }).name ?? (v as { profile?: unknown }).profile;
    if (typeof name === "string" && /^[A-Za-z0-9 ._:-]{1,60}$/.test(name)) return name;
    return "profile set";
  }
  return "none: native process, owner-only node folder (no container)";
}

/** Plain lines for the running node's own readings (bounded; these come from the node's status server). */
export function liveLines(v: unknown): [string, string][] {
  if (typeof v !== "object" || v === null) return [];
  const o = v as Record<string, unknown>;
  const lines: [string, string][] = [];
  if (typeof o.registered === "boolean") lines.push(["Signed in to the coordinator", o.registered ? "yes" : "not yet"]);
  if (typeof o.mode === "string") lines.push(["Mode", o.mode.slice(0, 40)]);
  if (Array.isArray(o.loaded)) lines.push(["Models loaded", String(o.loaded.length)]);
  if (typeof o.jobs === "number") lines.push(["Jobs running", String(o.jobs)]);
  const hw = o.hardware as Record<string, unknown> | undefined;
  if (hw && typeof hw.cpu_cores === "number" && typeof hw.ram_gb === "number") {
    const gpus = Array.isArray(hw.gpus)
      ? hw.gpus
          .filter((g): g is Record<string, unknown> => typeof g === "object" && g !== null)
          .slice(0, 8)
          .map((g) => `${String(g.model ?? "GPU").slice(0, 40)}${typeof g.vram_gb === "number" ? ` ${g.vram_gb.toFixed(1)} GB` : ""}`)
      : [];
    lines.push(["This computer", `${hw.cpu_cores} CPU cores, ${hw.ram_gb.toFixed(1)} GB memory, ${gpus.length ? gpus.join("; ") : "no GPU found"}`]);
  }
  const lim = o.limits as Record<string, unknown> | undefined;
  if (lim && typeof lim.max_cpu_util_pct === "number" && typeof lim.max_ram_util_pct === "number") {
    const gpu = typeof lim.max_gpu_util_pct === "number" ? `, GPU up to ${lim.max_gpu_util_pct}%` : "";
    lines.push(["Bounds", `CPU up to ${lim.max_cpu_util_pct}%, memory up to ${lim.max_ram_util_pct}%${gpu}`]);
  }
  return lines;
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
  const { specs: localModels } = useLocalModelSpecs();
  const [servePublic, setServePublic] = useState(false);
  const [node, setNode] = useState<NodeStatus | null>(null);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [adv, setAdv] = useState<AdvancedJoin>({ backend: "ollama", nexusPort: "", nexusToken: "", nativePort: "", nativeToken: "", stun: "" });

  const refreshNode = async () => {
    const r = await bridge.runtime.call<NodeStatus>("p2pNodeStatus");
    if (r.ok) setNode(r.data ?? null);
  };

  const startNode = async () => {
    setProblem("");
    const list = parseModels(models);
    if (!validNodeName(nodeName)) return setProblem("The node name may use letters, digits, dot, dash and underscore (up to 64).");
    if (!list) return setProblem("List 1 to 32 installed Ollama model names, separated by commas.");
    const extra = advancedFields(adv);
    if (typeof extra === "string") return setProblem(extra);
    const p = await bridge.runtime.call<unknown>("p2pNodePrepare", {
      join_text: joinText,
      node_name: nodeName,
      models: list,
      serve_public_network: servePublic,
      ...extra,
    });
    if (!p.ok) return setProblem(p.error);
    // SECURITY: the tokens now live in the runtime's owner-only node folder (0600); drop the typed copies here.
    setJoinText("");
    setAdv((a) => ({ ...a, nexusToken: "", nativeToken: "" }));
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
    // SECURITY: the pasted join file (which holds an enrolment token) and typed engine tokens are dropped when
    // leaving the Join choice.
    if (c !== "join") {
      setJoinText("");
      setAdv((a) => ({ ...a, nexusToken: "", nativeToken: "" }));
    }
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
          Sharing is off and this computer stays private. To check join files and setup choices here, turn on the P2P-AI control
          routes in Settings › Services › NEXUS Runtime, then restart the runtime.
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
                  <Field label="Models to offer" htmlFor="share-models" hint="Pick installed local models below to append, or edit the comma-separated list directly. Nothing is downloaded.">
                    <div className="stack" style={{ gap: 4 }}>
                      {localModels.length ? (
                        <Select
                          aria-label="Add local model to offer"
                          value=""
                          onChange={(e) => {
                            const picked = e.target.value.trim();
                            if (!picked) return;
                            const cur = models.split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
                            if (!cur.includes(picked)) setModels(cur.length ? `${cur.join(", ")}, ${picked}` : picked);
                          }}
                          options={[
                            { value: "", label: "Add a discovered local model…" },
                            ...localModels.map((m) => ({ value: m.id, label: formatModelOptionLabel(m) })),
                          ]}
                        />
                      ) : null}
                      <Input id="share-models" value={models} onChange={(e) => setModels(e.target.value)} placeholder="qwen2.5:0.5b" />
                    </div>
                  </Field>
                  <label className="small">
                    <input type="checkbox" checked={servePublic} onChange={(e) => setServePublic(e.target.checked)} /> Also run work from the
                    public network (off: only this team's coordinator)
                  </label>
                  <label className="small">
                    <input type="checkbox" checked={showAdvanced} onChange={(e) => setShowAdvanced(e.target.checked)} /> Advanced
                  </label>
                  {showAdvanced ? (
                    <div className="stack">
                      <Field label="Engine that answers" htmlFor="share-backend">
                        <Select
                          id="share-backend"
                          value={adv.backend}
                          onChange={(e) => setAdv({ ...adv, backend: e.target.value === "nexus-proxy" ? "nexus-proxy" : "ollama" })}
                          options={[
                            { value: "ollama", label: "Ollama on this computer" },
                            { value: "nexus-proxy", label: "NEXUS proxy (--profile p2p-ai)" },
                          ]}
                        />
                      </Field>
                      {adv.backend === "nexus-proxy" ? (
                        <>
                          <Field label="NEXUS proxy port" htmlFor="share-nexus-port" hint="Empty for 11435.">
                            <Input id="share-nexus-port" value={adv.nexusPort} onChange={(e) => setAdv({ ...adv, nexusPort: e.target.value })} inputMode="numeric" />
                          </Field>
                          <Field label="NEXUS proxy token" htmlFor="share-nexus-token">
                            <Input id="share-nexus-token" type="password" autoComplete="off" value={adv.nexusToken} onChange={(e) => setAdv({ ...adv, nexusToken: e.target.value })} />
                          </Field>
                        </>
                      ) : null}
                      <Field label="Native NEXUS runtime port (optional)" htmlFor="share-native-port" hint="A nexus-runtime serve --profile p2p-ai; only models on its parity pass list use it.">
                        <Input id="share-native-port" value={adv.nativePort} onChange={(e) => setAdv({ ...adv, nativePort: e.target.value })} inputMode="numeric" />
                      </Field>
                      {adv.nativePort.trim() !== "" ? (
                        <Field label="Native runtime token" htmlFor="share-native-token">
                          <Input id="share-native-token" type="password" autoComplete="off" value={adv.nativeToken} onChange={(e) => setAdv({ ...adv, nativeToken: e.target.value })} />
                        </Field>
                      ) : null}
                      <Field label="STUN servers (optional)" htmlFor="share-stun" hint="host:port, comma separated. Needed when the join file names a rendezvous server.">
                        <Input id="share-stun" value={adv.stun} onChange={(e) => setAdv({ ...adv, stun: e.target.value })} />
                      </Field>
                    </div>
                  ) : null}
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
                    ["Program folder", node.supervisor_enabled ? "configured" : "not configured (only a runtime started by hand with NEXUS_SUPERVISOR_DIR has one)"],
                    ["Isolation", isolationText(node.running?.isolation)],
                    ["Engine", node.native_lane ? `${node.model_engine ?? "ollama"} + native NEXUS lane` : (node.model_engine ?? "ollama")],
                    ...liveLines(node.live),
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
              <GatewayAdmin />
            </div>
          ) : null}
          {problem ? <Callout tone="danger">{problem}</Callout> : null}
        </div>
      )}
    </Card>
  );
}
