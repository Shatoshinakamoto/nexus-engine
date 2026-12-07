/**
 * File: claude-ui/src/components/ShareCompute.tsx
 * Purpose: The simple "Share compute / Team sweep" card on the Swarm page (p2p porting plan, Phase D simple mode):
 *          one choice between Off (private, local only), Join a team sweep (check a `.p2pjoin` file) and Host a team
 *          coordinator (see the exact setup command for a gateway). Everything is checked by P2P-AI's own desktop
 *          core inside the NEXUS runtime (`/v1/nexus/p2p/control/*`, crates/nexus-p2p-core), so NEXUS Desktop cannot
 *          accept a join file or a choice that P2P-AI would refuse.
 * Inputs: `p2pControlStatus` (is the runtime's switch on), the person's choice, pasted join-file text, the role.
 * Outputs: `p2pControlJoin` and `p2pControlArgs` calls; nothing is written, started or sent anywhere else.
 * Security:
 *  - Off by default; the runtime routes answer only with --enable-p2p-control and never on the volunteer profile
 *    (NIST AC-3, CM-7). This card only reads and checks, so it needs no native confirmation.
 *  - The join file's token is never shown: the runtime returns public fields only (CWE-532), and the pasted text is
 *    kept in this card's memory and cleared when the person leaves the Join choice.
 *  - Runtime text renders as React text only (CWE-79); the argument list is shown, never run (CWE-78).
 *  - Joining or hosting for real (writing the join file, starting p2p-node / p2p-gateway) stays with the P2P-AI
 *    setup until the desktop supervises those programs (plan Phase B step 2); the card says so plainly.
 * Dependencies: React, the shared component kit, the bridge.
 */

import { useState } from "react";
import { useBridge, asLoad } from "../lib/bridge-context";
import { useAsync } from "../lib/store";
import { Badge, Button, Callout, Card, Field, KeyValues, Select, TextArea } from "./ui";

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
export function ShareCompute() {
  const bridge = useBridge();
  const status = useAsync(() => asLoad(bridge.runtime.call<ControlStatus>("p2pControlStatus")), []);
  const [choice, setChoice] = useState<ShareChoice>("off");
  const [joinText, setJoinText] = useState("");
  const [join, setJoin] = useState<JoinSummary | null>(null);
  const [problem, setProblem] = useState("");
  const [hostArgs, setHostArgs] = useState("");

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
              <div className="muted small">
                Checked with P2P-AI's own rules. Joining for real still uses the P2P-AI setup (the desktop does not start
                the node yet).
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
