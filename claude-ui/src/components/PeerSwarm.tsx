/**
 * File: claude-ui/src/components/PeerSwarm.tsx
 * Purpose: The peer swarm controls in NEXUS Desktop (owner request 2026-12-01; peer swarm plan SWM-5 settings and
 *          SWM-9 manager, which were command-line only): live status (on / off / killed, peers, swarms, public
 *          address), the one-time consent to turn it on, the sharing and inference/training switches, the kill switch,
 *          downloading a model from peers by its swarm id, and (SWM-10) the list of known peers, the swarm ids this
 *          computer is in and whether it is registered at a NEXUS relay.
 * Inputs: `swarmStatus`, `swarmSettingsGet`, `swarmPeers` through the bridge; the person's clicks and typed swarm id / file names.
 * Outputs: `swarmSettingsSet`, `swarmKill`, `swarmFetch` runtime calls.
 * Security:
 *  - Off by default and opt-in (SWM-D3): turning it on sends the consent version the page showed, and the shell asks
 *    with a native confirmation first (`swarmSettingsSet` is a SENSITIVE_RUNTIME_ACTION, NIST AC-3 / AU-2).
 *  - The kill switch needs no dialog, so stopping is always one click (fail safe, NIST SC-24).
 *  - Widening who may use this machine (`peers: all`) shows a warning; lists that widen exposure (STUN servers,
 *    rendezvous points, trusted peers) stay on the command line by design (least privilege, NIST AC-6).
 *  - A fetch is checked (64-hex id, plain names) before the confirmation (CWE-20, CWE-22); the runtime checks again.
 *  - Runtime text renders as React text only (CWE-79). The peer list shows node ids, swarm counts and capability
 *    names only; the runtime never sends peer addresses and `peerRows` drops malformed entries (CWE-200, CWE-20).
 * Dependencies: React, the shared component kit, lib/desktopTasks.ts.
 */

import { useState } from "react";
import { useBridge, asLoad } from "../lib/bridge-context";
import { fetchNames, peerRows, swarmChangeBody, swarmEnableBody, swarmFetchProblem, type SwarmScope, type SwarmSettings, type SwarmSwitch } from "../lib/desktopTasks";
import { toast, useAsync } from "../lib/store";
import { Badge, Button, Callout, Card, Field, Input, KeyValues, Select, Skeleton, Switch, TextArea, fmtBytes } from "./ui";

interface SwarmStatus {
  state: "on" | "off" | "killed";
  error?: string | null;
  kill_engaged: boolean;
  node_id: string | null;
  networking: string;
  peers: number;
  swarms: unknown[];
  public_address: string | null;
  banned_peers?: number;
  downloaded_bytes?: number;
  last_event?: string | null;
  relay_connected?: boolean;
}
interface SettingsAnswer {
  ok: boolean;
  error?: string;
  settings?: SwarmSettings;
  consent: { version: number; text: string };
  kill_engaged?: boolean;
}

const SWITCHES: { key: SwarmSwitch; label: string; hint: string }[] = [
  { key: "lan_listen", label: "Find computers on this network", hint: "Listen for other NEXUS computers on your local network." },
  { key: "seed", label: "Share model slices I have", hint: "Other computers in the same swarm can download slices from this one." },
  { key: "share_nxn", label: "Share speed profiles (.nxn)", hint: "Signed Neuro-Synaptic profiles of shared models." },
  { key: "share_nxu", label: "Share model updates (.nxu)", hint: "Signed LoRA updates this computer made." },
  { key: "inference_enabled", label: "Help peers answer prompts", hint: "Peers may run parts of a model on this computer." },
  { key: "training_enabled", label: "Help peers train", hint: "Peers may send training work to this computer." },
];

/** The Peer swarm card on the Swarm page. */
export function PeerSwarm() {
  const bridge = useBridge();
  const status = useAsync(() => asLoad(bridge.runtime.call<SwarmStatus>("swarmStatus")), []);
  const settings = useAsync(() => asLoad(bridge.runtime.call<SettingsAnswer>("swarmSettingsGet")), []);
  const peers = useAsync(() => asLoad(bridge.runtime.call<unknown>("swarmPeers")), []);
  const [busy, setBusy] = useState<string | null>(null);
  const [swarmId, setSwarmId] = useState("");
  const [names, setNames] = useState("");
  const refresh = () => {
    status.refresh();
    settings.refresh();
    peers.refresh();
  };

  const apply = async (body: Record<string, unknown>, label: string, key: string) => {
    setBusy(key);
    const r = await bridge.runtime.call("swarmSettingsSet", body);
    setBusy(null);
    if (r.ok) toast("ok", label);
    else if (!r.declined) toast("danger", "The swarm setting was refused", r.error);
    refresh();
  };

  const kill = async () => {
    setBusy("kill");
    const r = await bridge.runtime.call("swarmKill", {});
    setBusy(null);
    if (r.ok) toast("ok", "Peer swarm stopped and saved off");
    else toast("danger", "The kill switch reported a problem (the swarm is stopped in memory)", r.error);
    refresh();
  };

  const fetchProblem = swarmId || names ? swarmFetchProblem(swarmId, names) : "Enter a swarm id and the file names.";
  const fetchModel = async () => {
    if (fetchProblem) return;
    setBusy("fetch");
    const r = await bridge.runtime.call("swarmFetch", { swarm: swarmId.trim(), names: fetchNames(names) });
    setBusy(null);
    if (r.ok) toast("info", "Download from peers started; its result shows under Last event");
    else if (!r.declined) toast("danger", "The download was refused", r.error);
    status.refresh();
  };

  if ((status.loading && !status.data) || (settings.loading && !settings.data)) {
    return (
      <Card title="Peer swarm" subtitle="Share and download model slices with other NEXUS computers">
        <Skeleton lines={4} />
      </Card>
    );
  }
  const st = status.data ?? null;
  const ans = settings.data ?? null;
  const s = ans?.settings ?? null;
  const on = st?.state === "on";
  const tone = st?.state === "on" ? "ok" : st?.state === "killed" ? "danger" : "neutral";

  return (
    <Card
      title="Peer swarm"
      subtitle="Share and download model slices with other NEXUS computers (off until you turn it on)"
      actions={
        <div className="row" style={{ gap: 8 }}>
          <Badge tone={tone}>{st ? `Swarm ${st.state}` : "Swarm unknown"}</Badge>
          <Button size="sm" icon="refresh" onClick={refresh}>
            Refresh
          </Button>
        </div>
      }
    >
      <div className="stack">
        {!st || !ans ? (
          <Callout tone="warn">Start the NEXUS runtime (Home, or Settings › Services) to see and change the peer swarm.</Callout>
        ) : null}
        {ans && !ans.ok ? <Callout tone="danger" title="The swarm settings could not be read">{ans.error ?? "Unknown reason"}</Callout> : null}
        {st ? (
          <KeyValues
            items={[
              ["Networking", st.networking],
              ["Peers", String(st.peers)],
              ["Swarms", String(Array.isArray(st.swarms) ? st.swarms.length : 0)],
              ["Public address", st.public_address ?? "not known yet"],
              ["Node id", st.node_id ?? "created when the swarm first starts"],
              ["Downloaded", fmtBytes(st.downloaded_bytes ?? 0)],
              ["Relay", st.relay_connected ? "registered (used when a peer cannot be reached directly)" : "not used"],
              ["Last event", st.last_event ?? "none"],
            ]}
          />
        ) : null}
        {st && Array.isArray(st.swarms) && st.swarms.length > 0 ? (
          <div className="stack" style={{ gap: 4 }} aria-label="Swarms this computer is in">
            <strong className="small">Swarms this computer is in</strong>
            {st.swarms
              .filter((x): x is string => typeof x === "string" && /^[0-9a-f]{64}$/.test(x))
              .slice(0, 64)
              .map((x) => (
                <code key={x} className="small">
                  {x}
                </code>
              ))}
          </div>
        ) : null}
        {on ? (
          <div className="stack" style={{ gap: 4 }} aria-label="Known peers">
            <strong className="small">Known peers</strong>
            {(() => {
              const rows = peerRows(peers.data);
              if (rows.length === 0) return <span className="small muted">No peers heard yet. Peers appear here when they announce themselves on this network or at a rendezvous.</span>;
              return (
                <table className="small">
                  <thead>
                    <tr>
                      <th>Node</th>
                      <th>Where</th>
                      <th>Swarms</th>
                      <th>Offers</th>
                      <th>Advert ends in</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((r) => (
                      <tr key={r.nodeId}>
                        <td title={r.nodeId}>
                          <code>{r.short}</code>
                        </td>
                        <td>{r.where}</td>
                        <td>{r.swarms}</td>
                        <td>{r.caps.join(", ") || "nothing"}</td>
                        <td>{r.expiresIn}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              );
            })()}
          </div>
        ) : null}
        {s && ans ? (
          <>
            {!on ? (
              <Callout tone="info" title="Before you turn it on">
                {ans.consent.text}
              </Callout>
            ) : null}
            <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
              {!on ? (
                <Button variant="primary" icon="play" busy={busy === "on"} onClick={() => void apply(swarmEnableBody(ans.consent.version), "Peer swarm turned on", "on")}>
                  Turn on peer swarm
                </Button>
              ) : null}
              <Button variant="danger" icon="stop" busy={busy === "kill"} onClick={() => void kill()}>
                Kill switch
              </Button>
            </div>
            <div className="stack" style={{ gap: 8 }} aria-label="Swarm switches">
              {SWITCHES.map((sw) => {
                const value = sw.key === "inference_enabled" ? s.inference.enabled : sw.key === "training_enabled" ? s.training.enabled : (s[sw.key] as boolean);
                return (
                  <div key={sw.key} className="row" style={{ gap: 8, justifyContent: "space-between" }}>
                    <span className="small">
                      <strong>{sw.label}</strong> <span className="muted">{sw.hint}</span>
                    </span>
                    <Switch
                      label={sw.label}
                      checked={value}
                      disabled={busy !== null}
                      onChange={(next) => {
                        const body = swarmChangeBody(sw.key, next);
                        if (body) void apply(body, `${sw.label}: ${next ? "on" : "off"}`, sw.key);
                      }}
                    />
                  </div>
                );
              })}
              <div className="grid cols-2">
                {(["inference_peers", "training_peers"] as SwarmScope[]).map((k) => {
                  const cur = k === "inference_peers" ? s.inference.peers : s.training.peers;
                  return (
                    <Field key={k} label={k === "inference_peers" ? "Who may run prompts here" : "Who may train here"} htmlFor={`swarm-${k}`}>
                      <Select
                        id={`swarm-${k}`}
                        value={cur}
                        onChange={(e) => {
                          const body = swarmChangeBody(k, e.target.value as "trusted" | "all");
                          if (body) void apply(body, "Peer scope changed", k);
                        }}
                        options={[
                          { value: "trusted", label: "Only trusted peers" },
                          { value: "all", label: "Every signed-in peer" },
                        ]}
                      />
                    </Field>
                  );
                })}
              </div>
              {s.inference.peers === "all" || s.training.peers === "all" ? (
                <Callout tone="warn">Every authenticated peer can now use this computer for that work. Choose “Only trusted peers” to narrow it.</Callout>
              ) : null}
              <span className="small muted">{`Trusted peers: ${s.trusted_peers_count}. STUN servers, rendezvous points and trusted peers are changed with the command line (nexus-runtime swarm), on purpose.`}</span>
            </div>
            <div className="stack" style={{ gap: 6 }} aria-label="Download a model from peers">
              <strong className="small">Download a model from peers</strong>
              <Field label="Swarm id" hint="64 hex characters, shared by whoever seeds the model">
                <Input aria-label="Swarm id" placeholder="3f9a…" value={swarmId} onChange={(e) => setSwarmId(e.target.value)} />
              </Field>
              <Field label="File names" hint="One per line, in order; written into your models folder">
                <TextArea aria-label="Swarm file names" rows={2} value={names} onChange={(e) => setNames(e.target.value)} />
              </Field>
              {fetchProblem && (swarmId || names) ? <span className="small muted">{fetchProblem}</span> : null}
              <div className="row">
                <Button variant="primary" icon="download" busy={busy === "fetch"} disabled={!on || !!fetchProblem} onClick={() => void fetchModel()}>
                  Download from peers
                </Button>
              </div>
            </div>
          </>
        ) : null}
      </div>
    </Card>
  );
}
