/**
 * File: claude-ui/src/components/NetworkTraining.tsx
 * Purpose: The two NEXUS Desktop cards of roadmap NT-09 (owner request 2026-11-30: network training shown in the
 *          desktop app):
 *            - `NetworkTrainingCard` (Swarm page, under Peer swarm): per model, whether it trains over the network and
 *              shares its updates, why nothing is flowing, the inbox counters (accepted, duplicates, refusals by code,
 *              strikes, rounds, waiting updates, published ids) and the policy in force; turn a model on or off.
 *            - `AdapterGenerations` (Model Workshop › Passive training): every stored generation of every model
 *              (source, signer, DP claim, lineage), which one is enabled and loaded; enable, disable or delete one.
 * Inputs: `networkTrainingGet`, `swarmSettingsGet`, `generationsGet` through the bridge; the person's clicks and a
 *         typed model name.
 * Outputs: `networkTrainingSet` and `generationsSet` runtime calls.
 * Security:
 *  - Both changes are SENSITIVE_RUNTIME_ACTIONS: the shell asks in a native dialog and audits the decision, so a
 *    compromised window cannot turn on receiving or sharing, or change a model's answers, on its own (NIST AC-3,
 *    AU-2). The runtime also records the network switch as an exposure change.
 *  - Off by default; turning sharing on shows what is shared first (CISA Secure by Design, NIST CM-7).
 *  - Model names and update ids are checked before a request is built (CWE-20, CWE-22); the runtime checks again.
 *  - Adding a generation from a file is not offered here: no path crosses these routes (least privilege, NIST AC-6).
 *  - Runtime text renders as React text only (CWE-79); ids are shown shortened, the replay list never reaches the
 *    window (the runtime empties it, CWE-200).
 * Dependencies: React, the shared component kit, lib/networkTraining.ts.
 */

import { useState } from "react";
import { asLoad, useBridge } from "../lib/bridge-context";
import {
  dpLabel,
  fmtWhen,
  generationBody,
  generationLineage,
  liveErrorText,
  modelNameProblem,
  networkBlockers,
  networkToggleBody,
  refusalRows,
  shortId,
  shortenIds,
  sourceLabel,
  type GenerationAction,
  type GenerationsView,
  type NetModelView,
  type NetTrainingView,
} from "../lib/networkTraining";
import { toast, useAsync } from "../lib/store";
import { Badge, Button, Callout, Card, Field, KeyValues, Skeleton, Switch, fmtBytes } from "./ui";
import { ModelPicker, useLocalModelSpecs } from "./ModelPicker";

/** How often the network card refreshes itself (the runtime's loop ticks every 30 s by default). */
const REFRESH_MS = 15_000;

/** The Network training card on the Swarm page. */
export function NetworkTrainingCard() {
  const bridge = useBridge();
  const view = useAsync(() => asLoad(bridge.runtime.call<NetTrainingView>("networkTrainingGet")), [], REFRESH_MS);
  const swarm = useAsync(() => asLoad(bridge.runtime.call<{ ok: boolean; settings?: { share_nxu?: boolean } }>("swarmSettingsGet")), [], REFRESH_MS);
  const [busy, setBusy] = useState<string | null>(null);
  const [newModel, setNewModel] = useState("");
  const { specs: localModels } = useLocalModelSpecs();

  const toggle = async (model: string, enabled: boolean, publish: boolean) => {
    const body = networkToggleBody(model, enabled, publish);
    if (!body) return;
    setBusy(model);
    const r = await bridge.runtime.call("networkTrainingSet", body);
    setBusy(null);
    if (r.ok) toast("ok", `Network training ${enabled ? (body.publish ? "and sharing on" : "on") : "off"} for ${body.model}`);
    else if (!r.declined) toast("danger", "The change was refused", r.error);
    view.refresh();
  };

  const title = "Network training";
  const subtitle = "Models learn from signed updates other NEXUS computers share, never their data (off until you turn it on)";
  if (view.loading && !view.data) {
    return (
      <Card title={title} subtitle={subtitle}>
        <Skeleton lines={3} />
      </Card>
    );
  }
  const v = view.data ?? null;
  const shareNxu = swarm.data?.ok ? (swarm.data.settings?.share_nxu ?? null) : null;
  const addProblem = newModel ? modelNameProblem(newModel) : null;
  const pol = v?.policy;

  return (
    <Card
      title={title}
      subtitle={subtitle}
      actions={
        <Button size="sm" icon="refresh" onClick={() => view.refresh()}>
          Refresh
        </Button>
      }
    >
      <div className="stack">
        {!v ? <Callout tone="warn">Start the NEXUS runtime (Home, or Settings › Services) to see network training.</Callout> : null}
        {v && !v.ok ? <Callout tone="danger" title="The network training file could not be read">{v.error ?? "Unknown reason"}</Callout> : null}
        {v?.ok ? (
          <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
            <Badge tone={v.swarm_running ? "ok" : "neutral"}>{v.swarm_running ? "Swarm on" : "Swarm off"}</Badge>
            <Badge tone={shareNxu ? "ok" : "neutral"}>{shareNxu ? "Update sharing on" : "Update sharing off"}</Badge>
            <Badge tone={v.loop_enabled ? "ok" : "warn"}>{v.loop_enabled ? `Checks every ${v.tick_seconds ?? 30} s` : "Loop turned off"}</Badge>
          </div>
        ) : null}
        {pol ? (
          <span className="small">
            {`Rounds need ${pol.min_updates} checked updates and at least ${pol.round_minutes} minutes apart, combined with ${pol.method}. Each update may move the model by at most ${(pol.max_rel_norm_milli / 10).toFixed(1)} %. `}
            {pol.require_dp ? `Updates must carry a differential-privacy claim of ε ≤ ${(pol.max_dp_epsilon_milli / 1000).toFixed(2)}.` : "Updates without a differential-privacy claim are accepted (require_dp is off)."}
            {pol.trusted_signers_only ? " Only trusted signers are accepted." : ""}
            {typeof pol.max_new_signers === "number"
              ? ` Signers this computer does not know yet stay a minority of each round (at most ${pol.max_new_signers}); a signer counts as known ${pol.established_hours ? `${pol.established_hours} h after` : "after"} one of its updates counted in a round.`
              : ""}
          </span>
        ) : null}
        {v?.ok && (v.models ?? []).length === 0 ? <span className="small muted">No model takes part yet. Add one below.</span> : null}
        {(v?.models ?? []).map((m) => (
          <ModelRow key={m.model} view={v as NetTrainingView} m={m} shareNxu={shareNxu} busy={busy === m.model} onToggle={toggle} />
        ))}
        {v?.ok ? (
          <div className="stack" style={{ gap: 6 }} aria-label="Add a model to network training">
            <Field label="Add a model" hint="Pick a discovered local model or switch to manual entry for a .nexus model name. It starts receive-only; sharing is a separate switch.">
              <ModelPicker
                ariaLabel="Network training model name"
                value={newModel}
                onChange={setNewModel}
                specs={localModels}
                allowEmpty
                emptyLabel="Select a local model…"
                placeholder="support-assistant"
              />
            </Field>
            {addProblem ? <span className="small muted">{addProblem}</span> : null}
            <div className="row">
              <Button
                variant="primary"
                icon="play"
                busy={busy === newModel.trim()}
                disabled={!newModel || !!addProblem}
                onClick={() => {
                  void toggle(newModel, true, false);
                  setNewModel("");
                }}
              >
                Train over the network
              </Button>
            </div>
          </div>
        ) : null}
        <span className="small muted">
          Merged rounds are stored as disabled generations: nothing changes a model&apos;s answers until you enable one under Model Workshop › Passive training. The Peer swarm kill switch stops all sharing at once.
        </span>
      </div>
    </Card>
  );
}

/** One model of the Network training card. */
function ModelRow({
  view,
  m,
  shareNxu,
  busy,
  onToggle,
}: {
  view: NetTrainingView;
  m: NetModelView;
  shareNxu: boolean | null;
  busy: boolean;
  onToggle: (model: string, enabled: boolean, publish: boolean) => Promise<void>;
}) {
  const blockers = networkBlockers(view, m, shareNxu);
  const inbox = m.inbox ?? null;
  const refused = refusalRows(inbox?.refused);
  return (
    <div className="stack" style={{ gap: 6, borderTop: "1px solid var(--border)", paddingTop: 8 }} aria-label={`Network training for ${m.model}`}>
      <div className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
        <code>{m.model}</code>
        <Switch checked={m.enabled} disabled={busy} onChange={(on) => void onToggle(m.model, on, m.publish)} label={`Train ${m.model} over the network`} />
        <span className="small">Receive</span>
        <Switch checked={m.enabled && m.publish} disabled={busy || !m.enabled} onChange={(pub) => void onToggle(m.model, true, pub)} label={`Share ${m.model} updates`} />
        <span className="small">Share</span>
        {m.live?.subscribed ? <Badge tone="ok">Listening</Badge> : null}
      </div>
      {m.enabled && m.publish ? (
        <Callout tone="warn">Merged rounds and this model&apos;s own enabled update are shared with every peer in its swarm. They are weight changes, never your data.</Callout>
      ) : null}
      {blockers.map((b) => (
        <span key={b} className="small muted">
          {b}
        </span>
      ))}
      {inbox ? (
        <KeyValues
          items={[
            ["Accepted", String(inbox.accepted)],
            ["Waiting for a round", String(inbox.pending.length)],
            ["Duplicates skipped", String(inbox.duplicates)],
            ["Refused", refused.length ? refused.map(([c, n]) => `${c} ${n}`).join(", ") : "none"],
            ["Strikes given", String(inbox.strikes_reported)],
            ["Signers", typeof inbox.signers_known === "number" ? `${inbox.signers_established ?? 0} established of ${inbox.signers_known} met; ${inbox.waiting_new_signers ?? 0} new waiting${inbox.deferred_new ? `, held back ${inbox.deferred_new} times` : ""}` : "not reported"],
            ["Rounds", inbox.rounds ? `${inbox.rounds}, last ${fmtWhen(inbox.last_round_at)} (${shortId(inbox.last_round_id)})` : "none yet"],
            ["Last round problem", inbox.last_round_error ? liveErrorText(inbox.last_round_error) : "none"],
            ["Published", inbox.published.length ? `${inbox.published.length} (latest ${shortId(inbox.published[inbox.published.length - 1])})` : "nothing"],
          ]}
        />
      ) : null}
    </div>
  );
}

/** The Adapter generations card (Model Workshop › Passive training). */
export function AdapterGenerations() {
  const bridge = useBridge();
  const view = useAsync(() => asLoad(bridge.runtime.call<GenerationsView>("generationsGet")), []);
  const [busy, setBusy] = useState<string | null>(null);
  const [trace, setTrace] = useState<string | null>(null);

  const change = async (model: string, action: GenerationAction, id?: string) => {
    const body = generationBody(model, action, id);
    if (!body) return;
    setBusy(`${model}:${action}:${id ?? ""}`);
    const r = await bridge.runtime.call("generationsSet", body);
    setBusy(null);
    if (r.ok) toast("ok", action === "enable" ? `Generation enabled for ${model}` : action === "disable" ? `Generation turned off for ${model}` : `Generation deleted from ${model}`);
    else if (!r.declined) toast("danger", "The change was refused", r.error);
    view.refresh();
  };

  const v = view.data ?? null;
  return (
    <Card
      title="Adapter generations"
      subtitle="Signed updates stored for each model: from training jobs, passive training, files, network rounds and community adapters. The enabled one is applied every time the model loads; the model file is never changed."
      actions={
        <Button size="sm" icon="refresh" onClick={() => view.refresh()}>
          Refresh
        </Button>
      }
    >
      <div className="stack">
        {view.loading && !v ? <Skeleton lines={3} /> : null}
        {!view.loading && !v ? <Callout tone="warn">Start the NEXUS runtime to see stored generations.</Callout> : null}
        {v && v.models.length === 0 ? <span className="small muted">No generations stored yet. Training jobs, passive training, network rounds and community adapters add them.</span> : null}
        {(v?.models ?? []).map((mdl) => (
          <div key={mdl.model} className="stack" style={{ gap: 6 }} aria-label={`Generations of ${mdl.model}`}>
            <div className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <strong>
                <code>{mdl.model}</code>
              </strong>
              <Badge tone={mdl.enabled ? "ok" : "neutral"}>{mdl.enabled ? `Enabled ${shortId(mdl.enabled)}` : "None enabled"}</Badge>
              {mdl.in_use ? <Badge tone="info">{`Loaded with ${shortId(mdl.in_use)}`}</Badge> : null}
              {mdl.enabled ? (
                <Button size="sm" busy={busy === `${mdl.model}:disable:`} onClick={() => void change(mdl.model, "disable")}>
                  Turn off
                </Button>
              ) : null}
            </div>
            {mdl.last_load ? <span className="small muted">{`Last load: ${shortenIds(mdl.last_load)}`}</span> : null}
            {mdl.generations
              .slice()
              .reverse()
              .map((row) => {
                const g = row.generation;
                const id = g.update_id;
                return (
                  <div key={id} className="stack" style={{ gap: 4, borderTop: "1px solid var(--border)", paddingTop: 6 }}>
                    <div className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                      <code title={id}>{shortId(id)}</code>
                      {/* CSH-48: the file is signed on this computer, so its true origin is said here (CWE-345). */}
                      <Badge tone={g.hub || g.source === "network" ? "info" : "neutral"}>{g.hub ? "Community adapter" : sourceLabel(g.source)}</Badge>
                      {row.enabled ? <Badge tone="ok">Enabled</Badge> : null}
                      <span className="small muted">{`rank ${g.rank} · ${g.targets} tensors · ${fmtBytes(g.bytes)} · ${dpLabel(g.dp_epsilon_milli)} · added ${fmtWhen(g.added_at)} · valid until ${fmtWhen(g.expires_at)}`}</span>
                    </div>
                    <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                      {!row.enabled ? (
                        <Button size="sm" variant="primary" busy={busy === `${mdl.model}:enable:${id}`} onClick={() => void change(mdl.model, "enable", id)}>
                          Enable
                        </Button>
                      ) : null}
                      <Button size="sm" onClick={() => setTrace(trace === id ? null : id)}>
                        {trace === id ? "Hide lineage" : "Lineage"}
                      </Button>
                      <Button size="sm" variant="danger" busy={busy === `${mdl.model}:delete:${id}`} onClick={() => void change(mdl.model, "delete", id)}>
                        Delete
                      </Button>
                    </div>
                    {trace === id ? (
                      <span className="small">
                        {`Signer ${shortId(g.signer)}; lineage, newest first: ${generationLineage(mdl.generations, id).map(shortId).join(" ← ")}`}
                        {g.parent && row.parent_present === false ? ` ← ${shortId(g.parent)} (not stored here)` : ""}
                      </span>
                    ) : null}
                  </div>
                );
              })}
          </div>
        ))}
      </div>
    </Card>
  );
}
