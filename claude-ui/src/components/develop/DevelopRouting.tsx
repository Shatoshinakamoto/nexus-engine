/**
 * File: claude-ui/src/components/develop/DevelopRouting.tsx
 * Purpose: Develop › Routing (DEV-8): advanced routing settings used when the app is connected to a P2P-AI gateway
 *          or runs as a dev-orchestrator: every routing mode (auto, single, tier ladder, repeating ladder, till solved,
 *          fan-out, prompt tiers up to the Tier 4 apex cluster), which backends may serve (Ollama brute-force, NEXUS
 *          without slicing, NEXUS with dynamic slicing, NEXUS proxy), an editable tier ladder with escalation
 *          thresholds, the share of a volunteer used for light work, and a licence filter (SPDX ids).
 *          The policy is stored on the board and exported as JSON for the gateway / dev-orchestrator; the P2P-AI side
 *          that enforces it is planned there (plan DEV-8, P2P-AI roadmap), so this tab says so plainly.
 * Inputs: board routing policy. Outputs: `routingSet` (person only).
 * Security: the shell validates every field (closed lists, ranges, SPDX-like ids; CWE-20); a model cannot change
 *          routing (AC-6).
 */

import { useEffect, useState } from "react";
import type { Backend, RoutingMode, RoutingPolicy } from "../../bridge/develop-types";
import { BACKEND_LABEL, ROUTING_MODE_LABEL } from "../../lib/develop";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Select, Switch } from "../ui";
import { ComboInput, NumberInput } from "../pickers";
import { LICENCES } from "../../lib/pickers";
import type { DevPanelProps } from "../../views/Develop";

const BACKENDS: Backend[] = ["ollama", "nexus", "nexus-sliced", "nexus-proxy"];

export default function DevelopRouting(props: DevPanelProps & { gateway: boolean }) {
  const [p, setP] = useState<RoutingPolicy>(props.board.routing);
  useEffect(() => setP(props.board.routing), [props.board.routing]);
  const dirty = JSON.stringify(p) !== JSON.stringify(props.board.routing);
  const toggle = (list: Backend[], b: Backend) => (list.includes(b) ? list.filter((x) => x !== b) : [...list, b]);

  return (
    <div className="stack">
      <Callout tone="info" title={props.gateway ? "Connected to a P2P-AI gateway" : "Dev-orchestrator mode"}>
        These settings are saved here and exported for the gateway or dev-orchestrator. The gateway side that applies them is planned in P2P-AI; until it ships, copy the JSON below into its routing
        config.
      </Callout>
      <Card title="Routing mode">
        <div className="stack">
          {(Object.keys(ROUTING_MODE_LABEL) as RoutingMode[]).map((m) => (
            <label key={m} className="row small">
              <input type="radio" name="dev-routing-mode" checked={p.mode === m} onChange={() => setP({ ...p, mode: m })} />
              {ROUTING_MODE_LABEL[m]}
            </label>
          ))}
          {p.mode === "ladder-repeat" || p.mode === "till-solved" ? (
            <Field label="Passes" htmlFor="dev-passes" hint="How many times the ladder may be climbed (1 to 10).">
              <NumberInput id="dev-passes" type="number" min={1} max={10} value={p.maxPasses} onChange={(e) => setP({ ...p, maxPasses: Math.max(1, Math.min(10, Number(e.target.value) || 1)) })} />
            </Field>
          ) : null}
        </div>
      </Card>
      <Card title="Backends that may serve requests">
        <div className="stack">
          {BACKENDS.map((b) => (
            <div key={b} className="row small">
              <Switch label={BACKEND_LABEL[b]} checked={p.backends.includes(b)} onChange={() => setP({ ...p, backends: toggle(p.backends, b).length ? toggle(p.backends, b) : p.backends })} />
              <span>{BACKEND_LABEL[b]}</span>
            </div>
          ))}
          <Field
            label={`Light work uses at most ${Math.round(p.lightShare * 100)} % of a volunteer`}
            htmlFor="dev-light"
            hint="Short, easy prompts go to brute-force (Ollama) models that fit in this share; long-context and big-model work goes to NEXUS ternary and Mamba-hybrid nodes."
          >
            <input id="dev-light" type="range" min={5} max={100} step={5} value={Math.round(p.lightShare * 100)} onChange={(e) => setP({ ...p, lightShare: Number(e.target.value) / 100 })} />
          </Field>
        </div>
      </Card>
      <Card title="Tier ladder" subtitle="Requests start at the first tier and climb when the answer's self-check scores below the threshold.">
        <div className="stack">
          {p.tiers.map((t, i) => (
            <div key={i} className="row">
              <Badge tone="neutral">{i + 1}</Badge>
              <Input aria-label={`Tier ${i + 1} name`} value={t.name} maxLength={60} onChange={(e) => setP({ ...p, tiers: p.tiers.map((x, j) => (j === i ? { ...x, name: e.target.value } : x)) })} />
              {BACKENDS.map((b) => (
                <label key={b} className="row small">
                  <input
                    type="checkbox"
                    checked={t.backends.includes(b)}
                    onChange={() => setP({ ...p, tiers: p.tiers.map((x, j) => (j === i ? { ...x, backends: toggle(x.backends, b).length ? toggle(x.backends, b) : x.backends } : x)) })}
                  />
                  {b}
                </label>
              ))}
              <label className="row small">
                climb below
                <NumberInput
                  aria-label={`Tier ${i + 1} escalation threshold`}
                  type="number"
                  min={0}
                  max={1}
                  step={0.05}
                  value={t.escalateBelow}
                  style={{ width: 80 }}
                  onChange={(e) => setP({ ...p, tiers: p.tiers.map((x, j) => (j === i ? { ...x, escalateBelow: Math.max(0, Math.min(1, Number(e.target.value) || 0)) } : x)) })}
                />
              </label>
              <Button size="sm" variant="ghost" icon="trash" label="Remove tier" disabled={p.tiers.length <= 1} onClick={() => setP({ ...p, tiers: p.tiers.filter((_, j) => j !== i) })} />
            </div>
          ))}
          <Button
            size="sm"
            icon="plus"
            disabled={p.tiers.length >= 8}
            onClick={() => setP({ ...p, tiers: [...p.tiers, { name: `Tier ${p.tiers.length + 1}`, backends: ["nexus"], escalateBelow: 0.7 }] })}
          >
            Add tier
          </Button>
        </div>
      </Card>
      <Card title="Licences" subtitle="Only route to nodes and models under these licences (SPDX ids, space separated). Empty means any.">
        <ComboInput
          aria-label="Accepted licences"
          value={p.licences.join(" ")}
          onChange={(e) => setP({ ...p, licences: e.target.value.split(/\s+/).filter(Boolean).slice(0, 32) })}
          placeholder="MIT Apache-2.0 BSD-3-Clause"
          list="space" choices={LICENCES}
        />
      </Card>
      <div className="row">
        <Select
          aria-label="Preset"
          value=""
          onChange={(e) => e.target.value && setP({ ...p, mode: e.target.value as RoutingMode })}
          options={[
            { value: "", label: "Quick preset…" },
            { value: "prompt-tier", label: "Original P2P-AI prompt tiers" },
            { value: "till-solved", label: "Till solved" },
            { value: "fan-out", label: "Fan-out" },
          ]}
        />
        <Button variant="primary" disabled={!dirty} onClick={() => void props.act("routingSet", { policy: p })}>
          Save routing
        </Button>
        <Button variant="ghost" disabled={!dirty} onClick={() => setP(props.board.routing)}>
          Undo changes
        </Button>
      </div>
      <CodeBlock code={JSON.stringify(props.board.routing, null, 2)} label="Routing policy JSON (saved)" />
    </div>
  );
}
