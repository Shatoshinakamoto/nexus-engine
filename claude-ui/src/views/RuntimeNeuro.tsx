/**
 * File: claude-ui/src/views/RuntimeNeuro.tsx
 * Purpose: Runtime → Speed tab (NNS-13, docs/roadmap/NEURO-SYNAPTIC-PLAN.md): shows each loaded model's
 *          Neuro-Synaptic settings (activation gate, expert mass for MoE models, installed `.nxn` profile, memory used
 *          by sparse weight copies) and lets the person change one model's gate and expert mass.
 * Inputs: `neuroGet` and `neuroSet` through the bridge.
 * Security:
 *  - Changing settings is `neuroSet`, a SENSITIVE_RUNTIME_ACTION: the shell confirms natively and audits
 *    (NIST AC-3 / AU-2). Bodies come from lib/neuro.ts, which allow-lists gate kinds and checks ranges (CWE-20,
 *    CWE-915); the runtime checks again and changes nothing on a bad value (NNS-SR-2).
 *  - Honest status: every setting is off by default (NNS-SR-1), the page says changes last until the runtime restarts,
 *    and the measured trade-offs quoted are the archived ones in the plan (section 7.9).
 *  - Runtime text is rendered as React text only (CWE-79).
 * Dependencies: React, the shared component kit, lib/neuro.ts.
 */

import { useState } from "react";
import { Badge, Button, Callout, Card, EmptyState, Field, KeyValues, Select, Skeleton, fmtBytes } from "../components/ui";
import { NumberInput } from "../components/pickers";
import { act, asLoad, useBridge } from "../lib/bridge-context";
import { toast, useAsync } from "../lib/store";
import { GATE_KINDS, MIN_EXPERT_MASS, neuroBody, parseGate, type NeuroModelSettings } from "../lib/neuro";

/** Editor for one loaded model. */
function ModelCard({ m, onSaved }: { m: NeuroModelSettings; onSaved: () => void }) {
  const bridge = useBridge();
  const parsed = parseGate(m.gate);
  const [kind, setKind] = useState<string>("kind" in parsed ? parsed.kind : "off");
  const [value, setValue] = useState<string>("kind" in parsed ? parsed.value : "");
  const [mass, setMass] = useState<string>(m.expert_mass === null ? "" : String(m.expert_mass));
  const [saving, setSaving] = useState(false);
  const hint = GATE_KINDS.find((g) => g.value === kind)?.hint;
  const needsValue = kind !== "off" && kind !== "profile";

  const save = async () => {
    // Expert mass only applies to MoE models; leave it unchanged on dense models.
    const r = neuroBody(m.model, kind, value, m.moe ? mass : undefined, m.profile !== null);
    if ("error" in r) return toast("danger", r.error);
    setSaving(true);
    const done = await act(bridge.runtime.call("neuroSet", r.body), `Settings applied to ${m.model}`);
    setSaving(false);
    if (done !== null) onSaved();
  };

  return (
    <Card
      title={m.model}
      subtitle={m.moe ? "Mixture-of-experts model" : "Dense model"}
      actions={
        <Button size="sm" variant="primary" icon="check" busy={saving} onClick={() => void save()}>
          Apply
        </Button>
      }
    >
      <div className="stack">
        <KeyValues
          items={[
            ["Gate now", <Badge key="g" tone={m.gate === "off" ? "neutral" : "info"}>{m.gate}</Badge>],
            ["Expert mass now", m.moe ? (m.expert_mass === null ? "off" : String(m.expert_mass)) : "not an MoE model"],
            [
              "Signed profile",
              m.profile
                ? `${m.profile.layers} layers, mean keep ${m.profile.mean_in_keep.toFixed(2)} / ${m.profile.mean_down_keep.toFixed(2)}, measured on ${m.profile.tokens} tokens`
                : "none installed",
            ],
            ["Sparse weight copies", fmtBytes(m.sparse_copies_bytes)],
          ]}
        />
        {"readOnly" in parsed ? (
          <Callout tone="warn" title="This model uses an internal setting.">
            The runtime is measuring this model ({parsed.readOnly}). Applying a setting here replaces it.
          </Callout>
        ) : null}
        <div className="grid cols-2">
          <Field label="Activation gate" htmlFor={`ng-${m.model}-kind`} hint={hint}>
            <Select
              id={`ng-${m.model}-kind`}
              value={kind}
              onChange={(e) => setKind(e.target.value)}
              options={GATE_KINDS.map((g) => ({ value: g.value, label: g.label }))}
            />
          </Field>
          {needsValue ? (
            <Field label="Level" htmlFor={`ng-${m.model}-value`} hint={kind === "tau" ? "0 to 4" : "0.05 to 1 (fraction kept)"}>
              <NumberInput id={`ng-${m.model}-value`} type="number" step="0.05" value={value} onChange={(e) => setValue(e.target.value)} />
            </Field>
          ) : null}
        </div>
        {m.moe ? (
          <Field
            label="Expert mass"
            htmlFor={`ng-${m.model}-mass`}
            hint={`Runs only the strongest routed experts until this share of the router weight is covered (${MIN_EXPERT_MASS} to 1; empty is off). Measured over 1,024 tokens: 0.8 costs under 3% perplexity on Granite and about nothing on Qwen3-30B; 0.7 ran Qwen3-30B about 2.4x faster for +0.3%.`}
          >
            <NumberInput id={`ng-${m.model}-mass`} type="number" step="0.05" placeholder="off" value={mass} onChange={(e) => setMass(e.target.value)} />
          </Field>
        ) : null}
      </div>
    </Card>
  );
}

/** Runtime → Speed tab. */
export function Neuro() {
  const bridge = useBridge();
  const got = useAsync(() => asLoad(bridge.runtime.call<{ models: NeuroModelSettings[] }>("neuroGet")), []);
  if (got.loading && !got.data) return <Skeleton lines={6} />;
  const models = got.data?.models ?? [];
  return (
    <div className="stack">
      <Callout tone="info" title="Faster answers by skipping quiet work">
        These settings make a model skip the parts of its work that matter least. Everything is off by default, answers
        can get slightly worse when on, and changes last until the runtime restarts.
      </Callout>
      {models.length === 0 ? (
        <EmptyState icon="sparkles" title="No model is loaded">
          Send a chat to a native model first; its settings show up here once the runtime has loaded it.
        </EmptyState>
      ) : (
        models.map((m) => <ModelCard key={`${m.model}:${m.gate}:${m.expert_mass}`} m={m} onSaved={got.refresh} />)
      )}
    </div>
  );
}
