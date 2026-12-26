/**
 * File: claude-ui/src/components/AbliterationCard.tsx
 * Purpose: Section A-5 / ABLT-04 — Guided format-agnostic orthogonal direction-projection ("abliteration")
 *          workshop panel using `<ModelPicker>` (`CCR-3`). Creates a new provenance-stamped variant specification
 *          without ever overwriting source weights or touching the immutable `NTI-154` child-safety core.
 */
import { useMemo, useState } from "react";
import { ModelPicker, ModelSpecBadges, useLocalModelSpecs } from "./ModelPicker";
import { suggestVariantName, validateAbliterationPlan, type AbliterationForm } from "../lib/abliteration";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Select, Switch } from "./ui";
import { NumberInput } from "./pickers";

const CONTRAST_SETS = [
  { value: "standard-refusal-contrast-v1", label: "Standard refusal contrast pairs (v1, benign vs over-refused)" },
  { value: "code-security-audit-contrast-v1", label: "Defensive security & code-audit contrast pairs (v1)" },
  { value: "creative-writing-contrast-v1", label: "Creative & literary contrast pairs (v1)" },
];

export function AbliterationCard() {
  const { specs } = useLocalModelSpecs();
  const [form, setForm] = useState<AbliterationForm>({
    sourceModel: "",
    outputVariant: "model-abliterated",
    startLayer: "8",
    endLayer: "24",
    strength: "1.0",
    preserveNorm: true,
    contrastSetId: "standard-refusal-contrast-v1",
  });
  const [previewJson, setPreviewJson] = useState<string | null>(null);

  const matchedSpec = useMemo(
    () => specs.find((s) => s.id === form.sourceModel || s.label === form.sourceModel),
    [specs, form.sourceModel],
  );

  const checked = useMemo(
    () => validateAbliterationPlan(form, matchedSpec?.source ?? ""),
    [form, matchedSpec],
  );

  const pickModel = (next: string) => {
    setPreviewJson(null);
    setForm((cur) => ({
      ...cur,
      sourceModel: next,
      outputVariant: next ? suggestVariantName(next) : cur.outputVariant,
    }));
  };

  return (
    <Card
      title="Direction projection / Abliteration variant builder"
      subtitle="Create a provenance-stamped orthogonal-projection variant across .gguf, .safetensors, .nexus, .nxm, .dbrt, .nxdbm, Ollama, or LM Studio models"
    >
      <div className="stack">
        <Callout tone="info" title="Safety & provenance guarantees">
          Source model weights are <strong>never overwritten</strong>: a new variant record is emitted with source SHA-256,
          layer range, projection strength (<code>alpha</code>), and preserved upstream licence via{" "}
          <code>modification_record.rs</code>. The locked child-safety core (<code>NTI-154</code>), sandboxes, and
          tool-approval gates remain unconditionally active.
        </Callout>

        <div className="grid cols-2">
          <Field label="Source model (any local format)" htmlFor="ablt-model" hint="Pick any detected local model or toggle manual path entry">
            <ModelPicker
              id="ablt-model"
              value={form.sourceModel}
              onChange={pickModel}
              specs={specs}
              placeholder="Pick a local model (.gguf, .safetensors, .nexus, .nxm, Ollama…)"
            />
            {form.sourceModel ? <ModelSpecBadges modelId={form.sourceModel} specs={specs} /> : null}
          </Field>
          <Field label="New variant output name" htmlFor="ablt-out" hint="Always written as a separate variant; never overwrites the base file">
            <Input
              id="ablt-out"
              value={form.outputVariant}
              onChange={(e) => {
                setPreviewJson(null);
                setForm({ ...form, outputVariant: e.target.value });
              }}
            />
          </Field>
          <Field label="Contrast prompt set" htmlFor="ablt-contrast" hint="Used to measure unit-normalized mean activation difference r̂">
            <Select
              id="ablt-contrast"
              value={form.contrastSetId}
              onChange={(e) => {
                setPreviewJson(null);
                setForm({ ...form, contrastSetId: e.target.value });
              }}
              options={CONTRAST_SETS}
            />
          </Field>
          <Field label="Residual-stream layer range" hint="Inclusive start and end layers whose writer matrices (o_proj, down_proj) are projected">
            <div className="row" style={{ gap: 8 }}>
              <NumberInput
                aria-label="Abliteration start layer"
                value={form.startLayer}
                onChange={(e) => {
                  setPreviewJson(null);
                  setForm({ ...form, startLayer: e.target.value });
                }}
                min={0} step={1}
              />
              <NumberInput
                aria-label="Abliteration end layer"
                value={form.endLayer}
                onChange={(e) => {
                  setPreviewJson(null);
                  setForm({ ...form, endLayer: e.target.value });
                }}
                min={0} step={1}
              />
            </div>
          </Field>
          <Field label={`Projection strength α (${form.strength})`} htmlFor="ablt-alpha" hint="1.0 = exact orthogonal removal; 0.0–1.5 supported">
            <input
              id="ablt-alpha"
              type="range"
              min={0}
              max={1.5}
              step={0.05}
              value={Number.isFinite(Number(form.strength)) ? Number(form.strength) : 1}
              onChange={(e) => {
                setPreviewJson(null);
                setForm({ ...form, strength: e.target.value });
              }}
            />
          </Field>
          <Field label="Row/column L2 norm preservation" hint="Rescales projected rows/columns to their pre-projection norm to preserve layer gain">
            <div className="row" style={{ gap: 8, alignItems: "center" }}>
              <Switch
                checked={form.preserveNorm}
                onChange={(v) => {
                  setPreviewJson(null);
                  setForm({ ...form, preserveNorm: v });
                }}
                label="Preserve L2 norm"
              />
              <span className="small">{form.preserveNorm ? "Enabled (recommended)" : "Disabled"}</span>
            </div>
          </Field>
        </div>

        {checked.ok ? (
          <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
            <Badge tone="info">{`Format: ${checked.plan.containerFamily}`}</Badge>
            <Badge tone="ok">NTI-154 core intact</Badge>
            {checked.plan.requiresQuantRepack ? (
              <Badge tone="warn">Quantized weights: dequant → project → re-pack drift check enabled</Badge>
            ) : (
              <Badge tone="ok">Full-precision weights: lossless float projection</Badge>
            )}
          </div>
        ) : form.sourceModel ? (
          <Callout tone="warn">{checked.error}</Callout>
        ) : null}

        <div className="row" style={{ gap: 8 }}>
          <Button
            variant="primary"
            disabled={!checked.ok}
            onClick={() => {
              if (checked.ok) setPreviewJson(JSON.stringify(checked.plan, null, 2));
            }}
          >
            Preview dry-run projection spec
          </Button>
        </div>

        {previewJson ? <CodeBlock code={previewJson} label="Validated direction-projection job specification" /> : null}
      </div>
    </Card>
  );
}
