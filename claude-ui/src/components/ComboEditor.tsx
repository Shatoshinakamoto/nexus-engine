/**
 * File: claude-ui/src/components/ComboEditor.tsx
 * Purpose: Dialog to create a model combo (fallback / round-robin / smart) over locally loaded models.
 * Security: pure local UI state; the name is length-limited and rendered as text only.
 */
import { useState } from "react";
import { Button, Callout, Dialog, Field, Input, Select } from "./ui";

export type ComboStrategy = "fallback" | "round-robin" | "smart";
export interface Combo {
  name: string;
  strategy: ComboStrategy;
  models: string[];
  /** Smart policy: escalate to the next model when confidence is below this (0-1). */
  threshold: number;
}

export function ComboEditor({ open, models, onSave, onClose }: { open: boolean; models: string[]; onSave: (c: Combo) => void; onClose: () => void }) {
  const [name, setName] = useState("my-combo");
  const [strategy, setStrategy] = useState<ComboStrategy>("fallback");
  const [picked, setPicked] = useState<string[]>([]);
  const [threshold, setThreshold] = useState(0.7);
  const [error, setError] = useState("");

  const toggle = (m: string) => setPicked((p) => (p.includes(m) ? p.filter((x) => x !== m) : [...p, m]));
  const save = () => {
    if (!/^[\w.-]{1,48}$/.test(name)) return setError("Name must be 1-48 letters, digits, . _ or -.");
    if (picked.length < 2) return setError("Pick at least two models.");
    setError("");
    onSave({ name, strategy, models: picked, threshold });
    onClose();
  };

  return (
    <Dialog
      open={open}
      title="Combo editor"
      onClose={onClose}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={save}>Save combo</Button>
        </>
      }
    >
      <div className="stack">
        <Field label="Name" htmlFor="combo-name">
          <Input id="combo-name" value={name} maxLength={48} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Strategy" htmlFor="combo-strategy">
          <Select
            id="combo-strategy"
            value={strategy}
            onChange={(e) => setStrategy(e.target.value as ComboStrategy)}
            options={[
              { value: "fallback", label: "Fallback (next on failure)" },
              { value: "round-robin", label: "Round-robin" },
              { value: "smart", label: "Smart (confidence escalation)" },
            ]}
          />
        </Field>
        {strategy === "smart" ? (
          <Field label={`Escalation threshold: ${threshold.toFixed(2)}`} htmlFor="combo-threshold">
            <input id="combo-threshold" type="range" min={0} max={1} step={0.05} value={threshold} onChange={(e) => setThreshold(Number(e.target.value))} />
          </Field>
        ) : null}
        <fieldset>
          <legend className="field-label">Models (in order picked)</legend>
          {models.length === 0 ? <p className="muted small">No loaded models yet.</p> : null}
          {models.map((m) => (
            <label key={m} style={{ display: "block" }}>
              <input type="checkbox" checked={picked.includes(m)} onChange={() => toggle(m)} /> {m}
              {picked.includes(m) ? <span className="muted small"> #{picked.indexOf(m) + 1}</span> : null}
            </label>
          ))}
        </fieldset>
        {error ? <Callout tone="danger">{error}</Callout> : null}
      </div>
    </Dialog>
  );
}
