/**
 * File: claude-ui/src/components/KeyLimits.tsx
 * Purpose: "Change limits" for one API key of the person's gateway (UIX-38): the monthly token cap and the lowest trust
 *          of the nodes that may see its prompts. The key itself and what it used stay. Before, a key had to be deleted
 *          and made again. Used by Your gateway and by the API keys page of the P2P-AI workspace.
 * Inputs: the key as the gateway lists it. Outputs: one `p2pGatewayKeyUpdate` call.
 * Security: a sensitive action, so the shell asks first (NIST AC-6). The form starts with the limits in force, because
 *           the gateway replaces both values: a trust level that is not known shows as the gateway's default and is
 *           never raised silently (CWE-276). The runtime checks both values again (CWE-20).
 */

import { useId, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";
import { parseCap } from "./GatewayAdmin";
import { NumberInput } from "./pickers";
import { Button, Callout, Dialog, Field, Select } from "./ui";

export interface LimitedKey {
  id: string;
  name: string;
  monthly_cap: number | null;
  min_trust: string;
}

/** The trust levels, from the narrowest. */
const TRUST = [
  { value: "", label: "The gateway's default" },
  { value: "private", label: "Private (my own nodes)" },
  { value: "trusted", label: "Trusted" },
  { value: "public", label: "Public" },
];

/** The button of one key with its dialog. `onSaved` reads the list again. */
export function KeyLimits({ of, onSaved }: { of: LimitedKey; onSaved: () => void }) {
  const bridge = useBridge();
  const id = useId();
  const [open, setOpen] = useState(false);
  const [cap, setCap] = useState("");
  const [trust, setTrust] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");

  const start = () => {
    setCap(of.monthly_cap === null ? "" : String(of.monthly_cap));
    setTrust(TRUST.some((t) => t.value === of.min_trust) ? of.min_trust : "");
    setProblem("");
    setOpen(true);
  };
  const save = async () => {
    const c = parseCap(cap);
    if (c === null) return setProblem("The monthly token cap must be a whole number, or empty for the gateway's default.");
    setBusy(true);
    const r = await bridge.runtime.call<unknown>("p2pGatewayKeyUpdate", { id: of.id, monthly_cap: c, min_trust: trust });
    setBusy(false);
    if (!r.ok) return setProblem(r.error);
    setOpen(false);
    toast("ok", `The limits of ${of.name || "the key"} are changed`);
    onSaved();
  };

  return (
    <>
      <Button onClick={start}>Change limits</Button>
      <Dialog
        open={open}
        title={`Limits of ${of.name || of.id}`}
        onClose={() => setOpen(false)}
        footer={
          <>
            <Button onClick={() => setOpen(false)}>Cancel</Button>
            <Button variant="primary" busy={busy} onClick={() => void save()}>Save limits</Button>
          </>
        }
      >
        <div className="stack">
          <Field label="Monthly token cap" htmlFor={`${id}-cap`} hint="Empty for the gateway's default.">
            <NumberInput id={`${id}-cap`} value={cap} min={0} step={100000} choices={[{ value: "100000", label: "100,000" }, { value: "1000000", label: "1 million" }, { value: "10000000", label: "10 million" }]} onChange={(e) => setCap(e.target.value)} />
          </Field>
          <Field label="Lowest node trust for this key's prompts" htmlFor={`${id}-trust`} hint="Public nodes belong to people you do not know.">
            <Select id={`${id}-trust`} value={trust} onChange={(e) => setTrust(e.target.value)} options={TRUST} />
          </Field>
          <div className="small muted">The key and what it used this month stay the same.</div>
          {problem ? <Callout tone="danger">{problem}</Callout> : null}
        </div>
      </Dialog>
    </>
  );
}
