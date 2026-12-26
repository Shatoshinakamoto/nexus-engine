/**
 * File: claude-ui/src/components/MemoryLimit.tsx
 * Purpose: "Memory for models" on the Runtime page (roadmap UIX-17): how much memory all loaded models may take together.
 *          Above the limit the runtime first unloads models that nobody uses, and then refuses to load another one.
 * Inputs: `memoryState` answers; the computer's memory. Outputs: `memoryLimitSet` runtime calls.
 * Security: whole gigabytes from 1 to 4096 only, checked again by the shell and the runtime (CWE-20). A limit protects the
 *           rest of the computer from running out of memory (CWE-400). Text is React text (CWE-79).
 * Dependencies: React, the component kit, lib/memoryLimit.ts.
 */

import { useEffect, useState } from "react";
import { asLoad, useBridge } from "../lib/bridge-context";
import { NO_LIMIT_GIB, limitChoices, limitProblem, readMemory } from "../lib/memoryLimit";
import { refusal } from "../lib/photos";
import { toast, useAsync } from "../lib/store";
import { NumberInput } from "./pickers";
import { Button, Card, Field, KeyValues, fmtBytes } from "./ui";

/** @param total The computer's memory in bytes, or undefined while it is not known. */
export function MemoryLimit({ total }: { total: number | undefined }) {
  const bridge = useBridge();
  const state = useAsync(() => asLoad(bridge.runtime.call("memoryState")), []);
  const [gib, setGib] = useState("");
  const [busy, setBusy] = useState(false);
  const now = readMemory(state.data);
  const set = now.limit;
  useEffect(() => {
    if (set !== null) setGib(String(Math.round(set / 1024 ** 3)));
  }, [set]);

  const save = async (n: number) => {
    setBusy(true);
    const r = await bridge.runtime.call("memoryLimitSet", { gib: n });
    setBusy(false);
    const why = r.ok ? refusal(r.data) : r.error;
    if (why) return toast("danger", "The limit was not changed", why);
    if (n === NO_LIMIT_GIB) setGib("");
    toast("ok", n === NO_LIMIT_GIB ? "No limit" : `Models may use ${n} GB together`);
    state.refresh();
  };

  const problem = limitProblem(gib);
  return (
    <Card title="Memory for models" subtitle="How much all loaded models may take together">
      <div className="stack">
        <KeyValues
          items={[
            ["Limit", set === null ? "None" : fmtBytes(set)],
            ["Counted now", now.models.length ? `${fmtBytes(now.used)} by ${now.models.length === 1 ? "one model" : `${now.models.length} models`} (estimated from the file size)` : "Nothing"],
          ]}
        />
        <Field label="Limit in GB" htmlFor="rt-memory-limit" hint="A model that does not fit first unloads models that are not in use. If that is not enough, it is not loaded. The limit counts models loaded after it was set and lasts until the runtime stops.">
          <NumberInput id="rt-memory-limit" value={gib} placeholder="none" min={1} max={4096} step={1} choices={limitChoices(total)} onChange={(e) => setGib(e.target.value)} />
        </Field>
        {gib && problem ? <span className="small muted">{problem}</span> : null}
        <div className="row">
          <Button variant="primary" busy={busy} disabled={problem !== null} onClick={() => void save(Number(gib))}>Set limit</Button>
          <Button disabled={set === null || busy} onClick={() => void save(NO_LIMIT_GIB)}>Remove limit</Button>
        </div>
      </div>
    </Card>
  );
}
