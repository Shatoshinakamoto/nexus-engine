/**
 * File: claude-ui/src/components/MemoryLimit.tsx
 * Purpose: "Memory for models" on the Runtime page (roadmap UIX-17): how much memory all loaded models may take together.
 *          It edits one setting (`extras.modelMemory`, shared/extras.ts), which the runtime gets as
 *          `NEXUS_RESIDENCY_BUDGET_MB` when it starts. The runtime owns the limit itself (residency.rs); there is no second one.
 * Inputs: the saved settings; the computer's memory. Outputs: `config.set`, and a restart of a running runtime.
 * Security: the value is checked by the settings rule here and again in the shell (CWE-20), and the native dialog asks before
 *           it is saved (NIST CM-5). A limit keeps the computer from running out of memory (CWE-400). React text (CWE-79).
 * Dependencies: React, the component kit, shared/extras.ts.
 */

import { useEffect, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { getState, setState, toast, useApp } from "../lib/store";
import { extraProblem } from "../shared/extras";
import { SERVICE_NAME, servicesToRestart } from "../views/Setup";
import { ComboInput } from "./pickers";
import { Button, Card, Field } from "./ui";

const GIB = 1024 ** 3;

/** A quarter, half and three quarters of this computer's memory (common sizes while it is not known), and no limit. */
export function memoryChoices(total: number | undefined): { value: string; label: string }[] {
  const sizes =
    !total || total < 4 * GIB
      ? [4, 8, 16, 32].map((n) => ({ value: String(n), label: `${n} GB` }))
      : ([[0.25, "a quarter"], [0.5, "half"], [0.75, "three quarters"]] as const).map(([k, word]) => {
          const n = Math.floor((total * k) / GIB);
          return { value: String(n), label: `${n} GB, ${word} of this computer` };
        });
  return [...sizes, { value: "off", label: "No limit" }];
}

/** What a saved value means, in words. */
export function memoryText(saved: string): string {
  return saved === "" ? "The runtime decides" : saved === "off" ? "No limit" : `${saved} GB for all loaded models together`;
}

/** @param total The computer's memory in bytes, or undefined while it is not known. */
export function MemoryLimit({ total }: { total: number | undefined }) {
  const bridge = useBridge();
  const config = useApp((s) => s.config);
  const saved = String(config?.extras?.modelMemory ?? "");
  const [text, setText] = useState(saved);
  const [busy, setBusy] = useState(false);
  useEffect(() => setText(saved), [saved]);
  const typed = text.trim();
  const problem = typed === "" ? null : extraProblem("gigabytes", typed);

  const save = async (value: string) => {
    if (!config) return;
    setBusy(true);
    try {
      const { modelMemory: _old, ...others } = config.extras ?? {};
      const { extras: _all, ...rest } = config;
      const extras = value === "" ? others : { ...others, modelMemory: value };
      const r = await bridge.config.set(Object.keys(extras).length > 0 ? { ...rest, extras } : rest);
      if (!r.ok) return toast(r.declined ? "info" : "danger", "The limit was not changed", r.declined ? "You declined the confirmation." : r.error);
      setState({ config: r.config });
      toast("ok", memoryText(value));
      // The runtime reads the limit at its start, so a running one starts again, as Settings does it.
      for (const id of servicesToRestart(config, r.config, getState().services)) {
        const s = await bridge.services.restart(id);
        if (s.state !== "running") toast("danger", `${SERVICE_NAME[id]} did not restart`, "Start it from Home to use the new limit.");
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Memory for models" subtitle={memoryText(saved)}>
      <div className="stack">
        <Field
          label="Limit in GB"
          htmlFor="rt-memory-limit"
          hint={problem ? `This value ${problem}.` : "When a model does not fit, models that are not in use are unloaded first. If that is not enough, it is not loaded. Saving starts a running runtime again."}
        >
          <ComboInput id="rt-memory-limit" value={text} placeholder="the runtime decides" maxLength={5} spellCheck={false} aria-invalid={problem ? true : undefined} choices={memoryChoices(total)} onChange={(e) => setText(e.target.value)} />
        </Field>
        <div className="row">
          <Button variant="primary" busy={busy} disabled={!config || typed === "" || typed === saved || problem !== null} onClick={() => void save(typed)}>Set limit</Button>
          <Button disabled={saved === "" || busy} onClick={() => void save("")}>Let the runtime decide</Button>
        </div>
      </div>
    </Card>
  );
}
