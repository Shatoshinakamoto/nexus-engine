/**
 * File: claude-ui/src/components/UpdatePackaging.tsx
 * Purpose: Model Workshop → Updates (.nxu): the three update tools that were command-line only until 2026-12-01
 *          (`nexus-runtime update sign`, `update pack`, `update unpack`): sign a LoRA adapter trained elsewhere as a
 *          `.nxu` update for its safetensors base, compress a signed update to a `.nxz` for sending (optionally as a
 *          round delta against the previous update), and unpack a received `.nxz` back to the exact `.nxu`.
 * Inputs: full file paths and numbers typed by the person.
 * Outputs: `nxuSignStart` (a runtime task), `nxuPack`, `nxuUnpack`; new files in `<models>/updates`.
 * Security: forms are checked with the runtime's ranges first (lib/desktopTasks.ts, CWE-20, CWE-22); signing is a
 *           SENSITIVE_RUNTIME_ACTION (native confirmation + audit) and always uses this computer's own update key
 *           (never a key path from the page, NIST SC-12); packing refuses an update whose signature fails; unpacking
 *           caps the declared size before decoding, checks the SHA-256 and the signature before writing (CWE-409,
 *           CWE-345); outputs are new files only (CWE-73). Runtime text renders as React text (CWE-79).
 * Dependencies: React, the shared component kit, TaskStatus, lib/desktopTasks.ts.
 */

import { useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { nxuSignBody, nxuSignProblem, nxuWireBody, nxuWireProblem, type NxuSignForm } from "../lib/desktopTasks";
import { toast, useApp } from "../lib/store";
import { TaskStatus, useRuntimeTask } from "./TaskStatus";
import { PathPicker } from "./PathPicker";
import { useLocalModelSpecs } from "./ModelPicker";
import { Button, Card, CodeBlock, Field, Input, Segmented } from "./ui";
import { NeedsService } from "./NeedsService";
import { NumberInput } from "./pickers";
import { numberChoices } from "../lib/pickers";

/** Sign / pack / unpack card. */
export function UpdatePackaging() {
  const bridge = useBridge();
  const { specs } = useLocalModelSpecs();
  const safetensorSuggestions = specs
    .filter((s) => s.id.toLowerCase().endsWith(".safetensors") || s.source.toLowerCase().includes("safetensors"))
    .map((s) => ({ value: s.id, label: s.label }));
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const [sign, setSign] = useState<NxuSignForm>({ adapter: "", base: "", arch: "llama", alpha: "16", rows: "0", steps: "0", days: "30", output: "my-update" });
  const signTask = useRuntimeTask();
  const signProblem = nxuSignProblem(sign);
  const [mode, setMode] = useState<"pack" | "unpack">("pack");
  const [file, setFile] = useState("");
  const [against, setAgainst] = useState("");
  const [stride, setStride] = useState<"1" | "2" | "4">("2");
  const [output, setOutput] = useState("packed-update");
  const [wireBusy, setWireBusy] = useState(false);
  const [wireResult, setWireResult] = useState<Record<string, unknown> | null>(null);
  const wireProblem = nxuWireProblem(file, against, output, mode === "pack" ? "nxu" : "nxz");

  const runWire = async () => {
    if (wireProblem) return;
    setWireBusy(true);
    setWireResult(null);
    const r =
      mode === "pack"
        ? await bridge.runtime.call<Record<string, unknown>>("nxuPack", nxuWireBody(file, against, output, Number(stride) as 1 | 2 | 4))
        : await bridge.runtime.call<Record<string, unknown>>("nxuUnpack", nxuWireBody(file, against, output));
    setWireBusy(false);
    if (r.ok) {
      setWireResult(r.data);
      toast("ok", mode === "pack" ? "Update packed" : "Update unpacked and its signature checked");
    } else toast("danger", mode === "pack" ? "Packing was refused" : "Unpacking was refused", r.error);
  };

  return (
    <Card title="Sign and send updates" subtitle="Turn an adapter into a signed .nxu, and pack or unpack updates for sending">
      <NeedsService to="sign, pack or unpack updates" />
      <div className="stack" aria-label="Sign an adapter">
        <strong className="small">Sign a LoRA adapter</strong>
        <div className="grid cols-2">
          <Field label="Adapter (.safetensors)" htmlFor="nxu-adapter" hint="Tensors named <target>.lora_A.weight / .lora_B.weight (PEFT names work)">
            <PathPicker id="nxu-adapter" placeholder="/home/you/adapters/adapter_model.safetensors" value={sign.adapter} suggestions={safetensorSuggestions} suggestionsLabel="Pick detected .safetensors" onChange={(v) => setSign({ ...sign, adapter: v })} />
          </Field>
          <Field label="Base model (.safetensors)" htmlFor="nxu-base" hint="The exact file the adapter was trained on (it is hashed)">
            <PathPicker id="nxu-base" placeholder="/home/you/models/model.safetensors" value={sign.base} suggestions={safetensorSuggestions} suggestionsLabel="Pick detected base .safetensors" onChange={(v) => setSign({ ...sign, base: v })} />
          </Field>
          <Field label="Family id and alpha" hint="Family: lowercase id such as llama or qwen2; alpha: the LoRA alpha used in training">
            <div className="row" style={{ gap: 8 }}>
              <Input aria-label="Update family id" value={sign.arch} onChange={(e) => setSign({ ...sign, arch: e.target.value })} />
              <NumberInput aria-label="Update alpha" value={sign.alpha} onChange={(e) => setSign({ ...sign, alpha: e.target.value })} min={1} step={1} />
            </div>
          </Field>
          <Field label="Rows, steps and days valid" hint="Training rows and steps are shown to people (a claim, not checked); valid 1-30 days">
            <div className="row" style={{ gap: 8 }}>
              <NumberInput aria-label="Update rows" value={sign.rows} onChange={(e) => setSign({ ...sign, rows: e.target.value })} min={1} step={1} />
              <NumberInput aria-label="Update steps" value={sign.steps} onChange={(e) => setSign({ ...sign, steps: e.target.value })} min={1} step={1} />
              <NumberInput aria-label="Update days valid" value={sign.days} onChange={(e) => setSign({ ...sign, days: e.target.value })} min={1} step={1} choices={numberChoices([7,30,90,365], "days")} />
            </div>
          </Field>
          <Field label="Output name" htmlFor="nxu-out" hint="Written as <name>.nxu in the models folder's updates folder">
            <Input id="nxu-out" value={sign.output} onChange={(e) => setSign({ ...sign, output: e.target.value })} />
          </Field>
        </div>
        {signProblem && (sign.adapter || sign.base) ? <span className="small muted">{signProblem}</span> : null}
        <div className="row">
          <Button variant="primary" icon="key" busy={signTask.busy} disabled={!runtimeUp || !!signProblem || signTask.view?.state === "running"} onClick={() => void signTask.start("nxuSignStart", nxuSignBody(sign), "Signing")}>
            Sign update
          </Button>
        </div>
        <TaskStatus task={signTask} label="Signing" />
      </div>

      <div className="stack" style={{ marginTop: 16 }} aria-label="Pack or unpack an update">
        <strong className="small">Pack or unpack for sending</strong>
        <Segmented label="Pack or unpack" value={mode} onChange={(v) => { setMode(v); setWireResult(null); }} options={[{ value: "pack", label: "Pack .nxu → .nxz" }, { value: "unpack", label: "Unpack .nxz → .nxu" }]} />
        <div className="grid cols-2">
          <Field label={mode === "pack" ? "Signed update (.nxu)" : "Received file (.nxz)"} htmlFor="nxz-file">
            <PathPicker id="nxz-file" placeholder={mode === "pack" ? "/home/you/models/updates/my-update.nxu" : "/home/you/Downloads/update.nxz"} value={file} onChange={setFile} />
          </Field>
          <Field label="Previous update (optional)" htmlFor="nxz-against" hint="Same signer, earlier round: only the difference is sent">
            <PathPicker id="nxz-against" placeholder="/home/you/models/updates/round1.nxu" value={against} onChange={setAgainst} />
          </Field>
          {mode === "pack" ? (
            <Field label="Number width" htmlFor="nxz-stride" hint="2 for BF16/F16 adapters (most), 4 for F32, 1 for none">
              <Segmented label="Shuffle stride" value={stride} onChange={setStride} options={[{ value: "2", label: "2 bytes" }, { value: "4", label: "4 bytes" }, { value: "1", label: "None" }]} />
            </Field>
          ) : null}
          <Field label="Output name" htmlFor="nxz-out" hint="A new file in the models folder's updates folder">
            <Input id="nxz-out" value={output} onChange={(e) => setOutput(e.target.value)} />
          </Field>
        </div>
        {wireProblem && file ? <span className="small muted">{wireProblem}</span> : null}
        <div className="row">
          <Button variant="primary" icon={mode === "pack" ? "upload" : "download"} busy={wireBusy} disabled={!runtimeUp || !!wireProblem} onClick={() => void runWire()}>
            {mode === "pack" ? "Pack update" : "Unpack update"}
          </Button>
        </div>
        {wireResult ? <CodeBlock code={JSON.stringify(wireResult, null, 2)} label={mode === "pack" ? "Pack result" : "Unpack result"} /> : null}
      </div>
    </Card>
  );
}
