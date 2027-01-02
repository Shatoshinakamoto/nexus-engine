/**
 * File: claude-ui/src/components/LoraOrders.tsx
 * Security summary: CWE-79, CWE-200, CWE-451, CWE-862, NIST AC-3, AC-4 (details below).
 * Purpose: LoRA training on another machine, inside the Train LoRA card (Model Workshop, plan row LTS-8): the choice where
 *          to train with who can read the data, the form of a job, and the list of jobs with offers, release and check.
 * Inputs: `loraOrders`, `models` and task polls through the bridge; the person's form.
 * Outputs: `loraOrderKey`, `loraOrderNew`, `loraOrderRelease`, `loraOrderCheck`, `loraOrderForget` calls.
 * Security:
 *  - Who can read the data stands above the form, in the same words for every choice (CWE-451, CWE-200).
 *  - Signing, sending, checking and removing are SENSITIVE_RUNTIME_ACTIONS: the shell asks in a native dialog and audits
 *    the answer (NIST AC-3, AU-2). The data only goes to the offer that is shown at that moment (NIST AC-4).
 *  - Runtime texts are React children, never HTML (CWE-79).
 * Dependencies: React, the shared component kit, lib/loraOrders.ts, TaskStatus.
 */

import { useEffect, useState } from "react";
import type { RuntimeAction } from "../bridge/types";
import { asLoad, useBridge } from "../lib/bridge-context";
import { orderBody, orderText, TRAIN_PLACES, type OrderForm, type OrdersView, type OrderView, type TrainPlace } from "../lib/loraOrders";
import { toast, useAsync } from "../lib/store";
import { PathPicker } from "./PathPicker";
import { NumberInput } from "./pickers";
import { TaskStatus, useRuntimeTask } from "./TaskStatus";
import { Badge, Button, Callout, Field, Input, Segmented, Select, Switch, TableWrap, TextArea } from "./ui";

/** How often the list refreshes itself; other machines need minutes to hours. */
const REFRESH_MS = 15_000;

/** The choice where to train, with the table who can read the data. */
export function TrainPlaceChoice({ value, onChange }: { value: TrainPlace; onChange: (p: TrainPlace) => void }) {
  return (
    <div className="stack" style={{ gap: 8 }}>
      <Segmented label="Where to train" value={value} onChange={onChange} options={TRAIN_PLACES.map((p) => ({ value: p.value, label: p.label }))} />
      <TableWrap label="Who can read your training data">
        <table className="table">
          <thead>
            <tr>
              <th scope="col">Where</th>
              <th scope="col">Who can read your training data</th>
              <th scope="col">What protects it</th>
            </tr>
          </thead>
          <tbody>
            {TRAIN_PLACES.map((p) => (
              <tr key={p.value} aria-current={p.value === value ? "true" : undefined}>
                <th scope="row">{p.value === value ? <Badge tone={p.value === "local" ? "ok" : "warn"}>{p.label}</Badge> : p.label}</th>
                <td>{p.readers}</td>
                <td>{p.protects}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableWrap>
    </div>
  );
}

const EMPTY: OrderForm = {
  name: "", model: "", data: "", heldout: "", machines: "", isPublic: false, rank: "8", alpha: "16", lr: "0.0002", steps: "100", batch: "4", maxHours: "4", validDays: "3", priceCap: "0",
};

/** The form of a job for another machine. */
export function LoraOrderForm({ place, onOrdered }: { place: "trusted" | "open"; onOrdered: () => void }) {
  const bridge = useBridge();
  const served = useAsync(() => asLoad(bridge.runtime.call<{ data?: { id: string }[] }>("models")), []);
  const [form, setForm] = useState<OrderForm>(EMPTY);
  const task = useRuntimeTask();
  const names = (served.data?.data ?? []).map((m) => m.id).slice(0, 500);
  const f = { ...form, model: form.model || names[0] || "" };
  const set = (k: keyof OrderForm) => (v: string | boolean) => setForm((cur) => ({ ...cur, [k]: v }));
  const num = (k: keyof OrderForm, label: string, min: number, step: number, choices: string[] = []) => (
    <NumberInput aria-label={label} value={String(form[k])} min={min} step={step} choices={choices.map((value) => ({ value }))} onChange={(e) => set(k)(e.target.value)} />
  );
  const made = orderBody(place, f);
  const send = async () => {
    if ("body" in made) await task.start("loraOrderNew", made.body, "LoRA job");
  };
  const state = task.view?.state;
  useEffect(() => {
    if (state === "done") onOrdered();
  }, [state]); // only the end of the task matters, not a new function from the parent
  return (
    <div className="stack">
      <div className="grid cols-2">
        <Field label="Model" hint="As the runtime lists it. The other machine needs exactly the same file">
          <Select aria-label="Job model" value={f.model} onChange={(e) => set("model")(e.target.value)} options={names.map((n) => ({ value: n, label: n }))} />
        </Field>
        <Field label="Job name" hint="For your own list"><Input aria-label="Job name" value={form.name} onChange={(e) => set("name")(e.target.value)} /></Field>
        <Field label="Training data (.jsonl)" hint="This file goes to the other machine, which can read it">
          <PathPicker ariaLabel="Job training data" placeholder="/home/you/data/train.jsonl" value={form.data} onChange={set("data")} />
        </Field>
        <Field label="Rows for your own check (.jsonl)" hint="Other rows of the same kind. They never leave this computer and judge the adapter">
          <PathPicker ariaLabel="Job check rows" placeholder="/home/you/data/check.jsonl" value={form.heldout} onChange={set("heldout")} />
        </Field>
      </div>
      <div className="grid cols-4">
        <Field label="Rank" hint="1-64; higher learns more">{num("rank", "Job rank", 1, 1, ["4", "8", "16", "32"])}</Field>
        <Field label="Alpha" hint="Strength (alpha / rank)">{num("alpha", "Job alpha", 1, 1)}</Field>
        <Field label="Learning rate" hint="Too high: your check refuses">{num("lr", "Job learning rate", 0, 0.0001, ["0.00005", "0.0002", "0.001"])}</Field>
        <Field label="Steps" hint="1-100,000">{num("steps", "Job steps", 1, 10, ["50", "100", "500", "1000"])}</Field>
        <Field label="Batch" hint="Examples per step, 1-64">{num("batch", "Job batch", 1, 1)}</Field>
        <Field label="Hours" hint="Longest training, 1-24">{num("maxHours", "Job hours", 1, 1, ["1", "4", "12", "24"])}</Field>
        <Field label="Days" hint="Waits for a machine, 1-30">{num("validDays", "Job days", 1, 1, ["1", "3", "7", "30"])}</Field>
        <Field label="Credits" hint="Most it may cost; 0: free">{num("priceCap", "Job credits", 0, 1)}</Field>
      </div>
      {place === "trusted" ? (
        <Field label="Machines you trust" hint="The provider key of each machine, from its owner; one per line">
          <TextArea aria-label="Machines you trust" rows={3} value={form.machines} onChange={(e) => set("machines")(e.target.value)} />
        </Field>
      ) : (
        <div className="row" style={{ gap: 8, alignItems: "center" }}>
          <Switch checked={form.isPublic} onChange={set("isPublic")} label="Everybody may read this data" />
          <span className="small">Everybody may read this data: it holds nothing private, and I may share it</span>
        </div>
      )}
      {"problem" in made ? <span className="small muted">{made.problem}</span> : null}
      <div className="row" style={{ gap: 8 }}>
        <Button icon="play" busy={task.busy || task.view?.state === "running"} disabled={"problem" in made} onClick={() => void send()}>
          Sign the job
        </Button>
        <span className="small muted">Your data stays here until you pick an offer below.</span>
      </div>
      <TaskStatus task={task} label="LoRA job" showResult={false} />
    </div>
  );
}

const TONES: Record<string, "ok" | "info" | "warn" | "danger"> = { accepted: "ok", offers: "info", returned: "info", checking: "info", sent: "info", rejected: "danger", not_trained: "danger", expired: "warn" };
const LABELS: Record<string, string> = { waiting: "Waiting", offers: "Offer", sent: "Training", returned: "Adapter here", checking: "Checking", accepted: "Accepted", rejected: "Rejected", not_trained: "No adapter", expired: "Expired" };

/** The jobs for other machines. Shows nothing while there are none and training stays on this computer. */
export function LoraOrderList({ place, version }: { place: TrainPlace; version: number }) {
  const bridge = useBridge();
  const view = useAsync(() => asLoad(bridge.runtime.call<OrdersView>("loraOrders")), [version], REFRESH_MS);
  const task = useRuntimeTask();
  const [busy, setBusy] = useState(false);
  const v = view.data ?? null;
  const call = async (action: RuntimeAction, body: Record<string, unknown>, done: string) => {
    setBusy(true);
    const r = await bridge.runtime.call(action, body);
    setBusy(false);
    if (r.ok) toast("ok", done);
    else if (!r.declined) toast("danger", "That did not work", r.error);
    view.refresh();
  };
  if (!v?.available || (place === "local" && !v.orders.length)) return null;
  const action = (o: OrderView) => {
    const pick = o.state === "offers" ? o.offers?.pick : null;
    if (pick) {
      return (
        // SECURITY: the claim shown here is the one the yes is for; the runtime refuses when another one would win now.
        <Button size="sm" busy={busy} onClick={() => void call("loraOrderRelease", { job_cid: o.job_cid, claim_cid: pick.claim_cid, confirmed: true }, "The encrypted data is ready to be carried")}>
          Send the data
        </Button>
      );
    }
    if (o.state !== "returned") return null;
    return (
      <Button size="sm" busy={task.busy || task.view?.state === "running"} onClick={() => void task.start("loraOrderCheck", { job_cid: o.job_cid }, "Check").then(view.refresh)}>
        Check the adapter
      </Button>
    );
  };
  return (
    <div className="stack" style={{ gap: 8 }} aria-label="Jobs for other machines">
      <strong className="small">Jobs for other machines</strong>
      {v.busy ? <span className="small muted">The job folder is in use; offers are shown again when that is done.</span> : null}
      {v.orders.length === 0 ? <span className="small muted">No jobs yet.</span> : null}
      {v.orders.map((o) => (
        <div key={o.job_cid} className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Badge tone={TONES[o.state] ?? "neutral"}>{LABELS[o.state] ?? "Unknown"}</Badge>
          <span className="small">{`${o.name} (${o.model}, ${o.rows} rows, ${o.steps} steps): ${orderText(o)}`}</span>
          {action(o)}
          {o.state === "checking" ? null : (
            <Button size="sm" variant="ghost" busy={busy} onClick={() => void call("loraOrderForget", { job_cid: o.job_cid }, "Removed from the list")}>
              Remove
            </Button>
          )}
        </div>
      ))}
      <TaskStatus task={task} label="Check" showResult={false} />
      <Callout title="How the files travel">
        {`NEXUS writes signed jobs and encrypted data into ${v.exchange ?? "its exchange folder"} and reads what comes back there. To use a NEXUS gateway, run “p2pai train carry” with this folder; without one, copy the files yourself. `}
        {v.own_key ? (
          <>
            Your key, for the owner of a machine you trust: <code>{v.own_key}</code>
          </>
        ) : (
          <Button size="sm" variant="ghost" busy={busy} onClick={() => void call("loraOrderKey", {}, "Your key is ready")}>
            Show my key
          </Button>
        )}
      </Callout>
    </div>
  );
}
