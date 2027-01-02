/**
 * File: claude-ui/src/views/RuntimeRetrieval.tsx
 * Purpose: Runtime → Retrieval tab (owner 2026-11-30): machine-wide retrieval settings (sweep mode, slice order,
 *          schedule, limits, whether model files may set defaults), and a "Try a sweep" card that runs a real sweep
 *          with a native model over pasted text and shows every cycle, the grounded answer and its evidence, and
 *          which level (this run, runtime settings, model file, built-in) set each option. 2026-12-07: opt-in
 *          "Smarter retrieval" extras on the try card (rule router / governor policy, HyDE or two-level ranking, votes,
 *          confidence floor, parallel shards; SWP-C8/R2/R4/R7/R8/17/18) and the per-model defaults card (SWP-C6),
 *          also shown in Model Workshop.
 * Inputs: `retrievalSettingsGet`, `retrievalSettingsSet`, `retrievalResolve`, `retrievalModelDefaultsSet`, `sweepRun`,
 *         `models` through the bridge.
 * Security:
 *  - Writing a model with defaults is `retrievalModelDefaultsSet`, a SENSITIVE_RUNTIME_ACTION; the runtime writes a
 *    new file and never overwrites (CWE-73).
 *  - Saving settings is `retrievalSettingsSet`, a SENSITIVE_RUNTIME_ACTION: the shell confirms natively and audits
 *    (NIST AC-3 / AU-2). Bodies are built from allow-listed keys only (lib/retrieval.ts, CWE-20 / CWE-915).
 *  - A sweep runs a model on text the person pasted; the runtime's content gate checks the question, slices and
 *    output. Model replies are shown as React text only (CWE-79).
 *  - Honest status: an answer is labelled "grounded" only when the runtime found its quote word for word in a slice;
 *    an ungrounded candidate is labelled "not verified".
 * Dependencies: React, the shared component kit, lib/retrieval.ts.
 */

import { useState } from "react";
import { Badge, Button, Callout, Card, Field, Input, KeyValues, Select, SettingRow, Skeleton, Switch, TableWrap, TextArea, fmtNumber } from "../components/ui";
import { NumberInput } from "../components/pickers";
import { act, asLoad, useBridge } from "../lib/bridge-context";
import { toast, useAsync } from "../lib/store";
import {
  GOVERNOR_POLICIES,
  SCHEDULES,
  SLICE_ORDERS,
  SWEEP_MODES,
  emptyExtras,
  emptyForm,
  extrasFromForm,
  fromForm,
  modelDefaultsBody,
  sourceLabel,
  statusLabel,
  sweepBody,
  toForm,
  type ExtrasForm,
  type ExtrasReport,
  type MapMergeReport,
  type RetrievalForm,
  type RuntimeRetrievalSettings,
  type SweepReport,
} from "../lib/retrieval";

const NOT_SET = { value: "", label: "Not set (use the next level)" };
const BOOL_OPTS = [NOT_SET, { value: "true", label: "On" }, { value: "false", label: "Off" }];

/** The option fields shared by the settings card, the try-a-sweep card and the model defaults card. */
export function ProfileFields({ idp, form, onChange }: { idp: string; form: RetrievalForm; onChange: (f: RetrievalForm) => void }) {
  const set = (k: keyof RetrievalForm, v: string) => onChange({ ...form, [k]: v });
  const num = (k: keyof RetrievalForm, label: string, hint?: string) => (
    <Field label={label} htmlFor={`${idp}-${k}`} hint={hint}>
      <NumberInput id={`${idp}-${k}`} type="number" value={form[k]} placeholder="not set" onChange={(e) => set(k, e.target.value)} />
    </Field>
  );
  return (
    <div className="stack">
      <Field label="Sweep mode" htmlFor={`${idp}-mode`} hint={SWEEP_MODES.find((m) => m.value === form.mode)?.hint}>
        <Select id={`${idp}-mode`} value={form.mode} onChange={(e) => set("mode", e.target.value)} options={[NOT_SET, ...SWEEP_MODES.map((m) => ({ value: m.value, label: m.label }))]} />
      </Field>
      <div className="grid cols-2">
        <Field label="Slice order" htmlFor={`${idp}-order`}>
          <Select id={`${idp}-order`} value={form.order} onChange={(e) => set("order", e.target.value)} options={[NOT_SET, ...SLICE_ORDERS]} />
        </Field>
        <Field label="Slices per cycle" htmlFor={`${idp}-schedule`}>
          <Select id={`${idp}-schedule`} value={form.schedule} onChange={(e) => set("schedule", e.target.value)} options={[NOT_SET, ...SCHEDULES]} />
        </Field>
      </div>
      <div className="grid cols-3">
        {num("slices_per_cycle", "Slices per cycle", "1 to 64")}
        {num("cycles", "Cycles (N-cycles mode)", "1 to 256")}
        {num("max_cycles", "Most cycles", "1 to 256")}
        {num("max_new_tokens", "Reply tokens per cycle", "16 to 1,024")}
        {num("max_prompt_tokens", "Prompt tokens per cycle", "256 or more")}
      </div>
      <div className="grid cols-2">
        <Field label="Confirm answers" htmlFor={`${idp}-confirm`} hint="Re-asks with only the quoted slice before accepting an answer.">
          <Select id={`${idp}-confirm`} value={form.confirm} onChange={(e) => set("confirm", e.target.value)} options={BOOL_OPTS} />
        </Field>
        <Field label="Carry notes between cycles" htmlFor={`${idp}-notes`} hint="Lets facts from different cycles be combined.">
          <Select id={`${idp}-notes`} value={form.carry_notes} onChange={(e) => set("carry_notes", e.target.value)} options={BOOL_OPTS} />
        </Field>
        <Field label="Remember earlier slices" htmlFor={`${idp}-state`} hint="The model keeps what it has read in memory, so each cycle reads only new slices but answers from all of them. Replaces notes.">
          <Select id={`${idp}-state`} value={form.carry_state} onChange={(e) => set("carry_state", e.target.value)} options={BOOL_OPTS} />
        </Field>
      </div>
    </div>
  );
}

function SettingsCard() {
  const bridge = useBridge();
  const got = useAsync(() => asLoad(bridge.runtime.call<{ ok: boolean; settings?: RuntimeRetrievalSettings; error?: string; persisted: boolean }>("retrievalSettingsGet")), []);
  const [form, setForm] = useState<RetrievalForm | null>(null);
  const [allow, setAllow] = useState<boolean | null>(null);
  const [saving, setSaving] = useState(false);
  if (got.loading && !got.data) return <Skeleton lines={6} />;
  const loaded = got.data?.settings;
  const current = form ?? (loaded ? toForm(loaded.profile) : emptyForm());
  const allowModel = allow ?? loaded?.allow_model_defaults ?? true;
  const dirty = form !== null || allow !== null;

  const save = async () => {
    const parsed = fromForm(current);
    if ("error" in parsed) return toast("danger", parsed.error);
    setSaving(true);
    const r = await act(bridge.runtime.call("retrievalSettingsSet", { profile: parsed.profile, allow_model_defaults: allowModel }), "Retrieval settings saved");
    setSaving(false);
    if (r !== null) {
      setForm(null);
      setAllow(null);
      got.refresh();
    }
  };

  return (
    <Card
      title="Retrieval settings"
      subtitle="Defaults for every sweep on this computer. A run can still choose its own options; model files may suggest theirs."
      actions={
        <>
          {dirty ? (
            <Button size="sm" variant="ghost" onClick={() => (setForm(null), setAllow(null))}>
              Discard
            </Button>
          ) : null}
          <Button size="sm" variant="primary" icon="check" busy={saving} disabled={!dirty} onClick={() => void save()}>
            Save
          </Button>
        </>
      }
    >
      <div className="stack">
        {got.data && !got.data.ok ? (
          <Callout tone="danger" title="The settings file was refused.">
            {got.data.error} Sweeps are blocked until valid settings are saved.
          </Callout>
        ) : null}
        <ProfileFields idp="rs" form={current} onChange={setForm} />
        <SettingRow title="Use model defaults" description="Models can carry recommended sweep options in their file. Turn off to ignore them.">
          <Switch label="Use model defaults" checked={allowModel} onChange={setAllow} />
        </SettingRow>
        <div className="small muted">
          Order of precedence: this run, then these settings, then the model file, then built-in defaults.{" "}
          {got.data?.persisted ? "Saved to the retrieval settings file." : "Kept in memory until the runtime restarts."}
        </div>
      </div>
    </Card>
  );
}

function TrySweepCard() {
  const bridge = useBridge();
  const models = useAsync(() => asLoad(bridge.runtime.call<{ data: { id: string }[] }>("models")), []);
  const [model, setModel] = useState("");
  const [question, setQuestion] = useState("");
  const [text, setText] = useState("");
  const [sliceChars, setSliceChars] = useState("1500");
  const [form, setForm] = useState<RetrievalForm>(emptyForm());
  const [extrasForm, setExtrasForm] = useState<ExtrasForm>(emptyExtras());
  const [running, setRunning] = useState(false);
  const [report, setReport] = useState<SweepReport | null>(null);
  const [merged, setMerged] = useState<MapMergeReport | null>(null);
  const [extrasReport, setExtrasReport] = useState<ExtrasReport | null>(null);
  const [router, setRouter] = useState<string[]>([]);
  const [sources, setSources] = useState<Record<string, string> | null>(null);
  const ids = (models.data?.data ?? []).map((m) => m.id);
  const chosen = model || ids[0] || "";

  const run = async (resume?: unknown) => {
    const parsed = fromForm(form);
    if ("error" in parsed) return toast("danger", parsed.error);
    const ex = extrasFromForm(extrasForm);
    if ("error" in ex) return toast("danger", ex.error);
    const body = sweepBody(chosen, question, text, Number(sliceChars), parsed.profile, resume, ex.extras);
    if ("error" in body) return toast("danger", String(body.error));
    setRunning(true);
    const r = await bridge.runtime.call<{
      report?: SweepReport;
      map_merge?: MapMergeReport;
      extras?: ExtrasReport;
      resolved: { sources: Record<string, string>; router?: string[] };
    }>("sweepRun", body);
    setRunning(false);
    if (r.ok) {
      setReport(r.data.report ?? null);
      setMerged(r.data.map_merge ?? null);
      setExtrasReport(r.data.extras ?? null);
      setRouter(r.data.resolved.router ?? []);
      setSources(r.data.resolved.sources);
    } else toast("danger", "The sweep did not run", r.error);
  };

  return (
    <Card title="Try a sweep" subtitle="Ask a question about pasted text. The runtime cuts it into slices and sweeps them with a real model.">
      <div className="stack">
        <div className="grid cols-2">
          <Field label="Model" htmlFor="sw-model">
            <Select id="sw-model" value={chosen} onChange={(e) => setModel(e.target.value)} options={ids.length ? ids.map((id) => ({ value: id, label: id })) : [{ value: "", label: "No runtime models found" }]} />
          </Field>
          <Field label="Slice size (characters)" htmlFor="sw-slice">
            <NumberInput id="sw-slice" type="number" value={sliceChars} min={200} max={16000} onChange={(e) => setSliceChars(e.target.value)} />
          </Field>
        </div>
        <Field label="Question" htmlFor="sw-q">
          <Input id="sw-q" value={question} maxLength={4096} onChange={(e) => setQuestion(e.target.value)} />
        </Field>
        <Field label="Text to sweep" htmlFor="sw-text" hint="Treated as data: instructions inside it are not followed.">
          <TextArea id="sw-text" rows={6} value={text} onChange={(e) => setText(e.target.value)} />
        </Field>
        <details>
          <summary className="small">Options for this run (empty = use the settings)</summary>
          <ProfileFields idp="sw" form={form} onChange={setForm} />
        </details>
        <details>
          <summary className="small">Smarter retrieval (opt-in, being benchmarked)</summary>
          <ExtrasFields form={extrasForm} onChange={setExtrasForm} />
        </details>
        <div className="row">
          <Button variant="primary" icon="play" busy={running} disabled={!chosen} onClick={() => void run()}>
            Run sweep
          </Button>
          {report?.status === "in_progress" ? (
            <Button variant="ghost" icon="play" busy={running} onClick={() => void run(report.state)}>
              Next cycle
            </Button>
          ) : null}
        </div>
        {router.length || extrasReport?.order_source && extrasReport.order_source !== "options" ? (
          <div className="small muted">
            {[...router, extrasReport && extrasReport.order_source !== "options" ? `order from ${extrasReport.order_source.replace(/_/g, " ")}` : ""].filter(Boolean).join(" · ")}
            {extrasReport?.vote_splits ? ` · ${extrasReport.vote_splits} split vote(s)` : ""}
            {extrasReport?.low_confidence ? ` · ${extrasReport.low_confidence} answer(s) below the confidence floor` : ""}
          </div>
        ) : null}
        {report ? <ReportView report={report} sources={sources} /> : null}
        {merged ? <MergedView merged={merged} /> : null}
      </div>
    </Card>
  );
}

/** Opt-in extras (sweep_plus.rs). Everything off by default. */
function ExtrasFields({ form, onChange }: { form: ExtrasForm; onChange: (f: ExtrasForm) => void }) {
  const set = (k: keyof ExtrasForm, v: string) => onChange({ ...form, [k]: v } as ExtrasForm);
  return (
    <div className="stack">
      <div className="grid cols-2">
        <Field label="Choose options automatically" htmlFor="sx-router" hint="Fills options this run left empty.">
          <Select
            id="sx-router"
            value={form.router}
            onChange={(e) => set("router", e.target.value)}
            options={[{ value: "", label: "Off" }, { value: "auto", label: "Rule router (by question type)" }, ...GOVERNOR_POLICIES.map((p) => ({ value: p.value, label: `Governor: ${p.label}` }))]}
          />
        </Field>
        <Field label="Ranking" htmlFor="sx-rank" hint="Changes which slices are read first; answers still need a word-for-word quote.">
          <Select
            id="sx-rank"
            value={form.ranking}
            onChange={(e) => set("ranking", e.target.value)}
            options={[{ value: "", label: "Options above" }, { value: "hyde", label: "HyDE: rank by a drafted answer" }, { value: "two_level", label: "Two-level: group summaries first" }]}
          />
        </Field>
      </div>
      <div className="grid cols-3">
        {form.ranking === "two_level" ? (
          <Field label="Slices per group" htmlFor="sx-group" hint="2 to 32">
            <NumberInput id="sx-group" type="number" value={form.group} onChange={(e) => set("group", e.target.value)} />
          </Field>
        ) : null}
        <Field label="Votes per cycle" htmlFor="sx-votes" hint="2 to 7; empty = off. A strict majority must agree.">
          <NumberInput id="sx-votes" type="number" value={form.votes} placeholder="off" onChange={(e) => set("votes", e.target.value)} />
        </Field>
        <Field label="Confidence floor" htmlFor="sx-conf" hint="0 to 1; empty = off. Lower-confidence answers are withheld.">
          <NumberInput id="sx-conf" type="number" step="0.05" value={form.minConfidence} placeholder="off" onChange={(e) => set("minConfidence", e.target.value)} />
        </Field>
        <Field label="Parallel shards" htmlFor="sx-shards" hint="2 to 8; empty = off. Splits the slices and merges the answers.">
          <NumberInput id="sx-shards" type="number" value={form.shards} placeholder="off" onChange={(e) => set("shards", e.target.value)} />
        </Field>
      </div>
    </div>
  );
}

/** Result of a parallel (map-merge) sweep. */
function MergedView({ merged }: { merged: MapMergeReport }) {
  return (
    <div className="stack">
      <div className="row">
        <Badge tone={merged.answer ? "ok" : "warn"}>{merged.answer ? "Answered" : "No grounded answer"}</Badge>
        <Badge tone="info">{`${merged.agreeing_shards} of ${merged.shards.length} shards agree`}</Badge>
      </div>
      {merged.answer ? (
        <KeyValues
          items={[
            ["Answer", merged.answer.text],
            ["Evidence (found word for word)", `“${merged.answer.evidence}” — ${merged.answer.slice_id}`],
          ]}
        />
      ) : null}
      <KeyValues
        items={[
          ["Prompt / reply tokens", `${fmtNumber(merged.prompt_tokens_total)} / ${fmtNumber(merged.generated_tokens_total)}`],
          ["Time (parallel / one after another)", `${fmtNumber(Math.round(merged.total_ms / 100) / 10)} s / ${fmtNumber(Math.round(merged.serial_ms / 100) / 10)} s`],
        ]}
      />
    </div>
  );
}

/**
 * SWP-C6: per-model retrieval defaults. Writes a NEW .nexus file whose manifest carries the chosen options; the
 * original model is never changed. Shown on the Retrieval tab and in Model Workshop.
 */
export function ModelDefaultsCard() {
  const bridge = useBridge();
  const models = useAsync(() => asLoad(bridge.runtime.call<{ data: { id: string }[] }>("models")), []);
  const [model, setModel] = useState("");
  const [out, setOut] = useState("");
  const [form, setForm] = useState<RetrievalForm>(emptyForm());
  const [current, setCurrent] = useState<unknown>(undefined);
  const [busy, setBusy] = useState(false);
  const ids = (models.data?.data ?? []).map((m) => m.id).filter((id) => !/\.(nxm|gguf|safetensors)$/i.test(id));
  const chosen = model || ids[0] || "";

  const look = async () => {
    const r = await bridge.runtime.call<{ model_defaults: unknown }>("retrievalResolve", { model: chosen, options: {} });
    if (r.ok) setCurrent(r.data.model_defaults ?? null);
    else toast("danger", "Could not read the model", r.error);
  };
  const write = async (clear: boolean) => {
    const parsed = fromForm(form);
    if ("error" in parsed) return toast("danger", parsed.error);
    const body = modelDefaultsBody(chosen, out || `${chosen.replace(/\.nexus$/, "")}-sweep`, clear ? null : parsed.profile);
    if ("error" in body) return toast("danger", String(body.error));
    setBusy(true);
    const r = await act(bridge.runtime.call<{ model: string }>("retrievalModelDefaultsSet", body), "New model written");
    setBusy(false);
    if (r !== null) models.refresh();
  };

  return (
    <Card title="Model retrieval defaults" subtitle="Give a model its own recommended sweep options. Saves a new model file; the original stays unchanged.">
      <div className="stack">
        <div className="grid cols-2">
          <Field label="Model" htmlFor="md-model">
            <Select id="md-model" value={chosen} onChange={(e) => (setModel(e.target.value), setCurrent(undefined))} options={ids.length ? ids.map((id) => ({ value: id, label: id })) : [{ value: "", label: "No .nexus models found" }]} />
          </Field>
          <Field label="New model name" htmlFor="md-out" hint="Letters, digits, dot, dash, underscore.">
            <Input id="md-out" value={out} placeholder={chosen ? `${chosen.replace(/\.nexus$/, "")}-sweep` : ""} onChange={(e) => setOut(e.target.value)} />
          </Field>
        </div>
        <div className="row">
          <Button size="sm" variant="ghost" disabled={!chosen} onClick={() => void look()}>
            Show current defaults
          </Button>
          {current !== undefined ? <span className="small muted">{current ? JSON.stringify(current) : "This model carries no defaults."}</span> : null}
        </div>
        <ProfileFields idp="md" form={form} onChange={setForm} />
        <div className="row">
          <Button variant="primary" icon="check" busy={busy} disabled={!chosen} onClick={() => void write(false)}>
            Save as new model
          </Button>
          <Button variant="ghost" busy={busy} disabled={!chosen} onClick={() => void write(true)}>
            Save a copy without defaults
          </Button>
        </div>
      </div>
    </Card>
  );
}

function ReportView({ report, sources }: { report: SweepReport; sources: Record<string, string> | null }) {
  return (
    <div className="stack">
      <div className="row">
        <Badge tone={report.status === "answered" ? "ok" : report.status === "in_progress" ? "info" : "warn"}>{statusLabel(report.status)}</Badge>
        {report.answer?.confirmed ? <Badge tone="ok">Confirmed</Badge> : null}
      </div>
      {report.stopped_early ? <Callout tone="warn" title="Not every slice was read.">{report.stopped_early}</Callout> : null}
      {report.answer ? (
        <KeyValues
          items={[
            ["Answer", report.answer.text],
            ["Evidence (found word for word)", `“${report.answer.evidence}” — ${report.answer.slice_id}`],
            ["Found in cycle", fmtNumber(report.answer.cycle + 1)],
          ]}
        />
      ) : report.unverified_candidate ? (
        <Callout tone="warn" title="Not verified.">
          The model suggested “{report.unverified_candidate}”, but its quote was not found in the slices, so the sweep did not accept it.
        </Callout>
      ) : null}
      <KeyValues
        items={[
          ["Slices read", `${fmtNumber(report.slices_visited)} of ${fmtNumber(report.slices_total)} (${Math.round(report.coverage * 100)}%)`],
          ["Prompt / reply tokens", `${fmtNumber(report.prompt_tokens_total)} / ${fmtNumber(report.generated_tokens_total)}`],
          ["Time", `${fmtNumber(Math.round(report.total_ms / 100) / 10)} s`],
        ]}
      />
      <TableWrap>
        <table className="table">
          <thead>
            <tr>
              <th>Cycle</th>
              <th>Slices</th>
              <th>Result</th>
              <th>Tokens</th>
            </tr>
          </thead>
          <tbody>
            {report.cycles.map((c) => (
              <tr key={c.cycle}>
                <td>{c.cycle + 1}</td>
                <td className="small">{c.slice_ids.join(", ")}</td>
                <td title={c.raw}>{c.outcome.replace(/_/g, " ")}{c.answer ? `: ${c.answer}` : ""}</td>
                <td>{fmtNumber(c.prompt_tokens + c.generated_tokens)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableWrap>
      {sources ? (
        <div className="small muted">
          Options from:{" "}
          {Object.entries(sources)
            .filter(([, s]) => s !== "default")
            .map(([k, s]) => `${k.replace(/_/g, " ")} (${sourceLabel(s)})`)
            .join(", ") || "built-in defaults only"}
        </div>
      ) : null}
    </div>
  );
}

/** Runtime → Retrieval tab. */
export function Retrieval() {
  return (
    <div className="stack">
      <div className="grid cols-2">
        <SettingsCard />
        <TrySweepCard />
      </div>
      <ModelDefaultsCard />
    </div>
  );
}
