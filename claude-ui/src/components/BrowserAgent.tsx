/**
 * File: claude-ui/src/components/BrowserAgent.tsx
 * Purpose: Tools › Browser agent (plan NTI-78). The person types a task, lists the sites the agent may visit (and, for
 *          a dev server, a private address), picks a model and a step budget, and presses Start. NEXUS Desktop then asks
 *          in a native dialog that lists the task and every site; only after "Start" does the native browser agent
 *          (`nexus-browse`, NTI-10) run. While it works, every form that sends data, sign-in, purchase, download or
 *          password asks again in its own native dialog. The panel shows the state, the approvals asked and allowed,
 *          and at the end the agent's answer and every step with its outcome, approval and refused writes.
 *          NTI-134: a switch "Read the site's menus first" (on by default) lets the agent read the start site's
 *          menu pages itself before its first step; the report then lists every page it read that way.
 *          NTI-110: the card above the form (BrowserRequests.tsx) lists the runs that agents ask for.
 * Inputs: the person's typing; `browse.status` (polled while a run goes).
 * Outputs: `browse.start` and `browse.stop` calls.
 * Security:
 *  - Nothing here approves anything: the window can only ask for a run, read its status and stop it (deny is always
 *    safe). The native dialogs in the core are the only place a yes comes from (CWE-862, NIST AC-3).
 *  - Sites are checked here for early errors and again by the core (CWE-20, CWE-918); see lib/browse.ts.
 *  - The report (the agent's answer, actions, URLs, refused writes) comes from web pages and the model, so it renders
 *    as React text only, never as HTML or as clickable links (CWE-79, CWE-601).
 *  - Polling runs only while a run goes, once every 1.5 s (CWE-400).
 * Dependencies: React, the shared component kit, lib/browse.ts.
 */

import { useCallback, useEffect, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";
import { answerCard, MAX_TASK_CHARS, notHere, scoutNote, startRequest, stateLabel, stepRows, type BrowseForm } from "../lib/browse";
import type { BrowseRun } from "../bridge/browse-types";
import { Badge, Button, Callout, Card, Field, Input, KeyValues, SettingRow, Switch, TableWrap, TextArea } from "./ui";
import { BrowserRequests } from "./BrowserRequests";
import { ModelPicker, useLocalModelSpecs } from "./ModelPicker";

const EMPTY: BrowseForm = { task: "", sites: "", startUrl: "", allowHttp: false, privateLines: "", model: "", maxSteps: 15, maxMinutes: 15, readMenus: true };

/** The Browser agent section of the Tools page. */
export function BrowserAgent() {
  const bridge = useBridge();
  const { specs: modelSpecs } = useLocalModelSpecs();
  const [form, setForm] = useState<BrowseForm>(EMPTY);
  const [run, setRun] = useState<BrowseRun | null>(null);
  const [busy, setBusy] = useState(false);
  const [showPrivate, setShowPrivate] = useState(false);
  const [platform, setPlatform] = useState("");
  const blocked = notHere(platform);
  const set = <K extends keyof BrowseForm>(k: K, v: BrowseForm[K]) => setForm((f) => ({ ...f, [k]: v }));
  const going = run?.state === "asking" || run?.state === "running";

  const refresh = useCallback(async () => {
    const r = await bridge.browse.status();
    if (r.ok) setRun(r.run);
  }, [bridge]);

  useEffect(() => {
    void refresh();
    // Known before the person fills in the form, so nobody types a task that cannot run here.
    void bridge.app.info().then((i) => setPlatform(i.platform ?? ""));
  }, [bridge, refresh]);

  // Poll only while a run goes.
  useEffect(() => {
    if (!going) return;
    const t = setInterval(() => void refresh(), 1500);
    return () => clearInterval(t);
  }, [going, refresh]);

  async function start() {
    const checked = startRequest(form);
    if (!checked.ok) return toast("danger", "Browser agent", checked.error);
    setBusy(true);
    try {
      const r = await bridge.browse.start(checked.req);
      if (r.ok) setRun(r.run);
      else if (!r.declined) toast("danger", "The browser agent did not start", r.error);
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  async function stop() {
    const r = await bridge.browse.stop();
    if (!r.ok) toast("danger", "Browser agent", r.error);
    await refresh();
  }

  const rows = stepRows(run?.report ?? null);
  // NTI-134: the pages the agent read by itself before its first step (shown so nothing it opened is hidden).
  const scout = scoutNote(run?.report ?? null);
  const ended = run?.report ? answerCard(run.report) : null;
  const st = run ? stateLabel(run.state) : null;

  return (
    <div className="stack">
      <BrowserRequests options={form} blocked={blocked} going={going} onChanged={() => void refresh()} />
      <Card
        title="Browser agent"
        subtitle="A local model drives a private, throw-away browser on the sites you list. Other sites stay blocked."
      >
        <div className="stack">
          {blocked ? <Callout tone="warn">{blocked}</Callout> : null}
          <Field label="Task" hint="What the agent should do, in plain words." htmlFor="browse-task">
            <TextArea id="browse-task" rows={3} maxLength={MAX_TASK_CHARS} value={form.task} onChange={(e) => set("task", e.target.value)} placeholder="Find the shop's opening hours on Saturday." />
          </Field>
          <Field label="Sites it may visit" hint="Up to 8, like example.com or *.example.com, separated by commas." htmlFor="browse-sites">
            <Input id="browse-sites" value={form.sites} maxLength={2000} onChange={(e) => set("sites", e.target.value)} placeholder="example.com" />
          </Field>
          <Field label="Start page (optional)" hint="A full address on one of the sites." htmlFor="browse-start">
            <Input id="browse-start" value={form.startUrl} maxLength={2048} onChange={(e) => set("startUrl", e.target.value)} placeholder="https://example.com/" />
          </Field>
          <div className="row">
            <Field label="Model (optional)" hint="Empty = your default chat model, on the NEXUS runtime." htmlFor="browse-model">
              <ModelPicker
                id="browse-model"
                ariaLabel="Browser agent model"
                value={form.model}
                onChange={(model) => set("model", model.slice(0, 128))}
                specs={modelSpecs}
                allowEmpty
                emptyLabel="Default chat model"
                placeholder="qwen2.5-7b-instruct-q4_k_m"
              />
            </Field>
            <Field label="Most steps" htmlFor="browse-steps">
              <Input id="browse-steps" type="number" min={1} max={50} value={form.maxSteps} onChange={(e) => set("maxSteps", Number(e.target.value))} />
            </Field>
            <Field label="Most minutes" hint="A large model on a slow computer needs more." htmlFor="browse-minutes">
              <Input id="browse-minutes" type="number" min={1} max={60} value={form.maxMinutes} onChange={(e) => set("maxMinutes", Number(e.target.value))} />
            </Field>
          </div>
          {/* NTI-134: on by default (better answers on sites with menus); the person can turn it off (it costs time). */}
          <SettingRow
            title="Read the site's menus first"
            description="With a start page, the agent first reads up to 60 pages of that site by itself, so it finds pages that sit behind menus. It only reads: nothing is clicked, typed or sent. This can take up to 30 seconds."
            help="On gives better answers on sites that keep pages behind menus. Turn it off for a faster start, or when the agent should open no page on its own."
          >
            <Switch checked={form.readMenus} onChange={(v) => set("readMenus", v)} label="Read the site's menus first" />
          </SettingRow>
          <SettingRow title="A site is a server on this computer or my network" description="For a dev server: give its private address below.">
            <Switch checked={showPrivate} onChange={setShowPrivate} label="A site is a server on this computer or my network" />
          </SettingRow>
          {showPrivate ? (
            <>
              <Field label="Private addresses" hint="One per line: site=IP:port, for a site on the list." htmlFor="browse-private">
                <TextArea id="browse-private" rows={2} maxLength={2000} value={form.privateLines} onChange={(e) => set("privateLines", e.target.value)} placeholder="shop.test=127.0.0.1:8080" />
              </Field>
              <SettingRow title="Allow plain http:// (not encrypted)" description="Plain http can be read or changed on the way. Use it for local dev servers only.">
                <Switch checked={form.allowHttp} onChange={(v) => set("allowHttp", v)} label="Allow plain http:// (not encrypted)" />
              </SettingRow>
            </>
          ) : null}
          <Callout tone="info">
            NEXUS asks you before the run starts, and again before every form that sends data, sign-in, purchase, download
            or password. Downloads are always refused here.
          </Callout>
          <div className="row">
            <Button variant="primary" icon="play" busy={busy} disabled={busy || going || blocked !== null} onClick={() => void start()}>
              Start
            </Button>
            {going ? (
              <Button variant="danger" icon="stop" onClick={() => void stop()}>
                Stop
              </Button>
            ) : null}
          </div>
        </div>
      </Card>

      {run && st ? (
        <Card title="Last run" actions={<Badge tone={st.tone}>{st.label}</Badge>}>
          <div className="stack">
            <KeyValues
              items={[
                [run.byAgent ? "Task, written by an agent" : "Task", run.task],
                ["Sites", run.hosts.join(", ")],
                ["Model", run.model],
                ["Approvals", `${run.approvalsAllowed} allowed of ${run.approvalsAsked} asked`],
              ]}
            />
            {run.error ? <Callout tone="danger">{run.error}</Callout> : null}
            {ended ? (
              <>
                <Callout tone={ended.tone} title={ended.title}>
                  {ended.answer}
                </Callout>
                {ended.note ? <div className="small muted">{ended.note}</div> : null}
                {scout ? (
                  <KeyValues
                    items={[
                      [`Pages it read by itself first (${scout.count})`, scout.pages],
                      ...(scout.best ? ([["Page it pointed the model to", scout.best]] as [string, string][]) : []),
                      ...(scout.blocked ? ([["What those pages tried to send (all refused)", scout.blocked]] as [string, string][]) : []),
                    ]}
                  />
                ) : null}
                <TableWrap label="Steps">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>#</th>
                        <th>Action</th>
                        <th>Outcome</th>
                        <th>Approval</th>
                        <th>Refused writes</th>
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((r) => (
                        <tr key={r.n}>
                          <td>{r.n}</td>
                          <td className="mono small">{r.action}</td>
                          <td>{r.outcome}</td>
                          <td>{r.approval}</td>
                          <td className="mono small">{r.blocked}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </TableWrap>
              </>
            ) : null}
          </div>
        </Card>
      ) : null}
    </div>
  );
}
