/**
 * File: claude-ui/src/components/ScheduledTasks.tsx
 * Purpose: Workflows' "Scheduled" tab (roadmap UIX-18): have an agent on this computer do a task again and again while
 *          NEXUS Desktop is open, see what each run reported, and pause, run now or remove it.
 *          lib/scheduleClock.ts starts what is due once a minute from anywhere in the app.
 * Inputs: the form; `bridge.schedules`.
 * Outputs: `schedules.add` (the shell asks in a native dialog that shows the whole task), `schedules.change`,
 *          `schedules.tick`.
 * Security:
 *  - The window cannot name an address or skip the dialog; the shell checks the folder, the interval and the limits.
 *  - During a run nobody is there, so every question of the agent is answered "no" and listed here (NIST AC-3).
 *  - Reports are model text: React text only, never markup or commands (CWE-79, CWE-1427).
 * Dependencies: React, the shared component kit, lib/schedules.ts.
 */

import { useCallback, useEffect, useState } from "react";
import type { NewSchedule, Schedule } from "../bridge/types";
import { useBridge } from "../lib/bridge-context";
import { EVERY, IDEAS, dueWords, everySeconds, everyWords, runWords, runsOf, scheduleProblem } from "../lib/schedules";
import { useModelNames } from "../lib/suggestions";
import { numberChoices } from "../lib/pickers";
import { toast, useApp } from "../lib/store";
import { NeedsService } from "./NeedsService";
import { ComboInput, FolderInput, NumberInput } from "./pickers";
import { Badge, Button, Callout, Card, EmptyState, Field, Segmented, TextArea, fmtRelative } from "./ui";

export function ScheduledTasks() {
  const bridge = useBridge();
  const models = useModelNames();
  const usual = useApp((s) => s.config?.chat.defaultModel ?? "");
  const [data, setData] = useState<{ running: boolean; now: number; schedules: Schedule[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [task, setTask] = useState("");
  const [folder, setFolder] = useState("");
  const [every, setEvery] = useState("1d");
  const [mode, setMode] = useState<NewSchedule["mode"]>("plan");
  const [model, setModel] = useState("");
  const [steps, setSteps] = useState("");
  const [first, setFirst] = useState<"now" | "later">("now");

  const load = useCallback(async () => {
    const r = await bridge.schedules.list().catch(() => null);
    setError(r?.ok ? null : (r?.error ?? "The scheduled tasks could not be read."));
    if (r?.ok) setData(r);
  }, [bridge]);
  useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 5_000);
    return () => clearInterval(t);
  }, [load]);

  const form: NewSchedule = {
    task,
    folder,
    every,
    mode,
    ...(model.trim() ? { model: model.trim() } : {}),
    ...(steps.trim() ? { maxSteps: Number(steps) } : {}),
    now: first === "now",
  };
  const problem = scheduleProblem(form) ?? (!model.trim() && !usual ? "Choose a model." : null);

  const add = async () => {
    if (problem) return;
    setBusy("add");
    const r = await bridge.schedules.add(form).catch(() => null);
    setBusy(null);
    if (!r?.ok) {
      toast(r?.declined ? "info" : "danger", r?.declined ? "Not scheduled" : "Could not schedule it", r?.error);
      return;
    }
    toast("ok", "Scheduled", `It runs ${everyWords(everySeconds(every) ?? 86_400)} while NEXUS Desktop is open.`);
    setTask("");
    const t = await bridge.schedules.tick().catch(() => null);
    if (t?.ok && t.waiting === "runtime") toast("info", "It starts when the NEXUS runtime is running");
    void load();
  };

  const change = async (s: Schedule, action: "pause" | "resume" | "remove" | "runNow") => {
    setBusy(s.id);
    const r = await bridge.schedules.change(s.id, action).catch(() => null);
    setBusy(null);
    if (!r?.ok) toast("danger", "That did not work", r?.error);
    void load();
  };

  return (
    <div className="stack">
      <Card title="New scheduled task" subtitle="An agent on this computer does it again and again while NEXUS Desktop is open">
        <NeedsService to="run scheduled tasks" />
        <div className="stack">
          <div className="row" style={{ gap: 8, flexWrap: "wrap" }} role="group" aria-label="Ideas">
            {IDEAS.map((i) => (
              <Button key={i.title} size="sm" onClick={() => setTask(i.task)}>
                {i.title}
              </Button>
            ))}
          </div>
          <Field label="What should it do?" htmlFor="schedule-task" hint="It works alone, so say everything it needs to know">
            <TextArea id="schedule-task" rows={3} value={task} maxLength={2000} onChange={(e) => setTask(e.target.value)} />
          </Field>
          <div className="grid cols-2">
            <Field label="In which folder?" htmlFor="schedule-folder">
              <FolderInput id="schedule-folder" value={folder} onChange={setFolder} />
            </Field>
            <Field label="How often?" htmlFor="schedule-every" hint="Pick one, or type 45m, 12h or 3d">
              <ComboInput id="schedule-every" choices={EVERY} value={every} onChange={(e) => setEvery(e.target.value)} />
            </Field>
          </div>
          <Field label="What may it do?">
            <Segmented<NewSchedule["mode"]>
              label="What may it do?"
              value={mode}
              onChange={setMode}
              options={[
                { value: "plan", label: "Only read and report" },
                { value: "auto-edit", label: "Also change files in the folder" },
              ]}
            />
          </Field>
          <details>
            <summary>More settings</summary>
            <div className="grid cols-2" style={{ marginTop: 8 }}>
              <Field label="Model" htmlFor="schedule-model" hint="A model of the NEXUS runtime">
                <ComboInput id="schedule-model" choices={models} placeholder={usual || "Choose a model"} value={model} onChange={(e) => setModel(e.target.value)} />
              </Field>
              <Field label="Most steps in one run" htmlFor="schedule-steps" hint="1 to 60; empty is 20">
                <NumberInput id="schedule-steps" placeholder="20" value={steps} onChange={(e) => setSteps(e.target.value)} min={1} max={60} step={1} choices={numberChoices([10, 20, 40], "steps")} />
              </Field>
              <Segmented
                label="First run"
                value={first}
                onChange={setFirst}
                options={[
                  { value: "now", label: "Right away" },
                  { value: "later", label: "After the first interval" },
                ]}
              />
            </div>
          </details>
          <Callout tone="info">Nobody is asked during a run. Anything the agent would have to ask about, such as running a command, is refused and listed with the result.</Callout>
          {problem ? <span className="small muted">{problem}</span> : null}
          <div className="row">
            <Button variant="primary" icon="plus" busy={busy === "add"} disabled={!!problem} onClick={() => void add()}>
              Schedule it…
            </Button>
          </div>
        </div>
      </Card>

      {error ? <Callout tone="warn">{error}</Callout> : null}
      <Card title="Scheduled tasks" subtitle={data?.running ? "One is running now" : "Also shown by the command nexus schedule list"}>
        {!data || data.schedules.length === 0 ? (
          <EmptyState icon="flow" title="Nothing is scheduled">
            Fill in the form above to add the first one.
          </EmptyState>
        ) : (
          <ul className="inbox">
            {data.schedules.map((s) => {
              const runs = runsOf(s);
              const last = runs[0];
              const name = s.task.split("\n")[0].slice(0, 80);
              return (
                <li key={s.id} className="stack" style={{ gap: 8 }}>
                  <div className="inbox-row">
                    <div className="inbox-main">
                      <div>{s.task}</div>
                      <div className="small muted">
                        {everyWords(s.every_secs)} · {s.mode === "auto-edit" ? "may change files" : s.mode === "plan" ? "only reads" : s.mode} · {s.model} · <span className="mono">{s.root}</span>
                      </div>
                    </div>
                    <Badge tone={s.paused ? "neutral" : "info"}>{s.paused ? "Paused" : `Next ${dueWords(s.next_at, data.now)}`}</Badge>
                    {!s.paused ? (
                      <Button size="sm" icon="play" busy={busy === s.id} onClick={() => void change(s, "runNow")} aria-label={`Run now: ${name}`}>
                        Run now
                      </Button>
                    ) : null}
                    <Button size="sm" busy={busy === s.id} onClick={() => void change(s, s.paused ? "resume" : "pause")} aria-label={`${s.paused ? "Continue" : "Pause"}: ${name}`}>
                      {s.paused ? "Continue" : "Pause"}
                    </Button>
                    <Button size="sm" variant="ghost" icon="trash" label={`Remove: ${name}`} onClick={() => void change(s, "remove")} />
                  </div>
                  {last ? (
                    <details>
                      <summary>
                        Last run {fmtRelative(last.at * 1000, data.now * 1000)}: {runWords(last).text}
                      </summary>
                      <ul className="stack" style={{ marginTop: 8 }}>
                        {runs.slice(0, 10).map((r, i) => (
                          <li key={i} className="stack" style={{ gap: 4 }}>
                            <span className="small">
                              <Badge tone={runWords(r).tone}>{new Date(r.at * 1000).toLocaleString()}</Badge> {runWords(r).text} {r.steps} steps.
                            </span>
                            {r.summary ? <p style={{ whiteSpace: "pre-wrap" }}>{r.summary}</p> : null}
                            {r.unanswered.length ? <span className="small muted">Refused: {r.unanswered.join("; ")}</span> : null}
                          </li>
                        ))}
                      </ul>
                    </details>
                  ) : (
                    <span className="small muted">It has not run yet.</span>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </Card>
    </div>
  );
}
