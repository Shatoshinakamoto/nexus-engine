/**
 * File: claude-ui/src/components/ScheduledTasks.tsx
 * Purpose: Workflows' "Scheduled" tab (roadmap UIX-18): have an agent on this computer, the plain one or one of the
 *          person's own, do a task once or again and again while NEXUS Desktop is open, see what each run reported, and pause, run now or remove it.
 *          lib/scheduleClock.ts starts what is due once a minute from anywhere in the app.
 * Inputs: the form; `agent`, the own agent to start with; `bridge.schedules`, `bridge.ownAgents`.
 * Outputs: `schedules.add` (the shell asks in a native dialog that shows the whole task), `schedules.change`,
 *          `schedules.tick`.
 * Security:
 *  - The window cannot name an address or skip the dialog; the shell checks the folder, the interval and the limits.
 *  - During a run nobody is there, so every question of the agent is answered "no" and listed here (NIST AC-3).
 *  - Reports are model text: React text only, never markup or commands (CWE-79, CWE-1427).
 * Dependencies: React, the shared component kit, lib/schedules.ts.
 */

import { useCallback, useEffect, useState } from "react";
import type { NewSchedule, OwnAgent, Schedule } from "../bridge/types";
import { useBridge } from "../lib/bridge-context";
import { EVERY, IDEAS, OTHER_EVERY, dueWords, everySeconds, everyWords, runWords, runsOf, scheduleProblem, whenWords } from "../lib/schedules";
import { useModelNames } from "../lib/suggestions";
import { numberChoices } from "../lib/pickers";
import { toast, useApp } from "../lib/store";
import { NeedsService } from "./NeedsService";
import { ComboInput, FolderInput, NumberInput } from "./pickers";
import { Badge, Button, Callout, Card, EmptyState, Field, Segmented, Select, TextArea, fmtRelative } from "./ui";

/** The entry of "How often?" that opens a box for any other interval. */
const OTHER = "other";

export function ScheduledTasks({ agent = "" }: { agent?: string }) {
  const bridge = useBridge();
  const models = useModelNames();
  const usual = useApp((s) => s.config?.chat.defaultModel ?? "");
  const [data, setData] = useState<{ running: boolean; now: number; schedules: Schedule[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [task, setTask] = useState("");
  const [folder, setFolder] = useState("");
  const [every, setEvery] = useState("1d");
  const [own, setOwn] = useState(false);
  const [mode, setMode] = useState<NewSchedule["mode"]>("plan");
  const [model, setModel] = useState("");
  const [steps, setSteps] = useState("");
  const [first, setFirst] = useState<"now" | "later">("now");

  const [agents, setAgents] = useState<OwnAgent[]>([]);
  const [who, setWho] = useState("");

  /** Fills the form with an agent's usual choices; what it leaves open stays as it is. */
  const choose = useCallback((slug: string, all: readonly OwnAgent[]) => {
    const a = all.find((x) => x.slug === slug);
    setWho(a ? slug : "");
    if (!a) return;
    setMode(a.mode);
    setSteps(String(a.maxSteps));
    if (a.model) setModel(a.model);
    if (a.folder) setFolder(a.folder);
  }, []);
  useEffect(() => {
    let live = true;
    void bridge.ownAgents.list().then(
      (r) => {
        if (!live || !r.ok) return;
        setAgents(r.agents);
        if (agent) {
          choose(agent, r.agents);
          setEvery("once");
          setOwn(false);
        }
      },
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [bridge, agent, choose]);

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
    ...(who ? { agent: who } : {}),
  };
  const once = every === "once";
  const problem = scheduleProblem(form) ?? (!model.trim() && !usual ? "Choose a model." : null);

  const add = async () => {
    if (problem) return;
    setBusy("add");
    const r = await bridge.schedules.add(form).catch(() => null);
    setBusy(null);
    if (!r?.ok) {
      toast(r?.declined ? "info" : "danger", r?.declined ? "Not started" : "Could not add the task", r?.error);
      return;
    }
    if (once) toast("ok", "Task added", "Its report appears below.");
    else toast("ok", "Scheduled", `It runs ${everyWords(everySeconds(every) ?? 86_400)} while NEXUS Desktop is open.`);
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
      <Card title="New task" subtitle="An agent on this computer does it, once or again and again, while NEXUS Desktop is open">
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
          {agents.length ? (
            <Field label="Who does it?" htmlFor="schedule-agent" hint="Your own agents come with their instructions and usual settings">
              <Select id="schedule-agent" value={who} onChange={(e) => choose(e.target.value, agents)} options={[{ value: "", label: "The plain agent" }, ...agents.map((a) => ({ value: a.slug, label: a.name }))]} />
            </Field>
          ) : null}
          <div className="grid cols-2">
            <Field label="In which folder?" htmlFor="schedule-folder">
              <FolderInput id="schedule-folder" value={folder} onChange={setFolder} />
            </Field>
            <Field label="How often?" htmlFor="schedule-every" hint={own ? "A number and m, h or d, such as 45m, 12h or 3d" : undefined}>
              <Select
                id="schedule-every"
                value={own ? OTHER : every}
                onChange={(e) => {
                  setOwn(e.target.value === OTHER);
                  setEvery(e.target.value === OTHER ? "2h" : e.target.value);
                }}
                options={[...EVERY.map((c) => ({ value: c.value, label: c.label ?? c.value })), { value: OTHER, label: "Another interval…" }]}
              />
              {own ? <ComboInput aria-label="Interval" choices={OTHER_EVERY} value={every} onChange={(e) => setEvery(e.target.value)} /> : null}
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
              {once ? null : (
                <Segmented
                  label="First run"
                  value={first}
                  onChange={setFirst}
                  options={[
                    { value: "now", label: "Right away" },
                    { value: "later", label: "After the first interval" },
                  ]}
                />
              )}
            </div>
          </details>
          <Callout tone="info">Nobody is asked during a run. Anything the agent would have to ask about, such as running a command, is refused and listed with the result.</Callout>
          {problem ? <span className="small muted">{problem}</span> : null}
          <div className="row">
            <Button variant="primary" icon="plus" busy={busy === "add"} disabled={!!problem} onClick={() => void add()}>
              {once ? "Start it…" : "Schedule it…"}
            </Button>
          </div>
        </div>
      </Card>

      {error ? <Callout tone="warn">{error}</Callout> : null}
      <Card title="Tasks" subtitle={data?.running ? "One is running now" : "Also shown by the command nexus schedule list"}>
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
                        {s.agent ? `${s.agent.name} · ` : ""}
                        {whenWords(s)} · {s.mode === "auto-edit" ? "may change files" : s.mode === "plan" ? "only reads" : s.mode} · {s.model} · <span className="mono">{s.root}</span>
                      </div>
                    </div>
                    <Badge tone={s.paused ? "neutral" : "info"}>{!s.paused ? `Next ${dueWords(s.nextAt, data.now)}` : s.once && runs.length ? "Ran once" : "Paused"}</Badge>
                    {!s.paused || s.once ? (
                      <Button size="sm" icon="play" busy={busy === s.id} onClick={() => void change(s, "runNow")} aria-label={`${s.once && s.paused ? "Run again" : "Run now"}: ${name}`}>
                        {s.once && s.paused ? "Run again" : "Run now"}
                      </Button>
                    ) : null}
                    {s.once && s.paused ? null : (
                      <Button size="sm" busy={busy === s.id} onClick={() => void change(s, s.paused ? "resume" : "pause")} aria-label={`${s.paused ? "Continue" : "Pause"}: ${name}`}>
                        {s.paused ? "Continue" : "Pause"}
                      </Button>
                    )}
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
