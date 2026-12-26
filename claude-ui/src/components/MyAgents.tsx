/**
 * File: claude-ui/src/components/MyAgents.tsx
 * Purpose: Workflows' "My agents" tab (roadmap UIX-18): make an agent from a starting point or from nothing, change it,
 *          give it a task, or chat with it. No file or command is needed.
 * Inputs: the form; `bridge.ownAgents`. Outputs: `ownAgents.save` / `remove`; a chat project; `onTask` opens the task form.
 * Security:
 *  - Saving runs nothing. A task is shown in the shell's native dialog with all the agent's instructions first (CWE-862).
 *  - Names and instructions are shown as React text only (CWE-79).
 * Attribution: a form with starting points, a purpose and instructions follows AnythingLLM's and Copilot's agent builders;
 *          idea only, no code or assets.
 * Dependencies: React, the shared component kit, lib/ownAgents.ts, lib/chatProjects.ts.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import type { OwnAgent } from "../bridge/types";
import { useBridge } from "../lib/bridge-context";
import { newConversation } from "../lib/chat";
import { saveProject } from "../lib/chatProjects";
import { AGENT_STARTERS, MAX_AGENT_NAME, MAX_AGENT_WORDS, agentProblem, agentProject, emptyAgent } from "../lib/ownAgents";
import { numberChoices } from "../lib/pickers";
import { getState, setState, toast, useApp } from "../lib/store";
import { useModelNames } from "../lib/suggestions";
import { ComboInput, FolderInput, NumberInput } from "./pickers";
import { Badge, Button, Callout, Card, Field, Input, Segmented, TextArea } from "./ui";

export function MyAgents({ onTask }: { onTask: (slug: string) => void }) {
  const bridge = useBridge();
  const models = useModelNames();
  const usual = useApp((s) => s.config?.chat.defaultModel ?? "");
  const [agents, setAgents] = useState<OwnAgent[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState<OwnAgent | null>(null);
  const [steps, setSteps] = useState("20");
  const [busy, setBusy] = useState(false);
  const top = useRef<HTMLDivElement>(null);

  const load = useCallback(async () => {
    const r = await bridge.ownAgents.list().catch(() => null);
    setError(r?.ok ? null : (r?.error ?? "Your agents could not be read."));
    setAgents(r?.ok ? r.agents : []);
  }, [bridge]);
  useEffect(() => void load(), [load]);

  const edit = (a: OwnAgent) => {
    setForm(a);
    setSteps(String(a.maxSteps));
    top.current?.scrollIntoView?.({ block: "start" });
  };
  const change = (part: Partial<OwnAgent>) => setForm((f) => (f ? { ...f, ...part } : f));
  const value = form ? { ...form, maxSteps: Number(steps || "20") } : null;
  const problem = value ? agentProblem(value, agents ?? []) : null;

  const save = async () => {
    if (!value || problem) return;
    setBusy(true);
    const r = await bridge.ownAgents.save(value).catch(() => null);
    setBusy(false);
    if (!r?.ok) {
      toast("danger", "Could not save the agent", r?.error);
      return;
    }
    toast("ok", "Agent saved", "Give it a task, or chat with it.");
    setForm(null);
    void load();
  };

  const remove = async (a: OwnAgent) => {
    const r = await bridge.ownAgents.remove(a.slug).catch(() => null);
    if (!r?.ok) toast("danger", "Could not remove the agent", r?.error);
    else {
      if (form?.slug === a.slug) setForm(null);
      toast("info", `${a.name} removed`, "Tasks that are already scheduled keep their copy of its instructions.");
    }
    void load();
  };

  const chat = async (a: OwnAgent) => {
    const project = agentProject(a, getState().projects);
    const failed = await saveProject(bridge, project);
    if (failed) {
      toast("danger", "Could not open a chat", failed);
      return;
    }
    setState({ activeProject: project.id });
    newConversation(a.model || usual, project.id);
  };

  return (
    <div className="stack" ref={top}>
      {error ? <Callout tone="warn">{error}</Callout> : null}
      {form ? (
        <Card title={form.slug ? `Change ${form.name || "agent"}` : "New agent"} subtitle="Say once how it should work, then use it for tasks and chats">
          <div className="stack">
            <div className="grid cols-2">
              <Field label="Name" htmlFor="agent-name">
                <Input id="agent-name" value={form.name} maxLength={MAX_AGENT_NAME} onChange={(e) => change({ name: e.target.value })} />
              </Field>
              <Field label="What is it for?" htmlFor="agent-description" hint="One sentence for your own list">
                <Input id="agent-description" value={form.description} maxLength={300} onChange={(e) => change({ description: e.target.value })} />
              </Field>
            </div>
            <Field label="How should it work?" htmlFor="agent-instructions" hint="It reads this before every task: what to do first, what to leave alone, how to report">
              <TextArea id="agent-instructions" rows={6} value={form.instructions} maxLength={MAX_AGENT_WORDS} onChange={(e) => change({ instructions: e.target.value })} />
            </Field>
            <Field label="What may it do?">
              <Segmented<OwnAgent["mode"]>
                label="What may it do?"
                value={form.mode}
                onChange={(mode) => change({ mode })}
                options={[
                  { value: "plan", label: "Only read and report" },
                  { value: "auto-edit", label: "Also change files in the folder" },
                ]}
              />
            </Field>
            <details open={!!(form.model || form.folder)}>
              <summary>More settings</summary>
              <div className="grid cols-2" style={{ marginTop: 8 }}>
                <Field label="Model" htmlFor="agent-model" hint="Empty: your usual model">
                  <ComboInput id="agent-model" choices={models} placeholder={usual || "Your usual model"} value={form.model} onChange={(e) => change({ model: e.target.value })} />
                </Field>
                <Field label="Folder" htmlFor="agent-folder" hint="Empty: choose one for each task">
                  <FolderInput id="agent-folder" value={form.folder} onChange={(folder) => change({ folder })} />
                </Field>
                <Field label="Most steps in one task" htmlFor="agent-steps" hint="1 to 60">
                  <NumberInput id="agent-steps" value={steps} onChange={(e) => setSteps(e.target.value)} min={1} max={60} step={1} choices={numberChoices([10, 20, 40], "steps")} />
                </Field>
              </div>
            </details>
            {problem ? <span className="small muted">{problem}</span> : null}
            <div className="row">
              <Button variant="primary" busy={busy} disabled={!!problem} onClick={() => void save()}>
                Save agent
              </Button>
              <Button onClick={() => setForm(null)}>Cancel</Button>
            </div>
          </div>
        </Card>
      ) : null}
      {agents?.length ? (
        <Card title="My agents" subtitle="The command nexus --agent works with them too">
          <ul className="inbox">
              {agents.map((a) => (
                <li key={a.slug}>
                  <div className="inbox-row">
                    <div className="inbox-main">
                      <div>{a.name}</div>
                      <div className="small muted">
                        {a.description ? `${a.description} · ` : ""}
                        <span className="mono">{a.slug}</span>
                      </div>
                    </div>
                    <Badge tone={a.mode === "auto-edit" ? "warn" : "neutral"}>{a.mode === "auto-edit" ? "May change files" : "Only reads"}</Badge>
                    <Button size="sm" variant="primary" icon="play" onClick={() => onTask(a.slug)} aria-label={`Give a task to ${a.name}`}>
                      Give it a task
                    </Button>
                    <Button size="sm" icon="chat" onClick={() => void chat(a)} aria-label={`Chat with ${a.name}`}>
                      Chat
                    </Button>
                    <Button size="sm" onClick={() => edit(a)} aria-label={`Change ${a.name}`}>
                      Change
                    </Button>
                    <Button size="sm" variant="ghost" icon="trash" label={`Remove ${a.name}`} onClick={() => void remove(a)} />
                  </div>
                </li>
              ))}
            </ul>
        </Card>
      ) : null}
      {form ? null : (
        <Card title="Make an agent" subtitle="Start from one of these and change what you like, or start from nothing">
          <div className="goal-grid">
            {AGENT_STARTERS.map((s) => (
              <button key={s.name} type="button" className="card select-card goal-card" onClick={() => edit({ ...emptyAgent(), ...s })}>
                <span className="goal-text">
                  <strong>{s.name}</strong>
                  <span className="small muted">{s.description}</span>
                </span>
              </button>
            ))}
            <button type="button" className="card select-card goal-card" onClick={() => edit(emptyAgent())}>
              <span className="goal-text">
                <strong>Empty agent</strong>
                <span className="small muted">Write everything yourself.</span>
              </span>
            </button>
          </div>
        </Card>
      )}
    </div>
  );
}
