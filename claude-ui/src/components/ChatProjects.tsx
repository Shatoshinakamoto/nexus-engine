/**
 * File: claude-ui/src/components/ChatProjects.tsx
 * Purpose: Chat projects on the Chat page (plan row UIX-19): the selector above the chat list and the drawer where a person
 *          sets a project's instructions, reference texts, model, document store and temperature.
 * Inputs: what the person types or picks, text files (untrusted), the model and store names the page already has.
 * Outputs: projects through lib/chatProjects.ts (encrypted vault).
 * Security: files are read in the window after the person picks them, with a size limit before reading (CWE-400) and only
 *           when they are text; names and texts are shown as text only (CWE-79). Deleting asks first.
 * Dependencies: React, the component kit, lib/chatProjects.ts.
 */

import { useRef, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { MAX_INSTRUCTIONS, MAX_NAME, MAX_TEXTS, MAX_TEXTS_BYTES, STARTERS, deleteProject, emptyProject, projectProblem, saveProject, textsBytes, type ChatProject } from "../lib/chatProjects";
import { TEMPERATURES } from "../lib/pickers";
import { goTo } from "../lib/places";
import { newId, setState, toast, useApp } from "../lib/store";
import { NumberInput } from "./pickers";
import { WorkspacePanel } from "./WorkspacePanel";
import { Button, Callout, Dialog, Drawer, Field, Input, Meter, Select, TextArea, fmtBytes } from "./ui";

/** The selector above the chat list: all chats, or the chats of one project. */
export function ProjectBar({ models, stores }: { models: readonly string[]; stores: readonly string[] }) {
  const projects = useApp((s) => s.projects);
  const active = useApp((s) => s.activeProject);
  const [form, setForm] = useState<ChatProject | null>(null);
  const open = projects.find((p) => p.id === active) ?? null;
  const choose = (id: string) =>
    setState((s) => ({
      activeProject: id || null,
      // The open chat stays only when the list still shows it, so a message never goes to a chat out of sight.
      activeConversation: !id || s.conversations.find((c) => c.id === s.activeConversation)?.projectId === id ? s.activeConversation : (s.conversations.find((c) => c.projectId === id)?.id ?? null),
    }));
  return (
    <>
      <div className="row nowrap" style={{ padding: "0 var(--s-3) var(--s-2)", gap: 6 }}>
        <Select aria-label="Project" value={active ?? ""} options={[{ value: "", label: "All chats" }, ...projects.map((p) => ({ value: p.id, label: p.name }))]} onChange={(e) => choose(e.target.value)} />
        {open ? <Button size="sm" variant="ghost" icon="edit" label="Edit project" onClick={() => setForm(open)} /> : null}
        <Button size="sm" variant="ghost" icon="folder" label="New project" onClick={() => setForm(emptyProject())} />
      </div>
      <Drawer open={form !== null} title={form && projects.some((p) => p.id === form.id) ? "Edit project" : "New project"} onClose={() => setForm(null)}>
        {form ? <ProjectForm key={form.id} initial={form} saved={projects.some((p) => p.id === form.id)} models={models} stores={stores} onDone={(id) => (setForm(null), choose(id))} /> : null}
      </Drawer>
    </>
  );
}

function ProjectForm({ initial, saved, models, stores, onDone }: { initial: ChatProject; saved: boolean; models: readonly string[]; stores: readonly string[]; onDone: (id: string) => void }) {
  const bridge = useBridge();
  const projects = useApp((s) => s.projects);
  const [p, setP] = useState(initial);
  const [temperature, setTemperature] = useState(initial.temperature === null ? "" : String(initial.temperature));
  const [busy, setBusy] = useState(false);
  const [asking, setAsking] = useState(false);
  const [folder, setFolder] = useState(false);
  const files = useRef<HTMLInputElement>(null);
  const change = (patch: Partial<ChatProject>) => setP((cur) => ({ ...cur, ...patch }));
  const used = textsBytes(p.texts);
  const parsed = Number(temperature);
  const badTemperature = temperature.trim() !== "" && !(parsed >= 0 && parsed <= 2);
  const next: ChatProject = { ...p, temperature: temperature.trim() === "" || badTemperature ? null : parsed };
  const problem = badTemperature ? "Temperature: a number from 0 to 2." : projectProblem(next, projects);

  const add = (name: string, text: string) => setP((cur) => ({ ...cur, texts: [...cur.texts, { id: newId("text"), name: name.slice(0, 120), text }] }));
  const pick = async (list: FileList | null) => {
    for (const f of Array.from(list ?? []).slice(0, MAX_TEXTS)) {
      // SECURITY: the size is checked before the file is read into memory (CWE-400).
      if (f.size > MAX_TEXTS_BYTES) toast("danger", `${f.name} is too large`, `Reference texts hold ${fmtBytes(MAX_TEXTS_BYTES)} together. Put long documents into a document store.`);
      else {
        const text = await f.text();
        if (text.includes("\u0000") || text.includes("\ufffd")) toast("danger", `${f.name} is not a text file`, "Use a text, Markdown, CSV or code file.");
        else if (text.trim()) add(f.name, text);
      }
    }
  };
  const save = async () => {
    setBusy(true);
    const bad = await saveProject(bridge, next);
    setBusy(false);
    if (bad) toast("danger", "Project not saved", bad);
    else {
      toast("ok", `Project "${next.name.trim()}" saved`);
      onDone(next.id);
    }
  };
  const remove = async () => {
    setAsking(false);
    const bad = await deleteProject(bridge, p.id);
    if (bad) toast("danger", "Project not deleted", bad);
    else onDone("");
  };

  return (
    <div className="stack">
      <p className="small muted">Every chat of the project starts with what you set here. Chats of other projects do not get it.</p>
      <Field label="Name" htmlFor="proj-name">
        <Input id="proj-name" value={p.name} maxLength={MAX_NAME} placeholder="Holiday plans" onChange={(e) => change({ name: e.target.value })} />
      </Field>
      <Field label="Start from" htmlFor="proj-starter" hint="Fills in the instructions. You can change them.">
        <Select
          id="proj-starter"
          value=""
          options={[{ value: "", label: "Choose an example" }, ...STARTERS.map((s) => ({ value: s.label, label: s.label }))]}
          onChange={(e) => {
            const s = STARTERS.find((x) => x.label === e.target.value);
            // What the person wrote stays; the example is added below it.
            if (s) change({ instructions: [p.instructions.trim(), s.text].filter(Boolean).join("\n\n").slice(0, MAX_INSTRUCTIONS) });
          }}
        />
      </Field>
      <Field label="Instructions" htmlFor="proj-instructions">
        <TextArea id="proj-instructions" rows={5} maxLength={MAX_INSTRUCTIONS} value={p.instructions} onChange={(e) => change({ instructions: e.target.value })} />
      </Field>
      <div className="stack" style={{ gap: 6 }} role="group" aria-label="Reference texts">
        <strong className="small">Reference texts</strong>
        {p.texts.length > 0 ? (
          <ul className="checklist">
            {p.texts.map((t) => (
              <li key={t.id} className="row nowrap" style={{ gap: 6 }}>
                <span className="small" style={{ flex: 1, minWidth: 0, overflowWrap: "anywhere" }}>{t.name} <span className="muted">({fmtBytes(new TextEncoder().encode(t.text).length)})</span></span>
                <Button size="sm" variant="ghost" icon="trash" label={`Remove ${t.name}`} onClick={() => change({ texts: p.texts.filter((x) => x.id !== t.id) })} />
              </li>
            ))}
          </ul>
        ) : null}
        <Meter value={used} max={MAX_TEXTS_BYTES} label="Space used by reference texts" />
        <span className="small muted">{fmtBytes(used)} of {fmtBytes(MAX_TEXTS_BYTES)}. They go along with every message, so short texts keep answers fast. Add only texts you trust.</span>
        <div className="row" style={{ gap: 6 }}>
          <Button size="sm" icon="upload" onClick={() => files.current?.click()}>Add files</Button>
          <Button size="sm" icon="folder" aria-expanded={folder} onClick={() => setFolder(!folder)}>From an attached folder</Button>
          <input ref={files} type="file" multiple className="sr-only" tabIndex={-1} aria-label="Files to add" onChange={(e) => { void pick(e.target.files).finally(() => { if (files.current) files.current.value = ""; }); }} />
        </div>
        {folder ? <WorkspacePanel onInsert={(text) => (add(text.split("\n", 1)[0].replace(/:$/, "") || "Text", text), setFolder(false))} /> : null}
      </div>
      <Field label="Model for new chats" htmlFor="proj-model">
        <Select id="proj-model" value={p.model} options={[{ value: "", label: "The usual model" }, ...[...new Set([...models, ...(p.model ? [p.model] : [])])].map((m) => ({ value: m, label: m }))]} onChange={(e) => change({ model: e.target.value })} />
      </Field>
      <Field label="Document store" htmlFor="proj-store" hint="For long documents. Answers of NEXUS runtime models get the passages that fit the question.">
        <Select id="proj-store" value={p.store} options={[{ value: "", label: "None" }, ...[...new Set([...stores, ...(p.store ? [p.store] : [])])].map((m) => ({ value: m, label: m }))]} onChange={(e) => change({ store: e.target.value })} />
      </Field>
      {stores.length === 0 ? <div><Button size="sm" variant="ghost" onClick={() => goTo("workshop", "nxdb")}>Make a document store</Button></div> : null}
      <Field label="Temperature" htmlFor="proj-temperature" hint="Low: steady answers. High: more varied ones. Empty: the setting of the app.">
        <NumberInput id="proj-temperature" value={temperature} placeholder="As in Settings" min={0} max={2} step={0.1} choices={TEMPERATURES} onChange={(e) => setTemperature(e.target.value)} />
      </Field>
      {problem && p.name.trim() ? <Callout tone="warn">{problem}</Callout> : null}
      <div className="row">
        <Button variant="primary" busy={busy} disabled={problem !== null} onClick={() => void save()}>Save project</Button>
        {saved ? <Button variant="ghost" icon="trash" onClick={() => setAsking(true)}>Delete project</Button> : null}
      </div>
      <Dialog open={asking} title="Delete this project?" onClose={() => setAsking(false)} footer={<><Button onClick={() => setAsking(false)}>Keep it</Button><Button variant="danger" icon="trash" onClick={() => void remove()}>Delete</Button></>}>
        The instructions and reference texts go. The chats stay, without them.
      </Dialog>
    </div>
  );
}
