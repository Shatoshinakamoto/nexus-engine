/**
 * File: claude-ui/src/components/develop/ShareProject.tsx
 * Purpose: "Share this project" on the IDE page (plan FQK-42, docs/features/handoff-folder.md): writes a project as a
 *          folder that another program can read, and takes such a folder in after the person has seen what is in it.
 * Inputs:  `bridge.develop.get` (projects), `bridge.develop.act` handoffPreview / handoffExport / handoffOpen /
 *          handoffApply (person only; the app opens the folder dialog and asks in a system pop-up).
 * Outputs: React elements.
 * Security: texts from a folder are data from outside: they show as plain text (CWE-79) under a heading that says so,
 *           before anything is taken in (CWE-1427). Conflicts, deletions and memory notes start unchosen (NIST AC-3).
 */

import { useCallback, useEffect, useRef, useState } from "react";
import type { DevelopAction, DevProject, HandoffApplied, HandoffExported, HandoffOpened, HandoffPreview } from "../../bridge/develop-types";
import { useBridge } from "../../lib/bridge-context";
import { appliedText, changesNothing, count, fieldText, NO_CHOICES, openConflicts, previewText, redactionText, toggled, type HandoffChoices } from "../../lib/shareProject";
import { toast } from "../../lib/store";
import { Button, Callout, Card, Field, KeyValues, Select, Skeleton } from "../ui";

export default function ShareProject() {
  const bridge = useBridge();
  const [projects, setProjects] = useState<DevProject[] | null>(null);
  const [projectId, setProjectId] = useState("");
  const [preview, setPreview] = useState<HandoffPreview | null>(null);
  const [opened, setOpened] = useState<HandoffOpened | null>(null);
  const [choices, setChoices] = useState<HandoffChoices>(NO_CHOICES);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // An answer for a project that is not selected any more is dropped.
  const current = useRef("");
  current.current = projectId;

  useEffect(() => {
    void bridge.develop
      .get()
      .then((r) => {
        if (!r.ok) return setError(r.error);
        const open = r.board.projects.filter((p) => !p.archived);
        setProjects(open);
        setProjectId((id) => id || open[0]?.id || "");
      })
      .catch(() => setError("NEXUS Desktop did not answer."));
  }, [bridge]);

  /** One call of the app. A cancelled dialog changes nothing on the page. */
  const act = useCallback(
    async <T,>(action: DevelopAction, payload: Record<string, unknown>): Promise<T | null> => {
      setBusy(true);
      const r = await bridge.develop.act(action, payload).catch(() => ({ ok: false as const, error: "NEXUS Desktop did not answer.", code: "", declined: false }));
      setBusy(false);
      if (r.ok) {
        setError(null);
        return r.value as T;
      }
      if (!r.declined) setError(r.error);
      // The opened folder is no longer valid: it was used in part, the project changed, or ten minutes have passed.
      if (action === "handoffApply" && (r.code === "E_NOT_FOUND" || r.code === "E_IO")) setOpened(null);
      return null;
    },
    [bridge],
  );

  function pickProject(id: string) {
    setProjectId(id);
    setPreview(null);
    setOpened(null);
    setChoices(NO_CHOICES);
    setError(null);
  }

  async function look() {
    const p = await act<HandoffPreview>("handoffPreview", { projectId });
    if (p && current.current === projectId) setPreview(p);
  }

  async function save() {
    const done = await act<HandoffExported>("handoffExport", { projectId });
    if (!done) return;
    toast("ok", "The folder was written.", done.folder);
    if (!done.private) toast("info", "Others may read this folder.", "The place you chose does not limit it to your account.");
  }

  async function open() {
    const o = await act<HandoffOpened>("handoffOpen", { projectId });
    if (!o || current.current !== projectId) return;
    setOpened(o);
    setChoices(NO_CHOICES);
  }

  async function takeIn() {
    if (!opened) return;
    const done = await act<HandoffApplied>("handoffApply", { token: opened.token, ...choices });
    if (!done) return;
    setOpened(null);
    setChoices(NO_CHOICES);
    setPreview(null);
    toast("ok", "The folder was taken in.", appliedText(done));
  }

  const redacted = preview ? redactionText(preview.redactions) : null;
  return (
    <Card title="Share this project" subtitle="Write a project's tasks, plans, checks and notes into a folder that your IDE can read, or take such a folder in.">
      <div className="stack">
        {error ? <Callout tone="danger">{error}</Callout> : null}
        {projects === null ? (
          error ? null : <Skeleton lines={2} />
        ) : !projects.length ? (
          <p className="muted small">There is no project yet. Make one in the Develop tab.</p>
        ) : (
          <>
            <Field label="Project" htmlFor="share-project">
              <Select id="share-project" value={projectId} disabled={busy} options={projects.map((p) => ({ value: p.id, label: p.name }))} onChange={(e) => pickProject(e.target.value)} />
            </Field>
            <p className="muted small">Chats, keys, connections and the folders of the project are not written. NEXUS also looks for passwords and keys in the texts and takes them out, but look through the folder before you give it to someone.</p>
            {preview ? (
              <Callout>
                {previewText(preview)} {redacted}
              </Callout>
            ) : null}
            <div className="row">
              <Button size="sm" icon="search" disabled={busy} onClick={() => void look()}>
                See what it holds
              </Button>
              <Button size="sm" variant="primary" icon="folder" disabled={busy || !preview} title={preview ? undefined : "First see what it holds"} onClick={() => void save()}>
                Write the folder
              </Button>
              <Button size="sm" icon="download" disabled={busy} onClick={() => void open()}>
                Take a folder in
              </Button>
            </div>
          </>
        )}
        {opened ? <Opened o={opened} choices={choices} setChoices={setChoices} busy={busy} onApply={() => void takeIn()} onClose={() => setOpened(null)} /> : null}
      </div>
    </Card>
  );
}

/** What is in the folder the person picked, and the choices it needs. */
export function Opened({ o, choices, setChoices, busy, onApply, onClose }: { o: HandoffOpened; choices: HandoffChoices; setChoices: (c: HandoffChoices) => void; busy: boolean; onApply: () => void; onClose: () => void }) {
  const left = openConflicts(o, choices);
  const tally = (k: HandoffOpened["added"]) => `${count(k.items, "task")}, ${count(k.checks, "check")}, ${count(k.notes, "note")}`;
  return (
    <div className="stack">
      <h4>In the folder {o.folderName}</h4>
      <KeyValues
        items={[
          ["New", tally(o.added)],
          ["The same here", String(o.same)],
          ...(o.stayDeleted ? ([["Deleted here before, stays deleted", String(o.stayDeleted)]] as [string, string][]) : []),
          ...(o.newerHere ? ([["Deleted there, but changed here later: kept", String(o.newerHere)]] as [string, string][]) : []),
          ...(o.doneToReview ? ([["Finished tasks that go to review", String(o.doneToReview)]] as [string, string][]) : []),
        ]}
      />
      {o.conflicts.map((c) => (
        <fieldset key={c.id} className="stack" style={{ border: "1px solid var(--border)", borderRadius: "var(--r-md)", padding: "var(--s-3)", margin: 0 }}>
          <legend className="small">Different here: {c.title || c.id}</legend>
          {(["local", "incoming"] as const).map((side) => (
            <label key={side} className="row" style={{ alignItems: "flex-start", flexWrap: "nowrap" }}>
              <input type="radio" name={`conflict-${c.id}`} checked={choices.resolve[c.id] === side} disabled={busy} onChange={() => setChoices({ ...choices, resolve: { ...choices.resolve, [c.id]: side } })} />
              <span className="small" style={{ overflowWrap: "anywhere", whiteSpace: "pre-wrap" }}>
                <strong>{side === "local" ? "Keep mine" : "Use the folder's"}</strong>
                {Object.entries(c[side]).map(([k, v]) => `\n${k}: ${fieldText(v)}`)}
              </span>
            </label>
          ))}
        </fieldset>
      ))}
      {o.deletions.length ? <Picks title="Deleted there. Delete here too?" entries={o.deletions.map((d) => [d.id, d.title])} chosen={choices.deletions} busy={busy} onChange={(deletions) => setChoices({ ...choices, deletions })} /> : null}
      {o.memory.length ? <Picks title="Memory notes. Take which ones?" entries={o.memory.map((m) => [m.name, `${m.name}: ${m.description}`, m.problem])} chosen={choices.memory} busy={busy} onChange={(memory) => setChoices({ ...choices, memory })} /> : null}
      {o.rules.length ? (
        <Texts title={`Rules in the folder (${o.rules.length}). They do nothing until you accept them in the Coordinator tab.`} texts={o.rules.map((r) => (r.problem ? `${r.text}\nLeft out: ${r.problem}` : r.text))} />
      ) : null}
      {o.texts.length ? <Texts title={`Texts from outside that your models could read later (${o.texts.length}${o.texts.some((t) => t.cut) ? ", cut short" : ""})`} texts={o.texts.map((t) => `${t.where}: ${t.text}`)} /> : null}
      {left ? <p className="muted small">Still to choose: {left}.</p> : changesNothing(o, choices) ? <p className="muted small">With these choices nothing would change.</p> : null}
      <div className="row">
        <Button size="sm" variant="primary" disabled={busy || left > 0 || changesNothing(o, choices)} onClick={onApply}>
          Take it in
        </Button>
        <Button size="sm" disabled={busy} onClick={onClose}>
          Close
        </Button>
      </div>
    </div>
  );
}

/** A list of check boxes that starts empty. */
function Picks({ title, entries, chosen, busy, onChange }: { title: string; entries: [string, string, string?][]; chosen: string[]; busy: boolean; onChange: (next: string[]) => void }) {
  return (
    <fieldset className="stack" style={{ border: 0, padding: 0, margin: 0 }}>
      <legend className="small">{title}</legend>
      {entries.map(([id, text, problem]) => (
        <label key={id} className="row small" style={{ flexWrap: "nowrap", overflowWrap: "anywhere" }}>
          <input type="checkbox" checked={chosen.includes(id)} disabled={busy || !!problem} onChange={(e) => onChange(toggled(chosen, id, e.target.checked))} />
          {text}
          {problem ? ` (cannot be taken: ${problem})` : ""}
        </label>
      ))}
    </fieldset>
  );
}

/** Long texts from outside, closed until the person opens them. */
function Texts({ title, texts }: { title: string; texts: string[] }) {
  return (
    <details>
      <summary className="small">{title}</summary>
      {texts.map((t, i) => (
        <p key={i} className="small" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
          {t}
        </p>
      ))}
    </details>
  );
}
