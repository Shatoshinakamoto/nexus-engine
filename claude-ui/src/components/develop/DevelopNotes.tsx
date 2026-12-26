/**
 * File: claude-ui/src/components/develop/DevelopNotes.tsx
 * Purpose: Develop › Brainstorm & Research (DEV-3): a split view, brainstorm notes on the left and research notes
 *          (with source links) on the right. Each note can start a thread, become a todo, or be saved as Markdown
 *          into the project folder's docs folder through the chat Workspace (shown as a diff, saved after a native
 *          confirmation by the shell).
 * Inputs: board notes. Outputs: develop actions; workspace saves.
 * Security: notes render through the Markdown component (no raw HTML, CWE-79); source links render as text and only
 *          github.com links open (shared/links.ts allow-list, CWE-601); file saves go through workspace.apply, which
 *          confines the path to the attached folder and asks first (CWE-22, NIST AC-3).
 */

import { useState } from "react";
import type { DevNote, NoteKind } from "../../bridge/develop-types";
import { Markdown, slugify } from "../../lib/markdown";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { isAllowedExternal } from "../../shared/links";
import { Badge, Button, Card, Field, Input, TextArea } from "../ui";
import type { DevPanelProps } from "../../views/Develop";

function NoteCard({ note, props }: { note: DevNote; props: DevPanelProps }) {
  const bridge = useBridge();
  const [edit, setEdit] = useState(false);
  const [body, setBody] = useState(note.body);
  const project = props.board.projects.find((p) => p.id === props.projectId);
  const ws = props.workspaces[0];

  const saveToFolder = async () => {
    if (!ws || !project) return;
    const rel = `${project.docsFolder || "docs/develop"}/${note.kind}/${slugify(note.title) || note.id}.md`;
    const text = `# ${note.title}\n\n${note.body}\n${note.sources.length ? `\n## Sources\n\n${note.sources.map((s) => `- <${s}>`).join("\n")}\n` : ""}`;
    const cur = await bridge.workspace.read(ws.id, rel);
    const r = await bridge.workspace.apply(ws.id, rel, text, cur.ok ? cur.sha256 : null);
    if (r.ok) toast("ok", "Saved", rel);
    else if (!r.declined) toast("danger", "Not saved", r.error);
  };

  return (
    <Card
      flat
      title={note.title}
      subtitle={
        <span className="row small">
          <Badge tone={note.origin ? "warn" : note.author === "model" ? "info" : "neutral"}>{note.origin || note.author === "imported" ? "From a file" : note.author === "model" ? "Model" : "You"}</Badge>
          {note.threadId ? (
            <button type="button" className="linklike small" onClick={() => props.openThread(note.threadId!)}>
              Open thread
            </button>
          ) : null}
        </span>
      }
      actions={
        <div className="row">
          <Button size="sm" variant="ghost" icon="edit" label="Edit" onClick={() => setEdit((v) => !v)} />
          <Button size="sm" variant="ghost" icon="trash" label="Remove" onClick={() => void props.act("noteRemove", { id: note.id })} />
        </div>
      }
    >
      {edit ? (
        <div className="stack">
          <TextArea aria-label="Note text" rows={8} value={body} maxLength={65536} onChange={(e) => setBody(e.target.value)} />
          <Button size="sm" variant="primary" onClick={() => void props.act("noteUpdate", { id: note.id, body }).then(() => setEdit(false))}>
            Save
          </Button>
        </div>
      ) : (
        <Markdown text={note.body || "_(empty)_"} />
      )}
      {note.sources.length ? (
        <ul className="small">
          {note.sources.map((s) => (
            <li key={s}>
              {isAllowedExternal(s) ? (
                <button type="button" className="linklike" onClick={() => void bridge.app.openExternal(s)}>
                  {s}
                </button>
              ) : (
                <code>{s}</code>
              )}
            </li>
          ))}
        </ul>
      ) : null}
      <div className="row" style={{ marginTop: 8 }}>
        <Button
          size="sm"
          onClick={() =>
            // Opens a chat under the project (shown in the rail) whose first message points the model at this note.
            void props.startThread(
              note.kind === "research" ? "research" : "brainstorm",
              note.title,
              props.board.threads.some((t) => t.id === note.threadId) ? note.threadId : null,
              `Let's work on the ${note.kind} note "${note.title}" (${note.id}). Read it on the board, then extend it.`,
            )
          }
        >
          Discuss in a thread
        </Button>
        <Button size="sm" onClick={() => void props.act("itemAdd", { projectId: props.projectId, kind: "todo", title: note.title, detail: note.body.slice(0, 16000) })}>
          Make a todo
        </Button>
        <Button size="sm" disabled={!ws} title={ws ? `Save into ${ws.name}` : "Attach the project folder in Chat › Workspace first"} onClick={() => void saveToFolder()}>
          Save to folder
        </Button>
      </div>
    </Card>
  );
}

function Column({ kind, props }: { kind: NoteKind; props: DevPanelProps }) {
  const notes = props.board.notes.filter((n) => n.projectId === props.projectId && n.kind === kind).sort((a, b) => b.updatedAt - a.updatedAt);
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [sources, setSources] = useState("");
  const add = async () => {
    const list = sources
      .split(/\s+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const r = await props.act("noteAdd", { projectId: props.projectId, kind, title, body, sources: list });
    if (r.ok) {
      setTitle("");
      setBody("");
      setSources("");
    }
  };
  return (
    <section className="stack" aria-label={kind === "brainstorm" ? "Brainstorm" : "Research"}>
      <h3>{kind === "brainstorm" ? "Brainstorm" : "Research"}</h3>
      <Card flat>
        <div className="stack">
          <Field label="Title" htmlFor={`dev-note-${kind}`}>
            <Input id={`dev-note-${kind}`} value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)} />
          </Field>
          <TextArea
            aria-label="Text"
            rows={3}
            value={body}
            maxLength={65536}
            onChange={(e) => setBody(e.target.value)}
            placeholder={kind === "brainstorm" ? "An idea, a what-if, a sketch" : "Findings, quotes and what they mean"}
          />
          {kind === "research" ? <Input aria-label="Source links" value={sources} onChange={(e) => setSources(e.target.value)} placeholder="https://… (space separated)" /> : null}
          <Button size="sm" variant="primary" icon="plus" disabled={!title.trim()} onClick={() => void add()}>
            Add
          </Button>
        </div>
      </Card>
      {notes.map((n) => (
        <NoteCard key={n.id} note={n} props={props} />
      ))}
      {notes.length === 0 ? <p className="muted small">Nothing yet. Start a {kind} thread and ask the model to fill this in.</p> : null}
    </section>
  );
}

export default function DevelopNotes(props: DevPanelProps) {
  return (
    <div className="dev-columns cols-2">
      <Column kind="brainstorm" props={props} />
      <Column kind="research" props={props} />
    </div>
  );
}
