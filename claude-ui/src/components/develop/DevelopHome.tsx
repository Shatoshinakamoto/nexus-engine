/**
 * File: claude-ui/src/components/develop/DevelopHome.tsx
 * Purpose: The Claude-desktop-style pages of the Develop tab (owner request 2026-12-05, DEV-2):
 *          - ProjectHome: a project's page with the "How can I help?" composer, prompt cards, the project's chats,
 *            and a Project knowledge column (instructions, knowledge links/paths, folders, memory, artifacts) plus
 *            the project menu (star, settings, archive).
 *          - ProjectsGrid: every project as a card, new project, archived projects.
 *          - ArtifactsView / ArtifactViewer: documents and code the threads produced, opened beside the chat.
 * Inputs: the board and the panel helpers (views/Develop.tsx). Outputs: develop actions as the person.
 * Security: artifacts are model output (untrusted): Markdown renders through lib/markdown (no raw HTML; CWE-79) and
 *           every other format is shown as plain text in a code block; nothing is executed, and mermaid is shown as
 *           its source text. Instructions and knowledge are person-only fields; the shell refuses a model's change
 *           (NIST AC-6, OWASP LLM01). Knowledge entries are checked here for the person's benefit and again in the
 *           shell (relative paths without `..`, or https links; CWE-22).
 * Dependencies: React, ../ui, ../Icon, lib/develop, lib/markdown.
 * Attribution: layout follows Claude desktop projects (Anthropic): project page with chats and a knowledge panel,
 *          artifacts beside the chat, archive from the project menu (https://claude.com/docs/cowork/guide/projects).
 */

import { useEffect, useState } from "react";
import type { DevNote, DevProject, ThreadKind } from "../../bridge/develop-types";
import { PROMPT_CARDS, projectArtifacts, type DevSection } from "../../lib/develop";
import { Markdown } from "../../lib/markdown";
import { Icon } from "../Icon";
import { Badge, Button, Callout, Card, CodeBlock, EmptyState, Field, Input, Select, TextArea, fmtRelative } from "../ui";
import type { DevPanelProps } from "../../views/Develop";
import { KIND_ICON, KIND_LABEL } from "./DevelopRail";
import { GithubRepos } from "./DevelopConnectors";

/** A knowledge entry the shell will accept: an https link, or a relative path that stays inside the workspace. */
export function knowledgeOk(k: string): boolean {
  if (k.startsWith("https://")) return k.length <= 1024;
  if (k.includes("://") || k.startsWith("/") || k.startsWith("\\") || /^[a-zA-Z]:/.test(k)) return false;
  return k.length > 0 && k.length <= 1024 && !k.split(/[\\/]/).includes("..");
}

/** Shows one artifact as text: Markdown rendered safely, everything else as a code block. */
export function ArtifactViewer({ note, onClose, onOpenThread }: { note: DevNote; onClose?: () => void; onOpenThread?: (id: string) => void }) {
  const fmt = note.format || "markdown";
  return (
    <Card
      className="dev-artifact"
      title={note.title}
      subtitle={
        <span className="row small">
          <Badge tone="info">{fmt}</Badge>
          <span className="muted">
            {note.origin || note.author === "imported" ? "Came from a file" : note.author === "model" ? "Made by a model" : "Written by you"} · {fmtRelative(note.updatedAt)}
          </span>
        </span>
      }
      actions={
        <div className="row">
          {note.threadId && onOpenThread ? (
            <Button size="sm" variant="ghost" icon="chat" onClick={() => onOpenThread(note.threadId!)}>
              Open chat
            </Button>
          ) : null}
          {onClose ? <Button size="sm" variant="ghost" icon="x" label="Close artifact" onClick={onClose} /> : null}
        </div>
      }
    >
      {fmt === "markdown" ? <Markdown text={note.body} /> : <CodeBlock code={note.body} label={`${note.title} (${fmt})`} />}
    </Card>
  );
}

/** Small artifact tile (Claude's artifact cards in a chat and on the Artifacts page). */
export function ArtifactTile({ note, active, onOpen }: { note: DevNote; active?: boolean; onOpen: () => void }) {
  return (
    <button type="button" className={`dev-artifact-tile${active ? " active" : ""}`} onClick={onOpen}>
      <Icon name={note.format === "code" || note.format === "json" ? "terminal" : "book"} size={16} />
      <span className="dev-artifact-tile-text">
        <span className="dev-tree-title">{note.title}</span>
        <span className="muted small">
          {note.format || "markdown"} · {fmtRelative(note.updatedAt)}
        </span>
      </span>
    </button>
  );
}

export function ArtifactsView(props: DevPanelProps) {
  const list = projectArtifacts(props.board, props.projectId);
  const [open, setOpen] = useState<string | null>(list[0]?.id ?? null);
  const note = list.find((n) => n.id === open) ?? null;
  if (!list.length)
    return (
      <EmptyState icon="book" title="No artifacts yet">
        <p className="muted">Documents, plans and code that models write in this project's chats show up here. Ask in any chat: “Save that as an artifact.”</p>
      </EmptyState>
    );
  return (
    <div className="dev-artifacts">
      <div className="dev-artifact-list" role="list" aria-label="Artifacts">
        {list.map((n) => (
          <div role="listitem" key={n.id}>
            <ArtifactTile note={n} active={n.id === open} onOpen={() => setOpen(n.id)} />
          </div>
        ))}
      </div>
      {note ? <ArtifactViewer note={note} onOpenThread={props.openThread} /> : null}
    </div>
  );
}

/** Claude's project page: composer, prompt cards, chats, and the knowledge column. */
export function ProjectHome(props: DevPanelProps & { openSection: (s: DevSection) => void }) {
  const { board, projectId, act } = props;
  const project = board.projects.find((p) => p.id === projectId) as DevProject;
  const [text, setText] = useState("");
  const [kind, setKind] = useState<ThreadKind>("chat");
  const [instructions, setInstructions] = useState(project.instructions ?? "");
  const [editing, setEditing] = useState(false);
  const [newKnowledge, setNewKnowledge] = useState("");
  const [knowledgeError, setKnowledgeError] = useState("");
  const [confirmArchive, setConfirmArchive] = useState(false);
  useEffect(() => {
    setInstructions(project.instructions ?? "");
    setEditing(false);
    setConfirmArchive(false);
  }, [project.id, project.instructions]);

  const chats = board.threads.filter((t) => t.projectId === projectId && t.status !== "archived" && !t.parentId).sort((a, b) => b.updatedAt - a.updatedAt);
  const artifacts = projectArtifacts(board, projectId).slice(0, 4);
  const open = board.items.filter((i) => i.projectId === projectId && i.state !== "done" && i.state !== "cancelled").length;
  const notes = board.notes.filter((n) => n.projectId === projectId && n.kind !== "artifact").length;
  const cards = PROMPT_CARDS[kind === "planning" || kind === "brainstorm" || kind === "research" || kind === "credits" ? kind : "chat"];
  const knowledge = project.knowledge ?? [];

  const start = (prompt: string, cardTitle?: string) => {
    const title = cardTitle || prompt.split("\n")[0].slice(0, 80) || "New chat";
    void props.startThread(kind, title, null, prompt);
    setText("");
  };
  const addKnowledge = () => {
    const k = newKnowledge.trim();
    if (!knowledgeOk(k)) {
      setKnowledgeError("Use a path inside the project folder (no “..”, not absolute) or an https link.");
      return;
    }
    setKnowledgeError("");
    void act("projectUpdate", { id: project.id, knowledge: [...knowledge, k].slice(0, 32) }).then((r) => r.ok && setNewKnowledge(""));
  };

  return (
    <div className="dev-home">
      <div className="dev-home-main stack">
        <header className="dev-home-head">
          <div>
            <h2>{project.name}</h2>
            {project.description ? <p className="muted">{project.description}</p> : null}
          </div>
          <div className="row">
            <Button
              size="sm"
              variant="ghost"
              aria-pressed={project.starred}
              label={project.starred ? "Unstar project" : "Star project"}
              onClick={() => void act("projectUpdate", { id: project.id, starred: !project.starred })}
            >
              {project.starred ? "★ Starred" : "☆ Star"}
            </Button>
            <Button size="sm" variant="ghost" icon="settings" onClick={() => props.openSection("settings")}>
              Settings
            </Button>
            {project.archived ? (
              <Button size="sm" onClick={() => void act("projectUpdate", { id: project.id, archived: false })}>
                Unarchive
              </Button>
            ) : confirmArchive ? (
              <Button size="sm" variant="danger" onClick={() => void act("projectUpdate", { id: project.id, archived: true }).then(() => setConfirmArchive(false))}>
                Archive this project
              </Button>
            ) : (
              <Button size="sm" variant="ghost" onClick={() => setConfirmArchive(true)}>
                Archive…
              </Button>
            )}
          </div>
        </header>
        {project.archived ? <Callout tone="info">This project is archived. Its chats and board stay as they are; unarchive it to show it in the rail again.</Callout> : null}

        <form
          className="dev-composer"
          onSubmit={(e) => {
            e.preventDefault();
            if (text.trim()) start(text.trim());
          }}
        >
          <TextArea
            aria-label="Start a chat in this project"
            rows={3}
            value={text}
            maxLength={100000}
            placeholder={`How can I help with ${project.name}?`}
            onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                if (text.trim()) start(text.trim());
              }
            }}
          />
          <div className="row dev-composer-bar">
            <Select
              aria-label="Kind of chat"
              value={kind}
              onChange={(e) => setKind(e.target.value as ThreadKind)}
              options={(["chat", "planning", "brainstorm", "research", "credits"] as ThreadKind[]).map((k) => ({ value: k, label: KIND_LABEL[k] }))}
            />
            <span className="muted small">Replies can add goals, notes and artifacts to the board for you.</span>
            <Button type="submit" variant="primary" icon="send" disabled={!text.trim()}>
              Start
            </Button>
          </div>
        </form>

        <div className="dev-prompt-cards" role="list" aria-label="Suggested prompts">
          {cards.map((c) => (
            <div key={c.title} role="listitem">
              <button type="button" className="dev-prompt-card" onClick={() => start(c.prompt, c.title)}>
                <strong>{c.title}</strong>
                <span className="muted small">{c.prompt}</span>
              </button>
            </div>
          ))}
        </div>

        <section aria-label="Chats in this project">
          <h3 className="dev-section-title">Chats in this project</h3>
          {chats.length ? (
            <ul className="dev-chat-list">
              {chats.map((t) => {
                const subs = board.threads.filter((c) => c.parentId === t.id).length;
                return (
                  <li key={t.id}>
                    <button type="button" className="dev-chat-row" onClick={() => props.openThread(t.id)}>
                      <Icon name={KIND_ICON[t.kind]} size={16} label={KIND_LABEL[t.kind]} />
                      <span className="dev-chat-row-text">
                        <span className="dev-tree-title">{t.title}</span>
                        <span className="muted small">
                          {KIND_LABEL[t.kind]}
                          {subs ? ` · ${subs} subthread${subs > 1 ? "s" : ""}` : ""} · {fmtRelative(t.updatedAt)}
                        </span>
                      </span>
                      {t.starred ? <span aria-label="Starred">★</span> : null}
                    </button>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="muted small">No chats yet. Type above or pick a prompt card.</p>
          )}
        </section>
      </div>

      <aside className="dev-home-side stack" aria-label="Project knowledge">
        <Card title="Instructions" subtitle="Sent with every chat in this project. Only you can change them.">
          {editing ? (
            <div className="stack">
              <TextArea aria-label="Project instructions" rows={6} value={instructions} maxLength={16000} onChange={(e) => setInstructions(e.target.value)} />
              <div className="row">
                <Button size="sm" variant="primary" onClick={() => void act("projectUpdate", { id: project.id, instructions }).then((r) => r.ok && setEditing(false))}>
                  Save
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setEditing(false)}>
                  Cancel
                </Button>
              </div>
            </div>
          ) : (
            <div className="stack">
              {project.instructions ? <p className="small dev-pre">{project.instructions}</p> : <p className="muted small">No instructions yet.</p>}
              <Button size="sm" icon="edit" onClick={() => setEditing(true)}>
                {project.instructions ? "Edit" : "Set instructions"}
              </Button>
            </div>
          )}
        </Card>

        <Card title="Knowledge" subtitle="Files in the project folders and links the chats may use.">
          <div className="stack">
            {knowledge.length ? (
              <ul className="plain-list">
                {knowledge.map((k) => (
                  <li key={k} className="row small dev-knowledge-row">
                    <Icon name={k.startsWith("https://") ? "link" : "folder"} size={14} />
                    <code>{k}</code>
                    <Button size="sm" variant="ghost" icon="x" label={`Remove ${k}`} onClick={() => void act("projectUpdate", { id: project.id, knowledge: knowledge.filter((x) => x !== k) })} />
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted small">Nothing added yet.</p>
            )}
            <form
              className="row"
              onSubmit={(e) => {
                e.preventDefault();
                if (newKnowledge.trim()) addKnowledge();
              }}
            >
              <Input aria-label="Add knowledge" value={newKnowledge} maxLength={1024} placeholder="docs/README.md or https://…" onChange={(e) => setNewKnowledge(e.target.value)} />
              <Button size="sm" type="submit" icon="plus" disabled={!newKnowledge.trim()}>
                Add
              </Button>
            </form>
            {knowledgeError ? <p className="small danger-text">{knowledgeError}</p> : null}
          </div>
        </Card>

        <GithubRepos project={project} act={act} />
        <Card title="Folders and memory">
          <div className="stack small">
            {project.workspaces.length ? (
              <ul className="plain-list">
                {project.workspaces.map((w) => (
                  <li key={w} className="row">
                    <Icon name="folder" size={14} />
                    <code>{w}</code>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted">No folders yet (Settings).</p>
            )}
            <p className="muted">
              The board is this project's memory: {open} open item{open === 1 ? "" : "s"}, {notes} note{notes === 1 ? "" : "s"}. Every chat gets a short summary of it.
            </p>
            <Field label="Docs folder" htmlFor="dev-home-docs" hint="Where “Save to folder” writes notes.">
              <Input id="dev-home-docs" value={project.docsFolder} readOnly />
            </Field>
          </div>
        </Card>

        <Card
          title="Artifacts"
          actions={
            <Button size="sm" variant="ghost" onClick={() => props.openSection("artifacts")}>
              All
            </Button>
          }
        >
          {artifacts.length ? (
            <div className="stack">
              {artifacts.map((n) => (
                <ArtifactTile key={n.id} note={n} onOpen={() => props.openSection("artifacts")} />
              ))}
            </div>
          ) : (
            <p className="muted small">Documents and code from this project's chats appear here.</p>
          )}
        </Card>
      </aside>
    </div>
  );
}

/** Every project as a card, like Claude's Projects page. */
export function ProjectsGrid(props: { board: DevPanelProps["board"]; openProject: (id: string) => void; act: DevPanelProps["act"]; onCreated: (id: string) => void }) {
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [showArchived, setShowArchived] = useState(false);
  const list = props.board.projects.filter((p) => !!p.archived === showArchived).sort((a, b) => Number(b.starred) - Number(a.starred) || b.updatedAt - a.updatedAt);
  const create = async () => {
    const r = await props.act("projectCreate", { name, description: desc });
    const v = r.value as { id?: string } | undefined;
    if (r.ok && v?.id) {
      setName("");
      setDesc("");
      props.onCreated(v.id);
    }
  };
  return (
    <div className="stack">
      <header className="dev-home-head">
        <h2>Projects</h2>
        <Button size="sm" variant="ghost" aria-pressed={showArchived} onClick={() => setShowArchived((v) => !v)}>
          {showArchived ? "Show active" : "Show archived"}
        </Button>
      </header>
      <div className="dev-project-grid">
        {list.map((p) => {
          const chats = props.board.threads.filter((t) => t.projectId === p.id && t.status !== "archived").length;
          return (
            <button key={p.id} type="button" className="dev-project-card" onClick={() => props.openProject(p.id)}>
              <span className="row">
                <Icon name="folder" size={16} />
                <strong className="dev-tree-title">{p.name}</strong>
                {p.starred ? <span aria-label="Starred">★</span> : null}
              </span>
              <span className="muted small dev-clamp">{p.description || "No description"}</span>
              <span className="muted small">
                {chats} chat{chats === 1 ? "" : "s"} · updated {fmtRelative(p.updatedAt)}
              </span>
            </button>
          );
        })}
        {!list.length ? <p className="muted small">{showArchived ? "No archived projects." : "No projects yet."}</p> : null}
      </div>
      {!showArchived ? (
        <Card title="New project">
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              if (name.trim()) void create();
            }}
          >
            <Field label="Name" htmlFor="dev-new-name">
              <Input id="dev-new-name" value={name} maxLength={200} onChange={(e) => setName(e.target.value)} placeholder="NEXUS Engine" />
            </Field>
            <Field label="What it is about (optional)" htmlFor="dev-new-desc">
              <TextArea id="dev-new-desc" rows={2} value={desc} maxLength={16000} onChange={(e) => setDesc(e.target.value)} />
            </Field>
            <div>
              <Button type="submit" variant="primary" icon="plus" disabled={!name.trim()}>
                Create project
              </Button>
            </div>
          </form>
        </Card>
      ) : null}
    </div>
  );
}
