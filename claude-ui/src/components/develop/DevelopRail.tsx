/**
 * File: claude-ui/src/components/develop/DevelopRail.tsx
 * Purpose: The Develop tab's left rail, laid out like the Claude desktop sidebar (owner request 2026-12-05, DEV-2):
 *          New chat, search, Chats / Projects / Artifacts, Starred, Projects with their chats and subthreads as a
 *          tree (filtered to the section picked in the mode bar, e.g. only brainstorm and research chats under
 *          Brainstorm & Research), Recents, and Archived. It stays the same on every Develop section, so the person
 *          always sees the chats under each project.
 *          NTI-38 (Bionic-style project view): each chat row shows a spinner while its model answers and a dot when
 *          an answer arrived that the person has not opened yet (lib/thread-activity; memory only, never saved). A
 *          chat whose answer waits for the person's decision (views/developReplies.ts) shows an exclamation mark.
 * Inputs: the board (from the shell), the current project, section and thread. Outputs: navigation callbacks and
 *         star changes through `act` (`projectUpdate` / `threadUpdate` with `starred`).
 * Security: every value renders as React text (CWE-79). The search box is plain substring matching (no regular
 *           expression from input; CWE-1333). Stars are allowed for both actors; archiving a project is person-only
 *           and is done from the project menu (DevelopHome), never from here.
 * Dependencies: React, ../ui, ../Icon, lib/develop, views/developReplies.
 * Attribution: layout follows the Claude desktop sidebar (Anthropic; projects above Recents, starred items) and
 *          https://claude.com/docs/cowork/guide/projects. Ideas only; no code copied.
 */

import { useMemo, useRef, useState } from "react";
import type { DevBoard, DevThread, ThreadKind } from "../../bridge/develop-types";
import { railThreads, recentThreads, threadTree, type DevSection, type ThreadNode } from "../../lib/develop";
import { useApp } from "../../lib/store";
import { markLabel, threadMarks, type ThreadMark } from "../../lib/thread-activity";
import { useNotices, waitsForPerson } from "../../views/developReplies";
import { Icon, type IconName } from "../Icon";
import { Button, Input, Spinner } from "../ui";

export const KIND_ICON: Record<ThreadKind, IconName> = {
  chat: "chat",
  planning: "flow",
  brainstorm: "sparkles",
  research: "book",
  credits: "shield",
  subagent: "users",
  swarm: "graph",
};

export const KIND_LABEL: Record<ThreadKind, string> = {
  chat: "Chat",
  planning: "Planning",
  brainstorm: "Brainstorm",
  research: "Research",
  credits: "Credits",
  subagent: "Subagent",
  swarm: "Swarm",
};

export interface DevelopRailProps {
  board: DevBoard;
  projectId: string;
  section: DevSection;
  selectedThread: string | null;
  /** Opens a project's home (Claude's project page). */
  openProject: (projectId: string) => void;
  /** Opens a thread (switches project when needed). */
  openThread: (threadId: string) => void;
  /** Switches to Projects, Artifacts or the chats home. */
  openSection: (section: DevSection) => void;
  /** Starts a chat of the section's kind in the current project. */
  newChat: () => void;
  /** Stars or unstars a project or thread. */
  star: (what: "project" | "thread", id: string, starred: boolean) => void;
}

/** NTI-38: the spinner (answering), the "waits for you" mark or the dot (new answer) after a chat's title. */
export function ActivityMark({ mark }: { mark: ThreadMark | undefined }) {
  if (mark?.running)
    return (
      <span className="dev-mark running" role="img" aria-label="Answering" title="Answering">
        <Spinner size={12} />
      </span>
    );
  if (mark?.waiting) {
    const text = markLabel(mark);
    return (
      <span className="dev-mark waiting" role="img" aria-label={text} title={text}>
        !
      </span>
    );
  }
  if (mark?.unread) return <span className="dev-mark unread" role="img" aria-label="New answer" title="New answer" />;
  return null;
}

/**
 * One row of the thread tree; subthreads are indented under their parent like Claude's threads.
 * ARIA (WCAG 4.1.2): the top list is a named `tree`; a list under a chat (its subthreads) is a `group` inside that
 * `treeitem`. `depth` only sets the indent, so a project's chats can start indented and still be a valid tree.
 */
function TreeRows({
  nodes,
  selected,
  onOpen,
  depth,
  marks,
  label,
}: {
  nodes: ThreadNode[];
  selected: string | null;
  onOpen: (id: string) => void;
  depth: number;
  marks: Map<string, ThreadMark>;
  /** Name of the tree; set on the top list only (subthread lists leave it out and become groups). */
  label?: string;
}) {
  return (
    <ul className="dev-tree" role={label ? "tree" : "group"} aria-label={label}>
      {nodes.map((n) => (
        <li key={n.thread.id} role="treeitem" aria-selected={selected === n.thread.id} aria-expanded={n.children.length ? true : undefined}>
          <button
            type="button"
            className={`dev-tree-row${selected === n.thread.id ? " active" : ""}${n.thread.status === "done" ? " done" : ""}`}
            style={{ paddingLeft: 10 + depth * 14 }}
            title={[`${KIND_LABEL[n.thread.kind]}: ${n.thread.title}`, markLabel(marks.get(n.thread.id))].filter(Boolean).join(" · ")}
            onClick={() => onOpen(n.thread.id)}
          >
            <Icon name={KIND_ICON[n.thread.kind]} size={14} label={KIND_LABEL[n.thread.kind]} />
            <span className="dev-tree-title">{n.thread.title}</span>
            <ActivityMark mark={marks.get(n.thread.id)} />
          </button>
          {n.children.length ? <TreeRows nodes={n.children} selected={selected} onOpen={onOpen} depth={depth + 1} marks={marks} /> : null}
        </li>
      ))}
    </ul>
  );
}

export default function DevelopRail({ board, projectId, section, selectedThread, openProject, openThread, openSection, newChat, star }: DevelopRailProps) {
  const [query, setQuery] = useState("");
  const [archived, setArchived] = useState(false);
  // Archived view: archived projects, plus live projects that hold archived chats (Claude keeps both under Archived).
  const projects = archived ? board.projects.filter((p) => p.archived || board.threads.some((t) => t.projectId === p.id && t.status === "archived")) : board.projects.filter((p) => !p.archived);
  const starredProjects = board.projects.filter((p) => p.starred && !p.archived);
  const starredThreads = board.threads.filter((t) => t.starred && t.status !== "archived");
  const recents = useMemo(() => recentThreads(board), [board]);
  const archivedCount = board.threads.filter((t) => t.status === "archived").length + board.projects.filter((p) => p.archived).length;
  const q = query.trim().toLowerCase();
  // NTI-38: running / unread marks from the chat store; "seen" lives in memory for this window only.
  const conversations = useApp((s) => s.conversations);
  const notices = useNotices();
  const seen = useRef(new Map<string, string | null>());
  const marks = useMemo(() => {
    const waiting = new Set([...notices].flatMap(([id, n]) => (waitsForPerson(n) ? [id] : [])));
    const r = threadMarks(board.threads, conversations, seen.current, selectedThread, waiting);
    seen.current = r.seen;
    return r.marks;
  }, [board.threads, conversations, selectedThread, notices]);

  const treeFor = (pid: string) => threadTree(railThreads(board, pid, section, query, archived));
  const row = (t: DevThread) => (
    <li key={t.id}>
      <button type="button" className={`dev-tree-row${selectedThread === t.id ? " active" : ""}`} onClick={() => openThread(t.id)} title={[t.title, markLabel(marks.get(t.id))].filter(Boolean).join(" · ")}>
        <Icon name={KIND_ICON[t.kind]} size={14} label={KIND_LABEL[t.kind]} />
        <span className="dev-tree-title">{t.title}</span>
        <ActivityMark mark={marks.get(t.id)} />
      </button>
    </li>
  );

  return (
    <aside className="dev-rail" aria-label="Develop navigation">
      <Button variant="primary" icon="plus" className="dev-rail-new" onClick={newChat} disabled={!projectId}>
        New chat
      </Button>
      <label className="dev-rail-search">
        <Icon name="search" size={14} />
        <Input aria-label="Search chats" placeholder="Search chats" value={query} maxLength={200} onChange={(e) => setQuery(e.target.value)} />
      </label>
      <nav className="dev-rail-nav" aria-label="Develop places">
        {(
          [
            ["chats", "chat", "Chats"],
            ["projects", "folder", "Projects"],
            ["artifacts", "book", "Artifacts"],
          ] as [DevSection, IconName, string][]
        ).map(([s, icon, label]) => (
          <button key={s} type="button" className={`dev-rail-link${section === s && (s !== "chats" || !selectedThread) ? " active" : ""}`} onClick={() => openSection(s)}>
            <Icon name={icon} size={16} />
            <span>{label}</span>
          </button>
        ))}
      </nav>

      {!archived && (starredProjects.length || starredThreads.length) ? (
        <section className="dev-rail-group" aria-label="Starred">
          <h3>Starred</h3>
          <ul className="dev-tree">
            {starredProjects
              .filter((p) => !q || p.name.toLowerCase().includes(q))
              .map((p) => (
                <li key={p.id}>
                  <button type="button" className={`dev-tree-row${p.id === projectId && !selectedThread && section === "chats" ? " active" : ""}`} onClick={() => openProject(p.id)}>
                    <Icon name="folder" size={14} />
                    <span className="dev-tree-title">{p.name}</span>
                  </button>
                </li>
              ))}
            {starredThreads.filter((t) => !q || t.title.toLowerCase().includes(q)).map(row)}
          </ul>
        </section>
      ) : null}

      <section className="dev-rail-group" aria-label={archived ? "Archived projects" : "Projects"}>
        <h3>{archived ? "Archived" : "Projects"}</h3>
        {projects.length === 0 ? <p className="muted small dev-rail-empty">{archived ? "Nothing archived." : "No projects yet."}</p> : null}
        <ul className="dev-tree">
          {projects.map((p) => {
            const open = p.id === projectId;
            const nodes = open || archived ? treeFor(p.id) : [];
            return (
              <li key={p.id} aria-expanded={open}>
                <div className="dev-rail-project">
                  <button type="button" className={`dev-tree-row${open && !selectedThread && section === "chats" ? " active" : ""}`} onClick={() => openProject(p.id)}>
                    <Icon name={open ? "chevronDown" : "chevronRight"} size={14} />
                    <span className="dev-tree-title">{p.name}</span>
                  </button>
                  <button
                    type="button"
                    className={`dev-star${p.starred ? " on" : ""}`}
                    aria-pressed={p.starred}
                    aria-label={p.starred ? `Unstar ${p.name}` : `Star ${p.name}`}
                    onClick={() => star("project", p.id, !p.starred)}
                  >
                    ★
                  </button>
                </div>
                {open || archived ? (
                  nodes.length ? (
                    <TreeRows nodes={nodes} selected={selectedThread} onOpen={openThread} depth={1} marks={marks} label={`Chats in ${p.name}`} />
                  ) : (
                    <p className="muted small dev-rail-empty">{q ? "No chats match." : "No chats here yet."}</p>
                  )
                ) : null}
              </li>
            );
          })}
        </ul>
      </section>

      {!archived && recents.length ? (
        <section className="dev-rail-group" aria-label="Recents">
          <h3>Recents</h3>
          <ul className="dev-tree">{recents.filter((t) => !q || t.title.toLowerCase().includes(q)).map(row)}</ul>
        </section>
      ) : null}

      <button type="button" className="dev-rail-link dev-rail-archived" aria-pressed={archived} onClick={() => setArchived((v) => !v)}>
        <Icon name={archived ? "chevronLeft" : "download"} size={14} />
        <span>{archived ? "Back to projects" : `Archived (${archivedCount})`}</span>
      </button>
    </aside>
  );
}
