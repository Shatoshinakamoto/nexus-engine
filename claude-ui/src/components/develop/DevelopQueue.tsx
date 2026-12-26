/**
 * File: claude-ui/src/components/develop/DevelopQueue.tsx
 * Purpose: Develop › Plan · Todos · Goals · Roadmap (DEV-4). On top, a FocusQueue-style queue across all four
 *          kinds ("Today's focus": items in progress then the highest-priority queued ones, five at most; "Rest of
 *          queue"; Review; Blocked), each item linked to the threads working on it. Below, a four-column split view
 *          (Planning | Todos | Goals | Roadmap). Items carry a checklist, dependencies and validation checks; "Done"
 *          needs every linked check to have passed with its approved command (shell rule), or "Mark done anyway".
 * Edit boards (D25/D26, G-17, opt-in, off at every start): a switch above the boards adds per-card Rename / detail
 *          editing, "Move to board" (Planning, Todos, Goals, Roadmap) and Up/Down reordering inside a column. Off, none
 *          of those controls render. All three use the existing allow-listed itemUpdate / itemMove actions.
 * Converge (NTI-82): a card below the boards compares the attached folder with the items' acceptance lines and adds
 *          a "Left: ..." triage item for each item not built yet (DevelopConverge.tsx).
 * Explain (NTI-108): a card below it shows the explain outline of the folder's changes or a commit range: each
 *          changed symbol checked / reached / assumed / unexplained, read only (DevelopExplain.tsx).
 * Inputs: board items, threads and checks. Outputs: develop actions (as the person).
 * Security: plain text rendering (CWE-79); state changes go through the shell's allow-listed actions.
 * Attribution: queue layout after FocusQueue (https://github.com/haelyra/FocusQueue); review-before-done after
 *          Hermes Agent Kanban. Ideas only.
 */

import { useState } from "react";
import type { DevItem, ItemKind, ItemState } from "../../bridge/develop-types";
import { t as text } from "../../strings/en";
import { queueSections, reorderValue } from "../../lib/develop";
import { Badge, Button, Card, Input, Select, TextArea } from "../ui";
import DevelopConverge from "./DevelopConverge";
import DevelopCliWorker from "./DevelopCliWorker";
import DevelopCheckpoints from "./DevelopCheckpoints";
import DevelopOverlap from "./DevelopOverlap";
import DevelopWorktrees from "./DevelopWorktrees";
import DevelopRepoNotes from "./DevelopRepoNotes";
import DevelopTraces from "./DevelopTraces";
import DevelopRuns from "./DevelopRuns";
import DevelopMergeQueue from "./DevelopMergeQueue";
import DevelopExplain from "./DevelopExplain";
import type { DevPanelProps } from "../../views/Develop";

const KINDS: { kind: ItemKind; label: string }[] = [
  { kind: "plan", label: "Planning" },
  { kind: "todo", label: "Todos" },
  { kind: "goal", label: "Goals" },
  { kind: "roadmap", label: "Roadmap" },
];
const PRIORITY = ["Low", "Normal", "High", "Urgent"];
const PRIORITY_TONE = ["neutral", "neutral", "warn", "danger"] as const;
const STATE_TONE: Record<ItemState, "ok" | "warn" | "danger" | "neutral" | "info"> = {
  triage: "neutral",
  queued: "neutral",
  now: "info",
  blocked: "danger",
  review: "warn",
  done: "ok",
  cancelled: "neutral",
};

/** Origin that the shell writes on findings of an outside reviewer (SHP-10). */
const REMOTE_AGENT = "remote agent";

/** Says who an item came from, so that text from outside is not taken for the person's own (CWE-345). */
export function originBadge(it: Pick<DevItem, "origin" | "author">) {
  if (it.origin === REMOTE_AGENT) return <Badge tone="warn">{text("outside.reviewer")}</Badge>;
  if (it.origin || it.author === "imported") return <Badge tone="warn">From a file</Badge>;
  return it.author === "model" ? <Badge tone="info">Model</Badge> : null;
}

function ItemRow({ it, props, compact, edit }: { it: DevItem; props: DevPanelProps; compact?: boolean; edit?: boolean }) {
  const [open, setOpen] = useState(false);
  const [title, setTitle] = useState(it.title);
  const [detail, setDetail] = useState(it.detail);
  const [editError, setEditError] = useState("");
  const [line, setLine] = useState("");
  const [refused, setRefused] = useState("");
  const threads = props.board.threads.filter((t) => it.threadIds.includes(t.id));
  const checks = props.board.checks.filter((c) => it.checkIds.includes(c.id));
  const projectChecks = props.board.checks.filter((c) => c.projectId === props.projectId);
  const blockedBy = props.board.items.filter((x) => it.dependsOn.includes(x.id) && x.state !== "done" && x.state !== "cancelled");
  const move = async (state: ItemState, force = false) => {
    const r = await props.act("itemMove", { id: it.id, state, force });
    // A refused "done" offers the person's own completion signal instead of a blocking dialog.
    setRefused(!r.ok && state === "done" && !force ? (r.error ?? "") : "");
  };
  // Reorder keeps the state (the done / dependency gates are not re-run for a same-state move).
  const reorder = async (dir: -1 | 1) => {
    const order = reorderValue(props.board.items, it.id, dir);
    if (order !== null) await props.act("itemMove", { id: it.id, state: it.state, order });
  };
  const ticked = it.checklist.filter((l) => l.done).length;
  return (
    <div className={`dev-item state-${it.state}`}>
      <div className="row">
        <Badge tone={STATE_TONE[it.state]}>{it.state}</Badge>
        {compact ? <Badge tone="neutral">{it.kind}</Badge> : null}
        <button type="button" className="linklike dev-item-title" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
          {it.title}
        </button>
        <Badge tone={PRIORITY_TONE[it.priority]}>{PRIORITY[it.priority]}</Badge>
        {it.checklist.length ? (
          <span className="muted small num">
            {ticked}/{it.checklist.length}
          </span>
        ) : null}
        {checks.length ? (
          <Badge tone={checks.every((c) => c.passed) ? "ok" : "warn"}>
            {checks.filter((c) => c.passed).length}/{checks.length} checks
          </Badge>
        ) : null}
        {originBadge(it)}
        <span style={{ marginLeft: "auto" }} className="row">
          {edit ? (
            <>
              <Button size="sm" icon="chevronUp" label="Move up" onClick={() => void reorder(-1)} />
              <Button size="sm" icon="chevronDown" label="Move down" onClick={() => void reorder(1)} />
            </>
          ) : null}
          {it.state !== "now" && it.state !== "done" ? <Button size="sm" icon="play" label="Start" onClick={() => void move("now")} /> : null}
          {it.state !== "done" ? (
            <Button size="sm" icon="check" label="Done" onClick={() => void move("done")} />
          ) : (
            <Button size="sm" icon="refresh" label="Reopen" onClick={() => void move("queued")} />
          )}
        </span>
      </div>
      {threads.length ? (
        <div className="row small" style={{ marginTop: 4 }}>
          <span className="muted">Working on it:</span>
          {threads.map((t) => (
            <button key={t.id} type="button" className="linklike" onClick={() => props.openThread(t.id)}>
              {t.title}
            </button>
          ))}
        </div>
      ) : null}
      {refused ? (
        <div className="row small" role="alert">
          <span>{refused}</span>
          <Button size="sm" variant="danger" onClick={() => void move("done", true)}>
            Mark done anyway
          </Button>
        </div>
      ) : null}
      {blockedBy.length ? <div className="small muted">Waits for: {blockedBy.map((b) => b.title).join(", ")}</div> : null}
      {open ? (
        <div className="stack" style={{ marginTop: 8 }}>
          {it.detail ? (
            <p className="small" style={{ whiteSpace: "pre-wrap" }}>
              {it.detail}
            </p>
          ) : null}
          {edit ? (
            <form
              className="stack"
              aria-label={`Edit ${it.title}`}
              onSubmit={(e) => {
                e.preventDefault();
                if (!title.trim()) return;
                // The shell re-validates length and control characters (CWE-20); a refusal is shown, not hidden.
                void props.act("itemUpdate", { id: it.id, title: title.trim(), detail }).then((r) => setEditError(r.ok ? "" : (r.error ?? "Not saved.")));
              }}
            >
              <Input aria-label="Card title" value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)} />
              <TextArea aria-label="Card detail" value={detail} maxLength={16384} rows={3} onChange={(e) => setDetail(e.target.value)} />
              <div className="row small">
                <Select
                  aria-label="Move to board"
                  value={it.kind}
                  onChange={(e) => void props.act("itemUpdate", { id: it.id, kind: e.target.value })}
                  options={KINDS.map((k) => ({ value: k.kind, label: `Board: ${k.label}` }))}
                />
                <Button size="sm" type="submit" disabled={!title.trim()}>
                  Save text
                </Button>
                {editError ? <span role="alert">{editError}</span> : null}
              </div>
            </form>
          ) : null}
          {it.checklist.map((l, i) => (
            <label key={i} className="row small">
              <input type="checkbox" checked={l.done} onChange={(e) => void props.act("itemUpdate", { id: it.id, tick: { index: i, done: e.target.checked } })} />
              {l.text}
            </label>
          ))}
          <form
            className="row"
            onSubmit={(e) => {
              e.preventDefault();
              if (line.trim()) void props.act("itemUpdate", { id: it.id, checklist: [...it.checklist, { text: line.trim(), done: false }] }).then(() => setLine(""));
            }}
          >
            <Input aria-label="New checklist line" value={line} maxLength={200} onChange={(e) => setLine(e.target.value)} placeholder="Add a checklist line" />
            <Button size="sm" type="submit" disabled={!line.trim()}>
              Add
            </Button>
          </form>
          <div className="row small">
            <Select
              aria-label="State"
              value={it.state}
              onChange={(e) => void move(e.target.value as ItemState)}
              options={["triage", "queued", "now", "blocked", "review", "done", "cancelled"].map((s) => ({ value: s, label: s }))}
            />
            <Select
              aria-label="Priority"
              value={String(it.priority)}
              onChange={(e) => void props.act("itemUpdate", { id: it.id, priority: Number(e.target.value) })}
              options={PRIORITY.map((p, i) => ({ value: String(i), label: p }))}
            />
            <Select
              aria-label="Link a check"
              value=""
              onChange={(e) => e.target.value && void props.act("itemUpdate", { id: it.id, checkIds: [...it.checkIds, e.target.value] })}
              options={[{ value: "", label: "Link a check…" }, ...projectChecks.filter((c) => !it.checkIds.includes(c.id)).map((c) => ({ value: c.id, label: c.name }))]}
            />
            <Select
              aria-label="Link a thread"
              value=""
              onChange={(e) => e.target.value && void props.act("itemUpdate", { id: it.id, threadIds: [...it.threadIds, e.target.value] })}
              options={[
                { value: "", label: "Link a thread…" },
                ...props.board.threads.filter((t) => t.projectId === props.projectId && !it.threadIds.includes(t.id)).map((t) => ({ value: t.id, label: t.title })),
              ]}
            />
            <Button
              size="sm"
              onClick={() =>
                void props.act("threadCreate", { projectId: props.projectId, title: `Work on: ${it.title}`.slice(0, 200), kind: "chat" }).then(async (r) => {
                  const id = (r.value as { id?: string } | undefined)?.id;
                  if (r.ok && id) {
                    await props.act("itemUpdate", { id: it.id, threadIds: [...it.threadIds, id] });
                    props.openThread(id);
                  }
                })
              }
            >
              Start a thread on it
            </Button>
            <Button size="sm" variant="danger" onClick={() => void props.act("itemRemove", { id: it.id })}>
              Remove
            </Button>
          </div>
          {checks.length ? (
            <ul className="small">
              {checks.map((c) => (
                <li key={c.id}>
                  {c.passed ? "✓" : "✗"} {c.name} {c.approved ? "" : "(not approved yet)"}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

function QuickAdd({ props, kind }: { props: DevPanelProps; kind: ItemKind }) {
  const [title, setTitle] = useState("");
  return (
    <form
      className="row"
      style={{ flexWrap: "nowrap" }}
      onSubmit={(e) => {
        e.preventDefault();
        if (title.trim()) void props.act("itemAdd", { projectId: props.projectId, kind, title: title.trim() }).then(() => setTitle(""));
      }}
    >
      <Input aria-label={`New ${kind}`} value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)} placeholder={`Add a ${kind}`} />
      <Button size="sm" type="submit" icon="plus" label="Add" disabled={!title.trim()} />
    </form>
  );
}

export default function DevelopQueue(props: DevPanelProps) {
  const mine = props.board.items.filter((i) => i.projectId === props.projectId);
  const q = queueSections(mine);
  const [showDone, setShowDone] = useState(false);
  // Opt-in: editing controls are off at every start and never remembered (no behaviour change by default).
  const [edit, setEdit] = useState(false);
  return (
    <div className="stack">
      <label className="row small">
        <input type="checkbox" checked={edit} onChange={(e) => setEdit(e.target.checked)} />
        Edit boards (rename, move between boards, reorder)
      </label>
      <Card title="Today's focus" subtitle="In progress first, then the most important queued items (five at most).">
        <div className="stack">
          {q.focus.length ? (
            q.focus.map((it) => <ItemRow key={it.id} it={it} props={props} compact edit={edit} />)
          ) : (
            <p className="muted small">Nothing queued. Ask a planning thread to draft goals, or add one below.</p>
          )}
        </div>
      </Card>
      <div className="dev-columns cols-3">
        <Card flat title={`Rest of queue (${q.rest.length})`}>
          <div className="stack">
            {q.rest.map((it) => (
              <ItemRow key={it.id} it={it} props={props} compact edit={edit} />
            ))}
          </div>
        </Card>
        <Card flat title={`Review (${q.review.length})`} subtitle="Claimed done without proof; confirm or reopen.">
          <div className="stack">
            {q.review.map((it) => (
              <ItemRow key={it.id} it={it} props={props} compact edit={edit} />
            ))}
          </div>
        </Card>
        <Card flat title={`Blocked & triage (${q.blocked.length + q.triage.length})`}>
          <div className="stack">
            {[...q.blocked, ...q.triage].map((it) => (
              <ItemRow key={it.id} it={it} props={props} compact edit={edit} />
            ))}
          </div>
        </Card>
      </div>
      <div className="dev-columns cols-4">
        {KINDS.map(({ kind, label }) => {
          const list = mine.filter((i) => i.kind === kind && (showDone || (i.state !== "done" && i.state !== "cancelled"))).sort((a, b) => b.priority - a.priority || a.order - b.order);
          return (
            <section key={kind} className="stack" aria-label={label}>
              <h3>{label}</h3>
              <QuickAdd props={props} kind={kind} />
              {list.map((it) => (
                <ItemRow key={it.id} it={it} props={props} edit={edit} />
              ))}
            </section>
          );
        })}
      </div>
      <Button size="sm" variant="ghost" onClick={() => setShowDone((v) => !v)}>
        {showDone ? "Hide finished items" : `Show finished items (${q.done.length})`}
      </Button>
      {/* NTI-82: compare the project folder with the items' acceptance lines; what is left goes to Triage. */}
      <DevelopConverge {...props} />
      {/* SHP-24: commits that threads offer, tested together with an approved check; the person lands them. */}
      <DevelopMergeQueue {...props} />
      {/* SHP-2: save, compare and restore the files of an attached checkout. */}
      <DevelopCheckpoints {...props} />
      {/* SHP-3: a checkout of its own for an agent. */}
      <DevelopWorktrees {...props} />
      {/* SHP-4: who plans to change what, and where it meets. */}
      <DevelopOverlap {...props} />
      {/* SHP-9: saved runs of the terminal program: go back to before a prompt, or fork one. */}
      <DevelopRuns {...props} />
      {/* SHP-5: notes about the repository, for the person and, when switched on, for agents. */}
      <DevelopRepoNotes {...props} />
      <DevelopTraces {...props} />
      {/* NTI-112: hand an item to an external coding CLI on a copy of the project, with a token budget. */}
      <DevelopCliWorker {...props} />
      {/* NTI-108: where to look first in a large change (checked / reached / assumed / unexplained per symbol). */}
      <DevelopExplain {...props} />
    </div>
  );
}
