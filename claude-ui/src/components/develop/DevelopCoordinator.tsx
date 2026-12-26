/**
 * File: claude-ui/src/components/develop/DevelopCoordinator.tsx
 * Purpose: Develop › Coordinator (plan CWF-9, owner request 2026-12-07): the person's view of coordinator workflows
 *          (claude-rust core/src/coord.rs). It shows the project's coordinator and worker threads with their status
 *          and what they wait on, shared resources such as the owner's PC with the holder and the queue (reorder,
 *          free a stuck lease), open decisions with the recommended option marked, standing rules (add, accept a
 *          model's suggestion, retire), a directive box that changes every thread's focus at once, a message box to
 *          the coordinator, the message feed, project switches (auto-decide, copy to coordinator) and memory notes.
 * Inputs: bridge `coord.get` / `coord.act`, the Develop board (thread titles). Outputs: person actions only.
 * Security: every value renders as React text (no HTML, CWE-79). The window always acts as the person; models reach
 *          the store only through `nexus-develop mcp --thread=ID`, bound to one thread (NIST AC-6). Message trust is
 *          shown on every message so a model's text never looks like the person's words (OWASP LLM01).
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import type { CoordAction, CoordMessage, CoordView } from "../../bridge/coord-types";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { Badge, Button, Callout, Card, CodeBlock, EmptyState, Field, Input, Skeleton, Switch } from "../ui";
import type { DevPanelProps } from "../../views/Develop";

const STATUS_TONE = { working: "ok", waiting: "warn", blocked: "danger", review: "info", done: "neutral" } as const;
const TRUST_TONE = { person: "ok", model: "neutral", system: "info" } as const;

function ago(ms: number): string {
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  return `${Math.round(s / 3600)} h ago`;
}

export default function DevelopCoordinator(props: DevPanelProps) {
  const bridge = useBridge();
  const [view, setView] = useState<CoordView | null>(null);
  const [error, setError] = useState("");
  const [directive, setDirective] = useState("");
  const [saveRule, setSaveRule] = useState(false);
  const [note, setNote] = useState("");
  const [ruleText, setRuleText] = useState("");
  const [ruleQuote, setRuleQuote] = useState("");
  const [resName, setResName] = useState("");
  const pj = props.projectId;

  const refresh = useCallback(async () => {
    const r = await bridge.coord.get(pj);
    if (r.ok) {
      setView(r.coord);
      setError("");
    } else setError(r.error);
  }, [bridge, pj]);
  useEffect(() => {
    void refresh();
  }, [refresh]);

  const act = useCallback(
    async (action: CoordAction, payload: Record<string, unknown>, done?: string) => {
      const r = await bridge.coord.act(action, payload);
      if (!r.ok) {
        toast("danger", "Coordinator", r.error);
        // The refusal can mean that the list here is old, for example when an agent has replaced a waiting note.
        await refresh();
        return false;
      }
      if (done) toast("ok", "Coordinator", done);
      await refresh();
      return true;
    },
    [bridge, refresh],
  );

  const name = useMemo(() => {
    const titles = new Map<string, string>();
    for (const t of props.board.threads) titles.set(t.id, t.title);
    // SECURITY: a title that an outside agent gave its thread is marked and never replaces ours (CWE-451).
    for (const r of view?.roles ?? [])
      if (r.title && (!r.titleOrigin || !titles.has(r.threadId))) titles.set(r.threadId, r.titleOrigin ? `${r.title} (named by a ${r.titleOrigin})` : r.title);
    return (id: string) => (id === "person" ? "You" : id === "system" ? "NEXUS" : (titles.get(id) ?? id));
  }, [props.board.threads, view?.roles]);

  if (error) return <Callout tone="danger" title="Coordinator">{error}</Callout>;
  if (!view) return <Skeleton lines={6} />;
  const settings = view.settings.find((x) => x.projectId === pj) ?? { projectId: pj, autoDecide: false, copyCoordinator: false, replyBudget: 2 };
  const coordinator = view.roles.find((r) => r.role === "coordinator");
  const open = view.decisions.filter((d) => d.status === "open");
  const rules = view.rules.filter((r) => r.status !== "retired");

  const move = (resId: string, queue: string[], i: number, d: -1 | 1) => {
    const j = i + d;
    if (j < 0 || j >= queue.length) return;
    const next = queue.slice();
    [next[i], next[j]] = [next[j]!, next[i]!];
    void act("queueOrder", { resourceId: resId, order: next }, "Queue order saved.");
  };

  return (
    <div className="stack" aria-label="Coordinator">
      <Callout tone="info" title="How threads coordinate">
        Threads message each other and get the PC in the order set here or by the coordinator thread; nobody polls. Each model connects with its own MCP server bound to its thread:
        <CodeBlock label="MCP server command" code={"nexus-develop --thread=<thread id> mcp"} />
      </Callout>

      {open.length ? (
        <Card title={`Decisions waiting for you (${open.length})`}>
          <div className="stack">
            {open.map((d) => (
              <div key={d.id} className="stack" role="group" aria-label={d.question}>
                <div className="row small">
                  <strong>{d.question}</strong>
                  <span className="muted">asked by {name(d.threadId)}</span>
                  {d.reversible ? <Badge tone="neutral">can be undone</Badge> : <Badge tone="warn">cannot be undone</Badge>}
                </div>
                <div className="row">
                  {d.options.map((o, i) => (
                    <Button key={i} size="sm" variant={i === d.recommended ? "primary" : "default"} title={o.consequence} onClick={() => void act("decisionAnswer", { id: d.id, chosen: i }, `Answered: ${o.label}`)}>
                      {o.label}
                      {i === d.recommended ? " (recommended)" : ""}
                    </Button>
                  ))}
                </div>
                {d.reason ? <p className="muted small">{d.reason}</p> : null}
              </div>
            ))}
          </div>
        </Card>
      ) : null}

      <Card title="Change every thread's focus" subtitle="A directive goes to every open thread as your own words.">
        <div className="stack">
          <textarea aria-label="Directive" className="input" rows={3} maxLength={8000} value={directive} onChange={(e) => setDirective(e.target.value)} placeholder="For example: desktop checks before GPU work; keep coding in the cloud while you wait." />
          <div className="row small">
            <Switch label="Also keep it as a standing rule" checked={saveRule} onChange={setSaveRule} />
            <span>Also keep it as a standing rule</span>
            <span style={{ flex: 1 }} />
            <Button
              size="sm"
              variant="primary"
              disabled={!directive.trim()}
              onClick={async () => {
                if (await act("directivePost", { projectId: pj, text: directive, saveAsRule: saveRule }, "Sent to every open thread.")) {
                  setDirective("");
                  setSaveRule(false);
                }
              }}
            >
              Send to all threads
            </Button>
          </div>
          <div className="row">
            <Input aria-label="Message to the coordinator" value={note} maxLength={8000} onChange={(e) => setNote(e.target.value)} placeholder={coordinator ? `Message ${name(coordinator.threadId)}` : "No coordinator thread yet"} disabled={!coordinator} />
            <Button size="sm" disabled={!coordinator || !note.trim()} onClick={async () => (await act("personSay", { projectId: pj, text: note }, "Sent to the coordinator.")) && setNote("")}>
              Send
            </Button>
          </div>
        </div>
      </Card>

      <Card title="Threads">
        {view.roles.length ? (
          <ul className="stack" aria-label="Coordinated threads">
            {view.roles.map((r) => (
              <li key={r.threadId} className="row small">
                <Badge tone={r.role === "coordinator" ? "info" : "neutral"}>{r.role}</Badge>
                <strong>{name(r.threadId)}</strong>
                <Badge tone={STATUS_TONE[r.status]}>{r.status}</Badge>
                {r.waitingOn ? <span className="muted">waiting on {r.waitingOn}, still working</span> : null}
                {r.progress.length ? <span className="muted">{r.progress.filter((x) => x.state === "done").length}/{r.progress.length} steps</span> : null}
              </li>
            ))}
          </ul>
        ) : (
          <EmptyState icon="layers" title="No coordinated threads yet">
            Pick a coordinator: <code>nexus-develop coord act roleSet</code> with <code>role: coordinator</code>; workers register themselves over MCP.
          </EmptyState>
        )}
      </Card>

      {view.resources.map((res) => {
        const queue = res.queue.map((w) => w.threadId);
        return (
          <Card key={res.id} title={`${res.name}`} subtitle={`${res.holders.reduce((a, h) => a + h.units, 0)}/${res.capacity} units in use · order ${res.order}${res.backfill ? " · light jobs may share" : ""}`}>
            <div className="stack" aria-label={`${res.name} queue`}>
              {res.holders.map((h) => (
                <div key={h.threadId} className="row small">
                  <Badge tone="ok">running</Badge>
                  <strong>{name(h.threadId)}</strong>
                  <span className="muted">
                    {h.note} · {h.units} unit(s) · since {ago(h.since)}
                  </span>
                  <span style={{ flex: 1 }} />
                  <Button size="sm" variant="ghost" onClick={() => void act("release", { resourceId: res.id, threadId: h.threadId }, `Released; the next thread was told.`)}>
                    Free it now
                  </Button>
                </div>
              ))}
              {res.queue.map((w, i) => (
                <div key={w.threadId} className="row small">
                  <Badge tone="warn">{i + 1}</Badge>
                  <span>{name(w.threadId)}</span>
                  <span className="muted">{w.note}</span>
                  <span style={{ flex: 1 }} />
                  <Button size="sm" variant="ghost" aria-label={`Move ${name(w.threadId)} up`} disabled={i === 0} onClick={() => move(res.id, queue, i, -1)}>
                    Up
                  </Button>
                  <Button size="sm" variant="ghost" aria-label={`Move ${name(w.threadId)} down`} disabled={i === queue.length - 1} onClick={() => move(res.id, queue, i, 1)}>
                    Down
                  </Button>
                </div>
              ))}
              {!res.holders.length && !res.queue.length ? <p className="muted small">Free.</p> : null}
            </div>
          </Card>
        );
      })}
      <Card title="Add a shared resource" subtitle="Something only one heavy job can use at a time, such as your PC or a GPU.">
        <div className="row">
          <Input aria-label="Resource name" value={resName} maxLength={200} onChange={(e) => setResName(e.target.value)} placeholder="Owner PC" />
          <Button size="sm" disabled={!resName.trim()} onClick={async () => (await act("resourceCreate", { projectId: pj, name: resName, capacity: 1, order: "fair" }, "Resource added.")) && setResName("")}>
            Add
          </Button>
        </div>
      </Card>

      <Card title="Standing rules" subtitle="Sent to every thread at the start of each turn. Models can only suggest rules.">
        <ul className="stack" aria-label="Standing rules">
          {rules.map((r) => (
            <li key={r.id} className="stack small">
              <div className="row">
                {r.status === "suggested" ? <Badge tone="warn">suggested by {r.origin ? r.origin : name(r.addedBy)}</Badge> : <Badge tone="ok">active</Badge>}
                <span>{r.text}</span>
                <span style={{ flex: 1 }} />
                {r.status === "suggested" ? (
                  <Button size="sm" onClick={() => void act("ruleAccept", { id: r.id }, "Rule accepted.")}>
                    Accept
                  </Button>
                ) : null}
                <Button size="sm" variant="ghost" onClick={() => void act("ruleRetire", { id: r.id }, "Rule retired.")}>
                  {r.status === "suggested" ? "Dismiss" : "Retire"}
                </Button>
              </div>
              {r.quote ? <blockquote className="muted">{r.quote}</blockquote> : null}
            </li>
          ))}
        </ul>
        <div className="stack">
          <Field label="New rule" htmlFor="coord-rule">
            <Input id="coord-rule" value={ruleText} maxLength={2000} onChange={(e) => setRuleText(e.target.value)} placeholder="All PC test runs go on the A: drive." />
          </Field>
          <Field label="Your own words (optional)" htmlFor="coord-quote">
            <Input id="coord-quote" value={ruleQuote} maxLength={4000} onChange={(e) => setRuleQuote(e.target.value)} />
          </Field>
          <div className="row">
            <Button
              size="sm"
              disabled={!ruleText.trim()}
              onClick={async () => {
                if (await act("ruleAdd", { projectId: pj, text: ruleText, quote: ruleQuote }, "Rule added.")) {
                  setRuleText("");
                  setRuleQuote("");
                }
              }}
            >
              Add rule
            </Button>
          </div>
        </div>
      </Card>

      <Card title="Switches">
        <div className="stack small">
          <div className="row">
            <Switch label="Auto-decide" checked={settings.autoDecide} onChange={(v) => void act("settingsSet", { projectId: pj, autoDecide: v })} />
            <span>Auto-decide: go with the recommended option for steps that can be undone. Steps that cannot be undone always wait for you.</span>
          </div>
          <div className="row">
            <Switch label="Copy to coordinator" checked={settings.copyCoordinator} onChange={(v) => void act("settingsSet", { projectId: pj, copyCoordinator: v })} />
            <span>Copy messages between workers to the coordinator.</span>
          </div>
          <div className="row">
            {/* CWF-12 reply budget: bounded 0..20 here and again in coord.rs (CWE-20). */}
            <label>
              Reply budget{" "}
              <select
                aria-label="Reply budget"
                value={String(settings.replyBudget ?? 2)}
                onChange={(e) => void act("settingsSet", { projectId: pj, replyBudget: Number(e.target.value) })}
              >
                {[0, 1, 2, 3, 5, 10].map((n) => (
                  <option key={n} value={n}>{n === 0 ? "off" : n}</option>
                ))}
              </select>
            </label>
            <span>Progress replies a thread may send you before you write again. Results, blockers and questions always reach you.</span>
          </div>
        </div>
      </Card>

      <Card title="Messages" subtitle="Newest first. Only messages marked “you” are your own words.">
        <ul className="stack" aria-label="Coordinator messages">
          {view.messages.slice(0, 40).map((m: CoordMessage) => (
            <li key={m.id} className="stack small">
              <div className="row">
                <Badge tone={TRUST_TONE[m.trust]}>{m.trust === "person" ? "you" : m.trust}</Badge>
                <span>
                  {name(m.from)} → {name(m.to)}
                </span>
                <Badge tone="neutral">{m.kind}</Badge>
                <span className="muted">{ago(m.at)}</span>
                {m.deliveredAt ? null : <Badge tone="warn">not yet delivered</Badge>}
              </div>
              <span>{m.text}</span>
            </li>
          ))}
        </ul>
      </Card>

      <Card title="Project memory" subtitle="Working notes the threads keep. Export them for other models and projects.">
        {view.proposedMemory?.length ? (
          <ul className="stack small" aria-label="Memory notes that wait for you">
            {/* SECURITY: text of an outside agent, shown whole and as text; the hash binds the yes to it (CWE-367). */}
            {view.proposedMemory.map((d) => (
              <li key={d.name} className="stack">
                <div className="row">
                  <Badge tone="warn">waits for you</Badge>
                  <strong>{d.name}</strong>
                  <span className="muted">{d.description}</span>
                  <span style={{ flex: 1 }} />
                  <Button size="sm" onClick={() => void act("memoryAccept", { projectId: pj, name: d.name, hash: d.hash }, "Note accepted.")}>
                    Accept
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => void act("memoryDecline", { projectId: pj, name: d.name }, "Note declined.")}>
                    Decline
                  </Button>
                </div>
                <blockquote className="muted" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{d.body}</blockquote>
                {view.memory.some((m) => m.name === d.name) ? <span className="muted">Accepting it replaces your note of the same name.</span> : null}
              </li>
            ))}
          </ul>
        ) : null}
        <ul className="stack small" aria-label="Memory notes">
          {view.memory.map((d) => (
            <li key={d.name} className="row">
              <strong>{d.name}</strong>
              <span className="muted">{d.description}</span>
              <span style={{ flex: 1 }} />
              <Button size="sm" variant="ghost" onClick={() => void act("memoryRemove", { projectId: pj, name: d.name }, "Note removed.")}>
                Remove
              </Button>
            </li>
          ))}
        </ul>
        <div className="row">
          {(["private", "public"] as const).map((privacy) => (
            <Button
              key={privacy}
              size="sm"
              variant={privacy === "private" ? "primary" : "ghost"}
              onClick={async () => {
                // The app asks in a native dialog before it writes anything (CWF-9).
                const r = await bridge.coord.exportMemory(pj, privacy);
                if (r.ok) toast("ok", "Project memory", `${r.files.length} files written to ${r.folder}`);
                else if (!("declined" in r)) toast("danger", "Project memory", r.error);
              }}
            >
              {privacy === "private" ? "Export to the project folder" : "Export public copy"}
            </Button>
          ))}
        </div>
        <CodeBlock label="Or from a terminal" code={`nexus-develop coord export --project ${pj} --to <repo>/docs/project-memory --privacy private`} />
      </Card>
    </div>
  );
}
