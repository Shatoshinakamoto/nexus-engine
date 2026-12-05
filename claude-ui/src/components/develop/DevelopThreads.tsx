/**
 * File: claude-ui/src/components/develop/DevelopThreads.tsx
 * Purpose: Develop › Threads (DEV-2): Claude-desktop-projects-style layout. Left: the project's threads as a tree
 *          (chat, planning, brainstorm, research and credits threads, with subagent and swarm threads under their
 *          parent). Right: the open thread's chat with a context meter and the "context shrank" notice; each finished
 *          reply's ```nexus-develop blocks are applied to the board as the model (lib/develop.ts), so the person can
 *          simply text the model "add a goal …" or "start on the roadmap's next step".
 * Inputs: board threads, conversations in the app store, chat events (lib/chat.ts).
 * Security: replies are untrusted; only allow-listed actions are applied, with `as: "model"` so the shell enforces
 *          the model actor's limits (NIST AC-6, OWASP LLM01/LLM06 excessive agency). Text renders through the
 *          Markdown component, which never injects HTML (CWE-79).
 */

import { useEffect, useMemo, useRef, useState } from "react";
import type { DevThread, ThreadKind } from "../../bridge/develop-types";
import { boardSummary, contextState, developSystemPrompt, estimateTokens, parseDevelopBlocks, threadTree, type ThreadFocus, type ThreadNode } from "../../lib/develop";
import { sendMessage } from "../../lib/chat";
import { Markdown } from "../../lib/markdown";
import { getState, navigate, newId, setState, toast, useApp, type Conversation } from "../../lib/store";
import { useBridge } from "../../lib/bridge-context";
import { Badge, Button, Callout, Card, EmptyState, Field, Input, Meter, Select, TextArea } from "../ui";
import type { DevPanelProps } from "../../views/Develop";

const KIND_LABEL: Record<ThreadKind, string> = {
  chat: "Chat",
  planning: "Planning",
  brainstorm: "Brainstorm",
  research: "Research",
  credits: "Credits",
  subagent: "Subagent",
  swarm: "Swarm",
};

const STATUS_TONE = { active: "ok", waiting: "warn", done: "neutral", archived: "neutral" } as const;

/** Creates a conversation for a thread without leaving the Develop tab (lib/chat newConversation switches views). */
function ensureConversation(model: string): string {
  const id = newId("conv");
  const now = Date.now();
  const conv: Conversation = { id, title: "Develop thread", model, createdAt: now, updatedAt: now, pinned: false, turns: [] };
  setState((s) => ({ conversations: [conv, ...s.conversations] }));
  return id;
}

function focusOf(kind: ThreadKind): ThreadFocus {
  return kind === "planning" || kind === "brainstorm" || kind === "research" || kind === "credits" ? kind : "chat";
}

function Tree({ nodes, selected, onSelect, depth = 0 }: { nodes: ThreadNode[]; selected: string | null; onSelect: (id: string) => void; depth?: number }) {
  return (
    <ul className="dev-tree" role={depth === 0 ? "tree" : "group"} aria-label={depth === 0 ? "Threads" : undefined}>
      {nodes.map((n) => (
        <li key={n.thread.id} role="treeitem" aria-selected={selected === n.thread.id} aria-expanded={n.children.length ? true : undefined}>
          <button type="button" className={`dev-tree-row${selected === n.thread.id ? " active" : ""}`} style={{ paddingLeft: 8 + depth * 16 }} onClick={() => onSelect(n.thread.id)}>
            <Badge tone={STATUS_TONE[n.thread.status]}>{KIND_LABEL[n.thread.kind]}</Badge>
            <span className="dev-tree-title">{n.thread.title}</span>
          </button>
          {n.children.length ? <Tree nodes={n.children} selected={selected} onSelect={onSelect} depth={depth + 1} /> : null}
        </li>
      ))}
    </ul>
  );
}

export default function DevelopThreads({ board, projectId, act, selectedThread, openThread }: DevPanelProps) {
  const bridge = useBridge();
  const conversations = useApp((s) => s.conversations);
  const defaultModel = useApp((s) => s.config?.chat.defaultModel) || "llama3.2";
  const threads = useMemo(() => board.threads.filter((t) => t.projectId === projectId && t.status !== "archived"), [board, projectId]);
  const [showArchived, setShowArchived] = useState(false);
  const archived = board.threads.filter((t) => t.projectId === projectId && t.status === "archived");
  const tree = useMemo(() => threadTree(showArchived ? [...threads, ...archived] : threads), [threads, archived, showArchived]);
  const thread = board.threads.find((t) => t.id === selectedThread) ?? threads[0] ?? null;
  const [title, setTitle] = useState("");
  const [kind, setKind] = useState<ThreadKind>("planning");
  const [text, setText] = useState("");
  const [lastApplied, setLastApplied] = useState<{ applied: string[]; skipped: string[] } | null>(null);
  const conv = thread?.conversationId ? (conversations.find((c) => c.id === thread.conversationId) ?? null) : null;
  const streamingTurns = useRef(new Set<string>());

  const startThread = async (parentId: string | null, k: ThreadKind, t: string) => {
    const conversationId = ensureConversation(defaultModel);
    const r = await act("threadCreate", { projectId, title: t, kind: k, parentId, conversationId, model: defaultModel });
    const v = r.value as { id?: string } | undefined;
    if (r.ok && v?.id) openThread(v.id);
  };

  // Apply the board actions of each reply that finished while this thread was open (never re-applies old turns).
  useEffect(() => {
    if (!conv || !thread) return;
    const last = conv.turns[conv.turns.length - 1];
    if (!last || last.role !== "assistant") return;
    if (last.streaming) {
      streamingTurns.current.add(last.id);
      return;
    }
    if (!streamingTurns.current.has(last.id)) return;
    streamingTurns.current.delete(last.id);
    void (async () => {
      const parsed = parseDevelopBlocks(last.content);
      const applied: string[] = [];
      const skipped = [...parsed.skipped];
      for (const a of parsed.actions) {
        // SECURITY: applied as the model actor; the shell re-checks the action and its rights.
        const r = await bridge.develop.act(a.action, a.payload, "model");
        if (r.ok) {
          const note = (r.value as { note?: string } | undefined)?.note;
          applied.push(note ? `${a.action}: ${note}` : a.action);
        } else skipped.push(`${a.action}: ${r.error}`);
      }
      const tokens = estimateTokens(conv.turns.map((t) => t.content).join("\n"));
      await act("threadUpdate", { id: thread.id, contextTokens: tokens, ...(contextState(tokens, thread.contextLimit).level === "shrinking" && !thread.shrunkAt ? { shrunk: true } : {}) });
      if (applied.length || skipped.length) setLastApplied({ applied, skipped });
    })();
  }, [conv, thread, bridge, act]);

  const send = async (message: string) => {
    if (!thread) return;
    let convId = thread.conversationId;
    if (!convId || !getState().conversations.some((c) => c.id === convId)) {
      convId = ensureConversation(thread.model || defaultModel);
      await act("threadUpdate", { id: thread.id, conversationId: convId });
    }
    const system = developSystemPrompt(focusOf(thread.kind), boardSummary(board, projectId), projectId);
    setText("");
    setLastApplied(null);
    const id = await sendMessage(bridge, convId, message, { systemPrompt: system });
    if (!id) toast("danger", "The message was not sent", "Check that the proxy service is running (Home).");
  };

  const ctx = thread ? contextState(thread.contextTokens, thread.contextLimit) : null;

  return (
    <div className="dev-split">
      <Card
        title="Threads"
        className="dev-side"
        actions={
          <Button size="sm" variant="ghost" onClick={() => setShowArchived((v) => !v)}>
            {showArchived ? "Hide archived" : `Archived (${archived.length})`}
          </Button>
        }
      >
        <div className="stack">
          {tree.length ? <Tree nodes={tree} selected={thread?.id ?? null} onSelect={openThread} /> : <p className="muted small">No threads yet.</p>}
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              if (title.trim()) void startThread(null, kind, title.trim()).then(() => setTitle(""));
            }}
          >
            <Field label="New thread" htmlFor="dev-thread-title">
              <Input id="dev-thread-title" value={title} maxLength={200} placeholder="Plan the next release" onChange={(e) => setTitle(e.target.value)} />
            </Field>
            <div className="row">
              <Select
                aria-label="Thread kind"
                value={kind}
                onChange={(e) => setKind(e.target.value as ThreadKind)}
                options={(["planning", "chat", "brainstorm", "research", "credits"] as ThreadKind[]).map((k) => ({ value: k, label: KIND_LABEL[k] }))}
              />
              <Button type="submit" variant="primary" icon="plus" disabled={!title.trim()}>
                Start
              </Button>
            </div>
          </form>
        </div>
      </Card>
      <div className="dev-main stack">
        {!thread ? (
          <EmptyState icon="chat" title="Open or start a thread">
            <p className="muted">A planning thread turns what you type into goals, todos and roadmap steps on the board.</p>
          </EmptyState>
        ) : (
          <Card
            title={thread.title}
            subtitle={
              <span className="row small">
                <Badge tone={STATUS_TONE[thread.status]}>{KIND_LABEL[thread.kind]}</Badge>
                <span className="muted">{thread.model || defaultModel}</span>
              </span>
            }
            actions={
              <div className="row">
                <Button size="sm" icon="users" onClick={() => void startThread(thread.id, "subagent", `Subagent of ${thread.title}`.slice(0, 200))}>
                  Subagent
                </Button>
                <Select
                  aria-label="Thread status"
                  value={thread.status}
                  onChange={(e) => void act("threadUpdate", { id: thread.id, status: e.target.value })}
                  options={["active", "waiting", "done", "archived"].map((s) => ({ value: s, label: s }))}
                />
                {thread.conversationId ? (
                  <Button
                    size="sm"
                    variant="ghost"
                    icon="external"
                    onClick={() => {
                      setState({ activeConversation: thread.conversationId });
                      navigate("chat");
                    }}
                  >
                    Open in Chat
                  </Button>
                ) : null}
              </div>
            }
          >
            <div className="stack">
              {ctx ? (
                <div className="row small">
                  <span className="muted">Context</span>
                  <div style={{ flex: 1, minWidth: 120 }}>
                    <Meter value={Math.round(ctx.share * 100)} label="Context used" />
                  </div>
                  <span className="muted num">
                    {thread.contextTokens.toLocaleString()} / {(thread.contextLimit || 8192).toLocaleString()} tokens (estimate)
                  </span>
                </div>
              ) : null}
              {ctx?.level === "shrinking" || thread.shrunkAt ? (
                <Callout tone="warn" title="Context shrank">
                  This thread is longer than the model can see at once, so the oldest messages are left out of new requests.{" "}
                  <Button
                    size="sm"
                    onClick={() => void send("Summarise this thread so far as one research note on the board (noteAdd, kind research), so nothing important is lost when old messages drop out.")}
                  >
                    Save a summary note
                  </Button>
                </Callout>
              ) : ctx?.level === "near" ? (
                <Callout tone="info">This thread is near the model&apos;s context size; older messages will soon be left out of requests.</Callout>
              ) : null}
              <div className="dev-chat" aria-live="polite">
                {conv?.turns.length ? (
                  conv.turns.map((t) => (
                    <div key={t.id} className={`dev-turn ${t.role}`}>
                      <div className="muted small">{t.role === "user" ? "You" : t.model || "Model"}</div>
                      {t.error ? <Callout tone="danger">{t.error}</Callout> : <Markdown text={t.content || (t.streaming ? "…" : "")} />}
                    </div>
                  ))
                ) : (
                  <p className="muted small">Try: “Add a goal to ship the Develop tab with a checklist, and a check that runs the unit tests.” The model answers and the board updates itself.</p>
                )}
              </div>
              {lastApplied ? (
                <Callout tone={lastApplied.skipped.length ? "warn" : "ok"} title="Board updated from the reply">
                  {lastApplied.applied.length ? <div className="small">Applied: {lastApplied.applied.join(" · ")}</div> : null}
                  {lastApplied.skipped.length ? <div className="small">Skipped: {lastApplied.skipped.join(" · ")}</div> : null}
                </Callout>
              ) : null}
              <form
                className="stack"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (text.trim()) void send(text.trim());
                }}
              >
                <TextArea
                  aria-label="Message"
                  rows={3}
                  value={text}
                  maxLength={100000}
                  onChange={(e) => setText(e.target.value)}
                  placeholder="Ask the model, or tell it to update goals, todos and the roadmap"
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !e.shiftKey) {
                      e.preventDefault();
                      if (text.trim()) void send(text.trim());
                    }
                  }}
                />
                <div className="row">
                  <Button type="submit" variant="primary" icon="send" disabled={!text.trim()}>
                    Send
                  </Button>
                  <span className="muted small">Replies can change the board; you approve and run checks yourself.</span>
                </div>
              </form>
              {thread.summary ? (
                <details>
                  <summary className="small">Saved summary</summary>
                  <Markdown text={thread.summary} />
                </details>
              ) : null}
            </div>
          </Card>
        )}
      </div>
    </div>
  );
}

export type { DevThread };
