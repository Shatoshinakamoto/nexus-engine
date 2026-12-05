/**
 * File: claude-ui/src/components/develop/DevelopThreads.tsx
 * Purpose: Develop › open chat (DEV-2), laid out like a Claude desktop chat: the conversation in the middle with a
 *          context meter and the "context shrank" notice, prompt cards while it is empty, and the chat's artifacts in
 *          a panel on the right (Claude's artifact pane). The project's chats and subthreads are in the rail
 *          (DevelopRail). Each finished reply's ```nexus-develop blocks are applied to the board as the model
 *          (lib/develop.ts), so the person can simply text the model "add a goal …" or "save that as an artifact".
 * Inputs: board threads, conversations in the app store, chat events (lib/chat.ts).
 * Security: replies are untrusted; only allow-listed actions are applied, with `as: "model"` so the shell enforces
 *          the model actor's limits (NIST AC-6, OWASP LLM01/LLM06 excessive agency). Text renders through the
 *          Markdown component, which never injects HTML (CWE-79).
 */

import { useEffect, useMemo, useRef, useState } from "react";
import type { DevThread, ThreadKind } from "../../bridge/develop-types";
import { boardSummary, contextState, developSystemPrompt, estimateTokens, parseDevelopBlocks, projectArtifacts, PROMPT_CARDS, type ThreadFocus } from "../../lib/develop";
import { sendMessage } from "../../lib/chat";
import { Markdown } from "../../lib/markdown";
import { getState, navigate, setState, toast, useApp } from "../../lib/store";
import { useBridge } from "../../lib/bridge-context";
import { Badge, Button, Callout, EmptyState, Meter, Select, TextArea } from "../ui";
import type { DevPanelProps } from "../../views/Develop";
import { ensureConversation } from "../../views/developConversation";
import { ArtifactTile, ArtifactViewer } from "./DevelopHome";
import { KIND_LABEL } from "./DevelopRail";

const STATUS_TONE = { active: "ok", waiting: "warn", done: "neutral", archived: "neutral" } as const;

function focusOf(kind: ThreadKind): ThreadFocus {
  return kind === "planning" || kind === "brainstorm" || kind === "research" || kind === "credits" ? kind : "chat";
}

export default function DevelopThreads({ board, projectId, act, selectedThread, openThread, startThread, pendingPrompt, clearPending }: DevPanelProps) {
  const bridge = useBridge();
  const conversations = useApp((s) => s.conversations);
  const defaultModel = useApp((s) => s.config?.chat.defaultModel) || "llama3.2";
  const thread = board.threads.find((t) => t.id === selectedThread) ?? null;
  const [text, setText] = useState("");
  const [lastApplied, setLastApplied] = useState<{ applied: string[]; skipped: string[] } | null>(null);
  const [openArtifact, setOpenArtifact] = useState<string | null>(null);
  const [panel, setPanel] = useState(true);
  const conv = thread?.conversationId ? (conversations.find((c) => c.id === thread.conversationId) ?? null) : null;
  const streamingTurns = useRef(new Set<string>());
  const artifacts = useMemo(() => (thread ? projectArtifacts(board, projectId, thread.id) : []), [board, projectId, thread]);
  const parent = thread?.parentId ? board.threads.find((t) => t.id === thread.parentId) : null;
  const children = thread ? board.threads.filter((t) => t.parentId === thread.id && t.status !== "archived") : [];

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

  // A chat started from the project home or a prompt card sends its first message once, when it opens.
  useEffect(() => {
    if (!thread || !pendingPrompt || pendingPrompt.threadId !== thread.id) return;
    clearPending();
    void send(pendingPrompt.text);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [thread?.id, pendingPrompt]);

  const ctx = thread ? contextState(thread.contextTokens, thread.contextLimit) : null;
  const shown = artifacts.find((n) => n.id === openArtifact) ?? null;

  if (!thread) {
    return (
      <EmptyState icon="chat" title="Open or start a chat">
        <p className="muted">Pick a chat in the rail, or start one with New chat. A planning chat turns what you type into goals, todos and roadmap steps on the board.</p>
      </EmptyState>
    );
  }

  const cards = PROMPT_CARDS[focusOf(thread.kind)];
  return (
    <div className={`dev-chatview${panel && (artifacts.length || shown) ? " with-panel" : ""}`}>
      <section className="dev-chatview-main" aria-label={`Chat: ${thread.title}`}>
        <header className="dev-chat-head">
          <div className="dev-chat-head-title">
            {parent ? (
              <button type="button" className="linklike small" onClick={() => openThread(parent.id)}>
                {parent.title}
              </button>
            ) : null}
            <h2 className="dev-tree-title">{thread.title}</h2>
            <span className="row small">
              <Badge tone={STATUS_TONE[thread.status]}>{KIND_LABEL[thread.kind]}</Badge>
              <span className="muted">{thread.model || defaultModel}</span>
            </span>
          </div>
          <div className="row">
            <Button
              size="sm"
              variant="ghost"
              aria-pressed={thread.starred}
              label={thread.starred ? "Unstar chat" : "Star chat"}
              onClick={() => void act("threadUpdate", { id: thread.id, starred: !thread.starred })}
            >
              {thread.starred ? "★" : "☆"}
            </Button>
            <Button size="sm" icon="users" onClick={() => void startThread("subagent", `Subagent of ${thread.title}`.slice(0, 200), thread.id)}>
              Subthread
            </Button>
            <Select
              aria-label="Chat status"
              value={thread.status}
              onChange={(e) => void act("threadUpdate", { id: thread.id, status: e.target.value })}
              options={["active", "waiting", "done", "archived"].map((s) => ({ value: s, label: s === "archived" ? "archive" : s }))}
            />
            {artifacts.length ? (
              <Button size="sm" variant="ghost" icon="panel" aria-pressed={panel} onClick={() => setPanel((v) => !v)}>
                Artifacts ({artifacts.length})
              </Button>
            ) : null}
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
        </header>
        {ctx ? (
          <div className="row small dev-context">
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
            This chat is longer than the model can see at once, so the oldest messages are left out of new requests.{" "}
            <Button
              size="sm"
              onClick={() => void send("Summarise this chat so far as one research note on the board (noteAdd, kind research), so nothing important is lost when old messages drop out.")}
            >
              Save a summary note
            </Button>
          </Callout>
        ) : ctx?.level === "near" ? (
          <Callout tone="info">This chat is near the model&apos;s context size; older messages will soon be left out of requests.</Callout>
        ) : null}
        {children.length ? (
          <div className="row small dev-subthreads">
            <span className="muted">Subthreads:</span>
            {children.map((c) => (
              <button key={c.id} type="button" className="linklike" onClick={() => openThread(c.id)}>
                {c.title}
              </button>
            ))}
          </div>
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
            <div className="dev-prompt-cards" role="list" aria-label="Suggested prompts">
              {cards.map((c) => (
                <div key={c.title} role="listitem">
                  <button type="button" className="dev-prompt-card" onClick={() => void send(c.prompt)}>
                    <strong>{c.title}</strong>
                    <span className="muted small">{c.prompt}</span>
                  </button>
                </div>
              ))}
            </div>
          )}
          {artifacts.length ? (
            <div className="dev-inline-artifacts">
              {artifacts.slice(0, 4).map((n) => (
                <ArtifactTile
                  key={n.id}
                  note={n}
                  active={n.id === shown?.id && panel}
                  onOpen={() => {
                    setOpenArtifact(n.id);
                    setPanel(true);
                  }}
                />
              ))}
            </div>
          ) : null}
        </div>
        {lastApplied ? (
          <Callout tone={lastApplied.skipped.length ? "warn" : "ok"} title="Board updated from the reply">
            {lastApplied.applied.length ? <div className="small">Applied: {lastApplied.applied.join(" · ")}</div> : null}
            {lastApplied.skipped.length ? <div className="small">Skipped: {lastApplied.skipped.join(" · ")}</div> : null}
          </Callout>
        ) : null}
        <form
          className="dev-composer"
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
            placeholder="Reply, or tell the model to update goals, todos, the roadmap or an artifact"
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                if (text.trim()) void send(text.trim());
              }
            }}
          />
          <div className="row dev-composer-bar">
            <span className="muted small">Replies can change the board; you approve and run checks yourself.</span>
            <Button type="submit" variant="primary" icon="send" disabled={!text.trim()}>
              Send
            </Button>
          </div>
        </form>
        {thread.summary ? (
          <details>
            <summary className="small">Saved summary</summary>
            <Markdown text={thread.summary} />
          </details>
        ) : null}
      </section>
      {panel && artifacts.length ? (
        <aside className="dev-chatview-panel" aria-label="Artifacts">
          <ArtifactViewer note={shown ?? artifacts[0]} onClose={() => setPanel(false)} />
          {artifacts.length > 1 ? (
            <div className="stack">
              {artifacts.map((n) => (
                <ArtifactTile key={n.id} note={n} active={n.id === (shown ?? artifacts[0]).id} onOpen={() => setOpenArtifact(n.id)} />
              ))}
            </div>
          ) : null}
        </aside>
      ) : null}
    </div>
  );
}

export type { DevThread, ThreadKind };
