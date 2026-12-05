/**
 * File: claude-ui/src/components/develop/DevelopThreads.tsx
 * Purpose: Develop › open chat (DEV-2, DEV-13..DEV-16), laid out like a Claude desktop chat:
 *          - the conversation in the middle, prompt cards while it is empty, and the chat's artifacts in a pane on the
 *            right (Claude's artifact pane); the project's chats and subthreads are in the rail (DevelopRail);
 *          - a composer with an environment bar (Claude's composer footer): model, Ask / Plan / Auto mode (Claude Code
 *            permission modes), run settings (temperature and context size, like Google AI Studio's run settings),
 *            attached folders and knowledge, and a context indicator that opens the context window panel;
 *          - the context window panel (Claude Code's /context): what fills the window by part, what would be left
 *            out, and Compact (Claude Code's /compact): the model writes a summary, the chat continues from it in a
 *            fresh conversation, and the summary rides in the system prompt;
 *          - while a reply streams, the composer adds to it (NEXUS mid-prompt injection: interrupt now, add as
 *            context, or after the answer), and every message has Copy, Retry (last reply) and Edit & resend
 *            (ChatGPT's edit-and-branch, kept linear).
 *          In Auto mode each finished reply's ```nexus-develop blocks are applied as the model; in Plan mode they are
 *          listed for the person to apply; in Ask mode they are ignored.
 * Inputs: board threads, conversations in the app store, chat events (lib/chat.ts), proxy model list.
 * Security: replies are untrusted; only allow-listed actions are applied, always with `as: "model"` (also when the
 *          person presses Apply in Plan mode, so a click never widens what model text may do; NIST AC-6, OWASP
 *          LLM01/LLM06). Compaction replies are never parsed for actions. Text renders through the Markdown
 *          component, which never injects HTML (CWE-79). Temperature and context size come from fixed lists
 *          (CWE-20); added text is capped by lib/chat injectMessage and the shell (CWE-400).
 * Attribution: Claude desktop and Claude Code (context window, /compact, permission modes), Google AI Studio (run
 *          settings), ChatGPT (edit and resend). Ideas only; see CREDITS.md.
 */

import { useEffect, useMemo, useRef, useState } from "react";
import type { DevThread, ThreadKind } from "../../bridge/develop-types";
import {
  CHAT_MODE_HINT,
  CHAT_MODE_LABEL,
  chatSystemPrompt,
  COMPACT_PROMPT,
  contextBreakdown,
  describeAction,
  estimateTokens,
  parseDevelopBlocks,
  projectArtifacts,
  PROMPT_CARDS,
  type ChatMode,
  type ParsedAction,
  type ThreadFocus,
} from "../../lib/develop";
import { activeStream, injectMessage, persist, sendMessage, setConversationModel, type AddKind } from "../../lib/chat";
import { Markdown } from "../../lib/markdown";
import { getState, navigate, setState, toast, useApp, useAsync, type ChatTurn } from "../../lib/store";
import { useBridge } from "../../lib/bridge-context";
import { Badge, Button, Callout, Card, Drawer, EmptyState, Meter, Select, TextArea } from "../ui";
import { Icon } from "../Icon";
import type { DevPanelProps } from "../../views/Develop";
import { ensureConversation } from "../../views/developConversation";
import { ArtifactTile, ArtifactViewer } from "./DevelopHome";
import { KIND_LABEL } from "./DevelopRail";

const STATUS_TONE = { active: "ok", waiting: "warn", done: "neutral", archived: "neutral" } as const;

/** Allowed run settings (closed lists; CWE-20). */
const TEMPERATURES = [0, 0.2, 0.4, 0.7, 1.0, 1.3];
const CONTEXT_SIZES = [4096, 8192, 16384, 32768, 65536, 131072];

/** Per-chat UI choices kept for the session (not on the board: they change nothing a model could misuse). */
const modeOf = new Map<string, ChatMode>();
const tempOf = new Map<string, number>();

function focusOf(kind: ThreadKind): ThreadFocus {
  return kind === "planning" || kind === "brainstorm" || kind === "research" || kind === "credits" ? kind : "chat";
}

/** Keeps the first `n` turns of a conversation (Edit & resend, Retry). */
function truncateTurns(convId: string, n: number): void {
  setState((s) => ({ conversations: s.conversations.map((c) => (c.id === convId ? { ...c, turns: c.turns.slice(0, n), updatedAt: Date.now() } : c)) }));
}

function fmtK(n: number): string {
  return n >= 1000 ? `${(n / 1000).toFixed(n >= 10000 ? 0 : 1)}k` : String(n);
}

export default function DevelopThreads({ board, projectId, act, selectedThread, openThread, startThread, pendingPrompt, clearPending, workspaces }: DevPanelProps) {
  const bridge = useBridge();
  const conversations = useApp((s) => s.conversations);
  const defaultModel = useApp((s) => s.config?.chat.defaultModel) || "llama3.2";
  const defaultTemp = useApp((s) => s.config?.chat.temperature ?? 0.7);
  const proxyState = useApp((s) => s.services.find((x) => x.id === "proxy")?.state);
  const thread = board.threads.find((t) => t.id === selectedThread) ?? null;
  const project = board.projects.find((p) => p.id === projectId) ?? null;
  const [text, setText] = useState("");
  const [lastApplied, setLastApplied] = useState<{ applied: string[]; skipped: string[] } | null>(null);
  const [proposals, setProposals] = useState<{ turn: string; actions: ParsedAction[] } | null>(null);
  const [openArtifact, setOpenArtifact] = useState<string | null>(null);
  const [panel, setPanel] = useState(true);
  const [contextOpen, setContextOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [addKind, setAddKind] = useState<AddKind>("now");
  const [editFrom, setEditFrom] = useState<number | null>(null);
  const [mode, setModeState] = useState<ChatMode>(() => (thread ? (modeOf.get(thread.id) ?? "auto") : "auto"));
  const [temp, setTempState] = useState<number>(() => (thread ? (tempOf.get(thread.id) ?? defaultTemp) : defaultTemp));
  const compactingTurn = useRef<string | null>(null);
  const [compacting, setCompacting] = useState(false);
  const conv = thread?.conversationId ? (conversations.find((c) => c.id === thread.conversationId) ?? null) : null;
  const streamingTurns = useRef(new Set<string>());
  const artifacts = useMemo(() => (thread ? projectArtifacts(board, projectId, thread.id) : []), [board, projectId, thread]);
  const parent = thread?.parentId ? board.threads.find((t) => t.id === thread.parentId) : null;
  const children = thread ? board.threads.filter((t) => t.parentId === thread.id && t.status !== "archived") : [];
  const streaming = conv?.turns.some((t) => t.streaming) ?? false;
  const canAdd = streaming && !!conv && !!activeStream(conv.id) && !compacting;

  useEffect(() => {
    if (!thread) return;
    setModeState(modeOf.get(thread.id) ?? "auto");
    setTempState(tempOf.get(thread.id) ?? defaultTemp);
    setProposals(null);
    setLastApplied(null);
    setEditFrom(null);
  }, [thread?.id, defaultTemp]);

  const setMode = (m: ChatMode) => {
    if (thread) modeOf.set(thread.id, m);
    setModeState(m);
  };
  const setTemp = (v: number) => {
    if (thread) tempOf.set(thread.id, v);
    setTempState(v);
  };

  // Models the proxy serves, for the picker (same source as the Chat view).
  const models = useAsync(async () => {
    const r = await bridge.proxy.call<{ models?: { name?: string }[] }>("tags");
    if (!r.ok) return { ok: false as const, error: r.error };
    return { ok: true as const, data: (r.data.models ?? []).map((m) => String(m.name ?? "")).filter(Boolean) };
  }, [proxyState]);
  const currentModel = conv?.model || thread?.model || defaultModel;
  const modelOptions = useMemo(() => {
    const names = new Set(models.data ?? []);
    names.add(currentModel);
    return [...names].map((n) => ({ value: n, label: n }));
  }, [models.data, currentModel]);

  const sys = useMemo(() => (thread ? chatSystemPrompt(focusOf(thread.kind), mode, board, projectId, thread.summary) : null), [thread, mode, board, projectId]);
  const breakdown = useMemo(() => {
    if (!thread || !sys) return null;
    const lastStats = [...(conv?.turns ?? [])].reverse().find((t) => t.role === "assistant" && t.stats?.promptTokens)?.stats;
    return contextBreakdown({
      rulesChars: sys.rulesChars,
      instructions: project?.instructions ?? "",
      knowledge: project?.knowledge ?? [],
      boardChars: sys.boardChars,
      summaryChars: sys.summaryChars,
      messages: (conv?.turns ?? []).filter((t) => !t.error && t.content),
      limit: thread.contextLimit,
      measuredPrompt: lastStats ? (lastStats.promptTokens ?? 0) + (lastStats.completionTokens ?? 0) : null,
    });
  }, [thread, sys, conv, project]);

  /** Applies parsed actions as the model actor and reports what happened. */
  const applyActions = async (actions: ParsedAction[], skippedIn: string[] = []) => {
    const applied: string[] = [];
    const skipped = [...skippedIn];
    for (const a of actions) {
      // SECURITY: always the model actor, even when the person pressed Apply; the shell re-checks the action.
      const r = await bridge.develop.act(a.action, a.payload, "model");
      if (r.ok) {
        const note = (r.value as { note?: string } | undefined)?.note;
        applied.push(note ? `${a.action}: ${note}` : a.action);
      } else skipped.push(`${a.action}: ${r.error}`);
    }
    if (applied.length || skipped.length) setLastApplied({ applied, skipped });
  };

  // Handle each reply that finished while this chat was open (never re-handles old turns).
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
      if (compactingTurn.current === last.id) {
        // Compaction: keep the summary, continue in a fresh conversation (the old one stays in Chat history).
        compactingTurn.current = null;
        setCompacting(false);
        if (last.error || !last.content.trim()) {
          toast("danger", "Compact did not finish", last.error || "The model returned no summary.");
          return;
        }
        const summary = [thread.summary ? `Earlier: ${thread.summary.slice(0, 800)}` : "", last.content.trim()].filter(Boolean).join("\n\n").slice(0, 16000);
        const fresh = ensureConversation(conv.model || defaultModel);
        await act("threadUpdate", { id: thread.id, summary, conversationId: fresh, contextTokens: estimateTokens(summary) });
        toast("ok", "Context compacted", "The chat continues from a summary; the full history stays in Chat.");
        return;
      }
      if (mode === "auto") {
        const parsed = parseDevelopBlocks(last.content);
        await applyActions(parsed.actions, parsed.skipped);
      } else if (mode === "plan") {
        const parsed = parseDevelopBlocks(last.content);
        if (parsed.actions.length) setProposals({ turn: last.id, actions: parsed.actions });
      }
      const tokens = estimateTokens(conv.turns.map((t) => t.content).join("\n"));
      const level = breakdown?.level;
      await act("threadUpdate", { id: thread.id, contextTokens: tokens, ...(level === "shrinking" && !thread.shrunkAt ? { shrunk: true } : {}) });
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [conv, thread, bridge, act, mode]);

  const send = async (message: string, opts: { compact?: boolean } = {}) => {
    if (!thread || !sys) return;
    let convId = thread.conversationId;
    if (!convId || !getState().conversations.some((c) => c.id === convId)) {
      convId = ensureConversation(currentModel);
      await act("threadUpdate", { id: thread.id, conversationId: convId });
    }
    if (editFrom !== null && !opts.compact) {
      truncateTurns(convId, editFrom);
      setEditFrom(null);
    }
    setText("");
    setLastApplied(null);
    setProposals(null);
    if (opts.compact) setCompacting(true);
    const id = await sendMessage(bridge, convId, message, { systemPrompt: sys.prompt, temperature: temp });
    if (!id) {
      if (opts.compact) setCompacting(false);
      toast("danger", "The message was not sent", "Check that the proxy service is running (Home).");
      return;
    }
    persist(bridge);
    if (opts.compact) {
      const c = getState().conversations.find((x) => x.id === convId);
      compactingTurn.current = c?.turns[c.turns.length - 1]?.id ?? null;
    }
  };

  const addToAnswer = async (message: string) => {
    if (!conv) return;
    const err = await injectMessage(bridge, conv.id, message, addKind);
    if (err) toast("info", "Not added", err);
    else setText("");
  };

  const submit = () => {
    const t = text.trim();
    if (!t) return;
    if (canAdd) void addToAnswer(t);
    else if (!streaming) void send(t);
  };

  const retry = async () => {
    if (!conv) return;
    const lastUser = [...conv.turns]
      .map((t, i) => ({ t, i }))
      .reverse()
      .find((x) => x.t.role === "user");
    if (!lastUser) return;
    truncateTurns(conv.id, lastUser.i);
    await send(lastUser.t.content);
  };

  const editTurn = (t: ChatTurn, i: number) => {
    setText(t.content);
    setEditFrom(i);
  };

  // A chat started from the project home or a prompt card sends its first message once, when it opens.
  useEffect(() => {
    if (!thread || !pendingPrompt || pendingPrompt.threadId !== thread.id) return;
    clearPending();
    void send(pendingPrompt.text);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [thread?.id, pendingPrompt]);

  const shown = artifacts.find((n) => n.id === openArtifact) ?? null;

  if (!thread) {
    return (
      <EmptyState icon="chat" title="Open or start a chat">
        <p className="muted">Pick a chat in the rail, or start one with New chat. A planning chat turns what you type into goals, todos and roadmap steps on the board.</p>
      </EmptyState>
    );
  }

  const cards = PROMPT_CARDS[focusOf(thread.kind)];
  const lastAssistant = conv ? [...conv.turns].reverse().find((t) => t.role === "assistant") : undefined;
  const pct = breakdown ? Math.round(breakdown.share * 100) : 0;
  const attached = workspaces.length;
  const knowledgeCount = project?.knowledge?.length ?? 0;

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
              {thread.summary ? <Badge tone="info">Compacted</Badge> : null}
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
            <Button size="sm" variant="ghost" icon="users" onClick={() => void startThread("subagent", `Subagent of ${thread.title}`.slice(0, 200), thread.id)}>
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
                label="Open in Chat"
                onClick={() => {
                  setState({ activeConversation: thread.conversationId });
                  navigate("chat");
                }}
              />
            ) : null}
          </div>
        </header>
        {breakdown?.level === "shrinking" || thread.shrunkAt ? (
          <Callout tone="warn" title="Context shrank">
            {breakdown && breakdown.dropped > 0
              ? `The ${breakdown.dropped} oldest message${breakdown.dropped === 1 ? " is" : "s are"} left out of new requests. `
              : "This chat is close to what the model can see at once. "}
            <Button size="sm" disabled={streaming || compacting} onClick={() => void send(COMPACT_PROMPT, { compact: true })}>
              Compact now
            </Button>
          </Callout>
        ) : null}
        {thread.summary ? (
          <details className="dev-compacted">
            <summary className="small">
              <Icon name="layers" size={14} /> Earlier messages were compacted into a summary
            </summary>
            <Markdown text={thread.summary} />
          </details>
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
            conv.turns.map((t, i) => (
              <div key={t.id} className={`dev-turn ${t.role}${editFrom !== null && i >= editFrom ? " editing" : ""}`}>
                <div className="dev-turn-head muted small">
                  {t.role === "assistant" ? <span>{t.model || "Model"}</span> : <span className="sr-only">You</span>}
                  {!t.streaming ? (
                    <span className="dev-turn-actions">
                      <Button size="sm" variant="ghost" icon="copy" label="Copy" onClick={() => void navigator.clipboard?.writeText(t.content)} />
                      {t.role === "user" && !streaming ? <Button size="sm" variant="ghost" icon="edit" label="Edit and resend" onClick={() => editTurn(t, i)} /> : null}
                      {t.role === "assistant" && t.id === lastAssistant?.id && !streaming ? <Button size="sm" variant="ghost" icon="refresh" label="Retry" onClick={() => void retry()} /> : null}
                    </span>
                  ) : null}
                </div>
                {t.error ? <Callout tone="danger">{t.error}</Callout> : <Markdown text={t.content || (t.streaming ? "…" : "")} />}
                {t.stats?.completionTokens ? (
                  <div className="muted small num">
                    {t.stats.promptTokens ?? "?"} in · {t.stats.completionTokens} out{t.stats.totalMs ? ` · ${(t.stats.totalMs / 1000).toFixed(1)} s` : ""}
                  </div>
                ) : null}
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
        {proposals ? (
          <Card className="dev-proposals" title={`Proposed board changes (${proposals.actions.length})`} subtitle="Plan mode: nothing changed yet. Applied changes keep the model's limited rights.">
            <ul className="plain-list">
              {proposals.actions.map((a, i) => (
                <li key={i} className="row small">
                  <code className="dev-tree-title">{describeAction(a)}</code>
                  <Button
                    size="sm"
                    onClick={() => {
                      void applyActions([a]);
                      setProposals((p) => (p && p.actions.length > 1 ? { ...p, actions: p.actions.filter((_, j) => j !== i) } : null));
                    }}
                  >
                    Apply
                  </Button>
                </li>
              ))}
            </ul>
            <div className="row">
              <Button
                size="sm"
                variant="primary"
                onClick={() => {
                  void applyActions(proposals.actions);
                  setProposals(null);
                }}
              >
                Apply all
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setProposals(null)}>
                Dismiss
              </Button>
            </div>
          </Card>
        ) : null}
        {lastApplied ? (
          <Callout tone={lastApplied.skipped.length ? "warn" : "ok"} title="Board updated from the reply">
            {lastApplied.applied.length ? <div className="small">Applied: {lastApplied.applied.join(" · ")}</div> : null}
            {lastApplied.skipped.length ? <div className="small">Skipped: {lastApplied.skipped.join(" · ")}</div> : null}
          </Callout>
        ) : null}
        <form
          className={`dev-composer${canAdd ? " adding" : ""}`}
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          {editFrom !== null ? (
            <div className="row small dev-editing">
              <span>Editing a sent message: sending replaces it and everything after it.</span>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  setEditFrom(null);
                  setText("");
                }}
              >
                Cancel
              </Button>
            </div>
          ) : null}
          <TextArea
            aria-label="Message"
            rows={3}
            value={text}
            maxLength={100000}
            onChange={(e) => setText(e.target.value)}
            placeholder={canAdd ? "Add to the answer while it is being written…" : "Reply, or tell the model to update goals, todos, the roadmap or an artifact"}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                submit();
              }
            }}
          />
          <div className="dev-envbar" role="group" aria-label="Chat environment">
            <Select
              aria-label="Model"
              className="dev-env-model"
              value={currentModel}
              options={modelOptions}
              onChange={(e) => {
                if (conv) setConversationModel(conv.id, e.target.value);
                void act("threadUpdate", { id: thread.id, model: e.target.value });
              }}
            />
            <div className="dev-env-modes" role="radiogroup" aria-label="Mode">
              {(["ask", "plan", "auto"] as ChatMode[]).map((m) => (
                <button key={m} type="button" role="radio" aria-checked={mode === m} title={CHAT_MODE_HINT[m]} className={`dev-env-mode${mode === m ? " on" : ""}`} onClick={() => setMode(m)}>
                  {CHAT_MODE_LABEL[m]}
                </button>
              ))}
            </div>
            <Button size="sm" variant="ghost" icon="settings" aria-expanded={settingsOpen} onClick={() => setSettingsOpen((v) => !v)}>
              {`T ${temp}`}
            </Button>
            <span className="dev-env-chip" title={attached ? `${attached} folder${attached === 1 ? "" : "s"} attached this session` : "No folder attached (Checks › attach)"}>
              <Icon name="folder" size={13} /> {attached}
            </span>
            <span className="dev-env-chip" title={`${knowledgeCount} knowledge entr${knowledgeCount === 1 ? "y" : "ies"} in the project`}>
              <Icon name="book" size={13} /> {knowledgeCount}
            </span>
            <span style={{ flex: 1 }} />
            {breakdown ? (
              <button
                type="button"
                className={`dev-env-context level-${breakdown.level}`}
                aria-label={`Context ${pct}% used. Open the context window`}
                onClick={() => setContextOpen(true)}
                title="Context window"
              >
                <span className="dev-ring" style={{ ["--p" as string]: `${pct}` }} aria-hidden="true" />
                {pct}%
              </button>
            ) : null}
            {canAdd ? (
              <>
                <Select
                  aria-label="How to add"
                  value={addKind}
                  onChange={(e) => setAddKind(e.target.value as AddKind)}
                  options={[
                    { value: "now", label: "Interrupt now" },
                    { value: "context", label: "Add as context" },
                    { value: "after", label: "After this answer" },
                  ]}
                />
                <Button type="submit" variant="primary" icon="plus" disabled={!text.trim()}>
                  Add
                </Button>
              </>
            ) : (
              <Button type="submit" variant="primary" icon="send" disabled={!text.trim() || streaming} label={editFrom !== null ? "Resend" : "Send"} />
            )}
          </div>
          {settingsOpen ? (
            <div className="dev-runsettings" aria-label="Run settings">
              <label className="row small">
                <span>Temperature</span>
                <Select aria-label="Temperature" value={String(temp)} options={TEMPERATURES.map((v) => ({ value: String(v), label: String(v) }))} onChange={(e) => setTemp(Number(e.target.value))} />
              </label>
              <label className="row small">
                <span>Context size</span>
                <Select
                  aria-label="Context size"
                  value={String(thread.contextLimit || 8192)}
                  options={CONTEXT_SIZES.map((v) => ({ value: String(v), label: `${fmtK(v)} tokens` }))}
                  onChange={(e) => void act("threadUpdate", { id: thread.id, contextLimit: Number(e.target.value) })}
                />
              </label>
              <span className="muted small">{CHAT_MODE_HINT[mode]}</span>
            </div>
          ) : null}
        </form>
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
      <Drawer open={contextOpen} title="Context window" onClose={() => setContextOpen(false)}>
        {breakdown ? (
          <div className="stack">
            <p className="small">
              <strong className="num">
                {fmtK(breakdown.used)} / {fmtK(breakdown.limit)}
              </strong>{" "}
              tokens used ({pct}%){breakdown.measured ? ", measured by the runtime for the last request" : ", estimated"}.
            </p>
            <div className="dev-ctxbar" role="img" aria-label={`Context: ${breakdown.parts.map((p) => `${p.label} ${p.tokens}`).join(", ")}`}>
              {breakdown.parts
                .filter((p) => p.tokens > 0)
                .map((p) => (
                  <span key={p.key} className={`dev-ctxbar-part part-${p.key}`} style={{ flexGrow: p.tokens }} title={`${p.label}: ${p.tokens}`} />
                ))}
            </div>
            <ul className="plain-list dev-ctxlist">
              {breakdown.parts.map((p) => (
                <li key={p.key} className="row small">
                  <span className={`dev-ctxdot part-${p.key}`} aria-hidden="true" />
                  <span style={{ flex: 1 }}>{p.label}</span>
                  <span className="num">{p.tokens.toLocaleString()}</span>
                  <span className="muted num" style={{ width: 44, textAlign: "right" }}>
                    {Math.round((p.tokens / breakdown.limit) * 100)}%
                  </span>
                </li>
              ))}
            </ul>
            {breakdown.dropped ? <Callout tone="warn">{`${breakdown.dropped} older message${breakdown.dropped === 1 ? "" : "s"} no longer fit and are left out of the next request.`}</Callout> : null}
            <Meter value={pct} label="Context used" />
            <p className="muted small">
              Compact asks the model for a summary, then continues this chat from it in a fresh conversation. The board, project instructions and knowledge are always sent again, so goals and notes
              are never lost; the full history stays in Chat.
            </p>
            <div className="row">
              <Button
                variant="primary"
                icon="layers"
                disabled={streaming || compacting || !conv?.turns.length}
                onClick={() => {
                  setContextOpen(false);
                  void send(COMPACT_PROMPT, { compact: true });
                }}
              >
                {compacting ? "Compacting…" : "Compact now"}
              </Button>
              <Select
                aria-label="Context size"
                value={String(thread.contextLimit || 8192)}
                options={CONTEXT_SIZES.map((v) => ({ value: String(v), label: `${fmtK(v)} tokens` }))}
                onChange={(e) => void act("threadUpdate", { id: thread.id, contextLimit: Number(e.target.value) })}
              />
            </div>
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}

export type { DevThread, ThreadKind };
