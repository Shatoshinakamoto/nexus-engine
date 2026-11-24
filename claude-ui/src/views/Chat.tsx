/**
 * File: claude-ui/src/views/Chat.tsx
 * Purpose: Streaming chat through nexus-proxy with a per-turn context receipt (tokens before/after packing,
 *          execution mode, prefix hash) and a turn inspector (headers + packed prompt preview), conversation list,
 *          model picker, stop/retry, rename, delete and Markdown export (plan §5.4 Chat, ideas 1, 16, 44), and the
 *          Workspace drawer (components/WorkspacePanel.tsx, P22/P51) that adds files from an attached folder.
 * Inputs: the person's text (untrusted, capped in lib/chat.ts), model output (untrusted).
 * Security: model output is rendered by lib/markdown.tsx as React nodes only (CWE-79); links open through the
 *          shell allow-list; deleting a conversation asks first; nothing is sent anywhere except the local proxy.
 */

import { useEffect, useMemo, useRef, useState } from "react";
import { Icon } from "../components/Icon";
import { Badge, Button, CodeBlock, Dialog, Drawer, EmptyState, Input, KeyValues, Select, Tabs, fmtDuration, fmtNumber, fmtRelative } from "../components/ui";
import { asLoad, useBridge } from "../lib/bridge-context";
import { activeStream, conversationMarkdown, deleteConversation, newConversation, renameConversation, retryLast, sendMessage, setConversationModel } from "../lib/chat";
import { Markdown } from "../lib/markdown";
import { setState, toast, useApp, useAsync, type ChatTurn } from "../lib/store";
import { WorkspacePanel } from "../components/WorkspacePanel";

function ReceiptChips({ turn, onInspect }: { turn: ChatTurn; onInspect: () => void }) {
  const r = turn.receipt;
  if (!r) return null;
  const delta = r.originalTokens !== null && r.packedTokens !== null ? r.packedTokens - r.originalTokens : null;
  return (
    <div className="receipt" aria-label="What NEXUS did with this request">
      {r.originalTokens !== null && r.packedTokens !== null ? (
        delta !== null && delta <= 0 ? (
          <Badge tone="ok" icon="sparkles">
            {fmtNumber(r.originalTokens)} → {fmtNumber(r.packedTokens)} tokens ({r.savedPercent ?? 0}% saved)
          </Badge>
        ) : (
          <Badge tone="neutral" icon="info">
            {fmtNumber(r.originalTokens)} → {fmtNumber(r.packedTokens)} tokens (+{fmtNumber(delta)} engine prefix)
          </Badge>
        )
      ) : null}
      {r.executionMode ? <Badge tone={r.executionMode === "mock" ? "warn" : "info"}>{r.executionMode === "mock" ? "Mock upstream" : r.executionMode}</Badge> : null}
      {turn.stats?.totalMs ? <Badge>{fmtDuration(turn.stats.totalMs)}</Badge> : null}
      {turn.stats?.completionTokens ? <Badge>{fmtNumber(turn.stats.completionTokens)} output tokens</Badge> : null}
      <Button size="sm" variant="ghost" icon="search" onClick={onInspect}>
        Inspect
      </Button>
    </div>
  );
}

function Inspector({ turn, prompt, onClose }: { turn: ChatTurn | null; prompt: string; onClose: () => void }) {
  const bridge = useBridge();
  const [tab, setTab] = useState<"receipt" | "packed">("receipt");
  const preview = useAsync(
    () => (turn ? asLoad(bridge.proxy.call<{ sections?: Record<string, string>; original_tokens?: number; packed_tokens?: number }>("packerPreview", { messages: [{ role: "user", content: prompt }] })) : Promise.resolve({ ok: true as const, data: null })),
    [turn?.id],
  );
  return (
    <Drawer open={turn !== null} title="Turn inspector" onClose={onClose}>
      <Tabs value={tab} onChange={setTab} label="Inspector" tabs={[{ value: "receipt", label: "Receipt" }, { value: "packed", label: "Packed prompt" }]} />
      <div style={{ marginTop: 16 }} className="stack">
        {tab === "receipt" && turn ? (
          <>
            <KeyValues
              items={[
                ["Model", turn.model ?? "—"],
                ["Original tokens", fmtNumber(turn.receipt?.originalTokens)],
                ["Packed tokens", fmtNumber(turn.receipt?.packedTokens)],
                ["Tokens saved", fmtNumber(turn.receipt?.tokensSaved)],
                ["Execution mode", turn.receipt?.executionMode ?? "—"],
                ["Prefix hash", <span className="mono small">{turn.receipt?.prefixHash?.slice(0, 24) ?? "—"}</span>],
                ["Images deduplicated", fmtNumber(turn.receipt?.imagesDeduped)],
                ["Prompt tokens (model)", fmtNumber(turn.stats?.promptTokens)],
                ["Output tokens", fmtNumber(turn.stats?.completionTokens)],
                ["Total time", fmtDuration(turn.stats?.totalMs)],
              ]}
            />
            <div className="small muted">Raw response headers (only x-nexus-* are passed to this window):</div>
            <CodeBlock code={JSON.stringify(turn.headers ?? {}, null, 2)} label="Headers" />
          </>
        ) : null}
        {tab === "packed" ? (
          preview.loading ? (
            <div className="muted">Building preview…</div>
          ) : preview.error ? (
            <div className="callout danger">{preview.error}</div>
          ) : (
            <>
              <p className="small muted">A dry run of how the proxy would pack your last message right now. Nothing is sent to the model.</p>
              {Object.entries(preview.data?.sections ?? {}).map(([k, v]) => (
                <div key={k}>
                  <div className="small" style={{ fontWeight: 600, margin: "6px 0" }}>
                    {k.replace(/_/g, " ")}
                  </div>
                  <CodeBlock code={String(v)} label={k} />
                </div>
              ))}
            </>
          )
        ) : null}
      </div>
    </Drawer>
  );
}

function Message({ turn, onInspect, onRetry }: { turn: ChatTurn; onInspect: () => void; onRetry: () => void }) {
  const bridge = useBridge();
  const showReceipts = useApp((s) => s.config?.chat.showReceipts ?? true);
  const assistant = turn.role === "assistant";
  return (
    <article className={`msg ${turn.role}`} aria-label={assistant ? "Assistant" : "You"}>
      <div className="msg-avatar" aria-hidden="true">
        {assistant ? <Icon name="zap" size={15} /> : "You".slice(0, 1)}
      </div>
      <div className="msg-body">
        <div className="msg-role">
          {assistant ? turn.model ?? "Assistant" : "You"} <span className="muted small">{fmtRelative(turn.ts)}</span>
        </div>
        <div className="msg-content">
          {assistant ? (
            <>
              <Markdown text={turn.content} onLink={(url) => void bridge.app.openExternal(url)} />
              {turn.streaming ? <span className="cursor" aria-label="Writing" /> : null}
            </>
          ) : (
            <div style={{ whiteSpace: "pre-wrap" }}>{turn.content}</div>
          )}
          {turn.error ? (
            <div className="callout danger" style={{ marginTop: 8 }}>
              <div>
                {turn.error}{" "}
                <Button size="sm" icon="refresh" onClick={onRetry}>
                  Retry
                </Button>
              </div>
            </div>
          ) : null}
        </div>
        {assistant && showReceipts && !turn.streaming ? <ReceiptChips turn={turn} onInspect={onInspect} /> : null}
      </div>
    </article>
  );
}

export function ChatView() {
  const bridge = useBridge();
  const conversations = useApp((s) => s.conversations);
  const activeId = useApp((s) => s.activeConversation);
  const defaultModel = useApp((s) => s.config?.chat.defaultModel || "llama3.2");
  const temperature = useApp((s) => s.config?.chat.temperature ?? 0.7);
  const vaultAvailable = useApp((s) => s.vaultAvailable);
  const proxyState = useApp((s) => s.services.find((x) => x.id === "proxy")?.state);
  const [draft, setDraft] = useState("");
  const [filter, setFilter] = useState("");
  const [inspect, setInspect] = useState<ChatTurn | null>(null);
  const [renaming, setRenaming] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);
  const [workspaceOpen, setWorkspaceOpen] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);
  const textRef = useRef<HTMLTextAreaElement>(null);

  const conv = conversations.find((c) => c.id === activeId) ?? null;
  const streaming = conv ? conv.turns.some((t) => t.streaming) : false;

  const models = useAsync(async () => {
    const r = await bridge.proxy.call<{ models?: { name?: string }[] }>("tags");
    if (!r.ok) return { ok: false as const, error: r.error };
    return { ok: true as const, data: (r.data.models ?? []).map((m) => String(m.name ?? "")).filter(Boolean) };
  }, [proxyState]);

  const modelOptions = useMemo(() => {
    const names = new Set(models.data ?? []);
    if (conv?.model) names.add(conv.model);
    return [...names].map((n) => ({ value: n, label: n }));
  }, [models.data, conv?.model]);

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight });
  }, [conv?.turns.length, conv?.turns.at(-1)?.content.length]);

  useEffect(() => {
    textRef.current?.focus();
  }, [activeId]);

  const send = () => {
    const text = draft.trim();
    if (!text || streaming) return;
    const id = conv?.id ?? newConversation(modelOptions[0]?.value || defaultModel);
    setDraft("");
    void sendMessage(bridge, id, text, { temperature });
  };

  const stop = () => {
    if (!conv) return;
    const s = activeStream(conv.id);
    if (s) void bridge.chat.cancel(s);
  };

  const shown = conversations
    .filter((c) => c.title.toLowerCase().includes(filter.toLowerCase()))
    .sort((a, b) => Number(b.pinned) - Number(a.pinned) || b.updatedAt - a.updatedAt);

  const lastUserPrompt = conv ? [...conv.turns].reverse().find((t) => t.role === "user")?.content ?? "" : "";

  return (
    <div className="chat-layout">
      <aside className="chat-list" aria-label="Conversations">
        <div className="chat-list-head">
          <Input placeholder="Search chats" aria-label="Search chats" value={filter} onChange={(e) => setFilter(e.target.value)} />
          <Button icon="plus" label="New chat" onClick={() => newConversation(modelOptions[0]?.value || defaultModel)} />
        </div>
        {!vaultAvailable ? <div className="small muted" style={{ padding: "0 12px 8px" }}>History is kept in memory only (secure storage unavailable).</div> : null}
        <ul>
          {shown.length === 0 ? <li className="small muted" style={{ padding: 12 }}>No conversations yet.</li> : null}
          {shown.map((c) => (
            <li key={c.id}>
              <button type="button" aria-current={c.id === activeId} onClick={() => setState({ activeConversation: c.id })}>
                <span className="chat-title">
                  {c.pinned ? "★ " : ""}
                  {c.title}
                </span>
                <span className="small muted">
                  {c.model} · {fmtRelative(c.updatedAt)}
                </span>
              </button>
            </li>
          ))}
        </ul>
      </aside>

      <section className="chat-main" aria-label="Conversation">
        <div className="chat-toolbar">
          <Select
            aria-label="Model"
            style={{ width: 240 }}
            value={conv?.model ?? defaultModel}
            options={modelOptions.length ? modelOptions : [{ value: defaultModel, label: defaultModel }]}
            onChange={(e) => (conv ? setConversationModel(conv.id, e.target.value) : undefined)}
          />
          {models.error ? <Badge tone="warn">Models unavailable</Badge> : null}
          {proxyState !== "running" && proxyState !== "external" ? <Badge tone="danger">Proxy is not running</Badge> : null}
          <span style={{ flex: 1 }} />
          <Button size="sm" variant="ghost" icon="folder" label="Workspace: files from a folder" onClick={() => setWorkspaceOpen(true)} />
          {conv ? (
            <>
              <Button size="sm" variant="ghost" icon="edit" label="Rename" onClick={() => setRenaming(conv.title)} />
              <Button
                size="sm"
                variant="ghost"
                icon="copy"
                label="Copy as Markdown"
                onClick={() => void navigator.clipboard?.writeText(conversationMarkdown(conv)).then(() => toast("ok", "Conversation copied as Markdown"))}
              />
              <Button size="sm" variant="ghost" icon="trash" label="Delete chat" onClick={() => setConfirmDelete(conv.id)} />
            </>
          ) : null}
        </div>

        <Drawer open={workspaceOpen} title="Workspace" onClose={() => setWorkspaceOpen(false)}>
          <WorkspacePanel
            onInsert={(text) => {
              // The file text joins the draft; the 100,000-character composer cap still applies (lib/chat.ts).
              setDraft((d) => `${d}${d && !d.endsWith("\n") ? "\n" : ""}${text}`.slice(0, 100_000));
              setWorkspaceOpen(false);
              textRef.current?.focus();
            }}
          />
        </Drawer>

        <div className="chat-scroll" ref={scrollRef}>
          <div className="chat-thread">
            {!conv || conv.turns.length === 0 ? (
              <EmptyState icon="chat" title="Ask anything">
                Messages go through the NEXUS proxy on this computer. Under each reply you will see how many prompt tokens context packing saved.
              </EmptyState>
            ) : (
              conv.turns.map((t) => <Message key={t.id} turn={t} onInspect={() => setInspect(t)} onRetry={() => void retryLast(bridge, conv.id)} />)
            )}
          </div>
        </div>

        <div className="composer">
          <div className="composer-box">
            <textarea
              ref={textRef}
              aria-label="Message"
              placeholder="Message NEXUS…  (Enter to send, Shift+Enter for a new line)"
              value={draft}
              rows={2}
              maxLength={100_000}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  send();
                } else if (e.key === "Escape" && streaming) {
                  e.preventDefault();
                  stop();
                }
              }}
            />
            <div className="composer-row">
              <span className="small muted">Temperature {temperature}</span>
              <span style={{ flex: 1 }} />
              {streaming ? (
                <Button icon="stop" onClick={stop}>
                  Stop
                </Button>
              ) : (
                <Button variant="primary" icon="send" disabled={!draft.trim()} onClick={send}>
                  Send
                </Button>
              )}
            </div>
          </div>
        </div>
      </section>

      <Inspector turn={inspect} prompt={lastUserPrompt} onClose={() => setInspect(null)} />

      <Dialog
        open={renaming !== null}
        title="Rename chat"
        onClose={() => setRenaming(null)}
        footer={
          <>
            <Button onClick={() => setRenaming(null)}>Cancel</Button>
            <Button
              variant="primary"
              onClick={() => {
                if (conv && renaming !== null) renameConversation(bridge, conv.id, renaming);
                setRenaming(null);
              }}
            >
              Save
            </Button>
          </>
        }
      >
        <Input aria-label="Title" value={renaming ?? ""} maxLength={120} onChange={(e) => setRenaming(e.target.value)} />
      </Dialog>

      <Dialog
        open={confirmDelete !== null}
        title="Delete this chat?"
        onClose={() => setConfirmDelete(null)}
        footer={
          <>
            <Button onClick={() => setConfirmDelete(null)}>Keep it</Button>
            <Button
              variant="danger"
              icon="trash"
              onClick={() => {
                if (confirmDelete) deleteConversation(bridge, confirmDelete);
                setConfirmDelete(null);
              }}
            >
              Delete
            </Button>
          </>
        }
      >
        The conversation and its receipts are removed from this computer. This cannot be undone.
      </Dialog>
    </div>
  );
}
