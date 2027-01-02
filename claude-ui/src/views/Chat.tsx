/**
 * File: claude-ui/src/views/Chat.tsx
 * Purpose: Streaming chat through nexus-proxy with a per-turn context receipt (tokens before/after packing,
 *          execution mode, prefix hash) and a turn inspector (headers + packed prompt preview), conversation list,
 *          model picker, stop/retry, rename, delete and Markdown export (plan §5.4 Chat, ideas 1, 16, 44), and the
 *          Workspace drawer (components/WorkspacePanel.tsx, P22/P51) that adds files from an attached folder, and the
 *          "Answer from a document" drawer (components/DocumentAnswer.tsx, SWP-C7) that sweeps a document with a
 *          native runtime model instead of one-shot chat. NTI-35/NTI-66 (lib/chatPlus.ts, components/ChatPlus.tsx):
 *          branch at a message, edit and continue, per-message speed stats, presets, two-model split view and
 *          blind compare.
 * Inputs: the person's text (untrusted, capped in lib/chat.ts), model output (untrusted).
 * Security: model output is rendered by lib/markdown.tsx as React nodes only (CWE-79); links open through the
 *          shell allow-list; deleting a conversation asks first; nothing is sent anywhere except the local proxy.
 */

import { memo, useEffect, useMemo, useRef, useState } from "react";
import { Icon } from "../components/Icon";
import { Badge, Button, CodeBlock, Dialog, Drawer, EmptyState, Field, Input, KeyValues, Select, Sparkline, Tabs, TextArea, fmtDuration, fmtNumber, fmtRelative } from "../components/ui";
import { NumberInput } from "../components/pickers";
import { ProjectBar } from "../components/ChatProjects";
import { moveChat, projectOf, projectText } from "../lib/chatProjects";
import { TEMPERATURES, TOP_PS } from "../lib/pickers";
import { asLoad, useBridge } from "../lib/bridge-context";
import { DocumentAnswer } from "../components/DocumentAnswer";
import { splitThinking } from "../lib/develop";
import { keepWarmEnabled } from "../lib/layoutPrefs";
import { nxdbChoices, nxdbPickerOptions, activeStream, appendDocumentAnswer, canUndo, conversationMarkdown, deleteConversation, initialChatModel, injectMessage, KEEP_GOING_TOKENS, keepGoing, newConversation, queuedFollowUps, renameConversation, retryLast, sendMessage, setConversationModel, undoLastMessage, warmModel, type AddKind, askAndWait } from "../lib/chat";
import { addonsFor, readAddons } from "../lib/chatAddons";
import { findLoaded, parseLoaded } from "../lib/loadedModels";
import { chatSettings, DEFAULT_TOP_P, savedFor, settingsChips } from "../lib/hubModels";
import { Markdown } from "../lib/markdown";
import { coverage, HIGHLIGHT_TEXT, segments, type EpiSpan } from "../lib/confidence";
import { getState, setState, toast, useApp, useAsync, type ChatTurn } from "../lib/store";
import { canRecord } from "../lib/voice";
import { useDictation, useReadAloud, useTalk } from "../lib/useVoice";
import type { TalkStep } from "../lib/talk";
import { MAX_IMAGES_PER_MESSAGE, toPngAttachment, type AttachedImage } from "../lib/images";
import { WorkspacePanel } from "../components/WorkspacePanel";
import { DirectLoadQuick, isDirectFormat } from "../components/DirectLoad";
import { BlindCompare, PresetsPanel, SplitChat } from "../components/ChatPlus";
import { branchConversation, editAndContinue, goBackTo, isLocalModel, laterTurns, listableConversations, openSplit, putBack, turnStatsText, writers, type EarlierChat } from "../lib/chatPlus";

const VISION_RE = /vision|\bvl\b|llava|minicpm|pixtral|gemma-?3|gemma3|qwen2\.5-vl|qwen3-?vl|moondream|mmproj/i;
const QUICK_MODES = [
  { value: "standard_proxy", label: "Standard" },
  { value: "native_nexus", label: "Native" },
  { value: "mamba_hybrid", label: "Mamba" },
  { value: "fourth_mode", label: "Fourth" },
] as const;
const QUICK_TIERS = ["low", "medium", "high", "ultra"] as const;

/**
 * NXDB-PC-26: a reply's <think> part folded (as in Develop), then the answer. The model's raw thinking was shown
 * inline before. Security: thinking is shown as plain text (no Markdown, no links); the answer renders as before.
 */
function ThinkingAndAnswer({ turn }: { turn: ChatTurn }) {
  const bridge = useBridge();
  const { thinking, answer } = splitThinking(turn.content);
  return (
    <>
      {thinking ? (
        <details className="thinking">
          <summary className="small muted">{turn.streaming && !answer ? "Thinking…" : "Thinking"}</summary>
          <div className="small muted" style={{ whiteSpace: "pre-wrap" }}>{thinking}</div>
        </details>
      ) : null}
      <Markdown
        text={answer}
        onLink={(url) => void bridge.app.openExternal(url)}
        // NTI-89: code blocks of a finished answer can run in the sandbox after the native dialog's "Run".
        onRunCode={turn.streaming ? undefined : (lang, code) => bridge.code.run(lang, code)}
      />
    </>
  );
}

/** NXDB-PC-26: says that a reply stopped at its token limit, and when nothing but thinking came out. */
function LimitNote({ turn }: { turn: ChatTurn }) {
  const { thinking, answer } = splitThinking(turn.content);
  const tokens = turn.stats?.completionTokens ? ` (${fmtNumber(turn.stats.completionTokens)} tokens)` : "";
  const text = thinking && !answer.trim()
    ? `Stopped at the reply limit${tokens} while still thinking, so there is no answer. Ask again, or ask for a shorter answer.`
    : `Stopped at the reply limit${tokens}; the answer may be cut off.`;
  return <div className="callout warn small" style={{ marginTop: 6 }}>{text}</div>;
}

/**
 * NXDB-PC-26: the sources an NXDB store gave this reply, numbered as the reply cites them (`[n]`). Security: labels
 * come cleaned from the shell and are shown as text only, never as links or HTML (CWE-79).
 */
function NxdbSourceList({ nxdb }: { nxdb: NonNullable<ChatTurn["nxdb"]> }) {
  if (nxdb.skipped)
    return (
      <div className="callout warn small" style={{ marginTop: 6 }}>{`Store ${nxdb.store} could not be used (${nxdb.skipped.replace(/_/g, " ")}), so this answer has no store context. Check it in Model Workshop › NXDB stores.`}</div>
    );
  if (nxdb.sources.length === 0) return <div className="small muted" style={{ marginTop: 6 }}>{`Store ${nxdb.store}: nothing matched this question, so no context was added.`}</div>;
  return (
    <div className="small" style={{ marginTop: 6 }} aria-label="Sources">
      <div className="muted">{`Sources from store ${nxdb.store}`}</div>
      <ol style={{ margin: "2px 0 0", paddingLeft: 0, listStyle: "none" }}>
        {nxdb.sources.map((s) => (
          <li key={s.n} style={{ overflowWrap: "anywhere" }}>{`[${s.n}] ${s.label}`}</li>
        ))}
      </ol>
    </div>
  );
}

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

function PipelineFlowSvg({ turn }: { turn: ChatTurn }) {
  const stages = [
    { label: "1. Ingress", sub: turn.receipt?.originalTokens ? `${fmtNumber(turn.receipt.originalTokens)} tok` : "Prompt" },
    { label: "2. Packer", sub: turn.receipt?.packedTokens ? `${fmtNumber(turn.receipt.packedTokens)} tok` : "Memory" },
    { label: "3. Router", sub: "ToolCards" },
    { label: "4. Airlock", sub: turn.receipt?.imagesDeduped ? `${turn.receipt.imagesDeduped} dedup` : "Scrub" },
    { label: "5. Model", sub: turn.receipt?.executionMode ?? "Local" },
  ];
  return (
    <svg viewBox="0 0 560 92" width="100%" height={92} role="img" aria-label="Five-stage NEXUS pipeline flow">
      {stages.map((st, idx) => {
        const x = 6 + idx * 112;
        return (
          <g key={st.label}>
            {idx > 0 ? <line x1={x - 14} y1={42} x2={x} y2={42} stroke="var(--accent)" strokeWidth={2} /> : null}
            <rect x={x} y={12} width={96} height={60} rx={8} fill="var(--surface-2)" stroke="var(--accent)" strokeWidth={1.5} />
            <text x={x + 48} y={36} textAnchor="middle" fontSize={11} fontWeight={600} fill="currentColor">
              {st.label}
            </text>
            <text x={x + 48} y={55} textAnchor="middle" fontSize={10} fill="var(--text-3)">
              {st.sub}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

function Inspector({ turn, prompt, savingsSeries, onClose }: { turn: ChatTurn | null; prompt: string; savingsSeries: number[]; onClose: () => void }) {
  const bridge = useBridge();
  const [tab, setTab] = useState<"receipt" | "packed" | "pipeline">("receipt");
  const preview = useAsync(
    () => (turn ? asLoad(bridge.proxy.call<{ sections?: Record<string, string>; original_tokens?: number; packed_tokens?: number }>("packerPreview", { messages: [{ role: "user", content: prompt }] })) : Promise.resolve({ ok: true as const, data: null })),
    [turn?.id],
  );
  return (
    <Drawer open={turn !== null} title="Turn inspector" onClose={onClose}>
      <Tabs value={tab} onChange={setTab} label="Inspector" tabs={[{ value: "receipt", label: "Receipt" }, { value: "packed", label: "Packed prompt" }, { value: "pipeline", label: "5-Stage pipeline" }]} />
      <div style={{ marginTop: 16 }} className="stack">
        {tab === "receipt" && turn ? (
          <>
            <KeyValues
              items={[
                ["Requested model", turn.model ?? "—"],
                // NSR-17: what the proxy says really answered, and which backend it was.
                ["Served model", turn.servedModel ?? "— (not reported)"],
                ["Answered by", turn.upstream ?? "— (not reported)"],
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
        {tab === "pipeline" && turn ? (
          <div className="stack">
            <div className="small muted">Request lifecycle through the local proxy:</div>
            <PipelineFlowSvg turn={turn} />
            {savingsSeries.length >= 2 ? (
              <div>
                <div className="small" style={{ fontWeight: 600, marginBottom: 6 }}>
                  Conversation tokens saved per turn
                </div>
                <Sparkline values={savingsSeries} label="Tokens saved per turn" />
              </div>
            ) : null}
          </div>
        ) : null}
      </div>
    </Drawer>
  );
}

type MessageProps = {
  turn: ChatTurn;
  isLatestAssistant: boolean;
  onInspect: () => void;
  onRetry: () => void;
  onRegenerate: () => void;
  /** NTI-35: start a new chat from this message. */
  onBranch?: () => void;
  /** NTI-35: edit this message and continue from it. */
  onEdit?: () => void;
  /** UIX-22: remove what comes after this message; absent on the last one. */
  onGoBack?: () => void;
  /** UIX-39: read this answer aloud, or stop. */
  reading?: boolean;
  onRead?: () => void;
};

/**
 * LAT-D1 (latency plan): a finished message re-renders only when its own turn object or its "latest reply" flag
 * changes. Turns are updated immutably (`patchTurn` keeps every other turn object as it was), so while a reply
 * streams, earlier messages are no longer re-rendered and their Markdown is no longer parsed again on every token.
 * The callbacks are left out of the comparison on purpose: they are re-created on each parent render but only
 * close over this turn and the conversation id, both of which are covered (a different conversation means
 * different turn ids, so different components).
 */
// PC finding MM-4 (2026-12-13): `onEdit` is undefined while a reply streams and set once it ends, so whether it is
// present must re-render the row, or "Edit and resend" stays missing until the chat is reopened. The callbacks
// themselves are new on every render and are compared only by presence.
const MemoMessage = memo(
  Message,
  (a: MessageProps, b: MessageProps) => a.turn === b.turn && a.isLatestAssistant === b.isLatestAssistant && !a.onEdit === !b.onEdit && !a.onGoBack === !b.onGoBack && a.reading === b.reading,
);

/**
 * CAP-358: a reply with confidence colours from the native runtime, shown as plain text in coloured runs with a legend.
 * Colour is never the only cue (WCAG 1.4.1): yellow runs have a dotted underline, red runs a wavy one, and every run
 * has a tooltip and screen-reader text naming what its colour means.
 * Security: text goes through React as text nodes only (no HTML, CWE-79); spans were validated by the shell and again
 * by lib/confidence.ts.
 */
function ConfidenceText({ text, spans }: { text: string; spans: EpiSpan[] }) {
  const segs = segments(text, spans);
  const cov = coverage(text, spans);
  return (
    <>
      <div className="confidence-text" style={{ whiteSpace: "pre-wrap" }}>
        {segs.map((s, i) =>
          s.highlight ? (
            <span key={i} className={`conf conf-${s.highlight}`} title={HIGHLIGHT_TEXT[s.highlight]} data-confidence={s.highlight}>
              {s.text}
            </span>
          ) : (
            <span key={i}>{s.text}</span>
          ),
        )}
      </div>
      <div className="confidence-legend small muted" aria-label="Confidence colours">
        <span className="conf conf-green">copied {cov.green}%</span> · <span className="conf conf-yellow">inferred {cov.yellow}%</span> ·{" "}
        <span className="conf conf-red">speculative {cov.red}%</span>
      </div>
    </>
  );
}

function Message({ turn, isLatestAssistant, onInspect, onRetry, onRegenerate, onBranch, onEdit, onGoBack, reading, onRead }: MessageProps) {
  const showReceipts = useApp((s) => s.config?.chat.showReceipts ?? true);
  const assistant = turn.role === "assistant";
  return (
    <article className={`msg ${turn.role}`} aria-label={assistant ? "Assistant" : "You"}>
      <div className="msg-avatar" aria-hidden="true">
        {assistant ? <Icon name="zap" size={15} /> : "You".slice(0, 1)}
      </div>
      <div className="msg-body">
        <div className="msg-role">
          {assistant ? turn.servedModel ?? turn.model ?? "Assistant" : "You"}{" "}
          {/* NSR-17: say so when the answer came from another model than the one asked for, or from the demo backend. */}
          {assistant && turn.servedModel && turn.model && turn.servedModel !== turn.model ? <span className="muted small">(asked for {turn.model}) </span> : null}
          {assistant && turn.upstream === "mock" ? <Badge tone="warn">demo reply</Badge> : null}{" "}
          {/* UIX-22: an answer the person changed is no longer only the model's words. */}
          {assistant && turn.editedAt ? <Badge tone="info">changed by you</Badge> : null}{" "}
          <span className="muted small">{fmtRelative(turn.ts)}</span>
        </div>
        <div className="msg-content">
          {assistant ? (
            <>
              {turn.epistemic?.length ? (
                <ConfidenceText text={turn.content} spans={turn.epistemic} />
              ) : (
                <ThinkingAndAnswer turn={turn} />
              )}
              {turn.streaming ? <span className="cursor" aria-label="Writing" /> : null}
              {turn.cutAtLimit && !turn.streaming ? <LimitNote turn={turn} /> : null}
              {turn.nxdb && !turn.streaming ? <NxdbSourceList nxdb={turn.nxdb} /> : null}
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
        {assistant && showReceipts && !turn.streaming ? (
          <div className="row" style={{ gap: 6, flexWrap: "wrap", alignItems: "center" }}>
            <ReceiptChips turn={turn} onInspect={onInspect} />
            {isLatestAssistant && !turn.error ? (
              <Button size="sm" variant="ghost" icon="refresh" onClick={onRegenerate}>
                Regenerate
              </Button>
            ) : null}
            {/* NTI-35: speed per answer (tokens per second from the shell's own stats). */}
            {turnStatsText(turn.stats) ? <span className="small muted">{turnStatsText(turn.stats)}</span> : null}
          </div>
        ) : null}
        {!turn.streaming && (onBranch || onEdit) ? (
          <div className="row msg-actions" style={{ gap: 4 }}>
            {onEdit ? (
              <Button size="sm" variant="ghost" icon="edit" onClick={onEdit}>
                {assistant ? "Edit" : "Edit and resend"}
              </Button>
            ) : null}
            {onBranch ? (
              <Button size="sm" variant="ghost" icon="flow" onClick={onBranch}>
                Branch
              </Button>
            ) : null}
            {assistant && onRead && turn.content && !turn.error ? (
              <Button size="sm" variant="ghost" icon={reading ? "stop" : "volume"} aria-pressed={reading} onClick={onRead}>
                {reading ? "Stop reading" : "Read aloud"}
              </Button>
            ) : null}
            {onGoBack ? (
              <Button size="sm" variant="ghost" icon="undo" onClick={onGoBack}>
                Go back to here
              </Button>
            ) : null}
          </div>
        ) : null}
      </div>
    </article>
  );
}

const TALK_TEXT: Record<TalkStep, string> = {
  listening: "Listening. Say something, and pause when you are done.",
  hearing: "Listening to you…",
  thinking: "Thinking about the answer. The microphone is off.",
  speaking: "Reading the answer aloud. The microphone is off.",
};

/** What a spoken conversation is doing, with the ways to end it (UIX-39). */
function TalkBar({ step, onInterrupt, onEnd }: { step: TalkStep; onInterrupt: () => void; onEnd: () => void }) {
  return (
    <div className="row" style={{ marginBottom: 8 }}>
      <Badge tone={step === "listening" || step === "hearing" ? "ok" : "info"} icon={step === "speaking" ? "volume" : step === "thinking" ? "activity" : "mic"}>{step === "thinking" || step === "speaking" ? "Microphone off" : "Microphone on"}</Badge>
      <span className="small" role="status" style={{ flex: 1 }}>{TALK_TEXT[step]}</span>
      {step === "speaking" ? <Button size="sm" icon="mic" onClick={onInterrupt}>Skip and speak</Button> : null}
      <Button size="sm" icon="stop" onClick={onEnd}>End conversation</Button>
    </div>
  );
}

/** The messages that a change would remove, shown before it happens (UIX-22). */
function Leaving({ turns }: { turns: ChatTurn[] }) {
  if (turns.length === 0) return null;
  return (
    <div className="stack" style={{ gap: 6, margin: "8px 0" }}>
      <strong className="small">{`${turns.length === 1 ? "This message goes" : `These ${turns.length} messages go`}:`}</strong>
      <ul className="checklist" style={{ maxHeight: 220, overflow: "auto" }} tabIndex={0} aria-label="Messages that go">
        {turns.map((t) => (
          <li key={t.id}>
            <span className="small" style={{ flex: 1, minWidth: 0, overflowWrap: "anywhere" }}>
              <strong>{t.role === "user" ? "You" : "Answer"}:</strong> {[...t.content].slice(0, 120).join("")}{[...t.content].length > 120 ? "…" : ""}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function ChatView() {
  const bridge = useBridge();
  const conversations = useApp((s) => s.conversations);
  const activeId = useApp((s) => s.activeConversation);
  const defaultModel = useApp((s) => s.config?.chat.defaultModel || "llama3.2");
  const configTemperature = useApp((s) => s.config?.chat.temperature ?? 0.7);
  const activeMode = useApp((s) => String(s.config?.tuning?.active_model_mode ?? "standard_proxy"));
  const activeTier = useApp((s) => String(s.config?.tuning?.quality_tier ?? "medium"));
  const vaultAvailable = useApp((s) => s.vaultAvailable);
  const proxyState = useApp((s) => s.services.find((x) => x.id === "proxy")?.state);
  const [draft, setDraft] = useState("");
  const [filter, setFilter] = useState("");
  const [inspect, setInspect] = useState<ChatTurn | null>(null);
  const [renaming, setRenaming] = useState<string | null>(null);
  const [movingTo, setMovingTo] = useState("");
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);
  const [workspaceOpen, setWorkspaceOpen] = useState(false);
  const [documentOpen, setDocumentOpen] = useState(false);
  const [paramsOpen, setParamsOpen] = useState(false);
  // `null` = nothing typed in this window: the settings saved for the model in My Models count (lib/hubModels).
  const [typedPrompt, setSystemPrompt] = useState<string | null>(null);
  const [typedTopP, setTopP] = useState<string | null>(null);
  // NTI-35: per-chat temperature (starts from Settings; a preset can change it for this window).
  const [tempOverride, setTempOverride] = useState<string | null>(null);
  const [editing, setEditing] = useState<{ turnId: string; text: string; assistant: boolean } | null>(null);
  // UIX-22: the message to go back to (asks first), the chat as it was before the last removal, and "Who wrote what".
  const [goingBack, setGoingBack] = useState<string | null>(null);
  const [earlier, setEarlier] = useState<EarlierChat | null>(null);
  const [whoOpen, setWhoOpen] = useState(false);
  const [splitPick, setSplitPick] = useState<string | null>(null);
  const [splitRight, setSplitRight] = useState<string | null>(null);
  const [blindOpen, setBlindOpen] = useState(false);
  // CAP-358: ask the native runtime for confidence colours (direct runtime models only).
  const [confidenceOn, setConfidenceOn] = useState(false);
  // NXDB-PC-20 finding 2: the NXDB store whose context this chat's replies get ("" = none; the runtime may still add
  // a store bound to the model when its auto_bound switch is on).
  const [nxdbStore, setNxdbStore] = useState("");
  const [attachedImages, setAttachedImages] = useState<AttachedImage[]>([]);
  // LTX-D2: pictures handed over by Studio's "Ask about this". They only wait beside the message box, like picked files.
  const handedOver = useApp((s) => s.chatPictures);
  useEffect(() => {
    // Read from the store, not from this render, so a second run of the effect finds nothing left to take.
    const waiting = getState().chatPictures;
    if (!waiting.length) return;
    setAttachedImages((cur) => [...cur, ...waiting].slice(-MAX_IMAGES_PER_MESSAGE));
    setState({ chatPictures: [] });
    textRef.current?.focus();
  }, [handedOver]);
  const [quickMode, setQuickMode] = useState(activeMode);
  const [quickTier, setQuickTier] = useState(activeTier);
  const imageInputRef = useRef<HTMLInputElement>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const textRef = useRef<HTMLTextAreaElement>(null);

  const conv = conversations.find((c) => c.id === activeId) ?? null;
  // UIX-19: the project of this chat, or of the next one. What was set for one project never stays for another.
  const projects = useApp((s) => s.projects);
  const activeProject = useApp((s) => s.activeProject);
  const project = projectOf(projects, conv, activeProject);
  const material = useMemo(() => projectText(project), [project]);
  useEffect(() => {
    setSystemPrompt(null);
    setTempOverride(project?.temperature == null ? null : String(project.temperature));
    setNxdbStore(project?.store ?? "");
  }, [project]);
  const streaming = conv ? conv.turns.some((t) => t.streaming) : false;
  // MPI-12: while a reply streams and accepts added messages, the composer adds to it instead of waiting.
  const injectMode = conv?.turns.find((t) => t.streaming)?.injectMode ?? null;
  const [injecting, setInjecting] = useState(false);
  // MPX-5: how "Add" enters the reply: interrupt now, fold in as context and keep going, or wait for the answer to end.
  const [addKind, setAddKind] = useState<AddKind>("now");
  const selectedModel = conv?.model ?? defaultModel;
  const visionCapable = VISION_RE.test(selectedModel);
  // The settings saved per model in My Models. Read again when the model changes, so an edit there counts here.
  const savedPrefs = useAsync(async () => {
    const r = await bridge.modelPrefs.get();
    return { ok: true as const, data: r.ok ? r.models : {} };
  }, [selectedModel]);
  const saved = savedFor(savedPrefs.data ?? {}, selectedModel);
  const { temperature, topP, systemPrompt } = chatSettings({ temperature: tempOverride, topP: typedTopP, systemPrompt: typedPrompt }, saved, configTemperature);
  const savedChips = settingsChips({ temperature: saved?.temperature, topP: saved?.topP, systemPrompt: saved?.systemPrompt });

  const [modelsVersion, setModelsVersion] = useState(0);
  // Names of models the runtime loads directly (GGUF / safetensors / Ollama / LM Studio, NFL-1), for the picker badge.
  const [directNames, setDirectNames] = useState<Set<string>>(new Set());
  const models = useAsync(async () => {
    const r = await bridge.proxy.call<{ models?: { name?: string; details?: { format?: unknown } }[] }>("tags");
    if (!r.ok) return { ok: false as const, error: r.error };
    const list = r.data.models ?? [];
    setDirectNames(new Set(list.filter((m) => isDirectFormat(m.details?.format)).map((m) => String(m.name ?? ""))));
    return { ok: true as const, data: list.map((m) => String(m.name ?? "")).filter(Boolean) };
  }, [proxyState, modelsVersion]);

  // Registered NXDB stores that can be read (shown only when NXDB stores are on in Settings and one is registered).
  // NXDB-PC-26: also which store the runtime adds by itself for a model, so the picker can say so.
  const nxdbStores = useAsync(async () => {
    const r = await bridge.runtime.call<Parameters<typeof nxdbChoices>[0]>("nxdbList", {});
    return { ok: true as const, data: nxdbChoices(r.ok ? r.data : null) };
  }, [proxyState]);

  // UIX-23: the add-ons in memory for the model of this chat; the picker shows only when there is one.
  const addonList = useAsync(async () => {
    const r = await bridge.runtime.call("adapterLibrary");
    return { ok: true as const, data: r.ok ? readAddons(r.data) : [] };
  }, [proxyState, conv?.id]);
  const [addon, setAddon] = useState("");
  const addons = useMemo(() => addonsFor(addonList.data ?? [], selectedModel), [addonList.data, selectedModel]);
  // An add-on belongs to one model, and is chosen for one chat.
  useEffect(() => setAddon(""), [conv?.id, selectedModel]);

  const modelOptions = useMemo(() => {
    const names = new Set(models.data ?? []);
    if (conv?.model) names.add(conv.model);
    return [...names].map((n) => ({ value: n, label: directNames.has(n) ? `${n} (direct)` : n }));
  }, [models.data, conv?.model, directNames]);

  // NSR-15: a chat that names a model the proxy no longer serves (for example a demo model after demo replies were
  // turned off) would fail its next send with 404 (F7). The chat's model is the one source of truth, so it is never
  // changed behind the person's back: a banner names the gap and offers a one-click switch instead.
  const missingModel = useMemo(() => {
    const served = models.data;
    if (!conv || !served || served.length === 0) return null;
    const bare = (n: string) => (n.endsWith(":latest") ? n.slice(0, -":latest".length) : n);
    if (served.some((n) => bare(n) === bare(conv.model))) return null;
    return { model: conv.model, suggestion: initialChatModel(defaultModel, served) };
  }, [models.data, conv?.id, conv?.model, defaultModel]);
  const startModel = initialChatModel(projectOf(projects, null, activeProject)?.model || defaultModel, models.data);
  const startChat = () => newConversation(startModel, activeProject ?? undefined);

  // NSR-16: what is in memory right now, refreshed on window focus, after each turn ends and every 30 s. The proxy's
  // /api/ps lists the models of the native runtime and of Ollama. Only names are read; sizes are not shown here.
  const loaded = useAsync(async () => {
    const r = await bridge.proxy.call<unknown>("ps");
    if (!r.ok) return { ok: false as const, error: r.error };
    return { ok: true as const, data: parseLoaded(r.data).rows };
  }, [proxyState], 30_000);
  const refreshLoaded = loaded.refresh;
  useEffect(() => {
    const onFocus = () => refreshLoaded();
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, [refreshLoaded]);
  const wasStreaming = useRef(false);
  useEffect(() => {
    if (wasStreaming.current && !streaming) refreshLoaded();
    wasStreaming.current = streaming;
  }, [streaming, refreshLoaded]);
  const loadState: "loaded" | "loading" | "unloaded" | "unknown" = (() => {
    // A failed refresh keeps the last answer in `data`; that is old news, so it counts as unknown.
    if (!loaded.data || loaded.stale) return loaded.loading ? "loading" : "unknown";
    if (findLoaded(loaded.data, selectedModel)) return "loaded";
    return streaming ? "loading" : "unloaded";
  })();

  // LC-43 / NED-09: only preload the chosen model while typing when "Keep warm" is explicitly enabled.
  useEffect(() => {
    if (keepWarmEnabled() && (proxyState === "running" || proxyState === "external") && selectedModel && models.data?.includes(selectedModel)) {
      warmModel(bridge, selectedModel);
    }
  }, [proxyState, selectedModel, models.data]);

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight });
  }, [conv?.turns.length, conv?.turns.at(-1)?.content.length]);

  useEffect(() => {
    textRef.current?.focus();
  }, [activeId]);

  const addToAnswer = async () => {
    const text = draft.trim();
    if (!conv || !text || !injectMode || injecting) return;
    setInjecting(true);
    const err = await injectMessage(bridge, conv.id, text, addKind);
    setInjecting(false);
    if (err) toast("danger", "Message not added", err);
    else {
      setDraft("");
      if (addKind === "after") toast("info", "Follow-up queued", "It is sent when this answer ends, and answered in the same reply.");
    }
  };

  const extendAnswer = async () => {
    if (!conv || !injectMode || injecting) return;
    setInjecting(true);
    const err = await keepGoing(bridge, conv.id, KEEP_GOING_TOKENS);
    setInjecting(false);
    if (err) toast("danger", "Could not extend reply", err);
  };

  // RCR-6 / MPX-5 follow-up: take back a queued follow-up or the last added message while the reply still streams (native runtime only).
  const undoable = !!conv && streaming && injectMode === "native" && canUndo(conv.id);
  const undoAdded = async () => {
    if (!conv || injecting) return;
    setInjecting(true);
    const r = await undoLastMessage(bridge, conv.id);
    setInjecting(false);
    if (!r.ok) toast("danger", "Message not taken back", r.error);
    else if (r.text && !draft.trim()) setDraft(r.text);
  };

  const parsedTopP = Number(topP);
  /** The settings that every way of asking shares, so that asking again or comparing gives the same conditions. */
  const basics = {
    temperature,
    top_p: Number.isFinite(parsedTopP) && parsedTopP > 0 && parsedTopP <= 1 ? parsedTopP : undefined,
    systemPrompt: systemPrompt.trim() || undefined,
    projectText: material || undefined,
  };
  const sendOptions = () => ({
    ...basics,
    confidence: confidenceOn && directNames.has(conv?.model ?? modelOptions[0]?.value ?? defaultModel),
    nxdbStore: nxdbStore && (nxdbStores.data?.names ?? []).includes(nxdbStore) ? nxdbStore : undefined,
    // One that left memory with its model is still sent: the refusal says so, instead of an answer without it.
    adapter: addon || undefined,
  });

  // A finished message is not drawn again (MemoMessage), so its buttons read the settings of now through this.
  const latestOptions = useRef(sendOptions);
  latestOptions.current = sendOptions;

  const send = () => {
    const text = draft.trim();
    if (streaming && injectMode && text) {
      void addToAnswer();
      return;
    }
    if (!text || streaming) return;
    const id = conv?.id ?? startChat();
    // The note keeps the chat history readable; the pictures themselves are sent as PNG (lib/images.ts).
    const imgPrefix = attachedImages.length > 0 ? `[Attached images: ${attachedImages.map((x) => `${x.name} (${Math.round(x.bytes / 1024)} KiB)`).join(", ")}]\n` : "";
    const images = attachedImages.map((x) => x.png);
    setDraft("");
    setAttachedImages([]);
    void sendMessage(bridge, id, `${imgPrefix}${text}`, { ...sendOptions(), images: images.length ? images : undefined });
  };

  // UIX-39: speak instead of typing. Dictate fills the message box; Talk sends by itself and reads the answer aloud.
  const dictation = useDictation(bridge, (words) => {
    setDraft((d) => (d.trim() ? `${d.trimEnd()} ${words}` : words).slice(0, 100_000));
    textRef.current?.focus();
  });
  const aloud = useReadAloud(bridge);
  /** The chat that a spoken conversation belongs to. */
  const talkChat = useRef<string | null>(null);
  const talk = useTalk(bridge, async (words, signal) => (talkChat.current ? splitThinking(await askAndWait(bridge, talkChat.current, words, latestOptions.current(), signal)).answer : ""));
  const startTalking = () => {
    aloud.stop();
    talkChat.current = conv?.id ?? startChat();
    talk.start();
  };
  // SECURITY: another chat never gets words that were meant for this one, so opening one ends the conversation.
  const endTalk = talk.end;
  useEffect(() => {
    if (talkChat.current && activeId !== talkChat.current) {
      talkChat.current = null;
      endTalk();
    }
  }, [activeId, endTalk]);

  // The picker follows the proxy's real setting whenever it changes (config loaded late, changed in Settings).
  useEffect(() => setQuickMode(activeMode), [activeMode]);
  useEffect(() => setQuickTier(activeTier), [activeTier]);

  const applyQuickAuto = async (mode: string, tier: string) => {
    const before = { mode: quickMode, tier: quickTier };
    setQuickMode(mode);
    setQuickTier(tier);
    const r = await bridge.proxy.call("configSet", { active_model_mode: mode, quality_tier: tier });
    if (r.ok) toast("ok", `Saved preference ${mode.replace(/_/g, " ")} · ${tier}`);
    else if (r.declined) {
      // The person said no in the approval dialog: show what is really in force, not the button they pressed (F8).
      setQuickMode(before.mode);
      setQuickTier(before.tier);
    } else if (proxyState === "running") {
      // The proxy is running and refused: nothing changed, so the footer must not claim it did.
      setQuickMode(before.mode);
      setQuickTier(before.tier);
      toast("danger", "The proxy did not accept the change, so the setting stays as it was.");
    } else toast("info", `Selected ${mode.replace(/_/g, " ")} · ${tier} (start proxy to sync live)`);
  };

  const exportJson = () => {
    if (!conv) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(conv, null, 2)], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `nexus-chat-${conv.id}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const stop = () => {
    if (!conv) return;
    const s = activeStream(conv.id);
    if (s) void bridge.chat.cancel(s);
  };

  const shown = listableConversations(conversations)
    .filter((c) => !activeProject || c.projectId === activeProject)
    .filter((c) => c.title.toLowerCase().includes(filter.toLowerCase()))
    .sort((a, b) => Number(b.pinned) - Number(a.pinned) || b.updatedAt - a.updatedAt);

  const lastUserPrompt = conv ? [...conv.turns].reverse().find((t) => t.role === "user")?.content ?? "" : "";
  const latestAssistantId = conv ? [...conv.turns].reverse().find((t) => t.role === "assistant")?.id ?? null : null;
  const savingsSeries = useMemo(() => (conv?.turns ?? []).filter((t) => t.role === "assistant").map((t) => t.receipt?.tokensSaved ?? 0), [conv?.turns]);

  return (
    <div className="chat-layout">
      <aside className="chat-list" aria-label="Conversations">
        <div className="chat-list-head">
          <Input placeholder="Search chats" aria-label="Search chats" value={filter} onChange={(e) => setFilter(e.target.value)} />
          <Button icon="plus" label="New chat" onClick={startChat} />
        </div>
        <ProjectBar models={models.data ?? []} stores={nxdbStores.data?.names ?? []} />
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
                  {!activeProject && c.projectId ? `${projects.find((p) => p.id === c.projectId)?.name ?? ""} · ` : ""}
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
          {project ? <Badge tone="info" icon="folder">{project.name}</Badge> : null}
          {models.error ? <Badge tone="warn">Models unavailable</Badge> : null}
          {proxyState !== "running" && proxyState !== "external" ? (
            <Button size="sm" variant="primary" icon="play" busy={proxyState === "starting"} onClick={() => void bridge.services.start("proxy").catch((e: unknown) => toast("danger", "The NEXUS proxy did not start", e instanceof Error ? e.message : String(e)))}>
              {proxyState === "starting" ? "Starting the proxy" : "Start the NEXUS proxy"}
            </Button>
          ) : null}
          <span style={{ flex: 1 }} />
          <Button size="sm" variant="ghost" icon="settings" label="Generation parameters" onClick={() => setParamsOpen(true)} />
          <Button size="sm" variant="ghost" icon="folder" label="Workspace: files from a folder" onClick={() => setWorkspaceOpen(true)} />
          <Button size="sm" variant="ghost" icon="search" label="Answer from a document" onClick={() => setDocumentOpen(true)} />
          <Button size="sm" variant="ghost" icon="eye" label="Blind compare" onClick={() => (setSplitRight(null), setBlindOpen(true))} />
          {conv ? (
            <>
              <Button size="sm" variant="ghost" icon="panel" label="Split view: two models side by side" disabled={!!splitRight} onClick={() => setSplitPick("")} />
              <Button size="sm" variant="ghost" icon="download" label="Export JSON" onClick={exportJson} />
              <Button size="sm" variant="ghost" icon="info" label="Who wrote what" disabled={conv.turns.length === 0} onClick={() => setWhoOpen(true)} />
              <Button size="sm" variant="ghost" icon="edit" label="Rename or move to a project" onClick={() => (setRenaming(conv.title), setMovingTo(conv.projectId ?? ""))} />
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
        {missingModel && conv ? (
          // NSR-15: the switch is the person's choice; nothing changes until they press the button.
          <div className="row" role="status" style={{ padding: "6px 16px", borderBottom: "1px solid var(--border)", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <Badge tone="warn" icon="alert">Model not available</Badge>
            <span className="small">{missingModel.model} is not served by the proxy now, so the next message would fail.</span>
            {missingModel.suggestion !== missingModel.model ? (
              <Button size="sm" variant="primary" onClick={() => setConversationModel(conv.id, missingModel.suggestion)}>
                Switch to {missingModel.suggestion}
              </Button>
            ) : null}
          </div>
        ) : null}
        <div className="row" style={{ padding: "6px 16px", borderBottom: "1px solid var(--border)", background: "var(--surface-2)", gap: 6, flexWrap: "wrap", alignItems: "center" }} role="group" aria-label="Quick 4-Mode Auto-Run Bar">
          {/* NSR-16: is the chosen model in memory now? */}
          <span title="From the proxy's list of loaded models; refreshed on focus and after each answer.">
            <Badge tone={loadState === "loaded" ? "ok" : loadState === "loading" ? "info" : "neutral"}>
              {selectedModel}: {loadState === "loaded" ? "Loaded" : loadState === "loading" ? "Loading…" : loadState === "unloaded" ? "Not loaded" : "Unknown"}
            </Badge>
          </span>
          {/* NSR-18: the proxy stores these two choices but routing does not read them yet, so they are labelled as
              saved preferences rather than shown as if they switched the engine. */}
          <span className="small muted" id="chat-mode-label" title="Saved in the proxy settings. Routing does not use it yet; the runtime's own mode is set in Runtime Studio." style={{ marginLeft: 8 }}>Mode preference:</span>
          <span role="group" aria-label="Chat mode" style={{ display: "contents" }}>
          {QUICK_MODES.map((m) => (
            <Button key={m.value} size="sm" aria-pressed={quickMode === m.value} variant={quickMode === m.value ? "primary" : "ghost"} onClick={() => void applyQuickAuto(m.value, quickTier)}>
              {m.label}
            </Button>
          ))}
          </span>
          <span className="small muted" style={{ marginLeft: 8 }} title="Saved in the proxy settings. Routing does not use it yet.">Tier preference:</span>
          <span role="group" aria-label="Quality tier" style={{ display: "contents" }}>
          {QUICK_TIERS.map((tier) => (
            <Button key={tier} size="sm" aria-pressed={quickTier === tier} variant={quickTier === tier ? "primary" : "ghost"} onClick={() => void applyQuickAuto(quickMode, tier)}>
              {tier}
            </Button>
          ))}
          </span>
          {/* NFL-1 (owner 2026-11-30): beside the proxy mode picker, choose whether the runtime also runs GGUF,
              safetensors, Ollama and LM Studio models directly or only converted .nexus / .nxm files. */}
          <DirectLoadQuick onChanged={() => setModelsVersion((v) => v + 1)} />
        </div>

        <Drawer open={paramsOpen} title="Generation parameters" onClose={() => setParamsOpen(false)}>
          <div className="stack">
            {savedChips.length ? <p className="small muted">Saved for {selectedModel} in My Models: {savedChips.join(", ")}. What you type here wins in this window.</p> : null}
            <Field label="Per-chat system prompt" htmlFor="chat-sys-prompt" hint="Sent as the first system message for this session.">
              <TextArea id="chat-sys-prompt" rows={4} maxLength={8000} placeholder="You are a concise engineering assistant." value={systemPrompt} onChange={(e) => setSystemPrompt(e.target.value)} />
            </Field>
            <Field label="top_p sampling" htmlFor="chat-top-p" hint="0.05 to 1.00">
              <NumberInput id="chat-top-p" type="number" min={0.05} max={1} step={0.05} value={typedTopP ?? String(topP)} onChange={(e) => setTopP(e.target.value)} choices={TOP_PS} />
            </Field>
            <Field label="Temperature" htmlFor="chat-temp" hint="0 to 2, for this window. The default is the model's saved value, then Settings.">
              <NumberInput id="chat-temp" type="number" min={0} max={2} step={0.05} value={tempOverride ?? String(temperature)} onChange={(e) => setTempOverride(e.target.value)} choices={TEMPERATURES} />
            </Field>
            <PresetsPanel
              current={{ systemPrompt, temperature, topP: topP ?? DEFAULT_TOP_P }}
              onApply={(p) => {
                setSystemPrompt(p.systemPrompt);
                setTempOverride(String(p.temperature));
                setTopP(String(p.topP));
                toast("ok", `Preset "${p.name}" applied`);
              }}
            />
          </div>
        </Drawer>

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

        <Drawer open={documentOpen} title="Answer from a document" onClose={() => setDocumentOpen(false)}>
          {documentOpen ? (
            <DocumentAnswer
              initialQuestion={draft.trim()}
              onAnswer={(question, text, model) => {
                const id = conv?.id ?? startChat();
                appendDocumentAnswer(bridge, id, question, text, model);
                setDraft("");
                setDocumentOpen(false);
              }}
            />
          ) : null}
        </Drawer>

        {blindOpen ? (
          <BlindCompare bridge={bridge} models={(models.data ?? []).filter(isLocalModel)} options={basics} onClose={() => setBlindOpen(false)} />
        ) : splitRight && conv ? (
          <SplitChat bridge={bridge} leftId={conv.id} rightId={splitRight} options={basics} onClose={() => setSplitRight(null)} />
        ) : (
        <>
        <div className="chat-scroll" ref={scrollRef}>
          <div className="chat-thread">
            {!conv || conv.turns.length === 0 ? (
              <EmptyState icon="chat" title="Ask anything">
                Messages go through the NEXUS proxy on this computer. Under each reply you will see how many prompt tokens context packing saved.
              </EmptyState>
            ) : (
              conv.turns.map((t, i) => (
                <MemoMessage
                  key={t.id}
                  turn={t}
                  isLatestAssistant={t.id === latestAssistantId}
                  onInspect={() => setInspect(t)}
                  onRetry={() => void retryLast(bridge, conv.id, latestOptions.current())}
                  onRegenerate={() => void retryLast(bridge, conv.id, latestOptions.current())}
                  onBranch={() => void branchConversation(bridge, conv.id, t.id)}
                  onEdit={streaming || t.error ? undefined : () => setEditing({ turnId: t.id, text: t.content, assistant: t.role === "assistant" })}
                  reading={aloud.reading === t.id}
                  onRead={() => aloud.toggle(t.id, splitThinking(t.content).answer)}
                  onGoBack={streaming || i === conv.turns.length - 1 ? undefined : () => setGoingBack(t.id)}
                />
              ))
            )}
          </div>
        </div>

        <div className="composer">
          {earlier && conv?.id === earlier.convId && !streaming ? (
            <div className="row small" role="status" style={{ marginBottom: 8 }}>
              <span className="muted">{earlier.done}</span>
              <Button
                size="sm"
                icon="undo"
                onClick={() => {
                  const where = putBack(bridge, earlier);
                  setEarlier(null);
                  if (where === "new") toast("ok", "The earlier version is open", "This chat went on since, so the earlier messages are in a chat of their own.");
                }}
              >
                Put it back
              </Button>
              <Button size="sm" variant="ghost" icon="x" label="Keep the change" onClick={() => setEarlier(null)} />
            </div>
          ) : null}
          {talk.step ? <TalkBar step={talk.step} onInterrupt={talk.interrupt} onEnd={talk.end} /> : null}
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
            {attachedImages.length > 0 ? (
              <div className="row" style={{ gap: 6, marginBottom: 6, flexWrap: "wrap" }}>
                {attachedImages.map((img, i) => (
                  <Badge key={`${img.name}-${i}`} tone="info">
                    {img.name} ({Math.round(img.bytes / 1024)} KiB)
                  </Badge>
                ))}
                {!visionCapable ? <Badge tone="warn">This model may not see images</Badge> : <Badge tone="ok">Vision ready</Badge>}
                <Button size="sm" variant="ghost" icon="x" label="Clear images" onClick={() => setAttachedImages([])} />
              </div>
            ) : null}
            <input
              ref={imageInputRef}
              type="file"
              accept="image/*"
              multiple
              className="sr-only"
              tabIndex={-1}
              aria-label="Attach image"
              onChange={(e) => {
                const files = Array.from(e.target.files ?? []).slice(0, MAX_IMAGES_PER_MESSAGE);
                e.target.value = "";
                // Each picture is decoded, scaled to 896 px at most and re-encoded as PNG for the native vision runtime.
                void Promise.allSettled(files.map(toPngAttachment)).then((results) => {
                  const ok = results.flatMap((r) => (r.status === "fulfilled" ? [r.value] : []));
                  for (const r of results) if (r.status === "rejected") toast("danger", "Picture not attached", r.reason instanceof Error ? r.reason.message : String(r.reason));
                  if (ok.length) setAttachedImages((cur) => [...cur, ...ok].slice(0, MAX_IMAGES_PER_MESSAGE));
                });
              }}
            />
            {/* NXDB-PC-26: the row wraps, so Stop / Send stay in view when a reply adds its streaming controls. */}
            <div className="composer-row" style={{ flexWrap: "wrap" }}>
              <Button size="sm" variant="ghost" icon="upload" onClick={() => imageInputRef.current?.click()} title={visionCapable ? "Attach image for vision turn" : "Selected model may not support vision"}>
                Image
              </Button>
              {canRecord() ? (
                <>
                  <Button
                    size="sm"
                    variant={dictation.state === "recording" ? "primary" : "ghost"}
                    icon={dictation.state === "recording" ? "stop" : "mic"}
                    busy={dictation.state === "transcribing"}
                    disabled={talk.step !== null}
                    aria-pressed={dictation.state === "recording"}
                    title="Speak, and the words go into the message box"
                    onClick={() => void dictation.toggle()}
                  >
                    {dictation.state === "recording" ? "Stop dictation" : "Dictate"}
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    icon="volume"
                    disabled={talk.step !== null || streaming || dictation.state !== "idle"}
                    title="Speak with the model: it answers aloud and listens again"
                    onClick={startTalking}
                  >
                    Talk
                  </Button>
                </>
              ) : null}
              <span className="small muted">Temperature {temperature} · {quickMode.replace(/_/g, " ")}</span>
              {directNames.has(selectedModel) ? (
                <label className="small" title="Colour the reply: green = copied word for word from what you gave, yellow = inferred, red = speculative (NEXUS runtime models)">
                  <input type="checkbox" checked={confidenceOn} onChange={(e) => setConfidenceOn(e.target.checked)} /> Confidence colours
                </label>
              ) : null}
              {(nxdbStores.data?.names ?? []).length > 0 ? (
                <Select
                  aria-label="Store context"
                  title="Add context from an NXDB store to each reply (NEXUS runtime models)"
                  value={nxdbStore}
                  onChange={(e) => setNxdbStore(e.target.value)}
                  // NXDB-PC-26: a fixed width (the shared .select style is width 100 %), so Send / Stop stay in view.
                  style={{ width: 190, maxWidth: "30%", flex: "0 0 auto" }}
                  options={nxdbPickerOptions(nxdbStores.data ?? { names: [], auto: {} }, selectedModel)}
                />
              ) : null}
              {addons.length > 0 || addon ? (
                <Select
                  aria-label="Add-on"
                  title="Answer this chat with an add-on of the model (Models › Model Workshop › Train LoRA)"
                  value={addon}
                  onChange={(e) => setAddon(e.target.value)}
                  style={{ width: 190, maxWidth: "30%", flex: "0 0 auto" }}
                  options={[{ value: "", label: "No add-on" }, ...addons.map((a) => ({ value: a.id, label: a.name })), ...(addon && !addons.some((a) => a.id === addon) ? [{ value: addon, label: "Not in memory any more" }] : [])]}
                />
              ) : null}
              <span style={{ flex: 1 }} />
              {streaming && injectMode ? (
                <>
                  <Badge tone={injectMode === "native" ? "ok" : "info"}>
                    {injectMode === "native" ? "Adds live" : "Adds by restarting the reply"}
                  </Badge>
                  <Select
                    aria-label="How to add your message"
                    // NXDB-PC-26: fixed width (the shared .select style is 100 % wide).
                    style={{ width: 190, maxWidth: "40%", flex: "0 0 auto" }}
                    value={injectMode !== "native" && addKind === "boundary" ? "now" : addKind}
                    onChange={(e) => setAddKind(e.target.value as AddKind)}
                    options={[
                      { value: "now", label: "Interrupt now" },
                      ...(injectMode === "native" ? [{ value: "boundary", label: "At sentence end" }] : []),
                      { value: "context", label: "Add context, keep going" },
                      { value: "after", label: "After this answer" },
                    ]}
                  />
                  {conv && queuedFollowUps(conv.id) > 0 ? <Badge tone="info">{queuedFollowUps(conv.id)} queued</Badge> : null}
                  <Button
                    variant="primary"
                    icon="send"
                    disabled={!draft.trim() || injecting}
                    onClick={() => void addToAnswer()}
                    title={
                      addKind === "after"
                        ? "Sent when this answer ends and answered in the same reply; not sent if the answer is cut off"
                        : addKind === "boundary"
                          ? "Waits for the current sentence or line to finish (at most 32 tokens) before entering"
                          : addKind === "context"
                            ? "The model takes this as an update and continues the answer it is writing instead of starting over"
                            : injectMode === "native"
                              ? "The model reads your message at its next step and continues"
                              : "The upstream cannot take it live: the reply so far and your message are sent again"
                    }
                  >
                    {addKind === "after" ? "Queue follow-up" : addKind === "boundary" ? "Add at sentence" : addKind === "context" ? "Add context" : "Add to answer"}
                  </Button>
                  <Button
                    variant="ghost"
                    disabled={injecting}
                    onClick={() => void extendAnswer()}
                    title={`Ask the model to keep going and raise the reply budget by ${KEEP_GOING_TOKENS} tokens`}
                  >
                    Keep going (+{KEEP_GOING_TOKENS})
                  </Button>
                  {undoable ? (
                    <Button
                      variant="ghost"
                      icon="x"
                      disabled={injecting}
                      onClick={() => void undoAdded()}
                      title={
                        conv && queuedFollowUps(conv.id) > 0
                          ? "Remove the newest queued follow-up before it enters the reply"
                          : "Take back the last added message: the model returns to where it was before reading it and continues"
                      }
                    >
                      {conv && queuedFollowUps(conv.id) > 0 ? "Undo queued follow-up" : "Undo added message"}
                    </Button>
                  ) : null}
                </>
              ) : null}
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
        </>
        )}
      </section>

      <Inspector turn={inspect} prompt={lastUserPrompt} savingsSeries={savingsSeries} onClose={() => setInspect(null)} />

      <Dialog
        open={renaming !== null}
        title="Name and project"
        onClose={() => setRenaming(null)}
        footer={
          <>
            <Button onClick={() => setRenaming(null)}>Cancel</Button>
            <Button
              variant="primary"
              onClick={() => {
                if (conv && renaming !== null) {
                  renameConversation(bridge, conv.id, renaming);
                  if (movingTo !== (conv.projectId ?? "")) moveChat(bridge, conv.id, movingTo || null);
                }
                setRenaming(null);
              }}
            >
              Save
            </Button>
          </>
        }
      >
        <div className="stack">
          <Field label="Title" htmlFor="chat-title">
            <Input id="chat-title" value={renaming ?? ""} maxLength={120} onChange={(e) => setRenaming(e.target.value)} />
          </Field>
          <Field label="Project" htmlFor="chat-project" hint="The next messages of this chat get the instructions and texts of the project.">
            <Select id="chat-project" value={movingTo} options={[{ value: "", label: "No project" }, ...projects.map((p) => ({ value: p.id, label: p.name }))]} onChange={(e) => setMovingTo(e.target.value)} />
          </Field>
        </div>
      </Dialog>

      <Dialog
        open={editing !== null}
        title={editing?.assistant ? "Edit answer" : "Edit and resend"}
        onClose={() => setEditing(null)}
        footer={
          <>
            <Button onClick={() => setEditing(null)}>Cancel</Button>
            <Button
              variant="primary"
              disabled={!editing?.text.trim()}
              onClick={() => {
                if (!conv || !editing) return;
                const e = editing;
                setEditing(null);
                void editAndContinue(bridge, conv.id, e.turnId, e.text, basics).then((r) => {
                  if (r.earlier) setEarlier(r.earlier);
                  if (!r.ok) toast("danger", "Edit not applied", r.error);
                });
              }}
            >
              {editing?.assistant ? "Save" : "Resend"}
            </Button>
          </>
        }
      >
        <div className="small muted" style={{ marginBottom: 6 }}>
          {editing?.assistant
            ? "The answer is changed in place; the next message builds on your version."
            : "The model answers your edited message again. You can put the old messages back afterwards."}
        </div>
        {conv && editing && !editing.assistant ? <Leaving turns={laterTurns(conv.id, editing.turnId)} /> : null}
        <TextArea aria-label="Message text" rows={8} maxLength={100_000} value={editing?.text ?? ""} onChange={(e) => setEditing((x) => (x ? { ...x, text: e.target.value } : x))} />
      </Dialog>

      <Dialog
        open={goingBack !== null}
        title="Go back to here"
        onClose={() => setGoingBack(null)}
        footer={
          <>
            <Button onClick={() => setGoingBack(null)}>Cancel</Button>
            <Button
              variant="primary"
              onClick={() => {
                if (conv && goingBack) setEarlier(goBackTo(bridge, conv.id, goingBack));
                setGoingBack(null);
              }}
            >
              Go back
            </Button>
          </>
        }
      >
        <div className="small muted">Your next message goes on from the chosen one. You can put the removed messages back until you close the app.</div>
        {conv && goingBack ? <Leaving turns={laterTurns(conv.id, goingBack)} /> : null}
      </Dialog>

      <Dialog open={whoOpen} title="Who wrote what" onClose={() => setWhoOpen(false)}>
        <ul className="checklist">
          {writers(conv?.turns ?? []).map((w) => (
            <li key={w.who}>
              <strong style={{ flex: 1, overflowWrap: "anywhere" }}>{w.who}</strong>
              <span className="small muted">{`${w.messages} message${w.messages === 1 ? "" : "s"}, ${w.chars.toLocaleString()} characters`}</span>
            </li>
          ))}
        </ul>
      </Dialog>

      <Dialog
        open={splitPick !== null}
        title="Split view"
        onClose={() => setSplitPick(null)}
        footer={
          <>
            <Button onClick={() => setSplitPick(null)}>Cancel</Button>
            <Button
              variant="primary"
              disabled={!splitPick}
              onClick={() => {
                if (!conv || !splitPick) return;
                const r = openSplit(bridge, conv.id, splitPick);
                setSplitPick(null);
                if (!r.ok) toast("danger", "Split view not opened", r.error);
                else {
                  setBlindOpen(false);
                  setSplitRight(r.rightId);
                }
              }}
            >
              Open
            </Button>
          </>
        }
      >
        <Field label="Second model" htmlFor="split-model" hint="It gets a copy of this chat; each new message goes to both models.">
          <Select
            id="split-model"
            value={splitPick ?? ""}
            options={[{ value: "", label: "Choose a model" }, ...(models.data ?? []).filter((m) => isLocalModel(m) && m !== conv?.model).map((m) => ({ value: m, label: m }))]}
            onChange={(e) => setSplitPick(e.target.value)}
          />
        </Field>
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
