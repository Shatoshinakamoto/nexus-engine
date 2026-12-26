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
 *            context, or after the answer), and every message has Copy, Read aloud (answers, DEV-29b), Retry and Compare
 *            (last reply; Compare = DEV-17, DevelopCompare.tsx) and Edit & resend
 *            (ChatGPT's edit-and-branch, kept linear).
 *          - (2026-12-06, Claude desktop parity) side panels that can be open together, stacked or side by side
 *            (DevelopSidePanels: context window, subthreads, artifacts, progress, environment); response styles;
 *            extended thinking (folded "Thinking" blocks); picture and text-file attachments; slash commands; Stop;
 *            rename, export as Markdown and delete; thumbs feedback (kept on this computer only); and the fourth
 *            permission mode, Bypass permissions (time-limited, opened by the person in a native dialog).
 *          In Auto mode each finished reply's ```nexus-develop blocks are applied as the model; in Plan mode they are
 *          listed for the person to apply; in Ask mode they are ignored. That, a finished Compact and the tool calls of
 *          an answer are handled in views/developReplies.ts, which goes on while this chat is not open; this file shows
 *          what it did and asks the person where a yes is needed.
 * Inputs: board threads, conversations in the app store, chat events (lib/chat.ts), proxy model list, the chat's notices
 *         (views/developReplies.ts).
 * Security: replies are untrusted; only allow-listed actions are applied, always with `as: "model"` (also when the
 *          person presses Apply in Plan mode, so a click never widens what model text may do; NIST AC-6, OWASP
 *          LLM01/LLM06). Compaction replies are never parsed for actions. Text renders through the Markdown
 *          component, which never injects HTML (CWE-79). Temperature and context size come from fixed lists
 *          (CWE-20); added text is capped by lib/chat injectMessage and the shell (CWE-400). Bypass: only the shell
 *          opens the window (bypassSet, person + native dialog); the extra actions it allows are re-checked by the
 *          shell on every call, so a stale window in this view cannot widen rights (NIST AC-6, AC-2(2)). Attached
 *          files are fenced as data (lib/develop fileBlock) and capped (CWE-400); pictures are re-encoded as PNG.
 * Attribution: Claude desktop and Claude Code (context window, /compact, permission modes), Google AI Studio (run
 *          settings), ChatGPT (edit and resend). Ideas only; see CREDITS.md.
 */

import { useEffect, useMemo, useRef, useState } from "react";
import { DevelopSidePanels, fmtLeft } from "./DevelopSidePanels";
import { ModelSpecBadges, formatModelOptionLabel, useLocalModelSpecs } from "../ModelPicker";
import { ConnectorsMenu, forgetConnectorTools, GithubPicker, useConnections, useConnectorTools } from "./DevelopConnectors";
import { MAX_IMAGES_PER_MESSAGE, toPngAttachment, type AttachedImage } from "../../lib/images";
import type { DevThread, ThreadKind } from "../../bridge/develop-types";
import type { CoordRole } from "../../bridge/coord-types";
import { footerRole } from "../../lib/thread-activity";
import { atQuery, insertMention, paletteFrom, previewText, skillBlock, skillFromChatPrompt, skillNameOf, type PaletteItem } from "../../lib/mention";
import type { WorkspaceFile } from "../../bridge/types";
import {
  bypassLeft,
  CHAT_MODE_HINT,
  CHAT_MODE_LABEL,
  CHAT_MODES,
  fileBlock,
  loadPanels,
  MAX_TEXT_FILES,
  parseSlash,
  RESPONSE_STYLES,
  SIDE_PANEL_LABEL,
  SIDE_PANELS,
  SLASH_COMMANDS,
  splitThinking,
  STYLE_LABEL,
  togglePanel,
  ATTACH_MARK,
  chatHtml,
  MAX_SOURCE_CHARS,
  parseRemoteModel,
  splitAttachments,
  webBlock,
  type WebSource,
  type PanelLayout,
  type ResponseStyle,
  type SidePanel,
  chatSystemPrompt,
  COMPACT_PROMPT,
  describeAction,
  parseToolBlocks,
  toolResultBlock,
  toolsPrompt,
  MAX_TOOL_ROUNDS,
  projectArtifacts,
  PROMPT_CARDS,
  type ChatMode,
  type ThreadFocus,
} from "../../lib/develop";
import { wakeThread } from "../../lib/coordWake";
import { activeStream, conversationMarkdown, injectMessage, isRuntimeModel, persist, sendMessage, sendRemote, setConversationModel, THINK_BUDGET_TOKENS, type AddKind, type TagModel } from "../../lib/chat";
import { Markdown } from "../../lib/markdown";
import { getState, navigate, setState, toast, useApp, useAsync, type ChatTurn } from "../../lib/store";
import { loadModPanels, modPanels } from "../../lib/uiMods";
import { t } from "../../strings/en";
import { useBridge } from "../../lib/bridge-context";
import { Badge, Button, Callout, Card, EmptyState, Input, Select, TextArea } from "../ui";
import UsageLimitNote from "../UsageLimitNote";
import { Icon } from "../Icon";
import type { DevPanelProps } from "../../views/Develop";
import { ensureConversation } from "../../views/developConversation";
import { applyAccepted, chatBreakdown, chatMode, openChat, resetNotices, setChatMode, takeProposals, takeToolRound, takeTools, trackReply, useNotices } from "../../views/developReplies";
import { ArtifactTile } from "./DevelopHome";
import { KIND_LABEL } from "./DevelopRail";
import { ComparePane } from "./DevelopCompare";
import { ChangesCard } from "./DevelopChanges";
import { PagePicker } from "./PagePicker";
import { ReviewTray } from "./ReviewNotes";
import { FILE_PROMPT, parseFileChanges, stripFileBlocks } from "../../lib/fileChanges";
import { endCompare } from "../../lib/compare";
import { ChatRewind, MoveButton, type Move } from "./ChatRewind";
import { canRecord, speakPieces, speechPieces, startRecording, toBase64, type Recording, type Speaking } from "../../lib/voice";

const STATUS_TONE = { active: "ok", waiting: "warn", done: "neutral", archived: "neutral" } as const;

/** Allowed run settings (closed lists; CWE-20). */
const TEMPERATURES = [0, 0.2, 0.4, 0.7, 1.0, 1.3];
const CONTEXT_SIZES = [4096, 8192, 16384, 32768, 65536, 131072];

/** Per-chat UI choices kept for the session (not on the board: they change nothing a model could misuse). */
const tempOf = new Map<string, number>();
const styleOf = new Map<string, ResponseStyle>();
const thinkOf = new Map<string, boolean>();
/** DEV-18: names of models the NEXUS runtime serves, from the proxy's model list. */
const runtimeModels = new Set<string>();
/** CWF-8: threads whose idle state may be woken by coordinator messages (the person's switch, per thread). */
const wakeOf = new Map<string, boolean>();
/** CWF-8: how often an open thread that has a coordinator role checks the local coordinator file for mail. */
const WAKE_CHECK_MS = 4000;
const webOf = new Map<string, boolean>();
const researchOf = new Map<string, boolean>();
/** Connector ids switched on per chat (session only; each tool call is still asked in the shell). */
const mcpOf = new Map<string, string[]>();
/** Pages Research reads after a search (each capped by the shell and again by webBlock). */
const RESEARCH_PAGES = 3;

const PANELS_KEY = "nexus.develop.panels";
/** SHP-21: open side panels of UI mods. */
const MOD_PANELS_KEY = "nexus.develop.modPanels";
const FEEDBACK_KEY = "nexus.develop.feedback";

/** Thumbs feedback per reply, kept in this browser profile only (never sent anywhere). */
function loadFeedback(): Record<string, "up" | "down"> {
  try {
    const v = JSON.parse(localStorage.getItem(FEEDBACK_KEY) ?? "{}") as Record<string, unknown>;
    const out: Record<string, "up" | "down"> = {};
    // SECURITY: keep only well-formed entries (localStorage is untrusted input; CWE-20), at most 500.
    for (const [k, x] of Object.entries(v).slice(-500)) if (/^[\w-]{1,80}$/.test(k) && (x === "up" || x === "down")) out[k] = x;
    return out;
  } catch {
    return {};
  }
}

/** Downloads text as a file (export). */
function download(name: string, text: string, type = "text/markdown"): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** File names that are read as text attachments (anything else must be a picture). */
const TEXT_FILE = /\.(md|txt|rs|ts|tsx|js|jsx|mjs|py|json|toml|yaml|yml|csv|html|css|sh|ps1|go|java|c|h|cpp|hpp|sql|xml|log)$/i;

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

/**
 * NTI-38: the branch of an attached folder for the chat footer, read once per folder and thread through the shell's
 * read-only `quality.head` (git is not run; .git/HEAD only, links refused). Null when detached, not a git checkout,
 * or no folder is attached.
 */
function useBranch(workspaceId: string | undefined, threadId: string | undefined): string | null {
  const bridge = useBridge();
  const [branch, setBranch] = useState<string | null>(null);
  useEffect(() => {
    let stop = false;
    if (!workspaceId) {
      setBranch(null);
      return;
    }
    void bridge.quality.head(workspaceId).then((h) => {
      if (!stop) setBranch(h.ok ? (h.branch ?? null) : null);
    });
    return () => {
      stop = true;
    };
  }, [bridge, workspaceId, threadId]);
  return branch;
}

export default function DevelopThreads({ board, projectId, act, selectedThread, openThread, startThread, pendingPrompt, clearPending, workspaces, refreshWorkspaces }: DevPanelProps) {
  const bridge = useBridge();
  const conversations = useApp((s) => s.conversations);
  const defaultModel = useApp((s) => s.config?.chat.defaultModel) || "llama3.2";
  const defaultTemp = useApp((s) => s.config?.chat.temperature ?? 0.7);
  const proxyState = useApp((s) => s.services.find((x) => x.id === "proxy")?.state);
  const thread = board.threads.find((t) => t.id === selectedThread) ?? null;
  const project = board.projects.find((p) => p.id === projectId) ?? null;
  // DEV-7 real run 2026-12-07: a thread made by a button (Credits "AI review") fell back to the app default model
  // (llama3.2, not installed) although the person had picked a runtime model in this project. A thread without
  // its own model now starts on the model of the project's most recently used thread, then the app default.
  const fallbackModel = useMemo(
    () =>
      board.threads
        .filter((t) => t.projectId === projectId && t.model && t.id !== selectedThread)
        .sort((a, b) => b.updatedAt - a.updatedAt)[0]?.model || defaultModel,
    [board.threads, projectId, selectedThread, defaultModel],
  );
  const [text, setText] = useState("");
  // Dictation (plan DEV-29): the running recording, and whether its text is being made.
  const recording = useRef<Recording | null>(null);
  const [voice, setVoice] = useState<"idle" | "recording" | "transcribing">("idle");
  // Read aloud (plan DEV-29b): the turn being read and its player.
  const speaking = useRef<Speaking | null>(null);
  // Compare (plan DEV-17): whether the pane is open, and the running comparison conversation.
  const [compareOpen, setCompareOpen] = useState(false);
  const [compareId, setCompareId] = useState<string | null>(null);
  const [speakingTurn, setSpeakingTurn] = useState<string | null>(null);
  // What this chat's answers changed, and what waits for the person (views/developReplies.ts, also while it is closed).
  const notice = useNotices().get(thread?.id ?? "");
  const lastApplied = notice?.applied ?? null;
  const proposals = notice?.proposals ?? null;
  const askedTools = notice?.tools ?? null;
  const compacting = notice?.compacting ?? false;
  const [openArtifact, setOpenArtifact] = useState<string | null>(null);
  const [panels, setPanelsState] = useState<{ open: SidePanel[]; layout: PanelLayout }>(() => loadPanels(localStorage.getItem(PANELS_KEY)));
  const lastPanels = useRef<SidePanel[]>([]);
  const setPanels = (next: { open: SidePanel[]; layout: PanelLayout }) => {
    localStorage.setItem(PANELS_KEY, JSON.stringify(next));
    setPanelsState(next);
  };
  const uiMods = useApp((s) => s.uiMods);
  const allModPanels = useMemo(() => modPanels(uiMods), [uiMods]);
  const [modOpen, setModOpenState] = useState<string[]>(() => loadModPanels(localStorage.getItem(MOD_PANELS_KEY)));
  const toggleMod = (key: string) => {
    const next = modOpen.includes(key) ? modOpen.filter((x) => x !== key) : [...modOpen, key];
    localStorage.setItem(MOD_PANELS_KEY, JSON.stringify(next));
    setModOpenState(next);
  };
  const openMods = allModPanels.filter((m) => modOpen.includes(m.key));
  const paneCount = panels.open.length + openMods.length;
  const showPanel = (pnl: SidePanel) => {
    if (!panels.open.includes(pnl)) setPanels({ ...panels, open: togglePanel(panels.open, pnl) });
  };
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [style, setStyleState] = useState<ResponseStyle>("normal");
  const [thinking, setThinkingState] = useState(false);
  const [web, setWebState] = useState(false);
  const [research, setResearchState] = useState(false);
  const [connectorsOpen, setConnectorsOpen] = useState(false);
  const [githubOpen, setGithubOpen] = useState(false);
  const [pickOpen, setPickOpen] = useState(false);
  const [searching, setSearching] = useState(false);
  const conns = useConnections();
  const [mcpOn, setMcpOnState] = useState<string[]>([]);
  const ctools = useConnectorTools(conns, mcpOn);
  /** The tool call that runs now, with the chat that asked for it (it goes on when another chat is opened). */
  const [toolCall, setToolCall] = useState<{ thread: string; text: string } | null>(null);
  const toolRunning = toolCall && toolCall.thread === thread?.id ? toolCall.text : null;
  const [images, setImages] = useState<AttachedImage[]>([]);
  // Attachments for the next message. `kind: "skill"` holds a ready skillBlock (NTI-38 `@` palette); the rest are
  // files fenced as data by fileBlock when sent.
  const [files, setFiles] = useState<{ name: string; text: string; kind?: "skill" }[]>([]);
  // NTI-38: the attached folders' file lists for the `@` palette, loaded the first time `@` is typed. `key` is the
  // attached folder ids in order, so attaching or detaching a folder reloads the lists.
  const [atFiles, setAtFiles] = useState<{ key: string; lists: { ws: string; name: string; files: WorkspaceFile[] }[] } | null>(null);
  // NTI-38: the palette item under the pointer or keyboard focus, and the short preview of its first lines.
  const [peek, setPeek] = useState<string | null>(null);
  const [preview, setPreview] = useState<{ ws: string; path: string; text: string; cut: boolean } | { ws: string; path: string; error: string } | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const composerRef = useRef<HTMLTextAreaElement>(null);
  const [now, setNow] = useState(() => Date.now());
  const [bypassAsk, setBypassAsk] = useState(false);
  const [bypassMinutes, setBypassMinutes] = useState(30);
  const [feedback, setFeedback] = useState<Record<string, "up" | "down">>(loadFeedback);
  const [renaming, setRenaming] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [addKind, setAddKind] = useState<AddKind>("now");
  const [editFrom, setEditFrom] = useState<number | null>(null);
  // SHP-6: goes up when a line of a diff got a note, so the tray above the message box reads again.
  const [reviewTick, setReviewTick] = useState(0);
  const [mode, setModeState] = useState<ChatMode>(() => (thread ? chatMode(thread.id) : "auto"));
  const [temp, setTempState] = useState<number>(() => (thread ? (tempOf.get(thread.id) ?? defaultTemp) : defaultTemp));
  const conv = thread?.conversationId ? (conversations.find((c) => c.id === thread.conversationId) ?? null) : null;
  const artifacts = useMemo(() => (thread ? projectArtifacts(board, projectId, thread.id) : []), [board, projectId, thread]);
  const parent = thread?.parentId ? board.threads.find((t) => t.id === thread.parentId) : null;
  const children = thread ? board.threads.filter((t) => t.parentId === thread.id && t.status !== "archived") : [];
  const streaming = conv?.turns.some((t) => t.streaming) ?? false;
  const canAdd = streaming && !!conv && !!activeStream(conv.id) && !compacting;
  const bypassMs = bypassLeft(project, now);
  // A Bypass chat whose window ran out works as Auto until the person turns it on again.
  const effMode: ChatMode = mode === "bypass" && bypassMs <= 0 ? "auto" : mode;

  // Ticks once a second only while a Bypass window is open (countdown).
  useEffect(() => {
    if (!project?.bypassUntil || project.bypassUntil <= Date.now()) return;
    const h = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(h);
  }, [project?.bypassUntil]);

  useEffect(() => {
    if (!thread) return;
    setModeState(chatMode(thread.id));
    setTempState(tempOf.get(thread.id) ?? defaultTemp);
    setStyleState(styleOf.get(thread.id) ?? "normal");
    setThinkingState(thinkOf.get(thread.id) ?? false);
    setWebState(webOf.get(thread.id) ?? false);
    setResearchState(researchOf.get(thread.id) ?? false);
    setMcpOnState(mcpOf.get(thread.id) ?? []);
    setConnectorsOpen(false);
    setGithubOpen(false);
    setPickOpen(false);
    setImages([]);
    setFiles([]);
    setRenaming(null);
    setConfirmDelete(false);
    setBypassAsk(false);
    setEditFrom(null);
  }, [thread?.id, defaultTemp]);

  const setWeb = (v: boolean) => {
    if (thread) webOf.set(thread.id, v);
    setWebState(v);
    if (!v) setResearch(false);
  };
  const setResearch = (v: boolean) => {
    if (thread) researchOf.set(thread.id, v);
    setResearchState(v);
    // Research always searches first.
    if (v && thread) {
      webOf.set(thread.id, true);
      setWebState(true);
    }
  };

  const setMcp = (id: string, on: boolean) => {
    const next = on ? [...new Set([...mcpOn, id])] : mcpOn.filter((x) => x !== id);
    if (thread) mcpOf.set(thread.id, next);
    setMcpOnState(next);
  };

  const setMode = (m: ChatMode) => {
    if (thread) setChatMode(thread.id, m);
    setModeState(m);
  };
  const setTemp = (v: number) => {
    if (thread) tempOf.set(thread.id, v);
    setTempState(v);
  };
  const setStyle = (v: ResponseStyle) => {
    if (thread) styleOf.set(thread.id, v);
    setStyleState(v);
  };
  const setThinking = (v: boolean) => {
    if (thread) thinkOf.set(thread.id, v);
    setThinkingState(v);
  };

  /** Bypass permissions: the shell asks the person in a native dialog before the window opens (bypassSet). */
  const startBypass = async (minutes: number) => {
    if (!project) return;
    const r = await act("bypassSet", { projectId: project.id, minutes });
    setBypassAsk(false);
    if (r.ok) {
      setNow(Date.now());
      setMode("bypass");
      toast("info", "Bypass permissions on", `For ${minutes} minutes models in this project may approve and run its checks. Stop bypass ends it at once.`);
    }
  };
  const stopBypass = async () => {
    if (!project) return;
    // The kill switch never needs a dialog.
    await act("bypassSet", { projectId: project.id, minutes: 0 });
    setNow(Date.now());
    if (mode === "bypass") setMode("auto");
  };
  const pickMode = (m: ChatMode) => {
    if (m === "bypass" && bypassMs <= 0) {
      setBypassAsk(true);
      return;
    }
    setBypassAsk(false);
    setMode(m);
  };

  // Models the proxy serves, for the picker (same source as the Chat view).
  const models = useAsync(async () => {
    const r = await bridge.proxy.call<{ models?: TagModel[] }>("tags");
    if (!r.ok) return { ok: false as const, error: r.error };
    // DEV-18: remember which models the NEXUS runtime serves (only those take a runtime thinking budget).
    for (const m of r.data.models ?? []) if (m.name && isRuntimeModel(m)) runtimeModels.add(String(m.name));
    return { ok: true as const, data: (r.data.models ?? []).map((m) => String(m.name ?? "")).filter(Boolean) };
  }, [proxyState]);
  const currentModel = conv?.model || thread?.model || fallbackModel;
  const { specs } = useLocalModelSpecs([proxyState]);
  const modelOptions = useMemo(() => {
    const specById = new Map(specs.map((s) => [s.id, s]));
    const names = new Set([...(models.data ?? []), ...specs.map((s) => s.id)]);
    const remoteIds = new Set(conns.remote.map((r) => r.value));
    if (!remoteIds.has(currentModel)) names.add(currentModel);
    // Local models first (with size/source specs), then models on saved Connections.
    return [
      ...[...names].map((n) => {
        const spec = specById.get(n);
        return { value: n, label: spec ? formatModelOptionLabel(spec) : n };
      }),
      ...conns.remote,
    ];
  }, [models.data, specs, currentModel, conns.remote]);
  const remote = parseRemoteModel(currentModel);

  const sys = useMemo(
    () => {
      if (!thread) return null;
      const base = chatSystemPrompt(focusOf(thread.kind), effMode, board, projectId, thread.summary, { style, thinking, research, tools: toolsPrompt(ctools.connectors), threadId: thread.id });
      // DEV-19: with a folder attached the model may propose whole files for review (nothing is written until kept).
      return workspaces.length ? { ...base, prompt: `${base.prompt}\n\n${FILE_PROMPT}` } : base;
    },
    [thread, effMode, board, projectId, style, thinking, research, ctools.connectors, workspaces.length],
  );
  const breakdown = useMemo(() => (thread && sys ? chatBreakdown(thread, project, sys, conv?.turns ?? []) : null), [thread, sys, conv, project]);

  /**
   * Runs the tool calls a reply asked for, one by one. SECURITY: only switched-on connectors and listed tools are
   * accepted (parseToolBlocks), the shell asks the person before every call (native dialog), and results go back
   * fenced as untrusted data (toolResultBlock). At most MAX_TOOL_ROUNDS rounds per person message, so a model cannot
   * loop on tools (CWE-400).
   */
  const runTools = async (reply: string) => {
    if (!thread) return;
    const tp = parseToolBlocks(reply, ctools.connectors);
    if (!tp.calls.length && !tp.skipped.length) return;
    if (!takeToolRound(thread.id)) {
      toast("info", "Tool calls stopped", `At most ${MAX_TOOL_ROUNDS} rounds of tool calls run per message. Send a message to continue.`);
      return;
    }
    const blocks: string[] = [];
    let declined = 0;
    for (const c of tp.calls) {
      const conn = ctools.connectors.find((x) => x.id === c.connector);
      const name = conn?.name ?? c.connector;
      setToolCall({ thread: thread.id, text: `${name}: ${c.tool}` });
      try {
        const r = await bridge.mcp.call(c.connector, c.tool, c.arguments);
        if (r.ok) blocks.push(toolResultBlock(name, c.tool, r.text, r.isError));
        else if (r.declined) {
          declined += 1;
          blocks.push(`${c.tool} on ${name} did not run: the person declined it.`);
        } else {
          if (r.code === "E_SIGN_IN") forgetConnectorTools(c.connector);
          blocks.push(`${c.tool} on ${name} did not run: ${r.error.replace(/\s+/g, " ").slice(0, 300)}`);
        }
      } finally {
        setToolCall(null);
      }
    }
    for (const sk of tp.skipped) blocks.push(`Skipped: ${sk}`);
    // When the person declined every call, stop here rather than asking the model again.
    if (tp.calls.length && declined === tp.calls.length && !tp.skipped.length) return;
    if (blocks.length) await send("Tool results", { toolResults: blocks });
  };
  // While this chat is open its answers' tool calls run from here at once (the shell asks before each); in a closed chat
  // they wait, and the card below asks the person.
  const runToolsRef = useRef(runTools);
  runToolsRef.current = runTools;
  useEffect(() => (thread ? openChat(thread.id, (reply) => void runToolsRef.current(reply)) : undefined), [thread?.id]);

  const send = async (message: string, opts: { compact?: boolean; toolResults?: string[]; wake?: boolean } = {}) => {
    if (!thread || !sys) return;
    // CWF-8: a coordinator wake is its own turn; it never takes the person's draft, files or pictures.
    if (opts.wake) opts = { ...opts, toolResults: [] };
    const fromPerson = !opts.compact && !opts.toolResults;
    let convId = thread.conversationId;
    if (!convId || !getState().conversations.some((c) => c.id === convId)) {
      convId = ensureConversation(currentModel);
      // An answer in a conversation the chat does not know would never be shown, so nothing is sent then (act says why).
      if (!(await act("threadUpdate", { id: thread.id, conversationId: convId })).ok) return;
    }
    if (editFrom !== null && fromPerson) {
      truncateTurns(convId, editFrom);
      setEditFrom(null);
    }
    if (fromPerson) {
      setText("");
      // Only the person's own message replaces what still waits and starts a new budget of tool rounds; a tool result, a
      // Compact or a coordinator message must not throw away changes the person has not decided on.
      resetNotices(thread.id);
    }
    const imgs = fromPerson && images.length ? images : [];
    if (remote && imgs.length) {
      // SECURITY: pictures never leave the machine through a connection (the shell refuses them too).
      toast("info", "Pictures stay on this computer", "Pick a local vision model to send pictures.");
      return;
    }
    const sentFiles = fromPerson ? files : [];
    if (fromPerson) {
      setFiles([]);
      setImages([]);
    }
    // Web search (and Research's page reads) through the shell: only when the person turned it on for this chat.
    let webText = "";
    if (fromPerson && web && conns.enabled && conns.hasSearch) {
      setSearching(true);
      try {
        const q = message.replace(/\s+/g, " ").trim().slice(0, 400);
        const r = await bridge.web.search(q);
        if (!r.ok) toast("info", "Web search did not work", r.error);
        else {
          const sources: WebSource[] = r.results.map((x) => ({ ...x }));
          if (research) {
            const pages = await Promise.allSettled(sources.slice(0, RESEARCH_PAGES).map((x) => bridge.web.fetch(x.url)));
            pages.forEach((pg, i) => {
              if (pg.status === "fulfilled" && pg.value.ok) sources[i].text = pg.value.page.text.slice(0, MAX_SOURCE_CHARS);
            });
          }
          if (sources.length) webText = webBlock(q, sources);
          else toast("info", "No web results", "The search returned nothing; the message goes without web sources.");
        }
      } finally {
        setSearching(false);
      }
    }
    // Attachments go with this message only, after a marker so the chat can fold them: text files and web text as
    // fenced data blocks, pictures as PNG (local vision models only).
    const extra = [...sentFiles.map((f) => (f.kind === "skill" ? f.text : fileBlock(f.name, f.text))), ...(webText ? [webText] : []), ...(opts.toolResults ?? [])];
    const note = imgs.length ? `[Attached images: ${imgs.map((x) => x.name).join(", ")}]\n` : "";
    const full = note + (extra.length ? message + ATTACH_MARK + extra.join("\n\n") : message);
    const follow = () =>
      trackReply(bridge, {
        threadId: thread.id,
        projectId: thread.projectId,
        convId,
        kind: opts.compact ? "compact" : "reply",
        model: currentModel,
        workspaceId: workspaces[0]?.id,
        connectors: ctools.connectors,
        sizes: { rulesChars: sys.rulesChars, boardChars: sys.boardChars, summaryChars: sys.summaryChars },
      });
    // SHP-9: with automatic checkpoints on (Plan, Checkpoints) this message remembers the files as they are now.
    const at = fromPerson && workspaces[0] ? await bridge.develop.act("rewindTurn", { workspaceId: workspaces[0].id }).catch(() => null) : null;
    const checkpoint = at?.ok ? (at.value as { checkpoint: string }).checkpoint : "";
    // SHP-5: the notes of the repository, when the person switched them on for it (Plan, Repository notes).
    const nr = fromPerson && workspaces[0] ? await bridge.develop.act("notesForTurn", { workspaceId: workspaces[0].id, message: message.slice(0, 20_000) }).catch(() => null) : null;
    const notes = nr?.ok ? (nr.value as { text: string }).text : "";
    if (remote) {
      const p = sendRemote(bridge, convId, full, remote, { systemPrompt: sys.prompt, temperature: temp, checkpoint, notes });
      follow();
      await p;
      persist(bridge);
      return;
    }
    const p = sendMessage(bridge, convId, full, {
      systemPrompt: sys.prompt,
      temperature: temp,
      checkpoint,
      notes,
      // DEV-18: Think on a NEXUS runtime model also sets the runtime's thinking budget (MPX-7), so the model cannot
      // close its thinking early; other models get the Think prompt only.
      ...(thinking && runtimeModels.has(currentModel) ? { thinkTokens: THINK_BUDGET_TOKENS } : {}),
      ...(imgs.length ? { images: imgs.map((x) => x.png) } : {}),
    });
    follow();
    if (await p) persist(bridge);
    // A Compact that could not start is reported with its reason by developReplies.
    else if (!opts.compact) toast("danger", "The message was not sent", "Check that the proxy service is running (Home).");
  };

  // CWF-8: wake this thread when coordinator messages arrive for it (lib/coordWake). The check reads the local
  // coordinator file only while this thread is open and has a coordinator role; the model is called only when there
  // is mail, so no thread ever polls another (owner rule 2026-12-06).
  const sendRef = useRef(send);
  sendRef.current = send;
  // The thread's coordinator role ("coordinator" | "worker"), or null; also shown in the footer (NTI-38).
  const [coordRole, setCoordRole] = useState<CoordRole | null>(null);
  const [wakeIdle, setWakeIdleState] = useState(false);
  useEffect(() => {
    if (!thread) return;
    setWakeIdleState(wakeOf.get(thread.id) ?? false);
    let stop = false;
    let busy = false;
    let timer: ReturnType<typeof setInterval> | null = null;
    const tick = async () => {
      if (busy || stop) return;
      busy = true;
      try {
        const r = await bridge.coord.get(projectId);
        if (!r.ok || stop) return;
        const rec = r.coord.roles.find((x) => x.threadId === thread.id);
        const has = !!rec;
        setCoordRole(rec?.role ?? null);
        if (has && !timer) timer = setInterval(() => void tick(), WAKE_CHECK_MS);
        if (!has || (r.coord.unread?.[thread.id] ?? 0) === 0) return;
        const res = await wakeThread(bridge, {
          threadId: thread.id,
          convId: thread.conversationId,
          wakeIdle: wakeOf.get(thread.id) ?? false,
          startTurn: (t) => sendRef.current(t, { wake: true }),
        });
        if (res.how === "answer") toast("info", "Coordinator", `${res.delivered} message(s) added to the running answer.`);
        else if (res.how === "turn") toast("info", "Coordinator", `${res.delivered} message(s) started this thread's next turn.`);
      } finally {
        busy = false;
      }
    };
    void tick();
    return () => {
      stop = true;
      if (timer) clearInterval(timer);
    };
  }, [bridge, projectId, thread?.id, thread?.conversationId]);
  const setWakeIdle = (v: boolean) => {
    setWakeIdleState(v);
    if (thread) wakeOf.set(thread.id, v);
  };

  const addToAnswer = async (message: string) => {
    if (!conv) return;
    const err = await injectMessage(bridge, conv.id, message, addKind);
    if (err) toast("info", "Not added", err);
    else setText("");
  };

  const stop = () => {
    const sId = conv ? activeStream(conv.id) : null;
    if (sId) void bridge.chat.cancel(sId);
  };

  const exportChat = () => {
    if (!conv || !thread) return;
    download(`${thread.title.replace(/[^\w.\- ]/g, "_").slice(0, 80) || "chat"}.md`, conversationMarkdown({ ...conv, title: thread.title }));
  };

  /** Share: a standalone page of the chat (no scripts, strict CSP), saved where the person chooses. No cloud link. */
  const shareChat = () => {
    if (!conv || !thread) return;
    const html = chatHtml(thread.title, currentModel, conv.turns.filter((t) => !t.error).map((t) => ({ role: t.role, content: splitThinking(t.content).answer })));
    download(`${thread.title.replace(/[^\w.\- ]/g, "_").slice(0, 80) || "chat"}.html`, html, "text/html");
    toast("ok", "Chat page saved", "A standalone page with no scripts. Attachments and web text are left out.");
  };

  /** Slash commands (Claude Code style). Returns true when `t` was a command. */
  const runSlash = (t: string): boolean => {
    const c = parseSlash(t);
    if (!c || !thread) return false;
    setText("");
    switch (c.cmd) {
      case "/context":
        showPanel("context");
        break;
      case "/compact":
        if (!streaming && conv?.turns.length) void send(COMPACT_PROMPT, { compact: true });
        break;
      case "/clear": {
        const fresh = ensureConversation(currentModel);
        void act("threadUpdate", { id: thread.id, conversationId: fresh, summary: "", contextTokens: 0 });
        resetNotices(thread.id);
        toast("info", "Chat cleared", "It continues in a fresh conversation; the old one stays in Chat.");
        break;
      }
      case "/mode":
        if ((CHAT_MODES as string[]).includes(c.arg)) pickMode(c.arg as ChatMode);
        else toast("info", "Modes", CHAT_MODES.join(", "));
        break;
      case "/model":
        if (c.arg && /^[\w.:\-/]{1,120}$/.test(c.arg)) {
          if (conv) setConversationModel(conv.id, c.arg);
          void act("threadUpdate", { id: thread.id, model: c.arg });
        }
        break;
      case "/style":
        if ((RESPONSE_STYLES as string[]).includes(c.arg)) setStyle(c.arg as ResponseStyle);
        else toast("info", "Styles", RESPONSE_STYLES.join(", "));
        break;
      case "/think":
        setThinking(!thinking);
        break;
      case "/panels":
        setPanels({ ...panels, open: panels.open.length ? [] : ["context", "subthreads"] });
        break;
      case "/export":
        exportChat();
        break;
      case "/rename":
        if (c.arg) void act("threadUpdate", { id: thread.id, title: c.arg.slice(0, 200) });
        else setRenaming(thread.title);
        break;
      case "/skill":
        // NTI-38: the model proposes one SKILL.md through the file review (Keep / Discard); nothing is written first.
        if (!workspaces[0]) toast("info", "Attach the project folder first", "The skill is proposed as a file in the attached folder, for you to keep or discard.");
        else if (!streaming) void send(skillFromChatPrompt(c.arg));
        break;
      default:
        toast("info", "Commands", SLASH_COMMANDS.map((x) => x.cmd).join(" "));
    }
    return true;
  };

  /**
   * Starts or ends dictation. Start: the shell opens the microphone window (asking once per run), then the page
   * records. End: the recording becomes WAV, the microphone window closes, and the local runtime's text is added
   * to the message box (never sent by itself).
   */
  const finishDictation = async () => {
    const rec = recording.current;
    recording.current = null;
    if (!rec) return;
    setVoice("transcribing");
    const wav = await rec.stop();
    void bridge.voice.arm(false);
    const r = await bridge.voice.transcribe(toBase64(wav));
    setVoice("idle");
    if (!r.ok) {
      toast("info", "Dictation did not work", r.error);
      return;
    }
    if (!r.text) {
      toast("info", "Nothing was heard", "Try again a little closer to the microphone.");
      return;
    }
    setText((t) => (t.trim() ? `${t.trimEnd()} ${r.text}` : r.text));
    composerRef.current?.focus();
  };
  const toggleDictation = async () => {
    if (voice === "transcribing") return;
    if (recording.current) {
      await finishDictation();
      return;
    }
    const armed = await bridge.voice.arm(true);
    if (!armed.ok) {
      if (armed.code !== "E_DECLINED") toast("info", "The microphone is off", armed.error);
      return;
    }
    try {
      recording.current = await startRecording(() => void finishDictation());
      setVoice("recording");
    } catch {
      void bridge.voice.arm(false);
      toast("info", "The microphone could not be opened", "Check that a microphone is connected and that the system allows NEXUS Desktop to use it.");
    }
  };
  /**
   * Reads an answer aloud through the local runtime, or stops the one being read. Code blocks are not read.
   */
  const toggleReadAloud = (turnId: string, answer: string) => {
    const wasThis = speakingTurn === turnId;
    speaking.current?.stop();
    speaking.current = null;
    setSpeakingTurn(null);
    if (wasThis) return;
    const pieces = speechPieces(answer);
    if (!pieces.length) {
      toast("info", "Nothing to read aloud", "This answer has no text outside code blocks.");
      return;
    }
    const player = speakPieces(pieces, (t) => bridge.voice.speak(t));
    speaking.current = player;
    setSpeakingTurn(turnId);
    void player.done.then((r) => {
      if (speaking.current !== player) return;
      speaking.current = null;
      setSpeakingTurn(null);
      if (!r.ok) toast("info", "Read aloud did not work", r.error);
    });
  };
  // A comparison left open when the chat changes or closes is stopped and removed (no stray conversation).
  const compareRef = useRef<{ conv: string; id: string } | null>(null);
  compareRef.current = compareId && conv ? { conv: conv.id, id: compareId } : null;
  useEffect(
    () => () => {
      const c = compareRef.current;
      if (c) endCompare(bridge, c.conv, c.id, false);
      setCompareId(null);
      setCompareOpen(false);
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [thread?.id],
  );
  useEffect(
    () => () => {
      speaking.current?.stop();
      speaking.current = null;
    },
    [],
  );
  useEffect(
    () => () => {
      if (recording.current) {
        recording.current.cancel();
        void bridge.voice.arm(false);
      }
      recording.current = null;
    },
    [],
  );

  const submit = () => {
    const t = text.trim();
    if (!t) return;
    if (!canAdd && runSlash(t)) return;
    if (canAdd) void addToAnswer(t);
    else if (!streaming) void send(t);
  };

  /** Reads picked files: pictures become PNG attachments, known text files become fenced blocks. */
  const attach = (list: File[]) => {
    const pics = list.filter((f) => f.type.startsWith("image/"));
    const texts = list.filter((f) => !f.type.startsWith("image/") && TEXT_FILE.test(f.name));
    const other = list.length - pics.length - texts.length;
    if (other > 0) toast("info", "Some files were skipped", "Attach pictures or text and code files.");
    void Promise.allSettled(pics.slice(0, MAX_IMAGES_PER_MESSAGE).map(toPngAttachment)).then((rs) => {
      const ok = rs.flatMap((r) => (r.status === "fulfilled" ? [r.value] : []));
      for (const r of rs) if (r.status === "rejected") toast("danger", "Picture not attached", r.reason instanceof Error ? r.reason.message : String(r.reason));
      if (ok.length) setImages((cur) => [...cur, ...ok].slice(0, MAX_IMAGES_PER_MESSAGE));
    });
    void Promise.all(
      texts.slice(0, MAX_TEXT_FILES).map(async (f) => {
        // SECURITY: read at most 256 KiB of a file (CWE-400); fileBlock cuts it to 64 KiB.
        const text = await f.slice(0, 256 * 1024).text();
        return { name: f.name, text };
      }),
    ).then((got) => {
      if (got.length) setFiles((cur) => [...cur, ...got].slice(0, MAX_TEXT_FILES));
    });
  };

  const rate = (turnId: string, v: "up" | "down") => {
    const next = { ...feedback };
    if (next[turnId] === v) delete next[turnId];
    else next[turnId] = v;
    localStorage.setItem(FEEDBACK_KEY, JSON.stringify(next));
    setFeedback(next);
  };

  // Ctrl+Shift+P shows or hides the side panels (keeps the last set to bring back).
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === "p") {
        e.preventDefault();
        if (panels.open.length) {
          lastPanels.current = panels.open;
          setPanels({ ...panels, open: [] });
        } else setPanels({ ...panels, open: lastPanels.current.length ? lastPanels.current : ["context"] });
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [panels]);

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

  // SHP-15: after a usage limit the person picked another model. The message goes out once, when this chat really uses
  // that model; tool results are part of it as text, so no tool runs again (CWE-694).
  const [switchTo, setSwitchTo] = useState<string | null>(null);
  useEffect(() => {
    if (!switchTo || currentModel !== switchTo) return;
    setSwitchTo(null);
    void retry();
  }, [switchTo, currentModel]);

  const editTurn = (t: ChatTurn, i: number) => {
    setText(t.content);
    setEditFrom(i);
  };

  // SHP-9: the message that the person wants to go back to, or to fork the chat after (ChatRewind.tsx).
  const [move, setMove] = useState<Move | null>(null);

  // A chat started from the project home or a prompt card sends its first message once, when it opens; one started
  // from the Agents library only fills the message box (NTI-PC-7), so nothing goes to a model until the person
  // picks one and presses Send.
  useEffect(() => {
    if (!thread || !pendingPrompt || pendingPrompt.threadId !== thread.id) return;
    clearPending();
    if (pendingPrompt.insertOnly) {
      setText(pendingPrompt.text);
      return;
    }
    void send(pendingPrompt.text);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [thread?.id, pendingPrompt]);

  const shown = artifacts.find((n) => n.id === openArtifact) ?? null;

  // Hooks stay above the no-thread return below, so every render calls the same hooks in the same order.
  // NTI-38 (Bionic-style footer): the branch of the first attached folder, read from .git/HEAD by the shell.
  const branch = useBranch(workspaces[0]?.id, thread?.id);
  // NTI-38 `@` palette: skills (skills/<name>/SKILL.md) and files of the first attached folder, plus the skills of
  // the other attached folders (another app's skills, such as ~/.claude/skills, attached by the person).
  const at = canAdd ? null : atQuery(text);
  const atWs = workspaces[0]?.id;
  const atKey = workspaces.map((w) => w.id).join(",");
  useEffect(() => {
    // Closing the palette drops the lists, so the next `@` lists files made since (a fresh, capped folder walk).
    if (!at) {
      if (atFiles) setAtFiles(null);
      return;
    }
    if (!atKey || atFiles?.key === atKey) return;
    let stop = false;
    const wss = workspaces.slice();
    // SECURITY: only folders the person attached (each through the shell's approval dialog) are walked; the walker
    // stays inside each folder, skips links and secret stores and is capped (workspace::files; CWE-22/59/400).
    void Promise.all(wss.map((w) => bridge.workspace.files(w.id))).then((rs) => {
      if (stop) return;
      const lists = rs.flatMap((r, i) => (r.ok ? [{ ws: wss[i].id, name: wss[i].name, files: r.files }] : []));
      setAtFiles({ key: atKey, lists });
    });
    return () => {
      stop = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [at !== null, atKey, atFiles, bridge]);
  const palette: PaletteItem[] =
    at && atFiles && atFiles.key === atKey ? paletteFrom(atFiles.lists.map((l, i) => ({ ...l, skillsOnly: i > 0 })), at.query) : [];
  // The preview follows the item under the pointer or keyboard focus, else the first item (the one Tab picks).
  const keyOf = (p: PaletteItem) => `${p.ws ?? atWs ?? ""}\n${p.path}`;
  const peeked = palette.find((p) => keyOf(p) === peek) ?? palette[0] ?? null;
  const peekWs = peeked ? (peeked.ws ?? atWs ?? null) : null;
  const peekPath = peeked?.path ?? null;
  useEffect(() => {
    if (!peekWs || !peekPath) return;
    let stop = false;
    // A short pause, so typing past several names reads only the one the person stops on.
    const timer = setTimeout(() => {
      // SECURITY: the same capped, inside-the-folder, text-only read as attaching (workspace::read; CWE-22/59/400);
      // nothing is attached or sent by a preview.
      void bridge.workspace.read(peekWs, peekPath).then((r) => {
        if (stop) return;
        setPreview(r.ok ? { ws: peekWs, path: peekPath, ...previewText(r.text) } : { ws: peekWs, path: peekPath, error: r.error });
      });
    }, 150);
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [peekWs, peekPath, bridge]);
  const shownPreview = preview && preview.ws === peekWs && preview.path === peekPath ? preview : null;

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

  const slashHints = text.startsWith("/") && !text.includes(" ") && !canAdd ? SLASH_COMMANDS.filter((c) => c.cmd.startsWith(text.trim())) : [];
  /** Attaches a picked file or skill to the next message and writes `@name` into the composer. */
  const pickMention = async (item: PaletteItem) => {
    const ws = item.ws ?? atWs;
    if (!ws || !at) return;
    if (files.length >= MAX_TEXT_FILES) return toast("info", "Attachment limit", `At most ${MAX_TEXT_FILES} files per message.`);
    // SECURITY: the shell reads inside the attached folder only, text only, capped (workspace::read; CWE-22/59/400).
    const r = await bridge.workspace.read(ws, item.path);
    if (!r.ok) return toast("danger", "Not attached", r.error);
    const skill = item.kind === "skill" ? (item.skill ?? skillNameOf(item.path)) : null;
    const next = skill ? { name: `skill ${skill}`, text: skillBlock(skill, r.text), kind: "skill" as const } : { name: item.path, text: r.text };
    setFiles((cur) => [...cur, next].slice(0, MAX_TEXT_FILES));
    setText(insertMention(text, at.at, item));
    composerRef.current?.focus();
  };
  const openArt = (id: string) => {
    setOpenArtifact(id);
    showPanel("artifacts");
  };

  return (
    <div className={`dev-chatview${paneCount ? ` with-panes panes-${panels.layout}` : ""}`} style={panels.layout === "columns" && paneCount > 1 ? { ["--panes" as string]: String(paneCount) } : undefined}>
      <section className="dev-chatview-main" aria-label={`Chat: ${thread.title}`}>
        <header className="dev-chat-head">
          <div className="dev-chat-head-title">
            {parent ? (
              <button type="button" className="linklike small" onClick={() => openThread(parent.id)}>
                {parent.title}
              </button>
            ) : null}
            {renaming !== null ? (
              <form
                className="row"
                onSubmit={(e) => {
                  e.preventDefault();
                  const v = renaming.trim();
                  if (v) void act("threadUpdate", { id: thread.id, title: v.slice(0, 200) });
                  setRenaming(null);
                }}
              >
                <Input aria-label="Chat title" value={renaming} maxLength={200} autoFocus onChange={(e) => setRenaming(e.target.value)} onKeyDown={(e) => e.key === "Escape" && setRenaming(null)} />
                <Button size="sm" type="submit">
                  Save
                </Button>
              </form>
            ) : (
              <h2 className="dev-tree-title">
                <button type="button" className="dev-title-btn" title="Rename" onClick={() => setRenaming(thread.title)}>
                  {thread.title}
                </button>
              </h2>
            )}
            <span className="row small">
              <Badge tone={STATUS_TONE[thread.status]}>{KIND_LABEL[thread.kind]}</Badge>
              {thread.summary ? <Badge tone="info">Compacted</Badge> : null}
              {bypassMs > 0 ? <Badge tone="danger">{`Bypass ${fmtLeft(bypassMs)}`}</Badge> : null}
            </span>
          </div>
          <div className="row dev-chat-tools">
            <Button
              size="sm"
              variant="ghost"
              aria-pressed={thread.starred}
              aria-label={thread.starred ? "Unstar chat" : "Star chat"}
              title={thread.starred ? "Unstar chat" : "Star chat"}
              onClick={() => void act("threadUpdate", { id: thread.id, starred: !thread.starred })}
            >
              {thread.starred ? "★" : "☆"}
            </Button>
            <Button size="sm" variant="ghost" icon="users" onClick={() => void startThread("subagent", `Subagent of ${thread.title}`.slice(0, 200), thread.id)}>
              Subthread
            </Button>
            {coordRole ? (
              <Button
                size="sm"
                variant="ghost"
                aria-pressed={wakeIdle}
                title="When coordinator messages arrive and this chat is idle, start its next turn with them. While it answers, they always go into the answer."
                onClick={() => setWakeIdle(!wakeIdle)}
              >
                {wakeIdle ? "Wake on messages: on" : "Wake on messages: off"}
              </Button>
            ) : null}
            <Select
              aria-label="Chat status"
              value={thread.status}
              onChange={(e) => void act("threadUpdate", { id: thread.id, status: e.target.value })}
              options={["active", "waiting", "done", "archived"].map((st) => ({ value: st, label: st === "archived" ? "archive" : st }))}
            />
            <Button size="sm" variant="ghost" icon="download" label="Export as Markdown" disabled={!conv?.turns.length} onClick={exportChat} />
            <Button size="sm" variant="ghost" icon="external" disabled={!conv?.turns.length} onClick={shareChat} title="Save the chat as a standalone page to share">
              Share
            </Button>
            {confirmDelete ? (
              <>
                <Button size="sm" variant="danger" onClick={() => void act("threadRemove", { id: thread.id })}>
                  Delete chat
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setConfirmDelete(false)}>
                  Keep
                </Button>
              </>
            ) : (
              <Button size="sm" variant="ghost" icon="trash" label="Delete chat" onClick={() => setConfirmDelete(true)} />
            )}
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
        <div className="dev-panel-toggles row small" role="group" aria-label="Side panels">
          {SIDE_PANELS.map((pnl) => (
            <button
              key={pnl}
              type="button"
              className={`dev-panel-toggle${panels.open.includes(pnl) ? " on" : ""}`}
              aria-pressed={panels.open.includes(pnl)}
              onClick={() => setPanels({ ...panels, open: togglePanel(panels.open, pnl) })}
            >
              <Icon name={PANEL_ICON[pnl]} size={13} /> {SIDE_PANEL_LABEL[pnl]}
              {pnl === "subthreads" && children.length ? ` (${children.length})` : pnl === "artifacts" && artifacts.length ? ` (${artifacts.length})` : pnl === "context" && breakdown ? ` ${pct}%` : ""}
            </button>
          ))}
          {allModPanels.map((m) => (
            <button key={m.key} type="button" className={`dev-panel-toggle${modOpen.includes(m.key) ? " on" : ""}`} aria-pressed={modOpen.includes(m.key)} title={t("mods.from", { mod: m.key })} onClick={() => toggleMod(m.key)}>
              <Icon name="layers" size={13} /> {m.title}
            </button>
          ))}
        </div>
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
        <div className="dev-chat" aria-live="polite">
          {conv?.turns.length ? (
            conv.turns.map((t, i) => {
              const att = t.role === "user" ? splitAttachments(t.content) : null;
              const parts = t.role === "assistant" ? splitThinking(t.content) : { thinking: "", answer: att?.text ?? t.content };
              return (
                <div key={t.id} className={`dev-turn ${t.role}${editFrom !== null && i >= editFrom ? " editing" : ""}`}>
                  <div className="dev-turn-head muted small">
                    {t.role === "assistant" ? <span>{t.model || "Model"}</span> : <span className="sr-only">You</span>}
                    {!t.streaming ? (
                      <span className="dev-turn-actions">
                        <Button size="sm" variant="ghost" icon="copy" label="Copy" onClick={() => void navigator.clipboard?.writeText(parts.answer)} />
                        {t.role === "user" && !streaming ? <Button size="sm" variant="ghost" icon="edit" label="Edit and resend" onClick={() => editTurn(t, i)} /> : null}
                        {streaming ? null : <MoveButton turn={t} canFork={!!workspaces[0]} pick={setMove} />}
                        {t.role === "assistant" && t.id === lastAssistant?.id && !streaming ? <Button size="sm" variant="ghost" icon="refresh" label="Retry" onClick={() => void retry()} /> : null}
                        {t.role === "assistant" && t.id === lastAssistant?.id && !streaming && !remote && !t.error ? (
                          <Button size="sm" variant="ghost" icon="layers" label="Compare" aria-expanded={compareOpen} onClick={() => setCompareOpen((v) => !v)} />
                        ) : null}
                        {t.role === "assistant" && parts.answer ? (
                          <Button
                            size="sm"
                            variant="ghost"
                            icon="volume"
                            label={speakingTurn === t.id ? "Stop reading" : "Read aloud"}
                            aria-pressed={speakingTurn === t.id}
                            onClick={() => toggleReadAloud(t.id, parts.answer)}
                          />
                        ) : null}
                        {t.role === "assistant" ? (
                          <>
                            <Button size="sm" variant="ghost" aria-pressed={feedback[t.id] === "up"} aria-label="Good response" title="Good response" onClick={() => rate(t.id, "up")}>
                              👍
                            </Button>
                            <Button size="sm" variant="ghost" aria-pressed={feedback[t.id] === "down"} aria-label="Bad response" title="Bad response" onClick={() => rate(t.id, "down")}>
                              👎
                            </Button>
                          </>
                        ) : null}
                      </span>
                    ) : null}
                  </div>
                  {parts.thinking ? (
                    <details className="dev-thinking" open={t.streaming && !parts.answer}>
                      <summary className="small muted">
                        <Icon name="sparkles" size={13} /> Thinking
                      </summary>
                      <Markdown text={parts.thinking} />
                    </details>
                  ) : null}
                  {t.error ? <Callout tone="danger">{t.error}</Callout> : <Markdown text={(t.role === "assistant" ? stripFileBlocks(parts.answer) : parts.answer) || (t.streaming ? "…" : "")} />}
                  {t.limit && conv && t.id === lastAssistant?.id && !streaming ? (
                    <UsageLimitNote
                      limit={t.limit}
                      current={currentModel}
                      models={modelOptions}
                      busy={switchTo !== null}
                      onSwitch={(m) => {
                        setConversationModel(conv.id, m);
                        void act("threadUpdate", { id: thread.id, model: m });
                        setSwitchTo(m);
                      }}
                    />
                  ) : null}
                  {t.role === "assistant" && !t.streaming && !t.error && workspaces[0] && thread
                    ? (() => {
                        // DEV-19: proposed file changes in this answer become a reviewable task card.
                        const fc = parseFileChanges(parts.answer);
                        return fc.changes.length || fc.skipped.length ? (
                          <ChangesCard changes={fc.changes} skipped={fc.skipped} workspaceId={workspaces[0].id} threadId={thread.id} board={board} act={(a, p) => act(a, p)} onNote={() => setReviewTick((n) => n + 1)} />
                        ) : null;
                      })()
                    : null}
                  {att?.attachments ? (
                    <details className="dev-attached">
                      <summary className="small muted">
                        <Icon name="book" size={13} /> Attachments and web sources (sent as data)
                      </summary>
                      <pre className="dev-attached-text">{att.attachments}</pre>
                    </details>
                  ) : null}
                  {t.stats?.completionTokens ? (
                    <div className="muted small num">
                      {t.stats.promptTokens ?? "?"} in · {t.stats.completionTokens} out{t.stats.totalMs ? ` · ${(t.stats.totalMs / 1000).toFixed(1)} s` : ""}
                    </div>
                  ) : null}
                </div>
              );
            })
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
                <ArtifactTile key={n.id} note={n} active={n.id === shown?.id && panels.open.includes("artifacts")} onOpen={() => openArt(n.id)} />
              ))}
            </div>
          ) : null}
        </div>
        {conv ? (
          <ChatRewind
            conv={conv}
            streaming={streaming}
            workspaces={workspaces}
            refreshWorkspaces={refreshWorkspaces}
            startThread={startThread}
            move={streaming ? null : move}
            close={() => setMove(null)}
            onText={(x) => {
              setEditFrom(null);
              setText(x);
            }}
          />
        ) : null}
        {(compareOpen || compareId) && conv ? (
          <ComparePane
            convId={conv.id}
            current={currentModel}
            answer={lastAssistant}
            models={models.data ?? []}
            compareId={compareId}
            onChange={setCompareId}
            onClose={() => setCompareOpen(false)}
            systemPrompt={sys?.prompt}
            temperature={temp}
          />
        ) : null}
        {/* SHP-6: notes on diff lines. SECURITY: a chat that waits for the person gets none (the shell checks it too). */}
        {workspaces[0] ? (
          <ReviewTray
            key={`${thread.id} ${workspaces[0].id}`}
            workspaceId={workspaces[0].id}
            threadId={thread.id}
            streaming={streaming}
            asking={!!proposals || !!askedTools || thread.status === "waiting"}
            tick={reviewTick}
            onPrompt={(x) => {
              setText((now) => (now.trim() ? `${now}\n\n${x}` : x));
              composerRef.current?.focus();
            }}
          />
        ) : null}
        {/* SHP-7: a place on a web page for the agent. Only fills the message box; the person sends it. */}
        {pickOpen ? (
          <PagePicker
            room={MAX_IMAGES_PER_MESSAGE - images.length}
            onImages={(x) => setImages((cur) => [...cur, ...x].slice(0, MAX_IMAGES_PER_MESSAGE))}
            onPrompt={(x) => {
              setText((now) => (now.trim() ? `${now}\n\n${x}` : x));
              composerRef.current?.focus();
            }}
            onClose={() => setPickOpen(false)}
          />
        ) : null}
        {proposals ? (
          <Card className="dev-proposals" title={`Proposed board changes (${proposals.actions.length})`} subtitle={`${proposals.note || "Plan mode: nothing changed yet."} Applied changes keep the model's limited rights.`}>
            <ul className="plain-list">
              {proposals.actions.map((a, i) => (
                <li key={i} className="row small">
                  <code className="dev-tree-title">{describeAction(a)}</code>
                  <Button
                    size="sm"
                    onClick={() => void applyAccepted(bridge, { threadId: thread.id, projectId: thread.projectId, workspaceId: proposals.workspaceId }, takeProposals(thread.id, i))}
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
                onClick={() => void applyAccepted(bridge, { threadId: thread.id, projectId: thread.projectId, workspaceId: proposals.workspaceId }, takeProposals(thread.id))}
              >
                Apply all
              </Button>
              <Button size="sm" variant="ghost" onClick={() => void takeProposals(thread.id)}>
                Dismiss
              </Button>
            </div>
          </Card>
        ) : null}
        {askedTools ? (
          <Card className="dev-proposals" title={`Tool calls that wait for you (${askedTools.wanted.length})`} subtitle="This answer ended while the chat was not open. Nothing has run yet.">
            <ul className="plain-list small">
              {askedTools.wanted.map((w, i) => (
                <li key={i}>
                  <code>{w}</code>
                </li>
              ))}
              {askedTools.skipped.map((w, i) => (
                <li key={`s${i}`} className="muted">{`Cannot run: ${w}`}</li>
              ))}
            </ul>
            <div className="row">
              {/* SECURITY: this only starts the calls; the shell still asks before each one (NIST AC-6). */}
              <Button
                size="sm"
                variant="primary"
                disabled={!ctools.connectors.length || streaming}
                onClick={() => {
                  const reply = takeTools(thread.id);
                  if (reply) void runTools(reply);
                }}
              >
                Ask me for each call
              </Button>
              <Button size="sm" variant="ghost" onClick={() => void takeTools(thread.id)}>
                Do not run them
              </Button>
              {!ctools.connectors.length ? <span className="muted small">The connectors of this chat are off or still loading.</span> : null}
            </div>
          </Card>
        ) : null}
        {lastApplied ? (
          <Callout tone={lastApplied.skipped.length ? "warn" : "ok"} title={lastApplied.applied.length ? "Board updated from the reply" : "Board changes skipped"}>
            {lastApplied.applied.length ? <div className="small">Applied: {lastApplied.applied.join(" · ")}</div> : null}
            {lastApplied.skipped.length ? <div className="small">Skipped: {lastApplied.skipped.join(" · ")}</div> : null}
          </Callout>
        ) : null}
        {mode === "bypass" && bypassMs <= 0 ? (
          <Callout tone="info" title="Bypass permissions ended">
            This chat works as Auto until you turn Bypass on again.
          </Callout>
        ) : null}
        {bypassMs > 0 ? (
          <div className="dev-bypass-banner row small" role="status">
            <Icon name="alert" size={14} />
            <span>
              <strong>Bypass permissions on</strong> for this project, {fmtLeft(bypassMs)} left. Models may approve and run its checks without asking; shells, inline code and sudo still ask.
            </span>
            <span style={{ flex: 1 }} />
            <Button size="sm" variant="danger" onClick={() => void stopBypass()}>
              Stop bypass
            </Button>
          </div>
        ) : null}
        {bypassAsk ? (
          <Card className="dev-bypass-ask" title="Turn on Bypass permissions?">
            <p className="small">
              For the time you pick, models in this project&apos;s chats may approve and run its checks without asking you for each command. Build tools like cargo or npm run the
              project&apos;s own scripts, so only do this for code you trust. Shell commands, inline code and anything that raises privileges still ask you. Runs stay inside the attached folder,
              without your keys, and every run is logged. The app asks you once more in its own dialog.
            </p>
            <div className="row">
              <Select
                aria-label="Bypass length"
                value={String(bypassMinutes)}
                options={[15, 30, 60].map((m) => ({ value: String(m), label: `${m} minutes` }))}
                onChange={(e) => setBypassMinutes(Number(e.target.value))}
              />
              <Button variant="danger" icon="shield" onClick={() => void startBypass(bypassMinutes)}>
                Turn on
              </Button>
              <Button variant="ghost" onClick={() => setBypassAsk(false)}>
                Cancel
              </Button>
            </div>
          </Card>
        ) : null}
        <form
          className={`dev-composer${canAdd ? " adding" : ""}${effMode === "bypass" ? " bypass" : ""}`}
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => {
            e.preventDefault();
            attach(Array.from(e.dataTransfer.files ?? []));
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
          {connectorsOpen ? (
            <ConnectorsMenu
              web={web}
              research={research}
              setWeb={setWeb}
              setResearch={setResearch}
              repos={project?.repos ?? []}
              conns={conns}
              mcpOn={mcpOn}
              setMcp={setMcp}
              mcpFailed={ctools.failed}
              openGithub={() => {
                setConnectorsOpen(false);
                setGithubOpen(true);
              }}
              onClose={() => setConnectorsOpen(false)}
            />
          ) : null}
          {githubOpen ? (
            <GithubPicker
              repos={project?.repos ?? []}
              onAdd={(got) => {
                setFiles((cur) => [...cur, ...got].slice(0, MAX_TEXT_FILES));
                setGithubOpen(false);
              }}
              onClose={() => setGithubOpen(false)}
            />
          ) : null}
          {images.length || files.length ? (
            <div className="row small dev-attachments" aria-label="Attachments">
              {images.map((img, i) => (
                <span key={`i${i}`} className="dev-env-chip">
                  <Icon name="eye" size={13} /> {img.name}
                  <button type="button" className="linklike" aria-label={`Remove ${img.name}`} onClick={() => setImages((cur) => cur.filter((_, j) => j !== i))}>
                    ×
                  </button>
                </span>
              ))}
              {files.map((f, i) => (
                <span key={`f${i}`} className="dev-env-chip">
                  <Icon name="book" size={13} /> {f.name}
                  <button type="button" className="linklike" aria-label={`Remove ${f.name}`} onClick={() => setFiles((cur) => cur.filter((_, j) => j !== i))}>
                    ×
                  </button>
                </span>
              ))}
            </div>
          ) : null}
          {/* A labelled list of buttons (not listbox/option): an option may not hold a button (axe nested-interactive, WCAG 4.1.2). */}
          {slashHints.length ? (
            <ul className="plain-list dev-slash" aria-label="Commands">
              {slashHints.map((c) => (
                <li key={c.cmd}>
                  <button type="button" className="dev-pane-row" onClick={() => setText(c.args ? `${c.cmd} ` : c.cmd)}>
                    <code>{c.cmd}</code>
                    {c.args ? <span className="muted small">{c.args}</span> : null}
                    <span className="muted small">{c.help}</span>
                  </button>
                </li>
              ))}
            </ul>
          ) : null}
          {palette.length ? (
            <div className="dev-slash dev-palette">
              <ul className="plain-list" aria-label="Skills and files">
                {palette.map((p, i) => (
                  <li key={keyOf(p)}>
                    <button type="button" className="dev-pane-row" onClick={() => void pickMention(p)} onMouseEnter={() => setPeek(keyOf(p))} onFocus={() => setPeek(keyOf(p))}>
                      <Badge tone={p.kind === "skill" ? "info" : "neutral"}>{p.kind}</Badge>
                      <span className="dev-tree-title">{p.label}</span>
                      {p.from ? <span className="muted small">{`from ${p.from}`}</span> : null}
                      {i === 0 ? <kbd className="small">Tab</kbd> : null}
                    </button>
                  </li>
                ))}
              </ul>
              {shownPreview ? (
                // SECURITY: file text is rendered as React text (escaped, CWE-79) after previewText made hidden and
                // bidi characters visible (CWE-451) and cut it to 12 lines / 2,000 characters (CWE-400).
                "error" in shownPreview ? (
                  <p className="muted small">{`No preview: ${shownPreview.error}`}</p>
                ) : (
                  <figure className="dev-palette-preview">
                    <figcaption className="muted small">{shownPreview.cut ? `${shownPreview.path} (start)` : shownPreview.path}</figcaption>
                    <pre aria-label={`Preview of ${shownPreview.path}`}>{shownPreview.text || "(empty file)"}</pre>
                  </figure>
                )
              ) : null}
              <p className="muted small">Tab in the message box picks the first one. Skills come from skills/NAME/SKILL.md in the attached folders; attach another app's skills folder (such as ~/.claude/skills), or the folder of one skill, in Chat › Workspace to list its skills too.</p>
            </div>
          ) : null}
          <TextArea
            ref={composerRef}
            aria-label="Message"
            rows={3}
            value={text}
            maxLength={100000}
            onChange={(e) => setText(e.target.value)}
            placeholder={canAdd ? "Add to the answer while it is being written…" : "Reply, type / for commands, or tell the model to update goals, todos, the roadmap or an artifact"}
            onKeyDown={(e) => {
              if (e.key === "Tab" && palette.length) {
                e.preventDefault();
                void pickMention(palette[0]);
              } else if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                submit();
              } else if (e.key === "Escape" && streaming) {
                e.preventDefault();
                stop();
              }
            }}
          />
          <input
            ref={fileInput}
            type="file"
            multiple
            className="sr-only"
            aria-label="Attach files"
            accept="image/*,.md,.txt,.rs,.ts,.tsx,.js,.jsx,.mjs,.py,.json,.toml,.yaml,.yml,.csv,.html,.css,.sh,.ps1,.go,.java,.c,.h,.cpp,.hpp,.sql,.xml,.log"
            onChange={(e) => {
              const list = Array.from(e.target.files ?? []);
              e.target.value = "";
              attach(list);
            }}
          />
          <div className="dev-envbar" role="group" aria-label="Chat environment">
            <Button size="sm" variant="ghost" icon="plus" label="Attach pictures or files" onClick={() => fileInput.current?.click()} />
            {canRecord() ? (
              <Button
                size="sm"
                variant={voice === "recording" ? "primary" : "ghost"}
                icon={voice === "recording" ? "stop" : "mic"}
                busy={voice === "transcribing"}
                label={voice === "recording" ? "Stop dictation" : "Dictate"}
                aria-pressed={voice === "recording"}
                onClick={() => void toggleDictation()}
              />
            ) : null}
            <Button size="sm" variant="ghost" icon="eye" label={t("pick.title")} aria-expanded={pickOpen} onClick={() => setPickOpen((v) => !v)} />
            <Button size="sm" variant="ghost" icon="zap" label="Connectors" aria-expanded={connectorsOpen} onClick={() => setConnectorsOpen((v) => !v)} />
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
            <ModelSpecBadges modelId={currentModel} specs={specs} />
            <div className="dev-env-modes" role="radiogroup" aria-label="Mode">
              {CHAT_MODES.map((m) => (
                <button
                  key={m}
                  type="button"
                  role="radio"
                  aria-checked={effMode === m}
                  title={CHAT_MODE_HINT[m]}
                  className={`dev-env-mode${effMode === m ? " on" : ""}${m === "bypass" ? " danger" : ""}`}
                  onClick={() => pickMode(m)}
                >
                  {CHAT_MODE_LABEL[m]}
                </button>
              ))}
            </div>
            <Select aria-label="Style" className="dev-env-style" value={style} options={RESPONSE_STYLES.map((v) => ({ value: v, label: STYLE_LABEL[v] }))} onChange={(e) => setStyle(e.target.value as ResponseStyle)} />
            <button type="button" className={`dev-env-chip toggle${thinking ? " on" : ""}`} aria-pressed={thinking} title={runtimeModels.has(currentModel) ? `Extended thinking: the model reasons first (at least ${THINK_BUDGET_TOKENS} tokens on the NEXUS runtime), shown folded` : "Extended thinking: the model reasons first, shown folded"} onClick={() => setThinking(!thinking)}>
              <Icon name="sparkles" size={13} /> Think
            </button>
            {web ? (
              <button type="button" className="dev-env-chip toggle on" aria-pressed="true" title={research ? "Research: searches and reads the top pages. Click to turn off." : "Web search is on for this chat. Click to turn off."} onClick={() => setWeb(false)}>
                <Icon name={research ? "search" : "globe"} size={13} /> {searching ? "Searching…" : research ? "Research" : "Web"}
              </button>
            ) : null}
            {ctools.connectors.length || toolRunning ? (
              <span className="dev-env-chip" title="Connector tools are on for this chat; you approve each call">
                <Icon name="zap" size={13} /> {toolRunning ? `Running ${toolRunning}…` : `${ctools.connectors.length} connector${ctools.connectors.length === 1 ? "" : "s"}`}
              </span>
            ) : null}
            {remote ? (
              <span className="dev-env-chip" title="This model runs on a saved connection: messages leave this computer (you are asked once per connection per run)">
                <Icon name="link" size={13} /> remote
              </span>
            ) : null}
            <Button size="sm" variant="ghost" icon="settings" aria-expanded={settingsOpen} onClick={() => setSettingsOpen((v) => !v)}>
              {`T ${temp}`}
            </Button>
            <span className="dev-env-chip" title={attached ? `${attached} folder${attached === 1 ? "" : "s"} attached this session` : "No folder attached (Checks › attach)"}>
              <Icon name="folder" size={13} /> {attached}
            </span>
            <span className="dev-env-chip" title={`${knowledgeCount} knowledge entr${knowledgeCount === 1 ? "y" : "ies"} in the project`}>
              <Icon name="book" size={13} /> {knowledgeCount}
            </span>
            {branch ? (
              <span className="dev-env-chip branch" title={`Branch of the attached folder: ${branch}`}>
                <Icon name="flow" size={13} /> {branch}
              </span>
            ) : null}
            {thread ? (
              <span className="dev-env-chip role" title={`Role: ${footerRole(KIND_LABEL[thread.kind], coordRole)}`}>
                <Icon name="users" size={13} /> {footerRole(KIND_LABEL[thread.kind], coordRole)}
              </span>
            ) : null}
            <span style={{ flex: 1 }} />
            {breakdown ? (
              <button
                type="button"
                className={`dev-env-context level-${breakdown.level}`}
                aria-label={`Context ${pct}% used. Open the context window`}
                onClick={() => showPanel("context")}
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
            ) : null}
            {streaming ? (
              <Button variant="ghost" icon="stop" label="Stop (Esc)" onClick={stop} />
            ) : (
              <Button type="submit" variant="primary" icon="send" disabled={searching || (!text.trim() && !images.length && !files.length)} label={editFrom !== null ? "Resend" : "Send"} />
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
              <span className="muted small">{CHAT_MODE_HINT[effMode]}</span>
            </div>
          ) : null}
        </form>
      </section>
      <DevelopSidePanels
        open={panels.open}
        layout={panels.layout}
        setLayout={(l) => setPanels({ ...panels, layout: l })}
        close={(pnl) => setPanels({ ...panels, open: panels.open.filter((x) => x !== pnl) })}
        mods={openMods}
        closeMod={toggleMod}
        board={board}
        projectId={projectId}
        thread={thread}
        breakdown={breakdown}
        streaming={streaming}
        compacting={compacting}
        onCompact={() => void send(COMPACT_PROMPT, { compact: true })}
        artifacts={artifacts}
        shownArtifact={shown}
        openArtifact={openArt}
        openThread={openThread}
        startSubthread={() => void startThread("subagent", `Subagent of ${thread.title}`.slice(0, 200), thread.id)}
        model={currentModel}
        mode={effMode}
        style={style}
        thinking={thinking}
        temp={temp}
        workspaces={workspaces}
        now={now}
        onStopBypass={() => void stopBypass()}
      />
    </div>
  );
}

/** Icons of the side-panel toggles. */
const PANEL_ICON: Record<SidePanel, "gauge" | "users" | "book" | "layers" | "terminal" | "monitor"> = {
  context: "gauge",
  subthreads: "users",
  artifacts: "book",
  progress: "layers",
  rail: "terminal",
  environment: "monitor",
};

export type { DevThread, ThreadKind };
