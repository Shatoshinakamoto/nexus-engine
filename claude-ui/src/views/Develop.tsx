/**
 * File: claude-ui/src/views/Develop.tsx
 * Purpose: The Develop tab (owner request 2026-12-05, plan DEV-1..DEV-9 in
 *          docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md), laid out like the Claude desktop app:
 *            - a left rail (DevelopRail) with New chat, search, Chats / Projects / Artifacts, Starred, every project
 *              with its chats and subthreads, Recents and Archived, the same on every section;
 *            - a mode bar at the top (like Claude desktop's mode switcher) for the sections Chat · Agents & swarm ·
 *              Brainstorm & Research · Plan · Todos · Goals · Roadmap · Checks · Credits · Routing;
 *            - the project page (composer, prompt cards, chats, Project knowledge), the open chat with its artifacts
 *              panel and "context shrank" notice, and the section boards;
 *            - (2026-12-06) a Claude-style warm dark theme scoped to this page (toggle back to the app theme), a
 *              collapsible rail, and keyboard shortcuts (Ctrl+K, Ctrl+Shift+O, Ctrl+B, Ctrl+/; Ctrl = Cmd on macOS).
 *          Models drive the board from chat: replies end with ```nexus-develop action blocks (lib/develop.ts) that the
 *          app applies with the model's reduced rights, so the person only has to text the model. The same board is
 *          reachable from a terminal and any MCP client through `nexus-develop` (claude-rust core/src/bin).
 * Inputs: bridge `develop.get` / `develop.act`, `workspace.list` / `workspace.attach`, `connections.list`, chat.
 * Security: every value renders as React text (no HTML; CWE-79). Model-driven changes use `as: "model"` so the
 *          shell applies the model actor's limits (cannot approve/run checks unless the person opened a Bypass window, confirm credits, change routing,
 *          project instructions or archiving, or force done; NIST AC-6). Commands run only after a native approval
 *          of the exact argv (shell side).
 * Attribution: layout follows Claude desktop (Anthropic) and Antigravity's agent manager (Google); queue follows
 *          FocusQueue. Ideas only; see CREDITS.md.
 */

import { Fragment, lazy, Suspense, useCallback, useEffect, useMemo, useState } from "react";
import type { DevBoard, ThreadKind } from "../bridge/develop-types";
import type { ConnectionInfo, ServiceStatus, WorkspaceInfo } from "../bridge/types";
import { Badge, Button, Callout, Card, CodeBlock, EmptyState, Field, KeyValues, Select, Skeleton, Tabs } from "../components/ui";
import { useBridge } from "../lib/bridge-context";
import { followEvents, needsBoard } from "../lib/developEvents";
import { newThreadKind, type DevSection } from "../lib/develop";
import { localProxyAddress } from "../lib/localProxy";
import { navigate, setState, toast, useApp } from "../lib/store";
import { useOwnFirst } from "../lib/threadFolder";
import DevelopRail from "../components/develop/DevelopRail";
import { SubPanelHub } from "../components/SubPanelHub";
import { ensureConversation } from "./developConversation";
import { onBoardChanged } from "./developReplies";

const DevelopThreads = lazy(() => import("../components/develop/DevelopThreads"));
const DevelopNotes = lazy(() => import("../components/develop/DevelopNotes"));
const DevelopQueue = lazy(() => import("../components/develop/DevelopQueue"));
const DevelopRouting = lazy(() => import("../components/develop/DevelopRouting"));
// Coordinator workflows (plan CWF-9, 2026-12-07); remove this line and its tab/route to drop the panel.
const DevelopCoordinator = lazy(() => import("../components/develop/DevelopCoordinator"));
const DevelopTeams = lazy(() => import("../components/develop/DevelopTeams"));
// Quality hub (plan QAH-5, 2026-12-07): Security / Optimization / Latency auditors with Docs, Checks and Credits as
// sub-panels. The old sections stay reachable (rail, links) and open the hub on their own sub-panel.
const DevelopQuality = lazy(() => import("../components/develop/DevelopQuality"));
const DevelopAgents = lazy(() => import("../components/develop/DevelopAgents"));
const DevelopProject = lazy(() => import("../components/develop/DevelopProject"));
const ProjectHome = lazy(() => import("../components/develop/DevelopHome").then((m) => ({ default: m.ProjectHome })));
const ProjectsGrid = lazy(() => import("../components/develop/DevelopHome").then((m) => ({ default: m.ProjectsGrid })));
const ArtifactsView = lazy(() => import("../components/develop/DevelopHome").then((m) => ({ default: m.ArtifactsView })));

/** Kept for the panels written before the redesign: the section names they switch to. */
export type DevTab = "threads" | "agents" | "ideas" | "plan" | "checks" | "credits" | "routing" | "project";

const TAB_TO_SECTION: Record<DevTab, DevSection> = {
  threads: "chats",
  agents: "agents",
  ideas: "ideas",
  plan: "plan",
  checks: "checks",
  credits: "credits",
  routing: "routing",
  project: "settings",
};

/** What every panel gets: the board, the open project, a refresh and the bridge action helper. */
export interface DevPanelProps {
  board: DevBoard;
  projectId: string;
  refresh: () => Promise<void>;
  act: (action: Parameters<ReturnType<typeof useBridge>["develop"]["act"]>[0], payload: Record<string, unknown>, as?: "person" | "model") => Promise<{ ok: boolean; value?: unknown; error?: string }>;
  workspaces: WorkspaceInfo[];
  refreshWorkspaces: () => Promise<void>;
  openThread: (threadId: string) => void;
  openTab: (tab: DevTab) => void;
  selectedThread: string | null;
  /**
   * Starts a chat (thread + conversation) in the project and opens it; `prompt` is sent once it opens, or with
   * `insertOnly` only put in the message box for the person to read, edit and send (NTI-PC-7: an Agents library
   * profile was sent at once, and with no model chosen it failed with an upstream 404).
   */
  startThread: (kind: ThreadKind, title: string, parentId?: string | null, prompt?: string, opts?: { insertOnly?: boolean; prepare?: (threadId: string) => Promise<boolean> }) => Promise<void>;
  /** The first message of a chat started from the project page, sent (or only inserted) when that chat opens. */
  pendingPrompt: { threadId: string; text: string; insertOnly?: boolean } | null;
  clearPending: () => void;
  /** Goes up when another program changed the coordinator or merge queue file (SHP-13); panels read again then. */
  changeTick?: number;
}

export function DevelopView() {
  const bridge = useBridge();
  const defaultModel = useApp((s) => s.config?.chat.defaultModel) || "llama3.2";
  const [board, setBoard] = useState<DevBoard | null>(null);
  const [error, setError] = useState("");
  const [projectId, setProjectId] = useState<string>("");
  const [section, setSection] = useState<DevSection>("chats");
  const [selectedThread, setSelectedThread] = useState<string | null>(null);
  const [workspaces, setWorkspaces] = useState<WorkspaceInfo[]>([]);
  const [gateway, setGateway] = useState(false);
  const [pendingPrompt, setPendingPrompt] = useState<{ threadId: string; text: string; insertOnly?: boolean } | null>(null);
  // Claude-style warm dark theme for this page (owner 2026-12-06); "app" follows the app's own theme instead.
  const [theme, setThemeState] = useState<"claude" | "app">(() => (localStorage.getItem("nexus.develop.theme") === "app" ? "app" : "claude"));
  const setTheme = (t: "claude" | "app") => {
    localStorage.setItem("nexus.develop.theme", t);
    setThemeState(t);
  };
  const [railOpen, setRailOpen] = useState(true);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);

  const refresh = useCallback(async () => {
    const r = await bridge.develop.get();
    if (r.ok) {
      setBoard(r.board);
      setError("");
      const live = r.board.projects.filter((p) => !p.archived);
      setProjectId((cur) => (cur && r.board.projects.some((p) => p.id === cur) ? cur : (live[0]?.id ?? r.board.projects[0]?.id ?? "")));
    } else setError(r.error);
  }, [bridge]);

  const refreshWorkspaces = useCallback(async () => {
    const r = await bridge.workspace.list();
    if (r.ok) setWorkspaces(r.workspaces);
  }, [bridge]);

  useEffect(() => {
    void refresh();
    void refreshWorkspaces();
    void bridge.connections.list().then((r) => setGateway(r.ok && r.enabled && r.items.some((c) => c.kind === "p2p-ai")));
  }, [bridge, refresh, refreshWorkspaces]);

  // SHP-13: one waiting call instead of asking again and again. `bridge.develop.act` directly: the helper below would
  // refresh and show a toast after every wait.
  const [changeTick, setChangeTick] = useState(0);
  // SHP-3: the worktree that the open chat's thread owns comes first, so that chat works there.
  const ordered = useOwnFirst(workspaces, section === "chats" ? selectedThread : null, changeTick);
  useEffect(
    () =>
      followEvents(
        (p) => bridge.develop.act("eventsWait", p),
        async (events) => {
          if (needsBoard(events)) await refresh();
          setChangeTick((n) => n + 1);
        },
      ),
    [bridge, refresh],
  );
  // SHP-22: a command from the palette changed the board, or asks for one of the panels here.
  const developRev = useApp((s) => s.developRev);
  useEffect(() => {
    if (developRev) void refresh();
  }, [developRev, refresh]);
  const wanted = useApp((s) => s.developSection);
  useEffect(() => {
    if (!wanted) return;
    if (wanted === "chats") setSelectedThread(null);
    setSection(wanted as DevSection);
    setState({ developSection: null });
  }, [wanted]);
  // An answer that ended may have changed the board, also one of a chat that is not open (developReplies.ts).
  useEffect(() => onBoardChanged(() => void refresh()), [refresh]);

  const act = useCallback<DevPanelProps["act"]>(
    async (action, payload, as) => {
      const r = await bridge.develop.act(action, payload, as);
      if (!r.ok) {
        if (!r.declined) toast("danger", "Develop", r.error);
        return { ok: false, error: r.error };
      }
      await refresh();
      return { ok: true, value: r.value };
    },
    [bridge, refresh],
  );

  const openThread = useCallback(
    (id: string) => {
      const t = board?.threads.find((x) => x.id === id);
      if (t) setProjectId(t.projectId);
      setSelectedThread(id);
      setSection("chats");
    },
    [board],
  );
  const openProject = useCallback((id: string) => {
    setProjectId(id);
    setSelectedThread(null);
    setSection("chats");
  }, []);
  const openSection = useCallback((s: DevSection) => {
    if (s === "chats") setSelectedThread(null);
    setSection(s);
  }, []);

  const startThread = useCallback<DevPanelProps["startThread"]>(
    async (kind, title, parentId = null, prompt, opts) => {
      if (!projectId) return;
      const conversationId = ensureConversation(defaultModel);
      const r = await act("threadCreate", { projectId, title: title.slice(0, 200) || "New chat", kind, parentId, conversationId, model: defaultModel });
      const v = r.value as { id?: string } | undefined;
      if (r.ok && v?.id) {
        // SHP-9: a fork makes its worktree for this thread first; without one there is no fork and no empty chat.
        if (opts?.prepare && !(await opts.prepare(v.id))) {
          await act("threadRemove", { id: v.id });
          return;
        }
        if (prompt) setPendingPrompt({ threadId: v.id, text: prompt, insertOnly: !!opts?.insertOnly });
        setSelectedThread(v.id);
        setSection("chats");
      }
    },
    [act, defaultModel, projectId],
  );

  // Claude-style keyboard shortcuts for the Develop page (only while it is open; plain keys are never taken).
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const mod = e.ctrlKey || e.metaKey;
      if (!mod) return;
      const k = e.key.toLowerCase();
      if (k === "k" && !e.shiftKey) {
        e.preventDefault();
        setRailOpen(true);
        setTimeout(() => (document.querySelector<HTMLInputElement>('.dev-rail input[aria-label="Search chats"]'))?.focus(), 0);
      } else if (k === "o" && e.shiftKey) {
        e.preventDefault();
        void startThread(newThreadKind(section), "New chat");
      } else if (k === "b" && !e.shiftKey) {
        e.preventDefault();
        setRailOpen((v) => !v);
      } else if (k === "/") {
        e.preventDefault();
        setShortcutsOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [startThread, section]);

  const routingVisible = gateway || (board?.routing.devOrchestrator ?? false);
  const counts = useMemo(() => {
    if (!board) return null;
    const mine = <T extends { projectId: string }>(l: T[]) => l.filter((x) => x.projectId === projectId);
    return {
      chats: mine(board.threads).filter((t) => t.kind !== "subagent" && t.kind !== "swarm" && t.status !== "archived").length,
      agents: mine(board.threads).filter((t) => (t.kind === "subagent" || t.kind === "swarm") && t.status !== "archived").length,
      ideas: mine(board.notes).filter((n) => n.kind === "brainstorm" || n.kind === "research").length,
      plan: mine(board.items).filter((i) => i.state !== "done" && i.state !== "cancelled").length,
      checks: mine(board.checks).length,
      credits: mine(board.credits).length,
    };
  }, [board, projectId]);

  if (error && !board) {
    return (
      <div className="page">
        <Callout tone="danger" title="The Develop board could not be opened">
          {error}
        </Callout>
      </div>
    );
  }
  if (!board) {
    return (
      <div className="page">
        <Skeleton lines={6} />
      </div>
    );
  }

  const project = board.projects.find((p) => p.id === projectId) ?? null;
  const panel: DevPanelProps | null = project
    ? {
        board,
        projectId: project.id,
        refresh,
        act,
        workspaces: ordered,
        refreshWorkspaces,
        openThread,
        openTab: (t) => openSection(TAB_TO_SECTION[t]),
        selectedThread,
        startThread,
        pendingPrompt,
        clearPending: () => setPendingPrompt(null),
        changeTick,
      }
    : null;
  const modeTabs: { value: DevSection; label: string; count?: number }[] = [
    { value: "chats", label: "Chat", count: counts?.chats },
    { value: "plan", label: "Work · Teams · Plan · Ideas · Agents · Coordinator", count: counts?.plan },
    { value: "quality", label: "Quality · Security · Speed", count: counts?.checks },
    ...(routingVisible ? [{ value: "routing" as const, label: "Routing" }] : []),
  ];
  // Checks, Credits and Docs are sub-panels of the Quality hub now; their sections still work and light up its tab.
  const QUALITY_PARTS: readonly DevSection[] = ["checks", "credits", "docs"];
  // Plan, Teams, Brainstorm & Research, Agents & swarm and Coordinator are sub-panels of the Work hub (plan QAH-12, DEV-ORCH-01).
  const WORK_PARTS: readonly DevSection[] = ["teams", "plan", "ideas", "agents", "coordinator"];
  const modeValue: DevSection = QUALITY_PARTS.includes(section) ? "quality" : WORK_PARTS.includes(section) ? "plan" : section;
  const inMode = modeTabs.some((t) => t.value === modeValue);

  return (
    <div className={`dev-shell${theme === "claude" ? " theme-claude" : ""}${railOpen ? "" : " rail-closed"}`}>
      {railOpen ? (
      <DevelopRail
        board={board}
        projectId={projectId}
        section={section}
        selectedThread={section === "chats" ? selectedThread : null}
        openProject={openProject}
        openThread={openThread}
        openSection={openSection}
        newChat={() => void startThread(newThreadKind(section), "New chat")}
        star={(what, id, starred) => void act(what === "project" ? "projectUpdate" : "threadUpdate", { id, starred })}
      />
      ) : null}
      <main className="dev-stage">
        <div className="dev-stagebar row small">
          <Button size="sm" variant="ghost" icon="panel" aria-pressed={railOpen} label={railOpen ? "Hide sidebar (Ctrl+B)" : "Show sidebar (Ctrl+B)"} onClick={() => setRailOpen((v) => !v)} />
          <span style={{ flex: 1 }} />
          <Button size="sm" variant="ghost" icon={theme === "claude" ? "sun" : "moon"} label={theme === "claude" ? "Use the app theme on this page" : "Use the Claude-style dark theme"} onClick={() => setTheme(theme === "claude" ? "app" : "claude")} />
          <Button size="sm" variant="ghost" icon="key" aria-expanded={shortcutsOpen} label="Keyboard shortcuts (Ctrl+/)" onClick={() => setShortcutsOpen((v) => !v)} />
        </div>
        {shortcutsOpen ? (
          <Card className="dev-shortcuts" title="Keyboard shortcuts">
            <dl className="dev-envlist small">
              {SHORTCUTS.map(([k, what]) => (
                <Fragment key={k}>
                  <dt>
                    <kbd>{k}</kbd>
                  </dt>
                  <dd>{what}</dd>
                </Fragment>
              ))}
            </dl>
          </Card>
        ) : null}
        {project && section !== "projects" ? (
          <div className="dev-modebar">
            <span className="dev-modebar-project" title={project.name}>
              {project.name}
              {project.archived ? <Badge tone="neutral">Archived</Badge> : null}
            </span>
            <Tabs<DevSection> label="Develop sections" value={inMode ? modeValue : "chats"} onChange={openSection} tabs={modeTabs} />
          </div>
        ) : null}
        <Suspense fallback={<Skeleton lines={6} />}>
          {section === "projects" || !panel ? (
            <ProjectsGrid board={board} openProject={openProject} act={act} onCreated={openProject} />
          ) : section === "chats" ? (
            selectedThread ? (
              <DevelopThreads {...panel} />
            ) : (
              <ProjectHome {...panel} openSection={openSection} />
            )
          ) : section === "artifacts" ? (
            <ArtifactsView {...panel} />
          ) : section === "teams" || section === "plan" || section === "ideas" || section === "agents" || section === "coordinator" ? (
            // Work hub (plan QAH-12, DEV-ORCH-01): the sub-panel follows the section, so the rail keeps showing that kind of chats.
            <SubPanelHub<DevSection>
              label="Work sections"
              value={section}
              onChange={openSection}
              storageKey="nexus.develop.work"
              panels={[
                { id: "teams", label: "Teams · Mission Control", count: counts?.agents, render: () => <Suspense fallback={<Skeleton lines={4} />}><DevelopTeams {...panel} /></Suspense> },
                { id: "plan", label: "Plan · Todos · Goals · Roadmap", count: counts?.plan, render: () => <Suspense fallback={<Skeleton lines={4} />}><DevelopQueue {...panel} /></Suspense> },
                { id: "ideas", label: "Brainstorm & Research", count: counts?.ideas, render: () => <Suspense fallback={<Skeleton lines={4} />}><DevelopNotes {...panel} /></Suspense> },
                { id: "agents", label: "Agents & swarm", count: counts?.agents, render: () => <Suspense fallback={<Skeleton lines={4} />}><DevelopAgents {...panel} /></Suspense> },
                { id: "coordinator", label: "Coordinator", render: () => <Suspense fallback={<Skeleton lines={4} />}><DevelopCoordinator {...panel} /></Suspense> },
              ]}
            />
          ) : section === "quality" || section === "checks" || section === "credits" || section === "docs" ? (
            <DevelopQuality {...panel} initial={section === "quality" ? undefined : section} />
          ) : section === "routing" && routingVisible ? (
            <DevelopRouting {...panel} gateway={gateway} />
          ) : section === "settings" ? (
            <DevelopProject {...panel} gateway={gateway} onRemoved={() => openProject("")} />
          ) : (
            <EmptyState icon="layers" title="Pick a section" />
          )}
        </Suspense>
        {panel && !routingVisible && section !== "projects" ? (
          <p className="muted small">
            <Badge tone="neutral">Routing</Badge> appears when a P2P-AI gateway connection is on (Connections) or you turn on dev-orchestrator mode in the project&apos;s Settings.
          </p>
        ) : null}
      </main>
    </div>
  );
}

/** Shortcuts shown in the Ctrl+/ card (Ctrl is Cmd on macOS). */
const SHORTCUTS: [string, string][] = [
  ["Ctrl+K", "Search chats"],
  ["Ctrl+Shift+O", "New chat"],
  ["Ctrl+B", "Show or hide the sidebar"],
  ["Ctrl+Shift+P", "Show or hide the side panels (in a chat)"],
  ["Ctrl+/", "This list"],
  ["Enter / Shift+Enter", "Send / new line"],
  ["Esc", "Stop the reply (in the message box)"],
  ["/", "Slash commands: /context /compact /clear /mode /model /style /think /panels /export /rename /help"],
];

/**
 * The connection panel of the IDE page (`DEV-9` / `HX-20` Way A, shown below "Choose your IDE"). It shows the attached
 * folders and the local addresses, and builds the command that starts the `nexus` command-line tool with them. It does
 * not start, connect or control an editor; opening an IDE is the job of the cards above it.
 */
export function IdeCompanion() {
  const bridge = useBridge();
  const services = useApp((s) => s.services);
  const savedProxyPort = useApp((s) => s.config?.services.proxy.port);
  const [workspaces, setWorkspaces] = useState<WorkspaceInfo[]>([]);
  const [connections, setConnections] = useState<ConnectionInfo[]>([]);
  const [selectedWs, setSelectedWs] = useState("");
  const [selectedConn, setSelectedConn] = useState("local-proxy");
  const [loading, setLoading] = useState(true);

  const loadCompanionState = useCallback(async () => {
    setLoading(true);
    try {
      const [wsRes, connRes] = await Promise.all([bridge.workspace.list(), bridge.connections.list()]);
      if (wsRes.ok) {
        setWorkspaces(wsRes.workspaces);
        setSelectedWs((prev) =>
          prev && wsRes.workspaces.some((w) => w.id === prev) ? prev : (wsRes.workspaces[0]?.id ?? ""),
        );
      }
      if (connRes.ok && connRes.enabled) {
        const eligible = connRes.items.filter(
          (c) => c.kind === "p2p-ai" || c.kind === "local" || c.kind === "openai" || c.kind === "mcp",
        );
        setConnections(eligible);
        setSelectedConn((prev) =>
          prev === "local-proxy" || eligible.some((c) => c.id === prev) ? prev : "local-proxy",
        );
      }
    } finally {
      setLoading(false);
    }
  }, [bridge]);

  useEffect(() => {
    void loadCompanionState();
  }, [loadCompanionState]);

  const proxySvc: ServiceStatus | undefined = services.find((s) => s.id === "proxy");
  const runtimeSvc: ServiceStatus | undefined = services.find((s) => s.id === "runtime");
  const activeWs = workspaces.find((w) => w.id === selectedWs) ?? workspaces[0];
  const activeConn = connections.find((c) => c.id === selectedConn);
  const localProxyUrl = localProxyAddress(proxySvc?.url, savedProxyPort);
  const endpointUrl = activeConn?.baseUrl || localProxyUrl;
  const companionCmd = activeWs
    ? `nexus --endpoint "${endpointUrl}" --model <model> --root "${activeWs.path}" --mode ask`
    : `nexus --endpoint "${endpointUrl}" --model <model> --mode ask`;

  const workspaceOptions = workspaces.length
    ? workspaces.map((w) => ({ value: w.id, label: `${w.name} (${w.path})` }))
    : [{ value: "", label: "No workspace attached yet" }];
  const connectionOptions = [
    { value: "local-proxy", label: `Local NEXUS proxy (${localProxyUrl})` },
    ...connections.map((c) => ({ value: c.id, label: `${c.name} [${c.kind}] — ${c.baseUrl}` })),
  ];

  return (
    <div className="stack">
      <Callout tone="info">
        This part shows the folders and addresses that NEXUS knows. Copy the command to work in a terminal, or enter the address in an IDE that can use a local model server.
      </Callout>

      {loading ? (
        <Skeleton lines={4} />
      ) : (
        <div className="grid cols-2">
          <Card
            title="Folder and address"
            subtitle="Your choice changes only the command on the right"
            actions={
              <>
                <Badge tone={proxySvc?.state === "running" || proxySvc?.state === "external" ? "ok" : "warn"}>{proxySvc?.state ?? "stopped"}</Badge>
                <Button size="sm" icon="refresh" label="Refresh workspaces and connections" busy={loading} onClick={() => void loadCompanionState()} />
              </>
            }
          >
            <Field label="Workspace folder" htmlFor="ide-workspace-select" hint={`${workspaces.length} attached`}>
              <Select
                id="ide-workspace-select"
                value={selectedWs}
                onChange={(e) => setSelectedWs(e.target.value)}
                options={workspaceOptions}
              />
            </Field>
            <Field label="Model address" htmlFor="ide-endpoint-select" hint={activeConn ? activeConn.kind : "loopback"}>
              <Select
                id="ide-endpoint-select"
                value={selectedConn}
                onChange={(e) => setSelectedConn(e.target.value)}
                options={connectionOptions}
              />
            </Field>
            <div className="actions">
              <Button size="sm" variant="primary" icon="layers" onClick={() => navigate("develop")}>
                Open Develop board
              </Button>
              <Button size="sm" icon="flow" onClick={() => navigate("workflows")}>
                Inspect Workflows
              </Button>
              <Button size="sm" icon="link" onClick={() => navigate("connections")}>
                Manage Connections
              </Button>
              <Button size="sm" icon="cpu" onClick={() => navigate("runtime")}>
                Runtime
              </Button>
            </div>
          </Card>

          <Card title="Status and command" subtitle="The local NEXUS programs and the command for a terminal">
            <KeyValues
              items={[
                ["NEXUS Proxy", proxySvc ? `${proxySvc.state} (${proxySvc.url})` : "not loaded"],
                ["Native Runtime", runtimeSvc ? `${runtimeSvc.state} (${runtimeSvc.url})` : "not loaded"],
                ["Selected Workspace", activeWs ? `${activeWs.name} — ${activeWs.path}` : "None attached (attach on Develop or Settings)"],
                ["Selected Endpoint", endpointUrl],
              ]}
            />
            <CodeBlock label="Command for the nexus command-line tool" code={companionCmd} />
          </Card>
        </div>
      )}
    </div>
  );
}
