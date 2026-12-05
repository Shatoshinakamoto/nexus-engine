/**
 * File: claude-ui/src/views/Develop.tsx
 * Purpose: The Develop tab (owner request 2026-12-05, plan DEV-1..DEV-9 in
 *          docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md). A project space laid out like Claude desktop projects
 *          (projects and their threads on the left, the open thread on the right, a notice when the thread's
 *          context shrinks) with Antigravity-style subagent/swarm threads, and sub-tabs:
 *            Threads · Agents · Brainstorm & Research (split) · Plan (Planning | Todos | Goals | Roadmap split,
 *            FocusQueue-style queue) · Checks (local GitHub-Actions-like validation) · Credits · Routing · Project
 *          Models drive the board from chat: replies end with ```nexus-develop action blocks (lib/develop.ts) that the
 *          app applies with the model's reduced rights, so the person only has to text the model. The same board is
 *          reachable from a terminal and any MCP client through `nexus-develop` (claude-rust core/src/bin).
 * Inputs: bridge `develop.get` / `develop.act`, `workspace.list` / `workspace.attach`, `connections.list`, chat.
 * Security: every value renders as React text (no HTML; CWE-79). Model-driven changes use `as: "model"` so the
 *          shell applies the model actor's limits (cannot approve/run checks, confirm credits, change routing or
 *          force done; NIST AC-6). Commands run only after a native approval of the exact argv (shell side).
 */

import { lazy, Suspense, useCallback, useEffect, useMemo, useState } from "react";
import type { DevBoard } from "../bridge/develop-types";
import type { WorkspaceInfo } from "../bridge/types";
import { Badge, Button, Callout, EmptyState, Field, Input, Page, Skeleton, Tabs, TextArea } from "../components/ui";
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";

const DevelopThreads = lazy(() => import("../components/develop/DevelopThreads"));
const DevelopNotes = lazy(() => import("../components/develop/DevelopNotes"));
const DevelopQueue = lazy(() => import("../components/develop/DevelopQueue"));
const DevelopChecks = lazy(() => import("../components/develop/DevelopChecks"));
const DevelopCredits = lazy(() => import("../components/develop/DevelopCredits"));
const DevelopRouting = lazy(() => import("../components/develop/DevelopRouting"));
const DevelopAgents = lazy(() => import("../components/develop/DevelopAgents"));
const DevelopProject = lazy(() => import("../components/develop/DevelopProject"));

export type DevTab = "threads" | "agents" | "ideas" | "plan" | "checks" | "credits" | "routing" | "project";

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
}

export function DevelopView() {
  const bridge = useBridge();
  const [board, setBoard] = useState<DevBoard | null>(null);
  const [error, setError] = useState("");
  const [projectId, setProjectId] = useState<string>("");
  const [tab, setTab] = useState<DevTab>("threads");
  const [selectedThread, setSelectedThread] = useState<string | null>(null);
  const [workspaces, setWorkspaces] = useState<WorkspaceInfo[]>([]);
  const [gateway, setGateway] = useState(false);
  const [newName, setNewName] = useState("");
  const [newDesc, setNewDesc] = useState("");

  const refresh = useCallback(async () => {
    const r = await bridge.develop.get();
    if (r.ok) {
      setBoard(r.board);
      setError("");
      setProjectId((cur) => (cur && r.board.projects.some((p) => p.id === cur) ? cur : (r.board.projects[0]?.id ?? "")));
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

  const openThread = useCallback((id: string) => {
    setSelectedThread(id);
    setTab("threads");
  }, []);

  const project = board?.projects.find((p) => p.id === projectId) ?? null;
  const routingVisible = gateway || (board?.routing.devOrchestrator ?? false);
  const counts = useMemo(() => {
    if (!board) return null;
    const mine = <T extends { projectId: string }>(l: T[]) => l.filter((x) => x.projectId === projectId);
    return {
      threads: mine(board.threads).filter((t) => t.kind !== "subagent" && t.kind !== "swarm").length,
      agents: mine(board.threads).filter((t) => t.kind === "subagent" || t.kind === "swarm").length,
      ideas: mine(board.notes).filter((n) => n.kind !== "credits").length,
      plan: mine(board.items).filter((i) => i.state !== "done" && i.state !== "cancelled").length,
      checks: mine(board.checks).length,
      credits: mine(board.credits).length,
    };
  }, [board, projectId]);

  if (error && !board) {
    return (
      <Page title="Develop" description="Plan, brainstorm, research, track goals and credit sources with your models.">
        <Callout tone="danger" title="The Develop board could not be opened">
          {error}
        </Callout>
      </Page>
    );
  }
  if (!board) {
    return (
      <Page title="Develop">
        <Skeleton lines={6} />
      </Page>
    );
  }

  const createProject = async () => {
    const r = await act("projectCreate", { name: newName, description: newDesc });
    if (r.ok) {
      setNewName("");
      setNewDesc("");
      const v = r.value as { id?: string };
      if (v?.id) setProjectId(v.id);
    }
  };

  const panel: DevPanelProps | null = project ? { board, projectId: project.id, refresh, act, workspaces, refreshWorkspaces, openThread, openTab: setTab, selectedThread } : null;

  return (
    <Page
      title="Develop"
      description="Projects with threads, subagents, brainstorm and research notes, a goal and roadmap queue, validation checks and credits. Ask a model in any thread to add or update goals; it changes the board for you."
      actions={
        board.projects.length > 0 ? (
          <label className="row small">
            <span className="muted">Project</span>
            <select aria-label="Project" value={projectId} onChange={(e) => setProjectId(e.target.value)} className="select" style={{ width: "auto" }}>
              {board.projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
        ) : null
      }
    >
      {board.projects.length === 0 || !panel ? (
        <EmptyState icon="layers" title="Start a Develop project">
          <div className="stack" style={{ maxWidth: 520, margin: "0 auto", textAlign: "left" }}>
            <Field label="Name" htmlFor="dev-new-name">
              <Input id="dev-new-name" value={newName} maxLength={200} onChange={(e) => setNewName(e.target.value)} placeholder="NEXUS Engine" />
            </Field>
            <Field label="What it is about (optional)" htmlFor="dev-new-desc">
              <TextArea id="dev-new-desc" rows={3} value={newDesc} maxLength={16000} onChange={(e) => setNewDesc(e.target.value)} />
            </Field>
            <Button variant="primary" icon="plus" disabled={!newName.trim()} onClick={() => void createProject()}>
              Create project
            </Button>
          </div>
        </EmptyState>
      ) : (
        <div className="stack">
          <Tabs<DevTab>
            label="Develop sections"
            value={tab}
            onChange={setTab}
            tabs={[
              { value: "threads", label: "Threads", count: counts?.threads },
              { value: "agents", label: "Agents & swarm", count: counts?.agents },
              { value: "ideas", label: "Brainstorm & Research", count: counts?.ideas },
              { value: "plan", label: "Plan · Todos · Goals · Roadmap", count: counts?.plan },
              { value: "checks", label: "Checks", count: counts?.checks },
              { value: "credits", label: "Credits", count: counts?.credits },
              ...(routingVisible ? [{ value: "routing" as const, label: "Routing" }] : []),
              { value: "project", label: "Project" },
            ]}
          />
          <Suspense fallback={<Skeleton lines={6} />}>
            {tab === "threads" ? <DevelopThreads {...panel} /> : null}
            {tab === "agents" ? <DevelopAgents {...panel} /> : null}
            {tab === "ideas" ? <DevelopNotes {...panel} /> : null}
            {tab === "plan" ? <DevelopQueue {...panel} /> : null}
            {tab === "checks" ? <DevelopChecks {...panel} /> : null}
            {tab === "credits" ? <DevelopCredits {...panel} /> : null}
            {tab === "routing" && routingVisible ? <DevelopRouting {...panel} gateway={gateway} /> : null}
            {tab === "project" ? <DevelopProject {...panel} gateway={gateway} onRemoved={() => setProjectId("")} /> : null}
          </Suspense>
          {!routingVisible ? (
            <p className="muted small">
              <Badge tone="neutral">Routing</Badge> appears when a P2P-AI gateway connection is on (Connections) or you turn on dev-orchestrator mode under Project.
            </p>
          ) : null}
        </div>
      )}
    </Page>
  );
}

/** The IDE / ADE placeholder tab (owner 2026-12-05): a slot for the P2P-AI-IDE once it can be bundled. */
export function IdePlaceholderView() {
  return (
    <Page title="IDE / ADE" description="An integrated development and agent development environment will live here.">
      <EmptyState icon="terminal" title="Coming later">
        <p className="muted">
          This tab is reserved for the IDE &amp; ADE from the P2P-AI-IDE project. When it is ready it drops in here and reuses the Develop board (threads, goals, checks and credits), the chat, the
          workspace folders and the runtime, so the IDE does not need its own copies of them.
        </p>
        <p className="muted small">Plan: DEV-9 in docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md.</p>
      </EmptyState>
    </Page>
  );
}
