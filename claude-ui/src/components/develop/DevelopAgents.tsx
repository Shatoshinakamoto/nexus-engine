/**
 * File: claude-ui/src/components/develop/DevelopAgents.tsx
 * Purpose: Develop › Agents & swarm (DEV-2b): an Antigravity-style overview of subagent and swarm threads: one card
 *          per orchestrating thread with its workers, their status and context use, plus the board's activity feed
 *          as a general overview of what the swarm did. Threads open in the Threads tab. Below: the Agents library,
 *          Outside agents (A2A, opt-in) and token usage.
 * Inputs: board threads and activity. Outputs: navigation and thread status changes.
 * Security: plain text rendering (CWE-79).
 * Attribution: subagent/orchestration overview after Google Antigravity's agent manager (idea only).
 */

import { threadTree, contextState, type ThreadNode } from "../../lib/develop";
import { Badge, Button, Card, EmptyState, Meter, fmtRelative } from "../ui";
import type { DevPanelProps } from "../../views/Develop";
import { lazy, Suspense } from "react";
import { Skeleton } from "../ui";

// NTI-56: the imported agent roster, below the orchestration overview.
const AgentLibrary = lazy(() => import("./AgentLibrary"));
// NTI-88: token and cost usage of saved nexus runs.
const HeldTurns = lazy(() => import("./HeldTurns"));
// SHP-19: what needs the person, over all projects.
const NeedsYou = lazy(() => import("./NeedsYou"));
// SHP-20: automations with limits.
const AutomationsCard = lazy(() => import("./AutomationsCard"));
const UsagePanel = lazy(() => import("./UsagePanel"));
// A2A desktop entries: allow-listed outside agents (opt-in; core/src/a2a_bridge.rs).
const OutsideAgents = lazy(() => import("./OutsideAgents"));

function Worker({ n, props, depth }: { n: ThreadNode; props: DevPanelProps; depth: number }) {
  const ctx = contextState(n.thread.contextTokens, n.thread.contextLimit);
  return (
    <>
      <div className="row dev-item" style={{ marginLeft: depth * 16 }}>
        <Badge tone={n.thread.status === "active" ? "ok" : n.thread.status === "waiting" ? "warn" : "neutral"}>{n.thread.status}</Badge>
        <Badge tone="neutral">{n.thread.kind}</Badge>
        <button type="button" className="linklike" onClick={() => props.openThread(n.thread.id)}>
          {n.thread.title}
        </button>
        <span className="muted small">{fmtRelative(n.thread.updatedAt)}</span>
        <div style={{ width: 120, marginLeft: "auto" }}>
          <Meter value={Math.round(ctx.share * 100)} label={`Context of ${n.thread.title}`} />
        </div>
        {n.thread.status === "active" ? (
          <Button size="sm" variant="ghost" onClick={() => void props.act("threadUpdate", { id: n.thread.id, status: "done" })}>
            Finish
          </Button>
        ) : null}
      </div>
      {n.children.map((c) => (
        <Worker key={c.thread.id} n={c} props={props} depth={depth + 1} />
      ))}
    </>
  );
}

export default function DevelopAgents(props: DevPanelProps) {
  const threads = props.board.threads.filter((t) => t.projectId === props.projectId && t.status !== "archived");
  const roots = threadTree(threads).filter((n) => n.children.length > 0 || n.thread.kind === "swarm" || n.thread.kind === "subagent");
  const activity = props.board.activity.slice(0, 40);
  const counts = {
    active: threads.filter((t) => t.status === "active").length,
    waiting: threads.filter((t) => t.status === "waiting").length,
    done: threads.filter((t) => t.status === "done").length,
  };
  return (
    <>
    <Suspense fallback={<Skeleton lines={3} />}>
      <NeedsYou open={props.openThread} />
    </Suspense>
    <div className="dev-columns cols-2">
      <Card title="Orchestration" subtitle={`${counts.active} active · ${counts.waiting} waiting · ${counts.done} done`}>
        {roots.length === 0 ? (
          <EmptyState icon="users" title="No subagents yet">
            <p className="muted">Open a thread and press Subagent to split work off; workers appear here under their orchestrator.</p>
          </EmptyState>
        ) : (
          <div className="stack">
            {roots.map((n) => (
              <Worker key={n.thread.id} n={n} props={props} depth={0} />
            ))}
          </div>
        )}
      </Card>
      <Card title="Swarm activity" subtitle="What people and models changed on the board, newest first.">
        <ul className="stack small" style={{ listStyle: "none", padding: 0 }}>
          {activity.map((a, i) => (
            <li key={i} className="row">
              <Badge tone={a.actor === "model" ? "info" : "neutral"}>{a.actor}</Badge>
              <span>{a.text}</span>
              <span className="muted" style={{ marginLeft: "auto" }}>
                {fmtRelative(a.at)}
              </span>
            </li>
          ))}
        </ul>
      </Card>
    </div>
    <Suspense fallback={<Skeleton lines={4} />}>
      <AgentLibrary {...props} />
    </Suspense>
    <Suspense fallback={<Skeleton lines={3} />}>
      <OutsideAgents />
    </Suspense>
    <Suspense fallback={null}>
      <HeldTurns />
    </Suspense>
    <Suspense fallback={<Skeleton lines={3} />}>
      <AutomationsCard projectId={props.projectId} folder={props.board.projects.find((p) => p.id === props.projectId)?.workspaces[0] ?? ""} />
    </Suspense>
    <Suspense fallback={<Skeleton lines={3} />}>
      <UsagePanel />
    </Suspense>
    </>
  );
}
