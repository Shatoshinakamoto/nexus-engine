/**
 * File: claude-ui/src/components/develop/DevelopTeams.tsx
 * Purpose: Teams / Mission Control view inside the Develop tab (DEV-ORCH-01, DEV-ORCH-02): the main chat of a project,
 *          its subthreads and their state, and a merge chat for the finished ones.
 * Inputs: the Develop board (props) and the coordinator's notes. Outputs: new chats through `startThread`.
 * Security: all values render as React text (CWE-79). The page names no peer, sandbox, budget or conflict check, since
 *           nothing decides those yet (CWE-451). Such a label comes back together with the code that enforces it and a
 *           test that a refused call is refused; the policy rules for it wait in lib/mcpRouting.ts.
 * Dependencies: React, the shared component kit, lib/teams.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import type { CoordRoleRec, CoordStatus } from "../../bridge/coord-types";
import { Badge, Button, Callout, Card, EmptyState } from "../ui";
import { useBridge } from "../../lib/bridge-context";
import { buildMissionControlSnapshot, createBoundedPoller, mergeChatPrompt } from "../../lib/teams";
import type { DevPanelProps } from "../../views/Develop";

const STATUS_TONE: Record<CoordStatus, "ok" | "info" | "warn" | "danger" | "neutral"> = {
  working: "info",
  waiting: "neutral",
  blocked: "danger",
  review: "warn",
  done: "ok",
};

const progressText = (pct: number | null) => (pct === null ? "" : `${pct}% of its steps`);

export default function DevelopTeams(props: DevPanelProps) {
  const bridge = useBridge();
  const [roles, setRoles] = useState<CoordRoleRec[]>([]);
  const [loadError, setLoadError] = useState("");

  const refreshRoles = useCallback(async () => {
    const r = await bridge.coord.get(props.projectId);
    if (r.ok) {
      setRoles(r.coord.roles);
      setLoadError("");
    } else {
      setLoadError(r.error);
    }
  }, [bridge, props.projectId]);

  useEffect(() => {
    let cancelled = false;
    const poller = createBoundedPoller(async () => {
      const r = await bridge.coord.get(props.projectId);
      if (cancelled) return;
      if (r.ok) {
        setRoles(r.coord.roles);
        setLoadError("");
      } else {
        setLoadError(r.error);
      }
    });
    void poller.tick();
    return () => {
      cancelled = true;
      poller.dispose();
    };
  }, [bridge, props.projectId]);

  const snapshot = useMemo(() => buildMissionControlSnapshot(props.board, roles, props.projectId), [props.board, roles, props.projectId]);
  const finished = snapshot.subthreads.filter((s) => s.isFinished);

  return (
    <div className="stack" aria-label="Teams Mission Control">
      {loadError ? (
        <Callout tone="warn" title="Coordinator sync">
          {loadError}
        </Callout>
      ) : null}

      <Card
        title="Teams · Mission Control"
        subtitle={snapshot.summary}
        actions={
          <div className="row wrap">
            <Button
              size="sm"
              variant="primary"
              onClick={() =>
                void props.startThread(
                  "subagent",
                  `Subthread ${snapshot.subthreads.length + 1}`,
                  snapshot.orchestrator?.threadId ?? null,
                )
              }
            >
              New subthread
            </Button>
            <Button size="sm" variant="ghost" onClick={() => void refreshRoles()}>
              Refresh
            </Button>
          </div>
        }
      >
        <div className="stack">
          <p className="small muted">
            A subthread is a chat of its own in this project. It works when you send it a message, and several can work at the same time in the same folder.
          </p>
          <Callout tone="info" title="Not built yet:">
            running subthreads on other people's computers, a spending cap for that, a choice of sandbox for tools, and running subthreads in a fixed order. Servers of the MCP gateway run on this computer without a sandbox; Connections › Local connectors shows what confines a local connector.
          </Callout>
        </div>
      </Card>

      {snapshot.orchestrator ? (
        <Card
          title={`Orchestrator: ${snapshot.orchestrator.title}`}
          subtitle={`Model: ${snapshot.orchestrator.model} · ${snapshot.orchestrator.where}`}
          actions={
            <div className="row">
              <Badge tone={STATUS_TONE[snapshot.orchestrator.status]}>{snapshot.orchestrator.status}</Badge>
              <Button size="sm" onClick={() => props.openThread(snapshot.orchestrator!.threadId)}>
                Open orchestrator
              </Button>
            </div>
          }
        >
          <p className="small muted">
            {progressText(snapshot.orchestrator.progressPct) || "No list of steps yet"} · Working subthreads: {snapshot.activeCount} · Finished: {snapshot.finishedCount}
          </p>
        </Card>
      ) : null}

      {snapshot.subthreads.length === 0 ? (
        <EmptyState icon="layers" title="No subthreads yet">
          Start one to give a part of the work its own chat.
        </EmptyState>
      ) : (
        <div
          className="grid"
          style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))", gap: "0.75rem" }}
        >
          {snapshot.subthreads.map((sub) => (
            <Card
              key={sub.threadId}
              title={sub.title}
              subtitle={`${sub.model} · ${sub.where}`}
              actions={<Badge tone={STATUS_TONE[sub.status]}>{sub.status}</Badge>}
            >
              <div className="stack">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <span className="small muted">Role: {sub.role}</span>
                  <span className="small muted">{progressText(sub.progressPct)}</span>
                </div>
                {sub.waitingOn ? <p className="small muted">Waiting on: {sub.waitingOn}</p> : null}
                <div className="row" style={{ justifyContent: "space-between" }}>
                  {sub.isFinished ? <Badge tone="info">Finished</Badge> : <span />}
                  <Button size="sm" onClick={() => props.openThread(sub.threadId)}>
                    Open chat
                  </Button>
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}

      {finished.length > 0 ? (
        <Card
          title="Merge the finished subthreads"
          subtitle={`${finished.length} finished: ${finished.map((s) => s.title).join(", ")}`}
          actions={
            <Button
              size="sm"
              onClick={() =>
                void props.startThread(
                  "subagent",
                  "Sync & Merge",
                  snapshot.orchestrator?.threadId ?? null,
                  mergeChatPrompt(finished),
                  { insertOnly: true },
                )
              }
            >
              Start a merge chat
            </Button>
          }
        >
          <p className="small muted">
            NEXUS does not collect the changes of subthreads and does not look for files that two of them changed. The new chat gets only their names: add their changes to it, and check the result before you apply it.
          </p>
        </Card>
      ) : null}
    </div>
  );
}
