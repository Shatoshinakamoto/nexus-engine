/**
 * File: claude-ui/src/components/develop/DevelopTeams.tsx
 * Purpose: Teams / Mission Control view inside the Develop tab (DEV-ORCH-01, DEV-ORCH-02): the main chat of a project,
 *          its subthreads and their state, and a merge chat for the finished ones.
 * Inputs: the Develop board (props), the coordinator's notes, and the chats in the app store (which one is answering, and
 *         the files its answers proposed). Outputs: new chats through `startThread`.
 * Security: all values render as React text (CWE-79). The page names no peer, sandbox or budget, since nothing decides
 *           those yet (CWE-451). Such a label comes back together with the code that enforces it and a test that a refused
 *           call is refused; the policy rules for it wait in lib/mcpRouting.ts. A merge chat's first message is only put in
 *           the message box: the person reads it and sends it, and each file is saved only after its diff was approved.
 * Dependencies: React, the shared component kit, lib/teams, views/developReplies.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import type { CoordRoleRec, CoordStatus } from "../../bridge/coord-types";
import { Badge, Button, Callout, Card, EmptyState } from "../ui";
import { useBridge } from "../../lib/bridge-context";
import { getState, useApp } from "../../lib/store";
import { buildMissionControlSnapshot, createBoundedPoller, MERGE_CHAT_TITLE, mergeChatPrompt, proposedFiles, type TeamSubthreadCard } from "../../lib/teams";
import type { DevPanelProps } from "../../views/Develop";
import { useNotices, waitsForPerson } from "../../views/developReplies";

const STATUS_TONE: Record<CoordStatus, "ok" | "info" | "warn" | "danger" | "neutral"> = {
  working: "info",
  waiting: "neutral",
  blocked: "danger",
  review: "warn",
  done: "ok",
};

function StatusBadge({ card }: { card: TeamSubthreadCard }) {
  return <Badge tone={STATUS_TONE[card.status]}>{card.isAnswering ? "answering" : card.status}</Badge>;
}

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

  // The ids as one text, so the page is drawn again only when a chat starts or stops answering, not for every word.
  const answering = useApp((s) =>
    s.conversations
      .filter((c) => c.turns.some((t) => t.streaming))
      .map((c) => c.id)
      .join(" "),
  );
  const notices = useNotices();
  const snapshot = useMemo(
    () => buildMissionControlSnapshot(props.board, roles, props.projectId, new Set(answering.split(" "))),
    [props.board, roles, props.projectId, answering],
  );
  const toMerge = snapshot.toMerge;

  /** Opens a merge chat with the files that the finished subthreads proposed, as text the person still has to send. */
  const startMergeChat = () => {
    const { conversations } = getState();
    const parts = toMerge.map((s) => {
      const convId = props.board.threads.find((t) => t.id === s.threadId)?.conversationId;
      return { title: s.title, files: proposedFiles(conversations.find((c) => c.id === convId)?.turns ?? []) };
    });
    void props.startThread("subagent", MERGE_CHAT_TITLE, snapshot.orchestrator?.threadId ?? null, mergeChatPrompt(parts), { insertOnly: true });
  };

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
            A subthread is a chat of its own in this project. It works when you send it a message, and several can work at the same time in the same folder. When its answer ends while you are elsewhere, NEXUS still handles its board changes; what needs your yes waits in the chat.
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
              <StatusBadge card={snapshot.orchestrator} />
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
              actions={<StatusBadge card={sub} />}
            >
              <div className="stack">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <span className="small muted">Role: {sub.role}</span>
                  <span className="small muted">{progressText(sub.progressPct)}</span>
                </div>
                {sub.waitingOn ? <p className="small muted">Waiting on: {sub.waitingOn}</p> : null}
                {waitsForPerson(notices.get(sub.threadId)) ? <Badge tone="warn">Waits for your decision</Badge> : null}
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

      {toMerge.length > 0 ? (
        <Card
          title="Merge the finished subthreads"
          subtitle={`${toMerge.length} finished: ${toMerge.map((s) => s.title).join(", ")}`}
          actions={
            <Button size="sm" onClick={startMergeChat}>
              Start a merge chat
            </Button>
          }
        >
          <p className="small muted">
            The new chat opens with the files that their chats proposed and names those that more than one proposed. You read the message and send it. The answer proposes one version of each file, and a file is saved only after you press Keep and confirm its changes. Files that a subthread changed in another way, for example from a terminal, are not in the message.
          </p>
          {props.workspaces.length === 0 ? <p className="small muted">Attach the project folder first: without one a chat cannot propose files.</p> : null}
        </Card>
      ) : null}
    </div>
  );
}
