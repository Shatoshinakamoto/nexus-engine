/**
 * File: claude-ui/src/components/develop/DevelopTeams.tsx
 * Purpose: Antigravity-style Teams / Mission Control view inside the Develop tab (DEV-ORCH-01, DEV-ORCH-02,
 *          DEV-ORCH-04, DEV-ORCH-06). Displays the main orchestrator, live subthread cards, execution mode picker
 *          (Sequential / Parallel Rapid-Fire / Sync-Merge), and opt-in dynamic peer scaling (CCR-2, CCR-3).
 * Security: All values render as React text (CWE-79). Coordinator reads run asynchronously off the UI thread (CCR-1).
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import type { CoordRoleRec, CoordStatus } from "../../bridge/coord-types";
import { Badge, Button, Callout, Card, EmptyState, Select } from "../ui";
import { useToolNames } from "../../lib/suggestions";
import { ComboInput } from "../pickers";
import { useBridge } from "../../lib/bridge-context";
import {
  dynamicPeerScalingEnabled,
  dynamicPeerTier,
  mcpContainmentBackend,
  mcpRouteMode,
  setDynamicPeerScalingEnabled,
  setDynamicPeerTier,
  setMcpContainmentBackend,
  setMcpRouteMode,
} from "../../lib/layoutPrefs";
import {
  authorizePeerLocalMcpCall,
  CONTAINMENT_LABEL,
  formatMcpRouteBadge,
  formatMcpSessionPolicySummary,
  MCP_ROUTE_LABEL,
  SANDBOX_TEMPLATE_LABEL,
  validateMcpSessionPolicy,
  type ContainmentBackend,
  type McpRouteMode,
  type SandboxTemplateKind,
} from "../../lib/mcpRouting";
import {
  applyPeerDropEvents,
  buildMissionControlSnapshot,
  buildSyncMergeStage,
  createBoundedPoller,
  EXECUTION_MODE_HINT,
  EXECUTION_MODE_LABEL,
  PEER_TIER_LABEL,
  type ExecutionMode,
  type PeerTier,
  type StagedSubthreadDiff,
} from "../../lib/teams";
import type { DevPanelProps } from "../../views/Develop";

const STATUS_TONE: Record<CoordStatus, "ok" | "info" | "warn" | "danger" | "neutral"> = {
  working: "info",
  waiting: "neutral",
  blocked: "danger",
  review: "warn",
  done: "ok",
};

const MODE_OPTIONS: { value: ExecutionMode; label: string }[] = [
  { value: "sequential", label: EXECUTION_MODE_LABEL.sequential },
  { value: "parallel", label: EXECUTION_MODE_LABEL.parallel },
  { value: "sync-merge", label: EXECUTION_MODE_LABEL["sync-merge"] },
];

const TIER_OPTIONS: { value: PeerTier; label: string }[] = [
  { value: "free", label: PEER_TIER_LABEL.free },
  { value: "paid", label: PEER_TIER_LABEL.paid },
  { value: "auto", label: PEER_TIER_LABEL.auto },
];

const CAP_OPTIONS = [
  { value: "2", label: "2 peers" },
  { value: "4", label: "4 peers" },
  { value: "8", label: "8 peers" },
  { value: "16", label: "16 peers" },
];

const MCP_ROUTE_OPTIONS: { value: McpRouteMode; label: string }[] = [
  { value: "peer-sandbox", label: MCP_ROUTE_LABEL["peer-sandbox"] },
  { value: "local-host", label: MCP_ROUTE_LABEL["local-host"] },
  { value: "hybrid", label: MCP_ROUTE_LABEL.hybrid },
];

const CONTAINMENT_OPTIONS: { value: ContainmentBackend; label: string }[] = [
  { value: "bubblewrap", label: CONTAINMENT_LABEL.bubblewrap },
  { value: "podman", label: CONTAINMENT_LABEL.podman },
  { value: "docker", label: CONTAINMENT_LABEL.docker },
  { value: "vm", label: CONTAINMENT_LABEL.vm },
  { value: "direct", label: CONTAINMENT_LABEL.direct },
];

const SANDBOX_TEMPLATE_OPTIONS: { value: SandboxTemplateKind; label: string }[] = [
  { value: "language-runtime", label: SANDBOX_TEMPLATE_LABEL["language-runtime"] },
  { value: "docker-compose", label: SANDBOX_TEMPLATE_LABEL["docker-compose"] },
  { value: "podman-compose", label: SANDBOX_TEMPLATE_LABEL["podman-compose"] },
  { value: "kernel-microvm", label: SANDBOX_TEMPLATE_LABEL["kernel-microvm"] },
];

export default function DevelopTeams(props: DevPanelProps) {
  const bridge = useBridge();
  const [roles, setRoles] = useState<CoordRoleRec[]>([]);
  const [loadError, setLoadError] = useState("");
  const [mode, setMode] = useState<ExecutionMode>("sequential");
  const [allowDynamicPeerScale, setAllowDynamicPeerScale] = useState(() => dynamicPeerScalingEnabled());
  const [peerTier, setPeerTier] = useState<PeerTier>(() => dynamicPeerTier());
  const [peerCap, setPeerCap] = useState(4);
  const [manualPeerId, setManualPeerId] = useState("");
  const [approvedIds, setApprovedIds] = useState<Record<string, boolean>>({});
  const [droppedPeers] = useState<ReadonlySet<string>>(() => new Set());
  const [routeMode, setRouteMode] = useState<McpRouteMode>(() => mcpRouteMode());
  const [containment, setContainment] = useState<ContainmentBackend>(() => mcpContainmentBackend());
  const [sandboxTemplate, setSandboxTemplate] = useState<SandboxTemplateKind>("language-runtime");
  const toolNames = useToolNames();
  const [approvedToolsText, setApprovedToolsText] = useState("");
  const approvedLocalTools = useMemo(
    () => approvedToolsText.split(",").map((s) => s.trim()).filter(Boolean),
    [approvedToolsText],
  );
  const localMcpGuard = useMemo(
    () =>
      authorizePeerLocalMcpCall(
        {
          routeMode,
          containment,
          sandboxTemplate,
          allowUncontainedDirect: false,
          approvedLocalTools,
        },
        approvedLocalTools[0] ?? "mcp.tool",
      ),
    [routeMode, containment, sandboxTemplate, approvedLocalTools],
  );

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

  const snapshot = useMemo(
    () =>
      applyPeerDropEvents(
        buildMissionControlSnapshot(props.board, roles, props.projectId, {
          mode,
          allowDynamicPeerScale,
          peerTier,
          peerCap,
          manualPeerId,
        }),
        droppedPeers,
      ),
    [props.board, roles, props.projectId, mode, allowDynamicPeerScale, peerTier, peerCap, manualPeerId, droppedPeers],
  );

  const sessionPolicyCheck = useMemo(
    () =>
      validateMcpSessionPolicy({
        sessionId: props.projectId || "default-project",
        modelId: snapshot.orchestrator?.model ?? "default-orchestrator",
        routing: {
          routeMode,
          containment,
          sandboxTemplate,
          allowUncontainedDirect: false,
          approvedLocalTools: routeMode === "peer-sandbox" ? [] : approvedLocalTools,
        },
        peerId: routeMode === "local-host" ? undefined : (manualPeerId.trim() || "auto-peer"),
        sandboxSessionId: routeMode === "local-host" ? undefined : `sbx-${props.projectId || "default"}`,
        filesystemScope: routeMode === "peer-sandbox" ? "none" : "workspace-read",
        networkScope: "none",
        approvalState: "required",
      }),
    [props.projectId, snapshot.orchestrator?.model, routeMode, containment, sandboxTemplate, approvedLocalTools, manualPeerId],
  );

  const syncStage = useMemo(() => {
    const staged: StagedSubthreadDiff[] = snapshot.subthreads
      .filter((s) => s.isMergeReady)
      .map((s) => ({
        subthreadId: s.threadId,
        title: s.title,
        patch: "",
        approved: Boolean(approvedIds[s.threadId]),
      }));
    return buildSyncMergeStage(staged);
  }, [snapshot.subthreads, approvedIds]);

  return (
    <div className="stack" aria-label="Teams Mission Control">
      {loadError ? (
        <Callout tone="warn" title="Coordinator sync">
          {loadError}
        </Callout>
      ) : null}

      <Card
        title="Teams · Mission Control"
        subtitle={snapshot.modeSummary}
        actions={
          <div className="row wrap">
            <Badge tone={routeMode === "peer-sandbox" ? "ok" : "info"}>
              {formatMcpRouteBadge({ routeMode, containment, sandboxTemplate })}
            </Badge>
            {snapshot.pendingSync ? <Badge tone="warn">Pending Sync &amp; Merge</Badge> : null}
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
              Spawn subthread
            </Button>
            {snapshot.pendingSync ? (
              <Button
                size="sm"
                onClick={() =>
                  void props.startThread(
                    "subagent",
                    "Sync & Merge Finalizer",
                    snapshot.orchestrator?.threadId ?? null,
                    "Reconcile and verify all completed subthread diffs before applying to the workspace.",
                    { insertOnly: true },
                  )
                }
              >
                Open Sync &amp; Merge
              </Button>
            ) : null}
            <Button size="sm" variant="ghost" onClick={() => void refreshRoles()}>
              Refresh
            </Button>
          </div>
        }
      >
        <div className="stack">
          <div className="row wrap" style={{ gap: "0.75rem", alignItems: "flex-end" }}>
            <label className="stack" style={{ minWidth: "15rem" }}>
              <span className="small muted">Execution mode</span>
              <Select
                aria-label="Execution mode"
                value={mode}
                onChange={(e) => setMode(e.target.value as ExecutionMode)}
                options={MODE_OPTIONS}
              />
            </label>
            <label className="row small" style={{ gap: "0.4rem", paddingBottom: "0.4rem" }}>
              <input
                type="checkbox"
                checked={allowDynamicPeerScale}
                onChange={(e) => {
                  setAllowDynamicPeerScale(e.target.checked);
                  setDynamicPeerScalingEnabled(e.target.checked);
                }}
              />
              <span>Allow dynamic P2P peer scaling (default off)</span>
            </label>
            {allowDynamicPeerScale ? (
              <>
                <label className="stack" style={{ minWidth: "13rem" }}>
                  <span className="small muted">Peer tier</span>
                  <Select
                    aria-label="Peer tier"
                    value={peerTier}
                    onChange={(e) => {
                      const next = e.target.value as PeerTier;
                      setPeerTier(next);
                      setDynamicPeerTier(next);
                    }}
                    options={TIER_OPTIONS}
                  />
                </label>
                <label className="stack" style={{ minWidth: "8rem" }}>
                  <span className="small muted">Peer cap</span>
                  <Select
                    aria-label="Peer cap"
                    value={String(peerCap)}
                    onChange={(e) => setPeerCap(Number(e.target.value))}
                    options={CAP_OPTIONS}
                  />
                </label>
                <label className="stack" style={{ minWidth: "12rem" }}>
                  <span className="small muted">Manual peer ID (optional)</span>
                  <input
                    className="input"
                    type="text"
                    value={manualPeerId}
                    placeholder="Auto-routed by P2P gateway"
                    onChange={(e) => setManualPeerId(e.target.value)}
                  />
                </label>
              </>
            ) : null}
          </div>
          <div className="row wrap" style={{ gap: "0.75rem", alignItems: "flex-end" }}>
            <label className="stack" style={{ minWidth: "17rem" }}>
              <span className="small muted">MCP tool routing (MCP-ROUTE-01)</span>
              <Select
                aria-label="MCP tool routing"
                value={routeMode}
                onChange={(e) => {
                  const next = e.target.value as McpRouteMode;
                  setRouteMode(next);
                  setMcpRouteMode(next);
                }}
                options={MCP_ROUTE_OPTIONS}
              />
            </label>
            <label className="stack" style={{ minWidth: "15rem" }}>
              <span className="small muted">Local containment backend (MCP-ROUTE-02)</span>
              <Select
                aria-label="Local containment backend"
                value={containment}
                onChange={(e) => {
                  const next = e.target.value as ContainmentBackend;
                  setContainment(next);
                  setMcpContainmentBackend(next);
                }}
                options={CONTAINMENT_OPTIONS}
              />
            </label>
            <label className="stack" style={{ minWidth: "15rem" }}>
              <span className="small muted">Peer sandbox environment (SBX-CLOUD-01)</span>
              <Select
                aria-label="Peer sandbox environment"
                value={sandboxTemplate}
                onChange={(e) => setSandboxTemplate(e.target.value as SandboxTemplateKind)}
                options={SANDBOX_TEMPLATE_OPTIONS}
              />
            </label>
            {routeMode !== "peer-sandbox" ? (
              <label className="stack" style={{ minWidth: "16rem" }}>
                <span className="small muted">
                  Approved local MCP tools (MCP-ROUTE-04 · {localMcpGuard.ok ? "ready" : localMcpGuard.reason})
                </span>
                <ComboInput
                  list="comma"
                  choices={toolNames}
                  value={approvedToolsText}
                  placeholder="e.g. filesystem.read, git.status"
                  onChange={(e) => setApprovedToolsText(e.target.value)}
                />
              </label>
            ) : null}
          </div>
          <p className="small muted">{EXECUTION_MODE_HINT[mode]}</p>
          <Callout
            tone={sessionPolicyCheck.ok ? "info" : "warn"}
            title={sessionPolicyCheck.ok ? "Active MCP session policy envelope (MCP-ROUTE-05)" : "MCP session policy incomplete"}
          >
            {sessionPolicyCheck.ok
              ? formatMcpSessionPolicySummary(sessionPolicyCheck.policy)
              : sessionPolicyCheck.reason}
          </Callout>
        </div>
      </Card>

      {snapshot.orchestrator ? (
        <Card
          title={`Orchestrator: ${snapshot.orchestrator.title}`}
          subtitle={`Model: ${snapshot.orchestrator.model} · ${snapshot.orchestrator.peerLabel}`}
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
            Progress: {snapshot.orchestrator.progressPct}% · Active subthreads: {snapshot.activeCount} · Ready to merge: {snapshot.mergeReadyCount}
          </p>
        </Card>
      ) : null}

      {snapshot.subthreads.length === 0 ? (
        <EmptyState icon="layers" title="No active subthreads">
          Spawn a subthread from the orchestrator to run work sequentially or in parallel.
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
              subtitle={`${sub.model} · ${sub.peerLabel}`}
              actions={<Badge tone={STATUS_TONE[sub.status]}>{sub.status}</Badge>}
            >
              <div className="stack">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <span className="small muted">Role: {sub.role}</span>
                  <span className="small muted">{sub.progressPct}%</span>
                </div>
                {sub.waitingOn ? <p className="small muted">Waiting on: {sub.waitingOn}</p> : null}
                <div className="row" style={{ justifyContent: "space-between" }}>
                  {sub.isMergeReady ? <Badge tone="ok">Merge ready</Badge> : <span />}
                  <Button size="sm" onClick={() => props.openThread(sub.threadId)}>
                    Steer thread
                  </Button>
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}

      {(mode !== "sequential" || syncStage.staged.length > 0) ? (
        <Card
          title="Sync & Merge Finalizer"
          subtitle={syncStage.summary}
          actions={
            <Button
              size="sm"
              variant="primary"
              disabled={!syncStage.canApply}
              onClick={() =>
                void props.startThread(
                  "subagent",
                  "Sync & Merge Finalizer",
                  snapshot.orchestrator?.threadId ?? null,
                  `Apply ${syncStage.staged.length} approved subthread diff(s) and run verification.`,
                  { insertOnly: true },
                )
              }
            >
              Apply approved diffs
            </Button>
          }
        >
          <div className="stack">
            {syncStage.conflicts.map((c) => (
              <Callout key={c.path} tone="danger" title={`Conflict: ${c.path}`}>
                Modified by: {c.subthreadIds.join(", ")}
              </Callout>
            ))}
            {syncStage.staged.map((s) => (
              <div key={s.subthreadId} className="row" style={{ justifyContent: "space-between" }}>
                <span className="small">
                  <strong>{s.title}</strong> ({s.files.length} file(s))
                </span>
                <label className="row small" style={{ gap: "0.35rem" }}>
                  <input
                    type="checkbox"
                    checked={s.approved}
                    onChange={(e) =>
                      setApprovedIds((cur) => ({ ...cur, [s.subthreadId]: e.target.checked }))
                    }
                  />
                  <span>Approve for apply</span>
                </label>
              </div>
            ))}
          </div>
        </Card>
      ) : null}
    </div>
  );
}
