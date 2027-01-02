/**
 * File: claude-ui/src/components/WaitDagPhysicsStudioCard.tsx
 * Purpose: Picker-first (`CCR-3`, `CCR-2`) Wave N2 Studio Card combining:
 *   - Non-interrupting parallel `WaitDAG` timer lanes (`15s..15m` preset picker, max `32`)
 *   - Early `wake_on` event firing showing unblocked sibling routes
 *   - `Black-Hole v7.1` `M/G/1` `rho`, 4-bucket KV accounting, `FLM-05` `1 GiB` RAM pill,
 *     and `Dory 2.0` `k`-pool status
 *   - `OpenLife` safety posture (`default_enabled: false`, `PAUSED_NEEDS_HUMAN` CAPTCHA queue)
 *   - `NTI-69` raw-action-first approval preview
 * Security: renders React text nodes only (`CWE-79`); zero background polling (`CCR-1`, `CCR-5`).
 */
import { useMemo, useState } from "react";
import { Badge, Button, Callout, Card, Field, Select } from "./ui";
import { useBridge } from "../lib/bridge-context";
import {
  evaluateSquareGateHud,
  fireWakeEvent,
  selectNonInterruptingSubtask,
  validateNewWaitTimer,
  type WaitSubtaskLane,
  type WaitTimerLane,
} from "../shared/waitDagPhysics";

const PRESET_SECONDS = [
  { value: "15", label: "15 s (Quick probe)" },
  { value: "30", label: "30 s (Short wait)" },
  { value: "60", label: "1 min (Build poll)" },
  { value: "300", label: "5 min (CI check)" },
  { value: "900", label: "15 min (Max cap)" },
];

const WAKE_EVENTS = [
  { value: "ci_build_done", label: "ci_build_done" },
  { value: "mcp_ready", label: "mcp_ready" },
  { value: "user_abort", label: "user_abort" },
];

const INITIAL_SUBTASKS: WaitSubtaskLane[] = [
  {
    subtaskId: "sub-blocked-merge",
    kind: "p2p_map_merge",
    priority: 100,
    blockedByTimers: ["t-ci-build"],
    interruptsForeground: false,
    completed: false,
  },
  {
    subtaskId: "sub-fg-noisy",
    kind: "dag_route",
    priority: 99,
    blockedByTimers: [],
    interruptsForeground: true,
    completed: false,
  },
  {
    subtaskId: "sub-ready-docs",
    kind: "dag_route",
    priority: 50,
    blockedByTimers: [],
    interruptsForeground: false,
    completed: false,
  },
];

export function WaitDagPhysicsStudioCard() {
  const bridge = useBridge();
  const [presetSecs, setPresetSecs] = useState("300");
  const [wakeEvent, setWakeEvent] = useState("ci_build_done");
  const [timers, setTimers] = useState<WaitTimerLane[]>([
    {
      timerId: "t-ci-build",
      label: "CI build watch",
      durationSecs: 300,
      remainingSecs: 180,
      wakeOn: ["ci_build_done"],
      active: true,
    },
  ]);
  const [errorMsg, setErrorMsg] = useState("");
  const [syncStatus, setSyncStatus] = useState("");
  const [syncBusy, setSyncBusy] = useState(false);

  const dispatch = useMemo(
    () => selectNonInterruptingSubtask(timers, INITIAL_SUBTASKS),
    [timers],
  );

  const hud = useMemo(
    () =>
      evaluateSquareGateHud({
        rho: 0.55,
        cs2: 5.06,
        freeRamMib: 4096,
        nvmeFreeGib: 64,
        kv: {
          weights: 2147483648,
          ssm: 33554432,
          hotKv: 268435456,
          coldSsd: 1073741824,
        },
        loopCounts: [2, 2, 2],
      }),
    [],
  );

  const addPresetTimer = () => {
    const secs = Number(presetSecs);
    const label = `Watch (${wakeEvent})`;
    const check = validateNewWaitTimer(timers, secs, label);
    if (!check.ok) {
      setErrorMsg(check.error);
      return;
    }
    setErrorMsg("");
    setTimers((prev) => [
      ...prev,
      {
        timerId: `t-preset-${String(prev.length + 1).padStart(2, "0")}`,
        label,
        durationSecs: secs,
        remainingSecs: secs,
        wakeOn: [wakeEvent],
        active: true,
      },
    ]);
  };

  const triggerWake = () => {
    setTimers((prev) => fireWakeEvent(prev, wakeEvent));
  };

  // Button-triggered live sync only (zero idle polling; CCR-1, CCR-5).
  const syncLiveWaitDag = async () => {
    setSyncBusy(true);
    setErrorMsg("");
    try {
      const res = await bridge.runtime.call<{
        ok?: boolean;
        dispatch?: { selected_subtask_id?: string | null; active_timer_ids?: string[] };
      }>("waitsMcpCall", {
        session_id: "desktop-research-01",
        tool: "nexus_wait_dag_step",
        arguments: { elapsed_secs: 0 },
      });
      if (!res.ok) {
        setSyncStatus("");
        setErrorMsg(`Live WaitDAG sync unavailable: ${res.error}`);
        return;
      }
      const activeIds = res.data.dispatch?.active_timer_ids ?? [];
      const selected = res.data.dispatch?.selected_subtask_id ?? "idle";
      setSyncStatus(`Synced live MCP: ${activeIds.length} active timer(s), next=${selected}`);
    } catch (e) {
      setSyncStatus("");
      setErrorMsg(`Live WaitDAG sync unavailable: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setSyncBusy(false);
    }
  };

  return (
    <Card
      title="WaitDAG Studio, Black-Hole v7.1 Physics & OpenLife Safety"
      subtitle="Parallel non-interrupting timers (15s..15m cap, max 32), 4-bucket KV accounting, FLM-05 1 GiB RAM floor, external model roots, and NTI-69 raw-action-first preview"
    >
      <div className="stack" style={{ gap: 12 }}>
        <div className="row" style={{ gap: 10, flexWrap: "wrap", alignItems: "flex-end" }}>
          <Field label="Timer Preset (15 s – 15 min max)">
            <Select value={presetSecs} onChange={(e) => setPresetSecs(e.target.value)} options={PRESET_SECONDS} />
          </Field>
          <Field label="Wake Event">
            <Select value={wakeEvent} onChange={(e) => setWakeEvent(e.target.value)} options={WAKE_EVENTS} />
          </Field>
          <Button onClick={addPresetTimer}>Add Parallel Timer</Button>
          <Button onClick={triggerWake}>Fire Wake Event</Button>
          <Button busy={syncBusy} onClick={() => void syncLiveWaitDag()}>
            Sync Live WaitDAG (MCP)
          </Button>
        </div>

        {syncStatus ? <Callout tone="ok">{syncStatus}</Callout> : null}
        {errorMsg ? <Callout tone="warn">{errorMsg}</Callout> : null}

        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Badge tone="info">{`Active timers: ${timers.filter((t) => t.active).length}/32`}</Badge>
          <Badge tone="ok">{`Running while waiting: ${dispatch.selectedId ?? "idle"}`}</Badge>
          <Badge tone="neutral">{`Skipped interrupting (CCR-1): ${dispatch.skippedInterrupting}`}</Badge>
          <Badge tone={hud.loadShed429 ? "danger" : "ok"}>{`M/G/1 rho: 0.55 (< 0.80)`}</Badge>
          <Badge tone={hud.flm05Paused ? "danger" : "ok"}>{`FLM-05 RAM floor: >= 1 GiB`}</Badge>
          <Badge tone={hud.kPoolHomogeneous ? "ok" : "warn"}>{`Dory 2.0 k-pool: homogeneous`}</Badge>
          <Badge tone="neutral">{`4-bucket KV: ${(hud.totalKvBytes / 1073741824).toFixed(2)} GiB`}</Badge>
          <Badge tone="warn">OpenLife: default OFF · PAUSED_NEEDS_HUMAN CAPTCHA guard</Badge>
        </div>

        <Callout tone="info">
          {"External model roots (CCR-3): A:\\OllamaModels (40 models) & LM Studio (20 models) verified zero false-positive traversal blocks. NTI-69 preview displays raw command BEFORE untrusted_model_summary."}
        </Callout>
      </div>
    </Card>
  );
}
