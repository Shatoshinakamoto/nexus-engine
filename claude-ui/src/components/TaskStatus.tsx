/**
 * File: claude-ui/src/components/TaskStatus.tsx
 * Purpose: The shared way the desktop starts, follows and cancels a runtime task (owner request 2026-12-01: slice
 *          runs and fuses, GPU checks and benchmarks, `.nxu` signing, music and speech). `useRuntimeTask` starts a task
 *          through a runtime action, polls `taskGet` once a second for progress and new streamed chunks, and stops
 *          when the task ends; `TaskStatus` shows its state, progress, error and result.
 * Inputs: runtime task views (`GET /v1/nexus/tasks/:id?from=N`) through the bridge.
 * Outputs: React state; a Cancel button that calls `taskCancel`.
 * Security: task ids are checked for the runtime's shape before use (lib/desktopTasks.ts `startedTaskId`, CWE-20);
 *           sensitive starts go through the shell's native confirmation (SENSITIVE_RUNTIME_ACTIONS); every runtime
 *           text is rendered as React text, never HTML (CWE-79); chunks are kept in memory only, bounded by the
 *           runtime's per-task cap (CWE-400).
 * Dependencies: React, the shared component kit, lib/desktopTasks.ts.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import type { RuntimeAction } from "../bridge/types";
import { useBridge } from "../lib/bridge-context";
import { startedTaskId, type TaskView } from "../lib/desktopTasks";
import { toast } from "../lib/store";
import { Badge, Button, CodeBlock, Meter, fmtDuration } from "./ui";
import { taskErrorText } from "../lib/studioModels";

/** State of one followed task: its latest view and every chunk received so far. */
export interface RuntimeTask {
  view: TaskView | null;
  chunks: unknown[];
  busy: boolean;
  start: (action: RuntimeAction, body: Record<string, unknown>, label: string) => Promise<boolean>;
  cancel: () => Promise<void>;
  reset: () => void;
}

/** Starts and follows one runtime task at a time. */
export function useRuntimeTask(): RuntimeTask {
  const bridge = useBridge();
  const [id, setId] = useState<string | null>(null);
  const [view, setView] = useState<TaskView | null>(null);
  const [chunks, setChunks] = useState<unknown[]>([]);
  const [busy, setBusy] = useState(false);
  const live = useRef(true);

  useEffect(() => {
    live.current = true;
    if (!id) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let next = 0;
    const tick = async () => {
      const r = await bridge.runtime.call<TaskView>("taskGet", { task_id: id, from: next });
      if (!live.current) return;
      if (!r.ok) {
        setView((v) => (v ? { ...v, state: "failed", error: r.error ?? "The task could not be read." } : v));
        return;
      }
      const v = r.data;
      if (Array.isArray(v.chunks) && v.chunks.length) setChunks((c) => [...c, ...v.chunks]);
      next = typeof v.next === "number" ? v.next : next;
      setView(v);
      // Keep reading while chunks remain even after the task ended (a long stream arrives in several polls).
      if (v.state === "running" || next < v.chunk_count) timer = setTimeout(() => void tick(), v.state === "running" ? 1000 : 50);
    };
    void tick();
    return () => {
      live.current = false;
      if (timer) clearTimeout(timer);
    };
  }, [bridge, id]);

  const start = useCallback(
    async (action: RuntimeAction, body: Record<string, unknown>, label: string) => {
      setBusy(true);
      const r = await bridge.runtime.call<Record<string, unknown>>(action, body);
      setBusy(false);
      if (!r.ok) {
        if (!r.declined) toast("danger", `${label} was refused`, taskErrorText(r.error));
        return false;
      }
      const tid = startedTaskId(r.data);
      if (!tid) {
        toast("danger", `${label}: the runtime did not return a task`);
        return false;
      }
      setChunks([]);
      setView(null);
      setId(tid);
      toast("info", `${label} started`);
      return true;
    },
    [bridge],
  );

  const cancel = useCallback(async () => {
    if (!id) return;
    const r = await bridge.runtime.call("taskCancel", { task_id: id });
    if (!r.ok) toast("danger", "Cancel was refused", r.error);
  }, [bridge, id]);

  const reset = useCallback(() => {
    setId(null);
    setView(null);
    setChunks([]);
  }, []);

  return { view, chunks, busy, start, cancel, reset };
}

/** Shows a followed task: state, progress, error, result. */
export function TaskStatus({ task, label, showResult = true }: { task: RuntimeTask; label: string; showResult?: boolean }) {
  const v = task.view;
  if (!v) return null;
  const tone = v.state === "done" ? "ok" : v.state === "running" ? "info" : "danger";
  const total = v.progress?.total ?? null;
  return (
    <div className="stack" style={{ gap: 6 }} aria-label={`${label} status`}>
      <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
        <Badge tone={tone}>{`${label}: ${v.state}`}</Badge>
        <span className="small muted">{fmtDuration(v.elapsed_ms)}</span>
        {v.progress?.note ? <span className="small muted">{`${v.progress.done}${total ? ` of ${total}` : ""} ${v.progress.note}`}</span> : null}
        {v.state === "running" ? (
          <Button size="sm" variant="ghost" icon="x" onClick={() => void task.cancel()}>
            Cancel
          </Button>
        ) : null}
      </div>
      {v.state === "running" && total ? <Meter value={Math.min(v.progress.done, total)} max={total} label={`${label} progress`} /> : null}
      {v.error ? <span className="small">{taskErrorText(v.error)}</span> : null}
      {showResult && v.result ? <CodeBlock code={JSON.stringify(v.result, null, 2)} label={`${label} result`} /> : null}
    </div>
  );
}
