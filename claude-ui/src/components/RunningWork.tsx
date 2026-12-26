/**
 * File: claude-ui/src/components/RunningWork.tsx
 * Purpose: Activity's "Running" tab (roadmap UIX-13): everything the runtime does in the background in one list, with
 *          progress, Stop, Try again and a link to the finished picture. Work keeps going when its screen is closed;
 *          this is where a person finds it again.
 * Inputs: `jobsList` and `tasksList`, read every two seconds while something runs, every ten otherwise.
 * Outputs: `jobCancel`, `jobResume`, `taskCancel` runtime calls.
 * Security: rows come from checked fields (lib/background.ts); stopping and trying again start nothing the person did
 *           not start before; the runtime checks a repeated job's own stored, already checked settings again.
 * Dependencies: React, the shared component kit, lib/background.ts.
 */

import { useCallback, useEffect, useState } from "react";
import { workRows, type Work, type WorkState } from "../lib/background";
import { useBridge } from "../lib/bridge-context";
import { goTo } from "../lib/places";
import { toast, useNow } from "../lib/store";
import { NeedsService } from "./NeedsService";
import { useRuntimeUp } from "./PictureMaker";
import { Badge, Button, Callout, Card, EmptyState, Meter, fmtBytes, fmtDuration, fmtRelative, type Tone } from "./ui";

const LOOK: Record<WorkState, { label: string; tone: Tone }> = {
  running: { label: "Running", tone: "info" },
  waiting: { label: "Waiting its turn", tone: "neutral" },
  stopping: { label: "Stopping", tone: "warn" },
  done: { label: "Done", tone: "ok" },
  failed: { label: "Failed", tone: "danger" },
  stopped: { label: "Stopped", tone: "neutral" },
};

const live = (w: Work): boolean => w.state === "running" || w.state === "waiting" || w.state === "stopping";
const amount = (n: number, unit: string): string => (unit === "bytes" ? fmtBytes(n) : `${n}`);

export function RunningWork() {
  const bridge = useBridge();
  const up = useRuntimeUp();
  const now = useNow(10_000);
  const [rows, setRows] = useState<Work[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const load = useCallback(async () => {
    const [jobs, tasks] = await Promise.all([bridge.runtime.call("jobsList"), bridge.runtime.call("tasksList")]);
    const bad = !jobs.ok ? jobs : !tasks.ok ? tasks : null;
    setError(bad ? (bad.error ?? "The list could not be read.") : null);
    const next = workRows(jobs.ok ? jobs.data : null, tasks.ok ? tasks.data : null);
    setRows(next);
    return next.some(live);
  }, [bridge]);

  useEffect(() => {
    if (!up) return;
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      const more = await load().catch(() => false);
      if (alive) timer = setTimeout(() => void tick(), more ? 2_000 : 10_000);
    };
    void tick();
    return () => {
      alive = false;
      if (timer) clearTimeout(timer);
    };
  }, [up, load]);

  const act = async (w: Work, what: "stop" | "retry") => {
    setBusy(w.id);
    const r = w.from === "task" ? await bridge.runtime.call("taskCancel", { task_id: w.id }) : await bridge.runtime.call(what === "stop" ? "jobCancel" : "jobResume", { job_id: w.id });
    setBusy(null);
    if (!r.ok) toast("danger", what === "stop" ? "Could not stop it" : "Could not start it again", r.error);
    await load().catch(() => false);
  };

  const active = (rows ?? []).filter(live);
  const past = (rows ?? []).filter((w) => !live(w));
  const row = (w: Work) => (
    <li key={w.id} className="inbox-row">
      <div className="inbox-main">
        <div>
          {w.title}
          {w.subject ? <span className="muted">{` · ${w.subject}`}</span> : null}
        </div>
        <div className="small muted">
          {[
            w.total ? `${amount(Math.min(w.done, w.total), w.unit)} of ${amount(w.total, w.unit)}${w.unit && w.unit !== "bytes" ? ` ${w.unit}` : ""}` : w.done ? `${amount(w.done, w.unit)}${w.unit && w.unit !== "bytes" ? ` ${w.unit}` : ""}` : "",
            w.elapsedMs !== null ? fmtDuration(w.elapsedMs) : "",
            w.at !== null ? fmtRelative(w.at, now) : "",
          ]
            .filter(Boolean)
            .join(" · ")}
        </div>
        {live(w) && w.total ? <Meter value={Math.min(w.done, w.total)} max={w.total} label={`${w.title} progress`} /> : null}
        {w.error ? <div className="small">{w.error}</div> : null}
      </div>
      <Badge tone={LOOK[w.state].tone}>{LOOK[w.state].label}</Badge>
      {w.canStop ? (
        <Button size="sm" icon="stop" busy={busy === w.id} onClick={() => void act(w, "stop")} aria-label={`Stop: ${w.title}`}>
          Stop
        </Button>
      ) : null}
      {w.canRetry ? (
        <Button size="sm" icon="refresh" busy={busy === w.id} onClick={() => void act(w, "retry")} aria-label={`Try again: ${w.title}`}>
          Try again
        </Button>
      ) : null}
      {w.outputId ? (
        <Button size="sm" icon="eye" onClick={() => goTo("studio", "gallery")} aria-label={`Open the gallery: ${w.title}`}>
          Gallery
        </Button>
      ) : null}
    </li>
  );

  return (
    <div className="stack">
      <NeedsService to="see background work" />
      {error ? <Callout tone="warn">{error}</Callout> : null}
      <Card title="Running now" subtitle={active.length ? `${active.length} in progress or waiting` : "Nothing is running"}>
        {active.length ? (
          <ul className="inbox" aria-live="polite">
            {active.map(row)}
          </ul>
        ) : (
          <p className="small muted">Conversions, merges, training, downloads into the runtime, pictures, music and speech appear here while they run. You can leave their screen; the work goes on.</p>
        )}
      </Card>
      <Card title="Finished" subtitle="Newest first">
        {past.length ? (
          <ul className="inbox">{past.slice(0, 50).map(row)}</ul>
        ) : (
          <EmptyState icon="activity" title="Nothing finished yet">
            Finished, failed and stopped work stays here for a while.
          </EmptyState>
        )}
      </Card>
    </div>
  );
}
