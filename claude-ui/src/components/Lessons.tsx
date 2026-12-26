/**
 * File: claude-ui/src/components/Lessons.tsx
 * Security summary: CWE-79, CWE-200, NIST AC-3, AC-6, AU-2, CM-7 (details below).
 * Purpose: The card "Lessons between your models" (Model Workshop › Passive training, plan row DST-7): whether the
 *          runtime lets the better model of this computer teach the weaker one, what it does now, and what came out.
 * Inputs: `lessonsGet` through the bridge; the person's choice of a level and the button for one lesson now.
 * Outputs: `lessonsSet` calls.
 * Security:
 *  - `lessonsSet` is a SENSITIVE_RUNTIME_ACTION: the shell asks in a native dialog and audits the answer, so a
 *    compromised window cannot start training by itself (NIST AC-3, AU-2). Off by default (NIST CM-7).
 *  - Models, folders and limits are set in the person's file only; no path crosses this card (CWE-200, NIST AC-6).
 *  - Runtime text renders as React text (CWE-79).
 * Dependencies: React, the shared component kit, lib/lessons.ts.
 */

import { useState } from "react";
import { asLoad, useBridge } from "../lib/bridge-context";
import { LESSON_LEVELS, levelBody, missingRuns, outcomeText, runningText, sharingText, type LessonsView } from "../lib/lessons";
import { fmtWhen } from "../lib/networkTraining";
import { toast, useAsync } from "../lib/store";
import { Badge, Button, Callout, Card, Field, Select, Skeleton } from "./ui";

/** How often the card refreshes itself; a lesson takes minutes to hours. */
const REFRESH_MS = 10_000;

/** The card "Lessons between your models". */
export function LessonsCard() {
  const bridge = useBridge();
  const view = useAsync(() => asLoad(bridge.runtime.call<LessonsView>("lessonsGet")), [], REFRESH_MS);
  const [busy, setBusy] = useState(false);

  const send = async (body: { level: string } | { run: true } | null, done: string) => {
    if (!body) return;
    setBusy(true);
    const r = await bridge.runtime.call("lessonsSet", body);
    setBusy(false);
    if (r.ok) toast("ok", done);
    else if (!r.declined) toast("danger", "The change was refused", r.error);
    view.refresh();
  };

  const v = view.data ?? null;
  const missing = v ? missingRuns(v) : [];
  return (
    <Card
      title="Lessons between your models"
      subtitle="The model with the clearly better signed benchmark score teaches the weaker one, one skill at a time, while the computer is idle (off until you turn it on)"
      actions={
        <Button size="sm" icon="refresh" onClick={() => view.refresh()}>
          Refresh
        </Button>
      }
    >
      <div className="stack">
        {view.loading && !v ? <Skeleton lines={3} /> : null}
        {!view.loading && !v ? <Callout tone="warn">Start the NEXUS runtime to see lessons.</Callout> : null}
        {v && !v.ok ? <Callout tone="danger" title="The lessons file cannot be used">{v.error ?? "Unknown reason"}</Callout> : null}
        {v && !v.configured ? (
          <span className="small muted">
            Not set up yet. Write a <code>distil-auto.json</code> with your models, skills and folders into the NEXUS settings folder of this computer; the page “distil-auto” of the documentation shows an example.
          </span>
        ) : null}
        {v?.ok && v.configured ? (
          <>
            <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "end" }}>
              <Field label="Lessons" hint="“Only suggest” reads the scores and trains nothing">
                <Select
                  aria-label="Lessons between models"
                  disabled={busy}
                  value={v.level}
                  onChange={(e) => void send(levelBody(e.target.value), "Lessons changed")}
                  options={LESSON_LEVELS.map((l) => ({ ...l }))}
                />
              </Field>
              <Button busy={busy} disabled={v.level === "off" || !!v.running || !v.loop_enabled} onClick={() => void send({ run: true }, "A lesson starts now")}>
                {v.level === "suggest" ? "Look now" : "Give a lesson now"}
              </Button>
              {v.running ? <Badge tone="info">Lesson running</Badge> : null}
              {!v.loop_enabled ? <Badge tone="warn">Background training turned off</Badge> : null}
            </div>
            {v.running ? <span className="small" aria-live="polite">{runningText(v.running)}</span> : null}
            <span className="small">
              {`Starts after ${v.idle_minutes ?? 0} idle minutes${v.require_ac_power ? ", on mains power only" : ""}; at most ${v.max_minutes_per_day ?? 0} minutes a day. `}
              {`Models: ${(v.models ?? []).map((m) => m.name).join(", ") || "none"}. Skills: ${(v.skills ?? []).join(", ") || "none"}.`}
            </span>
          </>
        ) : null}
        {missing.length ? <span className="small muted">{`These benchmark runs would let more models be compared: ${missing.join("; ")}.`}</span> : null}
        {v?.recent.length ? (
          <div className="stack" style={{ gap: 4 }} aria-label="Last lessons">
            {v.recent.map((o, i) => (
              <span key={`${o.at}-${i}`} className="small">
                {`${fmtWhen(o.at)}: ${outcomeText(o)}`}
              </span>
            ))}
          </div>
        ) : null}
        {v?.sharing ? <span className="small">{sharingText(v.sharing)}</span> : null}
        <span className="small muted">Every choice, lesson and check is a signed record in your own lessons folder. A kept lesson changes no answers until you enable its adapter.</span>
      </div>
    </Card>
  );
}
