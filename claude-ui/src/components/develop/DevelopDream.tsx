/**
 * File: claude-ui/src/components/develop/DevelopDream.tsx
 * Purpose: SHP-25: Develop > Coordinator > "Sum up the day". Starts the consolidation of the coordinator's notes, or lets it
 *          run once a day. The same settings as `nexus-develop dream`. Its proposals show in the Project memory card.
 * Inputs: the project, `onDone`. Outputs: the `dream...` actions (claude-rust core/src/mind_bridge.rs).
 * Security: it only proposes; the person accepts each note (OWASP LLM06). The shell takes model servers on this computer
 *          only (CWE-200). Errors and names render as text (CWE-79).
 * Attribution: idea after Sheprd (Apache-2.0, CREDITS.md); no code copied.
 */
import { useCallback, useEffect, useState } from "react";

import type { DevelopAction, DreamPlan, DreamResult } from "../../bridge/develop-types";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { t } from "../../strings/en";
import { Button, Card, fmtRelative, Input } from "../ui";

const CHECK_EVERY_MS = 5 * 60_000;
const two = (n: number) => String(n).padStart(2, "0");

/** Minute of the UTC day as HH:MM of a clock that is `offset` minutes behind UTC (`Date.getTimezoneOffset`). */
export function toLocal(minute: number, offset: number): string {
  const m = (((minute - offset) % 1440) + 1440) % 1440;
  return `${two(Math.floor(m / 60))}:${two(m % 60)}`;
}

/** The way back; null for anything that is not HH:MM. */
export function toUtc(time: string, offset: number): number | null {
  const m = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(time);
  return m ? (((Number(m[1]) * 60 + Number(m[2]) + offset) % 1440) + 1440) % 1440 : null;
}

/** What a run did, in words. */
export function resultText(r: DreamResult): string {
  return [
    r.proposed.length ? t("dream.found", { count: r.proposed.length }) : t("dream.nothing"),
    r.why ? t("dream.fellBack", { why: r.why }) : "",
    r.left.length ? t("dream.left", { list: r.left.join("; ") }) : "",
  ]
    .filter(Boolean)
    .join(" ");
}

export default function DevelopDream({ projectId, onDone }: { projectId: string; onDone: () => void }) {
  const bridge = useBridge();
  const [plan, setPlan] = useState<DreamPlan | null>(null);
  const [time, setTime] = useState("");
  const [busy, setBusy] = useState(false);
  const [said, setSaid] = useState("");

  const take = useCallback((p: DreamPlan) => {
    setPlan(p);
    setTime(toLocal(p.minute, new Date().getTimezoneOffset()));
  }, []);
  useEffect(() => {
    let live = true;
    setPlan(null);
    setSaid("");
    void bridge.develop.act("dreamGet", { projectId }).then((r) => {
      if (live && r.ok) take(r.value as DreamPlan);
    });
    return () => {
      live = false;
    };
  }, [bridge, projectId, take]);

  // The daily run, while this page is open. The shell decides what is due, and gives each run to one window only.
  const daily = plan?.daily === true;
  useEffect(() => {
    if (!daily) return;
    const look = () =>
      void bridge.develop.act("dreamDue", {}).then((r) => {
        if (r.ok && (r.value as { ran: number }).ran > 0) onDone();
      });
    look();
    const timer = setInterval(look, CHECK_EVERY_MS);
    return () => clearInterval(timer);
  }, [bridge, daily, onDone]);

  const call = async <T,>(action: DevelopAction, payload: Record<string, unknown>): Promise<T | null> => {
    setBusy(true);
    const r = await bridge.develop.act(action, { projectId, ...payload });
    setBusy(false);
    if (r.ok) return r.value as T;
    toast("danger", t("dream.title"), r.error);
    return null;
  };
  const save = async (change: Partial<DreamPlan>) => {
    if (!plan) return;
    const { daily: on, endpoint, model, budget } = { ...plan, ...change };
    const minute = toUtc(time, new Date().getTimezoneOffset()) ?? plan.minute;
    const p = await call<DreamPlan>("dreamSet", { daily: on, minute, endpoint, model, budget });
    if (p) take(p);
  };
  const run = async () => {
    const r = await call<DreamResult>("dreamRun", { hours: 24 });
    if (!r) return;
    setSaid(resultText(r));
    setPlan((p) => p && { ...p, lastAt: Date.now() });
    onDone();
  };

  return (
    <Card title={t("dream.title")} subtitle={t("dream.subtitle")}>
      <div className="stack small">
        <div className="row">
          <Button size="sm" disabled={busy || !plan} onClick={() => void run()}>
            {t("dream.run")}
          </Button>
          {plan?.lastAt ? (
            <span className="muted">
              {t("dream.last")} {fmtRelative(plan.lastAt)}
            </span>
          ) : null}
        </div>
        {said ? <p role="status">{said}</p> : null}
        {plan ? (
          <>
            <div className="row">
              <label className="row">
                <input type="checkbox" checked={plan.daily} disabled={busy} onChange={(e) => void save({ daily: e.target.checked })} />
                {t("dream.daily")}
              </label>
              <Input type="time" aria-label={t("dream.daily")} value={time} onChange={(e) => setTime(e.target.value)} />
            </div>
            <span className="muted">{t("dream.dailyHint")}</span>
            <label>
              {t("dream.endpoint")} <Input value={plan.endpoint} maxLength={300} placeholder="http://127.0.0.1:11435" onChange={(e) => setPlan({ ...plan, endpoint: e.target.value })} />
            </label>
            <label>
              {t("dream.model")} <Input value={plan.model} maxLength={200} onChange={(e) => setPlan({ ...plan, model: e.target.value })} />
            </label>
            <label>
              {t("dream.budget")} <Input value={plan.budget} maxLength={40} onChange={(e) => setPlan({ ...plan, budget: e.target.value })} />
            </label>
            <div>
              <Button size="sm" variant="ghost" disabled={busy} onClick={() => void save({})}>
                {t("dream.save")}
              </Button>
            </div>
          </>
        ) : null}
      </div>
    </Card>
  );
}
