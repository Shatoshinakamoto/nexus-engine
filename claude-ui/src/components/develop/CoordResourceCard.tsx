/**
 * File: claude-ui/src/components/develop/CoordResourceCard.tsx
 * Purpose: One shared resource (such as the owner's PC) on Develop › Coordinator: who holds it, who waits, and the
 *          person-first controls of SHP-17: "I need it now", "Stop everyone", "Resume" and the take-over switch.
 *          Moved out of DevelopCoordinator.tsx so it can be rendered and tested by itself.
 * Inputs: the resource record from `coord.get`, a name lookup, and `act` (a coordinator action as the person).
 * Outputs: person actions only (queueJoin without a thread = the person, release, queueLeave, queueOrder, resourceStop,
 *          resourceResume, resourceSet).
 * Security: every value renders as React text (CWE-79). The shell refuses the person-only actions for a model
 *          (NIST AC-3, AC-6), so these buttons add no privilege. "Stop everyone" needs no second click: it is the
 *          emergency brake, ends leases only, deletes nothing, and "Resume" undoes the pause.
 * Attribution: idea after Sheprd's machine broker (Apache-2.0, CREDITS.md); no code copied.
 */

import type { CoordAction, CoordResource } from "../../bridge/coord-types";
import { t } from "../../strings/en";
import { Badge, Button, Card, Switch } from "../ui";

/** The id the person has as a holder or waiter (coord.rs PERSON). */
export const PERSON = "person";

export interface CoordResourceCardProps {
  res: CoordResource;
  name: (id: string) => string;
  act: (action: CoordAction, payload: Record<string, unknown>, done?: string) => Promise<boolean>;
  /** Current time in ms (a parameter so tests are exact). */
  now: number;
}

/** "3 min left", "40 s left" or "time is up". */
export function leftText(until: number, now: number): string {
  const s = Math.round((until - now) / 1000);
  if (s <= 0) return t("coord.queue.timeUp");
  return t("coord.queue.left", { time: s < 60 ? `${s} s` : `${Math.round(s / 60)} min` });
}

/** The queue with entry `i` moved by `d`, or null when it would leave its class (the store would undo that). */
export function movedOrder(res: CoordResource, i: number, d: -1 | 1): string[] | null {
  const a = res.queue[i];
  const b = res.queue[i + d];
  if (!a || !b || (a.class ?? "agent") !== (b.class ?? "agent")) return null;
  const next = res.queue.map((w) => w.threadId);
  next[i] = b.threadId;
  next[i + d] = a.threadId;
  return next;
}

export default function CoordResourceCard({ res, name, act, now }: CoordResourceCardProps) {
  const used = res.holders.reduce((a, h) => a + h.units, 0);
  const holding = res.holders.some((h) => h.threadId === PERSON);
  const waiting = res.queue.some((w) => w.threadId === PERSON);
  const aside = new Map(res.movedAside ?? []);
  const times = (id: string) => (aside.get(id) ? <span className="muted">{t("coord.queue.movedAside", { times: aside.get(id)! })}</span> : null);
  const id = { resourceId: res.id };
  return (
    <Card title={res.name} subtitle={`${used}/${res.capacity} units in use · order ${res.order}${res.backfill ? " · light jobs may share" : ""}`}>
      <div className="stack" role="group" aria-label={`${res.name} queue`}>
        <div className="row small">
          {res.paused ? <Badge tone="danger">{t("coord.queue.stopped")}</Badge> : null}
          {holding ? (
            <Button size="sm" variant="primary" onClick={() => void act("release", id, t("coord.queue.doneToast"))}>
              {t("coord.queue.done")}
            </Button>
          ) : waiting ? (
            <Button size="sm" onClick={() => void act("queueLeave", id)}>
              {t("coord.queue.leave")}
            </Button>
          ) : (
            <Button size="sm" variant="primary" onClick={() => void act("queueJoin", id, res.paused ? t("coord.queue.stoppedToast") : t("coord.queue.needToast"))}>
              {t("coord.queue.need")}
            </Button>
          )}
          {res.paused ? (
            <Button size="sm" onClick={() => void act("resourceResume", id, t("coord.queue.resumeToast"))}>
              {t("coord.queue.resume")}
            </Button>
          ) : (
            <Button size="sm" variant="danger" onClick={() => void act("resourceStop", id, t("coord.queue.stoppedToast"))}>
              {t("coord.queue.stop")}
            </Button>
          )}
          <span style={{ flex: 1 }} />
          <Switch label={`${t("coord.queue.takeover")} (${res.name})`} checked={res.takeover === true} onChange={(v) => void act("resourceSet", { ...id, takeover: v })} />
          <span>{t("coord.queue.takeover")}</span>
        </div>
        <p className="muted small">{res.takeover ? t("coord.queue.takeoverOn") : t("coord.queue.takeoverOff")}</p>
        {res.holders.map((h) => (
          <div key={h.threadId} className="row small">
            <Badge tone="ok">running</Badge>
            <strong>{name(h.threadId)}</strong>
            <Badge tone={h.threadId === PERSON ? "info" : "neutral"}>{h.class ?? "agent"}</Badge>
            <span className="muted">
              {h.note ? `${h.note} · ` : ""}
              {h.units} unit(s) · {leftText(h.until, now)}
            </span>
            {times(h.threadId)}
            <span style={{ flex: 1 }} />
            {h.threadId === PERSON ? null : (
              <Button size="sm" variant="ghost" onClick={() => void act("release", { ...id, threadId: h.threadId }, "Released; the next thread was told.")}>
                Free it now
              </Button>
            )}
          </div>
        ))}
        {res.queue.map((w, i) => {
          const up = movedOrder(res, i, -1);
          const down = movedOrder(res, i, 1);
          return (
            <div key={w.threadId} className="row small">
              <Badge tone="warn">{i + 1}</Badge>
              <span>{name(w.threadId)}</span>
              <Badge tone={w.threadId === PERSON ? "info" : "neutral"}>{w.class ?? "agent"}</Badge>
              <span className="muted">{w.note}</span>
              {times(w.threadId)}
              <span style={{ flex: 1 }} />
              <Button size="sm" variant="ghost" aria-label={`Move ${name(w.threadId)} up`} disabled={!up} onClick={() => up && void act("queueOrder", { ...id, order: up }, "Queue order saved.")}>
                Up
              </Button>
              <Button size="sm" variant="ghost" aria-label={`Move ${name(w.threadId)} down`} disabled={!down} onClick={() => down && void act("queueOrder", { ...id, order: down }, "Queue order saved.")}>
                Down
              </Button>
            </div>
          );
        })}
        {!res.holders.length && !res.queue.length && !res.paused ? <p className="muted small">Free.</p> : null}
      </div>
    </Card>
  );
}
