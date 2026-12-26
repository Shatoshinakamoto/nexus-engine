/**
 * File: claude-ui/src/components/develop/DevelopGuards.tsx
 * Purpose: The guard rails cards of Develop › Coordinator. SHP-1: which agent holds which path of the project's
 *          folders, who waits for it and until when, with Unlock for the person. SHP-14: what the project's budgets
 *          allow and what was spent, with Pause, Resume and Extend.
 * Inputs: bridge `guards.get` (read again every 10 s while the page is visible) and the thread names. Outputs:
 *          `guards.act`; the app asks in its own dialog before an unlock and before agents may spend more.
 * Security: every value renders as React text (CWE-79). The locks are advisory: they keep agents that ask from
 *          overwriting each other and are no protection against a program that does not ask; the card says so.
 * Dependencies: React, the string catalog, components/ui.
 */

import { useCallback, useEffect, useState } from "react";
import type { BudgetLimits, FolderLocks, GuardsAction, GuardsView, TaskBudget } from "../../bridge/guards-types";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { t } from "../../strings/en";
import { Badge, Button, Callout, Card, Field, Input } from "../ui";

/** How often the card reads the state again. */
const REFRESH_MS = 10_000;

/** Whole minutes until `until`, at least 1: a lease that ended is swept by the next read. */
export function minutesLeft(until: number, now = Date.now()): number {
  return Math.max(1, Math.ceil((until - now) / 60_000));
}

/** Holders, waiters and expiry of every folder. `name` turns a holder id into words. */
export function PathLocksCard(props: { locks: FolderLocks[]; name: (id: string) => string; now?: number; onUnlock: (folder: string, lease: string) => void }) {
  const quiet = props.locks.every((f) => !f.leases.length && !f.waiters.length && !f.error);
  return (
    <Card title={t("guards.locks.title")} subtitle={t("guards.locks.subtitle")}>
      {quiet ? <p className="muted small">{t("guards.locks.none")}</p> : null}
      {props.locks.map((f) => (
        <div key={f.folder} className="stack" role="group" aria-label={t("guards.locks.folder", { folder: f.folder })}>
          {f.error ? <Callout tone="danger" title={f.folder}>{f.error}</Callout> : null}
          {f.leases.map((l) => {
            const path = l.path || t("guards.locks.whole");
            return (
              <div key={l.id} className="row small">
                <Badge tone="ok">{t("guards.locks.held")}</Badge>
                <code>{path}</code>
                <strong>{props.name(l.holder)}</strong>
                <span className="muted">
                  {l.note ? `${l.note} · ` : ""}
                  {t("guards.locks.left", { minutes: minutesLeft(l.until, props.now) })}
                </span>
                <span style={{ flex: 1 }} />
                <Button size="sm" variant="ghost" aria-label={t("guards.locks.unlockPath", { path })} onClick={() => props.onUnlock(f.folder, l.id)}>
                  {t("guards.locks.unlock")}
                </Button>
              </div>
            );
          })}
          {f.waiters.map((w) => (
            <div key={`${w.holder}:${w.position}`} className="row small">
              <Badge tone="warn">{t("guards.locks.waiting", { position: w.position })}</Badge>
              <code>{w.paths.map((p) => p || t("guards.locks.whole")).join(", ")}</code>
              <strong>{props.name(w.holder)}</strong>
              <span className="muted">{w.why}</span>
            </div>
          ))}
        </div>
      ))}
    </Card>
  );
}

const KINDS = ["turns", "tokens", "seconds"] as const;
const STATE_TONE = { active: "ok", paused: "warn", closed: "neutral" } as const;

/** The limits a person typed, as whole numbers from 1; null when nothing usable was typed. */
export function parseMore(typed: Record<string, string>): BudgetLimits | null {
  const more: BudgetLimits = {};
  for (const k of KINDS) {
    const s = (typed[k] ?? "").trim();
    if (!s) continue;
    if (!/^[1-9][0-9]{0,10}$/.test(s)) return null;
    more[k] = Number(s);
  }
  return Object.keys(more).length ? more : null;
}

/** One budget: used and limit of each kind, who spent it, and the person's buttons. */
export function BudgetRow(props: { budget: TaskBudget; name: (id: string) => string; onAct: (action: GuardsAction, payload: Record<string, unknown>, done: string) => void; startOpen?: boolean }) {
  const b = props.budget;
  const [open, setOpen] = useState(props.startOpen ?? false);
  const [typed, setTyped] = useState<Record<string, string>>({});
  const kindName = { turns: t("guards.budget.turns"), tokens: t("guards.budget.tokens"), seconds: t("guards.budget.seconds") };
  const limited = KINDS.filter((k) => b.limits[k] !== undefined);
  const more = parseMore(typed);
  return (
    <div className="stack" role="group" aria-label={t("guards.budget.one", { label: b.label })}>
      <div className="row small">
        <Badge tone={STATE_TONE[b.state]}>{b.state}</Badge>
        <strong>{b.label}</strong>
        <code>{b.id}</code>
        {b.inFlight ? <span className="muted">{t("guards.budget.inFlight", { n: b.inFlight })}</span> : null}
        <span style={{ flex: 1 }} />
        {b.state === "active" ? (
          <Button size="sm" variant="ghost" onClick={() => props.onAct("budgetPause", { id: b.id }, t("guards.budget.paused"))}>
            {t("guards.budget.pause")}
          </Button>
        ) : null}
        {b.state === "paused" ? (
          <Button size="sm" onClick={() => props.onAct("budgetResume", { id: b.id }, t("guards.budget.resumed"))}>
            {t("guards.budget.resume")}
          </Button>
        ) : null}
        {b.state !== "closed" ? (
          <Button size="sm" variant="ghost" aria-expanded={open} onClick={() => setOpen(!open)}>
            {t("guards.budget.extend")}
          </Button>
        ) : null}
      </div>
      {limited.map((k) => {
        const limit = b.limits[k] ?? 0;
        return (
          <label key={k} className="row small">
            <progress max={limit} value={Math.min(b.used[k], limit)} />
            <span>
              {t("guards.budget.of", { used: b.used[k].toLocaleString("en"), limit: limit.toLocaleString("en"), kind: kindName[k] })}
              {k === "tokens" && b.used.estimated ? ` ${t("guards.budget.estimated", { n: b.used.estimated.toLocaleString("en") })}` : ""}
            </span>
          </label>
        );
      })}
      {b.state === "active" && b.stopped ? <p className="small">{b.stopped}</p> : null}
      {b.spenders.length > 1 ? <p className="muted small">{b.spenders.map((s) => `${props.name(s.by)}: ${s.turns}`).join(" · ")}</p> : null}
      {open ? (
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault();
            if (!more) return;
            props.onAct("budgetExtend", { id: b.id, more }, t("guards.budget.extended"));
            setTyped({});
            setOpen(false);
          }}
        >
          {limited.map((k) => (
            <Field key={k} label={t("guards.budget.add", { kind: kindName[k] })} htmlFor={`${b.id}-${k}`}>
              <Input id={`${b.id}-${k}`} inputMode="numeric" maxLength={11} value={typed[k] ?? ""} onChange={(e) => setTyped({ ...typed, [k]: e.target.value })} />
            </Field>
          ))}
          <Button size="sm" variant="primary" type="submit" disabled={!more}>
            {t("guards.budget.save")}
          </Button>
        </form>
      ) : null}
    </div>
  );
}

/** The project's budgets, open ones first. */
export function BudgetsCard(props: { budgets: TaskBudget[]; error?: string; name: (id: string) => string; onAct: (action: GuardsAction, payload: Record<string, unknown>, done: string) => void }) {
  const shown = [...props.budgets.filter((b) => b.state !== "closed"), ...props.budgets.filter((b) => b.state === "closed").slice(0, 3)];
  return (
    <Card title={t("guards.budget.title")} subtitle={t("guards.budget.subtitle")}>
      {props.error ? <Callout tone="danger" title={t("guards.budget.title")}>{props.error}</Callout> : null}
      {!shown.length && !props.error ? (
        <p className="muted small">
          {t("guards.budget.none")} <code>nexus --budget-turns 40</code>
        </p>
      ) : null}
      {shown.map((b) => (
        <BudgetRow key={b.id} budget={b} name={props.name} onAct={props.onAct} />
      ))}
    </Card>
  );
}

/** Loads the state and shows the cards. */
export default function DevelopGuards(props: { projectId: string; name: (id: string) => string }) {
  const bridge = useBridge();
  const [view, setView] = useState<GuardsView | null>(null);
  const [error, setError] = useState("");
  const pj = props.projectId;

  const refresh = useCallback(async () => {
    const r = await bridge.guards.get(pj);
    if (r.ok) {
      setView(r);
      setError("");
    } else setError(r.error);
  }, [bridge, pj]);
  useEffect(() => {
    void refresh();
    const timer = setInterval(() => {
      if (!document.hidden) void refresh();
    }, REFRESH_MS);
    return () => clearInterval(timer);
  }, [refresh]);

  const act = useCallback(
    async (action: GuardsAction, payload: Record<string, unknown>, done: string) => {
      const r = await bridge.guards.act(action, { projectId: pj, ...payload });
      if (r.ok) toast("ok", t("guards.toast"), done);
      else if (!r.declined) toast("danger", t("guards.toast"), r.error);
      await refresh();
    },
    [bridge, pj, refresh],
  );

  if (error) return <Callout tone="danger" title={t("guards.toast")}>{error}</Callout>;
  if (!view) return null;
  return (
    <>
      <PathLocksCard locks={view.locks} name={props.name} onUnlock={(folder, lease) => void act("unlock", { folder, lease }, t("guards.locks.unlocked"))} />
      <BudgetsCard budgets={view.budgets} error={view.budgetsError} name={props.name} onAct={(action, payload, done) => void act(action, payload, done)} />
    </>
  );
}
