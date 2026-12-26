/**
 * File: claude-ui/src/components/develop/DevelopGuards.tsx
 * Purpose: The guard rails card of Develop › Coordinator (plan SHP-1): which agent holds which path of the project's
 *          folders, who waits for it and until when, with Unlock for the person.
 * Inputs: bridge `guards.get` (read again every 10 s while the page is visible) and the thread names. Outputs:
 *          `guards.act`; the app asks in its own dialog before an unlock.
 * Security: every value renders as React text (CWE-79). The locks are advisory: they keep agents that ask from
 *          overwriting each other and are no protection against a program that does not ask; the card says so.
 * Dependencies: React, the string catalog, components/ui.
 */

import { useCallback, useEffect, useState } from "react";
import type { FolderLocks, GuardsAction, GuardsView } from "../../bridge/guards-types";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { t } from "../../strings/en";
import { Badge, Button, Callout, Card } from "../ui";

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

/** Loads the state and shows the card. */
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
  return <PathLocksCard locks={view.locks} name={props.name} onUnlock={(folder, lease) => void act("unlock", { folder, lease }, t("guards.locks.unlocked"))} />;
}
