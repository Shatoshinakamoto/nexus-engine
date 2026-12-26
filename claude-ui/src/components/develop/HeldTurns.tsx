/**
 * File: claude-ui/src/components/develop/HeldTurns.tsx
 * Purpose: Develop › Agents & swarm › "Held for review" (SHP-11): turns of `nexus` runs, scheduled tasks and background
 *          threads that were on their way when their program died, with the person's two answers: send again, or drop.
 *          Shown above Usage (the saved runs) and only when something is held.
 * Inputs: `develop.act turnsHeld`. Outputs: `turnsDrop {id}`, `turnsResend {id}` (core/src/terminal_bridge.rs).
 * Security: nothing here sends by itself; "Send again" of a run asks once more in the native dialog of the shell, which
 *          also refuses a model (NIST AC-3, AC-6, CWE-694). Commands and titles render as React text (CWE-79).
 * Attribution: idea after Sheprd's durable turns (Apache-2.0, CREDITS.md); no code copied.
 */

import { useCallback, useEffect, useState } from "react";
import type { HeldTurn } from "../../bridge/develop-types";
import { useBridge } from "../../lib/bridge-context";
import { fmtRelative } from "../ui";
import { toast } from "../../lib/store";
import { t } from "../../strings/en";
import { Badge, Button, Card } from "../ui";

/** True for a background thread's turn: it goes back to the thread instead of starting a program. */
export const isThreadTurn = (h: HeldTurn): boolean => h.session.startsWith("th_");

const originText = (o: string): string => (o === "schedule" ? t("held.origin.schedule") : o === "message" ? t("held.origin.message") : t("held.origin.person"));

export function HeldTurnsCard({ held, busy, decide }: { held: HeldTurn[]; busy: boolean; decide: (action: "turnsDrop" | "turnsResend", h: HeldTurn) => void }) {
  if (!held.length) return null;
  return (
    <Card title={t("held.title")} subtitle={t("held.subtitle")}>
      <ul className="plain-list stack">
        {held.map((h) => (
          <li key={h.id} className="stack small">
            <div className="row">
              <Badge tone={h.uncertain ? "warn" : "neutral"}>{h.uncertain ? t("held.uncertain") : t("held.notSent")}</Badge>
              <strong>{h.title || h.session}</strong>
              <span className="muted">
                {originText(h.origin)} · {fmtRelative(h.changed * 1000)}
              </span>
            </div>
            <span>{h.what}</span>
            {h.files.length ? <span className="muted">{t("held.files", { files: h.files.join(", ") })}</span> : null}
            {h.uncertain ? <span className="muted">{t("held.uncertainHint")}</span> : null}
            <div className="row">
              <Button size="sm" disabled={busy} onClick={() => decide("turnsResend", h)} label={`${t("held.resend")}: ${h.title || h.session}`}>
                {t("held.resend")}
              </Button>
              <Button size="sm" variant="ghost" disabled={busy} onClick={() => decide("turnsDrop", h)} label={`${t("held.drop")}: ${h.title || h.session}`}>
                {t("held.drop")}
              </Button>
              <span className="muted">{isThreadTurn(h) ? t("held.threadHint") : t("held.runHint")}</span>
            </div>
          </li>
        ))}
      </ul>
    </Card>
  );
}

export default function HeldTurns() {
  const bridge = useBridge();
  const [held, setHeld] = useState<HeldTurn[]>([]);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const r = await bridge.develop.act("turnsHeld", {}).catch(() => null);
    if (r?.ok) setHeld((r.value as unknown as { held: HeldTurn[] }).held);
  }, [bridge]);

  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), 15_000);
    return () => clearInterval(timer);
  }, [load]);

  const decide = async (action: "turnsDrop" | "turnsResend", h: HeldTurn) => {
    setBusy(true);
    // The shell decides on the whole session or thread the turn belongs to when it is sent again.
    const r = await bridge.develop.act(action, { id: h.id }).catch(() => null);
    setBusy(false);
    if (!r?.ok) toast("danger", t("held.title"), r?.error ?? t("held.failed"));
    else toast("ok", t("held.title"), action === "turnsDrop" ? t("held.dropped") : isThreadTurn(h) ? t("held.resentThread") : t("held.resentRun"));
    await load();
  };

  return <HeldTurnsCard held={held} busy={busy} decide={(a, h) => void decide(a, h)} />;
}
