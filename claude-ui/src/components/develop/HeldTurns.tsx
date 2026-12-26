/**
 * File: claude-ui/src/components/develop/HeldTurns.tsx
 * Purpose: Develop › Agents & swarm › "Held for review" (SHP-11): turns of `nexus` runs, scheduled tasks and background
 *          threads that were on their way when their program died, with the person's two answers: send again, or drop.
 *          Shown above Usage (the saved runs) and only when something is held.
 * Inputs: `develop.act turnsHeld`. Outputs: `turnsDrop {id}`, `turnsResend {id}` (core/src/terminal_bridge.rs).
 *          A run that waits for a provider's usage limit (SHP-15) can also go on with another endpoint and model
 *          (`turnsSwitch {id, endpoint, model, keyEnv}`), which gets the saved context; staying is "Send again" later.
 * Security: the key itself is never typed here, only the name of an environment variable (CWE-522). Nothing here sends by itself; "Send again" of a run asks once more in the native dialog of the shell, which
 *          also refuses a model (NIST AC-3, AC-6, CWE-694). Commands and titles render as React text (CWE-79).
 * Attribution: idea after Sheprd's durable turns (Apache-2.0, CREDITS.md); no code copied.
 */

import { useCallback, useEffect, useState } from "react";
import type { HeldTurn } from "../../bridge/develop-types";
import { useBridge } from "../../lib/bridge-context";
import { fmtRelative } from "../ui";
import { toast } from "../../lib/store";
import { t } from "../../strings/en";
import { Badge, Button, Card, Field, Input } from "../ui";

/** True for a background thread's turn: it goes back to the thread instead of starting a program. */
export const isThreadTurn = (h: HeldTurn): boolean => h.session.startsWith("th_");

const originText = (o: string): string => (o === "schedule" ? t("held.origin.schedule") : o === "message" ? t("held.origin.message") : t("held.origin.person"));

/** Where a limited run goes on. */
export interface SwitchTo {
  endpoint: string;
  model: string;
  keyEnv: string;
}

type Decision = "turnsDrop" | "turnsResend" | "turnsSwitch";

/** SHP-15: "switch and share the context with ..." for one run. Nothing is filled in: the person names the place. */
export function SwitchForm({ h, busy, onSwitch }: { h: HeldTurn; busy: boolean; onSwitch: (to: SwitchTo) => void }) {
  const [to, setTo] = useState<SwitchTo>({ endpoint: "", model: "", keyEnv: "" });
  const set = (k: keyof SwitchTo) => (e: { target: { value: string } }) => setTo({ ...to, [k]: e.target.value });
  return (
    <details>
      <summary>{t("held.switch.open")}</summary>
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          onSwitch(to);
        }}
      >
        <Field label={t("held.switch.endpoint")} htmlFor={`sw-e-${h.id}`}>
          <Input id={`sw-e-${h.id}`} value={to.endpoint} maxLength={500} placeholder="http://127.0.0.1:11436" onChange={set("endpoint")} />
        </Field>
        <Field label={t("held.switch.model")} htmlFor={`sw-m-${h.id}`}>
          <Input id={`sw-m-${h.id}`} value={to.model} maxLength={200} onChange={set("model")} />
        </Field>
        <Field label={t("held.switch.keyEnv")} hint={t("held.switch.keyHint")} htmlFor={`sw-k-${h.id}`}>
          <Input id={`sw-k-${h.id}`} value={to.keyEnv} maxLength={64} onChange={set("keyEnv")} />
        </Field>
        <div>
          <Button size="sm" type="submit" variant="primary" disabled={busy || !to.endpoint.trim() || !to.model.trim()}>
            {t("limit.switch")}
          </Button>
        </div>
      </form>
    </details>
  );
}

export function HeldTurnsCard({ held, busy, decide }: { held: HeldTurn[]; busy: boolean; decide: (action: Decision, h: HeldTurn, to?: SwitchTo) => void }) {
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
            {h.limit ? <span className="muted">{h.limit.until ? t("limit.wait", { time: new Date(h.limit.until * 1000).toLocaleString() }) : t("held.limitHint")}</span> : null}
            {h.limit && !isThreadTurn(h) ? <SwitchForm h={h} busy={busy} onSwitch={(to) => decide("turnsSwitch", h, to)} /> : null}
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

  const decide = async (action: Decision, h: HeldTurn, to?: SwitchTo) => {
    setBusy(true);
    // The shell decides on the whole session or thread the turn belongs to when it is sent again.
    const r = await bridge.develop.act(action, { id: h.id, ...to }).catch(() => null);
    setBusy(false);
    if (!r?.ok) toast("danger", t("held.title"), r?.error ?? t("held.failed"));
    else toast("ok", t("held.title"), action === "turnsDrop" ? t("held.dropped") : isThreadTurn(h) ? t("held.resentThread") : t("held.resentRun"));
    await load();
  };

  return <HeldTurnsCard held={held} busy={busy} decide={(a, h, to) => void decide(a, h, to)} />;
}
