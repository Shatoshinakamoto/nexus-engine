/**
 * File: claude-ui/src/components/develop/NeedsYou.tsx
 * Purpose: SHP-19 in the desktop (Develop › Agents & swarm, first card): what waits for the person over all projects of
 *          this computer, then what runs, then what is done. Decisions, questions and held turns are answered in the row; a
 *          busy chat can be snoozed until it asks something new.
 * Inputs: `develop.act needsYou`. Outputs: the actions of the stores that ask (`coord.act decisionAnswer | personSay`,
 *          `develop.act turnsResend | turnsDrop | automationRun | automationDismiss`) and `needsYouSnooze | needsYouWake`.
 * Security: every answer is one click on one row, checked again by its store, with the native dialogs those actions have
 *          (NIST AC-3); no option is chosen by itself. Texts may come from models and render as text (CWE-79).
 * Attribution: idea after Sheprd (Apache-2.0, CREDITS.md); no code copied.
 */

import { useCallback, useEffect, useState } from "react";
import type { CoordAction } from "../../bridge/coord-types";
import type { DevelopAction } from "../../bridge/develop-types";
import type { NeedsRow, NeedsYouList } from "../../bridge/needs-you-types";
import { useBridge } from "../../lib/bridge-context";
import { readNeedsYou } from "../../lib/needsYou";
import { toast } from "../../lib/store";
import { t } from "../../strings/en";
import { Badge, Button, Callout, Card, Input, fmtRelative } from "../ui";

/** One answer: which store, which action, with what. */
export type Reply = { store: "coord"; action: CoordAction; payload: Record<string, unknown> } | { store: "develop"; action: DevelopAction; payload: Record<string, unknown> };

const TONE = { waiting: "warn", running: "info", done: "ok" } as const;
const GROUP = { waiting: () => t("needs.waiting"), running: () => t("rail.state.running"), done: () => t("needs.done") } as const;

const idOf = (r: NeedsRow): string => r.key.slice(r.key.indexOf(":") + 1);

/** The buttons of a row besides snooze; exported for tests. */
export function repliesOf(r: NeedsRow): { label: string; reply: Reply; best?: boolean }[] {
  const id = idOf(r);
  if (r.kind === "decision") return r.options.map((label, i) => ({ label, best: r.recommended === i, reply: { store: "coord", action: "decisionAnswer", payload: { id, chosen: i } } }));
  if (r.kind === "held")
    return [
      { label: t("held.resend"), reply: { store: "develop", action: "turnsResend", payload: { id } } },
      { label: t("held.drop"), reply: { store: "develop", action: "turnsDrop", payload: { id } } },
    ];
  if (r.kind === "automation" && r.state === "waiting")
    return [
      { label: t("automation.run"), reply: { store: "develop", action: "automationRun", payload: { id } } },
      { label: t("automation.dismiss"), reply: { store: "develop", action: "automationDismiss", payload: { id } } },
    ];
  if (r.kind === "rule")
    return [
      { label: t("needs.rule.accept"), reply: { store: "coord", action: "ruleAccept", payload: { id } } },
      { label: t("needs.rule.decline"), reply: { store: "coord", action: "ruleRetire", payload: { id } } },
    ];
  return [];
}

export function NeedsYouRow({ r, busy, send, snooze, open }: { r: NeedsRow; busy: boolean; send: (x: Reply) => void; snooze: (r: NeedsRow, on: boolean) => void; open?: (threadId: string) => void }) {
  const [text, setText] = useState("");
  const asksText = r.kind === "question" || r.kind === "blocker";
  return (
    <li className="stack small">
      <div className="row">
        <Badge tone={TONE[r.state]}>{r.kind}</Badge>
        <strong>{r.title}</strong>
        <span className="muted">
          {r.machine ? `${r.machine} · ` : ""}
          {fmtRelative(r.at)}
          {r.snoozed ? ` · ${t("needs.snoozed")}` : ""}
        </span>
      </div>
      {r.detail ? <span>{r.detail}</span> : null}
      <div className="row" style={{ flexWrap: "wrap" }}>
        {repliesOf(r).map((b) => (
          <Button key={b.label} size="sm" disabled={busy} label={`${b.label}: ${r.title}`} onClick={() => send(b.reply)}>
            {b.best ? t("needs.best", { label: b.label }) : b.label}
          </Button>
        ))}
        {asksText ? (
          <form
            className="row"
            onSubmit={(e) => {
              e.preventDefault();
              if (text.trim()) send({ store: "coord", action: "personSay", payload: { projectId: r.projectId, to: r.threadId, text: text.trim() } });
            }}
          >
            <Input aria-label={`${t("needs.answer")}: ${r.title}`} value={text} maxLength={4000} onChange={(e) => setText(e.target.value)} />
            <Button size="sm" type="submit" disabled={busy || !text.trim()}>
              {t("needs.answer")}
            </Button>
          </form>
        ) : null}
        {r.threadId && open ? (
          <Button size="sm" variant="ghost" label={`${t("needs.open")}: ${r.title}`} onClick={() => open(r.threadId)}>
            {t("needs.open")}
          </Button>
        ) : null}
        {r.state === "done" ? null : (
          <Button size="sm" variant="ghost" disabled={busy} label={`${r.snoozed ? t("needs.wake") : t("needs.snooze")}: ${r.title}`} onClick={() => snooze(r, !r.snoozed)}>
            {r.snoozed ? t("needs.wake") : t("needs.snooze")}
          </Button>
        )}
      </div>
    </li>
  );
}

export function NeedsYouCard({ list, busy, all, setAll, send, snooze, open }: { list: NeedsYouList; busy: boolean; all: boolean; setAll: (v: boolean) => void; send: (x: Reply) => void; snooze: (r: NeedsRow, on: boolean) => void; open?: (threadId: string) => void }) {
  return (
    <Card title={t("needs.title")} subtitle={t("needs.subtitle")}>
      <div className="stack">
        {list.unread.length ? <Callout tone="danger">{t("needs.unread", { parts: list.unread.join(", ") })}</Callout> : null}
        {list.rows.length ? null : <p className="muted small">{t("needs.empty")}</p>}
        {(["waiting", "running", "done"] as const).map((state) => {
          const rows = list.rows.filter((r) => r.state === state);
          return rows.length ? (
            <details key={state} open={state !== "done"}>
              <summary>
                {GROUP[state]()} ({rows.length})
              </summary>
              <ul className="plain-list stack">
                {rows.map((r) => (
                  <NeedsYouRow key={r.key} r={r} busy={busy} send={send} snooze={snooze} open={open} />
                ))}
              </ul>
            </details>
          ) : null;
        })}
        {list.snoozed ? (
          <Button size="sm" variant="ghost" aria-pressed={all} onClick={() => setAll(!all)}>
            {all ? t("needs.hideSnoozed") : t("needs.showSnoozed", { n: String(list.snoozed) })}
          </Button>
        ) : null}
      </div>
    </Card>
  );
}

export default function NeedsYou({ open }: { open?: (threadId: string) => void }) {
  const bridge = useBridge();
  const [list, setList] = useState<NeedsYouList | null>(null);
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [all, setAll] = useState(false);

  const load = useCallback(async () => {
    const v = await readNeedsYou(bridge, all);
    setFailed(!v);
    if (v) setList(v);
  }, [bridge, all]);
  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), 10_000);
    return () => clearInterval(timer);
  }, [load]);

  const done = async (call: Promise<{ ok: boolean; error?: string }>) => {
    setBusy(true);
    const r = await call.catch(() => null);
    setBusy(false);
    if (!r?.ok) toast("danger", t("needs.title"), r?.error ?? t("command.failed"));
    await load();
  };
  const send = (x: Reply) => void done(x.store === "coord" ? bridge.coord.act(x.action, x.payload) : bridge.develop.act(x.action, x.payload));
  const snooze = (r: NeedsRow, on: boolean) => void done(bridge.develop.act(on ? "needsYouSnooze" : "needsYouWake", { id: r.key }));

  if (failed && !list) return <Callout tone="danger">{t("needs.failed")}</Callout>;
  return list ? <NeedsYouCard list={list} busy={busy} all={all} setAll={setAll} send={send} snooze={snooze} open={open} /> : null;
}
