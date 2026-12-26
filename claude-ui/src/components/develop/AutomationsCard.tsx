/**
 * File: claude-ui/src/components/develop/AutomationsCard.tsx
 * Purpose: SHP-20 in the desktop (Develop › Agents & swarm): the project's automations: what each does step by step,
 *          approve, run now, pause, remove, the question of a missed run or a nudge, the last runs with their log, and
 *          an editor for the JSON.
 * Inputs: `develop.act` automation* answers. Outputs: the person's decisions.
 * Security: approval is asked in a native dialog by the shell and bound to the SHA-256 shown here (NIST CM-5); a question
 *          never starts anything by itself; names, prompts, notes and logs render as text (CWE-79).
 */

import { useCallback, useEffect, useState } from "react";
import type { Automation, AutomationRun, DevelopAction } from "../../bridge/develop-types";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { t } from "../../strings/en";
import { Badge, Button, Callout, Card, Field, TextArea, fmtRelative } from "../ui";

type Tone = "ok" | "warn" | "danger" | "info" | "neutral";

const RESULT: Record<AutomationRun["result"], { tone: Tone; text: () => string }> = {
  running: { tone: "info", text: () => t("rail.state.running") },
  passed: { tone: "ok", text: () => t("rail.state.passed") },
  failed: { tone: "danger", text: () => t("rail.state.failed") },
  capped: { tone: "warn", text: () => t("automation.result.capped") },
  stopped: { tone: "neutral", text: () => t("automation.result.stopped") },
  "broken-off": { tone: "danger", text: () => t("automation.result.brokenOff") },
};

/** The text a new automation starts with: a check only, small limits, no plan. */
export const template = (projectId: string, folder: string): string =>
  JSON.stringify(
    {
      version: 1,
      name: "Nightly check",
      project: projectId,
      folder,
      steps: [{ pull: {} }, { check: "ck_0123456789abcdef" }],
      caps: { tokens: 100000, seconds: 1800 },
    },
    null,
    2,
  );

export const questionText = (a: Automation): string => {
  const q = a.question;
  if (!q) return "";
  const text = q.kind === "missed" ? t("automation.ask.missed") : q.kind === "approval" ? t("automation.ask.approval") : t("automation.ask.nudge");
  return q.note ? `${text} ${q.note}` : text;
};

function RunRow({ run }: { run: AutomationRun }) {
  const r = RESULT[run.result] ?? RESULT.failed;
  return (
    <details className="small">
      <summary>
        <Badge tone={r.tone}>{r.text()}</Badge> {fmtRelative(run.at * 1000)} · {t("automation.tokens", { n: String(run.tokens) })}
      </summary>
      <ul>
        {run.steps.map((s, i) => (
          <li key={i}>
            {s.kind}: {s.note}
          </li>
        ))}
      </ul>
      {run.log ? <pre className="code-block">{run.log}</pre> : null}
    </details>
  );
}

export type AutomationAct = "approve" | "run" | "pause" | "resume" | "remove" | "dismiss" | "edit";

/** One automation; exported for tests. */
export function AutomationRow({ a, busy, act }: { a: Automation; busy: boolean; act: (what: AutomationAct, a: Automation) => void }) {
  const running = a.runs[0]?.result === "running";
  const name = a.definition.name;
  const button = (what: AutomationAct, text: string, variant?: "ghost" | "primary") => (
    <Button size="sm" variant={variant} disabled={busy} label={`${text}: ${name}`} onClick={() => act(what, a)}>
      {text}
    </Button>
  );
  return (
    <li className="stack">
      <div className="row">
        <Badge tone={running ? "info" : !a.isApproved ? "warn" : a.paused ? "neutral" : "ok"}>
          {running ? t("rail.state.running") : !a.isApproved ? t("automation.notApproved") : a.paused ? t("automation.paused") : t("automation.ready")}
        </Badge>
        <strong>{name}</strong>
        <span className="muted small">{a.definition.every ? t("automation.every", { every: a.definition.every }) : t("automation.byHand")}</span>
      </div>
      {a.question ? (
        <Callout tone="warn">
          <div className="row">
            <span>{questionText(a)}</span>
            {button("dismiss", t("automation.dismiss"), "ghost")}
          </div>
        </Callout>
      ) : null}
      <ul className="small plain-list">
        {a.words.map((w, i) => (
          <li key={i} style={{ whiteSpace: "pre-wrap" }}>
            {w}
          </li>
        ))}
      </ul>
      <p className="muted small mono" style={{ overflowWrap: "anywhere" }}>
        SHA-256 {a.sha256}
      </p>
      <div className="row">
        {a.isApproved ? button("run", t("automation.run"), "primary") : button("approve", t("automation.approve"), "primary")}
        {a.paused ? button("resume", t("coord.queue.resume")) : button("pause", t("guards.budget.pause"))}
        {button("edit", t("automation.edit"), "ghost")}
        {button("remove", t("automation.remove"), "ghost")}
      </div>
      {a.runs.slice(0, 5).map((r) => (
        <RunRow key={r.id} run={r} />
      ))}
      {a.runs.length > 5 ? <p className="muted small">{t("automation.moreRuns", { id: a.id })}</p> : null}
    </li>
  );
}

const CALL: Record<Exclude<AutomationAct, "edit">, DevelopAction> = {
  approve: "automationApprove", run: "automationRun", pause: "automationPause", resume: "automationPause", remove: "automationRemove", dismiss: "automationDismiss",
};

export default function AutomationsCard({ projectId, folder }: { projectId: string; folder: string }) {
  const bridge = useBridge();
  const [all, setAll] = useState<Automation[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [edit, setEdit] = useState<{ id?: string; text: string } | null>(null);

  const load = useCallback(async () => {
    const r = await bridge.develop.act("automationList", { projectId }).catch(() => null);
    if (r?.ok) {
      setAll((r.value as { automations: Automation[] }).automations);
      setError("");
    } else setError(r?.error ?? t("automation.failed"));
  }, [bridge, projectId]);

  useEffect(() => {
    void load();
    // A run is a program of its own and a nudge comes from outside; the list says how far they are.
    const timer = setInterval(() => void load(), 10_000);
    return () => clearInterval(timer);
  }, [load]);

  const call = async (action: DevelopAction, payload: Record<string, unknown>, ok?: string): Promise<boolean> => {
    setBusy(true);
    const r = await bridge.develop.act(action, payload).catch(() => null);
    setBusy(false);
    if (r?.ok) {
      if (ok) toast("ok", t("automation.title"), ok);
    } else toast("danger", t("automation.title"), r?.error ?? t("automation.failed"));
    await load();
    return !!r?.ok;
  };
  const act = (what: AutomationAct, a: Automation) => {
    if (what === "edit") return setEdit({ id: a.id, text: JSON.stringify(a.definition, null, 2) });
    const more = what === "approve" ? { sha256: a.sha256 } : what === "pause" || what === "resume" ? { paused: what === "pause" } : {};
    void call(CALL[what], { id: a.id, ...more }, what === "run" ? t("automation.started") : undefined);
  };

  return (
    <Card title={t("automation.title")} subtitle={t("automation.subtitle")}>
      <div className="stack">
        {error ? <Callout tone="danger">{error}</Callout> : null}
        {all.length ? (
          <ul className="plain-list stack">
            {all.map((a) => (
              <AutomationRow key={a.id} a={a} busy={busy} act={act} />
            ))}
          </ul>
        ) : (
          <p className="muted small">{t("automation.empty")}</p>
        )}
        {edit ? (
          <>
            <Field label={t("automation.text")} htmlFor="automation-text" hint={t("automation.textHint")}>
              <TextArea id="automation-text" rows={14} spellCheck={false} value={edit.text} onChange={(e) => setEdit({ ...edit, text: e.target.value })} />
            </Field>
            <div className="row">
              <Button
                variant="primary"
                disabled={busy}
                onClick={() => void call("automationSave", { id: edit.id, text: edit.text }, t("automation.saved")).then((ok) => ok && setEdit(null))}
              >
                {t("automation.save")}
              </Button>
              <Button variant="ghost" onClick={() => setEdit(null)}>
                {t("command.cancel")}
              </Button>
            </div>
          </>
        ) : (
          <div className="row">
            <Button size="sm" onClick={() => setEdit({ text: template(projectId, folder) })}>
              {t("automation.add")}
            </Button>
          </div>
        )}
      </div>
    </Card>
  );
}
