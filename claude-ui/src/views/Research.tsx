/**
 * File: claude-ui/src/views/Research.tsx
 * Purpose: Cogentic-style proof-discovery sessions (`CG-01`, arXiv:2609.40324): create a bounded
 *          prove/verify session, plan rounds with per-prover briefings, record prover attempts,
 *          submit adversarial verdicts (individual + cross-draft), and close rounds so the
 *          auditor promotes isolated-verified fragments into the persistent verified ledger and
 *          the process advisor writes allocation notes (arXiv:2609.40324 §2).
 * Security: one allow-listed runtime action (`cogenticAct`); the route is deterministic
 *          orchestration only and makes no model calls, so this view works while Offline Mode is
 *          on. The kernel never marks anything verified on a prover's claim alone — acceptance
 *          requires both verifier stages, and every ledger entry carries a content receipt.
 */
import { useCallback, useEffect, useState } from "react";
import { Badge, Button, Callout, Card, Field, Input, Page, TableWrap, TextArea } from "../components/ui";
import { Cad3DStudioCard } from "../components/Cad3DStudioCard";
import { ExternalModelRootsCard } from "../components/ExternalModelRootsCard";
import { KvUmfsConsentCard } from "../components/KvUmfsConsentCard";
import { MortonLatticeCard } from "../components/MortonLatticeCard";
import { NativeMcpCatalogCard } from "../components/NativeMcpCatalogCard";
import { OpenLifeSafetyCard } from "../components/OpenLifeSafetyCard";
import { SpatialBlueprintCard } from "../components/SpatialBlueprintCard";
import { WaitDagPhysicsStudioCard } from "../components/WaitDagPhysicsStudioCard";
import { WaitPackSpecCard } from "../components/WaitPackSpecCard";
import { NumberInput } from "../components/pickers";
import { numberChoices } from "../lib/pickers";
import { useBridge } from "../lib/bridge-context";
import { t } from "../strings/en";

interface CogenticDirection {
  id: string;
  claim: string;
}

interface CogenticSessionState {
  session_id: string;
  problem: { statement: string; max_rounds: number; max_attempts_per_round: number };
  directions: CogenticDirection[];
  status: "open" | "draft_accepted" | "budget_exhausted";
  round: number;
  record: { round: number; attempt_id: string; direction_id: string; method: string; failed_on?: string | null; accepted: boolean }[];
  ledger: { kind: "Lemma" | "Exclusion"; statement: string; source_attempt_id: string; verified_in_round: number; receipt: string; excludes?: string | null }[];
  advisor_notes: { round: number; kind: string; text: string }[];
  accepted_attempt_id: string | null;
}

interface CogenticPlan {
  round: number;
  slots: [number, string][];
  briefings: { prover_slot: number; direction_id: string; prior_failures: string[]; ledger_available: number; exclusions: string[] }[];
}

interface CogenticSummary {
  closed_round: number;
  accepted_attempt_id: string | null;
  ledger_promoted: number;
  exclusions_recorded: number;
  advisor_notes: number;
  next_round_open: boolean;
}

const STATUS_TONE: Record<CogenticSessionState["status"], "ok" | "warn" | "neutral"> = {
  open: "neutral",
  draft_accepted: "ok",
  budget_exhausted: "warn",
};

const STATUS_LABEL: Record<CogenticSessionState["status"], string> = {
  open: t("research.status.open"),
  draft_accepted: t("research.status.accepted"),
  budget_exhausted: t("research.status.exhausted"),
};

export function ResearchView() {
  const bridge = useBridge();
  const [sessionId, setSessionId] = useState("");
  const [statement, setStatement] = useState("");
  const [directionsText, setDirectionsText] = useState("dir-main|The main claim\n");
  const [maxRounds, setMaxRounds] = useState("8");
  const [attemptsPerRound, setAttemptsPerRound] = useState("4");
  const [session, setSession] = useState<CogenticSessionState | null>(null);
  const [plan, setPlan] = useState<CogenticPlan | null>(null);
  const [summary, setSummary] = useState<CogenticSummary | null>(null);
  const [attemptJson, setAttemptJson] = useState("");
  const [verdictsJson, setVerdictsJson] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const act = useCallback(
    async (payload: Record<string, unknown>) => bridge.runtime.call<Record<string, unknown>>("cogenticAct", payload),
    [bridge],
  );

  const refresh = useCallback(
    async (id: string) => {
      const r = await act({ action: "inspect", session_id: id });
      if (r.ok) setSession(r.data as unknown as CogenticSessionState);
    },
    [act],
  );

  useEffect(() => {
    if (!error) return;
    const timer = window.setTimeout(() => setError(""), 6000);
    return () => window.clearTimeout(timer);
  }, [error]);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError("");
    try {
      await fn();
    } finally {
      setBusy(false);
    }
  };

  const parseDirections = (): CogenticDirection[] | null => {
    const dirs = directionsText
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const sep = line.indexOf("|");
        return sep > 0 ? { id: line.slice(0, sep).trim(), claim: line.slice(sep + 1).trim() } : null;
      })
      .filter((d): d is CogenticDirection => d !== null && d.id !== "" && d.claim !== "");
    if (dirs.length === 0) {
      setError(t("research.error.directions"));
      return null;
    }
    return dirs;
  };

  const create = () =>
    run(async () => {
      const dirs = parseDirections();
      if (!dirs) return;
      const id = sessionId.trim() || `proof-${Date.now()}`;
      const r = await act({
        action: "create",
        session: {
          session_id: id,
          problem: {
            statement,
            max_rounds: Number(maxRounds) || 8,
            max_attempts_per_round: Number(attemptsPerRound) || 4,
          },
          directions: dirs,
        },
      });
      if (!r.ok) {
        setError(r.error);
        return;
      }
      setSessionId(id);
      setPlan(null);
      setSummary(null);
      await refresh(id);
    });

  const simple = (action: string) =>
    run(async () => {
      const r = await act({ action, session_id: sessionId });
      if (!r.ok) {
        setError(r.error);
        return;
      }
      if (action === "plan") setPlan(r.data as unknown as CogenticPlan);
      if (action === "advance") setSummary(r.data as unknown as CogenticSummary);
      await refresh(sessionId);
    });

  const submitAttempt = () =>
    run(async () => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(attemptJson);
      } catch {
        setError(t("research.error.json"));
        return;
      }
      const r = await act({ action: "attempt", session_id: sessionId, attempt: parsed });
      if (!r.ok) {
        setError(r.error);
        return;
      }
      setAttemptJson("");
      await refresh(sessionId);
    });

  const submitVerdicts = () =>
    run(async () => {
      let parsed: { individual?: unknown; cross?: unknown };
      try {
        parsed = JSON.parse(verdictsJson) as { individual?: unknown; cross?: unknown };
      } catch {
        setError(t("research.error.json"));
        return;
      }
      const r = await act({
        action: "verdicts",
        session_id: sessionId,
        individual: parsed.individual,
        cross: parsed.cross,
      });
      if (!r.ok) {
        setError(r.error);
        return;
      }
      setVerdictsJson("");
      await refresh(sessionId);
    });

  return (
    <Page title={t("research.title")} description={t("research.subtitle")}>
      <Callout tone="info">
        {t("research.honesty")}
      </Callout>

      <Card title={t("research.create.title")} subtitle={t("research.create.subtitle")}>
        <Field label={t("research.create.sessionId")} htmlFor="cg-session">
          <Input id="cg-session" placeholder="proof-demo-1" value={sessionId} onChange={(e) => setSessionId(e.target.value)} />
        </Field>
        <Field label={t("research.create.statement")} htmlFor="cg-statement">
          <TextArea
            id="cg-statement"
            rows={4}
            placeholder={t("research.create.statementPlaceholder")}
            value={statement}
            onChange={(e) => setStatement(e.target.value)}
          />
        </Field>
        <Field label={t("research.create.directions")} htmlFor="cg-directions" help="id|claim — one direction per line">
          <TextArea id="cg-directions" rows={3} value={directionsText} onChange={(e) => setDirectionsText(e.target.value)} />
        </Field>
        <div className="row" style={{ gap: 12, flexWrap: "wrap" }}>
          <Field label={t("research.create.maxRounds")} htmlFor="cg-rounds">
            <NumberInput id="cg-rounds" type="number" min={1} max={64} value={maxRounds} onChange={(e) => setMaxRounds(e.target.value)} choices={numberChoices([4,8,16,32], "rounds")} />
          </Field>
          <Field label={t("research.create.attempts")} htmlFor="cg-attempts">
            <NumberInput id="cg-attempts" type="number" min={1} max={16} value={attemptsPerRound} onChange={(e) => setAttemptsPerRound(e.target.value)} choices={numberChoices([1,2,4,8])} />
          </Field>
          <Button variant="primary" busy={busy} disabled={statement.trim().length === 0} onClick={() => void create()}>
            {t("research.create.action")}
          </Button>
        </div>
      </Card>

      {session ? (
        <Card title={t("research.session.title", { id: session.session_id })} subtitle={t("research.session.subtitle")}>
          <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
            <Badge tone={STATUS_TONE[session.status]}>{STATUS_LABEL[session.status]}</Badge>
            <Badge tone="neutral">{t("research.session.round", { round: session.round })}</Badge>
            <Badge tone="neutral">{t("research.session.ledger", { count: session.ledger.length })}</Badge>
            <Badge tone="neutral">{t("research.session.record", { count: session.record.length })}</Badge>
          </div>
          <div className="row" style={{ gap: 8, marginTop: 12, flexWrap: "wrap" }}>
            <Button size="sm" busy={busy} disabled={session.status !== "open"} onClick={() => void simple("plan")}>
              {t("research.session.plan")}
            </Button>
            <Button size="sm" busy={busy} disabled={session.status !== "open" || session.record.length === 0} onClick={() => void simple("advance")}>
              {t("research.session.advance")}
            </Button>
          </div>

          {plan ? (
            <div className="stack" style={{ marginTop: 12 }}>
              <strong className="small">{t("research.plan.title", { round: plan.round })}</strong>
              {plan.briefings.map((b) => (
                <div key={b.prover_slot} className="small">
                  <Badge tone="neutral">{t("research.plan.slot", { slot: b.prover_slot })}</Badge>{" "}
                  <code>{b.direction_id}</code> — {t("research.plan.ledgerAvailable", { count: b.ledger_available })}
                  {b.prior_failures.length > 0 ? (
                    <ul className="small checklist-plain" style={{ margin: "4px 0 0 16px" }}>
                      {b.prior_failures.map((f, i) => (
                        <li key={i}>{f}</li>
                      ))}
                    </ul>
                  ) : null}
                </div>
              ))}
            </div>
          ) : null}

          <Field label={t("research.attempt.label")} htmlFor="cg-attempt-json" help={t("research.attempt.help")}>
            <TextArea
              id="cg-attempt-json"
              rows={4}
              spellCheck={false}
              placeholder={t("research.attempt.placeholder")}
              value={attemptJson}
              onChange={(e) => setAttemptJson(e.target.value)}
            />
          </Field>
          <Button size="sm" variant="primary" busy={busy} disabled={session.status !== "open" || attemptJson.trim().length === 0} onClick={() => void submitAttempt()}>
            {t("research.attempt.action")}
          </Button>

          <Field label={t("research.verdicts.label")} htmlFor="cg-verdict-json" help={t("research.verdicts.help")}>
            <TextArea
              id="cg-verdict-json"
              rows={5}
              spellCheck={false}
              placeholder={t("research.verdicts.placeholder")}
              value={verdictsJson}
              onChange={(e) => setVerdictsJson(e.target.value)}
            />
          </Field>
          <Button size="sm" variant="primary" busy={busy} disabled={session.status !== "open" || verdictsJson.trim().length === 0} onClick={() => void submitVerdicts()}>
            {t("research.verdicts.action")}
          </Button>

          {summary ? (
            <Callout tone={summary.accepted_attempt_id ? "ok" : "info"} title={t("research.summary.title", { round: summary.closed_round })}>
              {summary.accepted_attempt_id
                ? t("research.summary.accepted", { id: summary.accepted_attempt_id })
                : t("research.summary.rejected", { promoted: summary.ledger_promoted, exclusions: summary.exclusions_recorded, notes: summary.advisor_notes })}
              {!summary.next_round_open ? <div className="small" style={{ marginTop: 4 }}>{t("research.summary.budget")}</div> : null}
            </Callout>
          ) : null}

          {session.advisor_notes.length > 0 ? (
            <div className="stack" style={{ marginTop: 12 }}>
              <strong className="small">{t("research.advisor.title")}</strong>
              {session.advisor_notes.slice(-5).reverse().map((n, i) => (
                <div key={i} className="small">
                  <Badge tone="warn">{n.kind}</Badge> {n.text}
                </div>
              ))}
            </div>
          ) : null}

          {session.record.length > 0 ? (
            <>
              <strong className="small" style={{ display: "block", marginTop: 12 }}>{t("research.record.title")}</strong>
              <TableWrap>
                <table className="table">
                  <thead>
                    <tr>
                      <th>{t("research.record.round")}</th>
                      <th>{t("research.record.attempt")}</th>
                      <th>{t("research.record.direction")}</th>
                      <th>{t("research.record.outcome")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {session.record.map((r) => (
                      <tr key={r.attempt_id}>
                        <td>{r.round}</td>
                        <td>
                          <code className="small">{r.attempt_id}</code>
                        </td>
                        <td>
                          <code className="small">{r.direction_id}</code>
                        </td>
                        <td>
                          {r.accepted ? (
                            <Badge tone="ok">{t("research.record.accepted")}</Badge>
                          ) : (
                            <span className="small">
                              <Badge tone="danger">{t("research.record.rejected")}</Badge> {r.failed_on ?? ""}
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableWrap>
            </>
          ) : null}

          {session.ledger.length > 0 ? (
            <div className="stack" style={{ marginTop: 12 }}>
              <strong className="small">{t("research.ledger.title")}</strong>
              {session.ledger.map((e) => (
                <div key={e.receipt} className="small">
                  <Badge tone={e.kind === "Lemma" ? "ok" : "warn"}>{e.kind}</Badge> {e.statement}{" "}
                  <span className="muted">
                    ({t("research.ledger.receipt")}: <code>{e.receipt}</code>)
                  </span>
                </div>
              ))}
            </div>
          ) : null}
        </Card>
      ) : null}

      {error ? (
        <Callout tone="danger" title={t("research.error.title")}>
          {error}
        </Callout>
      ) : null}

      <MortonLatticeCard />
      <Cad3DStudioCard />
      <NativeMcpCatalogCard />
      <SpatialBlueprintCard />
      <WaitPackSpecCard />
      <WaitDagPhysicsStudioCard />
      <ExternalModelRootsCard />
      <OpenLifeSafetyCard />
      <KvUmfsConsentCard />
    </Page>
  );
}
