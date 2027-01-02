import { useState } from "react";
import { TurnOn } from "./TurnOn";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Switch } from "./ui";
import { ComboInput } from "./pickers";
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";

interface PlannedStep {
  tool_id: string;
  workload: string;
  class: string;
  matched_signals: string[];
  executed: boolean;
  needs_approval: boolean;
  last_note?: string | null;
}

interface StartResponse {
  ok: boolean;
  error?: string;
  session_id?: string;
  phase?: string;
  plan?: { goal: string; target_scope: string; steps: PlannedStep[] };
  audit_valid?: boolean;
}

/**
 * Full-stack native Rust Decepticon-parity security console (NTI-143).
 * Talks to `/v1/nexus/decepticon/*` (requires `NEXUS_DECEPTICON=1` on the proxy).
 * Passive audits run automatically; active probes/exploits require explicit per-step click approval.
 */
export function DecepticonPanel() {
  const bridge = useBridge();
  const [goal, setGoal] = useState("Audit local project source and localhost endpoints");
  const [authorization, setAuthorization] = useState("");
  const [targetScope, setTargetScope] = useState("localhost");
  const [languages, setLanguages] = useState("rust, python, sql");
  const [architectures, setArchitectures] = useState("https, tls, elf");
  const [allowActive, setAllowActive] = useState(false);
  const [allowExec, setAllowExec] = useState(false);
  const [roeSha256, setRoeSha256] = useState("");
  const [busy, setBusy] = useState(false);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [steps, setSteps] = useState<PlannedStep[]>([]);
  const [reportMd, setReportMd] = useState<string | null>(null);
  const [auditValid, setAuditValid] = useState<boolean | null>(null);

  const splitTags = (s: string) => s.split(",").map((x) => x.trim()).filter(Boolean);

  const startAudit = async () => {
    if (!authorization.trim()) return toast("danger", "Authorization attestation required", "Enter your authorization note before starting an audit.");
    const roe = roeSha256.trim();
    if (roe && !/^[0-9a-fA-F]{64}$/.test(roe)) {
      return toast("danger", "Invalid RoE digest", "The Rules-of-Engagement SHA-256 must be 64 hex characters, or left blank.");
    }
    setBusy(true);
    setReportMd(null);
    try {
      const r = await bridge.proxy.call<StartResponse>("decepticonStart", {
        goal,
        authorization,
        target_scope: targetScope,
        languages: splitTags(languages),
        architectures: splitTags(architectures),
        allow_active: allowActive,
        allow_exec: allowExec,
        roe_sha256: roe || undefined,
      });
      if (!r.ok || !r.data.plan) {
        toast("danger", "Could not start Decepticon session", (r.ok ? r.data.error : r.error) ?? "Turn Decepticon on in Settings › Extra features.");
      } else {
        setSessionId(r.data.session_id ?? null);
        setSteps(r.data.plan.steps);
        setAuditValid(r.data.audit_valid ?? null);
        toast("ok", "Passive security phase complete", `${r.data.plan.steps.length} planned step(s).`);
      }
    } catch (e) {
      toast("danger", "Decepticon request failed", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const approveStep = async (stepIndex: number) => {
    if (!sessionId) return;
    setBusy(true);
    try {
      const r = await bridge.proxy.call<{ ok: boolean; error?: string; step?: PlannedStep; audit_valid?: boolean }>("decepticonApprove", {
        session_id: sessionId,
        step_index: stepIndex,
        decision_id: `ui-approve-${sessionId}-${stepIndex}-${Date.now()}`,
      });
      if (!r.ok || !r.data.step) {
        toast("danger", "Approval failed", (r.ok ? r.data.error : r.error) ?? "Unknown error");
      } else {
        const approvedStep = r.data.step;
        setSteps((prev) => prev.map((s, i) => (i === stepIndex ? approvedStep : s)));
        if (typeof r.data.audit_valid === "boolean") setAuditValid(r.data.audit_valid);
        toast("ok", `Approved and ran ${approvedStep.tool_id}`);
      }
    } finally {
      setBusy(false);
    }
  };

  const fetchReport = async () => {
    if (!sessionId) return;
    setBusy(true);
    try {
      const r = await bridge.proxy.call<{ ok: boolean; markdown?: string; audit_valid?: boolean; error?: string }>("decepticonReport", {
        session_id: sessionId,
      });
      if (r.ok && r.data.markdown) {
        setReportMd(r.data.markdown);
        if (typeof r.data.audit_valid === "boolean") setAuditValid(r.data.audit_valid);
      } else {
        toast("danger", "Could not load report", (r.ok ? r.data.error : r.error) ?? "Unknown error");
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <Card title="Security Audit Console (Decepticon)" subtitle="A plan, a passive audit, active checks after your yes, and a report. Off until you turn it on." actions={<TurnOn />}>
        <div className="stack">
          <Field label="Operation goal" htmlFor="dec-goal">
            <Input id="dec-goal" value={goal} onChange={(e) => setGoal(e.target.value)} />
          </Field>
          <Field label="Authorization attestation (mandatory)" htmlFor="dec-auth" hint="Fail-closed: no engagement starts without an operator authorization statement.">
            <Input id="dec-auth" placeholder="e.g. owner-authorized localhost dev audit" value={authorization} onChange={(e) => setAuthorization(e.target.value)} />
          </Field>
          <Field label="Rules-of-Engagement SHA-256 (optional)" htmlFor="dec-roe" hint="Pin this engagement to an approved RoE document digest (64 hex chars). Recorded in the report and audit bundle.">
            <Input id="dec-roe" placeholder="64-character hex digest, or leave blank" value={roeSha256} onChange={(e) => setRoeSha256(e.target.value)} />
          </Field>
          <div className="row" style={{ gap: 12, flexWrap: "wrap" }}>
            <Field label="Target scope" htmlFor="dec-scope">
              <Input id="dec-scope" value={targetScope} onChange={(e) => setTargetScope(e.target.value)} />
            </Field>
            <Field label="Languages" htmlFor="dec-langs">
              <ComboInput id="dec-langs" value={languages} onChange={(e) => setLanguages(e.target.value)} list="comma" choices={["rust", "typescript", "javascript", "python", "go", "c", "cpp", "java", "csharp"]} />
            </Field>
            <Field label="Network / Binary targets" htmlFor="dec-archs">
              <ComboInput id="dec-archs" value={architectures} onChange={(e) => setArchitectures(e.target.value)} list="comma" choices={["web", "network", "binary", "container", "cloud"]} />
            </Field>
          </div>
          <div className="row" style={{ gap: 16, flexWrap: "wrap" }}>
            <Switch label="Include active probes (held for per-step approval)" checked={allowActive} onChange={setAllowActive} />
            <Switch label="Execute installed local CLI tools (off = dry-run)" checked={allowExec} onChange={setAllowExec} />
          </div>
          <div className="row" style={{ gap: 8 }}>
            <Button variant="primary" busy={busy} onClick={() => void startAudit()}>Start passive audit</Button>
            {sessionId ? <Button variant="ghost" busy={busy} onClick={() => void fetchReport()}>Stop workloads & render report</Button> : null}
          </div>
          {auditValid === false ? <Callout tone="warn">Audit chain verification failed.</Callout> : null}
        </div>
      </Card>
      {steps.length > 0 ? (
        <Card title="Planned & Executed Steps" subtitle={sessionId ? `Session ${sessionId}` : undefined}>
          <div className="stack" style={{ gap: 8 }}>
            {steps.map((s, idx) => (
              <div key={`${s.tool_id}-${idx}`} className="row" style={{ justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <div className="stack" style={{ gap: 2 }}>
                  <div className="row" style={{ gap: 6, alignItems: "center" }}>
                    <strong>{s.tool_id}</strong>
                    <Badge tone={s.class === "active" ? "warn" : "info"}>{s.class}</Badge>
                    <Badge tone="neutral">{s.workload}</Badge>
                    {s.executed ? <Badge tone="ok">executed</Badge> : null}
                  </div>
                  <div className="small muted">Signals: {s.matched_signals.join(", ")}{s.last_note ? ` · ${s.last_note}` : ""}</div>
                </div>
                {s.needs_approval && !s.executed ? (
                  <Button size="sm" variant="primary" busy={busy} onClick={() => void approveStep(idx)}>Approve & run once</Button>
                ) : null}
              </div>
            ))}
          </div>
        </Card>
      ) : null}
      {reportMd ? (
        <Card title="Audit-Anchored Report">
          <CodeBlock code={reportMd} />
        </Card>
      ) : null}
    </div>
  );
}
