/**
 * File: claude-ui/src/views/Artex.tsx
 * Purpose: "Agent security" panel (ARX-10). A desktop surface for NEXUS's clean-room, opt-in ARTEX integration:
 *          it shows whether the proxy's arm's-length ARTEX adapter is enabled and configured, pings the developer's
 *          own ARTEX, lets them create an authorized engagement, and reads findings. It is a thin view over the
 *          proxy routes /v1/nexus/artex/* — all the policy (loopback management gate, authorization, scope,
 *          human-approval on offensive steps) lives in the proxy and in the developer's ARTEX, never here.
 * Inputs: operator form fields (engagement name, goal, in-scope targets) — untrusted; forwarded to the proxy which
 *         validates them and ARTEX which owns scope. Bridge call results from the proxy.
 * Outputs: bridge.proxy.call for artexStatus / artexHealth / artexCreateEngagement / artexFindings.
 * Trust boundaries: renderer -> shell bridge -> proxy (loopback) -> the developer's own ARTEX (separate program).
 * Security controls:
 *  - The view never holds or displays the ARTEX token; the proxy strips secrets from /status (CWE-522, CWE-200).
 *  - artexCreateEngagement is in SENSITIVE_PROXY_ACTIONS, so the shell shows a native approval dialog before the
 *    outbound call (NIST AC-3 deny-by-default, ASVS V1.2; CWE-862). A declined dialog is surfaced, not retried.
 *  - No window input reaches a URL path; the endpoint builder forwards only the three documented keys (CWE-22,
 *    CWE-918, CWE-915). The panel refuses to call the offensive action until it has an explicit authorization note.
 *  - The panel states plainly that ARTEX drives real offensive tooling and must only be used where authorized.
 * Dependencies: React; the shared UI kit; the typed bridge (bridge-context) — all first-party.
 */

import { useCallback, useEffect, useState } from "react";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Page, Skeleton, Stat, TextArea } from "../components/ui";
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";

/** The shell never passes NEXUS_ variables of its own environment on to the proxy, so the text names the way that works. */
const ARTEX_OFF =
  "ARTEX is off on the proxy. The proxy that this app starts never has it. Stop that one and start nexus-proxy by hand with NEXUS_ARTEX=1, NEXUS_ARTEX_ENDPOINT, NEXUS_ARTEX_TOKEN and NEXUS_ARTEX_AUTHORIZED set.";

/** Shape of GET /v1/nexus/artex/status (no secrets). All fields optional for forward-compatibility. */
interface ArtexStatus {
  enabled?: boolean;
  configured?: boolean;
  endpoint_set?: boolean;
  authorized?: boolean;
  demo?: boolean;
}

/** One finding from GET /v1/nexus/artex/findings; ARTEX owns the real schema, so we render defensively. */
interface Finding {
  what?: string;
  severity?: string;
  [k: string]: unknown;
}

/** Splits the targets textarea into a clean, de-duplicated list (one host/URL per line or comma). */
function parseTargets(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\n,]/)
        .map((t) => t.trim())
        .filter((t) => t.length > 0 && t.length <= 512),
    ),
  );
}

export function ArtexView() {
  const bridge = useBridge();
  const [loading, setLoading] = useState(true);
  const [off, setOff] = useState<string | null>(null);
  const [status, setStatus] = useState<ArtexStatus | null>(null);

  // Health check state.
  const [health, setHealth] = useState<string | null>(null);
  const [pinging, setPinging] = useState(false);

  // Engagement form state.
  const [name, setName] = useState("");
  const [goal, setGoal] = useState("");
  const [targets, setTargets] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createMsg, setCreateMsg] = useState<string | null>(null);

  // Findings state.
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [loadingFindings, setLoadingFindings] = useState(false);

  const refresh = useCallback(async () => {
    setLoading(true);
    const st = await bridge.proxy.call<ArtexStatus>("artexStatus");
    if (!st.ok) {
      // The whole /v1/nexus/artex nest answers 404 when NEXUS_ARTEX is not 1 (proxy "artex_off").
      setOff(st.status === 404 ? ARTEX_OFF : "The proxy is not reachable.");
      setStatus(null);
    } else if (st.data.enabled === false) {
      setOff(ARTEX_OFF);
      setStatus(st.data);
    } else {
      setOff(null);
      setStatus(st.data);
    }
    setLoading(false);
  }, [bridge]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const ping = useCallback(async () => {
    setPinging(true);
    const r = await bridge.proxy.call<{ status?: string; ok?: boolean; note?: string }>("artexHealth");
    setPinging(false);
    setHealth(r.ok ? JSON.stringify(r.data, null, 2) : `Failed: ${r.error}`);
  }, [bridge]);

  const loadFindings = useCallback(async () => {
    setLoadingFindings(true);
    const r = await bridge.proxy.call<{ findings?: Finding[] }>("artexFindings");
    setLoadingFindings(false);
    setFindings(r.ok ? r.data.findings ?? [] : null);
    if (!r.ok) toast("danger", "Could not read findings", r.error);
  }, [bridge]);

  const create = useCallback(async () => {
    const list = parseTargets(targets);
    if (!name.trim() || !goal.trim()) {
      setCreateMsg("Name and goal are required.");
      return;
    }
    if (list.length === 0) {
      setCreateMsg("Add at least one in-scope target you are authorized to test.");
      return;
    }
    // SECURITY: do not send an offensive engagement without the operator attesting authorization in this session.
    // This is a UI guard on top of the proxy's NEXUS_ARTEX_AUTHORIZED gate (defence in depth, NIST AC-3).
    if (!authorized) {
      setCreateMsg("Confirm you are authorized for every target before creating the engagement.");
      return;
    }
    setCreating(true);
    setCreateMsg(null);
    const r = await bridge.proxy.call<{ id?: string; created?: boolean; note?: string }>("artexCreateEngagement", {
      name: name.trim().slice(0, 200),
      goal: goal.trim().slice(0, 2000),
      scope_targets: list,
    });
    setCreating(false);
    if (r.ok) {
      setCreateMsg(r.data.id ? `Created engagement ${r.data.id}.` : r.data.note ?? "Request sent.");
      void loadFindings();
    } else {
      setCreateMsg(r.declined ? "Not created (you declined the confirmation)." : `Not created: ${r.error}`);
    }
  }, [bridge, name, goal, targets, authorized, loadFindings]);

  if (loading) {
    return (
      <Page title="Agent security" description="ARTEX engagements and findings, with guardrails">
        <Skeleton />
      </Page>
    );
  }

  return (
    <Page
      title="Agent security"
      description="Run your own authorized ARTEX pentest engagements through NEXUS, and read their findings"
      actions={<Button variant="ghost" icon="refresh" label="Refresh" onClick={() => void refresh()} />}
    >
      <Callout tone="warn" title="Authorized use only">
        ARTEX drives real offensive-security tooling. NEXUS talks to your own, developer-run ARTEX at arm's length and
        adds guardrails and an audit trail, but you are responsible for authorization and scope on every engagement.
        Only test systems you have explicit, written permission to test.
      </Callout>

      {off ? (
        <Card title="ARTEX is off">
          <Callout tone="info" title="How to turn it on">
            {off}
          </Callout>
          <p className="muted" style={{ marginTop: 12 }}>
            This panel is opt-in and off by default. The native guardrail and clean-room orchestrator ship with NEXUS;
            the adapter only reaches an ARTEX instance you run yourself.
          </p>
          <CodeBlock
            code={[
              "export NEXUS_ARTEX=1",
              "export NEXUS_ARTEX_ENDPOINT=http://127.0.0.1:8787   # your own ARTEX server",
              "export NEXUS_ARTEX_TOKEN=...                         # from your secrets manager",
              'export NEXUS_ARTEX_AUTHORIZED="engagement-1234"      # the authorization you hold',
            ].join("\n")}
          />
        </Card>
      ) : (
        <>
          <Card title="Adapter status">
            <div className="grid cols-4">
              <Stat label="Adapter" value={<Badge tone={status?.enabled ? "ok" : "neutral"}>{status?.enabled ? "enabled" : "off"}</Badge>} />
              <Stat label="Configured" value={<Badge tone={status?.configured ? "ok" : "warn"}>{status?.configured ? "yes" : "incomplete"}</Badge>} />
              <Stat label="Endpoint" value={<Badge tone={status?.endpoint_set ? "ok" : "warn"}>{status?.endpoint_set ? "set" : "unset"}</Badge>} />
              <Stat label="Authorization" value={<Badge tone={status?.authorized ? "ok" : "warn"}>{status?.authorized ? "asserted" : "missing"}</Badge>} />
            </div>
            {status?.demo ? <Callout tone="info" title="Demo data">No ARTEX is connected in this preview.</Callout> : null}
          </Card>

          <Card
            title="Health"
            subtitle="Ping your ARTEX instance"
            actions={<Button variant="primary" label="Check health" busy={pinging} onClick={() => void ping()} />}
          >
            {health ? <CodeBlock code={health} /> : <p className="muted">Run a health check to confirm your ARTEX server is reachable.</p>}
          </Card>

          <Card title="New engagement" subtitle="Create an authorized engagement on your ARTEX">
            <Field label="Name">
              <Input value={name} maxLength={200} placeholder="Staging web assessment" onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field label="Goal">
              <Input value={goal} maxLength={2000} placeholder="Assess the staging web app for the OWASP Top 10" onChange={(e) => setGoal(e.target.value)} />
            </Field>
            <Field label="In-scope targets" hint="One host or URL per line. Only targets you are authorized to test.">
              <TextArea value={targets} rows={4} placeholder={"staging.example.com\nhttps://app.staging.example.com"} onChange={(e) => setTargets(e.target.value)} />
            </Field>
            <label style={{ display: "flex", gap: 8, alignItems: "center", margin: "8px 0" }}>
              <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
              <span>I confirm I have explicit authorization to test every target above.</span>
            </label>
            <Button variant="primary" label="Create engagement" busy={creating} disabled={!authorized} onClick={() => void create()} />
            {createMsg ? (
              <Callout tone={createMsg.startsWith("Created") ? "ok" : "warn"} title="">
                {createMsg}
              </Callout>
            ) : null}
          </Card>

          <Card
            title="Findings"
            subtitle="Read-only"
            actions={<Button variant="ghost" icon="refresh" label="Load findings" busy={loadingFindings} onClick={() => void loadFindings()} />}
          >
            {findings === null ? (
              <p className="muted">Load findings to see what ARTEX has recorded.</p>
            ) : findings.length === 0 ? (
              <p className="muted">No findings yet.</p>
            ) : (
              <ul style={{ margin: 0, paddingLeft: 18 }}>
                {findings.map((f, i) => (
                  <li key={i} style={{ marginBottom: 6 }}>
                    {f.severity ? <Badge tone={/high|crit/i.test(String(f.severity)) ? "danger" : /med/i.test(String(f.severity)) ? "warn" : "neutral"}>{String(f.severity)}</Badge> : null}{" "}
                    {String(f.what ?? JSON.stringify(f))}
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </>
      )}
    </Page>
  );
}
