/**
 * File: claude-ui/src/views/Activity.tsx
 * Purpose: Activity: the tamper-evident log of every approval and change (who asked for what, and what the person
 *          decided), with filters, a chain check and JSON copy; and the combined service output of the proxy,
 *          runtime, gateway and Ollama (plan §5.4 Activity, P27).
 * Inputs: `bridge.audit.list/verify`, `bridge.services.logs`, `bridge.gatewayApprovals.list/decide` (NTI-86), and
 *         live `audit` / `log` events held in the store.
 * Security:
 *  - Approvals happen in native system dialogs, never in this window, so a model reply or a compromised page cannot
 *    fake one; this view only shows the decisions the shell recorded (NIST AU-2, AU-3, AU-12).
 *  - "Check the log" asks the shell to re-compute the SHA-256 hash chain (AU-9, AU-10); the result is shown as is.
 *  - Log lines arrive already redacted by the shell; copying applies `redact()` again as defence in depth
 *    (CWE-532), and everything is rendered as text (CWE-79).
 *  - Long lists are capped (4,000 log lines, 500 audit entries in memory) to bound memory use (CWE-400).
 *  - NTI-86 held tool calls: the MCP gateway's calls for "Ask me first" tools are listed with their whole arguments
 *    (React text, CWE-79). The window can decline one; "Review and run" only opens the native dialog, which shows the
 *    gateway's own record of the call, so a page or a model reply cannot approve anything (CWE-862, CWE-451).
 *    When only a part of the calls could be read, the card shows that part and says what is missing.
 * Dependencies: React, the shared component kit, shared/redact.
 */

import { useEffect, useMemo, useState } from "react";
import type { AuditEntry, HeldToolCall, LogEntry, ServiceId } from "../bridge/types";
import { Badge, Button, Callout, Card, CodeBlock, Drawer, EmptyState, Input, KeyValues, Page, Segmented, Select, Tabs, fmtRelative, fmtTime, type Tone, TableWrap } from "../components/ui";
import { RunningWork } from "../components/RunningWork";
import { useBridge } from "../lib/bridge-context";
import { fuzzyFilter } from "../lib/fuzzy";
import { toast, useApp, useNow } from "../lib/store";
import { redact } from "../shared/redact";
import { useTab } from "../lib/places";

/** Plain-English names for the actions the shells record. Unknown actions are shown as recorded. */
const ACTION_LABELS: Record<string, string> = {
  "services.start": "Started a service",
  "services.stop": "Stopped a service",
  "services.restart": "Restarted a service",
  "services.adopt": "Took over a service left running",
  "services.keep": "Kept a service left running",
  "services.crashLoop": "Stopped a service that kept crashing",
  "proxy.toolsExecute": "Ran a tool",
  "proxy.workflowsExecute": "Ran a workflow",
  "proxy.memoriesDelete": "Deleted a memory",
  "proxy.failuresClear": "Cleared failure memory",
  "proxy.statePrune": "Pruned stored data",
  "proxy.configSet": "Changed engine tuning",
  "proxy.configReset": "Reset engine tuning",
  "runtime.safeguardsToggle": "Changed a safeguard",
  "runtime.safeguardsProfile": "Applied a safety profile",
  "runtime.mediaSafeguardsToggle": "Changed a media safety rule",
  "runtime.governorSet": "Changed governor settings",
  "runtime.sweepPeersAdd": "Added a P2P peer",
  "runtime.sweepPeersRemove": "Removed a P2P peer",
  "runtime.tuneForDeviceApply": "Applied device tuning",
  "config.set": "Changed settings",
  "config.import": "Imported settings",
  "config.reset": "Reset settings",
  "secrets.set": "Saved a key",
  "secrets.remove": "Removed a key",
  "models.pull": "Downloaded a model",
  "app.openExternal": "Opened a web link",
  "app.diagnostics": "Saved diagnostics",
  "gateway.approve": "Approved a held tool call",
  "gateway.decline": "Declined a held tool call",
  "runtime.mediaConsentAdd": "Recorded a consent for a picture",
  "runtime.mediaConsentRevoke": "Took a consent back",
  "runtime.trainingRowsRemove": "Removed training rows of one source",
  "runtime.galleryRemove": "Deleted something from the gallery",
  "schedules.add": "Scheduled a task",
  "schedules.change": "Changed a scheduled task",
  "ownAgents.save": "Saved an agent",
  "ownAgents.remove": "Removed an agent",
  "schedules.run": "Started a scheduled task",
};

const DECISIONS: Record<AuditEntry["decision"], { label: string; tone: Tone }> = {
  allowed: { label: "Allowed", tone: "ok" },
  auto: { label: "Automatic", tone: "info" },
  declined: { label: "Declined", tone: "warn" },
  expired: { label: "Timed out", tone: "neutral" },
  failed: { label: "Failed", tone: "danger" },
};

export function actionLabel(action: string): string {
  return ACTION_LABELS[action] ?? action;
}

type DecisionFilter = "all" | AuditEntry["decision"];

/**
 * The approvals inbox (PR 4c): confirmations that wait for an answer or are on screen. The window can only decline
 * one here; allowing happens in the system dialog, so a web page or a model reply cannot approve anything.
 */
function ApprovalsInbox() {
  const bridge = useBridge();
  const items = useApp((s) => s.approvals);
  const now = useNow(10_000);
  const [busy, setBusy] = useState<string | null>(null);

  const decline = async (id: string) => {
    setBusy(id);
    try {
      const r = await bridge.approvals.decline(id);
      if (!r.ok) toast("info", "That question was already answered");
    } catch (e) {
      toast("danger", "Could not decline", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  return (
    <Card title="Waiting for your answer" subtitle={items.length === 0 ? "Nothing is waiting" : `${items.length} waiting, oldest first`}>
      {items.length === 0 ? (
        <p className="small muted">When NEXUS Desktop asks before doing something, the question also appears here, so you can decline it from this window. To allow it, answer the system dialog.</p>
      ) : (
        <ul className="inbox" aria-live="polite">
          {items.map((p) => (
            <li key={p.id} className="inbox-row">
              <div className="inbox-main">
                <div>{p.title}</div>
                <div className="small muted">
                  {actionLabel(p.action)} · <span className="mono">{p.target}</span> · asked {fmtRelative(p.since, now)}
                </div>
              </div>
              <Badge tone={p.shown ? "info" : "neutral"}>{p.shown ? "On screen" : "Waiting its turn"}</Badge>
              <Button size="sm" busy={busy === p.id} onClick={() => void decline(p.id)} aria-label={`Decline: ${p.title}`}>
                Decline
              </Button>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

/** How often the held-call list is read while Activity is open (the gateway keeps a call for 5 minutes). */
const HELD_REFRESH_MS = 3_000;

/**
 * The line under the title of "Held tool calls".
 * @param count how many held calls are listed.
 * @param error why the list, or a part of it, could not be read; null when everything was read.
 * Security: a list with a part missing never reads as "Nothing is waiting" (CWE-451).
 */
export function heldSubtitle(count: number, error: string | null): string {
  if (count === 0) return error ? "Could not read all held calls" : "Nothing is waiting";
  return `${count} waiting, oldest first${error ? "; not every held call could be read" : ""}`;
}

/**
 * NTI-86: MCP gateway calls held for "Ask me first" tools, and NTI-103: calls held by the proxy's own approval gate.
 * The arguments are shown whole; "Review and run" opens the native dialog (the only place a call can be approved),
 * "Decline" tells the holder no at once.
 */
function HeldToolCalls() {
  const bridge = useBridge();
  const now = useNow(5_000);
  const [state, setState] = useState<{ enabled: boolean; calls: HeldToolCall[]; error: string | null }>({ enabled: false, calls: [], error: null });
  const [busy, setBusy] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const r = await bridge.gatewayApprovals.list();
        if (!alive) return;
        setState(r.ok ? { enabled: r.enabled, calls: r.calls, error: r.problem ?? null } : { enabled: true, calls: [], error: r.error });
      } catch (e) {
        if (alive) setState({ enabled: true, calls: [], error: e instanceof Error ? e.message : String(e) });
      }
    };
    void load();
    const timer = setInterval(() => void load(), HELD_REFRESH_MS);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [bridge]);

  const decide = async (call: HeldToolCall, decision: "approve" | "decline") => {
    setBusy(call.id);
    try {
      const r = await bridge.gatewayApprovals.decide(call.id, decision);
      if (r.ok) {
        toast("ok", decision === "approve" ? `${call.server}:${call.tool} may run once` : `${call.server}:${call.tool} declined`, decision === "approve" ? "The agent's next try with these exact arguments runs." : undefined);
        setState((s) => ({ ...s, calls: s.calls.filter((c) => c.id !== call.id) }));
      } else if (r.declined) {
        toast("info", "Not approved", r.error);
      } else {
        toast("danger", "Could not answer the held call", r.error);
      }
    } catch (e) {
      toast("danger", "Could not answer the held call", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  // Nothing to show until a tool is set to "Ask me first" (Tools › Gateway) or a list cannot be read.
  if (!state.enabled && state.calls.length === 0) return null;
  return (
    <Card title="Held tool calls" subtitle={heldSubtitle(state.calls.length, state.error)}>
      {state.error ? <Callout tone="warn">{state.error}</Callout> : null}
      {state.calls.length === 0 ? (
        <p className="small muted">
          Tools set to "Ask me first" in Tools › Gateway wait here before every call. Read the arguments, then approve the call in the system dialog or decline it. The proxy also has an approval gate of its own (NEXUS_MCP_NX_EXEC=1). It is off in a proxy that NEXUS Desktop starts, so calls held by that gate do not appear here today.
        </p>
      ) : (
        <ul className="inbox" aria-live="polite">
          {state.calls.map((c) => (
            <li key={c.id} className="stack" style={{ gap: 8 }}>
              <div className="inbox-row">
                <div className="inbox-main">
                  <div className="mono">{c.server}:{c.tool}</div>
                  <div className="small muted">
                    asked {fmtRelative(c.createdAt, now)} · {c.expiresAt > now ? `stops waiting in ${Math.max(1, Math.ceil((c.expiresAt - now) / 60_000))} min` : "stopped waiting"}
                  </div>
                </div>
                <Button size="sm" variant="primary" busy={busy === c.id} onClick={() => void decide(c, "approve")} aria-label={`Review and run ${c.server}:${c.tool}`}>
                  Review and run…
                </Button>
                <Button size="sm" busy={busy === c.id} onClick={() => void decide(c, "decline")} aria-label={`Decline ${c.server}:${c.tool}`}>
                  Decline
                </Button>
              </div>
              <CodeBlock code={c.argumentsText} label={`Arguments of ${c.server}:${c.tool}`} />
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function AuditLog() {
  const bridge = useBridge();
  const live = useApp((s) => s.audit);
  const now = useNow(30_000);
  const [decision, setDecision] = useState<DecisionFilter>("all");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<AuditEntry | null>(null);
  const [check, setCheck] = useState<{ ok: boolean; entries: number; brokenAt: number | null; at: number } | null>(null);
  const [checking, setChecking] = useState(false);

  const rows = useMemo(() => {
    const filtered = decision === "all" ? live : live.filter((a) => a.decision === decision);
    return fuzzyFilter(filtered, q, (a) => `${actionLabel(a.action)} ${a.action} ${a.target} ${a.detail}`, 500);
  }, [live, decision, q]);

  const verify = async () => {
    setChecking(true);
    try {
      const r = await bridge.audit.verify();
      setCheck({ ...r, at: Date.now() });
    } catch (e) {
      toast("danger", "Could not check the log", e instanceof Error ? e.message : String(e));
    } finally {
      setChecking(false);
    }
  };

  const copy = () => {
    // SECURITY: entries hold no secrets by design; redact() runs anyway before text leaves the app (CWE-532).
    const text = redact(JSON.stringify(rows, null, 2));
    void navigator.clipboard?.writeText(text).then(
      () => toast("ok", `Copied ${rows.length} entries`),
      () => toast("danger", "Copy was blocked"),
    );
  };

  return (
    <div className="stack">
      <Callout tone="info" title="Approvals are system dialogs.">
        NEXUS Desktop asks before anything runs code, deletes data or changes safety settings, in a dialog from your operating system rather than inside this window, so a web page or a model reply cannot fake one. Every answer is recorded here.
      </Callout>
      <ApprovalsInbox />
      <HeldToolCalls />
      {check ? (
        check.ok ? (
          <Callout tone="ok" title="The log is intact.">
            All {check.entries} entries link correctly (checked {fmtRelative(check.at, now)}).
          </Callout>
        ) : (
          <Callout tone="danger" title="The log was changed.">
            The link at entry #{check.brokenAt} does not match, so entries from there on may have been edited or removed outside NEXUS Desktop. Save a diagnostics bundle from Help and keep a copy of the log file.
          </Callout>
        )
      ) : null}
      <Card
        title="Approvals and changes"
        subtitle={`${live.length} recent entries, newest first`}
        actions={
          <>
            <Segmented
              label="Decision filter"
              value={decision}
              onChange={setDecision}
              options={[
                { value: "all", label: "All" },
                { value: "allowed", label: "Allowed" },
                { value: "declined", label: "Declined" },
                { value: "failed", label: "Failed" },
              ]}
            />
            <Input aria-label="Search the log" placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 170 }} />
            <Button size="sm" icon="shield" busy={checking} onClick={() => void verify()}>
              Check the log
            </Button>
            <Button size="sm" icon="copy" disabled={rows.length === 0} onClick={copy}>
              Copy JSON
            </Button>
          </>
        }
      >
        {rows.length === 0 ? (
          <EmptyState icon="activity" title={q || decision !== "all" ? "Nothing matches" : "Nothing recorded yet"}>
            {q || decision !== "all" ? "Try another filter." : "Approvals, setting changes and service starts appear here."}
          </EmptyState>
        ) : (
          <TableWrap>
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">When</th>
                  <th scope="col">What</th>
                  <th scope="col">On</th>
                  <th scope="col">Decision</th>
                  <th scope="col">
                    <span className="sr-only">Details</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {rows.map((a) => (
                  <tr key={a.seq}>
                    <td title={new Date(a.ts).toLocaleString()}>
                      <div>{fmtRelative(a.ts, now)}</div>
                      <div className="small muted num">{fmtTime(a.ts)}</div>
                    </td>
                    <td>
                      <div>{actionLabel(a.action)}</div>
                      <div className="small muted">{a.detail}</div>
                    </td>
                    <td className="truncate mono small" title={a.target}>
                      {a.target}
                    </td>
                    <td>
                      <Badge tone={DECISIONS[a.decision]?.tone ?? "neutral"}>{DECISIONS[a.decision]?.label ?? a.decision}</Badge>
                    </td>
                    <td>
                      <Button size="sm" variant="ghost" icon="eye" label={`Details of entry ${a.seq}`} onClick={() => setOpen(a)} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Card>
      <Drawer open={open !== null} title={open ? `Entry #${open.seq}` : ""} onClose={() => setOpen(null)}>
        {open ? (
          <div className="stack">
            <KeyValues
              items={[
                ["When", new Date(open.ts).toLocaleString()],
                ["What", actionLabel(open.action)],
                ["Action", <span className="mono small">{open.action}</span>],
                ["On", <span className="mono small">{open.target}</span>],
                ["Decision", DECISIONS[open.decision]?.label ?? open.decision],
                ["Details", open.detail],
                ["Request fingerprint", <span className="mono small">{open.digest}</span>],
                ["Link to previous", <span className="mono small">{open.prev}</span>],
              ]}
            />
            <p className="small muted">The request fingerprint is the SHA-256 of exactly what was approved. The link is the SHA-256 of the entry before this one, which is how "Check the log" spots edits.</p>
            <CodeBlock code={JSON.stringify(open, null, 2)} label="Entry as JSON" />
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}

const SERVICES: { value: "all" | ServiceId; label: string }[] = [
  { value: "all", label: "All services" },
  { value: "proxy", label: "Proxy" },
  { value: "runtime", label: "Runtime" },
  { value: "gateway", label: "Gateway" },
  { value: "ollama", label: "Ollama" },
];

/** Merges earlier lines fetched from the shell with live lines from events, oldest first, without duplicates. */
export function mergeLogs(earlier: readonly LogEntry[], live: readonly LogEntry[], max = 4000): LogEntry[] {
  const seen = new Set<string>();
  const out: LogEntry[] = [];
  for (const l of [...earlier, ...live].sort((a, b) => a.ts - b.ts)) {
    const key = `${l.ts}|${l.service}|${l.stream}|${l.line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(l);
  }
  return out.slice(-max);
}

function ServiceOutput() {
  const bridge = useBridge();
  const live = useApp((s) => s.logs);
  const [earlier, setEarlier] = useState<LogEntry[]>([]);
  const [service, setService] = useState<"all" | ServiceId>("all");
  const [stream, setStream] = useState<"all" | "stderr">("all");
  const [q, setQ] = useState("");

  useEffect(() => {
    let alive = true;
    // Lines written before this window opened come from the shell's ring buffer.
    void Promise.all((["proxy", "runtime", "gateway", "ollama"] as ServiceId[]).map((id) => bridge.services.logs(id, 1000).catch(() => [] as LogEntry[]))).then((parts) => {
      if (alive) setEarlier(parts.flat());
    });
    return () => {
      alive = false;
    };
  }, [bridge]);

  const lines = useMemo(() => {
    const all = mergeLogs(earlier, live);
    const needle = q.trim().toLowerCase();
    return all.filter((l) => (service === "all" || l.service === service) && (stream === "all" || l.stream !== "stdout") && (needle === "" || l.line.toLowerCase().includes(needle)));
  }, [earlier, live, service, stream, q]);

  const copy = () => {
    const text = redact(lines.map((l) => `${new Date(l.ts).toISOString()} ${l.service} ${l.stream} ${l.line}`).join("\n"));
    void navigator.clipboard?.writeText(text).then(
      () => toast("ok", `Copied ${lines.length} lines`),
      () => toast("danger", "Copy was blocked"),
    );
  };

  return (
    <Card
      title="Service output"
      subtitle="Newest 4,000 lines. Keys, e-mail addresses and user names are masked before lines reach this window."
      actions={
        <>
          <Select aria-label="Service" value={service} onChange={(e) => setService(e.target.value as "all" | ServiceId)} options={SERVICES} />
          <Segmented
            label="Line filter"
            value={stream}
            onChange={setStream}
            options={[
              { value: "all", label: "Everything" },
              { value: "stderr", label: "Problems" },
            ]}
          />
          <Input aria-label="Search output" placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 160 }} />
          <Button size="sm" icon="copy" disabled={lines.length === 0} onClick={copy}>
            Copy
          </Button>
        </>
      }
    >
      <div className="log-view" role="log" aria-live="off" aria-label="Service output">
        {lines.length === 0 ? <div className="muted">No output{q ? " matches" : " yet"}.</div> : null}
        {lines.map((l, i) => (
          <div key={i} className={`log-line ${l.stream}`}>
            <span className="log-ts">{fmtTime(l.ts)}</span>
            {service === "all" ? <span className="log-svc">{l.service}</span> : null}
            <span>{l.line}</span>
          </div>
        ))}
      </div>
    </Card>
  );
}

export function ActivityView() {
  const [tab, setTab] = useTab<"audit" | "running" | "output">("activity", "audit");
  const count = useApp((s) => s.audit.length);
  return (
    <Page title="Activity" description="What was approved, declined or changed, what runs in the background, and what the services printed.">
      <Tabs
        label="Activity sections"
        value={tab}
        onChange={setTab}
        tabs={[
          { value: "audit", label: "Approvals and changes", count },
          { value: "running", label: "Running" },
          { value: "output", label: "Service output" },
        ]}
      />
      {tab === "audit" ? <AuditLog /> : tab === "running" ? <RunningWork /> : <ServiceOutput />}
    </Page>
  );
}
