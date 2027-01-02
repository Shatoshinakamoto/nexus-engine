/**
 * File: claude-ui/src/views/Home.tsx
 * Purpose: Home: "What do you want to do?" first (roadmap UIX-10), then one card per service with start/stop/restart and logs, the local token-savings summary,
 *          a getting-started checklist that ticks itself from live checks (with a way back into the first-run
 *          wizard, plan §5.5), recent activity (plan §5.4), and the "Left running from last session: Stop / Keep"
 *          offer for services the app took over from its previous session (plan §4.8, PR 4c).
 * Inputs: store (services, ledger, audit), bridge calls. Every number comes from a live source or shows "—".
 * Security: service control goes through the shell, which owns process launch (no shell strings, CWE-78); the
 *          shell only marks a service as left running when its PID, start time and program matched the last
 *          session's record (CWE-283), and both answers are recorded in Activity (NIST AU-2);
 *          log lines arrive already redacted by the shell (CWE-532).
 */

import { useState } from "react";
import { Icon, type IconName } from "../components/Icon";
import { Badge, Button, Callout, Card, Dot, Drawer, EmptyState, Page, Sparkline, Stat, fmtCompact, fmtNumber, fmtRelative, fmtTime } from "../components/ui";
import { asLoad, useBridge } from "../lib/bridge-context";
import { navigate, openSetup, toast, today, useApp, useAsync } from "../lib/store";
import { STATE_LABEL, serviceTone } from "../layout/Shell";
import { newConversation } from "../lib/chat";
import type { LogEntry, ServiceId, ServiceStatus } from "../bridge/types";
import { goalsFor } from "../lib/goals";
import { useLayoutPrefs } from "../lib/layoutPrefs";

const SERVICE_ICON: Record<ServiceId, IconName> = { proxy: "zap", runtime: "cpu", gateway: "wrench", ollama: "cube" };
const SERVICE_ROLE: Record<ServiceId, string> = {
  proxy: "Context packing, Airlock and tool routing in front of Ollama",
  runtime: "Runs .nexus / .nxm models natively",
  gateway: "Connects MCP servers and enforces tool policies",
  ollama: "Local model server (detected, not managed)",
};

/**
 * The offer for services taken over from the last session: Stop ends them, Keep keeps them running as if this
 * session had started them. Shown until the person answers; nothing is decided for them.
 */
function LeftRunning({ items }: { items: ServiceStatus[] }) {
  const bridge = useBridge();
  const [busy, setBusy] = useState<string | null>(null);
  if (items.length === 0) return null;
  const act = async (s: ServiceStatus, what: "stop" | "keep") => {
    setBusy(`${s.id}:${what}`);
    try {
      if (what === "stop") await bridge.services.stop(s.id);
      else await bridge.services.keep(s.id);
      toast("ok", what === "stop" ? `${s.label} stopped` : `${s.label} keeps running`);
    } catch (e) {
      toast("danger", what === "stop" ? `Could not stop ${s.label}` : `Could not keep ${s.label}`, e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };
  return (
    <Callout tone="info" title="Left running from last session">
      <p>The app was closed before these services stopped. They were started by NEXUS Desktop last time, so it can stop them or keep them running.</p>
      <ul className="inbox">
        {items.map((s) => (
          <li key={s.id} className="inbox-row">
            <div className="inbox-main">
              {s.label} <span className="small muted">· port {s.port}{s.pid ? ` · PID ${s.pid}` : ""}</span>
            </div>
            <Button size="sm" busy={busy === `${s.id}:stop`} onClick={() => void act(s, "stop")} aria-label={`Stop ${s.label}`}>
              Stop
            </Button>
            <Button size="sm" variant="primary" busy={busy === `${s.id}:keep`} onClick={() => void act(s, "keep")} aria-label={`Keep ${s.label} running`}>
              Keep
            </Button>
          </li>
        ))}
      </ul>
    </Callout>
  );
}

function ServiceCard({ s, onLogs }: { s: ServiceStatus; onLogs: (id: ServiceId) => void }) {
  const bridge = useBridge();
  const [busy, setBusy] = useState(false);
  const running = s.state === "running" || s.state === "unhealthy" || s.state === "starting";
  const run = (fn: () => Promise<unknown>) => {
    setBusy(true);
    void fn()
      .catch((e: unknown) => toast("danger", `${s.label}: that did not work`, e instanceof Error ? e.message : String(e)))
      .finally(() => setBusy(false));
  };
  return (
    <section className="card service-card" aria-label={s.label}>
      <div className="service-top">
        <div className="service-icon">
          <Icon name={SERVICE_ICON[s.id]} />
        </div>
        <div style={{ minWidth: 0 }}>
          <div className="service-name">
            {s.label} {s.id === "runtime" ? <Badge tone="warn">Experimental</Badge> : null}
          </div>
          <div className="service-meta">{SERVICE_ROLE[s.id]}</div>
        </div>
      </div>
      <div className="row">
        <Dot tone={serviceTone(s.state)} pulse={s.state === "starting"} />
        <strong>{STATE_LABEL[s.state]}</strong>
        <span className="muted small">
          :{s.port}
          {s.version ? ` · v${s.version}` : ""}
          {s.startedAt && running ? ` · up ${fmtRelative(s.startedAt).replace(" ago", "")}` : ""}
          {s.restarts > 0 ? ` · ${s.restarts} restarts` : ""}
        </span>
      </div>
      {s.lastError ? <div className="small" style={{ color: "var(--danger)" }}>{s.lastError}</div> : null}
      <div className="row">
        {s.managed ? (
          running ? (
            <>
              <Button size="sm" icon="stop" busy={busy} onClick={() => run(() => bridge.services.stop(s.id))}>
                Stop
              </Button>
              <Button size="sm" icon="refresh" disabled={busy} onClick={() => run(() => bridge.services.restart(s.id))}>
                Restart
              </Button>
            </>
          ) : s.state === "external" ? (
            <span className="small muted">Started outside the app</span>
          ) : s.state === "unavailable" ? (
            <Button size="sm" icon="settings" onClick={() => navigate("settings")}>
              Set up
            </Button>
          ) : (
            <Button size="sm" variant="primary" icon="play" busy={busy} onClick={() => run(() => bridge.services.start(s.id))}>
              Start
            </Button>
          )
        ) : (
          <span className="small muted">{s.state === "external" ? "Detected on this computer" : "Not detected"}</span>
        )}
        {s.managed ? (
          <Button size="sm" variant="ghost" icon="terminal" onClick={() => onLogs(s.id)}>
            Logs
          </Button>
        ) : null}
      </div>
    </section>
  );
}

function LogsDrawer({ id, onClose }: { id: ServiceId | null; onClose: () => void }) {
  const bridge = useBridge();
  const live = useApp((s) => s.logs);
  const initial = useAsync<LogEntry[]>(async () => (id ? { ok: true, data: await bridge.services.logs(id, 1000) } : { ok: true, data: [] }), [id]);
  const lines = [...(initial.data ?? []), ...live.filter((l) => l.service === id && (initial.data?.length ? l.ts > initial.data[initial.data.length - 1].ts : true))].slice(-4000);
  return (
    <Drawer open={id !== null} title={`Logs · ${id ?? ""}`} onClose={onClose}>
      <p className="small muted">Newest 4,000 lines. Secrets, e-mail addresses and user names are masked before lines reach this window.</p>
      <div className="log-view" role="log" aria-live="off">
        {lines.length === 0 ? <div className="muted">No output yet.</div> : null}
        {lines.map((l, i) => (
          <div key={i} className={`log-line ${l.stream}`}>
            <span className="log-ts">{fmtTime(l.ts)}</span>
            <span>{l.line}</span>
          </div>
        ))}
      </div>
    </Drawer>
  );
}

function GettingStarted() {
  const services = useApp((s) => s.services);
  const conversations = useApp((s) => s.conversations);
  const bridge = useBridge();
  const tags = useAsync(async () => {
    const r = await bridge.proxy.call<{ models?: unknown[] }>("tags");
    return r.ok ? { ok: true as const, data: Array.isArray(r.data.models) ? r.data.models.length : 0 } : { ok: false as const, error: r.error };
  }, [services.find((s) => s.id === "proxy")?.state]);
  const by = (id: ServiceId) => services.find((s) => s.id === id);
  const steps: { done: boolean; title: string; action?: { label: string; run: () => void } }[] = [
    { done: by("proxy")?.state === "running" || by("proxy")?.state === "external", title: "Start the NEXUS proxy", action: { label: "Start", run: () => void bridge.services.start("proxy") } },
    { done: by("ollama")?.state === "external" || by("ollama")?.state === "running", title: "Ollama detected on this computer", action: { label: "Get Ollama", run: () => void bridge.app.openExternal("https://ollama.com/download") } },
    { done: (tags.data ?? 0) > 0, title: "At least one model installed", action: { label: "Models", run: () => navigate("models") } },
    { done: conversations.some((c) => c.turns.length > 0), title: "Send your first message", action: { label: "Open chat", run: () => newConversation("llama3.2") } },
  ];
  const doneCount = steps.filter((s) => s.done).length;
  if (doneCount === steps.length) return null;
  return (
    <Card
      title="Getting started"
      subtitle={`${doneCount} of ${steps.length} done`}
      actions={
        <Button size="sm" variant="ghost" icon="sparkles" onClick={openSetup} title="Opens the setup steps again; nothing changes until you finish them">
          Run setup again
        </Button>
      }
    >
      <ul className="checklist">
        {/* Only what is left to do, so the goals below stay in view; the subtitle counts the finished steps. */}
        {steps.filter((s) => !s.done).map((s) => (
          <li key={s.title}>
            <span className="check" aria-hidden="true" />
            <span style={{ flex: 1 }}>{s.title}</span>
            {s.action ? (
              <Button size="sm" onClick={s.action.run}>
                {s.action.label}
              </Button>
            ) : null}
          </li>
        ))}
      </ul>
    </Card>
  );
}

/** Cards named after what a person wants to do; each opens the screen that does it. */
function Goals({ defaultModel }: { defaultModel: string }) {
  const mode = useLayoutPrefs().displayMode;
  return (
    <section aria-labelledby="home-goals">
      <h3 id="home-goals" className="section-title">
        What do you want to do?
      </h3>
      <div className="goal-grid">
        {goalsFor(mode).map((g) => (
          <button key={g.id} type="button" className="card select-card goal-card" onClick={() => g.run(defaultModel)}>
            <span className="service-icon" aria-hidden="true">
              <Icon name={g.icon} />
            </span>
            <span className="goal-text">
              <strong>{g.title}</strong>
              <span className="small muted">{g.text}</span>
            </span>
          </button>
        ))}
      </div>
    </section>
  );
}

export function HomeView() {
  const services = useApp((s) => s.services);
  const ledger = useApp((s) => s.ledger);
  const audit = useApp((s) => s.audit);
  const bridge = useBridge();
  const defaultModel = useApp((s) => s.config?.chat.defaultModel || "llama3.2");
  const [logsFor, setLogsFor] = useState<ServiceId | null>(null);
  const proxyUp = services.some((s) => s.id === "proxy" && (s.state === "running" || s.state === "external"));
  const summary = useAsync(
    () => asLoad(bridge.proxy.call<Record<string, number>>("stateSummary")),
    [proxyUp],
    proxyUp ? 10_000 : undefined,
  );
  const day = today();
  const todayRow = ledger.find((r) => r.day === day);
  const week = ledger.slice(-7);
  const weekSaved = week.reduce((a, r) => a + r.saved, 0);
  const weekOriginal = week.reduce((a, r) => a + r.original, 0);
  const order: ServiceId[] = ["proxy", "runtime", "gateway", "ollama"];
  const sorted = [...services].sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));

  return (
    <Page
      title="Home"
      description="Pick what you want to do. Services and savings are below."
      actions={
        <Button variant="primary" icon="chat" onClick={() => newConversation(defaultModel)}>
          New chat
        </Button>
      }
    >
      <LeftRunning items={sorted.filter((s) => s.adopted && s.state === "running")} />
      <GettingStarted />
      <Goals defaultModel={defaultModel} />
      <h3 className="section-title">Running on this computer</h3>
      <div className="grid cols-4">
        {sorted.length === 0 ? <Card><EmptyState title="Looking for services…" /></Card> : sorted.map((s) => <ServiceCard key={s.id} s={s} onLogs={setLogsFor} />)}
      </div>

      <div className="grid cols-4">
        <Stat
          label="Tokens saved today"
          icon="sparkles"
          value={fmtCompact(todayRow?.saved ?? 0)}
          hint="Sum of the x-nexus-tokens-saved header on this app's own requests today. Counted on this computer only."
          foot={todayRow && todayRow.original > 0 ? `${Math.round((todayRow.saved / todayRow.original) * 100)}% of ${fmtCompact(todayRow.original)} prompt tokens` : "No requests yet today"}
        />
        <section className="card stat">
          <div className="stat-label">
            <Icon name="activity" size={15} /> Last 7 days
          </div>
          <div className="stat-value">{fmtCompact(weekSaved)}</div>
          <Sparkline values={week.map((r) => r.saved)} label="Tokens saved per day, last 7 days" />
          <div className="stat-foot">{weekOriginal > 0 ? `${Math.round((weekSaved / weekOriginal) * 100)}% saved` : "Savings appear after your first chats"}</div>
        </section>
        <Stat label="Requests today" icon="chat" value={fmtNumber(todayRow?.requests ?? 0)} foot="From this app" />
        <Stat
          label="Engine state"
          icon="memory"
          value={summary.data ? fmtNumber((summary.data.tool_cards ?? 0) + (summary.data.artifacts ?? 0) + (summary.data.episodic_memories ?? 0)) : "—"}
          foot={summary.data ? `${summary.data.tool_cards ?? 0} tools · ${summary.data.artifacts ?? 0} artifacts · ${summary.data.episodic_memories ?? 0} memories` : summary.error ? "Proxy not reachable" : "Loading…"}
        />
      </div>

      <div className="stack">
        <Card title="Recent activity" actions={<Button size="sm" variant="ghost" onClick={() => navigate("activity")}>View all</Button>}>
          {audit.length === 0 ? (
            <EmptyState icon="activity" title="Nothing yet">Starting services, approvals and tool runs show up here.</EmptyState>
          ) : (
            <ul className="checklist">
              {audit.slice(0, 7).map((a) => (
                <li key={a.seq}>
                  <Badge tone={a.decision === "allowed" || a.decision === "auto" ? "ok" : a.decision === "declined" || a.decision === "expired" ? "warn" : "danger"}>{a.decision}</Badge>
                  <span style={{ flex: 1, minWidth: 0 }} className="truncate">
                    <span className="mono small">{a.action}</span> <span className="muted small">{a.target}</span>
                  </span>
                  <span className="muted small">{fmtRelative(a.ts)}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
      <LogsDrawer id={logsFor} onClose={() => setLogsFor(null)} />
    </Page>
  );
}
