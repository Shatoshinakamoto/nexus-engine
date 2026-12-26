/**
 * File: claude-ui/src/components/EmbodiedMemory.tsx
 * Purpose: Tools › Toolkits › "Embodied memory" card (EMB-13b in docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md,
 *          docs/features/embodied-databases.md). Shows and switches the runtime's embodied databases: the screen
 *          atlas, task ledger, skills, competence and trails that agents use through `/v1/nexus/embodb/*`. The card
 *          turns the feature on or off, allows or stops agent writes, and shows what is stored: a summary, the task
 *          checklist, what the agent may do alone (competence advice) and the tools agents can see now.
 * Inputs: `embodbStatus` and `embodbTools` through the bridge.
 * Outputs: `embodbConfigSet` (sensitive) only.
 * Security:
 *  - Off by default; `embodbConfigSet` is a SENSITIVE_RUNTIME_ACTION (native confirmation + audit), so a compromised
 *    window cannot switch the feature or agent writes on by itself (NIST AC-3, AC-6, AU-2).
 *  - The window never runs a tool: no agent action starts from here (OWASP LLM06).
 *  - Checklist lines, domain and tool names come from agents' records: rendered as React text only (CWE-79).
 * Dependencies: React, the shared component kit, lib/embodb.ts.
 */

import { useEffect, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";
import { adviceLabel, competenceRows, configBody, summary, type EmbodbStatus } from "../lib/embodb";
import { Badge, Callout, Card, Switch } from "./ui";
import { NeedsService } from "./NeedsService";

interface ToolRow {
  name: string;
  description?: string;
}

/** The "Embodied memory" card. */
export function EmbodiedMemory() {
  const bridge = useBridge();
  const [st, setSt] = useState<EmbodbStatus | null>(null);
  const [tools, setTools] = useState<ToolRow[]>([]);
  const [busy, setBusy] = useState(false);

  const refresh = async () => {
    const r = await bridge.runtime.call<EmbodbStatus>("embodbStatus", {});
    setSt(r.ok ? r.data : null);
    const t = await bridge.runtime.call<{ tools: ToolRow[] }>("embodbTools", {});
    setTools(t.ok && Array.isArray(t.data.tools) ? t.data.tools.filter((x) => typeof x?.name === "string") : []);
  };
  useEffect(() => {
    void refresh();
    // Agents change the records in the background; a slow poll keeps the card honest while it is open.
    const t = setInterval(() => void refresh(), 30_000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const set = async (enabled: boolean, allowWrite: boolean) => {
    setBusy(true);
    const r = await bridge.runtime.call("embodbConfigSet", configBody(enabled, allowWrite));
    setBusy(false);
    if (!r.ok && !r.declined) toast("danger", "Could not change embodied memory", r.error);
    await refresh();
  };

  if (!st) {
    return (
      <Card title="Embodied memory" subtitle="Screens, tasks and skills agents remember">
        <NeedsService to="see embodied memory" />
      </Card>
    );
  }
  const rows = competenceRows(st);
  const checklist = st.detail?.tasks?.checklist ?? "";
  return (
    <Card title="Embodied memory" subtitle="Screens, tasks and skills agents remember">
      <section aria-label="Embodied memory" className="stack" style={{ gap: 8 }}>
        <div className="row" style={{ gap: 16, flexWrap: "wrap", alignItems: "center" }}>
          <Switch checked={st.enabled} disabled={busy} onChange={(on) => void set(on, on && st.allow_write)} label="Embodied memory on" />
          <span>Embodied memory {st.enabled ? "on" : "off"}</span>
          <Switch checked={st.allow_write} disabled={busy || !st.enabled} onChange={(w) => void set(true, w)} label="Agents may write" />
          <span className="small muted">{st.allow_write ? "Agents may add records" : "Read only"}</span>
          <Badge tone="neutral">{`${tools.length} tools offered`}</Badge>
        </div>
        {!st.enabled ? (
          <Callout tone="info">
            Off: agents cannot use it and nothing is stored. When on, agents can plan app routes from screens they have seen, keep a step-by-step
            task list, reuse skills that worked, and check how often they succeed before acting alone. Screen and typed text are stored only as
            hashes. Turning it on asks you first.
          </Callout>
        ) : (
          <>
            <span className="small">{summary(st)}</span>
            {checklist.trim() ? (
              <pre className="small" aria-label="Task checklist" style={{ margin: 0, whiteSpace: "pre-wrap", maxHeight: 220, overflow: "auto" }}>{checklist}</pre>
            ) : <span className="small muted">No tasks yet.</span>}
            {rows.length ? (
              <ul className="stack" aria-label="What agents may do alone" style={{ listStyle: "none", padding: 0, margin: 0, gap: 4 }}>
                {rows.map((r) => {
                  const a = adviceLabel(r.advice);
                  return (
                    <li key={r.domain} className="row" style={{ gap: 8, alignItems: "center" }}>
                      <Badge tone={a.tone}>{a.label}</Badge>
                      <span className="small" style={{ flex: 1 }}>{r.domain}</span>
                      <span className="small muted">{`${Math.round(100 * r.lower)}% at worst over ${Math.round(r.total)} tries`}</span>
                    </li>
                  );
                })}
              </ul>
            ) : <span className="small muted">No outcomes recorded yet.</span>}
            {tools.length ? (
              <details>
                <summary className="small">Tools agents see now</summary>
                <ul className="small" style={{ margin: 0 }}>
                  {tools.map((t) => <li key={t.name}>{t.name}</li>)}
                </ul>
              </details>
            ) : null}
          </>
        )}
      </section>
    </Card>
  );
}
