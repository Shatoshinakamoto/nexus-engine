/**
 * File: claude-ui/src/views/Api.tsx
 * Purpose: API playground (desktop plan P30, phase 7): pick any allow-listed proxy or runtime action, see the
 *          method and path it resolves to, edit a JSON body, run it through the app, and copy the same request
 *          as a curl command for scripts.
 * Inputs: the allow-lists and endpoint builders (shared/playground.ts), the service ports from the app settings,
 *         the body the person types (untrusted).
 * Outputs: the service's answer (status, headers, JSON) shown read-only; a curl command.
 * Security:
 *  - Calls go only through bridge.proxy.call / bridge.runtime.call. The shell resolves the action against its
 *    own allow-list again, applies its payload caps, and asks in a native dialog before any sensitive action
 *    (marked "Asks first" here), then writes the decision to the audit log (CWE-749, NIST AC-3, AU-2).
 *  - The body is parsed and capped before it is sent (shared/playground.ts parseBody; CWE-20, CWE-400).
 *  - Answers are shown as text in a code block, never as HTML (CWE-79).
 *  - curl commands use the loopback address only and shell-quote the body (NIST SC-7, CWE-78).
 * Dependencies: React; components/ui; shared/playground.
 */

import { useMemo, useState } from "react";
import { Badge, Button, Callout, Card, CodeBlock, Field, Page, Select, TableWrap, TextArea } from "../components/ui";
import { useBridge } from "../lib/bridge-context";
import { toast, useApp } from "../lib/store";
import { curlCommand, parseBody, playgroundActions, sampleBody, type PlaygroundAction, type PlaygroundTable } from "../shared/playground";
import type { CallResult, ProxyAction, RuntimeAction } from "../bridge/types";

type FamilyFilter = "all" | "models" | "tools" | "safety" | "state";

function actionFamily(a: PlaygroundAction): FamilyFilter {
  if (/model|tag|ps|show|embed|format|tune|autoConfigure|backend|composite|production|apiSurface/i.test(a.action)) return "models";
  if (/tool|workflow|packer|cogentic/i.test(a.action)) return "tools";
  if (/safeguard|quorum|offline|p2p|sweep/i.test(a.action)) return "safety";
  return "state";
}

/** Longest answer text shown; the rest is cut with a note, so a huge answer cannot freeze the window (CWE-400). */
const MAX_SHOWN = 200_000;

/** The answer panel's text for a call result. */
function resultText(r: CallResult<unknown>): string {
  const text = r.ok ? JSON.stringify(r.data, null, 2) ?? "null" : JSON.stringify({ error: r.error, code: r.code, status: r.status, declined: r.declined }, null, 2);
  return text.length > MAX_SHOWN ? `${text.slice(0, MAX_SHOWN)}\n… (cut at ${MAX_SHOWN.toLocaleString()} characters)` : text;
}

export function ApiView() {
  const bridge = useBridge();
  const ports = useApp((s) => s.config?.services);
  const actions = useMemo(() => playgroundActions(), []);
  const [table, setTable] = useState<PlaygroundTable>("proxy");
  const [family, setFamily] = useState<FamilyFilter>("all");
  const shown = actions.filter((a) => a.table === table && (family === "all" || actionFamily(a) === family));
  const [selected, setSelected] = useState<PlaygroundAction>(shown[0] ?? actions[0]);
  const [body, setBody] = useState(() => sampleBody("proxy", (shown[0] ?? actions[0]).action));
  const [busy, setBusy] = useState(false);
  const [answer, setAnswer] = useState<{ text: string; ok: boolean; ms: number } | null>(null);
  const [surface, setSurface] = useState<Record<string, unknown> | null>(null);

  const parsed = parseBody(body);
  const port = table === "proxy" ? ports?.proxy.port ?? 11435 : ports?.runtime.port ?? 11436;
  const curl = parsed.ok ? curlCommand(table, selected.action, parsed.body, port) : null;

  const choose = (a: PlaygroundAction) => {
    setSelected(a);
    setBody(sampleBody(a.table, a.action));
    setAnswer(null);
  };
  const switchTable = (t: PlaygroundTable) => {
    setTable(t);
    setFamily("all");
    choose(actions.find((a) => a.table === t) ?? actions[0]);
  };
  const inspectSurface = async () => {
    const r = await bridge.runtime.call<Record<string, unknown>>("apiSurface");
    if (r.ok) setSurface(r.data);
    else toast("danger", "Start NEXUS Runtime to inspect /v1/nexus/api/surface", r.error);
  };

  const run = async () => {
    if (!parsed.ok) return;
    setBusy(true);
    const started = performance.now();
    try {
      // SECURITY: the shell re-checks the action and confirms sensitive ones natively; the window cannot skip that.
      const r =
        selected.table === "proxy"
          ? await bridge.proxy.call(selected.action as ProxyAction, parsed.body ?? undefined)
          : await bridge.runtime.call(selected.action as RuntimeAction, parsed.body ?? undefined);
      setAnswer({ text: resultText(r), ok: r.ok, ms: Math.round(performance.now() - started) });
    } finally {
      setBusy(false);
    }
  };

  return (
    <Page title="API" description="Try any request the app may send to the proxy or the runtime, then copy it as curl.">
      <div className="grid cols-2" style={{ alignItems: "start" }}>
        <Card title="Requests" subtitle="Only the routes this app is allowed to call are listed.">
          <Field label="Service" htmlFor="api-table">
            <Select
              id="api-table"
              value={table}
              onChange={(e) => switchTable(e.target.value as PlaygroundTable)}
              options={[
                { value: "proxy", label: `Proxy (port ${ports?.proxy.port ?? 11435})` },
                { value: "runtime", label: `Runtime (port ${ports?.runtime.port ?? 11436})` },
              ]}
            />
          </Field>
          <div className="row" role="group" aria-label="Endpoint family" style={{ gap: 6, flexWrap: "wrap", marginBottom: 8 }}>
            {(["all", "models", "tools", "safety", "state"] as FamilyFilter[]).map((fam) => (
              <Button key={fam} size="sm" aria-pressed={family === fam} variant={family === fam ? "primary" : "ghost"} onClick={() => setFamily(fam)}>
                {fam === "all" ? "All" : fam === "models" ? "Models & Build" : fam === "tools" ? "Tools & Flow" : fam === "safety" ? "Safety & P2P" : "State & Config"}
              </Button>
            ))}
          </div>
          <TableWrap label="Allowed requests">
            <table className="table">
              <thead>
                <tr>
                  <th>Action</th>
                  <th>Method</th>
                  <th>Path</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((a) => (
                  <tr key={a.action} aria-selected={a.action === selected.action} className={a.action === selected.action ? "selected" : undefined}>
                    <td>
                      <button type="button" className="link-button" onClick={() => choose(a)}>
                        {a.action}
                      </button>{" "}
                      {a.sensitive ? <Badge tone="warn">Asks first</Badge> : null}
                    </td>
                    <td>
                      <code>{a.method}</code>
                    </td>
                    <td>
                      <code>{a.path}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        </Card>
        <div className="stack">
          <Card
            title={
              <>
                {selected.table}.{selected.action}
              </>
            }
            subtitle={selected.sensitive ? "The app asks you in a window of its own before this request goes out, and records your answer." : "Read-only or harmless; it runs straight away."}
            actions={
              <Button variant="primary" icon="play" busy={busy} disabled={!parsed.ok} onClick={() => void run()}>
                Run
              </Button>
            }
          >
            <Field label="Body (JSON)" htmlFor="api-body" hint="Leave empty for no body. Keys the route does not use are dropped before it is sent.">
              <TextArea id="api-body" rows={10} spellCheck={false} value={body} onChange={(e) => setBody(e.target.value)} />
            </Field>
            {!parsed.ok ? <Callout tone="warn">{parsed.error}</Callout> : null}
          </Card>
          <Card title="curl" subtitle="The same request from a terminal on this computer.">
            {curl?.ok ? <CodeBlock code={curl.command} label="curl command" /> : <Callout tone="warn">{curl ? curl.error : "Fix the body to see the command."}</Callout>}
          </Card>
          <Card title="Answer" subtitle={answer ? `${answer.ok ? "Succeeded" : "Failed"} in ${answer.ms} ms` : "Run a request to see its answer."}>
            {answer ? <CodeBlock code={answer.text} label="Answer" /> : null}
          </Card>
          <Card
            title="Declared runtime surface (DR-37)"
            subtitle="Live route table, body caps & streaming flags reported by /v1/nexus/api/surface"
            actions={
              <Button size="sm" icon="refresh" onClick={() => void inspectSurface()}>
                Load surface
              </Button>
            }
          >
            {surface ? <CodeBlock code={JSON.stringify(surface, null, 2)} label="Declared API surface" /> : <div className="small muted">Click Load surface when nexus-runtime is running.</div>}
          </Card>
        </div>
      </div>
    </Page>
  );
}
