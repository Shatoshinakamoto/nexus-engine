/**
 * File: claude-ui/src/components/BrowserRequests.tsx
 * Purpose: Tools › Browser agent, the card "Requests from agents" (plan NTI-110). When the person switches it on here,
 *          an agent (for example the `nexus` terminal agent, or any program that uses the NEXUS proxy's tools) may ask
 *          for a browser run. Such a request only waits. This card shows the task and the page that the agent wrote;
 *          "Start…" opens the native dialog, the only place where the run can be started, and "Decline" tells the
 *          agent no. A started run appears in the panel's "Last run" card like any other, and its answer goes back to
 *          the agent.
 * Inputs: the `agentBrowserRuns` setting; `browse.requests` (read every 3 s while the card is open and the switch on).
 * Outputs: `config.set` (the switch), `browse.start` with a request's id, `browse.decline`, `services.restart`.
 * Security:
 *  - Off by default. Switching it on is a sensitive change that the core confirms in a native dialog (NIST CM-7, AC-3).
 *  - Nothing here starts a run: the window sends the request's id and the person's options, never the task or a site;
 *    the core reads those from the proxy's list and asks in its own dialog (CWE-862, CWE-345).
 *  - The task and the address were written by an agent, which may have read a hostile page: they render as React text
 *    only, never as HTML or as links (CWE-79, CWE-601).
 *  - Polling runs only while the card is open and the switch is on (CWE-400).
 * Dependencies: React, the shared component kit, lib/browse.ts.
 */

import { useCallback, useEffect, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { setState as setApp, toast, useApp, useNow } from "../lib/store";
import { requestStart, waitsFor, type BrowseOptions } from "../lib/browse";
import type { BrowseAgentRequest } from "../bridge/browse-types";
import { Badge, Button, Callout, Card, KeyValues, SettingRow, Switch } from "./ui";

/** How often the list is read (the proxy keeps a request for ten minutes). */
const REFRESH_MS = 3_000;

/**
 * The card.
 * @param options the model, step budget and menu switch from the form below; they apply to a request's run too.
 * @param blocked why the browser agent cannot run on this computer, or null.
 * @param going true while a run waits for its Start or works (one run at a time).
 * @param onChanged called after a start or a refused start, so that the panel reads the run again.
 */
export function BrowserRequests({ options, blocked, going, onChanged }: { options: BrowseOptions; blocked: string | null; going: boolean; onChanged: () => void }) {
  const bridge = useBridge();
  const config = useApp((s) => s.config);
  const proxy = useApp((s) => s.services.find((x) => x.id === "proxy")?.state);
  const on = config?.agentBrowserRuns === true;
  const now = useNow(5_000);
  const [requests, setRequests] = useState<BrowseAgentRequest[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const r = await bridge.browse.requests();
      setRequests(r.ok ? r.requests : []);
      setError(r.ok ? null : r.error);
    } catch (e) {
      setRequests([]);
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [bridge]);

  useEffect(() => {
    if (!on) {
      setRequests([]);
      setError(null);
      return;
    }
    void load();
    const t = setInterval(() => void load(), REFRESH_MS);
    return () => clearInterval(t);
  }, [on, load, proxy]);

  /** Runs one action; a second click waits until it ended. */
  async function act(key: string, title: string, work: () => Promise<void>) {
    setBusy(key);
    try {
      await work();
    } catch (e) {
      toast("danger", title, e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  const save = (next: boolean) =>
    act("switch", "Could not save", async () => {
      if (!config) return;
      const { agentBrowserRuns: _old, ...rest } = config;
      const r = await bridge.config.set(next ? { ...rest, agentBrowserRuns: true } : rest);
      if (r.ok) {
        setApp({ config: r.config });
        toast("ok", next ? "Agents may ask for browser runs" : "Agents may no longer ask for browser runs", "Restart the proxy to apply this.");
      } else if (r.declined) toast("info", "Not saved", "You declined the confirmation.");
      else toast("danger", "Could not save", r.error);
    });

  const restart = () =>
    act("restart", "Could not restart the proxy", async () => {
      await bridge.services.restart("proxy");
      await load();
    });

  const start = (r: BrowseAgentRequest) =>
    act(r.id, "The browser agent did not start", async () => {
      const a = await bridge.browse.start(requestStart(r.id, options));
      if (!a.ok && !a.declined) toast("danger", "The browser agent did not start", a.error);
      onChanged();
      await load();
    });

  const decline = (r: BrowseAgentRequest) =>
    act(r.id, "Could not decline", async () => {
      const a = await bridge.browse.decline(r.id);
      if (a.ok) toast("info", "Declined", "The agent is told no.");
      else toast("danger", "Could not decline", a.error);
      await load();
    });

  return (
    <Card
      title="Requests from agents"
      subtitle="An agent can ask for a browser run. It waits here until you start it."
      actions={on && requests.length > 0 ? <Badge tone="warn">{`${requests.length} waiting`}</Badge> : undefined}
    >
      <div className="stack">
        <SettingRow
          title="Agents may ask for browser runs"
          description="Every request still waits for your Start, and every form, sign-in or purchase asks you again. The agent gets the answer of the run, not the pages it saw."
          help="For agents that use the NEXUS proxy's tools, such as the nexus terminal agent. The run may visit only the site of the page the agent names. Off by default."
        >
          {/* It can always be switched off, also where the browser agent cannot run. */}
          <Switch checked={on} disabled={!config || busy === "switch" || (blocked !== null && !on)} onChange={(v) => void save(v)} label="Agents may ask for browser runs" />
        </SettingRow>
        {on && error ? (
          <Callout tone="warn">
            {error}{" "}
            <Button size="sm" icon="refresh" busy={busy === "restart"} onClick={() => void restart()}>
              Restart the proxy
            </Button>
          </Callout>
        ) : null}
        {on && !error && requests.length === 0 ? <p className="small muted">No agent is waiting.</p> : null}
        {on && requests.length > 0 ? (
          <ul className="inbox" aria-live="polite">
            {requests.map((r) => (
              <li key={r.id} className="stack" style={{ gap: 8 }}>
                <KeyValues
                  items={[
                    ["Task, written by the agent", r.task],
                    ["Start page", r.startUrl],
                    ["Waits", waitsFor(r.expiresAt, now)],
                  ]}
                />
                <div className="row">
                  <Button size="sm" variant="primary" icon="play" busy={busy === r.id} disabled={busy !== null || going || blocked !== null} onClick={() => void start(r)}>
                    Start…
                  </Button>
                  <Button size="sm" disabled={busy !== null} onClick={() => void decline(r)}>
                    Decline
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        ) : null}
        {on && requests.length > 0 ? <p className="small muted">Start uses the model, the two limits and the menu switch below. The next dialog shows everything before anything runs.</p> : null}
      </div>
    </Card>
  );
}
