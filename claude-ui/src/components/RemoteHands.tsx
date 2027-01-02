/**
 * File: claude-ui/src/components/RemoteHands.tsx
 * Purpose: Tools › Toolkits › "Remote hands" card (nexus-p2p-network plan row ENW-33, people first ENW-20;
 *          docs/features/remote-hands-presence.md). One switch, "I'm here", that the person at this computer
 *          uses to keep remote hands off it. The runtime keeps the switch as a marker file; a remote-hands
 *          provider started with `p2phands serve --presence-file <that file>` refuses and stops remote tasks
 *          while it exists. The card shows the state, the file and the flag to give the provider.
 * Inputs: `handsPresenceGet` through the bridge.
 * Outputs: `handsPresenceHere` (not sensitive) and `handsPresenceAway` (sensitive).
 * Security:
 *  - People first: "I'm here" takes effect with one click and no confirmation, because it only stops remote work.
 *    "I'm away" is a SENSITIVE_RUNTIME_ACTION (native confirmation + audit), so a compromised window cannot
 *    quietly re-allow remote hands (NIST AC-3, AU-2).
 *  - The window sends no path and no free text: each action has a fixed body (CWE-20, CWE-73).
 *  - The card never starts, stops or contacts a provider and shows no remote task content. It says plainly that
 *    it cannot see whether a provider is running (no false assurance).
 *  - The file path from the runtime is rendered as React text only (CWE-79).
 * Dependencies: React, the shared component kit, lib/hands.ts.
 */

import { useEffect, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";
import { providerFlag, readPresence, stateLine, type HandsPresence } from "../lib/hands";
import { Badge, Callout, Card, Switch } from "./ui";
import { NeedsService } from "./NeedsService";

/** The "Remote hands" card. */
export function RemoteHands() {
  const bridge = useBridge();
  const [p, setP] = useState<HandsPresence | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = async () => {
    const r = await bridge.runtime.call<unknown>("handsPresenceGet", {});
    setP(r.ok ? readPresence(r.data) : null);
  };
  useEffect(() => {
    void refresh();
    // Another window or a script may flip the switch; a slow poll keeps the card honest while it is open.
    const t = setInterval(() => void refresh(), 15_000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const set = async (here: boolean) => {
    setBusy(true);
    const r = await bridge.runtime.call<unknown>(here ? "handsPresenceHere" : "handsPresenceAway", {});
    setBusy(false);
    if (r.ok) setP(readPresence(r.data));
    else if (!r.declined) toast("danger", here ? "Could not mark you as here" : "Could not mark you as away", r.error);
    if (!r.ok) await refresh();
  };

  if (!p) {
    return (
      <Card title="Remote hands" subtitle="Keep remote work off this computer while you use it">
        <NeedsService to="use the “I'm here” switch" />
      </Card>
    );
  }
  const flag = providerFlag(p.file);
  return (
    <Card title="Remote hands" subtitle="Keep remote work off this computer while you use it">
      <section aria-label="Remote hands" className="stack" style={{ gap: 8 }}>
        <div className="row" style={{ gap: 16, flexWrap: "wrap", alignItems: "center" }}>
          <Switch checked={p.here === true} disabled={busy || p.here === null} onChange={(on) => void set(on)} label="I'm here" />
          <span>I'm here</span>
          <Badge tone={p.here === null ? "warn" : p.here ? "ok" : "neutral"}>{p.here === null ? "Unknown" : p.here ? "Here" : "Away"}</Badge>
        </div>
        <span className="small" aria-live="polite">{stateLine(p)}</span>
        {p.here === null ? (
          <Callout tone="warn">The runtime's answer was not understood, so the switch is locked. Restart the runtime and look again.</Callout>
        ) : null}
        <Callout tone="info">
          This switch only works for a remote-hands provider that you started with the flag below. This window cannot see whether one is
          running, and it never starts one. Turning the switch on is instant. Turning it off asks you first.
        </Callout>
        {flag ? (
          <details>
            <summary className="small">How a provider watches this switch</summary>
            <span className="small">Add this to your provider's start command:</span>
            <pre className="small" aria-label="Provider flag" style={{ margin: 0, whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{`p2phands serve ... ${flag}`}</pre>
          </details>
        ) : null}
      </section>
    </Card>
  );
}
