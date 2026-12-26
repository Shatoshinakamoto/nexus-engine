/**
 * File: claude-ui/src/views/RuntimeSessions.tsx
 * Purpose: Runtime → Sessions tab (RCR-13, docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md): live view of how the native
 *          runtime shares each loaded model between chats: one lane per request slot (busy or free), KV cache pages
 *          in use, fragmentation, injections and preemptions. Refreshes every two seconds.
 * Inputs: `ps` through the bridge, which is the proxy's `/api/ps`. The proxy asks Ollama only, and Ollama's answer has
 *         no serving counters (`nexus_serving`). Rows appear only when the answer has the shape of the runtime's own
 *         `/api/ps`; without them the tab shows its empty state.
 * Security: read-only (no settings are changed here, so no sensitive action); the reply is parsed by lib/sessions.ts
 *           (type checks and clamps, CWE-20); text is rendered by React only (CWE-79).
 * Dependencies: React, the shared component kit, lib/sessions.ts.
 */

import { Badge, Callout, Card, EmptyState, KeyValues, Meter, Skeleton, fmtNumber } from "../components/ui";
import { asLoad, useBridge } from "../lib/bridge-context";
import { useAsync } from "../lib/store";
import { parseServing, share, type SessionRow } from "../lib/sessions";

/** Most lanes drawn (a cap set higher than this still shows the counts). */
const MAX_LANES = 64;

/** One lane per request slot: filled while a request is being served in it. */
function Lanes({ r }: { r: SessionRow }) {
  const slots = Math.min(MAX_LANES, Math.max(r.maxRunning, r.running));
  if (slots === 0) return null;
  return (
    <div role="img" aria-label={`${r.running} of ${r.maxRunning} request slots busy`} style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
      {Array.from({ length: slots }, (_, i) => (
        <span
          key={i}
          title={i < r.running ? "Serving a request" : "Free"}
          style={{
            width: 14,
            height: 22,
            borderRadius: 3,
            boxSizing: "border-box",
            border: "1px solid var(--border-strong)",
            background: i < r.running ? "var(--accent)" : "var(--surface-2)",
          }}
        />
      ))}
    </div>
  );
}

function ModelSessions({ r }: { r: SessionRow }) {
  return (
    <Card
      title={r.model}
      subtitle={r.batching ? "Shared by several chats (continuous batching)" : "One request at a time"}
      actions={<Badge tone={r.running > 0 ? "info" : "neutral"}>{r.running > 0 ? `${r.running} running` : "idle"}</Badge>}
    >
      {r.batching ? (
        <div className="stack">
          <Lanes r={r} />
          <Meter value={share(r.kvPagesUsed, r.kvPagesTotal) * 100} label={`KV cache: ${fmtNumber(r.kvPagesUsed)} of ${fmtNumber(r.kvPagesTotal)} pages in use`} />
          <KeyValues
            items={[
              ["Requests now / most at once / cap", `${r.running} / ${r.peakRunning} / ${r.maxRunning}`],
              ["Finished", fmtNumber(r.finished)],
              ["KV pages at peak", `${fmtNumber(r.kvPagesPeak)} (${r.kvPageTokens} tokens each)`],
              ["Tokens held now", fmtNumber(r.kvTokensHeld)],
              ["Unused page space (average)", `${(r.kvFragmentation * 100).toFixed(1)} %`],
              ["Added messages applied", `${fmtNumber(r.injected)} (${fmtNumber(r.injectionsReplayed)} replayed after a pause)`],
              ["Paused to free memory / refused", `${fmtNumber(r.preempted)} / ${fmtNumber(r.refused)}`],
              ["Threads per matrix product", String(r.matvecThreads)],
            ]}
          />
        </div>
      ) : (
        <Callout tone="info" title="Batching is off for this model.">
          Requests run one after another. To let several chats share the model, set Settings › Services › NEXUS Runtime › Chats served at once (for example 8) and restart the runtime.
        </Callout>
      )}
    </Card>
  );
}

/** Runtime → Sessions tab. */
export function Sessions() {
  const bridge = useBridge();
  const got = useAsync(() => asLoad(bridge.proxy.call<unknown>("ps")), [], 2000);
  if (got.loading && !got.data) return <Skeleton lines={5} />;
  const rows = parseServing(got.data);
  return (
    <div className="stack">
      <Callout tone="info" title="How chats share a model">
        The runtime runs every waiting chat through the model together, one step at a time, so each part of the model
        is read once for all of them. Each lane below is one request slot. Measured on a 12-core PC: 12 chats at once
        gave 37 tokens per second in total, against 10.5 for one chat.
      </Callout>
      {rows.length === 0 ? (
        <EmptyState icon="cpu" title="No native model is serving">
          Send a chat to a model on the native runtime; its sessions show up here. Models served by Ollama do not report
          sessions.
        </EmptyState>
      ) : (
        rows.map((r) => <ModelSessions key={r.model} r={r} />)
      )}
    </div>
  );
}
