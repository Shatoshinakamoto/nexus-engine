/**
 * File: claude-ui/src/views/RuntimeDiagnostics.tsx
 * Purpose: Runtime → Diagnostics tab (DIAG-5, docs/features/local-diagnostics.md): says exactly what the local
 *          diagnostics log collects, turns it on or off (the `diagnostics_local_log` safeguard), shows the latest
 *          records, previews the exact export bundle, saves it to a file, and deletes everything.
 * Inputs: `diagnosticsGet`, `diagnosticsExport`, `diagnosticsDelete` and `safeguardsToggle` through the bridge.
 * Security:
 *  - Off by default; turning it on or off goes through `safeguardsToggle` and deleting through `diagnosticsDelete`,
 *    both SENSITIVE_RUNTIME_ACTIONS that the shell confirms natively and audits (NIST AC-3 / AU-2).
 *  - Nothing is uploaded: "Save to file" uses the browser save dialog on this computer; the preview shows the whole
 *    bundle before it is saved (NIST PT-2 / PT-4).
 *  - Runtime data is shape-checked by lib/diagnostics.ts (CWE-20) and rendered as React text only (CWE-79).
 *  - DIAG-6 public sharing (off by default): the card says plainly that the summary is PUBLIC to anyone running
 *    NEXUS and decentralized (no NEXUS server holds it), shows the exact summary before and while it is shared, and
 *    its switch is the swarm setting `share_diag`, changed through `swarmSettingsSet` (sensitive: confirmed natively
 *    and audited). Turning it off or deleting the log stops sharing within a minute.
 * Dependencies: React, the shared component kit, lib/diagnostics.ts.
 */

import { useState } from "react";
import { Badge, Button, Callout, Card, CodeBlock, EmptyState, Skeleton, Stat, Switch, TableWrap, fmtBytes, fmtNumber } from "../components/ui";
import { act, asLoad, useBridge } from "../lib/bridge-context";
import { toast, useAsync } from "../lib/store";
import { DIAGNOSTICS_SWITCH, exportFileName, publicNoteText, readDiagnostics, readPublicShare, summarize } from "../lib/diagnostics";

/** Save text through the browser's save dialog (nothing is uploaded). */
function saveText(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Runtime → Diagnostics tab. */
export function Diagnostics() {
  const bridge = useBridge();
  // PC finding 2026-12-22 (PRC-62): new records appeared only after the tab was reopened. A read-only GET every 5 s
  // while the window is visible (useAsync skips hidden windows); the answer holds counts and timings, no prompts.
  const got = useAsync(() => asLoad(bridge.runtime.call<unknown>("diagnosticsGet")), [], 5_000);
  const [busy, setBusy] = useState<"toggle" | "export" | "delete" | "public" | null>(null);
  const [preview, setPreview] = useState<string | null>(null);
  if (got.loading && !got.data) return <Skeleton lines={6} />;
  const st = readDiagnostics(got.data);
  const sum = summarize(st.records);
  const pub = readPublicShare(got.data);

  const togglePublic = async (on: boolean) => {
    setBusy("public");
    const r = await act(bridge.runtime.call("swarmSettingsSet", { share_diag: on }), `Public diagnostics sharing turned ${on ? "on" : "off"}`);
    setBusy(null);
    if (r !== null) got.refresh();
  };

  const toggle = async (enabled: boolean) => {
    setBusy("toggle");
    const r = await act(bridge.runtime.call("safeguardsToggle", { id: DIAGNOSTICS_SWITCH, enabled }), `Diagnostics log turned ${enabled ? "on" : "off"}`);
    setBusy(null);
    if (r !== null) got.refresh();
  };
  const loadPreview = async () => {
    setBusy("export");
    const r = await act(bridge.runtime.call<unknown>("diagnosticsExport"), "Export ready to check");
    setBusy(null);
    if (r !== null) setPreview(JSON.stringify(r, null, 2));
  };
  const remove = async () => {
    setBusy("delete");
    const r = await act(bridge.runtime.call("diagnosticsDelete"), "Diagnostics log deleted");
    setBusy(null);
    if (r !== null) {
      setPreview(null);
      got.refresh();
    }
  };

  return (
    <div className="stack">
      <Callout tone="info" title="A private log of run numbers, for benchmarks">
        When on, each finished chat or completion that is not streamed adds one record of numbers: tokens in and out, time
        to the first token, tokens per second, cache sizes and peak memory. No prompt, answer, file name, user name or
        address is kept, and the model is stored only as a short hash. At most {fmtNumber(st.max_records || 2000)} records
        are kept on this computer. Nothing is sent anywhere unless you turn on public sharing below.
      </Callout>
      <Card
        title="Keep a local log of run facts"
        subtitle={st.enabled ? "On: new runs are recorded." : "Off: nothing is recorded."}
        actions={<Switch label="Keep a local log of run facts" checked={st.enabled} disabled={busy !== null} onChange={(v) => void toggle(v)} />}
      >
        <div className="grid cols-3">
          <Stat label="Records" value={fmtNumber(sum.count)} />
          <Stat label="Median time to first token" value={sum.count ? `${fmtNumber(Math.round(sum.medianTtftMs))} ms` : "–"} />
          <Stat label="Median speed" value={sum.count ? `${sum.medianTokensPerSec.toFixed(1)} tok/s` : "–"} />
        </div>
      </Card>
      <Card
        title="Latest records"
        subtitle="Newest first, up to 50."
        actions={
          <>
            <Button size="sm" icon="eye" busy={busy === "export"} disabled={busy !== null} onClick={() => void loadPreview()}>
              Preview export
            </Button>
            <Button size="sm" variant="danger" icon="trash" busy={busy === "delete"} disabled={busy !== null || sum.count === 0} onClick={() => void remove()}>
              Delete all
            </Button>
          </>
        }
      >
        {st.records.length === 0 ? (
          <EmptyState icon="activity" title="No records">
            {st.enabled ? "Send a chat that is not streamed; its numbers show up here." : "Turn the log on to start recording."}
          </EmptyState>
        ) : (
          <TableWrap label="Diagnostics records">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">When</th>
                  <th scope="col">Model</th>
                  <th scope="col">Tokens in / out</th>
                  <th scope="col">First token</th>
                  <th scope="col">Speed</th>
                  <th scope="col">Peak memory</th>
                  <th scope="col">End</th>
                </tr>
              </thead>
              <tbody>
                {st.records.map((r, i) => (
                  <tr key={`${r.ts}-${i}`}>
                    <td>{new Date(r.ts * 1000).toLocaleString()}</td>
                    <td>
                      <code>{r.model}</code>
                    </td>
                    <td>
                      {fmtNumber(r.prompt_tokens)} / {fmtNumber(r.generated_tokens)}
                    </td>
                    <td>{fmtNumber(Math.round(r.ttft_ms))} ms</td>
                    <td>{r.tokens_per_sec.toFixed(1)} tok/s</td>
                    <td>{r.peak_process_bytes ? fmtBytes(r.peak_process_bytes) : "–"}</td>
                    <td>
                      <Badge tone={r.finish === "stop" ? "ok" : "neutral"}>{r.finish}</Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Card>
      <Card
        title="Share a public summary (off by default)"
        subtitle={pub.sharing ? `Shared now (summary of ${pub.sharedDay ?? "today"}).` : pub.switchOn ? (publicNoteText(pub.note) ?? "Starting…") : "Off: nothing is shared."}
        actions={<Switch label="Share a public diagnostics summary" checked={pub.switchOn} disabled={busy !== null} onChange={(v) => void togglePublic(v)} />}
      >
        <Callout tone="warn" title="This summary is public and decentralized">
          When on, this computer offers a small summary of the log on the NEXUS peer swarm. ANYONE running NEXUS can read it,
          including the NEXUS developers and you yourself: there is no NEXUS server that collects it, and it cannot be taken
          back from someone who already read it. It holds only rounded speed numbers per model (models are called m1, m2,
          never by name), a run-count range, your operating system family, CPU type and ranges of CPU threads and memory, and
          the last model-loading check. No prompts, answers, model or file names, user or computer names, or addresses.
          Peers that read it can see this computer's swarm id and network address, as with any swarm traffic. It needs the
          peer swarm on (Swarm page) and at least {pub.minRuns} recorded runs of a model. Turning this off, or deleting the
          log, stops sharing within a minute.
        </Callout>
        {pub.preview ? (
          <CodeBlock code={pub.preview} label="Public diagnostics summary" />
        ) : (
          <EmptyState icon="activity" title="Nothing to share yet">
            The summary appears here once a model has at least {pub.minRuns} recorded runs.
          </EmptyState>
        )}
      </Card>
      {preview !== null ? (
        <Card
          title="Export preview"
          subtitle="This is everything the file will contain. Saving keeps it on this computer."
          actions={
            <Button
              size="sm"
              variant="primary"
              icon="download"
              onClick={() => {
                saveText(exportFileName(new Date()), preview);
                toast("ok", "Diagnostics bundle saved");
              }}
            >
              Save to file
            </Button>
          }
        >
          <CodeBlock code={preview} label="Diagnostics bundle" />
        </Card>
      ) : null}
    </div>
  );
}
