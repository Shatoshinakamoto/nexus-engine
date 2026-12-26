/**
 * File: claude-ui/src/components/LoadedModels.tsx
 * Purpose: Models > Loaded: everything that is in memory now, whichever service holds it (the native runtime's models,
 *          its image, music and speech engines, and Ollama's models), with the memory each one takes, an Eject button
 *          on every row, Eject all, and the computer's free memory. The same card is on top of Models > Installed.
 * Inputs: bridge.runtimeModels (loaded, eject). Outputs: eject requests to the service that holds the model.
 * Security: names render as text (CWE-79); the shell re-checks every name and picks the port itself (CWE-20, CWE-918).
 *           An eject frees memory only: no file is changed or deleted.
 * Dependencies: components/ui, lib/loadedModels.
 */

import { useState } from "react";
import { Badge, Button, Callout, Card, EmptyState, Meter, Skeleton, fmtBytes } from "./ui";
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";
import { stateText, useLoadedModels, type LoadedRow } from "../lib/loadedModels";

const KIND_LABEL: Record<string, string> = { image: "Image", music: "Music", speech: "Speech", "speech-to-text": "Speech to text" };
const keyOf = (r: LoadedRow) => `${r.source}:${r.name}`;

/** @param hideWhenEmpty leaves the card out when nothing is loaded (used above another list). */
export function LoadedModels({ hideWhenEmpty = false }: { hideWhenEmpty?: boolean }) {
  const { list, error, refresh, eject } = useLoadedModels(useBridge());
  const [busy, setBusy] = useState<Set<string>>(new Set());

  const run = async (rows: LoadedRow[]) => {
    setBusy(new Set(rows.map(keyOf)));
    // One after another: each eject gives its memory back before the next one starts.
    for (const r of rows) {
      const failed = await eject(r);
      if (failed) toast("danger", `Could not eject ${r.name}`, failed);
      else if (r.inUse) toast("info", `${r.name} is being ejected`, "It is answering now. Its memory is freed when the answer ends.");
    }
    setBusy(new Set());
  };

  if (error) {
    return hideWhenEmpty ? null : (
      <Card title="Loaded models">
        <Callout tone="warn" title="The loaded models could not be read.">{error}</Callout>
      </Card>
    );
  }
  if (!list) return hideWhenEmpty ? null : <Skeleton lines={3} />;
  const { rows, memory, problems } = list;
  if (rows.length === 0 && problems.length === 0 && hideWhenEmpty) return null;
  const sum = rows.reduce((a, r) => a + (r.bytes ?? 0), 0);
  const used = memory.totalBytes !== null && memory.availableBytes !== null ? Math.max(0, memory.totalBytes - memory.availableBytes) : null;
  return (
    <Card
      title="Loaded models"
      subtitle={rows.length ? `${rows.length} in memory, about ${fmtBytes(sum)}` : "Nothing is in memory"}
      actions={
        <div className="row" style={{ gap: 6 }}>
          {rows.length > 1 ? (
            <Button size="sm" disabled={busy.size > 0} onClick={() => void run(rows)}>Eject all</Button>
          ) : null}
          <Button size="sm" icon="refresh" label="Refresh loaded models" onClick={() => void refresh()} />
        </div>
      }
    >
      <div className="stack" data-testid="loaded-models">
        {problems.map((p) => <Callout key={p} tone="warn">{p}</Callout>)}
        {used !== null && memory.totalBytes !== null ? (
          <div className="stack small" style={{ gap: 4 }}>
            <div className="muted">
              {fmtBytes(memory.availableBytes ?? 0)} of {fmtBytes(memory.totalBytes)} memory free
              {memory.processBytes !== null ? ` · the Runtime uses ${fmtBytes(memory.processBytes)}` : ""}
              {memory.budgetBytes !== null ? ` · models share up to ${fmtBytes(memory.budgetBytes)}` : ""}
            </div>
            <Meter value={used} max={memory.totalBytes} label="Memory in use on this computer" />
          </div>
        ) : null}
        {rows.length === 0 ? (
          <EmptyState icon="cube" title="No model is loaded">A model loads when you use it, or with Load in My Models.</EmptyState>
        ) : (
          rows.map((r) => (
            <div key={keyOf(r)} className="row" style={{ gap: 8, padding: "8px 0", borderBottom: "1px solid var(--border)", flexWrap: "wrap" }}>
              <div style={{ flex: 1, minWidth: 220, overflowWrap: "anywhere" }}>
                <strong>{r.name}</strong> <Badge>{r.source === "ollama" ? "Ollama" : "NEXUS Runtime"}</Badge> {KIND_LABEL[r.kind] ? <Badge>{KIND_LABEL[r.kind]}</Badge> : null} {r.inUse ? <Badge tone="info">In use</Badge> : null}
                <div className="small muted">
                  {[r.bytes ? `${fmtBytes(r.bytes)} ${r.bytesAreMemory ? "memory" : "file"}` : "", r.gpuBytes ? `${fmtBytes(r.gpuBytes)} on GPU` : "", stateText(r, Date.now())].filter(Boolean).join(" · ")}
                </div>
              </div>
              <Button size="sm" aria-label={`Eject ${r.name}`} busy={busy.has(keyOf(r))} onClick={() => void run([r])}>Eject</Button>
            </div>
          ))
        )}
      </div>
    </Card>
  );
}
