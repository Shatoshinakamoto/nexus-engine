/**
 * File: claude-ui/src/components/ModelIntake.tsx
 * Purpose: the drop zone and "Browse files" / "Browse folder" buttons of the Model Workshop's Convert, Merge and
 *          Fuse pages (owner request 2026-11-30): drop model files or whole folders on the window (folders are
 *          added recursively), or choose them in the operating system's own dialog.
 * Inputs: `drop` / `drag` bridge events and `models.pick` answers. Both carry models the shell already validated
 *         (claude-rust core/src/model_intake.rs); this page never sees or sends a raw dropped path.
 * Outputs: `onAdd(models)` with the models this page can use; the rest are listed with the reason they were left out.
 * Security:
 *  - The shell decides what a drop or a dialog yields: allow-listed model types only, links refused, folders walked
 *    with bounded depth, entries and time (CWE-22, CWE-59, CWE-434, CWE-400). The page filters further by what the
 *    current step can use (`accept`), it never widens the list.
 *  - Names are shown as React text, never HTML (CWE-79).
 * Dependencies: React, the shared ui components, the bridge context.
 */
import { useEffect, useState } from "react";
import { Badge, Button, Callout, fmtBytes } from "./ui";
import { useBridge } from "../lib/bridge-context";
import type { IntakeResult, LocalModel } from "../bridge/types";

/** Returns null when this step can use the model, else the reason it cannot (shown to the person). */
export type AcceptFn = (m: LocalModel) => string | null;

/** The formats Merge and Fuse read (fuse_native: GGUF, Ollama GGUF blobs, SafeTensors and sharded SafeTensors). */
export const acceptMergeInput: AcceptFn = (m) => {
  if (m.ollamaRole === "projector") return "This Ollama blob is a vision projector, not a model to merge.";
  if (m.ollamaRole === "adapter") return "This Ollama blob is an adapter, not a full model.";
  return m.format === "gguf" || m.format === "safetensors" ? null : `Merge and fuse take GGUF or SafeTensors models, not ${m.format}.`;
};

/** The formats the runtime's conversion job reads (GGUF, SafeTensors, PyTorch through the sandboxed converter). */
export const acceptConvertInput: AcceptFn = (m) => {
  if (m.ollamaRole === "projector") return "This Ollama blob is a vision projector; convert the model blob instead.";
  if (m.format === "gguf" || m.format === "safetensors" || m.format === "pytorch") return null;
  // NEXUS's own containers are repacked into another one (.nexus <-> .nxm <-> .dbrt), tensors unchanged; the runtime
  // refuses a repack into the same kind (desktop parity with `nexus-ollama dbrt-pack` / `dbrt-unpack`, 2026-12-07).
  if (m.format === "nxm" || m.format === "nexus-ternary" || m.format === "dbrt") return null;
  // NXDB-51: an NXDB model folder is written out as .nexus, .nxm or .dbrt (chunks hashed on read).
  if (m.format === "nxdb") return null;
  return `Conversion from ${m.format} is not available yet.`;
};

interface Props {
  /** Which step this zone belongs to, for its label ("Convert", "Merge", "Fuse"). */
  step: string;
  accept: AcceptFn;
  onAdd: (models: LocalModel[]) => void;
}

/**
 * The drop zone with Browse files / Browse folder buttons.
 * Security: only shell-validated models reach `onAdd`; see the file header.
 */
export function ModelIntake({ step, accept, onAdd }: Props) {
  const bridge = useBridge();
  const [over, setOver] = useState(false);
  const [busy, setBusy] = useState<"files" | "folder" | null>(null);
  const [last, setLast] = useState<{ added: number; skipped: { name: string; reason: string }[]; truncated: boolean } | null>(null);

  const take = (r: IntakeResult) => {
    if (r.cancelled) return;
    const usable: LocalModel[] = [];
    const skipped = [...r.skipped];
    for (const m of r.models) {
      const why = accept(m);
      if (why) skipped.push({ name: m.name, reason: why });
      else usable.push(m);
    }
    if (usable.length) onAdd(usable);
    setLast({ added: usable.length, skipped, truncated: r.truncated });
  };

  useEffect(
    () =>
      bridge.events.on((e) => {
        if (e.type === "drag") setOver(e.over);
        else if (e.type === "drop") {
          setOver(false);
          take(e.result);
        }
      }),
    // `take` only closes over props that are stable for one page.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [bridge, accept, onAdd],
  );

  const browse = async (mode: "files" | "folder") => {
    setBusy(mode);
    try {
      take(await bridge.models.pick(mode));
    } catch (e) {
      setLast({ added: 0, skipped: [{ name: mode === "files" ? "Browse files" : "Browse folder", reason: e instanceof Error ? e.message : String(e) }], truncated: false });
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="stack" style={{ gap: 8 }}>
      <div
        className="drop-zone"
        data-over={over || undefined}
        role="group"
        aria-label={`${step}: add models`}
        style={{
          border: `2px dashed ${over ? "var(--accent)" : "var(--border)"}`,
          borderRadius: 10,
          padding: 16,
          background: over ? "var(--accent-soft, transparent)" : "transparent",
          textAlign: "center",
        }}
      >
        <div style={{ marginBottom: 8 }}>
          <strong>Drop model files or folders here</strong>
          <div className="small muted">Folders are searched recursively. GGUF, SafeTensors, PyTorch, Ollama and LM Studio model files are recognised; links are not followed.</div>
        </div>
        <div className="row" style={{ gap: 8, justifyContent: "center" }}>
          <Button icon="upload" busy={busy === "files"} disabled={busy !== null} onClick={() => void browse("files")}>Browse files…</Button>
          <Button icon="folder" busy={busy === "folder"} disabled={busy !== null} onClick={() => void browse("folder")}>Browse folder…</Button>
        </div>
      </div>
      {last ? (
        <div className="stack" style={{ gap: 4 }} aria-live="polite">
          <div className="row" style={{ gap: 8 }}>
            <Badge tone={last.added ? "ok" : "warn"}>{`${last.added} model${last.added === 1 ? "" : "s"} added`}</Badge>
            {last.skipped.length ? <span className="small muted">{`${last.skipped.length} left out`}</span> : null}
            {last.truncated ? <span className="small muted">The search stopped at its limit; drop a smaller folder to see the rest.</span> : null}
          </div>
          {last.skipped.length ? (
            <Callout tone="info">
              <ul style={{ margin: 0, paddingLeft: 18 }}>
                {last.skipped.slice(0, 8).map((s, i) => (
                  <li key={`${s.name}-${i}`} className="small">
                    <code>{s.name}</code>: {s.reason}
                  </li>
                ))}
                {last.skipped.length > 8 ? <li className="small">{`…and ${last.skipped.length - 8} more`}</li> : null}
              </ul>
            </Callout>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

/** A compact list of chosen models with a Remove button each. */
export function ChosenModels({ models, onRemove, empty }: { models: LocalModel[]; onRemove: (path: string) => void; empty: string }) {
  if (models.length === 0) return <span className="small muted">{empty}</span>;
  return (
    <ul className="stack" style={{ listStyle: "none", padding: 0, margin: 0, gap: 4 }}>
      {models.map((m) => (
        <li key={m.path} className="row" style={{ gap: 8, alignItems: "center" }}>
          <Badge tone="info">{m.format}</Badge>
          <span title={m.path} style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", flex: 1 }}>{m.name}</span>
          <span className="small muted">{fmtBytes(m.sizeBytes)}</span>
          <Button size="sm" variant="ghost" icon="x" label={`Remove ${m.name}`} onClick={() => onRemove(m.path)} />
        </li>
      ))}
    </ul>
  );
}
