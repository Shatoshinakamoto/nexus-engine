/**
 * File: claude-ui/src/components/ShareFit.tsx
 * Purpose: "How does this adapter fit my models?" under a LoRA listing on the Community card (community sharing hub
 *          plan row CSH-44, docs/features/community-sharing-hub.md). One click asks the runtime to grade the listed
 *          adapter against every model installed here and shows a grade and a plain reason per model. Where reading
 *          a model file once could tell "made for this exact file" apart, a second button does that for one model.
 *          Under an installed adapter (CommunityItems.tsx, CSH-46) the caller passes `onUse`: then the list opens at
 *          once, and each model with a proven fit gets a "Use with this model" button.
 * Inputs: the listing's manifest CID (already parsed by lib/sharePreview); answers of `shareFit` and `shareFitHash`
 *         through the bridge (UNTRUSTED until lib/shareFit parses them).
 * Outputs: the two runtime calls. `shareFit` only reads model headers. `shareFitHash` reads one whole model file on
 *          this computer; nothing is sent anywhere and nothing is changed except the runtime's own list of file hashes.
 *          `onUse` only reports the person's choice; the caller asks the runtime.
 * Security:
 *  - Every answer goes through lib/shareFit (CWE-20): unknown grades are dropped and "one click" is decided by the
 *    grade table in this app, not by the answer alone (CWE-345).
 *  - Model names, reasons and base names render as React text only (CWE-79).
 *  - "Use with this model" appears only for the three proven grades, and the runtime grades again before it uses an
 *    adapter (CWE-602). A grade is advice; the adapter library's own verifier still decides.
 * Dependencies: React, the shared component kit, lib/shareFit.ts, lib/sharePreview.ts (grade labels).
 */

import { useEffect, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { baseLine, fitSummary, parseFit, parseFitOne, replaceRow, rowDetail, type FitAnswer, type FitRow } from "../lib/shareFit";
import { gradeLabel } from "../lib/sharePreview";
import { toast } from "../lib/store";
import { Badge, Button } from "./ui";

/**
 * The fit list of one listed adapter.
 *
 * @param cid     manifest CID of a listed or installed `lora` package
 * @param onUse   set for an installed adapter: called with the model the person chose to use it with. Without it (a
 *                search result) the list only informs.
 * @param useOff  true while something is being done: the "Use with this model" buttons are disabled
 */
export function ShareFit({ cid, onUse, useOff }: { cid: string; onUse?: (row: FitRow) => void; useOff?: boolean }) {
  const bridge = useBridge();
  const [fit, setFit] = useState<FitAnswer | null>(null);
  // With `onUse` the first check starts by itself, so the list begins as busy.
  const [busy, setBusy] = useState(onUse !== undefined);
  /** File name of the model being hashed, so only its button shows the spinner. */
  const [hashing, setHashing] = useState<string | null>(null);

  const load = async () => {
    setBusy(true);
    const r = await bridge.runtime.call<unknown>("shareFit", { cid });
    setBusy(false);
    const a = r.ok ? parseFit(r.data) : null;
    if (a) setFit(a);
    else toast("danger", "The fit could not be checked", r.ok ? undefined : r.error);
  };

  // An installed adapter shows its list at once: the person already chose "Use with a model".
  useEffect(() => {
    if (onUse) void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  /** Reads one model file once (it can be large), then shows its new grade. */
  const exact = async (file: string) => {
    setHashing(file);
    const r = await bridge.runtime.call<unknown>("shareFitHash", { cid, model: file });
    setHashing(null);
    const row = r.ok ? parseFitOne(r.data) : null;
    if (row && fit) setFit(replaceRow(fit, row));
    else if (!r.ok && !r.declined) toast("danger", "The model file could not be read", r.error);
  };

  if (!fit) {
    if (onUse && busy) return <p className="muted small" role="status">Checking your models…</p>;
    return (
      <Button size="sm" variant="ghost" onClick={load} busy={busy}>
        Check against my models
      </Button>
    );
  }
  return (
    <div aria-live="polite">
      <p className="small">
        <strong>{fitSummary(fit)}</strong> {baseLine(fit.adapter)}
      </p>
      {onUse && !fit.rows.some((r) => r.oneClick) ? (
        <p className="small">None of your models has a proven fit, so the adapter cannot be used yet. Get a model that it was made for, then check again.</p>
      ) : null}
      {fit.rows.map((r) => {
        const g = gradeLabel(r.grade);
        return (
          <div key={r.file} className="row wrap gap-sm" style={{ alignItems: "baseline" }}>
            <span>{r.shown}</span>
            {g ? <Badge tone={g.tone}>{g.label}</Badge> : null}
            <span className="muted small">{rowDetail(r)}</span>
            {r.reason ? <span className="muted small">{r.reason}</span> : null}
            {/* SECURITY: only grades that the table in this app calls proven (parseFitRow, CWE-345). */}
            {onUse && r.oneClick ? (
              <Button size="sm" onClick={() => onUse(r)} disabled={useOff} aria-label={`Use with this model: ${r.shown}`}>
                Use with this model
              </Button>
            ) : null}
            {r.hashHelps ? (
              <Button size="sm" variant="ghost" onClick={() => void exact(r.file)} busy={hashing === r.file} disabled={hashing !== null && hashing !== r.file}>
                Check for an exact match (reads the whole file once)
              </Button>
            ) : null}
          </div>
        );
      })}
      <Button size="sm" variant="ghost" onClick={load} busy={busy}>
        Check again
      </Button>
    </div>
  );
}
