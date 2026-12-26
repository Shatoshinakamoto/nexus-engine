/**
 * File: claude-ui/src/components/ShareReport.tsx
 * Purpose: "Report this item" under a listing and under an installed community item (community sharing hub plan row
 *          CSH-55, docs/features/community-sharing-hub.md).
 * Inputs: the address and title of the item; the person's reason and note; the answer of `shareReport` through the
 *         bridge (UNTRUSTED until lib/shareReport parses it).
 * Outputs: `shareReport` (SENSITIVE_RUNTIME_ACTION: the shell shows the whole report and asks first, NIST AC-3).
 * Security: nothing is sent by itself (CWE-862). Who gets the report, and that they see the internet address, is said
 *           before the click (CWE-359). No reason is chosen in advance, so a quick double click accuses nobody.
 *           Text renders as React text (CWE-79).
 * Dependencies: React, the shared component kit, lib/shareReport.ts.
 */

import { useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { MAX_REPORT_NOTE, parseReport, REASON_TEXT, REPORT_REASONS, reportNoteProblem, reportRefusal, reportText } from "../lib/shareReport";
import { toast } from "../lib/store";
import { Button, Field, Input, Select } from "./ui";

const OPTIONS = [{ value: "", label: "Choose a reason" }, ...REPORT_REASONS.map((r) => ({ value: r, label: REASON_TEXT[r] }))];

/**
 * The button "Report" and, when it is open, the form.
 *
 * @param cid   manifest CID of the item
 * @param title the item's title, for the names of the controls in a screen reader
 */
export function ShareReport({ cid, title }: { cid: string; title: string }) {
  const bridge = useBridge();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  /** What came of the report that was sent, or null. */
  const [done, setDone] = useState<string | null>(null);

  const send = async () => {
    const wrong = reason ? reportNoteProblem(note) : reportRefusal("bad_reason");
    if (wrong) return toast("info", wrong);
    setBusy(true);
    const r = await bridge.runtime.call<unknown>("shareReport", { cid, reason, note: note.trim() }).finally(() => setBusy(false));
    // A "no" in the shell's dialog is an answer, not an error.
    if (!r.ok && r.declined) return;
    const a = r.ok ? parseReport(r.data, cid) : null;
    if (!a) return toast("danger", "Not reported", reportRefusal(r.ok ? "bad_report_answer" : r.error));
    setDone(reportText(a));
    setNote("");
  };

  return (
    <div>
      <Button size="sm" variant="ghost" aria-expanded={open} onClick={() => setOpen(!open)} aria-label={`${open ? "Close the report" : "Report"}: ${title}`}>
        {open ? "Close the report" : "Report"}
      </Button>
      {open ? (
        <div aria-live="polite">
          {done ? (
            <p className="small">{done}</p>
          ) : (
            <>
              <Field label="What is wrong with it?">
                <Select aria-label={`Reason for reporting ${title}`} value={reason} onChange={(e) => setReason(e.target.value)} options={OPTIONS} />
              </Field>
              <Field label="Note for the moderators (optional)" hint="Say where the problem is. Leave out private details.">
                <Input aria-label={`Note about ${title}`} value={note} maxLength={MAX_REPORT_NOTE} onChange={(e) => setNote(e.target.value)} />
              </Field>
              <Button size="sm" onClick={() => void send()} busy={busy} aria-label={`Send the report about ${title}`}>
                Send report
              </Button>
              <p className="muted small">
                The report goes to the authority of your hub, which can withdraw an item for everyone. It sees your internet address, but not your publisher key. The publisher is not told by NEXUS.
              </p>
            </>
          )}
        </div>
      ) : null}
    </div>
  );
}
