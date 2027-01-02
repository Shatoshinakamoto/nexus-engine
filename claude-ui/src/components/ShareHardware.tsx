/**
 * File: claude-ui/src/components/ShareHardware.tsx
 * Purpose: "On hardware like yours" under a community model or adapter (community sharing hub plan row CSH-31,
 *          docs/features/community-sharing-hub.md): scores, speed and memory by kind of computer.
 * Inputs: the item's address; the answer of `shareHardware` through the bridge (UNTRUSTED until lib/shareHardware
 *         parses it).
 * Outputs: `shareHardware` (reads this computer, no network). Nothing is opened, ranked or downloaded here.
 * Security: the text says who measured, how few they are, and that speed and memory cannot be checked (CWE-345,
 *           CWE-451); text renders as React text (CWE-79).
 * Dependencies: React, the shared component kit, lib/shareHardware.ts.
 */

import { useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { claimsText, hardwareRefusal, hardwareSummary, hostsText, parseHardware, type HardwareScores } from "../lib/shareHardware";
import { Badge, Button, Callout } from "./ui";

/** The rows. Exported for the tests. */
export function HardwareView({ s }: { s: HardwareScores }) {
  return (
    <>
      <p className="small">{hardwareSummary(s)}</p>
      {s.files.map((f) => (
        <div key={f.path}>
          <p className="small" style={{ overflowWrap: "anywhere" }}>
            <code>{f.path}</code>
          </p>
          <ul style={{ listStyle: "none", margin: 0, padding: 0 }}>
            {f.classes.map((c) => (
              // The class is a stranger's text and can be one long word, so it may break anywhere.
              <li key={c.name} style={{ padding: "8px 0", overflowWrap: "anywhere" }}>
                <div className="row">
                  <strong>{c.name}</strong>
                  {c.like ? <Badge tone="ok">Like yours</Badge> : null}
                  <span className="muted small">{hostsText(c.hosts)}</span>
                </div>
                <ul className="small" style={{ margin: "4px 0 0", paddingLeft: 20 }}>
                  {c.benches.map((b) => (
                    <li key={b.title}>{`${b.title}: ${b.value} (${hostsText(b.hosts)})`}</li>
                  ))}
                </ul>
                {claimsText(c) ? <p className="muted small">{claimsText(c)}</p> : null}
              </li>
            ))}
          </ul>
        </div>
      ))}
      {s.files.length ? (
        <p className="muted small">
          Each value is the middle computer's own signed result of the last {s.maxAgeDays} days. A score can be measured again by anyone; speed and memory
          are what the computers say. One person can run several of them.
        </p>
      ) : null}
    </>
  );
}

/**
 * The button "On hardware like yours" and, when it is open, the rows. They are read at each opening, because records
 * keep arriving.
 *
 * @param cid   manifest CID of a listed model or adapter
 * @param title the item's title, for the button's name in a screen reader
 */
export function ShareHardware({ cid, title }: { cid: string; title: string }) {
  const bridge = useBridge();
  const [open, setOpen] = useState(false);
  const [scores, setScores] = useState<HardwareScores | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const load = async () => {
    setProblem(null);
    const r = await bridge.runtime.call<unknown>("shareHardware", { cid });
    const got = r.ok ? parseHardware(r.data, cid) : null;
    setScores(got);
    if (!got) setProblem(r.ok ? "The answer could not be read." : hardwareRefusal(r.error));
  };
  const toggle = () => {
    if (!open) void load();
    setOpen(!open);
  };

  return (
    <div>
      <Button size="sm" variant="ghost" aria-expanded={open} onClick={toggle} aria-label={`${open ? "Hide the scores by hardware" : "On hardware like yours"}: ${title}`}>
        {open ? "Hide the scores by hardware" : "On hardware like yours"}
      </Button>
      {open ? (
        <div aria-live="polite">
          {scores ? <HardwareView s={scores} /> : problem ? <Callout tone="warn">{problem}</Callout> : <p className="muted small">Reading the records…</p>}
        </div>
      ) : null}
    </div>
  );
}
