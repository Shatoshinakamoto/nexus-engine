/**
 * File: claude-ui/src/components/ShareProof.tsx
 * Purpose: "What was measured" under a listing and under an installed item on the Swarm page (community sharing hub
 *          plan row CSH-28, docs/features/community-sharing-hub.md). An adapter or model may carry signed records of
 *          benchmark results and of the training run, or the training job on another machine, that made it. One click asks the runtime to read them and shows
 *          the numbers, whose key signed them, and who measured the same thing again.
 * Inputs: the address and title of an item whose signed file list names records (already parsed); the answer of
 *         `shareProof` through the bridge (UNTRUSTED until lib/shareProof parses it).
 * Outputs: one read-only runtime call. Nothing is sent anywhere, nothing is changed.
 * Security:
 *  - The runtime checks every signature, that a record is about exactly this file, and the arithmetic; this view only
 *    shows its answer after a strict parse (CWE-20). Text from records renders as React text only (CWE-79).
 *  - CWE-345 / CWE-451: every number names the key that signed it; a key is never called a person; records that do not
 *    count and rows that could not be read are shown as such instead of being left out.
 * Dependencies: React, the shared component kit, lib/shareProof.ts, lib/communityItems.ts (refusals in plain words).
 */

import { useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { itemRefusal } from "../lib/communityItems";
import {
  beforeAfter, checksText, notCountedText, parseProof, proofSummary, scoreHow, scoreText, serviceText, signerText, trainedOn, trainingNotes, verdictsText,
  verdictText, type ProofReport, type ProofScore, type ProofService, type ProofTraining,
} from "../lib/shareProof";
import { Button, Callout } from "./ui";

/** A block of one record: a little room above, and long words may break. */
const BLOCK = { margin: "10px 0 0", overflowWrap: "anywhere" } as const;

/** One benchmark result. */
function Score({ s }: { s: ProofScore }) {
  return (
    <li style={BLOCK}>
      <strong>{s.title}</strong>: {scoreText(s)}
      <div className="muted small">{scoreHow(s)}</div>
      <div className="small">Signed with {signerText(s.signer)}.</div>
    </li>
  );
}

/** The training run that made the adapter, with every second measurement of it. */
function Training({ t }: { t: ProofTraining }) {
  return (
    <li style={BLOCK}>
      <strong>Training</strong>: {trainedOn(t)}
      <div>{beforeAfter(t)}</div>
      <div className="muted small">{`${t.hardware} · ${t.day}`}</div>
      <div className="small">Signed with {signerText(t.signer)}.</div>
      <div className="small">{checksText(t)}</div>
      {t.checks.length ? (
        <ul className="small" style={{ margin: "4px 0 0", paddingLeft: 20 }}>
          {t.checks.map((c) => (
            <li key={c.file}>
              {c.agrees ? "Agrees" : "Disagrees"}, {signerText(c.signer)}. {beforeAfter(c)} <span className="muted">{`${c.hardware} · ${c.day}`}</span>
            </li>
          ))}
        </ul>
      ) : null}
      {trainingNotes(t).map((n) => (
        <div key={n} className="small">
          {n}
        </div>
      ))}
    </li>
  );
}

/** The training job on another machine that made the adapter, with every verdict on it. */
function Service({ j }: { j: ProofService }) {
  return (
    <li style={BLOCK}>
      <strong>Training as a job on another machine</strong>: {serviceText(j)}
      <div className="muted small">{`${j.hardware} · ${j.day}`}</div>
      <div className="small">Signed with {signerText(j.signer)}.</div>
      <div className="small">{verdictsText(j)}</div>
      {j.verdicts.length ? (
        <ul className="small" style={{ margin: "4px 0 0", paddingLeft: 20 }}>
          {j.verdicts.map((v) => (
            <li key={v.file}>
              {verdictText(v)} <span className="muted">{v.day}</span>
            </li>
          ))}
        </ul>
      ) : null}
      {/* The job record names machines and data, so it stays at home; a reader has to know what is missing because of it. */}
      <div className="small">The records do not say which training text or which base model the job used.</div>
    </li>
  );
}

/** Everything the records say, and what NEXUS makes of them. Exported for the tests, which read its markup. */
export function ProofReportView({ r }: { r: ProofReport }) {
  const list = { listStyle: "none", margin: 0, padding: 0 };
  return (
    <>
      <p className="small">{proofSummary(r)}</p>
      {r.scores.length ? (
        <>
          <ul style={list}>
            {r.scores.map((s) => (
              <Score key={s.file} s={s} />
            ))}
          </ul>
          {/* SECURITY: a signature says who reported a number, not that the number is right (CWE-345). */}
          <p className="small">Each score was reported by one key. NEXUS checked the signature, not the measurement.</p>
        </>
      ) : null}
      {r.trainings.length ? (
        <ul style={list}>
          {r.trainings.map((t) => (
            <Training key={t.file} t={t} />
          ))}
        </ul>
      ) : null}
      {r.services.length ? (
        <ul style={list}>
          {r.services.map((j) => (
            <Service key={j.file} j={j} />
          ))}
        </ul>
      ) : null}
      {r.notCounted.length ? (
        <div style={BLOCK}>
          <strong className="small">Records that do not count</strong>
          <ul className="small" style={{ margin: "4px 0 0", paddingLeft: 20 }}>
            {r.notCounted.map((n) => (
              <li key={n.file}>
                <code>{n.file}</code>: {notCountedText(n.code)}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {r.unreadable ? <p className="small">{`This version of NEXUS could not show ${r.unreadable} more of the records.`}</p> : null}
      {r.scores.length || r.trainings.length || r.services.length ? (
        <p className="muted small">
          Everybody can make as many keys as they like, so several keys can belong to one person. A key says more when you know whose it is and have put it
          on your list (<code>bench_known_keys</code> in swarm.json).
        </p>
      ) : null}
    </>
  );
}

/**
 * The button "What was measured" and, when it is open, the records in plain words. They are read each time it opens,
 * so an item that was installed in the meantime shows its records.
 *
 * @param cid   manifest CID of a listed or installed package
 * @param title the item's title, for the button's name in a screen reader
 */
export function ShareProof({ cid, title }: { cid: string; title: string }) {
  const bridge = useBridge();
  const [open, setOpen] = useState(false);
  const [report, setReport] = useState<ProofReport | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const load = async () => {
    setProblem(null);
    const r = await bridge.runtime.call<unknown>("shareProof", { cid });
    const p = r.ok ? parseProof(r.data) : null;
    setReport(p);
    if (!p) setProblem(r.ok ? "NEXUS could not read the records of this item." : itemRefusal(r.error));
  };
  const toggle = () => {
    if (!open) void load();
    setOpen(!open);
  };

  return (
    <div>
      <Button size="sm" variant="ghost" aria-expanded={open} onClick={toggle} aria-label={`${open ? "Hide what was measured" : "What was measured"}: ${title}`}>
        {open ? "Hide what was measured" : "What was measured"}
      </Button>
      {open ? (
        <div aria-live="polite">
          {report ? <ProofReportView r={report} /> : problem ? <Callout tone="warn">{problem}</Callout> : <p className="muted small">Reading the records…</p>}
        </div>
      ) : null}
    </div>
  );
}
