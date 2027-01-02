/**
 * File: claude-ui/src/components/TrainingData.tsx
 * Purpose: Memory › Training data (UIX-16): what the runtime keeps to train on. A person sees each row with its licence
 *          and where it came from, takes out everything from one source, and checks a data file before training on it.
 * Inputs: `trainingRows`, `trainingFileCheck`; the person's filters. Outputs: `trainingRowsRemove`.
 * Security:
 *  - Taking rows out is a SENSITIVE_RUNTIME_ACTION: the shell asks in a native dialog and writes it down (NIST AC-3, AU-2).
 *  - Rows are never added by hand here: the runtime only takes rows a check has passed (CAP-125), and this page does not
 *    offer a way around that.
 *  - Row texts are written by models, tools and other computers; they are shown as text only (CWE-79).
 * Dependencies: React, the component kit, lib/trainingRows.ts.
 */

import { useState } from "react";
import { act, asLoad, useBridge } from "../lib/bridge-context";
import { LICENCES } from "../lib/pickers";
import { useAsync } from "../lib/store";
import { DATA_FORMATS, PAGE_ROWS, dataPathProblem, fileReport, guessFormat, readTrainingPage, type TrainingRow } from "../lib/trainingRows";
import { ComboInput } from "./pickers";
import { Badge, Button, Callout, Card, CodeBlock, Dialog, EmptyState, Field, Input, KeyValues, Select, Skeleton, TableWrap, fmtNumber } from "./ui";

/** The rows, their filters and the two dialogs. */
function Rows() {
  const bridge = useBridge();
  const [licence, setLicence] = useState("");
  const [topic, setTopic] = useState("");
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<TrainingRow | null>(null);
  const [leaving, setLeaving] = useState<TrainingRow | null>(null);
  const list = useAsync(
    () => asLoad(bridge.runtime.call<unknown>("trainingRows", { page, ...(licence.trim() ? { license: licence.trim() } : {}), ...(topic.trim() ? { domain: topic.trim() } : {}) })),
    [licence.trim(), topic.trim(), page],
  );
  const got = readTrainingPage(list.data);
  const filtered = Boolean(licence.trim() || topic.trim());
  const topics = [...new Set(got.rows.flatMap((r) => r.tags))].sort().map((value) => ({ value }));
  const alike = leaving ? got.rows.filter((r) => r.source === leaving.source).length : 0;

  const remove = async (row: TrainingRow) => {
    setLeaving(null);
    if ((await act(bridge.runtime.call("trainingRowsRemove", { lineage_or_peer: row.source }), "Rows removed")) !== null) {
      setPage(1);
      list.refresh();
    }
  };

  return (
    <Card
      title="Training data"
      subtitle="Answers that passed a check and are kept so that a model can learn from them. Stored only on this computer."
      actions={
        <>
          <ComboInput aria-label="Licence filter" placeholder="Any licence" value={licence} maxLength={128} style={{ width: 160 }} onChange={(e) => (setLicence(e.target.value), setPage(1))} choices={[{ value: "", label: "Any licence" }, ...LICENCES]} />
          <ComboInput aria-label="Topic filter" placeholder="Any topic" value={topic} maxLength={128} style={{ width: 160 }} onChange={(e) => (setTopic(e.target.value), setPage(1))} choices={[{ value: "", label: "Any topic" }, ...topics]} />
        </>
      }
    >
      {list.loading && !list.data ? (
        <Skeleton lines={4} />
      ) : list.error && !list.data ? (
        <Callout tone="danger" title="Could not load the training data.">{list.error}</Callout>
      ) : got.rows.length === 0 ? (
        <EmptyState icon="memory" title={filtered ? "No matches" : "No training data yet"}>
          {filtered ? "Choose another licence or topic." : "Rows appear when a self-training run has an answer that passed its check. Nothing is added without one."}
        </EmptyState>
      ) : (
        <>
          <TableWrap>
            <table className="table">
              <thead>
                <tr>
                  <th>Answer</th>
                  <th>Topics</th>
                  <th>Licence</th>
                  <th>Where from</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {got.rows.map((r) => (
                  <tr key={r.id}>
                    <td style={{ whiteSpace: "normal" }}>{r.answer.length > 140 ? `${r.answer.slice(0, 140)}…` : r.answer}</td>
                    <td className="small">{r.tags.join(", ")}</td>
                    <td>{r.licence ? <Badge tone="neutral">{r.licence}</Badge> : <Badge tone="warn">Not known</Badge>}</td>
                    <td className="small">{r.origin}</td>
                    <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                      <Button size="sm" variant="ghost" icon="search" label="Show the whole row" onClick={() => setOpen(r)} />
                      <Button size="sm" variant="ghost" icon="trash" label="Remove this source" disabled={!r.source} onClick={() => setLeaving(r)} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
          <div className="row" style={{ marginTop: 10 }}>
            <span className="small muted" style={{ flex: 1 }}>
              {fmtNumber((page - 1) * PAGE_ROWS + 1)} to {fmtNumber((page - 1) * PAGE_ROWS + got.rows.length)} of {fmtNumber(got.matching)}
              {filtered ? ` (${fmtNumber(got.total)} in all)` : ""}
            </span>
            <Button size="sm" disabled={page === 1} onClick={() => setPage(page - 1)}>Back</Button>
            <Button size="sm" disabled={!got.more} onClick={() => setPage(page + 1)}>Next</Button>
          </div>
        </>
      )}
      <Dialog open={open !== null} title="Training row" onClose={() => setOpen(null)} footer={<Button onClick={() => setOpen(null)}>Close</Button>}>
        {open ? (
          <div className="stack">
            <KeyValues items={[["Licence", open.licence || "Not known"], ["Where from", open.origin], ["Sent by", open.peer || "This computer"], ["Row", open.id]]} />
            <Field label="Answer"><CodeBlock code={open.answer} /></Field>
            {open.failed ? <Field label="The answer that failed before"><CodeBlock code={open.failed} /></Field> : null}
          </div>
        ) : null}
      </Dialog>
      <Dialog
        open={leaving !== null}
        title="Remove everything from this source?"
        onClose={() => setLeaving(null)}
        footer={
          <>
            <Button onClick={() => setLeaving(null)}>Keep</Button>
            <Button variant="danger" icon="trash" onClick={() => leaving && void remove(leaving)}>Remove</Button>
          </>
        }
      >
        <p className="small">
          {alike === 1 ? "This row" : `${fmtNumber(alike)} rows on this page`} and any others from the same source leave the training data. This cannot be undone.
        </p>
        <p className="small">A model that has already learned from them does not change.</p>
      </Dialog>
    </Card>
  );
}

/** Reads a data file and says what is in it; nothing is stored or trained. */
function CheckFile() {
  const bridge = useBridge();
  const [path, setPath] = useState("");
  const [format, setFormat] = useState("");
  const [busy, setBusy] = useState(false);
  const [answer, setAnswer] = useState<{ report: ReturnType<typeof fileReport>; error: string } | null>(null);
  const kind = format || guessFormat(path) || DATA_FORMATS[0].value;
  const problem = dataPathProblem(path);

  const check = async () => {
    setBusy(true);
    const r = await bridge.runtime.call<unknown>("trainingFileCheck", { format: kind, member: path.trim().replaceAll("\\", "/") });
    setBusy(false);
    const report = r.ok ? fileReport(r.data) : null;
    setAnswer({ report, error: r.ok ? (report ? "" : "The runtime's answer could not be read.") : r.error });
  };

  return (
    <Card title="Check a data file" subtitle="See whether a file can be used for training, and what is in it. The file is only read. This does not look for personal details: check that yourself.">
      <div className="stack">
        <Field label="File" htmlFor="train-file" hint={path && problem ? problem : "Its name inside the models folder, such as data/train.csv"}>
          <Input id="train-file" value={path} maxLength={512} placeholder="data/train.csv" onChange={(e) => (setPath(e.target.value), setAnswer(null))} />
        </Field>
        <Field label="What is in it" htmlFor="train-kind" hint="Chosen from the file name; change it if it is wrong.">
          <Select id="train-kind" value={kind} onChange={(e) => (setFormat(e.target.value), setAnswer(null))} options={DATA_FORMATS.map((f) => ({ value: f.value, label: f.label ?? f.value }))} />
        </Field>
        <div>
          <Button variant="primary" icon="search" busy={busy} disabled={problem !== null} onClick={() => void check()}>Check the file</Button>
        </div>
        {answer?.error ? <Callout tone="danger" title="This file cannot be used.">{answer.error}</Callout> : null}
        {answer?.report ? (
          <Callout tone={answer.report.problems.length ? "warn" : "ok"} title={`${fmtNumber(answer.report.rows)} rows can be used.`}>
            {answer.report.columns.length ? <p className="small">Columns: {answer.report.columns.join(", ")}</p> : null}
            {answer.report.problems.length ? <ul className="small">{answer.report.problems.map((p, i) => <li key={i}>{p}</li>)}</ul> : null}
          </Callout>
        ) : null}
      </div>
    </Card>
  );
}

/** The Training data tab. */
export function TrainingData() {
  return (
    <div className="stack">
      <Rows />
      <CheckFile />
    </div>
  );
}
