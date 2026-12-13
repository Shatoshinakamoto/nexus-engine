/**
 * File: claude-ui/src/components/develop/DevelopExplain.tsx
 * Purpose: Develop › Plan · Todos · Goals · Roadmap › "Explain the changes" (NTI-108). The person picks the attached
 *          project folder and, optionally, a commit range (`main..HEAD`, `HEAD~3`); the shell (claude-rust
 *          core/src/explain_diff.rs over nexus_codescan::explain) returns the explain outline: every changed function
 *          or type marked checked (a test names it), reached (a checked one uses it), assumed (only explained) or
 *          unexplained (review these first), files in reading order (callees first). Each row can show its code and
 *          the test that names it, read from the attached folder.
 * Inputs: the attached workspaces, the range text. Outputs: one `explain` action as the person; workspace.read calls
 *          for the code and test snippets. Nothing is written.
 * Security: read only. The shell checks the range (no options, CWE-88) and starts git only when the folder's
 *          .git/config passes an allow-list of keys that never start programs (CWE-94); otherwise it refuses and
 *          says how to make a patch by hand. Snippets come from the capped inside-the-folder workspace.read
 *          (CWE-22/59, CWE-400), are cut at 120 lines, and hidden/bidi characters are shown as a visible mark
 *          (previewText, CWE-451). Every text is rendered as plain React text (CWE-79). A model can ask for an
 *          outline only inside the project's Bypass permissions window (shell rule, develop_bridge.rs).
 *          "Prove the marks" (NTI-108, core/src/explain_prove.rs) is the one part that runs anything: the person's
 *          own test command, once per checked/reached function with a panic! put first in its body, after the
 *          native dialog shows the full command, folder, commits and run count. Only the person can start it (the
 *          shell refuses a model even in Bypass), the folder must be clean and at HEAD, every file is restored, the
 *          tests get only the allow-listed environment (CWE-526), and the desktop caps a run at 60 mutants.
 * Dependencies: React; the shared ui components; lib/develop (marks, summary, snippet helpers); lib/mention
 *          (previewText).
 */

import { useState } from "react";
import type { ExplainMark, ExplainOutline, ExplainSymbol, ProveReport } from "../../bridge/develop-types";
import { EXPLAIN_MARKS, EXPLAIN_SNIPPET_LINES, PROVE_MAX_PATHS, explainCounts, explainSummary, parseProvePaths, proveSummary, snippet, testLine, testRef } from "../../lib/develop";
import { previewText } from "../../lib/mention";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { Badge, Button, Card, Input } from "../ui";
import { WorkspacePicker } from "./DevelopChecks";
import type { DevPanelProps } from "../../views/Develop";

/** Badge colour per mark: unexplained is the one to read first. */
export const MARK_TONE: Record<ExplainMark, "ok" | "info" | "warn" | "danger"> = { checked: "ok", reached: "info", assumed: "warn", unexplained: "danger" };

/** Most characters one snippet shows after the line cut (CWE-400). */
const SNIPPET_CHARS = 16_000;

export default function DevelopExplain(props: DevPanelProps) {
  const bridge = useBridge();
  const [ws, setWs] = useState(props.workspaces[0]?.id ?? "");
  const [range, setRange] = useState("");
  const [busy, setBusy] = useState(false);
  const [outline, setOutline] = useState<ExplainOutline | null>(null);
  const [untracked, setUntracked] = useState(false);
  const [error, setError] = useState("");
  /** The range the shown outline was made from: prove uses exactly that one. */
  const [shownRange, setShownRange] = useState("");
  const wsId = ws || props.workspaces[0]?.id || "";

  /** Asks the shell for the outline once, as the person. */
  const run = async () => {
    setBusy(true);
    setError("");
    const r = await bridge.develop.act("explain", { workspaceId: wsId, projectId: props.projectId, range: range.trim() || null });
    setBusy(false);
    if (!r.ok) {
      setOutline(null);
      setError(r.error);
      return toast("danger", "Explain failed", r.error);
    }
    setOutline(r.explain ?? null);
    setShownRange(range.trim());
    setUntracked(r.untrackedHint === true);
  };

  return (
    <Card title="Explain the changes" subtitle="Where to look first in a large change: each changed function marked by how tests and words cover it. Read only; nothing runs but git.">
      <div className="stack">
        <WorkspacePicker props={props} value={wsId} onChange={setWs} />
        <div className="row small">
          <label className="row">
            Commits
            <Input aria-label="Commit range" placeholder="uncommitted changes, or main..HEAD" value={range} maxLength={210} onChange={(e) => setRange(e.target.value)} />
          </label>
          <Button size="sm" icon="search" busy={busy} disabled={!wsId} onClick={() => void run()}>
            Explain
          </Button>
        </div>
        {error ? (
          <p className="small muted" role="status">
            {error}
          </p>
        ) : null}
        {outline ? <ExplainResult outline={outline} untracked={untracked} wsId={wsId} read={(w, p) => bridge.workspace.read(w, p)} /> : null}
        {outline ? <ProveForm wsId={wsId} projectId={props.projectId} range={shownRange} /> : null}
      </div>
    </Card>
  );
}

/** Reads one file of the attached folder (bridge.workspace.read). */
type ReadFn = (wsId: string, path: string) => Promise<{ ok: true; text: string } | { ok: false; error: string }>;

/** The outline: legend with counts, files in reading order with one table each, other files (plain text only). */
export function ExplainResult({ outline, untracked, wsId, read }: { outline: ExplainOutline; untracked: boolean; wsId: string; read: ReadFn }) {
  const counts = explainCounts(outline);
  const [onlyOpen, setOnlyOpen] = useState(false);
  const shown = (s: ExplainSymbol) => !onlyOpen || s.mark === "assumed" || s.mark === "unexplained";
  const nameOf = new Map(outline.symbols.map((s) => [s.handle, s.name]));
  return (
    <div className="stack" aria-live="polite">
      <p className="small">{explainSummary(outline)}</p>
      <ul className="dev-explain-legend small" aria-label="Marks">
        {EXPLAIN_MARKS.map((m) => (
          <li key={m.mark}>
            <Badge tone={MARK_TONE[m.mark]}>{`${m.label} ${counts[m.mark].symbols}`}</Badge> <span className="muted">{m.meaning}</span>
          </li>
        ))}
      </ul>
      {outline.cut ? <Badge tone="warn">{`Outline cut: ${outline.cut} file(s) or symbol(s) over the limits were not marked (listed below)`}</Badge> : null}
      {untracked ? <p className="small muted">New files git does not track yet are not in this outline (git add -N FILE adds them).</p> : null}
      {outline.symbols.length ? (
        <label className="row small">
          <input type="checkbox" checked={onlyOpen} onChange={(e) => setOnlyOpen(e.target.checked)} />
          Only assumed and unexplained
        </label>
      ) : null}
      {outline.order.map((file) => {
        const rows = outline.symbols.filter((s) => s.path === file && shown(s));
        if (!rows.length) return null;
        return (
          <section key={file} className="stack" aria-label={`Changes in ${file}`}>
            <h4>
              <code>{file}</code>
            </h4>
            <table className="dev-explain-table small">
              <thead>
                <tr>
                  <th scope="col">Mark</th>
                  <th scope="col">Symbol</th>
                  <th scope="col">Changed lines</th>
                  <th scope="col">Uses</th>
                  <th scope="col">Named by test</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((s) => (
                  <ExplainRow key={s.handle} s={s} nameOf={nameOf} wsId={wsId} read={read} />
                ))}
              </tbody>
            </table>
          </section>
        );
      })}
      {outline.other_files.length ? (
        <details>
          <summary className="small">Other changed files ({outline.other_files.length})</summary>
          <ul className="small">
            {outline.other_files.map((f) => (
              <li key={`${f.path}\n${f.kind}`}>
                <code>{f.path}</code> <span className="muted">{`${f.kind}${f.lines ? `, ${f.lines} line(s)` : ""}`}</span>
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </div>
  );
}

/** One symbol row; "Code" and each test open a snippet read from the attached folder under the row. */
function ExplainRow({ s, nameOf, wsId, read }: { s: ExplainSymbol; nameOf: Map<string, string>; wsId: string; read: ReadFn }) {
  const [open, setOpen] = useState<{ title: string; text: string; cut: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const uses = s.uses.slice(0, 5).map((h) => nameOf.get(h) ?? h);

  /** Reads `path` and keeps lines around `line(text)`; hidden characters are made visible (previewText). */
  const show = async (title: string, path: string, at: (text: string) => [number, number]) => {
    if (open?.title === title) return setOpen(null);
    setBusy(true);
    const r = await read(wsId, path);
    setBusy(false);
    if (!r.ok) return setOpen({ title, text: r.error, cut: false });
    const [a, b] = at(r.text);
    const sn = snippet(r.text, a, b);
    const safe = previewText(sn.text, EXPLAIN_SNIPPET_LINES, SNIPPET_CHARS);
    setOpen({ title, text: safe.text, cut: sn.cut || safe.cut });
  };

  return (
    <>
      <tr>
        <td>
          <Badge tone={MARK_TONE[s.mark]}>{s.mark}</Badge>
        </td>
        <td>
          <code>{s.handle.slice(s.path.length + 1) || s.name}</code> <span className="muted">{`${s.kind}, L${s.start}-${s.end}`}</span>{" "}
          <Button size="sm" variant="ghost" busy={busy} aria-label={`Show the code of ${s.name}`} onClick={() => void show(`Code of ${s.name}`, s.path, () => [s.start, s.end])}>
            Code
          </Button>
        </td>
        <td>{s.lines}</td>
        <td>{uses.join(", ")}</td>
        <td>
          {s.tests.map((t) => {
            const ref = testRef(t);
            return (
              <Button key={t} size="sm" variant="ghost" aria-label={`Show the test ${t}`} onClick={() => void show(`Test ${t}`, ref.path, (text) => {
                const l = testLine(text, ref.name);
                return [Math.max(1, l - 2), l + 30];
              })}>
                {ref.name ?? ref.path}
              </Button>
            );
          })}
        </td>
      </tr>
      {open ? (
        <tr>
          <td colSpan={5}>
            <figure className="dev-explain-snippet">
              <figcaption className="small muted">{`${open.title}${open.cut ? " (cut)" : ""}; from the folder as it is now`}</figcaption>
              <pre aria-label={open.title} tabIndex={0}>
                {open.text}
              </pre>
            </figure>
          </td>
        </tr>
      ) : null}
    </>
  );
}

/**
 * "Prove the marks" (NTI-108): asks the shell to run the person's test command once per checked or reached function
 * with that function broken, so a mark is only trusted when a test really fails without it. The shell shows the
 * native dialog first; this form only collects the command, optional folders and the sample size.
 */
function ProveForm({ wsId, projectId, range }: { wsId: string; projectId: string; range: string }) {
  const bridge = useBridge();
  const [test, setTest] = useState("");
  const [paths, setPaths] = useState("");
  const [sample, setSample] = useState("5");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [report, setReport] = useState<ProveReport | null>(null);
  if (!range) {
    return <p className="small muted">To prove the marks with your tests, explain a commit range that ends at HEAD (such as main..HEAD) and commit your edits first.</p>;
  }

  /** Checks the form, then sends one explainProve action as the person. */
  const prove = async () => {
    const list = parseProvePaths(paths);
    const n = Number(sample);
    if (!list) return setError(`At most ${PROVE_MAX_PATHS} folders inside the project, separated by commas.`);
    if (!Number.isInteger(n) || n < 0 || n > 20) return setError("Sample is a number from 0 to 20.");
    if (!test.trim()) return setError("Type your test command, such as cargo test -p my-crate.");
    setBusy(true);
    setError("");
    const r = await bridge.develop.act("explainProve", { workspaceId: wsId, projectId, range, test: test.trim(), paths: list, sample: n });
    setBusy(false);
    if (!r.ok) {
      setReport(null);
      return setError(r.error);
    }
    if (r.prove) setReport(r.prove);
  };

  return (
    <details className="stack">
      <summary className="small">Prove the marks with your tests</summary>
      <p className="small muted">{`Runs your test command once per checked or reached function in ${range}, with that function made to panic, then puts the file back. A mark is proved when a test fails. You confirm the exact command first.`}</p>
      <label className="row small">
        Test command
        <Input aria-label="Test command" placeholder="cargo test -p my-crate" value={test} maxLength={2000} onChange={(e) => setTest(e.target.value)} />
      </label>
      <label className="row small">
        Only under
        <Input aria-label="Only under these folders" placeholder="every changed Rust file, or crates/my-crate" value={paths} maxLength={2000} onChange={(e) => setPaths(e.target.value)} />
      </label>
      <label className="row small">
        Also try other functions
        <Input aria-label="Sample of other functions" type="number" min={0} max={20} value={sample} onChange={(e) => setSample(e.target.value)} />
      </label>
      <div className="row">
        <Button size="sm" icon="play" busy={busy} disabled={!wsId || !test.trim()} onClick={() => void prove()}>
          Prove the marks
        </Button>
      </div>
      {error ? (
        <p className="small muted" role="status">
          {error}
        </p>
      ) : null}
      {report ? <ProveResult report={report} /> : null}
    </details>
  );
}

/** A prove report: the summary line, caught/run per mark and the functions no test caught (plain text only). */
export function ProveResult({ report }: { report: ProveReport }) {
  const missed = report.mutants.filter((m) => m.result !== "caught");
  return (
    <div className="stack" aria-live="polite">
      <p className="small">{proveSummary(report)}</p>
      <ul className="dev-explain-legend small" aria-label="Caught per mark">
        {report.by_mark.map((m) => (
          <li key={m.mark}>
            <Badge tone={MARK_TONE[m.mark]}>{m.mark}</Badge> <span>{`${m.caught} of ${m.run} caught`}</span>
          </li>
        ))}
      </ul>
      {missed.length ? (
        <details open>
          <summary className="small">{`Not caught (${missed.length})`}</summary>
          <ul className="small">
            {missed.map((m) => (
              <li key={m.handle}>
                <code>{m.handle}</code> <span className="muted">{`${m.mark}, ${m.result}`}</span>
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </div>
  );
}
