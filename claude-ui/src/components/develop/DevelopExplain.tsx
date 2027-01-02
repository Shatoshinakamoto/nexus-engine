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
 *          NTI-135 (owner review NTI-PC-53: explain the change to a person): the card also shows the change itself
 *          (each file's git-style diff, and each function's hunks under its row) and, on the person's request, plain-
 *          English summaries by a model they pick (explainSummarize: the shell asks in a native dialog before any
 *          code is sent, and drops sentences naming things the change does not contain). Diff lines and summaries
 *          are plain React text (CWE-79), long diffs are cut for display (CWE-400).
 * Dependencies: React; the shared ui components; lib/develop (marks, summary, snippet helpers); lib/mention
 *          (previewText).
 */

import { useState } from "react";
import type { ExplainChanges, ExplainFileDiff, ExplainMark, ExplainOutline, ExplainSummary, ExplainSymbol, MergeRisk, MergeRiskLevel, ProveReport } from "../../bridge/develop-types";
import { EXPLAIN_MARKS, EXPLAIN_SNIPPET_LINES, PROVE_MAX_PATHS, changeWord, diffLineKind, explainCounts, hunksIn, explainSummary, parseProvePaths, proveSummary, snippet, testLine, testRef } from "../../lib/develop";
import { previewText } from "../../lib/mention";
import { useBridge } from "../../lib/bridge-context";
import { toast, useApp } from "../../lib/store";
import { Badge, Button, Card, Input } from "../ui";
import { ModelPicker, useLocalModelSpecs } from "../ModelPicker";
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
  /** The range the shown outline was made from: prove and summaries use exactly that one. */
  const [shownRange, setShownRange] = useState("");
  const [changes, setChanges] = useState<ExplainChanges | null>(null);
  const [summary, setSummary] = useState<ExplainSummary | null>(null);
  const [risk, setRisk] = useState<MergeRisk | null>(null);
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
    setChanges(r.changes ?? null);
    setRisk(r.risk ?? null);
    setSummary(null);
    setShownRange(range.trim());
    setUntracked(r.untrackedHint === true);
  };

  return (
    <Card title="Explain the changes" subtitle="What changed and where to look first: the change itself, each changed function marked by how tests cover it, and plain-English summaries on request. Read only; nothing runs but git.">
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
        {outline ? <SummarizeForm wsId={wsId} projectId={props.projectId} range={shownRange} onDone={setSummary} /> : null}
        {outline && risk ? <MergeRiskNote risk={risk} /> : null}
        {outline ? <ExplainResult outline={outline} untracked={untracked} wsId={wsId} read={(w, p) => bridge.workspace.read(w, p)} changes={changes} summary={summary} /> : null}
        {outline ? <ProveForm wsId={wsId} projectId={props.projectId} range={shownRange} /> : null}
      </div>
    </Card>
  );
}

/** Badge colour per risk level. "low" stays neutral: no rule matched, which is not the same as safe. */
const RISK_TONE: Record<MergeRiskLevel, "neutral" | "warn" | "danger"> = { low: "neutral", medium: "warn", high: "danger" };

/**
 * NTI-165 (video row VID-10): what makes this change risky to merge, worked out by fixed rules in the shell
 * (nexus_codescan::merge_risk), no model asked. Security: paths are plain React text with hidden characters shown
 * (CWE-79, CWE-451); the note holds no line of the change (CWE-532).
 */
export function MergeRiskNote({ risk }: { risk: MergeRisk }) {
  return (
    <section className="stack" aria-label="Merge risk">
      <div className="row small">
        <strong>Merge risk</strong>
        <Badge tone={RISK_TONE[risk.level]}>{risk.level}</Badge>
        <span className="muted">Fixed rules, no model. It does not replace a review.</span>
      </div>
      {risk.signals.length ? (
        <ul className="small">
          {risk.signals.map((s) => (
            <li key={s.rule}>
              <Badge tone={RISK_TONE[s.level]}>{s.level}</Badge> {s.why}{" "}
              {s.places.map((p, i) => (
                <code key={`${i}\n${p}`}>{`${previewText(p).text} `}</code>
              ))}
              {s.more ? <span className="muted">{`and ${s.more} more`}</span> : null}
            </li>
          ))}
        </ul>
      ) : (
        <p className="small muted">No rule matched. That is not a proof that the change is safe.</p>
      )}
    </section>
  );
}

/** Reads one file of the attached folder (bridge.workspace.read). */
type ReadFn = (wsId: string, path: string) => Promise<{ ok: true; text: string } | { ok: false; error: string }>;

/** The outline: legend with counts, files in reading order with one table each, other files (plain text only). */
export function ExplainResult({
  outline,
  untracked,
  wsId,
  read,
  changes = null,
  summary = null,
}: {
  outline: ExplainOutline;
  untracked: boolean;
  wsId: string;
  read: ReadFn;
  changes?: ExplainChanges | null;
  summary?: ExplainSummary | null;
}) {
  const counts = explainCounts(outline);
  const diffOf = new Map((changes?.files ?? []).map((f) => [f.path, f]));
  const fileSum = new Map((summary?.files ?? []).map((f) => [f.path, f]));
  const symSum = new Map((summary?.files ?? []).flatMap((f) => f.symbols.map((x) => [x.handle, x.text] as const)));
  const [onlyOpen, setOnlyOpen] = useState(false);
  const shown = (s: ExplainSymbol) => !onlyOpen || s.mark === "assumed" || s.mark === "unexplained";
  const nameOf = new Map(outline.symbols.map((s) => [s.handle, s.name]));
  return (
    <div className="stack" aria-live="polite">
      {summary ? <SummaryBlock summary={summary} /> : null}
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
              {diffOf.get(file) ? <span className="muted small">{` +${diffOf.get(file)?.added ?? 0} −${diffOf.get(file)?.removed ?? 0}`}</span> : null}
            </h4>
            {fileSum.get(file)?.text ? <p className="small">{fileSum.get(file)?.text}</p> : null}
            {diffOf.get(file) ? <FileChange f={diffOf.get(file) as ExplainFileDiff} /> : null}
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
                  <ExplainRow key={s.handle} s={s} nameOf={nameOf} wsId={wsId} read={read} diff={diffOf.get(s.path)?.text ?? ""} said={symSum.get(s.handle) ?? ""} />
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
                {fileSum.get(f.path)?.text ? <p className="small">{fileSum.get(f.path)?.text}</p> : null}
                {diffOf.get(f.path) ? <FileChange f={diffOf.get(f.path) as ExplainFileDiff} /> : null}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </div>
  );
}

/** One symbol row; "Code" and each test open a snippet read from the attached folder under the row. */
function ExplainRow({ s, nameOf, wsId, read, diff = "", said = "" }: { s: ExplainSymbol; nameOf: Map<string, string>; wsId: string; read: ReadFn; diff?: string; said?: string }) {
  const [open, setOpen] = useState<{ title: string; text: string; cut: boolean } | null>(null);
  const [showHunks, setShowHunks] = useState(false);
  const hunks = diff ? hunksIn(diff, s.start, s.end) : "";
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
          {hunks ? (
            <Button size="sm" variant="ghost" aria-pressed={showHunks} aria-label={`Show the change in ${s.name}`} onClick={() => setShowHunks(!showHunks)}>
              Change
            </Button>
          ) : null}
          <div className="small muted">{said ? `${changeWord(s)}: ${said}` : changeWord(s)}</div>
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
      {showHunks && hunks ? (
        <tr>
          <td colSpan={5}>
            <DiffBlock text={hunks} label={`What changed in ${s.name}`} />
          </td>
        </tr>
      ) : null}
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

/** Most diff lines one block shows (CWE-400); the rest is counted. */
const DIFF_LINES = 400;

/** A diff shown as git does: added lines green, removed red, hunk headers dim. Plain text only (CWE-79). */
export function DiffBlock({ text, label }: { text: string; label: string }) {
  const lines = text.split("\n").filter((l, i, a) => l !== "" || i < a.length - 1);
  const shown = lines.slice(0, DIFF_LINES);
  return (
    <figure className="dev-explain-snippet">
      <figcaption className="small muted">{lines.length > DIFF_LINES ? `${label} (first ${DIFF_LINES} of ${lines.length} lines)` : label}</figcaption>
      <pre aria-label={label} tabIndex={0} className="dev-diff">
        {shown.map((l, i) => (
          <span key={i} className={`dev-diff-${diffLineKind(l)}`}>
            {`${l}\n`}
          </span>
        ))}
      </pre>
    </figure>
  );
}

/** One file's change behind a "Show the change" toggle. */
function FileChange({ f }: { f: ExplainFileDiff }) {
  return (
    <details>
      <summary className="small">{`Show the change (${f.status}, +${f.added} −${f.removed})`}</summary>
      {f.text ? <DiffBlock text={f.text} label={`Change in ${f.path}`} /> : <p className="small muted">{f.status === "binary" ? "Binary file: no text to show." : "Too large to show here; nexus explain prints it in a terminal."}</p>}
      {f.cut && f.text ? <p className="small muted">This change is longer than the view shows.</p> : null}
    </details>
  );
}

/** The plain-English summary of the whole change, with who wrote it and what was left out. */
export function SummaryBlock({ summary }: { summary: ExplainSummary }) {
  return (
    <section className="stack" aria-label="What changed">
      <h4>What changed</h4>
      {summary.overall ? <p>{summary.overall}</p> : <p className="small muted">The model gave no summary of the whole change; see each file below.</p>}
      <p className="small muted">{`Written by ${summary.generated}. Check it against the change below.`}</p>
      {summary.dropped ? (
        <details>
          <summary className="small muted">{`${summary.dropped} sentence(s) were left out because they named something the change does not contain or said a changed part did not change.`}</summary>
          <ul className="small muted">
            {summary.dropped_text.map((t, i) => (
              <li key={i}>{t}</li>
            ))}
          </ul>
        </details>
      ) : null}
      {summary.not_summarized.length ? <p className="small muted">{`Not summarized: ${summary.not_summarized.map(([p, why]) => `${p} (${why})`).join(", ")}`}</p> : null}
    </section>
  );
}

/**
 * "Summarize" (NTI-135): asks the shell for plain-English summaries written by a model the person picks. The
 * shell shows a native dialog naming the model and how much code is sent before anything leaves the folder.
 */
function SummarizeForm({ wsId, projectId, range, onDone }: { wsId: string; projectId: string; range: string; onDone: (s: ExplainSummary) => void }) {
  const bridge = useBridge();
  const { specs: modelSpecs } = useLocalModelSpecs();
  const defaultModel = useApp((st) => st.config?.chat.defaultModel) ?? "";
  const [model, setModel] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pick = model.trim() || defaultModel;

  const go = async () => {
    setBusy(true);
    setError("");
    const r = await bridge.develop.act("explainSummarize", { workspaceId: wsId, projectId, range: range || null, model: pick });
    setBusy(false);
    if (!r.ok) return setError(r.error);
    if (r.summary) onDone(r.summary);
  };

  return (
    <div className="row small">
      <label className="row">
        Model
        <ModelPicker
          ariaLabel="Model for the summaries"
          value={model}
          onChange={(v) => setModel(v.slice(0, 256))}
          specs={modelSpecs}
          allowEmpty
          emptyLabel={defaultModel ? `Default (${defaultModel})` : "Default model"}
          placeholder={defaultModel || "a model name"}
        />
      </label>
      <Button size="sm" icon="sparkles" busy={busy} disabled={!wsId || !pick} onClick={() => void go()}>
        Summarize in plain English
      </Button>
      <span className="muted">One call per changed file; you confirm before any code is sent.</span>
      {error ? (
        <span className="muted" role="status">
          {error}
        </span>
      ) : null}
    </div>
  );
}
