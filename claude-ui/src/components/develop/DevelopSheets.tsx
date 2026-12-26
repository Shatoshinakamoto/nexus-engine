/**
 * File: claude-ui/src/components/develop/DevelopSheets.tsx
 * Purpose: Develop › Quality › Sheets (plan OMS-E8): the `.nxs` sheets of an attached folder as a grid. Inputs can be
 *          edited; calculated columns are read-only and show their formula; picking a formula marks the columns it
 *          reads. Nothing is saved until the person reviews the change and confirms it in the native dialog.
 * Inputs: `workspace.files/read/diff/apply` for the attached folder and `sheets.calc` for the numbers.
 * Outputs: one saved file, only through `workspace.apply` with the hash of the version that was opened.
 * Security: file text renders as React text only (CWE-79). The window never writes by itself: `workspace.apply` shows
 *           the native dialog and refuses a file that changed meanwhile (NIST AC-3, CM-3; CWE-367). Cells store data,
 *           never formulas (the core refuses them, CWE-94).
 */

import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import type { SheetBook, SheetEdit, SheetTable } from "../../bridge/sheets-types";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import type { DevPanelProps } from "../../views/Develop";
import { Badge, Button, Callout, Card, CodeBlock, EmptyState, Input, Skeleton, TableWrap } from "../ui";

interface Open {
  path: string;
  /** The text on disk when it was opened, and its hash (what `workspace.apply` compares with). */
  saved: string;
  sha256: string;
  text: string;
  book: SheetBook;
}

/** Whether column `name` of `sheet` is read by the picked formula (`Runs.Rate`; plain names are constants). */
const isRead = (picked: string[], sheet: string, name: string) => picked.includes(`${sheet}.${name}`);

/**
 * One table of a sheet. `picked` holds the names that the selected formula reads; `edit` applies one change.
 * An input commits on Enter or when it loses focus, and only when its text changed.
 */
export function SheetGrid({ sheet, picked, pick, edit, busy }: { sheet: SheetTable; picked: string[]; pick: (reads: string[], label: string) => void; edit: (e: SheetEdit) => void; busy: boolean }) {
  return (
    <Card
      title={sheet.name}
      actions={
        <Button size="sm" variant="ghost" icon="plus" disabled={busy || !sheet.rows.length || sheet.rowCount > sheet.rows.length} onClick={() => edit({ action: "addRow", sheet: sheet.name, row: sheet.rows.length - 1 })}>
          Add row
        </Button>
      }
    >
      <TableWrap label={`Sheet ${sheet.name}`}>
        <table className="table">
          <thead>
            <tr>
              {sheet.columns.map((c) => (
                <th key={c.name} scope="col" data-read={isRead(picked, sheet.name, c.name) || undefined}>
                  {c.name}
                  {c.unit ? <span className="muted small"> {c.unit}</span> : null}
                  {isRead(picked, sheet.name, c.name) ? <Badge tone="info">read</Badge> : null}
                  {c.formula !== null ? (
                    <div>
                      <Button size="sm" variant="ghost" title="Show what this formula reads" onClick={() => pick(c.reads, `${sheet.name}.${c.name}`)}>
                        <code>{c.formula}</code>
                      </Button>
                    </div>
                  ) : null}
                </th>
              ))}
              <th scope="col">
                <span className="sr-only">Row actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {sheet.rows.map((r, ri) => (
              <tr key={ri}>
                {r.cells.map((cell, ci) => {
                  const col = sheet.columns[ci]!;
                  const name = `${col.name}, row ${ri + 1}`;
                  if (cell.kind === "input")
                    return (
                      <td key={ci}>
                        <Input
                          // The key follows the stored text, so an accepted edit shows it as it was written.
                          key={cell.text ?? ""}
                          aria-label={name}
                          defaultValue={cell.text ?? ""}
                          maxLength={4096}
                          disabled={busy}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") e.currentTarget.blur();
                          }}
                          onBlur={(e) => {
                            const value = e.currentTarget.value.trim();
                            if (value !== (cell.text ?? "")) edit({ action: "setCell", sheet: sheet.name, row: ri, column: col.name, value });
                          }}
                        />
                      </td>
                    );
                  const shown = cell.value ?? "not calculated";
                  return (
                    <td key={ci} aria-readonly="true">
                      {cell.kind === "formula" ? (
                        <Button size="sm" variant="ghost" title={cell.text ?? undefined} onClick={() => pick(cell.reads, `${sheet.name}: ${cell.text ?? name}`)}>
                          {shown}
                        </Button>
                      ) : (
                        <span className={cell.value === null ? "muted" : undefined}>{shown}</span>
                      )}
                    </td>
                  );
                })}
                <td>
                  <Button size="sm" variant="ghost" icon="trash" label={`Remove row ${ri + 1}`} disabled={busy || sheet.rowCount < 2} onClick={() => edit({ action: "removeRow", sheet: sheet.name, row: ri })} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableWrap>
      {sheet.rowCount > sheet.rows.length ? (
        <p className="muted small">
          The first {sheet.rows.length} of {sheet.rowCount} rows.
        </p>
      ) : null}
    </Card>
  );
}

export default function DevelopSheets({ workspaceId }: DevPanelProps & { workspaceId: string }) {
  const bridge = useBridge();
  const [files, setFiles] = useState<string[] | null>(null);
  const [open, setOpen] = useState<Open | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  /** Counts refused edits: a new key draws the grid again, so the field shows the stored text. */
  const [refused, setRefused] = useState(0);
  const [picked, setPicked] = useState<{ label: string; reads: string[] } | null>(null);
  const [review, setReview] = useState<string | null>(null);
  // Answers of a folder or file that is no longer shown are dropped.
  const turn = useRef(0);

  useEffect(() => {
    const mine = ++turn.current;
    setFiles(null);
    setOpen(null);
    setError("");
    if (!workspaceId) return;
    void bridge.workspace.files(workspaceId).then((r) => {
      if (mine !== turn.current) return;
      if (r.ok) setFiles(r.files.map((f) => f.path).filter((p) => p.toLowerCase().endsWith(".nxs")));
      else setError(r.error);
    });
  }, [bridge, workspaceId]);

  const load = useCallback(
    async (path: string) => {
      const mine = ++turn.current;
      setBusy(true);
      setPicked(null);
      setReview(null);
      const file = await bridge.workspace.read(workspaceId, path);
      const calc = file.ok ? await bridge.sheets.calc(file.text) : file;
      if (mine !== turn.current) return;
      setBusy(false);
      if (!file.ok || !calc.ok) {
        setOpen(null);
        setError(calc.ok ? "" : calc.error);
        return;
      }
      setError("");
      setOpen({ path, saved: file.text, sha256: file.sha256, text: file.text, book: calc.book });
    },
    [bridge, workspaceId],
  );

  const edit = async (e: SheetEdit) => {
    if (!open) return;
    const mine = turn.current;
    setBusy(true);
    const r = await bridge.sheets.calc(open.text, e);
    if (mine !== turn.current) return;
    setBusy(false);
    setReview(null);
    if (r.ok) setOpen({ ...open, text: r.text, book: r.book });
    else {
      setRefused((n) => n + 1);
      toast("danger", "Sheet", r.error);
    }
  };

  const showChange = async () => {
    if (!open) return;
    const r = await bridge.workspace.diff(workspaceId, open.path, open.text);
    if (r.ok) setReview(r.diff);
    else toast("danger", "Sheet", r.error);
  };

  const save = async () => {
    if (!open) return;
    setBusy(true);
    // SECURITY: the native dialog shows the change again, and the hash refuses a file that changed meanwhile.
    const r = await bridge.workspace.apply(workspaceId, open.path, open.text, open.sha256);
    setBusy(false);
    if (!r.ok) {
      toast("danger", "Sheet", r.error);
      return;
    }
    setReview(null);
    setOpen({ ...open, saved: open.text, sha256: r.sha256 });
    toast("ok", "Sheet", `Saved ${open.path}.`);
  };

  if (error && !files) return <Callout tone="danger">{error}</Callout>;
  if (!files) return workspaceId ? <Skeleton lines={4} /> : <EmptyState icon="folder" title="Attach the project's folder" />;
  if (!files.length)
    return (
      <EmptyState icon="book" title="No sheets in this folder">
        A sheet is a text file that ends in .nxs. Benchmark and test runs write one with their results.
      </EmptyState>
    );
  const changed = !!open && open.text !== open.saved;
  return (
    <div className="stack" aria-label="Sheets">
      <div className="row">
        <label className="small muted" htmlFor="sheet-file">
          Sheet
        </label>
        <select id="sheet-file" className="input" value={open?.path ?? ""} disabled={busy || changed} onChange={(e) => void load(e.target.value)}>
          <option value="" disabled>
            Pick a sheet
          </option>
          {files.map((f) => (
            <option key={f} value={f}>
              {f}
            </option>
          ))}
        </select>
        {changed ? (
          <>
            <Button size="sm" disabled={busy} onClick={() => void showChange()}>
              Review change
            </Button>
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => void load(open.path)}>
              Discard
            </Button>
          </>
        ) : null}
      </div>
      {error ? <Callout tone="danger">{error}</Callout> : null}
      {review !== null ? (
        <Card title="Your change">
          <CodeBlock code={review} />
          <Button size="sm" variant="primary" busy={busy} onClick={() => void save()}>
            Save
          </Button>
        </Card>
      ) : null}
      {open?.book.diagnostics.length ? (
        <Callout tone="warn" title={open.book.diagnostics.length === 1 ? "1 problem." : `${open.book.diagnostics.length} problems.`}>
          <ul>
            {open.book.diagnostics.slice(0, 20).map((d, i) => (
              <li key={i}>
                Line {d.line}: {d.message}
                {d.help ? ` (${d.help})` : ""}
              </li>
            ))}
          </ul>
        </Callout>
      ) : null}
      {picked ? (
        <Callout title={`${picked.label} reads:`}>
          {picked.reads.length ? picked.reads.join(", ") : "nothing else"}{" "}
          <Button size="sm" variant="ghost" onClick={() => setPicked(null)}>
            Clear
          </Button>
        </Callout>
      ) : null}
      {open?.book.consts.length ? (
        <Card title="Constants">
          <dl className="dev-envlist small">
            {open.book.consts.map((c) => (
              <Fragment key={c.name}>
                <dt>
                  {c.name} {picked?.reads.includes(c.name) ? <Badge tone="info">read</Badge> : null}
                </dt>
                <dd>
                  {c.value ?? "not calculated"} {c.reads.length ? <code>{c.formula}</code> : null}
                </dd>
              </Fragment>
            ))}
          </dl>
        </Card>
      ) : null}
      {open?.book.sheets.map((s) => <SheetGrid key={`${refused}:${s.name}`} sheet={s} picked={picked?.reads ?? []} pick={(reads, label) => setPicked({ reads, label })} edit={(e) => void edit(e)} busy={busy} />)}
    </div>
  );
}
