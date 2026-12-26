/**
 * File: claude-ui/src/components/develop/DevelopChanges.tsx
 * Purpose: The task card under a Develop answer that proposed file changes (plan DEV-19, like Codex task cards):
 *          each file as a diff against the attached folder with Keep / Discard, Undo after Keep, and "Run checks"
 *          for the checks linked to the chat's board items, so an item can only reach done with passing checks.
 * Inputs: the proposed changes (lib/fileChanges, from untrusted model text), the attached workspace, the board.
 * Outputs: saved files through bridge.workspace.apply; check runs through the board action checkRun.
 * Security: every save is the shell's workspace.apply: path re-checked inside the folder (CWE-22), refused when the
 *           file changed after the diff was shown (expected SHA-256, CWE-367), and asked in a native dialog that shows
 *           the diff. Undo saves the text read before Keep, under the same rules. Diffs render as plain text (CWE-79).
 *           Check runs need the person's approval of the exact command (board rule); this card only starts them.
 *           Notes on diff lines (SHP-6) go to the chat's review, see ReviewNotes.tsx.
 * Dependencies: lib/fileChanges, bridge workspace and develop actions, ui components.
 */

import { useEffect, useState } from "react";
import type { DevBoard } from "../../bridge/develop-types";
import type { WorkspaceDiff } from "../../bridge/types";
import { linkedCheckIds, type FileChange } from "../../lib/fileChanges";
import { toast } from "../../lib/store";
import { useBridge } from "../../lib/bridge-context";
import { Badge, Button } from "../ui";
import { NotedDiff } from "./ReviewNotes";

type Status = "review" | "kept" | "discarded" | "undone" | "error";

interface Row {
  change: FileChange;
  diff: (WorkspaceDiff & { ok: true }) | null;
  error: string | null;
  status: Status;
  /** The file's text before Keep (null for a new file), for Undo. */
  before: string | null;
  /** The SHA-256 after Keep, for Undo's version check. */
  keptSha: string | null;
}

/**
 * The changes card.
 * @param props.changes proposed files; props.workspaceId the attached folder; props.threadId the chat;
 *        props.board the board (linked checks); props.act board actions (checkRun).
 */
export function ChangesCard(props: {
  changes: FileChange[];
  skipped: string[];
  workspaceId: string;
  threadId: string;
  board: DevBoard;
  act(action: "checkRun", payload: Record<string, unknown>): Promise<unknown>;
  /** SHP-6: a note was added to the chat's review. */
  onNote?: () => void;
}) {
  const bridge = useBridge();
  const [rows, setRows] = useState<Row[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const key = props.changes
    .map((c) => `${c.path}:${c.content.length}`)
    .join("|");

  // Diffs against the folder as it is now (shown before anything is written).
  useEffect(() => {
    let live = true;
    void (async () => {
      const out: Row[] = [];
      for (const change of props.changes) {
        const d = await bridge.workspace.diff(
          props.workspaceId,
          change.path,
          change.content,
        );
        out.push({
          change,
          diff: d.ok ? d : null,
          error: d.ok ? null : d.error,
          status: d.ok ? "review" : "error",
          before: null,
          keptSha: null,
        });
      }
      if (live) setRows(out);
    })();
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, props.workspaceId]);

  const set = (path: string, patch: Partial<Row>) =>
    setRows((rs) =>
      rs.map((r) => (r.change.path === path ? { ...r, ...patch } : r)),
    );

  const keep = async (r: Row) => {
    if (!r.diff) return;
    setBusy(r.change.path);
    // The text before the change, kept in memory for Undo (a new file has none).
    const cur = r.diff.isNew
      ? null
      : await bridge.workspace.read(props.workspaceId, r.change.path);
    const res = await bridge.workspace.apply(
      props.workspaceId,
      r.change.path,
      r.change.content,
      r.diff.sha256,
    );
    setBusy(null);
    if (!res.ok) {
      if (res.code !== "E_DECLINED") toast("info", "Not saved", res.error);
      return;
    }
    set(r.change.path, {
      status: "kept",
      before: cur && cur.ok ? cur.text : null,
      keptSha: res.sha256,
    });
  };

  const undo = async (r: Row) => {
    if (r.before === null) return;
    setBusy(r.change.path);
    const res = await bridge.workspace.apply(
      props.workspaceId,
      r.change.path,
      r.before,
      r.keptSha,
    );
    setBusy(null);
    if (!res.ok) {
      if (res.code !== "E_DECLINED") toast("info", "Not undone", res.error);
      return;
    }
    set(r.change.path, { status: "undone" });
  };

  // SHP-6: notes on lines; they are collected above the message box (ReviewTray).
  const addNote = async (n: Record<string, unknown>) => {
    const x = await bridge.develop.act("reviewAdd", { workspaceId: props.workspaceId, threadId: props.threadId, ...n });
    if (!x.ok) toast("danger", "Review note", x.error);
    else props.onNote?.();
    return x.ok;
  };

  const checkIds = linkedCheckIds(props.board, props.threadId);
  const checks = props.board.checks.filter((c) => checkIds.includes(c.id));
  const anyKept = rows.some((r) => r.status === "kept");
  const runChecks = async () => {
    setBusy("checks");
    for (const c of checks)
      await props.act("checkRun", { id: c.id, workspaceId: props.workspaceId });
    setBusy(null);
  };

  return (
    <section className="dev-changes card" aria-label="Proposed file changes">
      <div className="row gap-sm">
        <strong>Changes</strong>
        <span className="muted small">
          {rows.length} file{rows.length === 1 ? "" : "s"} · nothing is written
          until you keep it
        </span>
      </div>
      {props.skipped.map((s) => (
        <p key={s} className="muted small">
          Skipped {s}
        </p>
      ))}
      {rows.map((r) => (
        <div key={r.change.path} className="dev-change">
          <details open={rows.length <= 2 && r.status === "review"}>
            <summary>
              <code>{r.change.path}</code>{" "}
              {r.diff ? (
                <span className="small">
                  {r.diff.isNew ? <Badge>new</Badge> : null}{" "}
                  <span className="dev-add">+{r.diff.added}</span>{" "}
                  <span className="dev-del">−{r.diff.removed}</span>
                </span>
              ) : null}{" "}
              <Badge>{r.status === "review" ? "to review" : r.status}</Badge>
            </summary>
            {r.error ? <p className="muted small">{r.error}</p> : null}
            {r.diff ? (
              r.diff.diff ? (
                <NotedDiff diff={r.diff.diff} path={r.change.path} onAdd={addNote} />
              ) : (
                <pre className="dev-diff">(no change)</pre>
              )
            ) : null}
          </details>
          <div className="row gap-sm">
            {r.status === "review" ? (
              <>
                <Button
                  size="sm"
                  variant="primary"
                  busy={busy === r.change.path}
                  onClick={() => void keep(r)}
                >
                  Keep
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => set(r.change.path, { status: "discarded" })}
                >
                  Discard
                </Button>
              </>
            ) : null}
            {r.status === "kept" && r.before !== null ? (
              <Button
                size="sm"
                variant="ghost"
                busy={busy === r.change.path}
                onClick={() => void undo(r)}
              >
                Undo
              </Button>
            ) : null}
            {r.status === "kept" && r.before === null ? (
              <span className="muted small">
                New file: delete it yourself to undo.
              </span>
            ) : null}
          </div>
        </div>
      ))}
      {anyKept ? (
        <div className="row gap-sm">
          {checks.length ? (
            <>
              <Button
                size="sm"
                variant="primary"
                icon="shield"
                busy={busy === "checks"}
                onClick={() => void runChecks()}
              >
                Run checks ({checks.length})
              </Button>
              {checks.map((c) => (
                <Badge key={c.id}>
                  {c.name}:{" "}
                  {c.lastRun
                    ? c.passed
                      ? "passed"
                      : "failed"
                    : c.approved
                      ? "not run"
                      : "needs approval in Checks"}
                </Badge>
              ))}
            </>
          ) : (
            <span className="muted small">
              No checks are linked to this chat's items. Link one in Plan or
              Checks so the item can be marked done.
            </span>
          )}
        </div>
      ) : null}
    </section>
  );
}
