/**
 * File: claude-ui/src/components/develop/ReviewNotes.tsx
 * Purpose: SHP-6: notes on lines of the diffs in a Develop chat. `NotedDiff` shows a diff whose lines take a note;
 *          `ReviewTray`, above the message box, lists the chat's notes and turns them into one numbered prompt.
 * Inputs: the attached folder, the chat, what the chat is doing. Outputs: the `review...` actions (claude-rust
 *          core/src/mind_bridge.rs) and the prompt for the message box; the person reads it there and sends it.
 * Security: nothing goes to a chat that waits for the person's answer, only to the clipboard; the shell checks that
 *          again (NIST AC-3). Diff lines are a model's text and render as React text (CWE-79); the shell quotes them so
 *          that they cannot pose as the person's words (OWASP LLM01).
 * Attribution: idea after Sheprd (Apache-2.0, CREDITS.md); no code copied.
 */
import { useCallback, useEffect, useMemo, useState } from "react";

import type { DevelopAction, Review, ReviewNote } from "../../bridge/develop-types";
import { useBridge } from "../../lib/bridge-context";
import { diffRows, type DiffRow } from "../../lib/diffRows";
import { toast } from "../../lib/store";
import { t } from "../../strings/en";
import { Badge, Button, Card, TextArea } from "../ui";

const MARK = { add: "+", del: "-", same: " ", other: "" } as const;
const CLASS = { add: "dev-diff-add", del: "dev-diff-del", same: undefined, other: "dev-diff-hunk" } as const;

/** The label of the Send button: how many are new, or that all go again. Pure. */
export const sendLabel = (r: Review): string => (r.fresh === 0 ? t("review.again") : r.fresh === r.notes.length ? t("review.send") : t("review.sendNew", { n: r.fresh }));

/** What the chat is doing, for the delivery rule. Asking wins: its question must not be answered by a review. Pure. */
export const chatState = (streaming: boolean, asking: boolean): "idle" | "busy" | "asking" => (asking ? "asking" : streaming ? "busy" : "idle");

/** A diff whose lines can be picked for a note. */
export function NotedDiff({ diff, path, onAdd }: { diff: string; path: string; onAdd: (n: { path: string; line?: number; side: "new" | "old"; quote: string; text: string }) => Promise<boolean> }) {
  const rows = useMemo(() => diffRows(diff), [diff]);
  const [at, setAt] = useState<number | null>(null);
  const [text, setText] = useState("");
  const row: DiffRow | undefined = at === null ? undefined : rows[at];
  const add = async () => {
    const line = row?.line ?? undefined;
    if (await onAdd({ path, ...(line ? { line } : {}), side: row?.kind === "del" ? "old" : "new", quote: line ? row!.text.slice(0, 2000) : "", text })) {
      setAt(null);
      setText("");
    }
  };
  return (
    <div className="stack small">
      <pre className="dev-diff" style={{ position: "relative" }} aria-label={t("review.diffOf", { path })} tabIndex={0}>
        {rows.map((r, i) =>
          r.line === null ? (
            <span key={i} className={CLASS[r.kind]}>
              {r.text || " "}
            </span>
          ) : (
            <button key={i} type="button" className={`dev-diff-line ${CLASS[r.kind] ?? ""}`} aria-pressed={at === i} title={t("review.pick")} onClick={() => setAt(at === i ? null : i)}>
              {`${MARK[r.kind]}${r.text}` || " "}
            </button>
          ),
        )}
      </pre>
      {at === null ? (
        <Button size="sm" variant="ghost" onClick={() => setAt(-1)}>
          {t("review.wholeFile")}
        </Button>
      ) : (
        <div className="stack">
          <span className="muted">{row?.line ? t("review.about", { path, line: row.line }) : t("review.aboutFile", { path })}</span>
          <TextArea aria-label={t("review.text")} placeholder={t("review.text")} rows={2} maxLength={4000} value={text} onChange={(e) => setText(e.target.value)} />
          <div className="row">
            <Button size="sm" disabled={!text.trim()} onClick={() => void add()}>
              {t("review.add")}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setAt(null)}>
              {t("review.cancel")}
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}

/** One note of the tray. */
export function ReviewRow({ n, held, busy, onEdit, onRemove }: { n: ReviewNote; held: boolean; busy: boolean; onEdit: (text: string) => void; onRemove: () => void }) {
  const [draft, setDraft] = useState<string | null>(null);
  return (
    <li className="stack small">
      <div className="row">
        <span>{`${n.n}.`}</span>
        <code>{n.line ? `${n.path}:${n.line}` : n.path}</code>
        <Badge>{held ? t("review.held") : n.status === "new" ? t("review.new") : n.status === "edited" ? t("review.edited") : t("review.sent")}</Badge>
        <span style={{ flex: 1 }} />
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => setDraft(draft === null ? n.text : null)} aria-label={t("review.editN", { n: n.n })}>
          {t("review.edit")}
        </Button>
        <Button size="sm" variant="ghost" disabled={busy} onClick={onRemove} aria-label={t("review.removeN", { n: n.n })}>
          {t("review.remove")}
        </Button>
      </div>
      {draft === null ? (
        <span style={{ whiteSpace: "pre-wrap" }}>{n.text}</span>
      ) : (
        <div className="row">
          <TextArea aria-label={t("review.editN", { n: n.n })} rows={2} maxLength={4000} value={draft} onChange={(e) => setDraft(e.target.value)} />
          <Button
            size="sm"
            disabled={busy || !draft.trim()}
            onClick={() => {
              onEdit(draft);
              setDraft(null);
            }}
          >
            {t("review.saveNote")}
          </Button>
        </div>
      )}
    </li>
  );
}

/** The notes of one chat. `tick` goes up when a diff got a note; `onPrompt` puts the prompt into the message box. */
export function ReviewTray({ workspaceId, threadId, streaming, asking, tick, onPrompt }: { workspaceId: string; threadId: string; streaming: boolean; asking: boolean; tick: number; onPrompt: (text: string) => void }) {
  const bridge = useBridge();
  const [r, setR] = useState<Review | null>(null);
  const [busy, setBusy] = useState(false);
  const state = chatState(streaming, asking);

  const call = useCallback(
    async (action: DevelopAction, payload: Record<string, unknown> = {}): Promise<Review | null> => {
      setBusy(true);
      const x = await bridge.develop.act(action, { workspaceId, threadId, ...payload });
      setBusy(false);
      if (x.ok) {
        setR(x.value as Review);
        return x.value as Review;
      }
      if (action !== "reviewList") toast("danger", t("review.title"), x.error);
      return null;
    },
    [bridge, workspaceId, threadId],
  );
  useEffect(() => {
    void call("reviewList");
  }, [call, tick]);

  const send = async (payload: Record<string, unknown>) => {
    const x = await call("reviewSend", { state, ...payload });
    if (!x?.prompt) return;
    if (x.how === "send") onPrompt(x.prompt);
    else if (!payload.heldOnly) {
      await navigator.clipboard?.writeText(x.prompt);
      toast("info", t("review.title"), t("review.copied"));
    }
  };
  // A held batch goes into the message box when the answer has ended, unless the chat asks something then.
  const waits = (r?.held.length ?? 0) > 0;
  useEffect(() => {
    if (waits && state === "idle") void send({ heldOnly: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [waits, state]);

  if (!r?.notes.length) return null;
  return (
    <Card title={t("review.title")} subtitle={state === "asking" ? t("review.asking") : waits ? t("review.waits") : t("review.subtitle")}>
      <ul className="plain-list stack">
        {r.notes.map((n) => (
          <ReviewRow key={n.n} n={n} held={r.held.includes(n.n)} busy={busy} onEdit={(text) => void call("reviewEdit", { n: n.n, text })} onRemove={() => void call("reviewRemove", { n: n.n })} />
        ))}
      </ul>
      <div className="row">
        {waits ? (
          <Button size="sm" busy={busy} onClick={() => void call("reviewWithdraw")}>
            {t("review.withdraw")}
          </Button>
        ) : (
          <Button size="sm" variant="primary" busy={busy} onClick={() => void send({})}>
            {state === "asking" ? t("review.copy") : sendLabel(r)}
          </Button>
        )}
        <Button size="sm" variant="ghost" disabled={busy || r.fresh === r.notes.length} onClick={() => void call("reviewClear")}>
          {t("review.clear")}
        </Button>
      </div>
    </Card>
  );
}
