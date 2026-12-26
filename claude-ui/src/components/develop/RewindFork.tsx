/**
 * File: claude-ui/src/components/develop/RewindFork.tsx
 * Purpose: SHP-9: the two dialogs "Go back to before this message" and "Fork into a new worktree". Used by the Develop chat
 *          (ChatRewind.tsx) and by the card of saved `nexus` runs (DevelopRuns.tsx).
 * Inputs: what would be cut, the checkpoint if there is one, a drafted excerpt. Outputs: the person's answers.
 * Security: files go back only with the box ticked and the words typed; the shell compares the words again and asks in a
 *          native dialog (CWE-862). The excerpt is shown whole and can be edited before anything is made; it is a
 *          textarea value, so nothing in it renders (CWE-79).
 * Attribution: idea after Sheprd (Apache-2.0, CREDITS.md); no code copied.
 */
import { useState } from "react";

import { bytes, MAX_EXCERPT, REWIND_WORDS } from "../../lib/rewind";
import { t } from "../../strings/en";
import { Button, Dialog, Input, TextArea } from "../ui";

/** The body of the rewind dialog. `checkpoint`: "" when the files cannot go back. `onRewind` gets the typed words, or null. */
export function RewindForm({ prompt, gone, checkpoint, busy, onRewind }: { prompt: string; gone: string; checkpoint: string; busy: boolean; onRewind: (words: string | null) => void }) {
  const [files, setFiles] = useState(false);
  const [words, setWords] = useState("");
  return (
    <div className="stack small">
      <span>{gone}</span>
      <blockquote className="muted">{prompt.slice(0, 300) || t("rewind.noPrompt")}</blockquote>
      <label className="row">
        <input type="checkbox" disabled={!checkpoint} checked={files} onChange={(e) => setFiles(e.target.checked)} />
        {t("rewind.files")}
      </label>
      {checkpoint ? null : <span className="muted">{t("rewind.noCheckpoint")}</span>}
      {files ? (
        <>
          <span className="danger-text">{t("rewind.warning")}</span>
          <Input aria-label={t("rewind.words", { words: REWIND_WORDS })} placeholder={t("rewind.words", { words: REWIND_WORDS })} value={words} onChange={(e) => setWords(e.target.value)} />
        </>
      ) : null}
      <div className="row">
        <Button variant={files ? "danger" : "primary"} busy={busy} disabled={files && words !== REWIND_WORDS} onClick={() => onRewind(files ? words : null)}>
          {files ? t("rewind.goFiles") : t("rewind.go")}
        </Button>
      </div>
    </div>
  );
}

export function RewindDialog({ onClose, ...form }: Parameters<typeof RewindForm>[0] & { onClose: () => void }) {
  return (
    <Dialog open title={t("rewind.title")} onClose={onClose}>
      <RewindForm {...form} />
    </Dialog>
  );
}

/** The body of the fork dialog, with the drafted excerpt to read and edit. */
export function ForkForm({ draft, busy, onFork }: { draft: string; busy: boolean; onFork: (name: string, excerpt: string) => void }) {
  const [name, setName] = useState("");
  const [text, setText] = useState(draft);
  const size = bytes(text);
  return (
    <div className="stack small">
      <span>{t("fork.hint")}</span>
      <Input aria-label={t("fork.name")} placeholder={t("fork.name")} maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
      <TextArea aria-label={t("fork.excerpt")} rows={14} value={text} onChange={(e) => setText(e.target.value)} />
      <div className="row">
        <span className={size > MAX_EXCERPT ? "danger-text" : "muted"}>{t("fork.size", { n: (size / 1024).toFixed(1), max: MAX_EXCERPT / 1024 })}</span>
        <span style={{ flex: 1 }} />
        <Button variant="primary" busy={busy} disabled={!name.trim() || !text.trim() || size > MAX_EXCERPT} onClick={() => onFork(name.trim(), text)}>
          {t("fork.go")}
        </Button>
      </div>
    </div>
  );
}

export function ForkDialog({ onClose, ...form }: Parameters<typeof ForkForm>[0] & { onClose: () => void }) {
  return (
    <Dialog open title={t("fork.title")} onClose={onClose}>
      <ForkForm {...form} />
    </Dialog>
  );
}
