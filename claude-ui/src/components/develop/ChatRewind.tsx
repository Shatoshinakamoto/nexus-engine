/**
 * File: claude-ui/src/components/develop/ChatRewind.tsx
 * Purpose: SHP-9 in a Develop chat: the buttons "Go back" on the person's messages and "Fork" on answers, their dialogs, and
 *          the bar that puts removed messages back. The chat itself is DevelopThreads.tsx.
 * Inputs: the conversation, the attached folders. Outputs: the shorter chat (lib/rewind), person actions rewindFiles /
 *          rewindExcerpt / worktreeNew (core/src/trees_bridge.rs), `workspace.attach`, a new chat with the excerpt in its
 *          message box.
 * Security: when the shell refuses the files, or the person declines its dialog, the chat stays as it is too. A fork sends
 *          nothing: its excerpt waits in the message box (OWASP LLM01, LLM06). No model reaches these actions (NIST AC-6).
 * Attribution: idea after Sheprd (Apache-2.0, CREDITS.md); no code copied.
 */
import { useState } from "react";

import type { WorkspaceInfo } from "../../bridge/types";
import { useBridge } from "../../lib/bridge-context";
import { persist } from "../../lib/chat";
import { splitAttachments } from "../../lib/develop";
import { canPutBack, draftExcerpt, forkPrompt, putBack, rewindChat } from "../../lib/rewind";
import { toast, type ChatTurn, type Conversation } from "../../lib/store";
import { t } from "../../strings/en";
import type { DevPanelProps } from "../../views/Develop";
import { Button } from "../ui";
import { ForkDialog, RewindDialog } from "./RewindFork";

/** A message that the person picked, and what for. */
export interface Move {
  kind: "rewind" | "fork";
  turnId: string;
}

/** The button of one message; none on a failed answer or without a folder to fork. */
export function MoveButton({ turn, canFork, pick }: { turn: ChatTurn; canFork: boolean; pick: (m: Move) => void }) {
  if (turn.role === "user")
    return (
      <Button size="sm" variant="ghost" aria-label={t("rewind.title")} title={t("rewind.title")} onClick={() => pick({ kind: "rewind", turnId: turn.id })}>
        {t("rewind.button")}
      </Button>
    );
  if (!canFork || turn.error) return null;
  return (
    <Button size="sm" variant="ghost" aria-label={t("fork.title")} title={t("fork.title")} onClick={() => pick({ kind: "fork", turnId: turn.id })}>
      {t("runs.fork")}
    </Button>
  );
}

interface Props {
  conv: Conversation;
  streaming: boolean;
  workspaces: WorkspaceInfo[];
  refreshWorkspaces: DevPanelProps["refreshWorkspaces"];
  startThread: DevPanelProps["startThread"];
  move: Move | null;
  close: () => void;
  /** The text of the message that was taken back goes into the message box. */
  onText: (text: string) => void;
}

export function ChatRewind({ conv, streaming, workspaces, refreshWorkspaces, startThread, move, close, onText }: Props) {
  const bridge = useBridge();
  const [busy, setBusy] = useState(false);
  const workspaceId = workspaces[0]?.id ?? "";
  const at = move ? conv.turns.findIndex((x) => x.id === move.turnId) : -1;
  const turn = conv.turns[at];
  const removed = streaming ? 0 : canPutBack(conv);

  const goBack = async (words: string | null) => {
    if (!turn) return;
    if (words !== null) {
      setBusy(true);
      const r = await bridge.develop.act("rewindFiles", { workspaceId, id: turn.checkpoint ?? "", words });
      setBusy(false);
      if (!r.ok) {
        if (!r.declined) toast("danger", t("rewind.title"), r.error);
        return;
      }
    }
    const prompt = rewindChat(conv.id, turn.id);
    close();
    if (prompt === null) return toast("info", t("rewind.title"), t("rewind.busy"));
    onText(prompt);
    persist(bridge);
  };

  /** The fork's worktree, owned by its new chat. False: there is none, and the new chat goes away again. */
  const worktree = async (name: string, threadId: string): Promise<boolean> => {
    const w = await bridge.develop.act("worktreeNew", { workspaceId, name, threadId });
    if (!w.ok) {
      toast("danger", t("fork.title"), w.error);
      return false;
    }
    // The shell asks before the folder is attached; without it the chat works in the folder of before, and says so.
    const a = await bridge.workspace.attach((w.value as { folder: string }).folder);
    if (!a.ok) toast("info", t("fork.title"), t("fork.attachLater"));
    await refreshWorkspaces();
    close();
    return true;
  };
  const fork = async (name: string, excerpt: string) => {
    setBusy(true);
    const checked = await bridge.develop.act("rewindExcerpt", { workspaceId, text: excerpt });
    if (checked.ok) {
      const text = forkPrompt((checked.value as { text: string }).text);
      await startThread("chat", name, null, text, { insertOnly: true, prepare: (threadId) => worktree(name, threadId) });
    } else toast("danger", t("fork.title"), checked.error);
    setBusy(false);
  };

  return (
    <>
      {removed ? (
        <div className="row small" role="status">
          <span>{t("rewind.removed", { n: removed })}</span>
          <Button
            size="sm"
            onClick={() => {
              if (putBack(conv.id)) persist(bridge);
            }}
          >
            {t("rewind.putBack")}
          </Button>
        </div>
      ) : null}
      {turn && move?.kind === "rewind" ? (
        <RewindDialog
          prompt={splitAttachments(turn.content).text}
          gone={t("rewind.goneMessages", { n: conv.turns.length - at })}
          checkpoint={workspaceId ? (turn.checkpoint ?? "") : ""}
          busy={busy}
          onRewind={(w) => void goBack(w)}
          onClose={close}
        />
      ) : null}
      {turn && move?.kind === "fork" ? <ForkDialog key={turn.id} draft={draftExcerpt(conv.turns, at)} busy={busy} onFork={(n, x) => void fork(n, x)} onClose={close} /> : null}
    </>
  );
}
