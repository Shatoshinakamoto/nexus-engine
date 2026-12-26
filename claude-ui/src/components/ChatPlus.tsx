/**
 * File: claude-ui/src/components/ChatPlus.tsx
 * Purpose: Chat upgrade panels (plan NTI-35, NTI-66): saved presets with import/export, the two-model split view
 *          and the blind compare (names hidden until the person votes, local scores, optional blinded model judge).
 *          The logic lives in lib/chatPlus.ts; this file only draws it.
 * Inputs: the person's clicks and typed prompt; preset files (untrusted, checked in lib/chatPlus.ts); model output
 *         (untrusted, rendered through lib/markdown.tsx as React nodes only).
 * Security: model text is never rendered as HTML (CWE-79); in a blind round the model names, per-answer stats that
 *           could fingerprint a model, and the model field of each answer stay hidden until a vote is stored
 *           (NTI-66 gate); answer text is shown with model names masked before the vote; the judge never sees the
 *           person's vote (sycophancy rule, docs/research/nti-items/07).
 * Dependencies: components/ui, lib/chatPlus, lib/chat, lib/markdown, lib/store.
 */

import { useEffect, useMemo, useRef, useState } from "react";
import type { Bridge } from "../bridge/types";
import { Badge, Button, EmptyState, Field, Select, TextArea } from "./ui";
import { Markdown } from "../lib/markdown";
import { activeStream, deleteConversation, type SendOptions } from "../lib/chat";
import { toast, useApp, type ChatTurn } from "../lib/store";
import {
  askBlindJudge,
  blindAnswer,
  blindRoundDone,
  deletePreset,
  endBlindRound,
  exportPresets,
  importPresets,
  loadPresets,
  loadVotes,
  maskModelNames,
  isLocalModel,
  parseJudgeVerdict,
  randomBelow,
  randomPair,
  recordVote,
  revealNames,
  savePreset,
  scoreVotes,
  sendSplit,
  startBlindRound,
  turnStatsText,
  type BlindRound,
  type BlindWinner,
  type ChatPreset,
} from "../lib/chatPlus";

type Opts = Pick<SendOptions, "temperature" | "top_p" | "systemPrompt" | "projectText">;

/** Presets block for the Generation parameters drawer: apply, save the current settings, delete, import, export. */
export function PresetsPanel({ current, onApply }: { current: { systemPrompt: string; temperature: number; topP: number }; onApply: (p: ChatPreset) => void }) {
  const [presets, setPresets] = useState<ChatPreset[]>(() => loadPresets());
  const [name, setName] = useState("");
  const [picked, setPicked] = useState("");
  const fileRef = useRef<HTMLInputElement>(null);

  const save = () => {
    const r = savePreset({ name, systemPrompt: current.systemPrompt, temperature: current.temperature, topP: current.topP });
    if (!r.ok) toast("danger", "Preset not saved", r.error);
    else {
      setPresets(r.presets);
      setPicked(name.trim());
      setName("");
      toast("ok", "Preset saved");
    }
  };

  const download = () => {
    const url = URL.createObjectURL(new Blob([exportPresets()], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "nexus-chat-presets.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const upload = async (file: File | undefined) => {
    if (!file) return;
    // SECURITY: size checked before the file is read into memory (CWE-400); content checked in importPresets.
    if (file.size > 64 * 1024) {
      toast("danger", "Preset file too large", "Preset files are at most 64 KiB.");
      return;
    }
    const r = importPresets(await file.text());
    if (!r.ok) toast("danger", "Presets not imported", r.error);
    else {
      setPresets(loadPresets());
      toast(r.skipped.length ? "info" : "ok", `${r.added} preset${r.added === 1 ? "" : "s"} imported`, r.skipped.slice(0, 3).join(" "));
    }
  };

  const chosen = presets.find((p) => p.name === picked);
  return (
    <div className="stack" aria-label="Presets">
      <Field label="Preset" htmlFor="chat-preset" hint="A saved system prompt with its temperature and top_p.">
        <div className="row" style={{ gap: 6 }}>
          <Select
            id="chat-preset"
            value={picked}
            options={[{ value: "", label: presets.length ? "Choose a preset" : "No presets yet" }, ...presets.map((p) => ({ value: p.name, label: p.name }))]}
            onChange={(e) => setPicked(e.target.value)}
          />
          <Button size="sm" disabled={!chosen} onClick={() => chosen && onApply(chosen)}>
            Apply
          </Button>
          <Button size="sm" variant="ghost" icon="trash" label="Delete preset" disabled={!chosen} onClick={() => chosen && (setPresets(deletePreset(chosen.name)), setPicked(""))} />
        </div>
      </Field>
      <Field label="Save current settings as" htmlFor="chat-preset-name">
        <div className="row" style={{ gap: 6 }}>
          <input id="chat-preset-name" className="input" maxLength={60} placeholder="Preset name" value={name} onChange={(e) => setName(e.target.value)} />
          <Button size="sm" disabled={!name.trim()} onClick={save}>
            Save
          </Button>
        </div>
      </Field>
      <div className="row" style={{ gap: 6 }}>
        <Button size="sm" variant="ghost" icon="download" onClick={download} disabled={!presets.length}>
          Export
        </Button>
        <Button size="sm" variant="ghost" icon="upload" onClick={() => fileRef.current?.click()}>
          Import
        </Button>
        <input ref={fileRef} type="file" accept="application/json,.json" hidden onChange={(e) => void upload(e.target.files?.[0])} />
      </div>
    </div>
  );
}

/** One answer column: Markdown text plus its stats line (stats hidden while blind). */
function AnswerColumn({ title, turns, blindModels, onLink }: { title: string; turns: ChatTurn[]; blindModels?: string[]; onLink: (url: string) => void }) {
  return (
    <section className="split-pane" aria-label={title}>
      <div className="split-pane-head">
        <strong>{title}</strong>
      </div>
      <div className="split-pane-body">
        {turns.length === 0 ? <div className="small muted">No messages yet.</div> : null}
        {turns.map((t) => (
          <article key={t.id} className={`msg ${t.role}`} aria-label={t.role === "assistant" ? "Answer" : "You"}>
            <div className="msg-body">
              {t.role === "assistant" ? (
                <>
                  <Markdown text={blindModels ? maskModelNames(t.content, blindModels) : t.content} onLink={onLink} />
                  {t.streaming ? <span className="cursor" aria-label="Writing" /> : null}
                  {t.error ? <div className="callout danger">{t.error}</div> : null}
                  {/* SECURITY: speed stats can fingerprint a model, so they wait for the reveal (NTI-66). */}
                  {!blindModels && !t.streaming && turnStatsText(t.stats) ? <div className="small muted">{turnStatsText(t.stats)}</div> : null}
                </>
              ) : (
                <div style={{ whiteSpace: "pre-wrap" }}>{t.content}</div>
              )}
            </div>
          </article>
        ))}
      </div>
    </section>
  );
}

/**
 * Two-model split view: the open chat on the left, a second model on the right, one composer that sends to both.
 * Names are shown (this is the open comparison; the blind one is BlindCompare).
 */
export function SplitChat({ bridge, leftId, rightId, options, onClose }: { bridge: Bridge; leftId: string; rightId: string; options: Opts; onClose: () => void }) {
  const conversations = useApp((s) => s.conversations);
  const left = conversations.find((c) => c.id === leftId);
  const right = conversations.find((c) => c.id === rightId);
  const [draft, setDraft] = useState("");
  const busy = !!(left?.turns.some((t) => t.streaming) || right?.turns.some((t) => t.streaming));
  const open = (url: string) => void bridge.app.openExternal(url);

  const close = () => {
    // The right pane's conversation is temporary: stop it and remove it (CWE-400).
    const s = activeStream(rightId);
    if (s) void bridge.chat.cancel(s);
    deleteConversation(bridge, rightId);
    onClose();
  };

  const send = () => {
    const text = draft.trim();
    if (!text || busy) return;
    setDraft("");
    void sendSplit(bridge, leftId, rightId, text, options);
  };

  if (!left || !right) return <EmptyState icon="panel" title="Split view ended">The chat was closed.</EmptyState>;
  return (
    <div className="split-view" aria-label="Split view">
      <div className="row" style={{ gap: 6, alignItems: "center", padding: "6px 16px" }}>
        <Badge icon="panel">Split view</Badge>
        <span className="small muted">Each message goes to both models.</span>
        <span style={{ flex: 1 }} />
        <Button size="sm" icon="x" onClick={close}>
          Close split view
        </Button>
      </div>
      <div className="split-grid">
        <AnswerColumn title={left.model} turns={left.turns} onLink={open} />
        <AnswerColumn title={right.model} turns={right.turns} onLink={open} />
      </div>
      <div className="composer">
        <div className="composer-box">
          <textarea
            aria-label="Message to both models"
            placeholder="Message both models…"
            value={draft}
            maxLength={100_000}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                send();
              }
            }}
          />
          <Button variant="primary" icon="send" disabled={!draft.trim() || busy} onClick={send}>
            Send to both
          </Button>
        </div>
      </div>
    </div>
  );
}

const VOTE_BUTTONS: { winner: BlindWinner; label: string }[] = [
  { winner: "a", label: "A is better" },
  { winner: "b", label: "B is better" },
  { winner: "tie", label: "Tie" },
  { winner: "both-bad", label: "Both bad" },
];

/**
 * Blind compare: two local models (picked, or a random pair) answer one prompt as "Model A" and "Model B" in random
 * order; names and stats appear only after the vote is stored. Shows local scores from past votes.
 */
export function BlindCompare({ bridge, models, options, onClose }: { bridge: Bridge; models: string[]; options: Opts; onClose: () => void }) {
  useApp((s) => s.conversations); // re-render as the hidden answers stream in
  const [first, setFirst] = useState("");
  const [second, setSecond] = useState("");
  const [prompt, setPrompt] = useState("");
  const [round, setRound] = useState<BlindRound | null>(null);
  const [voted, setVoted] = useState<BlindWinner | null>(null);
  const [starting, setStarting] = useState(false);
  const [judge, setJudge] = useState("");
  const [judgeRun, setJudgeRun] = useState<{ convId: string; order: ["a" | "b", "a" | "b"] } | null>(null);
  const [judgeVerdict, setJudgeVerdict] = useState<BlindWinner | "none" | null>(null);
  const [scoresVersion, setScoresVersion] = useState(0);
  const scores = useMemo(() => scoreVotes(loadVotes()), [scoresVersion]);
  const options2 = [{ value: "", label: "Random pair" }, ...models.map((m) => ({ value: m, label: m }))];

  // Clean up hidden conversations when the panel closes.
  const roundRef = useRef<BlindRound | null>(null);
  roundRef.current = round;
  useEffect(() => () => {
    if (roundRef.current) endBlindRound(bridge, roundRef.current);
  }, []);

  // Read the judge's verdict once its answer finishes, then drop its hidden conversation.
  const judgeTurn = judgeRun ? blindAnswer(judgeRun.convId) : null;
  useEffect(() => {
    if (!judgeRun || !judgeTurn || judgeTurn.streaming || !round) return;
    const verdict = judgeTurn.error ? null : parseJudgeVerdict(judgeTurn.content, judgeRun.order);
    setJudgeVerdict(verdict ?? "none");
    if (verdict) void recordVote(round, verdict, `judge:${judge}`);
    deleteConversation(bridge, judgeRun.convId);
    setJudgeRun(null);
  }, [judgeRun, judgeTurn?.streaming, judgeTurn?.content.length]);

  const start = async () => {
    // Both picked: that pair. One picked: it against a random other. None: a random pair (the person is blind to
    // the pair too). The A/B order is shuffled again inside startBlindRound either way.
    const others = models.filter((m) => m !== first && isLocalModel(m));
    const pair: [string, string] | null =
      first && second ? [first, second] : first ? (others.length ? [first, others[randomBelow(others.length)]] : null) : randomPair(models);
    if (!pair) {
      toast("danger", "Blind compare needs two local models.");
      return;
    }
    if (round) endBlindRound(bridge, round);
    setStarting(true);
    setVoted(null);
    setJudgeVerdict(null);
    const r = await startBlindRound(bridge, prompt, pair, options);
    setStarting(false);
    if (!r.ok) toast("danger", "Blind compare did not start", r.error);
    else setRound(r.round);
  };

  const vote = async (w: BlindWinner) => {
    if (!round || voted) return;
    // The vote is stored first; only then are the names revealed (NTI-66 gate).
    await recordVote(round, w);
    setVoted(w);
    setScoresVersion((v) => v + 1);
  };

  const runJudge = async () => {
    if (!round) return;
    const r = await askBlindJudge(bridge, round, judge);
    if (!r.ok) toast("danger", "Judge not started", r.error);
    else setJudgeRun({ convId: r.convId, order: r.order });
  };

  const done = round ? blindRoundDone(round) : false;
  const names = round ? revealNames(round, voted !== null) : null;
  const blindModels = round && voted === null ? [round.modelA, round.modelB] : undefined;
  const open = (url: string) => void bridge.app.openExternal(url);
  const turnsOf = (convId: string) => {
    const a = blindAnswer(convId);
    return a ? [a] : [];
  };

  return (
    <div className="split-view" aria-label="Blind compare">
      <div className="row" style={{ gap: 6, alignItems: "center", padding: "6px 16px", flexWrap: "wrap" }}>
        <Badge icon="eye">Blind compare</Badge>
        <Select aria-label="First model" value={first} options={options2} onChange={(e) => setFirst(e.target.value)} style={{ width: 200 }} />
        <Select aria-label="Second model" value={second} options={options2} onChange={(e) => setSecond(e.target.value)} style={{ width: 200 }} />
        <span className="small muted">Names stay hidden until you vote.</span>
        <span style={{ flex: 1 }} />
        <Button size="sm" icon="x" onClick={onClose}>
          Close
        </Button>
      </div>
      <div className="row" style={{ gap: 6, padding: "0 16px 8px" }}>
        <TextArea aria-label="Prompt for both models" rows={2} maxLength={20_000} placeholder="Prompt for both models" value={prompt} onChange={(e) => setPrompt(e.target.value)} style={{ flex: 1 }} />
        <Button variant="primary" icon="play" busy={starting} disabled={!prompt.trim() || starting} onClick={() => void start()}>
          {round ? "New round" : "Start"}
        </Button>
      </div>
      {round && names ? (
        <>
          <div className="split-grid">
            <AnswerColumn title={names.a} turns={turnsOf(round.convA)} blindModels={blindModels} onLink={open} />
            <AnswerColumn title={names.b} turns={turnsOf(round.convB)} blindModels={blindModels} onLink={open} />
          </div>
          <div className="row" style={{ gap: 6, padding: "8px 16px", flexWrap: "wrap", alignItems: "center" }} role="group" aria-label="Vote">
            {VOTE_BUTTONS.map((v) => (
              <Button key={v.winner} size="sm" variant={voted === v.winner ? "primary" : "default"} disabled={!done || voted !== null} onClick={() => void vote(v.winner)}>
                {v.label}
              </Button>
            ))}
            {voted ? <Badge tone="ok">Vote saved on this computer</Badge> : !done ? <span className="small muted">Waiting for both answers…</span> : null}
            <span style={{ flex: 1 }} />
            <Select aria-label="Judge model" value={judge} options={[{ value: "", label: "Judge model (optional)" }, ...models.map((m) => ({ value: m, label: m }))]} onChange={(e) => setJudge(e.target.value)} style={{ width: 200 }} />
            <Button size="sm" disabled={!done || !judge || !!judgeRun} busy={!!judgeRun} onClick={() => void runJudge()}>
              Ask judge (blind)
            </Button>
            {/* The judge verdict shows only after the person's own vote, so it cannot sway the person either. */}
            {voted && judgeVerdict ? <Badge tone="info">Judge: {judgeVerdict === "none" ? "no verdict" : VOTE_BUTTONS.find((v) => v.winner === judgeVerdict)?.label}</Badge> : null}
          </div>
        </>
      ) : (
        <EmptyState icon="eye" title="Compare two models without knowing which is which">
          Type a prompt and press Start. Both models answer; you vote; then the names appear. Votes and scores stay on this computer.
        </EmptyState>
      )}
      {scores.length ? (
        <div style={{ padding: "8px 16px" }}>
          <div className="small muted">Your local scores (blind votes)</div>
          <table className="table small" aria-label="Blind compare scores">
            <thead>
              <tr>
                <th>Model</th>
                <th>Rating</th>
                <th>Wins</th>
                <th>Losses</th>
                <th>Ties</th>
                <th>Both bad</th>
              </tr>
            </thead>
            <tbody>
              {scores.map((s) => (
                <tr key={s.model}>
                  <td>{s.model}</td>
                  <td>{s.rating}</td>
                  <td>{s.wins}</td>
                  <td>{s.losses}</td>
                  <td>{s.ties}</td>
                  <td>{s.bothBad}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </div>
  );
}
