/**
 * File: claude-ui/src/components/develop/DevelopCompare.tsx
 * Purpose: The compare pane of a Develop chat (plan DEV-17): pick a second local model, see both answers to the
 *          last prompt side by side with their receipts, and choose which one the chat keeps.
 * Inputs: the chat's conversation and last answer, the local model names (from the proxy), the comparison
 *         conversation (lib/compare), the system prompt and temperature the chat uses.
 * Outputs: a started or ended comparison (lib/compare); the chosen answer in the chat.
 * Security: answers render through the app's Markdown component (escaped, no raw HTML, CWE-79); only local model
 *           names from the proxy's list are offered, and lib/compare refuses Connection ids, so nothing leaves the
 *           computer (CWE-200).
 * Dependencies: lib/compare, lib/markdown, ui components.
 */

import { useState } from "react";
import { compareAnswer, endCompare, startCompare } from "../../lib/compare";
import { Markdown } from "../../lib/markdown";
import { toast, useApp, type ChatTurn } from "../../lib/store";
import { useBridge } from "../../lib/bridge-context";
import { Badge, Button, Select } from "../ui";
import { splitThinking } from "../../lib/develop";

/** One answer's receipt line: tokens in and out, time, and tokens the proxy saved. */
export function receiptLine(t: ChatTurn | null | undefined): string {
  if (!t) return "";
  const parts: string[] = [];
  if (t.stats?.completionTokens) parts.push(`${t.stats.promptTokens ?? "?"} in · ${t.stats.completionTokens} out`);
  if (t.stats?.totalMs) parts.push(`${(t.stats.totalMs / 1000).toFixed(1)} s`);
  const saved = t.receipt?.tokensSaved;
  if (saved) parts.push(`${saved} saved`);
  return parts.join(" · ");
}

/**
 * The compare pane.
 * @param props.convId the chat's conversation; props.current the chat's model; props.answer its last answer;
 *        props.models local model names; props.compareId the running comparison (or null); props.onChange sets it.
 */
export function ComparePane(props: {
  convId: string;
  current: string;
  answer: ChatTurn | undefined;
  models: string[];
  compareId: string | null;
  onChange(id: string | null): void;
  onClose(): void;
  systemPrompt?: string;
  temperature?: number;
}) {
  const bridge = useBridge();
  const others = props.models.filter((m) => m !== props.current && !m.startsWith("conn:"));
  const [pick, setPick] = useState(others[0] ?? "");
  const [starting, setStarting] = useState(false);
  // Re-render as the comparison streams (the store changes with every token).
  useApp((s) => s.conversations.find((c) => c.id === props.compareId)?.updatedAt);
  const compareModel = useApp((s) => s.conversations.find((c) => c.id === props.compareId)?.model) ?? pick;
  const b = props.compareId ? compareAnswer(props.compareId) : null;

  const start = async () => {
    if (!pick) return;
    setStarting(true);
    const r = await startCompare(bridge, props.convId, pick, { systemPrompt: props.systemPrompt, temperature: props.temperature });
    setStarting(false);
    if (!r.ok) toast("info", "Compare did not start", r.error);
    else props.onChange(r.convId);
  };
  const finish = (use: boolean) => {
    if (props.compareId) {
      const changed = endCompare(bridge, props.convId, props.compareId, use);
      if (use && changed) toast("ok", "Answer replaced", `The chat now continues with ${compareModel}.`);
    }
    props.onChange(null);
    props.onClose();
  };

  if (!props.compareId) {
    return (
      <section className="dev-compare card" aria-label="Compare models">
        <div className="row wrap gap-sm">
          <strong>Compare the last answer with another model</strong>
          {others.length ? (
            <>
              <Select aria-label="Model to compare with" value={pick} options={others.map((m) => ({ value: m, label: m }))} onChange={(e) => setPick(e.target.value)} />
              <Button size="sm" variant="primary" disabled={starting || !pick} onClick={() => void start()}>
                {starting ? "Starting…" : "Compare"}
              </Button>
            </>
          ) : (
            <span className="muted small">No other local model is installed.</span>
          )}
          <Button size="sm" variant="ghost" onClick={() => finish(false)}>
            Cancel
          </Button>
        </div>
        <p className="muted small">The same prompt and earlier messages go to the second model on this computer. Nothing is sent anywhere else.</p>
      </section>
    );
  }
  const col = (title: string, t: ChatTurn | null | undefined, use: () => void, useLabel: string) => (
    <div className="dev-compare-col">
      <div className="row gap-sm">
        <Badge>{title}</Badge>
        <span className="muted small">{receiptLine(t)}</span>
      </div>
      {t?.error ? <p className="muted">{t.error}</p> : <Markdown text={splitThinking(t?.content ?? "").answer || (t?.streaming ? "…" : "")} />}
      <Button size="sm" variant="default" disabled={!t || !!t.streaming || !!t.error || !t.content} onClick={use}>
        {useLabel}
      </Button>
    </div>
  );
  return (
    <section className="dev-compare card" aria-label="Compare models">
      <div className="dev-compare-cols">
        {col(props.current, props.answer, () => finish(false), "Keep this one")}
        {col(compareModel, b, () => finish(true), "Use this one")}
      </div>
    </section>
  );
}
