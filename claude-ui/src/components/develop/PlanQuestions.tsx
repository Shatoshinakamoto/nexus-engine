/**
 * File: claude-ui/src/components/develop/PlanQuestions.tsx
 * Purpose: "Question this plan first" on a Develop board card (NTI-165, video row VID-10). A model the person picks
 *          asks up to five questions about what the plan leaves open; the person answers the ones that matter and the
 *          answers are added to the card's text, where the threads that work on it read them.
 * Inputs: one board card, a model name, the person's answers. Outputs: one `planQuestions` action, and one
 *          `itemUpdate` when the person saves.
 * Security: the shell asks in a native dialog before the card is sent and returns cleaned questions only
 *          (claude-rust core/src/plan_questions.rs, OWASP LLM01/LLM05). Questions are plain React text (CWE-79). Nothing
 *          is saved without the person's click, and the shell checks the length again (CWE-20).
 * Dependencies: React; the shared ui components; lib/develop (withAnswers).
 */

import { useState } from "react";
import type { DevItem } from "../../bridge/develop-types";
import { MAX_ITEM_DETAIL, withAnswers } from "../../lib/develop";
import { useBridge } from "../../lib/bridge-context";
import { useApp } from "../../lib/store";
import { Button, TextArea } from "../ui";
import { ModelPicker, useLocalModelSpecs } from "../ModelPicker";
import type { DevPanelProps } from "../../views/Develop";

export default function PlanQuestions({ it, act }: { it: DevItem; act: DevPanelProps["act"] }) {
  const bridge = useBridge();
  const { specs } = useLocalModelSpecs();
  const defaultModel = useApp((st) => st.config?.chat.defaultModel) ?? "";
  const [model, setModel] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [questions, setQuestions] = useState<string[]>([]);
  const [answers, setAnswers] = useState<string[]>([]);
  const pick = model.trim() || defaultModel;

  /** Asks the model once; the shell shows its own dialog first. */
  const ask = async () => {
    setBusy(true);
    setNote("");
    const r = await bridge.develop.act("planQuestions", { id: it.id, model: pick });
    setBusy(false);
    if (!r.ok) return setNote(r.error);
    const q = r.questions ?? [];
    setQuestions(q);
    setAnswers(q.map(() => ""));
    if (!q.length) setNote("The model found nothing open in this plan.");
  };

  const next = withAnswers(it.detail, questions, answers);
  const save = async () => {
    const r = await act("itemUpdate", { id: it.id, detail: next });
    if (!r.ok) return setNote(r.error ?? "Not saved.");
    setQuestions([]);
    setNote("Your answers are in the card.");
  };

  return (
    <div className="stack small" aria-label={`Question ${it.title}`}>
      <div className="row">
        <label className="row">
          Model
          <ModelPicker
            ariaLabel="Model for the questions"
            value={model}
            onChange={(v) => setModel(v.slice(0, 256))}
            specs={specs}
            allowEmpty
            emptyLabel={defaultModel ? `Default (${defaultModel})` : "Default model"}
            placeholder={defaultModel || "a model name"}
          />
        </label>
        <Button size="sm" icon="search" busy={busy} disabled={!pick} onClick={() => void ask()}>
          Question this plan first
        </Button>
      </div>
      {note ? (
        <p className="muted" role="status">
          {note}
        </p>
      ) : null}
      {questions.map((q, i) => (
        <label key={`${i}\n${q}`} className="stack">
          {q}
          <TextArea
            aria-label={`Answer: ${q}`}
            rows={2}
            maxLength={2000}
            placeholder="Leave empty to skip"
            value={answers[i] ?? ""}
            onChange={(e) => setAnswers((a) => a.map((x, j) => (j === i ? e.target.value : x)))}
          />
        </label>
      ))}
      {questions.length ? (
        <div className="row">
          <Button size="sm" icon="check" disabled={next === it.detail || next.length > MAX_ITEM_DETAIL} onClick={() => void save()}>
            Add my answers to the plan
          </Button>
          <Button size="sm" onClick={() => setQuestions([])}>
            Skip
          </Button>
          {next.length > MAX_ITEM_DETAIL ? <span className="muted">The card would get too long; shorten an answer.</span> : null}
        </div>
      ) : null}
    </div>
  );
}
