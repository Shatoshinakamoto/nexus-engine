/**
 * File: claude-ui/src/components/develop/DevelopCliWorker.tsx
 * Purpose: NTI-112 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): Develop › Plan · Todos · Goals · Roadmap ›
 *          "Hand to a CLI worker". The person picks an open item, a coding CLI they have installed (Qwen Code, Codex,
 *          Claude Code), a local model, a token budget and a time limit. The shell (claude-rust
 *          core/src/cli_worker_bridge.rs) runs the CLI on a copy of the project (in a sandbox on Linux with bubblewrap
 *          and on macOS; without one elsewhere, and the card says which) with the local runtime as its
 *          only model (through a relay that counts tokens and stops at the budget), runs the item's approved checks on
 *          the copy, and records the run on the board (a subagent thread linked to the item and a note with the
 *          tokens). The card shows tokens, changed files and check results; Apply writes the files into the project.
 * Inputs: the board, the attached workspaces. Outputs: person actions cliWorkerRun / cliWorkerApply /
 *          cliWorkerDiscard (cliWorkerPresets reads), then a board refresh.
 * Security: the shell shows a native dialog before every run and every apply (the apply dialog lists the files and
 *          their SHA-256, and the list must still match, CWE-367); this page cannot answer those dialogs. A model
 *          can only read the presets (NIST AC-6). All worker text renders as React text (CWE-79), never as HTML.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import type { CliWorkerPresets, CliWorkerRun } from "../../bridge/develop-types";
import { toast } from "../../lib/store";
import { Badge, Button, Card } from "../ui";
import { NumberInput } from "../pickers";
import { numberChoices } from "../../lib/pickers";
import { ModelPicker, useLocalModelSpecs } from "../ModelPicker";
import { WorkspacePicker } from "./DevelopChecks";
import type { DevPanelProps } from "../../views/Develop";

const MODEL_KEY = "nexus.develop.cliWorker.model";

/** One line that says what a run spent. Pure (tests/cli-worker-card.test.ts). */
export function usageLine(r: CliWorkerRun): string {
  const u = r.usage;
  const parts = [`${u.total.toLocaleString("en-US")} of ${u.budget.toLocaleString("en-US")} tokens`, `${u.requests} model call(s)`, `${Math.round(r.seconds)} s`];
  if (u.unmetered) parts.push(`${u.unmetered} without usage numbers`);
  if (u.failed) parts.push(`${u.failed} refused by the runtime`);
  if (u.budgetReached) parts.push("budget reached");
  if (r.timedOut) parts.push("time limit reached");
  return parts.join(" · ");
}

/**
 * What protects the person during a run here, from the shell's answer (`cliWorkerPresets.sandbox`). Anything that is
 * not a known sandbox counts as none, so an unknown word never reads as protection. Pure (tests/cli-worker-card.test.ts).
 * Security: a card must not promise a sandbox this computer does not have (CWE-451, CWE-693).
 */
export function sandboxText(sandbox: string | undefined): { confined: boolean; text: string } {
  if (sandbox === "bubblewrap" || sandbox === "seatbelt") {
    return {
      confined: true,
      text: `Sandbox: ${sandbox}. The tool sees nothing of your home folder but the program folders on your PATH (for example ~/.cargo), and it can change only the copy; its network stays on. The checks run in the same sandbox without network.`,
    };
  }
  return {
    confined: false,
    text: "No sandbox on this computer: the tool and the checks run as you, so they can read and change your files and use the network. Use it only with a tool and a project you trust.",
  };
}

export default function DevelopCliWorker(props: DevPanelProps) {
  const { specs: modelSpecs } = useLocalModelSpecs();
  const [ws, setWs] = useState(props.workspaces[0]?.id ?? "");
  const wsId = ws || props.workspaces[0]?.id || "";
  const [presets, setPresets] = useState<CliWorkerPresets | null>(null);
  const [preset, setPreset] = useState("qwen-code");
  const [model, setModel] = useState<string>(() => {
    try {
      return window.localStorage.getItem(MODEL_KEY) ?? "";
    } catch {
      return "";
    }
  });
  const [itemId, setItemId] = useState("");
  const [budget, setBudget] = useState("200000");
  const [minutes, setMinutes] = useState("20");
  const [lean, setLean] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [run, setRun] = useState<CliWorkerRun | null>(null);

  const items = useMemo(
    () => props.board.items.filter((i) => i.projectId === props.projectId && !["done", "cancelled"].includes(i.state)),
    [props.board.items, props.projectId],
  );

  const load = useCallback(async () => {
    const r = await props.act("cliWorkerPresets", {});
    if (r.ok) setPresets(r.value as CliWorkerPresets);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.act]);
  useEffect(() => {
    void load();
  }, [load]);

  const start = async () => {
    const item = itemId || items[0]?.id;
    if (!item) return toast("danger", "CLI worker", "Add an item to the board first.");
    if (!model.trim()) return toast("danger", "CLI worker", "Type the local model the worker uses, for example qwen2.5-coder-7b-instruct.");
    try {
      window.localStorage.setItem(MODEL_KEY, model.trim());
    } catch {
      /* storage may be off; the model name is only a convenience */
    }
    setBusy("run");
    setRun(null);
    const r = await props.act("cliWorkerRun", { workspaceId: wsId, itemId: item, preset, model: model.trim(), budget: Number(budget), minutes: Number(minutes), lean });
    setBusy(null);
    if (!r.ok) {
      const declined = (r as { declined?: boolean }).declined;
      return toast(declined ? "info" : "danger", "CLI worker", r.error ?? "It did not work.");
    }
    setRun(r.value as CliWorkerRun);
    await props.refresh();
  };

  const apply = async () => {
    if (!run) return;
    setBusy("apply");
    const r = await props.act("cliWorkerApply", { workspaceId: wsId, runId: run.runId, digest: run.changesDigest });
    setBusy(null);
    if (!r.ok) {
      const declined = (r as { declined?: boolean }).declined;
      return toast(declined ? "info" : "danger", "Apply", r.error ?? "Nothing was written.");
    }
    const v = r.value as { written: number; notDeleted: number };
    toast("ok", "Apply", `${v.written} file(s) written.${v.notDeleted ? ` ${v.notDeleted} deletion(s) left to you.` : ""} Run the checks to confirm.`);
  };

  const discard = async () => {
    if (!run) return;
    setBusy("discard");
    const r = await props.act("cliWorkerDiscard", { workspaceId: wsId, runId: run.runId });
    setBusy(null);
    if (!r.ok) return toast("danger", "Discard", r.error ?? "The copy could not be deleted.");
    setRun(null);
  };

  const chosen = presets?.presets.find((p) => p.id === preset);
  const guard = sandboxText(presets?.sandbox);

  return (
    <Card
      title="Hand to a CLI worker"
      subtitle="A coding CLI you have installed works on a copy of the project with your local model. NEXUS counts its tokens, stops it at the budget, runs the item's approved checks on the copy and records the run on the board. NEXUS writes to your files only when you apply."
    >
      <div className="stack">
        <WorkspacePicker props={props} value={wsId} onChange={setWs} />
        <div className="row small">
          <label className="row">
            Item
            <select className="input" value={itemId || items[0]?.id || ""} onChange={(e) => setItemId(e.target.value)} aria-label="Item for the worker">
              {items.map((i) => (
                <option key={i.id} value={i.id}>
                  {i.title}
                </option>
              ))}
            </select>
          </label>
          <label className="row">
            Tool
            <select className="input" value={preset} onChange={(e) => setPreset(e.target.value)} aria-label="Worker tool">
              {(presets?.presets ?? []).map((p) => (
                <option key={p.id} value={p.id} disabled={!p.installed}>
                  {p.name}
                  {p.installed ? "" : " (not installed)"}
                </option>
              ))}
            </select>
          </label>
          <ModelPicker
            ariaLabel="Local model for the worker"
            value={model}
            onChange={setModel}
            specs={modelSpecs}
            allowEmpty
            emptyLabel="Default local model"
            placeholder="Local model"
          />
        </div>
        <div className="row small">
          <label className="row">
            Token budget
            <NumberInput value={budget} onChange={(e) => setBudget(e.target.value.replace(/[^0-9]/g, ""))} aria-label="Token budget" min={1000} step={10000} choices={numberChoices([20000,50000,100000,500000], "tokens")} />
          </label>
          <label className="row">
            Minutes
            <NumberInput value={minutes} onChange={(e) => setMinutes(e.target.value.replace(/[^0-9]/g, ""))} aria-label="Time limit in minutes" min={1} step={5} choices={numberChoices([5,15,30,60], "minutes")} />
          </label>
          <label className="row">
            <input type="checkbox" checked={lean} onChange={(e) => setLean(e.target.checked)} />
            Short instructions (for slow local models)
          </label>
          <Button size="sm" icon="play" busy={busy === "run"} disabled={!wsId || !!busy || !chosen?.installed} onClick={() => void start()}>
            Run worker
          </Button>
        </div>
        {chosen ? (
          <p className="small muted">
            {chosen.licence}. {chosen.terms} {chosen.advisory}
          </p>
        ) : null}
        {presets ? <p className={guard.confined ? "small muted" : "small danger-text"}>{guard.text}</p> : null}
        {presets?.refused.map((r) => (
          <p key={r.tool} className="small muted">
            Not offered: {r.tool}. {r.why}
          </p>
        ))}
        {run ? (
          <div className="stack small" aria-label="Worker run">
            <div className="row">
              <Badge tone={run.exitCode === 0 && !run.timedOut ? "ok" : "warn"}>{run.exitCode === 0 && !run.timedOut ? "Finished" : "Stopped"}</Badge>
              <span>{usageLine(run)}</span>
            </div>
            <div>
              Checks on the copy{sandboxText(run.sandbox).confined ? "" : " (run without a sandbox)"}:{" "}
              {run.checks.length === 0
                ? "none approved for this project, so the worker's own report is not trusted."
                : run.checks.map((c) => `${c.name}: ${c.ran ? (c.passed ? "passed" : "failed") : `not run (${c.why ?? ""})`}`).join("; ")}
            </div>
            <div>
              Changed files ({run.changes.length}):{" "}
              {run.changes.length ? run.changes.map((c) => `${c.kind} ${c.path}`).join(", ") : "none"}
            </div>
            <pre className="small" style={{ whiteSpace: "pre-wrap", maxHeight: 200, overflow: "auto" }}>
              {run.outputTail.slice(-1500)}
            </pre>
            <div className="row">
              <Button size="sm" busy={busy === "apply"} disabled={!!busy || !run.changes.some((c) => c.kind !== "deleted")} onClick={() => void apply()}>
                Apply to project
              </Button>
              <Button size="sm" variant="ghost" busy={busy === "discard"} disabled={!!busy} onClick={() => void discard()}>
                Discard the copy
              </Button>
              {run.threadId ? (
                <Button size="sm" variant="ghost" onClick={() => props.openThread(run.threadId)}>
                  Open the run's thread
                </Button>
              ) : null}
            </div>
          </div>
        ) : null}
      </div>
    </Card>
  );
}
