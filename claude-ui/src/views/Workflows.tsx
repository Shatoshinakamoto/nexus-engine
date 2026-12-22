/**
 * File: claude-ui/src/views/Workflows.tsx
 * Purpose: Workflows: build a list of tool steps, run them through the proxy's workflow pipeline, see the result
 *          of every step, save workflows, start from templates, and keep a local run history that can be exported
 *          as an evidence record (plan §5.4 Workflows, P24, P44, idea 28), and Missions: a goal with acceptance
 *          checks evaluated on a run (desktop phase 9, shared/missions.ts), next to the sandboxed-runs switch
 *          (PRC-67). The switch starts off; while it is on, mission runs ask the proxy for `sandboxed: true`, and
 *          the proxy then runs read-only steps only. That is a rule in the proxy, not an isolated environment: the
 *          sandbox adapter of plan P23 does not exist yet.
 * Inputs: proxy `/nexus/tools` (step picker), `POST /nexus/workflows/execute`; the encrypted vault slot "workflows".
 *          Macros (fourth mode CAP-320, shared/macros.ts): tool calls recorded in Tools become a sealed,
 *          parameterized nxmacro/1 DAG shown as a graph with a parameter form and a one-click Run.
 * Security:
 *  - Macros are stored sealed and re-parsed (seal + structure) on every load; Run re-checks every tool's pin
 *    against the current tool list and runs each step through toolsExecute (native confirm + proxy policy).
 *  - Running goes through bridge.proxy.call("workflowsExecute"), which the shell confirms in a native dialog and
 *    writes to the audit log; the proxy then applies its own policy and pauses write/destructive steps it was not
 *    granted (defence in depth, CWE-862).
 *  - Unknown tools are shown as Destructive, the same fail-closed default the proxy uses.
 *  - Step arguments must be JSON objects; each is capped at 64 KiB and a whole run at 256 KiB (CWE-20, CWE-400).
 *  - Exported evidence records pass every tool summary through redact() first (CWE-532).
 *  - Sandboxed runs: what the page says about a run's confinement is the proxy's own answer (`sandboxed: true`),
 *    never the switch alone. A proxy built before PRC-67 ignores the request field; such a run is recorded and
 *    shown as not sandboxed, its mission does not pass, and the card says "Not confirmed" instead of "On" (no
 *    wrong claim of confinement, CWE-451; fail closed, CWE-636).
 */

import { useEffect, useMemo, useState } from "react";
import { Badge, Button, Callout, Card, CodeBlock, EmptyState, Field, Input, Page, Select, Skeleton, Switch, Tabs, TextArea, fmtDuration, fmtRelative } from "../components/ui";
import { asLoad, useBridge } from "../lib/bridge-context";
import { newId, toast, useAsync } from "../lib/store";
import { redact } from "../shared/redact";
import type { Bridge } from "../bridge/types";
import { ToolResultCard } from "../components/ToolCards";
import { LoopEnginePanel } from "../components/LoopEnginePanel";
import { cardFor, unwrapExecuteResult } from "../shared/tool-cards";
import { desktopRecording, macroGraph, parseMacro, pinnableFromCard, runMacro, sealMacro, type Json, type Macro, type MacroStepRun } from "../shared/macros";
import { MAX_CHECKS, MAX_MISSIONS, checkLabel, cleanCheck, cleanMission, evaluateChecks, type AcceptanceCheck, type CheckKind, type Mission } from "../shared/missions";

/** Tools built into the proxy's packer; they work without any MCP server (crates/nexus-packer). */
export const VIRTUAL_TOOLS = [
  { id: "virtual:capability.find", level: "readonly", purpose: "Find registered tools that match a description", example: { description: "read and summarise a config file" } },
  { id: "virtual:memory.recall", level: "readonly", purpose: "Recall this session's memories within a token budget", example: { query: "project decisions", budget_tokens: 256 } },
  { id: "virtual:artifact.query", level: "readonly", purpose: "Read part of an Airlock artifact (lines:1-40, jsonpath:$.key, section:Title, regex:pattern)", example: { artifact_id: "", query: "lines:1-40" } },
  { id: "virtual:task.update", level: "write", purpose: "Set the status of a task-graph subgoal", example: { subgoal_id: "", status: "completed" } },
] as const;

const MAX_STEPS = 32;
const MAX_STEP_ARGS = 64 * 1024;
const MAX_RUN_BYTES = 256 * 1024;
const MAX_SAVED = 200;
const MAX_RUNS = 50;
const SESSION_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;

interface ToolCardLite {
  id: string;
  one_line_purpose: string;
  side_effect_level: string;
  full_schema_json: string;
}

interface DraftStep {
  key: string;
  tool: string;
  args: string;
}

export interface SavedWorkflow {
  id: string;
  name: string;
  sessionId: string;
  steps: { tool_name: string; args: Record<string, unknown> }[];
  updatedAt: number;
}

interface StepResult {
  tool_call_id: string;
  success: boolean;
  summary: string;
  error: string | null;
  raw_artifact_id: string | null;
  cache_hit: boolean;
}

interface WorkflowResponse {
  status: string;
  completed_steps: number;
  paused_at_step?: number;
  results: StepResult[];
  error?: string;
  /** PRC-67: `true` only when the proxy ran this workflow under its sandbox rule; it leaves the field out otherwise. */
  sandboxed?: boolean;
}

export interface RunRecord {
  id: string;
  name: string;
  sessionId: string;
  ts: number;
  durationMs: number;
  status: string;
  completed: number;
  total: number;
  pausedAt: number | null;
  error: string | null;
  steps: { tool: string; success: boolean | null; summary: string; error: string | null; artifactId: string | null; cacheHit: boolean }[];
  /**
   * Sandbox confinement of this run (PRC-67): "confirmed" when the proxy answered `sandboxed: true`, "unconfirmed"
   * when the run asked for the sandbox and the proxy's answer did not confirm it (its steps ran without the rule).
   * Left out when the run did not ask for the sandbox; runs saved before this field have none.
   */
  sandbox?: "confirmed" | "unconfirmed";
}

interface WorkflowsVault {
  schema: 1;
  items: SavedWorkflow[];
  runs: RunRecord[];
  /** Missions (desktop phase 9, P24); older saves have none. */
  missions?: Mission[];
  /** Sealed nxmacro/1 JSON texts (CAP-320); older saves have none. */
  macros?: string[];
  /** Sandboxed mission runs toggle (PRC-67); older saves default to false. */
  sandboxedRuns?: boolean;
}

const TEMPLATES: { name: string; description: string; needs?: string; steps: { tool_name: string; args: Record<string, unknown> }[] }[] = [
  { name: "Find the right tools", description: "Ask the router which registered tools fit a task. Read only.", steps: [{ tool_name: "virtual:capability.find", args: { description: "read and summarise a config file" } }] },
  { name: "Recall what we decided", description: "Pull decisions and facts from this session's memory. Read only.", steps: [{ tool_name: "virtual:memory.recall", args: { query: "decision", budget_tokens: 512 } }] },
  {
    name: "Tools, then context",
    description: "Find tools for a task, then recall related memories, in one run.",
    steps: [
      { tool_name: "virtual:capability.find", args: { description: "check repository status" } },
      { tool_name: "virtual:memory.recall", args: { query: "repository", budget_tokens: 256 } },
    ],
  },
  {
    name: "Read a file, then check git",
    description: "Reads README.md and shows the working tree status.",
    needs: "Needs the filesystem and git toolkits",
    steps: [
      { tool_name: "filesystem:read_file", args: { path: "README.md" } },
      { tool_name: "git:git_status", args: { repo_path: "." } },
    ],
  },
];

const RISK_TONE: Record<string, "ok" | "warn" | "danger"> = { readonly: "ok", write: "warn", destructive: "danger" };
const RISK_LABEL: Record<string, string> = { readonly: "Read only", write: "Writes", destructive: "Destructive" };

function RiskBadge({ level }: { level: string }) {
  return <Badge tone={RISK_TONE[level] ?? "danger"}>{RISK_LABEL[level] ?? "Destructive"}</Badge>;
}

/** Risk level of a tool id: built-in, registered, or destructive when unknown (fail closed, like the proxy). */
export function toolLevel(tool: string, cards: readonly { id: string; side_effect_level: string }[]): string {
  const v = VIRTUAL_TOOLS.find((t) => t.id === tool || t.id === `virtual:${tool}`);
  if (v) return v.level;
  const level = cards.find((c) => c.id === tool)?.side_effect_level;
  return level === "readonly" || level === "write" ? level : "destructive";
}

/** Parses the draft into proxy steps, or returns the first problem in plain words. */
export function buildSteps(draft: readonly { tool: string; args: string }[]): { ok: true; steps: { tool_name: string; args: Record<string, unknown> }[] } | { ok: false; error: string } {
  if (draft.length === 0) return { ok: false, error: "Add at least one step." };
  if (draft.length > MAX_STEPS) return { ok: false, error: `A workflow can have at most ${MAX_STEPS} steps.` };
  const steps: { tool_name: string; args: Record<string, unknown> }[] = [];
  let bytes = 0;
  for (const [i, s] of draft.entries()) {
    const n = i + 1;
    if (!/^[A-Za-z0-9_.:-]{1,193}$/.test(s.tool)) return { ok: false, error: `Step ${n}: choose a tool.` };
    const size = new TextEncoder().encode(s.args).length;
    if (size > MAX_STEP_ARGS) return { ok: false, error: `Step ${n}: arguments are larger than 64 KiB.` };
    bytes += size;
    let parsed: unknown;
    try {
      parsed = JSON.parse(s.args.trim() === "" ? "{}" : s.args);
    } catch {
      return { ok: false, error: `Step ${n}: arguments are not valid JSON.` };
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return { ok: false, error: `Step ${n}: arguments must be a JSON object.` };
    steps.push({ tool_name: s.tool, args: parsed as Record<string, unknown> });
  }
  if (bytes > MAX_RUN_BYTES) return { ok: false, error: "The whole workflow is larger than 256 KiB." };
  return { ok: true, steps };
}

/** Pretty-prints a tool summary when it is JSON; otherwise returns it unchanged. */
function pretty(summary: string): string {
  try {
    return JSON.stringify(JSON.parse(summary), null, 2);
  } catch {
    return summary;
  }
}

/**
 * A run's sandbox state as the page may show it: null when the run did not ask for the sandbox, "confirmed" only
 * for exactly that stored value.
 * Security: run records come back from the vault unchecked, so any other value is read as "unconfirmed" and a
 * damaged record can never be shown as sandboxed (fail closed, CWE-636).
 */
export function sandboxOf(run: { sandbox?: unknown }): "confirmed" | "unconfirmed" | null {
  if (run.sandbox === undefined || run.sandbox === null) return null;
  return run.sandbox === "confirmed" ? "confirmed" : "unconfirmed";
}

/**
 * Evidence record for a run (P44): steps, outcome and timing, with every summary redacted. A run that asked for the
 * sandbox gets a "Sandbox" line that says whether the proxy confirmed it, so the record never implies a confinement
 * that did not happen (CWE-451).
 */
export function runMarkdown(run: RunRecord): string {
  const state = sandboxOf(run);
  const sandbox =
    state === "confirmed"
      ? "- Sandbox: confirmed by the proxy (read-only steps only)"
      : state === "unconfirmed"
        ? "- Sandbox: asked for, NOT confirmed by the proxy (the steps ran without it)"
        : null;
  const lines = [
    `# Workflow run: ${run.name}`,
    "",
    `- When: ${new Date(run.ts).toISOString()}`,
    `- Session: ${run.sessionId}`,
    `- Status: ${run.status} (${run.completed} of ${run.total} steps)`,
    `- Duration: ${fmtDuration(run.durationMs)}`,
    ...(sandbox ? [sandbox] : []),
    run.error ? `- Note: ${redact(run.error)}` : "",
    "",
  ];
  run.steps.forEach((s, i) => {
    lines.push(`## Step ${i + 1}: ${s.tool}`, "", `Result: ${s.success === null ? "not run" : s.success ? "success" : "failed"}${s.cacheHit ? " (cache hit)" : ""}`);
    if (s.error) lines.push("", `Error: ${redact(s.error)}`);
    if (s.summary) lines.push("", "```", redact(s.summary).slice(0, 4000), "```");
    lines.push("");
  });
  return lines.filter((l, i, a) => !(l === "" && a[i - 1] === "")).join("\n");
}

async function readVault(bridge: Bridge): Promise<WorkflowsVault> {
  const r = await bridge.vault.read<WorkflowsVault>("workflows");
  if (r.ok && r.value && r.value.schema === 1 && Array.isArray(r.value.items) && Array.isArray(r.value.runs)) {
    // SECURITY: stored missions are re-checked; a damaged entry is dropped rather than trusted (CWE-20).
    const missions = (Array.isArray(r.value.missions) ? r.value.missions : []).map(cleanMission).filter((m): m is Mission => m !== null).slice(0, MAX_MISSIONS);
    const macros = (Array.isArray(r.value.macros) ? r.value.macros : []).filter((m): m is string => typeof m === "string" && m.length <= 1024 * 1024).slice(0, MAX_SAVED);
    return { ...r.value, missions, macros };
  }
  return { schema: 1, items: [], runs: [] };
}

interface WorkflowStore {
  store: WorkflowsVault;
  save: (next: WorkflowsVault) => void;
}

/** One copy of the saved workflows and run history for the whole view, so tabs never overwrite each other. */
function useWorkflowStore(): WorkflowStore {
  const bridge = useBridge();
  const [store, setStore] = useState<WorkflowsVault>({ schema: 1, items: [], runs: [] });
  useEffect(() => {
    void readVault(bridge).then(setStore);
  }, [bridge]);
  const save = (next: WorkflowsVault) => {
    setStore(next);
    void bridge.vault.write("workflows", next).then((r) => {
      if (!r.ok) toast("info", "Saved for this session only", r.error ?? "The encrypted store is not available.");
    });
  };
  return { store, save };
}

function StepEditor({
  step,
  index,
  count,
  cards,
  onChange,
  onMove,
  onRemove,
}: {
  step: DraftStep;
  index: number;
  count: number;
  cards: ToolCardLite[];
  onChange: (s: DraftStep) => void;
  onMove: (dir: -1 | 1) => void;
  onRemove: () => void;
}) {
  const level = toolLevel(step.tool, cards);
  const known = VIRTUAL_TOOLS.some((t) => t.id === step.tool) || cards.some((c) => c.id === step.tool);
  const options = [
    { value: "", label: "Choose a tool…" },
    ...VIRTUAL_TOOLS.map((t) => ({ value: t.id, label: `${t.id} (built in)` })),
    ...cards.map((c) => ({ value: c.id, label: c.id })),
    ...(step.tool && !known ? [{ value: step.tool, label: `${step.tool} (not registered)` }] : []),
  ];
  const purpose = VIRTUAL_TOOLS.find((t) => t.id === step.tool)?.purpose ?? cards.find((c) => c.id === step.tool)?.one_line_purpose;
  return (
    <div className="card flat step-card">
      <div className="row">
        <span className="step-num" aria-hidden="true">
          {index + 1}
        </span>
        <Select
          aria-label={`Tool for step ${index + 1}`}
          value={step.tool}
          onChange={(e) => {
            const tool = e.target.value;
            const v = VIRTUAL_TOOLS.find((t) => t.id === tool);
            onChange({ ...step, tool, args: step.args.trim() === "" || step.args.trim() === "{}" ? JSON.stringify(v?.example ?? {}, null, 2) : step.args });
          }}
          options={options}
          style={{ flex: 1, minWidth: 220 }}
        />
        {step.tool ? <RiskBadge level={level} /> : null}
        {step.tool && !known ? <Badge tone="warn">Not registered</Badge> : null}
        <Button size="sm" variant="ghost" icon="chevronUp" label="Move up" disabled={index === 0} onClick={() => onMove(-1)} />
        <Button size="sm" variant="ghost" icon="chevronDown" label="Move down" disabled={index === count - 1} onClick={() => onMove(1)} />
        <Button size="sm" variant="ghost" icon="trash" label={`Remove step ${index + 1}`} onClick={onRemove} />
      </div>
      {purpose ? <div className="small muted">{purpose}</div> : null}
      <TextArea aria-label={`Arguments for step ${index + 1} (JSON)`} className="mono" rows={4} value={step.args} spellCheck={false} onChange={(e) => onChange({ ...step, args: e.target.value })} />
    </div>
  );
}

/** What to do about a run the proxy did not confirm as sandboxed; shown on the run and on the Sandboxed runs card. */
const SANDBOX_FIX = "A NEXUS Proxy older than this app does not know sandboxed runs. Use the proxy that came with this app, then run the mission again.";

/**
 * One run's outcome: status, the sandbox state the proxy confirmed (if the run asked for it), notes and every step.
 * Security: "Sandboxed" is shown only for a run the proxy confirmed; a run that asked for the sandbox without that
 * confirmation gets a "Not sandboxed" badge and an alert, never silence (CWE-451).
 */
function RunResult({ run }: { run: RunRecord }) {
  const tone = run.status === "completed" ? "ok" : run.status === "paused" ? "warn" : "danger";
  const policyPause = run.error?.includes("has not granted") ?? false;
  const sandbox = sandboxOf(run);
  return (
    <div className="stack">
      <div className="row">
        <Badge tone={tone}>{run.status === "completed" ? "Completed" : run.status === "paused" ? "Paused" : run.status}</Badge>
        {/* SECURITY: taken from the proxy's answer (executeWorkflow), not from the switch (CWE-451). */}
        {sandbox === "confirmed" ? <Badge tone="ok">Sandboxed</Badge> : null}
        {sandbox === "unconfirmed" ? <Badge tone="danger">Not sandboxed</Badge> : null}
        <span className="small muted">
          {run.completed} of {run.total} steps · {fmtDuration(run.durationMs)} · {fmtRelative(run.ts)}
        </span>
        <span style={{ flex: 1 }} />
        <Button size="sm" variant="ghost" icon="copy" onClick={() => void navigator.clipboard?.writeText(runMarkdown(run)).then(() => toast("ok", "Evidence record copied", "Tool output was redacted first."))}>
          Copy evidence record
        </Button>
      </div>
      {sandbox === "unconfirmed" ? (
        <Callout tone="danger" title="This run was not sandboxed.">
          Sandboxed runs were on, but the proxy did not confirm the sandbox, so this run was not confined: steps that write or delete ran wherever the proxy has a grant for them. {SANDBOX_FIX}
        </Callout>
      ) : null}
      {run.error ? (
        <Callout tone="warn" title={policyPause ? "The proxy paused this run." : "Note."}>
          {run.error}
          {/* A pause in a confirmed sandboxed run comes from the sandbox rule, which also stops built-in write tools. */}
          {policyPause
            ? sandbox === "confirmed"
              ? " Sandboxed runs are on, so the proxy runs read-only steps only and stops at the first step that writes or deletes."
              : " The proxy only runs write and destructive tools it was started with a grant for, and NEXUS Desktop grants none by default. Read-only and built-in tools always run."
            : ""}
        </Callout>
      ) : null}
      {run.steps.map((s, i) => (
        <div key={i} className="card flat step-card">
          <div className="row">
            <span className="step-num" aria-hidden="true">
              {i + 1}
            </span>
            <span className="mono small" style={{ flex: 1 }}>
              {s.tool}
            </span>
            {s.success === null ? <Badge>Not run</Badge> : s.success ? <Badge tone="ok" icon="check">Success</Badge> : <Badge tone="danger">Failed</Badge>}
            {s.cacheHit ? <Badge tone="info">Cache hit</Badge> : null}
            {s.artifactId ? <Badge tone="accent">Airlock {s.artifactId.slice(0, 8)}</Badge> : null}
          </div>
          {s.error ? <div className="small" style={{ color: "var(--danger)" }}>{s.error}</div> : null}
          {s.summary ? <CodeBlock code={pretty(s.summary).slice(0, 20_000)} label={`Step ${i + 1} output`} /> : null}
        </div>
      ))}
    </div>
  );
}

/**
 * Runs steps through the proxy's workflow pipeline and turns the answer into a run record.
 * @param bridge the shell bridge (or the demo bridge in the browser preview).
 * @param name the workflow's name for the record; an empty name becomes "Untitled workflow".
 * @param sessionId the proxy session the run belongs to.
 * @param steps the tool steps, already checked by buildSteps.
 * @param sandboxed ask the proxy for its sandbox rule (PRC-67): read-only steps run, the run pauses at the first
 *        step that writes or deletes. Mission runs pass the "Run missions in a sandbox" switch; other runs do not
 *        ask for it.
 * @returns the run record, or the error. The record's `sandbox` is set only when `sandboxed` was asked for:
 *          "confirmed" when the proxy answered `sandboxed: true`, otherwise "unconfirmed".
 * Security: goes through bridge.proxy.call("workflowsExecute"), which the shell confirms in a native dialog and
 * audits; tool summaries are capped at 20,000 characters each (CWE-400). The sandbox state in the record is the
 * proxy's own answer, so the page cannot report a confinement the proxy did not apply (CWE-451).
 */
export async function executeWorkflow(
  bridge: Bridge,
  name: string,
  sessionId: string,
  steps: { tool_name: string; args: Record<string, unknown> }[],
  sandboxed = false,
): Promise<{ ok: true; record: RunRecord } | { ok: false; error: string; declined?: boolean }> {
  const started = performance.now();
  const r = await bridge.proxy.call<WorkflowResponse>("workflowsExecute", { session_id: sessionId, steps, sandboxed });
  if (!r.ok) return { ok: false, error: r.error, declined: r.declined };
  const res = r.data;
  // SECURITY: only the proxy enforces the sandbox rule, so only its answer proves it. The proxy echoes
  // `sandboxed: true` when it applied the rule; one built before PRC-67 ignores the request field and answers
  // without it. Anything but a JSON `true` therefore counts as not confirmed (fail closed, CWE-636), and the page
  // then says the run was not sandboxed instead of repeating the switch (CWE-451).
  const sandbox: RunRecord["sandbox"] = sandboxed ? (res.sandboxed === true ? "confirmed" : "unconfirmed") : undefined;
  return {
    ok: true,
    record: {
      id: newId("run"),
      name: name.trim() || "Untitled workflow",
      sessionId,
      ts: Date.now(),
      durationMs: performance.now() - started,
      status: res.status,
      completed: res.completed_steps,
      total: steps.length,
      pausedAt: res.paused_at_step ?? null,
      error: res.error ?? null,
      steps: steps.map((s, i) => {
        const out = res.results[i];
        return out
          ? { tool: s.tool_name, success: out.success, summary: out.summary.slice(0, 20_000), error: out.error, artifactId: out.raw_artifact_id, cacheHit: out.cache_hit }
          : { tool: s.tool_name, success: null, summary: "", error: null, artifactId: null, cacheHit: false };
      }),
      // Left out for runs that did not ask for the sandbox, so their saved records keep their old shape.
      ...(sandbox ? { sandbox } : {}),
    },
  };
}

/**
 * What the "Sandboxed runs" card may say (PRC-67).
 * @param on the saved "Run missions in a sandbox" switch.
 * @param runs the run history, newest first.
 * @returns "off" when the switch is off; "unconfirmed" when it is on and the newest run that asked for the sandbox
 *          was not confirmed by the proxy; otherwise "on".
 * Security: the card must not keep saying "On" after the proxy failed to confirm the sandbox for the latest run
 * that asked for it; it says "Not confirmed" until a later run is confirmed (CWE-451, fail closed CWE-636).
 * TODO(security): before the first sandboxed run, "On" only means that runs will ask for the sandbox: the page
 * learns whether the proxy knows the rule from the answer to a run, so the first run with a proxy built before
 * PRC-67 is unconfined and is reported afterwards. Refusing such a run before it starts needs a signal from the
 * proxy that the shell checks first (a run without steps would tell, but every workflow run asks the person).
 */
export function sandboxCardState(on: boolean, runs: readonly { sandbox?: unknown }[]): "off" | "on" | "unconfirmed" {
  if (!on) return "off";
  const latest = runs.map(sandboxOf).find((s) => s !== null);
  return latest === "unconfirmed" ? "unconfirmed" : "on";
}

function Builder({ initial, onRun, store, save }: { initial: SavedWorkflow | null; onRun: (r: RunRecord) => void } & WorkflowStore) {
  const bridge = useBridge();
  const tools = useAsync(() => asLoad(bridge.proxy.call<{ count: number; tools: ToolCardLite[] }>("toolsList")), []);
  const cards = tools.data?.tools ?? [];
  const [name, setName] = useState(initial?.name ?? "Untitled workflow");
  const [sessionId, setSessionId] = useState(initial?.sessionId ?? "desktop");
  const [steps, setSteps] = useState<DraftStep[]>(() =>
    initial ? initial.steps.map((s) => ({ key: newId("st"), tool: s.tool_name, args: JSON.stringify(s.args, null, 2) })) : [{ key: newId("st"), tool: "virtual:capability.find", args: JSON.stringify(VIRTUAL_TOOLS[0].example, null, 2) }],
  );
  const [busy, setBusy] = useState(false);
  const [last, setLast] = useState<RunRecord | null>(null);
  const check = useMemo(() => buildSteps(steps), [steps]);
  const risky = check.ok ? check.steps.filter((s) => toolLevel(s.tool_name, cards) !== "readonly").length : 0;

  const update = (i: number, s: DraftStep) => setSteps(steps.map((x, j) => (j === i ? s : x)));
  const move = (i: number, dir: -1 | 1) => {
    const next = [...steps];
    const [s] = next.splice(i, 1);
    next.splice(i + dir, 0, s);
    setSteps(next);
  };

  const run = async () => {
    if (!check.ok) return toast("danger", "Check the workflow", check.error);
    if (!SESSION_PATTERN.test(sessionId)) return toast("danger", "Check the session id", "Use letters, digits, dot, colon, underscore or hyphen.");
    setBusy(true);
    const r = await executeWorkflow(bridge, name, sessionId, check.steps);
    setBusy(false);
    if (!r.ok) {
      if (r.declined) toast("info", "Cancelled", "You declined the confirmation.");
      else toast("danger", "The workflow did not run", r.error);
      return;
    }
    setLast(r.record);
    onRun(r.record);
  };

  const saveWorkflow = () => {
    if (!check.ok) return toast("danger", "Check the workflow", check.error);
    const trimmed = name.trim().slice(0, 80) || "Untitled workflow";
    const existing = store.items.find((w) => w.name === trimmed);
    const item: SavedWorkflow = { id: existing?.id ?? newId("wf"), name: trimmed, sessionId, steps: check.steps, updatedAt: Date.now() };
    save({ ...store, items: [item, ...store.items.filter((w) => w.id !== item.id)].slice(0, MAX_SAVED) });
    toast("ok", `Saved “${trimmed}”`);
  };

  return (
    <div className="grid cols-2" style={{ alignItems: "start" }}>
      <Card
        title="Steps"
        subtitle="Each step runs one tool with JSON arguments, in order. A step that fails or needs a grant stops the run."
        actions={
          <Button size="sm" icon="plus" disabled={steps.length >= MAX_STEPS} onClick={() => setSteps([...steps, { key: newId("st"), tool: "", args: "{}" }])}>
            Add step
          </Button>
        }
      >
        <div className="stack">
          <div className="row">
            <Field label="Name">
              <Input aria-label="Workflow name" value={name} maxLength={80} onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field label="Session" help="Memories, failures and the task graph are kept per session id. Letters, digits, . : _ -">
              <Input aria-label="Session id" value={sessionId} maxLength={128} onChange={(e) => setSessionId(e.target.value)} />
            </Field>
          </div>
          {tools.loading && !tools.data ? <Skeleton lines={2} /> : null}
          {tools.error && !tools.data ? <Callout tone="info">Registered tools could not be loaded ({tools.error}). Built-in tools still work.</Callout> : null}
          {steps.map((s, i) => (
            <StepEditor key={s.key} step={s} index={i} count={steps.length} cards={cards} onChange={(n) => update(i, n)} onMove={(d) => move(i, d)} onRemove={() => setSteps(steps.filter((_, j) => j !== i))} />
          ))}
          {steps.length === 0 ? <EmptyState icon="flow" title="No steps yet">Add a step, or start from a template.</EmptyState> : null}
          {!check.ok && steps.length > 0 ? <div className="small" style={{ color: "var(--danger)" }}>{check.error}</div> : null}
          <div className="row">
            <Button variant="primary" icon="play" busy={busy} disabled={!check.ok} onClick={() => void run()}>
              Run (asks to confirm)
            </Button>
            <Button icon="download" onClick={saveWorkflow} disabled={!check.ok}>
              Save
            </Button>
            {risky > 0 ? <span className="small muted">{risky} step{risky === 1 ? "" : "s"} can change things.</span> : null}
          </div>
        </div>
      </Card>
      <Card title="Result" subtitle="Output of the last run in this window.">
        {last ? <RunResult run={last} /> : <EmptyState icon="play" title="Not run yet">Run the workflow to see each step's output here.</EmptyState>}
      </Card>
    </div>
  );
}

function SavedList({ onLoad, store, save }: { onLoad: (w: SavedWorkflow) => void } & WorkflowStore) {
  if (store.items.length === 0) return <Card><EmptyState icon="flow" title="No saved workflows">Build one and press Save. Saved workflows are stored encrypted on this computer.</EmptyState></Card>;
  return (
    <Card title="Saved workflows" subtitle={`${store.items.length} saved on this computer`}>
      <ul className="checklist">
        {store.items.map((w) => (
          <li key={w.id}>
            <span style={{ flex: 1, minWidth: 0 }}>
              <strong>{w.name}</strong> <span className="small muted">· {w.steps.length} steps · session {w.sessionId} · {fmtRelative(w.updatedAt)}</span>
            </span>
            <Button size="sm" onClick={() => onLoad(w)}>
              Open
            </Button>
            <Button size="sm" variant="ghost" icon="trash" label={`Delete ${w.name}`} onClick={() => save({ ...store, items: store.items.filter((x) => x.id !== w.id) })} />
          </li>
        ))}
      </ul>
    </Card>
  );
}

function History({ store, save }: WorkflowStore) {
  const [open, setOpen] = useState<string | null>(null);
  if (store.runs.length === 0) return <Card><EmptyState icon="activity" title="No runs yet">Runs appear here with every step's result. Kept on this computer, newest {MAX_RUNS}.</EmptyState></Card>;
  return (
    <Card title="Run history" subtitle="Kept encrypted on this computer" actions={<Button size="sm" variant="ghost" icon="trash" onClick={() => save({ ...store, runs: [] })}>Clear history</Button>}>
      <div className="stack">
        {store.runs.map((r) => (
          <div key={r.id} className="card flat" style={{ padding: 12 }}>
            <button type="button" className="row unstyled" style={{ width: "100%" }} aria-expanded={open === r.id} onClick={() => setOpen(open === r.id ? null : r.id)}>
              <Badge tone={r.status === "completed" ? "ok" : r.status === "paused" ? "warn" : "danger"}>{r.status}</Badge>
              <strong>{r.name}</strong>
              <span className="small muted" style={{ flex: 1, textAlign: "left" }}>
                {r.completed}/{r.total} steps · {fmtRelative(r.ts)}
              </span>
            </button>
            {open === r.id ? (
              <div style={{ marginTop: 10 }}>
                <RunResult run={r} />
              </div>
            ) : null}
          </div>
        ))}
      </div>
    </Card>
  );
}

const CHECK_KINDS: { value: CheckKind; label: string }[] = [
  { value: "completed", label: "The run finished without pausing" },
  { value: "allSucceeded", label: "Every step succeeded" },
  { value: "stepSucceeded", label: "A given step succeeded" },
  { value: "contains", label: "Output contains text" },
  { value: "notContains", label: "Output does not contain text" },
];

/**
 * Missions (desktop plan P24): a goal, a saved workflow and acceptance checks; "Run and check" runs the workflow
 * (the shell asks first) and marks the mission passed only when every check passes.
 */
function Missions({ store, save, onRun }: WorkflowStore & { onRun: (r: RunRecord) => void }) {
  const bridge = useBridge();
  const missions = store.missions ?? [];
  const [goal, setGoal] = useState("");
  const [workflowId, setWorkflowId] = useState(store.items[0]?.id ?? "");
  const [checks, setChecks] = useState<AcceptanceCheck[]>([{ kind: "allSucceeded", step: 0, text: "" }]);
  const [busy, setBusy] = useState<string | null>(null);

  const setCheck = (i: number, c: Partial<AcceptanceCheck>) => setChecks(checks.map((x, j) => (j === i ? { ...x, ...c } : x)));
  const cleaned = checks.map(cleanCheck);
  const valid = goal.trim().length > 0 && store.items.some((w) => w.id === workflowId) && cleaned.length > 0 && cleaned.every((c) => c !== null);

  const add = () => {
    if (!valid) return;
    const m: Mission = { id: newId("ms"), goal: goal.trim().slice(0, 500), workflowId, checks: cleaned as AcceptanceCheck[], last: null, updatedAt: Date.now() };
    save({ ...store, missions: [m, ...missions].slice(0, MAX_MISSIONS) });
    setGoal("");
    toast("ok", "Mission saved");
  };

  const runMission = async (m: Mission) => {
    const wf = store.items.find((w) => w.id === m.workflowId);
    if (!wf) return toast("danger", "The workflow of this mission was deleted");
    setBusy(m.id);
    // The same saved value the switch shows, so a run asks for the sandbox exactly when the card says it is on.
    const sandboxed = Boolean(store.sandboxedRuns);
    // SECURITY: the run goes through the shell's confirmation like any workflow run (CWE-862).
    const r = await executeWorkflow(bridge, wf.name, wf.sessionId, wf.steps, sandboxed);
    setBusy(null);
    if (!r.ok) {
      if (r.declined) toast("info", "Cancelled", "You declined the confirmation.");
      else toast("danger", "The workflow did not run", r.error);
      return;
    }
    // evaluateChecks fails the mission when the run asked for the sandbox and the proxy did not confirm it.
    const result = evaluateChecks(r.record, m.checks);
    const next = missions.map((x) => (x.id === m.id ? { ...x, last: result, updatedAt: Date.now() } : x));
    save({ ...store, runs: [r.record, ...store.runs].slice(0, MAX_RUNS), missions: next });
    onRun(r.record);
    // SECURITY: an unconfined run that was meant to be sandboxed is said at once and in the danger tone, instead of
    // the usual result message (CWE-451). The card and the run's record keep saying it afterwards.
    if (r.record.sandbox === "unconfirmed") toast("danger", "This run was not sandboxed", "The proxy did not confirm the sandbox, so the mission is marked as not passed.");
    else toast(result.passed ? "ok" : "info", result.passed ? "Mission accomplished" : "Not there yet", `${result.checks.filter((c) => c.ok).length} of ${result.checks.length} checks passed`);
  };
  // What the card says: the saved switch, corrected by what the proxy confirmed for the newest sandboxed run.
  const sandbox = sandboxCardState(Boolean(store.sandboxedRuns), store.runs);

  return (
    <div className="stack">
      <div className="grid cols-2" style={{ alignItems: "start" }}>
        <Card title="New mission" subtitle="Say what done looks like, pick the workflow that works toward it, and add the checks that prove it.">
          {store.items.length === 0 ? (
            <EmptyState icon="flow" title="Save a workflow first">
              A mission runs one of your saved workflows.
            </EmptyState>
          ) : (
            <div className="stack">
              <Field label="Goal" htmlFor="ms-goal">
                <TextArea id="ms-goal" rows={2} maxLength={500} value={goal} onChange={(e) => setGoal(e.target.value)} placeholder="For example: the repository status is clean and the README mentions the new flag" />
              </Field>
              <Field label="Workflow" htmlFor="ms-wf">
                <Select id="ms-wf" value={workflowId} onChange={(e) => setWorkflowId(e.target.value)} options={store.items.map((w) => ({ value: w.id, label: w.name }))} />
              </Field>
              {checks.map((c, i) => (
                <div className="row" key={i} role="group" aria-label={`Check ${i + 1}`}>
                  <Select aria-label={`Check ${i + 1} kind`} value={c.kind} onChange={(e) => setCheck(i, { kind: e.target.value as CheckKind, step: e.target.value === "stepSucceeded" ? Math.max(1, c.step) : c.step })} options={CHECK_KINDS} />
                  {c.kind === "stepSucceeded" || c.kind === "contains" || c.kind === "notContains" ? (
                    <Input aria-label={`Check ${i + 1} step (0 for any)`} type="number" min={c.kind === "stepSucceeded" ? 1 : 0} max={32} style={{ width: 80 }} value={c.step} onChange={(e) => setCheck(i, { step: Number(e.target.value) })} />
                  ) : null}
                  {c.kind === "contains" || c.kind === "notContains" ? (
                    <Input aria-label={`Check ${i + 1} text`} placeholder="plain text" maxLength={200} value={c.text} onChange={(e) => setCheck(i, { text: e.target.value })} />
                  ) : null}
                  <Button size="sm" variant="ghost" icon="x" label={`Remove check ${i + 1}`} disabled={checks.length === 1} onClick={() => setChecks(checks.filter((_, j) => j !== i))} />
                </div>
              ))}
              <div className="row">
                <Button size="sm" icon="plus" disabled={checks.length >= MAX_CHECKS} onClick={() => setChecks([...checks, { kind: "contains", step: 0, text: "" }])}>
                  Add check
                </Button>
                <Button variant="primary" icon="check" disabled={!valid} onClick={add}>
                  Save mission
                </Button>
              </div>
            </div>
          )}
        </Card>
        <Card
          title="Sandboxed runs"
          subtitle="Run a mission's tools with sandbox confinement (read-only steps only; write/destructive actions blocked)."
          actions={
            // SECURITY: "On" is shown only while nothing contradicts it; after a run the proxy did not confirm, the
            // badge says "Not confirmed" in the danger tone (sandboxCardState; CWE-451).
            <Badge tone={sandbox === "on" ? "ok" : sandbox === "unconfirmed" ? "danger" : "neutral"}>{sandbox === "on" ? "On" : sandbox === "unconfirmed" ? "Not confirmed" : "Off"}</Badge>
          }
        >
          <div className="stack">
            <Switch
              label="Run missions in a sandbox"
              checked={Boolean(store.sandboxedRuns)}
              onChange={(checked) => save({ ...store, sandboxedRuns: checked })}
            />
            {sandbox === "unconfirmed" ? (
              <Callout tone="danger" title="The last sandboxed run was not sandboxed.">
                The proxy did not confirm the sandbox, so that run was not confined: steps that write or delete ran wherever the proxy has a grant for them. {SANDBOX_FIX}
              </Callout>
            ) : null}
            <Callout tone="info">
              When enabled, mission workflows run with <code>sandboxed=true</code>: the proxy blocks write and destructive tool steps while keeping standard confirmations and audits. Read-only steps still run on this computer: this is a rule in the proxy, not a separate environment. Each run in History says whether the proxy confirmed the sandbox.
            </Callout>
          </div>
        </Card>
      </div>
      <Card title="Missions" subtitle="Checks compare plain text; a mission passes only when every check passes.">
        {missions.length === 0 ? (
          <EmptyState icon="sparkles" title="No missions yet">
            Save one above.
          </EmptyState>
        ) : (
          <div className="stack">
            {missions.map((m) => {
              const wf = store.items.find((w) => w.id === m.workflowId);
              return (
                <Card
                  key={m.id}
                  flat
                  title={m.goal}
                  subtitle={wf ? `Workflow: ${wf.name}` : "Its workflow was deleted"}
                  actions={
                    <div className="row">
                      {m.last ? <Badge tone={m.last.passed ? "ok" : "warn"}>{m.last.passed ? "Passed" : "Not passed"} {fmtRelative(m.last.ts)}</Badge> : <Badge tone="neutral">Not run</Badge>}
                      <Button size="sm" variant="primary" icon="play" busy={busy === m.id} disabled={!wf} onClick={() => void runMission(m)}>
                        Run and check
                      </Button>
                      <Button size="sm" variant="ghost" icon="trash" label="Delete mission" onClick={() => save({ ...store, missions: missions.filter((x) => x.id !== m.id) })} />
                    </div>
                  }
                >
                  <ul className="checklist">
                    {(m.last?.checks ?? m.checks.map((c) => ({ label: checkLabel(c), ok: null as boolean | null }))).map((c, i) => (
                      <li key={i}>
                        <span style={{ flex: 1 }}>{c.label}</span>
                        {c.ok === null ? <Badge tone="neutral">Not run</Badge> : <Badge tone={c.ok ? "ok" : "danger"}>{c.ok ? "Passed" : "Failed"}</Badge>}
                      </li>
                    ))}
                  </ul>
                </Card>
              );
            })}
          </div>
        )}
      </Card>
    </div>
  );
}

/** Workflows › Macros: save the Tools recording as a macro, import one, see its graph, fill parameters, run it. */
function Macros({ store, save }: WorkflowStore) {
  const bridge = useBridge();
  const tools = useAsync(() => asLoad(bridge.proxy.call<{ count: number; tools: ToolCardLite[] }>("toolsList")), []);
  const [parsed, setParsed] = useState<{ text: string; macro: Macro | null; error: string | null }[]>([]);
  const [name, setName] = useState("my_macro");
  const [paramText, setParamText] = useState("");
  const [importText, setImportText] = useState("");
  const [values, setValues] = useState<Record<string, Record<string, string>>>({});
  const [runs, setRuns] = useState<Record<string, MacroStepRun[]>>({});
  const [busy, setBusy] = useState<string | null>(null);
  useEffect(() => {
    // SECURITY: every stored macro is re-verified (seal + structure) on load; a damaged one is shown as an error.
    void Promise.all((store.macros ?? []).map(async (text) => {
      try {
        return { text, macro: await parseMacro(text), error: null };
      } catch (e) {
        return { text, macro: null, error: e instanceof Error ? e.message : String(e) };
      }
    })).then(setParsed);
  }, [store.macros]);
  const pinnable = () => (tools.data?.tools ?? []).map(pinnableFromCard);
  const add = (text: string) => save({ ...store, macros: [text, ...(store.macros ?? []).filter((m) => m !== text)].slice(0, MAX_SAVED) });
  const saveRecording = async () => {
    const params: Record<string, Json> = {};
    for (const line of paramText.split("\n").map((l) => l.trim()).filter(Boolean)) {
      const i = line.indexOf("=");
      if (i < 1) return toast("danger", "Parameters", "Use one name=value per line, for example file=notes/a.txt");
      const raw = line.slice(i + 1).trim();
      let v: Json = raw;
      try {
        v = JSON.parse(raw) as Json;
      } catch {
        v = raw;
      }
      params[line.slice(0, i).trim()] = v;
    }
    try {
      const m = await desktopRecording.recorder.finish(name, params, pinnable());
      add(JSON.stringify(await sealMacro(m)));
      desktopRecording.recorder.clear();
      toast("ok", "Macro saved", `${m.steps.length} steps, ${Object.keys(m.params).length} parameters`);
    } catch (e) {
      toast("danger", "Could not save the macro", e instanceof Error ? e.message : String(e));
    }
  };
  const importMacro = async () => {
    try {
      await parseMacro(importText);
      add(importText.trim());
      setImportText("");
    } catch (e) {
      toast("danger", "Macro refused", e instanceof Error ? e.message : String(e));
    }
  };
  const run = async (key: string, m: Macro) => {
    setBusy(key);
    const progress: MacroStepRun[] = [];
    try {
      await runMacro(m, values[key] ?? {}, pinnable(), async (tool, args) => {
        const r = await bridge.proxy.call("toolsExecute", { tool_name: tool, args });
        if (!r.ok) throw new Error(r.error ?? "tool failed");
        return unwrapExecuteResult(r.data);
      }, (r) => {
        progress.push(r);
        setRuns((x) => ({ ...x, [key]: [...progress] }));
      });
    } catch (e) {
      toast("danger", "Macro stopped", e instanceof Error ? e.message : String(e));
    }
    setBusy(null);
  };
  return (
    <div className="stack">
      <Card title="Record" subtitle="Turn on “Record into a macro” when running tools in Tools. Values you copy from one result into the next tool become links.">
        <div className="stack">
          <span className="small muted">{desktopRecording.recorder.length} calls recorded</span>
          <Field label="Macro name">
            <Input aria-label="Macro name" value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label="Parameters" hint="One name=value per line: the value you used while recording becomes a fill-in field.">
            <TextArea aria-label="Macro parameters" className="mono" rows={3} value={paramText} onChange={(e) => setParamText(e.target.value)} />
          </Field>
          <div>
            <Button variant="primary" icon="plus" disabled={desktopRecording.recorder.length === 0 || tools.data === undefined} onClick={() => void saveRecording()}>
              Save recording as macro
            </Button>
          </div>
          <Field label="Import a macro (nxmacro/1 JSON)">
            <TextArea aria-label="Macro JSON" className="mono" rows={3} value={importText} onChange={(e) => setImportText(e.target.value)} />
          </Field>
          <div>
            <Button disabled={importText.trim() === ""} onClick={() => void importMacro()}>
              Import
            </Button>
          </div>
        </div>
      </Card>
      {parsed.length === 0 ? <EmptyState title="No macros yet">Record tool calls in Tools, then save them here.</EmptyState> : null}
      {parsed.map(({ text, macro, error }, i) => {
        const key = macro ? `${macro.name}-${i}` : `bad-${i}`;
        if (!macro) return <Callout key={key} tone="danger">A saved macro failed its check and will not run: {error}</Callout>;
        const status = new Map((runs[key] ?? []).map((r) => [r.id, r.ok ? "done" : "failed"]));
        return (
          <Card key={key} title={macro.name} subtitle={`${macro.steps.length} steps`}>
            <div className="stack">
              <ToolResultCard card={cardFor(`macro:${macro.name}`, macroGraph(macro, status))} onAction={() => undefined} />
              {Object.keys(macro.params).map((p) => (
                <Field key={p} label={`${p} *`}>
                  <Input aria-label={p} value={values[key]?.[p] ?? ""} onChange={(e) => setValues({ ...values, [key]: { ...values[key], [p]: e.target.value } })} />
                </Field>
              ))}
              {(runs[key] ?? []).filter((r) => !r.ok).map((r) => (
                <Callout key={r.id} tone="danger">{r.id} {r.tool}: {r.error}</Callout>
              ))}
              <div className="row">
                <Button variant="primary" icon="play" busy={busy === key} onClick={() => void run(key, macro)}>
                  Run
                </Button>
                <Button onClick={() => void navigator.clipboard?.writeText(text)}>Copy JSON</Button>
                <Button variant="danger" onClick={() => save({ ...store, macros: (store.macros ?? []).filter((m) => m !== text) })}>
                  Delete
                </Button>
              </div>
            </div>
          </Card>
        );
      })}
    </div>
  );
}

export function WorkflowsView() {
  const [tab, setTab] = useState<"build" | "saved" | "templates" | "missions" | "macros" | "loop" | "history">("build");
  const [loaded, setLoaded] = useState<{ key: string; wf: SavedWorkflow | null }>({ key: "new", wf: null });
  const { store, save } = useWorkflowStore();
  const open = (wf: SavedWorkflow) => {
    setLoaded({ key: newId("load"), wf });
    setTab("build");
  };
  const recordRun = (r: RunRecord) => save({ ...store, runs: [r, ...store.runs].slice(0, MAX_RUNS) });
  return (
    <Page
      title="Workflows"
      description="Chain tool calls into one run. Read-only steps run straight away; anything that can change things asks you first, and the proxy checks its own policy too."
      actions={
        <Button icon="plus" onClick={() => open({ id: newId("wf"), name: "Untitled workflow", sessionId: "desktop", steps: [], updatedAt: Date.now() })}>
          New workflow
        </Button>
      }
    >
      <Tabs
        label="Workflow sections"
        value={tab}
        onChange={setTab}
        tabs={[
          { value: "build", label: "Build and run" },
          { value: "saved", label: "Saved", count: store.items.length },
          { value: "templates", label: "Templates", count: TEMPLATES.length },
          { value: "missions", label: "Missions", count: store.missions?.length ?? 0 },
          { value: "macros", label: "Macros", count: store.macros?.length ?? 0 },
          { value: "loop", label: "Loop Engineering" },
          { value: "history", label: "History", count: store.runs.length },
        ]}
      />
      {tab === "build" ? <Builder key={loaded.key} initial={loaded.wf} onRun={recordRun} store={store} save={save} /> : null}
      {tab === "saved" ? <SavedList onLoad={open} store={store} save={save} /> : null}
      {tab === "templates" ? (
        <div className="grid cols-3">
          {TEMPLATES.map((t) => (
            <Card key={t.name} title={t.name} subtitle={t.description}>
              <div className="stack">
                <ul className="checklist">
                  {t.steps.map((s, i) => (
                    <li key={i}>
                      <span className="mono small" style={{ flex: 1 }}>
                        {i + 1}. {s.tool_name}
                      </span>
                      <RiskBadge level={toolLevel(s.tool_name, [])} />
                    </li>
                  ))}
                </ul>
                {t.needs ? <Badge tone="info">{t.needs}</Badge> : <Badge tone="ok">Works without MCP servers</Badge>}
                <div>
                  <Button size="sm" variant="primary" onClick={() => open({ id: newId("wf"), name: t.name, sessionId: "desktop", steps: t.steps, updatedAt: Date.now() })}>
                    Use template
                  </Button>
                </div>
              </div>
            </Card>
          ))}
        </div>
      ) : null}
      {tab === "missions" ? <Missions store={store} save={save} onRun={() => undefined} /> : null}
      {tab === "macros" ? <Macros store={store} save={save} /> : null}
      {tab === "loop" ? <LoopEnginePanel /> : null}
      {tab === "history" ? <History store={store} save={save} /> : null}
    </Page>
  );
}
