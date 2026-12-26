/**
 * File: claude-ui/src/components/develop/DevelopFast.tsx
 * Purpose: NTI-41 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): Develop › Quality › Speed up. The "Speed up this
 *          project" card drives the pinned fast-anything program (third_party/fast-anything, MIT OR Apache-2.0 by
 *          EL4CTEO) in the attached folder: scan → ranked list → port with the local NEXUS model → verify → enable,
 *          with disable as the undo. The work happens in the desktop shell (claude-rust core/src/fast_bridge.rs).
 * Inputs: the attached folder id, the person's app command, function ids from the scan, a local model name.
 * Outputs: person actions only (fastScan, fastPort, fastVerify, fastEnable, fastDisable; fastStatus reads).
 * Security:
 *  - The shell shows a native dialog before every scan, port and enable; enable also shows the port's files and the
 *    SHA-256 of its sources and is refused until the port passed verify (fast_bridge.rs, NIST AC-6, CWE-367). This
 *    page cannot skip or answer those dialogs. A model cannot use these actions (only status).
 *  - The app command is split here into an argument list (no shell anywhere, CWE-78) and checked again in the shell.
 *  - All text renders as React text (CWE-79); nothing from the scan becomes HTML or a link.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import type { FastHotspot, FastPort, FastScan, FastStatus } from "../../bridge/develop-types";
import { toast } from "../../lib/store";
import { Badge, Button, Callout, Card, EmptyState, Input, TableWrap } from "../ui";
import { ModelPicker, useLocalModelSpecs } from "../ModelPicker";
import type { DevPanelProps } from "../../views/Develop";

/** One step of the card's pipeline. */
export interface FastStep {
  key: "scan" | "rank" | "port" | "verify" | "enable";
  label: string;
  state: "done" | "todo" | "waiting";
  detail: string;
}

/**
 * Splits what the person typed into an argument list: whitespace separates, "double" or 'single' quotes keep spaces.
 * Returns null for an unclosed quote. Pure (tests/fast-card.test.ts). No shell ever sees the text (CWE-78).
 */
export function splitCommand(text: string): string[] | null {
  const out: string[] = [];
  let cur = "";
  let quote: '"' | "'" | null = null;
  let started = false;
  for (const ch of text) {
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      started = true;
    } else if (/\s/.test(ch)) {
      if (started) out.push(cur);
      cur = "";
      started = false;
    } else {
      cur += ch;
      started = true;
    }
  }
  if (quote) return null;
  if (started) out.push(cur);
  return out;
}

/** NTI-PC-8: the port answer from claude-rust fast_bridge.rs `fast_port`. */
export type PortAnswer = {
  verified?: boolean;
  fix?: string | null;
  /** The model's own closing summary: untrusted text, shown labelled, never used as the verdict. */
  modelSummary?: string | null;
  offline?: boolean;
  fetchCommand?: string | null;
};
export type PortNote = { modelSummary: string | null; fetchCommand: string | null };

/** What the card shows next to a port answer; null when there is nothing to show. React escapes the text. */
export function portNote(v: PortAnswer): PortNote | null {
  const modelSummary = typeof v.modelSummary === "string" && v.modelSummary.trim() ? v.modelSummary.slice(0, 500) : null;
  const fetchCommand = v.offline && typeof v.fetchCommand === "string" && v.fetchCommand.startsWith("cargo fetch ") ? v.fetchCommand.slice(0, 1000) : null;
  return modelSummary || fetchCommand ? { modelSummary, fetchCommand } : null;
}

/** The pipeline from the last status and scan. Pure, so it is unit-tested. */
export function fastSteps(status: FastStatus | null, scan: FastScan | null): FastStep[] {
  const scanned = Boolean(status?.scanned || scan);
  const ports = status?.ports ?? [];
  const worth = scan?.hotspots.filter((h) => h.worth).length ?? null;
  const verified = ports.filter((p) => p.verified);
  const enabled = ports.filter((p) => p.enabled);
  return [
    { key: "scan", label: "Scan the app", state: scanned ? "done" : "todo", detail: scanned ? `Last command: ${(status?.command ?? []).join(" ") || "this session's scan"}` : "Run your app once under the profiler." },
    { key: "rank", label: "Rank what is worth porting", state: scanned ? "done" : "todo", detail: worth === null ? (scanned ? "Scan again to see the ranked list." : "Comes with the scan.") : `${worth} function(s) worth porting.` },
    { key: "port", label: "Port with the local NEXUS model", state: ports.length ? "done" : scanned ? "waiting" : "todo", detail: ports.length ? `${ports.length} port(s).` : "Pick a function and a model." },
    { key: "verify", label: "Verify on recorded real calls", state: verified.length ? "done" : ports.length ? "waiting" : "todo", detail: verified.length ? `${verified.length} passed every recorded call.` : "A port must match the original on every recorded call." },
    { key: "enable", label: "Switch the app over (asks you first)", state: enabled.length ? "done" : verified.length ? "waiting" : "todo", detail: enabled.length ? `${enabled.length} on. Disable switches back.` : "Needs your approval in a dialog that shows the port's files and their SHA-256." },
  ];
}

const TONE = { done: "ok", waiting: "warn", todo: "neutral" } as const;
const pct = (v: number | null) => (v === null ? "?" : `${Math.round(v * 1000) / 10}%`);
const MODEL_KEY = "nexus.develop.fast.model";

export default function DevelopFast(props: DevPanelProps & { workspaceId: string }) {
  const { specs: modelSpecs } = useLocalModelSpecs();
  const ws = props.workspaceId;
  const [status, setStatus] = useState<FastStatus | null>(null);
  const [scan, setScan] = useState<FastScan | null>(null);
  const [command, setCommand] = useState("");
  const [model, setModel] = useState<string>(() => {
    try {
      return window.localStorage.getItem(MODEL_KEY) ?? "";
    } catch {
      return "";
    }
  });
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [fix, setFix] = useState<string | null>(null);
  // NTI-PC-8: what the porting agent's own log said. The model's summary is its own words, never proof: the toast
  // and badges follow fast-anything's verify only. `fetchCommand` is set when its offline `cargo check` lacked crates.
  const [agentNote, setAgentNote] = useState<PortNote | null>(null);

  const load = useCallback(async () => {
    if (!ws) return;
    const r = await props.act("fastStatus", { workspaceId: ws });
    if (r.ok) {
      const v = r.value as FastStatus;
      setStatus(v);
      if (v.command.length && !command) setCommand(v.command.map((a) => (/\s/.test(a) ? `"${a}"` : a)).join(" "));
      setError("");
    } else setError(r.error ?? "Could not read fast-anything's status.");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.act, ws]);
  useEffect(() => {
    void load();
  }, [load]);

  const steps = useMemo(() => fastSteps(status, scan), [status, scan]);

  const run = async (label: string, action: "fastScan" | "fastPort" | "fastVerify" | "fastEnable" | "fastDisable", payload: Record<string, unknown>) => {
    if (busy) return null;
    setBusy(label);
    setFix(null);
    setAgentNote(null);
    try {
      const r = await props.act(action, { workspaceId: ws, ...payload });
      if (!r.ok) {
        const declined = (r as { declined?: boolean }).declined;
        toast(declined ? "info" : "danger", "Speed up", r.error ?? "It did not work.");
        const v = r.value as PortAnswer | undefined;
        if (v?.fix) setFix(v.fix);
        if (action === "fastPort" && v) setAgentNote(portNote(v));
        return null;
      }
      return r.value;
    } finally {
      setBusy(null);
      await load();
    }
  };

  const doScan = async () => {
    const argv = splitCommand(command);
    if (!argv || !argv.length) {
      toast("danger", "Speed up", "Type how your app runs, for example: python3 app.py");
      return;
    }
    const v = (await run("scan", "fastScan", { command: argv })) as FastScan | null;
    if (v) setScan(v);
  };

  const doPort = async (h: FastHotspot) => {
    if (!model.trim()) {
      toast("danger", "Speed up", "Type the local model that writes the port, for example qwen2.5-coder-7b-instruct.");
      return;
    }
    try {
      window.localStorage.setItem(MODEL_KEY, model.trim());
    } catch {
      /* storage may be off; the model name is only a convenience */
    }
    const v = (await run(`port ${h.id}`, "fastPort", { id: h.id, model: model.trim(), attempts: 3 })) as PortAnswer | null;
    if (v) {
      // SECURITY: the verdict comes only from fast-anything's verify (`verified`), never from the model's words.
      toast(v.verified ? "ok" : "info", "Speed up", v.verified ? `${h.id}: ported and verified (fast-anything's own check).` : `${h.id}: ported, but verify did not pass.`);
      if (v.fix) setFix(v.fix);
      setAgentNote(portNote(v));
    }
  };

  if (!ws) {
    return (
      <EmptyState icon="zap" title="Attach the project's folder">
        Speed up works on an attached folder (Chat › Workspace).
      </EmptyState>
    );
  }

  return (
    <div className="stack" aria-label="Speed up this project">
      <Card title="Speed up this project" subtitle="fast-anything finds the slowest functions, the local NEXUS model ports them to Rust, and the port is proven on real recorded calls before your app uses it.">
        <ol className="stack small" aria-label="Speed up steps">
          {steps.map((s) => (
            <li key={s.key} className="row">
              <Badge tone={TONE[s.state]}>{s.state === "done" ? "Done" : s.state === "waiting" ? "Next" : "To do"}</Badge>
              <strong>{s.label}</strong>
              <span className="muted">{s.detail}</span>
            </li>
          ))}
        </ol>
        <Callout tone="info" title="You stay in control">
          Every scan, port and switch-on asks you first in a dialog from NEXUS Desktop. Switching on is offered only
          for a port that passed verify, and the dialog shows its files and their SHA-256. Recorded calls can hold real
          data from your app; they stay in the project's .fast folder.
        </Callout>
      </Card>
      {error ? <Callout tone="danger" title="Speed up">{error}</Callout> : null}

      <Card title="1. Scan" subtitle="How does your app run? fast-anything runs it once under a profiler.">
        <div className="row">
          <Input aria-label="App command" placeholder="python3 app.py" value={command} onChange={(e) => setCommand(e.target.value)} />
          <Button icon="play" disabled={busy !== null} onClick={() => void doScan()}>
            {busy === "scan" ? "Scanning…" : "Scan"}
          </Button>
        </div>
      </Card>

      <Card title="2. Ranked functions" subtitle="Worth porting first, then by share of the run's time.">
        <div className="row">
          <label className="small muted" htmlFor="fast-model">
            Local model
          </label>
          <ModelPicker
            id="fast-model"
            ariaLabel="Local model that writes the port"
            value={model}
            onChange={setModel}
            specs={modelSpecs}
            allowEmpty
            emptyLabel="Choose a local model…"
            placeholder="qwen2.5-coder-7b-instruct"
          />
        </div>
        {scan && scan.hotspots.length ? (
          <TableWrap>
            <table className="table small" aria-label="Ranked functions">
              <thead>
                <tr>
                  <th>Function</th>
                  <th>Where</th>
                  <th>Time share</th>
                  <th>Port?</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {scan.hotspots.map((h) => (
                  <tr key={h.id}>
                    <td>
                      <code>{h.id}</code>
                    </td>
                    <td>{h.file ? `${h.file}${h.line ? `:${h.line}` : ""}` : ""}</td>
                    <td>{pct(h.share)}</td>
                    <td>{h.worth ? <Badge tone="ok">Worth it</Badge> : <span className="muted">{h.whyNot ?? "No"}</span>}</td>
                    <td>
                      {h.worth ? (
                        <Button size="sm" disabled={busy !== null} onClick={() => void doPort(h)}>
                          {busy === `port ${h.id}` ? "Porting…" : "Port with the model"}
                        </Button>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        ) : (
          <p className="small muted">{status?.scanned ? "Scan again to see the ranked list." : "Scan first."}</p>
        )}
      </Card>

      <Card title="3. Ports" subtitle="Verify replays every recorded call. Switch on asks you first; Disable switches back.">
        {status && status.ports.length ? (
          <TableWrap>
            <table className="table small" aria-label="Ports">
              <thead>
                <tr>
                  <th>Function</th>
                  <th>Verify</th>
                  <th>Speed-up per call</th>
                  <th>In use</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {status.ports.map((p: FastPort) => (
                  <tr key={p.id}>
                    <td>
                      <code>{p.id}</code>
                    </td>
                    <td>{p.verified ? <Badge tone="ok">{`Passed ${p.total ?? ""}`.trim()}</Badge> : <Badge tone="warn">{p.built ? "Failed" : "Not built"}</Badge>}</td>
                    <td>{p.speedup ? `${Math.round(p.speedup * 10) / 10}×` : "?"}</td>
                    <td>{p.enabled ? <Badge tone="ok">On</Badge> : <span className="muted">Off</span>}</td>
                    <td className="row">
                      <Button size="sm" variant="ghost" disabled={busy !== null} onClick={() => void run(`verify ${p.id}`, "fastVerify", { id: p.id })}>
                        Verify
                      </Button>
                      {p.enabled ? (
                        <Button size="sm" variant="ghost" disabled={busy !== null} onClick={() => void run(`disable ${p.id}`, "fastDisable", { id: p.id })}>
                          Disable
                        </Button>
                      ) : (
                        <Button size="sm" disabled={busy !== null || !p.verified} title={p.verified ? "Asks you in a dialog first" : "Verify must pass first"} onClick={() => void run(`enable ${p.id}`, "fastEnable", { id: p.id })}>
                          Switch on…
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        ) : (
          <p className="small muted">No ports yet.</p>
        )}
        {agentNote?.fetchCommand ? (
          <Callout tone="warn" title="Rust crates are not downloaded yet">
            <p className="small">
              The agent checks its code offline, and this computer does not have the port&apos;s crates yet. This is not a fault in the code. Run this once
              with network, then port again:
            </p>
            <pre className="small">{agentNote.fetchCommand}</pre>
          </Callout>
        ) : null}
        {agentNote?.modelSummary ? (
          <Callout tone="info" title="The model said (its own words, not a check)">
            <p className="small muted">Only the Verify result above counts: it replays the recorded calls. A model can claim it verified when it did not.</p>
            <pre className="small">{agentNote.modelSummary}</pre>
          </Callout>
        ) : null}
        {fix ? (
          <Callout tone="warn" title="What verify said">
            <pre className="small">{fix}</pre>
          </Callout>
        ) : null}
      </Card>
    </div>
  );
}
