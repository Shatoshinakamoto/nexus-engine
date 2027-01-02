/**
 * File: claude-ui/src/components/develop/DevelopChecks.tsx
 * Purpose: Develop › Checks (DEV-5): validation checks that prove goals are done, like a local GitHub Actions run.
 *          Checks come from the person, from a model (proposed in chat or over MCP) or from the project's
 *          `.github/workflows` files ("Import GitHub Actions"). Each must be approved once in a native dialog that
 *          shows the exact command; the app then runs it in the attached project folder and keeps the result.
 * Inputs: board checks, attached workspaces. Outputs: develop actions; the shell runs approved commands.
 * Security: the window never runs anything itself; the shell refuses unapproved or changed commands (CWE-78
 *          mitigations: argv without a shell unless the approved argv names one, approval bound to a SHA-256,
 *          reduced environment, time limit, output cap). Output renders as plain preformatted text (CWE-79/CWE-150).
 */

import { useState } from "react";
import { useBridge } from "../../lib/bridge-context";
import { Badge, Button, Callout, Card, CodeBlock, EmptyState, Field, Input, Select, fmtDuration, fmtRelative } from "../ui";
import type { DevPanelProps } from "../../views/Develop";

/** Splits a typed command into words with simple quotes (the shell side re-validates every word). */
export function typedArgv(text: string): string[] {
  const out: string[] = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  for (const m of text.matchAll(re)) out.push(m[1] ?? m[2] ?? m[3] ?? "");
  return out.slice(0, 64);
}

export function WorkspacePicker({ props, value, onChange }: { props: DevPanelProps; value: string; onChange: (id: string) => void }) {
  const bridge = useBridge();
  const [path, setPath] = useState("");
  const attach = async () => {
    // The shell asks in a native dialog that names the folder before attaching it (CWE-862).
    const r = await bridge.workspace.attach(path.trim());
    if (r.ok) {
      await props.refreshWorkspaces();
      onChange(r.workspace.id);
      setPath("");
    }
  };
  const browse = async () => {
    const r = await bridge.dialog.pickFolder();
    if (!r.cancelled && r.paths[0]) setPath(r.paths[0]);
  };
  return (
    <div className="row">
      {props.workspaces.length ? (
        <Select aria-label="Project folder" value={value} onChange={(e) => onChange(e.target.value)} options={props.workspaces.map((w) => ({ value: w.id, label: w.name }))} />
      ) : (
        <>
          <Input aria-label="Folder to attach" value={path} onChange={(e) => setPath(e.target.value)} placeholder="Full path of the project folder" style={{ minWidth: 260 }} />
          <Button size="sm" variant="ghost" icon="folder" onClick={() => void browse()}>
            Browse…
          </Button>
          <Button size="sm" icon="folder" disabled={!path.trim()} onClick={() => void attach()}>
            Attach folder
          </Button>
        </>
      )}
    </div>
  );
}

export default function DevelopChecks(props: DevPanelProps) {
  const checks = props.board.checks.filter((c) => c.projectId === props.projectId);
  const [ws, setWs] = useState(props.workspaces[0]?.id ?? "");
  const [name, setName] = useState("");
  const [cmd, setCmd] = useState("");
  const [workdir, setWorkdir] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const wsId = ws || props.workspaces[0]?.id || "";

  const run = async (id: string) => {
    setBusy(id);
    await props.act("checkRun", { id, workspaceId: wsId });
    setBusy(null);
  };

  return (
    <div className="stack">
      <Card
        title="Validation checks"
        subtitle="Commands that prove a goal is done. A goal with linked checks can only be marked done when they all passed with the command you approved."
        actions={
          <div className="row">
            <WorkspacePicker props={props} value={wsId} onChange={setWs} />
            <Button size="sm" icon="download" disabled={!wsId} onClick={() => void props.act("importWorkflows", { projectId: props.projectId, workspaceId: wsId })}>
              Import GitHub Actions
            </Button>
            <Button
              size="sm"
              variant="primary"
              icon="play"
              disabled={!wsId || busy !== null}
              onClick={async () => {
                for (const c of checks.filter((x) => x.approved)) await run(c.id);
              }}
            >
              Run all approved
            </Button>
          </div>
        }
      >
        {checks.length === 0 ? (
          <EmptyState icon="check" title="No checks yet">
            <p className="muted">Add one below, import the project&apos;s GitHub Actions steps, or ask a planning thread to propose checks for its goals.</p>
          </EmptyState>
        ) : (
          <div className="stack">
            {checks.map((c) => (
              <div key={c.id} className="dev-item">
                <div className="row">
                  <Badge tone={c.passed ? "ok" : c.lastRun ? "danger" : "neutral"}>{c.passed ? "passed" : c.lastRun ? (c.lastRun.timedOut ? "timed out" : "failed") : "not run"}</Badge>
                  <strong>{c.name}</strong>
                  <Badge tone={c.source === "model" ? "info" : "neutral"}>{c.origin || c.source === "imported" ? "from a file" : c.source}</Badge>
                  {c.approved ? <Badge tone="ok">approved</Badge> : <Badge tone="warn">needs approval</Badge>}
                  <span style={{ marginLeft: "auto" }} className="row">
                    {c.approved ? (
                      <>
                        <Button size="sm" icon="play" busy={busy === c.id} disabled={!wsId || (busy !== null && busy !== c.id)} onClick={() => void run(c.id)}>
                          Run
                        </Button>
                        <Button size="sm" variant="ghost" onClick={() => void props.act("checkRevoke", { id: c.id })}>
                          Revoke
                        </Button>
                      </>
                    ) : (
                      <Button size="sm" variant="primary" icon="shield" onClick={() => void props.act("checkApprove", { id: c.id })}>
                        Review and approve
                      </Button>
                    )}
                    <Button size="sm" variant="ghost" icon="trash" label="Remove" onClick={() => void props.act("checkRemove", { id: c.id })} />
                  </span>
                </div>
                <code className="small dev-argv">{c.argv.map((a) => (/\s/.test(a) ? JSON.stringify(a) : a)).join(" ")}</code>
                {c.workdir ? <div className="muted small">in {c.workdir}</div> : null}
                {c.lastRun ? (
                  <details>
                    <summary className="small">
                      Last run {fmtRelative(c.lastRun.at)} · exit {c.lastRun.exitCode ?? "none"} · {fmtDuration(c.lastRun.durationMs)}
                    </summary>
                    <CodeBlock code={c.lastRun.outputTail || "(no output)"} label="Output (last 64 KiB)" />
                  </details>
                ) : null}
              </div>
            ))}
          </div>
        )}
      </Card>
      <Card flat title="Add a check">
        <div className="stack">
          <Field label="Name" htmlFor="dev-check-name">
            <Input id="dev-check-name" value={name} maxLength={200} onChange={(e) => setName(e.target.value)} placeholder="Unit tests" />
          </Field>
          <Field label="Command" htmlFor="dev-check-cmd" hint="Program and arguments; no shell is used unless you name one (bash, pwsh).">
            <Input id="dev-check-cmd" value={cmd} onChange={(e) => setCmd(e.target.value)} placeholder="cargo test --workspace" />
          </Field>
          <Field label="Folder inside the project (optional)" htmlFor="dev-check-dir">
            <Input id="dev-check-dir" value={workdir} onChange={(e) => setWorkdir(e.target.value)} placeholder="claude-ui" />
          </Field>
          <div className="row">
            <Button
              size="sm"
              variant="primary"
              icon="plus"
              disabled={!name.trim() || !cmd.trim()}
              onClick={() =>
                void props.act("checkAdd", { projectId: props.projectId, name, argv: typedArgv(cmd), workdir }).then((r) => {
                  if (r.ok) {
                    setName("");
                    setCmd("");
                    setWorkdir("");
                  }
                })
              }
            >
              Add check
            </Button>
          </div>
        </div>
      </Card>
      <Callout tone="info" title="Checks run on this computer">
        An approved check runs with your account&apos;s rights in the attached folder, without your keys in its environment, for at most its time limit. Read the command before you approve it, above
        all checks proposed by a model.
      </Callout>
    </div>
  );
}
