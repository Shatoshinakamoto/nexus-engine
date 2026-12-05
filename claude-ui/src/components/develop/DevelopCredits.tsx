/**
 * File: claude-ui/src/components/develop/DevelopCredits.tsx
 * Purpose: Develop › Credits (DEV-7): find and credit borrowed work. Two ways, as the owner asked:
 *          - Local scan (traditional): the shell reads the attached project folder for attribution lines
 *            ("Attribution:", "ported from", SPDX and copyright lines) and links to GitHub, GitLab, Codeberg,
 *            Bitbucket, SourceHut, Gitee, Hugging Face and arXiv; each finding gets code-search links on GitHub and
 *            its alternatives so the person can look for the original.
 *          - AI review (default): the findings go to a Credits thread on a LOCAL model (the NEXUS runtime or Ollama
 *            through the proxy), which suggests credit entries with ```nexus-develop blocks.
 *          Confirmed credits export as a CREDITS.md table.
 * Inputs: board credits, scan findings. Outputs: develop actions.
 * Security: the scan is read-only, confined to the attached folder and skips secret files (shell side); a model can
 *          only suggest credits, the person confirms (AC-6); only github.com links open from the app (CWE-601),
 *          the rest are shown as text to copy. No web page is fetched by the app here.
 */

import { useState } from "react";
import type { CreditFinding, CreditStatus } from "../../bridge/develop-types";
import { creditsMarkdown, searchLinks } from "../../lib/develop";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { Badge, Button, Card, CodeBlock, Segmented, TableWrap } from "../ui";
import { WorkspacePicker } from "./DevelopChecks";
import type { DevPanelProps } from "../../views/Develop";

const STATUS_TONE: Record<CreditStatus, "ok" | "warn" | "neutral"> = { confirmed: "ok", suggested: "warn", rejected: "neutral" };

function nameFromUrl(url: string | null, fallback: string): string {
  if (!url) return fallback.slice(0, 80);
  try {
    const u = new URL(url);
    const parts = u.pathname.split("/").filter(Boolean);
    return (parts.length >= 2 ? `${parts[0]}/${parts[1]}` : u.hostname).slice(0, 200);
  } catch {
    return fallback.slice(0, 80);
  }
}

export default function DevelopCredits(props: DevPanelProps) {
  const bridge = useBridge();
  const credits = props.board.credits.filter((c) => c.projectId === props.projectId);
  const [ws, setWs] = useState(props.workspaces[0]?.id ?? "");
  const [mode, setMode] = useState<"ai" | "local">("ai");
  const [findings, setFindings] = useState<CreditFinding[] | null>(null);
  const [meta, setMeta] = useState<{ filesRead: number; truncated: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const wsId = ws || props.workspaces[0]?.id || "";

  const scan = async () => {
    setBusy(true);
    const r = await bridge.develop.act("creditScan", { workspaceId: wsId });
    setBusy(false);
    if (!r.ok) return toast("danger", "Scan failed", r.error);
    const s = r.scan ?? { findings: [], truncated: false, filesRead: 0 };
    setFindings(s.findings);
    setMeta({ filesRead: s.filesRead, truncated: s.truncated });
    if (mode === "ai") await reviewWithModel(s.findings);
  };

  const reviewWithModel = async (list: CreditFinding[]) => {
    const r = await props.act("threadCreate", { projectId: props.projectId, title: `Credits review (${list.length} findings)`, kind: "credits" });
    const id = (r.value as { id?: string } | undefined)?.id;
    if (!r.ok || !id) return;
    const body = list
      .slice(0, 120)
      .map((f) => `- ${f.path}:${f.line} ${f.text}${f.url ? ` (${f.url})` : ""}`)
      .join("\n");
    await props.act("noteAdd", { projectId: props.projectId, kind: "credits", title: "Credit scan findings", body: body || "(no findings)", threadId: id });
    toast("info", "Credits thread started", "Open it and ask the model to suggest credits from the findings note.");
    props.openThread(id);
  };

  const addFinding = (f: CreditFinding) =>
    void props.act("creditAdd", {
      projectId: props.projectId,
      name: nameFromUrl(f.url, f.text),
      url: f.url ?? "",
      kind: "code",
      usedIn: [f.path],
      evidence: `${f.path}:${f.line} ${f.text}`.slice(0, 16000),
      status: "suggested",
      source: "scan",
    });

  const md = creditsMarkdown(props.board, props.projectId);

  return (
    <div className="stack">
      <Card
        title="Find borrowed work"
        subtitle="Scan the project folder for attribution lines and links to other projects, then let a local model draft the credits or add them yourself."
        actions={
          <div className="row">
            <Segmented<"ai" | "local">
              label="Scan mode"
              value={mode}
              onChange={setMode}
              options={[
                { value: "ai", label: "AI review (local model)" },
                { value: "local", label: "Local scan only" },
              ]}
            />
            <WorkspacePicker props={props} value={wsId} onChange={setWs} />
            <Button variant="primary" icon="search" busy={busy} disabled={!wsId} onClick={() => void scan()}>
              Scan
            </Button>
          </div>
        }
      >
        {findings === null ? (
          <p className="muted small">AI review sends the findings to a Credits thread on your default local model; nothing leaves this computer unless your default model is a remote connection.</p>
        ) : (
          <div className="stack">
            <p className="muted small">
              {findings.length} findings in {meta?.filesRead ?? 0} files{meta?.truncated ? " (stopped at the scan limit)" : ""}.
            </p>
            <TableWrap label="Findings">
              <table className="table">
                <thead>
                  <tr>
                    <th>Where</th>
                    <th>Line</th>
                    <th>Look for the original</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {findings.slice(0, 200).map((f, i) => (
                    <tr key={`${f.path}:${f.line}:${i}`}>
                      <td className="small">
                        <code>
                          {f.path}:{f.line}
                        </code>
                      </td>
                      <td className="small">{f.text}</td>
                      <td className="small">
                        <div className="row">
                          {searchLinks(f.url ? nameFromUrl(f.url, f.text) : f.text).map((l) =>
                            l.opens ? (
                              <button key={l.site} type="button" className="linklike" onClick={() => void bridge.app.openExternal(l.url)}>
                                {l.site}
                              </button>
                            ) : (
                              <button
                                key={l.site}
                                type="button"
                                className="linklike"
                                title={l.url}
                                onClick={() => void navigator.clipboard?.writeText(l.url).then(() => toast("ok", "Link copied", l.site))}
                              >
                                {l.site} (copy)
                              </button>
                            ),
                          )}
                        </div>
                      </td>
                      <td>
                        <Button size="sm" onClick={() => addFinding(f)}>
                          Suggest credit
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
            {mode === "local" && findings.length ? (
              <Button size="sm" onClick={() => void reviewWithModel(findings)}>
                Ask a local model to review these
              </Button>
            ) : null}
          </div>
        )}
      </Card>
      <Card title={`Credits (${credits.length})`} subtitle="Model and scan entries are suggestions until you confirm them.">
        <TableWrap label="Credits">
          <table className="table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Kind</th>
                <th>Licence</th>
                <th>Used in</th>
                <th>Status</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {credits.map((c) => (
                <tr key={c.id}>
                  <td>
                    {c.name}
                    {c.url ? <div className="muted small">{c.url}</div> : null}
                  </td>
                  <td className="small">{c.kind}</td>
                  <td className="small">{c.licence || <span className="muted">unknown</span>}</td>
                  <td className="small">{c.usedIn.join(", ")}</td>
                  <td>
                    <Badge tone={STATUS_TONE[c.status]}>{c.status}</Badge> <span className="muted small">{c.source}</span>
                  </td>
                  <td>
                    <div className="row">
                      {c.status !== "confirmed" ? <Button size="sm" icon="check" label="Confirm" onClick={() => void props.act("creditUpdate", { id: c.id, status: "confirmed" })} /> : null}
                      {c.status !== "rejected" ? <Button size="sm" icon="x" label="Reject" onClick={() => void props.act("creditUpdate", { id: c.id, status: "rejected" })} /> : null}
                      <Button size="sm" variant="ghost" icon="trash" label="Remove" onClick={() => void props.act("creditRemove", { id: c.id })} />
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      </Card>
      <Card flat title="CREDITS.md" subtitle="Confirmed credits as a Markdown table, ready to paste into the repository's credits file.">
        <CodeBlock code={md} label="CREDITS.md" />
      </Card>
    </div>
  );
}
