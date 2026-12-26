/**
 * File: claude-ui/src/components/develop/DevelopProject.tsx
 * Purpose: Develop › Project (DEV-1/DEV-6): the project's name, description, workspace folders (multi-workspace
 *          context), docs folder, dev-orchestrator switch (shows the Routing tab without a gateway) and how to let
 *          any MCP client or terminal drive the same board with `nexus-develop`.
 * Inputs: board project, app info (data folder). Outputs: develop actions.
 *          G-20 (2026-12-08): "Import from the P2P-AI IDE" reads the IDE Agent workspace's develop-export/v1 JSON into this
 *          project (boardImport, develop_import.rs).
 * Security: removing a project is person-only (shell rule) and needs a second click; the MCP command shown runs the
 *          model actor (cannot approve/run checks), so adding it to an MCP client does not widen what models can do.
 *          The import is a person action; the pasted JSON is size-capped here and every record is validated by the
 *          shell; approvals and check results are never imported (CWE-20, CWE-345).
 */

import { useEffect, useState } from "react";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { Button, Callout, Card, CodeBlock, Field, Input, Switch, TextArea } from "../ui";
import { AddFolder } from "../pickers";
import { IcmBlueprintCard } from "../IcmBlueprintCard";
import type { DevPanelProps } from "../../views/Develop";

export default function DevelopProject(props: DevPanelProps & { gateway: boolean; onRemoved: () => void }) {
  const bridge = useBridge();
  const project = props.board.projects.find((p) => p.id === props.projectId)!;
  const [name, setName] = useState(project.name);
  const [desc, setDesc] = useState(project.description);
  const [folders, setFolders] = useState(project.workspaces.join("\n"));
  const [docs, setDocs] = useState(project.docsFolder);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [dataDir, setDataDir] = useState("<NEXUS Desktop data folder>");
  const [importText, setImportText] = useState("");
  const [importNote, setImportNote] = useState("");
  /** Imports the IDE's export into this project (the project id in the paste is replaced by this one). */
  const runImport = async () => {
    setImportNote("");
    // SECURITY: bounded parse of pasted text (CWE-400); the shell validates every record again.
    if (importText.length > 4 * 1024 * 1024) return setImportNote("The pasted text is larger than 4 MiB.");
    let doc: unknown;
    try {
      doc = JSON.parse(importText);
    } catch {
      return setImportNote("That is not JSON. Paste the text from the IDE's Share with NEXUS Develop.");
    }
    if (!doc || typeof doc !== "object" || Array.isArray(doc)) return setImportNote("That is not a develop-export/v1 document.");
    const r = await props.act("boardImport", { ...(doc as Record<string, unknown>), projectId: project.id });
    if (!r.ok) return setImportNote(r.error ?? "Not imported.");
    const v = r.value as { added?: Record<string, number>; updated?: Record<string, number>; doneToReview?: number; approvalsCleared?: number } | undefined;
    const sum = (o?: Record<string, number>) => Object.values(o ?? {}).reduce((a, b) => a + b, 0);
    const msg = `${sum(v?.added)} added, ${sum(v?.updated)} updated${v?.doneToReview ? `, ${v.doneToReview} done items moved to review` : ""}${v?.approvalsCleared ? `, ${v.approvalsCleared} approvals cleared` : ""}. Approve the checks again here before they count.`;
    setImportNote(msg);
    setImportText("");
    toast("ok", "Imported from the IDE", msg);
  };
  useEffect(() => {
    void bridge.app.info().then((i) => {
      const d = (i as unknown as { dataDir?: string }).dataDir;
      if (d) setDataDir(d);
    });
  }, [bridge]);

  const mcpJson = JSON.stringify({ mcpServers: { "nexus-develop": { command: "nexus-develop", args: [`--nexus-data-dir=${dataDir}`, "mcp"] } } }, null, 2);

  return (
    <div className="stack">
      <Card title="Project">
        <div className="stack">
          <Field label="Name" htmlFor="dev-pj-name">
            <Input id="dev-pj-name" value={name} maxLength={200} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label="Description" htmlFor="dev-pj-desc">
            <TextArea id="dev-pj-desc" rows={3} value={desc} maxLength={16000} onChange={(e) => setDesc(e.target.value)} />
          </Field>
          <Field label="Workspace folders (one per line)" htmlFor="dev-pj-ws" hint="Threads pull context from every attached folder listed here, so several repositories can be worked on together.">
            <TextArea id="dev-pj-ws" rows={3} value={folders} onChange={(e) => setFolders(e.target.value)} placeholder={"D:\\Github\\nexus-engine\nD:\\Github\\P2P-AI"} />
            <AddFolder value={folders} onChange={setFolders} />
          </Field>
          <Field label="Docs folder inside the first workspace" htmlFor="dev-pj-docs" hint="Where “Save to folder” writes brainstorm and research notes.">
            <Input id="dev-pj-docs" value={docs} maxLength={200} onChange={(e) => setDocs(e.target.value)} />
          </Field>
          <div className="row">
            <Button
              variant="primary"
              onClick={() =>
                void props.act("projectUpdate", {
                  id: project.id,
                  name,
                  description: desc,
                  workspaces: folders
                    .split("\n")
                    .map((s) => s.trim())
                    .filter(Boolean)
                    .slice(0, 8),
                  docsFolder: docs,
                })
              }
            >
              Save
            </Button>
            {confirmRemove ? (
              <Button variant="danger" onClick={() => void props.act("projectRemove", { id: project.id }).then((r) => r.ok && props.onRemoved())}>
                Remove project and all its records
              </Button>
            ) : (
              <Button variant="ghost" onClick={() => setConfirmRemove(true)}>
                Remove project…
              </Button>
            )}
          </div>
          <p className="muted small">Attached this session: {props.workspaces.map((w) => w.name).join(", ") || "none (attach folders in Chat › Workspace or Checks)"}</p>
        </div>
      </Card>
      <Card title="Dev-orchestrator mode">
        <div className="row small">
          <Switch
            label="I run a P2P-AI dev-orchestrator, show the Routing tab without a gateway connection"
            checked={props.board.routing.devOrchestrator}
            onChange={(on) => void props.act("routingSet", { policy: { ...props.board.routing, devOrchestrator: on } })}
          />
          <span>I run a P2P-AI dev-orchestrator: show the Routing tab without a gateway connection</span>
        </div>
        {props.gateway ? <p className="muted small">A P2P-AI gateway connection is on, so Routing is shown anyway.</p> : null}
      </Card>
      <Card
        title="Import from the P2P-AI IDE"
        subtitle="In the IDE's Agent workspace, press Share with NEXUS Develop, type this project's id, Export and paste the JSON here. Importing again updates the same records."
      >
        <div className="stack">
          <p className="small">
            This project's id: <code>{project.id}</code>
          </p>
          <TextArea aria-label="IDE export JSON" rows={5} value={importText} onChange={(e) => setImportText(e.target.value)} placeholder='{"schema":"develop-export/v1", ...}' />
          <div className="row">
            <Button variant="primary" disabled={!importText.trim()} onClick={() => void runImport()}>
              Import into this project
            </Button>
          </div>
          {importNote ? <p className="small" role="status">{importNote}</p> : null}
          <Callout tone="info">Check approvals and results never come along: approve each check again here. Items marked done in the IDE arrive in review until their checks pass here.</Callout>
        </div>
      </Card>
      <IcmBlueprintCard defaultSlug={project.id} defaultTitle={project.name} defaultGoal={project.description} />
      <Card
        title="Drive this board from a terminal or any MCP client"
        subtitle="nexus-develop is built with the desktop app (claude-rust core). Models reached over MCP get the same limited rights as in chat."
      >
        <div className="stack">
          <CodeBlock
            code={`nexus-develop --nexus-data-dir="${dataDir}" show\nnexus-develop --nexus-data-dir="${dataDir}" act itemAdd '{"projectId":"${project.id}","kind":"goal","title":"Ship it"}'`}
            label="Terminal"
          />
          <CodeBlock code={mcpJson} label="MCP client config" />
          <Callout tone="info">Models connected this way can add and update goals, todos, notes, checks and credit suggestions. Approving and running checks stays in this window.</Callout>
        </div>
      </Card>
    </div>
  );
}
