/**
 * File: claude-ui/src/components/develop/DevelopProject.tsx
 * Purpose: Develop › Project (DEV-1/DEV-6): the project's name, description, workspace folders (multi-workspace
 *          context), docs folder, dev-orchestrator switch (shows the Routing tab without a gateway) and how to let
 *          any MCP client or terminal drive the same board with `nexus-develop`.
 * Inputs: board project, app info (data folder). Outputs: develop actions.
 * Security: removing a project is person-only (shell rule) and needs a second click; the MCP command shown runs the
 *          model actor (cannot approve/run checks), so adding it to an MCP client does not widen what models can do.
 */

import { useEffect, useState } from "react";
import { useBridge } from "../../lib/bridge-context";
import { Button, Callout, Card, CodeBlock, Field, Input, Switch, TextArea } from "../ui";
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
