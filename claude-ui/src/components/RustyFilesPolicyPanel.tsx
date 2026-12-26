import { useState } from "react";
import { Badge, Button, Card, CodeBlock, Field, Select, TableWrap } from "./ui";
import { FolderInput } from "./pickers";

type AccessMode = "denied" | "read_only" | "write_only" | "read_write" | "exec_allowed";

interface FolderRule {
  path: string;
  recursive: boolean;
  mode: AccessMode;
}

const MODE_LABEL: Record<AccessMode, string> = {
  denied: "Denied",
  read_only: "Read Only",
  write_only: "Write Only",
  read_write: "Read & Write",
  exec_allowed: "Read, Write & Exec",
};

const MODE_TONE: Record<AccessMode, "danger" | "info" | "warn" | "ok"> = {
  denied: "danger",
  read_only: "info",
  write_only: "warn",
  read_write: "ok",
  exec_allowed: "warn",
};

export function RustyFilesPolicyPanel() {
  const [rules, setRules] = useState<FolderRule[]>([
    { path: "/workspace", recursive: true, mode: "read_only" },
    { path: "/workspace/src", recursive: true, mode: "exec_allowed" },
  ]);
  const [newPath, setNewPath] = useState("");
  const [newMode, setNewMode] = useState<AccessMode>("read_write");
  const [recursive, setRecursive] = useState(true);

  const addRule = () => {
    const trimmed = newPath.trim();
    if (!trimmed) return;
    setRules((prev) => [...prev, { path: trimmed, recursive, mode: newMode }]);
    setNewPath("");
  };

  const removeRule = (index: number) => {
    setRules((prev) => prev.filter((_, i) => i !== index));
  };

  return (
    <div className="stack">
      <Card
        title="RustyFiles Native MCP & Cross-Platform Exec Policy"
        subtitle="Replaces @modelcontextprotocol/server-filesystem + windows-exec with recursive folder capability rules (Windows, macOS, Linux)"
      >
        <div className="stack">
          <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "flex-end" }}>
            <Field label="Folder Path" htmlFor="rf-path">
              <FolderInput
                id="rf-path"
                placeholder="e.g. A:\\AntiGravity\\nexus-engine"
                value={newPath}
                onChange={setNewPath}
              />
            </Field>
            <Field label="Access Mode" htmlFor="rf-mode">
              <Select
                id="rf-mode"
                value={newMode}
                onChange={(e) => setNewMode(e.target.value as AccessMode)}
                options={[
                  { value: "read_only", label: "Read Only" },
                  { value: "write_only", label: "Write Only" },
                  { value: "read_write", label: "Read & Write" },
                  { value: "exec_allowed", label: "Read, Write & Exec" },
                  { value: "denied", label: "Denied" },
                ]}
              />
            </Field>
            <label className="row small" style={{ gap: 6 }}>
              <input
                type="checkbox"
                checked={recursive}
                onChange={(e) => setRecursive(e.target.checked)}
              />
              Recursive
            </label>
            <Button variant="primary" onClick={addRule}>
              Add Folder Rule
            </Button>
          </div>

          <TableWrap>
            <table>
              <thead>
                <tr>
                  <th scope="col">Path</th>
                  <th scope="col">Scope</th>
                  <th scope="col">Capability</th>
                  <th scope="col">Action</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r, i) => (
                  <tr key={`${r.path}-${i}`}>
                    <td className="mono small">{r.path}</td>
                    <td className="small">{r.recursive ? "Recursive" : "Direct children"}</td>
                    <td>
                      <Badge tone={MODE_TONE[r.mode]}>{MODE_LABEL[r.mode]}</Badge>
                    </td>
                    <td>
                      <Button size="sm" onClick={() => removeRule(i)}>
                        Remove
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>

          <details>
            <summary className="small muted">Generated RustyFiles MCP Policy JSON</summary>
            <CodeBlock code={JSON.stringify({ rules }, null, 2)} />
          </details>
        </div>
      </Card>
    </div>
  );
}
