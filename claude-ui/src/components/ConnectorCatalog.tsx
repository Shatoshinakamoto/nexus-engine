/**
 * File: claude-ui/src/components/ConnectorCatalog.tsx
 * Purpose: "Browse connectors" on the Connections page (owner request 2026-12-06: Claude's default connectors and
 *          many more). Lists the presets in lib/connectorCatalog.ts: Claude's defaults first, then vendors' own
 *          remote MCP servers. Picking one fills the Add form with kind "mcp".
 * Inputs: static presets; the saved key names (to preselect a stored key).
 * Outputs: onPick(preset); nothing is saved until the person presses Save (native dialog in the shell).
 * Security: display only. Preset text is rendered as text (React escaping, CWE-79). Presets with no public address
 *           are shown disabled with the reason. Sign-in and every tool call are asked in the shell, not here.
 */
import { useMemo, useState } from "react";
import { AUTH_LABEL, CONNECTORS, type ConnectorPreset } from "../lib/connectorCatalog";
import { Badge, Button, Card, Input } from "./ui";

/** Case-insensitive match on name, id or host. */
export function matchConnector(c: ConnectorPreset, q: string): boolean {
  const s = q.trim().toLowerCase();
  if (!s) return true;
  return c.name.toLowerCase().includes(s) || c.id.includes(s) || (c.url ?? "").toLowerCase().includes(s);
}

export function ConnectorCatalog({ keyNames, onPick, onClose }: { keyNames: string[]; onPick: (c: ConnectorPreset) => void; onClose: () => void }) {
  const [q, setQ] = useState("");
  const shown = useMemo(() => CONNECTORS.filter((c) => matchConnector(c, q)), [q]);
  const claude = shown.filter((c) => c.claudeDefault);
  const rest = shown.filter((c) => !c.claudeDefault);
  const row = (c: ConnectorPreset) => (
    <li key={c.id} className="provider-row">
      <span>
        <strong>{c.name}</strong> {c.url ? <code className="muted small">{new URL(c.url).host}</code> : <Badge tone="warn">no public address</Badge>}{" "}
        <Badge tone="neutral">{AUTH_LABEL[c.auth]}</Badge>
        {c.keyName && keyNames.includes(c.keyName) ? (
          <>
            {" "}
            <Badge tone="ok">{`${c.keyName} stored`}</Badge>
          </>
        ) : null}
        {c.alsoIn?.length ? <span className="muted small">{` · also in ${c.alsoIn.join(", ")}`}</span> : null}
        {c.note ? <span className="muted small connector-note">{c.note}</span> : null}
      </span>
      <Button size="sm" disabled={!c.url} onClick={() => onPick(c)} aria-label={`Use ${c.name}`}>
        Use
      </Button>
    </li>
  );
  return (
    <Card
      className="provider-catalog"
      title="Browse connectors"
      subtitle="Remote MCP servers whose tools Develop chats may use. Each tool call is asked first."
      actions={<Button size="sm" variant="ghost" icon="x" label="Close connectors" onClick={onClose} />}
    >
      <div className="stack small">
        <Input aria-label="Search connectors" placeholder="Search connectors (name or address)" value={q} maxLength={80} onChange={(e) => setQ(e.target.value)} />
        {claude.length ? (
          <>
            <h4 className="small">Claude's default connectors</h4>
            <ul className="plain-list provider-list" aria-label="Claude's default connectors">
              {claude.map(row)}
            </ul>
          </>
        ) : null}
        {rest.length ? (
          <>
            <h4 className="small">More connectors (vendors' own servers, from the MCP Registry)</h4>
            <ul className="plain-list provider-list" aria-label="More connectors">
              {rest.map(row)}
            </ul>
          </>
        ) : null}
        <p className="muted small">Any other remote MCP server can be added by hand with kind “Connector”. Being listed is not a review of the vendor: a connector sees what a chat sends it.</p>
      </div>
    </Card>
  );
}
