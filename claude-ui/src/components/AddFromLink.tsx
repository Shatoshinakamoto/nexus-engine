/**
 * File: claude-ui/src/components/AddFromLink.tsx
 * Purpose: "Add to NEXUS" MCP install links (plan NTI-37; the NEXUS form of LM Studio's public "Add to LM Studio"
 *          deeplink). The person pastes a `nexus://add_mcp?...` (or `lmstudio://add_mcp?...`) link; the shell reads it
 *          into a draft (`localMcp.fromLink`, which never saves); this card shows the full program and arguments, the
 *          warnings and the variables that still need a key, and only "Review and add" moves on, into the normal local
 *          connector form, whose Save asks in a native dialog. A remote (`url`) link shows the address to add under
 *          Connections. Nothing is saved from this card.
 * Inputs: pasted text. Outputs: a draft handed to the local connector form via `onDraft`.
 * Security: the link can come from any web page (CWE-352-style drive-by install, CWE-94): two explicit steps plus the
 *           native confirmation; environment values in the link are dropped by the shell; the command is shown in
 *           full as text, so direction-changing characters cannot hide part of it (CWE-451).
 * Dependencies: components/ui, bridge types.
 */

import { useEffect, useState } from "react";
import { Badge, Button, Callout, Card, Input } from "./ui";
import { useBridge } from "../lib/bridge-context";
import type { LinkDraft } from "../bridge/hub-types";

type Read =
  | { kind: "local"; draft: LinkDraft; warnings: string[] }
  | { kind: "remote"; name: string; url: string; host: string; warnings: string[] };

export function AddFromLink({ onDraft, onClose, initialLink }: { onDraft: (d: LinkDraft) => void; onClose: () => void; initialLink?: string }) {
  const bridge = useBridge();
  const [link, setLink] = useState(initialLink ?? "");
  const [read, setRead] = useState<Read | null>(null);
  const [error, setError] = useState<string | null>(null);
  const go = async () => {
    setError(null);
    setRead(null);
    const r = await bridge.localMcp.fromLink(link);
    if (!r.ok) return setError(r.error);
    setRead(r);
  };
  // NTI-96: a link opened from the browser is read straight away (reading never saves; the person still reviews
  // the command, presses "Use this", then Save, then confirms the native dialog).
  useEffect(() => {
    if (initialLink) void go();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <Card title="Add from an Add to NEXUS link" subtitle="Paste a nexus://add_mcp or lmstudio://add_mcp link. Nothing is added until you review it and confirm." actions={<Button size="sm" variant="ghost" onClick={onClose}>Close</Button>}>
      <div className="stack small" data-testid="add-from-link">
        <div className="row" style={{ gap: 8 }}>
          <Input aria-label="Add to NEXUS link" placeholder="nexus://add_mcp?name=…&config=…" value={link} onChange={(e) => setLink(e.target.value)} style={{ flex: 1 }} />
          <Button onClick={() => void go()} disabled={!link.trim()}>Read link</Button>
        </div>
        {error ? <Callout tone="danger">{error}</Callout> : null}
        {read ? (
          <Callout tone="warn" title={read.kind === "local" ? `Program: ${read.draft.name}` : `Remote server: ${read.name}`}>
            <div className="stack">
              {read.warnings.map((w) => (
                <div key={w}>{w}</div>
              ))}
              {read.kind === "local" ? (
                <>
                  <div>
                    This would run exactly:
                    <pre style={{ whiteSpace: "pre-wrap", wordBreak: "break-all", margin: "4px 0" }} data-testid="link-command">{read.draft.argv.map((a) => (/[\s"']/.test(a) ? JSON.stringify(a) : a)).join(" ")}</pre>
                  </div>
                  {read.draft.env.length ? (
                    <div>
                      Needs keys for: {read.draft.env.map((e) => <Badge key={e.var}>{e.var}</Badge>)} (pick them in the next step)
                    </div>
                  ) : null}
                  <div className="row" style={{ gap: 8 }}>
                    <Button variant="primary" onClick={() => onDraft(read.draft)}>Review and add</Button>
                    <Button variant="ghost" onClick={() => setRead(null)}>Discard</Button>
                  </div>
                </>
              ) : (
                <div>
                  Address: <code>{read.url}</code>. Add it under Connections, which asks you to confirm the host.
                </div>
              )}
            </div>
          </Callout>
        ) : null}
      </div>
    </Card>
  );
}
