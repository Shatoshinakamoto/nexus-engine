/**
 * File: claude-ui/src/views/RuntimePublishPreview.tsx
 * Purpose: Runtime → Publish preview tab (fourth mode CAP-215, "interactive publish-preview diff inspector in CLI &
 *          desktop UI", docs/features/knowledge-mesh.md). Before a `.nxskill` capsule is shared outside the team, the
 *          person picks the file, sees every line that would leave this computer (each claim, dataset row, licence /
 *          domain tag, micro-cell id and the scrubber counts) as a "+" diff, and only then can approve it: the runtime
 *          signs an Ed25519 approval over the capsule id and the digest of exactly that preview. Default: deny.
 *          The terminal twin is `nexus-mesh preview-skill` / `approve-skill`.
 * Inputs: a file the person chooses; `meshSkillPreview` and `meshSkillApprove` through the bridge.
 * Security:
 *  - Size cap before reading (MAX_CAPSULE_BYTES, CWE-400); the runtime parses and verifies the capsule itself.
 *  - Approval needs (1) the preview on screen, (2) the box "I read every line" ticked, (3) the digest's first
 *    characters typed, then (4) the shell's native confirmation (meshSkillApprove is a SENSITIVE_RUNTIME_ACTION,
 *    audited). The runtime rebuilds the preview and refuses a digest that is not its own (CWE-345).
 *  - The window never sees the node key. The runtime this app starts has no management token; it refuses a foreign
 *    Origin or Host (CWE-346).
 *  - Lines are shape-checked and control characters replaced (lib/publishPreview.ts), rendered as React text (CWE-79).
 * Dependencies: React, the shared component kit, lib/publishPreview.ts.
 */

import { useState } from "react";
import { Badge, Button, Callout, Card, EmptyState, Field, Input, TableWrap } from "../components/ui";
import { useBridge } from "../lib/bridge-context";
import { CONFIRM_CHARS, MAX_CAPSULE_BYTES, confirmMatches, kindCounts, parseApproval, parsePreview, toBase64, type Approval, type Preview } from "../lib/publishPreview";

/** Runtime → Publish preview tab. */
export function PublishPreview() {
  const bridge = useBridge();
  const [fileName, setFileName] = useState("");
  const [capsule, setCapsule] = useState<string | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [read, setRead] = useState(false);
  const [typed, setTyped] = useState("");
  const [approval, setApproval] = useState<Approval | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const reset = () => {
    setPreview(null);
    setRead(false);
    setTyped("");
    setApproval(null);
    setError(null);
  };

  const choose = async (f: File | undefined) => {
    reset();
    setCapsule(null);
    if (!f) return;
    setFileName(f.name);
    // SECURITY: size cap before the file is read into memory (CWE-400).
    if (f.size > MAX_CAPSULE_BYTES) {
      setError(`The file is larger than ${MAX_CAPSULE_BYTES / (1024 * 1024)} MiB.`);
      return;
    }
    const b64 = toBase64(new Uint8Array(await f.arrayBuffer()));
    setCapsule(b64);
    setBusy(true);
    const r = await bridge.runtime.call<unknown>("meshSkillPreview", { capsule_b64: b64 });
    setBusy(false);
    if (!r.ok) {
      setError(r.error);
      return;
    }
    const p = parsePreview(r.data);
    if (!p) setError("The runtime's answer was not a preview.");
    else setPreview(p);
  };

  const approve = async () => {
    if (!preview || !capsule || !read || !confirmMatches(typed, preview.digest)) return;
    setBusy(true);
    const r = await bridge.runtime.call<unknown>("meshSkillApprove", { capsule_b64: capsule, digest: preview.digest, confirmed: true });
    setBusy(false);
    if (!r.ok) {
      setError(r.error);
      return;
    }
    const a = parseApproval(r.data, preview);
    if (!a) setError("The runtime's answer was not an approval of this preview.");
    else setApproval(a);
  };

  const download = (a: Approval) => {
    const blob = new Blob([JSON.stringify(a, null, 2) + "\n"], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `approval-${a.capsule_id.slice(0, 12)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const canApprove = !!preview && read && confirmMatches(typed, preview.digest) && !busy && !approval;
  return (
    <div className="stack">
      <Callout tone="info" title="Check before you share">
        Choose a skill capsule (.nxskill) to see every line it would send: claims, dataset rows, tags, memory cell ids and
        what the scrubber removed. Nothing is shared from here. Approving signs exactly this list with this computer's mesh
        key; publishing without that signature is refused. In a terminal, run <code>nexus-mesh preview-skill</code>.
      </Callout>
      <Card title="Publish preview" subtitle={fileName || "No capsule chosen"} actions={preview ? <Badge tone={approval ? "ok" : "warn"}>{approval ? "Approved" : "Not approved"}</Badge> : undefined}>
        <div className="stack">
          <Field label="Skill capsule" htmlFor="pp-file" hint={`A .nxskill file, at most ${MAX_CAPSULE_BYTES / (1024 * 1024)} MiB.`}>
            <input id="pp-file" type="file" accept=".nxskill" onChange={(e) => void choose(e.target.files?.[0])} />
          </Field>
          {busy && <p className="muted">Working...</p>}
          {error && <Callout tone="warn">{error}</Callout>}
          {!preview ? (
            <EmptyState icon="book" title="No preview yet">
              The runtime checks the capsule's signature and lists what it contains.
            </EmptyState>
          ) : (
            <>
              <p>
                Capsule <code>{preview.capsule_id}</code>
                <br />
                Preview digest <code>{preview.digest}</code>
              </p>
              <p className="muted">{kindCounts(preview.lines).map(([k, n]) => `${n} ${k}`).join(", ")}</p>
              <TableWrap label="Lines that would leave this computer">
                <table className="table">
                  <thead>
                    <tr>
                      <th scope="col">+</th>
                      <th scope="col">Kind</th>
                      <th scope="col">Exact text</th>
                    </tr>
                  </thead>
                  <tbody>
                    {preview.lines.map((l, i) => (
                      <tr key={i}>
                        <td>+</td>
                        <td>{l.kind}</td>
                        <td style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}>{l.text}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableWrap>
              {!approval && (
                <div className="stack">
                  <label style={{ display: "flex", gap: 8, alignItems: "center" }}>
                    <input type="checkbox" checked={read} onChange={(e) => setRead(e.target.checked)} />I read every line above and want to share them.
                  </label>
                  <Field label={`Type the first ${CONFIRM_CHARS} characters of the preview digest`} htmlFor="pp-confirm">
                    <Input id="pp-confirm" value={typed} maxLength={64} onChange={(e) => setTyped(e.target.value)} autoComplete="off" />
                  </Field>
                  <div>
                    <Button variant="primary" disabled={!canApprove} onClick={() => void approve()}>
                      Approve and sign
                    </Button>
                  </div>
                </div>
              )}
              {approval && (
                <Callout tone="ok" title="Approved">
                  Signed by <code>{approval.approver}</code>. Give this approval to the publish step; it only matches this exact
                  capsule and preview.{" "}
                  <Button size="sm" onClick={() => download(approval)}>
                    Save approval
                  </Button>
                </Callout>
              )}
            </>
          )}
        </div>
      </Card>
    </div>
  );
}
