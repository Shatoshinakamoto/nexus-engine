/**
 * File: claude-ui/src/views/RuntimePublishPreview.tsx
 * Purpose: Runtime → Shared skills tab (CAP-215 and UIX-23, docs/features/knowledge-mesh.md). A skill is a signed file
 *          with facts and checked examples that a team shares. The tab makes one out of the shared knowledge of this
 *          computer, shows every line of a skill file before it is approved for sharing, and keeps a received one.
 *          The terminal twins are `nexus-mesh preview-skill` and `approve-skill`.
 * Inputs: files the person chooses; the bridge actions meshConfig, meshSkillExport, meshSkillPreview, meshSkillApprove
 *         and meshSkillImport.
 * Security:
 *  - Size cap before reading (MAX_CAPSULE_BYTES, CWE-400); the runtime parses and verifies the file itself.
 *  - Approval needs (1) the preview on screen, (2) the box "I read every line" ticked, (3) the digest's first
 *    characters typed, then (4) the shell's native confirmation (making, approving and keeping are
 *    SENSITIVE_RUNTIME_ACTIONs, audited). The runtime rebuilds the preview and refuses another digest (CWE-345).
 *  - A skill made here can be saved only after that approval, so no file leaves unread (CWE-359).
 *  - A received skill is only set aside (quarantine): this window never sends a measurement (NIST SI-3).
 *  - The window never sees the node key. The runtime refuses a foreign Origin or Host (CWE-346).
 *  - Lines are shape-checked and control characters replaced (lib/publishPreview.ts), rendered as React text (CWE-79).
 * Dependencies: React, the shared component kit, lib/publishPreview.ts.
 */

import { useCallback, useEffect, useId, useState } from "react";
import { Badge, Button, Callout, Card, EmptyState, Field, Input, Select, Switch, TableWrap } from "../components/ui";
import { NeedsService } from "../components/NeedsService";
import { useRuntimeUp } from "../components/PictureMaker";
import { ComboInput } from "../components/pickers";
import { useBridge } from "../lib/bridge-context";
import { CONFIRM_CHARS, MAX_CAPSULE_BYTES, confirmMatches, fromBase64, isEmptySkill, keptSkill, kindCounts, madeCapsule, meshRefusal, parseApproval, parseMesh, parsePreview, safeText, skillBody, skillProblem, toBase64, type Approval, type MeshState, type Preview, type SkillForm } from "../lib/publishPreview";

const LIMIT = `${MAX_CAPSULE_BYTES / 1_000_000} MB`;

/** Offers bytes or text as a file to save. */
function save(name: string, part: BlobPart, type: string): void {
  const url = URL.createObjectURL(new Blob([part], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

/** Reads a chosen skill file. SECURITY: its size is checked before it is read into memory (CWE-400). */
async function readSkill(f: File): Promise<{ data: string } | { problem: string }> {
  if (f.size > MAX_CAPSULE_BYTES) return { problem: `The file is larger than ${LIMIT}. Use the nexus-mesh command for it.` };
  try {
    return { data: toBase64(new Uint8Array(await f.arrayBuffer())) };
  } catch {
    return { problem: "That file could not be read." };
  }
}

/** Makes a skill file out of one namespace. */
function MakeSkill({ mesh, onMade }: { mesh: MeshState; onMade: (name: string, data: string) => void }) {
  const bridge = useBridge();
  const problemId = useId();
  const [form, setForm] = useState<SkillForm>({ source: "", name: "", version: "1.0", tags: "", rows: true, claims: true });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const set = (p: Partial<SkillForm>) => setForm((f) => ({ ...f, ...p }));
  const allowed = mesh.sources.filter((s) => s.allowed);
  // With one possible source there is nothing to pick.
  const full = { ...form, source: form.source || (allowed.length === 1 ? allowed[0].name : "") };
  const problem = skillProblem(full);

  const make = async () => {
    setBusy(true);
    setError(null);
    const r = await bridge.runtime.call<unknown>("meshSkillExport", skillBody(full));
    setBusy(false);
    if (!r.ok) return setError(meshRefusal(r.error));
    const data = madeCapsule(r.data);
    if (data) onMade(`${full.name}-${full.version}.nxskill`, data);
    else setError(`The skill is larger than ${LIMIT}, or the runtime's answer was not a skill. Leave out examples or facts, or use the nexus-mesh command.`);
  };

  if (mesh.state !== "on") {
    return (
      <Callout tone="info" title={mesh.state === "off" ? "Sharing in a team is turned off" : "Sharing in a team is not set up"}>
        Making and keeping skills needs the settings of your team in <code>nexus-mesh.toml</code>
        {mesh.state === "off" ? <> with <code>enabled = true</code></> : null}. The person who runs your team's sharing makes that file and
        your certificate with the <code>nexus-mesh</code> command. You can look into a skill file below without it.
      </Callout>
    );
  }
  return (
    <Card title="Make a skill" subtitle="Put shared knowledge of this computer into one file for your team">
      <div className="stack">
        {allowed.length === 0 ? (
          <Callout tone="info">The settings do not let this computer make skills. A group of knowledge needs <code>allow_export = true</code> in nexus-mesh.toml.</Callout>
        ) : (
          <>
            <div className="grid cols-2">
              <Field label="Shared knowledge" htmlFor="sk-source">
                <Select id="sk-source" value={full.source} onChange={(e) => set({ source: e.target.value })} options={[...(full.source ? [] : [{ value: "", label: "Pick one…" }]), ...allowed.map((s) => ({ value: s.name, label: s.name }))]} />
              </Field>
              <Field label="Name of the skill" htmlFor="sk-name">
                <Input id="sk-name" value={form.name} maxLength={63} placeholder="sql-helper" autoComplete="off" onChange={(e) => set({ name: e.target.value.toLowerCase().replace(/\s+/g, "-") })} />
              </Field>
              <Field label="Version" htmlFor="sk-version">
                <ComboInput id="sk-version" value={form.version} maxLength={32} choices={["1.0", "1.1", "2.0"]} onChange={(e) => set({ version: e.target.value })} />
              </Field>
              <Field label="Tags" htmlFor="sk-tags" hint="Others only get skills with tags they asked for.">
                <ComboInput id="sk-tags" value={form.tags} list="comma" choices={["rust", "python", "sql", "security", "web", "docs"]} onChange={(e) => set({ tags: e.target.value })} />
              </Field>
            </div>
            <div className="row">
              <Switch checked={form.rows} onChange={(rows) => set({ rows })} label="Checked examples" />
              <span className="small">Checked examples</span>
              <Switch checked={form.claims} onChange={(claims) => set({ claims })} label="Facts" />
              <span className="small">Facts</span>
            </div>
            <div className="row">
              <Button variant="primary" busy={busy} disabled={!!problem} aria-describedby={problem ? problemId : undefined} onClick={() => void make()}>
                Make and look at it
              </Button>
              {problem ? <span id={problemId} className="small muted">{problem}</span> : null}
            </div>
          </>
        )}
        {error && <Callout tone="warn">{error}</Callout>}
      </div>
    </Card>
  );
}

/** Runtime → Shared skills tab. */
export function PublishPreview() {
  const bridge = useBridge();
  const up = useRuntimeUp();
  const [mesh, setMesh] = useState<MeshState | null>(null);
  const [meshProblem, setMeshProblem] = useState<string | null>(null);
  const [fileName, setFileName] = useState("");
  /** The skill was made on this computer a moment ago, so it is not saved anywhere yet. */
  const [made, setMade] = useState(false);
  const [capsule, setCapsule] = useState<string | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [read, setRead] = useState(false);
  const [typed, setTyped] = useState("");
  const [approval, setApproval] = useState<Approval | null>(null);
  const [kept, setKept] = useState<ReturnType<typeof keptSkill>>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!up) return;
    let live = true;
    void bridge.runtime.call<unknown>("meshConfig").then((r) => {
      if (!live) return;
      const m = r.ok ? parseMesh(r.data) : null;
      setMesh(m);
      setMeshProblem(m ? null : r.ok ? "The runtime's answer was not understood." : safeText(r.error).slice(0, 300));
    });
    return () => {
      live = false;
    };
  }, [bridge, up]);

  const show = useCallback(
    async (name: string, data: string, own: boolean) => {
      setPreview(null);
      setRead(false);
      setTyped("");
      setApproval(null);
      setKept(null);
      setError(null);
      setFileName(name);
      setMade(own);
      setCapsule(data);
      setBusy(true);
      const r = await bridge.runtime.call<unknown>("meshSkillPreview", { capsule_b64: data });
      setBusy(false);
      if (!r.ok) return setError(meshRefusal(r.error));
      const p = parsePreview(r.data);
      if (p) setPreview(p);
      else setError("The runtime's answer was not a preview.");
    },
    [bridge],
  );

  const choose = async (f: File | undefined) => {
    if (!f) return;
    const r = await readSkill(f);
    if ("data" in r) return void show(f.name, r.data, false);
    setPreview(null);
    setCapsule(null);
    setFileName(f.name);
    setError(r.problem);
  };

  const approve = async () => {
    if (!preview || !capsule || !read || !confirmMatches(typed, preview.digest)) return;
    setBusy(true);
    const r = await bridge.runtime.call<unknown>("meshSkillApprove", { capsule_b64: capsule, digest: preview.digest, confirmed: true });
    setBusy(false);
    if (!r.ok) return setError(meshRefusal(r.error));
    const a = parseApproval(r.data, preview);
    if (a) setApproval(a);
    else setError("The runtime's answer was not an approval of this preview.");
  };

  const keep = async () => {
    if (!preview || !capsule) return;
    setBusy(true);
    setError(null);
    const r = await bridge.runtime.call<unknown>("meshSkillImport", { capsule_b64: capsule });
    setBusy(false);
    if (!r.ok) return setError(meshRefusal(r.error));
    const k = keptSkill(r.data);
    if (k) setKept(k);
    else setError("The runtime's answer was not a result.");
  };

  const canApprove = !!preview && read && confirmMatches(typed, preview.digest) && !busy && !approval;
  return (
    <div className="stack">
      <NeedsService to="make, check or keep a skill" />
      {up && meshProblem ? <Callout tone="warn" title="The settings for sharing in a team could not be read">nexus-mesh.toml: {meshProblem}</Callout> : null}
      {up && mesh ? <MakeSkill mesh={mesh} onMade={(name, data) => void show(name, data, true)} /> : null}
      <Card title="Look into a skill" subtitle={fileName || "See every line of a skill file, yours or one you received"} actions={preview ? <Badge tone={approval ? "ok" : "warn"}>{approval ? "Approved" : "Not approved"}</Badge> : undefined}>
        <div className="stack">
          <Field label="Skill file" htmlFor="pp-file" hint={`A .nxskill file, at most ${LIMIT}. Nothing is sent from here.`}>
            <input id="pp-file" type="file" accept=".nxskill" disabled={!up} onChange={(e) => void choose(e.target.files?.[0])} />
          </Field>
          {busy && <p className="muted">Working...</p>}
          {error && <Callout tone="warn">{error}</Callout>}
          {!preview ? (
            <EmptyState icon="book" title="No preview yet">
              The runtime checks the signature of the file and lists what it contains.
            </EmptyState>
          ) : (
            <>
              <p>
                Skill <code>{preview.capsule_id}</code>
                <br />
                Digest of this list <code>{preview.digest}</code>
              </p>
              <p className="muted">{kindCounts(preview.lines).map(([k, n]) => `${n} ${k}`).join(", ")}</p>
              <TableWrap label="Lines of the skill">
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
              {isEmptySkill(preview) && <Callout tone="warn">This skill has no facts and no examples{made ? ", because this shared knowledge has none yet" : ""}.</Callout>}
              {!made && mesh?.state === "on" && !kept && (
                <div className="row">
                  <Button busy={busy} onClick={() => void keep()}>Keep this skill</Button>
                  <span className="small muted">For a file you received. It is set aside until its tests have been measured here.</span>
                </div>
              )}
              {kept && <Callout tone={kept.used ? "ok" : "info"} title="Kept">{kept.text}</Callout>}
              {!approval && mesh?.state === "on" && !isEmptySkill(preview) && (
                <div className="stack">
                  <h3>Share it</h3>
                  <label style={{ display: "flex", gap: 8, alignItems: "center" }}>
                    <input type="checkbox" checked={read} onChange={(e) => setRead(e.target.checked)} />I read every line above and want to share them.
                  </label>
                  <Field label={`Type the first ${CONFIRM_CHARS} characters of the digest`} htmlFor="pp-confirm">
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
                  Signed by <code>{approval.approver}</code>. Give both files to your team; the approval only matches this exact skill.
                  <div className="row">
                    {made && capsule ? (
                      <Button size="sm" onClick={() => save(fileName, fromBase64(capsule), "application/octet-stream")}>
                        Save the skill
                      </Button>
                    ) : null}
                    <Button size="sm" onClick={() => save(`approval-${approval.capsule_id.slice(0, 12)}.json`, JSON.stringify(approval, null, 2) + "\n", "application/json")}>
                      Save the approval
                    </Button>
                  </div>
                </Callout>
              )}
            </>
          )}
        </div>
      </Card>
    </div>
  );
}
