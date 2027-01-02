/**
 * File: claude-ui/src/components/SettingsShare.tsx
 * Purpose: Settings › Backup › "Export & share project settings": one place to export NEXUS settings as a plain
 *          file (full or redacted), as an offline code (NXS:…, QR-ready, no network), or as a short share code
 *          (16 or 32 hex digits) that points to an encrypted copy, and to import any of those
 *          (docs/features/settings-export-and-share.md).
 * Inputs: `bridge.settingsBundle.*` (claude-rust settings_bridge.rs); what the person types or pastes (untrusted,
 *         checked by the shell).
 * Outputs: files saved through the browser save dialog, codes on screen, imports applied after the shell's native
 *          confirmation.
 * Security:
 *  - The shell builds and checks everything; this view never sees secret values. Keys are only exported when the
 *    person ticks them and gives a passphrase of at least 12 characters; the shell then asks in a native dialog
 *    (CWE-312, CWE-522, CWE-862).
 *  - The passphrase lives only in component state while the dialog is open and is cleared after each call
 *    (CWE-316 minimisation); it is never logged or saved.
 *  - Import is two steps: preview (plan from the shell, one line per change) and apply (native confirmation in the
 *    shell, in several parts when the list is long), so the window alone cannot change settings (NIST AC-3).
 *    Steering text in the plan is shown as plain text, never HTML (React escapes it; CWE-79).
 *  - The revoke token is shown once, for the person to keep.
 * Dependencies: React, the shared component kit, lib/bridge-context, lib/store (toast).
 */

import { useEffect, useRef, useState } from "react";
import type { SettingsSection } from "../bridge/types";
import { Badge, Button, Callout, Card, CodeBlock, Input, Segmented, Select, SettingRow, Switch, TextArea } from "./ui";
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";

// What the app can put into an export. Memory files are not here: they are files of a repository
// (docs/project-memory), which only `nexus-settings export|import --memory-dir` reads and writes; a switch for them
// would do nothing. The coordinator's memory notes of a project travel with Projects.
const ALL: { id: SettingsSection; label: string }[] = [
  { id: "desktopConfig", label: "Desktop settings" },
  { id: "routing", label: "Routing" },
  { id: "projects", label: "Projects (instructions, knowledge, checks, coordinator rules and memory notes)" },
  { id: "connections", label: "Connections (addresses and key names)" },
  { id: "localConnectors", label: "Local connectors" },
];

/** Save text through the browser's save dialog (nothing is uploaded). */
function saveText(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function SettingsShare() {
  const bridge = useBridge();
  const [profile, setProfile] = useState<"redacted" | "full">("redacted");
  const [sections, setSections] = useState<SettingsSection[]>(ALL.map((s) => s.id));
  const [withKeys, setWithKeys] = useState(false);
  const [pass, setPass] = useState("");
  const [bits, setBits] = useState<"64" | "128">("64");
  const [expires, setExpires] = useState("604800");
  const [once, setOnce] = useState(false);
  const [busy, setBusy] = useState(false);
  const [file, setFile] = useState<{ text: string; code: string; codeChars: number; redactions: Record<string, number>; notes: string[]; qr?: string[] | null } | null>(null);
  const [share, setShare] = useState<{ code: string; revokeToken: string; expiresAt: number; passphraseNeeded: boolean; stores: string[]; qr?: string[] | null } | null>(null);
  const [qrFor, setQrFor] = useState<"file" | "share" | null>(null);
  const [lanOn, setLanOn] = useState(false);
  const [lanError, setLanError] = useState<string | null>(null);
  useEffect(() => {
    void bridge.settingsBundle.lanServe().then((r) => {
      if (r.ok) setLanOn(r.on);
    });
  }, []);
  const toggleLan = async (on: boolean) => {
    setLanError(null);
    const r = await bridge.settingsBundle.lanServe(on);
    if (r.ok) setLanOn(r.on);
    else setLanError(r.error);
  };
  const [input, setInput] = useState("");
  const [importPass, setImportPass] = useState("");
  const [needPass, setNeedPass] = useState(false);
  const [plan, setPlan] = useState<{ handle: string; lines: string[]; hasSecrets: boolean } | null>(null);
  const picker = useRef<HTMLInputElement>(null);

  const req = () => ({
    profile,
    sections: withKeys ? [...sections, "secrets" as const] : sections,
    ...(pass ? { passphrase: pass } : {}),
  });
  const toggle = (id: SettingsSection, on: boolean) => setSections((s) => (on ? [...s, id] : s.filter((x) => x !== id)));
  const keysOk = !withKeys || pass.length >= 12;

  const doExport = async () => {
    setBusy(true);
    const r = await bridge.settingsBundle.exportBundle(req());
    setBusy(false);
    if (r.ok) setFile(r);
    else if (r.declined) toast("info", "Export cancelled");
    else toast("danger", "Could not export", r.error);
  };
  const doShare = async () => {
    setBusy(true);
    const r = await bridge.settingsBundle.share({ ...req(), bits: bits === "128" ? 128 : 64, expiresSecs: Number(expires), maxUses: once ? 1 : 0 });
    setBusy(false);
    if (r.ok) setShare(r);
    else if (r.declined) toast("info", "Share cancelled");
    else toast("danger", "Could not share", r.error);
  };
  const doPreview = async () => {
    setBusy(true);
    const r = await bridge.settingsBundle.preview(input, importPass || undefined);
    setBusy(false);
    if (r.ok) {
      setPlan({ handle: r.handle, lines: r.plan, hasSecrets: r.hasSecrets });
      setNeedPass(r.hasSecrets);
    } else if (r.needsPassphrase) {
      setNeedPass(true);
      toast("info", "Passphrase needed", r.error);
    } else toast("danger", "Could not read these settings", r.error);
  };
  const doApply = async () => {
    if (!plan) return;
    setBusy(true);
    const r = await bridge.settingsBundle.apply(plan.handle, importPass || undefined);
    setBusy(false);
    if (r.ok) {
      setPlan(null);
      setInput("");
      setImportPass("");
      toast("ok", "Settings imported", r.done.join("; "));
    } else if (r.declined) toast("info", "Import cancelled", "You declined the confirmation.");
    else if (r.needsPassphrase) setNeedPass(true);
    else toast("danger", "Could not import", r.error);
  };

  return (
    <div className="stack">
      <Card title="Export & share project settings" subtitle="Instructions, routing, connections, coordinator rules and more, as a file, a code or a short share code.">
        <div className="stack">
          <Segmented
            label="Profile"
            value={profile}
            onChange={(v) => setProfile(v as "redacted" | "full")}
            options={[
              { value: "redacted", label: "Redacted (safe to share)" },
              { value: "full", label: "Full (my other computer)" },
            ]}
          />
          <p className="small muted">
            {profile === "redacted"
              ? "Removes folder paths, e-mail addresses, internal ids, private host names and anything that looks like a key."
              : "Keeps folders and private hosts. Key values are still left out unless you include them below."}
          </p>
          {/* Switch has no visible text of its own, so every switch sits in a SettingRow that shows its name. */}
          {ALL.map((s) => (
            <SettingRow key={s.id} title={s.label}>
              <Switch label={s.label} checked={sections.includes(s.id)} onChange={(v) => toggle(s.id, v)} />
            </SettingRow>
          ))}
          <SettingRow title="Include my saved keys" description="Encrypted with a passphrase of at least 12 characters; never in clear.">
            <Switch label="Include my saved keys (encrypted with a passphrase)" checked={withKeys} onChange={setWithKeys} />
          </SettingRow>
          {withKeys || profile === "full" ? (
            <Input
              type="password"
              aria-label="Passphrase"
              placeholder={withKeys ? "Passphrase, at least 12 characters (needed to import the keys)" : "Optional passphrase for the share code"}
              value={pass}
              autoComplete="new-password"
              onChange={(e) => setPass(e.target.value)}
            />
          ) : null}
          <div className="row">
            <Button icon="download" disabled={busy || !keysOk || sections.length === 0} onClick={() => void doExport()}>
              Make file and offline code
            </Button>
            <Select
              aria-label="Share code length"
              value={bits}
              onChange={(e) => setBits(e.target.value as "64" | "128")}
              options={[
                { value: "64", label: "16-character code" },
                { value: "128", label: "32-character code (stronger)" },
              ]}
            />
            <Select
              aria-label="Expires"
              value={expires}
              onChange={(e) => setExpires(e.target.value)}
              options={[
                { value: "3600", label: "1 hour" },
                { value: "86400", label: "1 day" },
                { value: "604800", label: "7 days" },
                { value: "2592000", label: "30 days" },
              ]}
            />
            <SettingRow title="One use" description="The code stops working after one import.">
              <Switch label="One use" checked={once} onChange={setOnce} />
            </SettingRow>
            <SettingRow
              title="Offer my shares on this network"
              description="Another computer on your home network can then import with the code alone. Only the encrypted copy is sent, only to local addresses. Off again after the app restarts."
            >
              <Switch label="Offer my shares on this network" checked={lanOn} onChange={(v) => void toggleLan(v)} />
            </SettingRow>
            {lanError ? <Callout tone="warn">{lanError}</Callout> : null}
            <Button variant="primary" icon="link" disabled={busy || !keysOk || sections.length === 0} onClick={() => void doShare()}>
              Make share code
            </Button>
          </div>
          {file ? (
            <div className="stack">
              <div className="row">
                <Button icon="download" onClick={() => saveText("nexus-settings.json", file.text)}>
                  Save plain file
                </Button>
                <Badge tone={file.codeChars <= 1024 ? "ok" : "warn"}>{`offline code: ${file.codeChars} characters`}</Badge>
                {Object.keys(file.redactions).length ? <span className="small muted">Removed: {Object.entries(file.redactions).map(([k, v]) => `${k}×${v}`).join(", ")}</span> : null}
              </div>
              {file.notes.map((n) => (
                <Callout key={n} tone="warn">{n}</Callout>
              ))}
              <CodeBlock code={file.code} label="Offline code (works without a network; paste it into Import on the other computer)" />
              {file.qr ? (
                <Button icon="eye" onClick={() => setQrFor(qrFor === "file" ? null : "file")}>
                  {qrFor === "file" ? "Hide QR code" : "Show QR code"}
                </Button>
              ) : (
                <span className="small muted">This code is too long for a QR code; use the file or a share code.</span>
              )}
              {qrFor === "file" && file.qr ? <QrCode rows={file.qr} label="QR code of the offline settings code" /> : null}
            </div>
          ) : null}
          {share ? (
            <Callout tone="ok" title={`Share code: ${share.code}`}>
              <p>
                Stored encrypted on: {share.stores.join(", ")}. Expires {new Date(share.expiresAt * 1000).toLocaleString()}.
                {share.passphraseNeeded ? " The other person also needs your passphrase; send it another way." : ""}
              </p>
              <p className="small">
                Revoke token (keep it private; needed to cancel the share early): <code>{share.revokeToken}</code>
              </p>
              {share.qr ? (
                <Button icon="eye" onClick={() => setQrFor(qrFor === "share" ? null : "share")}>
                  {qrFor === "share" ? "Hide QR code" : "Show QR code"}
                </Button>
              ) : null}
              {qrFor === "share" && share.qr ? <QrCode rows={share.qr} label="QR code of the share code" /> : null}
              <p className="small muted">
                A 16-character code is a key to an encrypted copy, not the settings themselves: it works where that copy is
                stored (this computer, a shared folder or a P2P-AI gateway).
              </p>
            </Callout>
          ) : null}
        </div>
      </Card>
      <Card title="Import project settings" subtitle="A share code, an offline code (NXS:…) or a settings file. Preview lists every change; nothing happens until you confirm it.">
        <div className="stack">
          <div className="row">
            <input
              ref={picker}
              type="file"
              accept="application/json,.json,.txt"
              className="sr-only"
              tabIndex={-1}
              aria-label="Settings file to import"
              onChange={(e) => {
                const f = e.target.files?.[0];
                e.target.value = "";
                if (!f) return;
                if (f.size > 4 * 1024 * 1024) return toast("danger", "That file is larger than 4 MiB");
                void f.text().then((t) => setInput(t));
              }}
            />
            <Button icon="folder" onClick={() => picker.current?.click()}>
              Choose file
            </Button>
            <span className="small muted">or paste a code below</span>
          </div>
          <TextArea aria-label="Share code, offline code or settings" rows={3} spellCheck={false} value={input} onChange={(e) => setInput(e.target.value)} placeholder="3f9a-1c02-77be-d410   or   NXS:…" />
          {needPass ? (
            <Input type="password" aria-label="Passphrase for import" placeholder="Passphrase" value={importPass} autoComplete="off" onChange={(e) => setImportPass(e.target.value)} />
          ) : null}
          <div className="row">
            <Button disabled={busy || input.trim() === ""} onClick={() => void doPreview()}>
              Preview
            </Button>
            {plan ? (
              <Button variant="primary" disabled={busy} onClick={() => void doApply()}>
                Import…
              </Button>
            ) : null}
          </div>
          {plan ? (
            <div className="stack">
              {plan.lines.map((l, i) => (
                <div key={i} className="small" style={{ whiteSpace: "pre-wrap" }}>
                  {l}
                </div>
              ))}
            </div>
          ) : null}
        </div>
      </Card>
    </div>
  );
}

/**
 * Draws a QR matrix (rows of "1"/"0" from the native side, crate::settings_pack::qr_rows) as one SVG path.
 *
 * Security: the rows are checked to hold only "0"/"1" and to be square before drawing; the path is built from
 * numbers only and set as an attribute by React, so nothing is ever parsed as markup (CWE-79).
 * @param rows the matrix, quiet zone not included; label: the accessible name.
 */
function QrCode({ rows, label }: { rows: string[]; label: string }) {
  const n = rows.length;
  // SECURITY: refuse anything that is not a square 0/1 matrix of a real QR size (21..177).
  if (n < 21 || n > 177 || !rows.every((r) => r.length === n && /^[01]+$/.test(r))) return null;
  const quiet = 4;
  let d = "";
  rows.forEach((r, y) => {
    for (let x = 0; x < n; x++) if (r[x] === "1") d += `M${x + quiet} ${y + quiet}h1v1h-1z`;
  });
  const size = n + quiet * 2;
  return (
    <svg role="img" aria-label={label} viewBox={`0 0 ${size} ${size}`} width={Math.min(360, size * 6)} height={Math.min(360, size * 6)} shapeRendering="crispEdges" style={{ background: "#fff", borderRadius: 8 }}>
      <path d={d} fill="#000" />
    </svg>
  );
}
