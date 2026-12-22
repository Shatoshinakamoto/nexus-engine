/**
 * File: claude-ui/src/components/CommunityHub.tsx
 * Purpose: The hub part of the desktop Community card (plan rows CSH-10 and CSH-18): choose a community hub (a P2P-AI
 *          gateway), pull its signed listings into this computer's search, and see the state of the revocation list.
 * Inputs: `shareHubStatus` through the bridge; the address, access key and revocation key the person types (UNTRUSTED).
 * Outputs: `shareHubSettings` and `shareHubSync` runtime calls. Both are SENSITIVE_RUNTIME_ACTIONS: the shell asks
 *          with a native confirmation that names the hub's address first (NIST AC-3 / AU-2).
 * Security:
 *  - The access key field is a password field, is cleared after saving and is never read back from the runtime
 *    (CWE-522, CWE-549). The form is checked with the runtime's own rules before a call (CWE-20, CWE-918).
 *  - Listings are verified by the runtime one by one; this card only shows counts (CWE-345).
 *  - All runtime text renders as React text (CWE-79).
 * Dependencies: React, the shared component kit, lib/communityHub.ts.
 */

import { useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { EMPTY_HUB, hubBody, hubProblem, hubReady, hubRefusal, type HubForm, type HubStatus } from "../lib/communityHub";
import { toast } from "../lib/store";
import { Badge, Button, Callout, Card, Field, Input, KeyValues, Switch } from "./ui";

/** The hub card. `status` is null while loading or on a runtime without hub routes; `refresh` reloads it. */
export function CommunityHub({ status, refresh }: { status: HubStatus | null; refresh: () => void }) {
  const bridge = useBridge();
  const [editing, setEditing] = useState(false);
  const [form, setForm] = useState<HubForm>(EMPTY_HUB);
  const [busy, setBusy] = useState(false);
  if (!status) return null;
  const problem = hubProblem(form);
  const set = <K extends keyof HubForm>(key: K, value: HubForm[K]) => setForm((f) => ({ ...f, [key]: value }));

  const edit = () => {
    // The saved key is never loaded into the page; an empty field keeps it.
    setForm({ ...EMPTY_HUB, url: status.url, mature: status.mature, revocationsUrl: status.authority?.url ?? "", revocationsKey: status.authority?.key ?? "" });
    setEditing(true);
  };

  const send = async (body: Record<string, unknown>, done: string) => {
    setBusy(true);
    const r = await bridge.runtime.call("shareHubSettings", body);
    setBusy(false);
    if (r.ok) {
      // SECURITY: the typed key does not stay in page memory after it was saved (CWE-522).
      setForm(EMPTY_HUB);
      setEditing(false);
      toast("ok", done);
    } else if (!r.declined) toast("danger", "Not saved", hubRefusal(r.error));
    refresh();
  };

  const sync = async () => {
    setBusy(true);
    const r = await bridge.runtime.call("shareHubSync", {});
    setBusy(false);
    if (r.ok) toast("ok", "Getting listings", "The result shows here when it is done.");
    else if (!r.declined) toast("danger", "Not started", hubRefusal(r.error));
    refresh();
  };

  const field = (key: "url" | "accessKey" | "revocationsUrl" | "revocationsKey", label: string, max: number, hint: string, secret = false) => (
    <Field label={label} hint={hint} htmlFor={`hub-${key}`}>
      <Input
        id={`hub-${key}`}
        type={secret ? "password" : "text"}
        autoComplete="off"
        spellCheck={false}
        value={form[key]}
        maxLength={max}
        onChange={(e) => set(key, e.target.value)}
      />
    </Field>
  );

  return (
    <Card title="Community hub" subtitle="Optional. A hub lists packages from many computers, so you can find them without knowing who has them.">
      <div className="stack">
        {status.error ? <Callout tone="danger">{status.error}</Callout> : null}
        {!status.set && !editing ? <p className="small muted">No hub is set. Sharing between computers works without one.</p> : null}
        {status.set ? (
          <KeyValues
            items={[
              ["Hub", status.url],
              ["Access key", { saved: "saved on this computer", environment: "from the runtime's environment", none: "none", invalid: "not usable" }[status.accessKey]],
              ["Mature listings", status.mature ? "read too" : "left out"],
              [
                "Revocation list",
                !status.authority
                  ? "not used"
                  : status.authority.error
                    ? status.authority.error
                    : status.authority.checked
                      ? `${status.authority.items} package(s) and ${status.authority.publishers} publisher(s) withdrawn; checked ${new Date(status.authority.checked).toLocaleString()}`
                      : "not fetched yet",
              ],
              [
                "Last request",
                status.last ? (
                  <span>
                    <Badge tone={status.last.state === "done" ? "ok" : status.last.state === "failed" ? "danger" : "neutral"}>{status.last.state}</Badge> {status.last.text}
                  </span>
                ) : (
                  "none yet"
                ),
              ],
            ]}
          />
        ) : null}
        {status.revokedInstalled.length ? (
          <Callout tone="warn" title="Installed packages were withdrawn">
            The hub's authority withdrew {status.revokedInstalled.length} package(s) you installed. They stay on this computer, but think about removing them:
            <ul>
              {status.revokedInstalled.slice(0, 10).map((c) => (
                <li key={c}>
                  <code>{c}</code>
                </li>
              ))}
            </ul>
          </Callout>
        ) : null}
        {status.offline && status.set ? <Callout tone="info">Offline Mode is on, so nothing is sent to the hub.</Callout> : null}
        {editing ? (
          <>
            {field("url", "Hub address", 512, "The address of a P2P-AI gateway with its community hub on, such as https://gateway.example.org.")}
            {field("accessKey", "Access key", 512, status.set ? "Leave empty to keep the saved key. A new address needs its key again." : "The key the hub's operator gave you.", true)}
            <div className="row" style={{ gap: 8 }}>
              <Switch label="Also read mature (18+) listings" checked={form.mature} onChange={(v) => set("mature", v)} />
              <span className="small">Also read mature (18+) listings</span>
            </div>
            {field("revocationsUrl", "Revocation list address", 512, "Optional. The federation's master, which can withdraw harmful packages.")}
            {field("revocationsKey", "Revocation list key", 64, "The master's public key, 64 characters. Get it from the operator, not from the hub.")}
            <div>
              <Button onClick={() => void send(hubBody(form), "Hub saved")} busy={busy} disabled={problem !== null}>
                Save hub
              </Button>{" "}
              <Button variant="ghost" onClick={() => setEditing(false)}>
                Cancel
              </Button>{" "}
              {problem ? <span className="small muted">{problem}</span> : null}
            </div>
          </>
        ) : (
          <div>
            {hubReady(status) ? (
              <Button onClick={sync} busy={busy || status.busy}>
                Get new listings
              </Button>
            ) : null}{" "}
            <Button variant="ghost" onClick={edit}>
              {status.set ? "Change hub" : "Set up a hub"}
            </Button>{" "}
            {status.set ? (
              <Button variant="ghost" onClick={() => void send({ url: "" }, "Hub removed")} busy={busy}>
                Remove hub
              </Button>
            ) : null}
          </div>
        )}
      </div>
    </Card>
  );
}
