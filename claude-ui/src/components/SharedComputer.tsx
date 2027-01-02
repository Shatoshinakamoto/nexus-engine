/**
 * File: claude-ui/src/components/SharedComputer.tsx
 *
 * Purpose: the roles Manager and Member on a computer that several people use (UIX-21): a note for a member about what
 * the manager decides, and the form that writes the roles file as text to copy.
 *
 * Inputs: `bridge.app.info().role`. Outputs: text on the screen; nothing is saved here.
 * Security: only display. The shell refuses what a member may not do, whatever this file shows (CWE-602, NIST AC-3).
 */

import { useState } from "react";
import type { RoleInfo } from "../bridge/types";
import { useBridge } from "../lib/bridge-context";
import { useAsync } from "../lib/store";
import { ROLE_AREAS, installCommands, managerNames, policyText, type RoleArea } from "../shared/roles";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, SettingRow, Switch } from "./ui";

/** The role of this person; undefined while it is loading and with an older shell. */
export function useRole(): RoleInfo | undefined {
  const bridge = useBridge();
  return useAsync(async () => ({ ok: true as const, data: await bridge.app.info() }), [bridge]).data?.role;
}

/** True when the manager decides about `area` and not this person. */
export function managed(role: RoleInfo | undefined, area: RoleArea): boolean {
  return role?.role === "member" && !role.may.includes(area);
}

/** The note for a member at the top of Settings. */
export function MemberNote({ role }: { role: RoleInfo | undefined }) {
  if (role?.role !== "member") return null;
  const closed = ROLE_AREAS.filter((a) => managed(role, a.id));
  if (closed.length === 0) return null;
  return (
    <Callout tone="info">
      The manager of this computer decides about: {closed.map((a) => a.label.toLowerCase()).join(", ")}. You can look at these settings, but a change is not saved.
      {role.problem ? ` The file with the roles cannot be used, because ${role.problem}. An administrator can repair it.` : ""}
    </Callout>
  );
}

const FOLDER_USE = {
  private: { tone: "neutral", text: "Only you", title: "Other people on this computer cannot change it." },
  shared: { tone: "ok", text: "Everybody reads, you change", title: "Right for a folder that several people share." },
  readOnly: { tone: "neutral", text: "Belongs to somebody else", title: "You can use the models in it, but not change them." },
  open: { tone: "warn", text: "Others can change it", title: "Another account can replace a model in it. Let only one account write there." },
} as const;

/** Who can use a models folder; nothing when that is not known. */
export function FolderUseBadge({ use }: { use: keyof typeof FOLDER_USE | "unknown" | undefined }) {
  if (!use || use === "unknown") return null;
  const f = FOLDER_USE[use];
  return (
    <span title={f.title}>
      <Badge tone={f.tone}>{f.text}</Badge>
    </span>
  );
}

/** The form: who is a manager, what members may do too, and the commands that put the file in its place. */
export function RolesCard({ role }: { role: RoleInfo | undefined }) {
  const [open, setOpen] = useState(false);
  const [names, setNames] = useState<string | null>(null);
  const [may, setMay] = useState<RoleArea[]>([]);
  if (!role?.file) return null;
  const typed = names ?? role.account ?? "";
  const list = managerNames(typed);
  const state = role.role === "single" ? "Everybody decides for themselves." : role.role === "manager" ? "You are a manager of this computer." : "You are a member. A manager decides about some things.";
  return (
    <Card title="Manager and members" subtitle={state}>
      <p className="small">
        A manager decides about models, safeguards, extra features, outside tools and sharing. A member uses everything else as always. The roles hold inside NEXUS: somebody who may start other programs can still run
        another one.
      </p>
      {role.role === "member" ? null : (
        <Button size="sm" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
          {open ? "Close" : role.role === "single" ? "Set up roles" : "Change the roles"}
        </Button>
      )}
      {open ? (
        <div className="stack" style={{ marginTop: 12 }}>
          <Field label="Managers" htmlFor="role-managers" hint={list.ok ? "Names of accounts of this computer, with commas between them. Yours is filled in." : list.error}>
            <Input id="role-managers" value={typed} maxLength={2048} onChange={(e) => setNames(e.target.value)} />
          </Field>
          {ROLE_AREAS.map((a) => (
            <SettingRow key={a.id} title={`Members may decide about: ${a.label.toLowerCase()}`} description={a.hint}>
              <Switch label={`Members may decide about ${a.label.toLowerCase()}`} checked={may.includes(a.id)} onChange={(v) => setMay((m) => (v ? [...m, a.id] : m.filter((x) => x !== a.id)))} />
            </SettingRow>
          ))}
          {list.ok ? (
            <>
              <p className="small">Run this once in a terminal with administrator rights. It holds at once, also for programs that are open. To undo it, an administrator deletes the file {role.file}.</p>
              <CodeBlock label="Commands for the roles file" code={installCommands(role.file, policyText(list.names, may))} />
            </>
          ) : null}
        </div>
      ) : null}
    </Card>
  );
}
