/**
 * File: claude-ui/src/components/ServerWalls.tsx
 * Purpose: Tools › Gateway, "Where it runs" of one local tool server (TRC-4, MCP-ROUTE-02): directly on this computer,
 *          in a Docker or Podman container, in a small virtual machine, or in a bubblewrap sandbox; and what it may
 *          reach from there (network, folders). The badge says it in words.
 * Inputs: the saved settings of one stdio server; the person's choices.
 * Outputs: the server's new settings, handed to the caller, which saves them through the native confirmation.
 * Security:
 *  - The choice is enforced by the MCP gateway (packages/mcp-gateway/src/host/containment.ts), not by this page: a
 *    server whose container cannot be made does not start, and never falls back to a direct start (CWE-636).
 *  - The strict choice comes first: no network and no folder until the person adds one (NIST AC-6, SC-7).
 *  - The same check as the desktop core's runs before saving (shared/config.ts), so a bad value is named here.
 *  - "Directly" is shown as a warning, so a tool without walls never looks contained (CWE-451).
 * Dependencies: React, the shared component kit, shared/config.ts.
 */

import { useState } from "react";
import { validateConfig } from "../shared/config";
import type { McpContain, McpServerConfig } from "../bridge/types";
import { Badge, Button, Callout, Field, Input, Select, Switch } from "./ui";

type StdioServer = Extract<McpServerConfig, { type: "stdio" }>;
/** What the person picks; `docker-vm` and `podman-vm` are containers with a kernel of their own. */
export type WallKind = "direct" | "docker" | "podman" | "docker-vm" | "podman-vm" | "bubblewrap";

export const WALL_OPTIONS: { value: WallKind; label: string }[] = [
  { value: "docker", label: "Docker container" },
  { value: "podman", label: "Podman container" },
  { value: "podman-vm", label: "Virtual machine (Podman with krun)" },
  { value: "docker-vm", label: "Virtual machine (Docker with Kata)" },
  { value: "bubblewrap", label: "Sandbox without a container (bubblewrap, Linux)" },
  { value: "direct", label: "Directly on this computer (no walls)" },
];

const VM_RUNTIMES = ["kata", "kata-runtime", "io.containerd.kata.v2", "krun"];

/** The picker's value for saved settings. */
export function wallKind(c: McpContain | undefined): WallKind {
  if (!c) return "direct";
  if (c.with === "bubblewrap") return "bubblewrap";
  return c.runtime && VM_RUNTIMES.includes(c.runtime) ? `${c.with}-vm` : c.with;
}

/** An image that usually has the program a server starts with; "" when there is no good guess. */
export function suggestImage(command: string): string {
  const program = (command.split(/[\\/]/).pop() ?? "").replace(/\.(?:exe|cmd)$/i, "").toLowerCase();
  if (["node", "npx", "npm"].includes(program)) return "node:22-alpine";
  if (["python", "python3"].includes(program)) return "python:3.13-slim";
  if (["uv", "uvx"].includes(program)) return "ghcr.io/astral-sh/uv:python3.13-bookworm-slim";
  return "";
}

/** The badge: where the server runs, in a few words, and how much to worry. */
export function wallBadge(s: McpServerConfig): { tone: "ok" | "warn" | "info"; text: string } {
  if (s.type === "sse") return { tone: "info", text: "Runs outside NEXUS" };
  const c = s.contain;
  if (!c) return { tone: "warn", text: "Runs directly on this computer" };
  const kind = wallKind(c);
  const where = kind.endsWith("-vm") ? "Runs in a virtual machine" : kind === "bubblewrap" ? "Runs in a sandbox" : "Runs in a container";
  const holes = [c.network ? "network" : "", c.folders?.length ? `${c.folders.length} folder${c.folders.length > 1 ? "s" : ""}` : ""].filter(Boolean);
  return { tone: "ok", text: holes.length ? `${where}, with ${holes.join(" and ")}` : `${where}, no network, no folders` };
}

/** Puts the picks together as settings; `undefined` = directly. Kept runtimes (gVisor, another Kata name) stay. */
export function buildContain(kind: WallKind, image: string, network: boolean, folders: { path: string; write: boolean }[], old?: McpContain): McpContain | undefined {
  if (kind === "direct") return undefined;
  const walls: McpContain = { with: kind === "bubblewrap" ? "bubblewrap" : kind.startsWith("docker") ? "docker" : "podman" };
  if (kind !== "bubblewrap") walls.image = image.trim();
  if (network) walls.network = true;
  const kept = folders.filter((f) => f.path.trim() !== "").map((f) => (f.write ? { path: f.path.trim(), write: true as const } : { path: f.path.trim() }));
  if (kept.length) walls.folders = kept;
  if (kind !== "bubblewrap") {
    const same = old && wallKind(old) === kind;
    if (same && old.runtime) walls.runtime = old.runtime;
    else if (kind === "docker-vm") walls.runtime = "io.containerd.kata.v2";
    else if (kind === "podman-vm") walls.runtime = "krun";
    if (old?.memory_mb) walls.memory_mb = old.memory_mb;
    if (old?.cpus) walls.cpus = old.cpus;
  }
  return walls;
}

/** Where one server runs, with the form to change it. `onSave` saves the server and answers whether it was saved. */
export function ServerWalls({ server, onSave }: { server: StdioServer; onSave: (next: StdioServer) => Promise<boolean> }) {
  const [open, setOpen] = useState(false);
  const [kind, setKind] = useState<WallKind>("direct");
  const [image, setImage] = useState("");
  const [network, setNetwork] = useState(false);
  const [folders, setFolders] = useState<{ path: string; write: boolean }[]>([]);
  const [problem, setProblem] = useState("");
  const id = `walls-${server.name}`;
  const badge = wallBadge(server);

  const start = () => {
    const c = server.contain;
    // Opening the form on a server without walls offers a container first: the safer choice is one click away.
    setKind(c ? wallKind(c) : "docker");
    setImage(c?.image ?? suggestImage(server.command));
    setNetwork(c?.network === true);
    setFolders((c?.folders ?? []).map((f) => ({ path: f.path, write: f.write === true })));
    setProblem("");
    setOpen(true);
  };
  const save = async () => {
    const contain = buildContain(kind, image, network, folders, server.contain);
    const { contain: _old, ...plain } = server;
    const next: StdioServer = contain ? { ...plain, contain } : plain;
    const check = validateConfig({ mcp: { servers: [next] } });
    if (!check.ok) return setProblem(check.error.replace(/mcp\.servers\[0\]\.contain\.?/, ""));
    setProblem("");
    if (await onSave(next)) setOpen(false);
  };
  const setFolder = (i: number, part: Partial<{ path: string; write: boolean }>) => setFolders(folders.map((f, n) => (n === i ? { ...f, ...part } : f)));

  return (
    <div className="stack" style={{ marginTop: 10 }}>
      <div className="row">
        <Badge tone={badge.tone}>{badge.text}</Badge>
        <span style={{ flex: 1 }} />
        <Button size="sm" onClick={() => (open ? setOpen(false) : start())}>
          {open ? "Close" : "Change where it runs"}
        </Button>
      </div>
      {open ? (
        <div className="stack">
          <Field label="Where it runs" htmlFor={id}>
            <Select id={id} value={kind} onChange={(e) => setKind(e.target.value as WallKind)} options={WALL_OPTIONS} />
          </Field>
          {kind === "direct" ? (
            <Callout tone="warn">This tool can then read and change everything you can, and use your network.</Callout>
          ) : (
            <>
              {kind !== "bubblewrap" ? (
                <Field label="Container image" htmlFor={`${id}-image`} hint="It must hold the server's program and be on this computer already (docker pull or podman pull). Nothing is downloaded on its own.">
                  <Input id={`${id}-image`} value={image} spellCheck={false} onChange={(e) => setImage(e.target.value)} />
                </Field>
              ) : null}
              <div className="row">
                <Switch label={`Let ${server.name} use the network`} checked={network} onChange={setNetwork} />
                <span className="small">May use the network (needed by servers that call a website, and by npx and uvx)</span>
              </div>
              {folders.map((f, i) => (
                <div className="row" key={i}>
                  <Input aria-label={`Folder ${i + 1}`} value={f.path} spellCheck={false} placeholder="/home/me/project or C:\work\project" onChange={(e) => setFolder(i, { path: e.target.value })} />
                  <Switch label={`Let it change folder ${i + 1}`} checked={f.write} onChange={(write) => setFolder(i, { write })} />
                  <span className="small">May change it</span>
                  <Button size="sm" icon="trash" label={`Take folder ${i + 1} away`} onClick={() => setFolders(folders.filter((_, n) => n !== i))} />
                </div>
              ))}
              <div className="row">
                <Button size="sm" icon="plus" disabled={folders.length >= 8} onClick={() => setFolders([...folders, { path: "", write: false }])}>
                  Share a folder
                </Button>
                <span className="small muted">It sees no other files. Your home folder, key folders and system folders are always refused.</span>
              </div>
            </>
          )}
          {problem ? <Callout tone="danger">{problem}</Callout> : null}
          <div className="row">
            <Button variant="primary" onClick={() => void save()}>
              Save
            </Button>
            <span className="small muted">Restart the gateway to apply. If the walls cannot be made, the server does not start.</span>
          </div>
        </div>
      ) : null}
    </div>
  );
}
