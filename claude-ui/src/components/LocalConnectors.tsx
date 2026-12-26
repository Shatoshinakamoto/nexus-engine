/**
 * File: claude-ui/src/components/LocalConnectors.tsx
 * Purpose: the Connections page's "Local connectors" card (plan DEV-36): add MCP servers that run on this
 *          computer (`npx …`, `uvx …`, any program) from pinned presets or a typed command line, map keys from
 *          Settings › Keys to variables, share folders, check their tools, stop and remove them. Develop chats
 *          then switch them on like remote connectors.
 * Inputs: bridge.localMcp.* and bridge.mcp.tools answers, key names (never values), what the person types.
 * Outputs: localMcp.save / remove / stop requests; the argv is an array, never a shell string.
 * Security: the shell checks the command line again, asks in a native dialog that shows every argument, key name,
 *           shared folder, the network setting and the isolation, and runs it in bubblewrap on Linux (CWE-78,
 *           CWE-250, NIST AC-3, CM-7). This card only explains refusals early (lib/localConnectors.localProblem).
 * Dependencies: React; components/ui; lib/localConnectors.
 */

import { AddFromLink } from "./AddFromLink";
import { PathPicker } from "./PathPicker";
import { useEffect, useMemo, useState } from "react";
import { Badge, Button, Callout, Card, Field, Input, Select, Switch } from "./ui";
import { useBridge } from "../lib/bridge-context";
import { setState, toast, useApp } from "../lib/store";
import type { LocalConnectorDraft, LocalConnectorInfo, SecretMeta } from "../bridge/types";
import { LOCAL_PRESETS, type ConnectorIsolation, envVarAllowed, isolationConfines, joinCommandLine, localId, localProblem, networkHint, presetArgv, splitCommandLine } from "../lib/localConnectors";

interface FormState {
  id: string;
  name: string;
  command: string;
  folder: string;
  env: { var: string; key: string }[];
  network: boolean;
  preset: string;
}

const EMPTY_FORM: FormState = { id: "", name: "", command: "", folder: "", env: [], network: true, preset: "" };

/**
 * The Local connectors card.
 * @param enabled whether the Connections switch is on (local connectors start only then).
 * @param keys key names from Settings › Keys.
 */
export function LocalConnectors({ enabled, keys }: { enabled: boolean; keys: SecretMeta[] }) {
  const bridge = useBridge();
  const [items, setItems] = useState<LocalConnectorInfo[]>([]);
  const [isolation, setIsolation] = useState<ConnectorIsolation>("none");
  const [platform, setPlatform] = useState("");
  const [form, setForm] = useState<FormState | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [results, setResults] = useState<Record<string, { ok: boolean; text: string }>>({});
  // NTI-37: "Add to NEXUS" link reader; its draft only pre-fills the form below (Save still asks natively).
  const [linkOpen, setLinkOpen] = useState(false);
  // NTI-96: a link the OS opened the app with is taken once and shown in the review card.
  const pendingLink = useApp((s) => s.pendingLink);
  const [initialLink, setInitialLink] = useState<string | undefined>(undefined);
  useEffect(() => {
    if (!pendingLink) return;
    setInitialLink(pendingLink);
    setLinkOpen(true);
    setState({ pendingLink: null });
  }, [pendingLink]);

  const reload = async () => {
    const r = await bridge.localMcp.list();
    if (r.ok) {
      setItems(r.items);
      setIsolation(r.isolation);
    }
  };
  useEffect(() => {
    void reload();
    void bridge.app.info().then((i) => setPlatform(i.platform ?? ""));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled]);

  const argv = useMemo(() => (form ? splitCommandLine(form.command) : null), [form]);
  const problem = form ? (argv === null ? "A quote is not closed." : localProblem(argv)) : null;
  const envProblem = form?.env.find((e) => !envVarAllowed(e.var) || !e.key) ? "Each key row needs an allowed variable name (like GITHUB_TOKEN) and a key." : null;

  const pickPreset = (id: string) => {
    const p = LOCAL_PRESETS.find((x) => x.id === id);
    if (!p || !form) return;
    const name = form.name || p.name;
    setForm({ ...form, preset: id, name, command: joinCommandLine(presetArgv(p, form.folder || "{folder}", platform)), env: p.keys ? [...p.keys] : [], network: p.network });
  };

  const save = async () => {
    if (!form || !argv || problem || envProblem) return;
    const folder = form.folder.trim();
    const filled = argv.map((a) => (a === "{folder}" ? folder : a));
    if (argv.includes("{folder}") && !folder) {
      toast("danger", "Pick a folder", "This connector needs a folder to work in.");
      return;
    }
    const draft: LocalConnectorDraft = {
      id: form.id || localId(form.name, items.map((i) => i.id)),
      name: form.name.trim(),
      argv: filled,
      env: form.env,
      folders: folder ? [folder] : [],
      network: form.network,
    };
    setBusy("save");
    const r = await bridge.localMcp.save(draft);
    setBusy(null);
    if (!r.ok) {
      if (r.code !== "E_DECLINED") toast("danger", "Not saved", r.error);
      return;
    }
    toast("ok", `${draft.name} saved`, enabled ? "Press Check tools to start it." : "Switch Connections on to start it.");
    setForm(null);
    await reload();
  };

  const check = async (c: LocalConnectorInfo) => {
    setBusy(`check:${c.id}`);
    const r = await bridge.mcp.tools(c.id);
    setBusy(null);
    setResults((x) => ({ ...x, [c.id]: r.ok ? { ok: true, text: `Connector works: ${r.tools.length} tool${r.tools.length === 1 ? "" : "s"} (${r.tools.slice(0, 6).map((t) => t.name).join(", ")}${r.tools.length > 6 ? ", ..." : ""}).` } : { ok: false, text: r.error } }));
    await reload();
  };

  const edit = (c: LocalConnectorInfo) =>
    setForm({ id: c.id, name: c.name, command: joinCommandLine(c.argv), folder: c.folders[0] ?? "", env: c.env, network: c.network, preset: "" });

  return (
    <Card
      title="Local connectors"
      subtitle="MCP servers that run on this computer, like the npx and uvx servers Claude Desktop, LM Studio and AnythingLLM use. You approve the exact command line, and every tool call."
      actions={
        <>
          <Button size="sm" variant="ghost" icon="link" onClick={() => setLinkOpen(true)}>
            Add from link
          </Button>
          <Button size="sm" icon="plus" onClick={() => setForm({ ...EMPTY_FORM })}>
            Add local connector
          </Button>
        </>
      }
    >
      <div className="stack small">
        {linkOpen ? (
          <AddFromLink
            key={initialLink ?? "manual"}
            initialLink={initialLink}
            onClose={() => (setLinkOpen(false), setInitialLink(undefined))}
            onDraft={(d) => {
              setLinkOpen(false);
              setForm({ id: localId(d.name, items.map((i) => i.id)), name: d.name, command: joinCommandLine(d.argv), folder: "", env: d.env, network: d.network, preset: "" });
            }}
          />
        ) : null}
        {isolation === "bubblewrap" ? (
          <Callout tone="info" title="Isolated with bubblewrap">
            Each program sees the system read-only, and of your home folder only the program folders on your PATH (for example ~/.cargo). It can change only its own folder and the folder you share.
          </Callout>
        ) : isolation === "seatbelt" ? (
          <Callout tone="info" title="Isolated with the macOS sandbox">
            Each program can read nothing in your home folder but the program folders on your PATH (for example ~/.cargo), and can change only its own folder and the folder you share. The network is open only when you allow it.
          </Callout>
        ) : isolation === "windows-low-integrity" ? (
          <Callout tone="warn" title="Low-integrity isolation on Windows (test mode)">
            Each program can change files only in its own folder, and it stops with everything it started, with process and memory caps. It can still read your files, including a shared folder, and use the network. Batch files (.cmd, .bat) are not started; npx runs through node.exe.
          </Callout>
        ) : isolation === "windows-job" ? (
          <Callout tone="warn" title="Limited isolation on Windows">
            Each program and everything it starts stop together, with process and memory caps, but it can still read and change your files. Add only servers you trust.
          </Callout>
        ) : (
          <Callout tone="warn" title="No isolation on this computer">
            Local connectors run like any program you start yourself and can read your files. Add only servers you trust.{platform.startsWith("linux") ? " Install bubblewrap (bwrap) to isolate them." : ""}
          </Callout>
        )}
        {items.length === 0 && !form ? <p className="muted">No local connectors yet. Add one from the presets or type a command line.</p> : null}
        {items.map((c) => {
          const res = results[c.id];
          return (
            <div className="local-connector-row" key={c.id}>
              <span>
                <strong>{c.name}</strong> <Badge tone={c.running ? "ok" : "neutral"}>{c.running ? "running" : "stopped"}</Badge>
                <br />
                <code className="small">{joinCommandLine(c.argv)}</code>
                {c.env.length ? <span className="muted small"> · keys {c.env.map((e) => e.key).join(", ")}</span> : null}
                {c.folders.length ? <span className="muted small"> · folder {c.folders.join(", ")}</span> : null}
                {!c.network ? <span className="muted small"> · {isolationConfines(isolation) ? "network off" : "network not blocked here"}</span> : null}
                {res ? (
                  <>
                    <br />
                    <span className={res.ok ? "small" : "small danger-text"}>{res.text}</span>
                  </>
                ) : null}
              </span>
              <span className="row">
                <Button size="sm" busy={busy === `check:${c.id}`} disabled={!enabled} onClick={() => void check(c)}>
                  Check tools
                </Button>
                {c.running ? (
                  <Button size="sm" variant="ghost" onClick={() => void bridge.localMcp.stop(c.id).then(reload)}>
                    Stop
                  </Button>
                ) : null}
                <Button size="sm" variant="ghost" onClick={() => edit(c)}>
                  Edit
                </Button>
                <Button size="sm" variant="ghost" onClick={() => void bridge.localMcp.remove(c.id).then(reload)}>
                  Remove
                </Button>
              </span>
            </div>
          );
        })}
        {form ? (
          <div className="stack small">
            <div className="grid cols-2">
              <Field label="Preset" htmlFor="local-preset" hint={LOCAL_PRESETS.find((p) => p.id === form.preset)?.note ?? "Pinned versions; you can edit the command line after picking."}>
                <Select
                  id="local-preset"
                  value={form.preset}
                  onChange={(e) => pickPreset(e.target.value)}
                  options={[{ value: "", label: "Type my own command line" }, ...LOCAL_PRESETS.map((p) => ({ value: p.id, label: `${p.name} (${p.licence})` }))]}
                />
              </Field>
              <Field label="Name" htmlFor="local-name">
                <Input id="local-name" value={form.name} maxLength={80} onChange={(e) => setForm({ ...form, name: e.target.value })} />
              </Field>
            </div>
            <Field label="Command line" htmlFor="local-cmd" hint="Started directly, never through a shell: no pipes, $VARIABLES or ~. Quote parts with spaces.">
              <Input id="local-cmd" value={form.command} spellCheck={false} maxLength={4000} onChange={(e) => setForm({ ...form, command: e.target.value })} />
            </Field>
            {argv && argv.length ? (
              <div className="row small" style={{ flexWrap: "wrap" }} aria-label="Arguments">
                {argv.map((a, i) => (
                  <code key={i} className="chip">
                    {a === "{folder}" ? form.folder || "{folder}" : a}
                  </code>
                ))}
              </div>
            ) : null}
            <Field label="Shared folder" htmlFor="local-folder" hint="Optional. A full path the program may read and change; {folder} in the command line is replaced by it.">
              <PathPicker
                id="local-folder"
                folder
                value={form.folder}
                suggestions={items.flatMap((c) => c.folders.map((f) => ({ value: f, label: `${c.name} — ${f}` })))}
                suggestionsLabel="Known shared folder"
                onChange={(v) => setForm({ ...form, folder: v.slice(0, 512) })}
              />
            </Field>
            {form.env.map((e, i) => (
              <div className="grid cols-2" key={i}>
                <Field label="Variable" htmlFor={`local-var-${i}`}>
                  <Input id={`local-var-${i}`} value={e.var} maxLength={64} onChange={(ev) => setForm({ ...form, env: form.env.map((x, j) => (j === i ? { ...x, var: ev.target.value.toUpperCase() } : x)) })} />
                </Field>
                <Field label="Key" htmlFor={`local-key-${i}`}>
                  <span className="row">
                    <Select
                      id={`local-key-${i}`}
                      value={e.key}
                      onChange={(ev) => setForm({ ...form, env: form.env.map((x, j) => (j === i ? { ...x, key: ev.target.value } : x)) })}
                      options={[{ value: "", label: "Pick a key" }, ...(keys.some((k) => k.name === e.key) || !e.key ? [] : [{ value: e.key, label: `${e.key} (not stored yet)` }]), ...keys.map((k) => ({ value: k.name, label: k.name }))]}
                    />
                    <Button size="sm" variant="ghost" icon="x" label="Remove key" onClick={() => setForm({ ...form, env: form.env.filter((_, j) => j !== i) })} />
                  </span>
                </Field>
              </div>
            ))}
            <div className="row">
              <Button size="sm" variant="ghost" icon="plus" disabled={form.env.length >= 8} onClick={() => setForm({ ...form, env: [...form.env, { var: "", key: "" }] })}>
                Hand over a key
              </Button>
              <Switch label="Network" checked={form.network} onChange={(v) => setForm({ ...form, network: v })} />
              <span className="muted small">{networkHint(form.network, isolation)}</span>
            </div>
            {problem && form.command ? <p className="small danger-text">{problem}</p> : null}
            {envProblem ? <p className="small danger-text">{envProblem}</p> : null}
            <div className="row">
              <Button variant="primary" icon="check" busy={busy === "save"} disabled={!form.name.trim() || !!problem || !!envProblem} onClick={() => void save()}>
                Save…
              </Button>
              <Button variant="ghost" onClick={() => setForm(null)}>
                Cancel
              </Button>
            </div>
          </div>
        ) : null}
      </div>
    </Card>
  );
}
