/**
 * File: claude-ui/src/components/WorkspacePanel.tsx
 * Purpose: The chat Workspace panel (desktop plan P22/P51, phase 7), opened from the Chat toolbar: attach a
 *          folder, browse and search its text files, add a file to the message, and propose an edit that is
 *          shown as a diff and saved only after the shell's own confirmation.
 * Inputs: bridge.workspace.* answers (file names and text from the person's folder, untrusted), the folder path
 *         and edits the person types.
 * Outputs: text handed to the Chat composer through `onInsert`; saved files through bridge.workspace.apply.
 * Security:
 *  - The panel only asks; the shell decides. Attaching and saving each need a native confirmation, the shell
 *    keeps paths inside the folder and never opens files that usually hold keys (claude-rust core/src/workspace.rs).
 *  - File text and diffs are shown as plain text (CodeBlock / <pre>), never as HTML or Markdown (CWE-79).
 *  - A save passes the SHA-256 of the version the diff was made from; the shell refuses it when the file changed
 *    since (CWE-367), so an edit is never applied to a version the person did not review.
 *  - Text added to a message is fenced with a fence longer than any backtick run inside it, so a file cannot
 *    end the code block early and change how the rest of the message reads (CWE-74).
 * Dependencies: React; components/ui; the bridge types.
 */

import { useEffect, useState } from "react";
import { Badge, Button, Callout, CodeBlock, EmptyState, Field, Input, ScrollArea, Tabs, TextArea, fmtBytes } from "./ui";
import { PathPicker } from "./PathPicker";
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";
import type { WorkspaceDiff, WorkspaceFile, WorkspaceHit, WorkspaceInfo } from "../bridge/types";

/** Wraps file text in a Markdown code fence that the text itself cannot close. */
export function fenceFile(path: string, text: string): string {
  const longest = Math.max(2, ...Array.from(text.matchAll(/`+/g), (m) => m[0].length));
  const fence = "`".repeat(longest + 1);
  // SECURITY: the path is reduced to safe characters so it cannot break out of the info string (CWE-74).
  const label = path.replace(/[^\w./-]/g, "_");
  return `${label}:\n${fence}\n${text}${text.endsWith("\n") ? "" : "\n"}${fence}\n`;
}

type Tab = "files" | "search" | "edit";

export function WorkspacePanel({ onInsert }: { onInsert: (text: string) => void }) {
  const bridge = useBridge();
  const [list, setList] = useState<WorkspaceInfo[]>([]);
  const [active, setActive] = useState<string | null>(null);
  const [folder, setFolder] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("files");
  const [files, setFiles] = useState<{ files: WorkspaceFile[]; truncated: boolean } | null>(null);
  const [filter, setFilter] = useState("");
  const [query, setQuery] = useState("");
  const [hits, setHits] = useState<{ hits: WorkspaceHit[]; truncated: boolean } | null>(null);
  const [open, setOpen] = useState<{ path: string; text: string; sha256: string } | null>(null);
  const [editPath, setEditPath] = useState("");
  const [editText, setEditText] = useState("");
  const [diff, setDiff] = useState<WorkspaceDiff | null>(null);

  const refresh = async () => {
    const r = await bridge.workspace.list();
    if (r.ok) {
      setList(r.workspaces);
      setActive((cur) => (cur && r.workspaces.some((w) => w.id === cur) ? cur : r.workspaces[0]?.id ?? null));
    }
  };
  useEffect(() => {
    void refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => {
    setFiles(null);
    setHits(null);
    setOpen(null);
    setDiff(null);
    if (!active) return;
    void bridge.workspace.files(active).then((r) => (r.ok ? setFiles(r) : setError(r.error)));
  }, [active, bridge]);

  const attach = async () => {
    setBusy(true);
    setError(null);
    // SECURITY: the shell shows the canonical folder in a native dialog; nothing is attached without a yes.
    const r = await bridge.workspace.attach(folder.trim());
    setBusy(false);
    if (r.ok) {
      setFolder("");
      await refresh();
      setActive(r.workspace.id);
      toast("ok", `Attached ${r.workspace.name}`);
    } else if (!r.declined) setError(r.error);
  };

  const readFile = async (path: string) => {
    if (!active) return;
    const r = await bridge.workspace.read(active, path);
    if (r.ok) setOpen({ path: r.path, text: r.text, sha256: r.sha256 });
    else toast("danger", r.error);
  };

  const search = async () => {
    if (!active) return;
    const r = await bridge.workspace.search(active, query);
    if (r.ok) setHits(r);
    else toast("danger", r.error);
  };

  const startEdit = (path: string, text: string) => {
    setEditPath(path);
    setEditText(text);
    setDiff(null);
    setTab("edit");
  };

  const showDiff = async () => {
    if (!active) return;
    const r = await bridge.workspace.diff(active, editPath.trim(), editText);
    if (r.ok) setDiff(r);
    else toast("danger", r.error);
  };

  const save = async () => {
    if (!active || !diff) return;
    setBusy(true);
    // SECURITY: expectedSha256 binds the save to the version the diff was made from (CWE-367).
    const r = await bridge.workspace.apply(active, diff.path, editText, diff.sha256);
    setBusy(false);
    if (r.ok) {
      toast("ok", r.unchanged ? "Nothing changed" : `Saved ${diff.path}`);
      setDiff(null);
      void bridge.workspace.files(active).then((f) => (f.ok ? setFiles(f) : undefined));
    } else if (!r.declined) toast("danger", r.error);
  };

  const ws = list.find((w) => w.id === active) ?? null;
  const shownFiles = files?.files.filter((f) => f.path.toLowerCase().includes(filter.toLowerCase())) ?? [];

  return (
    <div className="stack">
      <Field label="Attach a folder" htmlFor="ws-folder" hint="The full path of a project folder. The app asks you before the chat may read it.">
        <div className="row" style={{ alignItems: "flex-start" }}>
          <div style={{ flex: 1 }}>
            <PathPicker
              id="ws-folder"
              folder
              value={folder}
              placeholder="/home/you/projects/my-app"
              suggestions={list.map((w) => ({ value: w.path, label: `${w.name} — ${w.path}` }))}
              suggestionsLabel="Attached folder"
              onChange={setFolder}
            />
          </div>
          <Button icon="folder" busy={busy} disabled={!folder.trim()} onClick={() => void attach()}>
            Attach
          </Button>
        </div>
      </Field>
      {error ? <Callout tone="warn">{error}</Callout> : null}
      {list.length === 0 ? (
        <EmptyState icon="folder" title="No folder attached">
          Attach a folder to add its files to a message and to review and save edits. Files that usually hold keys (.env, .git, .ssh, *.pem) are never opened.
        </EmptyState>
      ) : (
        <>
          <div className="row" role="group" aria-label="Attached folders">
            {list.map((w) => (
              <Button key={w.id} size="sm" aria-pressed={w.id === active} variant={w.id === active ? "primary" : "default"} icon="folder" onClick={() => setActive(w.id)}>
                {w.name}
              </Button>
            ))}
            {ws ? (
              <Button
                size="sm"
                variant="ghost"
                icon="x"
                label={`Remove ${ws.name}`}
                onClick={() =>
                  void bridge.workspace.detach(ws.id).then(() => {
                    toast("ok", `Removed ${ws.name}`);
                    void refresh();
                  })
                }
              />
            ) : null}
          </div>
          {ws ? <div className="muted small">{ws.path}</div> : null}
          <Tabs
            label="Workspace"
            value={tab}
            onChange={setTab}
            tabs={[
              { value: "files", label: "Files", count: files?.files.length },
              { value: "search", label: "Search" },
              { value: "edit", label: "Edit" },
            ]}
          />
          {tab === "files" ? (
            <>
              <Input aria-label="Filter files" placeholder="Filter by name" value={filter} onChange={(e) => setFilter(e.target.value)} />
              {files?.truncated ? <Callout tone="info">Only the first 5,000 files are listed.</Callout> : null}
              <ScrollArea label="Files" className="ws-files">
                <ul className="plain-list">
                  {shownFiles.slice(0, 500).map((f) => (
                    <li key={f.path}>
                      <button type="button" className="link-button" onClick={() => void readFile(f.path)}>
                        {f.path}
                      </button>{" "}
                      <span className="muted small">{fmtBytes(f.bytes)}</span>
                    </li>
                  ))}
                </ul>
              </ScrollArea>
            </>
          ) : null}
          {tab === "search" ? (
            <>
              <div className="row">
                <Input aria-label="Search text" placeholder="Text to find (plain text, not a pattern)" value={query} maxLength={200} onChange={(e) => setQuery(e.target.value)} onKeyDown={(e) => (e.key === "Enter" ? void search() : undefined)} />
                <Button icon="search" disabled={!query.trim()} onClick={() => void search()}>
                  Search
                </Button>
              </div>
              {hits ? (
                <ScrollArea label="Search results" className="ws-files">
                  {hits.hits.length === 0 ? <div className="muted">No matches.</div> : null}
                  <ul className="plain-list">
                    {hits.hits.map((h) => (
                      <li key={`${h.path}:${h.line}`}>
                        <button type="button" className="link-button" onClick={() => void readFile(h.path)}>
                          {h.path}:{h.line}
                        </button>{" "}
                        <code>{h.text}</code>
                      </li>
                    ))}
                  </ul>
                  {hits.truncated ? <div className="muted small">More matches were not shown.</div> : null}
                </ScrollArea>
              ) : null}
            </>
          ) : null}
          {tab === "edit" ? (
            <>
              <Field label="File" htmlFor="ws-edit-path" hint="A path inside the folder; a new name creates a file.">
                <Input id="ws-edit-path" value={editPath} spellCheck={false} onChange={(e) => (setEditPath(e.target.value), setDiff(null))} />
              </Field>
              <Field label="New text" htmlFor="ws-edit-text" hint="Paste or write the whole new file, for example from a reply.">
                <TextArea id="ws-edit-text" rows={10} spellCheck={false} value={editText} onChange={(e) => (setEditText(e.target.value), setDiff(null))} />
              </Field>
              <div className="row">
                <Button icon="eye" disabled={!editPath.trim()} onClick={() => void showDiff()}>
                  Show change
                </Button>
                <Button variant="primary" icon="check" busy={busy} disabled={!diff || (diff.added === 0 && diff.removed === 0 && !diff.isNew)} onClick={() => void save()}>
                  Save…
                </Button>
              </div>
              {diff ? (
                <>
                  <div className="row">
                    {diff.isNew ? <Badge tone="info">New file</Badge> : null}
                    <Badge tone="ok">+{diff.added}</Badge>
                    <Badge tone="danger">-{diff.removed}</Badge>
                  </div>
                  {diff.diff ? <CodeBlock code={diff.diff} label="Change" /> : <div className="muted">No change.</div>}
                </>
              ) : null}
            </>
          ) : null}
          {open ? (
            <div className="stack">
              <div className="row">
                <strong>{open.path}</strong>
                <span style={{ flex: 1 }} />
                <Button size="sm" icon="plus" onClick={() => onInsert(fenceFile(open.path, open.text))}>
                  Add to message
                </Button>
                <Button size="sm" icon="edit" onClick={() => startEdit(open.path, open.text)}>
                  Edit
                </Button>
              </div>
              <CodeBlock code={open.text} label={open.path} />
            </div>
          ) : null}
        </>
      )}
    </div>
  );
}
