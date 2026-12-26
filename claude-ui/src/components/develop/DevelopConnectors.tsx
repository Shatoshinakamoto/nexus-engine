/**
 * File: claude-ui/src/components/develop/DevelopConnectors.tsx
 * Purpose: Develop's connectors (owner request 2026-12-06, plans DEV-25..DEV-27), the counterpart of Claude
 *          desktop's connectors menu and "Add from GitHub":
 *          - useConnections: the saved Connections, whether they are on, and the models each chat connection
 *            serves (asked once per session with connections.test), for the model picker;
 *          - ConnectorsMenu: the composer's menu with Web search, Research, GitHub files, the Develop board and the
 *            Connections status;
 *          - GithubRepos: the project page's card that links repositories (person-only board field `repos`);
 *          - GithubPicker: browse a linked repository's files and add some to the next message.
 * Inputs: bridge connections.list/test, github.repo/tree/file; the board's project.
 * Outputs: callbacks (toggle web/research, add files); projectUpdate for repos (as the person).
 * Security: display only; every request is decided and checked by the shell (Connections switch, fixed GitHub
 *           host, key handling; see github_bridge.rs / web_bridge.rs / remote_chat_bridge.rs). File text is added
 *           as fenced data (lib/develop fileBlock). Repository names are pre-checked here with the same pattern
 *           as the shell for a clear message (CWE-20).
 *           Each connector says where its tools run; the chat's limit on that is enforced by the shell (tool_place.rs).
 * Attribution: Claude desktop connectors menu and "Add from GitHub" (Anthropic). Ideas only; see CREDITS.md.
 */

import { useEffect, useMemo, useState } from "react";
import type { ConnectionInfo } from "../../bridge/types";
import type { DevProject } from "../../bridge/develop-types";
import { useBridge } from "../../lib/bridge-context";
import { navigate, toast, useAsync } from "../../lib/store";
import { normalizeRepo, remoteModelId, repoHostLabel, type ConnectorTools } from "../../lib/develop";
import { PLACE_LIMITS, placeAllowed, placeBadge, toolPlace, type PlaceLimit } from "../../lib/toolPlaces";
import { Badge, Button, Callout, Card, Input, Select, Switch } from "../ui";
import { Icon } from "../Icon";

/** Most files added from GitHub to one message, and most bytes of one file. */
export const MAX_GITHUB_FILES = 4;

/** Models per connection, asked once per session (connections.test contacts the service). */
const modelCache = new Map<string, string[]>();

/** The saved Connections and the models of each chat connection (Develop's model picker). */
export function useConnections(): { enabled: boolean; items: ConnectionInfo[]; remote: { value: string; label: string }[]; hasSearch: boolean; isolation: string; loading: boolean } {
  const bridge = useBridge();
  const r = useAsync(async () => {
    const l = await bridge.connections.list();
    if (!l.ok) return { ok: false as const, error: l.error };
    const remote: { value: string; label: string }[] = [];
    if (l.enabled) {
      for (const c of l.items.filter((x) => x.kind === "openai" || x.kind === "p2p-ai" || x.kind === "local")) {
        let models = modelCache.get(c.id);
        if (!models) {
          const t = await bridge.connections.test(c.id);
          models = t.ok ? t.models.slice(0, 50) : [];
          modelCache.set(c.id, models);
        }
        for (const m of models) remote.push({ value: remoteModelId(c.id, m), label: `${m} · ${c.name}` });
      }
    }
    // Local connectors (plan DEV-36) join the connector switches as kind "mcp"; their `stdio-` ids route to the
    // shell's local runner, and baseUrl only names the program for display (it is never contacted).
    const local = await bridge.localMcp.list();
    const locals: ConnectionInfo[] = local.ok ? local.items.map((c) => ({ id: c.id, name: c.name, kind: "mcp" as const, baseUrl: `local:${c.argv[0] ?? ""}`, secret: null })) : [];
    return { ok: true as const, data: { enabled: l.enabled, items: [...l.items, ...locals], remote, isolation: local.ok ? local.isolation : "none" } };
  }, []);
  const d = r.data;
  return {
    enabled: d?.enabled ?? false,
    items: d?.items ?? [],
    remote: d?.remote ?? [],
    hasSearch: (d?.items ?? []).some((c) => c.kind === "searxng" || c.kind === "brave"),
    isolation: d?.isolation ?? "none",
    loading: r.loading,
  };
}

/** Tools per connector, asked once per session (tools/list contacts the service); cleared by a failed call. */
const toolCache = new Map<string, ConnectorTools["tools"]>();

/**
 * The tools of the connectors switched on for a chat. Connectors that fail to list (for example, not signed in)
 * are left out and named in `failed`, so the chat can say why. Connectors outside the chat's limit are left out too, so
 * the model never sees their tools; the shell gets the limit and refuses them itself.
 */
export function useConnectorTools(conns: ReturnType<typeof useConnections>, on: string[], limit: PlaceLimit): { connectors: ConnectorTools[]; failed: { name: string; error: string }[] } {
  const bridge = useBridge();
  const [state, setState] = useState<{ connectors: ConnectorTools[]; failed: { name: string; error: string }[] }>({ connectors: [], failed: [] });
  const key = on.join(",");
  useEffect(() => {
    let live = true;
    void (async () => {
      const connectors: ConnectorTools[] = [];
      const failed: { name: string; error: string }[] = [];
      if (conns.enabled) {
        for (const c of conns.items.filter((x) => x.kind === "mcp" && on.includes(x.id) && placeAllowed(limit, toolPlace(x.id, conns.isolation)))) {
          let tools = toolCache.get(c.id);
          if (!tools) {
            const r = await bridge.mcp.tools(c.id, limit);
            if (!r.ok) {
              failed.push({ name: c.name, error: r.error });
              continue;
            }
            tools = r.tools.map((t) => ({ name: t.name, description: t.description, readOnly: t.readOnly }));
            toolCache.set(c.id, tools);
          }
          connectors.push({ id: c.id, name: c.name, tools });
        }
      }
      if (live) setState({ connectors, failed });
    })();
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, limit, conns.enabled, conns.items, conns.isolation]);
  return state;
}

/** Forgets a connector's cached tools (after a sign-in change or a failed call). */
export function forgetConnectorTools(id: string): void {
  toolCache.delete(id);
}

export interface ConnectorsMenuProps {
  web: boolean;
  research: boolean;
  setWeb: (v: boolean) => void;
  setResearch: (v: boolean) => void;
  openGithub: () => void;
  repos: string[];
  conns: ReturnType<typeof useConnections>;
  /** Connector ids switched on for this chat, and the switch. */
  mcpOn: string[];
  setMcp: (id: string, on: boolean) => void;
  /** Where this chat's tools may run, and the choice. */
  limit: PlaceLimit;
  setLimit: (v: PlaceLimit) => void;
  /** Connectors that could not list their tools. */
  mcpFailed: { name: string; error: string }[];
  onClose: () => void;
}

/** The composer's connectors menu (Claude desktop's "Search and tools"). */
export function ConnectorsMenu(p: ConnectorsMenuProps) {
  const chatConns = p.conns.items.filter((c) => c.kind === "openai" || c.kind === "p2p-ai" || c.kind === "local");
  return (
    <Card className="dev-connectors" title="Connectors" actions={<Button size="sm" variant="ghost" icon="x" label="Close connectors" onClick={p.onClose} />}>
      <div className="stack small">
        {!p.conns.enabled ? (
          <Callout tone="info" title="Connections are off">
            Web search, GitHub and models on other services need Connections switched on.{" "}
            <Button size="sm" onClick={() => navigate("connections")}>
              Open Connections
            </Button>
          </Callout>
        ) : null}
        <div className="dev-connector-row">
          <Icon name="globe" size={15} />
          <span>
            <strong>Web search</strong>
            <span className="muted"> {p.conns.hasSearch ? "searches with your search service and adds the results, with sources" : "add a SearXNG or Brave Search connection first"}</span>
          </span>
          <Switch label="Web search" checked={p.web} disabled={!p.conns.enabled || !p.conns.hasSearch} onChange={p.setWeb} />
        </div>
        <div className="dev-connector-row">
          <Icon name="search" size={15} />
          <span>
            <strong>Research</strong>
            <span className="muted"> reads the top pages too and answers as a cited report</span>
          </span>
          <Switch label="Research" checked={p.research} disabled={!p.conns.enabled || !p.conns.hasSearch} onChange={p.setResearch} />
        </div>
        <div className="dev-connector-row">
          <Icon name="book" size={15} />
          <span>
            <strong>Repositories</strong>
            <span className="muted"> {p.repos.length ? `${p.repos.length} linked repositor${p.repos.length === 1 ? "y" : "ies"}` : "link repositories on the project page"}</span>
          </span>
          <Button size="sm" disabled={!p.repos.length || !p.conns.enabled} onClick={p.openGithub}>
            Add files
          </Button>
        </div>
        {p.conns.items.some((c) => c.kind === "mcp") ? (
          <div className="dev-connector-row">
            <Icon name="shield" size={15} />
            <span>
              <strong>Where tools may run</strong>
              <span className="muted"> in this chat</span>
            </span>
            <Select title="A call to a tool outside this place is refused before anything starts." aria-label="Where tools may run" value={p.limit} onChange={(e) => p.setLimit(e.target.value as PlaceLimit)} options={PLACE_LIMITS} />
          </div>
        ) : null}
        {p.conns.items
          .filter((c) => c.kind === "mcp")
          .map((c) => {
            const fail = p.mcpFailed.find((f) => f.name === c.name);
            const place = toolPlace(c.id, p.conns.isolation);
            const badge = placeBadge(place);
            const allowed = placeAllowed(p.limit, place);
            return (
              <div className="dev-connector-row" key={c.id}>
                <Icon name="zap" size={15} />
                <span>
                  <strong>{c.name}</strong>
                  <span className="muted"> {!allowed ? "off: it runs outside the place you chose" : fail ? `not ready: ${fail.error}` : "you approve each call"}</span>{" "}
                  <Badge tone={badge.tone}>{badge.text}</Badge>
                </span>
                <Switch label={`Use ${c.name}`} checked={allowed && p.mcpOn.includes(c.id)} disabled={!p.conns.enabled || !allowed} onChange={(v) => p.setMcp(c.id, v)} />
              </div>
            );
          })}
        <div className="dev-connector-row">
          <Icon name="layers" size={15} />
          <span>
            <strong>Develop board</strong>
            <span className="muted"> always on; also served to MCP clients by nexus-develop mcp</span>
          </span>
          <Badge tone="ok">on</Badge>
        </div>
        <div className="dev-connector-row">
          <Icon name="link" size={15} />
          <span>
            <strong>Connections</strong>
            <span className="muted">
              {" "}
              {chatConns.length ? `${chatConns.length} chat service${chatConns.length === 1 ? "" : "s"}; ${p.conns.remote.length} model${p.conns.remote.length === 1 ? "" : "s"} in the model picker` : "no chat services saved"}
            </span>
          </span>
          <Button size="sm" variant="ghost" onClick={() => navigate("connections")}>
            Manage
          </Button>
        </div>
      </div>
    </Card>
  );
}

/** The project page's GitHub card: link and unlink repositories (person-only). */
export function GithubRepos({ project, act }: { project: DevProject; act: (a: "projectUpdate", p: Record<string, unknown>) => Promise<{ ok: boolean }> }) {
  const bridge = useBridge();
  const [name, setName] = useState("");
  const [err, setErr] = useState("");
  const repos = project.repos ?? [];
  const add = async () => {
    const r = normalizeRepo(name);
    if (!r) {
      setErr("Name a repository as owner/name, for example rust-lang/rust (GitHub), or host/owner/name, for example codeberg.org/forgejo/forgejo.");
      return;
    }
    // Check it exists (and that the token reaches it when private) before linking.
    const info = await bridge.github.repo(r);
    if (!info.ok) {
      setErr(info.error);
      return;
    }
    setErr("");
    const ok = await act("projectUpdate", { id: project.id, repos: [...repos, info.repo.fullName].slice(0, 16) });
    if (ok.ok) setName("");
  };
  return (
    <Card title="Repositories" subtitle="GitHub, GitLab, Codeberg, Gitea and Forgejo repositories this project's chats can read files from.">
      <div className="stack">
        {repos.length ? (
          <ul className="plain-list">
            {repos.map((r) => (
              <li key={r} className="row small dev-knowledge-row">
                <Icon name="book" size={14} />
                <code>{r}</code>
                <Badge tone="neutral">{repoHostLabel(r)}</Badge>
                <Button size="sm" variant="ghost" icon="x" label={`Unlink ${r}`} onClick={() => void act("projectUpdate", { id: project.id, repos: repos.filter((x) => x !== r) })} />
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted small">No repositories linked.</p>
        )}
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault();
            if (name.trim()) void add();
          }}
        >
          <Input aria-label="Link a GitHub repository" value={name} maxLength={200} placeholder="owner/name or codeberg.org/owner/name" onChange={(e) => setName(e.target.value)} />
          <Button size="sm" type="submit" icon="plus" disabled={!name.trim()}>
            Link
          </Button>
        </form>
        {err ? <p className="small danger-text">{err}</p> : null}
        <p className="muted small">
          Public repositories work as they are. For private ones add a read-only token under Settings › Keys: GITHUB_TOKEN, GITLAB_TOKEN, CODEBERG_TOKEN or GITEA_TOKEN. A self-hosted GitLab, Gitea or Forgejo is added under Connections as a code server first. Needs Connections on.
        </p>
      </div>
    </Card>
  );
}

/** Browse a linked repository and add files to the next message. */
export function GithubPicker({ repos, onAdd, onClose }: { repos: string[]; onAdd: (files: { name: string; text: string }[]) => void; onClose: () => void }) {
  const bridge = useBridge();
  const [repo, setRepo] = useState(repos[0] ?? "");
  const [filter, setFilter] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const tree = useAsync(async () => {
    if (!repo) return { ok: false as const, error: "No repository." };
    const t = await bridge.github.tree(repo);
    return t.ok ? { ok: true as const, data: t } : { ok: false as const, error: t.error };
  }, [repo]);
  const shown = useMemo(() => {
    const f = filter.trim().toLowerCase();
    return (tree.data?.files ?? []).filter((x) => !f || x.path.toLowerCase().includes(f)).slice(0, 200);
  }, [tree.data, filter]);
  const add = async () => {
    setBusy(true);
    const out: { name: string; text: string }[] = [];
    for (const path of picked) {
      const r = await bridge.github.file(repo, path, tree.data?.ref);
      if (r.ok) out.push({ name: `${repo}/${path}`, text: r.file.text });
      else toast("danger", `Not added: ${path}`, r.error);
    }
    setBusy(false);
    if (out.length) onAdd(out);
    onClose();
  };
  return (
    <Card className="dev-github-picker" title="Add files from a repository" actions={<Button size="sm" variant="ghost" icon="x" label="Close GitHub" onClick={onClose} />}>
      <div className="stack small">
        <div className="row">
          {repos.length > 1 ? (
            <select aria-label="Repository" className="select" value={repo} onChange={(e) => (setRepo(e.target.value), setPicked([]))}>
              {repos.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          ) : (
            <code>{repo}</code>
          )}
          {tree.data ? <Badge tone="neutral">{tree.data.ref}</Badge> : null}
          <Input aria-label="Filter files" value={filter} placeholder="Filter files" maxLength={200} onChange={(e) => setFilter(e.target.value)} />
        </div>
        {tree.error ? <Callout tone="warn">{tree.error}</Callout> : null}
        {tree.loading ? <span className="muted">Loading files…</span> : null}
        <ul className="plain-list dev-github-files" aria-label="Repository files">
          {shown.map((f) => (
            <li key={f.path}>
              <label className="row">
                <input
                  type="checkbox"
                  checked={picked.includes(f.path)}
                  disabled={!picked.includes(f.path) && picked.length >= MAX_GITHUB_FILES}
                  onChange={(e) => setPicked((cur) => (e.target.checked ? [...cur, f.path] : cur.filter((x) => x !== f.path)))}
                />
                <code>{f.path}</code>
                <span className="muted">{f.size > 1024 ? `${Math.round(f.size / 1024)} KiB` : `${f.size} B`}</span>
              </label>
            </li>
          ))}
        </ul>
        {tree.data?.truncated ? <span className="muted">The list was cut; use the filter.</span> : null}
        <div className="row">
          <Button variant="primary" icon="plus" busy={busy} disabled={!picked.length} onClick={() => void add()}>
            {`Add ${picked.length || ""} file${picked.length === 1 ? "" : "s"}`.replace("  ", " ")}
          </Button>
          <span className="muted">{`Up to ${MAX_GITHUB_FILES} files, 512 KiB each.`}</span>
        </div>
      </div>
    </Card>
  );
}
