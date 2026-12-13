/**
 * File: claude-ui/src/views/Connections.tsx
 * Purpose: Connections (desktop plan P26 and P27, phase 8): add P2P-AI gateways and OpenAI-compatible providers,
 *          each with an https address and a key from Settings › Keys, switch Connections on, and test one with its
 *          `/v1/models`; and the P2P-AI node helper, which shows the commands that let a P2P-AI node use this
 *          computer's NEXUS proxy as its model backend.
 * Inputs: bridge.connections.* answers, the key names from bridge.secrets.list (never values), the proxy's
 *         `/nexus/p2p/profile` handshake, and what the person types (untrusted).
 * Outputs: requests to the shell; copy-only command text.
 * Security:
 *  - The shell owns the list (a vault slot this page cannot write), checks every address (https, no credentials,
 *    not this computer) and asks in a native dialog before a key may go to a new address (CWE-522, CWE-862).
 *  - Testing is refused until the person switches Connections on in a native dialog (privacy switch, NIST AC-3).
 *  - The node helper never changes how the proxy listens: it only shows commands to copy, the proxy keeps its
 *    loopback-only default, and the profile it describes needs a token file (crates/nexus-p2p-profile; NIST SC-7).
 *    Paths typed into it are shell-quoted (CWE-78). No token is generated or shown here.
 *  - The join file helper (`P27` extension, 2026-11-26) parses a pasted `.p2pjoin` document entirely offline,
 *    with the same rules as the node's own parser (shared/p2p-join.ts <-> crates/nexus-p2p-profile node_core,
 *    lockstepped by parity fixtures): no fetch of the attach URL, no network call, and the enrollment token
 *    is never displayed, only its shape.
 * Dependencies: React; components/ui; shared/playground (shellQuote).
 */

import { useEffect, useMemo, useState } from "react";
import { Badge, Button, Callout, Card, CodeBlock, EmptyState, Field, Input, Page, Select, Switch, TableWrap, TextArea } from "../components/ui";
import { useBridge } from "../lib/bridge-context";
import { setState, toast, useApp } from "../lib/store";
import { shellQuote } from "../shared/playground";
import { describeP2pJoin, parseP2pJoin, p2pJoinErrorText } from "../shared/p2p-join";
import { t } from "../strings/en";
import type { ConnectionInfo, SecretMeta } from "../bridge/types";
import { ProviderCatalog } from "../components/ProviderCatalog";
import { ConnectorCatalog } from "../components/ConnectorCatalog";
import { LocalConnectors } from "../components/LocalConnectors";

/** A connection id from a display name: lowercase letters, digits and dashes, 1 to 32 characters. */
export function connectionId(name: string, taken: readonly string[]): string {
  const base = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 28) || "connection";
  let id = base;
  for (let n = 2; taken.includes(id); n++) id = `${base}-${n}`.slice(0, 32);
  return id;
}

/**
 * The node helper's commands (P27).
 * @param port the proxy port from Settings. @param tokenFile where the person keeps the token file.
 * Security: the token is made on the person's own machine by the command (never by this page) into a file
 * readable only by its owner (umask 077, CWE-276); the path is shell-quoted (CWE-78).
 */
export function nodeHelperCommands(port: number, tokenFile: string): { token: string; serve: string; check: string } {
  const f = shellQuote(tokenFile.trim() || "~/.config/nexus/p2p-token");
  // `~` does not expand inside quotes, so a leading ~/ is written as "$HOME"/ outside them.
  const path = f.startsWith("'~/") ? `"$HOME"/'${f.slice(3)}` : f;
  return {
    token: `umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n' > ${path}`,
    serve: `nexus-proxy --profile p2p-ai --p2p-token-file ${path} --port ${port}`,
    check: `curl -s -H "Authorization: Bearer $(cat ${path})" http://127.0.0.1:${port}/nexus/p2p/profile`,
  };
}

/** Badge text per kind (search kinds feed Develop's web search, plan DEV-26). */
const KIND_BADGE: Record<ConnectionInfo["kind"], string> = {
  "p2p-ai": "P2P-AI",
  openai: "OpenAI-compatible",
  local: "Local model server",
  searxng: "Web search (SearXNG)",
  brave: "Web search (Brave)",
  mcp: "Connector (MCP)",
  gitlab: "Code server (GitLab)",
  gitea: "Code server (Gitea/Forgejo)",
};

/** True when the address may be saved for that kind: https always; plain http only for local model servers. */
export function addressAllowed(kind: ConnectionInfo["kind"], url: string): boolean {
  return url.startsWith("https://") || (kind === "local" && url.startsWith("http://"));
}

const EMPTY: ConnectionInfo = { id: "", name: "", kind: "p2p-ai", baseUrl: "https://", secret: null };

export function ConnectionsView() {
  const bridge = useBridge();
  const proxyPort = useApp((s) => s.config?.services.proxy.port ?? 11435);
  const [enabled, setEnabled] = useState(false);
  const [items, setItems] = useState<ConnectionInfo[]>([]);
  const [keys, setKeys] = useState<SecretMeta[]>([]);
  const [draft, setDraft] = useState<ConnectionInfo | null>(null);
  const [catalogOpen, setCatalogOpen] = useState(false);
  // NTI-125: true once the list and key names were read, so a prefill sees the saved keys.
  const [loaded, setLoaded] = useState(false);
  // NTI-125: a Cloud row in Discover asked for a Connection; prefill the form once (nothing is saved here, Save
  // still asks natively and names the host the key goes to).
  const pendingConnection = useApp((s) => s.pendingConnection);
  useEffect(() => {
    if (!pendingConnection || !loaded) return;
    setState({ pendingConnection: null });
    const trimmed = (u: string) => (u.endsWith("/") ? u.slice(0, -1) : u);
    const existing = items.find((c) => trimmed(c.baseUrl) === pendingConnection.baseUrl);
    if (existing) {
      toast("info", `${existing.name} is already a connection`, pendingConnection.model ? `Pick ${pendingConnection.model} as the model in Chat.` : undefined);
      return;
    }
    const hasKey = keys.some((k) => k.name === pendingConnection.keyName);
    setDraft({ ...EMPTY, name: pendingConnection.name.slice(0, 64), kind: "openai", baseUrl: pendingConnection.baseUrl, secret: hasKey ? pendingConnection.keyName : null });
    if (!hasKey) toast("info", `Add the key ${pendingConnection.keyName}`, "Store it under Settings › Keys, then pick it in the form.");
    else if (pendingConnection.model) toast("info", "Save the connection", `Then pick ${pendingConnection.model} as the model in Chat.`);
  }, [pendingConnection, loaded, items, keys]);
  const [connectorsOpen, setConnectorsOpen] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [results, setResults] = useState<Record<string, { ok: boolean; text: string }>>({});
  const [tokenFile, setTokenFile] = useState("~/.config/nexus/p2p-token");
  const [profile, setProfile] = useState<{ ok: boolean; text: string } | null>(null);

  const load = async () => {
    const r = await bridge.connections.list();
    if (r.ok) {
      setEnabled(r.enabled);
      setItems(r.items);
    } else toast("danger", r.error);
    setKeys(await bridge.secrets.list());
    setLoaded(true);
  };
  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const toggle = async (on: boolean) => {
    // SECURITY: switching on is confirmed by the shell in a native dialog; the page only asks.
    const r = await bridge.connections.setEnabled(on);
    if (r.ok) setEnabled(r.enabled);
    else if (!r.declined) toast("danger", r.error);
  };

  const save = async () => {
    if (!draft) return;
    setBusy("save");
    const id = draft.id || connectionId(draft.name, items.map((c) => c.id));
    const r = await bridge.connections.save({ ...draft, id });
    setBusy(null);
    if (r.ok) {
      setDraft(null);
      toast("ok", `Saved ${r.connection.name}`);
      void load();
    } else if (!r.declined) toast("danger", r.error);
  };

  const test = async (c: ConnectionInfo) => {
    setBusy(c.id);
    const r = await bridge.connections.test(c.id);
    setBusy(null);
    setResults((m) => ({
      ...m,
      [c.id]: r.ok && r.server ? { ok: true, text: "Code server answered." } : r.ok && typeof r.tools === "number" ? { ok: true, text: `Connector works: ${r.tools} ${r.tools === 1 ? "tool" : "tools"}.` } : !r.ok && r.code === "E_SIGN_IN" ? { ok: false, text: "Needs sign-in: press Sign in." } : r.ok && typeof r.results === "number" ? { ok: true, text: `Search works: ${r.results} results for a test query.` } : r.ok ? { ok: true, text: r.models.length ? `${r.models.length} models: ${r.models.slice(0, 8).join(", ")}${r.models.length > 8 ? ", …" : ""}` : "Answered, with no models." } : { ok: false, text: r.error },
    }));
  };

  // SECURITY: sign-in runs in the shell (OAuth 2.1 + PKCE, system browser, native dialog first); the page only asks.
  const signIn = async (c: ConnectionInfo) => {
    setBusy(`in:${c.id}`);
    const r = await bridge.mcp.signIn(c.id);
    setBusy(null);
    if (r.ok) {
      toast("ok", `Signed in to ${c.name}`, r.note);
      setResults((m) => ({ ...m, [c.id]: { ok: true, text: "Signed in." } }));
    } else if (!r.declined) toast("danger", r.error);
  };

  const signOut = async (c: ConnectionInfo) => {
    const r = await bridge.mcp.signOut(c.id);
    if (r.ok) {
      toast("ok", r.removed ? `Signed out of ${c.name}` : `${c.name} had no sign-in`);
      setResults((m) => ({ ...m, [c.id]: { ok: false, text: "Signed out." } }));
    } else toast("danger", r.error);
  };

  const remove = async (c: ConnectionInfo) => {
    const r = await bridge.connections.remove(c.id);
    if (r.ok) {
      toast("ok", `Removed ${c.name}`);
      void load();
    } else toast("danger", r.error);
  };

  const checkProfile = async () => {
    const r = await bridge.proxy.call<{ profile?: string; profile_version?: number; features?: string[] }>("p2pProfile");
    setProfile(
      r.ok
        ? { ok: true, text: `The proxy runs the ${r.data.profile ?? "p2p-ai"} profile (version ${r.data.profile_version ?? "?"}): ${(r.data.features ?? []).join(", ")}.` }
        : { ok: false, text: r.status === 401 ? "The proxy runs the profile and wants its token; the app does not hold it, which is expected." : "The proxy does not run the P2P-AI profile (its default). Start it with the commands below on the computer that serves the node." },
    );
  };

  const cmds = nodeHelperCommands(proxyPort, tokenFile);

  return (
    <Page title="Connections" description="Other services the app may use: P2P-AI gateways, OpenAI-compatible providers, web search services and connectors (remote MCP servers).">
      <Card title="Connections switch" subtitle="Off by default. While it is off the app contacts none of the services below.">
        <Switch label="Let the app contact the services in Connections" checked={enabled} onChange={(v) => void toggle(v)} />
      </Card>

      <Card
        title="Services"
        actions={
          <div className="row">
            <Button icon="search" disabled={items.length >= 64} onClick={() => setCatalogOpen((v) => !v)} aria-expanded={catalogOpen}>
              Browse providers
            </Button>
            <Button icon="link" disabled={items.length >= 64} onClick={() => setConnectorsOpen((v) => !v)} aria-expanded={connectorsOpen}>
              Browse connectors
            </Button>
            <Button icon="plus" disabled={items.length >= 64} onClick={() => setDraft({ ...EMPTY })}>
              Add
            </Button>
          </div>
        }
      >
        {items.length === 0 ? (
          <EmptyState icon="link" title="No connections yet">
            Add a P2P-AI gateway or an OpenAI-compatible provider. Its key goes under Settings › Keys; here you only pick the key by name.
          </EmptyState>
        ) : (
          <TableWrap label="Connections">
            <table className="table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Address</th>
                  <th>Key</th>
                  <th>Last test</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {items.map((c) => (
                  <tr key={c.id}>
                    <td>
                      {c.name} <Badge tone={c.kind === "p2p-ai" || c.kind === "local" ? "accent" : c.kind === "searxng" || c.kind === "brave" ? "info" : "neutral"}>{KIND_BADGE[c.kind]}</Badge>
                    </td>
                    <td>
                      <code>{c.baseUrl}</code>
                    </td>
                    <td>{c.secret ? <code>{c.secret}</code> : <span className="muted">none</span>}</td>
                    <td>{results[c.id] ? <Badge tone={results[c.id].ok ? "ok" : "warn"}>{results[c.id].text}</Badge> : <span className="muted">not tested</span>}</td>
                    <td>
                      <div className="row">
                        <Button size="sm" icon="zap" busy={busy === c.id} disabled={!enabled} onClick={() => void test(c)}>
                          Test
                        </Button>
                        {c.kind === "mcp" ? (
                          <>
                            <Button size="sm" busy={busy === `in:${c.id}`} disabled={!enabled} onClick={() => void signIn(c)}>
                              Sign in…
                            </Button>
                            <Button size="sm" variant="ghost" onClick={() => void signOut(c)}>
                              Sign out
                            </Button>
                          </>
                        ) : null}
                        <Button size="sm" variant="ghost" icon="edit" label={`Edit ${c.name}`} onClick={() => setDraft({ ...c })} />
                        <Button size="sm" variant="ghost" icon="trash" label={`Remove ${c.name}`} onClick={() => void remove(c)} />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
        {!enabled && items.length > 0 ? <Callout tone="info">Switch Connections on to test them.</Callout> : null}
      </Card>

      {catalogOpen ? (
        <ProviderCatalog
          keyNames={keys.map((k) => k.name)}
          onPickLocal={(p) => {
            setCatalogOpen(false);
            setDraft({ ...EMPTY, name: p.name.slice(0, 64), kind: "local", baseUrl: p.baseUrl, secret: null });
          }}
          onClose={() => setCatalogOpen(false)}
          onPick={(p) => {
            setCatalogOpen(false);
            const hasKey = !!p.keyName && keys.some((k) => k.name === p.keyName);
            setDraft({ ...EMPTY, name: p.name.slice(0, 64), kind: "openai", baseUrl: p.baseUrl, secret: hasKey ? p.keyName : null });
            if (p.keyName && !hasKey) toast("info", `Add the key ${p.keyName}`, "Store it under Settings › Keys, then pick it in the form.");
          }}
        />
      ) : null}
      {connectorsOpen ? (
        <ConnectorCatalog
          keyNames={keys.map((k) => k.name)}
          onClose={() => setConnectorsOpen(false)}
          onPick={(c) => {
            if (!c.url) return;
            setConnectorsOpen(false);
            const hasKey = !!c.keyName && keys.some((k) => k.name === c.keyName);
            setDraft({ ...EMPTY, name: c.name.slice(0, 64), kind: "mcp", baseUrl: c.url, secret: hasKey ? (c.keyName ?? null) : null });
            if (c.auth === "key" && c.keyName && !hasKey) toast("info", `Add the key ${c.keyName}`, "Store it under Settings › Keys, then pick it in the form.");
            else if (c.auth === "oauth" || (c.auth === "oauth-or-key" && !hasKey)) toast("info", `Save, then press Sign in for ${c.name}`);
          }}
        />
      ) : null}
      {draft ? (
        <Card title={draft.id ? `Edit ${draft.name}` : "Add a connection"} subtitle="Saving a new address or key asks you first and names the host the key goes to.">
          <div className="grid cols-2">
            <Field label="Name" htmlFor="conn-name">
              <Input id="conn-name" value={draft.name} maxLength={64} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
            </Field>
            <Field label="Kind" htmlFor="conn-kind">
              <Select
                id="conn-kind"
                value={draft.kind}
                onChange={(e) => {
                  const kind = e.target.value as ConnectionInfo["kind"];
                  // Brave Search has one fixed address; prefill it.
                  setDraft({ ...draft, kind, baseUrl: kind === "brave" ? "https://api.search.brave.com" : draft.baseUrl });
                }}
                options={[
                  { value: "p2p-ai", label: "P2P-AI gateway" },
                  { value: "openai", label: "OpenAI-compatible provider" },
                  { value: "local", label: "Local model server (LM Studio, llama.cpp, Jan, LocalAI ...)" },
                  { value: "searxng", label: "Web search: SearXNG instance (JSON enabled)" },
                  { value: "brave", label: "Web search: Brave Search API (key required)" },
                  { value: "mcp", label: "Connector: remote MCP server (tools for Develop chats)" },
                  { value: "gitlab", label: "Code server: self-hosted GitLab (repositories for Develop)" },
                  { value: "gitea", label: "Code server: self-hosted Gitea or Forgejo (repositories for Develop)" },
                ]}
              />
            </Field>
            <Field label="Address" htmlFor="conn-url" hint={draft.kind === "local" ? "http or https on this computer or your network, for example http://127.0.0.1:1234/v1." : "https only, for example https://gateway.example.net or https://api.example.com/v1."}>
              <Input id="conn-url" value={draft.baseUrl} spellCheck={false} maxLength={512} onChange={(e) => setDraft({ ...draft, baseUrl: e.target.value })} />
            </Field>
            <Field label="Key" htmlFor="conn-key" hint="Keys are added under Settings › Keys.">
              <Select
                id="conn-key"
                value={draft.secret ?? ""}
                onChange={(e) => setDraft({ ...draft, secret: e.target.value || null })}
                options={[{ value: "", label: "No key" }, ...keys.map((k) => ({ value: k.name, label: k.name }))]}
              />
            </Field>
          </div>
          <div className="row">
            <Button variant="primary" icon="check" busy={busy === "save"} disabled={!draft.name.trim() || !addressAllowed(draft.kind, draft.baseUrl)} onClick={() => void save()}>
              Save…
            </Button>
            <Button variant="ghost" onClick={() => setDraft(null)}>
              Cancel
            </Button>
          </div>
        </Card>
      ) : null}

      <LocalConnectors enabled={enabled} keys={keys} />

      <Card title="P2P-AI node helper" subtitle="Let a P2P-AI node on your network use this computer's NEXUS proxy as its model backend.">
        <Callout tone="info">
          The app keeps the proxy on this computer only (127.0.0.1). The P2P-AI profile is a separate way of running it, with a token on every request, limits, and none of your memories or tools reachable. Run these yourself where the node can reach the proxy, and put TLS in front of it on any network you do not control.
        </Callout>
        <Field label="Token file" htmlFor="node-token" hint="Kept on the computer that runs the proxy, readable only by you.">
          <Input id="node-token" value={tokenFile} spellCheck={false} maxLength={512} onChange={(e) => setTokenFile(e.target.value)} />
        </Field>
        <CodeBlock code={`# 1. Make a token (once)\n${cmds.token}\n\n# 2. Run the proxy in the P2P-AI profile (add --host <address> only behind TLS)\n${cmds.serve}\n\n# 3. Check the handshake the node uses\n${cmds.check}`} label="Node helper commands" />
        <div className="muted small">In the node's settings, use this proxy's address as its backend and the token file's contents as its bearer token. Every flag is described in the project's docs/features/p2p-ai-profile.md.</div>
        <div className="row">
          <Button icon="refresh" onClick={() => void checkProfile()}>
            Check this app's proxy
          </Button>
          {profile ? <Badge tone={profile.ok ? "ok" : "neutral"}>{profile.text}</Badge> : null}
        </div>
      </Card>

      <JoinFileHelper />
    </Page>
  );
}

/**
 * Reads a pasted `.p2pjoin` document locally and says what it is. Everything is pure and offline:
 * the attach URL is validated, never fetched; the enrollment token is never shown, only its shape;
 * and the refusal texts match the node parser's stable error codes, so a document the app refuses is
 * one the node would refuse too (shared/p2p-join.ts, lockstepped with the Rust core by parity fixtures).
 */
export function JoinFileHelper() {
  const [joinText, setJoinText] = useState("");
  const parsed = useMemo(() => parseP2pJoin(joinText, Math.floor(Date.now() / 1000), false), [joinText]);
  const display = parsed.ok ? describeP2pJoin(parsed.doc, Math.floor(Date.now() / 1000)) : null;
  return (
    <Card title={t("connections.joinHelper.title")} subtitle={t("connections.joinHelper.subtitle")}>
      <Callout tone="info">
        Everything here happens on this computer: the file is read, not sent, and the attach address it names is checked for shape, never visited.
      </Callout>
      <Field label={t("connections.joinHelper.inputLabel")} htmlFor="p2pjoin-text">
        <TextArea
          id="p2pjoin-text"
          rows={7}
          spellCheck={false}
          placeholder={'{"version":1,"gateway_id":"…40 hex…","attach_url":"https://…","enrollment_token":"…","expires_at":…}'}
          value={joinText}
          onChange={(e) => setJoinText(e.target.value)}
        />
      </Field>
      {joinText.trim().length === 0 ? (
        <div className="muted small">Paste the contents of a .p2pjoin file to see what it says.</div>
      ) : !parsed.ok ? (
        <Callout tone="danger" title={t("connections.joinHelper.invalid")}>
          {p2pJoinErrorText(parsed.code)}
        </Callout>
      ) : (
        <div className="stack">
          <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
            <Badge tone="ok">{t("connections.joinHelper.valid")}</Badge>
            <Badge tone="neutral">{t("connections.joinHelper.expiry")}: {display?.expires_at}</Badge>
            <Badge tone={display?.has_ca_pin ? "ok" : "warn"}>{display?.has_ca_pin ? t("connections.joinHelper.caPinned") : t("connections.joinHelper.caMissing")}</Badge>
          </div>
          <KeyValuesLike
            items={[
              ["gateway_id", display?.gateway_id ?? ""],
              ["attach_url", display?.attach_url ?? ""],
              [t("connections.joinHelper.tokenShape"), display?.token_chars ?? ""],
            ]}
          />
          <div className="muted small">{t("connections.joinHelper.whereToPut")}</div>
        </div>
      )}
    </Card>
  );
}

/** Small label/value list for the join file fields (no component dependency on Settings). */
function KeyValuesLike({ items }: { items: [string, string][] }) {
  return (
    <table className="table">
      <tbody>
        {items.map(([k, v]) => (
          <tr key={k}>
            <td className="muted" style={{ width: 180 }}>
              {k}
            </td>
            <td>
              <code className="small">{v}</code>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
