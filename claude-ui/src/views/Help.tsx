/**
 * File: claude-ui/src/views/Help.tsx
 * Purpose: Help: the bundled guides and reference pages with search and links between topics, ready-made snippets
 *          for connecting other apps to the proxy (with a connection test), keyboard shortcuts, and About with
 *          versions and a redacted diagnostics bundle (plan §5.4 Help, §5.7, ideas 5 and 30).
 * Inputs: bundled Markdown (help-topics.ts), `bridge.app.info/diagnostics/openExternal`, proxy `health` and
 *         `openaiModels`, service statuses from the store.
 * Security:
 *  - Docs and model-free text render through lib/markdown.tsx as React text only (CWE-79).
 *  - Links between topics resolve inside the bundle (lib/doclinks.ts, no climbing above the repository root); a
 *    page that is not bundled opens on github.com through the shell's https allow-list (CWE-601, CWE-22).
 *  - Snippets always use 127.0.0.1 and never suggest binding services to 0.0.0.0 (NIST SC-7).
 *  - The diagnostics bundle is written by the shell with secrets, e-mail addresses, user names and private IPs
 *    masked, and without prompts or chats (CWE-532, NIST AU-9).
 * Dependencies: React, the shared component kit, lib/markdown, lib/doclinks.
 */

import { useEffect, useMemo, useRef, useState } from "react";
import { Badge, Button, Callout, Card, CodeBlock, Input, KeyValues, Page, Segmented, Tabs, fmtRelative } from "../components/ui";
import { useBridge } from "../lib/bridge-context";
import { githubUrl, resolveDocLink } from "../lib/doclinks";
import { Markdown } from "../lib/markdown";
import { navigate, toast, useApp, useAsync } from "../lib/store";
import { t } from "../strings/en";
import { SHORTCUTS } from "../layout/nav";
import { STATE_LABEL } from "../layout/Shell";
import { LINKS } from "../shared/links";
import { HELP_TOPICS, topicByPath, type HelpTopic } from "./help-topics";
import { INTERACTIVE_TUTORIALS, PLAIN_ENGLISH_SUMMARIES } from "./help-tutorials";
import { useTab } from "../lib/places";

/* ------------------------------------------------------------------ Guides */

/** Topics whose title, summary or text contain every word of the query, best title matches first. */
export function searchTopics(topics: readonly HelpTopic[], query: string): HelpTopic[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean).slice(0, 8);
  if (words.length === 0) return [...topics];
  const scored = topics
    .map((t) => {
      const title = `${t.title} ${t.summary}`.toLowerCase();
      const body = t.text.toLowerCase();
      if (!words.every((w) => title.includes(w) || body.includes(w))) return null;
      return { t, score: words.reduce((a, w) => a + (title.includes(w) ? 10 : 0) + Math.min(5, body.split(w).length - 1), 0) };
    })
    .filter((x): x is { t: HelpTopic; score: number } => x !== null)
    .sort((a, b) => b.score - a.score);
  return scored.map((x) => x.t);
}

function Guides() {
  const bridge = useBridge();
  const [q, setQ] = useState("");
  const [current, setCurrent] = useState<HelpTopic>(HELP_TOPICS[0]);
  const [readingMode, setReadingMode] = useState<"indepth" | "plain">("indepth");
  const [pendingAnchor, setPendingAnchor] = useState<string | null>(null);
  const article = useRef<HTMLElement>(null);
  // The first run of the effect below is the mount: focus must stay on the Guides tab the person just reached by arrow key.
  const mounted = useRef(false);
  const results = useMemo(() => searchTopics(HELP_TOPICS, q), [q]);
  const groups = ["Start here", "How NEXUS works", "Reference"] as const;
  const plain = PLAIN_ENGLISH_SUMMARIES[current.id];

  // After switching topics, scroll to the requested heading (or the top) and move focus for screen readers.
  useEffect(() => {
    if (!mounted.current) {
      mounted.current = true;
      return;
    }
    const el = pendingAnchor ? document.getElementById(`md-${pendingAnchor}`) : null;
    if (el) el.scrollIntoView({ block: "start" });
    else article.current?.scrollTo?.({ top: 0 });
    article.current?.focus({ preventScroll: true });
    setPendingAnchor(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [current]);

  const open = (t: HelpTopic, anchor: string | null = null) => {
    if (t.id === current.id && anchor) {
      document.getElementById(`md-${anchor}`)?.scrollIntoView({ block: "start" });
      return;
    }
    setPendingAnchor(anchor);
    setCurrent(t);
  };

  const onDocLink = (target: string) => {
    const link = resolveDocLink(current.path, target);
    if (!link) return;
    const topic = topicByPath(link.path);
    if (topic) open(topic, link.anchor);
    // Not bundled (for example a report): offer it on GitHub, which the shell's allow-list permits.
    else void bridge.app.openExternal(githubUrl(link)).then((r) => !r.ok && toast("info", "That page is not part of the in-app help", r.error));
  };

  return (
    <div className="side-layout">
      <nav className="side-nav" aria-label="Help topics">
        <Input aria-label="Search help" placeholder="Search help" value={q} onChange={(e) => setQ(e.target.value)} />
        {q ? (
          <ul className="unstyled stack" style={{ gap: 4 }}>
            {results.length === 0 ? <li className="muted small">No topic mentions that.</li> : null}
            {results.map((t) => (
              <li key={t.id}>
                <button type="button" className="side-link" aria-current={t.id === current.id ? "page" : undefined} onClick={() => open(t)}>
                  <span>{t.title}</span>
                  <span className="small muted">{t.summary}</span>
                </button>
              </li>
            ))}
          </ul>
        ) : (
          groups.map((g) => (
            <div key={g}>
              <div className="nav-group-label">{g}</div>
              <ul className="unstyled stack" style={{ gap: 2 }}>
                {HELP_TOPICS.filter((t) => t.group === g).map((t) => (
                  <li key={t.id}>
                    <button type="button" className="side-link" aria-current={t.id === current.id ? "page" : undefined} onClick={() => open(t)}>
                      <span>
                        {t.title} {t.experimental ? <Badge tone="warn">Experimental</Badge> : null}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          ))
        )}
      </nav>
      {/* Focusable (tabIndex 0) because it scrolls on its own: keyboard users must be able to reach it (WCAG 2.1.1). */}
      <article className="card help-article" ref={article} tabIndex={0} aria-label={current.title}>
        <div className="card-body doc">
          <div className="row" style={{ justifyContent: "space-between", marginBottom: 12, flexWrap: "wrap", gap: 8 }}>
            <Segmented
              label="Reading mode"
              value={readingMode}
              onChange={setReadingMode}
              options={[
                { value: "indepth", label: "In-Depth Technical" },
                { value: "plain", label: "Plain-English Summary" },
              ]}
            />
          </div>
          {current.experimental ? (
            <Callout tone="warn" title="Experimental.">
              This part of NEXUS is still being validated. Expect gaps.
            </Callout>
          ) : null}
          {readingMode === "plain" ? (
            <div className="stack">
              <h2>{current.title}</h2>
              <Callout tone="info" title="Plain-English Summary:">
                {plain?.tldr ?? current.summary}
              </Callout>
              <ul className="checklist-plain">
                {(plain?.takeaways ?? [current.summary]).map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
              <Button size="sm" variant="ghost" onClick={() => setReadingMode("indepth")}>
                Read full technical reference
              </Button>
            </div>
          ) : (
            <Markdown text={current.text} headings="doc" onLink={(url) => void bridge.app.openExternal(url)} onDocLink={onDocLink} />
          )}
          {current.path.startsWith("docs/") ? (
            <p className="small muted">
              From <span className="mono">{current.path}</span> in this release.{" "}
              <a
                href={githubUrl({ path: current.path, anchor: null })}
                onClick={(e) => {
                  e.preventDefault();
                  void bridge.app.openExternal(githubUrl({ path: current.path, anchor: null }));
                }}
              >
                Latest version on GitHub
              </a>
            </p>
          ) : null}
        </div>
      </article>
    </div>
  );
}

/* ------------------------------------------------------------------ Connect a client */

export interface ClientSnippet {
  id: string;
  title: string;
  intro: string;
  lang: string;
  code: string;
}

/**
 * Ready-made settings for popular clients, filled in with the proxy's real port and the default model.
 * Security: every address is http://127.0.0.1 (loopback); nothing here tells the person to expose the proxy.
 */
export function clientSnippets(port: number, model: string): ClientSnippet[] {
  const base = `http://127.0.0.1:${port}`;
  const m = model || "llama3.2";
  const chatBody = JSON.stringify({ model: m, messages: [{ role: "user", content: "Hello from NEXUS" }], stream: false });
  return [
    {
      id: "continue",
      title: "Continue (VS Code, JetBrains)",
      intro: "Add this to ~/.continue/config.yaml. Continue then talks to NEXUS as if it were Ollama.",
      lang: "yaml",
      code: `models:\n  - name: NEXUS (local)\n    provider: ollama\n    model: ${m}\n    apiBase: ${base}`,
    },
    {
      id: "openwebui",
      title: "Open WebUI",
      intro: "Admin Panel › Settings › Connections › add an Ollama connection with this URL, then refresh the model list.",
      lang: "text",
      code: base,
    },
    {
      id: "curl",
      title: "curl",
      intro: "Check that the proxy answers, then send one chat request.",
      lang: "bash",
      code: `curl ${base}/health\n\ncurl ${base}/api/chat \\\n  -H "Content-Type: application/json" \\\n  -d '${chatBody.replace(/'/g, "'\\''")}'`,
    },
    {
      id: "openai",
      title: "OpenAI Python SDK",
      intro: "The proxy forwards OpenAI-style requests to Ollama's OpenAI-compatible endpoint. No real key is needed.",
      lang: "python",
      code: `from openai import OpenAI\n\nclient = OpenAI(base_url="${base}/v1", api_key="not-needed")\nresp = client.chat.completions.create(\n    model="${m}",\n    messages=[{"role": "user", "content": "Hello from NEXUS"}],\n)\nprint(resp.choices[0].message.content)`,
    },
    {
      id: "langchain",
      title: "LangChain",
      intro: "Uses the langchain-ollama package.",
      lang: "python",
      code: `from langchain_ollama import ChatOllama\n\nllm = ChatOllama(model="${m}", base_url="${base}")\nprint(llm.invoke("Hello from NEXUS").content)`,
    },
    {
      id: "llamaindex",
      title: "LlamaIndex",
      intro: "Uses the llama-index-llms-ollama package.",
      lang: "python",
      code: `from llama_index.llms.ollama import Ollama\n\nllm = Ollama(model="${m}", base_url="${base}", request_timeout=120.0)\nprint(llm.complete("Hello from NEXUS"))`,
    },
  ];
}

function ConnectClient() {
  const bridge = useBridge();
  const port = useApp((s) => s.config?.services.proxy.port ?? 11435);
  const model = useApp((s) => s.config?.chat.defaultModel ?? "llama3.2");
  const [pick, setPick] = useState("continue");
  const [test, setTest] = useState<{ health: boolean; models: number | null; error: string | null; at: number } | null>(null);
  const [testing, setTesting] = useState(false);
  const snippets = useMemo(() => clientSnippets(port, model), [port, model]);
  const snippet = snippets.find((s) => s.id === pick) ?? snippets[0];

  const runTest = async () => {
    setTesting(true);
    const [h, m] = await Promise.all([bridge.proxy.call<{ status: string }>("health"), bridge.proxy.call<{ data?: unknown[] }>("openaiModels")]);
    setTesting(false);
    setTest({
      health: h.ok && h.data.status === "ok",
      models: m.ok && Array.isArray(m.data.data) ? m.data.data.length : null,
      error: !h.ok ? h.error : !m.ok ? m.error : null,
      at: Date.now(),
    });
  };

  return (
    <div className="grid cols-2">
      <Card title="Pick your app" subtitle={`Every snippet points at this computer's proxy, http://127.0.0.1:${port}.`}>
        <ul className="unstyled stack" style={{ gap: 4 }}>
          {snippets.map((s) => (
            <li key={s.id}>
              <button type="button" className="side-link" aria-current={s.id === pick ? "true" : undefined} onClick={() => setPick(s.id)}>
                {s.title}
              </button>
            </li>
          ))}
        </ul>
        <div className="stack" style={{ marginTop: 16 }}>
          <div className="row">
            <Button icon="zap" busy={testing} onClick={() => void runTest()}>
              Test connection
            </Button>
            {test ? (
              test.health ? (
                <Badge tone="ok" icon="check">
                  Proxy answers · {test.models === null ? "model list unavailable" : `${test.models} models visible`}
                </Badge>
              ) : (
                <Badge tone="danger" icon="alert">
                  Not reachable
                </Badge>
              )
            ) : null}
          </div>
          {test?.error ? <div className="small muted">{test.error}</div> : null}
          <Callout tone="info" title="Apps in containers.">
            The proxy listens on this computer only, so an app running inside Docker or a virtual machine may not reach it. Run that app directly on this computer instead of opening the proxy to your network.
          </Callout>
        </div>
      </Card>
      <Card title={snippet.title} subtitle={snippet.intro}>
        <CodeBlock code={snippet.code} label={`${snippet.title} settings`} />
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ Shortcuts, About */

function Shortcuts() {
  return (
    <Card title="Keyboard shortcuts" subtitle="Press ? anywhere (outside a text box) to see these.">
      <table className="table">
        <tbody>
          {SHORTCUTS.map(([k, v]) => (
            <tr key={k}>
              <td style={{ width: 200 }}>
                <kbd>{k}</kbd>
              </td>
              <td>{v}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  );
}

function About() {
  const bridge = useBridge();
  const info = useAsync(async () => ({ ok: true as const, data: await bridge.app.info() }), []);
  const services = useApp((s) => s.services);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState<{ path: string; at: number } | null>(null);
  const link = (url: string, text: string) => (
    <a
      href={url}
      onClick={(e) => {
        e.preventDefault();
        void bridge.app.openExternal(url);
      }}
    >
      {text}
    </a>
  );

  const diagnostics = async () => {
    setSaving(true);
    const r = await bridge.app.diagnostics();
    setSaving(false);
    if (r.ok && r.path) setSaved({ path: r.path, at: Date.now() });
    else toast("danger", "Could not save diagnostics", r.error);
  };

  return (
    <div className="grid cols-2">
      <Card title="About NEXUS Desktop">
        {info.data ? (
          <KeyValues
            items={[
              ["Version", info.data.version],
              ["App shell", `${info.data.shell === "tauri" ? "Tauri" : "Browser preview"} ${info.data.shellVersion}`],
              ["System", `${info.data.platform} · ${info.data.arch}`],
              ["Settings file", <span className="mono small">{info.data.configPath}</span>],
              ["Data folder", <span className="mono small">{info.data.dataDir}</span>],
              ...services.map((s): [string, string] => [s.label, `${STATE_LABEL[s.state]}${s.version ? ` · ${s.version}` : ""}`]),
            ]}
          />
        ) : info.error ? (
          <Callout tone="danger">{info.error}</Callout>
        ) : (
          <div className="muted">Loading…</div>
        )}
        {/* DR-28: the plain no-telemetry statement, stated where the person looks for it. */}
        <div className="small" style={{ marginTop: 10 }}>
          <strong>{t("app.noTelemetry")}</strong> There is no telemetry switch because there is no telemetry.
        </div>
        <div className="row" style={{ marginTop: 12 }}>
          {link(LINKS.repo, "Source code")}
          <span aria-hidden="true">·</span>
          {link(LINKS.releases, "Releases")}
          <span aria-hidden="true">·</span>
          {link(LINKS.issues, "Report a problem")}
        </div>
      </Card>
      <Card
        title="Diagnostics"
        subtitle="A file you can attach to a problem report."
        actions={
          <Button size="sm" icon="download" busy={saving} onClick={() => void diagnostics()}>
            Save diagnostics
          </Button>
        }
      >
        <ul className="small checklist-plain">
          <li>Includes: app and service versions, service states and recent errors, settings without keys (values of tool server arguments and variables are left out), the last 500 log lines.</li>
          <li>Leaves out: prompts, chats, memories, keys and tool output.</li>
          <li>Masks: tokens, passwords, e-mail addresses, user names in paths and private IP addresses.</li>
        </ul>
        {saved ? (
          <Callout tone="ok" title="Saved.">
            <span className="mono small">{saved.path}</span> ({fmtRelative(saved.at)}). Read it before you share it.
          </Callout>
        ) : null}
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ Interactive Tutorials */

function Tutorials() {
  const [doneIds, setDoneIds] = useState<string[]>(() => {
    try {
      const raw = JSON.parse(window.localStorage.getItem("nexus.tutorials.v1") ?? "[]");
      return Array.isArray(raw) ? raw.filter((x): x is string => typeof x === "string") : [];
    } catch {
      return [];
    }
  });
  const toggleStep = (key: string) => {
    const next = doneIds.includes(key) ? doneIds.filter((x) => x !== key) : [...doneIds, key];
    setDoneIds(next);
    try {
      window.localStorage.setItem("nexus.tutorials.v1", JSON.stringify(next));
    } catch {
      /* ignore */
    }
  };
  return (
    <div className="stack">
      {INTERACTIVE_TUTORIALS.map((tut) => {
        const completed = tut.steps.filter((_, idx) => doneIds.includes(`${tut.id}:${idx}`)).length;
        return (
          <Card
            key={tut.id}
            title={tut.title}
            subtitle={tut.goal}
            actions={
              <div className="row" style={{ gap: 8 }}>
                <Badge tone={completed === tut.steps.length ? "ok" : "neutral"}>
                  {completed}/{tut.steps.length} done
                </Badge>
                <Button size="sm" variant="primary" icon="play" onClick={() => navigate(tut.targetView)}>
                  Open view
                </Button>
              </div>
            }
          >
            <ul className="checklist">
              {tut.steps.map((stepText, idx) => {
                const key = `${tut.id}:${idx}`;
                const checked = doneIds.includes(key);
                return (
                  <li key={key}>
                    <label className="row" style={{ gap: 8, cursor: "pointer", width: "100%" }}>
                      <input type="checkbox" checked={checked} onChange={() => toggleStep(key)} />
                      <span className={checked ? "muted" : undefined}>{stepText}</span>
                    </label>
                  </li>
                );
              })}
            </ul>
          </Card>
        );
      })}
    </div>
  );
}

/* ------------------------------------------------------------------ view */

export function HelpView() {
  const [tab, setTab] = useTab<"guides" | "tutorials" | "connect" | "shortcuts" | "about">("help", "guides");
  return (
    <Page title="Help" description="Guides for this release, interactive tutorials, setup for your other apps, and what to send when something goes wrong.">
      <Tabs
        label="Help sections"
        value={tab}
        onChange={setTab}
        tabs={[
          { value: "guides", label: "Guides" },
          { value: "tutorials", label: "Interactive tutorials" },
          { value: "connect", label: "Connect a client" },
          { value: "shortcuts", label: "Shortcuts" },
          { value: "about", label: "About" },
        ]}
      />
      {tab === "guides" ? <Guides /> : tab === "tutorials" ? <Tutorials /> : tab === "connect" ? <ConnectClient /> : tab === "shortcuts" ? <Shortcuts /> : <About />}
    </Page>
  );
}
