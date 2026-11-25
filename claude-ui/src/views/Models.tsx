/**
 * File: claude-ui/src/views/Models.tsx
 * Purpose: Models: installed Ollama models and what is loaded in memory, model files found on disk, Hugging Face
 *          search plus Ollama pull-by-name with a progress queue, and the runtime's format verifier
 *          (plan §5.4 Models, P41).
 * Inputs: proxy `/api/tags` and `/api/ps`, shell model scan, catalog search, runtime `/v1/nexus/format/verify`.
 * Security: downloads go through bridge.models.pull, which validates the reference and asks for approval in the
 *          shell (CWE-494 download of code without integrity check is mitigated by Ollama's digest checks); catalog
 *          results are normalised in the shell (shared/catalog.ts, CWE-918/CWE-601).
 */

import { useMemo, useState } from "react";
import { Badge, Button, Callout, Card, EmptyState, Input, Meter, Page, Skeleton, Tabs, fmtBytes, fmtCompact, fmtRelative, TableWrap } from "../components/ui";
import { asLoad, useBridge } from "../lib/bridge-context";
import { toast, useApp, useAsync } from "../lib/store";
import { ModelWorkshop } from "./ModelWorkshop";
import { OLLAMA_PULL_REF } from "../shared/catalog";
import type { CatalogItem, ModelFormat, ScanResult } from "../bridge/types";

interface Tag {
  name: string;
  size?: number;
  modified_at?: string;
  details?: { family?: string; parameter_size?: string; quantization_level?: string; format?: string };
}

const FORMAT_LABEL: Record<ModelFormat, string> = {
  gguf: "GGUF",
  safetensors: "SafeTensors",
  "nexus-ternary": ".nexus ternary",
  nxm: ".nxm v2",
  onnx: "ONNX",
  pytorch: "PyTorch",
  numpy: "NumPy",
  raw: "Other",
};

function Installed() {
  const bridge = useBridge();
  const tags = useAsync(() => asLoad(bridge.proxy.call<{ models?: Tag[] }>("tags")), []);
  const ps = useAsync(() => asLoad(bridge.proxy.call<{ models?: { name: string; size?: number; size_vram?: number; expires_at?: string }[] }>("ps")), [], 10_000);
  if (tags.loading && !tags.data) return <Skeleton lines={4} />;
  if (tags.error && !tags.data) return <Callout tone="danger" title="Could not list models.">{tags.error}</Callout>;
  const models = tags.data?.models ?? [];
  const loaded = ps.data?.models ?? [];
  return (
    <div className="stack">
      {loaded.length > 0 ? (
        <Card title="Loaded in memory" subtitle="Reported by Ollama through the proxy">
          <div className="grid cols-3">
            {loaded.map((m) => (
              <div key={m.name} className="card flat" style={{ padding: 14 }}>
                <div className="row">
                  <strong>{m.name}</strong>
                  <span style={{ flex: 1 }} />
                  <Badge tone="ok">Loaded</Badge>
                </div>
                <div className="small muted" style={{ margin: "6px 0" }}>
                  {fmtBytes(m.size)} total · {fmtBytes(m.size_vram)} on GPU
                </div>
                <Meter value={m.size_vram ?? 0} max={m.size ?? 1} label={`${m.name} share on GPU`} />
              </div>
            ))}
          </div>
        </Card>
      ) : null}
      <Card title="Installed" subtitle={`${models.length} models in Ollama`} actions={<Button size="sm" icon="refresh" label="Refresh" onClick={tags.refresh} />}>
        {models.length === 0 ? (
          <EmptyState icon="cube" title="No models yet">Use “Get models” to download one, for example llama3.2.</EmptyState>
        ) : (
          <TableWrap>
            <table className="table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Family</th>
                  <th>Parameters</th>
                  <th>Quantisation</th>
                  <th>Size</th>
                  <th>Updated</th>
                </tr>
              </thead>
              <tbody>
                {models.map((m) => (
                  <tr key={m.name}>
                    <td>
                      <strong>{m.name}</strong> {loaded.some((l) => l.name === m.name) ? <Badge tone="ok">Loaded</Badge> : null}
                    </td>
                    <td>{m.details?.family ?? "—"}</td>
                    <td className="num">{m.details?.parameter_size ?? "—"}</td>
                    <td>{m.details?.quantization_level ?? "—"}</td>
                    <td className="num">{fmtBytes(m.size)}</td>
                    <td className="muted">{m.modified_at ? fmtRelative(Date.parse(m.modified_at)) : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Card>
    </div>
  );
}

function OnDisk() {
  const bridge = useBridge();
  const scan = useAsync<ScanResult>(async () => ({ ok: true, data: await bridge.models.scan() }), []);
  const [format, setFormat] = useState<"all" | ModelFormat>("all");
  if (scan.loading && !scan.data) return <Skeleton lines={5} />;
  if (scan.error) return <Callout tone="danger">{scan.error}</Callout>;
  const data = scan.data!;
  const counts = data.models.reduce<Record<string, number>>((acc, m) => ({ ...acc, [m.format]: (acc[m.format] ?? 0) + 1 }), {});
  const shown = data.models.filter((m) => format === "all" || m.format === format);
  return (
    <Card
      title="Model files on this computer"
      subtitle={`Read-only scan of ${data.roots.filter((r) => r.exists).length} folders · change them in Settings › Models`}
      actions={<Button size="sm" icon="refresh" label="Scan again" onClick={scan.refresh} />}
    >
      <div className="row" style={{ marginBottom: 12 }}>
        <Button size="sm" variant={format === "all" ? "primary" : "default"} onClick={() => setFormat("all")}>
          All {data.models.length}
        </Button>
        {Object.entries(counts).map(([f, n]) => (
          <Button key={f} size="sm" variant={format === f ? "primary" : "default"} onClick={() => setFormat(f as ModelFormat)}>
            {FORMAT_LABEL[f as ModelFormat] ?? f} {n}
          </Button>
        ))}
      </div>
      {data.truncated ? <Callout tone="warn">The scan stopped at its file limit; narrow the folders in Settings to see everything.</Callout> : null}
      {shown.length === 0 ? (
        <EmptyState icon="folder" title="No model files found">Folders checked: {data.roots.map((r) => r.path).join(", ")}</EmptyState>
      ) : (
        <TableWrap>
          <table className="table">
            <thead>
              <tr>
                <th>File</th>
                <th>Format</th>
                <th>Size</th>
                <th>Folder</th>
                <th>Modified</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((m) => (
                <tr key={m.path}>
                  <td className="truncate" title={m.path}>
                    {m.name}
                  </td>
                  <td>
                    <Badge tone={m.format === "nxm" || m.format === "nexus-ternary" ? "accent" : "neutral"}>{FORMAT_LABEL[m.format]}</Badge>
                  </td>
                  <td className="num">{fmtBytes(m.sizeBytes)}</td>
                  <td className="muted truncate">{m.root}</td>
                  <td className="muted">{fmtRelative(m.modifiedAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      )}
    </Card>
  );
}

function GetModels() {
  const bridge = useBridge();
  // Select the stable map and derive the list, so the store snapshot stays referentially stable.
  const pullMap = useApp((s) => s.pulls);
  const pulls = useMemo(() => Object.values(pullMap), [pullMap]);
  const allowSearch = useApp((s) => s.config?.privacy.allowCatalogSearch ?? true);
  const [ref, setRef] = useState("");
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<CatalogItem[] | null>(null);
  const [searching, setSearching] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const valid = OLLAMA_PULL_REF.test(ref.trim());

  const pull = async () => {
    const r = await bridge.models.pull(ref.trim());
    if (r.ok) {
      toast("info", "Download started", ref.trim());
      setRef("");
    } else if (r.declined) toast("info", "Cancelled");
    else toast("danger", "Download failed", r.error);
  };

  const search = async () => {
    setSearching(true);
    setError(null);
    const r = await bridge.catalog.search("huggingface", query);
    setSearching(false);
    if (r.ok) setResults(r.items);
    else setError(r.error ?? "Search failed");
  };

  return (
    <div className="grid cols-2">
      <Card title="Download with Ollama" subtitle="Pulls through the Ollama on this computer; you confirm before it starts">
        <div className="stack">
          <div className="row">
            <Input
              aria-label="Model name"
              placeholder="llama3.2, qwen2.5-coder:7b, mistral…"
              value={ref}
              onChange={(e) => setRef(e.target.value)}
              aria-invalid={ref.length > 0 && !valid}
              onKeyDown={(e) => e.key === "Enter" && valid && void pull()}
              style={{ flex: 1 }}
            />
            <Button variant="primary" icon="download" disabled={!valid} onClick={() => void pull()}>
              Download
            </Button>
          </div>
          <div className="small muted">
            Browse names on{" "}
            <a
              href="https://ollama.com/search"
              onClick={(e) => {
                e.preventDefault();
                void bridge.app.openExternal("https://ollama.com/search");
              }}
            >
              ollama.com/search
            </a>
            . Ollama has no public search API, so the list opens in your browser.
          </div>
          {pulls.length === 0 ? null : (
            <div className="stack">
              {pulls.map((p) => (
                <div key={p.pullId} className="card flat" style={{ padding: 12 }}>
                  <div className="row">
                    <strong>{p.model}</strong>
                    <span style={{ flex: 1 }} />
                    <Badge tone={p.error ? "danger" : p.done ? "ok" : "info"}>{p.error ? "Failed" : p.done ? "Ready" : p.status}</Badge>
                  </div>
                  {p.total ? (
                    <div style={{ marginTop: 8 }}>
                      <Meter value={p.completed ?? 0} max={p.total} label={`${p.model} download progress`} />
                      <div className="small muted num" style={{ marginTop: 4 }}>
                        {fmtBytes(p.completed)} of {fmtBytes(p.total)}
                      </div>
                    </div>
                  ) : null}
                  {p.error ? <div className="small" style={{ color: "var(--danger)" }}>{p.error}</div> : null}
                </div>
              ))}
            </div>
          )}
        </div>
      </Card>
      <Card title="Search Hugging Face" subtitle="Public model index; results open in your browser">
        {!allowSearch ? (
          <Callout tone="info">Catalog search is off in Settings › Privacy.</Callout>
        ) : (
          <div className="stack">
            <div className="row">
              <Input aria-label="Search Hugging Face" placeholder="e.g. qwen coder gguf" value={query} onChange={(e) => setQuery(e.target.value)} onKeyDown={(e) => e.key === "Enter" && void search()} style={{ flex: 1 }} />
              <Button icon="search" busy={searching} onClick={() => void search()}>
                Search
              </Button>
            </div>
            {error ? <Callout tone="danger">{error}</Callout> : null}
            {results && results.length === 0 ? <div className="muted small">No results.</div> : null}
            {results?.map((r) => (
              <div key={r.id} className="row" style={{ padding: "8px 0", borderBottom: "1px solid var(--border)" }}>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="truncate" style={{ fontWeight: 560 }}>
                    {r.title}
                  </div>
                  <div className="small muted truncate">{r.description}</div>
                </div>
                <span className="small muted num">{fmtCompact(r.downloads)} ↓</span>
                <Button size="sm" variant="ghost" icon="external" label="Open on Hugging Face" onClick={() => void bridge.app.openExternal(r.url)} />
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

function Verify() {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && x.state === "running"));
  const models = useAsync(() => asLoad(bridge.runtime.call<{ data?: { id: string }[] }>("models")), [runtimeUp]);
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  if (!runtimeUp)
    return (
      <Card>
        <EmptyState icon="cpu" title="The NEXUS runtime is not running" action={<Button variant="primary" icon="play" onClick={() => void bridge.services.start("runtime")}>Start runtime</Button>}>
          The format verifier checks .nexus and .nxm files in the runtime's models folder.
        </EmptyState>
      </Card>
    );
  return (
    <div className="grid cols-2">
      <Card title="Verify a NEXUS model file" subtitle={<>Re-reads the file and checks its structure · <Badge tone="warn">Experimental</Badge></>}>
        {models.loading ? <Skeleton /> : models.error ? <Callout tone="danger">{models.error}</Callout> : (models.data?.data ?? []).length === 0 ? <EmptyState icon="cube" title="No runtime models">Put .nexus or .nxm files in the runtime's models folder.</EmptyState> : (
          <div className="stack">
            {(models.data?.data ?? []).map((m) => (
              <div key={m.id} className="row">
                <span style={{ flex: 1 }}>{m.id}</span>
                <Button
                  size="sm"
                  busy={busy === m.id}
                  onClick={async () => {
                    setBusy(m.id);
                    const r = await bridge.runtime.call<Record<string, unknown>>("formatVerify", { model: m.id });
                    setBusy(null);
                    if (r.ok) setResult(r.data);
                    else toast("danger", "Verification failed", r.error);
                  }}
                >
                  Verify
                </Button>
              </div>
            ))}
          </div>
        )}
      </Card>
      <Card title="Result">{result ? <pre className="code">{JSON.stringify(result, null, 2)}</pre> : <div className="muted">Pick a model to verify.</div>}</Card>
    </div>
  );
}

export function ModelsView() {
  const [tab, setTab] = useState<"installed" | "disk" | "get" | "verify" | "workshop">("installed");
  return (
    <Page title="Models" description="What is installed, what is on disk, and how to get more.">
      <Tabs
        label="Model sections"
        value={tab}
        onChange={setTab}
        tabs={[
          { value: "installed", label: "Installed" },
          { value: "disk", label: "On this computer" },
          { value: "get", label: "Get models" },
          { value: "verify", label: "Verify NEXUS files" },
          { value: "workshop", label: "Convert / Fuse / Compose" },
        ]}
      />
      {tab === "installed" ? <Installed /> : tab === "disk" ? <OnDisk /> : tab === "get" ? <GetModels /> : tab === "verify" ? <Verify /> : <ModelWorkshop />}
    </Page>
  );
}
