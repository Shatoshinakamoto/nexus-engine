/**
 * File: claude-ui/src/components/MediaTools.tsx
 * Purpose: Studio's media tools card (DSV-50..57): pick a tool, choose the file, run it on this computer, read or find
 *          the result. Logic in lib/mediaTools.ts; manual: docs/features/media-tools.md.
 * Inputs: the runtime through the bridge (`mediaTools`, `mediaFlowRun`, `mediaFlowJob`, `mediaFlowCancel`); files the
 *         person chooses in this page.
 * Outputs: a job on the runtime; texts on the page; files in the stored files below.
 * Security:
 *  - A file is read only after the person chose it, and sent to the local runtime only; at most 16 MiB (CWE-400).
 *  - All runtime text is React text (CWE-79). The page never sees a folder or a path (CWE-22, CWE-200).
 *  - The runtime marks results (AI-generated or edited) and checks pictures and texts; nothing here can switch that off.
 * Dependencies: React, the shared component kit, lib/mediaTools.ts.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { buildRun, filePorts, MAX_FILE_BYTES, readJob, readJobId, readSettings, readTools, toBase64, type FlowJob, type MediaTool } from "../lib/mediaTools";
import { useApp } from "../lib/store";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Select } from "./ui";

/** Milliseconds between two looks at a running job. */
const POLL_MS = 1000;

export function MediaTools({ onStored }: { onStored?: () => void }) {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const [tools, setTools] = useState<MediaTool[]>([]);
  const [picturesReady, setPicturesReady] = useState(true);
  const [id, setId] = useState("");
  const [files, setFiles] = useState<Record<string, File>>({});
  const [form, setForm] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [jobId, setJobId] = useState<string | null>(null);
  const [job, setJob] = useState<FlowJob | null>(null);
  const [busy, setBusy] = useState(false);
  const stored = useRef(onStored);
  stored.current = onStored;

  useEffect(() => {
    if (!runtimeUp) return;
    let live = true;
    void bridge.runtime.call<unknown>("mediaTools").then((r) => {
      if (!live) return;
      if (!r.ok) return setError(r.error);
      const got = readTools(r.data);
      setTools(got);
      setPicturesReady((r.data as { pictures_ready?: unknown } | null)?.pictures_ready !== false);
      setId((old) => old || got[0]?.id || "");
    });
    return () => {
      live = false;
    };
  }, [bridge, runtimeUp]);

  useEffect(() => {
    if (!jobId) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    const look = async () => {
      const r = await bridge.runtime.call<unknown>("mediaFlowJob", { job: jobId });
      if (!live) return;
      const got = r.ok ? readJob(r.data) : null;
      if (!got) {
        setError(r.ok ? "The runtime's answer could not be read." : r.error);
        return setJobId(null);
      }
      setJob(got);
      if (got.state === "waiting" || got.state === "running") timer = setTimeout(look, POLL_MS);
      else {
        setJobId(null);
        if (got.state === "done") stored.current?.();
      }
    };
    void look();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [bridge, jobId]);

  const tool = tools.find((t) => t.id === id);

  const choose = useCallback((next: string) => {
    setId(next);
    setFiles({});
    setForm({});
    setError(null);
    setJob(null);
  }, []);

  async function run() {
    if (!tool) return;
    setError(null);
    setJob(null);
    const set = readSettings(tool, form);
    if (typeof set === "string") return setError(set);
    const missing = filePorts(tool).find((p) => !p.optional && !files[p.name]);
    if (missing) return setError(`Choose a file for "${missing.name}" first.`);
    if (Object.values(files).reduce((n, f) => n + f.size, 0) > MAX_FILE_BYTES) return setError("The files can have 16 MiB together.");
    setBusy(true);
    try {
      const data: Record<string, string> = {};
      for (const [name, file] of Object.entries(files)) data[name] = toBase64(new Uint8Array(await file.arrayBuffer()));
      const r = await bridge.runtime.call<unknown>("mediaFlowRun", buildRun(tool, data, set));
      const started = r.ok ? readJobId(r.data) : null;
      if (!started) return setError(r.ok ? "The runtime's answer could not be read." : r.error);
      setJobId(started);
    } finally {
      setBusy(false);
    }
  }

  if (!runtimeUp || tools.length === 0) {
    return error ? (
      <Card title="Edit sound and pictures">
        <Callout tone="warn">{error}</Callout>
      </Card>
    ) : null;
  }
  const picture = tool?.takes.some((p) => p.kind === "picture");
  return (
    <Card title="Edit sound and pictures">
      <Field label="Tool" hint={tool?.help} htmlFor="media-tool">
        <Select id="media-tool" value={id} disabled={jobId !== null} onChange={(e) => choose(e.target.value)} options={tools.map((t) => ({ value: t.id, label: t.ready ? t.label : `${t.label} (model not installed)` }))} />
      </Field>
      {tool && !tool.ready && <Callout tone="warn">This tool needs a model that is not installed ({tool.needs}). docs/features/media-tools.md says how to get it.</Callout>}
      {picture && !picturesReady && <Callout tone="warn">Pictures are refused until a picture classifier is installed.</Callout>}
      {tool &&
        filePorts(tool).map((p) => (
          <Field key={`${tool.id} ${p.name}`} label={p.optional ? `${p.name} (optional)` : p.name} htmlFor={`media-file-${p.name}`}>
            <input
              id={`media-file-${p.name}`}
              type="file"
              accept={p.kind === "picture" ? "image/png,image/jpeg" : "audio/*"}
              onChange={(e) => {
                const file = e.target.files?.[0];
                setFiles(({ [p.name]: _, ...rest }) => (file ? { ...rest, [p.name]: file } : rest));
              }}
            />
          </Field>
        ))}
      {tool?.settings.map((s) => (
        <Field key={`${tool.id} ${s.name}`} label={s.name.replace(/_/g, " ")} hint={s.help} htmlFor={`media-set-${s.name}`}>
          {s.type === "choice" || s.type === "flag" ? (
            <Select
              id={`media-set-${s.name}`}
              value={form[s.name] ?? ""}
              onChange={(e) => setForm((f) => ({ ...f, [s.name]: e.target.value }))}
              options={[
                { value: "", label: s.usual ? `Usual (${s.usual})` : "Usual" },
                ...(s.type === "flag" ? ["true", "false"] : s.choices).map((c) => ({ value: c, label: c === "true" ? "Yes" : c === "false" ? "No" : c })),
              ]}
            />
          ) : (
            <Input id={`media-set-${s.name}`} value={form[s.name] ?? ""} placeholder={s.usual} onChange={(e) => setForm((f) => ({ ...f, [s.name]: e.target.value }))} />
          )}
        </Field>
      ))}
      <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
        <Button variant="primary" busy={busy || jobId !== null} disabled={!tool?.ready || busy || jobId !== null} onClick={() => void run()}>
          Run
        </Button>
        {jobId && (
          <Button onClick={() => void bridge.runtime.call("mediaFlowCancel", { job: jobId })}>Cancel</Button>
        )}
        {job && <span role="status">{job.state === "running" ? `Step ${job.step} of ${job.steps}` : job.state}</span>}
      </div>
      {error && <Callout tone="danger">{error}</Callout>}
      {job?.state === "failed" && <Callout tone="danger">{job.error}</Callout>}
      {job?.state === "done" &&
        job.results.map((r) => (
          <div key={r.name}>
            {r.ai && <Badge>AI-generated</Badge>}
            {r.file ? <p>{r.file} is in the stored files below.</p> : <CodeBlock code={r.text} label={r.name} />}
          </div>
        ))}
    </Card>
  );
}
