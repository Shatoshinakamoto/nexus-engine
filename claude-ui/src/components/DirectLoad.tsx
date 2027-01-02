/**
 * File: claude-ui/src/components/DirectLoad.tsx
 * Purpose: Direct model loading controls (NFL-1, owner 2026-11-30: "update the nexus desktop to display next to
 *          the middleware proxy selection option"). Two views of one runtime setting:
 *          - `DirectLoadQuick`: a "Model files: Converted | Direct" toggle shown beside the Chat mode picker;
 *          - `DirectLoadPanel`: the Runtime page section with the switch, the transcode policy, the RAM cap, which
 *            stores to list, and the list of models the runtime can load directly.
 * Inputs: `directLoadGet`, `directLoadSet`, `directLoadModels` through the bridge (runtime routes
 *         `/v1/nexus/direct-load` and `/v1/nexus/direct-load/models`).
 * Outputs: a validated settings body for `directLoadSet`; rendered text only.
 * Security:
 *  - `directLoadSet` is a SENSITIVE_RUNTIME_ACTION: the shell asks for native confirmation and audits it (NIST AC-3,
 *    AU-2) with every value that changes; the runtime needs the management token when one is set and refuses
 *    unknown keys (CWE-306, CWE-915).
 *  - The body is built from an allow-listed form (`directLoadBody`): policy from a fixed list, cap a whole number in
 *    range, at most 8 absolute folders on this computer (CWE-20, CWE-918). Model names and labels from the runtime
 *    are rendered as text, never as HTML (CWE-79).
 * Dependencies: ui.tsx primitives and the bridge context only.
 */

import { useEffect, useState } from "react";
import { Badge, Button, Card, Field, Select, SettingRow, Switch, TableWrap, fmtBytes } from "./ui";
import { FolderInput, NumberInput } from "./pickers";
import { act, asLoad, useBridge } from "../lib/bridge-context";
import { useAsync } from "../lib/store";

/** The runtime's direct-load setting (`DirectLoadSettings` in `direct_load.rs`). */
export interface DirectLoadSettings {
  enabled: boolean;
  transcode: "q8_0" | "q4_0" | "f16";
  max_transcoded_mb: number | null;
  ollama: boolean;
  lmstudio: boolean;
  verify_ollama_digest: boolean;
  /** NFL-6: identity of GGUF / safetensors models (off, cached sha256, or verify against `<file>.sha256`). */
  identity: "off" | "digest" | "verify";
  /** NED-03: more model folders of the person (at most 8, absolute, without `..`, no network folder). */
  extra_dirs?: string[];
}

/** One model the runtime can load directly. */
export interface DirectModel {
  name: string;
  source: "gguf" | "safetensors" | "ollama" | "lmstudio";
  label: string;
  size_bytes: number;
}

export const DIRECT_DEFAULTS: DirectLoadSettings = {
  enabled: true,
  transcode: "q8_0",
  max_transcoded_mb: null,
  ollama: true,
  lmstudio: true,
  verify_ollama_digest: false,
  identity: "off",
  extra_dirs: [],
};

const TRANSCODE = [
  { value: "q8_0", label: "8-bit (Q8_0): near lossless, about 1 byte per weight" },
  { value: "q4_0", label: "4-bit (Q4_0): half the memory, a little less accurate" },
  { value: "f16", label: "16-bit (F16): most accurate, 2 bytes per weight" },
] as const;

const IDENTITY = [
  { value: "off", label: "Off: load at once" },
  { value: "digest", label: "Fingerprint once: sha256 on the first load, remembered until the file changes" },
  { value: "verify", label: "Verify every load against the model's .sha256 file (refuses without one)" },
] as const;

const SOURCE_LABEL: Record<DirectModel["source"], string> = {
  gguf: "GGUF file",
  safetensors: "Safetensors folder",
  ollama: "Ollama",
  lmstudio: "LM Studio",
};

/** Largest RAM cap the form accepts (16 TiB in MiB); the runtime only needs a positive number. */
export const MAX_CAP_MB = 16 * 1024 * 1024;

/**
 * Builds the `directLoadSet` body from the form.
 * @param s current settings, with the cap as typed (empty = no cap)
 * @returns the body, or an error sentence when a value is out of range
 * Security: only the eight documented keys; the policy and the identity come from fixed lists, the cap must be a whole
 *           number in 1..MAX_CAP_MB (CWE-20, CWE-915), and a folder must be on this computer: on Windows, opening
 *           `\\host\share` can send the person's sign-in data to that computer (CWE-918). The shell and the runtime
 *           check the folders again.
 */
export function directLoadBody(s: Omit<DirectLoadSettings, "max_transcoded_mb">, capText: string): { body: DirectLoadSettings } | { error: string } {
  if (!TRANSCODE.some((t) => t.value === s.transcode)) return { error: "Choose one of the listed precisions." };
  const identity = s.identity ?? "off";
  if (!IDENTITY.some((t) => t.value === identity)) return { error: "Choose one of the listed identity checks." };
  let cap: number | null = null;
  const t = capText.trim();
  if (t !== "") {
    if (!/^\d{1,9}$/.test(t)) return { error: "The memory limit must be a whole number of MiB, or empty for no limit." };
    cap = Number(t);
    if (cap < 1 || cap > MAX_CAP_MB) return { error: `The memory limit must be between 1 and ${MAX_CAP_MB} MiB.` };
  }
  const extraDirs = (s.extra_dirs ?? []).map((d) => d.trim()).filter(Boolean);
  if (extraDirs.length > 8) return { error: "You can add at most 8 model folders." };
  for (const d of extraDirs) {
    // SECURITY: two slashes or backslashes at the start, in any mix, name another computer (CWE-918).
    if (/^[\\/]{2}/.test(d)) {
      return { error: `'${d}' is a network folder. Only folders on this computer can be used.` };
    }
    if (d.includes("..") || !(d.startsWith("/") || /^[A-Za-z]:[\\/]/.test(d))) {
      return { error: `The folder '${d}' must be a full path without '..'.` };
    }
  }
  return {
    body: {
      enabled: Boolean(s.enabled),
      transcode: s.transcode,
      max_transcoded_mb: cap,
      ollama: Boolean(s.ollama),
      lmstudio: Boolean(s.lmstudio),
      verify_ollama_digest: Boolean(s.verify_ollama_digest),
      identity,
      extra_dirs: extraDirs,
    },
  };
}

/** True when a model listing entry (Ollama `/api/tags` shape) was loaded directly rather than converted. */
export function isDirectFormat(format: unknown): boolean {
  return typeof format === "string" && format.endsWith("-direct");
}

function useDirectSettings() {
  const bridge = useBridge();
  return useAsync(() => asLoad(bridge.runtime.call<{ ok: boolean; settings?: DirectLoadSettings }>("directLoadGet")), []);
}

/**
 * "Model files: Converted | Direct" toggle for the Chat footer, beside the proxy mode picker.
 * @param onChanged called after the runtime accepted a change (the Chat view reloads its model list).
 */
export function DirectLoadQuick({ onChanged }: { onChanged?: () => void }) {
  const bridge = useBridge();
  const got = useDirectSettings();
  const [enabled, setEnabled] = useState<boolean | null>(null);
  useEffect(() => {
    if (got.data?.settings) setEnabled(got.data.settings.enabled);
  }, [got.data]);
  if (got.error || enabled === null) return null; // runtime not running: nothing to switch
  const apply = async (next: boolean) => {
    const base = got.data?.settings ?? DIRECT_DEFAULTS;
    const r = await act(bridge.runtime.call("directLoadSet", { ...base, enabled: next }), next ? "Direct model files on" : "Converted model files only");
    if (r) {
      setEnabled(next);
      onChanged?.();
    }
  };
  return (
    <>
      <span className="small muted" style={{ marginLeft: 8 }} title="Direct: the NEXUS runtime runs GGUF files, Ollama and LM Studio models and safetensors folders as they are, without converting them to .nxm first.">
        Model files:
      </span>
      <span role="group" aria-label="Model files" style={{ display: "contents" }}>
        <Button size="sm" aria-pressed={!enabled} variant={!enabled ? "primary" : "ghost"} onClick={() => void apply(false)}>
          Converted
        </Button>
        <Button size="sm" aria-pressed={enabled} variant={enabled ? "primary" : "ghost"} onClick={() => void apply(true)}>
          Direct
        </Button>
      </span>
    </>
  );
}

/** Runtime page section: the full setting and the list of models the runtime can load directly. */
export function DirectLoadPanel() {
  const bridge = useBridge();
  const got = useDirectSettings();
  const models = useAsync(() => asLoad(bridge.runtime.call<{ ok: boolean; enabled: boolean; models: DirectModel[] }>("directLoadModels")), []);
  const [form, setForm] = useState<DirectLoadSettings>(DIRECT_DEFAULTS);
  const [cap, setCap] = useState("");
  const [newDir, setNewDir] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  useEffect(() => {
    const s = got.data?.settings;
    if (s) {
      setForm(s);
      setCap(s.max_transcoded_mb === null ? "" : String(s.max_transcoded_mb));
    }
  }, [got.data]);

  const save = async () => {
    const r = directLoadBody(form, cap);
    if ("error" in r) {
      setProblem(r.error);
      return;
    }
    setProblem(null);
    if (await act(bridge.runtime.call("directLoadSet", r.body), "Direct loading settings saved")) {
      got.refresh();
      models.refresh();
    }
  };

  const list = models.data?.models ?? [];
  return (
    <div className="stack">
      <Card title="Load other model formats directly">
        <p className="small muted">
          The runtime can run GGUF files, installed Ollama and LM Studio models, and Hugging Face safetensors folders as
          they are, with no conversion to .nxm and no Ollama or llama.cpp process. Tensors stored as F32, F16, Q8_0 or
          Q4_0 are read straight from the file, and so is all of a Q2_K file on a processor with AVX2. Other types (for
          example Q4_K_M or BF16) are re-encoded into memory once when the model loads. If that would not fit in this
          computer's memory, the model runs straight from its file instead.
        </p>
        <SettingRow title="Direct loading" description="Off: only converted .nexus and .nxm files are listed and loaded.">
          <Switch label="Direct loading" checked={form.enabled} onChange={(v) => setForm({ ...form, enabled: v })} />
        </SettingRow>
        <Field label="Precision for re-encoded tensors" htmlFor="direct-transcode">
          <Select id="direct-transcode" value={form.transcode} onChange={(e) => setForm({ ...form, transcode: e.target.value as DirectLoadSettings["transcode"] })} options={TRANSCODE.map((t) => ({ value: t.value, label: t.label }))} />
        </Field>
        <Field label="Memory limit for re-encoded tensors (MiB)" htmlFor="direct-cap" hint="Empty: the size of this computer's memory decides. A model that needs more runs straight from its file, or is refused if its format has to be re-encoded.">
          <NumberInput id="direct-cap" value={cap} onChange={(e) => setCap(e.target.value)} placeholder="automatic" min={1} step={1024} />
        </Field>
        <SettingRow title="List Ollama models" description="Models installed with Ollama, read from its models folder.">
          <Switch label="List Ollama models" checked={form.ollama} onChange={(v) => setForm({ ...form, ollama: v })} />
        </SettingRow>
        <SettingRow title="List LM Studio models" description="Models downloaded with LM Studio.">
          <Switch label="List LM Studio models" checked={form.lmstudio} onChange={(v) => setForm({ ...form, lmstudio: v })} />
        </SettingRow>
        <SettingRow title="Check Ollama files before loading" description="Compares each Ollama file with its sha256 name first. Safer, but reads the whole file once.">
          <Switch label="Check Ollama files" checked={form.verify_ollama_digest} onChange={(v) => setForm({ ...form, verify_ollama_digest: v })} />
        </SettingRow>
        <Field label="Model fingerprint (GGUF and safetensors)" htmlFor="direct-identity" hint="Gives each model a stable sha256 id for adapters and records. Verify refuses a model whose file does not match its .sha256 file.">
          <Select id="direct-identity" value={form.identity ?? "off"} onChange={(e) => setForm({ ...form, identity: e.target.value as DirectLoadSettings["identity"] })} options={IDENTITY.map((t) => ({ value: t.value, label: t.label }))} />
        </Field>
        <Field label="Extra model folders" htmlFor="direct-extra-dir" hint="Up to 8 more folders on this computer, as full paths. The runtime lists the GGUF and safetensors models in them.">
          <div className="stack" style={{ gap: 6 }}>
            <div className="row" style={{ gap: 6 }}>
              <FolderInput
                id="direct-extra-dir"
                placeholder="e.g. D:\Models"
                value={newDir}
                onChange={setNewDir}
              />
              <Button
                size="sm"
                onClick={() => {
                  const trimmed = newDir.trim();
                  if (!trimmed) return;
                  const next = [...(form.extra_dirs ?? [])];
                  if (!next.includes(trimmed) && next.length < 8) {
                    next.push(trimmed);
                    setForm({ ...form, extra_dirs: next });
                    setNewDir("");
                  }
                }}
              >
                Add folder
              </Button>
            </div>
            {(form.extra_dirs ?? []).map((dir) => (
              <div key={dir} className="row" style={{ gap: 6, alignItems: "center" }}>
                <Badge>{dir}</Badge>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => setForm({ ...form, extra_dirs: (form.extra_dirs ?? []).filter((d) => d !== dir) })}
                >
                  Remove
                </Button>
              </div>
            ))}
          </div>
        </Field>
        {problem ? <Badge tone="danger">{problem}</Badge> : null}
        <div className="row">
          <Button variant="primary" onClick={() => void save()}>
            Save
          </Button>
        </div>
      </Card>
      <Card title={`Models the runtime can load directly (${list.length})`}>
        {models.error ? <Badge tone="warn">Could not list models: {models.error}</Badge> : null}
        {list.length === 0 && !models.error ? <p className="small muted">{models.data?.enabled === false ? "Direct loading is off." : "None found. Put .gguf files or safetensors folders in the models folder, or install models with Ollama or LM Studio."}</p> : null}
        {list.length > 0 ? (
          <TableWrap label="Directly loadable models">
            <table>
              <thead>
                <tr>
                  <th>Name in chat</th>
                  <th>Source</th>
                  <th>Original name</th>
                  <th>Size</th>
                </tr>
              </thead>
              <tbody>
                {list.map((m) => (
                  <tr key={m.name}>
                    <td>
                      <code>{m.name}</code>
                    </td>
                    <td>
                      <Badge tone="info">{SOURCE_LABEL[m.source] ?? m.source}</Badge>
                    </td>
                    <td>{m.label}</td>
                    <td>{fmtBytes(m.size_bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        ) : null}
      </Card>
    </div>
  );
}
