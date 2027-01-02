/**
 * File: claude-ui/src/components/ExternalModelRootsCard.tsx
 * Purpose: Picker-first (`CCR-2`, `CCR-3`) external model roots manager wired to live
 *          `directLoadGet`, `directLoadModels`, and `directLoadSet` IPC plus native
 *          folder picking (`bridge.dialog.pickFolder()`), mirroring
 *          `DirectLoadSettings::validate` (`direct_load.rs`).
 * Security: React text nodes only (`CWE-79`); client-side path checks mirror server
 *           rules (`CWE-20`, `CWE-22`, `CWE-918`); zero background polling (`CCR-5`).
 */
import { useEffect, useMemo, useState } from "react";
import { Badge, Button, Callout, Card, Field, Input, Select } from "./ui";
import { act, asLoad, useBridge } from "../lib/bridge-context";
import { useAsync } from "../lib/store";
import type { DirectLoadSettings, DirectModel } from "./DirectLoad";
import {
  MAX_EXTRA_MODEL_DIRS,
  summarizeDirectModelCounts,
  validateExternalModelRoots,
  type TranscodePolicy,
} from "../shared/externalModelRoots";

const TRANSCODE_OPTIONS = [
  { value: "q8_0", label: "q8_0 (Balanced default)" },
  { value: "q4_0", label: "q4_0 (Low RAM)" },
  { value: "f16", label: "f16 (Full precision)" },
];

const RAM_CAP_OPTIONS = [
  { value: "", label: "Automatic (no explicit cap)" },
  { value: "2048", label: "2048 MiB (2 GiB)" },
  { value: "4096", label: "4096 MiB (4 GiB)" },
  { value: "8192", label: "8192 MiB (8 GiB)" },
  { value: "16384", label: "16384 MiB (16 GiB)" },
];

const PRESET_ROOTS = [
  { value: "A:\\OllamaModels", label: "Ollama store (A:\\OllamaModels)" },
  { value: "E:\\LMStudio\\models", label: "LM Studio store (E:\\LMStudio\\models)" },
  { value: "D:\\Models\\GGUF", label: "Local GGUF library (D:\\Models\\GGUF)" },
];

export function ExternalModelRootsCard() {
  const bridge = useBridge();
  const got = useAsync(
    () => asLoad(bridge.runtime.call<{ ok: boolean; settings?: DirectLoadSettings }>("directLoadGet")),
    [bridge],
  );
  const models = useAsync(
    () => asLoad(bridge.runtime.call<{ ok: boolean; enabled: boolean; models: DirectModel[] }>("directLoadModels")),
    [bridge],
  );

  const [enabled, setEnabled] = useState(true);
  const [transcode, setTranscode] = useState<TranscodePolicy>("q8_0");
  const [ramCapStr, setRamCapStr] = useState("");
  const [ollamaEnabled, setOllamaEnabled] = useState(true);
  const [lmstudioEnabled, setLmstudioEnabled] = useState(true);
  const [verifyOllamaDigest, setVerifyOllamaDigest] = useState(false);
  const [identity, setIdentity] = useState<DirectLoadSettings["identity"]>("off");
  const [presetPick, setPresetPick] = useState(PRESET_ROOTS[2].value);
  const [customPath, setCustomPath] = useState("");
  const [extraDirs, setExtraDirs] = useState<string[]>([]);

  useEffect(() => {
    const s = got.data?.settings;
    if (!s) return;
    setEnabled(s.enabled);
    setTranscode(s.transcode);
    setRamCapStr(s.max_transcoded_mb === null ? "" : String(s.max_transcoded_mb));
    setOllamaEnabled(s.ollama);
    setLmstudioEnabled(s.lmstudio);
    setVerifyOllamaDigest(Boolean(s.verify_ollama_digest));
    setIdentity(s.identity ?? "off");
    setExtraDirs(s.extra_dirs ?? []);
  }, [got.data]);

  const counts = useMemo(
    () => summarizeDirectModelCounts(models.data?.models ?? []),
    [models.data],
  );

  const validation = useMemo(
    () =>
      validateExternalModelRoots(
        {
          enabled,
          transcode,
          maxTranscodedMb: ramCapStr === "" ? null : Number(ramCapStr),
          ollama: ollamaEnabled,
          lmstudio: lmstudioEnabled,
          extraDirs,
        },
        {
          ollamaDir: "A:\\OllamaModels",
          lmstudioDir: "E:\\LMStudio\\models",
        },
      ),
    [enabled, transcode, ramCapStr, ollamaEnabled, lmstudioEnabled, extraDirs],
  );

  const addRoot = (candidate: string) => {
    const trimmed = candidate.trim();
    if (!trimmed) return;
    setExtraDirs((prev) => (prev.includes(trimmed) ? prev : [...prev, trimmed]));
  };

  const removeRoot = (idx: number) => {
    setExtraDirs((prev) => prev.filter((_, i) => i !== idx));
  };

  const browseFolder = async () => {
    const picked = await bridge.dialog.pickFolder();
    if (!picked.ok || picked.cancelled || picked.paths.length === 0) return;
    setExtraDirs((prev) => {
      const next = [...prev];
      for (const raw of picked.paths) {
        const trimmed = raw.trim();
        if (trimmed && !next.includes(trimmed)) next.push(trimmed);
      }
      return next;
    });
  };

  const reload = () => {
    got.refresh();
    models.refresh();
  };

  const saveSettings = async () => {
    if (!validation.ok) return;
    const payload: DirectLoadSettings = {
      enabled,
      transcode,
      max_transcoded_mb: ramCapStr === "" ? null : Number(ramCapStr),
      ollama: ollamaEnabled,
      lmstudio: lmstudioEnabled,
      verify_ollama_digest: verifyOllamaDigest,
      identity,
      extra_dirs: extraDirs.map((d) => d.trim()).filter(Boolean),
    };
    if (await act(bridge.runtime.call("directLoadSet", payload), "External model roots saved")) {
      got.refresh();
      models.refresh();
    }
  };

  return (
    <Card
      title="External Model Roots & Dedup Guard"
      subtitle="Picker-first local root allow-list (max 8) mirroring DirectLoadSettings::validate with live runtime counts and Ollama/LM Studio overlap detection."
    >
      <div className="stack" style={{ gap: 12 }}>
        <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "center" }}>
          <Badge tone={validation.ok ? "ok" : "danger"}>
            {validation.ok ? "Valid settings" : `${validation.errors.length} error(s)`}
          </Badge>
          <Badge tone="neutral">{`Extra roots: ${extraDirs.length}/${MAX_EXTRA_MODEL_DIRS}`}</Badge>
          <Badge tone={ollamaEnabled ? "ok" : "neutral"}>
            {ollamaEnabled ? "Ollama discovery: ON" : "Ollama discovery: OFF"}
          </Badge>
          <Badge tone={lmstudioEnabled ? "ok" : "neutral"}>
            {lmstudioEnabled ? "LM Studio discovery: ON" : "LM Studio discovery: OFF"}
          </Badge>
          <Badge tone="info">{`ollama: ${counts.ollama}`}</Badge>
          <Badge tone="info">{`lmstudio: ${counts.lmstudio}`}</Badge>
          <Badge tone="neutral">{`local: ${counts.localFiles}`}</Badge>
          <Badge tone={counts.dirPrefix === 0 ? "ok" : "warn"}>
            {`dir-- duplicates: ${counts.dirPrefix}`}
          </Badge>
        </div>

        <div className="row" style={{ gap: 10, flexWrap: "wrap", alignItems: "flex-end" }}>
          <Button variant="primary" size="sm" onClick={() => void browseFolder()}>
            Browse folder…
          </Button>
          <Button size="sm" onClick={reload}>
            Reload
          </Button>
          <Button
            variant="primary"
            size="sm"
            disabled={!validation.ok}
            onClick={() => void saveSettings()}
          >
            Save settings
          </Button>
        </div>

        {got.error ? (
          <Callout tone="warn" title="Runtime settings unavailable">
            {got.error}
          </Callout>
        ) : null}

        {models.error ? (
          <Callout tone="warn" title="Model discovery unavailable">
            {models.error}
          </Callout>
        ) : null}

        <div className="row" style={{ gap: 10, flexWrap: "wrap", alignItems: "flex-end" }}>
          <Field label="Transcode Policy">
            <Select
              value={transcode}
              onChange={(e) => setTranscode(e.target.value as TranscodePolicy)}
              options={TRANSCODE_OPTIONS}
            />
          </Field>
          <Field label="Transcoded RAM Cap">
            <Select
              value={ramCapStr}
              onChange={(e) => setRamCapStr(e.target.value)}
              options={RAM_CAP_OPTIONS}
            />
          </Field>
          <Button size="sm" onClick={() => setOllamaEnabled((v) => !v)}>
            Toggle Ollama
          </Button>
          <Button size="sm" onClick={() => setLmstudioEnabled((v) => !v)}>
            Toggle LM Studio
          </Button>
        </div>

        <div className="row" style={{ gap: 10, flexWrap: "wrap", alignItems: "flex-end" }}>
          <Field label="Preset Model Root">
            <Select
              value={presetPick}
              onChange={(e) => setPresetPick(e.target.value)}
              options={PRESET_ROOTS}
            />
          </Field>
          <Button size="sm" onClick={() => addRoot(presetPick)}>
            Add Preset Root
          </Button>
          <Field label="Custom Local Root">
            <Input
              value={customPath}
              placeholder="E:\\AI\\Models"
              onChange={(e) => setCustomPath(e.target.value)}
            />
          </Field>
          <Button
            size="sm"
            onClick={() => {
              addRoot(customPath);
              setCustomPath("");
            }}
          >
            Add Custom Root
          </Button>
        </div>

        {extraDirs.length > 0 ? (
          <div className="stack" style={{ gap: 4 }}>
            {extraDirs.map((dir, i) => (
              <div key={`${dir}-${i}`} className="row" style={{ gap: 8, alignItems: "center" }}>
                <code className="small">{dir}</code>
                <Button size="sm" onClick={() => removeRoot(i)}>
                  Remove
                </Button>
              </div>
            ))}
          </div>
        ) : null}

        {validation.errors.map((err, i) => (
          <Callout key={`err-${i}`} tone="danger" title="Validation error">
            {err}
          </Callout>
        ))}

        {validation.warnings.map((warn, i) => (
          <Callout key={`warn-${i}`} tone="warn" title="Overlap / dedup notice">
            {warn}
          </Callout>
        ))}
      </div>
    </Card>
  );
}
