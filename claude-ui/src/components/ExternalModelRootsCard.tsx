/**
 * File: claude-ui/src/components/ExternalModelRootsCard.tsx
 * Purpose: Picker-first (`CCR-2`, `CCR-3`) external model roots manager mirroring
 *          `DirectLoadSettings::validate` (`direct_load.rs`): preset store toggles,
 *          transcode/RAM-cap pickers, extra local root validation (<= 8), and
 *          Ollama/LM Studio overlap warnings preventing ghost `dir--` aliases.
 * Security: React text nodes only (`CWE-79`); client-side path checks mirror server
 *           rules (`CWE-20`, `CWE-22`, `CWE-918`); zero background polling (`CCR-5`).
 */
import { useMemo, useState } from "react";
import { Badge, Button, Callout, Card, Field, Input, Select } from "./ui";
import {
  MAX_EXTRA_MODEL_DIRS,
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
  { value: "C:\\Users\\john1\\.lmstudio\\models", label: "LM Studio store (.lmstudio\\models)" },
  { value: "D:\\Models\\GGUF", label: "Local GGUF library (D:\\Models\\GGUF)" },
];

export function ExternalModelRootsCard() {
  const [transcode, setTranscode] = useState<TranscodePolicy>("q8_0");
  const [ramCapStr, setRamCapStr] = useState("");
  const [ollamaEnabled, setOllamaEnabled] = useState(true);
  const [lmstudioEnabled, setLmstudioEnabled] = useState(true);
  const [presetPick, setPresetPick] = useState(PRESET_ROOTS[2].value);
  const [customPath, setCustomPath] = useState("");
  const [extraDirs, setExtraDirs] = useState<string[]>([]);

  const validation = useMemo(
    () =>
      validateExternalModelRoots(
        {
          enabled: true,
          transcode,
          maxTranscodedMb: ramCapStr === "" ? null : Number(ramCapStr),
          ollama: ollamaEnabled,
          lmstudio: lmstudioEnabled,
          extraDirs,
        },
        {
          ollamaDir: "A:\\OllamaModels",
          lmstudioDir: "C:\\Users\\john1\\.lmstudio\\models",
        },
      ),
    [transcode, ramCapStr, ollamaEnabled, lmstudioEnabled, extraDirs],
  );

  const addRoot = (candidate: string) => {
    const trimmed = candidate.trim();
    if (!trimmed) return;
    setExtraDirs((prev) => [...prev, trimmed]);
  };

  const removeRoot = (idx: number) => {
    setExtraDirs((prev) => prev.filter((_, i) => i !== idx));
  };

  return (
    <Card
      title="External Model Roots & Dedup Guard"
      subtitle="Picker-first local root allow-list (max 8) mirroring DirectLoadSettings::validate with Ollama/LM Studio overlap detection."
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
        </div>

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
