/**
 * File: claude-ui/src/components/WaitPackSpecCard.tsx
 * Purpose: Picker-first (`CCR-3`) Desktop panel for U40/U42 (`CCR-2` no CLI-only switches):
 *   - Domain Starter Pack selector (10 domains) + Hardware Profile selector (Nvidia, AMD,
 *     Apple, Intel, CPU Low-RAM) + VRAM headroom check (zero silent downloads).
 *   - Parallel `WaitBoard` timer preview (`1..=900 s`, max 16 active, event wakeups).
 *   - `SPEC2PROJ` Markdown-only project DAG planner preview.
 * Security: renders React text nodes only (`CWE-79`); sends no background timers or
 *           unsolicited network traffic (`CCR-1`, `CCR-5`).
 */
import { useMemo, useState } from "react";
import { numberChoices } from "../lib/pickers";
import { NumberInput } from "./pickers";
import { Badge, Button, Callout, Card, Field, Input, Select, TextArea } from "./ui";

type HardwareId =
  | "nvidia-cuda"
  | "amd-rocm-vulkan-dml"
  | "apple-metal-mlx"
  | "intel-xpu-openvino"
  | "cpu-low-ram";

interface PackDef {
  id: string;
  title: string;
  draftBanner: boolean;
  mcpIds: string[];
  roles: string[];
  minVramMbHint: number;
}

const DOMAIN_PACKS: PackDef[] = [
  { id: "pack-polyglot-dev", title: "Polyglot Software, Systems, OS & Networking", draftBanner: false, mcpIds: ["core-fs", "core-git-github", "code-intel-pack", "docs-context7", "security-semgrep", "sandbox-exec-e2b"], roles: ["coder", "fast-router", "reviewer-judge", "embeddings"], minVramMbHint: 6144 },
  { id: "pack-security-audit", title: "Authorized Security Audit & Kernel Patch Lab", draftBanner: false, mcpIds: ["security-semgrep", "infra-containers-ro", "sandbox-exec-e2b"], roles: ["reasoning-audit", "coder", "cross-family-judge"], minVramMbHint: 10240 },
  { id: "pack-cad-3dprint", title: "AutoCAD, Parametric CAD & 3D Printing", draftBanner: true, mcpIds: ["cad-3dcraft-rust", "core-fs"], roles: ["spatial-cad-coder", "vision", "parametric-critic"], minVramMbHint: 4096 },
  { id: "pack-blender-vfx", title: "Blender 3D Modeling, Rigging, Animation & VFX", draftBanner: false, mcpIds: ["cad-blender-cli", "core-fs"], roles: ["vision", "script-coder", "fast-router"], minVramMbHint: 6144 },
  { id: "pack-gamedev-ue5", title: "Game Dev (UE5 Blueprints, Unity 6, Godot 4)", draftBanner: true, mcpIds: ["gamedev-unreal-ue5", "gamedev-unity-godot", "cad-blender-cli", "code-intel-pack"], roles: ["agentic-coder", "spatial-planner", "asset-reviewer"], minVramMbHint: 6144 },
  { id: "pack-audio-music", title: "Music Production, DAW Automation & Voice/Audio", draftBanner: false, mcpIds: ["core-fs", "docs-convert-md"], roles: ["audio-multimodal", "fast-assistant"], minVramMbHint: 2048 },
  { id: "pack-video-design", title: "Video Editing, UI/UX & 2D Vector Design", draftBanner: false, mcpIds: ["design-figma-context", "diagrams-excalidraw", "docs-convert-md"], roles: ["vision-multimodal", "design-coder"], minVramMbHint: 4096 },
  { id: "pack-data-research", title: "Data Analysis, SQL/DuckDB & Open Research", draftBanner: false, mcpIds: ["data-sql-readonly", "data-jupyter-sandbox", "search-arxiv-searxng", "memory-vector-qdrant"], roles: ["reasoning", "embeddings", "citation-judge"], minVramMbHint: 4096 },
  { id: "pack-docs-architecture", title: "Technical Docs, Diagrams, Specs & Knowledge Bases", draftBanner: false, mcpIds: ["docs-context7", "docs-convert-md", "diagrams-excalidraw", "productivity-obsidian"], roles: ["assistant", "embeddings", "fast-router"], minVramMbHint: 4096 },
  { id: "pack-ml-finetune", title: "ML Evaluation, LoRA Fine-Tuning & Dataset Hygiene", draftBanner: false, mcpIds: ["data-jupyter-sandbox", "code-intel-pack", "sandbox-exec-e2b", "core-fs"], roles: ["reasoning", "fast-router", "cross-family-judge"], minVramMbHint: 4096 },
];

const HW_OPTIONS: { value: HardwareId; label: string }[] = [
  { value: "nvidia-cuda", label: "NVIDIA CUDA" },
  { value: "amd-rocm-vulkan-dml", label: "AMD ROCm / Vulkan / DirectML" },
  { value: "apple-metal-mlx", label: "Apple Metal / MLX" },
  { value: "intel-xpu-openvino", label: "Intel XPU / OpenVINO" },
  { value: "cpu-low-ram", label: "CPU / Low-RAM" },
];

const DEFAULT_SPEC = `- [ ] schema | deps: none | files: src/types.rs
- [ ] api | deps: schema | files: src/api.rs
- [ ] ui | deps: schema | files: src/ui.rs
- [ ] wire | deps: api, ui | files: src/main.rs`;

interface ToolchainDef {
  id: string;
  label: string;
  devCheckOnly: boolean;
  experimentalWindows: boolean;
  note: string;
}

const TOOLCHAIN_OPTIONS: ToolchainDef[] = [
  { id: "rust-cargo", label: "Rust / Cargo (Release)", devCheckOnly: false, experimentalWindows: false, note: "MIT/Apache-2.0 · Release eligible" },
  { id: "go-toolchain", label: "Go Compiler & Vet (Release)", devCheckOnly: false, experimentalWindows: false, note: "BSD-3-Clause · Release eligible" },
  { id: "clang-gcc-msvc", label: "Clang / GCC / MSVC (C/C++ Release)", devCheckOnly: false, experimentalWindows: false, note: "Release eligible" },
  { id: "node-ts", label: "Node.js / TypeScript (tsc --noEmit)", devCheckOnly: false, experimentalWindows: false, note: "Release eligible" },
  { id: "python-uv", label: "Python / uv / pytest", devCheckOnly: false, experimentalWindows: false, note: "Release eligible" },
  { id: "blood-check-exp", label: "Blood Checker (Experimental, Opt-In)", devCheckOnly: true, experimentalWindows: true, note: "MIT · Windows experimental · Review blood lint --fix diffs (#4980)" },
  { id: "ftlc-dev-check", label: "FTLC C/C++ Fast Dev-Check Only", devCheckOnly: true, experimentalWindows: true, note: "MIT+runtime exc · Blocked from release builds (use Clang/GCC/MSVC)" },
];

interface LocalWait {
  id: string;
  label: string;
  durationSecs: number;
  wakeOn: string;
}

export function WaitPackSpecCard() {
  const [packId, setPackId] = useState(DOMAIN_PACKS[0].id);
  const [hardware, setHardware] = useState<HardwareId>("nvidia-cuda");
  const [toolchainId, setToolchainId] = useState(TOOLCHAIN_OPTIONS[0].id);
  const [vramMb, setVramMb] = useState("12288");
  const [waitLabel, setWaitLabel] = useState("ci-build");
  const [waitSecs, setWaitSecs] = useState("120");
  const [waitEvent, setWaitEvent] = useState("ci_done");
  const [stagedWaits, setStagedWaits] = useState<LocalWait[]>([]);
  const [specMd, setSpecMd] = useState(DEFAULT_SPEC);

  const selectedPack = useMemo(
    () => DOMAIN_PACKS.find((p) => p.id === packId) ?? DOMAIN_PACKS[0],
    [packId],
  );

  const selectedToolchain = useMemo(
    () => TOOLCHAIN_OPTIONS.find((t) => t.id === toolchainId) ?? TOOLCHAIN_OPTIONS[0],
    [toolchainId],
  );

  const fitsBudget = useMemo(() => {
    const avail = Number(vramMb);
    if (!Number.isFinite(avail) || avail <= 0) return false;
    const usable = Math.floor((avail * 85) / 100);
    return selectedPack.minVramMbHint <= usable;
  }, [vramMb, selectedPack]);

  const parsedWaves = useMemo(() => {
    const lines = specMd
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l.startsWith("- [ ] ") || l.startsWith("* [ ] "));
    const tasks = lines
      .map((line) => {
        const body = line.slice(6);
        const parts = body.split("|").map((p) => p.trim());
        const id = parts[0];
        if (!id) return null;
        let deps: string[] = [];
        let files: string[] = [];
        for (const seg of parts.slice(1)) {
          if (seg.startsWith("deps:")) {
            deps = seg.slice(5).split(",").map((s) => s.trim()).filter((s) => s && s !== "none");
          } else if (seg.startsWith("files:")) {
            files = seg.slice(6).split(",").map((s) => s.trim()).filter((s) => s && s !== "none");
          }
        }
        return { id, deps, files };
      })
      .filter((t): t is { id: string; deps: string[]; files: string[] } => t !== null);
    return tasks;
  }, [specMd]);

  const stageWait = () => {
    const secs = Math.floor(Number(waitSecs));
    const label = waitLabel.trim();
    if (!label || !Number.isFinite(secs) || secs < 1 || secs > 900 || stagedWaits.length >= 16) return;
    setStagedWaits((prev) => [
      ...prev,
      { id: `wt-${String(prev.length + 1).padStart(6, "0")}`, label, durationSecs: secs, wakeOn: waitEvent.trim() },
    ]);
  };

  return (
    <Card
      title="Starter Packs, Parallel WaitBoard & SPEC2PROJ (U40 / U42)"
      subtitle="Picker-first controls for 10 opt-in domain packs, 5 hardware targets, non-interrupting parallel waits (1..900 s), and Markdown-only DAG planning"
    >
      <div className="stack" style={{ gap: 14 }}>
        <div className="row" style={{ gap: 10, flexWrap: "wrap", alignItems: "flex-end" }}>
          <Field label="Domain Starter Pack (opt-in, zero silent download)">
            <Select
              value={packId}
              onChange={(e) => setPackId(e.target.value)}
              options={DOMAIN_PACKS.map((p) => ({ value: p.id, label: p.title }))}
            />
          </Field>
          <Field label="Hardware Target Profile">
            <Select value={hardware} onChange={(e) => setHardware(e.target.value as HardwareId)} options={HW_OPTIONS} />
          </Field>
          <Field label="Opt-In Toolchain (Dual-Compiler Safe)">
            <Select
              value={toolchainId}
              onChange={(e) => setToolchainId(e.target.value)}
              options={TOOLCHAIN_OPTIONS.map((t) => ({ value: t.id, label: t.label }))}
            />
          </Field>
          <Field label="Available VRAM / RAM (MB)">
            <NumberInput value={vramMb} onChange={(e) => setVramMb(e.target.value)} placeholder="12288" min={0} step={1024} choices={numberChoices([8192, 12288, 16384, 24576], "MB")} />
          </Field>
        </div>

        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Badge tone="neutral">{`Pack: ${selectedPack.id}`}</Badge>
          <Badge tone="info">{`Hardware: ${hardware}`}</Badge>
          <Badge tone={selectedToolchain.devCheckOnly ? "warn" : "ok"}>
            {selectedToolchain.devCheckOnly
              ? `${selectedToolchain.id} (dev-check only)`
              : `${selectedToolchain.id} (release eligible)`}
          </Badge>
          {selectedToolchain.experimentalWindows && (
            <Badge tone="warn">Experimental on Windows</Badge>
          )}
          <Badge tone={fitsBudget ? "ok" : "warn"}>
            {fitsBudget
              ? `Fits 85% headroom (hint ${selectedPack.minVramMbHint} MB)`
              : `Tight memory budget (hint ${selectedPack.minVramMbHint} MB)`}
          </Badge>
          {selectedPack.draftBanner && (
            <Badge tone="warn">Draft-only PE / licensed review required</Badge>
          )}
        </div>

        <Callout tone="info">
          {`Opt-in MCP IDs: ${selectedPack.mcpIds.join(", ")} · Model roles: ${selectedPack.roles.join(", ")} · Toolchain: ${selectedToolchain.note}. Offline llms.txt: GET /v1/nexus/packs/llms-txt?pack_id=${selectedPack.id} · Toolchains: GET /v1/nexus/toolchains · Media packs (opt-in, zero silent download): GET /v1/nexus/media-packs · Autonomous safety / 4-bucket KV / SmolSwarm gates: POST /v1/nexus/openlife/evaluate, /v1/nexus/kv/validate-receipt, /v1/nexus/swarm/validate-board.`}
        </Callout>

        <div className="row" style={{ gap: 10, flexWrap: "wrap", alignItems: "flex-end" }}>
          <Field label="Parallel Wait Label">
            <Input value={waitLabel} onChange={(e) => setWaitLabel(e.target.value)} placeholder="ci-build" />
          </Field>
          <Field label="Duration (1–900 s)">
            <NumberInput value={waitSecs} onChange={(e) => setWaitSecs(e.target.value)} placeholder="120" min={1} max={900} step={1} choices={numberChoices([30, 120, 300, 900], "seconds")} />
          </Field>
          <Field label="Wake Event ID">
            <Input value={waitEvent} onChange={(e) => setWaitEvent(e.target.value)} placeholder="ci_done" />
          </Field>
          <Button onClick={stageWait} disabled={stagedWaits.length >= 16}>
            Stage Wait Timer
          </Button>
        </div>

        {stagedWaits.length > 0 && (
          <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
            {stagedWaits.map((w) => (
              <Badge key={w.id} tone="info">
                {`${w.id}: ${w.label} (${w.durationSecs}s${w.wakeOn ? `, wake:${w.wakeOn}` : ""})`}
              </Badge>
            ))}
          </div>
        )}

        <Field label="SPEC2PROJ Markdown-only Task Plan">
          <TextArea value={specMd} onChange={(e) => setSpecMd(e.target.value)} rows={4} />
        </Field>
        <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
          <Badge tone="ok">{`${parsedWaves.length} tasks parsed`}</Badge>
          {parsedWaves.map((t) => (
            <Badge key={t.id} tone="neutral">
              {`${t.id}${t.deps.length ? ` ← ${t.deps.join("+")}` : " (ready)"}`}
            </Badge>
          ))}
        </div>
      </div>
    </Card>
  );
}
