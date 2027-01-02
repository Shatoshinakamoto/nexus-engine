/**
 * File: claude-ui/src/components/Cad3DStudioCard.tsx
 * Purpose: 3DCAD-03 (U36) — picker-first planner card for Meta SAM 3D (Body & Objects),
 *          generative 3D meshes (TRELLIS.2, Hunyuan3D), parametric B-Rep CAD (build123d,
 *          CadQuery, OpenSCAD CLI-only), BIM (IfcOpenShell), and Blender DCC conversion.
 *          Mirrors `crates/nexus-runtime/src/cad_3d_interchange.rs` with zero GPU probing,
 *          zero background timers (`CCR-1`/`CCR-5`), and explicit consent/sandbox gates (`CCR-6`).
 * Security: renders plain React text only (`CWE-79`), never spawns subprocesses or runs
 *          generated Python/bpy code, and surfaces license/region/sandbox warnings before execution.
 */
import { useMemo, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { Badge, Button, Callout, Card, Field, Input, Select, Switch } from "./ui";

type TrackId = "reconstructive" | "generative_mesh" | "generative_parametric_cad" | "architectural_bim" | "dcc_convert";
type TargetPresetId = "blender" | "cinema4d" | "autocad" | "fusion_solidworks" | "revit_bim" | "robotics_urdf" | "print_3d";
type SandboxId = "bubblewrap" | "rootless_container" | "micro_vm";

interface BackendOption {
  id: string;
  label: string;
  track: TrackId;
  license: string;
  needsConsent: boolean;
  needsRegionAck: boolean;
  copyleftSubprocessOnly: boolean;
  vramMib: number;
  diskMib: number;
  supportsText: boolean;
  outputs: string[];
}

const BACKENDS: BackendOption[] = [
  {
    id: "sam-3d-body",
    label: "Meta SAM 3D Body (MHR rig)",
    track: "reconstructive",
    license: "SAM-License",
    needsConsent: true,
    needsRegionAck: false,
    copyleftSubprocessOnly: true,
    vramMib: 8192,
    diskMib: 6500,
    supportsText: false,
    outputs: ["glb", "ply"],
  },
  {
    id: "sam-3d-objects",
    label: "Meta SAM 3D Objects (DiT layout)",
    track: "reconstructive",
    license: "SAM-License",
    needsConsent: true,
    needsRegionAck: false,
    copyleftSubprocessOnly: true,
    vramMib: 12288,
    diskMib: 11000,
    supportsText: false,
    outputs: ["glb", "obj", "fbx", "ply"],
  },
  {
    id: "trellis2",
    label: "Microsoft TRELLIS.2 (4B O-Voxel PBR)",
    track: "generative_mesh",
    license: "MIT",
    needsConsent: false,
    needsRegionAck: false,
    copyleftSubprocessOnly: true,
    vramMib: 16384,
    diskMib: 18000,
    supportsText: true,
    outputs: ["glb", "gltf", "obj", "ply"],
  },
  {
    id: "hunyuan3d",
    label: "Tencent Hunyuan3D (region-gated)",
    track: "generative_mesh",
    license: "Community",
    needsConsent: true,
    needsRegionAck: true,
    copyleftSubprocessOnly: true,
    vramMib: 12288,
    diskMib: 14000,
    supportsText: true,
    outputs: ["glb", "obj"],
  },
  {
    id: "build123d",
    label: "build123d / Open CASCADE (B-Rep CAD)",
    track: "generative_parametric_cad",
    license: "Apache-2.0",
    needsConsent: false,
    needsRegionAck: false,
    copyleftSubprocessOnly: false,
    vramMib: 0,
    diskMib: 600,
    supportsText: true,
    outputs: ["step", "iges", "dxf", "stl", "3mf", "glb", "urdf"],
  },
  {
    id: "cadquery",
    label: "CadQuery / Open CASCADE (B-Rep CAD)",
    track: "generative_parametric_cad",
    license: "Apache-2.0",
    needsConsent: false,
    needsRegionAck: false,
    copyleftSubprocessOnly: false,
    vramMib: 0,
    diskMib: 650,
    supportsText: true,
    outputs: ["step", "iges", "dxf", "stl", "3mf"],
  },
  {
    id: "openscad",
    label: "OpenSCAD CLI (CSG, GPLv2 subprocess)",
    track: "generative_parametric_cad",
    license: "GPL-2.0-only",
    needsConsent: false,
    needsRegionAck: false,
    copyleftSubprocessOnly: true,
    vramMib: 0,
    diskMib: 120,
    supportsText: true,
    outputs: ["scad", "stl", "3mf", "dxf"],
  },
  {
    id: "ifcopenshell",
    label: "IfcOpenShell CLI (BIM/IFC, LGPL subprocess)",
    track: "architectural_bim",
    license: "LGPL-3.0-or-later",
    needsConsent: false,
    needsRegionAck: false,
    copyleftSubprocessOnly: true,
    vramMib: 0,
    diskMib: 450,
    supportsText: true,
    outputs: ["ifc", "dxf"],
  },
  {
    id: "blender-cli",
    label: "Blender headless CLI (GPL subprocess)",
    track: "dcc_convert",
    license: "GPL-3.0-or-later",
    needsConsent: false,
    needsRegionAck: false,
    copyleftSubprocessOnly: true,
    vramMib: 0,
    diskMib: 1200,
    supportsText: false,
    outputs: ["glb", "gltf", "usd", "usdz", "fbx", "obj", "ply", "stl"],
  },
];

const TRACK_OPTIONS: { value: TrackId; label: string }[] = [
  { value: "reconstructive", label: "Reconstructive (SAM 3D Body / Objects)" },
  { value: "generative_mesh", label: "Generative 3D mesh (TRELLIS.2 / Hunyuan3D)" },
  { value: "generative_parametric_cad", label: "Parametric CAD & blueprints (B-Rep / CSG)" },
  { value: "architectural_bim", label: "Architectural BIM (IFC)" },
  { value: "dcc_convert", label: "DCC convert & rig (Blender CLI)" },
];

const PRESET_FORMATS: Record<TargetPresetId, string[]> = {
  blender: ["glb", "usd", "fbx", "obj", "ply"],
  cinema4d: ["usd", "fbx", "gltf", "glb", "obj"],
  autocad: ["dxf", "step", "iges"],
  fusion_solidworks: ["step", "iges", "3mf", "stl"],
  revit_bim: ["ifc", "dxf"],
  robotics_urdf: ["urdf", "glb", "stl"],
  print_3d: ["3mf", "stl", "obj"],
};

const TARGET_OPTIONS: { value: TargetPresetId; label: string }[] = [
  { value: "blender", label: "Blender (.glb / .usd / .fbx / .obj / .ply)" },
  { value: "cinema4d", label: "Cinema 4D (.usd / .fbx / .gltf / .glb)" },
  { value: "autocad", label: "AutoCAD (.dxf / .step / .iges)" },
  { value: "fusion_solidworks", label: "Autodesk Fusion / SolidWorks / Rhino (.step / .iges)" },
  { value: "revit_bim", label: "Autodesk Revit / BIM (.ifc / .dxf)" },
  { value: "robotics_urdf", label: "Robotics / URDF (.urdf / .glb / .stl)" },
  { value: "print_3d", label: "3D Print (.3mf / .stl / .obj)" },
];

const SANDBOX_OPTIONS: { value: SandboxId; label: string }[] = [
  { value: "rootless_container", label: "Rootless Podman / Docker (no network)" },
  { value: "bubblewrap", label: "Bubblewrap sandbox (Linux)" },
  { value: "micro_vm", label: "MicroVM (Firecracker / QEMU)" },
];

const EXACT_CAD_FORMATS = new Set(["step", "iges", "dxf", "ifc", "urdf", "scad"]);

export function Cad3DStudioCard() {
  const bridge = useBridge();
  const [track, setTrack] = useState<TrackId>("reconstructive");
  const [backendId, setBackendId] = useState("sam-3d-body");
  const [targetApp, setTargetApp] = useState<TargetPresetId>("blender");
  const [sandbox, setSandbox] = useState<SandboxId>("rootless_container");
  const [inputPath, setInputPath] = useState("");
  const [prompt, setPrompt] = useState("");
  const [licenseAccepted, setLicenseAccepted] = useState(false);
  const [regionAck, setRegionAck] = useState(false);
  const [gpuConsent, setGpuConsent] = useState(false);

  const trackBackends = useMemo(() => BACKENDS.filter((b) => b.track === track), [track]);
  const backend = useMemo(
    () => trackBackends.find((b) => b.id === backendId) ?? trackBackends[0] ?? BACKENDS[0],
    [trackBackends, backendId],
  );

  const matchedFormats = useMemo(
    () => PRESET_FORMATS[targetApp].filter((f) => backend.outputs.includes(f)),
    [targetApp, backend],
  );

  const wantsExactCad = useMemo(
    () => PRESET_FORMATS[targetApp].some((f) => EXACT_CAD_FORMATS.has(f)),
    [targetApp],
  );
  const hasExactCadOutput = useMemo(
    () => matchedFormats.some((f) => EXACT_CAD_FORMATS.has(f)),
    [matchedFormats],
  );

  const readyToPlan =
    (!backend.needsConsent || licenseAccepted) &&
    (!backend.needsRegionAck || regionAck) &&
    (backend.vramMib === 0 || gpuConsent) &&
    matchedFormats.length > 0 &&
    (inputPath.trim().length > 0 || (backend.supportsText && prompt.trim().length > 0));

  const onTrackChange = (next: TrackId) => {
    setTrack(next);
    const first = BACKENDS.find((b) => b.track === next);
    if (first) {
      setBackendId(first.id);
      setLicenseAccepted(false);
      setRegionAck(false);
      setGpuConsent(false);
    }
  };

  const browseInput = async () => {
    const r = await bridge.dialog.pickFile();
    if (!r.cancelled && r.paths[0]) setInputPath(r.paths[0]);
  };

  return (
    <Card
      title="3D Reconstruction, Generative 3D & Parametric CAD Studio (3DCAD-01..03)"
      subtitle="Picker-first planner matching cad_3d_interchange.rs — no silent weight downloads, no host script execution, zero idle GPU work"
    >
      <div className="stack" style={{ gap: 12 }}>
        <div className="row" style={{ gap: 12, flexWrap: "wrap", alignItems: "flex-end" }}>
          <Field label="Workflow track" htmlFor="cad3d-track">
            <Select id="cad3d-track" value={track} onChange={(e) => onTrackChange(e.target.value as TrackId)} options={TRACK_OPTIONS} />
          </Field>
          <Field label="Model / engine" htmlFor="cad3d-backend">
            <Select
              id="cad3d-backend"
              value={backend.id}
              onChange={(e) => {
                setBackendId(e.target.value);
                setLicenseAccepted(false);
                setRegionAck(false);
                setGpuConsent(false);
              }}
              options={trackBackends.map((b) => ({ value: b.id, label: b.label }))}
            />
          </Field>
          <Field label="Target app preset" htmlFor="cad3d-target">
            <Select
              id="cad3d-target"
              value={targetApp}
              onChange={(e) => setTargetApp(e.target.value as TargetPresetId)}
              options={TARGET_OPTIONS}
            />
          </Field>
          <Field label="Isolation boundary (CCR-6)" htmlFor="cad3d-sandbox">
            <Select id="cad3d-sandbox" value={sandbox} onChange={(e) => setSandbox(e.target.value as SandboxId)} options={SANDBOX_OPTIONS} />
          </Field>
        </div>

        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Badge tone={backend.needsConsent ? "warn" : "ok"}>{`License: ${backend.license}`}</Badge>
          <Badge tone={backend.vramMib > 0 ? "info" : "neutral"}>
            {backend.vramMib > 0 ? `Est. VRAM: ${Math.round(backend.vramMib / 1024)} GiB` : "CPU only"}
          </Badge>
          <Badge tone="neutral">{`Disk pack: ~${(backend.diskMib / 1000).toFixed(1)} GB (opt-in)`}</Badge>
          {backend.copyleftSubprocessOnly ? <Badge tone="neutral">Arm&apos;s-length CLI subprocess</Badge> : null}
          <Badge tone={readyToPlan ? "ok" : "neutral"}>{readyToPlan ? "Plan valid" : "Awaiting consent/input"}</Badge>
        </div>

        <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "flex-end" }}>
          <Field label="Reference image, video, or model/CAD file" htmlFor="cad3d-input" help="Pick locally via native dialog (CCR-3) or enter path manually">
            <Input
              id="cad3d-input"
              value={inputPath}
              onChange={(e) => setInputPath(e.target.value)}
              placeholder="Select local .png, .mp4, .glb, .step, or .dxf"
              style={{ minWidth: 280 }}
            />
          </Field>
          <Button size="sm" variant="ghost" icon="folder" onClick={() => void browseInput()}>
            Browse…
          </Button>
        </div>

        {backend.supportsText ? (
          <Field label="Prompt / dimensions / constraints (optional when file selected)" htmlFor="cad3d-prompt">
            <Input
              id="cad3d-prompt"
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              placeholder="e.g. M6 L-bracket 40×40×5 mm with two countersunk holes"
            />
          </Field>
        ) : null}

        <div className="stack" style={{ gap: 6 }}>
          {backend.needsConsent ? (
            <Switch
              checked={licenseAccepted}
              onChange={setLicenseAccepted}
              label={`I accept the ${backend.license} terms for ${backend.id} (no weights are silently bundled).`}
            />
          ) : null}
          {backend.needsRegionAck ? (
            <Switch
              checked={regionAck}
              onChange={setRegionAck}
              label="I reviewed regional and MAU restrictions for this community license."
            />
          ) : null}
          {backend.vramMib > 0 ? (
            <Switch
              checked={gpuConsent}
              onChange={setGpuConsent}
              label={`Allow TDR-safe GPU use for this job (estimated ${Math.round(backend.vramMib / 1024)} GiB VRAM).`}
            />
          ) : null}
        </div>

        {matchedFormats.length === 0 ? (
          <Callout tone="warn">
            {`${backend.id} does not natively export the preferred formats for ${targetApp}. Switch backend (e.g. build123d for .step/.dxf or Blender CLI for .usd/.fbx/.glb).`}
          </Callout>
        ) : wantsExactCad && !hasExactCadOutput ? (
          <Callout tone="info">
            {`Selected outputs (${matchedFormats.map((f) => `.${f}`).join(", ")}) are polygon meshes, not exact B-Rep CAD/BIM solids. Use build123d, CadQuery, OpenSCAD, or IfcOpenShell for editable engineering geometry.`}
          </Callout>
        ) : (
          <div className="small muted">
            {`Matched interchange exports: ${matchedFormats.map((f) => `.${f}`).join(", ")} · Execution stays inside ${sandbox} (runner wiring is 3DCAD-04..06).`}
          </div>
        )}
      </div>
    </Card>
  );
}
