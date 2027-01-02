/**
 * File: claude-ui/src/components/SpatialBlueprintCard.tsx
 * Purpose: SPATIAL-01..03 (U39) — picker-first orthographic 2D blueprint preview
 *          and verifier-in-the-loop critic summary mirroring `spatial_core.rs`.
 * Security: renders plain React text and numeric SVG shapes only (`CWE-79`);
 *           displays mandatory PE/architect draft-only disclaimer; zero GPU probe
 *           and zero background timers (`CCR-1`/`CCR-5`).
 */
import { useMemo, useState } from "react";
import { Badge, Callout, Card, Field, Select } from "./ui";

type ProjectionId = "plan_top" | "front_elevation" | "side_elevation" | "cross_section";
type Discipline = "architecture" | "mechanical" | "structure" | "electrical";

interface BoxNode {
  id: string;
  label: string;
  discipline: Discipline;
  layer: string;
  origin: [number, number, number];
  size: [number, number, number];
}

interface SampleProject {
  id: string;
  label: string;
  scaleRatio: number;
  clashCount: number;
  watertight: boolean;
  nodes: BoxNode[];
}

const PROJECTS: SampleProject[] = [
  {
    id: "studio",
    label: "Simple: Single-room studio + HVAC duct (clean)",
    scaleRatio: 50,
    clashCount: 0,
    watertight: true,
    nodes: [
      { id: "wall-n", label: "North Wall", discipline: "architecture", layer: "A-WALL", origin: [0, 3000, 0], size: [4000, 150, 2700] },
      { id: "wall-s", label: "South Wall", discipline: "architecture", layer: "A-WALL", origin: [0, 0, 0], size: [4000, 150, 2700] },
      { id: "hvac", label: "Supply Duct", discipline: "mechanical", layer: "M-DUCT", origin: [500, 1100, 2300], size: [2600, 300, 250] },
      { id: "panel", label: "Breaker Panel", discipline: "electrical", layer: "E-PNL", origin: [3600, 180, 1200], size: [120, 400, 700] },
    ],
  },
  {
    id: "clash-demo",
    label: "Critic demo: HVAC duct clashing North Wall",
    scaleRatio: 50,
    clashCount: 1,
    watertight: true,
    nodes: [
      { id: "wall-n", label: "North Wall", discipline: "architecture", layer: "A-WALL", origin: [0, 3000, 0], size: [4000, 150, 2700] },
      { id: "hvac", label: "Supply Duct (CLASH)", discipline: "mechanical", layer: "M-DUCT", origin: [1000, 2900, 1000], size: [2000, 300, 250] },
    ],
  },
  {
    id: "bracket",
    label: "Mechanical: Ribbed mounting bracket (mm)",
    scaleRatio: 2,
    clashCount: 0,
    watertight: true,
    nodes: [
      { id: "base", label: "Base Plate", discipline: "structure", layer: "S-BASE", origin: [0, 0, 0], size: [180, 120, 16] },
      { id: "upright", label: "Vertical Flange", discipline: "mechanical", layer: "M-BODY", origin: [0, 0, 16], size: [18, 120, 110] },
      { id: "rib", label: "Gusset Rib", discipline: "mechanical", layer: "M-RIB", origin: [18, 54, 16], size: [90, 12, 72] },
    ],
  },
];

const PROJECTION_OPTIONS = [
  { value: "plan_top", label: "Plan Top (X-Y)" },
  { value: "front_elevation", label: "Front Elevation (X-Z)" },
  { value: "side_elevation", label: "Side Elevation (Y-Z)" },
  { value: "cross_section", label: "Cross Section (X-Z)" },
];

const DISC_COLOR: Record<Discipline, string> = {
  architecture: "#2563eb",
  mechanical: "#0f766e",
  structure: "#334155",
  electrical: "#d97706",
};

const AXES: Record<ProjectionId, [number, number]> = {
  plan_top: [0, 1],
  front_elevation: [0, 2],
  side_elevation: [1, 2],
  cross_section: [0, 2],
};

export function SpatialBlueprintCard() {
  const [projectId, setProjectId] = useState("studio");
  const [projection, setProjection] = useState<ProjectionId>("plan_top");

  const project = PROJECTS.find((p) => p.id === projectId) ?? PROJECTS[0];
  const [axU, axV] = AXES[projection];

  const layout = useMemo(() => {
    let minU = Infinity;
    let minV = Infinity;
    let maxU = -Infinity;
    let maxV = -Infinity;
    for (const n of project.nodes) {
      minU = Math.min(minU, n.origin[axU]);
      minV = Math.min(minV, n.origin[axV]);
      maxU = Math.max(maxU, n.origin[axU] + n.size[axU]);
      maxV = Math.max(maxV, n.origin[axV] + n.size[axV]);
    }
    const spanU = Math.max(1, maxU - minU);
    const spanV = Math.max(1, maxV - minV);
    const scale = Math.min(460 / spanU, 210 / spanV);
    const rects = project.nodes.map((n) => {
      const w = n.size[axU] * scale;
      const h = n.size[axV] * scale;
      const x = 36 + (n.origin[axU] - minU) * scale;
      const y = 24 + 210 - (n.origin[axV] - minV) * scale - h;
      return {
        id: n.id,
        label: n.label,
        layer: n.layer,
        color: DISC_COLOR[n.discipline],
        x,
        y,
        w,
        h,
        dimText: `${n.size[axU]}×${n.size[axV]} mm`,
      };
    });
    return { spanU, spanV, rects };
  }, [project, axU, axV]);

  return (
    <Card
      title="Spatial Blueprint & Critic Preview (SPATIAL-01..03)"
      subtitle="Exact rational millimeter orthographic projection + fail-closed critic summary matching spatial_core.rs (SVG/DXF ready)"
    >
      <div className="stack" style={{ gap: 10 }}>
        <Callout tone="warn">
          DRAFT DESIGN AID ONLY — NOT FOR CONSTRUCTION OR FABRICATION. Requires review and sign-off by a licensed architect / PE.
        </Callout>

        <div className="row" style={{ gap: 12, flexWrap: "wrap", alignItems: "flex-end" }}>
          <Field label="Sample SpatialDagV1 project" htmlFor="spatial-project">
            <Select
              id="spatial-project"
              value={projectId}
              onChange={(e) => setProjectId(e.target.value)}
              options={PROJECTS.map((p) => ({ value: p.id, label: p.label }))}
            />
          </Field>
          <Field label="Orthographic projection" htmlFor="spatial-proj">
            <Select
              id="spatial-proj"
              value={projection}
              onChange={(e) => setProjection(e.target.value as ProjectionId)}
              options={PROJECTION_OPTIONS}
            />
          </Field>
          <Badge tone={project.clashCount === 0 ? "ok" : "danger"}>
            {project.clashCount === 0 ? "Critic: PASS (0 clashes)" : `Critic: FAIL (${project.clashCount} clash)`}
          </Badge>
          <Badge tone={project.watertight ? "ok" : "danger"}>
            {project.watertight ? "Watertight manifold" : "Non-manifold"}
          </Badge>
          <Badge tone="neutral">{`Scale 1:${project.scaleRatio} · ${layout.spanU}×${layout.spanV} mm`}</Badge>
        </div>

        <svg
          width="100%"
          viewBox="0 0 540 276"
          role="img"
          aria-label={`Orthographic blueprint preview for ${project.label}`}
          style={{ maxWidth: 640, borderRadius: 8, background: "#f8fafc", border: "1px solid #cbd5e1" }}
        >
          {layout.rects.map((r) => (
            <g key={r.id}>
              <rect
                x={r.x.toFixed(1)}
                y={r.y.toFixed(1)}
                width={Math.max(4, r.w).toFixed(1)}
                height={Math.max(4, r.h).toFixed(1)}
                fill={r.color}
                fillOpacity={0.18}
                stroke={r.color}
                strokeWidth={1.6}
              />
              <text
                x={(r.x + 3).toFixed(1)}
                y={(r.y + 12).toFixed(1)}
                fontSize="9"
                fontFamily="monospace"
                fill="#0f172a"
              >
                {`${r.layer}: ${r.dimText}`}
              </text>
            </g>
          ))}
          <text x="16" y="262" fontSize="9" fontFamily="monospace" fill="#b91c1c">
            {`DRAFT ONLY | ${project.id} | UNITS: mm | SANDBOX: ISOLATED (CCR-6)`}
          </text>
        </svg>
      </div>
    </Card>
  );
}
