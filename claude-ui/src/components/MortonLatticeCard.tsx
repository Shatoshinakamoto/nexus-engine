/**
 * File: claude-ui/src/components/MortonLatticeCard.tsx
 * Purpose: Section A-4 / MATH-3D-04 — lightweight SVG preview of the bounded 63-bit Z-order
 *          Morton Mandelbulb density lattice (`mortonLattice.ts`). Uses zero GPU probing,
 *          zero background animation loops (`CCR-1`/`CCR-5`), and strict finite input caps.
 * Security: renders numeric SVG geometry and plain React text only (`CWE-79`).
 */
import { useMemo, useState } from "react";
import { MAX_GRID_DIM, sampleMandelbulbGrid } from "../lib/mortonLattice";
import { Badge, Card, Field, Select } from "./ui";

const DIM_OPTIONS = [
  { value: "4", label: "4 × 4 × 4 (64 pts)" },
  { value: "6", label: "6 × 6 × 6 (216 pts)" },
  { value: "8", label: "8 × 8 × 8 (512 pts)" },
];

const POWER_OPTIONS = [
  { value: "4", label: "Power 4" },
  { value: "6", label: "Power 6" },
  { value: "8", label: "Power 8 (classic)" },
  { value: "10", label: "Power 10" },
];

export function MortonLatticeCard() {
  const [dim, setDim] = useState("6");
  const [power, setPower] = useState("8");

  const samples = useMemo(() => {
    const d = Math.min(Math.max(2, Number(dim) || 6), MAX_GRID_DIM);
    const p = Math.min(Math.max(2, Number(power) || 8), 16);
    return sampleMandelbulbGrid(d, p, 14);
  }, [dim, power]);

  const interiorCount = useMemo(
    () => samples.filter((s) => s.escape < 0.25).length,
    [samples],
  );

  // Isometric 3D -> 2D projection, static (honours prefers-reduced-motion & CCR-5 idle CPU = 0).
  const projected = useMemo(
    () =>
      samples.map((s) => {
        const px = 140 + (s.x - s.z) * 58;
        const py = 105 + (s.x + s.z) * 26 - s.y * 54;
        const opacity = Math.max(0.12, 1 - s.escape * 0.85);
        const radius = s.escape < 0.25 ? 3.2 : 1.7;
        return { px, py, opacity, radius, morton: s.morton.toString(16) };
      }),
    [samples],
  );

  return (
    <Card
      title="3D Morton Z-order lattice preview (MATH-3D-04)"
      subtitle="Bounded CPU-only isometric projection matching hyperbolic_3d.rs (zero GPU probe, zero idle timer)"
    >
      <div className="stack" style={{ gap: 10 }}>
        <div className="row" style={{ gap: 12, flexWrap: "wrap", alignItems: "flex-end" }}>
          <Field label="Grid resolution" htmlFor="morton-dim">
            <Select id="morton-dim" value={dim} onChange={(e) => setDim(e.target.value)} options={DIM_OPTIONS} />
          </Field>
          <Field label="Fractal power" htmlFor="morton-power">
            <Select id="morton-power" value={power} onChange={(e) => setPower(e.target.value)} options={POWER_OPTIONS} />
          </Field>
          <Badge tone="info">{`${samples.length} pts · ${interiorCount} dense interior`}</Badge>
        </div>

        <svg
          width="100%"
          viewBox="0 0 280 210"
          role="img"
          aria-label={`Isometric 3D Mandelbulb Morton lattice showing ${samples.length} points`}
          style={{
            maxWidth: 420,
            borderRadius: 8,
            background: "var(--surface-2, rgba(128,128,128,0.08))",
          }}
        >
          {projected.map((pt) => (
            <circle
              key={pt.morton}
              cx={pt.px.toFixed(1)}
              cy={pt.py.toFixed(1)}
              r={pt.radius}
              fill="currentColor"
              fillOpacity={pt.opacity.toFixed(2)}
            />
          ))}
        </svg>

        <div className="small muted">
          Points are ordered by 63-bit Z-order Morton code so nearby 3D coordinates map to nearby cache positions.
          Static rendering avoids background CPU/GPU contention (CCR-1 / CCR-5).
        </div>
      </div>
    </Card>
  );
}
