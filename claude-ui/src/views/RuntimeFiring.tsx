/**
 * File: claude-ui/src/views/RuntimeFiring.tsx
 * Purpose: Runtime → Neural firing tab (fourth mode CAP-114, "Live 3D Neural Firing Telemetry",
 *          docs/features/neural-firing-view.md): a live 3D view of which FFN cells of the loaded model fire while it
 *          thinks. Each point is one (layer, cell) whose activation norm was among the strongest of its layer for a
 *          token; size and brightness follow the norm, colour follows surprise (blue = usual, red = firing harder than
 *          that cell usually does). Layers run front to back, a layer's cells sit on a ring, the model turns slowly.
 * Inputs: `firingRecent` (GET /v1/nexus/telemetry/firing?after=<id>) polled every POLL_MS with a cursor, and
 *         `firingCapture` (POST /v1/nexus/telemetry/firing/capture {enabled}) for the Start / Stop button.
 * Security:
 *  - Both routes are management routes: the runtime refuses a foreign Origin or Host (CWE-346). The runtime this app
 *    starts has no management token. Capture is off by default and only this button or the API turns it on.
 *  - Frames are length-, magic- and SHA-256-checked in lib/firing.ts before use; a bad frame is dropped (CWE-345).
 *  - The scene is capped (MAX_POINTS) and drawing / polling stop while the tab is hidden (CWE-400).
 *  - Only numbers are drawn onto a canvas; no runtime text is put into the DOM except fixed labels (CWE-79).
 * Dependencies: React, the shared component kit, lib/firing.ts. No 3D library: a 2D canvas with a small perspective
 *               projection keeps the dependency list short (CLAUDE.md §2).
 */

import { useEffect, useRef, useState } from "react";
import { Badge, Button, Callout, Card, Segmented, Stat, fmtNumber } from "../components/ui";
import { useBridge } from "../lib/bridge-context";
import { addToScene, b64ToBytes, decodeFiringFrame, emptyScene, parseFiringPage, project, type ProjectionMode, type Scene } from "../lib/firing";

/** Poll interval: new frames arrive about 10 times a second; the canvas itself redraws on every display frame. */
const POLL_MS = 100;
/** One full turn of the model takes this long. */
const TURN_MS = 24_000;

/** Runtime → Neural firing tab. */
export function Firing() {
  const bridge = useBridge();
  const canvas = useRef<HTMLCanvasElement | null>(null);
  const scene = useRef<Scene>(emptyScene());
  const after = useRef(0);
  const [enabled, setEnabled] = useState(false);
  const [busy, setBusy] = useState(false);
  const [mode, setMode] = useState<ProjectionMode>("ring");
  const modeRef = useRef<ProjectionMode>("ring");
  modeRef.current = mode;
  const [error, setError] = useState<string | null>(null);
  const [counts, setCounts] = useState({ events: 0, missed: 0, bad: 0, layers: 0, cellSize: 64, topCells: 16 });

  // Poll the page route with a cursor; decode and add each frame to the scene.
  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const poll = async () => {
      if (typeof document !== "undefined" && document.hidden) {
        timer = setTimeout(poll, POLL_MS);
        return;
      }
      // SECURITY: fixed read-only action; the shell resolves it from its endpoint table (CWE-20).
      const r = await bridge.runtime.call<unknown>("firingRecent", { after: after.current });
      if (!alive) return;
      if (r.ok) {
        const page = parseFiringPage(r.data);
        setEnabled(page.enabled);
        setError(null);
        let added = 0;
        let bad = 0;
        if (page.frame !== "") {
          try {
            const f = await decodeFiringFrame(b64ToBytes(page.frame));
            scene.current = addToScene(scene.current, f.events, performance.now());
            added = f.events.length;
          } catch {
            // SECURITY: a frame failing any check is dropped whole (CWE-345).
            bad = 1;
          }
        }
        after.current = Math.max(after.current, page.last_id);
        setCounts((c) => ({ events: c.events + added, missed: c.missed + page.missed, bad: c.bad + bad, layers: page.layers_seen, cellSize: page.cell_size, topCells: page.top_cells }));
      } else setError(r.error);
      timer = setTimeout(poll, POLL_MS);
    };
    void poll();
    return () => {
      alive = false;
      if (timer !== undefined) clearTimeout(timer);
    };
  }, [bridge]);

  // Draw on every display frame (normally 60 per second).
  useEffect(() => {
    let raf = 0;
    const draw = (now: number) => {
      raf = requestAnimationFrame(draw);
      const c = canvas.current;
      if (!c || (typeof document !== "undefined" && document.hidden)) return;
      const ctx = c.getContext("2d");
      if (!ctx) return;
      const w = c.clientWidth;
      const h = c.clientHeight;
      const dpr = typeof window !== "undefined" ? Math.min(window.devicePixelRatio || 1, 2) : 1;
      if (c.width !== Math.round(w * dpr) || c.height !== Math.round(h * dpr)) {
        c.width = Math.round(w * dpr);
        c.height = Math.round(h * dpr);
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.fillStyle = "#0b0f17";
      ctx.fillRect(0, 0, w, h);
      const s = scene.current;
      const angle = ((now % TURN_MS) / TURN_MS) * Math.PI * 2;
      const pts = s.points.map((p) => project(p, s, angle, now, w, h, modeRef.current)).filter((p) => p.alpha > 0.01);
      pts.sort((a, b) => a.depth - b.depth); // far points first
      for (const p of pts) {
        ctx.beginPath();
        ctx.fillStyle = `hsla(${p.hue.toFixed(0)}, 90%, 60%, ${p.alpha.toFixed(3)})`;
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fill();
      }
    };
    raf = requestAnimationFrame(draw);
    return () => cancelAnimationFrame(raf);
  }, []);

  const toggle = async () => {
    setBusy(true);
    const r = await bridge.runtime.call<unknown>("firingCapture", { enabled: !enabled });
    setBusy(false);
    if (r.ok) setEnabled(!enabled);
    else setError(r.error);
  };

  return (
    <div className="stack">
      <Callout tone="info" title="What this shows">
        A live 3D picture of the loaded model thinking. While capture is on, every answer the runtime writes marks the{" "}
        {counts.topCells} strongest groups of {counts.cellSize} neurons in each layer. Bigger, brighter points fired harder;
        red points fired harder than they usually do. Layers run from the back to the front. Only numbers are recorded,
        never your text. Capture is off until you start it, and costs a little speed while on.
      </Callout>
      <Card
        title="Neural firing"
        subtitle={enabled ? "Capturing" : "Capture is off"}
        actions={
          <div style={{ display: "flex", gap: 8 }}>
            <Badge tone={error ? "danger" : enabled ? "info" : "neutral"}>{error ? "Not reachable" : enabled ? "Live" : "Off"}</Badge>
            <Button size="sm" disabled={busy} onClick={() => void toggle()}>
              {enabled ? "Stop capture" : "Start capture"}
            </Button>
            <Button
              size="sm"
              onClick={() => {
                scene.current = emptyScene();
              }}
            >
              Clear
            </Button>
          </div>
        }
      >
        <div className="stack">
          {error && <Callout tone="warn" title="The runtime did not answer.">{error}</Callout>}
          <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <Segmented<ProjectionMode>
              label="Projection geometry"
              value={mode}
              onChange={setMode}
              options={[
                { value: "ring", label: "Ring" },
                { value: "riemann", label: "Riemann sphere" },
                { value: "poincare", label: "Poincaré ball" },
              ]}
            />
          </div>
          <canvas ref={canvas} role="img" aria-label={`3D ${mode} view of the neuron groups firing in each layer`} style={{ width: "100%", height: 420, borderRadius: 8, display: "block" }} />
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", gap: 8 }}>
            <Stat label="Firing events" value={fmtNumber(counts.events)} />
            <Stat label="Layers seen" value={fmtNumber(counts.layers)} />
            <Stat label="Missed (ring overwrote)" value={fmtNumber(counts.missed)} />
            <Stat label="Frames refused" value={fmtNumber(counts.bad)} />
          </div>
          <p className="muted">
            Start capture, then chat with a model loaded in the runtime. Mixture-of-experts layers are not drawn yet; dense
            layers are.
          </p>
        </div>
      </Card>
    </div>
  );
}
