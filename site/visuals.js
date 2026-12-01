// NEXUS Engine — 3D visualizations
// Interactive Three.js renders of the runtime science.
// Three.js is vendored locally (MIT) under vendor/three/ — no external request.
// Each scene is a self-contained simulation with its own scene graph, controls
// and live readout. This is a visual representation of documented behaviour,
// not the engine itself.

import * as THREE from './vendor/three/three.module.js';

const THREE_COLORS = {
  teal: 0x2dd4bf,
  violet: 0x8b5cf6,
  amber: 0xf59e0b,
  dim: 0x6d7c9b,
  text: 0xe7ecf7,
  bg: 0x0c1222,
  line: 0x1d2a45,
  ok: 0x34d399,
  red: 0xef4444,
};

/* ---------------------------------------------------------------- orbit ctrl */
// Minimal self-contained orbit controls: drag to rotate, wheel to zoom.
function makeOrbit(camera, dom, target) {
  const target3 = target || new THREE.Vector3(0, 0, 0);
  let radius = 14, theta = 0.9, phi = 1.1;
  let dragging = false, lastX = 0, lastY = 0;
  function apply() {
    const r = Math.max(3, radius);
    camera.position.set(
      target3.x + r * Math.sin(phi) * Math.cos(theta),
      target3.y + r * Math.cos(phi),
      target3.z + r * Math.sin(phi) * Math.sin(theta)
    );
    camera.lookAt(target3);
  }
  function onDown(e) { dragging = true; lastX = e.clientX; lastY = e.clientY; dom.setPointerCapture(e.pointerId); }
  function onMove(e) {
    if (!dragging) return;
    theta -= (e.clientX - lastX) * 0.01;
    phi = Math.max(0.15, Math.min(Math.PI - 0.15, phi - (e.clientY - lastY) * 0.01));
    lastX = e.clientX; lastY = e.clientY;
    apply();
  }
  function onUp(e) { dragging = false; try { dom.releasePointerCapture(e.pointerId); } catch (_) {} }
  function onWheel(e) { e.preventDefault(); radius = Math.max(3, Math.min(60, radius * (1 + e.deltaY * 0.0012))); apply(); }
  dom.addEventListener('pointerdown', onDown);
  dom.addEventListener('pointermove', onMove);
  dom.addEventListener('pointerup', onUp);
  dom.addEventListener('pointercancel', onUp);
  dom.addEventListener('wheel', onWheel, { passive: false });
  apply();
  return {
    set(r, t, p) { if (r !== undefined) radius = r; if (t !== undefined) theta = t; if (p !== undefined) phi = p; apply(); },
    autoRotate: false, tick() { if (this.autoRotate) { theta += 0.004; apply(); } },
  };
}

/* ---------------------------------------------------------------- base scene */
function makeBase(canvas, opts) {
  const o = opts || {};
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  const scene = new THREE.Scene();
  scene.fog = new THREE.Fog(THREE_COLORS.bg, 26, 60);
  const camera = new THREE.PerspectiveCamera(50, 1, 0.1, 200);
  const orbit = makeOrbit(camera, canvas, o.target);
  // lights
  scene.add(new THREE.AmbientLight(0xffffff, 0.55));
  const key = new THREE.DirectionalLight(0xffffff, 0.9); key.position.set(8, 12, 8); scene.add(key);
  const fill = new THREE.DirectionalLight(0x8b5cf6, 0.35); fill.position.set(-10, -4, -8); scene.add(fill);
  const rim = new THREE.DirectionalLight(0x2dd4bf, 0.3); rim.position.set(0, 6, -14); scene.add(rim);
  function resize() {
    const r = canvas.getBoundingClientRect();
    const w = Math.max(1, Math.min(r.width, 2000));
    const h = Math.max(1, Math.min(r.height, 2000));
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
  }
  resize();
  const ro = new ResizeObserver(resize); ro.observe(canvas);
  return { renderer, scene, camera, orbit, resize, ro,
    add: (obj) => scene.add(obj), remove: (obj) => scene.remove(obj) };
}

function gridPlane(size, color) {
  const g = new THREE.GridHelper(size, 10, color, 0x16203a);
  g.material.transparent = true; g.material.opacity = 0.35;
  return g;
}
function wirebox(w, h, d, color) {
  const g = new THREE.BoxGeometry(w, h, d);
  const edges = new THREE.EdgesGeometry(g);
  return new THREE.LineSegments(edges, new THREE.LineBasicMaterial({ color }));
}
function boxMesh(w, h, d, color, opacity) {
  return new THREE.Mesh(new THREE.BoxGeometry(w, h, d),
    new THREE.MeshStandardMaterial({ color, transparent: true, opacity: opacity === undefined ? 0.85 : opacity, roughness: 0.4, metalness: 0.2 }));
}
function sph(r, color, opacity) {
  return new THREE.Mesh(new THREE.SphereGeometry(r, 18, 14),
    new THREE.MeshStandardMaterial({ color, transparent: true, opacity: opacity === undefined ? 0.9 : opacity, roughness: 0.3, metalness: 0.3, emissive: color, emissiveIntensity: 0.15 }));
}

/* A real 3D text label: drawn on a canvas, used as a Sprite so it always
   faces the camera and shows displayed text describing what is moving. */
function textSprite(text, opts) {
  opts = opts || {};
  const size = opts.size || 256;
  const color = opts.color !== undefined ? opts.color : THREE_COLORS.text;
  const bold = opts.bold !== undefined ? opts.bold : true;
  const canvas = document.createElement('canvas');
  canvas.width = size; canvas.height = size / 2;
  const ctx = canvas.getContext('2d');
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = 'rgba(12,18,34,0.72)';
  const padX = size * 0.06, padY = size * 0.10;
  ctx.font = `${bold ? '700 ' : ''}${Math.floor(size * 0.15)}px ui-sans-serif, system-ui, sans-serif`;
  const w = ctx.measureText(text).width;
  ctx.fillRect(padX * 0.4, padY * 0.4, Math.min(w + size * 0.12, size - padX), canvas.height - padY * 0.6);
  ctx.fillStyle = '#' + color.toString(16).padStart(6, '0');
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  // wrap long text into up to 2 lines
  const lines = opts.lines || [text];
  const lh = Math.floor(size * 0.17);
  const startY = canvas.height / 2 - ((lines.length - 1) * lh) / 2;
  lines.forEach((ln, i) => ctx.fillText(ln, canvas.width / 2, startY + i * lh));
  const tex = new THREE.CanvasTexture(canvas);
  tex.minFilter = THREE.LinearFilter;
  tex.anisotropy = 4;
  const spr = new THREE.Sprite(new THREE.SpriteMaterial({ map: tex, transparent: true, depthTest: false }));
  const wScale = opts.w || 3.2;
  spr.scale.set(wScale, wScale / 2, 1);
  if (opts.pos) spr.position.copy(opts.pos);
  spr.renderOrder = 20;
  return spr;
}

/* ================================================================ SCENES */

// ---- 1. Rubik's Cube tensor lattice -------------------------------------
function sceneRubik(canvas) {
  const b = makeBase(canvas);
  const group = new THREE.Group(); b.add(group);
  b.add(gridPlane(40, 0x1d2a45));
  const NX = 4, NY = 4, NZ = 4;
  const cells = [];
  const spacing = 2.1;
  const off = ((NX - 1) * spacing) / 2;
  // axes labels as colored bars
  const axisX = boxMesh(NX * spacing, 0.12, 0.12, THREE_COLORS.teal, 0.8); axisX.position.set(off, 0.1, 0); b.add(axisX);
  const axisZ = boxMesh(0.12, 0.12, NZ * spacing, THREE_COLORS.violet, 0.8); axisZ.position.set(0, 0.1, off); b.add(axisZ);
  for (let x = 0; x < NX; x++) for (let y = 0; y < NY; y++) for (let z = 0; z < NZ; z++) {
    const m = boxMesh(1.7, 1.7, 1.7, THREE_COLORS.dim, 0.16);
    m.position.set(x * spacing - off, y * spacing - off, z * spacing - off);
    const edges = wirebox(1.7, 1.7, 1.7, 0x263655); edges.position.copy(m.position);
    group.add(m); group.add(edges);
    cells.push({ mesh: m, edges, x, y, z, active: false, session: -1 });
  }
  // session probes (virtual models)
  const probes = [];
  for (let i = 0; i < 4; i++) {
    const p = sph(0.55, THREE_COLORS.teal, 0.95); p.visible = false; group.add(p);
    probes.push({ mesh: p, x: 0, z: 0, active: false });
  }
  let rafId, t = 0, playing = true, speed = 1, autoRotate = false;
  let cycle = 0;
  function step() {
    if (playing) {
      t += 0.016 * speed;
      cycle = Math.floor(t / 0.8);
      // cycle through slots: assign 4 probes to cells along a rotating frontier
      for (let i = 0; i < 4; i++) {
        const base = (cycle + i) % (NX * NZ);
        const x = base % NX, z = Math.floor(base / NX);
        const y = i % NY;
        const cell = cells.find(c => c.x === x && c.y === y && c.z === z);
        probes[i].mesh.position.set(x * spacing - off, y * spacing - off, z * spacing - off);
        probes[i].mesh.visible = true;
        probes[i].active = true;
        if (cell) { cell.active = true; cell.session = i; }
      }
      // reclaim: mark a rotating band as idle
      for (const c of cells) {
        const inFrontier = probes.some(p => p.active && p.mesh.position.x === c.x * spacing - off && p.mesh.position.y === c.y * spacing - off && p.mesh.position.z === c.z * spacing - off);
        c.active = inFrontier;
        const col = c.active ? (c.session >= 0 ? THREE_COLORS.teal : THREE_COLORS.amber) : THREE_COLORS.dim;
        c.mesh.material.color.setHex(col);
        c.mesh.material.opacity = c.active ? 0.55 : 0.1;
        c.edges.material.color.setHex(c.active ? 0x2dd4bf : 0x263655);
      }
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-rubik');
    if (ro) {
      const activeCount = cells.filter(c => c.active).length;
      ro.innerHTML = `Cycle <b>${cycle}</b> · slices active <b>${activeCount}</b>/${cells.length} · virtual sessions <b>4</b> · resident weights <b>1×</b> RAM`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'speed') { speed = speed >= 3 ? 0.5 : speed * 2; return speed; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

// ---- 2. Neuro-Synaptic activation gate --------------------------------
function sceneGate(canvas) {
  const b = makeBase(canvas, { target: new THREE.Vector3(0, 0, 0) });
  b.add(gridPlane(34, 0x1d2a45));
  const group = new THREE.Group(); b.add(group);
  const N = 7, spacing = 1.9;
  const off = ((N - 1) * spacing) / 2;
  const neurons = [];
  for (let i = 0; i < N; i++) for (let j = 0; j < N; j++) {
    const m = sph(0.42, THREE_COLORS.dim, 0.7);
    m.position.set(i * spacing - off, 0, j * spacing - off);
    group.add(m);
    neurons.push({ mesh: m, i, j, energy: Math.random(), firing: false, inhibited: false });
  }
  let rafId, t = 0, playing = true, tau = 0.45, autoRotate = false;
  function step() {
    if (playing) {
      t += 0.016;
      for (const n of neurons) {
        // simulate an activation energy that drifts
        n.energy = 0.5 + 0.5 * Math.sin(t * 1.3 + n.i * 0.7 + n.j * 0.9) * Math.cos(t * 0.7 + n.i * 0.5);
      }
      // lateral inhibition: top-k winner suppresses neighbors
      const sorted = [...neurons].sort((a, b2) => b2.energy - a.energy);
      const winners = sorted.slice(0, Math.ceil(N * N / 6));
      const winSet = new Set(winners.map(w => w.i + ',' + w.j));
      for (const n of neurons) {
        n.firing = n.energy > tau;
        n.inhibited = [n.i - 1, n.i + 1, n.j - 1, n.j + 1]
          .some(k => winSet.has(k + ',' + n.j) || winSet.has(n.i + ',' + k)) && !winSet.has(n.i + ',' + n.j);
        const fire = n.firing && !n.inhibited;
        n.mesh.material.color.setHex(fire ? THREE_COLORS.teal : (n.firing ? THREE_COLORS.amber : THREE_COLORS.dim));
        n.mesh.material.opacity = fire ? 1 : (n.firing ? 0.6 : 0.4);
        n.mesh.scale.setScalar(fire ? 1.35 : 1);
      }
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-gate');
    if (ro) {
      const firing = neurons.filter(n => n.firing && !n.inhibited).length;
      const total = neurons.length;
      const sparsity = (1 - firing / total);
      ro.innerHTML = `Threshold τ <b>${tau.toFixed(2)}</b> · firing <b>${firing}</b>/${total} · activation sparsity <b>${Math.round(sparsity * 100)}%</b>`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'tau') { tau = tau >= 0.85 ? 0.2 : tau + 0.15; return tau; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

// ---- 3. Big-model slicing ----------------------------------------------
function sceneSlicing(canvas) {
  const b = makeBase(canvas);
  b.add(gridPlane(44, 0x1d2a45));
  const group = new THREE.Group(); b.add(group);
  const group2 = new THREE.Group(); group2.position.set(0, 0, -9); group.add(group2);

  // The model: 4 forward-ordered slices laid out left→right, each a band with a
  // byte range. These are the actual plan slices the loader memory-maps in order.
  const sliceDefs = [
    { name: 'head', color: THREE_COLORS.teal, from: 0, to: 2.1 },
    { name: 'core', color: THREE_COLORS.amber, from: 2.1, to: 5.6 },
    { name: 'experts', color: THREE_COLORS.ok, from: 5.6, to: 9.4 },
    { name: 'tail', color: THREE_COLORS.violet, from: 9.4, to: 12.0 },
  ];
  const N = sliceDefs.length;
  const modelW = 15;
  const startX = -modelW / 2 + modelW / N / 2;
  const bandW = modelW / N;
  const model = boxMesh(modelW, 8, 8, THREE_COLORS.violet, 0.06); model.position.y = 1; group.add(model);
  const modelEdges = wirebox(modelW, 8, 8, 0x8b5cf6); modelEdges.position.copy(model.position); group.add(modelEdges);

  const slices = [];
  sliceDefs.forEach((def, i) => {
    const x = startX + i * bandW;
    // a band of the model, coloured to show the slice
    const band = boxMesh(bandW - 0.06, 7.8, 7.8, def.color, 0.10);
    band.position.set(x, 1, 0); group.add(band);
    const bandEdges = wirebox(bandW - 0.06, 7.8, 7.8, def.color); bandEdges.position.copy(band.position);
    bandEdges.material.transparent = true; bandEdges.material.opacity = 0.5; group.add(bandEdges);
    // 3D text label above the slice: name + byte range + size
    const gb = (def.to - def.from).toFixed(1);
    const lbl = textSprite(def.name, { color: def.color, w: 3.4, pos: new THREE.Vector3(x, 6.4, 0) });
    group.add(lbl);
    const lbl2 = textSprite(`[${def.from}:${def.to} GiB]`, { color: THREE_COLORS.text, size: 190, w: 3.4, pos: new THREE.Vector3(x, 5.4, 0) });
    group.add(lbl2);
    slices.push({ band, bandEdges, edge: bandEdges, x, color: def.color, name: def.name, from: def.from, to: def.to, gb });
  });

  // The executor cursor: a bright vertical slab that sweeps the model left→right,
  // marking which slice is CURRENTLY EXECUTED (the one being memory-mapped / run).
  const cursor = boxMesh(0.18, 8.4, 8.4, 0xffffff, 0.22); cursor.position.set(-modelW / 2, 1, 0); group.add(cursor);
  const cursorEdge = wirebox(0.18, 8.4, 8.4, THREE_COLORS.text); cursorEdge.position.copy(cursor.position); group.add(cursorEdge);

  // The RAM pool (left-front): a bar representing the budget, plus a "resident"
  // block that CHANGES with the executed slice's resident bytes (the loaded RAM object).
  const ramBg = boxMesh(12, 1.4, 0.5, THREE_COLORS.dim, 0.28); ramBg.position.set(0, -5.6, 5.2); group.add(ramBg);
  const ramFill = boxMesh(12, 1.2, 0.5, THREE_COLORS.teal, 0.9); ramFill.position.set(-6, -5.6, 5.22); group.add(ramFill);
  const ramLabel = textSprite('RAM pool · resident bytes', { color: THREE_COLORS.text, size: 210, w: 5.2, pos: new THREE.Vector3(0, -4.3, 5.2) });
  group.add(ramLabel);
  // a freed-slice ghost that fades as the cursor leaves a slice
  const freed = boxMesh(bandW, 7.8, 7.8, 0xffffff, 0.0); freed.position.y = 1; group.add(freed);

  // The dynamic-split inset (right): when a slice does not fit the remaining
  // budget, the slicer splits it to a 1 MiB floor — shown as sub-chunks streaming in.
  const insetBg = boxMesh(4.2, 3.0, 0.3, THREE_COLORS.line, 0.35); insetBg.position.set(6.6, -1.2, 4.4); group.add(insetBg);
  const insetTitle = textSprite('dynamic split · 1 MiB floor', { color: THREE_COLORS.amber, size: 200, w: 4.4, pos: new THREE.Vector3(6.6, 0.9, 4.4) });
  group.add(insetTitle);
  const subChunks = [];
  for (let i = 0; i < 10; i++) {
    const c = boxMesh(0.26, 0.9, 0.9, THREE_COLORS.ok, 0.8);
    c.position.set(5.0 + i * 0.42, -1.2, 4.4); group.add(c);
    subChunks.push(c);
  }

  let rafId, t = 0, playing = true, budget = 60, autoRotate = false;
  const DWELL = 2.6; // seconds per slice
  function step() {
    if (playing) {
      t += 0.016;
      // executor cycles forward through the slices
      const cyc = (t % (DWELL * N)) / DWELL;
      const idx = Math.min(N - 1, Math.floor(cyc));
      const prog = cyc - idx; // 0..1 progress within the slice
      const cur = slices[idx];
      // move the cursor to the centre of the executing slice, sweeping across it
      const fromX = slices[idx].x - bandW / 2;
      const toX = slices[idx].x + bandW / 2;
      cursor.position.x = fromX + (toX - fromX) * Math.min(1, prog * 1.4);
      cursor.material.opacity = 0.18 + 0.22 * Math.abs(Math.sin(t * 6));
      cursor.material.color.setHex(cur.color);
      cursorEdge.material.color.setHex(cur.color);

      // highlight the executing slice; dim the others
      slices.forEach((s, i) => {
        const active = i === idx;
        s.band.material.opacity = active ? 0.26 + 0.10 * Math.abs(Math.sin(t * 5)) : 0.08;
        s.band.material.emissive = new THREE.Color(s.color);
        s.band.material.emissiveIntensity = active ? 0.55 : 0.0;
        s.edge.material.opacity = active ? 0.95 : 0.3;
      });

      // the resident RAM object CHANGES with the executed slice: fill to the slice's
      // size and free the previous slice (the previous resident block fades out).
      const resident = cur.gb; // GiB resident for this slice
      const ratio = Math.min(1, resident / budget);
      ramFill.scale.x = Math.max(0.02, ratio);
      ramFill.position.x = -6 + (12 * ratio) / 2;
      ramFill.material.color.setHex(cur.color);
      // freed ghost follows the previous slice's position, fading
      const prev = slices[(idx - 1 + N) % N];
      freed.position.x = prev.x;
      freed.material.opacity = 0.22 * (1 - Math.min(1, prog * 2));
      freed.material.color.setHex(prev.color);

      // dynamic-split inset: sub-chunks stream in for the executing slice
      subChunks.forEach((c, i) => {
        const on = idx >= 2 && prog > i / subChunks.length;
        c.material.opacity = on ? 0.9 : 0.25;
        c.material.emissive = new THREE.Color(THREE_COLORS.ok);
        c.material.emissiveIntensity = on ? 0.5 : 0;
      });
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-slicing');
    if (ro) {
      const idx = Math.min(N - 1, Math.floor((t % (DWELL * N)) / DWELL));
      const cur = slices[idx];
      ro.innerHTML = `executing slice <b>${cur.name}</b> · bytes <b>[${cur.from}:${cur.to} GiB]</b> · ` +
        `resident RAM <b>${cur.gb} GiB</b> / ${budget} GiB · plan <b>head → core → experts → tail</b> · ` +
        `each slice SHA-256 verified · over-budget slices split to a <b>1 MiB floor</b>`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'budget') { budget = budget >= 120 ? 20 : budget + 40; return budget; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

// ---- 4. Swarm topology --------------------------------------------------
function sceneSwarm(canvas) {
  const b = makeBase(canvas);
  const group = new THREE.Group(); b.add(group);
  const nodes = [];
  const n = 9;
  for (let i = 0; i < n; i++) {
    const ang = (i / n) * Math.PI * 2;
    const r = 7 + (i % 3) * 1.5;
    const m = sph(0.7, THREE_COLORS.dim, 0.9);
    m.position.set(Math.cos(ang) * r, Math.sin(i * 1.3) * 2, Math.sin(ang) * r);
    group.add(m);
    nodes.push({ mesh: m, ang, r, caps: Math.floor(Math.random() * 5) + 2, sharing: false });
  }
  // central STUN hub
  const hub = sph(1.1, THREE_COLORS.amber, 0.95); group.add(hub);
  // links (adverts) from hub to nodes
  const links = [];
  nodes.forEach(nd => {
    const ln = new THREE.Line(new THREE.BufferGeometry().setFromPoints([hub.position, nd.mesh.position]),
      new THREE.LineBasicMaterial({ color: THREE_COLORS.amber, transparent: true, opacity: 0.3 }));
    group.add(ln); links.push(ln);
  });
  let rafId, t = 0, playing = true, capsOn = false, autoRotate = false;
  function step() {
    if (playing) {
      t += 0.016;
      hub.scale.setScalar(1 + 0.12 * Math.sin(t * 2));
      nodes.forEach((nd, i) => {
        nd.mesh.position.y = Math.sin(t + i) * 2;
        // sharing toggles on when caps on
        nd.sharing = capsOn && (i % 2 === 0);
        nd.mesh.material.color.setHex(nd.sharing ? THREE_COLORS.teal : THREE_COLORS.dim);
        nd.mesh.material.emissive = new THREE.Color(nd.sharing ? THREE_COLORS.teal : THREE_COLORS.dim);
        nd.mesh.material.emissiveIntensity = nd.sharing ? 0.5 : 0;
        // animate advert links
        links[i].material.opacity = (capsOn && nd.sharing) ? 0.6 : 0.15;
      });
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-swarm');
    if (ro) {
      const sharing = nodes.filter(nd => nd.sharing).length;
      ro.innerHTML = `STUN hub <b>${capsOn ? 'resolved' : 'idle'}</b> · sharing <b>${sharing}</b>/${n} nodes · capability gate <b>${capsOn ? 'on' : 'off'}</b> · kill switch <b>armed</b>`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'caps') { capsOn = !capsOn; return capsOn; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

// ---- 4b. Swarm manager (SWM-9) --------------------------------------
function sceneSwarmManager(canvas) {
  const b = makeBase(canvas);
  b.add(gridPlane(44, 0x1d2a45));
  const group = new THREE.Group(); b.add(group);

  // The SwarmManager control core (owned by `serve`, reconciled with swarm.json)
  const core = boxMesh(2.2, 2.2, 2.2, THREE_COLORS.amber, 0.85); group.add(core);
  const coreEdge = wirebox(2.2, 2.2, 2.2, THREE_COLORS.amber); group.add(coreEdge);
  const coreLabel = textSprite('SwarmManager', { color: THREE_COLORS.amber, w: 3.6, pos: new THREE.Vector3(0, 2.9, 0) });
  group.add(coreLabel);

  // The models folder: GGUF models the manager joins & shares
  const models = [];
  const modelNames = ['model-a.gguf', 'model-b.gguf', 'model-c.gguf'];
  for (let i = 0; i < 3; i++) {
    const m = boxMesh(1.4, 1.0, 1.0, THREE_COLORS.violet, 0.7);
    m.position.set(-9, -0.4 + (i - 1) * 1.5, 0); group.add(m);
    const e = wirebox(1.4, 1.0, 1.0, THREE_COLORS.violet); e.position.copy(m.position); group.add(e);
    const lbl = textSprite(modelNames[i], { color: THREE_COLORS.text, size: 150, w: 2.6, pos: new THREE.Vector3(m.position.x, -1.2, 0) });
    group.add(lbl);
    models.push({ m, e, x: m.position.x, y: m.position.y });
  }

  // Peer nodes around the core (LAN + rendezvous learned)
  const peers = [];
  const P = 8;
  for (let i = 0; i < P; i++) {
    const ang = (i / P) * Math.PI * 2 + 0.3;
    const r = 8;
    const m = sph(0.55, THREE_COLORS.dim, 0.9);
    m.position.set(Math.cos(ang) * r, Math.sin(ang * 1.4) * 1.5, Math.sin(ang) * r);
    group.add(m);
    const lbl = textSprite('peer', { color: THREE_COLORS.text, size: 120, w: 1.6, pos: m.position.clone().add(new THREE.Vector3(0, 0.9, 0)) });
    group.add(lbl);
    peers.push({ m, ang, r, linked: false });
  }
  // QUIC links from core to peers
  const links = [];
  peers.forEach((p) => {
    const ln = new THREE.Line(new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(0, 0, 0), p.m.position]),
      new THREE.LineBasicMaterial({ color: THREE_COLORS.teal, transparent: true, opacity: 0.2 }));
    group.add(ln); links.push(ln);
  });
  // a rendezvous node (key-pinned)
  const rv = sph(0.7, THREE_COLORS.ok, 0.9); rv.position.set(0, -3.4, 0); group.add(rv);
  const rvLabel = textSprite('rendezvous · key pinned', { color: THREE_COLORS.ok, size: 150, w: 3.4, pos: new THREE.Vector3(0, -4.5, 0) });
  group.add(rvLabel);

  // a fetch arrow / download flow
  const fetchArrow = boxMesh(3.0, 0.28, 0.28, THREE_COLORS.teal, 0.9); group.add(fetchArrow);
  const fetchLabel = textSprite('fetch: ≤8 peers · disk-capped', { color: THREE_COLORS.teal, size: 160, w: 4.2, pos: new THREE.Vector3(4.6, 3.0, 0) });
  group.add(fetchLabel);

  let rafId, t = 0, playing = true, netOn = false, killed = false, autoRotate = false;
  function step() {
    if (playing) {
      t += 0.016;
      const active = netOn && !killed;
      core.scale.setScalar(1 + 0.08 * Math.sin(t * 3));
      core.material.color.setHex(active ? THREE_COLORS.amber : THREE_COLORS.dim);
      core.material.emissive = new THREE.Color(active ? THREE_COLORS.amber : THREE_COLORS.dim);
      core.material.emissiveIntensity = active ? 0.5 : 0;
      peers.forEach((p, i) => {
        const linked = active && (i % 2 === 0);
        p.linked = linked;
        p.m.position.y = Math.sin(t + i) * 1.5;
        p.m.material.color.setHex(linked ? THREE_COLORS.teal : THREE_COLORS.dim);
        p.m.material.emissive = new THREE.Color(linked ? THREE_COLORS.teal : THREE_COLORS.dim);
        p.m.material.emissiveIntensity = linked ? 0.5 : 0;
      });
      links.forEach((ln, i) => {
        ln.material.color.setHex(active && peers[i].linked ? THREE_COLORS.teal : THREE_COLORS.dim);
        ln.material.opacity = (active && peers[i].linked) ? 0.6 : 0.12;
      });
      // models glow when shared
      models.forEach((md, i) => {
        const on = active && (i === 0);
        md.m.material.color.setHex(on ? THREE_COLORS.teal : THREE_COLORS.violet);
        md.m.material.emissive = new THREE.Color(on ? THREE_COLORS.teal : THREE_COLORS.violet);
        md.m.material.emissiveIntensity = on ? 0.4 : 0;
      });
      // fetch arrow pulses
      fetchArrow.scale.x = active ? 1 + 0.15 * Math.sin(t * 5) : 1;
      fetchArrow.material.opacity = active ? 0.9 : 0.25;
      rv.material.emissiveIntensity = active ? 0.4 + 0.2 * Math.sin(t * 3) : 0;
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-swarmmgr');
    if (ro) {
      const linked = peers.filter((p) => p.linked).length;
      ro.innerHTML = `manager <b>${netOn && !killed ? 'running' : 'stopped'}</b> · ` +
        `models joined <b>${netOn && !killed ? models.length : 0}</b>/${models.length} · ` +
        `peers linked <b>${linked}</b>/${P} · rendezvous <b>${netOn && !killed ? 'registered' : 'idle'}</b> · ` +
        `kill switch <b>${killed ? 'FIRED — dropped' : 'released'}</b> · rescan every <b>60 s</b>`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'net') { netOn = !netOn; if (netOn) killed = false; return netOn; }
      if (act === 'kill') { killed = !killed; return killed; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

// ---- 5. Tool routing ---------------------------------------------------
function sceneRouter(canvas) {
  const b = makeBase(canvas);
  const group = new THREE.Group(); b.add(group);
  // center = request
  const req = sph(1.3, THREE_COLORS.teal, 0.95); group.add(req);
  // ToolCards as a ring
  const cards = [];
  const nc = 10;
  for (let i = 0; i < nc; i++) {
    const ang = (i / nc) * Math.PI * 2;
    const r = 6.5;
    const m = boxMesh(1.3, 1.3, 1.3, THREE_COLORS.dim, 0.6);
    m.position.set(Math.cos(ang) * r, Math.sin(ang) * r, 0);
    group.add(m);
    cards.push({ mesh: m, ang, selected: false, score: Math.random() });
  }
  const links = [];
  cards.forEach(c => {
    const ln = new THREE.Line(new THREE.BufferGeometry().setFromPoints([req.position, c.mesh.position]),
      new THREE.LineBasicMaterial({ color: THREE_COLORS.dim, transparent: true, opacity: 0.2 }));
    group.add(ln); links.push(ln);
  });
  // airlock node
  const airlock = boxMesh(1.4, 1.4, 1.4, THREE_COLORS.amber, 0.8); airlock.position.set(0, 0, -5); group.add(airlock);
  let rafId, t = 0, playing = true, topk = 3, autoRotate = false;
  function step() {
    if (playing) {
      t += 0.016;
      req.scale.setScalar(1 + 0.1 * Math.sin(t * 3));
      // rank cards, pick top-k
      const ranked = [...cards].map((c, i) => ({ ...c, i, score: Math.max(0, Math.sin(t * 1.2 + i * 0.9) * 0.5 + 0.5) }))
        .sort((a, c2) => c2.score - a.score);
      ranked.forEach((c, rank) => {
        c.selected = rank < topk;
        c.mesh.material.color.setHex(c.selected ? THREE_COLORS.teal : THREE_COLORS.dim);
        c.mesh.material.opacity = c.selected ? 1 : 0.4;
        c.mesh.scale.setScalar(c.selected ? 1.25 : 1);
        links[c.i].material.color.setHex(c.selected ? THREE_COLORS.teal : THREE_COLORS.dim);
        links[c.i].material.opacity = c.selected ? 0.7 : 0.15;
      });
      airlock.material.emissive = new THREE.Color(THREE_COLORS.amber);
      airlock.material.emissiveIntensity = 0.3 + 0.2 * Math.sin(t * 2);
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-router');
    if (ro) {
      ro.innerHTML = `ToolCards <b>${cards.length}</b> · top-k injected <b>${topk}</b> · hybrid score <b>BM25 + cos</b> · airlock <b>${cards.filter(c => c.selected).length} outputs</b>`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'topk') { topk = topk >= 5 ? 1 : topk + 1; return topk; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

// ---- 6. OS sandbox copies ----------------------------------------------
function sceneSandbox(canvas) {
  const b = makeBase(canvas);
  const group = new THREE.Group(); b.add(group);
  const copies = [
    { name: 'universal', color: THREE_COLORS.teal, x: -8 },
    { name: 'linux', color: THREE_COLORS.ok, x: -2.7 },
    { name: 'windows', color: THREE_COLORS.amber, x: 2.7 },
    { name: 'macos', color: THREE_COLORS.violet, x: 8 },
  ];
  const nodes = copies.map(c => {
    const m = boxMesh(3.2, 3.2, 3.2, c.color, 0.5);
    m.position.set(c.x, 0, 0);
    group.add(m);
    const edges = wirebox(3.2, 3.2, 3.2, c.color); edges.position.copy(m.position); group.add(edges);
    return { ...c, mesh: m, edges, active: false };
  });
  // flow stage indicator line
  const stageLine = new THREE.Line(new THREE.BufferGeometry().setFromPoints([
    new THREE.Vector3(-10, -5, 0), new THREE.Vector3(10, -5, 0)]),
    new THREE.LineBasicMaterial({ color: THREE_COLORS.dim, transparent: true, opacity: 0.4 }));
  group.add(stageLine);
  const stageDots = nodes.map(n => { const d = sph(0.3, THREE_COLORS.dim, 1); d.position.set(n.x, -5, 0); group.add(d); return d; });
  let rafId, t = 0, playing = true, stageIdx = 0, autoRotate = false;
  const stages = ['edit · universal', 'test · linux+windows', 'debug · failing copy', 'sync · signed drafts'];
  function step() {
    if (playing) {
      t += 0.016;
      if (Math.floor(t / 1.5) !== stageIdx) { stageIdx = (stageIdx + 1) % 4; }
      nodes.forEach((n, i) => {
        // active copies per stage
        const active = (stageIdx === 0 && n.name === 'universal') ||
          (stageIdx === 1 && (n.name === 'linux' || n.name === 'windows')) ||
          (stageIdx === 2 && n.name === 'windows') ||
          (stageIdx === 3 && true);
        n.active = active;
        n.mesh.material.opacity = active ? 0.85 : 0.2;
        n.mesh.material.emissive = new THREE.Color(n.color);
        n.mesh.material.emissiveIntensity = active ? 0.35 : 0;
        n.mesh.scale.setScalar(active ? 1.08 : 1);
        stageDots[i].material.color.setHex(active ? THREE_COLORS.teal : THREE_COLORS.dim);
        stageDots[i].scale.setScalar(active ? 1.4 : 1);
      });
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-sandbox');
    if (ro) {
      ro.innerHTML = `Stage <b>${stageIdx + 1}</b>: ${stages[stageIdx]} · copies <b>${nodes.length}</b> · tool calls <b>returned, never run</b>`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'stage') { stageIdx = (stageIdx + 1) % 4; return stageIdx; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

// ---- 7. Model formats --------------------------------------------------
function sceneFormats(canvas) {
  const b = makeBase(canvas);
  const group = new THREE.Group(); b.add(group);
  const formats = [
    { name: '.nexus', color: THREE_COLORS.teal, layers: 6 },
    { name: '.nxm', color: THREE_COLORS.violet, layers: 5 },
    { name: '.nxu', color: THREE_COLORS.amber, layers: 3 },
    { name: '.nxz', color: THREE_COLORS.ok, layers: 3 },
    { name: '.nxn', color: THREE_COLORS.red, layers: 4 },
  ];
  const stacks = formats.map((f, i) => {
    const arr = [];
    const x = (i - 2) * 4.2;
    for (let l = 0; l < f.layers; l++) {
      const m = boxMesh(2.4, 0.7, 2.4, f.color, 0.75 - l * 0.08);
      m.position.set(x, 0.4 + l * 0.85, 0);
      group.add(m);
      arr.push(m);
    }
    return { ...f, meshes: arr, x };
  });
  let rafId, t = 0, playing = true, autoRotate = false;
  function step() {
    if (playing) {
      t += 0.016;
      stacks.forEach((s, i) => {
        const lift = Math.sin(t * 1.5 + i * 1.1) * 0.4;
        s.meshes.forEach((m, l) => {
          m.position.y = 0.4 + l * 0.85 + lift;
          m.material.opacity = 0.5 + 0.3 * Math.sin(t * 2 + i + l);
        });
      });
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-formats');
    if (ro) {
      const idx = Math.floor((t * 0.5) % formats.length);
      ro.innerHTML = `Cycling <b>${formats[idx].name}</b> · ${formats[idx].layers} layer${formats[idx].layers > 1 ? 's' : ''} · signed · integrity-checked · ${formats.length} formats in the family`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'cycle') { return 'cycling'; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

// ---- 8. Speculative decoding -------------------------------------------
function sceneSpec(canvas) {
  const b = makeBase(canvas);
  const group = new THREE.Group(); b.add(group);
  b.add(gridPlane(30, 0x1d2a45));
  // draft model (left) and target model (right)
  const draft = sph(0.9, THREE_COLORS.violet, 0.9); draft.position.set(-5, 1, 0); group.add(draft);
  const target = sph(0.9, THREE_COLORS.teal, 0.9); target.position.set(5, 1, 0); group.add(target);
  const dLab = sph(0.35, THREE_COLORS.violet, 1); dLab.position.set(-5, -3, 0); group.add(dLab);
  const tLab = sph(0.35, THREE_COLORS.teal, 1); tLab.position.set(5, -3, 0); group.add(tLab);
  // token chain
  const tokens = [];
  for (let i = 0; i < 5; i++) {
    const m = sph(0.3, THREE_COLORS.dim, 0.8); m.position.set(-3.5 + i * 1.2, 1, 0); group.add(m);
    tokens.push({ mesh: m, state: 'draft' });
  }
  let rafId, t = 0, playing = true, ratio = 0.6, autoRotate = false;
  function step() {
    if (playing) {
      t += 0.016;
      draft.scale.setScalar(1 + 0.1 * Math.sin(t * 4));
      target.scale.setScalar(1 + 0.1 * Math.sin(t * 4 + 1));
      tokens.forEach((tk, i) => {
        const phase = (t * 0.8 + i * 0.3) % 1;
        if (phase < 0.4) { tk.state = 'draft'; tk.mesh.material.color.setHex(THREE_COLORS.violet); tk.mesh.position.x = -3.5 + i * 1.2; }
        else if (phase < 0.55) { tk.state = 'verify'; tk.mesh.material.color.setHex(THREE_COLORS.amber); }
        else {
          const accepted = Math.random() < ratio;
          tk.state = accepted ? 'accept' : 'reject';
          tk.mesh.material.color.setHex(accepted ? THREE_COLORS.teal : THREE_COLORS.red);
        }
        tk.mesh.position.y = 1 + Math.sin(t * 3 + i) * 0.3;
      });
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-spec');
    if (ro) {
      ro.innerHTML = `Accept ratio <b>${ratio.toFixed(2)}</b> · draft → verify → accept/reject · distribution <b>identical to target</b> · rejected tokens resampled from residual`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'ratio') { ratio = ratio >= 0.95 ? 0.3 : ratio + 0.15; return ratio; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

// ---- 9. Network aggregation --------------------------------------------
function sceneAgg(canvas) {
  const b = makeBase(canvas);
  const group = new THREE.Group(); b.add(group);
  b.add(gridPlane(34, 0x1d2a45));
  const peers = [];
  const n = 8;
  for (let i = 0; i < n; i++) {
    const ang = (i / n) * Math.PI * 2;
    const r = 6.5;
    const m = sph(0.6, THREE_COLORS.dim, 0.9);
    m.position.set(Math.cos(ang) * r, Math.sin(i) * 2, Math.sin(ang) * r);
    group.add(m);
    peers.push({ mesh: m, ang, update: Math.random(), good: Math.random() > 0.25 });
  }
  // merge hub
  const hub = sph(1.2, THREE_COLORS.teal, 0.95); group.add(hub);
  const links = [];
  peers.forEach((p, i) => {
    const ln = new THREE.Line(new THREE.BufferGeometry().setFromPoints([hub.position, p.mesh.position]),
      new THREE.LineBasicMaterial({ color: THREE_COLORS.dim, transparent: true, opacity: 0.25 }));
    group.add(ln); links.push(ln);
  });
  let rafId, t = 0, playing = true, clipOn = true, autoRotate = false;
  function step() {
    if (playing) {
      t += 0.016;
      hub.scale.setScalar(1 + 0.1 * Math.sin(t * 2));
      peers.forEach((p, i) => {
        p.update = 0.5 + 0.5 * Math.sin(t * 1.4 + i * 0.8);
        // good updates flow; bad ones get clipped to median
        const norm = p.good ? p.update : Math.min(p.update, 0.35);
        const color = p.good ? THREE_COLORS.teal : THREE_COLORS.amber;
        p.mesh.material.color.setHex(color);
        p.mesh.material.emissive = new THREE.Color(color);
        p.mesh.material.emissiveIntensity = clipOn ? (norm * 0.6) : 0.2;
        p.mesh.position.y = Math.sin(t + i) * 2;
        links[i].material.opacity = 0.4 + 0.4 * norm;
        links[i].material.color.setHex(p.good ? THREE_COLORS.teal : THREE_COLORS.amber);
      });
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-agg');
    if (ro) {
      const good = peers.filter(p => p.good).length;
      ro.innerHTML = `Peers <b>${peers.length}</b> · median-norm clip <b>${clipOn ? 'on' : 'off'}</b> · robust (${good} good / ${peers.length - good} outliers) · merged to <b>1 update</b>`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'clip') { clipOn = !clipOn; return clipOn; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

// ---- 10. Cogentic proof ring -------------------------------------------
function sceneCogentic(canvas) {
  const b = makeBase(canvas);
  const group = new THREE.Group(); b.add(group);
  b.add(gridPlane(32, 0x1d2a45));
  // the ring of rounds
  const NR = 8;
  const roundNodes = [];
  for (let i = 0; i < NR; i++) {
    const ang = (i / NR) * Math.PI * 2;
    const r = 5;
    const m = sph(0.55, THREE_COLORS.dim, 0.85);
    m.position.set(Math.cos(ang) * r, 0, Math.sin(ang) * r);
    group.add(m);
    roundNodes.push({ mesh: m, ang, proven: false });
  }
  // ring line
  const ring = new THREE.Line(new THREE.BufferGeometry().setFromPoints(
    roundNodes.map(n => new THREE.Vector3(Math.cos(n.ang) * 5, 0, Math.sin(n.ang) * 5))),
    new THREE.LineBasicMaterial({ color: THREE_COLORS.violet, transparent: true, opacity: 0.5 }));
  group.add(ring);
  // dual verifier gate at top
  const vA = sph(0.7, THREE_COLORS.amber, 0.95); vA.position.set(0, 3.2, 0); group.add(vA);
  const vB = sph(0.7, THREE_COLORS.amber, 0.95); vB.position.set(0, 3.2, 0); group.add(vB);
  // ledger
  const ledger = boxMesh(2, 1.2, 0.5, THREE_COLORS.teal, 0.9); ledger.position.set(0, -3.2, 0); group.add(ledger);
  let rafId, t = 0, playing = true, rounds = 4, autoRotate = false;
  function step() {
    if (playing) {
      t += 0.016;
      const phase = (t * 0.5) % 1;
      vA.position.x = Math.sin(t * 2) * 0.8;
      vB.position.x = -Math.sin(t * 2) * 0.8;
      vA.scale.setScalar(1 + 0.15 * Math.sin(t * 4));
      vB.scale.setScalar(1 + 0.15 * Math.sin(t * 4 + 2));
      // prove rounds in sequence
      roundNodes.forEach((n, i) => {
        const prog = (phase * rounds + i / rounds) % 1;
        n.proven = prog > 0.5;
        n.mesh.material.color.setHex(n.proven ? THREE_COLORS.teal : THREE_COLORS.dim);
        n.mesh.material.emissive = new THREE.Color(n.proven ? THREE_COLORS.teal : THREE_COLORS.dim);
        n.mesh.material.emissiveIntensity = n.proven ? 0.5 : 0;
      });
      ledger.material.emissive = new THREE.Color(THREE_COLORS.teal);
      ledger.material.emissiveIntensity = 0.3 + 0.2 * Math.sin(t * 2);
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-cogentic');
    if (ro) {
      const proven = roundNodes.filter(n => n.proven).length;
      ro.innerHTML = `Rounds <b>${proven}/${NR}</b> proven · dual adversarial verify <b>A ∧ B</b> · ledger <b>${proven} receipts</b> · fail-closed`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'rounds') { rounds = rounds >= 6 ? 2 : rounds + 1; return rounds; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

// ---- 11. Swarm QUIC sessions & hole punching (SWM-6) -------------------
function sceneQuic(canvas) {
  const b = makeBase(canvas);
  const group = new THREE.Group(); b.add(group);
  b.add(gridPlane(34, 0x1d2a45));
  // two peers behind NAT
  const peerA = sph(1.0, THREE_COLORS.teal, 0.95); peerA.position.set(-6, 1, 0); group.add(peerA);
  const peerB = sph(1.0, THREE_COLORS.violet, 0.95); peerB.position.set(6, 1, 0); group.add(peerB);
  const quicLabel = textSprite('QUIC + TLS 1.3 · node-key auth (RFC 7250) · hole punch', { color: THREE_COLORS.text, size: 200, w: 7.0, pos: new THREE.Vector3(0, 4.0, 0) });
  group.add(quicLabel);
  // NAT "walls"
  const wallA = boxMesh(0.4, 5, 4, THREE_COLORS.dim, 0.3); wallA.position.set(-3.5, 0, 0); group.add(wallA);
  const wallB = boxMesh(0.4, 5, 4, THREE_COLORS.dim, 0.3); wallB.position.set(3.5, 0, 0); group.add(wallB);
  // STUN + punch link
  const link = new THREE.Line(new THREE.BufferGeometry().setFromPoints([peerA.position, peerB.position]),
    new THREE.LineBasicMaterial({ color: THREE_COLORS.amber, transparent: true, opacity: 0.5 }));
  group.add(link);
  // handshake packets
  const packets = [];
  for (let i = 0; i < 4; i++) {
    const p = sph(0.22, THREE_COLORS.ok, 1); group.add(p); packets.push({ mesh: p, dir: i % 2 === 0 ? 1 : -1, x: i % 2 === 0 ? -6 : 6 });
  }
  let t = 0, playing = true, punched = false, autoRotate = false;
  function step() {
    if (playing) {
      t += 0.016;
      peerA.scale.setScalar(1 + 0.1 * Math.sin(t * 3));
      peerB.scale.setScalar(1 + 0.1 * Math.sin(t * 3 + 1));
      packets.forEach((p, i) => {
        const phase = (t * 0.7 + i * 0.4) % 1;
        p.mesh.position.x = p.dir > 0 ? -6 + phase * 12 : 6 - phase * 12;
        p.mesh.position.y = 1 + Math.sin(phase * 8) * 0.4;
        p.mesh.material.opacity = Math.sin(phase * Math.PI);
      });
      link.material.opacity = punched ? 0.8 : 0.4 + 0.2 * Math.sin(t * 2);
      link.material.color.setHex(punched ? THREE_COLORS.ok : THREE_COLORS.amber);
      if (t > 2.5 && !punched) punched = true;
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-quic');
    if (ro) {
      ro.innerHTML = `QUIC + TLS 1.3 · node-key auth (RFC 7250) · hole punch <b>${punched ? 'established' : 'racing dials'}</b> · compressed frames · bidirectional streams`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

// ---- 12. Slice exchange network (SWM-8) ---------------------------------
function sceneExchange(canvas) {
  const b = makeBase(canvas);
  const group = new THREE.Group(); b.add(group);
  b.add(gridPlane(36, 0x1d2a45));
  // seed peer (has full model) + several downloaders
  const seed = sph(1.2, THREE_COLORS.teal, 0.95); seed.position.set(0, 1, 0); group.add(seed);
  const seedLabel = textSprite('seed peer · holds full model', { color: THREE_COLORS.teal, w: 4.6, pos: new THREE.Vector3(0, 3.0, 0) });
  group.add(seedLabel);
  const flowLabel = textSprite('manifest · have · chunk  (SHA-256 on arrival)', { color: THREE_COLORS.text, size: 180, w: 6.0, pos: new THREE.Vector3(0, -3.4, 0) });
  group.add(flowLabel);
  const peers = [];
  const n = 6;
  for (let i = 0; i < n; i++) {
    const ang = (i / n) * Math.PI * 2;
    const r = 7;
    const m = sph(0.6, THREE_COLORS.dim, 0.9);
    m.position.set(Math.cos(ang) * r, Math.sin(i) * 1.5, Math.sin(ang) * r);
    group.add(m);
    peers.push({ mesh: m, ang, r, have: 0, done: false });
  }
  // slice flow lines
  const flows = [];
  peers.forEach((p, i) => {
    const ln = new THREE.Line(new THREE.BufferGeometry().setFromPoints([seed.position, p.mesh.position]),
      new THREE.LineBasicMaterial({ color: THREE_COLORS.amber, transparent: true, opacity: 0.2 }));
    group.add(ln); flows.push(ln);
    const dot = sph(0.2, THREE_COLORS.ok, 1); dot.visible = false; group.add(dot);
    p.dot = dot;
  });
  let t = 0, playing = true, autoRotate = false;
  function step() {
    if (playing) {
      t += 0.016;
      seed.scale.setScalar(1 + 0.1 * Math.sin(t * 2));
      peers.forEach((p, i) => {
        // rarest-first download progress
        const target = Math.floor((t * 0.15 + i * 0.1) % 1 * 10);
        p.have = Math.min(10, target);
        p.done = p.have >= 10;
        p.mesh.position.y = Math.sin(t + i) * 1.5;
        p.mesh.material.color.setHex(p.done ? THREE_COLORS.ok : THREE_COLORS.violet);
        p.mesh.material.emissive = new THREE.Color(p.done ? THREE_COLORS.ok : THREE_COLORS.violet);
        p.mesh.material.emissiveIntensity = 0.4;
        flows[i].material.opacity = p.done ? 0.1 : 0.4 + 0.3 * (p.have / 10);
        // moving slice dot
        const phase = (t * 0.8 + i * 0.3) % 1;
        p.dot.visible = !p.done;
        p.dot.position.lerpVectors(seed.position, p.mesh.position, phase);
        p.dot.material.opacity = Math.sin(phase * Math.PI);
      });
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-exchange');
    if (ro) {
      const done = peers.filter(p => p.done).length;
      ro.innerHTML = `Slice exchange · rarest-first · multi-peer <b>${done}/${n}</b> complete · each slice one peer, SHA-256 on arrival · resumable across restarts`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

// ---- 13. Omnimodal generative cortex (OGEC) -----------------------------
function sceneOgec(canvas) {
  const b = makeBase(canvas);
  const group = new THREE.Group(); b.add(group);
  // central cortex hub
  const hub = sph(1.6, THREE_COLORS.violet, 0.9); group.add(hub);
  // modality inputs around it
  const modals = [
    { name: 'text', color: THREE_COLORS.teal, a: 0 },
    { name: 'vision', color: THREE_COLORS.ok, a: 1.25 },
    { name: 'audio', color: THREE_COLORS.amber, a: 2.5 },
    { name: 'video', color: THREE_COLORS.red, a: 3.75 },
    { name: 'tools', color: THREE_COLORS.violet, a: 5.0 },
  ];
  const inputs = modals.map(m => {
    const mesh = sph(0.7, m.color, 0.9);
    mesh.position.set(Math.cos(m.a) * 5, Math.sin(m.a) * 2, Math.sin(m.a) * 5);
    group.add(mesh);
    const ln = new THREE.Line(new THREE.BufferGeometry().setFromPoints([mesh.position, new THREE.Vector3(0,0,0)]),
      new THREE.LineBasicMaterial({ color: m.color, transparent: true, opacity: 0.3 }));
    group.add(ln);
    return { ...m, mesh, ln };
  });
  let t = 0, playing = true, autoRotate = false;
  function step() {
    if (playing) {
      t += 0.016;
      hub.scale.setScalar(1 + 0.12 * Math.sin(t * 2));
      inputs.forEach((m, i) => {
        m.mesh.position.x = Math.cos(m.a + t * 0.3) * 5;
        m.mesh.position.z = Math.sin(m.a + t * 0.3) * 5;
        m.mesh.material.emissive = new THREE.Color(m.color);
        m.mesh.material.emissiveIntensity = 0.4 + 0.3 * Math.sin(t * 3 + i);
        // pulse the link
        m.ln.geometry.setFromPoints([m.mesh.position, new THREE.Vector3(0, 0, 0)]);
        m.ln.material.opacity = 0.3 + 0.4 * Math.abs(Math.sin(t * 2 + i));
      });
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-ogec');
    if (ro) {
      ro.innerHTML = `Omnimodal cortex · 5 sensory streams → thalamic router → cortical columns · predictive coding (ε = x − x̂) suppresses redundant input · 0 FLOPs on silence`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

// ---- 14. Model growth: depth / widen / MoE ------------------------------
function sceneGrowth(canvas) {
  const b = makeBase(canvas);
  const group = new THREE.Group(); b.add(group);
  b.add(gridPlane(32, 0x1d2a45));
  // base model (left), grown model (right)
  const base = boxMesh(2.5, 2.5, 2.5, THREE_COLORS.dim, 0.7); base.position.set(-4, 0, 0); group.add(base);
  const grown = boxMesh(3.2, 3.2, 3.2, THREE_COLORS.teal, 0.5); grown.position.set(4, 0, 0); group.add(grown);
  // growth layers stacking on the grown model
  const layers = [];
  const colors = [THREE_COLORS.teal, THREE_COLORS.ok, THREE_COLORS.amber, THREE_COLORS.violet];
  for (let i = 0; i < 4; i++) {
    const m = boxMesh(2.8, 0.6, 2.8, colors[i], 0.6); m.position.set(4, 0, 0); group.add(m);
    layers.push(m);
  }
  // arrow
  const arrow = new THREE.Line(new THREE.BufferGeometry().setFromPoints([
    new THREE.Vector3(-2.3, 0, 0), new THREE.Vector3(2.3, 0, 0)]),
    new THREE.LineBasicMaterial({ color: THREE_COLORS.teal, transparent: true, opacity: 0.6 }));
  group.add(arrow);
  let t = 0, playing = true, autoRotate = false;
  function step() {
    if (playing) {
      t += 0.016;
      base.material.emissive = new THREE.Color(THREE_COLORS.dim); base.material.emissiveIntensity = 0.1;
      layers.forEach((m, i) => {
        const phase = (t * 0.5 + i * 0.25) % 1;
        m.position.y = 0.4 + i * 0.7 + (phase < 0.5 ? phase * 1.4 : 0);
        m.material.opacity = 0.4 + 0.5 * Math.sin(t * 2 + i);
        m.material.emissive = new THREE.Color(colors[i]);
        m.material.emissiveIntensity = 0.3;
      });
      grown.scale.setScalar(1 + 0.05 * Math.sin(t * 2));
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-growth');
    if (ro) {
      ro.innerHTML = `Growth · depth (stack layers) · widen (Σw_s·FFN_s, Net2Net) · MoE (sparsify to E experts) · one weight pool, larger model`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

// ---- 15. Supervisor & backend processes ---------------------------------
function sceneSupervisor(canvas) {
  const b = makeBase(canvas);
  const group = new THREE.Group(); b.add(group);
  b.add(gridPlane(32, 0x1d2a45));
  // supervisor core
  const core = sph(1.1, THREE_COLORS.teal, 0.95); group.add(core);
  // helper backends as a ring of cubes
  const helpers = [];
  const n = 7;
  const labels = ['convert', 'backend', 'connector', 'worker', 'loader', 'trainer', 'sweep'];
  for (let i = 0; i < n; i++) {
    const ang = (i / n) * Math.PI * 2;
    const r = 5.5;
    const m = boxMesh(1.1, 1.1, 1.1, THREE_COLORS.dim, 0.7);
    m.position.set(Math.cos(ang) * r, Math.sin(ang) * r, 0);
    group.add(m);
    const ln = new THREE.Line(new THREE.BufferGeometry().setFromPoints([core.position, m.position]),
      new THREE.LineBasicMaterial({ color: THREE_COLORS.dim, transparent: true, opacity: 0.25 }));
    group.add(ln);
    helpers.push({ mesh: m, ln, name: labels[i], state: 'idle' });
  }
  let t = 0, playing = true, autoRotate = false;
  function step() {
    if (playing) {
      t += 0.016;
      core.scale.setScalar(1 + 0.1 * Math.sin(t * 2));
      helpers.forEach((h, i) => {
        const state = Math.floor((t * 0.3 + i * 0.5) % 3);
        h.state = ['idle', 'running', 'sweeping'][state];
        const color = h.state === 'running' ? THREE_COLORS.ok : (h.state === 'sweeping' ? THREE_COLORS.amber : THREE_COLORS.dim);
        h.mesh.material.color.setHex(color);
        h.mesh.material.emissive = new THREE.Color(color);
        h.mesh.material.emissiveIntensity = h.state === 'idle' ? 0 : 0.4;
        h.mesh.position.y = Math.sin(t + i) * 0.4;
        h.ln.material.color.setHex(color);
        h.ln.material.opacity = h.state === 'idle' ? 0.15 : 0.5;
      });
    }
    b.orbit.tick();
    group.rotation.y += (autoRotate ? 0.002 : 0);
    b.renderer.render(b.scene, b.camera);
    const ro = document.getElementById('ro-supervisor');
    if (ro) {
      const running = helpers.filter(h => h.state !== 'idle').length;
      ro.innerHTML = `Supervisor · <b>${helpers.length}</b> helper processes · <b>${running}</b> active · start/stop/sweep · conformance-checked backends`;
    }
    rafId = requestAnimationFrame(step);
  }
  rafId = requestAnimationFrame(step);
  return {
    dispose: () => { cancelAnimationFrame(rafId); try { b.renderer.dispose(); } catch (_) {} if (b.ro) b.ro.disconnect(); },
    set(act, val) {
      if (act === 'play') { playing = !playing; return playing; }
      if (act === 'rotate') { autoRotate = !autoRotate; return autoRotate; }
    },
  };
}

/* ================================================================ boot */
const SCENES = {
  rubik: sceneRubik,
  gate: sceneGate,
  slicing: sceneSlicing,
  swarm: sceneSwarm,
  swarmmgr: sceneSwarmManager,
  router: sceneRouter,
  sandbox: sceneSandbox,
  formats: sceneFormats,
  spec: sceneSpec,
  agg: sceneAgg,
  cogentic: sceneCogentic,
  quic: sceneQuic,
  exchange: sceneExchange,
  ogec: sceneOgec,
  growth: sceneGrowth,
  supervisor: sceneSupervisor,
};

const instances = {};

function activateViz(name) {
  // hide all panels
  document.querySelectorAll('.viz-panel').forEach(p => p.classList.remove('active'));
  const panel = document.getElementById('viz-' + name);
  if (panel) panel.classList.add('active');
  // tabs
  document.querySelectorAll('.viz-tab').forEach(t => t.classList.toggle('active', t.dataset.viz === name));
  const stage = document.querySelector(`[data-viz-canvas="${name}"]`);
  if (!stage) return;
  // remove any previous canvas so each activation gets a fresh WebGL context
  const oldCv = stage.querySelector('canvas');
  if (oldCv) oldCv.remove();
  // destroy previous instance (cancels its rAF loop and disposes its renderer)
  if (instances[name] && instances[name].dispose) instances[name].dispose();
  // create a fresh canvas, absolutely positioned, bounded by the stage
  const cv = document.createElement('canvas');
  stage.appendChild(cv);
  try {
    instances[name] = SCENES[name](cv) || {};
  } catch (e) {
    console.error('viz scene error', name, e);
  }
}

function init() {
  const tabs = document.querySelectorAll('.viz-tab');
  if (!tabs.length) return;
  tabs.forEach(tab => {
    tab.addEventListener('click', () => activateViz(tab.dataset.viz));
  });
  // control buttons
  document.querySelectorAll('[data-viz-toggle]').forEach(btn => {
    btn.addEventListener('click', () => {
      const name = btn.dataset.vizToggle;
      const act = btn.dataset.vizAct;
      const inst = instances[name];
      if (!inst || !inst.set) return;
      const res = inst.set(act, true);
      if (act === 'play') {
        btn.textContent = res ? 'Pause' : 'Play';
        btn.classList.toggle('on', !!res);
      } else if (act === 'rotate') {
        btn.classList.toggle('on', !!res);
      } else {
        btn.classList.toggle('on', !!res);
      }
    });
  });
  // initial scene
  activateViz('rubik');
  // re-activate on resize to keep canvases correct
  let rt;
  window.addEventListener('resize', () => {
    clearTimeout(rt);
    rt = setTimeout(() => {
      Object.keys(instances).forEach(k => {
        const stage = document.querySelector(`[data-viz-canvas="${k}"]`);
        if (stage && stage.classList.contains('active')) activateViz(k);
      });
    }, 200);
  });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init);
} else {
  init();
}
