/**
 * File: site/assets/lab/scenes/peer-swarm.js
 * Purpose: Visual Lab scene "Peer swarm". Replays the NEXUS swarm (crates/nexus-swarm,
 *          roadmap SWM-1..9): nothing is sent until the owner consents; the manager opens
 *          one UDP socket, learns its public address with NEXUS's own STUN client from two
 *          servers (same mapping = punchable, different = needs a relay), announces a signed
 *          advert on the LAN (multicast 239.255.78.83:37478, TTL 1, every 30 s), registers its
 *          own advert at a rendezvous and looks up a swarm id, fetches the manifest (accepted
 *          only if it hashes to the swarm id), and downloads slices rarest first from several
 *          peers, each slice from one peer, hashed as it arrives into a private partial folder.
 *          A peer that sends a bad slice gets a strike and the slice goes to another peer.
 *          When every slice is held each file is hashed in full and only then hard-linked to
 *          its final name; the node then seeds.
 *
 * What is example data: the peers, which slices each holds and the 12-slice model (real
 *          swarms use 64 MiB slices). The order and the checks are the code's.
 *
 * Security: pure function of its parameters; text via the player's label API.
 * Dependencies: ../core.js
 */

import { THREE, lerp, snap } from '../core.js';

const N = 12;
const NODES = {
  A: { x: -1.5, y: 0, label: 'you (node A)', color: 'violet' },
  B: { x: -8.5, y: 3.6, label: 'node B (LAN)', color: 'accent' },
  C: { x: -8.5, y: -3.6, label: 'node C (LAN)', color: 'accent' },
  S1: { x: 7.5, y: 5.2, label: 'STUN 1', color: 'cyan' },
  S2: { x: 11.5, y: 5.2, label: 'STUN 2', color: 'cyan' },
  R: { x: 7.5, y: 0.2, label: 'rendezvous', color: 'amber' },
  D: { x: 12.0, y: -3.8, label: 'node D (internet)', color: 'green' },
};
const HOLDS = { B: [0, 1, 2, 3, 4, 5, 6, 7], C: [4, 5, 6, 7, 8, 9, 10, 11], D: [...Array(N).keys()] };

function simulate(p, mode) {
  const punchable = mode === 'eim';
  const bad = !!p.bad;
  const state = { dNat: '', consent: false, socket: false, pub: null, nat: '', adverts: [], peers: [], have: Array(N).fill(0), from: Array(N).fill(''), strikes: {}, banned: [], msgs: [], flows: [], phase: 'off', log: [], manifest: false, seeding: false };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 2.2) => { steps.push({ title, text, dur, snap: snap(state) }); state.flows = []; };

  push('Off until you say yes', 'A default install sends nothing. Every switch in swarm.json stays off until the owner accepts the current consent text, and a kill switch overrides all of them. Listening for LAN adverts is the only thing on by default, and it only receives.', 2.6);
  state.consent = true; state.socket = true; state.phase = 'stun';
  state.flows = [['A', 'S1', 'cyan'], ['A', 'S2', 'cyan']];
  state.pub = '203.0.113.7:51820';
  state.nat = 'same mapping from both servers: punchable';
  state.dNat = punchable ? 'endpoint-independent NAT' : 'endpoint-dependent NAT';
  state.log.push({ text: `STUN: public ${state.pub}`, cls: 'good' });
  push('Learn the public address (STUN)', `After consent the manager opens ONE UDP socket and sends RFC 8489 Binding requests from it (random transaction id, FINGERPRINT) to two NEXUS STUN servers on different IPs. Answers count only from the server asked, with the same transaction id and a public address. Retries start at 500 ms and double, at most 4 sends. Both report ${state.pub}${punchable ? ', the same mapping, so this NAT can be hole-punched.' : '. Node D\'s NAT, though, maps each destination differently, so D cannot be punched.'} The same socket later carries QUIC, so peers see this exact mapping.`, 2.8);
  state.phase = 'lan';
  state.flows = [['A', 'B', 'violet'], ['A', 'C', 'violet']];
  state.peers.push('B', 'C');
  state.log.push({ text: 'LAN: B and C verified', cls: 'good' });
  push('Announce on the LAN', 'Every 30 s node A multicasts a signed advert (239.255.78.83:37478, TTL 1, so it never leaves the local network). An advert lists addresses and, per model swarm, the capabilities its switches allow, and is valid at most 600 s. Signed bytes start with "NEXUS-SWARM-V1\\n<type>\\n<node>\\n" (Ed25519 node key). B and C check the signature, the time window and that the sequence number is newer than the last one from that node (replay).', 2.8);
  state.phase = 'rendezvous';
  state.flows = [['A', 'R', 'amber'], ['R', 'A', 'amber']];
  state.peers.push('D');
  state.log.push({ text: 'rendezvous: D offers the swarm', cls: 'good' });
  push('Register and look up at a rendezvous', 'A registers its own advert (a node may register only its own) at a rendezvous whose key is pinned in swarm.json as <node id>@host:port, and looks up the swarm id of the model it wants. The rendezvous returns D\'s signed advert. Peers learned this way are dialed only on public addresses; LAN peers may use private ones.', 2.6);
  // Sessions: QUIC + TLS 1.3 with raw Ed25519 keys; D only if punchable.
  state.phase = 'sessions';
  const reachable = ['B', 'C', ...(punchable ? ['D'] : [])];
  state.flows = reachable.map((x) => [x, 'A', 'green']);
  state.log.push({ text: `sessions: ${reachable.join(', ')}${punchable ? '' : ' (D unreachable)'}`, cls: punchable ? 'good' : 'warn' });
  push('Open sessions', `QUIC with TLS 1.3 on the STUN socket. Both ends authenticate with their node keys as raw public keys (RFC 7250, no certificates): A pins each peer's key from its signed advert. punch_connect races dials to every candidate address; when both sides dial at once each side's packets open its own NAT.${punchable ? ' All three peers connect.' : ' D sits behind an endpoint-dependent NAT, so the punch fails; a NEXUS relay that forwards ciphertext only is planned (SWM-12). A continues with B and C.'}`, 2.8);

  state.phase = 'manifest';
  state.manifest = true;
  state.flows = [['B', 'A', 'accent']];
  state.log.push({ text: 'manifest matches the swarm id', cls: 'good' });
  push('Fetch the manifest, check it against the swarm id', 'POST /v1/nexus/swarm/fetch with a swarm id starts the download. The manifest lists every slice as byte ranges plus SHA-256 (tensor slices from the runtime\'s slice plan, meta slices for headers and padding, together covering every byte). It is accepted only if SHA-256("NEXUS-SWARM-V1\\nswarm\\n" ‖ base ‖ manifest digest) equals the swarm id asked for, so a peer cannot substitute another model.', 2.8);

  // Rarest first over reachable holders.
  const holders = (i) => reachable.filter((x) => HOLDS[x].includes(i));
  const order = [...Array(N).keys()].sort((a, b) => holders(a).length - holders(b).length || a - b);
  const load = {};
  state.phase = 'download';
  const assign = (i) => {
    const hs = holders(i).filter((h) => !state.banned.includes(h));
    hs.sort((a, b) => (load[a] || 0) - (load[b] || 0) || a.localeCompare(b));
    return hs[0];
  };
  const batches = [order.slice(0, 4), order.slice(4, 8), order.slice(8, 12)];
  let badDone = false;
  batches.forEach((batch, bi) => {
    const flows = [];
    const notes = [];
    for (const i of batch) {
      let peer = assign(i);
      if (bad && peer === 'C' && !badDone) {
        badDone = true;
        state.strikes.C = (state.strikes.C || 0) + 1;
        flows.push(['C', 'A', 'red']);
        notes.push(`slice ${i} from C hashed wrong: strike 1 for C, requeued`);
        state.log.push({ text: `slice ${i}: C sent bad bytes (strike ${state.strikes.C})`, cls: 'bad' });
        const others = holders(i).filter((h) => h !== 'C');
        peer = others.sort((a, b) => (load[a] || 0) - (load[b] || 0))[0];
      }
      load[peer] = (load[peer] || 0) + 1;
      state.have[i] = 1; state.from[i] = peer;
      flows.push([peer, 'A', 'green']);
    }
    state.flows = flows;
    const cnt = (i) => holders(i).length;
    push(`Download, round ${bi + 1}: slices ${batch.join(', ')}`, `${bi === 0 ? `Rarest first: the slices held by the fewest reachable peers go first (here ${batch.map((i) => `${i}×${cnt(i)}`).join(', ')}), so a peer that leaves takes as little unique data with it as possible. ` : ''}Each slice comes from one peer, in 1 MiB chunks hashed as they arrive into the private .nexus-swarm-partial/<swarm id>/ folder; progress survives restarts.${notes.length ? ` ${notes.join('; ')}. At three strikes a peer is refused for the life of the manager.` : ''}`, 2.4);
  });
  state.phase = 'verify';
  state.log.push({ text: 'all slices held; files hashed in full', cls: 'good' });
  push('Verify the whole file, then publish it', 'With every slice held, each file is hashed in full against the manifest\'s file hash, and only then hard-linked to its final name in the models folder, never overwriting an existing file. max_disk_mb bounds everything a run downloads.', 2.4);
  state.phase = 'seed'; state.seeding = true;
  state.flows = [['A', 'B', 'green'], ['A', 'C', 'green']];
  push('Now A seeds', 'The completed model joins its swarm: A serves slices to others (switches checked on every request, upload capped by max_upload_kbps). A model whose file disappears leaves its swarm on the next rescan.', 2.2);
  return { initial, steps };
}

function build(ctx) {
  const g = new THREE.Group(); ctx.root.add(g);
  const view = { g, nodes: {}, slices: [], peerHave: {}, flows: [] };
  const lan = ctx.box(12.5, 11.5, 2.5, 'accent', { opacity: 0.03, edgeColor: 'accent', edgeOpacity: 0.45 });
  lan.position.set(-5, 0, 0); g.add(lan);
  ctx.label('lan').set('local network', 'multicast TTL 1 stays here', 'title').at(-5, 6.2, 0).show();
  const nat = ctx.box(0.15, 11.5, 2.5, 'border-strong', { opacity: 0.5 }); nat.position.set(2.6, 0, 0); g.add(nat);
  ctx.label('nat').set('your NAT', '', 'title').at(2.6, -6.2, 0).show();
  const natD = ctx.box(3.6, 0.12, 2.5, 'border-strong', { opacity: 0.5 }); natD.position.set(12.0, -2.3, 0); g.add(natD); view.natD = natD;
  ctx.label('inet').set('internet', '', 'title').at(9.5, -6.2, 0).show();
  for (const [id, n] of Object.entries(NODES)) {
    const big = id === 'A';
    const m = id === 'R' || id.startsWith('S') ? new THREE.Mesh(new THREE.CylinderGeometry(0.7, 0.7, 1.2, 20), ctx.mat(n.color, { opacity: 0.7 })) : ctx.box(big ? 1.8 : 1.4, big ? 1.4 : 1.1, 1.4, n.color, { opacity: 0.8 });
    m.position.set(n.x, n.y, 0); g.add(m);
    view.nodes[id] = m;
  }
  // A's slices (below A) and each peer's have-map (beside the peer).
  for (let i = 0; i < N; i++) {
    const s = ctx.box(0.42, 0.42, 0.42, 'border-strong', { opacity: 0.5 });
    s.position.set(-1.5 - (N / 2) * 0.5 + i * 0.5 + 0.25, -1.6, 0); g.add(s); view.slices.push(s);
  }
  for (const id of ['B', 'C', 'D']) {
    view.peerHave[id] = [];
    for (let i = 0; i < N; i++) {
      const s = ctx.box(0.22, 0.22, 0.22, HOLDS[id].includes(i) ? 'green' : 'border', { opacity: HOLDS[id].includes(i) ? 0.85 : 0.25 });
      s.position.set(NODES[id].x - 1.5 + i * 0.27, NODES[id].y - 1.05, 0); g.add(s); view.peerHave[id].push(s);
    }
  }
  for (let f = 0; f < 6; f++) {
    const pk = ctx.box(0.36, 0.36, 0.36, 'green', { emissive: 0.5 }); pk.visible = false; g.add(pk);
    const ln = ctx.line([[0, 0, 0], [1, 0, 0]], 'green', 0.5); ln.visible = false; ln.frustumCulled = false; g.add(ln);
    view.flows.push({ pk, ln });
  }
  return view;
}

function draw(view, from, to, k, ctx) {
  const reach = new Set(to.peers);
  for (const [id, m] of Object.entries(view.nodes)) {
    const n = NODES[id];
    const on = id === 'A' ? to.consent : id.startsWith('S') ? !!to.pub : id === 'R' ? to.phase !== 'off' && to.phase !== 'stun' && to.phase !== 'lan' : reach.has(id);
    const banned = (to.strikes[id] || 0) > 0;
    ctx.paint(m, banned ? 'amber' : n.color, { opacity: on ? 0.9 : 0.3, emissive: on ? 0.15 : 0 });
    let sub = '';
    if (id === 'A') sub = to.consent ? (to.pub ? `public ${to.pub}` : 'socket open') : 'consent: off';
    if (id === 'D') sub = to.dNat;
    if ((id === 'B' || id === 'C' || id === 'D') && to.strikes[id]) sub = `${to.strikes[id]} strike`;
    ctx.label(`n-${id}`).set(n.label, sub, id === 'A' ? 'packet' : banned ? 'warn' : 'plain').at(n.x, n.y + 1.25, 0.6).show();
  }
  view.slices.forEach((s, i) => {
    const had = from.have[i]; const has = to.have[i];
    const v = had ? 1 : has ? k : 0;
    const col = has ? (to.from[i] === 'B' || to.from[i] === 'C' ? 'accent' : 'green') : 'border-strong';
    ctx.paint(s, col, { opacity: 0.35 + 0.6 * v, emissive: has && !had ? 0.4 * (1 - k) : 0 });
  });
  ctx.label('slicesT').set(to.manifest ? `model: ${to.have.reduce((a, b) => a + b, 0)} of ${N} slices held` : 'model wanted (no manifest yet)', to.seeding ? 'complete, seeding' : 'partial folder = quarantine', to.seeding ? 'good' : 'plain').at(-1.5, -2.55, 0.6).show();
  // Flows: packets move from source to target.
  view.flows.forEach((f, idx) => {
    const fl = to.flows[idx];
    f.pk.visible = !!fl; f.ln.visible = !!fl;
    if (!fl) return;
    const a = NODES[fl[0]]; const b = NODES[fl[1]];
    const kk = Math.min(1, k * 1.25);
    f.pk.position.set(lerp(a.x, b.x, kk), lerp(a.y, b.y, kk), 0.3);
    ctx.paint(f.pk, fl[2], { emissive: 0.5 });
    const arr = f.ln.geometry.attributes.position.array;
    arr.set([a.x, a.y, 0, b.x, b.y, 0]);
    f.ln.geometry.attributes.position.needsUpdate = true;
  });
}

function panel(to) {
  const held = to.have.reduce((a, b) => a + b, 0);
  return [
    { kv: [['consent', to.consent ? 'accepted' : 'off', to.consent ? 'good' : 'warn'], ['public address', to.pub || '-'], ['your NAT', to.nat || '-', to.nat ? 'good' : ''], ["D's NAT", to.dNat || '-', to.dNat.startsWith('endpoint-dependent') ? 'warn' : to.dNat ? 'good' : ''], ['phase', to.phase, 'hot'], ['peers', to.peers.join(', ') || '-']] },
    { title: 'Slices', meter: { total: N, parts: [{ value: held, cls: 'green' }], left: `${held} of ${N} held`, right: 'each hashed on arrival' } },
    { title: 'Who sent which slice', table: { head: ['slice', 'from', 'holders'], rows: [...Array(N).keys()].map((i) => ({ cells: [String(i), to.from[i] || '-', ['B', 'C', 'D'].filter((x) => HOLDS[x].includes(i)).join(' ')], cls: to.have[i] ? '' : 'dim' })) } },
    { title: 'Events', log: to.log.length ? to.log : [{ text: 'nothing sent', cls: '' }] },
    { title: 'Identities and checks', formula: 'node id = hex(Ed25519 public key)\nadvert: signed, ≤ 600 s, seq increases\nswarm_id = SHA-256("NEXUS-SWARM-V1\\nswarm\\n"\n            ‖ base ‖ manifest digest)\nslice ok ⇔ SHA-256(bytes) = manifest entry\n3 bad slices ⇒ peer refused for the run' },
  ];
}

export default {
  title: 'Peer swarm: discovery, NAT and slice exchange',
  camera: { pos: [1.8, 1.2, 25], target: [1.8, 0.2, 0], fov: 42 },
  legend: [['violet', 'you'], ['accent', 'LAN peers'], ['green', 'internet peer / slice transfer'], ['cyan', 'STUN servers'], ['amber', 'rendezvous / strike'], ['red', 'bad slice']],
  modes: { label: 'Node D\'s NAT', value: 'eim', options: [{ id: 'eim', label: 'Endpoint-independent (punchable)' }, { id: 'edm', label: 'Endpoint-dependent (needs relay)' }] },
  params: [{ id: 'bad', label: 'C sends a bad slice', min: 0, max: 1, value: 1, format: (v) => (v ? 'yes' : 'no') }],
  simulate,
  build,
  draw,
  panel,
};
