/**
 * File: claude-ui/src/bridge/mockCoord.ts
 * Purpose: In-memory coordinator store for the browser preview (plan CWF-9). It seeds a demo project run like the
 *          owner's: a coordinator and three worker threads, one "Owner PC" resource with a holder and a queue,
 *          standing rules, an open decision and a few messages, and follows crate::coord's rules for the person's
 *          actions the panel uses (release hands the PC to the next waiter and posts "your turn" + a handoff note,
 *          queue ordering, person-first take-over, emergency stop and resume (SHP-17), rules, decisions, directives, settings, memory).
 * Security: demo data only; nothing leaves the page. The real rules live in the Rust shell (claude-rust core coord.rs).
 * Dependencies: bridge/coord-types.
 */

import type { CoordAction, CoordActResult, CoordMessage, CoordView } from "./coord-types";

const PJ = "pj_00000000000000d1";
const CO = "th_00000000000000c0";
const W1 = "th_0000000000000001";
const W2 = "th_0000000000000002";
const W3 = "th_0000000000000003";
let seq = 0x100;
const id = (p: string) => `${p}_${(seq++).toString(16).padStart(16, "0")}`;

let store: CoordView | null = null;

function seed(): CoordView {
  const now = Date.now();
  const role = (threadId: string, r: "coordinator" | "worker", title: string, status: CoordView["roles"][number]["status"], waitingOn = "") => ({
    threadId,
    projectId: PJ,
    role: r,
    title,
    status,
    waitingOn,
    progress: [],
    updatedAt: now,
  });
  const msg = (from: string, to: string, kind: CoordMessage["kind"], trust: CoordMessage["trust"], text: string, ago: number): CoordMessage => ({
    id: id("ms"),
    projectId: PJ,
    from,
    to,
    kind,
    trust,
    text,
    cites: [],
    at: now - ago,
    deliveredAt: now - ago + 1000,
  });
  return {
    version: 1,
    rev: 1,
    roles: [
      role(CO, "coordinator", "Coordinator", "working"),
      { ...role(W1, "worker", "GPU benchmark", "working"), progress: [{ text: "Build kernels", state: "done" }, { text: "Run on the PC", state: "doing" }] },
      role(W2, "worker", "Desktop click-through", "waiting", "Owner PC"),
      role(W3, "worker", "Native runtime", "waiting", "Owner PC"),
    ],
    messages: [
      msg("person", CO, "note", "person", "Let the coordinator decide the PC order; threads keep working in the cloud meanwhile.", 900_000),
      msg(CO, W2, "relay", "model", "You are second on the PC. Keep coding the panel until your turn message arrives.", 600_000),
      msg(W1, CO, "note", "model", "GPU run is half done; about 20 minutes left.", 120_000),
    ],
    resources: [
      {
        id: "rs_00000000000000a1",
        projectId: PJ,
        name: "Owner PC",
        capacity: 1,
        leaseSecs: 3600,
        order: "manual",
        backfill: true,
        takeover: false,
        paused: false,
        movedAside: [],
        holders: [{ threadId: W1, class: "agent", units: 1, note: "GPU benchmark", since: now - 1_200_000, until: now + 2_400_000 }],
        queue: [
          { threadId: W2, class: "agent", units: 1, note: "desktop click-through", joinedAt: now - 900_000, skipped: 0 },
          { threadId: W3, class: "automation", units: 1, note: "26B sweep", joinedAt: now - 800_000, skipped: 0 },
        ],
        heldMs: [[W1, 1_200_000]],
        createdAt: now - 3_600_000,
      },
    ],
    rules: [
      { id: id("ru"), projectId: PJ, text: "Threads notify each other; never poll or give up while waiting.", quote: "Should really utilize having threads notify each other rather then them needing to do background checks", saidAt: now - 86_400_000, status: "active", addedBy: "person" },
      { id: id("ru"), projectId: PJ, text: "Commit directly to main; keep unstable code in opt-in files.", quote: "", saidAt: now - 172_800_000, status: "active", addedBy: "person" },
      { id: id("ru"), projectId: PJ, text: "Run the full test suite before every push.", quote: "", saidAt: now - 3_600_000, status: "suggested", addedBy: W3 },
    ],
    decisions: [
      {
        id: "dc_00000000000000b1",
        projectId: PJ,
        threadId: W3,
        question: "Delete the old 600B test outputs on A:?",
        options: [
          { label: "Delete them", consequence: "Frees 729 GB; cannot be undone." },
          { label: "Keep them", consequence: "Nothing changes." },
        ],
        recommended: 1,
        reason: "Deleting cannot be undone.",
        reversible: false,
        status: "open",
        at: now - 300_000,
      },
    ],
    memory: [{ projectId: PJ, name: "pc-run-queue", description: "order of PC runs and who goes next", body: "One heavy run at a time.", updatedAt: now - 60_000, updatedBy: CO }],
    proposedMemory: [{ projectId: PJ, name: "release-steps", description: "how a release is made", body: "Tag first, then build the installers.", updatedAt: now - 120_000, updatedBy: W3, hash: "demo0001" }],
    settings: [{ projectId: PJ, autoDecide: false, copyCoordinator: false, replyBudget: 2 }],
    log: [],
  };
}

function s(): CoordView {
  if (!store) store = seed();
  return store;
}

function fail(error: string): CoordActResult {
  return { ok: false, error, code: "E_BAD_REQUEST" };
}

function str(v: unknown): string {
  return typeof v === "string" ? v.trim() : "";
}

function post(project: string, from: string, to: string, kind: CoordMessage["kind"], trust: CoordMessage["trust"], text: string) {
  s().messages.push({ id: id("ms"), projectId: project, from, to, kind, trust, text, cites: [], at: Date.now(), deliveredAt: null });
}

const RANK = { human: 0, agent: 1, automation: 2 } as const;

/** Sorts the queue (class first) and grants free units to its head, like coord.rs grant (no backfill here). */
function grant(r: CoordView["resources"][number], now: number): string[] {
  const x = s();
  const rank = (w: (typeof r.queue)[number]) => RANK[w.class ?? "agent"] * 2 + (w.front ? 0 : 1);
  r.queue.sort((a, b) => rank(a) - rank(b));
  const got: string[] = [];
  while (!r.paused && r.queue.length && r.queue[0]!.units <= r.capacity - r.holders.reduce((a, y) => a + y.units, 0)) {
    const w = r.queue.shift()!;
    r.holders.push({ threadId: w.threadId, class: w.class ?? "agent", units: w.units, note: w.note, since: now, until: now + r.leaseSecs * 1000 });
    if (w.threadId !== "person") post(r.projectId, "system", w.threadId, "turn", "system", `Your turn on ${r.name}: you hold ${w.units}/${r.capacity} units. Release it when you are done.`);
    const role = x.roles.find((y) => y.threadId === w.threadId);
    if (role) {
      role.status = "working";
      role.waitingOn = "";
    }
    got.push(w.threadId);
  }
  return got;
}

/** The demo's coord.get. */
export function mockCoordGet(projectId?: string): { ok: true; coord: CoordView } {
  const x = s();
  const keep = <T extends { projectId: string }>(l: T[]) => (projectId ? l.filter((r) => r.projectId === projectId) : l);
  return {
    ok: true,
    coord: JSON.parse(
      JSON.stringify({ ...x, unread: Object.fromEntries(keep(x.roles).map((r) => [r.threadId, x.messages.filter((m) => m.to === r.threadId && !m.deliveredAt).length])), roles: keep(x.roles), messages: keep(x.messages).slice().reverse(), resources: keep(x.resources), rules: x.rules.filter((r) => !r.projectId || !projectId || r.projectId === projectId), decisions: keep(x.decisions), memory: keep(x.memory), proposedMemory: keep(x.proposedMemory ?? []), settings: keep(x.settings) }),
    ),
  };
}

/** The demo's coord.act (the window is always the person). */
export function mockCoordAct(action: CoordAction, p: Record<string, unknown>): CoordActResult {
  const x = s();
  const now = Date.now();
  x.rev++;
  switch (action) {
    case "personSay": {
      const text = str(p.text);
      if (!text) return fail("text is missing.");
      const to = str(p.to) && str(p.to) !== "coordinator" ? str(p.to) : x.roles.find((r) => r.projectId === p.projectId && r.role === "coordinator")?.threadId;
      if (!to) return fail("This project has no coordinator yet.");
      post(str(p.projectId), "person", to, "note", "person", text);
      return { ok: true };
    }
    case "directivePost": {
      const text = str(p.text);
      if (!text) return fail("text is missing.");
      const targets = x.roles.filter((r) => r.projectId === p.projectId && r.status !== "done");
      for (const r of targets) post(str(p.projectId), "person", r.threadId, "directive", "person", text);
      if (p.saveAsRule === true) x.rules.push({ id: id("ru"), projectId: str(p.projectId), text, quote: text, saidAt: now, status: "active", addedBy: "person" });
      return { ok: true, value: { threads: targets.map((r) => r.threadId) } };
    }
    case "ruleAdd": {
      const text = str(p.text);
      if (!text) return fail("text is missing.");
      x.rules.push({ id: id("ru"), projectId: str(p.projectId), text, quote: str(p.quote), saidAt: now, status: "active", addedBy: "person" });
      return { ok: true };
    }
    case "ruleAccept":
    case "ruleRetire": {
      const r = x.rules.find((y) => y.id === p.id);
      if (!r) return fail("Unknown rule.");
      r.status = action === "ruleAccept" ? "active" : "retired";
      return { ok: true };
    }
    case "memoryAccept":
    case "memoryDecline": {
      const note = (x.proposedMemory ?? []).find((d) => d.projectId === p.projectId && d.name === p.name);
      if (!note) return fail("No such note is waiting.");
      if (action === "memoryAccept") {
        // The person accepts the text they read (CWE-367).
        if (p.hash !== note.hash) return fail("The note changed. Read it again.");
        const { hash: _hash, ...doc } = note;
        x.memory = [...x.memory.filter((d) => d.projectId !== note.projectId || d.name !== note.name), doc];
      }
      x.proposedMemory = (x.proposedMemory ?? []).filter((d) => d !== note);
      return { ok: true };
    }
    case "decisionAnswer": {
      const d = x.decisions.find((y) => y.id === p.id);
      if (!d || (d.status !== "open" && d.status !== "auto")) return fail("That decision is closed.");
      const chosen = Number(p.chosen);
      if (!Number.isInteger(chosen) || chosen < 0 || chosen >= d.options.length) return fail("chosen is not one of the options.");
      d.status = "answered";
      d.chosen = chosen;
      d.answeredAt = now;
      post(d.projectId, "person", d.threadId, "decision", "person", `Decision "${d.question}": ${d.options[chosen]!.label}.`);
      return { ok: true };
    }
    case "settingsSet": {
      let st = x.settings.find((y) => y.projectId === p.projectId);
      if (!st) {
        st = { projectId: str(p.projectId), autoDecide: false, copyCoordinator: false, replyBudget: 2 };
        x.settings.push(st);
      }
      if (typeof p.autoDecide === "boolean") st.autoDecide = p.autoDecide;
      if (typeof p.copyCoordinator === "boolean") st.copyCoordinator = p.copyCoordinator;
      if (typeof p.replyBudget === "number" && Number.isInteger(p.replyBudget) && p.replyBudget >= 0 && p.replyBudget <= 20) st.replyBudget = p.replyBudget;
      return { ok: true, value: st };
    }
    case "queueOrder": {
      const r = x.resources.find((y) => y.id === p.resourceId);
      if (!r) return fail("Unknown resource.");
      const order = Array.isArray(p.order) ? (p.order as string[]) : [];
      const sorted = order.map((t) => r.queue.find((w) => w.threadId === t)).filter((w): w is NonNullable<typeof w> => !!w);
      r.queue = [...sorted, ...r.queue.filter((w) => !order.includes(w.threadId))];
      if (r.order === "fair") r.order = "manual";
      return { ok: true, value: { queue: r.queue.map((w) => w.threadId) } };
    }
    case "release": {
      const r = x.resources.find((y) => y.id === p.resourceId);
      if (!r) return fail("Unknown resource.");
      const h = r.holders.find((y) => y.threadId === (p.threadId ?? "person"));
      if (!h) return fail("That thread does not hold this resource.");
      r.holders = r.holders.filter((y) => y !== h);
      const notified = grant(r, now);
      const co = x.roles.find((y) => y.projectId === r.projectId && y.role === "coordinator");
      if (co) post(r.projectId, "system", co.threadId, "handoff", "system", `${h.threadId} released ${r.name}; next: ${notified.join(", ") || "nobody was waiting"}.`);
      return { ok: true, value: { released: true, notified } };
    }
    case "queueJoin": {
      // The window is the person, so a join without a thread is the person's own (class human).
      const r = x.resources.find((y) => y.id === p.resourceId);
      if (!r) return fail("Unknown resource.");
      if (r.holders.some((h) => h.threadId === "person") || r.queue.some((w) => w.threadId === "person")) return fail("That thread already holds or waits for this resource.");
      const units = r.capacity;
      const moved = r.takeover && !r.paused ? r.holders.slice().sort((a, b) => RANK[b.class ?? "agent"] - RANK[a.class ?? "agent"] || b.since - a.since) : [];
      if (moved.length) r.holders = [];
      for (const h of moved) {
        r.queue.unshift({ threadId: h.threadId, class: h.class ?? "agent", front: true, units: h.units, note: h.note, joinedAt: now, skipped: 0 });
        const n = (r.movedAside ??= []).find((e) => e[0] === h.threadId);
        if (n) n[1]++;
        else r.movedAside.push([h.threadId, 1]);
        post(r.projectId, "system", h.threadId, "moved-aside", "system", `The person took over ${r.name}. Your lease has ended: stop using ${r.name} now.`);
      }
      r.queue.push({ threadId: "person", class: "human", units, note: str(p.note), joinedAt: now, skipped: 0 });
      const got = grant(r, now);
      return { ok: true, value: { granted: got.includes("person"), movedAside: moved.map((h) => h.threadId) } };
    }
    case "queueLeave": {
      const r = x.resources.find((y) => y.id === p.resourceId);
      if (!r || !r.queue.some((w) => w.threadId === "person")) return fail("That thread is not waiting for this resource.");
      r.queue = r.queue.filter((w) => w.threadId !== "person");
      return { ok: true, value: { left: true, notified: grant(r, now) } };
    }
    case "resourceSet": {
      const r = x.resources.find((y) => y.id === p.resourceId);
      if (!r || typeof p.takeover !== "boolean") return fail("takeover is missing.");
      r.takeover = p.takeover;
      return { ok: true, value: { takeover: r.takeover } };
    }
    case "resourceStop": {
      const r = x.resources.find((y) => y.id === p.resourceId);
      if (!r) return fail("Unknown resource.");
      const stopped = r.holders.map((h) => h.threadId).filter((h) => h !== "person");
      r.holders = [];
      r.paused = true;
      for (const h of stopped) post(r.projectId, "system", h, "stopped", "system", `The person stopped ${r.name}. Your lease has ended: stop using ${r.name} now.`);
      return { ok: true, value: { stopped, paused: true } };
    }
    case "resourceResume": {
      const r = x.resources.find((y) => y.id === p.resourceId);
      if (!r?.paused) return fail("That resource is not stopped.");
      r.paused = false;
      return { ok: true, value: { resumed: true, notified: grant(r, now) } };
    }
    case "resourceCreate": {
      const name = str(p.name);
      if (!name) return fail("name is missing.");
      x.resources.push({ id: id("rs"), projectId: str(p.projectId), name, capacity: Number(p.capacity) || 1, leaseSecs: 3600, takeover: p.takeover === true, paused: false, movedAside: [], order: (str(p.order) as "fifo" | "fair" | "manual") || "fifo", backfill: true, holders: [], queue: [], heldMs: [], createdAt: now });
      return { ok: true };
    }
    case "inbox": {
      // CWF-8 demo: same shape as coord.rs (messages, trust-labelled text, how many are left).
      const t = str(p.threadId);
      const mine = x.messages.filter((m) => m.to === t && !m.deliveredAt).slice(0, 8);
      for (const m of mine) m.deliveredAt = now;
      const esc = (v: string) => v.replace(/</g, "&lt;");
      const rendered = mine.map((m) => `<message id="${m.id}" from="${m.from}" trust="${m.trust}" kind="${m.kind}">\n${esc(m.text)}\n</message>\n`).join("");
      return { ok: true, value: { messages: mine, rendered, more: x.messages.filter((m) => m.to === t && !m.deliveredAt).length } };
    }
    case "memoryRemove":
      x.memory = x.memory.filter((d) => !(d.projectId === p.projectId && d.name === p.name));
      return { ok: true };
    default:
      return fail("The preview does not act on that.");
  }
}

/** SHP-23: the script of demo mode, one step after the other; another number does nothing. */
export function demoStep(n: number): void {
  const x = s();
  x.rev++;
  if (n === 0) post(PJ, W1, "person", "question", "model", "The benchmark is done. Keep the raw logs, or only the summary?");
  if (n === 1) {
    const r = x.roles.find((y) => y.threadId === W2);
    if (r) Object.assign(r, { status: "done", waitingOn: "", updatedAt: Date.now() });
  }
  if (n === 2) {
    x.decisions.push({
      id: id("dc"), projectId: PJ, threadId: CO, question: "Which test goes first on the PC?",
      options: [{ label: "The short one", consequence: "Ten minutes." }, { label: "The long one", consequence: "Two hours." }],
      recommended: 0, reason: "Both need the PC.", reversible: true, status: "open", at: Date.now(),
    });
  }
}
