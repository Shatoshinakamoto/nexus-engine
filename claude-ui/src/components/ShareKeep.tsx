/**
 * File: claude-ui/src/components/ShareKeep.tsx
 * Purpose: "Keep available" under an installed community item, the installed items that too few people keep, and the space
 *          that shared items may take (community sharing hub plan rows CSH-51 and CSH-52, docs/features/community-sharing-hub.md).
 * Inputs: the address and title of an installed item; the answers of `shareKeeps`, `shareKeep`, `shareKeepStop`,
 *         `shareKeepers`, `shareNeeded`, `shareHelp` and `shareSpace` through the bridge (UNTRUSTED until lib/shareKeep parses them).
 * Outputs: `shareKeep` (SENSITIVE_RUNTIME_ACTION: the shell shows the whole promise and asks first, NIST AC-3),
 *          `shareKeepStop`, `shareKeepers` and `shareNeeded` (ask the person's own hub, only after a click), `shareSpace`;
 *          `shareHelp` (SENSITIVE_RUNTIME_ACTION: a standing permission, off by default).
 * Security: opening a view uses no network. Nothing is promised by itself (CWE-862). What others can see is said before
 *           the click (CWE-359). The runtime checks the files against the signature before it shares them (CWE-345).
 *           Text renders as React text (CWE-79).
 * Dependencies: React, the shared component kit, lib/shareKeep.ts.
 */

import { useState } from "react";
import type { CallResult } from "../bridge/types";
import { useBridge } from "../lib/bridge-context";
import { gb, KEEP_DAYS, keepersText, keepRefusal, keptState, MAX_SPACE_GB, neededText, parseKeep, parseKeepers, parseNeeded, spaceOf, type Keepers, type KeepState, type NeededItem } from "../lib/shareKeep";
import { toast } from "../lib/store";
import { numberChoices } from "../lib/pickers";
import { NumberInput } from "./pickers";
import { Button, Callout, Field, Select, Switch } from "./ui";

const UNREADABLE = "The answer could not be read.";

/** The state behind both views: reading it, and running one request that answers with the new state. */
function useKeep() {
  const bridge = useBridge();
  const [state, setState] = useState<KeepState | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const load = async () => {
    setProblem(null);
    const r = await bridge.runtime.call<unknown>("shareKeeps");
    const s = r.ok ? parseKeep(r.data) : null;
    setState(s);
    if (!s) setProblem(r.ok ? UNREADABLE : keepRefusal(r.error));
  };
  /** Sends one request. Gives the new state, or null after a refusal (said here) or a "no" in the shell's dialog. */
  const send = async (key: string, failed: string, call: () => Promise<CallResult<unknown>>): Promise<KeepState | null> => {
    setBusy(key);
    const r = await call().finally(() => setBusy(null));
    if (!r.ok && r.declined) return null;
    const s = r.ok ? parseKeep(r.data) : null;
    if (s) setState(s);
    else toast("danger", failed, r.ok ? UNREADABLE : keepRefusal(r.error));
    return s;
  };
  return { bridge, state, problem, busy, setBusy, load, send };
}

/**
 * The button "Keep available" and, when it is open, the promise.
 *
 * @param cid   manifest CID of an installed item
 * @param title the item's title, for the names of the buttons in a screen reader
 */
export function ShareKeep({ cid, title }: { cid: string; title: string }) {
  const { bridge, state, problem, busy, setBusy, load, send } = useKeep();
  const [open, setOpen] = useState(false);
  const [days, setDays] = useState("14");
  const [announce, setAnnounce] = useState(true);
  const [others, setOthers] = useState<Keepers | null>(null);

  const toggle = () => {
    if (!open) void load();
    setOpen(!open);
  };
  const keep = async () => {
    const s = await send("keep", "Not kept", () => bridge.runtime.call<unknown>("shareKeep", { cid, days: Number(days), announce }));
    const until = s?.items.find((i) => i.cid === cid)?.until;
    if (!s || !until) return;
    if (s.notTold) toast("info", `Kept until ${until}, but your hub does not know it`, keepRefusal(s.notTold));
    else toast("ok", `Kept available until ${until}`, "Leave NEXUS running with the community swarm on, so that others can get it.");
  };
  const stop = async () => {
    if (await send("stop", "Not stopped", () => bridge.runtime.call<unknown>("shareKeepStop", { cid }))) toast("ok", "Stopped", `This computer does not promise to keep ${title} any more.`);
  };
  const ask = async () => {
    setBusy("ask");
    const r = await bridge.runtime.call<unknown>("shareKeepers", { cid }).finally(() => setBusy(null));
    const k = r.ok ? parseKeepers(r.data, cid) : null;
    if (k) setOthers(k);
    else toast("danger", "No answer", r.ok ? UNREADABLE : keepRefusal(r.error));
  };
  const mine = state?.items.find((i) => i.cid === cid);

  return (
    <div>
      <Button size="sm" variant="ghost" aria-expanded={open} onClick={toggle} aria-label={`${open ? "Hide keeping" : "Keep available"}: ${title}`}>
        {open ? "Hide keeping" : "Keep available"}
      </Button>
      {open ? (
        <div aria-live="polite">
          {state ? (
            <>
              <p className="small">{keptState(mine, state.running)}</p>
              <p className="muted small">An item stays in the community as long as some computers share it.</p>
              <Field label="Keep it for">
                <Select aria-label={`How long to keep: ${title}`} value={days} onChange={(e) => setDays(e.target.value)} options={KEEP_DAYS.map((d) => ({ value: String(d), label: `${d} days` }))} />
              </Field>
              <div className="row small" style={{ padding: "10px 0" }}>
                <Switch checked={announce} onChange={setAnnounce} label={`Tell my hub: ${title}`} /> <span aria-hidden="true">Tell my hub</span>
              </div>
              <p className="muted small">Your hub then shows the promise with your publisher key, so that others know the item will stay. Your address is not in it.</p>
              <div className="row">
                <Button size="sm" onClick={() => void keep()} busy={busy === "keep"} disabled={busy !== null} aria-label={`Keep it available: ${title}`}>
                  Keep it available
                </Button>
                {mine ? (
                  <Button size="sm" onClick={() => void stop()} busy={busy === "stop"} disabled={busy !== null} aria-label={`Stop keeping: ${title}`}>
                    Stop keeping
                  </Button>
                ) : null}
                <Button size="sm" variant="ghost" onClick={() => void ask()} busy={busy === "ask"} disabled={busy !== null} aria-label={`Who else keeps it? ${title}`}>
                  Who else keeps it?
                </Button>
              </div>
              {mine?.announced ? <p className="muted small">{`Stopping works on this computer at once. Your hub shows the promise until ${mine.until}.`}</p> : null}
              {others ? <p className="small">{keepersText(others)}</p> : <p className="muted small">When you ask who else keeps it, your hub sees which item you ask for.</p>}
            </>
          ) : problem ? (
            <Callout tone="warn">{problem}</Callout>
          ) : (
            <p className="muted small">Reading…</p>
          )}
        </div>
      ) : null}
    </div>
  );
}

/**
 * "Items that need you": the installed items that too few people keep, a button to keep each, and the switch that lets
 * this computer do it by itself.
 */
export function ShareNeeded() {
  const { bridge, state, problem, busy, setBusy, load, send } = useKeep();
  const [open, setOpen] = useState(false);
  const [rows, setRows] = useState<NeededItem[] | null>(null);

  const toggle = () => {
    if (!open) void load();
    setOpen(!open);
  };
  const ask = async () => {
    setBusy("ask");
    const r = await bridge.runtime.call<unknown>("shareNeeded").finally(() => setBusy(null));
    const n = r.ok ? parseNeeded(r.data) : null;
    if (n) setRows(n);
    else toast("danger", "No answer", r.ok ? UNREADABLE : keepRefusal(r.error));
  };
  const keep = async (n: NeededItem) => {
    const s = await send(n.cid, "Not kept", () => bridge.runtime.call<unknown>("shareKeep", { cid: n.cid, days: 14, announce: true }));
    const until = s?.items.find((i) => i.cid === n.cid)?.until;
    if (!s || !until) return;
    setRows((all) => all?.filter((x) => x.cid !== n.cid) ?? null);
    if (s.notTold) toast("info", `Kept until ${until}, but your hub does not know it`, keepRefusal(s.notTold));
    else toast("ok", `Kept available until ${until}`, n.title);
  };
  const help = async (on: boolean) => {
    if (await send("help", "Not changed", () => bridge.runtime.call<unknown>("shareHelp", { on }))) {
      if (on) toast("ok", "This computer now helps by itself", "It looks twice a day while NEXUS runs with the community swarm on.");
      else toast("ok", "Switched off", "Promises already made stay until they end or you stop them.");
    }
  };

  return (
    <div style={{ marginTop: 12 }}>
      <Button size="sm" variant="ghost" aria-expanded={open} onClick={toggle}>
        {open ? "Hide items that need you" : "Items that need you"}
      </Button>
      {open && state ? (
        <div aria-live="polite">
          <p className="small">When fewer than three people keep an item, it can disappear from the community. You can help with the items you have installed.</p>
          <Button size="sm" onClick={() => void ask()} busy={busy === "ask"} disabled={busy !== null}>
            Ask my hub which ones
          </Button>
          <p className="muted small">Your hub sends its whole list and does not learn what you have installed.</p>
          {rows?.length === 0 ? <p className="small">None of your items needs help now.</p> : null}
          {rows?.length ? (
            <ul aria-label="Items that need you" style={{ listStyle: "none", margin: 0, padding: 0 }}>
              {rows.map((n) => (
                <li key={n.cid} style={{ padding: "8px 0" }}>
                  <strong>{n.title}</strong> <span className="muted small">{n.version}</span>
                  <p className="small">{neededText(n)}</p>
                  <Button size="sm" onClick={() => void keep(n)} busy={busy === n.cid} disabled={busy !== null} aria-label={`Keep it for 14 days: ${n.title}`}>
                    Keep it for 14 days
                  </Button>
                </li>
              ))}
            </ul>
          ) : null}
          <div className="row small" style={{ padding: "10px 0" }}>
            <Switch checked={state.help} onChange={(on) => void help(on)} disabled={busy !== null} label="Keep such items by itself" /> <span aria-hidden="true">Keep such items by itself</span>
          </div>
          <p className="muted small">This computer then keeps up to 5 such items at a time, for 14 days each, in half of your space for sharing. Your hub shows these promises with your publisher key.</p>
        </div>
      ) : open && problem ? (
        <Callout tone="warn">{problem}</Callout>
      ) : null}
    </div>
  );
}

/** "Space for sharing": how much the shared items take, and how much they may. */
export function ShareSpace() {
  const { bridge, state, problem, busy, load, send } = useKeep();
  const [open, setOpen] = useState(false);
  const [text, setText] = useState<string | null>(null);

  const toggle = () => {
    if (!open) void load();
    setOpen(!open);
  };
  const save = async () => {
    const cap = spaceOf(text ?? "");
    if (!cap) return toast("info", keepRefusal("bad_cap"));
    if (await send("space", "Not saved", () => bridge.runtime.call<unknown>("shareSpace", { cap_gb: cap }))) {
      setText(null);
      toast("ok", "Saved", `Shared items may take up to ${cap} GB.`);
    }
  };

  return (
    <div style={{ marginTop: 12 }}>
      <Button size="sm" variant="ghost" aria-expanded={open} onClick={toggle}>
        {open ? "Hide space for sharing" : "Space for sharing"}
      </Button>
      {open && state ? (
        <div aria-live="polite">
          <p className="small">
            {state.usedBytes === null ? `Shared items may take up to ${state.capGb} GB.` : `Shared items take ${gb(state.usedBytes)} of ${state.capGb} GB.`}{" "}
            {`You keep ${state.items.length === 1 ? "1 item" : `${state.items.length} items`} available.`}
          </p>
          <Field label="Most space, in GB" hint="When it is full, shared copies that nobody asked for lately make room. Items you promised to keep stay, and so does everything you installed.">
            <NumberInput value={text ?? String(state.capGb)} maxLength={4} min={1} max={MAX_SPACE_GB} step={1} onChange={(e) => setText(e.target.value)} aria-label={`Most space for shared items, 1 to ${MAX_SPACE_GB} GB`} choices={numberChoices([5, 20, 50, 200].filter((n) => n <= MAX_SPACE_GB), "GB")} />
          </Field>
          <Button size="sm" onClick={() => void save()} busy={busy !== null} disabled={busy !== null || text === null || text === String(state.capGb)} aria-label="Save the space for sharing">
            Save
          </Button>
        </div>
      ) : open && problem ? (
        <Callout tone="warn">{problem}</Callout>
      ) : null}
    </div>
  );
}
