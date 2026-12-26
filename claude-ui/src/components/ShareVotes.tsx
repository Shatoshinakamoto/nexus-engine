/**
 * File: claude-ui/src/components/ShareVotes.tsx
 * Purpose: "Does it work?" under an installed community item (community sharing hub plan row CSH-50,
 *          docs/features/community-sharing-hub.md): what others voted on the person's hub, and two buttons to say "It
 *          works here" or "It does not work here" after having used the item.
 * Inputs: the address and title of an installed item; the answers of `shareVotes` and `shareVotesAsk` through the bridge
 *         (UNTRUSTED until lib/shareVotes parses them); the person's note.
 * Outputs: `shareVotesAsk` (asks the person's own hub for the votes of this item, only after a click) and `shareVote`
 *          (SENSITIVE_RUNTIME_ACTION: the shell shows every part of the public vote and asks first, NIST AC-3).
 * Security: opening this view uses no network. The runtime verifies every vote and counts again (CWE-345), and refuses
 *           votes for items that were not used here (CWE-602). What becomes public is said before the click (CWE-359).
 *           Text renders as React text (CWE-79).
 * Dependencies: React, the shared component kit, lib/shareVotes.ts, lib/communityItems.ts (refusals).
 */

import { useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { itemRefusal } from "../lib/communityItems";
import { askedText, countText, MAX_NOTE, noteProblem, ownVote, parseVotes, voteRefusal, withText, type ItemVotes } from "../lib/shareVotes";
import { toast } from "../lib/store";
import { Button, Callout, Field, Input, Select } from "./ui";

/** The counts. Exported for the tests, which read its markup. */
export function VoteCounts({ v }: { v: ItemVotes }) {
  return (
    <div style={{ overflowWrap: "anywhere" }}>
      <p className="small">{askedText(v)}</p>
      {v.counts.length ? (
        <ul className="small" style={{ margin: "4px 0 0", paddingLeft: 20 }}>
          {v.counts.map((c) => (
            <li key={c.with ?? ""}>
              {withText(c.with, v.tried)}: {countText(c)}
            </li>
          ))}
        </ul>
      ) : null}
      {v.counts.length ? <p className="muted small">NEXUS checked the signature of every vote. One person can have several keys, so a vote is a hint, not a proof.</p> : null}
    </div>
  );
}

/**
 * The button "Does it work?" and, when it is open, the votes.
 *
 * @param cid   manifest CID of an installed item
 * @param title the item's title, for the button's name in a screen reader
 */
export function ShareVotes({ cid, title }: { cid: string; title: string }) {
  const bridge = useBridge();
  const [open, setOpen] = useState(false);
  const [votes, setVotes] = useState<ItemVotes | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  /** The place of the chosen model in the list of tried ones; -1 is the last one used. */
  const [chosen, setChosen] = useState(-1);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState<"ask" | "works" | "broken" | null>(null);

  const load = async () => {
    setProblem(null);
    const r = await bridge.runtime.call<unknown>("shareVotes", { cid });
    const v = r.ok ? parseVotes(r.data, cid) : null;
    setVotes(v);
    if (!v) setProblem(r.ok ? "The votes could not be read." : voteRefusal(r.error));
  };
  const toggle = () => {
    if (!open) void load();
    setOpen(!open);
  };
  const ask = async () => {
    setBusy("ask");
    const r = await bridge.runtime.call<unknown>("shareVotesAsk", { cid }).finally(() => setBusy(null));
    const v = r.ok ? parseVotes(r.data, cid) : null;
    if (v) setVotes(v);
    else toast("danger", "No votes", r.ok ? "The votes could not be read." : voteRefusal(r.error));
  };
  const target = votes?.tried.at(chosen) ?? votes?.tried.at(-1);
  const vote = async (works: boolean) => {
    if (!target) return;
    const wrong = noteProblem(note);
    if (wrong) return toast("info", wrong);
    const text = note.trim();
    setBusy(works ? "works" : "broken");
    const body = { cid, works, ...(target.with ? { with: target.with } : {}), ...(text ? { note: text } : {}) };
    const r = await bridge.runtime.call<unknown>("shareVote", body).finally(() => setBusy(null));
    if (!r.ok) {
      // A "no" in the shell's dialog is not an error.
      if (!r.declined) toast("danger", "Your vote was not sent", voteRefusal(r.error));
      return;
    }
    toast("ok", "Your vote is on your hub", "Thank you. It helps others to choose.");
    setNote("");
    const v = parseVotes(r.data, cid);
    if (v) setVotes(v);
    else void load();
  };
  const own = votes && target ? ownVote(votes, target.with) : null;

  return (
    <div>
      <Button size="sm" variant="ghost" aria-expanded={open} onClick={toggle} aria-label={`${open ? "Hide the votes" : "Does it work?"} ${title}`}>
        {open ? "Hide the votes" : "Does it work?"}
      </Button>
      {open ? (
        <div aria-live="polite">
          {votes ? (
            <>
              <VoteCounts v={votes} />
              {votes.whyNot !== "scored_by_replays" ? (
                <>
                  <Button size="sm" onClick={() => void ask()} busy={busy === "ask"} disabled={busy !== null} aria-label={`Ask my hub for votes: ${title}`}>
                    Ask my hub for votes
                  </Button>
                  <p className="muted small">The hub sees which item you ask for.</p>
                </>
              ) : null}
              {votes.whyNot ? <p className="small">{itemRefusal(votes.whyNot)}</p> : null}
              {!votes.whyNot && target ? (
                <>
                  {votes.tried.length > 1 ? (
                    <Field label="Used with">
                      <Select
                        aria-label={`Model your vote is about: ${title}`}
                        value={String(chosen < 0 ? votes.tried.length - 1 : chosen)}
                        onChange={(e) => setChosen(Number(e.target.value))}
                        options={votes.tried.map((t, n) => ({ value: String(n), label: withText(t.with, votes.tried) }))}
                      />
                    </Field>
                  ) : target.with ? (
                    <p className="small">{`Used with: ${withText(target.with, votes.tried)}`}</p>
                  ) : null}
                  {own ? <p className="small">{own}</p> : null}
                  <Field label="Note (optional)" hint="Public. For example what you used it for.">
                    <Input aria-label={`Note for your vote: ${title}`} value={note} maxLength={MAX_NOTE} onChange={(e) => setNote(e.target.value)} />
                  </Field>
                  <div className="row">
                    <Button size="sm" onClick={() => void vote(true)} busy={busy === "works"} disabled={busy !== null} aria-label={`It works here: ${title}`}>
                      It works here
                    </Button>
                    <Button size="sm" onClick={() => void vote(false)} busy={busy === "broken"} disabled={busy !== null} aria-label={`It does not work here: ${title}`}>
                      It does not work here
                    </Button>
                  </div>
                  <p className="muted small">
                    {`Your vote is public on your hub, with your publisher key${target.with ? " and the fingerprint of the model file (not its name)" : ""}. You are asked before it is sent.`}
                  </p>
                </>
              ) : null}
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
