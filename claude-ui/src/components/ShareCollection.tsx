/**
 * File: claude-ui/src/components/ShareCollection.tsx
 * Purpose: "What is in it" under a community collection (community sharing hub plan row CSH-53,
 *          docs/features/community-sharing-hub.md): its items, the publisher's notes, and what of it is here.
 * Inputs: the collection's address; the answer of `shareCollection` through the bridge (UNTRUSTED until
 *         lib/shareCollection parses it).
 * Outputs: `shareCollection` (reads this computer, no network). "Get this" only reports the choice; the caller shows the
 *          item's own summary, and nothing is downloaded without its confirmation (NIST SP 800-53 AC-3).
 * Security: a collection vouches for nothing, and the text says so (CWE-345, CWE-451); withdrawn items get no button;
 *           text renders as React text (CWE-79).
 * Dependencies: React, the shared component kit, lib/shareCollection.ts.
 */

import { useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { canGet, collectionRefusal, membersText, parseMembers, type Member } from "../lib/shareCollection";
import { Badge, Button, Callout } from "./ui";

/**
 * @param cid   manifest CID of the collection
 * @param title its title, for the name of the button in a screen reader
 * @param onGet called with the address of the item that the person wants
 */
export function ShareCollection({ cid, title, onGet }: { cid: string; title: string; onGet: (cid: string) => void }) {
  const bridge = useBridge();
  const [open, setOpen] = useState(false);
  const [rows, setRows] = useState<Member[] | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const load = async () => {
    setProblem(null);
    const r = await bridge.runtime.call<unknown>("shareCollection", { cid });
    const got = r.ok ? parseMembers(r.data, cid) : null;
    setRows(got);
    if (!got) setProblem(r.ok ? "The answer could not be read." : collectionRefusal(r.error));
  };
  const toggle = () => {
    // Read again at every opening: an item can have arrived since.
    if (!open) void load();
    setOpen(!open);
  };

  return (
    <div>
      <Button size="sm" variant="ghost" aria-expanded={open} onClick={toggle} aria-label={`${open ? "Hide what is in it" : "What is in it"}: ${title}`}>
        {open ? "Hide what is in it" : "What is in it"}
      </Button>
      {open ? (
        <div aria-live="polite">
          {rows ? (
            <>
              <p className="small">{membersText(rows)}</p>
              <p className="muted small">The person who made this list may not have made its items. Look at each one before you get it.</p>
              <ul style={{ listStyle: "none", margin: 0, padding: 0 }}>
                {rows.map((m) => (
                  // A stranger's title can be one long word, so it may break anywhere.
                  <li key={m.cid} style={{ padding: "8px 0", overflowWrap: "anywhere" }}>
                    <div className="row">
                      <span>{m.facts?.title ?? <code>{m.cid}</code>}</span>
                      {m.facts ? <span className="muted small">{m.facts.line}</span> : null}
                      {m.installed ? <Badge tone="ok">On this computer</Badge> : null}
                      {m.withdrawn ? <Badge tone="danger">Withdrawn</Badge> : m.withdrawn === null ? <Badge tone="warn">Withdrawal unknown</Badge> : null}
                      {m.facts?.scripts ? <Badge tone="warn">Contains scripts</Badge> : null}
                      {m.facts?.mature ? <Badge tone="warn">Mature (18+)</Badge> : null}
                      {canGet(m) ? (
                        <Button size="sm" onClick={() => onGet(m.cid)} aria-label={`Get this: ${m.facts?.title}`}>
                          Get this
                        </Button>
                      ) : null}
                    </div>
                    {m.note ? <p className="small">{m.note}</p> : null}
                    {m.facts ? null : <p className="muted small">Not listed on this computer. Ask your hub for news.</p>}
                  </li>
                ))}
              </ul>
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
