/**
 * File: claude-ui/src/components/ShareUpdate.tsx
 * Purpose: the update notice of an installed community item on the Swarm page (community sharing hub plan row CSH-47,
 *          docs/features/community-sharing-hub.md): which newer version its publisher has listed, what that version
 *          changes, file by file and line by line, and the two steps that a person can then take: get it, and use it
 *          instead of the version that is here.
 * Inputs: an installed item with its notice (already parsed by lib/communityItems.ts); the answer of `shareChanges`
 *         through the bridge (UNTRUSTED until lib/shareUpdate.ts parses it).
 * Outputs: one read-only runtime call. The two steps are callbacks of the card, which asks the person in the shell's own
 *          dialog like for every other item (NIST SP 800-53 AC-3, CM-3).
 * Security:
 *  - Nothing is updated by itself (CWE-829): there is a notice and there are buttons. "Use version ..." stands below the
 *    changes, so a person has them on the screen first.
 *  - CWE-451: lines that are cut or left out, files that are not compared and characters that nobody can see are named.
 *  - All text of a package renders as React text (CWE-79).
 * Dependencies: React, the shared component kit, lib/shareUpdate.ts, lib/communityItems.ts (refusals in plain words).
 */

import { useEffect, useRef, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { itemRefusal, type CommunityItem } from "../lib/communityItems";
import { changesSummary, fileText, noteText, parseChanges, whyText, type ChangeHunk, type FileChange, type VersionChanges } from "../lib/shareUpdate";
import { Badge, Button, Callout } from "./ui";

/** Colours of a line, from the theme. The sign in front says the same, so nothing depends on seeing colours. */
const LINE_STYLE = {
  "+": { background: "var(--ok-soft)" },
  "-": { background: "var(--danger-soft)" },
  " ": {},
} as const;
/** What a screen reader says for the sign in front of a line. */
const SIGN = { "+": "New line: ", "-": "Line taken out: ", " ": "" } as const;

/** Some lines of one file. */
function Hunk({ h }: { h: ChangeHunk }) {
  return (
    <div role="group" aria-label={`From line ${h.newLine || h.oldLine}`} style={{ margin: "6px 0", border: "1px solid var(--border)", borderRadius: "var(--r-sm)", overflow: "hidden" }}>
      {h.lines.map((l, k) => (
        // The lines of one answer never change their places, so the place is a good key.
        <div key={k} style={{ ...LINE_STYLE[l.op], display: "flex", gap: 8, padding: "0 8px", fontFamily: "var(--font-mono)", fontSize: "var(--text-sm)", lineHeight: 1.6 }}>
          <span aria-hidden="true" style={{ flex: "none", width: "1ch" }}>{l.op}</span>
          <span style={{ whiteSpace: "pre-wrap", tabSize: 4, overflowWrap: "anywhere", minWidth: 0 }}>
            {SIGN[l.op] ? <span className="sr-only">{SIGN[l.op]}</span> : null}
            {l.text}
            {l.more ? <strong>{` … ${l.more.toLocaleString("en-US")} more characters of this line are not shown.`}</strong> : null}
          </span>
        </div>
      ))}
    </div>
  );
}

/** One file that is different. */
function FileRow({ f }: { f: FileChange }) {
  const why = whyText(f);
  return (
    <li style={{ margin: "10px 0 0", overflowWrap: "anywhere" }}>
      <code>{f.path}</code> {fileText(f)}
      {f.text?.unseen ? (
        <Callout tone="warn" title="This file has characters that you normally cannot see.">
          They are written here as [U+200B] and the like. A model reads them, so they can hold instructions that you would not notice.
        </Callout>
      ) : null}
      {why ? <div className="muted small">{why}</div> : null}
      {f.text?.hunks.map((h) => <Hunk key={`${h.oldLine} ${h.newLine}`} h={h} />)}
      {f.text?.leftOut ? <div className="small">{`${f.text.leftOut.toLocaleString("en-US")} more changed lines are not shown. Open the folders of both versions to see all of them.`}</div> : null}
    </li>
  );
}

/** Everything that is different. Exported for the tests, which read its markup. */
export function ChangesView({ c }: { c: VersionChanges }) {
  const notes = c.notes.map(noteText);
  return (
    <>
      <p className="small">{changesSummary(c)}{c.follows ? " The publisher names the version you have as the one before it." : ""}</p>
      {notes.length ? (
        <ul className="small" style={{ margin: "4px 0 0", paddingLeft: 20 }}>
          {notes.map((n) => (
            <li key={n.text}>{n.warn ? <strong>{n.text}</strong> : n.text}</li>
          ))}
        </ul>
      ) : null}
      {!c.read ? <p className="small">{`You see the changed lines here as soon as version ${c.toVersion} is on this computer. Getting it replaces nothing.`}</p> : null}
      {c.files.length ? (
        <ul style={{ listStyle: "none", margin: 0, padding: 0 }}>
          {c.files.map((f) => <FileRow key={f.path} f={f} />)}
        </ul>
      ) : null}
      {c.unreadable ? <p className="small">{`This version of NEXUS could not show ${c.unreadable} more of the differences.`}</p> : null}
    </>
  );
}

/**
 * The notice of one installed item. Render it only for an item with `update`.
 *
 * @param item  the installed item
 * @param title what the buttons call it (with its version when both versions are installed)
 * @param newer the newer version's own row, once it is installed
 * @param locked true while another request runs
 * @param onGet  puts the listing of the newer version into "Fetch a package"
 * @param onUse  uses the newer version instead (for an adapter: opens its list of models)
 */
export function ShareUpdate({ item, title, newer, locked, onGet, onUse }: {
  item: CommunityItem;
  title: string;
  newer: CommunityItem | undefined;
  locked: boolean;
  onGet: (cid: string) => void;
  onUse: (newer: CommunityItem) => void;
}) {
  const bridge = useBridge();
  const [open, setOpen] = useState(false);
  const [changes, setChanges] = useState<VersionChanges | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  /** Counts the requests, so that a late answer about another version is never shown (CWE-451). */
  const asked = useRef(0);
  const to = item.update?.cid;
  const here = newer !== undefined || item.update?.installed === true;

  // Read again when it opens, when another version is listed, and when the newer one has arrived.
  useEffect(() => {
    if (!open || !to) return;
    const n = ++asked.current;
    setChanges(null);
    setProblem(null);
    void bridge.runtime.call<unknown>("shareChanges", { from: item.cid, to }).then((r) => {
      if (n !== asked.current) return;
      const c = r.ok ? parseChanges(r.data) : null;
      setChanges(c);
      if (!c) setProblem(r.ok ? "NEXUS could not read what is different." : itemRefusal(r.error));
    });
  }, [open, to, here, item.cid, bridge]);

  if (!item.update) return null;
  const { version } = item.update;
  const used = (newer?.uses.length ?? 0) > 0;
  // An adapter can serve several models, so the older version can stay in use beside the newer one.
  const state = !used
    ? `It is signed with the same key as the version you have (${item.version}). Nothing changes until you choose it.`
    : item.uses.length
      ? `You use version ${version} too. This older one is still in use.`
      : `You use version ${version} now. You can remove this older one.`;
  return (
    <div style={{ margin: "8px 0" }}>
      <div className="row">
        <Badge tone="info">{`Version ${version} is out`}</Badge>
        <Button size="sm" variant="ghost" aria-expanded={open} onClick={() => setOpen(!open)} aria-label={`${open ? "Hide what changes" : "What changes"}: ${title}`}>
          {open ? "Hide what changes" : "What changes"}
        </Button>
      </div>
      <p className="muted small">{state}</p>
      {open ? (
        <div aria-live="polite">
          {changes ? <ChangesView c={changes} /> : problem ? <Callout tone="warn">{problem}</Callout> : <p className="muted small">Comparing the two versions…</p>}
          {changes?.pointerOnly && !here ? <p className="small">The publisher shares only the listing of this version. Its files are on the publisher's own page.</p> : null}
          {changes && (!used || item.uses.length) ? (
            <div className="row" style={{ marginTop: 8 }}>
              {!here && !changes.pointerOnly ? (
                <Button size="sm" onClick={() => onGet(item.update!.cid)} disabled={locked} aria-label={`Get version ${version}: ${title}`}>
                  {`Get version ${version}`}
                </Button>
              ) : null}
              {newer && newer.way !== "none" && !newer.withdrawn ? (
                <Button size="sm" onClick={() => onUse(newer)} disabled={locked} aria-label={`Use version ${version} instead: ${title}`}>
                  {`Use version ${version} instead`}
                </Button>
              ) : null}
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
