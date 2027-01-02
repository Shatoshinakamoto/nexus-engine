/**
 * File: claude-ui/src/components/SharePreview.tsx
 * Purpose: the preview card of a community-hub listing (plan row CSH-9, docs/features/community-sharing-hub.md):
 *          title, kind, summary, publisher, licence, size, labels, the fit grade against the person's model, and
 *          the README rendered as Markdown on click. Used by the Community tab (CSH-10).
 * Inputs: a checked Listing and preview from src/lib/sharePreview.ts (UNTRUSTED content, already shape-checked).
 * Outputs: React elements only.
 * Security:
 *  - All text is rendered through React text nodes and the shared safe Markdown renderer (src/lib/markdown.tsx):
 *    no raw HTML, `javascript:`/`data:` links stay text, external links go through the shell's allow-list (CWE-79,
 *    CWE-601).
 *  - No Run button on code blocks from shared packages (`onRunCode` is never passed): shared code is never run
 *    from a preview (CWE-94).
 *  - Images were turned into plain links by prepareReadme, so opening a preview fetches nothing (CSH-D10).
 *  - "Contains scripts", mature and pointer-only labels are always shown so the person knows before installing.
 *  - "Has N signed test records" only counts files that the signed list names; it says nothing about their content and
 *    is therefore never shown as a quality mark (neutral tone, CWE-451).
 * Dependencies: React, ./ui, ../lib/markdown, ../lib/sharePreview, ../lib/shareProof.
 */

import { useState } from "react";
import { Badge, Button, Card, KeyValues } from "./ui";
import { Markdown } from "../lib/markdown";
import { commonsBadges, formatBytes, gradeLabel, packSkills, quantOf, scoreBadges, type Listing } from "../lib/sharePreview";
import { proofBadge } from "../lib/shareProof";

export interface SharePreviewProps {
  listing: Listing;
  /** Fit grade id against the selected model, when one was computed. */
  grade?: string;
  /** Plain reason for the grade (from `nexus-share fit`). */
  reason?: string;
  /** README text from prepareReadme / parsePreview; loaded lazily by the caller. */
  readme?: { text: string; generated: boolean; truncated: boolean; pending?: boolean } | null;
  onShowReadme?: () => void;
  onLink?: (url: string) => void;
}

export function SharePreview({ listing, grade, reason, readme, onShowReadme, onLink }: SharePreviewProps) {
  const [open, setOpen] = useState(false);
  const g = grade ? gradeLabel(grade) : null;
  const records = proofBadge(listing.proofs);
  const quant = quantOf(listing);
  const skills = packSkills(listing).join(", ");
  const toggle = () => {
    if (!open) onShowReadme?.();
    setOpen(!open);
  };
  return (
    <Card
      title={listing.title}
      subtitle={`${listing.kind} · v${listing.version} · ${listing.licence}`}
      actions={
        <Button size="sm" variant="ghost" aria-expanded={open} onClick={toggle}>
          {open ? "Hide README" : "Show README"}
        </Button>
      }
    >
      <p>{listing.summary}</p>
      <div className="row wrap gap-sm">
        {g ? <Badge tone={g.tone}>{g.label}</Badge> : null}
        {/* NBS-26: benchmark scores loaded on this node; plain text badges. */}
        {scoreBadges(listing.scores).map((b) => (
          <Badge key={b.text} tone={b.tone}>{b.text}</Badge>
        ))}
        {/* ENW-21: packs show the replay votes of the hub's embodied commons instead of a second vote here. */}
        {commonsBadges(listing.commons).map((b) => (
          <Badge key={b.text} tone={b.tone}>{b.text}</Badge>
        ))}
        {/* CSH-28: how many records of measurements travel with the package. */}
        {records ? <Badge tone="neutral">{records}</Badge> : null}
        {listing.pq ? <Badge tone="info">Post-quantum signed</Badge> : null}
        {listing.containsScripts ? <Badge tone="warn">Contains scripts (never run on install)</Badge> : null}
        {listing.mature ? <Badge tone="warn">Mature (18+)</Badge> : null}
        {listing.pointerOnly ? <Badge tone="neutral">Fetched from the original source</Badge> : null}
        {listing.tags.map((t) => (
          <Badge key={t}>{t}</Badge>
        ))}
      </div>
      {reason ? <p className="muted small">{reason}</p> : null}
      <KeyValues
        items={[
          ["Size", formatBytes(listing.bytes)],
          // CSH-34: known before the download, because the package was tagged after its file was read.
          ...(quant ? ([["Stored as", quant]] as [string, string][]) : []),
          // CSH-36: the words of the pack's signed skills.
          ...(skills ? ([["Skills", skills]] as [string, string][]) : []),
          ["Family", listing.family ?? "Not stated"],
          ["Categories", listing.categories.join(", ") || "None"],
          ["Publisher key", `${listing.publisher.slice(0, 16)}…`],
          ["Listed", listing.createdAt],
        ]}
      />
      {open ? (
        <div className="md-body" aria-live="polite">
          {readme === undefined || readme === null ? (
            <p className="muted small">Loading the README…</p>
          ) : (
            <>
              {/* A page the runtime built from the signed listing says so itself, in its last line. */}
              {/* SECURITY: safe renderer, no onRunCode: shared code blocks are display only (CWE-79, CWE-94). */}
              <Markdown text={readme.text} onLink={onLink} headings="doc" />
              {readme.truncated ? <p className="muted small">The README was longer than 256 KiB and was cut.</p> : null}
            </>
          )}
        </div>
      ) : null}
    </Card>
  );
}
