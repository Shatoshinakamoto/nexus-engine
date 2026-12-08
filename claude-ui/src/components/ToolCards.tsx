/**
 * File: claude-ui/src/components/ToolCards.tsx
 * Purpose: Graphical MCP tool cards in NEXUS Desktop (fourth mode CAP-292): a side-by-side diff viewer for file edits,
 *          a sortable table for SQL/SQLite results, a flamegraph for profiler/benchmark output (live-mergeable) and a
 *          clickable task DAG; anything else falls back to a JSON code block. The view models come from
 *          src/shared/tool-cards.ts; this file only draws them.
 * Inputs: a ToolCardModel (built from untrusted tool output); user clicks.
 * Outputs: rendered card; validated CardActions passed to `onAction`.
 * Security:
 *  - All tool text renders as React text nodes or SVG <title>/<text> children; no dangerouslySetInnerHTML, no links
 *    built from tool output (CWE-79, compatible with the strict CSP).
 *  - Every click goes through checkAction before it reaches `onAction` (deny by default, NIST AC-3).
 *  - The provenance line shows the payload SHA-256 and whether it was verified; commit is disabled when unverified.
 * Dependencies: react, ./ui (Badge, Button, CodeBlock, TableWrap).
 */

import { useMemo, useState } from "react";
import { Badge, Button, CodeBlock, TableWrap } from "./ui";
import { checkAction, sortTable, type CardAction, type ToolCardModel } from "../shared/tool-cards";

type Props = { card: ToolCardModel; onAction?: (a: CardAction) => void };

function emit(card: ToolCardModel, a: CardAction, onAction?: (a: CardAction) => void) {
  // SECURITY: only validated actions leave the card.
  const ok = checkAction(card, a);
  onAction?.(ok);
}

function ProvenanceLine({ card }: { card: ToolCardModel }) {
  if (!card.provenance) return null;
  const p = card.provenance;
  return (
    <div className="tool-card-prov small muted" data-verified={p.verified ? "yes" : "no"}>
      <Badge tone={p.verified ? "ok" : "danger"}>{p.verified ? "Verified" : "Unverified"}</Badge> SHA-256 {p.sha256.slice(0, 16)}…{p.handle ? ` (${p.handle})` : ""}
    </div>
  );
}

function DiffCard({ card, onAction }: { card: Extract<ToolCardModel, { type: "diff" }> } & Pick<Props, "onAction">) {
  return (
    <div className="tool-card tool-card-diff" data-card="diff">
      <div className="tool-card-head">
        <strong>{card.path || card.title}</strong>
        <Badge tone="ok">+{card.added}</Badge>
        <Badge tone="danger">-{card.removed}</Badge>
        {card.truncated ? <Badge tone="warn">truncated</Badge> : null}
      </div>
      <TableWrap label="Side-by-side diff">
        <table className="diff-table">
          <tbody>
            {card.rows.map((r, i) => (
              <tr key={i} className={`diff-${r.kind}`} data-kind={r.kind}>
                <td className="diff-no">{r.left ?? ""}</td>
                <td className="diff-text diff-left">{r.leftText}</td>
                <td className="diff-no">{r.right ?? ""}</td>
                <td className="diff-text diff-right">{r.rightText}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableWrap>
      {card.overlayId ? (
        <div className="row">
          <Button variant="primary" disabled={card.provenance ? !card.provenance.verified : false} onClick={() => emit(card, { type: "commit_overlay", overlayId: card.overlayId! }, onAction)}>
            Apply changes
          </Button>
          <Button onClick={() => emit(card, { type: "discard_overlay", overlayId: card.overlayId! }, onAction)}>Discard</Button>
        </div>
      ) : null}
    </div>
  );
}

function TableCard({ card, onAction }: { card: Extract<ToolCardModel, { type: "table" }> } & Pick<Props, "onAction">) {
  const [sort, setSort] = useState<{ column: number; dir: "asc" | "desc" } | null>(null);
  const rows = useMemo(() => (sort ? sortTable(card, sort.column, sort.dir) : card.rows), [card, sort]);
  const click = (column: number) => {
    const dir = sort?.column === column && sort.dir === "asc" ? "desc" : "asc";
    emit(card, { type: "sort", column, dir }, onAction);
    setSort({ column, dir });
  };
  return (
    <div className="tool-card tool-card-table" data-card="table">
      <div className="tool-card-head">
        <strong>{card.title}</strong>
        <span className="small muted">
          {card.rows.length} rows{card.hiddenRows ? `, ${card.hiddenRows} more not shown` : ""}
          {card.hiddenCols ? `, ${card.hiddenCols} columns not shown` : ""}
        </span>
      </div>
      <TableWrap label="Query result">
        <table className="table">
          <thead>
            <tr>
              {card.columns.map((c, i) => (
                <th key={i} aria-sort={sort?.column === i ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}>
                  <button type="button" className="th-sort" onClick={() => click(i)}>
                    {c}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((r, i) => (
              <tr key={i}>
                {r.map((v, j) => (
                  <td key={j} className={card.numeric[j] ? "num" : undefined}>
                    {v}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </TableWrap>
    </div>
  );
}

const ROW_H = 18;

function FlameCard({ card }: { card: Extract<ToolCardModel, { type: "flame" }> }) {
  const depth = card.frames.reduce((d, f) => Math.max(d, f.depth), 0) + 1;
  return (
    <div className="tool-card tool-card-flame" data-card="flame">
      <div className="tool-card-head">
        <strong>{card.title}</strong>
        <span className="small muted">{card.total} samples</span>
        {card.truncated ? <Badge tone="warn">truncated</Badge> : null}
      </div>
      <svg className="flame" role="img" aria-label="Flamegraph" viewBox={`0 0 1000 ${depth * ROW_H}`} preserveAspectRatio="none" width="100%" height={depth * ROW_H}>
        {card.frames.map((f, i) => (
          <g key={i} transform={`translate(${(f.start * 1000).toFixed(2)} ${(depth - 1 - f.depth) * ROW_H})`}>
            <rect width={(f.width * 1000).toFixed(2)} height={ROW_H - 1} className={`flame-d${f.depth % 6}`} />
            <title>{`${f.name}: ${f.samples} samples (${(f.width * 100).toFixed(1)}%)`}</title>
            {f.width > 0.06 ? (
              <text x={3} y={ROW_H - 5} className="flame-label">
                {f.name}
              </text>
            ) : null}
          </g>
        ))}
      </svg>
    </div>
  );
}

function DagCard({ card, onAction }: { card: Extract<ToolCardModel, { type: "dag" }> } & Pick<Props, "onAction">) {
  const layers = Math.max(1, ...card.nodes.map((n) => n.layer + 1));
  return (
    <div className="tool-card tool-card-dag" data-card="dag">
      <div className="tool-card-head">
        <strong>{card.title}</strong>
        <span className="small muted">
          {card.nodes.length} tasks, {card.edges.length} links
        </span>
        {card.cyclic.length ? <Badge tone="danger">cycle: {card.cyclic.join(", ")}</Badge> : null}
      </div>
      <div className="dag" style={{ gridTemplateColumns: `repeat(${layers}, minmax(120px, 1fr))` }}>
        {Array.from({ length: layers }, (_, l) => (
          <div key={l} className="dag-layer" data-layer={l}>
            {card.nodes
              .filter((n) => n.layer === l)
              .map((n) => (
                <button key={n.id} type="button" className={`dag-node dag-${n.status || "unknown"}`} data-node={n.id} onClick={() => emit(card, { type: "open_task", id: n.id }, onAction)}>
                  <span>{n.label}</span>
                  {n.status ? <Badge tone={n.status === "failed" ? "danger" : n.status === "done" ? "ok" : "neutral"}>{n.status}</Badge> : null}
                </button>
              ))}
          </div>
        ))}
      </div>
    </div>
  );
}

/** Renders one tool result card. */
export function ToolResultCard({ card, onAction }: Props) {
  return (
    <div className="tool-card-wrap">
      {card.type === "diff" ? (
        <DiffCard card={card} onAction={onAction} />
      ) : card.type === "table" ? (
        <TableCard card={card} onAction={onAction} />
      ) : card.type === "flame" ? (
        <FlameCard card={card} />
      ) : card.type === "dag" ? (
        <DagCard card={card} onAction={onAction} />
      ) : (
        <CodeBlock code={card.text + (card.truncated ? "\n… (truncated)" : "")} label="Result" />
      )}
      <ProvenanceLine card={card} />
    </div>
  );
}
