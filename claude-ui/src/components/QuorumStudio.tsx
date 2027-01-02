/**
 * File: claude-ui/src/components/QuorumStudio.tsx
 * Purpose: Ported legacy Community Quorums Hub, Graphical Seat Topology SVG Designer, `.nxquorum.json` importer/exporter,
 *          and 4-Point Publish Readiness Composer (`UIP-08`) inside `Runtime › Quorums`.
 * Inputs: runtime quorums list, custom quorum seat weights/veto configuration, and user `.nxquorum.json` drafts (untrusted).
 * Outputs: calls `quorumsEvaluate`, `quorumsSave`, and `quorumsDelete` through the allow-listed bridge.
 * Security:
 *  - Mutating actions (`quorumsSave`, `quorumsDelete`) go through `SENSITIVE_RUNTIME_ACTIONS` with native confirmation.
 *  - Built-in quorums cannot be deleted (`quorum.is_builtin` stays protected in both UI and runtime).
 *  - Imported `.nxquorum.json` is validated defensively and rendered strictly via React text nodes (CWE-20, CWE-79).
 */

import { useMemo, useState } from "react";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Select, Segmented, Switch, TextArea, fmtNumber, TableWrap } from "./ui";
import { ComboInput, NumberInput } from "./pickers";
import { act, useBridge } from "../lib/bridge-context";
import { fuzzyFilter } from "../lib/fuzzy";
import { toast } from "../lib/store";

export interface QuorumMember {
  id: string;
  role_name: string;
  archetype: string;
  weight: number;
  has_veto: boolean;
  instructions: string;
}

export interface QuorumDef {
  id: string;
  name: string;
  description: string;
  author: string;
  version: string;
  voting_rule: string;
  pass_threshold: number;
  min_concurrency_m: number;
  is_builtin: boolean;
  is_community: boolean;
  members: QuorumMember[];
  tags: string[];
}

export interface QuorumReport {
  quorum_id: string;
  quorum_name: string;
  approved: boolean;
  pass_ratio: number;
  pass_threshold: number;
  veto_triggered_by: string | null;
  jsd_divergence_estimate: number;
  summary: string;
  receipt_id: string;
  member_outcomes: { member_id: string; role_name: string; support_score: number; weight: number; approved_seat: boolean; vetoed: boolean; rationale: string }[];
}

/** The ids that the runtime accepts (`valid_quorum_slug` in crates/nexus-runtime/src/fourth_mode.rs). */
export const QUORUM_ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const QUORUM_ID_HINT = "1 to 64 lower-case letters, digits, underscores or hyphens, starting with a letter or digit.";

/** What a person fills in to design a quorum; numbers are still text. */
export interface QuorumDesign {
  id: string;
  name: string;
  rule: string;
  threshold: string;
  tags: string;
  leadRole: string;
  leadWeight: string;
  leadVeto: boolean;
}

/**
 * The body of `quorumsSave` for a design: the lead seat plus a builder and a verifier.
 * The runtime names the seats `members` and refuses a body without them (422); numbers are kept in its ranges (CWE-20).
 */
export function quorumFromDesign(d: QuorumDesign): Record<string, unknown> {
  const member = (id: string, role_name: string, weight: number, has_veto: boolean) => ({ id, role_name, archetype: "specialist", weight, has_veto, instructions: "" });
  return {
    id: d.id.trim(),
    name: d.name.trim(),
    description: "User-designed custom governance quorum.",
    author: "Local operator",
    version: "1.0.0",
    voting_rule: d.rule,
    pass_threshold: Math.min(1, Math.max(0.1, Number(d.threshold) || 0.67)),
    min_concurrency_m: 3,
    tags: d.tags.split(",").map((s) => s.trim()).filter(Boolean),
    members: [
      member("seat-lead", d.leadRole.trim() || "Auditor", Math.min(10, Math.max(0.1, Number(d.leadWeight) || 1)), d.leadVeto),
      member("seat-builder", "Builder", 1, false),
      member("seat-verifier", "Verifier", 1, false),
    ],
  };
}

export function validateNxQuorumJson(raw: string): { ok: true; draft: Partial<QuorumDef> & { id: string; name: string } } | { ok: false; error: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ok: false, error: "The .nxquorum.json text is not valid JSON." };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, error: "A .nxquorum.json file must be a JSON object." };
  }
  const o = parsed as Record<string, unknown>;
  const id = String(o.id ?? "").trim();
  const name = String(o.name ?? id).trim();
  if (!QUORUM_ID.test(id)) return { ok: false, error: `Quorum \`id\`: ${QUORUM_ID_HINT}` };
  if (!name) return { ok: false, error: "Quorum `name` is required." };
  const members = Array.isArray(o.members) ? (o.members as QuorumMember[]) : [];
  if (members.length < 1 || members.length > 16 || !members.every((m) => m && typeof m === "object" && m.id && m.role_name)) {
    return { ok: false, error: "A quorum needs 1 to 16 `members`, each with an `id` and a `role_name`." };
  }
  return {
    ok: true,
    draft: {
      id,
      name,
      description: String(o.description ?? "Imported custom quorum policy"),
      author: String(o.author ?? "Community"),
      version: String(o.version ?? "1.0.0"),
      voting_rule: String(o.voting_rule ?? "weighted_consensus"),
      pass_threshold: Math.min(1, Math.max(0.1, Number(o.pass_threshold) || 0.67)),
      min_concurrency_m: Math.max(1, Math.round(Number(o.min_concurrency_m) || 3)),
      tags: Array.isArray(o.tags) ? o.tags.map(String) : ["custom"],
      members,
    },
  };
}

function QuorumTopologySvg({ members, report }: { members: QuorumMember[]; report: QuorumReport | null }) {
  const cx = 180;
  const cy = 96;
  const r = 68;
  return (
    <svg viewBox="0 0 360 192" width="100%" height={192} role="img" aria-label="Quorum seat topology diagram">
      <circle cx={cx} cy={cy} r={28} fill="var(--surface-2)" stroke="var(--accent)" strokeWidth={2} />
      <text x={cx} y={cy + 4} textAnchor="middle" fontSize={10.5} fontWeight={600} fill="currentColor">
        Gate
      </text>
      {members.map((m, idx) => {
        const angle = (idx / Math.max(members.length, 1)) * Math.PI * 2 - Math.PI / 2;
        const x = cx + Math.cos(angle) * r;
        const y = cy + Math.sin(angle) * r;
        const out = report?.member_outcomes.find((o) => o.member_id === m.id);
        const stroke = out?.vetoed ? "var(--danger)" : out?.approved_seat ? "var(--ok)" : m.has_veto ? "var(--warn)" : "var(--accent)";
        return (
          <g key={m.id}>
            <line x1={cx} y1={cy} x2={x} y2={y} stroke={stroke} strokeWidth={Math.min(4, Math.max(1, m.weight))} strokeDasharray={m.has_veto ? "4 3" : undefined} />
            <circle cx={x} cy={y} r={14} fill="var(--surface)" stroke={stroke} strokeWidth={2} />
            <text x={x} y={y + 4} textAnchor="middle" fontSize={9.5} fontWeight={600} fill="currentColor">
              {m.role_name.slice(0, 6)}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

export function QuorumStudio({
  quorums,
  onRefresh,
}: {
  quorums: QuorumDef[];
  onRefresh: () => void;
}) {
  const bridge = useBridge();
  const [sourceFilter, setSourceFilter] = useState<"all" | "builtin" | "community" | "custom">("all");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [prompt, setPrompt] = useState("");
  const [voteMode, setVoteMode] = useState<"auto" | "clean" | "adversarial">("auto");
  const [report, setReport] = useState<QuorumReport | null>(null);
  const [busy, setBusy] = useState(false);

  const [designerOpen, setDesignerOpen] = useState(false);
  const [customId, setCustomId] = useState("security-triad");
  const [customName, setCustomName] = useState("Security Triad");
  const [customRule, setCustomRule] = useState("weighted_consensus");
  const [customThresh, setCustomThresh] = useState("0.67");
  const [customTags, setCustomTags] = useState("security, review");
  const [seatRole, setSeatRole] = useState("Security Auditor");
  const [seatWeight, setSeatWeight] = useState("1.5");
  const [seatVeto, setSeatVeto] = useState(true);
  const [importJson, setImportJson] = useState("");

  const filtered = useMemo(() => {
    const bySource = quorums.filter((q) =>
      sourceFilter === "all" ? true : sourceFilter === "builtin" ? q.is_builtin : sourceFilter === "community" ? q.is_community : !q.is_builtin && !q.is_community,
    );
    return fuzzyFilter(bySource, search, (q) => `${q.name} ${q.description} ${q.tags.join(" ")}`, 100);
  }, [quorums, sourceFilter, search]);

  const q = filtered.find((x) => x.id === selected) ?? quorums.find((x) => x.id === selected) ?? filtered[0] ?? quorums[0] ?? null;

  const evaluate = async () => {
    if (!q) return;
    if (prompt.length > 4000) return toast("danger", "Keep the prompt under 4,000 characters.");
    setBusy(true);
    const body: Record<string, unknown> = { quorum_id: q.id };
    if (prompt.trim()) body.prompt = prompt.trim();
    if (voteMode !== "auto" && q.members.length > 0) {
      const scores: Record<string, number> = {};
      q.members.forEach((m, i) => {
        scores[m.id] = voteMode === "clean" ? 0.92 : i === 0 ? 0.25 : 0.72;
      });
      body.candidate_scores = scores;
    }
    const r = await bridge.runtime.call<QuorumReport>("quorumsEvaluate", body);
    setBusy(false);
    if (r.ok) setReport(r.data);
    else toast("danger", "Could not evaluate", r.error);
  };

  const saveCustom = async (payload?: Record<string, unknown>) => {
    const def =
      payload ??
      quorumFromDesign({ id: customId, name: customName, rule: customRule, threshold: customThresh, tags: customTags, leadRole: seatRole, leadWeight: seatWeight, leadVeto: seatVeto });
    setBusy(true);
    const r = await act(bridge.runtime.call("quorumsSave", def), `Saved quorum ${String(def.id ?? "")}`);
    setBusy(false);
    if (r !== null) onRefresh();
  };

  const removeCustom = async (id: string) => {
    setBusy(true);
    const r = await act(bridge.runtime.call("quorumsDelete", { quorum_id: id }), `Removed quorum ${id}`);
    setBusy(false);
    if (r !== null) onRefresh();
  };

  const imported = useMemo(() => (importJson.trim() ? validateNxQuorumJson(importJson) : null), [importJson]);

  return (
    <div className="stack">
      <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "center" }}>
        <Segmented
          label="Quorum source"
          value={sourceFilter}
          onChange={setSourceFilter}
          options={[
            { value: "all", label: `All (${quorums.length})` },
            { value: "builtin", label: "Built-in" },
            { value: "community", label: "Community" },
            { value: "custom", label: "Yours" },
          ]}
        />
        <Input aria-label="Search quorums or tags" placeholder="Filter by #tag or name…" value={search} onChange={(e) => setSearch(e.target.value)} style={{ width: 220 }} />
        <span style={{ flex: 1 }} />
        <Button size="sm" variant={designerOpen ? "primary" : "default"} icon="edit" onClick={() => setDesignerOpen(!designerOpen)}>
          {designerOpen ? "Hide designer" : "Quorum designer & .nxquorum.json"}
        </Button>
      </div>

      {designerOpen ? (
        <div className="grid cols-2">
          <Card title="Custom Quorum Seat Designer" subtitle="Creates a reusable seat topology saved in nexus-runtime">
            <div className="stack">
              <div className="grid cols-2">
                <Field label="Quorum id" htmlFor="qd-id" hint={QUORUM_ID.test(customId.trim()) ? undefined : QUORUM_ID_HINT}>
                  <Input id="qd-id" value={customId} maxLength={64} onChange={(e) => setCustomId(e.target.value)} />
                </Field>
                <Field label="Display name" htmlFor="qd-name">
                  <Input id="qd-name" value={customName} maxLength={80} onChange={(e) => setCustomName(e.target.value)} />
                </Field>
                <Field label="Pass threshold" htmlFor="qd-thresh">
                  <NumberInput id="qd-thresh" type="number" min={0.1} max={1} step={0.05} value={customThresh} onChange={(e) => setCustomThresh(e.target.value)} choices={[{ value: "0.5", detail: "Half agree" }, { value: "0.67", detail: "Two thirds agree" }, { value: "1", detail: "All agree" }]} />
                </Field>
                <Field label="Voting rule" htmlFor="qd-rule">
                  <Select
                    id="qd-rule"
                    value={customRule}
                    onChange={(e) => setCustomRule(e.target.value)}
                    options={[
                      { value: "weighted_consensus", label: "Weighted consensus" },
                      { value: "unanimous", label: "Unanimous" },
                      { value: "majority", label: "Majority" },
                    ]}
                  />
                </Field>
                <Field label="Tags (comma-separated)" htmlFor="qd-tags">
                  <Input id="qd-tags" value={customTags} onChange={(e) => setCustomTags(e.target.value)} />
                </Field>
              </div>
              <div className="grid cols-3">
                <Field label="Lead seat role" htmlFor="qd-seat">
                  <ComboInput id="qd-seat" value={seatRole} onChange={(e) => setSeatRole(e.target.value)} choices={["Reviewer", "Security reviewer", "Tester", "Architect", "Fact checker", "Planner"]} />
                </Field>
                <Field label="Seat weight" htmlFor="qd-weight">
                  <NumberInput id="qd-weight" type="number" min={0.1} max={10} step={0.1} value={seatWeight} onChange={(e) => setSeatWeight(e.target.value)} />
                </Field>
                <Field label="Lead has VETO">
                  <Switch label="Lead seat has veto" checked={seatVeto} onChange={setSeatVeto} />
                </Field>
              </div>
              <Button variant="primary" icon="check" busy={busy} disabled={!QUORUM_ID.test(customId.trim()) || !customName.trim()} onClick={() => void saveCustom()}>
                Save quorum
              </Button>
            </div>
          </Card>

          <Card title="Import / Publish .nxquorum.json" subtitle="Validate a .nxquorum.json manifest before saving">
            <div className="stack">
              <Field label=".nxquorum.json" htmlFor="qd-import">
                <TextArea id="qd-import" rows={5} spellCheck={false} value={importJson} onChange={(e) => setImportJson(e.target.value)} placeholder='{"id":"audit-pair","name":"Audit Pair","pass_threshold":0.7,"members":[{"id":"auditor","role_name":"Auditor"}]}' />
              </Field>
              {imported ? (
                imported.ok ? (
                  <Button variant="primary" icon="upload" busy={busy} onClick={() => void saveCustom(imported.draft as Record<string, unknown>)}>
                    Import quorum “{imported.draft.name}”
                  </Button>
                ) : (
                  <Callout tone="danger">{imported.error}</Callout>
                )
              ) : null}
              {q ? <CodeBlock code={JSON.stringify(q, null, 2)} label={`${q.id}.nxquorum.json`} /> : null}
            </div>
          </Card>
        </div>
      ) : null}

      <div className="grid cols-2">
        <Card title="Quorums" subtitle="Groups of roles that vote on a result.">
          <ul className="stack unstyled">
            {filtered.map((x) => (
              <li key={x.id}>
                <button type="button" className={`card flat select-card${q?.id === x.id ? " selected" : ""}`} aria-pressed={q?.id === x.id} onClick={() => (setSelected(x.id), setReport(null))}>
                  <span className="row">
                    <strong style={{ flex: 1, textAlign: "left" }}>{x.name}</strong>
                    {x.is_builtin ? <Badge>Built in</Badge> : x.is_community ? <Badge tone="info">Community</Badge> : <Badge tone="accent">Yours</Badge>}
                  </span>
                  <span className="small muted" style={{ display: "block", textAlign: "left" }}>
                    {x.members.length} roles · passes at {Math.round(x.pass_threshold * 100)} % · {x.voting_rule.replace(/_/g, " ")}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </Card>
        {q ? (
          <Card
            title={q.name}
            subtitle={`${q.author} · version ${q.version}`}
            actions={
              !q.is_builtin ? (
                <Button size="sm" variant="danger" icon="trash" busy={busy} onClick={() => void removeCustom(q.id)}>
                  Delete
                </Button>
              ) : undefined
            }
          >
            <div className="stack">
              <div className="small">{q.description}</div>
              {q.tags?.length ? (
                <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                  {q.tags.map((tag) => (
                    <Badge key={tag}>#{tag}</Badge>
                  ))}
                </div>
              ) : null}
              <QuorumTopologySvg members={q.members} report={report} />
              <TableWrap>
                <table className="table">
                  <thead>
                    <tr>
                      <th scope="col">Role</th>
                      <th scope="col">Weight</th>
                      <th scope="col">Veto</th>
                      {report ? <th scope="col">Support</th> : null}
                    </tr>
                  </thead>
                  <tbody>
                    {q.members.map((m) => {
                      const o = report?.member_outcomes.find((x) => x.member_id === m.id);
                      return (
                        <tr key={m.id}>
                          <td>
                            <div>{m.role_name}</div>
                            <div className="small muted">{m.instructions}</div>
                          </td>
                          <td className="num">{fmtNumber(m.weight)}</td>
                          <td>{m.has_veto ? "Yes" : "No"}</td>
                          {report ? <td>{o ? <Badge tone={o.vetoed ? "danger" : o.approved_seat ? "ok" : "warn"}>{Math.round(o.support_score * 100)} %</Badge> : "—"}</td> : null}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </TableWrap>
              <Field label="Simulation preset" htmlFor="q-preset">
                <Select
                  id="q-preset"
                  value={voteMode}
                  onChange={(e) => setVoteMode(e.target.value as typeof voteMode)}
                  options={[
                    { value: "auto", label: "Deterministic prompt hash (default)" },
                    { value: "clean", label: "Clean consensus preset (92% support)" },
                    { value: "adversarial", label: "Adversarial dissent preset (lead seat 25%)" },
                  ]}
                />
              </Field>
              <Field label="Prompt to deliberate on (optional)" htmlFor="q-prompt">
                <TextArea id="q-prompt" rows={2} maxLength={4000} value={prompt} onChange={(e) => setPrompt(e.target.value)} placeholder="Verify repository patch under active quorum policy" />
              </Field>
              <div className="row">
                <Button variant="primary" icon="users" busy={busy} onClick={() => void evaluate()}>
                  Simulate a vote
                </Button>
                {report ? (
                  <Badge tone={report.approved ? "ok" : "danger"} icon={report.approved ? "check" : "x"}>
                    {report.approved ? "Approved" : "Rejected"} at {Math.round(report.pass_ratio * 100)} %
                  </Badge>
                ) : null}
              </div>
              {report ? (
                <div className="small muted">
                  {report.summary} {report.veto_triggered_by ? `Vetoed by ${report.veto_triggered_by}.` : ""} Receipt <span className="mono">{report.receipt_id}</span>.
                </div>
              ) : null}
            </div>
          </Card>
        ) : null}
      </div>
    </div>
  );
}
