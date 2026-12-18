import { useState } from "react";
import { Badge, Button, Card, CodeBlock, Field, Input, TableWrap } from "./ui";

export function LoopEnginePanel() {
  const [goal, setGoal] = useState("Implement and verify feature end-to-end");
  const [branch, setBranch] = useState("feat/ralph-loop-task");
  const [makerModel, setMakerModel] = useState("local/coder");
  const [checkerModel, setCheckerModel] = useState("local/verifier");
  const [maxIterations, setMaxIterations] = useState("12");
  const [maxTokens, setMaxTokens] = useState("250000");

  const auditHealthy =
    goal.trim().length > 0 &&
    branch.trim().length > 0 &&
    branch !== "main" &&
    branch !== "master" &&
    makerModel.trim() !== "" &&
    checkerModel.trim() !== "" &&
    makerModel !== checkerModel &&
    Number(maxIterations) > 0 &&
    Number(maxTokens) > 0;

  const stateMdPreview = [
    "# STATE.md",
    "",
    "## Goal",
    goal,
    "",
    "## Isolated Worktree",
    `\`${branch}\``,
    "",
    "## Primitives",
    `- Maker: \`${makerModel}\``,
    `- Checker: \`${checkerModel}\``,
    `- Budget: ${maxIterations} iterations / ${maxTokens} tokens`,
  ].join("\n");

  return (
    <div className="stack">
      <Card
        title="Loop Engineering & Ralph-Loop Orchestrator"
        subtitle="Fresh-context iterations via STATE.md, LLM-Council planning, isolated Git worktrees, Maker/Checker split, and Kanban human-gate review"
      >
        <div className="stack">
          <div className="row" style={{ gap: 12, flexWrap: "wrap" }}>
            <Field label="Loop Goal" htmlFor="loop-goal">
              <Input id="loop-goal" value={goal} onChange={(e) => setGoal(e.target.value)} />
            </Field>
            <Field label="Isolated Worktree Branch" htmlFor="loop-branch">
              <Input id="loop-branch" value={branch} onChange={(e) => setBranch(e.target.value)} />
            </Field>
          </div>
          <div className="row" style={{ gap: 12, flexWrap: "wrap" }}>
            <Field label="Maker Model" htmlFor="loop-maker">
              <Input id="loop-maker" value={makerModel} onChange={(e) => setMakerModel(e.target.value)} />
            </Field>
            <Field label="Checker Model (Independent)" htmlFor="loop-checker">
              <Input id="loop-checker" value={checkerModel} onChange={(e) => setCheckerModel(e.target.value)} />
            </Field>
            <Field label="Max Iterations" htmlFor="loop-iters">
              <Input id="loop-iters" value={maxIterations} onChange={(e) => setMaxIterations(e.target.value)} />
            </Field>
            <Field label="Max Token Budget" htmlFor="loop-tokens">
              <Input id="loop-tokens" value={maxTokens} onChange={(e) => setMaxTokens(e.target.value)} />
            </Field>
          </div>

          <TableWrap>
            <table>
              <thead>
                <tr>
                  <th scope="col">loop-audit Check</th>
                  <th scope="col">Status</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>Isolated Git Worktree (not main/master)</td>
                  <td>
                    <Badge tone={branch !== "main" && branch !== "master" && branch.trim() !== "" ? "ok" : "danger"}>
                      {branch !== "main" && branch !== "master" && branch.trim() !== "" ? "Pass" : "Fail"}
                    </Badge>
                  </td>
                </tr>
                <tr>
                  <td>Maker / Checker Model Split</td>
                  <td>
                    <Badge tone={makerModel !== checkerModel ? "ok" : "danger"}>
                      {makerModel !== checkerModel ? "Pass" : "Fail"}
                    </Badge>
                  </td>
                </tr>
                <tr>
                  <td>Overall Loop Readiness</td>
                  <td>
                    <Badge tone={auditHealthy ? "ok" : "warn"}>
                      {auditHealthy ? "Ready for Ralph-Loop" : "Needs attention"}
                    </Badge>
                  </td>
                </tr>
              </tbody>
            </table>
          </TableWrap>

          <CodeBlock code={stateMdPreview} />
          <div className="row" style={{ gap: 8 }}>
            <Button variant="primary" disabled={!auditHealthy}>
              Queue Ralph-Loop Run
            </Button>
          </div>
        </div>
      </Card>
    </div>
  );
}
