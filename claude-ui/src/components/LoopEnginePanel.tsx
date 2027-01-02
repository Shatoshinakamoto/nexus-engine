import { useState } from "react";
import { Badge, Button, Card, CodeBlock, Field, Input, Select, TableWrap } from "./ui";
import { NumberInput } from "./pickers";
import { numberChoices } from "../lib/pickers";
import { ModelPicker, useLocalModelSpecs } from "./ModelPicker";

export function LoopEnginePanel() {
  const { specs: modelSpecs } = useLocalModelSpecs();
  const [goal, setGoal] = useState("Implement and verify feature end-to-end");
  const [branch, setBranch] = useState("feat/ralph-loop-task");
  const [makerModel, setMakerModel] = useState("local/coder");
  const [checkerModel, setCheckerModel] = useState("local/verifier");
  const [maxIterations, setMaxIterations] = useState("12");
  const [maxTokens, setMaxTokens] = useState("250000");
  const [paymentMode, setPaymentMode] = useState("free");
  const [chargingStrategy, setChargingStrategy] = useState("free");
  const [maxToolCallMicroUsd, setMaxToolCallMicroUsd] = useState("500");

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
              <ModelPicker id="loop-maker" ariaLabel="Maker Model" value={makerModel} onChange={setMakerModel} specs={modelSpecs} placeholder="local/coder" />
            </Field>
            <Field label="Checker Model (Independent)" htmlFor="loop-checker">
              <ModelPicker id="loop-checker" ariaLabel="Checker Model (Independent)" value={checkerModel} onChange={setCheckerModel} specs={modelSpecs} placeholder="local/verifier" />
            </Field>
          </div>
          <div className="row" style={{ gap: 12, flexWrap: "wrap" }}>
            <Field label="Max Iterations" htmlFor="loop-iters">
              <NumberInput id="loop-iters" value={maxIterations} onChange={(e) => setMaxIterations(e.target.value)} min={1} step={1} choices={numberChoices([3,5,10,20])} />
            </Field>
            <Field label="Max Token Budget" htmlFor="loop-tokens">
              <NumberInput id="loop-tokens" value={maxTokens} onChange={(e) => setMaxTokens(e.target.value)} min={1000} step={10000} choices={numberChoices([20000,50000,100000,500000], "tokens")} />
            </Field>
            <Field label="Orchestration Payment Mode" htmlFor="loop-pay-mode">
              <Select
                id="loop-pay-mode"
                value={paymentMode}
                onChange={(e) => setPaymentMode(e.target.value)}
                options={[
                  { value: "free", label: "Free Dev Orchestration (No Wallet)" },
                  { value: "internal_credits", label: "Internal Credits" },
                  { value: "crypto_pay", label: "Crypto (12+ Chains / Auto-Pay Batch)" },
                ]}
              />
            </Field>
            <Field label="Preferred Charging Strategy" htmlFor="loop-strategy">
              <Select
                id="loop-strategy"
                value={chargingStrategy}
                onChange={(e) => setChargingStrategy(e.target.value)}
                options={[
                  { value: "free", label: "Free ($0)" },
                  { value: "per_token_linear", label: "Per Token (Input/Output)" },
                  { value: "per_token_block", label: "Fixed Rate per N-Token Block" },
                  { value: "per_tool_call", label: "Per Tool / Sandbox Call" },
                  { value: "per_sandbox_second", label: "Per Sandbox Second" },
                  { value: "flat_per_run", label: "Flat Rate per Run" },
                  { value: "hybrid_token_and_tool", label: "Hybrid Token + Tool + Sandbox" },
                ]}
              />
            </Field>
            <Field label="Max Tool-Call Rate (micro-USD)" htmlFor="loop-tool-cap">
              <NumberInput id="loop-tool-cap" value={maxToolCallMicroUsd} onChange={(e) => setMaxToolCallMicroUsd(e.target.value)} min={0} step={100} />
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
