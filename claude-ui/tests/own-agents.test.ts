/**
 * File: claude-ui/tests/own-agents.test.ts
 * Purpose: UIX-18: the person's own agents (lib/ownAgents.ts), their chat project, and the names a scheduled task has in
 *          the shell's answer. The demo bridge once used other names than the shell, so the Scheduled screen showed no
 *          times in the real app; both sides are now held to claude-rust/parity/schedule-example.json.
 * Security: empty, too long and doubled names end as refused forms (CWE-20).
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createStudioDemo } from "../src/bridge/mockStudio.ts";
import type { Schedule } from "../src/bridge/types.ts";
import { AGENT_STARTERS, MAX_AGENT_WORDS, agentProblem, agentProject, emptyAgent } from "../src/lib/ownAgents.ts";
import { emptyProject, projectProblem } from "../src/lib/chatProjects.ts";
import { EVERY, OTHER_EVERY, dueWords, runWords, scheduleProblem, whenWords } from "../src/lib/schedules.ts";

const helper = { ...emptyAgent(), slug: "my-helper", name: "Helper", instructions: "Read first." };

test("a scheduled task has the same names in the shell, the demo and the screen", () => {
  const real = JSON.parse(readFileSync(new URL("../../claude-rust/parity/schedule-example.json", import.meta.url), "utf8")) as Schedule;
  const demo = createStudioDemo().schedules;
  assert.equal(demo.add({ task: "t", folder: "/x", every: "6h", mode: "plan" }).ok, true);
  assert.deepEqual(Object.keys(demo.list().schedules[0]).sort(), Object.keys(real).sort());
  // What the screen reads from the shell's own answer.
  assert.equal(whenWords(real), "every 6 hours");
  assert.equal(dueWords(real.nextAt, 400), "in 10 min");
  assert.match(runWords(real.runs[0]).text, /1 question was answered no/);
  assert.equal(real.agent?.name, "Helper");
  assert.equal(whenWords({ ...real, once: true }), "one time");
});

test("every choice of how often passes the form's own check", () => {
  for (const c of [...EVERY, ...OTHER_EVERY]) assert.equal(scheduleProblem({ task: "t", folder: "/x", every: c.value, mode: "plan" }), null, c.value);
  assert.ok(scheduleProblem({ task: "t", folder: "/x", every: "twice", mode: "plan" }));
});

test("starting points are complete agents, and wrong forms are refused", () => {
  for (const s of AGENT_STARTERS) assert.equal(agentProblem({ ...emptyAgent(), ...s }, []), null, s.name);
  assert.equal(agentProblem(helper, [helper]), null, "an agent keeps its own name");
  for (const bad of [{ name: " " }, { name: "n".repeat(61) }, { instructions: "\n" }, { instructions: "i".repeat(MAX_AGENT_WORDS + 1) }, { maxSteps: 0 }, { maxSteps: 1.5 }, { maxSteps: NaN }]) assert.ok(agentProblem({ ...helper, ...bad }, []), JSON.stringify(bad).slice(0, 60));
  assert.ok(agentProblem({ ...helper, slug: "", name: "helper" }, [helper]), "a name is used once");
});

test("talking to an agent again opens its project with the present words and keeps what was added", () => {
  const mine = { ...emptyProject(), name: "helper", instructions: "mine" };
  const first = agentProject(helper, [mine]);
  assert.equal(first.name, "Helper (agent)", "a project of the person keeps its name");
  assert.equal(projectProblem(first, [mine]), null);
  const kept = { ...first, store: "notes" };
  const again = agentProject({ ...helper, instructions: "Read twice." }, [mine, kept]);
  assert.deepEqual([again.id, again.store, again.instructions, again.name], [first.id, "notes", "Read twice.", "Helper (agent)"]);
});
