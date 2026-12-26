# Review service (SHP-10)

**Status:** Experimental. Plan row: [SHP-10](../roadmap/SHEPRD-CONCEPTS-PLAN.md#4-rows). Code:
`claude-rust/core/src/review_service.rs`, `claude-rust/core/src/bin/nexus-develop.rs`.

## 1. Overview

Another program can ask NEXUS what the Quality hub knows about a project, and can hand in what it found in a review. Its
findings land in Develop, where you decide about them.

## 2. How it works

```mermaid
flowchart LR
  A[Agent of a thread, or a channel you allowed] -->|quality| Q[Checks that fit, findings in reports]
  A -->|review_findings| T[Triage in Develop, marked Outside reviewer]
  F[JSON or SARIF file] -->|nexus-develop findings add| T
  T -->|you move it| W[Queue, agents may work on it]
```

* `quality` lists stacks, checks and prompts, and reads the SARIF reports that such checks wrote. **It starts nothing**; you run
  the checks.
* A finding becomes a todo in Triage with the badge **Outside reviewer**. critical and high become Urgent, medium High, low
  Normal, info Low.
* Until you take it out of Triage, a model can neither start, change nor remove it.
* The same finding does not come twice, also not after you have finished or cancelled it. One that you removed can come back.

Limits: 50 findings in a call, 100 waiting in a project, 4,000 characters of detail, 200 findings in one `quality` answer, 10
`quality` calls a minute. A bound agent has the change limit of `mcp`, a channel its own 20 a minute.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A caller makes NEXUS run a program | no tool starts anything; the plan only names commands | CWE-78, NIST AC-6 |
| A finding is an instruction in disguise | it waits for you; models see it in the block of imported data | OWASP LLM01, LLM06 |
| A caller reads or fills another project | a bound agent has its thread's project only; a channel needs your permission by name for each tool, off by default | CWE-639, NIST AC-3 |
| Paths of your computer leak | only the folder's last name is shown; places in findings are relative, without `..` | CWE-200, CWE-22 |
| Keys in findings | refused as a whole | CWE-312 |
| Floods | the limits above | CWE-770 |

This describes controls. It is not a claim of compliance, which needs a formal assessment.

## 4. How to use it

An agent in a Develop thread has the tools `quality` and `review_findings` already. Another app:

```bash
nexus-develop channel allow my-app --actions=quality,reviewFindings
nexus-develop mcp --channel=my-app        # the command that the app starts
```

From a file: `nexus-develop findings add --project ID review.sarif`. Then open **Develop**, **Plan** and look at the items with
the badge, or use `nexus-develop findings list --project ID`. All options:
[nexus-develop findings](../commands/nexus-develop.md#findings-what-an-outside-reviewer-found-shp-10).

## 5. Dependencies

None new.

## 6. Limitations and known risks

* A channel with these permissions reaches every project, not one. Allow it only for a program that you trust with that.
* Once you move a finding into the queue, agents read its text. Read it first.
* The redactor knows common shapes of secrets only.
* The command `findings add` can be used by any program of your user; the findings wait all the same.
* Not tried on Windows yet (SHP-PC-E10).

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `The person can allow this with: ...` | run that command if you want the channel to have the tool |
| `100 findings wait for the person in this project already.` | go through Triage first |
| `This finding of an outside reviewer waits for the person.` | move the item out of Triage yourself |

## 8. Test evidence

[`2026-12-26_200027Z_claude-rust_ba9fe5b`](../../HistoryTest/runs/2026-12-26_200027Z_claude-rust_ba9fe5b/RUN.md): the unit tests of `review_service`, `core/tests/develop_channel_cli.rs` and `claude-ui/tests/develop-mind.test.ts`.

The idea is from Sheprd ([CREDITS.md](../../CREDITS.md)); no code was copied.
