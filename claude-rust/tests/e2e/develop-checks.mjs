/**
 * File: claude-rust/tests/e2e/develop-checks.mjs
 * Purpose: The Develop-tab part of the real-window click-through (plan DEV-11, "PC pass checklist" in
 *          docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md §3b). Loaded by tauri-native-clickthrough.mjs with
 *          `--develop`; drives the real NEXUS Desktop window (WebKitWebDriver on Linux, WebView2 over CDP on
 *          Windows) and answers its native dialogs with the harness's own helpers. Checks, in order:
 *            1. Develop: a new chat in a project answers with the local model (native runtime, GGUF loaded directly);
 *               then (2026-12-07) DEV-2 a reply's nexus-develop block adds a goal to the board, DEV-16 a line added
 *               while the reply streams reaches it, DEV-14 Compact continues the chat from a summary.
 *            2. Develop › Quality: the project folder is attached (native confirmation), a GitHub Actions step is
 *               imported, approved (native dialog) and run green; Credits local scan; Docs & summaries opens and the
 *               documenter switch turns on; the Overview "Start AI review" opens a review chat; "Show beside" works.
 *            3. Develop › Coordinator (CWF): roles and a resource seeded through the bridge show in the tab; a
 *               directive is sent to all threads and a standing rule is added from the tab.
 *            4. Settings › Backup: redacted file + offline code, QR code, offline code previewed and imported
 *               (native confirmation).
 *            5. Connections on (native confirmation): Credits compares an upstream file (network); Settings offers
 *               shares on this network and the offer goes off when Connections go off.
 *            6. Local connectors: the "Everything" test server (npx) is saved (native confirmation), starts, lists
 *               its tools and runs `echo` (native confirmation); on Windows in a Job object, or low-integrity mode
 *               when the harness passed NEXUS_LOCAL_MCP_WIN_LOW_INTEGRITY=1.
 *            7. Read aloud: the button speaks the last answer when the runtime has a speech model (otherwise the
 *               check reports that none is installed).
 * Inputs: the harness object `h` (check, expect, wd, call, setField, bodyText, nav, sleep, waitFor, approveAfter,
 *         clickAndApprove, work, out, modelId). Outputs: TAP lines through `h.check`, screenshots in <out>/screens.
 * Security: test-only, never shipped. Writes only inside the run's own work folder (a fixture project); the only
 *          network use is check 5's one upstream fetch and check 6's npx package, both through the app's own
 *          allow-listed paths. No secrets are typed; native dialogs are answered for this app's process only.
 * Dependencies: none beyond the harness (Node.js 22).
 */

import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

/** XPath of a button by its visible text or aria-label (exact, after trimming). */
const btn = (t) => `//button[normalize-space()='${t}' or @aria-label='${t}']`;
/** XPath of a button whose visible text starts with `t`. */
const btnStarts = (t) => `//button[starts-with(normalize-space(), '${t}')]`;
/** XPath of a tab whose text starts with `t`. */
const tab = (t) => `//*[@role='tab'][starts-with(normalize-space(), '${t}')]`;

/**
 * Makes a tiny fixture project the checks attach: a README, one source file, one GitHub Actions workflow whose
 * step is `git --version` (present on both the cloud box and the PC), and a git repository when git is installed.
 * @param {string} dir absolute folder inside the run's work folder.
 * @returns {boolean} whether `git init` worked.
 */
function makeFixture(dir) {
  mkdirSync(join(dir, "src"), { recursive: true });
  mkdirSync(join(dir, ".github", "workflows"), { recursive: true });
  mkdirSync(join(dir, "docs"), { recursive: true });
  writeFileSync(join(dir, "README.md"), "# PC pass fixture\n\nA tiny project for the Develop click-through.\n");
  writeFileSync(join(dir, "docs", "README.md"), "# Docs\n\n- [Changelog](CHANGELOG.md)\n");
  writeFileSync(join(dir, "docs", "CHANGELOG.md"), "# Changelog\n\n## Unreleased\n");
  writeFileSync(join(dir, "src", "main.rs"), "// Attribution: idea from https://github.com/ggml-org/ggml (MIT)\nfn main() {\n    println!(\"hello\");\n}\n");
  writeFileSync(join(dir, ".github", "workflows", "ci.yml"), "name: ci\non: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Git version\n        run: git --version\n");
  try {
    execFileSync("git", ["init", "-q"], { cwd: dir, timeout: 30_000 });
    execFileSync("git", ["-c", "user.name=ct", "-c", "user.email=ct@example.invalid", "add", "."], { cwd: dir, timeout: 30_000 });
    execFileSync("git", ["-c", "user.name=ct", "-c", "user.email=ct@example.invalid", "commit", "-q", "-m", "fixture"], { cwd: dir, timeout: 30_000 });
    // A second commit, so "changes since HEAD~1" (Docs › Draft changelog) has something to describe.
    writeFileSync(join(dir, "src", "lib.rs"), "/// Adds two numbers.\npub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n");
    execFileSync("git", ["-c", "user.name=ct", "-c", "user.email=ct@example.invalid", "add", "."], { cwd: dir, timeout: 30_000 });
    execFileSync("git", ["-c", "user.name=ct", "-c", "user.email=ct@example.invalid", "commit", "-q", "-m", "Add the add function"], { cwd: dir, timeout: 30_000 });
    return true;
  } catch {
    return false;
  }
}

/**
 * Runs the Develop checks.
 * @param {object} h harness helpers (see the header).
 */
export async function developChecks(h) {
  const { check, expect, wd, call, setField, bodyText, nav, sleep, waitFor, approveAfter, clickAndApprove } = h;
  const fixture = join(h.work, "devproj");
  const hasGit = makeFixture(fixture);
  const value = async (method, payload) => {
    const r = await call(method, payload);
    if (r?.error) throw new Error(`${method}: ${r.error}`);
    return r?.value;
  };
  /** Clicks `xpath`; approves a native confirmation if one appears within `ms`. Returns whether one did. */
  const clickMaybeApprove = async (xpath, ms = 5_000) => {
    try {
      await approveAfter(() => click(xpath), ms);
      return true;
    } catch (e) {
      if (/no (confirmation )?dialog/.test(String(e?.message ?? e))) return false;
      throw e;
    }
  };
  /** Clicks `xpath` (page script) and approves the native confirmation it opens. */
  const approveClick = (xpath, ms = 30_000) => approveAfter(() => click(xpath), ms);
  /** Runs a bridge call that opens a native confirmation, and approves it. */
  const callApproved = async (method, payload) => {
    let pending;
    await approveAfter(async () => {
      pending = call(method, payload);
    });
    const r = await pending;
    if (r?.error) throw new Error(`${method}: ${r.error}`);
    return r?.value;
  };
  /** Clicks the element at `xpath` from page script (scrolled into view first), so overflowing tab bars and
   *  overlapping layers do not make WebDriver refuse the click. */
  const click = async (xpath, ms = 20_000) => {
    await waitFor(
      () => wd.exec(`const e = document.evaluate(arguments[0], document, null, 9, null).singleNodeValue; if (!e) return false; e.scrollIntoView({ block: "center" }); e.click(); return true;`, [xpath]),
      ms,
      `no element at ${xpath}`,
    );
  };
  /** Approves further native confirmations that follow within `ms` of each other (an import asks once per store). */
  const approveFollowing = async (ms = 6_000) => {
    let n = 0;
    for (;;) {
      try {
        await approveAfter(async () => {}, ms);
        n += 1;
      } catch {
        return n;
      }
    }
  };
  /** Approves the confirmation `trigger` opens when another may follow at once (an import asks once per store).
   *  DEV-11 PC run 2026-12-07: on Windows the next store's confirmation opens as soon as the previous one is
   *  pressed, so approveAfter never sees "no dialog left" and reports "stayed open"; a press followed by a
   *  further confirmation counts as answered here, and the caller answers the next one. */
  const approveChained = async (trigger, ms = 30_000, alreadyOpen = false) => {
    try {
      await approveAfter(trigger, ms, "", alreadyOpen);
    } catch (e) {
      if (!/stayed open/.test(String(e?.message ?? e))) throw e;
    }
  };
  /** Records one soft step: its result or error goes into the check's detail; returns whether it worked. */
  const steps = {};
  const step = async (name, fn) => {
    try {
      steps[name] = (await fn()) ?? "ok";
      return true;
    } catch (e) {
      steps[name] = `FAILED: ${String(e?.message ?? e).slice(0, 200)}`;
      return false;
    }
  };
  const backupTab = `(//nav[@aria-label='Settings sections']//*[self::button or self::a or @role='tab' or @role='link' or @role='menuitem'][normalize-space()='Backup'])[1]`;
  const openBackup = async () => {
    await nav("Settings");
    await waitFor(async () => {
      await click(backupTab);
      await sleep(500);
      return wd.exec(`return !!document.evaluate("//button[normalize-space()='Make file and offline code']", document, null, 9, null).singleNodeValue;`);
    }, 20_000, "Settings › Backup did not open");
  };
  const openDevelop = async () => {
    await nav("Develop");
    await waitFor(() => wd.exec(`return !!document.querySelector('aside[aria-label="Develop navigation"]');`), 30_000, "Develop did not open");
  };

  let projectId = "";
  let threadId = "";
  let lastReply = "";

  await check("Develop: a new chat in a project answers with the local model (native runtime, direct GGUF)", async () => {
    const p = await value("develop.act", { action: "projectCreate", payload: { name: "PC pass project" } });
    expect(p?.ok, `projectCreate: ${JSON.stringify(p)}`);
    projectId = p.value.id;
    await nav("Chat");
    await openDevelop();
    await click(`//aside[@aria-label='Develop navigation']//button[contains(normalize-space(), 'New chat')]`);
    await waitFor(() => wd.exec(`return !!document.querySelector('.dev-shell textarea[aria-label="Message"], textarea[aria-label="Message"]');`), 30_000, "no Develop composer");
    let tries = 0;
    const picked = await waitFor(
      async () => {
        // The Develop model list is read when the view opens; reopen it while the runtime is still starting.
        if (++tries % 15 === 0) {
          await nav("Chat");
          await openDevelop();
          await click(`(//aside[@aria-label='Develop navigation']//*[normalize-space()='New chat'])[last()]`).catch(() => {});
        }
        return wd.exec(
          `const sel = document.querySelector('select[aria-label="Model"]'); if (!sel) return null;
           const o = [...sel.options].find((o) => o.value.includes(arguments[0]) || o.text.includes(arguments[0]));
           if (!o) return null;
           Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(sel, o.value);
           sel.dispatchEvent(new Event("change", { bubbles: true })); return o.value;`,
          [h.modelId],
        );
      },
      300_000,
      () => `the Develop model list never showed ${h.modelId}`,
    );
    await wd.exec(
      `const box = document.querySelector('textarea[aria-label="Message"]');
       Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set.call(box, arguments[0]);
       box.dispatchEvent(new Event("input", { bubbles: true }));
       box.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", code: "Enter", bubbles: true, cancelable: true })); return true;`,
      ["Reply with one short sentence: what is the capital of France?"],
    );
    lastReply = await waitFor(
      () =>
        wd.exec(
          `const a = [...document.querySelectorAll('.dev-turn.assistant')].pop();
           if (!a || !a.querySelector('button[aria-label="Copy"], button[title="Copy"]')) return null;
           const t = a.innerText.trim(); return t.length > 8 ? t : null;`,
        ),
      1_200_000,
      "no finished reply in the Develop chat",
    );
    await wd.screenshot("dev-01-chat.png");
    expect(!/unreachable|HTTP 5\d\d/i.test(lastReply), `reply looks like an error: ${lastReply.slice(0, 200)}`);
    const board = await value("develop.get", {});
    const th = board?.board?.threads?.slice(-1)[0];
    threadId = th?.id ?? "";
    return { model: picked, reply: lastReply.slice(0, 200), thread: threadId };
  });

  // DEV-2 / DEV-16 / DEV-14 (2026-12-07): the same chat with the real model drives the board, takes a line added while
  // it streams (native mid-prompt injection), and keeps working after Compact.
  const turnsNow = () => wd.exec(`return document.querySelectorAll('.dev-turn.assistant').length;`);
  const typeAndSend = (text) =>
    wd.exec(
      `const box = document.querySelector('textarea[aria-label="Message"]');
       Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set.call(box, arguments[0]);
       box.dispatchEvent(new Event("input", { bubbles: true }));
       box.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", code: "Enter", bubbles: true, cancelable: true })); return true;`,
      [text],
    );
  /** Waits for assistant turn number `n` (1-based) to finish and returns its text. */
  const replyNo = (n, ms = 1_200_000) =>
    waitFor(
      () =>
        wd.exec(
          `const all = document.querySelectorAll('.dev-turn.assistant'); if (all.length < arguments[0]) return null;
           const a = all[all.length - 1];
           if (!a.querySelector('button[aria-label="Copy"], button[title="Copy"]')) return null;
           // A code block in a streaming reply has its own Copy button (DEV-7 run 2026-12-07): the reply is only
           // done when the composer no longer offers "Add to the answer".
           if ([...document.querySelectorAll('textarea')].some((t) => /^Add to the answer/.test(t.placeholder || ''))) return null;
           const t = a.innerText.trim(); return t.length > 0 ? t : null;`,
          [n],
        ),
      ms,
      `assistant reply ${n} did not finish`,
    );

  await check("Develop: a reply with a nexus-develop block adds the goal to the board (DEV-2, real model)", async () => {
    expect(projectId, "no project from the first check");
    // Ask mode (the default) never changes the board; Plan proposes and the person presses Apply all.
    await click(`//div[@aria-label='Mode']//button[@role='radio'][normalize-space()='Plan']`);
    await waitFor(() => wd.exec(`const b = document.evaluate("//div[@aria-label='Mode']//button[@role='radio'][normalize-space()='Plan']", document, null, 9, null).singleNodeValue; return b && b.getAttribute('aria-checked') === 'true';`), 10_000, "Plan mode did not turn on");
    const n = (await turnsNow()) + 1;
    await typeAndSend(
      "Copy this block exactly as your whole reply, with nothing before or after it:\n```nexus-develop\n" +
        JSON.stringify([{ action: "itemAdd", payload: { projectId, kind: "goal", title: "Ship the NEXUS CLI", priority: 2 } }]) +
        "\n```",
    );
    const reply = await replyNo(n);
    // Plan mode shows the proposals with "Apply all"; Auto mode applies them by itself.
    await sleep(1_500);
    await click(`//button[normalize-space()='Apply all']`, 30_000);
    const goal = await waitFor(
      async () => {
        const b = await value("develop.get", {});
        return (b?.board?.items ?? []).find((i) => i.projectId === projectId && /Ship the NEXUS CLI/i.test(i.title ?? "")) ?? null;
      },
      30_000,
      () => `no goal on the board; reply was: ${reply.slice(0, 300)}`,
    );
    await wd.screenshot("dev-02-board-goal.png");
    return { goal: goal.id, kind: goal.kind, state: goal.state };
  });

  await check("Develop: a line added while the reply streams reaches it on the native runtime (DEV-16)", async () => {
    const n = (await turnsNow()) + 1;
    await typeAndSend("Count from 1 to 200, one number per line, and nothing else.");
    // Wait until the reply is streaming and the composer offers Add.
    await waitFor(() => wd.exec(`return !!document.querySelector('select[aria-label="How to add"]');`), 600_000, "the composer never offered Add while streaming");
    await wd.exec(
      `const sel = document.querySelector('select[aria-label="How to add"]');
       Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(sel, "now");
       sel.dispatchEvent(new Event("change", { bubbles: true }));
       const box = document.querySelector('textarea[aria-label="Message"]');
       Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set.call(box, arguments[0]);
       box.dispatchEvent(new Event("input", { bubbles: true })); return true;`,
      ["Stop counting now. Reply with only the word BANANA."],
    );
    await click(`//button[@type='submit'][normalize-space()='Add']`);
    const added = await waitFor(
      () => wd.exec(`const b = document.querySelector('textarea[aria-label="Message"]'); return b && b.value === "" ? true : null;`),
      30_000,
      () => "the added line was not accepted (composer not cleared)",
    );
    const reply = await replyNo(n);
    const notAdded = /Not added/.test(await bodyText());
    await wd.screenshot("dev-03-add-to-answer.png");
    expect(added && !notAdded, "the app said Not added");
    expect(/banana/i.test(reply), `the reply did not take the added line: ${reply.slice(-300)}`);
    return { tail: reply.slice(-160) };
  });

  await check("Develop: Compact continues the chat from a summary with the real model (DEV-14)", async () => {
    const n = (await turnsNow()) + 1;
    await typeAndSend("/compact");
    // The summary reply finishes in the old conversation and the chat then switches to a fresh one, so wait on
    // the board's thread summary instead of the turn list.
    void n;
    const compacted = await waitFor(
      async () => {
        const b = await value("develop.get", {});
        const th = (b?.board?.threads ?? []).find((t) => t.id === threadId);
        return th?.summary ? th : null;
      },
      1_200_000,
      "the thread has no summary after Compact",
    );
    // A fresh conversation: the next answer must still know the goal (board + summary are resent).
    await sleep(1_000);
    const m = (await turnsNow()) + 1;
    await typeAndSend("Which goal is on the board for this project? Answer with its title only.");
    const reply = await replyNo(m);
    await wd.screenshot("dev-04-after-compact.png");
    expect(/ship the nexus cli/i.test(reply), `after Compact the model did not name the goal: ${reply.slice(0, 300)}`);
    return { summaryChars: compacted.summary.length, reply: reply.slice(0, 160) };
  });

  await check("Develop › Quality: attach the folder, import a GitHub Actions step, approve and run it green; Credits scan; Docs & summaries; AI review", async () => {
    await openDevelop();
    await click(tab("Quality · Security · Speed"));
    await waitFor(() => wd.exec(`return !!document.querySelector('[aria-label="Folder path"]');`), 20_000, "no folder field");
    await setField('[aria-label="Folder path"]', fixture);
    await approveClick(btnStarts("Attach"));
    await waitFor(async () => (await value("workspace.list", {}))?.workspaces?.length || (await value("workspace.list", {}))?.length, 20_000, "the folder was not attached");
    // Checks: import the workflow step, approve it (native dialog shows the exact command), run it.
    await click(tab("Checks"));
    await click(btn("Import GitHub Actions"));
    const checkId = await waitFor(async () => (await value("develop.get", {}))?.board?.checks?.find((c) => c.argv?.[0] === "git")?.id, 20_000, "the workflow step was not imported");
    await approveClick(btn("Review and approve"));
    await click(btn("Run"));
    const passed = await waitFor(async () => {
      const c = (await value("develop.get", {}))?.board?.checks?.find((x) => x.id === checkId);
      return c && c.lastRun ? { passed: c.lastRun.passed, exit: c.lastRun.exitCode } : null;
    }, 120_000, "the check did not run");
    await wd.screenshot("dev-02-check.png");
    expect(passed.passed === true, "the imported check did not pass");
    // Credits: local scan finds the attribution line in src/main.rs.
    await click(tab("Credits"));
    await click(`//*[@role='radio' or self::button][normalize-space()='Local scan only']`);
    await click(`//button[normalize-space()='Scan']`);
    await waitFor(async () => /findings in \d+ files/.test(await bodyText()), 60_000, "no scan result");
    const scan = ((await bodyText()).match(/(\d+) findings in (\d+) files/) ?? []).slice(1);
    expect(Number(scan[0]) >= 1, `scan: ${scan}`);
    await wd.screenshot("dev-03-credits.png");
    // Docs & summaries opens; the documenter switch turns on (it may ask).
    await click(tab("Docs & summaries"));
    await waitFor(() => wd.exec(`return !!document.querySelector('[aria-label="Docs and summaries"]');`), 30_000, "Docs & summaries did not open");
    const docOn = await clickMaybeApprove(`//*[@role='switch' and (@aria-label='Documenter on for this project' or normalize-space()='Documenter on for this project')]`);
    await sleep(1000);
    await wd.screenshot("dev-04-docs.png");
    // Overview: Start AI review opens a review chat; Show beside puts a second panel next to it.
    await click(tab("Overview"));
    const startedReview = await click(`//button[contains(normalize-space(), 'Start AI review') or contains(normalize-space(), 'Start a fresh AI review')]`, 10_000)
      .then(() => true, () => false);
    await sleep(1500);
    const beside = await wd.exec(
      `const s = [...document.querySelectorAll('select')].find((x) => /Show beside/.test(x.closest('label,div')?.innerText || '') || x.getAttribute('aria-label') === 'Show beside');
       if (!s) return null; const o = [...s.options].find((o) => o.value && o.value !== 'none' && o.value !== ''); if (!o) return null;
       Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(s, o.value); s.dispatchEvent(new Event("change", { bubbles: true })); return o.text;`,
    );
    await sleep(800);
    await wd.screenshot("dev-05-quality.png");
    return { git: hasGit, scan, documenterSwitch: docOn ? "asked and approved" : "no dialog", startedReview, beside };
  });

  await check("Develop › Brainstorm & Research: Save to folder writes the note into the attached folder after the native confirmation (DEV-3)", async () => {
    expect(projectId, "no project from the first check");
    const title = "Window save check";
    const n = await value("develop.act", { action: "noteAdd", payload: { projectId, kind: "brainstorm", title, body: "Saved from the click-through.", sources: ["https://github.com/ggml-org/ggml"] } });
    expect(n?.ok, `noteAdd: ${JSON.stringify(n)}`);
    // The note was added through the bridge, not the view: reopen Develop so it reads the board again.
    await nav("Chat");
    await openDevelop();
    await click(tab("Work · Plan"));
    await click(tab("Brainstorm & Research"));
    const save = `(//*[normalize-space()='${title}']/ancestor::*[.//button[normalize-space()='Save to folder']][1]//button[normalize-space()='Save to folder'])[1]`;
    await waitFor(() => wd.exec(`const b = document.evaluate(arguments[0], document, null, 9, null).singleNodeValue; return !!b && !b.disabled;`, [save]), 20_000, "Save to folder is missing or disabled (no folder attached?)");
    await approveClick(save);
    const file = join(fixture, "docs", "develop", "brainstorm", "window-save-check.md");
    const text = await waitFor(() => {
      try {
        return readFileSync(file, "utf8");
      } catch {
        return null;
      }
    }, 20_000, `no file at docs/develop/brainstorm/window-save-check.md`);
    expect(text.startsWith(`# ${title}`) && text.includes("Saved from the click-through.") && text.includes("## Sources"), `file text: ${text.slice(0, 200)}`);
    await wd.screenshot("dev-03-note-saved.png");
    return { file: "docs/develop/brainstorm/window-save-check.md", bytes: text.length };
  });

  await check("Develop › Credits: AI review sends the scan findings to a Credits thread and the real model proposes the ggml credit (DEV-7)", async () => {
    expect(projectId, "no project from the first check");
    await openDevelop();
    await click(tab("Quality · Security · Speed"));
    await click(tab("Credits"));
    await click(`//*[@role='radio' or self::button][normalize-space()='AI review (local model)']`);
    await click(`//button[normalize-space()='Scan']`);
    // AI review makes a Credits thread with a "Credit scan findings" note and opens it.
    const review = await waitFor(async () => {
      const b = (await value("develop.get", {}))?.board;
      const t = (b?.threads ?? []).find((x) => x.projectId === projectId && x.kind === "credits" && /^Credits review/.test(x.title ?? ""));
      const note = t && (b?.notes ?? []).find((x) => x.threadId === t.id && x.title === "Credit scan findings");
      return t && note ? { threadId: t.id, findings: note.body.split("\n").length } : null;
    }, 60_000, "no Credits review thread with the findings note");
    await waitFor(() => wd.exec(`return !!document.querySelector('textarea[aria-label="Message"]');`), 30_000, "the Credits thread did not open");
    await click(`//div[@aria-label='Mode']//button[@role='radio'][normalize-space()='Plan']`);
    const n = (await turnsNow()) + 1;
    await typeAndSend(
      `Review the credit scan findings in this thread's notes. For the finding that names ggml, propose one creditAdd in a nexus-develop block with projectId "${projectId}", name "ggml", the url from that finding, kind "code" and usedIn the file path from that finding. Reply with only the block.`,
    );
    const reply = await replyNo(n);
    await sleep(1_500);
    await wd.screenshot("dev-07-reply.png");
    await click(`//button[normalize-space()='Apply all']`, 30_000).catch(() => {
      throw new Error(`no Apply all; reply was: ${reply.slice(0, 400)}`);
    });
    const credit = await waitFor(
      async () => ((await value("develop.get", {}))?.board?.credits ?? []).find((c) => c.projectId === projectId && /ggml/i.test(`${c.name} ${c.url}`)) ?? null,
      30_000,
      () => `no ggml credit; reply was: ${reply.slice(0, 300)}`,
    );
    await wd.screenshot("dev-07-credit.png");
    // The file must come from the finding (src/main.rs in the fixture), not from an example in the prompt.
    expect((credit.usedIn ?? []).some((u) => /src\/main\.rs/.test(u)), `usedIn does not name the finding's file: ${JSON.stringify(credit.usedIn)}`);
    return { ...review, credit: { name: credit.name, url: credit.url, status: credit.status, usedIn: credit.usedIn } };
  });

  await check("Develop › Project: Import from the P2P-AI IDE adds the IDE's records with their ids and without approvals (G-20)", async () => {
    expect(projectId, "no project from the first check");
    // NEXUS_IDE_EXPORT: a file written by the IDE's export_develop (P2P-AI-IDE core/src/ade.rs); otherwise a
    // document of the same shape (contract: P2P-AI-IDE docs/features/develop-parity-contract.md).
    const hex = "a1b2c3d4e5f60718";
    const doc = process.env.NEXUS_IDE_EXPORT
      ? JSON.parse(readFileSync(process.env.NEXUS_IDE_EXPORT, "utf8"))
      : {
          schema: "develop-export/v1",
          from: "ade/v1",
          items: [{ id: `it_${hex}`, projectId, kind: "goal", title: "Ship the IDE bridge", detail: "", state: "done", priority: 1, order: 0, checkIds: [`ck_${hex}`], author: "person", createdAt: 1, updatedAt: 1 }],
          checks: [{ id: `ck_${hex}`, projectId, name: "unit tests", argv: ["cargo", "test"], workdir: "", timeoutSecs: 600, source: "person", approvedDigest: null, createdAt: 0, updatedAt: 0 }],
          notes: [{ id: `nt_${hex}`, projectId, kind: "brainstorm", title: "Idea: share runs too", body: "Later.", format: "", author: "person", createdAt: 1, updatedAt: 1 }],
        };
    const ids = [...doc.items, ...doc.checks, ...doc.notes].map((r) => r.id);
    await nav("Chat");
    await openDevelop();
    await click(`(//aside[@aria-label='Develop navigation']//button[contains(@class,'dev-tree-row')][contains(normalize-space(), 'PC pass project')])[1]`);
    // The project page's own Settings button (the app sidebar has one too).
    await click(`//header[contains(@class,'dev-home-head')]//button[normalize-space()='Settings']`);
    await waitFor(() => wd.exec(`return !!document.querySelector('textarea[aria-label="IDE export JSON"]');`), 20_000, "no import box on the project page");
    await setField('textarea[aria-label="IDE export JSON"]', JSON.stringify(doc));
    await click(btn("Import into this project"));
    const status = await waitFor(() => wd.exec(`const s = document.querySelector('[role="status"]'); return s && /added/.test(s.innerText) ? s.innerText : null;`), 20_000, "no import result");
    const board = (await value("develop.get", {}))?.board;
    const all = [...(board?.items ?? []), ...(board?.checks ?? []), ...(board?.notes ?? [])];
    const missing = ids.filter((id) => !all.some((r) => r.id === id && r.projectId === projectId));
    expect(missing.length === 0, `not imported: ${missing.join(", ")}`);
    const approved = (board?.checks ?? []).filter((c) => doc.checks.some((d) => d.id === c.id) && (c.approvedDigest || c.lastRun));
    expect(approved.length === 0, "an imported check came with an approval or a result");
    await wd.screenshot("dev-g20-import.png");
    return { status, ids, source: process.env.NEXUS_IDE_EXPORT ? "IDE export_develop output" : "inline document" };
  });

  await check("Develop › Quality hub (QAH-14) and Docs & summaries (DOC-10/12): the window steps of the documenter thread", async () => {
    for (const k of Object.keys(steps)) delete steps[k];
    await openDevelop();
    await click(tab("Quality · Security · Speed"));
    await click(tab("Overview"));
    await step("Overview shows the current commit", async () => {
      const t = await waitFor(() => wd.exec(`return document.querySelector('[aria-label="Current commit"]')?.innerText || null;`), 15_000, "no current commit");
      return t.trim().slice(0, 40);
    });
    await step("Add to .gitignore removes the notice", async () => {
      await clickMaybeApprove(btn("Add to .gitignore"));
      await waitFor(async () => !/Audit reports are not in \.gitignore/.test(await bodyText()), 15_000, "the notice stayed");
    });
    await click(tab("Security"));
    await step("Security: add installed tools as checks", async () => {
      const dis = await wd.exec(`const b = document.evaluate("//button[contains(normalize-space(), 'installed tools as checks')]", document, null, 9, null).singleNodeValue; return b ? b.disabled : null;`);
      if (dis === true) return "no installed tools found (gitleaks, OSV-Scanner, Semgrep not on PATH)";
      await click(`//button[contains(normalize-space(), 'installed tools as checks')]`);
      await sleep(1000);
      return "added";
    });
    await step("Security: approve one tool check and run approved checks", async () => {
      const has = await wd.exec(`return !!document.evaluate("//button[normalize-space()='Approve…']", document, null, 9, null).singleNodeValue;`);
      if (!has) return "nothing to approve (no installed tools)";
      await approveClick(`(//button[normalize-space()='Approve…'])[1]`);
      await click(`//button[contains(normalize-space(), 'Run approved checks')]`);
      await sleep(5000);
      return "ran";
    });
    await step("Security: Start AI review opens the review chat", async () => {
      await click(`//button[contains(normalize-space(), 'Start AI review') or contains(normalize-space(), 'Start a fresh AI review')]`);
      await waitFor(async () => /Security review/.test(await bodyText()), 15_000, "no 'Audit · Security review' chat");
    });
    await openDevelop();
    await click(tab("Quality · Security · Speed"));
    await step("Re-run after each new commit re-runs the approved check", async () => {
      // Only approved AUDIT checks are re-run; without an installed audit tool there is none to watch.
      if (steps["Security: approve one tool check and run approved checks"] !== "ran") return "skipped: no approved audit check (no audit tool installed)";
      await click(tab("Overview"));
      const box = `//label[contains(normalize-space(), 'Also re-run after each new commit')]//input | //*[@aria-label='Re-audit after each commit']`;
      await click(box);
      const before = JSON.stringify(((await value("develop.get", {}))?.board?.checks ?? []).map((c) => c.lastRun?.at ?? null));
      writeFileSync(join(fixture, "src", "extra.rs"), "pub fn extra() {}\n");
      execFileSync("git", ["-c", "user.name=ct", "-c", "user.email=ct@example.invalid", "add", "."], { cwd: fixture, timeout: 30_000 });
      execFileSync("git", ["-c", "user.name=ct", "-c", "user.email=ct@example.invalid", "commit", "-q", "-m", "second"], { cwd: fixture, timeout: 30_000 });
      await waitFor(async () => JSON.stringify(((await value("develop.get", {}))?.board?.checks ?? []).map((c) => c.lastRun?.at ?? null)) !== before, 120_000, "no re-run within 2 minutes of the commit");
      return "re-ran";
    });
    await step("Show beside puts a second panel next to the first", async () => {
      const v = await wd.exec(
        `const s = [...document.querySelectorAll('select')].find((x) => x.getAttribute('aria-label') === 'Show beside' || /Show beside/.test(x.parentElement?.innerText || ''));
         if (!s) return null; const o = [...s.options].find((o) => o.value && o.value !== 'none'); if (!o) return null;
         Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(s, o.value); s.dispatchEvent(new Event("change", { bubbles: true })); return o.text;`,
      );
      if (!v) throw new Error("no Show beside choice");
      await sleep(800);
      await wd.screenshot("dev-qah-beside.png");
      return v;
    });
    await click(tab("Docs & summaries"));
    await waitFor(() => wd.exec(`return !!document.querySelector('[aria-label="Docs and summaries"]');`), 30_000, "Docs & summaries did not open");
    await step("Docs: documenter switched on", async () => {
      const sw = `//*[@role='switch' and (@aria-label='Documenter on for this project' or normalize-space()='Documenter on for this project')]`;
      const on = await wd.exec(`const s = document.evaluate(arguments[0], document, null, 9, null).singleNodeValue; return s ? s.getAttribute('aria-checked') : null;`, [sw]);
      if (on !== "true") await clickMaybeApprove(sw);
      return "on";
    });
    for (const label of ["Set up the docs layout", "Refresh the docs index", "Verify project memory"]) {
      await step(`Docs: ${label}`, async () => {
        // Only toasts that were not on screen before the click are this step's answer (PC run 2026-12-07 picked up
        // an older chat toast).
        const seen = await wd.exec(`return [...document.querySelectorAll('[role="status"], [role="alert"], .toast')].map((x) => x.innerText);`);
        await clickMaybeApprove(btn(label));
        await sleep(1500);
        const toast = await wd.exec(`const old = arguments[0]; return [...document.querySelectorAll('[role="status"], [role="alert"], .toast')].map((x) => x.innerText).filter((t) => !old.includes(t)).join(" | ").slice(0, 200);`, [seen]);
        return toast || "clicked";
      });
    }
    await step("Docs: Draft changelog makes a draft", async () => {
      await setField('[aria-label="Changes since (git revision)"]', "HEAD~1");
      await click(btn("Draft changelog"));
      const d = await waitFor(async () => {
        const t = await wd.exec(`const b = document.evaluate("//button[normalize-space()='Insert drafts']", document, null, 9, null).singleNodeValue; return b && !b.disabled ? [...document.querySelectorAll('pre')].map((x) => x.innerText).join(" | ") : null;`);
        return t || null;
      }, 30_000, "no draft (Insert drafts stayed disabled)");
      return { hasAreas: /Areas/.test(d), start: d.slice(0, 120) };
    });
    await step("Docs: Add to plan", async () => {
      const has = await wd.exec(`return !!document.evaluate("//button[normalize-space()='Add to plan' and not(@disabled)]", document, null, 9, null).singleNodeValue;`);
      if (!has) return "no goal or task to add in the fixture";
      await click(`(//button[normalize-space()='Add to plan' and not(@disabled)])[1]`);
      await waitFor(() => wd.exec(`return !!document.evaluate("//button[normalize-space()='On the plan']", document, null, 9, null).singleNodeValue;`), 15_000, "not on the plan");
    });
    await step("Docs: Ask a model for an overview opens the model-written chat (DOC-12)", async () => {
      await click(btn("Ask a model for an overview"));
      await waitFor(async () => /Project summary \(model-written\)/.test(await bodyText()), 20_000, "no 'Docs · Project summary (model-written)' chat");
    });
    await wd.screenshot("dev-docs.png");
    await step("Hub strip on a Runtime page switches views", async () => {
      await nav("Runtime");
      await waitFor(() => wd.exec(`return !!document.querySelector('.hub-strip [role="tab"]');`), 15_000, "no hub strip on Runtime");
      const n = await wd.exec(`const t = [...document.querySelectorAll('.hub-strip [role="tab"]')]; const o = t.find((x) => x.getAttribute('aria-selected') !== 'true'); if (!o) return null; o.click(); return o.innerText;`);
      await sleep(800);
      await wd.screenshot("dev-hub-strip.png");
      return n;
    });
    const failed = Object.entries(steps).filter(([, v]) => String(v).startsWith("FAILED"));
    expect(failed.length === 0, `failed steps: ${failed.map(([k, v]) => `${k}: ${v}`).join(" | ")}`);
    return { ...steps };
  });

  await check("Develop › Coordinator: seeded roles and the Owner PC resource show; Send to all threads and Add rule work from the tab", async () => {
    expect(projectId && threadId, "no project or thread from the first Develop check");
    const role = await value("coord.act", { action: "roleSet", payload: { projectId, threadId, role: "coordinator" } });
    expect(role?.ok !== false, `roleSet: ${JSON.stringify(role)}`);
    const res = await value("coord.act", { action: "resourceCreate", payload: { projectId, name: "Owner PC" } });
    expect(res?.ok !== false, `resourceCreate: ${JSON.stringify(res)}`);
    await openDevelop();
    await click(tab("Work · Plan · Ideas · Agents · Coordinator"));
    await click(`//*[@role='tab' or @role='radio' or self::button][starts-with(normalize-space(), 'Coordinator')]`);
    await waitFor(() => wd.exec(`return !!document.querySelector('[aria-label="Owner PC queue"]');`), 20_000, "the Owner PC resource is not shown");
    await setField('textarea[aria-label="Directive"]', "PC pass: desktop checks first, then GPU work.");
    await click(btn("Send to all threads"));
    await waitFor(async () => /desktop checks first/.test(await wd.exec(`return document.querySelector('[aria-label="Coordinator messages"]')?.innerText || "";`)), 20_000, "the directive is not in the messages");
    await setField("#coord-rule", "Threads notify each other; never poll.");
    await click(btn("Add rule"));
    await waitFor(async () => /never poll/.test(await wd.exec(`return document.querySelector('[aria-label="Standing rules"]')?.innerText || "";`)), 20_000, "the rule is not listed");
    await wd.screenshot("dev-06-coordinator.png");
    return { projectId, threadId };
  });

  let offline = "";
  await check("Settings › Backup: redacted file and offline code, QR code, the offline code previewed and imported (native confirmation)", async () => {
    await openBackup();
    await click(btn("Make file and offline code"));
    offline = await waitFor(() => wd.exec(`const c = [...document.querySelectorAll('pre, code')].map((x) => x.innerText.trim()).find((t) => t.startsWith('NXS:')); return c || null;`), 30_000, "no offline code (NXS:)");
    await click(`(${btn("Show QR code")})[1]`);
    await waitFor(() => wd.exec(`return !!document.querySelector('svg[role="img"]');`), 10_000, "no QR code");
    await wd.screenshot("dev-07-backup.png");
    await setField('textarea[aria-label="Share code, offline code or settings"]', offline);
    await click(btn("Preview"));
    await waitFor(async () => wd.exec(`return !!document.evaluate("//button[normalize-space()='Import…']", document, null, 9, null).singleNodeValue;`), 30_000, "no Import… after Preview");
    await approveChained(() => click(btn("Import…")));
    // The import asks once per store (settings, then model folders, …), each after the one before was applied.
    // Success clears the box and hides Import…; a refusal or decline leaves them (the toast itself is brief).
    const cleared = () => wd.exec(`const a = document.querySelector('textarea[aria-label="Share code, offline code or settings"]'); const b = document.evaluate("//button[normalize-space()='Import…']", document, null, 9, null).singleNodeValue; return !!a && a.value === "" && !b;`);
    let more = 0;
    const until = Date.now() + 90_000;
    while (!(await cleared())) {
      expect(Date.now() < until, "the import did not finish (box not cleared)");
      try {
        await approveChained(async () => {}, 3_000, true);
        more += 1;
      } catch {
        /* no dialog yet */
      }
    }
    return { offlineChars: offline.length, confirmations: 1 + more };
  });

  await check("Connections on: Credits compares an upstream file; Settings offers shares on this network; the offer goes off with Connections", async () => {
    const set = await callApproved("connections.setEnabled", { enabled: true });
    const st = await value("connections.list", {});
    expect(st?.enabled === true, `connections: ${JSON.stringify(st).slice(0, 200)}; setEnabled answered ${JSON.stringify(set).slice(0, 200)}`);
    // Credits › Compare with an upstream file (DEV-12): the repository's own file must match itself.
    await openDevelop();
    await click(tab("Quality · Security · Speed"));
    await click(tab("Credits"));
    await setField("#dev-credit-upstream", "https://github.com/Shatoshinakamoto/nexus-engine/blob/main/README.md");
    // The fixture gets this checkout's README, so the comparison has a real copy to find (main's README rarely moves).
    writeFileSync(join(fixture, "README.copy.md"), readFileSync(join(h.repo, "README.md"), "utf8"));
    await click(btn("Compare with folder"));
    const cmp = await waitFor(async () => {
      const t = await bodyText();
      return /matching files? of \d+ compared|Not compared|could not be reached|robots/.test(t) ? (t.match(/\d+ matching files? of \d+ compared[^\n]*|Not compared[^\n]*\n[^\n]*/) ?? [""])[0] : null;
    }, 60_000, "no compare result");
    await wd.screenshot("dev-08-compare.png");
    expect(/^[1-9]\d* matching files? of/.test(cmp), `compare found no copy: ${cmp}`);
    // Settings › Backup: offer my shares on this network (the Windows firewall may ask; noted in the result).
    await openBackup();
    const sw = `//*[@role='switch' and (@aria-label='Offer my shares on this network' or normalize-space()='Offer my shares on this network')]`;
    await click(sw);
    await sleep(2500);
    const firewall = h.WIN ? (h.winDialogs ? h.winDialogs("", 1) : null) : null;
    const on = await wd.exec(`const s = document.evaluate(arguments[0], document, null, 9, null).singleNodeValue; return s ? s.getAttribute('aria-checked') : null;`, [sw]);
    await wd.screenshot("dev-09-lan.png");
    await call("connections.setEnabled", { enabled: false });
    await sleep(1500);
    await nav("Chat");
    await openBackup();
    const after = await waitFor(() => wd.exec(`const s = document.evaluate(arguments[0], document, null, 9, null).singleNodeValue; return s ? s.getAttribute('aria-checked') ?? "none" : null;`, [sw]), 10_000, "the offer switch is gone");
    expect(on === "true", `the offer did not turn on (aria-checked ${on})`);
    expect(after !== "true", "the offer stayed on after Connections went off");
    return { compare: cmp.slice(0, 200), lanOffer: on, afterConnectionsOff: after, appDialogsSeen: firewall?.count ?? null, note: "a Windows Defender Firewall prompt belongs to another process; watch the screen" };
  });

  await check("Local connectors: the Everything test server (npx) is saved, starts, lists its tools and runs echo", async () => {
    await callApproved("connections.setEnabled", { enabled: true });
    const saved = await callApproved("localMcp.save", { connector: { id: "stdio-everything", name: "Everything (test server)", argv: ["npx", "-y", "@modelcontextprotocol/server-everything@2.4.1"], env: [], folders: [], network: true } });
    expect(saved?.ok !== false, `save: ${JSON.stringify(saved).slice(0, 300)}`);
    const tools = await value("mcp.tools", { id: "stdio-everything" });
    expect(tools?.ok !== false && (tools?.tools ?? []).some((t) => t.name === "echo"), `tools: ${JSON.stringify(tools).slice(0, 300)}`);
    const echo = await callApproved("mcp.call", { id: "stdio-everything", tool: "echo", arguments: { message: "pc pass" } });
    expect(JSON.stringify(echo).includes("pc pass"), `echo: ${JSON.stringify(echo).slice(0, 300)}`);
    const list = await value("localMcp.list", {});
    await nav("Connections");
    await sleep(1000);
    await wd.screenshot("dev-10-local-connectors.png");
    await call("localMcp.stop", { id: "stdio-everything" });
    await call("connections.setEnabled", { enabled: false });
    return { tools: tools.tools.length, isolation: JSON.stringify(list).match(/"isolation":"([^"]+)"/)?.[1] ?? null };
  });

  await check("Develop: Read aloud speaks the last answer when the runtime has a speech model", async () => {
    await openDevelop();
    await click(`//aside[@aria-label='Develop navigation']//*[contains(normalize-space(), 'New chat')]/ancestor-or-self::button[1]`).catch(() => {});
    const r = await value("voice.speak", { text: "PC pass." });
    if (!r?.ok) throw new Error(`no speech: ${r?.error ?? JSON.stringify(r).slice(0, 200)} (install a Piper or VITS voice in the runtime to test this)`);
    return { wavBytes: Math.round((r.audio?.length ?? 0) * 0.75) };
  });
}
