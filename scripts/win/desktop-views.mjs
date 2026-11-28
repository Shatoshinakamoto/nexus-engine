#!/usr/bin/env node
/**
 * File: scripts/win/desktop-views.mjs  (TEST TOOLING for workstream W7; never shipped)
 * Purpose: opens every view and tab of the installed app's real WebView2 window and checks what a screen reader is
 *          given: a heading, a name on every control, which choice is selected in a button group, keyboard reach,
 *          and that nothing raises a script error or a Content-Security-Policy violation.
 * Usage:   node scripts/win/desktop-views.mjs <port>   (app already running with a debugging port, setup finished)
 * Inputs / trust boundary: the loopback debugging port (see cdp.mjs). Output: PASS/FAIL lines and a summary; exit 1
 *          on any FAIL. It only clicks navigation entries and tabs, so it changes no setting.
 * Security: loopback only; no input is typed and no action button is pressed.
 * Dependencies: Node.js 22+ and ./cdp.mjs.
 */
import { connect } from "./cdp.mjs";

const port = Number(process.argv[2] || 9333);
const c = await connect(port);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failures = 0;
const check = (name, ok, detail = "") => {
  if (!ok) failures += 1;
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? `  (${detail})` : ""}`);
};
await c.send("Accessibility.enable");
await c.evaluate("window.__csp=[];document.addEventListener('securitypolicyviolation',e=>window.__csp.push(e.violatedDirective+' '+e.blockedURI));0");

/** Controls in the accessibility tree that a screen reader would announce without a name. */
async function unnamed() {
  const { nodes } = await c.send("Accessibility.getFullAXTree");
  const roles = new Set(["button", "textbox", "combobox", "checkbox", "switch", "link", "tab", "radio", "slider", "spinbutton", "searchbox"]);
  const bad = nodes.filter((n) => !n.ignored && roles.has(n.role?.value) && !String(n.name?.value ?? "").trim());
  return { total: nodes.filter((n) => !n.ignored && roles.has(n.role?.value)).length, bad: bad.map((n) => n.role.value) };
}

const views = await c.evaluate("[...document.querySelectorAll('nav[aria-label=Main] button')].map(b=>b.innerText.split('\\n')[0].trim()).filter(t=>t&&t!=='Collapse'&&!/proxy$|^(LOW|MEDIUM|HIGH|ULTRA)$/i.test(t))");
console.log(`views: ${views.join(", ")}`);
await c.send("Page.enable");
/** A view that blanks the whole window is a failure; reload so the remaining views are still tested. */
async function recover(where) {
  if (await c.evaluate("document.querySelector('#root').childElementCount > 0")) return false;
  check(`${where}: the window did not go blank`, false, "the whole interface unmounted");
  await c.send("Page.reload");
  await sleep(4000);
  await c.evaluate("window.__csp=[];0");
  return true;
}
for (const view of views) {
  await c.evaluate(`[...document.querySelectorAll('nav[aria-label=Main] button')].find(b=>b.innerText.split('\\n')[0].trim()===${JSON.stringify(view)}).click()`);
  await sleep(1800);
  const h1 = await c.evaluate("[...document.querySelectorAll('h1')].map(h=>h.innerText.trim()).join('|')");
  check(`${view}: has a level-1 heading`, h1.length > 0, h1);
  const tabs = await c.evaluate("[...document.querySelectorAll('main [role=tab]')].map(t=>t.innerText.trim())");
  for (const [i, tab] of [null, ...tabs].entries()) {
    if (tab !== null) {
      await c.evaluate(`document.querySelectorAll('main [role=tab]')[${i - 1}]?.click()`);
      await sleep(900);
    }
    const where = tab === null ? view : `${view} > ${tab}`;
    if (await recover(where)) break;
    const a = await unnamed();
    check(`${where}: every control has a name`, a.bad.length === 0, `${a.total} controls${a.bad.length ? `, unnamed: ${a.bad.join(",")}` : ""}`);
    // A group of buttons that picks one value must expose which one is picked (WCAG 4.1.2).
    const silent = await c.evaluate("[...document.querySelectorAll('main .btn.primary.sm')].filter(b=>{const g=b.parentElement;const s=[...g.querySelectorAll(':scope>.btn.sm')];return s.length>2&&s.some(x=>x.classList.contains('ghost'))&&!s.some(x=>x.hasAttribute('aria-pressed')||x.hasAttribute('aria-checked')||x.hasAttribute('aria-current'))}).map(b=>[...b.parentElement.querySelectorAll(':scope>.btn.sm')].map(x=>x.innerText.trim()).join('/'))");
    if (silent.length) check(`${where}: selected choice is exposed`, false, silent.join("; "));
    const text = await c.evaluate("(document.querySelector('main')?.innerText||'').trim().length");
    check(`${where}: shows content`, text > 20, `${text} characters`);
  }
}

// Keyboard only: Tab from the top must keep moving and reach named controls.
await c.evaluate("[...document.querySelectorAll('nav[aria-label=Main] button')][0].click(); document.activeElement.blur(); 0");
await sleep(1500);
const seen = [];
for (let i = 0; i < 40; i += 1) {
  for (const type of ["keyDown", "keyUp"]) await c.send("Input.dispatchKeyEvent", { type, key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
  seen.push(await c.evaluate("(e=>e===document.body?'':(e.getAttribute('aria-label')||e.innerText||e.getAttribute('title')||e.tagName).split('\\n')[0].trim())(document.activeElement)"));
}
check("keyboard Tab reaches at least 15 different controls", new Set(seen.filter(Boolean)).size >= 15, seen.slice(0, 12).join(" > "));

const csp = await c.evaluate("window.__csp");
check("no Content-Security-Policy violation", csp.length === 0, csp.slice(0, 3).join("; "));
const errors = c.events.filter((e) => (e.method === "Runtime.exceptionThrown") || (e.method === "Log.entryAdded" && e.params.entry.level === "error") || (e.method === "Runtime.consoleAPICalled" && e.params.type === "error"));
check("no script or console error", errors.length === 0, JSON.stringify(errors.slice(0, 3)).slice(0, 400));
console.log(`failed: ${failures}`);
c.close();
process.exit(failures ? 1 : 0);
