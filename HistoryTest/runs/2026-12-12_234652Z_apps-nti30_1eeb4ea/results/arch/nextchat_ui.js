// NTI-30 smoke: drive the NextChat UI in headless Chromium against NEXUS (loopback only).
const { chromium } = require('playwright');
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 1280, height: 800 } });
  await p.goto('http://127.0.0.1:13300/', { waitUntil: 'networkidle' });
  await p.waitForTimeout(3000);
  await p.reload({ waitUntil: 'networkidle' });
  const box = p.locator('textarea').first();
  await box.waitFor({ timeout: 30000 });
  await box.fill('Reply with exactly one word: ready');
  await box.press('Enter');
  let text = '';
  for (let i = 0; i < 60; i++) {
    await p.waitForTimeout(2000);
    const msgs = await p.locator('[class*="chat-message-item"]').allInnerTexts();
    text = msgs.join('\n---\n');
    if (/ready/i.test(msgs[msgs.length - 1] || '') && msgs.length >= 2) break;
  }
  await p.screenshot({ path: '/tmp/nti30/arch/nextchat-ui.png' });
  console.log(JSON.stringify({ messages: text.slice(-500) }));
  await b.close();
})();
