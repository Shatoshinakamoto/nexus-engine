import assert from "node:assert/strict";
import test from "node:test";
import { evaluateOpenLifeAction } from "../src/components/OpenLifeSafetyCard.tsx";

test("OpenLife safety card blocks <60s wake, CAPTCHA, spend cap, and kill switch", () => {
  assert.deepEqual(
    evaluateOpenLifeAction({
      state: "DISABLED_DEFAULT",
      wakeSecs: 30,
      dailyCapCents: 100,
      spentCents: 0,
      captchaQueue: [],
    }),
    { canEnable: false, nextState: "DISABLED_DEFAULT", reason: "wake_interval_below_60s_ccr5" },
  );

  assert.deepEqual(
    evaluateOpenLifeAction({
      state: "RUNNING",
      wakeSecs: 120,
      dailyCapCents: 100,
      spentCents: 0,
      captchaQueue: ["cap-1"],
    }),
    { canEnable: false, nextState: "PAUSED_NEEDS_HUMAN", reason: "captcha_requires_human" },
  );

  assert.deepEqual(
    evaluateOpenLifeAction({
      state: "PAUSED_KILL_SWITCH",
      wakeSecs: 300,
      dailyCapCents: 100,
      spentCents: 0,
      captchaQueue: [],
    }),
    { canEnable: false, nextState: "PAUSED_KILL_SWITCH", reason: "kill_switch_engaged" },
  );

  assert.deepEqual(
    evaluateOpenLifeAction({
      state: "DISABLED_DEFAULT",
      wakeSecs: 300,
      dailyCapCents: 100,
      spentCents: 100,
      captchaQueue: [],
    }),
    { canEnable: false, nextState: "PAUSED_SPEND_CAP", reason: "daily_spend_cap_reached" },
  );

  assert.deepEqual(
    evaluateOpenLifeAction({
      state: "DISABLED_DEFAULT",
      wakeSecs: 300,
      dailyCapCents: 100,
      spentCents: 0,
      captchaQueue: [],
    }),
    { canEnable: true, nextState: "RUNNING", reason: "ok" },
  );
});
