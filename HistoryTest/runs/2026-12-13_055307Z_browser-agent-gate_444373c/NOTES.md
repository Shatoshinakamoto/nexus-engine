# Notes for 2026-12-13_055307Z_browser-agent-gate_444373c

## 2026-12-13 06:59 UTC

Result (2026-12-13 07:00Z). NTI-77 gate NOT met: pass 2 used 69 model calls against 73 in pass 1 (5.5% fewer; needs 30%), 6 of 10 passed in both passes, 5 steps replayed (careers 1, lamp-count 1, theme-blue 1, brass-sku 2). The test exits 101 because the gate assertion failed. Why so little: 40 of pass 1's 73 calls came from the four failed tasks (gift, cheapest-page2 and ship-abroad ran to the 12-step budget, careers answered 'not found'), and a failed run teaches no route; on the six passed tasks the calls went 33 -> 30. In every replayed task the first step from the start page, the reading step (extract) and the answer still needed the model. Pass 1 is also a second sample of the NTI-87 held-out gate: 6 of 10 again, the same tasks passing as in run 2026-12-13_051206Z (needs 8).
