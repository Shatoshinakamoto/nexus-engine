# Notes for 2026-12-13_021615Z_claude-ui_13df688

## 2026-12-13 02:18 UTC

One failure, not caused by NTI-38: axe [light] Workflows > Missions flagged color-contrast on .toast-desc. The toast fades in (keyframes rise, opacity 0 to 1 over 180 ms) and axe ran while it was still faint. The same build passed 239/239 in a trial run minutes before (not archived). The NTI-38 preview checks passed in both themes here. Fix: the smoke helper now waits for finite CSS animations (at most 1 s) before each axe scan (commit d319159b); re-run in the next claude-ui run.
