# Notes for 2026-12-12_221856Z_command-risk_9ba4644

## 2026-12-12 22:20 UTC

The one failure (develop_channel_cli::channel_bot_adds_a_goal_only_when_allowed, BrokenPipe) is a race in that test's helper, not NTI-85: it failed 1 of 5 isolated re-runs at 9ba44646. Fixed in the next commit (a broken pipe on stdin is ignored, since commands like 'channel allow' never read it); 8/8 isolated re-runs then passed. cargo stopped at that target, so later targets did not run here; see the follow-up full run.
