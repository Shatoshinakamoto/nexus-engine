# Notes for 2026-12-08_050010Z_fourth-mode-caps_a6d9cf4

## 2026-12-08 05:10 UTC

Real failure (1 of 109 in nexus-runtime fourth_mode_cap_contracts): cap439 received 9 sealed events instead of 2 because the notify hub pumped telemetry that earlier tests in the same process had published before the device registered. Fixed in notify_push.rs: a new device only receives events published after it registers. No ids are counted from this run.
