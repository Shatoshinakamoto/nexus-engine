#!/usr/bin/env bash
# Throwaway: steps 3 and 4 of the desktop page, word for word, as the ordinary account "trial" in a virtual display.
# Usage: step34.sh OUTDIR   (started by root of this container; everything after `runuser` runs as "trial")
set -euo pipefail
out="$1"
work=/tmp/s2steps/work/nexus-engine
install -d -o trial -g trial "$out"
chown -R trial:trial /tmp/s2steps/work   # "run every command as yourself": the checkout belongs to that account
cat > "$out/steps.sh" <<'STEPS'
set -euo pipefail
cd "$WORK"
echo "== step 3"; python3 -I /tmp/s2steps/tools/timed.py npm --prefix claude-ui ci --ignore-scripts
echo "== step 4a"; python3 -I /tmp/s2steps/tools/timed.py npm --prefix claude-ui run build
cd claude-rust
echo "== step 4b"; date -u +%FT%TZ; exec python3 -I /tmp/s2steps/tools/timed.py cargo run --locked -p claude-rust
STEPS
# A clean environment, so nothing of this container's own settings helps or disturbs the trial. The libraries and
# packages were downloaded before (this container's connection is slow), so nothing is fetched here.
exec runuser -u trial -- env -i HOME=/home/[REDACTED:username] USER=trial LOGNAME=trial SHELL=/bin/bash LANG=C.UTF-8 \
  PATH=/home/[REDACTED:username]/.cargo/bin:/opt/node22/bin:/usr/local/bin:/usr/bin:/bin \
  XDG_RUNTIME_DIR="$out/run" OUT="$out" WORK="$work" CARGO_NET_OFFLINE=true npm_config_offline=true \
  bash -c '
    set -euo pipefail
    mkdir -p -m 700 "$XDG_RUNTIME_DIR"
    exec xvfb-run -a -s "-screen 0 1440x900x24" dbus-run-session -- bash -c "
      printf \"\n\" | gnome-keyring-daemon --unlock --components=secrets >/dev/null
      echo \"\$DISPLAY\" > \"\$OUT/display\"; echo \"\$XAUTHORITY\" > \"\$OUT/xauthority\"
      exec bash \"\$OUT/steps.sh\"
    "
  '
