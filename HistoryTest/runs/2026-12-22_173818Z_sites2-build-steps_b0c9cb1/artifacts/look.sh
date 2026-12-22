#!/usr/bin/env bash
# Throwaway: list the windows of the trial's virtual display and take a picture of it. Usage: look.sh OUTFILE.png
set -euo pipefail
export DISPLAY="$(cat /tmp/s2steps/out4/display)" XAUTHORITY="$(cat /tmp/s2steps/out4/xauthority)"
xdotool search --onlyvisible --name '.*' 2>/dev/null | while read -r w; do printf '%s: %s %s\n' "$w" "$(xdotool getwindowname "$w")" "$(xdotool getwindowgeometry "$w" | tr '\n' ' ')"; done
import -window root "$1"
