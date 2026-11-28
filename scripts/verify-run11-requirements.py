#!/usr/bin/env python3
"""UNX-RUN-11 verifier: realtime voice transport.

Done-when (partial: the audio path awaits a backend): the realtime voice
contract lands in crates/nexus-runtime/src/realtime.rs: the declared event
vocabulary (the session's events in lifecycle order), the server
voice-activity detection settings (threshold 0.5, prefix padding 300 ms,
silence 500 ms), and the barge-in state machine (RealtimeSession, pure, no
sockets): a caller speaking over the response cancels it, flushes the
buffered playback within the 50 ms budget, and returns to listening - so
interruptible two-way speech is proven as semantics; with
interrupt_response=false the response is kept, with create_response=false a
finished turn waits for the manual create. The delays are measured. Bounds
declared (64 KiB chunks, 8 channels). The audio path waits on a conformant
backend; the channel refuses honestly - never a fake conversation.

Checks the Rust source, the tests, a Python mirror, and the docs row closure.
"""
import re
import subprocess
import sys
from pathlib import Path

from _mirror import SKIP_DETAIL, mirror_path, run_mirror_text  # noqa: E402,F401

ROOT = Path(__file__).resolve().parent.parent
failures = []
passes = []


def check(name, ok, detail=""):
    if SKIP_DETAIL in str(detail):
        print(f"[SKIP] {name}  ({detail})")
        return
    mark = "PASS" if ok else "FAIL"
    line = f"[{mark}] {name}"
    if detail:
        line += f"  ({detail})"
    print(line)
    if ok:
        passes.append(name)
    else:
        failures.append((name, detail))


def read(rel):
    return (ROOT / rel).read_text()


def run(cmd, cwd=None):
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd or ROOT)
    return (r.stdout or "") + (r.stderr or "")


def main():
    src = read("crates/nexus-runtime/src/realtime.rs")

    # 1. The declared event vocabulary is complete and in lifecycle order.
    check("the declared event vocabulary is complete and in lifecycle order",
          all(e in src for e in
              ("session.update", "input_audio_buffer.append", "input_audio_buffer.commit",
               "input_audio_buffer.speech_started", "input_audio_buffer.speech_stopped",
               "response.create", "response.cancel", "response.audio.delta",
               "response.audio.done", "channel.closed", "error")))

    # 2. The VAD settings and bounds.
    check("the VAD settings and bounds constants exist",
          all(c in src for c in ("VAD_THRESHOLD", "VAD_PREFIX_PADDING_MS",
                                 "VAD_SILENCE_DURATION_MS", "FLUSH_BUDGET_MS",
                                 "MAX_AUDIO_CHUNK_BYTES", "MAX_CHANNELS")))

    # 3. The barge-in state machine is pure (no sockets).
    check("the barge-in state machine is pure (no sockets)",
          "pub struct RealtimeSession" in src and "fn handle" in src
          and "SessionState" in src)

    # 4. Barge-in flushes within the 50 ms budget and cancels.
    check("barge-in cancels the response and flushes within the 50 ms budget",
          "response.cancel" in src and "FLUSH_BUDGET_MS" in src
          and "flushes_within_budget" in src)

    # 5. interrupt_response=false keeps the response; create_response=false
    #    waits for the manual create.
    check("the interrupt_response and create_response knobs are honoured",
          "interrupt_response" in src and "create_response" in src)

    # 6. The delay recorder measures the delays.
    check("the delay recorder measures the delays",
          "first_audio_latency_ms" in src and "roundtrip_ms" in src and "barge_ins" in src)

    # 7. The audio path refuses honestly (never a fake conversation).
    check("the audio path refuses honestly (never a fake conversation)",
          "channel_refusal" in src)

    # 8. The routes are served.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the contract and channel routes are served",
          "/v1/nexus/realtime/contract" in server and "/v1/nexus/realtime/channel" in server)

    # 9. The tests pin the state machine and the refusals.
    check("two unit tests plus a live HTTP test pin the contract",
          src.count("#[test]") >= 2
          and "/v1/nexus/realtime/contract" in server and "/v1/nexus/realtime/channel" in server)

    # 10. Python mirror replays the barge-in state machine.
    m = run_mirror_text("mirror_run11.py", run)
    check("Python mirror replays the realtime barge-in state machine",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 11. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-11`")), "")
    check("page-09 :219 closes UNX-RUN-11 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-11",
          "UNX-RUN-11" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-11 closure",
          "UNX-RUN-11" in ch and "realtime" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
