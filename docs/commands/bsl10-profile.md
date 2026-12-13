# `scripts/research/bsl10_profile.py` - build an expert profile from routing traces (BSL-10)

**Purpose.** Ranks each MoE layer's experts by how often they were routed in one or more routing traces (written by
`nexus-runtime` with `NEXUS_EXPERT_TRACE=<new file>`) and writes a `nexus-expert-profile-v1` JSON file.
`NEXUS_EXPERT_PROFILE=<file>` then fills the BSL-9 expert tier with those experts at load, so the first tokens find
them in place. Part of the [Basalt plan](../roadmap/BASALT-OPTIMIZATIONS-PLAN.md) rows BSL-9/10; feature page
[expert tier](../features/expert-tier.md). The profile idea follows Basalt (MIT, Jesús Gulfo).
**Privileges:** normal user. **Dependencies:** Python 3 standard library only.

**Synopsis.**

```
python3 -I scripts/research/bsl10_profile.py --out NEW_FILE TRACE [TRACE ...]
```

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--out` | path | required | must not exist | Profile file to create (exclusive create, mode 0600) |
| `TRACE` | path(s) | required | routing trace files | Lines `layer e1 e2 ...`; malformed lines are skipped |

**Output.** One JSON line on stdout: `{"out": ..., "routing_steps": N, "layers": N}`. The profile:
`{"format": "nexus-expert-profile-v1", "source": "nexus-expert-trace", "tokens": N, "layers": {"0": [most routed, ...]}}`.

**Exit codes.** 0 success; 2 bad arguments; 1 with a Python error when the output exists or a trace cannot be read.

**Security.** Each trace is read up to 2 GiB / 50 M lines; only digit tokens are parsed; layers above 4,095 and ids
above 65,535 are skipped (CWE-400, CWE-20). The output is never overwritten and a planted symlink is refused
(`O_EXCL`, CWE-73/CWE-59). No network, no subprocess. The runtime checks the profile again on load (schema, size cap
4 MiB, ids range-checked).

**Examples.**

```bash
# Basic: one trace.
NEXUS_EXPERT_TRACE=/tmp/t1.txt nexus-runtime run model.gguf --prompt "Write a parser" --chat --max-tokens 300
python3 -I scripts/research/bsl10_profile.py --out /tmp/profile.json /tmp/t1.txt

# Common: several sessions merged.
python3 -I scripts/research/bsl10_profile.py --out /tmp/profile.json /tmp/t1.txt /tmp/t2.txt /tmp/t3.txt

# Advanced: compare the profile's effect offline on a held-out trace.
cargo run --release -p nexus-runtime --example bsl9_tier_replay -- \
  --trace /tmp/t4.txt --profile-trace /tmp/t1.txt --slots 6,12,24
```
