# Measuring on a PC: cells that can be compared (`LTX-X4`)

For everyone who writes steps for a timed run on the owner's Windows PC, or on any computer that is also used for other work.
The aim: two numbers that are compared were measured under the same conditions, and a reader can see which conditions those
were. The idea of fixed measuring cells comes from LTX Desktop by Lightricks (Apache-2.0); this text and its rules are our own.

## 1. What a cell is

One cell is one fixed combination: **program and commit, model file, settings, size of the job, cold or warm**. Every cell runs
in its own process and is repeated. A comparison changes one thing between two cells. When two things differ, the result says
which two and claims nothing about either.

## 2. Before the first cell

| Condition | Why | Check (PowerShell, no administrator rights, changes nothing) |
|---|---|---|
| Mains power | on battery the processor is slowed | `Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SystemInformation]::PowerStatus.PowerLineStatus` says `Online` |
| The same power plan as last time | "Balanced" and "High performance" differ | `powercfg /getactivescheme`; write it down, do not change it |
| No sleep in the middle | a run that slept has a wrong total and lost caches | read the sleep time in Settings › System › Power. When it is shorter than the run, **ask the owner**; a script does not change power settings |
| Nothing else busy | a second program moves times by more than most changes do | the busiest programs over 5 seconds, see below |
| Memory | a job that swaps measures the disk | `[math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB, 1)` is the free memory in GiB |
| Free disk | the runtime refuses work under its floor of 10 to 17 GiB | `Get-PSDrive A` |

```powershell
# Processor seconds used by each program during 5 seconds. Names only, so nothing private reaches a log.
$a = Get-Process | Select-Object Id, ProcessName, CPU
Start-Sleep 5
$b = Get-Process | Group-Object Id -AsHashTable
$a | Where-Object { $b[$_.Id] } |
  Select-Object ProcessName, @{ n = 'Seconds'; e = { [math]::Round($b[$_.Id][0].CPU - $_.CPU, 1) } } |
  Sort-Object Seconds -Descending | Select-Object -First 5
```

These commands use only documented Windows tools. They have not been run on the owner's PC yet; the first thread that uses them
notes the result here.

**The graphics card draws the screen.** No cell uses it without the owner's yes; see the
[GPU safety rules](../security/gpu-safety-rules.md).

## 3. Cold and warm

Windows keeps files in memory after the first read, so the first run after a restart reads the disk and the second does not.
Both numbers are useful, and they are never mixed.

* **Warm** (the usual cell): run the job once without counting it, then count.
* **Cold**: the first run after a restart. Without a restart there is no reliable cold run for a normal user, because emptying the
  file cache needs administrator rights. Say "first run, cache state unknown" then.
* Copying a file just before a run makes it warm.
* The start of a program that was just built also includes the virus scanner's first look at it. The uncounted first run takes
  care of that.

## 4. Order and repeats

* **Alternate** the two sides (A, B, A, B), so that a slow minute does not hit one side only. Never all of A and then all of B.
* At least **2 rounds** for a difference above 1.5 times, **5 rounds** below that. A difference smaller than the spread between
  two rounds of the same cell is "no difference seen".
* Give every value, or the median with the smallest and the largest. A single best run is not a result.
* No builds, tests or downloads beside a timed cell. Checks that are not timed may run beside light jobs.

## 5. What the result says

1. Commit, model file with its SHA-256, exact command, settings.
2. Processor, memory, operating system. **No user name, machine name or network address.**
3. Mains or battery, power plan, cold or warm, and what else was running, even when it was little.
4. Every round, and what failed or was repeated, with the reason.
5. The run folder in `HistoryTest/runs/`, added with `scripts/history_test.py add --machine pc --redact <machine name>`.

A cell that broke a condition stays in the archive and is marked `invalid` with the reason. It is not deleted and not counted.

## 6. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Steps change the owner's computer | the checks only read; power settings, updates and the virus scanner are never switched off for a measurement | NIST SP 800-53 CM-5, CWE-250 |
| Private data in a log | program names only, no window titles or command lines; names and addresses are masked by the recorder | CWE-532, CWE-200 |
| A number that cannot be checked later | commit, file digests and the archive's chain of manifests | NIST SP 800-53 AU-10 |
| The screen freezes | no graphics card work without a yes | [GPU safety rules](../security/gpu-safety-rules.md) |

Switching off the virus scanner makes some numbers better and is still not allowed. When it costs time, that is what people get.
