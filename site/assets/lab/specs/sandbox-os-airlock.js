/**
 * File: site/assets/lab/specs/sandbox-os-airlock.js
 * Purpose: Visual Lab spec for two protections. The sandbox runs one block of code from a chat answer in a closed-off
 *          space of the operating system, with limits for time, memory, files, network and output. The airlock is a
 *          second, separate protection: it stands between the answer of a tool and the model. The lab follows `run` in
 *          claude-rust/core/src/code_runner.rs, `run_command_with` in work_loop.rs, `run_confined` in win_sandbox.rs
 *          and `intercept` in crates/nexus-airlock/src/lib.rs.
 * Inputs:  slider values (size of the output, seconds, memory) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports. No code is run.
 * Security: pure arithmetic on small numbers (CWE-20 handled by the caller); text only (CWE-79); no loops (CWE-400).
 * Source of every constant: `MAX_CODE_BYTES` = 256 * 1024 and `MAX_OUTPUT` = 16 * 1024 in code_runner.rs; 60 s is the
 *          default of --timeout in `run_code_cmd` (claude-rust/core/src/bin/nexus.rs); `MEMORY_CAP_BYTES` = 1 << 30
 *          (1 GiB) in win_sandbox.rs; `DEFAULT_AIRLOCK_THRESHOLD` = 250 tokens in nexus-airlock.
 * What the question shows: `run` puts the first 4,000 characters of the block into it (.take(4000) in code_runner.rs).
 *          The desktop button shows the whole block (`code_run` in claude-rust/core/src/usage_run_bridge.rs).
 * Assumptions of this lab: the code block is smaller than 256 KiB, a person said yes, the program prints all of its
 *          output within the time limit, and the output is plain words of
 *          five letters with a space after each one. `estimate_tokens` counts such a word (6 letters or fewer) as one
 *          token, so one token is 6 bytes here. Other text gives other counts.
 * What is left out: local tool servers (they have their own rules), the options --allow-net and --sandbox off, and on
 *          Windows the copy of Python or Node that the code may read so that it can start.
 */

/** Largest code block in KiB: `MAX_CODE_BYTES`. A larger one is refused before the question. */
const MAX_CODE_KIB = 256;
/** Output that is shown, in KiB: `MAX_OUTPUT`. The end is kept, not the start. */
const MAX_OUTPUT_KIB = 16;
/** Default time limit in seconds: `--timeout` of `nexus run-code`. The desktop button uses the same 60. */
const TIME_LIMIT_S = 60;
/** Memory for the program on Windows in MiB: `MEMORY_CAP_BYTES` = 1 << 30 bytes. */
const WINDOWS_MEMORY_MIB = 1024;
/** Longest tool answer that goes to the model as it is, in tokens: `DEFAULT_AIRLOCK_THRESHOLD`. */
const AIRLOCK_TOKENS = 250;
/** Bytes per token for the plain words of this lab (five letters and a space). See the assumptions above. */
const BYTES_PER_TOKEN = 6;

/** 12345 -> "12,345", without the reader's own number format, so every reader sees the same text. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');

/** What each operating system uses, from `Isolation` in mcp_stdio.rs and `app_container` in win_sandbox.rs. */
const SYSTEMS = {
  linux: {
    name: 'bubblewrap',
    text: 'The program bubblewrap builds the space. Your home folder looks empty, apart from the folders of your installed programs. Files elsewhere can be read but not changed. On your disk, only the new, empty folder of this run can be written.',
  },
  macos: {
    name: 'sandbox-exec',
    text: 'The program sandbox-exec of macOS sets the rules. Your home folder cannot be read, apart from the folders of your installed programs. Files elsewhere can be read but not changed. Only the new, empty folder of this run can be written.',
  },
  windows: {
    name: 'AppContainer',
    text: 'Windows runs the code in an AppContainer, a closed-off space for apps, and as one single process. It cannot read your files. Only the new, empty folder of this run can be written. Blocks for the shell are refused on Windows.',
  },
};

export default {
  id: 'sandbox-os-airlock',
  title: 'A closed space for code from a chat',
  summary: 'You can run a block of code from an answer in a sandbox, a closed-off space. Unless you allow it, the code has no network. It cannot read the documents in your home folder and must end in time. You see the end of its output. A second guard, the airlock, checks what tools send back to the model.',
  status: 'opt-in',
  statusNote: 'Code runs only with nexus run-code or the button Run in sandbox in NEXUS Desktop, after your yes. The present form for Windows has not run on a Windows computer yet. The airlock for tool answers is on by default in nexus-proxy.',
  sources: [
    { path: 'claude-rust/core/src/code_runner.rs', symbols: ['MAX_CODE_BYTES', 'MAX_OUTPUT', 'run', 'preflight', 'network_word', 'jail_untrusted'] },
    { path: 'claude-rust/core/src/bin/nexus.rs', symbols: ['run_code_cmd'] },
    { path: 'claude-rust/core/src/mcp_stdio.rs', symbols: ['Isolation', 'detect', 'confines', 'SEATBELT_PROFILE'] },
    { path: 'claude-rust/core/src/win_sandbox.rs', symbols: ['app_container', 'run_confined', 'MEMORY_CAP_BYTES', 'JOB_OBJECT_LIMIT_PROCESS_MEMORY'] },
    { path: 'claude-rust/core/src/work_loop.rs', symbols: ['run_command_with', 'timeout_secs', 'tail_text'] },
    { path: 'crates/nexus-airlock/src/lib.rs', symbols: ['DEFAULT_AIRLOCK_THRESHOLD', 'estimate_tokens', 'intercept', 'strip_invisible_controls'] },
  ],
  formula: 'output shown = the last min(output, 16 KiB);  stopped when time > 60 s;  Windows only: memory ≤ 1,024 MiB;  tool answer goes through whole when tokens ≤ 250',
  archetype: 'shield',
  nodes: ['Your yes', 'Closed space', 'Time and memory', 'Output'],
  controls: [
    { id: 'kib', label: 'The program prints', min: 0.5, max: 64, step: 0.5, value: 8, unit: 'KiB' },
    { id: 'seconds', label: 'It would run for', min: 1, max: 120, step: 1, value: 5, unit: 's' },
    { id: 'mib', label: 'Memory it asks for', min: 64, max: 2048, step: 64, value: 256, unit: 'MiB' },
  ],
  modes: [
    { id: 'linux', label: 'Linux' },
    { id: 'macos', label: 'macOS' },
    { id: 'windows', label: 'Windows' },
  ],
  /**
   * @param {{kib:number, seconds:number, mib:number}} p Clean slider values.
   * @param {string} mode 'linux', 'macos' or 'windows'.
   */
  model(p, mode) {
    const system = SYSTEMS[mode];
    const windows = mode === 'windows';
    // tail_text keeps the last MAX_OUTPUT bytes. That also holds for a program that was stopped.
    const shown = Math.min(p.kib, MAX_OUTPUT_KIB);
    const cut = p.kib > MAX_OUTPUT_KIB;
    // run_command_with and run_confined stop a program only when it runs longer than the limit.
    const late = p.seconds > TIME_LIMIT_S;
    // Only the Windows job sets a memory limit (JOB_OBJECT_LIMIT_PROCESS_MEMORY).
    const tooMuch = windows && p.mib > WINDOWS_MEMORY_MIB;
    // intercept: a text of at most 250 tokens passes, a longer one is stored and replaced by a summary.
    const tokens = Math.floor((p.kib * 1024) / BYTES_PER_TOKEN);
    const passes = tokens <= AIRLOCK_TOKENS;

    let memoryText;
    if (!windows) memoryText = 'This sandbox sets no limit for memory. The program can use as much as the system gives it, so only the time limit ends a greedy one.';
    else if (tooMuch) memoryText = `The program may use ${n(WINDOWS_MEMORY_MIB)} MiB. Windows does not give it more. Most programs then stop with an error.`;
    else memoryText = `The program may use ${n(WINDOWS_MEMORY_MIB)} MiB. It asks for less or exactly that, so it gets it. Only the Windows sandbox has this limit.`;

    return {
      metric: { label: 'Output you see', value: shown, unit: 'KiB', limit: MAX_OUTPUT_KIB },
      steps: [
        {
          title: 'Show the code and ask you',
          text: `You see the language, the code and the word "off" for the network. NEXUS Desktop shows the whole block, the command only its first 4,000 characters. Nothing starts without your yes. A block of more than ${MAX_CODE_KIB} KiB is refused before the question.`,
          node: 0,
          state: 'ok',
          kv: [['Your answer in this lab', 'yes', 'good'], ['Largest block', `${MAX_CODE_KIB} KiB`]],
        },
        {
          title: 'Close the space',
          text: system.text,
          node: 1,
          state: 'ok',
          kv: [
            ['Made with', system.name, 'hot'],
            ['Network', 'off, unless you allow it', 'good'],
            ['Files it can change', 'only in its own new folder', 'good'],
            ['If the sandbox is missing', 'refused, nothing runs'],
          ],
        },
        {
          title: 'Stop it when it takes too long',
          text: late
            ? `The program is stopped after ${TIME_LIMIT_S} s. You see what it had printed until then, and a line that says that the time was over. In this lab it had printed all of its output by then.`
            : `The program ends by itself within the limit. The limit is ${TIME_LIMIT_S} s. The command can set another one, from 1 to 3,600 s.`,
          node: 2,
          state: late ? 'bad' : 'ok',
          meter: {
            title: 'Running time',
            total: Math.max(TIME_LIMIT_S, p.seconds),
            parts: [{ value: Math.min(p.seconds, TIME_LIMIT_S), cls: late ? 'warn' : 'used' }],
            marks: [{ value: TIME_LIMIT_S }],
            left: `needs ${p.seconds} s`,
            right: `limit ${TIME_LIMIT_S} s`,
          },
        },
        {
          title: 'Limit the memory',
          text: memoryText,
          node: 2,
          state: !windows ? 'warn' : tooMuch ? 'bad' : 'ok',
          kv: [
            ['It asks for', `${n(p.mib)} MiB`, tooMuch ? 'bad' : undefined],
            ['Limit on this system', windows ? `${n(WINDOWS_MEMORY_MIB)} MiB` : 'none', windows ? undefined : 'warn'],
          ],
        },
        {
          title: 'Show the end of the output',
          text: cut
            ? `The program printed ${p.kib} KiB. Only the last ${MAX_OUTPUT_KIB} KiB are shown, because error messages are put after the normal output. Hidden control characters, which could change your screen, are taken out.`
            : 'All of the output fits, so nothing is cut. Hidden control characters, which could change your screen, are taken out.',
          node: 3,
          state: cut ? 'warn' : 'ok',
          kv: [['Printed', `${p.kib} KiB`], ['Shown', `${shown} KiB`, cut ? 'warn' : 'good'], ['Left out', `${p.kib - shown} KiB`, cut ? 'warn' : undefined]],
        },
        {
          title: 'The airlock, for answers of tools',
          text: passes
            ? 'This guard is on another path. If a tool sent this text to the model, it would go through whole. Only invisible characters that can hide orders or turn text around are taken out.'
            : 'This guard is on another path. If a tool sent this text to the model, it would be too long. The airlock would store all of it on your computer and give the model a short summary and the id of the stored text.',
          node: 3,
          state: passes ? 'ok' : 'warn',
          kv: [
            ['Tokens in this text', `about ${n(tokens)}`, passes ? 'good' : 'warn'],
            ['Goes through whole up to', `${AIRLOCK_TOKENS} tokens`],
            ['The model gets', passes ? 'the text' : 'a summary', passes ? 'good' : 'warn'],
          ],
        },
      ],
    };
  },
  // Worked by hand. Output shown = min(output, 16 KiB). Time: 60 s is fine, 61 s is not. Memory: only Windows has a
  // limit, 1 << 30 bytes = 1,024 MiB. Tokens = floor(KiB x 1,024 / 6), up to 250 pass.
  // 1. Linux, 8 KiB, 5 s, 256 MiB: 8 KiB shown. No memory limit (warn). 8,192 / 6 = 1,365 tokens > 250 (warn).
  // 2. Linux, 1 KiB: 1 KiB shown. 1,024 / 6 = 170 tokens <= 250, passes.
  // 3. macOS, 40 KiB, 61 s: 16 KiB shown (24 left out), stopped because 61 > 60.
  // 4. Windows, 16 KiB, 60 s, 1,024 MiB: everything exactly on its limit and still fine. 16,384 / 6 = 2,730 tokens (warn).
  // 5. Windows, 1.5 KiB, 1,088 MiB: 1,088 > 1,024, too much memory. 1,536 / 6 = 256 tokens > 250 (warn).
  checks: [
    { params: { kib: 8, seconds: 5, mib: 256 }, mode: 'linux', metric: 8, states: ['ok', 'ok', 'ok', 'warn', 'ok', 'warn'] },
    { params: { kib: 1, seconds: 5, mib: 256 }, mode: 'linux', metric: 1, states: ['ok', 'ok', 'ok', 'warn', 'ok', 'ok'] },
    { params: { kib: 40, seconds: 61, mib: 256 }, mode: 'macos', metric: 16, states: ['ok', 'ok', 'bad', 'warn', 'warn', 'warn'] },
    { params: { kib: 16, seconds: 60, mib: 1024 }, mode: 'windows', metric: 16, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'warn'] },
    { params: { kib: 1.5, seconds: 5, mib: 1088 }, mode: 'windows', metric: 1.5, states: ['ok', 'ok', 'ok', 'bad', 'ok', 'warn'] },
  ],
};
