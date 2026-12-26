/**
 * File: site/assets/lab/specs/batching.js
 * Purpose: Visual Lab spec for answering several people at once (continuous batching). It replays the page rules of
 *          `BatchScheduler` in crates/nexus-runtime/src/batch.rs the way crates/nexus-runtime/src/serving.rs calls
 *          them: who may start, who waits, who is paused when memory runs out, and when a request is given up.
 * Inputs:  slider values (prompt length, requests, answer steps) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); at most
 *           4,000 steps with 32 running requests each (CWE-400).
 * Source of every constant: `KV_PAGE_TOKENS` = 16 in crates/nexus-runtime/src/engine.rs; `max_running` = 8,
 *          `max_queued` = 128, `kv_tokens` = 65,536, `prefill_chunk` = 32 (`BatchingConfig`), `watermark_pages` = 1
 *          (`batch_config`) and `MAX_PREEMPTIONS` = 4 in serving.rs. 16,384 tokens and 32 sessions are two examples of
 *          values a person can set, not defaults.
 * Assumptions of this lab: all requests have the same length but different words, arrive together, are not finished
 *          yet, and the steps are counted from the first written token.
 * What is left out: short prompts going first (all have the same length here), `NEXUS_BATCH_PREFILL_BUDGET`, answers
 *          that end and make room, and any statement about speed.
 */

/** Tokens in one page of memory: `KV_PAGE_TOKENS`. */
const PAGE = 16;
/** Waiting requests at most: `max_queued` in `BatchingConfig`. */
const QUEUE_MAX = 128;
/** Prompt tokens read for one request in one step: `prefill_chunk`. */
const CHUNK = 32;
/** A request starts only when more than this many pages are free: `watermark_pages` in `batch_config`. */
const WATERMARK = 1;
/** A request that was paused this often is given up: `MAX_PREEMPTIONS`. */
const PAUSES_MAX = 4;
/** The three cases: memory budget in tokens (`kv_tokens`) and running requests at most (`max_running`). */
const SETTINGS = {
  default: { tokens: 65536, running: 8 },
  'small-memory': { tokens: 16384, running: 8 },
  'more-people': { tokens: 65536, running: 32 },
};

/** 12345 -> "12,345", without the reader's own number format, so every reader sees the same text. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** "1 request", "2 requests". */
const count = (v, one, many) => `${n(v)} ${v === 1 ? one : many}`;

/**
 * Replays the scheduler for requests of equal length.
 * @param {number} prompt Tokens of each prompt. @param {number} people Requests that arrive together.
 * @param {number} steps Answer steps. @param {number} pages Page budget. @param {number} most Running at most.
 * @returns {object} Counts after the last step.
 */
function replay(prompt, people, steps, pages, most) {
  const need = Math.ceil(prompt / PAGE);
  // intake: a prompt that can never fit is refused at once, instead of waiting for ever.
  if (need + 2 > pages) return { fits: false, need, started: 0, running: [], waiting: 0, paused: 0, failed: 0, refused: people, pauses: 0, free: pages, firstPause: 0 };
  const queued = Math.min(people, QUEUE_MAX);
  const queue = Array.from({ length: queued }, () => ({ pages: 0, tokens: 0, left: 0, pauses: 0 }));
  let running = [];
  let free = pages;
  let failed = 0;
  let pauses = 0;
  let firstPause = 0;

  // preempt_until_free: while no page is free, the request that started last gives its pages back and goes to the
  // front of the queue. It starts over later.
  const makeRoom = (step) => {
    while (free === 0 && running.length > 0) {
      const last = running.pop();
      free += last.pages;
      last.pages = 0;
      last.pauses += 1;
      pauses += 1;
      if (!firstPause) firstPause = step;
      queue.unshift(last);
    }
  };
  // service: make room, then start requests from the front of the queue until one does not fit.
  const service = (step) => {
    makeRoom(step);
    const fresh = [];
    while (running.length < most && queue.length > 0 && free > WATERMARK && free >= need + 1) {
      const next = queue.shift();
      next.pages = need;
      next.tokens = prompt;
      next.left = Math.ceil(prompt / CHUNK);
      free -= need;
      running.push(next);
      fresh.push(next);
    }
    // serving.rs: a request that was paused too often cannot finish inside this budget and is given up.
    for (const r of fresh) {
      if (r.pauses < PAUSES_MAX) continue;
      running = running.filter((x) => x !== r);
      free += r.pages;
      failed += 1;
    }
  };

  service(0);
  const started = running.length;
  // The first prompts are read before step 1. They already own their pages, so memory does not change meanwhile.
  for (const r of running) r.left = 0;
  for (let step = 1; step <= steps; step++) {
    for (const r of running.slice()) {
      if (r.pages === 0) continue; // paused earlier in this step
      if (r.left > 0) { r.left -= 1; continue; } // still reading its prompt
      makeRoom(step); // ensure_decode_headroom, before every single token
      if (r.pages === 0) continue; // this request was the one that had to go
      r.tokens += 1;
      if (r.tokens > r.pages * PAGE) { r.pages += 1; free -= 1; }
    }
    service(step);
  }
  const paused = queue.filter((r) => r.pauses > 0).length;
  return { fits: true, need, started, running, waiting: queue.length - paused, paused, failed, refused: people - queued, pauses, free, firstPause };
}

export default {
  id: 'batching',
  title: 'Answering several people at once',
  summary: 'Several answers are written side by side. Every token (a piece of a word) of a prompt or an answer needs memory, and all requests share one budget, cut into pages of 16 tokens. The budget decides who starts, who waits and who is paused.',
  status: 'opt-in',
  statusNote: 'Set NEXUS_BATCHING=1, or start nexus-runtime serve with --max-sessions (1 to 64). NEXUS_BATCH_KV_TOKENS sets the memory budget and NEXUS_BATCH_MAX_RUNNING sets how many answers run at once.',
  sources: [
    { path: 'crates/nexus-runtime/src/batch.rs', symbols: ['BatchScheduler', 'service', 'preempt_until_free', 'enqueue', 'ensure_decode_headroom', 'VictimPolicy'] },
    { path: 'crates/nexus-runtime/src/serving.rs', symbols: ['BatchingConfig', 'batch_config', 'intake', 'watermark_pages', 'MAX_PREEMPTIONS', 'prefill_chunk', 'kv_tokens', 'set_cli_max_sessions'] },
    { path: 'crates/nexus-runtime/src/engine.rs', symbols: ['KV_PAGE_TOKENS'] },
  ],
  formula: 'start when free pages > 1 and free pages ≥ prompt pages + 1 and running < limit;  pause the newest when free pages = 0;  give up after 4 pauses',
  archetype: 'pipeline',
  nodes: ['Queue', 'Room to start', 'Answers grow', 'Pause or go on'],
  controls: [
    { id: 'prompt', label: 'Prompt length', min: 32, max: 66016, step: 32, value: 8000, unit: 'tokens' },
    { id: 'people', label: 'Requests at the same time', min: 1, max: 200, step: 1, value: 12, unit: 'requests' },
    { id: 'steps', label: 'Answer steps so far', min: 0, max: 4000, step: 16, value: 256, unit: 'steps' },
  ],
  modes: [
    { id: 'default', label: 'Default limits' },
    { id: 'small-memory', label: 'Budget of 16,384 tokens' },
    { id: 'more-people', label: 'Up to 32 answers at once' },
  ],

  /**
   * @param {{prompt:number, people:number, steps:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'default', 'small-memory' (NEXUS_BATCH_KV_TOKENS=16384) or 'more-people' (--max-sessions 32).
   */
  model(p, mode) {
    const set = SETTINGS[mode];
    const pages = Math.ceil(set.tokens / PAGE);
    const r = replay(p.prompt, p.people, p.steps, pages, set.running);
    const active = r.running.length;
    // Still reading the prompt: a late start reads it for the first time, a request that was paused reads it again.
    const reading = r.running.filter((x) => x.left > 0).length;
    let readingText = '';
    if (reading > 0) readingText = reading === active ? ', but still reading the prompt' : `, and ${reading} of them ${reading === 1 ? 'is' : 'are'} still reading the prompt`;
    const used = pages - r.free;
    const promptPages = active * r.need;
    const answerPages = used - promptPages;
    const accepted = p.people - r.refused;
    const outside = r.waiting + r.paused;

    let join;
    if (!r.fits) join = `One prompt needs ${n(r.need)} pages plus 2 spare ones, and the whole budget has ${n(pages)}. It could never run, so every request is refused at once.`;
    else if (r.refused > 0) join = `The queue holds ${QUEUE_MAX} requests. ${count(r.refused, 'request', 'requests')} came when it was full and ${r.refused === 1 ? 'was' : 'were'} refused with a message.`;
    else join = `All requests get a place in the queue. It holds up to ${QUEUE_MAX}. A prompt that is larger than the whole budget would be refused here.`;

    let start;
    if (!r.fits) start = 'Nobody is in the queue, so nobody starts.';
    else if (r.started === accepted) start = `Every request can start. Each one takes ${count(r.need, 'page', 'pages')} for its prompt, and one more page must stay free.`;
    else if (r.started === set.running) start = `${r.started} requests start. That is the limit for answers at the same time, so the others wait.`;
    else start = `Each request needs ${count(r.need, 'page', 'pages')} and one free page on top. After ${count(r.started, 'request', 'requests')} there is not enough room for the next one, so the others wait.`;

    let grow;
    if (!r.fits) grow = 'No answer is running, so the memory stays empty.';
    else if (active === 0) grow = 'The answers grew until the budget was full. Now nobody is running, so all pages are free again.';
    else if (p.steps === 0) grow = `Nothing is written yet. Each answer takes one more page after every ${PAGE} tokens.`;
    else grow = `In every step each answer that is being written gets one token, and after every ${PAGE} tokens it needs one more page. So the free pages get fewer although nobody new starts.`;

    let pause;
    if (!r.fits) pause = 'There is nothing to pause.';
    else if (r.failed > 0) pause = `No page was free, so the newest request was paused and later started over. ${count(r.failed, 'request was', 'requests were')} paused ${PAUSES_MAX} times and then given up, because it cannot finish inside this budget.`;
    else if (r.pauses > 0) pause = `No page was free for the first time after step ${n(r.firstPause)}. The request that started last gives back its pages, goes to the front of the queue and starts over when there is room.`;
    else pause = 'There was always a free page, so nobody had to be paused. When none is left, the request that started last has to go.';

    let end;
    if (!r.fits) end = 'A larger budget or a shorter prompt is needed.';
    // serving.rs gives up a request after `service`, so the next one in the queue starts one step later.
    else if (active === 0) end = outside > 0 ? 'No answer is running at this moment. The next request in the queue starts in the next step.' : 'No answer is running any more.';
    else if (active === p.people) end = 'Everybody is served at the same time.';
    else end = `${count(active, 'answer is', 'answers are')} running${readingText}. ${outside > 0 ? 'Those in the queue get their turn when an answer ends and gives its pages back.' : 'Nobody is left in the queue.'}${r.refused > 0 ? ' Refused requests have to be sent again.' : ''}`;

    let startState = 'ok';
    if (r.started === 0) startState = 'bad';
    else if (r.started < accepted) startState = 'warn';
    let joinState = 'ok';
    if (!r.fits) joinState = 'bad';
    else if (r.refused > 0) joinState = 'warn';
    let pauseState = 'ok';
    if (!r.fits || r.failed > 0) pauseState = 'bad';
    else if (r.pauses > 0) pauseState = 'warn';
    let endState = 'ok';
    if (active === 0) endState = r.fits && outside > 0 ? 'warn' : 'bad';
    else if (active < p.people) endState = 'warn';
    let growState = 'ok';
    if (!r.fits) growState = 'bad';
    else if (r.pauses > 0) growState = 'warn';

    return {
      metric: { label: 'Answers running', value: active, unit: 'answers', limit: set.running },
      steps: [
        {
          title: 'Requests join the queue',
          text: join,
          node: 0,
          state: joinState,
          kv: [
            ['Requests', n(p.people)],
            ['Accepted', n(accepted), accepted > 0 ? 'good' : 'bad'],
            ['Refused', n(r.refused), r.refused > 0 ? 'bad' : undefined],
            ['Pages for one prompt', n(r.need)],
          ],
        },
        {
          title: 'The budget decides who starts',
          text: start,
          node: 1,
          state: startState,
          kv: [
            ['Memory budget', `${n(set.tokens)} tokens, ${n(pages)} pages`],
            ['Answers at once, at most', set.running],
            ['Started', n(r.started), r.started > 0 ? 'good' : 'bad'],
            ['Had to wait', n(accepted - r.started), accepted > r.started ? 'warn' : undefined],
          ],
        },
        {
          title: 'The answers grow page by page',
          text: grow,
          node: 2,
          state: growState,
          kv: [
            ['Answer steps', n(p.steps)],
            ['Pages in use', n(used)],
            ['Pages free', n(r.free), r.free <= WATERMARK ? 'warn' : 'good'],
          ],
          meter: {
            title: 'Memory pages',
            total: pages,
            parts: [{ value: promptPages, cls: 'accent' }, { value: answerPages, cls: 'amber' }],
            left: `Prompts ${n(promptPages)}, answers ${n(answerPages)}`,
            right: `Free ${n(r.free)}`,
          },
        },
        {
          title: 'When memory is full, the newest is paused',
          text: pause,
          node: 3,
          state: pauseState,
          kv: [
            ['Pauses so far', n(r.pauses), r.pauses > 0 ? 'warn' : 'good'],
            ['Paused now', n(r.paused), r.paused > 0 ? 'warn' : undefined],
            ['Given up', n(r.failed), r.failed > 0 ? 'bad' : undefined],
            ['Pauses before giving up', PAUSES_MAX],
          ],
        },
        {
          title: 'Where everybody is now',
          text: end,
          node: 3,
          state: endState,
          kv: [
            ['Answers running', active, active > 0 ? 'good' : 'bad'],
            ['Still reading the prompt', reading, reading > 0 ? 'warn' : undefined],
            ['Waiting to start', n(r.waiting), r.waiting > 0 ? 'warn' : undefined],
            ['Paused', n(r.paused), r.paused > 0 ? 'warn' : undefined],
            ['Refused or given up', n(r.refused + r.failed), r.refused + r.failed > 0 ? 'bad' : undefined],
          ],
          meter: {
            title: 'Requests',
            total: p.people,
            parts: [
              { value: active, cls: 'ok' },
              { value: r.waiting, cls: 'dim' },
              { value: r.paused, cls: 'warn' },
              { value: r.refused + r.failed, cls: 'over' },
            ],
            left: `Running ${active}`,
            right: `Waiting or paused ${n(outside)}`,
          },
        },
      ],
    };
  },

  // Worked by hand from service, preempt_until_free and intake. The default budget is 65,536 ÷ 16 = 4,096 pages.
  // 1. 8,000 tokens = 500 pages. 8 start (the limit) and use 4,000; 96 are free. The prompts fill their pages exactly, so
  //    every answer takes a new page at steps 1, 17, 33 and so on, 8 pages each time. At step 177 (the 12th time) 0 are
  //    free. Request 8 gives back 512 pages and starts over at once (512 ≥ 501), 12 are free. Step 193 takes 7, 5 are left.
  //    Step 209 needs 7: after 5 none is free, so request 8 is paused again (500 back), 2 more are taken, 498 are free.
  //    498 is under 501, so it waits. At step 256 there are 7 running.
  // 2. The same at step 176: 11 times 8 pages = 88, 8 are free, nobody was paused. 8 running, 4 waiting.
  // 3. 20,000 tokens = 1,250 pages. Free: 4,096, 2,846, 1,596, 346. The 4th does not fit. 3 running.
  // 4. 65,536 tokens = 4,096 pages. 4,098 are needed, so it is refused. 0 running.
  // 5. Budget 16,384 = 1,024 pages, prompt 500 pages. Free: 1,024, 524, 24. 2 running.
  // 6. 16,000 tokens = 1,000 pages of 1,024. The 24th extra page is taken at step 369: paused and started over. Reading the
  //    prompt again takes 500 steps, so the next pauses are at 1,238, 2,107 and 2,976. The 4th pause ends it. 0 running.
  // 7. Limit 32, 1,984 tokens = 124 pages. 31 × 124 = 3,844, 252 are free and 125 are enough. The 32nd starts too. 32 running.
  // 8. 200 requests of 32 tokens: 128 get into the queue, 72 are refused, 8 run.
  checks: [
    { params: { prompt: 8000, people: 12, steps: 256 }, mode: 'default', metric: 7, states: ['ok', 'warn', 'warn', 'warn', 'warn'] },
    { params: { prompt: 8000, people: 12, steps: 176 }, mode: 'default', metric: 8, states: ['ok', 'warn', 'ok', 'ok', 'warn'] },
    { params: { prompt: 20000, people: 12, steps: 0 }, mode: 'default', metric: 3 },
    { params: { prompt: 65536, people: 12, steps: 256 }, mode: 'default', metric: 0, states: ['bad', 'bad', 'bad', 'bad', 'bad'] },
    { params: { prompt: 8000, people: 12, steps: 0 }, mode: 'small-memory', metric: 2 },
    { params: { prompt: 16000, people: 1, steps: 2976 }, mode: 'small-memory', metric: 0, states: ['ok', 'ok', 'warn', 'bad', 'bad'] },
    { params: { prompt: 1984, people: 40, steps: 0 }, mode: 'more-people', metric: 32 },
    { params: { prompt: 32, people: 200, steps: 0 }, mode: 'default', metric: 8, states: ['warn', 'warn', 'ok', 'ok', 'warn'] },
  ],
};
