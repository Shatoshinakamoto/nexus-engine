/**
 * File: site/assets/lab/specs/site-learning.js
 * Purpose: Visual Lab spec for site learning: how slowly the program reads a website and when it does not read it at
 *          all. It follows `estimate_minutes`, `host_delay`, `existing_outcome`, `step` and `fetch_robots` in
 *          crates/nexus-sitelearn/src/learner.rs, with the default settings of `SiteLearnConfig` in config.rs.
 * Inputs:  slider values (pause the site asks for, pages wanted, days since the site was read) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so
 *           one run costs the same for every setting (CWE-400). It explains the guard against requests to private
 *           addresses (CWE-918) and sends no request itself.
 * Source of every constant: defaults of `SiteLearnConfig` in config.rs: `min_host_delay_ms` = 5000, `pages_per_tick` = 6,
 *          `tick_secs` = 60, `max_pages_per_hour` = 240, `max_pages_per_site` = 300, `refresh_days` = 30, `max_depth` = 3,
 *          `max_page_bytes` = 2 MiB, `requests_per_user_per_day` = 20, `pages_per_user_per_day` = 2000,
 *          `https_only` = true. `max_bytes_per_hour` = 100 MiB. `ROBOTS_RETRY_MS` = 3,600,000 ms = 1 hour in learner.rs.
 *          ledger.rs: `complete_site` marks a reading without a page as "failed" and plans the next one 86,400,000 ms =
 *          1 day later; `due_refreshes` starts it only while the number of readings is below 3, so 2 more times.
 * One difference to the program: `estimate_minutes` knows the pause a site asks for only when its robots.txt was read
 *          before. For a new site it uses the program's own pause of 5 seconds. The lab always takes the pause that is
 *          really kept (`host_delay`, the larger of the two) in the same formula. The result is an upper limit, because
 *          the time to load a page and the wait between two rounds are not counted.
 */

/** Own pause between two requests to one site, seconds: `min_host_delay_ms` = 5000. */
const OWN_PAUSE = 5;
/** Requests an hour from the working rounds: `pages_per_tick` 6 x 3600 / `tick_secs` 60 = 360. */
const ROUND_LIMIT = (6 * 3600) / 60;
/** Requests an hour for all sites together: `max_pages_per_hour`. */
const HOUR_LIMIT = 240;
/** Pages of one site at most: `max_pages_per_site`. */
const SITE_LIMIT = 300;
/** Days in which a site is not read again: `refresh_days`. */
const WINDOW = 30;

/** 12345 -> "12,345", without the reader's own number format, so every reader sees the same text. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** "1 day", "2 days". */
const days = (v) => `${v} ${v === 1 ? 'day' : 'days'}`;

export default {
  id: 'site-learning',
  title: 'Reading a website slowly and with permission',
  summary: 'You can ask the program to read a website and keep its text on your computer. It first reads robots.txt, a file in which a site says what programs may read. It waits between pages, stops at a limit, and leaves the site alone for 30 days afterwards.',
  status: 'opt-in',
  statusNote: 'Off by default. It needs "enabled": true in sitelearn.json (POST /v1/nexus/catdb/sites/config) and in catdb.json (POST /v1/nexus/catdb/config), and offline mode must be off.',
  sources: [
    { path: 'crates/nexus-sitelearn/src/learner.rs', symbols: ['estimate_minutes', 'host_delay', 'existing_outcome', 'fetch_robots', 'ROBOTS_RETRY_MS', 'AlreadyLearned', 'MAX_CRAWL_DELAY_MS', 'crawl_delay_too_long'] },
    { path: 'crates/nexus-sitelearn/src/config.rs', symbols: ['SiteLearnConfig', 'min_host_delay_ms', 'pages_per_tick', 'tick_secs', 'max_pages_per_hour', 'max_pages_per_site', 'refresh_days', 'max_bytes_per_hour'] },
    { path: 'crates/nexus-sitelearn/src/ledger.rs', symbols: ['complete_site', 'due_refreshes', 'start_generation'] },
    { path: 'crates/nexus-sitelearn/src/robots.rs', symbols: ['Robots', 'allowed', 'disallow_all', 'crawl_delay_ms'] },
    { path: 'crates/nexus-sitelearn/src/scope.rs', symbols: ['check_url', 'BUILTIN_DENY'] },
    { path: 'crates/nexus-sitelearn/src/net.rs', symbols: ['resolve_checked', 'is_public_ip'] },
  ],
  formula: 'pause = larger of (5 s, pause the site asks for);  pages an hour = smallest of (360 from 6 a minute, 3,600 ÷ pause, 240);  the same site again only after 30 days',
  archetype: 'shield',
  nodes: ['Link you give', 'Address check', 'robots.txt', 'Text on your computer'],
  controls: [
    { id: 'wait', label: 'Pause the site asks for', min: 0, max: 120, step: 1, value: 0, unit: 's' },
    { id: 'pages', label: 'Pages you want', min: 10, max: 1000, step: 10, value: 300, unit: 'pages' },
    { id: 'days', label: 'Days since it was last read', min: 0, max: 60, step: 1, value: 10, unit: 'days' },
  ],
  modes: [
    { id: 'first', label: 'A new site' },
    { id: 'again', label: 'A site it read before' },
    { id: 'unreadable', label: 'robots.txt gives an error' },
  ],

  /**
   * @param {{wait:number, pages:number, days:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'first' (the default), 'again' (the site was read before) or 'unreadable' (no usable answer).
   */
  model(p, mode) {
    // existing_outcome: "now < last + refresh_days" means already learned. At exactly 30 days a new reading starts.
    const tooSoon = mode === 'again' && p.days < WINDOW;
    // fetch_robots: a server error or no answer counts as "everything is forbidden".
    const closed = mode === 'unreadable';
    const runs = !tooSoon && !closed;
    // host_delay: the longer pause wins, so a site can slow the program down but never speed it up.
    const pause = Math.max(OWN_PAUSE, p.wait);
    // estimate_minutes: whole-number division, then the smallest of the three limits.
    const byPause = Math.floor(3600 / pause);
    const perHour = Math.min(ROUND_LIMIT, byPause, HOUR_LIMIT);
    const rate = runs ? perHour : 0;
    // request_inner: a request can ask for fewer pages than the site limit, never for more.
    const pages = runs ? Math.min(p.pages, SITE_LIMIT) : 0;
    const minutes = Math.ceil((pages * 60) / perHour);
    const cut = p.pages > SITE_LIMIT;

    let seenText;
    if (tooSoon) seenText = `The site was read ${days(p.days)} ago. Within ${WINDOW} days the program asks the site for nothing. It uses the text it already has and tells you when it may read again.`;
    else if (mode === 'again') seenText = `The site was read ${days(p.days)} ago. The ${WINDOW} days are over, so it is read again. The program also does this by itself after ${WINDOW} days, unless you turn that off.`;
    else if (closed) seenText = 'The program has not read this site yet, so no waiting time applies.';
    else seenText = `The program has not read this site yet. After it is done, it leaves the site alone for ${WINDOW} days.`;

    let robotsText;
    if (tooSoon) robotsText = 'Nothing is asked, because the site was read a short time ago.';
    else if (closed) robotsText = 'The site gave a server error or no answer. The program then acts as if everything were forbidden, so this try ends without a page. It tries again after 1 day, two more times at most. If you ask again after more than 1 hour, it also tries.';
    else robotsText = 'Pages that robots.txt forbids are skipped. No setting turns this off. If the site answers that it has no such file, there are no extra rules.';

    let pauseText;
    if (!runs) pauseText = 'No page is read, so there is nothing to wait for.';
    else if (p.wait > OWN_PAUSE) pauseText = `The site asks for ${p.wait} seconds between two requests. That is longer than the program's own ${OWN_PAUSE} seconds, so the longer pause counts. A site that asks for more than 1 hour is not read.`;
    else pauseText = `The program waits at least ${OWN_PAUSE} seconds between two requests to the same site. A site can ask for a longer pause in robots.txt, but not for a shorter one.`;

    const stop = closed ? 'bad' : 'warn';
    return {
      metric: { label: 'Pages an hour, at most', value: rate, unit: 'pages', limit: HOUR_LIMIT },
      steps: [
        {
          title: 'Check the address',
          text: 'Only https links to public addresses are allowed. Your own computer, your home network, other ports and links that contain a password are refused. The address behind the name is checked too.',
          node: 1,
          state: 'ok',
          table: {
            title: 'Links it refuses',
            head: ['Example', 'Reason'],
            rows: [
              { cells: ['http://example.org', 'not https'], cls: 'bad' },
              { cells: ['https://localhost', 'your own computer'], cls: 'bad' },
              { cells: ['https://printer.local', 'home network'], cls: 'bad' },
              { cells: ['https://example.org:8443', 'other port'], cls: 'bad' },
              { cells: ['a link with name:password@ in it', 'holds a password'], cls: 'bad' },
            ],
          },
        },
        {
          title: 'Was this site read before?',
          text: seenText,
          node: 0,
          state: tooSoon ? 'warn' : 'ok',
          kv: mode === 'again'
            ? [['Last read', `${days(p.days)} ago`], ['Not again within', `${WINDOW} days`], ['Read it now', tooSoon ? 'no' : 'yes', tooSoon ? 'warn' : 'good']]
            : [['Last read', 'never'], ['Not again within', `${WINDOW} days`]],
        },
        {
          title: 'Ask robots.txt what is allowed',
          text: robotsText,
          node: 2,
          state: runs ? 'ok' : stop,
          kv: [
            ['Answer', closed ? 'error' : tooSoon ? 'not asked' : 'it can be read', closed ? 'bad' : undefined],
            ['Pages allowed', closed ? 'none' : tooSoon ? 'not asked' : 'all that are not forbidden'],
          ],
        },
        {
          title: 'Wait between two requests',
          text: pauseText,
          node: 2,
          state: !runs ? stop : p.wait > OWN_PAUSE ? 'warn' : 'ok',
          kv: runs
            ? [['Own pause', `${OWN_PAUSE} s`], ['Pause the site asks for', p.wait === 0 ? 'none' : `${p.wait} s`], ['Pause that counts', `${pause} s`, 'hot']]
            : [['Requests for pages', 'none']],
        },
        {
          title: 'Find the pages an hour',
          text: runs
            ? 'Three limits count pages and the smallest one wins. The last one is shared by all sites, and so is a limit of 100 MiB an hour. Loading a page also takes time, so the real number is lower.'
            : 'No page is read now.',
          node: 3,
          state: runs ? 'ok' : stop,
          table: runs
            ? {
              title: 'Limits for one hour',
              head: ['Limit', 'Pages an hour'],
              rows: [
                { cells: ['6 pages in each round of 60 s', n(ROUND_LIMIT)], cls: perHour === ROUND_LIMIT ? 'hot' : '' },
                { cells: [`a pause of ${pause} s`, n(byPause)], cls: perHour === byPause ? 'hot' : '' },
                { cells: ['all sites together', n(HOUR_LIMIT)], cls: perHour === HOUR_LIMIT ? 'hot' : '' },
              ],
            }
            : undefined,
        },
        {
          title: 'Read until the page limit',
          text: runs
            ? `It reads up to ${n(pages)} pages.${cut ? ` You asked for ${n(p.pages)}, but ${SITE_LIMIT} is the limit for one site.` : ''} That takes at least ${n(minutes)} minutes. The text is then kept in a database on your computer.`
            : 'Nothing new is stored. Text from an earlier reading stays as it is.',
          node: 3,
          state: !runs ? stop : cut ? 'warn' : 'ok',
          kv: [
            ['Pages of this site', n(pages), cut && runs ? 'warn' : undefined],
            ['Time, at least', runs ? `${n(minutes)} minutes` : 'none'],
            ['Largest page', '2 MiB'],
            ['Links followed in a row', '3 at most'],
            ['One person, each day', '20 requests and 2,000 pages'],
          ],
          meter: {
            title: 'Pages of this site',
            total: SITE_LIMIT,
            parts: [{ value: pages, cls: 'ok' }, { value: SITE_LIMIT - pages, cls: 'dim' }],
            left: `${n(pages)} pages`,
            right: `Limit ${SITE_LIMIT}`,
          },
        },
      ],
    };
  },

  // Worked by hand from estimate_minutes, host_delay and existing_outcome.
  // 1. No pause asked: pause 5 s, 3600 / 5 = 720. Smallest of (360, 720, 240) = 240.
  // 2. The site asks for 30 s: 3600 / 30 = 120. Smallest of (360, 120, 240) = 120.
  // 3. The site asks for 17 s: 3600 / 17 = 211.7, whole number 211. That is the smallest.
  // 4. Read 10 days ago: 10 < 30, nothing is read. 0.
  // 5. Read exactly 30 days ago, 60 s asked: read again, 3600 / 60 = 60.
  // 6. robots.txt gives an error: everything counts as forbidden. 0.
  // 7. 500 pages wanted, 120 s asked: 3600 / 120 = 30 an hour, and the pages are cut to 300.
  checks: [
    { params: { wait: 0, pages: 300, days: 10 }, mode: 'first', metric: 240, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { wait: 30, pages: 300, days: 10 }, mode: 'first', metric: 120, states: ['ok', 'ok', 'ok', 'warn', 'ok', 'ok'] },
    { params: { wait: 17, pages: 300, days: 10 }, mode: 'first', metric: 211 },
    { params: { wait: 0, pages: 300, days: 10 }, mode: 'again', metric: 0, states: ['ok', 'warn', 'warn', 'warn', 'warn', 'warn'] },
    { params: { wait: 60, pages: 300, days: 30 }, mode: 'again', metric: 60, states: ['ok', 'ok', 'ok', 'warn', 'ok', 'ok'] },
    { params: { wait: 0, pages: 300, days: 10 }, mode: 'unreadable', metric: 0, states: ['ok', 'ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { wait: 120, pages: 500, days: 10 }, mode: 'first', metric: 30, states: ['ok', 'ok', 'ok', 'warn', 'ok', 'warn'] },
  ],
};
