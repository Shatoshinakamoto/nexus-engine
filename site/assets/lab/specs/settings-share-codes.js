/**
 * File: site/assets/lab/specs/settings-share-codes.js
 * Purpose: Visual Lab spec for the settings code. It follows `cmd_share` in claude-rust/core/src/bin/nexus-settings.rs
 *          (what is stored when you ask for a code) and `FolderStore::get` in claude-rust/core/src/settings_share.rs
 *          (when the stored copy is handed out and when it is deleted).
 * Inputs:  slider values (tries to use the code, uses allowed, age of the stored copy) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so one
 *           run costs the same for every setting (CWE-400). No real code or key appears here.
 * Source of every constant: settings_share.rs: `DEFAULT_EXPIRY_SECS` = 7 x 24 x 3600 s = 7 days,
 *          `MAX_EXPIRY_SECS` = 30 x 24 x 3600 s = 30 days, `MAX_ENVELOPE_BYTES` = 4 x 1024 x 1024 bytes = 4 MiB.
 *          `cmd_share` in nexus-settings.rs: `--bits` 64, `--expires` 7d and `--uses` 0 when they are left out;
 *          `--once` means 1 use. `ShareToken::random` and `display` in settings_pack.rs: 64 random bits are shown as 16
 *          hexadecimal digits, 128 bits as 32.
 * What is left out: the lab puts every try at the same age. Relay servers keep the copy on another computer and their
 *          code is not in this repository, so the lab follows the folder of this computer. A computer reaches that folder
 *          when it is a shared folder (--store) or when it is offered on the home network (settings_lan.rs, off by default).
 */

/** Age limits in days: `DEFAULT_EXPIRY_SECS` and `MAX_EXPIRY_SECS`. */
const LIFE = { week: 7, month: 30, long: 7 };
/** Length of the code: 64 bits / 4 bits per digit = 16, 128 bits / 4 = 32. */
const DIGITS = { week: 16, month: 16, long: 32 };

/** "1 day", "2 days". */
const days = (v) => `${v} ${v === 1 ? 'day' : 'days'}`;
/** "1 use", "2 uses". */
const uses = (v) => `${v} ${v === 1 ? 'use' : 'uses'}`;

export default {
  id: 'settings-share-codes',
  title: 'The settings code: 16 characters that open a stored copy',
  summary: 'You can move your settings to another computer with a code of 16 characters. The settings are not inside the code. They wait in an encrypted copy, and the code finds and opens that copy until it is too old or used up.',
  status: 'opt-in',
  statusNote: 'Nothing is shared until you ask for a code. In the desktop app: Settings, Backup, "Make share code". In a terminal: nexus-settings share, with --bits, --expires, --uses or --once.',
  sources: [
    { path: 'claude-rust/core/src/settings_share.rs', symbols: ['FolderStore', 'check_expiry', 'DEFAULT_EXPIRY_SECS', 'MAX_EXPIRY_SECS', 'MAX_ENVELOPE_BYTES', 'default_folder'] },
    { path: 'claude-rust/core/src/settings_pack.rs', symbols: ['ShareToken', 'random', 'display', 'lookup_id', 'seal_envelope', 'Kdf'] },
    { path: 'claude-rust/core/src/bin/nexus-settings.rs', symbols: ['cmd_share'] },
    { path: 'claude-ui/src/components/SettingsShare.tsx', symbols: ['SettingsShare'] },
  ],
  formula: 'a use works when age < life and (no limit, or earlier uses < limit);  uses that work = smaller of (tries, limit);  possible codes = 16 to the power of the length',
  archetype: 'pipeline',
  nodes: ['Settings code', 'Encrypted copy', 'Still valid?', 'Your settings'],
  controls: [
    { id: 'tries', label: 'Times the code is used', min: 1, max: 12, step: 1, value: 2, unit: 'times' },
    { id: 'limit', label: 'Uses allowed (0 = no limit)', min: 0, max: 10, step: 1, value: 0, unit: 'uses' },
    { id: 'age', label: 'Age of the stored copy', min: 0, max: 35, step: 0.5, value: 1, unit: 'days' },
  ],
  modes: [
    { id: 'week', label: '16 characters, 7 days' },
    { id: 'month', label: '16 characters, 30 days' },
    { id: 'long', label: '32 characters, 7 days' },
  ],

  /**
   * @param {{tries:number, limit:number, age:number}} p Clean slider values.
   * @param {string} mode 'week' (the default), 'month' (longest life) or 'long' (the longer code).
   */
  model(p, mode) {
    const life = LIFE[mode] ?? LIFE.week;
    const digits = DIGITS[mode] ?? DIGITS.week;
    // FolderStore.get: "now >= expires" refuses, so at exactly the limit the copy is already too old.
    const young = p.age < life;
    // FolderStore.get: refused when max > 0 and uses >= max. Each use that works adds 1, so the limit is the most.
    const allowed = p.limit === 0 ? p.tries : Math.min(p.tries, p.limit);
    const works = young ? allowed : 0;
    const refused = p.tries - works;
    // The copy is deleted after the last allowed use, and also when someone tries it after its life has ended.
    const deleted = !young || (p.limit > 0 && p.tries >= p.limit);

    let useState = 'ok';
    if (!young) useState = 'bad';
    else if (refused > 0) useState = 'warn';

    let useText;
    if (!young) useText = 'The copy is too old, so uses are not counted any more. Every try is refused.';
    else if (p.limit === 0) useText = 'No limit was set. The code works as often as you like until the copy is too old. This is the default.';
    else if (refused > 0) useText = `Only ${uses(p.limit)} allowed. The last allowed use hands out the copy and then deletes it, so later tries find nothing.`;
    else useText = `${uses(p.limit)} allowed. In the terminal, looking first and applying later counts as two uses, unless you save the file with -o.`;

    let endText;
    if (!young) endText = 'The code opens nothing any more. The program deletes the old copy at this try. To share again, make a new code.';
    else endText = `The other computer gets the encrypted copy and opens it with the code. It shows what would change. Nothing changes until you confirm it, in a terminal with --apply.${deleted ? ' The stored copy is deleted now.' : ''}`;

    return {
      metric: { label: 'Uses that work', value: works, unit: 'times' },
      steps: [
        {
          title: 'Make a random code',
          text: `The program picks ${digits * 4} random bits and writes them as ${digits} characters, each 0 to 9 or a to f. The code holds no settings. It is only a key to a copy that is stored somewhere else.`,
          node: 0,
          state: 'ok',
          kv: [
            ['Length', `${digits} characters`],
            ['Possible codes', digits === 16 ? '18,446,744,073,709,551,616' : '2 to the power of 128 (39 digits)'],
            ['Settings inside the code', 'no'],
          ],
        },
        {
          title: 'Encrypt the settings and put them away',
          text: 'The settings are encrypted first. The copy waits in the folder "shares" of this computer, or on a relay (a server that keeps it) if you name one. The other computer must be able to reach that place. The file name is a fingerprint of the code, not the code.',
          node: 1,
          state: 'ok',
          kv: [
            ['Encryption', 'AES-256-GCM'],
            ['Largest copy', '4 MiB'],
            ['The store knows the code', 'no', 'good'],
            ['Also needs a passphrase', 'always when it holds keys'],
          ],
        },
        {
          title: 'Is the copy still young enough?',
          text: young
            ? `The copy is ${days(p.age)} old and lives for ${days(life)}, so it can still be opened. In a terminal you may choose any life from 1 minute to 30 days.`
            : `The copy is ${days(p.age)} old. Its life of ${days(life)} is over, so the code does not work any more.`,
          node: 2,
          state: young ? 'ok' : 'bad',
          kv: [
            ['Age', days(p.age)],
            ['Life', days(life)],
            ['Time left', young ? days(life - p.age) : 'none', young ? 'good' : 'bad'],
          ],
          meter: {
            title: 'Age and life of the copy',
            total: Math.max(life, p.age),
            parts: [{ value: Math.min(p.age, life), cls: young ? 'ok' : 'dim' }, { value: Math.max(0, p.age - life), cls: 'over' }],
            marks: [{ value: life }],
            left: `Age ${days(p.age)}`,
            right: `Life ${days(life)}`,
          },
        },
        {
          title: 'Is a use left?',
          text: useText,
          node: 2,
          state: useState,
          kv: [
            ['Uses allowed', p.limit === 0 ? 'no limit' : uses(p.limit)],
            ['Tries', p.tries],
            ['Refused', refused, refused > 0 ? 'warn' : 'good'],
          ],
          meter: {
            title: 'Tries',
            total: p.tries,
            parts: [{ value: works, cls: 'ok' }, { value: refused, cls: 'over' }],
            left: `${works} worked`,
            right: `${refused} refused`,
          },
        },
        {
          title: young ? 'Open the copy' : 'Nothing to open',
          text: endText,
          node: 3,
          state: useState,
          kv: [
            ['Stored copy', deleted ? 'deleted' : 'still there', deleted ? 'warn' : 'good'],
            deleted ? ['To share again', 'make a new code'] : ['End it early', 'yes, with the revoke token'],
          ],
        },
      ],
    };
  },

  // Worked by hand from FolderStore.get.
  // 1. 7 days, age 1, no limit, 2 tries: 1 < 7 and no limit, so both work. 2.
  // 2. One use allowed (--once), 3 tries: the first works and deletes the copy. smaller of (3, 1) = 1.
  // 3. Age exactly 7 days with a life of 7: "now >= expires" is true. 0.
  // 4. The same age with a life of 30 days: 7 < 30, 3 tries work. 3.
  // 5. Age exactly 30 with a life of 30: too old. 0.
  // 6. 32 characters, 2 uses allowed, 2 tries: smaller of (2, 2) = 2, none refused.
  checks: [
    { params: { tries: 2, limit: 0, age: 1 }, mode: 'week', metric: 2, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { tries: 3, limit: 1, age: 1 }, mode: 'week', metric: 1, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { tries: 2, limit: 0, age: 7 }, mode: 'week', metric: 0, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { tries: 3, limit: 0, age: 7 }, mode: 'month', metric: 3, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { tries: 1, limit: 0, age: 30 }, mode: 'month', metric: 0 },
    { params: { tries: 2, limit: 2, age: 1 }, mode: 'long', metric: 2, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
