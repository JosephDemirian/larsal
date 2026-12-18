// Which popup frame shows (INT-11.23, first match wins) and the marks of the
// not-reachable frame's checks (INT-11.24), from the background's state reply
// alone. Pure: tested under macOS's jsc (INT-11.43, extension/test/pure_test.js).

/**
 * The marks of INT-11.24's three checks (installed, running, integration on),
 * each "done", "failed" or "unknown": a host that answered 44 runs without
 * Larsal; 45 means Larsal runs with the integration off; anything else is no
 * host at all.
 */
export function marks(reach) {
  if (reach === 44) return ['done', 'failed', 'unknown'];
  if (reach === 45) return ['done', 'done', 'failed'];
  return ['failed', 'unknown', 'unknown'];
}

/**
 * The frame for one state reply `s` of the background (popup.status):
 * {frame, ...} with frame "not-reachable" (with `tooOld` or `marks`), "again"
 * (the session ended: read the state again), "no-vault", "locked" (with
 * `vault` and `others`), "first-connection" (with `words`, `connecting` and
 * `refused`) or "ready" (the matches frame, E7-S7f).
 */
export function choose(s) {
  const reach = s && typeof s === 'object' ? s.reach : undefined;
  if (reach === 'too-old') return { frame: 'not-reachable', tooOld: true };
  if (reach === 'ended') return { frame: 'again' };
  if (reach !== 'ok') return { frame: 'not-reachable', marks: marks(reach) };
  const vaults = Array.isArray(s.status?.vaults) ? s.status.vaults : [];
  if (!vaults.length) return { frame: 'no-vault' };
  const shown = vaults.find((v) => v.shown) ?? vaults[0];
  // The locked row comes before the error 8 row: `check` lists only unlocked vaults (INT-02.7).
  if (shown.state === 'locked') {
    return { frame: 'locked', vault: shown.name, others: vaults.filter((v) => v !== shown).map((v) => v.name) };
  }
  if (s.check?.error === 8) {
    const words = Array.isArray(s.words) ? s.words : [];
    return { frame: 'first-connection', words, connecting: s.connecting === true, refused: s.refused === true };
  }
  return { frame: 'ready', vault: String(shown.name ?? '') };
}

/**
 * INT-11.23's last four rows, first match wins, once the frame is "ready": the entry the user picked, the
 * search field's text, the Generator tab, else the matches. `ui`: {entry, text, tab}.
 */
export function view(ui) {
  if (ui?.entry) return 'entry';
  if (typeof ui?.text === 'string' && ui.text !== '') return 'search';
  if (ui?.tab === 'gen') return 'generator';
  return 'matches';
}

/**
 * What a reply of Larsal (or the background's own `{error: "not-reachable"}`, "ended", "too-old") means for a
 * frame (INT-11.22's table, INT-11.33): null when it is no error; "again" when the state must be read again (1: a
 * vault locked or none is open; 8: not connected; 3, 4, 41: a new hello; 44, 45 and a missing host: not
 * reachable), which then draws its frame; else the message of the one line under the header.
 */
export function failure(reply) {
  if (!reply || typeof reply !== 'object') return 'again';
  if (!Object.hasOwn(reply, 'error')) return null;
  const n = reply.error;
  if (typeof n !== 'number' || [1, 3, 4, 8, 41, 44, 45].includes(n)) return 'again';
  return { 6: 'MI11_65', 15: 'MI11_66', 18: 'MI11_67', 34: 'MI11_68', 42: 'MI11_69', 43: 'MI11_70' }[n] ?? 'MI11_71';
}

/** The summaries of a `logins.find`, `logins.search` or `logins.recent` reply (INT-02.20); none for an error. */
export function entries(reply) {
  return Array.isArray(reply?.entries) ? reply.entries.filter((e) => e && typeof e === 'object') : [];
}

/** INT-11.27: the matches that get a code section: `code` true and `access` allowed. */
export function coded(matches) {
  return matches.filter((e) => e.code === true && e.access === 'allowed');
}

/** FEA-02.15's quality word for `bits` (INT-11.30): MI11-102 a to d: below 40, below 75, below 100, else. */
export function quality(bits) {
  if (bits >= 100) return 'MI11_102_d';
  if (bits >= 75) return 'MI11_102_c';
  if (bits >= 40) return 'MI11_102_b';
  return 'MI11_102_a';
}

/** The strength bar's width in percent, as the locked frame draws it. */
export function strength(bits) {
  return Math.max(0, Math.min(100, bits / 1.3));
}

/** A one-time code as the frames show it: two halves with a thin space (U+2009, as Option A draws it). */
export function spaced(code) {
  const text = String(code ?? '');
  const half = Math.ceil(text.length / 2);
  return text.length > 4 ? `${text.slice(0, half)}\u2009${text.slice(half)}` : text;
}

/** Option A's letter tile for an entry with no brand mark: its hue (0 to 359) and its letter. */
export function letter(title) {
  const text = String(title ?? '');
  let hue = 0;
  for (const c of text) hue = (hue * 31 + c.charCodeAt(0)) % 360;
  return [hue, [...text][0] ?? ''];
}

/**
 * A value cut into runs for Option A's colours (`.pw .d` and `.pw .s`, as the locked frame draws a value): each
 * digit "d" and each other sign "s" alone, letters and white space together ""; each run [class, text].
 */
export function runs(value) {
  const out = [];
  for (const c of String(value ?? '')) {
    const kind = /\d/.test(c) ? 'd' : /[a-zA-Z\s]/.test(c) ? '' : 's';
    if (kind === '' && out.length && out[out.length - 1][0] === '') out[out.length - 1][1] += c;
    else out.push([kind, c]);
  }
  return out;
}

/**
 * The code's countdown at `now` (ms) for a code whose period ends at `deadline` (ms): the whole seconds left
 * (MI11-39's ‹n›) and the bar's share left (0 to 1).
 */
export function countdown(deadline, period, now) {
  const ms = Math.max(0, deadline - now);
  return { left: Math.ceil(ms / 1000), share: period > 0 ? Math.min(1, ms / (period * 1000)) : 0 };
}

/**
 * A vault name or an entry title as it goes into a message (INT-11.22, R4-3), in both pages: this copy of it without
 * the direction controls U+202A to U+202E and U+2066 to U+2069, wrapped in U+2068 and U+2069 (UAX #9's first strong
 * isolate), so it can never reorder the message's own words. The stored name never changes.
 */
export function isolated(name) {
  return `\u2068${String(name ?? '').replace(/[\u202A-\u202E\u2066-\u2069]/g, '')}\u2069`;
}

/** INT-11.40's Vaults line from `status`: the open vaults' names and the locked ones' names. */
export function vaultNames(status) {
  const vaults = Array.isArray(status?.vaults) ? status.vaults : [];
  const name = (v) => String(v?.name ?? '');
  return {
    unlocked: vaults.filter((v) => v?.state === 'unlocked').map(name),
    locked: vaults.filter((v) => v?.state === 'locked').map(name),
  };
}
