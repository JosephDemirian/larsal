// The extension's pure modules under macOS's own JavaScript shell (INT-11.43;
// stories E7-S7c, E7-S7d, E7-S7e, E7-S7f): wire.js (strict base64, the request table), routes.js
// (the sender classes), words.js (the pairing words' step, T68),
// popup/state.js (the popup frame of INT-11.23, T51; INT-11.24's marks; E7-S7f's views, error words,
// quality bands, codes and countdowns), lookup.js (E7-S7f's routing rows: P senders only, the proof first,
// at most 256 search characters, Disconnect's key deletion), content/fields.js (E7-S7g's field rules, T34), menu.js
// where the browser names no document (E7-S7g, Safari) and
// target.js (which build a manifest is, INT-11.2). No
// browser and no outside package. Run:
//
//     /System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc -m extension/test/pure_test.js
//
// It prints one line per test and ends with "pure: N passed" (exit 0), or throws
// at the end naming each failed test (exit 3).

import { MAX_IN_FLIGHT, Requests, decode, encode, same } from '../wire.js';
import { classify, webOrigin } from '../routes.js';
import { PAIRING, WORDS, pairingWords } from '../words.js';
import {
  choose, coded, countdown, entries, failure, isolated, marks, quality, runs, spaced, strength, vaultNames, view,
  letter,
} from '../popup/state.js';
import { MAX_SEARCH, clip, generation, lookups, webPage } from '../lookup.js';
import { target } from '../target.js';

const failed = [];
function test(name, body) {
  try {
    body();
    print(`ok ${name}`);
  } catch (e) {
    failed.push(name);
    print(`FAIL ${name}: ${e}`);
  }
}
function eq(got, want) {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`got ${g}, want ${w}`);
}
const bytes = (text) => Uint8Array.from(text, (c) => c.charCodeAt(0));
const list = (b) => (b ? Array.from(b) : b);

// RFC 4648 section 10.
const RFC = [
  ['', ''],
  ['f', 'Zg=='],
  ['fo', 'Zm8='],
  ['foo', 'Zm9v'],
  ['foob', 'Zm9vYg=='],
  ['fooba', 'Zm9vYmE='],
  ['foobar', 'Zm9vYmFy'],
];

test('base64 encodes the RFC 4648 vectors', () => {
  for (const [plain, coded] of RFC) eq(encode(bytes(plain)), coded);
  eq(encode(Uint8Array.from([0xfb, 0xff, 0xbf])), '+/+/');
});

test('base64 decodes the RFC 4648 vectors at their exact size', () => {
  for (const [plain, coded] of RFC) eq(list(decode(coded, plain.length)), list(bytes(plain)));
  eq(list(decode('+/+/', 3)), [0xfb, 0xff, 0xbf]);
});

test('base64 takes a size and "at least" only as asked', () => {
  eq(decode('Zm9v', 2), null);
  eq(decode('Zm9v', 4), null);
  eq(list(decode('Zm9vYmFy', 4, true)), list(bytes('foobar')));
  eq(decode('Zm9v', 4, true), null);
});

test('base64 refuses what INT-01.26 refuses', () => {
  for (const bad of [
    'Zm9', // no padding
    'Zg', // padding left out
    'Zg=', // short padding
    'Zh==', // trailing bits set
    'Zm9=', // trailing bits set
    'Zm-v', // base64url alphabet
    'Zm_v',
    'Zm9 ', // white space
    'Zm\n9v',
    '=Zm9',
    'Z=m9',
    'Zm9v====',
  ]) {
    eq([bad, decode(bad, 3)], [bad, null]);
    eq([bad, decode(bad, 1, true)], [bad, null]);
  }
  eq(decode(undefined, 0), null);
  eq(decode(42, 0), null);
});

test('same compares bytes', () => {
  eq(same(bytes('ab'), bytes('ab')), true);
  eq(same(bytes('ab'), bytes('ac')), false);
  eq(same(bytes('ab'), bytes('abc')), false);
});

const nonce = (n) => Uint8Array.from({ length: 12 }, (_, i) => (i === 11 ? n : 0));

test('requests count 1, 2, ... and at most 8 fly; later ones wait in order', () => {
  eq(MAX_IN_FLIGHT, 8);
  const t = new Requests();
  const jobs = Array.from({ length: 11 }, (_, i) => ({ type: 'status', n: i }));
  eq(jobs.map((j) => t.add(j)), [1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0]);
  eq(t.flying.size, 8);
  const [req, job] = t.done(3);
  eq([req, job.n], [9, 8]);
  eq(t.flying.size, 8);
  eq(t.done(999), null); // a req not in flight frees no place
  eq([t.flying.size, t.queue.length], [8, 2]);
  eq(t.done(9)[0], 10);
  eq([...t.flying.keys()], [1, 2, 4, 5, 6, 7, 8, 10]);
});

test('a request table never exceeds its limit', () => {
  const t = new Requests(2);
  eq([t.add({}), t.add({}), t.add({}), t.add({})], [1, 2, 0, 0]);
  eq(t.done(1)[0], 3);
  eq(t.flying.size, 2);
  eq(t.done(2)[0], 4);
  eq(t.done(3), null);
  eq(t.done(4), null);
  eq(t.flying.size, 0);
});

test('drain gives every job, flying then queued, and empties the table', () => {
  const t = new Requests(1);
  t.add({ n: 1 });
  t.add({ n: 2 });
  eq(t.drain().map((j) => j.n), [1, 2]);
  eq([t.flying.size, t.queue.length], [0, 0]);
  eq(t.add({ n: 3 }), 2); // req keeps counting in the session
});

test('a reply matches only its own req, type and nonce', () => {
  const t = new Requests();
  const job = { type: 'status' };
  const req = t.add(job);
  job.nonce = nonce(1);
  eq(t.match({ type: 'status', req }, nonce(1)), req);
  eq(t.match({ type: 'status', req }, nonce(2)), null);
  eq(t.match({ type: 'check', req }, nonce(1)), null);
  eq(t.match({ type: 'status', req: req + 1 }, nonce(1)), null);
  eq(t.match({ type: 'status', req: String(req) }, nonce(1)), null);
  const waiting = { type: 'status' }; // added, not yet sent: no nonce
  const r2 = t.add(waiting);
  eq(t.match({ type: 'status', req: r2 }, nonce(0)), null);
});

test('a box without req is a notice only when it says so', () => {
  const t = new Requests();
  eq(t.match({ type: 'notice', event: 'locked' }, nonce(5)), 'notice');
  eq(t.match({ type: 'status' }, nonce(5)), null);
  eq(t.match([], nonce(5)), null);
  eq(t.match(null, nonce(5)), null);
  eq(t.match('notice', nonce(5)), null);
  eq(t.match({ type: 'notice', req: 1 }, nonce(5)), null);
});

const SELF = { id: 'abcdefghijklmnopabcdefghijklmnop', origin: 'chrome-extension://abcdefghijklmnopabcdefghijklmnop' };
const page = (path) => `${SELF.origin}${path}`;
const kind = (sender) => classify(sender, SELF)?.kind ?? null;

test('webOrigin reads only http and https origins, without user info', () => {
  eq(webOrigin('https://site-a.test/login'), 'https://site-a.test');
  eq(webOrigin('http://site-a.test:8080/'), 'http://site-a.test:8080');
  eq(webOrigin('https://user:pass@site-a.test/'), 'https://site-a.test');
  eq(webOrigin('https://site-b.test@site-a.test/'), 'https://site-a.test');
  eq(webOrigin('https://[::1]:8443/x'), 'https://[::1]:8443');
  eq(webOrigin('file:///tmp/x'), null);
  eq(webOrigin('data:text/html,x'), null);
  eq(webOrigin('javascript:alert(1)'), null);
  eq(webOrigin(`${SELF.origin}/popup/popup.html`), null);
  eq(webOrigin('https://site-a.test'), null); // not the serialized form
});

test('a content script is a web page in a tab, with its own origin', () => {
  const tab = { id: 7, url: 'https://site-a.test/' };
  const sender = { id: SELF.id, url: 'https://site-a.test/login', origin: 'https://site-a.test', tab, frameId: 0 };
  const who = classify(sender, SELF);
  eq([who.kind, who.url, who.topUrl, who.tabId, who.frameId], ['C', 'https://site-a.test/login', 'https://site-a.test/', 7, 0]);
  eq(kind({ ...sender, frameId: 4, url: 'https://sub.site-a.test/', origin: 'https://sub.site-a.test' }), 'C');
  eq(kind({ ...sender, url: 'https://u:p@site-a.test/x' }), 'C');
});

test('a sender that is not ours, or whose origin is not its URL, is refused', () => {
  const tab = { id: 7, url: 'https://site-a.test/' };
  const sender = { id: SELF.id, url: 'https://site-a.test/login', origin: 'https://site-a.test', tab, frameId: 0 };
  eq(kind({ ...sender, id: 'ponmlkjihgfedcbaponmlkjihgfedcba' }), null);
  eq(kind({ ...sender, id: undefined }), null);
  eq(kind({ ...sender, origin: 'null' }), null);
  eq(kind({ ...sender, origin: undefined }), null);
  eq(kind({ ...sender, origin: 'https://site-b.test' }), null);
  eq(kind({ ...sender, url: 'https://site-b.test@site-a.test/', origin: 'https://site-b.test' }), null);
  eq(kind({ ...sender, tab: undefined }), null);
  eq(kind({ ...sender, url: 'file:///tmp/a.html', origin: 'file://' }), null);
  eq(kind({ ...sender, url: undefined }), null);
  eq(kind(undefined), null);
});

test('the popup is exactly popup/popup.html with no tab', () => {
  const popup = { id: SELF.id, url: page('/popup/popup.html'), origin: SELF.origin };
  eq(kind(popup), 'P');
  eq(kind({ ...popup, tab: { id: 3 }, frameId: 0 }), null);
  eq(kind({ ...popup, url: page('/popup/popup.html?x') }), null);
  eq(kind({ ...popup, url: page('/popup/other.html') }), null);
  eq(kind({ ...popup, origin: 'chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba' }), null);
  eq(kind({ ...popup, url: `chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba/popup/popup.html` }), null);
});

test('the options page is exactly options/options.html as a top frame (frameId 0)', () => {
  const options = { id: SELF.id, url: page('/options/options.html'), origin: SELF.origin, tab: { id: 3 }, frameId: 0 };
  eq(kind(options), 'P');
  eq(kind({ ...options, tab: undefined }), 'P'); // sender.tab allowed, not needed (INT-11.12)
  eq(kind({ ...options, tab: undefined, frameId: undefined }), null);
  eq(kind({ ...options, tab: undefined, frameId: 2 }), null);
  eq(kind({ ...options, frameId: 2 }), null);
  eq(kind({ ...options, url: page('/options/options.html#x') }), null);
});

test('an in-page frame is ours under frames/, in a subframe of a tab', () => {
  const frame = { id: SELF.id, url: page('/frames/menu.html'), origin: SELF.origin, tab: { id: 3 }, frameId: 5 };
  eq(kind(frame), 'F');
  eq(kind({ ...frame, frameId: 0 }), null);
  eq(kind({ ...frame, tab: undefined }), null);
  eq(kind({ ...frame, frameId: undefined }), null);
  eq(kind({ ...frame, url: page('/frame/menu.html') }), null);
  eq(kind({ ...frame, url: page('/background.js') }), null);
});

// T68: the word step alone, over a stand-in list of 7,776 lines.
const LIST = Array.from({ length: WORDS }, (_, i) => `W${i}`);
const digest = (n) => {
  const d = new Uint8Array(32).fill(0xee); // bytes 8 to 31 take no part
  for (let i = 7; i >= 0; i--) {
    d[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return d;
};

test('the pairing words: N = 0 gives the first line, N = 7,775 the last, four times base 7,776', () => {
  eq(PAIRING, 'browser-bridge pairing v1');
  eq(pairingWords(digest(0n), LIST), ['w0', 'w0', 'w0', 'w0']);
  eq(pairingWords(digest(7775n), LIST), ['w7775', 'w0', 'w0', 'w0']);
  const n = 1n + 2n * 7776n + 3n * 7776n ** 2n + 4n * 7776n ** 3n + 5n * 7776n ** 4n; // a fifth digit is left out
  eq(pairingWords(digest(n), LIST), ['w1', 'w2', 'w3', 'w4']);
  eq(pairingWords(digest(2n ** 64n - 1n), LIST).length, 4); // the whole 64 bits, unsigned
  eq(pairingWords(digest(2n ** 64n - 1n), LIST)[0], `w${Number((2n ** 64n - 1n) % 7776n)}`);
});

const vault = (name, state, shown = false) => ({ name, state, shown });
const ok = (vaults, check = { vaults: [] }, more = {}) => ({ reach: 'ok', status: { vaults }, check, ...more });

test('INT-11.2: the Safari build is the manifest with browser_specific_settings.safari; any other is Chrome', () => {
  const safari = { browser_specific_settings: { safari: { strict_min_version: '18.4' } } };
  eq(target(safari), { name: 'Safari', minimum: '18.4', safari: true });
  eq(target({ minimum_chrome_version: '133' }), { name: 'Chrome', minimum: '133', safari: false });
  eq(target({ browser_specific_settings: { gecko: {} }, minimum_chrome_version: '133' }).safari, false);
  eq(target(undefined).safari, false);
});

test('E7-S7j: the Firefox build is the manifest with browser_specific_settings.gecko, at its strict_min_version', () => {
  const firefox = { browser_specific_settings: { gecko: { id: 'browser@larsal.invalid', strict_min_version: '140.0' } } };
  eq(target(firefox), { name: 'Firefox', minimum: '140.0', safari: false });
  eq(target({ ...firefox, minimum_chrome_version: '133' }).name, 'Firefox');
  eq(target({ browser_specific_settings: { safari: { strict_min_version: '18.4' }, gecko: {} } }).name, 'Safari');
});

test("INT-11.24's marks: no host, 44 and 45", () => {
  eq(marks('not-reachable'), ['failed', 'unknown', 'unknown']);
  eq(marks(44), ['done', 'failed', 'unknown']);
  eq(marks(45), ['done', 'done', 'failed']);
  eq(marks(undefined), ['failed', 'unknown', 'unknown']);
});

test('INT-11.23: too old, then no port, 44 or 45, then a session that ended', () => {
  eq(choose({ reach: 'too-old' }), { frame: 'not-reachable', tooOld: true });
  eq(choose({ reach: 'not-reachable' }), { frame: 'not-reachable', marks: marks('not-reachable') });
  eq(choose({ reach: 44 }), { frame: 'not-reachable', marks: marks(44) });
  eq(choose({ reach: 45 }), { frame: 'not-reachable', marks: marks(45) });
  eq(choose({ reach: 'ended' }), { frame: 'again' });
  eq(choose(undefined).frame, 'not-reachable');
  eq(choose({ error: 'not-reachable' }).frame, 'not-reachable');
});

test('INT-11.23: the locked row comes before the no-proof row; no vault comes before both', () => {
  const locked = ok([vault('Personal', 'locked', true), vault('Work', 'locked'), vault('Family', 'unlocked')], { error: 8 });
  eq(choose(locked), { frame: 'locked', vault: 'Personal', others: ['Work', 'Family'] });
  eq(choose(ok([vault('Personal', 'locked', true)], { error: 1 })), { frame: 'locked', vault: 'Personal', others: [] });
  eq(choose(ok([], { error: 8 })), { frame: 'no-vault' });
  eq(choose({ reach: 'ok', check: { error: 8 } }), { frame: 'no-vault' });
});

test('INT-11.23: error 8 with the shown vault unlocked is the first connection, with its words', () => {
  const words = ['harbor', 'quill', 'ember', 'forty-two'];
  const first = ok([vault('Work', 'locked'), vault('Personal', 'unlocked', true)], { error: 8 }, { words });
  eq(choose(first), { frame: 'first-connection', words, connecting: false, refused: false });
  eq(choose({ ...first, connecting: true, refused: true }).connecting, true);
  eq(choose({ ...first, refused: true }).refused, true);
  eq(choose({ ...first, words: undefined }).words, []);
  eq(choose(ok([vault('Personal', 'unlocked', true)], { vaults: [{ id: 'x' }] })), { frame: 'ready', vault: 'Personal' });
  // The shown vault decides; with none marked shown, the first one.
  eq(choose(ok([vault('Personal', 'unlocked'), vault('Work', 'locked')], { error: 8 })).frame, 'first-connection');
});

// E7-S7f: INT-11.23's last four rows, the popup's words for errors, codes and the generator.
test('INT-11.23: the picked entry, then the search text, then the Generator tab, else the matches', () => {
  const e = { vault: 'v', id: 'i' };
  eq(view({ entry: e, text: 'ne', tab: 'gen' }), 'entry');
  eq(view({ entry: null, text: 'ne', tab: 'gen' }), 'search');
  eq(view({ entry: null, text: ' ', tab: 'entries' }), 'search');
  eq(view({ entry: null, text: '', tab: 'gen' }), 'generator');
  eq(view({ entry: null, text: '', tab: 'codes' }), 'matches');
  eq(view({ entry: null, text: '', tab: 'entries' }), 'matches');
  eq(view(undefined), 'matches');
});

test("INT-11.22's error words, and the errors that read the state again", () => {
  eq(failure({ entries: [] }), null);
  eq(failure({}), null);
  for (const n of [1, 3, 4, 8, 41, 44, 45]) eq(failure({ error: n }), 'again');
  for (const why of ['not-reachable', 'ended', 'too-old']) eq(failure({ error: why }), 'again');
  eq(failure(undefined), 'again');
  eq([6, 15, 18, 34, 42, 43].map((n) => failure({ error: n })), ['MI11_65', 'MI11_66', 'MI11_67', 'MI11_68', 'MI11_69', 'MI11_70']);
  for (const n of [10, 12, 13, 14, 16, 17, 20, 33, 99]) eq(failure({ error: n }), 'MI11_71');
});

test('INT-11.27: summaries, and the code sections only for allowed matches with a code', () => {
  eq(entries({ entries: [{ id: 'a' }, null, 3] }), [{ id: 'a' }]);
  eq(entries({ error: 15 }), []);
  const a = { id: 'a', code: true, access: 'allowed' };
  eq(coded([a, { id: 'b', code: true, access: 'ask' }, { id: 'c', code: false, access: 'allowed' }]), [a]);
});

test("INT-11.30: FEA-02.15's bands, the bar and MI11-45's bits", () => {
  eq([0, 39, 40, 74, 75, 99, 100, 126].map(quality),
     ['MI11_102_a', 'MI11_102_a', 'MI11_102_b', 'MI11_102_b', 'MI11_102_c', 'MI11_102_c', 'MI11_102_d', 'MI11_102_d']);
  eq([strength(0), strength(65), strength(130), strength(500)], [0, 50, 100, 100]);
});

test('A code in two halves; a value in runs, each digit and sign alone', () => {
  eq([spaced('123456'), spaced('12345678'), spaced('1234'), spaced(undefined)], ['123\u2009456', '1234\u20095678', '1234', '']);
  eq(runs('ab12!c d'), [['', 'ab'], ['d', '1'], ['d', '2'], ['s', '!'], ['', 'c d']]);
  eq(runs(''), []);
});

test('MI11-39: the seconds left and the bar of a code', () => {
  eq(countdown(30_000, 30, 10_000), { left: 20, share: 2 / 3 });
  eq(countdown(30_000, 30, 29_001), { left: 1, share: 999 / 30_000 });
  eq(countdown(30_000, 30, 31_000), { left: 0, share: 0 });
});

test("INT-11.40: the Vaults line's open and locked names", () => {
  const status = { vaults: [vault('Personal', 'unlocked', true), vault('Work', 'locked'), vault('Family', 'locked')] };
  eq(vaultNames(status), { unlocked: ['Personal'], locked: ['Work', 'Family'] });
  eq(vaultNames(undefined), { unlocked: [], locked: [] });
});

test("R4-3: a name in a message: its direction controls removed, wrapped in U+2068 and U+2069", () => {
  eq(isolated('Personal'), '\u2068Personal\u2069');
  eq(isolated('\u202Eevil'), '\u2068evil\u2069'); // an override (C1R3-1, C2R3-3)
  eq(isolated('x\u2069\u202Eevil'), '\u2068xevil\u2069'); // a stray PDI would close the wrapper early (C1R3-1)
  eq(isolated('x\u2067evil'), '\u2068xevil\u2069'); // an unmatched isolate would run to the end of the line
  eq(isolated('a\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069b'), '\u2068ab\u2069'); // every one of them
  eq(isolated('\u200E\u200F\u061C\u05D0 $$ $1'), '\u2068\u200E\u200F\u061C\u05D0 $$ $1\u2069'); // the rest stays
  eq([isolated(''), isolated(null), isolated(undefined), isolated(7)], ['\u2068\u2069', '\u2068\u2069', '\u2068\u2069', '\u20687\u2069']);
});

test('INT-01.33: the search text is cut to 256 characters, as Larsal counts them', () => {
  eq(MAX_SEARCH, 256);
  eq(clip('x'.repeat(300)).length, 256);
  eq(clip('x'.repeat(256)), 'x'.repeat(256));
  const astral = '😀'.repeat(300); // 300 characters, 600 UTF-16 units
  eq([...clip(astral)].length, 256);
  eq(clip(undefined), '');
});

test('The page URL a request carries: http or https only', () => {
  eq(webPage('https://site-a.test/login?x=1'), 'https://site-a.test/login?x=1');
  eq(webPage('http://site-a.test/'), 'http://site-a.test/');
  for (const url of ['chrome://extensions/', 'file:///etc/hosts', 'about:blank', 'https://', '', null, 3]) eq(webPage(url), null);
});

test("INT-01.34: password.generate's fields: the chips' options, or a passphrase with none", () => {
  eq(generation({ kind: 'passphrase', options: { length: 9 } }), { kind: 'passphrase' });
  eq(generation({ kind: 'password', options: { length: 20, classes: ['digits', 'upper', 'x'], exclude_lookalike: true, y: 1 } }),
     { kind: 'password', options: { length: 20, classes: ['upper', 'digits'], exclude_lookalike: true } });
  eq(generation({}), { kind: 'password', options: {} });
});

// The routing table's rows of lookup.js, with a stand-in request that records what goes to Larsal. Larsal answers
// the three `disconnect`s with a reply, error 1, then error 8 (R4-4).
const sent = [];
let forgot = 0;
const session = { proven: false };
const disconnects = [{ type: 'disconnect' }, { error: 1 }, { error: 8 }];
const rows = new Map(lookups({
  request: (type, fields = {}, how = {}) => {
    sent.push([type, fields, how]);
    if (type === 'check') session.proven = true;
    return Promise.resolve(type === 'disconnect' ? disconnects[sent.filter((s) => s[0] === 'disconnect').length - 1] : { type });
  },
  ready: () => Promise.resolve(session),
  forget: () => {
    forgot++;
    return Promise.resolve();
  },
}));
const route = (name, m) => rows.get(name)[1](m);
await route('popup.search', { text: 'y'.repeat(300) });
await route('popup.search', { text: '' });
await route('popup.matches', { url: 'https://site-a.test/login' });
await route('popup.matches', { url: 'chrome://extensions/' });
await route('popup.get', { url: 'https://site-a.test/', vault: 'V', id: 'I', password: 'no' });
await route('popup.code', { url: 'https://site-a.test/', vault: 'V', id: 'I' });
const forgets = []; // the keys deleted after each `disconnect`'s answer (R4-4)
for (const _ of disconnects) {
  const before = forgot;
  await route('options.disconnect', {});
  forgets.push(forgot - before);
}
test('lookup.js: P senders only; the proof first; each request with its fields and nothing else', () => {
  eq([...rows].map(([name, [who]]) => [name, who]), [
    ['popup.matches', ['P']], ['popup.recent', ['P']], ['popup.search', ['P']], ['popup.get', ['P']],
    ['popup.code', ['P']], ['popup.generate', ['P']], ['popup.lock', ['P']], ['options.disconnect', ['P']]]);
  eq(sent[0], ['check', {}, { prove: true }]);
  eq(sent[1][0], 'logins.search');
  eq([...sent[1][1].text].length, 256); // INT-01.33: a 300-character search sends 256
  eq(sent[2], ['logins.find', { url: 'https://site-a.test/login', top_url: 'https://site-a.test/login' }, {}]);
  eq(sent[3], ['logins.get', { url: 'https://site-a.test/', top_url: 'https://site-a.test/', ids: [{ vault: 'V', id: 'I' }] }, { waits: true }]);
  eq(sent[4], ['code.get', { url: 'https://site-a.test/', top_url: 'https://site-a.test/', vault: 'V', id: 'I' }, { waits: true }]);
  eq(sent.slice(5).map((s) => s[0]), ['disconnect', 'disconnect', 'disconnect']);
  eq(sent.length, 8); // no request for an empty search or a page that is not http or https
  eq(forgets, [1, 0, 1]); // INT-11.40 (R4-4): the reply deletes the key, error 1 keeps it, error 8 deletes it
});

// E7-S7g: content/fields.js is a classic file (a content script cannot import), so load() runs it.
load('../content/fields.js');
const { sort, visible } = globalThis.larsalFields;
const input = (type, autocomplete = '', group = 'form', seen = true) =>
  ({ type, tokens: autocomplete.split(' '), group, visible: seen });

test('INT-11.16: one password field is a sign-in, its user name the named field, else the nearest before it', () => {
  eq(sort([input('text'), input('email'), input('password')]), { signIns: [{ user: 1, password: 2 }], newPasswords: [], codes: [] });
  eq(sort([input('text', 'username'), input('text'), input('password')]).signIns, [{ user: 0, password: 2 }]);
  eq(sort([input('email', 'section-a email'), input('text'), input('password', 'current-password')]).signIns, [{ user: 0, password: 2 }]);
  eq(sort([input('password'), input('text')]).signIns, [{ user: null, password: 0 }]); // after it: not its user name
  eq(sort([input('search'), input('checkbox'), input('password')]).signIns, [{ user: null, password: 2 }]);
  eq(sort([input('text', '', 'other form'), input('password')]).signIns, [{ user: null, password: 1 }]);
  eq(sort([input('text', '', 'a'), input('password', '', 'a'), input('text', '', 'b'), input('password', '', 'b')]).signIns,
     [{ user: 0, password: 1 }, { user: 2, password: 3 }]);
  eq(sort([input('text'), input('checkbox')]), { signIns: [], newPasswords: [], codes: [] });
});

test('INT-11.16: a new password by its word or by a second password field; a code by its word alone', () => {
  eq(sort([input('text'), input('password', 'new-password')]), { signIns: [], newPasswords: [1], codes: [] });
  eq(sort([input('text'), input('password'), input('password')]), { signIns: [], newPasswords: [1, 2], codes: [] });
  for (const type of ['text', 'tel', 'number', 'password']) {
    eq(sort([input(type, 'one-time-code')]), { signIns: [], newPasswords: [], codes: [0] });
  }
  eq(sort([input('hidden', 'one-time-code')]).codes, []);
  eq(sort([input('text', 'one-time-code'), input('password')]).signIns, [{ user: null, password: 1 }]); // never a user name
  eq(sort([input('password'), input('password', 'one-time-code')]), { signIns: [{ user: null, password: 0 }], newPasswords: [], codes: [1] });
});

test('INT-11.16, T34: a hidden field is no field, and takes no part in what the others are', () => {
  eq(sort([input('text'), input('password', '', 'form', false)]), { signIns: [], newPasswords: [], codes: [] });
  eq(sort([input('text', 'username', 'form', false), input('password')]).signIns, [{ user: null, password: 1 }]);
  eq(sort([input('password'), input('password', '', 'form', false)]).signIns, [{ user: null, password: 0 }]);
  eq(sort([input('text', 'one-time-code', 'form', false)]).codes, []);
  const at = { shown: true, box: [10, 20, 300, 30], page: [800, 2000] };
  eq(visible(at), true);
  eq(visible({ ...at, box: [10, 1900, 300, 30] }), true); // further down the page
  eq(visible({ ...at, shown: false }), false); // opacity 0, display none, visibility hidden (its own or around it)
  for (const box of [[10, 20, 0, 0], [10, 20, 300, 1], [-400, 20, 300, 30], [10, -90, 300, 30], [900, 20, 300, 30], [10, 2100, 300, 30]]) {
    eq(visible({ ...at, box }), false);
  }
  eq(visible({ ...at, hit: false }), false); // clipped away by what is around it
});

test('F-459, T77: a frame page is F by the static origin Chromium reports (test_fill.py), never by a dynamic one', () => {
  const dynamic = 'chrome-extension://2f0c3b1e-5a4d-4c6b-9e8f-0123456789ab';
  const frame = { id: SELF.id, url: page('/frames/fill-menu.html#00'), origin: SELF.origin, tab: { id: 3 }, frameId: 5 };
  eq(kind(frame), 'F');
  eq(kind({ ...frame, origin: dynamic }), null);
  eq(kind({ ...frame, url: `${dynamic}/frames/fill-menu.html#00` }), null);
  eq(kind({ ...frame, url: `${dynamic}/frames/fill-menu.html#00`, origin: dynamic }), null);
});

test("Option A's letter tile: its hue and first letter from the title alone", () => {
  eq(letter('GitHub'), [...'GitHub'].reduce(([h], c) => [(h * 31 + c.charCodeAt(0)) % 360, 'G'], [0]));
  eq(letter(''), [0, '']);
  eq(letter(undefined), [0, '']);
  eq(letter('😀 x')[1], '😀');
});

// menu.js where MessageSender names no document (Safari): a stand-in browser with one tab, whose content script takes
// every fill, and a stand-in Larsal with one entry for every page.
const told = []; // [type, options, message] of each message to the tab
const events = () => {
  const all = [];
  return { addListener: (f) => all.push(f), fire: (...args) => Promise.all(all.map((f) => f(...args))) };
};
let random = 0;
globalThis.crypto = { getRandomValues: (b) => b.fill(++random) };
globalThis.browser = {
  action: { getBadgeText: async () => '', setBadgeText: async () => {}, openPopup: async () => {} },
  commands: { onCommand: events() },
  runtime: { onInstalled: events() },
  storage: { local: { get: async () => ({ options: { load: true } }) }, onChanged: events() },
  tabs: {
    onActivated: events(), onRemoved: events(), onUpdated: events(), query: async () => [{ id: 1 }], get: async () => ({ active: true }),
    sendMessage: async (id, m, to) => {
      told.push([m.type, to, m]);
      return { filled: true, ok: true, shown: true, codes: 1 };
    },
  },
};
const { menus } = await import('../menu.js');
const larsal = {
  ready: async () => ({ proven: true }),
  request: async (type) => ({ entries: [{ vault: 'V', id: 'I', title: 'T', username: 'u', access: 'allowed', password: 'p' }], vaults: [], type }),
};
const started = (more = {}) => new Map(menus({ ...larsal, ...more }).rows.map(([name, [, act]]) => [name, act]));
const url = 'https://site-a.test/login';
const pageSide = { kind: 'C', tabId: 1, frameId: 0, url, origin: 'https://site-a.test', topUrl: url };
const frameSide = (frameId) => ({ kind: 'F', tabId: 1, frameId, topUrl: url });
const turns = async () => {
  for (let i = 0; i < 50; i++) await null;
};
let menu = started();
const fills = []; // how many `fill`s went out after each step
const step = async (act) => {
  await act();
  await turns();
  fills.push(told.filter(([type]) => type === 'fill').length);
};
const oneForm = { signIns: 1, newPasswords: 0, codes: 0, forms: {} };
await step(() => menu.get('fields.found')(oneForm, pageSide));
await step(() => menu.get('fields.found')(oneForm, pageSide)); // the same document again
await step(() => browser.tabs.onUpdated.fire(1, { status: 'loading' }, { url }));
await step(() => menu.get('fields.found')(oneForm, pageSide)); // the page loaded again
const { token: ticket } = await menu.get('menu.open')({ kind: 'signIn' }, pageSide);
const readied = await menu.get('frame.ready')({ token: ticket }, frameSide(5));
await step(() => menu.get('frame.pick')({ token: ticket, index: 0, x: 1, y: 1 }, frameSide(6))); // another frame
const taken = await menu.get('frame.ready')({ token: ticket }, frameSide(5));
const second = await menu.get('menu.open')({ kind: 'signIn' }, pageSide);
await menu.get('frame.ready')({ token: second.token }, frameSide(7));
menu = started(); // the background was started anew under the open menu
told.length = 0;
await step(() => menu.get('frame.pick')({ token: second.token, index: 0, x: 1, y: 1 }, frameSide(7)));
const undead = told.map(([type, to, m]) => [type, to ?? null, m.token]);
test('menu.js in a browser that names no document: one fill a page load, a token for one frame, no dead menu', () => {
  eq(fills, [1, 1, 1, 2, 2, 0]);
  eq([ticket.length, readied.entries], [32, [{ title: 'T', username: 'u', code: false }]]);
  eq(taken, undefined); // the other frame's message ended the token (INT-11.19)
  eq(undead, [['frame.hide', null, second.token]]); // to the whole tab
});

// The page has a code field too: after a pick in the menu, for an entry in each state.
const shows = [];
for (const access of ['ask', 'allowed']) {
  menu = started({ request: async (type) => ({
    vaults: [], entries: [{ vault: 'V', id: 'I', title: 'T', username: 'u', access, password: 'p', code: type === 'logins.get' ? '123456' : true }],
  }) });
  const { token } = await menu.get('menu.open')({ kind: 'signIn' }, pageSide);
  await menu.get('frame.ready')({ token }, frameSide(8));
  told.length = 0;
  await menu.get('frame.pick')({ token, index: 0, x: 1, y: 1 }, frameSide(8));
  await turns();
  shows.push(told.map(([type]) => type).filter((type) => type !== 'frame.hide'));
}
test('INT-11.31, INT-11.32: after a pick the code frame comes by itself only for an entry Larsal gives without asking', () => {
  eq(shows, [['menu.check', 'fill'], ['menu.check', 'fill', 'frame.show']]);
});

// The browser is done with a frame's page: one that asked for its content, and one the web page's policy kept out.
const badges = [];
browser.action.setBadgeText = async ({ text }) => void badges.push(text);
const ends = [];
for (const loads of [true, false]) {
  menu = started();
  told.length = badges.length = 0;
  const { token } = await menu.get('menu.open')({ kind: 'signIn' }, pageSide);
  if (loads) await menu.get('frame.ready')({ token }, frameSide(9));
  await menu.get('frame.close')({ token, silent: true }, pageSide);
  await turns();
  ends.push([badges.join(), told.map(([type, , m]) => [type, m.token === token])]);
}
test('INT-11.18: a menu whose frame page never loads closes, and the toolbar says so', () => {
  eq(ends, [['', []], ['!', [['frame.hide', true]]]]);
});

if (failed.length) throw new Error(`pure: ${failed.length} failed: ${failed.join('; ')}`);
print(`pure: all passed`);
