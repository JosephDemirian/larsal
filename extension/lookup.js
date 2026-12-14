// The popup's and the options page's requests to Larsal (INT-11.27 to INT-11.30, INT-11.40; story E7-S7f): one
// row each in background.js's routing table (INT-11.12), for P senders only. Each makes sure the session is
// proven (INT-01.28, as fields.found does), asks Larsal once and hands Larsal's reply to the page that asked. It
// keeps nothing: no reply, no value, no cache (INT-11 "Parts", INT-11.15), so the background holds nothing of
// the popup once it closes. Pure apart from the functions it is given: tested under macOS's jsc
// (extension/test/pure_test.js).

/** INT-01.33: the most characters `logins.search` takes (Larsal counts Unicode scalar values). */
export const MAX_SEARCH = 256;

/** The search text Larsal is sent: at most the first 256 characters of `text`. */
export function clip(text) {
  return [...String(text ?? '')].slice(0, MAX_SEARCH).join('');
}

/** The page URL a request may carry: an http or https URL (the pages Larsal matches, INT-02.13), else null. */
export function webPage(url) {
  return typeof url === 'string' && /^https?:\/\/[^/?#\s]+/i.test(url) ? url : null;
}

/** FEA-02's class ids, the generator's chips A–Z, a–z, 0–9, !@#$ and Äéß (INT-01.34). */
const CLASSES = ['upper', 'lower', 'digits', 'special', 'extended'];

/** `password.generate`'s fields from the popup's message: a password with the chips' options, or a passphrase. */
export function generation(m) {
  if (m?.kind === 'passphrase') return { kind: 'passphrase' };
  const o = m?.options ?? {};
  const options = {};
  if (Number.isInteger(o.length)) options.length = o.length;
  if (Array.isArray(o.classes)) options.classes = CLASSES.filter((c) => o.classes.includes(c));
  if (typeof o.exclude_lookalike === 'boolean') options.exclude_lookalike = o.exclude_lookalike;
  return { kind: 'password', options };
}

/** One entry reference {vault, id} from the popup's message (Larsal checks both, INT-01.30). */
const entry = (m) => ({ vault: String(m?.vault ?? ''), id: String(m?.id ?? '') });

/**
 * The routing table's rows: [route, [senders, handler]]. `request(type, fields, how)` is background.js's
 * request, `ready()` its session, `forget()` deletes the identification key (INT-11.6, INT-11.40).
 */
export function lookups({ request, ready, forget }) {
  async function asked(type, fields, how) {
    const s = await ready();
    if (!s.proven) await request('check', {}, { prove: true });
    return request(type, fields, how);
  }
  // The page's own URL as both url and top_url: the popup acts for the active tab's top frame (INT-11.13).
  function forPage(m, type, fields, how) {
    const url = webPage(m?.url);
    return url ? asked(type, { url, top_url: url, ...fields }, how) : Promise.resolve({ error: 15 });
  }
  function search(m) {
    const text = clip(m?.text);
    return text ? asked('logins.search', { text }) : Promise.resolve({ entries: [] });
  }
  // INT-11.40: on the reply, or on error 8 (this key is in no vault the request may use), the key is deleted.
  async function disconnect() {
    const reply = await asked('disconnect', {});
    if (!Object.hasOwn(reply, 'error') || reply.error === 8) await forget();
    return reply;
  }
  return [
    ['popup.matches', [['P'], (m) => forPage(m, 'logins.find', {})]],
    ['popup.recent', [['P'], () => asked('logins.recent', {})]],
    ['popup.search', [['P'], search]],
    // logins.get and code.get may wait for Larsal's site access prompt (INT-02.18): no 60 s wait.
    ['popup.get', [['P'], (m) => forPage(m, 'logins.get', { ids: [entry(m)] }, { waits: true })]],
    ['popup.code', [['P'], (m) => forPage(m, 'code.get', entry(m), { waits: true })]],
    ['popup.generate', [['P'], (m) => asked('password.generate', generation(m))]],
    ['popup.lock', [['P'], () => asked('lock', {})]],
    ['options.disconnect', [['P'], disconnect]],
  ];
}
