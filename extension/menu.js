// Larsal on the page, the background's part (story E7-S7g): the fields a page reports, the badge and "Fill when a page
// loads" (INT-11.14, INT-11.42), the in-page fill menu and one-time code frame with their tokens (INT-11.19, INT-11.31,
// INT-11.32, INT-11.35), the popup's Fill (INT-11.13) and the keyboard commands (INT-11.41).
//
// Who acts where: a page's address, its frame and its tab come from runtime.MessageSender alone (`who`, routes.js),
// never from a message; the one thing taken from a page is where its form sends (`form_url`, INT-11.11). A password or
// a code is in here only between Larsal's reply and the one `fill` message to that one frame (INT-11.15): no variable
// of this module outlives the call with it.
//
// What it keeps, in memory only, per tab: the open frame's token with the summaries that frame shows, until the frame
// closes; the fields each document reported; the ids of the entry last filled, never its title or a value, until the
// tab closes or goes to another host or a vault locks; and the badge's count, for after a `!` (INT-11.18).

import { webPage } from './lookup.js';
import { entries } from './popup/state.js';
import { webOrigin } from './routes.js';

const LIFE = 10 * 60_000; // INT-11.19: a token's longest life, and how long a filled entry's code waits for its field
const DEFAULTS = { menu: true, load: false }; // INT-11.40's, as options.js: storage.local holds them after a click only

/** A new token of INT-11.19: 16 random bytes, as hex. */
const fresh = () => [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('');
/** The host of a page's URL (with its port), or null for a page that is not http or https. */
const host = (url) => webOrigin(url)?.replace(/^https?:\/\//, '') ?? null;
const same = (a, b) => a.vault === b.vault && a.id === b.id;
const text = (value) => (typeof value === 'string' ? value : '');
const count = (n) => (Number.isInteger(n) && n > 0 ? n : 0);

/**
 * `request(type, fields, how)` and `ready()` are background.js's. Returns {rows, opened, locked}: the routing table's
 * rows (INT-11.12), what the popup shows on opening, and Larsal's `locked` notice (INT-01.46).
 */
export function menus({ request, ready }) {
  const tabs = new Map();
  function of(id) {
    if (!tabs.has(id)) tabs.set(id, { open: null, turn: 0, frames: new Map(), focus: null, filled: null, next: null, loaded: null, badge: '', view: null });
    return tabs.get(id);
  }

  async function options() {
    const kept = await browser.storage.local.get('options').catch(() => ({}));
    return { ...DEFAULTS, ...kept.options };
  }

  /** One message to the content script of one frame, by its document where the browser names it (INT-11.12). */
  function tell(who, message) {
    const to = who.documentId === undefined ? { frameId: who.frameId } : { frameId: who.frameId, documentId: who.documentId };
    return browser.tabs.sendMessage(who.tabId, message, to).catch(() => null);
  }

  /** Larsal's answer about the page in `at` ({who, form}), on a proven session; a failure comes as its `error`. */
  async function ask(type, at, fields = {}, how = {}) {
    try {
      const s = await ready();
      if (!s.proven) await request('check', {}, { prove: true });
      const form = webPage(at.form);
      return await request(type, { url: at.who.url, top_url: at.who.topUrl, ...(form && { form_url: form }), ...fields }, how);
    } catch (e) {
      return { error: e?.reach ?? 'not-reachable' };
    }
  }

  /** The shown vault's name, as the popup names it; null when none is open. */
  async function vault() {
    const status = await request('status').catch(() => null);
    const list = Array.isArray(status?.vaults) ? status.vaults : [];
    const shown = list.find((v) => v.shown) ?? list[0];
    return shown ? text(shown.name) : null;
  }

  // ---- The fields of a page (INT-11.12, fields.found) ----

  /** INT-11.13's note of one frame: who sent it, how many fields of each kind it has, and where its forms send. */
  async function found(m, who) {
    const tab = of(who.tabId);
    const forms = m?.forms ?? {};
    const note = {
      who, signIns: count(m?.signIns), codes: count(m?.codes), loaded: m?.loaded === true,
      forms: { signIns: forms.signIns, codes: forms.codes },
    };
    tab.frames.set(who.frameId, note);
    if (typeof m?.focus === 'string') tab.focus = { who };
    const { menu, load } = await options();
    if (typeof m?.focus === 'string' || m?.asked === true) return { menu };
    if (who.frameId === 0) await badge(tab, note, load).catch(() => {});
    if (menu && note.codes) follow(tab, note);
    return Number.isInteger(m?.signIns) ? { menu } : {};
  }

  /** Whether a check failed on the tab's page: its badge says `!` until the popup opens or the page changes. */
  const closed = async (id) => (await browser.action.getBadgeText({ tabId: id }).catch(() => '')) === '!';

  /** INT-11.42's count for a top frame, and INT-11.14's fill when the user turned it on. */
  async function badge(tab, note, load) {
    const { who, forms } = note;
    const s = await ready();
    if (!s.proven) await request('check', {}, { prove: true });
    if (!s.proven) return;
    const list = entries(await ask('logins.find', { who, form: forms.signIns }));
    // Another document meanwhile? A navigation inside the same one forgets its note too (tabs.onUpdated): ask it then.
    if (tab.frames.get(0)?.who.documentId !== who.documentId && !(await tell(who, { type: 'fields' }))) return;
    tab.badge = list.length ? String(list.length) : '';
    if (!(await closed(who.tabId))) await browser.action.setBadgeText({ tabId: who.tabId, text: tab.badge });
    // The top frame, https, one visible sign-in form, exactly one entry Larsal gives without asking, once a document.
    const once = who.documentId ?? who.url; // Safari names no document: the URL stands for it until the next load
    if (!load || !who.url.startsWith('https:') || note.signIns !== 1 || note.loaded || tab.loaded === once) return;
    if (list.length !== 1 || list[0].access !== 'allowed') return;
    tab.loaded = once;
    give({ who, form: forms.signIns }, list[0], { load: true }, () => true);
  }

  // ---- The in-page frames (INT-11.19, INT-11.31, INT-11.32, INT-11.35) ----

  const live = (rec) => tabs.get(rec.at.who.tabId)?.open === rec;

  /** Ends a frame's token, and takes the frame from the page; `back`: the focus returns to its field. */
  function end(rec, back = false) {
    if (!live(rec)) return;
    of(rec.at.who.tabId).open = null;
    tell(rec.at.who, { type: 'frame.hide', token: rec.token, back });
  }

  /** INT-11.18: a check failed, so the frame closes, nothing fills, and the toolbar says so (INT-11.42). */
  function doubt(rec) {
    if (!live(rec)) return;
    end(rec);
    browser.action.setBadgeText({ tabId: rec.at.who.tabId, text: '!' }).catch(() => {});
  }

  /**
   * The frame for a field of `kind` in the page `at`, or {} for none: what it shows comes from logins.find now. The
   * fill menu opens whatever Larsal answers (INT-11.31); the code frame when there is an entry whose code it can ask
   * for: the one last filled in this tab, else the first match with a code, else the one last filled although it does
   * not fit this frame, which Larsal then refuses.
   */
  async function offer(kind, at, only) {
    if (kind !== 'signIn' && kind !== 'code') return {}; // a new-password field is E7-S7h's
    const tab = of(at.who.tabId);
    const turn = ++tab.turn;
    const [answer, name] = await Promise.all([ask('logins.find', at), vault()]);
    if (turn !== tab.turn || answer.error === 'ended') return {}; // a newer frame, or INT-11.10
    const list = entries(answer);
    if (kind === 'signIn') return issue('fill-menu', at, { list, vault: name, error: answer.error });
    const last = tab.filled;
    const entry = only
      ? list.find((e) => same(e, only) && e.code === true && e.access === 'allowed')
      : list.find((e) => last && same(e, last) && e.code === true) ?? list.find((e) => e.code === true) ?? (last?.code ? last : undefined);
    const failed = answer.error !== undefined && answer.error !== 15 && !only;
    if (failed) return issue('one-time-code', at, { vault: name, error: answer.error });
    return entry ? issue('one-time-code', at, { entry, vault: name }) : {};
  }

  /** INT-11.19, INT-11.35: one token for one frame of one page; the tab's frame before it closes. */
  function issue(page, at, what) {
    const tab = of(at.who.tabId);
    if (tab.open) end(tab.open);
    const rec = { ...what, page, at, token: fresh(), tied: null, busy: false, born: Date.now() };
    tab.open = rec;
    return { token: rec.token, page };
  }

  /**
   * The open frame a message of an in-page frame speaks for (INT-11.19), or undefined, and then nothing is done: its
   * tab's live token, from the frame it is tied to. A second `frame.ready`, another frame with the token, or a token
   * older than ten minutes ends it.
   */
  function owned(m, who, first = false) {
    const rec = tabs.get(who.tabId)?.open;
    // The background was started anew under this frame (Safari unloads an idle one): its page's side, which knows the
    // token, takes it away, rather than a menu that no click moves.
    if (!rec) browser.tabs.sendMessage(who.tabId, { type: 'frame.hide', token: m?.token }).catch(() => {});
    if (!rec || m?.token !== rec.token) return undefined;
    const mine = first ? !rec.tied : rec.tied?.frameId === who.frameId && rec.tied.documentId === who.documentId;
    if (mine && Date.now() - rec.born < LIFE) {
      rec.tied ??= { frameId: who.frameId, documentId: who.documentId };
      return rec;
    }
    end(rec);
    return undefined;
  }

  async function open(m, who) {
    if (!(await options()).menu) return {};
    return offer(m?.kind, { who, form: m?.form_url });
  }

  /** Opens a frame the background starts itself, at the field its content script names. */
  async function show(at, offered) {
    const rec = of(at.who.tabId).open;
    if (!offered.token || rec?.token !== offered.token) return;
    const there = await tell(at.who, { type: 'frame.show', ...offered, origin: at.who.origin });
    if (!there?.shown) end(rec);
  }

  async function first(m, who) {
    const rec = owned(m, who, true);
    if (!rec) return undefined;
    if (rec.page === 'one-time-code') return rec.entry ? code(rec) : { error: rec.error, vault: rec.vault };
    const list = rec.list.map((e) => ({ title: text(e.title), username: text(e.username), code: e.code === true }));
    return { entries: list, vault: rec.vault, error: rec.error };
  }

  /** The code frame's entry and its code now (INT-02.23: Larsal gives it only for an entry kept for this page). */
  async function code(rec) {
    const { vault: name, entry, at } = rec;
    const got = await ask('code.get', at, { vault: entry.vault, id: entry.id }, { waits: true });
    if (!live(rec)) return undefined;
    if (got.error === 'ended') return void end(rec); // INT-11.10
    const shown = { vault: name, title: text(entry.title), username: text(entry.username) };
    if (Object.hasOwn(got, 'error')) return { ...shown, error: got.error };
    return { ...shown, code: text(got.code), period: count(got.period) || 30, remaining: count(got.remaining) };
  }

  /** A pick (INT-11.13): INT-11.18's checks by the page's content script first, then Larsal, then the one fill. */
  async function pick(m, who) {
    const rec = owned(m, who);
    if (!rec || rec.busy) return undefined;
    rec.busy = true;
    const { at } = rec;
    const checked = await tell(at.who, { type: 'menu.check', token: rec.token, x: m.x, y: m.y });
    if (!live(rec)) return undefined;
    if (checked?.ok !== true) return void (checked ? doubt(rec) : end(rec)); // no answer: the page is gone
    let reply;
    if (rec.page === 'one-time-code') {
      await tell(at.who, { type: 'fill.code', token: rec.token, origin: at.who.origin, code: text(m.code) });
      reply = {};
    } else {
      const entry = rec.list[m.index];
      reply = entry ? await give(at, entry, { token: rec.token }, () => live(rec)) : {};
    }
    rec.busy = false;
    if (Object.hasOwn(reply, 'error') && reply.error !== 'ended') return { error: reply.error, vault: await vault() };
    end(rec);
    return undefined;
  }

  /**
   * logins.get for one entry and the `fill` message to the one frame in `at` (INT-11.15): only its user name and
   * password, whatever else Larsal's reply holds (INT-02.21). Nothing is sent once `still` says the frame closed.
   */
  async function give(at, entry, more, still) {
    const got = await ask('logins.get', at, { ids: [{ vault: entry.vault, id: entry.id }] }, { waits: true });
    if (!still()) return {};
    if (Object.hasOwn(got, 'error')) return { error: got.error };
    const full = entries(got).find((e) => same(e, entry));
    if (!full) return { error: 15 };
    const done = await tell(at.who, {
      type: 'fill', ...more, origin: at.who.origin, username: text(full.username), password: text(full.password),
    });
    if (!done?.filled) return {};
    // The lead's (c): this tab's next code field is this entry's, by its ids alone.
    const tab = of(at.who.tabId);
    const ids = { vault: entry.vault, id: entry.id, code: typeof full.code === 'string' };
    tab.filled = { ...ids, host: host(at.who.topUrl) };
    // INT-11.31: after a pick, the next code field on the same host gets the code frame at once, in this page too.
    tab.next = ids.code && more.token ? { ...ids, host: host(at.who.url), since: Date.now() } : null;
    if (tab.next && done.codes) follow(tab, { who: at.who, forms: tab.frames.get(at.who.frameId)?.forms ?? {} });
    return { filled: true };
  }

  /** INT-11.31, INT-11.32: the code frame at once for the entry just picked, when Larsal gives its code without asking. */
  async function follow(tab, { who, forms }) {
    const { next } = tab;
    if (!next || next.host !== host(who.url)) return;
    tab.next = null;
    if (Date.now() - next.since >= LIFE) return;
    const at = { who, form: forms.codes };
    show(at, await offer('code', at, next));
  }

  async function size(m, who) {
    const rec = owned(m, who);
    if (rec) tell(rec.at.who, { type: 'frame.size', token: rec.token, height: count(m.height) });
  }

  /** INT-11.31: the view the next popup opens on. */
  async function view(m, who) {
    if (owned(m, who) && ['search', 'generator'].includes(m.view)) of(who.tabId).view = m.view;
  }

  /**
   * The frame closed itself (Escape, or it saw that something covers it), or its content script closed it; or that one
   * says that the browser is done with the frame page (`silent`): when no page asked for this frame's content, none came.
   */
  async function close(m, who) {
    const rec = who.kind === 'F' ? owned(m, who) : tabs.get(who.tabId)?.open;
    if (!rec || m?.token !== rec.token || (who.kind === 'C' && rec.at.who.frameId !== who.frameId)) return;
    if (m.silent === true && rec.tied) return;
    if (m.doubt === true || m.silent === true) doubt(rec); // the user's way is the popup then (MI11-63)
    else end(rec, who.kind === 'F');
  }

  // ---- The popup and the keyboard (INT-11.13, INT-11.23, INT-11.41) ----

  async function active() {
    const [tab] = await browser.tabs.query({ active: true, lastFocusedWindow: true }).catch(() => []);
    return tab?.id;
  }

  /**
   * INT-11.13's frame of a tab for a fill of `what` ("signIns" or "codes"): the frame whose document last had the focus
   * in a field of Larsal's, else the top frame. Each is asked to report its fields now, so what counts is its own
   * MessageSender; null when neither has the field.
   */
  async function place(tab, id, what) {
    for (const who of [tab.focus?.who, { tabId: id, frameId: 0 }]) {
      if (!who || !(await tell(who, { type: 'fields' }))) continue;
      const note = tab.frames.get(who.frameId);
      if (note?.[what]) return { who: note.who, form: note.forms[what] };
    }
    return null;
  }

  /** The popup's Fill, Fill sign-in and Fill code; {filled} tells the popup whether to close. */
  async function popupFill(m) {
    const id = await active();
    if (id === undefined) return { filled: false };
    const entry = { vault: text(m?.vault), id: text(m?.id) };
    const what = m?.what === 'code' ? 'codes' : 'signIns';
    const at = await place(of(id), id, what);
    if (!at) return { filled: false };
    if (what === 'signIns') return { filled: false, ...(await give(at, entry, {}, () => true)) };
    const got = await ask('code.get', at, entry, { waits: true });
    if (Object.hasOwn(got, 'error')) return { error: got.error };
    const done = await tell(at.who, { type: 'fill.code', origin: at.who.origin, code: text(got.code) });
    return { filled: done?.filled === true };
  }

  /** What the popup shows on this tab: MI11-63 once after a failed check, and the view a frame asked for. */
  async function opened() {
    const id = await active();
    const tab = tabs.get(id);
    if (!tab) return {};
    const covered = await closed(id);
    if (covered) await browser.action.setBadgeText({ tabId: id, text: tab.badge }).catch(() => {});
    const { view: on } = tab;
    tab.view = null;
    return { ...(covered && { covered }), ...(on && { view: on }) };
  }

  /**
   * The keyboard commands (INT-11.41). "Fill the best match" fills logins.find's first entry at once, where the
   * popup's Fill fills (INT-11.13): the frame whose field last had the focus, an iframe too, where no in-page frame
   * ever shows (R3-1), else the top frame. Larsal asks the user first where that iframe is of another site than the
   * tab's page (INT-02.19).
   */
  async function command(name, on) {
    const id = on?.id ?? (await active());
    if (id === undefined) return;
    const tab = of(id);
    if (name === 'generate-password') {
      tab.view = 'generator';
      browser.action.openPopup().catch(() => {});
    }
    if (name !== 'fill-best-match') return;
    const at = await place(tab, id, 'signIns');
    const [best] = at ? entries(await ask('logins.find', at)) : [];
    if (best) give(at, best, {}, () => true);
  }
  browser.commands.onCommand.addListener((name, on) => void command(name, on));

  // ---- Tabs ----

  browser.tabs.onRemoved.addListener((id) => tabs.delete(id));
  // INT-11.35: a frame closes when its tab goes to the background.
  browser.tabs.onActivated.addListener(async () => {
    for (const [id, tab] of tabs) {
      if (tab.open && !(await browser.tabs.get(id).catch(() => null))?.active && tab.open) end(tab.open);
    }
  });
  browser.tabs.onUpdated.addListener((id, change, now) => {
    const tab = tabs.get(id);
    if (!tab) return;
    if (change.status === 'loading') {
      tab.frames.clear(); // the old page's frames
      if (webOrigin(tab.loaded)) tab.loaded = null;
    }
    if (tab.filled && host(now.url) !== tab.filled.host) tab.filled = tab.next = null;
  });
  // INT-11.40: the marks in the pages already open follow the menu's switch at once.
  browser.storage.onChanged.addListener((change, area) => {
    if (area !== 'local' || !change.options) return;
    for (const tab of tabs.values()) for (const { who } of tab.frames.values()) tell(who, { type: 'fields' });
  });
  // INT-11.3: the manifest's content scripts reach only pages loaded later, so an install or an update puts them into
  // the tabs already open; a page that has them keeps its own.
  browser.runtime.onInstalled.addListener(async () => {
    const [{ js, matches }] = browser.runtime.getManifest().content_scripts;
    for (const tab of await browser.tabs.query({ url: matches })) {
      browser.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, files: js }).catch(() => {});
    }
  });

  return {
    rows: [
      ['fields.found', [['C'], found]],
      ['menu.open', [['C'], open]],
      ['frame.ready', [['F'], first]],
      ['frame.code', [['F'], async (m, who) => {
        const rec = owned(m, who);
        if (!rec?.entry) return undefined;
        // A new code for a new period; but Larsal asks the user about an entry in state `ask`, and only a click may ask.
        return rec.entry.access === 'allowed' ? code(rec) : void end(rec);
      }]],
      ['frame.size', [['F'], size]],
      ['frame.pick', [['F'], pick]],
      ['frame.popup', [['F'], view]],
      ['frame.close', [['F', 'C'], close]],
      ['popup.fill', [['P'], popupFill]],
    ],
    opened,
    locked() {
      for (const tab of tabs.values()) tab.filled = tab.next = null;
    },
  };
}
