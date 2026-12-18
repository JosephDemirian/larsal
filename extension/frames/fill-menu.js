// The frame extension-in-page-fill-menu (INT-11.31; story E7-S7g): the page's matches as the background gives them
// (titles and user names, never a password), "Fill one-time code next" and "Search ‹vault›…". A pick names a row by
// its number; the background knows which entry that is.

import { isolated } from '../popup/state.js';
import { $, counts, fail, fit, point, say, send, tile, toolbar, words } from './frame.js';

document.title = say('MI11_101_d');
const got = await send('frame.ready');
const entries = got?.entries ?? [];
const rows = [];
let busy = false; // one pick at a time

/** The selected row: ⏎ picks it, and MI11-49 names it when it has a code. */
function select(on) {
  rows.forEach((row, i) => {
    row.classList.toggle('on', i === on);
    row.ariaSelected = String(i === on);
    row.tabIndex = i === on ? 0 : -1;
  });
  $('next').hidden = !entries[on].code;
  $('next-title').textContent = entries[on].title;
  $('next').onclick = (event) => pick(event, on);
  fit();
}

/**
 * A pick (INT-11.31): the background asks the page's side for INT-11.18's checks, then Larsal, then fills. MI11-49 is
 * the same pick: whichever the user takes, the code of an entry that has one comes next.
 */
async function pick(event, index) {
  if (busy) return;
  busy = true;
  const at = point(event);
  const reply = (await counts(event)) ? await send('frame.pick', { index, ...at }) : undefined;
  busy = false;
  if (reply && Object.hasOwn(reply, 'error')) fail(words(reply.error, reply.vault));
}

if (entries.length) {
  const vault = isolated(got.vault);
  $('head').textContent = entries.length === 1 ? say('MI11_48_b', vault) : say('MI11_48', vault, String(entries.length));
  $('search-text').textContent = say('MI11_50', vault);
  entries.forEach((e, i) => {
    const row = $('row').content.firstElementChild.cloneNode(true);
    tile(row.querySelector('.logo'), e.title);
    row.querySelector('b').textContent = e.title;
    row.querySelector('small').textContent = e.username;
    row.addEventListener('click', (event) => pick(event, i));
    rows.push($('rows').appendChild(row));
  });
  $('rows').classList.toggle('many', entries.length > 6);
  $('rows').hidden = $('more').hidden = false;
  select(0);
} else if (got) {
  $('head').textContent = say('MI11_48_c');
  fail(words(got.error ?? 15, got.vault));
}

// The arrows move over the rows, which selects, and on to the items below them (WAI-ARIA, Listbox pattern).
addEventListener('keydown', (event) => {
  const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
  if (!step || !rows.length) return;
  event.preventDefault();
  const all = [...rows, ...[$('next'), $('search')].filter((b) => !b.hidden)];
  const at = all.indexOf(document.activeElement) + step;
  const to = all[Math.max(0, Math.min(at, all.length - 1))];
  if (rows.includes(to)) select(rows.indexOf(to));
  to.focus();
});
// The focus came into the frame (the down arrow in the page's field): it goes to the selected row.
addEventListener('focus', () => {
  if (document.activeElement === document.body) rows.find((row) => row.tabIndex === 0)?.focus();
});

// MI11-50 (INT-11.31): the view is noted and the popup asked for inside this click, before any wait: Firefox before
// 149 wants the user's action for it. It fills nothing, so it needs only a trusted click.
$('search').addEventListener('click', (event) => {
  if (!event.isTrusted) return;
  send('frame.popup', { view: 'search' });
  browser.action.openPopup().then(() => send('frame.close'), () => fail(toolbar()));
});
