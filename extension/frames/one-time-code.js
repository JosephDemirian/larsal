// The frame extension-in-page-one-time-code (INT-11.32; story E7-S7g): one entry's code from Larsal's code.get, its
// title and user name, and the seconds left. A pick sends back the code this frame shows, and the page's code field
// gets that and nothing else; a code that ran out is asked for again first.

import { countdown, spaced } from '../popup/state.js';
import { $, counts, fail, fit, point, say, send, tile, words } from './frame.js';

document.title = say('MI11_51');
let code = null; // {text, period, deadline}
let busy = true; // a request is on its way: no pick

/** One answer of the background: the code now, or INT-11.22's words in its place. */
function draw(got) {
  busy = false;
  code = typeof got?.code === 'string' ? { text: got.code, period: got.period, deadline: Date.now() + got.remaining * 1000 } : null;
  $('pick').hidden = !code;
  $('code').textContent = code ? spaced(code.text) : '';
  if (got) fail(code ? null : words(got.error, got.vault));
  secs();
}

/** The seconds left (MI11-100 p). */
function secs() {
  const left = code ? countdown(code.deadline, code.period, Date.now()).left : 0;
  $('secs').textContent = code ? say('MI11_100_p', String(left)) : '';
  return left;
}

/** Four times a second: the seconds, and a new code once this one ran out. */
async function tick() {
  if (secs() > 0 || !code || busy) return;
  busy = true;
  draw(await send('frame.code'));
}

$('pick').addEventListener('click', async (event) => {
  if (busy || !code) return;
  busy = true;
  const pick = { code: code.text, ...point(event) };
  const reply = (await counts(event)) ? await send('frame.pick', pick) : undefined;
  busy = false;
  if (reply && Object.hasOwn(reply, 'error')) fail(words(reply.error, reply.vault));
});
addEventListener('focus', () => {
  if (document.activeElement === document.body) $('pick').focus();
});

const got = await send('frame.ready');
tile($('logo'), got?.title);
$('entry').textContent = [got?.title, got?.username].filter(Boolean).join(' · ');
draw(got);
fit();
setInterval(tick, 250);
