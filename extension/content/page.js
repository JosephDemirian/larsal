// The page's side of Larsal's fill (story E7-S7g), the last of the content scripts: it finds the fields (fields.js)
// and tells the background which kinds this document has (`fields.found`, INT-11.12), opens an in-page frame on a
// trusted click in a field or on Larsal's mark in it (INT-11.13), closes it (INT-11.31, INT-11.35), and fills what the
// background sends for one pick (INT-11.15).
//
// What it holds (INT-11 "Parts"): the page's own fields, the shown frame's token, and one fill's user name and
// password, or code, only inside the one call that writes them into the fields. Never a list, a title or another
// entry. It takes messages only from Larsal's background (INT-11.12) and answers the page nothing.

var larsalPage = larsalPage ?? (() => {
  const { clear, find, formUrl, on, page } = larsalFields;
  // Each in-page frame of this story with its accessible name (INT-11.22).
  const FRAMES = { 'fill-menu': 'MI11_101_d', 'one-time-code': 'MI11_51' };
  const PAUSE = 250; // ms: a page that changes all the time is read at most four times a second

  let fields = { signIns: [], newPasswords: [], codes: [] };
  let said = '0,0,0'; // the counts the background knows: a page without a field tells it nothing
  let menu = false; // "Show the Larsal menu in sign-in fields" (INT-11.40), as the background last said: the marks
  let last = null; // the field of Larsal's that last had the focus by the user's own act (INT-11.13, R2-4)
  let loaded = false; // this document's one page-load fill came (INT-11.14): the background forgets it when it stops
  let shown = null; // {token, field} of the in-page frame in this document
  let turn = 0; // the newest open or close: an older answer of the background opens nothing
  let timer = null;

  /** One message to the background; undefined when it refuses it (INT-11.11) or is gone. */
  async function send(route, more) {
    // An update or a reload of the extension cuts this script off; the new one's scripts take over (INT-11.3).
    if (!browser.runtime?.id) return void stop();
    return browser.runtime.sendMessage({ ...more, route }).catch(() => undefined);
  }

  function kind(el) {
    if (fields.codes.includes(el)) return 'code';
    if (fields.newPasswords.includes(el)) return 'newPassword';
    return fields.signIns.some((s) => s.user === el || s.password === el) ? 'signIn' : null;
  }

  /** The sign-in form a fill goes to: the one that holds `field`, else the page's first one (INT-11.13). */
  const signIn = (field) => (field && fields.signIns.find((s) => s.user === field || s.password === field)) || fields.signIns[0];
  const code = (field) => (fields.codes.includes(field) ? field : fields.codes[0]);

  /** `fields.found`: the number of each kind, and where each form sends what is typed (INT-01.27's form_url). */
  async function report(more) {
    const [password, otp] = [signIn(last)?.password, code(last)];
    const got = await send('fields.found', {
      signIns: fields.signIns.length, newPasswords: fields.newPasswords.length, codes: fields.codes.length,
      forms: { signIns: password && formUrl(password), codes: otp && formUrl(otp) }, loaded, ...more,
    });
    if (got) menu = got.menu === true;
    draw();
  }

  function scan() {
    clearTimeout(timer);
    timer = null;
    if (!browser.runtime?.id) return stop();
    if (document.prerendering === true) return; // prepared before the user goes there: no page of a tab yet
    fields = find();
    draw();
    const counts = [fields.signIns, fields.newPasswords, fields.codes].map((list) => list.length).join();
    if (counts === said) return;
    said = counts;
    report();
  }
  const soon = () => {
    timer ??= setTimeout(scan, PAUSE);
  };

  /** Larsal's mark in each sign-in and code field, as the locked design draws it; none where no frame can show. */
  function draw() {
    const marked = fields.signIns.flatMap((s) => (s.user ? [s.user, s.password] : [s.password])).concat(fields.codes);
    larsalHost.marks(menu && larsalHost.room() ? marked : [], (field) => {
      field.focus();
      click(field);
    });
  }

  /**
   * A trusted click on `el` (INT-11.13): the frame for its kind, when it is a field of Larsal's and an in-page frame
   * can show in this document (`room`: R3-1, R3-2, R2-6; else the popup's Fill or the keyboard command fills it).
   */
  async function click(el) {
    fields = find();
    const what = kind(el);
    if ((what !== 'signIn' && what !== 'code') || shown?.field === el || !larsalHost.room()) return;
    close();
    const mine = turn;
    const got = await send('menu.open', { kind: what, form_url: formUrl(el) });
    if (got?.token) put(got, mine === turn && focused(el) ? el : null);
  }

  const focused = (el) => (el.getRootNode() === document ? page('activeElement') : el.getRootNode().activeElement) === el;

  /** Shows the frame the background gave a token for at `field`; with no field, or no room, the token ends. */
  function put({ token, page: name }, field) {
    if (!field || !Object.hasOwn(FRAMES, name)) return void send('frame.close', { token });
    shown = { token, field };
    const there = larsalHost.show({
      url: `${browser.runtime.getURL(`frames/${name}.html`)}#${token}`,
      name: browser.i18n.getMessage(FRAMES[name]),
      field,
      doubt: () => close(true),
      gone: () => close(),
      // A frame page asks the background for its content before this event (a second is for that message). Where the web
      // page's own policy kept it out, nobody asked, and the background, which knows, ends the empty frame as a doubt.
      loaded: () => setTimeout(() => mine({ token }) && send('frame.close', { token, silent: true }), 1000),
    });
    if (!there && shown?.token === token) close();
  }

  /** Takes the frame away, and drops an answer still on its way. */
  function drop() {
    const was = shown;
    shown = null;
    turn++;
    larsalHost.hide();
    return was;
  }

  /** Closes the frame and ends its token; `doubt`: a check of INT-11.18 failed. */
  function close(doubt = false) {
    const was = drop();
    if (was) send('frame.close', { token: was.token, doubt });
  }

  const mine = (m) => shown !== null && m.token === shown.token;

  function write(el, value) {
    el.value = value;
    el.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }

  /**
   * One fill (INT-11.15): only in a document of the origin the background read from MessageSender, and, for a pick in
   * a frame (`m.token`), only while that frame shows, into the field it shows at. The popup's and the command's fill
   * goes to the field that last had the focus, else to the first (INT-11.13). Hidden fields are never filled: `find`
   * gives none (INT-11.16). Presses nothing and submits nothing.
   */
  function fill(m) {
    const at = m.token === undefined ? last : mine(m) ? drop().field : null;
    if (m.origin !== location.origin || (m.token !== undefined && !at)) return { filled: false };
    fields = find();
    let filled = false;
    if (m.type === 'fill.code') {
      const el = code(at);
      if (el && (m.token === undefined || el === at)) {
        write(el, m.code);
        filled = true;
      }
    } else {
      const form = signIn(at);
      loaded ||= m.load === true;
      // A page load's fill (INT-11.14): still one sign-in form, never over typed text, and only into fields the user
      // can see as they are (R2-5).
      const free = !m.load || (fields.signIns.length === 1 && !form.user?.value && !form.password.value
        && [form.user, form.password].every((el) => !el || clear(el)));
      if (form && free && (m.token === undefined || form.user === at || form.password === at)) {
        if (form.user && m.username) write(form.user, m.username);
        if (m.password) write(form.password, m.password);
        filled = true;
      }
    }
    if (m.token !== undefined) at.focus({ preventScroll: true });
    return { filled, codes: fields.codes.length };
  }

  // The background's messages (INT-11.12), each to the one frame of the token or of INT-11.13.
  const TAKES = new Map([
    ['fields', () => {
      fields = find();
      return report({ asked: true }).then(() => ({}));
    }],
    ['menu.check', (m) => {
      const ok = mine(m) && larsalHost.check({ x: m.x, y: m.y });
      if (!ok && mine(m)) drop();
      return { ok };
    }],
    ['frame.show', (m) => {
      fields = find();
      close();
      if (m.origin === location.origin) put(m, (m.page === 'one-time-code' ? code(last) : kind(last) === 'signIn' && last) || null);
      return { shown: mine(m) };
    }],
    ['frame.size', (m) => {
      if (mine(m)) larsalHost.size(m.height);
      return {};
    }],
    ['frame.hide', (m) => {
      const field = mine(m) ? drop().field : null;
      if (m.back) field?.focus({ preventScroll: true });
      return {};
    }],
    ['fill', fill],
    ['fill.code', fill],
  ]);
  browser.runtime.onMessage.addListener((m, sender, reply) => {
    const take = sender?.id === browser.runtime.id && !sender.tab ? TAKES.get(m?.type) : undefined;
    if (!take) return false;
    Promise.resolve(take(m)).then(reply, () => reply({}));
    return true;
  });

  const target = (event) => event.composedPath()[0];
  const own = (event) => {
    event.preventDefault();
    event.stopImmediatePropagation();
  };
  on('click', (event) => event.isTrusted && target(event) instanceof HTMLInputElement && click(target(event)));
  on('mousedown', (event) => {
    if (event.isTrusted && shown && target(event) !== shown.field && !larsalHost.holds(target(event))) close();
  });
  // R2-4: a focus counts for INT-11.13 only while the user's own act in this document holds (HTML, "user activation":
  // a trusted press of a key or the pointer starts it), so a page's own focus() of a field, as an iframe of another
  // site that keeps taking the focus, does not move where the popup's Fill goes.
  on('focusin', (event) => {
    const el = target(event);
    if (shown && el !== shown.field && !larsalHost.holds(el)) close(!larsalHost.clean());
    if (!(el instanceof HTMLInputElement)) return;
    scan();
    if (!kind(el) || navigator.userActivation?.isActive !== true) return;
    last = el;
    report({ focus: kind(el) });
  });
  // INT-11.31: the field's blur closes its frame, unless the focus went into the frame. Where the field stays its
  // document's active element, only the window lost the focus (Larsal's own prompt in front, INT-02.18): it stays.
  // A blur that came with a cover (a modal dialog takes the focus) is INT-11.18's doubt.
  on('focusout', (event) => {
    const was = shown;
    if (!was || target(event) !== was.field) return;
    setTimeout(() => shown === was && !larsalHost.focused() && !focused(was.field) && close(!larsalHost.clean()));
  });
  on('keydown', (event) => {
    if (!event.isTrusted || !shown) return;
    if (event.key === 'Escape') {
      own(event);
      close();
    } else if (event.key === 'ArrowDown' && target(event) === shown.field) {
      own(event);
      larsalHost.focus();
    }
  }, false);
  on('pagehide', () => close());
  // After each load. A page the browser kept (the back/forward cache) or prepared ahead is new to its tab once it shows.
  on('pageshow', (event) => {
    if (event.isTrusted && event.persisted) said = '0,0,0';
    soon();
  });
  on('prerenderingchange', soon);
  on('resize', soon);
  on('scroll', () => requestAnimationFrame(draw)); // a field in a scrolled part of the page moves under its mark

  const changes = new MutationObserver(soon);
  changes.observe(document, {
    subtree: true, childList: true, attributes: true,
    attributeFilter: ['type', 'autocomplete', 'class', 'style', 'hidden', 'disabled', 'readonly', 'form', 'open'],
  });
  function stop() {
    changes.disconnect();
    clearTimeout(timer);
    drop();
    larsalHost.marks([]);
  }
  soon();
  return true;
})();
