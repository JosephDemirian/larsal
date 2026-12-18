// INT-11.16's field rules (story E7-S7g), the first of the content scripts (a classic file: content scripts cannot
// import modules). `sort` and `visible` are the rules themselves, over plain descriptions of a page's inputs, and
// are tested under macOS's jsc (extension/test/pure_test.js); the rest reads those descriptions from the page.
//
// Two things a page can do to a content script's reads of it (HTML, "named access"): an element named "body" or
// "documentElement" takes that property's place on `document`, a control named "action" takes it on its form, and an
// element with an id is a property of `window`. So `page` and `real` read through the browser's own prototypes, which
// a page's script cannot reach from its world, and each content script's global is a `var` (an own property).

if (!Object.hasOwn(globalThis, 'browser')) globalThis.browser = globalThis.chrome;

var larsalFields = larsalFields ?? (() => {
  const TEXT = /^(?:text|email)$/;
  const CODE = /^(?:text|tel|number|password|email|url|search)$/;
  // R2-1's clip and mask family (clip, clip-path, mask, mask-image, mask-border, -webkit-mask, -webkit-mask-image,
  // -webkit-mask-box-image), read by the longhands that hold its shape or picture, which each shorthand sets: each at
  // its initial value, or unknown to this browser. The -webkit- masks are other names of mask and mask-image (CSS
  // Masking 1, "Compatibility"), but -webkit-mask-box-image, which Chromium has in place of mask-border.
  const CLIPS = {
    clip: 'auto', 'clip-path': 'none', 'mask-image': 'none', 'mask-border-source': 'none', '-webkit-mask-box-image-source': 'none',
  };
  /** Whether a computed style has no clip and no mask of that family. */
  const unclipped = (s) => Object.entries(CLIPS).every(([k, v]) => [v, ''].includes(s.getPropertyValue(k)));

  /**
   * Whether one input can be seen (Princeton CITP: invisible forms are never offered or filled): `d.shown` is what
   * the browser says of display, visibility and opacity, its own and its ancestors'; `d.box` is [x, y, width, height]
   * in the page and `d.page` the page's [width, height]; `d.hit` is false when the field's middle lies in view but
   * an ancestor clips it away.
   */
  function visible(d) {
    const [x, y, w, h] = d.box;
    return d.shown && d.hit !== false && w > 1 && h > 1 && x + w > 0 && y + h > 0 && x < d.page[0] && y < d.page[1];
  }

  /**
   * Larsal's fields among `list`, the page's inputs in its order, each {type, tokens, group, visible}: `tokens` its
   * autocomplete words, `group` its form, or the document or shadow root it sits in without one. Returns
   * {signIns: [{user, password}], newPasswords, codes}, each a place in `list` (`user` null when there is none).
   */
  function sort(list) {
    const seen = list.map((f, at) => ({ ...f, at })).filter((f) => f.visible);
    const codes = seen.filter((f) => f.tokens.includes('one-time-code') && CODE.test(f.type));
    const rest = seen.filter((f) => !codes.includes(f));
    const passwords = rest.filter((f) => f.type === 'password');
    const signIns = [];
    const newPasswords = [];
    for (const p of passwords) {
      if (p.tokens.includes('new-password') || passwords.some((o) => o !== p && o.group === p.group)) {
        newPasswords.push(p.at);
        continue;
      }
      const before = rest.filter((f) => f.at < p.at && f.group === p.group && TEXT.test(f.type));
      const named = before.filter((f) => f.tokens.includes('username') || f.tokens.includes('email'));
      signIns.push({ user: (named.at(-1) ?? before.at(-1))?.at ?? null, password: p.at });
    }
    return { signIns, newPasswords, codes: codes.map((f) => f.at) };
  }

  /** `name` of `el` as the browser's own prototype gives it: a read, or a call with `args`. */
  function real(proto, el, name, ...args) {
    const d = Object.getOwnPropertyDescriptor(proto, name);
    return d.get ? d.get.call(el) : d.value.apply(el, args);
  }
  const page = (name, ...args) => real(Document.prototype, document, name, ...args);
  const query = (root, what) => (root === document ? page('querySelectorAll', what) : root.querySelectorAll(what));
  /** The elements of `root` (the document or a shadow root) at a point of the window, the top one first. */
  const at = (root, x, y) => (root === document ? page('elementsFromPoint', x, y) : root.elementsFromPoint(x, y));
  /** Every listener of Larsal's on the page's window: first, before the page's own, and passive where it only looks. */
  const on = (type, f, passive = true) =>
    real(EventTarget.prototype, window, 'addEventListener', type, f, { capture: true, passive });

  /** An element's closed shadow root, where the browser gives it to an extension (MDN, dom.openOrClosedShadowRoot). */
  function closed(el) {
    try {
      return browser.dom?.openOrClosedShadowRoot(el) ?? null;
    } catch {
      return null;
    }
  }

  /**
   * `el` and each element it is drawn inside, up to its document's root element: through the slot it is put in and
   * out of a shadow root to its host, as the browser draws it. Read through the browser's own prototypes, as `page`.
   */
  function lineage(el) {
    const all = [];
    for (let e = el; e;) {
      all.push(e);
      const parent = real(Node.prototype, e, 'parentElement');
      const inner = parent && (real(Element.prototype, parent, 'shadowRoot') ?? closed(parent));
      const slot = inner && [...inner.querySelectorAll('slot')].find((s) => s.assignedElements().includes(e));
      e = slot ?? parent ?? real(Node.prototype, e, 'getRootNode').host;
    }
    return all;
  }

  /** A computed color's alpha: `rgba(r, g, b, a)` or any color function's `/ a`; else 1 (`auto` is the text's color). */
  function alpha(color) {
    if (color === 'transparent') return 0;
    const m = /\/\s*([\d.]+)(%?)\s*\)$/.exec(color) ?? /^rgba\((?:[^,]*,){3}\s*([\d.]+)(%?)\)$/.exec(color);
    return m ? m[1] / (m[2] ? 100 : 1) : 1;
  }

  /**
   * R2-5, for the page-load fill alone (INT-11.14, INT-11.16; Princeton CITP's invisible form): whether the user can
   * see `el` as it is. At least 20 by 8 px; at its middle the top element is the field or its own label; opacity 1, no
   * filter, no blend mode and no clip or mask on it and each element it is drawn inside; its text, the text's fill and
   * its caret at least half opaque (R3-3). Text of the field's own background colour is not seen here (R3-3's gap).
   */
  function clear(el) {
    const r = el.getBoundingClientRect();
    if (r.width < 20 || r.height < 8) return false;
    const top = at(el.getRootNode(), r.left + r.width / 2, r.top + r.height / 2)[0];
    if (top !== el && !(top && [...(el.labels ?? [])].some((label) => label.contains(top)))) return false;
    const s = getComputedStyle(el);
    if ([s.color, s.caretColor, s.getPropertyValue('-webkit-text-fill-color')].some((c) => alpha(c) < 0.5)) return false;
    return lineage(el).every((e) => {
      const up = getComputedStyle(e);
      return up.opacity === '1' && up.filter === 'none' && up.mixBlendMode === 'normal' && unclipped(up);
    });
  }

  /** The document and each shadow root under it; `closed` gives an element's closed one where the browser lets us. */
  function roots(closed = () => null) {
    const open = Object.getOwnPropertyDescriptor(Element.prototype, 'shadowRoot').get;
    const all = [document];
    for (const root of all) {
      for (const el of query(root, '*')) {
        const inner = open.call(el) ?? closed(el);
        if (inner) all.push(inner);
      }
    }
    return all;
  }

  function describe(el) {
    const r = el.getBoundingClientRect();
    const html = page('documentElement');
    const root = el.getRootNode();
    const [x, y] = [r.left + r.width / 2, r.top + r.height / 2];
    const inView = x >= 0 && y >= 0 && x < innerWidth && y < innerHeight;
    const d = {
      type: el.type,
      tokens: (el.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/),
      group: el.form ?? root,
      shown: !el.disabled && !el.readOnly && el.checkVisibility({ opacityProperty: true, visibilityProperty: true }),
      box: [r.left + scrollX, r.top + scrollY, r.width, r.height],
      page: [Math.max(html.scrollWidth, innerWidth), Math.max(html.scrollHeight, innerHeight)],
      hit: !inView || at(root, x, y).includes(el),
    };
    return { ...d, visible: visible(d) };
  }

  /** Larsal's fields on the page now: `sort`'s answer with the elements themselves. Reads no layout without one. */
  function find() {
    const inputs = roots().flatMap((root) => [...query(root, 'input')]);
    if (!inputs.some((el) => el.type === 'password' || /one-time-code/i.test(el.getAttribute('autocomplete') ?? ''))) {
      return { signIns: [], newPasswords: [], codes: [] };
    }
    const got = sort(inputs.map(describe));
    return {
      signIns: got.signIns.map((s) => ({ user: s.user === null ? null : inputs[s.user], password: inputs[s.password] })),
      newPasswords: got.newPasswords.map((i) => inputs[i]),
      codes: got.codes.map((i) => inputs[i]),
    };
  }

  /** INT-01.27's form_url: where the field's form sends what is typed; undefined without a form. */
  const formUrl = (el) => (el.form ? real(HTMLFormElement.prototype, el.form, 'action') : undefined);

  return { at, clear, closed, find, formUrl, on, page, query, real, roots, sort, unclipped, visible };
})();
