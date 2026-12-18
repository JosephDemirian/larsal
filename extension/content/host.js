// What Larsal puts on a page (story E7-S7g), the second of the content scripts: the host of an in-page frame
// (INT-11.17), the checks a click in it must pass (INT-11.18; Marek Toth, "DOM-based Extension Clickjacking", 2025),
// and Larsal's mark in each field (the locked design). Nothing here ever holds an entry's text: the frame inside the
// closed shadow root is a page of the extension's own origin, and it alone draws entries.
//
// The host is the document element's last child and an open manual popover, so it lies in the top layer (HTML, "The
// popover attribute"; CSS Positioned Layout 4, "Top layer"): no z-index of the page covers it, and the opacity,
// filter, mask, clip or transform of the page's own elements does not reach it. `all: initial` and every rule on it
// are inline and important, which no style sheet and no animation of the page outweighs (CSS Cascade 5). What a page
// can still do to it, `sound` looks for: at once when it shows, in every animation frame while it shows, and at each
// click. A page can also hide it only between two looks, by timing; what it draws there only the frame sees, through
// Intersection Observer version 2 (frames/frame.js). So a frame shows only where both hold: in the top document, as no
// page around an iframe can be read in time (R3-1), and in a browser with version 2 (R3-2).

var larsalHost = larsalHost ?? (() => {
  const { at: hits, closed, page, query, roots, unclipped } = larsalFields;
  const WIDTH = 340; // the locked frames' width
  const NARROW = 200; // R2-6: a window with less width shows no frame, and its field is filled from the popup
  const GAP = 2; // under the field, as the locked frame draws it
  const EDGE = 8; // from the window's edges
  const LEAST = 92; // the header and one row: a window with less room shows no frame
  // INT-11.18 (1), for the document element, body and the host: the card's rules (`display` beside them, and the clip
  // and mask family of R2-1, larsalFields.unclipped), and the other ways to hide a box that Toth's three methods leave
  // open (ruling (3)).
  const PLAIN = {
    opacity: '1', visibility: 'visible', filter: 'none', 'mix-blend-mode': 'normal', transform: 'none', scale: 'none',
    rotate: 'none',
  };
  // What lies in the top layer: these, and a customizable select's picker, a box of the browser's own.
  const TOP = `:popover-open, :modal, :fullscreen${CSS.supports('selector(:open)') ? ', select:open' : ''}`;
  const MOVING = CSS.supports('selector(:active-view-transition)') ? ':active-view-transition' : ':not(*)';

  let now = null; // the one frame shown: {host, root, frame, field, at, up, box, roots, watch, doubt, gone, screen}

  function css(el, rules) {
    for (const [name, value] of Object.entries(rules)) {
      el.style.setProperty(name, value, 'important');
      // In WebKit this is a property of its own, which `all` resets too and which wins over `box-shadow`.
      if (name === 'box-shadow') el.style.setProperty('-webkit-box-shadow', value, 'important');
    }
  }

  /**
   * INT-11.18 (3) in one root: another element in the top layer, or one that left it but stays there for its closing
   * transition of `overlay` (CSS Positioned Layout 4), when no selector finds it any more.
   */
  const above = (root) => [...query(root, TOP)].some((el) => el !== now.host)
    || (root === document ? page('getAnimations') : root.getAnimations()).some((a) => a.transitionProperty === 'overlay');

  /** INT-11.18 (1) for one element: shown, with no way of PLAIN's or of the clip and mask family. */
  function plain(el) {
    const s = getComputedStyle(el);
    return s.display !== 'none' && unclipped(s) && Object.entries(PLAIN).every(([k, v]) => s.getPropertyValue(k) === v);
  }

  /**
   * Whether the frame lies on the page as Larsal drew it: INT-11.18's five checks, the fourth only for a click's
   * `point` in the window, and beyond them: no pseudo-element of the host (a page's style sheet can cover the frame
   * with one), no view transition of the page or of the host (it draws above the top layer, or in the host's place),
   * and the frame at its own place and size in the window (a zoom on the document element reaches the top layer).
   */
  function sound(point) {
    const { host, frame, box } = now;
    const html = page('documentElement');
    if (![html, page('body'), host].every((el) => !el || plain(el))) return false;
    if (now.watch.takeRecords().some(touched)) return false;
    if (point) now.roots = roots(closed); // the page may have made new ones
    if (now.roots.some(above)) return false;
    if (point && hits(document, point.x, point.y)[0] !== host) return false;
    if (html.lastChild !== host || !host.matches(':popover-open')) return false;
    if (['::before', '::after'].some((p) => !/^(?:none|normal|)$/.test(getComputedStyle(host, p).content))) return false;
    if (html.matches(MOVING) || host.matches(MOVING)) return false;
    const r = frame.getBoundingClientRect();
    return [r.left - box.left, r.top - box.top, r.width - box.width, r.height - box.height].every((d) => Math.abs(d) < 1)
      && r.left >= 0 && r.top >= 0 && r.right <= innerWidth && r.bottom <= innerHeight;
  }

  /**
   * Toth's overlay: a layer that takes no pointer events and came over the frame's whole place while it shows. The top
   * layer keeps the frame above it, so it hides nothing here; but a page that lays one there tries to.
   */
  function overlay(el) {
    const s = getComputedStyle(el);
    if (s.pointerEvents !== 'none' || !/^(?:fixed|absolute)$/.test(s.position)) return false;
    const [r, box] = [el, now.frame].map((e) => e.getBoundingClientRect());
    return box.height > 0 && r.left <= box.left && r.top <= box.top && r.right >= box.right && r.bottom >= box.bottom;
  }

  /** INT-11.18 (2): a change of the host's attributes or the others' style or class, the host moved, a node after it. */
  function touched({ type, target, addedNodes, removedNodes }) {
    const html = page('documentElement');
    if (type === 'attributes') return [html, page('body'), now.host].includes(target) || overlay(target);
    if (html.lastChild !== now.host || [...removedNodes].includes(now.host)) return true;
    return [...addedNodes].flatMap((n) => (n instanceof Element ? [n, ...n.querySelectorAll('*')] : [])).some(overlay);
  }

  /**
   * In every animation frame while the host shows: a doubt closes it at once; so does a field that moved or went, or a
   * window that moved with it (a page can move one it opened itself, and the menu in it under the pointer).
   */
  function look(mine) {
    if (now !== mine) return;
    if (!sound()) return mine.doubt();
    const r = mine.field.getBoundingClientRect();
    const moved = [r.left - mine.at.left, r.top - mine.at.top, screenX - mine.screen[0], screenY - mine.screen[1]];
    if (!mine.field.isConnected || moved.some((d) => Math.abs(d) > 1)) return mine.gone();
    requestAnimationFrame(() => look(mine));
  }

  /**
   * Shows the frame page at `url` under `field` (above it where there is more room), named `name`. It has no height
   * until `size` gives it one. `doubt` is called when a check fails, also at once, and `gone` when its field moved
   * away; the caller then hides it. `loaded` is called once the browser loaded the page, or kept it out. False when it
   * does not show: no room in this window (`room`), or a check failed at once. The watch starts before the host is in
   * the page, so a page that styles it in its own `beforetoggle` event is seen (R2-1).
   */
  function show({ url, name, field, doubt, gone, loaded }) {
    hide();
    const at = field.getBoundingClientRect();
    const width = Math.min(WIDTH, innerWidth - 2 * EDGE);
    const below = innerHeight - at.bottom - GAP - EDGE;
    const above = at.top - GAP - EDGE;
    const up = below < 220 && above > below;
    if (!room() || Math.max(below, above) < LEAST) return false;
    const left = Math.max(EDGE, Math.min(at.left, innerWidth - EDGE - width));
    const top = up ? at.top - GAP : at.bottom + GAP;
    const host = page('createElement', 'div');
    css(host, {
      all: 'initial', display: 'block', position: 'fixed', left: `${left}px`, top: `${top}px`, width: `${width}px`,
      height: '0px', opacity: '1', visibility: 'visible', 'pointer-events': 'auto', filter: 'none',
    });
    host.popover = 'manual';
    const root = host.attachShadow({ mode: 'closed' });
    const frame = page('createElement', 'iframe');
    css(frame, {
      all: 'initial', display: 'block', position: 'absolute', left: '0px', [up ? 'bottom' : 'top']: '0px',
      width: `${width}px`, height: '0px', 'border-radius': '10px', 'color-scheme': 'light dark',
    });
    frame.title = name;
    // A cross-origin isolated page loads a frame of another origin only with headers no extension can give its pages, or
    // as a credentialless one (WICG, "Iframe credentialless"; Chromium alone), whose page has no cookies and no storage
    // of its own: Larsal's frame pages use none.
    if (crossOriginIsolated) frame.credentialless = true;
    frame.addEventListener('load', loaded, { once: true });
    frame.src = url;
    root.appendChild(frame);
    const watch = new MutationObserver((records) => now?.host === host && records.some(touched) && now.doubt());
    watch.observe(host, { attributes: true });
    watch.observe(document, { subtree: true, childList: true, attributes: true, attributeFilter: ['style', 'class'] });
    now = {
      host, root, frame, field, at, up, room: up ? above : below, watch, doubt, gone, roots: roots(closed),
      box: { left, top, width, height: 0 }, screen: [screenX, screenY],
    };
    page('documentElement').appendChild(host);
    try {
      host.showPopover();
    } catch {} // the page took the host away in its own `beforetoggle` event: `look` sees that
    if (now?.host === host) now.roots = roots(closed); // and the shadow roots it made there
    look(now);
    return now?.host === host;
  }

  /**
   * Whether an in-page frame can show in this document: the top document alone (R3-1), in a browser whose observer
   * reports what a page draws over the frame (`isVisible`, R3-2), with the width for it (R2-6). Elsewhere the popup's
   * Fill and the keyboard command fill.
   */
  const room = () => window === top && 'isVisible' in IntersectionObserverEntry.prototype
    && Math.min(WIDTH, innerWidth - 2 * EDGE) >= NARROW;

  /** The frame's height as its page measured it, at most what the window has room for; its shadow with it. */
  function size(height) {
    if (!now || !(height > 0)) return;
    const h = Math.min(Math.ceil(height), now.room);
    const dark = matchMedia('(prefers-color-scheme: dark)').matches;
    css(now.frame, {
      height: `${h}px`,
      'box-shadow': dark ? '0 0 0 1px rgba(255,255,255,.08), 0 16px 40px rgba(0,0,0,.6)'
        : '0 0 0 1px rgba(0,0,0,.06), 0 12px 32px rgba(0,0,0,.16)', // app.css: --pop-shadow
    });
    now.box = { ...now.box, height: h, top: now.up ? now.at.top - GAP - h : now.box.top };
  }

  /** INT-11.18 at one click or key press: `point` in the frame page, turned into the window's by the frame's place. */
  function check(point) {
    if (!now || !Number.isFinite(point?.x) || !Number.isFinite(point?.y)) return false;
    const { left, top, width, height } = now.frame.getBoundingClientRect();
    if (point.x < 0 || point.y < 0 || point.x >= width || point.y >= height) return false;
    return sound({ x: left + point.x, y: top + point.y });
  }

  function hide() {
    const was = now;
    now = null;
    was?.watch.disconnect();
    was?.host.remove();
  }

  // Larsal's mark (the locked design's tile with the keyhole of Phosphor Fill, MIT, drawn at 12 px): one for each
  // field, at its right end, in one closed shadow root that lies before the frame's host. It holds no words.
  const KEYHOLE = 'M6 1.125a4.875 4.875 0 1 0 0 9.75 4.875 4.875 0 0 0 0-9.75ZM6.75 6.551l.633 1.441a.188.188 0 0 1-.176.258'
    + 'h-2.414a.188.188 0 0 1-.176-.258l.633-1.441a1.5 1.5 0 1 1 1.5 0Z';
  let layer = null; // {host, root, marks: Map(field → its mark)}
  let layers = 0; // a page that keeps taking the marks' host away is left alone after a few times

  function mark(field, click) {
    const tile = page('createElement', 'div');
    css(tile, {
      all: 'initial', position: 'absolute', width: '20px', height: '20px', 'border-radius': '5px', cursor: 'pointer',
      background: '#22a6bd', 'box-shadow': 'inset 0 0 0 .5px rgba(0,0,0,.08)',
    });
    const hole = page('createElement', 'div');
    css(hole, {
      all: 'initial', position: 'absolute', left: '4px', top: '4px', width: '12px', height: '12px', background: '#fff',
      'clip-path': `path(evenodd, "${KEYHOLE}")`, 'pointer-events': 'none',
    });
    tile.appendChild(hole);
    tile.addEventListener('mousedown', (event) => event.preventDefault()); // the field keeps the focus
    tile.addEventListener('click', (event) => event.isTrusted && click(field));
    return tile;
  }

  /** Draws a mark in each field of `list` and takes the others away; `click(field)` follows a trusted click on one. */
  function marks(list, click) {
    const fields = list.filter((field) => field.isConnected); // the page may have taken one out since the last scan
    if (!fields.length && !layer) return;
    if (!layer?.host.isConnected) {
      if (++layers > 5) return;
      const host = page('createElement', 'div');
      css(host, { all: 'initial', position: 'absolute', left: '0px', top: '0px', 'z-index': '2147483647' });
      host.ariaHidden = 'true'; // the field itself opens the menu; the mark adds nothing for a screen reader
      layer = { host, root: host.attachShadow({ mode: 'closed' }), marks: new Map() };
      page('documentElement').insertBefore(host, now?.host ?? null);
    }
    for (const [field, tile] of layer.marks) {
      if (fields.includes(field)) continue;
      tile.remove();
      layer.marks.delete(field);
    }
    const from = layer.host.getBoundingClientRect();
    for (const field of fields) {
      if (!layer.marks.has(field)) layer.marks.set(field, layer.root.appendChild(mark(field, click)));
      const r = field.getBoundingClientRect();
      const y = r.top + (r.height - 20) / 2;
      let x = r.right - field.clientLeft - 26;
      // The mark covers nothing of the page's own: beside a control in the field's end (a password's Show), else none.
      const over = () => hits(field.getRootNode(), x + 10, y + 10).find((el) => el !== layer.host) ?? field;
      if (over() !== field) x = Math.min(x, over().getBoundingClientRect().left - 26);
      const clear = r.width >= 80 && r.height >= 22 && x > r.left + r.width / 2 && over() === field;
      css(layer.marks.get(field), { left: `${x - from.left}px`, top: `${y - from.top}px`, display: clear ? 'block' : 'none' });
    }
  }

  return {
    check, hide, marks, room, show, size,
    /** Whether the shown frame lies as Larsal drew it (INT-11.18 without a click's point). */
    clean: () => now !== null && sound(),
    /** Whether the focus is in the frame: the closed root's active element is its iframe (INT-11.31). */
    focused: () => now !== null && now.root.activeElement === now.frame,
    focus: () => now?.frame.focus(),
    /** Whether `el` is one of Larsal's two hosts on this page. */
    holds: (el) => el === now?.host || el === layer?.host,
  };
})();
