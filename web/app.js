// Larsal's web vault page (spec/web/WEB-01-pages.md). One ES module with no import, in this order: the words, the small
// pieces, the screens, show(), the start. A screen draws one state of WEB-01.23 from plain data and a table of handlers,
// and keeps nothing: its nodes and what they hold go with the page that show() replaces (WEB-01.17). Every text is set
// with textContent (WEB-01.20). The code that signs in, unlocks and browses goes between show() and the start.

// ---------- The words ----------

// The messages of WEB-01, WEB-02, WEB-03 and FEA-04.10 that this file shows, in their cards' exact words. index.html
// holds MSG-WEB-LOADING, MSG-WEB-LOAD-STUCK and MSG-WEB-SCRIPT-OFF; the server prints MSG-WEB-START-*.
const WORDS = {
  // WEB-01
  "MSG-WEB-WASM-OFF": "This browser has WebAssembly turned off, so the web vault cannot run here. Lockdown Mode and some security settings turn it off. Use Larsal on your Mac, or allow WebAssembly for this site.",
  "MSG-WEB-CODE-LOAD-FAILED": "Larsal could not load its code from the server. Reload the page. If this keeps happening, the server's files may have changed: use Larsal on your Mac.",
  "MSG-WEB-UNLOCKING": "Unlocking…",
  "MSG-WEB-ACCOUNT-TITLE": "Unlock your account",
  "MSG-WEB-ACCOUNT-LABEL": "Account password",
  "MSG-WEB-ACCOUNT-UNLOCK": "Unlock",
  "MSG-WEB-ACCOUNT-PASSWORD-WRONG": "The account password is not right.",
  "MSG-WEB-ACCOUNT-NEEDS-UPDATE": "This web vault cannot use your account yet: the server needs a newer Larsal. Use Larsal on your Mac.",
  "MSG-WEB-ACCOUNT-KEYS-CHANGED": "The server sent other account keys than your account's. Larsal stopped and kept nothing. Use Larsal on your Mac.",
  "MSG-WEB-VAULTS-TITLE": "Your vaults",
  "MSG-WEB-VAULT-ROW": "<vault> · <size>",
  "MSG-WEB-VAULT-ROW/id": "Vault <id>", // <vault> until the vault was opened
  "MSG-WEB-VAULTS-EMPTY": "This account has no vaults on the server yet. Sync a vault from Larsal on your Mac to open it here.",
  "MSG-WEB-VAULT-UNLOCK-TITLE": "Unlock <vault>",
  "MSG-WEB-MASTER-LABEL": "Master password",
  "MSG-WEB-VAULT-UNLOCK": "Unlock",
  "MSG-WEB-MASTER-WRONG": "The master password is not right. If this vault also needs a key file or a security key, open it in Larsal on your Mac.",
  "MSG-WEB-VAULT-TOO-COSTLY": "This vault's settings need <MiB> MiB of memory, more than a browser can give it. Open it in Larsal on your Mac. To open it here too, lower the vault's memory setting there.",
  "MSG-WEB-VAULT-NO-PART": "This vault can be opened only in Larsal on your Mac.",
  "MSG-WEB-VAULT-UNSIGNED": "This vault's copy on the server is not signed by your account, so Larsal did not open it. Open it in Larsal on your Mac.",
  "MSG-WEB-VAULT-NEEDS-UPDATE": "This vault needs a newer Larsal than this web vault. Open it in Larsal on your Mac.",
  "MSG-WEB-READ-ONLY": "Read only. To change entries, use Larsal on your Mac.",
  "MSG-WEB-VAULTS": "Vaults",
  "MSG-WEB-LOCK": "Lock",
  "MSG-WEB-ALL-ENTRIES": "All entries",
  "MSG-WEB-EXPIRED": "Expired",
  "MSG-WEB-LIST-EMPTY": "No entries",
  "MSG-WEB-SEARCH-LABEL": "Search entries",
  "MSG-WEB-SEARCH-EMPTY": "No results. Search looks in titles, usernames, websites, notes and tags.",
  "MSG-WEB-SEARCH-INVALID": "This regular expression is not valid.",
  "MSG-WEB-SEARCH-TOO-LONG": "This search is too long: it can have at most 1,024 characters.",
  "MSG-WEB-FIELD-TITLE": "Title",
  "MSG-WEB-FIELD-USERNAME": "Username",
  "MSG-WEB-FIELD-PASSWORD": "Password",
  "MSG-WEB-FIELD-WEBSITE": "Website",
  "MSG-WEB-FIELD-NOTES": "Notes",
  "MSG-WEB-FIELD-TAGS": "Tags",
  "MSG-WEB-FIELD-CODE": "One-time code",
  "MSG-WEB-FIELD-ATTACHMENTS": "Attachments",
  "MSG-WEB-FIELD-EXPIRES": "Expires",
  "MSG-WEB-DATE-INVALID": "invalid date",
  "MSG-WEB-FIELD-PASSKEY": "Passkey",
  "MSG-WEB-PASSKEY-LINE": "Sign in to <rp> as <user>",
  "MSG-WEB-HIDDEN": "••••••••",
  "MSG-WEB-SHOW": "Show",
  "MSG-WEB-HIDE": "Hide",
  "MSG-WEB-COPY": "Copy",
  "MSG-WEB-CODE-SECONDS": "New code in <seconds> s",
  "MSG-WEB-COPIED": "<label> copied. Larsal clears the clipboard in 10 seconds if your browser allows it.",
  "MSG-WEB-COPY-EMPTY": "<label> is empty. Nothing to copy.",
  "MSG-WEB-COPY-FAILED": "Your browser did not let Larsal copy. Nothing was copied.",
  "MSG-WEB-CLEAR-FAILED": "Your browser did not let Larsal clear the clipboard. It may still hold what you copied.",
  "MSG-WEB-CLEAR-BUTTON": "Clear clipboard",
  "MSG-WEB-LOCKED": "Larsal locked. Sign in again to open your vaults.",
  "MSG-WEB-LOCKED-IDLE": "Larsal locked after 5 minutes without use. Sign in again to open your vaults.",
  "MSG-WEB-LOCKED-ERROR": "Larsal stopped after an error and locked. Nothing was changed. Sign in again.",
  "MSG-WEB-SESSION-ENDED": "Your session ended. Sign in again to open your vaults.",
  "MSG-WEB-LIMITS": "What else this web vault cannot protect",
  "MSG-WEB-LIMIT-TYPED": "What you type passes through the page: your account password, a master password, your Recovery Kit and an approval code become a JavaScript string before they reach the vault code. Larsal empties each field and wipes its own copies, but a browser cannot wipe a string, so it stays in the tab's memory until the browser reuses it. The same holds for a value you show or copy.",
  "MSG-WEB-LIMIT-MEMORY": "The page's own code can read the vault code's memory. Larsal wipes each step's working keys and fills that memory with zeros at every lock, which protects against later reads, not against changed code from the server. A few working values are kept by your browser where Larsal cannot wipe them, until the browser reuses that space.",
  "MSG-WEB-LIMIT-CLIPBOARD": "A copied value stays on the clipboard if your browser does not let Larsal clear it, or if you close the tab within 10 seconds. Larsal's clear also replaces anything you copied after it.",
  "MSG-WEB-LIMIT-ROLLBACK": "The web vault keeps nothing between visits, so it cannot notice when a server serves an older version of a vault. Larsal on your Mac notices.",
  "MSG-WEB-LIMIT-SAVED-PASSWORD": "Your browser may offer to save a password you type. Larsal asks it not to, and some browsers do it anyway.",
  "MSG-WEB-LIMIT-EXTENSIONS": "Browser extensions that you allow on this site can read this page, including what you type and what you show here. Larsal cannot stop them. Use only extensions you trust, or Larsal on your Mac.",
  // WEB-02
  "MSG-WEB-SERVED-CODE": "We can't see your passwords, files or keys. Only you hold them. The main limit of this web vault: its code comes from the server each time you open it, so whoever runs the server, or someone who breaks into it, could send code that reads what you type and what you open here. Larsal on your Mac and Larsal's browser extension do not have this limit.",
  // WEB-03
  "MSG-WEB-SIGNIN-TITLE": "Sign in to your Larsal account",
  "MSG-WEB-SIGNIN-BUTTON": "Sign in with a passkey",
  "MSG-WEB-SIGNIN-ADD": "Add this browser",
  "MSG-WEB-PASSKEY-WAIT": "Waiting for your passkey…",
  "MSG-WEB-PASSKEY-CANCELLED": "The passkey was not used. Try again. If this browser has no passkey for Larsal yet, choose Add this browser.",
  "MSG-WEB-PASSKEY-FAILED": "Your passkey could not be used here. Try again, or use another passkey.",
  "MSG-WEB-PASSKEY-UNSUITABLE": "This passkey can't be used with Larsal. Use a passkey that checks your fingerprint, face or device password.",
  "MSG-WEB-NO-WEBAUTHN": "This browser can't use passkeys on this page. Use a browser that supports passkeys, or Larsal on your Mac.",
  "MSG-WEB-SIGNIN-REFUSED": "The server did not accept this passkey. If this browser was removed from your account, add it again.",
  "MSG-WEB-ADD-UNFINISHED": "Adding this browser did not finish, so it cannot open your vaults. Choose Add this browser to add it again.",
  "MSG-WEB-RATE-LIMITED": "Too many tries. Wait a minute, then try again.",
  "MSG-WEB-NETWORK": "Larsal could not reach the server. Check your connection, then try again.",
  "MSG-WEB-SERVER-ERROR": "The server could not do this. Try again later.",
  "MSG-WEB-ADD-TITLE": "Add this browser",
  "MSG-WEB-ADD-BODY": "To open your vaults here, this browser needs your account. Get it from a Mac that is signed in to your account, or with your Recovery Kit. You type your account password at every visit.",
  "MSG-WEB-ADD-CODE": "Use a code from my Mac",
  "MSG-WEB-ADD-KIT": "Use my Recovery Kit",
  "MSG-WEB-CANCEL": "Cancel",
  "MSG-WEB-CODE-TITLE": "Type the code from your Mac",
  "MSG-WEB-CODE-HELP": "On your Mac, open your account in Larsal's settings and choose Add a Browser. The code works for 15 minutes.",
  "MSG-WEB-CODE-LABEL": "Code",
  "MSG-WEB-CONTINUE": "Continue",
  "MSG-WEB-CODE-WRONG": "This code is not right, or it has expired. Start again on your Mac.",
  "MSG-WEB-CODE-USED": "This code was already used. Start again on your Mac.",
  "MSG-WEB-PASSKEY-TITLE": "Make a passkey for this browser",
  "MSG-WEB-PASSKEY-BODY": "Your browser asks where to save it. It shows as \"<name>\". Larsal uses it to sign you in here.",
  "MSG-WEB-PASSKEY-MAKE": "Make passkey",
  "MSG-WEB-COMPARE-WAIT": "Waiting for your Mac…",
  "MSG-WEB-COMPARE": "Check that your Mac shows the same code: <code>",
  "MSG-WEB-CODES-MATCH": "Codes match",
  "MSG-WEB-CODES-DIFFER": "Codes differ",
  "MSG-WEB-WAIT-MAC-MATCH": "Waiting for Codes match on your Mac…",
  "MSG-WEB-COMPARE-FAILED": "The check did not work. Nothing was shared. Start again on your Mac and in this browser.",
  "MSG-WEB-OK": "OK",
  "MSG-WEB-FINISH-TITLE": "Finish adding this browser",
  "MSG-WEB-FINISH-BODY": "Use your new passkey once more to sign in.",
  "MSG-WEB-FINISH": "Sign in with the new passkey",
  "MSG-WEB-KIT-TITLE": "Type your Recovery Kit",
  "MSG-WEB-KIT-HELP": "Type or paste the lines of your Recovery Kit. This page checks that the kit is for this server. It can't check the Fingerprint line: your browser checks this server's certificate.",
  "MSG-WEB-KIT-LABEL": "Recovery Kit",
  "MSG-WEB-KIT-UNREADABLE": "Larsal can't read this as a Recovery Kit. Check each line and try again.",
  "MSG-WEB-KIT-OTHER-SERVER": "This Recovery Kit is for another server: <server>. Open the web vault of that server.",
  "MSG-WEB-KIT-OTHER-ACCOUNT": "This Recovery Kit is for another account than the passkey you signed in with.",
  "MSG-WEB-KIT-FAILED": "The Recovery Kit or the account password is not right.",
  "MSG-WEB-KNOWN-TITLE": "Get your account key",
  "MSG-WEB-KNOWN-BODY": "This browser keeps no key of your account. Get it from a Mac that is signed in to your account, or with your Recovery Kit.",
  "MSG-WEB-KEPT-FAILED": "This browser's saved account key could not be used. Get the key from your Mac or with your Recovery Kit.",
  "MSG-WEB-NOT-KEPT": "This browser can't keep your account key, so each visit needs your Mac or your Recovery Kit.",
  // FEA-04.10
  "MSG-OTP-INVALID-KEY": "Invalid key",
  "MSG-OTP-INVALID-STEP": "Invalid step",
  "MSG-OTP-INVALID-DIGITS": "Invalid digits",
};
const UNITS = ["KB", "MB", "GB"]; // of <size>

/** Puts a message in the node. Each value of its placeholders is a text of its own, with its own direction. */
function say(node, id, values = {}) {
  const parts = WORDS[id].split(/<(\w+)>/); // words, a placeholder's name, words, ...
  node.dataset.m = id;
  if (parts.length === 1) node.textContent = parts[0];
  else node.replaceChildren(...parts.map((part, n) => {
    const piece = make(n % 2 ? "bdi" : "span");
    piece.textContent = n % 2 ? values[part] : part;
    return piece;
  }));
  return node;
}

// ---------- The small pieces ----------

/** An element with its class, its children (nodes; a false one is left out) and its attributes, which hold no value. */
function make(tag, cls = "", kids = [], attributes = {}) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  for (const [name, text] of Object.entries(attributes)) node.setAttribute(name, text);
  node.append(...kids.filter(Boolean));
  return node;
}

/** Puts a text of the vault, the server or the user in the node. */
function put(node, text) {
  node.dataset.m = "vault";
  node.textContent = text;
  return node;
}

/** The same, or the mask for a text the vault protects (null, WEB-01.5). */
const value = (node, text) => (text === null ? say(node, "MSG-WEB-HIDDEN") : put(node, text));

const icon = (name, font = "ph") => make("i", `${font} ph-${name}`, [], { "aria-hidden": "true" });
const tile = (color, name, size = "") => make("span", `tile ${size} ${color}`, [icon(name, "ph-fill")]);

/** An icon with a meaning of its own, which a message names. */
const mark = (name, id, cls = "") => make("i", `ph ph-${name} ${cls}`, [], { role: "img", "aria-label": WORDS[id], "data-m": id });

/** A key pressed once and alone: not held down, not with another one, not an input method's (which Safari sends as 229). */
const alone = (event) => !(event.repeat || event.isComposing || event.keyCode === 229
  || event.shiftKey || event.ctrlKey || event.altKey || event.metaKey);

/**
 * A button. Its handler gets the click's event in the click's own task, as WebAuthn and the clipboard need (WEB-01.20).
 * The first press may draw the next page under the pointer or the focus, so the second click of a double click and a key
 * held down press nothing.
 */
function button(press, cls, kids, attributes) {
  const node = make("button", cls, kids, { type: "button", ...attributes });
  node.addEventListener("click", (event) => {
    if (node.getAttribute("aria-disabled") !== "true" && event.detail < 2) press?.(event);
  });
  node.addEventListener("keydown", (event) => event.repeat && [" ", "Enter"].includes(event.key) && event.preventDefault());
  return node;
}

/** A button with a message as its words. */
const worded = (id, press, cls, name) => button(press, cls, [name && icon(name), say(make("span"), id)]);

/** A button with only an icon, named by a message; `label` is the id of the field's label. */
const iconed = (id, press, name, label) =>
  button(press, "ibtn", [icon(name)], { "aria-label": WORDS[id], title: WORDS[id], "data-m": id, "aria-describedby": label });

const lockButton = (act) => worded("MSG-WEB-LOCK", act.lock, "btn", "lock-simple");
const pair = (...buttons) => make("div", "pair", buttons);

// WEB-01.20: what every field has, so that no spelling or saving service gets its text.
const TYPED = { autocomplete: "off", spellcheck: "false", autocapitalize: "off" };

// The messages that are no plain error (red, with a warning sign): their colour, their icon and, of two, their button.
const NOTICES = {
  "MSG-WEB-LOCKED": ["neu", "lock-simple"],
  "MSG-WEB-LOCKED-IDLE": ["neu", "lock-simple"],
  "MSG-WEB-LOCKED-ERROR": ["warn", "warning"],
  "MSG-WEB-SESSION-ENDED": ["neu", "clock"],
  "MSG-WEB-ADD-UNFINISHED": ["warn", "warning"],
  "MSG-WEB-PASSKEY-CANCELLED": ["warn", "fingerprint"],
  "MSG-WEB-PASSKEY-FAILED": ["", "fingerprint"],
  "MSG-WEB-PASSKEY-UNSUITABLE": ["", "fingerprint"],
  "MSG-WEB-RATE-LIMITED": ["warn", "hourglass-medium"],
  "MSG-WEB-NETWORK": ["warn", "cloud-slash"],
  "MSG-WEB-ACCOUNT-NEEDS-UPDATE": ["warn", "warning"],
  "MSG-WEB-VAULT-NEEDS-UPDATE": ["warn", "warning"],
  "MSG-WEB-VAULT-TOO-COSTLY": ["", "memory"],
  "MSG-WEB-VAULT-NO-PART": ["warn", "info"],
  "MSG-WEB-KEPT-FAILED": ["warn", "key"],
  "MSG-WEB-NOT-KEPT": ["neu", "info", "MSG-WEB-OK", "ok"],
  "MSG-WEB-CLEAR-FAILED": ["warn", "clipboard-text", "MSG-WEB-CLEAR-BUTTON", "clear"],
};
// The messages about what was typed: under the field, where the page has one.
const FIELD_ERRORS = ["MSG-WEB-ACCOUNT-PASSWORD-WRONG", "MSG-WEB-MASTER-WRONG", "MSG-WEB-KIT-FAILED"];

/** The box of one notice. */
function banner(m, act) {
  const [kind, name, word, handler] = NOTICES[m.id] ?? ["", "warning-circle"];
  return make("div", `notice ${kind}`, [icon(name), make("div", "", [
    say(make("div"), m.id, m),
    word && make("div", "acts", [worded(word, act[handler])]),
  ])]);
}

/**
 * The page's one live region: a screen reader reads each notice once, when it comes. slot(place) gives the function that
 * puts one notice there (or takes it out, with null); home() is where the focus goes when a notice that held it goes.
 */
function live(home) {
  const region = make("div", "live", [], { role: "status", "aria-atomic": "false" });
  const slot = (place) => {
    let now = null;
    return (next) => {
      const held = now?.contains(document.activeElement);
      now?.remove();
      if (next) region[place](next);
      now = next;
      if (held) home().focus();
    };
  };
  return { region, slot };
}

/** A vault's name: its own once it was opened, else its id's first 8 digits (WEB-01.8). */
const vaultName = ({ id, name }) =>
  name || say(make("span"), "MSG-WEB-VAULT-ROW/id", { id: `${id.slice(0, 4)} ${id.slice(4, 8)}` }).textContent;

/** Bytes as KB, MB or GB with one decimal. A KB has 1,024 bytes, as in the Mac's Vault settings, which show the same size. */
function size(bytes) {
  let count = bytes / 1024, unit = 0;
  for (; count >= 999.95 && unit < 2; unit++) count /= 1024; // 999.95 would read 1000.0
  return `${count.toFixed(1)} ${UNITS[unit]}`;
}

/** A code with one space after its first half (FEA-04.15), for the screen only. */
const spaced = (code) => `${code.slice(0, code.length / 2)} ${code.slice(code.length / 2)}`;

// The standard icons 0 to 68, as the Mac draws them (Logos.swift): the glyph and its colour.
const ICONS = [
  "key gray", "globe-simple blue", "warning orange", "hard-drives slate", "push-pin red", "users-three pink",
  "squares-four purple", "note yellow", "plug gray", "identification-card blue", "file-text gray", "camera gray",
  "wifi-high cyan", "key orange", "lightning yellow", "scan gray", "star yellow", "disc gray", "monitor blue",
  "envelope-simple blue", "gear-six graphite", "clipboard-text gray", "file-plus gray", "desktop gray",
  "lightning orange", "tray blue", "floppy-disk gray", "hard-drive gray", "file gray", "terminal graphite",
  "terminal-window graphite", "printer gray", "squares-four purple", "play green", "wrench gray", "globe blue",
  "archive brown", "bank green", "hard-drive blue", "clock gray", "magnifying-glass blue", "flag red", "cpu gray",
  "trash gray", "note-pencil yellow", "x-circle red", "info blue", "shopping-bag orange", "folder-simple blue",
  "folder-open blue", "archive-box brown", "lock-open green", "lock-simple graphite", "check-circle green",
  "pen gray", "image purple", "book-open brown", "list-bullets gray", "user-circle blue", "briefcase brown",
  "house-line orange", "star orange", "linux-logo gray", "feather gray", "apple-logo gray", "article gray",
  "currency-dollar green", "certificate blue", "device-mobile gray",
];
const FOLDER = 48, PROTECTED = 52;

/** An entry's picture: its standard icon, else (none, or one of its own, WEB-01.11) its title's first letter, coloured by the title. */
function logo(number, title, size = "") {
  const known = (number && ICONS[number]) || (title === null && ICONS[PROTECTED]); // a number over 68 is icon 0 (MOD-06.4)
  if (known) {
    const [name, color] = known.split(" ");
    return make("span", `logo ${size} ${color}`, [icon(name, "ph-fill")]);
  }
  let hue = 0;
  for (const letter of title) hue = (hue * 31 + letter.charCodeAt(0)) % 360;
  const [h2, h1, h0] = String(hue).padStart(3, "0");
  return put(make("span", `logo letter ${size} h2-${h2} h1-${h1} h0-${h0}`, [], { "aria-hidden": "true" }),
    new Intl.Segmenter().segment(title).containing(0)?.segment ?? "");
}

/**
 * The entry list: 50 rows in a chunk of their height, and only the chunks near the view (and the tab stop's) hold their
 * rows, so 10,000 entries cost what a few hundred do. One row is the tab stop, the one that had the focus last; the arrows,
 * Page Up, Page Down, Home and End move it and choose its entry, as in the Mac's list.
 */
function listbox(entries, selected, choose) {
  const CHUNK = 50, ROW = 56; // app.css: .chunk is 50 rows of 56 px
  const box = make("div", "rows", [], { role: "listbox", "aria-labelledby": "title" });
  const chunks = Array.from({ length: Math.ceil(entries.length / CHUNK) }, () => make("div", "chunk"));
  box.append(...chunks);
  let at = Math.max(0, entries.findIndex((e) => e.id === selected)); // the tab stop
  const row = (n) => chunks[Math.floor(n / CHUNK)]?.children[n % CHUNK];
  const draw = () => {
    const first = box.scrollTop / (CHUNK * ROW) - 2, last = (box.scrollTop + box.clientHeight) / (CHUNK * ROW) + 1;
    chunks.forEach((chunk, c) => {
      const wanted = (c > first && c < last) || c === Math.floor(at / CHUNK) || c === chunks.length - 1;
      if (wanted === chunk.hasChildNodes()) return;
      chunk.replaceChildren(...(wanted ? entries.slice(c * CHUNK, (c + 1) * CHUNK) : []).map((e, k) => line(e, c * CHUNK + k)));
    });
  };
  const go = (event, n) => {
    at = n;
    selected = entries[n].id;
    draw();
    for (const old of box.querySelectorAll('[tabindex="0"], [aria-selected="true"]')) {
      old.tabIndex = -1;
      old.setAttribute("aria-selected", "false");
    }
    row(n).tabIndex = 0;
    row(n).setAttribute("aria-selected", "true");
    row(n).scrollIntoView({ block: "nearest" });
    row(n).focus({ preventScroll: true }); // Safari does not focus a clicked button
    choose(event, selected);
  };
  const line = (e, n) => button((event) => go(event, n), "row", [
    make("span", "idc", [logo(e.icon, e.title), make("span", "", [
      value(make("b"), e.title),
      e.username !== "" && value(make("small"), e.username),
    ])]),
    make("span", "marks", [
      e.code && mark("clock-countdown", "MSG-WEB-FIELD-CODE"),
      e.expired && mark("calendar-x", "MSG-WEB-EXPIRED", "neg"),
    ]),
  ], { role: "option", "aria-selected": e.id === selected, "aria-posinset": n + 1, "aria-setsize": entries.length, tabindex: n === at ? 0 : -1 });
  box.addEventListener("focusin", ({ target }) => { // by a press that chose nothing, or a screen reader
    row(at).tabIndex = -1;
    at = target.getAttribute("aria-posinset") - 1;
    target.tabIndex = 0;
  });
  box.addEventListener("scroll", draw);
  new ResizeObserver(draw).observe(box); // a window that grows shows more rows
  box.addEventListener("keydown", (event) => {
    const page = Math.max(1, Math.floor(box.clientHeight / ROW) - 1);
    const step = { ArrowDown: 1, ArrowUp: -1, PageDown: page, PageUp: -page, Home: -entries.length, End: entries.length }[event.key];
    if (!step || event.metaKey || event.ctrlKey || event.altKey) return;
    event.preventDefault();
    const to = Math.min(Math.max(at + step, 0), entries.length - 1);
    if (entries[to].id !== selected) go(event, to); // at the end of the list nothing is drawn again
  });
  return {
    box,
    stop: () => row(at),
    /** Draws the rows, once the box is in the page, with the tab stop in view. */
    open() {
      draw();
      box.scrollTop = (at + 1) * ROW - box.clientHeight; // not the window: the search box stays in view
      draw();
    },
  };
}

// The Mac's labels of an entry's own fields; every other field is a custom one, under its own name.
const FIELDS = new Map([
  ["Title", "MSG-WEB-FIELD-TITLE"],
  ["UserName", "MSG-WEB-FIELD-USERNAME"],
  ["Password", "MSG-WEB-FIELD-PASSWORD"],
  ["URL", "MSG-WEB-FIELD-WEBSITE"],
  ["Notes", "MSG-WEB-FIELD-NOTES"],
]);

/** Colours the digits and the symbols of a shown value, which stays one text in one node (WEB-01.13). */
function colour(node, text) {
  // One colour in an older browser, and for a text so long that its colours would hold up Lock. A page that went shows nothing.
  if (!CSS.highlights || text.length > 10000 || !node.isConnected) return;
  // No regular expression: the engine keeps the whole text of the last match (RegExp.input), also after a lock.
  const kind = (c) => (c >= "0" && c <= "9" ? "digit" : (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || !c.trim() ? "" : "symbol");
  const marks = { "": new Highlight(), digit: new Highlight(), symbol: new Highlight() }, startContainer = node.firstChild;
  for (let from = 0, to = 1; from < text.length; to++) {
    if (to < text.length && kind(text[to]) === kind(text[from])) continue;
    marks[kind(text[from])].add(new StaticRange({ startContainer, startOffset: from, endContainer: startContainer, endOffset: to }));
    from = to;
  }
  CSS.highlights.set("digit", marks.digit);
  CSS.highlights.set("symbol", marks.symbol);
}

/** A day in the browser's time zone, or the fixed text for a time that no calendar has (MOD-09.18). */
const day = (date) => date.getFullYear() >= 1 && date.getFullYear() <= 9999
  ? put(make("span"), date.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" }))
  : say(make("span"), "MSG-WEB-DATE-INVALID");

/** The entry beside the list (WEB-01.11 to WEB-01.15): its nodes and the functions that change them in place. */
function detail(e, act) {
  const masks = new Map(); // a field's name -> shows its value in its node, or the mask again (null)
  let labels = 0;
  const row = (label, body, controls = []) => make("div", "fld", [make("div", "", [label, ...body]), ...controls]);
  const label = (id) => say(make("span", "lb", [], { id: `f${labels++}` }), id);
  const own = (f) => { // a field of the entry, with Show and Copy where it offers them
    const id = FIELDS.get(f.name), name = id ? WORDS[id] : f.name;
    const head = id ? label(id) : put(make("span", "lb", [], { id: `f${labels++}` }), f.name);
    const look = f.text === null ? "v pw" : !id || id === "MSG-WEB-FIELD-NOTES" ? "v wrap" : "v";
    const text = value(make("span", look), f.text);
    let shown = false;
    const eye = f.show && iconed("MSG-WEB-SHOW", (event) => (shown ? act.hide : act.show)?.(event, f.name), "eye", head.id);
    const copy = f.copy && iconed("MSG-WEB-COPY", (event) => act.copy?.(event, f.name, name), "copy", head.id);
    masks.set(f.name, (secret) => {
      if (!eye || (secret === null && !shown)) return; // it has no Show, or it is masked already
      shown = secret !== null;
      const word = shown ? "MSG-WEB-HIDE" : "MSG-WEB-SHOW";
      value(text, secret).classList.toggle("shown", shown);
      eye.dataset.m = word;
      eye.title = WORDS[word];
      eye.setAttribute("aria-label", WORDS[word]);
      eye.replaceChildren(icon(shown ? "eye-slash" : "eye"));
      if (shown) colour(text, secret);
    });
    return row(head, [text], [eye, copy]);
  };
  // An own field without a text is left out, a custom one is not (the Mac's rule); Title stands here only when the vault
  // protects it, because the head shows it otherwise.
  const fields = e.fields.filter((f) => (f.text !== "" || !FIELDS.has(f.name)) && (f.name !== "Title" || f.text === null));
  const has = (pick) => fields.filter((f) => pick(FIELDS.get(f.name))).map(own);

  const digits = make("span", "big", [], { "data-m": "code" });
  const bar = make("progress", "bar", [], { "aria-hidden": "true" }); // the line under it says the same
  const left = make("span", "secs");
  const code = ({ code, period, seconds }) => {
    if (digits.textContent !== spaced(code)) digits.textContent = spaced(code); // else a selection in it would go each second
    bar.max = period;
    bar.value = seconds;
    say(left, "MSG-WEB-CODE-SECONDS", { seconds });
  };
  const codeRow = () => {
    const head = label("MSG-WEB-FIELD-CODE");
    if (e.code.error) return row(head, [say(make("span", "v neg"), e.code.error)]); // FEA-04.10: no countdown, no Copy
    code(e.code);
    return row(head, [digits, bar, left], [iconed("MSG-WEB-COPY", (event) => act.copyCode?.(event, WORDS["MSG-WEB-FIELD-CODE"]), "copy", head.id)]);
  };

  const first = [
    ...has((id) => id && id !== "MSG-WEB-FIELD-NOTES"),
    e.code && codeRow(),
    e.passkey && row(label("MSG-WEB-FIELD-PASSKEY"), [say(make("span", "v wrap"), "MSG-WEB-PASSKEY-LINE", e.passkey)],
      [make("span", "ibtn", [icon("fingerprint")])]), // no Show, no Copy (INT-04.51)
    ...has((id) => !id),
  ].filter(Boolean);
  const second = [
    e.tags.length && row(label("MSG-WEB-FIELD-TAGS"), [make("span", "chips", e.tags.map((tag) => put(make("span", "chip"), tag)))]),
    e.attachments.length && row(label("MSG-WEB-FIELD-ATTACHMENTS"),
      e.attachments.map((name) => make("span", "file", [icon("paperclip"), put(make("span"), name)]))), // by name only
    ...has((id) => id === "MSG-WEB-FIELD-NOTES"),
    e.expires !== null && row(label("MSG-WEB-FIELD-EXPIRES"), [make("span", "when", [
      day(new Date(e.expires * 1000)),
      e.expired && mark("calendar-x", "MSG-WEB-EXPIRED", "neg"),
    ])]),
  ].filter(Boolean);

  const mask = () => {
    CSS.highlights?.clear();
    for (const set of masks.values()) set(null);
  };
  return {
    nodes: [
      make("div", "rhead", [logo(e.icon, e.title, "lg"), make("div", "", [
        say(make("span", "lb"), "MSG-WEB-FIELD-TITLE"),
        value(make("h2", "", [], { id: "name" }), e.title),
      ])]),
      first.length && make("div", "panel", first),
      second.length && make("div", "panel", second),
    ].filter(Boolean),
    mask,
    reveal(name, text) {
      mask(); // one value at a time (WEB-01.13)
      masks.get(name)?.(text);
    },
    code,
  };
}

// ---------- The screens ----------

/**
 * A page of one card: its tile, its title (with `values` in its words) and the text under it (`about`), its field, its
 * notices, and the rest. `look` is "msg" for a title that is one plain message, "compare" for the code to compare. `busy`
 * is the message that stands in the primary button while it works. The focus starts in the field, else on the primary
 * button, else on the title.
 */
function card(act, { face: [color, name], title, look = "", about, values, field, rest = [], busy: working, lock }) {
  const head = say(make(look === "msg" ? "p" : "h1", look, [], { id: "title", tabindex: "-1" }), title, values);
  const go = rest.flatMap((node) => [node, ...node.children]).find((node) => node.matches(".primary")); // the primary button
  const home = () => (field && !field.input.disabled ? field.input : go ?? head);
  const { region, slot } = live(home);
  const [put1, put2] = [slot("prepend"), slot("append")];
  const told = [home() !== head && "title", about && "about"].filter(Boolean).join(" ");
  if (told) home().setAttribute("aria-describedby", told);
  field?.input.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" || !alone(event) || field.input.matches("textarea")) return;
    event.preventDefault(); // else the same key press also clicks the next page's button
    go.click();
  });
  field?.node.append(region);
  const page = make("div", "page", [
    lock && make("div", "top", [lockButton(act)]),
    make("main", "sheet", [make("div", "lock", [make("div", "ucard", [
      tile(color, name, "xl"),
      head,
      about && say(make("p", "", [], { id: "about" }), about, values),
      (field || rest.length) && make("div", "stack", [field ? field.node : region, ...rest]),
    ])])]),
  ]);
  const word = go?.lastElementChild.dataset.m;
  return {
    page,
    home,
    ...(field && { input: field.input }),
    notice(m) {
      const wrong = Boolean(field && m && FIELD_ERRORS.includes(m.id));
      field?.box.classList.toggle("bad", wrong);
      wrong ? field.input.setAttribute("aria-invalid", "true") : field?.input.removeAttribute("aria-invalid");
      put1(m && (wrong ? make("div", "uerr", [icon("warning-circle"), say(make("span"), m.id, m)]) : banner(m, act)));
    },
    clearFailed: (on) => put2(on ? banner({ id: "MSG-WEB-CLEAR-FAILED" }, act) : null),
    ...(working && { busy(on) {
      say(go.lastElementChild, on ? working : word);
      go.setAttribute("aria-disabled", String(on));
      if (field) field.input.disabled = on;
      field?.box.classList.toggle("off", on);
      home().focus();
    } }),
  };
}

/** A field under its label. The input has no name, and no id: the label holds it. */
function typed(label, tag, attributes) {
  const input = make(tag, tag === "textarea" ? "ta mono" : attributes.type === "text" ? "mono" : "", [], { ...attributes, ...TYPED });
  const box = tag === "textarea" ? input : make("span", "inp lg", [icon("key"), input]);
  return { input, box, node: make("div", "field", [make("label", "", [say(make("span", "lab"), label), box])]) };
}
const password = (label) => typed(label, "input", { type: "password" });

const cancel = (act) => worded("MSG-WEB-CANCEL", act.cancel, "btn xl");
const wide = (id, press, name) => worded(id, press, "btn xl wide", name);
const primary = (id, press, cls = "", name) => worded(id, press, `btn primary xl ${cls}`, name);
// The two ways to the account's key, in add-choose and known-choose.
const ways = (act) => [wide("MSG-WEB-ADD-CODE", act.code, "desktop"), wide("MSG-WEB-ADD-KIT", act.kit, "identification-card")];
const LIMITS = ["TYPED", "MEMORY", "CLIPBOARD", "ROLLBACK", "SAVED-PASSWORD", "EXTENSIONS"];

// One function for each state of WEB-01.23. Above each: its data; its handlers, which get the click's event first; what
// show() returns for it, beside notice(m), which puts the message { id, its values } in the live region (null takes it
// out), and clearFailed(on), which does the same for MSG-WEB-CLEAR-FAILED. Any data may hold `notice` and `clearFailed`, but
// for wasm-off, code-failed and signin-wait, which show their one message alone.
const SCREENS = {
  "wasm-off": (data, act) => card(act, { face: ["orange", "warning"], title: "MSG-WEB-WASM-OFF", look: "msg" }),

  "code-failed": (data, act) => card(act, { face: ["red", "warning-circle"], title: "MSG-WEB-CODE-LOAD-FAILED", look: "msg" }),

  // act: signin, add, clear
  signin: (data, act) => card(act, {
    face: ["teal", "keyhole"],
    title: "MSG-WEB-SIGNIN-TITLE",
    rest: [
      primary("MSG-WEB-SIGNIN-BUTTON", act.signin, "wide", "fingerprint"),
      wide("MSG-WEB-SIGNIN-ADD", act.add),
      make("div", "notice neu", [icon("info"), say(make("div"), "MSG-WEB-SERVED-CODE")]), // WEB-02.12: in full, no click
      make("details", "", [
        make("summary", "", [icon("caret-right"), say(make("span"), "MSG-WEB-LIMITS")]),
        make("div", "", LIMITS.map((limit) => say(make("p"), `MSG-WEB-LIMIT-${limit}`))),
      ]),
    ],
  }),

  "signin-wait": (data, act) => card(act, { face: ["purple", "fingerprint"], title: "MSG-WEB-PASSKEY-WAIT", look: "msg" }),

  // act: code, kit, cancel
  "add-choose": (data, act) => card(act, {
    face: ["cyan", "browser"],
    title: "MSG-WEB-ADD-TITLE",
    about: "MSG-WEB-ADD-BODY",
    rest: [...ways(act), make("div", "opts", [worded("MSG-WEB-CANCEL", act.cancel)])],
  }),

  // act: next, cancel; returns input
  "add-code": (data, act) => card(act, {
    face: ["cyan", "desktop"],
    title: "MSG-WEB-CODE-TITLE",
    about: "MSG-WEB-CODE-HELP",
    field: typed("MSG-WEB-CODE-LABEL", "input", { type: "text" }),
    rest: [pair(cancel(act), primary("MSG-WEB-CONTINUE", act.next))],
  }),

  // data: name (the passkey's, WEB-03.3), busy; act: make, cancel; returns busy
  "add-passkey": (data, act) => card(act, {
    face: ["purple", "fingerprint"],
    title: "MSG-WEB-PASSKEY-TITLE",
    about: "MSG-WEB-PASSKEY-BODY",
    values: data,
    rest: [pair(cancel(act), primary("MSG-WEB-PASSKEY-MAKE", act.make))],
    busy: "MSG-WEB-PASSKEY-WAIT",
  }),

  // act: cancel
  "add-compare-wait": (data, act) => card(act, {
    face: ["cyan", "hourglass-medium"],
    title: "MSG-WEB-COMPARE-WAIT",
    look: "msg",
    rest: [wide("MSG-WEB-CANCEL", act.cancel)],
  }),

  // data: code (its 6 digits); act: differ, match, neither the default (SYN-05.5)
  "add-compare": (data, act) => card(act, {
    face: ["cyan", "shield-check"],
    title: "MSG-WEB-COMPARE",
    look: "compare",
    values: { code: spaced(data.code) },
    rest: [pair(worded("MSG-WEB-CODES-DIFFER", act.differ, "btn xl"), worded("MSG-WEB-CODES-MATCH", act.match, "btn xl"))],
  }),

  // act: cancel
  "add-wait-mac": (data, act) => card(act, {
    face: ["cyan", "hourglass-medium"],
    title: "MSG-WEB-WAIT-MAC-MATCH",
    look: "msg",
    rest: [wide("MSG-WEB-CANCEL", act.cancel)],
  }),

  // act: ok
  "add-failed": (data, act) => card(act, {
    face: ["red", "warning-circle"],
    title: "MSG-WEB-COMPARE-FAILED",
    look: "msg",
    rest: [primary("MSG-WEB-OK", act.ok, "wide")],
  }),

  // data: busy; act: finish; returns busy
  "add-finish": (data, act) => card(act, {
    face: ["purple", "fingerprint"],
    title: "MSG-WEB-FINISH-TITLE",
    about: "MSG-WEB-FINISH-BODY",
    rest: [primary("MSG-WEB-FINISH", act.finish, "wide", "fingerprint")],
    busy: "MSG-WEB-PASSKEY-WAIT",
  }),

  // act: next, cancel; returns input (Enter makes a line in it)
  "add-kit": (data, act) => card(act, {
    face: ["cyan", "identification-card"],
    title: "MSG-WEB-KIT-TITLE",
    about: "MSG-WEB-KIT-HELP",
    field: typed("MSG-WEB-KIT-LABEL", "textarea", { rows: "6" }),
    rest: [pair(cancel(act), primary("MSG-WEB-CONTINUE", act.next))],
  }),

  // data: busy; act: unlock, cancel; returns input, busy
  "add-kit-password": (data, act) => card(act, {
    face: ["cyan", "user-circle"],
    title: "MSG-WEB-ACCOUNT-TITLE",
    field: password("MSG-WEB-ACCOUNT-LABEL"),
    rest: [pair(cancel(act), primary("MSG-WEB-ACCOUNT-UNLOCK", act.unlock))],
    busy: "MSG-WEB-UNLOCKING",
  }),

  // act: code, kit, lock
  "known-choose": (data, act) => card(act, {
    face: ["cyan", "user-circle"],
    title: "MSG-WEB-KNOWN-TITLE",
    about: "MSG-WEB-KNOWN-BODY",
    rest: ways(act),
    lock: true,
  }),

  // data: busy; act: unlock, lock; returns input, busy
  "account-unlock": (data, act) => card(act, {
    face: ["cyan", "user-circle"],
    title: "MSG-WEB-ACCOUNT-TITLE",
    field: password("MSG-WEB-ACCOUNT-LABEL"),
    rest: [primary("MSG-WEB-ACCOUNT-UNLOCK", act.unlock, "wide")],
    busy: "MSG-WEB-UNLOCKING",
    lock: true,
  }),

  // data: vaults [{ id, size (bytes), name (null until it was opened) }]; act: open(event, id), lock, ok; returns list({ vaults })
  vaults(data, act) {
    const place = make("div");
    const view = card(act, { face: ["teal", "vault"], title: "MSG-WEB-VAULTS-TITLE", rest: [place], lock: true });
    let rows = new Map(); // a vault's id -> its button
    view.list = ({ vaults }) => {
      const held = [...rows].find(([, row]) => row === document.activeElement);
      rows = new Map(vaults.map((vault) => [vault.id, button((event) => act.open?.(event, vault.id), "row", [
        tile("gray", "vault", "md"),
        say(make("span"), "MSG-WEB-VAULT-ROW", { vault: vaultName(vault), size: size(vault.size) }),
        icon("caret-right"),
      ])]));
      place.replaceChildren(rows.size ? make("div", "panel vaults", [...rows.values()]) : say(make("div", "empty"), "MSG-WEB-VAULTS-EMPTY"));
      if (held) (rows.get(held[0]) ?? view.home()).focus();
    };
    return view;
  },

  // data: vault { id, name }, busy; act: unlock, cancel, lock; returns input, busy
  "vault-unlock": (data, act) => card(act, {
    face: ["gray", "vault"],
    title: "MSG-WEB-VAULT-UNLOCK-TITLE",
    values: { vault: vaultName(data.vault) },
    field: password("MSG-WEB-MASTER-LABEL"),
    rest: [pair(cancel(act), primary("MSG-WEB-VAULT-UNLOCK", act.unlock))],
    busy: "MSG-WEB-UNLOCKING",
    lock: true,
  }),

  // data: groups [{ id, name, parent, icon }] in tree order; what list() and entry() take
  // act: search(event, text), view(event, view), choose(event, id), vaults, lock, clear, and the entry's: show(event, name),
  //   hide(event, name), copy(event, name, label), copyCode(event, label)
  // returns input (the search box), list({ view, entries, selected, message }), entry(e), reveal(name, text), mask(), code(c)
  browse(data, act) {
    const words = WORDS["MSG-WEB-SEARCH-LABEL"];
    const search = make("input", "", [], { type: "search", placeholder: words, "aria-label": words, "data-m": "MSG-WEB-SEARCH-LABEL", ...TYPED });
    const escape = (event) => { // FEA-01.27: in the search box and in the list
      if (event.key !== "Escape" || !alone(event) || !search.value) return;
      event.preventDefault();
      search.value = "";
      act.search?.(event, "");
    };
    search.addEventListener("input", (event) => act.search?.(event, search.value));
    search.addEventListener("keydown", escape);

    const views = new Map(); // "all", "expired" or a group's id -> its button
    const item = (view, face, label, cls = "") => {
      views.set(view, button((event) => {
        search.value = ""; // another view ends the search (FEA-01.27)
        act.view?.(event, view);
      }, `si ${cls}`, [face, label]));
      return make("li", "", [views.get(view)]);
    };
    const depth = new Map(); // the root group, at 0, is not drawn
    for (const group of data.groups) depth.set(group.id, group.parent === null ? 0 : depth.get(group.parent) + 1);
    const side = make("nav", "sb", [
      make("ul", "", [
        item("all", tile("blue", "tray"), say(make("span", "lbl"), "MSG-WEB-ALL-ENTRIES")),
        item("expired", tile("orange", "calendar-x"), say(make("span", "lbl"), "MSG-WEB-EXPIRED")),
      ]),
      make("ul", "", data.groups.filter((group) => group.parent !== null).map((group) => {
        const [name, color] = (ICONS[group.icon] ?? ICONS[FOLDER]).split(" ");
        return item(group.id, tile(color, name), put(make("span", "lbl"), group.name), ["", "sub", "sub2", "sub3", "sub4"][Math.min(depth.get(group.id) - 1, 4)]);
      })),
    ]);

    const title = make("h1", "", [], { id: "title" });
    const table = make("section", "tbl");
    const rail = make("aside", "rail", [], { "aria-labelledby": "name" });
    let rows = null, shown = null; // the list, the entry beside it
    const home = () => rows?.stop() ?? search;
    const { region, slot } = live(home);
    const [toast, text, clear] = [slot("append"), slot("append"), slot("append")];
    const page = make("div", "shell", [
      make("div", "tb", [
        make("div", "left", [tile("teal", "keyhole", "md")]),
        make("label", "search", [icon("magnifying-glass"), search]),
        make("div", "right", [
          say(make("span", "ro"), "MSG-WEB-READ-ONLY"),
          worded("MSG-WEB-VAULTS", act.vaults, "btn", "vault"),
          lockButton(act),
        ]),
      ]),
      side,
      make("main", "sheet", [make("div", "trow", [title]), make("div", "work", [region, table, rail])]),
    ]);
    const choose = (event, id) => {
      act.choose?.(event, id);
      if (event.detail) rail.scrollIntoView({ block: "start" }); // a click in a narrow window, where the entry is under the list
    };
    return {
      page,
      home,
      input: search,
      notice: (m) => toast(m && make("div", "toast", [m.id === "MSG-WEB-COPIED" && icon("check"), say(make("span"), m.id, m)])),
      clearFailed: (on) => clear(on ? banner({ id: "MSG-WEB-CLEAR-FAILED" }, act) : null),
      list({ view, entries, selected = null, message }) {
        shown?.mask(); // another view, or a change of the search (WEB-01.13)
        for (const node of views.values()) node.removeAttribute("aria-current");
        views.get(view).setAttribute("aria-current", "page");
        const label = views.get(view).lastElementChild;
        title.dataset.m = label.dataset.m;
        title.textContent = label.textContent;
        const held = table.contains(document.activeElement);
        rows = listbox(entries, selected, choose);
        rows.box.addEventListener("keydown", escape);
        table.replaceChildren(rows.box);
        table.hidden = !entries.length;
        rows.open();
        const id = message ?? (entries.length ? null : "MSG-WEB-LIST-EMPTY");
        text(id && say(make("div", "empty"), id));
        if (held) home().focus();
      },
      entry(e) {
        const held = rail.contains(document.activeElement);
        shown?.mask();
        shown = e && detail(e, act);
        rail.replaceChildren(...(shown ? shown.nodes : []));
        rail.scrollTop = 0;
        if (shown && !rail.querySelector("button")) rail.tabIndex = 0; // a note alone: Safari scrolls only what has the focus
        else rail.removeAttribute("tabindex");
        if (held) home().focus();
      },
      reveal: (name, text) => shown?.reveal(name, text),
      mask: () => shown?.mask(),
      code: (c) => shown?.code(c),
    };
  },
};
SCREENS.entry = SCREENS.browse; // WEB-01.23's entry is browse with data.entry

// Escape does what Cancel does, where the page has Cancel. browse has its own (FEA-01.27).
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && alone(event)) document.querySelector('[data-m="MSG-WEB-CANCEL"]')?.closest("button").click();
});

// ---------- show() ----------

/**
 * Draws a state in place of the whole page, sets the focus, and returns the parts that its controller reaches: the input
 * and the functions that change the page in place. Nothing here keeps the old page, the data or the handlers.
 */
function show(state, data = {}, act = {}) {
  for (const input of document.querySelectorAll("input, textarea")) input.value = ""; // WEB-01.17 step 4
  CSS.highlights?.clear();
  document.body.replaceChildren(); // an error below leaves an empty page, never the last one
  const { page, home, ...view } = SCREENS[state](data, act);
  document.body.append(page);
  view.list?.(data);
  view.entry?.(data.entry ?? null);
  if (data.notice) view.notice(data.notice);
  if (data.clearFailed) view.clearFailed(true);
  if (data.busy) view.busy(true);
  scrollTo(0, 0);
  home().focus();
  return view;
}

// ---------- The start (WEB-01.6) ----------

// Fetches vault.wasm and compiles it. The browser refuses bytes that do not match the integrity value, which
// scripts/repro-build.sh --web writes here over sha384-vault.wasm (WEB-02.7), so changed code never runs.
async function load() {
  if (typeof WebAssembly === "undefined") return "wasm-off";
  let reply;
  try {
    reply = await fetch("vault.wasm", { integrity: "sha384-vault.wasm" });
  } catch {
    return "code-failed";
  }
  if (reply.status !== 200) return "code-failed";
  try {
    await WebAssembly.compileStreaming(reply);
  } catch {
    return "wasm-off";
  }
  return "signin";
}

document.getElementById("stuck").remove(); // this file runs; MSG-WEB-LOADING goes with the first screen
show(await load());
