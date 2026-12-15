# E20-S8a Web sign-in, unlock and lock: Verify sign-off, part 1 (the web vault's screens)

Story: E20-S8a, part 1 of 2 (plan/epics.md, its card and Checks line; LD-1520), under its brief's rulings R1 to R11 and checks C1 to C8 (builds/e20s8v/brief.md), round 2's and round 3's rulings (builds/e20s8v/r2-rulings.md, r3-rulings.md), the lead's landing rulings (builds/e20s8v/r3-landing-rulings.md) and m45's lead rows, block E20-S8a (a) to (f) (builds/records-m45/lead-rows.md). Cards: WEB-01 (WEB-01.6, .8, .11 to .15, .17, .20, .22, .23 and its Messages table; T01, T06, T20, T21, T22), WEB-02 (WEB-02.4, .5, .7, .11, .12; T12), WEB-03's messages, FEA-01.27 to FEA-01.35 and FEA-04.15 on the web.
Date: 2026-12-15.
Role: Verify. It proved from a private clone that the E20-S8a part 1 pick on candidate-m45 is the round 3 patch both Checkers approved and that the tables commit moves only what m45's picks need; read the lead's three-part run of record of the candidate's top and found the part's two new tests in it; read the page at the top against the board's Checks line, the brief's C1 to C8 and the sensitive rules (rule 3, rule 4, LD-340), and answered the Sensitive Checker 2 questions from code and tests; proved that the saved browser proofs ran on the top's page bytes; queued its own reruns in the side lane (its Rust and page mutants first, then two builds of the top, the browser suites and Chromium parity, none of which started: the lane waits for AC or 40 % battery, and the Mac ran on battery from 18 % to 8 %); judged every Checker finding and carried row; and wrote the card, LD and findings rows (E20-S8a-proposed-rows.md).

**Result: SIGNED WITH LIMITS.** The pick on Main is exactly round 3's approved patch (15 paths, every blob the approved one, and no other m45 commit touches them), and the tables commit moves only the other picks' pins and routes; this part moves none. The run of record of 376ff38, three parts with one tool, passes with 0 names lost and 0 newly ignored, and both of the part's new tests pass in it (`web02_4_the_web_folder_is_the_served_files`, `web02_12_t12_the_page_says_the_cards_words`). The page holds no secret of its own: one `show(state, data, act)` replaces the whole body, empties every field first and keeps nothing outside the call; every vault, server or typed text goes in by `textContent`; the only network call is the start's fetch of `vault.wasm` with its integrity value; there is no storage, timer, worker, console or regular expression over a value; the served CSP refuses any HTML sink (`require-trusted-types-for 'script'; trusted-types 'none'`) and any form submission (`form-action 'none'`). The web folder at round 2's head, at the approved head and at the top is one git tree (268c2697), so round 2's browser proofs (93 and 21 screen checks, 10 gap checks, 212 of 212 frames in Chromium and in WebKit, 94 of 94 page mutants) and Checker 1's own reruns at the approved head stand for the top's page. Verify's own heavy reruns did not run: the side lane held them for power the whole time (16:49 to 17:45 +0100, battery 18 % down to 8 %, discharging, powermode 2, behind eight older steps), so Verify stopped them unstarted and the saved proofs stand in their place (proof/side-lane.txt). Nothing Critical or High is open.

## The whole difference

| Item | Result |
|---|---|
| Base | Main d797610636ca62eeb7cd4a4b56a5bb81724eb01e (after m44's records). Round 3 was reviewed on 1b1a6c8029dd17383087c66f8ab8abd52cb75f48 (m44's lead rows), round 2 on 0d38ddba |
| Commits | candidate-m45 on Main, each one's parent the one before: E20-S5 450c08a1, E20-S7 part 1 d8f0fbdb, E20-S7 part 2 346c9c03, E20-S8b part 1 d3751e91, E20-S10 part 0 8e7648f5, E19-S1 290accb3, **E20-S8a part 1 `f9dc7a7a786ea5130d8586522e8afdd2f4317220`**, the lead's fix `287ef744069a3f92edf811e540fe6cd6daf5dd33` (WEB-04's words) and the tables `376ff3822c62bc3f6b8e2fecf22dba01b30915f7` (tree 9d725faf78fe5e1ca79b839dc3a2ec505cc77360). Author and committer of all nine: Joseph Demirian <hello@JosephDemirian.com>; no trailer (`git interpret-trailers --parse` empty for each), and no agent or tool named in any message |
| The reviewed patch | builds/e20s8v/r3/fix.patch, SHA-256 `58ff8027dc32c6e8e4e437068d2cc50dc2a0b58aaa8fab7bad9c2db8c585b72a`, 15 paths: the builder's head d21c4a4a23211ad8f8fb8fc9d9b7d21f8693d6a5 (tree 7ff03284049812d31c1c4c4ae45b1a4440f2bafa) on 1b1a6c80, in e20s8v-r3.bundle (SHA-256 9120003f…, its one head refs/heads/e20s8v3). The builder's seal (2ac9f79d…) names that head, tree, base and patch. Checker 1 and Checker 2 both APPROVE_EXACT_CANDIDATE; their seals (a3b7d648…, 47ecf2bc…) name d21c4a4a and tree 7ff03284, and the checkpoint copies equal the /private/tmp originals byte for byte |
| Patch on its base | `git apply` of fix.patch on 1b1a6c80 in a private index gives tree 7ff03284, the approved tree |
| The pick is the patch | The pick's parent is 290accb3 (E19-S1's pick). Its name and status list is the approved one: 15 paths (crates/larsal-ffi/src/e13s8/promise.tsv, crates/larsal-server/tests/web02.rs, spec/web/WEB-01-pages.md, web/app.css, web/app.js, web/index.html changed; the nine files of web/fonts added). For each path the parent's blob is the base's and the pick's is the approved one, and neither 287ef744 nor 376ff38 touches any of them, so the top holds the approved bytes (proof/pick-blobs.txt). No other m45 pick touches these 15 paths: there is no merged place in this part's files |
| Other picks that reach the page | E20-S8b part 1 changes larsal-web: `vault_tree` now gives each group's icon number, which the page draws as the Mac's sidebar does (crates/larsal-web/src/ops.rs:300, web/app.js:751, macos/Larsal/SidebarView.swift:127; the findings row of the group icon lands closed), and `otp_code` can give `MSG-OTP-UNSUPPORTED`, for which the page has no text (E20-S8b's Verify files that row, Low, for E20-S8b part 2). E20-S7 and E20-S8b make vault.wasm another build than round 2's; the page only fetches and compiles it. E19-S1 changes the web mode of scripts/repro-build.sh (`/bin/pwd -P`). E20-S5 adds routes under `/v1/web/` in larsal-server's http.rs; web.rs, which serves the 13 files with WEB-02.5's header fields, is unchanged. E20-S7 part 1's card item 16 (MSG-WEB-ACCOUNT-NO-MEMORY) does not land in m45 (C1R3-09, corrected): it goes to part 2 with the page's text |
| Tables | 376ff38 changes only scripts/guarded/tables/pins.json and routes.json. pins.json: reviewed_commit 20348320 to 287ef744 (the top's parent), one review "m45" added, 47 pins moved, each to its path's hash at 287ef744 and each path changed by a pick, 140 unchanged, 69 rows with none added or removed, no grant widened; no pin names web/ or spec/. routes.json: the fuzz_bins and fuzz_routes rows of `proto_webauthn` and `webauthn_reader` (E20-S5), `proto_approval` moved (E20-S7); each of the 45 fuzz routes equals the SHA-256 of its target at the top. native-expected.txt (633 19), programs.json (180 rows) and needs.json (21) unchanged. This part moves no pin, route, native count or program (proof/tables-check.txt) |
| Lead's checks before the run | builds/m45-verify/note.txt: the tables (69 rows, reviewed_commit 287ef744069a, 0 withheld, 0 route failures), privacy, names PASS (12,871 files), the merged meaning, the lines, the lanes and lint; one test name gone, crates/larsal-web/tests/deps.rs `e20_s3_b14_larsal_web_names_four_crates`, waived by builds/records-m45/waivers-m45.json's one row (E20-S8b part 1's rename to `…_five_crates`) |

## The run of record: 376ff38, three parts

| Item | Part 1 `--part 1/3` static | Part 2 `--part 2/3` rust | Part 3 `--part 3/3` native, docs, fuzz |
|---|---|---|---|
| Root | /private/tmp/larsal-gc-376ff38-DA5y | /private/tmp/larsal-gc-376ff38-8Fe3, `--part-of` part 1 | /private/tmp/larsal-gc-376ff38-Tssa, `--part-of` part 2 |
| Overall | **PASS**, 0 failures, no alarm | **PASS**, 0 failures, no alarm | **PASS**, 0 failures, no alarm |
| Commit and tool | 376ff38, tree 9d725faf; 23 tool files equal to scripts/guarded at the top, no tool drift, custody and source unchanged | the same | the same |
| Ties | — | its part-of names part 1's summary.json `48a26892…` and run.json `e845cd1d…`, both equal to part 1's files | names part 1's the same and part 2's summary.json `dcbd95ed…` and run.json `cffbcff2…`, equal |
| Time | 971.0 s (static 959.3 s), hold wait 0.0 s | 2195.3 s (rust 2152.5 s), hold wait 0.0 s | 1419.6 s (native 808.8 s, docs 210.3 s, fuzz 476.8 s), hold wait 90.0 s |
| Steps | 19 of 19, each exit 0 (fmt, fmt-fuzz, clippy, clippy-app09, clippy-net, vendor, server-blind, sync-link, ffi-surface, names-self-test, names, unsafe, swift-format, swiftlint, deny, deny-fuzz, audit, audit-fuzz, audit-copies); names PASS (12,871 files); unsafe count 803 in 22 crates | 6532 passed, 0 failed, 178 ignored, 209 of 209 programs (workspace 5149 in 182, sync 956 in 18, net 94 in 2, release 288 in 6, release-browser 45 in 1); the 3 tests ignored alone passed | Swift 633 of 633 (log, bundle and database), APP-09 19 of 19, as native-expected.txt says; docs 26 passed; fuzz 45 routes, routes.json's 45, all exit 0, fewest runs 1,156, no artifact |
| Baseline | — | test-names-1bf6717.json (m44's run of record, 7,285 names, SHA-256 8954d89c…): 6607 compared, 0 lost, 0 newly ignored, 1 waived (E20-S8b's rename), 104 new | 678 compared, 0 lost, 0 newly ignored, 0 waived |
| Crash reports | none of its own that is not on purpose | the same | the same |

Each part is under the tool's 3,540 s alarm and the owner's 60-minute cap. The lead's copies (builds/m45-run/part1 to part3) equal the roots' files byte for byte. The run facts (builds/m45-verify/run-facts.txt, "RUN PASSED", 14:58:09) came before this signature.

## The part's tests by name

| Check | Result |
|---|---|
| Tests the pick adds | 2, both in larsal-server's web02 program: `web02_4_the_web_folder_is_the_served_files` and `web02_12_t12_the_page_says_the_cards_words` (the list of `fn web02_` names at the pick's parent against the top; proof/reading.txt) |
| In part 2 | web02: 14 ok and `web02_8_sign_a_built_web_folder` ignored by design (the signer, run by hand); both new names ok, and `web02_4_the_fonts_are_those_app_css_names` ok. larsal-server's other 7 programs ok. larsal-ffi's `e13s8::promise::e13s8_c1_09_r9_promise_places_match_the_table` ok in the sync lane, with promise.tsv's three new rows (web/app.js lines 77, 88, 119) and E20-S4's row of web/index.html line 17 gone with its sentence |
| Swift | none added; the count stays 633 (native-expected.txt unchanged) |
| Browser checks | no guarded lane runs a browser (lead row 6, F-1301): the page's checks are the next section's saved proofs and Verify's own runs |

## The checks

The board's Checks line is the whole story's; part 1 proves what the screens hold, and part 2 the rest. The brief's C1 to C8 are this part's.

| Check | Test or command | Result |
|---|---|---|
| Board: sign-in and both unlocks work in headless Chrome with a virtual authenticator against an in-process server | — | Carried to part 2 (the controller). Part 1 draws each state of these flows from plain data (C1) |
| Board: the lock after 300 s idle, on reload, on `pagehide` and on a forced trap; the old wasm memory holds only zeros | — | Carried to part 2. Part 1 gives the lock its tool: `show('signin')` empties every field and drops the whole old page (C5) |
| Board: no token or key in localStorage, sessionStorage, IndexedDB or a cookie | proof/reading.txt; screens "C2 the source holds none of WEB-01.20's banned calls, no timer, no storage, no network but the start's one fetch" | For part 1's page: no storage call in web/app.js (0 of each), no cookie from the server; the session's token is part 2's |
| Board: a vault above the Argon2 ceiling gets the plain message and the tab stays responsive | — | Carried to part 2; the message is in the page's words table (web02_12) |
| Board: parity against E20-S6's frames in Chrome and in an offscreen `WKWebView` | web_parity.py, then `--webkit` (round 2, builds/e20s8v/r2/proof/parity-chromium and parity-webkit) | 212 of 212 pictures in each engine, largest share of changed pixels 1.105 % (Chromium) and 1.744 % (WebKit 21624.5.1.11.3), on the top's page bytes. Verify's Chromium rerun at the top did not start (power). |
| Board: Safari waits for the owner's go | — | Carried (E20-S11) |
| C1 words | `web02_12_t12_the_page_says_the_cards_words` (part 2 of the run of record: ok); screens group c1 (round 2: every message of the three cards once, each state's ids exactly its row's, the ids no screen uses) | VERIFIED. 118 messages read from WEB-01 to WEB-03 and FEA-04.10; the records' card edits of all m45 Verifies leave the test's reading unchanged (proof/overlap.txt) |
| C2 the DOM (T20) | screens c2 (round 2: hostile text in every text field, the MutationObserver, no CSP or Trusted Types report, no console error); proof/reading.txt | VERIFIED: 0 calls of innerHTML, outerHTML, insertAdjacentHTML, document.write, eval, Function, a style property, a timer, storage, a worker, the console, `window`, `globalThis`, `self`, `href` or `src`; `setAttribute` only with message words, ids and states |
| C3 parity | as the board's parity row | VERIFIED on saved proofs at the same page bytes. Verify did not rerun WebKit: its program is compiled with swiftc, which this Verify may not run; Checker 1 ran the WebKit group at d21c4a4a |
| C4 keyboard and reading | screens c4 and r2 (round 2), Checker 1's key probes at d21c4a4a | VERIFIED, with the open row C1R3-02 (a row focused without a choice) |
| C5 nothing stays | screens c5 and r2 ("after show('signin') no text … is in the document", weak references "nothing keeps the old page", "the engine keeps nothing of a shown value (RegExp.input)"), gaps.py ("after Hide and after a lock no text of the vault is a string that the page still holds", a heap snapshot) | VERIFIED in Chromium and, for RegExp.input and the empty page on an error, in WebKit (round 2's `wk` group, 5 checks) |
| C6 the list of 10,000 | screens c6 (round 2) | VERIFIED: drawn, searched and scrolled; every row reachable by keyboard |
| C7 the build | two_builds.sh (round 2: 14 of 14 files the same, manifest 16c52a12…); `web02_4_the_web_folder_is_the_served_files` (WEB-02.4's file set, part 2: ok); the served page's T06 loads (round 2, builds/e20s8v/r2/proof/served, 29 of 29) | VERIFIED for this part: the page files are round 2's bytes, built twice there with the same SHA-256 for each; the file set and larsal-server's web tests pass at the top (part 2). Verify's two builds of the top did not start (power), so the top's vault.wasm, another build since E20-S7 and E20-S8b, rests on their proofs |
| C8 the workspace by name, the name guard, rule 15 | the run of record; part 1's names step; promise.tsv and its test | VERIFIED: 0 lost, 0 newly ignored, 1 waived (another story's rename); names PASS (12,871 files); each sentence with a promise word in app.js has its row, and the test is ok |

## The order of checks

Read at 376ff38 (proof/reading.txt):

- **One module, five sections** (R1): web/app.js has 870 lines: the words (line 6), the small pieces (147), the screens (490), `show()` (826) and the start (848). Module-level names are constants and functions only (`WORDS`, `ICONS`, `FIELDS`, `SCREENS`, …); every `let` is inside a function.
- **`show()`** (app.js:832 to 846): it sets every `input` and `textarea` value to "" (WEB-01.17 step 4), clears the CSS highlights, empties the body before it draws (so an error leaves an empty page, never the last one), draws `SCREENS[state](data, act)`, sets the focus and returns the view's parts. Nothing else keeps the page, the data or the handlers.
- **Text** (R4): `put()` (app.js:159) sets `data-m="vault"` and `textContent`; `say()` (app.js:135) splits a message's template, never a value, and puts each placeholder's value in by `textContent`. Attributes come from `make()`'s maps, which hold message words, ids and numbers only; the vault name goes through `say()` (app.js:257, 699, 712).
- **A press** (R6, C1R3-03): `button()` (app.js:183) calls its handler on a click whose `detail` is under 2, in the click's own task, and blocks a repeated Space or Enter; `alone()` (app.js:175) is the rule for Enter in a field and Escape: no repeat, no composition (`isComposing`, keyCode 229), no Shift, Control, Option or Command. A focused button takes a modified Space or Enter as the browser's own buttons do: that is the landing ruling's words, which card edit 13 and the LD row write.
- **A shown value's colours** (WEB-01.13): `colour()` (app.js:382) walks the text with no regular expression and sets two highlights over the one text node; it does nothing over 10,000 characters or in a browser without highlights. The file's one regular expression splits the words' templates (app.js:136).
- **The start** (WEB-01.6): `load()` (app.js:852) fetches `vault.wasm` with `integrity: "sha384-vault.wasm"`, which the web mode of scripts/repro-build.sh writes over the placeholder, and compiles it; the outcomes are `wasm-off`, `code-failed` and `signin`. Only MSG-WEB-LOAD-STUCK is removed before the first state (app.js:869).
- **The served page** (crates/larsal-server/src/web.rs:77 to 103, unchanged in m45): `default-src 'none'`, `script-src 'self' 'wasm-unsafe-eval'`, `connect-src 'self'`, `worker-src 'none'`, `base-uri 'none'`, `form-action 'none'`, `frame-ancestors 'none'`, `require-trusted-types-for 'script'; trusted-types 'none'`, `integrity-policy` for scripts, and `cache-control: no-store`. web/index.html has `translate="no"`, no inline script or style, and the two integrity placeholders.
- **The fonts** (R8): all nine files of web/fonts are byte for byte extension/popup/fonts' at the top, and the five IBM Plex files equal design/option-a/vendor/fonts'; app.css names exactly the seven font files.

## Key handling and the sensitive questions (rule 3, rule 4, LD-340)

The page does no cryptography: no crypto call, no key, no random number. Vault crypto stays in larsal-web (vault.wasm), which calls larsal-crypto's approved crates (rule 3); this pick touches no crate source, only larsal-server's test file and larsal-ffi's promise table. The integrity values are SHA-384 digests written by scripts/repro-build.sh at build time and checked by the browser; the server's CSP and integrity policy refuse a script that does not match.

Where a secret can stand in part 1's page, and what takes it away:

- **A typed password** (account password, vault password, a Recovery Kit's text): in the `value` of its `input` (`type="password"`, `autocomplete="off"`, no `name`, no form). `show()` empties every field before it draws the next state, and the field's node goes with the old body.
- **A shown value**: in the one text node of its field (WEB-01.13), put there by the controller through the view's `reveal`; its highlight ranges point at that node. Hide, another entry, another view, a search and every `show()` clear the highlights, and `show()` drops the node. No regular expression ever sees it, so the engine's `RegExp.input` never holds it.
- **What cannot be wiped**: a JavaScript string. The page keeps no reference to one, but the engine frees it when it likes; MSG-WEB-LIMIT-MEMORY, one of the six limits on the sign-in screen, tells the user (WEB-02.12). The wasm memory's zero-fill on a lock is WEB-01.17's, in part 2 (larsal-web's wipe is E20-S3's, E20-S7's and E20-S8b's).

The old lever's Sensitive Checker 2 questions (the brief has no Checker 2 section, C2R3-06), answered for part 1:

1. *Can a secret outlive a lock, in a string, a typed array, a closure, a pending promise, a worker, the back-forward cache, a console or error message, or a DOM node?* Part 1 has no lock of its own; it gives part 2 `show('signin')`. A **DOM node**, a **closure** (each handler is held only by its node) and the **data** go with the old body: "C5 nothing keeps the old page: its nodes, data and handlers are collected" (weak references) and "after show('signin') no text of the vault, the value, the code, the search or the notice is in the document" pass; gaps.py's heap snapshot after Hide and after a lock finds no text of the vault the page still holds. A **typed array**: none in app.js. A **pending promise**: only the start's fetch and compile, which hold no secret. A **worker**: none, and the CSP has `worker-src 'none'`. A **console or error message**: no console call; "the console holds no error of the page" passes, and an error while a state is drawn leaves an empty page. A **string in the engine**: no regular expression over a value (round 1's High, closed before it landed). The **back-forward cache**: the server sends `cache-control: no-store`, and WEB-01.17's lock on `pagehide` with `persisted` is part 2's (the board's Checks line names it).
2. *Can entry text, a server reply or a URL put markup or script in the page?* No: every such text goes in by `textContent` (`put`, `say`), the page sets no `href` or `src`, and Trusted Types with no policy makes every HTML sink throw. The screens' check feeds markup, a script, a very long word, both directions and an empty string to every text field and finds each shown as text, in no attribute, and only Larsal's own element kinds (MutationObserver), with no CSP or Trusted Types report.
3. *Does the page send the account password or the account secret to the server, or keep a token past a lock?* Part 1 sends nothing: its one request is the GET of `vault.wasm`; there is no form, the inputs have no name, and the CSP has `form-action 'none'`. Tokens and the sign-out are part 2's (WEB-01.17).
4. *Does any storage area hold anything after sign-out, lock or reload?* The page uses none: 0 calls of localStorage, sessionStorage, indexedDB, `document.cookie`, `caches` or a service worker; the server sets no cookie and sends `no-store`.

## Verify's own runs

Light checks, run in Verify's clone at 376ff38 and listed under Evidence: the patch on its base and the pick's blobs (proof/pick-blobs.txt); the tables (proof/tables-check.txt); the three parts of the run (proof/run-check.txt); the reading of the page (proof/reading.txt: web/'s tree at four commits, the fonts, the count of each banned call, `show()`, `button()`, `colour()`, every `setAttribute`, index.html, the served page's header fields, promise.tsv's rows and the tests the pick adds); the card anchors (proof/anchors.txt); the cross-check of every m45 Verify's card edits with the test's own reading of the Messages tables (proof/overlap.txt); the counts of round 2's result files; the name guard and the privacy search on what Verify proposes.

The heavy steps, written for the side lane (work/chain.sh with stepE.sh, stepA.sh, stepC.sh and the builder's tools copied from builds/e20s8v/r2/tools), each with Verify's env -i prefix and its copies of compile.sb and run-key.sb (only the root paths changed; SHA-256 `52b5c950…` and `710985e3…`):

| Step | What it does | Result |
|---|---|---|
| E | a private copy of the clone; larsal-server's web02 built in it; the unchanged `web02_4_the_web_folder_is_the_served_files`, `web02_12_t12_the_page_says_the_cards_words` and `web02_4_the_fonts_are_those_app_css_names` green; then 10 mutants of web/, each to be red in its named test: the test line at the end of app.js, and as `self.larsal` before the start, and `translate="no"` taken away (web02_4); the main limit's sentences gone, the sign-in screen without MSG-WEB-SERVED-CODE, one word of a message changed, a message gone and a message no card has (web02_12); a file that is not served and another font's bytes under a served name (web02_4) | did not start |
| A | web02 at the top in Verify's clone, and the test program that signs the browser checks' folder | did not start |
| B | scripts/repro-build.sh --web twice, from two clones into folders of different length, every file and the manifest compared, and the trace searched for a developer tool | did not start |
| C | web_screens.py's groups c1, c2, c4, c5, c6, css, edges, views, r2 and look; gaps.py; web_chrome.py on the top's built folder (T06's loads), each through extension/test/driver.py's pinned Chromium, headless | did not start |
| F | 16 page mutants nearest to a secret or to lost text: value-in-the-engine, value-in-attribute, inner-html, old-nodes-kept, field-not-emptied, two-values, strings-kept, data-kept, variable-outside, colours-stay, last-page-stays, not-the-same-task, double-click, test-line, translated, self-line | did not start |
| D | web_parity.py in the pinned Chromium, 212 pictures against E20-S6's frames | did not start |

The lane starts a step only on AC or at 40 % battery or more (the owner's rule), first come first served. Verify's first chain waited from 16:49:42 behind eight older steps (the oldest waiting since 15:19:08); at 17:07 Verify stopped it unstarted and queued the mutants first; that chain waited until 17:45:26, when Verify stopped it too (TERM to its own two PIDs; no step had started, and its lane ticket is gone). The battery went from 18 % (16:39) to 8 % (17:45), discharging all the time, powermode 2 (proof/side-lane.txt). The saved proofs of the next section stand in the place of these steps.

## The saved browser proofs, and why they stand

| Proof | Where it ran | Why it stands for the top |
|---|---|---|
| screens, 93 checks (92 PASS; the one red was the check's own wrong title id, fixed and rerun green in group r2, 21 checks), gaps 10 of 10, served 29 of 29, parity 212 of 212 in both engines, page mutants 94 of 94 (91 at 1c2ad850, 3 at 2016857c) | round 2, builds/e20s8v/r2/proof | `git rev-parse <commit>:web` is 268c26970947a1e6435a50ce6832121a2ab19c76 at 1c2ad850, at round 2's head 2016857c, at the approved head d21c4a4a and at the top 376ff38 (proof/reading.txt): the same page, byte for byte. The screens are drawn from plain data and call no wasm |
| screens group r2, 21 checks, and run8 (static, 25 workspace programs with 879 tests, 18 sync programs with 955 tests, the names, privacy) | round 3's head d21c4a4a, builds/e20s8v/r3/logs | the approved tree, which the top holds path for path |
| Checker 1's runs: page mutants 94 of 94 (10, 24, 30 and 30, the two that first survived killed on rerun), the WebKit group, its probes and its hostile-data feed | d21c4a4a, builds/e20s8v/r3/c1-proof | the same tree |
| Rust mutants 22 of 22 (among them the main limit's sentences gone and their opposite, red in web02_12) | round 2, builds/e20s8v/r2/proof/logs/rustmut.log | web02.rs at the top is round 3's (m44's 20348320 had changed the file); the tests ran green on the top in part 2; Verify's own ten against the top's file did not start (power) |
| Two builds, 14 of 14 files the same | round 2's tree | the page files are the same bytes; vault.wasm at the top is another build (E20-S7, E20-S8b); Verify's two builds of the top did not start (power) |

## Checker findings, judged

| Finding | Judgment |
|---|---|
| C1R3-01 (Medium, records) with C2R3-01: the round 2/3 contract was not at R3's path | Agreed, and closed before the records: builds/e20s8v/r3/VIEWS.txt (sha256 3bab4193…) is the contract Checker 1 judged; r1/VIEWS.txt (5500ec92…) is that contract with the two word fixes, which part 2 reads; round 1's is r1/VIEWS-r1.txt (d0b6e084…). The diff between r3 and r1 is the two places the rulings name (lines 49 and 56 to 59). No row |
| C1R3-02 (Low): a row focused without a choice blocks Up and Home | Agreed; real at the top (web/app.js:345, :358, the same bytes the Checker probed). Open row, Low, to part 2 with probe.py 1a to 1e as its test |
| C1R3-03 (Low) with C2R3-03: a focused button takes a modified Space or Enter, and the words said it did not | Agreed with the ruling: the words change, not the code. The browser's own button keys are the proven standard; a held key and a double click still press nothing (`button`, app.js:183). Card edit 13 and the press row carry the ruling's words. No row |
| C1R3-04 (Nit): `day()` reads only the local year | Agreed; open row, Nit, to part 2 with probe 3 |
| C1R3-05 (Nit) with C2R3-02 (Low): `Intl.Segmenter` with no guard | Agreed, as one row rated Low (the lead's block (d)): browse would throw where it is missing. Open to part 2 with the Checkers' probe |
| C1R3-06 (Nit, document): browse's focus home in VIEWS.txt | Agreed, closed before the records (r1/VIEWS.txt). No row |
| C1R3-07 with C2R3-05 (Nit): row 1's line is 77, not 76 | Agreed: line 77 holds MSG-WEB-SERVED-CODE at the top, and promise.tsv names 77. Row 1 says 77 |
| C1R3-08 with C2R3-07 (Nit, claim): the bundle's head is refs/heads/e20s8v3 | Agreed: the same commit d21c4a4a. No row |
| C1R3-09 (Info for m45): web02_12 reads WEB-01 to WEB-03's Messages tables | Agreed, with the lead's correction: E20-S7 part 1's item 16 goes to part 2. Verify's cross-check: every card edit the m45 Verifies propose for WEB-01, WEB-02, WEB-03, FEA-01 and FEA-04 (this part's 14 and the others' 32 in the two quote forms) applies once in either order and leaves the test's reading of 118 messages unchanged (proof/overlap.txt). The lead's check before the push stands |
| C2R3-04 (Low): round 3's proofs not in the checkpoint folder | Agreed, closed before the records: r3/logs, r3/tools and r3/PENDING-RUNS.txt ("no guarded run is due") are there. No row |
| C2R3-06 (Nit): the brief has no Checker 2 section | Agreed; this page answers the old lever's four questions above, and part 2's brief gets the section (the ruling). No row |

## The open and carried rows

| Row | Where it goes |
|---|---|
| F-1379 (Low, E20-S4's C1-04: the main limit could leave the page unseen) | Closed: `web02_12_t12_the_page_says_the_cards_words` reads MSG-WEB-SERVED-CODE on the sign-in screen above the limits and every message against its card; the saved Rust mutants (the sentences gone, their opposite) turn it red on round 2's file, and it is ok at the top (round 3's file, part 2) |
| F-1389 (Info, E20-S4: T05's full run, T12 in WebKit, T14's page clause) | Narrowed: T12 in an offscreen `WKWebView` closed (round 2's five T checks at 360 by 640 and 1280 by 800, with WEB-01 T06 and T22); T05's full run and T14's page clause stay open for part 2 |
| F-1342 (Low), F-1343 (Info), F-1345 (Info) | Open, unchanged (the lead's block (d)); row 1 (app.js:77) and row 5 (the frames' known differences) land beside them |
| The builder's 19 rows | 16 land new as the lead rules, with three changes Verify names in the rows file (row 4 closed by E20-S8b part 1's group icon, row 9 closed by this landing's card edits 2 and 3, the proof paths) |
| C1R3-02 (Low), C1R3-04 (Nit), C1R3-05 = C2R3-02 (Low) | Open, to part 2, each with its Checker's probe as its test |
| Carried work | the controller, the lock, sign-in and both unlocks, T05's full run, T14's page clause, MSG-WEB-ACCOUNT-NO-MEMORY's text with its card row (E20-S7 part 1's item 16) and the four Sensitive questions again with tokens and wasm: part 2. `MSG-OTP-UNSUPPORTED`'s text: E20-S8b part 2 (its Verify's row). A real Safari, Firefox and VoiceOver: E20-S11 on the owner's go |
| Critical or High | None open. The two round 1 rows (High: a shown password in `RegExp.input`; Medium: an icon number over 68 emptied the list) never reached Main and land closed |

## Verify's own notes

- V-1 (Nit, records). The LD row on the fonts said IBM Plex Mono 500 was not in the extension "at this base"; at round 3's base and at the top it is (E7-S7f, m44), so the row says what is true now.
- V-2 (Info, rows). Two builder rows land closed, not open: the group icon (E20-S8b part 1 delivers it in the same m45, and the page already draws it) and MSG-WEB-CLEAR-FAILED in `vaults` and `vault-unlock` (this landing's card edits 2 and 3). The lead may keep them open instead; nothing else changes.
- V-3 (Nit, records). builds/m45-verify/note.txt says the waiver file "has no row"; builds/records-m45/waivers-m45.json holds one row (E20-S8b's rename), which part 2 uses ("1 waived"). It does not touch this part. The note's builds/records-m45/picks-check.txt and probe files are not in that folder; the picks' checks stand in build.txt and picks-built.txt, which Verify read.
- V-4 (Nit, tables words). The tables commit's review "m45" names `proto_webauthn`'s E20-S5 value 41c6866d… as a route value, while routes.json holds the joined value 3ee3fa2d… that E20-S7's server half left (lead row 3's joined move); the review also lists that later value, so the table is right and only the words are long.
- V-5 (Info). A group icon outside 0 to 68 draws a folder on the web and on the Mac's sidebar alike (web/app.js:751; macos/Larsal/SidebarView.swift:127), where MOD-06.4 says icon 0 for an entry. Both apps agree; no row.

## Limits of this signature

1. Verify's own heavy reruns did not run. The side lane starts a step only on AC or at 40 % battery or more, and the Mac ran on battery from 18 % (16:39) down to 8 % (17:45 +0100), discharging, powermode 2, with eight older steps waiting before Verify's; Verify stopped its queued steps unstarted (proof/side-lane.txt). In their place stand the saved proofs, each named in the page with its commit: round 2's browser proofs and page mutants on the top's page bytes (git tree 268c2697 at round 2's head, at the approved head and at the top), Checker 1's reruns at the approved head, and the run of record of the top.
2. No mutant of Verify's own: the brief's mutants and 94 more were killed by the builder (round 2, 94 of 94 page mutants, 22 of 22 Rust-test mutants) and again by Checker 1 at the approved head (94 of 94). The saved Rust-test mutants ran against round 2's web02.rs; the top's is round 3's (m44's 20348320 had changed the file), which part 2 of the run of record ran green but no saved mutant ran against.
3. The top's vault.wasm was neither built twice nor served to a browser by Verify or by the saved proofs of this part: round 2's two builds and its served checks used round 2's larsal-web. The page only fetches and compiles vault.wasm; larsal-web's own builds at the top are E20-S7's and E20-S8b's to prove, and the web mode of scripts/repro-build.sh E19-S1's.
4. WebKit: Verify ran no WebKit program (it is compiled with swiftc, which this Verify may not run). WebKit's parity, T06, T12 and T22 and the `wk` group are round 2's on the same page bytes, and Checker 1 ran the `wk` group at d21c4a4a. No real Safari, Firefox or VoiceOver (E20-S11, on the owner's go); the key probes are the browser's protocol events in Chromium, and `Intl.Segmenter`'s absence was simulated.
5. Part 1 only. The board's Checks line is the whole story's: sign-in, both unlocks, the lock and its triggers, the wasm memory's zeros, the token, the Argon2 message and T05's full run are part 2's, and the four Sensitive questions are asked again there with tokens and wasm.
6. Card words are proposed with this signature and written by the lead; until then the cards lag the page where card edits 1 to 14 say.

## Evidence

Paths under Verify's root /private/tmp/larsal-m45v-e20s8v-GdZdxRq4 unless they start with builds/ (the lead's checkpoint folder). FINAL-SEAL.json holds these hashes again with this page's, the proposed rows file's, the report's, and the name guard's and privacy search's outputs on them (proof/names-guard.txt, proof/privacy.txt), which were written after this table.

| File | SHA-256 |
|---|---|
| proof/pick-blobs.txt | `9cc97718016b99ed110a691b8295df7f1f5a5e65253b4ab4ba3f3d58f7cc6cf3` |
| proof/tables-check.txt | `67938e8d6a2d8dd007b3e5184d887a1002f40739ff13995b4c62b5e7d061703e` |
| proof/run-check.txt | `b613c5145ca228a89c2279a5493c6a3350ab49a62ef9412b7a8a9930bf965a4b` |
| proof/reading.txt | `9ec591c6cfaadb22e9a1c2f718a771838df4c554d7a9d640ef80b050778337b0` |
| proof/anchors.txt | `f2d18ffb9e068c36e69d2321e2be387eda5c17f0c1bd2d6687150f2b4d1e6d56` |
| proof/overlap.txt | `af4dbe410daeb031d3cccec54a95e0350c7db85bf5127bdafef065548838e986` |
| proof/side-lane.txt | `964115f4bdb13bf00b94a626e3571afec5d340d59213e23242787c44f6e43cec` |
| work/approved-paths.txt | `d7a6d364c4a7c28b64b245514c3ef632467900cdb4daf4f52d19d6af26c52e3f` |
| work/pick-paths.txt | `d7a6d364c4a7c28b64b245514c3ef632467900cdb4daf4f52d19d6af26c52e3f` |
| work/tables_check.py | `f5b689d063c5fce7d421e234172c1ceb5aa82fd7e211b9d8ce23f8b4dd9eea4a` |
| work/run_check.py | `389795728972bf7d32a23f13a4ce9d315ecfb2c54fc6b83879b837146c166724` |
| work/reading.sh | `a50daf56db9737a119cc393cf2217760ee3014881be1b98bcf932c027c84db2e` |
| work/anchors.py | `153f5b2f6cedc3dd1b04dc22269bab388f3a06e8c57456d2a9dcde6a556d0fff` |
| work/overlap.py | `a9035decd96225b0eb8f1167ea5ddcfc7166049665e441b27166625784b92bff` |
| work/count.py | `c24f8c06e81ada68594ff05db7b1fa9205fe3da10c6dc6dc783ec20d31237e4c` |
| work/peek.py | `66b84ef50cfb79f8bde2c326506aecc64c5bc8612ceb379360122be3bef6b1a6` |
| work/privacy.sh | `b198bc72a6f83beee6ca930f5a5dc6a098a3c525b17a7de8d554b6f6c260befc` |
| work/seal.py | `ee7526dfdf4db7af0031c952f4788eec39cdd41334a93cb7bef69e6ab581ab64` |
| work/fill.py | `6346bd74a30d5ef266d0e0b91e27e56edbb63f555228b1a899df88e4384ff4fb` |
| work/evidence.py | `b36c9d83080d641b85926f48e194fc9a92e824683d20d732a5d8a6a186c11173` |
| work/chain.sh | `ff85799ff3b350db94158035f0f1ff994ed5a7b287f701fbe68261ff37fc9160` |
| work/stepA.sh | `f44cade154090d78f1dcf3f66634a71b454288ab8ea50a22e90b8deb669365da` |
| work/stepC.sh | `9b37ea70408a418bed33526f2eb139b51a2aff74a16e19e3a934cdf311a0a962` |
| work/stepE.sh | `1d9b8390e8d38c024713fa27d5385ab18e37a3bb2b338e05e4e142097dc1b8c2` |
| profiles/compile.sb | `52b5c95034b978627b63085e80500f53cf9e2e662be8d78a5e4427f2fdadef22` |
| profiles/run-key.sb | `710985e38155c4861687158a2fb33149c26e240c9a12a0c582d291ffe763245e` |
| builds/e20s8v/brief.md | `b21de2287d6cf0280f6432316dff2160fab40c055438d594fee194efcbc11ff3` |
| builds/e20s8v/r2-rulings.md | `d8080a6762498696ea5df0095faa2e8315d8dafcada887aa44ef134055903ca1` |
| builds/e20s8v/r3-rulings.md | `0321c5d7f151ae71d43af382aa2bc81c8b8a56cab5a0ef5d4a3e7ea5b38d3aa0` |
| builds/e20s8v/r3-landing-rulings.md | `6af8b7cbea6450f2d7b71deaa6cc6492b473a8a12f5667dcb1013a2b95f30ffc` |
| builds/e20s8v/r3/fix.patch | `58ff8027dc32c6e8e4e437068d2cc50dc2a0b58aaa8fab7bad9c2db8c585b72a` |
| builds/e20s8v/r3/e20s8v-r3.bundle | `9120003f126158fdd55d4bf15b581d50c86125b23d500998fd04ac7428749c60` |
| builds/e20s8v/r3/source-seal.json | `2ac9f79d589a624c29c2a8ebb99ec026bb97696c795e86a68110a5f4965075ec` |
| builds/e20s8v/r3/c1-FINAL-SEAL.json | `a3b7d64882680d9eb762e6ed992bfd04bf77b985a1fefd7dcab9d9c2b0db848b` |
| builds/e20s8v/r3/c2-FINAL-SEAL.json | `47ecf2bc9dcaa07ee0b9558fdc7be0af61fb7e7b21271d73e13750f90a1ffc16` |
| builds/e20s8v/r3/results-r1213/c1.json | `9cb860694bc03e609cad699480dc6d0953df35e4653dcfded26d5427e09ac940` |
| builds/e20s8v/r3/results-r1213/c2.json | `8bb282acd0db90a7bbcf6cf26b952d1411f2ce7d9c2c4aed4668344432527e3f` |
| builds/e20s8v/r3/proposed-cards.md | `485fa421366678cd50b8c54762e594c0f637007189aaf20c94136e6be2f9480d` |
| builds/e20s8v/r3/proposed-LD.md | `54cbbc1e26b65f644510f96c8e207136fffd2398c2dcb9beda46a1ca3f68712c` |
| builds/e20s8v/r3/proposed-findings.md | `995cab0f5b1c8ee88a5922a809d6702ec2a931e51aa54d074c2db36aa2ee011d` |
| builds/e20s8v/r3/PENDING-RUNS.txt | `d493d0cac4be6373926810d4d544825262051e55236651fcf208648043010dc1` |
| builds/e20s8v/r1/VIEWS.txt | `5500ec927737c3d4d1f891a11553b9d9aece91944aecf956c9b8928e7e1e9df5` |
| builds/e20s8v/r3/VIEWS.txt | `3bab419319a67c53466777a8832140a8eab3ce11757c6079a06b5dd466c5ec14` |
| builds/e20s8v/r1/VIEWS-r1.txt | `d0b6e08469e8b0ae7e2c806a0fd2913abe93918646e34a22366d4d2072564afd` |
| builds/e20s8v/r3/logs/screens8.log | `d3d8651646c21bfc2a50408837d00fd33fcca88992389b155014f27546c7efd2` |
| builds/e20s8v/r3/c1-proof/tools/probe.py | `ce031a42ac43d36dcddd991d67fd2d2273707feba10444a3bb2079b22ccddae4` |
| builds/e20s8v/r3/c1-proof/logs/probe.log | `b9f7d5f6012d8a6962c1b0694730a2cc9d043e5df3c0a986098db6f9d109e0e6` |
| builds/e20s8v/r3/c1-proof/fix/fixes.diff | `535a594cec6ccefbba78cbeeca9a6fc58a1117c81f024370d641be0e8a61f1f5` |
| builds/e20s8v/r3/c2-proof/probe/probe.json | `d3b0f0fd4f9fe03f70757175c42322df32554043f0f7f8fa17c1f8ff55e19484` |
| builds/e20s8v/r2/e20s8v-r2.bundle | `cea101fcff668cf4f5496c96da54125c42cbe9a312b35973113cd29d3dca221d` |
| builds/e20s8v/r2/proof/screens/result.json | `226fc73277ec9f11bfe234c7dae0d12ffab57d88a960c14aa61f2389351aab69` |
| builds/e20s8v/r2/proof/screens-r2/result.json | `03262a5c316ee0b7c23e2725e20550c13f33f36a352f09824bbab9bf2b7cd83c` |
| builds/e20s8v/r2/proof/screens-r2b/result.json | `03262a5c316ee0b7c23e2725e20550c13f33f36a352f09824bbab9bf2b7cd83c` |
| builds/e20s8v/r2/proof/gaps/served/result.json | `cd023caa31b07ab570e4203004d434501590c56ee08a8e00475ebd95433d0eb5` |
| builds/e20s8v/r2/proof/served/result.json | `dbd6e19191d5eb423dbc8e254835642ae1e9327b60f25e7de831aacf70528f39` |
| builds/e20s8v/r2/proof/parity-chromium/result.json | `ab557ae945f222758d39141122e2b785f4c948259e4f352ea0e5591a8030bdd6` |
| builds/e20s8v/r2/proof/parity-webkit/result.json | `a82e1c044010ade31238949659c3e7fd6cdfc5b8b5d961d4ae1cda232e4ffae9` |
| builds/e20s8v/r2/proof/mutants-a/mutants.json | `4776ff19b9038622c6feaaa50fd7ed3c47128f9f2e9d9ddcbb18d6577bb369c4` |
| builds/e20s8v/r2/proof/mutants-b/mutants.json | `cb6c69f6f40513c0d9c6a9b578fe01eebf97daf85460659ab55b13f19072abdc` |
| builds/e20s8v/r2/proof/mutants-c/mutants.json | `9a843f672e81ab3b5271ee1a6eef2f568ea8e97c935aafce30f8d66bebc5b1f4` |
| builds/e20s8v/r2/proof/logs/rustmut.log | `e3471a306640332bebc46d57bf60907da82a97cc9ef841238e71c1ed90479b83` |
| builds/e20s8v/r1/proof/logs/parity-webkit-first.log | `6a9f67f96b3a2d7ed1bd059e5fcfbeb2afea0ab3f0406a1998affd0f0a680759` |
| builds/records-m45/lead-rows.md | `1764405bc82cf994c0eca584603f722c94f22789309f463d6055f314034fed40` |
| builds/records-m45/build.txt | `209cee2e553b62aee23e8481761370bc34817f9f81ec8fbe11f810c686000b30` |
| builds/records-m45/picks-built.txt | `8e6a20224c9acff405ef49c6cc967af1367cc46b472bc7aea6b1ab863504416f` |
| builds/records-m45/waivers-m45.json | `4cf9ab76c2158015a1be89f9e4900f32a4d290ea9721fda51d86ce445d07415a` |
| builds/m45-verify/note.txt | `f6890428d56654b4636dafd115c9da96812821697928c7f51b5d7328f4458dbe` |
| builds/m45-verify/run-facts.txt | `5812aa43cb61599d9b98ddf15b6b448b838059d9cdfc70021eb60acbba7257b0` |
| builds/m45-run/part1/summary.json | `48a268921cd24ba9f13b64b09b6716b7b9f0055334bac0090ec63d9f72a658c7` |
| builds/m45-run/part1/run.json | `e845cd1dacfb97c9207c6233917d1fab8990a5ed7a0ef8dff32f4e9d9cf2baf2` |
| builds/m45-run/part2/summary.json | `dcbd95edc775e43ac20e37acff9fe1e9761e0410df51dd1236922971e4e834e1` |
| builds/m45-run/part2/run.json | `cffbcff28c9bac193e82a2ba197f3873e58a6434df4fa479994a7eed95f5547f` |
| builds/m45-run/part3/summary.json | `91c492402e5e68eb9685a5dc420fafdd869c812a104c0fcfd621e5363d7ab7f1` |
| builds/m45-run/part3/run.json | `cf5a24d73427959c8dc60cbcca6f4d1d9bf7389825db22cfa3611f51dbf1b4da` |

## Report end

- Story: E20-S8a, part 1 of 2 (the web vault's screens).
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E20-S8a-web-sign-in-unlock-and-lock.md` (part 1's section; part 2 adds its own).
- Proof: this page; commit `376ff3822c62bc3f6b8e2fecf22dba01b30915f7`; part 1 /private/tmp/larsal-gc-376ff38-DA5y, part 2 /private/tmp/larsal-gc-376ff38-8Fe3 and part 3 /private/tmp/larsal-gc-376ff38-Tssa, each Overall PASS; Rust 6532 passed and 0 failed in 209 of 209 programs; Swift 633; 0 names lost; the part's two tests ok; the page's bytes equal round 2's, whose browser proofs passed. Verify's heavy reruns did not start: the side lane held them for power (battery 18 % to 8 %), and Verify stopped them unstarted.
- Open: the rows above, none Critical or High.
- Next step: the lead puts this page at `security/parity/E20-S8a-web-sign-in-unlock-and-lock.md` and, in E20-S8a's records commit, sets its board line to In work, writes card edits 1 to 14, the 21 LD rows and the findings rows of E20-S8a-proposed-rows.md, runs the name guard and the check that no `MSG-WEB-` line moved in WEB-01 to WEB-03; then part 2 starts on Main after m45 with builds/e20s8v/r1/VIEWS.txt.
