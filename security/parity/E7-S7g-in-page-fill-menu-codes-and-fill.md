# E7-S7g In-page fill menu, one-time codes and fill: Verify sign-off

Story: E7-S7g (plan/epics.md line 324, its card and Checks line), with the lead's rulings (1) to (6) (levers/e7s7g.js) and answers (a) to (h) of round 1 (builds/e7s7g/r1/lead-at-launch.txt), the rulings of round 2 (builds/e7s7g/r2-rulings.md: R2-1 to R2-10) and of round 3 (builds/e7s7g/r3-rulings.md: R3-1 to R3-5), the landing rulings L1 to L4 (builds/e7s7g/r3-landing-rulings.md) and the lead's m46 rows E7-S7g (a) to (f) (builds/records-m46/lead-rows.md). Cards: INT-11 (spec/integrations/INT-11-browser-extension.md), B9 and B10 (spec/research/browser-and-web.md), INT-02.19, INT-03, E7-S4.
Date: 2026-12-18.
Role: Verify. It proved from a private clone that the E7-S7g pick on candidate-m46 is exactly the round 3 patch both Checkers approved, read the lead's three-part run of record of the candidate's top, found the story's tests by name in the saved suite logs and larsal-browser's tests in the run, read the code against the card's checks and the sensitive rules (rules 2, 3, 4 and 10, LD-340) and answered Sensitive Checker 2's questions itself, ran on the top the jsc harness, both extension packages twice and 8 mutants of its own, read every card anchor again, and judged every Checker finding and carried row.

**Result: SIGNED WITH LIMITS.** The pick b652d849 is exactly round 3's patch, which both Checkers approved exactly (APPROVE_EXACT_CANDIDATE twice): its 31 paths carry the approved blobs and modes, and no other m46 commit touches them. The three-part run of record of 4724c3cb passes, each part Overall PASS well under the cap, tied to each other by SHA-256, with 0 names lost and 0 newly ignored against test-names-376ff38.json; Swift 669 of 669 equals native-expected.txt (E7-S7g adds no Swift test); larsal-browser's nine program runs pass (427 passed, INT-02's and INT-03's tests among them). No guarded step runs the extension's browser suites (F-482). The Builder and both Checkers ran them on the approved head aea54c0e (test_fill 95, test_safari 57, test_popup 61, test_extension 44, all passed; parity 8 of 8), their logs check against their sealed lists (98 of 98, 227 of 227), and 4724c3cb holds every file those suites read byte for byte; Verify did not rerun them on 4724c3cb, because its brief bars swiftc and an app launch, which the driver's window guard and the WebKit harness need. That is an open Info row, not a blocking one. On 4724c3cb Verify ran the jsc harness (pure_test.js 42 of 42, idkey_test.js in both packages, all 13 scripts parse), built both packages twice byte for byte, and ran 8 mutants of the sensitive rules, each red in its named test, the control green. Nothing Critical or High is open. Open and carried: the opt-in page-load fill's known gap (C2-04 with C1 F2, Medium, to E7-S7m, with L1's words), the background's frameId check in `offer()` (Low, to E7-S7h, L2), Fill on page (F-1373, E7-S7h), no in-page frame in an iframe, in Safari or in Firefox (named limits of R3-1 and R3-2), the fenced frame (Info), F-887, F-1159's h01.

The extension keeps no secret at rest. A password crosses it only for one fill: from Larsal's `logins.get` reply in the background to one `fill` message for one frame and document, and from that message into the two fields; the one-time code the same way. Entry titles and user names show only inside extension-origin frames. Rust secrets of the test Larsal stay in larsal-crypto's `SecretString` and `SecretBytes`, which wipe on drop; the extension's random tokens come from `crypto.getRandomValues`; no file of the patch adds a crypto import.

## The whole difference

| Item | Result |
|---|---|
| Base | Main 53ecd03e1ae016146f2636a15d65021e33437b49 (after m45). The reviews ran on fc58976c715bbb0406a33fda7506396578c7548e, candidate-m44's first build, which is not on Main |
| Commits | candidate-m46 on Main: 17 commits, a6008729 to the tables commit 4724c3cb95c3793c1dd03449d239b2202066031b (tree 78ace7643ae6dbdc30aa4f682c9297ca32f56b43). The E7-S7g pick b652d84902e96d2875b6ce000a283106b9d7ff70 has one parent, the lead's fix 113dddb14079a0978a3c6a6ff6b26e957f556a53. All 17 carry the owner's name and address as author and committer, no trailers, no merges; Main is an ancestor of the top |
| The reviewed patch | Round 3's fix.patch, SHA-256 `8075a1a28182eef865e8709daa3791a29b51d9653418cb9d4a654a3b66ab04aa` (351,148 bytes, 31 paths; the Builder's head aea54c0e647550656ad72f3d24e5014e67d1567e on fc58976c). Checker 1 and Sensitive Checker 2 of round 3 both APPROVE_EXACT_CANDIDATE (builds/e7s7g/r3/results-r1216/c1.json and c2.json); the three seals hash as the lead's row (a) names them: the Builder's f8cfe498…, Checker 1's 05839b5d…, Checker 2's f17eed2d…, each naming head aea54c0e. The Checkers' roots under /private/tmp no longer hold their seals; the lead's copies are the ones hashed |
| Patch on its base | `git diff fc58976c aea54c0e` is byte-equal to fix.patch; `git apply` of fix.patch on fc58976c in a scratch index gives tree `600496b2b29ac8bd9ecf5e9b84933f48de01ea14`, the approved head's tree (bundle e7s7g-r3.bundle, SHA-256 39d7b909…, needs only fc58976c) |
| The pick is the patch | b652d849 changes exactly the patch's 31 paths (17 added, 14 changed, +5235 −61), each with the approved blob and mode. Main (53ecd03e) holds each of the 31 paths as fc58976c does, and no commit of m46 after the pick touches extension/ or the 31 paths |
| Others on the story's files | One m46 commit before the pick touches extension/: E24-S5's 48a3d938 adds extension/test/sites/site-a.test/passkey.html, a demo page no extension suite reads. It and m45's E20-S8b (d3751e91) change the test Larsal's Rust dependencies (larsal-browser's passkeys.rs, larsal-core's search, larsal-crypto's secret.rs and sign.rs); part 2 below builds the test Larsal at the top and passes larsal-browser's programs |
| Tables | 4724c3cb changes only scripts/guarded/tables/ (native-expected.txt, pins.json, routes.json; +164 −151). native-expected.txt 633 19 → 669 19: E24-S5 +26, E5-S12 +10, E7-S7g +0. routes.json adds E24-S5's `exchange_read` and moves `proto_webauthn`; nothing of E7-S7g. pins.json: 87 pins moved in 60 rows over 15 paths, each by a commit that changed its path; crates/larsal-browser 78d3bc3e → b8f624d2 by b652d849 and 48a3d938; reviewed_commit 287ef744 → f9d2ee93; scripts/pins_check.py: PASS |

## The run of record: 4724c3cb, three parts

| Item | Part 1 `static` | Part 2 `rust`, part of 1 | Part 3 `native,docs,fuzz`, part of 2 |
|---|---|---|---|
| Root | /private/tmp/larsal-gc-4724c3c-Ie22 | /private/tmp/larsal-gc-4724c3c-JZNG | /private/tmp/larsal-gc-4724c3c-ZpxH |
| Overall | **PASS**, role part 1/3 | **PASS**, role part 2/3 | **PASS**, role part 3/3 |
| Commit and tree | 4724c3cb, tree 78ace764 | the same | the same |
| Tied | — | names part 1 by summary aba9626d… and run b54bbba1… | names part 1 and part 2 (summary 68df5627…, run 3118398e…) |
| Tool | 23 tool files, SHA-256 equal in the three parts and equal to scripts/guarded at the top; custody 0 changed of 23; tool drift none; 69 grants read, 0 withheld | the same | the same |
| Time | 908.8 s, hold wait 0.0 s | 1836.0 s, hold wait 0.0 s | 1392.1 s, hold wait 90.0 s |
| Steps | static 891.4 s: 19 of 19 steps; names PASS (13,357 files); unsafe count 803 in 22 crates; advisories, bans, licenses and sources ok | rust 1831.3 s: 6709 passed, 0 failed, 180 ignored, 210 of 210 programs; the 3 ignored-alone tests passed | native 788.0 s: Swift 669 of 669 (log, bundle and database agree); APP-09 19 of 19. docs 209.1 s: 26 passed. fuzz 478.1 s: 46 routes = routes.json's 46, each exit 0, fewest runs 1081 |
| Baseline | test-names-376ff38.json (SHA-256 2406b79a…): 0 compared; waivers-m46.json (5e5063d6…) 0 rows | 6710 compared, 0 lost, 0 newly ignored, 0 waived, 179 new | 678 compared, 0 lost, 0 newly ignored, 0 waived, 36 new |
| Crash reports | none | 5 larsal-*.ips, the CLI's on-purpose ones (F-851, fil02), and 4 larsal_platform reports of its `guard_child` and `prompt_child`; own and not on purpose: none | none |

The chain ran from 05:11:13 to 06:31:50 +0100 (try 2; try 1's roots failed in part 3 and are the lead's m46 row 14). The run's own files hold no power state; the lead's note gives AC attached, battery 80 %, powermode 0 at its fill (03:59 +0100), and Verify's session read AC power, battery 100 %, powermode 0 at 06:41 and 07:19 +0100. Verify read the three roots and the lead's copies (builds/m46-run/part1 to part3) with its own script: every copied summary, test-names and run file equals the root's (proof/logs/run-check.log: RESULT PASS).

## The story's tests by name

| Check | Result |
|---|---|
| Browser suites, at the approved head aea54c0e | Checker 2's runs (c2-proof/suites, its SHA256SUMS 98 of 98 OK, the list's SHA-256 65da65b3… is named in its seal): test_fill 95 tests OK in 769.6 s, test_safari 57 OK, test_popup 61 OK, test_extension 44 OK, pure_test.js all passed. Checker 1's runs (its MANIFEST.sha256, 227 of 227 OK): test_fill 95 OK in 800.8 s, the other three suites, pure, parity 4 and 4, its 16 mutants red. The Builder's finals: all four suites, pure, parity 8 of 8, 52 mutants red |
| The same files at the top | 4724c3cb's extension/ equals the approved tree's but for passkey.html (above); test_larsal.rs, driver.py, the sites the suites read and every test file are the same blobs. test_driver.py (119) and test_channel_vectors.py (2) ran at round 1; their files are unchanged since fc58976c |
| larsal-browser in part 2 | int01 103 ok, int01_setup 30, int02 123 (INT-02), int03 42 ok and 3 ignored (INT-03), int04 68, larsal_browser 15, ld308_secret_reader 1, fuzz_seeds 2 ignored; release-browser int03 45 ok. Part 2's `cargo test --workspace --no-run` built the example test_larsal at the top, with no compiler message for larsal-browser |
| jsc at the top (Verify) | pure_test.js 42 ok, 0 FAIL, "pure: all passed"; idkey_test.js in the Chrome package (scheme pair, 4 ok) and the Safari package (scheme wrapped, 4 ok); background.js, menu.js, routes.js, lookup.js, wire.js, popup.js, state.js, the three content scripts and the three frame scripts all parse |

## The order of checks

The card's Checks line, one check at a time, at 4724c3cb (proof/logs/sensitive-top.log, statics-top.log, c2-suites-read.log):

- **A pick fills user name and password.** test_a_pick_fills_user_name_and_password and test_the_fill_message_holds_only_user_name_and_password ok. The frame's pick goes `frame.pick` (class F) → menu.js `pick()` → `give()` (menu.js:241 to 259): `logins.get` for that one entry, then one `fill` message with its user name and password to the frameId and documentId the token is tied to (`owned()`, 167 to 176). page.js `fill()` (140 to 165) writes only into the token's form and drops the message.
- **Page-load fill: off fills nothing; on fills only a top https page with exactly one match.** test_with_the_option_off_nothing_fills_on_page_load, test_with_the_option_on_one_match_in_a_top_https_page_fills_once_per_document, test_with_the_option_on_no_other_page_fills_on_load, test_with_the_option_on_a_page_over_http_does_not_fill_on_load, test_r2_5_the_page_load_fill_fills_only_a_form_the_user_sees: all ok. menu.js's page-load conditions (https, the top frame, one sign-in form, one allowed match, once per document) and page.js's `free` (one form, no typed text, both fields `clear()`, R2-5 and R3-3). Mutant v5 (fill again in the same document) is red. Known gap (L1): white on white, a cover that takes no pointer events and a cover that is or sits in the field's label are not seen; open, Medium, E7-S7m.
- **A site-b.test iframe in a site-a.test page never fills without a pick and INT-02.19's prompt.** test_r2_2_a_frame_under_a_parent_of_another_origin_shows_no_menu_and_the_popups_fill_meets_larsals_prompt, test_r3_1_no_iframe_gets_an_in_page_frame_or_a_mark_and_the_popup_fills_there, test_a_fill_never_goes_to_an_iframe_a_message_names, test_the_fill_command_in_an_iframe_fills_the_best_match_at_once: ok. host.js `room()` (line 168) shows a frame only when `window === top`, Intersection Observer version 2 is there and the window has room for a frame at least 200 px wide (R3-1, R3-2, R2-6); page.js refuses a `fill` whose `origin` is not its own (line 142). Mutant v4 (a token for any frame) is red.
- **A page script that walks the DOM and every open shadow root finds no entry text.** test_a_page_script_finds_no_entry_text_and_its_events_do_nothing ok. The host is a closed shadow root holding only an iframe of the extension's origin; no content script, frame script or menu.js uses innerHTML, outerHTML, insertAdjacentHTML, document.write, eval, `new Function`, createContextualFragment, DOMParser, srcdoc or postMessage (statics-top.log); frame.js sets only its own label words.
- **Each of the three hiding methods closes the menu, and nothing fills.** test_each_way_to_hide_or_cover_the_menu_closes_it_and_nothing_fills, test_r2_1_each_way_made_inside_the_pages_beforetoggle_event_closes_the_menu_at_once, test_r2_1_each_way_made_before_the_menu_leaves_no_pick_that_fills, test_an_overlay_shown_over_the_menu_later_closes_it, test_r3_2_with_no_version_2_of_the_observer_no_in_page_frame_or_mark_shows_and_the_popup_fills: ok. INT-11.18's checks run at once, in every animation frame and at the click (R2-1); a click counts only after a trusted gesture in the frame and a settle time (frame.js 124 to 125, R2-3); a frame page that never loads closes with the doubt mark (mutant v8 red).
- **A one-time code fills only the code field.** test_a_one_time_code_fills_only_the_code_field ok; `fill.code` writes one field (page.js 145 to 150). The code frame comes by itself only for an entry Larsal gives without asking (mutant v6 red, INT-11.31 and INT-11.32); a hidden field is no field (mutant v7 red, INT-11.16, T34).
- **Parity in Chrome and WebKit.** test_fill_menu_light, test_fill_menu_dark, test_one_time_code_light, test_one_time_code_dark, and test_safari's test_in_page_fill_menu_light, _dark, test_in_page_one_time_code_light, _dark: 8 of 8 PASS; at most 0.046 % of the pixels changed (WebKit, code frame), Chromium at most 0.024 % (Checker 2's parity tables).
- **INT-02 and INT-03 still pass.** larsal-browser's int02 (123 ok) and int03 (42 ok, release 45 ok) in part 2.
- **Carried from E7-S7c: the origin Chrome reports for a frame page (T77, F-459).** test_chromium_reports_a_frame_page_under_the_static_origin_and_f_is_that_origin and test_the_frames_url_is_dynamic_and_a_page_cannot_frame_the_static_one ok; pure_test.js "F-459, T77" ok. routes.js `classify()` makes a sender F only for the static origin, a URL under /frames/, a tab and a frameId that is not 0; mutants v1 (no origin check), v2 (any extension origin, a dynamic one too) and v3 (the top frame) are red.
- **The keyboard commands (answer (a)).** manifest: `_execute_action`, `fill-best-match`, `generate-password`; permissions nativeMessaging, storage, activeTab, scripting, as before. test_the_fill_command_fills_the_best_match_at_once ok (a dispatched command; the chord itself waits for a visible browser, an open Info row).

## Key handling (rule 3, rule 4, LD-340)

Sensitive Checker 2's questions (levers/e7s7g.js line 71), answered by Verify from the code at 4724c3cb and the named tests:

- **Can a page script read entry text?** No path found. Entry titles and user names exist only in the fill-menu frame and the code only in the code frame, both extension-origin documents in an iframe inside a closed shadow root, so the page's DOM, its shadow-root walk, attributes and frames reach none of it (ruling (4); T36's test ok). No script of the extension posts a message to the page or builds HTML from strings. `frame.size` passes only a height. The frames hold no input field, so they never ask for a password.
- **Can a page make a fill happen without a real user action?** Not in the in-page menu: page.js acts only on trusted clicks (line 209); frame.js counts a pick only after a trusted gesture and a settle time (R2-3) and B10's checks all passed at show, in each frame and at the click; the popup's Fill and the command are browser surfaces the page cannot reach. The opt-in page-load fill is the one fill without a click, within B9's limits; its known gap (L1) is open, Medium.
- **Can the menu fill a cross-origin iframe or another site's field?** No in-page frame shows in any iframe (R3-1). A `fill` message names one frameId and documentId and its origin, and page.js refuses another origin. A fill into an iframe comes only from the popup's Fill or the command, and Larsal's INT-02.19 prompt decides for frames of other sites (test_r2_2_…).
- **Can a page spoof the menu with a look-alike?** It can paint one, as against any extension; the picture holds no entry text, a page script reaches no Larsal route (no external messaging in the manifest or code), and Larsal never asks for its password in a page.
- **Can a sender reach the background through an F route from the wrong origin?** No: `classify()` above, and mutants v1 to v3 red.
- **Does the background take url, origin or frameId from a content script's text?** No. background.js:409 classes every message by `runtime.MessageSender` alone (`classify(sender, SELF)`); `url`, `origin`, `frameId`, `documentId` and the tab come from it; the one page-made value passed on is `form_url` (B9).
- **Does any test touch a pasteboard, show a window, take focus, leave the driver's sandbox or reach the network?** Not by the files at the top (proof/logs/tests-reach.log): the popup's copy goes to the copy-recorder seam of test_extension.py, never the system pasteboard; driver.py runs Chromium headless over a DevTools pipe inside its sandbox, which denies the pasteboard services and allows sockets to 127.0.0.1 and ::1 only, and its resolver rules send the test sites to 127.0.0.1. Verify ran no browser (see Limits).
- **Where each secret lives and what wipes it.** In the test Larsal (crates/larsal-browser/examples/test_larsal.rs, demo data only, its one-time code seed the public demo `JBSWY3DPEHPK3PXP`), field values are larsal-crypto's `SecretString`, and the channel's X25519 keys of its test vectors are `bridge::Secret` over `SecretBytes`; they wipe on drop. In the background, the password is a JavaScript string from the `logins.get` reply to the one `fill` message (menu.js 242 to 249); the tab's state keeps only ids and whether the entry has a code (`tab.filled`, `tab.next`). In the content script it lives only inside `fill()`. JavaScript cannot wipe a string; the garbage collector frees it (a limit below).
- **Which crate does crypto.** Only larsal-crypto imports crypto crates (rule 3): larsal-browser's Cargo.toml names none (its dependencies are larsal-core, larsal-crypto, larsal-model, larsal-platform), and the test Larsal takes its secret types from larsal-crypto. In the extension, the 16-byte tokens come from `crypto.getRandomValues` (menu.js:22) and the channel's WebCrypto code (channel.js) is not one of the 31 paths.

## Verify's own runs

All in Verify's root under the env -i prefix, Python 3.9 `-B -I`, jsc and Python under compile.sb with the root paths changed only, the heavy steps through the lead's side lane; no cargo build was needed (part 2 built and ran the Rust). Times from /bin/date, AC power, battery 100 %, powermode 0.

| Run | Result |
|---|---|
| Seals, patch, pick (06:43 to 06:45) | proof/logs/seals.log, patch-tree.log, pick-check.log, pick-blobs.txt, identities.log, others-on-my-files.log: as in the first table |
| Tables (06:46) | scripts/pins_check.py: PASS (proof/logs/pins-check.log); routes, programs and native-expected read by hand: as above |
| Run of record (07:01) | scripts/run_check.py over the three roots and the lead's copies: RESULT PASS, 0 failed (proof/logs/run-check.log); part 2's crash reports read one by one (run-crash-part2.log) |
| Statics (06:57) | the HTML-from-strings and message words above, none in content/, frames/ or menu.js (proof/logs/statics-top.log); the sensitive reading of menu.js, page.js, test_larsal.rs and larsal-browser's Cargo.toml (sensitive-top.log, 07:05) |
| jsc at the top (side lane m46v-e7s7g-jsc, 06:52) | as in the tests table (proof/jsc-top/) |
| Mutants (side lane m46v-e7s7g-jscmut, 06:55:49 to 06:55:51) | 8 of 8 red, each in its named test, the control green, every copy deleted (proof/mutants/jsc-mutants.json): v1 F without its origin check (round 1's a16) red in "F-459, T77"; v2 F by a dynamic origin (a16b) red in "F-459, T77"; v3 F in the top frame red in "an in-page frame is ours under frames/, in a subframe of a tab"; v4 a token for any frame (b02) and v5 the page-load fill again (c01b) red in "menu.js in a browser that names no document: one fill a page load, a token for one frame, no dead menu"; v6 the code frame by itself for an entry that asks (e10) red in "INT-11.31, INT-11.32: …"; v7 a hidden field counts (c06) red in "INT-11.16, T34: …"; v8 a frame page kept out ends without the doubt (n08) red in "INT-11.18: a menu whose frame page never loads closes, and the toolbar says so" |
| Packages (side lane, 07:04) | extension/build.py for Chrome and for Safari, twice each: 37 files each, the two builds equal (file lists' SHA-256 f5162ede… and fa572dfc…); both hold content/fields.js, host.js, page.js and frames/* (proof/pkg-repro/) |
| Manifest (07:04) | content scripts fields.js, host.js, page.js at document_start in all frames; web_accessible_resources frames/*.html and page/passkeys.js with use_dynamic_url; no permission added (proof/logs/manifest-top.log) |
| Card anchors (07:08) | scripts/card_anchors.py: 36 of 36 anchors of the proposed card edits stand once, as quoted, at 4724c3cb (proof/logs/card-anchors.log) |
| Saved suites (07:06) | Checker 2's SHA256SUMS 98 of 98 OK; Checker 1's MANIFEST.sha256 227 of 227 OK; every check test of the card found "ok" in Checker 2's logs (proof/logs/c2-sums.log, c2-suites-read.log) |
| What the suites read (07:03, 07:17) | extension/ and the test Larsal at the top against the approved tree (proof/logs/suite-inputs.log); tests-reach.log as above |

## Checker notes, judged

| Note | Judgment |
|---|---|
| C2R3-01 (Checker 2, Medium) with C1R3-01 (Checker 1, Low): the page-load fill still fills under a cover without pointer events or in a label | Agreed, and the lead's L1 stands: `clear()` (fields.js 111 to 122) asks `elementsFromPoint`, a hit test, so such a cover is not seen. No code change; the card, LD rows 40 and 46 (LD-1771, LD-1777) and rows C2-04 and C1 F2 take L1's words; C2-04 and C1 F2 stay open, Medium, carried to E7-S7m with Checker 1's version 2 code and Checker 2's five covers. Not blocking: the fill is opt-in and off by default, limited to one match in a top https page once per document, and proven extensions of our kind keep the same gap (the lead's evidence) |
| C2R3-02 (Checker 2, Low, words): INT-11.13's "explicit pick" sentence | Agreed with L3; card item 3 carries the new sentence (proposed rows) |
| C2R3-03 (Checker 2, Low) with C1R3-02 (nit) and C1R3-03 (Info): the background opens a menu or code frame for any frame that asks; the code frame is prepared for an iframe; fenced frames | Agreed with L2. Read at the top: `offer()` (menu.js 136 to 151) has no frameId check, and host.js's `room()` refuses every iframe, so nothing shows; the check is defence in depth. One open Low row to E7-S7h: `if (at.who.frameId !== 0) return {};` at the top of `offer()` with a test that sends `menu.open` from an iframe's isolated world, red without the line. The Builder's fenced-frame Info row stays open |
| C2R3-04 (Checker 2, Info): the hit area's row count | Agreed with L4; card item 6 and LD row 45 (LD-1776) name it as the ruled known limit beside R3-1 and R3-2 |
| Rounds 1 and 2: C2-01 to C2-05, C1 F1 to F5, C1R2-01 to C1R2-04 | 12 fixed, each with its tests in the patch (the four High ones C2-01, C2-02, C1R2-01, C1R2-02 among them); C2-04 and C1 F2 open as above. The rows are in the proposed rows file |
| The lead's m46 rows E7-S7g (a) to (f) | Verify agrees with each. Row (f) expected Verify's browser runs on the top; they did not run (V-2) |

## The open and carried rows

| Row | Where it goes |
|---|---|
| C2-04 with C1 F2: the page-load fill's known gap (L1) | Open, Medium, to E7-S7m (AT-F09 and invisible injected forms) |
| The background's frameId check in `offer()` (C2R3-03, C1R3-02, C1R3-03; L2) | Open, Low, to E7-S7h, the next story that edits extension/menu.js |
| Fill on page (F-1373's rest) | Open, to E7-S7h (INT-11.30 ties it to INT-11.34's save rule) |
| No in-page frame in an iframe (R3-1), and none in Safari or Firefox (R3-2) | Named limits; R3-2's row to E7-S7e (Safari) and E7-S7j (Firefox) |
| The Builder's other rows (a modal dialog's field, a user-name-first sign-in, the fenced frame, the looks that need a visible window, and the rest) | As the proposed rows file gives them: open for the card's owner, accepted, or waiting for the owner's go for a visible window |
| F-1159's h01 and nit; F-1366's rest | Open: the next story that edits SafariWebExtensionHandler.swift or Signing.swift; E7-S7h |
| F-887, F-482 | Unchanged, open |
| No browser suite on 4724c3c (V-2) | Open, Info: the four suites once on Main after m46's records, in the lead's side lane, or by E7-S7h's Checkers |

## Verify's own notes

- V-1 (Info, records). The m46 note (builds/m46-verify/note.txt) names try 1's part 1 root; the run of record is try 2's (builds/m46-verify/run-facts.txt, the lead's row 14). Verify read try 2's three roots.
- V-2 (Info, open). No browser suite ran on 4724c3c; the open Info row above. Verify judges the saved proof enough to sign: every file the suites read is the approved blob at the top but one demo page no suite reads, the changed Rust under the test Larsal passes in part 2, and Verify's own jsc and mutant runs on the top agree with the Checkers'.
- V-3 (Info). The Builder's probe that opened a native picker window for a moment (its own NOTES.txt, 2026-12-14 06:03) is the Builder's row for the lead; Verify opened no window.

## Limits of this signature

1. Verify ran no browser: the four suites and parity at the top are the Builder's and the Checkers' runs at aea54c0e, matched to the top file by file (V-2).
2. No run in a real Safari or Firefox: WebKit parity of the frame pages only; real Safari waits for the owner's go (ruling (6)).
3. Fenced frames, the keyboard chords and the looks that need a visible window are untested here (the Builder's open Info rows).
4. JavaScript strings cannot be wiped: a password in the background or a content script lives until the garbage collector frees it, as in every extension.
5. The page-load fill's known gap (L1) stays until E7-S7m.
6. Card words are proposed with this signature and written by the lead; until then the cards lag the code where the words say.

## Evidence

Paths under Verify's root /private/tmp/larsal-m46v-e7s7g-mq7irNTe unless they start with builds/ or levers/ (the lead's checkpoint folder). The proposed rows file's hash is in FINAL-SEAL.json, with this page's.

| File | SHA-256 |
|---|---|
| profiles/compile.sb | `d978ff3ab9bdc5a6e27b1bd4f5fe09296c05a87664f38138e52d421e2b67f018` |
| profiles/run-key.sb | `91edf8692311baa0929beb7fd5c45f8d03974b9b93142f0e73787f6fda2c883b` |
| scripts/build_rows.py | `38856e34dd2783493311ddcc6ec27bbae32df6fa90522a12825b0ca7561881ba` |
| scripts/card_anchors.py | `e26fece9603995f61ea22d1f0a5ff46fa7b48a0291754ec0612cd88b33866a29` |
| scripts/evidence.py | `886a96a48ddfa409c1e56b2ef3569f4db411eaa94d6361f1e3e3fd056fcabb03` |
| scripts/finish1.sh | `71e0d3d2c30e32a5806f03ffaee3153acfe1bcbfcdd3485a17e504f68f82c1ce` |
| scripts/finish2.sh | `3097a8008696d4a8cf007698edf89f610d5c852e6c4f7299ed494f75dc9c6df2` |
| scripts/jsc_mutants.py | `5d624f9e68c52e1f30ed87e3e31042b715fec73dcc61f916bdef6cbbfabd394d` |
| scripts/jsc_suite.sh | `f317bba904b768b4e9049422650315e7be95b092d3dfb392c29b6161b76a1bd8` |
| scripts/pins_check.py | `a18bc0d0674f29691561a8319cbe54c6e8ff11ef545522699b4fad5d6a9d4a00` |
| scripts/pkg_repro.sh | `82f4cec9512655b19b0850fdbf0bb83d2d67412c6f9a70272c6f3a690549d771` |
| scripts/run_check.py | `19ec373faa3447e62b64c78073e55c5bc6782ef47c1edf7800289da3d32a11d3` |
| scripts/seal.py | `f5f926195e9f6a27974f85d444e9f47947a08ce70d1a88774f6ad033f208a538` |
| proof/logs/c2-suites-read.log | `f6a31e39dd466eb3d8c20e0ca426c974094995b4c69b36d39b8609dca6f5dd3d` |
| proof/logs/c2-sums.log | `fe7322de065547cf0cd97259daa8dcc9219f6a2a8e37786c88ea4668102add4f` |
| proof/logs/card-anchors.log | `39b13ecec79e776a90b3fe73cb6f621efa0d6c90a99840eccef18db6093022d2` |
| proof/logs/clone.log | `cd30e43bfeb01b8580402e99b8a6275079c078176823c00c8954e283586fed20` |
| proof/logs/identities.log | `2aa34462d3d66013bc5813390dea57ce346fa20d146fa45540630869bde0619c` |
| proof/logs/manifest-top.log | `60147c5376c27b3b374940c2865da406e282f06158dde6fb309b62434ac7522d` |
| proof/logs/others-on-my-files.log | `81435b6d22b0484652d989119fc8895c22fbdcb089bd8ef6fe9fa7008275afe0` |
| proof/logs/part2-test-larsal-built.log | `5fd3dec07181baaeea2a7c891f24b23139ec75dccf9feec8160da9e8e04037d5` |
| proof/logs/patch-tree.log | `86121deb06238f7c4e4aec1a43b0d3a3871e3e68372eeff936f0bed6ad607e66` |
| proof/logs/pick-blobs.txt | `750b2902e9c628a76feada87e0757b9789bac8cfedc25d9a8e65bd5afca4aab7` |
| proof/logs/pick-check.log | `74493e7b804ea1135e8a56a367d8ad875aaf444759a45629ef08e5e42f956fc5` |
| proof/logs/pins-check.log | `82af7f6bebe5f5c6135cdcaf992f56f15b97edf26868adb0b092d7e46e92a4b8` |
| proof/logs/power-0720.log | `ba8b2b5815d25884b111224cf460c6cbd2a5d1233d6560b9720244a121de7a6a` |
| proof/logs/run-check.log | `6b3cd0bbff7ce5a4d56c1baaa258e37ae202cff5364b5ced1123c1ef48d3f735` |
| proof/logs/run-crash-part2.log | `04a2669f2fb54d8f2442802b53be29ff3945101b904bc1a359d9d6071d546bcb` |
| proof/logs/seals.log | `31b366ded34233cd20b206d33824229447f79ed8e69df2bd37c3dc4a5fb9ef09` |
| proof/logs/sensitive-top.log | `6299504575b9167a65cf5d182a2cee22e192b2557ccf3e8b816ebc9b0acc9860` |
| proof/logs/statics-top.log | `5ef8df9d4a90be2edaf13e818c60ccb6bcaa32493f68d748aaec7d0f5f583e16` |
| proof/logs/suite-inputs.log | `e7e3b234f9bed731d214c9940ec3671646b183ef734e15840218b894039f02a9` |
| proof/logs/tests-reach.log | `fdc395a50f208fb3b6e31b2c6af3285721955bb7b29ac270dd45a2a0a578a476` |
| proof/jsc-top/pure.log | `aa4703c8bacdaf85a509729ae89889bc61136cee8ec359b6a66c36c178b97399` |
| proof/jsc-top/idkey-chrome.log | `1ef52e387e81de1454610677cd22de3d48260162af61bbbde202a7cb77cb6e9d` |
| proof/jsc-top/idkey-safari.log | `f7976d3c44847613762c5a981b371c99a05d70b8d79fd90e4a1c0ca7c3ace813` |
| proof/jsc-top/build-chrome.log | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| proof/jsc-top/build-safari.log | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| proof/mutants/jsc-mutants.json | `5d6988cd391fb4fa82116987df28e93a814fbef85f25eb9b496e1a4afad4327a` |
| proof/mutants/v1-f-from-any-origin.diff | `eb97649b50202f6b1f0438ceb600fd274d3667853bec1f2ad0c111b7151f68f5` |
| proof/mutants/v2-f-from-a-dynamic-origin.diff | `c3f598ef8e9448967c447603a79e1fb47e0d9ddc44492e05e40da18e8bec21fe` |
| proof/mutants/v3-f-in-the-top-frame.diff | `7385f6a87f9fee2a20c268ee75b074d0bbcc02ad403eb86a5a92133ee5e31593` |
| proof/mutants/v4-token-for-any-frame.diff | `ffe75970f471964ddef954bc6197c56287d2b01768ee8af115f1b73051508c13` |
| proof/mutants/v5-page-load-fill-again.diff | `73259e9e42631c2c04e09cf106f32cc88da13acbd12fccf117bf9e4e58399450` |
| proof/mutants/v6-code-frame-that-asks.diff | `cb906266f3b50b87a96e47c3d7473431d470ab3e73714d882fa2eb53b398d50b` |
| proof/mutants/v7-hidden-field-counts.diff | `959b30c0990bb8314955af0e64f1c444f91cb68579421f9283ad236274b516f4` |
| proof/mutants/v8-frame-that-never-came-unsaid.diff | `8b2352e4d4179b1ccd64fef2c52e609ac52dbdf1fd67c299b769113db8830cc3` |
| proof/pkg-repro/chrome-1.sha256 | `f5162ede3c865adfe42be97c9cd47fd0b65a3888cc3ed202a18dea22d29aae7e` |
| proof/pkg-repro/chrome-2.sha256 | `f5162ede3c865adfe42be97c9cd47fd0b65a3888cc3ed202a18dea22d29aae7e` |
| proof/pkg-repro/safari-1.sha256 | `fa572dfcbb7712a86ac3fed5e0958ac2c59a3586ee9aae99aae87a38efdddc07` |
| proof/pkg-repro/safari-2.sha256 | `fa572dfcbb7712a86ac3fed5e0958ac2c59a3586ee9aae99aae87a38efdddc07` |
| proof/run/jsc-mutants.out | `ffdb2fe7677339b442628cf8653e6a66d7dc16fa4593a10ad012a31216a9a614` |
| proof/run/jsc-top.out | `caa9e552a21137b35fc0c2b5efeb4e541fabe8ff90bea45af2a8e2c1925f23da` |
| proof/run/pkg-repro.out | `a95b55dc2913b03cf85f0d185b7e54ae31b7933bf14a24d599314f7e47b09999` |
| builds/e7s7g/r3/fix.patch | `8075a1a28182eef865e8709daa3791a29b51d9653418cb9d4a654a3b66ab04aa` |
| builds/e7s7g/r3/e7s7g-r3.bundle | `39d7b909b6229f891456a3a51c0de3c44237703bf7cef261ddb2bc647d51a8b1` |
| builds/e7s7g/r3/source-seal.json | `f8cfe498fbe1e68d63bf4ac44916b6e1e615eda0dc8243188cf01878924fb0e1` |
| builds/e7s7g/r3/c1-FINAL-SEAL.json | `05839b5d72259b98a269586cf8dba36b1f64fa67245bb3de73e2ae5069399140` |
| builds/e7s7g/r3/c2-FINAL-SEAL.json | `f17eed2d5608eb0dc6c75868172000ae175053287f527612696aaa231be135a2` |
| builds/e7s7g/r3/results-r1216/c1.json | `ef0bf4ae8ec1ff8f83fdbb5ea6bcba92fef8c89700099b973b845c31304bde01` |
| builds/e7s7g/r3/results-r1216/c2.json | `4d7d10210acef091e3095b3ce4170a32cd3ccc4f52fb215dc3a6732177769abb` |
| builds/e7s7g/r3/results-r1216/built.json | `d709fe184d75891afa5d305120f073486fee610976d33e35b909bd4337b0a66f` |
| builds/e7s7g/r3/proposed-LD.md | `387a551dbdc5e433793307c35a21ebbb3a58a7c10e113f34248388f2433ff46f` |
| builds/e7s7g/r3/proposed-cards.md | `8499b3fcd35f9564e6c2fd569d285b5631fb26056a03adec5c518f02550b9405` |
| builds/e7s7g/r3/proposed-findings.md | `78d589e130fee69389efa3840d2cc38fff5d333795e76d161557f5fabe349d5c` |
| builds/e7s7g/r3/c2-proof/SHA256SUMS | `65da65b3ef8884f27f7e5f5d33d91b9b27593c6cee8e1ec2f5103ba7fa3f6321` |
| builds/e7s7g/r3/c2-proof/suites/test_fill.log | `d599c13c82bcdc912a16b6eea9a42ca33777487be08cb1b88170e8929c259f3e` |
| builds/e7s7g/r3/c2-proof/suites/test_safari.log | `50c7bb0b383406c89e0c57cd7d5056aa338373bd21e65169026446a5204bb9fb` |
| builds/e7s7g/r3/c2-proof/suites/test_popup.log | `34e9db1412c2e112caec0a400915eddf3fc50ca9b16794ceba695f01aae1ab30` |
| builds/e7s7g/r3/c2-proof/suites/test_extension.log | `50a4341198b4cd2ec52468f5553d4a254d2f92bab449bbde9dc2b6c5042e162c` |
| builds/e7s7g/r3/c2-proof/suites/pure_test.log | `aa4703c8bacdaf85a509729ae89889bc61136cee8ec359b6a66c36c178b97399` |
| builds/e7s7g/r1/lead-at-launch.txt | `bc48156d5800efcc51c80c6c995d176ecba30cc8cc04306205e34280b931aa20` |
| builds/e7s7g/r2-rulings.md | `cb57dbebedfbe6ea81292c5b12fcbe46d82841e3b5e43167355b48880530f93f` |
| builds/e7s7g/r3-rulings.md | `ab723b960503fa370ee597bd3fcec21c0d817b7e82393a9b0a2e8549114bb11c` |
| builds/e7s7g/r3-landing-rulings.md | `8a85a8526cb2a59aa9437b2cb76ecb12ee59e7748070433ead1dbcd2d7fece1f` |
| builds/records-m46/lead-rows.md | `0092a41cf6fcb6c56b1610f4d980aa5c5b2ad8f131872deaf3657dd9edf03ae5` |
| builds/m46-verify/note.txt | `0557c4f0cc8e523a685ff6046dc425d47f94e9dfc23e092bac4763d95ff9e940` |
| builds/m46-verify/run-facts.txt | `7d0d6edd390cebbf525db72d669fe722f4eb0d1f66d6ad3e15789be574f92122` |
| builds/m46-run/part1/summary.json | `aba9626d6653267812148aadd7382134b2a17e5a677f937ceb0ce5d0db2152fa` |
| builds/m46-run/part1/run.json | `b54bbba1cf3f85ae77eb8abc27ac0398804ca7277304ee245d56111c2d34494f` |
| builds/m46-run/part2/summary.json | `68df5627ceefc3087d2cfda48e8e56d7156f5f2ac1566eed353eb24efaeedafa` |
| builds/m46-run/part2/run.json | `3118398eeb538bbbd01e96ee15770a29f7c4c274a2483bfc832a190e5eb4722b` |
| builds/m46-run/part3/summary.json | `36003ede854ba61703ab12153e1f91463c22b02e7e5fe10f9312a47065507585` |
| builds/m46-run/part3/run.json | `6d0a3075b8f7c283cef8718564fc31f3a7c62ada395d0a3460b04f9c98837b88` |
| levers/e7s7g.js | `ea5cec687f375e5d48515f9daaeceb1b6fa26cee453e2438941606b5f9badc6f` |

## Report end

- Story: E7-S7g.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E7-S7g-in-page-fill-menu-codes-and-fill.md`.
- Proof: this page; commit `4724c3cb95c3793c1dd03449d239b2202066031b`; part 1 /private/tmp/larsal-gc-4724c3c-Ie22, part 2 /private/tmp/larsal-gc-4724c3c-JZNG, part 3 /private/tmp/larsal-gc-4724c3c-ZpxH, each Overall PASS (908.8, 1836.0, 1392.1 s): Rust 6709 passed, 0 failed, 210 of 210 programs; Swift 669 of 669; APP-09 19; docs 26; fuzz 46 routes; 0 lost, 0 newly ignored. Verify's jsc 42 of 42 and idkey in both packages, 8 of 8 mutants red, both packages built twice byte for byte, 36 of 36 card anchors.
- Open: the rows above, none Critical or High.
- Next step: the lead puts this page at `security/parity/E7-S7g-in-page-fill-menu-codes-and-fill.md` and, in one docs commit, sets E7-S7g's status line, writes the card words, adds the LD and findings rows of E7-S7g-proposed-rows.md, and runs the name guard.
