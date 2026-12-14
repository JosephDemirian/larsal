# E7-S7f Popup and options screens: Verify sign-off

Story: E7-S7f (plan/epics.md). Cards: INT-11 (INT-11.10, INT-11.12, INT-11.13, INT-11.15, INT-11.22 to INT-11.30, INT-11.33, INT-11.40, INT-11.43), INT-01 (INT-01.30, INT-01.33, INT-01.34, INT-01.42), INT-02 (INT-02.18, INT-02.20, INT-02.21). Frames of design/option-a/mockup.html: `extension-popup-matches-for-this-site`, `extension-popup-entry`, `extension-popup-search-everything`, `extension-popup-generator` and `extension-extension-options`, and E7-S7d's three first frames again. Checkers: C1 and Sensitive C2, four rounds.
Date: 2026-12-14.
Role: Verify. It proved that the landed commit is the patch both round 4 Checkers approved, read the lead's run of record of m44, ran the extension's own suites (no guarded step runs them, F-482) once on m44's top from its private clone, looked at the frames, reran mutants and the Checkers' probes in private copies, and read every line of the popup, the options page and the background module for where a secret goes. It changed no product code, started no guarded run and opened no window. Its logs live under /private/tmp, which does not last, so this page copies what must survive.

**Result: signed with limits.** Commit `da11136dab91cf8697adb44dc1b0adb509799a9a` (E7-S7f), the first of m44's picks on Main 3d89dabfde49a1b136aaa2d386bfd9de01781af0; m44's top is `1bf671722b6c19b98e5fc1418fbf78e4973fe5f5`. The run of record of 1bf6717, three guarded parts, reads **Overall PASS** in each: Rust 6432 passed, 0 failed, 208 of 208 programs; Swift 633 of 633; APP-09 19; docs 26; fuzz 43 routes; 0 names lost against cddc66d (7268 compared); 1040.2 s, 2087.4 s and 1404.1 s of the 60-minute cap. Verify's own runs on 1bf6717: test_popup 56, test_extension 43, test_driver 119, test_channel_vectors 2, test_safari 50 and pure_test.js 34, all passed, each count the builder's; every frame's parity PASS in headless Chrome and in WKWebView, light and dark (at most 0.028 % of the pixels changed). Every one of the story's checks has a test that ran and passed. What limits the signature: the real clipboard write by a click waits for a window the owner allows (rule 10), the suites have not run against Larsal.app (F-887), `password.generate` still answers error 12 (E7-S7h), and two Low findings go to E7-S7g. No Critical, High or Medium finding of this story is open.

How it works. Each request goes from the popup or the options page to the background (`extension/lookup.js`, eight rows, P senders only), which makes sure the session is proven, asks Larsal once over the sealed channel, hands the reply to the page that asked and keeps nothing. What the popup holds goes with the frame that showed it: `leave()` empties the entry frame's fields, `drop()` everything else (popup.js 169 to 194). One function writes to the clipboard, only inside a trusted click (popup.js 524 to 528). Every word comes from `_locales/en/messages.json`; every title, user name, host, code and vault name is set as text, never as markup.

## The whole difference

| Item | Result |
|---|---|
| Seals | The builder's `4374b3958e9b86874e1075a2977cf113a07a74b02a641042fe1a375868dc52f0`, Checker 1's `37e49f4c60281c44b6f155c1c8654bdbd47714a2ac81ae32592320db43d247b7`, Checker 2's `827e66ccc4cd2780874d5f13e94e232611557c6fde131d398024a15f6cef5753` (SHA-256, each in both its places); each names head `6013eb29cff876de68198e1acf5a04b8203ec0bf` and tree `124d9904139e4bdd2d9e435526c27dc165831057`; both results read APPROVE_EXACT_CANDIDATE, 0 blocking of 8 and 6 findings |
| The reviewed patch | larsal-checkpoints/resume-2026-11-06/builds/e7s7f/r4/fix.patch, 287,325 bytes, SHA-256 `687b9fa293266ca1d1aa233b84f2c092a3f9a83de486fbba7f22382424058c3a`; applied on base `82449bceaf21ce6f28a974787acbe5a5fa6e1035` it gives the tree 124d9904… |
| Commit | `da11136d…`, one parent, Main 3d89dab; author and committer `Joseph Demirian <hello@JosephDemirian.com>` on each of m44's six commits, no trailer |
| Pick equals the patch | It changes exactly the patch's 20 paths (+3422 −103). Main had each of them as at the base, so no place was merged: each path's mode and blob equal the approved tree's, and the change lines are the same, each as often |
| At m44's top | No later commit of m44 touches a path of the story (E20-S4 and E19-S1 share none); `extension/` is the approved tree's `extension/` (`58efdae54f3cd4237ae25285bbc69f6997d230de`) |
| What differs from the reviewed tree | crates/larsal-browser: E7-S5's passkey files, on Main after the story's base (lib.rs, prompts.rs, vaults.rs, vaults/passkeys.rs, Cargo.toml, two test files). The story's own file there is the example only, so the suites below ran over a newer test Larsal than the builder's and the Checkers' |
| Tables commit 1bf6717 | pins.json and routes.json only. 34 rows move, each only in its review text and in pins that equal git's object at the top: crates/larsal-browser (this story), crates/larsal-ffi and crates/larsal-server (E20-S4 and its test fix), vendor (E19-S1); `reviewed_commit` is 20348320dd86. routes.json: one script hash (scripts/check-server-blind.sh, E20-S4). programs.json, needs.json and native-expected.txt do not move; no grant, need, class or program row is added or widened |
| Unsigned in the same landing | 040c28f9 (E19-S1 round 2) is in m44 as code of a story that stays open: its last check found one High (C1R2-01). It changes release scripts, vendored files that only a Linux build reads and two documents, nothing of the extension. This page does not sign it |

## The run of record: 1bf6717 in three parts

Started by the lead; Verify read the three roots and the lead's copies (byte-equal) after larsal-checkpoints/resume-2026-11-06/builds/m44-verify/run-facts.txt named all three as passed, and reran none of it.

| Item | Part 1, static | Part 2, rust | Part 3, native, docs, fuzz |
|---|---|---|---|
| Root | /private/tmp/larsal-gc-1bf6717-tFSA | /private/tmp/larsal-gc-1bf6717-VVz1 | /private/tmp/larsal-gc-1bf6717-svjl |
| Overall | PASS (only static) | PASS (only rust) | PASS (only native, docs, fuzz) |
| Seconds, of 3,540 | 1040.2 | 2087.4 | 1404.1 (hold wait 60.0, not counted) |
| run.json SHA-256 | `98965d4b305c408a4ec609501ab9bf97ce0aced74cdebb4750e7ead8a8086e01` | `e40b464390237d2c5fc3cd1b722d9deefb921d11753da2312aa011619d54d70b` | `08b34220813f93586bbdf1bca3880161c3271cebe53952047beba3633dfa3829` |
| summary.json SHA-256 | `ed859d1d05659ed3d7a6a7d73e437da84a5a548839af8efd331e8361016fc0ee` | `620ddaebea97cdb7a1bf9a1debbd46dfa0e20d9b4e1513808a4ec1e33e1a1a27` | `08f6ef21fe5d42ad964b9f67935be8b3415e4e141b3c6ffa85110e638d088b8f` |
| Result | 19 of 19 steps; names PASS, 12,803 files; unsafe 789 in 22 crates | 6432 passed, 0 failed, 175 ignored; 208 of 208 programs: workspace 5050 (181), sync 955 (18), net 94 (2), release 288 (6), release-browser 45 (1) | Swift 633 of 633, APP-09 19 (both equal native-expected.txt); docs 26; 43 fuzz routes, all exit zero, fewest 360 runs |

Each part names commit 1bf6717 and tree 4f96f4f4466e1f12ac730d63e10853c8c69529ca, ran exactly its own steps with one tool ("tool against the commit: equal", 23 files), and names the parts before it by SHA-256. Baseline: cddc66d's 7,268 names (SHA-256 `9ea9c93e9867b348c17bdedda5c3bc862fe99eb83a9e5530f404ca3129dc1bae`) became 7,285: 0 lost, 0 newly ignored, 0 waived, 17 new, all E20-S4's. Two crash reports, both on purpose. larsal-browser's programs passed as before: int01 103, int01_setup 30, int02 123, int03 42 and 45 in release, int04 62, larsal_browser 15, ld308_secret_reader 1; the workspace lane's build compiled this story's example test_larsal. The run states two limits: yanked status not proven for 22 crates (offline index), advisories newest 2026-10-30.

The story's approvals leaned on the builder's own guarded static step; part 1 ran all 19 static steps on 1bf6717. Tool round 5 (354d6071: the workspace lane's cap 1,200 to 2,000 s, the sync lane's 600 to 900 s) got its independent check here: only those two numbers and their README line move, the 3,540 s alarm stays, and with the candidate's own code a hanging program stops at the lane's cap, or at the alarm when that comes first.

## The extension's suites, run by Verify

Once, on m44's top, from the private clone, each step in the lead's side lane. Python 3.9 of Xcode with `-B -I`; HOME, TMPDIR, CARGO_HOME (empty at the start) and CARGO_TARGET_DIR under Verify's root. Chrome is the pinned test Chromium (build 1742560) through extension/test/driver.py, headless, in the driver's sandbox, under its window guard and its run-end check. test_safari.py compiled extension/test/webkit_safari.swift with swiftc itself and kept its WKWebView offscreen, never ordered front.

| Suite | Tests | Seconds | Result |
|---|---|---|---|
| pure_test.js, under macOS's own jsc | 34 checks | 5 | "pure: all passed" |
| test_channel_vectors.py | 2 | 10.7 | OK |
| test_popup.py | 56: PopupParity 39, PopupWithLarsal 17 | 97.6 | OK |
| test_extension.py | 43: ChromeWithLarsal 30, ChromeWithoutX25519 1, PackageChecks 12 | 94.9 | OK |
| test_driver.py | 119 | 154.9 | OK |
| test_safari.py | 50: SafariParity 20, SafariRoute 10, HandlerChecks 12, HandlerSource 5, SafariPackage 3 | 80.1 | OK |
| PackageChecks again, over the INT-11 card with the words proposed below | 12 | 4.1 | OK |

No test failed and none was skipped; each count equals the builder's final run. 08:55:52 to 09:01:06 on 2026-12-14 (+0100), mains power, 100 %, powermode 0. The programs came from the same tree with `cargo build --offline --locked`, three jobs, in the compile profile: larsal-bridge `bf031e12f3ef869f5cc6eeb33d3b5839356e71f980139a9b9661fc54d68f7ed1`, the example test_larsal `95645cd050983a6bcb266aa3be23e19141d9be90ffe5be26bbad9851cdc8fbe1`. The run-end checks found no window, no keychain write and no line of macOS's log that names a process of a run. The owner's Swift and Xcode folders, listed before and after test_safari.py, are equal; `pluginkit` gave 487 lines both times, none naming Larsal; the clone was clean at both ends.

## Parity, light and dark

Changed pixels in percent (the mockup's frame and the popup's drawn in the same engine); every row PASS: the same words in the same order, every part's tokens equal, each box within 2 pt, accessible names and tab order equal but for the differences below, heading levels as ruled.

| Frame | Chrome, dark / light | WKWebView, dark / light | Parts with equal tokens |
|---|---|---|---|
| Matches for this site | 0.000 / 0.010 | 0.000 / 0.014 | 44 of 44 |
| Entry | 0.000 / 0.010 | 0.000 / 0.013 | 39 of 39 |
| Search everything | 0.000 / 0.012 | 0.000 / 0.016 | 37 of 37 |
| Generator | 0.002 / 0.011 | 0.000 / 0.014 | 61 of 61 dark, 60 of 60 light |
| Options page | 0.022 / 0.023 | 0.019 / 0.020 | 62 of 62 in Chrome, 58 of 58 in WKWebView |
| Larsal not reachable (E7-S7d) | 0.000 / 0.011 | 0.000 / 0.015 | 21 of 21 |
| First connection (E7-S7d) | 0.011 / 0.028 | 0.000 / 0.020 | 17 of 17 |
| Vault locked (E7-S7d) | 0.000 / 0.015 | 0.000 / 0.019 | 11 of 11 |

The largest offset of a box is 0.0 pt in Chrome and 0.9 pt in WKWebView (first connection); the rule is 2 pt. In WKWebView 16 more rows PASS: each control's focus ring equals the mockup's (2 px, offset 1 px, corners of 6, 8 and 10 px), and the headings are h1 then h2 only, as ruled. Against the builder's final run three Chrome values move, by at most 0.002 points. Verify also looked at the matches, entry, generator and options images beside the mockup's.

Known differences, each accepted: the options page shows the extension's own version, 0.1, where the mockup says 1.0 (its pixels count); a letter tile where Option A draws a brand mark (Larsal's summaries carry no icon, INT-02.20; the tile's box is compared, its pixels are masked); MI11-20 is a line, not a button (D-INT11-3); heading tags follow the rule of no skipped level, not the mockup's tags; WebKit gives a window that is never key no `:focus-visible`, so the ring is read through a class copy of each rule.

## The story's checks

| Check (plan/epics.md) | Proof on 1bf6717 |
|---|---|
| Parity reports in headless Chrome and in an offscreen `WKWebView` for each frame, light and dark | PopupParity and SafariParity, the table above: the four popup frames and the options page of this story and E7-S7d's three, 16 rows in each engine, all PASS |
| Titles, user names and URLs with `textContent` only; an HTML tag in a title shows as text | PopupParity.test_b_larsals_data_shows_as_text_in_every_frame (a title that is an HTML tag, a user name with a script tag, a host with quotes: shown as typed, no element made); PackageChecks.test_the_popup_takes_every_word_from_a_message_and_sets_it_with_text_content_only (39 places in popup.js, 8 in options.js, no other way in); Verify's own search of the 13 shipped scripts and pages: no innerHTML, outerHTML, insertAdjacentHTML, document.write, DOMParser, srcdoc, eval or new Function |
| Search sends at most 256 characters (INT-01.33) | PopupWithLarsal.test_14_c_a_300_character_search_sends_256 (the field stops at 256, and the module cuts a longer message to 256 before it is sealed); pure_test.js, "the search text is cut to 256 characters, as Larsal counts them" |
| A copied password is written only inside the click | PopupParity.test_d_copy_writes_once_in_a_trusted_click_and_never_otherwise; PopupWithLarsal.test_13_matches_entry_show_and_copy_over_larsal; Verify's mutant that drops the two tests of `copy()` is red. The recorder stands for the clipboard (limits, below) |
| No secret is held after the popup closes (a test reads the background's state) | PopupWithLarsal.test_15_e_once_the_popup_closes_the_background_holds_no_secret; Verify's mutant that keeps each reply in the background is red |
| The options page shows "Connected to Larsal ‹version›" (INT-01.42) | PopupWithLarsal.test_17_f_the_options_page_says_connected_to_larsal_and_its_version, over the test Larsal; test_r2_1 and both engines' parity rows with a Larsal version that is not the extension's |

## Security, on the landed tree

| Question | Answer |
|---|---|
| Can Larsal's data become markup? | No. Each title, user name, URL, code and message is set with `textContent`, `aria-label`, `placeholder` or `document.title`; classes and styles take fixed words and numbers only; the pages hold no text, no inline script and no address; the package's policy is `script-src 'self'; object-src 'self'` |
| Does everything go when the frame goes? | `leave()` (Back, a change of tab) empties the password, the user name, the code and its seconds, the passkey line, the title, the host and the tile, drops the held entry, Show and an armed Copy; `drop()` (the vault locks, Larsal goes, the popup hides) also empties the lists, the code sections, the results, the generated value and the code store. PopupParity.test_r4_1 (both), two mutants red |
| Does a late reply refill it? | Not the entry: `fetchEntry()` drops a reply when the frame number moved while it waited (test_r4_2, mutant red), so a Copy never writes for an entry the user left. A late list or generator reply after the lock can fill the hidden ready frame: titles and user names, or one generated value, never a password of an entry or a code (Low, E7-S7g) |
| Is a password written to the clipboard only for the click that asked? | One call in the package (popup.js 526), behind a trusted event, active user activation and a held text; a first click only asks and arms the button, and its reply counts only while the same frame and the same button wait |
| Does the background keep a secret? | lookup.js keeps nothing; background.js removes a request before it hands its reply on (273 to 282); the only things ever stored are the last Larsal version, the five options and the identification key |
| Can a web page or a frame ask? | The eight rows are for P senders: popup/popup.html with no tab, or options/options.html as a tab's top frame (routes.js 28 to 40). ChromeWithLarsal.test_06 sends all eight from a content script and from a page under frames/ and gets nothing; Verify's mutant that lets `popup.get` answer a content script is red. The popup's and the options page's files are not web accessible: the manifest lists frames/*.html and page/passkeys.js only |
| Can a vault's name reorder or end a message? | No: direction controls are taken out of the copy that goes into a message, and the copy stands in an isolate (state.js 126 to 128); test_r4_3 in Chrome and WKWebView and in jsc, mutant red. A name with `$&`, `$1` or ` · ` shows as it is |

## Mutants, rerun by Verify

Each in its own private copy of 1bf6717, in headless Chrome or jsc.

| Mutant | What it undoes | Red in |
|---|---|---|
| r4-1-back-keeps-fields | Back no longer empties the entry frame's fields in the page | PopupParity.test_r4_1_the_entrys_fields_go_with_its_frame |
| r4-1-drop-keeps-codes | `drop()` leaves the lists, the codes, the results and the generated value in the page | PopupParity.test_r4_1_the_locked_frame_leaves_no_code_or_generated_value_in_the_page |
| r4-2-no-frame-check | `fetchEntry()` without its second look at the frame's number | PopupParity.test_r4_2_a_late_get_reply_never_refills_the_held_entry |
| r4-3-no-wrapper | `isolated()` without U+2068 and U+2069 | pure_test.js, "R4-3: a name in a message"; PopupParity.test_r4_3_direction_controls_in_names_never_reorder_a_message |
| v-get-takes-a-page (Verify's, in lookup.js's sender check) | `popup.get` also answers a content script | pure_test.js, "lookup.js: P senders only"; ChromeWithLarsal.test_06_a_content_script_message_naming_another_url_or_origin_changes_nothing |
| v-copy-any-click (Verify's) | `copy()` no longer looks at the event and the activation | PopupParity.test_d_copy_writes_once_in_a_trusted_click_and_never_otherwise |
| v-background-keeps-replies (Verify's) | the background keeps each reply in a list | PopupWithLarsal.test_15_e_once_the_popup_closes_the_background_holds_no_secret |

7 of 7 went red in the test that names the rule. None survived.

## The Checkers' findings of round 4, judged

Both approved with nothing blocking. Verify ran each point again on 1bf6717 (nine probes, demo data, headless Chrome) and agrees with the lead's ruling on each. Nothing Critical, High or Medium is open.

| Finding | What Verify's probe gave | Judged | Goes to |
|---|---|---|---|
| C2R4-1 (Low), C1R4-1 and C1R4-7 (Info): a list or generator reply that comes after `drop()` | titles and user names stand in the hidden ready frame after the lock; a late generated value stands there after the unlock | real, Low. No password of an entry and no code; no page can read the popup. Over a live Larsal the generator half cannot happen before E7-S7h, because the route answers error 12 | E7-S7g |
| C2R4-2 (Low), C1R4-4 (Info): a long host under the header's buttons | a host of 61 characters ends 34 px beyond the first icon's start, in the matches and the entry frame; nothing grows wider than the popup | real, Low: the end of a host is its real domain | E7-S7g |
| C1R4-2, C2R4-4 (Info): late or reordered replies | the second row's armed button writes nothing; after Back an old code shows with "New code in 0 s" while the new one is asked for | real, harmless: no other entry's value shows or is copied | E7-S7g (the old code), E7-S7h (the rest) |
| C1R4-3 (Info): the generator can show no value and no words | after a lock and an unlock, and after error 12 and a change of tab: empty, nothing asked; New password brings a value | real | E7-S7h |
| C1R4-5, C2R4-6 (Info): another open vault locks | the entry and its shown password stay, and Copy still writes it, until the popup closes | real; accepted as it stands, no card rule asks more | E7-S7m looks at it |
| C1R4-6, C2R4-3 (Info): three test gaps | read: the code is right in each | real | E7-S7g |
| C2R4-5 (Info): a long shown password ends in an ellipsis | 48 characters need 418 px of a 246 px box; Copy writes it whole | real; accepted, the locked design's own rule | no one |
| C1R4-8 (Info): an empty vault name | the Vaults line reads " unlocked", Disconnect says that no vault is open | cannot come from Larsal: a vault's name is its file's name without the ending, never empty | no one |

The builder's own nine rows: P-1 closed (F-1163: the Chrome suites ran at the base and at m44's top); P-2 `password.generate` to E7-S7h; P-3 a demo entry with a code to E7-S7g; P-4 is F-887; P-5 the mockup's h2 then h4, the frames' owner's; P-6 Fill to E7-S7g, Fill on page to E7-S7h; P-7 letter tiles for brand marks, no row (INT-02.20); P-8 driver.py's one known miss, Info; P-9 closed by R4-3.

Verify's own, all Info: MI11-86 takes the connection's name without the isolate R4-3 gives every other name; the generator's chips are named by their sample characters, here and in Larsal.app; three comments still say "until E7-S7f" of a line that stays without an action. And one row fewer for E20-S4: its C1-12 (a clean browser run stopped by ControlCenter's "protocolVersion: current: 2700") is closed by this story's extension/test/driver.py in the same landing. Verify gave the stored line to both versions: the old one stops, the new one does not, and the new one still finds a process of the run in five other forms.

Earlier rounds: C1's 11, 5 and 3 findings and C2's 9 are closed in the code or by words, each with its test; the blocking ones were C1-1 (the options page showed the extension's version), C1R2-1 (the run-end check missed process handles) and C2R3-1 (an entry's fields stayed in the page after its frame went).

## Open and carried

- The real clipboard write by a trusted click: no test reaches a clipboard (rule 10). It waits for a run in a window the owner allows.
- The suites against Larsal.app: F-887, with F-460 and F-312 (LD-626, LD-833). They run against the test Larsal, which answers with the same VaultSide code (LD-609).
- `password.generate` answers error 12 (Low): E7-S7h. `code.get` over a live entry with a code: E7-S7g's demo data.
- Fill, Fill code and Fill sign-in do nothing yet: E7-S7g; Fill on page: E7-S7h.
- F-538: the three checks of the not-reachable frame are not read out as passed or failed. The card gets the words with this landing; the next popup story builds them (E7-S7h).
- F-539's last part, an F sender from its real frame page: E7-S7g. F-1158 to F-1160, test gaps of the Safari suite: E7-S7g, the next story that edits those files (this story's base was older than the rows).
- extension/test/driver.py's change goes to Main with this story: a process handle always names its PID, a number under a key only when the key says pid or process. Its one known miss, `client: 4242`, is an Info row. In the same landing it closes E20-S4's C1-12.

## What the guarded run does not cover, and what proves it instead

- The extension's browser suites and pure_test.js (F-482): Verify's own runs, above.
- Parity in Chrome and WKWebView: PopupParity and SafariParity in those runs.
- The clipboard: the recorder in test_d and test_13, the driver's sandbox that refuses the pasteboard services, and reading the one line that writes.
- Larsal.app's side of the same requests: larsal-ffi's and larsal-browser's Rust tests in part 2 (`ld609_the_apps_bridge_answers_over_the_shared_session` among them).

## Limits of this signature

1. **No real clipboard write.** The tests' own copy of the package puts a recorder in place of the one line that writes. What a trusted click does with the system's clipboard is proven by reading and by the platform's rule, not by a run.
2. **The test Larsal, not Larsal.app** (F-887). Both answer with the same `VaultSide` code (LD-609); Larsal.app's window, notices and seam are not in these suites.
3. **The generator and the codes over fed replies only.** Larsal answers `password.generate` with error 12 until E7-S7h, and no demo entry has a code until E7-S7g.
4. **One run of each suite** by Verify, on the final text, and seven mutants, not the builder's whole list.
5. **WKWebView is not Safari.** No Safari ran, the ring is read through a class copy, and WebKit's accessibility tree is not read. E7-S7e's limits on the Safari package stand, its Medium row F-1156 among them.
6. **The run of record's own limits**: yanked status not proven for 22 crates, and advisories no newer than 2026-10-30.
7. **The card words** are proposed with this signature and written by the lead; until then INT-11.22, .24, .28, .30 and .42 lag the code.

## Evidence

| What | SHA-256 |
|---|---|
| Round 4: fix.patch, source-seal.json, CANDIDATE-NOTES.md, note.txt | `687b9fa293266ca1d1aa233b84f2c092a3f9a83de486fbba7f22382424058c3a`, `4374b3958e9b86874e1075a2977cf113a07a74b02a641042fe1a375868dc52f0`, `bcc32eeb8171bd34783afe12abe5a954e15e98a47a105712f1c6e30ee13f50b1`, `07e10ee028aa15ae7965e4e7c916f1306fcf24b724c0c5bbf5280a9e2d4e984d` |
| proposed-LD.md, proposed-cards.md, proposed-findings.md | `8cdc338bfaba866a3d70439442aab7ec712b7588c2a6db9b0f298d06a716637e`, `6791af160fca16c118ed3134c7fbdc8ef00dc892ad138756755eebb6fcfae4fc`, `981bac3fdf8e499d4133d39a633c97a94b901a23eedac32f160dc1467ab0a819` |
| The Checkers' results c1.json, c2.json (results-r1213) | `13edc5104854968d912d28e463b8f2ac4ee51f1101d4c780bb5a6a1c54eb353e`, `676afdd677501d357818e45e6fc6e9e08ca9961dee6121223bf24323f3fbe190` |
| run-facts.txt, the lead's note.txt, lead-rows.md | `2d2b8bbffbfeebfb7b7321f2efc712ad990d8e6dc8d453ed61c689ae7149b560`, `5adee1ec823cc9cf053fbd7a8bced85bfe7b7bcacd87ca8285253c91ebc0ca4f`, `49d134281c948b95f5e055b8eda599772e2f1d057c9ee2647317e8afd63a4934` |
| Part 2's and part 3's test-names.json; waivers-m44.json (no row) | `8a5069a6e7d99b0defdbdfbfa36808da172aa0c41cf34067f0274c0629a5b4ae`, `291f729ca4bf0d677dd2d19d1809db12ab761a50e3d7028a5e1c4f53407ab94a`, `ae852932092f60af427069d69e85444bf0578571a735fb30f298f6876036e4f1` |
| Verify: seals.txt, pick-proof.txt, tables.txt, run-of-record.txt, tool-r5-caps.txt, sinks.txt | `11d6daf541cbbd8b52eb44a5fba75642c30fbb0bf4aa87fe14863027c82f06e5`, `9eaa758e342f491837b54d8c00b90a74eadaa0d9f62486d13979bc0fc95e9b7a`, `d77656557b56e1c727d32a3a9e8714de2a70416301693f83b2beb2827f5cf57f`, `10950713c82454a6ffb33f820e4d0159cbf6a1222ed9fc92d41d821213aa436f`, `1297345b6d1dd7022ed154b8aef54fc18e6892d4d31016cfe9743ed29025926d`, `f72cd7f62a88ebfeaf932e45869a9ae3ef2fc094c0f0118562c7da744f7c29b0` |
| Verify: pure.log, test_channel_vectors.log, test_popup.log, test_extension.log, test_driver.log, test_safari.log | `ad31ea3359ae17d66f8b55ad9205a9247005506745d5f2793a129f746f8be832`, `ac17ae19fc634ec3ddc2786388e7d01ada8350db295cf312a6442d3b79c5050c`, `45ffb0ab031932eb698f43617f75a81a3f2227595b98481d52ba9ffdad58ba6f`, `f49bb16d58f37c7088baf26f1acecaa8db105f683b23043337181618100d5712`, `b600837cc8ffe9d319debd74cb284035c11c1581c40cf31df1e6f67108f38218`, `4217a4fc89350010ab12e24c600505b7473cd216fcb14a7b9ac2aac967606047` |
| Verify: both PARITY.md (Chrome, WKWebView), the mutants' log, the probes' log, the replay of E20-S4's C1-12 | `da407e151b17036b9ff3391dbfd8e9e56147250d132f129074f8e612774eb27f`, `b8893aa75e9645651454f1186e484d6fda460740a23b4a9092d3082c10ab99e5`, `0117e08b15a3b206a64ca6e89a998c5781b6461e2ebde05750b2e65f91bc1709`, `c22fc1a6ad05de2598915573b9c8195ac2390f180d642134845b0140891099d3`, `086382ce1a756b179fc48c9317306486fb90b65e0a03d0cc60b520ccb777733c` |
| Every other file of Verify's proof and its scripts | hashed in its seal; copies in larsal-checkpoints/resume-2026-11-06/builds/e7s7f-verify/ |

## Report end

- Story: E7-S7f.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E7-S7f-popup-and-options-screens.md`.
- Proof: commit `da11136dab91cf8697adb44dc1b0adb509799a9a` in `1bf671722b6c19b98e5fc1418fbf78e4973fe5f5`; the run of record /private/tmp/larsal-gc-1bf6717-tFSA, /private/tmp/larsal-gc-1bf6717-VVz1 and /private/tmp/larsal-gc-1bf6717-svjl, each Overall PASS; the extension's suites on that commit, 270 tests and pure_test.js's 34 checks, all passed.
- Open: two Low rows to E7-S7g (a late reply after the lock, a long host), one Low row to E7-S7h (`password.generate`), F-538 and F-539's last part, F-887, the real clipboard write, and the Info rows.
- Next step: the lead puts this page at `security/parity/E7-S7f-popup-and-options-screens.md` and, in one docs commit, sets E7-S7f's status line, writes the INT-11 words, adds the LD and findings rows, and runs the name guard.
