# E20-S6 Option A frames for the web vault: Verify sign-off

Story: E20-S6 (plan/epics.md), with the lead's rulings (1) to (6). Cards: WEB-01 (WEB-01.6 to WEB-01.15, WEB-01.17, WEB-01.19, WEB-01.20, WEB-01.22, WEB-01.23), WEB-02 (WEB-02.3, WEB-02.12), WEB-03 (WEB-03.1, WEB-03.3, WEB-03.6, WEB-03.9 to WEB-03.14, WEB-03.16), SYN-04 (SYN-04.8, SYN-04.12, SYN-04.14), SYN-05 (SYN-05.4, SYN-05.5), SYN-06 (SYN-06.7, SYN-06.11, SYN-06.15, SYN-06.18), FEA-01 (FEA-01.28, FEA-01.31, FEA-01.32), FEA-04 (FEA-04.10, FEA-04.14, FEA-04.15). Design: section `e20-s6` of design/option-a/proposals.html and its two PNGs. Design Checker: Checker 1, the only one, one round.
Date: 2026-12-14.
Role: Verify, two agents one after the other. The first (2026-12-13) proved the landing is the patch Checker 1 approved, checked every word and message id of the frames with a tool of its own and again with Checker 1's, rendered the landed section itself and compared it with both PNGs pixel by pixel, looked at every frame in light and dark, and judged the lead's fix, the Checker's notes and the designer's eight card items. It held its signature for the run of record. The last (2026-12-14) read that run, put its facts into this page and signed. Neither changed a project file. Their logs were made under /private/tmp, which does not last; copies are kept where the Evidence table says, and this page holds what must survive.

**Result: signed with limits.** Commit `cddc66d9afce28205f0696b94bd3128f45709754`, the candidate-m43 top on Main 541f33b0cdc87ca06e2f4c007270f778cad239bd. The section adds 34 frames, each light and dark: all 21 states of WEB-01.23 with their 113 message ids, and the Mac's side of adding a browser. Word check: 676 texts and 48 text attributes in each theme, 0 faults. Verify's own render equals both PNGs in every pixel. The locked files are byte-equal to Main, and the board's 22 earlier sections draw the same 214 frames. The guarded run of record, three parts of this commit, reads Overall PASS in each part. Open: two nits (E20-S8a, E20-S8b), one Low row (a promise sentence without the word "zero-knowledge") and three Info rows. The owner's one-pass review is asked for and blocks nothing (LD-268). Nothing Critical or High is open.

m43's first run of record, on 4c76829, failed on this story's own text: three of its lines hold a promise word, and E13-S8's table did not name them. The lead's fix, part of this commit, names them, and the same test passes in this commit's run.

## The whole difference

| Item | Result |
|---|---|
| Base | Main 541f33b0cdc87ca06e2f4c007270f778cad239bd (after m42's records). The round's base was 706d0c106503f0791503117ec4bc2b64458ef244, candidate-m41's top; nothing under design/ changed between the two |
| The m43 commits | four, in this order, each with the owner's identity alone and no trailer: `817a696b331e79c299d8507a3f8e6ed265ca5d62` (tool round 4's pick, 8 paths under scripts/guarded; judged by its own Verify agent), `1da34676fe979d678a9d9a5210d38389ae63cb91` (E20-S6's pick, 3 paths), `fc74951cec35b9b509a5bc04d390956f3b02e925` (the lead's fix, 1 path), `cddc66d9afce28205f0696b94bd3128f45709754` (the guarded tables, 1 path; tree `4b71ef0454d53bdcd39af02327d0b56e6e615cc1`) |
| The reviewed patch | fix.patch, 17,646,783 bytes, SHA-256 `d51e84899c9f3327d7d482d4da901e8376806e2d7a30ab4f40541c7b264e5cb6`; designer head a20b792f9d813ca20e2b43b63d573b3ccc16ff03; Checker 1 APPROVE_EXACT_CANDIDATE; both seals equal in their two places |
| Patch on its base | applied to 706d0c1 in a private index: tree `2d410321f96a58de885227ce20cefa82c1e90467`, the approved tree |
| Pick equals the patch | the same `git patch-id --stable` (38dcdb299156690b32b97358a3160224742cfd3f), and the three files have the approved blobs at 1da3467 and at cddc66d: proposals.html `3a59572d52d1cc99f884a3fbc58fed3f9ad9f9da`, light `7a79165971f892bbd4e237a9817324fc7263055d`, dark `4f9044973c0d94091c1a25e650c126f23ab63022`, all mode 100644 |
| Paths of the pick | design/option-a/proposals.html (+386 −0), design/option-a/proposals/e20-s6-light.png and e20-s6-dark.png (new). No code, card, plan or board file (ruling (6)) |
| The section | one hunk, `@@ -1192,0 +1193,386 @@`, right after E7-S5's end line. Without lines 1193 to 1578 the file is Main's byte for byte |
| The other sections | the whole board script run by macOS's own `jsc` at Main and with the new section: 22 sections with 214 frames draw the same HTML, in a first and in a second pass, and no assert fails. Checker 1 had not looked at them |
| The locked files (LD-268) | mockup.html, app.css, mockup.js, manifest.json and BUILD-AND-VERIFY.md have Main's blobs; of design/'s 579 files at Main only proposals.html changed, and only the two PNGs are new |
| The lead's fix | fc74951 adds three rows to crates/larsal-ffi/src/e13s8/promise.tsv (+3 −0) and nothing else; it equals the lead's patch file (SHA-256 `d589d9ce21a76c23291a4cb68d85f6574b3908332ab96ec4c8c8ee875f2d845e`). Judged below |
| Tables | cddc66d changes pins.json alone: `reviewed_commit` (now fc74951), one new review text, and 31 pins in 31 rows. All 31 name crates/larsal-ffi, the only pinned path that changed, and go from its tree at Main (5ea3a2d4b76ac952bff6833d5ec675da22a5154e) to its tree here (d3ae419135892e10a5a039948a9002c4425ca174); beside the pin only the row's `review` label moved, m41 to m43. All 187 pins match this commit's tree, in the same 69 rows. routes.json, needs.json and native-expected.txt (633 19) are byte-equal to Main; programs.json's one new row (larsal-crypto's file_pq_wipe, base profile, no class) came in tool round 4's reviewed pick. No grant is added or widened for E20-S6, and no row names design/ |
| Where Verify checked | the render, the word check and the look were made on the first candidate, 4c76829. Between it and cddc66d only promise.tsv and pins.json differ: design/ (tree fc5e88b6d425ac806885417ff1f3cbef7314d78d), spec/ (cbdba28353200a1c96bbb2e1051529c3d4b2df3a) and extension/ (b03846d79cd6405c0f6e2ff0f8ca8fe2a2e83287) are the same trees, so each result holds here |

## The run of record: cddc66d in three parts

Started by the lead; Verify read the results and reran nothing.

| Item | Part 1, static | Part 2, rust | Part 3, native, docs and fuzz |
|---|---|---|---|
| Root | /private/tmp/larsal-gc-cddc66d-hwfx | /private/tmp/larsal-gc-cddc66d-KIBp | /private/tmp/larsal-gc-cddc66d-kcqp |
| Overall | **PASS** | **PASS** | **PASS** |
| Time of the owner's 60-minute cap | 1,182.6 s | 2,232.7 s | 1,377.6 s, beside 90.0 s of hold wait that do not count |
| Steps | static exit 0, 1,175.8 s | rust exit 0, 2,209.4 s | native exit 0, 792.6 s; docs exit 0, 211.9 s; fuzz exit 0, 454.7 s |
| Counts | 19 of 19 steps, names: PASS (12716 files scanned, 19 vault files name-only); unsafe count 789 in 22 crates; advisories ok, bans ok, licenses ok, sources ok | 6,416 passed, 0 failed, 174 ignored, 207 of 207 programs | 0 failed. Swift 633 and APP-09 19 passed, the numbers of native-expected.txt; docs 26 passed; fuzz: all 43 routes of routes.json exit 0 |
| Names against m42's run of record | 0 compared: the static part holds no test | 6,590 compared, 0 lost, 0 newly ignored | 678 compared, 0 lost, 0 newly ignored |
| Own crash reports, not on purpose | none. Two new reports name `node`, which nothing in scripts/ starts | none. Two of its own are on purpose (`guard_child` and `prompt_child` of larsal-platform); four name `node` | none, and no new report at all |
| This story's tests | the name guard: PASS, in the counts above | `e13s8_c1_09_r9_promise_places_match_the_table`: ok | `BrowserRequestTests/unlockFrame()`: ok |

Commit, tree, own steps only, the 23 tool files against the commit, the ties by SHA-256, custody and grants: PASS, 103 checks, 0 bad. The three parts together hold the baseline's 7,268 test names: 0 lost, 0 newly ignored, 0 new. Power: mains from 23:50:48, three minutes before part 1 began, with the battery at 12 %; the run left it once, for 41 s of part 2 (00:23:39 to 00:24:20), on battery at 32 %.

## The first run failed on this story

E13-S8 keeps a table, promise.tsv, of every line in Larsal's own texts that holds a promise word (LD-1126). Its test reads README.md, ABOUT.md, the website, the Option A board, the Mac app's Swift and the extension: 172 files. The new section has three such lines. The round changed no code, so the designer, Checker 1 and the lead's checks did not run that test, and Verify had not yet looked for readers of the board. Part 2 of 4c76829 found it: 6,415 passed, 1 failed, 0 names lost; part 1 had passed.

| Line | Words | Message id | The lead's row | Verify |
|---|---|---|---|---|
| 1219 | "so it cannot open your vaults" | `MSG-WEB-ADD-UNFINISHED` | not the promise | Right: the sentence is about a browser whose adding did not finish |
| 1263 | "Larsal can't read this as a Recovery Kit" | `MSG-WEB-KIT-UNREADABLE` | not the promise | Right: it is about a typed kit the page cannot read |
| 1301 | "We can't see your passwords, files or keys. Only you hold them." | `MSG-WEB-SERVED-CODE` | the promise, without the word "zero-knowledge"; "end-to-end" is not its claim | Right: these are LD-340 (5)'s two sentences, with the web vault's limit in the same message (WEB-02.12). LD-1126 and LD-1134 make such a line a Low findings row; Verify proposes it |

Verify's own scan read each commit's 172 files with the test's 16 phrases: 18 lines and 18 rows at Main; 21 lines and 18 rows at 4c76829, with exactly these three missing; 21 and 21 at cddc66d, with the right word columns. The lead's meaning check agrees, and the test itself passes in part 2 of this commit's run. No other line of the section states the promise.

## The frames and the card rules each shows

Every caption names its rules. Verify read each caption beside the rules it names: 42 rules, each defined in spec/, and no caption says more than its rule. Sizes are the drawn windows; a frame grows where its page is longer.

| # | Frame `e20-s6-…` | Window (CSS px) | What it shows | Card rules its caption names | Message ids drawn |
|---|---|---|---|---|---|
| 1 | `loading` | 1396 × 396 | the page before its script runs: opening, after 15 s, and with scripts off | WEB-01.6, WEB-01.23, WEB-01.19 | 3 |
| 2 | `wasm-off` | 690 × 620 | WebAssembly turned off | WEB-01.6, LD-274 (1) | 1 |
| 3 | `code-failed` | 690 × 620 | `vault.wasm` did not load or did not match | WEB-01.6 | 1 |
| 4 | `signin` | 690 × 620 | sign-in, the served-code notice in full under the button, the known limits closed | WEB-01.23, WEB-03.6, WEB-03.9, WEB-02.12, WEB-01.22, B22 (1) | 5 |
| 5 | `signin-narrow` | 360 × 740 | the same, 360 px wide | WEB-02.12 | 5 |
| 6 | `signin-limits` | 690 × 1080 | the six known limits open | WEB-01.22 | 11 |
| 7 | `signin-locked` | 690 × 756 | after the Lock button, with the clipboard not cleared | WEB-01.17, WEB-01.14 | 8 |
| 8 | `signin-wait` | 690 × 620 | waiting for the passkey | WEB-01.23, WEB-03.6 | 1 |
| 9 | `add-choose` | 690 × 620 | add this browser: with a code from the Mac or with the Recovery Kit | WEB-03.9, WEB-01.23, WEB-03.10, WEB-03.11, WEB-03.16 | 5 |
| 10 | `messages-signin` | 1232 × 936 | sheet: the sign-in's other messages | WEB-01.23, WEB-01.17, WEB-03.14, WEB-03.12, WEB-03.16 | 19 |
| 11 | `mac-devices` | 900 × 812 (dark 900 × 816) | the Mac's device list: a browser that passed SYN-04.14's check, one that failed, and Add a Browser… | SYN-04.12, SYN-04.14, SYN-06.15, SYN-04.8, SYN-06.18 | 2 |
| 12 | `mac-add-browser` | 460 × 290 | the Mac's Add a Browser sheet with its code | SYN-06.15, WEB-03.10, SYN-06.11, WEB-02.3 | 1 |
| 13 | `add-code` | 690 × 620 | typing the Mac's code | WEB-03.10, WEB-01.23, WEB-01.20 | 5 |
| 14 | `add-passkey` | 690 × 620 | making the passkey | WEB-03.10, WEB-03.1, WEB-03.3 | 4 |
| 15 | `add-compare-wait` | 690 × 620 | waiting for the Mac's keys | WEB-03.10 | 2 |
| 16 | `add-compare` | 690 × 620 | the six digits, Codes differ and Codes match | WEB-03.10, SYN-05.4, SYN-05.5 | 3 |
| 17 | `mac-compare` | 460 × 226 | the Mac's compare, the same digits | SYN-05.5, SYN-06.15, SYN-05 T07 | 1 |
| 18 | `add-wait-mac` | 690 × 620 | waiting for Codes match on the Mac | WEB-03.10 | 2 |
| 19 | `add-failed` | 690 × 620 | the check did not work | WEB-03.10, WEB-03.16 | 2 |
| 20 | `mac-messages` | 460 × 350 | the Mac's two results | SYN-06.15, SYN-05.5, SYN-05 T11 | 2 |
| 21 | `add-finish` | 690 × 620 | one more sign-in with the new passkey | WEB-03.10, WEB-03.11, WEB-03.13 | 3 |
| 22 | `add-kit` | 690 × 629 | typing the Recovery Kit | WEB-03.11, WEB-01.23, SYN-06.7, WEB-01.14 | 5 |
| 23 | `add-kit-password` | 690 × 620 | the account password on the kit path | WEB-03.11, WEB-01.7 | 4 |
| 24 | `known-choose` | 690 × 620 | a later visit with no key kept | WEB-03.12, WEB-01.23 | 5 |
| 25 | `account-unlock` | 690 × 620 | account unlock | WEB-01.7, WEB-03.10, WEB-03.12, WEB-01.20 | 4 |
| 26 | `vaults` | 690 × 620 | the vault list | WEB-01.8, WEB-01.23, LD-340 | 3 |
| 27 | `vault-unlock` | 690 × 620 | vault unlock | WEB-01.9, WEB-01.23 | 5 |
| 28 | `vault-too-costly` | 690 × 620 | a vault over the Argon2 ceiling | WEB-01.10, LD-864 | 6 |
| 29 | `messages-add` | 1232 × 918 | sheet: the add states' other messages | WEB-01.23, WEB-03.14, WEB-03.16 | 18 |
| 30 | `messages-vault` | 1232 × 834 | sheet: the account and vault states' other messages | WEB-01.23, WEB-01.7 to WEB-01.10, WEB-03.13, WEB-03.14 | 14 |
| 31 | `browse` | 1320 × 820 | groups, entry list and entry | WEB-01.11, WEB-01.15, WEB-01.23, FEA-04.14, FEA-04.15 | 19 |
| 32 | `entry-shown` | 1320 × 820 | a password shown and a user name copied | WEB-01.13, WEB-01.14 | 19 |
| 33 | `browse-clear-failed` | 1320 × 820 | the Expired view, with the clipboard not cleared | WEB-01.12, WEB-01.14, FEA-01.28 | 16 |
| 34 | `messages-browse` | 1232 × 434 | sheet: browse's and entry's other messages | WEB-01.23, WEB-01.12, FEA-01.31, FEA-01.32, WEB-01.14, FEA-04.10, WEB-01.15, FEA-04.15 | 9 |

Where Verify looked: every frame in both themes, in its own 1500 px wide render. The served-code notice shows whole under the sign-in button with no scroll, at 690 and at 360 px (in the narrow frame the page's content is as high as its window). Codes differ and Codes match have the same weight, on the web and on the Mac. The address is always `https://site-a.test` and the tab title `Larsal`, with no extension or profile button. No text is cut. Two boxes scroll, as the Mac's do: the entry list, and the entry beside it by 19 px. The section writes no colour of its own (only app.css variables), and its 51 different icons are all in the vendored fonts.

## The words and the message ids

| Check | Light | Dark |
|---|---|---|
| Frames read | 34 | 34 |
| Texts and text attributes read | 676 and 48 | 676 and 48 |
| Words that differ from their id's card row | 0 | 0 |
| Ids not allowed in their state | 0 | 0 |
| Texts with no id and no known source | 0 | 0 |
| States of WEB-01.23 drawn | 21 of 21 | 21 of 21 |
| Message ids of its table drawn | 113 of 113 | 113 of 113 |
| The Mac's ids drawn | 6 of 6 | 6 of 6 |

Three readings agree. Verify's own tool read the section without a browser (the board script in `jsc`) and then both rendered pages; its three lists are the same byte for byte. Checker 1's tool, on Verify's render, gives 0 faults and 0 gaps in both themes. The section's words table E20W has 119 entries, each equal to its card row.

The six Mac ids: `MSG-ACCOUNT-ADD-BROWSER`, `MSG-ACCOUNT-BROWSER-ADDED`, `MSG-ACCOUNT-BROWSER-UNSIGNED`, `MSG-ACCOUNT-KIND-BROWSER`, `MSG-CODE-COMPARE` and `MSG-CODE-FAILED-BROWSER`.

The texts with no id are of these kinds only: the demo vault's own text (196), the board's labels (124), the plain browser's address (56), the tab title of WEB-01.19 (28), E16-S8's words that wait for W-21's review (17, of which 15 are different), demo server data (16), the locked settings window's words (9), sheet names that repeat the message drawn in them (4), codes (3), typed demo passwords (3) and the two "Add a Browser" texts, which the section's own table marks as a finding (2).

## WEB-01.23's states

| State | Ids it shows, drawn | Ids it can also show, drawn | Frames |
|---|---|---|---|
| `loading` | 3 of 3 | none | loading |
| `wasm-off` | 1 of 1 | none | wasm-off |
| `code-failed` | 1 of 1 | none | code-failed |
| `signin` | 5 of 5 | 28 of 28 | signin, signin-narrow, signin-limits, signin-locked, messages-signin |
| `signin-wait` | 1 of 1 | none | signin-wait |
| `add-choose` | 5 of 5 | 10 of 10 | add-choose, messages-add |
| `add-code` | 5 of 5 | 1 of 1 | add-code, messages-add |
| `add-passkey` | 4 of 4 | 5 of 5 | add-passkey, messages-add |
| `add-compare-wait` | 2 of 2 | 1 of 1 | add-compare-wait, messages-add |
| `add-compare` | 3 of 3 | none | add-compare |
| `add-wait-mac` | 2 of 2 | 1 of 1 | add-wait-mac, messages-add |
| `add-failed` | 2 of 2 | none | add-failed |
| `add-finish` | 3 of 3 | 4 of 4 | add-finish, messages-add |
| `add-kit` | 5 of 5 | 1 of 1 | add-kit, messages-add |
| `add-kit-password` | 4 of 4 | 3 of 3 | add-kit-password, messages-add |
| `known-choose` | 5 of 5 | 1 of 1 | known-choose, messages-add |
| `account-unlock` | 4 of 4 | 5 of 5 | account-unlock, messages-vault |
| `vaults` | 3 of 3 | 5 of 5 | vaults, messages-vault |
| `vault-unlock` | 5 of 5 | 8 of 8 | vault-unlock, vault-too-costly, messages-vault |
| `browse` | 6 of 6 | 9 of 9 | browse, entry-shown, browse-clear-failed, messages-browse |
| `entry` | 15 of 15 | none | browse, entry-shown, browse-clear-failed, messages-browse |

Each state's ids add up to 166 (84 that a state shows and 82 that it can also show), 113 of them different.

## The PNGs and how they were made

| File | Size | Bytes | SHA-256 | Verify's render |
|---|---|---|---|---|
| e20-s6-light.png | 3000 × 35562 | 7,765,845 | `c9fd9845f8a548c8ff5ad2e44c2de789d5a08161e12900fff71fd7b5371163d9` | 0 of 106,686,000 pixels differ |
| e20-s6-dark.png | 3000 × 35570 | 6,772,850 | `1c95792d177ddbd0e21e83cb3dd660d3a1fd7e72a27b651efbdf7d8540e079f3` | 0 of 106,710,000 pixels differ |

- The designer made them only through extension/test/driver.py and its pinned Chromium (revision 1742560), headless, in slices of at most 8,000 device px, because a taller capture came back wrong.
- Verify rendered the landed section the same way, from its own clone: one browser start, 2026-12-13 22:09:21 to 22:10:03 +0100, on battery (76 %, powermode 2). The browser's MANIFEST.json has the SHA-256 that driver.py pins.
- The page wrote nothing to the console. Its references are all relative paths in the repository. The driver's run-end check passed, its window guard saw no window of the run, and the run's two temporary folders are gone.
- Both PNGs hold pixels only (no text or time chunk), with no bad checksum.
- The dark one is 8 px taller: the Mac's settings window grows with its page, which is 4 CSS px higher in dark.

## The story's checks

| # | Check (plan/epics.md, E20-S6, and the rulings) | Proof | Result |
|---|---|---|---|
| 1 | Each frame exists in light and dark | 34 figures in each rendered theme, with the same ids in the same order; both PNGs equal that render | Verified |
| 2 | Each frame names the card rules it shows | the captions, 42 rules, each defined in spec/ and read beside the caption | Verified |
| 3 | Its words use the cards' message ids | the word check: 0 faults in each theme | Verified |
| 4 | Every state of WEB-01.23 with its message ids, and the Mac's Add a Browser sheet and browser item | 21 of 21, 113 of 113, 6 of 6 | Verified |
| 5 | The owner's one-pass review is asked for and never blocks the build | the W row proposed with this signature; the lead parks it for the final report | Verified: asked for, not yet given |
| 6 | The name guard passes | part 1's static step, "names: PASS (12716 files scanned, 19 vault files name-only)"; the lead's own check of this commit says the same | Verified |
| 7 | The locked files stay unchanged (LD-268) | the blobs above | Verified |
| 8 | Nothing else changes (ruling (6)) | the pick's 3 paths; the other sections draw the same | Verified |

## What the guarded run reads of this story, and what it does not

Verify searched the whole tree for code that reads design/option-a.

| Reader | What it reads | In the guarded run |
|---|---|---|
| scripts/check-names.sh | every file's text, the board too | part 1: PASS |
| `e13s8_c1_09_r9_promise_places_match_the_table` (larsal-ffi, sync lane), with its table promise.tsv | every line of proposals.html, mockup.html and mockup.js | part 2: ok |
| `BrowserRequestTests/unlockFrame()` (macos/LarsalTests) | proposals.html: section e7-s4 between its two marks, and 13 words anywhere in the board | part 3: ok |
| test_popup.py and test_safari.py of extension/test | the locked mockup.html and its parts, rendered for parity; not proposals.html | no (F-482) |

No other test or table reads it. scripts/make-option-a-assets.py and the parity tools in design/ are run by hand and read the locked files, not proposals.html.

| Not in the run | Proved by |
|---|---|
| No step renders a frame or opens a PNG | Verify's render above: both PNGs equal the section, pixel by pixel |
| No step checks the frames' words or ids against the cards | the word check above, with two tools that share no code |
| The name guard reads text, not pictures | the PNGs are exactly what the guarded text draws, and they hold no other data |
| No step looks at the board's other sections, apart from e7-s4 | 214 frames compared with Main's |

## The owner's one-pass review

Asked for in a new W row, written as E16-S8's W-21 and parked for the lead's final report. It covers the 34 frames, the look and the wording. It never blocks E20-S7, E20-S8a or E20-S8b (LD-268). Fifteen of the Mac frame's texts are E16-S8's and wait for the same owner in W-21.

## Checker notes, judged

| Note | Real? | Where it goes |
|---|---|---|
| C1-01 (nit): the vault-unlock frame is titled "Unlock Vault 3e9e 316b", but the vault list shows that vault by its name, "Personal" (proposals.html lines 1518 and 1363) | Real. Each frame follows its own rule (WEB-01.8, WEB-01.9); read in order they name two different vaults | Findings row, open: E20-S8a, which builds the vault unlock and compares it with this frame. The lead named the same story. The title takes 7e69 8c5e |
| C1-02 (nit): the empty-copy example says "Notes is empty. Nothing to copy.", but no frame gives Notes a Copy button (line 1573) | Real. Notes gets Copy only in a vault that protects Notes (WEB-01.5) | Findings row, open: E20-S8b, which builds Copy. The lead named the same story. Password is the better example: it is masked, so the user cannot see that it is empty |
| C1-03 (note): the Mac's device frame keeps 15 texts of E16-S8 with no message id | True, and no fault: they are W-21's words, not new copy | No row of its own. W-21's review; card item 8 for two of them |
| C1-04 (note): the designer's four table rows and card items 1 to 8 are confirmed | True. Verify found every quote of the current cards word for word in this commit, and item 8's two lines in E16-S8's section | Closed by the card items below |

## The designer's card items, judged

| Item | Verdict | Screen's story |
|---|---|---|
| 1. The Mac's Add a Browser row has no message id (SYN-06.15) | Adopted: `MSG-ACCOUNT-ADD-BROWSER-ROW` | E20-S7 |
| 2. The device list's heading names only Macs (SYN-04.14) | Adopted: `MSG-ACCOUNT-DEVICES-TITLE`, "Devices of your account" | E20-S7 |
| 3. The full stop after the code is not drawn (SYN-06) | Adopted, for both sheets that show a code | E17-S4 and E20-S7 |
| 4. Where a browser item shows its kind and its warning (SYN-04.14) | Adopted | E20-S7 |
| 5. The code's seconds left have no words on the web (WEB-01.15) | Adopted: `MSG-WEB-CODE-SECONDS`, "New code in <seconds> s", the words the Mac already shows | E20-S8b |
| 6. WEB-01.23 forbids FEA-04.10's state texts, which WEB-01.15 shows | Adopted | E20-S8b |
| 7. The list's code mark has no name (WEB-01.11) | Adopted: `MSG-WEB-FIELD-CODE` | E20-S8b |
| 8. Two of W-21's lines name only Macs | Left open, with the proposed words: it is W-21's copy, not a card row | W-21's review, then E20-S7 |

The exact edits are in Verify's proposed rows: 14 edits in SYN-06, SYN-04 and WEB-01. Each anchor stands once in its file in this commit, and all were applied to copies. Verify added three things the items need: the line under SYN-06's table counted "these four" rows, `<seconds>` had no definition, and T23 now says what WEB-01.23 says. WEB-01.23's table then names 114 ids.

## Open and carried rows

| Row | Severity | Safe to leave open? |
|---|---|---|
| `MSG-WEB-SERVED-CODE` states the promise without the word "zero-knowledge" (line 1301) | Low | Yes: the sentences are LD-340 (5)'s and the web vault's limit stands beside them. Ten like it are open (F-1083 to F-1088, F-1093 to F-1096) |
| C1-01: the vault-unlock frame's id | Info (nit) | Yes: ids and words are right; only the sequence can mislead |
| C1-02: the empty-copy example's field | Info (nit) | Yes: the message is right; only its example field is not |
| Once the card edits are written, four places of the frames lag the cards: no heading over the device list, no "New code in … s" under the code's bar, no name on the code mark, and the Add a Browser row still marked as a finding | Info | Yes: the cards' words win, and until the frames are drawn again a parity report lists the four as known differences. One edit and one render can close them together with both nits; that edit also moves the three promise.tsv rows with their lines |
| Card item 8: W-21's two lines | Info | Yes: no browser is in that list before E20-S7 |
| No rule says what Not Now does for a browser the account did not approve (SYN-04.14). In the frame that item has no other Remove, so a warning that never came back would hide the one way to remove it | Info | Yes: the Mac shows no browser before E20-S7 |
| The owner's one-pass review of the 34 frames | none | Yes (LD-268) |

None blocks this story. Nothing Critical or High is open.

## Limits of this signature

1. **Pictures, not the product.** What the captions say about timers, keys, locks and clears is the cards' rule. E20-S7, E20-S8a and E20-S8b prove it, with parity reports against these frames.
2. **One engine.** The render is the pinned Chromium's. Nothing here ran in Safari or WebKit.
3. **Taste is the owner's.** Verify proved that the words are the cards' words, not that they are the best words. No tool measured contrast.
4. **The browser driver compiles its own small window guard** (Swift) at each start and makes two folders under /tmp. That is part of the only allowed way to render; Verify compiled nothing else, and both folders are gone.
5. **The run of record renders nothing.** It proves the name guard, the promise table and section e7-s4 for this story, and the health of the whole tree.
6. **The run's own limits:** its audit is offline, so the yanked status of 22 crates is not proven and no advisory after 2026-10-30 is seen. For 41 s of part 2 it ran on battery at 32 %, below the owner's 40 % rule; that can slow a run, not change what it proves.

## Evidence

| What | SHA-256 |
|---|---|
| fix.patch, e20s6-r1.bundle, source-seal.json | `d51e84899c9f3327d7d482d4da901e8376806e2d7a30ab4f40541c7b264e5cb6`, `527fb09fbea61c9b6de649fa999dbada5d15c6ee65cd2bd4a9ed7c8b52405a91`, `a2562ce21b3669ed1733efd3cf9a4c8d2ca7f3e4e3dbeac5ae23d07a9fa65d83` |
| proposed-cards.md, proposed-LD.md | `525225fb0787e99af2c34b92443d1226af86969f95551acfd0b117bc428b9783`, `b480358deb7b91d7910bbf6c068bd7ba2e817e379c2cc45bbff4bcc393db5ddc` |
| Checker 1: FINAL-SEAL.json, c1-report.md, c1.json | `868d5c9cafe6d2fd0006ef6fc4df518c557e9921b9a2cf740e692ba110973326`, `3563e9a81b42bd288ecea3e0207e7af0abb5f5478a540371159bde0b48606213`, `0d026fda116046e675b08aa99874477d84c146be3284098a13c3c91d8aee34e2` |
| proposals.html at Main and here | `c252d22d1e585564b1357464ecc2774e959948a41c6aab9f69bca063ac00dafb`, `4afcfe25ed14392362de4ef48e090dc6b4bac0532c318617835528f681ba6d09` |
| The locked mockup.html, app.css, mockup.js, manifest.json | `37a71a0499d1c4b82960e4f7881fd9c543ce8eea7dea86845ce48e5a4baa50af`, `58cd1baacfe6f48f9b6b9ccd7fd7f533018105b1fc325faed5fc70abe4342d92`, `8750ac8f763f6a6889bd843f77794ca0bcfdf3bba37568a7aac5eaf414fce45d`, `529dd50f5d1a0874316db47eba2cc8c01f06fd34bc76c0103671db8108365915` |
| The pinned Chromium's MANIFEST.json | `d0dd177890e3b32a3af0e0de5a029ec5b5d2eea0179aef23e75f40044ccf791e` |
| Verify's render result, word check, Checker 1's word check on Verify's render | `09408721dd0eb8f59edaea180b815230d822013f21a0d47a31543bbdd2c0265c`, `13e1d809f6e93aa524a1a0dcd5ff233b93c5b0f8d446cbcc891a2ad83489ede5`, `62d0e5a268f3e3b1d0d7987c4e069fe58b95c188f0781ffc2008097266653911` |
| The lead's fix-m43-promise.patch; Verify's promise scan at three commits | `d589d9ce21a76c23291a4cb68d85f6574b3908332ab96ec4c8c8ee875f2d845e`, `517286c5f1d4d0c0cdf19730e23b4a8e33142b4450ed65968563798e5da3573b` |
| First run, 4c76829: part 1 summary.txt (PASS), part 2 summary.txt (FAIL), the failing program's output | `173f88c34f7aba27e4b08a2406a06ef692bac1d646ba8cce7dac632697f70981`, `b3ceb3ddb1524149c9ac08211f021cbd5dfee287694a6fb3d97c61628ef95ef9`, `bf0857b14c1589796057c1b6d9308abbedfad6cc8dca578b81b3563d3198922a` |
| Run of record, part 1: run.json, summary.json | `bff35309b269cb9390c18352cb1e7e86d9a29287fb540b68e7bc977bcfb58e09`, `cddf82c1963d32f2275561e15fd59a8d339343714a1ce2c81edf0c2f4ede4c19` |
| Run of record, part 2: run.json, summary.json, the promise test's program output | `8cc2e9b31b70e048edf7858d1d85cf21e4e5e74ab45738e3a067100a4533a552`, `180f52ab126992cb7cae1220b56da4a83240012a16b9c5d7a642f3efa8df7bb6`, `be6b112fb1f65ca110abfd180190551d6a7504a2996da478fb0d0d89dc027e32` |
| Run of record, part 3: run.json, summary.json | `5055d155be1cced0f60baf17afc4ab154f8a334f1beacd5f75527b534b4874f2`, `497319a9c29cfd1df27e77bb767e42ca8628c6a3c3b65d77531d7523ccb60e96` |
| Baseline test-names-5252718.json, waivers-m43.json (no row) | `f04d3e8ec32e7b067e2b04810084fd960de3f515661a1158303bda3c2b17a19b`, `babe0ff21a85fcdc7e6128b807f537b847543a64acc36370733db1f01b87b016` |
| Verify's logs and images | hashed in its seal, kept in larsal-checkpoints/resume-2026-11-06/builds/e20s6-verify/proof/ |

## Report end

- Story: E20-S6.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E20-S6-web-vault-frames.md`.
- Proof: this page; commit `cddc66d9afce28205f0696b94bd3128f45709754`; the run of record /private/tmp/larsal-gc-cddc66d-hwfx, /private/tmp/larsal-gc-cddc66d-KIBp, /private/tmp/larsal-gc-cddc66d-kcqp; Verify's render, 0 pixels differ in both themes; the word check, 0 faults in 676 texts and 48 attributes a theme.
- Open: the Low row on line 1301, both nits (E20-S8a, E20-S8b), the frames' four places that lag the edited cards, card item 8 (W-21, E20-S7), Not Now's rule (E20-S7), and the owner's one-pass review.
- Next step: the lead puts this page at `security/parity/E20-S6-web-vault-frames.md` and, in one docs commit, sets E20-S6's status line, writes the 14 card edits, adds the LD, W and findings rows, and runs the name guard.
