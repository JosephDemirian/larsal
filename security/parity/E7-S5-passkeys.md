# E7-S5 Passkeys: Verify sign-off

Story: E7-S5 (plan/epics.md, its card and Checks line), with the lead's rulings of rounds 2 and 3 (builds/e7s5/r2-rulings.md: R2-1 to R2-9 with R2-1a, R2-2a and R2-5a; builds/e7s5/r3-rulings.md: R3-1 to R3-7). Cards: INT-04 (INT-04.19 to INT-04.29, INT-04.32 to INT-04.37, INT-04.47 to INT-04.52, INT-04.56, INT-04.57, T01 to T104), INT-02.15 and INT-02.26, INT-01 T76, APP-06.27 and APP-06.31 with T68 to T74, APP-08.6, APP-09.22, FEA-08 08-42.
Date: 2026-12-12.
Role: Verify. It proved from a private clone that the pick on candidate-m40 is the round 3 patch both Checkers approved, that the tables commit adds and moves only what the pick needs, read the lead's two-part run of record of the candidate's top, checked the story's tests by name in it, reviewed the key handling and the window behaviour against the cards and the rulings, prepared three Rust mutants of its own in a private copy (BLOCKED by the owner's power rule; the reviews' mutants of the same rules are red on the same code), judged every Checker note and carried row, and checked every anchor of the proposed card words against the candidate.

**Result: SIGNED WITH LIMITS.** The pick on Main is exactly the round 3 patch both Checkers approved, and the tables commit adds and moves only what the pick needs. The two-part run of record of d64ff5e passes with 0 names lost and 0 newly ignored, and every test the story names is ok in it. Verify's own three Rust mutants were BLOCKED by the owner's power rule (no AC for more than 4 hours); the reviews' mutants of the same three rules went red on the same code. The other limits: the window behaviour only a screen shows is judged over FakeMac, the fingerprint path waits for E6-S3, and the Low, Info and Nit rows below stay open with targets. None is Critical or High, and none blocks.

Every passkey key pair is made in larsal-crypto `sign.rs` (`PasskeyKey::generate`: ES256 and EdDSA from 32 bytes of `crate::random`, RS256 from the OS source on a scrubbed thread) and lives in a `SecretBytes`; the credential id is 32 bytes of `crate::random` (`passkey_credential_id`). Both happen only in larsal-browser `vaults/passkeys.rs` `make`, called only inside `store`'s one hold of the vault (`Vaults::with_verify`) after INT-04.57's checks passed again, with the request's one `Pass` (taken once, so one key pair per registration and one signature per sign-in). A refused request returns before `make` or `signed`, stores nothing and changes nothing. A prompt of a passkey request never asks the dialog line for a bring to front (larsal-ffi `bridge_vaults.rs` `shown_changed`); the passkey panel raises Larsal once per request with the window rules' own activation and restores the earlier state once, after the request's last prompt.

## The whole difference

| Item | Result |
|---|---|
| Base | Main 0bd2821c2c1ebb130d8322e86a1a951335821eeb (after m39; m37 not landed). The reviews ran on 63c98664ab631d0f656c6a9881f9d9add9fcbd70 |
| Commits | Pick `3b4ac9f1f4ad8d51f7f30e9955c2a754b4824729` (parent 0bd2821, tree bcdcbabc9d24ab27ec60485e04afc15c8b59032c), tables `d64ff5efc177ccb44647a407e959112bb9ebae55` (parent 3b4ac9f, tree 652e4d713aa74d6da3ba6e1074c8f70e29f130a3). Author and committer of both: Joseph Demirian <hello@JosephDemirian.com>; no trailer (`git interpret-trailers --parse` empty), no agent or tool named |
| The reviewed patch | Round 3 fix.patch, SHA-256 `42d88caef8c3713338bdaa3e2528457166449b676e9d8c3859663d17000411b2` (head bee875bb on 63c98664); Checker 1 and Sensitive Checker 2 of round 3 both APPROVE_EXACT_CANDIDATE |
| Patch on its base | `git read-tree 63c98664`, `git apply --cached --binary fix.patch`, `git write-tree` in a private index: `ef651d7c5eee70c3fc0f1c198b8dc2b2e8072e71`, the approved tree |
| The pick is the patch | The pick changes exactly the patch's 57 paths (`git diff --no-renames --name-only`, both sides sorted and equal), +12300 −191. 52 paths Main did not change after 63c98664 carry the approved blob (blob at 3b4ac9f = blob at ef651d7c). The 5 paths Main also changed carry exactly the approved change lines (every +/− line after the first hunk header of `git diff 63c98664 ef651d7c` equals that of `git diff 0bd2821 3b4ac9f`): crates/larsal-ffi/API.md 9 lines, crates/larsal-ffi/Cargo.toml 2, design/option-a/proposals.html 104, fuzz/Cargo.toml 8, macos/Larsal.xcodeproj/project.pbxproj 2. So both add/add joins (proposals.html, fuzz/Cargo.toml) keep Main's lines and add the approved ones (C2R2-05) |
| Tables | d64ff5e changes only scripts/guarded/tables/ (4 files, +171 −134). programs.json: exactly six new rows, each `{"classes": [], "profile": "harness-runtime-base.sb"}` (workspace larsal-browser/int04, larsal-core/int04_import, larsal-format/verify_reference, larsal-ffi/passkey_wipe, larsal-crypto/passkey_wipe; sync larsal-ffi/passkey_wipe), no other row changed. routes.json: only `passkey_key_read` added to the fuzz routes (SHA-256 `c64e30ea93e165dfcff30ac4049d58741075a91b1eb6e98fe876e0b186357eb7` = the target file at d64ff5e) and its fuzz_bins row. pins.json: 69 rows, none added or removed; 56 rows moved, each moved pin from Main's blob to the candidate's for a path the pick changed, no pin left behind on a changed path, review `m40`, reviewed_commit 3b4ac9f. native-expected.txt `593 19`. No grant added or widened |

## The run of record: d64ff5e, two parts

| Item | Part A `--only static,rust` | Part B `--only native,docs,fuzz` |
|---|---|---|
| Root | /private/tmp/larsal-gc-d64ff5e-rL1g | /private/tmp/larsal-gc-d64ff5e-XmxA (`--part-of` part A's root) |
| Overall | **PASS**, tool exit 4, 0 failures | **PASS**, tool exit 4, 0 failures |
| Commit and tree | d64ff5e, tree 652e4d71 in run-start.json, run.json and summary.json | the same |
| Tool | 23 tool files; their SHA-256 equal in both parts, before and after each run, and equal to scripts/guarded at d64ff5e; custody 0 changed, tool drift none | the same |
| Time | 3077.8 s awake time of the 3540 s tool cap (the owner's 3600 s), hold wait 0.0 s; wall 8379.9 s, since the Mac slept with its lid closed from 21:39:58 to 23:10:18 +0100 inside the run (pmset log); the tool's clock (`time.monotonic`) does not count sleep | 1352.0 s, hold wait 90.0 s; wall 1442.0 s |
| Power | Started 21:13:50 +0100; the power log's summaries say AC at 96 % at 19:50:40 and battery at 100 % at 21:26:13, then battery at 95 % through the sleep and at the wake (the lead's note says AC: V-1 below). The owner's 40 % rule held | Battery, 62 % at 11:22 to 49 % at 11:42 +0100 on 2026-12-12, powermode 2 (the lead's note) |
| Grants | 69 rows read, 0 withheld | 69 rows read, 0 withheld |
| Lanes | static exit 0, 1150.4 s; rust exit 0, 1800.2 s | native exit 0, 770.1 s (A1 239.7 s; B1 386.7 s, 127 window samples, 55 guard requests; G1 8.4 s); docs exit 0, 213.7 s; fuzz exit 0, 450.6 s |
| Static | 19 of 19 steps; names PASS, 12937 files (19 vault files by name only); unsafe count 770 in 21 crates; advisories, bans, licenses, sources ok; yanked status not proven for 22 crates (offline index, as every run states) | – |
| Rust | 6102 passed, 0 failed, 154 ignored, 204 of 204 programs: workspace 4760/0/127 (177), sync 915/0/20 (18), net 94/0/7 (2), release 288/0/0 (6), release-browser 45/0/0 (1); the 3 ignored tests run alone passed | – |
| Swift, APP-09, docs, fuzz | – | Swift: log 593 tests in 92 suites, passed; bundle 593 passed, 0 failed, 0 skipped; database 593 cases, 758 runs, 593 ok. APP-09 19 passed. Docs 26 passed. Fuzz 41 routes, all exit zero, fewest runs 1014; `passkey_key_read` 795319 runs, exit 0, no artifact |
| Test names | test-names-82449bc.json (SHA-256 `21a4284908c66296460d9322f29774b1a34ab9bde4c629d9ea2f3598618e7505`, m39's parts A and B): 6109 compared, 0 lost, 0 newly ignored, 0 waived, 147 new; waivers-m40.json 0 rows | 615 compared, 0 lost, 0 newly ignored, 0 waived, 23 new |
| Crash reports | 2 new, both on purpose (`prompt_child`, `guard_child`); own and not on purpose: none | none |
| First try | Part A's first try (root /private/tmp/larsal-gcfail1-d64ff5e-DILD) was Overall FAIL on one sync-lane test of E24-S2's SSH code (the P-521 control found no live key, ssh_new.rs:709); m40 changes neither that file nor larsal-crypto's SSH code; the lead's row 11 carries it open | – |

The lead's rehearsal of d64ff5e (not a run of record; builds/records-m40/rehearsal.txt) had every program of its eleven cargo runs ok; the run of record agrees (204 of 204 programs, every lane under its cap).

## The story's tests by name

| Check | Result |
|---|---|
| Tests the pick adds | 129 Rust test functions in 13 files and 23 Swift tests in 3 files (from `git diff -U0 0bd2821 3b4ac9f`); each one is in the run of record and ok (Rust in part A, Swift in part B); none missing |
| New names against the baseline | Part A 147 (in larsal-browser int02, int04 and its unit tests, larsal-cli int10, larsal-core int04_import, larsal-crypto and its passkey_wipe, larsal-ffi and its passkey_wipe in the workspace and sync lanes, larsal-format verify_reference); part B 23: PasskeyImportTests `placement`, `refused`; PasskeyPromptTests `noticeAndOverwrite`, `r31Behind`, `r31BehindOnlyThePanel`, `r31FrontRequestIsSeen`, `r31Hidden`, `r31HiddenMenuBar`, `r31HiddenMinimized`, `r31MenuBar`, `r31Minimized`, `r32OneRaise`, `r32OneRestore`, `r32OtherWindow`, `r33ActivationCall`, `r34SystemInTestLaunch`, `r35PickerAndGroupInPanel`, `r36BusyFormDrawnAt55`, `removeFromEntryMenu`, `verifyFormDisabledWhileBusy`, `verifyFrames`, `verifyPanelCloses`, `verifyPanelWindowService` |
| APP-06 T68 to T74 (final/rows.txt) | Every named test ok: T68 `app06_t68_t71_version_3_start_bytes_compare`, `app06_t68_t73_verify_use_checks_the_reference_header`; T69 Swift `verifyPanelCloses` and int04 `t33_t39_int04_18_23_verify_panel_cancel_close_and_time` (R3-6); T70 `app06_t70_key_file_part_given_by_the_caller`, `app06_t70_key_file_kept_since_unlock`, `int04_56_key_file_alone_cannot_verify`; T71 `app06_t71_one_flipped_kdf_bit_is_wrong`, `app06_t71_the_kept_password_is_never_compared` (R3-6); T72 `app06_t72_hardware_key_challenged_with_the_kdf_seed`, `app06_t72_a_security_key_problem_keeps_the_panel_for_a_new_try`, Swift `verifyFrames`; T73 `app06_t73_saved_version_4_header_is_the_new_reference`; T74 `app06_t74_version_4_header_hmac_as_opened`, `app06_t74_version_4_as_opened` |
| INT-04 rows | T83 carried to E6-S3 (ruling (2)); T84 run 1 `t98_t84_int04_56_step_3_no_way_to_verify` ok, runs 2 and 3 carried; T38 and T66 withdrawn by the card; every other row maps to an ok test in final/rows.txt |
| Rows the story closes | E7-S4's F-1061, F-1062, F-1064 to F-1068 and F-1071 (AT-F08), and F-877: each named test ok in part A (`f1061_…`, `f_01_int01_35_…`, `f1064_…`, `f1065_…`, `f1066_…`, `f1067_…`, `f1068_at_f01_…`, `f886_int01_46_…`, `int02_25_update_checks_the_values_as_a_save_does`, `t64_at_f08_int04_42_other_site`, `t34_…`, `t95_…`, `t96_…`, `t103_…`, `t101_int04_57_registration_checks_again`) |

## The order of checks

`passkey.create` (larsal-browser `vaults/passkeys.rs` `passkey_create`, `register`, `store`):

1. INT-02.13 first (`usable`): the association and the vaults the site may use; any refusal before a prompt.
2. Step 1 and step 2 in the card's order: `public_key` present (else the empty error), the origin's host, the challenge, `user.id` (1 to 64 bytes), the effective domain and the RP ID (28 before any prompt, T34), the algorithm (ES256, EdDSA, RS256), the attachment, the extensions, the time limit (30 to 600 s).
3. Step 3: the target (an entry, or a new entry's vault and group) is one the page may use: else boxed 18 before any prompt (T95, T103).
4. Step 6 at arrival when the target names the vault: the default group (18) and a vault able to verify the user (23) before the exclude notice (R4-07).
5. Step 4: the exclude list in every usable vault, the other vaults each under its own short hold (R2-7): MI04-02, then 21 on OK, else 22.
6. Step 5: the vault picker MI04-19 (Cancel 1, the time or a lock 22), then step 6 for the vault now known.
7. Step 7: MI04-01 for a target entry with a passkey; Replace keeps the named credential id for INT-04.57.
8. Step 8: the group question when "Browser Passkeys" is missing.
9. Step 9: INT-04.56, the verify panel in the request's turn: the typed password checked in Rust against the last header; only this makes the request's `Pass` (closed or timed out: 22; no way to verify: 23).
10. Steps 10 and 11 in one hold (`with_verify`), `recheck_registration` then `make`: the target again (18), the given group (18), an excluded id that arrived meanwhile (22, no notice), the default group gone meanwhile (18, R2-5a; no group made without the question), the verification ready (23), the entry's passkey now equal to the one MI04-01 named, or none when none was asked (22, ruling (5), R2-1; a deleted entry ended at step 3 with 18, R2-1a). Only then `PasskeyKey::generate`, `passkey_credential_id`, the bytes of INT-04.25 to INT-04.27 and INT-04.23's store.

`passkey.get` (`passkey_get`, `sign_in`, `signed`):

1. INT-02.13 (`usable`).
2. Step 1 and step 3: `public_key`, the origin's host, the effective domain and RP ID, the challenge, the extensions, the time limit.
3. Step 4: the chosen entry (`entry` with a vault and an id, no group) in a usable vault, the page's checks and the allowed list, under a short hold: else boxed 18 before any prompt.
4. Step 5: a vault that cannot verify the user: 23 before any prompt.
5. Step 6: a turn at the line and the verify panel (INT-04.56), which makes the `Pass`.
6. Step 7 in one hold: the chosen entry checked again (18), the verification ready (23), then `signed`: the stored key read into a `SecretBytes` (`PasskeyKey::from_pem`), one signature, the response, and the entry's use recorded.

## Key handling

| Check | Proof | Result |
|---|---|---|
| Key pairs only from larsal-crypto's sign module | `PasskeyKey::generate` (sign.rs:304) is the only maker; passkeys.rs calls it once, in `make` (passkeys.rs:1014). No crate other than larsal-crypto names `p256`, `ed25519-dalek` or `rsa` (`git grep` over crates/ and their Cargo.toml files: none) | Holds |
| The private key stays in Rust and is wiped | The private part is a `SecretBytes` (sign.rs:284), wiped on drop; ES256 and EdDSA work inside `scrubbed`, RS256 on `scrubbed_thread` (sign.rs:358, :729); the stored key is read into wiping memory (`der_secret`, sign.rs:901). larsal-crypto and larsal-ffi `passkey_wipe` tests ok in part A (both lanes). No key reaches Swift: `BrowserQuestion` carries ids, a kind, words and rows (title, user name, host, icon) only | Holds (C2R2-07: no probe sees a real RS256 generation; open, Info) |
| Credential id from larsal-crypto's random source | `passkey_credential_id` (sign.rs:215) fills 32 bytes with `crate::random::fill` | Holds |
| The key pair only inside the one hold, after INT-04.57's checks | `store` (passkeys.rs:965): `with_verify` holds the vault; `recheck_registration` runs first and a failure returns `Changed::Nothing`; `make` runs only after it. `sign_in` (passkeys.rs:1143) the same for `signed` | Holds; Verify's mutant M2 (a key pair made before the hold) did not run (BLOCKED by the owner's power rule); Checker 1's round 2 CM5 went red on the same code |
| A refused request stores nothing and makes no key | Every refusal returns before `make` or `signed` with `Changed::Nothing`; int04 `r2_1_…`, `r2_5_…`, `t101_…` assert no key pair made (the hook's count) | Holds; Verify's mutant M1 (the "or none" branch removed) did not run (BLOCKED by the owner's power rule); the builder's R2-1 went red on the same code |
| One signature per request | The `Pass` is an `Option` taken once inside the hold (`pass.take()`); `r2_3_rs256_sign_in_signs_once_after_the_panel` and `r2_3_rs256_key_pair_only_after_the_panel_and_once` ok | Holds |
| Test hooks only in test builds | `test-passkey-keys` is declared in larsal-crypto's `[features]` and turned on only from the `[dev-dependencies]` of larsal-browser and larsal-ffi (workspace resolver 3) | Holds |
| RS256 | Blinded with a fresh OS draw on every signature (`try_sign_with_rng`, sign.rs:722 to :733); `e7s5_each_rs256_signature_draws_from_the_random_source` and `e7s5_rs256_fails_as_random_source_when_the_source_is_down` ok; a failure answers 31 | Holds |

## The window: R3-1 to R3-3, and what is judged over FakeMac

| Rule | Code | Proof | Result |
|---|---|---|---|
| R3-1: no bring to front for a passkey request's prompts | larsal-ffi bridge_vaults.rs `shown_changed`: `front()` only when the shown dialog is not part of a passkey turn and not the unlock panel | larsal-ffi `r3_1_int04_28_no_prompt_of_a_passkey_request_brings_the_window` and `r3_2_…` ok in both lanes; Verify's mutant M3 (the front request back) did not run (BLOCKED by the owner's power rule); the builder's RM1 went red on the same code | Holds. The test drives `shown_changed` over a line it builds; `line()`'s own binding of it (bridge_vaults.rs:41) has no test (C2R3-01) |
| R3-1: the main window's rules never run, in every state | `PasskeyFront.hold` sets `WindowRules.promptAlone`, which `activated()` reads (WindowRules.swift:179); `stash` takes a main window that is on screen out of the screen list when Larsal is hidden or behind another app (WindowRules.swift:253, :266) | Swift `r31MenuBar`, `r31Minimized`, `r31Hidden`, `r31HiddenMinimized`, `r31HiddenMenuBar`, `r31Behind`, `r31BehindOnlyThePanel`, `r31FrontRequestIsSeen` ok in part B | Holds for the main window. Other open Larsal windows can come forward with the panel (C2R3-03); another feature's bring to front still runs during a prompt (C2R3-04) |
| R3-2: one raise, one restore | `BrowserVerifies.show` raises once for the request whose turn Rust holds and restores when neither the shown prompt nor Rust's turn names it, for the request's own session only (BrowserVerify.swift:123 to :156) | Swift `r32OneRaise`, `r32OneRestore`, `r32OtherWindow`; int04 `r3_2_int04_28_a_turns_end_reads_the_screen_again_once` ok | Holds for one request; two requests back to back can lose the restore (C1R3-01 with C2R3-05) |
| R3-3: the window rules' activation | `PasskeyFront.system`'s `larsal` uses `LarsalCalls.activate`, `NSApp.activate(ignoringOtherApps: true)` (WindowRules.swift:14), not the cooperative call | Swift `r33ActivationCall` ok | Holds (E7-S4's unlock panel still uses the cooperative call: Info row) |
| What runs for real | `before` and `front` read macOS in the test launch; the calls that act on the screen (`larsal`, `stash`, `hide`, `activate`) are judged by their decisions over the tests' FakeMac, and `r34SystemInTestLaunch` shows a prohibited test launch makes none of them | Swift `r34SystemInTestLaunch` ok | A stated limit (AGENTS.md rule 10): what macOS itself does on activation, unhide, `orderOut` and `orderBack` is not run on a screen (the builder's Info row, with C1R3-04); the owner's check on a screen proves it |

## Verify's own runs

**BLOCKED.** Verify's three Rust mutants are ready in tmp/mutate.py (each edit refused unless its anchor occurs exactly once; each applied cleanly to a scratch copy) with the runner tmp/heavy.sh and its foreground form tmp/fstep.sh, but did not run.

| Mutant | What it changes | Its named test | Already red in the reviews (the same code at d64ff5ef) |
|---|---|---|---|
| M1 | INT-04.57 step 7's "or none" branch removed: only an entry that has a passkey now is compared with the one MI04-01 named (passkeys.rs `recheck_registration`) | `r2_1_int04_57_the_passkey_mi04_01_named_is_gone_ends_22` | the builder's R2-1 (round 1's step 7 put back, red in `r2_1_…`; builds/e7s5/r2/proof/r2/mutants-rust.tsv) |
| M2 | a key pair made before the hold: `PasskeyKey::generate` in `store`, before `with_verify` and `recheck_registration` (passkeys.rs) | `r2_3_rs256_key_pair_only_after_the_panel_and_once` | Checker 1's round 2 CM5 (an RS256 key pair made before the panel, red in `r2_3_rs256_key_pair_only_after_the_panel_and_once`; the same table) |
| M3 | R3-1 undone: `shown_changed` asks for a bring to front for a passkey request's prompts again (`!turn` dropped; bridge_vaults.rs) | `r3_1_int04_28_no_prompt_of_a_passkey_request_brings_the_window` | the builder's RM1 (the front request back for a passkey request's prompts, red in `r3_1_…`; builds/e7s5/r3/proof/r3/mutants-rust.tsv) |

The owner's rule allows heavy steps only on AC or on battery at 40 % or more. Verify's first build started at 11:50:08 at 40 % and its gate stopped it at 11:50:28 at 39 %; the battery then fell to 1 % and the Mac went into Low Power Sleep at 14:50:30, then woke from hibernation on AC at 20:23:32 (2 %). That one AC window ended before 20:36:16 (battery, 25 %), and it fell inside another guarded run's BUSY-native hold (commit dced9f3, 20:24 to 20:46:39), which the brief tells Verify to wait for. From 20:46:44 the Mac was on battery again, 17 % to 14 % by 21:25. So the mutants were BLOCKED: more than 4 hours without power (11:50 to 20:23), as the lead's note allows (logs/heavy.log; `pmset -g log`). The private copy mut/ is clean at d64ff5ef (3 checks). passkeys.rs at 002224e0, where R2-1 and round 2's CM5 went red, and bridge_vaults.rs at bee875bb, where RM1 went red, are the same blobs as at d64ff5ef (proof/mutant-standins.txt), so the reviews' red mutants above were made on the same code.

## Checker notes, judged

| Note | Real? | Where it goes |
|---|---|---|
| C1R3-01 with C2R3-05 (Low; one row) | Real, by Checker 1's reading and Checker 2's probe C over FakeMac: A's restore activates the browser asynchronously and B's `raise()` in the same main-actor turn reads Larsal still in front (WindowRules.swift:263), so B records no earlier app and stashes nothing (behind another app the main window can come forward, and B's restore activates no app); if the activation lands after B's panel shows, the panel can stay hidden until its time limit (22). No secret moves; it needs two passkey requests back to back, and today no page can start one (E7-S7i, which adds the page side, is todo) | Findings row, open: the next story that edits BrowserVerify.swift or WindowRules.swift, at the latest with E7-S7i |
| C2R3-02 (Low) | Real by reading: an end without the user's answer (the page's time limit, or a lock) still activates the earlier app (WindowRules.swift:273), so keys still being typed into the verify panel can reach the page's focused element: the tail of a vault password could reach a hostile page (Checker 2's probe D). Not reachable today: no page can start a passkey request before E7-S7i, and no extension file sends `passkey.create` or `passkey.get` | Findings row, open, with the target words for INT-04.28; it must be fixed before or with E7-S7i |
| C2R3-03 (Low) | Real: `stash` moves only the main window, and activation or unhide brings Larsal's other open windows forward; the restore puts them back | Findings row, open; Verify's INT-04.28 and LD words say it now instead of "only that panel" |
| C2R3-04 (Info) | Real by reading: `bring()` does not read `promptAlone` (WindowRules.swift:161 to :171) | Findings row, open; Verify's APP-09.22 words keep `activate` and `open` requests as triggers and say so |
| C2R3-06 (Nit) | Real: the hidden-state restore orders the main window back before `hide()` (WindowRules.swift:271 to :272) | Findings row with C1R3-01's target |
| C1R3-02 with C2R3-01 (Low; one row) | Real test gaps: `BrowserQuestion.passkey` is asserted for the overwrite and verify prompts only (Checker 1's round 3 CM5 survives), and no test goes through `line()`'s binding | Findings row, open: the next story that edits bridge_vaults.rs |
| C1R3-03 (Info) | Real test gap (CM4 survives; the asynchronous `sessionChanged` masks it in the product) | Findings row, open: the next story that edits prompts.rs |
| C1R3-04 (Info) | A stated limit, the same as the builder's Info row | Folded into that row (the owner's check on a screen) |

## The open and carried rows

| Row | Severity | Safe to leave open? |
|---|---|---|
| C2R2-02: no target vault and no picker, the exclude check before step 6 (21 or 22 against 23) | Low | Yes until E7-S7i: today no page starts a passkey request. Target words in the findings row (R3-7: no code change in round 3) |
| C2R2-04: `Turn::ask` publishes the next prompt before its lock check | Info | Yes: since R3-5 the panel answers Cancel for a locked vault's prompt at once |
| C2R2-07: no wipe probe of a real RS256 generation | Info | Yes: ES256 and EdDSA keys and the RS256 signature path are probed |
| The fingerprint path (T83; T84 runs 2 and 3) | Info | Yes: the vault's password is asked whenever no slot can be used, as the card says until E6-S3 |
| macOS behaviour on a screen (R3-1, R3-4; C1R3-04) | Info | Yes: every state is tested by decision; the owner's check on a screen proves it |
| E7-S4's unlock panel uses the cooperative activation | Info | Yes: outside this story |
| R2-7 (other vaults under their own short holds), R2-9 (ChoicePicker's disabled look), ruling (12) (two RSA signing sites), the `.passkey` file read twice (Low), W-12's report items, Remove Passkey through the menu's model (Low), the KDF probe in every build | Info and Low | Yes, each as its row says |
| F-1063 (E7-S4: the counting double for `session::events()`) | Low | Yes: its seam is in session.rs, E23-S4's file (m37 not landed) |
| F-744 (the `Hasher` box) | Low | Yes: unchanged; the probe's own needle no longer rides in it |
| F-1165 (NEW-1: a Debug Larsal.app starts no app-group bridge server) | Low | Yes: E7-S5 does not touch that server (its larsal-ffi browser.rs lines are tests only); it waits for D7 |
| Part A's first try (the P-521 control, lead's row 11) | Low | Yes: not E7-S5's code; it passed in the second try and in m39 |
| V-1: part A's power and sleep in the records | Info | Yes: closed as a records row; the owner's rule held |

No Critical or High row is open. Of the Checkers' 10 round 3 notes (C1R3-01 to -04, C2R3-01 to -06) none was blocking, and Verify finds none that is.

## Verify's own notes

- V-1 (Info, records). The lead's note says part A's second try ran on AC at about 100 %. The Mac's power log says it went on battery early: AC at 96 % at 19:50:40, battery at 100 % at 21:26:13 (the run started at 21:13:50), 95 % from 21:39, and a lid-closed sleep from 21:39:58 to 23:10:18 +0100 inside the run (wall 8379.9 s against 3077.8 s of awake time). The owner's 40 % rule held, and the tool's cap counts awake time by design; the records should say battery and the sleep.
- V-2 (Nit, card words). The builder's Parsing note says no der, pkcs8, pkcs1 or spki feature is on. No pkcs8, pkcs1 or spki crate is in Cargo.lock, but `ecdsa`'s `der` feature is on: p256's own manifest turns it on, and sign.rs writes ES256 signatures with it (`to_der`, as WebAuthn wants DER) and reads them in `p256_verify` (from before this story). The proposed words are corrected.
- V-3 (Nit, card words). Three proposed sentences said more than the code does: APP-09.22's exception covered `activate` and `open` requests (C2R3-04: `bring()` still runs), INT-02.15 said the unlock panel never brings Larsal's window (APP-06.27 says only "when that is hidden"), and INT-04.28 said only the panel comes to the front (C2R3-03). APP-08.6's new row takes its "Enabled when" from the code (`usable`: one entry, not in the recycle bin). The proposed words are corrected.
- V-4 (Nit, rows). The W row goes after W-23 (the builder wrote after W-22, then the last), and round 2's T81 change is not adopted (T81 is INT-04.55's row; R3-A's T48a replaces it).

## Limits of this signature

1. What macOS does on activation, unhide, `orderOut` and `orderBack` is judged over FakeMac and the decisions of the real closures, not on a screen (AGENTS.md rule 10). The owner's check on a real Mac proves the six states.
2. Verify ran no test of its own. Its one build, the mutant copy's base build at 11:50:08, was stopped by the power rule 20 s later at 39 %, before any test program was built (logs/base/browser.err), and its three Rust mutants were BLOCKED by the same rule. The Rust, Swift and APP-09 results are the run of record's, and the mutation evidence is the reviews' (the builder's R2-1 and RM1, Checker 1's round 2 CM5), made on the same passkeys.rs and bridge_vaults.rs as d64ff5ef (proof/mutant-standins.txt). The mutants are ready to run on AC (tmp/heavy.sh, tmp/mutate.py; copies in builds/e7s5-verify/wip-1212/tmp/).
3. The fingerprint path of INT-04.56 waits for E6-S3 (T83; T84 runs 2 and 3).
4. The outside sources the card words quote (issue 7943's two comments, WebAuthn §5.1.3 step 22.2.3) were not read again: no network.
5. Part A spans a 90-minute sleep; its times are awake time, mostly on battery.
6. Card words are proposed with this signature and written by the lead; until then the cards lag the code where the words say.

## Evidence

Paths under Verify's root /private/tmp/larsal-m40v-e7s5-EygNmcOz unless they start with builds/ (the lead's checkpoint folder). The proposed rows file's hash is in FINAL-SEAL.json, with this page's.

| File | SHA-256 |
|---|---|
| proof/patchtree.txt | `6422f44b2c0789deccc891d716e23e03df2b413d7fec8ca663b9b5df05d991a7` |
| proof/pickcheck.txt | `cfbe9cb4c6da15ba9b1ff09baee5808b2627ae8478f7e893738b7f831783aa30` |
| proof/pick-paths.txt | `b551daf9d5a0fae3085cebd1923ccbf87225ae4767f7a3f1b996569981048d1e` |
| proof/approved-paths.txt | `b551daf9d5a0fae3085cebd1923ccbf87225ae4767f7a3f1b996569981048d1e` |
| proof/main-paths.txt | `d348628475f08d704ac8c38f65ad51aea1ebe43fe470150080bea228c1a4d0ed` |
| proof/tablecheck.txt | `b70f608bc7034c980d62ad6ece53fb488927ec94d97cb06943cd6f23acd2df57` |
| proof/runcheck.txt | `2d0754372d159481fa36f1ccb7c5bbdb9f27241edb036505181e639719760b03` |
| proof/power-partA.txt | `e2cd6e09eced5b1313fc19dc4adb51d018c746a067e04bec6c401949a9f36ace` |
| proof/namescheck.txt | `a0142332cbdb053f6a96306661e08c0283d17b8325577f1ed7ccf73d91d25aaf` |
| proof/app06-rows.txt | `03b519ee8aac3e9c3148622152253955271dd9f5816f6edbefbf3215a9221429` |
| proof/status-tests.txt | `44ea6b747dd9053f4043e7351481b52232edda895ef1118a34a679429212c88e` |
| proof/crypto-lines.txt | `8a3b242fb4b7136baa2f66b92bcfc9bccd576e558719711065bcbd332e7a9bbc` |
| proof/window-lines.txt | `49a5593d156074dfa7aaa2a13737f5798b43f671db809948002dcb4df294b27f` |
| proof/anchors.txt | `6eb1b2c8b0c9da7eb431ef5b8a9a01ca665d058d54a0acbb251e576e5289944d` |
| proof/mutant-standins.txt | `f03f443f1c9864c8f36e547f93c46edc813ab5697a88982dbe978643811d0689` |
| logs/mutants/results.txt | `7aa1fad5c6e0214436b158485252f7634bc4cc1da06141f023e3a9d380f2d809` |
| logs/heavy.log | `bd806b1c71cf746b42aace62bf780f3465c8504403901f284d55d033ed24d9e0` |
| builds/e7s5/r3/fix.patch | `42d88caef8c3713338bdaa3e2528457166449b676e9d8c3859663d17000411b2` |
| builds/e7s5/r3/e7s5-r3.bundle | `f9f7faa5ba93bc48e06393b68a66821f464de72e4e2d5574b751e5eb96994cf7` |
| builds/records-m40/candidate-m40.bundle | `0c23d542499c3e2779f0fb8647f31b9f06610a8284e930c4163d127c5a33696c` |
| builds/m40-run/partA/summary.json | `b9f211a3921fd4edf0987da1118d68af78ad31cb5c7bd5fc8a3c16f53106e9b9` |
| builds/m40-run/partA/run.json | `6ac27bb1377adaffcb213e976214463026b4c5818edef69757a9e48d2baa752b` |
| builds/m40-run/partB/summary.json | `e7db37946eb2f0fa963996d77069fd55f07d00a8dfc9086898e323e93cc1c59f` |
| builds/m40-run/partB/run.json | `1ebcdb05bdc22409879c1c2c288c37c1aa311cc781e31fb0c5128edd0d9878fa` |

## Report end

- Story: E7-S5.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E7-S5-passkeys.md`.
- Proof: this page; commit `d64ff5efc177ccb44647a407e959112bb9ebae55`; part A /private/tmp/larsal-gc-d64ff5e-rL1g Overall PASS, Rust 6102 passed and 0 failed in 204 of 204 programs, 3077.8 s; part B /private/tmp/larsal-gc-d64ff5e-XmxA Overall PASS, Swift 593 of 593, APP-09 19, docs 26, fuzz 41 routes, 1352.0 s; 0 names lost and 0 newly ignored in each; Verify's own mutants M1 to M3 BLOCKED by the owner's power rule (no AC from 11:50 to 20:23; the one AC window fell inside another run's BUSY-native); the reviews' R2-1, round 2's CM5 and RM1 are red on the same code
- Open: the rows above, none Critical or High.
- Next step: the lead puts this page at `security/parity/E7-S5-passkeys.md` and, in one docs commit, sets E7-S5's status line, writes the card words, adds the LD and findings rows of E7-S5-proposed-rows.md, and runs the name guard.
