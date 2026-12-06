# E7-S4 Fill, save and update: Verify sign-off

Story: E7-S4 Fill, one-time code fill, HTTP auth, hide-from-browser and skip-submit options (plan/epics.md), with LD-308 (6). Cards: INT-02 (INT-02.1, .11, .12 to .15, .17, .19, .21, .23 to .27; T20 to T22, T23, T24, T27 to T30, T41, T42, T50 to T52, T55 to T66, T74, T75), INT-01 (INT-01.6, .35, .46; T55, T63), APP-06.27, APP-02.14 and APP-02.16. Decisions: LD-308 (6), LD-620 (E7-S2's carried gaps, F-634, F-636, F-637), LD-841 (E7-S6's Checkers' notes, F-880 to F-886, F-891); the lead's round 1 rulings (1) to (10) and round 2 rulings (builds/e7s4/r2-rulings.md: B1, B2, C2-01, F-01 to F-07, C2-02 to C2-08, the carried rows, Runs); m31's lead rows 1 to 9 (LD-1083 to LD-1091). Checkers: Checker 1 and Sensitive Checker 2, round 2, both APPROVE_EXACT_CANDIDATE on 08bd1fae (tree c01ebba1).
Date: 2026-12-06.
Role: Verify. This pass proves the commit that landed on candidate-m31, `bac39d2704ecfcb08ce86ae9045c854a462c12e1`, from a private clone: the picked patch against the approved tree, the tables commit against the story's reviewed rows, the lead's two-part guarded run of record (read, not rerun), and its own runs of the story's test programs at bac39d2 with mutants of every check's defence in a private copy. It changed no project file, made no commit, pushed nothing and ran no xcodebuild, swift, swift-format or SwiftLint. The logs named here live in a private folder under /private/tmp that does not last, so this page gives each proof file's SHA-256; this page, the report, the proposed rows and the seal are copied to the lead's checkpoint folder builds/e7s4-verify/.

**Result: signed with limits.** Commit `bac39d2704ecfcb08ce86ae9045c854a462c12e1` on Main `8af2ec43781481efa83d153d14ad07fc806cc628`, two commits: 1fe0781 (E7-S4's three-way pick) and bac39d2 (its guarded tables). The guarded run of bac39d2 reads **Overall PASS** in both parts: part A (static, rust) Rust 5747 passed and 0 failed in 191 of 191 programs, 2414.0 s; part B (native, docs, fuzz) Swift 557 of 557, APP-09 19, docs 26, fuzz 37 routes, 1249.1 s; 0 names lost and 0 newly ignored in each. The story's 87 new or changed tests are ok in every lane that runs them. Every story check holds, and a mutant of each check's defence turns its test red (52 mutants: 48 red, 2 of them by a hang only; the 4 that survive are the Checkers' known gaps G-01, G-02, G-03 and C2-09, each predicted before the run). The Checkers' round 2 notes (R2-01, G-01, G-02, G-03, C2R2-01 with R2-03, all Low; C2R2-04, Info), C2-09 and F-08 go to E7-S5; F-09 and the relay's inherited SIGINT are test-environment rows for the lead; the owner's OK of the four frames (W-22) and the visible Mac QA of the four dialogs (W-08) stay open. Nothing Critical or High is open.

## The whole difference

| Item | Result |
|---|---|
| Base | Main `8af2ec43781481efa83d153d14ad07fc806cc628` (m30 and its lead rows). The approved patch was built on `2827e02e3e286c658427ef8856f4ebfc86cb2b17` (m26), both rounds, no rebase (ruling B1) |
| Commits | `1fe078116e26c685ae9b9286a193829dd79c1912` (the pick, parent 8af2ec4, tree `47e4965c43ce80184bbe8763ebdd61c6263a0d38`), `bac39d2704ecfcb08ce86ae9045c854a462c12e1` (guarded tables, parent 1fe0781, tree `518037f68286a60644b1c79729a5ebbd3e316501`). Each has author and committer Joseph Demirian <hello@JosephDemirian.com>, no trailer and no body |
| The reviewed patch | Round 2's fix.patch (`git diff --binary 2827e02e..e7s4`), SHA-256 `1beed2283448d6566749d744a58196bd464f36266038e309d33e4c69f6f81551`, 31 paths, approved exactly by Checker 1 and Checker 2 round 2. `git apply --cached` on a private index of 2827e02 writes tree `c01ebba171a5bec14e9111d0bb74ef2cf4978c3c`, the head 08bd1fae's tree that both Checkers approved (proof/patch-proof.txt) |
| Carried onto Main | The pick changes exactly fix.patch's 31 paths (proof/approved-paths.txt equals proof/pick-paths.txt). On 27 of them 8af2ec4 holds 2827e02's blob and the pick holds the approved blob. On the 4 that Main also changed since 2827e02 (crates/larsal-ffi/API.md, crates/larsal-ffi/src/session.rs, macos/Larsal.xcodeproj/project.pbxproj, macos/Larsal/VaultSettingsPages.swift), `git merge-file` of base 2827e02, Main 8af2ec4 and the approved blob merges with no conflict to exactly the pick's blob (proof/pick-blobs.txt: 27 "pick==approved", 4 "merge3 clean ==pick", 0 mismatches). The pick's tree 47e4965c is also the tree of Checker 2's `merge-tree --write-tree` of the head with 8af2ec4 |
| The tables commit | bac39d2 changes only scripts/guarded/tables/native-expected.txt (`550 19` to `557 19`), pins.json and programs.json; needs.json and routes.json are equal. Reviewed below |
| What the story touches | larsal-browser's vault side (vaults.rs, prompts.rs, channel.rs, matching.rs's saved URL), larsal-model's JSON reader (`from_slice_secret`), larsal-ffi's bridge, notices, seam, start-up events and vault settings, larsal-bridge's relay test folders, the Swift bridge dialogs, unlock panel and automatic lock, their tests, and one 22-line block of design/option-a/proposals.html. No Cargo.lock change; no path under spec/, plan/, extension/, vendor/ or scripts/ besides the tables; MainWindowModel.swift untouched (ruling B2) |

## The tables commit, reviewed as a Checker

| Item | Result |
|---|---|
| programs.json | One row added, none removed or changed: `workspace:larsal-browser/ld308_secret_reader` with classes `[]` and profile harness-runtime-base.sb, the row E7-S4's private tool copy ran with (builds/e7s4/r2/proof/r2/tables.json `programs_json_added`, equal) |
| pins.json | `reviewed_commit` 4c8e495 to 1fe0781; `reviews."m31"` added (words only); byte_checks equal; rows added none, removed none; no change but pins in any row (the check list, classes, why and review of every row equal). 70 pin moves in 54 rows: the story's 51 rows (tables.json `rows_moved`, every one moved) and three needs rows Main added since 2827e02 (`needs:xctest-loopback-in`, `needs:xctest-loopback-out`, `needs:xctest-securityserver`), whose pins on macos/LarsalTests, macos/Larsal and macos/Larsal.xcodeproj the pick changes. Each of the 70 moved pins equals its git object at 1fe0781 (proof/pins-check.txt: 0 mismatches) |
| native-expected.txt | `557 19`: E7-S4's 7 new Swift tests (`questionFrames`, `unlockFrame`, `unlockPanelCloses`, `unlockPanelUnlocks`, `questionAnswers`, `hiddenTitle`, `bridgeLockSavesFirst`) on Main's 550; no APP-09 test |
| Wider than the reviewed rows? | No. The one program row has no class and the base profile, as reviewed; no class, check, byte check, need or route is added; pin moves change no grant. Not a reason to refuse |

## The run of record: bac39d2

Two parts with the same tool copy (round 3, levers/run_part3.sh), run by the lead on 2026-12-06 under the owner's 60-minute cap per part. Verify read them and did not rerun them.

| Item | Part A (`--only static,rust`) | Part B (`--only native,docs,fuzz`) |
|---|---|---|
| Root | /private/tmp/larsal-gc-bac39d2-SnGX | /private/tmp/larsal-gc-bac39d2-YIwA (`--part-of` part A) |
| Overall | **PASS** (only static,rust); "tool exit 4" (the tool's code for a passing partial run) | **PASS** (only native,docs,fuzz); "tool exit 4" |
| Time | 2414.0 s of 3600 s; hold wait 0 s (start 05:18:39) | 1249.1 s of 3600 s; hold wait 90.0 s outside the cap (start 06:02:20) |
| Commit, tool | bac39d2 in run-start.json, summary.json and test-names.json; tree `518037f6…`, the commit's; "tool against the commit: equal" (05:21:43); custody 0 changed, 19 executables, 23 tool files | the same commit and tree; "tool against the commit: equal" (06:05:24); the same 23 tool files, `tool_sha256` equal to part A's |
| Grants | 65 rows read, 0 withheld (reviewed commit 1fe0781); failures [], tool drift [] | the same |
| Steps | static 19 of 19 (892.1 s; names PASS, 12835 files; unsafe 677 in 21 crates; advisories, bans, licenses, sources ok); rust 5747 passed, 0 failed, 153 ignored, 191 of 191 programs: workspace 4479/0/126 (165), sync 845/0/20 (17), net 90/0/7 (2), release 288/0/0 (6), release-browser 45/0/0 (1); the 3 ignored tests run alone all passed | native 702.0 s: Swift 557 tests in 88 suites (bundle 557 passed, 0 failed, 0 skipped; database 557 cases, 722 runs, 557 ok); APP-09 19 of 19; kernel rows A1 own 2018, B1 own 1034, G1 own 38, each loss 0; the owner's simulator folder 1983 names, none changed in any attempt; docs 26 passed (214.6 s); fuzz 37 routes, all exit zero, fewest runs 1094, no new route (415.2 s) |
| Baseline | m30's run of record of 4226ade (test-names-4226ade.json, SHA-256 `5437a618…`): 5816 compared, **0 lost, 0 newly ignored, 0 waived**, 84 new; waivers-m31.json (SHA-256 `bce98c9b…`) has 0 rows | the same file: 595 compared, **0 lost, 0 newly ignored, 0 waived**, 7 new (E7-S4's Swift tests) |
| Crash reports | four new, all on purpose: `larsal-2026-12-06-054518.ips` (F-851, fil02's SIGQUIT re-raise inside its run window) and three `larsal_platform` reports of `guard_child` and `prompt_child`; own and not on purpose: none | none |
| Names | test-names.json 5900: 5747 ok, 153 ignored | 602: all ok (557 Swift, 19 APP-09, 26 docs) |

The lead's copies in builds/m31-run/partA and partB (summary.txt, summary.json, test-names.json, run.json, run-start.json, rerun.out, run-quiet.log) equal the run roots' files byte for byte where both exist.

The story's tests in the run, by name and lane (proof/story-tests-in-run.txt): every Rust test the pick adds or changes (one larsal-browser lib test, 49 int02, one int01_setup, one ld308_secret_reader, 24 larsal-ffi lib tests, two larsal-model: 78) and every Swift test it adds or changes (9) is in the run and ok in every lane that runs it: larsal-browser's and larsal-model's in the workspace lane, larsal-ffi's in both the workspace and the sync lane (24 each), Swift in part B. No story test is in a release lane; the release-browser lane's one program, int03, is built from larsal-browser with the story's matching.rs and passes 45 of 45. Program totals in part A: int02 117 ok, int01 103, int01_setup 30, int03 42 ok and 3 ignored (45 ok in release-browser), larsal_browser 8, ld308_secret_reader 1, larsal_model 40, int01_host 14 (`int01_5_quit_signals_end_the_relay_at_once` among them), larsal_ffi 484 ok and 16 ignored (workspace) and 676 ok and 17 ignored (sync); none failed.

## The story's checks

Each check's tests are named with their result in the run of record (lane: W workspace, S sync, B part B; every one ok, none failed or ignored), and with Verify's mutants of the check's defence at bac39d2: the change, applied in the private copy, and the tests it turned red (proof/mutants-b.json, -l.json, -f.json, -x.json). "Survives" marks a gap a Checker found and the lead ruled to E7-S5.

| Check | Tests in the run of record | Verify's mutants at bac39d2 (file:line, change; red tests) | Result |
|---|---|---|---|
| Fill only where the entry fits (INT-02.12, .13; T23, T24) | `t23_t24_int02_12_13_only_e2_reaches_example_com`, `t16_t51_int02_9_21_get_gives_password_and_code_and_records_last_use` (W ok) | X-any-page-fits (vaults.rs:359, a page that fits nothing ranks 1): red t23_t24 and t55_t56 | Holds |
| One-time code fill (INT-02.23; T55, T56; LD-326 (1)) | `t55_t56_int02_23_code_get_asks_and_gives_the_code_only_where_the_entry_fits`, `c1_03_ld326_1_code_get_runs_on_one_work_meter` (W ok) | X-any-page-fits: red t55_t56 | Holds |
| HTTP sign-in options (INT-02.13, .14, .17; T27 to T29, T41, T42) | `t27_t28_t29_int02_13_14_http_sign_in_options`, `t41_t42_int02_17_http_sign_in_asks_unless_s_brw_17` (W ok) | X-http-only-flags (vaults.rs:360, the only-HTTP and not-HTTP flags ignored): red t27_t28_t29; X-http-ask-skipped (vaults.rs:376, S-BRW-17 read as always on): red t41_t42 | Holds |
| Hide from browser (INT-02.12, .21; T52) | `t52_int02_21_a_hidden_entry_is_never_given`, `t23_t24_…` (W ok); Swift `hiddenRowValues()`, `hiddenTitle()` (B ok) | X-hide-ignored (vaults.rs:250, the hide test removed): red t23_t24 and t52 | Holds |
| Skip submit (INT-02.14; T30) | `t30_int02_14_skip_submit_from_the_group` (W ok) | X-skip-submit-own-only (vaults.rs:254, the group's setting not inherited): red t30 | Holds |
| A fill asks where the form host is not allowed; remember (INT-02.17 to .19, .22; T39, T43, T47, T54) | `t39_int02_17_a_form_host_not_in_allow_asks`, `t43_int02_18_remember_allows_the_checked_and_denies_the_unchecked`, `t47_int02_19_a_form_to_another_site_asks_and_remembers_nothing`, `t54_int02_22_an_outside_fill_always_asks_and_remember_makes_it_fit`, `c2_02_int02_18_…`, `c2_05_int02_18_…`, `c2_p1_rows_short_at_the_prompt_turn_never_gives_an_ask_entry`, `v1_int02_18_…` (W ok) | X-fill-never-asks (vaults.rs:382, Allowed without a question): red t39 | Holds |
| LD-308 (6): a saved password never in a plain string | `ld308_6_a_saved_password_never_lands_in_a_plain_string` (W ok, its own program under the base profile), `ld308_6_secret_members_are_read_into_secret_strings`, `strict_syntax` (W ok) | V-json-plain-copy (json.rs:670), V-channel-password-in-value (channel.rs:730), V-save-plain-copy (vaults.rs:1472): each red ld308_6 | Holds |
| Unlock and its panel (INT-02.11; T20 to T22; C2-01, C2-02, C2-04, F-05; F-634) | `t20_…`, `t21_…`, `t22_…`, the four `int02_11_…`, both `c2_01_…`, `c2_02_…`, `c2_04_…`, both `f_05_…` (W ok); Swift `unlockPanelCloses()`, `unlockPanelUnlocks()` (B ok) | V-C2-01-no-count (vaults.rs:870) and V-C2-01-not-counted (prompts.rs:283): red both c2_01; V-C2-02-clear-always (892): red c2_02; V-panel-join (846): red t22; V-yes-trusted (886): red c2_04; V-F-05-first-only (881): red f_05 (keeps the panel); V-vault-id-without-key (829): red t21; V-s-brw-10-ignored (818): t21 **hangs** (stopped at 240 s), red by the hang only | Holds; the S-BRW-10 hang is noted under C2-09 |
| Lock (INT-01.35, .30; T55; APP-02.14, .16; round 1's F-01) | int02 `t55_int01_35_lock_locks_the_shown_vault_only_and_answers_empty` (W ok); larsal-ffi `t55_int01_35_a_bridge_lock_…`, the three `f_01_int01_35_…` (W and S ok); Swift `bridgeLockSavesFirst()` (B ok) | V-lock-every-vault (vaults.rs:909), V-lock-no-association (908): red t55; F-01-no-save (bridge_vaults.rs:199), F-01-no-copy (200), F-01-no-handoff (192): each red its f_01 test; F-01-events-ignored (167) and F-01-failed-save-as-saved (199) **survive** 40 tests | Holds; G-02 and G-01 to E7-S5 |
| A lock of everything (APP-06.27) | `app06_27_a_lock_of_everything_leaves_other_dialogs`, `int02_11_the_panel_has_no_time_limit_and_a_lock_of_everything_cancels_it` (W ok); `c2_03_app06_27_lock_all_closes_the_bridges_unlock_panel` (W and S ok) | F-lock-all-leaves-panel (session.rs:1315): red c2_03 (at its 60 s bound) | Holds |
| logins.save (INT-02.24, .27; T57 to T59, T74; MOD-08.28) | `t57_…`, `int02_24_save_uses_the_given_group_outside_the_recycle_bin`, `t58_…`, `t74_…`, `int02_24_the_icon_is_fetched_only_with_website_icon_downloads_on`, `t59_int02_27_…`, `int02_27_the_picker_ends_with_6_after_60_seconds_or_a_lock`, `f_04_b11_int02_27_the_picker_selects_the_shown_vault` (W ok) | V-url-keeps-query (matching.rs:450): red t57; V-password-placeholder-unchecked (vaults.rs:1786): red t58, then `int02_25_update_checks_the_values_as_a_save_does` hangs; V-size-limit-off-by-one (1774): red t74; V-picker-cancel-6 (1459): red t59; V-save-without-association (1466) **survives** all 117 int02 tests | Holds; the save's association check has no unknown-key test (C2-09, E7-S5) |
| logins.update (INT-02.25; T60 to T64) | `t60_…`, `int02_25_not_now_the_time_and_a_lock_give_6`, `int02_25_mi02_07_masks_a_protected_title`, `t61_…`, `t62_…`, `t63_…`, `int02_25_a_user_name_that_is_a_reference_is_kept`, `int02_25_update_checks_…`, `t64_…`, `c2_05_int02_25_…`, `f_04_b1_mod08_13_…` (W ok) | V-update-never-asks (1596): red t60 and not_now; V-title-unmasked (1583): red masks; V-ref-loop-forever (1802): red t63; V-ref-username-overwritten (1637): red a_user_name; V-not-kept-updated (1549): t61 **hangs**, red by the hang only | Holds; the hang is C2-09's nit (E7-S5) |
| groups.list and groups.create (INT-02.26; T65, T66; INT-01.40) | `t65_…`, `t66_…`, `int02_26_the_group_question_ends_with_6_after_60_seconds_or_a_lock`, both `f_03_…` (int02 and the larsal-browser lib test), `f_04_b5_…`, `f_04_b7_…` (W ok) | V-create-without-yes (1720): red t66 and the group question | Holds; F-08 (a `vault` naming no usable vault) to E7-S5 |
| One dialog at a time (INT-02.15; T31, T32) and the window's answers (F-02) | `int02_15_e7s4_dialogs_wait_their_turn`, `t31_int02_15_two_sessions_get_one_prompt_after_the_other`, `t32_int02_15_the_17th_waiting_request_gets_42` (W ok); `f_02_int02_25_27_each_answer_of_the_window_reaches_its_request` (W and S ok); Swift `questionAnswers()` (B ok) | V-C2-01-not-counted (prompts.rs:283): red both c2_01; F-yes-no (bridge_vaults.rs:400), F-pick-deny (412): red f_02 | Holds; C2R2-01 with R2-03 (the line's race) to E7-S5 |
| Notices (INT-01.46; T63; F-881, F-886, C1-04) | `t63_int01_46_a_lock_and_an_unlock_reach_the_proven_session`, `c1_02_…`, `c1_04_a` to `c1_04_d`, the four `f886_int01_46_…` (W and S ok) | F-unproven-gets-notices (browser.rs:94): red t63; F-shown-same-vault-sends (session.rs:259): red all four f886 | Holds |
| The test seam (F-885, C2-07) | `c1_08_c2r3_06_an_unknown_line_tells_its_first_word_only`, `c2_07_the_seam_reads_its_input_one_byte_at_a_time`, `c2r3_05_…`, `ld556_…`, `ld611_…` (W and S ok) | F-seam-echo (browser_seam.rs:135): red c1_08; F-seam-buffered (200): red c2_07; F-seam-stdin-lock (249) **survives** 7 tests | Holds; G-03 to E7-S5 |
| E7-S2's carried gaps (F-634, F-636, F-637) | F-634: t21, t22 above; F-636: `t02_int02_1_a_created_value_not_in_iso_8601_comes_as_stored` (W and S ok); F-637: Swift `everyKindIsProtected()` (B ok) | F-634: V-vault-id-without-key, V-panel-join red; F-636-cut (vault_settings.rs:57): red t02_int02_1; F-637 is Swift (no Rust mutant) | Closed |
| INT-01.6 (F-883) | `int01_6_a_folder_others_may_write_is_in_the_way` (W ok) | V-F-883-other-bit-only (server.rs:171): red int01_6 | Closed |
| AT-F01 No association | `later_requests_check_the_association_then_answer_12` (W ok) | X-later-no-association (vaults.rs:2071, the `usable` check of later requests removed): red; V-save-without-association survives (above) | Holds for every request but the save's own check, which is right by reading and by Checker 2's probe P2 (C2-09) |
| AT-F02 Replay | `t39_replayed_box_gets_plain_error_41_and_runs_once`, `t40_reply_sent_back_as_a_request_gets_plain_error_41` (port and safari, W ok) | X-replay (channel.rs:565, the nonce set not read): red both t39 | Holds |
| AT-F03 Wrong keys | `t84_short_proof_other_nonce_or_wrong_content_gets_error_8`, `t45_…`, `t47_copied_…`, `t72_…`, `t80_…`, `t82_…` (port and safari, W ok) | X-proof-content (channel.rs:716, the proof's `ct_eq` dropped): red both t84 | Holds |
| AT-F04 Silent association | `t12_int02_6_deny_gives_6_and_writes_nothing`, `t01_t07_int02_1_4_…`, `t09_sr16_a_lock_closes_the_connect_dialog_and_writes_nothing` (W ok) | X-connect-deny-writes (vaults.rs:718, Deny read as Connect): red t12 | Holds |
| AT-F05 Lookalike sites | int03 `t86_at_f05_lookalike_sites_never_fit` (W ok; release-browser ok), int02 `t86_at_f05_lookalike_pages_get_15`, `t75_int02_19_hosts_without_a_registrable_domain_compare_whole` (W ok) | X-lookalike-below (matching.rs:620, the whole-label test dropped, so a host that merely ends with the parent counts as below it): red int03 t86 | Holds |
| AT-F06 Foreign frames | `t46_at_f06_int02_19_a_frame_of_another_site_always_asks_without_remember`, `t47_int02_19_…` (W ok) | X-frame-same-site (vaults.rs:341, the frame test removed): red t46 | Holds |
| AT-F07 Flood | int01 `t59_int01_44_the_9th_request_in_flight_gets_42_while_8_wait`, `t60_seventeenth_connection_is_closed_at_once`, `hellos_over_20_a_second_close_the_connection`; int02 `t59_int01_44_a_session_has_at_most_4_requests_waiting`, `t32_int02_15_the_17th_waiting_request_gets_42` (W ok) | X-in-flight-9 (channel.rs:39, MAX_IN_FLIGHT 8 to 9): red int01 t59 | Holds |
| AT-F08 Wrong passkey | Passkeys are E7-S5's. Today every `passkey.*` request gets the association check, then 12, before any prompt: `later_requests_check_the_association_then_answer_12` (W ok) | X-later-no-association: red | The present refusal holds; the check proper (28 or 18 before any prompt) is E7-S5's |
| The four frames (LD-479) | Swift `questionFrames()`, `unlockFrame()` (B ok) | Swift only, no Rust defence; the Builder's and Checker 1's Swift mutants | Rendered, not compared by the tool; W-22 open |

## Verify's own runs

Private clone `file:///Users/josephilhan/Documents/Code/larsal` (`--no-hardlinks`), candidate-m31 fetched and bac39d2 checked out (source/); a second clone at 2827e02 for the patch proof (apply/); a third at bac39d2 for builds, runs and mutants (probe/), clean at the start and after every chunk (`git status --porcelain` empty). Built under compile.sb, cargo offline, `--locked`, 3 jobs, CARGO_HOME empty at start (the repository vendors every crate). Tests run under run-key.sb with `env -i`, TMPDIR `<root>/run/tmp/`, LARSAL_TEST_HIDDEN=1 and LARSAL_TEST_INSTANCE_DIR `<root>/run/instance`. Each build and each batch started only once neither BUSY-native nor HOLD-native-quiet was present (scripts/marks.sh, 30 s polls, at most 75 minutes).

| Step | Time (2026-12-06) | Result |
|---|---|---|
| Build | 06:36:57 to 06:40:06 | `cargo test --no-run --offline --locked -j 3 -p larsal-browser -p larsal-ffi -p larsal-bridge -p larsal-model --lib --tests` under compile.sb: exit 0 |
| Mark wait | 06:43:22 to 07:20:22 | BUSY-native of another root (74 polls); nothing started until it was gone |
| Baseline at bac39d2 | 07:20:22 to 07:20:55 | int02 117 passed; ld308_secret_reader 1; int01_setup 30; int01 103; larsal_browser 8; larsal_model 40; larsal_ffi (bridge_vaults, browser, session, t02_int02_1) 41; each 0 failed. int01_host 13 passed and `int01_5_quit_signals_end_the_relay_at_once` failed (int01_host.rs:400): Verify's runs start from a detached shell whose SIGINT is ignored, and the relay inherits it (round 1's INT-01.5 note, F-09). It passes in part A |
| Mutants, chunk b (vault side) | 07:20:56 to 07:41:36 | 21 mutants: 18 red by a failing assertion, V-password-placeholder-unchecked red (t58) then a hang, V-s-brw-10-ignored and V-not-kept-updated red by a hang only, V-save-without-association survives (expected). One build waited on BUSY-native 07:26:29 to 07:33:59 |
| Mutants, chunk l (LD-308 (6), F-883) | 07:41:36 to 07:41:53 | 4 mutants, 4 red |
| Mutants, chunk f (larsal-ffi) | 07:41:54 to 07:49:09 | 14 mutants: 11 red; F-01-events-ignored, F-01-failed-save-as-saved and F-seam-stdin-lock survive (expected) |
| Mutants, chunk x (the base rows, AT-F01 to AT-F08) | 07:49:13 to 07:51:05 | 13 mutants, 13 red |
| After | 07:51:05; 07:56:29 | probe/ restored after every mutant (SHA-256 of the file equal to its bac39d2 blob) and clean (`git status --porcelain` empty, HEAD bac39d2); no process of Verify's left running; the 31 anchors of the proposed rows each found once at bac39d2 (proof/anchors2.txt) |

Each mutant ran only the tests named for it (a name filter on one program, at most 240 s, then a stop of the test process group Verify started); proof/mutants-*.json gives each one's change, line, build exit, the tests run and red, and the restore.

## The four dialogs (LD-479, W-22, W-08)

The four frames (`e7-s4-unlock-panel`, `e7-s4-update-question`, `e7-s4-group-question`, `e7-s4-vault-picker`) and the four Swift views were rendered offscreen in light and dark by the Builder (builds/e7s4/r2/proof/r2/renders and renders-swift; hashes below); Checker 1 and Checker 2 each rendered the Swift views again from their own native runs and read every PNG: the words are the card's (MI02-04, MI02-07, MI02-08, MI02-09 and APP-06's unlock words), no view shows a password, the panel has no vault switcher, and the picker selects the shown vault. In m31's part B, `questionFrames()` and `unlockFrame()` (the views' words and parts against the frames') pass. Verify ran no Swift and compared no pixels. The frames are proposals pending the owner's OK (W-22) and the live dialogs' visible Mac QA is the owner's (W-08); both stay open (F-1070).

## The open and carried rows

| Row | Severity | Judgement |
|---|---|---|
| F-634, F-636, F-637 (E7-S2's carried gaps) | Low, Low, Info | Closed: each with a test ok in the run; Verify's mutants V-panel-join, V-s-brw-10-ignored, V-vault-id-without-key (F-634) and F-636-cut red; F-637 is Swift (SM-V1c, red in the Builder's mutant run) |
| F-880 to F-886, F-891 (E7-S6's notes) | Medium (F-880), Low, Info (F-891) | Closed: tests ok in both lanes; Verify's F-unproven-gets-notices (F-881), V-F-883-other-bit-only (F-883, which survived in E7-S6's Verify), F-seam-echo and F-seam-buffered (F-885), F-shown-same-vault-sends (F-886) red; F-880's four tests and their timings are the Builder's and Checker 2's (C1-04: page() 0 ms, lock 0 ms, stop() 26 ms) |
| Round 1's F-01 (the bridge lock skipped APP-02.16's save) | Medium | Closed by round 2 (new row F-1060, closed). F-01-no-save, F-01-no-copy and F-01-no-handoff red |
| R2-01 (Checker 1; F-1061) | Low | Real, by reading at bac39d2: crates/larsal-browser/src/vaults.rs `create` defaults its reply to `Err(code::NOT_MADE)` (17) while `save` defaults to `Err(code::LOCKED)` (1), so a lock after Create answers 17. No card or ruling fixes the code for this race and no test pins it; nothing is made or leaked. E7-S5 (the next story in vaults.rs) |
| G-01 (Checker 1; F-1062) | Low | Real: Verify's F-01-failed-save-as-saved survives every bridge_vaults, browser and session test. A failed save would lose the change without a recovery copy; the code is right today. E7-S5 |
| G-02 = C2R2-02 (F-1063) | Low | Real: Verify's F-01-events-ignored survives (the OnceLock `events()` is never set in tests); Front.swift's `WindowEvents.lockVault` has no test. The code is right today. E7-S5 |
| G-03 = C2R2-03 (F-1064) | Low | Real: Verify's F-seam-stdin-lock survives every `browser_seam` test. Debug builds started by a test only. E7-S5 |
| C2R2-01 with R2-03 (F-1065) | Low | Real, by reading prompts.rs `ask` (make() between two takes of the line) and `cancel_unlock` (cancels only `Some(Unlock)`); Checker 2 reproduced it (2 to 10 in 3000 tries; deterministic with P6). Not blocking: the window is inside one request, the user's lock cannot be timed by an extension, and the panel unlocks nothing without the password. E7-S5 |
| C2R2-04 (F-1066) | Info | Real: MI02-08 shows the extension's group path as sent (line breaks, a bidi control). Only an associated extension can send it, and Cancel gives 6. E7-S5 decides the shown form |
| R2-02 | Info | Allowed by ruling C2-01 (an unlock after a lock of everything that joins an older round gets 6 with no panel). No row |
| C2-09 = C2R2-05 (F-1068) | Info (nits) | Real: V-not-kept-updated turns t61 red only by a hang, and so (Verify's observation, added to the row) do V-s-brw-10-ignored (t21) and V-password-placeholder-unchecked (`int02_25_update_checks_the_values_as_a_save_does`, after t58 fails); V-save-without-association survives the whole int02 suite (no unknown-key test for save, update, groups.list, groups.create); F-886's no-key session is covered through T63 only. Checker 2's probe P2 shows the code right (8, no dialog, no change). E7-S5, as ruled |
| F-08 (F-1067) | Info | Real: `groups.list` and `groups.create` with a `vault` naming no usable vault use the shown vault; INT-01.40 row 18 reads as 18. E7-S5, with a card edit |
| F-09 and round 1's INT-01.5 note (F-1069) | Info | Real, test environment only: crash reports of other processes during a Checker's run (none counted as own and not on purpose in m31's runs); the relay inherits an ignored SIGINT from a detached launch. `int01_5` passes in part A. The lead (test environment) |
| W-22 and W-08 | Info | Open: the owner's OK of the four frames and the visible Mac QA of the four dialogs (F-1070) |
| Checker 1's note on F-01's file job and vault menu | Info | Accepted by the lead (m31 lead row 2, LD-1084), checked in `bridgeLockSavesFirst()`. No row |

None blocks this story. E7-S6b (the URL scheme) edits none of these files, so every carried row goes to E7-S5, the next story that edits vaults.rs, prompts.rs, int02.rs, larsal-ffi's bridge and seam, and the Swift questions.

## Limits of this signature

1. **No Swift run and no Swift mutant.** Verify may not run swift or xcodebuild; the Swift side (the panel, the questions, `lockAutomatically`, `WindowEvents.lockVault`) is proven by part B's run and by the Builder's and Checker 1's Swift mutant runs, which Verify read but did not repeat.
2. **The four dialogs' visible QA** (W-08) and the frames' approval (W-22) are the owner's; Verify read the Checkers' renders' words, not pixels.
3. **C2R2-01's race and R2-01** are judged by reading and by the Checkers' probes; Verify did not repeat the probes.
4. **Verify's guard.** Verify's compile and run profiles are the ones of builds/pause-2026-11-07/e16s7b-build/profiles with only the root paths changed.
5. **arm64 only**, offline. The run's own stated limits apply (the yanked status of the audited crates is not proven).
6. **Power and load.** Every build and test run of Verify's was on AC power, the battery 100% and charged, powermode 0 (06:36:57 to 07:51:57); the load average rose from about 8 to 46 during chunks f and x from other agents' work, which lengthens time-bound tests but changed no result. At 07:56:29, after the last run, the Mac was on battery (100%, discharging) with powermode 2. The run of record's power is the lead's to state.
7. **The extension side** (E7-S7h) is reached only through larsal-browser's test client; AT-F01 to AT-F08 through the real extension are E7-S7m's, so SI-10 to SI-12 stay "todo".

## Evidence

Checkpoint paths are under /Users/josephilhan/Documents/Code/larsal-checkpoints/resume-2026-11-06/; Verify's under its root /private/tmp/larsal-m31v-e7s4-el8l55jF/. proof/mutants-*.json hold each mutant's change, line, build exit, tests run and red, and its restore; logs/mutants/ holds each mutant's test output (52 files).

| Kind | File | SHA-256 |
|---|---|---|
| Input (checkpoint) | builds/e7s4/r2/fix.patch | `1beed2283448d6566749d744a58196bd464f36266038e309d33e4c69f6f81551` |
| Input (checkpoint) | builds/e7s4/r2/round2.patch | `932948ed3b5909ba54bea59ce09119baaaa13adaf3828175206d3dbfc7f767b6` |
| Input (checkpoint) | builds/e7s4/r2/source-seal.json | `d540f6e003b8cbeb30030e6ad54e82d2c95227e0bf2ae4fd1007824d90ef6e90` |
| Input (checkpoint) | builds/e7s4/r2/CANDIDATE-NOTES.md | `1eda7e5bb67aa5670bb83438277408fc7b39a045746089fbe5f67d0d32790402` |
| Input (checkpoint) | builds/e7s4/r2/NOTES.txt | `5f06675b2a832772375e1b545d3e285870e20d0849de7672f5d0c6c35504642b` |
| Input (checkpoint) | builds/e7s4/r2/proposed-cards.md | `18ba6fcd599f94b6201dcdaed78181054e2f186ce552ed03d8e8cb8cbc302941` |
| Input (checkpoint) | builds/e7s4/r2/proposed-LD.md | `315be4725d5ba397e9293c97e08ccd9a5af4fbcf256e67af50f07aa114642872` |
| Input (checkpoint) | builds/e7s4/r2/proposed-findings.md | `903061a63f4b1a784a9801c432eb91dfbb79e99873a79ac3456ec49d8418fd19` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/tables.json | `8d99cd0ce5f840d4e425687910f26f25b12e64a139b94d197552a457450c81bc` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/mutants-r2.md | `7b6ff63e39bf9edebd94b8f1ab1fc1ef7437205bda39b913912143313f4c79cf` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/merge-tree-final.txt | `2f62d1fb543ef0ea90f499e51125c029eacd960b3d7443595ca29fbd11141b16` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/sunlen-proof.log | `248f4a7eb9d180a88fbfe22d8b7700f2c729ac9f99d0c6ff9d6e97613120d7e6` |
| Input (checkpoint) | builds/e7s4/r2/results-r1206/built.json | `bc306f84b76e535181238944dea4040136b23bcbd13f5398ad58a57d89ac2033` |
| Input (checkpoint) | builds/e7s4/r2/results-r1206/c1.json | `1931936c9434f2f526228bc4ca2e9fc9e544898b88ef9f4c8329fa6a2bd6525f` |
| Input (checkpoint) | builds/e7s4/r2/results-r1206/c1-report.md | `8c785b76a6ece16e89a7b805f284774f9086c2681438f83f27b529045a91b329` |
| Input (checkpoint) | builds/e7s4/r2/results-r1206/c2.json | `91f7294406c237c8d089400b743f902348aa12789d0f49280ea3f501d2f51763` |
| Input (checkpoint) | builds/e7s4/r2/results-r1206/c2-report.md | `91308bcfc1e5b82bb6c07deb6e58f6388067d10ef08468e27507e605c4e81614` |
| Input (checkpoint) | builds/e7s4/r2-rulings.md | `ec2b0e6d247a1e394b1c75af80b095d23604fdbda94245a1091cc130d6f4f53f` |
| Input (checkpoint) | levers/e7s4.js | `e87d6cdd3a6babb117865a031a3ea7be1a0d2b150f9889b7227b21abb5bc9a99` |
| Input (checkpoint) | builds/records-m31/build.txt | `8dbec59be2083897e1be3139126fd4df9ec390cf5502c559a1629ccd2c0cc8ef` |
| Input (checkpoint) | builds/records-m31/verify_tables.txt | `c1aeb22d7ac0f99550c01e7a7ec772a984628a83dad7f633a169d5bdea46b3b0` |
| Input (checkpoint) | builds/records-m31/names.txt | `4ffb6fb10d531773ab5c6a6807a20255e3b57045776bbc52d21c48bbdcc493b3` |
| Input (checkpoint) | builds/records-m31/lanes.txt | `efc3d3234d4f49a88fa6c2c161e7e4e1fb9ceb142351d7ef65fedd34d200857c` |
| Input (checkpoint) | builds/records-m31/lint.txt | `5e270bebc59d6cbe6a619fd768a2b69c2cdaf7ebdd26c96526b5352ce540fab1` |
| Input (checkpoint) | builds/records-m31/testscan.txt | `e13d9ebab421e5e3039248c38a2e4c5507fb2aacd7211f1128b532a3737d8755` |
| Input (checkpoint) | builds/records-m31/waivers-m31.json | `bce98c9b4945510fa4c0a1c9bcc79572ceac58595fc8a47274aa5cceba8235e7` |
| Input (checkpoint) | builds/records-m31/lead-rows.md | `ecebe64d7382575450b485e08f3537ad98b0c8495bb856d402fcfbca4189c6c4` |
| Input (checkpoint) | test-names-4226ade.json | `5437a618e6d93e557e08c8d1bf12543219b446fb7e4cefb9ca0a6f9367baf4a0` |
| Input (checkpoint) | builds/m31-run/partA/summary.txt | `5d0cf04c88b53d9bb47f171cbfce33717e87eb46bfc2ef34e601e71120a297de` |
| Input (checkpoint) | builds/m31-run/partA/summary.json | `31280cf0c2fd703d9d044cd3f1d5aa455db3565486cb88ab76a12933b8ad845c` |
| Input (checkpoint) | builds/m31-run/partA/test-names.json | `403ba1abe119de1944c513b762cfebc05c813626356c57b9b6ead63dd12d362f` |
| Input (checkpoint) | builds/m31-run/partA/run.json | `c9db8db4264f1cfb0a84f8228979c98d1530f999d1178c73c8eae31a03353878` |
| Input (checkpoint) | builds/m31-run/partA/run-start.json | `ac9a918cf775c42c6eb9c391a6ea1f714a6d4ae098b39011b17cd9b762de0516` |
| Input (checkpoint) | builds/m31-run/partA/rerun.out | `1c8d5b8a615a833c5233afc5e26b009bce9477c3b888864b8d3eb76ea89779c8` |
| Input (checkpoint) | builds/m31-run/partA/run-quiet.log | `e492e0bf5832e61009891d550eb389ad6d48045c91a12c8696fa7ef3f40ffb53` |
| Input (checkpoint) | builds/m31-run/partB/summary.txt | `d5e6ab2871f44870e2b5415fb676feaa5173490ff17a478344543809b7b9da29` |
| Input (checkpoint) | builds/m31-run/partB/summary.json | `9ebb44ea4f8e5056b7135265ae6fbe69cb7bf4ede70e6738efe93d5489ba7424` |
| Input (checkpoint) | builds/m31-run/partB/test-names.json | `b0b5255e270d40c78a41d8b4bce2639d3de0e7c58f5fcbf1cca8f33dd3a7bbcf` |
| Input (checkpoint) | builds/m31-run/partB/run.json | `b05f4c7ac97436a1808f21cd03f0355b779ee68f7b598958f785c174e306779d` |
| Input (checkpoint) | builds/m31-run/partB/run-start.json | `1249ead28de183c633e2f798be5bc96af38507e69d3fce44346cfa425d155ae5` |
| Input (checkpoint) | builds/m31-run/partB/rerun.out | `ce09b4c30c3fc5ac9f7a4799b7b06fae992aab67a861a3fbd351f55676a53172` |
| Input (checkpoint) | builds/m31-run/partB/run-quiet.log | `90febe57b9ef7337fc0e3f1b12cef5ad8b92a10fba5ca17a8347cd21c9ca9500` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders/dark/e7-s4-group-question.png | `5f8d4984a2c7d6012b07153b28c230ff975f5e7249d90475e14bbc586156a593` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders/dark/e7-s4-unlock-panel.png | `caa6d7fd8de7688a10cd858ea20efda6306ee9a794fad391aab78e3f5477238c` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders/dark/e7-s4-update-question.png | `5f5d70666d844a1e4ba3e48d9c5bf990440e4efc316693bdd019a98ae140b2ce` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders/dark/e7-s4-vault-picker.png | `b74ca3d9db6befa5aa7c7f5b0ed7998a11144adf36edbad687038d44f59acd04` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders/light/e7-s4-group-question.png | `d83a79aa92c37c31ad8ec2dbd6dc82ca52e62570f46f71d472d2c76d4f3bb830` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders/light/e7-s4-unlock-panel.png | `a045e60c81c9b558d9df40f58255693421edbcca0afd69e1732812287499263c` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders/light/e7-s4-update-question.png | `74b488ab00a0e67fe9007d35b569970a0e91a55438b98cf4abeded209ae4232a` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders/light/e7-s4-vault-picker.png | `03e61bcfa913d3df787f1181a7bae4e4b9b858bd8dce58b8b3e67a515c63ea54` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders-swift/dark/e7-s4-group-question.png | `7b043a099ab5b9a700378180aa93da3d7cad0bb38542f47d39c6c9d63b33656e` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders-swift/dark/e7-s4-unlock-panel.png | `6fddfa9cecec8a30ad1e4ed665120917b47c33ee28bae90e31654c8bae7b991d` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders-swift/dark/e7-s4-update-question.png | `21256717984fc4267aa53f93265ad0ff800e8bf958c6651ca7c8e74a78021798` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders-swift/dark/e7-s4-vault-picker.png | `651c5cf57ec04d0e6ef6aec13b37510b2c12b5320f7493ff99a75a20fbdd85b7` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders-swift/light/e7-s4-group-question.png | `ee53bc1dba193d4f434f3bc809e35f2cfbbdf332d4fbba16722e02e2984b9bfc` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders-swift/light/e7-s4-unlock-panel.png | `8a6d3d35fc8f3b35677396f18b3030be4c37829be2b3c5187a4a35e4580c166b` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders-swift/light/e7-s4-update-question.png | `9bc3c64a8c38f3b23570e7abcf94e2374b0f039d43cdd883984ce28505ee4d8d` |
| Input (checkpoint) | builds/e7s4/r2/proof/r2/renders-swift/light/e7-s4-vault-picker.png | `4edf0d1812a3445517393574df1b2d6e1111b9596e5f73bd3c163c6b293a7e55` |
| Run of record, part A | /private/tmp/larsal-gc-bac39d2-SnGX/run-start.json | `ac9a918cf775c42c6eb9c391a6ea1f714a6d4ae098b39011b17cd9b762de0516` |
| Run of record, part A | /private/tmp/larsal-gc-bac39d2-SnGX/summary.json | `31280cf0c2fd703d9d044cd3f1d5aa455db3565486cb88ab76a12933b8ad845c` |
| Run of record, part A | /private/tmp/larsal-gc-bac39d2-SnGX/summary.txt | `5d0cf04c88b53d9bb47f171cbfce33717e87eb46bfc2ef34e601e71120a297de` |
| Run of record, part A | /private/tmp/larsal-gc-bac39d2-SnGX/test-names.json | `403ba1abe119de1944c513b762cfebc05c813626356c57b9b6ead63dd12d362f` |
| Run of record, part B | /private/tmp/larsal-gc-bac39d2-YIwA/run-start.json | `1249ead28de183c633e2f798be5bc96af38507e69d3fce44346cfa425d155ae5` |
| Run of record, part B | /private/tmp/larsal-gc-bac39d2-YIwA/summary.json | `9ebb44ea4f8e5056b7135265ae6fbe69cb7bf4ede70e6738efe93d5489ba7424` |
| Run of record, part B | /private/tmp/larsal-gc-bac39d2-YIwA/summary.txt | `d5e6ab2871f44870e2b5415fb676feaa5173490ff17a478344543809b7b9da29` |
| Run of record, part B | /private/tmp/larsal-gc-bac39d2-YIwA/test-names.json | `b0b5255e270d40c78a41d8b4bce2639d3de0e7c58f5fcbf1cca8f33dd3a7bbcf` |
| Verify proof | proof/anchors.txt | `77c864648b95038072ad17052ad3e2b7ed72c56c74822921f7e1ac8769d00bb4` |
| Verify proof | proof/anchors2.txt | `82745e29939b18a3df6a165e6c634405be81ec39ac679d055855fc7533d1a6c4` |
| Verify proof | proof/approved-paths.txt | `3d55ff8488c512f7366407c106b7b05ad5e77dc81f15c77b51f6e726f740e49f` |
| Verify proof | proof/check-tests-in-run.txt | `613524c3a1dc880f36b2408944e07c360f104b6eec956584085b8205e48fb520` |
| Verify proof | proof/commits.txt | `20ac16821f2fcd59c8752d9d38ad43d0c296cb5a1fea7f8635dc4e616466bc9c` |
| Verify proof | proof/evidence-sha256.txt | `f8b1db0509a1d7660e49686ce5289d664dd5992ca39221e991d66518471c4146` |
| Verify proof | proof/mutants-b.json | `a67fbf89955c1f27d3df0e27e6cd28c512047ee3273fbf299c47c13897befecd` |
| Verify proof | proof/mutants-f.json | `1a4362f42955c55ff5fac3a2ffa71bc2fba76e74d2d9a8f65821027e341ed054` |
| Verify proof | proof/mutants-l.json | `a51534a92a01d23da94d9eb60adca6ddebb4ce034aa0313cfc5bd3398274669a` |
| Verify proof | proof/mutants-x.json | `9598eeb766292d12289fe25e43862c11664432ac0a11922498efd25f60518017` |
| Verify proof | proof/patch-proof.txt | `37a33d754acc44e8bce9da1d9e67f884c5eed8323d66ef3cb3777e6c12bcd1bb` |
| Verify proof | proof/pick-blobs.txt | `4ba1aa747693f46854d7cbb1588a3c12c3c1fcdd5746f13b27595b29caa36274` |
| Verify proof | proof/pick-paths.txt | `3d55ff8488c512f7366407c106b7b05ad5e77dc81f15c77b51f6e726f740e49f` |
| Verify proof | proof/pins-check.txt | `8b6f4100894abcf05aefd600edad973263a60a1cb1f6481a05f2ed524d123e99` |
| Verify proof | proof/story-tests-in-run.txt | `a6f769178fb67a5e3b6ecb9432932a639a776e866b9cd51d7c1be445a79a61fd` |
| Verify proof | proof/tables-compare.txt | `e9e55e94616e7b6eb7d14cb6d2a49bfde6c0e893845fc2e668b8dd0d6956e0a2` |
| Verify log | logs/baseline.log | `1eac3be5a3b311bee17c16c100ce93d8263f663e392732bc5d49c64c66b286e7` |
| Verify log | logs/build0.log | `e7b7be1263391ec5bd0464d197e176f6ec63a1654d64522fc277a55726b510e9` |
| Verify log | logs/chain.log | `0db3ffe79479fea695611f11d30f9745cf1dc8e3bf135cd6dcac626c4d6370c3` |
| Verify guard | profiles/compile.sb | `8cc07c8c69596998e93c30b6ecd95a9221efa70e352525081c4fe1f696a9e760` |
| Verify guard | profiles/run-key.sb | `5ac8c1107e18549b81b7a86fb3b2760c971ea3dc8909c32de78a26465f47a9f8` |
| Verify script | scripts/anchors.py | `4761e02ffe6bc5d2997dab5291f60094a94d553ca86cba3ed5ce9a02369fb4f4` |
| Verify script | scripts/anchors2.py | `e4d2de55778e674187fc3a9abc43e5df485ffa44880b887747c42e1156ef8162` |
| Verify script | scripts/cargo-step.sh | `5ecfbb21c9019d5dfa28e46fcc6c46eb2ed42e26d5e69e19566a12ce2e00bb47` |
| Verify script | scripts/chain-x.sh | `d4ae2cdaa480f41ae245a72ee4a1a64af25497b98068b99c6f057e207115d2ea` |
| Verify script | scripts/chain.sh | `740919aafdb6a7795a7940b60020f48dc4ff4edf3eaeb1dd84dfc635bde23d44` |
| Verify script | scripts/marks.sh | `d8d4508ed86f11c1cc9da5b179cf7ee70d4c2b797dc66ea6fda4148166003550` |
| Verify script | scripts/mutants.py | `f5583be550c3bf4552cfd31d478d080a6e6535a009f01f374373565cb7b98c7d` |
| Verify script | scripts/run-tests.sh | `86f85b8dbbba8ff7a47c6bc60b8e2c075c7eafd187d439ae45f1541b661035f2` |
| Verify script | scripts/story_tests.py | `0007f33a30be9369d2246c02d467ffc75541b1e03fe9317ba0f742d173add5c4` |

## Report end

- Story: E7-S4. Verdict: signed with limits at bac39d2.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E7-S4-fill-save-and-update.md`.
- Proof: this page; the run of record at /private/tmp/larsal-gc-bac39d2-SnGX and /private/tmp/larsal-gc-bac39d2-YIwA (Overall PASS each; Rust 5747/0; Swift 557; APP-09 19; docs 26; fuzz 37; 0 lost; 2414.0 s and 1249.1 s); Verify's runs above.
- Open: R2-01, G-01, G-02, G-03, C2R2-01 with R2-03 (Low), C2R2-04, C2-09 and F-08 (Info) to E7-S5 (F-1061 to F-1068); F-09 and the relay's SIGINT (the lead, test environment; F-1069); W-22 and W-08 (the owner; F-1070).
- Next step: the lead puts this page at `security/parity/E7-S4-fill-save-and-update.md` and, in m31's records commit, sets E7-S4's status, applies the card and architecture edits, adds the LD and findings rows (E7-S4-proposed-rows.md: LD-1064 to LD-1082, F-1060 to F-1070), and runs the name guard.
