# E23-S4 Encrypted folders in the Mac app: Verify sign-off

Story: E23-S4 (plan/epics.md). Cards: FIL-05 (the folder screens) and FIL-06 (limits, conflicts and crash safety), with the FIL-04 format rules the window uses. Decisions: the lead's E23-S4 rulings of rounds 1 to 15 (round 12's premise; round 13's V0 to V8; round 14's W1 to W6 with W1a and W1b; round 15's T1 to T5), m41's lead rows 1 to 15, and LD-340. Checkers: Checker 1 and Sensitive Checker 2, over fifteen rounds. In round 15 both gave APPROVE_EXACT_CANDIDATE.
Date: 2026-12-13.
Role: Verify (Sensitive), one pass on the m41 landing. Verify checked the commit the run of record ran, `706d0c106503f0791503117ec4bc2b64458ef244` (candidate-m41), from a private clone. It checked:
- the carried patch, the pick, the two lead fixes and the tables commit;
- the lead's guarded run of record, in two parts;
- E23-S4's tests by name, and round 15's answer on test time;
- its own reruns: three named mutants of round 14, fix 2's mutant and variant, and one mutant of its own for C2R15-01.

Verify changed no project file and made no commit. It ran no xcodebuild, swift, swift-format or SwiftLint, and built or launched no app. The run roots under /private/tmp do not last, so this page copies what must survive. Durable copies are in the lead's checkpoint folder: builds/m41-run/ and builds/e23s4-verify/.

**Result: signed with limits.** Commit `706d0c106503f0791503117ec4bc2b64458ef244` sits on Main `df31a71d990279af218286adb8079f90a12d0a17` as four commits:
- 8d5ceb6: the story's round 15 pick;
- d14443f: lead fix 1, the lint;
- 9cd0fdc: lead fix 2, the order in the Keep Both test;
- 706d0c1: the guarded tables.

Both parts of the run of record read **Overall PASS**:
- Part A: Rust 6323 passed and 0 failed in 204 programs; 2599.9 s.
- Part B: Swift 633 of 633, APP-09 19 of 19, docs 26, fuzz 41 routes; 1331.2 s.
- Both parts lost 0 names, none became ignored, and nothing was waived.

The larsal-folders lib program took 38.9 s, against 820.2 s in m37's run. Every E23-S4 test passed in the run, by name. Each of Verify's mutants turned its named test red. The fix 2 variant passes 30 of 30 runs, and the original test fails 5 of 5 under the same variant.

Limits:
- Mac QA against the frames, light and dark, waits for the owner's go (W-08, LD-363).
- Some FIL-05 and FIL-06 cases are not built. Each has its own row.
- The 100 ms cancel figure is not measured on this code (V-2).
- Nothing but the compiler keeps the test-only flush seam out of a product build (C2R15-01, proven by Verify's mutant).

Nothing Critical or High is open.

## The whole difference

| Item | Result |
|---|---|
| Base | Main `df31a71d990279af218286adb8079f90a12d0a17` (m40's records on d64ff5e). E23-S4's base `91a7377e797b2198bdb482f3c9550785925c8317` is an ancestor of Main, and Main is an ancestor of the top. `main..top` holds 4 commits |
| Commits | `8d5ceb681b47797402a259e9f2866a29ccb66544` (feat, E23-S4), `d14443fb9b8c69fc12ca7f5b8a801f022125188a` (fix 1, m41), `9cd0fdcb4906d728125808d4806e4048bf22f228` (fix 2, m41) and `706d0c106503f0791503117ec4bc2b64458ef244` (the tables). Each commit's parent is the one before it. Author and committer are Joseph Demirian <hello@JosephDemirian.com> on all four, with no trailers |
| The reviewed patch | Round 15's fix.patch has SHA-256 `ecb75e8079a84cbd4457d3f193ce9efb678737d4e0e6a612ca0cbf818e9e6248`. Verify made it again from the round 15 bundle (`git diff --binary 91a7377 ee06869`), and the two are byte for byte equal. `git apply --cached` on a temporary index of 91a7377 writes tree `72c075ad8ba3f515ee6cdd5c697957cbb07f71e3`, which is the approved head's tree. Round 15 alone (93e104d..ee06869) is round15.patch, `81dd33d7…`, the one Sensitive Checker 2 reviewed |
| The pick | 8d5ceb6 changes exactly the story's 63 paths. 51 of them Main did not change after 91a7377, and each holds the approved head's blob and mode (0 differ). Main also changed the other 12: Cargo.lock, Cargo.toml, crates/larsal-ffi/API.md, crates/larsal-ffi/Cargo.toml, crates/larsal-ffi/src/lib.rs, crates/larsal-ffi/src/session.rs, macos/Larsal.xcodeproj/project.pbxproj, macos/Larsal/Glyphs.swift, macos/Larsal/MainWindowModel.swift, macos/LarsalTests/MenuBarTests.swift, macos/LarsalTests/ScreenProtectionTests.swift and scripts/make-option-a-assets.py. On 10 of these, `git merge-file` of (Main, base, story) gives the pick's blob with 0 conflicts. On the 2 conflict paths of ruling W5 and C1R15-01 (crates/larsal-ffi/Cargo.toml and scripts/make-option-a-assets.py, both appended blocks), the union equals the pick. On all 12, the story's added and removed lines equal the pick against Main, and Main's equal the pick against the story. So every E23-S4 line and every Main line is kept. The modes are equal |
| The lead fixes | fix-m41-lint.patch (`534f4f5cdd6897b47fe9466e350c466a825ce67c6c3609eafc5a4295f3adc3f5`, equal to its .sha256) applied on 8d5ceb6 gives d14443f's tree `e277cb6d`. It changes macos/LarsalTests/MenuBarTests.swift only: one doc comment joins, and the file goes from 401 to 400 lines. fix-m41-flake.patch (`ad79168ba2a1c91161eba6964bfe0632f0b07fadd5cdcc88f716c89493b9fe08`) applied on d14443f gives 9cd0fdc's tree `16539209`. It changes crates/larsal-folders/src/tests/custody.rs only. Each commit's message equals its .msg file |
| The tables commit | 706d0c1 changes only `scripts/guarded/tables/native-expected.txt` (`593 19` to `633 19`) and `pins.json`. pins.json has 69 rows before and after, with none added or removed. 52 rows move, which is 77 pins. `reviewed_commit` goes from 3b4ac9f to 9cd0fdc, `reviews` gains `m41`, the byte checks are equal, and 0 pins are off the reviewed commit. programs.json, routes.json and needs.json do not change, so no grant moves |
| What the story touches | crates/larsal-folders (31 paths: the store, the resume, the tests), crates/larsal-ffi (6: the folders bridge), macos/Larsal (13: the folder window), macos/LarsalTests (9: 40 tests), the Xcode project, Cargo.toml, Cargo.lock and the asset script. No path under spec/, plan/, security/ or scripts/guarded besides the tables |
| Top against the pick | The top tree differs from the pick's in four files only: custody.rs (fix 2), MenuBarTests.swift (fix 1), native-expected.txt and pins.json |

## The run of record: 706d0c1

The lead ran both parts through levers/run_part3.sh with the candidate's round 3 tool. Part B ran with `--part-of` part A's root. Both parts used the baseline test-names-d64ff5e.json (m40's parts A and B, 6,894 names, `3719759c…`) and builds/records-m41/waivers-m41.json, which has no row (`876a92b4…`). Verify read the two parts and did not run them again. At the note's fill, the power was 'AC Power', 100 %, charged, powermode 0.

| Item | Result |
|---|---|
| Overall | Part A (static, rust), root /private/tmp/larsal-gc-706d0c1-wzOD: **PASS**, 0 failure lines. Part B (native, docs, fuzz), root /private/tmp/larsal-gc-706d0c1-128H: **PASS**. summary.txt SHA-256: A `e2d287d7…`, B `c5c9f0a5…` |
| Time | Part A 2599.9 s (static 860.4 s, rust 1733.7 s), hold wait 0 s. Part B 1331.2 s (native 766.9 s, docs 203.8 s, fuzz 444.2 s); its 90.0 s hold wait counts outside the cap. Both are under the owner's 3600 s cap |
| Commit, tree, tool | Commit 706d0c1 and tree `f13902d91c8817b81291497c2dfea78c901ff0d3` in both parts. The 23 `tool_sha256` values are equal between the parts and equal `scripts/guarded` at 706d0c1. Custody: 0 changed, 19 executables, 23 tool files. Tool drift: none. Nothing was left under either root |
| Static | 19 of 19 steps. Names PASS (12967 files scanned, 19 vault files name only). Unsafe: 770 in 21 crates. Advisories, bans, licenses and sources all ok |
| Rust | 6323 passed, 0 failed, 171 ignored, 204 of 204 programs: workspace 4941/0/138 (177), sync 955/0/26 (18), net 94/0/7 (2), release 288/0/0 (6), release-browser 45/0/0 (1) |
| Swift, APP-09 | Log: 633 tests in 101 suites passed. Bundle: 633 passed, 0 failed, 0 skipped. Database: 633 cases, 798 runs, 633 ok. APP-09: 19 passed, 0 failed |
| Docs, fuzz | Docs: 26 passed, 0 failed, 23 result lines. Fuzz: 41 routes, all exit zero, fewest runs 1212, no new route |
| Baseline | Part A: 6256 compared, **0 lost**, 0 newly ignored, 0 waived, 238 new. Part B: 638 compared, **0 lost**, 0 newly ignored, 0 waived, 40 new (E23-S4's 40 Swift tests). Part A's test-names.json holds 6323 ok and 171 ignored; part B's holds 678 ok. The merged names of this run are test-names-706d0c1.json (7,172 names, `b9acb851…`), m42's baseline. testscan of 706d0c1: 5,663 to 5,895 Rust tests, 0 gone, 232 new |
| Crash reports | Part A: four new. Two are on purpose (larsal_platform's prompt_child and guard_child). The two node reports are not the run's own processes. None is the run's own and not on purpose. Part B: none |

**E23-S4's tests by name** (Verify's storytests.py over the run's test-names.json). The top holds 301 `#[test]` functions in larsal-folders and larsal-ffi's folders tests. Every one is in part A:
- ok entries: 324. larsal-ffi's 46 folder tests run in both the workspace and the sync lane.
- Ignored entries: 23. They come from the 17 `#[ignore]` functions (probes and by-hand measures).
- None missing, none failed.
- larsal-folders by program: lib 233, flip 5, fuzz_seeds 1, measure 1, peer 7, raw_objects 7, wipe 1.

Named, each ok:
- fil06_t10_fil06_t07_c1r10_02_s4_a_keep_both_cut_after_its_seal_stays_kept_both (fix 2's test);
- fil06_t07_s5_every_stop_crash_and_interference_cell (the matrix);
- fil05_t09_t14_close_and_lock_leave_no_readable_copy (both lanes);
- fil04_t13_every_ending_leaves_no_secret_in_a_freed_block;
- round 15's two tests: raw_objects::fil06_t14_a_reviewed_discard_changes_no_folder_object and raw_objects::fil06_t07_a_refused_move_puts_its_new_home_back.

In part B, all 40 new Swift names are ok:

| Suite | New tests |
|---|---|
| FolderCleanupTests | 5 |
| FolderEndTests | 4 |
| FolderFlowTests | 5 |
| FolderGuardTests | 5 |
| FolderLockSiteTests | 7 |
| FolderSnapshotTests | 1 |
| FolderStopTests | 7 |
| FolderWorkTests | 5 |
| noSavedState() | 1 |

The 36 MenuBarTests and ScreenProtectionTests names, whose files are union-merged, are all ok.

## Round 15's answer on test time (T1 to T5)

| Rule | Proof | Result |
|---|---|---|
| T1: the larsal-folders lib tests take under 150 s, and all its programs under 200 s | The run of record, workspace lane. Each time is from the program's start to the next program's start in the lane's admission events, so it is an upper bound. lib 38.93 s, flip 4.42, fuzz_seeds 0.49, measure 0.60, peer 0.74, raw_objects 5.89, wipe 26.04: 77.11 s for all 7. Before: m37's guarded run had 820.21 s for the lib alone, and m37's workspace lane stopped at its 1,200 s cap. The rehearsal, tries 2 and 3 on 93d842b: 36.95 s and 50.55 s. Checker 1's AC timings: 45.2 s and 41.1 s. Lanes in this run against their caps: workspace 782.3 s of 1,200 (65.2 %), sync 324.7 of 600 (54.1 %), net 21.7 of 120, release 38.3 of 300, release-browser 18.3 of 120. Verify's own lib run at 706d0c1 (2026-12-13 07:06:20 to 07:07:03 +0100; 'AC Power' 100 %, charged, powermode 0; load 5.47 5.81 5.83 at the start, 9.26 6.75 6.18 at the end): 228 passed, 0 failed, 5 ignored, 36.59 s test time, 43 s wall at 3 threads | Holds |
| T2: no test name, matrix cell or assert lost | Checker 1 checked from the source at 93e104d and ee06869: larsal-folders went from 253 to 255 tests (the 2 new ones are in tests/raw_objects.rs). No test was removed or renamed, and no test's body hash, assert count or attributes changed. Asserts went from 1,333 to 1,339, and ignored tests stayed at 11. larsal-ffi stayed at 833. matrix.rs is byte for byte the same (2,299 cells, 258 that cannot be built, every result ok), and all 40 invariant marks are equal. Of 216 mutant rows (167 applicable), 0 that were red at 93e104d are green at ee06869. Verify adds the run's baseline (0 lost, 0 newly ignored) and the testscan (0 gone) | Holds |
| T3: a test made slow by the product | C1R15-03: the slow tests were slow from the product's own device flushes, about 5 ms each, one file flush and one folder flush per journal commit. No product bug. Verify's C2R15-01 mutant shows the same cost from the other side: with every flush gone from the integration programs, wipe fell from 25.44 to 2.70 s, raw_objects from 6.68 to 0.12 s and flip from 2.95 to 0.19 s | Holds |
| T4: base and branch | Base 91a7377. Round 15's two commits (96718d4, ee06869) sit on 93e104d with no amend (lead row 2). The patch on 91a7377 gives 72c075ad (Verify, above) | Holds |
| T5: the test-only NoFlush seam | (a) store.rs is round 14's file plus five `#[cfg(test)] let x = crate::seam::NoFlush(x);` pairs, byte for byte. There are 5 `sync_all` calls in all. Each pair sits just before its handle's `sync_all`, after its ask or note: S1 `Fwd::sync` (store.rs:159), S2 `Fwd::drop_record` (:292), S3 and S4 the journal commit's file and folder (:311, :317), S5 `Undo::sync` (:341). (b) seam.rs changes only inside its top-level `#[cfg(test)]` items (lines 29 to 35 and 37 to 346; two hunks). (c) NoFlush is named in seam.rs and store.rs only. `cfg(test)` is set only when the crate's own unit tests are built, so no product build, no integration program and no larsal-ffi test reaches it. larsal-folders has one user, larsal-ffi (default features), whose `#[global_allocator]` is the zeroing allocator (crates/larsal-ffi/src/lib.rs:70-72). (d) The integration programs reach each flush site with the real flush: S1, S3 and S4 by flip's tests; S2 only by raw_objects::fil06_t14_a_reviewed_discard_changes_no_folder_object; S5 only by raw_objects::fil06_t07_a_refused_move_puts_its_new_home_back. Both are ok in the run and in Verify's base run (raw_objects 7 passed) | Holds. Only the compiler guards it (C2R15-01, below) |

## The story's checks

| # | Check (plan/epics.md, E23-S4) | Proof | Result |
|---|---|---|---|
| 1 | FIL-05's test cases | The built cases pass in the run. larsal-ffi's folder tests (46 in each Rust lane) cover create and unlock with the folder's own password or one the vault keeps; the add with its preflight, Keep Both and refused links; open with its phases; Save Out; rename; delete; and cancel. The window's 40 Swift tests cover the flow, the stops, the lock sites, cleanup, ends, guards and saved state. Not built, each with its own row: FIL-05-T08 (edit and Save Back), T13 (Review Recovery), T17 (the Finder location, E23-S5), T18 (the peer folder through the app, F-434), FIL-06-T09 (known history), and the halves of T03, T06, T09, T12 and T14 that the builder's rows name | Holds for what is built |
| 2 | A file opened from the folder leaves no plaintext copy after it is closed | fil05_t09_t14_close_and_lock_leave_no_readable_copy ok in both lanes. Open proves the whole ciphertext copy first. The copy has no name on disk and is held by one handle. Pages are decrypted into buffers the zeroing allocator wipes on free (the builder's LD rows, FIL-05.7 and FIL-05.9's words) | Holds. Residual: Swift's copy of the page in view is freed, not wiped (the builder's row) |
| 3 | Lock closes the window's files | fil05_t09_t14_close_and_lock_leave_no_readable_copy. The Swift FolderLockSiteTests (7) and FolderStopTests (7) pass. Lock All returns at once and the keys are wiped on a thread of its own (FIL-05.14's words) | Holds |
| 4 | Mac QA matches the frames, light and dark | Not run: rule 10, W-08 and LD-363. The tests never order the window in | Open: the owner's Mac QA |
| 5 | Tests launch hidden (rule 10) | `FolderWindow` and `AuxWindows.present` show nothing in a hidden test launch, and every panel is answered by a seam. The native lane passed under the guarded tool with 0 gate failures | Holds |
| Carried | F-432, F-433, F-436, F-441; larsal-ffi's zeroing allocator in the path | F-432 closed, F-433 closed, F-436 closed for its cause (V-2 for the figure), F-441 narrowed (below). The allocator: larsal-ffi is larsal-folders' only user (Verify's `cargo tree -i larsal-folders`), and its global allocator zeroes on free | As stated |

## Crash safety: what a resume may move or remove

This is V0's table at the top (crates/larsal-folders/src/tests/resume-arms.tsv, rows R01 to R31), read with round 14's W1. Only a unique byte of the record proves a node. A name, plain or name.c9s, never does.

| What a resume acts on | What it may do | The unique byte that proves it | V0 rows | Test that goes red when it is undone |
|---|---|---|---|---|
| The record's own files in the app's private store (journal scratch, its journal, its partial NEW in the record folder) | Write, remove | The record's own folder in the private store, no user node | R01, R02, R06 | kept from round 13 |
| A partial copy in staging (an unfinished write) | Remove | Its bytes equal the record's NEW, byte for byte, on the handle that read them | R04 | round 13's V1 tests |
| A version: the base or the new, in staging or at the record's name | Put back, publish, remove from staging | Its digest equals the record's base or new; one read gives both the digest and the identity | R07 to R11, R14, R24 | resume_proof's V1 tests; round 13's mutants R09 and R12 |
| A folder node set aside by the record (staging node, old or gone) | Give back to its own source name, or clear on Done | Its dir.c9r holds the record's folder ID, and (V3) its content folder is there | R03, R16, R25 | fil06_t07_an_rmdir_resume_keeps_an_item_that_arrived |
| A folder delete's node aside that holds another ID | Give back to its place when the place is free (FIL-06.12); otherwise it stays, Pending | Its own dir.c9r, read on the handle that moves it, holds another folder's ID | R15 | fil06_t07_an_rmdir_resume_keeps_an_item_that_arrived |
| A deleted folder's content folder | Remove | Its dirid.c9r backup opens with the record's keys to the record's ID | R17 | fil06_t12_v1_an_rmdir_resume_removes_a_content_folder_its_backup_proves and ..._keeps_a_content_folder_whose_backup_is_not_its_id. C1R14-01 (open): the emptied first-level folder after it goes by no byte |
| A folder in staging on the Done path | Clear | It holds a dir.c9r of the record's ID or a contents.c9r of its digest; a name.c9s only narrows | R26 | fil06_t07_w1_a_done_move_keeps_its_emptied_old_node_in_staging (mutant W1c, red in Verify's run) |
| A new folder's node | Decide Done | Its dir.c9r holds the record's ID | R27 | fil06_t07_w2_n19_a_new_folder_whose_node_holds_no_dir_file_is_not_done (mutant N19, red in Verify's run) |
| A move's nodes: source, target, a home it made, the old home | Never moved. `resume_rename` makes no store call. Done when the target holds the object its unique byte proves and no node is at the source. Aborted when the target place holds no node and the source holds the proven object. Otherwise Pending | A folder's dir.c9r ID, or a file's contents digest (`Journal::moved` for a three-step file move) | R18 to R23, deleted | fil06_t07_w1_a_plain_folder_move_cut_before_its_step_their_empty_folder_at_the_target and seven more (mutant W1t, red in Verify's run) |
| The record's staging folder itself | Remove only when empty: an rmdir outside the user's tree | None needed; the rmdir proves it empty | R05 | fil06_t07_w1_a_done_move_keeps_its_emptied_old_node_in_staging |
| A node no unique byte proves (an empty folder, a shortened folder holding only its name.c9s, a home made before its object moved in) | Never moved into, out of or to staging, and never removed | None: a name never proves | (W1) | the W1 tests of resume_proof |

When a proof fails, nothing changes. The record is held with its staging folder, and every unlock says MSG-FOLDER-UNCERTAIN (U1, V1). F-432's swap before a restart is one such case: fil06_t07_a_resumed_move_leaves_a_folder_swapped_in_before_restart asserts "V1: nothing moved, nothing went", the record is Pending, and the unlock says Uncertain. In the live move, the move reads back in its own turn and puts a swapped node back (fil06_t07_a_move_puts_back_a_node_swapped_in_during_its_turn).

## Verify's own runs

Verify ran these in a private copy (mut/) of its clone at 706d0c1, with the brief's private environment. Builds ran under compile.sb, offline, `--locked`, `-j 3`, nice 10, with CARGO_HOME empty. Tests ran under run-key.sb with a private HOME and TMPDIR, removed after each run. The runs went from 2026-12-13 07:02:46 to 07:09:11 +0100. Verify first waited 07:02:46 to 07:05:46 for another run's BUSY-native mark. The Mac was on AC at 100 %, charged, powermode 0 throughout, with load 4.65 to 13.03. After each mutant the copy went back to 706d0c1 and was clean; the copy and the clone are clean at the end.

| Run | Result |
|---|---|
| Base: every larsal-folders program | lib 228 passed, 0 failed, 5 ignored (36.59 s); flip 5; peer 3 (4 ignored); raw_objects 7; wipe 1; measure and fuzz_seeds only their ignored test. Fix 2's test alone: ok 20 of 20. resume_proof: 34 of 34. The store-module guard (fil05_t14_every_store_call_goes_through_the_store_module) passes |
| W1t (round 14's table; diff `75982298…`) | Red. resume_proof: 26 passed, 8 failed, including the named fil06_t07_w1_a_plain_folder_move_cut_before_its_step_their_empty_folder_at_the_target. The named test alone exits 101 |
| W1c (`5c46f5bf…`) | Red. 33 passed, 1 failed, the named fil06_t07_w1_a_done_move_keeps_its_emptied_old_node_in_staging. Alone it exits 101 |
| N19 (`0524576c…`) | Red. 33 passed, 1 failed, the named fil06_t07_w2_n19_a_new_folder_whose_node_holds_no_dir_file_is_not_done. Alone it exits 101 |
| Fix 2's mutant: Keep Both puts the higher digest at the name (write.rs:1867 `digest < current` to `digest > current`; `61231654…`) | Fix 2's test failed 3 of 3 at custody.rs:1760, "update-over-x-above: the lower version at the name" |
| Fix 2's variant: X searched to begin 00 and `below` to begin ff, so all three cases take the rare order (`6899bee5…`) | Fix 2's test: ok 30 of 30. The original test as d14443f has it, added as a control under the same variant, failed 5 of 5 with the same message. So fix 2 removes the order that a random digest decides |
| Verify's C2R15-01 mutant: NoFlush moved out of `#[cfg(test)] mod on` and the five attributes dropped (`18022cb5…`) | It builds, and every larsal-folders test still passes: lib 228/0/5, flip 5, peer 3, raw_objects 7, wipe 1. Yet the integration programs now skip every device flush: wipe 25.44 s to 2.70 s, raw_objects 6.68 to 0.12 s, flip 2.95 to 0.19 s, while the lib, which already skipped them, stays at 36 s. No test sees a product build that stops flushing. C2R15-01 is real |
| Feature tree (`cargo tree -i larsal-folders`, aarch64) | larsal-ffi (default features) is larsal-folders' only user, with and without `--features net` and across the workspace |
| Fix 2's words (lead row 15) and the m42 patch | fix-m42-custody-words.patch (`0171ab71…`) applies whole on 706d0c1 (`git apply --cached --check` exit 0; tree `2588d8ad`). It changes custody.rs only: 14 added and 10 removed lines, every one a `//` comment. The 1,958 lines that are not comments are equal (Verify's count), and the longest added line is 94 columns |
| Card anchors | Each anchor the builder's proposed-cards.md quotes occurs once at 706d0c1, but one: round 13's "the resume never rolls back" is in no card and in no round's proposed words (V-1). The anchors Verify adds each occur once (proof/anchors-1.txt). Verify's rowsim.py applied all 27 card edits of E23-S4-proposed-rows.md in their order to the cards at 706d0c1, in memory. Each anchor occurred exactly once at its turn, and no edit adds a pipe or a line break to a table (proof/rowsim.txt: ALL OK). The epics anchor occurs once, after the card's "Carried from E23-S3" line. The cards that result hold none of the stale resume words, and "stops an unlock's resume" only in line 66's words, which C2R14-01's row names |

## Lead rows 14 and 15: fix 2 and its words

Row 14 is closed. The flake was found by rehearsal try 3 on 93d842b, and was measured at 3 failures in 1,000 runs. Fix 2 takes the expected order from the two stored digests (`fx.digest` of each node, the same whole-ciphertext SHA-256 that Keep Both compares) and keeps the three assertions word for word. The store's rule holds: write.rs:1867 puts the smaller digest at the original name, and write.rs:827 seals each new version with a fresh key and nonces.

Verify's runs show three things:
- the fixed test passes 20 of 20;
- the product mutant turns it red 3 of 3;
- under a variant where the rare order comes every time, it passes 30 of 30 while the original fails 5 of 5.

That agrees with the lead's flake-proof.txt (1,000 of 1,000; the variant 100 of 100; the mutant 3 of 3) and with the reviewer (fix2-review.json).

Row 15 is open, Low, with target m42. Verify agrees with all three word faults:
- (a) For this X (SHA-256 ff3e566a…), a random digest lies above it with probability (2^32 − 0xff3e566a)/2^32, about 0.296 % or one time in 338. "Begins ff" alone proves only "at most one time in 256".
- (b) The test's doc comment still says the new version stays at the name.
- (c) In the admit case the random digest is the user's version, which setup seals with a fresh key. `below` is the test's own ciphertext.

The m42 patch writes the bounds the code proves and changes no line that is not a comment (above). m41 lands with the old words, which change no behaviour.

## The open and carried rows

| Row | Severity | Judgement |
|---|---|---|
| F-432 | Medium | Closed by this story. A move reads back in its own turn: fil06_t07_a_move_puts_back_a_node_swapped_in_during_its_turn and fil06_t07_a_file_move_puts_back_a_folder_swapped_in_during_its_turn. A resume moves nothing it has not proven: fil06_t07_a_resumed_move_leaves_a_folder_swapped_in_before_restart and fil06_t07_a_resumed_file_move_leaves_a_folder_swapped_in_before_restart. All are ok in part A, and mutant W1t is red |
| F-433 | Low | Closed. A resumed delete reads the node it set aside before anything goes: fil06_t07_an_rmdir_resume_keeps_an_item_that_arrived, fil06_t12_v1_an_rmdir_resume_keeps_a_content_folder_whose_backup_is_not_its_id, fil06_t12_v1_an_rmdir_resume_removes_a_content_folder_its_backup_proves and fil06_t12_an_item_arriving_during_rmdir_keeps_the_folder, all ok |
| F-436 | Low | Closed for its cause: the answer comes first and the removal after, as the row asked. Order tests prove it with events, not a clock. In the crate: fil06_t08_a_cancelled_write_is_answered_before_its_copies_go, fil06_t08_a_cancelled_update_or_admit_is_answered_before_its_copies_go and fil06_t08_a_cancel_left_alone_goes_when_the_session_ends. In the bridge: fil06_t08_a_cancel_is_answered_before_any_cleanup, both lanes. In the window: FolderCleanupTests (5). The 100 ms figure has no measurement on this code: rounds 1 and 2's times were removed under round 10's R8 for want of a power state. That is V-2 |
| F-441 | Low | Narrowed, and stays open. Closed by E23-S4: C1R3-F3's Z13 (fil06_t12_delete_dir_of_a_shared_folder_that_holds_items_is_refused), C2R3-01 (fil04_t05's comment now says a generator that repeats only after a restart is not seen) and C2R3-02 (fil04_t12 skips comment lines and refuses `.cmp(`, `.partial_cmp(`, `.is_eq(` and `.is_ne(` with the rest). C1R3-F4, C1R3-F5 with C2R3-04, C1R3-F6, C2R3-03 and V-2 were closed or noted at E23-S3. Still open: C1R3-F3's Y07 and Z12 (no test named), Workers, Staging cleanup, Wipe limits (= F-411), all to E23-S6. Staging cleanup is narrowed but not gone: `close_staging` now proves each node's identity just before its step, but the look and the removal are still two calls. V-3 goes to the next guarded-tool round |
| F-411 | Low | Not closed. E23-S4 adds no independent memory proof (fil04_t13 still passes). The status moves to E23-S6 alone |
| F-412, F-437 | Medium | Not closed. FIL-06.9's known-history block is not built (the builder's row). Both move to E23-S6 alone |
| F-1063 | Low | Stays open (lead row 4). E23-S4's session.rs change builds no counting seam for `session::events()`. Target: the next story after m41 that edits crates/larsal-ffi/src/session.rs |
| C2R15-01 | Low | Real, confirmed by Verify's mutant above. A findings row. Target: the next story that edits store.rs or seam.rs, at the latest E23-S6. The fix is the source guard of about 20 lines beside fil05_t14_every_store_call_goes_through_the_store_module |
| C2R15-02 | Nit | Real. Two of its words are taken here: round 15 adds no once-per-process fixture, and log_n 4 is cheap rather than the cheapest (the card's read floor is N = 2, FIL-04.3). The third, the NoFlush doc at seam.rs:83-86, which is literal only for S1 and S5, goes with C2R15-01's target |
| C2R15-03 | Nit | Closed by lead row 10 (the rule 9 sources for T5) |
| C1R15-01 | Info | Closed by m41: PICK_UNION joined the two conflicts, and Verify's line multisets show both sides kept |
| C1R15-02 | Low | Real and older than round 15. One row with C1R14-07, target E23-S6 |
| C1R15-03, C1R15-04 | Info | Closed: T3's answer, and this run's timings on AC |
| C1R15-05, C1R15-06 | Process | Checker 1's own slips, repaired and stated. No row |
| C1R15-07 | Info | Real (about 301 MB left in one lib run's TMPDIR, and about 0.5 GB per rehearsal). Verify's runs removed their TMPDIR, so Verify did not measure it. A row, target E23-S6 or the next story that edits larsal-folders' tests |
| C1R14-01 to C1R14-03 | Medium | Stand as m37's row 6 words them: round 15 changes test time only, and store.rs less its five test pairs is round 14's file. Findings rows, target E23-S6. None puts data at risk: C1R14-01's rmdir removes only empty folders, C1R14-02 holds records Uncertain, and C1R14-03's product is held by 7 resume_proof tests |
| C1R14-04, C1R14-05, C2R14-01, C2R14-02 | Low | As above, findings rows, target E23-S6 |
| C1R14-06, C1R14-08, C2R14-03, C2R14-04, C2R14-05 | Info | Closed by their words. Verify agrees: C2R14-05's one-step move moves nothing, and Aborted is right when the target is empty and the source holds a file |
| The builder's open issues | Process | (1) The merge conflicts are closed by m41's pick. (2) The /tmp cleaner damaged the builder's root: the builder's process row (Info) stands, and nothing was lost. (3) T1's battery timings are closed by C1R15-04 and this run. (4) Under c2r14:SD, one of its 7 killing tests races; the mutant stays red through the other six, so no row. (5) The builder's last mutant case ran about 2 minutes below the owner's 40 % battery line. The builder stated it and started nothing heavy after. No product effect, no row. (6) to (8) are notes |
| The builder's carried_open | Low and Info | Each keeps the row the builder proposed: the cases not built, row 69 (a Done after a lock is not shown), row 70 (E23-S6's spec of the empty first-level folder), U5's residual, the 258 matrix cells that cannot be built, R05's token, Review Recovery with no story, and the owner's Mac QA |
| V-1 (Verify) | Low | Some of the builder's carried words contradict the code. (a) The resumed-move words of rounds 2 and 3 (proposed-cards.md lines 21 and 43; proposed-LD.md row 4) say a resume puts a swapped node back. Round 13 deleted those arms, and round 14's W1 moves none (the test above). (b) "A delete kept aside shows no words" (proposed-cards.md lines 29 and 45; proposed-findings.md row 21) is false since round 12's U1: the rmdir test asserts `records_stopped()`. (c) Round 13's V1 anchor is in no card. All three are fixed by the proposed rows' card, LD and findings changes, with no code change. Closed by E23-S4's records |
| V-2 (Verify) | Low | FIL-06.8's 100 ms cancel target is not measured on E23-S4's code with its power state. tests/measure.rs (ignored, release, 1 GiB) prints the answer time and is unchanged by E23-S4. By construction, the answer no longer waits for removals: it comes at the next chunk check, and the window reads the job every 50 ms. Target E23-S6: five runs with power and load |
| Lead row 14 (fix 2) | Low | Closed (above) |
| Lead row 15 (fix 2's words) | Low | Open, target m42 (above) |

Nothing is Critical or High. Nothing above blocks this story.

## Limits of this signature

1. **Mac QA** (check 4): the visible window, a real drag, the panels, VoiceOver, and pixel parity of the e23-s1 frames, light and dark. All wait for the owner's go (rule 10, W-08, LD-363). The tests never order the window in.
2. **Cases not built**: FIL-05-T08, T13, T17, T18 and FIL-06-T09, and the partial halves the builder's rows name. Each is a Low row with its target.
3. **The 100 ms cancel figure** (V-2) is not measured on this code. F-436 is closed for its cause, with order tests.
4. **NoFlush** is kept out of product builds by `#[cfg(test)]` alone (C2R15-01). Verify's mutant shows that no test would notice if it were not.
5. **Verify read the run of record** and did not run it again. Verify's own runs went past the brief's line "only larsal-folders' lib with the named tests' filter" in two ways: the whole lib, and larsal-folders' integration programs, for the base and for the C2R15-01 mutant. That mutant changes only what those programs build. Everything stayed in Verify's root, sandboxed, nice 10, 3 jobs, demo folders, on AC.
6. **arm64 only**, offline. The run's own limits apply (an offline advisory index).
7. **T2** rests on Checker 1's source proof for the round 12 to 14 mutant rows. Verify reran three of them (W1t, W1c, N19).

## Evidence

| What | SHA-256 |
|---|---|
| Round 15 fix.patch, round15.patch, proposed-cards.md, proposed-LD.md, proposed-findings.md | `ecb75e8079a84cbd4457d3f193ce9efb678737d4e0e6a612ca0cbf818e9e6248`, `81dd33d7c5d0caf2701ad394afb01b60d86877b1db08c8a24e64cd71e67f2d4f`, `0c516591f3399a0cf96f8defae0f6ee1dc5bf15ca7129f418d629511afd575c2`, `5bbe0c8606cfc9709ddf44d8e5e9ac6ad8a6126cc60d6dd64c229bdfd39c8a8d`, `b24ee780337cc859f9411f0548c17a64aa8040c1fd974865b02f665a500222e9` |
| Round 15 built.json, c1.json, c2.json | `ad2bde741c665e69a1e3cfb0ebbd8c429086d6d55f57c69a4ae666bcab1ca754`, `a6b7c9a76b10d642d31562b3dd1bab6b3814bf4328b8ead4f311e6922931d104`, `68a7123be4fc368c6cead40757f06f9979a0289b250ea7e7d060d4f18eba9d2a` |
| fix-m41-lint.patch, fix-m41-flake.patch, fix2-review.json, flake-proof.txt | `534f4f5cdd6897b47fe9466e350c466a825ce67c6c3609eafc5a4295f3adc3f5`, `ad79168ba2a1c91161eba6964bfe0632f0b07fadd5cdcc88f716c89493b9fe08`, `7e86c92b03d0a39679975db98af7684568a4c5c3265029c37d003f6aef755bda`, `378922d2b35ec90b52ea0c2896afc86520ff5e786b3cf435e6b0eb0a27972013` |
| fix-m42-custody-words.patch, words-proof.txt | `0171ab7171f5ce996db6ccfce0c23477566680a9de919faf79d16b6785eed7f6`, `c73dbae482fd63e03248139659d64cad5bdf8143b57c740ea942bc74ce7c4ca7` |
| Lead rows, the lead's note, build.txt, candidate.txt, testscan.txt, verify_tables.txt, lint.txt, candidate-m41.bundle | `4e4207bb84485a897d584202de2ac211c1b8e44d2d8e4321f83206a17cfb2e23`, `2367d3b082c4bf7ecca3270c10ded664f3ffd6232d31eec4b1317305282271fe`, `c2e4d54ddc312c41d6e3c09ff96400f8e72c738c9b6656b8120ac71f76ddf07e`, `9df0f5d549dcceba7ab6813743a036794866d50745ac03576b8750cd762efe5e`, `a8f2b11e192399226b77762e65090c60f95dfef67aca3e3ad01a2d885abe35ce`, `6c3d8727dbfc8b723c85e53e6972889d29a28807526406e15442c958cc2cd756`, `5e270bebc59d6cbe6a619fd768a2b69c2cdaf7ebdd26c96526b5352ce540fab1`, `fc79f5f3b3c9ec63ec7c95ee05be95ac852bec4048115574f758cbb623a0bfde` |
| Part A summary.txt, summary.json, test-names.json, run.json, run-start.json | `e2d287d7622ec292622096ace3166ba0c992464fae46b680fa1d639311213fd9`, `4cc6817dc9a9c7739d27046a6a9a6643ab291cce2939bec21e6ba8a3fb6281b5`, `d0e346223db91ff5232788fcc8430a9a8e1a2b99448e666ba69b372d7ccb8797`, `079c4dc6cfc3d038caffb9706eddcb250f01dce9b6525dd43121e8d4ef502273`, `31c9df7f8e1c43ad8db9622f2e3ac36ad4f4986cfcd6a5b155b48348d9dc9383` |
| Part B summary.txt, summary.json, test-names.json, run.json, run-start.json | `c5c9f0a53200a7542cfb3aec0ca29013442a1bd411fe25059b3d8dbbcc182012`, `1470ae1db7d32c7d2a30a0a8c4ad767a15f95a8bbad5ef55d622f57b4ce70d1b`, `397dbd548bf42eb3a78e6137e63aee14fafd7db9fa922ca66053900ffc749b04`, `90a4ba80401ce1d41fbb5b7b0d0efc50d1b8357a44ee2faa79cd3109b3b0a0ce`, `a0a5c6957ed9709af1659f4ae65428ff3d556ec8fee5ee129113de3ef4aca142` |
| Run results: rust, static (A); native, docs, fuzz (B) | `5512a1b16770012681e9638eef954208661e115d60b1afeb132588117462c1c6`, `b0e7c74bd5cd70a2dd902b9b9ddc0120d5f904384d53514c84e2f595a99f5e1e`, `8cdf2b5376166a9c74706c4ed7c2549d185431beff77f5240a48a95939dbb18c`, `8c02c74a6ae71f37fed59225b0dcf3f34acbeaaa6dcc575c7d387534383ca015`, `290846ccba2395f7b8e90e3f378f415ecfd526e39223101078994ee0eee986f8` |
| Baseline test-names-d64ff5e.json, m42's baseline test-names-706d0c1.json, waivers-m41.json | `3719759c8848cee95dcbb3741d1b655bf6115d4896f77ff851869481123cb2ea`, `b9acb8517e94e055ff915f4bf92bead847637d7f7a4c77ddca5aeb33a58695c7`, `876a92b41f56ad7c00386b75065c6f2bb10622bb04b7ec9f302de2b7a9404409` |
| Verify's gitcheck.txt, pinscheck.txt, runcheck.txt, storytests.txt, story-tests-partA.tsv, t5check.txt, anchors-1.txt, m42words.txt, rowsim.txt | `a9b42991be3e329ff8f4d75f22fb24f510b53dea0e8075b7a05d6b60ee504dab`, `3d118abf866b4ddbf45053ac16f5c74ab81993066bcdfcdd2475ab18c6150b97`, `3fc08d392f10389731aee44d8720ba746697a46839d6964b55e984fbecc89fcc`, `ac6dbe06f92711420e671379bb800c4c046db325d2b1a1de3d47d1064ef7eb25`, `d3fbe3584940ae29987b037768637ad4cfbb3e9cb9800187c543f9c23f014b63`, `7dc474668b671899712918d825a4ae215da37e54850edc04b1aa7705f2e3fe22`, `884523498fea7aa840fe7b0cb7528d9165f0967767b85e8322c2715774e6201a`, `0b3332c3afc181c2960e147eb028b7c832c27ebf19cf309e8aa3e7093bf64cd7`, `afc8c1f982de828b0b3ae3c572fb8f98abbd8a536918f4676312fea80063f854` |
| Verify's heavy/results.tsv, heavy.log; the diffs of W1t, W1c, N19, fix 2's mutant and variant, the C2R15-01 mutant | `ef1530384ab495cf0020bdfab845baefba96d86a5ce46e0b887cddd34f5d9efa`, `b9f5e96b4555e4830f2864863260a01a7986f02f50e62fa1373f44ad5cfef529`, `75982298552c304d28b53509ea9b4e1bb7c17ee6c910cd250c8e76891a665be4`, `5c46f5bf5ac13f69f76c2b9453ce2a7f8be4f953dd4810630887b8be084c91e0`, `0524576c0b8dc3b9d685b4eb6d44eb939224c6696be2f2d38481888716f360a4`, `61231654a055da26c111b7bee2281621fb72e6d5ce9ba1f4866db38d2cb84d2c`, `6899bee520ad352c08ce91ecfb6a1e43f91d116b069231d7a729fb319a8e8a36`, `18022cb56c30f4b87419768ea49b27a4997072309a1ef0e4e4251cd79a994940` |
| Verify's seal | `/private/tmp/larsal-m41v-e23s4-18LPQmA1/FINAL-SEAL.json`; copy in builds/e23s4-verify/ |

## Report end

- Story: E23-S4. Verdict: signed with limits at 706d0c1.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E23-S4-encrypted-folders-app.md`.
- Proof: this page.
  - The run of record: part A at /private/tmp/larsal-gc-706d0c1-wzOD (Overall PASS, Rust 6323/0, 2599.9 s) and part B at /private/tmp/larsal-gc-706d0c1-128H (Overall PASS, Swift 633, APP-09 19, docs 26, fuzz 41, 1331.2 s). 0 lost.
  - Verify's runs above.
- Open:
  - To E23-S6: C1R14-01 to -05, C2R14-01 and -02, C1R15-02 with C1R14-07, C1R15-07, V-2, F-441's remainder, F-411, F-412 and F-437.
  - C2R15-01: the next store.rs or seam.rs story, at the latest E23-S6.
  - Lead row 15: m42.
  - F-1063: the next session.rs story.
  - The owner's Mac QA (W-08).
- Next step: the lead puts this page at `security/parity/E23-S4-encrypted-folders-app.md`. In the same records commit, the lead sets E23-S4's status line, applies the card edits, adds the LD and findings rows of E23-S4-proposed-rows.md with Verify's changes, and runs the name guard.
