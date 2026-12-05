# E24-S3c Git signing with larsal-sign: Verify sign-off

Story: E24-S3c (plan/epics.md). Cards: INT-06.E24.20 to INT-06.E24.24 with cases E24-S20 to E24-S24, and INT-06.E24.29's frame git-error (spec/integrations/INT-06-ssh-agent.md); KEY-P5; AT-KEY-13 and AT-KEY-14; CRY-05's W-QS-08. Decisions: LD-391, LD-396; the lead's E24-S3c rulings (1) to (8) of round 1 with R2 to R7 for E24-S3b's carried rows, round 2's B1 to B3 and its findings rulings (builds/e24s3c/r2-rulings.md), and the lead's approval with limits (builds/records-m30/lead-rows.md, row 2). Checkers: C1 (keys) and Sensitive C2 (secret handling), two rounds. In round 2, C1 signed APPROVE_EXACT_CANDIDATE and C2 signed REQUEST_CHANGES with no blocking finding ("I would not refuse this candidate for the full run").
Date: 2026-12-06.
Role: Verify. This pass proves what landed in candidate-m30, top `4226ade64a37f13e7753c7bb8efe90a4af7ae19b` on Main `8c22aac3446e23f8301cb1db1d5f0f92a92413f0`, from a private clone. It covers the pick of the approved patch, the rebase and its three resolutions, the guarded tables commit, the lead's two-part guarded run of record (read, not rerun), the story's tests in that run, the bundled larsal-sign's signature, and the drawn frames' words. It also covers Verify's own runs on 4226ade under the guard profiles: a control of every story program, 24 mutants in 26 runs in a private copy, each put back, the Checkers' test fix for C1R2-F1 alone and with K42, and git_sign in a release build. It changed no project file and ran no xcodebuild, swift, swift-format or SwiftLint.

**Result: signed with limits.** The pick 4c8e495 carries round 2's approved tree exactly: its tree `3314f43e` is the approved head 30613c9's, and Verify's own diffs of 8c22aac..30613c9 and 6cc6b59..30613c9 equal fix.patch and round2.patch byte for byte. There is no line union, because the patch's base is the candidate's base. The tables commit 4226ade changes only four files of scripts/guarded/tables, and its grants equal the builder's tables-moved.txt: two program rows at harness-runtime-base.sb with no class. The run of record reads **Overall PASS** in both parts. Part A, static and rust, took 2,591.1 s. Part B, native, docs and fuzz, took 1,259.5 s plus a 90.0 s hold wait. Against m29's names, 0 were lost, 0 newly ignored and 0 waived. Of the story's 65 new test functions, the 64 that a lane runs are ok in every lane. The one release-only test runs in no lane; Verify ran it in a release build of git_sign, 36 of 36 ok.

The board's checks:
- Check 1 (a commit and a tag pass `git verify-commit` and `ssh-keygen -Y verify`) is verified, with mutants V01a, V01b and V02 seen red.
- Check 2 (Deny, a lock or a changed payload signs nothing and leaves no partial file) is verified, with V16, V07, V11, V08, V20 and V09u seen red.
- Check 3 (the owner's git settings are untouched) is verified by the tests' isolation, by V19 seen red, and by the owner's files being unchanged by stat across Verify's runs.
- Check 4 (two Checkers) is verified as the lead ruled: C1 approved, and C2's one change request is the open Low row below.

Nothing Critical or High is open. One Low row is open and needs no change before landing: C1R2-F1 = C2R2-F1. The committed test for larsal-sign's own check of the agent's signature holds that check only by a race. Verify saw K42 survive, as both Checkers did. Verify also saw the Checkers' two-line fix of the stand-in agent turn K42 red (V17b), and stay green without K42 (3 of 3). The INT-06.E24.24 direct caller and the relay's team check stay OPEN, as round 1 wrote them. Verify adds three Info rows: V-1, F-928's register status still says E24-S3c fixes it; V-2, the relay rows name the code directory hash only, while the code also compares identifier and team; V-3, the owner-only mode of the `.sig` is held by its test only when the test process's umask lets group and other bits through.

## The whole difference

| Item | Result |
|---|---|
| Base | Main `8c22aac3446e23f8301cb1db1d5f0f92a92413f0` (m29). candidate-m30 adds two commits: 4c8e495 (E24-S3c) and 4226ade (guarded tables); top tree `ba73b9d4c04a20e8e57773d25956914a9703efa6` |
| Commits | `4c8e49594ca72f7e0478a2cb04fa53ff16eae7b0` (parent 8c22aac, tree `3314f43e9ebce7c547a6cdc877c7b95a9151cb47`) and `4226ade64a37f13e7753c7bb8efe90a4af7ae19b` (parent 4c8e495). Each has author and committer Joseph Demirian <hello@JosephDemirian.com> and no trailer |
| The reviewed patch | Round 2 fix.patch, SHA-256 `ef4b7b28993605c99f02585318397dd8abf8aa865e04b2dc20fe315727c47b28` (30 paths), and round2.patch `4eff654b683890835d9ea62d3a7304a3d6d0ffdf815bafec7a0044d697d7326e` (7 paths). The bundle e24s3c-r2.bundle (`8c8a0489…`) verifies: refs/heads/e24s3c at 30613c9, needs 8c22aac. Verify's own `git diff --binary` of 8c22aac..30613c9 and of 6cc6b59..30613c9 equal the two patches byte for byte (proof/my-fix.patch, proof/my-round2.patch). fix.patch applied to 8c22aac writes tree 3314f43e |
| The pick | 4c8e495's tree is 3314f43e, the approved head's tree, so all 30 paths have the approved blob. No line union |
| The rebase | Round 1's 3f17cbe on c6dc316 became R1' 6cc6b59 on 8c22aac (ruling B1). proof/r2/rebase-range-diff.txt shows the three B2 resolutions and nothing else that touches larsal-sign, the agent or the seam. At 4226ade: project.pbxproj's LarsalTests list holds SyncModel.swift, SyncPages.swift, SyncViews.swift and SshGitViews.swift, and E16-S9's CODE_SIGN_ENTITLEMENTS lines stay (443, 469); LarsalSettingsModel.swift has `visiblePages` with `shown()`, then LarsalBrowsers, then one SSH extension; LarsalSettingsView.swift's `.onExitCommand` checks addServer, then gitRecipes, then approvals, then cancel |
| The bundled larsal-sign | Part B's debug app (read only): `codesign -d --entitlements -` on Contents/MacOS/larsal-sign shows none; identifier app.larsal.desktop.sign, flags adhoc and runtime; `codesign --verify --deep --strict` of the app exits 0; APP-09's e24_s3c test passed (proof/codesign-run-of-record.txt) |
| The tables commit | 4226ade changes only scripts/guarded/tables/native-expected.txt (546 18 to 550 19), pins.json (reviewed_commit to 4c8e495, reviews gain "m30", 85 pins move, 0 bad, no row added or removed), programs.json (+8 lines: workspace:larsal-cli/git_sign and workspace:larsal-cli/larsal_sign at harness-runtime-base.sb, no class) and routes.json (scripts/build-core.sh's hash). These equal builds/e24s3c/r2/proof/r2/tables-moved.txt; no grant is wider. verify_tables: 65 rows, withheld 0, route failures 0 |
| What the story touches | 30 paths: crates/larsal-cli (Cargo.toml, src/sign.rs, tests/git_sign.rs, tests/int10.rs), larsal-ffi (API.md, lib.rs, ssh.rs, ssh_seam.rs, tests), larsal-platform (codesign.rs, mod.rs, Cargo.toml), larsal-sshagent (server.rs, keyring.rs, messages.rs, Cargo.toml, tests), macos (project.pbxproj, settings, SshKeyUse.swift, SshGitViews.swift, two test files), scripts/build-core.sh, scripts/repro-build.sh and Cargo.lock. No path under spec/, plan/ or scripts/guarded |

## The run of record: 4226ade in two parts

The lead ran both parts with one tool copy (round 3), the baseline test-names-75d9782.json (`02b0209f…`) and the empty waivers-m30.json (`9f003b47…`). Verify read both run roots and the lead's copies in builds/m30-run/ (equal by hash) and did not rerun them. The lead's lane check read LANES PASS and the light lint read LINT PASS before part A.

| Item | Part A (`--only static,rust`) | Part B (`--only native,docs,fuzz`, `--part-of` part A) |
|---|---|---|
| Root | /private/tmp/larsal-gc-4226ade-MWAU | /private/tmp/larsal-gc-4226ade-GZzS |
| Overall | **PASS**; `summary.txt` `14959fe77522bac7…` | **PASS**; `summary.txt` `aab73b97e9f91641…` |
| Time | 2,591.1 s of the owner's 3,600 s cap (static 942.4 s, rust 1,641.9 s), hold wait 0 | 1,259.5 s of the cap (native 712.2 s, docs 216.0 s, fuzz 413.5 s); 90.0 s hold wait outside it |
| Power | AC from 00:13:36, after battery from about 23:30 (the lead's note) | AC, powermode 0 |
| Commit, grants | 4226ade; 65 rows read, 0 withheld | The same |
| Static | 19 of 19 steps. Names PASS (12,831 files). Unsafe 677 in 21 crates. Advisories, bans, licenses and sources ok | Not requested |
| Rust | 5,663 passed, 0 failed, 153 ignored, 190 of 190 programs (workspace 4,413; sync 827; net 90; release 288; release-browser 45). New programs include workspace:larsal-cli/larsal-sign | Not requested |
| Swift, APP-09 | Not requested | Swift 550 tests in 87 suites passed; bundle 550/0/0; database 550 cases, 715 runs, 550 ok. APP-09 19 of 19 |
| Hidden launch | Not requested | A1, B1 and G1 exit 0; kernel rows read by both streams with loss 0; the owner's simulator folder unchanged (1,983 names) |
| Docs, fuzz | Not requested | Docs 26 passed. Fuzz 37 routes, all exit zero, fewest runs 809 |
| Baseline | 5,749 compared, **0 lost**, 0 newly ignored, 0 waived, 67 new | 590 compared, **0 lost**, 0 newly ignored, 0 waived, 5 new |
| Crash reports | 4 new, all larsal_platform's prompt_child and guard_child, on purpose; own and not on purpose: none | None |

**The story's tests in the run** (proof/story-tests-in-run.tsv). 65 test functions are new between 8c22aac and 4c8e495 (the lead's testscan: 5,161 to 5,226, 0 gone): 61 Rust and 4 Swift. 64 of them run in the run of record, in 72 lane entries, each ok:
- larsal-sign unit: 8 ok. git_sign: 36 ok (workspace).
- larsal-ffi ssh: 7 ok in sync and 7 in workspace.
- larsal-platform codesign: 1 ok in net and 1 in workspace.
- larsal-sshagent unit: 6 ok. own_agent: 1 ok (the ad hoc look-alike).
- APP-09: e24_s3c_git_signs_through_the_bundles_larsal_sign ok.
- Part B: SshKeyUseTests codeLineAsWorded, gitFrames, gitKeyboard and gitSetupSheet ok.

The 65th, git_sign's `e24_s21_release_larsal_sign_ignores_the_hold_variables`, is `#[cfg(not(debug_assertions))]` and runs in no lane: the release lane selects larsal-core's tests only. Verify ran it (below).

## The story's checks

| # | Check (plan/epics.md, E24-S3c) | Proof | Result |
|---|---|---|---|
| 1 | In a throwaway repo and HOME, a commit and a tag signed through Larsal pass `git verify-commit` and `ssh-keygen -Y verify` | `e24_s23_git_signs_and_verifies_a_commit_and_a_tag` ok in part A and in Verify's control; APP-09's `e24_s3c_git_signs_through_the_bundles_larsal_sign` ok in part B (the bundle's larsal-sign in the debug app, answered through the debug seam); `e24_s20_ed25519_signatures_are_byte_equal_to_ssh_keygens` and `e24_s20_rsa_signatures_are_rsa_sha2_512_and_byte_equal` ok; the negatives in `e24_s23_c1_f9_wrong_principal_revoked_expired_namespace_and_changed_payload_fail` ok. Mutants: V01a (namespace "git" to "gix" in the signed data) and V01b ("sha512" to "sha256") are each red in 9 git_sign tests, the commit-and-tag test, the recipe test and the byte tests among them; V02 (armor at 64 columns) is red in the two byte tests and the unit test `e24_s20_the_armor_is_ssh_keygens` | Verified |
| 2 | Deny, a lock or a changed payload signs nothing and leaves no partial file | `e24_s21_deny_lock_and_timeout_leave_no_sig`, the two c2_f6 tests (an existing `.sig` byte-equal after each), the four `e24_s21_a_payload_*` tests, `e24_s21_a_kill_at_the_hold_point_leaves_no_sig` and `e24_s21_an_existing_sig_or_a_link_is_never_written_through` ok in part A and in the control. Mutants seen red: V16 (the user's Deny no longer ends the request, `_ => {}` at server.rs:1121) in `e24_s21_deny_lock_and_timeout_leave_no_sig` and `c2_f6_an_existing_sig_is_unchanged_after_deny_lock_and_timeout` (5 git_sign and 8 server tests in all); V07 (no check after the agent's reply) in the four payload tests, `c2_f6_an_existing_sig_is_unchanged_after_each_payload_change` and `c1_f3_only_the_path_changes_a_swapped_folder_is_refused`; V11 (a failure leaves an empty `.sig`) in 15 tests, both c2_f6 and the Deny test among them; V08 (a plain rename that replaces) in the two no-replace tests; V20 (the temporary file kept when the rename fails) in `e24_s21_an_existing_sig_or_a_link_is_never_written_through` and `c2_f1_a_sig_link_in_a_linked_folder_is_not_followed`; V09u (the temporary file made 0644) in `e24_s21_file_mode_writes_only_the_sig_owner_only` and `c2_f1_a_payload_in_a_linked_folder_signs`, with the test processes under umask 022 (under 077 it survives: V-3) | Verified (V-3 Info) |
| 3 | The owner's git settings are untouched | Every git run of the tests is Xcode's git with `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null` and a throwaway HOME (git_sign.rs:1497-1510); larsal-sign reads only HOME, TZ and, in the debug hold point, the two test switches (`e24_s21_larsal_sign_reads_only_home_tz_and_the_debug_switches` ok); Larsal writes no git setting (the recipe is copied, ffi ssh.rs:103 and :919). Mutant V19 (larsal-sign also reads GIT_CONFIG_GLOBAL) is red in that test. The owner's ~/.gitconfig, ~/.config/git and ~/.ssh, by `stat -f '%i %z %m'` only, are `484003289 295 1793665587`, `4553366 96 1752842879` and `5132298 320 1793371716` both before Verify's first run (01:34:15) and after its last (02:08:49); the builder and both Checkers report the same two git numbers | Verified |
| 4 | Two Checkers (keys and secret handling) | Round 2: C1 APPROVE_EXACT_CANDIDATE on 30613c9 (fix.patch `ef4b7b28…`, tree 3314f43e); C2 REQUEST_CHANGES with no blocking finding, asking only for the test fix of C2R2-F1. The lead approved with limits (lead row 2); the pick carries that tree | Verified as ruled (C1R2-F1 open, Low) |

**The agent side and the round 2 rulings.** Verify's further mutants on 4226ade, each in the private copy and put back:
- V03 (the git digest line shows only the first 32 bytes) is red in git_sign `e24_s23_a_relayed_request_is_once_only_with_the_files_digest` and `e24_s24_an_ad_hoc_copy_with_the_same_identifier_is_not_the_relay`, and in server `e24_s23_a_relayed_git_request_is_once_only_and_never_remembered` and `e24_s10_until_lock_signs_again_without_a_question_and_lock_ends_it`.
- V05 (`!relay` dropped from the scope filter: the relay may use a grant) is red in the git_sign and server relayed tests.
- V06a (no git-error when no one answered) is red in server `e24_s23_git_error_is_told_unless_the_user_denied`. V06b (git-error told after the user's own Deny) is red in that test and in both relayed tests.
- V04 (the relay matched without the code directory hash) is red in git_sign `e24_s24_an_ad_hoc_copy_with_the_same_identifier_is_not_the_relay` and platform `e24_s24_a_peer_runs_its_own_file_code_and_its_class_is_checked`.
- V12 (back to `open_dir(folder)`, C2-F1) is red in `c2_f1_a_linked_tmpdir_signs` and `c2_f1_a_payload_in_a_linked_folder_signs`.
- V13 (no `env_clear` in the verify modes) is red in `tests::c1_f3_the_verifier_gets_only_path_and_tz`.
- V18 (the parent watch does not close the connection) is red in `e24_s24_the_parent_ends_while_the_question_shows`.
- V14 (the seam's unknown reply tells the input back) is red in `c2_f2_the_seam_never_tells_a_password_back`, `c2_f3_the_seam_reads_one_byte_at_a_time` and `e24_s3c_the_seam_allows_only_with_the_typed_password`. V15 (a buffered reader in `serve`) is red in `c2_f3_the_seam_reads_one_byte_at_a_time`.
- The closures of E24-S3b's rows: V21 (F-939: `&& self.epoch == t.epoch` dropped from `State::stands`) is red in server `r3_an_allow_once_waiting_to_complete_signs_nothing_after_an_end`; V22 (F-929: ad hoc code labelled "Verified code") is red in server `r2_verified_is_said_only_for_apple_or_developer_id_code`; V23 (F-940's MP2: `vault_password_ok` takes any open vault) is red in ffi `r4_a_another_open_vaults_password_answers_deny` and `r4_b_a_password_typed_for_one_question_is_not_used_by_the_next`, and in `e24_s3c_the_seam_allows_only_with_the_typed_password` and `c2_f3_the_seam_reads_one_byte_at_a_time`.

**larsal-sign's check of the agent's signature** (sign.rs:587-591; C1R2-F1 = C2R2-F1). V17 (K42: the check removed) survives: git_sign 36 of 36 and larsal_sign 8 of 8 green. The check is right by reading, and C2's P15 ran it: the head refuses a valid signature over another digest and writes nothing. The test races. Its stand-in agent ends right after its reply, `set_read_timeout` on the closed socket fails with EINVAL (sign.rs:515-517), and larsal-sign refuses before the check runs. T17, the Checkers' fix (the stand-in agent reads to its end after its replies), applied alone in the private copy: `e24_s21_b` green 3 of 3. V17b, T17 with K42: red at git_sign.rs:405, larsal-sign exits 0 (it signed) where 1 is expected. Both put back.

## Mac QA from the frames

Part B's `SshKeyUseTests/gitFrames()` drew the story's frames offscreen in light and dark: e24-s1-git-approval, e24-s1-git-error, e24-s1-git-setup and e24-s1-git-setup-empty, each a PNG with its accessibility dump, in the run root's s/target/larsal-shots. The 8 dumps are byte-equal to the builder's guarded native run 2 at 30613c9 (builds/e24s3c/r2/frames) and to Verify's copies (proof/frames). Verify compared each dump with the frames' words in design/option-a/proposals.html (lines 1029 to 1034 at 4226ade). Each difference is a proposed W-21 row:
- git-approval: the subtitle reads "Local relay · direct caller unknown" (the frame has "Demo local relay …"; row 2.5).
- git-approval: the requester line drops "(demo)"; the digest label is "SHA-512 payload digest" over lowercase hex (the frame has "Demo SHA-256 payload digest"; the digest LD row); the code line and the path hint line are added, and the note drops "Runtime code identity remains to be checked." (row 2.1).
- git-setup: the recipe is in git config file sections, and the tag and allowed-signers parts sit in the panel (rows 2.7, 2.8); W-QS-08 and the "proves the key" note are added.
- git-error: the words equal the frame's.
- The glyph: shield-check and warning-circle, not a git glyph (row 2.4).

Verify opened light git-approval and dark git-setup. In git-approval, the heading, the panel's four labels, the fingerprint (once), the code line, the path hint, the once-only note, and Deny (focused) with Verify and Allow Once stand as drawn. In git-setup, the sections, To sign tags too, Allowed signers example, Copy Public Key, Copy Recipe, W-QS-08, the two notes and Done stand as drawn. Pixels were not measured: no reference image of the E24 frames exists. Visible-window Mac QA of the live question is the owner's (W-08) and stays OPEN.

## Verify's own runs

Private clone of the project at 4226ade (source/), and a private copy (source-mut/, target-mut/) at 4226ade for the control and the mutants. Every build ran under compile.sb (`3242c0b9…`) and every test under run-key.sb (`75bb4f0c…`), Checker 2's round 2 profiles with the root paths changed. Two deviations:
- run-class.sb is run-key.sb plus writes and Unix sockets under /private/tmp/e9s2u-<n>-(wait|silent) and /private/tmp/larsal-session-<n>-<n>, where the larsal-sshagent and larsal-ffi unit tests make their folders (the guarded tool gives these by pid; Verify gives them by pattern).
- go1 ran the agent's control under run-key.sb by a slip (35 red, all from the sandbox); control2 ran it under run-class.sb.

Cargo ran offline and `--locked`, with 3 jobs and a CARGO_HOME that started empty. Before each heavy step the marks script looked for BUSY-native and HOLD-native-quiet. Verify's first base build waited on another run's BUSY-native from 01:37:49 and was stopped by Verify at 01:41:48 (its own process), so that Verify would build only in the private copy. Power: AC, 100% charged, powermode 0, in every one of the 132 run and build logs; load 5.7 to 11.1 (run/log/*.log first lines). Git for the clone and the diffs was Xcode's git by its full path, with HOME in Verify's root.

| Run | Result |
|---|---|
| Control (01:44:29 to 01:49:20; control2 01:51:16 to 01:52:03) | git_sign 36 ok; larsal_sign 8 ok; larsal-platform codesign 6 ok; larsal-ffi ssh 10 ok; larsal-sshagent server 42 ok (control2, run-class.sb) |
| Mutants (01:49:20 to 02:07:58) | 24 mutants in 26 runs, one at a time. Red, each in its named tests: V01a, V01b, V02, V03, V04, V05, V06a, V06b, V07, V08, V09u, V11, V12, V13, V14, V15, V16, V17b, V18, V19, V20, V21, V22, V23. Survived: V17 (K42, C1R2-F1) and V09 under umask 077 (V-3). Each file was put back and compared byte for byte, and source-mut's `git status --porcelain` is empty after each batch. Diffs, the replaced files and logs are in proof/mutants/ (SUMMARY.txt) |
| T17 and V17b | T17, the Checkers' fix of e24_s21_b's stand-in agent (proof/mutants/T17.diff), alone: green 3 of 3. With K42 (V17b): red at git_sign.rs:405. git_sign.rs put back byte for byte |
| Release | `cargo test --release -p larsal-cli --test git_sign` built under compile.sb, run under run-key.sb at 02:03:30: 36 of 36 ok, e24_s21_release_larsal_sign_ignores_the_hold_variables among them (run/log/rel2-git_sign.log; go2's first release line passed a literal `-` as a filter and ran nothing) |
| Final control | On the restored copy, the test processes under umask 022 (02:08:20): git_sign 36 ok, larsal_sign 8 ok. go3's control3 had the same `-` slip and ran nothing |
| Leftovers | No process of Verify's is left. target-mut (5.7 GB) was deleted after the results were saved. source/ and source-mut/ are at 4226ade with an empty `git status --porcelain` |

## The open and carried rows

| Row | Severity | Judgement |
|---|---|---|
| C1R2-F1 = C2R2-F1, the agent-signature check held by a race (lead row 2) | Low | Real; agreed with the lead. The product refuses correctly, and an agent that replies and closes makes larsal-sign fail closed. The test does not hold the check: V17 (K42) survives here as for both Checkers. The fix is test-only: the stand-in agent reads to its end after its replies. Verify's runs: T17 alone green 3 of 3, T17 with K42 red (V17b). Open, to the next story that edits larsal-sign (E24-S7 at the latest). Not blocking |
| C2R2-F2, nothing tests start()'s unbuffered /dev/stdin handle (N4) | Info | Real and allowed by the ruling; CANDIDATE-NOTES names ssh_seam.rs:152. Recorded in the same row as C1R2-F1 (lead row 2). Not blocking |
| C2R2-F3, N7 masked | Info | No defect: `answer_ssh_question` keeps a typed password only for its own question and the slot is cleared when the question ends; the worst case is a Deny. No row, as ruled |
| C1-F4, the debug hold point's limits (K10, K11) | Info | Carried as ruled. Debug only; Verify's release run ran the release-only test: the release larsal-sign ignores both hold variables and signs (git_sign release 36 of 36 ok) |
| C2-F7, K16, K19 = M14 and M19 masked | Info | Carried as ruled; each mutant is refused by a later check before anything is written |
| C2-F8, a linked .pub refused with the key-line words | Info | Carried as ruled; a text-only change cannot tell a link apart |
| INT-06.E24.24's "actual verified direct caller" | Low (OPEN) | Carried as round 1 wrote it: larsal-sign cannot prove which program started it, so the question says "direct caller unknown" and "git · Unknown repository" and the request is once only (V05 red when that rule goes). The relay's team check (LD-396, gate E24-G01) stays open |
| The missing git glyph | Info (W-21) | Carried: shield-check and warning-circle |
| F-749, a key whose comment changes | Info | Carried as ruled; by reading, any entry edit gives the key a new revision |
| F-928, the revision check waits for the session state | Info | Carried by ruling, not fixed. Its register status says "Fixed in E24-S3c with a test that a list replies within 2 s while the session state is held" (V-1) |
| The release-only test's lane | Info | Real proof-scope gap: the guarded release lane selects larsal-core's tests only. Verify ran it once (above); the row stays open until a lane runs it |
| V-1: F-928's status names a fix E24-S3c did not make | Info | Records only: the status should say carried by the round 2 ruling, with its next story |
| V-2: the relay rows say "code directory hash" only | Info | `PeerIdentity::runs` (codesign.rs:630-632) compares code directory hash, identifier and team. The proposed LD row and card 1.6 name the hash only; the adopted rows below use the code's words. The behaviour is stricter than the words, so nothing is weaker than proven (V04 red) |
| V-3: the `.sig` mode test depends on the umask | Info | `e24_s21_file_mode_writes_only_the_sig_owner_only` checks mode 0600. With the test process's umask 077 (Verify's go1), V09 (0o644 at `create_in`) survives, because the umask masks 0644 to 0600; with umask 022 it is red in that test and in c2_f1_a_payload_in_a_linked_folder_signs (V09u). The code is right (0600 at sign.rs:657). A test that sets its own umask, or checks the mode under 022, would hold it in any environment. Open, to the next story that edits git_sign.rs |
| E24-S3b's rows closed by E24-S3c | — | F-929 (Medium), F-939, F-940, F-941, F-951 and F-952, and C2R3-F4 and the R7 wrap: closed by 4c8e495 with the builder's tests, all ok in the run of record; Verify's V21 (F-939), V22 (F-929) and V23 (F-940's first guard) are red in the closing tests. F-951 rests on the builder's release-symbol proof (proof/r6-nm.txt) and on reading the `cfg(any(test, feature = "test-touch"))` lines (codesign.rs:311, :325; mod.rs:30) |
| Round 1's closed rows (C2-F1 to C2-F6, C1-F1 to C1-F3, C1-F5 to C1-F9) | — | Closed in round 2 as the builder's rows say; Verify's V12, V13, V14 and V15 re-confirm C2-F1, C1-F3 (env_clear), C2-F2 and C2-F3 |

Nothing Critical or High is open. None of these rows blocks the story.

## Limits of this signature

1. **The run of record is read, not rerun.** Verify's own runs cover the story's Rust programs on 4226ade (control, mutants, the C1R2-F1 fix, a release build of git_sign).
2. **No Swift run or Swift mutant by Verify** (never xcodebuild or swift). The Swift checks, APP-09 and rule 10's hidden launch rest on part B's native lane. Visible-window Mac QA of the live question is the owner's (W-08), OPEN.
3. **Frame parity is proven for presence and words only.** No reference image of the E24 frames exists. The W-21 rows go to the owner's one-pass review (LD-268).
4. **INT-06.E24.24's direct caller is OPEN**, and the relay's team check (LD-396, E24-G01).
5. **The agent-signature check has no committed test that holds it** (C1R2-F1, Low). It rests on reading, C2's P15 and Verify's T17 and V17b runs.
6. **Profile deviations and slips.** run-class.sb gives the folder classes by pattern. go1's agent control ran under the wrong profile and was run again. Two lines passed a literal `-` as a test filter and were run again. go1 and go2 ran their test processes under umask 077, which hid V09 (V-3). The run of record used the reviewed tables unchanged.
7. **git is Xcode's 2.54.0**, not the card's 2.56; git's argv was logged from 2.54 by the builder.
8. **Kernel claims** (EINVAL on a closed peer) rest on the Checkers' probes on this Mac (macOS 26.7.4).
9. **arm64 only**, offline. The run's own stated limits apply (yanked status not proven, offline index).

## Evidence

| What | SHA-256 |
|---|---|
| Round 2 fix.patch, round2.patch, e24s3c-r2.bundle, source-seal.json | `ef4b7b28993605c99f02585318397dd8abf8aa865e04b2dc20fe315727c47b28`, `4eff654b683890835d9ea62d3a7304a3d6d0ffdf815bafec7a0044d697d7326e`, `8c8a04892c0a260a4b837f71f0e0c4ae83131592143c46b6b9bb272723a680ab`, `1f8a05556884dc73766e0ff7112b02ca9746f94eaa58991e9f759fde165ac21c` |
| CANDIDATE-NOTES.md, NOTES.txt, proposed-cards.md, proposed-LD.md, proposed-findings.md, r2-rulings.md | `dfae219ac1b5f13c901720991be1a2780b659f55db17a34c0797d7fd40e69585`, `1365fc5348dbc12ee793dbf0598aece314980cc43bd4f5de8f49928221d714eb`, `640e1ef19a7a71a9c02439d37524cc2f1a391d913a50f740d5c637c199ddd2f9`, `9df1731ed8f7358d43921421b47f03a93b3abdc175d0f5b45b0147a292fc64d7`, `0ba2304bf4cfa51f1b2aa1fa624ca8ecc9bc42245575540783791198dce6130f`, `eb1b5fdac63a0191eedc9a15b223670b22b2c51b21c84aed4706e66b706a37d7` |
| Round 2 c1-report.md, c2-report.md, c1.json, c2.json (results-r1205) | `fdb2fb4b3c9b1dd6e78e00ee9cae630d8464d199055aa57f893589f72516c09a`, `105a640aab4d2908c833fb002635c2766ec6a2d238e020f493417ce8d5cf96fe`, `109985c9408431272dd0b99a980156b0c95faf054753cee3920a2ab19af3fd2c`, `8bd163b0d01a2a5a4b9f2ecb50b66a2ba2e71a144a764ba98c17c33178e89c27` |
| proof/r2 tables-moved.txt, mutants-r2.md, rebase-range-diff.txt | `fcb8e71a82601142f40e113355a90e676298baedef32880e62c69316edeb2858`, `5e1f431d32e7f97ce69c6a14527a78b8c4ba9f33e2fc4bd1705233ecdd5f31b6`, `205b9f3c07e916bc624a32e1bd8cfc70f38e148e67cd998e8e709e385725fab2` |
| Part A summary.txt, summary.json, test-names.json, run.json, run-start.json | `14959fe77522bac7d1ad264655fa16835f5fbe6d232cc5b95137060cfcdcea3c`, `035d7a8b5c632fce6fe35173ccab373a3c7c7c6c6837b453175a8ec93213fe8e`, `d7925a9528eb10357189b939fa7c0b67d2930e176de730f4ffcb6945f47c43c6`, `50730af89b0a15a23161f3d03a9e7bae4151663724dbbec522f9e757764009d4`, `4b49d69d08c1c34e59659bb5be4ee72dbe0493c7872ea8b91f729ac86f16a888` |
| Part B summary.txt, summary.json, test-names.json, run.json, run-start.json | `aab73b97e9f916417bcf39fb60ef311250bae99165cd67c950d4c3b43ed03fb0`, `3bbd36af6fe51866fd26c64204211b44be7640dbfed005d90f478d7d6aac1384`, `99fac401619a73f5f7ff0640532e3aeb39772dbefb87c068a79238f49aee3823`, `04705c2bb23d23ba8351f0f6c797cc03022dd1c19771ded82d32c52da3a18ef6`, `5e19a0c8e2e98f79f6e351c6d3cbcb3840353e4089aa27edb93f37ce65bf120c` |
| Baseline test-names-75d9782.json, waivers-m30.json, records-m30 lead-rows.md, build.txt, verify_tables.txt, testscan.txt, lanes.txt, lint.txt | `02b0209f4c84e2438bd355e5cfa42358188ed6035cf8b2b992657b0123ade60c`, `9f003b47e3bd697d02719223c5a00314ac7fa9e7f19907c3e80245599cc7c6ba`, `d78cf1855d0d6588d8d14b19d0d9619ef84cea68254bee4f88dc5bd17a2a10a3`, `7145b6b7a8b3cb403ea20f8d75a0ecba5bae7f26eb80fe31b142710e83be1bc7`, `165ee985903e8aeb8c9fb5c00f7b2df5946515e534165fb1dbea840a1735939b`, `c0955998c9ffe2acf5849a87ad0e6c8ebbd5ec49040051c48d928011a321a33a`, `bc2d18e78a647b5e0e876d87add643df034dece42e83c0a4b295b2029c4645a9`, `5e270bebc59d6cbe6a619fd768a2b69c2cdaf7ebdd26c96526b5352ce540fab1` |
| Verify's profiles compile.sb, run-key.sb | `3242c0b991338feda3ad423414dde09da4b591f648462d33b8403cec4cd22159`, `75bb4f0c6fd07c369bf847d22851fd128effbe6fb0d626372df7e78f20aea55b` |
| Verify's proof, logs and scripts | listed with their hashes in FINAL-SEAL.json |
| Verify's seal | `/private/tmp/larsal-m30v-e24s3c-WPvQ87uZ/FINAL-SEAL.json`; copy in builds/e24s3c-verify/ |

## Report end

- Story: E24-S3c. Verdict: signed with limits at 4226ade (candidate-m30).
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E24-S3c-git-signing.md`. The board line, card edits, LD rows and findings rows are in E24-S3c-proposed-rows.md.
- Open: C1R2-F1 = C2R2-F1 with C2R2-F2 (Low, next larsal-sign story, E24-S7 at the latest); INT-06.E24.24's direct caller and the relay's team check (Low, OPEN); the release-only test's lane, V-3 (Info); C1-F4, C2-F7, C2-F8, F-749, F-928 and the glyph (Info, carried); V-1 and V-2 (Info, records). Nothing Critical or High is open.
- Next step: the lead's m30 records commit with these rows, E24-S3c Done.
