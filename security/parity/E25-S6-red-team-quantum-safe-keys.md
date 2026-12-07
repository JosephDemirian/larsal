# E25-S6 Red team run against quantum-safe keys: Verify sign-off

Story: E25-S6 (plan/epics.md). Cards: CRY-05 (CRY-05.3, .8, .11, .12, .16, .17, the edge cases, T11), FIL-01.11, FIL-02.13, FIL-02.21. Decisions: the lead's round 2 rulings (R2-1 with R2-1a, R2-2 with R2-2a, R2-3 withdrawn, R2-4, R2-5; builds/e25s6/r2-rulings.md), LD-340, LD-673. Rounds: round 1 was the Red team's attack tests (DONE), then the builder's fixes at d7dc86a. Checker 1 asked for changes (C1-F1 Medium, blocking). Round 2 (head ecad80a) was approved by Checker 1 and Sensitive crypto Checker 2, both APPROVE_EXACT_CANDIDATE, 2026-12-07.
Date: 2026-12-08.
Role: Verify. Proves candidate-m38's top `d0baf3b4fb63eafb087a11add59e35a4298b15fb` from a private clone: the carried patch, the tables commit and the lead's two-part guarded run of record (read, not rerun). Verify's own runs at d0baf3b were the story's R2-2, F-893 and F-892 tests and three named mutants in a private copy, each red and then put back.

**Result: signed with limits.** Commit `d0baf3b4fb63eafb087a11add59e35a4298b15fb` (tree `6af0d672c4f40b74c7f1c0280a3ecb9e23e5b20f`) sits on Main after m36 (`86b6dd0a1764a84d105ee808f38f6648cc871ea3`) with two commits, 34e0b37 (the story) and d0baf3b (the guarded tables). The run of record is two parts of d0baf3b with one tool. Each part reads **Overall PASS** under the 3600 s cap: part A, static and rust, 2481.0 s; part B, native, docs and fuzz, 1289.3 s. Results: Rust 5955 passed, 0 failed, 198 of 198 programs; Swift 562 of 562; APP-09 19 of 19; docs 26; fuzz 40 routes. Against m36's names, 0 lost and 0 newly ignored, with no waiver. Every attack the card names is refused by a test named after it, and each test goes red when its defence is undone. Nothing Critical or High is open, and no finding blocks.

## The whole difference

| Item | Result |
|---|---|
| Base | Main `86b6dd0a1764a84d105ee808f38f6648cc871ea3` (after m36: m36's candidate top 177cf9c and its records commits). m37 (E23-S4) is not landed. candidate-m38 is 86b6dd0, then 34e0b37 and d0baf3b, built by levers/m38_build.sh and checked by levers/lead-tools/m38_start.sh |
| Commits | `34e0b37cb968e34fe9eed284ea102f57a5e655c8` (tree `53c71d10`), `d0baf3b4fb63eafb087a11add59e35a4298b15fb` (tree `6af0d672`). Each has author and committer Joseph Demirian <hello@JosephDemirian.com> and no trailer (`git interpret-trailers --parse` prints nothing) |
| The reviewed patch | Round 2 fix.patch, SHA-256 `13d60895b304cbafd395c70724955b745e9e96ecf05a38cfd271047975b392af` (`git diff 63c9866..ecad80a`), approved by both round 2 Checkers. `git apply --index` on 63c98664ab631d0f656c6a9881f9d9add9fcbd70 writes tree `3edc235762ddf65fbc6c92086fff416ff8756e64`, the approved tree. The bundle (SHA-256 `eeb35474…8c17`) holds `refs/heads/e25s6` = ecad80a296aa8bdecd4b61499dc4dbde1411601f with that tree. round2.patch SHA-256 `a06d2606…b4b3` |
| Carried onto m38 (34e0b37) | It changes exactly the patch's 20 paths (the path lists are equal). On the 19 paths Main did not change since 63c9866, 34e0b37's blob is the approved blob of 3edc2357. On crates/larsal-ffi/src/sync/tests.rs, which both sides changed (build.txt: "paths 20 line unions with BASE"), 34e0b37's blob `94f23b1f` equals `git merge-file` of Main's file, the base's and the approved one, which is clean (exit 0). The diff from Main to the pick is exactly E25-S6's diff from the base to the approved file (+13 −1, T29's F-712 edit, line for line). The diff from the approved file to the pick is exactly Main's diff from the base (+1428 −9). So every E25-S6 line and every Main line is there |
| The tables commit (d0baf3b) | Changes only `scripts/guarded/tables/pins.json` and `programs.json`. pins.json: `reviewed_commit` dea21c8 becomes 34e0b37, and a new `reviews.m38` text is added. 69 rows before and after, and byte_checks are unchanged. 41 pins move in 36 rows, in six paths (larsal-cli, -crypto, -ffi, -files, -platform, -server). Each new value is the path's tree at 34e0b37 and at d0baf3b, and each old value is 86b6dd0's. No other field of any row changes, every moved pin is on a path the pick changed, and no pin the pick touched is left (0 stale). programs.json gains exactly two rows, `workspace:larsal-crypto/sync_pq_wipe_schedule` and `workspace:larsal-crypto/tls_pq_wipe`, each `{"classes": [], "profile": "harness-runtime-base.sb"}`, as all of larsal-crypto's 20 other program rows have. routes.json and needs.json are unchanged, and native-expected.txt stays `562 19`. No other grant is added |
| What the story touches | crates/larsal-crypto (pq.rs, account.rs, lib.rs, tests), larsal-files (decrypt.rs, tests), larsal-ffi (files.rs, tests), larsal-cli (files.rs, fil02), larsal-platform (net tests), larsal-server (syn01), scripts/check-release-seams.sh (new), scripts/repro-build.sh. No Swift, spec/, plan/ or Cargo file: the card words are this page's proposed rows |

## The run of record: d0baf3b

The lead started both parts from one tool copy, through levers/run_part3.sh: part A `--only static,rust` (root /private/tmp/larsal-gc-d0baf3b-YN3w) and part B `--only native,docs,fuzz --part-of` part A's root (root /private/tmp/larsal-gc-d0baf3b-qwor). Both used `--baseline` test-names-177cf9c.json (m36's run of record, 6690 names) and `--waivers` builds/records-m38/waivers-m38.json. Verify read both and did not rerun them. The lead's copies (builds/m38-run/partA, partB) equal the roots' summary.txt, summary.json, run.json, run-start.json and test-names.json byte for byte.

| Item | Result |
|---|---|
| Overall | Part A **PASS** (only static,rust), tool exit 4; part B **PASS** (only native,docs,fuzz), tool exit 4. summary.txt SHA-256 `faca83f9…562e` and `c06dbf28…61f8` |
| Commit, tree, tool | Commit d0baf3b in each part's run-start.json, run.json, summary and test-names.json; tree 6af0d672. "tool against the commit: equal" in both run logs (22:46:02, 23:35:55). The two parts' 23 `tool_sha256` are equal to each other and to scripts/guarded at d0baf3b. Custody 0 changed. Grants: 69 rows read, 0 withheld, reviewed commit 34e0b37 |
| Steps | Part A ran static and rust only; part B ran native, docs and fuzz only (each the other's "not requested") |
| Time | Part A 2481.0 s (22:45:58 to 23:27:16), hold wait 0 s. Part B 1289.3 s, plus a 90.0 s hold wait outside the cap. Power, from the lead's note: part A started on AC (battery 3 %, charging), and the owner unplugged during it (64 % at 23:27). Part B started on AC (63 %, charging) and was on battery from about 23:45 (74 % at 23:59:41, discharging, powermode 2) |
| Static | 19 of 19 steps. Names PASS (12905 files, 19 vault files name only). Unsafe 767 in 21 crates. Advisories, bans, licenses and sources ok; yanked status not proven (offline index), as in every run |
| Rust | 5955 passed, 0 failed, 154 ignored, 198 of 198 programs: workspace 4631/0/127 (172), sync 897/0/20 (17), net 94/0/7 (2), release 288/0/0 (6), release-browser 45/0/0 (1). The ignored tests run alone: `pq::tests::cry05_17_pq_stack_depth` ok in workspace (9.102 s) and release (3.599 s), and release ssh_stack_wipe 4 ok. Guard library requests 0. The two new programs are not in the "new programs (base profile only)" list: their rows are in |
| Swift | Log: 562 tests in 89 suites passed. Bundle: 562 passed, 0 failed, 0 skipped. Database: 562 cases, 727 runs, 562 ok. E25-S6 has no Swift change |
| APP-09 | 19 passed, 0 failed |
| Docs | 26 passed, 0 failed |
| Fuzz | 40 routes, all exit zero, fewest runs 1183, no new route |
| Baseline | test-names-177cf9c.json (SHA-256 `16eeb71f…cc8f`). Part A: 6083 compared, **0 lost**, 0 newly ignored, 0 waived, 26 new. Part B: 607 compared, 0 lost, 0 newly ignored, 0 waived, 0 new |
| Waivers | waivers-m38.json, 0 rows (SHA-256 `11e5c048…7cc3`): E25-S6 removes and renames no test (testscan 5480 to 5503, 0 gone, 23 new) |
| Crash reports | Part A: 1 new, `larsal-2026-12-07-230817.ips`, the `larsal` binary's quit-signal re-raise inside larsal-cli/fil02's run window (pid 33442, F-851's kind). Own and not on purpose: `[]`. Part B: none new |
| Native | Owner simulator folder unchanged in A1, B1 and G1. Kernel rows lost 0 in each. 8 build pids of A1 read once with their parent's image (README limit 28) |

**The story's tests by name, in part A.** The 26 new names in part A are the story's 23 new tests, every one ok. The larsal-ffi F-892 tests run in the workspace and sync lanes, and the platform hello-retry test in the workspace and net lanes, which makes 26 entries. By crate:
- larsal-crypto lib (192 ok, 5 ignored):
  - pq::tests: `cry05_3_r2_2_…`, the oracle, the X-Wing enc, the composite size and halves, and the prefix, label and ctx tests.
  - account::tests: `cry05_8_r2_2_…`, `cry05_rt_f893_…`, the ±1 byte test, and one signature for another record.
  - tls::tests: `cry05_17_tls_no_freed_block_holds_a_draw`, the ML-KEM half stripped or swapped, and the TLS oracle.
  - wrap_record::tests: a record labelled hybrid whose bytes are classical.
- The programs `sync_pq_wipe_schedule` and `tls_pq_wipe`, 1 ok each.
- larsal-files lib (158 ok): `cry05_12_r2_2_…`, `cry05_rt_age1pq_…` and `cry05_rt_f892_one_contributory_check_…`.
- larsal-ffi files::tests, two F-892 tests, in the workspace and sync lanes.
- larsal-platform net, the hello retry, in the workspace and net lanes.
- larsal-server syn01, F-957.
- larsal-cli fil02, F-892.

The changed T29 test, `cry05_19_t29_no_key_in_any_stored_byte_after_e25s3`, is ok in the sync lane. Both FIL-01-T18 tests are ok in part A's whole-crate run.

## The story's checks: the attacks

Card: "every attack is refused or shown to the user, each by a test named after it that fails when its defence is undone (in a private copy, rule 11); no Critical or High open." Each test below is ok in part A. Mutants are the Red team's (M), the builder's (B, M21, M22), Checker 1's (C, D, M91) and Verify's (marked V, run at d0baf3b).

| Attack | Test | Defence | Mutant that undoes it |
|---|---|---|---|
| Strip or swap the post-quantum half of a wrap | pq `cry05_rt_xwing_enc_with_its_mlkem_part_zeroed_cut_or_swapped_from_another_wrap_is_refused`; wrap_record `cry05_rt_a_record_labelled_hybrid_whose_bytes_are_classical_is_refused`; E25-S3's `cry05_7_a_server_that_strips_or_swaps_the_post_quantum_half_is_refused` | open refuses an enc that is not 1,120 bytes before any decapsulation; a swapped or zeroed half decapsulates to another secret and the tag fails | M08 (a short enc padded to 1,120 bytes): both red |
| Strip or swap the post-quantum half of a signature | pq `cry05_rt_composite_key_or_signature_of_the_wrong_size_or_with_a_half_removed_zeroed_or_swapped_is_refused`; `cry05_rt_composite_prefix_label_or_ctx_changed_is_refused`; account `cry05_rt_a_signature_over_one_record_is_refused_for_another_record_or_purpose` | `verify_ctx` needs both halves, exact size, the Prefix, label and ctx; the binding covers the account id | M02 (either half), M04 (trailing bytes), M03 (no Prefix), M05 (no account id): each red |
| Strip or swap the post-quantum half of a TLS offer | tls `cry05_rt_tls_mlkem_half_stripped_or_swapped_from_another_offer_never_agrees`; platform net `cry05_rt_hello_retry_toward_a_classical_group_ends_the_sync_handshake_with_one_alert`; syn01 `cry05_rt_f957_a_client_listing_x25519_first_gets_x25519_and_the_classical_log_line` | the 64-byte secret holds both halves; the sync client offers X25519MLKEM768 alone and ends a retry toward a classical group with one alert; the server logs every classical handshake | M07 (ML-KEM half zeroed), M09 (sync client lists classical groups), M10 and M11: each red; M12 green, equivalent on the wire |
| Wrong-size key | account `cry05_rt_receiving_key_one_byte_short_or_long_with_a_valid_binding_is_refused` | the binding check decodes the key first (1,216 bytes) | M06 (binding without the decode): red |
| Malformed key | files `cry05_rt_age1pq_with_a_right_checksum_but_a_malformed_key_or_seed_is_refused`; account `cry05_rt_f893_a_receiving_key_whose_x25519_part_is_low_order_is_refused_at_binding_and_pin` | `Recipient::parse` uses `check_public` (coefficients of 3,329 and 4,095 and seeds of 31 and 33 bytes are refused); binding and pin use `check_public` (F-893) | M17, M18; B5 and B6; **V: B5 red** |
| The all-zero ML-KEM t-hat | pq `cry05_3_r2_2_an_mlkem_t_hat_of_all_zero_is_refused_before_any_draw`; account `cry05_8_r2_2_a_receiving_key_whose_mlkem_t_hat_is_all_zero_is_refused_at_binding_and_pin`; files `cry05_12_r2_2_an_age1pq_recipient_whose_mlkem_t_hat_is_all_zero_is_refused` | `pq::receiving_key` refuses 1,152 zero bytes before FIPS 203's decode and any draw (R2-2a: every caller) | M22a (check dropped): all three red; M22b (check only in `check_public`): pq and account red; Checker 2's MX0: all three red; **V: M22a red in all three** |
| An old classical-only record in a new vault | wrap_record `cry05_rt_a_record_labelled_hybrid_whose_bytes_are_classical_is_refused`; E25-S3's `cry05_7_t12_cry04_t20_classical_record_refused_at_step_1`, larsal-sync `syn06_14_t19_n_refuses_a_classical_record_other_info_and_an_ed25519_binding`, larsal-proto `cry05_7_a_classical_record_is_refused` | a record must be the hybrid suite at step 1, and its bytes must be hybrid | M08 red (counts (1, 1, 1), not (1, 1, 0)); E25-S3's V2 (the suite check removed) |
| A test oracle that breaks X25519 on recorded bytes and tries to open them | pq `cry05_rt_quantum_oracle_with_every_x25519_secret_cannot_open_a_wrap_or_an_age1pq_stanza`; tls `cry05_rt_tls_quantum_oracle_with_both_x25519_secrets_cannot_rebuild_the_secret` | the combiner and the TLS secret both hold the ML-KEM share; with every X25519 secret and the recorded bytes, no guess opens (the control with the true ML-KEM randomness does) | M01 (combiner drops ss_m), M07, Checker 1's D1: each red. Limit (C1-F4): the bytes are the product functions' output, not a stored file |
| A Cancel or quit during the worst hybrid header (F-892) | files `cry05_rt_f892_one_contributory_check_per_stanza_and_a_safe_point_before_each`; ffi `cry05_rt_f892_cancel_ends_the_worst_hybrid_header_within_one_second_with_no_output`, `cry05_rt_f892_the_sheets_cancel_ends_the_worst_hybrid_header_within_one_second`; fil02 `cry05_rt_f892_larsal_decrypt_of_the_worst_hybrid_header_refuses_or_quits_within_one_second` | a safe point before each stanza; one contributory check per stanza | B1 (all four), B2, B3, B4: each red; **V: B1 red** |
| Secrets left behind (T27) | `sync_pq_wipe_schedule` (F-711); `tls_pq_wipe` (F-959 X8); tls `cry05_17_tls_no_freed_block_holds_a_draw` (X9); T29 with the F-712 edit | no freed block holds the KEM secret, its schedule, a plaintext, a TLS draw or half of the TLS secret; no stored byte holds a key half or a signer copy | M13, M14, M15, B7, M16b: each red (M16c green: the old T29's gap) |

## The release seam check (F-710, R2-1)

scripts/check-release-seams.sh is new. scripts/repro-build.sh:94 runs it after its three release builds, as `--core` with repro-build's own core feature arguments (none under `--no-net`), and it is its only caller (`git grep` at d0baf3b). Verify read the script at d0baf3b and checked that it is the approved blob:
- It builds the core with the caller's arguments only, then the `larsal` tool.
- It reads larsal-crypto's features from cargo's artifact records, and both must lack `test-kem-secret` and `test-p256-key`.
- It fails if target/release/liblarsal_ffi.a's SHA-256 changed under it.
- In that archive, `kem_shared_secret` must appear 0 times, and the control `13larsal_crypto2pq12check_public` at least once.
- A no-net core must hold no `6rustls`, `4ureq` or `11larsal_sync`.
- PASS names the archive's SHA-256.

The Checkers' replays (Verify did not build a release core, as the brief says):

| Replay | Result |
|---|---|
| P1 and P2, `--no-net`, round 1's head d7dc86a (Checker 1, c1 proof/f710/run.txt) | P1 94035184…b207 (75,482,544 bytes, 6rustls 0); the check PASSed, yet $out and SHA256SUMS held e7ef038c…8399 (90,021,056 bytes, 6rustls 13,176, 11larsal_sync 2,269): C1-F1 reproduced |
| P1 and P2, `--no-net`, ecad80a (Checker 1; the builder; Checker 2's R1) | P1 16425cbd…66d3 (75,484,336 bytes); P2 `check-release-seams: PASS … sha256 16425cbd…66d3`, network and sync symbols {6rustls 0, 4ureq 0, 11larsal_sync 0}; $out and SHA256SUMS hold 16425cbd…66d3. Checker 2's R1 gave the same archive byte for byte |
| net,sync, ecad80a | b521c6d9…c592 (90,022,848 bytes) before and after the check, PASS naming it, the same in $out |
| Control symbols (R2-1a) | `13larsal_crypto2pq12check_public` 9 times in both cores (3 in larsal-files' object, which calls it). `check_kem_binding` is 4 times in both, but only in larsal-crypto's own object, so it was rightly not chosen |
| Mutants | M21a and M91 (round 1's line 91 back): FAIL, "changed under this check", nothing copied. M21b and C7 (larsal-ffi `default = ["net"]`): FAIL, "a core built without net holds network or sync code". C6 (test-kem-secret on larsal-sync's product dependency): FAIL, kem_shared_secret 48. B9 and B10 (round 1): FAIL. Checker 2's S2 (test-random on larsal-ffi's product dependency): **PASS**, which is C2-F1 |

**Its limits.** (1) It runs only in the release lane. No guarded-tool route and no step of scripts/check.sh runs it, so a guarded run of record never does (C1R2-F2; F-710's status says so; an Info row for the next guarded tool round). (2) Its SEAMS set (line 59) holds `test-kem-secret` and `test-p256-key` but not `test-random`, E24-S2's OS-source failure seam (crates/larsal-crypto/Cargo.toml:102, random.rs:236-258), although its header (line 2) says no product build carries a test-only crypto seam (C2-F1; Low row). Today only two dev-dependencies turn `test-random` on (larsal-ffi Cargo.toml:76, larsal-sshagent Cargo.toml:27), so no product build has it. (3) The app path of repro-build.sh (without `--rust`) was not replayed by anyone, by rule (no release app build): there the core is rebuilt by build-core.sh with the same feature set after the check. (4) Run alone with another build's archive already in the target, it fails "changed under this check" by design (builder's note 6).

## Verify's own runs

A private clone of Main's repository (`git clone --no-hardlinks`, candidate-m38 fetched, d0baf3b checked out) with a private worktree for the mutants. Builds ran under compile.sb, cargo offline, `--locked`, `-j 3`, nice 10, with CARGO_HOME empty at the start. Test binaries ran under run-key.sb with `--exact` and one thread. Root paths are the only change to both profiles. Each mutant was written by an anchor found exactly once and put back by `git checkout`, then checked by SHA-256 and an empty porcelain status. Each heavy step waited while BUSY-native or HOLD-native-quiet existed.

Times 00:13:09 to 00:14:18 on 2026-12-08, with no wait: BUSY-native, held by another guarded run from 00:01, had cleared at 00:12:31, before the first build. Power: battery, discharging, 66 % to 65 %, powermode 2, load 2.83 to 3.69. The build of larsal-crypto's lib tests took 38.6 s; each rebuild for a mutant took 1.4 to 2.8 s.

| Run | Edit (each anchor found exactly once) | Test | Result |
|---|---|---|---|
| Control | none | pq `cry05_3_r2_2_…`, account `cry05_8_r2_2_…`, account `cry05_rt_f893_…`, files `cry05_12_r2_2_…`, files `cry05_rt_f892_one_contributory_check_…` | 5 of 5 green |
| M22a (R2-2) | pq.rs `receiving_key`: `if recipient.iter().take(MLKEM_T_HAT).all(…)` made `if false && …` | pq `cry05_3_r2_2_…` | **red**, tests.rs:1900 "t-hat zero", left None (`receiving_key` took the key) |
| | | account `cry05_8_r2_2_…` | **red**, tests.rs:516 "t-hat zero: the binding check", left Ok(()) |
| | | files `cry05_12_r2_2_…` | **red**, hybrid.rs:566 "t-hat zero", left Ok(Recipient(Hybrid(…))) |
| | | account `cry05_rt_f893_…` (not its defence) | green |
| B5 (F-893) | account.rs `check_kem_binding`: `pq::check_public(kem_public_key)` back to `pq::receiving_key(kem_public_key)` | account `cry05_rt_f893_…` | **red**, tests.rs:483 "zero: the binding check", left Ok(()) |
| | | account `cry05_8_r2_2_…` (`receiving_key` still refuses a zero t-hat) | green |
| B1 (F-892) | decrypt.rs: `if !control(Phase::Validate, 0) {` made `if false && …` | files `cry05_rt_f892_one_contributory_check_per_stanza_and_a_safe_point_before_each` | **red**, hybrid.rs:535, the result is not `Cancelled` |

Each mutant was put back with its file's SHA-256 equal to the start and the porcelain status empty. The worktree ended clean at d0baf3b and was then removed.

## The open and carried rows

| Row | Severity | Judgement |
|---|---|---|
| C1R2-F1 | Info | Real: the builder's limit words ("cannot be told from strong ones") contradict their own example (a t-hat with a few non-zero coefficients shows in the bytes and anyone could open it). Closed by the CRY-05.8 and CRY-05.12 words adopted at m38 (only the all-zero t-hat is refused; other weak keys an owner makes are out of scope even where the bytes show it), folded into the owner-weak-key Info row |
| C1R2-F2 | Info | Real: no guarded-tool route runs the seam check (callers: repro-build.sh:94 only). F-710 closes in the release lane only and its status says so; new Info row, open, target the next guarded tool round |
| C1R2-F3 | Info | Real, pre-existing (red at the base 63c9866 too; the code under test is unchanged): whole-crate runs of larsal-files lib can see FIL-01-T18 red. Joined to the probe Info row, open, target the next story that edits larsal-files' probe tests. m38 part A's whole-crate run passed (158 ok, both T18 tests ok): this landing's evidence |
| C2-F1 | Low | Real (script line 59; S2 PASSes). No impact today. New Low row, open, target the next guarded tool round or the next story that edits scripts/check-release-seams.sh, whichever comes first |
| C2-F2 | Info | Real, all inside R2-2's limit. (a) tls.rs `server_in` (:243-252) reads the client's ek with `EncapsulationKey768::new` only. (c) The pq test's control sets `one[0] = 1`, so a first-byte-only scan survives. These two are open, target the next story that edits tls.rs or `pq::receiving_key`. (b) Closed by the CRY-05.8 clause for the one-request key: approval.rs `responder.check` runs before `ECompared`, then `seal_body`'s `wrap_record::make`. The CRY-05.3 decode sentence now excludes the TLS shares |
| C1-F3 (round 1) | Info | In the probe Info row (R2-4) |
| C1-F4 (round 1) | Info | Real test-scope limit (the oracle runs on product-function output). Open, target the next story that edits pq/tests.rs or larsal-files' hybrid tests |
| C1-F5 (round 1) | Info | Closed: the baseline name check catches a lost program, and m38's two program rows list both programs. Both ran in part A |
| F-892 | Low | Closed by E25-S6, with four tests ok in part A (ffi in both lanes); V: B1 red |
| F-893 | Low | Closed by E25-S6: `cry05_rt_f893_…` ok in part A; V: B5 red |
| F-959 | Low | Closed by E25-S6: X8 `tls_pq_wipe` and X9 `cry05_17_tls_no_freed_block_holds_a_draw`, both ok in part A |
| F-710 | Low | Closed by E25-S6 in the release lane only (above), with C1R2-F2 and C2-F1 as new rows |
| F-958 | Low | Closed by E25-S6 on CRY-05.16's words. B8 red; `cry05_11_every_share_and_secret_is_fresh` ok in part A |
| F-711 | Low | Closed by E25-S6 (the Red team): `sync_pq_wipe_schedule` ok in part A |
| F-712 | Low | Closed by E25-S6 (the Red team): T29 with the 13-line edit, ok in part A's sync lane; the edit is in d0baf3b (union proven) |
| F-957 | Low | Closed by E25-S6 (the Red team): syn01 `cry05_rt_f957_…` ok in part A |
| E25-S4's C1R2-F4 (zero ML-KEM key) | Low | Closed by R2-2 (the new C1-F2 row) |

None blocks this story. Nothing Critical or High is open.

## Limits of this signature

1. **The run of record was read, not rerun**, as the lead asked. Its per-program logs were not opened beyond the summaries, names and crash lists.
2. **Three mutants by Verify** (M22a, B5, B1), by the brief's cap. Every other defence's mutant is the Red team's, the builder's or a Checker's saved proof, and was not rerun.
3. **The release seam check was read, not run**: no release core was built. Its replays are the builder's and the Checkers'. The app path of repro-build.sh was replayed by no one (F-1109's rule).
4. **The oracle** runs on the product functions' output, not on a stored record, file or handshake (C1-F4).
5. **Weak keys an owner makes** stay out of scope (R2-2); the TLS group's server side takes a client's all-zero t-hat (C2-F2 (a)).
6. **arm64 only**, offline; the run's own stated limits apply (yanked status).

## Evidence

| What | SHA-256 |
|---|---|
| Round 2 fix.patch, round2.patch, bundle, source-seal.json | `13d60895b304cbafd395c70724955b745e9e96ecf05a38cfd271047975b392af`, `a06d2606e9cdb9d33b9e181e728434bc1fcbcfa0af3026bec4d777095a88d4b3`, `eeb3547460e24aecea772d96df119bfccc10bd8e15ab0ddfc32adad4ebfd8c17`, `efe6e9634650845b9d28778a3f7ed0363eb76762ef90cecb2ad15640f9dff615` |
| CANDIDATE-NOTES.md, NOTES.txt, mutant-table.md, proposed-cards.md, proposed-LD.md, proposed-findings.md, tools/r2_tables.md | `703b6a30…f7d6`, `0868f3a3…bb92`, `31c52238…360a`, `75c579a6…a6d5`, `8bf2772c…7ec86`, `f16fb5e0…275d`, `d0df046d…9e9d` |
| Round 2 built.json, c1.json, c2.json; c1 and c2 FINAL-SEAL.json; c1 proof/f710/run.txt | `48d4f5df…4252`, `d12a7df7…0e78`, `26ff4751…7eaa`, `8dfa8478…9558`, `67925464…d92d`, `9fd5773d…9356` |
| Round 1 redteam.json, c1.json, built.json, redteam fix.patch, redteam mutant-table.md | `5082498e…4473`, `f7b18ddb…c598`, `a56cafa8…b956`, `b6dca369…93b7`, `7e9094ca…495` |
| Rulings r2-rulings.md; the lead's Verify note | `f64973ce…7659`, `d0ec661d…5f7b` |
| records-m38 build.txt, verify_tables.txt, names.txt, lanes.txt, lint.txt, rehearsal.txt, testscan.txt, waivers-m38.json, lead-rows.md, candidate-m38.bundle | `98e101b4…7e0e`, `d33ceca6…4113`, `6d8b29dd…e7f6`, `40794938…1f21`, `5e270beb…fab1`, `f398f26d…1695`, `3fad262d…5a05`, `11e5c048…7cc3`, `38769042…f1b2`, `76319b4c…2482` |
| Part A summary.txt, summary.json, run.json, run-start.json, test-names.json | `faca83f90ee57690662cc9d95ecc395b7e0e82208fd3874127c7d8b7537d562e`, `f9aa08eaf343b731ebedd043cd844eb93c7a7c4d3a9542d3f6fc5496267e8cb6`, `4b9bb1d1c3f62d76eca58558ddfb0ef681cefe4dc7639838922cc0bac3eff643`, `d3e24ada1a897a858578bd9366235e88d5711c89e31b6a80627842dcce1bda45`, `777fb79d6ba95ac6bd8c058438ffba1ce4a689bdac86fa8f941da18a7cd140c7` |
| Part B summary.txt, summary.json, run.json, run-start.json, test-names.json | `c06dbf2812dcc7f4bdd9c25225764a9547f39ae3aaa580a9d8e34f17d32b61f8`, `cf93703cb9f11e4b6a102cfa5079012c44cbece1518624d56167103ee906f27b`, `6e421b6a45188810fa244f80e79fc369b51ba00e00b00dcf539df7c54020c518`, `43748c4e06389e133b37634cf78172b8628552ea6d736f484b893a79c908eb47`, `943a9a61d303a0ac284d7426594dd5d5d1e122e474ffcecb6337b063eef237ad` |
| Baseline test-names-177cf9c.json | `16eeb71f177d80410a85831b1e888d7ad2363a2fd5f7b618407fa6966f97cc8f` |
| Levers m38_build.sh, m38_tables.py, e25s6.js, e25s6-r2.js, lead-tools/m38_start.sh | `5c17ca05…d549`, `161c2382…cdc0`, `b9cfb9f9…9065`, `b49dfa05…65b2`, `aae2ceb0…5596` |
| Verify's seal | `/private/tmp/larsal-m38v-e25s6-WuXlnroj/FINAL-SEAL.json`; copy in builds/e25s6-verify/ |

## Report end

- Story: E25-S6. Verdict: signed with limits at d0baf3b.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E25-S6-red-team-quantum-safe-keys.md`.
- Proof: this page. The run of record at /private/tmp/larsal-gc-d0baf3b-YN3w and /private/tmp/larsal-gc-d0baf3b-qwor: Overall PASS each; Rust 5955/0; Swift 562; APP-09 19; docs 26; fuzz 40; 0 lost; 2481.0 s and 1289.3 s. Verify's runs above.
- Open, none blocking: a guarded route for the seam check (C1R2-F2); `test-random` in the seam check (C2-F1); the TLS server's zero t-hat and a whole-t-hat control (C2-F2 (a), (c)); the oracle on stored bytes (C1-F4); the T18 and rsa_wipe probe tests (C1-F3, C1R2-F3).
- Next step: the lead puts this page at `security/parity/E25-S6-red-team-quantum-safe-keys.md`. In m38's records commit, the lead sets E25-S6's status line, applies the card edits, adds the LD and findings rows (E25-S6-proposed-rows.md), and runs the name guard.
