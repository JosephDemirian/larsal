# E25-S4 Post-quantum file recipients: Verify sign-off

Story: E25-S4 (plan/epics.md). Cards: FIL-01 (FIL-01.9, .11, .23, T20, T23), FIL-02 (FIL-02.8, .9, .22, and `larsal help encrypt`), FIL-03 (MSG-FILE-RECIPIENT, MSG-FILE-QUANTUM, T17), CRY-05 (CRY-05.3, .12, .17, .18, .20, T11, T21 to T23, T28, T32; W-QS-05 to W-QS-07). Decisions: the lead's E25-S4 rulings of rounds 1 to 4 ((1) to (8), (A) to (H), round 3's and round 4's (R1) to (R5)), LD-340, LD-428, LD-429. Checkers: C1 and Sensitive C2, four rounds; round 4 both APPROVE_EXACT_CANDIDATE on 58cd1a3.
Date: 2026-12-04.
Role: Verify. Proves candidate-m26's top `70d395713bebd0afaa088f423a0a03d769791bb3` from a private clone: the carried patch, E20-S1's pick beside it, the tables commit, the lead's two-part guarded run of record (read, not rerun), and Verify's own runs at 70d3957: the story's tests, the approved peer tool both ways, and a mutant of each defence in a private copy, each red and then put back.

**Result: signed with limits.** Commit `70d395713bebd0afaa088f423a0a03d769791bb3` (tree `9aada6bf443c7d5a199b09222a09c54870d3765c`) on Main's m25 records top `2abb349f9868880bffad17adfe5314ec2a389ba5`, three commits: db7fc19 (the story), 243684d (E20-S1's cards) and 70d3957 (the guarded tables). The run of record has two parts of 70d3957 with one tool, each **Overall PASS** under the 3600 s cap (part A static and rust, 2031.6 s; part B native, docs and fuzz, 1211.8 s): Rust 5486 passed, 0 failed, 186 of 186 programs; Swift 501 of 501; APP-09 18 of 18; docs 23 of 23; fuzz 37 routes; against m25's names 0 lost and 0 newly ignored but the two waived names, which the cards retire. All three story checks hold, and the four sensitive defences each have a test that a mutant turns red. Nothing Critical or High is open; no finding blocks.

## The whole difference

| Item | Result |
|---|---|
| Base | Main `2abb349f9868880bffad17adfe5314ec2a389ba5` (m25's lead rows, APP-09.25 and E7-S6b). candidate-m26 is 2abb349, then db7fc19, 243684d and 70d3957, built by levers/lead-tools/m26_start.sh with the run held (M26_NO_RUN=1) |
| Commits | `db7fc19c43338ee7b7d6eb4bdceee80fa5a47694` (tree `d2964c8d`), `243684dc6b1d50262130adba7266df5e26c083f5` (tree `ba6852da`), `70d395713bebd0afaa088f423a0a03d769791bb3` (tree `9aada6bf`). Each has author and committer Joseph Demirian <hello@JosephDemirian.com> |
| The reviewed patch | Round 4 fix.patch, SHA-256 `ced4487a8d96a8ea2f66d4ff7706c62678004c1a45cdd01f989ed2fecd833193`, approved by both round 4 Checkers. `git apply --cached` on a temporary index of 7418b3dbee98ff12b1d4c115d5fa914f77b37c5c writes tree `bc193719c238d161b409f33408c730350487d9a2`. The bundle (SHA-256 `a62fd717…1a66`) verifies ("is okay"), holds 58cd1a391fae5bb5ccaf3a6c832e5be47cc77f76 with that tree, 17 commits after 7418b3d, each by the owner's identity alone; `git -c core.abbrev=7 diff --binary 7418b3d 58cd1a3` hashes to `ced4487a…` |
| Carried onto m26 (db7fc19) | 44 paths. On each, db7fc19's blob is the approved blob of bc193719, and 2abb349's blob equals 7418b3d's (7418b3d..2abb349 touches none of the 44). db7fc19 changes exactly those 44 paths, and 2abb349's tree with the 44 approved blobs written in is d2964c8d, db7fc19's tree. No line union (build.txt: "paths 44 line unions with BASE: []") |
| E20-S1's pick (243684d) | fix.patch SHA-256 `e907623f687b29704071f8dfcb5c56269a204d438e744a4d75b8833bd360d5d9` applied on 7e0fbc7 writes tree `cb76ef26`. 243684d changes exactly its 10 paths, all under spec/. Nine equal cb76ef26's blobs. spec/README.md is 2abb349's file plus exactly E20-S1's 22 change lines (16 added, 6 removed, the same lines and counts as the patch), blob `9ef2dac7`; it differs from 7e0fbc7's README beyond those lines only at line 158, 5d99fdd's INT-04 line, which 2abb349 holds and 7e0fbc7 does not. E20-S1's cards are its own Verify's and are not checked again here |
| The tables commit (70d3957) | Changes only `scripts/guarded/tables/pins.json` and `native-expected.txt` (`498 18` to `501 18`: E25-S4's three Swift tests quantumLabels, recipientWords and disabledEncryptFileLooksDisabled). `reviewed_commit` 76cf3d2 to 243684d and a new `reviews.m26`. 60 rows before and after; every row keeps its fields, classes, profile, checks and byte checks. 51 pins move in 41 rows; each new value is the path's tree at 243684d (and at 70d3957), each old value 2abb349's; the 41 rows are relabelled m26. Every pin in the table equals its object at the reviewed commit (0 stale). No grant, class, check, row or profile is added or dropped; programs.json, routes.json and needs.json are unchanged, so no dropped grant can be one a test needs |
| file_pq_wipe's grant | `workspace:larsal-crypto/file_pq_wipe` has no programs.json row, so the tool runs it on the base profile and lists it as new (scripts/guarded/README.md line 44: "A new program gets base and is listed."). It passed at base in part A (1 ok). Its siblings' rows, `pq_wipe` and `sync_pq_wipe`, are `{"classes": [], "profile": "harness-runtime-base.sb"}`, the base profile, so a row would change nothing it runs with. It needs no row; one would only take it off the list, where 30 programs have stood the same way since m25 (m25's part A listed 30, m26's lists 31) |
| What the story touches | crates/larsal-crypto, larsal-files, larsal-cli and larsal-ffi; Cargo.toml, Cargo.lock, fuzz/Cargo.lock and deny.toml (x-wing becomes a direct dependency of larsal-crypto with hpke's features; no crate added or moved, C2 answer 4); macos/Larsal and macos/LarsalTests; design/option-a/proposals.html. No path under spec/, plan/ or scripts/: the card words are this page's proposed rows |

## The run of record: 70d3957

Started by the lead from one tool copy: part A `--only static,rust` (root /private/tmp/larsal-gc-70d3957-S8dn, "tool against the commit: equal" at 22:23:25), part B `--only native,docs,fuzz` (root /private/tmp/larsal-gc-70d3957-SKL3, the same line at 23:00:37). Baseline m25's run of record (test-names-0153a8b.json) and the lead's waivers-m26.json for both. Verify read both and did not rerun them; the lead's five copies of each part equal the root's files byte for byte.

| Item | Result |
|---|---|
| Overall | Part A **PASS** (only static,rust), tool exit 4; part B **PASS** (only native,docs,fuzz), tool exit 4. summary.txt SHA-256 `d4403940…872c` and `866dfd86…0ad4` |
| Time | Part A 2031.6 s, hold wait 0 s; part B 1211.8 s, hold wait 120.0 s (outside the cap). Power, from the lead's notes: both parts on AC (the Mac had nearly drained at 22:00, 8 %, then went on AC); at 23:23:24 battery 63 %, powermode 2, load 4.55 5.88 5.95 |
| Commit, tree, tool | Commit 70d3957 in both parts' run-start.json, summary.json and test-names.json; tree 9aada6bf. Both parts' 23 `tool_sha256` are equal to each other and to `scripts/guarded` at 70d3957. Custody 0 changed; tool drift none. Grants 60 rows read, 0 withheld, in each part |
| Static | 18 of 18 steps. Names PASS (12801 files, 19 vault files name only). Unsafe 582 in 21 crates (m23's and round 4's count). Advisories, bans, licenses and sources ok; yanked status not proven (offline index), as in every run |
| Rust | 5486 passed, 0 failed, 149 ignored, 186 of 186 programs: workspace 4283/0/123 (160), sync 789/0/19 (17), net 81/0/7 (2), release 288/0/0 (6), release-browser 45/0/0 (1). The ignored test run alone, `pq::tests::cry05_17_pq_stack_depth`, ok in 9.597 s. Guard library requests 0 |
| Swift | Log: 501 tests in 75 suites passed. Bundle: 501 passed, 0 failed, 0 skipped. Database: 501 cases, 660 runs, 501 ok |
| APP-09 | 18 passed, 0 failed |
| Docs | 23 passed, 0 failed, 23 result lines (the five pq.rs doctests among them) |
| Fuzz | 37 routes, all exit zero, fewest runs 1150, no new route |
| Baseline | test-names-0153a8b.json (SHA-256 `7ac849ea…5e22c`). Part A: 5604 compared, **0 lost**, 0 newly ignored, 2 waived, 33 new. Part B: 539 compared, 0 lost, 0 newly ignored, 0 waived, 3 new (the three Swift tests). The 36 new names: 35 ok and `peer::cry05_t23_fil01_t23_hybrid_files_open_both_ways_with_the_reference_tool` ignored by design (it needs LARSAL_AGE_TOOL) |
| Waivers | The two names the cards retire, and only those (below) |
| Crash reports | Part A: 9 new; 4 on purpose (the platform guard's prompt_child and guard_child); own and not on purpose `[]`; the other five, `larsal-2026-12-04-224309.ips` to `-224321.ips`, counted as another process's: the `larsal` binary's quit-signal re-raise from fil02's tests, the kind of F-851 and F-889. Part B: none new; own and not on purpose: none |
| Native | 8 build pids of A1 read once with their parent's image (README limit 28, as at m25); owner simulator folder unchanged in A1, B1 and G1; kernel rows lost 0 |

**The two waivers, against the source.** `tests::format::fil01_t20_native_pq_is_refused_with_no_fallback` (format.rs:678 at 2abb349) asserted that an `age1pq` text is refused and a post-quantum identity gives a decrypt error; `tests::vectors::fil03_t17_a_native_pq_row_is_recorded_open_and_never_a_pass` (vectors.rs:859) asserted that the derived row native_pq_only is counted unsupported. FIL-01.23 now says Larsal reads and writes that type, and FIL-01-T20 and FIL-03-T17 both say "Before E25-S4 only"; FIL-01-T20 adds "from E25-S4 FIL-01-T23 replaces it". So both old assertions now contradict the cards and are rightly gone. Their parts that still hold live on: `tests::hybrid::fil01_t23_cry05_12_hybrid_text_is_original_bech32_and_nothing_else_is_tried` (hybrid.rs:266; it keeps the old 32-byte `age1pq` text and a tagged recipient, both refused, no fallback) and `tests::vectors::fil01_t23_fil03_t17_a_hybrid_row_runs_in_profile_and_a_plugin_row_stays_open` (vectors.rs:928; native_pq_only is now a header failure, the plugin row stays unsupported), both ok in part A.

**The story's tests in every lane.** Every test the story adds or changes is ok in every lane it appears in: the larsal-ffi files tests in the workspace and the sync lanes, everything else in the workspace lane, the Swift tests in native. The release lanes run larsal-core and larsal-browser only, so no story test is in them. The two peer tests that need the tool are ignored in the guarded lanes by design (the tool is never in the tree, LD-429); Verify ran them (below).

## The story's checks

| # | Check (plan/epics.md, E25-S4) | Proof | Result |
|---|---|---|---|
| 1 | The published vectors for age's hybrid type pass | `tests::vectors::fil01_t23_fil03_t17_the_19_hybrid_rows_reach_their_named_stage`: the 19 hybrid rows of the C2SP testkit (LD-429's 19 rows once recorded OPEN) each reach their named stage: Success 5, all with payload `013f5440…d2ab`; NoMatch 5; HeaderFailure 9; "0 rows OPEN". Also `fil01_t23_fil03_t17_a_hybrid_row_runs_in_profile_and_a_plugin_row_stays_open`, `fil01_t23_cry05_12_the_hpke_info_is_the_cards_ascii_label`, bech32's `cry05_12_long_text_reads_and_writes_the_tools_recipients`. All ok in part A and in Verify's run. Mutant MI (the info label with one space added, decrypt.rs:30): red on the info test and the 19 rows, and on both hybrid peer tests | Holds |
| 2 | Larsal and an approved peer tool open each other's files, both ways | Verify's own set run at 70d3957 (peer, `LARSAL_AGE_TOOL` set, under run-key.sb, no network): 4 passed, 0 failed, 0 ignored, 22.2 s. The tool is age v1.3.2 from the owner's approved download (archive `e2020b07…f2f5`, LD-429), its three binaries equal to MANIFEST.json (age `4012dfc2…`, age-keygen `c16e2292…`, the batch plugin `9bf9f669…`). The tool's files to an `age1pq` key, plain and armored, open in Larsal; Larsal's files open with `age -d`: empty, 70,000-byte binary, image-like and exact-chunk payloads, each by SHA-256; two hybrid recipients both ways; the eight low-order keys refused by both; the classical pair both ways. In the guarded run the default form ran: `cry05_t23_a_set_tool_path_runs_the_hybrid_check_or_fails_loudly` ok, the hybrid check ignored by design. Mutant MI turned both hybrid peer tests red | Holds |
| 3 | A classical recipient still works and is labelled as not quantum-safe | Command line: `fil02::fil01_t23_cry05_t21_t22_larsal_encrypt_hybrid_notes_and_the_mixed_list` (MSG-FILE-QUANTUM after an encrypt to a classical recipient, never for an all-hybrid list) and `cry05_t28_w_qs_06_is_the_encrypt_help_and_only_there`. Mac: `FileFlowTests.quantumLabels()` and `recipientWords()` (W-QS-05 for a hybrid key, MSG-FILE-QUANTUM with a classical one) and `FileSnapshotTests.disabledEncryptFileLooksDisabled()`. Format: `fil01_t23_a_file_with_a_hybrid_and_an_x25519_stanza_opens_with_either_identity`; the classical peer pair. All ok in the run; the CLI tests ok in Verify's run. Mutant MQ (`&& classical` as `&& !classical` in crates/larsal-cli/src/files.rs `notes()`): red on `fil01_t23_cry05_t21_t22_larsal_encrypt_hybrid_notes_and_the_mixed_list` and `fil02_t22_fil03_t21_each_success_says_its_limits` | Holds |
| S1 | The X25519 part is contributory before a hybrid stanza opens | decrypt.rs `unwrap_stanza`: `pq::check_enc(seed, &enc[..]).map_err(\|_\| Failure::Header)?` before `pq::open`; check_enc runs the vendored `DecapsulationKeyRejectNonContrib` on a scrubbed worker thread (pq.rs:349). Tests: `tests::hybrid::fil01_t23_fil01_11_a_low_order_x25519_part_of_enc_fails_the_file`, `pq::tests::cry05_12_check_enc_refuses_a_non_contributory_x25519_part`, the testkit's hybrid_low_order row (HeaderFailure). Mutant MCE (the check_enc line dropped): red on the low-order test and the 19 rows. The write side, ruling (A): mutant A1 (public_key's X25519 check dropped) red on `pq::tests::cry05_t11_fil01_11_a_low_order_x25519_part_is_refused_before_the_encapsulation_draw` and `tests::hybrid::fil01_t11_fil01_23_a_low_order_x25519_part_of_a_hybrid_key_is_refused_at_parse_and_at_write` | Holds |
| S2 | A malformed stanza fails the header | header.rs:180-187: a hybrid stanza must have exactly one argument, an enc of exactly 1,120 bytes in canonical base64 and a 32-byte body, else a header failure whatever identities are held. Tests: `fil01_t23_cry05_12_enc_and_body_lengths_are_checked_before_any_work`, the 19 rows (HeaderFailure 9: extra argument, long and short share, not canonical enc and body, long file key, X25519 argument, identity, low order). Mutant MH (the one-argument check dropped): red on both | Holds |
| S3 | No seed, shared secret or file key is left in freed memory | `tests::wipe_encrypt::fil01_t18_cry05_17_hybrid_endings_leave_no_secret_in_a_freed_block` (eight needles, each 0 freed blocks) and the program `file_pq_wipe` (`fil01_t18_cry05_17_check_enc_and_check_public_leave_no_seed_or_shared_secret`), ok in the run and in Verify's debug and release runs. Mutants, debug and release: M17 (read_identity keeps a seed copy) red, hybrid seed 5 blocks in both; M18 (decrypt keeps a file key copy) red, file key 15 in both; M19 (check_enc's worker keeps the shared secret) red in file_pq_wipe, shared secret 3 in both; M20 (encrypt keeps a file key copy) red, file key 9 in both | Holds |
| S4 | A mixed list is refused (CRY-05.12, W-QS-07) | encrypt.rs `prepare()` refuses a list with both kinds (Error::MixedRecipients) before the file key is drawn. `tests::hybrid::fil01_t23_cry05_t22_a_mixed_list_is_refused_with_w_qs_07_before_any_output`, the larsal-ffi and CLI mixed-list tests, ok. Mutant MW (the refusal dropped): red | Holds |

The lead's rulings, checked against the code at 70d3957: one decode of another party's key (`receiving_key`), the X25519 check in `public_key` before seal's draw (pq.rs:205-212, :227-228); E25-S3's binding check and pin compare on `receiving_key` as (R4) rules; (R1)'s test with no open before its first window; (R2)'s name; MSG-FILE-RECIPIENT "Add a valid native recipient key." in error.rs:57 and FileFlowParts.swift:159; the decrypt sheet's words in FileEndFrames.swift:17 and :158; W-QS-05 in FileFrames.swift:149 and :213 (`quantumSafeKey`, FileSheet.swift:245); W-QS-06 the last paragraph of `larsal help encrypt` (args.rs:936-944, CRY-05's words exactly); CRY-05.20 (release and license keys) untouched by the story.

## Verify's own runs

Private clone of Main's repository at 70d3957 (HEAD unchanged at the end); mutants in a `cp -c` copy, each file put back and its SHA-256 checked. Built under compile.sb, cargo offline, `--locked`, 3 jobs, CARGO_HOME empty at the start; tests under run-key.sb (root paths the only change to both profiles). Each heavy step waited while BUSY-native or HOLD-native-quiet existed (the first build waited 210 s behind another run's mark). Power: battery, powermode 2, 53 % at 23:34:53 down to 48 % at 23:42; AC, charging, powermode 0 from about 23:42 (49 %) to the end at 23:46:59 (54 %); load 4.15 at the start, 11.06 at the most, 10.37 at the end. Every mutant's file was put back (14 of 14 "restored", by SHA-256), and the copy and the clone ended clean at 70d3957.

| Run | Result |
|---|---|
| larsal-crypto, debug, `pq::` and `bech32::` | 32 passed, 0 failed, 2 ignored |
| file_pq_wipe, debug and release, alone | 1 passed each |
| larsal_files, debug, whole program | 155 passed, 0 failed |
| the hybrid wipe test alone, debug and release | ok; every needle 0 freed blocks |
| peer, default | 2 passed, 2 ignored |
| peer, `LARSAL_AGE_TOOL` set | 4 passed, 22.2 s |
| fil02, debug: `fil01_t23_cry05_t21_t22_larsal_encrypt_hybrid_notes_and_the_mixed_list`, `fil02_t22_fil03_t21_each_success_says_its_limits`, `cry05_t28_w_qs_06_is_the_encrypt_help_and_only_there` | 3 passed, 0 failed |

| Mutant | Edit (each text found exactly once) | Debug | Release |
|---|---|---|---|
| NONE | none | green | green |
| MI | info label `age-encryption.org/mlkem768x25519` plus a space (decrypt.rs:30) | red: the info test, the 19 rows; peer: both hybrid tests | not run |
| MCE | the check_enc line dropped (decrypt.rs) | red: the low-order enc test, the 19 rows | not run |
| A1 | public_key's X25519 check dropped (pq.rs) | red: crypto cry05_t11 test; files fil01_t11 test | not run |
| MH | the one-argument check dropped (header.rs) | red: enc and body lengths test, the 19 rows | not run |
| MW | the mixed-list refusal dropped (encrypt.rs) | red: the mixed list test | not run |
| M17 | as Checker 2's | red, hybrid seed 5 | red, hybrid seed 5 |
| M18 | as Checker 2's | red, file key 15 | red, file key 15 |
| M19 | as Checker 2's | red, shared secret 3 | red, shared secret 3 |
| M20 | as Checker 2's | red, file key 9 | red, file key 9 |
| MQ | `&& classical` as `&& !classical` (larsal-cli files.rs `notes()`) | red: the hybrid notes test and the success limits test; the help test stays green | not run |

## The open and carried rows

| Row | Severity | Judgement |
|---|---|---|
| C1-R4-F1 | Low | Real: a header of 1,024 hybrid stanzas tried with 64 hybrid identities costs 32 to 38 s (release, battery), against 1.9 s for X25519; round 2's (G) measured 33.5 s. Within FIL-03.1's limits; no card bounds time. Not blocking. One findings row for both, to E25-S6's red team and FIL-03's owner (the contributory check does not depend on the identity, so one check_enc per stanza halves it) |
| C1-R4-F2 | Info | Closed: the windows' `road()` holds the dropped open in substance (the header MAC and every chunk tag checked); the byte compare is held in the same program (hybrid.rs) |
| C1-R4-F3, C1-R4-F4 = C2R4-F2 | Nit | Closed here: checkpoint records only (proof/range-diff.txt is round 3's; CANDIDATE-NOTES cite old line numbers). No project file holds them. No row |
| C1-R4-F5 | Info | Supports (R5). With m26 part A's five reports it goes as a note to F-851 (below) |
| C2R4-F1 | Low | Closed: m26's run of record ran static, rust, native, docs and fuzz on the landed commit, whose 44 story paths carry the approved blobs |
| C2R4-F3 | Info | Closed: the builder's labels only; Checker 2 and Verify each saw M19 red in file_pq_wipe |
| C2R4-F4 | Info | Closed by construction: check_public's fresh secret is a bridge::Secret in SecretBytes, wiped on drop, the X25519 file writer's own call; `bridge_wipe::int01_47_channel_secret_calls_wipe_stack_and_heap` is ok in part A. No row |
| C2R4-F5 | Info | Closed: the head landed in m26 beside E20-S1 with no line union |
| The carried peer check | — | Round 3's set run (peer-set-r3a.log) alone is not proof of m26: it ran round 3's head. Checker 1's round 4 set run on 58cd1a3 (4 ok) and Verify's set run on 70d3957 (4 ok) are. The guarded tool never runs it (the tool stays outside the tree, LD-429), so each story that changes larsal-files' reading or writing runs it by hand at Verify; a findings row says so |
| (R4) | Low | Recorded as ruled: an account key whose X25519 part is low order passes E25-S3's binding check and pin compare and is refused at its first seal (pq.rs:227), so nothing is sealed to it. Findings row, input for E25-S6 |
| (R5) | Info | Notes, not this story's rows: C1-R3-F5 (a refused xcrun cache write, nothing written) and round 4's owner-sentinel stop to F-806 and LD-751; C1-R3-F6 and m26 part A's five `larsal` reports to F-851 (with F-889) |
| Builder's kept rows: (A) the ML-KEM zero key, (B)(a) truncation, (F) FileDemo.settled, (H) seal's own random draw, qr_wipe's SIGSEGV, the turn-taking wipe tests, 89 sandbox failures | Info | Rows as the builder wrote them, true at 70d3957 (Verify's reading of each), shortened in the proposed rows. qr_wipe's one SIGSEGV under load (not this story's code; ok in the run of record) stays an Info row for its owner. The 89 sandbox failures are builder-run notes the run of record answers (0 failed) and are not proposed |

None blocks this story. Nothing Critical or High is open.

## Limits of this signature

1. **The run of record was read, not rerun**, as the lead asked; its per-program logs were not opened beyond the summaries, names and crash lists.
2. **Mutants in Rust only.** The Swift labels (check 3) rest on the run's Swift tests and Checker 1's reading; no Swift mutant (rule: no swift or xcodebuild).
3. **The peer check runs by hand.** The guarded lanes ignore it; Verify's set run is the m26 proof, debug build only.
4. **Hostile-file cost** (C1-R4-F1) is Checker 1's measure, not rerun.
5. **Release builds** were run only for the wipe tests and their four mutants.
6. **arm64 only**, offline; the run's own stated limits apply (yanked status).

## Evidence

| What | SHA-256 |
|---|---|
| Round 4 fix.patch, bundle, source-seal.json | `ced4487a8d96a8ea2f66d4ff7706c62678004c1a45cdd01f989ed2fecd833193`, `a62fd717f851e12c835d09302f3a61f02326b47ce0ccf46259d2b450bd9d1a66`, `c13349a823e7f971aa95f86c3b48c44f26aa3466ac169393f2d4b58185cdb929` |
| CANDIDATE-NOTES.md, NOTES.txt, proposed-cards.md, proposed-LD.md, proposed-findings.md | `8812a5e00feebfbe93977b69cd11c924da06dac1a5df39dbf03396c998c7b025`, `96ed3577d7bb5ed9b06a74ec0b1d2dc21c684af0a00a5335c2d59f49cef41faa`, `211a75cc387d5badbccab5c67440931f5fd3e541c49296eb938207c8c1dcb7c1`, `15a9e7612f4b6678038a4c2af08219173dfe2981a707382ae3c238ab903aa9b3`, `17240c9b9989de3dbb1ff5d9ad10820821d14215770e92bc6d00f647250feac5` |
| Round 4 c1.json, c1-report.md, c2.json, c2-report.md, built.json | `d000d20fbabd2747f5730c10a16b809f853c28667d946ff0ec928feb76779b2c`, `2ca6042a67f75cf587e0551448559aaeb67a8794bb0ab1b5d89b4c3f931b6875`, `78efb63f0352f5bd518b216998e5c5ec5f921f690287c82b903320dde50b53d1`, `8e054f9219af99d7c37fb82a393360e72708b6a4e11323e6246cb61a7fc84d7a`, `314151a3127fca960a7bfbe330267037975916e07001524b310c6cfeca2a962b` |
| E20-S1 fix.patch | `e907623f687b29704071f8dfcb5c56269a204d438e744a4d75b8833bd360d5d9` |
| records-m26 build.txt, verify_tables.txt, waivers-m26.json, candidate.txt, lead-rows.md, names.txt | `29c4476c953698626d2bbd715c4f3f47241c0c91183f4ecf2e35f6473c711664`, `f01a295fafd79a9302d5c4870afc858e0bf78e3b54cd81409e5a75893775d959`, `e63329642ffbdb7988c48313c77ca92a5bc9483af95122c4d47478d112a66f20`, `289cadd10ced13e86d7f451adedd78e79d4906de8ec4d532b242cf506f087c0b`, `54e3f0a331b32a338dface9c39eca4248648ca45627ae32afd8b548e74eb2b5e`, `f4e09fef52a78ce7e89029a671031139ab46dc6d006413dd4adf600cf5d88521` |
| Part A summary.txt, summary.json, run.json, run-start.json, test-names.json | `d4403940441403938985dd9b4f912df3ff39c8d22ed42cdbd92892f8ef2d872c`, `2ca8989ec730ef068cd0e1c80907999c4e6b13f68ceb01cc8446295c767bbacb`, `0232ede04aceda236aada7cf5a261e429cdc9d12178d84b3f703abf0be093c90`, `a5efa5e7f50a7fa57b03dabd1a07068da12231d3d312831d9826badc8fa93242`, `dc2ba4b6c21297d9d7563b19b9d9a2bfd1a144f255ac242cb73c00d42d01a3a9` |
| Part B summary.txt, summary.json, run.json, run-start.json, test-names.json | `866dfd866783618bfd55a56f87441acabff4f4c66b8bc04e8fa79ba051830ad4`, `ac031c4a876e04ef057d3108b2176b0fa3d62bf950a0740cf4cc6e9f8ae0c52b`, `1467f656aef5c7941e11f5fb852e9225dfd4da28d82fb2c1d0ba604cda82898f`, `f86d8041355c5f34710e63340cc190d81dccec37c15b918fbb219a5995fddf21`, `2be98fbf189ff9bf44270ed4d86b905a50c7992c0d399d3119e5dc3c04cead32` |
| Baseline test-names-0153a8b.json; MANIFEST.json of the tool download | `7ac849ea094dd7cf7187ccd44ca7a88cc11d482e08fdc47517f3ea9321e5c22c`, `e4f6020323e80e4e45519bedb68749e7e3b5653bb653109eaead58e762ea6a7e` |
| Verify's chain.log, runs.jsonl, mutants.jsonl, bin/chain.py | `1e45fb656388e557eb860a15821c9c35849897738f3bb62f95ab705666dd984d`, `1c9275a204a18f28c11feaf6e61f4dae9fbe6e0793055e8e019cae128da430a1`, `1553836331520903cc5ef99c259585c7f0ba8da0d03ad5422336e313413df11a`, `c3b428adea0cd166abb5277332e54a52ffcf6c911fd5ebad81c2066b7a19d3d6` |
| Verify's seal | `/private/tmp/larsal-m26v-e25s4-pudoZbfe/FINAL-SEAL.json`; copy in builds/e25s4-verify/ |

## Report end

- Story: E25-S4. Verdict: signed with limits at 70d3957.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E25-S4-post-quantum-file-recipients.md`.
- Proof: this page; the run of record at /private/tmp/larsal-gc-70d3957-S8dn and /private/tmp/larsal-gc-70d3957-SKL3 (Overall PASS each, Rust 5486/0, Swift 501, APP-09 18, docs 23, fuzz 37, 0 lost but the two waived, 2031.6 s and 1211.8 s); Verify's runs above.
- Open: the hostile-header cost and (R4)'s account-key limit (E25-S6); the peer check by hand at each larsal-files Verify; the builder's kept rows; notes to F-806, LD-751 and F-851.
- Next step: the lead puts this page at `security/parity/E25-S4-post-quantum-file-recipients.md` and, in m26's records commit, sets E25-S4's status line, applies the card edits, adds the LD and findings rows, and runs the name guard.
