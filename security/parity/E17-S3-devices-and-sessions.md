# E17-S3 Devices and sessions: Verify sign-off

Story: E17-S3 (plan/epics.md). Cards: SYN-04 (SYN-04.8, SYN-04.9, T10 to T12), SYN-06.8, SYN-06.11 (the pending device and its confirm), SYN-03.3, with SYN-03.8 and SYN-03.10 for the drop's mark. Decisions: the lead's E17-S3 rulings (1) to (11) (levers/e17s3.js), round 2's R1 to R13, round 3's R1 to R6, round 4's R4-1 to R4-3, LD-340. Checkers: C1 and Sensitive C2, four rounds.
Date: 2026-12-07.
Role: Verify. This pass proves the commit that lands, `177cf9ca9b4b802460c04940c646c22885bf5fc0` (candidate-m36), from a private clone: the carried pick, the lead fix, the tables, the lead's two-part guarded run of record, the story's checks, and three of round 4's mutants run again.

**Result: signed with limits.** Commit `177cf9ca9b4b802460c04940c646c22885bf5fc0` on Main `af6469cdccd36a5904f30361e03819d5ccf77a0f`, three commits: a9fbef3 (the story's pick), dea21c8 (the lead fix, one word in E13-S8's test harness) and 177cf9c (its guarded tables). Both parts of the run of record read **Overall PASS**: Rust 5,929 passed and 0 failed, 196 of 196 programs, E17-S3's 82 new tests ok (one child process, run by its parent); Swift 562 of 562; APP-09 19 of 19; docs 26; fuzz 40 routes with proto_approval; 0 names lost, 0 newly ignored, no waiver. Nothing Critical or High is open. The open rows are Low or Info: E17-S4 takes all but one, and E20-S7 takes the last.

## The whole difference

| Item | Result |
|---|---|
| Base | Main `af6469cdccd36a5904f30361e03819d5ccf77a0f` (Main after m35). E17-S3's base `8c22aac3446e23f8301cb1db1d5f0f92a92413f0` is its ancestor; af6469c adds only plan/, spec/ and security/ (9 files) to e4cdc99, m35's run of record |
| Commits | `a9fbef3a25ade8ac65ebdda393957a5f0bd728fc` (tree 042fb1a5), `dea21c841a4889224b692bb90bb280c3e5788365` (tree a9b9c9b0), `177cf9ca9b4b802460c04940c646c22885bf5fc0` (tree 03fbf5c3, the tree the run names). Each has author and committer Joseph Demirian <hello@JosephDemirian.com>, a one-line message and no trailer |
| The reviewed patch | Round 4 fix.patch, SHA-256 `eb7624772c801ba2acdd881247f5e0234bc425ce7bb453446a86aba4bd0cad60`, approved by both round 4 Checkers (APPROVE_EXACT_CANDIDATE). `git apply --cached` on a temporary index of 8c22aac writes tree `ef00a7c02c66f0f741de387c8132894bfd7dd26f`, the approved tree, which is also the tree of round 4's head dbcf9824 in e17s3-r4.bundle (`0d593c78…`; the bundle verifies; its chain 4b5398e9, eb11273f, 5453a92c, 83e24016, dbcf9824) |
| Carried onto Main | a9fbef3 changes exactly the approved 51 paths; Cargo.lock is not among them, although the brief and pins.json's m36 review text name it. On the 48 paths Main did not change after 8c22aac, each blob equals the approved blob. On the 3 Main changed (crates/larsal-ffi/src/sync/tests.rs by E24-S3c, crates/larsal-platform/src/macos/mod.rs by E20-S2, fuzz/Cargo.toml by E24-S3d), each blob equals `git merge-file` of Main's, the base's and E17-S3's blob with 0 conflicts, and every added line of either side is there (counted both ways). 6,871 lines added, 208 removed |
| The lead fix | dea21c8 changes one line: `let sealed` to `let mut sealed` at crates/larsal-ffi/src/e13s8/flow.rs:980. Its hunk equals fix-m36-post.patch (`2667746e…`) apart from the function name in the hunk header. Nothing else under src/e13s8/ changes. `Sealed::finish` takes `&mut self` at a9fbef3 (crates/larsal-sync/src/approval.rs:1012) and `&self` at af6469c (:992). The module is compiled only under `#[cfg(all(test, feature = "sync"))]` (lib.rs:54), so it is test code only. Verify's check is below |
| The tables commit | 177cf9c changes only pins.json, programs.json and routes.json; needs.json and native-expected.txt (562 19) do not change. programs.json: four rows `{"classes": [], "profile": "harness-runtime-key.sb"}` for larsal-sync's c2_sync_ours, c2_sync_relay, c2_wipe_zeroing and drop_wipe. routes.json: `fuzz_routes.proto_approval` `8876cfc3…`, the SHA-256 of fuzz/fuzz_targets/proto_approval.rs, and its fuzz_bins row. pins.json: reviewed_commit dea21c8, a new `reviews.m36`, four new rows equal to approval_wipe's (crates/larsal-sync and crates/larsal-platform/src/device_key.rs; check key-route), and 49 values moved on 40 rows (8 paths) and labelled m36: 44 rows in all. All 187 pins equal git at dea21c8. The rows added and removed equal E17-S3's tool copy exactly. The commit grants nothing beyond the four program rows, their pins rows and the fuzz route |
| The tables at 177cf9c | pins.json `416fe311…`, programs.json `0c75925c…`, routes.json `8c87c2cf…`, needs.json `3000e65e…`, native-expected.txt `ecf9df3d…` |
| What the story touches | larsal-proto (messages.rs, routes.rs); larsal-sync (account, approval, client, drop, state, test_server and their tests; four new test programs); larsal-server (accounts.rs, approvals.rs, http.rs, lib.rs, store.rs, tests); larsal-platform (device_key.rs, macos/keychain.rs, macos/mod.rs); larsal-ffi (sync.rs and its tests); fuzz (proto_approval with 17 seeds, Cargo.toml). No path under macos/ (the app), spec/, plan/ or scripts/; no Cargo.toml or Cargo.lock of a crate |

## The run of record: 177cf9c

Two parts, started by the lead through levers/run_part3.sh with the candidate's tool (round 3), the baseline test-names-e4cdc99.json (m35's parts A and B, 6,605 names) and the waiver file waivers-m36.json (no row). Part B ran with `--part-of` part A's root. Verify read both from their roots and the lead's copies (builds/m36-run/partA and partB, byte for byte equal to the roots) and did not rerun them. Power at the run, from the lead: 100%, charged, on AC, powermode 0.

| Item | Part A | Part B |
|---|---|---|
| Root | /private/tmp/larsal-gc-177cf9c-gCbC | /private/tmp/larsal-gc-177cf9c-F8u8 |
| Asked for | static, rust | native, docs, fuzz |
| Overall | **PASS** (only static,rust), tool exit 4 | **PASS** (only native,docs,fuzz), tool exit 4 |
| Time | 2,459.7 s of the 3,600 s cap, hold 0.0 s | 1,247.4 s of the cap; the 90.0 s hold wait is outside it |
| Commit and tool | 177cf9c in run-start.json, summary.json and test-names.json; "tool against the commit: equal"; all 23 `tool_sha256` equal scripts/guarded at 177cf9c, and part A's equal part B's | the same |
| Steps | static 19 of 19; names PASS (12,901 files); Rust 5,929 passed, 0 failed, 154 ignored, 196 of 196 programs | native 726 s: Swift 562 of 562 (89 suites), APP-09 19 of 19; docs 26; fuzz 40 routes each exit 0, proto_approval 528,485 runs in 31 s, exit 0 |
| Baseline | 5,998 names compared: 0 lost, 0 newly ignored, 85 new | 607 compared: 0 lost |
| Crash reports | none counted as own and not on purpose | none listed; no new diagnostic report; live log loss 0 |
| Custody | 0 files changed | |

Part A is the third start. Run 1 (root larsal-gc-177cf9c-SANS) died in static when the disk filled; run 2 (larsal-gc-177cf9c-5Qwn, 2,428.2 s) failed two tests E17-S3 does not touch (larsal-format `write_file::fmt_06_12_sync_tool_leftovers_then_save`, larsal-ffi `clipboard::e24_s05_copy_public_key_copies_the_exact_public_line`), ruled flaky by the lead (LD-1216; two Low findings rows, F-1146 and F-1147). Both roots now hold only their read-only tool and profiles.

## The story's checks

| # | Check (plan/epics.md, E17-S3) | Proof | Result |
|---|---|---|---|
| 1 | A revoked device gets 401 on its next call | Run of record, part A: larsal-server syn04::syn04_8_t10_revoke_ends_the_device_and_keeps_the_last (d1 revokes d2: 204; d2's call 401; d2's sign-in 401; d1's revoke of itself as the last device 409), store::tests::syn04_8_revoke_cascades_and_keeps_the_last_device; larsal-sync client::tests::syn04_8_t10_a_revoked_mac_gets_401_and_drops, syn04_8_a_mac_that_revokes_itself_drops; larsal-ffi sync::tests::e17s3_a_revoked_mac_drops_its_account_data_and_keeps_its_vault, e17s3_a_revoked_mac_drops_at_its_next_list. A pending device is not listed, counted or revoked: syn06::syn04_8_t10_a_pending_device_is_not_one_of_the_accounts | ok |
| 2 | After sign out everywhere only this Mac is registered | larsal-server syn06::syn04_9_t12_sign_out_everywhere_leaves_this_mac_and_another_account: right after the 204 the database holds one device of the account (d1), no session, no challenge of d2 or d3 and no approval of the account; a second account's rows are unchanged; after d1 signs in again only its new session. syn04_9_a_put_across_sign_out_everywhere_is_whole_or_refused (ruling (8)); larsal-sync client::tests::syn04_9_t12_sign_out_everywhere_at_the_client | ok |
| 3 | The other client drops its cached account data, and its local vault files stay byte-identical | larsal-ffi sync::tests::syn04_9_t12_after_sign_out_everywhere_the_other_mac_drops_and_keeps_its_vault: d2 gets 401 twice and drops its device key, the account secret and keys, the pinned keys and its link for that server, keeps the address and pin; D's file is byte-identical and opens with its password and part. The triggers and the non-triggers: client::tests syn04_9_a_401_then_a_refused_fresh_sign_in_drops, syn04_9_two_refused_sign_ins_in_a_row_drop_and_one_does_not, syn04_9_a_401_of_the_challenge_is_no_drop, syn04_9_a_401_then_a_passed_sign_in_is_no_drop, syn04_9_a_429_5xx_400_or_passed_sign_in_between_is_no_drop, syn04_9_a_call_answered_429_or_5xx_is_no_drop, syn04_9_a_pin_failure_between_is_no_drop, syn04_9_a_timeout_between_is_no_drop. The order and a cut-short drop: drop::tests e17s3_the_drop_takes_this_servers_data_and_keeps_the_rest, e17s3_a_failed_removal_keeps_the_record_for_the_next_start, e17s3_a_kill_between_the_drops_steps_leaves_nothing_after_a_restart (its child e17s3_drop_kill_child is ignored on its own by design), e17s3_r2 tests; larsal-ffi e17s3_a_recorded_drop_ends_at_the_next_start | ok |
| 4 | Every session row of the account is gone from the database | The server test of check 2 reads the `sessions`, `devices`, `challenges` and `approvals` tables right after the 204 (ruling (3)): none of the account's; T12 again after the new sign-in | ok |
| Zero knowledge | LD-340; AGENTS.md rule 4; ruling (7) | drop::tests' `World::nothing_left`: the account secret, the identity seed and the receiving seed, each raw, as lower and upper hex, base64 and URL base64 (15 needles), are found in no file of the state folder, the device store's test backend or the vault files, and a control (server B's account secret, which stays) is found. larsal-sync drop_wipe::e17s3_a_drop_leaves_no_account_secret_in_memory: 0 copies under the zeroing allocator (LD-133). c2_wipe_zeroing: the code's text and the `Authorization` value in 0 copies. The device key's label and public key are in no state file; the product delete is called with that label (e17s3_the_product_delete_is_the_device_keys_by_its_label, a source-shape test) | ok |

All 82 test functions E17-S3 adds are ok in part A, except e17s3_drop_kill_child, which is `#[ignore]` by design and run by its parent. The 23 syn04_8 and syn04_9 tests, the 50 syn06 tests of larsal-server and larsal-sync, approval_wipe, c2_sync_ours, c2_sync_relay (2), c2_wipe_zeroing and drop_wipe are all ok.

The lead's rulings, checked against the code at 177cf9c: (1) scope: no macos/ path, no screen; (2) the list of the session's account, `last_seen` to the minute, pending devices not one of the account; (3) one transaction, read right after the 204; (4) the three triggers and the order state, items, state; (5) a Mac that revokes itself drops; (6) deletes by exact label, `DeviceKey::remove`; (7) the zero-knowledge search above; (8) the PUT across it; (9) larsal-ffi's drop path only, the status through `SyncStatus::SignedOut`; (10) and (11) the Checkers' rows (F-864 to F-870, F-995 to F-998), each with its test or mutant in the builder's tables. Round 4: R4-1 (`Inner::signed_out` keeps the messages and computes the box with `alerts()`, sync.rs:682-703), R4-2 (the filter `(Some(**id) != run || o.left)` and linked, :1540-1556), R4-3 (an adoption clears `Open.dropped`): each turned red by Verify's own mutant below. The pending device's gate is crates/larsal-server/src/http.rs:326-331: a pending session reaches only `GET /v1/account/keys`, and its confirm and refusal are approval routes that check it themselves.

## Verify's own runs

Private clone `file:///Users/josephilhan/Documents/Code/larsal` (`--no-hardlinks`), candidate-m36 fetched, 177cf9c checked out; at the end HEAD is still 177cf9c and the clone is clean. The edits ran in a private copy of it (rsync without .git and target), each put back and its SHA-256 checked; at the end the copy equals the clone (`diff -rq` exit 0). Built under the e16s7b compile.sb profile with only the root changed, cargo offline, `--locked`, 3 jobs, nice 10, CARGO_HOME empty at start; tests under run-key.sb with a private HOME and TMPDIR. Each heavy step waited while BUSY-native or HOLD-native-quiet existed: the first waited 360 s for another run's native lane (09:12 to 09:18). Power at every step: on AC, 100%, charged, powermode 0; load 2.5 to 4.7.

| Run | Result |
|---|---|
| `cargo check --offline --locked -j 3 -p larsal-ffi --features sync --tests`, with `let sealed` put back at flow.rs:980 | exit 101, 47 s: one error, `error[E0596]: cannot borrow sealed as mutable`, at crates/larsal-ffi/src/e13s8/flow.rs:982 (`sealed.finish(&mut nc, &pw, &n_keep)`), the compiler's hint at :980 |
| The same check at 177cf9c as committed | exit 0, 0 errors |
| Control: `cargo test -p larsal-ffi --features sync --lib --no-run`, then the test program with the filter `sync::tests::e17s3_` | 21 run, 21 ok |
| R4-1-UNDO: `Inner::signed_out` replaces the report with `[MSG-SYNC-SIGNED-OUT]` again | **red**: 20 of 21 ok; e17s3_r4_1_c2r3_01_a_second_vaults_drop_in_the_same_tick_keeps_a_went_back failed |
| R4-2-UNDO: round 3's filter (the dropping run's own vault never marked, even when left) | **red**: 20 of 21 ok; e17s3_r4_2_c2r3_02_a_dropping_run_left_by_an_unlock_shows_signed_out failed |
| R2-ADOPT: `Inner::adopt`'s clear of `Open.dropped` removed | **red**: 20 of 21 ok; e17s3_r4_3_c1r3_01_an_adoption_clears_the_drop_mark failed (it survived every test in round 3) |
| Anchors | each of the 16 card and architecture anchors in the proposed rows, the board anchor and the lead's two anchors occurs once at 177cf9c |

The mutant tables were read and agree. Round 1: 46 killed and 3 controls. Round 2: 23 killed; S-SWGET-Y and S-SW-BYCODE-Y are equivalent at the client; 4 controls. Round 3: 14 killed; R2-STOP is equivalent; R2-ADOPT survived and is killed in round 4; R10-LEFT is carried; 4 controls. Round 4: 7 of 7 killed and the control passes. Checker 1's round 4: 62 rows, 57 killed and 5 surviving (R2-STOP and R2-STOP-FALL are equivalent, R10-LEFT and R10-LEFT-FALL are carried, and one is a probe of FIX1). Checker 2's round 4: 12 red; R10-LEFT survives and is carried.

## The open and carried rows

| Row | Severity | Judgement |
|---|---|---|
| C1R4-01 = C2R4-02 (F-1130) | Low | Real. A Save As copy of a dropped vault keeps `Open.dropped`: the dropping run sets it before its left return (sync.rs:1745-1751), and both `moved()` (:519-537) and `unlocked()` (:466-488) keep it. So the copy shows Signed out of the old server at its next Sync now or unlock, though it was never linked. No secret moves and nothing is sent. Not blocking. E17-S4: clear it in `moved()`, or use FIX-P4 (226 passed, 1 failed, and the failure is C2R4-01's own probe). The card's words stay the target |
| C1R4-03 = C2R4-01 (F-1131) | Low | Real. When a vault's own run ends Signed out with a guard warning, a second vault's drop in the same tick repeats those messages, so that run's box is never given out. The warning stays in the status line, and Swift shows only the last message anyway (C2R3-03). E17-S4 with F-994. FIX-P3 fails e17s3_r3_r3 as well, so that test's case must be judged first |
| C2R4-03 (F-1132) | Info | Real; it predates the story (E16-S9). `MSG-SYNC-WENT-BACK` says "and uploaded the result" even when the upload got 401. E17-S4 |
| C1R4-02 (F-1133) | Info | Closed by design (R4-1: a drop never removes a message) |
| C1R4-04, the builder's merge-lane row (F-1134) | Info | Closed by dea21c8. Proven both ways above |
| C2R3-03, C1-12, C2-10 | Info | Under F-994 (Swift's alert queue, macos/), E17-S4, as ruled |
| C1R2-02 (its R10-LEFT part; F-1137) | Low | Real test gap: the code reads right, but R10-LEFT survives. A test needs threads or timers. E17-S4 |
| C1R2-04 (F-1138) | Low | Real test gap: nine per-caller R5 mutants survive; Checker 1's plant kills three. E17-S4 |
| C2R2-04, C2R2-05 (F-1139, F-1140) | Info | Real. One finishes the drops of every server at any request; the other leaves a device key behind when a sign-up's write fails. E17-S4 |
| C2-12 (part_get half; F-1142) | Info | Real. E17-S4 |
| R5's inexact words; `MSG-SYNC-STATE-UNWRITTEN` (F-1143) | Info | The message id does not exist at 177cf9c. The card edit keeps today's error words; the new id and the per-case words go to E17-S4 |
| Round 2 open issue 1 (F-1141) | Info | The real keychain is not touched by any check. The owner's Mac QA row of E17-S4 |
| Round 3 R6 (an unkeyed device after a refused store; F-1136) | Info | Real. E17-S4 |
| F-994, F-999 | (as filed) | Carried to E17-S4, as ruled. F-325's first part closes |
| F-324, F-326, F-328, F-562, F-565, F-566, F-568, F-569, F-575, F-576, F-577, F-581, F-586 | (as filed) | Named E17-S3 as their target but are outside its rulings. Verify proposes E17-S4, unless the lead names another story |
| Verify: a pending session's `POST /v1/signout` (F-1144) | Info | http.rs:326-331 answers it 403, while SYN-04.13 and E20-S7's line expect a pending browser's session to serve it. No Mac flow needs it today. E20-S7 |
| Verify: SYN-06.11 has no pending-device words | Info | Card edit 8 adds them to steps 5 and 6, from the code. Builder item 1's "before N reads its seal" becomes "until N's confirm" |
| Verify: plan/architecture.md | Info | Names a `devices.rs` that does not exist, and no `macos/keychain.rs`. Card edits 9 and 10 |
| Verify: pins.json `reviews.m36` names Cargo.lock (F-1145) | Info | The words are wrong and the tables are right. Fix it at the next pins commit |
| The lead's LD-1216: two flaky tests (F-1146, F-1147) | Low | Both are outside E17-S3. A findings row each |
| C1R2-05 | Info, process | The builder's round 2 command slips (one cargo command outside the prefix, a shim without xcrun_db); the bytes verify. No product row |

None blocks this story. Nothing Critical or High is open.

## Limits of this signature

1. **No screens.** The device list, revoke, sign out everywhere and the drop's words are E17-S4's. The checks go through larsal-sync's client, larsal-server and larsal-ffi's Rust bridge.
2. **No real keychain item or device.** Every check uses the device store's test seams and demo accounts on 127.0.0.1. Two things rest on code reading and the vendored security-framework 3.7.0: that macOS answers the delete with the statuses `device_key::removed` reads, and that the find reaches `part_put`'s item. The owner's QA row of E17-S4 covers them.
3. **R10-LEFT is untested.** Another running vault's run being left when a drop lands has no deterministic test (Low, E17-S4).
4. **The run of record was read, not rerun.** Part A is the third start, after a full disk and a run with two flaky failures that the lead ruled on (LD-1216). Verify reran only the lead fix's compile and three mutants, in larsal-ffi with the e17s3_ filter.
5. **Mutants ran on one program.** Verify's three mutants ran on larsal-ffi's `sync::tests::e17s3_` tests only (21), not on the whole suite. The Checkers' round 4 tables cover the rest.
6. **The name guard ran from a private copy.** Verify ran scripts/check-names.sh from a private copy whose one change passes xcrun_db through its inner `env -i` (the shipped script's inner `env -i` drops it). The guard's logic is unchanged.
7. **arm64 only, offline.**

## Evidence

| What | SHA-256 |
|---|---|
| Round 4 fix.patch, round4.patch, e17s3-r4.bundle, source-seal.json, CANDIDATE-NOTES.md, NOTES.txt | `eb7624772c801ba2acdd881247f5e0234bc425ce7bb453446a86aba4bd0cad60`, `8dc1228f5afd5158ff0595235f353a2a4ac2145da205a9b48bf543de742af025`, `0d593c78bc567b9efacb1e7a62c3cb6ab4be0fec252be85a8f372d3bf119d868`, `02fa9c1e379b46e997650e67e8ca3568eb05de8547da96acc035aba7803f35b7`, `2abbc2c6fd4c0ad62e1ae881ce4008b7f8367f3a771ea83427815d9ccd3b8514`, `972bf306663f8d1bd3a1bb8a64d5d8362ff1f495d12e536bc45d385edf6ec1b9` |
| Round 4 proposed-cards.md, proposed-LD.md, proposed-findings.md, proof/mutants-r4.md, proof/tables-moved.txt | `3d97bb03c951d0753eb53e7d8051520937176cb7e07c9e3bf57ebb6b7246209c`, `40259fbb721765f01e5c03825154b9e590dcca9ecd6ab3acb53bea9fdd477871`, `86ed09b1f964e6244a9ac588258f8d5d2dcfec659144b69e94683d09ee974417`, `e8e3a30ba4d4aff5deab078a72e1d3826460ded3ed80283c330e93a771dc9277`, `4b36c6af041158bf079c5a2ba14a6c00b39a7809f60a19355e1f3add2421005e` |
| Round 4 built.json, c1.json, c2.json, C1 and C2 FINAL-SEAL.json | `a419f1cb28f3e79d0a7308aaf515cb65eba87e8ffb53d379e3b34f6e261b0994`, `8ab97727cea838d97bd2a9c61d43a0b3155b5bd744748255bd461871082a517a`, `0913f4f33bb7955c19ba1b26b5afdc1f950c9aa95edcaf82832384066ca6d400`, `b5dbeee8a1565266d9cf354483d6b4bbd7fcbf35a9c98394e60091a5fe34537c`, `d5ba46fcaa9689db7a4b80731671bf1998ccf2a3fff3c6f0eb4cd1f8d0027db0` |
| Rulings: r2-rulings.md, r3-rulings.md, r4-rulings.md, levers/e17s3.js | `5389681171427ac7a84b168f86e49b9f040aa69264f1ee591a86e009db237ec6`, `049fe89d9d34d72ec0886918080f3e3b64da22a793fe818af33eb1c3fa567c24`, `6fafa853650b54cc043b3e7e52690eb9e4e92bcdc3504b920cfcccb2f4333006`, `df9dae82270674eaa1991ef33b7be6ffce68114f97afb342b0b3eaa747691bee` |
| records-m36: fix-m36-post.patch, build.txt, verify_tables.txt, lanes.txt, lint.txt, names.txt, testscan.txt, waivers-m36.json, lead-rows.md | `2667746e12649d07e2afbcd82e9c0542f147aa249aa59251dc11e9832dc97931`, `9cc1a37b0aee495a66e613f952b5add2f37ff349bea2f83d165a82a87f2034ce`, `6f19340c4c5f2e6d615d74db73fd352841b806db8b0ae3ece7d817536cccff36`, `b1bdfd528abcda3c95900f895dedd0f1830fc691f27d216f4ef9c25537427a32`, `5e270bebc59d6cbe6a619fd768a2b69c2cdaf7ebdd26c96526b5352ce540fab1`, `14f16d0c1a6cfaf2b9de4e8f5de0e260c0786daa27e3eecc9469c59dedf0b256`, `5eda68f4097efa77793b638b4783b190a51efb4dda9f65a5e62acd96094b0afc`, `5e954666548f58f36789595bf5a2ce151ca5c81fa2cdcc9eb890779756867c5f`, `4dced99b7ac0b35843580015eef27cae25155657031098c43695aaac5aedc7c3` |
| Part A summary.txt, summary.json, test-names.json, run.json, run-start.json | `685948ce9ac9c433af29cbddd542b315f6bb6752309661946aab2d9940074c29`, `6857ba697cc93eabba89f89df928d1272279cff5e5a6711d10a01868cb27ad9c`, `2161f727a538658054cb09b33cfeec736e29e0ad15c8c89d843d51fd7fbfcecd`, `08493ec22a6633fef16f27772fc7e7b9e958da9ad7ff75ff975a21308dd7584f`, `dc65d1bd8939f5de3fba44b49910781f2b59b8a1a140628d1f14935b15b5f3d7` |
| Part B summary.txt, summary.json, test-names.json, run.json, run-start.json | `f55dadf2664f5b2908a93ce2ca0a8ac12eefcd82c58987715e312823bbaa5832`, `2e261dbcd1a0200654a6b2a0e339f7da199336389fa8cebb6ae94c75e11946df`, `675d43dc1cb439bf34e2ba7bf43023f1b674a3bbc1b3f7e27c3bf8194af4f9a0`, `5e2953e7f74152280a05186436b7e5faf07b2502216ccbc29d0294ae8ce4bf6c`, `222341dfc1030c00a96a6e76124e25cdf5a7113eb07bc3ed7fc515a7d789a724` |
| Baseline test-names-e4cdc99.json; the lead's note | `204d72f5ff74403cd09ed8e1194ad94ba69d81b1b42d363063512e458abbeba8`; `7ba859e901311bebf2fb3869d58328783ea002de55c41ca7060ac67d5b35bd8f` |
| Verify's vrun.log, mutants.tsv, check-without-fix.log, check-with-fix.log | `1adcd31bc19bf88cd835a3cd4fc61d070dd6b57f7e5ea2480c3593168479624e`, `3f70f19c2892e3ba3f9d6feeefe79983b5549d1814ffeb978cc83f573430ed31`, `a7ab944b18f696539c83899b8675d3629032e4f8493be29ff089b85d3cd3062a`, `986fa6ae4027ac68c134c6c8a476511f3d5b99489c7d2b9675af8310de1aad98` |
| Verify's run-CTRL.log, run-R4-1-UNDO.log, run-R4-2-UNDO.log, run-R2-ADOPT.log | `c9bf2771c70567a0b2ba1e34817d362c2d0e1616313da85610ca2e8851fa31c0`, `e0802dc72ebbb58d88cce2c1e5701924626e6d06b825ce39af3271e018f74df3`, `2dceb6b35f7f1039b0499b8763b645d5619403b3ea691dbeb0bca3baec819113`, `4530d0eece0db6b540479e1d371140fe83b182957b8d0b3321c7b7764cb6ff4c` |
| Verify's seal | `/private/tmp/larsal-m36v-e17s3-0waRx8C1/FINAL-SEAL.json`; copy in builds/e17s3-verify/ |

## Report end

- Story: E17-S3. Verdict: signed with limits at 177cf9c.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E17-S3-devices-and-sessions.md`; the records rows are in E17-S3-rows.md beside it.
- Proof: this page; the run of record at /private/tmp/larsal-gc-177cf9c-gCbC (part A, Overall PASS, Rust 5,929/0, 196 programs, 2,459.7 s) and /private/tmp/larsal-gc-177cf9c-F8u8 (part B, Overall PASS, Swift 562, APP-09 19, docs 26, fuzz 40, 1,247.4 s), 0 lost; Verify's runs above.
- Open: C1R4-01 = C2R4-02, C1R4-03 = C2R4-01, C2R4-03 and the carried rows of rounds 1 to 3 (E17-S4); F-994, F-999 (E17-S4); a pending session's sign-out (E20-S7); the pins review words (next pins commit); two flaky tests (their next story).
