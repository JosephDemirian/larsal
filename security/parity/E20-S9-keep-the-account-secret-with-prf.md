# E20-S9 Keep the account secret with PRF, part 1 (the kept account key): Verify sign-off

Story: E20-S9 part 1, "The kept account key: wasm and server" (builder key e20s9w, round 2; plan/epics.md, E20-S9's card and Checks line), with the brief's rulings R1 to R7, its carried items and its Checks C1 to C9 (builds/e20s9w/brief.md), round 2's rulings (builds/e20s9w/r2-rulings.md), the landing rulings L1 to L5 (builds/e20s9w/r2-landing-rulings.md), the lead's note (builds/m46-verify/note.txt), the lead's run facts (builds/m46-verify/run-facts.txt) and the lead's m46 rows (builds/records-m46/lead-rows.md: rows 1 to 14 and E20-S9's block (a) to (f)). Cards: SYN-06.17, SYN-06.18 and T23; SYN-04.13, SYN-04.14 with T19, T20 and T21; SYN-02.2 and SYN-02.10; WEB-01.3 to WEB-01.5, WEB-01.7 with T03, T04 and T25; WEB-03.7, WEB-03.8, WEB-03.12, WEB-03.13 with T08; CRY-04.2, CRY-04.7; AT-M05.
Date: 2026-12-18. Times from `/bin/date`, +0100. Power, read with `pmset -g batt` and `pmset -g`'s powermode line at 07:03, 07:27, 07:44 and at the seal: AC, battery 100 %, charged, powermode 0 each time; `side_run.sh` checks for AC or 40 % before each run it starts.
Role: Verify, one agent, private root `/private/tmp/larsal-m46v-e20s9w-5S4abezg` (mode 0700), from a private clone of candidate-m46.

**Result: signed with limits.** The pick 34b38010 is round 2's patch that both Checkers approved, path for path: 21 of its 27 paths carry the approved blob, and the six it shares with the lead's earlier m46 commits carry exactly the approved change lines on top of exactly those commits' lines. The lead's two paths fixes around it apply whole, touch only `crates/larsal-web/tests/demo/paths.txt`, and do what their messages say. The tables commit moves only what the picks moved. The candidate's top 4724c3cb passes the lead's run of record in three parts: Overall PASS in each, one tool equal to the commit in each, each part tied to the one before by SHA-256, 0 lost and 0 newly ignored names, no crash report of ours that was not on purpose. The part's 23 new tests pass by name in it. Verify ran every web vault step the guarded run does not make on the top's own builds (jsc modes `abi`, `signin`, `browse`, `edit`, `t10cap`, `nowipe` and `selftest`, clippy for wasm32, the reproducible build twice), computed the blob from SYN-06.18 alone with a program of its own, fuzzed the changed target for 600 s, and undid 12 rules in private copies (all red); a private copy that keeps one unfreed copy each of `K_prf`, `P` and the blob's account secret turns the memory search red for each of the three. Nothing Critical or High is open. The story stays **in work**: part 2 (the page, under a virtual authenticator with PRF) carries the first two items of the Checks line (LD-1520).

What the part holds: the PRF blob of SYN-06.18 in larsal-proto's `prf` (`seal`, `open`, the constant `INPUT`), a thin arrangement over larsal-crypto's public `wrap::hkdf_sha256`, `wrap::seal`, `wrap::open` and `sign::field_list` (larsal-crypto unchanged); three operations of `vault.wasm` in `crates/larsal-web/src/ops/signin/prf.rs` (`prf_keep`, `prf_open`, `prf_wrap`) with the kept PRF output beside the sign-in state of `ops/signin.rs`; the server's `PUT` and `GET /v1/web/prf` (`crates/larsal-server/src/webauthn/prf.rs`), served only to an active browser's session for its own device, the blob in the column `prf_blob` of that browser's `devices` row (store schema 7), written and read by the store only for an active browser's row; the fuzz target `proto_webauthn` with `PrfBlob` and its seed.

## The whole difference

| What | Commit (tree) | Paths | Proof |
|---|---|---|---|
| The approved round 2 | `6f7debc31220ea17165f73f1f540aa6f1088e429` (tree `d2fcfdcee606579d077ea8730c8ec4f4ea1395e5`) on base `69fb294883aee398424a0ed0734509497faffca3` (E20-S10 part 1's round 4 head) | 27 | `fix.patch` SHA-256 `4acb25e99a2ef84b2c3f481bfbe374ab6d8278b9c9b445495c92c92c1878d550` applies to the base and gives tree `d2fcfdce`; the bundle (`5df69f03…`) holds that head with that tree, and `git diff --binary` base to head equals the patch byte for byte. The source seal (`a916f787…`), Checker 1's seal (`8ae70dc2…`, the checkpoint copy; the copy in Checker 1's root is gone with the tmp cleaner) and Checker 2's seal (`38a382a1…`, its root's copy and the checkpoint copy equal) name that head; both Checkers' results read `APPROVE_EXACT_CANDIDATE` (results-r1218/c1.json, c2.json). |
| E20-S9's pick | `34b380106f6e9ec37681a655bf407269d904e388`, one parent `e12af98c` | 27 (+1,670, -143) | Exactly the approved paths. 21 paths give the approved blob. The other six are PICK_STACKED: `crates/larsal-server/tests/web03.rs` (6 change lines), `tests/web03/join.rs` (11), `crates/larsal-web/src/ops/signin/tests.rs` (60), `tests/demo/mod.rs` (20), `tests/jsc/harness.js` (210), `tests/web_open.rs` (54): on each, the pick's change lines equal the approved ones in order and as a multiset, and the parent's file is the base's file plus exactly the lines of the lead's commits the build names (le20s5 505c9b02: 119 lines; le20s7s 78a3c259: 5; le20s7t 5e912ed0: 11 and 8; le20s7t with le20s7k bbd26935: 41; le20s10t 5ac311df: 2). `paths.txt` at the pick's parent equals the base's. No other m46 commit touches the 27 paths but E20-S10's pick a6008729, those lead commits and the two fixes. |
| fx-e20s9w-pre | `e12af98c972c2a26da80fb06330c4bcfc7f4b7d4` (tree `ab4c9526`), parent `b652d849` | 1: `crates/larsal-web/tests/demo/paths.txt` (-5) | `fx-e20s9w-pre.patch` SHA-256 `5af7e9380ae038956133815c18bee45ac5d8d957c56a75ad98fcfd49651cd891` applies whole to the parent and gives the commit's tree; the message equals its `.msg`. It removes exactly the five lines le20s7t added, so `paths.txt` is the base's again and the pick takes it whole. |
| fx-e20s9w-post | `ccf28069bb428a0940419d0237bc0c8925058d38` (tree `d6e8a125`), parent `34b38010` | 1: the same file (+5) | `fx-e20s9w-post.patch` SHA-256 `7dfaa239c730cc6a4821c6d650f1123a0fb85b0e618ffb6e1d4f94029f401093` applies whole and gives the commit's tree; the message equals its `.msg`. Its five rows keep le20s7t's first two columns (operation, kept values) and only add E20-S9's `prf_` refusals, each as the code refuses: `prf_keep` once an unlocked account's secret is gone, `prf_open` once anything began, `prf_wrap` without a checked PRF output. They stand at the top's lines 59 to 63, in the path "the calls of a script, in no path's order", which both the native paths test and jsc's `paths()` read. |
| The tables | `4724c3cb95c3793c1dd03449d239b2202066031b` (tree `78ace7643ae6dbdc30aa4f682c9297ca32f56b43`) | 3: `native-expected.txt`, `pins.json`, `routes.json` | `programs.json` and `needs.json` equal Main's. `pins.json`: the same 69 rows and byte checks as Main, earlier reviews unchanged, review `m46` added, `reviewed_commit` f9d2ee93 (the commit before); 87 pins moved, each to the reviewed commit's object of a path m46 changed, 0 stale, every pinned path m46 changed moved: no grant added or widened. `routes.json` moves exactly three values: `fuzz_bins` and `fuzz_routes` of `exchange_read` (E24-S5) and `fuzz_routes/proto_webauthn` (E20-S9), each equal to its target file at the top. `native-expected.txt` 633 19 to 669 19 (E24-S5 +26, E5-S12 +10; no Swift in this story). |

All 17 m46 commits (no merges): author and committer `Joseph Demirian <hello@JosephDemirian.com>`, no trailer lines, no tool or agent names (`bin/commits.sh`, `proof/commits.txt`). Shared places with the other picked stories: none of E24-S5, E7-S7g or E5-S12 touches the 27 paths; E24-S5 changes `crates/larsal-crypto/src/sign.rs` (its passkey keys) and leaves `field_list` and `wrap.rs`, which this part calls, as they were. On the six stacked paths both meanings stand: the lead's commits' tests and this part's tests pass side by side in the run of record and in Verify's own runs below. Rule 15 on Verify's clone (`m44_meaning.py`, base Main 53ecd03e): promise.tsv 24 rows, project.pbxproj 49 objects, 567 changed files without merge marks, MEANING PASS.

## The run of record: 4724c3cb, three parts

The lead's run facts (`builds/m46-verify/run-facts.txt`, SHA-256 `7d0d6edd…`, first line `RUN PASSED`), try 2 (try 1's part 3 failed at F-641's quit allowance and stands aside, lead row 14). Verify read each part's files in its root and in the lead's copies (`builds/m46-run/part1` to `part3`): every copy equals its root's file byte for byte (`summary.json`, `summary.txt`, `run.json`, `test-names.json`).

| Part | Root | Steps | Result | Time (owner cap 3,540 s) | Baseline (`test-names-376ff38.json`, `2406b79a…`) |
|---|---|---|---|---|---|
| 1 of 3 | `/private/tmp/larsal-gc-4724c3c-Ie22` | static | Overall PASS (only static); 19 of 19 steps (fmt, fmt of fuzz, clippy, server-blind, the name guard 13,357 files, deny, audit among them) | 908.8 s, hold 0.0 s | 0 compared |
| 2 of 3 | `/private/tmp/larsal-gc-4724c3c-JZNG` | rust | Overall PASS (only rust); 6,709 passed, 0 failed, 180 ignored, 210 of 210 programs; 3 ignored tests run alone, 3 passed | 1,836.0 s, hold 0.0 s | 6,710 compared, 0 lost, 0 newly ignored, 0 waived, 179 new |
| 3 of 3 | `/private/tmp/larsal-gc-4724c3c-ZpxH` | native, docs, fuzz | Overall PASS (only native,docs,fuzz); Swift 669 of 669 (log, bundle and database agree); APP-09 19 of 19; docs 26 passed; fuzz 46 routes, all exit 0, fewest runs 1,081 | 1,392.1 s, hold 90.0 s | 678 compared, 0 lost, 0 newly ignored, 0 waived, 36 new |

- Each part names commit `4724c3cb` and tree `78ace764`, ran exactly its own steps (the others not requested), and its 23 tool files equal `scripts/guarded` at the commit and each other. Custody changed 0, tool drift none, developer tools unchanged, grants 69 read and 0 withheld, no ctime-only sentinel.
- The chain: part 2 names part 1 by `run.json` `b54bbba1…` and `summary.json` `aba9626d…`; part 3 names part 1 the same way and part 2 by `run.json` `3118398e…` and `summary.json` `68df5627…`. Each SHA-256 equals the file in the root.
- Waivers `builds/records-m46/waivers-m46.json` (`5e5063d6…`, 0 rows) in each part.
- Crash reports: none in parts 1 and 3; in part 2 nine, all on purpose (five of the CLI's SIGQUIT re-raise of `fil02` in its window, F-851; four of larsal-platform's `guard_child` and `prompt_child`); own and not on purpose: none.
- Swift 669 and APP-09 19 equal `native-expected.txt` at the top. The 46 fuzz targets that ran are the 46 of `routes.json`'s `fuzz_routes`, the same set, all exit 0 with no artifact; `proto_webauthn` ran 512,815 times in its 31 s.
- This part's crates in part 2: larsal-proto 94 names (93 ok, 1 ignored), larsal-web 79 (73 ok, 6 ignored), larsal-server 218 (217 ok, 1 ignored), every lane ran all planned programs with 0 failed.

## The part's tests by name

The pick adds 23 test functions; each is in part 2's `test-names.json` once and `ok`:

| Crate | Tests |
|---|---|
| larsal-proto (`prf::tests`, `routes`) | `web03_13_the_prf_input_is_the_hash_of_its_label`, `syn06_18_t23_the_known_key_and_blob`, `syn06_18_t23_a_blob_opens_for_its_own_passkey_and_account_only`, `syn06_18_t23_only_62_bytes_are_a_blob`, `syn06_18_the_credential_id_is_in_the_key_and_in_the_associated_data`, `syn06_18_each_blob_has_a_fresh_nonce`, `web03_8_the_prf_blob_record` |
| larsal-web (`ops::signin::tests::kept_key`) | `e20_s9_syn06_18_prf_open_takes_this_browsers_blob_only`, `e20_s9_web01_3_an_unchecked_prf_output_keeps_no_account_secret`, `e20_s9_web01_3_ids_that_do_not_read_end_both_secrets`, `e20_s9_web01_7_the_unlock_after_a_blob_is_checked_as_after_a_kit`, `e20_s9_web03_13_a_prf_output_has_32_bytes`, `e20_s9_web03_13_no_blob_after_a_blob_opened`, `e20_s9_web03_13_the_next_visit_opens_what_prf_wrap_gave`, `e20_s9_web03_7_a_refused_sign_in_ends_the_prf_output_and_the_account_secret` |
| larsal-server (`store::tests`, `webauthn::tests`, `tests/web03/prf.rs`) | `syn02_10_t18_the_store_holds_the_blob_and_nothing_that_opens_it`, `syn04_13_t21_only_an_active_browser_has_the_two_routes`, `syn04_14_t19_a_blob_ends_with_its_browser`, `syn06_18_each_browser_keeps_and_reads_its_own_blob`, `syn06_18_no_row_keeps_the_blob_of_a_device_that_is_gone`, `syn06_18_only_an_active_browsers_row_keeps_a_blob`, `syn06_18_prf_routes_and_their_methods`, `web03_8_t08_t25_the_prf_routes_methods_limits_and_no_web_vault` |

The paths test `ops::signin::tests::e20_s7_web01_3_order_and_kept_values_of_every_path` (E20-S7's, extended by this part) and the jsc test `e20_s7_jsc_signatures` (its PRF blob opens natively) pass too. Swift: none in this story.

## The Checks line (plan/epics.md), one by one

| Check | Status after part 1 | Proof |
|---|---|---|
| With a virtual authenticator that has PRF, a second visit unlocks with the passkey and the account password only | The wasm and server halves are proven; the run with a virtual authenticator is part 2's (the page asks the PRF). | Under jsc on the top's `release.wasm`: "a blob after … : 62 bytes; the next visit: 0,0" for all four ways a blob is made (the kit's add, a code's add, later visits by kit and by code), the next visit being `prf_keep`, `signin_key`, `prf_open`, `account_unlock` with the account password; natively `e20_s9_web03_13_the_next_visit_opens_what_prf_wrap_gave`; the server keeps and serves the browser's own blob (`syn06_18_each_browser_keeps_and_reads_its_own_blob`). |
| Without PRF nothing is kept, and the code compare or the kit is asked | Proven in wasm (nothing kept); the page's asking is part 2's. | Without `prf_keep`, `prf_wrap` is 7 and no blob is made, and the account secret goes at the unlock as before E20-S9 (the 11 paths of `paths.txt`, natively and under jsc, after every step); a blob that does not open is status 2 and keeps the PRF output for a new blob after the code or the kit (`e20_s9_syn06_18_prf_open_takes_this_browsers_blob_only`; mutant wrong-blob-wipes-P red). |
| Given every server row but not the PRF output, a test opens nothing | Proven. | `syn02_10_t18_the_store_holds_the_blob_and_nothing_that_opens_it` (the store's rows, `store.sqlite`, its WAL and the request log hold the blob and neither `P` nor the account secret, raw, hex or base64); `syn06_18_t23_a_blob_opens_for_its_own_passkey_and_account_only`; under jsc "67 blobs of another passkey, account, version or content: status 2, no reply" and "the blob under another passkey's PRF output: 0,0,2". The blob's bytes outliving a delete in SQLite's free pages and WAL is a Low row to E20-S11 (below). |
| Removing the browser device deletes its blob | Proven for a revoke, sign out everywhere and a pending browser's end; the account's removal is E19-S2's (carried). | `syn04_14_t19_a_blob_ends_with_its_browser`, `syn06_18_no_row_keeps_the_blob_of_a_device_that_is_gone`. A `devices` row ends only at `store.rs:1016` (sign out everywhere), `:1122` (revoke) and `:1348` (a pending request's end); the two `UPDATE … SET kind` statements (`store/web.rs:197` `adopt`, `:433` `register`) act on a row made in the same transaction, so no row moves with a blob. |
| Two Checkers | Done for part 1. | Round 2: Checker 1 and Sensitive Checker 2, both `APPROVE_EXACT_CANDIDATE` for 6f7debc3. |

## The brief's checks C1 to C9, one by one

| Check | Result | Proof (Verify's own runs at 4724c3cb unless named) |
|---|---|---|
| C1 SYN-06 T23 and AT-M05 natively and under jsc, and a vector of one's own | PASS | Natively larsal-proto's library 93 passed, 1 ignored (`prf::tests` and `routes` among them). Under jsc on `release.wasm` (`422c98be…`): "T23 the other program's blob opens, and its account with it: 0,0,0,0"; "with the nonce of twelve 0x44 the blob here is the other program's, byte for byte"; 67 other blobs give 2. Verify's own program (`bin/vector.py`: Python's `hmac` and `hashlib` for HKDF, AES-256 from FIPS 197 with a computed S-box, GCM from SP 800-38D; no project code), checked first on RFC 5869 A.1 and A.3, FIPS 197 C.3 and the GCM specification's cases 13 to 16, gives from SYN-06.18 and CRY-04.2's words alone `P_in` 94953520…a834 (= `prf::INPUT`), `K_prf` 317bec2f…20c4 and the 62-byte blob 0001 4444… 7b4b, equal to the T23 test's `KEY` and `BLOB` and to `harness.js`'s `T23` (line 1253). |
| C2 Every order of R1, and every pair out of order | PASS | `paths.txt` read natively by `e20_s7_web01_3_order_and_kept_values_of_every_path` (larsal-web's library 68 passed) and under jsc on `release.wasm` (mode `signin`: 835 checks ok, 0 FAIL, RESULT PASS), the five rows of fx-e20s9w-post among them; every refused operation is 7 with nothing changed. Mutants keep-after-open, secret-beside-unchecked and unlock-keeps-add red. |
| C3 T25's pattern in the whole memory | PASS | After every step of every path mode `signin`'s `residue` reads all of linear memory through the live `WebAssembly.Memory` (a byteLength that is not zero) and finds each kept value once and nothing else: 0 times after `prf_wrap`, after `prf_open` and its unlock, and after `lock`. Its positive controls: the PRF output and the account secret are found once while the table keeps them (after the failed draw, below). The copy with larsal-crypto's three stack wipes off (`bin/h3.sh`, its diff in `proof/h3/nowipe-diff.txt`): mode `nowipe` 29 ok, its WORK line equal to the Builder's (`35da4ee0…`); mode `selftest` with that WORK 372 ok (T27d's reach, `ld133`'s realloc check). Without the wipe the PRF values leave no copy either (`RESIDUE of the kept account key` all 0), so the search's power for them is shown by a mutant: the copy `mm/source` at the top keeps one unfreed copy each of `K_prf` (larsal-proto's `prf::key`), `P` (`prf_keep`) and the blob's account secret (`prf_open`), each through `std::hint::black_box` (`bin/mutmem2.sh`, its diff in `proof/mutmem2/diff.txt`). Mode `signin` on that copy's `release.wasm` (3,301,938 bytes, `7609d5fc…`) is red, 760 ok and 75 FAIL, its failing lines naming the PRF output in 75, the PRF key in 22 ("after prf_wrap: … PRF key 2 times (want 0)") and the account secret in 4 ("a later visit with a blob, prf_open: … account secret 2 times (want 1)"). A first try without `black_box` (`bin/mutmem.sh`) named the PRF output in 75 lines and the account secret in 4 but the PRF key in none: the optimizer dropped that copy, so Verify kept it and ran again. |
| C4 No `P`, `K_prf` or account secret in any reply, raw, hex or base64 | PASS | Mode `signin`: "493 replies, 227503 bytes: none of 90 forms of a secret", with its control "finds each form planted in a reply"; natively `demo::leak` over every reply of the paths (Builder's; the same tests pass in part 2). |
| C5 A random that fails | PASS | Mode `signin`: "prf_wrap, its draw of 12 bytes fails: status 7, no reply"; then memory holds once the account secret and the PRF output (the kept values: both stay), and "prf_wrap once there is randomness: 0", after which neither is in memory. The page locks at a 7 (WEB-01.4), and the lock drops both. |
| C6 The server's table, two browsers, the endings, T21 | PASS, the account's removal carried | larsal-server's library 73 passed and `web03` 45 passed (natively, side lane); `syn04_13_t21_only_an_active_browser_has_the_two_routes` (no session, an unknown token, an ended session, a code's, a Mac's, a pending and an active browser's session), `syn06_18_each_browser_keeps_and_reads_its_own_blob`, `syn04_14_t19_a_blob_ends_with_its_browser`, the store's own guard (`syn06_18_only_an_active_browsers_row_keeps_a_blob`). Mutants served-to-other-device, store-keeps-pending and pending-has-routes red. The fourth ending, the account's removal, is E19-S2's (C1-10). |
| C7 The server's rows, files and logs | PASS | `syn02_10_t18_the_store_holds_the_blob_and_nothing_that_opens_it`, ok in part 2 and in Verify's `web03` run. Limit: SQLite free pages and WAL, Low row to E20-S11. |
| C8 WEB-01 T03's imports and exports; `vault.wasm`'s size | PASS | Mode `abi` 23 ok on `release.wasm`: exactly the three imports and WEB-01.3's exports with the three new ones. Size: the Builder measured +12,551 bytes (3,287,236 at the base to 3,299,787 at the head, one copy). At the top: `release.wasm` 3,301,581 bytes; the served `vault.wasm` of `scripts/repro-build.sh --web` 3,297,213 bytes (`9b133d8a…`), the same in two folders. |
| C9 Names, clippy on both targets, fmt, deny, server-blind, the name guard, rule 15 | PASS | Names: the run of record (0 lost, 0 newly ignored, 0 waived). Part 1: fmt, fmt of fuzz, clippy (workspace, app09, net), `server-blind`, the name guard (13,357 files), deny and audit, all exit 0. Verify: `cargo clippy --target wasm32-unknown-unknown -p larsal-web -- -D warnings` with the private sysroot, and again with `--features selftest`, both clean. Rule 15: MEANING PASS. |

## Checker 2's questions, answered on the m46 top (rules 2, 3 and 4; LD-340)

- **A thief with the whole store and the account password.** The store holds the 62-byte blob in `devices.prf_blob` and nothing that opens it: `K_prf` comes from `P`, which only the passkey's authenticator gives (HKDF-SHA256, salt the account id, info the field list of `sync-web-prf-key-v1` and the credential id). Without `P` there is no key; the account password opens the account blob only together with the account secret (P6). `syn02_10_t18_…` reads the rows, the files, the WAL and the request log for `P` and the secret in three forms: none. Verify's own vector shows that the key and the blob follow SYN-06.18 to the byte.
- **A server that swaps, repeats or withholds blobs.** A swapped blob (another device's, another account's, another version, any changed byte, one byte more or fewer) does not open: the credential id is in the key's info and in the associated data, the account id in the salt and in the associated data, the version in the associated data (67 such blobs give 2 under jsc; mutants credential-out-of-info and account-out-of-salt red, and the Builder's for the associated data and the version). Status 2 says nothing of why, keeps the PRF output, and the page goes on with a code or the kit, then seals a fresh blob. A repeated blob of the same browser opens to the same account secret and gives nothing new. A withheld blob is 404: the code or the kit is asked. The server can neither make a blob (no `P`) nor make the page send one: `prf_wrap` runs only after the account's unlock by the user's code or kit, beside a PRF output that this visit's `signin_key` checked.
- **A second browser of the account.** Its session reaches only its own row (`serves` and, again, the store's `kind = BROWSER AND NOT_PENDING` guard), and its passkey gives another `P` and another credential id, so this browser's blob does not open for it ("the blob under another passkey's PRF output: 0,0,2").
- **A script that calls in any order.** Every order outside R1's is 7 with nothing changed (the table "the calls of a script, in no path's order" and the refusals of every row, natively and under jsc). A blob opened in this visit is never sealed again; a PRF output seals only after `signin_key` checked its sign-in; `prf_wrap` with other ids is 1 and wipes both secrets.
- **Is the nonce fresh when one `P` wraps many times, and how many wraps are safe?** Each seal draws 12 new bytes from larsal-crypto's random source inside `wrap::seal` (`syn06_18_each_blob_has_a_fresh_nonce`; "4 blobs, 4 nonces" under jsc; mutant fixed-nonce red). NIST SP 800-38D section 8.3 bounds one key with random 96-bit nonces at 2^32 seals; here one `K_prf` (one account, one passkey) seals at most once per unlock by code or kit in this browser, many orders below, and every seal has the same plaintext and associated data.
- **What stays in linear memory?** After every step, exactly what the table keeps, each once (the `residue` checks above): the PRF output from `prf_keep` until `prf_open` (status 0 or 1), `prf_wrap`, a refused or second `signin_key`, a `prf_keep` of another length, or the lock; it stays after `prf_open`'s 2 (for the new blob) and after `prf_wrap`'s failed draw (7, until the page's lock). The account secret beside a checked PRF output from the unlock until `prf_wrap`; a blob's secret from `prf_open` to `account_unlock`. `K_prf` never outlives the call that made it. After the lock: none of them. Two narrow states are Low rows to part 2 (C1R2-03, N2), and neither makes a blob: an unchecked PRF output after an unlock stays until the lock, and after a checked unlock a new `prf_keep` leaves the account secret beside an unchecked output until a `signin_key`, a refusal or the lock.

## Where each secret lives, what wipes it, which crate does the crypto

| Secret | Where | Wiped by |
|---|---|---|
| `P`, the PRF output | `Signin.prf: Option<prf::Output>`, its bytes a `SecretBytes` (`ops/signin/prf.rs`) | the drop of `SecretBytes` (zeroed through larsal-crypto) when `prf_open` takes it, `prf_wrap` ends, a refused or second `signin_key`, a `prf_keep` that replaces it or has another length, and `lock` (`*s = Session::default()`) |
| `K_prf` | a `SecretBytes` inside larsal-proto's `prf::key`, for one `seal` or `open` call | its drop at the end of that call; the stack below each operation is overwritten by `abi`'s `scrubbed_deep` (T27d) |
| The account secret | `Signin.secret` beside a checked PRF output, or `Signin.locked` (`Source::Kept`) after `prf_open` | `prf_wrap` (also on status 1), `account_unlock`, a refused sign-in, `lock` |
| The blob | the reply of `prf_wrap` (a `SecretBytes`), the page, then the server's row | the row's delete (revoke, sign out everywhere, a pending request's end; the account's removal in E19-S2) |

The crypto: larsal-crypto alone (rule 3). larsal-proto's `prf` calls only `wrap::hkdf_sha256`, `wrap::seal` (which draws the nonce through `random::bytes`), `wrap::open` and `sign::field_list`; the pick changes no `Cargo.toml`, names no crypto crate in any added line, and touches no path of larsal-crypto. Nothing of `P`, `K_prf` or the account secret reaches the page's JavaScript but the blob, which is ciphertext (WEB-01.5; C4).

## Verify's own runs

All in Verify's root under the task's `env -i` prefix. The builds, test runs, mutants and the fuzz run went through `levers/lead-tools/side_run.sh`, under `compile.sb` and `run-key.sb` with only the root paths changed, `CARGO_HOME` starting empty, offline, `--locked`, at most 3 jobs, the private wasm32 sysroot (54 files equal to its manifest). The reads (`pickproof.py`, `fixproof.sh`, `tablesproof.py`, `runproof.py`, `cardsproof.py`, `commits.sh`, `vector.py`, `m44_meaning.py`) ran in Verify's shell, Python as Xcode's `Python -B -I`.

| Run | When (load) | Result |
|---|---|---|
| h1: the test programs that hold the part's tests and the six stacked paths' tests: larsal-proto's library, larsal-web's library and `web_open`, larsal-server's library and `web03` (the other programs: the run of record's part 2) | 07:10:06 to 07:11:56 (4.31) | PASS: larsal-proto 93 passed, 1 ignored; larsal-web library 68 passed, `web_open` 3 passed, 6 ignored; larsal-server library 73 passed, `web03` 45 passed |
| h2: `web-jsc.sh` build, fixtures, `abi`, `signin`, `browse`, `edit`, `selftest` with the Builder's WORK | 07:12:29 to 07:15:01 (3.85) | PASS: 23, 835, 78, 14 and 372 checks ok, 0 FAIL, each RESULT PASS; `release.wasm` 3,301,581 bytes `422c98be…` |
| Mutants, natively (`bin/mutants.py`, private copy `mut/source`) | 07:16:43 to 07:20:00 (3.66) | controls green (larsal-web 68, larsal-proto 93, larsal-server 73 and 45); 12 of 12 red (below); the copy clean after |
| h3: `t10cap`; the copy without the stack wipes, its `nowipe` and WORK; `selftest` with that WORK; clippy for wasm32 twice; `repro-build.sh --web` twice | 07:20:00 to 07:23:53 (7.86) | PASS: 17, 29 and 372 checks ok; clippy clean; one manifest `1aaa419a9a3171e37b3c77c390da2241b44c50b93bec6021f97b855679860ad5` from two folders |
| The fuzz target this part changed: `proto_webauthn`, 600 s (`bin/fz.sh`, private copy `fz/source`) | 07:27:55 to 07:39:04 (7.47) | PASS: built as `check.sh` builds it (`cargo +nightly fuzz build`) in 65 s, binary `6fc71bac…`; 11 seeds (seed-10 the part's); 14,064,619 runs in 601 s (23,402 a second), 0 artifacts, 1,168 new corpus files (libFuzzer's `new_units_added` 8,593); the copy clean after |
| The memory mutant on `release.wasm` (`bin/mutmem.sh`, then `bin/mutmem2.sh`, private copy `mm/source`) | 07:37:10 to 07:39:20 (8.16); kept: 07:40:42 to 07:41:37 (5.41) | RED for each of the three values once the copies are kept: 75 FAIL of 835, the PRF output in 75 lines, the PRF key in 22, the account secret in 4; the first try named the PRF key in none (its copy optimized away) and was run again; the main clone unchanged after both |
| `bin/vector.py`, the blob from the card alone | 07:26, seconds | PASS (C1) |
| `bin/cardsproof.py` and `bin/commits.sh`: the card and architecture anchors at the top and on Main, the m46 commits | 07:22, 07:35, 07:49 | PASS: each anchor once at both; 17 commits, no merges, the owner's identity, no trailers |

## Mutants

Nearest a secret first, from the brief's list and round 2's rulings; each in a private copy with its own target, each red in the named test.

| Mutant | Rule undone | Red in |
|---|---|---|
| open-keeps-P | `P` kept after `prf_open` | 3: the paths test, `kept_key::e20_s9_web01_7_the_unlock_after_a_blob_is_checked_as_after_a_kit`, `kept_key::e20_s9_web03_13_the_next_visit_opens_what_prf_wrap_gave` |
| wrap-keeps-secret | the account secret kept after `prf_wrap` | 4: the paths test, `e20_s7_web01_4_hostile_input_is_status_1_and_keeps_no_secret`, `kept_key::e20_s9_web01_3_ids_that_do_not_read_end_both_secrets`, `kept_key::e20_s9_web03_13_no_blob_after_a_blob_opened` |
| wrong-blob-wipes-P | R2: status 2 keeps the PRF output for a new blob | 2: the paths test, `kept_key::e20_s9_syn06_18_prf_open_takes_this_browsers_blob_only` |
| keep-after-open | round 2's C1-01: `prf_keep` while a blob opened in this visit waits for its unlock | 2: the paths test, `kept_key::e20_s9_web03_13_no_blob_after_a_blob_opened` |
| secret-beside-unchecked | round 2's C2-B: the account secret outlives the unlock beside a PRF output no `signin_key` checked | 2: the paths test, `kept_key::e20_s9_web01_3_an_unchecked_prf_output_keeps_no_account_secret` |
| unlock-keeps-add | le20s7t's C1-02 (the rows of the two fixes): an unlock that is not the kit's add keeps `may_sign` and the account secret of an add before it | 1: the paths test, at "the calls of a script, in no path's order, after account_unlock" (the rows fx-e20s9w-post brought back) |
| credential-out-of-info | the credential id left out of `K_prf`'s info | 2: `syn06_18_t23_the_known_key_and_blob`, `syn06_18_the_credential_id_is_in_the_key_and_in_the_associated_data` |
| account-out-of-salt | the account id left out of the salt | 1: `syn06_18_t23_the_known_key_and_blob` |
| fixed-nonce | larsal-crypto's `seal` draws no nonce | 1: `syn06_18_each_blob_has_a_fresh_nonce` |
| served-to-other-device | the store serves another device's blob | 2: `syn04_13_t21_only_an_active_browser_has_the_two_routes`, `syn06_18_each_browser_keeps_and_reads_its_own_blob` |
| store-keeps-pending | round 2's C2-I: the store writes a pending browser's row | 1: `store::tests::syn06_18_only_an_active_browsers_row_keeps_a_blob` |
| pending-has-routes | `serves` gives a pending browser the two routes | 3: `webauthn::tests::syn04_13_routes_of_each_session`, `join::syn04_13_syn06_16_every_caller_meets_every_route`, `prf::syn04_13_t21_only_an_active_browser_has_the_two_routes` |
| memory copies (wasm) | one unfreed copy each of `K_prf`, `P` and the blob's account secret, on `release.wasm` | jsc mode `signin`, 75 of 835 checks: the PRF key in 22 failing lines (after `prf_wrap`, after `lock`, the visit after a blob that does not open), the PRF output in 75, the account secret in 4 (the later visit with a blob at `prf_open`, `account_unlock` and `lock`, and the second sign-in after a blob opened) |

The brief's other rows (the credential id or the account id out of the associated data, the version not bound, `prf_wrap` before the unlock, a blob kept after a revoke, 61 bytes taken) are among the Builder's 55 mutants, all red with every control green (CANDIDATE-NOTES section 6), and the Checkers ran their own.

## Checker findings, judged

Both Checkers approved the exact candidate. Verify agrees with each ruling of the lead (L1 to L5 and E20-S9 (e)).

| Finding | Checker, severity | Verify's judgement | Where it goes |
|---|---|---|---|
| C1R2-01 "a visit that opened a blob makes no second one" says too much | C1, nit | Real, words only: a kit read or a Mac's seal after `prf_open` takes the place of the blob's secret and that way's end seals a new blob of the same secret (needs the kit or a Mac, plus the password). The code is R1's. | No row: card item 2 and the LD row take N1's words (L1). |
| C1R2-02 a failing named search prints the foreign field's name | C1, nit | Real, rule 1, only in a failing run's output; nothing in the tree. | Low row to E20-S9 part 2 (L4). |
| C1R2-03 an unchecked PRF output stays until the lock | C1, nit | Real, hardening: it can serve nothing (`prf_wrap` and `prf_open` are 7), and the card's words (item 9) allow it. | Low row to E20-S9 part 2 (L5): `account_unlock` drops it; `paths.txt` rows 125 and 126 at the top (120 and 121 in round 2's tree) change to match. |
| C1-07/C2-H a revoked browser's blob in SQLite's free pages and WAL | C1 and C2, carried | Real, the store's rule for every deleted row, not this blob's alone. Opening it still needs `P` and then the password. | Low findings row, open to E20-S11 (the Builder's words). |
| C1-10 the account's removal | C1, carried | Real, E19-S2's (its round 2 test counts `prf_blob IS NOT NULL`). | Stays carried to E19-S2. |
| N1 the same words as C1R2-01 | C2, nit | As C1R2-01. | Its words go into card item 2, the LD row and CALLS (L1). |
| N2 after a checked unlock a new `prf_keep` leaves the secret beside an unchecked output | C2, nit | Real, words: no blob without a check, the secret was already there, and a second `signin_key`, a refusal or the lock ends both. | Its words go into card item 8 and the LD row (L2); a Low row to part 2 for the code comments, with C2's code alternative. |
| N3 WEB-01's "PRF keep and a later visit" row | C2, low | Real, words: the row says "until the wrap or open". It stands at line 271 on Main and the top (C2 named 269, round 2's base). | A new card item in L3's words (proposed rows). |

## The open and carried rows

- Opens (findings rows): one Low row to E20-S11 (SQLite `secure_delete` and the WAL after a delete); three Low rows to E20-S9 part 2 (the code comments in L2's words with C2's alternative; the masked name in `web_open.rs:1513`'s failing message; `account_unlock` dropping an unchecked PRF output with `paths.txt` rows 125 and 126).
- Narrows: F-906 and F-907, as the Builder's rows say.
- Carried: the account's removal to E19-S2; the page's half of the Checks line to part 2.
- Decisions: the Builder's ten rows; the sixth and seventh (proposed-LD.md lines 10 and 11) in L1's and L2's words, and the eighth's parenthetical in L1's sense.
- Card words: items 1 to 9 of round 2 and L3's item, each anchor once at the top and on Main; item 7's number is 7.
- Nothing Critical or High is open.

## Verify's own notes (records, none blocking)

1. Checker 1's seal copy in its root is gone (the tmp cleaner); the checkpoint copy `r2/c1-FINAL-SEAL.json` has the SHA-256 the lead's rows name, so Verify used it.
2. C2's N3 and ruling L3 name `WEB-01-pages.md:269`; on Main and the top the row stands at line 271 (round 2's base had two lines fewer). The proposed card item quotes the row's text, not its line.
3. The lead's rows name the jsc counts of the prep (`signin` 836, `edit` 15): those counts take in one native line each; Verify's 835 and 14 are the jsc checks alone, the same runs.
4. The served `vault.wasm` (3,297,213 bytes) and the jsc build's `release.wasm` (3,301,581 bytes) are two builds of one tree; C8's before-and-after is the Builder's (one copy, base and head).
5. The lead's row E20-S9 (b) puts L1's and L2's words into CALLS too. The Builder's `r2/CALLS.txt`, the sheet for part 2, still reads "a visit that opened a blob makes no second one" (line 22) and gives the `account_unlock` row (line 43) without N2's case; `builds/e20s9p/CARRIED-INTO-BRIEF.md` carries the three Low rows but not this. CALLS is not a project file, so no row here: the lead gives part 2 the two sentences with the sheet.

## Limits of this signature

1. Part 1 of 2: the page's calls (asking the PRF under a virtual authenticator, the later visit's screens) are part 2's, and with them the first two items of the Checks line (LD-1520).
2. No guarded step builds wasm32 or runs jsc (F-1301): the jsc proofs are Verify's own runs on the top's builds, as the E20 shared-files line asks.
3. The memory searches look for whole values; a part of a value left in memory would not be counted (as C2 says of its own).
4. Fuzz: 600 s on the one changed target, beside the run of record's 31 s on each of the 46 routes; no longer run.
5. Verify did not run browser suites: the part changes nothing under `web/` or `extension/`.
6. The run of record is the lead's; Verify read its files and roots and did not run it again.

## Evidence

Every hash is SHA-256. Paths in Verify's root `/private/tmp/larsal-m46v-e20s9w-5S4abezg` are shown from it; `proof/evidence.json` (hashed in `FINAL-SEAL.json`) also lists the 122 files of the run folders under `proof/`.

| File | SHA-256 |
|---|---|
| `larsal-checkpoints/resume-2026-11-06/builds/m46-verify/note.txt` | `0557c4f0cc8e523a685ff6046dc425d47f94e9dfc23e092bac4763d95ff9e940` |
| `larsal-checkpoints/resume-2026-11-06/builds/m46-verify/run-facts.txt` | `7d0d6edd390cebbf525db72d669fe722f4eb0d1f66d6ad3e15789be574f92122` |
| `larsal-checkpoints/resume-2026-11-06/builds/records-m46/lead-rows.md` | `0092a41cf6fcb6c56b1610f4d980aa5c5b2ad8f131872deaf3657dd9edf03ae5` |
| `larsal-checkpoints/resume-2026-11-06/builds/records-m46/waivers-m46.json` | `5e5063d6aefaff4e529d930d52f86c499086d44410de0f9c9343e8bcfec67f0a` |
| `larsal-checkpoints/resume-2026-11-06/builds/records-m46/candidate-m46.bundle` | `2d1ec8af15f4081d8f0e508dd2d993f7233f61f942af9694a86974572c4ab95a` |
| `larsal-checkpoints/resume-2026-11-06/builds/records-m46/fx-e20s9w-pre.patch` | `5af7e9380ae038956133815c18bee45ac5d8d957c56a75ad98fcfd49651cd891` |
| `larsal-checkpoints/resume-2026-11-06/builds/records-m46/fx-e20s9w-pre.patch.msg` | `c412c6c319fc19e0a4e36886987878d27e51e90e3f10ef8b800013ea56baaf4d` |
| `larsal-checkpoints/resume-2026-11-06/builds/records-m46/fx-e20s9w-post.patch` | `7dfaa239c730cc6a4821c6d650f1123a0fb85b0e618ffb6e1d4f94029f401093` |
| `larsal-checkpoints/resume-2026-11-06/builds/records-m46/fx-e20s9w-post.patch.msg` | `b9756973f8b3ea348b38081a2bdf4110efb70f92f6f4422dafa49c4f753d5480` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s9w/brief.md` | `6afe53291cc1ca390aabcf7aab35971291433a4b3a4d88f9f9f3dbcb4a713bb5` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s9w/r2-rulings.md` | `26f5ae488f942e5420a4bba73b04bd4eeb14f22d9d30e006e73476c58c069ad7` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s9w/r2-landing-rulings.md` | `1ee87eb0eec70de2fdf8ee2db91ab5c9b77a9e81ce30d822e475941313823a61` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s9w/r2/fix.patch` | `4acb25e99a2ef84b2c3f481bfbe374ab6d8278b9c9b445495c92c92c1878d550` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s9w/r2/e20s9w-r2.bundle` | `5df69f03ea431d45928a1a2516241ca887710257af1c5a512198d4ff2f29646e` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s9w/r2/source-seal.json` | `a916f78737586011ae8fe34f6a0c8238641f228e78dbd27a10f9290fe0feaca7` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s9w/r2/c1-FINAL-SEAL.json` | `8ae70dc2db84598ef50c5c1ae165773e80e887cdafc9ae140f52017166a527fa` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s9w/r2/c2-FINAL-SEAL.json` | `38a382a1093ac53f5e5f7dc9f5f835fd5f27b67b04c0fa68a6df0ca569df4733` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s9w/r2/results-r1218/c1.json` | `830c43eec4545230b5e2bb104f43b760d5d143349f61056822ffe9124183cff7` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s9w/r2/results-r1218/c2.json` | `a5d2b7dd6a45d23ee4b19ffd06d2585b4e09496dd84e3d8575ae87ec26d0953a` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s9w/r2/proposed-cards.md` | `ecbaccfe23bdb559e41b56f54c2e03d34d6ecb84421e6b3a38f865abc0a2f1f2` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s9w/r2/proposed-LD.md` | `647ad57a22f6bdd2f8b10764f5eb460c0c4ec5bbb90f5358fe0ab653683a5fe1` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s9w/r2/proposed-findings.md` | `832c5e955a87de9c073d38e2583044b71e8c766a7cd0b3db05f6ccb2f0f2f043` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s9w/r2/CALLS.txt` | `61b6ce4dd561507ebc4331be6fbf97798a44d13262d4e5ef99cf7860eac31e89` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s9w/r2/CANDIDATE-NOTES.md` | `aa12dc139332c244431eeea54b8d057837494f7b54603b5e72856a76a1873a1f` |
| `/private/tmp/larsal-gc-4724c3c-Ie22/summary.json` | `aba9626d6653267812148aadd7382134b2a17e5a677f937ceb0ce5d0db2152fa` |
| `/private/tmp/larsal-gc-4724c3c-Ie22/summary.txt` | `029920ca56915fc3b985c0dc257e4e5162d296f4931f503681ef11592ce42657` |
| `/private/tmp/larsal-gc-4724c3c-Ie22/run.json` | `b54bbba1cf3f85ae77eb8abc27ac0398804ca7277304ee245d56111c2d34494f` |
| `/private/tmp/larsal-gc-4724c3c-Ie22/test-names.json` | `fe19ba607f701eb0b4fcfcfa74a549f6567e3d153eb453939a31bd19257b887f` |
| `/private/tmp/larsal-gc-4724c3c-JZNG/summary.json` | `68df5627ceefc3087d2cfda48e8e56d7156f5f2ac1566eed353eb24efaeedafa` |
| `/private/tmp/larsal-gc-4724c3c-JZNG/summary.txt` | `fe187da76e2852f0a5a06d9372be54f60a319d432fadc6b111b7b354273557a7` |
| `/private/tmp/larsal-gc-4724c3c-JZNG/run.json` | `3118398eeb538bbbd01e96ee15770a29f7c4c274a2483bfc832a190e5eb4722b` |
| `/private/tmp/larsal-gc-4724c3c-JZNG/test-names.json` | `68e4e13c59c2500b37a898a66a25bf71cc0f3947321c586b5fba848b1ca8ddb9` |
| `/private/tmp/larsal-gc-4724c3c-ZpxH/summary.json` | `36003ede854ba61703ab12153e1f91463c22b02e7e5fe10f9312a47065507585` |
| `/private/tmp/larsal-gc-4724c3c-ZpxH/summary.txt` | `0cf2e35651796d68fe2ea82ac6aa9b240919a422ff5f43ff9346f795f1f29944` |
| `/private/tmp/larsal-gc-4724c3c-ZpxH/run.json` | `6d0a3075b8f7c283cef8718564fc31f3a7c62ada395d0a3460b04f9c98837b88` |
| `/private/tmp/larsal-gc-4724c3c-ZpxH/test-names.json` | `2a5826b5e5d3243e408864969fb18e5ee9e411bb3cbc1a9efdf5c39983153c0f` |
| `proof/cards-item7.txt` | `d00f7d16dcf88144ca57fecb5125ed2e08c67379b5b824a6db06f3d3fb1293f7` |
| `proof/cards.txt` | `dcc06daeba285e1033e47229bcd95f942a414bed996792cdd67146733088d10f` |
| `proof/commits.txt` | `2ade963d8e4aa38f1688b04ecb8bcb0224928e8291f3fe3f838f624f9ee88d03` |
| `proof/fixes-apply.txt` | `0713260d6893e330e6b2601333a7906177d7ed6be3b1ba7744226205ee4a80ea` |
| `proof/fz.out` | `660c439f0b551020f366dcc75fd225f1f709fa07b1e7d7b41e5efb8b5397d7f6` |
| `proof/h1.out` | `a6bf3fd36a1e61bd1ecf8077249cc279897961d6d8e475664f9ebd0e67e158b2` |
| `proof/h2.out` | `1bba667efe6d229622e16beaad4cf2c3548b3994fe8ae95c2b4af17ebc90c4b0` |
| `proof/h3.out` | `724938ea84c62e394ec9e4d5229227431b7fba9b8002d4db95063c6bfbd60d3e` |
| `proof/meaning.txt` | `00812ee6ea2b7dd770b68067f82512bbfeab1ee50c7419e1a5733e7acc9fcfb0` |
| `proof/mutants.out` | `616b065d721664fb96d72fb879e7da85e5568b5f2118438e13176872a38473be` |
| `proof/mutmem.out` | `c7a89fd642966e4b5f51d0163210c39c36c6d9a1ffc7f38109e5f601c44ff5b6` |
| `proof/mutmem2.out` | `327bb03b12a82d7eaf576aa329820d44b954cfce36139e548a85d39f9c2df7a4` |
| `proof/pickproof.txt` | `a400d991606d02690d11276de3394ee31808001ff8d246b22b3e4639609a51f1` |
| `proof/runproof.txt` | `f27e2459d9006695743234b6e7d4dbf10f7801a560306d30d9e43aa95f1978bc` |
| `proof/sysroot-check.txt` | `88e22fdfa76e1f81667a137353e1af0f0fdae2dddb1359403ca738de9fa40152` |
| `proof/tables.txt` | `ed892fa74190b9d1389ea889edde4dd7866351241a9f44d52b389e9c5d5d010f` |
| `proof/vector.txt` | `8f160345445b5f88dfc0d248b42349cb373b219854aeda5b79cc6af4f54e1594` |
| `proof/work.json` | `35da4ee09670b49d693e697352a5bb0e3e05cd339f7491d957031e768b9f8076` |
| `bin/cardsproof.py` | `1cbbbc9a324ec828df26750dc59dc0292afe33c02010df287426c58f88616dd2` |
| `bin/commits.sh` | `19fe65b14d7359b17d53392cbe922dde9d2e2df3ebecf0787f222ca65cb40e11` |
| `bin/evidence.py` | `bf58b64f9a84d7daea67e8a44e7a329b0776dafbed9bc9f67b324bf473248ab2` |
| `bin/finalcheck.sh` | `d9a6c7257ca23825877a8aab99e04ad1d44fa4e76060599c8d8d02961402d690` |
| `bin/fixproof.sh` | `03d36b7388a45a28dfc37c4202d97e4a0701e56ecd98784e46b0fc725a1bc459` |
| `bin/fz.sh` | `f21a9e8c6705fac8cd446a8d9ce2b0e09644f7c11640fa15561fe9c27db7e6c9` |
| `bin/h1.sh` | `cd44f4cc79c8c5658b051c7ec0a4d771d1c7a7b015b40903c771bb9b85a70ebb` |
| `bin/h2.sh` | `3652a1a136e9039a2009d00e238bdd93c56de4f1d259a618f6f1472c7e02106a` |
| `bin/h3.sh` | `60c0fa0e9d062bc416b9dd98eb7b8ff4e0f2e849ba21417ab2e13815ad485b44` |
| `bin/mutants.py` | `7431488bfe838aca71f5df708eb188b52251d888da72fc42bcbc8a79a1420b3a` |
| `bin/mutmem.sh` | `17c910c0b05eebabfd6c1a08bc5e6946dafcd404a308fbb28d0a0c1230ae3741` |
| `bin/mutmem2.sh` | `4637bc24e71737659f74d6532e64173bba06c253b2314c5723892d2f2c4e6eb3` |
| `bin/pickproof.py` | `4cf895493da6be016fb02fff694e70b84e1e9e334c74dc46edefb1e63d708033` |
| `bin/rt.sh` | `84a9ce1e80ede9a8cbffb08444ba8b2fdc28accb422855a8afd958d912257060` |
| `bin/runproof.py` | `f1c920fdb9f89e69a1fc70f8f6f5ee4f76b06c3980b58cbfdc4417e5e4d760a4` |
| `bin/seal.py` | `dda5fde70cfd3cb238f74ed071bdca3466aaffd1934e7562b7948351ebd5e9a1` |
| `bin/tablesproof.py` | `03e11742756cc9c4a8d2cd65a5f42c91228e0e77d8ec1a91746c24326a4d27b8` |
| `bin/vector.py` | `a46d4fd9e0fe6be8fa048a28273e5ab6c0e6a0ea065ed61f64e1339114a85bf6` |

## Report end

- Story: E20-S9 part 1, in work.
- Files changed by Verify in the project: none. Proposed: this page, the rows, the report and the seal.
- Proof: the commands and outputs in `/private/tmp/larsal-m46v-e20s9w-5S4abezg/proof`, hashed above and in `FINAL-SEAL.json`.
- Open issues: four Low findings rows (one to E20-S11, three to part 2); the carried items above.
- Next step: land the rows; brief E20-S9 part 2 with the three Low rows, CALLS's two sentences (note 5) and the Checks line's first two items.
