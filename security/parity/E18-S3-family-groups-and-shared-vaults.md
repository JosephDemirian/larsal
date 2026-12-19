# E18-S3 Family groups and shared vaults: Verify sign-off

Story: E18-S3 (plan/epics.md, its card and Checks line), with the lead's note rulings (1) to (9) and its launch lines, the rulings of round 2 (R2-1 to R2-27, builds/e18s3/r2-rulings.md), round 3 (R3-1 to R3-11, r3-rulings.md) and round 4, the merge round (R0 to R11, r4-rulings.md), the landing rulings L1 to L6 (builds/e18s3/r4-landing-rulings.md) and m47's lead rows E18-S3 (a) to (f) (builds/records-m47/lead-rows.md). Cards: SHR-01, SHR-02 and SHR-03, with SYN-02.2 to SYN-02.4, SYN-03.5, SYN-04.9, SYN-04.13, WEB-04.11, FMT-04.5, CRY-02 and CRY-05.4 where the story meets them.
Date: 2026-12-19.
Role: Verify (Sensitive). It proved from a private clone that the E18-S3 pick on candidate-m47 is round 4's patch both Checkers approved, joined line for line with E17-S4's pick in six files; that the lead's conflict fix fx-e18s3-kitdue adds only the one test field it names; and that the tables commit adds and moves only what m47's picks and the lead's commits need. It read the lead's three-part run of record of the candidate's top and checked the story's 146 new tests by name in it, answered Sensitive Checker 2's questions on the picked tree, read the code against the card's checks and the sensitive rules (rule 3, rule 4, LD-340), ran the story's three crates and larsal-ffi's sync tests, 10 mutants and the conflict fix's undo in a private copy, and Checker 2's browser probe and wipe probes at the top. It judged every Checker note and open row, and wrote the card, LD and findings rows (E18-S3-proposed-rows.md).

**Result: SIGNED WITH LIMITS.** The pick on Main is exactly round 4's patch both Checkers approved: 53 of its 59 paths carry the approved blob, and the other 6 are the approved lines joined in order with E17-S4's pick, the only commit that changed them first. The lead's fx-e18s3-kitdue adds the one `kit_due: false` that E17-S4's new field needs in a test literal of the story; undone, larsal-sync's tests do not build. The tables commit adds proto_share's fuzz route and moves only the pins and counts that m47's picks need. The three-part run of record of a112835 reads Overall PASS in each part (972.5 s, 1,993.8 s and 1,458.6 s; 0 lost and 0 newly ignored), and each of the story's 146 new tests is in part 2, ok, as the Builder had it. In Verify's copy at the top the story's crates pass, its 10 mutants each turn their named tests red, and Sensitive Checker 2's wipe probe finds no stray copy of `F_1`, the account password or a vault password under either allocator. The limits: Sensitive Checker 2's C2R2-3 (High: a replayed consent lets a new Mac accept the server's group) stays open, carried to E18-S4 by R3-3; a member account's browser session can read and replace its family's shared vault (landing ruling L1: an open Low row to E18-S4, shown again by Verify's run of Checker 2's probe); the card's last check, quick unlock after the shared unlock, is carried to E6-S3. No server is hosted yet, so neither open row exposes a user. Nothing Critical is open; one High is open and carried.

The shared vault's key `F_e` is 32 bytes from larsal-crypto's `random::bytes` (crates/larsal-sync/src/share.rs:364). It is kept only in this Mac's device store (larsal-sync's `Keep` store, as `SecretBytes`), under `share::key_label` (share.rs:108). That label names the server, the account that holds the key (the SHA-256 of its identity key), the group, the vault and the epoch. Another member gets `F_e` only inside CRY-05.4's hybrid wrap to that member's receiving key (`wrap_record::make`, share.rs:470). A wrap is opened only by `wrap_record::open`, after the list says who may sign it (`open_wrap`, share.rs:490 to :516). The account password is a `SecretString` from the bridge on (`Session::sync_unlock_shared`, crates/larsal-ffi/src/sync.rs:2421 to :2427). It derives `K_wrap` on the Mac and opens this Mac's copy of the account blob before any key label is read (`share::unlock_key`, share.rs:1559; Verify's M12 and M13). The account's private keys stay in larsal-crypto's `AccountKeys`, under `secrets_label` (crates/larsal-sync/src/account.rs:306). `AccountKeys` holds its account secret, identity private key and receiving seed as `SecretBytes`, and `SecretBytes` and `SecretString` zero their memory when dropped (crates/larsal-crypto/src/secret.rs:230, :315). larsal-ffi's global allocator, `Zeroing` (crates/larsal-ffi/src/lib.rs:71), zeroes every block it frees. Every hash, compare, KDF, wrap, signature and random draw goes through larsal-crypto (`kdf`, `secret::ct_eq`, `wrap_record`, `pq`, `random`, `account`). The pick changes no larsal-crypto path, and no story file declares or imports another crypto crate. The server keeps ids, versions, signed entries, wrap records as sent, and file bytes under `F_e`. Ruling (8)'s family run finds no `F_e`, no private key and no password in any stored byte or log line.

## The whole difference

| Item | Result |
|---|---|
| Base | Main dbedd1e50ca3f3597c7795a3e2597735ea0bd5fc (after m46). Round 4, the merge round, ran on the same commit |
| Commits | candidate-m47 on Main, in order: E17-S4's pick `5d35bb8243e3822721c9b3582a1eb616cb9ef8d4`; its conflict fix fx-e17s4-devices `dac2422a05af035e7cfae567d13d21f99d1a898d`; E23-S6's pick `838ca02d4207373b6215cb61b9bea4173d480565`; the lead commit le23s6t `5cf076d3249bd5e1f9539faf7f752fc6b39d202f`; part 1 of E7-S7j `0e9c00f06a782eea710a0910d8dac0a02a09bfa4`; **E18-S3's pick `ba848bf34ae502a376d40c8a94ce6ea919066c44`** (tree 87448bfa); **its conflict fix fx-e18s3-kitdue `9b1b4656d0fcd7b600d724cf6c952479250425f2`** (tree aa3b3883); E4-S14b's pick `e69b97698ab88164f0810e457f65707e173c5339`; the lead commit le4s14bt `dd0507058f7441da1779f0d488bc045589a6f4c7`; the tables `a112835defa7082e360aa365ab3dd9f30fdeb39b` (tree 3d8df60df1d267d85a33a1983f5343d830da7c37). Each one's only parent is the one before. Author and committer of all ten: Joseph Demirian <hello@JosephDemirian.com>; no trailer, and no agent or tool named in any message |
| The reviewed patch | Round 4's fix.patch, SHA-256 `da262fd12bc11ad260a76d3e1990ea9e142677f8932dd6ec5ba1345a5653be94` (511,894 bytes, 59 paths; builder head 16501145 on dbedd1e5, tree 7d20c0ff; bundle e18s3-r4.bundle `5e2c5eb8…`). Checker 1 and Sensitive Checker 2 both APPROVE_EXACT_CANDIDATE (results-r1218/c1.json and c2.json). Their seals (`e291f9da…`, `75ec81dd…`) and the builder's source seal (`83f4b466…`) each name 16501145 once, and each checkpoint copy equals its /private/tmp original byte for byte |
| Patch on its base | `git apply` of fix.patch on dbedd1e5 in a private worktree gives tree `7d20c0ff0c3e3bf02ce1407e823f88a4197e106f`, the approved tree |
| The pick is the patch | A three-way pick on 0e9c00f0. It changes exactly the patch's 59 paths (+11,054 −179). The 53 paths Main and the picks before it did not change carry the approved blob. The other 6 were changed before the pick by E17-S4's pick 5d35bb82 alone: crates/larsal-ffi/src/sync.rs (86 change lines), sync/tests.rs (162), sync_off.rs (25), crates/larsal-sync/src/account/tests.rs (6), drop/tests.rs (2) and state.rs (256). In each, the pick's change lines equal the approved diff's, in order and as a multiset (proof/pickcheck.txt) |
| Merged meaning | Read in each of the 6 files. state.rs keeps both sides: E17-S4's `kit_due` mark and E18-S3's `shared` and `blobs` lists, whose keys are disjoint. ffi sync.rs and sync_off.rs keep both sets of functions. sync/tests.rs holds E17-S4's `mod account;` block, then E18-S3's two tests, whole. account/tests.rs and drop/tests.rs give their state literals both E17-S4's `kit_due: false` and E18-S3's `shared: Vec::new(), blobs: Vec::new()` |
| The conflict fix | fx-e18s3-kitdue.patch (SHA-256 `1c4e51693cd809fd48c1cee896e09be79de13bc6252a731bbed32685dae6d06b`) stands right after the pick. Applied whole on its parent it gives the fix commit's tree. It changes 1 path by 1 line: `kit_due: false,` in the test `Account` literal of `unlock::syn04_9_a_dropped_server_signs_v_out_and_the_kit_still_opens_it` (crates/larsal-sync/src/group/tests/shared/unlock.rs:180), which E17-S4's new field needs. Its message equals the .msg file. Undone in Verify's copy, larsal-sync's lib tests do not build: `error[E0063]: missing field kit_due` at unlock.rs:175:23 (mutant FX). With it, the test is ok in Verify's run and in part 2 |
| After the fix | Of the story's 59 paths, only crates/larsal-ffi/src/session.rs changes again, in E4-S14b's pick e69b9769. At the top, each of the 59 paths equals the base plus the approved lines plus the other commits' lines (0 bad): 51 hold the approved blob; session.rs adds e69b9769's lines, the 6 union paths 5d35bb82's, unlock.rs the fix's (proof/topcheck.txt). E4-S14b's merged meaning: `Session::unlock_with_part` calls `run_open`, which now calls `larsal_core::settings::protect_all_passwords` (session.rs:916), so a shared vault opened by the shared unlock has every Password protected too |
| Tables | a112835d changes only scripts/guarded/tables/ (native-expected.txt, pins.json, routes.json). pins.json: `reviewed_commit` f9d2ee93 to dd050705, TOP's parent; reviews gains m47; 187 pins, 85 moved in 61 rows, each to its object at dd050705 (equal at TOP) from the base's value, each on a path that base..dd050705 changed; 102 kept; 0 stale; no row added or removed; note and byte checks equal (proof/pins.txt). routes.json: fuzz_routes gains `proto_share` (`6cf7c01f…`, the SHA-256 of fuzz/fuzz_targets/proto_share.rs at TOP) and fuzz_bins its block; scripts/check-names.sh's SHA-256 follows E7-S7j's change (364b0f7a to d91fb6f6, the file at TOP); fuzz_cargo_rest_sha256 unchanged. native-expected.txt: 669 19 to 707 19, E17-S4's 33 new Swift tests and E23-S6's 5 (6 new, 1 gone); E18-S3 adds none. programs.json and needs.json unchanged. Only E18-S3's pick touches fuzz/ (Cargo.toml +8, 7 seeds, proto_share.rs +75) |

## The run of record: a112835d, three parts

The lead's run facts (builds/m47-verify/run-facts.txt, SHA-256 `ca8053a9…`) read "RUN PASSED." Verify read them, the lead's copies (builds/m47-run/part1 to part3) and the three roots (proof/runcheck.txt, ALL PASS; proof/part1.txt, proof/part23.txt).

| Item | Part 1 `--only static` | Part 2 `--only rust` | Part 3 `--only native,docs,fuzz` |
|---|---|---|---|
| Root | /private/tmp/larsal-gc-a112835-n2kH | /private/tmp/larsal-gc-a112835-tPVW | /private/tmp/larsal-gc-a112835-jBFx |
| Overall | **PASS** (only static), 0 failures | **PASS** (only rust), 0 failures | **PASS** (only native,docs,fuzz), 0 failures, at its first try (one part 3 in the chain's log; no F-641 rerun) |
| Commit and tree | a112835d, tree 3d8df60d, equal to the clone's | the same | the same |
| Tool | 23 tool files, each equal to scripts/guarded at a112835 ("tool against the commit: equal"); custody 0 changed (19 executables); tool drift none; no alarm; 69 grants read, 0 withheld (reviewed dd050705) | the same | the same |
| Chain | (first part) | `part_of` names part 1's run.json `83edb97d…` and summary.json `87b51880…`, the SHA-256 of the root's files | `part_of` names part 1's, and part 2's run.json `2dedefc3…` and summary.json `92eb0926…`, each the root's |
| Lead copies | run.json, summary.json, summary.txt, test-names.json and run-start.json each equal to the root's | the same | the same |
| Time and power | 972.5 s of the cap, hold wait 0.0 s; 21:40:48 to 21:57:15 +0100 by its logs | 1,993.8 s, hold wait 0.0 s; 22:06:44 to 22:40:12 | 1,458.6 s, hold wait 90 s; 22:43:21 to 23:09:19. The lead's note records 55 %, charging, powermode 0 at its fill |
| Steps | static 964.7 s: 19 of 19 steps; names PASS (13,410 files scanned); unsafe count 803 in 22 crates; advisories, bans, licenses and sources ok | rust 1,989.0 s: 7,045 passed, 0 failed, 189 ignored, 213 of 213 programs; the 3 ignored tests run alone passed | native 823.2 s: Swift 707 tests in 115 suites, 707 passed, 0 failed (equal to native-expected.txt's 707); APP-09 19 passed (its 19); docs 228.4 s: 26 passed; fuzz 489.2 s: 47 routes, the set of routes.json's fuzz_routes at a112835, all exit 0, no artifact, fewest runs 779; proto_share 585,910 runs in 31 s |
| Baseline | test-names-4724c3c.json (`ed51363c…`, m46's run of record): 0 compared; waivers-m47.json (`3c999079…`) 0 rows | 6,889 compared, 0 lost, 0 newly ignored, 0 waived, 345 new | 714 compared, 0 lost, 0 newly ignored, 0 waived, 38 new |
| Crash reports | none new | 9 new, each on purpose: 5 SIGQUIT reports of the `larsal` command from larsal-cli's fil02 program (`larsal::files::start`, inside its window) and larsal_platform's `guard_child` and `prompt_child` twice; own and not on purpose: none | none new; reports not ours: none |

## The story's tests by name

| Check | Result |
|---|---|
| Tests the pick adds | 146 (builds/e18s3/r4/proof/names-r4.txt: larsal-proto 9, larsal-server 14, larsal-sync 121, larsal-ffi 2), each in part 2's test-names.json with the Builder's status: 146 ok, none missing (proof/runcheck.txt) |
| The story's programs in part 2 | Every test of larsal-proto, larsal-server, larsal-sync and larsal-ffi is ok or ignored by design: 2,464 ok and 61 ignored in 53 programs. larsal_proto 102 ok, 1 ignored; larsal_server 87, larsal-server 1, e13s8 8, syn01 30, syn04 16, syn06 29, web02 15 (1 ignored), web03 45; larsal_sync 314 ok, 2 ignored, with account_wipe, approval_wipe, c2_sync_ours, c2_sync_relay (2), c2_wipe_zeroing, drop_wipe and kit_copy_wipe; larsal_ffi 876 ok and 26 ignored in the sync lane (E18-S3's two tests there), 589 ok and 25 ignored in the workspace lane, and its 17 other programs in each lane. The counts of larsal-proto, larsal-server and larsal-sync equal Verify's own H1 |
| The conflict fix's test | `unlock::syn04_9_a_dropped_server_signs_v_out_and_the_kit_still_opens_it` ok in part 2 (and in Verify's H1) |
| Fuzz | proto_share in part 3 (above). The target, its corpus, larsal-proto, larsal-model, larsal-crypto, Cargo.lock, fuzz/Cargo.lock and fuzz/Cargo.toml are byte for byte the same in the approved tree 7d20c0ff and at a112835, so the Builder's 120 s at round 4's head (5,462,860 runs, no crash, proof/r4-final/fuzz-run.log) and its 10 minutes at round 1's head (14,705,578 runs, no crash) stand for the top; Verify did not run it again |
| Swift | none: the pick holds no macos/, extension/ or web/ path, and native-expected.txt moves only by E17-S4's and E23-S6's tests |

## The story's checks

The card's Checks line, check by check, then the brief's `## Checks` (one table in CANDIDATE-NOTES.md, round 4 first, then round 3's). Tests are larsal-sync's `group::tests::shared::…` unless another crate is named.

| Check | Proof at a112835 | Result |
|---|---|---|
| Two members edit at once and both changes survive | `shr03_t10_t25_both_edits_survive_a_412`; mutant M28 (a taken version replaces this Mac's edits) red in it | Verified |
| A 7th member is refused | `shr03_t09_shr02_t15_a_seventh_person_and_a_third_organizer_are_refused`, with SHR-02's step 7 in larsal-proto and larsal-server (`shr02_t15_row15_…`, ok) | Verified |
| An upload signed by a key not in the list is refused by every client, even when a test server accepts it | `shr03_t11_a_version_signed_by_a_key_in_no_entry_is_refused_everywhere`; mutant M16 (a version whose signature fails is taken) red there and in `checks::shr03_12_each_step_alone_refuses_and_moves_nothing` | Verified |
| A wrap whose info names another vault, epoch or member does not open | `shr01_t06_t07_t08_t23_a_wrap_opens_only_as_the_list_says`, larsal-proto `share::tests::shr01_9_wrap_info_fields`, `shr01_10_step_2_the_right_key_under_other_info_is_refused`; mutants M31 (the server's info used) and M14 (a signer who may not manage) red | Verified |
| The shared vault opens in larsal-core with its key-file part alone (FMT-04.5) | `shr01_t19_t01_t02_cry05_t18_a_new_shared_vault`: it opens with `F_1` alone; `F_1` plus any password gives WrongKey | Verified |
| A new shared vault has the lowest KDF cost Larsal allows (CRY-02, P23, LD-267 (7)) | the same test and `shr01_t02_a_merge_result_is_saved_at_the_floor` read Argon2id v0x13, 1 MiB, 1 pass, 1 lane; `shr01_t03_other_kdf_settings_are_refused_before_any_kdf_runs`; mutant M26 (a save keeps the vault's own KDF) red in the first two | Verified |
| Two Checkers | Checker 1 and Sensitive Checker 2 of round 4: APPROVE_EXACT_CANDIDATE, seals equal | Verified |
| A shared vault's unlock asks for the account password, checked on the Mac (SHR-01.8, SHR-01 T17) | larsal-ffi `sync::tests::shr01_t17_the_shared_unlock_checks_the_account_password_first` and `f325_shr01_16_a_shared_unlock_not_written_keeps_memory_as_the_disk`; larsal-sync `shr01_t17_the_account_password_opens_the_blob_copy_first`; mutants M12 (the key read first) and M13 (a wrong password gets the key) red in both T17 tests | Verified |
| Quick unlock works after it (LD-290 (1)) | Carried to E6-S3 (Touch ID; todo; it needs a signing team) by the lead's ruling (6), as the LD row says; the sheet itself is E18-S7's | Carried open |
| The brief's `## Checks`: one table, check by check, round 4 first | CANDIDATE-NOTES.md and proof/check-by-check-r4.txt (R0 to R11, round 3's Checkers' notes) then proof/check-by-check-r3.txt. Each of the 139 tests the two tables name is at the top and ok in Verify's runs (H1, H2; proof/cbc-verify-runs.txt: 135 by full name, 4 written shortened in the tables). Each ruling has its test or names the story that takes it (R3-3, R2-7, R2-13, R2-24 and the carried rows below) | Verified |

## Answers to Sensitive Checker 2's questions, on the picked tree

| Question | Answer at a112835 |
|---|---|
| Can a browser's session make, read or replace a group's vault, and is what it can within SYN-04.13, WEB-04.11 and LD-869? | Make: no. The WEB-04.11 check stands in `vaults::put` above the group dispatch, so `If-None-Match: *` gets 403 (R4e: the dispatch moved above it turns R3's test red). Read and replace: yes. Checker 2's probe `c2r4_p1`, run by Verify in its copy at the top: the browser session's `GET /v1/vaults` lists V; `GET V` gives 200, version 1, 1,573 bytes under `F_1`; `keypart` 404; a `PUT` with `If-Match` and the account's composite signature gets 200, version 2; the Mac's next run reads Synced. This is within SYN-04.13 and WEB-04.11, which bar only the create; LD-869 binds what the page opens, not what the server serves. Landing ruling L1 makes it an open Low row to E18-S4 |
| Can the server, or a full copy of it, read `F` of any epoch, swap or replay a wrap, make a client accept a version from a non-member, another branch or an older epoch, or learn an account password? | No `F`: ruling (8)'s family run (`shr01_t16_ruling8_f705_t20_no_key_in_any_stored_byte_after_a_family_run`, ok; M33b, `F_e` appended to an upload, turns it red). A swapped wrap fails its info and signer checks (M31, M14). A non-member's version fails the signature check (M16), another branch is a fork, an older epoch a rollback (the SHR-03.12 step tests). The password stays on the Mac. One way the server can still make a new Mac take a group is C2R2-3's replayed consent (High, open, carried to E18-S4 by R3-3) |
| Is `F` only in the device store and wiping types, and taken only after the password check? | Yes: the key-handling paragraph above. Checker 2's wipe probe, run by Verify at the top under the zeroing and the system allocator (`c2s3_share_wipe`, `c2s3_share_wipe_system`): the copies of `F_1` equal the live owners at each of 15 moments, and 0 copies of SHA-256(`F_1`), the account password or a password in V are found; all 0 after drop; the control finds 1 |
| Are key checks, heads and pins compared whole and in constant time? | Yes: `ct_eq` for the key check (share.rs:407), heads (:961, :1351) and file hashes (:352, :850, :1100, :1163, :1381, :1420); vaults.rs:373 compares the stored seq with `==` and the hash with `ct_eq`. The one known SQL compare, `store::cas`'s `head_hash`, is C2-12 (5), carried to E18-S4 (no secret: a head's hash is public) |
| Can the test helpers that add members reach a product build? | No. The member-add helpers are in `#[cfg(test)]` modules; `test_server` is behind larsal-sync's `test-server` feature, which only the debug core build turns on (scripts/check-sync-link.sh checks it); `group::sign` and `group::draft` are `pub(crate)` |
| Does only larsal-crypto import crypto crates? | Yes. The crypto crates are declared only in crates/larsal-crypto/Cargo.toml; the pick adds one dependency, larsal-format to larsal-sync, a workspace crate; fuzz/Cargo.toml gains a target and no crate |

## Verify's own runs

All in Verify's private root, under compile.sb and run-key.sb with the root paths changed only, cargo offline, `--locked`, 3 jobs, CARGO_HOME empty at the start, each heavy step through the side lane (levers/lead-tools/side_run.sh).

1. **H1** (01:49:02 to 01:53:14 +0100): larsal-proto, larsal-server and larsal-sync at the top, every program: 17 programs, 655 passed, 0 failed, 4 ignored (none of them E18-S3's), build 96 s, 0 warnings. It includes every test the card's checks and the findings rows name.
2. **H2** (01:53:57 to 01:58:03): larsal-ffi with `--features sync`, `sync::tests::`: 268 passed, 0 failed, 1 ignored (`t26_kill_child`, by design), build 121 s, 0 warnings; both of E18-S3's tests and E17-S4's 47 account tests among them.
3. **H3** (01:58:19 to 02:04:36): 10 mutants and the conflict fix's undo in a private copy at the top, nearest to a secret or to lost data first. Each was applied only where its anchor occurs once, its crate rebuilt, its named tests run, then put back; the base ran first (PASS, 17 of 17). The copy was clean after the batch (0 porcelain lines).

| Mutant | What it changes | Red | Result |
|---|---|---|---|
| M13 | SHR-01.8: a wrong password still gets the vault key (share.rs) | larsal-ffi `shr01_t17…`, larsal-sync `shr01_t17…` (`syn04_9…` stays green) | KILLED |
| M12 | SHR-01.8: the vault key is read before the password opened a blob copy | both T17 tests and `unlock::syn04_9_a_dropped_server_signs_v_out_and_the_kit_still_opens_it` (key reads 1 and 7 where 0 and 3) | KILLED |
| M33b | SHR-01.7, LD-340: `F_e` sent to the server behind the file's last block | `shr01_t16_ruling8_f705_t20…` (84 found) | KILLED |
| M31 | SHR-01.10 step 2: a wrap opened with the info the server sent | `shr01_10_step_2_the_right_key_under_other_info_is_refused` | KILLED |
| M16 | SHR-03.12 step 2: a version whose signature fails is taken | `shr03_t11…`, `checks::shr03_12_each_step_alone_refuses_and_moves_nothing` | KILLED |
| M28 | SYN-03.5 step 3: a taken version replaces this Mac's edits | `shr03_t10_t25_both_edits_survive_a_412` (left [412], right [412, 200]) | KILLED |
| M26 | SHR-01.2: a save keeps the vault's own KDF settings | `shr01_t19_t01_t02_cry05_t18_a_new_shared_vault`, `shr01_t02_a_merge_result_is_saved_at_the_floor` | KILLED |
| M14 | SHR-01.10 step 3: a wrap signed by one who may not manage opens | `shr01_t06_t07_t08_t23_a_wrap_opens_only_as_the_list_says` | KILLED |
| R4e | round 4 R3: the group dispatch above the browser check (vaults.rs) | `approval::tests::browser::shared::web04_11_syn04_13_r4_3_a_browser_makes_no_group_vault_and_the_mac_does` (201 where 403) | KILLED |
| R4a | round 4 R1: `user_version` back to 7 (store.rs) | larsal-server `syn02_2_t03…`, `syn02_2_an_older_schema_is_refused_and_folder_unchanged`, web03 `syn02_3_t17…` | KILLED |
| FX | m47's fx-e18s3-kitdue undone | larsal-sync's lib tests do not build (E0063 at unlock.rs:175:23) | BUILD RED |

4. **H4** (02:07:18 to 02:07:34): Checker 2's round 4 probe `c2r4_p1` (its c2r4.rs and one `mod` line, SHA-256 in proof/probes.sha256) and its round 3 wipe probes `c2s3_share_wipe` and `c2s3_share_wipe_system`, each ok, with the results in the table above. The copy was reset clean after it.
5. **Card anchors** (proof/anchors-top.txt). spec/, plan/, security/ and design/ do not change between dbedd1e5 and the top. Of the 50 places proposed-cards.md quotes, 43 occur exactly once at the top. Two occur more than once: "and the next run tries again;", C5's place and the end of B4's quote, occurs once in SHR-01, the card both name (line 93), and once more in SHR-02; "an X25519 key" sits under item 1d, marked landed. Five are not found, by design: four under items 1c and 1d ("landed in Main at 541f33b0: nothing left") and one is Checker 1's new words ("step 3 sends the same `create` again."), not an anchor. The two places Verify adds (L2's and L3's) occur once.

Power (pmset): 01:40, battery 85 %, discharging, powermode 2; 02:07, AC, charging, 69 %, powermode 0; 02:14, AC, 77 %; 02:27, AC attached, 80 %, powermode 0. H1 to H3 (01:49 to 02:04) ran between the first two readings, on battery for at least part of it and above 69 % throughout; H4 ran on AC. The times are debug builds with other agents' builds running (load about 3 to 6), so Verify draws no timing figure from them.

## Checker notes, judged

| Note | Judgment |
|---|---|
| C1 N1 (Nit/Info): a third silent place, four wrap rows in Main's every-route test web03/join.rs | Agreed. The change is test only and needed by the merged tree (L4); the LD row of the merge round names it. No row |
| C1 N2 (Nit): vaults.rs's module doc has one uneven short line | Agreed. Open Nit to E18-S4 with L1's change (L5) |
| C1 N3 (Nit): after A7, SYN-02.2's LD-870 sentence still lists only the E20 stories | Agreed. Card words in m47 (L3): card item F1 of the rows |
| C1 N4 (Nit): CANDIDATE-NOTES.md says "47 pin rows move" | Agreed: it is 47 pins in 44 rows (L5). Records words, no row |
| C1 I1 (Info) with C2R4-1 (Info): a member account's browser session can read and replace its family's shared vault | Agreed, and confirmed by Verify's run of `c2r4_p1` at the top. Open Low row to E18-S4 (L1), replacing the Builder's Info row; no server is hosted, so no user is exposed |
| C2R4-2 (Low): the web's served-code limit reaches the family's shared vaults through any one member's web unlock, and the words do not say so | Agreed. Words in m47 (L2): LD-872 and WEB-01.22 gain the sentence (the rows' LD-872 edit and card item F2); `MSG-WEB-SERVED-CODE`'s "what you open here" to W-21; the point to E18-S7's sharing words and LD-869's later larsal-web story |
| E4-S14b's note C12 (Low, in its own block): `share::open` (share.rs:219 to :239), the path of a shared run's merge, does not call `protect_all_passwords` | Agreed and confirmed by reading: the shared unlock flags every Password through `run_open`, the run's merge-and-save path does not, so only the in-file flag differs; every value stays inside the encrypted file. The row is E4-S14b's, to the next story that edits share.rs |

The Builder's rows of rounds 1 to 3 (proposed-findings.md) are judged in E18-S3-proposed-rows.md: each closed row's named test is at the top and ok in Verify's runs (H1, H2), and each open row names the story that takes it.

## The open and carried rows

| Row | Where it goes |
|---|---|
| C2R2-3 (High): a replayed consent lets a new Mac accept the server's group | Open, carried to E18-S4 by R3-3 (the consent signs the inviter's identity public key too, with the new known value of `shr02_t01`); AT-L15's run with E18-S8. No server is hosted (D8 to D11 are parked), so no user is exposed |
| L1: a browser session reads and replaces a group's vault | Open, Low, to E18-S4: 403 in `vaults::get` and `vaults::put` before any dispatch, with `c2r4_p1` turned round as its test; the later larsal-web group story (LD-869) takes the rule up again |
| `store::list` lists a group's vault to its maker, after it left too (C2-14) | Open, Low, to E18-S5 with SHR-04.5 (R2-24). Verify's `c2r4_p1` run shows the maker's browser session gets the same list (id, version, size); L1's 403 covers get and put, not the list |
| C2R3-2: AT-L22 while V is made ends `MSG-GROUP-FORK` | Open, Low, to E18-S8's AT-L22 run, with Checker 2's one-line fix |
| C1's round 3 N1: no test pins the order of R3-8's check in wraps.rs `delete_in` | Open, Nit, to the next story that edits crates/larsal-server/src/wraps.rs or groups/tests/shared.rs |
| C2R3-1: no Builder test pins that `begin` keeps nothing for a stopped account | Open, Nit, to E18-S4 with Checker 2's `c2r3_p4` |
| C2R2-8 (c2r2_n5): a local file saved at other KDF settings never goes up | Open, Nit, to E18-S7 |
| F-1339's larsal-server copy: E13-S8's `TABLES` lists 8 tables; the store has 13 at schema 8 | Open, to the next story that edits crates/larsal-server/tests/e13s8.rs (13 tables at the top: `store::tests::syn02_2_t03_pragmas_read_back_wal_and_full` reads them, ok in H1 and part 2) |
| C1 N2: vaults.rs's uneven doc line | Open, Nit, to E18-S4 with L1 (L5) |
| C2R4-2's words | `MSG-WEB-SERVED-CODE`'s "what you open here" to W-21; the point to E18-S7's sharing words (L2) |
| Carried work | `MSG-GROUP-KEY-CHANGED` and the `store::cas` SQL compare to E18-S4; the unlock sheet of a signed-out shared vault, the run's lock, the app's link calls and SHR-02 T25's pages to E18-S7; a lost groups file outside a run to E18-S4; an older account blob to the story that adds a password change; quick unlock after the shared unlock to E6-S3 |
| Critical or High | No Critical. One High open and carried: C2R2-3, to E18-S4 |

## Verify's own notes

- V-1 (Info, process). While reading Checker 2's evidence, Verify ran `git log` and `git status --porcelain` once in Checker 2's finished probe clone (/private/tmp/larsal-e18s3r4-c2-aZ8OQmWq/probe), outside its own root. `git status` may refresh that clone's index stat cache; no file content changed, and Verify ran no further git command outside its root. Checker 2's seal, read again afterwards, still has SHA-256 `75ec81dd…` and names no file under that clone's .git folder.
- V-2 (Info, process). The side lane wrote some log folders of Verify's runs as 0644 and 0755 (its umask); Verify set its whole root to owner-only before it sealed.
- V-3 (Info). `GET /v1/vaults` lists a family's vault V (id, version, size) to its maker's browser session (Verify's `c2r4_p1` run). It is the `store::list` row's (to E18-S5); Verify's words in the L1 row tell E18-S4's Builder that L1's 403 does not cover the list.
- V-4 (Info, merge). E4-S14b's pick changes session.rs after E18-S3's: the shared unlock now flags every Password protected, and the shared run's save does not (E4-S14b's C12 row, which holds it; no row of Verify's).
- V-5 (Info, rows). The fuzz LD row said "The guarded fuzz step has not run it yet"; at m47 part 3 runs it. Verify's rows mark that clause "(m47)".

## Limits of this signature

1. C2R2-3 (High) is open and carried to E18-S4 by R3-3: until it lands, a server that replays a consent can make a new Mac of an account take a group it did not agree to join. No server is hosted.
2. L1 is open, Low, to E18-S4: a member account's browser session can read its family's shared vault (bytes under `F_e`) and replace it with `If-Match` and the account's composite signature.
3. The card's last check, quick unlock after the shared unlock (LD-290 (1)), is carried to E6-S3, not proven here.
4. Verify did not rerun the run of record or the fuzz target. It read all three parts; for proto_share, part 3's 31 s and the Builder's saved runs stand, because the target, its corpus and every crate it reaches are byte for byte the approved ones.
5. Verify's own runs were debug builds, H1 to H3 partly on battery (85 % to 69 %, powermode 2) with other builds running; no timing figure is drawn from them.
6. V-1: one `git status` in Checker 2's finished root.
7. Card words are proposed with this signature and written by the lead; until then the cards lag the code where the words say.

## Evidence

Paths under Verify's root /private/tmp/larsal-m47v-e18s3-QL4Aw112 unless they start with builds/ (the lead's checkpoint folder, larsal-checkpoints/resume-2026-11-06/builds/). This page's, the rows file's and the report's hashes are in FINAL-SEAL.json, with the mutant outputs (proof/mut-out/).

| File | SHA-256 |
|---|---|
| proof/seals.txt | `93b11b0bfb4fc4278e6fd7a3cb1365ff511d1cf480044d9c4680c1e1773884fd` |
| proof/c1-json.txt | `e2bb9f0f7e8b80bb07b97c0c64ac65116df043c05e419e9b1044ef90792766b2` |
| proof/c2-json.txt | `4c1383578b99d4dd7bd9121d6511dc6e2b028df34f402a4a604a5f068e7585a1` |
| proof/pickcheck.txt | `3c848b61f9479cf5d06c8352e9e3ee2f3dcf04b090d0c7fe14260cf28c61a967` |
| proof/topcheck.txt | `4743b4c173927d84666b632a7edcb924ef5e5077872844825fee88a581c3cdb8` |
| proof/pins.txt | `92c58b8b11805a8f4f93bd1b5d2e5c4937455a69485a21fa2afdbc53716e597c` |
| proof/part1.txt | `7f46349fac10e1bd65f0d8b6d87e28305c77e11df39a7b16a9240fd495ca8147` |
| proof/part23.txt | `6955ddeac8bc7a9f0ad2bd907d9866cd4ecb4459b26e2671421ce41959f8c79a` |
| proof/runcheck.txt | `725f4c74f594ac40743f522ad6116845ad5d39c7b29d43e8778321c296deb41f` |
| proof/cbc-verify-runs.txt | `7545ba1279fcb73d8fba2f9f030ea0ed568258b4140db36b6c2cb030f5c2cba6` |
| proof/anchors-top.txt | `89c4e18eaae1fd62ccc0214c222249057274059947215e874a7e6d4d16e5f3c4` |
| proof/mutants.tsv | `64c81fa42575bd4f6a10ba78075fdb15a48c8007859a0ba4eabcf8a615a6e3d0` |
| proof/probes.sha256 | `102b75a32646368c6f0998596e8ecd03fb365d7d4356fd72edf3cbba712265db` |
| logs/h1.out | `7c329d6ea2b3100bf32c56a3b88f1bb14a718d280f97a708bd5f425c0303f8c1` |
| logs/h2.out | `65ea88c1b1e88d3ae6777970e5b3a758017ad356344304b309bab4771cd043c6` |
| logs/h3a.out | `334e302cd14ae5085d06d865bb7b5301d55f1822b72f5021ab36009ff7a78c84` |
| logs/h3b.out | `0dab2ca91f36b8fa169ba9c9b3c2b4fe2ac21d9585ca67b6bf5fff6f1f386862` |
| logs/h4.out | `ac6ad3e5db54bb9e6d98e207f55bb635791c088178d59e7e6e3f277afb68ac5d` |
| logs/h1/names.json | `e8de22cf0998ba6ddd24bd6ea740e27d75ec63be2ba0fdbdd146f76e4f74a78b` |
| logs/h2/names.json | `869bc49f11947b145328989a66e33ec875c15b61edce3329d0791721722cd1e1` |
| profiles/compile.sb | `18b3e79f30c49c65e1b0953fe94ba5b68a9b6db581dcdb2182ef57ce8c83f2a9` |
| profiles/run-key.sb | `767a791f15fa66b5f57e734e79d661b97730fe6b523ef2ab2088bc86fe5b4ae5` |
| s/pickcheck.py | `1a9f299933dae4aa48b645a4aa4f6dc4c47f9e90219d021a7638f60281138b7c` |
| s/topcheck.py | `e87c845df6ac8b1fcda790b534b2c0866f98c1bbf50954c38b394de72afcb8ac` |
| s/pins.py | `ff87d9f073f488168822ae5b37d547b93318dbffa48d4c09df1d72cd0a219a80` |
| s/part.py | `07d0c894906786c12250cac54c490103f10515ac795d77d8b51879638dc64787` |
| s/run3.py | `953964c682fa52da18e668b6121f8b29266091f2ff62b1c74044c15b5b7a5e00` |
| s/cbc.py | `70ff395166509a527b03a24db939f86e704dad9077518760a76726ea6116d5b1` |
| s/mut.py | `6d31acbd484057552e49fbf8a9474b0f60a4d2764f0e4c5cc97e66ef5c15108f` |
| s/tr.py | `6aaf76af4b794feb6eb140bc285cc16e4fc0bb2a56b91775f579efe9928d76b9` |
| s/anchors.py | `80bf8759354c3c8654f9a95697c959fa2f5b2c8163e5f3200359f364e8f9f4c7` |
| s/rows.py | `c19fa099b0458f514ea7c629da4f3c8aa11599d0081e64be014441e267128243` |
| s/board.md | `a7af7e45029dfc703742e6e696bc4ce29dc646204346ec06b3867d0d1a33a8fc` |
| builds/e18s3/r4/fix.patch | `da262fd12bc11ad260a76d3e1990ea9e142677f8932dd6ec5ba1345a5653be94` |
| builds/e18s3/r4/e18s3-r4.bundle | `5e2c5eb80fbcad659872e070ccb4ba48ac0424890b39ca4619243e64586de172` |
| builds/e18s3/r4/source-seal.json | `83f4b466e588ed9e7ab03a95770ce9981441e7f8b5673409c4de6b8af743b5f9` |
| builds/e18s3/r4/c1-FINAL-SEAL.json | `e291f9da590721d9a588f2237633097e4a38769f4d0d57ecf210eaa171eb8613` |
| builds/e18s3/r4/c2-FINAL-SEAL.json | `75ec81ddc716814857ce79b33216704423e7b565a0b3794f326743f5494de896` |
| builds/e18s3/r4/results-r1218/c1.json | `7bb404afdc389c608adcd01eabb57b1b54da02ade027f5319b0a9a371e888ab4` |
| builds/e18s3/r4/results-r1218/c2.json | `cca396c911284d76209cb95d32753d61e35ff495fc2ec57dcda27494db5c62ca` |
| builds/e18s3/r4/proposed-LD.md | `7663fc195d1894c55ca31c0ea56cc6ce970dcdc4c526e22cc48251bb3d908bae` |
| builds/e18s3/r4/proposed-cards.md | `c3a22443664424c85debe07d00cd28cb714f235c927cb93c334686953485036e` |
| builds/e18s3/r4/proposed-findings.md | `1ac1defe869978699dbd0da1a43a9bb3d21bb97573f2267ee70cd3b77f731c74` |
| builds/e18s3/r4/proof/names-r4.txt | `51242f573d2dafd724d2e618c9d61cbde01b265ac98bfbc1a3eea937660a40f0` |
| builds/e18s3/r4/c2/probes/c2r4.rs | `f6e01aa195f288b12225a3b0428cc231bfe6c48db65ca32324b9fdae57088092` |
| builds/e18s3/r4-landing-rulings.md | `e023edf1e7327a26f8cbe1952e87f6e895e914dace07b0a366852effbb5ab035` |
| builds/records-m47/lead-rows.md | `cdb0c726f5be662a1bddb983d575df790353870bc9899eb9a85257de6795c9f1` |
| builds/records-m47/candidate-m47.bundle | `e90981a9b972a253982a688ee3a8b51f641b65fdcdd3978814eac24e689f7dc2` |
| builds/records-m47/fx-e18s3-kitdue.patch | `1c4e51693cd809fd48c1cee896e09be79de13bc6252a731bbed32685dae6d06b` |
| builds/records-m47/chain.log | `55aca7fa3351441141541535d23f4b47e11452998b8e079781778f3bc311cef4` |
| builds/m47-verify/note.txt | `8d83933ba646932cdda9b4a7033a0c8c5030bbdacb4bab2a270f564ba75e6e9f` |
| builds/m47-verify/run-facts.txt | `ca8053a9eb32e70a81c770e413b5471b1e78807476fd5a32a1f17a9ed6efead2` |
| builds/m47-run/part1/summary.json | `87b518801dae9530d693d16e52d35408d2954d60cd5452a4dcc318af28fc641c` |
| builds/m47-run/part1/run.json | `83edb97d5c1c48f1a4b49c244b9b1208b0157fd9f7a5f17fffc7f1f5e91e30d1` |
| builds/m47-run/part2/summary.json | `92eb09268c3e32be90cf27bb074bf881febcf38092625d4cf67257469b5d63c8` |
| builds/m47-run/part2/run.json | `2dedefc3b5237e04b5fe23ca8c481be9c829c5402fb04b67f6145ac69c56a578` |
| builds/m47-run/part2/test-names.json | `e0d369c327ade462d245c90ea1360f04aaad1c83b63039a66412a96c14510c30` |
| builds/m47-run/part3/summary.json | `3180a527a6977da6fb8c2668c587add2d959d2f91a9a3953a3729f0626ebe6f6` |
| builds/m47-run/part3/run.json | `196872a7cbf820593af0ae86173fba9dbc1bac0a34df8452439badad92070e34` |
| builds/m47-run/part3/test-names.json | `7128c1915a82e649655e8fc7f4a0762ffafc20819d76277e824ab5266b2402c3` |

## Report end

- Story: E18-S3.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E18-S3-family-groups-and-shared-vaults.md`.
- Proof: this page; commit `a112835defa7082e360aa365ab3dd9f30fdeb39b`; part 1 /private/tmp/larsal-gc-a112835-n2kH Overall PASS, static 19 of 19, 972.5 s; part 2 /private/tmp/larsal-gc-a112835-tPVW Overall PASS, Rust 7,045 passed and 0 failed in 213 of 213 programs, 1,993.8 s; part 3 /private/tmp/larsal-gc-a112835-jBFx Overall PASS, Swift 707 of 707, APP-09 19, docs 26, fuzz 47 routes with proto_share, 1,458.6 s; 0 names lost and 0 newly ignored in each; the story's 146 new tests ok in part 2; Verify's H1 (655 passed, 0 failed) and H2 (268 passed, 0 failed); 10 mutants KILLED and the conflict fix's undo red; Checker 2's probe and wipe probes ok at the top.
- Open: C2R2-3 (High) and L1 (Low) to E18-S4, and the rows above; nothing Critical.
- Next step: the lead puts this page at `security/parity/E18-S3-family-groups-and-shared-vaults.md` and, in m47's records commit, sets E18-S3's status line, writes the card words (A1 to F2), adds the LD rows (with the LD-872 edit) and the findings rows of E18-S3-proposed-rows.md, and runs the name guard.
