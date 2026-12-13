# E18-S2 The signed member list: Verify sign-off

Story: E18-S2 (plan/epics.md, its card and Checks line), with the lead's rulings (1) to (9) of run 1, the rulings of round 2 (builds/e18s2/r2-rulings.md: R2-1 to R2-6) and the lead's m42 rows 11 to 15 (builds/records-m42/lead-rows.md; row 15 is the D row, D-SHR02-3 (a), decided 2026-12-13 10:34 +0100). Cards: SHR-02 (SHR-02.1 to SHR-02.16, T01 to T30), SHR-03.3 and SHR-03.4, SYN-02.2 and SYN-02.3, CRY-05.9 at the member list's entries.
Date: 2026-12-13.
Role: Verify. It proved from a private clone that the E18-S2 pick on candidate-m42 is the round 2 patch both Checkers approved and that the tables commit adds and moves only what the picks and the lead's fixes need, read the lead's two-part run of record of the candidate's top, checked the story's 80 tests by name in it, read the code against the card's checks and the sensitive rules (rule 3, rule 4, LD-340), ran both Checkers' evidence tests and 8 mutants of its own in a private copy, judged every Checker note and open row, and wrote the card, LD and findings rows (E18-S2-proposed-rows.md).

**Result: SIGNED WITH LIMITS.** The pick on Main is exactly the round 2 patch both Checkers approved, and the tables commit adds and moves only what is needed. The two-part run of record of 5252718e passes with 0 names lost and 0 newly ignored, and every one of the story's 80 tests is in it with the builder's status (78 ok, 2 ignored by design). One `State::accept` in larsal-proto decides every entry for the server and for every Mac; a refused reply changes no state and no pin; `Server::append` asks the status gate on every try; pins hold whole keys and compare in constant time; the server's member index is written from the replayed state in the entry's own IMMEDIATE transaction, and the reads use only the index, the head and the rows they return. The server keeps ids, numbers, hashes, public keys and signed records only (240 needles, 0 found). Both Checkers' evidence tests pass in Verify's copy, and each of Verify's 8 mutants went red in its named test. The limits: six rules are pinned only by the Checkers' evidence tests until E18-S3 adopts them, the groups file's 4 MiB bound is checked on load only (F-C2-2, latent), and Verify's own runs were on battery. Nothing Critical or High is open.

The member list holds no secret: entries carry account ids, roles, times, key checks and public keys (a 1,984-byte composite identity key, a 1,216-byte X-Wing receiving key, 3,373-byte composite signatures). Every signature, hash, key compare and random byte goes through larsal-crypto's existing API (`pq::composite_verify` at steps 4 and 5, `hash::sha256`, `secret::ct_eq`, `account::pins_match` and `check_kem_binding`, `random::fill`); the pick touches no path of larsal-crypto (only larsal-proto, larsal-server, larsal-sync and fuzz/), and no story file imports another crypto crate. The only secret the story touches is the account's own signing key, held in larsal-sync's `AccountKeys` and used by `group::sign`; it is never written to the groups file, a request or a log (ruling (8)'s search and T19's).

## The whole difference

| Item | Result |
|---|---|
| Base | Main 5f470406d8a5b36cc68722c915108d3d7ef11c8d (after m41). The reviews ran on d0baf3b4fb63eafb087a11add59e35a4298b15fb |
| Commits | candidate-m42 on Main: the E20-S3 pick `3f9273a80bb55cac3a8be8a27a76da254d9b85cb`; the E18-S2 pick `91d27f9a31bbce26b6b497e700357bfbff574023` (tree 15dd0006); the lead's fixes `7e67cffe103f9a294852c28251f04cd2a88cbffc` (custody words, 1 path), `6eef430a11d466b4a19282f76cd1922fadeddda2` (private names, 314 paths) and `f10d6efce5cd89b81e208b1ddfde1afad5b388f7` (card seams, 2 paths); the tables `5252718e0d74875966db77f5b63f9330f9db8e3c` (tree d65f7820250e97468cd57e4a0773a9971bde71ef). Each one's parent is the one before. Author and committer of all six: Joseph Demirian <hello@JosephDemirian.com>; no trailer (`git interpret-trailers --parse` empty), and no agent or tool named in any message |
| The reviewed patch | Round 2 fix.patch, SHA-256 `efddc3aa37b34f6ace5737456d53bd12afb1157b0bd732298df85a2a5f41dba4` (builder head dced9f32 on d0baf3b4, 36 paths). Checker 1 and Sensitive Checker 2 of round 2 both APPROVE_EXACT_CANDIDATE; their seals name dced9f32 and tree cb44eae8, and their checkpoint copies equal the /private/tmp originals byte for byte |
| Patch on its base | `git apply` of fix.patch on d0baf3b4 in a private worktree gives tree `cb44eae8e72e87a6c8d0ef5e4bc7916ea136003a`, the approved tree; `git diff d0baf3b4 dced9f32` has the patch's SHA-256 |
| The pick is the patch | The pick changes exactly the patch's 36 paths (+7229 −22). The 35 paths Main did not change after d0baf3b4 carry the approved blob. The one path Main also changed, fuzz/Cargo.toml (E7-S5's blocks), is Main's file plus exactly the approved 16 change lines, added at its end: blob 63575e8a, 43 `[[bin]]` blocks with 43 distinct names. No path is shared with the E20-S3 pick (22 paths) or with the lead's three fixes, and no E18-S2 path changed after the pick. The pick's only manifest is fuzz/Cargo.toml: no crate manifest, no Cargo.lock |
| Tables | 5252718e changes only scripts/guarded/tables/ (pins.json, programs.json, routes.json; +71 −38). pins.json: 22 pins moved, each by a commit that changed its path (10 by the E20-S3 pick, 11 by the E18-S2 pick: `needs:xctest-loopback-in` on crates/larsal-server, `needs:xctest-loopback-out` and 7 programs on crates/larsal-sync, `own_agent` on crates/larsal-proto and crates/larsal-server; 1 by the custody-words fix); no row added or removed; byte checks equal. programs.json: E20-S3's three larsal-web rows, each `{"classes": [], "profile": "harness-runtime-base.sb"}`; nothing for E18-S2, whose programs existed. routes.json: `proto_members` and `proto_group_routes` in fuzz_routes (SHA-256 equal to their target files) and fuzz_bins (their blocks are in fuzz/Cargo.toml), 41 to 43 each; `check_sh_sha256` and `unsafe_count` follow scripts/check.sh at the top. needs.json and native-expected.txt unchanged (633 19). No grant is added or widened |

## The run of record: 5252718e, two parts

| Item | Part A `--only static,rust` | Part B `--only native,docs,fuzz` |
|---|---|---|
| Root | /private/tmp/larsal-gc-5252718-nISZ | /private/tmp/larsal-gc-5252718-OIKV (`--part-of` part A's root) |
| Overall | **PASS**, 0 failures | **PASS**, 0 failures |
| Commit and tree | 5252718e, tree d65f7820 | the same |
| Tool | 23 tool files; their SHA-256 equal in both parts and equal to scripts/guarded at 5252718e; custody 0 changed (19 executables); tool drift none; 69 grants read, 0 withheld | the same |
| Time and power | 2880.9 s, hold wait 0.0 s; 11:43:43 to about 12:31:44 +0100 by its log. Its gate waited for AC while the battery fell to 18 % and started on AC at 11:28:42 (builds/records-m42/partA-wait.txt) | 1360.8 s, hold wait 90 s; 12:35:22 to 12:59:29 by its log; started on battery at 77 % (STATE.md 2026-12-13 12:32:47) |
| Steps | static 1043.2 s: 19 of 19 steps; names PASS (12,712 files); unsafe count 789 in 22 crates; advisories, bans, licenses and sources ok. rust 1830.5 s: 6416 passed, 0 failed, 174 ignored, 207 of 207 programs (workspace 5034 in 180, sync 955 in 18, net 94 in 2, release 288 in 6, release-browser 45 in 1); the 3 ignored tests run alone passed | native 795.5 s: Swift 633 tests in 101 suites, 633 passed, 0 failed; APP-09 19 passed; attempts G1 5.7 s, A1 250.7 s, B1 404.1 s. docs 209.0 s: 26 passed. fuzz 439.7 s: 43 routes, all exit 0, fewest runs 1,194; `proto_group_routes` 760,799 runs and `proto_members` 254,728 runs, 31 s each, no artifact |
| Baseline | test-names-706d0c1.json (m41's run of record): 6494 compared, 0 lost, 0 newly ignored, 96 new; waivers-m42.json 0 rows | 678 compared, 0 lost, 0 newly ignored |
| Crash reports | the on-purpose `guard_child` and `prompt_child` reports of larsal_platform, and node's, which are not the build's; no other own report | none |

## The story's tests by name

| Check | Result |
|---|---|
| Tests the pick adds | 80, each in part A with the builder's status: 78 ok and 2 ignored by design (`shr02_t01_make_the_record`, the record maker; `shr02_t19_child`, T19's child hook); all in the workspace lane |
| By crate, in part A | larsal-proto 68 (67 ok, 1 ignored), larsal-server 145 ok, larsal-sync 174 (172 ok, 2 ignored); against m41's baseline 0 lost. Programs: larsal_proto 67 ok; larsal_server 61, larsal-server 1, e13s8 8, syn01 30, syn04 16, syn06 29; larsal_sync 165 ok and 2 ignored, account_wipe, approval_wipe, c2_sync_ours, c2_sync_relay (2), c2_wipe_zeroing, drop_wipe; each exit 0, none timed out |
| Card rows | T01 to T10, T14, T16, T17, T19 to T24, T26, T27 and T30 each map to an ok test (the builder's list in built.json; SHR-02.4, .6, .7, .8, .9, .10, .11, .13, .14, .15, .16 and ruling (8) too). Carried: T12, T13, T15, T25, T29 and T09's wrap part to E18-S3; T11 to E18-S4; T28 and T16's team part to E18-S6; T14's members page to E18-S8 |
| Fuzz (T18) | both targets in part B (above); the builder ran 601 s per target, Checker 1 300 s and Checker 2 600 s, each with no crash and no artifact |

## The order of checks

Read at 5252718e (proof/s9_reading.txt), and each one pinned by a named test or mutant:

- **One `State::accept` (T17, rulings (1) and (2)).** larsal-proto `members.rs:667` is the one accept. Its callers: the server's replay (`groups.rs:105`, `stored`) and its check of a new entry (`groups.rs:117`, `check`); the Mac's reply check (`group.rs:283`), its own create (`group.rs:456`) and its own append (`group.rs:594`). Each passes `&Family`; steps 6 and 7 sit behind the `Policy` trait (`members.rs:899`), whose `Family` refuses any team list at step 6 (`members.rs:913`). T17 runs 16 cases of 1 to 50 entries through both sides.
- **A refusal changes no state.** `check_reply` (`group.rs:245`) takes the held state and pins by shared reference and works on clones; only a passed reply replaces them (`update`, `group.rs:491`). The order is rollback, then fork, then the head checks, then each entry (T27).
- **The status gate on every try.** In `Server::append` (`group.rs:578` to `:627`) the gate `group.may(…)` (`:589`) sits inside `for _ in 0..3` (`:584`), before each sign and send; a 201 is taken only when the reply's seq and its `ETag` are the entry's (`:606`). Verify's CM4 and CM4h (below).
- **Pins.** `Pins::check` (`group.rs:93` to `:118`) pins each member not yet pinned with its whole identity and receiving keys, compares the same account with `pins_match` and every other account's identity key with a `ct_eq` fold that never stops early. Verify's CM3.
- **The member index.** `index_row` (`groups.rs:152` to `:162`) reads the replayed state (the latest removal, `.rev()` at `:159`); `index` (`:168`) writes it inside `insert`'s IMMEDIATE transaction with the entry and the head (`append_tx`, `:461`; `create_tx`, `:241`). Tests `e18_s2_r2_5_the_index_is_written_in_the_appends_transaction` (a refused index row leaves no entry and no head move) and Checker 2's random runs. Verify's CM19 and C2M2.
- **The reads.** `listed` (`groups.rs:294` to `:324`) reads the caller's index rows and their groups rows only; `read` (`:350`) reads the caller's index row, the head (or the removal entry's hash) and at most 30 rows. Test `e18_s2_r2_5_a_read_of_entries_reads_only_the_rows_it_returns` counts the rows; Verify's CM14.
- **The server's answers, in order.** `append` answers 428 or 400 before the lookup; `append_in` (`:478` to `:512`) replays (`stored`, `:485`), answers a non-member 404 and a former member 403, and only then compares `If-Match` (412) and checks the entry. The replay before the answer is F-C2-1's cost (the F-5 row).

## Key handling (rule 3, rule 4, LD-340)

- **Imports.** The four story files import crypto only from larsal-crypto (`account::{check_kem_binding, pins_match, AccountKeys}`, `hash::sha256`, `pq`, `random`, `secret::ct_eq`, `sign::field_list`, `base64`); a search of the three crates' sources for any other crypto crate's name finds none.
- **The group id.** `Server::create_group` (`group.rs:434`) fills the 16-byte id with `larsal_crypto::random::fill` (`:441`) and nothing else writes it. CM8 (ids from a counter) survives every test by design (R2-4): the reading is the proof, with `e18_s2_r2_4_sixty_four_group_ids_distinct_and_non_zero`.
- **No team rule in larsal-server.** Its only policy is `Family` (`groups.rs:105`, `:117`); "team" appears there only in comments (`:15` to `:17`, `:218`), and a team `create` gets 403 with nothing kept (`shr02_8_a_team_create_is_refused_and_kept_nowhere`).
- **Zero knowledge.** `shr02_ruling8_no_key_in_any_stored_byte_after_a_family_run` (240 needles over 70 places, 1,273,031 bytes: 0 found), `shr02_ruling8_group_rows_hold_no_name_or_email` (the exact columns of `groups`, `member_entries` and `group_members`) and T19's kill test (180 needles, 0 found) are ok in part A, and again in Verify's copy; the E13-S8 programs are ok in part A (the 8-table list: a findings row).
- **Manifests.** No manifest changes but fuzz/Cargo.toml's two `[[bin]]` blocks; no new crate, no larsal-ffi or Swift change (ruling (9)).

## Verify's own runs

All in a private copy of the clone (R/mut/w at 5252718e, tree d65f7820), built under compile.sb and run under run-key.sb with the root paths changed only (SHA-256 of the copies: compile.sb `ba15a48a…`, run-key.sb `8ffd204c…`), cargo offline, `--locked`, 3 jobs, CARGO_HOME empty at the start. Each heavy step first waited on the BUSY-native and HOLD-native-quiet marks (none was held) and checked power.

1. **The Checkers' evidence tests.** Checker 1's c1r2-server.rs and c1r2-sync.rs and Checker 2's c2-server-tests.rs and c2-sync-tests.rs, byte for byte as in their proof folders (SHA-256 equal), added through Checker 2's c2-test-hooks.diff and one `mod c1r2;` line in each tests.rs. Build of larsal-server's and larsal-sync's lib tests: 79 s (13:17:09 to 13:18:28 +0100). Run: larsal-server 68 passed; larsal-sync 179 passed, 2 ignored (13:18:48 to 13:19:35, battery 47 %, powermode 2).
2. **8 mutants**, each applied only when its anchor occurs once, its crate rebuilt (proof/mut/rebuilt.txt), the crate's whole lib test program run, then restored:

| Mutant | What it changes | Named test(s) red | Program result |
|---|---|---|---|
| CM4 | the gate dropped in `Server::append` (`if false && !group.may(…)`) | `e18_s2_r2_2_append_keeps_to_the_gate_when_blocked_and_after_a_fork`, `c1_t04_a_changed_prev` (and 5 Checker tests) | 172 passed, 7 failed |
| CM4h (= C2M1) | the gate asked on the first try only (`try_no == 0`) | `c1r2_gate_asked_again_after_a_412`, `c2_r2_2_a_412_then_a_refused_reply_ends_the_append`, only these | 177 passed, 2 failed |
| CM3 | nothing pinned (`false && !self.0.contains_key(id)`) | `c1_pin_under_another_account_and_pins_taken`, only | 178 passed, 1 failed |
| C2M6 | a head at the last entry's seq passes with another hash | `c2_shr02_9_a_head_at_the_last_entry_with_another_hash_is_a_bad_list`, only | 178 passed, 1 failed |
| C2M9 | a 201 taken without its `ETag` | `c2_shr02_8_a_201_without_its_etag_is_not_taken`, only | 178 passed, 1 failed |
| C2M2 | the `If-Match` compare moved before the membership check in `append_in` | `c2_r2_5_random_runs_keep_the_index_equal_to_the_replay`, only | 67 passed, 1 failed |
| CM19 (= C2M31) | `.rev()` dropped in `index_row` (the oldest removal) | `c1r2_the_index_equals_the_replayed_state_on_mixed_lists`, `c2_shr02_15_an_account_taken_out_twice_reads_up_to_its_latest_removal`, only | 66 passed, 2 failed |
| CM14 | `listed` replays each listed group (`stored` per row) | `c1r2_a_read_neither_replays_nor_verifies`, only | 67 passed, 1 failed |

All 8 KILLED (13:21:47 to 13:26:25, battery 46 % to 43 %, powermode 2). Six of them are red only in a Checker's test: those rules are the F-1, F-2, F-3, F-5, T-C2-3 and T-C2-4 rows. After the batch the copy held only the evidence (the two `mod` lines and the four Checker files). The times are debug builds on battery with other agents' builds running (load about 5 to 7), so Verify draws no timing figure from them.

3. **Card anchors.** proof/anchors.txt: each of the 61 anchors of E18-S2-proposed-rows.md occurs exactly once at 5252718e and still once at its turn; all apply in order.

## Checker notes, judged

| Note | Judgment |
|---|---|
| Checker 1 F-1 with Sensitive Checker 2 T-C2-1 (Low): the gate's second ask after a 412 is pinned by no candidate test | Agreed; Verify's CM4h is red only in the Checkers' two tests. Open to E18-S3 (row F-1) |
| Checker 1 F-2 (Low): no test shows the group list does no replay | Agreed; CM14 red only in `c1r2_a_read_neither_replays_nor_verifies`. Open to E18-S3 |
| Checker 1 F-3 with T-C2-5 (Low): the latest removal for an account taken out twice | Agreed; CM19 red only in the Checkers' tests. Open to E18-S3 |
| Checker 1 F-4 (nit): R2-6 (a)'s test covers a file that does not parse, not one that does not open | Agreed; Checker 1's test passes in Verify's copy. Open to E18-S3, Info |
| Checker 1 F-5 (nit) with F-C2-1 and T-C2-2 (Low): a refused append replays first | Agreed: a cost, about 7 ms per refused append on 40 entries, bounded by SYN-01.12 and D-SHR02-3; nothing leaks, since the answers keep SHR-02.8's order (404 or 403 before 412). C2M2 is red only in Checker 2's random runs. Open to E18-S3, Low |
| Sensitive Checker 2 F-C2-2 (Low, latent): the 4 MiB bound is checked on load only | Agreed; its test passes at 5252718e, so the gap is there. It fails closed and no product code calls the groups file before E18-S3. Open to E18-S3, with the size words |
| T-C2-3, T-C2-4 (Low): SHR-02.9 item 3 and the 201's `ETag` pinned by no candidate test | Agreed; C2M6 and C2M9 red only in Checker 2's tests. Open to E18-S3 |
| Checker 1 F-6 (nit) with Checker 2's NOTES 1a: "never from a table of its own" | Agreed; closed by SHR-02.7's words at this landing (card edit 12) |
| N-C2-1 (nit) with NOTES section 3: a group listed twice is taken twice; up to about 13,000 ids | Agreed; open to E18-S3 with SHR-02.8's words and D-SHR02-3's bound on unknown groups a run |
| N-C2-2 (nit): `group::sign` and `group::draft` are `pub` | Agreed; nothing outside larsal-sync calls them and no public call uploads what they make. Open to the first larsal-ffi story (E18-S3) |
| Checker 1 NOTES 1 to 7; Checker 2 NOTES 1a to 1e, section 2, section 4's C2M2 | Adopted as card edits (E18-S2-proposed-rows.md) |
| Checker 1 NOTES 3's D-SHR02-2 note; NOTES 8 and 9; Checker 2 NOTES 1f, 1g, section 3's fork and new-Mac words | Not adopted as words now: SHR-02.16 already amends D-SHR02-2's sizes; NOTES 8 asks no change; 9, 1f and 1g go with the F-5 and F-C2-2 rows to E18-S3; the security notes already hold the fork and first-list words |

## The open and carried rows

| Row | Where it goes |
|---|---|
| The E13-S8 proofs list 8 tables; the store has 11 | Open, Low. Both copies hold the list (crates/larsal-server/tests/e13s8.rs:64, crates/larsal-ffi/src/e13s8/proof.rs:42), and both value searches read every table in `sqlite_master`, so only the per-table report misses the three new tables. The larsal-server copy to E18-S3, the larsal-ffi copy to the next story that edits it (ruling (9) barred larsal-ffi here) |
| T17 compares the entry and the step's status class, not the step number | Open, Low, to E18-S3: a step in the server's replies, or T17's words with the test's comment |
| CM8 survives | Closed as a stated fact (R2-4): the call site is the proof |
| The tmp cleaner's damage of 2026-12-11 22:01 | Closed, Info: repaired 2026-12-12 11:25 (git fsck silent, write-tree equal to cb44eae8); every counted result was made on an intact tree |
| The builder's fuzz runs ended at 37 % battery | Info, in the host row: a fuzz count is not a timing figure, and part B's runs and Checker 2's 600 s runs on AC are clean |
| Carried work | T12, T13, T15 (with D-SHR02-3's two refusals), T25, T29, SHR-01.17, SHR-01 T23 and T09's wrap part, and the Checkers' carries (the vault upload asks `Group::may`; a group's first-vault id can be taken by a personal vault's PUT first; never read an unreadable groups file as empty) to E18-S3; T11, a group's end and `Updated::Former` to E18-S4; T28, T16's team part and the team policy to E18-S6; LD-674 (a) to E18-S3 and E18-S6 |
| Critical or High | None open |

## Verify's own notes

- V-1 (Info, records). Power: part A's gate waited for AC and started on it at 11:28:42; part B started on battery at 77 %; Verify's own build, runs and mutants ran on battery from 47 % to 43 % (13:17 to 13:26 +0100), above the owner's 40 %; only light steps followed (reading, the anchors script, the name guard, the seal), and they ran below 40 % (proof/power-end.txt records the end). Proposed as row 9's power words.
- V-2 (Nit, rows). The builder's ruling (9) row said native-expected.txt "stays 562 19"; at m42 it is 633 19, unchanged by the story. Corrected in the LD row.
- V-3 (Info). `POST /v1/groups` does not compare the session's account with the create's signer (crates/larsal-server/src/http.rs:359 passes no account to `groups::create`). The composite signature (step 4) and SHR-02.7's stored-key check bind the create to its signer's own keys, so a session can only relay a create that its signer made. No row.
- V-4 (Nit, code words). T17's doc comment (crates/larsal-sync/src/group/tests.rs:1443) says "the same entry and step"; the test compares the entry and the status class. Folded into the T17 row.
- V-5 (Nit, card words). SYN-02.3 named a "created" column in `groups`; the code's table has `id`, `kind`, `vault` (unique), `head_seq` and `head_hash` (asserted by `shr02_ruling8_group_rows_hold_no_name_or_email`). Card edit 56 says what the code has.
- V-6 (Info, merge order; Checker 1's NOTES 6). `user_version` 4 is now E18-S2's; by LD-870 the next story that changes the server's store (E17-S3, E20-S5, E20-S7 or E20-S9) takes 5.
- V-7 (Nit, rows). The lead's row 14 (c) names only larsal-ffi's E13-S8 copy; the findings row names both and sends larsal-server's to E18-S3.

## Limits of this signature

1. Six rules are pinned only by the Checkers' evidence tests, which are not in the candidate: the gate's second ask after a 412, a group list without replay, the latest removal row, 404 before 412 for a non-member, the head hash at the last entry and the `ETag` on a 201. The code keeps each rule at 5252718e (Verify's copy and mutants); E18-S3 adopts the tests (findings rows).
2. F-C2-2: the groups file can grow past its 4 MiB load limit, after which that Mac's saves fail closed; no product code calls it before E18-S3.
3. Verify's runs were debug builds on battery (47 % to 43 %, powermode 2) with other builds running; no timing figure is drawn from them. The cost figures in the records are the builder's of record (AC, 2026-12-13 00:46 to 00:47 +0100).
4. Verify did not rerun the run of record or the fuzz targets (the brief); it read both parts, and the fuzz results are part B's and the reviews'.
5. Card words are proposed with this signature and written by the lead; until then the cards lag the code where the words say.
6. D-SHR02-3's limits (256 entries, 4 groups) are words only at this landing; no number is in code before E18-S3.

## Evidence

Paths under Verify's root /private/tmp/larsal-m42v-e18s2-ygJR06B2 unless they start with builds/ (the lead's checkpoint folder). The proposed rows file's hash is in FINAL-SEAL.json, with this page's.

| File | SHA-256 |
|---|---|
| proof/s1_seals.txt | `172b5bb14811b8b79ba70c11adcac0c46a55f0f2bfdbf10e1e37d29ff10f6ef4` |
| proof/s2_seal_paths.txt | `30a9a8c1f37197b19295b92c4422b89bd5a613270d082e9f3ca0e50fbbcf359c` |
| proof/s3_pick.txt | `cfbb80dce4ac6aa37b31b66b5739313e24dee762da28480b81383ada46cf5e46` |
| proof/s4_tables.txt | `4bd812c6f52ea4d5b0cdca3da2397d890da1b9511dacd8d9939519f02b918393` |
| proof/s4_tables_diff.txt | `6813f1f286c47c3400d24c8d9318f3c4883684c628fbb5566173f872d2ab3155` |
| proof/s4_pins_diff.txt | `0a0dc495cd9c822b8a8a1617c10ee64a80ba3063f4177e72f94862a6b2d68289` |
| proof/s5_fixes.txt | `316652771793769798d9e907ec1175b5510c18347b852a937e039f3cc1355bbc` |
| proof/s6_tests.txt | `f81f0ef1f51930160ef228286b815a474fbe91b537fb498cece1cb8990734e9d` |
| proof/s7_run.txt | `dc1992efd6719ba6a68ac683e11dd5359d07784c921b375eb43b36e8da35ec02` |
| proof/s8_checker_tests_setup.txt | `b259033aa93c35f1afd827b27a3861e945e26865161c670b12616f87bdfe0928` |
| proof/s9_reading.txt | `63b324554e6d2484388e1850dfe2ede15bb75a68ba009487da001f3431b89619` |
| proof/anchors.txt | `e66294ebb5068175918616821c1a8efb72f3c5fdb9b70418aecc4aafdd672c43` |
| proof/mut/results.tsv | `44429f04ac2b425d95055644e1cf8fb004ca67c3cf3f4837f3c518cfbb225d18` |
| proof/mut/mutants.log | `d927d8b02530e91536a30b9681519bdc0666cad423e971fbbcd7adda2f300f14` |
| proof/mut/rebuilt.txt | `984715c7ea56b10b668222cd343d1e3907789c294e11431ee63795534a7743f3` |
| proof/mut/base-run.log | `d7b54efd909b316b740cb422f2a1689a79741aee4755f75154dc707eb4f1e161` |
| proof/mut/base-server.out | `3d050001e8bcdfca675dc7ed5a57b3c5c0c0258eb6de45bd7c1ed2bc0dc80416` |
| proof/mut/base-sync.out | `1236d25d94c01730e913e087a0bb7d5d580ee4448e3f723b5dba045caa0fe695` |
| proof/mut/build.log | `4f9bb6f90550b67e000794ebbd5387ed1b6958ada8497db90dfcbe1ae7926468` |
| scripts/mutate.py | `822d532f3dc6c7dffc90536cc7e853114f037e7c1c67840bf10680ad5460d945` |
| scripts/mutants.sh | `d512a02cb201ab0d430b272597d1e8d2b8cdd864a9304dc673cd94af96cc899a` |
| scripts/anchors.py | `8f5366df58a43fb2925b8d0ce93c2c9f431e90cbdaef64d35223b2130be3f73a` |
| builds/e18s2/r2/fix.patch | `efddc3aa37b34f6ace5737456d53bd12afb1157b0bd732298df85a2a5f41dba4` |
| builds/e18s2/r2/e18s2-r2.bundle | `10d9b3c8a18a4b764025b7cccecaebb1be932a25a413c80192d63a0014217b08` |
| builds/records-m42/candidate-m42.bundle | `27251b5ffd6de21429c0c92562ae083b984e2cf5cad825bccae8aba46459ad64` |
| builds/records-m42/lead-rows.md | `1ec7e8a8fdd3d4e4ccd2f2a65d51b8a11571876664df56e1609e8c2029fdeda7` |
| builds/m42-run/partA/summary.json | `b6393331ce4ce0c37afe59b562d3d748761fae0de0bb8c60a8d35ff7bc4f819d` |
| builds/m42-run/partA/run.json | `0822df1ef39e74f92cc4940abc22eeb6cfa5e26d13503ae40e1b317b78e65d5c` |
| builds/m42-run/partB/summary.json | `2473a2ad17a5da5d93dd7b5af52fbccc38d0f4cf12ccc0792d64d8e406c301d3` |
| builds/m42-run/partB/run.json | `ef2c908296636d061f51cf3718c7347dd091174a3fd7f948710a50ac23b22859` |
| builds/m42-verify/note.txt | `a5f7c669f6fc16df19afc210a630c4b160d57ea05e4896a9b663d0710767db2e` |

## Report end

- Story: E18-S2.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E18-S2-signed-member-list.md`.
- Proof: this page; commit `5252718e0d74875966db77f5b63f9330f9db8e3c`; part A /private/tmp/larsal-gc-5252718-nISZ Overall PASS, Rust 6416 passed and 0 failed in 207 of 207 programs, 2880.9 s; part B /private/tmp/larsal-gc-5252718-OIKV Overall PASS, Swift 633 of 633, APP-09 19, docs 26, fuzz 43 routes, 1360.8 s; 0 names lost and 0 newly ignored in each; the story's 80 tests in part A; the Checkers' evidence tests pass in Verify's copy (68 and 179 passed); Verify's 8 mutants all KILLED.
- Open: the rows above, none Critical or High.
- Next step: the lead puts this page at `security/parity/E18-S2-signed-member-list.md` and, in one docs commit, sets E18-S2's status line, writes the card words, adds the LD and findings rows of E18-S2-proposed-rows.md, and runs the name guard.
