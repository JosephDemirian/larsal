# E23-S6 Red team run against encrypted folders: Verify sign-off

Story: E23-S6 (plan/epics.md, its card and Checks line: "as E22-S6, against FIL-06", that is, every attack is refused or handled as FIL-04 to FIL-06 say, each by a test named after it that fails when its defence is undone (in a private copy, rule 11), and no Critical or High open), with the lead's rulings of rounds 1 to 5, the landing rulings L1 to L6 (builds/e23s6/r5-landing-rulings.md) and the lead's m47 rows E23-S6 (a) to (f) with rows 1 to 15 (builds/records-m47/lead-rows.md). Cards: FIL-04.7 to FIL-04.9, FIL-04-T09, FIL-05.10 to FIL-05.14, FIL-05.18, FIL-06.3, FIL-06.6, FIL-06.7, FIL-06.9, FIL-06.12, FIL-06.14 and the message table.
Date: 2026-12-19.
Role: Verify. It proved from a private clone that the E23-S6 pick on candidate-m47 is the round 5 patch both Checkers approved, that the lead's test commit le23s6t is Checker 2's test, and that the tables commit adds and moves only what the picks need; read the three-part run of record of the candidate's top and found the story's tests in it by name; ran the story's programs again at the top, its disk image steps on images of its own, and 7 mutants in a private copy; answered Sensitive Checker 2's questions itself from the code and these runs; judged every Checker finding and open row; and wrote the card, LD and findings rows (E23-S6-proposed-rows.md).

**Result: SIGNED WITH LIMITS.** The pick on Main is exactly round 5's approved patch (46 paths as the approved blob, 2 as Main's file plus exactly the approved change lines), le23s6t is Checker 2's c2r5_f2 test without its ignore, and the tables commit moves pins, one route row and the Swift count only as the picks need. The three-part run of record of a112835d passes with 0 names lost and 0 newly ignored; every test the story adds is in it with the builder's status (107 ok, 6 ignored by design and run by Verify on its own disk images), its 5 new Swift tests are ok, and the Swift count moves by exactly 5. Verify's own runs at a112835d give the same counts, its disk image steps pass and leave nothing, and its 7 mutants, each in a defence nearest a secret or the user's data, are each red in their named test. The limits: Verify ran no Swift (its brief bars it) and reads part 3 for the window's tests; the x86_64 memory proof is the Builder's at the approved head (it holds at a112835d, below); the 100 ms cancel figure stays unmeasured (F-1300); four Low rows go to E23-S7.

Keys and plaintext stay in Rust. The folder's four master keys live only in larsal-folders' `Vault` (`keys: RwLock<Option<MasterKeys>>`, vault.rs:153; `MasterKeys` holds four `SecretBytes` on locked pages, keys.rs:23), and `Vault::lock` (vault.rs:580) revokes at once, waits for the operation in hand, then drops them, which wipes them through larsal-crypto's `zeroize` (secret.rs:230). Every cipher, MAC, key wrap, hash, random byte and key derivation the story's code uses comes from larsal-crypto (`gcm`, `siv`, `keywrap`, `mac`, `hash`, `random`, `kdf`, `secret`, `text`); larsal-folders depends on larsal-crypto, larsal-model and larsal-platform only, and the pick changes no manifest.

## The whole difference

| Item | Result |
|---|---|
| Base | Main dbedd1e50ca3f3597c7795a3e2597735ea0bd5fc (after m46's records). The reviews of round 5 ran on 5f470406d8a5b36cc68722c915108d3d7ef11c8d (after m41) |
| Commits | candidate-m47 on Main, ten commits, each one's parent the one before: E17-S4's pick 5d35bb82 and its fix dac2422a; the E23-S6 pick `838ca02d4207373b6215cb61b9bea4173d480565`; the lead's le23s6t `5cf076d3249bd5e1f9539faf7f752fc6b39d202f`; E7-S7j part 1 0e9c00f0; E18-S3 ba848bf3 and its fix 9b1b4656; E4-S14b e69b9769 and le4s14bt dd050705; the tables `a112835defa7082e360aa365ab3dd9f30fdeb39b` (tree 3d8df60df1d267d85a33a1983f5343d830da7c37). Author and committer of all ten: the owner's name and address only; each message one plain line, no trailer, no agent or tool named |
| The reviewed patch | Round 5's fix.patch, SHA-256 `ce94e8c094a723be98f2672b6b9ba9b86fb268e1ed3b21106105c75d1e51bca3` (547,600 bytes, 48 paths), the builder's head 9f0158566213e2e8dd8e2a4c8ebf9fa36afb2d14 on 5f470406. Checker 1 and Sensitive Checker 2 of round 5: APPROVE_EXACT_CANDIDATE, their seals naming 9f015856 (Checker 1 `1394d38e…`, Checker 2 `a3ba7dd3…`; the builder's source seal `e06a970d…`, its 48 path hashes each the approved blob); the checkpoint copies equal the /private/tmp originals byte for byte |
| Patch on its base | `git apply` of fix.patch on 5f470406 in a private worktree gives tree `c7b0ac10b7b2f59e19fc9d03410339e4756d7723`, the approved tree |
| The pick is the patch | 838ca02d (parent dac2422a) changes exactly the patch's 48 paths (6 added, 42 changed; +7747 −638), all under crates/larsal-folders, crates/larsal-ffi and macos/, no manifest. 46 carry the approved blob. The two paths Main also changed after 5f470406 are Main's file plus exactly the approved change lines (Counter-equal): crates/larsal-ffi/API.md (10 lines; Main's side added the credential exchange and account rows, the pick changes only the "Encrypted folders" section, so both meanings stand) and crates/larsal-folders/src/tests/custody.rs (239 lines; Main's side is m42's comment fix, which the pick's hunks do not touch). No PICK_INSERT; no other m47 commit touches the 48 paths |
| le23s6t | builds/records-m47/le23s6t.patch, SHA-256 `365ff0fb182db908798d9cd28a5227b7244f079a2f53cb6fddf098fb2297c680`: on 838ca02d it gives 5cf076d3's tree 46e56770; one path, crates/larsal-ffi/src/folders/tests.rs, +38: Checker 2's c2r5_f2_a_direct_copy_whose_name_cannot_go (builds/e23s6/r5/c2/tests/ffi_c2r5.rs), equal to it but for rustfmt's spaces and line breaks and the removed `#[ignore]` (proof/s5-le23s6t-equal.txt) |
| Tables | a112835d changes only scripts/guarded/tables/: native-expected.txt `669 19` → `707 19` (E17-S4 +33, E23-S6 +5); pins.json: reviewed_commit dd0507058f74, review label m47 on 61 rows, 85 pins moved, each to the blob of the reviewed tree and each by a commit that changed its path, 0 stale, no row added or removed, no other field changed, byte checks equal; routes.json: `proto_share` in fuzz_bins and fuzz_routes (E18-S3; its target's hash matches) and scripts/check-names.sh's hash (E7-S7j). programs.json and needs.json do not move: E23-S6's three new programs (rt_attacks, rt_memory, rt_two_macs) run at the base profile, as larsal-folders' others do. No grant widened |
| Card anchors | Each of the 28 base sentences the card items quote stands exactly once in its card at a112835d (proof/s6-anchors.txt) |

## The run of record: a112835d, three parts

| Item | Part 1 `--only static` | Part 2 `--only rust` | Part 3 `--only native,docs,fuzz` |
|---|---|---|---|
| Root | /private/tmp/larsal-gc-a112835-n2kH | /private/tmp/larsal-gc-a112835-tPVW (`--part-of` part 1) | /private/tmp/larsal-gc-a112835-jBFx (`--part-of` part 2) |
| Overall | **PASS** (only static) | **PASS** (only rust) | **PASS** (only native,docs,fuzz) |
| Commit, tree, tool | a112835d, tree 3d8df60d; 23 tool files, each equal to scripts/guarded at a112835d; custody 0 changed (19 executables); 69 grants read, 0 withheld | the same | the same |
| Tie to the part before | none | names part 1 by run.json `83edb97d…` and summary.json `87b51880…`, the hashes of part 1's files | names part 1 the same, and part 2 by run.json `2dedefc3…` and summary.json `92eb0926…` |
| Time | 972.5 s, hold wait 0.0 s | 1993.8 s (rust 1989.0 s), hold wait 0.0 s | 1458.6 s, hold wait 90.0 s |
| Steps | static 964.7 s: 19 of 19 steps; names PASS (13,410 files, 19 vault files by name only); unsafe count 803 in 22 crates; advisories, bans, licenses and sources ok | 7045 passed, 0 failed, 189 ignored, 213 of 213 programs (workspace 5570 in 186, sync 1048 in 18, net 94 in 2, release 288 in 6, release-browser 45 in 1); the 3 ignored tests run alone passed | native 823.2 s: Swift 707 tests in 115 suites, 707 passed, 0 failed (equal to native-expected.txt's 707); APP-09 19 passed (equal to its 19); docs 228.4 s, 26 passed; fuzz 489.2 s, 47 routes, each exit 0 and no artifact, fewest runs 779, the route list equal to routes.json's 47 |
| Baseline | test-names-4724c3c.json (`ed51363c…`, m46's run of record): 0 compared | 6889 compared, 0 lost, 0 newly ignored, 0 waived, 345 new | 714 compared, 0 lost, 0 newly ignored, 0 waived, 38 new (E17-S4's 33 and E23-S6's 5) |
| Waivers | waivers-m47.json (`3c999079…`), 0 rows | the same | the same |
| Crash reports | none new | 9 new, all on purpose: 4 of larsal_platform (`guard_child`, `prompt_child`) and 5 of the `larsal` CLI (F-851's SIGQUIT re-raise, inside larsal-cli/fil02's run window); own and not on purpose: none | none new |
| Attempts | one (rerun.out: one tool exit 4) | one | one: no F-641 retry, no part3-f641 copy |

The lead's copies builds/m47-run/part1, part2 and part3 equal their roots byte for byte (summary.txt, summary.json, run.json and test-names.json, by SHA-256: proof/s7-parts.txt). builds/m47-verify/run-facts.txt opens "RUN PASSED" and names the three roots above.

## The story's tests by name

| Check | Result |
|---|---|
| Tests the pick and le23s6t add | 113 (proof/s8-story-tests.txt): 93 in larsal-folders (90 ok; 3 ignored by design, the read-only image steps r4_1_ro_a, _b and _c) and 20 in larsal-ffi (17 ok in the workspace and sync lanes; 3 ignored by design in both, fil05_t10_save_out_on_real_volumes, r4_4_an_unlock_on_fat32_says_read_only_by_the_engines_answer and r3_4_a_folder_on_a_volume_without_a_real_swap_takes_no_change, whose bodies run inside fil05_t10_a_set_volume_folder_runs_or_fails_loudly when LARSAL_TEST_VOLUMES is set). Verify ran all six ignored ones on its own images (below) |
| Programs of the crates the patch changes, in part 2 | larsal-folders (workspace lane): larsal_folders 274 ok, 8 ignored; rt_attacks 37 ok; rt_two_macs 6 ok; rt_memory 1 ok; raw_objects 7 ok; flip 5 ok; wipe 1 ok; peer 3 ok, 4 ignored; fuzz_seeds 1 ignored; measure 1 ignored. larsal-ffi: the lib program in the workspace and sync lanes, its folders:: tests 57 ok and 9 ignored in each; le23s6t's c2r5_f2_a_direct_copy_whose_name_cannot_go ok in both |
| Swift, in part 3 | the 5 new tests ok: FolderEndTests lockDuringARename(), lockDuringAList(), deleteStoppedMidway(), readOnlyDiskSaysWhy(); FolderListTests noEmptyFrameWhileAListWaits(); and saveOutUncertainSaysThePlace(), whose description the pick changed, ok. The pick's diff of macos/LarsalTests is +6 −1 `@Test` lines: 5 new and 1 changed, so the count moves by exactly 5 |
| Fuzz | folder_readers in part 3: 161,291 runs in 31 s, exit 0, no artifact. The pick changes no fuzz target |

## The checks, item by item

The Checks line asks two things. Each attack of the Red team (RT-1 to RT-7 and the rows it carried) and of the Checkers' five rounds is refused or handled as FIL-04 to FIL-06 say, by a test named after it: the fil_rt_* tests (larsal-folders' rt_attacks 37, rt_two_macs 6, rt_memory 1, the lib's tests::rt_held; larsal-ffi's folders::tests::rt), the fil04_t*, fil05_t*, fil06_t* and r2_* to r5_* tests the rounds added, all ok in part 2 and in Verify's run. Each defence is red when undone: the Builder's mutant tables of rounds 1 to 5 (builds/e23s6/r1/mutants.tsv to r5/mutants5.tsv: 136 rows, 134 mutants KILLED and two controls green by design, r1's FRs8, FR's mutant against LD-1330's shared first-level test, which must stay green, and r2's P1, R2-8's loop of 20,000 reads with no mutant), the Checkers' mutants, and Verify's 7 below. No Critical or High row is open (The open and carried rows).

## Key handling (rule 3, rule 4, LD-340)

Sensitive Checker 2's questions (builds/e23s6/brief.md, "Checker 2"), answered from a112835d's code and Verify's runs:

1. **The attacker owns the storage and the other Mac.**
   - *Freeze the app, keep the keys in memory:* the keys stay only in `Vault.keys` on locked pages until `Vault::lock`; the bridge's session lock revokes on the caller's thread and wipes on its own (fil05_t14_a_session_lock_revokes_here_and_wipes_on_its_own_thread). rt_memory's fil_rt_f411_no_secret_left_anywhere_in_process_memory_after_every_ending_and_a_lock searches the whole process for 8 needles (the password, the encryption, MAC, key-encryption and content keys, two plaintexts and a clear name) after a cancel, a wrong password, reads, writes, a bad tag, cancels and a lock: 0 copies of each, with its positive control finding the live keys before the lock, and no plaintext on disk (ok in part 2 and in Verify's run).
   - *Lose or swap a file:* the known history (FIL-06.9) answers a version this Mac's own update replaced with Changed: fil_rt_a_known_older_version_put_back_is_answered_changed, red under Verify's K1.
   - *Take a folder out of the tree:* a folder delete cut before its node went aside, whose folder another Mac then moved, ends Aborted and the moved folder keeps its content: tests::rt_held::fil_rt_a_folder_delete_cut_early_leaves_a_folder_another_mac_moved_on, red under Verify's R3d. A folder that sync alone takes out of reach is C2-02 by sync (Medium, open to E23-S7).
   - *Leave readable text behind:* a stopped Save Out empties its copy through its own handle before any removal (red under Verify's E1 in two tests); the capture's scratch copy is ciphertext; fil05_t09_t14_close_and_lock_leave_no_readable_copy and rt_memory's disk search are ok.
   - *The size compare and a move record's optional size:* an object of another length than its record says is read no further than that length and one block (tests::bounds::fil06_t07_c2_11_an_object_that_grows_ends_an_unlocks_read_in_a_block, fil06_t07_c2_11_an_unlock_reads_none_of_an_object_of_another_length); a move record of an earlier build, with no length, is finished as before (fil06_t07_c2_01_a_move_record_without_a_length_is_finished_as_before); an object that grows ends each change and each capture in one block (fil05_t14_c2_01_an_object_that_grows_ends_each_change_in_a_block, fil06_t04_c2_01_a_capture_of_an_object_that_grows_ends_in_a_block).
   - *The staged Save Out:* its names are `.larsal-incomplete-` and 32 hex digits from `larsal_crypto::random::fill` (folders.rs:1802 to 1805), made with create_in (O_CREAT, O_EXCL, O_NOFOLLOW), so a link or file planted at a guessed name is never followed or replaced; a name taken meanwhile is not replaced (fil05_t10_c2_08_a_name_taken_during_a_save_out_is_not_replaced); a kill leaves nothing at the chosen name (fil05_t10_c2_08_a_killed_save_out_leaves_nothing_at_the_chosen_name); the direct form never replaces a file (fil05_t10_c1r2_01_a_volume_without_the_rename_that_never_replaces, red under V5) and names no staged place (c2r5_f2, red under M5); on Verify's real FAT32, exFAT and HFS+ images every case passed.
   - *The delete's Cancel:* fil05_t12_c2_09_a_cancel_ends_a_folder_delete_at_the_next_item_or_block, _a_cancel_ends_the_walk_and_the_look_before_a_folder_delete and _a_cancelled_folder_delete_says_what_went (MSG-FOLDER-DELETE-CANCELLED), and Swift's deleteStoppedMidway().
   - *The rename off the screen thread with a lock in the middle:* Swift's lockDuringARename() (part 3), with fil05_t14_fil06_t10_a_lock_in_the_duplicate_check_puts_the_name_back.
2. **Does a lock of everything end each long folder call, and how long after?** Yes. Every store call asks the revoked flag first (`Vault::fwd`, vault.rs:594, through store.rs's `Fwd`), each change asks it before its next step (`still_allowed`), and each loop under one turn asks before each entry (`entry_allowed`; vault.rs:594 to 640): names, listing pages, records, chunks and 1 MiB blocks. So a key wipe waits at most for the entry or block in hand. Tests: larsal-folders' tests::lock_points (fil05_t12_t14_a_lock_stops_a_listing_page_at_the_next_entry among them) and tests::bounds (fil05_t14_c2_01_a_lock_or_a_cancel_ends_the_read_of_an_8_gib_claim, fil05_t14_c2_11_a_lock_or_a_cancel_ends_an_unlock_at_its_resumes_next_block), all ok; Swift lockDuringAList() and lockDuringARename(). Checker 2 measured it at round 5's head (the folder code is the same blob at a112835d): a lock in the swap probe ends it at each of its 10 points 12.6 to 181.9 µs after the revoke; a list of 10,000 rows locked at 10 to 90 % ends Err(Locked) 146 to 212 µs after the lock is asked, `Vault::lock` returning in 24 to 47 µs; Lock All in a direct Save Out ends MSG-FOLDER-LOCKED and leaves the chosen folder empty. Verify draws no timing figure of its own (load 4 to 10).
3. **No name, key or plaintext in a log, an error text, a staged name or a record in clear.** No print or log macro stands in larsal-folders/src outside its tests, nor in larsal-ffi/src/folders.rs. `Error`'s texts are fixed words with no payload (error.rs:75 to 111), and `io()` keeps the system's cause out of the value. Staged, probe and scratch names are a prefix and 128 random bits in hex (write.rs:701, folders.rs:1805). A record holds the operation, its state, parent and folder IDs, the stored (encrypted) names, digests and lengths of ciphertext and its staging name, and ends with an HMAC-SHA256 tag under a folder key (recovery.rs:112 to 134, :314): no clear name, key or plaintext. The known history holds parent ID, stored name and digest, in memory only (vault.rs:173).

## Verify's own runs

All from the private clone at a112835d (clean, tree 3d8df60d), built under compile.sb and run under run-key.sb with only the root paths changed (SHA-256 of the copies: compile.sb `add174a9…`, run-key.sb `4fff054d…`), cargo offline, `--locked`, 3 jobs, CARGO_HOME empty at the start, every heavy step through the lead's side lane (at most 3 jobs, nice 15). Power: AC, 100 %, charged, powermode 0 at 23:43:49 (before the first build), at 00:12:33 (proof/power-end.txt) and at the seal (proof/power-seal.txt); load 3.6 to 10 with other agents' work, so no timing figure is drawn.

1. **The story's programs** (23:57:07 to 00:00:24 +0100, 3 threads): larsal_folders 274 passed, 0 failed, 8 ignored; rt_attacks 37; rt_two_macs 6; rt_memory 1; raw_objects 7; flip 5; wipe 1; peer 3 and 4 ignored; fuzz_seeds and measure 1 ignored each; larsal_ffi `folders::` 57 passed, 0 failed, 9 ignored; c2r5_f2 alone 1 passed. The same counts as part 2.
2. **The disk image steps** (00:05:30 to 00:05:42; logs/side-vol.log): images made by `hdiutil create` under the root (FAT32 120 MB, exFAT 120 MB, HFS+ 60 MB, APFS 60 MB), attached with `-nobrowse -noverify -noautoopen` at mount points under the root's run/tmp, detached by the script, and only those. fil05_t10_a_set_volume_folder_runs_or_fails_loudly with LARSAL_TEST_VOLUMES: 1 passed (2.31 s), its save out, read-only and record cases on each volume, with the same listings as the Builder's run at the approved head (builds/e23s6/r5/proof/r5vol-head.txt); each image empty before and after, 0 copies left on FAT32. The read-only APFS steps: r4_1_ro_a (read-write), r4_1_ro_b (attached `-readonly`: the unlock opens Uncertain, the record waits, a.txt reads), r4_1_ro_c (read-write again: the record resumes): each 1 passed. Nothing stays attached.
3. **7 mutants** (00:00:37 to 00:04:51; logs/side-mutf.log, side-mutb.log), each in the private copy mut/ (its own target folder), applied only where its anchor stands once, its test program rebuilt, its named tests run, then undone with the file's blob checked equal to HEAD's (the copy clean at the end):

| Mutant | What it undoes (all in the pick's own lines) | Named test, result |
|---|---|---|
| E1 | a Save Out's stop no longer empties its copy (`let emptied = true;`, larsal-ffi folders.rs:1560) | c2r5_f2_a_direct_copy_whose_name_cannot_go red ("emptied, its name kept": 32,768 readable bytes left); fil05_t10_c2r2_01_a_stop_empties_the_copy_wherever_it_went red ("emptied where it went") |
| K1 | capture's known-history check off (read.rs:346) | rt_attacks fil_rt_a_known_older_version_put_back_is_answered_changed red (rt_attacks.rs:315, "this session") |
| R3d | the resume of a folder delete cut early takes a moved folder's content (R3-3's arm off, write.rs:4159) | tests::rt_held::fil_rt_a_folder_delete_cut_early_leaves_a_folder_another_mac_moved_on red (rt_held.rs:412) |
| KB | the base copy's sync dropped before its record names it (write.rs:1938) | tests::stops::fil06_t13_e23s6_an_update_syncs_its_base_copy_before_its_record_names_it red ("the copy, then the record's folder") |
| W2 | the swap probe takes any byte read back as a real swap (write.rs:3544) | tests::changes::r3_4_a_disk_without_a_real_swap_takes_no_change red (FAT32's answer: "1: change 0") |
| V5 | the direct form opens the chosen name with create and truncate (folders.rs:1527) | fil05_t10_c1r2_01_a_volume_without_the_rename_that_never_replaces red (left "done", right "MSG-FOLDER-EXISTS": another program's file replaced) |
| M5 | Checker 2's M5: the left flag without its `!direct` (folders.rs:1574) | c2r5_f2_a_direct_copy_whose_name_cannot_go red ("the copy is at the chosen name, not a staged one") |

All 7 KILLED; each test is ok at a112835d unmutated (item 1).

4. **What the guarded run leaves out**, each once: the disk image steps (item 2: Verify's run on a112835d, the lead's row (f)); the read-only image steps (item 2). The x86_64 memory proof is the Builder's at 9f015856 (rt_memory on x86_64, rc 0, CANDIDATE-NOTES.md); it holds at a112835d because larsal-folders' code and rt_memory.rs are the approved blobs, larsal-platform and larsal-model did not change, and larsal-crypto changed since 5f470406 only off the native wipe path the proof searches: in secret.rs a wasm32-only path, scrubbed_deep made public with its body unchanged, and a new wipe_block (E20-S3, E20-S8b); in random.rs a re-exported error type; in pq.rs a test-only function; and sign.rs (E24-S5), which the folder code does not call; Verify's toolchain has no x86_64 standard library, and the brief adds none. Long fuzz runs: the pick changes no fuzz target, and part 3 ran folder_readers on the pick's code (161,291 runs in 31 s, exit 0, no artifact); Verify made no longer run. The 100 ms cancel figure (measure.rs, V-2): not measured (F-1300, open). Reproducible build: the pick changes Rust and Swift source and one test table only, with no manifest, lock file, build script, Xcode project or packaging script, so nothing but source text moved under that check; Verify did not rerun it.

## Checker notes, judged

| Note | Judgment |
|---|---|
| Checker 1 C1R5-01 (nit) with Sensitive Checker 2 C2R5-05 (Info): R5-3's guard is made after copy_tree; read_only_on_volumes and save_out_on_volumes still remove their folder after their asserts; R5-3's LD row's "Nothing" is too wide | Agreed with L4: to E23-S7 with C1R4-03, test code only (new findings row). R5-3's LD row says how far its guard reaches, and C1R4-02's status says the same. Verify's green image run left 0 copies |
| Sensitive Checker 2 C2R5-01 (Low): no test held the `!direct` in Save Out's left flag | Agreed with L3: closed by le23s6t; ok in both lanes of part 2; Verify's M5 is red in it |
| C2R5-02 (Info): FIL-05.10's words claimed a whole file under the chosen name on exFAT too | Agreed with L1 (card item 11). The code makes the copy at the chosen name where the rename that never replaces answers 45 (folders.rs:1518 to 1533) |
| C2R5-03 (Info): FIL-06.6 and API.md do not say what a kill in the probe leaves | Agreed with L2 (card item 15; API.md's sentence and the clean-up to E23-S7, a new row, F-1651). `.larsal-probe-` is used only where the probe makes its folder (write.rs:63, :3496), and r3_4_a_kill_in_the_swap_probe_leaves_no_staging_folder shows the folder a kill leaves. V-2 below on the words |
| C2R5-04 (Info): the notes name 38 moved pins; 9 more moved | Agreed with L6, no row: the tables commit recomputes every pin, and Verify checked each of the 85 moves (The whole difference) |
| C2R5-06 (Info): in the direct form the Uncertain words name no place, and name recovery copies a Save Out does not make | Agreed with L5: an open Low row to E23-S7 |
| Rounds 1 to 4: every Checker finding | As the Builder's rows say: fixed with a named test and a killed mutant, or open with a target (Findings rows). C2-01 and C1R4-04, the two High ones, are fixed: C2-01's tests (fil05_t14_c2_01_*, fil06_t04_c2_01_*) and R5-1's build (part 3's 707 Swift tests built and passed) |
| The lead's m47 rows E23-S6 (a) to (f) | Verify agrees with each; (f)'s "and its Verify's" is item 2 above |

## The open and carried rows

| Row | Where it goes |
|---|---|
| F-1215, F-1268, F-1274, F-1276, F-1281, F-1289 (Review Recovery) | Open, E23-S7 (its card names them) |
| C2-02 by sync | Open, Medium, E23-S7: look for folders no link reaches and offer them back |
| F-1300 (V-2): the 100 ms cancel figure | Open, Low: a quiet AC window, the next story that edits larsal-folders' write path, or E23-S7 |
| The Low and Info rows of rounds 2 to 4 (C1R2-04 with C2R2-02, C1R2-06, C2R2-07, the swap probe left by a crash, an empty file of theirs, a file delete's record, ._ files, a new folder without the swap, C1R4-03, C1-14, C1-15, C2-06, C1-18, the long honest read, the preview decode) | Open as the Builder's rows say, E23-S7 or the story named |
| Round 5: C2R5-03's API.md sentence, C1R5-01 with C2R5-05, C2R5-06 | Open, Low, E23-S7 (new rows F-1651, F-1652 and F-1653) |
| F-1196, F-1211, F-1219, F-1194 | Open with their text as the rows say |
| Critical or High | None open |

## Verify's own notes

- V-1 (Info, records). Power: AC throughout (100 %, powermode 0); load 3.6 to 10 with other agents' runs, so Verify's runs give counts, not times.
- V-2 (Nit, card words). L2's sentence says "its two one-byte files"; a kill while the probe makes a file can leave one file, or one of 0 bytes, and the open row "swap probe left by a crash" (F-1637) says "up to two files of one byte". "up to two files of at most one byte each" would be exact. Verify lands L2's words as ruled; the lead may take these.
- V-3 (Info, records). C2R5-03 cites API.md:409 at the approved head; the line union with Main's API.md puts it at 457 at a112835d. The new row names both.
- V-4 (Info). Part 2's 9 new crash reports are all on purpose by the tool's own lists (F-851 and the guard tests); none is the story's.

## Limits of this signature

1. Verify ran no Swift and launched no app (its brief bars them): the window's tests are part 3's, which built and passed all 707.
2. The x86_64 memory proof is the Builder's at the approved head; it holds at a112835d by the reading in item 4, not by a run of Verify's.
3. F-1300: the 100 ms cancel figure is not measured.
4. Verify did not rerun the run of record or long fuzz; it read the three parts.
5. The volume tests' red-run leftovers (C1R5-01, C2R5-05) and the direct form's words (C2R5-06) wait for E23-S7.
6. Card words land with the lead's records commit; until then the cards lag the code where the items say.

## Evidence

Paths under Verify's root /private/tmp/larsal-m47v-e23s6-NZMWLiZs unless they start with builds/ (the lead's checkpoint folder). The proposed rows file's hash and this page's are in FINAL-SEAL.json.

| File | SHA-256 |
|---|---|
| proof/s1-pick.txt | `9d88217ef8558458e8663a26fbb8c8703f70ed410908121fb8b26d6e23756dda` |
| proof/s2-tables.txt | `581f597c707a851dd899b48473a2377056e2444196974e0dd3f79512c8181625` |
| proof/s3-seals.txt | `d859529d3164e4f5c6f0ca5e62f7cd072a018a0a1ab1774f4819b5ee841141b4` |
| proof/s4-part1.txt | `294d434f88fbc6ebb6029183075cd591baf10b74d4e0e86fae234380bd6a041c` |
| proof/s5-le23s6t-equal.txt | `ca2c6e72ce3ca3e9a27449974780fab736cb48903b943cfc274f238483c1fa75` |
| proof/s6-anchors.txt | `b13f699879d10f86480dd6e6091fc66f891fbcc06e13ecea6c1927397ba02747` |
| proof/s7-parts.txt | `206ed36aa691a3801042b1d21da2385bdc9bc8f0810109a3d52d5b0cc250a694` |
| proof/s8-story-tests.txt | `7b677ad74355fe49688f6f65b1a24e71588758642b2ec756f6b07b69131575dd` |
| proof/power-end.txt | `5ee728b9cd01fc5d5e805ba0f77d72e6e956913d235b03df68c8ad13f0b41a88` |
| logs/side-build.log | `15f1cfdfb21319eca5b964d26a56f1723d922e19475da019d8ba8752ebc6ca6e` |
| logs/side-run.log | `1233d9101aa257d2a8ee1b4a18a6555da6366fe2c33de08c5af868ed53f7c2b6` |
| logs/side-mutf.log | `9456e4dffba2e0239ac8f94c187078a10688e636d35746a7f5ac99c4f800379f` |
| logs/side-mutb.log | `d48e27a435fd5de92771f14c91a7b749cf632fcd668bfbd920fa9d44da5025f0` |
| logs/side-vol.log | `bffb6209c8ccc4167ea187e1d69014151edbf9237eebeb7760ba15f8a80650c2` |
| logs/vol-images.txt | `05e0c41dfd5b236a0672a53164417c95ffbfcc0d7bf4ca25e8bca09045e51994` |
| profiles/compile.sb | `add174a9ddcea73c34553f2e71f9b83147a716bee6a98872c6b308b9e458e8fa` |
| profiles/run-key.sb | `4fff054d2c3b4409a186954e0978546de76f35025e6dde1566956e8822f0351e` |
| proof/b_head.sh | `dea98f333104f25d0a851e895291ea25b4808b0fa50b29f194689d152a6d2198` |
| proof/r_head.sh | `72ceda5e7298d06aab5d3db30455f035f666af63faae01e32b072f9a76dea1bc` |
| proof/m_edit.py | `1d3d3b4ba471c7d0f5fd482585f7af480bacc57a8768d4bdf75edcb2a39e6fd0` |
| proof/m_batch.sh | `4c647fb6bc1dc096fbd50d1ee5bc9b9a96752383f3b09bc050ccc1e44710cf3d` |
| proof/v_head.sh | `5504113787deda1b8c422e7a7b65e8409579882ca26f095211ea733824813c8b` |
| proof/compose_rows.py | `de8604157db8cd70245be9caa7f13f01854df2ba695c6a50f4004468cdb99911` |
| builds/e23s6/r5/fix.patch | `ce94e8c094a723be98f2672b6b9ba9b86fb268e1ed3b21106105c75d1e51bca3` |
| builds/records-m47/le23s6t.patch | `365ff0fb182db908798d9cd28a5227b7244f079a2f53cb6fddf098fb2297c680` |
| builds/records-m47/lead-rows.md | `cdb0c726f5be662a1bddb983d575df790353870bc9899eb9a85257de6795c9f1` |
| builds/e23s6/r5-landing-rulings.md | `c8edf6e3971a740dcda7613f85038bf342932cb6da6a4239b6d4528b48a6dffb` |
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
| builds/e23s6/r5/results-r1218/c1.json | `ec9d647925af17aed532f023b36ddf5782d8ca1f436f7aa81e29dc268848d60d` |
| builds/e23s6/r5/results-r1218/c2.json | `4343d082514cef73727b0c00137004a169641171b48b60e60b0e37d42cd709d9` |

## Report end

- Story: E23-S6.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E23-S6-encrypted-folders-red-team.md`.
- Proof: this page; commit `a112835defa7082e360aa365ab3dd9f30fdeb39b` (the pick 838ca02d and le23s6t 5cf076d3); part 1 /private/tmp/larsal-gc-a112835-n2kH, part 2 /private/tmp/larsal-gc-a112835-tPVW, part 3 /private/tmp/larsal-gc-a112835-jBFx, each Overall PASS, 0 names lost and 0 newly ignored; Rust 7045 passed in 213 of 213 programs; Swift 707 of 707; APP-09 19; docs 26; fuzz 47 routes; the story's 113 tests in part 2 and its 5 Swift tests in part 3; Verify's runs, disk images and 7 KILLED mutants at a112835d.
- Open: the rows above, none Critical or High.
- Next step: the lead puts this page at `security/parity/E23-S6-encrypted-folders-red-team.md` and, in one docs commit, sets E23-S6's status line, writes the card words, adds the LD and findings rows of E23-S6-proposed-rows.md, and runs the name guard.
