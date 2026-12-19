# E4-S14b Passwords always protected: Verify sign-off

Story: E4-S14b (plan/epics.md:216, its card and Checks line: "MOD-12 T36 passes in both apps; F-1475 closed."), with LD-1652, the brief's rulings R1 to R7 and checks C1 to C8 (builds/e4s14b/brief.md), the lead's rulings of round 2 (builds/e4s14b/r2-rulings.md: R2-1 to R2-7), the landing rulings L1 to L3 (builds/e4s14b/r2-landing-rulings.md) and the m47 lead rows with E4-S14b's block (a) to (f) (builds/records-m47/lead-rows.md). Cards: MOD-12.17, MOD-12 T36 and :179, MOD-12.15, MOD-12.16, FMT-11.21, MOD-11.13, WEB-04.4 step 1, INT-10 :290.
Date: 2026-12-19.
Role: Verify. It proved from a private clone that the E4-S14b pick on candidate-m47 is the round 2 patch both Checkers approved, that the lead's test commit le4s14bt is its patch whole and nothing else, and that the tables commit moves only what the picks and the lead's commits need; read the three-part run of record of the candidate's top; ran the story's 13 tests and the merge, import and F-272 tests the brief names in its own builds at the top, 14 mutants of its own, the web's jsc harness and the clippy runs that the run of record does not make; answered the Sensitive Checker's questions from the code; judged every Checker note and carried row; and wrote the LD and findings rows (E4-S14b-proposed-rows.md).

**Result: SIGNED WITH LIMITS.** The Checks line holds: "MOD-12 T36 passes in both apps; F-1475 closed." MOD-12 T36 passes through each program's own open, one edit and its own save, the file read back by larsal-format: the Mac's unlock and its Reload (larsal-ffi, in the workspace and sync lanes), the web's `vault_open` with `change_seal` and its `vault_update` (larsal-web), the command line's open and its import of a plain XML document (larsal-cli), and a shared container (larsal-share). Each read path is pinned by its own mutant (V1 to V6), the walk below the root and into the recycle bin by V9 to V11, ProtectPassword as read by V13, the open-alone rule by V12. The run of record of a112835d passed in all three parts (Rust 7045 passed, 0 failed, 213 of 213 programs; Swift 707 of 707 and APP-09 19 of 19; docs 26; 47 fuzz routes; 0 test names lost). The pick is the approved round 2 patch, le4s14bt is its patch whole, and the tables move only what m47's commits need. Nothing Critical or High is open. The limits below are real and none blocks: the one production read the story does not reach (E18-S3's crates/larsal-sync/src/share.rs `open`) landed in the same milestone after the round was reviewed, the lead's rows already send it to E18-S4 as Low, and the value stays inside the encrypted vault either way.

The story moves no secret and adds no crypto. Every Password value is a `SecretString` (larsal-crypto secret.rs:264, wiped whole when dropped) inside larsal-model's `Field`, inside the open vault that each program's Rust session holds (larsal-ffi's session, larsal-web's session, larsal-cli's session, larsal-share's opened container). The read walk (larsal-core settings.rs:597) swaps an unflagged Password for `Field::duplicate`'s copy with its flag on; the old field, which `set_field` hands back, is dropped there and wiped. The creation rule sets the flag on the entry being committed (larsal-core edit.rs:326, calling merge.rs:1602 `protect_passwords`). The calls return nothing and add no error, reply, log line or screen text. Crypto stays in larsal-crypto: the story's production lines call larsal-core only, and its test code names `larsal_crypto::kdf::Host` only to build a cheap test KDF. The file's outer encryption covers every value either way; the own flag decides whether the writer also protects the value inside the document (FMT-11.21, document/write.rs:538-539).

## The whole difference

| Item | Result |
|---|---|
| Base | Main dbedd1e50ca3f3597c7795a3e2597735ea0bd5fc (after m46). Both review rounds ran on it |
| Commits | candidate-m47 on Main, each one's parent the one before: the E17-S4 pick 5d35bb82, fx-e17s4-devices dac2422a, the E23-S6 pick 838ca02d, le23s6t 5cf076d3, the E7-S7j pick 0e9c00f0, the E18-S3 pick ba848bf3, fx-e18s3-kitdue 9b1b4656, the E4-S14b pick `e69b97698ab88164f0810e457f65707e173c5339` (tree 395054cc), the lead's test commit le4s14bt `dd0507058f7441da1779f0d488bc045589a6f4c7` (tree 79f7d20e), the tables `a112835defa7082e360aa365ab3dd9f30fdeb39b` (tree 3d8df60df1d267d85a33a1983f5343d830da7c37). Author and committer of all ten: Joseph Demirian <hello@JosephDemirian.com>; no trailer (`git interpret-trailers --parse` empty for each), and no agent or tool named in any message (proof/commits.txt) |
| The reviewed patch | Round 2 fix.patch, SHA-256 `593b0805743bd68bbbce8027341486441f54696c76772248e539488aad7ff46b` (35,213 bytes, head 07d538be on dbedd1e5, 14 paths). The Builder's seal (SHA-256 22db9ca8…), Checker 1's and Sensitive Checker 2's seals (437330f7…, 366ea5c2…) hash as the lead's block (a) names them, each names head 07d538be, both Checkers say APPROVE_EXACT_CANDIDATE, and the checkpoint copies of the two Checker seals equal their /private/tmp originals byte for byte (proof/seals.txt) |
| Patch on its base | `git apply` of fix.patch on dbedd1e5 in a private worktree gives tree `983d9cd37823f263d7416d9c6908ee63114f2a61`, the approved tree (proof/pickcheck.txt) |
| The pick is the patch | The pick changes exactly the patch's 14 paths (+587 −17), the seal's file list. The 13 paths no other m47 commit changed carry the approved blob. The one path E18-S3's pick also changed, crates/larsal-ffi/src/session.rs, is E18-S3's file plus exactly the approved 5 change lines (equal as a list and as a count): the `mut opened` binding and the three lines of R1 in `run_open`. E18-S3's `unlock_with_part` beside it calls `run_open`, so both meanings stand (the lead's C11) |
| le4s14bt | builds/records-m47/le4s14bt.patch, SHA-256 `42653224df20bf1962c7350c58282aac99e53573592ab53946327f40d39d92ba`: its parent is the pick; the patch applied whole on the pick gives its tree 79f7d20e; it changes only crates/larsal-ffi/src/saving.rs (+14 −3: C5's doc comment, `open.root.groups[0].times == read.root.groups[0].times,` and a seven-element expected tuple); its message is the patch's. At a112835d all 14 story paths are le4s14bt's blobs |
| Tables | a112835d changes only scripts/guarded/tables/ (native-expected.txt, pins.json, routes.json); no pick or lead commit touches scripts/guarded. pins.json: 85 pins moved in 61 of its 69 rows over 15 paths, each path changed by an m47 commit (the story's: crates/larsal-cli, crates/larsal-core, crates/larsal-share, crates/larsal-ffi and crates/larsal-ffi/src/session.rs), no row added or removed, note and byte checks equal, reviewed commit le4s14bt, reviews gain only m47. routes.json: E18-S3's `proto_share` in fuzz_routes (SHA-256 of its target file) and fuzz_bins (its `[[bin]]` block in fuzz/Cargo.toml), and scripts/check-names.sh's hash (E7-S7j; equal to the file at a112835d, the old one to the file at the base). native-expected.txt 669 19 to 707 19 (E17-S4 +33, E23-S6 +5, E4-S14b +0); programs.json and needs.json unchanged. No grant is added or widened (proof/tablescheck.txt) |

## The run of record: a112835d, three parts

The lead's run facts (builds/m47-verify/run-facts.txt, written 2026-12-18 23:09:30 +0100) say RUN PASSED; Verify read each part's root and the lead's copy of it (builds/m47-run/part1, part2, part3) and did not take the facts on trust.

| Part | Root, the lead's copy | Steps | Result | Time of the owner's cap |
|---|---|---|---|---|
| 1 of 3 | /private/tmp/larsal-gc-a112835-n2kH; builds/m47-run/part1 | static, exit 0, 964.7 s: 19 of 19 steps (fmt, fmt-fuzz, the workspace's clippy with all targets, clippy-app09, clippy-net, vendor, server-blind, sync-link, ffi-surface, names-self-test, names, unsafe, swift-format, swiftlint, deny, deny-fuzz, audit, audit-fuzz, audit-copies) | Overall PASS. Names PASS (13,410 files scanned, 19 vault files name only); unsafe count 803 in 22 crates; advisories, bans, licenses and sources ok; no crash report | 972.5 s, hold wait 0 |
| 2 of 3, part of part 1 | /private/tmp/larsal-gc-a112835-tPVW; builds/m47-run/part2 | rust, exit 0, 1989.0 s: 213 of 213 programs (workspace 5570 passed in 186 programs, sync 1048 in 18, net 94 in 2, release 288 in 6, release-browser 45 in 1); the 3 ignored tests the tool runs alone passed | Overall PASS: 7045 passed, 0 failed, 189 ignored. Against test-names-4724c3c.json (SHA-256 ed51363c…): 6889 compared, 0 lost, 0 newly ignored, 0 waived, 345 new; waivers-m47.json 0 rows. 9 new crash reports, all on purpose by the tool's own classes: 5 of the command line's SIGQUIT re-raise inside fil02's run window (F-851, `cli_on_purpose`), 4 of larsal-platform's guard and prompt children (`on_purpose_children`); `other_own_reports` and `larsal_outside_cli_windows` empty | 1993.8 s, hold wait 0 |
| 3 of 3, part of part 2 | /private/tmp/larsal-gc-a112835-jBFx; builds/m47-run/part3 | native, exit 0, 823.2 s; docs, exit 0, 228.4 s; fuzz, exit 0, 489.2 s | Overall PASS: Swift 707 tests in 115 suites passed (0 failed, 0 skipped; native-expected.txt at the top says 707 19), APP-09 19 of 19; docs 26 passed; fuzz 47 routes, exactly routes.json's 47 fuzz_routes at the top, each exit 0 with no artifact and no mark, fewest runs 779 (strength_estimate), no new route. 714 compared, 0 lost, 0 newly ignored, 38 new; no crash report | 1458.6 s, hold wait 90 s (wall 1548.6 s) |

For each part (proof/part1-check.txt, part2-check.txt, part3-check.txt, part3-fuzz.txt, part2-crash.txt): the root's run.json, summary.json, summary.txt, test-names.json and run-start.json equal the lead's copy byte for byte; each names commit a112835d and tree 3d8df60d and its role (part 1/3, 2/3, 3/3); "tool against the commit: equal (23 files)", tool drift none, custody changed 0, sources and sentinels unchanged, no grant withheld (69 rows); the baseline and waiver hashes are the ones above; part 2 ties to part 1 by part 1's summary.json SHA-256 87b51880…, part 3 to part 2 by 92eb0926…. Verify's own check tool lists every new diagnostic report in a strict line, so it prints FAIL for part 2; the tool's classes above account for all nine, and the brief's rule (no crash report own and not on purpose) holds.

## The story's tests by name

The story's 13 tests, each ok in part 2 (larsal-ffi's in both the workspace and the sync lane) and in Verify's own builds at the top (proof/part2-storytests.txt, proof/head/):

| Test | Program | What it holds |
|---|---|---|
| `saving::tests::mod12_t36_the_mac_writes_every_password_protected` | larsal-ffi lib (workspace, sync) | C1: T36 through the Mac's unlock, one edit and its save; its vault keeps an entry with its history item in a subgroup |
| `saving::tests::mod12_t36_a_reloaded_disk_version_is_protected_too` | larsal-ffi lib (workspace, sync) | C1: T36 through `open_bytes`, the disk version a Reload puts in place |
| `saving::tests::mod12_17_the_open_alone_changes_nothing_else` | larsal-ffi lib (workspace, sync) | C5: an open changes only own flags: ProtectPassword, every entry's times and history, the root's times and the entry's group's times (le4s14bt) as read, `save_status` 0, the file's bytes unchanged |
| `saving::tests::mod12_17_the_macs_new_entry_is_written_protected` | larsal-ffi lib (workspace, sync) | C4: the Mac's new entry (begin_new, set_password, commit_edit) |
| `mod12_t36_the_web_seals_every_password_protected` | larsal-web web_open | C2: T36 through `vault_open`, `change_make` and `change_seal` |
| `mod12_t36_a_server_copy_is_protected_too` | larsal-web web_open | C2: T36 through `vault_update` |
| `ops::change::tests::mod12_17_a_new_password_comes_back_byte_for_byte` | larsal-web lib | C4: the web's new entry, `a\u{1}b` back byte for byte from the page's own file |
| `mod12_t36_the_tool_writes_every_password_protected` | larsal-cli int10 | C3: T36 through the command line's open, edit and save |
| `mod12_17_the_tools_import_protects_every_password` | larsal-cli int10 | C3: `import` of a plain XML document with ProtectPassword False |
| `mod12_17_a_container_opens_with_every_password_protected` | larsal-share int08 | C8: `container::open`, entry and history item |
| `mod12_17_the_read_walk_reaches_every_group_and_the_bin` | larsal-core mod12 | R2: entries two groups below the root and in the recycle bin, each with a history item |
| `mod12_17_a_new_entry_is_protected_whatever_the_vault_says` | larsal-core mod12 | C4: `add_entries` with ProtectPassword False |
| `mod12_17_a_placed_passkey_has_a_protected_password` | larsal-core int04_import | C4: the passkey file import |

C6, fact 10 and C1-R3-3, ok in part 2: `mod12_17_passwords_always_protected` (larsal-core mod12), `mod11_12_passwords_protected_on_both_paths` (larsal-core mod11, workspace and release lanes), `fea08_25_text_fields` (larsal-core fea08), `views::tests::f272_a_password_the_vault_does_not_flag_has_no_text` (larsal-ffi, workspace and sync), `f272_r02_2_a_password_stored_plain_with_protect_password_off_never_reaches_a_summary` (larsal-browser int02), `ops::browse::tests::e20_s8b_f272_a_password_the_vault_does_not_flag_stays_in_wasm`, `ops::change::tests::c1_r3_a_plain_password_comes_back_from_the_pages_own_file` and `ops::change::tests::c1_r4_a_password_its_own_flag_protects_keeps_what_was_typed` (larsal-web).

C7 by name: in part 2 the 103 programs of the five changed crates (larsal-cli, larsal-core, larsal-ffi, larsal-share, larsal-web; release 6, sync 18, workspace 79) hold 3683 names of the baseline: none lost, none moved from ok to another status. Among them larsal-cli int10 145 ok and 1 ignored, larsal-ffi's lib 589 ok and 25 ignored in the workspace lane and 876 ok and 26 ignored in the sync lane. The story's two commits add 13 `#[test]` lines and remove, rename or ignore none (proof/story-testnames.txt).

## The order of checks

Read at a112835d (proof/cited-lines.txt), and each one pinned by a named test or mutant:

- **Where "on read" happens (R1).** Six production reads call `protect_all_passwords` right after larsal-format opens the file: larsal-ffi session.rs:916 in `run_open` (the Mac's unlock, after the key time, the rollback guard, the seen hash and the kept key: :903 to :913), saving.rs:971 in `open_bytes` (the Reload's disk version :723, the rollback check :1445, the server copy :1204 and :1215, the conflict copies copies.rs:275 and :280), larsal-cli vault.rs:273 (every command's vault) and commands.rs:1213 (`import`'s XML read), larsal-web ops.rs:329 in `unsealed` (`vault_open` and `vault_update`'s take-in), larsal-share container.rs:92 (every share import). Every other `larsal_format::open` at the top is test code, a test seam or E18-S3's larsal-sync share.rs:231 (the open Low row). Verify's V1 to V6 drop each call in turn; each turns its own T36 test red and leaves the other path's green.
- **What the read changes (R2).** settings.rs:597 walks every group with its own stack (`for_every_entry`, :584), every entry and every history item, and changes only an unflagged Password's flag. ProtectPassword stays as read: V13 (the read sets it true too) turns `mod12_17_passwords_always_protected`, the walk test and the Mac's T36 test red. The walk reaches below the root and into the bin: V9 (no history items), V10 (subgroups taken out of the walk) and V11 (the bin taken out) each turn `mod12_17_the_read_walk_reaches_every_group_and_the_bin` red, and V10 also the Mac's three tests.
- **An open alone changes nothing else (C5, le4s14bt).** `mod12_17_the_open_alone_changes_nothing_else` opens through the Mac's unlock and compares ProtectPassword, the flags, every entry's times and history, the root's times and, since le4s14bt, the times of the group that holds the entry, then checks `save_status` 0 and the file's bytes unchanged. Verify's V12 (the read moves the time of each group below the root that holds an unflagged Password) is red at saving.rs:3439 on that sixth element only, and the Mac's T36 test stays green under it.
- **Creation (R3, R5).** Every production creation reaches `edit::add_entries`, which flags the Password at edit.rs:326: the Mac's commit (larsal-ffi edit.rs:1451), its file entries (files.rs:720), the browser's save and its passkeys (larsal-browser vaults.rs:1956, vaults/passkeys.rs:1117), the command line's `add` and file entries (commands.rs:263, files.rs:475), the web's new entry (change.rs:348), the passkey file import (import/passkey.rs:344) and the exchange's commit (exchange.rs:837). V7 (no flag at creation) turns the core, passkey and Mac new-entry tests red. The web's `put()` gives a Password its own flag (change.rs:944); V8 turns `ops::change::tests::mod12_17_a_new_password_comes_back_byte_for_byte` red (left `ab`, right `a\u{1}b`).
- **The editors keep the flag.** The Mac's `set_password` keeps the flag it finds, or sets it for a missing field (larsal-ffi edit.rs:1577, :1634, `is_none_or`); the browser keeps it (larsal-browser vaults.rs:1704); the command line's `set()` keeps an existing field's flag (commands.rs:206); every entry the reader builds and every `Entry::new` carries the five standard fields (document/read.rs:1612, larsal-model entry.rs:93), so no edit meets a Password without the read's or the creation's flag. A clone copies the flag, and its reference Password keeps the original's (larsal-core clone.rs `clone_entry`).
- **The reader keeps the flag as read (FMT-11.21).** V14 (the reader sets the flag) turns larsal-format's `fmt_11_18_to_11_22_strings` red at document_read.rs:1105.
- **Merge and import stay (C6).** `mod12_17_passwords_always_protected`, `mod11_12_passwords_protected_on_both_paths`, `fea08_25_text_fields`, and fact 10's tests (larsal-ffi `views::tests::f272_a_password_the_vault_does_not_flag_has_no_text`, larsal-web `ops::browse::tests::e20_s8b_f272_a_password_the_vault_does_not_flag_stays_in_wasm`, larsal-browser's `f272_r02_2_…` at int02.rs:1831) pass at the top.

## Key handling (rule 3, rule 4, LD-340): the Sensitive Checker's questions, answered from the code

- **Can any path still write a Password plain?** The server copy taken in: the Mac's `merge_server` and the web's `vault_update` read it through R1 (saving.rs:1204 and :1215, ops.rs:329). A conflict copy: copies.rs:275 and :280 through `open_bytes`. A shared container: container.rs:92. A history item and the recycle bin: the walk reaches both (V9, V11). A passkey or exchange import: through `add_entries` (V7; `mod12_17_a_placed_passkey_has_a_protected_password`). The browser's save: `add_entry` for a new entry, the found flag for an edit. A clone with references: the clone copies the original's flag, set at read or creation. The command line's import: commands.rs:1213 (V6). One read is not covered: E18-S3's share.rs `open` (:219-239), whose take seals a merged version that keeps a Password another client wrote plain; the value stays inside the encrypted vault, and a Mac's own save of that vault writes it protected. That is the open Low row (to E18-S4), Verify agrees with the lead's block (d).
- **Can a hostile file make the walk cost too much (10,000 entries with full histories)?** No. The walk is one pass over groups, entries and history items, with a heap stack (no recursion, so no depth to exhaust), and it copies each unflagged Password once: a value the reader has already parsed and held within its limits (larsal-format limits.rs:206-230: 1,000,000 entries, 100,000 history items an entry, 64 MiB a text, a 512 MiB document, 2 GiB of model). So its cost is linear in what the read has already paid for, and a fraction of it. The Builder measured 110,000 Passwords at 20.6 ms in release (builds/e4s14b/r2/proof/walk-probe.txt). Checker 2's probe, 10,000 entries with 30 history items each (310,000 plain Passwords in a 3,389,635-byte file), walked in 62 ms, 2.3 % of the read; it ran in the test profile at nice 15, so it is an indication, not a timing proof (builds/e4s14b/r1/c2-report.md:58-63).
- **Does the read change what the rollback guard, the seen hash or Version-Hash see?** No. In `run_open` the key time, `guard` and `seen` run on the vault and bytes before R1 (session.rs:903 to :909) and read times, bytes and key settings; in `open_bytes` R1 comes after the key time. The web's Version-Hash is the SHA-256 of the file's bytes (ops.rs:278), taken before the vault opens.
- **Does `weight()` now refuse a vault that opened before, and is that right?** It can, near the limit: `weight()` (change.rs:1007-1051) counts a protected value as base64 (four bytes for three), and since the read flags every Password, a Password that a file kept plain now counts that way. A vault still opens as before; a change of it may be refused (status 9) when its copy would pass the limit. That is the right answer: the save would write those Passwords protected, as base64, so the count is what the file will hold, and refusing before the seal keeps the user's file unchanged. The rest of `weight()`'s rule (the own flag alone) is the pre-existing Info row.
- **Does any reply, log or error carry a value?** No: the story adds no reply, no log, no error and no message. The over-limit refusal (the Low row of C2-R1-2) names no entry, and its fix may name the entry only by its place or its UUID (ruling L2).
- **Where each secret lives, what wipes it, which crate does crypto.** Above, before this table: `SecretString` in larsal-crypto, inside the Rust sessions; dropped and wiped there; crypto only in larsal-crypto, whose files the story does not touch.

## Verify's own runs

All at a112835d in a private clone (`source/`, tree 3d8df60d, clean) and, for the mutants, a private copy of it (`mut/`), built under compile.sb and run under run-key.sb with only the root paths changed (SHA-256 of the copies: compile.sb `252e3deb…`, run-key.sb `589952e5…`), cargo offline, `--locked`, 3 jobs, CARGO_HOME empty at the start. Each heavy step went through the lead's side lane (levers/lead-tools/side_run.sh), which waits on the marks, the load and the power. Power: AC, battery 80 %, powermode 0 at 03:08, 03:14 and 03:17 +0100 and at the end (proof/power.txt).

1. **The story's programs.** Built 02:54:35 to 03:00:01 +0100; run 03:00:41 to 03:09:04: larsal-core int04_import 12 passed, mod12 32 passed, fea08 85 passed, mod11 86 passed and 4 ignored; larsal-ffi's lib in the workspace lane (`saving::tests::`, `session::`, `views::tests::f272`) 45 passed, in the sync lane (`saving::tests::`, `session::`) 44 passed; larsal-web web_open 5 passed and 6 ignored (the jsc fixture writers), its lib 69 passed; larsal-share int08 48 passed; larsal-format document_read 114 passed and 5 ignored; larsal-cli int10 118 passed, 27 failed, 1 ignored. The 27 are its pseudo-terminal and pasteboard tests: run-key.sb denies the pasteboard service (they stop at `unexpected NULL returned from +[NSPasteboard pasteboardWithName:]`, so no pasteboard was reached) and `/usr/bin/script` gets no terminal under it. Both of the story's int10 tests passed; the whole program is part 2's (above).
2. **14 mutants**, each applied only when its anchor occurs once, its programs rebuilt, each named test run alone (`--exact`), then the file restored and the copy checked back to tree 3d8df60d. A control run first: all 15 named tests green (03:08:01 to 03:12:53). Batches 03:14:37 to 03:17:11 (proof/mut/results.tsv):

| Mutant | What it changes | Red (as wanted) | Green (as wanted) |
|---|---|---|---|
| V1 | R1 dropped in larsal-ffi `run_open` | `mod12_t36_the_mac_writes_every_password_protected`, `mod12_17_the_open_alone_changes_nothing_else` | `mod12_t36_a_reloaded_disk_version_is_protected_too` |
| V2 | R1 dropped in `open_bytes` | `mod12_t36_a_reloaded_disk_version_is_protected_too` | `mod12_t36_the_mac_writes_every_password_protected` |
| V3 | R1 dropped in larsal-web `unsealed` | `mod12_t36_the_web_seals_every_password_protected`, `mod12_t36_a_server_copy_is_protected_too` ("Demo Mail written plain") | |
| V4 | R1 dropped in `container::open` | `mod12_17_a_container_opens_with_every_password_protected` | |
| V5 | R1 dropped in larsal-cli `vault::open` | `mod12_t36_the_tool_writes_every_password_protected` | `mod12_17_the_tools_import_protects_every_password` |
| V6 | R1 dropped in `import_cmd` | `mod12_17_the_tools_import_protects_every_password` | `mod12_t36_the_tool_writes_every_password_protected` |
| V7 | no flag in `add_entries` | `mod12_17_a_new_entry_is_protected_whatever_the_vault_says`, `mod12_17_a_placed_passkey_has_a_protected_password`, `mod12_17_the_macs_new_entry_is_written_protected` | |
| V8 | `put()` without its Password clause | `ops::change::tests::mod12_17_a_new_password_comes_back_byte_for_byte` | |
| V9 | the walk skips history items | `mod12_17_passwords_always_protected`, `mod12_17_the_read_walk_reaches_every_group_and_the_bin` | |
| V10 | the walk sees only the root group's entries | the walk test, the Mac's two T36 tests, C5 | `mod12_17_passwords_always_protected` |
| V11 | the walk skips the recycle bin | the walk test | `mod12_17_passwords_always_protected` |
| V12 | the read moves the time of a group that holds an unflagged Password | C5, at saving.rs:3439, its sixth element | `mod12_t36_the_mac_writes_every_password_protected` |
| V13 | the read sets ProtectPassword true too | `mod12_17_passwords_always_protected`, the walk test, the Mac's T36 test | |
| V14 | the reader sets the flag (FMT-11.21 broken) | `fmt_11_18_to_11_22_strings` | |

All 14 as wanted; after each the copy was back at tree 3d8df60d. The times are debug builds with other agents' builds running (load about 4 to 7), so Verify draws no timing figure from them.

3. **The web's jsc harness at the top** (03:18:08 to 03:20:12; proof/jsc/): `scripts/web-jsc.sh build` (release.wasm 3,303,952 bytes, SHA-256 `8805d131b955b9dee7f22cbd86213fc22a85fa8463729969b6626f3b61e3a807`; selftest, selftest-192m and selftest-debug too), `fixtures` (the four fixture writers, ok), `browse` RESULT PASS (78 ok; browse-flags: none of 30 protected values in `vault_open`'s or `vault_tree`'s reply, and none of 21 hidden values in any of 11 replies but `entry_value`'s and `otp_code`'s) and `edit` RESULT PASS (14 ok, the native check of its sealed files included), with the private wasm32 sysroot copied from the lead's store and checked against its manifest (54 files, none bad, none extra; proof/sysroot-check.txt). vault.wasm's size: 3,301,469 bytes at the base and 3,303,840 at round 1's head in the Builder's root, 3,303,952 at the top in Verify's (the size moves with the build root's path), each far under WEB-02's 32 MiB.
4. **The clippy runs the run of record does not make** (03:21:10 to 03:21:53; proof/static-extra.txt), each `-D warnings`: larsal-ffi with `sync`, larsal-web with `selftest`, larsal-web plain and with `selftest` on wasm32, larsal-core on wasm32; all ok. Part 1's static step ran fmt, the workspace's clippy with all targets, check-vendor (PASS) and the name guard (PASS, 13,410 files).
5. **Rule 15.** levers/lead-tools/m44_meaning.py on the clone at the top against the base: MEANING PASS (proof/meaning.txt).
6. **The story's test names.** Its two commits add 13 tests and remove, rename or ignore none (proof/story-testnames.txt).

## Checker notes, judged

| Note | Judgment |
|---|---|
| Round 1: Checker 1's E4S14b-R1-C1-F1 (Low) with Sensitive Checker 2's C2-R1-1 (Medium, blocking): no test held a Password below the root or in the recycle bin | Real; closed in round 2 by R2-1 (`mod12_17_the_read_walk_reaches_every_group_and_the_bin`) and R2-2 (the Mac's T36 vault keeps an entry with its history item in a subgroup). Verify's V10 and V11 are red in them. Closed |
| Round 1: E4S14b-R1-C1-F2 (Nit): two comments of web_open.rs | Real; reworded as whole lines in round 2 (:390-392, :1531-1534), and the R7 row names F-272's own guard. Closed, no row |
| Round 1: E4S14b-R1-C1-F3 (Nit): two Password writes missing from the candidate's table | Real; added to round 2's CANDIDATE-NOTES.md. Closed, no row |
| Round 1: C2-R1-2 (Low): a Password read plain over 48 MiB is refused at the next save, and the refusal names no entry | Real; nothing is written or lost, and the same file with ProtectPassword on is refused at the base too. R2-3's sentence in the R2 row, and the open Low row in ruling L2's words |
| Round 1: C2-R1-3 (Info, pre-existing): `weight()` counts a field by its own flag only | Real; since the story no Password is affected. The open Info row |
| Round 2: E4S14b-R2-C1-F1 (Nit) with C2-R2-1 (Nit): C5 no longer compared the times of the group that holds its entry | Real; closed in m47 by le4s14bt (ruling L1). Verify's V12 is red at that new element only |
| Round 2: C2-R2-2 (Nit): the Low row's fix would name the entry by its title | Real (LD-207, rule 4); the Low row reads "name the entry by its place or its UUID, never by a protected field" (ruling L2). No row of its own |

## The open and carried rows

| Row | Where it goes |
|---|---|
| F-1475 (MOD-12.17 not wired) | Closed by E4-S14b, with its fix proof (proposed rows) |
| F-1442 (the mask rule twice) | Stays open (R7): the story changes neither view.rs nor refs.rs |
| E18-S3's share.rs `open` gives no Password its own flag | Open, Low, to the next story that edits crates/larsal-sync/src/share.rs (E18-S4); the lead's block (d), with Verify's agreement |
| C2-R1-2: the over-limit refusal names no entry | Open, Low, to the next story that changes the save's failure messages (ruling L2's words) |
| C2-R1-3: `weight()` counts by the own flag only | Open, Info, to the next story that changes larsal-web's `weight` |
| security/parity/E20-S8b-web-browse-and-search.md:155; m45's LEAD-FILINGS #1; E20-S10 part 1's C1-R3-3 with round 4's Checker 1 line; LD-1669's reason | Closed by the story (the first two with F-1475; C1-R3-3 by the creation and `put()` rules, its two tests passing; LD-1669's reason replaced by the `put()` row) |
| Critical or High | None open |

## Verify's own notes

- V-1 (Info, rows). The Builder's first LD row names every production read but one: E18-S3's share.rs `open`, which landed in the same milestone after the round was reviewed. Verify adds a sentence to that row (E18-S3's `unlock_with_part` reads through `run_open`; share.rs's own read does not yet, with the Low row).
- V-2 (Info). The wasm at the top differs from round 1's: larsal-web depends on larsal-proto, which E18-S3 changed. So Verify ran the jsc harness at the top rather than lean on the Builder's round 1 run (builds/e4s14b/r2/proof/wasm-r1); both passed.
- V-3 (Info, records). The 27 int10 tests that failed in Verify's run need a terminal or a pasteboard, which Verify's run profile denies on purpose (AGENTS.md rule 10); part 2 ran the program whole. No row.
- V-4 (Info). Every entry the reader builds and every new entry carries a Password field, so the editors' fallbacks for a missing field never decide a stored Password's flag. No row.
- V-5 (Nit, records). Lead row (f) names the jsc harness as the round's own run, read by Verify; Verify's run at the top replaces that proof in these records.
- V-6 (Info, process). Two read-only commands at the end, a process listing to confirm that none of Verify's processes was left and a read of two rows of security/findings.md in Verify's clone, ran without the brief's full `env -i` prefix; they wrote nothing and started nothing. Every build, run, mutant and write ran with it.

## Limits of this signature

1. MOD-12.17's "on read" holds for each program's own open at the top, not yet for E18-S3's share.rs read of a shared vault's version (the open Low row, E18-S4). A Password another client wrote plain stays plain in a version that the Mac's take seals, inside the encrypted vault, until a Mac's own save of that vault.
2. The case of a plain Password over 48 MiB rests on Checker 2's round 1 run (`c2_a_big_plain_password_and_the_save`); Verify read it and did not rerun it. Its code is the same at the top: larsal-format and larsal-core's settings.rs are unchanged since dbedd1e5, and edit.rs changes only by the story's one line.
3. Verify's run profile denies terminals and pasteboards, so 27 of larsal-cli's int10 tests stand on part 2's run alone.
4. Verify did not rerun the run of record or the fuzz targets (the brief); it read the three parts. No browser suite ran for this story: it changes no file of extension/, and larsal-browser's F-272 test ran in part 2.
5. Rows are proposed with this signature and written by the lead; until then the records lag the code where the rows say.
6. No timing figure is drawn from Verify's runs (debug builds, other builds running); the walk's cost figures are the Builder's of record and Checker 2's.

## Evidence

Paths under Verify's root /private/tmp/larsal-m47v-e4s14b-KzzyvVyH unless they start with builds/ (the lead's checkpoint folder, larsal-checkpoints/resume-2026-11-06/builds). The proposed rows file's hash is in FINAL-SEAL.json, with this page's and the report's.

| File | What it is | SHA-256 |
|---|---|---|
| builds/e4s14b/r2/fix.patch | the approved round 2 patch | `593b0805743bd68bbbce8027341486441f54696c76772248e539488aad7ff46b` |
| builds/records-m47/le4s14bt.patch | the lead test commit le4s14bt, whole | `42653224df20bf1962c7350c58282aac99e53573592ab53946327f40d39d92ba` |
| builds/records-m47/lead-rows.md | the m47 lead rows, E4-S14b block (a) to (f) | `cdb0c726f5be662a1bddb983d575df790353870bc9899eb9a85257de6795c9f1` |
| builds/e4s14b/brief.md | the brief: R1 to R7, C1 to C8, M1 to M7 | `7fa4bb9809994cc2492ea1bd46358bc8e50e4efceb92e94d62263b40c3da5dd9` |
| builds/e4s14b/r2-rulings.md | round 2 rulings R2-1 to R2-7 | `2b2af38bf2afc91597d30875d49903e83dc47f1f7e9422b0d4f82c8e4456cc92` |
| builds/e4s14b/r2-landing-rulings.md | landing rulings L1 to L3 | `4ebb7eb8b59d1b92b83ec401f8e56e00bf94b510a6df40306e9243d276a2f858` |
| builds/e4s14b/r2/source-seal.json | the Builder seal | `22db9ca849523b00bd7946bd465296bf0b76dd9ae2ddf42e891b0933953e56a9` |
| builds/e4s14b/r2/c1-FINAL-SEAL.json | Checker 1 seal (copy, equal to its original) | `437330f784ae4f7fda109449f93bd0e734f77f0f94e9b8b15ef5a979bc1e52f5` |
| builds/e4s14b/r2/c2-FINAL-SEAL.json | Sensitive Checker 2 seal (copy, equal to its original) | `366ea5c2917eda2a285f32aa4d75c6256b45bd33be787473472894d53ebef3a7` |
| builds/e4s14b/r2/proposed-LD.md | the Builder LD rows, adopted | `452a7bea6d72670e2133eeda4bd18b2e73f18e15a12b243dcd38f5b94f63a625` |
| builds/e4s14b/r2/proposed-findings.md | the Builder findings rows | `3dd17a5ce2227dbf77a4acaab5dd887f1e2f3b86ba6b49ea0a9972b2aeea4274` |
| builds/e4s14b/r2/proposed-cards.md | the Builder card words (no card edit) | `b7ebf67f240838ac0443f0a252960712df0892434a17b83195e30857a5d0918d` |
| builds/e4s14b/r2/proof/mutants.tsv | the Builder mutants M1 to M8b | `170ea5aab3c8c25fc42641d61d13c5bf8c9265b08080516db22cc4b96332a4ad` |
| builds/e4s14b/r2/proof/walk-probe.txt | the Builder walk cost in release | `e76f87c56a1c91e591af7979da3b7d1ba1ec30b286a1185bee4c1f081f7037ad` |
| builds/e4s14b/r1/c2-report.md | Checker 2 round 1 (C2-R1-2, C2-R1-3, the walk probe) | `bc805674931203604a5ba026f8eb4c3404d69ea22494bf33e95314fad7d5d3a7` |
| builds/e4s14b/r2/c1-report.md | Checker 1 round 2 | `8d4b3f1859c8255353523261fa1ebb888d4534690fc5ad2e66d72cce5a739c05` |
| builds/e4s14b/r2/c2-report.md | Sensitive Checker 2 round 2 | `f68a8021372ad161f30669f39e2cc2f0c6eb3839ada099535288b02133990bb1` |
| builds/m47-verify/run-facts.txt | the lead run facts: RUN PASSED | `ca8053a9eb32e70a81c770e413b5471b1e78807476fd5a32a1f17a9ed6efead2` |
| builds/m47-verify/note.txt | the lead note to the Verify agents | `8d83933ba646932cdda9b4a7033a0c8c5030bbdacb4bab2a270f564ba75e6e9f` |
| builds/m47-run/part1/summary.json | part 1 summary (equal to its root) | `87b518801dae9530d693d16e52d35408d2954d60cd5452a4dcc318af28fc641c` |
| builds/m47-run/part1/run.json | part 1 run (equal to its root) | `83edb97d5c1c48f1a4b49c244b9b1208b0157fd9f7a5f17fffc7f1f5e91e30d1` |
| builds/m47-run/part2/summary.json | part 2 summary (equal to its root) | `92eb09268c3e32be90cf27bb074bf881febcf38092625d4cf67257469b5d63c8` |
| builds/m47-run/part2/run.json | part 2 run (equal to its root) | `2dedefc3b5237e04b5fe23ca8c481be9c829c5402fb04b67f6145ac69c56a578` |
| builds/m47-run/part3/summary.json | part 3 summary (equal to its root) | `3180a527a6977da6fb8c2668c587add2d959d2f91a9a3953a3729f0626ebe6f6` |
| builds/m47-run/part3/run.json | part 3 run (equal to its root) | `196872a7cbf820593af0ae86173fba9dbc1bac0a34df8452439badad92070e34` |
| profiles/compile.sb | the guard build profile, root paths changed only | `252e3deb4ac31fa3eb548a259560cd175bbcc7e90ced0e758eb95847036bad96` |
| profiles/run-key.sb | the guard run profile, root paths changed only | `589952e5b2269e1910f9f611c6671d0a9f4c8f3efbda13b2ee13f6070f9cdf9c` |
| proof/cited-lines.txt | every cited line at a112835d | `e9cfc3987194215c8f54210b7494f175fccfec90df850d51246d5fd5a9f23b17` |
| proof/commits.txt | authors, committers, trailers, messages | `d4bb0b1c19bcb832519d70a194ace8c4a5131f94ba1e2824cc75ed9bd951cbcc` |
| proof/meaning.txt | rule 15, MEANING PASS | `7fe0d38114d84fdaa7386b7f1a7cbb367626735ebdb9fb954181d3a4dcd49e90` |
| proof/part1-check.txt | part 1 against its root and copy | `f3af52749c7e549ee7e9ad8499e2c83878d0837aa133545c9e753ba31825d2eb` |
| proof/part2-check.txt | part 2 against its root and copy | `fdccf77d9274a8cff9785c88e9b29edfa8030931f8e12626d3a6a35c561baa33` |
| proof/part2-crash.txt | part 2 crash report classes | `7267075ea701308e3f87d567a991490159d66a0163c78c67c8ce1d1f37055f85` |
| proof/part2-storytests.txt | the story tests and changed crates in part 2 | `fe8435ada999f20f857ff4f925152e1e2813b546c8d8ed56369cad19b7ec71af` |
| proof/part3-check.txt | part 3 against its root and copy | `cd8a084ca7fd4233adae384ce340008f441c3c1d2ad279bb26cac0dc143bae91` |
| proof/part3-fuzz.txt | part 3 fuzz routes against routes.json | `17986679d4ee78b827ecff95959c30fedf4345fcb728e2bbf6485471176509f4` |
| proof/pickcheck.txt | the pick against the patch, le4s14bt whole | `8bec78628205c859d7e62e11f8732765dc7af289a55263018ff9a5a25bbaa49f` |
| proof/power.txt | power at the end of the checks | `a293c870d56fec4f216fa09c6d13eef7e2bf4e349105858cdb844b665d27d3f1` |
| proof/seals.txt | the three seals | `7766e541848cd4b439925fc820af6877e458a2a438cff7ecf82811cc7b3163a5` |
| proof/static-extra.txt | the five extra clippy runs | `6485b37c2f0443dc7b2dcb35a08d8e20d97a5f740fd8f17021b3e9fd614a7fa9` |
| proof/story-testnames.txt | the story test name diff | `1e005f3cd72e05a5cf3dd2956d7e4fb4fdd33f6b03161358e3609f427daabe76` |
| proof/sysroot-check.txt | the wasm32 sysroot against its manifest | `59a127d3c8ac3f247f396807b3e628255cc8eaaa6ec5bbe27bbc73f479f40c30` |
| proof/tablescheck.txt | the tables commit | `2e3d8fc9b2f1676bf0ca7789ca576ce040bd250cc9869a340175ed976dfa850f` |
| proof/mut/results.tsv | the 14 mutants, red and green | `32a33abfd575b260a93cbd76cf059b1377a3d39ed731a40897effa271bb5663e` |
| proof/mut/control.log | the mutant control run, 15 green | `1fdf1af047b4ca3907806a4a6704c7ab8f16fbf59e23523d0dbf332ae98e2789` |
| proof/head/cli-int10.txt | Verify run at the top: cli-int10 | `bae4ead891f208b7aeab3fe49ac39f53018278b05d8acbf5bdf234b7ea4a8159` |
| proof/head/core-fea08.txt | Verify run at the top: core-fea08 | `065a1a21fef6d4870ef240c6831c430dd14fdcc58447be5a33079241b5752453` |
| proof/head/core-int04_import.txt | Verify run at the top: core-int04_import | `214e402c5db5a847611bf3ddceac004eb8bfecb127f5ff1ef3e0cc76c7402cb6` |
| proof/head/core-mod11.txt | Verify run at the top: core-mod11 | `a8ccc8b21652967f0a7ab86ca974bbf8f797921c6bdbbd22533103ef0d0c6140` |
| proof/head/core-mod12.txt | Verify run at the top: core-mod12 | `b940dd4095208616389a55b2a60f7e8609e5f425858b8c670519a35d6800d5be` |
| proof/head/ffi-larsal_ffi.txt | Verify run at the top: ffi-larsal_ffi | `af155006b5fbdb600d189d040173b0004adce7871dda44d1dd44818a136348d8` |
| proof/head/ffisync-larsal_ffi.txt | Verify run at the top: ffisync-larsal_ffi | `4c55faf9671fd19da6900e37fd3b4ca1eb503ec0acd8becc754e287a470d0457` |
| proof/head/format-document_read.txt | Verify run at the top: format-document_read | `488474a51cb71041c9a28aa3c933e7292952d74b6e302ed5dac15045f3cf9ea2` |
| proof/head/share-int08.txt | Verify run at the top: share-int08 | `39d702277a8215c13244a0c77cc96419092351a4a7308b75583650843cb5de4f` |
| proof/head/web-larsal_web.txt | Verify run at the top: web-larsal_web | `aa99a131cde8d8920a250c716a8dc8da0a98ff8aec0bf4caf7b4bcfff286c4b9` |
| proof/head/web-web_open.txt | Verify run at the top: web-web_open | `3bcb816c2f86caf4fe55cfb82bdc2884fbcbb561c1a3a0fdd596f7ca0f6a6f01` |
| proof/jsc/browse.txt | web-jsc.sh browse | `ec2e672110411a502bff2358fb1befea9395aa6251ee2355d31440c13fc67447` |
| proof/jsc/build.txt | web-jsc.sh build | `a52bef85c30906e56f5d4a55635d55f85c9ee30db77b4770b442809257506cb1` |
| proof/jsc/edit.txt | web-jsc.sh edit | `626bc94f35a980a51907409cc130213c753bac972ca2a90718bc95a9165bf6c1` |
| proof/jsc/fixtures.txt | web-jsc.sh fixtures | `db0fb536e94bad280e87a424325ccbe57ffc792df380218c838b021b50a73808` |
| proof/jsc/head.txt | the jsc harness at the top, RESULT PASS | `8d23304a38d1105a1976dedb6b2d7d5d6403c53b91b11aaed7e2f1d4aad8e615` |
| proof/jsc/wasm.sha256 | release.wasm at the top | `a51dedab416c9e66790e833fe0dc6d969df59fb4523c93613509a86a2decafb9` |
| bin/mutants.py | Verify script | `b3ef13f5cdeb50b5b49f28e29cb9224b1238ba83f8ed53de4650466bf42aafd0` |
| bin/partcheck.py | Verify script | `ca72d5d98e5f53d88b4df90f15f4f70dd2ec5cbcdbeea46e142942719d2c93c5` |
| bin/pickcheck.py | Verify script | `4dd53cc374dc73f95b365db5f24d0370158a42faf74cb1e1bea7a82b47eade19` |
| bin/storytests.py | Verify script | `d592565e1b34b3f8eee460d7001c35e84aacca5022d8973f5791b2935a5b262b` |
| bin/tablescheck.py | Verify script | `c2330997eeb5c50eb6b215f1998037609df462516c7c1cbd8e17b1d22d8fb23e` |
| bin/build-head.sh | Verify script | `9f71fb51b702e3efbbd1b39d4871e1e2fff23c1aa681ecf418b6b82daba9faf3` |
| bin/jsc-run.sh | Verify script | `d99cfb412afb9762f8e107ee28162f95506d0bfd1e1597753fad92a7446ee9bf` |
| bin/mut-batches.sh | Verify script | `91efc7d8fbad9a2a31e2061b6621bd8844db98617459ee2d0fa1080efa13706b` |
| bin/rt.sh | Verify script | `bfdcd4354dde4d296ae5b116ba632f96c2ed7b7cc5dfdfe89b145ab2333a0a34` |
| bin/run-head.sh | Verify script | `91ad7fed47e7dec9ef4e20e2be7b538e97c9f58990581a5485d927d5ab7723e4` |
| bin/static-extra.sh | Verify script | `50aabd8c4f2f49e70407599a543ef7ffb298de95952adf5ead8a498e209f664e` |

## Report end

- Story: E4-S14b.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E4-S14b-passwords-always-protected.md`.
- Proof: this page; commit `a112835defa7082e360aa365ab3dd9f30fdeb39b`; the run of record of a112835d in three parts, each Overall PASS (builds/m47-run/part1 to part3, read against their roots); the story's 13 tests ok in part 2 and in Verify's builds at the top; Verify's 14 mutants each red in their named tests; the jsc harness RESULT PASS at the top; the five extra clippy runs ok; MEANING PASS.
- Open: the rows above, none Critical or High.
- Next step: the lead puts this page at `security/parity/E4-S14b-passwords-always-protected.md` and, in E4-S14b's records commit, sets its status line, adds the LD and findings rows of E4-S14b-proposed-rows.md and the status of the three records rows it closes, and runs the name guard.
