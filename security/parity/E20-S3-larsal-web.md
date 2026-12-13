# E20-S3 larsal-web: Verify sign-off

Story: E20-S3 (plan/epics.md:610 to 612, its card and Checks line), with the builder's proposed cards (builds/e20s3/r2/proposed-cards.md, sections 1 to 11) and the lead's round 2 rulings R2-1 to R2-7 (builds/e20s3/r2-rulings.md), as both Checkers judged their closures. Cards: WEB-01.2, WEB-01.3, WEB-01.4, WEB-01.5, WEB-01.9, WEB-01.10, WEB-01.11, WEB-01.17 with WEB-01 T03, T04, T10, T25 and T26; B14, B15, B16, B27; CRY-05.17 with CRY-05 T27c and T27d; LD-862, LD-864.
Date: 2026-12-13.
Role: Verify. It proved from a private clone that the pick on candidate-m42 is the round 2 patch both Checkers approved, and that the tables commit adds and moves only what the two picks and the lead's named fixes need. It read the lead's two-part run of record of the candidate's top and checked the story's tests by name in it. It built the wasm side itself at the top with the candidate's scripts/web-jsc.sh and the private sysroot, ran every jsc mode the story needs, and made its own T27d work file from a copy without the wipe. It ran eight mutants of its own in a private copy, judged every Checker note and carried row, and checked every anchor of the proposed card words against the candidate.

**Result: SIGNED WITH LIMITS.** The pick on Main is exactly the round 2 patch both Checkers approved. The tables commit adds E20-S3's three program rows and two route values and E18-S2's four fuzz route rows, and moves only the pins of paths the picks and the lead's named fix changed. The two-part run of record of 5252718e passes with 0 names lost and 0 newly ignored, and every larsal-web test is ok in part A. The run has no wasm lane, so the wasm side rests on Verify's own runs at 5252718e: abi 11 ok, selftest 194 ok with Verify's work file, T25 on the debug build 28 ok, t10cap 9 ok, and the 64 MiB unlock in jsc. Verify's eight mutants are each red in the check named for them, MA2 and MA3 only under Checker 2's probe2.js as C2-1 says. The controls are green. The limits: no wasm lane in the run (card 8); Verify's timings were taken on battery, so the AC figures of record are the builder's and Checker 1's on fed73dc4; Verify did not run headless Chrome or the 1 GiB and 4 GiB sweep vaults. The open rows below are Low, Info or Nit, each with a target. None is Critical or High, and none blocks.

vault.wasm is larsal-web built for wasm32-unknown-unknown, by scripts/web-jsc.sh only, with the private wasm32 rust-std of the pinned 1.99.1 toolchain as its sysroot. It has exactly three imports (`larsal.random`, `larsal.now_ms`, `larsal.zone_offset`) and nine exports (`memory`, `alloc`, `free`, `reply_ptr`, `reply_len`, `reply_free`, `vault_open`, `vault_tree`, `lock`). Every random byte comes from the page's `random` import through getrandom's restored custom backend into `larsal_crypto::random`, at most 65,536 bytes a call. A failed call zeroes the draw and fails it, so the operation gives status 7 with no reply and nothing kept, never zeros. An Argon2 vault over the session's ceiling, or one whose memory the page cannot reserve, gives status 4 before any key work, with no lock and no memory grown. CRY-05.17's secret calls run in place under the same 768 KiB stack wipe. abi.rs is the only file with unsafe code.

## The whole difference

| Item | Result |
|---|---|
| Base | Main 5f470406d8a5b36cc68722c915108d3d7ef11c8d (after m41). The reviews ran on d0baf3b4fb63eafb087a11add59e35a4298b15fb |
| Commits | Six on Main, in order: E20-S3's pick `3f9273a80bb55cac3a8be8a27a76da254d9b85cb` (parent 5f470406, 22 paths); E18-S2's pick `91d27f9a31bbce26b6b497e700357bfbff574023` (36 paths, none of E20-S3's); the lead's fixes `7e67cffe103f9a294852c28251f04cd2a88cbffc` (custody words, 1 path), `6eef430a11d466b4a19282f76cd1922fadeddda2` (private names, 314 paths) and `f10d6efce5cd89b81e208b1ddfde1afad5b388f7` (card seams, 2 paths), none of them on E20-S3's paths; the tables `5252718e0d74875966db77f5b63f9330f9db8e3c` (3 paths, tree d65f7820250e97468cd57e4a0773a9971bde71ef). Author and committer of each: Joseph Demirian (the owner's name only); `%(trailers:only)` empty; no tool or agent word in any message |
| The reviewed patch | Round 2 fix.patch, SHA-256 `ee7ebfd585c45ee306c905a470c788ad8cd61ae7b66bc1036a1e563147bbfa97` (head fed73dc43e218cbed977ed471127e1ad30f0fea6 on d0baf3b4); round2.patch `a02ee3b0e5d9576b80932589d35846ede15ebfc5c78fb1210cf46334849d02fe`; the bundle e20s3-r2.bundle (`a97480c419bfa5240221d0455a9d163882239f85bb6dfbd44091915e5cb63cd5`) verifies and gives ref e20s3 = fed73dc4, tree b01b115c. Checker 1 and Sensitive Checker 2 of round 2 both APPROVE_EXACT_CANDIDATE |
| Seals | Checker 1 `6f2157d99d6d3816460c188df1871246e78f66dd7b1a0cd4cb9f77f5591cdd07`, Checker 2 `50a042155e5d935f923fc8ab77c41dcb2492d99ab1ea681a12fc254e187e48bf`, the builder's source-seal.json `44030c8a5e24eb4b45b293f3e2aba9e00beecdb070dbcc94e9c7e1e18cb04205`: each the same in /private/tmp and in its checkpoint copy, and each names fed73dc4 and tree b01b115c |
| Patch on its base | `git read-tree d0baf3b4`, `git apply --cached --binary fix.patch`, `git write-tree` in a private index: `b01b115c00c45ba9dc1d8f5e3ba9de3f05394e24`, the approved tree |
| The pick is the patch | The pick changes exactly the patch's 22 paths (both lists sorted and cmp equal). The 20 paths Main did not change after d0baf3b4 carry the approved blob (mode and blob at 3f9273a8 = at b01b115c). The 2 paths Main also changed carry exactly the approved change lines: Cargo.lock 10 (larsal-web's package only) and Cargo.toml 5 (R2-7's comment). 5252718e equals the pick on all 22 paths |
| Tables | 5252718e changes only scripts/guarded/tables/. programs.json: exactly three rows added, each `{"classes": [], "profile": "harness-runtime-base.sb"}` (workspace:larsal-web/deps, /larsal_web, /web_open); none removed or changed. routes.json: six leaves move. check_sh_sha256 goes from 9ea64742…0aa0d to `6460b824a804a024d6239c8991de329e75c15df5b1b2c1e09142285a35694d01`, the SHA-256 of scripts/check.sh at 5252718e. functions/unsafe_count equals check.sh's function there (1,419 characters). E18-S2's fuzz_routes and fuzz_bins rows are added for proto_members (`0b087805a7eddef0491eb20ef976e0fbede41f119c7d59abd175f0f3ddc586f3`) and proto_group_routes (`83819123859f05c5b050d16d6f9e6458155cca9695ae88df7017f615b2ace3d7`); each route value is its target file's SHA-256, and each bins block is in fuzz/Cargo.toml. fuzz_cargo_rest_sha256 is unmoved, and the fuzz routes go from 41 to 43. pins.json: same top keys; reviews gains only m42; reviewed_commit f10d6efc. Its 69 rows and 12 byte checks are neither added nor removed. 22 pins moved in 12 rows, each to the path's hash at f10d6efc, for a path the picks changed or the lead's fix 7e67cffe changed (crates/larsal-folders); no pin is left behind on a changed path. native-expected.txt (`633 19`) and needs.json are unmoved from Main. No grant is added or widened |

## The run of record: 5252718e, two parts

| Item | Part A `--only static,rust` | Part B `--only native,docs,fuzz` |
|---|---|---|
| Root | /private/tmp/larsal-gc-5252718-nISZ | /private/tmp/larsal-gc-5252718-OIKV (`--part-of` part A's root) |
| Overall | **PASS**, tool exit 4, 0 failures | **PASS**, tool exit 4, 0 failures |
| Commit and tree | 5252718e, tree d65f7820 | the same |
| Tool | 23 tool files; their SHA-256 equal in both parts and to scripts/guarded at 5252718e (digest `3df736372db6663348d5dc0a2871ee9c571875e15a499cd3c519c915540f3507`); custody 0 changed; tool drift none | the same |
| Steps | source 0, static 0, rust 0; native, docs and fuzz not requested | source 0, native 0, docs 0, fuzz 0; static and rust not requested |
| Time | 2880.9 s of the owner's 3600 s cap, hold wait 0.0 s | 1360.8 s, hold wait 90.0 s |
| Grants | 69 rows read, 0 withheld | 69 rows read, 0 withheld |
| Lanes | static exit 0, 1043.2 s; rust exit 0, 1830.5 s | native exit 0, 795.5 s; docs exit 0, 209.0 s; fuzz exit 0, 439.7 s |
| Static | 19 of 19 steps rc 0; names PASS (12,712 files, 19 vault files by name only); unsafe count 789 in 22 crates (larsal-web 19, V-1); check-vendor PASS; server-blind PASS; advisories, bans, licenses and sources ok | – |
| Rust | 6,416 passed, 0 failed, 174 ignored, 207 of 207 programs: workspace 5,034/0/141 (180), sync 955/0/26 (18), net 94/0/7 (2), release 288/0/0 (6), release-browser 45/0/0 (1). The 3 ignored tests, run alone, passed: `cry05_17_pq_stack_depth` in the workspace lane (9.464 s) and in release (4.816 s), and ssh_stack_wipe (4 passed) | – |
| Swift, APP-09, docs, fuzz | – | Swift: log 633 tests in 101 suites, passed; bundle 633 passed, 0 failed, 0 skipped; database 633 cases, 798 runs, 633 ok. APP-09 19 passed. Both equal BASE's native-expected.txt (633 19). Docs 26 passed. Fuzz 43 routes, all exit zero, fewest runs 1,194: m41's 41 and E18-S2's proto_members and proto_group_routes |
| Test names | test-names-706d0c1.json (SHA-256 `b9acb8517e94e055ff915f4bf92bead847637d7f7a4c77ddca5aeb33a58695c7`, m41's parts A and B): 6,494 compared, 0 lost, 0 newly ignored, 0 waived, 96 new; waivers-m42.json (`5dfb7eea569f08152629178e59b618d41d00a36ebb400a3eb47f2881b0750dca`) 0 rows | 678 compared, 0 lost, 0 newly ignored, 0 waived, 0 new |
| Crash reports | 8 new during the run: 2 on purpose (`guard_child`, `prompt_child`); 6 from node, which the tool did not count as the run's own; own and not on purpose: none | none |
| Power | The lead's note: 57 %, discharging, powermode 2 at the fill (the owner's rule: AC, or battery at 40 % or more) | the same note |

## The story's tests by name

| Check | Result |
|---|---|
| larsal-web's programs in part A | 16 names: 15 ok, and `web_open::e20_s3_jsc_fixtures` ignored by design (the fixture writer that scripts/web-jsc.sh runs; Verify ran it: 1 passed). lib (10 tests): `host::tests::e20_s3_b16_a_failed_draw_zeroes_everything_and_stops`, `e20_s3_b16_random_draws_in_chunks_of_at_most_65536`, `f1072_the_web_host_never_calibrates`, `f1078_now_ms_is_clamped_to_the_civil_range`; `ops::tests::e20_s3_web01_10_ceiling_and_reservation`, `e20_s3_web01_11_tree_lists_list_text_in_tree_order`, `e20_s3_web01_3_out_of_order_is_status_7`, `e20_s3_web01_4_fields_read_exactly`, `e20_s3_web01_4_format_errors_map_to_statuses`, `e20_s3_web01_5_vault_protection_hides_titles_and_user_names`. deps (2): `e20_s3_b14_larsal_web_names_four_crates`, `e20_s3_b16_only_larsal_crypto_names_the_random_crate`. web_open (3 and the ignored one): `e20_s3_r2_1_read_path_draw_files_open_natively`, `e20_s3_web01_10_ceiling_refuses_before_key_work`, `e20_s3_web01_9_vault_open_order_and_statuses` |
| The shared files' tests | larsal-format `write_version::cry_03_t11_one_random_source` ok (AT-B04's one exception); larsal-crypto `pq::tests::t09_no_standalone_half_in_the_api` ok (its list names `seal_scripted`); `pq::tests::cry05_17_pq_stack_depth` ignored in the totals and ok when run alone, in both lanes |
| The builder's names | Every test the builder names is in part A with the builder's state |

## The ABI: three imports and nine exports

| Import or export | WEB-01 rule | What the code does (5252718e) | Proof at 5252718e |
|---|---|---|---|
| `larsal.random(ptr, len) -> i32` | WEB-01.3 (at most 65,536 bytes a call, B16); a failure fails the operation closed, status 7 | Declared in the extern block (abi.rs:33-37); `draw` (abi.rs:96-100) calls it over the chunks `host::fill_chunked` gives, and only a return of 0 is a filled chunk | jsc abi: exactly three imports, from `larsal`; selftest: "a 3 MiB draw takes 48 calls of 65,536 bytes", `MAX_RANDOM_CALL 65536` |
| `larsal.now_ms() -> f64` | WEB-01.3; F-1074, F-1078 | `host::clamp_ms`: NaN and below 0 read as 0, above 9999-12-31T23:59:59.999Z as that instant; larsal-format's `Clock` for the open and `vault_tree`'s "now" | jsc abi: "no clock but now_ms"; `f1078_now_ms_is_clamped_to_the_civil_range` ok |
| `larsal.zone_offset(ms) -> i32` | WEB-01.3 (for E20-S8b's `Zone`) | Imported; not called in E20-S3 | jsc abi |
| `memory` | WEB-01.3 | The linker's memory, no maximum in release.wasm; the stack first (1 MiB) | jsc abi; the 192 MiB test build's maximum is 3,072 pages (t10cap) |
| `alloc(len) -> ptr` | WEB-01.3, WEB-01.4 | `try_reserve_exact(len)`, zeroed, kept as a `SecretBytes` by address; 0 for a length of 0 or no memory | jsc abi: "alloc(0) is 0" |
| `free(ptr, len)` | WEB-01.3, WEB-01.4 | Takes the `SecretBytes` out of the map and drops it (wiped); any other pointer does nothing | probe2 control 7 ok; MA2 green in every harness mode and red under probe2 (C2-1) |
| `reply_ptr() -> ptr`, `reply_len() -> len` | WEB-01.3, WEB-01.4 | The last reply's address and length, 0 for none | jsc abi: "no reply after a status 7" |
| `reply_free()` | WEB-01.3, WEB-01.4 | Drops the reply (`SecretBytes`, wiped); a new operation frees an unread reply first | probe2 control; MA3 as MA2 (C2-1) |
| `vault_open(ptr, len) -> status` | WEB-01.3, WEB-01.4, WEB-01.9, WEB-01.10 | Drops the vault before (ops.rs:145), then in order: the signature and the wrap (3), the header and the reservation (4, ops.rs:182), the master password read into a `SecretString` (ops.rs:187), the open (2 for a password that does not open it, 5 Unsupported, 7 a failed draw); keeps the vault only on status 0. Without an account it gives 7 (account_unlock is E20-S7's) | selftest: 2, five 3s, 1 (a weak ETag), 1 (one byte short), 1 (a freed buffer used again); T10 part 1; the failing random import over the read path |
| `vault_tree(ptr, len) -> status` | WEB-01.3, WEB-01.5, WEB-01.11 | The open vault's listing in tree order; never a password, protected value, passkey field, one-time password secret or attachment byte | Listing parity: personal 9 groups and 25 entries (7 with a code, 1 expired), rich 7 groups and 10 entries (1 with a code, 1 expired), equal to the native walk entry by entry; T26: none of 220 (personal) and 57 (rich) secret values, raw, hex or base64, in either reply |
| `lock(ptr, len) -> status` | WEB-01.3, WEB-01.17 | Drops the vault and the account; an input gives 1 | jsc abi: "lock: 0", "lock with an input: 1"; selftest: "lock drops the vault", "lock drops the account: vault_open 7" |

release.wasm has no `st_` seam: the 19 seams exist only with the feature `selftest`, and the jsc abi mode reads exactly the nine exports. It has no `__getrandom_v03_custom` export either, because scripts/web-jsc.sh, the build's wasm linker, drops that one `--export` (F6).

## The random path, failing closed

| Step | Code (5252718e) | Proof |
|---|---|---|
| The one door | `.cargo/config.toml` sets `getrandom_backend="custom"` and `curve25519_dalek_bits="64"` under `[target.wasm32-unknown-unknown]` only. larsal-crypto re-exports getrandom's error as `larsal_crypto::random::BackendError` (random.rs, one `pub use`). Among crates/*/Cargo.toml only larsal-crypto names getrandom, and larsal-web's tree has getrandom 0.4.3 only under larsal-crypto | trees.log: `cargo tree -i getrandom` for wasm32; tests/deps.rs's two tests ok in part A |
| The backend | `__getrandom_v03_custom` (abi.rs:74-92) zeroes `dest`, then `host::fill_chunked(dest, draw)`: chunks of at most 65,536 bytes; at the first failed chunk all of `dest` is zeroed and the draw stops; then `Err(BackendError::new_custom(1))` | host tests `e20_s3_b16_*` ok; jsc 3 MiB draw in 48 calls |
| To a status | larsal-crypto gives `Error::RandomSource`; larsal-format's read path gives `Reason::RandomSource`, then `Io`; ops.rs:247 maps `Io` to 7 | selftest: with a failing import every drawing export gives 7, no reply, the import called, and nothing kept |
| The read path's draws (R2-1) | `fresh_id` (read.rs:719, `random::uuid_v4`) from read.rs:1292 (a custom icon id seen before), :1499 (a group with the zero id) and :1563 (an entry with the zero id); `random::bytes(4)` at read.rs:1937 (two attachments of one name); no other random call in read.rs | selftest: draw-icon, draw-group, draw-entry and draw-attachment each give 7 with a failing import, `vault_tree` 7 afterwards and no zero-made value in memory; a scripted draw is the value the vault keeps; draw-none draws nothing |
| The table both ways | harness.js's `EXPORT_DRAWS` lists every function export with its drawing path; the harness compares it with the module's own exports and with the import's call log | jsc abi: the release exports that draw: `["vault_open"]`; selftest: 27 function exports all in the table |
| Undone | MR1c (the backend returns Ok with the zeros): random mode red, 16 FAIL. MR1d (vault_open left out of the table): abi red (2 FAIL) and random red. MR1d-null (vault_open marked as never drawing): abi and random red | proof/10-mutants.tsv, proof/11-mutant-fails.txt |

## The reservation and the ceiling

`ops::reserve` (ops.rs:218-237) passes AES-KDF. For Argon2, memory × 1024 over the session's ceiling is status 4 (TooCostly). Under the ceiling it calls `Vec::try_reserve_exact(memory + 1 MiB)`, where a size that `usize` cannot hold or that the allocator refuses is status 4 too, and drops the block at once. So the allocator has grown memory before the KDF runs, and nothing is kept on a refusal. `format_status` maps `TooLarge(KdfCost)` to 4 and `Unsupported` to 5 (ops.rs:244-245). `WEB_ARGON2_MAX_MEMORY` is 256 MiB until the lead writes LD-864's figure.

| Check | Result at 5252718e |
|---|---|
| T10 part 1 (selftest, 256 MiB test ceiling) | t10-256m (t=2, p=8) status 0, 291 ms, memory 66 to 323 MiB; t10-512m status 4, 2 ms, memory not grown; t10-aes status 0, 57 ms; t10-64m-t40 status 0, 1294 ms |
| T10 part 2 (t10cap on selftest-192m.wasm, default 256 MiB ceiling) | memory maximum 3,072 pages; t10-256m status 4, no trap, no reply, memory 1,179,648 bytes before and after; no lock: the same account opens the 64 MiB vault next; `lock` 0, then `vault_tree` 7; the account given again, the 64 MiB vault opens. 9 ok |
| Undone | MR2a (the `try_reserve_exact` block removed): t10cap red, status 5 instead of 4, which is C1R2-04's path |
| The top (C1R2-03) | On wasm32 `isize::MAX` is 2 GiB − 1, so `try_reserve_exact(2 GiB + 1 MiB)` is a capacity overflow and gives status 4, and a 2 GiB Argon2 block cannot be one allocation at all: 1 GiB is the largest power of two that can open |

The measured values per browser (WEB-01 T10's table; the sweep runs with a 4 GiB ceiling, each open in a fresh instance):

| Vault | jsc, the builder, fed73dc4, AC, powermode 0 (3 opens, median) | headless Chrome 160.0.8158.0 (pinned 1742560), the builder, fed73dc4, AC, powermode 0 (3 opens, median; a fresh browser per open) | jsc, Verify, 5252718e, battery 41 %, powermode 2 (1 open) |
|---|---|---|---|
| 64 MiB | 0.086 s | 0.101 s | 0.082 s, memory 1,179,648 to 69,402,624 bytes |
| 256 MiB | 0.312 s | 0.350 s | 0.281 s (t10-256m), to 270,729,216 bytes |
| 512 MiB | not measured | not measured | 0.304 s (t10-512m), to 539,164,672 bytes |
| 1 GiB | 0.697 s | 0.738 s | not run (no fixture written: LARSAL_WEB_SWEEP's vaults) |
| 2 GiB | not opened: no fixture; it cannot open on wasm32 (C1R2-03) | the same | – |
| 4 GiB | status 4 each time, memory not grown | status 4 each time, memory not grown | not run |

The largest measured passing value is 1 GiB in both browsers (builds/e20s3/r2/proof/r2/timing/, chrome-sweep/, chrome-sweep3x/; the builder's figures on AC, 2026-12-08). Verify's opens at 5252718e show the same path on the landing tree up to 512 MiB.

## T25: the stack wipe on wasm

On wasm32, larsal-crypto's `scrubbed_thread` (secret.rs:138-143) runs the work in place under `scrubbed_words::<PQ_SCRUB_WORDS, T>`, the same 768 KiB wipe below the caller, and returns `Ok`; a panic aborts and traps (LD-862, WEB-01.2).

| Check | Release jsc build (selftest of record) | Debug jsc build (t25) |
|---|---|---|
| T27c, after each step (the key pairs, identity_public, composite_sign, xwing_public with seal and open) | K 0 times, each of the three seeds once; after the keys are dropped, each seed 0 and K 0; after `lock`, each seed 0 | the same |
| T27d, the wipe's reach below the mark | 786,443 to 790,923 bytes, each at least 1.25 × the work's depth; the lowest byte written is above 0 (inside the stack) | 786,507 to 791,163 bytes, the same checks |
| The work's depths (Verify's copy without the wipe, `scrubbed_words::<0, T>`, built by the candidate's script at 5252718e) | st_identity_keypair 446,667; st_xwing_keypair 52,763; st_identity_public 446,667; st_sign 447,819; st_kept_xwing_public 52,779; st_kept_seal 47,355; st_kept_open 62,955 (the builder's round 1 file but for st_kept_seal, 48,171 there: C1R2-02) | 400,787; 49,867; 400,707; 376,755; 49,771; 40,795; 52,107 (equal to the builder's debug file) |
| The copy without the wipe | nowipe finds K after identity_public and after composite_sign (`[0,1,1,0]`); its T25 run (the wipe expected) is red, 11 FAIL (M15) | nowipe finds K the same way |
| Without the work file (C1R2-01) | selftest gives 186 ok and 1 FAIL ("T27d: the work's depths from the copy without the wipe"), RESULT FAIL | – |

## abi.rs: the unsafe and its notes

abi.rs is the only file of larsal-web with unsafe code. Its lints are `#![allow(unsafe_code)]` with `#![deny(clippy::undocumented_unsafe_blocks)]` (abi.rs:16-17), and the crate denies unsafe code (`#![deny(unsafe_code)]` lib.rs:21, `[lints.rust] unsafe_code = "deny"`). host.rs:4, ops.rs:15 and selftest.rs:17 forbid it, and every other mention of unsafe in the crate is a lint attribute or a comment. abi.rs's 11 unsafe sites each carry a `// SAFETY:` note, 11 notes in all:

- 3 unsafe blocks: `write_bytes` (abi.rs:84), `from_raw_parts_mut` (:87) and the `random` call (:99);
- the `unsafe extern "C"` block (:33);
- 7 `#[unsafe(no_mangle)]` attributes: the backend (:73), the five fixed exports (:105, :121, :128, :139, :146) and the macro's (:181), which expands for 3 release names and the 19 jsc seams.

`grep -c '// SAFETY:'` finds 12 lines because the module doc at abi.rs:3 names the form. Verify read each note against the code: each is true.

- **Pointers.** A pointer is only a key of the buffer map, and a length must equal its buffer's length.
- **The backend's two blocks.** They write and slice exactly the `len` bytes getrandom passes.
- **`draw`.** It passes a live chunk of at most 65,536 bytes.
- **Export names.** Each is defined once.

clippy's undocumented-unsafe-blocks lint holds the 3 block notes (Checker 2's MU3 and MU3b red). The 8 notes on the extern block and the attributes rest on review (MU4 to MU6 green: C2-4). check.sh's unsafe step counts larsal-web 19, not 0: cargo geiger reads the wasm32-only abi.rs as unused code, and the case line accepts any count (V-1).

## Figures: the 64 MiB unlock and the size

| Figure | Who and build | Power | Value |
|---|---|---|---|
| 64 MiB Argon2id demo vault (personal), jsc, 5 opens each in a fresh instance | Verify, 5252718e selftest.wasm, 2026-12-13 13:24:12 | battery 44 %, discharging, powermode 2, load 6.01 | 90.3, 75.9, 76.4, 73.4, 74.5 ms; median **75.9 ms** (on battery: not of record) |
| the same, jsc | the builder, fed73dc4, 2026-12-08 21:04:56 | AC, powermode 0, load 8.13 | median **72.6 ms** |
| the same, jsc | Checker 1, fed73dc4, 2026-12-13 00:59:45 | AC, 29 % charging, powermode 0, load 7.92 | median **73.4 ms** |
| the same, headless Chrome 160.0.8158.0 (pinned 1742560, extension/test/driver.py) | the builder, fed73dc4, 2026-12-08 21:04:20 | AC, 84 % charging, powermode 0 | median **72.1 ms** |
| the same, headless Chrome | Checker 1, fed73dc4, 2026-12-13 01:00:47 | AC, 30 % charging, powermode 0, load 6.76 | median **70.9 ms** |
| vault.wasm (release.wasm, no wasm-opt) | Verify, 5252718e | – | **814,834 bytes**, SHA-256 `eb4f80a3590836a0c2436edc8ecff27073d72d381ae3ac31daf5c398e6f0d70c` |
| vault.wasm | the builder and Checker 1, fed73dc4 | – | 813,602 bytes, `c276a2469c7815dde0dd102a6026f72116e38a2be72cdbb3cd3980aa69ce579b` |

The two vault.wasm files differ for two reasons. Main's larsal-crypto and larsal-format moved after d0baf3b4 (E7-S5's sign.rs, larsal-format's payload.rs). And the build folder's path is in the file: 46 strings name the clone's folder, all under vendor/ (C2-5). Verify's control copy, built in a folder 4 characters longer, is 815,010 bytes.

## Verify's own runs

The candidate's scripts/web-jsc.sh did every wasm step at 5252718e. The private sysroot was larsal-checkpoints/tools/rust-std-wasm32/1.99.1 (LD-428), read through the Code folder's link. Its MANIFEST.json is SHA-256 `4fa7d1cfd2681bb289563629020ec9ea00aa595544de44d517292fd2e9343350`, and its 54 files each equal MANIFEST.json's size and SHA-256, with no other file and no link. The pinned toolchain's channel manifest (`48419307…6c`) holds the same xz_url and xz_hash lines. Nothing was downloaded.

- **Profiles.** Cargo ran offline, `--locked`, 3 jobs, under compile.sb. jsc ran under run-key.sb, which denies writes to the clone and the target folder. jsc is macOS's own JavaScriptCore (macOS 26.7.4, 25G422).
- **The gate.** Each step waited at the gate for BUSY-native, HOLD-native-quiet and the owner's 40 % rule. No wait was needed.

| Step | Result |
|---|---|
| `scripts/web-jsc.sh build` (13:13:33 to 13:14:48, battery 51 % to 50 %) | rc 0: release.wasm 814,834 bytes `eb4f80a3…0d70c`; selftest.wasm 939,377 `1d6eb7d8…74be`; selftest-192m.wasm 939,379 `73885317…3b88`; selftest-debug.wasm 63,066,173 `f34e3cbd…a1e1` |
| `scripts/web-jsc.sh fixtures` | rc 0: `e20_s3_jsc_fixtures` 1 passed; 12 demo vaults and their native listings (personal, rich, the five draw files, four T10 vaults, the account) |
| `abi` | 11 ok, RESULT PASS |
| `selftest <Verify's work file>` | 194 ok, 0 FAIL, RESULT PASS |
| `selftest` without a work file | 186 ok, 1 FAIL (C1R2-01) |
| `t25` on selftest-debug.wasm with the debug work file | 28 ok, RESULT PASS |
| `t10cap` | 9 ok, RESULT PASS |
| `time 5` | 10 ok; median 75.9 ms (battery) |
| `sweep personal t10-256m t10-512m` | 3 opens, status 0 each (the table above) |

Mutants, each on a fresh private copy (mut/source: an rsync of the clone without .git, reset by checksum before each one) with its own target folder, built by the copy's own scripts/web-jsc.sh. The clone and its target folder were never edited.

| Mutant | What it changes | Its named check | Result |
|---|---|---|---|
| NOWIPE (M15's copy) | secret.rs: `scrubbed_words::<0, T>` (the builder's nowipe-copy.diff) | nowipe gives the work's depths; t25 with the wipe expected | nowipe green (K found); t25 **red**, 11 FAIL |
| MR1c | abi.rs: the backend returns `Ok(())` with the zeros when the import fails | jsc random | **red**, 16 FAIL |
| MR1d | harness.js: `vault_open` left out of `EXPORT_DRAWS` | jsc abi, jsc random | **red** in both (abi 2 FAIL, random 1) |
| MR1d-null | harness.js: `vault_open: null` | jsc abi, jsc random | **red** in both |
| MR2a | ops.rs: the `try_reserve_exact` block removed (Checker 2's MT2 text), 192 MiB build | jsc t10cap | **red**: status 5, want 4 |
| MR3a | the copy's pq-6433c8f.json: the first byte of encryptions[0].ct of the kat record, a4 to a5 | jsc kat | **red**: e20_s3_r2_3's ct comparison |
| MA2 | abi.rs `free`: `std::mem::forget` in place of the drop (Checker 2's text) | harness random, listing, selftest; probe2 | green in all three harness modes; **red** under probe2 ("free fills the buffer with zeros") |
| MA3 | abi.rs `reply_free`: `std::mem::forget(st.reply.take())` | the same | green in the harness; **red** under probe2 ("reply_free fills the reply with zeros") |
| Control | the copy reset to the clone ("copy equals the clone", before and after) | random, kat, listing, t10cap, abi, probe2 | all **green** |

## What the run of record does not cover

No guarded lane builds or runs the wasm32 target (card 8, carried to the next guarded tool round with C1R2-01's correction). The run proves the native side: larsal-web's three programs, larsal-crypto's lib with its depth test alone in two lanes, write_version, the native build of every other crate unchanged (6,416 passed, 207 programs), check-vendor, the name guard and the unsafe count. These prove the wasm side on the landing tree instead:

- **Builds.** Verify's builds of 5252718e with the candidate's script and the private sysroot.
- **jsc.** Its jsc runs (abi, selftest with its own work file, t25 on the debug build, t10cap, time, sweep).
- **Mutants.** Its eight mutants with their controls.
- **Earlier evidence.** The reviews' runs on fed73dc4: the builder's final runs, Checker 1's reruns and Checker 2's reruns and probes. E20-S3's own files are byte-equal at 5252718e. Main's later changes to larsal-crypto and larsal-format are in Verify's builds.

## Checker notes, judged

| Note | Real? | Where it goes |
|---|---|---|
| C1R2-01 (Low) | Real. At 5252718e, selftest without a work file ends 186 ok and 1 FAIL (harness.js:596), so a lane running it as card 8 words it would always fail. With the WORK line of a copy built with `scrubbed_words::<0, T>`, selftest passes (194 ok) | Card 8's corrected words at this landing; the lane itself at the next guarded tool round |
| C1R2-02 (Info) | Real: Verify's depths at 5252718e equal the builder's file but for st_kept_seal (47,355 against 48,171), and its debug depths equal the builder's debug file. The record of this landing uses Verify's own file | Closed as a stated fact |
| C1R2-03 (Info) | Real by reading: `try_reserve_exact(2 GiB + 1 MiB)` is over `isize::MAX` on wasm32, and a 2 GiB block cannot be one allocation | LD-864's measured value is 1 GiB (the LD row) |
| C1R2-04 (Low) | Real: ops.rs:244 maps `Unsupported` to 5, and a failed Argon2 allocation after the reservation comes back as `Unsupported`; Verify's MR2a gives status 5 | Findings row, open: E20-S8a |
| C2-1 (Low) | Real: Verify's MA2 and MA3 pass random, listing and selftest and go red only under probe2.js | Findings row, open: E20-S8a, or the next story that edits harness.js |
| C2-2 (Info) | Real by reading: an import that throws unwinds through the wasm frames with no Rust drop, and the session's `RefCell` stays borrowed, so the next calls trap; only the page's zero-fill removes the password | Findings row, open: E20-S8a (WEB-01.17's zero-fill even when `lock` traps; the glue's `random` catches and returns 1) |
| C2-3 (Info) | Real by reading: the wasm cannot check how much of the range the import wrote | Findings row, open: E20-S8a's review of app.js, with WEB-01.3's glue words |
| C2-4 (Info) | Real; its counts read 11 notes, 3 tool-checked and 8 by review (V-3) | Findings row, open: the next story that edits abi.rs |
| C2-5 (Info) | Real at 5252718e: 46 strings of release.wasm name the clone's folder, all under vendor/ | Findings row, open: the story that serves vault.wasm (`--remap-path-prefix` for the wasm target), with F6 |

## The open and carried rows

| Row | Severity | Safe to leave open? |
|---|---|---|
| F6: the release export list depends on scripts/web-jsc.sh as the wasm linker | Info | Yes: the extra export would give the caller nothing the page lacks; T03 holds on the script's build. Target: the repro build story, with C2-5 |
| F7: check.sh's unsafe_count accepts any count for larsal-web | Info | Yes: lib.rs's deny, the three forbids, abi.rs's one allow with the undocumented-unsafe-blocks deny, and review hold it; its words are corrected (V-1) |
| F9: larsal-web's host tree holds larsal-platform through larsal-format | Info | Closed by B14's card words at this landing: vault.wasm's tree (wasm32) names none of larsal-platform, larsal-sync or larsal-ffi (0 lines), and the host tree's one line (tree-1b.txt:346) comes through larsal-format's macOS-only dependency |
| The B14 licence (LD-345) | Info | Closed by card edits 1 and 6 at this landing |
| The server-blind script does not name larsal-web (card 5) | Info | Yes: larsal-server's tree has no larsal-web (0 lines, every target and edge kind), and the script fails on larsal-format, which larsal-web links. Target: the lead or the next story that edits scripts/check-server-blind.sh |
| C1R2-04, C2-1, C2-2, C2-3 | Low, Low, Info, Info | Yes: no page calls vault.wasm before E20-S8a |
| The wasm lane (card 8), with C1R2-01 | Low | Yes: each web story runs the wasm checks by hand, in card 8's corrected words, until the next guarded tool round |
| `test-kem-secret`'s turners-on | Info | Yes: three test builds turn it on, no product build does (V-2) |
| F-1073, F-1076 (carried) | Low, Info | Yes, as their rows say |
| The private sysroot's MANIFEST.json digest in built.json's prose (…2e3343350) | Info | Yes: the file hashes `4fa7d1cf…9343350` (Verify's proof/08-sysroot.txt); no row |

The story closes F-611 (T25 at 5252718e), F-1072 (`f1072_the_web_host_never_calibrates` ok), F-1074 (jsc abi: no clock import but `now_ms`), F-1078 (`f1078_now_ms_is_clamped_to_the_civil_range` ok) and F-1079 (B17's two larsal-web sentences hold: `host::clock` is the open's `Clock`, and `web_host` keeps `assess` from calibrating). It also confirms F-1075 and F-1077 closed, with R2-4's corrected words: E20-S3 changes one larsal-format test, write_version.rs.

No Critical or High row is open. Of the Checkers' nine round 2 notes (C1R2-01 to -04, C2-1 to C2-5), none was blocking, and Verify finds none that is.

## Verify's own notes

- V-1 (Info, records). larsal-web counts 19 in check.sh's unsafe step, not 0. Part A's unsafe.log reads "larsal-web: 19 unsafe". The total is 789 in 22 crates against m41's 770 in 21; the builder's gc-run5 counted 786 against m38's 767. abi.rs is the crate's only file with unsafe code: cargo geiger reads that wasm32-only file as unused code and counts it. pins.json's m42 limits text ("so it counts 0 there"), the builder's R2-6 row and the lead's rows 3, 6 and 8 say 0. F7's point stands: the case line `larsal-web:[0-9]*:*` accepts any count. The proposed rows correct the words.
- V-2 (Info, card words). `test-kem-secret` has three turners-on, not two. Besides larsal-ffi's dev-dependency and larsal-web's `selftest`, larsal-sync's dev-dependency turns it on (crates/larsal-sync/Cargo.toml:55, under `[dev-dependencies]`; E17-S2's b0cb1099, 2026-11-23, already on Main before m42). So LD-673's "only larsal-ffi's dev-dependency turns it on" and larsal-crypto/Cargo.toml:94-97's comment were already out of date. Card 11 and the LD-673 edit name all three. LD-663, a dated record of m23's moves, stays as written.
- V-3 (Nit, records). abi.rs holds 11 SAFETY notes: 3 on unsafe blocks, which clippy checks, and 8 on the extern block and the seven unsafe attributes, which rest on review. C2-4's "12" and the lead's row 7(h), "only the 4 on unsafe blocks", read 11 and 3; `grep -c` finds a 12th line in the module doc.
- V-4 (Info, records). The size of record is the landing tree's: vault.wasm at 5252718e is 814,834 bytes, not fed73dc4's 813,602, for the two reasons above. The status line gives both, with their commits.
- V-5 (Info, process). The guard profiles' read deny names the home folder. Since the move of 12-04, the repository and the checkpoints resolve to a Code folder outside the home folder (the home folder's Documents/Code is a symlink to it), which no deny names. Verify read there only what the brief names: the checkpoint folder and the private sysroot. The lead's profile template may want that path in its deny and allow lists.
- V-6 (Nit, card words). B30 (spec/research/browser-and-web.md:267) still gives larsal-web GPL-3.0-or-later, beside the extension and larsal-bridge. LD-345 governs all three. It is not edited here because the words cover other stories' crates, and it is left to the lead.

## Limits of this signature

1. The run of record has no wasm lane (card 8). The wasm side on the landing tree is Verify's own runs at 5252718e (and the reviews' runs on fed73dc4, whose E20-S3 files are byte-equal).
2. Verify's timings were taken on battery (44 % and 41 %, powermode 2). The figures of record on AC are the builder's and Checker 1's on fed73dc4.
3. Verify did not run headless Chrome (optional in the brief). The Chrome figures are the builder's and Checker 1's through extension/test/driver.py with the pinned 1742560.
4. Verify did not write or open the 1 GiB and 4 GiB sweep vaults (heavy on memory, on battery). LD-864's 1 GiB and the 4 GiB refusal are the builder's measurements on fed73dc4, with C1R2-03 by reading. Verify's sweep at 5252718e opened 64, 256 and 512 MiB.
5. vault.wasm's bytes depend on the build folder (C2-5). No byte equality with fed73dc4's build is claimed; the ABI checks ran on 5252718e's build.
6. Verify ran no guarded run and no Swift. The Rust, Swift, APP-09, docs and fuzz results are the run of record's.
7. The sandbox profiles' read deny does not name the folder where the repository and the checkpoints really live (V-5).
8. Card words are proposed with this signature and written by the lead; until then the cards lag the code where the words say.
9. One slip in Verify's process: it ran one read-only `grep -rh` over the builder's evidence folder builds/e20s3/r2/proof/r2/gc-run5/, which the brief forbids because evidence folders hold FIFOs. It finished at once with no output, and no result here rests on it.

## Evidence

Paths are under Verify's root /private/tmp/larsal-m42v-e20s3-OJ6O8YWm unless they start with builds/ (larsal-checkpoints/resume-2026-11-06/builds), larsal-checkpoints/ or /private/tmp/. FINAL-SEAL.json holds the SHA-256 of this page, the proposed rows and every file of proof/, logs/ and tools/.

| File | What it is | Bytes | SHA-256 |
|---|---|---|---|
| builds/m42-verify/note.txt | the lead's note (it wins over the brief) | 5,661 | `a5f7c669f6fc16df19afc210a630c4b160d57ea05e4896a9b663d0710767db2e` |
| builds/records-m42/lead-rows.md | the lead's m42 rows, as Verify read them | 58,777 | `1ec7e8a8fdd3d4e4ccd2f2a65d51b8a11571876664df56e1609e8c2029fdeda7` |
| builds/e20s3/r2/c1/FINAL-SEAL.json | Checker 1's round 2 seal | 10,106 | `6f2157d99d6d3816460c188df1871246e78f66dd7b1a0cd4cb9f77f5591cdd07` |
| builds/e20s3/r2/c2/FINAL-SEAL.json | Sensitive Checker 2's round 2 seal | 6,091 | `50a042155e5d935f923fc8ab77c41dcb2492d99ab1ea681a12fc254e187e48bf` |
| builds/e20s3/r2/source-seal.json | the builder's source seal | 3,475 | `44030c8a5e24eb4b45b293f3e2aba9e00beecdb070dbcc94e9c7e1e18cb04205` |
| builds/e20s3/r2/fix.patch | the reviewed patch (d0baf3b4 to tree b01b115c) | 147,305 | `ee7ebfd585c45ee306c905a470c788ad8cd61ae7b66bc1036a1e563147bbfa97` |
| builds/e20s3/r2/round2.patch | round 2's commits on round 1's head | 41,210 | `a02ee3b0e5d9576b80932589d35846ede15ebfc5c78fb1210cf46334849d02fe` |
| builds/e20s3/r2/e20s3-r2.bundle | the builder's bundle (ref e20s3 = fed73dc4) | 52,969 | `a97480c419bfa5240221d0455a9d163882239f85bb6dfbd44091915e5cb63cd5` |
| builds/e20s3/r2/proposed-cards.md | the builder's card words 1 to 11 | 6,943 | `d88b73c54a1dc48900032eb17efd715ff17ed9a4ac61f0c0301fdce422a9d70d` |
| builds/e20s3/r2-rulings.md | the lead's rulings R2-1 to R2-7 | 3,842 | `b83fb8339a84f0b105edf9e66c89ebe01d81d694d831da72f6eea74d7faeffad` |
| larsal-checkpoints/resume-2026-11-06/test-names-706d0c1.json | the run's test-name baseline (m41) | 678,891 | `b9acb8517e94e055ff915f4bf92bead847637d7f7a4c77ddca5aeb33a58695c7` |
| builds/records-m42/waivers-m42.json | the run's waivers (0 rows) | 2,452 | `5dfb7eea569f08152629178e59b618d41d00a36ebb400a3eb47f2881b0750dca` |
| /private/tmp/larsal-gc-5252718-nISZ/summary.json | part A's summary | 19,110 | `b6393331ce4ce0c37afe59b562d3d748761fae0de0bb8c60a8d35ff7bc4f819d` |
| /private/tmp/larsal-gc-5252718-nISZ/summary.txt | part A's text summary | 6,058 | `82a08eea67ab780970c9216ca6ca1d746dce71a71c499189b93ee12ff25ef67d` |
| /private/tmp/larsal-gc-5252718-nISZ/test-names.json | part A's test names | 637,342 | `515b5459d71f48c52487679d450469e2e659c947c7f0cd26d6d104f11e3df46f` |
| /private/tmp/larsal-gc-5252718-OIKV/summary.json | part B's summary | 18,377 | `2473a2ad17a5da5d93dd7b5af52fbccc38d0f4cf12ccc0792d64d8e406c301d3` |
| /private/tmp/larsal-gc-5252718-OIKV/summary.txt | part B's text summary | 6,370 | `ea995db65463572d03ec7fadff181c39edcdb3b919b8cc6d9e908b752a63ddd5` |
| /private/tmp/larsal-gc-5252718-OIKV/test-names.json | part B's test names | 37,264 | `3ab6d7e701c1f5650205b83fcd78fc41048154ad475950ee849d255c5a70c395` |
| proof/01-seals-sha.txt | the three seals and their copies | 1,829 | `f82333c16d5520930047d035360661a523a6e9498953be3da51d425df51eb42a` |
| proof/02-clone.txt | the private clone at 5252718e | 1,669 | `6e0d94ef686613886094d8d6940009aa9963318a114763009452ee4009df8b81` |
| proof/03-integrity.txt | patch on its base, pick paths, blobs, change lines, commits | 5,705 | `ffe0946aad6da64b94bf142f2a24c905eb655a91a0efd8812801ba496268e149` |
| proof/04-tables.txt | the tables commit, value by value | 3,375 | `1784191ad1fac017c9d4caddfc891bd6ae151a3a2b363468b4bd30c73e728bbe` |
| proof/05-run-of-record.txt | both parts' summaries and the tool copy | 3,032 | `fab61af7297cc777e1fae227886a3caa7803ea1f24aba0bad6329ecdf1d16243` |
| proof/05b-partB-window-needs.txt | part B's window needs | 615 | `022ad9170ec0746f6b7de21f968a701fb35854ceeb24467b71a1bf3d3aac91ce` |
| proof/06-story-tests-partA.txt | the story's tests by name in part A | 3,384 | `7c5980fc8c6e720ad85f408e652027c91b5da8827d8cfb1956226c9930767a43` |
| proof/07-partA-static-logs.txt | part A's static step (names, unsafe count, vendor, server blind) | 7,430 | `85fe8a0ccb8ec5e9a579de308cadee37a1535cc5bbc39a37d9d2293629403edb` |
| proof/08-sysroot.txt | the private sysroot against MANIFEST.json | 626 | `25759f29bf19288e41652b1291b684a7cf54c2ff2f5bbfc18f8553d7544eb099` |
| proof/09-customrs.txt | custom.rs against the registry's crate | 1,289 | `2d34a2ed2bc74757ec5d0c6b20836a5608769ac4f62e180dbb1ba75cad77cd8b` |
| proof/10-mutants.tsv | every mutant and control row | 2,601 | `32976f6ca953c176aa0bd1a68f9a8a96a295ce93f6d017ed2714cbf47401d130` |
| proof/10-mutant-wasm.sha256 | each mutant build's four wasm files | 2,244 | `d810e16a0a712f4ca5ec4976adc4558bcd61a6c52d163fa2e4a1747a2cd28504` |
| proof/11-mutant-fails.txt | each red mutant's failing lines | 4,325 | `8c3d725763cf4b1fa42ae542e3f78ad37413c80855919702f2d07b31a4135c66` |
| proof/12-review-checks.txt | the read-only review checks | 6,846 | `5f265de1e620f00ef566a548dc4b765269900c381ba819ffd6463bdfedc40272` |
| proof/13-jsc-of-record.txt | the build, fixtures and jsc runs at 5252718e, with power | 8,377 | `812f13e275254930dc0c4141190a30737b220604d913804a0967b42599c96bcf` |
| proof/14-anchors.txt | the 15 card anchors, each once at 5252718e | 1,714 | `4862d55e7e3c343c8ceccdc07f465e509b9dea4a41c7242c895a3fe0b4a9fa41` |
| proof/t27d-work-release.json | T27d work depths, release jsc build | 172 | `5f9447320134c4a9604fdbb9eb560863a2e92271ad5c09ff3cafd4dbacc7524a` |
| proof/t27d-work-debug.json | T27d work depths, debug jsc build | 172 | `de7ee2b71e26c02d924c3c0f98d2e8b289e8211d15cf5ce3b5574a870376dbf7` |
| target/tmp/web-jsc/release.wasm | vault.wasm at 5252718e (814,834 bytes) | 814,834 | `eb4f80a3590836a0c2436edc8ecff27073d72d381ae3ac31daf5c398e6f0d70c` |
| target/tmp/web-jsc/selftest.wasm | the jsc build | 939,377 | `1d6eb7d8a058389f3aef2db240dece9a95b652be3071386ba14b48c221c474be` |
| target/tmp/web-jsc/selftest-192m.wasm | the 192 MiB jsc build | 939,379 | `73885317a62c2acba62ed5b8eff05aef410ea74fd03a72fcd72de14c591f3b88` |
| target/tmp/web-jsc/selftest-debug.wasm | the debug jsc build | 63,066,173 | `f34e3cbd2ac9b4500e51e0d0bf89d9ec34a6b3b1392bb615deeac02734e1a3a1` |
| larsal-checkpoints/tools/rust-std-wasm32/1.99.1/MANIFEST.json | the private sysroot's manifest (LD-428) | 11,871 | `4fa7d1cfd2681bb289563629020ec9ea00aa595544de44d517292fd2e9343350` |
| source/vendor/crates-io/getrandom-0.4.3/src/backends/custom.rs | the restored backend file | 441 | `448b44a9800b3be95f91a85e35f1f313894bbd4e64e3751afaecf15b3f3532b3` |
| tools/anchors.py | Verify's tool | 2,549 | `07c0a64edf59f00721fee22b79bf5dbac9be4b72873ad221561802d7087089f1` |
| tools/batch.sh | Verify's tool | 6,255 | `dfe96e5036ef7cdf944fd7dd9f078dfc141e914ec9ec5828f9a8c033246db95e` |
| tools/c2-probe2.js | Verify's tool | 2,587 | `2de600200aff737fe3a9ad487e58640c651d68202b50b7966d13498fd53c9392` |
| tools/integrity.sh | Verify's tool | 3,533 | `e695bce86e82f719090b08a01e44dcbd9c0b8ec09751168ce9063f67f40c1e6b` |
| tools/jscrun.sh | Verify's tool | 400 | `b0db07d936759576e01034518c89a7333eff801d24f0e83233c44e0435a37293` |
| tools/review.sh | Verify's tool | 3,038 | `24f639e446d20a6625c15ee5aa2ef3bea8a516aa430c38fd0d2248d5e6e6c594` |
| tools/step.sh | Verify's tool | 1,824 | `dff93349db3de269b39380221a383ee4d33beef59746a7f16bb91fc519cad348` |
| tools/sysroot_check.py | Verify's tool | 2,763 | `cecf808f52500fc32cd5bcecaf9b5fe18d617f1ce940e4e52696e785569fccc6` |
| tools/tables_check.py | Verify's tool | 7,965 | `1d93a6cde8be59eb64124bf5e406af6a7839263f9fec1b022a7df48b77a0145c` |
| tools/trees.sh | Verify's tool | 1,695 | `5a2ac6200908ce3e10820794429768b39844acf0d8200fdea1179b02e3cfe30d` |
| tools/vmutate.py | Verify's tool | 2,985 | `8bdd92ee5a3cd40d568f86683b9eb24c69ba8e93c8dbf69673a512065f424509` |

## Report end

- Story: E20-S3.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E20-S3-larsal-web.md`.
- Proof: this page; commit `5252718e0d74875966db77f5b63f9330f9db8e3c`.
  - Part A, /private/tmp/larsal-gc-5252718-nISZ: Overall PASS, Rust 6,416 passed and 0 failed in 207 of 207 programs, 2880.9 s.
  - Part B, /private/tmp/larsal-gc-5252718-OIKV: Overall PASS, Swift 633 of 633, APP-09 19, docs 26, fuzz 43 routes, 1360.8 s.
  - 0 names lost and 0 newly ignored in each part.
  - Verify's wasm runs at 5252718e: abi 11 ok, selftest 194 ok, t25 debug 28 ok, t10cap 9 ok.
  - Verify's eight mutants red as named; controls green.
- Open: the rows above, none Critical or High.
- Next step: the lead puts this page at `security/parity/E20-S3-larsal-web.md`. In one docs commit the lead then sets E20-S3's status line, writes the card words, adds the LD and findings rows of E20-S3-proposed-rows.md, and runs the name guard.
