# E20-S7 Adding a browser, part 1 (the Rust half): Verify sign-off

Story: E20-S7 part 1 (builder key e20s7w, round 1; plan/epics.md, E20-S7's card and Checks line), with the brief's rulings R1 to R12 and Checks C1 to C10 (builds/e20s7w/brief.md), the lead's launch note (builds/e20s7w/r1/note.txt, lead-at-launch.txt) and the lead's m45 rows (builds/records-m45/lead-rows.md: rows 1 to 3 and the Rust half's block E20-S7 (a) to (f)). Cards: WEB-01.2 to WEB-01.5, WEB-01.7, WEB-01 T03, T07 and T25; WEB-03.5 to WEB-03.7, WEB-03.10 to WEB-03.13, WEB-03.16; SYN-05; SYN-06.4 to SYN-06.7, SYN-06.11, SYN-06.12, SYN-06.16, SYN-06.17, SYN-06.19; CRY-04.2; CRY-05.8, CRY-05.17, T31 and T33.
Date: 2026-12-15.
Role: Verify. It proved from a private clone that the E20-S7 part 1 pick on candidate-m45 is the round 1 patch both Checkers approved and that the tables commit adds and moves only what the picks and the lead's fix need, read the lead's three-part run of record of the candidate's top, checked the part's 24 tests by name in it, read the code against the brief's checks and the sensitive rules (rule 3, rule 4, LD-340), ran the web vault's checks that no guarded step makes (the jsc modes on the top's `vault.wasm`, clippy for wasm32, the web vault's reproducible build) and mutants of its own in private copies (14 rules undone, 17 runs red, and two probes of Checker 1's gaps), judged every Checker finding and carried row, and wrote the card, LD and findings rows (E20-S7-proposed-rows.md).

**Result: signed with limits.** The pick d8f0fbdb is round 1's approved patch, path for path and blob for blob, and the candidate's top 376ff382 passes the lead's run of record in three parts: Overall PASS in each, the tool equal to the commit in each, each part tied by SHA-256 to the one before, 0 lost and 0 newly ignored names, no crash report of ours. The part's 22 cargo tests pass by name in it; its two jsc tests and every jsc mode it touches pass on the top's release `vault.wasm` in Verify's own runs, and two builds of the web vault from two folders give one manifest. 14 rules that Verify undid in private copies went red in their named tests (13 of them natively, 4 in a release `vault.wasm` under jsc), a planted leak in a reply among them. Nothing Critical or High is open. The limits: this is the story's first part, so its Checks line is proven whole only when its last part lands (LD-1520); no guarded step builds wasm32 or runs jsc (F-1301), so those proofs are Verify's own; the Checkers' tests and Checker 2's kit fix come with m46, and at the top Checker 2's kit check no longer goes red without its fix, so that commit needs another red-before proof (C2-2 below).

What the part holds: nine operations of `vault.wasm` (`kit_read`, `recovery_sign`, `passkey_key`, `signin_key`, `compare_commit`, `compare_code`, `seal_open`, `account_unlock`, `device_sign`; crates/larsal-web/src/ops/signin.rs), over code moved from larsal-sync into larsal-proto so that the Mac and the web vault run one copy of it: SYN-05's two roles and N's opening of the seal (`compare.rs`), the Recovery Kit's reader (`kit.rs`) and the account blob's reader with the checks of a keys record (`unlock.rs`); and the recovery key's sign-in message for a browser with its check (`web_recovery_message`, `web_recovery_verify` in larsal-proto's `signin.rs`, label `sync-web-recovery-signin-v1`, LD-871). No server route, no page, no Swift: those are E20-S7's part 2 (346c9c03, in the same candidate, with its own Verify), a later part (the Mac's Add a Browser) and E20-S8a.

Key handling. Every signature, key pair, opening, hash, key derivation and random byte goes through larsal-crypto's existing API: `pq::xwing_keypair` and `pq::composite_sign` (compare_commit, device_sign), `wrap_record::open` (the seal, in `compare::open_seal`), `wrap::account_key`, `wrap::open` and `wrap::hkdf_sha256` (the account blob and the recovery seed, in `unlock.rs`), `AccountKeys::from_blob`, `check_kem_binding` and `pins_match` (account_unlock), `sign::ed25519_sign` (recovery_sign), `sign::p256_verify` (signin_key), `hash::sha256`, `secret::ct_eq`, `random::bytes`. The pick touches no path of larsal-crypto, and no file of the pick imports another crypto crate (rule 3). The secrets live in types that wipe on drop (rule 4): the account secret in `Locked.secret` (`SecretBytes`), the identity private key in `Signin.signer` (`SecretBytes`), the one-request X-Wing seed in `Request.seed` (`SecretBytes`), `n_C` in `Committer.nonce` (`SecretBytes`) until `compare_code` gives it away, the blob's plaintext and the recovery seed as `SecretBytes` from `unlock.rs`, the password as a `SecretString`. Each operation's input buffer and reply are `SecretBytes` (abi.rs). At the m45 top E20-S8b's zeroing allocator (abi.rs:30-69) also writes zeros into every block `vault.wasm` frees, and `abi::run` runs each operation under a 256 KiB stack wipe (abi.rs:205). Nothing of the nine goes to JavaScript but the replies of WEB-01.3's table (C6 below).

## The whole difference

| Item | Result |
|---|---|
| Base | Main d797610636ca62eeb7cd4a4b56a5bb81724eb01e (after m44's records). The reviews ran on E20-S5's handed-over head e765673fddfc91a98cda0602594a5b52c0195d44 |
| Commits | candidate-m45 on Main, each one's parent the one before: E20-S5 `450c08a18f27ea21948777ee2cb1ef6f08595c13`; this part `d8f0fbdb96f1bf4db081bb8efd1b3f282bd4fec5` (tree 9b6ea976); E20-S7 part 2 `346c9c03a5d66c9ac35541296a350051659bce36`; E20-S8b part 1 `d3751e9120d521437b49befc70094531f0389c55`; E20-S10 part 0 `8e7648f5fdfc4302490fdca3d454564ab0076ee3`; E19-S1 `290accb33eb8b5d1c6329464ff31b98b7a3e25f0`; E20-S8a part 1 `f9dc7a7a786ea5130d8586522e8afdd2f4317220`; the lead's fix `287ef744069a3f92edf811e540fe6cd6daf5dd33` (WEB-04's words); the tables `376ff3822c62bc3f6b8e2fecf22dba01b30915f7` (tree 9d725faf78fe5e1ca79b839dc3a2ec505cc77360). Author and committer of all nine: Joseph Demirian <hello@JosephDemirian.com>; no trailer, and no agent or tool named in any message |
| The reviewed patch | builds/e20s7w/r1/own.patch, SHA-256 `bd0523059d9698181bb147c887c228252954dd47472f388787c5ffcf11f87110` (the part alone, 22 paths, from E20-S5's head e765673f; head eee01a18e64a300951906406c3763038c74c9ab6, tree 54e244d5fef1e4a95b1c97806869eb89aa3673f6). Checker 1 and Sensitive Checker 2 both APPROVE_EXACT_CANDIDATE for that head (results-r1213/c1.json, c2.json); the builder's seal (`931410da…589e0d`), Checker 1's (`d44878ce…bb88f09`) and Checker 2's (`2a95cf89…af34f8`) each name eee01a18 |
| Patch on its base | `git apply` of own.patch on e765673f in a private index gives tree `54e244d5fef1e4a95b1c97806869eb89aa3673f6`, the approved tree |
| The pick is the patch | d8f0fbdb changes exactly the patch's 22 paths (+3734 −436). Each of the 22 has at the pick's parent (450c08a1) the blob it has at e765673f, and at the pick the approved tree's blob (22 of 22 equal; the lead's line check 'paths 22 line unions with BASE: []' is the same fact). Its base e765673f is not on Main, so by row 1 it is a same-context pick |
| Merged places | Before the pick: E20-S5 adds two lines to crates/larsal-proto/src/lib.rs (its module), other lines than this part's; both kept. After it, 9 of the 22 paths move: part 2 (346c9c03) changes larsal-sync's approval/tests.rs and client.rs (its `Verdict` of each listed device; this part's re-export lines kept), and larsal-proto's approval.rs, which is not one of the 22 (`approval()` split into `strict_code`, the same checks); E20-S8b (d3751e91) changes larsal-web's abi.rs (the zeroing allocator, the stack wipe around each operation, four browse exports; the nine export lines kept), lib.rs (doc lines), ops.rs (its ratings field and browse module; `lock` is still `*s = Session::default()`), ops/signin/tests.rs (+4 lines: ratings in the kept values), tests/jsc/harness.js (the browse exports and a `t25` that joins `signinT25()` with `browseT25()`), tests/web_open.rs (one `holder` helper that builds the same demo account) and scripts/web-jsc.sh (mode `browse`, `TZ=Europe/Berlin`, E20-S8b's fixtures). The other 13 are the pick's blobs at the top, among them ops/signin.rs, compare.rs, kit.rs, unlock.rs, larsal-proto's signin.rs, tests/demo/mod.rs and paths.txt. E20-S10 part 0, E19-S1, E20-S8a part 1, the lead's fix and the tables commit touch none of the 22. Read at 376ff382, each change keeps this part's meaning |
| B14 at the top | tests/deps.rs's renamed test (`e20_s3_b14_larsal_web_names_five_crates`, E20-S8b) keeps larsal-web's dependencies to larsal-core, larsal-crypto, larsal-model, larsal-format and larsal-proto in one `[dependencies]` table, and it is ok in part 2. `cargo tree -p larsal-web --target wasm32-unknown-unknown -e normal` at the top lists of ours larsal-core, larsal-crypto, larsal-format, larsal-model and larsal-proto: `vault.wasm` links neither larsal-sync nor larsal-platform (proof/clippy/tree-wasm.txt) |
| Tables | 376ff382 changes only scripts/guarded/tables/pins.json and routes.json. pins.json: 69 rows before and after, none added or removed; 41 rows moved, 9 distinct pins (Cargo.lock, crates/larsal-core, larsal-crypto, larsal-ffi, larsal-proto, larsal-server, larsal-sync, larsal-sync/src/test_server.rs, vendor), each new value the object at 287ef744 and each path changed since d7976106; `reviewed_commit` 20348320 to 287ef744 and the review text `m45` added; no other field moved (proof/pins-check.txt). This part moved larsal-proto's and larsal-sync's pins (with part 2 and E20-S8b). routes.json: fuzz_routes `proto_approval` (part 2 changed its target), `proto_webauthn` and `webauthn_reader` (E20-S5, `proto_webauthn` again by part 2), each SHA-256 equal to its target file at the top, and fuzz_bins `proto_webauthn` and `webauthn_reader` (E20-S5); this part adds no fuzz target. native-expected.txt `633 19`, programs.json (180 rows) and needs.json (21) unchanged. No grant is added or widened |

## The run of record: 376ff382, three parts

The lead's facts: builds/m45-verify/run-facts.txt (SHA-256 `5812aa43cb61599d9b98ddf15b6b448b838059d9cdfc70021eb60acbba7257b0`), RUN PASSED, chain end 14:57:53 +0100. The lead's copies (builds/m45-run/part1 to part3) equal each root's run-start.json, run.json, summary.json, summary.txt and test-names.json byte for byte.

| Item | Part 1 `static` | Part 2 `rust` | Part 3 `native,docs,fuzz` |
|---|---|---|---|
| Root | /private/tmp/larsal-gc-376ff38-DA5y | /private/tmp/larsal-gc-376ff38-8Fe3 (part of part 1) | /private/tmp/larsal-gc-376ff38-Tssa (part of part 2) |
| Overall | **PASS** (only static), 0 failures | **PASS** (only rust), 0 failures | **PASS** (only native, docs, fuzz), 0 failures |
| Commit and tool | 376ff382, tree 9d725faf; "tool against the commit: equal" at 13:32:47 | the same; equal at 13:52:53 | the same; equal at 14:32:31 |
| Custody | 23 tool files, 19 executables, 0 changed; tool drift none; 69 grants read, 0 withheld | the same | the same |
| Its own steps only | static exit 0; rust, native, docs, fuzz not requested | rust exit 0; the others not requested | native, docs and fuzz exit 0; static and rust not requested |
| Time | 971.0 s of the 3,540 s cap (static 959.3 s), hold wait 0.0 s; from 13:32:39 | 2,195.3 s (rust 2,152.5 s), hold wait 0.0 s; from 13:52:15 | 1,419.6 s (native 808.8, docs 210.3, fuzz 476.8 s), hold wait 90.0 s; from 14:32:22 |
| Steps | 19 of 19; names PASS (12,871 files); unsafe count 803 in 22 crates; advisories, bans, licenses and sources ok | 6,532 passed, 0 failed, 178 ignored, 209 of 209 programs (workspace 5,149 in 182; sync 956 in 18; net 94 in 2; release 288 in 6; release-browser 45 in 1); the three ignored tests run alone pass | Swift 633 of 633 (log, bundle and database), APP-09 19 of 19: both equal native-expected.txt `633 19` at the top. Docs 26 passed. Fuzz 45 routes, the 45 of routes.json and none new, all exit 0, no artifact, fewest runs 1,156 (`proto_approval` 403,187 runs, `proto_webauthn` 510,989) |
| The tie | — | part_of names part 1's summary.json `48a26892…` and run.json `e845cd1d…`, equal to part 1's files | part_of names those and part 2's summary.json `dcbd95ed…` and run.json `cffbcff2…`, equal to part 2's files |
| Baseline | test-names-1bf6717.json (`8954d89c…2a38`): 0 compared (no test step) | 6,607 compared, 0 lost, 0 newly ignored, 104 new, 1 waived: E20-S8b's rename of `deps::e20_s3_b14_larsal_web_names_four_crates` (waivers-m45.json `4cf9ab76…`, 1 row) | 678 compared, 0 lost, 0 newly ignored, 0 new |
| Crash reports | none new; none of ours | none; none on purpose, none of ours | none; none of ours |
| Files | summary.json `48a26892…58c7`, test-names.json `0d580602…1a14` | summary.json `dcbd95ed…34e1`, test-names.json `82599244…2bf3` | summary.json `91c49240…b7f1`, test-names.json `eadac642…96f0` |

Power: the run carries no power line; Verify's own readings, on battery and discharging throughout with powermode 2: 100 % at 14:03, 85 % at 14:23, 60 % at 14:58, each above the 40 % rule. Verify's heavy steps waited in the side lane until the chain ended (each started at 14:58:51 or later), except its first wasm build (14:20:25 to 14:23:20), which the lane let run beside part 2's rust step.

The crates this part changes, in part 2: larsal-proto 1 program (86 passed; 1 ignored by design, E18's `shr02_t01_make_the_record`), larsal-sync 7 programs (177 passed; its tests run with `sync` through `test-server`; 2 ignored child helpers), larsal-web 3 programs (41 passed; 4 ignored, the jsc tests of E20-S3, E20-S8b and this part's two), each program programs.json names for these crates. With them larsal-ffi 1,673 passed (717 by default, 956 with `sync`) and larsal-server 206. This part has no Swift test.

## The part's tests by name

| Check | Result |
|---|---|
| Tests the pick adds | 24 (proof/own-tests.txt), each defined once at 376ff382: larsal-proto 10 (compare 3, kit 2, signin 2, unlock 3), larsal-sync 1 (`approval::tests::cry05_8_t31_the_mac_seals_nothing_to_a_bad_one_request_key`), larsal-web 13 (`ops::signin::tests` 11 and tests/web_open.rs's `e20_s7_jsc_fixtures` and `e20_s7_jsc_signatures`, ignored by design: they write the jsc fixtures and check the jsc run's signatures, and scripts/web-jsc.sh runs them) |
| In the run of record | Part 2's test-names.json (`82599244…2bf3`): the 22 cargo tests ok (larsal-proto 10, larsal-sync 1, larsal-web 11); `e20_s7_jsc_fixtures` and `e20_s7_jsc_signatures` ignored, as at their head, and ok in Verify's `scripts/web-jsc.sh fixtures` and `signin` at the top |
| Lost names | None: 0 lost and 0 newly ignored in each part against test-names-1bf6717.json. The one baseline name absent at the top is E20-S8b's renamed B14 test, waived by waivers-m45.json, and its successor `…_five_crates` is present and ok |

## The checks, one by one

The board's Checks line names the whole story. Part 1 proves its Rust and wasm half; the server's refusals (no signature, a wrong one, a swapped passkey key, AT-L12), the revoked browser's 401, the in-process server with test clients and "no device is registered before Codes match" on the server are part 2's and the page's (E20-S8a), and the story's line is proven whole when its last part lands (LD-1520). Each jsc mode below ran on the top's builds (release.wasm 2,723,760 bytes, `cdd93295…ea10`; selftest.wasm `7ce35bb9…5df7`; selftest-192m.wasm `833cce7e…50ba`), made by `scripts/web-jsc.sh build` in Verify's clone.

| Check | Proof at the m45 top | Result |
|---|---|---|
| C1 WEB-01 T03: the release imports and exports; a random that fails | `scripts/web-jsc.sh abi`: exactly three imports, from larsal; exactly the 22 exports (the nine, `vault_open`, `vault_tree`, `lock`, E20-S8b's `vault_search`, `entry_detail`, `entry_value` and `otp_code`, the five buffer calls, `memory`), no `st_` seam; the drawing exports `account_unlock`, `compare_commit`, `device_sign`, `vault_open`. `signin`'s `noRandom()`: `compare_commit` draws 32 and 32; with either draw failing it gives 7 with no reply and nothing kept, and `compare_code` after it 7; the same for `account_unlock` and `device_sign` | Passed (abi 15 ok, RESULT PASS) |
| C2 the code path under jsc on release.wasm | `signin`'s add by a code from a Mac and its later visit by a code, with the fixture writer as Mac E: the browser's code 568034 is the one the Mac shows; each of 9 swaps (the passkey's key, the one-request key or `n_C`, before the Mac or in the browser; the identity key, the Mac's device key or `n_R`, before the browser) gives another code on one side; `seal_open` gives 3 and keeps nothing for another signer's key, the right key under another signer's id, another account's seal, another approval's, another device key's, a seal to another one-request key, another suite and one changed byte of enc, ct, info or the signature, then 7; `account_unlock` after a seal with another identity key gives 3. Natively `e20_s7_syn05_a_swapped_key_or_nonce_gives_another_code`, `e20_s7_web03_10_only_the_compared_requests_seal_opens` | Passed |
| C3 the kit path under jsc, signatures checked natively | `signin`'s kit add (`kit_read`, `recovery_sign`, `account_unlock`, `passkey_key`, `device_sign`, `signin_key`, then `vault_open` and `vault_tree` of the demo vault, whose listing equals the native one), then `e20_s7_jsc_signatures`: "both signatures of vault.wasm verify natively" (the recovery signature with larsal-proto's `web_recovery_verify`, the device approval with the account's identity key) | Passed (signin 512 ok, 0 FAIL, RESULT PASS; then 1 passed) |
| C4 a later visit by kit: `device_sign` gives 7 | paths.txt's later visit by kit, read natively by `e20_s7_web01_3_order_and_kept_values_of_every_path` and under jsc by `signin`: after its `account_unlock`, `device_sign` (and the other used-up operations) give 7 with no reply | Passed |
| C5 T25: K and the seeds after each call, the account secret, lock, nowipe | `signin` counts K, every seed and the account secret after each call of the two adds and the two later visits (each held value once, every other secret 0 times, a positive control before each wipe). `nowipe`, on a private copy with all three of larsal-crypto's stack wipes off (since E20-S8b each operation also runs under the 256 KiB wipe, so the PQ wipe alone is not "the wipe"): K found after `account_unlock` and `device_sign`; its work file equals E20-S8b round 2's. `selftest` with that work file: T27c (K 0 times) after every call, and T27d for this part's four (`compare_commit`, `seal_open`, `account_unlock`, `device_sign`): a wipe that reaches 786,651 bytes or more against work of 53,035 to 447,963 | Passed (nowipe 27 ok; selftest 311 ok, 0 FAIL) |
| C6 no secret in any reply | under jsc `signin`'s scan: "310 replies, 130382 bytes: none of 72 forms of a secret" (the account secret, identity private key, receiving seed, recovery seed, one-request private key and account password, raw, hex, base32 and base64), and its control finds each form planted in a reply; natively `e20_s7_web01_3_order_and_kept_values_of_every_path` scans each path's replies with a planted control. Verify's planted leak (`leak`: the account secret raw in `kit_read`'s reply) goes red natively (that test and `e20_s7_replies_and_signatures_are_what_the_server_checks`) and under jsc ("FOUND account secret, raw") | Passed |
| C7 T07's server half | under jsc a version 2 blob gives 5 in 0.1 ms with no Argon2id run and memory grown by 0, also of another length with no binding; another identity key, a binding with one changed byte, another account's keys bound for this account, another receiving key: 3, after a kit and after a seal, and after a seal also a blob that holds another identity key; a blob one byte short or with one changed byte: 2; a wrong password: 2, the account secret kept once, then the right one opens. Natively `e20_s7_web01_7_account_unlock_statuses`, `e20_s7_web01_3_a_wrong_password_changes_nothing`, larsal-proto's `syn06_4_the_blob_reads_its_version_first_and_opens_only_its_own` | Passed |
| C8 WebAuthn Level 3's vectors | `e20_s7_web03_7_published_webauthn_vectors`; under jsc vectors 16.2 to 16.6 give their key and credential id and verify their assertion; another algorithm and a point off the curve: 1 at `passkey_key`; a point off the curve and a changed signature byte: 3 at `signin_key`; no key kept | Passed |
| C9 hostile input | `e20_s7_web01_4_hostile_input_is_status_1_and_keeps_no_secret`; under jsc `hostile()`: 54 inputs over the nine operations (a field list one byte short, one field too many, a length past the end, a first length of 4 GiB, a field left out, and the largest record or object each one takes plus one byte, such as a seal of 16 KiB and one byte and a keys record of 1 MiB and one byte), each status 1 with no reply, the input 0 times in memory and nothing kept, with no trap; for each operation a control finds the marker while it is in an input buffer | Passed |
| C10 the native tests, clippy, fmt, deny, server-blind, names, rule 15 | Part 2: every program of larsal-proto, larsal-sync, larsal-web, larsal-ffi (default and `sync`) and larsal-server passes by name. Part 1: fmt, clippy `-D warnings` (workspace with all targets, app09, net), deny, server-blind, names. Verify at the top: clippy `-D warnings` for larsal-web with `selftest`, larsal-ffi with `sync`, and larsal-web for wasm32 with and without `selftest`, all clean (scripts/check.sh lints none of these four); HOST-RULES rule 15 (`m44_meaning.py` against d7976106): MEANING PASS, 24 rows found in 189 places | Passed |
| The board's "a test reads every value larsal-web returns to JavaScript and finds no account secret or key" | C6 | Passed |
| The board's "two Checkers" | Checker 1 and Sensitive Checker 2: APPROVE_EXACT_CANDIDATE for eee01a18 | Passed |

## Checker 2's questions, answered on the m45 top

Read at 376ff382 (crates/larsal-web/src/ops/signin.rs, which is the approved blob; larsal-proto's compare.rs, kit.rs, unlock.rs and signin.rs), with a server that lies, a relay between the two screens and a script that calls the nine operations in any order with any bytes:

- **A device approval the user did not start: no.** `device_sign` (signin.rs:393-405) needs three kept values: the unlocked account (`s.account`, set only by a successful `account_unlock`), a passkey key, and the identity private key in `Signin.signer`. Only `account_unlock` writes `signer`, and only when its account secret came from a kit on which `recovery_sign` ran in this instance (`Source::Kit { signed: true }`, :342 and :349); `device_sign` takes it out (:396), so one add signs once, and an unlock by a code (`Source::Seal`) or a later visit's kit unlock leaves it empty: status 7 (C4). The account id must be the unlocked one (:399). The key and the registration id it signs are the page's, as the attestation it sends is; a page that lies can only have a key of its own signed (C2-5, accepted), which is the served-code limit (LD-340 (5)). Verify's mutants `no-recovery-sign` and `identity-later` go red natively, in `e20_s7_web01_3_order_and_kept_values_of_every_path`.
- **A seal opened for a compare the user did not finish: no.** `seal_open` (:296-315) needs `compared`, which only `compare_code` writes, after `Committer::reveal` (compare.rs:84-95), and takes it out once. It opens only a seal whose signer field is the compared account and whose signature is K_R's identity key from the revealed keys, over the info built from the compared account, approval and the passkey key under the commitment, to this compare's one-request key (`compare::open_seal`, compare.rs:193-207). Whether the user saw the same six digits is the page's to ask (WEB-03.10); the Mac seals only after its own user's Codes match, and a relay that swaps a key or nonce gives other codes (C2). Mutant `info` (the record's own info) goes red in larsal-proto's `syn06_11_open_seal_takes_only_the_compared_request` and in `e20_s7_web03_10_only_the_compared_requests_seal_opens`.
- **Two different messages with one recovery key: only the nonce can differ.** `recovery_sign` (:157-186) signs (`sync-web-recovery-signin-v1`, the origin, the nonce, the account) only for the kit's own server in a browser's form (`:443` dropped, :170) and the kit's own account (:171); any other origin or account, or an input that does not read, is status 1 and the kit is gone (`take_if`, :163, puts nothing back). It may sign again for a new nonce (the LD row of ruling R9). larsal-web never makes SYN-06.12's `sync-recovery-signin-v1`, and `ld871_neither_recovery_signature_passes_for_the_other` checks both ways. Mutant `labels` (the two labels swapped) goes red in `syn06_16_web_recovery_signature_binds_origin_nonce_and_account`, which holds the label's bytes; `ld871_…` stays green by design, since a swap keeps the two labels apart.
- **A secret left in linear memory after a step, a refusal or lock: none found.** Counted on the top's release.wasm by `signin` after every call of the five paths, after each refusal of C2, C7 and C9, and after lock at each path's end (K, each seed, the account secret; a positive control before each wipe; the memory read through the kept `WebAssembly.Memory`, R11), and natively by `e20_s7_web01_3_lock_drops_every_value` after each step. Verify's mutants that keep a value go red: natively `seal-key-kept`, `seal-key-refusal`, `secret-signin`, `identity-later`, `lock-secret`, `lock-signer`; under jsc `seal-key-kept` (70 checks red), `secret-signin` (9) and `mem-recovery` (the recovery seed not wiped after it signs, 35). Known and open (the m46 row): `n_C` is in no memory search (C2-1; it lives in `SecretBytes` until it goes out in `compare_code`'s reply), and under jsc `lock` runs only at each path's end (C1-04, C2-4).
- **The moved code and types that do not wipe.** compare.rs keeps `n_C` and the commitment in `SecretBytes`; its plain fields are public values (`ctx`, `K_C`, `K_R`, the code, and `n_C` in `CompareKeys` only once it is the reply). unlock.rs gives the blob's plaintext and the recovery seed as `SecretBytes`. kit.rs reads the secret's base32 into `SecretBytes`, but a kit whose secret's text stands on another line (a lost line break) is copied whole into a plain `String` by `to_ascii_lowercase` (kit.rs:96) or a plain `Vec` (kit.rs:140) before it is refused: C2-2, old Mac code moved. At the top that copy no longer stays in memory: E20-S8b's zeroing allocator zeroes it when it is freed, as larsal-ffi's does on the Mac (LD-133). Checker 2's own jsc check, put into a private copy at 376ff382, passes without its fix: "kit_read, no line break before Secret: status 1 (want 1), the secret's text 0 times in memory" (proof/probe-c22.txt). The fix still lands in m46 as defense in depth.

## Verify's own runs

All in private clones of the candidate at 376ff382 (tree 9d725faf, clean before and after each step): the main clone R/source, the mutant copies R/mut/source and R/mut2/source. Built under compile.sb and run under run-key.sb with only the root paths changed, cargo offline, `--locked`, 3 jobs, CARGO_HOME empty at the start; the wasm32 standard library is the private sysroot (larsal-checkpoints/tools/rust-std-wasm32/1.99.1), read only. Each heavy step went through the lead's side lane (levers/lead-tools/side_run.sh), which waits on the guarded run's marks, the load and the power. Times from /bin/date, +0100; power from pmset: on battery, discharging, powermode 2 throughout.

| Step | When, power | Result |
|---|---|---|
| `scripts/web-jsc.sh build` | 14:20:25 to 14:23:20; 100 % when queued, 85 % at its end | the four builds above and selftest-debug.wasm (`d2374018…93e1`) |
| `fixtures`, `abi`, `signin` (with the native signature check), `t10cap`; the first `nowipe`; the probe of C2-2; the wasm mutants | 14:58:59 to 15:02:59; 60 % to 54 % | the three jsc fixture tests ok (E20-S3, E20-S7, E20-S8b); abi, signin and t10cap RESULT PASS; the probe as above; wasm mutants 3 of 3 red after a control of 511 ok. The first `nowipe` copy turned off only the PQ wipe, so its work file kept E20-S8b's 256 KiB wipe (262,155 bytes for E20-S8b's five operations) and `selftest` failed T27d for those five only: a fault of that copy, done again in the next row |
| `nowipe` again, on the copy with all three wipes off; `selftest` with its work file | 15:04:33 to 15:05:04; 53 % to 52 % | nowipe RESULT PASS (27 ok), work file equal to E20-S8b round 2's; selftest RESULT PASS (311 ok, 0 FAIL) |
| 12 native mutants, after a control | 14:58:51 to 15:01:10; 56 % at its end | 12 of 12 red in their named tests (table below); the script's line for `labels` reads GREEN only because it also asked `ld871_…` to fail, which by design it does not |
| clippy `-D warnings`: larsal-web `selftest`, larsal-ffi `sync`, larsal-web wasm32, wasm32 `selftest`; the wasm32 tree | 14:58:55 to 15:01:01; 56 % at its end | all clean |
| `leak`, natively and under jsc | 15:07:38 to 15:08:29; 50 % | red in both |
| Checker 1's C1-01 and C1-03 undone, natively and under jsc | 15:10:02 to 15:11:07; 49 % to 47 % | green in both: the gaps are real at the top |
| `scripts/repro-build.sh --web`, twice, from two folders | 15:13:29 to 15:14:42; 45 % at its end | one manifest (`303c60db66f328085ff23b5d85d8bc86b00feeb70f556b7164023002d2b380e9`), one vault.wasm (2,719,568 bytes, `6ad618cb87c83abd12c23b0238c956dc40e1908f21294a115457018daf4b9192`), equal BUILDINFO; its own `abi` on the shipped file RESULT PASS |
| HOST-RULES rule 15, `m44_meaning.py` against d7976106 | 15:06:06 | MEANING PASS: promise.tsv 24 rows, 24 lines found in 189 places; project.pbxproj reads; 129 changed files read for merge marks |

The mutants (the brief's list first, nearest to a secret or to lost data; each must go red in its named test):

| Mutant | Rule undone | Result |
|---|---|---|
| `seal-key-kept` | the one-request key kept after `seal_open` (F-907) | red natively (`e20_s7_web01_3_order_and_kept_values_of_every_path`, `e20_s7_web03_10_only_the_compared_requests_seal_opens`) and under jsc (70) |
| `seal-key-refusal` | the one-request key kept after a refused seal | red natively (`e20_s7_web03_10_…`) |
| `secret-signin` | the account secret kept after `signin_key` | red natively (`e20_s7_web01_3_order_and_kept_values_of_every_path`) and under jsc (9) |
| `identity-later` | the identity private key kept in a later visit | red natively (the same test) |
| `wrong-password` | a wrong password that drops the account secret | red natively (`e20_s7_web01_3_a_wrong_password_changes_nothing`) |
| `lock-secret`, `lock-signer` | lock that leaves one value (the account secret; the identity private key) | red natively (`e20_s7_web01_3_lock_drops_every_value`); under jsc lock runs only at each path's end (C1-04, C2-4) |
| `binding` | the binding not checked | red natively (`e20_s7_web01_7_account_unlock_statuses`) |
| `identity` | the compared identity not checked at the unlock | red natively (the same test) |
| `no-recovery-sign` | `device_sign` without `recovery_sign` | red natively (`e20_s7_web01_3_order_and_kept_values_of_every_path`) |
| `info` | a seal opened with the record's own info | red natively (`syn06_11_…`, `e20_s7_web03_10_…`) |
| `labels` | the two recovery labels swapped | red in `syn06_16_web_recovery_signature_binds_origin_nonce_and_account`; `ld871_…` stays green by design |
| `mem-recovery` | the recovery seed not wiped after it signs (`std::mem::forget`) | red under jsc (35) |
| `leak` | the account secret raw in `kit_read`'s reply (C6's planted leak) | red natively and under jsc |
| `c1-01`, `c1-03` (probes of Checker 1's gaps) | the binding checked only after the blob opened; `seal_open`'s info from the passkey of now | green natively and under jsc, as C1-01 and C1-03 say |

## Checker findings, judged

Both Checkers' findings are real; Verify agrees with each of the lead's rulings in E20-S7 (e), with one addition to C2-2's proof, and adds what it found at the top.

| Finding | Judgment |
|---|---|
| C1-01 (Low): no test fails when `account_unlock` checks the binding only after the blob opened (signin.rs:364-372) | Real: the code checks the binding before the unwrap (:364, then :367), and Verify's probe `c1-01` stays green at the top. Open, in the m46 row |
| C1-02 (Low): no test fails when an unlock that is not the kit's add leaves an add's identity private key and account secret (signin.rs:349-350) | Real: :349-350 overwrite both on every unlock; paths.txt's last path does not try it. Open, in the m46 row |
| C1-03 (Low): no test fails when `seal_open` builds its info from the passkey of now (signin.rs:304) | Real: `request.device` is the key under the commitment (:246, :258), and Verify's probe `c1-03` stays green at the top. Open, in the m46 row |
| C1-04 (Low) with C2-4 (Info): under jsc `lock` runs only at each path's end | Real; natively `e20_s7_web01_3_lock_drops_every_value` locks after each step, and Verify's native mutants `lock-secret` and `lock-signer` go red there. Open, in the m46 row |
| C1-05 (nit): ":443" and the assertion's signed bytes stand twice | Real (signin.rs:170 and larsal-server's web.rs:286; signin.rs:222 and larsal-server's webauthn.rs:187-189). Open nit row |
| C1-06, C1-07 (nits): CALLS.txt | Real; the lead's CALLS.txt (no row); C1-07's alloc line goes with E20-S8a part 2's card words |
| C1-08 (nit) with C2-7 (Info): `Committer`'s fields are `pub` | Real (compare.rs:36-45); at the top only tests build one by its fields. Open nit row |
| C1-09 (Info): `larsal_sync::approval::Committer` is larsal-proto's type | Accepted, no row: ruling R2's mapping gives the same results, and every larsal-sync, larsal-ffi and larsal-server test passes by name in the run of record |
| C1-10 (Info): test-only code in two product files | Real. Open Info row |
| C1-11 (nit): the board's words for the coming wasm lane | Real; card edit 17 names `signin` and `t10cap`; `signin`'s last line is still the native check's (Verify's run ends "test result: ok. 1 passed"), so its `RESULT PASS` goes to E20-S9 part 1's round 2 |
| C2-1 (Low): `n_C` in no memory search | Real. Open, in the m46 row |
| C2-2 (Low): the kit reader's unwiped copy | Real as code (kit.rs:96, :140), and where it goes stands (the m46 kit commit). At the top the copy is zeroed when freed, so the lead's "one jsc check is red before it and green with it" cannot hold on m46's tree: Checker 2's check passes there without the fix (proof/probe-c22.txt). The kit commit needs a check that is red without its fix on that tree, for example the same check on a private copy built without the zeroing allocator |
| C2-3 (Info): 12 bytes of a stack wipe's own frame | Real, larsal-crypto's code. Open Info row to the next story that edits secret.rs's stack wipe |
| C2-5, C2-6 (Info) | Accepted, no row (the lead's ruling; C2-6's identity key stays until lock by rule from E20-S10 part 1, WEB-04.10) |
| C2-8 (nits) | (a) to E20-S9 part 1's round 2; (b) the lead's CALLS.txt; (c) card item 6 |
| Critical or High | None found, none open |

## The open and carried rows

| Row | Where it goes |
|---|---|
| The Checkers' tests and Checker 2's kit fix (C1-01 to C1-04, C2-1, C2-2, C2-4) | Open, Low: the lead's two m46 commits right after E20-S10 part 1's pick. Not in m45: at 376ff382 there is no test or kit commit of this part's beyond its pick (row 1 lists one lead fix, 287ef744, WEB-04's words), so the lead's row (f)'s "reads the lead's test and kit commits" falls to m46's Verify |
| Status 4 at `account_unlock` | Open, Low: E20-S8a's page with the Builder's card item 16; the code changes nothing at 4 |
| Status 1 at `kit_read` and `passkey_key` | Open, Low: E20-S8a's page; WEB-01.4's words land now (card item 11) |
| `WEB_ARGON2_MAX_MEMORY` still 256 MiB (ops.rs:36) | Open, Info: E20-S8a (LD-864) |
| C1-05, C1-08 with C2-7, C1-10, C2-3 | Open nit and Info rows, each to the next story that edits its file |
| The copy built without the wipe (Verify's) | Open, nit: scripts/web-jsc.sh and harness.js say "a copy built without the wipe"; since E20-S8b that copy must turn off all three of larsal-crypto's stack wipes, or `selftest`'s T27d fails for E20-S8b's five operations. To E20-S9 part 1's round 2 with C1-11's second half and C2-8 (a), or the coming guarded wasm lane (F-1301) |
| F-902, F-903, F-904, F-906, F-907 | Status cells in E20-S7-proposed-rows.md: each closes its wasm side here and stays open for the page (E20-S8a) or E20-S9 |
| F-905 | Open for E20-S10's Rust half, unchanged |
| LD-670, LD-871 | Done by this part (card items 13 and 14) |
| Carried to the story's other parts | the server's checks of the board's line (part 2, in this candidate), the Mac's Add a Browser and its words (a later part), the page (E20-S8a), the PRF output (E20-S9) |
| Critical or High | None open |

## Verify's own notes

- The pick's subject says "the passkey's secret opens the account inside the vault code". In this part the password opens the account's blob, with the account secret from a kit or a seal; a passkey's PRF output comes with E20-S9. The commit is landed as reviewed; the board line and this page say what the part holds.
- pins.json's m45 review says each pick was "a three-way pick from its base". By row 1 a pick whose base is not on Main is same-context, and this part's base e765673f is not on Main. The content claim holds either way (22 of 22 blobs equal). The words are levers/m45_picks.py's (its limits text), the lead's to fix for m46.
- The lead's builds/m45-verify/note.txt names builds/records-m45/picks-check.txt and probe-*.txt, which are not there; Verify proved the pick and the merged places itself.
- The lead's builds/records-m45/lead-rows.md changed while Verify worked (SHA-256 `4744d175…ccfa` when first read, `1764405b…ed40` at the end); Verify read the final E20-S7 (a) to (f) again. They now say the Checkers' tests and the kit fix land as the lead's m46 commits.
- `vault.wasm` is 2,723,760 bytes at the top against the Builder's 1,027,886 at eee01a18; the growth is E20-S8b's (larsal-core in the web vault, LD-866), as its round 2 reported 2,723,344 at its head.
- No fuzz target reads a kit's text or an account blob (`kit::read`, `unlock::Blob::read`); both are fixed-size reads with bounds checked, and C9 tries them with hostile lengths. The brief asks for no fuzz time, so the run of record's 45 routes stand.
- The browser suites (headless Chromium through extension/test/driver.py) were not run: the pick touches no file of extension/, web/ or larsal-browser, and its `vault.wasm` changes are proven under jsc and by the reproducible build.

## Limits of this signature

- The first of the story's parts. The story's Checks line, the server's refusals and "no device is registered before Codes match" are proven whole only with part 2 (its own Verify) and the Mac's part; the board line says in work.
- No guarded step builds wasm32 or runs jsc (F-1301): C1 to C9's jsc proofs, the reproducible web build and the wasm mutants are Verify's own runs in its root, under the same profiles but not the guarded tool.
- The run of record was read from the lead's copies and the parts' roots, not run again by Verify.
- The mutants are a sample: 13 rules, a planted leak and two probes of Checker 1's gaps, not every mutant the Builder ran (50 native, 42 wasm).
- The Checkers' tests and Checker 2's kit fix are not in m45; their proofs are m46's Verify's, and the kit fix needs a red-before check that works on that tree (C2-2 above).
- Timing and memory figures are this Mac's (Apple silicon, Rust 1.99.1), on battery, discharging, powermode 2.

## Evidence

Paths under Verify's root /private/tmp/larsal-m45v-e20s7w-8w4C40W8, unless they start with builds/ (in the lead's checkpoint folder, larsal-checkpoints/resume-2026-11-06/) or with larsal-checkpoints/. The proposed rows file's hash is in FINAL-SEAL.json, with this page's.

| File | SHA-256 |
|---|---|
| builds/e20s7w/r1/own.patch = proof/own.patch | `bd0523059d9698181bb147c887c228252954dd47472f388787c5ffcf11f87110` |
| builds/e20s7w/r1/source-seal.json | `931410dae857e032142cf74cabdae08819651b5480e961d850189bfb3f589e0d` |
| builds/e20s7w/r1/c1/FINAL-SEAL.json | `d44878ce2fdbbdfdb8a6440729c538789f64a78edd04273625170cb59bb88f09` |
| builds/e20s7w/r1/c2/FINAL-SEAL.json | `2a95cf898c9fdc62b6f4615ff912f1c012d14dc6cb8f09c40bd5646c83af34f8` |
| builds/e20s7w/r1/results-r1213/c1.json | `1a288672114e00e993faa1daf50f4d4c71dddf2e8d12502348fb97de8e614585` |
| builds/e20s7w/r1/results-r1213/c2.json | `6815e60a3bcffbbd9f6e3fe977ded2b74c05a62a8390892729e88609dce268da` |
| builds/e20s7w/brief.md | `4531b2124631642e31f9ad960033c5fc2e4eb30ed6c23a9751fff8a46b9ff95b` |
| builds/records-m45/lead-rows.md (as last read) | `1764405bc82cf994c0eca584603f722c94f22789309f463d6055f314034fed40` |
| builds/m45-verify/run-facts.txt | `5812aa43cb61599d9b98ddf15b6b448b838059d9cdfc70021eb60acbba7257b0` |
| builds/m45-run/part1/summary.json | `48a268921cd24ba9f13b64b09b6716b7b9f0055334bac0090ec63d9f72a658c7` |
| builds/m45-run/part1/run.json | `e845cd1dacfb97c9207c6233917d1fab8990a5ed7a0ef8dff32f4e9d9cf2baf2` |
| builds/m45-run/part2/summary.json | `dcbd95edc775e43ac20e37acff9fe1e9761e0410df51dd1236922971e4e834e1` |
| builds/m45-run/part2/run.json | `cffbcff28c9bac193e82a2ba197f3873e58a6434df4fa479994a7eed95f5547f` |
| builds/m45-run/part2/test-names.json | `8259924498867c1b099368279515f5d8e85681ebe436a6fceeca266b7c8a2bf3` |
| builds/m45-run/part3/summary.json | `91c492402e5e68eb9685a5dc420fafdd869c812a104c0fcfd621e5363d7ab7f1` |
| builds/m45-run/part3/run.json | `cf5a24d73427959c8dc60cbcca6f4d1d9bf7389825db22cfa3611f51dbf1b4da` |
| builds/m45-run/part3/test-names.json | `eadac6429bf389ce5027514b129d63ac9966c90aaf281191b80bb4cb26c496f0` |
| larsal-checkpoints/resume-2026-11-06/test-names-1bf6717.json (the baseline) | `8954d89c8d9ef396d4f2d6e1a57af530fc0e4541e1c4235199bd4d838a572a38` |
| builds/records-m45/waivers-m45.json | `4cf9ab76c2158015a1be89f9e4900f32a4d290ea9721fda51d86ce445d07415a` |
| proof/pick-blobs.txt | `605063569ae23ae2b5ad5207c8a043da1dd738e54d34097496a809db1979fd2c` |
| proof/pins-check.txt | `71033bfcc40f739e21a5d9e19ae7d74a9ca8b054811f8d62ad978829b2d52122` |
| proof/cards-anchors.txt | `abb8629b59b74c709544acb4ea30b590005f3b6f462cef50920fb5cf2bf66b0e` |
| proof/own-tests.txt | `ea27177f864561b7773687a733daa381a5d064d743cd2a1a3bda407314c1c6c9` |
| proof/parts.txt | `1f68bb5e9d9489dbdee2c3ac7fd5add19cbbf14e7f3c7bb761795b3f5fe949e1` |
| proof/wasm-top/wasm.sha256 | `83f8a6465e2460b31b9683e1a9d20151cbc2b9de7e1be85d783a1b02df796b82` |
| proof/wasm-top/abi.txt | `3c6047943615c8e2201a3a7bef3d9f44d5efe7327b89d1692594df45d5f6ba1e` |
| proof/wasm-top/signin.txt | `88b3c156ad86b5d348ef193cbd5938e2fd01788cf976db725293aedf78742c22` |
| proof/wasm-top/t10cap.txt | `0105568cbabfef60a254157dc2cdbef1d2b2caaad3dc2ddc2d0406f8e856f730` |
| proof/wasm-top/fixtures.txt | `11a2c619ef564fada24efd6fd1e0ade33944680f6f18291fa6cc1507da6148d3` |
| proof/wasm-top/nowipe2-copy.diff | `fa3cbfbdab5965594af22f201eca7e111851f8d764b85b9b4b6c6252efb96b90` |
| proof/wasm-top/nowipe2.txt | `d69054752bd2ce1386ee17c74e1e2db55d1c787e9619591ff6c1746dc11a46dc` |
| proof/wasm-top/work2.json | `e230cb32cbe5ef3784c6f8a69cdec339f692add040b8697dae17fd6443affb4e` |
| proof/wasm-top/selftest2.txt | `36a051ba37ba2daec061e2275bc1f80977a5556024cc76a95e84a9b68fb155dd` |
| proof/wasm-top/nowipe.txt (the first copy) | `5ebcb940334b67b3716f9b4a0d321faa3c7a5a63e0d98ca6558935740cc57192` |
| proof/wasm-top/selftest.txt (with the first copy's work file) | `6260ac6491dc10335b79fee8e9287108c783a498e69ab1ed0b482810732cb55f` |
| proof/probe-c22.txt | `f3cf9567d1ae3624e705b5dc8558b9f4c426bad8d025adead0070655491bb6c4` |
| proof/mutants-native.tsv | `e9871cc872b1ac61414df96622040bcb710a65ef0d190c1798447a3ee03113f7` |
| proof/mutants-wasm.tsv | `a3152da61e6e9f8d0a4f814c6a92bd36d831406cb23614b1a721f94ee93ee2da` |
| bin/mut.py (the mutants' edits) | `5d40558d9b9c2a76ba33c20f0e015e4e75856fe725fbbb9f8addea5aeca4cf80` |
| proof/clippy/clippy-web-selftest.txt | `508c8557b7f159ea3c7b98692273f579accfb6b5e914d98c2040d514ebe92a39` |
| proof/clippy/clippy-sync.txt | `50f4519b2b3881d7ce47e19fbe22ad848f411d0351c0f107393c0948c0b6a654` |
| proof/clippy/clippy-wasm.txt | `4953348d96bb10df4d5f867499326f35537c73b7697b937aac3ee6d9a53e3b86` |
| proof/clippy/clippy-wasm-selftest.txt | `7f0dda08ff843618b18f529d0bf594386ac306b351ebe3320d91524c72e6cf3e` |
| proof/clippy/tree-wasm.txt | `48eda69d740aeaa3d78598c4493ce33ed691e05fcaa3e406010a94e45dadc4b5` |
| proof/meaning.txt | `e608d5eed0c484b2f3fde713c4cc2fc2e753d95bf2d94ed472fa2ca9a3f50d35` |
| proof/repro/compare.txt | `d018151e211211ce5a70a0123e0d3e7a7c187f3d3aa6d66da712c92641b9e64f` |

## Report end

- Story: E20-S7, part 1 (the Rust half).
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E20-S7-adding-a-browser.md` (part 1's section of the story's page).
- Proof: this page; commit `376ff3822c62bc3f6b8e2fecf22dba01b30915f7`, the pick `d8f0fbdb96f1bf4db081bb8efd1b3f282bd4fec5`; run roots /private/tmp/larsal-gc-376ff38-DA5y, /private/tmp/larsal-gc-376ff38-8Fe3 and /private/tmp/larsal-gc-376ff38-Tssa; Verify's root /private/tmp/larsal-m45v-e20s7w-8w4C40W8; copies in larsal-checkpoints/resume-2026-11-06/builds/e20s7w-verify/.
- Open: the rows above, none Critical or High.
- Next step: the lead puts this page in place and, in E20-S7's records commit, sets the status line to in work with part 1's commit, writes the card words, adds the LD and findings rows of E20-S7-proposed-rows.md, and runs the name guard; m46 lands the Checkers' tests and the kit fix with a red-before check that works on its tree.
