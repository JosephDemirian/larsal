# E20-S8b Browse, search, Show, Copy and codes on the web: Verify sign-off

Story: E20-S8b (plan/epics.md, its card and Checks line), built in parts (LD-1520). This page holds part 1, the Rust half; part 2, the page, adds its own section when it lands, and the story is Done only then.

## Part 1: the Rust half (m45)

Story papers: builds/e20s8bw/ (brief.md with rulings R1 to R8 and checks C1 to C9, r1/note.txt, r2-rulings.md, round 2's r2/ folder); the lead's m45 rows (builds/records-m45/lead-rows.md: rows 1 to 17, and E20-S8b's block (a) to (f)); the lead's notes for the m45 Verify (builds/m45-verify/note.txt, run-facts.txt). Cards: WEB-01 (WEB-01.2 to WEB-01.5, WEB-01.11 to WEB-01.15, WEB-01.17; T10, T12, T15, T25, T26, T27d), FEA-01.6, FEA-01.19, FEA-01.31 to FEA-01.34, FEA-04.10, FEA-04.11, FEA-04.14, FEA-05, MOD-01.7, MOD-01.8, MOD-08.25, MOD-12.16, INT-04.1, INT-04.51, INT-04.55; LD-126, LD-133, LD-136, LD-866.
Date: 2026-12-15.
Role: Verify. It proved from a private clone that the E20-S8b pick on candidate-m45 is the round 2 patch both Checkers approved, that no later pick, fix or table touches the story's 33 paths, and that the tables commit moves only what the picks made; read the lead's three-part run of record of the candidate's top and found the story's 21 test names in it; read the code against the brief's checks and the sensitive rules (rule 3, rule 4, LD-340) and answered the brief's Checker 2 questions itself; prepared its own jsc runs and mutants for the top through the side lane, which held them for power so that none ran (section "Verify's own runs"); judged every Checker finding, every builder row and every carried item; and wrote the card, LD and findings rows (E20-S8b-proposed-rows.md).

**Result: SIGNED WITH LIMITS.** The pick d3751e91 on Main is exactly round 2's approved patch (33 paths, +2816 −482, every blob equal to the approved tree's), and no later commit of m45 changes any of its paths. The tables commit moves 47 pins in 41 rows, each by a commit that changed its path, adds two fuzz routes (proto_webauthn, webauthn_reader) and moves proto_approval's, none of them this part's; no grant is added or widened. The three parts of the run of record of 376ff382 pass, each under the owner's cap and the tool's 3,540 s alarm, each tied to the one before by SHA-256, with 0 names lost, 0 newly ignored and 1 waived (the renamed test of this part, its waiver row's reason), and all 21 of the part's new or renamed tests are in part 2 with their builder's status (20 ok, the fixture writer ignored by design). No reply of `vault.wasm` but `entry_value`'s and `otp_code`'s carries a protected value; the vault's protected text stays in Rust types that wipe on drop, the allocator wipes every block Rust frees, and the stack an operation used is wiped when it returns. Nothing Critical or High is open. The limits are listed at the end: chiefly that no guarded lane builds wasm32, so the jsc proof is the builder's and both Checkers' runs at the approved head on these same files, Verify's own runs at the top having been held by the side lane for power; and that part 2 (the page) holds the card's Checks.

The part holds no key of its own. Its secrets are the vault's protected values, a value the user asks for with Show or Copy, and a one-time code. Every wipe goes through larsal-crypto (`SecretBytes`, `SecretString`, `scrubbed_deep` and the new `wipe_block`, all zeroize's volatile writes), and the one-time code's HMAC through larsal-crypto's `mac`; larsal-web and larsal-core name no crypto crate (their manifests: larsal-core, larsal-crypto, larsal-model, larsal-format, larsal-proto; larsal-model, larsal-crypto, larsal-format, regex-automata, regex-syntax, zxcvbn). The new `unsafe` is in larsal-web's abi.rs only: the zeroing allocator's `unsafe impl`, its three `unsafe fn` and four `unsafe` blocks, each with its SAFETY note.

### The whole difference

| Item | Result |
|---|---|
| Base | Main d797610636ca62eeb7cd4a4b56a5bb81724eb01e (after m44). The reviews ran on eee01a18e64a300951906406c3763038c74c9ab6, E20-S7 part 1's head |
| Commits | candidate-m45 on Main, in this order: E20-S5 `450c08a18f27ea21948777ee2cb1ef6f08595c13`; E20-S7 part 1 `d8f0fbdb96f1bf4db081bb8efd1b3f282bd4fec5`; E20-S7 part 2 `346c9c03a5d66c9ac35541296a350051659bce36`; **E20-S8b part 1 `d3751e9120d521437b49befc70094531f0389c55`** (tree 13338057); E20-S10 part 0 `8e7648f5fdfc4302490fdca3d454564ab0076ee3`; E19-S1 `290accb33eb8b5d1c6329464ff31b98b7a3e25f0`; E20-S8a part 1 `f9dc7a7a786ea5130d8586522e8afdd2f4317220`; the lead's fix `287ef744069a3f92edf811e540fe6cd6daf5dd33` (WEB-04's words, one path); the tables `376ff3822c62bc3f6b8e2fecf22dba01b30915f7` (tree 9d725faf78fe5e1ca79b839dc3a2ec505cc77360). Each one's parent is the one before. Author and committer of all nine: Joseph Demirian <hello@JosephDemirian.com>; no trailer (`git interpret-trailers --parse` empty), each body its subject alone |
| The reviewed patch | Round 2 fix.patch, SHA-256 `75f36c710b33d40bc19c97f74fcc7ae7cd29b61a39f9eed736c8fd3e78250062` (builder head b3568e680c76b9c6edc959a25689787798321497 on eee01a18, tree 4d5c87623326eb49a8bc2a1bb96d2b3582ffa0cd, 33 paths). Checker 1 and Sensitive Checker 2 of round 2 both APPROVE_EXACT_CANDIDATE (results-r1213/c1.json and c2.json); their seals name b3568e68, and their checkpoint copies equal the /private/tmp originals byte for byte; the builder's seal has the SHA-256 the lead's row names |
| Patch on its base | `git read-tree` of eee01a18 and `git apply --cached` of fix.patch in a private clone give tree `4d5c8762`, the approved tree and the head's |
| The pick is the patch | `git diff 346c9c03 d3751e91` changes exactly the approved 33 paths (+2816 −482). Each path's blob at the pick's parent equals its blob at eee01a18 (33 of 33), so the pick's mode, same-context or three-way, gives the same file; each blob at the pick equals the approved tree's (33 of 33), and each blob at 376ff382 equals the pick's (33 of 33): no later pick, fix or table changes a path of this part |
| What later picks change beside it | E20-S7 part 2 (the pick's parent) changes larsal-proto, which larsal-web links: not the `Id` type that browse.rs uses, but `vault.wasm` at the top is not the approved head's file (its signing-in code is E20-S7's). E20-S8a part 1 changes spec/web/WEB-01-pages.md (3 lines: the `entry` state's `MSG-WEB-DATE-INVALID`) and larsal-ffi's promise.tsv (its own web/app.js rows); none of this part's card quotes is touched (each still stands once, proof/anchors.txt) |
| Tables | 376ff382 changes only scripts/guarded/tables/pins.json and routes.json. pins.json: `reviewed_commit` 20348320 → 287ef744, one new review "m45", the old reviews, byte checks and 69 row names unchanged, no row field but the pins moved; 41 rows and 47 pins moved, each to its path's hash at 287ef744 and each by a commit that changed its path (Cargo.lock 1, larsal-core 1, larsal-crypto 1, larsal-ffi 31, larsal-proto 1, larsal-server 2, larsal-sync 8, larsal-sync's test_server.rs 1, vendor 1). routes.json: two new fuzz routes with their `[[bin]]` blocks (proto_webauthn, webauthn_reader) and proto_approval's moved hash, all larsal-proto's (E20-S5, E20-S7), each value the SHA-256 of its target file at the top; nothing of this part (it adds no fuzz target). native-expected.txt (633 19), programs.json and needs.json do not move: this part adds no Swift test, no APP-09 test and no test program |

### The run of record: 376ff382, three parts

| Item | Part 1 `--part 1/3` (static) | Part 2 `--part 2/3` (rust) | Part 3 `--part 3/3` (native, docs, fuzz) |
|---|---|---|---|
| Root | /private/tmp/larsal-gc-376ff38-DA5y | /private/tmp/larsal-gc-376ff38-8Fe3 (`--part-of` part 1) | /private/tmp/larsal-gc-376ff38-Tssa (`--part-of` part 2) |
| Overall | **PASS** (only static) | **PASS** (only rust) | **PASS** (only native, docs, fuzz) |
| Commit and tree | 376ff382, tree 9d725faf | the same | the same |
| Tool | "13:32:47 tool against the commit: equal"; 23 tool files, custody 0 changed (19 executables); 69 grants read, 0 withheld | "13:52:53 tool against the commit: equal"; the same 23 hashes | "14:32:31 tool against the commit: equal"; the same 23 hashes. Verify hashed the 23 files at 376ff382 itself: equal |
| Tie to the part before | none (first) | part 1's run.json `e845cd1d…` and summary.json `48a26892…`, both equal to the files | parts 1 and 2: part 2's run.json `cffbcff2…` and summary.json `dcbd95ed…`, equal to the files |
| Steps | static 959.3 s: 19 of 19 (fmt, fmt-fuzz, clippy, clippy-app09, clippy-net, vendor, server-blind, sync-link, ffi-surface, names-self-test, names, unsafe, swift-format, swiftlint, deny, deny-fuzz, audit, audit-fuzz, audit-copies), each exit 0; names PASS (12,871 files); unsafe 803 in 22 crates; advisories, bans, licenses, sources ok | rust 2152.5 s: 6,532 passed, 0 failed, 178 ignored, 209 of 209 programs (workspace 5,149 in 182, sync 956 in 18, net 94 in 2, release 288 in 6, release-browser 45 in 1); the 3 ignored tests run alone passed | native 808.8 s: Swift 633 tests in 101 suites, 633 passed, 0 failed; APP-09 19 passed. docs 210.3 s: 26 passed. fuzz 476.8 s: 45 routes (routes.json's 45), all exit 0, fewest runs 1,156; this part adds none |
| Time and alarm | 971.0 s, hold wait 0.0 s, no alarm | 2195.3 s, hold wait 0.0 s, no alarm | 1419.6 s, hold wait 90.0 s (1509.6 s wall), no alarm |
| Baseline | test-names-1bf6717.json (m44's run of record, SHA-256 8954d89c…): 0 compared | 6,607 compared, 0 lost, 0 newly ignored, **1 waived**, 104 new | 678 compared, 0 lost, 0 newly ignored, 0 waived, 0 new |
| Waivers | waivers-m45.json (SHA-256 4cf9ab76…), 1 row: `rust:workspace:larsal-web/deps::e20_s3_b14_larsal_web_names_four_crates`, which this part renames to `…_five_crates` (larsal-web links five crates of ours from it on, LD-866; lead row 14) | the same file; the waived name is that row's, and the new name is in the run, ok | the same file |
| Crash reports | none new; own and not on purpose: none | none new; own and not on purpose: [] | none new; own and not on purpose: none |

The lead's copies (builds/m45-run/part1, part2, part3) equal the roots' run.json, summary.json, summary.txt, run-start.json and test-names.json byte for byte (proof/run-copies.txt). The Swift and APP-09 counts equal scripts/guarded/tables/native-expected.txt at 376ff382 (633 19); this part adds no Swift test, so the count does not move.

### The story's tests by name

| Check | Result |
|---|---|
| Tests the part adds | 20 new and 1 renamed (a static read of the 33 paths at eee01a18 and 376ff382, proof/test-names-static.txt), each in part 2 with the builder's status (proof/story-tests-in-run.txt): larsal-core `view::tests::f272_the_password_stays_hidden_with_the_vaults_flag_off`, `fea10_1_mod01_8_the_view_lists_fields_in_order_and_hides_by_both_flags`, `int04_4_the_passkey_line_falls_back_to_a_user_name_that_shows`; larsal-ffi `views::tests::f272_a_password_the_vault_does_not_flag_has_no_text` (workspace and sync lanes); larsal-web `host::tests::e20_s8b_web01_3_the_zone_is_asked_in_milliseconds_since_1970` and fourteen `ops::browse::tests::e20_s8b_*` (the f272 one, web01_3 twice, web01_4, web01_5 twice, web01_11, web01_12 four times, web01_13 twice, web01_15); `deps::e20_s3_b14_larsal_web_names_five_crates`; all ok. `web_open::e20_s8b_jsc_fixtures`, the jsc fixture writer, is ignored by design |
| Gone | one, `deps::e20_s3_b14_larsal_web_names_four_crates`, renamed; waived with its reason (above) |
| The crates the patch changes, in part 2 | larsal-core: workspace 853 ok and 24 ignored in 33 programs, release 288 ok in 6; larsal-crypto: 361 ok and 20 ignored in 24 programs; larsal-ffi: workspace 717 ok and 25 ignored in 18 programs, sync 956 ok and 26 ignored in 18; larsal-web: 41 ok and 4 ignored in 3 programs (deps, larsal_web, web_open). 0 failed. vendor/zxcvbn is a vendored copy, not a workspace member: its change 11 runs through larsal-core's fea05 and zxcvbn_copy programs and larsal-web's web01_12 tests, all ok |

### The order of checks

The Checks line of E20-S8b (plan/epics.md) is the page's: "on E20-S8a's setup: browse, search, Show and codes work against the demo vault; an entry titled with an HTML tag shows the tag as text; a shown value is dropped on Hide, on entry change and on lock (a test reads the page's state); a copy happens only inside the click, and where the clipboard cannot be cleared the plain message shows; parity reports against E20-S6's list and entry frames in Chrome and in an offscreen WKWebView; Safari runs wait for the owner's go (rule 10)." Part 1 has no page, so each item is carried to part 2. What part 1 gives each of them:

| Check line item | Part 1 | Where it is proven |
|---|---|---|
| browse, search, Show and codes work against the demo vault | The four operations and `vault_tree` work on the demo vault under jsc on release.wasm (browse mode: every field, passkey, one-time password and attachment name of the demo vault, each reply byte for byte the native operation's) | carried to part 2 for the page; the operations: browse mode (below) |
| an entry titled with an HTML tag shows the tag as text | `entry_detail` and `vault_tree` give the title as JSON text, unchanged; nothing in Rust reads it as markup | carried to part 2 (the DOM, `textContent`) |
| a shown value is dropped on Hide, on entry change and on lock | The value leaves only in `entry_value`'s reply, which `reply_free` drops and wipes; `lock` drops the session; browse mode counts a value 1, 2 and 1 times and a code 0, 1 and 0 times around `reply_free`, and 0 after the lock | carried to part 2 (the page's state) |
| a copy only inside the click; the plain message where the clipboard cannot be cleared | nothing in Rust | carried to part 2 |
| parity reports against E20-S6's frames in Chrome and an offscreen WKWebView; Safari waits for the owner | nothing in Rust | carried to part 2 |

The card's own text that this part holds: larsal-web links larsal-core (LD-866), its size measured (release.wasm 2,723,344 bytes at the approved head, 1,027,886 before; WEB-02's limit is 32 MiB); `vendor/zxcvbn`'s change 11, the year from the caller; `summer2019` and `4111-1111` rate as on the Mac under jsc with no trap (selftest's 12 bits rows); browse, search, Show, Copy and codes as operations. Then the brief's checks, one by one:

| Check | Proof | Result |
|---|---|---|
| C1 search as the Mac's under jsc, `is:weak` and `is:expired` too | `e20_s8b_web01_12_search_is_the_macs_with_the_webs_settings`, `_expired_days_are_the_browsers`, `_weak_rates_once_with_the_clocks_year` (part 2, ok); browse mode on release.wasm: FEA-01's queries on S1 and S2 and the kept vault's, each reply the native operation's, the native search compared with larsal-core's own | VERIFIED |
| C2 `summer2019`, `4111-1111` and the other year rows: the same bits on the Mac and under jsc | selftest mode's 12 bits rows (summer2019, 1991-04-13, 1992045, 4111-1111 at the clock's year, 2026 and 2076), each the native estimate; larsal-core's fea05 and zxcvbn_copy programs (part 2, ok) | VERIFIED |
| C3 an invalid pattern and a query over the limits | `e20_s8b_web01_3_orders_and_inputs_have_their_status` (part 2, ok): `invalid: true` for a bad pattern or a hit bound (FEA-01.31), status 6 for a query over FEA-01.32's limits (1,024 characters, 16 pattern terms), status 1 for input that does not read | VERIFIED |
| C4 `entry_detail` is larsal-ffi's view; T26's entries hide WEB-01.5's fields | both call larsal-core's `view.rs` (one code path); the builder's comparison in a private copy against larsal-ffi's view, Show, codes and search (r2/proof/c4.txt, its scripts r2/proof/c4-*), read by Checker 1; `e20_s8b_web01_11_the_entry_view_is_the_macs_without_a_passkey_field`, `_web01_5_no_listing_holds_a_hidden_value` (part 2, ok) | VERIFIED (the c4 comparison is the builder's, not rerun) |
| C5 `entry_value`'s values, and status 7 for passkey, one-time password, attachment and unknown names | `e20_s8b_web01_5_a_value_leaves_only_for_a_field_the_view_offers` (part 2, ok): refuses `password`, ` Password `, the passkey names, the one-time password names, attachment names and the empty name; answers in the recycle bin as in the tree; `_web01_13_a_value_resolves_as_copy_resolves_it`, `_one_value_has_the_macs_work_bound` (ok) | VERIFIED |
| C6 `otp_code`: RFC 6238 at 59 s gives 287082 with 1 s left, the other vectors, RFC 4226, T15's error states | `e20_s8b_web01_15_codes_and_their_error_states` (part 2, ok): 59 → 287082/1, 1111111109 → 081804/1, 1111111111 → 050471/29, 1234567890 → 005924/30, 2000000000 → 279037/10, 20000000000 → 353130/10; RFC 4226's counters; the four message ids; no settings is status 7; `_web01_4_a_codes_reply_never_grows_its_buffer` (ok) | VERIFIED |
| C7 no protected value, raw, hex or base64, in any reply but `entry_value`'s and `otp_code`'s | `e20_s8b_web01_5_no_listing_holds_a_hidden_value` and `e20_s8b_f272_a_password_the_vault_does_not_flag_stays_in_wasm` (ok); browse mode's scans over six vaults (withheld forms: s1 12, s2 0, kept 81, deep 0, flags 21, slow 18) | VERIFIED |
| C8 release.wasm's imports and exports exactly WEB-01.3's; no clock, file or thread path (R7) | abi mode, 15 checks: imports exactly `random`, `now_ms`, `zone_offset`; exports `memory`, the buffer calls and one per operation; the call graph read in the file built with names (r2/proof/callgraph.txt): the one way to a clock is Argon2's calibration, which the web host never runs (`f1072_the_web_host_never_calibrates`, part 2, ok), lead row 17 | VERIFIED, with row 17's exception open (Info) |
| C9 the natives' tests, check-vendor, cargo deny, clippy on both targets, fmt, the name guard, check-server-blind, HOST-RULES 15 | part 1: fmt, clippy (native), vendor, deny, names, server-blind and the rest, 19 of 19; part 2: every Rust lane, 0 failed. clippy for wasm32 is no guarded step: the builder's static.txt at the head (clippy-wasm and clippy-wasm-selftest ok); Verify's own run at the top did not start (below) | VERIFIED, clippy for wasm32 at the head only (limit 3) |

### Key handling (rule 3, rule 4, LD-340)

Where each secret lives, what wipes it, and which crate does the crypto, read at 376ff382:

- **The vault's protected values** (a Password always, F-272; a field with its own flag; a title or user name the vault's flags protect) stay in larsal-model's field values inside larsal-web's `Session`, in linear memory. `vault_tree` and `entry_detail` give `null` in their place (`view::shown`, `view::is_protected`, view.rs:26-28; browse.rs:115 and 126); searches give ids only. They are wiped when the session drops them (`lock` is `*s = Session::default()`, ops.rs:347-348; `vault_open` replaces the vault and clears the ratings, ops.rs:155) by `SecretString`'s drop (larsal-crypto secret.rs:315) and the zeroing allocator.
- **One value asked for with Show or Copy**: `entry_value` resolves it with the Mac's Copy context and its work bound (`refs::copy_context`, `COPY_BUDGET`, browse.rs:154-164), only for a field `entry_detail` offers Show or Copy for, its name letter for letter. The resolved `SecretString` is dropped and wiped in the call; the reply is a `SecretBytes` kept by the module until `reply_free` or the next operation (abi.rs:187 and 197), then dropped and wiped (secret.rs:230).
- **A one-time code**: larsal-core's totp.rs decodes the secret and computes the code through larsal-crypto's `mac` (totp.rs:24); `otp_code` writes the code into a 64-byte reply buffer that never grows (browse.rs:194-202, `e20_s8b_web01_4_a_codes_reply_never_grows_its_buffer`), a `SecretBytes`. No reply holds the one-time password secret.
- **Copies a crate makes and frees** (zxcvbn's copies of a password it rates, the search's lowered texts): the zeroing allocator `Zeroing<System>` in abi.rs:39-71 wipes every block Rust frees through larsal-crypto's `secret::wipe_block` (secret.rs:95-97, zeroize's volatile writes) before dlmalloc gets it back; the old block of a buffer that grows is wiped too, as `realloc` is the trait's default (no check holds that half yet: C1R2-F1 and F2, below).
- **The stack**: every operation runs inside `scrubbed_deep` (abi.rs `run`, secret.rs:84), 256 KiB wiped when it returns; the deepest operation measured, the search for a group 500 levels down, writes 89,267 bytes (the builder's nowipe WORK, builds/e20s8bw/r2/proof/nowipe.txt; Checker 2's own nowipe build gave the same WORK).
- **Input buffers** are `SecretBytes` in the module's map, freed wiped whatever the status (abi.rs:12-16).
- **Outside linear memory** (wasm locals, JavaScript's copy of a reply) nothing can be wiped; WEB-01 says so, and the page's lock zero-fills the whole memory (WEB-01.17, part 2).
- Crypto: only larsal-crypto imports zeroize and the hash and MAC crates; larsal-core's Base32 and the search are Larsal's own code; the part adds no crate (Cargo.lock's change is the new larsal-core dependency of larsal-web, and zxcvbn's copy is vendored). LD-340: the part adds no network call and no server path; the server sees nothing new.

The brief's Checker 2 questions, answered on the picked tree:

1. *Can any reply but `entry_value`'s carry a protected value?* No, by each way the brief names. A reference or placeholder: `vault_tree` and `entry_detail` give stored text, never resolved (browse.rs:102-103 and 115), so `{REF:…}` or `{PASSWORD}` in a field that shows stays raw; only `entry_value` resolves. A field name with odd case or spaces: the F-272 clause and the vault's flags match exact names, as on the Mac; `password` or `Password ` is a custom field, hidden only by its own flag; `entry_value` matches the name letter for letter (browse.rs:155). A history entry: no operation reaches one (`entry` walks the groups' entries, browse.rs:237-244; history items are not among them). The recycle bin: its entries answer by id with the same rules. An attachment name: names only, never bytes; `entry_value` refuses them. A custom icon: `icon` is 0 for an entry and null for a group, no image data (ops.rs:300 and 308, browse.rs:127). A search term: yes, a search tells by its ids whether a protected value matches, one query at a time; that is FEA-01.33's rule on both apps (lead row 16, no code), and `_name:` of a passkey field no longer matches (C2-F5's arm). Checker 2's F1 adds the one way a search reads a passkey field: a placeholder of it in one of the four resolved fields; no reply holds the value, it is the Mac's rule too, and a Low row is opened for it (below).
2. *Can a query or an entry make the instance trap, loop or use memory without a limit, and what does the page see?* Loop: no. `is:weak` rates at least one password per call and stops starting new ones after 200 ms (`fill_while`, health.rs:387-400; `e20_s8b_web01_12_a_long_rating_comes_in_steps`), so a run of calls always ends; a search stops at its work bound and says `invalid`; resolution has its depth and `COPY_BUDGET` (100,000,000 steps); a query is at most 1,024 characters (status 6 above). Trap: no new path; the group tree is bounded by the format's element depth (512), and the 500-level search uses 89,267 bytes of the 1 MiB stack; times saturate; the year comes from the caller; `Instant::now` stays reachable only through Argon2's calibration, which never runs on the web (row 17). An allocation failure inside an operation aborts: the page sees a trap and, by WEB-01, locks and zero-fills the memory. Memory: replies are bounded by the vault; the ratings cache holds one number per entry and change time, cleared when a vault opens and at the lock.
3. *Is every copy of a secret wiped in wasm memory after `reply_free` and lock?* Yes, for everything the module allocates: browse mode's counts (a stored password 1, 2 and 1 times around Show and `reply_free`; a code 0, 1 and 0; 38 values of the vault, 37 in memory before the lock and 0 after it; the 546 ten-byte windows of the six 100-character passwords stay 546 through `is:weak` and the regular expression, then 0 after the switch and the lock), Checker 2's own probes A to C, and selftest's T27d with the measured WORK, all at the approved head. The builder's and the Checkers' mutants that take a wipe away (wipe-block, allocator, reply-kept, value-copy, stack; W1) went red there (below).

### Verify's own runs

All from the private clone at 376ff382 (`/private/tmp/larsal-m45v-e20s8bw-GjZ0NIG0`, mode 0700), every command under the `env -i` prefix with a private HOME, CFFIXED_USER_HOME, TMPDIR, cache and an empty CARGO_HOME. The light steps (git, hashes, reads, the name guard) ran directly. The heavy steps were set to run through levers/lead-tools/side_run.sh, builds under the lead's compile.sb and runs under run-key.sb, each with only the root path changed (`diff`: the root lines alone), 3 jobs and 3 test threads, with a copy of larsal-checkpoints/tools/rust-std-wasm32/1.99.1 as the wasm32 sysroot, its 54 files equal to its MANIFEST.json; none of them started (the last row).

| Run | Result |
|---|---|
| Seals, results and papers | every hash the lead's rows and the seals name matches its file (proof/evidence-inputs.sha); both Checkers' seals and results read APPROVE_EXACT_CANDIDATE for b3568e68, tree 4d5c8762 |
| The patch, the pick and the commits | the patch on eee01a18 gives tree 4d5c8762; the pick's 33 paths, their blobs at its parent, at the pick and at the top (proof/approved-paths.txt, pick-paths.txt, pick-blobs.txt); the nine commits' order, parents, author, committer and trailers |
| The tables | proof/pins-check.txt: only pins.json and routes.json move; 47 pins in 41 rows, each by a commit that changed its path; no grant added or widened; BAD 0 |
| The run's copies, tool and routes | the lead's 15 copies equal the roots' files (proof/run-copies.txt); the 23 tool files at 376ff382 hash as each part's `tool_sha256`, and routes.json's 45 fuzz routes are part 3's (proof/run-check.txt) |
| The story's tests | the 21 new or renamed names read from the 33 paths, each found in part 2 with its status (proof/test-names-static.txt, story-tests-in-run.txt) |
| The card's quotes | every quote of items 1 to 17 stands once at the base, the approved head, the top and in the working tree (proof/anchors.txt) |
| What `vault.wasm` links, approved head against top | `git diff b3568e68 376ff382` over larsal-core, larsal-crypto, larsal-model, larsal-format, larsal-proto, larsal-web, vendor/, Cargo.lock, Cargo.toml and scripts/web-jsc.sh: larsal-proto only (E20-S7 part 2: approval.rs, limits.rs, messages.rs, routes.rs, webauthn.rs, webauthn/records.rs and its tests; additions for the signing-in half, and `messages::Id`, the one item browse.rs takes from it, is outside every hunk) and four vendored crates' Linux files (E19-S1: getrandom 0.2.17 and 0.4.3, libc, ring; their new modules sit under `target_os` gates that wasm32-unknown-unknown does not meet). Cargo.lock and every other crate are the same |
| The new `unsafe` | the pick adds the allocator's `unsafe impl`, its three `unsafe fn` and four `unsafe` blocks in abi.rs, each with a SAFETY note, and one `#![forbid(unsafe_code)]`; nothing else (`git diff` of the pick) |
| Profiles and sysroot | compile.sb and run-key.sb differ from the lead's only in the root lines (proof/profiles.txt); the wasm32 sysroot copy's 54 files equal its MANIFEST.json (proof/sysroot-copy.sha) |
| The heavy steps | prepared and never started: in two steps of under 30 minutes, the release and selftest builds of the top with `scripts/web-jsc.sh build`, clippy for wasm32 (plain and selftest, `-D warnings`), the jsc modes abi, browse, signin with its native check, t10cap, nowipe, selftest with Verify's own WORK and time, then four mutant batches (below) and the native programs of the four crates. The chain was queued at 15:55:14, reordered at 16:09:03, and the side lane held every step for power: the Mac ran on battery, discharging, 32% at 15:36, 27% at 16:00, 25% at 16:10 and 22% at 16:18 with about an hour left (powermode 2), and the side lane starts a step only on AC or at 40% or more (the owner's power rule, 2026-12-07); another agent's step was waiting first as well. Verify stopped its own chain by its PIDs at 16:18:35 (logs/chain.txt), before the battery would run out |

Mutants. Verify's sample, nearest to a secret first, written as edits in bin/mutants.py for private copies of its clone, each with its control run on the unmutated copy: not run, for the reason above. What stands for each:

| Mutant | Rule | Test that must go red | What stands |
|---|---|---|---|
| password-always: `view::is_protected` without `name == "Password"` | F-272 | the three f272 tests | red at the head: the builder's (3 native, 2 jsc), Checker 1's, Checker 2's M1 (those three and no other) |
| vault-flag: `is_protected` without the vault's flag | R5, MOD-01.8 | `fea10_1_mod01_8…`, `e20_s3_web01_5_vault_protection_hides_titles_and_user_names` | red at the head: the builder's (3 native, 4 jsc), Checker 1's, Checker 2's M5 |
| wipe-block: `wipe_block` writes nothing | C2-F2, LD-133 | jsc browse, `e20_s8b windows` | red at the head: the builder's wipe-block (2) and allocator (2), Checker 1's allocator, Checker 2's W1 |
| reply-kept: `reply_free` keeps the reply | WEB-01.5 | jsc browse, the counts around `reply_free` | red at the head: the builder's reply-kept (8) and value-copy (8) |
| first-estimate: the clock asked before the first estimate | C2-F3 | `e20_s8b_web01_12_a_long_rating_comes_in_steps` | red at the head: the builder's, Checker 1's, Checker 2's M2 |
| passkey-name: run.rs's passkey arm removed | C2-F5, INT-04.55 | `fea01_13_field_sources` | red at the head: the builder's, Checker 1's, Checker 2's M3 and M4 |
| year: the year from a constant | R3 | `e20_s8b_web01_12_weak_rates_once_with_the_clocks_year` | red at the head: the builder's (1 native, 5 jsc), Checker 1's year and year-dates |
| detail-text: `entry_detail` gives a hidden field's text | WEB-01.5, C7 | `e20_s8b_web01_5_no_listing_holds_a_hidden_value` | no run by anyone; read: the test joins the tree, `entry_detail` of the demo vault's entries 0x31 to 0x3f and four searches, and fails on any protected value of six characters or more, any attachment's bytes or the one-time password secret in them, with a planted control (browse/tests.rs:412-446) |
| any-case: names matched with `eq_ignore_ascii_case` | WEB-01.5 | `e20_s8b_web01_5_a_value_leaves_only_for_a_field_the_view_offers` | no run by anyone; read: the test asks for `password` and ` Password ` and wants status 7 (browse/tests.rs:499) |
| foreign-offered: `rows()` without its passkey filter | INT-04.1, WEB-01.11 | `e20_s8b_web01_11_the_entry_view_is_the_macs_without_a_passkey_field` | no run by anyone; read: the test wants the foreign user name absent from the view (browse/tests.rs:358-360) and refused by `entry_value` (:483) |
| time-step: the code 30 s late | FEA-04.11, RFC 6238 | `e20_s8b_web01_15_codes_and_their_error_states` | no run by anyone; read: the test holds RFC 6238's vectors and their seconds left (browse/tests.rs:609-621) |

Seven of the eleven went red at the head on these same 33 files, run by the builder and both Checkers; the last four rest on a reading of their tests only. A limit (below).

### Checker notes, judged

| Note | Verify's judgment |
|---|---|
| C1R2-F1 (C1, nit), C2 F2 (minor): the realloc half of the allocator's design has no check | Real. Read at abi.rs:30-71: `Zeroing` leaves `realloc` to the trait's default, which allocates, copies and frees through `dealloc`, so a moved block is wiped; nothing goes red if a later change overrides it (both Checkers' probes stayed green). No secret is lost today (no checked secret buffer grows; the code's buffer is fixed at 64 bytes and tested). Goes to E20-S9 part 1's round 2 (an `st_` seam and a selftest check, the W3 mutant), as the lead rules; no row. Agree |
| C1R2-F2, C1R2-F3, C1R2-F4 (nits): the allocator row's unsafe count and proof file, the search row's round 1 times | Real; written into the LD rows (E20-S8b-proposed-rows.md). Agree |
| C1R2-F5 (nit): the corrected mutants scripts were only in the builder's root | Real; the lead copied them to r2/proof/bin-r1 and bin-r2 (both there). Closed |
| C1R2-F6 (nit): two zeroing allocators, one rule | Real (memory.rs names no wasm twin); the allocator's LD row names both files as one rule to keep in step. Agree |
| C1R2-F7 (pre-existing): the mask rule written twice, `view::is_protected` and `refs.rs`'s `masked()` | Real, read at refs.rs:536-545 and view.rs:26-28; they agree today only because the vault's flags cover the five standard fields alone. One Low row, open to the next story that changes larsal-core's view.rs or refs.rs. Agree |
| C1R2-F8 (nit): the passkey-name arm and the first-estimate order are checked natively only | Real, small: both rules are larsal-core code that the wasm build runs unchanged. Goes to E20-S9 part 1's round 2 (two kept-vault queries); no row. Agree |
| C2 F1 (minor): a passkey placeholder in the four resolved fields makes every search read that passkey field | Real, read at search/run.rs:273-279 (the search's context hides nothing) against refs.rs:289-307 (Copy's hides the passkey and one-time password fields); run.rs:521's comment says more than the code does. Not a reply leak: only ids, one query at a time, beside FEA-01.33, and only for someone who can already write the entry. One Low row, open to the next story that changes larsal-core's search, with P1 as its test and the comment's new words. Agree |
| C2 F3 (nit): the page story read round 1's CALLS.txt | Real; the lead's note in builds/e20s8b/r1/note.txt (2026-12-15 13:09:21) now names r2/CALLS.txt. Closed |
| C2 F4 (nit): the allocator's cost on the 64 MiB unlock | Real as an indication (side-lane times); written into the allocator's LD row. Agree |
| The builder's Open 1 to 8 | 1: lead row 17 (Info row). 2: lead row 16 (FEA-01.33, no code) and C2 F1's row. 3: lead row 15 (E4-S14b, Low row). 4: the two UTC rows (Low, open), read at larsal-ffi views.rs:931 (`Options::new(now())`, no zone) and :1216-1228 (`copy_context` with no zone): real. 5: the MSG-OTP-UNSUPPORTED row, to part 2. 6: no browser in this part; the page's browsers are part 2's. 7: the builder's failed lane was its own overlap, the passing run stands (proof/programs). 8: the two pasteboard tests skipped in mutant copies pass in part 2 (larsal-ffi workspace and sync lanes, 0 failed) |

### The open and carried rows

| Row | State | Where it goes |
|---|---|---|
| The Mac's date placeholders in UTC (Low); the Mac's `is:expired-N` in UTC (Low) | open | larsal-ffi's `resolved_at` and `run` take the zone Swift already gives the Health Check, before the public release (the builder's rows) |
| The Mac lists the foreign passkey user name as a custom field (Info) | open | for the lead: leave it out of `view::fields`, and the two apps are one |
| `MSG-OTP-UNSUPPORTED` missing from the page (Low) | open | E20-S8b part 2 |
| C1-F6: `Instant::now` through Argon2's calibration (Info, lead row 17) | open | the next story that edits larsal-crypto's calibration |
| MOD-12.17 not wired (Low, lead row 15) | closed by E4-S14b (m47), with F-1475's fix proof | E4-S14b |
| C1R2-F7: the mask rule twice (Low, new) | open | the next story that changes larsal-core's view.rs or refs.rs |
| C2 F1: a passkey placeholder read by search (Low, new) | open | the next story that changes larsal-core's search |
| The Password shown as text (High), the missing zeroing allocator (High), `is:weak` without progress (Medium), `_name:` of a passkey field (Low), a long `is:weak` run (Info), the zxcvbn clock trap (Info) | closed by round 2 | the builder's rows, with their tests (all ok in part 2) and mutants |
| The card's Checks (the page) | carried | E20-S8b part 2 |

Nothing Critical or High is open.

### Verify's own notes

1. proposed-LD.md's first row gives round 1's size of `vault.wasm` (2,895,948 bytes); round 2's release.wasm is 2,723,344 bytes (CANDIDATE-NOTES.md R8, builds/e20s8bw/r2/proof/wasm-sizes.txt and jsc-head.txt). Its stack row gives `vault_tree` 311, round 1's; round 2's WORK gives 327 (r2/proof/nowipe.txt lines 26 and 59, nowipe-work.json). Both corrected in the proposed rows.
2. pins.json's m45 review says each pick was applied "as a three-way pick from its base"; lead rows 1, 2 and 11 pick E20-S8b same-context (its base eee01a18 was not on Main). The two give the same files here, as each of the 33 paths at the pick's parent equals the base's. A words-only point for the lead's next tables text; no row.
3. The guarded run builds no wasm32, so clippy for wasm32 is no step of it (scripts/guarded holds no wasm32 target); the builder ran it at the head; Verify's run at the top did not start (power).

### What the guarded run does not cover, and what proves it instead

| Not in the run | What proves it |
|---|---|
| The jsc harness (abi, browse, signin, t10cap, selftest, nowipe and T25, time) | Checker 1's and Checker 2's own runs at the approved head b3568e68, each on its own build (abi 15 of 15, browse 78 of 78, selftest 311 of 311, all PASS; r2/c1-proof/head/, r2/c2-proof/wasm/), and the builder's (r2/proof/jsc-head.txt, selftest.txt, nowipe.txt). Every path of this part is byte for byte the same at the top, and what else `vault.wasm` links differs only by E20-S7 part 2's larsal-proto additions, which the browse operations do not use (Verify's own runs, the "What `vault.wasm` links" row). Verify's own jsc runs at the top did not start (power) |
| clippy for wasm32 | the builder's static.txt at the head (clippy-wasm and clippy-wasm-selftest ok); Verify's run at the top did not start (power) |
| The browser suites (extension/test/driver.py) | none apply: the part has no page and changes no extension file; the page's browser runs are part 2's |
| Long fuzzing | the part adds no fuzz target (routes.json gains no row of it); part 3 ran all 45 routes' seeds, and larsal-core's fuzz_seeds program ran in part 2 (ok); the long campaign is E13-S3's (LD-1523) |
| The reproducible build | Checker 2 rebuilt release.wasm at the head from a path of the builder's length and got the builder's file byte for byte once the 105 embedded source paths were swapped (r2/c2-proof/wasm/sr-compare.txt); the build script is unchanged by this part; E19-S1's `--web` row (F-1402, Low) stays open there |
| Mutants | the builder's (native 6 of 6 red, wasm 11 of 11 as wanted), Checker 1's 9 and Checker 2's M1 to M5 and W0 to W3, all at the head on these same 33 files; Verify's own sample of eleven did not run (power): seven of them have red runs there, four rest on their tests' assertions (above) |
| Timing | indications only, side-lane times |

Where an approval's limits lean on a guarded run: PENDING-RUNS.txt names none. Checker 1 relies on the milestone's run of record for the full lanes, and Checker 2 did not run clippy, fmt, cargo deny, check-vendor, the name guard or the whole workspace, and had 12 larsal-ffi failures under its private profile: part 1 ran fmt, clippy, vendor, deny and the name guard (19 of 19), and part 2 ran the whole workspace and the sync lane, larsal-ffi's lib among them (717 ok in the workspace lane, 956 ok in the sync lane, 0 failed).

### Limits of this signature

1. Verify ran no build, test, jsc run or mutant of its own at 376ff382. Its heavy steps were ready and queued through the side lane from 15:55, which held them for power the whole time (on battery, 32% falling to 21%, under the 40% the owner's power rule asks), and Verify stopped its own chain at 16:18:35 rather than let it start unattended after this signature. Everything Verify proves itself is read from git, hashes, the run's files and the code.
2. The jsc proof is at the approved head, not at the top: the builder's, Checker 1's and Checker 2's runs, each on its own build (abi 15 of 15, browse 78 of 78, selftest 311 of 311). It stands for the top because every file of this part is the same there, and what else `vault.wasm` links differs only by E20-S7 part 2's larsal-proto additions (the signing-in half; `messages::Id` untouched) and Linux-only vendored files; the top's own jsc runs are E20-S7's and the next wasm story's.
3. clippy for wasm32 ran only at the head (the builder's static.txt); no guarded step builds wasm32 (note 3).
4. Of Verify's eleven mutants, seven went red at the head in the builder's and the Checkers' runs on these same files; four (detail-text, any-case, foreign-offered, time-step) rest on a reading of the tests that must catch them.
5. The comparison against larsal-ffi's own view (C4) needs a private copy where larsal-ffi depends on larsal-web; it is the builder's (r2/proof/c4.txt), read by Checker 1, not rerun.
6. Times are indications from the side lane and jsc, not targets.
7. The card's Checks line is the page's: part 1 proves none of it alone; each item is carried to part 2 with what this part gives it.

### Evidence

| File | SHA-256 |
|---|---|
| builds/e20s8bw/r2/fix.patch | 75f36c710b33d40bc19c97f74fcc7ae7cd29b61a39f9eed736c8fd3e78250062 |
| builds/e20s8bw/r2/source-seal.json | 6e03957c6644a48564a68a77ada98dd39d1f797050086401d25f8b38c67340f1 |
| Checker 1's seal (root and r2/c1 copy) | 76e872e49bf55bde367c7c7f0321c9e8e73e50625b9bb06075155a6b8dfd6904 |
| Checker 2's seal (root and r2/c2 copy) | 087008af630755925f0abe160b5a9f3b6545ada9ae9c7f71a0cc22967a2fff55 |
| r2/results-r1213/c1.json | 6e197eb4f76d0beb8ff89d589a5ebdbf573e305f3176b6cb4c6f5c505b41af3a |
| r2/results-r1213/c2.json | 07942dce10098ff53db013710d771c40a9eee930a44c0101be5618bef7bd5832 |
| r2/proposed-LD.md | 00990097d3a0b44488b52c1b476cc8c02efefab2ebda0991abcd6d47d2d26574 |
| r2/proposed-cards.md | 5afa068e1e994b050bd11d9cd71cf2533603ac41f426b679018b9b3c84a223c0 |
| r2/proposed-findings.md | 431d516c8ab2bed8ac73cb14abfa745bbd0b7631b2e0b61a155eae136a3427be |
| builds/records-m45/lead-rows.md | 1764405bc82cf994c0eca584603f722c94f22789309f463d6055f314034fed40 |
| builds/records-m45/waivers-m45.json | 4cf9ab76c2158015a1be89f9e4900f32a4d290ea9721fda51d86ce445d07415a |
| test-names-1bf6717.json | 8954d89c8d9ef396d4f2d6e1a57af530fc0e4541e1c4235199bd4d838a572a38 |
| builds/m45-verify/run-facts.txt | 5812aa43cb61599d9b98ddf15b6b448b838059d9cdfc70021eb60acbba7257b0 |
| part 1 run.json, summary.json | e845cd1dacfb97c9207c6233917d1fab8990a5ed7a0ef8dff32f4e9d9cf2baf2, 48a268921cd24ba9f13b64b09b6716b7b9f0055334bac0090ec63d9f72a658c7 |
| part 2 run.json, summary.json, test-names.json | cffbcff28c9bac193e82a2ba197f3873e58a6434df4fa479994a7eed95f5547f, dcbd95edc775e43ac20e37acff9fe1e9761e0410df51dd1236922971e4e834e1, 8259924498867c1b099368279515f5d8e85681ebe436a6fceeca266b7c8a2bf3 |
| part 3 run.json, summary.json | cf5a24d73427959c8dc60cbcca6f4d1d9bf7389825db22cfa3611f51dbf1b4da, 91c492402e5e68eb9685a5dc420fafdd869c812a104c0fcfd621e5363d7ab7f1 |
| Verify's proof, in its root /private/tmp/larsal-m45v-e20s8bw-GjZ0NIG0: proof/anchors.txt | 2a9c8f1c4e6061f6fd525cd8262ca721a235986b97c20454813d39c869ad3499 |
| proof/approved-paths.txt and proof/pick-paths.txt (the same 33 paths) | 083d9e38e580f6b65006f72ae6ce44b938c27b2100e48b9050b7a206f7c71d85 |
| proof/pick-blobs.txt | 85618fdec343223e0b0a409b17d9519c08d69f969cadfaa931b71e6148512957 |
| proof/pins-check.txt | 6b27d3c941963836153f4e0591d22a254f39cd7a06c7a69cc3576116c275b432 |
| proof/run-copies.txt | 7d1c96001d2d212f547e9ce0a85f5e4876147f96b6bb38013c85118261b7780e |
| proof/run-check.txt | 72d95a3e0e81a304db871b003efc624db05f62d827e741853389e236ef4a6abc |
| proof/test-names-static.txt | bf897880be8da45a71a130a69df87cdad8110841032c279a4accbc165062cdff |
| proof/story-tests-in-run.txt | 9175205836918150dd02d91dbb497196897f935feb466d3e1aa6fe2472c2fa71 |
| proof/profiles.txt | 548738898f096ad6af5025882d0ae02b182c6d55f2a2c5a99404a2c6eca5ecc7 |
| proof/sysroot-copy.sha | e7faa373856bb805c84e4ae845f70017f05db048faa89abd1820abc1bd425dc6 |
| proof/evidence-inputs.sha | 554ce0922392016b71e466365f64194498bd1cecf37dc14a0fa980294d67a4d1 |
| logs/chain.txt (the queued chain and its stop) | d6f1e75ff4f88b25d89c859bd6fad969e75e7cccce7471213fd3b87e39a9e378 |
| bin/mutants.py (the eleven mutants, not run) | a6fae69d9fce6a3ffa78f911dfe72dca5f8e3a7243ab31389f05ca335400caff |

### Report end

- Story: E20-S8b, part 1 of 2 (the Rust half). Verdict: SIGNED WITH LIMITS. The story stays In work; part 2, the page, is to come.
- Files: this page (proposed as security/parity/E20-S8b-web-browse-and-search.md), E20-S8b-proposed-rows.md (the board line, card items 1 to 17, 13 LD rows, 13 findings rows), E20-S8b-verify-report.md and FINAL-SEAL.json, copied to larsal-checkpoints/resume-2026-11-06/builds/e20s8bw-verify/. No project file was written.
- Proof: the commit d3751e91 is round 2's approved patch, path for path and blob for blob; the run of record of 376ff382 passes in three parts tied by SHA-256, with the part's 21 tests in it; the sensitive rules hold in the code as read; nothing Critical or High is open.
- Open: two new Low rows (C1R2-F7, C2 F1), the builder's open rows (two Low, one Info, one Low to part 2, one Info to larsal-crypto's next calibration story), lead rows 15 and 16; C1R2-F1, F2 and C1R2-F8 go to E20-S9 part 1's round 2; the limits above.
- Next step for the lead: land the records (proposed rows), then restart E20-S8b part 2 on Main after m45 with builds/e20s8bw/r2/CALLS.txt.
