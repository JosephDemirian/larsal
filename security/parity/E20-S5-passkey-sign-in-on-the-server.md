# E20-S5 Passkey sign-in on the server: Verify sign-off

Story: E20-S5 (plan/epics.md, its card and Checks line), with the lead's rulings (1) to (8) of run 1 (levers/e20s5.js), the lead's note (1) to (12) and launch words (A), (B), (B2), (1) to (12) (builds/e20s5/r1/note.txt, lead-at-launch.txt), and the lead's m45 rows E20-S5 (a) to (f) (builds/records-m45/lead-rows.md). Cards: WEB-03 (WEB-03.2, WEB-03.4 to WEB-03.8, T02, T04 to T08), SYN-01.4 and SYN-01.15 (T25, T26), SYN-02.2 and SYN-02.3 (T03, T04, T17), SYN-04.12, SYN-04.13 and SYN-04.15 (T14, T17, T18), SYN-06.15 and SYN-06.19 (T24), and WEB-02.5 for the carried F-1378.
Date: 2026-12-15.
Role: Verify. It proved from a private clone that the E20-S5 pick on candidate-m45 is the round 1 patch both Checkers approved and that the tables commit adds and moves only what the picks and the lead's fix need, read the lead's three-part run of record of the candidate's top, checked the story's 27 tests by name in it, read the code against the Checks line and the sensitive rules (rule 3, rule 4, LD-340) and answered Checker 2's questions from that reading and its own runs, ran 16 mutants of its own and both Checkers' tests in a private copy, ran both fuzz targets 10 minutes each at the top, judged every Checker note and open row, and wrote the card, LD and findings rows (E20-S5-proposed-rows.md).

**Result: SIGNED WITH LIMITS.** The pick on Main is exactly the round 1 patch both Checkers approved, and the tables commit adds and moves only what the picks need. The three-part run of record of 376ff38 passes in each part, each under the 3,540 s cap, with 0 names lost and 0 newly ignored (one name waived: E20-S8b's rename), and every one of the story's 27 tests is in it, ok. larsal-proto's reader takes only CTAP2's canonical CBOR, a `none` attestation and an ES256 key on P-256 that `p256_public_ok` accepts, and the five published ES256 vectors read and verify. A sign-in verifies the signature first (with a decoy key for an unknown credential id), then the nonce, the user handle, the origin, the RP ID hash, UP and UV, BE as registered and a growing count, all in one answer; one `DELETE … RETURNING` on the store's one connection uses each nonce once. A browser's device row is made only at the seal, after the account identity key's composite signature over its passkey key verifies. The store keeps the session token's SHA-256 only: T17 searches every row and every file of the data folder, the WAL too. Each of Verify's 16 mutants, nearest the secrets first, went red in its named test; both Checkers' tests pass at the top; Verify's 10-minute fuzz run of each target at the top found nothing. The limits: the rules that only the Checkers' tests pin wait for the lead's m46 test commit (Low), the only authenticators tried are the published vectors, the tests' software passkey and the pinned headless browser's virtual one, no guarded step runs a browser, and a packed self attestation with a zero AAGUID is refused (Low, E20-S8a part 2). Nothing Critical or High is open for this story.

What the story keeps: the server learns a browser's passkey public key (65 SEC1 bytes after `p256_public_ok`), its credential id, the 64 random bytes of its user handle, its sign count and backup flags, the name the page gives, and the account identity key's 3,373-byte signature over that key; never a private key, a password or a vault key (LD-340). Its one secret is the 32-byte session token: drawn by `larsal_crypto::random::bytes` into a `SecretBytes` that wipes itself on drop (crates/larsal-server/src/webauthn.rs:294), written to the reply through `base64::encode_secret` (a wiping `SecretString`; the reply's byte buffer is a plain one, as for a Mac's session), and stored only as its SHA-256 (`token_hash`, auth.rs:160, larsal-crypto's `hash::sha256`) in `sessions.hash`. Nonces and user handles are no secrets: 32 and 64 bytes from `larsal_crypto::random::fill` (`draw`, webauthn.rs:243), each row deleted at its first use. Every signature check, hash and random byte goes through larsal-crypto's existing API (`sign::p256_verify`, `sign::p256_public_ok`, `pq::composite_verify`, `hash::sha256`, `random`); larsal-proto depends on larsal-model and larsal-crypto only, the pick changes no manifest but a comment in larsal-server's and two `[[bin]]` blocks in fuzz/Cargo.toml, and no Cargo.lock line.

## The whole difference

| Item | Result |
|---|---|
| Base | Main d797610636ca62eeb7cd4a4b56a5bb81724eb01e (after m44's records). The round was built on candidate-m43's top with E20-S4's handed-over head 270b10c745997566fda0b928e75fb015a858c240 merged in (launch words (B2)); its patch goes from that head |
| Commits | candidate-m45 on Main, each one's parent the one before: E20-S5's pick `450c08a18f27ea21948777ee2cb1ef6f08595c13`; E20-S7's picks `d8f0fbdb96f1bf4db081bb8efd1b3f282bd4fec5` (part 1) and `346c9c03a5d66c9ac35541296a350051659bce36` (part 2); E20-S8b's `d3751e9120d521437b49befc70094531f0389c55`; E20-S10's `8e7648f5fdfc4302490fdca3d454564ab0076ee3`; E19-S1's `290accb33eb8b5d1c6329464ff31b98b7a3e25f0`; E20-S8a's `f9dc7a7a786ea5130d8586522e8afdd2f4317220`; the lead's fix `287ef744069a3f92edf811e540fe6cd6daf5dd33` (WEB-04's words); the tables `376ff3822c62bc3f6b8e2fecf22dba01b30915f7` (tree 9d725faf78fe5e1ca79b839dc3a2ec505cc77360). Author and committer of all nine: Joseph Demirian <hello@JosephDemirian.com>; one line each, no trailer, and no agent or tool named in any message |
| The reviewed patch | Round 1 fix.patch, SHA-256 `2a7aa193c57a53b047cb5a7137e4a1690e76b5ba57878fd3464910a1e161a3ad` (226,357 bytes, 41 paths; head e765673fddfc91a98cda0602594a5b52c0195d44 on 270b10c7). Checker 1 and Sensitive Checker 2 both APPROVE_EXACT_CANDIDATE (results-r1213/c1.json, c2.json); their seals (SHA-256 `be60ec71…3db2` and `302c93c2…4f44`) and the builder's (`691a4e86…c2e7`) name head e765673f, and each seal's checkpoint copy equals its /private/tmp original byte for byte |
| Patch on its base | `git apply` of fix.patch on 270b10c7 in a private worktree gives tree `9722fc0fae9bd8c99f7b5922ef6a3cd8978b11c0`, the approved tree; `git diff 270b10c7 e765673f` is the patch byte for byte |
| The pick is the patch | 450c08a1's parent is d7976106. It changes exactly the patch's 41 paths (+4,241 −45). Each of the 41 has at the parent its blob at 270b10c7 (none differs between that head and Main, so the pick is a same-context one, lead row 2), and at the pick the approved tree's blob and mode; 'paths 41 line unions with BASE: []' (builds/records-m45/build.txt) |
| Later picks on its paths | Only E20-S7's: d8f0fbdb changes crates/larsal-proto/src/lib.rs (its own module lines beside E20-S5's), and 346c9c03 changes 13 of E20-S5's paths (+984 −79 over the 14). Read line by line: they add the recovery session, the existing browser's claim and the registration, refactor `WebClaim::to_json` to the same bytes, raise the schema to 6 (a `recovery_sessions` table, a `claimant` column, a trigger that ends a request's registration challenges with it), give `serves` the route `WebClaimExisting` (a browser's, never a Mac's) and add the seventh seam `log_lines`. Every E20-S5 function of store/web.rs is byte for byte as picked; `ceremony`, `new_passkey`, `assertion`, `sign_in` and larsal-proto's reader keep their checks (the reader's only change is its `pub use` line). E20-S8b, E20-S10, E19-S1, E20-S8a and the lead's fix change none of E20-S5's paths. Verify's mutants (below) ran on the top, after all of them |
| Tables | 376ff382 changes only scripts/guarded/tables/pins.json and routes.json (+112 −91). pins.json: 47 pins in 41 rows moved, each to its path's object at 376ff38 and each on a path an m45 commit changed (E20-S5's: crates/larsal-proto and crates/larsal-server); no row, field or pin path added or removed; reviewed_commit 20348320 → 287ef744 and the review text "m45" added; byte checks equal. routes.json: fuzz_routes `webauthn_reader` (`1a623252…`) and `proto_webauthn` (`3ee3fa2d…`, E20-S5's value then E20-S7's) added and `proto_approval` moved (E20-S7), fuzz_bins of both new targets added; all 45 fuzz_routes equal their target files at 376ff38 and all 45 fuzz_bins are blocks of fuzz/Cargo.toml. needs.json, programs.json and native-expected.txt unchanged (633 19). No grant is added or widened; larsal-server's new test program web03 runs at the base profile, as its other programs do |

## The run of record: 376ff38, three parts

| Item | Part 1 `--part 1/3`, static | Part 2 `--part 2/3`, rust | Part 3 `--part 3/3`, native, docs and fuzz |
|---|---|---|---|
| Root | /private/tmp/larsal-gc-376ff38-DA5y | /private/tmp/larsal-gc-376ff38-8Fe3 (`--part-of` part 1's root) | /private/tmp/larsal-gc-376ff38-Tssa (`--part-of` part 2's root); the chain's merge root /private/tmp/larsal-m45c-ptsF |
| Overall | **PASS** (only static), 0 failures | **PASS** (only rust), 0 failures | **PASS** (only native,docs,fuzz), 0 failures |
| Commit and tree | 376ff38, tree 9d725faf | the same | the same |
| Tool | 23 tool files, each SHA-256 equal to scripts/guarded at 376ff38 (Verify's check: 23 of 23, none missing, none other); custody 0 changed (19 executables); tool drift none; 69 grants read, 0 withheld | the same | the same |
| Ties | none: the first part | `part_of` names part 1's root, run.json `e845cd1d…` and summary.json `48a26892…`, the SHA-256 of the lead's copies | `part_of` names part 1's the same way and part 2's run.json `cffbcff2…` and summary.json `dcbd95ed…`, the SHA-256 of the lead's copies |
| Time and power | 971.0 s (static 959.3 s), hold wait 0.0 s; 13:32:39 to 13:49:09 +0100 (chain.log); the chain started at 13:29:37 on charge at 89 % | 2,195.3 s (rust 2,152.5 s), hold wait 0.0 s; 13:52:15 to 14:29:16; on battery by 14:24:48 (84 %, Verify's read) and at 80 % at its end (chain.log) | 1,419.6 s, hold wait 90.0 s; 14:32:22 to 14:57:53; on battery, 80 % at its start (chain.log); Verify's reads 75 % at 14:35:59 and 69 % at 14:46:01, powermode 2 |
| Steps | static: 19 of 19 steps; names PASS (12,871 files scanned, 19 vault files name-only); unsafe count 803 in 22 crates (789 at m44; E20-S5 adds no `unsafe`, and larsal-proto and larsal-server forbid it); advisories, bans, licenses and sources ok | rust: 6,532 passed, 0 failed, 178 ignored, 209 of 209 programs (workspace 5,149 in 182, sync 956 in 18, net 94 in 2, release 288 in 6, release-browser 45 in 1); the 3 ignored tests run alone passed; the capture's exit 101 in each lane is the one the tool asks for | native 808.8 s: Swift 633 tests in 101 suites, 633 passed, 0 failed, 0 skipped; APP-09 19 passed; attempts G1 6.3 s, A1 243.6 s, B1 417.9 s, 0 gate failures; docs 210.3 s: 26 passed; fuzz 476.8 s: 45 routes, all exit 0, fewest runs 1,156, no new route, no artifact; `webauthn_reader` 717,375 runs and `proto_webauthn` 510,989 runs in 31 s each |
| Baseline | test-names-1bf6717.json (m44's run of record, `8954d89c…`): 0 compared, as a static part reads none | 6,607 compared, 0 lost, 0 newly ignored, 1 waived (`larsal-web/deps::e20_s3_b14_larsal_web_names_four_crates`, E20-S8b's rename), 104 new; waivers-m45.json (`4cf9ab76…`, 1 row) | 678 compared, 0 lost, 0 newly ignored, 0 new; the waiver row unused, as no Rust runs here |
| Counts against the tables | none | none | Swift 633 and APP-09 19 equal native-expected.txt ("633 19"); the 45 fuzz routes are routes.json's 45, `webauthn_reader` and `proto_webauthn` among them |
| Crash reports | none | new during the run: none; on purpose: none; own and not on purpose: none | new during the run: none; own names of earlier runs: none in G1, A1 and B1 |
| Roots and copies | run.json, summary.json, summary.txt and test-names.json of each root equal the lead's copies in builds/m45-run/part1 to part3 byte for byte (Verify, after the chain's end at 14:57:53) | the same | the same |

## The story's tests by name

| Program, part 2 | E20-S5's tests | Result |
|---|---|---|
| larsal-proto lib `larsal_proto` | `limits::tests::web03_limits_are_the_cards_values`; `webauthn::tests::web03_t05_published_vectors_read_and_their_signatures_verify`, `web03_5_keys_that_are_not_es256_on_p256_are_refused`, `web03_5_other_attestation_objects_are_refused`, `web03_5_extension_data_is_read_past_in_its_one_form`, `web03_6_authenticator_data_of_a_sign_in`, `web03_5_client_data_is_one_strict_json_object`, `web03_8_records_round_trip_and_refusals` | 8 ok |
| larsal-server lib `larsal_server` | `webauthn::tests::web03_2_rp_id_is_the_host_of_the_web_origin`, `webauthn::tests::syn04_13_routes_of_each_session` | 2 ok |
| larsal-server test `web03` (new) | `web03_2_t02_a_sign_in_names_this_servers_origin`, `web03_4_t04_challenge_kinds_and_lifetime`, `web03_5_t05_registration_checks`, `web03_5_t05_the_published_vector_is_refused_for_user_verification`, `web03_5_t05_t06_a_real_browsers_claim_and_sign_ins`, `web03_6_t06_sign_in_checks`, `web03_7_t07_a_browsers_session_ends`, `web03_8_t08_methods_and_records`, `syn01_4_t25_web_routes_take_no_session_and_ten_a_minute`, `syn06_15_answers_of_the_two_code_routes`, `syn06_19_t24_a_seal_for_another_key_makes_no_row`, `syn02_3_t17_browser_rows_and_challenges`, `syn04_12_t17_kinds_apart_and_only_the_cards_values`, `syn04_13_t18_a_browsers_session_serves_its_list_only`, `syn04_13_a_pending_browser_confirms_its_own_request`, `web03_8_without_the_web_vault_the_routes_are_not_served`, `web02_5_t05_the_other_statuses_have_the_header_fields` | 17 ok |

These are the 27 tests the patch adds (every `#[test]` in its added lines), and all 27 stand in part 2's test-names.json (`82599244…`) with `ok`; none is missing (tools/s5names.py). Every program of the two crates the pick changes ran whole and passed: larsal-proto's lib (86 ok, 1 ignored: `members::tests::shr02_t01_make_the_record`, ignored in m44's names too), larsal-server's binary (1), lib (71), syn01 (30), syn04 (16), syn06 (29), e13s8 (8), web02 (14 ok, 1 ignored: `web02_8_sign_a_built_web_folder`, ignored in m44's names too) and web03 (37: E20-S5's 17 and E20-S7's 20). larsal-sync's 7 programs and larsal-ffi's 18 in the workspace lane, larsal-ffi's 18 with its `sync` feature in the sync lane, and larsal-web's 3, which link larsal-proto, all passed.

## The Checks line, one by one

| Check (plan/epics.md, E20-S5) | Proof at 376ff38 | Result |
|---|---|---|
| larsal-proto reads the WebAuthn Level 3 test vectors and their signatures verify | `webauthn::tests::web03_t05_published_vectors_read_and_their_signatures_verify`, ok in part 2: the five ES256 vectors of sections 16.2 to 16.6, each registration and assertion read and its signature verified with `sign::p256_verify`; 16.3's self attestation refused by `attestation` and its parts read one by one | PASS |
| the server refuses a vector's claim, whose UV flag is clear | `web03_5_t05_the_published_vector_is_refused_for_user_verification`, ok: 16.2's claim gets 400 at step 16 alone, and the same bytes with only the UV bit set pass. Mutant uv-not-required is red in it | PASS |
| a virtual authenticator's passkey with user verification registers and signs in (WEB-03.5; WEB-03 T05, T06) | `web03_5_t05_t06_a_real_browsers_claim_and_sign_ins`, ok: the claim and two sign-ins of the pinned headless browser's virtual authenticator (flags 0x5d, 0x1d and 0x1d: UP, UV, BE, BS), sent through the `open_challenge` seam, get 201, 200 and 200; `web03_5_t05_registration_checks` and `web03_6_t06_sign_in_checks` do the same with the tests' software passkey before each change | PASS |
| the test RP ID and origin are E7-S7b's `site-a.test` and `https://site-a.test:<port>` (WEB-02.2), never an IP host | `webauthn::tests::web03_2_rp_id_is_the_host_of_the_web_origin` (the RP ID hash is the SHA-256 of `site-a.test`, `b2c06275…`, with or without the port; http and an empty host refused) and `web03_2_t02_a_sign_in_names_this_servers_origin` (site-b's origin, a subdomain, the default port, no port, http and a trailing slash get 401, the server's own origin 200), ok; E20-S4's `web::tests::web02_2_web_origin_and_sign_in_origin_forms` refuses an IP host as the web origin ("the web origin must name a host, not an IP address"), and `web02::web02_2_t02_web_origin`, both ok in part 2. Mutant origin-not-checked is red in T02 | PASS |
| a wrong origin, RP ID hash, challenge or type, a missing UV flag, a reused nonce or one changed signature byte gets 401 | `web03_6_t06_sign_in_checks`, ok: 18 cases one by one (type `webauthn.create`, another origin, `crossOrigin` true, a `topOrigin`, another rpIdHash, UP clear, UV clear, BE and BS clear, BE clear with BS set, AT set, the client data of another nonce, no `user_handle`, an unknown credential id, another key's signature, one changed byte of the signature, of `authenticator_data` and of `client_data_json`, client data that is no JSON), then another passkey's user handle, the used record sent again and counts that do not grow: each gets the same 401, its nonce used up, no other row changed, no session; `web03_4_t04_challenge_kinds_and_lifetime` holds the kinds, the single use and the 300 s end. Mutants signature-not-checked, signature-over-wrong-bytes, rp-id-hash-not-checked, uv-not-required, nonce-not-used-up, user-handle-not-compared and equal-sign-count-taken are red in them | PASS |
| a COSE key that is not ES256 on P-256 is refused at registration | `webauthn::tests::web03_5_keys_that_are_not_es256_on_p256_are_refused` and the key cases of `web03_5_t05_registration_checks` (400, no row), ok. Mutant cose-labels-not-checked is red | PASS |
| the database holds SYN-04.15's values only: the passkey's public key and never a private key, the token's SHA-256 and never the token | `syn04_12_t17_kinds_apart_and_only_the_cards_values` reads every column of every row and every file of the data folder, the WAL too, for the token, the client data, the attestation object, the signature and the used challenges, raw, in hex and in base64; `syn02_3_t17_browser_rows_and_challenges` reads the browser's row and the challenge rows; both ok. Mutants token-in-clear and token-kept-a-moment are red in T17 | PASS |
| a 10-minute fuzz run of the reader finds no crash or hang | Verify at 376ff38 (table below): `webauthn_reader` 601 s, 35,572,736 runs; `proto_webauthn` 601 s, 8,489,011 runs; no crash, hang, leak, timeout, allocation over 1 MiB or artifact; part 3 ran both routes' seeds, exit 0 | PASS |
| two Checkers | Checker 1 and Sensitive Checker 2: APPROVE_EXACT_CANDIDATE for e765673f (results-r1213/c1.json `3ef7ff6e…`, c2.json `674e11f3…`); their seals name it | PASS |

## Checker 2's questions, answered from the top

Read at 376ff38 and each pinned by a named test or by Verify's mutants (below):

- **Sign in without the passkey's private key?** No. `assertion` (webauthn.rs:202) verifies the ES256 signature over authenticator data followed by the SHA-256 of the client data JSON with the stored key (`sign::p256_verify`, :215) before any other check, with SYN-04.4's decoy key for a credential id nobody has (:212), and passes only when that, the nonce, the user handle, `ceremony` (type, nonce, origin, no frame, RP ID hash, UP and UV, BS only with BE; :133), the BE flag as registered and a growing sign count all hold (:226 to :236). Mutants signature-not-checked, signature-over-wrong-bytes, origin-not-checked, rp-id-hash-not-checked, uv-not-required, user-handle-not-compared and equal-sign-count-taken each go red in `web03_6_t06_sign_in_checks` or T02.
- **A replayed assertion, or two finishes racing on one nonce?** `take_sign_in` (store/web.rs:100) is one `DELETE … RETURNING` that is true only for an open kind 2 nonce before its end, and it runs first. The whole check runs inside `Blobs::store`, on the store's one connection behind its writer lock (blobs.rs:35, :155, :163); no other connection is opened outside tests. So of two requests naming one nonce exactly one sees the row; the other gets 401. Mutant nonce-not-used-up is red in T04 and T06.
- **A registration that binds an attacker's key to someone else's account?** A claim needs the approval code of an open request (`by_code`, then the stage step `UPDATE … WHERE state = Open`, store.rs:1370), the request's own registration challenge (`take_registration`, store/web.rs:116, which also deletes the nonce the client data names), and WEB-03.5's checks; the browser's row is made only at the seal, after `pq::composite_verify` of the account identity key's signature over the account, the claimed passkey key and the request id (approvals.rs:424; `device_message`), in the seal's transaction (`adopt`, store/web.rs:188). Mutant seal-signature-not-verified is red in `syn06_19_t24_a_seal_for_another_key_makes_no_row`.
- **A credential id that collides or is reused?** `passkey_taken` (store/web.rs:147) refuses an id or key in use in `devices` and an id in any open claim (409, the request stays open); `devices.credential_id` and `devices.public_key` are UNIQUE in the schema. One key under two ids passes two claims and the second seal gets 409 with no second row (Checker 1's C1-08, accepted).
- **Client data with a lookalike origin or a JSON trick?** `ClientData::read` (larsal-proto webauthn.rs:73) takes at most 4,096 bytes, drops one byte order mark only, and reads one JSON object with no repeated key (`read_record`, `json::from_slice_unique`); `crossOrigin` must be a boolean and any `topOrigin` counts as a frame; other members are ignored, as section 5.8.1 asks. The origin is compared byte for byte with the configured one (`ceremony`), so `https://site-b.test:8443`, another port or a longer host fail (T02), and the signature covers the exact bytes, escapes and all. `web03_5_client_data_is_one_strict_json_object` holds the repeated key, two marks, bad UTF-8, a wrong `crossOrigin` and extra members.
- **Authenticator data whose flags or extensions confuse the reader?** `AuthenticatorData::read` (:125) takes 37 to 4,096 bytes, refuses the AT flag at a sign-in, reads extension data as exactly one canonical CBOR map and refuses any byte after it; the two reserved bits are not looked at (section 6.1). `web03_6_authenticator_data_of_a_sign_in` and T06's "AT set".
- **Non-canonical, overlong, deep or trailing CBOR; a panic, a loop or an allocation past the limits?** cbor.rs reads only CTAP2's canonical form: definite lengths, the shortest head (:32), no tag, map keys in order and each once (:120), at most 8 levels (`MAX_CBOR_DEPTH`); `none_attestation` and `parts` refuse a byte too many, and the attestation object is at most 16,384 bytes. Every read is checked (`split_at_checked`, `checked_sub`, `try_from`), it allocates nothing but the credential id's copy (at most 1,023 bytes), and every loop takes at least one byte per turn, so it ends within the input. Mutants cbor-longer-head-taken, trailing-bytes-taken and cose-labels-not-checked are red; the fuzz runs below found no crash, hang, leak or allocation over 1 MiB.
- **Keys and nonces only from larsal-crypto?** Yes: every random draw in larsal-server's sources is larsal-crypto's `random::fill` or `random::bytes` (webauthn.rs:245 and :294, join.rs, accounts.rs, keys.rs, auth.rs, blobs.rs, data.rs); no story file imports another crypto crate.
- **Does the database or a log hold a token, a used challenge or anything secret?** No row holds a token, a client data, an attestation object, an assertion's signature or a used challenge: `syn04_12_t17_kinds_apart_and_only_the_cards_values` reads every column of every row and searches every file of the data folder (the WAL too) for each, raw, as hex and as base64. Mutant token-in-clear (the token stored in place of its hash) and token-kept-a-moment (the token written to a row and deleted at once, its hash kept) both go red there: the first because the browser's next call, whose token the server finds by its SHA-256, gets 401 (tests/web03.rs:1447); the second in T17's search of the files: "the browser's token is in …/store.sqlite-wal" (tests/web03.rs:1547). A used challenge's 32 bytes can stay in the WAL after its row goes (C2-06, accepted: no secret). The log writes a request's method, route name, status and time, the name of a classical TLS group, and a failed route's store error, never a value (http.rs:136, :257; lib.rs:98).

## Verify's own runs

R is Verify's root, /private/tmp/larsal-m45v-e20s5-PRtTxRVW. The mutants and the Checkers' tests ran in a private copy of the clone (R/mut/source at 376ff38, tree 9d725faf, its own target folder R/mut/target), the fuzz runs in the clone itself (R/source at 376ff38); each was built under compile.sb and the tests run under run-key.sb, both with the root paths changed only (run-key.sb also lets the tests write under R/target/tmp), cargo offline, `--locked`, 3 jobs, CARGO_HOME empty at the start, each step through levers/lead-tools/side_run.sh.

1. **16 mutants**, each applied only when its anchor occurs once, the test programs of its named tests rebuilt, those tests run with `--exact`, the file restored (SHA-256 equal) and the copy clean after. Control first: every named test ok on the unmutated copy.

| # | Mutant | File | What it breaks | Red in (named, `--exact`) | What the test saw |
|---|---|---|---|---|---|
| 1 | token-in-clear | larsal-server src/webauthn.rs | the session token stored in clear, not its SHA-256 (rule 4, SYN-04.15) | `syn04_12_t17_kinds_apart_and_only_the_cards_values` | the browser's next call 401, not 200 |
| 2 | token-kept-a-moment | larsal-server src/webauthn.rs | the token written to a challenge row and deleted at once, its SHA-256 kept as before, so the session works | the same | "the browser's token is in …/store.sqlite-wal" |
| 3 | signature-not-checked | larsal-server src/webauthn.rs | the assertion's signature taken unchecked (B23) | `web03_6_t06_sign_in_checks` | "another key's signature": 200, not 401 |
| 4 | signature-over-wrong-bytes | larsal-server src/webauthn.rs | the signature checked over the client data itself, not its SHA-256 | the same | a right sign-in 401, not 200 |
| 5 | nonce-not-used-up | larsal-server src/store/web.rs | a nonce not deleted at its first use (WEB-03.4) | `web03_4_t04_challenge_kinds_and_lifetime`, `web03_6_t06_sign_in_checks` | "type webauthn.create: the nonce is used up": open kinds [2, 2, 2, 2], not none |
| 6 | seal-signature-not-verified | larsal-server src/approvals.rs | a browser's seal made with the identity key's signature unverified (SYN-06.15, SYN-06.19) | `syn06_19_t24_a_seal_for_another_key_makes_no_row` | the seal over another key 204, not 403 |
| 7 | pending-browser-reads-vaults | larsal-server src/webauthn.rs | a pending browser served the vault routes (SYN-04.13) | lib `webauthn::tests::syn04_13_routes_of_each_session`; `syn04_13_a_pending_browser_confirms_its_own_request` | "Vaults": [true, true, false], not [true, false, false]; a pending browser's vault call 200, not 403 |
| 8 | origin-not-checked | larsal-server src/webauthn.rs | any https origin taken (WEB-03.2) | `web03_2_t02_a_sign_in_names_this_servers_origin` | site-b's origin with site-a's RP ID: 200, not 401 |
| 9 | rp-id-hash-not-checked | larsal-server src/webauthn.rs | the RP ID hash not compared | `web03_6_t06_sign_in_checks` | "another rpIdHash": 200, not 401 |
| 10 | uv-not-required | larsal-server src/webauthn.rs | the UV flag not required (WEB-03.5, WEB-03.6) | `web03_6_t06_sign_in_checks`, `web03_5_t05_the_published_vector_is_refused_for_user_verification` | "UV clear": 200, not 401; the vector's claim no longer refused |
| 11 | user-handle-not-compared | larsal-server src/webauthn.rs | an assertion with no user handle taken (WEB-03.6 step 6) | `web03_6_t06_sign_in_checks` | "no user_handle": 200, not 401 |
| 12 | equal-sign-count-taken | larsal-server src/webauthn.rs | a count that did not grow taken (step 22: a cloned authenticator) | the same | the second sign-in at count 5: 200, not 401 |
| 13 | cose-labels-not-checked | larsal-proto src/webauthn.rs | the COSE key's labels and values not checked | `webauthn::tests::web03_5_keys_that_are_not_es256_on_p256_are_refused` | a wrong key read, not `Err(Invalid("attestation_object"))` |
| 14 | cbor-longer-head-taken | larsal-proto src/webauthn/cbor.rs | a CBOR head longer than its shortest form taken | `web03_5_other_attestation_objects_are_refused`, `web03_5_extension_data_is_read_past_in_its_one_form`, `web03_5_keys_that_are_not_es256_on_p256_are_refused` | each long head read, not refused |
| 15 | trailing-bytes-taken | larsal-proto src/webauthn.rs | bytes after the attestation object taken | `webauthn::tests::web03_5_other_attestation_objects_are_refused` | read, not `Err(Invalid("attestation_object"))` |
| 16 | header-fields-off-409 | larsal-server src/web.rs | the nine header fields left off a 409 reply (WEB-02.5, the carried F-1378) | `web02_5_t05_the_other_statuses_have_the_header_fields` | a 409 without the fields |

Mutants 1, 3 to 10 and 13 to 16 ran in one side step (14:21:19 to 14:24:05 +0100; the battery read 84 %, discharging, powermode 2, at 14:24:48), mutants 2, 11 and 12 in a second (15:01:44 to 15:01:57; 55 %, discharging, powermode 2, at 15:02:19). Control: the 12 named tests of the first batch (3 of larsal-proto, 1 of larsal-server's lib, 8 of web03) and the 2 of the second were ok on the unmutated copy first. Each file came back with its SHA-256, and the copy's `git status` was empty after each batch (proof/mutants.json, proof/mutants2.json). The mutant builds were deleted once the results were saved.

2. **Both Checkers' tests.** builds/e20s5/r1/joined-tests.patch (SHA-256 `6762b8fb…f2e2`, the superset that the lead lands in m46) applies to 376ff38 with offsets; larsal-proto's 7 `webauthn::` tests (with the Checkers' extra cases) and all 38 tests of web03 (E20-S5's 17, E20-S7's 20 in `join`, and C1-07's `web03_6_t06_a_published_assertion_signs_in`) pass (14:23:53 to 14:24:04 +0100); the copy was restored and clean after. So the rules those tests pin (C1-01 to C1-05, C1-07, C2-01 to C2-04) hold on the top today; until m46 no test of the candidate pins them.

3. **Fuzz, 10 minutes per target at 376ff38** (tools/fuzz.sh, the builder's settings: cargo-fuzz's address sanitizer and debug assertions, its own target folder, the seeds of fuzz/corpus read only, `-max_total_time=600 -timeout=10 -malloc_limit_mb=1 -rss_limit_mb=2048`).

| Target | Time (+0100) and power | Runs | Speed | New units (work folder after) | Peak memory | Result |
|---|---|---|---|---|---|---|
| `webauthn_reader`, `-max_len=20000` | 14:25:57 to 14:35:59; battery 83 % to 75 %, discharging, powermode 2 | 35,572,736 in 601 s | 59,189 a second | 12,847 (1,366 files) | 1,320 MB | exit 0; no crash, hang, leak, timeout, allocation over 1 MiB or out-of-memory; 0 artifacts |
| `proto_webauthn`, `-max_len=32768` | 14:35:59 to 14:46:01; 75 % to 69 %, discharging, powermode 2 | 8,489,011 in 601 s | 14,124 a second | 8,657 (1,292 files) | 760 MB | the same |

Both targets were built in 69 s (14:24:48 to 14:25:57), under compile.sb, in Verify's clone at 376ff38 (R/source; no tracked file changed, `git status` empty after), into a target folder of their own, deleted after. The seeds are fuzz/corpus at the top (13 and 10 files), only read; new units went to R/fuzzwork. Logs: logs/fuzz-webauthn_reader.log `30bccfbd…`, logs/fuzz-proto_webauthn.log `d8f249f0…`.

## What the guarded run does not cover, and what proves it

| Item | Proof for E20-S5 |
|---|---|
| A real browser | No guarded step runs one. One claim and two sign-ins recorded on 2026-12-14 from the pinned headless test browser (Chrome/160.0.8158.0, the same build as E20-S4's runs) with a virtual authenticator (resident key, user verification, PRF, backup eligible and backed up) and WEB-03.1's options, kept as demo data (crates/larsal-server/tests/data/web03-browser.txt); `web03_5_t05_t06_a_real_browsers_claim_and_sign_ins` replays them through the `open_challenge` seam and gets 201, 200 and 200 in part 2. E20-S5 changes no page, extension or larsal-web file, so no browser suite of extension/test/driver.py and no jsc harness run reads its code; those are the web stories' (E20-S7, E20-S8a, E20-S8b) |
| Long fuzz runs | Part 3 runs each route's seeds; Verify's two 600 s runs above are the proof at the top. The builder's (601 s each, at 839d04ff, whose difference to e765673f is tests/web03.rs only: webauthn_reader 37,908,302 runs, proto_webauthn 26,172,613 runs) stand for the reader too: its bytes at the top are those of the pick but its `pub use` line |
| Mutants | The builder's 100 of 100 and 10 of 10 (header fields) at e765673f; Verify's 16 of 16 at the top (above) |
| Reproducible build | E20-S5 adds no build script, no `env!`, `option_env!` or include in product code (its three `include_str!` are in tests), no dependency and no Cargo.lock line. The build's sameness is E19-S1's script, which its own Verify runs at this landing; Verify did not rerun it |
| Timing figures | None is claimed: the decoy key makes a refusal for an unknown credential id do the same signature work as a known one (webauthn.rs:212); no test measures it |

## Checker notes, judged

| Note | Judgment |
|---|---|
| C1-01 (Low): T05's case "credential_id unlike the attested one" sets the last byte of a random id to 0, which changes nothing in 1 run of 256 (tests/web03.rs:682-685) | Agreed. Joins the open Low row of the Checkers' tests; the joined patch flips the low bit instead, and its T05 passes at the top in Verify's copy |
| C1-02 with C2-01 (Low): no test keeps two sign-in challenges, or two callers' challenges, open at once | Agreed: `open_challenge` (store/web.rs:69) deletes only expired rows and the same request's kind 3 row, so the code is right; the joined patch's T04 keeps two of each open and uses each, ok at the top. Same row |
| C1-03 (Low): no test sets BE at the sign-in of a passkey registered with BE clear | Agreed: webauthn.rs:232 compares BE with the stored flag both ways; the joined patch's case passes at the top. Same row |
| C1-04 (nit): a claim in the first late second, the origin's letter case, the key of a pending device and the end told by the sign-in challenge are untested | Agreed; the joined patch's cases pass at the top. Same row |
| C1-05 with C2-03 (nit): seven CBOR rules untested (member names and count, 5- and 9-byte heads, key order by type and by length) | Agreed. Verify's cbor-longer-head-taken is red in three candidate tests, but the order by type and by length is held only by the joined patch's cases (ok at the top). Same row |
| C1-06 (nit): words only: two requests leave an open nonce that they name | Agreed. By the code a sign-in deletes the row of its nonce field (webauthn.rs:208) and a claim deletes its request's challenge and the nonce its client data names only once its code names a live request (store/web.rs:116). WEB-03.4's last sentence (card edit 6b) and the decision row take the Checker's words, as the lead ruled |
| C1-07 (Info): no published assertion reaches the real sign-in route | Agreed; the joined patch's `web03_6_t06_a_published_assertion_signs_in` passes at the top. Same row |
| C1-08 (Info): one key under two credential ids passes two claims; the second seal gets 409 | Agreed with the lead: accepted, no row (step 26 looks for the key among devices; no second row is made) |
| C1-09 (Info) with the builder's own row (Low): a right packed self attestation with a zero AAGUID is refused | Agreed: `none_attestation` (larsal-proto webauthn.rs:204) takes `fmt` `none` only. Open, Low, to E20-S8a part 2 with card item 16 (the lead's ruling) |
| C2-02 (nit): the registration challenge's end at exactly 300 s is not read at the claim | Agreed; the joined patch's claims at 299, 300 and 301 s pass at the top. Same row |
| C2-04 (nit): no test tries the web origin in other letter case | Agreed: the compare is byte for byte (webauthn.rs:142); the joined patch's T02 case passes at the top. Same row |
| C2-05 (nit): the comment of `Caller.pending` says every other session route, its sign-out included, answers a pending device 403 | Agreed: at the top the comment (store.rs:495-500) still says so, and `serves` gives a pending browser `SignOut` (webauthn.rs:105). Open nit, to the next story that edits the Caller of store.rs (the lead's ruling) |
| C2-06 (Info): a used challenge's 32 bytes stay in the store's WAL after its row goes | Agreed with the lead: accepted, no row; no row holds one, it opens nothing, and it is no secret. Verify's token-kept-a-moment mutant shows that T17's search reads the WAL, so a token kept there would be seen |
| Checker 2's note, read and not run, for E20-S11: the server looks at no `Origin`, `Sec-Fetch-Site` or `Content-Type` of a request | Agreed, no row of E20-S5's: the origin it checks is the one inside the signed client data; the attacks on the page are E20-S11's |

The lead's rulings E20-S5 (a) to (f) stand. Verify adds facts to two of them and changes none: (d)'s Info row on `GET /v1/devices` stays open as ruled, though E20-S7's part 2 in this very landing lists the four fields (store.rs:943), so E20-S7's records may close it; (f)'s fuzz figures are the builder's at 839d04ff (V-2).

## The open and carried rows

| Row | Where it goes |
|---|---|
| A packed self attestation with a zero AAGUID is refused (the builder's row; C1-09) | Open, Low, to E20-S8a part 2, with card item 16 and vector 16.3 as its test (the lead's ruling) |
| The Checkers' tests wait for m46 (C1-01 to C1-05, C1-07, C2-01 to C2-04) | Open, Low: the lead's test commit of joined-tests.patch in m46 closes it; at the top the patch applies and its tests pass in Verify's copy |
| The comment of `Caller.pending` (C2-05) | Open, nit, to the next story that edits the Caller of store.rs |
| `GET /v1/devices` lists a browser as any device until E20-S7 | Open, Info (the lead's ruling); E20-S7's part 2, in this landing, adds the four fields and the Mac's check |
| Only the published vectors and the pinned browser's virtual authenticator were tried | Open, Info: WEB-03's runs in other browsers wait for the owner's go (LD-274 (8)) |
| F-1378 (E20-S4's C1-03, carried here) | Closed: `web02_5_t05_the_other_statuses_have_the_header_fields` reads the nine fields at all ten answers it names; the builder's ten mutants and Verify's header-fields-off-409 each turn it red. No twin |
| Closed by this landing | The builder's rows on the step numbers, a missing `user_handle`, the approvals challenge's 409, the signature's columns and the extension data |
| Accepted, no row | C1-08, C2-06; C1-06 is words only |
| Critical or High | None open for this story |

## Verify's own notes

- V-1 (Info, papers). The lead's note (builds/m45-verify/note.txt) says "1 rows" of the waiver file once and "has no row" once; builds/records-m45/waivers-m45.json holds one row, E20-S8b's rename (lead row 14), which every part reads as one row: part 2 uses it (1 waived), part 3 lists it unused. No effect on E20-S5.
- V-2 (Info, papers). Lead row E20-S5 (f) calls the builder's fuzz runs "at the final head"; they ran at 839d04ff, whose difference to the final head e765673f is crates/larsal-server/tests/web03.rs alone (+63 lines). By LD-1523's rule they do not count for the top, since larsal-proto's tree changed with E20-S7's part 2; Verify's two runs at 376ff38 are the proof of record. The builder's figures stay as its own.
- V-3 (Info, records order). E20-S7's card items 8 and 9 (builds/e20s7s/r2/proposed-cards.md) write on E20-S5's items 8, 10 and 12 (the schema's 6 on E20-S5's 5; T04's and T08's rows no longer waiting), so E20-S5's card edits go first. The top's code has seven test seams (`log_lines` is E20-S7's, and `syn04_t14_no_seam_writes_a_device_row` lists seven); E20-S5's item 9 writes six, and no paper of E20-S7 adds the seventh to SYN-04 T14: a word for E20-S7's records.
- V-4 (Info, papers). builds/e20s5/r1 holds no PENDING-RUNS.txt: nothing of E20-S5 was left to run.
- V-5 (nit, rows). The lead's (e) places C2-05 at store.rs:474-480 and webauthn.rs:95, as at e765673f; at 376ff38 they are store.rs:495-500 and webauthn.rs:105, which the findings row uses.
- V-6 (Info). The fuzz step's log holds one line from side_run.sh, "child setpgid (…): Operation not permitted", at the second target's start: job control under nohup. The target ran its 601 s and exited 0, and so did the step.

## Limits of this signature

1. The rules that only the Checkers' tests pin (C1-01 to C1-05, C1-07, C2-01 to C2-04) have no landed test until the lead's m46 test commit of joined-tests.patch. The code keeps each at 376ff38: those tests pass in Verify's copy (open row, Low).
2. Only the five published vectors, the tests' software passkey and the pinned headless browser's virtual authenticator (Chrome/160.0.8158.0) were tried: no real passkey provider, security key or other browser, since there is no window and no hardware here; WEB-03's runs in other browsers wait for the owner's go, LD-274 (8) (open row, Info).
3. No guarded step runs a browser or builds wasm. E20-S5 changes no page and no larsal-web file, so the recorded browser answers, replayed in Rust in part 2, are the browser proof; the pages are E20-S7's, E20-S8a's and E20-S8b's.
4. A right `packed` self attestation with a zero AAGUID is refused (open row, Low, to E20-S8a part 2 with card item 16).
5. Verify's own runs (mutants, the Checkers' tests, fuzz) ran on battery (84 % to 55 %, powermode 2) beside other builds, at a load of about 5 to 12; no timing figure is drawn from them. Each fuzz target ran once, 600 s.
6. The builder's fuzz runs at 839d04ff do not count for the top (LD-1523: larsal-proto's tree changed with E20-S7's part 2); the proof of record is Verify's runs above.
7. Verify did not rerun the reproducible build (E19-S1's own Verify does at this landing) nor the run of record (the lead's, read here part by part).
8. Card words, LD rows and findings rows are proposed with this signature and written by the lead; until then the cards lag the code where E20-S5-proposed-rows.md says.

## Evidence

Paths under Verify's root R = /private/tmp/larsal-m45v-e20s5-PRtTxRVW unless they start with builds/ (the lead's checkpoint folder, larsal-checkpoints/resume-2026-11-06/). The hashes of this page and of the proposed rows file are in FINAL-SEAL.json.

| File | SHA-256 |
|---|---|
| proof/pickproof.json | `791ce2358787e71f73d9b60756266c17d44cf0e7f1e203dd7d99aa136bc87c72` |
| proof/tablesproof.json | `b534c461b216d413bdf95f90debb41c46dd6f0b0f1ca8bc20fb439dc5a7a7334` |
| proof/part1-check.json | `2728148e42b211b783033402c0687f376b9fe9053263fbf6591b298c964ff96d` |
| proof/part2-check.json | `41c279aef59c94cf2739fed48ed1b2ed6a62276bc7b1423b0a7def8469071033` |
| proof/part3-check.json | `dc659a79ca8f7101a129ba886345167b3912a1107ff9b8845cda79104e7a9bfa` |
| proof/roots-vs-copies.json | `057bd6e09725fbe5aecd5370604d9fd461a891191fed54bae5f2f7e229428746` |
| proof/s5-test-names.json | `fafb5ce046000fd0626f42fda90c42e2c60b32012d7431066ce1b740e4b71222` |
| proof/anchors.json | `298429e8f2bf01f246e433e0bb33dd6c7b527df22011fef25592dfb58bd49d05` |
| proof/mutants.json | `8b090d159a49ae005e2c309cb1c5568a7eddb2e4dcf8d33e8938a274871083ff` |
| proof/mutants2.json | `4ec7c41389a108c0f17e08bb1f644f7c7ed6ec41c1ad8e664197af3529dbc796` |
| proof/fuzz.json | `db3a52f2896fa34ed15f734c277056e99c8c7210fa419269ad8f87ef0c9b820d` |
| proof/power.txt | `119f91813f7e782aa01bc970acdb432444e1517503f1e056ebf41096efcaf525` |
| logs/mutants.log | `a0c457345003073a18911aa1d1e139a5cf3dced08c71d038f149d2432e67fff2` |
| logs/mutants-detail.log | `2f1ca03dd97fbbb61c0c78f85fc3a558797846765a8ea4141d0eb921e1d47c3a` |
| logs/mutants2.log | `f456abb57e54186422120505cba4d19d75aaf89c72e6118f7722c3d11d660e75` |
| logs/mutants2-detail.log | `955704e1a6c4e0e33234ec515446fc83e2718f5971adf89396261eb539cb8d66` |
| logs/fuzz.log | `ba7c6b8bc986603e285285a5d73099c523901ad329ba546d39e3d2f6c9ab703f` |
| logs/fuzz-webauthn_reader.log | `30bccfbde375b1c0bfd447c425f32a9e9e7a3a0cc345de94d781bfa47d34a949` |
| logs/fuzz-proto_webauthn.log | `d8f249f0fc4ea47d7b8c45a2e8d97a32ba8418e0137644650cd87412ae84d8cd` |
| tools/mutants.py | `093478297a2d5c52408c1873f7c874f2670a5f82226ff1f492d92e7974e59fc1` |
| tools/mutants2.py | `d20e575bf3798ccbb19ee9401942915d3f1db642f92a5786e1776cef5ee445d7` |
| tools/fuzz.sh | `6c817ca0e807055712c51d88230fda3dd07fca40ec488211402c4da647a8b365` |
| tools/partcheck.py | `f08bb3149724110d4d85246c1a650d5fd583bb6ab29e34c04b5853a0a115853f` |
| tools/s5names.py | `bdc132cee0a5d7bec741c3bd6e91a162630abb91f52d5ff22fdc78e2399a615d` |
| tools/pickproof.py | `53f1fd6e61c9eed9c62f3a2e83164364184e7f12314d35bfdd4386065790b33d` |
| tools/tablesproof.py | `0a76ea13d657b207a226df966c6c9e3fffd4d002b92ff1c1887f0f8c1117b66e` |
| tools/rows.py | `10ffbdabd23afe93f04d81cd54f18c4afdb7d0a0ae5585b777f9bce26fac358e` |
| profiles/compile.sb | `080d05103162dd92420b595dc7714764d89716facafa7bd7693ae70ea91b20fb` |
| profiles/run-key.sb | `f735007ea90dcc990882ddc47a1da4eb26e71393e7b7b21551c719926cf57fe5` |
| builds/e20s5/r1/fix.patch | `2a7aa193c57a53b047cb5a7137e4a1690e76b5ba57878fd3464910a1e161a3ad` |
| builds/e20s5/r1/joined-tests.patch | `6762b8fb580d9cb8d40d3cbda50ff5e096d5e0df69916ebcbcb9e1fdef64f2e2` |
| builds/e20s5/r1/results-r1213/c1.json | `3ef7ff6e877f4a07a6dda272128d41467df87af2e0bb2b61db46279c85a1e354` |
| builds/e20s5/r1/results-r1213/c2.json | `674e11f3264381f749830ae040157fe4a0446bf64ef568233f4b258f5a535508` |
| builds/e20s5/r1/source-seal.json | `691a4e8631dca20ded7decf39778652c7f401230a0be1b2bb6d126095855e2c7` |
| builds/e20s5/r1/c1/FINAL-SEAL.json | `be60ec7112fce4c706ac1251cf002acbbf75fd9ca42514c8b227daa0e03c3db2` |
| builds/e20s5/r1/c2/FINAL-SEAL.json | `302c93c248e9d325b165474d7cfc69e4182e11262380ad993a9c005b8c1b4f44` |
| builds/e20s5/r1/e20s5-r1.bundle | `9e37e88806e17230e35617d00c0172710db7c669fa1b45b57d4d706a21f4498b` |
| builds/records-m45/candidate-m45.bundle | `7041d8d7e9d694c30ea7e3e2b07f8cada98f9bebf11b7729ddb46098dff2b68f` |
| builds/records-m45/build.txt | `209cee2e553b62aee23e8481761370bc34817f9f81ec8fbe11f810c686000b30` |
| builds/records-m45/lead-rows.md | `1764405bc82cf994c0eca584603f722c94f22789309f463d6055f314034fed40` |
| builds/records-m45/chain.log | `7cc17221bcdfda20fe123c1a7a461563fd2c4ae24548cc00b014ddddaeed5817` |
| builds/records-m45/waivers-m45.json | `4cf9ab76c2158015a1be89f9e4900f32a4d290ea9721fda51d86ce445d07415a` |
| test-names-1bf6717.json (the baseline) | `8954d89c8d9ef396d4f2d6e1a57af530fc0e4541e1c4235199bd4d838a572a38` |
| builds/m45-run/part1/run.json | `e845cd1dacfb97c9207c6233917d1fab8990a5ed7a0ef8dff32f4e9d9cf2baf2` |
| builds/m45-run/part1/summary.json | `48a268921cd24ba9f13b64b09b6716b7b9f0055334bac0090ec63d9f72a658c7` |
| builds/m45-run/part2/run.json | `cffbcff28c9bac193e82a2ba197f3873e58a6434df4fa479994a7eed95f5547f` |
| builds/m45-run/part2/summary.json | `dcbd95edc775e43ac20e37acff9fe1e9761e0410df51dd1236922971e4e834e1` |
| builds/m45-run/part2/test-names.json | `8259924498867c1b099368279515f5d8e85681ebe436a6fceeca266b7c8a2bf3` |
| builds/m45-run/part3/run.json | `cf5a24d73427959c8dc60cbcca6f4d1d9bf7389825db22cfa3611f51dbf1b4da` |
| builds/m45-run/part3/summary.json | `91c492402e5e68eb9685a5dc420fafdd869c812a104c0fcfd621e5363d7ab7f1` |
| builds/m45-verify/run-facts.txt | `5812aa43cb61599d9b98ddf15b6b448b838059d9cdfc70021eb60acbba7257b0` |
| builds/m45-verify/note.txt | `f6890428d56654b4636dafd115c9da96812821697928c7f51b5d7328f4458dbe` |

## Report end

- Story: E20-S5.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E20-S5-passkey-sign-in-on-the-server.md`, with E20-S5-proposed-rows.md.
- Proof: this page; commit `376ff3822c62bc3f6b8e2fecf22dba01b30915f7`; part 1 /private/tmp/larsal-gc-376ff38-DA5y Overall PASS, 971.0 s; part 2 /private/tmp/larsal-gc-376ff38-8Fe3 Overall PASS, Rust 6,532 passed and 0 failed in 209 of 209 programs, 2,195.3 s; part 3 /private/tmp/larsal-gc-376ff38-Tssa Overall PASS, Swift 633 of 633, APP-09 19, docs 26, fuzz 45 routes, 1,419.6 s; 0 names lost and 0 newly ignored; the story's 27 tests ok in part 2; 16 of 16 mutants red; the Checkers' tests ok at the top; both fuzz targets 600 s at the top with nothing found.
- Open: the rows above, none Critical or High.
- Next step: the lead puts this page at `security/parity/E20-S5-passkey-sign-in-on-the-server.md` and, in one docs commit before E20-S7's records, sets E20-S5's status line, writes the card words, adds the LD and findings rows and the F-1378 edit of E20-S5-proposed-rows.md, and runs the name guard.
