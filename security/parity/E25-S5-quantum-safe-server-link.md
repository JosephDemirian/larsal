# E25-S5 Quantum-safe link to Larsal's server: Verify sign-off

Story: E25-S5 (plan/epics.md). Cards: CRY-05 (CRY-05.11, .15, .16, .17, T09, T19, T20, T24, T26, T27, T27b to T27d, T29; U9, U11, W-QS-04), SYN-01 (SYN-01.1, .2, .13, .16). Decisions: the lead's E25-S5 rulings (round 1's LEAD-RULINGS.md R1 to R5, the round 2 brief's R0 to R6), LD-522, LD-247, LD-194. Checkers: C1 and Sensitive C2, round 2, both APPROVE_EXACT_CANDIDATE on d8d85a3 (tree 88d384c5).
Date: 2026-12-05.
Role: Verify. Proves candidate-m28's top `91bf9d6399b841d5b306ac6a6ba6673f64e07102` from a private clone: the carried patch, the lead's two comment fixes around it, the tables commit, the lead's two-part guarded run of record (read, not rerun), and Verify's own runs at 91bf9d6: the story's tests, the ignored depth test by hand in debug and release, and a mutant of each defence in a private copy, each red and then put back. It changed no project file, made no commit and ran no xcodebuild, swift, swift-format or SwiftLint. The logs named here live in a private folder under /private/tmp that does not last; durable copies are in the lead's checkpoint folder builds/e25s5-verify/.

**Result: signed with limits.** Commit `91bf9d6399b841d5b306ac6a6ba6673f64e07102` (tree `14469cf616bb7436a2b330f97d223adbf3f93ec1`) on Main `ec7f64f9c43926b4b6c61d35c2aca9b790505e69`, four commits: f9cec4d (the lead's comment fix), 22d4df4 (E25-S5's pick), d1aaa07 (the lead's comment fix) and 91bf9d6 (the guarded tables). The pick carries round 2's approved tree exactly (16 paths blob-equal, and on the 6 paths Main had moved the patch's change lines each as often, nothing else); the two lead fixes change comment lines only; the tables commit moves only pins. The run of record has two parts of 91bf9d6 with one tool, each **Overall PASS** under the 3600 s cap (part A static and rust, 2018.4 s; part B native, docs and fuzz, 1207.8 s): Rust 5566 passed, 0 failed, 188 of 188 programs; Swift 507 of 507; APP-09 18 of 18; docs 26 passed; fuzz 37 routes; against m27's names 0 lost and 0 newly ignored, nothing waived. All three story checks hold, check 2 through larsal-ffi's public calls (the Swift-level check is carried to E16-S9). Each sensitive defence has a test that a Verify mutant turns red, but the freed heap copy of C2-F1, which no test sees (a Low row for E25-S6). Nothing Critical or High is open; no finding blocks.

## The whole difference

| Item | Result |
|---|---|
| Base | Main `ec7f64f9c43926b4b6c61d35c2aca9b790505e69` (m27's records on 2152452, which adds only plan/, spec/ and security/ to the m27 run's commit). 91bf9d6 has tree `14469cf616bb7436a2b330f97d223adbf3f93ec1` |
| Commits | `f9cec4df2e7f0951f63527d7ee22ffa9403c9d4a` (the lead's comment fix, before), `22d4df41e6677e4d8a5b8ada1d8acab5d43cbaba` (E25-S5's pick), `d1aaa07c2e72920292bc823e1772a7e1bf12c3de` (the lead's comment fix, after), `91bf9d6399b841d5b306ac6a6ba6673f64e07102` (guarded tables). Each has author and committer Joseph Demirian <hello@JosephDemirian.com> and no trailer |
| The reviewed patch | Round 2 fix.patch, SHA-256 `b6847d0437b4f4164a138c2da091c1fafa1b4e9e21b58d52446060450a628e66`, approved exactly by both round 2 Checkers. Applied to `d212c1fff379766ced830fbb256e50382cb55e57` it writes tree `88d384c5a03d7d57b06be744fb4cbcdcdd7b7b2b`, the approved tree; `git -c core.abbrev=7 diff --binary d212c1f 88d384c5` hashes to the patch's SHA-256 |
| Carried onto Main | `22d4df4^..22d4df4` and the approved diff touch the same 22 paths. On 16 the pick's blob is the approved blob (crates/larsal-crypto/src/lib.rs, tls.rs, tls/tests.rs, tests/pq_wipe.rs; larsal-ffi/src/sync/tests.rs; larsal-platform/Cargo.toml, src/net.rs, src/net/tests.rs; larsal-server/Cargo.toml, src/http.rs, src/lib.rs, src/tls.rs, tests/common/mod.rs, tests/syn01.rs; larsal-sync/src/sync/tests.rs, src/test_server.rs). On the 6 that Main had moved since d212c1f (Cargo.lock 1 change line, crates/larsal-cli/src/main.rs 4, crates/larsal-crypto/Cargo.toml 10, crates/larsal-crypto/src/pq/tests.rs 19, crates/larsal-ffi/src/cli.rs 4, deny.toml 6) the pick's change lines equal the approved patch's, each as often, and nothing else (proof/pickcheck.txt: RESULT PASS, bad 0) |
| The lead's comment fixes | Both change comment lines only (quoted below). f9cec4d sets the two passages E25-S4 and E25-S5 both rewrote back to their d212c1f text, so the pick applies with every union proven; d1aaa07 writes both sides' words. After d1aaa07, `git diff ec7f64f 91bf9d6 -- crates/larsal-crypto/src/pq/tests.rs` has exactly the approved patch's 19 change lines, and deny.toml's diff differs from the approved one only in the one merged passage (proof/merged.txt) |
| The merged deny.toml passage | Lines 189 to 193: "ml-kem as a dev-dependency for its vectors and, behind its tls feature, as a normal one for the X25519MLKEM768 group (E25-S5), and x-wing for the hybrid enc check of E25-S4; ml-kem also comes through hpke and x-wing, x-wing through hpke." Both clauses are true of the code: crates/larsal-crypto/Cargo.toml:86 and :106 (`ml-kem`, optional, turned on by `tls`), :115 (the dev-dependency), :72 (`x-wing` direct since E25-S4, used by `pq::check_enc`); `cargo tree -i ml-kem --depth 1` lists hpke, larsal-crypto and x-wing |
| The tables commit | 91bf9d6 changes only `scripts/guarded/tables/pins.json`: `reviewed_commit` d1aaa07, a new `reviews."m28"` (old reviews unchanged), and the 7 pins of the paths E25-S5 changes (Cargo.lock, crates/larsal-cli, larsal-crypto, larsal-ffi, larsal-platform, larsal-server, larsal-sync) in 38 of 62 rows; each moved value is that path's tree at d1aaa07, the `reviewed_commit` (as is every pin of the 62 rows: 0 stale), each old value its tree at m27's reviewed commit 325040e, and each moved row's review label is m28; the 62 row names and 12 byte-check rows are unchanged (proof/pinscheck.txt, PROBLEMS 0). programs.json, needs.json, routes.json and native-expected.txt (`507 18`) are unchanged: no grant, class, check, row or profile is added or dropped, so no test lost a grant |
| What the story touches | 22 paths under crates/, Cargo.lock and deny.toml; no path under vendor/ (`git diff ec7f64f 91bf9d6 -- vendor/` is empty), macos/, spec/ or plan/; no store, route or larsal-proto file |

The lead's comment fixes, as committed (`git -c core.abbrev=7 show`):

```
f9cec4d
--- a/crates/larsal-crypto/src/pq/tests.rs
+++ b/crates/larsal-crypto/src/pq/tests.rs
@@ -797,8 +797,7 @@ fn t08_weak_ed25519_half_is_refused() {
 /// makes T10's decapsulation count crate-wide in test builds only, and shares
-/// the decode that starts `seal`'s receiving key check crate-wide (the
-/// account keys' checks).
+/// `seal`'s receiving key check crate-wide (the account keys' checks).
--- a/deny.toml
+++ b/deny.toml
@@ -188,8 +188,8 @@ deny = [
     # E25-S2 (CRY-05.15): the post-quantum copies, one version each. Of Larsal's
     # crates only larsal-crypto names them (ml-kem as a dev-dependency, for its
-    # known-answer tests, and x-wing for the hybrid enc check of E25-S4);
-    # otherwise ml-kem comes in through hpke and x-wing, and x-wing through hpke.
+    # known-answer tests); otherwise ml-kem comes in through hpke and x-wing,
+    # and x-wing through hpke.

d1aaa07
--- a/crates/larsal-crypto/src/pq/tests.rs
+++ b/crates/larsal-crypto/src/pq/tests.rs
@@ -797,7 +797,8 @@ fn t08_weak_ed25519_half_is_refused() {
 /// makes T10's decapsulation count crate-wide in test builds only, and shares
-/// `seal`'s receiving key check crate-wide (the account keys' checks).
+/// the decode that starts `seal`'s receiving key check crate-wide (the
+/// account keys' checks).
 /// E25-S5's TLS group (`tls.rs`) names ml_kem for its ML-KEM-768 half, and
--- a/deny.toml
+++ b/deny.toml
@@ -189,7 +189,8 @@ deny = [
     # crates only larsal-crypto names them: ml-kem as a dev-dependency for its
     # vectors and, behind its tls feature, as a normal one for the X25519MLKEM768
-    # group (E25-S5); ml-kem also comes through hpke and x-wing, x-wing through hpke.
+    # group (E25-S5), and x-wing for the hybrid enc check of E25-S4; ml-kem also
+    # comes through hpke and x-wing, x-wing through hpke.
```

Every changed line starts with `///` or `#`: no code, rule or test line changes.

## The run of record: 91bf9d6

Started by the lead with `--only static,rust` (part A) and `--only native,docs,fuzz` (part B), the baseline test-names-2152452.json and the waiver file builds/records-m28/waivers-m28.json, `--busy` and `--hold` set. Verify read both and did not rerun them.

| Item | Part A: /private/tmp/larsal-gc-91bf9d6-BCcr | Part B: /private/tmp/larsal-gc-91bf9d6-tg4Y |
|---|---|---|
| Overall | **PASS** (only static,rust), partial, 0 failures; the tool's exit 4 for a passing part (scripts/guarded/README.md line 199) | **PASS** (only native,docs,fuzz), partial, 0 failures; exit 4 |
| Time | 2018.4 s of the 3600 s cap, hold wait 0 s; started 06:39:35, summary 07:13:14 | 1207.8 s of the cap, hold wait 90.0 s; started 07:16:51, summary 07:38:29 |
| Commit, tree, tool | commit 91bf9d6 and tree `14469cf6…` in run-start.json and run.json; the tool copy /private/tmp/larsal-candidate-m28-MlcS/c: all 23 `tool_sha256` (the tables among them) equal `scripts/guarded` at 91bf9d6, 0 differ; custody 0 changed, 19 executables, 23 tool files; tool drift none; grants 62 rows read, 0 withheld | the same commit and tree; the tool copy /private/tmp/larsal-m28b-DKwd/c, whose 23 `tool_sha256` also equal `scripts/guarded` at 91bf9d6 (the same tool); custody 0 changed; grants 62 rows, 0 withheld. Both parts' manifest.json `a1bc5447…` |
| Steps | static 18 of 18 (names PASS, 12809 files, 19 vault files name only; unsafe 660 in 21 crates; advisories, bans, licenses, sources ok); rust exit 0 | native exit 0, docs exit 0, fuzz exit 0 |
| Results | Rust 5566 passed, 0 failed, 153 ignored, 188 of 188 programs: workspace 4350/0/126 (162), sync 794/0/20 (17), net 89/0/7 (2), release 288/0/0 (6), release-browser 45/0/0 (1); every lane reconciles PASS; guard library requests 0; the ignored pq depth test run alone ok (8.8 s) | Swift log 507 tests in 75 suites passed; bundle 507 passed, 0 failed, 0 skipped; database 507 cases, 666 runs, 507 ok. APP-09 18 passed, 0 failed. Docs 26 passed, 0 failed, 23 result lines. Fuzz 37 routes, all exit zero, fewest runs 986, no new route. Owner simulator folder 1983 names, 0 changed, in each attempt |
| Baseline | test-names-2152452.json (SHA-256 `2444df14c6032e3b90a2725e7e181ce58c4d8e157f9da0c93849b6207ddd991f`, m27's parts A and B): 5684 compared, **0 lost**, 0 newly ignored, 0 waived, 35 new (E25-S5's 30 tests, the 5 net tests in two lanes) | 548 compared, **0 lost**, 0 newly ignored, 0 waived, 3 new (tls.rs's three doctests) |
| Waivers | waivers-m28.json (SHA-256 `8a06de78…`): `"waivers": []` | the same file |
| Crash reports | four new, all on purpose (`prompt_child` and `guard_child` of larsal_platform); own and not on purpose: none | none new |
| Power | the lead's notes: AC power, 100%, powermode 0, through both parts | the same |
| Limits the run states | yanked status not proven for 22 crates (offline index); advisories 1395, newest 2026-10-30 | owner pids read once (README limit 28) |

## The story's checks

| # | Check (plan/epics.md, E25-S5) | Proof | Result |
|---|---|---|---|
| 1 | A test client offering only classical groups is shown in the server's test log | Run of record (workspace lane): larsal-server `syn01::cry05_11_t19_classical_clients_connect_and_each_group_shows_in_the_log` ok (an X25519-only client and a TLS 1.2 secp256r1 client against the built larsal-server on 127.0.0.1, each logged `larsal-server: classical TLS key exchange: <group>`), `cry05_11_t19_hybrid_client_agrees_x25519mlkem768_with_the_same_certificate` ok (no line for the hybrid group), `tls::tests::cry05_11_classical_handshake_log_line_names_the_group_only` ok. Verify's run at 91bf9d6: both T19 tests ok; the X25519 client's log line is "larsal-server: classical TLS key exchange: X25519", the TLS 1.2 client's "… secp256r1", and the hybrid client gets none. Mutants V12 (the line removed) and V13 (the client's address added) are red in T19 (below) | Verified |
| 2 | The Mac app's connection to the loopback test server uses the hybrid group | Run of record (sync lane): larsal-ffi `sync::tests::cry05_11_t20_the_app_agrees_x25519mlkem768_over_tls13_with_larsal_server` ok, through larsal-ffi's public calls (the code the app's screens call) against Larsal's server through the tap, the group read from rustls; larsal-sync's three `cry05_11_t20_*` and larsal-platform's five `cry05_11_*` net tests ok in the net and workspace lanes. Part B builds and links the group into the app (larsal-ffi with `net` turns `tls` on): Swift 507 of 507, APP-09 18 of 18. Verify's run: the app's test ok, 6 requests, every handshake TLSv1_3 X25519MLKEM768, its ClientHellos groups [11EC] only; mutant V19 (the app's link offers X25519 alone) is red in it, and V15 and V16 (a classical group or TLS 1.2 offered too) in the sync tests (below) | Verified through larsal-ffi; the Swift-level check is carried to E16-S9 (limit 1) |
| 3 | Nothing else in the zero-knowledge proof changes | The story touches no store, route, record or larsal-proto file (the 22 paths). The zero-knowledge tests stay ok in part A: larsal-ffi `cry05_19_t29_no_key_in_any_stored_byte_after_e25s3` (sync), larsal-sync `syn02_t14_cry05_t29_no_secret_in_any_stored_byte_after_a_full_run`, larsal-crypto `cry05_19_t29_no_secret_in_a_record_or_the_keys_row`, larsal-proto `cry05_14_t25_wrap_record_sizes_and_the_16_kib_limit`. T24 (read): E25-S5 removes no `pub` line and adds no "quantum" word; the classical paths are unchanged | Verified |
| Carried | LD-522 (1) to (4) | (1) ring stays, withdrawn (lead ruling R1): T26 below. (2) nothing left to review: `cargo tree -i aws-lc-rs` and `-i aws-lc-sys` find nothing, `git diff ec7f64f 91bf9d6 -- vendor/` is empty. (3) withdrawn: tokio-rustls, rustls and rcgen keep ring, so spec/research/sync-server.md P14, P20 and those rows stay true. (4) W-QS-04's words name the app's own link only (card edit 9) | Verified as the lead ruled; F-486 to F-489 close |

T26 at 91bf9d6 (proof/t26.txt, t26b.txt; cargo offline, `--locked`): ring's only parents are rcgen, rustls and rustls-webpki; rustls's are larsal-crypto, larsal-platform and tokio-rustls; aws-lc-rs and aws-lc-sys are not in the graph; `cargo tree -e features -i larsal-crypto` shows `tls` on only through larsal-platform's `net` and larsal-server in the workspace, sync (`-p larsal-ffi --features sync`), net and app09 (`-p larsal-ffi`, through its test dependency on larsal-server) lanes, and off for larsal-core, larsal-browser (the two release lanes) and larsal-cli; larsal-cli, larsal-bridge, larsal-sshagent and larsal-core have no rustls at all; `cargo tree -p larsal-crypto -e normal` has neither rustls nor ml-kem, and with `--features tls` has both. deny.toml:133 keeps ring among `getrandom`'s wrappers (LD-194).

## The sensitive items

| Item | Code at 91bf9d6 | Tests, and their result in the run of record | Verify's mutant in a private copy |
|---|---|---|---|
| The contributory X25519 check | crates/larsal-crypto/src/tls.rs:256 (server, `server_in`) and :277 (client, `client_secret_in`): `if !x_shared.was_contributory() { return Err(refused()); }`, before any secret byte is written | `tls::tests::cry05_11_refuses_an_all_zero_x25519_result` ok (workspace); larsal-server `tls::tests::cry05_11_server_refuses_an_all_zero_x25519_result_with_one_fatal_alert` ok; larsal-platform `net::tests::cry05_11_sync_client_refuses_an_all_zero_x25519_result_with_one_fatal_alert` ok (net, workspace) | V5s (server) red in larsal-crypto and larsal-server; V5c (client) red in larsal-platform |
| FIPS 203 section 7.2's check of ek | tls.rs:250-251: `EncapsulationKey768::new(ek.try_into()…)`, ml-kem's checked read (the modulus check), a refusal on failure | `cry05_11_refuses_an_encapsulation_key_that_fails_fips203_7_2` ok (Wycheproof's 112 keys of 1,184 bytes); larsal-server `cry05_11_server_refuses_an_encapsulation_key_that_fails_fips203_7_2_with_one_fatal_alert` ok | V4 (ek reduced mod 3329 before the checked read) red in larsal-crypto and larsal-server |
| A wrong-length share refused | tls.rs:194 (server: `client_share.len() != CLIENT_SHARE`, 1,216) and :133 (client: `server_share.len() != SERVER_SHARE`, 1,120), each before any draw or work; `halves` (:210-214) refuses a short split too | `cry05_11_refuses_a_share_of_any_other_length` ok; larsal-server `cry05_11_server_refuses_a_share_of_any_other_length_with_one_fatal_alert` ok; larsal-platform `cry05_11_sync_client_refuses_a_server_share_of_any_other_length_with_one_fatal_alert` ok. Each refusal is `PeerMisbehaved::InvalidKeyShare` (:92-93), on the wire exactly `15 03 03 00 02 02 2f` and nothing after | V3s (server) red in larsal-crypto and larsal-server; V3c (client) red in larsal-platform |
| The server offers 0x11EC first and logs the group only | crates/larsal-server/src/tls.rs:37-41 (`groups()`: X25519MLKEM768, X25519, SECP256R1), :60-64 (`classical_line`: `None` for the hybrid group, `classical TLS key exchange: {group:?}` otherwise); http.rs:184-186 logs that line only, after the handshake | larsal-server `tls::tests::cry05_11_server_offers_x25519mlkem768_then_x25519_then_secp256r1` ok, `cry05_11_classical_handshake_log_line_names_the_group_only` ok; `syn01::cry05_11_t19_*` (2) ok | V11 (X25519 first) red in the order test only; V14 (0x11EC dropped) red in 4 server tests and T19; V12 (no line) and V13 (the address added) red in T19 |
| No secret outlives the handshake (CRY-05.17) | The client keeps only two `SecretBytes` (:126-127) between `start` and `complete`; each call runs on `scrubbed_thread` (:169-170, `on_worker`); the 64-byte secret is built in a `Zeroizing` `Vec` of capacity 64 made before the worker call and moved into rustls's `SharedSecret` without a copy (:136, :145, :199, :204) | `cry05_17_tls_exchange_leaves_no_secret_behind` (T27c) ok, `cry05_17_tls_calls_run_on_a_512_kib_thread` (T27b) ok, `t27_tls_group_and_refusals_print_no_bytes` (T27) ok, tests/pq_wipe.rs `e25s2_secret_calls_wipe_stack_and_heap` ok (its tls block); `cry05_17_tls_stack_depth` (T27d) ignored in the lanes by design, run by hand below | V8 (the client off the worker) red in T27c; V9 (an unwiped freed heap copy) green on the default allocator, red only with MallocZeroOnFree=0 (C2-F1) |
| The halves private to tls.rs (T09) | tls.rs's one `pub` item is line 72, `pub static X25519MLKEM768: &dyn SupportedKxGroup = &Group;`; `hybrid_component` is rustls's default (None) | `pq::tests::t09_no_standalone_half_in_the_api` ok (workspace); the tls.rs doctests (two compile_fail, one control) ok in the docs lane | V10 (`pub fn decapsulation_key`) red in T09 |

## Verify's own runs

Private clone of `/Users/josephilhan/Documents/Code/larsal` at 91bf9d6 (source/), and a private copy of it for the tests and mutants (mut/; HEAD 91bf9d6, status clean at the start and at the end, after every mutant). Built under compile.sb, cargo offline, `--locked`, 3 jobs, CARGO_HOME empty at the start (the repo vendors every crate); tests under run-key.sb; both profiles are the repo's guard profiles with only the root paths changed. Every build and test run waited while BUSY-native or HOLD-native-quiet existed (polling 30 s); one 4.7 s incremental build started in the same second another run made its mark (limit 6). Power is logged with each step.

The control runs at 91bf9d6 (bin/base.sh, logs/base.log): the marks were held by another candidate's two guarded parts from 07:46:36, base.sh waited 2,820 s, then built and ran from 08:33:37 to 08:38:39 on AC power, 100%, powermode 0, load 7.3.

| Run | Result |
|---|---|
| Builds (debug: crypto with `tls` and pq_wipe, server with syn01, platform with `net`, sync, ffi with `sync`; release: crypto with `tls`) | each exit 0, 14 s to 101 s |
| larsal-crypto `tls::` | 13 passed, 0 failed, 1 ignored (the depth test). "Wycheproof encaps through the server path: 133 valid agree, 112 keys of 1,184 bytes refused"; the 20 other lengths refused. RESIDUE: while the client waits (seed, X25519, s_hat) [1, 1, 0]; the secret's halves while both sides hold them [2, 2]; after the exchange (seed, client X25519, s_hat, m, server X25519, ML-KEM half, X25519 half) [0, 0, 0, 0, 0, 0, 0] |
| T09 | `pq::tests::t09_no_standalone_half_in_the_api` 1 passed |
| tests/pq_wipe.rs | 1 passed: "X25519MLKEM768 secret halves: [2, 2] while held, [0, 0] after"; E25-S2's lines unchanged (K 0, seeds [1, 1, 1]) |
| larsal-server `tls::tests` | 10 passed |
| larsal-server syn01 `cry05_11` (T19) | 2 passed. X25519 client: offers groups [001D], agrees TLSv1_3 X25519, log "larsal-server: classical TLS key exchange: X25519" then the request line. TLS 1.2 secp256r1 client: agrees TLSv1_2 secp256r1, log "… classical TLS key exchange: secp256r1". Hybrid client: offers [11EC, 001D], shares [11EC], agrees TLSv1_3 X25519MLKEM768, log the request line only. The server offers [X25519MLKEM768, X25519, secp256r1] |
| larsal-platform `net::tests` | 30 passed (the five `cry05_11_*`, syn01_2 and ld247 among them) |
| larsal-sync `cry05_11` (T20) | 3 passed. Both ClientHellos (fingerprint read, pinned request): versions [0304], groups [11EC], shares [11EC]; extension 0x000a `00 02 11 EC`, 0x002b `02 03 04`, 0x0033 1,222 bytes `04 C4 11 EC 04 C0 …`. Against an X25519-only server and a TLS 1.2-only server: Offline, 0 requests, 0 handshakes agreed. Against Larsal's server: 5 requests, agreed TLSv1_3 X25519MLKEM768 |
| larsal-ffi `cry05_11` (the app's path) | 1 passed: 6 requests, every handshake TLSv1_3 X25519MLKEM768; the app's ClientHellos (sync_fingerprint, sync_add_server) offer versions [0304], groups [11EC], shares [11EC] |
| T27d by hand, debug | `cry05_17_tls_stack_depth` 1 passed: client start 42,112 bytes, server start_and_complete 28,672, client complete 44,160; deepest 44,160 of the 786,432-byte wipe |
| T27d by hand, release | 1 passed: 38,720, 35,008, 43,584; deepest 43,584 of 786,432. Both equal the builder's and Checker 1's numbers exactly |

### Mutants

Each mutant is an exact text edit in mut/ (each found the stated number of times), the builds it needs, the named tests, then every file put back and its SHA-256 checked (proof/mutants.jsonl, logs/mutants.log). A run is red when its test program exits non-zero.

| Mutant | Change at 91bf9d6 | Red in (the tests that failed) | Defence |
|---|---|---|---|
| CONTROL | none | green: larsal-crypto `tls::` 13 ok, T09 ok, pq_wipe ok | — |
| V1 | crates/larsal-crypto/src/tls.rs:236, the client's share X25519 first | `tls::` 8 failed: `cry05_11_client_and_server_agree_one_64_byte_secret`, `cry05_11_every_share_and_secret_is_fresh`, `cry05_11_refuses_a_share_of_any_other_length`, `cry05_11_refuses_an_all_zero_x25519_result`, `cry05_16_client_secret_is_wycheproof_k_then_rfc7748`, `cry05_16_client_share_is_acvp_keygen_ek_then_rfc7748_alice`, `cry05_17_tls_calls_run_on_a_512_kib_thread`, `cry05_17_tls_exchange_leaves_no_secret_behind` | RFC 10024's share order |
| V2 | tls.rs:259-260 and :280-281, the secret's halves swapped at both ends | `cry05_11_refuses_an_encapsulation_key_that_fails_fips203_7_2` (its 133 valid keys' k), `cry05_16_client_secret_is_wycheproof_k_then_rfc7748`, `cry05_16_server_share_and_secret_are_acvp_encap_then_rfc7748` | RFC 10024's secret order |
| V3s | tls.rs:194-196, the server's length check removed | larsal-crypto `cry05_11_refuses_a_share_of_any_other_length`; larsal-server `cry05_11_server_refuses_a_share_of_any_other_length_with_one_fatal_alert` | wrong-length share |
| V3c | tls.rs:133-135, the client's length check removed | larsal-platform `cry05_11_sync_client_refuses_a_server_share_of_any_other_length_with_one_fatal_alert` | wrong-length share |
| V4 | tls.rs:249, ek reduced mod 3329 before `EncapsulationKey768::new` (the section 7.2 check undone) | larsal-crypto `cry05_11_refuses_an_encapsulation_key_that_fails_fips203_7_2`; larsal-server `cry05_11_server_refuses_an_encapsulation_key_that_fails_fips203_7_2_with_one_fatal_alert` | FIPS 203 section 7.2 |
| V5s | tls.rs:256-258, the server's contributory check removed | larsal-crypto `cry05_11_refuses_an_all_zero_x25519_result`; larsal-server `cry05_11_server_refuses_an_all_zero_x25519_result_with_one_fatal_alert` | contributory X25519 |
| V5c | tls.rs:277-279, the client's contributory check removed | larsal-platform `cry05_11_sync_client_refuses_an_all_zero_x25519_result_with_one_fatal_alert` | contributory X25519 |
| V6 | tls.rs:119, the group usable for TLS 1.2 | `cry05_11_x25519mlkem768_is_0x11ec_for_tls13_only` | TLS 1.3 only |
| V7 | tls.rs:107 and :111, fixed draws (`vec![7; n]`) in place of `random::bytes` | `cry05_11_every_share_and_secret_is_fresh` | draws from larsal-crypto's random source |
| V8 | tls.rs:180, the client's `start` off the worker | `cry05_17_tls_exchange_leaves_no_secret_behind`: s_hat 2 while the client waits and 2 after (was 0 and 0) | CRY-05.17, the worker |
| V9 | tls.rs:145 and :204, `SharedSecret::from(&secret.to_vec()[..])` (Checker 2's X8: an unwiped freed heap copy) | **green** in T27c and pq_wipe on the default allocator; red only with `MallocZeroOnFree=0`: halves while held [2, 3], after the exchange the X25519 half 1 | the gap of C2-F1, as Checker 2 found it |
| V10 | tls.rs:217, `pub fn decapsulation_key` | `pq::tests::t09_no_standalone_half_in_the_api` | T09, halves private |
| CONTROL-B | none, plus Verify's probe P1 in syn01.rs (C1-1; never lands) | green: larsal-server `tls::tests` 10 ok, syn01 `cry05_11` 2 ok, P1 ok. P1's client offers groups [001D, 11EC], shares [001D]; it agrees TLSv1_3 X25519, status 200, and the log reads "larsal-server: classical TLS key exchange: X25519" then the request line | the order is the client's (C1-1) |
| V11 | crates/larsal-server/src/tls.rs:39-41, X25519 listed first | only `tls::tests::cry05_11_server_offers_x25519mlkem768_then_x25519_then_secp256r1`; syn01 green (the hybrid client still agrees X25519MLKEM768: rustls's server follows the client's order) | the server's configured order |
| V12 | crates/larsal-server/src/http.rs:185-187, the classical line removed | syn01 `cry05_11_t19_classical_clients_connect_and_each_group_shows_in_the_log` | the classical log line |
| V13 | http.rs, the line also names the client's address | the same T19 test | the group only in the log |
| V14 | larsal-server tls.rs:39, the hybrid group dropped | `tls::tests` 4 failed (the order and the three wire refusals); syn01 `cry05_11_t19_hybrid_client_agrees_x25519mlkem768_with_the_same_certificate` | 0x11EC offered |
| V15 | crates/larsal-platform/src/net.rs:662, the sync client also offers X25519 | larsal-platform `cry05_11_sync_client_agrees_x25519mlkem768_over_tls13_with_larsal_server`, `cry05_11_sync_client_refuses_a_server_that_cannot_pick_x25519mlkem768`; larsal-sync `cry05_11_t20_a_server_that_cannot_pick_x25519mlkem768_fails_as_connection_failure`, `cry05_11_t20_the_sync_client_hello_offers_tls13_and_x25519mlkem768_alone` | no classical fallback |
| V17 | net.rs:664-666, other HTTPS lists X25519 first | `cry05_11_other_https_offers_x25519mlkem768_first_then_classical_groups` | U11's order |
| CONTROL-D | none | green: larsal-sync `cry05_11` 3 ok, larsal-ffi `cry05_11` 1 ok | — |
| V16 | net.rs:684, `if larsal { OTHER } else { OTHER }` (the sync client offers TLS 1.2 too) | larsal-sync `cry05_11_t20_the_sync_client_hello_offers_tls13_and_x25519mlkem768_alone`; larsal-ffi `cry05_11_t20_the_app_agrees_x25519mlkem768_over_tls13_with_larsal_server` | TLS 1.3 only for Larsal's link |
| V19 | net.rs:662, the sync client and the app offer X25519 alone | larsal-ffi `cry05_11_t20_the_app_agrees_x25519mlkem768_over_tls13_with_larsal_server` | the app's link uses the hybrid group (check 2) |

Every mutant's files were put back to the exact bytes and checked by SHA-256 (`restored` true in each record). In the net runs only the named tests failed; the control's 30 net tests all pass. The first try of chunk A (08:38:57) stopped at V3s's put-back (a reverse edit cannot find an empty replacement): Verify put tls.rs back with `git checkout` in mut/ (its SHA-256 then equal to 91bf9d6's blob, status clean), changed the script to write back the saved bytes, and ran every chunk again from the start (proof/mutants-try1.jsonl keeps the first try's three records).

## The changed tests, against their cards

| Test | Change | Judgement |
|---|---|---|
| larsal-platform `net::tests::syn01_2_pinned_certificate_without_its_key_refused` | Its TLS 1.2 case now expects `NetError::Network` and still no request; the TLS 1.3 case is unchanged | Right: SYN-01.16 and CRY-05.11 make the pinned client TLS 1.3 only, so a TLS 1.2-only server is refused before it signs. The TLS 1.2 signature refusal stays proven for other HTTPS by `ld247_handshake_signed_with_another_key_refused` (ok in the net and workspace lanes). The card's rule (SYN-01.2: a certificate without its key is refused) still holds for every version the client speaks |
| larsal-crypto `pq::tests::t09_no_standalone_half_in_the_api` | Lets `tls.rs` name `ml_kem` only, and asserts its one `pub` line is the group | Right: CRY-05 T09 asks that no half be reachable alone; the new assertion is stronger for tls.rs than a name ban (any second `pub` line fails it), and every other file keeps all four banned names. Mutant V10 turns it red |
| larsal-crypto tests/pq_wipe.rs `e25s2_secret_calls_wipe_stack_and_heap` | Adds a `cfg(feature = "tls")` block: one exchange, the 64-byte secret's halves held twice while rustls holds them, none after | Right: only checks are added (T27c in a process of its own); the E25-S2 part is unchanged. It cannot see a freed heap copy (C2-F1, a Low row) |

## The open and carried rows

| Row | Severity | Judgement |
|---|---|---|
| C1-1 | Low | Real. The words said a unit test shows a client listing X25519 first; it checks the configured list only. The behaviour is right: Verify's probe P1 at 91bf9d6 (a client offering groups [X25519, X25519MLKEM768], key share X25519, against the larsal-server binary) agrees TLSv1_3 X25519, status 200, and the log reads "larsal-server: classical TLS key exchange: X25519". Card edit 2 says what is tested; the wire test is E25-S6's (the lead's m28 row 6; findings row). Not blocking |
| C1-2 | Low | Real. tls.rs:175 and :190 are module-private, not `cfg(test)`; product code passes only `random::bytes`, and the doctests show nothing outside names them. Card edit 5 says so; E25-S6 picks `cfg(test)` or keeps the words (lead's row 6). Not blocking |
| C1-3 = C2-F2 | Info, Nit | Real and handled: the ML-KEM shared key, the seed copy and the X25519 bytes inside a call are plain values on the worker's stack; the stack wipe covers them (T27c after = 0), as E25-S2 accepted for pq.rs. Card edit 11 says it. No row |
| C1-4 | Info (builder's Low row) | Real, the host's and the tool's, not the story's: F-889's `larsal` reports of another run fail a native run because macOS hides the path (scripts/guarded/gc_native.py:752-753, `report_is_ours`, unchanged since d212c1f). m28's part B saw none. A Low row for the guarded tool |
| C1-5 | Nit | Real: crates/larsal-server/src/tls.rs:55-57 still read "`None` in / is rustls's answer". An Info row for the next edit of that file |
| C1-6 | Info | Real: ring's parents include rustls-webpki. Card edit 6 names them as `cargo tree` shows. No row |
| C1-7 | Info | Checker 1's own process note (two mark-timing slips, results stand). No row |
| C1-8 = C2-F3 | Info, Nit | Real: larsal-cli's crypto list names rustls, which the `larsal` binary does not link (`cargo tree -p larsal-cli -i rustls`: no match). An Info row |
| C2-F1 | Low | Real gap in the check, not in the code: Verify's V9 (= X8) is green in T27c and pq_wipe on this Mac's default allocator and red in T27c only with MallocZeroOnFree=0 (halves held [2, 3], the X25519 half 1 after). The code makes no such copy (tls.rs read line by line: the secret moves by `std::mem::take`, and no `to_vec` or `clone` of a secret exists). A Low row for E25-S6 (lead's row 6). Not blocking: the secret is wiped on drop by rustls's `SharedSecret` and the worker's stack is zeroed, which T27c and the depth run show |
| F-486 to F-489 | Medium, Low | Close as the lead ruled (LD-522 withdrawn or stands), each proven above |
| F-713 | Info | Stays open: E25-S5 edited larsal-crypto's Cargo.toml for `tls` only; hpke's entry (line 58) is unchanged |
| LD-522 (1) to (4) | — | As the carried row of the checks table |
| Verify's mutants | — | 20 mutants and three controls: the controls green, 19 mutants red, V9 green on the default allocator (C2-F1 itself). Every defence of the story's checks and of the sensitive items has a mutant seen red. No new finding |

None blocks this story. Nothing Critical or High is open.

## Limits of this signature

1. **The Swift-level check is carried to E16-S9.** The app's path is proven through larsal-ffi's public calls (`cry05_11_t20_the_app_…`), the Rust code the app's screens call, and part B proves the app builds and links the group; no Swift client of Larsal's server ran (the native lane denies network; LD row "E16-S9 carries the Swift-level check").
2. **The run of record was read, not rerun.** Verify's own runs are the story's programs and the mutants, under the repo's profiles.
3. **C2-F1's gap.** No committed test sees a freed, unwiped heap copy of the TLS secret or seed; the code makes none (E25-S6).
4. **The order proof** (Larsal's group against rustls's aws-lc-rs group) is the builder's and Checker 2's, in throwaway copies; it needs aws-lc, which is not in the tree, so Verify did not rerun it. The vectors and the T19 and T20 handshakes between Larsal's own two ends hold the halves and lengths; a mutant that swaps the order (V1) is red in the vectors.
5. **arm64 only, offline.** The run's own limits apply (yanked status, advisory date).
6. **Timing.** Each of Verify's heavy steps started with no mark present, and waited otherwise: base.sh 2,820 s (07:46:36 to 08:33:37) behind another candidate's two parts, chunk D 2,640 s (08:41:30 to 09:25:31) behind E13-S8's builder run. One step overlapped a mark: chunk D's larsal-ffi build (incremental, 08:41:25 to 08:41:30, 4.7 s) began in the second that run made its mark (08:41:25), before its run-start.json (08:41:33). Every step ran on AC power, 100%, powermode 0 (logs/base.log, logs/mutants.log).
7. **Process.** Every build, test run, mutant run and `cargo tree` ran under the brief's full `env -i` prefix. Some read-only commands (cat, grep, sed, git show and diff, ls, stat, pmset, Python reading JSON) and the deletes of Verify's own target/ and name-scan folders ran under a shorter `env -i PATH=/usr/bin:/bin`, and a few without `env -i`. No project file, the owner's vault or Application Support, keychain, agent or network was touched.

## Evidence

| What | SHA-256 |
|---|---|
| Round 2 fix.patch, source-seal.json, CANDIDATE-NOTES.md, proposed-cards.md, proposed-LD.md, proposed-findings.md (builds/e25s5/r2/) | `b6847d0437b4f4164a138c2da091c1fafa1b4e9e21b58d52446060450a628e66`, `871fceebc906fa02a38332ab0c1deaf0dd3912d8fef8032f02cfe73ed74df14e`, `9c4e2c0e00359c38df71230faf3619cc7e9f34bf67bbfd5b2fddd2ea39f73e9a`, `395c7770a1e25813fdb202b6dc14d897e7e0a01dd0dd7a444468effba8d0e998`, `0c71ce0ac2979bf0ac87070e9f9df5cd0766887567739d36c059d718923f16ae`, `dd13e3eea31f80dce9decc2ab17f059c6126e68b6c4195ef9da7d120fccf3fc5` |
| Round 2 c1.json, c1-report.md, c2.json, c2-report.md (results-r1205/); round 1 LEAD-RULINGS.md | `1745d682f945202764e529f059b1edbd77c2b8dd03a64f6d0b9ce6c4ffa81432`, `cddd273da99b90f4363e4ff4ec8c50431d45a6ebc10aa0b261ccb296b68f74a3`, `912cb032160d2d059458057c7e129878ec14557f686b3b4f015123a7c76d8535`, `d11a0d5d962db9b963f2091f821d29da987ea2edb2e1e4b4a0c1b89feec78e7d`, `0e89441470f54a27f2f6307c86c6b2d9dfdd0107eb52eb5c78ae92f8ec51e5c1` |
| The lead's records-m28/: fix-m28-pre.patch, fix-m28-post.patch, lead-rows.md, waivers-m28.json, build.txt, verify_tables.txt | `89be0d01dc441a6cf110c2dbff845d0f4fecbf868d088c350ce658f2d507c558`, `6edca46009778475ed67789d6aea8d86ab86c6477e89107f51ededd847e1adbc`, `573f3997f6975e6152b483f21c5b0b0e4889d6437a824a9f6ec6d1cf4a5daac6`, `8a06de78657fa64a5aedbc13f359bfb96c02b15ff99e0755af95184d80d8ce01`, `8fff37531ca3c61c9418c59ed53bfcf90ec537a6414543c4ef68c3a153c915c5`, `537d0df32959e5be2e194d3781f459100db91e462ae363025d2c73a972e4fab0`. Each fix commit's change lines equal its patch's |
| Baseline test-names-2152452.json | `2444df14c6032e3b90a2725e7e181ce58c4d8e157f9da0c93849b6207ddd991f` |
| Part A `summary.txt`, `summary.json`, `test-names.json`, `run-start.json`, `run.json` | `db2212dfe4b8bc412eff578b4f6fea5e01284a4fd108d7386dc4d6bb8d86c027`, `3fdd0b599c8b49da49e7f141fd137a5c709e629ea3c46d448d8a2a46ca84b9d3`, `c73b818787dca61fc43f757be5ae8adbe2f4bf4fae79f5af94d06edac947580f`, `91a91cbda2fe777455f265aca9318e787a768171d553cd6346b6a92740a920e5`, `9574c78e2e30cfc1b81bf34cc9f5d6a5fa6b18da6f49467ed4a000f975ca1abe` |
| Part A `results/` rust, source, static | `9ab560ea45cf929f449ae46384b42b7e783b4fb6fe2ff183e1052688b14c486c`, `f901d972abee58b4a04cb31498e1e15eadff1c9cf788087b47cdb03e8d469051`, `bb25c9841b1cad44aa157ad3ca428af495dcaa31bdafbf4c1714ef8c08fc698d` |
| Part B `summary.txt`, `summary.json`, `test-names.json`, `run-start.json`, `run.json` | `a1669751efc05626ae29121e65921a7f5a8667b6089b40df38cd9d7e421eb159`, `ee441add8bdf8e48faca716e73e0acbba6e62820389d54a405379aa66c9bf2f4`, `cd11818b95b446e3acf0db3cd4af1b4c76690e8373b59e3c1eadc3421ca2e47a`, `2eba901db97e6e7dd9e802357979cce5e04e1acf780513c1ecaee049930e66ec`, `0a1ea50c66c3575b136756491a1a951690669db82937e610259b6dee7b374c63` |
| Part B `results/` docs, fuzz, native, source | `05fc62b2cbf93668c21ae01611031aba906e1d8a106dfe54bc6fb499090fa2c3`, `153b19a836910c2f79b4e6e82e3aaef293854f8b0fba2605a313586e7ee47789`, `206815d38fa104b631fe1210e4fd18d327cfa3d2683d189e2dd1c5cf86e85e53`, `f901d972abee58b4a04cb31498e1e15eadff1c9cf788087b47cdb03e8d469051` |
| Verify's proof/: pickcheck.txt, pinscheck.txt, storytests.txt, t26.txt, t26b.txt, merged.txt | `5a8cb6ffab87093c28fe1ea42b03be11bf0244426e583ddec73b378e784754f9`, `0abbbe327dd6521a3c8ec03927a012d895e15ac2b19ab0485f5080720815717d`, `ed721be4dc759d1d14f93350ca1802f585c4ff8e1cd5a29140c7579e573e05a2`, `6e5b71b5facebb1847df03f779b74fd65ac9febf8e31cfb65567967cbcba08ca`, `0c068e574598b88ac5cccbd7558420e4879e89ec32a94af0a7677faf6dfdafbe`, `8449d415750adebb8333fb9c4b7693faada3f9e605968952f64db419e5761248` |
| Verify's mutants.jsonl, mutants-try1.jsonl, logs/mutants.log, logs/base.log | `18f2ae0c16b52308bc489fa2d4c512324af1b238a32bfffb09cf7e9bcb65f5b7`, `f7bef98e87368cfd172dadc1d6ab2e15576c34dc02cf9f99a0f8eca5fbd2fbc5`, `e4b40c7855bbf98fac33c7c013561d9337ffb00ce69c2efe6830062add17e5f7`, `6ac19cd5b60f1dff9e7a6f83fb93ba017f913cf2c6a1b130c9554a233ad4371f` |
| Verify's run logs: crypto-tls, crypto-t09, crypto-pqwipe, server-tls, server-syn01, net-net, sync-cry, ffi-cry, depth-debug, depth-release | `b3545a1aabad46d1a7a8477098597dabcfbd61d920742e2c083ecf9d1c6a1a98`, `c137748b9abfd05eca44be7c94d93204b7f5ade54bfd0ae2e917e4502e08a1b5`, `29a80106297d169cfd6d1a67ba4983773b6ccabd69bffbf3c24b4c74f101d160`, `371dc68bc722d0adc80f05ae2c38a4985bebb514083fdd3ac7202f24fbcff400`, `d247294b5246b0ad78fee1c106a1826807ac503383f9faec27b0bb2d2b34243e`, `5f662a9442e2acef0ae8e2ddf75cb9823e6b106b2200926ba7f4b522fa0ce511`, `f79968c45ca7359704bd5dae53b7e28187d05367f53240851e081abbd781829b`, `d97b05c6fefb15084417689d0abc257144915e8d351507f37401cef434ec2014`, `80b3e290febb6c13ee3af317530552c269a2a6248f9845980f91815a2b57927f`, `fcf027652ebbcb5177e97d799a6f7b3544165e20952079345230bfd42d4a6c99` |
| Verify's scripts and profiles: bin/base.sh, bin/common.sh, bin/mutants.py, profiles/compile.sb, profiles/run-key.sb | `7e7f92510bf4c799c9572970521f88c77dec46a494797b1efd4798cb7ffcd28b`, `6fb684bd4e695391d1bb57090daaa94d1c27998ab77cee789eb52a4db5592a8b`, `3d7180b291f79c94c83fe40ffa1a2c21f7f9d8586dd72491c8b373dd9d3125db`, `15709a957f4eaf10f5e96c298f4e4bbc23e6039f4ec60146a3f6b080018609da`, `75ee049d847f56eb884c8bf0be9084fccbca35f0e4864c9c120b05272f1ba370` |
| Verify's anchor and name checks: proof/anchors2.py, proof/anchors2.txt (26 anchors of the proposed rows, each once in one file at 91bf9d6, 0 bad), proof/names-proposed.txt (scripts/check-names.sh at 91bf9d6 on this page, the rows and the report: "names: PASS (3 files scanned, 0 vault files name-only)") | `866b00a209e232661e39da82ce1553f3aadc20ac82d261d16266aedb246f7869`, `fa79578fa41bf75488be75a90d80150d353806a0cd4e107ea625463161222235`, `57e46c9ad5f9f3eaf322da4ab7ad2b62625fd2604534f8e4494b745b0d802180` |
| Verify's seal | `/private/tmp/larsal-m28v-nvTXRkN1/FINAL-SEAL.json` (mode 0600; it hashes this page, the rows, the report and every file above); copy in builds/e25s5-verify/ |

## Report end

- Story: E25-S5. Verdict: signed with limits at 91bf9d6.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E25-S5-quantum-safe-server-link.md`.
- Proof: this page; the run of record at /private/tmp/larsal-gc-91bf9d6-BCcr and /private/tmp/larsal-gc-91bf9d6-tg4Y (Overall PASS in each, Rust 5566/0, 188 programs, Swift 507, APP-09 18, docs 26, fuzz 37, 0 lost, 2018.4 s and 1207.8 s); Verify's runs above.
- Open: C1-1, C1-2, C2-F1 (E25-S6); the guarded tool's hidden-path reports (tool round, with F-889); the classical_line comment and larsal-cli's crypto list (Info); F-713; the Swift-level check (E16-S9).
- Next step: the lead puts this page at `security/parity/E25-S5-quantum-safe-server-link.md` and, in the same records commit, sets E25-S5's status, applies the card edits and adds the LD and findings rows of E25-S5-proposed-rows.md, and runs the name guard.
