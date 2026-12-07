# E24-S3d Security-key SSH keys through the agent: Verify sign-off

Story: E24-S3d (plan/epics.md). Cards: INT-06.E24.17's sk part with LD-389, INT-06.E24.02 (G03), INT-06.33, INT-07.8, INT-07.12, INT-07.13, INT-07's Security notes, E24-S17 (AT-KEY-12) for sk, OD-01. Decisions: the lead's brief rulings (1) to (5), round 2's R1 to R12 and round 3's R3-1 to R3-3, LD-340. Checkers: C1 (keys) and Sensitive C2 (secret handling), three rounds.
Date: 2026-12-07.
Role: Verify, one pass. It proves the commit the lead built for landing, `e4cdc990414de2ff266c934383acf4f3676ce040` (candidate-m35), from a private clone: the carried patch, the tables, the lead's two-part guarded run of record (read, not rerun), the story's tests by name in that run, the interop transcripts (read, not rerun), and three named Rust mutants of its own in a private copy. It changed no project file, made no commit, ran no xcodebuild, swift, swift-format or SwiftLint, opened no real USB device and listed none. The logs named here live in private folders under /private/tmp that do not last; durable copies are in the lead's checkpoint folder builds/e24s3d-verify/.

**Result: signed with limits.** Commit `e4cdc990414de2ff266c934383acf4f3676ce040` on Main `63c98664ab631d0f656c6a9881f9d9add9fcbd70` (m34 and its records), two commits: eab5cab (the story) and e4cdc99 (its guarded tables). The run of record, two guarded parts of e4cdc99 with one tool, reads **Overall PASS** in each: part A (static, rust) 2,395.7 s, part B (native, docs, fuzz) 1,277.8 s plus a 90.0 s hold, each under the owner's 3,600 s cap. Rust 5,845 passed and 0 failed, 192 of 192 programs; Swift 562 of 562; APP-09 19 of 19; docs 26; fuzz 39 routes with hwkey_cbor and hwkey_ctaphid; 0 names lost, 0 newly ignored, one waived on purpose. The story's 64 e24_s3d test names are ok. Each sk type signs in to a loopback sshd with the simulated authenticator. The real-key check (T47) stays OPEN under OD-01, the owner's (limit 1).

## The whole difference

| Item | Result |
|---|---|
| Base | Main `63c98664ab631d0f656c6a9881f9d9add9fcbd70` (m34's candidate top 04cc510 and its records). E24-S3d was built on `8af2ec43781481efa83d153d14ad07fc806cc628` (m30), an ancestor of 63c9866 |
| Commits | `git log --reverse 63c9866..e4cdc99`: `eab5cab99526ba6b9382a90a3eda62df0d7db5c9` "feat: security-key SSH keys sign through the FIDO client over larsal-hwkey's USB layer with the user's touch (E24-S3d)", `e4cdc990414de2ff266c934383acf4f3676ce040` "test: guarded tables follow E24-S3d (m35)". Each has author and committer Joseph Demirian <hello@JosephDemirian.com> and no trailer. Tree of e4cdc99: `353a035258c4b06b4331b060425df8f598c2206c`, the tree both parts of the run name |
| The reviewed patch | Round 3 fix.patch (`git diff --binary 8af2ec4..e24s3d`, head 46df650b), SHA-256 `5b62f5e4b17d6cc9e050ef4b9044e60cd053bcfaf086a49b16ad325a00018a7c`, approved by both round 3 Checkers (APPROVE_EXACT_CANDIDATE). `git apply --cached` on a temporary index of 8af2ec4 writes tree `8ef1abb5c502bd0e9d145f0a29e3f87f6ce92b99`, the approved tree (one whitespace warning, on a fuzz seed) |
| Carried onto Main | `git diff --name-only 63c9866 eab5cab` names exactly the approved tree's 42 paths. On the 38 paths Main did not change after 8af2ec4, each picked blob equals the approved blob. On the 4 paths Main changed after 8af2ec4 (E7-S4, E20-S2, E13-S8, E7-S6b): crates/larsal-ffi/API.md (E24-S3d +2 -2, Main +1 -1), crates/larsal-ffi/src/hwkey.rs (+43 -7, +1), crates/larsal-ffi/tests/ssh.rs (+82, +1), design/option-a/proposals.html (+18, +22): the pick against Main is exactly E24-S3d's change, the pick against the approved tree is exactly Main's change (line multisets), it misses no line of either side, and it equals `git merge-file`'s clean three-way merge of the two (rc 0) |
| The tables commit | e4cdc99 changes only `scripts/guarded/tables/pins.json` and `routes.json`. routes.json: five values, all new except one, each equal to E24-S3d's private tool copy (/private/tmp/larsal-e24s3d-iur52RIu/tool/tables/routes.json; proof/r3/tables-changes.txt): fuzz_routes hwkey_cbor `c31324e1…`, hwkey_ctaphid `173238c5…`, their two fuzz_bins rows, fuzz_cargo_rest_sha256 `a013bdbf…` to `73c24db7…`; no other key moves; 39 fuzz routes. pins.json: the same 65 rows, no row added or removed, `why` and `checks` unchanged; 39 rows move their pins (Cargo.lock 1, crates/larsal-crypto 1, crates/larsal-ffi 31, crates/larsal-ffi/Cargo.toml 3, crates/larsal-hwkey 1, crates/larsal-sshagent 5, own_agent.rs 1), each new value equal to its git object at e4cdc99, with `review` m35; `reviewed_commit` eab5cab; a new `reviews.m35` (the oldest, m31, leaves the 30-entry window); byte_checks unchanged. programs.json, needs.json and native-expected.txt (`562 19`) unchanged. **No grant other than the two fuzz routes** |
| What the story touches | crates/larsal-hwkey (fido.rs, fido_sim.rs, fido_tests.rs, cbor.rs, ctaphid.rs, fuzz_door.rs, usb/fido.rs, usb/mod.rs, lib.rs, Cargo.toml), crates/larsal-sshagent (keyring.rs, server.rs, messages.rs, lib.rs, tests/own_agent.rs, Cargo.toml), crates/larsal-crypto/src/ssh.rs, crates/larsal-ffi (API.md, Cargo.toml, src/hwkey.rs, src/ssh.rs, tests/ssh.rs), Cargo.lock, fuzz/ (Cargo.toml, Cargo.lock, targets hwkey_cbor and hwkey_ctaphid with corpora), design/option-a/proposals.html. No Swift file, no scripts/guarded, extension/ or vendor/ |
| The product graph | `cargo tree -p larsal-ffi -e normal,build -i larsal-hwkey`: larsal-hwkey with no feature (no test-fido-sim) under larsal-ffi; larsal-sshagent's normal graph holds no larsal-hwkey. test-fido-sim is turned on only by the dev-dependencies of larsal-hwkey, larsal-sshagent and larsal-ffi |

## The run of record: e4cdc99

Started by the lead through levers/run_part3.sh from the candidate's tool copy (round 3: gate_run6.sh, rerun_quiet5.sh); part B with `--part-of` part A's root. Both with `--baseline test-names-04cc510.json` (m34's run of record, 6,541 names, SHA-256 `bb8556eb…`) and `--waivers builds/records-m35/waivers-m35.json` (SHA-256 `71234115…`, one row). Verify read both and did not rerun them; the lead's copies in builds/m35-run/partA and partB are byte-equal to the run roots' summary.txt, summary.json, test-names.json and run.json.

| Item | Part A | Part B |
|---|---|---|
| Root | /private/tmp/larsal-gc-e4cdc99-aDDN | /private/tmp/larsal-gc-e4cdc99-zxmC (gate root /private/tmp/larsal-m35b-0xP8) |
| Overall | **PASS (only static,rust)**, tool exit 4 (a passing part) | **PASS (only native,docs,fuzz)**, tool exit 4 |
| Commit, tree, tool | e4cdc99 in summary, run.json and test-names.json; tree 353a0352; "tool against the commit: equal"; custody 0 changed (19 executables, 23 tool files), tool drift none | the same; all 23 tool_sha256 values equal part A's |
| Steps | static exit 0 (841.4 s), rust exit 0 (1,546.7 s); native, docs, fuzz not requested | native exit 0 (736.9 s), docs exit 0 (203.5 s), fuzz exit 0 (420.6 s); static, rust not requested |
| Time | 2,395.7 s of the owner's 3,600 s cap, hold wait 0.0 s (01:53:01 to 02:32:54) | 1,277.8 s of the cap, hold wait 90.0 s outside it (02:36:28 to 02:59:13) |
| Power | AC (the lead's note: part A from about 01:52 to 02:32 and part B from 02:35 to about 02:58 on AC; 02:59:52 100%, charged, powermode 0) | the same |
| Grants | 65 rows read, 0 withheld | 65 rows read, 0 withheld |
| Static | 19 of 19 steps; names PASS (12,873 files, 19 vault files name only); unsafe 754 in 21 crates; advisories, bans, licenses and sources ok | - |
| Rust | 5,845 passed, 0 failed, 153 ignored, 192 of 192 programs: workspace 4,554/0/126 (166), sync 868/0/20 (17), net 90/0/7 (2), release 288/0/0 (6), release-browser 45/0/0 (1); the 3 named ignored tests run alone passed; guard library requests 0 | - |
| Swift, APP-09 | - | log 562 tests in 89 suites passed; bundle 562 passed, 0 failed, 0 skipped; database 562 cases, 727 runs, 562 ok; APP-09 19 of 19. Kernel rows A1 own 2,026, B1 own 973, G1 own 27, loss 0 each; the owner's simulator folder unchanged (1,983 names) |
| Docs | - | 26 passed, 0 failed |
| Fuzz | - | 39 routes, all exit 0, fewest runs 926 (references); hwkey_cbor 852,313 runs and hwkey_ctaphid 831,453 runs, exit 0, no artifact |
| Baseline | 5,934 compared, **0 lost**, 0 newly ignored, 1 waived (rust:workspace:larsal-sshagent/own_agent::e24_s17_a_security_key_needs_a_reviewed_backend, E24-S3d's intended removal; its successor own_agent::e24_s17_an_sk_key_with_an_unsupported_flag_or_application_gets_mi06_38 ok), 65 new (the 64 e24_s3d names and the successor); waivers unused 0 | 607 compared, 0 lost, 0 newly ignored, 0 waived, 0 new |
| Crash reports | one new, on purpose (guard_child, larsal_platform-682b34b8a8b1d139-2026-12-07-022156.ips); own and not on purpose none | none new |
| Limit the run states | yanked status not proven for 22 crates (offline index), as at every base; advisories 1,395, newest 2026-10-30 | - |

A first part A (root /private/tmp/larsal-gc-e4cdc99-w37o) was stopped by the harness's 2-hour cap before writing a summary; it is not part of the run of record (the lead's note).

## The story's checks

| # | Check (plan/epics.md, E24-S3d) | Proof | Result |
|---|---|---|---|
| 1 | With a simulated authenticator (OD-01), each type signs in to a loopback `sshd` | Run of record: own_agent::e24_s3d_each_sk_type_signs_in_to_a_loopback_sshd_with_a_touch ok; larsal-ffi ssh::e24_s3d_an_sk_demo_key_signs_through_the_simulated_device ok in the sync and workspace lanes. Transcripts (read, not rerun): the builder's (r2/proof/r2/interop/own-agent-sk.log) and Checker 1's round 3 (r3/c1/interop-sk-sign-in.txt, the system's OpenSSH_10.5p1, `ssh -Q key` lists both sk types): sk-ssh-ed25519@openssh.com with application `ssh:`, Allow Once and a touch: ssh exit 0, sshd "Accepted publickey … ED25519-SK"; sk-ecdsa-sha2-nistp256@openssh.com with `ssh:larsal-demo`: exit 0, "Accepted publickey … ECDSA-SK"; Deny: exit 255, no Accepted line, nothing asked of the device. Each signature is also checked by an independent PROTOCOL.u2f verifier (e24_s3d_signature_verifies_as_protocol_u2f ok). The agent, sshd and ssh paths are unchanged since round 2's transcript (round 3 changed fido.rs pause() only) | Verified |
| 2a | A missing touch signs nothing | Run of record: e24_s3d_no_touch_in_time_fails_5_and_cancels, e24_s3d_no_touch_on_the_real_clock_tells_mi06_42 (both types: 5, CANCEL then 0x2D, MI06-42), e24_s3d_a_device_timing_out_its_own_touch_wait_tells_mi06_42 (0x2F after KEEPALIVE: 5, MI06-42, no CANCEL), hw e24_s3d_no_touch_ends_at_the_deadline_with_cancel, e24_s3d_u2f_sends_nothing_at_or_after_the_deadline, all ok. Verify's mutants K26, N2 and R1a red (below) | Verified |
| 2b | A wrong key handle signs nothing | e24_s3d_a_wrong_handle_fails_5 (0x2E at once, 5, MI06-43, no CANCEL), e24_s3d_a_signature_from_another_handle_is_refused, hw e24_s3d_another_handle_or_rp_id_is_refused, e24_s3d_a_reply_for_another_credential_is_refused, crypto e24_s3d_sk_signature_is_checked_then_built, all ok | Verified |
| 2c | A removed device signs nothing | e24_s3d_a_removed_device_fails_5 (5, MI06-41), hw e24_s3d_a_removed_device_is_missing, ok | Verified |
| 3 | A real key when the owner plugs one in | Not run: no agent opens a real device (ruling (5)). usb/fido.rs (the IOKit open without seizing, the input-report and removal callbacks, the bounded queue of 64, the run-loop read, SetReport) is reached by no test | **CARRIED OPEN** (T47, the owner's, OD-01) |
| 4 | Two Checkers (keys and secret handling) | Round 3: Checker 1 and Sensitive Checker 2 APPROVE_EXACT_CANDIDATE of 46df650b (fix.patch 5b62f5e4…), no blocking finding (results-r1207/c1.json, c2.json) | Verified |

INT-06's sk rows: E24-S17 for sk (own_agent::e24_s17_an_sk_key_with_an_unsupported_flag_or_application_gets_mi06_38 ok: flag 0x04 or an application not starting with `ssh:` gets MI06-38, nothing held, sign 5); AT-KEY-12 for sk (both types sign and verify independently; bad flags, a non-`ssh:` application and provider injection refused: e24_s3d_application_not_ssh_is_not_loaded, e24_s3d_no_library_or_path_is_read_from_the_key ok).

The lead's rulings, checked against the tests that ran and the builder's and Checkers' mutant tables:

| Ruling | Holds by | Result |
|---|---|---|
| (1) Larsal's own FIDO client, the only provider; FIDO interface only (F1D0/01), any vendor, no seizing; one device operation at a time; every wait bounded; the deadline is receipt plus QUESTION_TIME on Bus::now; CANCEL then at most 1,000 ms; write 1,150 ms; reply start 1,000 ms; larsal-sshagent does not depend on larsal-hwkey | hw e24_s3d_only_fido_interfaces_of_any_vendor_are_opened, e24_s3d_one_device_operation_at_a_time, e24_s3d_challenge_response_waits_for_the_sk_wait_to_end, e24_s3d_a_device_silent_after_cancel_is_left_after_1_s, e24_s3d_a_reply_must_start_within_1_s, e24_s3d_a_write_over_1150_ms_fails; own e24_s3d_no_library_or_path_is_read_from_the_key, e24_s3d_a_second_connection_waits_for_the_device_then_fails_5; the product graph above. Mutants M10, M11, M23, M27 to M31 (rounds 1 and 3), K21 | Verified; the input-report code in usb/ is T47 (carried) |
| (2) CTAP2 getAssertion (rpId, clientDataHash, allowList, up true always); CTAP1 fallback for sk-ecdsa; UV keys and non-`ssh:` applications not loaded; PROTOCOL.u2f signature; canonical CBOR subset with its fuzz target; at most 8 devices; the handle in SecretBytes | hw e24_s3d_get_assertion_request_is_exact_canonical_cbor, e24_s3d_u2f_authenticate_apdu_is_exact, e24_s3d_get_assertion_asks_presence_for_the_rp_id_and_client_data_hash, e24_s3d_a_key_asking_user_verification_sends_nothing, e24_s3d_two_devices_sign_once_on_the_second, e24_s3d_at_most_8_devices_are_asked, cbor and ctaphid tests; own e24_s3d_application_not_ssh_is_not_loaded, e24_s3d_signature_verifies_as_protocol_u2f, e24_s3d_two_devices_sign_exactly_once, e24_s3d_ctap1_device_signs_sk_ecdsa; fuzz hwkey_cbor and hwkey_ctaphid in part B. Mutants K01, K02, K05, K06, K11, M01, M04 to M06, M12 to M16, M21, M22 | Verified; two unwiped copies (R9) carried |
| (3) The simulated authenticator behind a dev-only feature; no test opens a device | fido_sim.rs, feature test-fido-sim (dev-dependencies only, product graph above); the builder's release-symbol check and mutant R01; hw e24_s3d_the_simulator_* tests; ffi e24_s3d_an_sk_demo_key_signs_through_the_simulated_device | Verified; the CTAP 2.0 order and full error set (R4) carried |
| (4) The loopback proof; cancel signals (byte, hang-up, lock, Revoke, entry change); the device queue; the touch notice and its words | own e24_s3d_a_byte_during_the_touch_wait_cancels_and_closes, e24_s3d_a_hang_up_during_the_touch_wait_cancels, e24_s3d_a_lock_during_the_touch_wait_cancels_within_1_s, e24_s3d_a_lock_before_the_deadline_is_cancelled_without_mi06_42, e24_s3d_revoke_during_the_touch_wait_cancels, e24_s3d_an_entry_change_during_the_touch_wait_cancels; hw e24_s3d_the_touch_notice_follows_the_request_sent; ffi e24_s3d_the_touch_notice_counts_every_waiting_request. Mutants M17 to M20, M32, R6a, R6b, K22, M34 | Verified; the Swift showing of the notice (R5 (b), W-23) carried |
| (5) No agent touches a real device | No test opens a device, sends a report or registers an input callback through IOKit; the guard profiles deny iokit*; Verify opened and listed no device | Verified |
| R1 (F1, high, blocking in round 1) | The deadline ends the wait as TimedOut with MI06-42; only a real cancel signal is Cancelled. e24_s3d_no_touch_on_the_real_clock_tells_mi06_42 and e24_s3d_a_lock_before_the_deadline_is_cancelled_without_mi06_42 ok; Verify's R1a red | Verified |
| R2, R3, R4, R6, R7, R8, R9, R11, R12 | Round 2's mutant table (25 of 25 killed) and the tests named there, all ok in part A; R12 by the waiver and the successor | Verified |
| R5, R10 | (a) the frames in design/option-a/proposals.html#e24-s3d and W-23 proposed; (b) and R10 are findings rows (F-1121, F-1120) | Carried |
| R3-1, R3-2, R3-3 | e24_s3d_a_device_timing_out_its_own_touch_wait_is_a_timeout and _tells_mi06_42, e24_s3d_u2f_sends_nothing_at_or_after_the_deadline, the event-ordered second-connection and device-turn tests, all ok; Verify's K26 and N2 red; round 3's table 8 of 8 killed | Verified |

## Verify's own runs

Private clone `file:///Users/josephilhan/Documents/Code/larsal`, candidate-m35 fetched, e4cdc99 checked out (HEAD unchanged at the end, no file changed). Private copy for mutants by `git archive e4cdc99` into the Verify root. Built under the guard profile compile.sb, tests under run-key.sb (root paths changed, plus the deny line for /Users/joseph), cargo offline, `--locked`, 3 jobs, nice 10, CARGO_HOME empty. Each heavy step started with neither BUSY-native nor HOLD-native-quiet present.

| Mutant | The one change (private copy of e4cdc99) | Test, run alone under run-key.sb | Result |
|---|---|---|---|
| BASE | none | hw fido_tests::e24_s3d_a_device_timing_out_its_own_touch_wait_is_a_timeout and fido_tests::e24_s3d_u2f_sends_nothing_at_or_after_the_deadline; own_agent e24_s3d_no_touch_on_the_real_clock_tells_mi06_42 | green, all three. The first own_agent BASE was red at tests/common/mod.rs:64: the test helper makes its folders under /tmp/e9s1-*, which run-key.sb does not allow; in the private copy only, the helper's folder moved under the Verify root's run/tmp (as Checker 1 did), then BASE was green and the helper was put back equal to git show. A fact of Verify's profile, not of the story: the run of record ran this test ok |
| K26 (R3-1) | crates/larsal-hwkey/src/fido.rs: `ACTION_TIMEOUT => return Err(SkError::TimedOut),` becomes `ACTION_TIMEOUT => return Err(SkError::Failed),` (0x2F taken as a failure) | hw fido_tests::e24_s3d_a_device_timing_out_its_own_touch_wait_is_a_timeout | **red** (panic at fido_tests.rs:919); put back, equal to git show |
| N2 (R3-2 undone) | fido.rs pause(): round 3's body (sleep at most POLL to the deadline, then read the deadline again) becomes round 2's (read the deadline, then sleep, no second read) | hw fido_tests::e24_s3d_u2f_sends_nothing_at_or_after_the_deadline | **red** (panic at fido_tests.rs:960); the runner stopped before putting it back, so Verify put fido.rs back by hand from `git show e4cdc99:` and checked it equal with cmp |
| R1a (R1 undone) | crates/larsal-sshagent/src/server.rs:1365: `\|\| (!shared.keyring.stands(ticket) && Instant::now() < ticket.deadline)` becomes `\|\| !shared.keyring.stands(ticket)` (round 1's mapping: a ticket past its deadline counts as a cancel, no MI06-42) | own_agent e24_s3d_no_touch_on_the_real_clock_tells_mi06_42 | **red** (panic at own_agent.rs:4651); put back, equal to git show |

Each mutant was built with `cargo test --offline --locked -j 3 --no-run` (one program: larsal-hwkey's lib tests or larsal-sshagent's own_agent) and run with a 120 s or 240 s alarm. From 03:14:13 to 03:18:13 on 2026-12-07, on AC: "Now drawing from 'AC Power'", InternalBattery-0 100%, charged, powermode 0; load averages 5.00 at the start, 3.89 at the end. The private clone's HEAD is e4cdc99 with no changed file at the end. Log: proof/mutants.txt in the Verify root.

## The open and carried rows

| Row | Severity | Judgement |
|---|---|---|
| T47, the owner's real-key check (usb/fido.rs) | Low (as F-318) | OPEN under OD-01, the owner's; never run in m35, never a pass. Findings row F-1118 |
| R5 (b): the sk touch notice's Swift showing | Medium | Real. M06-35 reaches only the unlock, save and new-vault lines; with the main window closed or no question showing, an SSH sign shows no touch notice. Findings row F-1121; the first story that edits SshKeyUse.swift or MainWindow.swift's overlay after the owner's OK of W-23, E24-S7 at the latest |
| PIN flow for sk keys | Info | Real, a fail-closed gap: a UV key (flag 0x04) is not loaded (MI06-38); no PIN entry, clientPIN or pinUvAuthParam. Findings row F-1119; a story the owner adds (no board story holds it) |
| R10: a stuck SetReport | Low | Real (code reading): IOHIDDeviceSetReport has no timeout of its own; the 1,150 ms bound is checked after it returns, so a device that never takes a report holds the request and the device turn past the deadline. Findings row F-1120; T47 |
| R4: the simulator's CTAP 2.0 order and partial error set | Low | Real. Findings row F-1122 (the builder's row 5, corrected in round 3); T47 |
| R9: two unwiped copies | Low | Real: cbor.rs Value::Bytes (the reply's credential id, authData, signature) and usb/fido.rs's report buffer and 64-slot queue. Findings row F-1123; T47, or the first story that changes cbor.rs or usb/fido.rs |
| N4 (Checker 1) | nit (Info in findings.md) | Real test gap: no test pins the U2F pause's sleep bound POLL.min(deadline - now) (fido.rs:483-484); mutant R3b stays green; a full 100 ms sleep would end the U2F wait up to 100 ms past a deadline off the poll grid (ruling (4): never later). Code right today. Findings row F-1124; the next story that edits crates/larsal-hwkey/src/fido.rs (else T47's round): adopt Checker 1's probe c1r3_u2f_timeout_ends_exactly_at_an_off_grid_deadline |
| N5 = C2-N5 | nit (Info) | Real (Checker 1's probe c1r3_u2f_cancel_signal_between_polls): pause() checks the cancel signal only before its sleep (fido.rs:479-489), so after a lock, hang-up, Revoke or entry change during a U2F poll one more authenticate carrying the key handle goes out, at most 100 ms later; CANCEL follows and nothing is signed. Findings row F-1125; same target: check the signal again after the sleep |
| C2-1 | Low | Real test gap: the cancel check in the wait for the device turn (lib.rs:367-369) is pinned by no builder test (mutant X9 green; Checker 2's probe red under X9b). Code right today. Findings row F-1126; same target: adopt c2_a_cancel_while_waiting_for_the_device_turn_sends_nothing |
| C2-2 | nit (Info) | Real test gap: the refusal of an INIT reply naming channel 0 or the broadcast channel (fido.rs:253) is pinned by no builder test (mutant X1 green). Findings row F-1127; same target: adopt Checker 2's probe |
| C2-3 | Low | Real as a design property (cited from IOKit's HID model, not tested): the FIDO interface is opened without seizing (ruling (1), INT-07.8), so its input reports, the INIT reply and the getAssertion reply (credential id and signature), also reach another process of this user that holds the same interface open. The request is not shared. Findings row F-1128 for the owner; T47 under OD-01 |
| C2-4 | nit | Real wording conflict: the builder's LD row says the handle "lives only in SecretBytes", while its findings row "Two copies of device bytes are not wiped" names two copies that are not. Closed by the LD row as adopted (LD-1169: "… lives only in SecretBytes, except the two copies of the findings row 'Two copies of device bytes are not wiped', and never reaches Swift, a log or an error"); findings row F-1129 (Info, closed by these words, LD-1180 (f)) |
| Card words (Verify) | Info | INT-06.33's last bullet says sk keys "are not loaded: MI06-38 until E24-S3d", which this landing makes untrue; the builder's proposed cards do not touch it. Closed by the card edit in the records commit |
| E24-S3b's e24_s09_another_process_writing_while_the_question_shows_ends_the_connection | - | Failed once in the builder's parallel candidate run under load (a 60 s wait for a flag); ok alone, ok in the builder's guarded run, ok in m35's part A, not seen by Verify. Not E24-S3d's code. No row (the lead's rule: a row only if seen again) |

None blocks this story. Nothing Critical or High is open.

## Limits of this signature

1. **Simulator only.** Every sk proof runs against the simulated authenticator; the IOKit input-report path is reached by no test. The real-key check is the owner's (T47, OD-01).
2. **The interop proof** is read from the builder's round 2 transcript and Checker 1's round 3 transcript and the run of record's ok, not rerun by Verify (no doubt raised: the agent, sshd and ssh paths are unchanged since round 2).
3. **No Swift change** in E24-S3d: the touch notice reaches the app only through larsal-ffi's count (`security_key_waits`); its showing for an SSH sign is the carried R5 (b).
4. **Mutants:** Verify reran three (K26, N2, R1a); the rest rest on the builder's tables (round 1's table, round 2's 25, round 3's 8) and Checker 1's K01 to K26 and Checker 2's X1 to X32, read, not rerun.
5. **Cited from memory** by the Checkers: the CTAP 2.1, U2F and PROTOCOL.u2f texts and IOKit's HID model (C2-3, R10).
6. **arm64 only**, offline; the run's own stated limits apply (yanked status, advisory date).

## Evidence

SHA-256 of what this page rests on. Paths under builds/ and levers/ are in the lead's checkpoint folder; test-names-04cc510.json is the baseline the run was given; proof/ is the Verify root.

| SHA-256 | File |
|---|---|
| `5b62f5e4b17d6cc9e050ef4b9044e60cd053bcfaf086a49b16ad325a00018a7c` | builds/e24s3d/r3/fix.patch |
| `99763cb64040d615916524686a2c0aea132cc0dc470c35bf1f2a030f3e9b3d5f` | builds/e24s3d/r3/round3.patch |
| `d2840e71f1ca78c4363982e839d5029390b00038ecd289a34299ff3c3e0216e0` | builds/e24s3d/r3/source-seal.json |
| `ea387496d2089d913f725e510f609e0e2f3bc7c02dbce7b1ac299a5d43ba3446` | builds/e24s3d/r3/results-r1207/built.json |
| `1a277a0a251d8ab44a16debfa3d329185cb2caf50dae6e1c28103fba505b48eb` | builds/e24s3d/r3/results-r1207/c1.json |
| `12f6675665fced34860fb1fb48955ef3e5c917c13f2524af6b9f0361a52dd273` | builds/e24s3d/r3/results-r1207/c2.json |
| `ca571183f4741f1378117100705267641f72378f332c461787970b99296606f4` | builds/e24s3d/r3/proposed-cards.md |
| `91bb33ba4d4319f534094b5b4ad9a71f31b08ba91fe44ec9b7658d9290e2987d` | builds/e24s3d/r3/proposed-LD.md |
| `2d28fa001239e8a1d665070a40606e40c89c2d5e5c031fade82d9cc0dfbbc467` | builds/e24s3d/r3/proposed-findings.md |
| `2484d9244289c44c9ac34bb34bd9bc24b1c31abedb037980bbe8ee5c46af6e59` | builds/e24s3d/r3/proof/r3/mutants-r3.md |
| `4048b1e0314a2aa6ab540161dac2dbdaadab0680d999f273a43bc26b22b7e9cf` | builds/e24s3d/r2/proof/r2/mutants-r2.md |
| `9b6bfcbf9a9d24beeac85d252a80e20b80faeba8b968bea7f6ba0077e7be7639` | builds/e24s3d/r2/proof/r2/interop/own-agent-sk.log |
| `60b77b16a9b650e6130f400338e1ec731189a371940eba535a193415ccb3ff53` | builds/e24s3d/r3/c1/interop-sk-sign-in.txt |
| `36d2ddb40ab2f7bdb19d76c03b96b91fd08b9856c9a7767d3f75f18ae9d0f2b1` | builds/e24s3d/r2-rulings.md |
| `ccc0d0a7fb12ed08d083b1170689fd0fc70d4eee8991e1d746feb51e00657846` | builds/e24s3d/r3-rulings.md |
| `5e40c7deb4cc12008df1c9e79d1b362207fe72a1e7913c52d6bb15b50d696afc` | levers/e24s3d.js |
| `acfc6f319c2074a5eb4dc3cfde21f83c41bb86320e523058eccce53f0df10cd0` | levers/m35_tables.py |
| `bcadfbdd2e49c2db7585557afeea0b6ccd7a01f440d12c2ccff067035d5ab2ee` | levers/m35_build.sh |
| `12ba3129a5fc834c9906439bb7ff4d115c48ef160ca8a25c007c025dc7676727` | builds/records-m35/build.txt |
| `6712bd7bf03aab764af9b2bf8bd408df7be26ee22caf05b9b74951f2829d8a26` | builds/records-m35/verify_tables.txt |
| `0b9b1cab6d21d845a03479d38196f913b5cccd25a8a2e2a5f2c5ec55ad51b870` | builds/records-m35/testscan.txt |
| `71234115ef31dc7b029aafc9ae256b33fb21ce841e66236f252813b1a4804dc2` | builds/records-m35/waivers-m35.json |
| `cdd211664a1242369fa36b7dec48e92446762b991782680bd5fc4edceff36c64` | builds/records-m35/lead-rows.md |
| `716ac5795e81dfb4f55d6fb62252c346a065b818065a3cf9077590a09fcd3d51` | builds/m35-verify/note.txt |
| `bb8556eb51fbc43b652a6a8fd60a4717b22e2c2d4e54e9c972376e1bf4bc3ad4` | test-names-04cc510.json |
| `54f6e6de22130612de22c92379cb1b35ce5d26ed1a858e43518dc641809fb715` | builds/m35-run/partA/summary.txt |
| `c44c8e7fe696c9a24797016626f22db519268cb3b7a02b968ca4163111067d07` | builds/m35-run/partA/summary.json |
| `ead8a2580674a633295f69e5135a07702a6bb75f59bcbf649ce03070b8f1f292` | builds/m35-run/partA/test-names.json |
| `807312307f14bde05f8aa42643c8c5e99605be568140c8add720102563c40983` | builds/m35-run/partA/run.json |
| `c6be004d67749be9f8f59eaa04b9b336b988885fb703151b892c787074881b50` | builds/m35-run/partB/summary.txt |
| `e23b04ae2e5107a7ef8da295c5be6054ae8c277b736d482e5405c2f725887d18` | builds/m35-run/partB/summary.json |
| `efc6b90fda5d8c9dd590bbee0556713c3d5b1743adb891f7f30dd397f31f72fd` | builds/m35-run/partB/test-names.json |
| `03aaa9d416e78820f5e122088e2d7aee9b0eb598493ec63ec3d283cc93709bde` | builds/m35-run/partB/run.json |
| `6f2f73fc8128a7e2d94b434932204a0d6d282970475272939ac9f43e74ba3da1` | proof/pickcheck.txt (the patch, the pick, the unions, the authors and the tables commit) |
| `ded4fbc06ea173cc295d71fb5b808a5efe37d64a53515a7c338fea46a61123ba` | proof/partA-e24s3d-names.txt (the 64 e24_s3d names and their results in part A) |
| `454895eb78778506819f5ea3c98b403502d0c0dcb3aa5304b5649018f23457cd` | proof/cargo-tree.txt (the product graph) |
| `41b4559b6aa2dc7f8ded051492dc900b872b349e4e931f1e0a5358f84e8058d8` | proof/mutants.txt (Verify's mutants) |

## Report end

- Story: E24-S3d. Verdict: signed with limits at e4cdc99.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E24-S3d-sk-keys.md`.
- Proof: this page; the run of record at /private/tmp/larsal-gc-e4cdc99-aDDN and /private/tmp/larsal-gc-e4cdc99-zxmC (Overall PASS each; Rust 5,845/0, Swift 562, APP-09 19, docs 26, fuzz 39, 0 lost, 1 waived; 2,395.7 s and 1,277.8 s); Verify's runs above.
- Open: T47 (OD-01, the owner's); R5 (b) (Medium, W-23, E24-S7 at the latest); the PIN flow; R10, R4, R9, C2-3 (T47); N4, N5, C2-1, C2-2 (the next story that edits larsal-hwkey's fido.rs).
- Next step: the lead puts this page at `security/parity/E24-S3d-sk-keys.md` and, in the same records commit, sets E24-S3d's status (and E24-S3's), applies the card edits, adds the LD and findings rows, and runs the name guard.
