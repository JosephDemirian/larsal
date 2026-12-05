# E24-S3b Approval for each new program: Verify sign-off

Story: E24-S3b (plan/epics.md; the E24-S3 split's words of builds/e24s3a/lead-rows.md, m27 lead row 5). Cards: INT-06.E24.09 to INT-06.E24.14, INT-06.E24.16 and INT-06.E24.19 with cases E24-S09 to E24-S14, E24-S16 and E24-S19 (spec/integrations/INT-06-ssh-agent.md); INT-06.33's sign and session-bind bullets; INT-06.34 (replaced); INT-06.38's "Program approvals"; KEY-P4; AT-KEY-09, AT-KEY-10, AT-KEY-11 and AT-KEY-17. Decisions: LD-386, LD-388; the lead's E24-S3b rulings (1) to (10) of round 1, (A) to (H) of round 2, R3-1 to R3-8 of round 3, and R1 to R9 of 2026-12-05 (builds/e24s3b/r3/LEAD-RULINGS.md). Checkers: C1 (keys) and Sensitive C2 (secret handling), three rounds; both signed APPROVE_EXACT_CANDIDATE on round 3's fix.patch.
Date: 2026-12-05.
Role: Verify. This pass proves what landed in candidate-m27, top `215245295609e223e232ef3e106bec4145c83019` on Main `2827e02e3e286c658427ef8856f4ebfc86cb2b17`, from a private clone. It covers the pick of the approved patch, the two merged files, the guarded tables commit, the lead's two-part guarded run of record (read, not rerun), the story's tests in that run, and the drawn frames' words. It also covers Verify's own runs on 2152452 under the repo's guard profiles: a control of every story program; 25 mutants in a private copy, each seen red and then put back; Checker 1's probe I-A once; the fork, SCM_RIGHTS and partial rows; and the per-message tests 10 times. It changed no project file and ran no xcodebuild, swift, swift-format or SwiftLint.

**Result: signed with limits.** The pick 325040e carries round 3's approved tree exactly. 27 of its 31 paths have the approved blob, and the 4 line unions carry exactly the patch's change lines on top of Main commits they name. The tables commit 2152452 changes only pins.json, programs.json and native-expected.txt, as its review says. The run of record reads **Overall PASS** in both parts (tool exit 4). Part A, static and rust, took 2,077.3 s; part B, native, docs and fuzz, took 1,190.1 s plus a 120.0 s hold wait outside the cap. Against 70d3957's names, 0 were lost and 0 newly ignored. The story's 58 new test functions (50 Rust, 8 Swift) are ok in every lane that runs them.

The board's checks:
- Checks 1 to 4 and 7 are verified, each with a mutant seen red on 2152452.
- Check 5 is verified for presence and words. Pixels were not measured, and the live prompt's Mac QA stays the owner's (W-08).
- Check 6 rests on part B's hidden-launch gate.

Nothing Critical or High is open. One Medium row is open and goes to E24-S3c: C2R3-F1, a look-alike that claims Apple's ssh-keygen identifier gets a question that reads the same; its grant stays apart. The G04 residual (1) is now measured and stays Low and accepted, with the shared-descriptor precondition as its only guard. Verify adds three rows: V-1 (Low), crates/larsal-ffi/API.md does not list E24-S3b's new exports; V-3 (Info), the retired question texts are still live in messages.rs; V-4 (Info), the guarded tool does not classify three quit-signal crash reports.

## The whole difference

| Item | Result |
|---|---|
| Base | Main `2827e02e3e286c658427ef8856f4ebfc86cb2b17` (m26 records). candidate-m27 adds three commits: 1bb4cf6 (E24-S3a), 325040e (E24-S3b), 2152452 (guarded tables); top tree `3768633a402dd64026be8c41727ba3679f247636` |
| Commits | `1bb4cf6f9ad0929b620edcc46543806f8fbe705c`, `325040ec197bb2ae38f2773a5a2b0795d4d5f77f`, `215245295609e223e232ef3e106bec4145c83019`. Each has author and committer Joseph Demirian <hello@JosephDemirian.com>, no trailer, and no "writer" in any message |
| The reviewed patch | Round 3 fix.patch, SHA-256 `a47d0a2c4dd05637b3fa4e6a26663c75f965ece494c9aee9e816d7cbdfe5c130` (`git diff --binary --abbrev=8 67189ac..e24s3b`). `git apply --cached` on a private index of `67189ac4e596e276cc5347d3dbf2f2b55f2f8335` writes tree `75a0017605396d1230ef7361fd1208d9734fe176`, the tree of the approved head 596458b. The bundle e24s3b-r3.bundle (`2d0c8263…`) verifies |
| The pick | 325040e (parent 1bb4cf6) changes exactly the approved diff's 31 paths, and 27 have the approved blob. The other 4 are line unions, because a Main commit changed them first: crates/larsal-crypto/Cargo.toml (7 story change lines; 4579551, db7fc19), crates/larsal-ffi/src/larsal_settings.rs (6; 76cf3d2), crates/larsal-platform/src/macos/mod.rs (5; 9800dfd), deny.toml (17; db7fc19). For each, the change lines from 67189ac to the approved tree equal those from 1bb4cf6 to 325040e. The base difference equals the named commits' lines, each named commit is on Main, and `git merge-file` of the three gives the pick with 0 conflicts (proof/pickcheck.json). 0 bad paths |
| The merged files | larsal_settings.rs: E24-S3b changes one test only (`s_ssh_01_ok_turns_apps_agent_on_and_off`: `set_ssh_options` loses its known_hosts argument), away from 76cf3d2's native messaging lines; no row's proof changes. session.rs: E24-S3b does not change it (E24-S3a's merge is its own Verify's row). mod.rs: E24-S3b widens the `code-sign` re-export to `Instance`, `PeerIdentity`, `Touch`, `Waiting`, `peer_hung_up`, `peer_identity`, `peer_meets`, `peer_waiting` and `touch`, next to 9800dfd's (F-439) lines |
| The tables commit | 2152452 changes only scripts/guarded/tables/pins.json, programs.json and native-expected.txt (`git diff --name-only 325040e 2152452`). pins.json: reviewed_commit 243684dc… becomes 325040e; reviews gain "m27"; 52 pins move, 0 stale; rows 60 to 62, with `workspace:larsal-sshagent/agent_wipe` and `random_down` each pinning crates/larsal-sshagent at `8bc563f2e80c` with checks `["target-tmp"]`; the agent row drops the check "class /tmp/e9s1-". programs.json: 156 to 158 rows; the agent row's classes become `[]`; the two new rows use harness-runtime-target-tmp.sb. native-expected: 501 18 to 507 18. needs.json and routes.json are unchanged |
| The dropped grant | No program in programs.json holds the class ssh_agent. The agent program's sources (agent.rs, and agent_wipe.rs and random_down.rs) name no /tmp/e9s1- path and no SSH_AUTH_SOCK; the agent program passed 7 of 7 in part A without it. The rows that still check "class /tmp/e9s1-" (sync and workspace larsal-ffi/ssh, workspace own_agent) are Main's, unchanged. No test needs a dropped grant |
| What the story touches | 31 paths: crates/larsal-sshagent (src 5, tests 4, Cargo.toml), larsal-platform (codesign.rs, mod.rs), larsal-ffi (ssh.rs, larsal_settings.rs, tests/ssh.rs), larsal-crypto (Cargo.toml, random.rs, ssh.rs, tests/rsa_wipe.rs), macos/Larsal (8), macos/LarsalTests (2), macos/LarsalCore (1) and deny.toml. No path under spec/, plan/ or scripts/ |

## The run of record: 2152452 in two parts

The lead ran both parts with one tool copy, the baseline test-names-70d3957.json (`7d353ec3…`) and the waivers waivers-m27.json (`0a499d2a…`). Verify read both parts and the lead's copies in builds/m27-run/ (equal by hash to the files in both run roots) and did not rerun them.

| Item | Part A (`--only static,rust`) | Part B (`--only native,docs,fuzz`) |
|---|---|---|
| Root | /private/tmp/larsal-gc-2152452-Hf6M | /private/tmp/larsal-gc-2152452-GQ87 |
| Overall | **PASS**, tool exit 4; `summary.txt` `68ba3dfe847fbd45…` | **PASS**, tool exit 4; `summary.txt` `7dbf8dfef71a77ad…` |
| Time | 2,077.3 s of the owner's 3,600 s cap (static 669.4 s, rust 1,370.0 s), hold wait 0 | 1,190.1 s of the cap (native 702.5 s, docs 194.4 s, fuzz 406.7 s); 120.0 s hold wait outside it |
| Commit, tool | 2152452 in run-start.json, summary.json and test-names.json; "tool against the commit: equal"; grants 62 rows read, 0 withheld | The same |
| Static | 18 of 18. Names PASS (12,805 files). Unsafe 660 in 21 crates. Advisories, bans, licenses and sources ok | Not requested |
| Rust | 5,532 passed, 0 failed, 152 ignored, 188 of 188 programs | Not requested |
| Swift, APP-09 | Not requested | Swift 507 tests in 75 suites passed; bundle 507/0/0; database 507 cases, 666 runs, 507 ok. APP-09 18 of 18 |
| Hidden launch | Not requested | Attempts A1, B1 and G1 exit 0; kernel rows read by both streams with loss 0; the owner's simulator folder unchanged (1,983 names) |
| Docs, fuzz | Not requested | Docs 23 passed. Fuzz 37 routes, all exit zero, fewest runs 814 |
| Baseline | 5,635 compared, **0 lost**, 0 newly ignored, 61 waived, 110 new | 542 compared, **0 lost**, 0 newly ignored, 3 waived, 9 new |
| Waivers | Each part's unused waivers are the other part's waived names. Of the 64 waivers, 57 are E24-S3a's, each named right. 7 are E24-S3b's: the Rust tests int06_34_known_hosts_names_the_first_plain_host, t57_ld203_2_other_data_on_a_bound_session_names_no_host, t57_session_binding_names_the_host and t58_one_question_at_a_time_and_no_answer_is_deny, whose reasons wrongly name E24-S3a (E24-S3a's Verify row V-1, closed by the records commit); mi06_29_to_37_question_texts; and SshKeyUseTests frame() and firstSecond(), replaced by frames() and the keyboard tests (proof/waiverstory.txt) | (the same file) |
| Crash reports | 7 new. The 4 larsal_platform reports are on purpose. The 3 `larsal-2026-12-05-0230{39,43,44}.ips` are SIGQUIT EXC_CRASH reports of a `larsal` binary under /private/tmp with its parent gone, most likely fil02's quit-signal tests; the tool reads them as another process's, because its on-purpose list knows only prompt_child and guard_child (V-4). Own and not on purpose: none | None |

**The story's tests in the run** (proof/storytests.txt). 58 test functions are new between 67189ac and 596458b: 50 Rust and 8 Swift. Each is ok in every lane that runs it, and none failed:
- larsal-sshagent unit: 51 ok.
- own_agent: 53 ok, 1 ignored (the child role).
- larsal-ffi/ssh: 48 ok in sync and workspace together, and 2 ignored children.
- agent: 7 ok. agent_wipe: 1 ok. random_down: 1 ok.
- Part B: SshKeyUseTests' 10 tests ok (answers, buttons, frames, guardRules, heldKey, heldReturnFlood, keysGoToTheQuestion, pressBeforeAndAfterTheGuard, returnNeverApproves, spaceOnTheFocusedAllow).

No story test runs in a release lane.

## The story's checks

| # | Check (plan/epics.md, E24-S3b) | Proof | Result |
|---|---|---|---|
| 1 | A program asking for the first time gets Larsal's question, and Deny signs nothing | `e24_s11_first_use_asks_deny_signs_nothing_and_retry_asks_again` ok in part A and in Verify's control. Mutant MV1 brings back E24-S3a's interim rule (an ordinary key signs on first use without a question) and turns the test red: "Allow Once of a git signature is one request too", 4 questions where 6 are expected. M10 (Allow Once kept as a grant) turns it red too | Verified |
| 2 | An approved program is not asked again until the rule E24-S1 sets | Allow Until Lock (INT-06.E24.10): `e24_s10_until_lock_signs_again_without_a_question_and_lock_ends_it` ok. M07 (a grant survives lock) is red there. M05 (a grant survives a key edit) and M06 (survives Revoke) are red in `e24_s16_a_changed_entry_drops_the_revision_and_its_grants` and `e24_s16_revoke_change_and_end_events_void_waiting_completions`. MC18 is red in Revoke All's test. Purposes: M08, M09 and M14 are red in the two e24_s12 tests | Verified |
| 3 | A restarted, replaced or look-alike program is asked again | own_agent `e24_s09_s10_two_programs_with_one_name_and_a_restart_are_asked_apart`, `e24_s09_an_exec_ends_the_grant_and_the_new_image_is_asked_again`, `e24_s09_a_binary_replaced_on_disk_ends_the_grant` and `e24_s09_a_replaced_binary_on_a_new_connection_signs_nothing` are ok in the run, in the control and in 10 repeat runs. MC02 (no dynamic validity check) is red: "the replaced code signs nothing", 14 where 5 is expected. MX1 (process id version not compared) is red in two unit tests. The grant binds effective user, process id, process id version and code directory hash, so a look-alike never uses another program's grant. C2R3-F1 stays open: a look-alike's question reads like the real program's | Verified (C2R3-F1 open, Medium, E24-S3c) |
| 4 | A locked vault signs nothing | `t59_lock_closes_the_open_question` (5 within 1 s, the dialog told to close, nothing listed) and the e24_s10 lock half are ok; M07 is red. E24-S3a's lock order (LD-387) is its own Verify's row | Verified |
| 5 | Mac QA matches the frames | Part B's `SshKeyUseTests/frames()` drew the story's frames offscreen in light and dark: 12 PNGs, each with its accessibility dump, in the run root's s/target/larsal-shots. Verify compared each dump with the frame's words in design/option-a/proposals.html (lines 1019 to 1028 at 2152452; proof/frames-words.txt). ssh-approval draws 11 of 11 strings, ssh-once 8 of 8, ssh-forwarded 8 of 8, ssh-revocation 8 of 8 and ssh-unknown 4 of 4, in each theme. The only added strings are the W-21 rows E24-S3b-1 to -5: the "Verified code: …" line on three frames, the full fingerprint on the revocation row, and the unknown-purpose sheet. Verify opened light ssh-approval and dark ssh-revocation: heading, panel, fingerprint, notes and buttons stand as drawn, with Deny focused. Pixels were not measured (no reference image of the E24 frames). The live prompt's Mac QA is the owner's (W-08). M12's Space half is OPEN | Verified for presence and words; live QA and pixels open |
| 6 | Tests launch hidden (rule 10) | Part B's native lane: A1, B1 and G1 exit 0 with no gate failure, and the owner's simulator folder is unchanged. Verify's own tests ran as sandboxed command line programs; none opened a window, took focus or used the pasteboard | Verified from the run |
| 7 | Two Checkers (keys and secret handling) | C1 and Sensitive C2 signed APPROVE_EXACT_CANDIDATE on 596458b (fix.patch `a47d0a2c…`, tree 75a00176); the pick carries that tree. The lead's R1 to R9 rule every note (below) | Verified |

**The program read for each message** (INT-06.E24.09, rulings R3-2 and R3-3). Verify's mutants on 2152452, each red in the named test and then put back:
- MN1 (the first byte's token not read) is red in `e24_s09_a_message_another_process_began_is_refused`: 14 where 5 is expected.
- MF1undo (the per-request read replaced by the accept copy) and MRrel (no read right before release) are red in `e24_s09_another_process_at_each_point_signs_nothing`, at "Peek at Read" and "Peek at Sign".
- MRsign (no read after the answer) is red in `e24_s09_the_sign_time_read_sees_what_the_release_read_cannot`.
- MN2q (a waiting byte not checked in the question loop and queue) is red in `e24_s09_a_request_sent_before_the_reply_ends_the_connection`, case (b).
- MN2all (no waiting-byte check anywhere) is red in own_agent's `e24_s09_another_process_writing_while_the_question_shows_ends_the_connection` ("spawn 0").
- MC03 (no peer recheck at release) is red in `e24_s09_e24_s14_a_change_after_the_answer_signs_nothing_and_ends_the_grant`.
- MF1-read is red in U2, in U1 ("Peek at Read") and in own_agent's `e24_s09_a_connection_lent_to_another_program_is_refused` ("AllowUntilLock: only A was asked"). This confirms N3's full words for proposed-LD.md row 36 (ruling R7).

Checker 1's rows, run once by Verify with probe-commits.patch (`dee34b8a…`) in the private copy:
- partial: "A reply 14", "C reply 5", "A done", 1 question.
- The fork through the system's Python: A 14, B 5, A 14, 2 questions.
- SCM_RIGHTS: A 14, C 5, A 14, 2 questions.

Each is as expected ([14, 5, 14] with 2 questions).

**The consent token** (INT-06.E24.14). M11v is round 1's M11 adapted to 2152452: the Sign compare and the release compare are both dropped. It is red in `e24_s14_each_part_substituted_at_each_barrier_signs_nothing` ("digest at Sign"). C2R3-F4 is true as the lead's R5 says. `view` (server.rs :766-774) rebuilds digest, length, connection and peer and copies the rest from the approved consent, so the compares at Sign (about :1047) and at release (:742) can fail only on those four fields. Revision, session, deadline and epoch are checked by `current` and `stands` (keyring.rs:197-206). At Approval `now = approved.clone()`, so only the test hook changes it.

**The queue and the deadline** (INT-06.E24.19). MC06 (no global bound) is red in `e24_s19_the_queue_is_bounded_per_program_and_in_all`. M13 (queuing extends the deadline) is red in `e24_s19_queuing_never_extends_the_deadline`.

**The fresh check** (INT-06.E24.11). MP1 (an allow skips the vault password check) is red in larsal-ffi's `e24_s11_an_allow_needs_the_vault_password_checked_in_rust`. The two guards of C2R3-F3 are right in the code: ssh.rs:490 finds the vault by its session id, and :646 takes a typed password only for its own question. No test fails if either is undone (Checker 2's MP2 and MP6 survive), so the row is open (R4).

**The RSA rows of ruling (10)**. MW2 (each RSA signature keeps a copy of the key) is red in agent_wipe: "kr d/p/q" counts. MW5 (blinding from a fixed counter) is red in random_down: None where Some(RandomSource) is expected.

**G04's residual (1), measured once** (R1). Checker 1's probe I-A ran at 2152452, 04:08:30 to 04:10:15, on AC power, 100% charged, powermode 0, load 8.0 to 10.1:
- A borrower in a blocking select(2) with two reads (RC1's form) got its request signed on the lender's Allow Until Lock grant in 16 of 200 tries; 183 were refused, and in 1 the borrower saw no reply in time.
- A borrower spinning on select(2) won in 119 of 200.
- Spinning with one read, 100 tries: 40 signed, 42 refused, 14 refused in A's one read, 4 partial.

There were 200 questions in each of the first two modes. Checker 1's counts were 39, 79 and 56 (blocking) and 159, 107 and 135 (spinning). The counts depend on load and have no expected value. They join the accepted limit row (findings row 7).

## Verify's own runs

Private clone of the project at 2152452 (source/), and a private copy (mut/) at 2152452 for mutants and probes. Every build ran under compile.sb and every test under run-key.sb, both from the e16s7b-build profiles with the root paths changed (`compile.sb` `a441d7fd…`, `run-key.sb` `144792b5…`). Two deviations:
- run-key.sb has one added line, a write to the root's target/tmp, where the agent_wipe, random_down and other target-tmp programs write.
- Checker 1's runner suite.py adds two things for each test process, by its pid only: the /private/tmp folder classes the harness gives the SSH tests (e9s1-, e9s2u-, larsal-session-), and the tool's sshd line (process-exec without sandbox of /usr/sbin/sshd) for own_agent.

Cargo ran offline and `--locked`, with 3 jobs and a CARGO_HOME that started empty. Before each heavy step the marks script found neither BUSY-native nor HOLD-native-quiet, so no wait was needed. Power: AC with powermode 0, 100% charged, for every run (log/*.state).

| Run | Result |
|---|---|
| Control M00 (04:02:09 to 04:04:14, load 8.0) | All pass, the same as the run of record: larsal-sshagent unit 51 ok; larsal-ffi/ssh 24 ok, 1 ignored; platform e24_ 3 ok; own_agent 53 ok, 1 ignored (the sshd sign-ins included); agent_wipe 1; random_down 1 |
| Mutants (04:04:30 to 04:07:25, and MF1-read at 04:19:12) | 25 of 25 red, each in its named test, each copy put back and checked clean at 2152452. The Checker 1 round 3 set: MN1, MF1undo, MF1-read, MRsign, MRrel, MN2q, MN2all, MC03, MC02, MX1, MC06, MC18. Round 1's: M05 to M10, M13, M14. Checker 2's: MP1, MW2, MW5. Verify's: M11v and MV1. Diffs in mutants/, results in log/mut-*.json and log/mut-table.txt |
| Probe I-A and the fork, SCM_RIGHTS and partial rows (04:08:30 to 04:10:19) | Above. probe-commits.patch applied in mut/ and removed after (`git checkout -- .`; the probe's untracked helper deleted) |
| Ten repeat runs (04:10:46 to 04:19:00, load 11.7 falling to 4.8) | The unit `e24_s09_` filter (9 tests) and own_agent's `e24_s09_` filter (10 tests) each ran 10 times on a fresh build at 2152452: 19 tests, each ok 10 of 10 |
| Leftovers | No process of Verify's is left. mut/ equals 2152452 (`git status --porcelain` empty) |

## The open and carried rows

| Row | Severity | Judgement |
|---|---|---|
| C1R3-F1 and C2R3-C1, G04's residual (1) (R1) | Low (Checker 1 said Medium) | Agreed with the lead. INT-06.E24.09 names G04 OPEN. The precondition is that the approved program's own descriptor is in another process, and OpenSSH's clients set close-on-exec on the agent socket. The row now says plainly that the precondition is the only guard, and it takes the measured counts, Verify's included. Not blocking |
| C2R3-F1, a look-alike program reads as Apple's ssh-keygen (R2) | Medium | Real. The grant binds code directory hash, identifier and team, so the look-alike gets its own question and never reuses ssh-keygen's grant. But the question's code line differs only in hex digits, and "verified" is shown for ad hoc code. To E24-S3c (signer class from a code requirement check). Not blocking for E24-S3b: nothing signs without a question the user answered |
| C2R3-F2, no test for the epoch rule (R3) | Low | Real test gap. The code is right (keyring.rs:203 `&& self.epoch == t.epoch`); Checker 2's MG2 survives. To E24-S3c |
| C2R3-F3, no failing test for two fresh-password guards (R4) | Low | Real test gap (ssh.rs:490, :646; MP2 and MP6 survive). To E24-S3c |
| C2R3-F4, the release compare covers four fields (R5) | Info | True, read above. The consent LD row takes R5's words; the doc comment at server.rs:742 is corrected in E24-S3c. No findings row |
| C1R3-N1 and C2R3-C2, Touch and touch are pub in product builds (R6) | Info | Real: codesign.rs:291-346, re-exported at macos/mod.rs:25-29 under the `code-sign` feature, documented as test-only. To E24-S3c |
| C1R3-N2 to N5 (R7, R8) | none | N2 goes with E24-S3c's next server.rs edit. Verify's MF1-read run shows that N3's full words are true. N4 and N5 need nothing |
| C1R3-P1, Checker 1's `ssh-add -L` outside env -i (R9) | Info, closed | Recorded as ruled: the shell had no SSH_AUTH_SOCK and reached no agent |
| E24-S3a Verify's V-2: the revision check waits for the session state | Info | Judged here. INT-06.E24.08's 2 s bound is the framing I/O, and a reply's write; a list or sign that waits on the session lock while a save or unlock holds it is late, not wrong. `revision_check` (ssh.rs:523) takes `ssh.state()` briefly, then the session lock through `with_open`, and the keyring's lock is not held, so there is no deadlock and nothing stale is signed. Open, to E24-S3c, with a test that a list replies within 2 s while the session state is held |
| The `ssh -A` two-hop (findings row) | Low (proof gap) | Carried as written: real bindings of each host key type are proven (t57_e24_s13 and e24_s13_c1_07); the forwarded login waits for a throwaway-home test account |
| M12's Space half and the live prompt (findings rows) | Low (proof gap) | Carried: no Swift mutant by Verify; Mac QA W-08 is the owner's |
| V-1: API.md lists none of E24-S3b's exports | Low | Real. crates/larsal-ffi/API.md:3 says a new export is added there in the same change, and src/lib.rs:2 says every export is listed in API.md. 325040e adds `ssh_password_typed`, `ssh_notice`, `close_ssh_notice`, `ssh_grants`, `revoke_ssh_grant`, `revoke_all_ssh_grants`, `ssh_event`, `SshQuestionKind`, `SshChoice`, `SshGrant`, `SshEvent` and new SshQuestion fields, and changes `answer_ssh_question` to `(id, choice, password)` (ssh.rs:638). API.md was last changed by 1bb4cf6, and :152 still reads `answer_ssh_question(id, allow)`, with :151 citing INT-06.34. To E24-S3c. Not blocking: the Swift side compiles against the generated bindings, and part B passed |
| V-3: the retired question texts are still live | Info | messages.rs keeps MI06-29, -30, -31 and -37 in MESSAGES, not in RETIRED (:74, :92, :106), and API.md:393 names them, while the question's words now come from server.rs `Question`. The card edits mark the rows retired; the code follows in E24-S3c |
| V-4: three quit-signal crash reports not classified | Info | Part A's three `larsal` SIGQUIT reports have a parent that is gone. The tool counts them as another process's, which is right for the gate but says nothing about them. To the guarded tool's next change: name fil02's quit-signal children on the on-purpose list |
| The builder's other rows | Low and Info | C2-F4 and C2-F5 of E24-S3a round 2 (Info), the password-less vault (Low), the release window (Low), "lost writable access" (Info), the lint-cache and link rows (process), and the keygen, slow-test, read-timeout, performance and clipboard rows: carried as written. C1R2-01 and the landing-tables row: closed by 2152452 |

Nothing Critical or High is open. None of these rows blocks the story.

## Limits of this signature

1. **The run of record is read, not rerun.** Verify's own runs cover the story's Rust programs on 2152452 (control, 25 mutants, probes, 10 repeats). The release lanes run no story test.
2. **No Swift run or Swift mutant by Verify** (never xcodebuild or swift). The Swift checks and rule 10's hidden launch rest on part B's native lane. M12's Space half is OPEN, and the live prompt's Mac QA is the owner's (W-08).
3. **Frame parity is proven for presence and words only.** No reference image of the E24 proposal frames exists. The W-21 rows E24-S3b-1 to -5 go to the owner's one-pass review (LD-268).
4. **The `ssh -A` two-hop login is OPEN** (INT-06.E24.13's proof note).
5. **G04's residual (1) is measured, not closed.** The counts depend on load (Verify's 16 of 200 blocking against Checker 1's 39 to 79). The shared-descriptor precondition is the only guard.
6. **C2R3-F1 (Medium) is open** until E24-S3c shows the signer class.
7. **Profile deviations.** Verify's runs add a target/tmp write line and, for each test process, the harness folder classes and the tool's sshd line. The run of record used the reviewed tables unchanged.
8. **Kernel claims** rest on xnu 12377.121.6 source, as the Checkers read it; this Mac runs a later build. Verify's probe counts are measurements on this Mac.
9. **The card anchors for E24-S3b's 1.2, 1.3 and 1.5** are E24-S3a's proposed words, so E24-S3a's edits must be applied first in the same records commit.
10. **arm64 only**, offline. The run's own stated limits apply (yanked status not proven for 22 crates, offline index).

## Evidence

| What | SHA-256 |
|---|---|
| Round 3 fix.patch, e24s3b-r3.bundle, source-seal.json, NOTES.txt | `a47d0a2c4dd05637b3fa4e6a26663c75f965ece494c9aee9e816d7cbdfe5c130`, `2d0c8263a828514299efcb1782a524a49d931a0c3ae7c4ab62077f8afc1d3f97`, `12dd80ff90ce2aff744c23b5445384424ff5315065b9ebfaa7c0cb1ffb1b236f`, `f37963f89f16915cf39523c379f1f286cf0949926be4a207ac020fc9bbecb9f0` |
| Round 3 CANDIDATE-NOTES.md, proposed-cards.md, proposed-LD.md, proposed-findings.md, LEAD-RULINGS.md | `8134322f1ef80ecd52be170601f302a3d5e021a7256d706d6d11a0f996b49015`, `5653da0845ffd287f2ebceda5a810d257076d60543074ce1be4cf0870d209832`, `4ca163c5ace917de504d6d5c82d1d868794883865d452df3490c82b2787eedd5`, `a181acfaf964341961d15ecd8c429662c7f751be266dafe1b4c91eb2220a505c`, `548871de48b9f6d3eac7c80861ea9d1556fa250762567e4724ac276726e870f8` |
| Round 3 c1-report.md (= c1-r3-report.md), c2-report.md, c1.json, c2.json | `1a59cad4027bd0677056c3ca5ff145a9e27c3950696f64618d27e90b9d61f1e8`, `cbf77b74b1a52bfbaa16bf0f115e3c09cd6f8045b1845fd8321c09923edc5072`, `c00bfc7874969c77d4d20054ab0c6fc7c07877acb1358169a5b222a315f98ccf`, `636fffa08592df12d1d9b6e38f813206a916683eaab464cfafc8fe400c3d926c` |
| Part A summary.txt, summary.json, test-names.json, run.json | `68ba3dfe847fbd45ac87dfbe7e6c4dcc9ba8a8b27eb6e800afb3909d899936f7`, `865124f0830984f8991658db8d3a2db81bbfa912c98c9cd3526c5e9ccf1b06c6`, `fbdc33cab79d630998e939242c488bade9f5704ab49187032462e51bb9ff36ca`, `dce34f7d8b46ce27d428af764e5bae160dad2d378d41924e7d03ae067e7324ea` |
| Part B summary.txt, summary.json, test-names.json, run.json | `7dbf8dfef71a77ad270a555469f09776af37f9541f8629bdb94eb3eba06a2d75`, `426ef73ed4e8d0aa6c667882c1c64cee30f9bc1fc0f147bae94fd58d280c656c`, `21693689211183cfe493ffe740c64f7afc052ed90a8a9f964a37f6f7594240f5`, `8d3ca04652c086612a1e206502d549cd5c564ede691ea6be86a55d3cf3d0cb0a` |
| Baseline 70d3957 test-names, waivers-m27.json, records-m27 lead-rows.md, stacked.txt, verify_tables.txt | `7d353ec3cc8d8a845c0baf5e17946d8954c8331c8c206c857d0a571019d0a261`, `0a499d2aa4914ef8a73e8f06dc7af759f26f3c07863a0759482469a094b05dc5`, `8ed3500bc68e0730e54d871a44185658d530e495c4464b9ccdec532da29b8e9d`, `a86d8f04ef671b888817e0d0c86a142e0a2405fbd2ae0dec3f98883facfaf947`, `7bb8411b9e37eb9d303120c0dd7bd8eff1892c4853cab2f36ca14c154cafb5a6` |
| Verify's profiles compile.sb, run-key.sb | `a441d7fd931cb07350c66cbdea76822bdf6984e6c9e99c50ed30f83202e83f3f`, `144792b53ca37910303e893bfa4882a2e648ade64e1d2d897b41f3e5c7340d4b` |
| Verify's proof, logs and scripts | listed with their hashes in FINAL-SEAL.json |
| Verify's seal | `/private/tmp/larsal-m27v-e24s3b-Eeau5zGb/FINAL-SEAL.json`; copy in builds/e24s3b-verify/ |

## Report end

- Story: E24-S3b. Verdict: signed with limits at 2152452 (candidate-m27).
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E24-S3b-approval-for-each-program.md`. The board line, card edits, LD rows and findings rows are in E24-S3b-proposed-rows.md.
- Open: C2R3-F1 (Medium, E24-S3c); C2R3-F2, C2R3-F3 and V-1 (Low, E24-S3c); the G04 residual (Low, accepted); the `ssh -A` two-hop and M12's Space half (Low, proof gaps); C1R3-N1, V-2 of E24-S3a, V-3 and V-4 (Info). Nothing Critical or High is open.
- Next step: the lead's m27 records commit (E24-S3a's rows first, then these, both stories Done), then E24-S3c with ruling (8) and V-1, V-3.
