# E7-S7j Firefox: Verify sign-off

Story: E7-S7j (plan/epics.md, its card and Checks line), built in parts (LD-1520: the Firefox build; then the merge with the fill, the toolbar and the save prompt). Cards: INT-11 (INT-11.2, INT-11.3, INT-11.7 and T13, INT-11.23, INT-11.43) and INT-01.8 to INT-01.10. Rulings: the brief's (1) to (8) (builds/e7s7j/brief.md), round 2's R2-1 to R2-9 (builds/e7s7j/r2-rulings.md), the landing rulings L1 to L5 (builds/e7s7j/r2-landing-rulings.md) and the lead's m47 rows, the E7-S7j block (a) to (f) (builds/records-m47/lead-rows.md). Paths that start with builds/ are in larsal-checkpoints/resume-2026-11-06/.

## Part 1 (m47): the Firefox build, Larsal's host file for Firefox, the popup's MI11-62 check and the driver's Firefox mode

Date: 2026-12-19.
Role: Verify (Sensitive). Verify proved, in a private clone, that the E7-S7j pick on candidate-m47 is the round 2 patch both Checkers approved, joined with E7-S7g's landed lines by the approved change lines alone, and that the tables commit moves only what the picks need. It read the lead's three-part run of record of the candidate's top and the lead's browser run at that top, answered Checker 2's six questions on the picked tree, ran the jsc harness, built the Firefox package twice, and ran 13 mutants of its own in a private copy. It judged every Checker finding and carried row, and wrote the card, LD and findings rows (E7-S7j-proposed-rows.md).

**Result: SIGNED WITH LIMITS.** The pick 0e9c00f0 is exactly round 2's patch (fix.patch SHA-256 a744af36…, which on 53ecd03e gives the approved tree d62d8bf5). Its six paths that only it changed carry the approved blobs. Its nine paths shared with E7-S7g's landed lines carry exactly the approved change lines, each as often and in the same order. The three-part run of record of a112835 reads Overall PASS in each part, tied by SHA-256, with one tool, 0 names lost and 0 newly ignored. No guarded step runs the extension's suites. The lead's browser run at a112835 passed them headless with the pinned browsers, the Firefox suites among them: test_firefox 11, test_extension 44, and test_popup 61 with its named skip. Its clone holds the story's 84 files byte for byte as Verify's. The Firefox package builds twice byte for byte and holds only its sources as written, plus the manifest.json and words.txt that build.py writes. Each of Verify's 13 mutants (2 Rust, 11 script) went red in its named test.

The limits:

- Verify ran no Firefox, because its brief allows headless Chromium only. The Firefox suites and the Builder's Firefox-only mutants stand on the lead's browser run and the Builder's logs.
- Two test gaps of the driver (C2-1, C2-2) and four Info rows go to part 2.

Nothing Critical or High is open.

### The whole difference

| Item | Result |
|---|---|
| Base | Main dbedd1e50ca3f3597c7795a3e2597735ea0bd5fc (after m46's records). Round 2 was reviewed on m45's top 53ecd03e1ae016146f2636a15d65021e33437b49, below E7-S7g's landing b652d84902e96d2875b6ce000a283106b9d7ff70 |
| Commits | candidate-m47 on Main, each commit's parent the one before: the E17-S4 pick 5d35bb8243e3822721c9b3582a1eb616cb9ef8d4 and its fix dac2422a05af035e7cfae567d13d21f99d1a898d (fx-e17s4-devices); the E23-S6 pick 838ca02d4207373b6215cb61b9bea4173d480565 and the lead's le23s6t 5cf076d3249bd5e1f9539faf7f752fc6b39d202f; the E7-S7j pick 0e9c00f06a782eea710a0910d8dac0a02a09bfa4; the E18-S3 pick ba848bf34ae502a376d40c8a94ce6ea919066c44 and its fix 9b1b4656d0fcd7b600d724cf6c952479250425f2 (fx-e18s3-kitdue); the E4-S14b pick e69b97698ab88164f0810e457f65707e173c5339 and the lead's le4s14bt dd0507058f7441da1779f0d488bc045589a6f4c7; the tables a112835defa7082e360aa365ab3dd9f30fdeb39b. Author and committer of all ten: Joseph Demirian <hello@JosephDemirian.com>; each message one line, with no trailer |
| The reviewed patch | Round 2 fix.patch, SHA-256 `a744af36b3750309eb5d0d76a002bbfe5b1f89803e9d17275c3d59866dfdc1ee` (head 1500f826557c6a0902163722aac003d4c8831556 on 53ecd03e, 15 paths). Checker 1 and Sensitive Checker 2 both return APPROVE_EXACT_CANDIDATE for that head and its tree (results-r1218/c1.json, c2.json). Their seals (SHA-256 1169f590… and a6aefd42…) name it, and each checkpoint copy equals its original in the Checker's own root byte for byte. The builder's seal is 7cd249cb… |
| The patch on its base | `git apply` of fix.patch on 53ecd03e in a private worktree gives tree `d62d8bf52a1ec9ebf86ae4eb70dd5deba7c4750f`, the approved tree. Its 15 paths are the patch headers' |
| The pick is the patch | 0e9c00f0 (parent 5cf076d3) changes exactly the 15 approved paths. Six that no commit since 53ecd03e touched carry the approved blob: extension/target.js, extension/test/driver.py, test_channel_vectors.py, test_driver.py, test_firefox.py and scripts/check-names.sh. Nine that E7-S7g's b652d849 also changed carry exactly the approved change lines, each as often and in order: examples/test_larsal.rs +9, _locales/en/messages.json +4, background.js +2, build.py +8, popup/popup.html +1, popup/popup.js +14, test/pure_test.js +7, test/test_extension.py +12 −6, test/test_popup.py +38 −28 (the list in the lead's build.txt). No other m47 commit touches any of the 15 paths |
| Merged places, read | messages.json: E7-S7g's MI11_63 (line 122), then MI11_62 (123), each whole (the lead's insert). popup.js: hosts() (566 to 576) after E7-S7g's lines; the popup now writes 40 `textContent`s, the count test_extension asserts after the pick (39 before). popup.html: the `hosts` line (81) inside the matches view. background.js: the DataError line (191, 192) right after the OperationError retry. test_popup.py: ENGINE_WORDS, ENGINE_FRAME and the driver methods. E7-S7g added no protocol call there (its call counts at dbedd1e5 equal 53ecd03e's), and the three left at the top (Page.enable, Input.insertText, Input.dispatchKeyEvent) are the base's. The merge adds one meaning: the Firefox package now holds E7-S7g's content scripts and frames, which no Firefox suite runs yet (V-3) |
| Tables | a112835 changes only scripts/guarded/tables/. pins.json has 69 rows, none added or removed. reviewed_commit moves f9d2ee93 to dd050705, and review m47 is added. 85 pins moved, each to its path's hash at dd050705 and at the top, and each path changed by an m47 commit. E7-S7j's pick moved one: crates/larsal-browser in the workspace:larsal-browser/int01_setup row. No row field (grant) changed. routes.json: one hash moved, scripts/check-names.sh 364b0f7a… to d91fb6f6… (E7-S7j's R2-9; the file's SHA-256 at the top). One route was added, proto_share in fuzz_routes and fuzz_bins (E18-S3; its hash equals fuzz/fuzz_targets/proto_share.rs at the top). native-expected.txt moves 669 19 to 707 19 (E17-S4 +33, E23-S6 +5; E7-S7j adds no Swift test). programs.json and needs.json are unchanged |

### The run of record: a112835, three parts

| Item | Part 1 `static` | Part 2 `rust` | Part 3 `native, docs, fuzz` |
|---|---|---|---|
| Root | /private/tmp/larsal-gc-a112835-n2kH | /private/tmp/larsal-gc-a112835-tPVW | /private/tmp/larsal-gc-a112835-jBFx |
| Overall | **PASS** (only static) | **PASS** (only rust) | **PASS** (only native,docs,fuzz) |
| Commit and tool | a112835; "tool against the commit: equal" (21:40:48) | the same (22:06:44) | the same (22:43:21) |
| Ties | | part 1's run.json 83edb97d… and summary.json 87b51880… | parts 1 and 2 (part 2's run.json 2dedefc3…, summary.json 92eb0926…); its summary prints both parts' lines |
| Tool | 23 tool files, the same SHA-256 in all three parts and equal to scripts/guarded at the top | | |
| Time | 972.5 s of the owner cap (under 3,540 s), hold wait 0.0 s | 1,993.8 s, hold wait 0.0 s | 1,458.6 s, hold wait 90.0 s |
| Steps | static 964.7 s: 19 of 19 steps; names PASS (13,410 files, 19 vault files name-only; the candidate's guard with R2-9's form, where Main's own guard gives 2 hits, the lead's names.txt); unsafe count 803 in 22 crates; advisories, bans, licenses and sources ok | rust 1,989.0 s: 7,045 passed, 0 failed, 189 ignored, 213 of 213 programs; the 3 ignored tests that run alone passed. larsal-browser's nine programs: lib 15, int01 103, int01_setup 30, int02 123, int03 45, int04 68, ld308 1, fuzz_seeds 2, release-browser int03 45 | native 823.2 s: Swift 707 of 707 (log, bundle and database), APP-09 19 of 19; docs 228.4 s, 26 passed; fuzz 489.2 s, 47 routes, all exit 0, fewest runs 779, no new route picked up (E7-S7j adds none) |
| Baseline | test-names-4724c3c.json (ed51363c…): 0 compared, 0 lost | 6,889 compared, 0 lost, 0 newly ignored, 0 waived, 345 new | 714 compared, 0 lost, 0 newly ignored, 0 waived, 38 new |
| Waivers | waivers-m47.json (3c999079…), 0 rows | the same | the same |
| Busy mark | taken over from the words line, left as words | the same | taken over, taken, removed on the way out |
| Crash reports | none | 9 new, all on purpose: 4 from larsal_platform's guard_child and prompt_child, and 5 by F-851 (larsal-cli's fil02, the CLI's SIGQUIT re-raise inside its program's window). None is its own and not on purpose | none |

The lead's copies (builds/m47-run/part1, part2, part3) equal the roots' run.json, summary.json, summary.txt and test-names.json byte for byte. run-facts.txt reads RUN PASSED (2026-12-18 23:09:30 +0100). Part 3 passed at its first try, so no F-641 copy exists. The tool's standing limit is printed in part 1: offline, the yanked status of 22 crates is not proven. That limit belongs to the tool, not to this story.

### What the guarded run does not cover, and what proves it

**The extension's browser suites.** Proof: the lead's browser run (builds/records-m47/browsers.txt; root /private/tmp/larsal-m47br-bHGoKHl2).

- How it ran: each step was one side lane call at a112835, from 23:09:34 to 23:37:17 +0100, each queued on AC. Every browser ran headless through driver.py on its pin: Chromium MANIFEST.json d0dd1778… and Firefox 162.0 MANIFEST.json 38c3ee7d…, each equal to driver.py's constant at the top. The result was BROWSERS PASS.
- Firefox:
  - test_firefox: 11 OK in 132.2 s, each listed ok by name.
  - test_extension: 44 OK (test_06, 07, 12, 12a, 18 and 21 among them).
  - test_popup: 61 OK, with 1 skipped: test_15_e, with the heap snapshot reason.
  - test_channel_vectors: 0 run, skipped with its reason.
  - PARITY.md: 16 of 16 PASS, and it names headless Firefox.
- Chromium: test_fill 95, test_safari 57, test_popup 61, test_extension 44, test_driver 134, test_channel_vectors 2, pure_test.js 43.
- The run's clone: a112835 with 0 changed or untracked files. Its 84 tracked files under extension/, crates/larsal-browser and scripts/check-names.sh are byte-equal to Verify's clone.

**The jsc harness.** Proof: Verify's own runs (side lane, 00:52 and 00:56 +0100, AC).

- pure_test.js under jsc in a clean copy at a112835: 43 ok, "pure: all passed". Its E7-S7j test is among them.
- In the Firefox package: idkey_test.js gives 4 ok ("idkey: all passed", the pair scheme), and all 18 .js files parse as modules (checkModuleSyntax).

**The package and its build (INT-11.2).** Proof: Verify, side lane, 00:56:32 to 00:56:34 +0100.

- build.py built the Firefox package twice: 37 files, equal byte for byte (file list SHA-256 57a73d02…, manifest.json 70eda321…).
- Beside the Chrome package: the same 37 names, and every file but manifest.json is equal.
- gecko: {id browser@larsal.invalid, strict_min_version 140.0, data_collection_permissions {required [none]}}. There is no `key` and no `minimum_chrome_version`.
- scripts/repro-build.sh builds no extension package, so this double build is the package's reproducibility proof.

**The Firefox-only mutants.** Proof: the Builder's runs at 1500f826 (proof/MUTANTS.md: 34 of 34 red). Those that need a Firefox start are m02a, m02b, m05 to m08, d06, d11, d12, r2c, r2d and r2g, each with its base green and each red. Verify's brief does not allow a Firefox start. Verify's own mutants cover the rules that need no browser (below).

**Fuzz.** E7-S7j adds no fuzz target and moves no route. Part 3 ran all 47 routes' seeds.

### The Checks, one by one

The Checks line (plan/epics.md, E7-S7j): "E7-S7c to E7-S7i's checks pass in headless Firefox with a throwaway profile and a test HOME, the extension loaded as a temporary add-on with no window (the loading way, the test names and the certificate are checked first; a run that needs a window waits for the owner's go); the port survives the event page's idle time or reconnects with a new hello; the package holds no minified or generated file, so AMO needs no source upload." Numbered rows are the Builder's check rows (CANDIDATE-NOTES.md).

| Check | Proof at a112835 | Result |
|---|---|---|
| The Checks line: E7-S7c to E7-S7i's checks in headless Firefox, temporary add-on, no window | E7-S7c to E7-S7f in Firefox: test_extension 44 OK, test_popup 61 OK (test_15_e skipped by name), the popup's parity 16 of 16. The loading way, the test names and the certificate: test_r2, test_r1 and test_r3 ok. No window: the silent start and the window guard | Part 1's share passes. E7-S7g to E7-S7i in Firefox are part 2's (LD-1520; E7-S7h and E7-S7i are still todo) |
| The Checks line: the port survives the idle time, or reconnects with a new hello | test_r7_with_larsals_port_open_the_page_and_its_port_survive_the_idle_time and test_r7_after_an_idle_stop_the_waking_request_is_answered_only_after_a_new_port_and_hello: ok in Firefox (at the default 30 s and at 1000 ms) | pass |
| The Checks line: no minified or generated file, so AMO needs no source upload | test_every_file_of_the_firefox_package_is_its_source_copied_as_is and test_the_search_for_machine_made_files_sees_each_mark: ok; Verify's two builds are equal. build.py writes manifest.json and words.txt, which Mozilla's page counts as made by a custom tool. Card item 1 changes INT-11.2 to match, and card item 7 changes the Checks line's own words (V-4) | pass, with the words changed |
| 1. The Firefox build | test_t03_the_firefox_manifest_is_int_11_2s_firefox_column and test_the_gecko_id_is_larsals_add_on_id_in_setup_rs: ok in the browser run and in Verify's runs; Verify's m04 and m03b red | pass |
| 2. Larsal's host file for Firefox | int01_setup t19_firefox_file_lists_the_add_on_id (part 2 and Verify; R1 and R2 red); test_r5_larsals_firefox_file_allows_only_larsals_add_on_and_another_id_gets_no_port: ok; test_the_firefox_echo_host_allows_the_add_on_by_its_id_only (m02c red) | pass |
| 3. MI11-62 | test_r6_with_the_host_permissions_taken_back_the_popup_shows_mi11_62_and_nothing_else_changes: ok. popup.js:566 to 576 asks `permissions.contains` at each open and writes the line with `textContent`, in the matches view only (popup.html:81) | pass (C1-4's per-site grant goes to part 2) |
| 4. Event page and port | the test_r7 rows above | pass |
| 5., 6. Machine-made files; Mozilla's page | the rows above; card item 1 | pass |
| 7. One engine parameter | test_the_engine_parameter_is_chromium_or_firefox_and_firefox_rebinds_the_suites_browser and test_engine_build_gives_the_firefox_package_and_add_on_id_only_under_firefox: ok (Verify's base run, 15 of 15) | pass |
| 8. Checks not run in Firefox, named | test_15_e and test_channel_vectors skip with their reasons (V-2 is about the latter's words) | pass |
| 9. Driver methods | test_popup.py keeps three base protocol calls; the rest are driver methods; test_popup 61 in both engines | pass |
| 10. Parity reports in Firefox | PARITY.md 16 of 16 PASS; "This run's engine: headless Firefox" (R2-8) | pass |
| 11. The pinned Firefox at each start | test_the_pinned_firefox_is_the_only_one_and_is_refused_when_any_file_differs and test_each_start_checks_the_pinned_firefox_before_anything_starts: ok | pass |
| 12. Sandbox, guard, throwaway profile, a failed start | test_f844_firefox_mach_lookup_is_an_allow_list_and_the_chromium_deny_list_stays (d07, d08 red); test_a_failed_start_raises_closes_own_error_naming_the_starts (r2a red) | pass |
| 13. The quiet profile | FIREFOX_PREFS; the silent start and CheckBrowserNeedsUpdate.setUp(false); test_r1 ok (the Builder's d11 red) | pass |
| 14. Loopback only | test_r1_a_run_looks_up_and_connects_to_the_test_names_on_loopback_only: ok; test_firefox_log_names_reads_each_lookup_socket_and_address_of_every_process, test_sandbox_denials_are_the_rows_of_the_runs_pids_only and test_firefox_close_fails_on_a_name_beyond_loopback_a_refused_connect_an_owner_read_or_no_network_log: ok (d09, d10 red; the Builder's d05 red) | pass (C2-2 goes to part 2) |
| 15. The DevTools socket | test_r2_the_devtools_socket_admits_only_the_driver: ok; test_the_start_refuses_a_devtools_server_with_another_connection_or_listener (c1m3 red); test_the_remote_debugging_client_matches_replies_to_requests_and_keeps_events: ok | pass (C2-1 goes to part 2) |
| 17. The run CA, no bypass | test_r3_the_run_ca_is_trusted_only_in_this_profile_and_no_certificate_error_is_bypassed: ok (the Builder's m07 red) | pass |
| 19., 20. F-541, F-843, F-844 | FindingsE7S7j's three tests and test_f844: ok in Verify's base run and in the browser run | pass (F-844 stays open for the Chromium mode) |
| 22. F-467 in Firefox | test_06_a_content_script_message_naming_another_url_or_origin_changes_nothing: ok in Firefox | pass |
| 25. target.js's Firefox branch | pure_test.js "E7-S7j: the Firefox build is the manifest with browser_specific_settings.gecko, at its strict_min_version": ok (tj1 red) | pass |
| 26. INT-11.7 and T13 in Firefox | test_12_an_all_zero_x25519_result_gets_one_more_hello_then_not_reachable and test_18_only_an_all_zero_x25519_result_gets_one_more_hello: ok in both engines (the Builder's d12 red) | pass |
| 27. larsal-browser's checks | part 1: fmt, clippy, the name guard and vendor; part 2: larsal-browser's nine programs | pass |
| 28. Checker 2's ground | the six answers below | answered |
| 16., 18., 21., 23., 24., 29. to 31. Words, notes and listings | 16: web-ext's source was not read (said open). 18: behaviour below Firefox 153 (said). 21: F-1375's look. 23: shared files listed. 24: the probe. 29: R3-2 carried. 30: the lead's note. 31: meaning and privacy, with the lead's MEANING PASS, LINES PASS and privacy check at the landing | as the Builder's notes say |

### Checker 2's six questions, answered on the picked tree

1. **Can a page, or a second temporary add-on with another id, reach Larsal's port or its frames?**
   - The port: no. Only extension contexts that hold `nativeMessaging` can call `connectNative`. Larsal's Firefox file lists one id under `allowed_extensions` and no `allowed_origins` (setup.rs:186 to 187; T19; Verify's R1 and R2 red). test_r5 shows that another id gets "not-reachable" and no host process starts.
   - Other paths in: the extension has no `onMessageExternal` or `onConnectExternal` listener and no `externally_connectable`, and `classify` (routes.js:29) refuses any sender whose `id` is not Larsal's.
   - The frames: the join puts E7-S7g's web-accessible frames into the Firefox package. In Firefox, host.js `room()` (line 168) shows no in-page frame, because Firefox has no Intersection Observer version 2 (R3-2's named limit). Firefox ignores `use_dynamic_url` (C2-5, part 2). Running E7-S7g's checks in Firefox is part 2's (V-3).
   - What is left: C2-4 (the run may read the system-wide native-host folder).
2. **Can a request be answered over a stale or reconnected port without a fresh hello?** No.
   - A message from a port that is no longer `link` is dropped (background.js:80).
   - A closed port ends the session and fails every request in it (81 to 87; `end()`, 204 to 211).
   - A new session needs a hello on the new port (160 to 166), and a hello whose port changed meanwhile is thrown away (172, 195).
   - The DataError retry (191, 192) runs once, with a fresh key pair; a second refusal is "not reachable".
   - Tests: both test_r7 tests ok in Firefox; the Builder's m06 red.
3. **Does any check pass only because a certificate error or an origin check was bypassed?** No.
   - The run CA is trusted only in the profile's own NSS store, and the override list is empty. Enterprise roots and OS client certificates are off. test_r3 asserts all four (`{"ours": [True], "overrides": 0, "enterprise": False, "osclientcerts": False}`).
   - test_r3 then sees SSL_ERROR_BAD_CERT_DOMAIN for an IP name, and SEC_ERROR_UNKNOWN_ISSUER once the CA's trust is taken back. The Builder's m07 (an override) is red.
   - FIREFOX_PREFS sets no pref that skips certificate validation. OCSP off and MITM priming off only keep the run quiet.
   - The origin checks are the extension's own (routes.js) and unchanged. The Firefox mode maps `chrome-extension://<id>/` to the run's `moz-extension://` host, and the sender checks run as in Chromium (test_extension 44 OK in Firefox, test_06 among them).
4. **Does Firefox try any connection beyond loopback during the runs?** Not in any passed run.
   - What `close()` checks: every Firefox `close()` reads the run's MOZ_LOG. It fails on a lookup, socket or address beyond the three test names on loopback, on a missing or empty log, and on a network or owner-folder deny row of a run PID (driver.py:2426 to 2448; Verify's d09 and d10 red). Every Firefox suite of the browser run closed clean, and test_r1 waits 35 s, past a start's first update and settings timers.
   - The kernel refuses it anyway. Outbound IP is allowed only as TCP to localhost on the run's ports. There is no unix socket outside the run (so no mDNSResponder) and no bind. Test names map locally (network.dns.localDomains), and DoH is off (network.trr.mode 5).
   - What Verify did not read: the logs themselves. `close()` removes the run folder when it passes. The 6 kept log folders in /private/tmp date from round 2's build (12-18 10:40 to 12:47), and none from the browser run (23:31 to 23:37).
   - Checker 2 read them in its harness: 457 kernel rows of the run, none a network row; MOZ_LOG names only loopback and the test names.
   - The gap: a dead row stream reads clean (C2-2, part 2).
5. **Does the DevTools socket admit anything but the driver?** No.
   - The socket sits in the run's 0700 folder (driver.py:2041, 2042), and the driver connects and removes the path (2085, 2086).
   - Each start refuses to go on unless Firefox's own DevToolsServer lists exactly that one listener and one connection (2092; 2113 to 2117; c1m3 red).
   - The sandbox's last rule denies every process of the run a connect to the path (1600, 1601; d07 red on the text). test_r2 finds no IP listener, and a connect from outside fails once the path is gone.
   - The gaps: the deny rule is tested as text, never by a live connect from inside the run (C2-1, part 2). A process of the same user outside the sandbox could connect and leave in the about 0.1 s between Firefox's bind and the driver's connect (Checker 2). The one-connection check catches a connection that stays.
6. **Does any test touch the owner's profiles or Mozilla folders, a keychain, the general pasteboard, a window or focus?** No.
   - Profile, HOME and CFFIXED_USER_HOME are the test HOME under the run root.
   - The sandbox denies every read of the owner's Firefox preferences file, the Firefox and Mozilla folders and caches, and Firefox's code-sign clone (driver.py:1595 to 1600). test_f844 checks this live on stand-ins (d08 red). `close()` fails on a deny row in the four folders (d09 red). Firefox's own attempt to read the preferences file is denied by the kernel and kept as an Info row.
   - mach-lookup is an allow-list without the pasteboard, securityd, the window server or the dock. test_f844 asks the kernel and finds `com.apple.pasteboard.1` denied. Each suite's run-end check reads the keychain log. No test calls a keychain or a pasteboard.
   - Firefox starts silently and headless, and the window guard and the frontmost check were clean in every passed run. The one frontmost change the browser run noted, in Chromium's test_driver step, was the owner's own switch, and neither process belonged to the run.

### Where each secret lives, what wipes it, which crate does the crypto

Part 1 adds no secret and no place that keeps one.

1. **The channel's session keys.** These are non-extractable AES-GCM keys that WebCrypto derives from X25519 through HKDF; the X25519 result never becomes a JavaScript value (extension/channel.js).
   - Where they live: only in the background's `session` (background.js:197).
   - What wipes them: they are dropped when the port closes or the session ends (`end()`, background.js:204 to 211), and when Firefox stops the event page.
   - Part 1's two lines (background.js:191, 192) only say hello once more, with a fresh non-extractable key pair, when Firefox refuses a small-order key `A` at `importKey`.
2. **The identification key.** This is a non-extractable X25519 pair in the extension's IndexedDB (idkey.js), unchanged by this story.
   - The Firefox package keeps the pair as Chrome's does: build.py's WRAPPED is Safari's alone, and idkey_test.js passes in the Firefox package.
3. **The vault's secrets.** They stay in Larsal's Rust core (larsal-core and larsal-crypto, in zeroizing types) and reach the extension only as the one value the user asks for. No product Rust changed.

Which crate does the crypto: on Larsal's side, every ciphertext, key exchange and key derivation of the channel goes through larsal-crypto's `bridge` module (larsal-browser's channel.rs imports it). Part 1 touches no path of larsal-crypto and imports no crypto crate.

Test-only material:

- Each Firefox run's CA and leaf are demo keys that /usr/bin/openssl makes in the run folder; they are removed with it.
- The DevTools socket is a capability over Firefox; question 5 says who can reach it.

### Verify's own runs

All ran in a private copy of the clone (R/mut/tree at a112835, clean before and after each mutant) through levers/lead-tools/side_run.sh, on AC power at 100 % with powermode 0.

- **Rust.** Ran under compile.sb and run-key.sb, copies changed in the root paths only (SHA-256: compile.sb `b774af49…`, run-key.sb `cb8e4df7…`). Cargo ran offline with `--locked` and 3 jobs, and CARGO_HOME was empty at the start. The build of larsal-browser's int01_setup took 55.2 s.
- **The driver's and test_firefox's tests.** They ran through s/drvrun.py, which sends the folders those tests make under /tmp into Verify's root (tempfile.mkdtemp's `dir`), so nothing was written outside it.
- **check-names.sh's self-test.** It ran its own Python in an empty environment, with TMPDIR in Verify's root.
- **Base runs.** Each named test was first run on the clean copy, and each was green:
  - test_driver's FirefoxMode and FindingsE7S7j classes: 15 tests.
  - test_firefox's FirefoxPackage: 4 tests.
  - The self-test.
  - pure_test.js: 43 tests.
  - T19.

| Mutant | What it changes | Named test | Result |
|---|---|---|---|
| R1 (the Builder's m02a, in Rust) | setup.rs:187: Firefox's member written as `allowed_origins` | int01_setup t19_firefox_file_lists_the_add_on_id | RED, exit 101 (no `allowed_extensions`, int01_setup.rs:217) |
| R2 (m02b, in Rust) | setup.rs:187: a second id, other@larsal.invalid, in `allowed_extensions` | t19 | RED, exit 101 (two ids, :218) |
| c1m3 | driver.py:2116: the DevTools server comparison is `if False:` | test_the_start_refuses_a_devtools_server_with_another_connection_or_listener | RED (no DriverError for two connections, test_driver.py:2643) |
| d07 | driver.py:1600: the deny of a connect to the DevTools socket made a comment | test_f844_firefox_mach_lookup_is_an_allow_list_and_the_chromium_deny_list_stays | RED (the rule's text missing, :2429) |
| d08 | driver.py:1600: the deny of reads of the owner's Firefox files made a comment | test_f844 | RED (the kernel's live answer: the stand-in preferences file readable, :2463) |
| d09 | driver.py:2434: `close()` fails on names beyond loopback only | test_firefox_close_fails_on_a_name_beyond_loopback_a_refused_connect_an_owner_read_or_no_network_log | RED (`close()` raised nothing, :2536) |
| d10 | driver.py:2428: `close()` takes a missing or empty network log | the same | RED (`close()` raised nothing, :2534) |
| r2a | driver.py:2019, 2020: a failed start drops `close()`'s own error (round 1's form) | test_a_failed_start_raises_closes_own_error_naming_the_starts | RED (the start's own error where `close()`'s was due, :2629) |
| m02c | driver.py:2509: the echo host's manifest names `allowed_origins` | test_the_firefox_echo_host_allows_the_add_on_by_its_id_only | RED (KeyError `allowed_extensions`, :2550) |
| m04 | build.py:58: no `data_collection_permissions` | test_firefox FirefoxPackage.test_t03_the_firefox_manifest_is_int_11_2s_firefox_column | RED (test_firefox.py:80) |
| m03b | build.py:110: the development `key` in the Firefox build too | test_t03 | RED (`['key']`, :81) |
| r2f | check-names.sh:317: R2-9's exception without its `\b` | `check-names.sh --self-test` | RED ("missed rename control: environment beside the silent start", "self-test: FAIL") |
| tj1 | target.js:16: the gecko line removed | pure_test.js (jsc) | RED, exit 3 (the Firefox build reads as Chrome) |

All 13 were KILLED: the 11 script mutants from 00:52:32 to 00:53:59 +0100 and the 2 Rust mutants from 00:54:26 to 00:55:26.

The card anchors: s/anchors.py finds each of the six "Now:" texts of proposed-cards.md exactly once in spec/integrations/INT-11-browser-extension.md at a112835, and once at its turn (proof/anchors.txt).

### Checker findings, judged

| Finding | Judgment |
|---|---|
| C1R2-1 (nit): "three more letters" | Real: the self-test's control is the excepted name plus two letters (check-names.sh:761, hex 5550). L2 says nothing lands, but the R2-9 decision row, which lands, holds the words (proposed-LD.md:28), and (b) keeps them. Verify would write "two more letters" there (V-1, the lead's call) |
| C1R2-2 (nit): INT-11.43 "proves the same vectors" | Real: test_07 checks CV4, CV5, CV6 and CV9 of T79. Card item 4 takes L1's words. The skip reason in test_channel_vectors.py:134 keeps the old words (V-2, part 2) |
| C1R2-3 (Low, pre-existing): `service_rows` reads `\134` as PID 134 | Real, in base code. It gives a false STOP, never a missed one. Part 2 (CARRIED-INTO-PART2.md 1) |
| C1R2-4 (Info): R2-8 built as four added lines | Stands (L3). The browser run's Firefox PARITY.md names Firefox |
| C2-1 (Low): the socket's deny rule tested as text only | Real: d07 is red on the text alone. Part 2 adds a live connect (CARRIED 3) |
| C2-2 (Low): a dead sandbox-row stream reads clean | Real (driver.py:2054 to 2059, 2421 to 2431). MOZ_LOG and the kernel's own refusals still hold the network rule. Part 2 adds a canary row (CARRIED 2) |
| C2-3 (Info): the guard's exception also passes the bare form | Real and narrow. Part 2, if it touches the guard (CARRIED 6) |
| C2-4 (Info): the system-wide native-host folder is readable | Real. Larsal never writes there. Part 2 builds the host (CARRIED 4) |
| C2-5 (Info): Firefox ignores `use_dynamic_url` | Real. No in-page frame shows in Firefox at part 1. Part 2 (CARRIED 5) |

The lead's E7-S7j block (a) to (f) and L1 to L5 stand. Verify differs on one word (V-1) and asks the lead for one destination: the Mozilla folder row, below.

### The open and carried rows

| Row | Where it goes |
|---|---|
| Larsal's setup refuses Firefox with MI01-07 when `~/Library/Application Support/Mozilla` is missing, and Firefox 162.0 does not make that folder (Low, the Builder's row) | Open until the lead rules: make the folder, or keep MI01-07 with words. Verify asks that the row name E7-S7j part 2, which sets up a Firefox the user installs |
| F-844 for the Chromium mode | Open (the row's update) |
| The heap check not run in Firefox; Firefox's read attempt of the owner's preferences file; MI11-62 with partial website access in real Safari | Open, Info (the Builder's rows; real Safari waits for the run that waits for W-02) |
| A per-site grant shows MI11-62 on the granted site (C1-4) | E7-S7j part 2, T75's menu half |
| C1R2-3, C2-1 to C2-5 | Part 2, through builds/e7s7j/CARRIED-INTO-PART2.md (L4) |
| V-2, V-3 | Part 2's brief. Verify asks the lead to add them to CARRIED-INTO-PART2.md; L4 keeps them out of the findings rows |
| Critical or High | None open |

### Verify's own notes

- **V-1 (Nit, rows).** The R2-9 decision row says the self-test's rename control is the excepted name "with three more letters". It has two (C1R2-1). The row lands in spec/decisions.md, so the word lands too.
- **V-2 (Info, test words).** test_channel_vectors.py:134's skip reason says E7-S7c's test_07 "proves the vectors in Firefox". It checks a subset (C1R2-2, L1). Part 2 fixes it when it next edits the file.
- **V-3 (Info, merge meaning).** At a112835 the Firefox package holds E7-S7g's content scripts and frames (manifest.json.in's `content_scripts` and `web_accessible_resources`). Round 2 never saw them, because its base had neither, and no Firefox suite runs them yet: test_fill ran in Chromium only. In Firefox they show no in-page frame (R3-2). No Firefox package is signed or published before part 2, E7-S7n and the owner's go (the lead's (f)). Part 2 runs E7-S7g to E7-S7i in Firefox (LD-1520).
- **V-4 (Nit, plan words).** The Checks line ends "the package holds no minified or generated file, so AMO needs no source upload". But build.py writes manifest.json and words.txt, and INT-11.2's new words say a Firefox submission uploads its source. Card item 7 proposes new words for the Checks line; the lead adopts or drops it.
- **V-5 (Nit, plan words).** Rule 8 of the tests in plan/architecture.md (line 575) names headless Chrome only. Since part 1, the extension's suites also run in headless Firefox. Card item 8 proposes the words; the lead adopts or drops it.

### Limits of this signature

1. Verify ran no Firefox, because its brief allows headless Chromium only. The Firefox suites stand on the lead's browser run at a112835. The Firefox-only mutants (m02a and m02b through test_r5, m05 to m08, d06, d11, d12, r2c, r2d, r2g) stand on the Builder's logs at 1500f826, whose extension files the pick carries as approved blobs or approved lines.
2. Verify did not read a Firefox run's MOZ_LOG or sandbox rows, because a passing `close()` removes them. Question 4's answer rests on the driver's checks (mutants d09 and d10), the kernel's rules and Checker 2's harness reading.
3. C2-1 and C2-2: the socket's deny rule and the row stream's liveness have no live test until part 2.
4. Verify did not rerun the run of record (its brief). It read all three parts and the lead's copies.
5. The card, LD and findings words are proposed here. Until the lead writes them, INT-11.2, INT-11.7, INT-11.23 and INT-11.43 lag the code where the items say.
6. The guarded tool's standing limit: offline, the yanked status of 22 crates is not proven (part 1's limit line).

### Evidence

Paths are under Verify's root /private/tmp/larsal-m47v-e7s7j-wUALgdr0, except those that start with builds/ (larsal-checkpoints/resume-2026-11-06/builds) or with the browser run's root, /private/tmp/larsal-m47br-bHGoKHl2 (written BR below). FINAL-SEAL.json holds this page's and the proposed rows' hashes.

| File | SHA-256 |
|---|---|
| proof/pickcheck.txt | `499f141447be3a0d35577bed9a15aa4d68bd7c0b055460dbc577d1865f0c7b86` |
| proof/tablescheck.txt | `dbce7d3d3b88a9ad0931b42834cca5c0c97e67a7d65d31e95d1fa8d5eddcea52` |
| proof/runcheck.txt | `9dc4ecbac6df6081f4c2dde05fd22d5a4c285836894c230205433421414be360` |
| proof/anchors.txt | `f0c856b3b7f7e26305f8c8492151eb84b569eff4070a3b1476c19a3f537fb074` |
| proof/ffpkg.txt | `49e91e22d031e20ec4dd0336e6d222d7471ef3b4a8479a2a9d6b1084c599bf45` |
| proof/mutants-script.txt | `7854468a27835691eb5982f779da8e21b801a618950c27858593e70337bb54a6` |
| proof/mutants-rust.txt | `f4fbd48e9bac78c07bb0768dac080481a280e73ffb9b7858bf02eeca39dfb83e` |
| s/mutants.py | `12eb804bbd187f8e4231055cb4d234b8cabdc6d44b187b8d15a318028afb3d02` |
| s/drvrun.py | `2b13833b9985035e722b6930ba0c4b6eddca249670c3fd58a0a01684d6c3ee5f` |
| s/ffpkg.py | `35db19accb5ab56aa6af1f0c2e7d08917cbc9e6658843ac89d2b5944faad04aa` |
| s/pickcheck.py | `1f1d00051f824a1ead20207e94cbe7ffe134964e913a83f9ad7c6f525018dbe8` |
| s/tablescheck.py | `6386e2fdd9cb241947165ac5ac84facfedee18b12560e5854249ec850bd6d9f7` |
| s/runcheck.py | `41a3f7df9343fe7acb28fb17ebf9980c3fc82dd583001113d8125e024fd8372b` |
| s/anchors.py | `45516823e5f23ba933c262f9b96abefcc4cb0656e0ed90667d05e6444cadd18e` |
| profiles/compile.sb | `b774af49bf79f0c832886e0bc8a290c0749c502772e975955938c040b603b9da` |
| profiles/run-key.sb | `cb8e4df7fe7a171cb8095cbf5039f7b0bb62826e33ed7f25aa9c189ddb8e9734` |
| builds/e7s7j/brief.md | `4591b226eab06f21bf217de37a1d2329df0c25f635c4c8c2d7dc31f780d8b038` |
| builds/e7s7j/r2-rulings.md | `dd18ff1e47626119483f75db73df9fb14f3bc539d8b0e7eccd091468fe1c9d6f` |
| builds/e7s7j/r2-landing-rulings.md | `9f7cd33bad0c69c0d6837a45fab1631c18ceb6ef80337c18aec07ceb490c674a` |
| builds/e7s7j/CARRIED-INTO-PART2.md | `9abd8d0dc588583cb7df2a95ae97867e8aff3dee3636733d9b3af285aae033ca` |
| builds/e7s7j/r2/fix.patch | `a744af36b3750309eb5d0d76a002bbfe5b1f89803e9d17275c3d59866dfdc1ee` |
| builds/e7s7j/r2/source-seal.json | `7cd249cbd96d9f10f333d255a6551b5945106f971c18209eac6a379108f5493d` |
| builds/e7s7j/r2/c1-FINAL-SEAL.json | `1169f59012521f90b47b4ba7d91a1260c25c62a7ffa9df0bb4a27d9d3f3cdd3a` |
| builds/e7s7j/r2/c2-FINAL-SEAL.json | `a6aefd425773663b9c1bc855d1d42597fadb16b3be10ed7c9996f1efd2ea8e9f` |
| builds/e7s7j/r2/results-r1218/c1.json | `5857c03bfb7d35f6e40a9cb0239ef6f97cc387efa9814ed29e30ceb83d18d55a` |
| builds/e7s7j/r2/results-r1218/c2.json | `0969b93932670fa90107d28d405d89cfdc4846e96a8ed4b6c2881cc3034143b9` |
| builds/e7s7j/r2/proposed-LD.md | `ec623a255f7d2c5f0e36bda9b9aeda26aa25d7336d5ffd3e51e72d7402afd591` |
| builds/e7s7j/r2/proposed-cards.md | `675d4e2cf41575262daeba24194050f90842726485089e375ac591c324d617b6` |
| builds/e7s7j/r2/proposed-findings.md | `18d4a16111a05c75f836fea5c266f4fc48ddba424c48e0e08489992b4b231bb9` |
| builds/e7s7j/r2/proof/MUTANTS.md | `a7a607b1a738e8276195d6e959ef0d1f016e19fa845a20fa1fcb24da81b2dea9` |
| builds/records-m47/lead-rows.md | `cdb0c726f5be662a1bddb983d575df790353870bc9899eb9a85257de6795c9f1` |
| builds/records-m47/browsers.txt | `be9c14c0670ed7ca22694a6ef122e6c4b97b4bbef2c9192fa16df12c03431611` |
| builds/records-m47/browsers.log | `bd10fe30df3cc907fa206e03e2a9069903b9f70c9ef12d65f3949b2ee0cef8c5` |
| builds/records-m47/build.txt | `dd1ebe568e396ef3a1d76c8dc08dcf71fe5cc16a52188dc204aa55aac357994c` |
| builds/records-m47/waivers-m47.json | `3c9990795088059e8ea6944fe136fb67d853aa2722af77b0b0380a80b79d71cd` |
| builds/m47-verify/note.txt | `8d83933ba646932cdda9b4a7033a0c8c5030bbdacb4bab2a270f564ba75e6e9f` |
| builds/m47-verify/run-facts.txt | `ca8053a9eb32e70a81c770e413b5471b1e78807476fd5a32a1f17a9ed6efead2` |
| builds/m47-run/part1/run.json | `83edb97d5c1c48f1a4b49c244b9b1208b0157fd9f7a5f17fffc7f1f5e91e30d1` |
| builds/m47-run/part1/summary.json | `87b518801dae9530d693d16e52d35408d2954d60cd5452a4dcc318af28fc641c` |
| builds/m47-run/part2/run.json | `2dedefc3b5237e04b5fe23ca8c481be9c829c5402fb04b67f6145ac69c56a578` |
| builds/m47-run/part2/summary.json | `92eb09268c3e32be90cf27bb074bf881febcf38092625d4cf67257469b5d63c8` |
| builds/m47-run/part3/run.json | `196872a7cbf820593af0ae86173fba9dbc1bac0a34df8452439badad92070e34` |
| builds/m47-run/part3/summary.json | `3180a527a6977da6fb8c2668c587add2d959d2f91a9a3953a3729f0626ebe6f6` |
| BR proof/firefox/test_firefox.log | `88c650dd460345fac99d9ae809ec2139ccf2352bea4512830babc05bba4ebefa` |
| BR proof/ffsuites/test_extension.log | `f994d30407f924cdad496a3fd242d452a077770a3290b85c060ba110dbef851a` |
| BR proof/ffsuites/test_popup.log | `ce1107d60da3f577d9c4f689607026a4e9c1795b25a0152b23e36ccbd0e58e9f` |
| BR proof/ffsuites/parity-firefox/PARITY.md | `9387b420168a7a5ca3891dc9e0cc8e5237e7efd5017f8e928d8a07d5e6be265f` |
| BR proof/ffcv/test_channel_vectors.log | `22671655e3d455e7550539741ab9a59b5170de06bee9022545f3c611395154bd` |
| BR proof/light/test_driver.log | `dde2486dfdefff7f81dddd7ed761dc520686dcc37330b499a8396a1345dce19e` |
| BR proof/light/pure_test.js.log | `4391869cfdd2ecfe91fe923a09a878654bda5c385973d177cd459923882a36b3` |
| BR proof/fill/test_fill.log | `bc127d912271f619a728fceb161575637f0a73a2be0fa1975abb5a456bf9f26c` |

### Report end

- Story: E7-S7j, part 1.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E7-S7j-firefox.md`, as its part 1 section.
- Proof:
  - The commit: `a112835defa7082e360aa365ab3dd9f30fdeb39b` (the pick 0e9c00f0).
  - The run of record: part 1 /private/tmp/larsal-gc-a112835-n2kH, part 2 /private/tmp/larsal-gc-a112835-tPVW and part 3 /private/tmp/larsal-gc-a112835-jBFx, each Overall PASS (972.5, 1,993.8 and 1,458.6 s). Rust: 7,045 passed, 0 failed, 213 of 213 programs. Swift 707 of 707, APP-09 19, docs 26, fuzz 47 routes. 0 names lost and 0 newly ignored.
  - The browser run: /private/tmp/larsal-m47br-bHGoKHl2, BROWSERS PASS (11 suites in 7 steps).
  - Verify's 13 mutants: all KILLED.
- Open: the rows above, none Critical or High.
- Next step: the lead puts this page at `security/parity/E7-S7j-firefox.md` and, in one docs commit, does five things:
  1. Sets E7-S7j's status line to in work.
  2. Writes the card words.
  3. Adds the LD and findings rows of E7-S7j-proposed-rows.md.
  4. Adds V-2 and V-3 to CARRIED-INTO-PART2.md.
  5. Runs the name guard.
