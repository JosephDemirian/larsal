# E7-S7e Safari web extension: Verify sign-off

Story: E7-S7e (plan/epics.md, with LD-332 (3)), as round 3's proposed cards amend it. Cards: INT-01 (INT-01.5, INT-01.12, INT-01.13, INT-01.14, INT-01.28), INT-11 (INT-11.6 as the lead's ruling R3-1 rules it, INT-11.9, INT-11.25, INT-11.43), LD-332 (3), F-258, F-1110. Rulings: R2-1 to R2-9 (builds/e7s7e/r2-rulings.md), R3-1 to R3-6 (builds/e7s7e/r3-rulings.md). Checkers: three rounds; round 3's Checker 1 and Sensitive Checker 2 both APPROVE_EXACT_CANDIDATE.
Date: 2026-12-08.
Role: Verify (Sensitive: crypto and the system). It proved the landed commits carry the patch both round 3 Checkers approved, read the lead's two-part run of record of the landing's top, built the test Larsal under the guard profile, ran the extension's Safari suites (which no guarded route runs) from its private clone, reran three mutants in private copies, and read pluginkit's listing before and after each of its steps. It changed no project file and ran no xcodebuild, swift, Safari or Release build. Its logs live under /private/tmp, which does not last, so this page copies what must survive.

**Result: signed with limits.** Commit `82449bceaf21ce6f28a974787acbe5a5fa6e1035`, candidate-m39's top, two commits on Main b37b6364e6f19a1876fe4d9850c109d0ebc80b08: the pick 059d6ab7d5aefee909c01a6328376c6e0f09ec0c and the tables commit. The run of record reads **Overall PASS** in both parts: part A (static, rust) Rust 5955 passed and 0 failed, 198 of 198 programs, in 2561.1 s; part B (native, docs, fuzz) Swift 570 of 570, APP-09 19 of 19, docs 26, fuzz 40 routes, in 1270.0 s; 0 names lost and 0 newly ignored in each. The Verify's own run of test_safari.py on 82449bc: 36 of 36 ok in its five classes (SafariPackage 3, HandlerSource 5, HandlerChecks 12, SafariRoute 10, SafariParity 6) in 58.5 s, and test_extension.py PackageChecks 12 of 12 ok; of three mutants, WRAPPED given to the Chrome package went red and the two known gaps (k01, child-src) survived again. pluginkit's listing was the same bytes before and after every step, with no Larsal row. Every story check has a test that ran and passed, except the embed in `Larsal.app/Contents/PlugIns/` (only an install build makes it; carried to the owner-approved Release run, R2-9) and the run in real Safari (team id D7 and the owner's go). Nothing Critical or High is open; one Medium row is open by the lead's ruling (R3-2, the cost of R3-1).

What the story adds: a Safari web extension target in macos/Larsal.xcodeproj whose Resources are `build.py`'s Safari package of extension/; `SafariWebExtensionHandler.swift`, which relays each native message unchanged to `bridge.sock` in the app group `‹team id›.app.larsal.browser`; the app group on Larsal and on the sandboxed app extension; `BrowserLaunch.swift` and `Signing.swift`, so that a test launch never asks for the group's container (LD-332 (3), F-258); the Safari route in background.js (`nativeMessages()`, one `sendNativeMessage` per message, INT-11.9); target.js (the build's browser from its own manifest); the identification key stored wrapped in the Safari package only (R3-1); the test Larsal's Safari socket (`Route::Safari`, test_larsal.rs); and the WKWebView harness (webkit_safari.swift, test_safari.py).

## The whole difference

| Item | Result |
|---|---|
| Base of the reviews | 86b6dd0a1764a84d105ee808f38f6648cc871ea3. Round 3's head 4cbc085c8547aa89ae4186b76024ac900cfdf010, tree 760d478d1c1a0d327955751b50f2973b7a6d52f8 (bundle e7s7e-r3.bundle, SHA-256 `ba44f32f11eaa3cc990c2ff79c929a33e6b1a6afab157c94c8def8980c287763`; its ref refs/heads/e7s7e is 4cbc085c, whose tree is 760d478d in the Verify's clone) |
| The approved patch | fix.patch, SHA-256 `6d1e99ae5ae3c1d6b79feebd78ade0574b1b4c48193e1b15cc1abc8a8c0ec9ca`, equal to `git diff --binary --abbrev=8 86b6dd0a..4cbc085c` in the Verify's clone. `git apply --index --binary fix.patch` on a worktree at 86b6dd0, then `git write-tree`: `760d478d1c1a0d327955751b50f2973b7a6d52f8`, the approved tree |
| Paths | 20: crates/larsal-browser/examples/test_larsal.rs; extension/ background.js, build.py, idkey.js, popup/popup.js, target.js, test/idkey_test.js, test/pure_test.js, test/test_safari.py, test/webkit_safari.swift; macos/ Larsal.entitlements, Larsal.xcodeproj/project.pbxproj, Larsal/AppDelegateLaunch.swift, Larsal/BrowserLaunch.swift, LarsalSafari/Info.plist, LarsalSafari/LarsalSafari.entitlements, LarsalSafari/SafariWebExtensionHandler.swift, LarsalSafari/Signing.swift, LarsalTests/SafariExtensionTests.swift, LarsalTests/URLSchemeTests.swift |
| The landing | candidate-m39, top `82449bceaf21ce6f28a974787acbe5a5fa6e1035` (tree `89af1ce4cf54874f0a556c81d1a09e8b4906e880`) on Main b37b6364 (m38's candidate top d0baf3b and its records commits; m37 is not landed). `git log --reverse b37b636..82449bc`: (1) 059d6ab7d5ae "feat: the Safari web extension: an app extension relays each message to Larsal's socket unchanged, the Safari package keeps its identification key wrapped under a non-extractable key, and a test launch never asks for the app group container (E7-S7e)"; (2) 82449bc "test: guarded tables follow E7-S7e (m39)". Author and committer of both: `Joseph Demirian <hello@JosephDemirian.com>`; no trailer |
| The pick equals the patch | `git diff --name-only b37b636 059d6ab` lists exactly the 20 paths of `git diff --name-only 86b6dd0 760d478d` (`cmp`). Main changed none of them between 86b6dd0 and b37b636 (`git diff --name-only 86b6dd0 b37b636 -- <the 20>` is empty), and `git diff 760d478d 059d6ab -- <the 20>` is empty: each path holds the approved blob. levers/pick_patch.py: 'paths 20 line unions with BASE: []' |
| The tables commit | Two files: scripts/guarded/tables/native-expected.txt `562 19` → `570 19`, and pins.json. The Verify compared pins.json at the pick and at the top row by row: 69 rows both sides, none added or removed; `byte_checks` and `note` unchanged; one `reviews` entry added (m39); in the rows only `pins` and `review` move. 33 pins in 21 rows move (workspace:larsal-browser/int01_setup and 20 needs rows over macos/Larsal, macos/Larsal.xcodeproj and macos/LarsalTests); for each, the old hash is the path's at b37b636, the new hash the path's at the pick and at the top, and the pick changed that path. Every pin of the top equals its path's hash at the top. needs.json, programs.json and routes.json are byte-identical to Main's. So no grant is added or widened, and no pin moves that the pick did not make |

## The run of record: 82449bc

Two guarded runs of the same commit with the same tool (the lead's rule of 2026-11-17), started by the lead through levers/run_part3.sh. The Verify read their results, compared the lead's copies with the run roots' own files (summary.txt, summary.json, test-names.json, run.json and run-start.json: SHA-256 equal), and did not rerun them.

| Item | Part A | Part B |
|---|---|---|
| Root | /private/tmp/larsal-gc-82449bc-cIDK | /private/tmp/larsal-gc-82449bc-YO7J |
| Asked for | `--only static,rust`; steps static, rust | `--only native,docs,fuzz --part-of /private/tmp/larsal-gc-82449bc-cIDK`; steps native, docs, fuzz |
| Overall | **PASS** (tool exit 4, a passing part), partial, failures [] | **PASS** (tool exit 4), partial, failures [] |
| Commit and tree | 82449bc in run-start.json, run.json, summary.json and test-names.json; tree 89af1ce4 | the same |
| Tool | 'tool against the commit: equal'; 23 tool files, tool drift none; `tool_sha256` of run.json equal in both parts (23 of 23) | the same |
| Time | 2561.1 s of the 3600 s cap, hold wait 0.0 s (18:43 to 19:29, on AC at 100 %, discharging at its end) | 1270.0 s of the cap, hold wait 90.0 s, not counted (19:30 to about 19:55, battery 100 to 87 %) |
| Lanes | static exit 0, 862.3 s: 19 of 19 steps, names PASS (12916 files, 19 vault files name-only), advisories, bans, licenses and sources ok; rust exit 0, 1691.9 s | native exit 0, 739.9 s; docs exit 0, 200.8 s; fuzz exit 0, 412.8 s |
| Counts | Rust 5955 passed, 0 failed, 154 ignored, 198 of 198 programs (workspace 4631/0/127 in 172, sync 897/0/20 in 17, net 94/0/7 in 2, release 288/0/0 in 6, release-browser 45/0/0 in 1); the 3 ignored tests run alone, 3 passed | Swift: log 570 tests in 90 suites, passed; bundle 570 passed, 0 failed, 0 skipped; database 570 cases, 735 runs, 570 ok. APP-09 19 passed, 0 failed. Docs 26 passed, 0 failed. Fuzz 40 routes, all exit 0, fewest runs 982, no new route. Kernel rows: loss 0 in A1, B1 and G1; the owner's simulator folder 1983 names, 0 changed |
| Test names | baseline test-names-d0baf3b.json (SHA-256 `c9fc9c0e…7be4`, m38's run of record): 6109 compared, **0 lost**, 0 newly ignored, 0 waived, 0 new | 607 compared, **0 lost**, 0 newly ignored, 0 waived, 8 new (SafariExtensionTests' seven and URLSchemeTests/everyOtherWayToTheSchemeIsFound()) |
| Waivers | waivers-m39.json (SHA-256 `72e59a57…7645`), 0 rows: E7-S7e removes no test function of Main | the same |
| Crash reports | 9 new: 4 on purpose (prompt_child, guard_child), 5 larsal reports on purpose (F-851, fil02's SIGQUIT inside its window); own and not on purpose: [] | none new |
| Limits it states | Yanked status not proven for 22 crates (offline index); advisories 1395, newest 2026-10-30 | Information only: processes outside the run's tree that the native attempts saw (testmanagerd, and E7-S7f's prep's own larsal-bridge under /private/tmp/larsal-e7s7f-…, `in_tree` false) |

E7-S7e's own tests in the run of record:

| Test | Where | Result |
|---|---|---|
| larsal-browser's programs (the crate holds the example test_larsal.rs, the story's Rust change) | part A, workspace lane | lib 8 ok, int01 103 ok, int01_setup 30 ok, int02 117 ok, int03 42 ok and 3 ignored, ld308_secret_reader 1 ok, fuzz_seeds 2 ignored; release-browser int03 45 ok. The example was built and linked in the workspace lane (r/target/debug/examples/test_larsal, 19:02) |
| SafariExtensionTests: theSafariExtensionHoldsTheSafariBuild, onlyAnInstallBuildPutsTheExtensionInsideLarsal, theSafariPackagePhaseMakesACleanCopy, theLaunchTakesTheGroupFolderFromSigning, theAppGroupIsOnBothAndOnlyTheExtensionIsSandboxed, aTestLaunchNeverCallsContainerURL, aNormalLaunchAsksForTheGroupContainer | part B, native A1 | 7 of 7 ok |
| URLSchemeTests/everyOtherWayToTheSchemeIsFound() (F-1110), debugBundlesDeclareNoScheme() (keeps its name; its words now name the app extension), onlyReleaseDeclaresTheScheme(), and the other three | part B | 6 of 6 ok |

## The extension's suites, run by Verify

From the private clone at 82449bc (`/usr/bin/git clone --no-hardlinks`, candidate-m39 fetched, 82449bc checked out, clean status). Every command under `env -i` with HOME, TMPDIR, XDG_CACHE_HOME, CARGO_HOME, CARGO_TARGET_DIR and xcrun_db in the Verify's root, RUSTUP_AUTO_INSTALL=0. Python was the pinned Python3.framework 3.9 with `-B -I`, through the lead's runwrap.py so the suites' temporary folders were in the root. Each heavy step waited while BUSY-native or HOLD-native-quiet existed (polling 30 s, at most 75 minutes) and ran only on AC or battery at 40 % or more; pluginkit -m -A -D -v (read only) before and after.

| Step | Result |
|---|---|
| Build | `cargo build --offline --locked -j 3 -p larsal-browser --example test_larsal` under compile.sb (the E16-S7b guard profile with only the root changed), CARGO_HOME absent at the start: exit 0 in 51.7 s (20:08:13 to 20:09:04, after a 390 s wait for another story's BUSY-native mark; on AC, 81 to 82 %, powermode 0) |
| test_safari.py SafariPackage HandlerSource HandlerChecks SafariRoute SafariParity | **36 of 36 ok**, 'Ran 36 tests in 58.493s', OK: SafariPackage 3, HandlerSource 5, HandlerChecks 12, SafariRoute 10 (test_09, the tripwire: WebKit still gives an X25519 `CryptoKey` back as null; test_10: the shipped key is wrapped and unwraps non-extractable for deriveKey only), SafariParity 6. 20:20:37 to 20:21:42 with PackageChecks (65 s), after a 660 s wait for another story's BUSY-native mark; on battery at 88 %, discharging, powermode 2. Python's ResourceWarning 'unclosed file' at test_safari.py:1077 in test_05 to test_07 (the harness's pipes: F-C1R3-07's nit, seen again) |
| test_extension.py PackageChecks | **12 of 12 ok**, 'Ran 12 tests in 5.572s', OK |
| Mutants | Three in private copies, 20:22:56 to 20:23:22 (26 s; battery 88 %, powermode 2): one red, two survive as the Checkers found (table below) |
| pluginkit -m -A -D -v | Before and after the build, the Safari suites and the mutants: `4d989fcc13900172da43c3ee2957e7975f5c59f101d7b4f54fcf128d6125331a`, 0 lines naming Larsal, the same bytes each time (pk-*-before.txt and pk-*-after.txt, 100,070 bytes each) |
| Leftovers | No test_larsal or webkit_safari process left after any step (`ps -axo pid=,comm=`, by process name); the clone's status clean at 82449bc after the run |

Compared with the lead's rehearsal (builds/records-m39/rehearsal.txt, 18:41 to 18:42, on AC at 99 %): the same 36 tests in the same five classes ok there and here; the rehearsal's classes took 2, 2, 16, 37 and 17 s wall, one at a time.

## The identification key in the Safari package (R3-1, R3-2)

**Why Safari differs.** This Mac's WebKit (21624.5.1.11.3, macOS 26.7.4) cannot structured-clone an X25519 `CryptoKey`: structuredClone throws "TypeError: Unable to deserialize data.", and IndexedDB stores the record but reads it back as null, while Ed25519, P-256 and AES-GCM keys come back. So the card's scheme, a stored non-extractable `CryptoKeyPair`, gives null in Safari on every read, and `check` is never sent (C1R2-01). SafariRoute test_09 asserts exactly this, and it passed in the Verify's run: WebKit still gives the key back as null.

**What is made, stored and dropped** (extension/idkey.js at 82449bc, read by the Verify):

| | Safari package (`const WRAPPED = true;`, set by build.py) | Chromium and Firefox packages (`const WRAPPED = false;`, the source as written) |
|---|---|---|
| Made | `generateKey({name:"X25519"}, true, ["deriveKey"])`, the only extractable key; `generateKey({name:"AES-GCM", length:256}, false, ["wrapKey","unwrapKey"])`; a 12-byte IV from `crypto.getRandomValues`, new for each record (and each record has its own wrapping key) | channel.js `keyPair()`: `generateKey({name:"X25519"}, false, ["deriveKey"])` |
| Stored (IndexedDB `bridge`/`keys`/`identification`, `add`) | `{wrapping, iv, wrapped, public}`: the non-extractable wrapping key, the IV, `wrapKey("pkcs8", …)` of the private key (64 bytes: 48 of pkcs8 and a 16-byte tag), and the public key's 32 `raw` bytes | the `CryptoKeyPair` |
| Dropped | the made key pair: a local of `made()`, never stored, exported as private, sent or logged | — |
| Each read gives | `unwrapKey("pkcs8", wrapped, wrapping, {AES-GCM, iv}, {name:"X25519"}, false, ["deriveKey"])` and `importKey("raw", public, X25519, true, [])` | the stored pair |
| A record of the other shape | `ours()` wants exactly the members `iv,public,wrapped,wrapping`; any other record counts as no record | `ours()` wants exactly `privateKey,publicKey` |

Only the platform's WebCrypto is called (generateKey, wrapKey, unwrapKey, exportKey of the public key, importKey of the public key, getRandomValues); no new key type, no code of Larsal's own does crypto here, and INT-01's protocol, Z_id, `id_key` and the record's deletion are unchanged. `WRAPPED` is one constant per package: build.py's `WRAPPED = ("safari",)` swaps idkey.js's one `const WRAPPED = false;` line in the Safari package and fails the build when that line is not there exactly once; nothing at run time chooses (target.js reads the package's own manifest to pick the route and the browser's name, never the key's shape). The Verify built both packages from its clone: the Chrome package's idkey.js is the source byte for byte; the Safari package's differs from it in that one line; the two packages differ in idkey.js and manifest.json only. The app extension that part B's native lane built (/private/tmp/larsal-gc-82449bc-YO7J/s/target/xcode/Build/Products/Debug/LarsalSafari.appex/Contents/Resources) is byte for byte build.py's Safari package (`diff -r`, no difference), with `const WRAPPED = true;`. The Chrome package keeps the base's calls (the builder's r3-1-chrome-as-base proof; SafariPackage's jsc test of each package).

**The cost (R3-2), and its tripwire.** In Safari, script running in the extension's own origin can read the record and unwrap the key as extractable, then export it (both Checkers showed 48 pkcs8 bytes that derive the same secret); with the stored pair such script can use the key but not export it. What keeps such script out: the Safari package's content security policy, `{"extension_pages": "script-src 'self'; object-src 'self'"}` and no other policy (test_r3_2_the_safari_packages_csp_lets_in_no_remote_eval_or_inline_script reads the built manifest and refuses remote, eval and inline script; Checker 2's seven CSP mutants all went red), and that content scripts and pages never share the extension's IndexedDB. The proposed INT-11.6 words also name Safari's Web Inspector on the extension's background (F-C2-02): a person at this Mac with the developer tools on can run script there. The Medium findings row stays open; its target is the day this WebKit keeps an X25519 `CryptoKey`, which test_09 reports by failing and naming the row; going back first needs the other-shape migration (F-C1R3-03's row).

## The handler's relay (INT-01.5, INT-01.13)

`SafariWebExtensionHandler.beginRequest` reads the message from `SFExtensionMessageKey` and completes the request with `SafariRelay.relay`'s text. Read by the Verify at 82449bc:

| What | Code | Proof |
|---|---|---|
| One frame each way, unchanged | `Array(text.utf8)` after a 4-byte little-endian length, sent whole before the deadline; the reply's 4-byte length, then exactly that many bytes, returned as text only if they are UTF-8 and give back the same bytes | HandlerChecks test_one_frame_each_way_byte_for_byte, test_r3_5_a_message_and_a_reply_of_1_mib_each_byte_for_byte (1,048,576 bytes each way, non-ASCII, escaped quotes, backslashes), test_r3_5_a_reply_after_2_s_is_relayed |
| 43 | a message over `maxFrame` = 1,048,576 bytes: `{"type":"error","error":43}`, nothing sent | test_43_over_the_frame_limit_with_nothing_sent |
| 44 and 45 | Larsal not reachable (no folder, no socket, refused or not connected within `connectWait` = 1 s, closed early, a reply length of 0 or over the limit, not UTF-8, no reply within `replyWait` = 600 s, or a message that is not text): 45 when Larsal runs, else 44. A Debug launch started by a test asks Larsal's single-instance socket in its instance folder; any other launch asks `NSRunningApplication` for `app.larsal.desktop` (Release) or `app.larsal.desktop.debug` (Debug) | test_44_when_larsal_does_not_run_and_45_when_it_runs_without_the_socket, test_larsal_closing_early_or_a_bad_reply_frame_is_not_reachable, test_a_message_that_is_not_text_is_never_sent, test_r2_3_a_launch_not_started_by_a_test_answers_44_or_45_by_the_running_app; SafariRoute test_04 (the not-reachable frame from the handler's 44 and 45) |
| Keeps no state | four literal constants (maxFrame, connectWait, replyWait; Signing.group), no other stored property, static or global, no log call; a new non-blocking connection for each request (SO_NOSIGPIPE), closed by `defer` before the request completes | HandlerSource test_r2_4_the_app_extension_keeps_no_state, test_r3_5_the_check_refuses_each_store_c1r2_06_found; HandlerChecks test_a_new_connection_for_each_request_and_nothing_kept_between_two, test_the_handler_logs_nothing |
| The group folder | `Signing.groupFolder`: `<instance>/group` in a Debug launch started by a test (`testInstance` reads LARSAL_TEST_INSTANCE_DIR only under `#if DEBUG`), else the container of `‹team id›.app.larsal.browser`; `Signing.container` is the one `containerURL` call | HandlerChecks test_a_test_launch_never_calls_container_url; Swift aTestLaunchNeverCallsContainerURL, aNormalLaunchAsksForTheGroupContainer, theLaunchTakesTheGroupFolderFromSigning (part B) |
| Sessions by `sid` (INT-01.14) | each request is its own native message and a new connection; Larsal finds the session by `sid` | SafariRoute test_01 to test_03, test_05 to test_07 (hello, connect, status, the three popup frames, T17, T78), run on the shipped Safari package with no seam over idkey.js |

Known edges of "unchanged" (F-C2-06, F-C2-07, Info): a message that starts with U+FEFF reaches the socket without it (an NSString bridged to String loses it), and a reply frame that starts with EF BB BF is answered 44 (fail closed). The background sends `JSON.stringify` text and Larsal sends JSON, so neither occurs; the proposed INT-01.13 words state both. A nit in `wait()` (F-C2-04): `now()` is read twice, so a deadline passed between the two reads traps on UInt64 underflow (a crash of the app extension, which Safari reports as a failed message: fail closed).

## Registration: the app extension never registers on this Mac

| Evidence | Result |
|---|---|
| pluginkit -m -A -D -v, read only | Before and after each Verify step: `4d989fcc13900172da43c3ee2957e7975f5c59f101d7b4f54fcf128d6125331a`, no Larsal row. The same hash as the builder's native runs on the exact tree (Dec 8 00:43 to 00:54) and the lead's rehearsal (18:41 and 18:42), so part B's native lane (19:34 to 19:45) left the listing as it was |
| Debug's Larsal.app has no PlugIns | Part B's own Debug products: Larsal.app/Contents holds Info.plist, MacOS, PkgInfo, Resources and _CodeSignature, no PlugIns; LarsalSafari.appex lies beside Larsal.app (the builder's products-runfinal.txt shows the same: "Larsal.app/Contents/PlugIns: none") |
| The embed | Larsal's "Embed Foundation Extensions" phase (dstSubfolderSpec 13) has `runOnlyForDeploymentPostprocessing = 1`: only an install build embeds the appex (test onlyAnInstallBuildPutsTheExtensionInsideLarsal, ok in part B). The proof in a built bundle is carried to the owner-approved Release run (R2-9, F-1109) |
| RegisterExecutionPolicyException (C1-11) | The build's lsregister step was denied com.apple.lsd.modifydb and mapdb by the native profile (the builder's register-check.txt); nothing registers |
| The Verify's own conduct | No pluginkit -a, -e or -r, no lsregister, no Safari or its settings, no xcodebuild, no Release build, no listing or reading of the owner's ~/Library/Containers, ~/Library/Group Containers or Safari folders |

## The story's checks

| # | Check (plan/epics.md, E7-S7e) | Proof | Result |
|---|---|---|---|
| 1 | Larsal builds with the extension inside `Larsal.app/Contents/PlugIns/` | Debug: the appex is built with the Safari package (theSafariExtensionHoldsTheSafariBuild; part B's appex Resources equal build.py's Safari package) and the embed phase is install-only (onlyAnInstallBuildPutsTheExtensionInsideLarsal) | The embed in a built bundle is carried to the owner-approved Release run (R2-9); the rest Verified |
| 2 | The handler, with a test request and a test socket folder, relays one frame each way unchanged, answers 44 or 45 when Larsal is not reachable, and keeps no state | HandlerChecks 12 of 12 and HandlerSource 5 of 5 in the Verify's run (table above) | Verified; the known edges are Info rows, the test gaps a Low row |
| 3 | E7-S7c's hello, connect and status and E7-S7d's three popup frames pass through the Safari route against Larsal's socket (sessions by `sid`) | SafariRoute test_01 to test_08 on the shipped Safari package, against test_larsal's `Route::Safari` | Verified against the test Larsal (NEW-1: an ad hoc Debug Larsal.app has no team id and no Safari socket; E7-S5 with D7) |
| 4 | The popup pages in an offscreen WKWebView match the frames in light and dark | SafariParity 6 of 6 (changed pixels 0.000 to 0.020 % against the 3 % limit; parts with equal tokens 17 of 17, 21 of 21 and 11 of 11; largest box offset 0.9 pt against 2 pt; controls in tab order as in the mockup) | Verified |
| 5 | Tests launch hidden (rule 10) | The harness runs under the driver's window guard, never ordered front; the native lane's window rows (part B) | Verified |
| 6 | LD-332 (3), F-258: a test launch never calls `containerURL` | aTestLaunchNeverCallsContainerURL and theLaunchTakesTheGroupFolderFromSigning (part B), test_a_test_launch_never_calls_container_url (Verify's run) | Verified |
| 7 | R3-1 (INT-11.6 as ruled) | SafariPackage test_r3_1_only_the_safari_package_stores_the_identification_key_wrapped and test_r3_1_each_packages_identification_key_under_jsc; SafariRoute test_10 (the shipped key: X25519, extractable false, usages deriveKey only; no export form works; the record's shape); the Verify's reading and builds above | Verified |
| 8 | R3-2's CSP test and the cost sentence; test_09 the tripwire | test_r3_2_…csp…, test_09 (Verify's run); the INT-11.6 words in proposed rows | Verified; the Medium row is open by ruling |
| 9 | Carried: the run in real Safari and V-INT01-2 | Needs a team id (D7) and the owner's go ("Allow unsigned extensions" changes the owner's Safari settings) | Carried open |

## Mutants, rerun by Verify

Three, each in a private copy (`git archive` of 82449bc from the Verify's clone: extension, macos, design/option-a, Cargo.toml, the word list, spec/integrations), run against the named tests, the copy deleted after its result.

| Mutant | Change | Tests | Result |
|---|---|---|---|
| v1, k01: the made key kept in a global | idkey.js `made()`: `globalThis.__made = pair;` after `generateKey(X25519, true, ['deriveKey'])` | SafariPackage (3), SafariRoute test_01 and test_10 | **Survived**: 'Ran 5 tests in 17.603s', OK. Checker 2's k01 again: no test looks for the extractable made key after the wrap (the Low test-gap row) |
| v2: R3-1's WRAPPED given to the Chrome package | build.py `WRAPPED = ("safari", "chrome")` | SafariPackage (3) | **Red**, 2 of 3 fail: test_r3_1_only_the_safari_package_stores_the_identification_key_wrapped (`('safari', 'chrome') != ('safari',)`) and test_r3_1_each_packages_identification_key_under_jsc for the Chrome package (`'scheme wrapped'` where `'scheme pair'` is wanted) |
| v3: the CSP lets in a blob: child | manifest.json.in's `extension_pages`: `script-src 'self'; object-src 'self'; child-src 'self' blob:` | test_r3_2_the_safari_packages_csp_lets_in_no_remote_eval_or_inline_script | **Survived**: 'Ran 1 test in 2.285s', OK. Checker 1's m06 again (F-C1R3-02 = F-C2-05's Low row); Checker 2's seven other CSP mutants went red |

The Builder's 23 of 23 and the Checkers' tables stand (Checker 1: route and swiftc halves, m10, m11 and m13 survive; Checker 2: 15 mutants, 10 red, k01, k02, k12, h01 and h05 survive).

## The Checkers

| Round | Checker 1 | Checker 2 |
|---|---|---|
| 1 (head d58cbae) | REQUEST_CHANGES, C1-01 to C1-13 | — |
| 2 (head 7741f33) | REQUEST_CHANGES: C1R2-01 blocking (X25519 read back as null), C1R2-02 to C1R2-11 not blocking | — |
| 3 (head 4cbc085c) | APPROVE_EXACT_CANDIDATE (second start; the first stopped INCOMPLETE for power): own WKWebView route run and the Builder's 36 ok, PackageChecks 12, 9 route and swiftc mutants (6 red, m10, m11, m13 survive) | Sensitive, APPROVE_EXACT_CANDIDATE (two starts): 36 ok on the shipped package, R3-1 as crypto in WebKit, probe 2 (the handler as a boundary), a Release compile of Signing.swift, 15 mutants (10 red, 5 survive) |

## Checker notes and carried items, judged

| Note | Real? | Where it goes |
|---|---|---|
| F-C1R3-02 = F-C2-05: `lets_in` ignores child-src | Real, Low. The Verify's v3 (`child-src 'self' blob:`) passes the CSP test. A blob: worker runs only script already in the origin, so it adds no way in by itself | Findings row, open: the next story that edits test_safari.py or the Safari CSP |
| F-C1R3-03 = F-C2-01: a record of the other shape strands `identification()` at null | Real, Low. No package has written such a record (the Safari package is new); the switch R3-2's row plans would | Findings row, open, target the story that closes the Medium row (replace or migrate first, with a test); the INT-11.6 words say what happens meanwhile |
| F-C1R3-04: nine state inputs the "keeps no state" check does not refuse | Real, Low (a test gap; the handler keeps no state by reading) | R3-5's Low row, widened to name all nine; open, the next story that edits the handler or HandlerSource |
| F-C1R3-06 with F-C2-03 and F-C2-04: m10, m11, m13; k01, k02, k12, h01, h05 survive; `now()` read twice | Real, Low (test gaps; the code does none of these). The Verify's v1 (k01) passes SafariPackage, test_01 and test_10. F-C2-04 is a nit in the same row | One findings row, open, the next story that edits the handler, idkey.js or test_safari.py |
| F-C1R3-05, F-C1R3-07, F-C2-08 (alias, exit 0, unclosed pipes) | Real, nit | One row, open, the next story that edits extension/test/ |
| F-C1R3-08: test_10 makes the key itself | Real, Info: it calls the shipped `identification()` | Closed |
| F-C1R3-09: the Builder's heavy steps on battery below 40 % | Real, Low, process | Closed as a record: the run of record and the Verify's steps ran under the rule |
| F-C1R3-10: CSS transitions in a never-front WKWebView | Real, Info, a harness artifact | Closed |
| F-C2-02: Web Inspector left out of R3-2's list | Real, Low | Closed by the INT-11.6 words in this landing's card edits |
| F-C2-06, F-C2-07: the BOM edges | Real, Info, unreachable, fail closed for replies | Closed by the INT-01.13 words in this landing's card edits |
| F-C2-09: `ours()` checks names only | Real, Info, no added reach | Closed |
| F-C2-10: Checker 2 listed names in the owner's Library | Real, Info, process | Closed as a record; the rule stands |
| R3-2 (Medium) | Real | Open, by ruling; tripwire test_09 |
| R3-5 (Low) | Real | Open, widened by F-C1R3-04 |
| R3-6 (Info) | Real | Open: E7-S7f runs the Chrome browser suites at its base 82449bc and at its end; the test-browser round (LD-626) |
| NEW-1 | Real, Low | Open: E7-S5 with D7 |
| NEW-2 | Real, Low | Open: the lead's next guarded-tool round |
| NEW-3 | Real, Low | Open: the owner-approved Release run |
| NEW-4, C1-11 | Real, Info | Closed: nothing registers (pluginkit unchanged) |
| F-258 (Swift half) | Fixed | Tests ok in part B and in the Verify's run; F-258's fix proof gets a line |
| F-1110 | Fixed | everyOtherWayToTheSchemeIsFound ok in part B |
| F-467 | Real, Info | Carried to the run in real Safari |
| R2-9's Info rows | The embed proof: carried to the Release run. INT-11.43's card change: adopted in this landing's card edits. RegisterExecutionPolicyException: closed |
| Round 2's 17:14 marks slip | Real, process | Closed as a record |
| NEW-5 / R2-1's root cause | Answered by R3-1 | No row of its own; the Medium row holds the WebKit limit |

Nothing Critical or High is open.

## Limits of this signature

1. **The test Larsal.** Every route test ran against test_larsal's `Route::Safari`, not Larsal.app (NEW-1).
2. **No real Safari.** The extension ran in an offscreen WKWebView of this Mac's WebKit (21624.5.1.11.3, macOS 26.7.4) with the real handler class; Safari's own native-messaging path, its limits (V-INT01-2) and its toolbar (F-467) wait for a team id and the owner's go.
3. **No Release build.** The embed in PlugIns, the Release entitlements (NEW-3) and h01's Release behaviour are proven by reading and by Checker 2's Release compile of Signing.swift only.
4. **No Chrome browser suites** on this tree (R3-6); E7-S7f runs them at 82449bc.
5. **One run** of each Safari suite by the Verify; three mutants, not the Builder's 23.
6. **Card words** are proposed with this signature and written by the lead; until then INT-11.6, INT-01.13 and INT-01.28 lag the code.

## Evidence

| What | SHA-256 |
|---|---|
| Round 3 fix.patch, round3.patch, e7s7e-r3.bundle, source-seal.json | `6d1e99ae5ae3c1d6b79feebd78ade0574b1b4c48193e1b15cc1abc8a8c0ec9ca`, `acc691ff32dd5347a6677d7b6ae52993de6858985ce8083216c61cb43104df02`, `ba44f32f11eaa3cc990c2ff79c929a33e6b1a6afab157c94c8def8980c287763`, `837e349f97c8cc77c5d5153d8b57bb5892de14ab6817da4558fab69e65cc4da7` |
| Round 3 proposed-cards.md, proposed-LD.md, proposed-findings.md, CANDIDATE-NOTES.md, MUTANTS.md | `f329242b26996eaff3976a7defdb4655a6db2fa30181172264345faca008d347`, `b1c0083a68be75af51c0331f7ef91e4dae94d34c6c7188eeecaaf6bd3d61040b`, `fdf0b9ec57035a920734871de8eb70e8d61a6c9b88c5f8963bb0a2bf520bc0c4`, `a332553e15a27a46f43be3189cd2d057670e45db91f4b2244014843258030059`, `bd3ed8b640249f31237f7431b59e5d6c4d4b1da6880e10cebc3598998bc24826` |
| Checker 1: C1-REPORT-second-start.md, C1-REPORT.md, FINAL-SEAL.json, journal-results.jsonl (results-r1208b) | `98f91501021f355a72d58dbb27152d9227809bdae78b41e0d26bf4e47612c0e4`, `1cd3e49af42d5723d28449f7fb087a81a351ec8b0f243a45b74a64a581408122`, `af009bee625c4a3feed64402dd7a7b952e70ac8418297e913d6b64232447ed6c`, `6bc8ae0afd33920f3f084b2f3323dce4df5fd2bedae54fe6747f5c52bb2f7f4c` |
| Checker 2: C2-REPORT-start2.md, C2-REPORT.md, FINAL-SEAL.json, journal-results.jsonl (results-r1208c) | `ff999b8a0790bcb67688b27bbaea9945522a11bb2bbea89f34c58564415af30e`, `9ca70adc67c945269f2af75b744eeb2c8265192b68e43b4c8280f3010642214e`, `8848ab35f18bca21c2abef591f21c6931d64ee72813e9fbf8deb72cb26172fd0`, `8be4754dc5aedf82b854e521c9bc84150cb3323d0e70df7a8915560a9a7b4b7a` |
| Rulings r2-rulings.md, r3-rulings.md; lead-rows.md | `fbe881cea4bcf7b8f26a6d8c8357bc89180120d20ae5f088f295c98476014579`, `905cb223dc071c7e541597a0f9d97ef9d9d88db59e09464502d2b9eaa8632489`; `3c241efeaf0dd0fd0ed19c62aac03aef662e6ab8bbee0dc46487b9e0ab72eb9c` |
| Part A summary.txt, summary.json, test-names.json, run.json, run-start.json | `3560c57fb96d83cb5c6519cacbc648772c88c65795b20d2f0fcffadcfaa66be6`, `29dd7d8596b04513a6a41999abb315836828452643617799d831bb30efe8f271`, `e8c4f4e949898d675d7765a7e514bfafee9b06dacfd26fc74be3bb9f7dc0b981`, `07413afb2f84b6c3bcbdc2568562fcfba84f67e43bdfdb9a4dad2b02ee280a30`, `de6c1ad58fd8c53978dd1d2763912be43b1babb0714626c90c294904bc3e7946` |
| Part B summary.txt, summary.json, test-names.json, run.json, run-start.json | `b622dc028c436d2c86b12723faf7d1959625418ec5aa83ba9518bf8b7bc6ed74`, `8b925591ec3f085121779f5912db3392f6625968c516b7f2dd9c7bbad39263a3`, `eb23c5ce3969efdc3c9de56bb311a961d2eec34404ea7681ad37fe249fede66a`, `aeddda9bec4ee013034c53773944a303208999cc2892d8d7da32460a198a12f0`, `c76a56caf8c0b10538cae1ae185896d8e1759db6468650fd04fa2469fa575a0b` |
| Baseline test-names-d0baf3b.json; waivers-m39.json; rehearsal.txt | `c9fc9c0e83a1a5cd9f56b446abfa1e7afe218ccbd767890e4513b12ea5b17be4`; `72e59a576d38df2d94421b0bae98403069b9ad80bc33100e7529a5a200117645`; `4ab8dea17712944b846994615a9d2698476dfa16fbc739bb4adb79fabb6560c2` |
| The Verify's logs and builds | In its seal: /private/tmp/larsal-m39v-e7s7e-d579ceDz/FINAL-SEAL.json hashes every file of its proof/ and proposed/; a copy is in larsal-checkpoints/resume-2026-11-06/builds/e7s7e-verify/ |

## Report end

- Story: E7-S7e.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E7-S7e-safari-web-extension.md`.
- Proof: commit `82449bceaf21ce6f28a974787acbe5a5fa6e1035`; run of record parts A (/private/tmp/larsal-gc-82449bc-cIDK, 2561.1 s) and B (/private/tmp/larsal-gc-82449bc-YO7J, 1270.0 s), both Overall PASS; the Verify's test_safari.py run 36 of 36 ok and PackageChecks 12 of 12; pluginkit unchanged.
- Open: R3-2 (Medium, by ruling), the other-shape migration, the CSP child-src gap, R3-5's state check, the test gaps, the nits (Low or nit); the embed and NEW-3 (Release run); real Safari, V-INT01-2, F-467 (team id, owner's go); the Chrome browser suites (E7-S7f); NEW-1 (E7-S5, D7); NEW-2 (tool round).
- Next step: the lead puts this page at `security/parity/E7-S7e-safari-web-extension.md` and, in one docs commit, sets E7-S7e's status line, writes the INT-11, INT-01 and epics words, adds the LD and findings rows, and runs the name guard.
