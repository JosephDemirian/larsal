# E20-S4 serving the web vault: Verify sign-off

Story: E20-S4 (plan/epics.md:614 to 616 at 1bf67172: its card, Checks and Status lines), with the lead's rulings (1) to (7) and launch words (A) to (D) (builds/e20s4/r1/note.txt, lead-at-launch.txt). Cards: WEB-02.1 to WEB-02.13 with T01 to T14; CRY-05.20 with CRY-05 T30; CRY-04.2; SYN-04.4; SYN-01.2, SYN-01.12, SYN-01.13; B14, B21, B22, B28, P16; LD-669, LD-865, LD-875.
Date: 2026-12-14.
Role: Verify. It neither planned, built nor checked the story. It proved from a private clone that the pick is the patch both Checkers approved, that the tables commit widens nothing, and that the three parts of the run of record stand. It built and ran the server's tests, the web folder (twice), the release server and the browser run itself at 1bf67172, undid 22 rules in private copies, and judged every Checker finding and carried row.

**Result: SIGNED WITH LIMITS.** All ten Checks of the story's card hold at 1bf67172. Nothing Critical or High is open for E20-S4; it leaves four Low and nine Info rows open, each with the story that takes it. The limits: the TEST release key only, the first page only, and T14's Mac side proven by hand. The commit also holds E19-S1, which this page does not sign.

With this story larsal-server can give out the web vault: the page where a user types the account password in a browser. It does so only when the admin gives four start settings: a web folder, the web origin, a certificate and its key. Before it opens its data folder or its port, the server checks in a fixed order: the settings, the certificate, the form of `release-manifest.txt`, Larsal's signature on it, the folder's entries, and the SHA-256 of each listed file. One fault stops the start with one plain line. After that every file is served from the memory it was checked in, with nine header fields on every reply Larsal writes. Without the settings the server answers as it did before.

## The whole difference

| Item | Result |
|---|---|
| Base | Main 3d89dabfde49a1b136aaa2d386bfd9de01781af0 (after m43). The reviews ran on cddc66d9afce28205f0696b94bd3128f45709754, candidate-m43's top; Main's later commits change records only |
| Commits | Six on Main, in order: E7-S7f's pick `da11136dab91cf8697adb44dc1b0adb509799a9a` (20 paths); E20-S4's pick `4a003abbadf05ab7e984dda6f0719a1fc7028dd9` (17 paths); E19-S1 round 2's pick `040c28f9b8c45591f72c1589619bd1c18adc1d36` (81 paths, **unsigned**, see below); the lead's two fixes `354d607151ef7b7f545c492c82cab161034fcc16` (two lane times of the guarded tool, 2 paths) and `20348320dd86ad47989b20913bc9ca67a3362db6` (tests/web02.rs only); the tables `1bf671722b6c19b98e5fc1418fbf78e4973fe5f5` (2 paths, tree 4f96f4f4466e1f12ac730d63e10853c8c69529ca). Author and committer of each is the owner; no trailer, no tool or agent word |
| The reviewed patch | Round 1's fix.patch, 99,599 bytes, SHA-256 `fb7ed1c4220eb83af5daaa6f296f234dab20e9e7d1928e4f7061962443399c4d`, 17 paths; head 270b10c745997566fda0b928e75fb015a858c240 on cddc66d9. Checker 1 and Sensitive Checker 2: APPROVE_EXACT_CANDIDATE, nothing blocking |
| Seals | The Builder's `88b645cc9b61c62c25a8e21c131d63faad84d2b5fa3c6308ac176abd3fbb3f6f`, Checker 1's `71d26d44506086eed3c18f750ea25ef0eb8b5ae7ae538dc6c14841bb38b151b2`, Checker 2's `507e0e002fb11a4d5b406d2541fc8946741a0eeee0a3678b15268a23d9b73cc3`: each the same in its root and its checkpoint copy, and each names head 270b10c7 |
| Patch on its base | In a private index on cddc66d9 the patch gives tree `72d5f14bb8ef5236b6c0e58e3ad938238be329d2`, the approved tree |
| The pick is the patch | The pick changes exactly the 17 paths. On all 17, blob, mode and change lines equal the approved ones, and no path needed a merge |
| Shared files | Of the 17 paths only two move again up to 1bf67172. tests/web02.rs: the lead's fix 20348320. scripts/repro-build.sh: E19-S1 adds its `--server` mode; the `--web` branch stays as approved (49 lines, SHA-256 `7e519cf8…`). E7-S7f changes none of them |
| Tables | 1bf67172 changes pins.json and routes.json only; programs.json, needs.json and native-expected.txt (`633 19`) are byte-identical to Main. routes.json has one move: scripts/check-server-blind.sh's SHA-256, `9bb6ac2e…` to `4aa367c0…`, the approved file's; no fuzz route is added. pins.json keeps its 69 rows: 35 pins in 34 rows move (larsal-ffi 31, larsal-server 2, larsal-browser 1, vendor 1), each for a path a pick or the named fix changed; all 187 pins equal 1bf67172's own objects; reviewed_commit is 20348320. No grant is added or widened |

## The run of record: 1bf67172, three parts

| Item | Part 1 `--part 1/3` (static) | Part 2 `--part 2/3` (rust) | Part 3 `--part 3/3` (native, docs, fuzz) |
|---|---|---|---|
| Root | /private/tmp/larsal-gc-1bf6717-tFSA | /private/tmp/larsal-gc-1bf6717-VVz1 | /private/tmp/larsal-gc-1bf6717-svjl |
| Overall | **PASS**, 0 failures | **PASS**, 0 failures | **PASS**, 0 failures |
| Commit and tree | 1bf67172, tree 4f96f4f4 | the same | the same |
| Tie to the part before | – | part 1's run.json `98965d4b…` and summary.json `ed859d1d…` | the same, and part 2's run.json `e40b4643…` and summary.json `620ddaeb…` |
| Tool | 23 files, equal in all three parts and to scripts/guarded at 1bf67172; no drift | the same | the same |
| Grants | 69 rows read, 0 withheld | the same | the same |
| Time of the 3,600 s cap (alarm at 3,540 s) | 1,040.2 s, no hold | 2,087.4 s, no hold | 1,404.1 s, hold 60.0 s |
| Lanes | static exit 0, 1,034.3 s: 19 of 19 steps | rust exit 0, 2,081.4 s | native exit 0, 776.7 s; docs exit 0, 206.5 s; fuzz exit 0, 450.3 s |
| Results | names PASS (12,803 files, 19 vault files by name only); unsafe 789 in 22 crates; advisories, bans, licences and sources ok; server-blind PASS: 142 packages, none of larsal-format, larsal-core, larsal-platform, larsal-ffi, larsal-sync, larsal-web | 6,432 passed, 0 failed, 175 ignored, 208 of 208 programs: workspace 5,050/0/142 (181), sync 955/0/26 (18), net 94/0/7 (2), release 288/0/0 (6), release-browser 45/0/0 (1). The 3 ignored tests run alone passed (9.487, 4.127 and 0.896 s) | Swift 633 of 633 in 101 suites, APP-09 19: both equal native-expected.txt. Docs 26. Fuzz: routes.json's 43 routes, each exit 0, no artifact |
| Crash reports | none | two, both on purpose: larsal-cli's fil02 (SIGQUIT) and `guard_child` | none |

Test names of the three parts together against m43's run of record (test-names-cddc66d.json, SHA-256 `9ea9c93e…`): 7,268 before, 7,285 now, **0 lost, 0 newly ignored**, 17 new. waivers-m44.json has no row. The 17 new names are all larsal-server's and are listed below. The Builder made no guarded run (there is no PENDING-RUNS.txt), so no withdrawn run had to be replaced.

## The story's tests by name

| Program (part 2) | Result |
|---|---|
| larsal-server's lib, 65 passed | new: `tls::tests::web02_3_given_chain_and_key_forms`, `web::tests::web02_2_web_origin_and_sign_in_origin_forms`, `web::tests::web02_8_t08_a_bad_signature_is_refused_before_any_other_file_is_read`, `web::tests::web02_8_the_test_release_key_is_the_demo_keys_public_half` |
| larsal-server's `web02`, 12 passed, 1 ignored | `web02_1_t01_without_the_settings_nothing_changes`, `web02_1_t01_some_of_the_settings_are_refused`, `web02_2_t02_web_origin`, `web02_2_a_sign_in_signs_the_origin_given_at_the_start`, `web02_3_t03_given_certificate`, `web02_3_t14_a_renewed_certificate_prints_its_fingerprint`, `web02_4_t04_t06_paths_types_and_bytes`, `web02_4_the_fonts_are_those_app_css_names`, `web02_5_t05_t13_every_kind_of_reply_has_the_header_fields`, `web02_9_a_file_over_its_limit_is_refused`, `web02_9_t09_the_check_at_start_refuses_a_changed_folder`, `web02_10_t10_served_from_memory`. Ignored by design: `web02_8_sign_a_built_web_folder`, the signing step, which Verify ran by hand |
| larsal-server's bin 1, e13s8 8, syn01 30, syn04 16, syn06 29 | all ok |
| larsal-sync, whose tests start the server in process | lib 165 passed (2 ignored); account_wipe, approval_wipe, c2_sync_ours, c2_sync_relay, c2_wipe_zeroing and drop_wipe ok |
| larsal-ffi in the sync lane | lib 783 passed (23 ignored), among them `e13s8::promise::e13s8_c1_09_r9_promise_places_match_the_table`, which reads web/ since this story |

## The story's Checks, one by one

The ten Checks of plan/epics.md:615. "Chromium" is the pinned headless build 1742560 (160.0.8158.0), run through extension/test/driver.py.

| Check | Result | Proof at 1bf67172 |
|---|---|---|
| 1. An in-process test on 127.0.0.1:0 reads WEB-02's headers on every response | VERIFIED | `web02_5_t05_t13_every_kind_of_reply_has_the_header_fields` reads 15 replies of nine statuses, and `web02_4_t04_t06_paths_types_and_bytes` reads every row of WEB-02.4. Verify turned the web vault on for the servers of all of larsal-server's tests in a private copy: of 1,737 replies, 1,676 hold the nine fields, each once and with the card's exact value, over 18 statuses; none holds only some. The other 61 are hyper's own bare 431 (4, the card's exception) and the replies of servers that those tests start without the web vault (57) |
| 2. One changed byte in a served file, or a file the manifest does not list, stops the start with a plain message | VERIFIED | `web02_9_t09_the_check_at_start_refuses_a_changed_folder` (the first and the last byte of each of the 13 files, then unlisted files, a folder, links). Verify's probe of the server binary: 80 starts with one flipped bit at a random place of a served file, each refused by that file's name; four extra files (x.txt, .DS_Store, App2.js, a name with a line feed), an extra folder, an empty fonts folder, app.js missing, app.js as a link to the right bytes, app.js with a capital first letter, and 13 faults of the manifest, each with the card's message. Four starts with two faults at once follow the card's order |
| 3. Each of WEB-02 T08's six bad signatures stops the start (CRY-05 T30, LD-669) | VERIFIED | `web::tests::web02_8_t08_a_bad_signature_is_refused_before_any_other_file_is_read` (the six, six more and no signature file). Verify's probe of the binary: 16 bad signatures (the six, the sixth in two kinds, eight more, and no signature file), each with exit status 1, `MSG-WEB-START-SIGNATURE`, only the manifest and the signature touched, no data folder and nothing listening. Two good ones start |
| 4. After a restart with a renewed certificate the server prints its fingerprint; a pinned Mac and a new Mac with an older kit show `MSG-SYNC-CERT-CHANGED` (WEB-02 T14) | VERIFIED, the Mac side by hand | `web02_3_t14_a_renewed_certificate_prints_its_fingerprint`. The Mac side: Verify ran the Builder's t14.rs with Larsal's real sync client in a private copy, 1 passed: both Macs show the message, the server read 0 requests of 2 connections, and the kit with the new fingerprint restored and synced. Its permanent test is carried to E20-S7's part 3 |
| 5. `vault.wasm` is served as `application/wasm`, and a wrong `integrity` makes the page refuse it | VERIFIED | `web02_4_t04_t06_…`; Chromium: the type on the reply, and with a wrong value `MSG-WEB-CODE-LOAD-FAILED` and no wasm compiled |
| 6. `index.html` has `Cache-Control: no-store` | VERIFIED | `web02_4_t04_t06_…`, for `/` and `/index.html`, with no `ETag` and no `Last-Modified` |
| 7. In headless Chrome an inline script, `eval` and a string given to `innerHTML` are blocked (CSP and Trusted Types) | VERIFIED | Chromium: 18 attempts, each blocked. The control, the same page with no header fields: each of the 18 runs |
| 8. Two clean builds give the same SHA-256 for `vault.wasm` and the manifest (as AT-J04) | VERIFIED | Verify's two builds in folders of different length: every file equal, and equal to the Builder's files on its own base (table below) |
| 9. The P16 check still passes | VERIFIED | Part 1: "142 packages, none of larsal-format, larsal-core, larsal-platform, larsal-ffi, larsal-sync, larsal-web"; Verify's own run says the same |
| 10. Headless Chrome reaches the served page on `https://site-a.test:<port>` with E7-S7b's test certificate and no certificate error | VERIFIED | Chromium: every reply over TLS 1.3 with X25519MLKEM768, state "secure", the certificate for site-a.test. Control: without the flag that names this certificate's key the browser refuses it |

## WEB-02's test cases

| Case | Result | Proof at 1bf67172 |
|---|---|---|
| T01 off, partly on | VERIFIED | `web02_1_t01_without_the_settings_nothing_changes`; `web02_1_t01_some_of_the_settings_are_refused` (all 14 partial sets, and a start without `--origin`); the release binary without the settings gives 404, 404, 200 and none of the web vault's own fields |
| T02 origin | VERIFIED | `web02_2_t02_web_origin` (the seven bad origins); Chromium: a registration's `rpIdHash` is SHA-256 of `site-a.test` (`b2c06275…`), and another RP ID gives SecurityError |
| T03 certificate | VERIFIED | `web02_3_t03_given_certificate`; Chromium: no certificate error; t14.rs: the Mac client pins the given certificate |
| T04 paths, T06 no caching | VERIFIED | `web02_4_t04_t06_…`; the probe: 45 other paths give 404, 50 requests with another method give 405 with `Allow: GET`, a `Range` field changes nothing, and two replies on one connection hold the nine fields each |
| T05 headers | VERIFIED for this story's page; the full run over E20-S8a's pages is carried | Checks 1 and 7; a frame on another site is refused by `frame-ancestors 'none'` |
| T07 integrity | VERIFIED | Chromium, each folder signed again: a wrong value for app.js (it does not run, the static text stays), a wrong value for vault.wasm (`MSG-WEB-CODE-LOAD-FAILED`), no value on the script tag (blocked by `Integrity-Policy`) |
| T08 manifest and signature, CRY-05 T30's release part | VERIFIED | Check 3; the manifest equals what `shasum -a 256` prints; the signature is 3,373 bytes; `web02_8_the_test_release_key_is_the_demo_keys_public_half`. T30's license part belongs to the teams server's story |
| T09 check at start | VERIFIED | Check 2; `web02_9_a_file_over_its_limit_is_refused`; `web02_4_the_fonts_are_those_app_css_names` |
| T10 from memory | VERIFIED | `web02_10_t10_served_from_memory`; the probe: 45 replies (15 as started, 15 after every file of the folder was overwritten, 15 after the folder became a link to /etc), each with the manifest's SHA-256, its type and the nine fields; no file of the folder is touched after the start |
| T11 reproducible | VERIFIED | Check 8 |
| T12 notice | VERIFIED in headless Chromium; the `WKWebView` half is carried | The words are WEB-02.12's, whole and visible without a scroll at 360 and 1280 pixels; also with JavaScript off and with WebAssembly off |
| T13 never sent | VERIFIED | `web02_5_t05_t13_…`: no `Set-Cookie`, no 3xx, no `Access-Control-Allow-Origin`; `/fonts` gives 404 |
| T14 a new certificate | VERIFIED but for the page's clause | Check 4. The page adding a browser with an old kit needs E20-S8a's pages |
| SYN-01 T24 web vault on | VERIFIED | T03, T04 and T06 above |
| CRY-05 T01 inventory, due again after this story | VERIFIED | Run by Verify (V-6): 289 files, every call site on a row U1 to U32. m44 changes tls.rs (U9, U10, U12), web.rs (U25), two test files and scripts/repro-build.sh (a hash only) |

## The page that takes the password: the sensitive rules

| Rule | Code | Proof at 1bf67172 | With the rule undone |
|---|---|---|---|
| No byte is served that the signed manifest does not name with its SHA-256 | web.rs:225-245: each listed file is read once, hashed, and those same bytes are kept; `Site::file` (:132-138) finds a file by its exact name in memory | The probe asks 45 times for the page and its files, before and after every file was overwritten and the folder was swapped for a link: each reply has the SHA-256 that the signed manifest names | `from-disk`: `web02_10_t10_…` and `web02_4_t04_t06_…` red. `path-any-case`, `path-trimmed`, `path-decoded`: `web02_4_t04_t06_…` red |
| No other file is read before the signature verifies | web.rs:209-222: manifest, signature, then entries and files | The test counts reads: only the manifest and the signature. The probe watches the binary itself: it lists the folder once to see that it is there, then takes the manifest, the signature, the folder's entries, and each listed file once, in the manifest's order | `signature-after-files`: `web02_8_t08_…` red. `entries-before-signature`: `web02_9_t09_…` red |
| Each of T08's six bad signatures stops the start | web.rs:213-220 with `pq::composite_verify`: both halves over the label, this server version and the manifest | Check 3 | (as above) |
| A release build holds no TEST key and refuses a folder signed with it | web.rs:39-42: the key is there only with `test` or `test-seams`; a release build holds an empty one | Verify's release build (3,905,040 bytes, `dfd6cfc1…`): `MSG-WEB-START-SIGNATURE`, no data folder, nothing listens; 0 of the key's 62 pieces of 32 bytes are in it, 62 of 62 in the test build. Zeros, an empty and a one-byte signature are refused too | `key-in-release`: red: that release server holds 62 of the 62 pieces and starts on the folder signed with the TEST key |
| A key file that the group or others can read or write is refused | tls.rs:134, `mode() & 0o066` | `web02_3_t03_…` (0644); the probe started the binary with each mode from 0600 to 0677: the 60 with a read or write bit for the group or others are refused, the other four (0600, 0601, 0610, 0611) start, and so does 0400; the release build refuses 0640, 0620, 0604, 0602, 0644, 0666 and 0660 | `key-mode-none`: `web02_3_t03_…` red. `key-mode-others-only` and `key-mode-reads-only`: `tls::tests::web02_3_given_chain_and_key_forms` red (V-2, with the lead's correction); the probe shows that the code is right at every mode |
| The key's bytes stay in wiped buffers, in no log and in no error text | tls.rs:137, :214-226: `SecretBytes` throughout; the messages are fixed words | Verify's test reads each heap block as it is freed and looks for the key's text, its DER and its number in both byte orders: a PKCS#8 key leaves none of them in 49 blocks (none in 21 on a refused start), and the control finds them all. Ten broken, wrong or missing key and certificate files give the one fixed message, with no path and no piece of the key in it. A SEC1 key leaves its number in blocks that the TLS library frees, and the working form that ring makes of a key was not looked for (V-1) | `key-in-the-log`: three tests red. The same measure with a plain buffer put in: red |
| The nine fields stand on every reply, errors and `/v1/` included | http.rs:213, one `protect` around every answer, before the log line | Check 1; the probe: 11 replies of eight statuses (200, 400, 401, 404, 405, 413, 414, 431), then 429 for the sign-ins after 10 and for served files after 200 reads, each with the nine fields. hyper's own replies to a broken head are bare 400 or 431, with no body | `header-left-out-of-errors`, `-of-429` and `-of-the-api`: red in `web02_5_…` |
| The log names a served file only as `web` | http.rs:282 | `web02_4_t04_t06_…`; the probe: 34 log lines name only `web`, `not_found` and `health`; no file name, path, query, header, body, host or piece of the key is in them | – |
| larsal-server links no crate that can open a vault | scripts/check-server-blind.sh, its pattern with `web` | Check 9 | `blind-web` and `blind-web-alone`: red; the second is red only because of the new word |

## The lead's two fixes

**20348320, E20-S4's tests (Verify is its independent check).** It changes crates/larsal-server/tests/web02.rs only, 22 lines added and 5 removed, and no test is lost.

| Finding | What the fix does | With the rule undone |
|---|---|---|
| C1-01: a test connected to a free port that another test could take | The connection is gone; the binary's end, its empty standard output and the missing data folder stay checked, and an ended process listens on no port. 12 passed in part 2, in Verify's build and in the mutants' control | – (a flaky step, not a rule) |
| C1-02: the order of the start was held by no test | Two folders with two faults each: a bad key and no manifest give `MSG-WEB-START-CERT`; `x.txt` and a bad signature give `MSG-WEB-START-SIGNATURE` | `certificate-after-manifest`: red at line 651. `entries-before-signature`: red at line 656 |
| C1-05: nothing held that a start without `--origin` signs the server's own address | A full set of settings without `--origin` gives "the web origin must name this server's host and port" | `origin-stands-in` (the web origin stands in for a missing `--origin`): red at line 237 |

**354d6071, two lane times of the guarded tool.** It is the other Verify agent's to check. It changes none of this story's files, and all three parts ran with it.

## Verify's own runs

One private clone at 1bf67172, untouched, and three private copies for the Rust mutants, the script mutants and t14.rs. Cargo ran offline, `--locked`, with 3 jobs, under the guard profiles with only root paths changed, and from an empty cargo home. Every heavy step went through the side lane on AC power at 100 %, powermode 0, beside other runs (the load was 14 to 25), so no figure here is a timing of record. Nothing was downloaded. The browser run, the key forms, the release check and the script mutants use the Builder's tools with Verify's paths; each has its own controls. The probe, the Rust mutants, the freed-memory test and the recomputation of the run are Verify's own.

| Step, 2026-12-14 | Result |
|---|---|
| larsal-server's tests, 08:17:43 to 08:20:08 | web02 12 passed and 1 ignored, e13s8 8, syn04 16, syn06 29, syn01 30, lib 65, bin 1: 161 passed, 0 failed. Test server `60cde08b02aa9d1d0cb4743bf778267ec2b5f6e273bb0174ee9017902e8a1279` |
| Release build, 08:19:42 to 08:20:41 | larsal-server 3,905,040 bytes, `dfd6cfc14767d0abf506888830a38354db3597d4b7c7ecc632fe95da0ac525cb` |
| `scripts/repro-build.sh --web` twice, 08:21:10 to 08:22:31 | Both folders equal in every file and in BUILDINFO; WEB-01 T03 (`abi`) RESULT PASS in both. The standard library is the pinned wasm32 sysroot (MANIFEST.json `4fa7d1cf…`, its 54 files compared first: equal) |
| Headless Chromium on the first folder, 08:43:02 to 08:44:22 | RESULT PASS, 24 of 24 checks. Both pictures looked at: the title and the whole notice are visible at 360 and at 1280 pixels |
| The probe of the server binary, 09:10:00 to 09:10:12 | RESULT PASS, 94 of 94 checks on the test build's binary `60cde08b…` |
| The release binary and the forms of a key file, 08:29:20 to 08:29:26 | release-check 3 of 3, release-more 12 of 12. Key forms 8 of 8: PKCS#8 and PKCS#1 (RSA), PKCS#8 and SEC1 (P-256) start and present their certificate; a key under a password (two forms), another certificate's key and an X.509 version 1 certificate are refused |
| t14.rs with Larsal's real sync client, to 08:28:39 | 1 passed |
| Freed memory of the key file, the web vault on for every test, and the Rust mutants, to 08:26:28 | As in the tables here |
| The script mutants, 08:29:36 to 08:34:03 | 6 of 6 red |
| The web mode with its folder typed in another letter case, 08:33:22 to 08:33:58 | It ends with 0 and with another vault.wasm: 814,978 bytes, `9bb3029c…` (V-8) |

The served files of both builds, equal to the Builder's:

| File | Bytes | SHA-256 |
|---|---|---|
| vault.wasm | 813,042 | `7be3dcfe48379b3d42dd96834f16b6dda48d947c22f975e70a19ddcec27156ac` |
| index.html | 1,358 | `50fbef2ad8e1fe240ce67057260bec0cd2370cdda7e2d838501d49256b99eb07` |
| app.js | 1,669 | `20ad1580674823d44e361ec5808bde0981f648bdd32abc1cc70da3e6bde403d9` |
| app.css | 491 | `9076a49d22fa2a929c0a937104ddd275d1f939ad02e708703e60c129eba0488d` |
| release-manifest.txt | 301 | `5868f1241fac21e93d0dc09c549095cf7dee54c93a43538d12195d0b503075c2` |

Mutants, each alone in a private copy, put back after each run. The controls, the same copy with nothing undone, are green: web02 12 of 12, lib 65 of 65.

| Mutant | What it changes | Its named check | Result |
|---|---|---|---|
| signature-after-files | The signature is verified after every listed file is read | `web02_8_t08_a_bad_signature_is_refused_before_any_other_file_is_read` | **red** |
| from-disk | A served file is read from the folder at each request | `web02_10_t10_served_from_memory` | **red**, and `web02_4_t04_t06_…` |
| path-any-case | A path is compared without its letter case | `web02_4_t04_t06_paths_types_and_bytes` | **red** |
| path-trimmed | A slash behind a path is cut off | the same | **red** |
| path-decoded | `%61` in a path is read as `a` | the same | **red** |
| header-left-out-of-errors | `X-Content-Type-Options` is left out of the error replies | `web02_5_t05_t13_every_kind_of_reply_has_the_header_fields` | **red**, and `web02_4_t04_t06_…` |
| header-left-out-of-429 | `Referrer-Policy` is left out of a 429 alone | the same | **red** |
| header-left-out-of-the-api | The CSP is left out of `/v1/`'s JSON replies with 200 | the same | **red** |
| key-in-the-log | The key file is printed at the start | `web02_9_t09_…` (standard error is exactly the one message) | **red**, and two more tests |
| entries-before-signature | The folder's entries are checked before the signature | `web02_9_t09_…`, line 656 | **red** |
| certificate-after-manifest | The certificate is checked after the manifest | `web02_9_t09_…`, line 651 | **red** |
| origin-stands-in | The web origin stands in for a missing `--origin` | `web02_1_t01_some_of_the_settings_are_refused`, line 237 | **red** |
| key-mode-none | No mode of the key file is refused | `web02_3_t03_given_certificate` | **red** |
| key-mode-others-only | A key file that the group can read or write is taken | `tls::tests::web02_3_given_chain_and_key_forms` | **red**, in the lead's run; Verify ran tests/web02.rs only, which stays green (V-2) |
| key-mode-reads-only | A key file that the group or others can write is taken | `tls::tests::web02_3_given_chain_and_key_forms` | **red**, in the lead's run; Verify ran tests/web02.rs only, which stays green (V-2) |
| key-through-a-plain-buffer | The key file's bytes pass through a plain buffer | Verify's freed-memory test; no repository test looks at it | **red** |
| remap-dropped | The web mode maps neither the tree nor cargo's home | The mode's own search for build paths | **red**: "the files above hold a build path" |
| link-step | vault.wasm is linked without scripts/web-jsc.sh | The mode's WEB-01 T03 (`abi`) | **red**: a tenth export |
| integrity-order | index.html gets app.js's value before app.js is final | Chromium's run | **red**: app.js is refused and the page stays at "Opening Larsal…". The web mode itself ends with 0 |
| blind-web | larsal-server depends on larsal-web | scripts/check-server-blind.sh | **red** |
| blind-web-alone | The same, with larsal-web's own edge to larsal-format cut | the same | **red**; the check without the new word passes |
| key-in-release | The TEST key's public half is in every build | release-check | **red**: that server holds the key and starts on the folder signed with it |

## What the run of record does not cover

| Not covered by a guarded step | What proves it instead, at 1bf67172 |
|---|---|
| The web mode of scripts/repro-build.sh (no guarded step builds wasm) | Verify's two builds in folders of different length, and the script mutants |
| The page in a browser | Verify's headless Chromium run through extension/test/driver.py |
| The release binary and the TEST release key | Verify's release build and its steps against it |
| The forms and modes of the key file beyond the tested ones | Verify's runs of the release binary, and its measure of what is left in freed memory |
| Larsal's real sync client after a renewed certificate (T14) | Verify's run of builds/e20s4/r1/proof/t14-mac-client/t14.rs in a private copy; the test itself is carried to E20-S7's part 3 |

## Checker notes, judged

The lead's rulings are in builds/records-m44/lead-rows.md, E20-S4's block (e). Verify follows them, and disagrees on one: C1-12.

| Note | Real? | Where it goes |
|---|---|---|
| C1-01 (Low): T09 could go red with nothing wrong | Yes, in the test only | Closed by 20348320 |
| C1-02 (Low): two places of the start's order had no test | Yes; the code was right | Closed by 20348320; each undone rule is red |
| C1-03 (Low): the header test reads nine statuses | Yes; the code is right (1,676 replies of a server with the web vault on, all nine fields on each) | Open row to E20-S5, which changes these routes |
| C1-04 (Low): no test notices when the web vault's main limit leaves the page | Yes; today's words are the card's | Open row to E20-S8a, WEB-02 T12 as a standing test |
| C1-05 (nit): no test started the web vault without `--origin` | Yes; the code was right | Closed by 20348320; the undone rule is red |
| C1-06 and C2-03 (nit): six small rules of the start that no test holds (both name the manifest's limit) | Yes; the code is right in all six | One open Info row to E19-S2 (V-2 left out: the lead's correction, under Verify's own notes) |
| C1-07 (nit): a host with a dot behind it is refused with the wrong reason | Yes; the refusal is right | Open Info row to E19-S2 |
| C1-08 (nit): a sentence of spec/research/browser-and-web.md:221 is out of date | Yes | Closed by card edit 12 of the proposed rows |
| C1-09 (Info): the Builder's findings file repeats rows that exist | Yes: seven of them | Closed by the proposed rows: F-961, F-1309, F-1310 and F-1314 closed and F-1342 brought up to date in place; F-1343 and F-1344 already name E20-S8a and E20-S8b and stay as they are |
| C1-10 (Info): other build variables of the caller reach the web mode | Yes, by reading | Open Info row: before the public release |
| C1-11 (Info): the TEST key's absence from a release build has no standing check | Yes, and answered | No row: the server mode of scripts/repro-build.sh (:318-321, E19-S1) refuses a server that holds the key. That mode is not signed yet |
| C1-12 (Info): driver.py's last look can stop a clean browser run | Yes, and closed in this commit | No open row. E7-S7f's pick changes `service_rows`. The real log line that stopped Checker 1's run counts against the run 5 times of 5 with the old driver and 0 of 5 with this commit's, while a status item, a process handle and a pid key still count. The lead's ruling sends it to E7-S7j as an open row |
| C2-01 (Low): a web file is looked at and then opened by its path | Yes: a FIFO put there in between makes a start wait for ever; a link put there is followed. No wrong byte can be served | Open row to E19-S2: open once with O_NOFOLLOW and O_NONBLOCK, then judge the open file |
| C2-02 (Low): the start line names 127.0.0.1 although `--origin` is given | Yes | Open row to E19-S2 |
| C2-04 (Info): the Builder looked only at the top of Xcode's plug-in cache | Yes, in the notes; Checker 2's compare of the whole tree answers it | Closed, no row |
| C2-05 (Info): the sysroot's files are not compared with the manifest that BUILDINFO names | Yes; the 54 files are equal today | Open Info row to E14's release steps |
| C2-06 (nit): the search for build paths goes on when grep itself fails | Yes; it has not happened | Open Info row to E19-S3, both places |

The Builder's proposed-findings.md has ten rows. Four close old rows (the build paths, the export list, check-server-blind.sh's list, the comment in tls.rs); three are old rows that stay (F-1342, F-1343, F-1344); three are new: T14's Mac side, the checks that wait for the pages, and the release key.

## The open and carried rows

| Row | Severity | Safe to leave open? |
|---|---|---|
| The header fields on 201, 204, 304 and other replies have no test (C1-03) → E20-S5 | Low | Yes: one `protect` stands around every answer, and 1,676 replies were read with it |
| The main limit's words have no test (C1-04) → E20-S8a | Low | Yes: the page's words are the card's, and E20-S8a rewrites that page |
| A web file is looked at and then opened by its path (C2-01) → E19-S2 | Low | Yes: only someone who can write to the web folder can do it, the SHA-256 or the signature still decides, and nothing listens meanwhile |
| The start line names the wrong address with `--origin` (C2-02) → E19-S2 | Low | Yes: no secret is at risk; a Mac added by that address gets 401 |
| Rules of the start without a test (C1-06, C2-03; V-2 left out by the lead's correction) → E19-S2 | Info | Yes: the code is right in all of them |
| A SEC1 key's number is left in freed memory; a 31-byte number is refused without a reason (V-1, V-3) → E19-S2 | Info | Yes: the server holds that key for its whole life anyway, and a key given as PKCS#8 leaves no such piece |
| The wrong reason for a host with a dot behind it (C1-07) → E19-S2 | Info | Yes |
| Other build variables reach the web mode (C1-10) → before the public release | Info | Yes: every build of record ran from a clean environment |
| The sysroot's files are not compared (C2-05) → E14's release steps | Info | Yes: compared by hand, 54 of 54 equal |
| A failing grep lets the web mode go on (C2-06) → E19-S3 | Info | Yes |
| The web mode takes a folder typed in another letter case, and the build path stays in vault.wasm (V-8) → E19-S1's own row, its round 3 in m45 | Low in Verify's view; the row says Info | Yes: the SHA-256 differs from every other build's, so nobody takes such a file for the right one, and nothing signs one before E14 |
| T14's two Mac client checks have no permanent test → E20-S7's part 3 | Info | Yes: run twice with the real client, both right |
| T05's full run, T12 in a `WKWebView`, T14's page clause → E20-S8a | Info | Yes: they need that story's pages |
| A release build cannot serve the web vault → E14 with D7 | Info | Yes: that is the rule until the real release key exists |
| F-1342, F-1343, F-1344 (words and two frame titles) → E20-S8a, E20-S8b | As they stand | Yes |

**Nothing Critical or High is open for E20-S4.** The one open High in this commit is E19-S1's (below).

## Verify's own notes

- **V-1 (Info).** Given as SEC1, the key's private number is left in memory that the vendored TLS library frees without wiping it: two blocks each time it reads the key, four for one start. Larsal's own buffers are wiped in both forms, and a PKCS#8 key leaves no piece of its text, its DER or its number. What this does not look for: ring turns the number into a working form of its own and does not wipe it when a signer goes (read in the vendored code; the same on Main today, for the server's own certificate). The server holds that form for its whole life. → E19-S2.
- **V-2 (Info).** The key file's mode rule is tested at 0644 only. A rule that looked at others only, or at reads only, would pass every repository test. The code is right: the probe started the binary with each mode from 0600 to 0677: the 60 with a read or write bit for the group or others are refused, the other four (0600, 0601, 0610, 0611) start, and so does 0400. **Corrected by the lead, 2026-12-14:** Verify ran its two mutants on tests/web02.rs only. The unit test `tls::tests::web02_3_given_chain_and_key_forms` tries 0640, 0604, 0620 and 0602. On a private copy of 1bf67172 it is green, and red with each of the two mutants. So the rule has its test, and no row stays open for it.
- **V-3 (Info).** macOS's openssl writes a P-256 key whose private number begins with a zero byte one byte short, about one key in 256. ring refuses it, so the start ends with `MSG-WEB-START-CERT`, whose words do not say why. The same number written in 32 bytes starts. LD-209 met the same in SSH keys and pads the number on Larsal's side. → E19-S2, in V-1's row.
- **V-4 (closed).** C1-12 is closed in this milestone by E7-S7f's pick, not open to E7-S7j.
- **V-5 (words).** Two sentences lag behind this story: plan/architecture.md:443 (the P16 list without larsal-web) and CRY-05's row U10 (the given certificate). Both are card edits in the proposed rows.
- **V-6 (done).** CRY-05 T01 asks for its inventory again after E20-S4, and no file of the story shows that it was run. Verify ran it: nothing is outside the table.
- **V-7 (no row).** A browser asks for `/favicon.ico` by itself and gets 404, as WEB-02.4 says, with the nine fields.
- **V-8 (Low).** The web mode accepts a folder typed in another letter case than the disk's. Verify gave the folder `CaseV` as `casev`: exit 0, RESULT PASS of `abi`, and a vault.wasm of 814,978 bytes (SHA-256 `9bb3029c3dba29d9ff49592d03de332214c33ecac22355de49bc0a8edba92a23`) that holds the folder's path 46 times. Neither the path map nor the mode's own search (scripts/repro-build.sh:77) sees it, because both use the typed spelling. E19-S1's Checker found this with a stub, and E19-S1's last row holds it as Info, open to its round 3 in m45; after this run Verify would write Low. The fix is one word: `/bin/pwd -P` at line 44. It does not stop this landing: the SHA-256 differs from every other build's, and nothing signs a folder before E14. Two more spellings (a doubled slash, the data volume's own path) were not tried with `--web`.
- **Slips of Verify's own scripts.** Some first tries ended red for reasons of the scripts, not of the product: a link step that ran before its folder was made; a key with a short number (V-3); two browser checks that counted `/favicon.ico` as an error; and the probe's second and third runs (a touched file counted twice, a request without its slash, a check asked again after its folder was gone, an early reply that the client lost, and 413 expected where SYN-01.8 says 400). Each was mended in Verify's own tools and run again whole; the first logs are kept.

## E19-S1 stands in this commit unsigned

The commit holds E19-S1 round 2 (pick 040c28f9, 81 paths). This page does not sign it. Its Checker refused that round, its story stays open on the board, and its findings land as ten open rows: one High (C1R2-01: the server mode gives another server, with no word, when its folder is typed in another letter case), two Medium, six Low and one Info. Its round 3 comes with m45.

It shares one file with E20-S4, scripts/repro-build.sh. The `--web` branch is as approved, line for line; E19-S1 adds its `--server` mode behind it. Nothing calls the server mode yet, and E19-S1 changes no product code of the Mac app, the server or the extension.

## Limits of this signature

1. **TEST key only.** The web vault runs with the TEST release key, in test builds. A release build refuses every web folder until E14 builds in the real key (D7).
2. **The first page only.** web/ holds the shell of the page: it loads the vault code and shows its words, and has no field for a password yet. T05's full run, T12 in a `WKWebView` and T14's page clause come with E20-S8a.
3. **T14's Mac side by hand.** It ran twice in private copies and has no permanent test until E20-S7's part 3.
4. **Headless Chromium 160.0.8158.0 only.** No run in Safari or Firefox. `Integrity-Policy` is not in every browser; where it is missing, the script's own `integrity` value still holds, but a page without one would not be refused.
5. **No guarded wasm or browser lane.** The web mode, the browser run, the release binary, the key forms and modes and T14's Mac side rest on runs by hand: the Builder's, the Checkers' and Verify's.
6. **Whoever runs the server chooses the code.** The check at start stops a changed or older folder, never the person who runs the server. WEB-02.12 says so, and so does the page.
7. **Mac only.** The server ran on this Mac on 127.0.0.1 with demo data. No Linux run and no public address.
8. **No timing of record.** Verify's runs shared the Mac with other runs.
9. **Nothing deleted.** A safety check refused two of Verify's own shell commands that held a removal. Verify removed nothing; its private root still holds its scratch folders.

## Evidence

Paths are under Verify's root /private/tmp/larsal-m44v-e20s4-f3HmUfTc unless they start with /private/tmp/, builds/ or test-names- (both in larsal-checkpoints/resume-2026-11-06). FINAL-SEAL.json holds the SHA-256 of this page, the report, the proposed rows and every file of proof/, logs/ and tools/.

| File | What it is | Bytes | SHA-256 |
|---|---|---|---|
| builds/m44-verify/note.txt | the lead's note for this Verify | 6,803 | `5adee1ec823cc9cf053fbd7a8bced85bfe7b7bcacd87ca8285253c91ebc0ca4f` |
| builds/m44-verify/run-facts.txt | the lead's run facts, RUN PASSED | 4,852 | `2d2b8bbffbfeebfb7b7321f2efc712ad990d8e6dc8d453ed61c689ae7149b560` |
| builds/records-m44/lead-rows.md | the lead's m44 rows, as Verify read them | 34,573 | `49d134281c948b95f5e055b8eda599772e2f1d057c9ee2647317e8afd63a4934` |
| builds/e20s4/r1/fix.patch | the reviewed patch | 99,599 | `fb7ed1c4220eb83af5daaa6f296f234dab20e9e7d1928e4f7061962443399c4d` |
| builds/e20s4/r1/source-seal.json | the Builder's seal | 2,726 | `88b645cc9b61c62c25a8e21c131d63faad84d2b5fa3c6308ac176abd3fbb3f6f` |
| builds/e20s4/r1/c1/FINAL-SEAL.json | Checker 1's seal | 8,835 | `71d26d44506086eed3c18f750ea25ef0eb8b5ae7ae538dc6c14841bb38b151b2` |
| builds/e20s4/r1/c2/FINAL-SEAL.json | Sensitive Checker 2's seal | 12,399 | `507e0e002fb11a4d5b406d2541fc8946741a0eeee0a3678b15268a23d9b73cc3` |
| builds/e20s4/r1/results-r1213/c1.json | Checker 1's result | 19,820 | `f53ce1a8ae0be5b72a6dd1f0922ecd2ab117dffef44baa8fa65238c0a4e2a5ba` |
| builds/e20s4/r1/results-r1213/c2.json | Sensitive Checker 2's result | 15,413 | `3645575be20a525c43a8a978eab819040d5d86e4ffeed5a1221f634c197f0893` |
| builds/e20s4/r1/proposed-cards.md | the Builder's card words | 4,377 | `279d0f1c717832d47b60751f32e5b1dcf99086d35360ee5f62e8813cc1b51cae` |
| builds/e20s4/r1/proposed-LD.md | the Builder's decision rows | 10,835 | `55a91e6c0a99f6a42c2f3ca6430846a9b2a41ce949f507cfb4a882a5649b82c9` |
| builds/e20s4/r1/proposed-findings.md | the Builder's findings rows | 5,480 | `1270db835b4d212756799f35d6030e2906f8604d939fa96d9710a877fffb869c` |
| builds/records-m44/fix-e20s4-tests.patch | the lead's fix of the story's tests (20348320) | 3,183 | `8e610cb21aebc15fea83bdcfd1e7484f8b09f6e5b797ccaef50eb4d0441a8308` |
| builds/records-m44/waivers-m44.json | the run's waivers, no row | 776 | `ae852932092f60af427069d69e85444bf0578571a735fb30f298f6876036e4f1` |
| test-names-cddc66d.json | the run's baseline of test names (m43) | 689,075 | `9ea9c93e9867b348c17bdedda5c3bc862fe99eb83a9e5530f404ca3129dc1bae` |
| /private/tmp/larsal-gc-1bf6717-tFSA/run.json | part 1; the lead's copy in builds/m44-run/part1 is equal | 14,863 | `98965d4b305c408a4ec609501ab9bf97ce0aced74cdebb4750e7ead8a8086e01` |
| /private/tmp/larsal-gc-1bf6717-tFSA/summary.json | part 1; the lead's copy in builds/m44-run/part1 is equal | 4,888 | `ed859d1d05659ed3d7a6a7d73e437da84a5a548839af8efd331e8361016fc0ee` |
| /private/tmp/larsal-gc-1bf6717-tFSA/test-names.json | part 1; the lead's copy in builds/m44-run/part1 is equal | 70 | `06a124d835c05e42816195e84f56663435bf859106f5438d3ac8d8490993270b` |
| /private/tmp/larsal-gc-1bf6717-VVz1/run.json | part 2; the lead's copy in builds/m44-run/part2 is equal | 15,965 | `e40b464390237d2c5fc3cd1b722d9deefb921d11753da2312aa011619d54d70b` |
| /private/tmp/larsal-gc-1bf6717-VVz1/summary.json | part 2; the lead's copy in builds/m44-run/part2 is equal | 10,113 | `620ddaebea97cdb7a1bf9a1debbd46dfa0e20d9b4e1513808a4ec1e33e1a1a27` |
| /private/tmp/larsal-gc-1bf6717-VVz1/test-names.json | part 2; the lead's copy in builds/m44-run/part2 is equal | 638,954 | `8a5069a6e7d99b0defdbdfbfa36808da172aa0c41cf34067f0274c0629a5b4ae` |
| /private/tmp/larsal-gc-1bf6717-svjl/run.json | part 3; the lead's copy in builds/m44-run/part3 is equal | 17,080 | `08b34220813f93586bbdf1bca3880161c3271cebe53952047beba3633dfa3829` |
| /private/tmp/larsal-gc-1bf6717-svjl/summary.json | part 3; the lead's copy in builds/m44-run/part3 is equal | 19,942 | `08f6ef21fe5d42ad964b9f67935be8b3415e4e141b3c6ffa85110e638d088b8f` |
| /private/tmp/larsal-gc-1bf6717-svjl/test-names.json | part 3; the lead's copy in builds/m44-run/part3 is equal | 37,264 | `291f729ca4bf0d677dd2d19d1809db12ab761a50e3d7028a5e1c4f53407ab94a` |
| proof/pickproof.txt | the picks, the patch on its base, paths, blobs, modes, change lines | 1,891 | `a46b975fb39cf73168bc576950382caec85c17da6e352885c953d0bea128d1d6` |
| proof/seals.txt | the three seals and their copies | 1,003 | `44af6840f6f0f02d3e928f07a3230e2fe50842f8f851f31ef1aa165cef586982` |
| proof/tablesproof.txt | the tables commit, value by value | 2,128 | `331ab131087c730f6fda19c7924335caaea64d831a1a1892401b1ed361c1177d` |
| proof/pinsproof.txt | each pin against 1bf67172's own objects, and who changed its path | 2,530 | `ef2bfed71fc89f46d71badd90f319eb629e8288a9bed9e5c133b4b5bea60da17` |
| proof/leadfix-and-shared.txt | the lead's two fixes, and the files two picks share | 14,170 | `a4dee36fb1f643705dedcd088d70a60d1dfc294e04c3725bdad50e520281bfe3` |
| proof/runproof.txt | the three parts recomputed: tool, ties, steps, names, counts, crash reports | 9,549 | `42791d9215f6fc82462ab6f41ed3ab32b56107b067e2840f76314dac65272c73` |
| proof/run-server-programs.txt | the story's tests by name in part 2 | 12,057 | `a63c0da59f932f470dbe84d3131d3bbf8f48038f160f2595c5c162af023f714e` |
| logs/tests.log | larsal-server's tests at 1bf67172, with the power state | 7,874 | `420a23db7e3c38198333a92e0fabbc1d4b1b7783dda2b7f18b6aadb41473fdf4` |
| logs/release.log | the release build | 5,653 | `5d6339a984a3760891c5f1475c9ff989b36e864d2666d2f23982fb0a0e290dd6` |
| logs/web.log | the web mode twice, `abi` in both | 6,799 | `96147a966b9c3c0cf99ffa9b75a2bfb326fa070af0778997c5664a3f617353aa` |
| proof/sysroot.txt | the 54 files of the standard library against MANIFEST.json | 219 | `efc3f479a9b2c0a9f86bd4f7795032ae8e2965003de7fb8e1ef1692ceb784f46` |
| proof/chrome-v2/result.json | the browser run, 24 checks | 20,145 | `8e90c865ec977ed1b89c0a729a31c42c9539c4ee3628baa8f668d2973477cafa` |
| proof/chrome-v2/served-page-360.png | the page at 360 pixels | 26,091 | `98702cb74cf191e123bc3b1af64969f5e0184ea73956fd0b665420452ecd514b` |
| proof/chrome-v2/served-page-1280.png | the page at 1280 pixels | 33,059 | `e89047753e9e121d8cf9963b5d6ab2fb68141848c56ebfdcc02edb6f1fc1a9a4` |
| proof/probe/probe-all.json | the probe of the server binary, 94 checks | 21,247 | `29d4b82a3d44da9029ce0595871ace655cf2074d1041618ed57b21c7f23e60f9` |
| proof/release-check/release-check.json | the release binary and the TEST key | 930 | `968fea132500b7caf34963b99a83d805c26077bf4a0086f55c53a2dd091e2b9c` |
| proof/release-more/release-more.json | the release binary: modes, other signatures, no settings | 4,702 | `46570c6d013da6da1191229b12a0248ca4893adec112b419c3ba0aed6baa67da` |
| proof/key-in-release-look.txt | the mutant `key-in-release` looked at directly | 352 | `766ada9ce4e907fd3dc214f0425630f838f5107532d040a1110f46bb4655b1a6` |
| proof/key-forms/key-forms.json | eight forms of a key file | 2,623 | `f65eb0e7e2412a986c01f2f46285380f96d788da79986aebdd7cb0d9a27b600a` |
| proof/short-key.txt | a private number of 31 bytes (V-3) | 389 | `87005b1b0d8e2252b8ee04367524e0442200a5ef6079f19240693f8dbae98528` |
| logs/extra.log | freed memory of the key file, its control and its mutant; the web vault on for every test | 11,270 | `0a8eb28363c5dfcd0d1e5d3280fa437ef64547435e16e3a6bd2e21012247c5d5` |
| proof/web-on-tally.txt | the 1,737 replies counted | 1,915 | `9bccc406c403f3ee1ad96ff64e982c07850d353187853ca081c503ffe10c1b21` |
| proof/mutants/mutants.json | 15 Rust mutants and two controls | 8,001 | `edc894d2881c72a646447b1cbc4caa520520171c7c4ae98fd821de82e1718449` |
| proof/script-mutants/script-mutants.json | six script mutants | 3,162 | `8893b4340e8c32a1a82e747b7a1ded912f221893fb8a911468c4730ae4b29e09` |
| logs/t14.log | t14.rs with Larsal's real sync client | 7,873 | `f1ebaec932b8909a8552cef834f201c89e54156e6ff542c73b376f1851e56639` |
| logs/case.log | the web mode with its folder in another letter case (V-8) | 7,370 | `706932c10761138943db1e1c93d723e91b04fd2c0c5d9f7833bd9896c90330fd` |
| proof/cry05-t01.txt | CRY-05 T01's inventory, 289 files (V-6) | 36,247 | `65cbad0cbd69388ebcb058cae5f1e6bd06e5f78d94f69f67a6d7041e96a18024` |
| proof/c1-12.txt | driver.py's last look, before and after E7-S7f (V-4) | 351 | `70b75c8238e708da94a7f8a9c8f2299981a8455f6a55c61b7289736a10c3707a` |
| target/release/larsal-server | the release build of 1bf67172 | 3,905,040 | `dfd6cfc14767d0abf506888830a38354db3597d4b7c7ecc632fe95da0ac525cb` |
| target/debug/larsal-server | the test build the probe asks | 11,675,632 | `60cde08b02aa9d1d0cb4743bf778267ec2b5f6e273bb0174ee9017902e8a1279` |
| tools/probe.py | Verify's probe | 31,123 | `eaf8b6453f8d430237526dcdb8c059c8f9575188f7781f5ebb2bf3f372e90361` |
| tools/vmutants.py | Verify's Rust mutants | 9,993 | `6960491dea75bccb555026fb30e834528584ac5073188c721c7e3cd17deac491` |
| tools/script_mutants.py | the Builder's script mutants, with Verify's paths | 7,774 | `5ea240e079216bba76c9b6255a33d3bb72cbe621dcee688598b55c4c06b6dba5` |
| tools/v_wipe.rs | Verify's freed-memory test | 5,495 | `17bfee46eddbc0047fa05c05827404cca82c297de5fafdf64ca37ae68e2761a9` |
| tools/web_chrome.py | the Builder's browser run, with Verify's paths and one more check | 25,821 | `4e47ec64908c2e4d5301759a9aa33be0ac59ca672e72068d0b05958b2f109dd6` |
| tools/runproof.py | Verify's recomputation of the run of record | 9,508 | `c0bdf0448f478186df947129f6cb408b814399336cab46b4831f5f14e3eb0b0b` |

## Report end

- Story: E20-S4.
- Files changed by Verify: none in the project. This page is proposed for `security/parity/E20-S4-serving-the-web-vault.md`.
- Proof: this page; commit `1bf671722b6c19b98e5fc1418fbf78e4973fe5f5`.
  - The run of record, three parts, each Overall PASS: /private/tmp/larsal-gc-1bf6717-tFSA (1,040.2 s), /private/tmp/larsal-gc-1bf6717-VVz1 (2,087.4 s: Rust 6,432 passed and 0 failed in 208 of 208 programs), /private/tmp/larsal-gc-1bf6717-svjl (1,404.1 s: Swift 633 of 633, APP-09 19, docs 26, fuzz 43 routes). 0 names lost, 0 newly ignored, nothing waived.
  - Verify's own runs: the story's tests 161 passed; the web mode twice, every file equal; headless Chromium 24 checks; the probe of the server binary 94 checks; the release binary without the TEST key; the freed memory of the key file; t14.rs 1 passed; 20 of 22 mutants red in the check they name, the other two (V-2) in tls.rs's unit test, run by the lead.
- Open: the rows above, none Critical or High for E20-S4.
- Next step: the lead puts this page at `security/parity/E20-S4-serving-the-web-vault.md`. In one docs commit the lead then sets E20-S4's status line, writes the 13 card edits, adds the 19 LD rows and the findings rows of E20-S4-proposed-rows.md, leaves out the row for C1-12, and runs the name guard.
