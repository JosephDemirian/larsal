# E19-S1 reproducible server binary: Verify sign-off

Story: E19-S1 (plan/epics.md:580 to 582 at 376ff382: its card, Checks and Status lines), with the lead's landing rulings L1 to L4 (builds/e19s1/r3-landing-rulings.md) and E19-S1's block (a) to (f) of builds/records-m45/lead-rows.md. Rows and cards: AT-J04; LD-221, LD-222, LD-262 (2), LD-266 (7), LD-303 (4), LD-428, LD-673, LD-1521, LD-1524, LD-1527; F-1393 to F-1402.
Date: 2026-12-15.
Role: Verify. It neither planned, built nor checked the story. It proved from a private clone that the pick is the patch the story's Checker approved, that the tables commit widens nothing, and that the three parts of the run of record stand. It read the approved head's real build outputs, the Builder's and the Checker's, and the earlier rounds' proofs of the script's stops, and checked that the stop code at 376ff382 is round 2's byte for byte. Verify's own builds at 376ff382 did not run: queued at 16:38:47, they waited behind older steps, and the side lane holds heavy steps below 40 % on battery (18 % at 16:38, 5 % at 17:59, discharging, powermode 2); they stand ready in its proof/chain.sh and chain2.sh. It compared the 73 vendored files with the published crates, ran the script's refusals and the three bills without a compile, and judged every Checker finding and carried row.

**Result: SIGNED_WITH_LIMITS.** The landing is the approved patch, the tables commit widens nothing, and the run of record passes in all three parts with 0 names lost and 0 newly ignored. The story's three Checks are proven on the approved head 638db4ce, whose two scripts 376ff382 holds byte for byte: every target built twice or more, each file equal, and Verify hashed the outputs itself. The limit: Verify could not build at 376ff382 (power), so its own Check 1 there, its four script mutants, the Linux builds and the web mode's real case check are carried to the lead's next run on AC. Nothing Critical or High is open.

With this story `scripts/repro-build.sh --server <folder> <target>` builds larsal-server, Larsal's own server, for the Mac and as one static file for Linux on ARM and on Intel. It copies the tree into `<folder>/build`, builds there in a clean environment with every build path mapped to a fixed name, and writes the server, its bill of materials, THIRD-PARTY-NOTICES.md, Rust's own licence page, BUILDINFO and SHA256SUMS into `<folder>/larsal-server-<target>`. It stops when a crate that cargo built is not in the bill, when a crate of ours is built with a test feature, when the server holds the TEST release key, and when an output file holds a build path. Round 3, which m45 lands, is two scripts: the Checker's own tested fixes of round 2's eleven findings. Nothing calls the mode yet, and no product code changes.

## The whole difference

| Item | Result |
|---|---|
| Base | Main d797610636ca62eeb7cd4a4b56a5bb81724eb01e (after m44's records). Round 3 stands on round 2's head 8daa6cab99b38b32941e25bfa155a6e7007d3582, whose code m44 landed as 040c28f9 with the story open (LD-1524) |
| Commits | Nine on Main, in order: E20-S5's pick `450c08a18f27ea21948777ee2cb1ef6f08595c13` (41 paths); E20-S7's picks `d8f0fbdb96f1bf4db081bb8efd1b3f282bd4fec5` (22) and `346c9c03a5d66c9ac35541296a350051659bce36` (31); E20-S8b's pick `d3751e9120d521437b49befc70094531f0389c55` (33); E20-S10's pick `8e7648f5fdfc4302490fdca3d454564ab0076ee3` (6); E19-S1's pick `290accb33eb8b5d1c6329464ff31b98b7a3e25f0` (2); E20-S8a's pick `f9dc7a7a786ea5130d8586522e8afdd2f4317220` (15); the lead's fix `287ef744069a3f92edf811e540fe6cd6daf5dd33` (e20s10f-lead-words.patch); the tables `376ff3822c62bc3f6b8e2fecf22dba01b30915f7` (2 paths, tree 9d725faf78fe5e1ca79b839dc3a2ec505cc77360). One chain, each commit's parent the one before. Author and committer of each is the owner; each message is one line; no trailer, no tool or agent word |
| The reviewed patch | Round 3's fix.patch, 6,765 bytes, SHA-256 `b01c939743e9295172cc44565372a44f1ed328b9630ed1a1e9b0dbdf4b681ae2`, 2 paths (scripts/make-sbom.sh, scripts/repro-build.sh); head 638db4ced2b7b7e53ff4493810c508e347b12270 on 8daa6cab. Checker 1, the story's only Checker (LD-1521): APPROVE_EXACT_CANDIDATE, six findings, none blocking |
| Seals | The Builder's source-seal.json `d8272085353e87f343641c1a39da67bc9f7a6d1d86ad06c10ae78d029d33a5a5` (head 638db4ce, tree 98b278f2, base 8daa6cab, 2 files). Checker 1's FINAL-SEAL.json `788bc3e1862113087cf5b28e5dffcd9864ccfecbafbf7f2d5bbf0e517c681b5e`, the same in the Checker's root and in both checkpoint copies: head 638db4ce, the patch's SHA-256 and the Builder's seal's. The lead's c1.json reads APPROVE_EXACT_CANDIDATE for that head |
| Patch on its base | In a private index on 8daa6cab the patch gives tree `98b278f2a4042b5b99c11f81c47fc0c021bcdd10`, the approved tree. The head from the round 3 bundle gives the same tree, and `git diff 8daa6cab..638db4ce` equals the patch byte for byte |
| The pick is the patch | 290accb3's parent (E20-S10's pick 8e7648f5) holds both paths as 8daa6cab did (make-sbom.sh `2fa24a10…`, repro-build.sh `b37272da…`), so the pick is a same-context one. It changes exactly the two paths, each to the approved blob (make-sbom.sh `c0343cc3…`, repro-build.sh `2430c2c8…`). No later commit of m45 touches them, so 376ff382 holds the approved files. picks-lines.txt: 2 paths, 16 lines added and 10 removed, line unions [], LINES PASS |
| Shared files | No other m45 story touches the two scripts or vendor/crates-io. Other picks change what the server is built from: E20-S5 and E20-S7 add larsal-server's and larsal-proto's passkey and approval code; E20-S8b gives larsal-web an edge to larsal-core in Cargo.lock and changes vendor/zxcvbn (4 files); E20-S8a adds web/'s screens and fonts. The bills at 376ff382 hold the crates: the web vault's part names larsal-core and zxcvbn |
| Tables | 376ff382 changes pins.json and routes.json only; programs.json, needs.json and native-expected.txt (`633 19`) are byte-identical to Main. routes.json adds the fuzz routes proto_webauthn and webauthn_reader, both E20-S5's (fuzz/Cargo.toml has a [[bin]] row for each), and moves proto_approval's SHA-256 to the file that E20-S7 changed (`8876cfc3…` to `40ba7f56…`); each value is its file's SHA-256 at 376ff382. pins.json keeps its 69 rows: 47 pins in 41 rows move (larsal-ffi 31, larsal-sync 8, larsal-server 2, Cargo.lock, larsal-core, larsal-crypto, larsal-proto, one test server file and vendor 1 each), each to 287ef744's object of a path that an m45 commit changed; none is stale. reviewed_commit is 287ef744, and the reviews gain m45 only. No grant is added or widened. Neither of E19-S1's scripts is pinned |

## The run of record: 376ff382, three parts

| Item | Part 1 `--part 1/3` (static) | Part 2 `--part 2/3` (rust) | Part 3 `--part 3/3` (native, docs, fuzz) |
|---|---|---|---|
| Root | /private/tmp/larsal-gc-376ff38-DA5y | /private/tmp/larsal-gc-376ff38-8Fe3 | /private/tmp/larsal-gc-376ff38-Tssa |
| Overall | **PASS**, 0 failures | **PASS**, 0 failures | **PASS**, 0 failures |
| Commit and tree | 376ff382, tree 9d725faf | the same | the same |
| Tie to the part before | – | part 1's run.json `e845cd1d…` and summary.json `48a26892…` | the same, and part 2's run.json `cffbcff2…` and summary.json `dcbd95ed…` |
| Tool | 23 files, equal in all three parts and to scripts/guarded at 376ff382; no drift | the same | the same |
| Grants | 69 rows read, 0 withheld | the same | the same |
| Time of the 3,600 s cap (alarm at 3,540 s) | 971.0 s, no hold | 2,195.3 s, no hold | 1,419.6 s, hold 90.0 s |
| Lanes | static exit 0, 959.3 s: 19 of 19 steps | rust exit 0, 2,152.5 s | native exit 0, 808.8 s; docs exit 0, 210.3 s; fuzz exit 0, 476.8 s |
| Results | names PASS (12,871 files, 19 vault files by name only); unsafe 803 in 22 crates; advisories, bans, licences and sources ok; vendor PASS (246 packages, 217 vendored; 79 cut copies against their upstream lists); server-blind PASS (142 packages); sync-link PASS | 6,532 passed, 0 failed, 178 ignored, 209 of 209 programs: workspace 5,149/0/145 (182), sync 956/0/26 (18), net 94/0/7 (2), release 288/0/0 (6), release-browser 45/0/0 (1). The 3 ignored tests run alone passed | Swift 633 of 633 in 101 suites, APP-09 19: both equal native-expected.txt. Docs 26. Fuzz: routes.json's 45 routes, each exit 0, no artifact, 1,156 runs or more each |
| Crash reports | none | none | none |

Each part's run.json, summary.json, summary.txt, test-names.json and run-start.json in its root equal the lead's copy in builds/m45-run. Nothing under a root was left behind, and no source or custody file changed during a part.

Test names of the three parts together against m44's run of record (test-names-1bf6717.json, SHA-256 `8954d89c…`): 7,285 before, 7,388 now, **0 lost, 0 newly ignored**, 1 waived, 104 new. The waived name is larsal-web's `deps::e20_s3_b14_larsal_web_names_four_crates`, which E20-S8b renames (waivers-m45.json's one row; lead row 14). None of the 104 new names is E19-S1's: the story has no test program. There is no PENDING-RUNS.txt in builds/e19s1, so no withdrawn run had to be replaced.

## What holds the story

The story has no test program of its own, and no guarded step runs scripts/repro-build.sh (lead row (f)). What holds it is the script's own stops, which every build runs, and the runs by hand: the Builder's (prove3, refuse3, git3), the Checker's (c1-proof) and Verify's.

| Stop | Where, at 376ff382 | What proves it |
|---|---|---|
| A crate that cargo built for the server is not in the bill | scripts/repro-build.sh:311-323: cargo's own records (`built.jsonl`, the artifacts of the target's release folder) against sbom.cdx.json | The same lines since round 1 (proof/stops-history.txt: round 2's stop block equals 376ff382's byte for byte). It fired on a crate left out each time: round 1's Builder ring (prove.txt:51), round 1's Checker subtle (batch3.txt:32), round 2's Checker httpdate (undo.txt:7: exit 1, no server in the output folder). Every real build of round 3 ends with "all 129 crates built for larsal-server are in its bill of materials" |
| A crate of ours is built with a feature whose name begins with `test` | :320-321 | Round 3's Builder, a real build with larsal-crypto's test-random on: "larsal-crypto is built with a test feature: ['test-random', 'tls']", exit 1 (prove3.txt:119). Round 2's Checker, with a stub of cargo: six test features of larsal-crypto, larsal-server (`test-seams`) and larsal-proto, each exit 1 (stubbed.txt) |
| A server holds the TEST release key | :324-327 | Round 1's Builder and Checker, real builds with the key in: "… holds the TEST release key", exit 1 (prove.txt:45, batch3.txt:11); the lines are the same since |
| An output file holds the tree, the target folder, HOME or the toolchain's folder | :333-336 | Round 2's Checker: a server that names the toolchain folder, and an output that names HOME, each end with "the files above hold a build path", exit 1 (more.txt:1, once.txt:7); round 3's Checker: HOME empty on the base (break3.txt:51). Verify read the approved head's four Mac servers and two Linux ones: no account home folder, no toolchain folder, not their root's name (proof/readr3.txt) |
| The inputs: the folder's form, HOME, a cargo settings file above, the toolchain's path, the archives' SHA-256 | :100-116, :193, :215-218 | Verify's 18 refusals, below |

## The story's Checks, one by one

The three Checks of plan/epics.md:581, and the two promises of the card's line 580.

| Check | Result | Proof at 376ff382 |
|---|---|---|
| 1. Two clean builds give equal SHA-256 for every file (as AT-J04) | VERIFIED on the approved head; at 376ff382 carried (power) | The approved head 638db4ce, whose two scripts 376ff382 holds byte for byte. The Builder's prove3: the Mac server twice, the second folder typed `//private/tmp/…/A-Longer/SECOND/output/folder`, every file equal, and a third time from a tree with an untracked file (BUILDINFO says "with changes", the server is the same bytes); ARM and Intel Linux twice each, every file equal. The Checker's build3, the folder typed `//PRIVATE/tmp/…/casefolder/b`: seven of seven files equal to the Builder's. Verify read the outputs itself: the Mac server `6ea75df7…` (3,869,456 bytes) in all four folders, ARM `60b761bb…` (4,160,136), Intel `0ebbdc61…` (4,681,552) (proof/readr3.txt). What m45 adds to the server's inputs is first-party code and one Cargo.lock line (larsal-web's edge to larsal-core); its new compile-time reads (`env!("CARGO_MANIFEST_DIR")`, `include_str!`) all stand in tests, and no build script, toolchain file or cargo setting changes (proof/m45server.txt). Verify's two Mac builds at 376ff382 did not run (power) |
| 2. The bill of materials lists every crate in the binary | VERIFIED | Every real build of round 3 ends with "all 129 crates built for larsal-server are in its bill of materials": the check of cargo's own records above. Without a compile, the three bills at 376ff382 list 145, 147 and 148 components: 131, 133 and 134 ship in larsal-server, 105 in the web vault; every crates.io crate carries Cargo.lock's checksum |
| 3. The licences are in the third-party notices | VERIFIED | Every third-party component of the three bills (137, 139 and 140) has its licence text in THIRD-PARTY-NOTICES.md, and the Rust library's own crates have theirs in rust-std-COPYRIGHT.html (`5647be07…`, the toolchain's page as shipped). The C code rows: SQLite; on Linux also musl and LLVM's runtime, whose row names the ARM atomics (F-1401). F-1400's input in a copy (httpdate's two top licence files taken away, one put in `third_party/`): "1 crates without a license file", and both the standard MIT text and the deeper one are in the notices |
| The card: "with and without `teams`" | VERIFIED as far as it goes today | larsal-server's Cargo.toml names no `teams` feature yet (E18-S6 adds it), so one form is built. Lines 253-257 build the second form into `teams/` once the line `teams = ` is there; the Builder tried that with an empty feature in a private copy, the Checker with a stub in round 2 |
| The card: "a Linux target needs the owner's yes to install" | VERIFIED: nothing is installed | The three archives come from the lead's private folder under LD-428 by `LARSAL_LINUX_ARCHIVES`, are copied into the build folder and checked by SHA-256 before anything compiles (:211-224); musl's headers go into the build folder; cargo runs offline and locked, and rustup's own downloads are off (:154, :248) |

## The supply chain

| Question | Result | Proof |
|---|---|---|
| The 73 files put back in vendor/crates-io are the published crates' bytes | VERIFIED | getrandom-0.2.17 (3 files), getrandom-0.4.3 (5), libc-0.2.191 (42) and ring-0.17.14 (23): each .crate archive's SHA-256 equals Cargo.lock's checksum at 376ff382 and the package checksum of both lists (`.cargo-checksum.json`, `.cargo-checksum.upstream.json`). Each of the 73 files equals the archive's member byte for byte, has its SHA-256 in both lists and mode 100644, and its blob is the one that m44 landed (040c28f9) and round 2's approved tree holds. The archives are the lead's copies under LD-428 (larsal-checkpoints/tools/linux-musl/dl); Verify downloaded nothing |
| No other vendored byte changed | VERIFIED | m44's landing changed under vendor/ only the 73 files and the four `.cargo-checksum.json` lists; each list gains exactly its files, loses none, and keeps its old entries and its package checksum. After m44 only vendor/zxcvbn moved (E20-S8b, 4 files); m45 changes nothing in vendor/crates-io, and the pick nothing under vendor/. scripts/check-vendor.sh at 376ff382 in Verify's clone: PASS, 79 cut copies against their upstream lists, with the check that listed files are tracked, which the guarded run (outside git) leaves out |
| The three Linux inputs | VERIFIED | rust-std-1.99.1-aarch64-unknown-linux-musl.tar.xz `2f3eb0d0610e2b7f6b2121d106e2490ac648decfa0c09b30873bdfc60de6c1ab`, rust-std-1.99.1-x86_64-unknown-linux-musl.tar.xz `1dd241eaeb19ff3b5180461c77bdee93d6cafc669eda9de834e7c06b0ec3ca95`, musl-1.2.5.tar.gz `a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4`: the script's values (:208-213) and the SHA-256 of Verify's copies. The two rust-std values are also those of the toolchain's own channel manifest (dated 2026-10-15, read offline), and musl's SHA-1 is `36210d3423172a40ddcf83c762207c5f760b60a6`, the decision row's; the musl author's recipe that the row cites was not looked up (no network). One changed byte in the musl archive ends the run with exit 1 before anything compiles; so does a missing archive |
| No signing identity | VERIFIED | The server path calls no codesign, security or keychain tool (`codesign --verify`, :302, is the app's path only; proof/static.txt). The approved head's builds passed under the guard profile, which denies the keychains and securityd. Verify read the Mac server's signature: the linker's own ad hoc one (CodeDirectory flags 0x20002, ad hoc and linker-signed), no CMS blob, no rpath, linked to /usr/lib's libSystem and libiconv only (proof/machosig.txt) |
| No network | VERIFIED | cargo runs `--offline --locked` from a cargo home in the build folder (:152-154, :248), rustup's installs are off (`RUSTUP_AUTO_INSTALL=0`), the Linux inputs come from a folder (:215-218), and the script's two web addresses are comments (:204-205). The approved head's builds passed under the guard profile, which denies all network |
| Nothing written outside its folder | VERIFIED, by reading and by the guarded builds | Every mkdir, cp, rsync, ditto and redirection of the server path writes under `<folder>`: `<folder>/build`, removed on exit (:144-146), its cargo home (:152) and `<folder>/larsal-server-<target>` (:158); the compilers' temporary files go to the caller's TMPDIR. The approved head's builds passed under a profile that lets them write only in their root. One exception is C1R3-02's open row: with `&` in the folder's name musl's make wrote a file beside the folder. Verify's own list of writes outside the folder (proof/mac2.sh) did not run (power) |

## The script's refusals

Verify ran each of these on 376ff382 (proof/refusals.txt); none compiles anything.

| Input | Result |
|---|---|
| HOME unset; HOME empty | exit 1 at line 105, "HOME: parameter null or not set"; no folder made (F-1395) |
| The folder's path with a space, `=`, `%`, `:`, `$`, `'`, `"` or `\` | exit 2, "repro-build: the folder's path holds a space or one of = % : $ ' " \: <folder>" (F-1398) |
| A relative folder; a relative `LARSAL_LINUX_ARCHIVES` | exit 2, "repro-build: name each folder by its full path" |
| An unknown target; no target | exit 2, with the three targets named |
| A `.cargo/config.toml` or `.cargo/config` above the folder | exit 1, "cargo would read <file>; take a folder that is not below it" |
| The musl archive with one changed byte; the musl archive missing | exit 1: the SHA-256 check fails; `cp` finds no file |
| A folder whose build folder is in use | exit 1, "<folder>/build is in use (another run; remove it if none runs)" |

No release folder was made by any of the 18. A refused run leaves the folder it was given, empty (the Builder's closed Info row).

## Round 2's ten rows, against round 3

| Row | Round 3's fix, at 376ff382 | Proof | Status |
|---|---|---|---|
| F-1393 (High): a folder typed in another letter case, after `//` or by its `/System/Volumes/Data` path gives another server | :108, `/bin/pwd -P`: the disk's own spelling | The Checker's real Mac build with the folder typed `//PRIVATE/tmp/…/casefolder/b`: `6ea75df7…`, all seven files equal to the Builder's (round 2's head: `8446b07c…`). Verify hashed the four Mac servers of the approved head itself: each `6ea75df7…`, none holds an account home folder, the toolchain folder or its root's name (proof/readr3.txt). Verify's own build at 376ff382 with the folder typed in capitals after `//` did not run (power) | closed |
| F-1394 (Medium): another cc, ar, clang, python3 or git beside cargo is used | :153, the system's folders first in PATH, cargo's last | The Checker: none of ten tools beside cargo started, and a `cc` there that adds an SQLite flag left the server `6ea75df7…`. Line 153 at 376ff382 is round 3's (the pick is the approved blob). Verify's build with false tools beside cargo did not run (power) | closed |
| F-1395 (Medium): without HOME, exit 0 | :105, `: "${HOME:?}"` | Verify: HOME unset and HOME empty each end with exit 1 at line 105; no folder made | closed |
| F-1396 (Low): a submodule, a relative worktree and a repository without a commit end with 128 | :241-245 | The Checker: a relative worktree and a repository without a commit read "unknown", exit 0. Verify ran the same lines in a demo repository without a commit: "unknown, git cannot read this tree's .git from a copy" (C1R3-05) | closed; the words for a tree without a commit are C1R3-05's open row |
| F-1397 (Low): "with changes" misses a file that a git setting or the account's ignore list hides | :243, `-c core.excludesFile=/dev/null`, `--untracked-files=normal`; :153, the account's and the system's git settings shut | The Checker: an untracked build.rs alone, behind `status.showUntrackedFiles=no` and behind the tree's own `core.excludesFile` reads "with changes". Verify's demo repository: an untracked build.rs reads "with changes"; named in `.git/info/exclude`, or behind a `.gitignore` that names itself, it does not | closed for git's settings and the account's ignore list; the tree's own exclude lists are C1R3-01's open row |
| F-1398 (Low): `= % : $ '` end in unreadable errors, `%` and `$` write outside | :109 | Verify: each of the eight is refused with exit 2 and a message that names the folder, before cargo or make starts | closed; eleven more characters are C1R3-02's open row |
| F-1399 (Low): a toolchain path with a space | :193 | The Checker: `RUSTUP_HOME` with a space ends with exit 2 and the message, nothing left in the folder (last3.txt) | closed |
| F-1400 (Low): a crate with its licence only in a deeper folder loses its own text unseen | make-sbom.sh:149-154 | Verify's input in a copy at 376ff382: counted as "1 crates without a license file", both texts in the notices | closed |
| F-1401 (Low): the ARM server's atomics are not named | make-sbom.sh:177 | Both Linux notices at 376ff382 name "on ARM also the atomics in `libcompiler_builtins`" in their one LLVM row; the Mac's has no such row | closed |
| F-1402 (Low, LD-1527): the web mode's map misses cargo's folder when the folder is typed in another letter case | :45, `/bin/pwd -P` | The Checker: a stub of cargo. The map names cargo's folder in the disk's spelling, from `/bin/pwd -P` as at :108, which real builds proved for the server mode. Verify's two real web builds, the second folder typed in capitals after `//`, did not run (power) | closed |

## Verify's own runs

One private clone at 376ff382, untouched (`git status` clean), and private copies for the bills, the web mode and each mutant. Cargo ran offline, `--locked`, with 3 jobs, under the guard profile compile.sb with only root paths changed, and from an empty cargo home. Every heavy step was queued through the side lane; none started (power, below). The light steps ran at nice 15 under the same profile on battery (19 % down to 5 %, discharging, powermode 2), beside other runs, so no figure here is a timing of record. Nothing was downloaded.

| Step, 2026-12-15 | Result |
|---|---|
| The pick, the patch on its base, the seals, the commits (to 16:32:44) | as in the first table (proof/pick.txt) |
| The tables commit, value by value (16:39:55) | as in the first table (proof/tables.txt) |
| The three parts recomputed (16:41:28, 16:41:50) | as in the second table (proof/runcheck.txt, fuzzroutes.txt) |
| The 73 vendored files against the four .crate archives (16:42:46) | 73 of 73 equal (proof/vendor73.txt) |
| scripts/check-vendor.sh in the clone (16:43:06) | PASS (proof/check-vendor.txt) |
| The 18 refusals (to 16:45:59) | 18 of 18 as wanted (proof/refusals.txt) |
| The bills without a compile, in a copy (16:46:53, 16:47:10) | the three server bills, the app's three files with the pick's and the parent's make-sbom.sh (equal: bill `6324e990…`, notices `040bec6c…`, rust-std `5647be07…`), F-1400's input (proof/sbom.txt, notices.txt) |
| C1R3-06 and C1R3-01/05, 16:54:25 to 16:54:33 | the x86_64 bills at 8daa6cab and 638db4ce; the BUILDINFO lines in demo repositories (proof/light2.txt) |
| The approved head's servers and the stop code across rounds (17:53:38 to 17:59:02) | the outputs of Check 1, read and hashed; the Mac server's signature; the stop block of 376ff382 equal to round 2's; the server path read for network, signing and writes (proof/readr3.txt, machosig.txt, stops-history.txt, static.txt) |
| What m45 changes in the server's inputs (17:59:49) | first-party code, one Cargo.lock line, no build script, toolchain file or cargo setting; compile-time reads only in tests (proof/m45server.txt) |
| The heavy steps: two Mac builds at 376ff382, the Linux builds, the four mutants, the web case check | not run: queued in the side lane at 16:38:47, they waited behind older steps until Verify stopped them before its seal; the lane holds heavy steps below 40 % on battery, and the battery fell from 18 % to 5 % (proof/mac2.txt, power.log) |

## Script mutants

Verify wrote the four mutants of the scripts that the brief names, and m3b, m3 with its first stop taken out, each for a private copy of its clone at 376ff382 and a real Mac build (proof/mutants.sh; a substitution that misses its one place stops that mutant). None ran: the side lane held them with the Mac builds (power). The stops they aim at are round 2's lines byte for byte, and earlier rounds made each fire:

| Mutant | Must be stopped by | Earlier proof on the same lines |
|---|---|---|
| m1: the toolchain's `--remap-path-prefix` dropped (:194) | the path search, :333-336 | round 2's Checker: a server that names the toolchain folder, exit 1 (more.txt:1) |
| m2: subtle left out of the bill (make-sbom.sh:118) | the bill check, :316-323 | round 1's Checker: subtle left out, exit 1 (batch3.txt:32); round 2's Checker: httpdate, exit 1 (undo.txt:7) |
| m3: the server built with `--features test-seams` | the test-feature check, :320-321 | round 2's Checker: larsal-server's test-seams, exit 1 (stubbed.txt); round 3's Builder: a real build with larsal-crypto's test-random, exit 1 (prove3.txt:119) |
| m3b: m3 with that check taken out | the TEST release key search, :324-327 | round 1's Builder and Checker, exit 1 (prove.txt:45, batch3.txt:11) |
| m4: an rpath of the tree in the server (:195) | the path search | round 2's Checker: an output that names HOME, exit 1 (once.txt:7) |

## What the run of record does not cover

| Not covered by a guarded step | What proves it instead |
|---|---|
| The server mode of scripts/repro-build.sh: no guarded step calls it (an open Info row to E19-S3) | The real builds of every round on the approved head (the Builder's prove3, the Checker's build3), whose two scripts 376ff382 holds byte for byte, and Verify's reading of their outputs; Verify's own builds at 376ff382 are carried (power) |
| scripts/make-sbom.sh `--server` | Verify's three bills without a compile at 376ff382, and the bill check in every real build of round 3 |
| The 73 vendored files against the published crates | Verify's compare with the .crate archives, and check-vendor.sh in a git clone |
| The web mode's fix (F-1402) | The Checker's stub of cargo (the map), and the same `/bin/pwd -P` as the server mode's, which real builds proved; Verify's real web builds are carried (power) |
| A Linux server running | Nothing: there is no Linux here (E19-S3) |

## Checker notes, judged

The lead's rulings are builds/e19s1/r3-landing-rulings.md (L1 to L4) and E19-S1's block (e) of builds/records-m45/lead-rows.md. Verify follows them all.

| Note | Real? | Where it goes |
|---|---|---|
| C1R3-01 (Low): BUILDINFO's "with changes" misses an untracked file that the tree's own `.git/info/exclude`, or a `.gitignore` that names itself, hides; also a file marked assume-unchanged or skip-worktree | Yes. Verify ran lines 242-245 as written in demo repositories: an untracked build.rs reads "with changes"; named in `.git/info/exclude`, or behind a `.gitignore` that names itself, it reads as the bare commit. rsync (:146) still copies it, so cargo would build it | Open row, Low, to E19-S3, with the Checker's tested line after :242 (`git clean -fdXq` with no excludes file, in the copy only; extra3.txt). The BUILDINFO decision row names the lists git reads (L1, L3) |
| C1R3-02 (Low): eleven more characters in the folder's path (`*`, `?`, `[`, `;`, the pipe sign, `&`, `(`, `)`, `<`, `>` and a backtick) are not refused and fail late | Yes, by reading: :109 refuses `[[:space:]=%:$'"\]` only. The Checker's runs: with `*` and `?` musl's make installs no header and the script goes on; with `&` musl's make, run alone, wrote a file beside the folder | Open row, Low, to E19-S3, with the Checker's tested line 109 (chars-fix.txt) (L2) |
| C1R3-03 (nit, since round 1): a folder name that ends in a newline lands the output in the folder without it | Yes, by reading: `$(…)` at :108 drops the newline | Joins C1R3-02's row: `$2$folder` in line 109 (nl-fix.txt) |
| C1R3-04 (Low, words): three wordings of the Builder's decision rows say more than is true | Yes. :152-156 pass `GIT_CONFIG_GLOBAL=/dev/null` and `GIT_CONFIG_NOSYSTEM=1`, which shut the account's and the system's git settings, not the tree's `.git/config` or `.git/info/exclude` | The proposed decision rows take the Checker's words (L3); no row |
| C1R3-05 (nit): a repository without a commit reads "git cannot read this tree's .git from a copy" | Yes: Verify's demo repository without a commit gives exactly those words | Joins C1R3-01's row, with "unknown, git names no commit for this tree" |
| C1R3-06 (Info): the Intel server's notices changed too, by one line | Yes. make-sbom.sh for x86_64 at 8daa6cab and at 638db4ce: notices `2b192823…` and `8dd11928…`, one line differs (144, the LLVM row), the bill is the same bytes (`33497beb…`), rust-std `5647be07…` both | No row; the decision row on the bill and the notices says it (L4). m45 lands round 3 by its patch, never by a merge of the commit (lead row 2) |

The Builder's proposed-findings.md has eight rows; Verify judged each:

| Row | Real? | Where it goes |
|---|---|---|
| The Linux servers were built and compared, never run | Yes: no Linux here. Verify read the approved head's two Linux servers (ELF, static, stripped, no build path); its own Linux builds at 376ff382 are carried (power) | Open Info row to E19-S3, whose image runs them |
| The ARM Linux server is static but not position independent | Yes: Verify read both. The ARM server is ELF type EXEC, "statically linked"; the Intel one type DYN, "static-pie linked" | Open Info row to E19-S3's docs |
| The app's own reproducible build still holds the builder's toolchain folder when the toolchain has rust-src (Medium) | Yes, by reading: line 194 adds the toolchain's map for the server only, and the app's path search (:333) looks for HOME, not for a toolchain folder outside it. This account's toolchain has rust-src. Verify did not build the app (no xcodebuild) | Open Medium row, before the public release (E14): it changes the app's published hash, so it is its own change |
| No gate runs `--server` | Yes: none of the 19 static steps, the Rust lanes or part 3 calls it | Open Info row to E19-S3 |
| Rust's licence page leaves out addr2line 0.27.1 and object 0.39.1 | Yes: the page names neither (it names gimli 0.34.0) | Open Info row: the next toolchain |
| The bill lists what is in vault.wasm, not the web folder's fonts | Yes: at 376ff382 web/fonts holds seven font files beside their two licence texts (E20-S8a's pick f9dc7a7a), and neither the server's bill nor its notices name them | Open Info row to E20-S8a, whose screens land the fonts in m45 and leave scripts/make-sbom.sh as it is (lead row (d)) |
| `--server` started from a checkout at `<folder>/build/src` takes that checkout for its copy (Low) | Yes, by reading: :141 builds in place when the script stands at `$root/src` | Open Low row to E19-S3 |
| A refused run leaves the new folder behind, empty | Yes: Verify's refused folders are there, empty, and no release folder was made | Closed: accepted |

## The open and carried rows

| Row | Severity | Safe to leave open? |
|---|---|---|
| The app's own reproducible build holds the toolchain folder when the toolchain has rust-src → before the public release (E14) | Medium | Yes: the app's search stops such a build in an ordinary shell (the toolchain lies in HOME), no app is published before E14, and the fix changes the app's published hash |
| BUILDINFO's "with changes" misses what the tree's own exclude lists hide, and the words for a tree without a commit (C1R3-01, C1R3-05) → E19-S3 | Low | Yes: a published server is built from a fresh clone, which holds no ignored file; the hash still differs from every other build's |
| Eleven more characters and a newline at the end of the folder's path (C1R3-02, C1R3-03) → E19-S3 | Low | Yes: the folder's name is the builder's own choice, a published server is built in a plain folder, and the fix is tested and waits for E19-S3, the next story to edit the script |
| `--server` from a checkout at `<folder>/build/src` → E19-S3 | Low | Yes: nobody keeps a checkout there by chance |
| The Linux servers never run → E19-S3 | Info | Yes: they are built and read; the image story runs them |
| The ARM server is not position independent → E19-S3's docs | Info | Yes: Rust's target offers no static-pie there |
| No gate runs `--server` → E19-S3 | Info | Yes: each release runs it, and so did every round and this Verify |
| Rust's licence page leaves out two crates → the next toolchain | Info | Yes: it is Rust's own page, shipped as it is |
| The bill does not list the web folder's fonts → E20-S8a | Info | Yes: their licence texts lie beside them in web/fonts |

**Nothing Critical or High is open for E19-S1.** Its one High (F-1393) is closed by round 3 (the Checker's real build with the folder typed in capitals after `//`: the same seven files; Verify hashed the four Mac servers itself).

## Verify's own notes

- **V-1 (Info, words).** The lead's note for this Verify says the waiver file "has no row". It has one (E20-S8b's renamed larsal-web test), as lead row 4 and part 2 ("1 waived") say. 0 lost and 0 newly ignored hold. No row; the note is not a record.
- **V-2 (Info, words).** The note names builds/records-m45/picks-check.txt; m45 has none (only m43's and m44's exist). picks-lines.txt and build.txt stand in: E19-S1 has 2 paths, no merged place and line unions [].
- **V-3 (nit).** The pick's message says "with and without teams". larsal-server has no `teams` feature yet, so today one form is built, as the decision row on `teams` says. No row: the message is the approved round's.
- **V-4 (Info).** F-1393's area names scripts/repro-build.sh:104 and F-1394's :149, round 2's lines. Round 3's fixes stand at :108 and :153; the proposed status cells say so.
- **V-5 (Info, process).** Verify's own builds at 376ff382 did not run: queued at 16:38:47, they waited behind older steps, and the side lane holds heavy steps below 40 % on battery (18 % at 16:38, 5 % at 17:59, discharging, powermode 2). They are ready in Verify's proof/chain.sh (two Mac builds at 376ff382 in two folders, the second typed in capitals after `//` with false tools beside cargo; the Linux builds; the four mutants) and chain2.sh (the web mode twice). Not a finding against the story.
- **V-6 (Info, tools).** bash 3.2 writes a here document to /var/tmp, /tmp or the working folder, never to TMPDIR. Under a guard profile that allows writes only in the root, a script started outside its root loses its here documents; Verify's first mutant script would have built unmutated copies and read them as survivors. It now starts in its root and stops a mutant whose substitution fails. scripts/repro-build.sh is not hit: its here document runs in the build copy.

## Limits of this signature

- Verify's own builds at 376ff382 did not run: queued at 16:38:47, they waited behind older steps, and the side lane holds heavy steps below 40 % on battery (18 % at 16:38, 5 % at 17:59, discharging, powermode 2). Check 1 rests on the approved head's real builds, whose two scripts 376ff382 holds byte for byte; the four mutants on earlier rounds' proofs of the same lines; F-1402 on the Checker's stub of cargo.
- The Linux servers are built and read, never run (no Linux here); they were built on the approved head, none at 376ff382.
- One Mac, one Xcode (Apple clang 21.0.0, SDK 26A425), one toolchain (1.99.1). A build on another Mac is E19-S3's.
- No timing of record: the light steps ran on battery beside other runs.
- The musl author's own published checksum was not looked up (no network); the SHA-1 is the decision row's.

## Evidence

Each file's bytes and SHA-256, read at the end of this Verify. The lead's files are named from larsal-checkpoints/resume-2026-11-06/, Verify's from its root /private/tmp/larsal-m45v-e19s1-ucCwwS9h.

| File | What | Bytes | SHA-256 |
|---|---|---|---|
| builds/m45-verify/note.txt | the lead's note for this Verify | 7,113 | `f6890428d56654b4636dafd115c9da96812821697928c7f51b5d7328f4458dbe` |
| builds/m45-verify/run-facts.txt | the lead's run facts, RUN PASSED | 4,513 | `5812aa43cb61599d9b98ddf15b6b448b838059d9cdfc70021eb60acbba7257b0` |
| builds/records-m45/lead-rows.md | the lead's m45 rows, as Verify read them | 103,188 | `1764405bc82cf994c0eca584603f722c94f22789309f463d6055f314034fed40` |
| builds/records-m45/waivers-m45.json | the run's waivers, one row | 946 | `4cf9ab76c2158015a1be89f9e4900f32a4d290ea9721fda51d86ce445d07415a` |
| builds/records-m45/picks-lines.txt | the line check of every pick | 9,848 | `ca1bfd07cbd2c9890aeaf01ba6dc7fcd88dab6427f2b9885e499ad04b28c13a3` |
| builds/records-m45/build.txt | the build of candidate-m45 | 6,381 | `209cee2e553b62aee23e8481761370bc34817f9f81ec8fbe11f810c686000b30` |
| builds/e19s1/r3-landing-rulings.md | the lead's rulings L1 to L4 | 1,777 | `25fac12c86b1681b32c06bb441217673170fa18a47d8d8d23925141d194584ee` |
| builds/e19s1/r3/fix.patch | the reviewed patch | 6,765 | `b01c939743e9295172cc44565372a44f1ed328b9630ed1a1e9b0dbdf4b681ae2` |
| builds/e19s1/r3/source-seal.json | the Builder's seal | 244 | `d8272085353e87f343641c1a39da67bc9f7a6d1d86ad06c10ae78d029d33a5a5` |
| builds/e19s1/r3/c1/FINAL-SEAL.json | Checker 1's seal; r3/c1-FINAL-SEAL.json and its root's are equal | 4,141 | `788bc3e1862113087cf5b28e5dffcd9864ccfecbafbf7f2d5bbf0e517c681b5e` |
| builds/e19s1/r3/results-r1213/c1.json | Checker 1's result | 31,300 | `e95e26ebd95a45644812464722b5f4b8a50cc52fa688fb0e9eed23949c181dbf` |
| builds/e19s1/r3/c1-report.md | Checker 1's report | 19,465 | `2e561d23c9d36f4981aea9925e7e26666a4467366ab4d3d63baaa176cf42b798` |
| builds/e19s1/r3/proposed-LD.md | the Builder's decision rows | 7,923 | `3861d916a2a2706316574a8329779c79f17b823c2d9a1fcc9c7187adfeb15fe4` |
| builds/e19s1/r3/proposed-findings.md | the Builder's findings rows | 2,908 | `2dd08403d093b0298ded4e4a6036aba519672fce4f9421af2dd944f310993402` |
| builds/e19s1/r3/proposed-cards.md | the Builder's card words | 517 | `900b48ad9925ee95195a5cbd6475a886f971bfd112231da76e1ec1711210ad73` |
| builds/e19s1/r3/prove3.txt | the Builder's builds, each target twice | 7,457 | `f67c1823c01b6ed85f599a1d362f432eb16876a73ebb6a9160aab0bd693cbdfa` |
| builds/e19s1/r3/refuse3.txt | the Builder's refusals | 5,150 | `cc99c6a59bcd6a3668b6a30bde13f7abce3393b07f7c3e7143df61ab5c634536` |
| builds/e19s1/r3/git3.txt | the Builder's BUILDINFO tree states | 1,003 | `96779ef2980f22bd1e63456c4fffb5aeddd227a55db4fcca9395abe1d3ca3249` |
| builds/e19s1/r3/c1-proof/build3.txt | Checker 1's Mac build | 1,766 | `c9ad246a1fe4c805ef60f450024a21798f25c81f3e2f2738e40403fd0cc1311e` |
| builds/e19s1/r3/c1-proof/extra3.txt | Checker 1's C1R3-01 input and its fix | 3,151 | `763f94ebeb4ca41e68e694642fbdda74f5c91af030ed1c8a3e7a6a847400a6ec` |
| builds/e19s1/r3/c1-proof/chars-fix.txt | Checker 1's fix of line 109 | 1,151 | `a2759047eb77564c6fd0cdfa17ce7eefd8383eef3a48c63cd0837ce89e37575b` |
| builds/e19s1/r3/c1-proof/nl-fix.txt | Checker 1's fix for the newline | 437 | `816090e2ef8ee3bbf87dddc5e9dd49556160ff4f8378132c07bdbdb44937ea0c` |
| test-names-1bf6717.json | the run's baseline of test names (m44) | 690,721 | `8954d89c8d9ef396d4f2d6e1a57af530fc0e4541e1c4235199bd4d838a572a38` |
| builds/e19s1/r3/c1-proof/break3.txt | Checker 1's breaks: the folder's spellings, tools, HOME, the web map, the path stop | 19,412 | `1c715d353eb80c1f740a72a2697e2a010c16c46f2f233a2d660a520fd89a3cbe` |
| builds/e19s1/r2/prove2.txt | round 2's Builder: the test-feature stop | 7,171 | `3c1b3b84903fe0a097917c6f29201be5aa56c72150ec63ae1763ce2760689946` |
| builds/e19s1/r2/c1-proof/undo.txt | round 2's Checker: httpdate left out, the bill stop | 697 | `ab59ec95842e2b0b741b6962b0a185914468d88b5efc1e63f302ce70fc612a1c` |
| builds/e19s1/r2/c1-proof/stubbed.txt | round 2's Checker: six test features, the test-feature stop | 1,779 | `07b1e7395bc7bd7e285dfe4e87e260696ed58027180637cc71ae37a336f18544` |
| builds/e19s1/r2/c1-proof/more.txt | round 2's Checker: the toolchain folder in a server, the path stop | 688 | `e152825b59828ab03dec28b0798454e3b180109e9c9fbe96de4da9d0c77c33ff` |
| builds/e19s1/r2/c1-proof/once.txt | round 2's Checker: HOME elsewhere in an output, the path stop | 489 | `690e033ed97cf22f44e4771b35928961171967a31ef465ec7cde622e7d61d1b4` |
| builds/e19s1/r1/prove.txt | round 1's Builder: the TEST key and ring left out | 6,399 | `d6722aa64bbd3382b72dae9f0ae68e7795ad7ddb617f19a1751e92a316ac82c0` |
| builds/e19s1/r1/c1-proof/batch3.txt | round 1's Checker: the TEST key and subtle left out | 3,143 | `e0e6189f8b36d71388165081b40c11dc1e516740318842376c4eac530328a736` |
| /private/tmp/larsal-gc-376ff38-DA5y/run.json | part 1; the lead's copy in builds/m45-run/part1 is equal | 15,716 | `e845cd1dacfb97c9207c6233917d1fab8990a5ed7a0ef8dff32f4e9d9cf2baf2` |
| /private/tmp/larsal-gc-376ff38-DA5y/summary.json | part 1; the lead's copy in builds/m45-run/part1 is equal | 4,966 | `48a268921cd24ba9f13b64b09b6716b7b9f0055334bac0090ec63d9f72a658c7` |
| /private/tmp/larsal-gc-376ff38-DA5y/test-names.json | part 1; the lead's copy in builds/m45-run/part1 is equal | 70 | `0d580602f9116c3aa6c7efc0641dc7eb2e5c6cadda1f83d148806fe326371a14` |
| /private/tmp/larsal-gc-376ff38-8Fe3/run.json | part 2; the lead's copy in builds/m45-run/part2 is equal | 16,721 | `cffbcff28c9bac193e82a2ba197f3873e58a6434df4fa479994a7eed95f5547f` |
| /private/tmp/larsal-gc-376ff38-8Fe3/summary.json | part 2; the lead's copy in builds/m45-run/part2 is equal | 19,235 | `dcbd95edc775e43ac20e37acff9fe1e9761e0410df51dd1236922971e4e834e1` |
| /private/tmp/larsal-gc-376ff38-8Fe3/test-names.json | part 2; the lead's copy in builds/m45-run/part2 is equal | 650,380 | `8259924498867c1b099368279515f5d8e85681ebe436a6fceeca266b7c8a2bf3` |
| /private/tmp/larsal-gc-376ff38-Tssa/run.json | part 3; the lead's copy in builds/m45-run/part3 is equal | 17,934 | `cf5a24d73427959c8dc60cbcca6f4d1d9bf7389825db22cfa3611f51dbf1b4da` |
| /private/tmp/larsal-gc-376ff38-Tssa/summary.json | part 3; the lead's copy in builds/m45-run/part3 is equal | 19,888 | `91c492402e5e68eb9685a5dc420fafdd869c812a104c0fcfd621e5363d7ab7f1` |
| /private/tmp/larsal-gc-376ff38-Tssa/test-names.json | part 3; the lead's copy in builds/m45-run/part3 is equal | 37,264 | `eadac6429bf389ce5027514b129d63ac9966c90aaf281191b80bb4cb26c496f0` |
| proof/pick.txt | the pick, the patch on its base, paths, blobs, the commits' authors, trailers and chain | 4,018 | `32a76b2963da334ac8933968e0921af2fc6f1e0fe2593d3d33b42296e2a2a020` |
| proof/tables.txt | the tables commit, value by value | 1,456 | `1697ea5d41d1eae59994a9430b605550420d9d49c2a81f01067282423e4b23bb` |
| proof/runcheck.txt | the three parts recomputed: copies, roles, commit, tool, ties, native counts | 5,249 | `16f22ca0a56ba2b2107831f1ab853eda5f9b15530b7f7e63387fd32084a39aa3` |
| proof/fuzzroutes.txt | part 3's fuzz rows against routes.json, and each part's failures and drift | 2,001 | `91841e74c6d34e074683be52d49ffb7d17b2e263fbbd0cfbbe1f3696f871d083` |
| proof/vendor73.txt | the 73 vendored files against the four .crate archives | 2,102 | `20646256f93774af66c411845ab0bf059c31745a6b4ba4c20e11c53449433d88` |
| proof/check-vendor.txt | scripts/check-vendor.sh in Verify's clone | 234 | `d0e6a48b46658b44bb657128b05201d90f1c8a80feab5452041ffe9374e49ae9` |
| proof/refusals.txt | the 18 refusals | 3,544 | `e62a9eef9872865b8a39adf52938450542194bf0d1c3ffbbb8a841d6e1efe379` |
| proof/sbom.txt | the three server bills, the app's three files with both scripts, F-1400's input | 2,143 | `6430dba942b860f0cec8ee6024998ecb22b923ba1ad6306f6311a4101fb86397` |
| proof/notices.txt | each bill's licence texts and checksums | 872 | `3a08470e9fddcdd3906ffe8eb50c2d23a6a03310f8da27f1043149723fc04c36` |
| proof/light2.txt | C1R3-06's two Intel bills; BUILDINFO's git lines in demo repositories | 1,587 | `44efdd5840c5c8bcc45950a9fa15e430d0e601ca5045927b5f419bbab93997ce` |
| proof/inputs.txt | the pinned archives against the toolchain's channel manifest; musl's SHA-1 | 989 | `f7ce616e41bacb2917dd9e1e23ad38f7cb46a6c1d84c49823996d89172f1bcad` |
| proof/readr3.txt | the approved head's servers, read: SHA-256, sizes, file types, build paths | 2,390 | `eb572635d1282419d10b59abbb01354b9078146398ff928f365eb799a60357ff` |
| proof/machosig.txt | the approved head's Mac server: signature flags, rpaths, linked libraries | 812 | `edd75a1f41e992b15b0d0a912960c4f9a1bd5f03a138437e8d8fddab1720a9a0` |
| proof/stops-history.txt | the stop block of rounds 1 and 2 against 376ff382 | 882 | `74ea2586b7a779e95949042e4b3c43276ffc5f9df9ee1d3ecb6b92c916d30cdc` |
| proof/m45server.txt | what m45 changes in what the server is built from | 7,468 | `f2deb35dc6779016d3a5bca4070dcfb38b93fd7755bfe7078bd351a7bc9f8d26` |
| proof/static.txt | the server path read for network, signing and writes | 3,511 | `91f1810fa1459ebdc95d7ffa899a1c4dcb2286d7edbf646c2982a1aeec82556e` |
| proof/power.log | the power state when the heavy steps were queued | 175 | `e655f56dd8740f137f4d281bfddb4379a64c349f8486e6e44b6bda3aab45a2d7` |
| proof/mac2.txt | the side lane's wait lines for the two Mac builds, which never started | 1,584 | `d2579a1f3e4d440d1e4779aa48ac3b3ac4440f3fbd80075969a31668cb421ecf` |
| proof/pick.sh | Verify's tool | 2,933 | `0166ef6586f7e66d7a6580da0ca7f9b2d7d3240a31cf67faa0cc25aaf07bd4c0` |
| proof/tables.py | Verify's tool | 4,431 | `9869092d258a1000e797e41236d9fd2ae5e74c22638627dcb4e187fda0b18da7` |
| proof/runcheck.py | Verify's tool | 4,386 | `a4605980abb4dd49dcd1d6a720bcaa3cb7a75006d7176d76463a779792493fce` |
| proof/vendor73.py | Verify's tool | 4,561 | `0e8cf4c816abe503fce89d3e10f172e3abfcd29dbe0420893dbba6f594ec9965` |
| proof/refusals.sh | Verify's tool | 2,621 | `b3af6ffa911ed34cd8ec7aa8e29c3b403c428cf0fa55e4a4ba6d26ae6cba3b2c` |
| proof/sbom.sh | Verify's tool | 2,354 | `a267d7695848a5b89b8ad21a7949cd1e3f055ccc5ca80fc31673a57da42506dc` |
| proof/notices.py | Verify's tool | 1,778 | `2f83095599ee9daa8b4e3f0c9bde5b3a9633f9e1d2e136a20d16993081995000` |
| proof/light2.sh | Verify's tool | 2,852 | `ea09c262cea39606fe7c372bc85cd922b20c153ebdde230274325d08be06175b` |
| proof/mac2.sh | Verify's tool | 5,157 | `6308d03dcad831f6988ee3cfe0229dd45300ea4b44b92865d3f75aff098b40e7` |
| proof/linux.sh | Verify's tool | 1,067 | `f33c7f17e641500732ba7f96ac21cbd9649653ac646f342b2aee119e5c43c17f` |
| proof/mutants.sh | Verify's tool | 3,581 | `7f797eb511131af5c2d32f245bfabe4d64e3f3db8e18b6cab80319c6a40f3f7c` |
| proof/webcase.sh | Verify's tool | 1,778 | `bf5eb0c5a6999eb36ddf739f86936a167a0f3adb84f9f99c473bb67859336bd2` |
| proof/chain.sh | Verify's tool | 4,522 | `48e4a15a02d48cbf57b3e335dcdb639bc64df5c21f5275d40faeaf8bab1123d6` |
| proof/chain2.sh | Verify's tool | 1,363 | `30e856803cf232b99e24774453aff451ffa4a45b727f591cf863884c553d4810` |
| proof/compile.sb | Verify's tool | 2,536 | `8f4f0b061f1b447f2157c11e01a35bd8ad0f6fae4d8cdb398abc23104244d768` |
| proof/run-key.sb | Verify's tool | 3,785 | `70d5caabc1d38aeefa0c8d1ce45b33c4ebe1b651a0b690cddbaa89f53a9c3bd1` |
| proof/readr3.sh | Verify's tool | 2,254 | `29915fa097b960b80a58ae8bcc339aa5e4bed6f86df91077c7f1a1eb25597d62` |
| proof/machosig.py | Verify's tool | 2,018 | `e459eaed98634d1f7415b1e4ea8e82f34eb165ecc0f1cdb539f415432c7f560b` |
| proof/evidence.py | Verify's tool | 8,495 | `c8f26e884e75a862da8c67b5495a0d59e44e4d4abdf3a825041547eb35bd45d3` |

## Report end

Story: E19-S1. Files changed in the project: none. Proposed: this page, E19-S1-verify-report.md, E19-S1-proposed-rows.md and FINAL-SEAL.json (Verify's root, and larsal-checkpoints/resume-2026-11-06/builds/e19s1-verify). Proof: the tables above and Verify's proof/. Open: the rows above, and Verify's own builds at 376ff382 (power). Next step: the lead lands E19-S1 as Done with these rows, then runs Verify's queued side-lane steps on AC power.
