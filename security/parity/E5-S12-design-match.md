# E5-S12 part 1: Verify (Design match: the shared parts)

- Story: E5-S12 Design match, part 1 "the shared parts": R1 to R6 of its brief (`builds/e5s12a/brief.md`; R7, W-08's page, moved to part 2). F-217's line boxes fixed at their root; every disabled Btn drawn at the locked mockup's 0.55, whole and never twice (F-955, LD-943 amended); the check mark's tick, the 1 pt unchecked borders and the field's text 2 pt in (F-640 parts 1 and 2); the three bin tests in their own folders (LD-358); marks at their rows' tops; the drawing tests; and the parity report `design/parity/e5-s12/` (every frame the app drew at its base, light and dark, measured against Option A).
- Date: 2026-12-18 (m46). Times from `/bin/date`, +0100.
- Role: Verify, one agent, private root `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj` (mode 0700), from a private clone of Main's candidate.
- Result: **signed with limits.** Part 1 lands as picked. The story stays **in work** (LD-1520): part 2, after the last Mac screen has landed, measures the frames that came since, takes each open difference of the report's open list to its fix or to the owner (AT-K05; the proposal review, LD-363; W-08), writes W-08's page (R7) and closes the Checks line.
- Candidate: `candidate-m46` at `4724c3cb95c3793c1dd03449d239b2202066031b` (tree `78ace7643ae6dbdc30aa4f682c9297ca32f56b43`), on Main `53ecd03e1ae016146f2636a15d65021e33437b49`.

## The whole difference

| What | Commit (tree) | Paths | Proof |
|---|---|---|---|
| The approved round 2 | `60bfc24ba88067fef32878e905456643d410604a` (tree `3efc6b7e0eabe526a3c33ff00ee68d3e14ac0b36`) on base `53ecd03e` | 447 | `fix.patch` SHA-256 `314236a3c62d8692f6833747eb8a161a51779d37904d87e8c1c0e6336a364f69` applies to the base (`git apply --cached`) and gives tree `3efc6b7e`. The bundle (`28108e5a…`, "is okay") holds that head with that tree, and `git diff --binary` base to head hashes to the patch's SHA-256. The source seal (`8937527c…`) and Checker 1's seal (`e971ef5c…`; its root copy and the lead's copy are equal) name the same head. Checker 1's result `c1.json` reads APPROVE_EXACT_CANDIDATE for it. Round 2 differs from round 1's head `0fd4778b` only in `report.md` and `report.html`; the `macos/` trees of `0fd4778b`, `60bfc24b` and run 64d's commit `2b79bc4a` are one tree, `2f205df3`. |
| E5-S12's pick | `f9d2ee93240ddbee3d773a39bbd64d57b52de623`, parent `ccf28069` | 447: 427 under `design/parity/e5-s12/` (`report.md`, `report.html`, `findings.json`, 270 app images, 154 diff images), 13 in `macos/Larsal`, 7 in `macos/LarsalTests` | Exactly the approved paths. On each, the pick's parent holds the base's blob (447 of 447) and the pick gives the approved blob, mode and SHA-1 (447 of 447). The line check of `pick_patch.py` ('paths 447 line unions with BASE: []') and `LINES PASS`. No m46 commit after the pick touches these paths; at the top all 447 equal the approved blobs. |
| The other m46 commits on the story's files | 16 commits | 0 shared paths | E24-S5's pick `48a3d938` is the only other commit under `macos/`: 17 files of its own (the passkey exchange sheet, its model and tests, `project.pbxproj`, `MainWindowModel.swift`, `AppDelegate.swift`, `LarsalCommandsVault.swift`, `MenuBarTests.swift`, `ScreenProtectionTests.swift`), none of E5-S12's 447. Its sheet's buttons are Btns with `.disabled(…)` and no dimming of their own (`PasskeyExchangeView.swift`:171, :214, :238, :281), so R2 dims them once and never twice; its one `.opacity(0)` hides a default-action button. Both meanings kept: E24-S5's 26 new Swift tests and E5-S12's 10 pass together at the top. The only `.opacity(off ? 0.55 : 1)` left on a control (`GroupEditor.swift`:162) wraps a row with a Switch, not a Btn. |
| The tables | `4724c3cb95c3793c1dd03449d239b2202066031b` | 3: `scripts/guarded/tables/pins.json`, `routes.json`, `native-expected.txt` | `programs.json` and `needs.json` unchanged (equal to the base's). `pins.json`: the same top-level keys and 69 rows with the same keys; `reviewed_commit` `287ef744` to `f9d2ee93`; the review "m46" added, no older review changed; byte checks unchanged; 87 pins moved in 60 rows, each new pin equal to the object at `f9d2ee93` and each old one equal to the base's, each on a path an m46 commit changed; no other field changed, no grant added or widened, no unmoved pin that differs from the top. `routes.json`: exactly three values: `fuzz_bins` and `fuzz_routes` `exchange_read` added (E24-S5; the route equals the SHA-256 of `fuzz/fuzz_targets/exchange_read.rs`, `5ca4a16f…`, and the bin block equals `fuzz/Cargo.toml`'s), `fuzz_routes` `proto_webauthn` `3ee3fa2d…` to `284299db…` (E20-S9 part 1; equal to its target's SHA-256). `native-expected.txt` `633 19` to `669 19`: Swift +36, E24-S5's 26 and E5-S12's 10; APP-09 unchanged. E5-S12 changes no crate, so it moves no program, route or need. |

All 17 m46 commits (`53ecd03e..4724c3cb`, no merge): author and committer the owner's commit identity, 0 trailer lines, no tool or agent names in any message.

The merged meaning at the top (`m44_meaning.py` from Verify's clone, base to top): `promise.tsv` 24 rows, 24 lines found in 210 places; `project.pbxproj` 49 objects, plutil reads it; merge marks: 567 changed files read; MEANING PASS. The promise test `e13s8_c1_09_r9_promise_places_match_the_table` is ok in part 2 (HOST-RULES 15). Unchanged from the base to the top: all of `design/option-a/` and `extension/test/driver.py`.

## The run of record

The lead's run facts (`builds/m46-verify/run-facts.txt`, SHA-256 `7d0d6edd…`, first line `RUN PASSED.`). Verify read each part's files in its root and in the lead's copies (`builds/m46-run/part1` to `part3`): every copy equals its root file byte for byte.

| Part | Root | Steps | Result | Time (owner cap 3,540 s) | Baseline (`test-names-376ff38.json`, `2406b79a…`) |
|---|---|---|---|---|---|
| 1 of 3 | `/private/tmp/larsal-gc-4724c3c-Ie22` | static | Overall PASS (only static); 19 of 19 steps; names PASS, 13,357 files | 908.8 s, hold 0.0 s | 0 compared |
| 2 of 3 | `/private/tmp/larsal-gc-4724c3c-JZNG` | rust | Overall PASS (only rust); 6,709 passed, 0 failed, 180 ignored, 210 of 210 programs; 3 ignored tests run alone, 3 passed | 1,836.0 s, hold 0.0 s | 6,710 compared, 0 lost, 0 newly ignored, 0 waived, 179 new |
| 3 of 3 | `/private/tmp/larsal-gc-4724c3c-ZpxH` | native, docs, fuzz | Overall PASS (only native,docs,fuzz); Swift 669 of 669 (log, bundle and database agree); APP-09 19 of 19; docs 26 passed; fuzz 46 routes, all exit 0, fewest runs 1,081 | 1,392.1 s, hold 90.0 s | 678 compared, 0 lost, 0 newly ignored, 0 waived, 36 new |

- Each part names commit `4724c3cb` and tree `78ace764`, ran exactly its own steps, each exit 0, and its 23 tool files equal `scripts/guarded` at the commit ("tool against the commit: equal"). Custody changed 0, tool drift none, failures none, grants 69 read and 0 withheld (`reviewed_commit` `f9d2ee93`); source and sentinels unchanged.
- The chain: part 2 names part 1 by its `run.json` (`b54bbba1…`) and `summary.json` (`aba9626d…`); part 3 names parts 1 and 2, part 2 by `run.json` `3118398e…` and `summary.json` `68df5627…`. Each SHA-256 equals the file in the root.
- Swift 669 and APP-09 19 equal `native-expected.txt` at the top. The 46 fuzz targets that ran are the 46 of `routes.json`'s `fuzz_routes`, the same set (`exchange_read` 239,729 runs, `proto_webauthn` 512,815).
- The native step's three attempts: G1 (the Swift steps of check.sh's G1: SwiftLint strict and swift format) exit 0, 5.4 s; A1 (the build; its gate needs `-warnings-as-errors` in the build log) exit 0, 235.3 s; B1 (the tests) exit 0, 413.8 s. Gate failures 0 in each: no window of the run was listed on screen (B1 took 136 window samples).
- The 36 new names of part 3: E5-S12's 10 and E24-S5's 26 (`PasskeyExchangeTests`, `PasskeyImportTests`). Waivers: `waivers-m46.json` (`5e5063d6…`) has no row.
- Crash reports: part 2 has 9 new, all from Rust tests on purpose (the lead's facts: 4 of `guard_child` and `prompt_child`, 5 the CLI's SIGQUIT re-raise of F-851 in fil02's window; own and not on purpose: none). Parts 1 and 3: none. None is this story's: it changes no crate, and part 3, where its Swift ran, has none.
- Try 1 (roots `…-ARck`, `…-K7Lz`, `…-jv3l`) failed in part 3 only, at `PlatformTests/Signals/quitSignals()` (APP-09.27's one-minute bound) at a load near 7.45; the lead ruled the cause outside the candidate (lead rows, row 14; F-641). That test is on this part's run-alone list (proposed LD row 2, LD-1793) and passed in try 2, the run of record.
- Power: at the lead's fill, 80 %, AC attached, powermode 0 (the lead's note). Verify's own side-lane step at 07:47:53: AC, 100 %, charged, powermode 0.

## The story's tests by name

Part 1 adds 10 Swift tests; all are ok in part 3 (part 3's `test-names.json`, commit `4724c3cb`, 714 entries, all ok). Swift moves by E5-S12's 10 exactly (with E24-S5's 26: 633 to 669). It changes no crate, so no Rust program is its own.

| Test | Rule | Part 3 |
|---|---|---|
| `LineBoxTests/lines(_:)` | R1, F-217: one, two and three lines are n times the line height, 7 size pairs, 5 faces | ok |
| `SharedPartsShotsTests/longTitleLines()` | R1, R6: a long entry title in the detail | ok |
| `SharedPartsShotsTests/frame(_:)` | R6: the drawn states (a two-line path help, a three-line Help, a three-line dialog message, a long title, Organize with Expires on and off), light and dark | ok |
| `BtnLookTests/matrix()` | R2, C3: every kind and size, ready and disabled, light and dark | ok |
| `BtnLookTests/dimmedGroups()` | R2: a Btn in a group dimmed as a whole is not dimmed again | ok |
| `CheckFieldLookTests/tick()` | R3, F-640 (1): the CSS tick | ok |
| `CheckFieldLookTests/uncheckedBorders()` | R3, F-640 (1): 1 pt of --control | ok |
| `CheckFieldLookTests/marksAtRowTop()` | R3, R5: marks at their rows' tops | ok |
| `CheckFieldLookTests/fieldTextStart()` | R3, F-640 (2): the field's text 2 pt in | ok |
| `BinFolderTests/lateSaveStaysInItsFolder()` | R4, LD-358: a late save never reaches the next bin test's fresh demo vault | ok |

The base's tests this part changes or leans on, ok in part 3: `FileSuites/FileSnapshotTests/disabledEncryptFileLooksDisabled()` (its control is now `bareOff != bareOn` and `offPlain == bareOff`) and `frame(_:)`; `ParityEditorPagesTests/emptyBin()`, `deleteForever()` and `moveToBin()` (each on `binFolder(_:)`, a new folder every run) and the 13 others of that suite; `ShareSnapshotTests/frame(_:)` (W-15 without `helpRow()`); `BrowserAskTests` (6).

The tests of proposed LD row 2 (LD-1793), all ok in this run beside the whole suite. Taken off the run-alone list: `ParityEditorPagesTests/emptyBin()`, `deleteForever()` and `ParityEditorFilesTests/expiry()`. Kept on it: `ScreenTests/searchSpeed()`, `PlatformTests/Signals/quitSignals()`, `LarsalSettingsEffectsTests/searchClearRestartsOnSelection()`, `DataSafetyTests/f086ChangedCopyAsksAndSaves()`, and in part 2 (sync and workspace lanes) `f165_int08_38_a_deep_chain_import_never_holds_the_lock_at_either_unlock`, `f165_int08_38_an_edit_during_the_trial_wins_and_the_share_imports_again` and `ld_297_3_at_a08_a_fifo_at_the_container_path_never_waits`.

## The Checks line (plan/epics.md), one by one

At the top, `plan/epics.md`:272 reads "- Checks: AT-K05 passes; every difference fixed or approved by the owner."

| Check | Status | Proof |
|---|---|---|
| AT-K05 passes (`plan/attacks-and-checks.md`:133: screenshots of every screen next to the mockup; matches, or each difference approved by the owner) | Measured for every frame the app drew at the base; carried to part 2 | `design/parity/e5-s12/report.md`: 76 Mac frames of `manifest.json` (4 not drawn: later or replaced), checks 1 to 5 at the base 43 PASS and 29 FAIL, after the change 43 and 29; 88 landed proposal frames, 16 PASS and 72 FAIL at the base, 18 and 70 after. Its open list gives every open difference with its row and where it goes. Part 2 measures the frames that came since (E24-S5's 11 among them) and takes the list to the owner. |
| Every difference fixed or approved by the owner | Part 1 fixed the shared parts; the rest are rows | F-217, F-955 and F-640's parts 1 and 2 fixed (below). Each other difference is a row: a card's words over the mockup's, a known difference of an earlier report, or a new findings row (proposed rows). The owner's approval comes through the proposal review (LD-363) and W-08, in part 2. |

## The brief's checks (C1 to C6), one by one

| Check | Result | Proof |
|---|---|---|
| C1 R1's test, and its red proof with 1.3 em | Passed | `LineBoxTests/lines(_:)` ok in part 3. Mutant M1 (1.3 em back, run 65): red at `LineBoxTests.swift`:39 (35 issues), `SharedPartsShotsTests`:134, `ShareSnapshotTests`:180, `BrowserAskTests`:46 and :61. Its limit (the test reads heights rounded to a whole point) is a carried Low row. |
| C2 Every frame, against Option A, light and dark | Passed for part 1, with its open list | The report, 270 app images and 154 diff images, at the top equal to the approved blobs. The app images are run 64d's shots byte for byte (270 of 270). Checker 1 measured 12 blind-drawn frames with its own comparison: all agree. Verify at the top: of part 3's shots of the 270 committed frame-themes, 179 are byte-equal to the committed images, 50 have the same tree with digits masked (times, codes), 29 the same text with boxes moved only by a live value (a code's countdown, up to 7.5 pt; a run-folder path, 0.5 to 5 pt), and 12 differ in tree by live values only: generated passwords (6), run-folder paths and the lock time (4), and the security key's status line (2: Verify's note 2). |
| C3 R2's matrix | Passed | `BtnLookTests/matrix()` and `dimmedGroups()` ok in part 3. Mutants red: M2 (one kind left out) at `BtnLookTests`:119; N1 (a ready Btn dimmed) at `BtnLookTests`:109, :110, :114, :119, `FileSnapshotTests`:165, :171, `PasskeyFrontTests`:116; M3 (a group's Btn dimmed twice) at `BtnLookTests`:133, :136, `PasskeyFrontTests`:116; M4 (FileButton's .45 back) at `FileSnapshotTests`:172. |
| C4 The whole Swift suite with warnings as errors; SwiftLint strict and swift format clean; names against the baseline | Passed | Part 3: A1 exit 0 (warnings as errors), G1 exit 0, B1 669 of 669; 678 names compared, 0 lost, 0 newly ignored, 36 new. |
| C5 No window, focus or clipboard | Passed | The guarded tool's native step is the only place the app's Swift was built and run (part 3; gate failures 0; no window listed on screen). `BtnLookTests` draws in an offscreen window that is never ordered in. The proposal renders are the Builder's (driver.py, with its own window guard). Verify ran no app, no Swift and no browser. |
| C6 The name guard; HOST-RULES 15 | Passed | Part 1: names PASS, 13,357 files at the top. `scripts/check-names.sh` from Verify's clone on each proposed file: PASS. HOST-RULES 15: MEANING PASS and the promise test ok (above). |

## Key handling (rule 3, rule 4, LD-340)

- **What this part's code reaches:** no secret. It is look code: line boxes (`Theme.swift`), Btn's dimming (`Controls.swift`), the check mark and the field's text start (`Forms.swift`), row marks and titles (`NewVaultParts.swift`, `RailView.swift`, `Dialogs.swift`, `GeneratorPanel.swift`, `VaultSettingsPages.swift`) and the taken-out dims (`FileSheet.swift`, `EditorEntryPage.swift`, `GroupEditor.swift`, `QrViews.swift`, `BrowserVerify.swift`). Verify searched the pick's Swift diff for pasteboard, password, secret, reveal, keychain, logging and bridge words: no hit (one false hit, `CGAffineTransform`).
- **Next to a secret:** `QrViews.swift` draws the QR code of a value the user asked to show (rule 4's one exception); the pick only removes two `.opacity` modifiers from its Save Image… and Share… buttons, so the value's path is unchanged. `PlainField` gains `.padding(.leading, 2)`: look only.
- **What keeps keys in Rust:** unchanged. The pick changes no crate, no bridge file and no Rust line, so master keys, passwords and protected fields stay in the Rust core, in the types that wipe their memory when dropped (rule 4); ciphers and random numbers stay in larsal-crypto (rule 3).
- **Tests:** demo vaults only (`ParityDemo`; `BinFolderTests`' two sessions on demo vaults in their own folders under the run root); drawing offscreen.
- **Judgement:** nothing in this part widens where a secret lives or how long it lives. One Checker, as planned for a part that is not Sensitive.

## What the guarded run does not cover, and what proves it instead

| What | This part needs it? | Proof |
|---|---|---|
| C2's proposal-frame renders (driver.py, headless) | Yes | The Builder's render3 (round 1), used again by Checker 1 (12 of its 14 equal to round 1 Checker 1's own renders). Its inputs, `design/option-a/` and `extension/test/driver.py`, are unchanged from the base to the top. Not rendered again by Verify. |
| C2's measurement | Yes | The Builder's report on runs 63 and 64d; Checker 1's own 12-frame measurement agrees; Verify's comparison of the top's shots with the committed images (above). |
| Swift mutants | Yes | Runs 65 and 66, the guarded tool's native runs on mutant commits `982dd094` and `32231884`. Each sits on run 64d's commit `2b79bc4a`, whose `macos/` tree is round 2's head's, and each changes only its mutants' lines. |
| jsc, the browser suites | No | No `web/`, `extension/` or wasm path in the pick. |
| Fuzz time | No | No fuzz route of this part. |
| Reproducible build | No | No crate changes; Verify builds no app. |
| A withdrawn guarded run | None | `PENDING-RUNS.txt` names none pending. Checker 1's limit "run 67 ran on 0fd4778b, not on 60bfc24" is closed by part 3: it ran round 2's `macos/` tree at the top. |

## Mutants

Nearest to lost data first. None of this part's mutants sits near a secret.

| Mutant | Where it breaks | Result | Who ran it |
|---|---|---|---|
| M6: LD-358's same-path control: one folder shared by two sessions, the first saving late | `BinFolderTests`:29 | red (run 65) | Builder, guarded; Verify read the commit and the run |
| M3: a group's Btn dimmed twice | `BtnLookTests`:133, :136; `PasskeyFrontTests`:116 | red (run 65) | same |
| M4: FileButton's own .45 back (one of R2's taken-out lines) | `FileSnapshotTests`:172 | red (run 65) | same |
| M2: the disabled look left out for one kind | `BtnLookTests`:119 | red (run 65) | same |
| N1: the disabled look drawn on a ready Btn | `BtnLookTests`:109, :110, :114, :119; `FileSnapshotTests`:165, :171; `PasskeyFrontTests`:116 | red (run 66) | same |
| M1: 1.3 em back | `LineBoxTests`:39 (35 issues) and 4 more | red (run 65) | same |
| M5: the check mark's old glyph | `CheckFieldLookTests`:46 | red (run 65) | same |
| N2: the unchecked border at 1.5 | `CheckFieldLookTests`:61 | red (run 66) | same |
| N3: the field's text padding gone | `CheckFieldLookTests`:93 | red (run 66) | same |
| N4: the mark 1 pt down | `CheckFieldLookTests`:72 | red (run 66) | same |
| N5: the rail title at `minHeight: 24` | `SharedPartsShotsTests`:134 | red (run 66) | same |
| V1: history's Show and Restore row and its open-list line taken out | `r2check.py` (R2-1 search) | red, 4 missed | Verify (side lane) |
| V2: states-server-with-ssh-key's frame id changed in the records | `r2check.py` | red, 2 missed | Verify |
| V3: R3's PlainField line taken out of editor-editor-entry's By rule | `r2rules.py` (R2-2) | red | Verify |
| V4: "In 3 months" back to "drawn at 0.55" | `r2rules.py` | red | Verify |
| V5: the QR sheet's Save Image… reading dropped | `r2dims.py` (R2-3) | red, 2 missed | Verify |
| V6: settings-settings-general's Back read at 0.55 | `r2check.py` | red, 1 missed | Verify |
| V7: e23-s1-binary's findings row taken out | `band045.py` (every 1.10 to 1.30 reading has its row) | red, 2 missed | Verify |
| V8: e22-s1-recipients-mixed's findings row taken out | `band045.py` | red, 2 missed | Verify |

Verify's batch: `tools/mutants.py`, through the side lane (`m46v-e5s12a-mutants`, slot 2, 07:47:53 to 07:47:55, load 4.83): the four checks green on the records as handed over (R2-1: 38 frame-themes, 0 missed; R2-2: 264 By rule texts, 0 missed; R2-3: 260 rows, 0 missed; the 1.10 to 1.30 band: 28 frame-themes in 14 frames, 0 missed), and each of V1 to V8 red: "MUTANTS PASS: 12 cases, 12 as expected". Copies only; the copies were deleted after.

Why Verify ran no Swift mutant: Verify may not run xcodebuild, swift or swiftc. The Swift mutants' proof is the Builder's guarded runs 65 (Swift 632 of 643) and 66 (636 of 643), each failure at its named test; Verify checked that the two mutant commits change exactly the mutants' lines on a `macos/` tree equal to round 2's head.

## Checker notes, judged

Round 2's Checker 1 approved the exact candidate with two findings, neither blocking. The lead's rulings (`r2-landing-rulings.md` L1 and L2; lead rows, E5-S12 (e)) carry both to part 2; Verify agrees.

| Finding | Severity | Real? | Where it goes |
|---|---|---|---|
| C1-R2-F1: `report.md`'s "Areas" labels name a rule that did not act there, in 12 frames (24 frame-themes) | Low | Real. Verify read the definition (`report.md`:315: the labels are "the parts those rulings change") and states-new-empty-vault light (:440 to :445): "R2 disabled Btn: 4 area(s) (Import, CSV and other managers; New Entry)", while its By rule line names New Entry only. No difference is hidden: each area also has its true cause. | Findings row, open to part 2 (L1; `builds/e5s12b/CARRIED-INTO-BRIEF.md`); m46's findings name it as a known gap of the report. |
| C1-R2-F2: `dims.py` reads the base boxes of 50 run-63 shots 1 px low | Nit | Real. Verify counted the run-63 trees whose root frame starts at (0, 0.5): 50 of 364. No band moves (largest gap 0.036, Checker 1). | One findings line, open to part 2 (L2). |

Checker 1's information notes (the history row cites `EditorMorePages.swift`:377-389, and Show's modifier chain starts at :376; one table cell cut at 40 characters; round 1's QR count 14, not 16): records only, no row.

## The open and carried rows

- **Fixed:** F-217 (R1), F-955 (R2), F-640's parts 1 and 2 (R3); F-214's fix stands with its workaround taken out.
- **Open to part 2:** F-640's part 3 (the darker text, a known difference); the disabled controls that are not Btns (Info); the later stories' controls (Info; each also ends when its story lands); history's Show and Restore (Info; then LD-363); dialogs-wi-fi-as-qr (Low); the security key's status line in the shots (Info, widened by Verify's note 2); the reports' text check (Info); dialogs-create-key-file dark (Info); lock-locked-vault-switcher (Info); the three carried Low rows (LineBoxTests' rounding, the untested taken-out dims, New Entry's stale `later`); C1-R2-F1 (Low) and C1-R2-F2 (Nit).
- **Open to the owner's proposal review (LD-363):** the nine E22 and E23 frames whose buttons R2 moves from the proposal's .45 to 0.55 (Info, one row each).
- **Carried items of the brief:** LD-101 (4) moot under LD-162 (proposed LD row 3, LD-1794); E21-S2's V-3 closed by C2's proposal-frame rows; F-217, F-640, F-955 as above; AT-K05 and the Checks line carried to part 2.
- **Nothing Critical or High is open.**

## Verify's own notes (none blocking)

1. Proposed LD row 2 (LD-1793) names the Expires-switch test `ParityEditorPagesTests.expiry` at `ParityEditorPagesTests.swift`:298-303. At the top it is `ParityEditorFilesTests.expiry()`, a suite of its own in that file (:241); the clock is read at :301 and :303 around the press at :302, and the check is at :305. The ruling is right; the adopted row carries the right name and lines, and its Why names run 67's result (it said "queued at handover").
2. The security key's status line ("Waiting for a touch on the security key…") is not tied to one frame. In runs 63, 64d and 67 it showed in states-server-with-ssh-key dark; in m46's part 3 it shows in states-wi-fi light (in place of "Saved at 06:06 · encrypted"), and states-server-with-ssh-key dark shows its save time. So whichever frame the shot-writing suites draw while another test's touch wait is live catches it. The proposed Info row is widened to say so; part 2 finds the flow and keeps it out of the shots.
3. The top's 22 new shots are E24-S5's 11 frames, light and dark. Their trees hold no disabled button (one disabled group each, the window behind the sheet), so R2 moves none of their buttons and no E24 row for LD-363 follows from them. Part 2 measures them as frames that came since.
4. The lead's rows: row 3's Swift move (633 to 669: E24-S5 +26, E5-S12 +10) and row 14's try 2 are as read. The E5-S12 block (a) to (f) stands as written. For (f), Verify's part on the top is the comparison above.

## Limits

1. Verify ran no Swift mutant (no Swift allowed to Verify); the proof is the Builder's guarded runs 65 and 66, on commits Verify read.
2. Verify did not measure pixels against the reference at the top and did not render the proposal frames again. The proof is the Builder's report, Checker 1's own blind 12-frame measurement and Verify's comparison of the top's shots with the committed images (bytes and trees, not pixels).
3. Verify did not look at the images with its own eyes; Checker 1 looked at each frame that moved, in both rounds.
4. One Checker for this part (not Sensitive).
5. The run of record is the lead's; Verify read its files and did not run it again.
6. Part 1 does not close the Checks line: AT-K05 and the owner's approvals are part 2's.

## Evidence

| File | What | SHA-256 |
|---|---|---|
| `larsal-checkpoints/resume-2026-11-06/builds/m46-verify/run-facts.txt` | the lead's run facts | `7d0d6edd390cebbf525db72d669fe722f4eb0d1f66d6ad3e15789be574f92122` |
| `larsal-checkpoints/resume-2026-11-06/builds/m46-verify/note.txt` | the lead's note | `0557c4f0cc8e523a685ff6046dc425d47f94e9dfc23e092bac4763d95ff9e940` |
| `larsal-checkpoints/resume-2026-11-06/builds/records-m46/lead-rows.md` | the lead's rows | `0092a41cf6fcb6c56b1610f4d980aa5c5b2ad8f131872deaf3657dd9edf03ae5` |
| `larsal-checkpoints/resume-2026-11-06/builds/e5s12a/brief.md` | the brief | `44c6d5a54cb2e177b26cd32fd0767807e066223cea088034f802614a2b1eb99b` |
| `larsal-checkpoints/resume-2026-11-06/builds/e5s12a/r2-rulings.md` | round 2's rulings | `3590904b05bab97b3b3ed83dc657f8fff2026fb753cd5a4480b11b5fd2766e17` |
| `larsal-checkpoints/resume-2026-11-06/builds/e5s12a/r2-landing-rulings.md` | the landing rulings | `32947af17bf138d5e5f2fae6fa776fc772d7a5fc53ad04f4daa6cd23cf4a02fb` |
| `larsal-checkpoints/resume-2026-11-06/builds/e5s12a/r2/fix.patch` | round 2's patch | `314236a3c62d8692f6833747eb8a161a51779d37904d87e8c1c0e6336a364f69` |
| `larsal-checkpoints/resume-2026-11-06/builds/e5s12a/r2/e5s12a-r2.bundle` | round 2's bundle | `28108e5aaeac524e62d9e4a93065a0ebe06a3572c55be0900450fad95a38c4a4` |
| `larsal-checkpoints/resume-2026-11-06/builds/e5s12a/r2/source-seal.json` | the source seal | `8937527c46a5c14eb85e01a1b283c8e0a64bef869fb446668bec444e3ff84253` |
| `larsal-checkpoints/resume-2026-11-06/builds/e5s12a/r2/c1-FINAL-SEAL.json` | Checker 1's seal (equal to its root copy) | `e971ef5ce2850ab7fe9686279d2f03d050476e58ec6e2f0fe6833c6988c4721b` |
| `larsal-checkpoints/resume-2026-11-06/builds/e5s12a/r2/results-r1218/c1.json` | Checker 1's result | `7a6b80a50cba37919bfa06a37800c44c15ff56d2915ad4c9038650fd35e78d9a` |
| `larsal-checkpoints/resume-2026-11-06/builds/e5s12a/r2/c1-report.md` | Checker 1's report | `8389489641f7e56e35f696681e6af73d2e201e1d66f833c971be2bdd6199209a` |
| `larsal-checkpoints/resume-2026-11-06/builds/e5s12a/r2/proposed-LD.md` | the Builder's LD rows | `681d97c41731ba541e0fbed37ef870cb6db2c40a91e3ec69ef60507376a24fbf` |
| `larsal-checkpoints/resume-2026-11-06/builds/e5s12a/r2/proposed-cards.md` | the Builder's card words | `ac89d1fd9d022f87dfd8e1463326dfbcf3e17709c48e686489623762c18d0c87` |
| `larsal-checkpoints/resume-2026-11-06/builds/e5s12a/r2/proposed-findings.md` | the Builder's findings rows | `33aadad3e0531dc08d453eaeed091e53bdac0b39ab08809c68af65f25267a0f6` |
| `larsal-checkpoints/resume-2026-11-06/builds/e5s12a/r2/PENDING-RUNS.txt` | pending runs | `fd81ee4658a4eb83981cfaedc46bfc5e98f2265c1fb8a6e6babc8b18dfd1943e` |
| `larsal-checkpoints/resume-2026-11-06/test-names-376ff38.json` | the baseline | `2406b79af5d839a2dba875871b495f8e63e9a6eb0bcfee4ff155f2d6715ad7d0` |
| `larsal-checkpoints/resume-2026-11-06/builds/records-m46/waivers-m46.json` | the waivers (no row) | `5e5063d6aefaff4e529d930d52f86c499086d44410de0f9c9343e8bcfec67f0a` |
| `larsal-checkpoints/resume-2026-11-06/builds/m46-run/part1/run.json` | the lead's copy, part 1 | `b54bbba1cf3f85ae77eb8abc27ac0398804ca7277304ee245d56111c2d34494f` |
| `larsal-checkpoints/resume-2026-11-06/builds/m46-run/part1/summary.json` | the lead's copy, part 1 | `aba9626d6653267812148aadd7382134b2a17e5a677f937ceb0ce5d0db2152fa` |
| `larsal-checkpoints/resume-2026-11-06/builds/m46-run/part2/run.json` | the lead's copy, part 2 | `3118398eeb538bbbd01e96ee15770a29f7c4c274a2483bfc832a190e5eb4722b` |
| `larsal-checkpoints/resume-2026-11-06/builds/m46-run/part2/summary.json` | the lead's copy, part 2 | `68df5627ceefc3087d2cfda48e8e56d7156f5f2ac1566eed353eb24efaeedafa` |
| `larsal-checkpoints/resume-2026-11-06/builds/m46-run/part3/run.json` | the lead's copy, part 3 | `6d0a3075b8f7c283cef8718564fc31f3a7c62ada395d0a3460b04f9c98837b88` |
| `larsal-checkpoints/resume-2026-11-06/builds/m46-run/part3/summary.json` | the lead's copy, part 3 | `36003ede854ba61703ab12153e1f91463c22b02e7e5fe10f9312a47065507585` |
| `larsal-checkpoints/resume-2026-11-06/builds/m46-run/part3/test-names.json` | the lead's copy, part 3 | `2a5826b5e5d3243e408864969fb18e5ee9e411bb3cbc1a9efdf5c39983153c0f` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/bundle-check.txt` | Verify's proof: bundle, head, tree, patch hash | `ba97b73c146b8dfae8c888453d5f53b583652837d76f194443fb30060a34c3de` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/heads-macos.txt` | Verify's proof: round 1 to round 2, `macos/` trees | `9d20bba6979ffb3b554545ea3b4657810df48c3f8ee2fab61e2ea8dfda119181` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/pickcheck.txt` | Verify's proof: the pick's 447 paths | `b846b0ced9b912b3613725d6ce1293b7b1bfafbdb659cc2c152ae0077b430f0c` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/m46-commits.txt` | Verify's proof: identities, trailers, shared paths | `528aa53f2fd417d79a44eb53a1f3f5a1a92f0830503096de74c0e5f1dbd8fe8a` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/tablecheck.txt` | Verify's proof: the tables commit | `af4e7b7b25d9a1b20becaa481f6db79005cd0407b49a9419e73b3eaf90d28d3d` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/m44-meaning-top.txt` | Verify's proof: the merged meaning | `00812ee6ea2b7dd770b68067f82512bbfeab1ee50c7419e1a5733e7acc9fcfb0` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/runcheck-full.txt` | Verify's proof: the run of record, 54 checks, ALL OK | `f25bf6307fa72db2a838b0456b0678d5f73003fe3a00ea44df2bf2b790d56069` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/e5s12-tests-in-part3.txt` | Verify's proof: the story's tests in part 3 | `8407c558fe8145a63b53b63d5327a187aaa64766e09c51691107c84e8bba5563` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/committed-vs-shots.txt` | Verify's proof: committed images against runs 64d, 67 and the top | `73470b636bf975b4ca2740447938dfc6e572a13a18df1263e4f92064e7e95661` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/committed-top-classes.txt` | Verify's proof: the 91 that differ at the top, by class | `161c8a50b7a35a8ed225a46fedc2a82264081e4953adbaf55b5fa28d32ea2a3b` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/shotcmp-top-vs-run64d.txt` | Verify's proof: every shot, top against run 64d | `b74792b94b5e45f406b0731ac6cd76b3f396562753447950d48d4e5194a6cbc4` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/boxdiff-top-vs-run64d.txt` | Verify's proof: what moved, and why | `d66e0635e4469be1369a2c049f5258e40d81777cb8fe13228c9f045759a1a22f` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/treediff-top-vs-run64d.txt` | Verify's proof: the tree differences | `cbf87ce21ef71b2065d78d6f53fb4a94a9a6ac8435ad190aee4ce0cea48cc658` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/c1r2f2-origin.txt` | Verify's proof: C1-R2-F2's 50 trees | `aa5b5b54697f5affcd577375254cdb391c730b120ac048010ae4b5d4837b9273` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/mutants.txt` | Verify's proof: the mutant batch | `3aa2058cd485871cc65fe2cd131d46d88e869185504a8d60d853e1307d3283cf` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/proof/mutants-power.txt` | Verify's proof: time and power at the batch | `08c67bd49c74c98994acfd5fc34dd3f0f982f4a4f25de67be338148c8647ec6a` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/tools/mutants.py` | Verify's tool | `7eccd3d64e9af10fc68ca82758a2cda45cfcf55e23ba2fda702076bc05b08c1f` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/tools/band045.py` | Verify's tool | `c4e351be67da8aa3f9a4feb450dec7d32c860e4c91ad422ff614f241f361f638` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/tools/runcheck.py` | Verify's tool | `17efd871c3925cb0cd978e237021bd5a903f69ef8acc11bc9e116c0960e79545` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/tools/tablecheck.py` | Verify's tool | `01c2cc9ea17da8d1df7280bba03faf456d9579467db5229e38b79970663e2edf` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/tools/pickcheck.py` | Verify's tool | `e7d114f64fba945f6b01b4395318a411ede4826d9ce83d00a4c9f20292ac2aab` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/tools/committed.py` | Verify's tool | `2d51929a3f939009e13beccb8f01ad491e11beea953eee68e0ca5083eab35337` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/tools/shotcmp-top-64d.py` | Verify's tool | `e47d6e218c1097a1ddd150fcf59adc8a73a40758bf82281d6d189b5e02fe4514` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/tools/boxdiff.py` | Verify's tool | `4ef66720284075042ef3a013bc8f9b983edf514f846fc63fd4cfcf06ba86a5e5` |
| `/private/tmp/larsal-m46v-e5s12a-RFNPcVBj/FINAL-SEAL.json` | Verify's seal: every hash of this page and the proposed rows | in the seal |

## Report end

- Story: E5-S12 part 1, in work (part 2 closes the story).
