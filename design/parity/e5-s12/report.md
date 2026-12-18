# Design parity: E5-S12 part 1, the shared parts

Base 53ecd03e (Main's main). Run 63 drew every frame at the base (commit 90d70f9, R6's drawing tests only, nothing under macos/Larsal); run 64d drew them after the change (commit 2b79bc4). Both are the guarded tool's native runs (`--only native`); their shots are target/larsal-shots of the whole suite, light and dark. Run 64c (commit 25b35d9, the same macos/Larsal tree as 64d) is the twin that tells a live value (a code, a countdown, a time) from a change: where 64c and 64d differ, the value is live.

## Method (C2)

- **References.** Mac frames of design/option-a/manifest.json: the committed design/option-a/reference/<theme>/<id>.png; export-reference.mjs was not run. Landed proposal frames (the frame ids the shot-writing suites draw at the base that proposals.html holds): rendered from a copy of design/option-a under the Builder's root with extension/test/driver.py and its pinned Chromium (`$LARSAL_TEST_CHROME`, the build its MANIFEST.json names), headless, Emulation.setDeviceMetricsOverride at deviceScaleFactor 2 and Page.captureScreenshot with each frame's clip, as export-reference.mjs and mockup-dom.mjs do. The mockup's boxes, text runs and strings came from the same browser (mockup-dom.mjs's extract), and notes.mjs's rules were evaluated in it, since they are JavaScript.
- **Probe.** All 7 faces of app.css:3-7 loaded (document.fonts); the Phosphor glyphs drew (mockup 130 of 130 glyphs in 1,734 icons; proposals 171 of 171 in 2,255); no console error. Two manifest frames rendered through driver.py against their committed references, by C2's comparison: lock-locked-touch-id light 0.0568 %; dialogs-move-to-recycle-bin light 0.0 %; lock-locked-touch-id dark 0.0558 %; dialogs-move-to-recycle-bin dark 0.0 %. 91 mockup frames, 88 landed proposal frames; 24 shot ids of run 63 are in neither (R6's six states and app-only states), and are compared with the base only.
- **Tools.** The Builder's own, kept with the proof in larsal-checkpoints/resume-2026-11-06/builds/e5s12a/r2/tools/ (not in the repository): render.py (the driver.py render), c2.py (the measurement), pngpm.py (PNG and pixels), dims.py (R2 on the shots), report.py and words.py (this report).
- **Pixels.** Python's standard library only: a zlib PNG decode, pixelmatch's YIQ threshold 0.1 with anti-aliased pixels left out (the earlier reports' published method). Calibration against the earlier reports' findings.json, each committed app image against its committed reference: dialogs-move-to-recycle-bin light 0.3490 % against 0.35 % (within 0.05); dialogs-delete-forever dark 0.3321 % against 0.34 % (within 0.05); editor-editor-entry light 0.5156 % against 0.52 % (within 0.05); editor-editor-entry dark 0.5294 % against 0.53 % (within 0.05); settings-settings-general dark 0.7015 % against 0.69 % (within 0.05); lock-locked-touch-id light 0.5336 % against 0.53 % (within 0.05); generator-password dark 0.9737 % against 0.98 % (within 0.05); main-main-window-dark dark 1.3628 % against 1.37 % (within 0.05); main-main-window-light light 1.7982 % against 1.36 % (OUTSIDE); states-card light 0.8402 % against 0.57 % (OUTSIDE). Eight of ten agree within 0.05 % (C2 asks three). The two that do not are main-main-window-light light and states-card light: their committed app images give 1.80 % and 0.84 % in both themes, and their findings.json (commit 44921499) is newer than every committed image of the section (0e8ccb49), so those two numbers measured images the report did not commit.
- **Text** from the shots' .ax.json (never OCR), with notes.mjs's rules as compare.mjs applies them. One adaptation: the notes' two path rules (the vault path, the key file row) expect a path under the home folder (`~/`); the guarded tool's run root is under /private/tmp, so the app shows those paths from `/`, and C2 reads `~/` in those patterns as `~/` or `/`.
- **Verdicts** are checks 1 to 5 as compare.mjs gives them: present, text, colour shares, boxes and text runs within 2 pt, pixels under 3 % (or under 3 % outside the accepted areas). As in compare.mjs, a frame whose image size differs from its reference has no pixel number and fails nothing for that alone; the table says "not compared: sizes differ".
- **Earlier numbers.** A base shot byte-equal to the earlier report's app image keeps that report's before numbers ("as its report").
- **Checks 6 and 7** stand from the earlier reports in every section (dialogs, editor, generator, lock, main, menubar, reports, settings, states, vault, w-15): check 6, behaviour, is the Parity suites, which passed in run 64d with the whole suite (643 of 643), and the change moves no control's action (a disabled Btn takes no press before or after); check 7: every frame's unnamed controls are counted again here (the verdict's check), and contrast stands, since no colour token changed: the change draws a disabled Btn at 0.55 (an inactive control, which the contrast rule leaves out, as the mockup's own .55) and the unchecked mark's border at the mockup's 1 pt of --control. Focus ring and Tab order on a real key window stay W-08's (LD-169).

**Result.** Mac frames of manifest.json: 76, of which 4 are not drawn (later or replaced); checks 1 to 5 at the base 43 PASS and 29 FAIL, after the change 43 PASS and 29 FAIL. Landed proposal frames: 88; at the base 16 PASS and 72 FAIL, after the change 18 PASS and 70 FAIL (118 of their 176 frame-themes after the change have an image size other than the proposal's, so their pixels are not compared). Verdicts that changed: e24-s1-ssh-save-error (FAIL to PASS), e24-s1-ssh-unknown (FAIL to PASS). The change moved 112 frames (224 frame-themes); in 31 more frame-themes only live values differ.

## All frames

Pixels: C2's pixel method against the reference, the share of changed pixels and in brackets the share outside the accepted areas (earlier reports' masks and the notes' accepted strings). "same": the shot after the change is the base shot, byte for byte or pixel for pixel. "as its report": the base shot is byte-equal to the earlier report's app image, so that report's numbers stand as the before numbers. Verdicts are checks 1 to 5 (6 and 7 stand: see above). "Moved by the change": the shot after the change differs from the base shot in an area that two runs of the same code do not differ in (run 64c against run 64d) and that is not a live value (an element whose text differs only in its numbers, a time, a countdown or a code, or in the run's folder in a path), with the share of changed pixels.

| Frame | Kind | Light: base > after | Dark: base > after | Missing strings after (L / D) | Colour shares off after (L / D) | Boxes + runs over 2 pt after (L / D) | Verdict: base > after | Moved by the change (L / D) |
|---|---|---|---|---|---|---|---|---|
| main-main-window-light | manifest | 1.79 % (1.32 %) > 1.79 % (1.31 %) | 1.81 % (1.32 %) > 1.8 % (1.31 %) | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | 0.357 % / 0.356 % |
| main-main-window-dark | manifest | 1.42 % (0.92 %) > 1.4 % (0.91 %) | 1.4 % (0.91 %) > 1.38 % (0.9 %) | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | 0.426 % / 0.371 % |
| states-needs-attention | manifest | 2.11 % (1.89 %) > 2.1 % (1.88 %) | 1.85 % (1.64 %) > 1.85 % (1.63 %) | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | 0.707 % / 0.713 % |
| states-card | manifest | 0.86 % (0.68 %) > 0.86 % (0.68 %) | 0.86 % (0.69 %) > 0.86 % (0.69 %) | 0 / 0 | 0 / 0 | 2 + 0 / 2 + 0 | FAIL > FAIL | no (live values: 0.056 %) / no (live values: 0.056 %) |
| states-server-with-ssh-key | manifest | 1.56 % (1.1 %) > 1.53 % (1.1 %) | 1.3 % (0.87 %) > 1.27 % (0.87 %) | 0 / 1 | 1 / 1 | 1 + 0 / 1 + 0 | FAIL > FAIL | 0.144 % / 0.136 % |
| states-wi-fi | manifest | 1.05 % (0.92 %) > 1.05 % (0.92 %) | 0.62 % (0.49 %) > 0.62 % (0.49 %) | 1 / 1 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | no (live values: 0.023 %) / no (live values: 0.023 %) |
| states-favorites-tags-open | manifest | 1.54 % (1.18 %) > 1.55 % (1.17 %) | 1.09 % (0.74 %) > 1.09 % (0.73 %) | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | 0.306 % / 0.311 % |
| states-search-tips | manifest | 1.85 % (1.28 %) > 1.86 % (1.27 %) | 1.54 % (0.98 %) > 1.53 % (0.97 %) | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | 0.369 % / 0.38 % |
| states-search-with-no-result | manifest | 0.61 % (0.56 %) > 0.61 % (0.56 %) | 0.43 % (0.38 %) > 0.43 % (0.38 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (live values: 0.029 %) / no (live values: 0.03 %) |
| states-more-menu | manifest | 1.86 % (1.39 %) > 1.85 % (1.39 %) | 1.47 % (1.01 %) > 1.47 % (1.01 %) | 0 / 0 | 0 / 0 | 5 + 0 / 5 + 0 | FAIL > FAIL | no (live values: 0.24 %) / no (live values: 0.244 %) |
| states-vault-switcher | manifest | 1.8 % (1.32 %) > 1.8 % (1.31 %) | 1.42 % (0.93 %) > 1.43 % (0.92 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 0.358 % / 0.353 % |
| states-sort-menu | manifest | 1.67 % (1.2 %) > 1.68 % (1.2 %) | 1.35 % (0.88 %) > 1.34 % (0.88 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (live values: 0.272 %) / no (live values: 0.283 %) |
| states-recycle-bin | manifest | 1.04 % (0.89 %) > 1.03 % (0.89 %) | 0.61 % (0.47 %) > 0.61 % (0.47 %) | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | no (live values: 0.031 %) / no (live values: 0.02 %) |
| states-copied | manifest | 2.02 % (1.49 %) > 1.99 % (1.48 %) | 1.6 % (1.08 %) > 1.59 % (1.07 %) | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | 0.356 % / 0.365 % |
| states-unsaved-changes | manifest | 1.85 % (1.36 %) > 1.84 % (1.35 %) | 1.37 % (0.89 %) > 1.37 % (0.89 %) | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | 0.35 % / 0.366 % |
| states-delete-as-a-sheet | manifest | 1.6 % (1.24 %) > 1.58 % (1.22 %) | 1.31 % (1.02 %) > 1.32 % (1.03 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 0.707 % / 0.707 % |
| states-new-empty-vault | manifest | 0.37 % (0.32 %) > 0.81 % (0.77 %) | 0.27 % (0.23 %) > 0.67 % (0.63 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 0.801 % / 0.821 % |
| lock-locked-touch-id | manifest | 0.53 % (0.11 %) > 0.53 % (0.11 %) | 0.51 % (0.09 %) > 0.51 % (0.09 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (live values: 0.213 %) / no (live values: 0.214 %) |
| lock-locked-password-key-file-security-key | manifest | 0.79 % (0.44 %) > 0.73 % (0.39 %) | 0.64 % (0.3 %) > 0.64 % (0.31 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 0.931 % / 0.936 % |
| lock-locked-vault-switcher | manifest | 0.68 % (0.45 %) > 0.68 % (0.45 %) | 0.79 % (0.57 %) > 0.79 % (0.57 %) | 1 / 1 | 0 / 0 | 0 + 0 / 0 + 0 | FAIL > FAIL | no (live values: 0.213 %) / no (live values: 0.214 %) |
| lock-welcome | manifest | 1.33 % (0.67 %) > 1.52 % (0.77 %) | 1.18 % (0.53 %) > 1.26 % (0.53 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 3.694 % / 3.744 % |
| editor-editor-entry | manifest | 1.77 % (1.6 %) > 1.71 % (1.54 %) | 1.55 % (1.38 %) > 1.49 % (1.32 %) | 0 / 0 | 0 / 0 | 5 + 9 / 5 + 9 | FAIL > FAIL | 0.275 % / 0.29 % |
| editor-editor-advanced | manifest | 1.36 % (1.29 %) > 1.36 % (1.29 %) | 0.94 % (0.88 %) > 0.94 % (0.88 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (live values: 0.012 %) / no (live values: 0.012 %) |
| editor-editor-icon | manifest | 0.69 % (0.65 %) > 0.68 % (0.64 %) | 0.69 % (0.65 %) > 0.68 % (0.64 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 0.043 % / 0.042 % |
| editor-editor-auto-type | manifest | 1.09 % (1.01 %) > 0.98 % (0.9 %) | 0.95 % (0.87 %) > 0.85 % (0.77 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 0.344 % / 0.363 % |
| editor-editor-browser | manifest | 0.6 % (0.53 %) > 0.58 % (0.51 %) | 0.47 % (0.39 %) > 0.45 % (0.38 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 0.095 % / 0.101 % |
| editor-editor-ssh-agent | manifest | 1.1 % (0.84 %) > 0.88 % (0.62 %) | 0.97 % (0.72 %) > 0.9 % (0.64 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 0.771 % / 0.84 % |
| editor-editor-properties | manifest | 0.69 % (0.64 %) > 0.69 % (0.64 %) | 0.56 % (0.52 %) > 0.56 % (0.52 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (live values: 0.012 %) / no (live values: 0.012 %) |
| editor-editor-history | manifest | 0.91 % (0.79 %) > 0.9 % (0.78 %) | 0.78 % (0.66 %) > 0.77 % (0.65 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 0.085 % / 0.088 % |
| editor-new-entry | manifest | 0.51 % (0.43 %) > 0.45 % (0.37 %) | 0.73 % (0.65 %) > 0.67 % (0.6 %) | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | 0.301 % / 0.325 % |
| generator-generator-in-the-window | manifest | 1.6 % (1.05 %) > 1.58 % (1.04 %) | 1.3 % (0.78 %) > 1.26 % (0.77 %) | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | 0.6 % / 0.521 % |
| generator-password | manifest | 1.07 % (0.56 %) > 1.06 % (0.54 %) | 0.96 % (0.47 %) > 0.96 % (0.45 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 1.279 % / 1.326 % |
| generator-passphrase | manifest | 1.51 % (0.38 %) > 1.44 % (0.38 %) | 1.38 % (0.25 %) > 1.29 % (0.25 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 1.499 % / 1.6 % |
| reports-reports-health-check | manifest | 2.34 % (2.02 %) > same | 1.84 % (1.5 %) > same | 5 / 5 | 0 / 0 | 0 + 0 / 0 + 0 | FAIL > FAIL | no (same bytes) / no (same bytes) |
| reports-reports-breach-check | manifest | 2.13 % (2.1 %) > same | 1.61 % (1.58 %) > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| reports-reports-statistics | manifest | 1.32 % (1.2 %) > same | 1.0 % (0.88 %) > same | 2 / 2 | 0 / 0 | 0 + 0 / 0 + 0 | FAIL > FAIL | no (same bytes) / no (same bytes) |
| reports-reports-passkeys | manifest | 0.95 % (0.92 %) > same | 0.78 % (0.75 %) > same | 1 / 1 | 0 / 0 | 0 + 0 / 0 + 0 | FAIL > FAIL | no (same bytes) / no (same bytes) |
| reports-reports-browser | manifest | 0.8 % (0.73 %) > same | 0.69 % (0.62 %) > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| settings-settings-general | manifest | 0.85 % (0.6 %) > same | 0.88 % (0.63 %) > same | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | no (same bytes) / no (same bytes) |
| settings-settings-security | manifest | 0.78 % (0.73 %) > same | 0.78 % (0.74 %) > same | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | no (same bytes) / no (same bytes) |
| settings-settings-auto-type | manifest | 0.7 % (0.65 %) > 0.71 % (0.66 %) | 0.72 % (0.67 %) > 0.73 % (0.68 %) | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | 0.299 % / 0.299 % |
| settings-settings-browser-integration | manifest | 0.5 % (0.45 %) > same | 0.51 % (0.46 %) > same | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | no (same bytes) / no (same bytes) |
| settings-settings-ssh-agent | manifest | 1.94 % (1.89 %) > same | 1.92 % (1.88 %) > same | 9 / 9 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | no (same bytes) / no (same bytes) |
| settings-settings-shared-groups | manifest | - | - | - | - | - | replaced: W-15's w-15-larsal-settings replaces it (W-15 report, known difference (5); LD-270 (3)); measured as a proposal frame here |  |
| settings-settings-shortcuts | manifest | 0.53 % (0.48 %) > same | 0.55 % (0.5 %) > same | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | no (same bytes) / no (same bytes) |
| vault-new-vault-step-1 | manifest | 2.13 % (1.83 %) > 1.49 % (1.19 %) | 1.91 % (1.61 %) > 1.15 % (0.84 %) | 0 / 0 | 1 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 1.728 % / 1.595 % |
| vault-new-vault-step-2 | manifest | 2.63 % (1.2 %), as its report > 3.04 % (1.6 %) | 7.07 % (1.24 %), as its report > 6.97 % (1.21 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 1.619 % / 1.748 % |
| vault-new-vault-step-3 | manifest | 2.36 % (1.16 %), as its report > 2.37 % (1.17 %) | 3.24 % (2.02 %), as its report > 3.23 % (2.02 %) | 0 / 0 | 1 / 1 | 0 + 0 / 0 + 0 | PASS > PASS | 0.333 % / 0.334 % |
| vault-vault-settings-general | manifest | 2.35 % (2.11 %) > 2.35 % (2.1 %) | 2.36 % (2.11 %) > 2.36 % (2.11 %) | 0 / 0 | 0 / 0 | 1 + 3 / 1 + 3 | FAIL > FAIL | 1.162 % / 1.393 % |
| vault-vault-settings-security | manifest | 1.95 % (1.8 %) > same | 1.92 % (1.78 %) > same | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | no (same bytes) / no (same bytes) |
| vault-vault-settings-recycle-bin | manifest | 0.86 % (0.8 %) > same | 0.83 % (0.79 %) > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| vault-vault-settings-history | manifest | 1.13 % (1.03 %) > same | 1.1 % (1.01 %) > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| vault-vault-settings-browser-keys | manifest | 1.26 % (1.08 %) > same | 1.24 % (1.07 %) > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| dialogs-move-to-recycle-bin | manifest | 0.35 % (0.35 %), as its report > 0.29 % (0.29 %) | 0.36 % (0.36 %), as its report > 0.3 % (0.3 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 0.121 % / 0.118 % |
| dialogs-delete-forever | manifest | 0.3 % (0.3 %), as its report > same | 0.34 % (0.34 %), as its report > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| dialogs-empty-recycle-bin | manifest | 0.56 % (0.56 %), as its report > same | 0.58 % (0.58 %), as its report > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| dialogs-discard-changes | manifest | 0.66 % (0.32 %), as its report > same | 0.69 % (0.34 %), as its report > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| dialogs-clone-entry | manifest | 1.37 % (0.38 %), as its report > 1.29 % (0.36 %) | 1.42 % (0.4 %), as its report > 1.34 % (0.39 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 0.224 % / 0.229 % |
| dialogs-add-one-time-code | manifest | 2.19 % (0 %), as its report > 0.98 % (0.0 %) | 2.12 % (0 %), as its report > 1.0 % (0.0 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 4.576 % / 4.774 % |
| dialogs-one-time-code-as-qr | manifest | 7.42 % (0.14 %), as its report > same | 37.14 % (0.16 %), as its report > 37.13 % (0.15 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (live values: 0.025 %) |
| dialogs-wi-fi-as-qr | manifest | not compared: sizes differ (reference 920x744 px, app 920x402 px) > not compared: sizes differ (reference 920x744 px, app 920x404 px) | not compared: sizes differ (reference 920x744 px, app 920x402 px) > not compared: sizes differ (reference 920x744 px, app 920x404 px) | 4 / 4 | - / - | 2 + 0 / 2 + 0 | FAIL > FAIL | size / size |
| dialogs-new-group | manifest | 1.38 % (1.38 %), as its report > 1.36 % (1.36 %) | 1.36 % (1.36 %), as its report > 1.34 % (1.34 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 0.148 % / 0.156 % |
| dialogs-remove-passkey | manifest | 1.04 % (0 %), as its report > same | 1.06 % (0 %), as its report > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| dialogs-earlier-version | manifest | 0.94 % (0.94 %), as its report > same | 0.96 % (0.96 %), as its report > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| dialogs-changed-on-disk | manifest | not compared: sizes differ (reference 1120x868 px, app 1120x870 px) > 2.29 % (1.43 %) | not compared: sizes differ (reference 1120x868 px, app 1120x870 px) > 2.23 % (1.39 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | size / size |
| dialogs-close-with-unsaved-changes | manifest | 1.91 % (0 %), as its report > same | 1.97 % (0 %), as its report > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| dialogs-save-failed | manifest | 1.29 % (1.29 %) > same | 1.36 % (1.36 %) > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| dialogs-export-warning | manifest | - | - | - | - | - | later story (E5-S11 (FEA-09)) |  |
| dialogs-import | manifest | - | - | - | - | - | later story (E5-S11 (FEA-08)) |  |
| dialogs-browser-asks-for-an-entry | manifest | 0.37 % (0.37 %) > 0.33 % (0.33 %) | 0.4 % (0.4 %) > 0.36 % (0.36 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 0.125 % / 0.123 % |
| dialogs-connect-a-browser | manifest | 1.61 % (1.61 %) > 1.35 % (1.35 %) | 1.63 % (1.63 %) > 1.38 % (1.38 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | 0.687 % / 0.735 % |
| dialogs-ssh-key-use | manifest | - | - | - | - | - | replaced: E24-S3b's question replaces E9's dialog (LD-907, commit 325040ec) |  |
| dialogs-weak-vault-password | manifest | not compared: sizes differ, as its report > same | not compared: sizes differ, as its report > same | 0 / 0 | - / - | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| dialogs-create-key-file | manifest | 2.38 % (2.38 %) > 0.64 % (0.64 %) | 2.26 % (2.26 %) > 0.64 % (0.64 %) | 0 / 1 | 0 / 0 | 0 + 0 / 0 + 0 | FAIL > FAIL | 4.862 % / 4.881 % |
| menubar-menu-bar-icon | manifest | 0.6 % (0.55 %) > same | 0.62 % (0.57 %) > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| menubar-auto-type-picker | manifest | 0.63 % (0.63 %), as its report > 0.58 % (0.58 %) | 1.41 % (1.41 %), as its report > 0.53 % (0.53 %) | 0 / 0 | 1 / 1 | 0 + 0 / 0 + 0 | PASS > PASS | 3.058 % / 2.191 % |
| w-15-sharing-sync | proposal | 1.78 % (1.73 %) > 1.75 % (1.7 %) | 1.44 % (1.39 %) > 1.41 % (1.36 %) | 2 / 2 | 0 / 0 | 0 + 0 / 0 + 0 | FAIL > FAIL | 0.264 % / 0.276 % |
| w-15-sharing-inactive | proposal | 1.3 % (1.25 %) > 1.32 % (1.27 %) | 0.84 % (0.79 %) > 0.85 % (0.81 %) | 1 / 1 | 0 / 0 | 0 + 0 / 0 + 0 | FAIL > FAIL | 0.211 % / 0.225 % |
| w-15-messages-labels | proposal | not compared: sizes differ (reference 2712x1764 px, app 2716x1604 px) > not compared: sizes differ (reference 2712x1764 px, app 2716x1600 px) | not compared: sizes differ (reference 2712x1764 px, app 2716x1604 px) > not compared: sizes differ (reference 2712x1764 px, app 2716x1600 px) | 17 / 17 | - / - | 0 + 9 / 0 + 9 | FAIL > FAIL | size / size |
| w-15-list-banner | proposal | 2.6 % (2.36 %) > 2.58 % (2.35 %) | 2.07 % (1.77 %) > 2.06 % (1.76 %) | 10 / 10 | 0 / 0 | 6 + 0 / 6 + 0 | FAIL > FAIL | 0.096 % / 0.093 % |
| w-15-banner-kinds | proposal | not compared: sizes differ (reference 2032x688 px, app 2036x682 px) > not compared: sizes differ (reference 2032x688 px, app 2036x680 px) | not compared: sizes differ (reference 2032x688 px, app 2036x682 px) > not compared: sizes differ (reference 2032x688 px, app 2036x680 px) | 3 / 3 | - / - | 0 + 0 / 0 + 0 | FAIL > FAIL | size / size |
| w-15-list-inside-share | proposal | 1.57 % (1.35 %) > 1.58 % (1.35 %) | 1.05 % (0.89 %) > 1.05 % (0.89 %) | 7 / 7 | 0 / 0 | 3 + 1 / 3 + 1 | FAIL > FAIL | 0.103 % / 0.105 % |
| w-15-list-approval | proposal | 1.37 % (1.34 %) > 1.37 % (1.33 %) | 0.84 % (0.81 %) > 0.84 % (0.81 %) | 83 / 83 | 0 / 0 | 3 + 0 / 3 + 0 | FAIL > FAIL | 0.335 % / 0.336 % |
| w-15-vault-settings | proposal | 1.78 % (1.72 %) > 1.78 % (1.73 %) | 1.24 % (1.19 %) > 1.24 % (1.2 %) | 0 / 0 | 0 / 0 | 0 + 5 / 0 + 5 | FAIL > FAIL | 0.077 % / 0.077 % |
| w-15-larsal-settings | proposal | 0.99 % (0.92 %) > 1.02 % (0.96 %) | 0.71 % (0.67 %) > 0.73 % (0.69 %) | 0 / 0 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | 0.139 % / 0.141 % |
| e16-s8-add-server | proposal | 2.52 % (2.47 %) > 2.5 % (2.46 %) | 1.62 % (1.58 %) > 1.6 % (1.56 %) | 13 / 13 | 0 / 0 | 3 + 1 / 3 + 1 | FAIL > FAIL | 0.11 % / 0.116 % |
| e16-s8-main-status | proposal | 1.55 % (1.13 %) > 1.55 % (1.13 %) | 1.11 % (0.7 %) > 1.1 % (0.7 %) | 1 / 1 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | 0.422 % / 0.383 % |
| e16-s8-status-states | proposal | not compared: sizes differ (reference 2692x716 px, app 2688x682 px) > not compared: sizes differ (reference 2692x716 px, app 2688x688 px) | not compared: sizes differ (reference 2692x716 px, app 2688x682 px) > not compared: sizes differ (reference 2692x716 px, app 2688x688 px) | 4 / 4 | - / - | 0 + 16 / 0 + 16 | FAIL > FAIL | size / size |
| e16-s8-vault-sync | proposal | 1.43 % (1.38 %) > 1.49 % (1.44 %) | 1.21 % (1.16 %) > 1.25 % (1.21 %) | 1 / 1 | 0 / 0 | 1 + 0 / 1 + 0 | FAIL > FAIL | 1.078 % / 1.304 % |
| e16-s8-linked-unlock | proposal | not compared: sizes differ (reference 860x998 px, app 892x1040 px) > not compared: sizes differ (reference 860x998 px, app 892x1040 px) | not compared: sizes differ (reference 860x998 px, app 892x1040 px) > not compared: sizes differ (reference 860x998 px, app 892x1040 px) | 1 / 1 | - / - | 3 + 5 / 3 + 5 | FAIL > FAIL | no (live values: 2.41 %) / no (live values: 2.415 %) |
| e16-s8-kept-for-sync | proposal | not compared: sizes differ (reference 1800x1544 px, app 1800x1280 px) > not compared: sizes differ (reference 1800x1544 px, app 1800x1280 px) | not compared: sizes differ (reference 1800x1552 px, app 1800x1280 px) > not compared: sizes differ (reference 1800x1552 px, app 1800x1280 px) | 6 / 6 | - / - | 2 + 0 / 2 + 0 | FAIL > FAIL | 2.188 % / 2.308 % |
| e16-s8-messages-sync | proposal | not compared: sizes differ (reference 2464x1544 px, app 2468x3164 px) > same | not compared: sizes differ (reference 2464x1544 px, app 2468x3164 px) > same | 18 / 18 | - / - | 0 + 2 / 0 + 2 | FAIL > FAIL | no (same bytes) / no (same bytes) |
| e21-s1-qr-popup | proposal | not compared: sizes differ (reference 920x1205 px, app 460x572 px) > not compared: sizes differ (reference 920x1205 px, app 460x574 px) | not compared: sizes differ (reference 920x1205 px, app 460x572 px) > not compared: sizes differ (reference 920x1205 px, app 460x574 px) | 2 / 2 | - / - | 4 + 4 / 4 + 4 | FAIL > FAIL | size / size |
| e21-s1-qr-wifi | proposal | not compared: sizes differ (reference 920x1204 px, app 460x546 px) > not compared: sizes differ (reference 920x1204 px, app 460x548 px) | not compared: sizes differ (reference 920x1204 px, app 460x546 px) > not compared: sizes differ (reference 920x1204 px, app 460x548 px) | 2 / 2 | - / - | 4 + 4 / 4 + 4 | FAIL > FAIL | size / size |
| e21-s1-qr-save-warning | proposal | not compared: sizes differ (reference 920x384 px, app 460x192 px) > same | not compared: sizes differ (reference 920x384 px, app 460x192 px) > same | 0 / 0 | - / - | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| e21-s1-qr-share-warning | proposal | not compared: sizes differ (reference 920x484 px, app 460x241 px) > not compared: sizes differ (reference 920x484 px, app 460x242 px) | not compared: sizes differ (reference 920x484 px, app 460x241 px) > not compared: sizes differ (reference 920x484 px, app 460x242 px) | 0 / 0 | - / - | 0 + 0 / 0 + 0 | PASS > PASS | size / size |
| e21-s1-qr-dense-1x | proposal | not compared: sizes differ (reference 1198x1722 px, app 599x831 px) > not compared: sizes differ (reference 1198x1722 px, app 599x833 px) | not compared: sizes differ (reference 1198x1722 px, app 599x831 px) > not compared: sizes differ (reference 1198x1722 px, app 599x833 px) | 2 / 2 | - / - | 4 + 4 / 4 + 4 | FAIL > FAIL | size / size |
| e21-s1-qr-dense-2x | proposal | not compared: sizes differ (reference 920x1167 px, app 920x1107 px) > not compared: sizes differ (reference 920x1167 px, app 920x1111 px) | not compared: sizes differ (reference 920x1167 px, app 920x1107 px) > not compared: sizes differ (reference 920x1167 px, app 920x1111 px) | 2 / 2 | - / - | 4 + 4 / 4 + 4 | FAIL > FAIL | size / size |
| e21-s1-qr-size | proposal | not compared: sizes differ (reference 920x476 px, app 460x300 px) > not compared: sizes differ (reference 920x476 px, app 460x300 px) | not compared: sizes differ (reference 920x476 px, app 460x300 px) > not compared: sizes differ (reference 920x476 px, app 460x300 px) | 0 / 0 | - / - | 0 + 0 / 0 + 0 | PASS > PASS | 16.246 % / 22.587 % |
| e21-s1-qr-entry | proposal | not compared: sizes differ (reference 920x1036 px, app 460x517 px) > not compared: sizes differ (reference 920x1036 px, app 460x518 px) | not compared: sizes differ (reference 920x1036 px, app 460x517 px) > not compared: sizes differ (reference 920x1036 px, app 460x518 px) | 1 / 1 | - / - | 0 + 0 / 0 + 0 | FAIL > FAIL | size / size |
| e22-s1-entry | proposal | not compared: sizes differ (reference 920x860 px, app 920x832 px) > not compared: sizes differ (reference 920x860 px, app 920x836 px) | not compared: sizes differ (reference 920x860 px, app 920x832 px) > not compared: sizes differ (reference 920x860 px, app 920x836 px) | 0 / 0 | - / - | 4 + 2 / 4 + 2 | FAIL > FAIL | size / size |
| e22-s1-encrypt | proposal | not compared: sizes differ (reference 1120x1304 px, app 1120x1253 px) > not compared: sizes differ (reference 1120x1304 px, app 1120x1260 px) | not compared: sizes differ (reference 1120x1304 px, app 1120x1253 px) > not compared: sizes differ (reference 1120x1304 px, app 1120x1260 px) | 1 / 1 | - / - | 6 + 5 / 6 + 5 | FAIL > FAIL | size / size |
| e22-s1-manual | proposal | not compared: sizes differ (reference 1120x816 px, app 1120x748 px) > not compared: sizes differ (reference 1120x816 px, app 1120x748 px) | not compared: sizes differ (reference 1120x816 px, app 1120x748 px) > not compared: sizes differ (reference 1120x816 px, app 1120x748 px) | 1 / 1 | - / - | 3 + 0 / 3 + 0 | FAIL > FAIL | 0.042 % / 0.045 % |
| e22-s1-recipients | proposal | not compared: sizes differ (reference 1120x1056 px, app 1120x1032 px) > not compared: sizes differ (reference 1120x1056 px, app 1120x1036 px) | not compared: sizes differ (reference 1120x1056 px, app 1120x1032 px) > not compared: sizes differ (reference 1120x1056 px, app 1120x1036 px) | 3 / 3 | - / - | 4 + 1 / 4 + 1 | FAIL > FAIL | size / size |
| e22-s1-recipients-quantum | proposal | not compared: sizes differ (reference 1120x1024 px, app 1120x1001 px) > not compared: sizes differ (reference 1120x1024 px, app 1120x1004 px) | not compared: sizes differ (reference 1120x1024 px, app 1120x1001 px) > not compared: sizes differ (reference 1120x1024 px, app 1120x1004 px) | 1 / 1 | - / - | 4 + 3 / 4 + 3 | FAIL > FAIL | size / size |
| e22-s1-recipients-mixed | proposal | not compared: sizes differ (reference 1120x1400 px, app 1120x1375 px) > not compared: sizes differ (reference 1120x1400 px, app 1120x1380 px) | not compared: sizes differ (reference 1120x1400 px, app 1120x1375 px) > not compared: sizes differ (reference 1120x1400 px, app 1120x1380 px) | 1 / 1 | - / - | 4 + 6 / 4 + 6 | FAIL > FAIL | size / size |
| e22-s1-key | proposal | not compared: sizes differ (reference 1120x900 px, app 1120x898 px) > 0.57 % (0.57 %) | not compared: sizes differ (reference 1120x900 px, app 1120x898 px) > 0.56 % (0.56 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | size / size |
| e22-s1-decrypt | proposal | not compared: sizes differ (reference 1120x1220 px, app 1120x1196 px) > not compared: sizes differ (reference 1120x1220 px, app 1120x1200 px) | not compared: sizes differ (reference 1120x1220 px, app 1120x1196 px) > not compared: sizes differ (reference 1120x1220 px, app 1120x1200 px) | 1 / 1 | - / - | 5 + 6 / 5 + 6 | FAIL > FAIL | size / size |
| e22-s1-progress | proposal | not compared: sizes differ (reference 1120x736 px, app 1120x720 px) > not compared: sizes differ (reference 1120x736 px, app 1120x724 px) | not compared: sizes differ (reference 1120x736 px, app 1120x720 px) > not compared: sizes differ (reference 1120x736 px, app 1120x724 px) | 1 / 1 | - / - | 2 + 3 / 2 + 3 | FAIL > FAIL | size / size |
| e22-s1-complete | proposal | not compared: sizes differ (reference 1120x524 px, app 1120x523 px) > 0.87 % (0.87 %) | not compared: sizes differ (reference 1120x524 px, app 1120x523 px) > 0.86 % (0.86 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | size / size |
| e22-s1-error | proposal | not compared: sizes differ (reference 1120x404 px, app 1120x434 px) > not compared: sizes differ (reference 1120x404 px, app 1120x436 px) | not compared: sizes differ (reference 1120x404 px, app 1120x434 px) > not compared: sizes differ (reference 1120x404 px, app 1120x436 px) | 0 / 0 | - / - | 3 + 1 / 3 + 1 | FAIL > FAIL | size / size |
| e22-s1-collision | proposal | not compared: sizes differ (reference 1120x524 px, app 1120x523 px) > 0.69 % (0.69 %) | not compared: sizes differ (reference 1120x524 px, app 1120x523 px) > 0.69 % (0.69 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | size / size |
| e22-s1-cleanup | proposal | not compared: sizes differ (reference 1120x596 px, app 1120x594 px) > 0.91 % (0.91 %) | not compared: sizes differ (reference 1120x596 px, app 1120x594 px) > 0.89 % (0.89 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | size / size |
| e22-s1-locked | proposal | not compared: sizes differ (reference 1120x444 px, app 1120x474 px) > not compared: sizes differ (reference 1120x444 px, app 1120x476 px) | not compared: sizes differ (reference 1120x444 px, app 1120x474 px) > not compared: sizes differ (reference 1120x444 px, app 1120x476 px) | 0 / 0 | - / - | 3 + 1 / 3 + 1 | FAIL > FAIL | size / size |
| e22-s1-weak | proposal | not compared: sizes differ (reference 1120x372 px, app 1120x403 px) > not compared: sizes differ (reference 1120x372 px, app 1120x404 px) | not compared: sizes differ (reference 1120x372 px, app 1120x403 px) > not compared: sizes differ (reference 1120x372 px, app 1120x404 px) | 0 / 0 | - / - | 3 + 1 / 3 + 1 | FAIL > FAIL | size / size |
| e22-s1-unprotected | proposal | not compared: sizes differ (reference 1120x372 px, app 1120x403 px) > not compared: sizes differ (reference 1120x372 px, app 1120x404 px) | not compared: sizes differ (reference 1120x372 px, app 1120x403 px) > not compared: sizes differ (reference 1120x372 px, app 1120x404 px) | 0 / 0 | - / - | 3 + 1 / 3 + 1 | FAIL > FAIL | size / size |
| e23-s1-own | proposal | not compared: sizes differ (reference 1120x1080 px, app 1120x943 px) > not compared: sizes differ (reference 1120x1080 px, app 1120x948 px) | not compared: sizes differ (reference 1120x1080 px, app 1120x943 px) > not compared: sizes differ (reference 1120x1080 px, app 1120x948 px) | 3 / 3 | - / - | 3 + 0 / 3 + 0 | FAIL > FAIL | size / size |
| e23-s1-weak | proposal | not compared: sizes differ (reference 1120x528 px, app 1120x561 px) > not compared: sizes differ (reference 1120x528 px, app 1120x562 px) | not compared: sizes differ (reference 1120x528 px, app 1120x561 px) > not compared: sizes differ (reference 1120x528 px, app 1120x562 px) | 0 / 0 | - / - | 3 + 2 / 3 + 2 | FAIL > FAIL | size / size |
| e23-s1-unlock | proposal | not compared: sizes differ (reference 1120x720 px, app 1120x717 px) > 3.2 % (3.2 %) | not compared: sizes differ (reference 1120x720 px, app 1120x717 px) > 3.14 % (3.14 %) | 1 / 1 | 2 / 1 | 1 + 0 / 1 + 0 | FAIL > FAIL | size / size |
| e23-s1-vault | proposal | not compared: sizes differ (reference 1120x804 px, app 1120x702 px) > not compared: sizes differ (reference 1120x804 px, app 1120x704 px) | not compared: sizes differ (reference 1120x804 px, app 1120x702 px) > not compared: sizes differ (reference 1120x804 px, app 1120x704 px) | 1 / 1 | - / - | 3 + 1 / 3 + 1 | FAIL > FAIL | size / size |
| e23-s1-list | proposal | 2.87 % (2.82 %) > 2.87 % (2.82 %) | 2.4 % (2.35 %) > 2.39 % (2.35 %) | 7 / 7 | 1 / 1 | 3 + 4 / 3 + 4 | FAIL > FAIL | 0.928 % / 0.949 % |
| e23-s1-empty | proposal | 1.79 % (1.74 %) > 2.01 % (1.96 %) | 1.52 % (1.48 %) > 1.69 % (1.65 %) | 2 / 2 | 0 / 0 | 1 + 2 / 1 + 2 | FAIL > FAIL | 2.27 % / 2.315 % |
| e23-s1-add | proposal | not compared: sizes differ (reference 1120x1032 px, app 1120x1052 px) > not compared: sizes differ (reference 1120x1032 px, app 1120x1054 px) | not compared: sizes differ (reference 1120x1032 px, app 1120x1052 px) > not compared: sizes differ (reference 1120x1032 px, app 1120x1054 px) | 4 / 4 | - / - | 5 + 3 / 5 + 3 | FAIL > FAIL | size / size |
| e23-s1-open | proposal | not compared: sizes differ (reference 1120x796 px, app 1120x773 px) > not compared: sizes differ (reference 1120x796 px, app 1120x776 px) | not compared: sizes differ (reference 1120x796 px, app 1120x773 px) > not compared: sizes differ (reference 1120x796 px, app 1120x776 px) | 1 / 1 | - / - | 3 + 4 / 3 + 4 | FAIL > FAIL | size / size |
| e23-s1-opened | proposal | not compared: sizes differ (reference 1120x920 px, app 1120x946 px) > not compared: sizes differ (reference 1120x920 px, app 1120x948 px) | not compared: sizes differ (reference 1120x920 px, app 1120x946 px) > not compared: sizes differ (reference 1120x920 px, app 1120x948 px) | 4 / 4 | - / - | 7 + 1 / 7 + 1 | FAIL > FAIL | size / size |
| e23-s1-details | proposal | not compared: sizes differ (reference 1120x744 px, app 1120x801 px) > not compared: sizes differ (reference 1120x744 px, app 1120x808 px) | not compared: sizes differ (reference 1120x744 px, app 1120x801 px) > not compared: sizes differ (reference 1120x744 px, app 1120x808 px) | 0 / 0 | - / - | 2 + 4 / 2 + 4 | FAIL > FAIL | size / size |
| e23-s1-saveout | proposal | not compared: sizes differ (reference 1120x944 px, app 1120x927 px) > not compared: sizes differ (reference 1120x944 px, app 1120x928 px) | not compared: sizes differ (reference 1120x944 px, app 1120x927 px) > not compared: sizes differ (reference 1120x944 px, app 1120x928 px) | 1 / 1 | - / - | 4 + 4 / 4 + 4 | FAIL > FAIL | size / size |
| e23-s1-rename | proposal | not compared: sizes differ (reference 1120x524 px, app 1120x551 px) > not compared: sizes differ (reference 1120x524 px, app 1120x552 px) | not compared: sizes differ (reference 1120x524 px, app 1120x551 px) > not compared: sizes differ (reference 1120x524 px, app 1120x552 px) | 0 / 0 | - / - | 3 + 2 / 3 + 2 | FAIL > FAIL | size / size |
| e23-s1-delete | proposal | not compared: sizes differ (reference 1120x524 px, app 1120x559 px) > not compared: sizes differ (reference 1120x524 px, app 1120x560 px) | not compared: sizes differ (reference 1120x524 px, app 1120x559 px) > not compared: sizes differ (reference 1120x524 px, app 1120x560 px) | 1 / 1 | - / - | 3 + 2 / 3 + 2 | FAIL > FAIL | size / size |
| e23-s1-progress | proposal | not compared: sizes differ (reference 1120x612 px, app 1120x576 px) > not compared: sizes differ (reference 1120x612 px, app 1120x578 px) | not compared: sizes differ (reference 1120x612 px, app 1120x576 px) > not compared: sizes differ (reference 1120x612 px, app 1120x578 px) | 2 / 2 | - / - | 2 + 1 / 2 + 1 | FAIL > FAIL | size / size |
| e23-s1-error | proposal | not compared: sizes differ (reference 1120x472 px, app 1120x503 px) > not compared: sizes differ (reference 1120x472 px, app 1120x504 px) | not compared: sizes differ (reference 1120x472 px, app 1120x503 px) > not compared: sizes differ (reference 1120x472 px, app 1120x504 px) | 0 / 0 | - / - | 4 + 1 / 4 + 1 | FAIL > FAIL | size / size |
| e23-s1-locked | proposal | not compared: sizes differ (reference 1120x436 px, app 1120x465 px) > not compared: sizes differ (reference 1120x436 px, app 1120x468 px) | not compared: sizes differ (reference 1120x436 px, app 1120x465 px) > not compared: sizes differ (reference 1120x436 px, app 1120x468 px) | 0 / 0 | - / - | 3 + 1 / 3 + 1 | FAIL > FAIL | size / size |
| e23-s1-complete | proposal | not compared: sizes differ (reference 1120x524 px, app 1120x523 px) > 0.77 % (0.77 %) | not compared: sizes differ (reference 1120x524 px, app 1120x523 px) > 0.75 % (0.75 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | size / size |
| e23-s1-newfolder | proposal | not compared: sizes differ (reference 1120x716 px, app 1120x714 px) > 3.0 % (3.0 %) | not compared: sizes differ (reference 1120x716 px, app 1120x714 px) > 2.99 % (2.99 %) | 2 / 2 | 2 / 2 | 0 + 0 / 0 + 0 | FAIL > FAIL | size / size |
| e23-s1-partialadd | proposal | not compared: sizes differ (reference 1120x728 px, app 1120x688 px) > not compared: sizes differ (reference 1120x728 px, app 1120x692 px) | not compared: sizes differ (reference 1120x728 px, app 1120x688 px) > not compared: sizes differ (reference 1120x728 px, app 1120x692 px) | 1 / 1 | - / - | 2 + 3 / 2 + 3 | FAIL > FAIL | size / size |
| e23-s1-image | proposal | not compared: sizes differ (reference 1120x1002 px, app 1120x987 px) > not compared: sizes differ (reference 1120x1002 px, app 1120x988 px) | not compared: sizes differ (reference 1120x1002 px, app 1120x987 px) > not compared: sizes differ (reference 1120x1002 px, app 1120x988 px) | 2 / 2 | - / - | 8 + 1 / 8 + 1 | FAIL > FAIL | size / size |
| e23-s1-pdf | proposal | not compared: sizes differ (reference 1120x852 px, app 1120x987 px) > not compared: sizes differ (reference 1120x852 px, app 1120x988 px) | not compared: sizes differ (reference 1120x852 px, app 1120x987 px) > not compared: sizes differ (reference 1120x852 px, app 1120x988 px) | 3 / 3 | - / - | 8 + 0 / 8 + 0 | FAIL > FAIL | size / size |
| e23-s1-binary | proposal | not compared: sizes differ (reference 1120x884 px, app 1120x1337 px) > not compared: sizes differ (reference 1120x884 px, app 1120x1340 px) | not compared: sizes differ (reference 1120x884 px, app 1120x1337 px) > not compared: sizes differ (reference 1120x884 px, app 1120x1340 px) | 0 / 0 | - / - | 7 + 0 / 7 + 0 | FAIL > FAIL | size / size |
| e24-s1-new-ssh | proposal | not compared: sizes differ (reference 1200x912 px, app 1200x910 px) > 0.62 % (0.62 %) | not compared: sizes differ (reference 1200x912 px, app 1200x910 px) > 0.58 % (0.58 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | size / size |
| e24-s1-new-ssh-rsa | proposal | not compared: sizes differ (reference 1200x1000 px, app 1200x998 px) > 0.58 % (0.58 %) | not compared: sizes differ (reference 1200x1000 px, app 1200x998 px) > 0.54 % (0.54 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | size / size |
| e24-s1-new-ssh-ecdsa | proposal | not compared: sizes differ (reference 1200x1000 px, app 1200x998 px) > 0.6 % (0.6 %) | not compared: sizes differ (reference 1200x1000 px, app 1200x998 px) > 0.56 % (0.56 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | size / size |
| e24-s1-ssh-generating | proposal | not compared: sizes differ (reference 1200x500 px, app 1200x492 px) > not compared: sizes differ (reference 1200x500 px, app 1200x492 px) | not compared: sizes differ (reference 1200x500 px, app 1200x492 px) > not compared: sizes differ (reference 1200x500 px, app 1200x492 px) | 1 / 1 | - / - | 2 + 1 / 2 + 1 | FAIL > FAIL | 2.994 % / 3.01 % |
| e24-s1-ssh-created | proposal | not compared: sizes differ (reference 1200x844 px, app 1200x728 px) > same | not compared: sizes differ (reference 1200x844 px, app 1200x728 px) > same | 3 / 3 | - / - | 4 + 2 / 4 + 2 | FAIL > FAIL | no (same bytes) / no (same bytes) |
| e24-s1-ssh-save-error | proposal | 1.84 % (1.84 %) > 0.95 % (0.95 %) | 1.73 % (1.73 %) > 0.9 % (0.9 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | FAIL > PASS | 2.276 % / 2.285 % |
| e24-s1-ssh-approval | proposal | not compared: sizes differ (reference 1200x824 px, app 1200x844 px) > not compared: sizes differ (reference 1200x824 px, app 1200x848 px) | not compared: sizes differ (reference 1200x824 px, app 1200x844 px) > not compared: sizes differ (reference 1200x824 px, app 1200x848 px) | 0 / 0 | - / - | 4 + 5 / 4 + 5 | FAIL > FAIL | size / size |
| e24-s1-ssh-once | proposal | not compared: sizes differ (reference 1200x600 px, app 1200x704 px) > not compared: sizes differ (reference 1200x600 px, app 1200x708 px) | not compared: sizes differ (reference 1200x600 px, app 1200x704 px) > not compared: sizes differ (reference 1200x600 px, app 1200x708 px) | 0 / 0 | - / - | 3 + 3 / 3 + 3 | FAIL > FAIL | size / size |
| e24-s1-ssh-forwarded | proposal | not compared: sizes differ (reference 1200x632 px, app 1200x736 px) > not compared: sizes differ (reference 1200x632 px, app 1200x740 px) | not compared: sizes differ (reference 1200x632 px, app 1200x736 px) > not compared: sizes differ (reference 1200x632 px, app 1200x740 px) | 0 / 0 | - / - | 3 + 3 / 3 + 3 | FAIL > FAIL | size / size |
| e24-s1-ssh-revocation | proposal | not compared: sizes differ (reference 1200x752 px, app 1200x712 px) > not compared: sizes differ (reference 1200x752 px, app 1200x712 px) | not compared: sizes differ (reference 1200x752 px, app 1200x712 px) > not compared: sizes differ (reference 1200x752 px, app 1200x712 px) | 0 / 0 | - / - | 4 + 3 / 4 + 3 | FAIL > FAIL | 3.545 % / 3.554 % |
| e24-s1-ssh-unknown | proposal | 1.64 % (1.64 %) > 0.89 % (0.89 %) | 1.57 % (1.57 %) > 0.85 % (0.85 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | FAIL > PASS | 2.248 % / 2.254 % |
| e24-s1-git-setup | proposal | not compared: sizes differ (reference 1200x752 px, app 1200x1368 px) > not compared: sizes differ (reference 1200x752 px, app 1200x1374 px) | not compared: sizes differ (reference 1200x752 px, app 1200x1368 px) > not compared: sizes differ (reference 1200x752 px, app 1200x1374 px) | 4 / 4 | - / - | 4 + 0 / 4 + 0 | FAIL > FAIL | size / size |
| e24-s1-git-approval | proposal | not compared: sizes differ (reference 1200x1076 px, app 1200x1014 px) > not compared: sizes differ (reference 1200x1076 px, app 1200x1018 px) | not compared: sizes differ (reference 1200x1076 px, app 1200x1014 px) > not compared: sizes differ (reference 1200x1076 px, app 1200x1018 px) | 5 / 5 | - / - | 3 + 4 / 3 + 4 | FAIL > FAIL | size / size |
| e24-s1-git-error | proposal | not compared: sizes differ (reference 1200x404 px, app 1200x402 px) > 0.95 % (0.95 %) | not compared: sizes differ (reference 1200x404 px, app 1200x402 px) > 0.9 % (0.9 %) | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | size / size |
| e7-s4-unlock-panel | proposal | not compared: sizes differ (reference 892x1194 px, app 892x1080 px) > not compared: sizes differ (reference 892x1194 px, app 892x1080 px) | not compared: sizes differ (reference 892x1194 px, app 892x1080 px) > not compared: sizes differ (reference 892x1194 px, app 892x1080 px) | 1 / 1 | - / - | 3 + 7 / 3 + 7 | FAIL > FAIL | no (live values: 0.977 %) / no (live values: 0.992 %) |
| e7-s4-update-question | proposal | 0.3 % (0.3 %) > same | 0.32 % (0.32 %) > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| e7-s4-group-question | proposal | 1.76 % (1.76 %) > same | 1.83 % (1.83 %) > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| e7-s4-vault-picker | proposal | 1.32 % (1.32 %) > 1.27 % (1.27 %) | 1.33 % (1.33 %) > 1.28 % (1.28 %) | 0 / 0 | 0 / 0 | 0 + 3 / 0 + 3 | FAIL > FAIL | 0.225 % / 0.22 % |
| e7-s5-verify-panel | proposal | not compared: sizes differ (reference 892x892 px, app 892x788 px) > not compared: sizes differ (reference 892x892 px, app 892x788 px) | not compared: sizes differ (reference 892x892 px, app 892x788 px) > not compared: sizes differ (reference 892x892 px, app 892x788 px) | 2 / 2 | - / - | 3 + 2 / 3 + 2 | FAIL > FAIL | no (live values: 1.401 %) / no (live values: 1.42 %) |
| e7-s5-verify-panel-wrong | proposal | not compared: sizes differ (reference 892x980 px, app 892x878 px) > not compared: sizes differ (reference 892x980 px, app 892x876 px) | not compared: sizes differ (reference 892x980 px, app 892x878 px) > not compared: sizes differ (reference 892x980 px, app 892x876 px) | 2 / 2 | - / - | 3 + 3 / 3 + 3 | FAIL > FAIL | size / size |
| e7-s5-verify-panel-busy | proposal | not compared: sizes differ (reference 892x892 px, app 892x788 px) > not compared: sizes differ (reference 892x892 px, app 892x788 px) | not compared: sizes differ (reference 892x892 px, app 892x788 px) > not compared: sizes differ (reference 892x892 px, app 892x788 px) | 2 / 2 | - / - | 3 + 2 / 3 + 2 | FAIL > FAIL | no (live values: 1.401 %) / no (live values: 1.42 %) |
| e7-s5-verify-panel-touch | proposal | not compared: sizes differ (reference 892x940 px, app 892x838 px) > not compared: sizes differ (reference 892x940 px, app 892x838 px) | not compared: sizes differ (reference 892x940 px, app 892x838 px) > not compared: sizes differ (reference 892x940 px, app 892x838 px) | 2 / 2 | - / - | 3 + 3 / 3 + 3 | FAIL > FAIL | no (live values: 1.317 %) / no (live values: 1.336 %) |
| e7-s5-exclude-notice | proposal | not compared: sizes differ (reference 920x296 px, app 984x360 px) > same | not compared: sizes differ (reference 920x296 px, app 984x360 px) > same | 0 / 0 | - / - | 2 + 1 / 2 + 1 | FAIL > FAIL | no (same bytes) / no (same bytes) |
| e7-s5-overwrite-question | proposal | not compared: sizes differ (reference 920x296 px, app 984x360 px) > same | not compared: sizes differ (reference 920x296 px, app 984x360 px) > same | 2 / 2 | - / - | 3 + 0 / 3 + 0 | FAIL > FAIL | no (same bytes) / no (same bytes) |
| e7-s5-placement-vault | proposal | 0.37 % (0.37 %) > same | 0.37 % (0.37 %) > same | 0 / 0 | 0 / 0 | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |
| e7-s5-placement-entry | proposal | not compared: sizes differ (reference 920x456 px, app 920x458 px) > same | not compared: sizes differ (reference 920x456 px, app 920x458 px) > same | 0 / 0 | - / - | 0 + 0 / 0 + 0 | PASS > PASS | no (same bytes) / no (same bytes) |

## The frames that fail at the base

Each frame whose checks 1 to 5 fail before the change, with what fails, the earlier report's verdict, and what came since and decided it (R5: a difference that another rule decided stays, and its row is named; the open list at the end carries each one).

| Frame | Earlier report | Base | After | What fails at the base | Since the earlier report, and its row |
|---|---|---|---|---|---|
| main-main-window-light | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0); dark: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0) | The detail's password row has Show as QR Code between Show password and Copy password, so the Show button sits 36 pt further left: LD-337 (1): E21-S2 (64d017d1, FEA-10) put Show as QR Code beside every password and protected field and in the More menu, which the locked mockup does not draw. Goes to the owner's proposal review (LD-363). |
| main-main-window-dark | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0); dark: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0) | The detail's password row has Show as QR Code between Show password and Copy password, so the Show button sits 36 pt further left: LD-337 (1): E21-S2 (64d017d1, FEA-10) put Show as QR Code beside every password and protected field and in the More menu, which the locked mockup does not draw. Goes to the owner's proposal review (LD-363). |
| states-needs-attention | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,17.5,0,0); dark: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,17.5,0,0) | Show as QR Code beside the password (LD-337 (1), E21-S2): Show password 36 pt left; the row sits 17.5 pt lower under the detail's longer needs-attention text. Goes to the owner's proposal review (LD-363). |
| states-card | PASS | FAIL | FAIL | light: 2 box(es) off by more than 2 pt (iconbutton "Show card number" d -36,-1.0,0,0; iconbutton "Copy card number" d -36,-1.0,0,0); dark: 2 box(es) off by more than 2 pt (iconbutton "Show card number" d -36,-1.0,0,0; iconbutton "Copy card number" d -36,-1.0,0,0) | The detail's password row has Show as QR Code between Show password and Copy password, so the Show button sits 36 pt further left: LD-337 (1): E21-S2 (64d017d1, FEA-10) put Show as QR Code beside every password and protected field and in the More menu, which the locked mockup does not draw. Goes to the owner's proposal review (LD-363). |
| states-server-with-ssh-key | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (iconbutton "Hide password" d -36,77,0,0); dark: 1 missing string(s): "Saved at 08:50 · encrypted"; dark: 1 box(es) off by more than 2 pt (iconbutton "Hide password" d -36,77,0,0) | Show as QR Code beside the password (LD-337 (1), E21-S2): Hide password 36 pt left and 77 pt lower, under the SSH key rows; in dark the status line reads "Waiting for a touch on the security key…" in place of the save time (a findings row for part 2). |
| states-wi-fi | PASS | FAIL | FAIL | light: 1 missing string(s): "Show as QR code"; light: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0); dark: 1 missing string(s): "Show as QR code"; dark: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0) | Show as QR Code (LD-337 (1), E21-S2) in place of the mockup's "Show as QR code" text, and its button moves Show password 36 pt left. Goes to the owner's proposal review (LD-363). |
| states-favorites-tags-open | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0); dark: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0) | The detail's password row has Show as QR Code between Show password and Copy password, so the Show button sits 36 pt further left: LD-337 (1): E21-S2 (64d017d1, FEA-10) put Show as QR Code beside every password and protected field and in the More menu, which the locked mockup does not draw. Goes to the owner's proposal review (LD-363). |
| states-search-tips | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0); dark: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0) | The detail's password row has Show as QR Code between Show password and Copy password, so the Show button sits 36 pt further left: LD-337 (1): E21-S2 (64d017d1, FEA-10) put Show as QR Code beside every password and protected field and in the More menu, which the locked mockup does not draw. Goes to the owner's proposal review (LD-363). |
| states-more-menu | PASS | FAIL | FAIL | light: 5 box(es) off by more than 2 pt (menuitem "Clone Entry… ⌘D" d 0,30,0,0; menuitem "Move to Group ▸" d 0,30,0,0; menuitem "History" d 0,30,0,0; menuitem "Move to Recycle Bin ⌘⌫" d 0,30,0,0; ...); dark: 5 box(es) off by more than 2 pt (menuitem "Clone Entry… ⌘D" d 0,30,0,0; menuitem "Move to Group ▸" d 0,30,0,0; menuitem "History" d 0,30,0,0; menuitem "Move to Recycle Bin ⌘⌫" d 0,30,0,0; ...) | The More menu has Show as QR Code, ⌃⌥⌘Q (LD-337 (1), E21-S2) under Show Code as QR, so the five items below it sit 30 pt lower. Goes to the owner's proposal review (LD-363). |
| states-recycle-bin | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0); dark: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0) | The detail's password row has Show as QR Code between Show password and Copy password, so the Show button sits 36 pt further left: LD-337 (1): E21-S2 (64d017d1, FEA-10) put Show as QR Code beside every password and protected field and in the More menu, which the locked mockup does not draw. Goes to the owner's proposal review (LD-363). |
| states-copied | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0); dark: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0) | The detail's password row has Show as QR Code between Show password and Copy password, so the Show button sits 36 pt further left: LD-337 (1): E21-S2 (64d017d1, FEA-10) put Show as QR Code beside every password and protected field and in the More menu, which the locked mockup does not draw. Goes to the owner's proposal review (LD-363). |
| states-unsaved-changes | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0); dark: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0) | The detail's password row has Show as QR Code between Show password and Copy password, so the Show button sits 36 pt further left: LD-337 (1): E21-S2 (64d017d1, FEA-10) put Show as QR Code beside every password and protected field and in the More menu, which the locked mockup does not draw. Goes to the owner's proposal review (LD-363). |
| lock-locked-vault-switcher | PASS | FAIL | FAIL | light: 1 missing string(s): "None"; dark: 1 missing string(s): "None" | The mockup's key file row behind the menu reads None; the frame named for the names behind the menu (lock-locked-password-key-file-security-key) now has a key file chosen, so "No key file" is in neither tree. A findings row for part 2. |
| editor-editor-entry | PASS | FAIL | FAIL | light: 5 box(es) off by more than 2 pt (button "Show QR" d -0.5,42,0,0; button "Change…" d 0.0,42,0.0,0; button "Remove" d 0,42.0,0,0; button "In 3 months" d 0,42,0.0,0; ...); light: 9 of 17 text runs placed more than 2 pt off ("Two-step sign-in" d 0,42.5; "One-time code · 6 digits" d 0,42.5; "Passkey" d 0,42.5; "Organize" d 0,42.5; ...); dark: 5 box(es) off by more than 2 pt (button "Show QR" d -0.5,42,0,0; button "Change…" d 0.0,42,0.0,0; button "Remove" d 0,42.0,0,0; button "In 3 months" d 0,42,0.0,0; ...); dark: 9 of 17 text runs placed more than 2 pt off ("Two-step sign-in" d 0,42.5; "One | The demo entry's second website (gist.github.com) is a row of its own, INT-03.18's website rows ("Another website" with "+ Add another website" under it), so the rows below sit 42 pt lower. A card's words over the mockup's; goes to the owner's proposal review (LD-363). |
| editor-new-entry | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (iconbutton "Hide password" d -36,0,0,0); dark: 1 box(es) off by more than 2 pt (iconbutton "Hide password" d -36,0,0,0) | The detail's password row has Show as QR Code between Show password and Copy password, so the Show button sits 36 pt further left: LD-337 (1): E21-S2 (64d017d1, FEA-10) put Show as QR Code beside every password and protected field and in the More menu, which the locked mockup does not draw. Goes to the owner's proposal review (LD-363). |
| generator-generator-in-the-window | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0); dark: 1 box(es) off by more than 2 pt (iconbutton "Show password" d -36,-1,0,0) | The detail's password row has Show as QR Code between Show password and Copy password, so the Show button sits 36 pt further left: LD-337 (1): E21-S2 (64d017d1, FEA-10) put Show as QR Code beside every password and protected field and in the More menu, which the locked mockup does not draw. Goes to the owner's proposal review (LD-363). |
| reports-reports-health-check | PASS | FAIL | FAIL | light: 5 missing string(s): "under 40 bits"; "Reused eBay uses the same password."; "Reused Amazon uses the same password."; "Weak Short and built from a common word "; dark: 5 missing string(s): "under 40 bits"; "Reused eBay uses the same password."; "Reused Amazon uses the same password."; "Weak Short and built from a common word " | The report's rows are read as one element each since the earlier report ("Weak, 4, under 75 bits"; "Reused, Very easy to guess. Same password on 2 entries."), so the notes' rules no longer find their parts; the words are drawn (pixels within 3 %). A findings row for part 2. |
| reports-reports-statistics | PASS | FAIL | FAIL | light: 2 missing string(s): "84 KB"; "18.6 characters"; dark: 2 missing string(s): "84 KB"; "18.6 characters" | As the health check: "Size, 9.7 KB" and "Average length, 19 characters" are one element each. A findings row for part 2. |
| reports-reports-passkeys | PASS | FAIL | FAIL | light: 1 missing string(s): "alex-dev password one-time code Oct 22 R"; dark: 1 missing string(s): "alex-dev password one-time code Oct 22 R" | The passkey row's cells: "password", "Oct 22" and "Remove" are not in the row's tree the way the earlier report read them. A findings row for part 2. |
| settings-settings-general | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (sideitem "Shortcuts" d 0,34,0,0); dark: 1 box(es) off by more than 2 pt (sideitem "Shortcuts" d 0,34,0,0) | The settings sidebar has Sync (E16-S9, 59d8b271; SYN-03) above Shortcuts, which sits 34 pt lower. Goes to the owner's proposal review (LD-363), with E16's frames. |
| settings-settings-security | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (sideitem "Shortcuts" d 0,34,0,0); dark: 1 box(es) off by more than 2 pt (sideitem "Shortcuts" d 0,34,0,0) | The settings sidebar has Sync (E16-S9, 59d8b271; SYN-03) above Shortcuts, which sits 34 pt lower. Goes to the owner's proposal review (LD-363), with E16's frames. |
| settings-settings-auto-type | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (sideitem "Shortcuts" d 0,34,0,0); dark: 1 box(es) off by more than 2 pt (sideitem "Shortcuts" d 0,34,0,0) | The settings sidebar has Sync (E16-S9, 59d8b271; SYN-03) above Shortcuts, which sits 34 pt lower. Goes to the owner's proposal review (LD-363), with E16's frames. |
| settings-settings-browser-integration | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (sideitem "Shortcuts" d 0,34,0,0); dark: 1 box(es) off by more than 2 pt (sideitem "Shortcuts" d 0,34,0,0) | The settings sidebar has Sync (E16-S9, 59d8b271; SYN-03) above Shortcuts, which sits 34 pt lower. Goes to the owner's proposal review (LD-363), with E16's frames. |
| settings-settings-ssh-agent | PASS | FAIL | FAIL | light: 9 missing string(s): "Work with the SSH agent"; "Adds keys from entries to the system age"; "Status"; "/private/tmp/com.apple.launchd.Kp9w/List"; light: 1 box(es) off by more than 2 pt (sideitem "Shortcuts" d 0,34,0,0); dark: 9 missing string(s): "Work with the SSH agent"; "Adds keys from entries to the system age"; "Status"; "/private/tmp/com.apple.launchd.Kp9w/List"; dark: 1 box(es) off by more than 2 pt (sideitem "Shortcuts" d 0,34,0,0) | The SSH Agent page is INT-06.38's (E24-S3a, 1bb4cf6f; frame ssh-agent of the E24 proposals): 9 of the mockup's strings are gone with the old page; and Sync above Shortcuts (E16-S9). Goes to the owner's proposal review (LD-363). |
| settings-settings-shortcuts | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (sideitem "Shortcuts" d 0,34,0,0); dark: 1 box(es) off by more than 2 pt (sideitem "Shortcuts" d 0,34,0,0) | The settings sidebar has Sync (E16-S9, 59d8b271; SYN-03) above Shortcuts, which sits 34 pt lower. Goes to the owner's proposal review (LD-363), with E16's frames. |
| vault-vault-settings-general | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (button "Show in Finder" d 1.0,40.5,0.0,0); light: 3 of 9 text runs placed more than 2 pt off ("File" d -1,41.0; "Location" d -1,40.5; "Format" d -1,40.5); dark: 1 box(es) off by more than 2 pt (button "Show in Finder" d 1.0,40.5,0.0,0); dark: 3 of 9 text runs placed more than 2 pt off ("File" d -1,41.0; "Location" d -1,40.5; "Format" d -1,40.5) | Under Colour and icon the page says the colour and icon are not encrypted (MOD-12's SF-12: "The page says so"; E16-S9), so the File section sits 41 pt lower. A card's words over the mockup's; goes to the owner's proposal review (LD-363). |
| vault-vault-settings-security | PASS | FAIL | FAIL | light: 1 box(es) off by more than 2 pt (button "Change…" d -77.0,-60.5,0.0,0); dark: 1 box(es) off by more than 2 pt (button "Change…" d -77.0,-60.5,0.0,0) | The Security key row's button reads Add… while no key is used (W-19), so C2's box match pairs the mockup's Change… with the Key file row's (77 pt left, 60.5 pt up). Decided by W-19; goes to the owner's proposal review (LD-363). |
| dialogs-wi-fi-as-qr | PASS | FAIL | FAIL | light: 4 missing string(s): "Join “Morgan-Home 5G”"; "Point a phone camera at the code to join"; "Join “Morgan-Home 5G”"; "QR code"; light: 2 box(es) off by more than 2 pt (button "Done" d 0.0,-171,0.0,0; dialog "Join “Morgan-Home 5G” Po" d 0,0,0,-171); dark: 4 missing string(s): "Join “Morgan-Home 5G”"; "Point a phone camera at the code to join"; "Join “Morgan-Home 5G”"; "QR code"; dark: 2 box(es) off by more than 2 pt (button "Done" d 0.0,-171,0.0,0; dialog "Join “Morgan-Home 5G” Po" d 0,0,0,-171) | E21-S2 (LD-337 (1)) draws this frame with its QR pop-up, and the shot shows the pop-up's "This network type cannot be shared as a Wi-Fi join code" state: 920 x 402 px at the base and 920 x 404 after the change (R1) against 920 x 744, the join code and its three lines missing. A findings row for part 2. |
| dialogs-create-key-file | PASS | FAIL | FAIL | dark: 1 missing string(s): "family.larsalkey" | Dark: the mockup's string "family.larsalkey" is not found; the app's tree holds the name only in one value with its label ("Save as, Family.larsalkey"); light passes. Pixels 2.38 to 0.64 % light, 2.26 to 0.64 % dark (R1, R3). A findings row for part 2. |

## The proposal frames that fail

Each landed proposal frame whose checks 1 to 5 fail before or after the change, with what fails after it. No proposal frame was compared by a tool before this report; each family's row says how its frames are checked and that their differences go to the owner's proposal review (LD-363). Those that the change moved are in the next section too.

- **w-15**: W-15's frames (E11-S5): proposals, drawn and not tool-compared until the owner's one-pass review (LD-268). design/parity/w-15/report.md counts the strings that differ (the Approve sheet is modal, frame notes, MI08-17 texts, demo data) and compared the pixels by eye where the sizes differ; the boxes and text runs move with those strings. Every difference goes to the owner's proposal review (LD-363), with this table's numbers.
- **e16-s8**: E16-S8's frames, built by E16-S9 (LD-972): the frames stay unchanged and each difference is a finding of that story; not tool-compared until the owner's review (LD-268, W-21). Every difference goes to the owner's proposal review (LD-363), with this table's numbers.
- **e21-s1**: E21-S1's QR frames: rendered, not compared (LD-479); the heights differ by the proposal's illustration caption and the code's real size. Every difference goes to the owner's proposal review (LD-363), with this table's numbers.
- **e22-s1**: E22-S1's file frames: rendered offscreen and not tool-compared until the owner's review (LD-856, LD-544, LD-479). Every difference goes to the owner's proposal review (LD-363), with this table's numbers.
- **e23-s1**: E23-S1's file frames: proposals, drawn and not tool-compared until approved (LD-479, LD-268). Every difference goes to the owner's proposal review (LD-363), with this table's numbers.
- **e24-s1**: E24-S1's SSH key and git frames: the sheets are drawn at 600 pt with the proposal's words, and the proposal's own notes are not drawn (LD-734); not tool-compared until approved (LD-479). Every difference goes to the owner's proposal review (LD-363), with this table's numbers.
- **e7-s4**: E7-S4's browser request frames: drawn, not compared by a tool and not in manifest.json until the owner's OK (LD-1069, W-22). Every difference goes to the owner's proposal review (LD-363), with this table's numbers.
- **e7-s5**: E7-S5's passkey frames: proposals, drawn and not tool-compared until approved (LD-479, W-24; LD-1260 for the busy panel). Every difference goes to the owner's proposal review (LD-363), with this table's numbers.

| Frame | Base | After | What fails after the change | Family |
|---|---|---|---|---|
| w-15-sharing-sync | FAIL | FAIL | light: 2 missing string(s); light: sheet edge bottom off; dark: 2 missing string(s); dark: sheet edge bottom off | w-15 |
| w-15-sharing-inactive | FAIL | FAIL | light: 1 missing string(s); light: sheet edge bottom off; dark: 1 missing string(s); dark: sheet edge bottom off | w-15 |
| w-15-messages-labels | FAIL | FAIL | light: 17 missing string(s); light: 9 of 22 text runs placed more than 2 pt off; dark: 17 missing string(s); dark: 9 of 22 text runs placed more than 2 pt off | w-15 |
| w-15-list-banner | FAIL | FAIL | light: 10 missing string(s); light: 6 box(es) off by more than 2 pt; light: sheet edge bottom off; light: glyph(s) not drawn by the app: fill bell; dark: 10 missing string(s); dark: 6 box(es) off by more than 2 pt; dark: sheet edge bottom off; dark: glyph(s) not drawn by the app: fill bell | w-15 |
| w-15-banner-kinds | FAIL | FAIL | light: 3 missing string(s); dark: 3 missing string(s) | w-15 |
| w-15-list-inside-share | FAIL | FAIL | light: 7 missing string(s); light: 3 box(es) off by more than 2 pt; light: 1 of 20 text runs placed more than 2 pt off; light: sheet edge bottom off; dark: 7 missing string(s); dark: 3 box(es) off by more than 2 pt; dark: 1 of 20 text runs placed more than 2 pt off; dark: sheet edge bottom off | w-15 |
| w-15-list-approval | FAIL | FAIL | light: 83 missing string(s); light: 3 box(es) off by more than 2 pt; dark: 83 missing string(s); dark: 3 box(es) off by more than 2 pt | w-15 |
| w-15-vault-settings | FAIL | FAIL | light: 5 of 9 text runs placed more than 2 pt off; dark: 5 of 9 text runs placed more than 2 pt off | w-15 |
| w-15-larsal-settings | FAIL | FAIL | light: 1 box(es) off by more than 2 pt; dark: 1 box(es) off by more than 2 pt | w-15 |
| e16-s8-add-server | FAIL | FAIL | light: 13 missing string(s); light: 3 box(es) off by more than 2 pt; light: 1 of 4 text runs placed more than 2 pt off; dark: 13 missing string(s); dark: 3 box(es) off by more than 2 pt; dark: 1 of 4 text runs placed more than 2 pt off | e16-s8 |
| e16-s8-main-status | FAIL | FAIL | light: 1 missing string(s); light: 1 box(es) off by more than 2 pt; light: sheet edge bottom off; dark: 1 missing string(s); dark: 1 box(es) off by more than 2 pt; dark: sheet edge bottom off | e16-s8 |
| e16-s8-status-states | FAIL | FAIL | light: 4 missing string(s); light: 16 of 16 text runs placed more than 2 pt off; dark: 4 missing string(s); dark: 16 of 16 text runs placed more than 2 pt off | e16-s8 |
| e16-s8-vault-sync | FAIL | FAIL | light: 1 missing string(s); light: 1 box(es) off by more than 2 pt; dark: 1 missing string(s); dark: 1 box(es) off by more than 2 pt | e16-s8 |
| e16-s8-linked-unlock | FAIL | FAIL | light: 1 missing string(s); light: 3 box(es) off by more than 2 pt; light: 5 of 5 text runs placed more than 2 pt off; dark: 1 missing string(s); dark: 3 box(es) off by more than 2 pt; dark: 5 of 5 text runs placed more than 2 pt off | e16-s8 |
| e16-s8-kept-for-sync | FAIL | FAIL | light: 6 missing string(s); light: 2 box(es) off by more than 2 pt; dark: 6 missing string(s); dark: 2 box(es) off by more than 2 pt | e16-s8 |
| e16-s8-messages-sync | FAIL | FAIL | light: 18 missing string(s); light: 2 of 2 text runs placed more than 2 pt off; dark: 18 missing string(s); dark: 2 of 2 text runs placed more than 2 pt off | e16-s8 |
| e21-s1-qr-popup | FAIL | FAIL | light: 2 missing string(s); light: 4 box(es) off by more than 2 pt; light: 4 of 6 text runs placed more than 2 pt off; dark: 2 missing string(s); dark: 4 box(es) off by more than 2 pt; dark: 4 of 6 text runs placed more than 2 pt off | e21-s1 |
| e21-s1-qr-wifi | FAIL | FAIL | light: 2 missing string(s); light: 4 box(es) off by more than 2 pt; light: 4 of 6 text runs placed more than 2 pt off; dark: 2 missing string(s); dark: 4 box(es) off by more than 2 pt; dark: 4 of 6 text runs placed more than 2 pt off | e21-s1 |
| e21-s1-qr-dense-1x | FAIL | FAIL | light: 2 missing string(s); light: 4 box(es) off by more than 2 pt; light: 4 of 6 text runs placed more than 2 pt off; dark: 2 missing string(s); dark: 4 box(es) off by more than 2 pt; dark: 4 of 6 text runs placed more than 2 pt off | e21-s1 |
| e21-s1-qr-dense-2x | FAIL | FAIL | light: 2 missing string(s); light: 4 box(es) off by more than 2 pt; light: 4 of 6 text runs placed more than 2 pt off; dark: 2 missing string(s); dark: 4 box(es) off by more than 2 pt; dark: 4 of 6 text runs placed more than 2 pt off | e21-s1 |
| e21-s1-qr-entry | FAIL | FAIL | light: 1 missing string(s); dark: 1 missing string(s) | e21-s1 |
| e22-s1-entry | FAIL | FAIL | light: 4 box(es) off by more than 2 pt; light: 2 of 5 text runs placed more than 2 pt off; dark: 4 box(es) off by more than 2 pt; dark: 2 of 5 text runs placed more than 2 pt off | e22-s1 |
| e22-s1-encrypt | FAIL | FAIL | light: 1 missing string(s); light: 6 box(es) off by more than 2 pt; light: 5 of 7 text runs placed more than 2 pt off; dark: 1 missing string(s); dark: 6 box(es) off by more than 2 pt; dark: 5 of 7 text runs placed more than 2 pt off | e22-s1 |
| e22-s1-manual | FAIL | FAIL | light: 1 missing string(s); light: 3 box(es) off by more than 2 pt; dark: 1 missing string(s); dark: 3 box(es) off by more than 2 pt | e22-s1 |
| e22-s1-recipients | FAIL | FAIL | light: 3 missing string(s); light: 4 box(es) off by more than 2 pt; light: 1 of 3 text runs placed more than 2 pt off; dark: 3 missing string(s); dark: 4 box(es) off by more than 2 pt; dark: 1 of 3 text runs placed more than 2 pt off | e22-s1 |
| e22-s1-recipients-quantum | FAIL | FAIL | light: 1 missing string(s); light: 4 box(es) off by more than 2 pt; light: 3 of 5 text runs placed more than 2 pt off; dark: 1 missing string(s); dark: 4 box(es) off by more than 2 pt; dark: 3 of 5 text runs placed more than 2 pt off | e22-s1 |
| e22-s1-recipients-mixed | FAIL | FAIL | light: 1 missing string(s); light: 4 box(es) off by more than 2 pt; light: 6 of 8 text runs placed more than 2 pt off; dark: 1 missing string(s); dark: 4 box(es) off by more than 2 pt; dark: 6 of 8 text runs placed more than 2 pt off | e22-s1 |
| e22-s1-decrypt | FAIL | FAIL | light: 1 missing string(s); light: 5 box(es) off by more than 2 pt; light: 6 of 9 text runs placed more than 2 pt off; dark: 1 missing string(s); dark: 5 box(es) off by more than 2 pt; dark: 6 of 9 text runs placed more than 2 pt off | e22-s1 |
| e22-s1-progress | FAIL | FAIL | light: 1 missing string(s); light: 2 box(es) off by more than 2 pt; light: 3 of 6 text runs placed more than 2 pt off; dark: 1 missing string(s); dark: 2 box(es) off by more than 2 pt; dark: 3 of 6 text runs placed more than 2 pt off | e22-s1 |
| e22-s1-error | FAIL | FAIL | light: 3 box(es) off by more than 2 pt; light: 1 of 3 text runs placed more than 2 pt off; dark: 3 box(es) off by more than 2 pt; dark: 1 of 3 text runs placed more than 2 pt off | e22-s1 |
| e22-s1-locked | FAIL | FAIL | light: 3 box(es) off by more than 2 pt; light: 1 of 3 text runs placed more than 2 pt off; dark: 3 box(es) off by more than 2 pt; dark: 1 of 3 text runs placed more than 2 pt off | e22-s1 |
| e22-s1-weak | FAIL | FAIL | light: 3 box(es) off by more than 2 pt; light: 1 of 3 text runs placed more than 2 pt off; dark: 3 box(es) off by more than 2 pt; dark: 1 of 3 text runs placed more than 2 pt off | e22-s1 |
| e22-s1-unprotected | FAIL | FAIL | light: 3 box(es) off by more than 2 pt; light: 1 of 3 text runs placed more than 2 pt off; dark: 3 box(es) off by more than 2 pt; dark: 1 of 3 text runs placed more than 2 pt off | e22-s1 |
| e23-s1-own | FAIL | FAIL | light: 3 missing string(s); light: 3 box(es) off by more than 2 pt; dark: 3 missing string(s); dark: 3 box(es) off by more than 2 pt | e23-s1 |
| e23-s1-weak | FAIL | FAIL | light: 3 box(es) off by more than 2 pt; light: 2 of 4 text runs placed more than 2 pt off; dark: 3 box(es) off by more than 2 pt; dark: 2 of 4 text runs placed more than 2 pt off | e23-s1 |
| e23-s1-unlock | FAIL | FAIL | light: 1 missing string(s); light: 1 box(es) off by more than 2 pt; light: 3.2 % pixels; light: colour share differs (missing #1d1f20 primary, extra #838485 ); dark: 1 missing string(s); dark: 1 box(es) off by more than 2 pt; dark: 3.14 % pixels; dark: colour share differs (extra #8e8e90 gray) | e23-s1 |
| e23-s1-vault | FAIL | FAIL | light: 1 missing string(s); light: 3 box(es) off by more than 2 pt; light: 1 of 5 text runs placed more than 2 pt off; dark: 1 missing string(s); dark: 3 box(es) off by more than 2 pt; dark: 1 of 5 text runs placed more than 2 pt off | e23-s1 |
| e23-s1-list | FAIL | FAIL | light: 7 missing string(s); light: 3 box(es) off by more than 2 pt; light: 4 of 5 text runs placed more than 2 pt off; light: colour share differs (missing #f5f7f7 raised); dark: 7 missing string(s); dark: 3 box(es) off by more than 2 pt; dark: 4 of 5 text runs placed more than 2 pt off; dark: colour share differs (missing #19191c raised/hover/field) | e23-s1 |
| e23-s1-empty | FAIL | FAIL | light: 2 missing string(s); light: 1 box(es) off by more than 2 pt; light: 2 of 5 text runs placed more than 2 pt off; dark: 2 missing string(s); dark: 1 box(es) off by more than 2 pt; dark: 2 of 5 text runs placed more than 2 pt off | e23-s1 |
| e23-s1-add | FAIL | FAIL | light: 4 missing string(s); light: 5 box(es) off by more than 2 pt; light: 3 of 4 text runs placed more than 2 pt off; dark: 4 missing string(s); dark: 5 box(es) off by more than 2 pt; dark: 3 of 4 text runs placed more than 2 pt off | e23-s1 |
| e23-s1-open | FAIL | FAIL | light: 1 missing string(s); light: 3 box(es) off by more than 2 pt; light: 4 of 6 text runs placed more than 2 pt off; dark: 1 missing string(s); dark: 3 box(es) off by more than 2 pt; dark: 4 of 6 text runs placed more than 2 pt off | e23-s1 |
| e23-s1-opened | FAIL | FAIL | light: 4 missing string(s); light: 7 box(es) off by more than 2 pt; light: 1 of 2 text runs placed more than 2 pt off; dark: 4 missing string(s); dark: 7 box(es) off by more than 2 pt; dark: 1 of 2 text runs placed more than 2 pt off | e23-s1 |
| e23-s1-details | FAIL | FAIL | light: 2 box(es) off by more than 2 pt; light: 4 of 6 text runs placed more than 2 pt off; dark: 2 box(es) off by more than 2 pt; dark: 4 of 6 text runs placed more than 2 pt off | e23-s1 |
| e23-s1-saveout | FAIL | FAIL | light: 1 missing string(s); light: 4 box(es) off by more than 2 pt; light: 4 of 6 text runs placed more than 2 pt off; dark: 1 missing string(s); dark: 4 box(es) off by more than 2 pt; dark: 4 of 6 text runs placed more than 2 pt off | e23-s1 |
| e23-s1-rename | FAIL | FAIL | light: 3 box(es) off by more than 2 pt; light: 2 of 4 text runs placed more than 2 pt off; dark: 3 box(es) off by more than 2 pt; dark: 2 of 4 text runs placed more than 2 pt off | e23-s1 |
| e23-s1-delete | FAIL | FAIL | light: 1 missing string(s); light: 3 box(es) off by more than 2 pt; light: 2 of 3 text runs placed more than 2 pt off; dark: 1 missing string(s); dark: 3 box(es) off by more than 2 pt; dark: 2 of 3 text runs placed more than 2 pt off | e23-s1 |
| e23-s1-progress | FAIL | FAIL | light: 2 missing string(s); light: 2 box(es) off by more than 2 pt; light: 1 of 3 text runs placed more than 2 pt off; dark: 2 missing string(s); dark: 2 box(es) off by more than 2 pt; dark: 1 of 3 text runs placed more than 2 pt off | e23-s1 |
| e23-s1-error | FAIL | FAIL | light: 4 box(es) off by more than 2 pt; light: 1 of 3 text runs placed more than 2 pt off; dark: 4 box(es) off by more than 2 pt; dark: 1 of 3 text runs placed more than 2 pt off | e23-s1 |
| e23-s1-locked | FAIL | FAIL | light: 3 box(es) off by more than 2 pt; light: 1 of 3 text runs placed more than 2 pt off; dark: 3 box(es) off by more than 2 pt; dark: 1 of 3 text runs placed more than 2 pt off | e23-s1 |
| e23-s1-newfolder | FAIL | FAIL | light: 2 missing string(s); light: colour share differs (missing #999a9b , extra #1d1f20 primary); dark: 2 missing string(s); dark: colour share differs (missing #79797c , extra #ededef text/primary) | e23-s1 |
| e23-s1-partialadd | FAIL | FAIL | light: 1 missing string(s); light: 2 box(es) off by more than 2 pt; light: 3 of 6 text runs placed more than 2 pt off; dark: 1 missing string(s); dark: 2 box(es) off by more than 2 pt; dark: 3 of 6 text runs placed more than 2 pt off | e23-s1 |
| e23-s1-image | FAIL | FAIL | light: 2 missing string(s); light: 8 box(es) off by more than 2 pt; light: 1 of 2 text runs placed more than 2 pt off; dark: 2 missing string(s); dark: 8 box(es) off by more than 2 pt; dark: 1 of 2 text runs placed more than 2 pt off | e23-s1 |
| e23-s1-pdf | FAIL | FAIL | light: 3 missing string(s); light: 8 box(es) off by more than 2 pt; dark: 3 missing string(s); dark: 8 box(es) off by more than 2 pt | e23-s1 |
| e23-s1-binary | FAIL | FAIL | light: 7 box(es) off by more than 2 pt; dark: 7 box(es) off by more than 2 pt | e23-s1 |
| e24-s1-ssh-generating | FAIL | FAIL | light: 1 missing string(s); light: 2 box(es) off by more than 2 pt; light: 1 of 3 text runs placed more than 2 pt off; dark: 1 missing string(s); dark: 2 box(es) off by more than 2 pt; dark: 1 of 3 text runs placed more than 2 pt off | e24-s1 |
| e24-s1-ssh-created | FAIL | FAIL | light: 3 missing string(s); light: 4 box(es) off by more than 2 pt; light: 2 of 5 text runs placed more than 2 pt off; dark: 3 missing string(s); dark: 4 box(es) off by more than 2 pt; dark: 2 of 5 text runs placed more than 2 pt off | e24-s1 |
| e24-s1-ssh-save-error | FAIL | PASS | - | e24-s1 |
| e24-s1-ssh-approval | FAIL | FAIL | light: 4 box(es) off by more than 2 pt; light: 5 of 8 text runs placed more than 2 pt off; dark: 4 box(es) off by more than 2 pt; dark: 5 of 8 text runs placed more than 2 pt off | e24-s1 |
| e24-s1-ssh-once | FAIL | FAIL | light: 3 box(es) off by more than 2 pt; light: 3 of 6 text runs placed more than 2 pt off; dark: 3 box(es) off by more than 2 pt; dark: 3 of 6 text runs placed more than 2 pt off | e24-s1 |
| e24-s1-ssh-forwarded | FAIL | FAIL | light: 3 box(es) off by more than 2 pt; light: 3 of 6 text runs placed more than 2 pt off; dark: 3 box(es) off by more than 2 pt; dark: 3 of 6 text runs placed more than 2 pt off | e24-s1 |
| e24-s1-ssh-revocation | FAIL | FAIL | light: 4 box(es) off by more than 2 pt; light: 3 of 6 text runs placed more than 2 pt off; dark: 4 box(es) off by more than 2 pt; dark: 3 of 6 text runs placed more than 2 pt off | e24-s1 |
| e24-s1-ssh-unknown | FAIL | PASS | - | e24-s1 |
| e24-s1-git-setup | FAIL | FAIL | light: 4 missing string(s); light: 4 box(es) off by more than 2 pt; light: glyph(s) not drawn by the app: fill git-commit; dark: 4 missing string(s); dark: 4 box(es) off by more than 2 pt; dark: glyph(s) not drawn by the app: fill git-commit | e24-s1 |
| e24-s1-git-approval | FAIL | FAIL | light: 5 missing string(s); light: 3 box(es) off by more than 2 pt; light: 4 of 6 text runs placed more than 2 pt off; light: glyph(s) not drawn by the app: fill git-commit; dark: 5 missing string(s); dark: 3 box(es) off by more than 2 pt; dark: 4 of 6 text runs placed more than 2 pt off; dark: glyph(s) not drawn by the app: fill git-commit | e24-s1 |
| e7-s4-unlock-panel | FAIL | FAIL | light: 1 missing string(s); light: 3 box(es) off by more than 2 pt; light: 7 of 7 text runs placed more than 2 pt off; dark: 1 missing string(s); dark: 3 box(es) off by more than 2 pt; dark: 7 of 7 text runs placed more than 2 pt off | e7-s4 |
| e7-s4-vault-picker | FAIL | FAIL | light: 3 of 4 text runs placed more than 2 pt off; dark: 3 of 4 text runs placed more than 2 pt off | e7-s4 |
| e7-s5-verify-panel | FAIL | FAIL | light: 2 missing string(s); light: 3 box(es) off by more than 2 pt; light: 2 of 2 text runs placed more than 2 pt off; dark: 2 missing string(s); dark: 3 box(es) off by more than 2 pt; dark: 2 of 2 text runs placed more than 2 pt off | e7-s5 |
| e7-s5-verify-panel-wrong | FAIL | FAIL | light: 2 missing string(s); light: 3 box(es) off by more than 2 pt; light: 3 of 3 text runs placed more than 2 pt off; dark: 2 missing string(s); dark: 3 box(es) off by more than 2 pt; dark: 3 of 3 text runs placed more than 2 pt off | e7-s5 |
| e7-s5-verify-panel-busy | FAIL | FAIL | light: 2 missing string(s); light: 3 box(es) off by more than 2 pt; light: 2 of 2 text runs placed more than 2 pt off; dark: 2 missing string(s); dark: 3 box(es) off by more than 2 pt; dark: 2 of 2 text runs placed more than 2 pt off | e7-s5 |
| e7-s5-verify-panel-touch | FAIL | FAIL | light: 2 missing string(s); light: 3 box(es) off by more than 2 pt; light: 3 of 3 text runs placed more than 2 pt off; dark: 2 missing string(s); dark: 3 box(es) off by more than 2 pt; dark: 3 of 3 text runs placed more than 2 pt off | e7-s5 |
| e7-s5-exclude-notice | FAIL | FAIL | light: 2 box(es) off by more than 2 pt; light: 1 of 1 text runs placed more than 2 pt off; dark: 2 box(es) off by more than 2 pt; dark: 1 of 1 text runs placed more than 2 pt off | e7-s5 |
| e7-s5-overwrite-question | FAIL | FAIL | light: 2 missing string(s); light: 3 box(es) off by more than 2 pt; dark: 2 missing string(s); dark: 3 box(es) off by more than 2 pt | e7-s5 |

## Frames that moved: before and after

Each frame the change moved, theme by theme: the pixels that changed from the base, the areas they form, what lies in each area ("R2 disabled Btn", "R3 mark", "R3 field": the parts those rulings change; "moved": an element whose box moved or changed size by a tenth of a point or more, which is R1's line box or an R5 fix; "changed": an element whose state or text changed; "live value": a value two runs of the same code draw differently; an area whose changed elements differ only in numbers or the run's folder is a live value too), the elements that moved, and the rule that explains them.

### main-main-window-light (manifest)

- light: 15451 pixels changed (0.357 %; 0.13 % by C2's pixel method) in 20 area(s). Against the reference: 1.79 % (1.32 %) before, 1.79 % (1.31 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); changed: 17 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXButton GitHub, alex-dev ·, passkey, GitHub, 262 097, Ex (only at the base); ...); live value: 19 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0.0,0.0,0.1; AXStaticText "Recovery codes are in the at" 0,0.1,0.0,0; AXStaticText "Modified Oct 22, 08:49" 0,0.2,0,0; AXButton "3 earlier versions" 0,0.2,0,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "6 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).
- dark: 15397 pixels changed (0.356 %; 0.128 % by C2's pixel method) in 20 area(s). Against the reference: 1.81 % (1.32 %) before, 1.8 % (1.31 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); changed: 17 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXButton GitHub, alex-dev ·, passkey, GitHub, 262 097, Ex (only at the base); ...); live value: 19 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0.0,0.0,0.1; AXStaticText "Recovery codes are in the at" 0,0.1,0.0,0; AXStaticText "Modified Oct 22, 08:49" 0,0.2,0,0; AXButton "3 earlier versions" 0,0.2,0,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "2 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).

### main-main-window-dark (manifest)

- light: 18437 pixels changed (0.426 %; 0.203 % by C2's pixel method) in 16 area(s). Against the reference: 1.42 % (0.92 %) before, 1.4 % (0.91 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); changed: 13 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXButton GitHub, alex-dev ·, passkey, GitHub, 262 097, Ex (only at the base); ...); live value: 15 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0.0,0.0,0.1; AXStaticText "Recovery codes are in the at" 0,0.1,0.0,0; AXStaticText "Modified Oct 22, 08:49" 0,0.2,0,0; AXButton "3 earlier versions" 0,0.2,0,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "23 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).
- dark: 16069 pixels changed (0.371 %; 0.145 % by C2's pixel method) in 18 area(s). Against the reference: 1.4 % (0.91 %) before, 1.38 % (0.9 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); changed: 15 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXButton GitHub, alex-dev ·, passkey, GitHub, 496 072, Ex (only after); ...); live value: 17 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0.0,0.0,0.1; AXStaticText "Recovery codes are in the at" 0,0.1,0.0,0; AXStaticText "Modified Oct 22, 08:49" 0,0.2,0,0; AXButton "3 earlier versions" 0,0.2,0,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "19 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).

### states-needs-attention (manifest)

- light: 30611 pixels changed (0.707 %; 0.235 % by C2's pixel method) in 20 area(s). Against the reference: 2.11 % (1.89 %) before, 2.1 % (1.88 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); moved: 16 area(s) (AXButton Change password d[0, -0.5, 0, 0]; AXButton Open report d[0, -0.5, 0.0, 0]; AXGroup AXGroup d[0, 0, 0, -0.5]; ...); changed: 2 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXStaticText 11 s (only after); ...); live value: 3 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,-0.5; AXStaticText "Reused password. Very easy t" 0,-0.0,0,-0.5; AXButton "Change password" 0,-0.5,0,0; AXButton "Open report" 0,-0.5,0.0,0; AXGroup "AXGroup" 0,-0.6,0,0.0; AXStaticText "Username" 0,-0.6,0.0,0; AXStaticText "alex.morgan@posteo.de" 0,-0.6,0,0; AXButton "Copy username" 0,-0.5,0,0; ....
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "11 s" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base); AXStaticText "22 s" (only at the base).
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); R1: line boxes at the font's real line; live values (two runs of the same code differ there).
- dark: 30872 pixels changed (0.713 %; 0.098 % by C2's pixel method) in 20 area(s). Against the reference: 1.85 % (1.64 %) before, 1.85 % (1.63 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); moved: 16 area(s) (AXButton Change password d[0, -0.5, 0, 0]; AXButton Open report d[0, -0.5, 0.0, 0]; AXGroup AXGroup d[0, 0, 0, -0.5]; ...); changed: 2 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXStaticText 11 s (only after); ...); live value: 3 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,-0.5; AXStaticText "Reused password. Very easy t" 0,-0.0,0,-0.5; AXButton "Change password" 0,-0.5,0,0; AXButton "Open report" 0,-0.5,0.0,0; AXGroup "AXGroup" 0,-0.6,0,0.0; AXStaticText "Username" 0,-0.6,0.0,0; AXStaticText "alex.morgan@posteo.de" 0,-0.6,0,0; AXButton "Copy username" 0,-0.5,0,0; ....
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "11 s" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base); AXStaticText "22 s" (only at the base).
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); R1: line boxes at the font's real line; live values (two runs of the same code differ there).

### states-server-with-ssh-key (manifest)

- light: 6237 pixels changed (0.144 %; 0.037 % by C2's pixel method) in 7 area(s). Against the reference: 1.56 % (1.1 %) before, 1.53 % (1.1 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Load key); changed: 6 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXButton Hetzner Cloud, alex@morgan-labs.dev, Hetzner, 48 (only after); ...); live value: 5 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.1,0,0.0; AXStaticText "Username" 0,-0.1,0.0,0; AXStaticText "root" 0,-0.1,0,0; AXGroup "AXGroup" 0,-0.1,0,0.0; AXStaticText "Password" 0,-0.1,0.0,0; AXStaticText "glacier pepper canyon ribbon" 0,-0.1,0,0; AXStaticText "Weak · 35 characters · about" 0,-0.1,0.0,0; AXGroup "AXGroup" 0,-0.1,0,0; ....
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "19 s" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "AWS root account, alex@morga" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base); AXStaticText "29 s" (only at the base); ....
  - By rule: R2: the disabled Btn(s) "Load key" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).
- dark: 5880 pixels changed (0.136 %; 0.036 % by C2's pixel method) in 6 area(s). Against the reference: 1.3 % (0.87 %) before, 1.27 % (0.87 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Load key); changed: 5 area(s) (AXButton Hetzner Cloud, alex@morgan-labs.dev, Hetzner, 48 (only after); AXButton Hetzner Cloud, alex@morgan-labs.dev, Hetzner, 52 (only at the base); AXButton AWS root account, alex@morgan-labs.dev, 178 555, (only at the base); ...); live value: 4 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.1,0,0.0; AXStaticText "Username" 0,-0.1,0.0,0; AXStaticText "root" 0,-0.1,0,0; AXGroup "AXGroup" 0,-0.1,0,0.0; AXStaticText "Password" 0,-0.1,0.0,0; AXStaticText "glacier pepper canyon ribbon" 0,-0.1,0,0; AXStaticText "Weak · 35 characters · about" 0,-0.1,0.0,0; AXGroup "AXGroup" 0,-0.1,0,0; ....
  - Changed elements: AXStaticText "19 s" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "AWS root account, alex@morga" (only after); AXStaticText "29 s" (only at the base); AXButton "Hetzner Cloud, alex@morgan-l" (only at the base); AXButton "AWS root account, alex@morga" (only at the base).
  - By rule: R2: the disabled Btn(s) "Load key" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).

### states-favorites-tags-open (manifest)

- light: 13265 pixels changed (0.306 %; 0.138 % by C2's pixel method) in 11 area(s). Against the reference: 1.54 % (1.18 %) before, 1.55 % (1.17 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); changed: 8 area(s) (AXButton Proton Mail, alex.morgan@proton.me, Proton Mail, (only after); AXButton Proton Mail, alex.morgan@proton.me, Proton Mail, (only at the base); AXButton GitHub, alex-dev ·, passkey, GitHub, 305 764, Ex (only after); ...); live value: 10 area(s) (two runs of the same code differ here).
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "5 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); AXStaticText "000 566" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).
- dark: 13452 pixels changed (0.311 %; 0.141 % by C2's pixel method) in 10 area(s). Against the reference: 1.09 % (0.74 %) before, 1.09 % (0.73 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); changed: 7 area(s) (AXButton Proton Mail, alex.morgan@proton.me, Proton Mail, (only after); AXButton Proton Mail, alex.morgan@proton.me, Proton Mail, (only at the base); AXButton GitHub, alex-dev ·, passkey, GitHub, 305 764, Ex (only after); ...); live value: 9 area(s) (two runs of the same code differ here).
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "5 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); AXStaticText "000 566" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).

### states-search-tips (manifest)

- light: 15976 pixels changed (0.369 %; 0.165 % by C2's pixel method) in 16 area(s). Against the reference: 1.85 % (1.28 %) before, 1.86 % (1.27 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); changed: 14 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXButton Google, alex.morgan@gmail.com, Google, 579 509,  (only after); ...); live value: 15 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0.0,0.0,0.1; AXStaticText "Recovery codes are in the at" 0,0.1,0.0,0; AXStaticText "Modified Oct 22, 08:49" 0,0.2,0,0; AXButton "3 earlier versions" 0,0.2,0,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "29 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).
- dark: 16459 pixels changed (0.38 %; 0.172 % by C2's pixel method) in 15 area(s). Against the reference: 1.54 % (0.98 %) before, 1.53 % (0.97 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); changed: 13 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXButton Google, alex.morgan@gmail.com, Google, 579 509,  (only after); ...); live value: 14 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0.0,0.0,0.1; AXStaticText "Recovery codes are in the at" 0,0.1,0.0,0; AXStaticText "Modified Oct 22, 08:49" 0,0.2,0,0; AXButton "3 earlier versions" 0,0.2,0,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "26 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).

### states-vault-switcher (manifest)

- light: 15489 pixels changed (0.358 %; 0.149 % by C2's pixel method) in 19 area(s). Against the reference: 1.8 % (1.32 %) before, 1.8 % (1.31 %) after.
  - Areas: live value: 18 area(s) (two runs of the same code differ here); unexplained: 1 area(s).
  - By rule: live values (two runs of the same code differ there).
  - The area at 1176,264 (112 x 40 pt) is the detail's Type login behind the menu: a later control (Later.autoType, disabled), which R2 now draws at 0.55, as dims.py reads it in the frames whose tree holds it (0.549 to 0.55). The menu's tree holds no node of the window behind it.
- dark: 15268 pixels changed (0.353 %; 0.141 % by C2's pixel method) in 16 area(s). Against the reference: 1.42 % (0.93 %) before, 1.43 % (0.92 %) after.
  - Areas: live value: 15 area(s) (two runs of the same code differ here); unexplained: 1 area(s).
  - By rule: live values (two runs of the same code differ there).
  - The area at 1176,264 (112 x 40 pt) is the detail's Type login behind the menu: a later control (Later.autoType, disabled), which R2 now draws at 0.55, as dims.py reads it in the frames whose tree holds it (0.549 to 0.55). The menu's tree holds no node of the window behind it.

### states-copied (manifest)

- light: 15400 pixels changed (0.356 %; 0.146 % by C2's pixel method) in 18 area(s). Against the reference: 2.02 % (1.49 %) before, 1.99 % (1.48 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); changed: 15 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXButton GitHub, alex-dev ·, passkey, GitHub, 499 524, Ex (only after); ...); live value: 17 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0.0,0.0,0.1; AXStaticText "Recovery codes are in the at" 0,0.1,0.0,0; AXStaticText "Modified Oct 22, 08:49" 0,0.2,0,0; AXButton "3 earlier versions" 0,0.2,0,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "17 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).
- dark: 15800 pixels changed (0.365 %; 0.154 % by C2's pixel method) in 16 area(s). Against the reference: 1.6 % (1.08 %) before, 1.59 % (1.07 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); changed: 13 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXButton GitHub, alex-dev ·, passkey, GitHub, 499 524, Ex (only after); ...); live value: 15 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0.0,0.0,0.1; AXStaticText "Recovery codes are in the at" 0,0.1,0.0,0; AXStaticText "Modified Oct 22, 08:49" 0,0.2,0,0; AXButton "3 earlier versions" 0,0.2,0,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "15 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).

### states-unsaved-changes (manifest)

- light: 15175 pixels changed (0.35 %; 0.146 % by C2's pixel method) in 18 area(s). Against the reference: 1.85 % (1.36 %) before, 1.84 % (1.35 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); changed: 15 area(s) (AXButton GitHub, alex-dev ·, passkey, GitHub, 620 994, Ex (only after); AXButton GitHub, alex-dev ·, passkey, GitHub, 716 594, Ex (only at the base); AXButton Google, alex.morgan@gmail.com, Google, 579 509,  (only after); ...); live value: 17 area(s) (two runs of the same code differ here).
  - Changed elements: AXStaticText "11 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); AXButton "Instagram, alex.morgan.photo" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).
- dark: 15864 pixels changed (0.366 %; 0.155 % by C2's pixel method) in 15 area(s). Against the reference: 1.37 % (0.89 %) before, 1.37 % (0.89 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); changed: 12 area(s) (AXButton GitHub, alex-dev ·, passkey, GitHub, 620 994, Ex (only after); AXButton GitHub, alex-dev ·, passkey, GitHub, 716 594, Ex (only at the base); AXButton Google, alex.morgan@gmail.com, Google, 579 509,  (only after); ...); live value: 14 area(s) (two runs of the same code differ here).
  - Changed elements: AXStaticText "8 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); AXButton "Instagram, alex.morgan.photo" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).

### states-delete-as-a-sheet (manifest)

- light: 30589 pixels changed (0.707 %; 0.104 % by C2's pixel method) in 19 area(s). Against the reference: 1.6 % (1.24 %) before, 1.58 % (1.22 %) after.
  - Areas: R3 mark: 1 area(s) (Do not ask again (its row's mark)); live value: 1 area(s) (two runs of the same code differ here); unexplained: 17 area(s).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; live values (two runs of the same code differ there).
  - The window behind the sheet: Type login at 1176,264 at 0.55 (R2, as in states-vault-switcher), and the detail's fields and their boxes 0.6 pt higher (R1: the same detail's tree in states-needs-attention moves Username, Password and their rows by -0.6 pt). The sheet's tree holds no node of the window behind it.
- dark: 30628 pixels changed (0.707 %; 0.079 % by C2's pixel method) in 19 area(s). Against the reference: 1.31 % (1.02 %) before, 1.32 % (1.03 %) after.
  - Areas: R3 mark: 1 area(s) (Do not ask again (its row's mark)); live value: 1 area(s) (two runs of the same code differ here); unexplained: 17 area(s).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; live values (two runs of the same code differ there).
  - The window behind the sheet: Type login at 1176,264 at 0.55 (R2, as in states-vault-switcher), and the detail's fields and their boxes 0.6 pt higher (R1: the same detail's tree in states-needs-attention moves Username, Password and their rows by -0.6 pt). The sheet's tree holds no node of the window behind it.

### states-new-empty-vault (manifest)

- light: 34663 pixels changed (0.801 %; 0.44 % by C2's pixel method) in 12 area(s). Against the reference: 0.37 % (0.32 %) before, 0.81 % (0.77 %) after.
  - Areas: R2 disabled Btn: 4 area(s) (Import, CSV and other managers; New Entry); moved: 10 area(s) (AXButton New entry, A login, card or note d[0, 0.5, 0.0, -0.5]; AXStaticText The vault is saved and encrypted. Add your first d[0.0, 0.3, 0.0, 0]; AXButton Import, CSV and other managers d[0.0, 0.5, 0, -0.5]; ...); changed: 1 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXStaticText "Family is ready" 0.0,0.2,0,0; AXStaticText "The vault is saved and encry" 0.0,0.3,0.0,0; AXButton "New entry, A login, card or " 0,0.5,0.0,-0.5; AXButton "Import, CSV and other manage" 0.0,0.5,0,-0.5; AXButton "New group, Sort entries like" 0.0,0.5,0.0,-0.5.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base).
  - By rule: R2: the disabled Btn(s) "New Entry" drawn at 0.55 (LD-943 amended); R1: line boxes at the font's real line; live values (two runs of the same code differ there).
- dark: 35540 pixels changed (0.821 %; 0.388 % by C2's pixel method) in 12 area(s). Against the reference: 0.27 % (0.23 %) before, 0.67 % (0.63 %) after.
  - Areas: R2 disabled Btn: 4 area(s) (Import, CSV and other managers; New Entry); moved: 10 area(s) (AXButton New entry, A login, card or note d[0, 0.5, 0.0, -0.5]; AXStaticText The vault is saved and encrypted. Add your first d[0.0, 0.3, 0.0, 0]; AXButton Import, CSV and other managers d[0.0, 0.5, 0, -0.5]; ...); changed: 1 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXStaticText "Family is ready" 0.0,0.2,0,0; AXStaticText "The vault is saved and encry" 0.0,0.3,0.0,0; AXButton "New entry, A login, card or " 0,0.5,0.0,-0.5; AXButton "Import, CSV and other manage" 0.0,0.5,0,-0.5; AXButton "New group, Sort entries like" 0.0,0.5,0.0,-0.5.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base).
  - By rule: R2: the disabled Btn(s) "New Entry" drawn at 0.55 (LD-943 amended); R1: line boxes at the font's real line; live values (two runs of the same code differ there).

### lock-locked-password-key-file-security-key (manifest)

- light: 40297 pixels changed (0.931 %; 0.333 % by C2's pixel method) in 15 area(s). Against the reference: 0.79 % (0.44 %) before, 0.73 % (0.39 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Use Touch ID); R3 mark: 1 area(s) (Use a security key); R3 field: 1 area(s) (Password); moved: 10 area(s) (AXHeading Unlock Personal d[0.0, 0.3, 0.0, 0]; AXButton Show password d[0, 0.5, 0, 0]; AXStaticText Password d[0, 0.3, 0, 0]; ...); changed: 3 area(s) (AXStaticText Locked at 00:22 (only at the base); AXStaticText Locked at 01:06 (only after); AXStaticText /private/tmp/larsal-gc-2b79bc4-5vlV/s/target/opt (only after); ...); live value: 3 area(s) (two runs of the same code differ here); unexplained: 4 area(s).
  - Moved or resized (x, y, w, h in pt, after minus base): AXHeading "Unlock Personal" 0.0,0.3,0.0,0; AXStaticText "Password" 0,0.3,0,0; AXTextField "Password" 0,0.5,0,0; AXButton "Show password" 0,0.5,0,0; AXStaticText "Wrong password, key file or " 0,0.2,0.0,-0.5; AXStaticText "Key file" 0,-0.3,0,0; AXStaticText "Security key" 0,-0.3,0,0; AXImage "Yubico" 0,-0.5,0,0; ....
  - Changed elements: AXStaticText "/private/tmp/larsal-gc-2b79b" (only after); AXStaticText "key-hex64.larsalkey · /tmp/l" (only after); AXButton "Key file" (only after); AXStaticText "Locked at 01:06" (only after); AXStaticText "/private/tmp/larsal-gc-90d70" (only at the base); AXStaticText "key-hex64.larsalkey · /tmp/l" (only at the base); ....
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; R1: line boxes at the font's real line; live values (two runs of the same code differ there).
  - The lock mark (no node in the tree) and the key file box's edge (464,512) move with the centred column: Unlock Personal +0.3 pt, the Password field +0.5, the error text 0.5 pt shorter, Unlock -0.5 (R1). The vault path and the key file's path are live values (the run's folder).
- dark: 40522 pixels changed (0.936 %; 0.249 % by C2's pixel method) in 15 area(s). Against the reference: 0.64 % (0.3 %) before, 0.64 % (0.31 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Use Touch ID); R3 mark: 1 area(s) (Use a security key); R3 field: 1 area(s) (Password); moved: 10 area(s) (AXHeading Unlock Personal d[0.0, 0.3, 0.0, 0]; AXButton Show password d[0, 0.5, 0, 0]; AXStaticText Password d[0, 0.3, 0, 0]; ...); changed: 3 area(s) (AXStaticText Locked at 00:22 (only at the base); AXStaticText Locked at 01:06 (only after); AXStaticText /private/tmp/larsal-gc-2b79bc4-5vlV/s/target/opt (only after); ...); live value: 3 area(s) (two runs of the same code differ here); unexplained: 4 area(s).
  - Moved or resized (x, y, w, h in pt, after minus base): AXHeading "Unlock Personal" 0.0,0.3,0.0,0; AXStaticText "Password" 0,0.3,0,0; AXTextField "Password" 0,0.5,0,0; AXButton "Show password" 0,0.5,0,0; AXStaticText "Wrong password, key file or " 0,0.2,0.0,-0.5; AXStaticText "Key file" 0,-0.3,0,0; AXStaticText "Security key" 0,-0.3,0,0; AXImage "Yubico" 0,-0.5,0,0; ....
  - Changed elements: AXStaticText "/private/tmp/larsal-gc-2b79b" (only after); AXStaticText "key-hex64.larsalkey · /tmp/l" (only after); AXButton "Key file" (only after); AXStaticText "Locked at 01:06" (only after); AXStaticText "/private/tmp/larsal-gc-90d70" (only at the base); AXStaticText "key-hex64.larsalkey · /tmp/l" (only at the base); ....
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; R1: line boxes at the font's real line; live values (two runs of the same code differ there).
  - The lock mark (no node in the tree) and the key file box's edge (464,512) move with the centred column: Unlock Personal +0.3 pt, the Password field +0.5, the error text 0.5 pt shorter, Unlock -0.5 (R1). The vault path and the key file's path are live values (the run's folder).

### lock-welcome (manifest)

- light: 68615 pixels changed (3.694 %; 1.332 % by C2's pixel method) in 24 area(s). Against the reference: 1.33 % (0.67 %) before, 1.52 % (0.77 %) after.
  - Areas: R2 disabled Btn: 2 area(s) (Import…, From CSV or another password manager); moved: 10 area(s) (AXHeading Larsal d[0, -1, 0, 0]; AXStaticText Your passwords, in a file you own. d[0, -1, 0, 0]; AXStaticText Version 0.1.0 · source available d[0, 1.0, 0, 0]; ...); changed: 9 area(s) (AXButton Personal, /tmp/larsal-gc-2b79bc4-5vlV/s/target/o (only after); AXButton Personal, /tmp/larsal-gc-90d70f9-qcBb/s/target/o (only at the base); AXButton Work, /tmp/larsal-gc-2b79bc4-5vlV/s/target/optio (only after); ...); live value: 3 area(s) (two runs of the same code differ here); unexplained: 5 area(s).
  - Moved or resized (x, y, w, h in pt, after minus base): AXHeading "Recent vaults" 0,-1.0,0.0,0; AXHeading "Larsal" 0,-1,0,0; AXStaticText "Your passwords, in a file yo" 0,-1,0,0; AXButton "New vault, An encrypted file" 0,-1,0,1; AXButton "Open vault…, A vault file on" 0,0,0,1; AXButton "Import…, From CSV or another" 0,1,0,1.5; AXStaticText "Version 0.1.0 · source avail" 0,1.0,0,0; AXStaticText "Drag a vault file here to op" 0,1.0,0.0,0.
  - Changed elements: AXButton "Personal, /tmp/larsal-gc-2b7" (only after); AXButton "Work, /tmp/larsal-gc-2b79bc4" (only after); AXButton "Family, /tmp/larsal-gc-2b79b" (only after); AXButton "Personal, /tmp/larsal-gc-90d" (only at the base); AXButton "Work, /tmp/larsal-gc-90d70f9" (only at the base); AXButton "Family, /tmp/larsal-gc-90d70" (only at the base).
  - By rule: R1: line boxes at the font's real line; live values (two runs of the same code differ there).
  - The mark (no node in the tree) moves with its column: Larsal and its line -1 pt, New vault -1 pt and 1 pt taller, Import… +1 pt and 1.5 pt taller, Version +1 (R1 on the actions' 12-point lines); the recent vaults panel's top and bottom (296,0 and 296,512) move with Recent vaults (-1 pt) and the drop line (+1). The recent vaults' paths are live values (the run's folder).
- dark: 69545 pixels changed (3.744 %; 1.036 % by C2's pixel method) in 24 area(s). Against the reference: 1.18 % (0.53 %) before, 1.26 % (0.53 %) after.
  - Areas: R2 disabled Btn: 2 area(s) (Import…, From CSV or another password manager); moved: 10 area(s) (AXHeading Larsal d[0, -1, 0, 0]; AXStaticText Your passwords, in a file you own. d[0, -1, 0, 0]; AXStaticText Version 0.1.0 · source available d[0, 1.0, 0, 0]; ...); changed: 9 area(s) (AXButton Personal, /tmp/larsal-gc-2b79bc4-5vlV/s/target/o (only after); AXButton Personal, /tmp/larsal-gc-90d70f9-qcBb/s/target/o (only at the base); AXButton Work, /tmp/larsal-gc-2b79bc4-5vlV/s/target/optio (only after); ...); live value: 3 area(s) (two runs of the same code differ here); unexplained: 5 area(s).
  - Moved or resized (x, y, w, h in pt, after minus base): AXHeading "Recent vaults" 0,-1.0,0.0,0; AXHeading "Larsal" 0,-1,0,0; AXStaticText "Your passwords, in a file yo" 0,-1,0,0; AXButton "New vault, An encrypted file" 0,-1,0,1; AXButton "Open vault…, A vault file on" 0,0,0,1; AXButton "Import…, From CSV or another" 0,1,0,1.5; AXStaticText "Version 0.1.0 · source avail" 0,1.0,0,0; AXStaticText "Drag a vault file here to op" 0,1.0,0.0,0.
  - Changed elements: AXButton "Personal, /tmp/larsal-gc-2b7" (only after); AXButton "Work, /tmp/larsal-gc-2b79bc4" (only after); AXButton "Family, /tmp/larsal-gc-2b79b" (only after); AXButton "Personal, /tmp/larsal-gc-90d" (only at the base); AXButton "Work, /tmp/larsal-gc-90d70f9" (only at the base); AXButton "Family, /tmp/larsal-gc-90d70" (only at the base).
  - By rule: R1: line boxes at the font's real line; live values (two runs of the same code differ there).
  - The mark (no node in the tree) moves with its column: Larsal and its line -1 pt, New vault -1 pt and 1 pt taller, Import… +1 pt and 1.5 pt taller, Version +1 (R1 on the actions' 12-point lines); the recent vaults panel's top and bottom (296,0 and 296,512) move with Recent vaults (-1 pt) and the drop line (+1). The recent vaults' paths are live values (the run's folder).

### editor-editor-entry (manifest)

- light: 11916 pixels changed (0.275 %; 0.112 % by C2's pixel method) in 9 area(s). Against the reference: 1.77 % (1.6 %) before, 1.71 % (1.54 %) after.
  - Areas: R2 disabled Btn: 2 area(s) (In 3 months); R3 field: 4 area(s) (Title; Username; Website; ...); moved: 4 area(s) (AXTextField Title d[2, 0, -2, 0]; AXTextField Username d[2, 0, -2, 0]; AXTextField Website d[2, 0, -2, 0]; ...); changed: 3 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXStaticText 024 891 (only at the base); ...); live value: 3 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Title" 2,0,-2,0; AXTextField "Username" 2,0,-2,0; AXTextField "Website" 2,0,-2,0; AXTextField "Add a tag" 2.0,0,-2.0,0; AXTextField "Expiry date" 2,0,-2,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "287 186" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base); AXStaticText "024 891" (only at the base).
  - By rule: R2: the disabled Btn(s) "In 3 months" already at 0.55 at the base (the app's own dim, taken out), look unchanged; R3: PlainField text start, 2 pt further right ("Title", "Username", "Website", "Add a tag", "Expiry date"); R1: line boxes at the font's real line; live values (two runs of the same code differ there).
- dark: 12546 pixels changed (0.29 %; 0.116 % by C2's pixel method) in 9 area(s). Against the reference: 1.55 % (1.38 %) before, 1.49 % (1.32 %) after.
  - Areas: R2 disabled Btn: 2 area(s) (In 3 months); R3 field: 4 area(s) (Title; Username; Website; ...); moved: 4 area(s) (AXTextField Title d[2, 0, -2, 0]; AXTextField Username d[2, 0, -2, 0]; AXTextField Website d[2, 0, -2, 0]; ...); changed: 3 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXStaticText 024 891 (only at the base); ...); live value: 3 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Title" 2,0,-2,0; AXTextField "Username" 2,0,-2,0; AXTextField "Website" 2,0,-2,0; AXTextField "Add a tag" 2.0,0,-2.0,0; AXTextField "Expiry date" 2,0,-2,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "287 186" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base); AXStaticText "024 891" (only at the base).
  - By rule: R2: the disabled Btn(s) "In 3 months" already at 0.55 at the base (the app's own dim, taken out), look unchanged; R3: PlainField text start, 2 pt further right ("Title", "Username", "Website", "Add a tag", "Expiry date"); R1: line boxes at the font's real line; live values (two runs of the same code differ there).

### editor-editor-icon (manifest)

- light: 1850 pixels changed (0.043 %; 0.011 % by C2's pixel method) in 4 area(s). Against the reference: 0.69 % (0.65 %) before, 0.68 % (0.64 %) after.
  - Areas: R3 mark: 3 area(s) (Website logo (its row's mark); Symbol and colour (its row's mark); The group's icon (its row's mark)); changed: 1 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXStaticText "Follows the Work group." 0,-0.1,0.0,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; live values (two runs of the same code differ there).
- dark: 1818 pixels changed (0.042 %; 0.011 % by C2's pixel method) in 4 area(s). Against the reference: 0.69 % (0.65 %) before, 0.68 % (0.64 %) after.
  - Areas: R3 mark: 3 area(s) (Website logo (its row's mark); Symbol and colour (its row's mark); The group's icon (its row's mark)); changed: 1 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXStaticText "Follows the Work group." 0,-0.1,0.0,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; live values (two runs of the same code differ there).

### editor-editor-auto-type (manifest)

- light: 14877 pixels changed (0.344 %; 0.134 % by C2's pixel method) in 5 area(s). Against the reference: 1.09 % (1.01 %) before, 0.98 % (0.9 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Add window); R3 mark: 2 area(s) (Use the group's sequence (its row's mark); Custom sequence (its row's mark)); R3 field: 1 area(s) (Custom sequence); moved: 1 area(s) (AXTextField Custom sequence d[2, 0, -2, 0]); changed: 1 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0.1,0,0.0; AXStaticText "Let Auto-Type use this entry" 0,0.1,0.0,0; AXStaticText "Types the sign-in into the w" 0,0.1,0,0; AXHeading "Sequence" 0,0.1,0,0; AXStaticText "Use the group's sequence" 0,0.1,0.0,0; AXTextField "Custom sequence" 2,0,-2,0; AXHeading "Windows" 0,-0.1,0.0,0; AXStaticText "Auto-Type also offers this e" 0,-0.1,0,0.0; ....
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base).
  - By rule: R2: the disabled Btn(s) "Add window" drawn at 0.55 (LD-943 amended); R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; R3: PlainField text start, 2 pt further right ("Custom sequence"); R1: line boxes at the font's real line; live values (two runs of the same code differ there).
- dark: 15725 pixels changed (0.363 %; 0.139 % by C2's pixel method) in 5 area(s). Against the reference: 0.95 % (0.87 %) before, 0.85 % (0.77 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Add window); R3 mark: 2 area(s) (Use the group's sequence (its row's mark); Custom sequence (its row's mark)); R3 field: 1 area(s) (Custom sequence); moved: 1 area(s) (AXTextField Custom sequence d[2, 0, -2, 0]); changed: 1 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0.1,0,0.0; AXStaticText "Let Auto-Type use this entry" 0,0.1,0.0,0; AXStaticText "Types the sign-in into the w" 0,0.1,0,0; AXHeading "Sequence" 0,0.1,0,0; AXStaticText "Use the group's sequence" 0,0.1,0.0,0; AXTextField "Custom sequence" 2,0,-2,0; AXHeading "Windows" 0,-0.1,0.0,0; AXStaticText "Auto-Type also offers this e" 0,-0.1,0,0.0; ....
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base).
  - By rule: R2: the disabled Btn(s) "Add window" drawn at 0.55 (LD-943 amended); R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; R3: PlainField text start, 2 pt further right ("Custom sequence"); R1: line boxes at the font's real line; live values (two runs of the same code differ there).

### editor-editor-browser (manifest)

- light: 4118 pixels changed (0.095 %; 0.036 % by C2's pixel method) in 3 area(s). Against the reference: 0.6 % (0.53 %) before, 0.58 % (0.51 %) after.
  - Areas: R3 field: 2 area(s) (Also allowed on; Never on); moved: 2 area(s) (AXTextField Also allowed on d[2.0, 0, -2.0, 0]; AXTextField Never on d[2, 0, -2, 0]); changed: 1 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Also allowed on" 2.0,0,-2.0,0; AXTextField "Never on" 2,0,-2,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base).
  - By rule: R3: PlainField text start, 2 pt further right ("Also allowed on", "Never on"); R1: line boxes at the font's real line; live values (two runs of the same code differ there).
- dark: 4358 pixels changed (0.101 %; 0.039 % by C2's pixel method) in 3 area(s). Against the reference: 0.47 % (0.39 %) before, 0.45 % (0.38 %) after.
  - Areas: R3 field: 2 area(s) (Also allowed on; Never on); moved: 2 area(s) (AXTextField Also allowed on d[2.0, 0, -2.0, 0]; AXTextField Never on d[2, 0, -2, 0]); changed: 1 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Also allowed on" 2.0,0,-2.0,0; AXTextField "Never on" 2,0,-2,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base).
  - By rule: R3: PlainField text start, 2 pt further right ("Also allowed on", "Never on"); R1: line boxes at the font's real line; live values (two runs of the same code differ there).

### editor-editor-ssh-agent (manifest)

- light: 33373 pixels changed (0.771 %; 0.255 % by C2's pixel method) in 9 area(s). Against the reference: 1.1 % (0.84 %) before, 0.88 % (0.62 %) after.
  - Areas: R2 disabled Btn: 2 area(s) (From a file on this Mac; Copy public key); R3 mark: 3 area(s) (Add on unlock; From an attachment (its row's mark); Remove on lock); moved: 5 area(s) (AXCheckBox Add on unlock d[0, 1, 0, 0]; AXGroup AXGroup d[0, 1, 0, 0]; AXHeading Agent d[0, 1.0, 0, 0]; ...); changed: 1 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here); unexplained: 1 area(s).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.1,0.0,0; AXStaticText "Type" 0,-0.1,0.0,0; AXStaticText "ED25519" 0,-0.1,0.0,0; AXGroup "AXGroup" 0,-0.1,0.0,0.0; AXStaticText "Fingerprint" 0,-0.1,0.0,0; AXStaticText "SHA256:HcIVc9zwwjD8lnpxADs5m" 0,-0.1,0.0,0; AXGroup "AXGroup" 0,-0.1,0.0,0; AXStaticText "Comment" 0,-0.1,0.0,0; ....
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base).
  - By rule: R2: the disabled Btn(s) "Copy public key" drawn at 0.55 (LD-943 amended); R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; R1: line boxes at the font's real line; live values (two runs of the same code differ there).
  - The public key card's bottom edge (496,664) moves with the card, 1 pt taller (its group h +1, Copy public key y +1: R1), and the sections below sit 1 pt lower (Agent, Add on unlock +1).
- dark: 36351 pixels changed (0.84 %; 0.105 % by C2's pixel method) in 15 area(s). Against the reference: 0.97 % (0.72 %) before, 0.9 % (0.64 %) after.
  - Areas: R2 disabled Btn: 2 area(s) (From a file on this Mac; Copy public key); R3 mark: 3 area(s) (Add on unlock; From an attachment (its row's mark); Remove on lock); moved: 11 area(s) (AXCheckBox Add on unlock d[0, 1, 0, 0]; AXGroup AXGroup d[0, 1, 0, 0]; AXHeading Agent d[0, 1.0, 0, 0]; ...); changed: 1 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here); unexplained: 1 area(s).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.1,0.0,0; AXStaticText "Type" 0,-0.1,0.0,0; AXStaticText "ED25519" 0,-0.1,0.0,0; AXGroup "AXGroup" 0,-0.1,0.0,0.0; AXStaticText "Fingerprint" 0,-0.1,0.0,0; AXStaticText "SHA256:HcIVc9zwwjD8lnpxADs5m" 0,-0.1,0.0,0; AXGroup "AXGroup" 0,-0.1,0.0,0; AXStaticText "Comment" 0,-0.1,0.0,0; ....
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base).
  - By rule: R2: the disabled Btn(s) "Copy public key" drawn at 0.55 (LD-943 amended); R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; R1: line boxes at the font's real line; live values (two runs of the same code differ there).
  - The public key card's bottom edge (496,664) moves with the card, 1 pt taller (its group h +1, Copy public key y +1: R1), and the sections below sit 1 pt lower (Agent, Add on unlock +1).

### editor-editor-history (manifest)

- light: 3660 pixels changed (0.085 %; 0.02 % by C2's pixel method) in 2 area(s). Against the reference: 0.91 % (0.79 %) before, 0.9 % (0.78 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Delete version; Restore; Show); changed: 1 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here).
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base).
  - By rule: R2: the disabled Btn(s) "Show", "Restore" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).
- dark: 3810 pixels changed (0.088 %; 0.023 % by C2's pixel method) in 2 area(s). Against the reference: 0.78 % (0.66 %) before, 0.77 % (0.65 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Delete version; Restore; Show); changed: 1 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here).
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base).
  - By rule: R2: the disabled Btn(s) "Show", "Restore" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).

### editor-new-entry (manifest)

- light: 13015 pixels changed (0.301 %; 0.116 % by C2's pixel method) in 7 area(s). Against the reference: 0.51 % (0.43 %) before, 0.45 % (0.37 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (In 3 months); R3 field: 5 area(s) (Title; Username; Website; ...); moved: 5 area(s) (AXTextField Title d[2, 0, -2, 0]; AXTextField Username d[2, 0, -2, 0]; AXTextField Website d[2, 0, -2, 0]; ...); changed: 1 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Title" 2,0,-2,0; AXTextField "Username" 2,0,-2,0; AXTextField "Website" 2,0,-2,0; AXTextField "Add a tag" 2,0,-2,0; AXTextField "Expiry date" 2,0,-2,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base).
  - By rule: R2: the disabled Btn(s) "In 3 months" already at 0.55 at the base (the app's own dim, taken out), look unchanged; R3: PlainField text start, 2 pt further right ("Title", "Username", "Website", "Add a tag", "Expiry date"); R1: line boxes at the font's real line; live values (two runs of the same code differ there).
- dark: 14088 pixels changed (0.325 %; 0.123 % by C2's pixel method) in 8 area(s). Against the reference: 0.73 % (0.65 %) before, 0.67 % (0.6 %) after.
  - Areas: R2 disabled Btn: 2 area(s) (In 3 months); R3 field: 5 area(s) (Title; Username; Website; ...); moved: 5 area(s) (AXTextField Title d[2, 0, -2, 0]; AXTextField Username d[2, 0, -2, 0]; AXTextField Website d[2, 0, -2, 0]; ...); changed: 1 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Title" 2,0,-2,0; AXTextField "Username" 2,0,-2,0; AXTextField "Website" 2,0,-2,0; AXTextField "Add a tag" 2,0,-2,0; AXTextField "Expiry date" 2,0,-2,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "Saved at 00:16 · encrypted" (only at the base).
  - By rule: R2: the disabled Btn(s) "In 3 months" already at 0.55 at the base (the app's own dim, taken out), look unchanged; R3: PlainField text start, 2 pt further right ("Title", "Username", "Website", "Add a tag", "Expiry date"); R1: line boxes at the font's real line; live values (two runs of the same code differ there).

### generator-generator-in-the-window (manifest)

- light: 25973 pixels changed (0.6 %; 0.293 % by C2's pixel method) in 22 area(s). Against the reference: 1.6 % (1.05 %) before, 1.58 % (1.04 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); R3 mark: 1 area(s) (Leave out look-alikes l I 1 O 0 (its row's mark)); R3 field: 1 area(s) (Generated password); changed: 17 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXButton GitHub, alex-dev ·, passkey, GitHub, 024 891, Ex (only at the base); ...); live value: 20 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0.0,0.0,0.1; AXStaticText "Recovery codes are in the at" 0,0.1,0.0,0; AXStaticText "Modified Oct 22, 08:49" 0,0.2,0,0; AXButton "3 earlier versions" 0,0.2,0,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "29 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; live values (two runs of the same code differ there).
- dark: 22541 pixels changed (0.521 %; 0.216 % by C2's pixel method) in 21 area(s). Against the reference: 1.3 % (0.78 %) before, 1.26 % (0.77 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); R3 mark: 1 area(s) (Leave out look-alikes l I 1 O 0 (its row's mark)); R3 field: 1 area(s) (Generated password); changed: 16 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXButton GitHub, alex-dev ·, passkey, GitHub, 797 722, Ex (only at the base); ...); live value: 19 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0.0,0.0,0.1; AXStaticText "Recovery codes are in the at" 0,0.1,0.0,0; AXStaticText "Modified Oct 22, 08:49" 0,0.2,0,0; AXButton "3 earlier versions" 0,0.2,0,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "22 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; live values (two runs of the same code differ there).

### generator-password (manifest)

- light: 7029 pixels changed (1.279 %; 0.572 % by C2's pixel method) in 4 area(s). Against the reference: 1.07 % (0.56 %) before, 1.06 % (0.54 %) after.
  - Areas: R3 mark: 1 area(s) (Leave out look-alikes l I 1 O 0 (its row's mark)); R3 field: 1 area(s) (Generated password); changed: 1 area(s) (AXStaticText 118 bits (only at the base); AXStaticText 131 bits (only after)); live value: 3 area(s) (two runs of the same code differ here).
  - Changed elements: AXStaticText "131 bits" (only after); AXStaticText "118 bits" (only at the base).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; live values (two runs of the same code differ there).
- dark: 7287 pixels changed (1.326 %; 0.541 % by C2's pixel method) in 4 area(s). Against the reference: 0.96 % (0.47 %) before, 0.96 % (0.45 %) after.
  - Areas: R3 mark: 1 area(s) (Leave out look-alikes l I 1 O 0 (its row's mark)); R3 field: 1 area(s) (Generated password); changed: 1 area(s) (AXStaticText 118 bits (only at the base); AXStaticText 131 bits (only after)); live value: 3 area(s) (two runs of the same code differ here).
  - Changed elements: AXStaticText "131 bits" (only after); AXStaticText "118 bits" (only at the base).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; live values (two runs of the same code differ there).

### generator-passphrase (manifest)

- light: 8913 pixels changed (1.499 %; 0.602 % by C2's pixel method) in 4 area(s). Against the reference: 1.51 % (0.38 %) before, 1.44 % (0.38 %) after.
  - Areas: R3 field: 4 area(s) (Generated password); live value: 4 area(s) (two runs of the same code differ here).
  - By rule: live values (two runs of the same code differ there).
- dark: 9514 pixels changed (1.6 %; 0.598 % by C2's pixel method) in 2 area(s). Against the reference: 1.38 % (0.25 %) before, 1.29 % (0.25 %) after.
  - Areas: R3 field: 2 area(s) (Generated password); live value: 2 area(s) (two runs of the same code differ here).
  - By rule: live values (two runs of the same code differ there).

### settings-settings-auto-type (manifest)

- light: 7328 pixels changed (0.299 %; 0.018 % by C2's pixel method) in 1 area(s). Against the reference: 0.7 % (0.65 %) before, 0.71 % (0.66 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Change).
  - By rule: R2: the disabled Btn(s) "Change" drawn at 0.55 (LD-943 amended).
- dark: 7328 pixels changed (0.299 %; 0.021 % by C2's pixel method) in 1 area(s). Against the reference: 0.72 % (0.67 %) before, 0.73 % (0.68 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Change).
  - By rule: R2: the disabled Btn(s) "Change" drawn at 0.55 (LD-943 amended).

### vault-new-vault-step-1 (manifest)

- light: 35840 pixels changed (1.728 %; 0.901 % by C2's pixel method) in 6 area(s). Against the reference: 2.13 % (1.83 %) before, 1.49 % (1.19 %) after.
  - Areas: R3 field: 2 area(s) (Name; Description); moved: 5 area(s) (AXStaticText Name d[0, 0.3, 0.0, 0]; AXTextField Name d[2, 0.5, -2, 0]; AXStaticText Description · optional d[0, 0.3, 0, 0]; ...); live value: 1 area(s) (two runs of the same code differ here); unexplained: 1 area(s).
  - Moved or resized (x, y, w, h in pt, after minus base): AXHeading "Name your vault" 0,0.1,0,0; AXStaticText "The name shows in the vault " 0,0.2,0.0,0; AXStaticText "Name" 0,0.3,0.0,0; AXTextField "Name" 2,0.5,-2,0; AXStaticText "Description · optional" 0,0.3,0,0; AXTextField "Description" 0,0.5,0,0; AXStaticText "Save in" 0,0.3,0,0; AXStaticText "Save in, iCloud Drive › Pass" 0,0.3,0.0,0; ....
  - By rule: R3: PlainField text start, 2 pt further right ("Name"); R1: line boxes at the font's real line; live values (two runs of the same code differ there).
  - The Description box's lower edge (32,368) moves with the box, 0.5 pt lower (R1: the labels above +0.3, Name and Description +0.5).
- dark: 33075 pixels changed (1.595 %; 0.855 % by C2's pixel method) in 7 area(s). Against the reference: 1.91 % (1.61 %) before, 1.15 % (0.84 %) after.
  - Areas: R3 field: 2 area(s) (Name; Description); moved: 6 area(s) (AXStaticText Name d[0, 0.3, 0.0, 0]; AXTextField Name d[2, 0.5, -2, 0]; AXStaticText Description · optional d[0, 0.3, 0, 0]; ...); unexplained: 1 area(s).
  - Moved or resized (x, y, w, h in pt, after minus base): AXHeading "Name your vault" 0,0.1,0,0; AXStaticText "The name shows in the vault " 0,0.2,0.0,0; AXStaticText "Name" 0,0.3,0.0,0; AXTextField "Name" 2,0.5,-2,0; AXStaticText "Description · optional" 0,0.3,0,0; AXTextField "Description" 0,0.5,0,0; AXStaticText "Save in" 0,0.3,0,0; AXStaticText "Save in, iCloud Drive › Pass" 0,0.3,0.0,0; ....
  - By rule: R3: PlainField text start, 2 pt further right ("Name"); R1: line boxes at the font's real line.
  - The Description box's lower edge (32,368) moves with the box, 0.5 pt lower (R1: the labels above +0.3, Name and Description +0.5).

### vault-new-vault-step-2 (manifest)

- light: 33563 pixels changed (1.619 %; 0.485 % by C2's pixel method) in 15 area(s). Against the reference: 2.99 % (1.55 %) before, 3.04 % (1.6 %) after.
  - Areas: R2 disabled Btn: 2 area(s) (Cipher; Key derivation); R3 mark: 1 area(s) (Recommended (its row's mark)); moved: 14 area(s) (AXButton Custom d[0, -0.5, 0, 0]; AXButton Recommended d[0, 0, 0, -0.5]; AXStaticText AES-256 with Argon2id. About 1 second to unlock  d[0, 0.2, 0, -0.5]; ...); unexplained: 1 area(s).
  - Moved or resized (x, y, w, h in pt, after minus base): AXStaticText "Choose how long an unlock ta" 0,0.1,0.0,0; AXButton "Recommended" 0,0,0,-0.5; AXStaticText "Recommended" 0,0.2,0,0; AXStaticText "AES-256 with Argon2id. About" 0,0.2,0,-0.5; AXButton "Custom" 0,-0.5,0,0; AXStaticText "Custom" 0,-0.4,0.0,0; AXStaticText "Choose the cipher, memory an" 0,-0.5,0.0,0; AXGroup "AXGroup" 0,-0.5,0,0; ....
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; R1: line boxes at the font's real line.
  - The line under Unlock time (32,552) moves with the custom settings' rows, 0.5 pt higher (R1: Recommended's text 0.5 pt shorter, Custom, Cipher and the rows under it -0.5).
- dark: 36248 pixels changed (1.748 %; 0.185 % by C2's pixel method) in 14 area(s). Against the reference: 7.03 % (1.21 %) before, 6.97 % (1.21 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Cipher; Key derivation); R3 mark: 1 area(s) (Recommended (its row's mark)); moved: 13 area(s) (AXButton Custom d[0, -0.5, 0, 0]; AXButton Recommended d[0, 0, 0, -0.5]; AXStaticText AES-256 with Argon2id. About 1 second to unlock  d[0, 0.2, 0, -0.5]; ...); unexplained: 1 area(s).
  - Moved or resized (x, y, w, h in pt, after minus base): AXStaticText "Choose how long an unlock ta" 0,0.1,0.0,0; AXButton "Recommended" 0,0,0,-0.5; AXStaticText "Recommended" 0,0.2,0,0; AXStaticText "AES-256 with Argon2id. About" 0,0.2,0,-0.5; AXButton "Custom" 0,-0.5,0,0; AXStaticText "Custom" 0,-0.4,0.0,0; AXStaticText "Choose the cipher, memory an" 0,-0.5,0.0,0; AXGroup "AXGroup" 0,-0.5,0,0; ....
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; R1: line boxes at the font's real line.
  - The line under Unlock time (32,552) moves with the custom settings' rows, 0.5 pt higher (R1: Recommended's text 0.5 pt shorter, Custom, Cipher and the rows under it -0.5).

### vault-new-vault-step-3 (manifest)

- light: 6912 pixels changed (0.333 %; 0.11 % by C2's pixel method) in 3 area(s). Against the reference: 2.37 % (1.17 %) before, 2.37 % (1.17 %) after.
  - Areas: R3 mark: 1 area(s) (Touch ID); moved: 3 area(s) (AXButton Choose Key File… d[0, 0.5, 0, 0]; AXButton New Key File… d[0, 0.5, 0, 0]; AXGroup AXGroup d[0, 0.1, 0, 0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXHeading "Password and keys" 0,-0.1,0.0,0; AXStaticText "Password · Good, about 79 bi" 0,0.1,0,0; AXStaticText "Verify password" 0,0.1,0.0,0; AXStaticText "The passwords match" 0,0.1,0,0; AXStaticText "More protection · optional" 0,0.1,0.0,0; AXGroup "AXGroup" 0,0.1,0,0; AXStaticText "Key file" 0,0.1,0,0; AXStaticText "Keep this file exactly as it" 0,0.1,0,0; ....
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; R1: line boxes at the font's real line.
- dark: 6930 pixels changed (0.334 %; 0.107 % by C2's pixel method) in 3 area(s). Against the reference: 3.23 % (2.02 %) before, 3.23 % (2.02 %) after.
  - Areas: R3 mark: 1 area(s) (Touch ID); moved: 3 area(s) (AXButton Choose Key File… d[0, 0.5, 0, 0]; AXButton New Key File… d[0, 0.5, 0, 0]; AXGroup AXGroup d[0, 0.1, 0, 0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXHeading "Password and keys" 0,-0.1,0.0,0; AXStaticText "Password · Good, about 79 bi" 0,0.1,0,0; AXStaticText "Verify password" 0,0.1,0.0,0; AXStaticText "The passwords match" 0,0.1,0,0; AXStaticText "More protection · optional" 0,0.1,0.0,0; AXGroup "AXGroup" 0,0.1,0,0; AXStaticText "Key file" 0,0.1,0,0; AXStaticText "Keep this file exactly as it" 0,0.1,0,0; ....
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; R1: line boxes at the font's real line.

### vault-vault-settings-general (manifest)

- light: 26771 pixels changed (1.162 %; 0.301 % by C2's pixel method) in 4 area(s). Against the reference: 2.35 % (2.11 %) before, 2.35 % (2.1 %) after.
  - Areas: moved: 4 area(s) (AXStaticText Not encrypted: the colour and icon are stored ou d[0, 0.2, 0.0, 0.5]; AXButton Show in Finder d[0.0, 1, 0.0, 0]; AXGroup AXGroup d[0, 1.0, 0, 0.0]; ...); changed: 1 area(s) (AXStaticText /private/tmp/larsal-gc-2b79bc4-5vlV/s/target/opt (only after); AXStaticText /private/tmp/larsal-gc-90d70f9-qcBb/s/target/opt (only at the base)); live value: 1 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXStaticText "Not encrypted: the colour an" 0,0.2,0.0,0.5; AXHeading "File" 0,1.0,0.0,0; AXGroup "AXGroup" 0,1.0,0,0.0; AXStaticText "Location" 0,1.0,0.0,0; AXButton "Show in Finder" 0.0,1,0.0,0; AXGroup "AXGroup" 0,1.0,0.0,0.0; AXStaticText "Format" 0,1.0,0.0,0; AXStaticText "Version 4.1 · 9.7 KB" 0,1.0,0.0,0.
  - Changed elements: AXStaticText "/private/tmp/larsal-gc-2b79b" (only after); AXStaticText "/private/tmp/larsal-gc-90d70" (only at the base).
  - By rule: R1: line boxes at the font's real line; live values (two runs of the same code differ there).
- dark: 32094 pixels changed (1.393 %; 0.289 % by C2's pixel method) in 4 area(s). Against the reference: 2.36 % (2.11 %) before, 2.36 % (2.11 %) after.
  - Areas: moved: 3 area(s) (AXStaticText Not encrypted: the colour and icon are stored ou d[0, 0.2, 0.0, 0.5]; AXButton Show in Finder d[0.0, 1, 0.0, 0]; AXGroup AXGroup d[0, 1.0, 0, 0.0]; ...); changed: 1 area(s) (AXStaticText /private/tmp/larsal-gc-2b79bc4-5vlV/s/target/opt (only after); AXStaticText /private/tmp/larsal-gc-90d70f9-qcBb/s/target/opt (only at the base)); live value: 1 area(s) (two runs of the same code differ here); unexplained: 1 area(s).
  - Moved or resized (x, y, w, h in pt, after minus base): AXStaticText "Not encrypted: the colour an" 0,0.2,0.0,0.5; AXHeading "File" 0,1.0,0.0,0; AXGroup "AXGroup" 0,1.0,0,0.0; AXStaticText "Location" 0,1.0,0.0,0; AXButton "Show in Finder" 0.0,1,0.0,0; AXGroup "AXGroup" 0,1.0,0.0,0.0; AXStaticText "Format" 0,1.0,0.0,0; AXStaticText "Version 4.1 · 9.7 KB" 0,1.0,0.0,0.
  - Changed elements: AXStaticText "/private/tmp/larsal-gc-2b79b" (only after); AXStaticText "/private/tmp/larsal-gc-90d70" (only at the base).
  - By rule: R1: line boxes at the font's real line; live values (two runs of the same code differ there).
  - The line between Location and Format (256,504) moves with the File section, 1 pt lower (R1: the SF-12 note 0.5 pt taller; File, Location, Show in Finder and Format +1.0); the vault path is a live value.

### dialogs-move-to-recycle-bin (manifest)

- light: 448 pixels changed (0.121 %; 0.055 % by C2's pixel method) in 1 area(s). Against the reference: 0.35 % (0.35 %) before, 0.29 % (0.29 %) after.
  - Areas: R3 mark: 1 area(s) (Do not ask again (its row's mark)).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top.
- dark: 438 pixels changed (0.118 %; 0.056 % by C2's pixel method) in 1 area(s). Against the reference: 0.36 % (0.36 %) before, 0.3 % (0.3 %) after.
  - Areas: R3 mark: 1 area(s) (Do not ask again (its row's mark)).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top.

### dialogs-clone-entry (manifest)

- light: 1160 pixels changed (0.224 %; 0.084 % by C2's pixel method) in 3 area(s). Against the reference: 1.37 % (0.38 %) before, 1.29 % (0.36 %) after.
  - Areas: R3 mark: 3 area(s) (Mark the copy's title with ' - Clone' (its row's mark); Link user name and password to the original (its row's mark); Copy the history (its row's mark)).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top.
- dark: 1190 pixels changed (0.229 %; 0.08 % by C2's pixel method) in 3 area(s). Against the reference: 1.41 % (0.4 %) before, 1.34 % (0.39 %) after.
  - Areas: R3 mark: 3 area(s) (Mark the copy's title with ' - Clone' (its row's mark); Link user name and password to the original (its row's mark); Copy the history (its row's mark)).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top.

### dialogs-add-one-time-code (manifest)

- light: 35192 pixels changed (4.576 %; 1.216 % by C2's pixel method) in 10 area(s). Against the reference: 2.18 % (0.0 %) before, 0.98 % (0.0 %) after.
  - Areas: R3 field: 1 area(s) (Secret key); moved: 10 area(s) (AXGroup Set up one-time password d[0, -0.5, 0, 1]; AXTextField Secret key d[0, -0.5, 0, 0]; AXButton 6 d[0, 0.5, 0, 0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Set up one-time password" 0,-0.5,0,1; AXHeading "Set up one-time password" 0,-0.3,0.0,0; AXStaticText "Paste the secret key or the " 0,-0.3,0.0,0; AXTextField "Secret key" 0,-0.5,0,0; AXGroup "AXGroup" 0,0.5,0,0; AXStaticText "Digits" 0,0.3,0,0; AXButton "6" 0,0.5,0,0; AXButton "7" 0,0.5,0,0; ....
  - By rule: R1: line boxes at the font's real line.
- dark: 36894 pixels changed (4.774 %; 1.102 % by C2's pixel method) in 13 area(s). Against the reference: 2.12 % (0.0 %) before, 1.0 % (0.0 %) after.
  - Areas: R3 field: 1 area(s) (Secret key); moved: 13 area(s) (AXGroup Set up one-time password d[0, -0.5, 0, 1]; AXButton Add Code d[0, 0.5, 0, 0]; AXButton Cancel d[0.0, 0.5, 0.0, 0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Set up one-time password" 0,-0.5,0,1; AXHeading "Set up one-time password" 0,-0.3,0.0,0; AXStaticText "Paste the secret key or the " 0,-0.3,0.0,0; AXTextField "Secret key" 0,-0.5,0,0; AXGroup "AXGroup" 0,0.5,0,0; AXStaticText "Digits" 0,0.3,0,0; AXButton "6" 0,0.5,0,0; AXButton "7" 0,0.5,0,0; ....
  - By rule: R1: line boxes at the font's real line.

### dialogs-wi-fi-as-qr (manifest)

- light: the shot's size changed, 920x402 to 920x404 px. Against the reference: not compared: sizes differ (reference 920x744 px, app 920x402 px) before, not compared: sizes differ (reference 920x744 px, app 920x404 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Show as QR Code" 0,0,0,1; AXStaticText "This network type cannot be " 0,0.2,0.0,0.5; AXButton "Save Image…" 0.0,1,0,0; AXButton "Share…" 0.0,1,0,0; AXButton "Done" 0.0,1,0.0,0.
  - By rule: R1: the shot is 1.0 pt taller (402 px to 404 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Save Image…", "Share…" already at 0.55 at the base (the app's own dim, taken out), look unchanged.
- dark: the shot's size changed, 920x402 to 920x404 px. Against the reference: not compared: sizes differ (reference 920x744 px, app 920x402 px) before, not compared: sizes differ (reference 920x744 px, app 920x404 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Show as QR Code" 0,0,0,1; AXStaticText "This network type cannot be " 0,0.2,0.0,0.5; AXButton "Save Image…" 0.0,1,0,0; AXButton "Share…" 0.0,1,0,0; AXButton "Done" 0.0,1,0.0,0.
  - By rule: R1: the shot is 1.0 pt taller (402 px to 404 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Save Image…", "Share…" already at 0.55 at the base (the app's own dim, taken out), look unchanged.

### dialogs-new-group (manifest)

- light: 1071 pixels changed (0.148 %; 0.065 % by C2's pixel method) in 1 area(s). Against the reference: 1.38 % (1.38 %) before, 1.36 % (1.36 %) after.
  - Areas: R3 field: 1 area(s) (Name); moved: 1 area(s) (AXTextField Name d[2, 0, -2, 0]).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Name" 2,0,-2,0.
  - By rule: R3: PlainField text start, 2 pt further right ("Name"); R1: line boxes at the font's real line.
- dark: 1127 pixels changed (0.156 %; 0.066 % by C2's pixel method) in 1 area(s). Against the reference: 1.35 % (1.35 %) before, 1.34 % (1.34 %) after.
  - Areas: R3 field: 1 area(s) (Name); moved: 1 area(s) (AXTextField Name d[2, 0, -2, 0]).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Name" 2,0,-2,0.
  - By rule: R3: PlainField text start, 2 pt further right ("Name"); R1: line boxes at the font's real line.

### dialogs-changed-on-disk (manifest)

- light: the shot's size changed, 1120x870 to 1120x868 px. Against the reference: not compared: sizes differ (reference 1120x868 px, app 1120x870 px) before, 2.29 % (1.43 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,-1; AXGroup "Personal.larsalvault changed" 0,0,0,-1; AXHeading "Personal.larsalvault changed" 0,-0.1,0,0; AXStaticText "“Personal.larsalvault” was c" 0,-0.1,0.0,0; AXButton "Merge" 0,0,0,-0.5; AXStaticText "Merge" 0,-0.1,0.0,0; AXStaticText "Keep both. For an entry chan" 0,-0.2,0,-0.5; AXButton "Discard" 0,-0.5,0,-0.5; AXStaticText "Discard" 0,-0.7,0,0; AXStaticText "Open the version on disk. Yo" 0,-0.8,0.0,0.0; ....
  - By rule: R1: the shot is 1.0 pt shorter (870 px to 868 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x870 to 1120x868 px. Against the reference: not compared: sizes differ (reference 1120x868 px, app 1120x870 px) before, 2.23 % (1.39 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,-1; AXGroup "Personal.larsalvault changed" 0,0,0,-1; AXHeading "Personal.larsalvault changed" 0,-0.1,0,0; AXStaticText "“Personal.larsalvault” was c" 0,-0.1,0.0,0; AXButton "Merge" 0,0,0,-0.5; AXStaticText "Merge" 0,-0.1,0.0,0; AXStaticText "Keep both. For an entry chan" 0,-0.2,0,-0.5; AXButton "Discard" 0,-0.5,0,-0.5; AXStaticText "Discard" 0,-0.7,0,0; AXStaticText "Open the version on disk. Yo" 0,-0.8,0.0,0.0; ....
  - By rule: R1: the shot is 1.0 pt shorter (870 px to 868 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### dialogs-browser-asks-for-an-entry (manifest)

- light: 748 pixels changed (0.125 %; 0.036 % by C2's pixel method) in 3 area(s). Against the reference: 0.37 % (0.37 %) before, 0.33 % (0.33 %) after.
  - Areas: R3 mark: 3 area(s) (Remember for github.com (its row's mark); GitHub, alex-dev (its row's mark); GitHub (work bot), morgan-labs-ci (its row's mark)).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top.
- dark: 735 pixels changed (0.123 %; 0.033 % by C2's pixel method) in 3 area(s). Against the reference: 0.4 % (0.4 %) before, 0.36 % (0.36 %) after.
  - Areas: R3 mark: 3 area(s) (Remember for github.com (its row's mark); GitHub, alex-dev (its row's mark); GitHub (work bot), morgan-labs-ci (its row's mark)).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top.

### dialogs-connect-a-browser (manifest)

- light: 3415 pixels changed (0.687 %; 0.294 % by C2's pixel method) in 1 area(s). Against the reference: 1.61 % (1.61 %) before, 1.35 % (1.35 %) after.
  - Areas: R3 field: 1 area(s) (Name); moved: 1 area(s) (AXTextField Name d[2, 0, -2, 0]).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Name" 2,0,-2,0.
  - By rule: R3: PlainField text start, 2 pt further right ("Name"); R1: line boxes at the font's real line.
- dark: 3649 pixels changed (0.735 %; 0.302 % by C2's pixel method) in 1 area(s). Against the reference: 1.63 % (1.63 %) before, 1.38 % (1.38 %) after.
  - Areas: R3 field: 1 area(s) (Name); moved: 1 area(s) (AXTextField Name d[2, 0, -2, 0]).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Name" 2,0,-2,0.
  - By rule: R3: PlainField text start, 2 pt further right ("Name"); R1: line boxes at the font's real line.

### dialogs-create-key-file (manifest)

- light: 24333 pixels changed (4.862 %; 1.656 % by C2's pixel method) in 6 area(s). Against the reference: 2.38 % (2.38 %) before, 0.64 % (0.64 %) after.
  - Areas: moved: 6 area(s) (AXGroup Create a key file d[0, -0.5, 0, 1]; AXButton Cancel d[0, 0.5, 0.0, 0]; AXButton Create Key File d[0.0, 0.5, 0.0, 0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Create a key file" 0,-0.5,0,1; AXHeading "Create a key file" 0,-0.3,0,0; AXStaticText "A key file is a second secre" 0,-0.3,0,0; AXStaticText "Save as" 0,-0.3,0.0,0; AXStaticText "Save as, Family.larsalkey" 0,-0.3,0.0,0; AXButton "Change…" 0.0,-0.5,0.0,0; AXButton "Cancel" 0,0.5,0.0,0; AXButton "Create Key File" 0.0,0.5,0.0,0.
  - By rule: R1: line boxes at the font's real line.
- dark: 24430 pixels changed (4.881 %; 1.542 % by C2's pixel method) in 6 area(s). Against the reference: 2.26 % (2.26 %) before, 0.64 % (0.64 %) after.
  - Areas: moved: 6 area(s) (AXGroup Create a key file d[0, -0.5, 0, 1]; AXButton Cancel d[0, 0.5, 0.0, 0]; AXButton Create Key File d[0.0, 0.5, 0.0, 0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Create a key file" 0,-0.5,0,1; AXHeading "Create a key file" 0,-0.3,0,0; AXStaticText "A key file is a second secre" 0,-0.3,0,0; AXStaticText "Save as" 0,-0.3,0.0,0; AXStaticText "Save as, Family.larsalkey" 0,-0.3,0.0,0; AXButton "Change…" 0.0,-0.5,0.0,0; AXButton "Cancel" 0,0.5,0.0,0; AXButton "Create Key File" 0.0,0.5,0.0,0.
  - By rule: R1: line boxes at the font's real line.

### menubar-auto-type-picker (manifest)

- light: 36994 pixels changed (3.058 %; 0.253 % by C2's pixel method) in 2 area(s). Against the reference: 0.62 % (0.62 %) before, 0.58 % (0.58 %) after.
  - Areas: moved: 2 area(s) (AXGroup Type into “Sign in to GitHub · GitHub — Safari” d[0, 0, 0, 1]; AXStaticText ↑↓ to choose · ⏎ types username, password and co d[0, 0.3, 0.0, 0.5]).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Type into “Sign in to GitHub" 0,0,0,1; AXStaticText "↑↓ to choose · ⏎ types usern" 0,0.3,0.0,0.5.
  - By rule: R1: line boxes at the font's real line.
- dark: 26500 pixels changed (2.191 %; 0.118 % by C2's pixel method) in 2 area(s). Against the reference: 0.48 % (0.48 %) before, 0.53 % (0.53 %) after.
  - Areas: moved: 2 area(s) (AXGroup Type into “Sign in to GitHub · GitHub — Safari” d[0, 0, 0, 1]; AXStaticText ↑↓ to choose · ⏎ types username, password and co d[0, 0.3, 0.0, 0.5]).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Type into “Sign in to GitHub" 0,0,0,1; AXStaticText "↑↓ to choose · ⏎ types usern" 0,0.3,0.0,0.5.
  - By rule: R1: line boxes at the font's real line.

### w-15-sharing-sync (proposal)

- light: 11436 pixels changed (0.264 %; 0.09 % by C2's pixel method) in 4 area(s). Against the reference: 1.78 % (1.73 %) before, 1.75 % (1.7 %) after.
  - Areas: R3 field: 1 area(s) (Path); moved: 2 area(s) (AXStaticText The file also holds this vault's list of deleted d[0, 0.2, 0, 0.5]; AXTextField Path d[2, 0, -2.0, 0]); changed: 2 area(s) (AXStaticText Saved at 00:21 · encrypted (only at the base); AXStaticText Saved at 01:05 · encrypted (only after); AXStaticText Full path: /private/tmp/larsal-gc-2b79bc4-5vlV/s (only after); ...); live value: 2 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Path" 2,0,-2.0,0; AXStaticText "Share password" 0,-0.1,0.0,0; AXStaticText "Give it to the people you sh" 0,-0.1,0.0,0; AXGroup "AXGroup" 0,-0.1,0,0.0; AXStaticText "Keep group structure" 0,-0.1,0.0,0; AXStaticText "Also shares the groups insid" 0,-0.1,0.0,0; AXStaticText "Removes the sharing settings" 0,-0.1,0,0; AXStaticText "The file also holds this vau" 0,0.2,0,0.5.
  - Changed elements: AXStaticText "Saved at 01:05 · encrypted" (only after); AXStaticText "Full path: /private/tmp/lars" (only after); AXStaticText "Saved at 00:21 · encrypted" (only at the base); AXStaticText "Full path: /private/tmp/lars" (only at the base).
  - By rule: R3: PlainField text start, 2 pt further right ("Path"); R1: line boxes at the font's real line; live values (two runs of the same code differ there).
- dark: 11951 pixels changed (0.276 %; 0.09 % by C2's pixel method) in 4 area(s). Against the reference: 1.44 % (1.39 %) before, 1.41 % (1.36 %) after.
  - Areas: R3 field: 1 area(s) (Path); moved: 2 area(s) (AXStaticText The file also holds this vault's list of deleted d[0, 0.2, 0, 0.5]; AXTextField Path d[2, 0, -2.0, 0]); changed: 2 area(s) (AXStaticText Saved at 00:21 · encrypted (only at the base); AXStaticText Saved at 01:05 · encrypted (only after); AXStaticText Full path: /private/tmp/larsal-gc-2b79bc4-5vlV/s (only after); ...); live value: 2 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Path" 2,0,-2.0,0; AXStaticText "Share password" 0,-0.1,0.0,0; AXStaticText "Give it to the people you sh" 0,-0.1,0.0,0; AXGroup "AXGroup" 0,-0.1,0,0.0; AXStaticText "Keep group structure" 0,-0.1,0.0,0; AXStaticText "Also shares the groups insid" 0,-0.1,0.0,0; AXStaticText "Removes the sharing settings" 0,-0.1,0,0; AXStaticText "The file also holds this vau" 0,0.2,0,0.5.
  - Changed elements: AXStaticText "Saved at 01:05 · encrypted" (only after); AXStaticText "Full path: /private/tmp/lars" (only after); AXStaticText "Saved at 00:21 · encrypted" (only at the base); AXStaticText "Full path: /private/tmp/lars" (only at the base).
  - By rule: R3: PlainField text start, 2 pt further right ("Path"); R1: line boxes at the font's real line; live values (two runs of the same code differ there).

### w-15-sharing-inactive (proposal)

- light: 9116 pixels changed (0.211 %; 0.063 % by C2's pixel method) in 5 area(s). Against the reference: 1.3 % (1.25 %) before, 1.32 % (1.27 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Clear); R3 field: 2 area(s) (Path); moved: 3 area(s) (AXStaticText The file also holds this vault's list of deleted d[0, 0.2, 0, 0.5]; AXTextField Path d[2, 0, -2.0, 0]); changed: 1 area(s) (AXStaticText Saved at 00:22 · encrypted (only at the base); AXStaticText Saved at 01:06 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Path" 2,0,-2.0,0; AXStaticText "The file also holds this vau" 0,0.2,0,0.5.
  - Changed elements: AXStaticText "Saved at 01:06 · encrypted" (only after); AXStaticText "Saved at 00:22 · encrypted" (only at the base).
  - By rule: R2: the disabled Btn(s) "Clear" already at 0.55 at the base (the app's own dim, taken out), look unchanged; R3: PlainField text start, 2 pt further right ("Path"); R1: line boxes at the font's real line; live values (two runs of the same code differ there).
- dark: 9755 pixels changed (0.225 %; 0.066 % by C2's pixel method) in 5 area(s). Against the reference: 0.84 % (0.79 %) before, 0.85 % (0.81 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Clear); R3 field: 2 area(s) (Path); moved: 3 area(s) (AXStaticText The file also holds this vault's list of deleted d[0, 0.2, 0, 0.5]; AXTextField Path d[2, 0, -2.0, 0]); changed: 1 area(s) (AXStaticText Saved at 00:22 · encrypted (only at the base); AXStaticText Saved at 01:06 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Path" 2,0,-2.0,0; AXStaticText "The file also holds this vau" 0,0.2,0,0.5.
  - Changed elements: AXStaticText "Saved at 01:06 · encrypted" (only after); AXStaticText "Saved at 00:22 · encrypted" (only at the base).
  - By rule: R2: the disabled Btn(s) "Clear" already at 0.55 at the base (the app's own dim, taken out), look unchanged; R3: PlainField text start, 2 pt further right ("Path"); R1: line boxes at the font's real line; live values (two runs of the same code differ there).

### w-15-messages-labels (proposal)

- light: the shot's size changed, 2716x1604 to 2716x1600 px. Against the reference: not compared: sizes differ (reference 2712x1764 px, app 2716x1604 px) before, not compared: sizes differ (reference 2712x1764 px, app 2716x1600 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,-2; AXStaticText "Larsal cannot share this kin" 0,-0.1,0.0,0; AXStaticText "Another group exports to thi" 0,-0.2,0,0; AXGroup "AXGroup" 0,0,0,-0.5; AXStaticText "Another group in this vault " 0,-0.2,0,-0.5; AXStaticText "Shared: syncs with Shared/Ho" 0,-0.1,0,0; AXStaticText "Import with import turned of" 0,-0.2,0,0; AXStaticText "Another group imports this f" 0,-0.8,0,0; AXGroup "AXGroup" 0,-0.5,0,-1; AXStaticText "Another group in this vault " 0,-0.8,0,-0.5; ....
  - By rule: R1: the shot is 2.0 pt shorter (1604 px to 1600 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 2716x1604 to 2716x1600 px. Against the reference: not compared: sizes differ (reference 2712x1764 px, app 2716x1604 px) before, not compared: sizes differ (reference 2712x1764 px, app 2716x1600 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,-2; AXStaticText "Larsal cannot share this kin" 0,-0.1,0.0,0; AXStaticText "Another group exports to thi" 0,-0.2,0,0; AXGroup "AXGroup" 0,0,0,-0.5; AXStaticText "Another group in this vault " 0,-0.2,0,-0.5; AXStaticText "Shared: syncs with Shared/Ho" 0,-0.1,0,0; AXStaticText "Import with import turned of" 0,-0.2,0,0; AXStaticText "Another group imports this f" 0,-0.8,0,0; AXGroup "AXGroup" 0,-0.5,0,-1; AXStaticText "Another group in this vault " 0,-0.8,0,-0.5; ....
  - By rule: R1: the shot is 2.0 pt shorter (1604 px to 1600 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### w-15-list-banner (proposal)

- light: 4170 pixels changed (0.096 %; 0.029 % by C2's pixel method) in 5 area(s). Against the reference: 2.6 % (2.36 %) before, 2.58 % (2.35 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); moved: 1 area(s) (AXStaticText Code d[0, -0.1, 0, 0]); changed: 3 area(s) (AXStaticText Saved at 00:22 · encrypted (only at the base); AXStaticText Saved at 01:06 · encrypted (only after); AXStaticText 4 s (only after); ...); live value: 4 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXHeading "Household" 0,-0.1,0.0,0; AXStaticText "4 entries" 0,-0.1,0.0,0; AXStaticText "Name" 0,-0.1,0,0; AXStaticText "Code" 0,-0.1,0,0; AXStaticText "Password" 0,-0.1,0.0,0; AXStaticText "Modified" 0,-0.1,0,0.
  - Changed elements: AXStaticText "Saved at 01:06 · encrypted" (only after); AXStaticText "4 s" (only after); AXStaticText "Modified Dec 16, 01:06" (only after); AXStaticText "Saved at 00:22 · encrypted" (only at the base); AXStaticText "7 s" (only at the base); AXStaticText "Modified Dec 16, 00:22" (only at the base).
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); R1: line boxes at the font's real line; live values (two runs of the same code differ there).
- dark: 4018 pixels changed (0.093 %; 0.028 % by C2's pixel method) in 3 area(s). Against the reference: 2.07 % (1.77 %) before, 2.06 % (1.76 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); changed: 2 area(s) (AXStaticText Saved at 00:22 · encrypted (only at the base); AXStaticText Saved at 01:06 · encrypted (only after); AXStaticText Modified Dec 16, 00:22 (only at the base); ...); live value: 2 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXHeading "Household" 0,-0.1,0.0,0; AXStaticText "4 entries" 0,-0.1,0.0,0; AXStaticText "Name" 0,-0.1,0,0; AXStaticText "Code" 0,-0.1,0,0; AXStaticText "4 s" 0,-0.1,0,0; AXStaticText "Password" 0,-0.1,0.0,0; AXStaticText "Modified" 0,-0.1,0,0.
  - Changed elements: AXStaticText "Saved at 01:06 · encrypted" (only after); AXStaticText "Modified Dec 16, 01:06" (only after); AXStaticText "Saved at 00:22 · encrypted" (only at the base); AXStaticText "Modified Dec 16, 00:22" (only at the base).
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).

### w-15-banner-kinds (proposal)

- light: the shot's size changed, 2036x682 to 2036x680 px. Against the reference: not compared: sizes differ (reference 2032x688 px, app 2036x682 px) before, not compared: sizes differ (reference 2032x688 px, app 2036x680 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,-1; AXStaticText "Success" 0,-0.3,0.0,0; AXButton "Close" 0,-0.5,0,0; AXGroup "AXGroup" 0,-0.5,0,0; AXStaticText "Shared/Household.larsalvault" 0,-0.4,0,0; AXStaticText "Shared/Household.larsalvault" 0,-0.4,0.0,0; AXStaticText "Warning" 0,-0.5,0.0,0; AXButton "Close" 0,-0.5,0,0; AXGroup "AXGroup" 0,-0.5,0,0; AXStaticText "Shared/Household.larsalvault" 0,-0.5,0,0; ....
  - By rule: R1: the shot is 1.0 pt shorter (682 px to 680 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 2036x682 to 2036x680 px. Against the reference: not compared: sizes differ (reference 2032x688 px, app 2036x682 px) before, not compared: sizes differ (reference 2032x688 px, app 2036x680 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,-1; AXStaticText "Success" 0,-0.3,0.0,0; AXButton "Close" 0,-0.5,0,0; AXGroup "AXGroup" 0,-0.5,0,0; AXStaticText "Shared/Household.larsalvault" 0,-0.4,0,0; AXStaticText "Shared/Household.larsalvault" 0,-0.4,0.0,0; AXStaticText "Warning" 0,-0.5,0.0,0; AXButton "Close" 0,-0.5,0,0; AXGroup "AXGroup" 0,-0.5,0,0; AXStaticText "Shared/Household.larsalvault" 0,-0.5,0,0; ....
  - By rule: R1: the shot is 1.0 pt shorter (682 px to 680 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### w-15-list-inside-share (proposal)

- light: 4455 pixels changed (0.103 %; 0.032 % by C2's pixel method) in 5 area(s). Against the reference: 1.57 % (1.35 %) before, 1.58 % (1.35 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); changed: 3 area(s) (AXStaticText Saved at 00:23 · encrypted (only at the base); AXStaticText Saved at 01:07 · encrypted (only after); AXStaticText 14 s (only at the base); ...); live value: 4 area(s) (two runs of the same code differ here).
  - Changed elements: AXStaticText "Saved at 01:07 · encrypted" (only after); AXStaticText "6 s" (only after); AXStaticText "Modified Dec 16, 01:07" (only after); AXStaticText "Saved at 00:23 · encrypted" (only at the base); AXStaticText "14 s" (only at the base); AXStaticText "Modified Dec 16, 00:23" (only at the base).
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).
- dark: 4567 pixels changed (0.105 %; 0.034 % by C2's pixel method) in 5 area(s). Against the reference: 1.05 % (0.89 %) before, 1.05 % (0.89 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); changed: 3 area(s) (AXStaticText Saved at 00:23 · encrypted (only at the base); AXStaticText Saved at 01:07 · encrypted (only after); AXStaticText 14 s (only at the base); ...); live value: 4 area(s) (two runs of the same code differ here).
  - Changed elements: AXStaticText "Saved at 01:07 · encrypted" (only after); AXStaticText "6 s" (only after); AXStaticText "Modified Dec 16, 01:07" (only after); AXStaticText "Saved at 00:23 · encrypted" (only at the base); AXStaticText "14 s" (only at the base); AXStaticText "Modified Dec 16, 00:23" (only at the base).
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); live values (two runs of the same code differ there).

### w-15-list-approval (proposal)

- light: 14523 pixels changed (0.335 %; 0.051 % by C2's pixel method) in 4 area(s). Against the reference: 1.37 % (1.34 %) before, 1.37 % (1.33 %) after.
  - Areas: live value: 1 area(s) (two runs of the same code differ here); unexplained: 3 area(s).
  - By rule: live values (two runs of the same code differ there).
  - Its tree holds no node for the paused-sharing banner, so its areas are named by the code: the banner is a Notice (RailView.swift) on lineBox(13, 18), whose lines are 0.1 pt shorter each under R1.
- dark: 14534 pixels changed (0.336 %; 0.026 % by C2's pixel method) in 4 area(s). Against the reference: 0.84 % (0.81 %) before, 0.84 % (0.81 %) after.
  - Areas: live value: 1 area(s) (two runs of the same code differ here); unexplained: 3 area(s).
  - By rule: live values (two runs of the same code differ there).
  - Its tree holds no node for the paused-sharing banner, so its areas are named by the code: the banner is a Notice (RailView.swift) on lineBox(13, 18), whose lines are 0.1 pt shorter each under R1.

### w-15-vault-settings (proposal)

- light: 1772 pixels changed (0.077 %; 0.019 % by C2's pixel method) in 1 area(s). Against the reference: 1.78 % (1.72 %) before, 1.78 % (1.73 %) after.
  - Areas: moved: 1 area(s) (AXStaticText Every group of this vault that is shared as a fi d[0, 0.2, 0, 0.5]).
  - Moved or resized (x, y, w, h in pt, after minus base): AXStaticText "Every group of this vault th" 0,0.2,0,0.5.
  - By rule: R1: line boxes at the font's real line.
- dark: 1775 pixels changed (0.077 %; 0.016 % by C2's pixel method) in 1 area(s). Against the reference: 1.24 % (1.19 %) before, 1.24 % (1.2 %) after.
  - Areas: moved: 1 area(s) (AXStaticText Every group of this vault that is shared as a fi d[0, 0.2, 0, 0.5]).
  - Moved or resized (x, y, w, h in pt, after minus base): AXStaticText "Every group of this vault th" 0,0.2,0,0.5.
  - By rule: R1: line boxes at the font's real line.

### w-15-larsal-settings (proposal)

- light: 3403 pixels changed (0.139 %; 0.031 % by C2's pixel method) in 1 area(s). Against the reference: 0.99 % (0.92 %) before, 1.02 % (0.96 %) after.
  - Areas: moved: 1 area(s) (AXStaticText A shared group is a group of your vault, shared  d[0, 0.2, 0.0, 0.5]).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.1,0,0.0; AXGroup "AXGroup" 0,-0.1,0,0.0; AXGroup "AXGroup" 0,-0.1,0,0.0; AXStaticText "A shared group is a group of" 0,0.2,0.0,0.5.
  - By rule: R1: line boxes at the font's real line.
- dark: 3443 pixels changed (0.141 %; 0.026 % by C2's pixel method) in 1 area(s). Against the reference: 0.71 % (0.67 %) before, 0.73 % (0.69 %) after.
  - Areas: moved: 1 area(s) (AXStaticText A shared group is a group of your vault, shared  d[0, 0.2, 0.0, 0.5]).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.1,0,0.0; AXGroup "AXGroup" 0,-0.1,0,0.0; AXGroup "AXGroup" 0,-0.1,0,0.0; AXStaticText "A shared group is a group of" 0,0.2,0.0,0.5.
  - By rule: R1: line boxes at the font's real line.

### e16-s8-add-server (proposal)

- light: 2682 pixels changed (0.11 %; 0.046 % by C2's pixel method) in 1 area(s). Against the reference: 2.52 % (2.47 %) before, 2.5 % (2.46 %) after.
  - Areas: R3 field: 1 area(s) (Address); moved: 1 area(s) (AXTextField Address d[2, 0, -2, 0]).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Address" 2,0,-2,0.
  - By rule: R3: PlainField text start, 2 pt further right ("Address"); R1: line boxes at the font's real line.
- dark: 2850 pixels changed (0.116 %; 0.047 % by C2's pixel method) in 1 area(s). Against the reference: 1.62 % (1.58 %) before, 1.6 % (1.56 %) after.
  - Areas: R3 field: 1 area(s) (Address); moved: 1 area(s) (AXTextField Address d[2, 0, -2, 0]).
  - Moved or resized (x, y, w, h in pt, after minus base): AXTextField "Address" 2,0,-2,0.
  - By rule: R3: PlainField text start, 2 pt further right ("Address"); R1: line boxes at the font's real line.

### e16-s8-main-status (proposal)

- light: 18285 pixels changed (0.422 %; 0.181 % by C2's pixel method) in 19 area(s). Against the reference: 1.55 % (1.13 %) before, 1.55 % (1.13 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); moved: 1 area(s) (AXGroup AXGroup d[0, -0.3, 0, 0.3]); changed: 15 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXButton GitHub, alex-dev ·, passkey, GitHub, 024 891, Ex (only at the base); ...); live value: 17 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.3,0,0.3; AXGroup "AXGroup" 0,0.0,0.0,0.1; AXStaticText "Recovery codes are in the at" 0,0.1,0.0,0; AXStaticText "Modified Oct 22, 08:49" 0,0.2,0,0; AXButton "3 earlier versions" 0,0.2,0,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "25 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); R1: line boxes at the font's real line; live values (two runs of the same code differ there).
  - The area at the sidebar's foot is the sync line (SyncViews.swift, lineBox(12, 20)): 0.6 pt taller under R1, its group 0.3 pt higher.
- dark: 16576 pixels changed (0.383 %; 0.156 % by C2's pixel method) in 17 area(s). Against the reference: 1.11 % (0.7 %) before, 1.1 % (0.7 %) after.
  - Areas: R2 disabled Btn: 1 area(s) (Type login); moved: 1 area(s) (AXGroup AXGroup d[0, -0.3, 0, 0.3]); changed: 14 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXButton GitHub, alex-dev ·, passkey, GitHub, 797 722, Ex (only at the base); ...); live value: 15 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.3,0,0.3; AXGroup "AXGroup" 0,0.0,0.0,0.1; AXStaticText "Recovery codes are in the at" 0,0.1,0.0,0; AXStaticText "Modified Oct 22, 08:49" 0,0.2,0,0; AXButton "3 earlier versions" 0,0.2,0,0.
  - Changed elements: AXStaticText "Saved at 01:00 · encrypted" (only after); AXStaticText "20 s" (only after); AXButton "GitHub, alex-dev ·, passkey," (only after); AXButton "Google, alex.morgan@gmail.co" (only after); AXButton "Hetzner Cloud, alex@morgan-l" (only after); AXButton "Proton Mail, alex.morgan@pro" (only after); ....
  - By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); R1: line boxes at the font's real line; live values (two runs of the same code differ there).
  - The area at the sidebar's foot is the sync line (SyncViews.swift, lineBox(12, 20)): 0.6 pt taller under R1, its group 0.3 pt higher.

### e16-s8-status-states (proposal)

- light: the shot's size changed, 2688x682 to 2688x688 px. Against the reference: not compared: sizes differ (reference 2692x716 px, app 2688x682 px) before, not compared: sizes differ (reference 2692x716 px, app 2688x688 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,3; AXOpaqueProviderGroup "AXOpaqueProviderGroup" 0,0.0,0,2.9; AXGroup "AXGroup" 0,-0.3,0,0.3; AXGroup "AXGroup" 0,-0.3,0,0.3; AXGroup "AXGroup" 0,-0.3,0,0.3; AXGroup "AXGroup" 0,-0.3,0,0.3; AXGroup "AXGroup" 0,0,0,0.8; AXStaticText "Uses a replaced password" 0,0.3,0.0,0.5; AXButton "Sync now" 0.0,0.3,0.0,0; AXStaticText "Signed out · SYN-03.10" 0,1.1,0.0,0; ....
  - By rule: R1: the shot is 3.0 pt taller (682 px to 688 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 2688x682 to 2688x688 px. Against the reference: not compared: sizes differ (reference 2692x716 px, app 2688x682 px) before, not compared: sizes differ (reference 2692x716 px, app 2688x688 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,3; AXOpaqueProviderGroup "AXOpaqueProviderGroup" 0,0.0,0,2.9; AXGroup "AXGroup" 0,-0.3,0,0.3; AXGroup "AXGroup" 0,-0.3,0,0.3; AXGroup "AXGroup" 0,-0.3,0,0.3; AXGroup "AXGroup" 0,-0.3,0,0.3; AXGroup "AXGroup" 0,0,0,0.8; AXStaticText "Uses a replaced password" 0,0.3,0.0,0.5; AXButton "Sync now" 0.0,0.3,0.0,0; AXStaticText "Signed out · SYN-03.10" 0,1.1,0.0,0; ....
  - By rule: R1: the shot is 3.0 pt taller (682 px to 688 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e16-s8-vault-sync (proposal)

- light: 24843 pixels changed (1.078 %; 0.421 % by C2's pixel method) in 5 area(s). Against the reference: 1.43 % (1.38 %) before, 1.49 % (1.44 %) after.
  - Areas: moved: 4 area(s) (AXStaticText Larsal syncs this vault when you unlock it, 2 se d[0, 0.2, 0, 0.5]; AXButton Stop syncing… d[0, 1.0, 0, 0]; AXGroup AXGroup d[0, 1.0, 0, 0.0]; ...); changed: 1 area(s) (AXStaticText 127.0.0.1:50332 (only at the base); AXStaticText 127.0.0.1:64625 (only after)); live value: 2 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.1,0.0,0.0; AXGroup "AXGroup" 0,-0.1,0,0.0; AXStaticText "Larsal syncs this vault when" 0,0.2,0,0.5; AXGroup "AXGroup" 0,1.0,0,0.0; AXStaticText "Stop syncing" 0,1.0,0,0; AXStaticText "Removes this Mac's link only" 0,1.0,0.0,0; AXButton "Stop syncing…" 0,1.0,0,0.
  - Changed elements: AXStaticText "127.0.0.1:64625" (only after); AXStaticText "127.0.0.1:50332" (only at the base).
  - By rule: R1: line boxes at the font's real line; live values (two runs of the same code differ there).
- dark: 30053 pixels changed (1.304 %; 0.393 % by C2's pixel method) in 5 area(s). Against the reference: 1.21 % (1.16 %) before, 1.25 % (1.21 %) after.
  - Areas: moved: 4 area(s) (AXStaticText Larsal syncs this vault when you unlock it, 2 se d[0, 0.2, 0, 0.5]; AXButton Stop syncing… d[0, 1.0, 0, 0]; AXGroup AXGroup d[0, 1.0, 0, 0.0]; ...); changed: 1 area(s) (AXStaticText 127.0.0.1:50332 (only at the base); AXStaticText 127.0.0.1:64625 (only after)); live value: 2 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.1,0.0,0.0; AXGroup "AXGroup" 0,-0.1,0,0.0; AXStaticText "Larsal syncs this vault when" 0,0.2,0,0.5; AXGroup "AXGroup" 0,1.0,0,0.0; AXStaticText "Stop syncing" 0,1.0,0,0; AXStaticText "Removes this Mac's link only" 0,1.0,0.0,0; AXButton "Stop syncing…" 0,1.0,0,0.
  - Changed elements: AXStaticText "127.0.0.1:64625" (only after); AXStaticText "127.0.0.1:50332" (only at the base).
  - By rule: R1: line boxes at the font's real line; live values (two runs of the same code differ there).

### e16-s8-kept-for-sync (proposal)

- light: 50404 pixels changed (2.188 %; 0.744 % by C2's pixel method) in 10 area(s). Against the reference: not compared: sizes differ (reference 1800x1544 px, app 1800x1280 px) before, not compared: sizes differ (reference 1800x1544 px, app 1800x1280 px) after.
  - Areas: moved: 9 area(s) (AXStaticText The key-file part this vault went on the server  d[0, 0.2, 0, 0.5]; AXButton Cipher d[0.0, 1.0, 0.0, 0]; AXGroup AXGroup d[0, 1.0, 0, 0]; ...); live value: 1 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXHeading "Credentials" 0,-0.1,0.0,0; AXGroup "AXGroup" 0,-0.1,0,-0.0; AXStaticText "Password" 0,-0.1,0,0; AXStaticText "Changed Dec 16, 2026" 0,-0.1,0,0; AXGroup "AXGroup" 0,-0.1,0,0.0; AXStaticText "Key file" 0,-0.1,0,0; AXStaticText "Kept for sync" 0,-0.1,0.0,0; AXGroup "AXGroup" 0,-0.1,0,0; ....
  - By rule: R1: line boxes at the font's real line; live values (two runs of the same code differ there).
- dark: 53169 pixels changed (2.308 %; 0.702 % by C2's pixel method) in 8 area(s). Against the reference: not compared: sizes differ (reference 1800x1552 px, app 1800x1280 px) before, not compared: sizes differ (reference 1800x1552 px, app 1800x1280 px) after.
  - Areas: moved: 7 area(s) (AXStaticText The key-file part this vault went on the server  d[0, 0.2, 0, 0.5]; AXButton Cipher d[0.0, 1.0, 0.0, 0]; AXGroup AXGroup d[0, 1.0, 0, 0]; ...); live value: 1 area(s) (two runs of the same code differ here).
  - Moved or resized (x, y, w, h in pt, after minus base): AXHeading "Credentials" 0,-0.1,0.0,0; AXGroup "AXGroup" 0,-0.1,0,-0.0; AXStaticText "Password" 0,-0.1,0,0; AXStaticText "Changed Dec 16, 2026" 0,-0.1,0,0; AXGroup "AXGroup" 0,-0.1,0,0.0; AXStaticText "Key file" 0,-0.1,0,0; AXStaticText "Kept for sync" 0,-0.1,0.0,0; AXGroup "AXGroup" 0,-0.1,0,0; ....
  - By rule: R1: line boxes at the font's real line; live values (two runs of the same code differ there).

### e21-s1-qr-popup (proposal)

- light: the shot's size changed, 460x572 to 460x574 px. Against the reference: not compared: sizes differ (reference 920x1205 px, app 460x572 px) before, not compared: sizes differ (reference 920x1205 px, app 460x574 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Show as QR Code" 0,0,0,2; AXHeading "Show as QR Code" 0,-0.2,0,0; AXStaticText "Password" 0,-0.2,0,0; AXStaticText "Anyone who sees this code ca" 0,0.1,0,0; AXStaticText "Screenshots and recordings m" 0,0.7,0,0; AXStaticText "44 seconds until this window" 0,1.3,0,0; AXStaticText "Sharing an image is not avai" 0,1.9,0,0; AXButton "Save Image…" 0,2,0,0; AXButton "Share…" 0,2,0,0; ....
  - By rule: R1: the shot is 1.0 pt taller (572 px to 574 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Share…" already at 0.55 at the base (the app's own dim, taken out), look unchanged.
- dark: the shot's size changed, 460x572 to 460x574 px. Against the reference: not compared: sizes differ (reference 920x1205 px, app 460x572 px) before, not compared: sizes differ (reference 920x1205 px, app 460x574 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Show as QR Code" 0,0,0,2; AXHeading "Show as QR Code" 0,-0.2,0,0; AXStaticText "Password" 0,-0.2,0,0; AXStaticText "Anyone who sees this code ca" 0,0.1,0,0; AXStaticText "Screenshots and recordings m" 0,0.7,0,0; AXStaticText "44 seconds until this window" 0,1.3,0,0; AXStaticText "Sharing an image is not avai" 0,1.9,0,0; AXButton "Save Image…" 0,2,0,0; AXButton "Share…" 0,2,0,0; ....
  - By rule: R1: the shot is 1.0 pt taller (572 px to 574 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Share…" already at 0.55 at the base (the app's own dim, taken out), look unchanged.

### e21-s1-qr-wifi (proposal)

- light: the shot's size changed, 460x546 to 460x548 px. Against the reference: not compared: sizes differ (reference 920x1204 px, app 460x546 px) before, not compared: sizes differ (reference 920x1204 px, app 460x548 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Show as QR Code" 0,0,0,2; AXHeading "Show as QR Code" 0,-0.2,0,0; AXStaticText "Wi-Fi join code" 0,-0.2,0,0; AXStaticText "Anyone who sees this code ca" 0,0.1,0,0; AXStaticText "Screenshots and recordings m" 0,0.7,0,0; AXStaticText "44 seconds until this window" 0,1.3,0,0; AXStaticText "Sharing an image is not avai" 0,1.9,0,0; AXButton "Save Image…" 0,2,0,0; AXButton "Share…" 0,2,0,0; ....
  - By rule: R1: the shot is 1.0 pt taller (546 px to 548 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Share…" already at 0.55 at the base (the app's own dim, taken out), look unchanged.
- dark: the shot's size changed, 460x546 to 460x548 px. Against the reference: not compared: sizes differ (reference 920x1204 px, app 460x546 px) before, not compared: sizes differ (reference 920x1204 px, app 460x548 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Show as QR Code" 0,0,0,2; AXHeading "Show as QR Code" 0,-0.2,0,0; AXStaticText "Wi-Fi join code" 0,-0.2,0,0; AXStaticText "Anyone who sees this code ca" 0,0.1,0,0; AXStaticText "Screenshots and recordings m" 0,0.7,0,0; AXStaticText "44 seconds until this window" 0,1.3,0,0; AXStaticText "Sharing an image is not avai" 0,1.9,0,0; AXButton "Save Image…" 0,2,0,0; AXButton "Share…" 0,2,0,0; ....
  - By rule: R1: the shot is 1.0 pt taller (546 px to 548 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Share…" already at 0.55 at the base (the app's own dim, taken out), look unchanged.

### e21-s1-qr-share-warning (proposal)

- light: the shot's size changed, 460x241 to 460x242 px. Against the reference: not compared: sizes differ (reference 920x484 px, app 460x241 px) before, not compared: sizes differ (reference 920x484 px, app 460x242 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Share a readable QR image?" 0,-0.5,0,1; AXHeading "Share a readable QR image?" 0,-0.5,0,0; AXStaticText "This image is not encrypted." 0,-0.5,0,0; AXStaticText "The system or browser and th" 0,-0.2,0,0; AXButton "Cancel" 0,0.5,0,0; AXButton "Choose Where to Share" 0,0.5,0,0.
  - By rule: R1: the shot is 0.5 pt taller (241 px to 242 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 460x241 to 460x242 px. Against the reference: not compared: sizes differ (reference 920x484 px, app 460x241 px) before, not compared: sizes differ (reference 920x484 px, app 460x242 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Share a readable QR image?" 0,-0.5,0,1; AXHeading "Share a readable QR image?" 0,-0.5,0,0; AXStaticText "This image is not encrypted." 0,-0.5,0,0; AXStaticText "The system or browser and th" 0,-0.2,0,0; AXButton "Cancel" 0,0.5,0,0; AXButton "Choose Where to Share" 0,0.5,0,0.
  - By rule: R1: the shot is 0.5 pt taller (241 px to 242 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e21-s1-qr-dense-1x (proposal)

- light: the shot's size changed, 599x831 to 599x833 px. Against the reference: not compared: sizes differ (reference 1198x1722 px, app 599x831 px) before, not compared: sizes differ (reference 1198x1722 px, app 599x833 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Show as QR Code" 0,0,0,2; AXHeading "Show as QR Code" 0,-0.2,0,0; AXStaticText "Password" 0,-0.2,0,0; AXStaticText "Anyone who sees this code ca" 0,0.1,0,0; AXStaticText "Screenshots and recordings m" 0,0.7,0,0; AXStaticText "44 seconds until this window" 0,1.3,0,0; AXStaticText "Sharing an image is not avai" 0,1.9,0,0; AXButton "Save Image…" 0,2,0,0; AXButton "Share…" 0,2,0,0; ....
  - By rule: R1: the shot is 1.0 pt taller (831 px to 833 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Share…" already at 0.55 at the base (the app's own dim, taken out), look unchanged.
- dark: the shot's size changed, 599x831 to 599x833 px. Against the reference: not compared: sizes differ (reference 1198x1722 px, app 599x831 px) before, not compared: sizes differ (reference 1198x1722 px, app 599x833 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Show as QR Code" 0,0,0,2; AXHeading "Show as QR Code" 0,-0.2,0,0; AXStaticText "Password" 0,-0.2,0,0; AXStaticText "Anyone who sees this code ca" 0,0.1,0,0; AXStaticText "Screenshots and recordings m" 0,0.7,0,0; AXStaticText "44 seconds until this window" 0,1.3,0,0; AXStaticText "Sharing an image is not avai" 0,1.9,0,0; AXButton "Save Image…" 0,2,0,0; AXButton "Share…" 0,2,0,0; ....
  - By rule: R1: the shot is 1.0 pt taller (831 px to 833 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Share…" already at 0.55 at the base (the app's own dim, taken out), look unchanged.

### e21-s1-qr-dense-2x (proposal)

- light: the shot's size changed, 920x1107 to 920x1111 px. Against the reference: not compared: sizes differ (reference 920x1167 px, app 920x1107 px) before, not compared: sizes differ (reference 920x1167 px, app 920x1111 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0.0,0,2.0; AXGroup "Show as QR Code" 0,0.0,0,2.0; AXHeading "Show as QR Code" 0,-0.2,0.0,0; AXStaticText "Password" 0,-0.2,0,0; AXStaticText "Anyone who sees this code ca" 0,0.1,0,0; AXStaticText "Screenshots and recordings m" 0,0.7,0.0,0; AXStaticText "44 seconds until this window" 0,1.3,0.0,0; AXStaticText "Sharing an image is not avai" 0,1.9,0,0; AXButton "Save Image…" 0.0,2,0,0; AXButton "Share…" 0.0,2,0,0; ....
  - By rule: R1: the shot is 2.0 pt taller (1107 px to 1111 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Share…" already at 0.55 at the base (the app's own dim, taken out), look unchanged.
- dark: the shot's size changed, 920x1107 to 920x1111 px. Against the reference: not compared: sizes differ (reference 920x1167 px, app 920x1107 px) before, not compared: sizes differ (reference 920x1167 px, app 920x1111 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0.0,0,2.0; AXGroup "Show as QR Code" 0,0.0,0,2.0; AXHeading "Show as QR Code" 0,-0.2,0.0,0; AXStaticText "Password" 0,-0.2,0,0; AXStaticText "Anyone who sees this code ca" 0,0.1,0,0; AXStaticText "Screenshots and recordings m" 0,0.7,0.0,0; AXStaticText "44 seconds until this window" 0,1.3,0.0,0; AXStaticText "Sharing an image is not avai" 0,1.9,0,0; AXButton "Save Image…" 0.0,2,0,0; AXButton "Share…" 0.0,2,0,0; ....
  - By rule: R1: the shot is 2.0 pt taller (1107 px to 1111 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Share…" already at 0.55 at the base (the app's own dim, taken out), look unchanged.

### e21-s1-qr-size (proposal)

- light: 22420 pixels changed (16.246 %; 3.008 % by C2's pixel method) in 2 area(s). Against the reference: not compared: sizes differ (reference 920x476 px, app 460x300 px) before, not compared: sizes differ (reference 920x476 px, app 460x300 px) after.
  - Areas: moved: 2 area(s) (AXGroup Show as QR Code d[0, 0, 0, 2]; AXStaticText Anyone who sees this code can read its contents. d[0, 0.9, 0, -0.0]; AXStaticText Make this window larger to show the QR code. d[0, 0.3, 0, 0]).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Show as QR Code" 0,0,0,2; AXStaticText "Make this window larger to s" 0,0.3,0,0; AXStaticText "Anyone who sees this code ca" 0,0.9,0,-0.0; AXStaticText "Screenshots and recordings m" 0,1.5,0,0; AXButton "Save Image…" 0,2,0,0; AXButton "Share…" 0,2,0,0; AXButton "Done" 0,2,0,0.
  - By rule: R2: the disabled Btn(s) "Save Image…", "Share…" already at 0.55 at the base (the app's own dim, taken out), look unchanged; R1: line boxes at the font's real line.
- dark: 31170 pixels changed (22.587 %; 2.928 % by C2's pixel method) in 2 area(s). Against the reference: not compared: sizes differ (reference 920x476 px, app 460x300 px) before, not compared: sizes differ (reference 920x476 px, app 460x300 px) after.
  - Areas: moved: 2 area(s) (AXGroup Show as QR Code d[0, 0, 0, 2]; AXStaticText Anyone who sees this code can read its contents. d[0, 0.9, 0, -0.0]; AXStaticText Make this window larger to show the QR code. d[0, 0.3, 0, 0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Show as QR Code" 0,0,0,2; AXStaticText "Make this window larger to s" 0,0.3,0,0; AXStaticText "Anyone who sees this code ca" 0,0.9,0,-0.0; AXStaticText "Screenshots and recordings m" 0,1.5,0,0; AXButton "Save Image…" 0,2,0,0; AXButton "Share…" 0,2,0,0; AXButton "Done" 0,2,0,0.
  - By rule: R2: the disabled Btn(s) "Save Image…", "Share…" already at 0.55 at the base (the app's own dim, taken out), look unchanged; R1: line boxes at the font's real line.

### e21-s1-qr-entry (proposal)

- light: the shot's size changed, 460x517 to 460x518 px. Against the reference: not compared: sizes differ (reference 920x1036 px, app 460x517 px) before, not compared: sizes differ (reference 920x1036 px, app 460x518 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Show as QR Code" 0,0,0,1; AXHeading "Show as QR Code" 0,-0.1,0.0,0; AXStaticText "Password" 0,-0.1,0,0; AXStaticText "Anyone who sees this code ca" 0,0.2,0,0; AXStaticText "Screenshots and recordings m" 0,0.8,0.0,0; AXButton "Save Image…" 0.0,1,0,0; AXButton "Share…" 0.0,1,0,0; AXButton "Done" 0.0,1,0.0,0.
  - By rule: R1: the shot is 0.5 pt taller (517 px to 518 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Save Image…", "Share…" already at 0.55 at the base (the app's own dim, taken out), look unchanged.
- dark: the shot's size changed, 460x517 to 460x518 px. Against the reference: not compared: sizes differ (reference 920x1036 px, app 460x517 px) before, not compared: sizes differ (reference 920x1036 px, app 460x518 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Show as QR Code" 0,0,0,1; AXHeading "Show as QR Code" 0,-0.1,0.0,0; AXStaticText "Password" 0,-0.1,0,0; AXStaticText "Anyone who sees this code ca" 0,0.2,0,0; AXStaticText "Screenshots and recordings m" 0,0.8,0.0,0; AXButton "Save Image…" 0.0,1,0,0; AXButton "Share…" 0.0,1,0,0; AXButton "Done" 0.0,1,0.0,0.
  - By rule: R1: the shot is 0.5 pt taller (517 px to 518 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Save Image…", "Share…" already at 0.55 at the base (the app's own dim, taken out), look unchanged.

### e22-s1-entry (proposal)

- light: the shot's size changed, 920x832 to 920x836 px. Against the reference: not compared: sizes differ (reference 920x860 px, app 920x832 px) before, not compared: sizes differ (reference 920x860 px, app 920x836 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Encrypt or decrypt a file" 0,0,0,2; AXGroup "Encrypt a File drop target" 0,0,0,1.5; AXStaticText "Drop one file here to encryp" 0.0,0.4,0.0,0; AXStaticText "Images and other files · no " 0,1.1,0,0; AXButton "Choose File to Encrypt…" 0.0,1.5,0.0,0; AXButton "Choose File to Decrypt…" 0,1.5,0,0; AXStaticText "Also in File ▸ Encrypt File…" 0,1.7,0,0; AXButton "Close" 0.0,2,0.0,0.
  - By rule: R1: the shot is 2.0 pt taller (832 px to 836 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 920x832 to 920x836 px. Against the reference: not compared: sizes differ (reference 920x860 px, app 920x832 px) before, not compared: sizes differ (reference 920x860 px, app 920x836 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Encrypt or decrypt a file" 0,0,0,2; AXGroup "Encrypt a File drop target" 0,0,0,1.5; AXStaticText "Drop one file here to encryp" 0.0,0.4,0.0,0; AXStaticText "Images and other files · no " 0,1.1,0,0; AXButton "Choose File to Encrypt…" 0.0,1.5,0.0,0; AXButton "Choose File to Decrypt…" 0,1.5,0,0; AXStaticText "Also in File ▸ Encrypt File…" 0,1.7,0,0; AXButton "Close" 0.0,2,0.0,0.
  - By rule: R1: the shot is 2.0 pt taller (832 px to 836 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e22-s1-encrypt (proposal)

- light: the shot's size changed, 1120x1253 to 1120x1260 px. Against the reference: not compared: sizes differ (reference 1120x1304 px, app 1120x1253 px) before, not compared: sizes differ (reference 1120x1304 px, app 1120x1260 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,3.5; AXGroup "Encrypt File" 0,-0.5,0,3.5; AXHeading "Encrypt File" 0,-0.5,0,0; AXStaticText "Make an encrypted copy. Your" 0,-0.5,0,0; AXStaticText "Mountain photo.jpg, 12.4 MB " 0,-0.5,0,0.5; AXStaticText "Generated passphrase" 0,0.1,0.0,0; AXStaticText "Generated passphrase" 0,0.1,0,-0.1; AXStaticText "10 random words · saved as a" 0,0.4,0,0; AXButton "Choose My Own Passphrase…" 0,0.5,0,0; AXStaticText "Personal · File passphrase ·" 0,1.0,0,0; ....
  - By rule: R1: the shot is 3.5 pt taller (1253 px to 1260 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x1253 to 1120x1260 px. Against the reference: not compared: sizes differ (reference 1120x1304 px, app 1120x1253 px) before, not compared: sizes differ (reference 1120x1304 px, app 1120x1260 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,3.5; AXGroup "Encrypt File" 0,-0.5,0,3.5; AXHeading "Encrypt File" 0,-0.5,0,0; AXStaticText "Make an encrypted copy. Your" 0,-0.5,0,0; AXStaticText "Mountain photo.jpg, 12.4 MB " 0,-0.5,0,0.5; AXStaticText "Generated passphrase" 0,0.1,0.0,0; AXStaticText "Generated passphrase" 0,0.1,0,-0.1; AXStaticText "10 random words · saved as a" 0,0.4,0,0; AXButton "Choose My Own Passphrase…" 0,0.5,0,0; AXStaticText "Personal · File passphrase ·" 0,1.0,0,0; ....
  - By rule: R1: the shot is 3.5 pt taller (1253 px to 1260 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e22-s1-manual (proposal)

- light: 356 pixels changed (0.042 %; 0.014 % by C2's pixel method) in 1 area(s). Against the reference: not compared: sizes differ (reference 1120x816 px, app 1120x748 px) before, not compared: sizes differ (reference 1120x816 px, app 1120x748 px) after.
  - Areas: R3 mark: 1 area(s) (Save as a protected entry in Personal (its row's mark)).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top.
- dark: 376 pixels changed (0.045 %; 0.012 % by C2's pixel method) in 1 area(s). Against the reference: not compared: sizes differ (reference 1120x816 px, app 1120x748 px) before, not compared: sizes differ (reference 1120x816 px, app 1120x748 px) after.
  - Areas: R3 mark: 1 area(s) (Save as a protected entry in Personal (its row's mark)).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top.

### e22-s1-recipients (proposal)

- light: the shot's size changed, 1120x1032 to 1120x1036 px. Against the reference: not compared: sizes differ (reference 1120x1056 px, app 1120x1032 px) before, not compared: sizes differ (reference 1120x1056 px, app 1120x1036 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Encrypt for recipients" 0,0,0,2; AXHeading "Encrypt for recipients" 0,-0.2,0,0; AXStaticText "Check each complete public k" 0,-0.2,0.0,0; AXStaticText "Mountain photo.jpg, 12.4 MB " 0,0,0,0.5; AXStaticText "Recipient · 1" 0,0.5,0,0; AXStaticText "Recipient · 1" 0,0.5,0,-0.1; AXStaticText "Public key · review the full" 0,0.8,0,0; AXButton "Add Recipient…" 0,1,0.0,0; AXMenuButton "Add My File Key…" 0.0,1,0,0; ....
  - By rule: R1: the shot is 2.0 pt taller (1032 px to 1036 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x1032 to 1120x1036 px. Against the reference: not compared: sizes differ (reference 1120x1056 px, app 1120x1032 px) before, not compared: sizes differ (reference 1120x1056 px, app 1120x1036 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Encrypt for recipients" 0,0,0,2; AXHeading "Encrypt for recipients" 0,-0.2,0,0; AXStaticText "Check each complete public k" 0,-0.2,0.0,0; AXStaticText "Mountain photo.jpg, 12.4 MB " 0,0,0,0.5; AXStaticText "Recipient · 1" 0,0.5,0,0; AXStaticText "Recipient · 1" 0,0.5,0,-0.1; AXStaticText "Public key · review the full" 0,0.8,0,0; AXButton "Add Recipient…" 0,1,0.0,0; AXMenuButton "Add My File Key…" 0.0,1,0,0; ....
  - By rule: R1: the shot is 2.0 pt taller (1032 px to 1036 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e22-s1-recipients-quantum (proposal)

- light: the shot's size changed, 1120x1001 to 1120x1004 px. Against the reference: not compared: sizes differ (reference 1120x1024 px, app 1120x1001 px) before, not compared: sizes differ (reference 1120x1024 px, app 1120x1004 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,1.5; AXGroup "Encrypt for recipients" 0,-0.5,0,1.5; AXHeading "Encrypt for recipients" 0,-0.7,0,0; AXStaticText "Check each complete public k" 0,-0.7,0.0,0; AXStaticText "Mountain photo.jpg, 12.4 MB " 0,-0.5,0,0.5; AXStaticText "Recipient · 1" 0,0,0.0,-0.1; AXStaticText "Quantum-safe key · review th" 0,0.2,0.0,0; AXButton "Add Recipient…" 0,0.5,0.0,0; AXMenuButton "Add My File Key…" 0.0,0.5,0,0; AXButton "I checked this key with its " 0,0.5,0,0; ....
  - By rule: R1: the shot is 1.5 pt taller (1001 px to 1004 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x1001 to 1120x1004 px. Against the reference: not compared: sizes differ (reference 1120x1024 px, app 1120x1001 px) before, not compared: sizes differ (reference 1120x1024 px, app 1120x1004 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,1.5; AXGroup "Encrypt for recipients" 0,-0.5,0,1.5; AXHeading "Encrypt for recipients" 0,-0.7,0,0; AXStaticText "Check each complete public k" 0,-0.7,0.0,0; AXStaticText "Mountain photo.jpg, 12.4 MB " 0,-0.5,0,0.5; AXStaticText "Recipient · 1" 0,0,0.0,-0.1; AXStaticText "Quantum-safe key · review th" 0,0.2,0.0,0; AXButton "Add Recipient…" 0,0.5,0.0,0; AXMenuButton "Add My File Key…" 0.0,0.5,0,0; AXButton "I checked this key with its " 0,0.5,0,0; ....
  - By rule: R1: the shot is 1.5 pt taller (1001 px to 1004 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e22-s1-recipients-mixed (proposal)

- light: the shot's size changed, 1120x1375 to 1120x1380 px. Against the reference: not compared: sizes differ (reference 1120x1400 px, app 1120x1375 px) before, not compared: sizes differ (reference 1120x1400 px, app 1120x1380 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,2.5; AXGroup "Encrypt for recipients" 0,-0.5,0,2.5; AXHeading "Encrypt for recipients" 0,-0.7,0,0; AXStaticText "Check each complete public k" 0,-0.7,0.0,0; AXStaticText "Mountain photo.jpg, 12.4 MB " 0,-0.5,0,0.5; AXStaticText "Recipient · 1" 0,-0.1,0,0; AXStaticText "Recipient · 1" 0,0,0.0,-0.1; AXStaticText "Quantum-safe key · review th" 0,0.2,0.0,0; AXStaticText "Recipient · 2" 0,0.5,0,0; AXStaticText "Recipient · 2" 0,0.5,0,0; ....
  - By rule: R1: the shot is 2.5 pt taller (1375 px to 1380 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Encrypt File" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended).
- dark: the shot's size changed, 1120x1375 to 1120x1380 px. Against the reference: not compared: sizes differ (reference 1120x1400 px, app 1120x1375 px) before, not compared: sizes differ (reference 1120x1400 px, app 1120x1380 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,2.5; AXGroup "Encrypt for recipients" 0,-0.5,0,2.5; AXHeading "Encrypt for recipients" 0,-0.7,0,0; AXStaticText "Check each complete public k" 0,-0.7,0.0,0; AXStaticText "Mountain photo.jpg, 12.4 MB " 0,-0.5,0,0.5; AXStaticText "Recipient · 1" 0,-0.1,0,0; AXStaticText "Recipient · 1" 0,0,0.0,-0.1; AXStaticText "Quantum-safe key · review th" 0,0.2,0.0,0; AXStaticText "Recipient · 2" 0,0.5,0,0; AXStaticText "Recipient · 2" 0,0.5,0,0; ....
  - By rule: R1: the shot is 2.5 pt taller (1375 px to 1380 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Encrypt File" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended).

### e22-s1-key (proposal)

- light: the shot's size changed, 1120x898 to 1120x900 px. Against the reference: not compared: sizes differ (reference 1120x900 px, app 1120x898 px) before, 0.57 % (0.57 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Create a file key" 0,0,0,1; AXTextField "Entry title" 2,0,-2,0; AXStaticText "Save in" 0,0,0,-0.1; AXStaticText "The public recipient will be" 0,0.2,0,0.5; AXButton "Cancel" 0,1,0.0,0; AXButton "Create File Key" 0.0,1,0.0,0.
  - By rule: R1: the shot is 1.0 pt taller (898 px to 900 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R3: PlainField text start, 2 pt further right ("Entry title").
- dark: the shot's size changed, 1120x898 to 1120x900 px. Against the reference: not compared: sizes differ (reference 1120x900 px, app 1120x898 px) before, 0.56 % (0.56 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Create a file key" 0,0,0,1; AXTextField "Entry title" 2,0,-2,0; AXStaticText "Save in" 0,0,0,-0.1; AXStaticText "The public recipient will be" 0,0.2,0,0.5; AXButton "Cancel" 0,1,0.0,0; AXButton "Create File Key" 0.0,1,0.0,0.
  - By rule: R1: the shot is 1.0 pt taller (898 px to 900 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R3: PlainField text start, 2 pt further right ("Entry title").

### e22-s1-decrypt (proposal)

- light: the shot's size changed, 1120x1196 to 1120x1200 px. Against the reference: not compared: sizes differ (reference 1120x1220 px, app 1120x1196 px) before, not compared: sizes differ (reference 1120x1220 px, app 1120x1200 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Decrypt File" 0,0,0,2; AXHeading "Decrypt File" 0,-0.2,0.0,0; AXStaticText "Save a readable file from La" 0,-0.2,0.0,0; AXStaticText "Mountain photo.jpg.age" 0,-0.2,0.0,0; AXStaticText "Native password, hybrid and " 0,0.2,0,0.0; AXGroup "Credential mode" 0,0.5,0,0; AXButton "Passphrase" 0,0.5,0,0; AXButton "File Key" 0,0.5,0,0; AXStaticText "Passphrase" 0,0.5,0,0; ....
  - By rule: R1: the shot is 2.0 pt taller (1196 px to 1200 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x1196 to 1120x1200 px. Against the reference: not compared: sizes differ (reference 1120x1220 px, app 1120x1196 px) before, not compared: sizes differ (reference 1120x1220 px, app 1120x1200 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Decrypt File" 0,0,0,2; AXHeading "Decrypt File" 0,-0.2,0.0,0; AXStaticText "Save a readable file from La" 0,-0.2,0.0,0; AXStaticText "Mountain photo.jpg.age" 0,-0.2,0.0,0; AXStaticText "Native password, hybrid and " 0,0.2,0,0.0; AXGroup "Credential mode" 0,0.5,0,0; AXButton "Passphrase" 0,0.5,0,0; AXButton "File Key" 0,0.5,0,0; AXStaticText "Passphrase" 0,0.5,0,0; ....
  - By rule: R1: the shot is 2.0 pt taller (1196 px to 1200 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e22-s1-progress (proposal)

- light: the shot's size changed, 1120x720 to 1120x724 px. Against the reference: not compared: sizes differ (reference 1120x736 px, app 1120x720 px) before, not compared: sizes differ (reference 1120x736 px, app 1120x724 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Checking the whole file" 0,0,0,2; AXHeading "Checking the whole file" 0,-0.2,0,0; AXStaticText "Nothing readable is saved un" 0,-0.2,0,0; AXStaticText "2.48 GB of 4 GB checked" 0,0.2,0.0,0; AXStaticText "✓ Preparing encrypted copy" 0,0.5,0,0; AXStaticText "Checking the whole file" 0,0.5,0.0,0; AXStaticText "Next: Saving readable file" 0,0.8,0,0; AXStaticText "Cancel stops this operation." 0,1.3,0.0,0.5; AXButton "Cancel" 0.0,2,0.0,0.
  - By rule: R1: the shot is 2.0 pt taller (720 px to 724 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x720 to 1120x724 px. Against the reference: not compared: sizes differ (reference 1120x736 px, app 1120x720 px) before, not compared: sizes differ (reference 1120x736 px, app 1120x724 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Checking the whole file" 0,0,0,2; AXHeading "Checking the whole file" 0,-0.2,0,0; AXStaticText "Nothing readable is saved un" 0,-0.2,0,0; AXStaticText "2.48 GB of 4 GB checked" 0,0.2,0.0,0; AXStaticText "✓ Preparing encrypted copy" 0,0.5,0,0; AXStaticText "Checking the whole file" 0,0.5,0.0,0; AXStaticText "Next: Saving readable file" 0,0.8,0,0; AXStaticText "Cancel stops this operation." 0,1.3,0.0,0.5; AXButton "Cancel" 0.0,2,0.0,0.
  - By rule: R1: the shot is 2.0 pt taller (720 px to 724 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e22-s1-complete (proposal)

- light: the shot's size changed, 1120x523 to 1120x524 px. Against the reference: not compared: sizes differ (reference 1120x524 px, app 1120x523 px) before, 0.87 % (0.87 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Readable file saved" 0,-0.5,0,0.5; AXHeading "Readable file saved" 0,-0.5,0,0; AXStaticText "Your encrypted source is unc" 0,-0.5,0.0,0; AXStaticText "Saved to" 0,-0.5,0.0,0; AXStaticText "Saved to" 0,-0.5,0.0,-0.1; AXStaticText "The saved file is not encryp" 0,-0.2,0.0,0.
  - By rule: R1: the shot is 0.5 pt taller (523 px to 524 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x523 to 1120x524 px. Against the reference: not compared: sizes differ (reference 1120x524 px, app 1120x523 px) before, 0.86 % (0.86 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Readable file saved" 0,-0.5,0,0.5; AXHeading "Readable file saved" 0,-0.5,0,0; AXStaticText "Your encrypted source is unc" 0,-0.5,0.0,0; AXStaticText "Saved to" 0,-0.5,0.0,0; AXStaticText "Saved to" 0,-0.5,0.0,-0.1; AXStaticText "The saved file is not encryp" 0,-0.2,0.0,0.
  - By rule: R1: the shot is 0.5 pt taller (523 px to 524 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e22-s1-error (proposal)

- light: the shot's size changed, 1120x434 to 1120x436 px. Against the reference: not compared: sizes differ (reference 1120x404 px, app 1120x434 px) before, not compared: sizes differ (reference 1120x404 px, app 1120x436 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "This file could not be decry" 0,0,0,1; AXStaticText "No readable file was saved. " 0,0.2,0,0.5; AXButton "Cancel" 0.0,1,0.0,0; AXButton "Try Again" 0,1,0,0.
  - By rule: R1: the shot is 1.0 pt taller (434 px to 436 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x434 to 1120x436 px. Against the reference: not compared: sizes differ (reference 1120x404 px, app 1120x434 px) before, not compared: sizes differ (reference 1120x404 px, app 1120x436 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "This file could not be decry" 0,0,0,1; AXStaticText "No readable file was saved. " 0,0.2,0,0.5; AXButton "Cancel" 0.0,1,0.0,0; AXButton "Try Again" 0,1,0,0.
  - By rule: R1: the shot is 1.0 pt taller (434 px to 436 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e22-s1-collision (proposal)

- light: the shot's size changed, 1120x523 to 1120x524 px. Against the reference: not compared: sizes differ (reference 1120x524 px, app 1120x523 px) before, 0.69 % (0.69 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Choose a different name" 0,-0.5,0,0.5; AXHeading "Choose a different name" 0,-0.5,0.0,0; AXStaticText "A file already exists with t" 0,-0.5,0,0; AXStaticText "Existing name" 0,-0.5,0,0; AXStaticText "Existing name" 0,-0.5,0.0,-0.1; AXStaticText "The existing file has not be" 0,-0.2,0.0,0.
  - By rule: R1: the shot is 0.5 pt taller (523 px to 524 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x523 to 1120x524 px. Against the reference: not compared: sizes differ (reference 1120x524 px, app 1120x523 px) before, 0.69 % (0.69 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Choose a different name" 0,-0.5,0,0.5; AXHeading "Choose a different name" 0,-0.5,0.0,0; AXStaticText "A file already exists with t" 0,-0.5,0,0; AXStaticText "Existing name" 0,-0.5,0,0; AXStaticText "Existing name" 0,-0.5,0.0,-0.1; AXStaticText "The existing file has not be" 0,-0.2,0.0,0.
  - By rule: R1: the shot is 0.5 pt taller (523 px to 524 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e22-s1-cleanup (proposal)

- light: the shot's size changed, 1120x594 to 1120x596 px. Against the reference: not compared: sizes differ (reference 1120x596 px, app 1120x594 px) before, 0.91 % (0.91 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Check the destination" 0,0,0,1; AXStaticText "Chosen destination" 0,0,0.0,-0.1; AXStaticText "The source is unchanged. Sav" 0,0.2,0.0,0.5; AXButton "Done" 0.0,1,0.0,0.
  - By rule: R1: the shot is 1.0 pt taller (594 px to 596 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x594 to 1120x596 px. Against the reference: not compared: sizes differ (reference 1120x596 px, app 1120x594 px) before, 0.89 % (0.89 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Check the destination" 0,0,0,1; AXStaticText "Chosen destination" 0,0,0.0,-0.1; AXStaticText "The source is unchanged. Sav" 0,0.2,0.0,0.5; AXButton "Done" 0.0,1,0.0,0.
  - By rule: R1: the shot is 1.0 pt taller (594 px to 596 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e22-s1-locked (proposal)

- light: the shot's size changed, 1120x474 to 1120x476 px. Against the reference: not compared: sizes differ (reference 1120x444 px, app 1120x474 px) before, not compared: sizes differ (reference 1120x444 px, app 1120x476 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Unlock to save a passphrase" 0,0,0,1; AXStaticText "Unlock a writable vault, or " 0,0.2,0.0,0.5; AXButton "Cancel" 0.0,1,0.0,0; AXButton "Unlock Vault…" 0,1,0,0.
  - By rule: R1: the shot is 1.0 pt taller (474 px to 476 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x474 to 1120x476 px. Against the reference: not compared: sizes differ (reference 1120x444 px, app 1120x474 px) before, not compared: sizes differ (reference 1120x444 px, app 1120x476 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Unlock to save a passphrase" 0,0,0,1; AXStaticText "Unlock a writable vault, or " 0,0.2,0.0,0.5; AXButton "Cancel" 0.0,1,0.0,0; AXButton "Unlock Vault…" 0,1,0,0.
  - By rule: R1: the shot is 1.0 pt taller (474 px to 476 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e22-s1-weak (proposal)

- light: the shot's size changed, 1120x403 to 1120x404 px. Against the reference: not compared: sizes differ (reference 1120x372 px, app 1120x403 px) before, not compared: sizes differ (reference 1120x372 px, app 1120x404 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "This file uses a low passphr" 0,-0.5,0,0.5; AXHeading "This file uses a low passphr" 0,-0.5,0,0; AXStaticText "Only save its contents if yo" 0,-0.5,0,0; AXStaticText "The saved file is not encryp" 0,-0.2,0.0,0.
  - By rule: R1: the shot is 0.5 pt taller (403 px to 404 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x403 to 1120x404 px. Against the reference: not compared: sizes differ (reference 1120x372 px, app 1120x403 px) before, not compared: sizes differ (reference 1120x372 px, app 1120x404 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "This file uses a low passphr" 0,-0.5,0,0.5; AXHeading "This file uses a low passphr" 0,-0.5,0,0; AXStaticText "Only save its contents if yo" 0,-0.5,0,0; AXStaticText "The saved file is not encryp" 0,-0.2,0.0,0.
  - By rule: R1: the shot is 0.5 pt taller (403 px to 404 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e22-s1-unprotected (proposal)

- light: the shot's size changed, 1120x403 to 1120x404 px. Against the reference: not compared: sizes differ (reference 1120x372 px, app 1120x403 px) before, not compared: sizes differ (reference 1120x372 px, app 1120x404 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "This disk cannot keep a decr" 0,-0.5,0,0.5; AXHeading "This disk cannot keep a decr" 0,-0.5,0,0; AXStaticText "Anyone who can use this disk" 0,-0.5,0.0,0; AXStaticText "The saved file is not encryp" 0,-0.2,0,0.
  - By rule: R1: the shot is 0.5 pt taller (403 px to 404 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x403 to 1120x404 px. Against the reference: not compared: sizes differ (reference 1120x372 px, app 1120x403 px) before, not compared: sizes differ (reference 1120x372 px, app 1120x404 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "This disk cannot keep a decr" 0,-0.5,0,0.5; AXHeading "This disk cannot keep a decr" 0,-0.5,0,0; AXStaticText "Anyone who can use this disk" 0,-0.5,0.0,0; AXStaticText "The saved file is not encryp" 0,-0.2,0,0.
  - By rule: R1: the shot is 0.5 pt taller (403 px to 404 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e23-s1-own (proposal)

- light: the shot's size changed, 1120x943 to 1120x948 px. Against the reference: not compared: sizes differ (reference 1120x1080 px, app 1120x943 px) before, not compared: sizes differ (reference 1120x1080 px, app 1120x948 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,2.5; AXGroup "Choose the folder password" 0,-0.5,0,2.5; AXHeading "Choose the folder password" 0,-0.7,0.0,0; AXStaticText "A long, unique password prot" 0,-0.7,0,0; AXGroup "Password source" 0,-0.5,0.0,0; AXButton "Own Password" 0,-0.5,0.0,0; AXButton "Generate and Save in Vault" 0.0,-0.5,0,0; AXStaticText "Password" 0,-0.7,0,0; AXTextField "Password" 0,-0.5,0,0; AXStaticText "9 characters · Weak · choose" 0,-0.4,0,0; ....
  - By rule: R1: the shot is 2.5 pt taller (943 px to 948 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x943 to 1120x948 px. Against the reference: not compared: sizes differ (reference 1120x1080 px, app 1120x943 px) before, not compared: sizes differ (reference 1120x1080 px, app 1120x948 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,2.5; AXGroup "Choose the folder password" 0,-0.5,0,2.5; AXHeading "Choose the folder password" 0,-0.7,0.0,0; AXStaticText "A long, unique password prot" 0,-0.7,0,0; AXGroup "Password source" 0,-0.5,0.0,0; AXButton "Own Password" 0,-0.5,0.0,0; AXButton "Generate and Save in Vault" 0.0,-0.5,0,0; AXStaticText "Password" 0,-0.7,0,0; AXTextField "Password" 0,-0.5,0,0; AXStaticText "9 characters · Weak · choose" 0,-0.4,0,0; ....
  - By rule: R1: the shot is 2.5 pt taller (943 px to 948 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e23-s1-weak (proposal)

- light: the shot's size changed, 1120x561 to 1120x562 px. Against the reference: not compared: sizes differ (reference 1120x528 px, app 1120x561 px) before, not compared: sizes differ (reference 1120x528 px, app 1120x562 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Use this password?" 0,-0.5,0,0.5; AXHeading "Use this password?" 0,-0.5,0.0,0; AXStaticText "This password may be easy to" 0,-0.5,0.0,0; AXStaticText "Choose a longer password, or" 0,-0.5,0,0; AXStaticText "The passwords must match. Re" 0,-0.2,0.0,0.
  - By rule: R1: the shot is 0.5 pt taller (561 px to 562 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x561 to 1120x562 px. Against the reference: not compared: sizes differ (reference 1120x528 px, app 1120x561 px) before, not compared: sizes differ (reference 1120x528 px, app 1120x562 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Use this password?" 0,-0.5,0,0.5; AXHeading "Use this password?" 0,-0.5,0.0,0; AXStaticText "This password may be easy to" 0,-0.5,0.0,0; AXStaticText "Choose a longer password, or" 0,-0.5,0,0; AXStaticText "The passwords must match. Re" 0,-0.2,0.0,0.
  - By rule: R1: the shot is 0.5 pt taller (561 px to 562 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e23-s1-unlock (proposal)

- light: the shot's size changed, 1120x717 to 1120x720 px. Against the reference: not compared: sizes differ (reference 1120x720 px, app 1120x717 px) before, 3.2 % (3.2 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,1.5; AXGroup "Unlock Encrypted Folder" 0,-0.5,0,1.5; AXHeading "Unlock Encrypted Folder" 0,-0.6,0.0,0; AXStaticText "Trips · selected storage fol" 0,-0.6,0.0,0; AXStaticText "Folder password" 0,-0.6,0,0; AXTextField "Folder password" 0,-0.5,0,0; AXButton "Choose from Vault…" 0,-0.5,0.0,0; AXStaticText "Works with your password vau" 0,-0.3,0,0; AXStaticText "Names and file contents are " 0,0.3,0.0,0.5; AXButton "Cancel" 0.0,1,0.0,0; ....
  - By rule: R1: the shot is 1.5 pt taller (717 px to 720 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Unlock Folder" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended).
- dark: the shot's size changed, 1120x717 to 1120x720 px. Against the reference: not compared: sizes differ (reference 1120x720 px, app 1120x717 px) before, 3.14 % (3.14 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,1.5; AXGroup "Unlock Encrypted Folder" 0,-0.5,0,1.5; AXHeading "Unlock Encrypted Folder" 0,-0.6,0.0,0; AXStaticText "Trips · selected storage fol" 0,-0.6,0.0,0; AXStaticText "Folder password" 0,-0.6,0,0; AXTextField "Folder password" 0,-0.5,0,0; AXButton "Choose from Vault…" 0,-0.5,0.0,0; AXStaticText "Works with your password vau" 0,-0.3,0,0; AXStaticText "Names and file contents are " 0,0.3,0.0,0.5; AXButton "Cancel" 0.0,1,0.0,0; ....
  - By rule: R1: the shot is 1.5 pt taller (717 px to 720 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Unlock Folder" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended).

### e23-s1-vault (proposal)

- light: the shot's size changed, 1120x702 to 1120x704 px. Against the reference: not compared: sizes differ (reference 1120x804 px, app 1120x702 px) before, not compared: sizes differ (reference 1120x804 px, app 1120x704 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Choose a saved folder passwo" 0,0,0,1; AXStaticText "Vault and entry" 0,0,0.0,-0.1; AXStaticText "Protected field" 0,0,0.0,-0.1; AXStaticText "The selected password is use" 0,0.2,0,0.5; AXButton "Cancel" 0,1,0.0,0; AXButton "Use Selected Password" 0.0,1,0.0,0.
  - By rule: R1: the shot is 1.0 pt taller (702 px to 704 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x702 to 1120x704 px. Against the reference: not compared: sizes differ (reference 1120x804 px, app 1120x702 px) before, not compared: sizes differ (reference 1120x804 px, app 1120x704 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Choose a saved folder passwo" 0,0,0,1; AXStaticText "Vault and entry" 0,0,0.0,-0.1; AXStaticText "Protected field" 0,0,0.0,-0.1; AXStaticText "The selected password is use" 0,0.2,0,0.5; AXButton "Cancel" 0,1,0.0,0; AXButton "Use Selected Password" 0.0,1,0.0,0.
  - By rule: R1: the shot is 1.0 pt taller (702 px to 704 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e23-s1-list (proposal)

- light: 22039 pixels changed (0.928 %; 0.22 % by C2's pixel method) in 3 area(s). Against the reference: 2.87 % (2.82 %) before, 2.87 % (2.82 %) after.
  - Areas: R2 disabled Btn: 2 area(s) (Up; Review Recovery…); moved: 2 area(s) (AXStaticText Names and file contents are encrypted. File coun d[0, 0.3, 0, 0.5]; AXButton Details… d[0, 1, 0.0, 0]; AXButton Review Recovery… d[0.0, 1, 0, 0]).
  - Moved or resized (x, y, w, h in pt, after minus base): AXStaticText "Names and file contents are " 0,0.3,0,0.5; AXButton "Details…" 0,1,0.0,0; AXButton "Review Recovery…" 0.0,1,0,0.
  - By rule: R2: the disabled Btn(s) "Up", "Review Recovery…" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended); R1: line boxes at the font's real line.
- dark: 22539 pixels changed (0.949 %; 0.202 % by C2's pixel method) in 3 area(s). Against the reference: 2.4 % (2.35 %) before, 2.39 % (2.35 %) after.
  - Areas: R2 disabled Btn: 2 area(s) (Up; Review Recovery…); moved: 2 area(s) (AXStaticText Names and file contents are encrypted. File coun d[0, 0.3, 0, 0.5]; AXButton Details… d[0, 1, 0.0, 0]; AXButton Review Recovery… d[0.0, 1, 0, 0]).
  - Moved or resized (x, y, w, h in pt, after minus base): AXStaticText "Names and file contents are " 0,0.3,0,0.5; AXButton "Details…" 0,1,0.0,0; AXButton "Review Recovery…" 0.0,1,0,0.
  - By rule: R2: the disabled Btn(s) "Up", "Review Recovery…" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended); R1: line boxes at the font's real line.

### e23-s1-empty (proposal)

- light: 53937 pixels changed (2.27 %; 0.838 % by C2's pixel method) in 8 area(s). Against the reference: 1.79 % (1.74 %) before, 2.01 % (1.96 %) after.
  - Areas: R2 disabled Btn: 3 area(s) (Up; Review Recovery…; Delete…; ...); moved: 6 area(s) (AXButton Choose Files… d[0.0, 1.5, 0, 0]; AXGroup Add Files drop target d[0.0, 0, -0.0, 1.5]; AXHeading Add your first files d[0, 0.4, 0, -0.0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Add Files drop target" 0.0,0,-0.0,1.5; AXHeading "Add your first files" 0,0.4,0,-0.0; AXStaticText "Drop files here. Originals s" 0.0,1.1,0.0,0; AXButton "Choose Files…" 0.0,1.5,0,0; AXStaticText "Names and file contents are " 0,1.7,0,0.5; AXButton "Details…" 0,2.5,0.0,0; AXButton "Review Recovery…" 0.0,2.5,0,0.
  - By rule: R2: the disabled Btn(s) "Up", "Open", "Save Out…", "Rename…", "Delete…", "Review Recovery…" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended); R1: line boxes at the font's real line.
- dark: 54996 pixels changed (2.315 %; 0.608 % by C2's pixel method) in 8 area(s). Against the reference: 1.52 % (1.48 %) before, 1.69 % (1.65 %) after.
  - Areas: R2 disabled Btn: 3 area(s) (Up; Review Recovery…; Delete…; ...); moved: 6 area(s) (AXButton Choose Files… d[0.0, 1.5, 0, 0]; AXGroup Add Files drop target d[0.0, 0, -0.0, 1.5]; AXHeading Add your first files d[0, 0.4, 0, -0.0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Add Files drop target" 0.0,0,-0.0,1.5; AXHeading "Add your first files" 0,0.4,0,-0.0; AXStaticText "Drop files here. Originals s" 0.0,1.1,0.0,0; AXButton "Choose Files…" 0.0,1.5,0,0; AXStaticText "Names and file contents are " 0,1.7,0,0.5; AXButton "Details…" 0,2.5,0.0,0; AXButton "Review Recovery…" 0.0,2.5,0,0.
  - By rule: R2: the disabled Btn(s) "Up", "Open", "Save Out…", "Rename…", "Delete…", "Review Recovery…" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended); R1: line boxes at the font's real line.

### e23-s1-add (proposal)

- light: the shot's size changed, 1120x1052 to 1120x1054 px. Against the reference: not compared: sizes differ (reference 1120x1032 px, app 1120x1052 px) before, not compared: sizes differ (reference 1120x1032 px, app 1120x1054 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Add files to Trips" 0,0,0,1; AXHeading "Add files to Trips" 0,-0.1,0,0; AXStaticText "Drop files into this window," 0,-0.1,0.0,0; AXStaticText "Drop files here" 0.0,-0.1,0,0; AXStaticText "No links, packages or specia" 0.0,0.2,0.0,0; AXButton "Choose Files…" 0.0,0.5,0,0; AXStaticText "Add to" 0,0.5,0.0,0; AXStaticText "Add to" 0,0.5,0,0; AXStaticText "3 files · 249 bytes · origin" 0,0.8,0.0,0; ....
  - By rule: R1: the shot is 1.0 pt taller (1052 px to 1054 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Add Encrypted Copies" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended).
- dark: the shot's size changed, 1120x1052 to 1120x1054 px. Against the reference: not compared: sizes differ (reference 1120x1032 px, app 1120x1052 px) before, not compared: sizes differ (reference 1120x1032 px, app 1120x1054 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Add files to Trips" 0,0,0,1; AXHeading "Add files to Trips" 0,-0.1,0,0; AXStaticText "Drop files into this window," 0,-0.1,0.0,0; AXStaticText "Drop files here" 0.0,-0.1,0,0; AXStaticText "No links, packages or specia" 0.0,0.2,0.0,0; AXButton "Choose Files…" 0.0,0.5,0,0; AXStaticText "Add to" 0,0.5,0.0,0; AXStaticText "Add to" 0,0.5,0,0; AXStaticText "3 files · 249 bytes · origin" 0,0.8,0.0,0; ....
  - By rule: R1: the shot is 1.0 pt taller (1052 px to 1054 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Add Encrypted Copies" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended).

### e23-s1-open (proposal)

- light: the shot's size changed, 1120x773 to 1120x776 px. Against the reference: not compared: sizes differ (reference 1120x796 px, app 1120x773 px) before, not compared: sizes differ (reference 1120x796 px, app 1120x776 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,1.5; AXGroup "Open in Larsal" 0,-0.5,0,1.5; AXHeading "Open in Larsal" 0,-0.6,0,0; AXStaticText "View the selected file insid" 0,-0.6,0,0; AXStaticText "Travel notes.txt" 0,-0.6,0,0; AXStaticText "83 bytes · Trips" 0,-0.6,0,0; AXStaticText "No readable disk copy is cre" 0,-0.5,0,0; AXStaticText "Text, images and PDF pages h" 0,-0.3,0,0.5; AXStaticText "Anyone who can see or captur" 0,0.8,0.0,0; AXButton "Cancel" 0.0,1,0.0,0; ....
  - By rule: R1: the shot is 1.5 pt taller (773 px to 776 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x773 to 1120x776 px. Against the reference: not compared: sizes differ (reference 1120x796 px, app 1120x773 px) before, not compared: sizes differ (reference 1120x796 px, app 1120x776 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,1.5; AXGroup "Open in Larsal" 0,-0.5,0,1.5; AXHeading "Open in Larsal" 0,-0.6,0,0; AXStaticText "View the selected file insid" 0,-0.6,0,0; AXStaticText "Travel notes.txt" 0,-0.6,0,0; AXStaticText "83 bytes · Trips" 0,-0.6,0,0; AXStaticText "No readable disk copy is cre" 0,-0.5,0,0; AXStaticText "Text, images and PDF pages h" 0,-0.3,0,0.5; AXStaticText "Anyone who can see or captur" 0,0.8,0.0,0; AXButton "Cancel" 0.0,1,0.0,0; ....
  - By rule: R1: the shot is 1.5 pt taller (773 px to 776 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e23-s1-opened (proposal)

- light: the shot's size changed, 1120x946 to 1120x948 px. Against the reference: not compared: sizes differ (reference 1120x920 px, app 1120x946 px) before, not compared: sizes differ (reference 1120x920 px, app 1120x948 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Travel notes.txt" 0,0,0,1; AXStaticText "page 1 · original bytes unch" 0,0.1,0.0,0; AXButton "Previous Page" 0,0.5,0.0,0; AXButton "Next Page" 0.0,0.5,0,0; AXButton "View Bytes…" 0.0,0.5,0.0,0; AXStaticText "No readable disk copy. Close" 0,0.7,0,0; AXButton "Lock Folder" 0,1,0,0; AXButton "Save Out…" 0,1,0.0,0; AXButton "Close File" 0.0,1,0.0,0.
  - By rule: R1: the shot is 1.0 pt taller (946 px to 948 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Previous Page", "Next Page" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended).
- dark: the shot's size changed, 1120x946 to 1120x948 px. Against the reference: not compared: sizes differ (reference 1120x920 px, app 1120x946 px) before, not compared: sizes differ (reference 1120x920 px, app 1120x948 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Travel notes.txt" 0,0,0,1; AXStaticText "page 1 · original bytes unch" 0,0.1,0.0,0; AXButton "Previous Page" 0,0.5,0.0,0; AXButton "Next Page" 0.0,0.5,0,0; AXButton "View Bytes…" 0.0,0.5,0.0,0; AXStaticText "No readable disk copy. Close" 0,0.7,0,0; AXButton "Lock Folder" 0,1,0,0; AXButton "Save Out…" 0,1,0.0,0; AXButton "Close File" 0.0,1,0.0,0.
  - By rule: R1: the shot is 1.0 pt taller (946 px to 948 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Previous Page", "Next Page" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended).

### e23-s1-details (proposal)

- light: the shot's size changed, 1120x801 to 1120x808 px. Against the reference: not compared: sizes differ (reference 1120x744 px, app 1120x801 px) before, not compared: sizes differ (reference 1120x744 px, app 1120x808 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,3.5; AXGroup "What this folder protects" 0,-0.5,0,3.5; AXHeading "What this folder protects" 0,-0.7,0.0,0; AXStaticText "Names and file contents are " 0,-0.7,0.0,0; AXStaticText "Storage can see file counts," 0,-0.5,0,0; AXStaticText "An old valid file or another" 0,-0.3,0.0,0.5; AXStaticText "Larsal keeps observed confli" 0,0.8,0.0,0.5; AXStaticText "Open stays in Larsal without" 0,1.8,0.0,1; AXButton "Done" 0.0,3,0.0,0.
  - By rule: R1: the shot is 3.5 pt taller (801 px to 808 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x801 to 1120x808 px. Against the reference: not compared: sizes differ (reference 1120x744 px, app 1120x801 px) before, not compared: sizes differ (reference 1120x744 px, app 1120x808 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,3.5; AXGroup "What this folder protects" 0,-0.5,0,3.5; AXHeading "What this folder protects" 0,-0.7,0.0,0; AXStaticText "Names and file contents are " 0,-0.7,0.0,0; AXStaticText "Storage can see file counts," 0,-0.5,0,0; AXStaticText "An old valid file or another" 0,-0.3,0.0,0.5; AXStaticText "Larsal keeps observed confli" 0,0.8,0.0,0.5; AXStaticText "Open stays in Larsal without" 0,1.8,0.0,1; AXButton "Done" 0.0,3,0.0,0.
  - By rule: R1: the shot is 3.5 pt taller (801 px to 808 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e23-s1-saveout (proposal)

- light: the shot's size changed, 1120x927 to 1120x928 px. Against the reference: not compared: sizes differ (reference 1120x944 px, app 1120x927 px) before, not compared: sizes differ (reference 1120x944 px, app 1120x928 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Save Out a Readable Copy" 0,-0.5,0,0.5; AXHeading "Save Out a Readable Copy" 0,-0.5,0,0; AXStaticText "This saved copy is not encry" 0,-0.5,0,0; AXStaticText "Travel notes.txt" 0,-0.5,0,0; AXStaticText "83 bytes · Trips" 0,-0.5,0,0; AXStaticText "Save as" 0,-0.5,0.0,0; AXStaticText "Save as" 0,-0.5,0.0,-0.1; AXStaticText "Destination" 0,-0.5,0.0,0; AXStaticText "Destination" 0,-0.5,0,-0.0; ....
  - By rule: R1: the shot is 0.5 pt taller (927 px to 928 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Save Readable Copy" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended).
- dark: the shot's size changed, 1120x927 to 1120x928 px. Against the reference: not compared: sizes differ (reference 1120x944 px, app 1120x927 px) before, not compared: sizes differ (reference 1120x944 px, app 1120x928 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Save Out a Readable Copy" 0,-0.5,0,0.5; AXHeading "Save Out a Readable Copy" 0,-0.5,0,0; AXStaticText "This saved copy is not encry" 0,-0.5,0,0; AXStaticText "Travel notes.txt" 0,-0.5,0,0; AXStaticText "83 bytes · Trips" 0,-0.5,0,0; AXStaticText "Save as" 0,-0.5,0.0,0; AXStaticText "Save as" 0,-0.5,0.0,-0.1; AXStaticText "Destination" 0,-0.5,0.0,0; AXStaticText "Destination" 0,-0.5,0,-0.0; ....
  - By rule: R1: the shot is 0.5 pt taller (927 px to 928 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Save Readable Copy" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended).

### e23-s1-rename (proposal)

- light: the shot's size changed, 1120x551 to 1120x552 px. Against the reference: not compared: sizes differ (reference 1120x524 px, app 1120x551 px) before, not compared: sizes differ (reference 1120x524 px, app 1120x552 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Rename File or Folder" 0,-0.5,0,0.5; AXHeading "Rename File or Folder" 0,-0.5,0,0; AXStaticText "The encrypted contents stay " 0,-0.5,0,0; AXStaticText "New name" 0,-0.5,0.0,0; AXTextField "New name" 2,-0.5,-2,0; AXStaticText "Names are checked for this d" 0,-0.2,0,0.
  - By rule: R1: the shot is 0.5 pt taller (551 px to 552 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R3: PlainField text start, 2 pt further right ("New name").
- dark: the shot's size changed, 1120x551 to 1120x552 px. Against the reference: not compared: sizes differ (reference 1120x524 px, app 1120x551 px) before, not compared: sizes differ (reference 1120x524 px, app 1120x552 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Rename File or Folder" 0,-0.5,0,0.5; AXHeading "Rename File or Folder" 0,-0.5,0,0; AXStaticText "The encrypted contents stay " 0,-0.5,0,0; AXStaticText "New name" 0,-0.5,0.0,0; AXTextField "New name" 2,-0.5,-2,0; AXStaticText "Names are checked for this d" 0,-0.2,0,0.
  - By rule: R1: the shot is 0.5 pt taller (551 px to 552 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R3: PlainField text start, 2 pt further right ("New name").

### e23-s1-delete (proposal)

- light: the shot's size changed, 1120x559 to 1120x560 px. Against the reference: not compared: sizes differ (reference 1120x524 px, app 1120x559 px) before, not compared: sizes differ (reference 1120x524 px, app 1120x560 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Delete selected items?" 0,-0.5,0,0.5; AXHeading "Delete selected items?" 0,-0.5,0,0; AXStaticText "Remove 1 file, “Travel notes" 0,-0.5,0,0; AXStaticText "Encrypted recovery copies ar" 0,-0.5,0,0; AXStaticText "Changed items stop deletion " 0,-0.2,0,0.
  - By rule: R1: the shot is 0.5 pt taller (559 px to 560 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x559 to 1120x560 px. Against the reference: not compared: sizes differ (reference 1120x524 px, app 1120x559 px) before, not compared: sizes differ (reference 1120x524 px, app 1120x560 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Delete selected items?" 0,-0.5,0,0.5; AXHeading "Delete selected items?" 0,-0.5,0,0; AXStaticText "Remove 1 file, “Travel notes" 0,-0.5,0,0; AXStaticText "Encrypted recovery copies ar" 0,-0.5,0,0; AXStaticText "Changed items stop deletion " 0,-0.2,0,0.
  - By rule: R1: the shot is 0.5 pt taller (559 px to 560 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e23-s1-progress (proposal)

- light: the shot's size changed, 1120x576 to 1120x578 px. Against the reference: not compared: sizes differ (reference 1120x612 px, app 1120x576 px) before, not compared: sizes differ (reference 1120x612 px, app 1120x578 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Checking file" 0,0,0,1; AXHeading "Checking file" 0,-0.1,0,0; AXStaticText "Preparing the selected file " 0,-0.1,0.0,0; AXStaticText "2.48 GB of 4 GB checked" 0,0.2,0.0,0; AXStaticText "Preparing encrypted copy → C" 0,0.5,0,0; AXStaticText "Cancel revokes new work; an " 0,0.8,0,0; AXButton "Cancel" 0.0,1,0.0,0.
  - By rule: R1: the shot is 1.0 pt taller (576 px to 578 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x576 to 1120x578 px. Against the reference: not compared: sizes differ (reference 1120x612 px, app 1120x576 px) before, not compared: sizes differ (reference 1120x612 px, app 1120x578 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Checking file" 0,0,0,1; AXHeading "Checking file" 0,-0.1,0,0; AXStaticText "Preparing the selected file " 0,-0.1,0.0,0; AXStaticText "2.48 GB of 4 GB checked" 0,0.2,0.0,0; AXStaticText "Preparing encrypted copy → C" 0,0.5,0,0; AXStaticText "Cancel revokes new work; an " 0,0.8,0,0; AXButton "Cancel" 0.0,1,0.0,0.
  - By rule: R1: the shot is 1.0 pt taller (576 px to 578 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e23-s1-error (proposal)

- light: the shot's size changed, 1120x503 to 1120x504 px. Against the reference: not compared: sizes differ (reference 1120x472 px, app 1120x503 px) before, not compared: sizes differ (reference 1120x472 px, app 1120x504 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "This encrypted folder or fil" 0,-0.5,0,0.5; AXHeading "This encrypted folder or fil" 0,-0.5,0,0; AXStaticText "Check the password and try a" 0,-0.5,0,0; AXStaticText "Use Details to check support" 0,-0.2,0,0.
  - By rule: R1: the shot is 0.5 pt taller (503 px to 504 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x503 to 1120x504 px. Against the reference: not compared: sizes differ (reference 1120x472 px, app 1120x503 px) before, not compared: sizes differ (reference 1120x472 px, app 1120x504 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "This encrypted folder or fil" 0,-0.5,0,0.5; AXHeading "This encrypted folder or fil" 0,-0.5,0,0; AXStaticText "Check the password and try a" 0,-0.5,0,0; AXStaticText "Use Details to check support" 0,-0.2,0,0.
  - By rule: R1: the shot is 0.5 pt taller (503 px to 504 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e23-s1-locked (proposal)

- light: the shot's size changed, 1120x465 to 1120x468 px. Against the reference: not compared: sizes differ (reference 1120x436 px, app 1120x465 px) before, not compared: sizes differ (reference 1120x436 px, app 1120x468 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,1.5; AXGroup "Encrypted Folder Locked" 0,-0.5,0,1.5; AXHeading "Encrypted Folder Locked" 0,-0.5,0.0,0; AXStaticText "This encrypted folder is loc" 0,-0.5,0,0; AXStaticText "All live document views and " 0,-0.2,0.0,1; AXButton "Close" 0.0,1,0.0,0; AXButton "Unlock Folder" 0,1,0,0.
  - By rule: R1: the shot is 1.5 pt taller (465 px to 468 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x465 to 1120x468 px. Against the reference: not compared: sizes differ (reference 1120x436 px, app 1120x465 px) before, not compared: sizes differ (reference 1120x436 px, app 1120x468 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,1.5; AXGroup "Encrypted Folder Locked" 0,-0.5,0,1.5; AXHeading "Encrypted Folder Locked" 0,-0.5,0.0,0; AXStaticText "This encrypted folder is loc" 0,-0.5,0,0; AXStaticText "All live document views and " 0,-0.2,0.0,1; AXButton "Close" 0.0,1,0.0,0; AXButton "Unlock Folder" 0,1,0,0.
  - By rule: R1: the shot is 1.5 pt taller (465 px to 468 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e23-s1-complete (proposal)

- light: the shot's size changed, 1120x523 to 1120x524 px. Against the reference: not compared: sizes differ (reference 1120x524 px, app 1120x523 px) before, 0.77 % (0.77 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Readable copy saved" 0,-0.5,0,0.5; AXHeading "Readable copy saved" 0,-0.5,0.0,0; AXStaticText "Your encrypted source is unc" 0,-0.5,0.0,0; AXStaticText "Saved to" 0,-0.5,0.0,0; AXStaticText "Saved to" 0,-0.5,0,-0.1; AXStaticText "This saved copy is not encry" 0,-0.2,0,0.
  - By rule: R1: the shot is 0.5 pt taller (523 px to 524 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x523 to 1120x524 px. Against the reference: not compared: sizes differ (reference 1120x524 px, app 1120x523 px) before, 0.75 % (0.75 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Readable copy saved" 0,-0.5,0,0.5; AXHeading "Readable copy saved" 0,-0.5,0.0,0; AXStaticText "Your encrypted source is unc" 0,-0.5,0.0,0; AXStaticText "Saved to" 0,-0.5,0.0,0; AXStaticText "Saved to" 0,-0.5,0,-0.1; AXStaticText "This saved copy is not encry" 0,-0.2,0,0.
  - By rule: R1: the shot is 0.5 pt taller (523 px to 524 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e23-s1-newfolder (proposal)

- light: the shot's size changed, 1120x714 to 1120x716 px. Against the reference: not compared: sizes differ (reference 1120x716 px, app 1120x714 px) before, 3.0 % (3.0 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "New Folder" 0,0,0,1; AXHeading "New Folder" 0,-0.1,0,0; AXStaticText "Create a folder inside Trips" 0,-0.1,0,0; AXStaticText "Parent folder" 0,-0.1,0,0; AXStaticText "Parent folder" 0,0,0,-0.1; AXStaticText "Folder name" 0,-0.1,0.0,0; AXTextField "Folder name" 2,0,-2,0; AXStaticText "An item already has this nam" 0,0.2,0,0; AXStaticText "Choose a name that can be us" 0,0.8,0.0,0; ....
  - By rule: R1: the shot is 1.0 pt taller (714 px to 716 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R3: PlainField text start, 2 pt further right ("Folder name").
- dark: the shot's size changed, 1120x714 to 1120x716 px. Against the reference: not compared: sizes differ (reference 1120x716 px, app 1120x714 px) before, 2.99 % (2.99 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "New Folder" 0,0,0,1; AXHeading "New Folder" 0,-0.1,0,0; AXStaticText "Create a folder inside Trips" 0,-0.1,0,0; AXStaticText "Parent folder" 0,-0.1,0,0; AXStaticText "Parent folder" 0,0,0,-0.1; AXStaticText "Folder name" 0,-0.1,0.0,0; AXTextField "Folder name" 2,0,-2,0; AXStaticText "An item already has this nam" 0,0.2,0,0; AXStaticText "Choose a name that can be us" 0,0.8,0.0,0; ....
  - By rule: R1: the shot is 1.0 pt taller (714 px to 716 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R3: PlainField text start, 2 pt further right ("Folder name").

### e23-s1-partialadd (proposal)

- light: the shot's size changed, 1120x688 to 1120x692 px. Against the reference: not compared: sizes differ (reference 1120x728 px, app 1120x688 px) before, not compared: sizes differ (reference 1120x728 px, app 1120x692 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Add stopped · completed file" 0,0,0,2; AXHeading "Add stopped · completed file" 0,-0.2,0,0; AXStaticText "2 encrypted copies completed" 0,-0.2,0.0,0; AXStaticText "Completed" 0,-0.2,0.0,0; AXStaticText "Travel notes.txt · Mountain " 0,0.2,0,0; AXStaticText "Pending · not added" 0,0.5,0,0; AXStaticText "Map.pdf · cancelled before c" 0,0.8,0,0; AXStaticText "Originals stay where they ar" 0,1.3,0,0.5; AXButton "Done" 0.0,2,0.0,0.
  - By rule: R1: the shot is 2.0 pt taller (688 px to 692 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x688 to 1120x692 px. Against the reference: not compared: sizes differ (reference 1120x728 px, app 1120x688 px) before, not compared: sizes differ (reference 1120x728 px, app 1120x692 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Add stopped · completed file" 0,0,0,2; AXHeading "Add stopped · completed file" 0,-0.2,0,0; AXStaticText "2 encrypted copies completed" 0,-0.2,0.0,0; AXStaticText "Completed" 0,-0.2,0.0,0; AXStaticText "Travel notes.txt · Mountain " 0,0.2,0,0; AXStaticText "Pending · not added" 0,0.5,0,0; AXStaticText "Map.pdf · cancelled before c" 0,0.8,0,0; AXStaticText "Originals stay where they ar" 0,1.3,0,0.5; AXButton "Done" 0.0,2,0.0,0.
  - By rule: R1: the shot is 2.0 pt taller (688 px to 692 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e23-s1-image (proposal)

- light: the shot's size changed, 1120x987 to 1120x988 px. Against the reference: not compared: sizes differ (reference 1120x1002 px, app 1120x987 px) before, not compared: sizes differ (reference 1120x1002 px, app 1120x988 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Mountain photo.jpg" 0,-0.5,0,0.5; AXHeading "Mountain photo.jpg" 0,-0.5,0,0; AXStaticText "Opened in Larsal · Image · 6" 0,-0.5,0.0,0; AXButton "Zoom Out" 0,-0.5,0,0; AXButton "Fit Image" 0,-0.5,0.0,0; AXButton "Zoom In" 0.0,-0.5,0,0; AXButton "View Bytes…" 0.0,-0.5,0.0,0; AXStaticText "Image preview in memory; ori" 0,-0.2,0.0,0.
  - By rule: R1: the shot is 0.5 pt taller (987 px to 988 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1120x987 to 1120x988 px. Against the reference: not compared: sizes differ (reference 1120x1002 px, app 1120x987 px) before, not compared: sizes differ (reference 1120x1002 px, app 1120x988 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Mountain photo.jpg" 0,-0.5,0,0.5; AXHeading "Mountain photo.jpg" 0,-0.5,0,0; AXStaticText "Opened in Larsal · Image · 6" 0,-0.5,0.0,0; AXButton "Zoom Out" 0,-0.5,0,0; AXButton "Fit Image" 0,-0.5,0.0,0; AXButton "Zoom In" 0.0,-0.5,0,0; AXButton "View Bytes…" 0.0,-0.5,0.0,0; AXStaticText "Image preview in memory; ori" 0,-0.2,0.0,0.
  - By rule: R1: the shot is 0.5 pt taller (987 px to 988 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e23-s1-pdf (proposal)

- light: the shot's size changed, 1120x987 to 1120x988 px. Against the reference: not compared: sizes differ (reference 1120x852 px, app 1120x987 px) before, not compared: sizes differ (reference 1120x852 px, app 1120x988 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Map.pdf" 0,-0.5,0,0.5; AXHeading "Map.pdf" 0,-0.5,0,0; AXStaticText "Opened in Larsal · PDF · pag" 0,-0.5,0,0; AXButton "Previous Page" 0,-0.5,0.0,0; AXButton "Next Page" 0.0,-0.5,0,0; AXButton "Zoom In" 0.0,-0.5,0,0; AXButton "View Bytes…" 0.0,-0.5,0.0,0; AXStaticText "No scripts, external links o" 0,-0.2,0,0.
  - By rule: R1: the shot is 0.5 pt taller (987 px to 988 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Previous Page" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended).
- dark: the shot's size changed, 1120x987 to 1120x988 px. Against the reference: not compared: sizes differ (reference 1120x852 px, app 1120x987 px) before, not compared: sizes differ (reference 1120x852 px, app 1120x988 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,0.5; AXGroup "Map.pdf" 0,-0.5,0,0.5; AXHeading "Map.pdf" 0,-0.5,0,0; AXStaticText "Opened in Larsal · PDF · pag" 0,-0.5,0,0; AXButton "Previous Page" 0,-0.5,0.0,0; AXButton "Next Page" 0.0,-0.5,0,0; AXButton "Zoom In" 0.0,-0.5,0,0; AXButton "View Bytes…" 0.0,-0.5,0.0,0; AXStaticText "No scripts, external links o" 0,-0.2,0,0.
  - By rule: R1: the shot is 0.5 pt taller (987 px to 988 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Previous Page" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended).

### e23-s1-binary (proposal)

- light: the shot's size changed, 1120x1337 to 1120x1340 px. Against the reference: not compared: sizes differ (reference 1120x884 px, app 1120x1337 px) before, not compared: sizes differ (reference 1120x884 px, app 1120x1340 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,1.5; AXGroup "Archive.bin" 0,-0.5,0,1.5; AXHeading "Archive.bin" 0,-0.6,0.0,0; AXStaticText "Opened in Larsal · Binary · " 0,-0.6,0,0; AXStaticText "Byte offset" 0,-0.6,0,0; AXTextField "Byte offset" 2,-0.5,-2,0; AXStaticText "Navigate any valid offset in" 0,-0.3,0,0; AXStaticText "Bounded byte pages support a" 0,0.3,0,0.5; AXButton "Lock Folder" 0,1,0,0; AXButton "Save Out…" 0,1,0.0,0; ....
  - By rule: R1: the shot is 1.5 pt taller (1337 px to 1340 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Previous" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended); R3: PlainField text start, 2 pt further right ("Byte offset").
- dark: the shot's size changed, 1120x1337 to 1120x1340 px. Against the reference: not compared: sizes differ (reference 1120x884 px, app 1120x1337 px) before, not compared: sizes differ (reference 1120x884 px, app 1120x1340 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,-0.5,0,1.5; AXGroup "Archive.bin" 0,-0.5,0,1.5; AXHeading "Archive.bin" 0,-0.6,0.0,0; AXStaticText "Opened in Larsal · Binary · " 0,-0.6,0,0; AXStaticText "Byte offset" 0,-0.6,0,0; AXTextField "Byte offset" 2,-0.5,-2,0; AXStaticText "Navigate any valid offset in" 0,-0.3,0,0; AXStaticText "Bounded byte pages support a" 0,0.3,0,0.5; AXButton "Lock Folder" 0,1,0,0; AXButton "Save Out…" 0,1,0.0,0; ....
  - By rule: R1: the shot is 1.5 pt taller (1337 px to 1340 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Previous" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended); R3: PlainField text start, 2 pt further right ("Byte offset").

### e24-s1-new-ssh (proposal)

- light: the shot's size changed, 1200x910 to 1200x912 px. Against the reference: not compared: sizes differ (reference 1200x912 px, app 1200x910 px) before, 0.62 % (0.62 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "New SSH Key" 0,-0.5,0,2; AXHeading "New SSH Key" 0,-0.4,0,0; AXStaticText "Add a new key to this entry." 0,-0.4,0.0,0; AXStaticText "Key type" 0,-0.4,0.0,0; AXGroup "Key type" 0,-0.5,0,0; AXButton "Ed25519" 0,-0.5,0.0,0; AXButton "ECDSA" 0.0,-0.5,0.0,0; AXButton "RSA" 0,-0.5,0,0; AXStaticText "Fixed key size · Ed25519 is " 0,-0.1,0.0,0; ....
  - By rule: R1: the shot is 1.0 pt taller (910 px to 912 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R3: PlainField text start, 2 pt further right ("Entry title", "Public comment").
- dark: the shot's size changed, 1200x910 to 1200x912 px. Against the reference: not compared: sizes differ (reference 1200x912 px, app 1200x910 px) before, 0.58 % (0.58 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "New SSH Key" 0,-0.5,0,2; AXHeading "New SSH Key" 0,-0.4,0,0; AXStaticText "Add a new key to this entry." 0,-0.4,0.0,0; AXStaticText "Key type" 0,-0.4,0.0,0; AXGroup "Key type" 0,-0.5,0,0; AXButton "Ed25519" 0,-0.5,0.0,0; AXButton "ECDSA" 0.0,-0.5,0.0,0; AXButton "RSA" 0,-0.5,0,0; AXStaticText "Fixed key size · Ed25519 is " 0,-0.1,0.0,0; ....
  - By rule: R1: the shot is 1.0 pt taller (910 px to 912 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R3: PlainField text start, 2 pt further right ("Entry title", "Public comment").

### e24-s1-new-ssh-rsa (proposal)

- light: the shot's size changed, 1200x998 to 1200x1000 px. Against the reference: not compared: sizes differ (reference 1200x1000 px, app 1200x998 px) before, 0.58 % (0.58 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "New SSH Key · RSA" 0,0,0,1; AXHeading "New SSH Key · RSA" 0,-0.1,0,0; AXStaticText "Choose the key size explicit" 0,-0.1,0,0; AXStaticText "Key type" 0,-0.1,0.0,0; AXStaticText "RSA bits" 0,-0.1,0.0,0; AXStaticText "Entry title" 0,-0.1,0,0; AXTextField "Entry title" 2,0,-2,0; AXStaticText "Public comment" 0,-0.1,0.0,0; AXTextField "Public comment" 2,0,-2,0; ....
  - By rule: R1: the shot is 1.0 pt taller (998 px to 1000 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R3: PlainField text start, 2 pt further right ("Entry title", "Public comment").
- dark: the shot's size changed, 1200x998 to 1200x1000 px. Against the reference: not compared: sizes differ (reference 1200x1000 px, app 1200x998 px) before, 0.54 % (0.54 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "New SSH Key · RSA" 0,0,0,1; AXHeading "New SSH Key · RSA" 0,-0.1,0,0; AXStaticText "Choose the key size explicit" 0,-0.1,0,0; AXStaticText "Key type" 0,-0.1,0.0,0; AXStaticText "RSA bits" 0,-0.1,0.0,0; AXStaticText "Entry title" 0,-0.1,0,0; AXTextField "Entry title" 2,0,-2,0; AXStaticText "Public comment" 0,-0.1,0.0,0; AXTextField "Public comment" 2,0,-2,0; ....
  - By rule: R1: the shot is 1.0 pt taller (998 px to 1000 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R3: PlainField text start, 2 pt further right ("Entry title", "Public comment").

### e24-s1-new-ssh-ecdsa (proposal)

- light: the shot's size changed, 1200x998 to 1200x1000 px. Against the reference: not compared: sizes differ (reference 1200x1000 px, app 1200x998 px) before, 0.6 % (0.6 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "New SSH Key · ECDSA" 0,0,0,1; AXHeading "New SSH Key · ECDSA" 0,-0.1,0.0,0; AXStaticText "Choose a standard curve." 0,-0.1,0.0,0; AXStaticText "Key type" 0,-0.1,0.0,0; AXStaticText "ECDSA curve" 0,-0.1,0.0,0; AXStaticText "Entry title" 0,-0.1,0,0; AXTextField "Entry title" 2,0,-2,0; AXStaticText "Public comment" 0,-0.1,0.0,0; AXTextField "Public comment" 2,0,-2,0; ....
  - By rule: R1: the shot is 1.0 pt taller (998 px to 1000 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R3: PlainField text start, 2 pt further right ("Entry title", "Public comment").
- dark: the shot's size changed, 1200x998 to 1200x1000 px. Against the reference: not compared: sizes differ (reference 1200x1000 px, app 1200x998 px) before, 0.56 % (0.56 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "New SSH Key · ECDSA" 0,0,0,1; AXHeading "New SSH Key · ECDSA" 0,-0.1,0.0,0; AXStaticText "Choose a standard curve." 0,-0.1,0.0,0; AXStaticText "Key type" 0,-0.1,0.0,0; AXStaticText "ECDSA curve" 0,-0.1,0.0,0; AXStaticText "Entry title" 0,-0.1,0,0; AXTextField "Entry title" 2,0,-2,0; AXStaticText "Public comment" 0,-0.1,0.0,0; AXTextField "Public comment" 2,0,-2,0; ....
  - By rule: R1: the shot is 1.0 pt taller (998 px to 1000 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R3: PlainField text start, 2 pt further right ("Entry title", "Public comment").

### e24-s1-ssh-generating (proposal)

- light: 17677 pixels changed (2.994 %; 1.385 % by C2's pixel method) in 7 area(s). Against the reference: not compared: sizes differ (reference 1200x500 px, app 1200x492 px) before, not compared: sizes differ (reference 1200x500 px, app 1200x492 px) after.
  - Areas: moved: 7 area(s) (AXGroup Making your SSH key d[0, -0.5, 0, 1]; AXButton Cancel d[0.0, 0.5, 0.0, 0]; AXUnknown Making SSH key d[0, -0.5, 0, 0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Making your SSH key" 0,-0.5,0,1; AXHeading "Making your SSH key" 0,-0.3,0,0; AXStaticText "The private key stays protec" 0,-0.3,0,0; AXUnknown "Making SSH key" 0,-0.5,0,0; AXButton "Cancel" 0.0,0.5,0.0,0.
  - By rule: R1: line boxes at the font's real line.
- dark: 17770 pixels changed (3.01 %; 0.598 % by C2's pixel method) in 6 area(s). Against the reference: not compared: sizes differ (reference 1200x500 px, app 1200x492 px) before, not compared: sizes differ (reference 1200x500 px, app 1200x492 px) after.
  - Areas: moved: 6 area(s) (AXGroup Making your SSH key d[0, -0.5, 0, 1]; AXButton Cancel d[0.0, 0.5, 0.0, 0]; AXUnknown Making SSH key d[0, -0.5, 0, 0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Making your SSH key" 0,-0.5,0,1; AXHeading "Making your SSH key" 0,-0.3,0,0; AXStaticText "The private key stays protec" 0,-0.3,0,0; AXUnknown "Making SSH key" 0,-0.5,0,0; AXButton "Cancel" 0.0,0.5,0.0,0.
  - By rule: R1: line boxes at the font's real line.

### e24-s1-ssh-save-error (proposal)

- light: 10160 pixels changed (2.276 %; 0.839 % by C2's pixel method) in 6 area(s). Against the reference: 1.84 % (1.84 %) before, 0.95 % (0.95 %) after.
  - Areas: moved: 6 area(s) (AXGroup Key not saved d[0, -0.5, 0, 1]; AXHeading Key not saved d[0, -0.3, 0.0, 0]; AXStaticText The vault file is unchanged. d[0, -0.3, 0, 0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Key not saved" 0,-0.5,0,1; AXHeading "Key not saved" 0,-0.3,0.0,0; AXStaticText "The vault file is unchanged." 0,-0.3,0,0; AXButton "Cancel" 0.0,0.5,0.0,0; AXButton "Try Again" 0,0.5,0,0.
  - By rule: R1: line boxes at the font's real line.
  - R1 puts the sheet's title and text on the proposal's lines (Key not saved and its text -0.3 pt, the buttons +0.5): light 1.84 to 0.95 %, dark 1.73 to 0.90 %; the base's extra #000000 share (light) is gone, so the frame passes.
- dark: 10202 pixels changed (2.285 %; 0.793 % by C2's pixel method) in 6 area(s). Against the reference: 1.73 % (1.73 %) before, 0.9 % (0.9 %) after.
  - Areas: moved: 6 area(s) (AXGroup Key not saved d[0, -0.5, 0, 1]; AXHeading Key not saved d[0, -0.3, 0.0, 0]; AXStaticText The vault file is unchanged. d[0, -0.3, 0, 0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Key not saved" 0,-0.5,0,1; AXHeading "Key not saved" 0,-0.3,0.0,0; AXStaticText "The vault file is unchanged." 0,-0.3,0,0; AXButton "Cancel" 0.0,0.5,0.0,0; AXButton "Try Again" 0,0.5,0,0.
  - By rule: R1: line boxes at the font's real line.
  - R1 puts the sheet's title and text on the proposal's lines (Key not saved and its text -0.3 pt, the buttons +0.5): light 1.84 to 0.95 %, dark 1.73 to 0.90 %; the base's extra #000000 share (light) is gone, so the frame passes.

### e24-s1-ssh-approval (proposal)

- light: the shot's size changed, 1200x844 to 1200x848 px. Against the reference: not compared: sizes differ (reference 1200x824 px, app 1200x844 px) before, not compared: sizes differ (reference 1200x824 px, app 1200x848 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Allow this program to use De" 0,-0.5,0,3; AXHeading "Allow this program to use De" 0,-0.5,0.0,0; AXStaticText "ssh · verified local program" 0,-0.5,0,0; AXStaticText "Purpose" 0,-0.5,0,0; AXStaticText "SSH authentication · checked" 0,-0.5,0,0; AXStaticText "Destination" 0,-0.5,0,0; AXStaticText "Host key checked · hostname " 0,-0.5,0.0,0; AXStaticText "SHA256:R3aMsbAq88Fv8wlNcuy3o" 0,-0.2,0.0,0; AXStaticText "Verified code: com.apple.ssh" 0,0.5,0,0; ....
  - By rule: R1: the shot is 2.0 pt taller (844 px to 848 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1200x844 to 1200x848 px. Against the reference: not compared: sizes differ (reference 1200x824 px, app 1200x844 px) before, not compared: sizes differ (reference 1200x824 px, app 1200x848 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Allow this program to use De" 0,-0.5,0,3; AXHeading "Allow this program to use De" 0,-0.5,0.0,0; AXStaticText "ssh · verified local program" 0,-0.5,0,0; AXStaticText "Purpose" 0,-0.5,0,0; AXStaticText "SSH authentication · checked" 0,-0.5,0,0; AXStaticText "Destination" 0,-0.5,0,0; AXStaticText "Host key checked · hostname " 0,-0.5,0.0,0; AXStaticText "SHA256:R3aMsbAq88Fv8wlNcuy3o" 0,-0.2,0.0,0; AXStaticText "Verified code: com.apple.ssh" 0,0.5,0,0; ....
  - By rule: R1: the shot is 2.0 pt taller (844 px to 848 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e24-s1-ssh-once (proposal)

- light: the shot's size changed, 1200x704 to 1200x708 px. Against the reference: not compared: sizes differ (reference 1200x600 px, app 1200x704 px) before, not compared: sizes differ (reference 1200x600 px, app 1200x708 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Allow one use of Development" 0,0,0,2; AXHeading "Allow one use of Development" 0,-0.2,0,0; AXStaticText "Ask before each use is on." 0,-0.2,0.0,0; AXStaticText "ssh · verified local program" 0,-0.2,0.0,0; AXStaticText "SSH authentication · destina" 0,-0.2,0.0,0; AXStaticText "SHA256:R3aMsbAq88Fv8wlNcuy3o" 0,0.1,0.0,0; AXStaticText "Verified code: com.apple.ssh" 0,0.7,0,0; AXStaticText "Path (a hint only): /usr/bin" 0,1.3,0.0,0; AXStaticText "Confirm your identity for th" 0,1.9,0.0,0; ....
  - By rule: R1: the shot is 2.0 pt taller (704 px to 708 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1200x704 to 1200x708 px. Against the reference: not compared: sizes differ (reference 1200x600 px, app 1200x704 px) before, not compared: sizes differ (reference 1200x600 px, app 1200x708 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Allow one use of Development" 0,0,0,2; AXHeading "Allow one use of Development" 0,-0.2,0,0; AXStaticText "Ask before each use is on." 0,-0.2,0.0,0; AXStaticText "ssh · verified local program" 0,-0.2,0.0,0; AXStaticText "SSH authentication · destina" 0,-0.2,0.0,0; AXStaticText "SHA256:R3aMsbAq88Fv8wlNcuy3o" 0,0.1,0.0,0; AXStaticText "Verified code: com.apple.ssh" 0,0.7,0,0; AXStaticText "Path (a hint only): /usr/bin" 0,1.3,0.0,0; AXStaticText "Confirm your identity for th" 0,1.9,0.0,0; ....
  - By rule: R1: the shot is 2.0 pt taller (704 px to 708 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e24-s1-ssh-forwarded (proposal)

- light: the shot's size changed, 1200x736 to 1200x740 px. Against the reference: not compared: sizes differ (reference 1200x632 px, app 1200x736 px) before, not compared: sizes differ (reference 1200x632 px, app 1200x740 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Allow this forwarded request" 0,-0.5,0,3; AXHeading "Allow this forwarded request" 0,-0.5,0.0,0; AXStaticText "ssh is the local relay. The " 0,-0.5,0.0,0; AXStaticText "Forwarded connection · check" 0,-0.5,0.0,0; AXStaticText "Destination hostname unknown" 0,-0.5,0,0; AXStaticText "SHA256:R3aMsbAq88Fv8wlNcuy3o" 0,-0.2,0.0,0; AXStaticText "Verified code: com.apple.ssh" 0,0.5,0,0; AXStaticText "Path (a hint only): /usr/bin" 0,1.0,0.0,0; AXStaticText "Local program approval does " 0,1.7,0.0,0.5; ....
  - By rule: R1: the shot is 2.0 pt taller (736 px to 740 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1200x736 to 1200x740 px. Against the reference: not compared: sizes differ (reference 1200x632 px, app 1200x736 px) before, not compared: sizes differ (reference 1200x632 px, app 1200x740 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Allow this forwarded request" 0,-0.5,0,3; AXHeading "Allow this forwarded request" 0,-0.5,0.0,0; AXStaticText "ssh is the local relay. The " 0,-0.5,0.0,0; AXStaticText "Forwarded connection · check" 0,-0.5,0.0,0; AXStaticText "Destination hostname unknown" 0,-0.5,0,0; AXStaticText "SHA256:R3aMsbAq88Fv8wlNcuy3o" 0,-0.2,0.0,0; AXStaticText "Verified code: com.apple.ssh" 0,0.5,0,0; AXStaticText "Path (a hint only): /usr/bin" 0,1.0,0.0,0; AXStaticText "Local program approval does " 0,1.7,0.0,0.5; ....
  - By rule: R1: the shot is 2.0 pt taller (736 px to 740 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e24-s1-ssh-revocation (proposal)

- light: 30291 pixels changed (3.545 %; 1.242 % by C2's pixel method) in 7 area(s). Against the reference: not compared: sizes differ (reference 1200x752 px, app 1200x712 px) before, not compared: sizes differ (reference 1200x752 px, app 1200x712 px) after.
  - Areas: moved: 7 area(s) (AXGroup Program approvals d[0, -0.5, 0, 1]; AXButton Done d[0.0, 0.5, 0.0, 0]; AXStaticText ssh · Development key d[0, -0.3, 0, 0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Program approvals" 0,-0.5,0,1; AXHeading "Program approvals" 0,-0.3,0.0,0; AXStaticText "Temporary approvals in this " 0,-0.3,0,0; AXStaticText "ssh · Development key" 0,-0.3,0,0; AXStaticText "SSH authentication · Until l" 0,-0.3,0,0; AXStaticText "SHA256:R3aMsbAq88Fv8wlNcuy3o" 0,-0.3,0.0,0; AXStaticText "Verified program instance · " 0,-0.3,0,0; AXButton "Revoke" 0,-0.5,0,0; ....
  - By rule: R1: line boxes at the font's real line.
- dark: 30365 pixels changed (3.554 %; 0.667 % by C2's pixel method) in 7 area(s). Against the reference: not compared: sizes differ (reference 1200x752 px, app 1200x712 px) before, not compared: sizes differ (reference 1200x752 px, app 1200x712 px) after.
  - Areas: moved: 7 area(s) (AXGroup Program approvals d[0, -0.5, 0, 1]; AXButton Done d[0.0, 0.5, 0.0, 0]; AXStaticText ssh · Development key d[0, -0.3, 0, 0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Program approvals" 0,-0.5,0,1; AXHeading "Program approvals" 0,-0.3,0.0,0; AXStaticText "Temporary approvals in this " 0,-0.3,0,0; AXStaticText "ssh · Development key" 0,-0.3,0,0; AXStaticText "SSH authentication · Until l" 0,-0.3,0,0; AXStaticText "SHA256:R3aMsbAq88Fv8wlNcuy3o" 0,-0.3,0.0,0; AXStaticText "Verified program instance · " 0,-0.3,0,0; AXButton "Revoke" 0,-0.5,0,0; ....
  - By rule: R1: line boxes at the font's real line.

### e24-s1-ssh-unknown (proposal)

- light: 10034 pixels changed (2.248 %; 0.728 % by C2's pixel method) in 5 area(s). Against the reference: 1.64 % (1.64 %) before, 0.89 % (0.89 %) after.
  - Areas: moved: 5 area(s) (AXGroup Program identity could not be checked d[0, -0.5, 0, 1]; AXHeading Program identity could not be checked d[0, -0.3, 0, 0]; AXStaticText Larsal did not sign. d[0, -0.3, 0, 0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Program identity could not b" 0,-0.5,0,1; AXHeading "Program identity could not b" 0,-0.3,0,0; AXStaticText "Larsal did not sign." 0,-0.3,0,0; AXButton "Deny" 0,0.5,0,0.
  - By rule: R1: line boxes at the font's real line.
  - R1 puts the sheet's title and text on the proposal's lines: light 1.64 to 0.89 %, dark 1.57 to 0.85 %; the base's extra #000000 share (light) is gone, so the frame passes.
- dark: 10063 pixels changed (2.254 %; 0.697 % by C2's pixel method) in 5 area(s). Against the reference: 1.57 % (1.57 %) before, 0.85 % (0.85 %) after.
  - Areas: moved: 5 area(s) (AXGroup Program identity could not be checked d[0, -0.5, 0, 1]; AXHeading Program identity could not be checked d[0, -0.3, 0, 0]; AXStaticText Larsal did not sign. d[0, -0.3, 0, 0]; ...).
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "Program identity could not b" 0,-0.5,0,1; AXHeading "Program identity could not b" 0,-0.3,0,0; AXStaticText "Larsal did not sign." 0,-0.3,0,0; AXButton "Deny" 0,0.5,0,0.
  - By rule: R1: line boxes at the font's real line.
  - R1 puts the sheet's title and text on the proposal's lines: light 1.64 to 0.89 %, dark 1.57 to 0.85 %; the base's extra #000000 share (light) is gone, so the frame passes.

### e24-s1-git-setup (proposal)

- light: the shot's size changed, 1200x1368 to 1200x1374 px. Against the reference: not compared: sizes differ (reference 1200x752 px, app 1200x1368 px) before, not compared: sizes differ (reference 1200x752 px, app 1200x1374 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,3; AXGroup "Sign git commits with Larsal" 0,-0.5,0,4; AXHeading "Sign git commits with Larsal" 0,-0.4,0,0; AXStaticText "Review this recipe for one r" 0,-0.4,0,0; AXStaticText "Repository settings" 0,-0.4,0.0,0; AXStaticText "[gpg] format = ssh [gpg "ssh" 0,-0.5,0,0; AXStaticText "To sign tags too" 0,-0.4,0.0,0; AXStaticText "[tag] gpgsign = true" 0,-0.5,0,0; AXStaticText "Allowed signers example" 0,-0.4,0.0,0; AXStaticText "you@example.com namespaces="" 0,-0.5,0,0; ....
  - By rule: R1: the shot is 3.0 pt taller (1368 px to 1374 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1200x1368 to 1200x1374 px. Against the reference: not compared: sizes differ (reference 1200x752 px, app 1200x1368 px) before, not compared: sizes differ (reference 1200x752 px, app 1200x1374 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,3; AXGroup "Sign git commits with Larsal" 0,-0.5,0,4; AXHeading "Sign git commits with Larsal" 0,-0.4,0,0; AXStaticText "Review this recipe for one r" 0,-0.4,0,0; AXStaticText "Repository settings" 0,-0.4,0.0,0; AXStaticText "[gpg] format = ssh [gpg "ssh" 0,-0.5,0,0; AXStaticText "To sign tags too" 0,-0.4,0.0,0; AXStaticText "[tag] gpgsign = true" 0,-0.5,0,0; AXStaticText "Allowed signers example" 0,-0.4,0.0,0; AXStaticText "you@example.com namespaces="" 0,-0.5,0,0; ....
  - By rule: R1: the shot is 3.0 pt taller (1368 px to 1374 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e24-s1-git-approval (proposal)

- light: the shot's size changed, 1200x1014 to 1200x1018 px. Against the reference: not compared: sizes differ (reference 1200x1076 px, app 1200x1014 px) before, not compared: sizes differ (reference 1200x1076 px, app 1200x1018 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Allow git signing with Devel" 0,0,0,2; AXHeading "Allow git signing with Devel" 0,-0.2,0.0,0; AXStaticText "Local relay · direct caller " 0,-0.2,0.0,0; AXStaticText "Requester / code hint" 0,-0.2,0.0,0; AXStaticText "larsal-sign · Larsal bundle " 0,-0.2,0,0; AXStaticText "Namespace / repository" 0,-0.2,0.0,0; AXStaticText "git · Unknown repository" 0,-0.2,0,0; AXStaticText "Selected key" 0,-0.2,0,0; AXStaticText "SHA256:R3aMsbAq88Fv8wlNcuy3o" 0,-0.2,0.0,0; ....
  - By rule: R1: the shot is 2.0 pt taller (1014 px to 1018 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1200x1014 to 1200x1018 px. Against the reference: not compared: sizes differ (reference 1200x1076 px, app 1200x1014 px) before, not compared: sizes differ (reference 1200x1076 px, app 1200x1018 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,2; AXGroup "Allow git signing with Devel" 0,0,0,2; AXHeading "Allow git signing with Devel" 0,-0.2,0.0,0; AXStaticText "Local relay · direct caller " 0,-0.2,0.0,0; AXStaticText "Requester / code hint" 0,-0.2,0.0,0; AXStaticText "larsal-sign · Larsal bundle " 0,-0.2,0,0; AXStaticText "Namespace / repository" 0,-0.2,0.0,0; AXStaticText "git · Unknown repository" 0,-0.2,0,0; AXStaticText "Selected key" 0,-0.2,0,0; AXStaticText "SHA256:R3aMsbAq88Fv8wlNcuy3o" 0,-0.2,0.0,0; ....
  - By rule: R1: the shot is 2.0 pt taller (1014 px to 1018 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e24-s1-git-error (proposal)

- light: the shot's size changed, 1200x402 to 1200x404 px. Against the reference: not compared: sizes differ (reference 1200x404 px, app 1200x402 px) before, 0.95 % (0.95 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Signature could not be made" 0,0,0,1; AXStaticText "The request was denied, expi" 0,0.2,0,0.5; AXButton "Close" 0.0,1,0.0,0.
  - By rule: R1: the shot is 1.0 pt taller (402 px to 404 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 1200x402 to 1200x404 px. Against the reference: not compared: sizes differ (reference 1200x404 px, app 1200x402 px) before, 0.9 % (0.9 %) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,1; AXGroup "Signature could not be made" 0,0,0,1; AXStaticText "The request was denied, expi" 0,0.2,0,0.5; AXButton "Close" 0.0,1,0.0,0.
  - By rule: R1: the shot is 1.0 pt taller (402 px to 404 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

### e7-s4-vault-picker (proposal)

- light: 1352 pixels changed (0.225 %; 0.056 % by C2's pixel method) in 3 area(s). Against the reference: 1.32 % (1.32 %) before, 1.27 % (1.27 %) after.
  - Areas: R3 mark: 3 area(s) (Personal (its row's mark); Work (its row's mark); Family (its row's mark)).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top.
- dark: 1320 pixels changed (0.22 %; 0.05 % by C2's pixel method) in 3 area(s). Against the reference: 1.33 % (1.33 %) before, 1.28 % (1.28 %) after.
  - Areas: R3 mark: 3 area(s) (Personal (its row's mark); Work (its row's mark); Family (its row's mark)).
  - By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top.

### e7-s5-verify-panel-wrong (proposal)

- light: the shot's size changed, 892x878 to 892x876 px. Against the reference: not compared: sizes differ (reference 892x980 px, app 892x878 px) before, not compared: sizes differ (reference 892x980 px, app 892x876 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,-1; AXStaticText "Firefox wants to sign in to " 0.0,-0.2,0.0,0; AXHeading "Confirm it's you" 0.0,-0.2,0.0,0; AXStaticText "Password" 0,-0.2,0,0; AXStaticText "Wrong password, key file or " 0,-0.2,0.0,-0.5; AXButton "Cancel" 0,-1,0,0; AXButton "Confirm" 0,-1,0,0.
  - By rule: R1: the shot is 1.0 pt shorter (878 px to 876 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).
- dark: the shot's size changed, 892x878 to 892x876 px. Against the reference: not compared: sizes differ (reference 892x980 px, app 892x878 px) before, not compared: sizes differ (reference 892x980 px, app 892x876 px) after.
  - Moved or resized (x, y, w, h in pt, after minus base): AXGroup "AXGroup" 0,0,0,-1; AXStaticText "Firefox wants to sign in to " 0.0,-0.2,0.0,0; AXHeading "Confirm it's you" 0.0,-0.2,0.0,0; AXStaticText "Password" 0,-0.2,0,0; AXStaticText "Wrong password, key file or " 0,-0.2,0.0,-0.5; AXButton "Cancel" 0,-1,0,0; AXButton "Confirm" 0,-1,0,0.
  - By rule: R1: the shot is 1.0 pt shorter (878 px to 876 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4).

## R6's states

Drawn by SharedPartsShotsTests (run 63 at the base, run 64d after the change), light and dark. No Option A frame draws them, so they are compared with the base only; both images of each are in the checkpoint folder (listed below).

| State | Light | Dark | Areas (light; dark) |
|---|---|---|---|
| e16-s9-other-key-sheet | 22021 px (2.845 %), 2 area(s), live values only | 22017 px (2.845 %), 2 area(s), live values only | light: changed: 1 area(s) (AXStaticText /private/tmp/larsal-gc-2b79bc4-5vlV/instance/e16 (only after); AXStaticText /private/tmp/larsal-gc-90d70f9-qcBb/instance/e16 (only at the base)); live value: 2 area(s) (two runs of the same code differ here); dark: changed: 1 area(s) (AXStaticText /private/tmp/larsal-gc-2b79bc4-5vlV/instance/e16 (only after); AXStaticText /private/tmp/larsal-gc-90d70f9-qcBb/instance/e16 (only at the base)); live value: 2 area(s) (two runs of the same code differ here) |
| e23-s1-add-checking | size 1120x806 to 1120x808 px | size 1120x806 to 1120x808 px | light: the shot's size changed: 1120x806 to 1120x808 px; 12 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, 0, 0, 1]; AXGroup "Add files to Trips" d[0, 0, 0, 1]; AXButton "Cancel" d[0, 1, 0.0, 0]. By rule: R1: the shot is 1.0 pt taller (806 px to 808 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Add Encrypted Copies" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended); dark: the shot's size changed: 1120x806 to 1120x808 px; 12 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, 0, 0, 1]; AXGroup "Add files to Trips" d[0, 0, 0, 1]; AXButton "Cancel" d[0, 1, 0.0, 0]. By rule: R1: the shot is 1.0 pt taller (806 px to 808 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Add Encrypted Copies" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended) |
| e23-s1-add-input | size 1120x1166 to 1120x1168 px | size 1120x1166 to 1120x1168 px | light: the shot's size changed: 1120x1166 to 1120x1168 px; 15 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, 0, 0, 1]; AXGroup "Add files to Trips" d[0, 0, 0, 1]; AXStaticText "An item already has this" d[0, 1, 0, 0]. By rule: R1: the shot is 1.0 pt taller (1166 px to 1168 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Add Encrypted Copies" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended); dark: the shot's size changed: 1120x1166 to 1120x1168 px; 15 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, 0, 0, 1]; AXGroup "Add files to Trips" d[0, 0, 0, 1]; AXStaticText "An item already has this" d[0, 1, 0, 0]. By rule: R1: the shot is 1.0 pt taller (1166 px to 1168 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R2: the disabled Btn(s) "Add Encrypted Copies" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended) |
| e23-s1-list-saveout-uncertain | 29312 px (1.234 %), 4 area(s) | 30357 px (1.278 %), 4 area(s) | light: R2 disabled Btn: 3 area(s) (Up; Review Recovery…; Delete…; ...); moved: 2 area(s) (AXStaticText Names and file contents are encrypted. File coun d[0, 0.3, 0, 0.5]; AXButton Details… d[0, 1, 0.0, 0]; AXButton Review Recovery… d[0.0, 1, 0, 0]). By rule: R2: the disabled Btn(s) "Up", "Open", "Save Out…", "Rename…", "Delete…", "Review Recovery…" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended); R1: line boxes at the font's real line; dark: R2 disabled Btn: 3 area(s) (Up; Review Recovery…; Delete…; ...); moved: 2 area(s) (AXStaticText Names and file contents are encrypted. File coun d[0, 0.3, 0, 0.5]; AXButton Details… d[0, 1, 0.0, 0]; AXButton Review Recovery… d[0.0, 1, 0, 0]). By rule: R2: the disabled Btn(s) "Up", "Open", "Save Out…", "Rename…", "Delete…", "Review Recovery…" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended); R1: line boxes at the font's real line |
| e23-s1-list-stopping | 30184 px (1.27 %), 4 area(s) | 31227 px (1.314 %), 4 area(s) | light: R2 disabled Btn: 3 area(s) (Up; Review Recovery…; Delete…; ...); moved: 2 area(s) (AXStaticText Names and file contents are encrypted. File coun d[0, 0.3, 0, 0.5]; AXButton Details… d[0, 1, 0.0, 0]; AXButton Review Recovery… d[0.0, 1, 0, 0]). By rule: R2: the disabled Btn(s) "Up", "Open", "Save Out…", "Rename…", "Delete…", "Review Recovery…" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended); R1: line boxes at the font's real line; dark: R2 disabled Btn: 3 area(s) (Up; Review Recovery…; Delete…; ...); moved: 2 area(s) (AXStaticText Names and file contents are encrypted. File coun d[0, 0.3, 0, 0.5]; AXButton Details… d[0, 1, 0.0, 0]; AXButton Review Recovery… d[0.0, 1, 0, 0]). By rule: R2: the disabled Btn(s) "Up", "Open", "Save Out…", "Rename…", "Delete…", "Review Recovery…" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended); R1: line boxes at the font's real line |
| e23-s1-list-uncertain | 30184 px (1.27 %), 4 area(s) | 31227 px (1.314 %), 4 area(s) | light: R2 disabled Btn: 3 area(s) (Up; Review Recovery…; Delete…; ...); moved: 2 area(s) (AXStaticText Names and file contents are encrypted. File coun d[0, 0.3, 0, 0.5]; AXButton Details… d[0, 1, 0.0, 0]; AXButton Review Recovery… d[0.0, 1, 0, 0]). By rule: R2: the disabled Btn(s) "Up", "Open", "Save Out…", "Rename…", "Delete…", "Review Recovery…" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended); R1: line boxes at the font's real line; dark: R2 disabled Btn: 3 area(s) (Up; Review Recovery…; Delete…; ...); moved: 2 area(s) (AXStaticText Names and file contents are encrypted. File coun d[0, 0.3, 0, 0.5]; AXButton Details… d[0, 1, 0.0, 0]; AXButton Review Recovery… d[0.0, 1, 0, 0]). By rule: R2: the disabled Btn(s) "Up", "Open", "Save Out…", "Rename…", "Delete…", "Review Recovery…" drawn at 0.55, where the app drew them at .45 at the base (FileSheet.swift:70, taken out; LD-943 amended); R1: line boxes at the font's real line |
| e23-s1-partialadd-error | size 1120x803 to 1120x806 px | size 1120x803 to 1120x806 px | light: the shot's size changed: 1120x803 to 1120x806 px; 10 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, -0.5, 0, 1.5]; AXGroup "Add stopped · completed " d[0, -0.5, 0, 1.5]; AXButton "Done" d[0.0, 1, 0.0, 0]. By rule: R1: the shot is 1.5 pt taller (803 px to 806 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); dark: the shot's size changed: 1120x803 to 1120x806 px; 10 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, -0.5, 0, 1.5]; AXGroup "Add stopped · completed " d[0, -0.5, 0, 1.5]; AXButton "Done" d[0.0, 1, 0.0, 0]. By rule: R1: the shot is 1.5 pt taller (803 px to 806 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4) |
| e23-s1-partialadd-uncertain | size 1120x841 to 1120x844 px | size 1120x841 to 1120x844 px | light: the shot's size changed: 1120x841 to 1120x844 px; 10 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, -0.5, 0, 1.5]; AXGroup "Add stopped · completed " d[0, -0.5, 0, 1.5]; AXButton "Done" d[0.0, 1, 0.0, 0]. By rule: R1: the shot is 1.5 pt taller (841 px to 844 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); dark: the shot's size changed: 1120x841 to 1120x844 px; 10 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, -0.5, 0, 1.5]; AXGroup "Add stopped · completed " d[0, -0.5, 0, 1.5]; AXButton "Done" d[0.0, 1, 0.0, 0]. By rule: R1: the shot is 1.5 pt taller (841 px to 844 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4) |
| e23-s1-progress-stopping | size 1120x690 to 1120x692 px | size 1120x690 to 1120x692 px | light: the shot's size changed: 1120x690 to 1120x692 px; 9 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, 0, 0, 1]; AXGroup "Checking file" d[0, 0, 0, 1]; AXButton "Cancel" d[0.0, 1, 0.0, 0]. By rule: R1: the shot is 1.0 pt taller (690 px to 692 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); dark: the shot's size changed: 1120x690 to 1120x692 px; 9 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, 0, 0, 1]; AXGroup "Checking file" d[0, 0, 0, 1]; AXButton "Cancel" d[0.0, 1, 0.0, 0]. By rule: R1: the shot is 1.0 pt taller (690 px to 692 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4) |
| e23-s1-progress-stopping-uncertain | size 1120x838 to 1120x840 px | size 1120x838 to 1120x840 px | light: the shot's size changed: 1120x838 to 1120x840 px; 10 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, 0, 0, 1]; AXGroup "Checking file" d[0, 0, 0, 1]; AXButton "Cancel" d[0.0, 1, 0.0, 0]. By rule: R1: the shot is 1.0 pt taller (838 px to 840 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); dark: the shot's size changed: 1120x838 to 1120x840 px; 10 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, 0, 0, 1]; AXGroup "Checking file" d[0, 0, 0, 1]; AXButton "Cancel" d[0.0, 1, 0.0, 0]. By rule: R1: the shot is 1.0 pt taller (838 px to 840 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4) |
| e24-s1-git-setup-empty | size 1200x672 to 1200x680 px | size 1200x672 to 1200x680 px | light: the shot's size changed: 1200x672 to 1200x680 px; 9 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, 0, 0, 4]; AXGroup "Sign git commits with La" d[0, 0, 0, 4]; AXButton "Done" d[0.0, 4, 0.0, 0]. By rule: R1: the shot is 4.0 pt taller (672 px to 680 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); dark: the shot's size changed: 1200x672 to 1200x680 px; 9 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, 0, 0, 4]; AXGroup "Sign git commits with La" d[0, 0, 0, 4]; AXButton "Done" d[0.0, 4, 0.0, 0]. By rule: R1: the shot is 4.0 pt taller (672 px to 680 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4) |
| e24-s1-ssh-unknown-purpose | size 1200x812 to 1200x816 px | size 1200x812 to 1200x816 px | light: the shot's size changed: 1200x812 to 1200x816 px; 14 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, 0, 0, 2]; AXGroup "Allow one use of Develop" d[0, 0, 0, 2]; AXButton "Deny" d[0.0, 2, 0, 0]. By rule: R1: the shot is 2.0 pt taller (812 px to 816 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); dark: the shot's size changed: 1200x812 to 1200x816 px; 14 element(s) moved or resized, the largest AXGroup "AXGroup" d[0, 0, 0, 2]; AXGroup "Allow one use of Develop" d[0, 0, 0, 2]; AXButton "Deny" d[0.0, 2, 0, 0]. By rule: R1: the shot is 2.0 pt taller (812 px to 816 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4) |
| e5-s12-detail-long-title | 99632 px (2.301 %), 29 area(s) | 100836 px (2.329 %), 27 area(s) | light: R2 disabled Btn: 1 area(s) (Type login); moved: 17 area(s) (AXImage GitHub d[0, 1.5, 0, 0]; AXButton Copy password d[0, 3, 0, 0]; AXButton Open site d[0, 3, 0.0, 0]; ...); changed: 13 area(s) (AXButton Google, alex.morgan@gmail.com, Google, 033 076,  (only at the base); AXButton Google, alex.morgan@gmail.com, Google, 702 581,  (only after); AXButton Proton Mail, alex.morgan@proton.me, Proton Mail, (only after); ...); live value: 13 area(s) (two runs of the same code differ here); unexplained: 1 area(s). By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); R1: line boxes at the font's real line; live values (two runs of the same code differ there); dark: R2 disabled Btn: 1 area(s) (Type login); moved: 17 area(s) (AXImage GitHub d[0, 1.5, 0, 0]; AXButton Copy password d[0, 3, 0, 0]; AXButton Open site d[0, 3, 0.0, 0]; ...); changed: 11 area(s) (AXButton Google, alex.morgan@gmail.com, Google, 033 076,  (only at the base); AXButton Google, alex.morgan@gmail.com, Google, 702 581,  (only after); AXButton Proton Mail, alex.morgan@proton.me, Proton Mail, (only after); ...); live value: 11 area(s) (two runs of the same code differ here); unexplained: 1 area(s). By rule: R2: the disabled Btn(s) "Type login" drawn at 0.55 (LD-943 amended); R1: line boxes at the font's real line; live values (two runs of the same code differ there). R5: the title's three lines are 24 pt each (lineBox(18, 24)), 72 pt as the mockup's, so the detail below sits 3 pt lower (Copy password, Open site, Type login and Username +3.0); the area at 920,408 is a field box's edge, moved with it. Type login is at 0.55 (R2). |
| e5-s12-dialog-three-lines | same bytes | same bytes | - |
| e5-s12-help-three-lines | size 920x306 to 920x308 px | size 920x306 to 920x308 px | light: the shot's size changed: 920x306 to 920x308 px; 4 element(s) moved or resized, the largest AXTextField "Path" d[2, -0.5, -2, 0]; AXGroup "AXGroup" d[0, 0, 0, 1]; AXStaticText "The file Larsal writes f" d[0, 0.0, 0.0, 1]. By rule: R1: the shot is 1.0 pt taller (306 px to 308 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R3: PlainField text start, 2 pt further right ("Path"); dark: the shot's size changed: 920x306 to 920x308 px; 4 element(s) moved or resized, the largest AXTextField "Path" d[2, -0.5, -2, 0]; AXGroup "AXGroup" d[0, 0, 0, 1]; AXStaticText "The file Larsal writes f" d[0, 0.0, 0.0, 1]. By rule: R1: the shot is 1.0 pt taller (306 px to 308 px high), the sum of its line boxes at the font's real line (each line of 12 pt +0.6 pt, 13 pt -0.1, 14 pt +0.2, 16 pt +0.8, 18 pt +0.4); R3: PlainField text start, 2 pt further right ("Path") |
| e5-s12-organize-expires-off | 13126 px (0.239 %), 9 area(s) | 14111 px (0.257 %), 10 area(s) | light: R2 disabled Btn: 1 area(s) (In 3 months); R3 field: 5 area(s) (Title; Username; Website; ...); moved: 5 area(s) (AXTextField Title d[2, 0, -2, 0]; AXTextField Username d[2, 0, -2, 0]; AXTextField Website d[2, 0, -2, 0]; ...); changed: 3 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXStaticText 262 097 (only at the base); ...); live value: 3 area(s) (two runs of the same code differ here). By rule: R2: the disabled Btn(s) "In 3 months" already at 0.55 at the base (the app's own dim, taken out), look unchanged; R3: PlainField text start, 2 pt further right ("Title", "Username", "Website", "Add a tag", "Expiry date"); R1: line boxes at the font's real line; live values (two runs of the same code differ there); dark: R2 disabled Btn: 2 area(s) (In 3 months); R3 field: 5 area(s) (Title; Username; Website; ...); moved: 5 area(s) (AXTextField Title d[2, 0, -2, 0]; AXTextField Username d[2, 0, -2, 0]; AXTextField Website d[2, 0, -2, 0]; ...); changed: 3 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXStaticText 262 097 (only at the base); ...); live value: 3 area(s) (two runs of the same code differ here). By rule: R2: the disabled Btn(s) "In 3 months" already at 0.55 at the base (the app's own dim, taken out), look unchanged; R3: PlainField text start, 2 pt further right ("Title", "Username", "Website", "Add a tag", "Expiry date"); R1: line boxes at the font's real line; live values (two runs of the same code differ there) |
| e5-s12-organize-expires-on | 11461 px (0.209 %), 7 area(s) | 12020 px (0.219 %), 7 area(s) | light: R3 field: 4 area(s) (Title; Username; Website; ...); moved: 4 area(s) (AXTextField Title d[2, 0, -2, 0]; AXTextField Username d[2, 0, -2, 0]; AXTextField Website d[2, 0, -2, 0]; ...); changed: 3 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXStaticText 496 072 (only after); ...); live value: 3 area(s) (two runs of the same code differ here). By rule: R3: PlainField text start, 2 pt further right ("Title", "Username", "Website", "Add a tag"); R1: line boxes at the font's real line; live values (two runs of the same code differ there); dark: R3 field: 4 area(s) (Title; Username; Website; ...); moved: 4 area(s) (AXTextField Title d[2, 0, -2, 0]; AXTextField Username d[2, 0, -2, 0]; AXTextField Website d[2, 0, -2, 0]; ...); changed: 3 area(s) (AXStaticText Saved at 00:16 · encrypted (only at the base); AXStaticText Saved at 01:00 · encrypted (only after); AXStaticText 496 072 (only after); ...); live value: 3 area(s) (two runs of the same code differ here). By rule: R3: PlainField text start, 2 pt further right ("Title", "Username", "Website", "Add a tag"); R1: line boxes at the font's real line; live values (two runs of the same code differ there) |
| e5-s12-sharing-two-line-path | 101900 px (2.354 %), 13 area(s) | 111033 px (2.565 %), 12 area(s) | light: R3 mark: 2 area(s) (Keep group structure); R3 field: 2 area(s) (AXTextField; Path); moved: 12 area(s) (AXStaticText Full path: /Users/alex/Library/Mobile Documents/ d[0, 0.2, 0.0, 0.5]; AXGroup AXGroup d[0, 1, 0, 0]; AXStaticText Sharing is turned off. Turn on import or export  d[0, 1.0, 0, 0]; ...); changed: 1 area(s) (AXStaticText Saved at 00:21 · encrypted (only at the base); AXStaticText Saved at 01:06 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here). By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; R3: PlainField text start, 2 pt further right ("Path"); R1: line boxes at the font's real line; live values (two runs of the same code differ there); dark: R3 mark: 2 area(s) (Keep group structure); R3 field: 2 area(s) (AXTextField; Path); moved: 11 area(s) (AXStaticText Full path: /Users/alex/Library/Mobile Documents/ d[0, 0.2, 0.0, 0.5]; AXGroup AXGroup d[0, 1, 0, 0]; AXStaticText Sharing is turned off. Turn on import or export  d[0, 1.0, 0, 0]; ...); changed: 1 area(s) (AXStaticText Saved at 00:21 · encrypted (only at the base); AXStaticText Saved at 01:06 · encrypted (only after)); live value: 1 area(s) (two runs of the same code differ here). By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; R3: PlainField text start, 2 pt further right ("Path"); R1: line boxes at the font's real line; live values (two runs of the same code differ there) |
| e7-s5-panel-group-question | same bytes | same bytes | - |
| e7-s5-panel-vault-picker | 384 px (0.081 %), 1 area(s) | 376 px (0.079 %), 1 area(s) | light: R3 mark: 1 area(s) (Personal (its row's mark)). By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; dark: R3 mark: 1 area(s) (Personal (its row's mark)). By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top |
| lock-still-downloading | 8689 px (0.201 %), 1 area(s), live values only | 8737 px (0.202 %), 1 area(s), live values only | light: live value: 1 area(s) (two runs of the same code differ here); dark: live value: 1 area(s) (two runs of the same code differ here) |
| states-still-downloading | 16404 px (0.379 %), 18 area(s) | 16623 px (0.384 %), 17 area(s) | light: live value: 17 area(s) (two runs of the same code differ here); unexplained: 1 area(s). By rule: live values (two runs of the same code differ there); dark: live value: 16 area(s) (two runs of the same code differ here); unexplained: 1 area(s). By rule: live values (two runs of the same code differ there). The area at 1176,264 is Type login behind the sheet, now at 0.55 (R2); the sheet's tree holds no node of the window behind it. |
| w07-dialogs-browser-asks-for-an-entry-form-line | 361 px (0.062 %), 2 area(s) | 339 px (0.058 %), 2 area(s) | light: R3 mark: 2 area(s) (GitHub, alex-dev (its row's mark); GitHub (work bot), morgan-labs-ci (its row's mark)). By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top; dark: R3 mark: 2 area(s) (GitHub, alex-dev (its row's mark); GitHub (work bot), morgan-labs-ci (its row's mark)). By rule: R3: the check mark's tick and the unchecked border (1 pt --control), and R5: the mark at its row's top |
| w07-dialogs-connect-a-browser-words | 3415 px (0.629 %), 1 area(s) | 3649 px (0.672 %), 1 area(s) | light: R3 field: 1 area(s) (Name); moved: 1 area(s) (AXTextField Name d[2, 0, -2, 0]). By rule: R3: PlainField text start, 2 pt further right ("Name"); R1: line boxes at the font's real line; dark: R3 field: 1 area(s) (Name); moved: 1 area(s) (AXTextField Name d[2, 0, -2, 0]). By rule: R3: PlainField text start, 2 pt further right ("Name"); R1: line boxes at the font's real line |

## R2 on the shots: every disabled button

dims.py: a view drawn whole at opacity a over its ground G gives p = a q + (1 - a) G, so the sum of |p - G| over the button's box, after the change over the base, is a after over a before: 0.55 for a Btn drawn ready at the base, 0.55 / 0.45 = 1.22 for one the app dimmed to .45 itself (FileButton), 1.0 for a button whose look did not change (IconButton, Bare, a link, a tab, a Btn inside a group dimmed as a whole). G is the most common colour 1 to 2 pt outside the box. Run 63 against run 64d, every shot with a disabled button. Each shot's own scale: its PNG's width over the width of its tree's root (1 pixel per point in the QR sheets, 2 in the others). Readings: 0.50 to 0.60 a Btn drawn ready at the base; 1.10 to 1.30 a button the app dimmed to .45 at the base; 0.97 to 1.03 a look that did not change (a Btn the app dimmed to .55 itself at the base, In 3 months, Clear, Save Image… and Share…, is already at 0.55).

| Frame | Theme | Disabled button | Ink after over base | Reading |
|---|---|---|---|---|
| dialogs-wi-fi-as-qr | light | Save Image… | 1.0 | Btn already at 0.55 at the base, look unchanged |
| dialogs-wi-fi-as-qr | light | Share… | 1.0 | Btn already at 0.55 at the base, look unchanged |
| e16-s8-linked-unlock | light | Use Touch ID | 1.0 | look unchanged |
| e16-s8-main-status | light | Type login | 0.549 | Btn, ready at the base, now 0.55 |
| e21-s1-qr-dense-1x | light | Share… | 0.999 | Btn already at 0.55 at the base, look unchanged |
| e21-s1-qr-dense-2x | light | Share… | 1.0 | Btn already at 0.55 at the base, look unchanged |
| e21-s1-qr-entry | light | Save Image… | 1.0 | Btn already at 0.55 at the base, look unchanged |
| e21-s1-qr-entry | light | Share… | 0.999 | Btn already at 0.55 at the base, look unchanged |
| e21-s1-qr-popup | light | Share… | 0.999 | Btn already at 0.55 at the base, look unchanged |
| e21-s1-qr-size | light | Save Image… | 1.0 | Btn already at 0.55 at the base, look unchanged |
| e21-s1-qr-size | light | Share… | 0.999 | Btn already at 0.55 at the base, look unchanged |
| e21-s1-qr-wifi | light | Share… | 0.999 | Btn already at 0.55 at the base, look unchanged |
| e22-s1-recipients-mixed | light | Encrypt File | 1.133 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-add-checking | light | Add Encrypted Copies | 1.105 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-add-input | light | Add Encrypted Copies | 1.105 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-add | light | Add Encrypted Copies | 1.105 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-binary | light | Previous | 1.252 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-empty | light | Up | 1.214 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-empty | light | Open | 1.215 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-empty | light | Save Out… | 1.216 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-empty | light | Rename… | 1.216 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-empty | light | Delete… | 1.216 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-empty | light | Review Recovery… | 1.217 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-saveout-uncertain | light | Up | 1.214 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-saveout-uncertain | light | Open | 1.215 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-saveout-uncertain | light | Save Out… | 1.216 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-saveout-uncertain | light | Rename… | 1.216 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-saveout-uncertain | light | Delete… | 1.216 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-saveout-uncertain | light | Review Recovery… | 1.196 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-stopping | light | Up | 1.214 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-stopping | light | Open | 1.215 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-stopping | light | Save Out… | 1.216 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-stopping | light | Rename… | 1.216 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-stopping | light | Delete… | 1.216 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-stopping | light | Review Recovery… | 1.217 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-uncertain | light | Up | 1.214 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-uncertain | light | Open | 1.215 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-uncertain | light | Save Out… | 1.216 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-uncertain | light | Rename… | 1.216 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-uncertain | light | Delete… | 1.216 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-uncertain | light | Review Recovery… | 1.217 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list | light | Up | 1.214 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list | light | Review Recovery… | 1.217 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-opened | light | Previous Page | 1.217 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-opened | light | Next Page | 1.216 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-pdf | light | Previous Page | 1.25 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-saveout | light | Save Readable Copy | 1.127 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-unlock | light | Unlock Folder | 1.133 | dimmed to .45 by the app at the base, now 0.55 |
| e5-s12-detail-long-title | light | Type login | 0.549 | Btn, ready at the base, now 0.55 |
| e5-s12-organize-expires-off | light | In 3 months | 1.0 | Btn already at 0.55 at the base, look unchanged |
| e5-s12-sharing-two-line-path | light | Group | 1.0 | look unchanged |
| e5-s12-sharing-two-line-path | light | Icon | 1.0 | look unchanged |
| e5-s12-sharing-two-line-path | light | Auto-Type | 1.0 | look unchanged |
| e5-s12-sharing-two-line-path | light | Browser | 1.0 | look unchanged |
| e5-s12-sharing-two-line-path | light | Properties | 1.0 | look unchanged |
| e7-s4-unlock-panel | light | Use Touch ID | 1.0 | look unchanged |
| e7-s5-placement-vault | light | Vault | 1.0 | look unchanged |
| e7-s5-placement-vault | light | Entry | 1.0 | look unchanged |
| e7-s5-verify-panel-busy | light | Show password | 1.0 | look unchanged |
| e7-s5-verify-panel-busy | light | Cancel | 1.0 | look unchanged |
| e7-s5-verify-panel-busy | light | Confirm | 1.0 | look unchanged |
| e7-s5-verify-panel-touch | light | Show password | 1.0 | look unchanged |
| e7-s5-verify-panel-touch | light | Cancel | 1.0 | look unchanged |
| e7-s5-verify-panel-touch | light | Confirm | 1.0 | look unchanged |
| editor-editor-auto-type | light | Add window | 0.549 | Btn, ready at the base, now 0.55 |
| editor-editor-entry | light | In 3 months | 1.0 | Btn already at 0.55 at the base, look unchanged |
| editor-editor-history | light | Show | 0.548 | Btn, ready at the base, now 0.55 |
| editor-editor-history | light | Restore | 0.549 | Btn, ready at the base, now 0.55 |
| editor-editor-history | light | Delete version | 1.0 | look unchanged |
| editor-editor-ssh-agent | light | From a file on this Mac | 0.995 | look unchanged |
| editor-editor-ssh-agent | light | Copy public key | 0.549 | Btn, ready at the base, now 0.55 |
| editor-editor-ssh-agent | light | Less | None | - |
| editor-editor-ssh-agent | light | More | None | - |
| editor-editor-ssh-agent | light | Add to agent now | None | - |
| editor-editor-ssh-agent | light | Remove from agent | None | - |
| editor-new-entry | light | In 3 months | 1.0 | Btn already at 0.55 at the base, look unchanged |
| generator-generator-in-the-window | light | Type login | 0.549 | Btn, ready at the base, now 0.55 |
| lock-locked-password-key-file-security-key | light | Use Touch ID | 1.0 | look unchanged |
| lock-locked-touch-id | light | Unlock with Touch ID | 1.0 | look unchanged |
| lock-locked-vault-switcher | light | Import… | 1.0 | look unchanged |
| lock-locked-vault-switcher | light | Vault Settings…, ⇧⌘, | 1.0 | look unchanged |
| lock-locked-vault-switcher | light | Lock Personal, ⌘L | 1.0 | look unchanged |
| lock-welcome | light | Import…, From CSV or another password ma | 1.0 | look unchanged |
| main-main-window-dark | light | Type login | 0.55 | Btn, ready at the base, now 0.55 |
| main-main-window-light | light | Type login | 0.549 | Btn, ready at the base, now 0.55 |
| reports-reports-breach-check | light | Check with a downloaded list instead | 1.0 | look unchanged |
| settings-settings-auto-type | light | Forward | 1.0 | look unchanged |
| settings-settings-auto-type | light | Change | 0.541 | Btn, ready at the base, now 0.55 |
| settings-settings-browser-integration | light | Forward | 1.0 | look unchanged |
| settings-settings-general | light | Back | 1.0 | look unchanged |
| settings-settings-general | light | Forward | 1.0 | look unchanged |
| settings-settings-general | light | Hide by, Minimize | None | - |
| settings-settings-security | light | Forward | 1.0 | look unchanged |
| settings-settings-security | light | Less | 1.0 | look unchanged |
| settings-settings-security | light | More | 1.0 | look unchanged |
| settings-settings-shortcuts | light | Forward | 1.0 | look unchanged |
| settings-settings-ssh-agent | light | Forward | 1.0 | look unchanged |
| states-copied | light | Type login | 0.549 | Btn, ready at the base, now 0.55 |
| states-favorites-tags-open | light | Type login | 0.549 | Btn, ready at the base, now 0.55 |
| states-more-menu | light | Type Login, ⇧⌘V | 1.0 | look unchanged |
| states-more-menu | light | Show Code as QR | 1.0 | look unchanged |
| states-more-menu | light | Move to Group ▸ | 1.0 | look unchanged |
| states-needs-attention | light | Type login | 0.549 | Btn, ready at the base, now 0.55 |
| states-new-empty-vault | light | New Entry | 0.548 | Btn, ready at the base, now 0.55 |
| states-new-empty-vault | light | Import, CSV and other managers | 1.0 | look unchanged |
| states-search-tips | light | Type login | 0.549 | Btn, ready at the base, now 0.55 |
| states-server-with-ssh-key | light | Load key | 0.548 | Btn, ready at the base, now 0.55 |
| states-unsaved-changes | light | Type login | 0.549 | Btn, ready at the base, now 0.55 |
| states-vault-switcher | light | Import… | 1.0 | look unchanged |
| vault-new-vault-step-2 | light | Cipher | 1.0 | look unchanged |
| vault-new-vault-step-2 | light | Key derivation | 1.0 | look unchanged |
| vault-vault-settings-recycle-bin | light | Less | 1.0 | look unchanged |
| vault-vault-settings-recycle-bin | light | More | 1.0 | look unchanged |
| w-15-larsal-settings | light | Forward | 1.0 | look unchanged |
| w-15-list-banner | light | Type login | 0.549 | Btn, ready at the base, now 0.55 |
| w-15-list-inside-share | light | Type login | 0.549 | Btn, ready at the base, now 0.55 |
| w-15-sharing-inactive | light | Group | 1.0 | look unchanged |
| w-15-sharing-inactive | light | Icon | 1.0 | look unchanged |
| w-15-sharing-inactive | light | Auto-Type | 1.0 | look unchanged |
| w-15-sharing-inactive | light | Browser | 1.0 | look unchanged |
| w-15-sharing-inactive | light | Properties | 1.0 | look unchanged |
| w-15-sharing-inactive | light | Browse… | 1.0 | look unchanged |
| w-15-sharing-inactive | light | Show password | 1.0 | look unchanged |
| w-15-sharing-inactive | light | Open generator (⌥⌘G) | 1.0 | look unchanged |
| w-15-sharing-inactive | light | Clear | 1.0 | Btn already at 0.55 at the base, look unchanged |
| w-15-sharing-sync | light | Group | 1.0 | look unchanged |
| w-15-sharing-sync | light | Icon | 1.0 | look unchanged |
| w-15-sharing-sync | light | Auto-Type | 1.0 | look unchanged |
| w-15-sharing-sync | light | Browser | 1.0 | look unchanged |
| w-15-sharing-sync | light | Properties | 1.0 | look unchanged |
| dialogs-wi-fi-as-qr | dark | Save Image… | 1.022 | Btn already at 0.55 at the base, look unchanged |
| dialogs-wi-fi-as-qr | dark | Share… | 1.024 | Btn already at 0.55 at the base, look unchanged |
| e16-s8-linked-unlock | dark | Use Touch ID | 1.0 | look unchanged |
| e16-s8-main-status | dark | Type login | 0.55 | Btn, ready at the base, now 0.55 |
| e21-s1-qr-dense-1x | dark | Share… | 1.024 | Btn already at 0.55 at the base, look unchanged |
| e21-s1-qr-dense-2x | dark | Share… | 1.022 | Btn already at 0.55 at the base, look unchanged |
| e21-s1-qr-entry | dark | Save Image… | 1.023 | Btn already at 0.55 at the base, look unchanged |
| e21-s1-qr-entry | dark | Share… | 1.025 | Btn already at 0.55 at the base, look unchanged |
| e21-s1-qr-popup | dark | Share… | 1.024 | Btn already at 0.55 at the base, look unchanged |
| e21-s1-qr-size | dark | Save Image… | 1.023 | Btn already at 0.55 at the base, look unchanged |
| e21-s1-qr-size | dark | Share… | 1.024 | Btn already at 0.55 at the base, look unchanged |
| e21-s1-qr-wifi | dark | Share… | 1.024 | Btn already at 0.55 at the base, look unchanged |
| e22-s1-recipients-mixed | dark | Encrypt File | 1.151 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-add-checking | dark | Add Encrypted Copies | 1.125 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-add-input | dark | Add Encrypted Copies | 1.125 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-add | dark | Add Encrypted Copies | 1.125 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-binary | dark | Previous | 1.259 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-empty | dark | Up | 1.223 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-empty | dark | Open | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-empty | dark | Save Out… | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-empty | dark | Rename… | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-empty | dark | Delete… | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-empty | dark | Review Recovery… | 1.22 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-saveout-uncertain | dark | Up | 1.223 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-saveout-uncertain | dark | Open | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-saveout-uncertain | dark | Save Out… | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-saveout-uncertain | dark | Rename… | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-saveout-uncertain | dark | Delete… | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-saveout-uncertain | dark | Review Recovery… | 1.188 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-stopping | dark | Up | 1.223 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-stopping | dark | Open | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-stopping | dark | Save Out… | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-stopping | dark | Rename… | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-stopping | dark | Delete… | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-stopping | dark | Review Recovery… | 1.22 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-uncertain | dark | Up | 1.223 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-uncertain | dark | Open | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-uncertain | dark | Save Out… | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-uncertain | dark | Rename… | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-uncertain | dark | Delete… | 1.221 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list-uncertain | dark | Review Recovery… | 1.22 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list | dark | Up | 1.223 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-list | dark | Review Recovery… | 1.22 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-opened | dark | Previous Page | 1.24 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-opened | dark | Next Page | 1.24 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-pdf | dark | Previous Page | 1.257 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-saveout | dark | Save Readable Copy | 1.147 | dimmed to .45 by the app at the base, now 0.55 |
| e23-s1-unlock | dark | Unlock Folder | 1.151 | dimmed to .45 by the app at the base, now 0.55 |
| e5-s12-detail-long-title | dark | Type login | 0.55 | Btn, ready at the base, now 0.55 |
| e5-s12-organize-expires-off | dark | In 3 months | 1.0 | Btn already at 0.55 at the base, look unchanged |
| e5-s12-sharing-two-line-path | dark | Group | 1.0 | look unchanged |
| e5-s12-sharing-two-line-path | dark | Icon | 1.0 | look unchanged |
| e5-s12-sharing-two-line-path | dark | Auto-Type | 1.0 | look unchanged |
| e5-s12-sharing-two-line-path | dark | Browser | 1.0 | look unchanged |
| e5-s12-sharing-two-line-path | dark | Properties | 1.0 | look unchanged |
| e7-s4-unlock-panel | dark | Use Touch ID | 1.0 | look unchanged |
| e7-s5-placement-vault | dark | Vault | 1.0 | look unchanged |
| e7-s5-placement-vault | dark | Entry | 1.0 | look unchanged |
| e7-s5-verify-panel-busy | dark | Show password | 1.0 | look unchanged |
| e7-s5-verify-panel-busy | dark | Cancel | 1.0 | look unchanged |
| e7-s5-verify-panel-busy | dark | Confirm | 1.0 | look unchanged |
| e7-s5-verify-panel-touch | dark | Show password | 1.0 | look unchanged |
| e7-s5-verify-panel-touch | dark | Cancel | 1.0 | look unchanged |
| e7-s5-verify-panel-touch | dark | Confirm | 1.0 | look unchanged |
| editor-editor-auto-type | dark | Add window | 0.55 | Btn, ready at the base, now 0.55 |
| editor-editor-entry | dark | In 3 months | 1.0 | Btn already at 0.55 at the base, look unchanged |
| editor-editor-history | dark | Show | 0.55 | Btn, ready at the base, now 0.55 |
| editor-editor-history | dark | Restore | 0.55 | Btn, ready at the base, now 0.55 |
| editor-editor-history | dark | Delete version | 1.0 | look unchanged |
| editor-editor-ssh-agent | dark | From a file on this Mac | 0.996 | look unchanged |
| editor-editor-ssh-agent | dark | Copy public key | 0.55 | Btn, ready at the base, now 0.55 |
| editor-editor-ssh-agent | dark | Less | None | - |
| editor-editor-ssh-agent | dark | More | None | - |
| editor-editor-ssh-agent | dark | Add to agent now | None | - |
| editor-editor-ssh-agent | dark | Remove from agent | None | - |
| editor-new-entry | dark | In 3 months | 1.0 | Btn already at 0.55 at the base, look unchanged |
| generator-generator-in-the-window | dark | Type login | 0.55 | Btn, ready at the base, now 0.55 |
| lock-locked-password-key-file-security-key | dark | Use Touch ID | 1.0 | look unchanged |
| lock-locked-touch-id | dark | Unlock with Touch ID | 1.0 | look unchanged |
| lock-locked-vault-switcher | dark | Import… | 1.0 | look unchanged |
| lock-locked-vault-switcher | dark | Vault Settings…, ⇧⌘, | 1.0 | look unchanged |
| lock-locked-vault-switcher | dark | Lock Personal, ⌘L | 1.0 | look unchanged |
| lock-welcome | dark | Import…, From CSV or another password ma | 1.0 | look unchanged |
| main-main-window-dark | dark | Type login | 0.55 | Btn, ready at the base, now 0.55 |
| main-main-window-light | dark | Type login | 0.549 | Btn, ready at the base, now 0.55 |
| reports-reports-breach-check | dark | Check with a downloaded list instead | 1.0 | look unchanged |
| settings-settings-auto-type | dark | Forward | 1.0 | look unchanged |
| settings-settings-auto-type | dark | Change | 0.553 | Btn, ready at the base, now 0.55 |
| settings-settings-browser-integration | dark | Forward | 1.0 | look unchanged |
| settings-settings-general | dark | Back | 1.0 | look unchanged |
| settings-settings-general | dark | Forward | 1.0 | look unchanged |
| settings-settings-general | dark | Hide by, Minimize | None | - |
| settings-settings-security | dark | Forward | 1.0 | look unchanged |
| settings-settings-security | dark | Less | 1.0 | look unchanged |
| settings-settings-security | dark | More | 1.0 | look unchanged |
| settings-settings-shortcuts | dark | Forward | 1.0 | look unchanged |
| settings-settings-ssh-agent | dark | Forward | 1.0 | look unchanged |
| states-copied | dark | Type login | 0.55 | Btn, ready at the base, now 0.55 |
| states-favorites-tags-open | dark | Type login | 0.55 | Btn, ready at the base, now 0.55 |
| states-more-menu | dark | Type Login, ⇧⌘V | 1.0 | look unchanged |
| states-more-menu | dark | Show Code as QR | 1.0 | look unchanged |
| states-more-menu | dark | Move to Group ▸ | 1.0 | look unchanged |
| states-needs-attention | dark | Type login | 0.55 | Btn, ready at the base, now 0.55 |
| states-new-empty-vault | dark | New Entry | 0.549 | Btn, ready at the base, now 0.55 |
| states-new-empty-vault | dark | Import, CSV and other managers | 1.0 | look unchanged |
| states-search-tips | dark | Type login | 0.55 | Btn, ready at the base, now 0.55 |
| states-server-with-ssh-key | dark | Load key | 0.55 | Btn, ready at the base, now 0.55 |
| states-unsaved-changes | dark | Type login | 0.55 | Btn, ready at the base, now 0.55 |
| states-vault-switcher | dark | Import… | 1.0 | look unchanged |
| vault-new-vault-step-2 | dark | Cipher | 1.0 | look unchanged |
| vault-new-vault-step-2 | dark | Key derivation | 1.0 | look unchanged |
| vault-vault-settings-recycle-bin | dark | Less | 1.0 | look unchanged |
| vault-vault-settings-recycle-bin | dark | More | 1.0 | look unchanged |
| w-15-larsal-settings | dark | Forward | 1.0 | look unchanged |
| w-15-list-banner | dark | Type login | 0.55 | Btn, ready at the base, now 0.55 |
| w-15-list-inside-share | dark | Type login | 0.55 | Btn, ready at the base, now 0.55 |
| w-15-sharing-inactive | dark | Group | 1.0 | look unchanged |
| w-15-sharing-inactive | dark | Icon | 1.0 | look unchanged |
| w-15-sharing-inactive | dark | Auto-Type | 1.0 | look unchanged |
| w-15-sharing-inactive | dark | Browser | 1.0 | look unchanged |
| w-15-sharing-inactive | dark | Properties | 1.0 | look unchanged |
| w-15-sharing-inactive | dark | Browse… | 1.0 | look unchanged |
| w-15-sharing-inactive | dark | Show password | 1.0 | look unchanged |
| w-15-sharing-inactive | dark | Open generator (⌥⌘G) | 1.0 | look unchanged |
| w-15-sharing-inactive | dark | Clear | 1.0 | Btn already at 0.55 at the base, look unchanged |
| w-15-sharing-sync | dark | Group | 1.0 | look unchanged |
| w-15-sharing-sync | dark | Icon | 1.0 | look unchanged |
| w-15-sharing-sync | dark | Auto-Type | 1.0 | look unchanged |
| w-15-sharing-sync | dark | Browser | 1.0 | look unchanged |
| w-15-sharing-sync | dark | Properties | 1.0 | look unchanged |

## Images

In the repository, under design/parity/e5-s12/: app/<theme>/<frame>.png (the shot after the change, run 64d) and diff/<theme>/<frame>.png (C2's pixel method against the reference; red: a difference, yellow: anti-aliasing) for every frame the change moved or that fails after it. Under larsal-checkpoints/resume-2026-11-06/builds/e5s12a/r1/proof/ (not in the repository), with their SHA-256: every shot of runs 63, 64c and 64d, the proposal frames rendered from proposals.html (c2/render3/proposals/), the probe's two frames (c2/render3/probe/; c2/probe-1/ and c2/render-try1/ hold two earlier tries of it), and C2's diff pictures of the base and of the change against the reference and of the change against the base (c2/m1/).

| Image | SHA-256 |
|---|---|
| c2/m1/diff-after/dark/dialogs-add-one-time-code.png | 027cf15a923a5f7a69dec9a286bc81e79462542e4fbeb78cf53817ad459dabfd |
| c2/m1/diff-after/dark/dialogs-browser-asks-for-an-entry.png | 8497a0338d3b8a886ffdbd03a0f862d6d8c0df7ad9acd9c959dc5fbf1bd76d16 |
| c2/m1/diff-after/dark/dialogs-changed-on-disk.png | bf9a648dc402b24cd77081047effa3ae90963032299560db5257692c60b24083 |
| c2/m1/diff-after/dark/dialogs-clone-entry.png | 13accec59e05a2a6ad6584d0ae2ce3e792320423cb0b16c90a7cf949683f6a01 |
| c2/m1/diff-after/dark/dialogs-connect-a-browser.png | 013a3e69d22abbebc79900e150496c761bfc4518c45d6c9418a20a919d712528 |
| c2/m1/diff-after/dark/dialogs-create-key-file.png | 534643a7c00d269edad8d5f19fe270e9e8b66a245b55875f3e723cc670bc840a |
| c2/m1/diff-after/dark/dialogs-move-to-recycle-bin.png | 0eb143035b39303ec6f388e05d06229e70be965e927d2bcd3e4c9fc4f7fdf456 |
| c2/m1/diff-after/dark/dialogs-new-group.png | 3d5373eb281621dc7029dbb119d0e7519865f9e6c84b54f2bf6c24165514cace |
| c2/m1/diff-after/dark/dialogs-one-time-code-as-qr.png | aa37fad102bf823cbf9ceb24467e63f8a2bd7f1ca4ae358bd4a2deaf3935fe7d |
| c2/m1/diff-after/dark/e16-s8-add-server.png | 595540cb632264927bcc868217b14f589fe65c356a0cbb941f453d2e3ac5c5dd |
| c2/m1/diff-after/dark/e16-s8-main-status.png | 274fa1f69ae019aec7837d60edf58c01e0301ad954a808b041075cc85ceb51f3 |
| c2/m1/diff-after/dark/e16-s8-vault-sync.png | af3f11af30879087fa93dba8e9938c94c92797825be5653bfea7d700b3879777 |
| c2/m1/diff-after/dark/e22-s1-cleanup.png | a7e8174f45a69b667e37c1cdc76a12982546da6fe7a9fa7e39e260a953d6a757 |
| c2/m1/diff-after/dark/e22-s1-collision.png | ffe5a12b2c267b95a7afffe46cff00b366cb88c41345928d10db6c531e2503c0 |
| c2/m1/diff-after/dark/e22-s1-complete.png | 064e84eb4fd32e784c7634c137943ad580b412f211b42aa4545c5530a7cd4cf4 |
| c2/m1/diff-after/dark/e22-s1-key.png | f543ec038be408df525fda0e411e3f0aa5f45a9d2f3a9d781e8b8a003886fecd |
| c2/m1/diff-after/dark/e23-s1-complete.png | 1a1c54206bb60ce37c2f102a63ab44c01b2f9f45273471d3e494972fea57e376 |
| c2/m1/diff-after/dark/e23-s1-empty.png | 2d6808b6758177e16e9c6df53b99ec8b8740103c9e17100b7114d6d8246bd88f |
| c2/m1/diff-after/dark/e23-s1-list.png | dc6c8fd61b3ea7eb030c605b1bce7e8f897c1bf672dc7b47d4327d2117263e39 |
| c2/m1/diff-after/dark/e23-s1-newfolder.png | 3aa3d7250a86f22f8969daaf9ab68f1e378b4d0dcf7164344034b92211e2d91a |
| c2/m1/diff-after/dark/e23-s1-unlock.png | 69b83da3e8abaa2ef45394eb5ecf7f2561dd1f9d3cc230fc4c62054d11716d43 |
| c2/m1/diff-after/dark/e24-s1-git-error.png | e9ab16e365fbcd873466c21bb3ac67801c500620fbfc5b608ac7e1e4567a2d45 |
| c2/m1/diff-after/dark/e24-s1-new-ssh-ecdsa.png | 9eb87e15212a724ecd897f1665bc642b54bd7eb95ca4ae60bd65bae9ba14259b |
| c2/m1/diff-after/dark/e24-s1-new-ssh-rsa.png | a7affdfba18bfd9e250001bd9f167766e28d7fc6e9cefe4d20393d53d65aef27 |
| c2/m1/diff-after/dark/e24-s1-new-ssh.png | fe7bf09e5bb9e6730877d846d20fa296f3a274d106a6106abc18165b5eb8c135 |
| c2/m1/diff-after/dark/e24-s1-ssh-save-error.png | b3d64bde193447d84a85b3109c81ffc1d3e4a765eefd5b6165f03119f4d41120 |
| c2/m1/diff-after/dark/e24-s1-ssh-unknown.png | 2eb7eb782a6f96edebc43d8b21827224e5faae81c6064d7d077ff220b8a63f4a |
| c2/m1/diff-after/dark/e7-s4-vault-picker.png | 2dabda8e39e9ca583fa633339d6c581a1e6117cda8284c15c49dab1f796b7e18 |
| c2/m1/diff-after/dark/editor-editor-advanced.png | 986e6a8d204abaf50bd27a14241c0ee6decb4b961f021778c5e844bf33c5195b |
| c2/m1/diff-after/dark/editor-editor-auto-type.png | 2d581813e5b31876170636fdc06374a62dd868c729f443cb83354158c63cb772 |
| c2/m1/diff-after/dark/editor-editor-browser.png | c91907c620bdd5f0526d7bb84b5887ad222b6db1ce3d21f2c5a5a1ccd312eda7 |
| c2/m1/diff-after/dark/editor-editor-entry.png | 755184d734c1df3f721fe52ce8b522defbf3765b20f30e29731c62fb35866f16 |
| c2/m1/diff-after/dark/editor-editor-history.png | bfa5fe181ee0ae73741a9775693e01d3de1edcd0610f7785e21e1025814cae96 |
| c2/m1/diff-after/dark/editor-editor-icon.png | c090069b4acf1b819451d863f3c9b37c851a0f5153ba8a2c9cea64b706f8028d |
| c2/m1/diff-after/dark/editor-editor-properties.png | fbdcc123f0ca9df83c7a13d81975d5b860adb4e4e43c952fb9307abf593a6c1b |
| c2/m1/diff-after/dark/editor-editor-ssh-agent.png | d40c1f8422b126a13cbaf327e56bb156afd0a0490513a524e066e99e5dcdc05a |
| c2/m1/diff-after/dark/editor-new-entry.png | 86db28498f3c8735c302fc785825b47e354f663d9d61700a41d4f171678a9da0 |
| c2/m1/diff-after/dark/generator-generator-in-the-window.png | cde803a145e2931c34186ce100a209a2ef6f169d0718c9f1bd9b4004c85c3203 |
| c2/m1/diff-after/dark/generator-passphrase.png | 64c1e4a64d1e75808f0bb094c92da1293494ea4374e88ddf101c3896d4907028 |
| c2/m1/diff-after/dark/generator-password.png | 3df0fefa57108041e9586b4b1303d1073012d97c919f1715cbe80ee5761a3da6 |
| c2/m1/diff-after/dark/lock-locked-password-key-file-security-key.png | 088cdc66623a3a6cd1bd210d918129fad4c0b4084a0ea6bd06e8a107deb969be |
| c2/m1/diff-after/dark/lock-locked-touch-id.png | cdd088b2924c447ac3851827787a85a8c85df8ab5cfb00afb2abe8ce1b122ba9 |
| c2/m1/diff-after/dark/lock-locked-vault-switcher.png | 6ea0f6071b70be5d520c2f465929f89ff9c8fb3acd00871db5e9d30e16e7a340 |
| c2/m1/diff-after/dark/lock-welcome.png | fca5fb0650377d13d45004e52c86363ccf2e80363edd1616d02d41b3dc7ab814 |
| c2/m1/diff-after/dark/main-main-window-dark.png | 7cbbb2c978ef6718f7e82439d6a072f79717efa7e4f19c5bb23a9c46148132ae |
| c2/m1/diff-after/dark/main-main-window-light.png | 204acc929d1a3d7d837cffb42439f01d60ec863f0b9ad27d9c2a1a5329f7af20 |
| c2/m1/diff-after/dark/menubar-auto-type-picker.png | eabb12b948cf4fd45637c2365bdd3150785af36e68e161296a1750eb636f8c16 |
| c2/m1/diff-after/dark/settings-settings-auto-type.png | d4e45e43bbd65365e634322d9f426544476c18121f5b8c46c15a21ab8ab78b4a |
| c2/m1/diff-after/dark/states-card.png | e13da6f92e6588ce21a4762125fb1ba007a79be13f23b3bf8b9e0c61ddf5ea5a |
| c2/m1/diff-after/dark/states-copied.png | 97c45f558b041949e0d9371b892856a07b6a8cfdabd6f2a2fa776200776b26da |
| c2/m1/diff-after/dark/states-delete-as-a-sheet.png | 32b251568d2440d4b6076430cc2683673f72f4b83eed305286f9242d26fc0902 |
| c2/m1/diff-after/dark/states-favorites-tags-open.png | a69a3c5385e528af720ab8459ad4fc253c6405321385a3daa1bb88711b6830da |
| c2/m1/diff-after/dark/states-more-menu.png | 809eccc7ea65aa1450d2ad247b82dc80347c7ec04475250069a7d16cfe7515ee |
| c2/m1/diff-after/dark/states-needs-attention.png | 552d7518da12f2e33826de96552ca11e02fc6ee1b39eedd84a766cec940b2468 |
| c2/m1/diff-after/dark/states-new-empty-vault.png | 9a478e90c9aca35ad504dcad86640bcfbefbb35062a488091c343bafd36b3609 |
| c2/m1/diff-after/dark/states-recycle-bin.png | fc9d70f48235356b6bb62a1f909beeb345aba84c6c1088fb03929fa38dee60a3 |
| c2/m1/diff-after/dark/states-search-tips.png | 8aca13d562bca97bd6c5fff0b88054e4e6f9d0ab72a1698685762c9ea73daa3f |
| c2/m1/diff-after/dark/states-search-with-no-result.png | 6caf1dd3a8c0a3f30f70dfd6fb68bb28931a3881bd673ac2a7eaa5ba9a769056 |
| c2/m1/diff-after/dark/states-server-with-ssh-key.png | 2de4de84b586e50f55d84604526649ae7a93669ee5e633c22e71ee84324f3e99 |
| c2/m1/diff-after/dark/states-sort-menu.png | 146a4bb53f257f03efd0c23df70ae5497c1aa1e28aac9b0ff658a92178c782a7 |
| c2/m1/diff-after/dark/states-unsaved-changes.png | 7acd9b7323e46ef1c9f38c666592093ddc9f21cdc6c917d89c2730daec9e81fb |
| c2/m1/diff-after/dark/states-vault-switcher.png | 60bc67b082ca5798243f76b8d21f5dbc1faa442e08671cd2538553a58f735b53 |
| c2/m1/diff-after/dark/states-wi-fi.png | b304ca0eeee614e0d169018a05a73aa813371d40d29729ea06df926d0b7842f8 |
| c2/m1/diff-after/dark/vault-new-vault-step-1.png | 0a3a229e1c0525f9d5217e02a7a19f6bdbda4952a87f569b5f55e94e407e2c26 |
| c2/m1/diff-after/dark/vault-new-vault-step-2.png | a8da1293c2f7f118b417c95353b14a9c321e5e3db57a7c2ca3ecf306742bcbdb |
| c2/m1/diff-after/dark/vault-new-vault-step-3.png | 019afee54aea88b294f8687e4772b4dbdd128009c4541252c322438a91e6f2b3 |
| c2/m1/diff-after/dark/vault-vault-settings-general.png | 03b311cc2a413706b12b267b749f0b27c89e9dc2381319acd73247426f58dfb5 |
| c2/m1/diff-after/dark/w-15-larsal-settings.png | 81d71de16b258992986383cc1e5930b545b83c12a385d678b5d15d6268a81f80 |
| c2/m1/diff-after/dark/w-15-list-approval.png | e3f02118c3c318cebb2aafe9b7da98e5a23d51f05ee0bbc4a7ecbd98e3a8ae21 |
| c2/m1/diff-after/dark/w-15-list-banner.png | a22e668d98c69e24a69af67727c200f34f62cf254b930d7bd311485ff4fcd488 |
| c2/m1/diff-after/dark/w-15-list-inside-share.png | 16588a606484a8a8c6f69ab5fe0eea424c6ce797e5463fc7a605d488e2ace361 |
| c2/m1/diff-after/dark/w-15-sharing-inactive.png | f61c8553580a32933c9b80b1bae255c3b51034c78336d648dc4d8023cceb6e1f |
| c2/m1/diff-after/dark/w-15-sharing-sync.png | a803d9f9b9541eced4c13b377d577bf55d99ff2cf09352405554505eca61ac79 |
| c2/m1/diff-after/dark/w-15-vault-settings.png | d51641f6dda9208e451bdbd7dd9d837ee3e4e07832a5f6008e84e4e268fe2ba4 |
| c2/m1/diff-after/light/dialogs-add-one-time-code.png | 78c3be0450a2eb2f43df2e9d8a6eb39f5738e029a39fa2d48b699c8ccd2ba52f |
| c2/m1/diff-after/light/dialogs-browser-asks-for-an-entry.png | d037c9ab883703a95e6b1113ce31417668c2a42e2e979f38a1c5c362e2a5e192 |
| c2/m1/diff-after/light/dialogs-changed-on-disk.png | 736e87ef8fa623a821d2ec5fd1565799da60223e1bd09987b23c62d48f3f6614 |
| c2/m1/diff-after/light/dialogs-clone-entry.png | e6d8ebba7141537e08da235d402e11a024e2017f5e497dd92460c10ac9cdd567 |
| c2/m1/diff-after/light/dialogs-connect-a-browser.png | 906a5ac0cddc51eac3ea86f52303dcd4b99841ea73135dca5a886d08d238158c |
| c2/m1/diff-after/light/dialogs-create-key-file.png | c73c6c4b12349ed7adf71a7a7b808d9179868693b4a2c07a422ca781880fe7bc |
| c2/m1/diff-after/light/dialogs-move-to-recycle-bin.png | a1cf491f936e35aab5bfaf51dbfdfca66376b5635967aafe681d958ae859a86e |
| c2/m1/diff-after/light/dialogs-new-group.png | a07442a86ac9783fca452a32025a4b9e388aa4491d4b301592b923d9550fbd8d |
| c2/m1/diff-after/light/e16-s8-add-server.png | b630c286b47530c0166b240a00a60f1de62bf52c0f7d8db3b9bb4c40ab8565e1 |
| c2/m1/diff-after/light/e16-s8-main-status.png | 2f940a84b42d8b01ff99f1613ebed09050ef69fe2a6c76b8af978c9cbdcc8b1a |
| c2/m1/diff-after/light/e16-s8-vault-sync.png | 0be2333c5905567fda7a15361cc68a561d6b4044837b4583fa7ac532fe7becdd |
| c2/m1/diff-after/light/e22-s1-cleanup.png | 12f657256d0cd4883d14d7a7c4ad384a7171464700288c61ae34961fe2537ece |
| c2/m1/diff-after/light/e22-s1-collision.png | c08da7ddaf70bb3f85e8a5a6029659b7befecd7d91f1eefe329b11302362586d |
| c2/m1/diff-after/light/e22-s1-complete.png | 0be97a97636495bd3fbd51b9e4b6399bd874d4fa07801487db8e085b5890356d |
| c2/m1/diff-after/light/e22-s1-key.png | 96bb10fe30d9e76186d3e9e30104207373aa1559b192b53ed96f8a7154a4168e |
| c2/m1/diff-after/light/e23-s1-complete.png | 8be48a782fcfcb50565ec0b537fbe9bed63facf81b320305e6c59203c99e006d |
| c2/m1/diff-after/light/e23-s1-empty.png | 86426b7bafcaefa7a23fe42591c78db595a4517e157cbff83387899ebe646ad2 |
| c2/m1/diff-after/light/e23-s1-list.png | 3dbb5740bc99f75309242811b49028ecdecba1cefec534f49005bfeb54f01b88 |
| c2/m1/diff-after/light/e23-s1-newfolder.png | 94918c37f0b3aff94d0504a7c256e72de72cb6a70cebf256a2aab16b93f23c5f |
| c2/m1/diff-after/light/e23-s1-unlock.png | 8c2b376e1042749ab910a096c3dcc119968e652a335de3336a6a6bee32683c2f |
| c2/m1/diff-after/light/e24-s1-git-error.png | 03e4c7ac52e07328157dda311bedff43e1fda06807a4a6a47539156bdfd942a7 |
| c2/m1/diff-after/light/e24-s1-new-ssh-ecdsa.png | d43f06cac624758eb70de5e41cf82e42c26ef49cd69cb91ef91592fe11a41672 |
| c2/m1/diff-after/light/e24-s1-new-ssh-rsa.png | 18ddb65e87ecdaa40cc32895e1e2e3cb7aa7871edfaf5de6b621f72dc45dc21e |
| c2/m1/diff-after/light/e24-s1-new-ssh.png | 4516eb8430ed542ccd2a5b25e16eaf4603f687592cbfae5c80da6559a98497dc |
| c2/m1/diff-after/light/e24-s1-ssh-save-error.png | 854ea85c3c6202da95c361b6df9bafde219658542a22030b6b08bb75cf461417 |
| c2/m1/diff-after/light/e24-s1-ssh-unknown.png | bcc4bc6b9be4d32a8896f4f65c7ffcc25ece504b8d0176ca0789d8222301f226 |
| c2/m1/diff-after/light/e7-s4-vault-picker.png | 4209511ba46c19947f46b1a8fe32c47fbeb1c34791d4bdcbfd16da93a8944ae0 |
| c2/m1/diff-after/light/editor-editor-advanced.png | 5fcf59c1a6d029203830c0eb49ebf16cd8bf122406e672cdaf5ea03f27c79f53 |
| c2/m1/diff-after/light/editor-editor-auto-type.png | d951b2b713e6023e5ac03845106705d2791f237423f88f0a382aae183cd87af2 |
| c2/m1/diff-after/light/editor-editor-browser.png | 1374e6f198e89aa7916b6616b07c2c37cdbae716fccfbeb734bdb340f93e32c6 |
| c2/m1/diff-after/light/editor-editor-entry.png | 729bc4e963055d6f12bb87f7a9846b028ca339cbb4aa62f958340a49623fe98b |
| c2/m1/diff-after/light/editor-editor-history.png | cd83c9b938a9df6486f2ccdf43474045a8f2f71c2c3d92ee45f723714d50fea1 |
| c2/m1/diff-after/light/editor-editor-icon.png | 3f4fcfb33a1ccf2eb7bd150bd3523b083e6341b5ba63941be24ff7fa0e0db3b0 |
| c2/m1/diff-after/light/editor-editor-properties.png | f2dc141b47e9417efa8262ebf8436d710f5c2bcf3fd5ed3530007be22b11e25e |
| c2/m1/diff-after/light/editor-editor-ssh-agent.png | cd88697949a3e81ab0535b5cf81e03501e8c0e04d53566c5688d40641764f297 |
| c2/m1/diff-after/light/editor-new-entry.png | dac5d5defd5d373cecb8e6043d33e775e6e59ff8b73b294dd532c0f32ac8d6ee |
| c2/m1/diff-after/light/generator-generator-in-the-window.png | 59300e2a72ccb0d574c4c485d67e720f84a5fbc37b9fbaeef7ef529789603975 |
| c2/m1/diff-after/light/generator-passphrase.png | 98dd36b65fd20bace898ea4a84310896aa53c12f02c3f50a480641df374fe19d |
| c2/m1/diff-after/light/generator-password.png | d2766825e885c42d9f7ee1ff437afb953660ac3f18b6f555ff4c953fbd60fad4 |
| c2/m1/diff-after/light/lock-locked-password-key-file-security-key.png | 1c045b0005d621f69485dd0653152d3421fe6fb4bd93e03ae218c6bfde6e6934 |
| c2/m1/diff-after/light/lock-locked-touch-id.png | b2712737da19feec9d2fb845b4b0d4c01fbd9c44e9c4e509ba7418212a0ee1a9 |
| c2/m1/diff-after/light/lock-locked-vault-switcher.png | afa87e51f018fd506eb7c05fdc994acbb57a7321f2d00583e9b334bbb860b16f |
| c2/m1/diff-after/light/lock-welcome.png | 58cf3fda7b454d8190a093901e1a59bf0cc46d5ca5b80b2d40b80d36a30365da |
| c2/m1/diff-after/light/main-main-window-dark.png | 87a5a07f4748c63387542296b9fe63988ab676cf10c4fa9c6d6124d498c96feb |
| c2/m1/diff-after/light/main-main-window-light.png | e1dfa91bb8388f8fbb6a002363a269499506b77bff177846cd78741229e93473 |
| c2/m1/diff-after/light/menubar-auto-type-picker.png | eb44bc28b95ff76bb69ddfb964533507e756956fd18ac5530fe0aae6ee606207 |
| c2/m1/diff-after/light/settings-settings-auto-type.png | 8f85c38277a2dddaca82c20413c866b19450867a6a0753f2cde0f79346e350de |
| c2/m1/diff-after/light/states-card.png | a6662c5c3d3d9b50f1177526f0588426f0851087606a6bbe1543cfc590b48761 |
| c2/m1/diff-after/light/states-copied.png | 8c147cd87d400e244bcff84aa92684073532c8327ecfddcae13636d008468edb |
| c2/m1/diff-after/light/states-delete-as-a-sheet.png | 63d2cb63b94e794d6c26c417a715d40d4d23195115ffed78046a58d5315d7837 |
| c2/m1/diff-after/light/states-favorites-tags-open.png | 677daddb9748c85d01ff0daa424a6677068e37b0ba38b9172ba18f243059393e |
| c2/m1/diff-after/light/states-more-menu.png | 928a1025ec990974f66c57fc9700b71bd81fff15f4303ef0db1bb12d4d98c05d |
| c2/m1/diff-after/light/states-needs-attention.png | f658a31438da2442b7bf3ea23efd2e538186bb4c7239c49a1678f7fa985f4adb |
| c2/m1/diff-after/light/states-new-empty-vault.png | 2a876fd89ce29a624cf7b64f16d740694fba857e2f3763d0bfb34c1d63f8e230 |
| c2/m1/diff-after/light/states-recycle-bin.png | 4a4e2194474e59f5274362c9f504b5f5a7ac9d3388e110308c22707044913ed2 |
| c2/m1/diff-after/light/states-search-tips.png | 3e161231a9988e33808ac165799898fe79fb604af950eacacad14b36f083eb99 |
| c2/m1/diff-after/light/states-search-with-no-result.png | ec7128ee41fe38da57424526c2b2e0d8264f4890e67470707c12f9126d6e77d2 |
| c2/m1/diff-after/light/states-server-with-ssh-key.png | eb9fc9255bc27a42c51c955a3b10eca970b311bcc7878cf9b2c4ed5ade811908 |
| c2/m1/diff-after/light/states-sort-menu.png | 24745ec8bd27b34214c523c11b8db3b8dbfe152f3eaaf1337bc3b235f91fee07 |
| c2/m1/diff-after/light/states-unsaved-changes.png | 4edd04969722798e7eba5a8545a8035bc4860d22a5a3f15a2c17293f05e6944c |
| c2/m1/diff-after/light/states-vault-switcher.png | c25b0c4143301376e7e4444e0819c68354c573e6c6a079e1c3dac2df6bf7e197 |
| c2/m1/diff-after/light/states-wi-fi.png | 7ef5e6d54b32fc1a467cfaf10663d0d5174cead52f9c07d57f202191eafadfdf |
| c2/m1/diff-after/light/vault-new-vault-step-1.png | 5057471b6064abc130388bde2b0236d7a3cd6da6bec191067daa4f4e6e330d5a |
| c2/m1/diff-after/light/vault-new-vault-step-2.png | 5b5c6b72b2422dd32d41594d74ba5bf5f90a2cb01fd357b8b6f79b4b4ee08aae |
| c2/m1/diff-after/light/vault-new-vault-step-3.png | f52186a1ec7eae6f1eb0f9edb5c2d02f4809c9077725af11bcc317c2f91beac2 |
| c2/m1/diff-after/light/vault-vault-settings-general.png | e95fd70d865e3ae7612893949403ff483fb72341b5a382d35fa2bde9e770e1e3 |
| c2/m1/diff-after/light/w-15-larsal-settings.png | d888a872889be6702c45b471770bcdeb46026d37a847fd004e443cc2a9d7aa81 |
| c2/m1/diff-after/light/w-15-list-approval.png | ad1f5177313eb681337de1aab363aab421761dcdf43184e2f4909463d8b0c135 |
| c2/m1/diff-after/light/w-15-list-banner.png | 541e338320a34b3fa32635c9ecead3de07c37c4fb029f2558778ef1fb2a01975 |
| c2/m1/diff-after/light/w-15-list-inside-share.png | 4b83fa8389fc4f85c899859404cb30af64d8f65e54c9345109ebfc2edbd1f247 |
| c2/m1/diff-after/light/w-15-sharing-inactive.png | 0f6e112415e69e9689060cc42b8fb8b21bfef73fb543d02bdebfa0a421c25bbe |
| c2/m1/diff-after/light/w-15-sharing-sync.png | f8fc8b9f8c92cf427ee0d0666aae1622c5b89015c9092f915d1f17c40df4d2b8 |
| c2/m1/diff-after/light/w-15-vault-settings.png | eb9c41ab02cf071eed0acc4572af03b255152630784a516e6d2445f1656204a2 |
| c2/m1/diff-base/dark/dialogs-add-one-time-code.png | b2d0e97edd1a21bc8b4107bc8d199040290013c993216e5f9a7c52ca96433744 |
| c2/m1/diff-base/dark/dialogs-browser-asks-for-an-entry.png | 97353153a4a46172281551b3dfd99d17f6e82bae9e9ce35c162aec80e3d8dcdb |
| c2/m1/diff-base/dark/dialogs-clone-entry.png | 622dfa1f44238c9a71ccb2ff0437e4e9dde4afaf6eb6f57bbe626ff32c282a74 |
| c2/m1/diff-base/dark/dialogs-close-with-unsaved-changes.png | e5f0d245935cda82848f64290ceb5edac0b5345a4d8bfb018fe71420901a144c |
| c2/m1/diff-base/dark/dialogs-connect-a-browser.png | 9d822927b8de2e3c410cf845199ac34dfaafebfbdb02a466802f46f318f2a276 |
| c2/m1/diff-base/dark/dialogs-create-key-file.png | db765daf19c767ce37d233f9099bd3a3e9eaa6e81e43a230e79647b835be70d3 |
| c2/m1/diff-base/dark/dialogs-delete-forever.png | 439170452f6bb51f1937500889b816d3cd982b5d506a43de8d0d36ad13b246d5 |
| c2/m1/diff-base/dark/dialogs-discard-changes.png | a366b751e649aa72cdbcd7d012c77f68a671cf2226d7038eb8a8c1b38f4e9080 |
| c2/m1/diff-base/dark/dialogs-earlier-version.png | 4efe3e5b7cda9956069cbc9e12e6105c01cbc64aba95366b19c88cb58a7abf60 |
| c2/m1/diff-base/dark/dialogs-empty-recycle-bin.png | 505dc20e78a1db213723401f80c9461995e4a4ead1962fe41ef32f635078d893 |
| c2/m1/diff-base/dark/dialogs-move-to-recycle-bin.png | 7e37225f55d2e769c78d238dd624e024acaf3edc9dde85058aa19c46659933f6 |
| c2/m1/diff-base/dark/dialogs-new-group.png | 2ff67271dea5cd0c00cb372d0cc4a08d7ba67aa050bc57fce92be935e91c8db0 |
| c2/m1/diff-base/dark/dialogs-one-time-code-as-qr.png | 0306ab7aa5d169ab24cdf7d22776cda42cc5faf2f1906a84ad06f485b348acb4 |
| c2/m1/diff-base/dark/dialogs-remove-passkey.png | 17b23714215952a82ddc542fb2a4b74bb6f78da967c28de6789a77bb76ba9d9c |
| c2/m1/diff-base/dark/dialogs-save-failed.png | 170ae03b34d85a7b46c11729849ab558bf77f5cae3e197d5abc5c690ec0f3ca7 |
| c2/m1/diff-base/dark/e16-s8-add-server.png | 4f028c568da560379f333108d25ed4d3e2e45ef94f09fcd2c60f0fc180f8fc8f |
| c2/m1/diff-base/dark/e16-s8-main-status.png | 034ff1bf7e7728904934a42e9e82e60d0f7dd8cd59a518046614a8fdce7f59e7 |
| c2/m1/diff-base/dark/e16-s8-vault-sync.png | 16cb30fc6e52c2213b4022c6f186028eb389a756811382632329747f9a457d05 |
| c2/m1/diff-base/dark/e23-s1-empty.png | a166a3d7fc19fa4323e29dd3e69cb0c83033d8b503317b4a5edbd43d654be948 |
| c2/m1/diff-base/dark/e23-s1-list.png | bc5d02d60d66ecab7c87785a5714b2bbed1f8658124a7c958bd75a155fb51de9 |
| c2/m1/diff-base/dark/e24-s1-ssh-save-error.png | 64a2f5dc1dcb934b3de3723690da9e10119359e8fa0d6bc8ffc00ea022d7917d |
| c2/m1/diff-base/dark/e24-s1-ssh-unknown.png | 6891c369b56d5aa8fd5abb8c0d3cb45595b8b0b9e5c1084da33486d6b778789e |
| c2/m1/diff-base/dark/e7-s4-group-question.png | 61cd757a390085ac7f8678d5b0901528013247abd61525419ce1f3507a778af5 |
| c2/m1/diff-base/dark/e7-s4-update-question.png | b5fd9820563c79729969b8e62e18933c2d714943dad3af6d9ff1b74a96a22ee6 |
| c2/m1/diff-base/dark/e7-s4-vault-picker.png | ab495dc45d906e6398ed207461c0563e2f1f1044908ea487c77639bbc7ce9bae |
| c2/m1/diff-base/dark/e7-s5-placement-vault.png | 68173660be882a2e8539c06b1de9958f0d0041c643063b6d133be7a1fe24df28 |
| c2/m1/diff-base/dark/editor-editor-advanced.png | 3329cd87fb15c052106b5ac125e5113ea49efda687fd443d15aa8483b4c34f3a |
| c2/m1/diff-base/dark/editor-editor-auto-type.png | 70f34b010c4d83e2aa5435ea5005b22453c9befe89b565e74d03e1fb65e8b7d4 |
| c2/m1/diff-base/dark/editor-editor-browser.png | b1079862bf26a6323e327ef4e8688346f35bed8c8a51e0593a070cd48f1498ba |
| c2/m1/diff-base/dark/editor-editor-entry.png | 13b8987d89d155d447280fff0cac493b83954086aeec99551266a5173b278816 |
| c2/m1/diff-base/dark/editor-editor-history.png | 8f43f65be0a723b842107a414e3ac38631afd06da9b3d04608e6fdd6f0793647 |
| c2/m1/diff-base/dark/editor-editor-icon.png | 83cb67cde416618460444b9bad6a279b79729dde5d657ca65164fda5a24cd059 |
| c2/m1/diff-base/dark/editor-editor-properties.png | 6733f8e54831529bc5cea8cee35427722ae2d89fe30376b14ec745d683494fb0 |
| c2/m1/diff-base/dark/editor-editor-ssh-agent.png | 5c622e5c6af5010f8d74f96217e3fa52cad11285c010170486b5e76be4c6388f |
| c2/m1/diff-base/dark/editor-new-entry.png | e93282fd07c4287a0d9adb3c113ab97011133280476f16b3f8f78ece914cba34 |
| c2/m1/diff-base/dark/generator-generator-in-the-window.png | 52b0ef513dc57db4dff9a88ddbb82ca238256953053c21f4183748bf0dc16aca |
| c2/m1/diff-base/dark/generator-passphrase.png | 8823617f3680927680078abd7a1faa93cbf24d638c2a843cda1b9ec73c51e574 |
| c2/m1/diff-base/dark/generator-password.png | f221ca22b31a3e2f2da2c49d30d53950eb6b890d03519a0b9245a2b5d43ef435 |
| c2/m1/diff-base/dark/lock-locked-password-key-file-security-key.png | ed59fc08c200dcca0d71bb144869ec860fde5632dafd157ef722bccb1c6c23e1 |
| c2/m1/diff-base/dark/lock-locked-touch-id.png | 14ccf287544e83a60f1bff14e40337719f482ff8e2a5afe12cc0a4aebd3bbfed |
| c2/m1/diff-base/dark/lock-locked-vault-switcher.png | 1c6e2faf7d1a9de647930405c21317cf00eaf5d16ca9925bc7e55d3a5570466a |
| c2/m1/diff-base/dark/lock-welcome.png | b7c1224708adbc1ba04e47a23ac87647b29b77fcc743e86b2bb9a72bd478aecf |
| c2/m1/diff-base/dark/main-main-window-dark.png | 30bcecbc60433f7ab99297e776bf3bbc3e196abb0676d99daebb2811dac4af42 |
| c2/m1/diff-base/dark/main-main-window-light.png | 8a6737c06d2c514e54a4da8ea8f79f951554d3290e33ed0074e748f4dd0bfe81 |
| c2/m1/diff-base/dark/menubar-auto-type-picker.png | 70e615d2ddd7be7ff489bd2a566e4733b7b370e58dd35e785892223ec94fd0a5 |
| c2/m1/diff-base/dark/menubar-menu-bar-icon.png | 406f58fb6ea05237ec20c4b43d7224117e19a37bb88820f663acb6c34e00e7d7 |
| c2/m1/diff-base/dark/reports-reports-breach-check.png | 488a580910e827c96c9d3a2a7c3316f59069275f5050153796aa1d06eb927261 |
| c2/m1/diff-base/dark/reports-reports-browser.png | bb65d14f5e01ba69cc3bc147eabbc149919784787e615e458be11799a109f280 |
| c2/m1/diff-base/dark/reports-reports-health-check.png | 70585d0694a4ea048067ff6bdce87367855931ede5e84a42d83634fc501e6dbd |
| c2/m1/diff-base/dark/reports-reports-passkeys.png | 2a33c422b315e408b48b5fdae86120879397580dcc036a47eaf1aa590989e044 |
| c2/m1/diff-base/dark/reports-reports-statistics.png | 8b65f6923de95c53fec0827d3d77bef25f1d12cb26a85a84d98b51e0388411d3 |
| c2/m1/diff-base/dark/settings-settings-auto-type.png | 45b7546191ac7af1cdbb8551880466e22bbadcf7a4ddc73c24d4f6858e31bcc3 |
| c2/m1/diff-base/dark/settings-settings-browser-integration.png | 36c8bbf465a3ffd0570e7b0ae39e534bcca7ba9a7dcd918cf5b5162239dd98b7 |
| c2/m1/diff-base/dark/settings-settings-general.png | 780b3f07bff503d9c01ab9f01acfb2f68844f8e38c92daf1c66b349ae22a0dfc |
| c2/m1/diff-base/dark/settings-settings-security.png | 0b0d204c0d718bea472224586a0bcff9aa5484d2e0277ab7ab56e2dca6e8525c |
| c2/m1/diff-base/dark/settings-settings-shortcuts.png | 14eb44293707329fbeb1e3b3f4c663205fd04acd1c8a941b76a5289203824826 |
| c2/m1/diff-base/dark/settings-settings-ssh-agent.png | c6be541d5c98f49dbcf8f51ec8cae1c57b5a6941e846a23b9950f600a9860b11 |
| c2/m1/diff-base/dark/states-card.png | 118491d5f61efa64202690ba709922d4d3ed3a2695d90ba10efaca76edb9026d |
| c2/m1/diff-base/dark/states-copied.png | ac7763448f1eb0bd50ee2332ccdc5959348ddc7c2ffab63847fd09ee955d1c83 |
| c2/m1/diff-base/dark/states-delete-as-a-sheet.png | 9e0d6c772caf75a572fe9d8cc0d94f4bb7f2a9c58c69a9ba7110f20c17808593 |
| c2/m1/diff-base/dark/states-favorites-tags-open.png | 09cd02ab7c214154015d569aab4ed73146f141e5e51f1092c03be189f75c68b6 |
| c2/m1/diff-base/dark/states-more-menu.png | 764f2e62694ec0d391fb34160ef36e1e8a8f3233c0079d4923cf0d3b4b130548 |
| c2/m1/diff-base/dark/states-needs-attention.png | 86bd4cffdb4e55f3449198670aa0b8bcf5fa49f22ee9020df74ae2734953d476 |
| c2/m1/diff-base/dark/states-new-empty-vault.png | f93f97563d6202dfce0ac9a38f31f6855fb56590e4a15594f6421297a52930e4 |
| c2/m1/diff-base/dark/states-recycle-bin.png | 7a3bb9a519d13ccf245eb62e05477d3506b906001b61e6a01d2a76f4bb42fc04 |
| c2/m1/diff-base/dark/states-search-tips.png | 50920bcb7ddf506d697361c5964d714d3117fc23e198ab9cfabd3fa36e229429 |
| c2/m1/diff-base/dark/states-search-with-no-result.png | 96eb9b89d0968bbb86a418ef5fff1c64635248e1ebba6b8ac4f74f5fb85b18c2 |
| c2/m1/diff-base/dark/states-server-with-ssh-key.png | a9e8693fb826615b4b712629fb1ab657e256cf44cde69f1eb45b423447c5a4af |
| c2/m1/diff-base/dark/states-sort-menu.png | 6f192cde8e6622962b5e35e275dd676705b2d8f3a3eef7986522ad49cbb5f413 |
| c2/m1/diff-base/dark/states-unsaved-changes.png | cca26a26d98a58e09983ef20e4aa89581e5618568ba4e70e88f6801fdd2ab218 |
| c2/m1/diff-base/dark/states-vault-switcher.png | b57f46a034d8e0fd579dd59980678b96311785273aadec966b51a9058fabac28 |
| c2/m1/diff-base/dark/states-wi-fi.png | 20ad9de26784d7f08044f58094ac435eaf1aa18a75d513b7b02c44754eed339a |
| c2/m1/diff-base/dark/vault-new-vault-step-1.png | e77256a650e388ed93d68ef2ec77ab8fb0dc6e02fbe2c486fdb07ca716768589 |
| c2/m1/diff-base/dark/vault-new-vault-step-2.png | f3e516e6354a7ba25dc423bd6f47973faa75fd900e0dfeaede3f8101cf084b34 |
| c2/m1/diff-base/dark/vault-new-vault-step-3.png | a81ca540e97d6e45bf2f77f1103e3f213e88f0f360f751bf1b88f5c0cd5d0b69 |
| c2/m1/diff-base/dark/vault-vault-settings-browser-keys.png | 5f96eb207db504fca6b0806b00139ffedcd1754fbe3756c9a03defe36e702a3d |
| c2/m1/diff-base/dark/vault-vault-settings-general.png | 49bc19082caa4df4fb4a821cf6f0f821cf04364160e6a6791c0412acc130be14 |
| c2/m1/diff-base/dark/vault-vault-settings-history.png | 399e9db148963b2d4a0a05414367b0c03c2dcafed38da591c3029fb87a16617f |
| c2/m1/diff-base/dark/vault-vault-settings-recycle-bin.png | e250019d277b1edc401886ce2f2eadd9925813ebd86cdad318aca742b85cefe4 |
| c2/m1/diff-base/dark/vault-vault-settings-security.png | ad0d8efff93a29bb639060fa861792c0a9eabb7bd85d215f4f5aba5aab464ff8 |
| c2/m1/diff-base/dark/w-15-larsal-settings.png | cea5b6697bc6ab23f1db880376b616097945d05881740c3865addbd345125380 |
| c2/m1/diff-base/dark/w-15-list-approval.png | 8e26b18e9a731014c88c642e18d04cc4fbc59c50f5a82dab76c48d9daf104652 |
| c2/m1/diff-base/dark/w-15-list-banner.png | 4e3bd87319d9febc1669427beffe2e527d35139fb85d7ae55ead29f05bba11d3 |
| c2/m1/diff-base/dark/w-15-list-inside-share.png | db630921cb8976ec38bbdaeacb57dcd23e76f401a9240b21d8f06543cab06776 |
| c2/m1/diff-base/dark/w-15-sharing-inactive.png | 4843f99d75fd4b3290410f9daa4dc7ae5ad6b436a1ca2164c3c293b48da2c69e |
| c2/m1/diff-base/dark/w-15-sharing-sync.png | 45e930910fd6b7f3b95de4c8c63c74fcc247cd80e1711698f5c005c997b734d8 |
| c2/m1/diff-base/dark/w-15-vault-settings.png | 1376e201ba43aea5f3765f71c34eee723238b3cd945880ffc95f1a0590e3d2b7 |
| c2/m1/diff-base/light/dialogs-add-one-time-code.png | b49a4e2fac947a811948e7eff74873160371bac28fc97bb48b81b9894369fad6 |
| c2/m1/diff-base/light/dialogs-browser-asks-for-an-entry.png | 2c562db235eae23a6d9f4b48401f9e3fd7dafa3559e0b757919dfdd5a4129809 |
| c2/m1/diff-base/light/dialogs-clone-entry.png | 8ed62b2401e94182d72f808a222cf11b6a13496f2f0839003da1271a27fc4f72 |
| c2/m1/diff-base/light/dialogs-close-with-unsaved-changes.png | 560fa3d722cf13d5d062e44d13801fac67b7b3b47cda24ccb25e5d578c99b625 |
| c2/m1/diff-base/light/dialogs-connect-a-browser.png | 3b38c27fddc74fa5619339732d7556883bcd1f96e3b8bc8eeb5bdca51ce5d110 |
| c2/m1/diff-base/light/dialogs-create-key-file.png | ae511d13311387acbf84f2571718b89129cf774422823fff31264f2995a3fced |
| c2/m1/diff-base/light/dialogs-delete-forever.png | 18698908cb5ec5ce3bbf7731a91e5e4d6c113beac467c151041da7446aa5121d |
| c2/m1/diff-base/light/dialogs-discard-changes.png | 0afd0d2195f8a85e88d975ff3959d33248d2e31163a5b8e88dc12f768e81f087 |
| c2/m1/diff-base/light/dialogs-earlier-version.png | bec76ab84c49cf0ebf354f155125cb2cf350e5720a74b7b6dcd23c155c2ff32d |
| c2/m1/diff-base/light/dialogs-empty-recycle-bin.png | ddcab1d4c057887c7df5ea7504ec4e208442a1165d901266aa5a6833f07a58c4 |
| c2/m1/diff-base/light/dialogs-move-to-recycle-bin.png | 7431e5d91621bb45b496e3aa67a46614c7584a9df76359d764bfc4d0c319f745 |
| c2/m1/diff-base/light/dialogs-new-group.png | 81f49db13987cbeae539ecf9f82076a6c079b534ac256f46f6362627934aa829 |
| c2/m1/diff-base/light/dialogs-one-time-code-as-qr.png | 64f489d9617e874cc3be3cc5026a19d513b332749403fc2829de0547ddb8347f |
| c2/m1/diff-base/light/dialogs-remove-passkey.png | 0d81ffa8bca938060bba879a09182b7783b4edb2d9a52969ccfa02644f1aadd8 |
| c2/m1/diff-base/light/dialogs-save-failed.png | 0f523585a18b317308da647f835871f88b341353d181f75607b6023ca7bb3698 |
| c2/m1/diff-base/light/e16-s8-add-server.png | 9a4344f3a6dec3efbdab31383f06b970ee5f1312331cb4c8e3f2cc3353dba0c6 |
| c2/m1/diff-base/light/e16-s8-main-status.png | f5522c9bef64fcc8a2751f27383bb76cbb8a6632500950cc5d974c4f46813f73 |
| c2/m1/diff-base/light/e16-s8-vault-sync.png | f042bdbc545fda36c1678dbc496f8f482f3fc3534ae5fa8e6884aa3ba367a4e8 |
| c2/m1/diff-base/light/e23-s1-empty.png | ced1d87f46a333ab065514bbd6a9c0f3d0e38313b0dc2a2e199a77d2e0dae44f |
| c2/m1/diff-base/light/e23-s1-list.png | 73a589ec961c21c1083ac03e106429078c5fbd741bea4cea9e30f17511d7462d |
| c2/m1/diff-base/light/e24-s1-ssh-save-error.png | 8cf97a566034f8ddfc3598fe11bab7fe0f9f01935a99eab696c6ffb44bf5ac87 |
| c2/m1/diff-base/light/e24-s1-ssh-unknown.png | 1b1b08f402f71138624703682d9ffa895c7995462acf5a697a7febc2b592fd07 |
| c2/m1/diff-base/light/e7-s4-group-question.png | 593c501be0ab5280ffde3cd340d4ffbc4c5fb4e31881d147ed012eaedf60f914 |
| c2/m1/diff-base/light/e7-s4-update-question.png | ba549f064a6a3e09dd8c29bb95a974072826a9826b3cb98aef435c9a0a12f463 |
| c2/m1/diff-base/light/e7-s4-vault-picker.png | 3a4ce790adfe53f71541c9c5cf49c8bd660037b6532dc25c019ec2ffa702519e |
| c2/m1/diff-base/light/e7-s5-placement-vault.png | 1a86ad33873208b01e0199722acf05c5ec4c3900b5f61a87a8307ce0a87caa47 |
| c2/m1/diff-base/light/editor-editor-advanced.png | 01eae7ecda02d819dfa155515d742f05e339d2850b4990059671076974a550c1 |
| c2/m1/diff-base/light/editor-editor-auto-type.png | b8821cbd001317c605cdac784f760c14620f449cb6a4991ec10ac6a3edef3657 |
| c2/m1/diff-base/light/editor-editor-browser.png | 4ab5b490531b5d07230544344de14e69b1d91ef59adfc1a193af00198eae7d70 |
| c2/m1/diff-base/light/editor-editor-entry.png | 675d4773f519787643327c56bb0688f5dcf91846377361df892d7ef3c41665ee |
| c2/m1/diff-base/light/editor-editor-history.png | 4febbeb3c81d13331b07f34b55148aba49bee8ecb23fb69bc11f58c492cd15a2 |
| c2/m1/diff-base/light/editor-editor-icon.png | 35356defef69321eeb027c838d1f3500e5b4889d80454f0caacae06e9f32a14d |
| c2/m1/diff-base/light/editor-editor-properties.png | 23653702d7a2a3f4a97a3fc774edc6b18e87449b9df2735ba7c2b436db9e676b |
| c2/m1/diff-base/light/editor-editor-ssh-agent.png | faed0baadf071e800c3e62b17b1e73381697e0be0bc3cd2a5fd1abae7ca920ee |
| c2/m1/diff-base/light/editor-new-entry.png | a7a6e495c87a0e0a746ad0f2eb106105a0fd8ede5e3e959bd045b730c1f9bab6 |
| c2/m1/diff-base/light/generator-generator-in-the-window.png | 2065e532f4e2514406ddf70d1a2defad63c92c0aadf99d86ce20f2770dd89f71 |
| c2/m1/diff-base/light/generator-passphrase.png | 48880ac9609870223030667801cc5a33afa7605e1deaff8ab324d4a874a373ae |
| c2/m1/diff-base/light/generator-password.png | 37c5fc2c477422cb40269949b1390673c486738c7506e89e3528d58d0bfb032b |
| c2/m1/diff-base/light/lock-locked-password-key-file-security-key.png | 0b2d3aa2ec18cc711d836b6a89f42d98d40e884bfa872c2bfbcd6ab1d3ae0398 |
| c2/m1/diff-base/light/lock-locked-touch-id.png | 580bd39e947102608aa0609e859405b307e8c91c39ab6a081bc075ce98bdd7b4 |
| c2/m1/diff-base/light/lock-locked-vault-switcher.png | cf046142bf8e7e831c0ff7c3c453c43cc9fb43dfc3b8278b0dbfd320a3dce0fb |
| c2/m1/diff-base/light/lock-welcome.png | 902caf955d802b3630c2f28f07152eb90a671d3d88195d1dc5fd2f777062155c |
| c2/m1/diff-base/light/main-main-window-dark.png | 66c01cee39823500348779bfe1029feef44d5448a53cb31d500becc2fcd8aa20 |
| c2/m1/diff-base/light/main-main-window-light.png | 185b5188814d0bf8935ee13d0a06ca005d3045afcbb9e5877f1313814d9d686c |
| c2/m1/diff-base/light/menubar-auto-type-picker.png | 46b9a5326f24f141a4070764d2409608987012891e0c755dc3d182b5a7384cc6 |
| c2/m1/diff-base/light/menubar-menu-bar-icon.png | 80c1ce07abc900c2752142ad9d18b1d97766c8293afd1f634539c8ebcb693e80 |
| c2/m1/diff-base/light/reports-reports-breach-check.png | e2300fec67dfda829d556715f7fe0cb36f4d3dcff9247f0c71578036ac2935ca |
| c2/m1/diff-base/light/reports-reports-browser.png | 8d4ccd998e6334fc11fdf08e6d063931cbf066e768e1f82186173fe785174d18 |
| c2/m1/diff-base/light/reports-reports-health-check.png | 31a1717dda9db1b2a67a8b1a122fc9d168f006698daeaa0d2bedff4af195d693 |
| c2/m1/diff-base/light/reports-reports-passkeys.png | 878ca8a9df5da98bca39a5d73c1c2766dbc24b41cf90df9b1fbb152975b843d8 |
| c2/m1/diff-base/light/reports-reports-statistics.png | 82096170bc34d530eaf0513ec9d9912b839a943a25540ed5d3c18a2610852447 |
| c2/m1/diff-base/light/settings-settings-auto-type.png | 6a95cbe75740e2c64e7fb2eecdb9564071cc6bf5a165a30271b53c2082817c1e |
| c2/m1/diff-base/light/settings-settings-browser-integration.png | fe66d66d8f5ae555e4d3ef2f1c86df0260d88de6b8783663f089a4ebabcc9a6e |
| c2/m1/diff-base/light/settings-settings-general.png | 295ec53812a7391e2a6e747e428065ec09064bd280c07d37c900478dbe1a5dff |
| c2/m1/diff-base/light/settings-settings-security.png | ff16a48b7dc02a9853d18394257d8b2e405e09e61ecb2017e9310d21554086c3 |
| c2/m1/diff-base/light/settings-settings-shortcuts.png | 82050e6567bf6e90656be46d179ad21f4a59885fd48949afdc098825be5c0dbc |
| c2/m1/diff-base/light/settings-settings-ssh-agent.png | a72c5aeea7eb2c91070d8209dc0b9722b57f9854a38169d8afda8d0f95760743 |
| c2/m1/diff-base/light/states-card.png | 417f12aefaecffe70d34977f07d051292d91c7a2e5f2a6913c0d914dd06bf4b3 |
| c2/m1/diff-base/light/states-copied.png | aa7e293986dcb029f6bfddcc1c7ca41dc131067debe4a516c784959b605fb9fb |
| c2/m1/diff-base/light/states-delete-as-a-sheet.png | d1fb34534849a0c395eb38b9e975924ad9ec6b3d22e4a8af3a442f78d6c92132 |
| c2/m1/diff-base/light/states-favorites-tags-open.png | 63acef614f2fb0c6f015f946dc1a9ca835adf7789280d664523b193a46fce843 |
| c2/m1/diff-base/light/states-more-menu.png | c29625c78db80f2bf409ed07fff6f7a2e1169fbe9eac3afae9a27d393ee23478 |
| c2/m1/diff-base/light/states-needs-attention.png | c55d5434a8045c9e38b470bf050b74cafaf214e66c81ddf9a6ebf8c895663cea |
| c2/m1/diff-base/light/states-new-empty-vault.png | 45a8ef1a1f1af1e21b5ea56f9611d14e74a00180f68040b296a847286eed7cf2 |
| c2/m1/diff-base/light/states-recycle-bin.png | f34cdc4645b7c5ab2b6a6bb1f0a2521917fe6121d9959ae59a88c978aa7dead1 |
| c2/m1/diff-base/light/states-search-tips.png | e7e6d37f8d523eed2a94d9f3199b155e4102a62d6dfe925ea9fb9e5c7f3a1098 |
| c2/m1/diff-base/light/states-search-with-no-result.png | a7e38ef8b132972f36656ea2471dbc256a291fa5eb8748f903d0472f46ad8784 |
| c2/m1/diff-base/light/states-server-with-ssh-key.png | 0e7265d656780b72689467df69eeaa1dbd2b4b72e766c8f49418d583c53f0684 |
| c2/m1/diff-base/light/states-sort-menu.png | a69e73d52ff8ae979a385eebf11cd32a40cd04c2fab50ed8a6864d47bdc6c88e |
| c2/m1/diff-base/light/states-unsaved-changes.png | e76dbd7cad81a1a1a7afdc6aa530840f051af3ed821e0bc8beab32562bd82cb9 |
| c2/m1/diff-base/light/states-vault-switcher.png | d6c5705b953ae173cd9d131036b0f15cab18b939ee63589d834b4c8300f76e0f |
| c2/m1/diff-base/light/states-wi-fi.png | e6fc9743a2d9c28bffa936e4af778e41ce4e7f9e99a02f15878c06f108755206 |
| c2/m1/diff-base/light/vault-new-vault-step-1.png | 5eaacc6140ca65b7ad6aeb98ac2ab2c7f7d49c9d5ac9362408b14f2bc8673d49 |
| c2/m1/diff-base/light/vault-new-vault-step-2.png | ce0a43d6865416a3d21222fa69a9f2398e929a78f56bc3d1bf7f1f29d66ab492 |
| c2/m1/diff-base/light/vault-new-vault-step-3.png | 7cf25565ecf73de90813f2db59711abeff341983b70931f7009041770f2fd847 |
| c2/m1/diff-base/light/vault-vault-settings-browser-keys.png | e76f60a7d4070142bdd8cb2ecc23e0e9f43d8029312aa2054229f453d2b1cdf1 |
| c2/m1/diff-base/light/vault-vault-settings-general.png | d782822c6b4b78bbdbf24ebfa334c6c8b61c5be7a782e6bd29e181d1c2781851 |
| c2/m1/diff-base/light/vault-vault-settings-history.png | 393c0079167cbdb9ebd1b1becc0216909981321edcb9943467a2cce0116747e5 |
| c2/m1/diff-base/light/vault-vault-settings-recycle-bin.png | a8c2f396d05c5edfc6291b6e7710c4f242d032127392ca1ab9341fcfd7995d87 |
| c2/m1/diff-base/light/vault-vault-settings-security.png | 0a0ff0193fead5e278f6ff80b426679bb6df7cf027aa6bc62ca14f284b2bdf2f |
| c2/m1/diff-base/light/w-15-larsal-settings.png | 83f31302cace2a5d38fa2abca55457df69a4bdec89084bc146d064587e2d1413 |
| c2/m1/diff-base/light/w-15-list-approval.png | 9198ab157ccd2a6b12a98df8a0c31670d2e12707e044cf0ec114b26e1be88e4f |
| c2/m1/diff-base/light/w-15-list-banner.png | 2299ac37d3454db5719e5dc9b36bfce78fc0588122fd0792c40167823d9af7ec |
| c2/m1/diff-base/light/w-15-list-inside-share.png | c4f38284b91d08e951ecd783f685efa78fb326373e5b6c0d8669ef9536e3a510 |
| c2/m1/diff-base/light/w-15-sharing-inactive.png | 7b7a005120130fca37a5ec682753477baf11d1d1ce135aae6eb471ddeac838b6 |
| c2/m1/diff-base/light/w-15-sharing-sync.png | ec7be2f607711e04e1074b6cfbc0dd4ff674b568cdbb1dc7dd30d297d6d3ec14 |
| c2/m1/diff-base/light/w-15-vault-settings.png | 2baef7fea827d0196a7f41f0d5d5327aeb1b7ce9f37957e5dce3396cdf1f13dd |
| c2/m1/moved/dark/dialogs-add-one-time-code.png | dbec9e6201e07f1ae57a86de8377484d9122d21c16ad38f5e53f9d80772281ea |
| c2/m1/moved/dark/dialogs-browser-asks-for-an-entry.png | 4f33668fada51428d5de42f29b73a9abb6169f6bd5eaa2331e324ca2befd2706 |
| c2/m1/moved/dark/dialogs-clone-entry.png | 8c7f3276640d14fe2cec4f3a969755e005f69266dc2188bb06df467106b7c93f |
| c2/m1/moved/dark/dialogs-connect-a-browser.png | 8b2a0b80c364b9e74bf7f787361ff8b908e1c7dea14b148192a75d502c8b353c |
| c2/m1/moved/dark/dialogs-create-key-file.png | 2f5e45ce88befaff94755e01a16ffbbcbc1ee5fa500a8be19b1e19ddd1d73151 |
| c2/m1/moved/dark/dialogs-move-to-recycle-bin.png | 531d0c053c247deedfbdb7b88843a3dd0c3342c4c2613094b8df4343e4f8fe39 |
| c2/m1/moved/dark/dialogs-new-group.png | b2ee32809df9c6c7d13e99ab107b693b140eaacf340845d7126770578b524b5b |
| c2/m1/moved/dark/dialogs-one-time-code-as-qr.png | 44d5ab9579452426fca6716943f81a6e7c8651ffcd4e03f29a964834fc4c8834 |
| c2/m1/moved/dark/e16-s8-add-server.png | eb31010f5a580f3bb429c043a2f5d79e0b36de493b0a7cc436910b83db466f9a |
| c2/m1/moved/dark/e16-s8-kept-for-sync.png | 724f6aac981c53dcf9d719a9f5f38ae01abeabd2068da685504ebe49a7279ebe |
| c2/m1/moved/dark/e16-s8-linked-unlock.png | 89f03c1133cc16b272072f7ae52559b43bdc51d0b58680d303ee429de68e6b86 |
| c2/m1/moved/dark/e16-s8-main-status.png | 7045219d328447493cc2fa3cc469381b0498d87ba4e283154b0a6a1876abb327 |
| c2/m1/moved/dark/e16-s8-vault-sync.png | b9ed9db0af1a3b1f6461754120ee2fced7c52f1da3ac72844f13db86e03ab489 |
| c2/m1/moved/dark/e16-s9-other-key-sheet.png | 653d2e2263ccaa84d0f259d332b737d848c2b8ab4c4947131b98873df9bb9ada |
| c2/m1/moved/dark/e21-s1-qr-size.png | 7cbef5f5bdfa74bbd8d943feb0625d9a18b2d7cbf5fae5ffb2f19dd636fc271e |
| c2/m1/moved/dark/e22-s1-manual.png | 5c7e127f1338b2406105ece2124dc9413e7f8ba88aa50fbe5bfdb02dc44b7bf9 |
| c2/m1/moved/dark/e23-s1-empty.png | 388b7f2eb1d23451b601aab9948a4d00ee591df33e632efabb11700b18d33d2e |
| c2/m1/moved/dark/e23-s1-list-saveout-uncertain.png | f2170dc3b403b0f50dad76c2ffa50325469447c38089d74d465d45c32dd3cd62 |
| c2/m1/moved/dark/e23-s1-list-stopping.png | 4b2d2b7f3dafdcc5c4bc2f9d3de0ccca578276bb4ae7767b7479756ac6ce332c |
| c2/m1/moved/dark/e23-s1-list-uncertain.png | 9921bfd7928293e9f1f1cf4d99b40a9f1a5e73f4f868c59936a51af130789c3e |
| c2/m1/moved/dark/e23-s1-list.png | 413ebcc9ee453021a90a4e3ed3bb97a5ae49360a05d79efc45fd5dabff3caaf8 |
| c2/m1/moved/dark/e24-s1-ssh-generating.png | aa10f412604498b1edae347361fa6d2fd70e453feb3045b9aba93d41773f300e |
| c2/m1/moved/dark/e24-s1-ssh-revocation.png | 062d9201445dc8d7fa57cd8cc942cfa8a87039d5df11c2816698a6091d726216 |
| c2/m1/moved/dark/e24-s1-ssh-save-error.png | 757f65fe13e1d2c1f2b7a8312defb9de4ddc1c688f00f4b3db054c169eb56133 |
| c2/m1/moved/dark/e24-s1-ssh-unknown.png | 7d46c9204e6fb95fb5566d4e67ced3ae02b06a6939fe575d379918f4a7a29fdd |
| c2/m1/moved/dark/e5-s12-detail-long-title.png | ae5af41069bcad0e9a93d4276d4a32fbdaece2528f1908a01abfb6604dbc089b |
| c2/m1/moved/dark/e5-s12-organize-expires-off.png | 74ce21446d41f4baf53e6d0dd2bad218267e946884da4c22f10c81af082feb06 |
| c2/m1/moved/dark/e5-s12-organize-expires-on.png | f916f252093c3ddb870cc0bc19767a6037f0df4d87fce56d05dff42f9128244a |
| c2/m1/moved/dark/e5-s12-sharing-two-line-path.png | 965f8758ed00bbe596d2a910b30613f10ba88401a23a41dcbde36eb17b7f3db7 |
| c2/m1/moved/dark/e7-s4-unlock-panel.png | 58ff4664e3c6374d0d3ca3bccb42bd2f4fb752d09cbe26ff1ca0e17a26f9da75 |
| c2/m1/moved/dark/e7-s4-vault-picker.png | 39ac9b693ed252e0feb3e21ac8cf9b4ae74f20a13e728dc5246c71914c85bfb2 |
| c2/m1/moved/dark/e7-s5-panel-vault-picker.png | 8aa63e231f70545b8050b142b56e72e6732bfd446ec44f9d9baf17ed4689a879 |
| c2/m1/moved/dark/e7-s5-verify-panel-busy.png | 0375339f5587b8e9a353c52b26f6bd04c22ddf384888fdb4081562bba3bdbb5a |
| c2/m1/moved/dark/e7-s5-verify-panel-touch.png | 8c5e25b3931f6ab07fd6e1cf4b86a4d5f4edb041116acfb284530e663312069b |
| c2/m1/moved/dark/e7-s5-verify-panel.png | ae615847b910de2f8510c7dd9bfbedd922c9e06696a38fd3913a9f61957df745 |
| c2/m1/moved/dark/editor-editor-advanced.png | 689033cd1b92df7abb22ee4248ffb6ec083110a5a8e18844466d2dec3a899105 |
| c2/m1/moved/dark/editor-editor-auto-type.png | 5ed80b495a26b50b2f6416c3bd5be43e6195f64d1c73635410afbb06a407b50f |
| c2/m1/moved/dark/editor-editor-browser.png | ac7cc332f1c095a836378abb0727f48e4501af32705d20889a30ad228f6a00e3 |
| c2/m1/moved/dark/editor-editor-entry.png | 2ad31bcfdc498918430ceb5e98d3154de46938fb3c3f56d6239b9f4f368285b4 |
| c2/m1/moved/dark/editor-editor-history.png | 89c0166ac0e445b0121bf0f128137c1f0065a7026263bcb4934db23c6c3738d5 |
| c2/m1/moved/dark/editor-editor-icon.png | 2d3a946948fa4955ddb8be9581d8e7988b29e3d95a6ddda02964d3ad3d31f320 |
| c2/m1/moved/dark/editor-editor-properties.png | 985b657819443aed5edfb5d7220460d6201d7fc2c08614d27b01d1f0e08352f6 |
| c2/m1/moved/dark/editor-editor-ssh-agent.png | 5d660936e745f9a9fe2d4bc7187d96c3aa3d75d4aa81efa204fcdb1c0a4f8ef3 |
| c2/m1/moved/dark/editor-new-entry.png | d6a16af64a5898f161cff73b7544028135e4d12cf26ac98a0d8e6da633f16c22 |
| c2/m1/moved/dark/generator-generator-in-the-window.png | 79a4b083478e79c956ed15631f9acfe79534f9209ab38be0ea7df4b880b383d7 |
| c2/m1/moved/dark/generator-passphrase.png | 61e7551770abfbfe95e8e5ef8a2169f81dc685bbf18e5a63a397e62494d3a82d |
| c2/m1/moved/dark/generator-password.png | 60379bff9d1351c66f375d80925e9664c30ad758607fba2687329b7906878aac |
| c2/m1/moved/dark/lock-locked-password-key-file-security-key.png | 98e31de8151ae37d403dfa3b03320a83941e633d99db9c714174300eca995c7c |
| c2/m1/moved/dark/lock-locked-touch-id.png | 701db045ff9ee4f128a42951a13be40002606d6fc85ac932db539ac3f64af709 |
| c2/m1/moved/dark/lock-locked-vault-switcher.png | 995d06c857098b8bf6d8ba3a12744c10dfae248f67e40e119ed8e065d44e878c |
| c2/m1/moved/dark/lock-still-downloading.png | b420bc9b6f37dcea10365330b355c4b02dcf36fd7fad99f22867860afe084db2 |
| c2/m1/moved/dark/lock-welcome.png | 850c7c915838bf1a9ad081da6dd9bc2505b177236579443c1a5f35570320384b |
| c2/m1/moved/dark/main-main-window-dark.png | 935a4e248f62d4892f17f13aa355de24e2b67b680724e10bbd171bb59b511a32 |
| c2/m1/moved/dark/main-main-window-light.png | 613a4e76eee3a3518c8aa986a65297ea12c43e3b1ac7fb0bdce6c8486a778c66 |
| c2/m1/moved/dark/menubar-auto-type-picker.png | 364cf9ad53ea15705962efcb32ea1a25d4962c77eac4d5e03c86500cdbc4454a |
| c2/m1/moved/dark/settings-settings-auto-type.png | c7a6638363c4b687f5601e064ce5b15356980405e321db662bfdeba47d23e3d3 |
| c2/m1/moved/dark/states-card.png | 0fc022379122c349a638c2b285667152096c078dd168edc5630931c46051ba69 |
| c2/m1/moved/dark/states-copied.png | aa8bb8b31b706f723e4069463946cd9e5a392431110aea02c2d8ffc7cc60284a |
| c2/m1/moved/dark/states-delete-as-a-sheet.png | 029cdcaf90d2d6d9f9aa838ffae612493be5bac74385d20173b5b254cd2516e7 |
| c2/m1/moved/dark/states-favorites-tags-open.png | f97439134424d5bf9fbe22c2785599d733d08d2c14ef3ebb357694519b017aa8 |
| c2/m1/moved/dark/states-more-menu.png | f4f9b040e17791cd102675b91bffd46e3a1a17d422ddce80fa88492956b7aa9e |
| c2/m1/moved/dark/states-needs-attention.png | 94da3022b05487ce4b5770bb6ef4bbdb37f840d44aad41bf14bf109adf0c81e3 |
| c2/m1/moved/dark/states-new-empty-vault.png | e7adbed5669a2fbe01de1e584f41e7af701391c8a7462b39cecdc1579c148b05 |
| c2/m1/moved/dark/states-recycle-bin.png | 8019a5e81d699765073ca036c01d6dcce50555319d4319a32a55fa4669526a66 |
| c2/m1/moved/dark/states-search-tips.png | 093d99e700f4dda345b650e3ee301cd6633504ea38f155788505895b1cbf48e6 |
| c2/m1/moved/dark/states-search-with-no-result.png | c79b389da9e34b431a35b243ed83870f51bd583b885d4af9a45dbe92da19d465 |
| c2/m1/moved/dark/states-server-with-ssh-key.png | 7ecdfbd3c8e19cdceafec57eef1fad0ddc4945e3d158e867e0d72bdf1e84a456 |
| c2/m1/moved/dark/states-sort-menu.png | feeaa5176ea880ff159022b0be32e0a73848228372d81b40753836329e476df5 |
| c2/m1/moved/dark/states-still-downloading.png | e79fa18acea54831cb0dade6c7ffe8528009b7fbbf6329613d383f0833077052 |
| c2/m1/moved/dark/states-unsaved-changes.png | 8fba795b5d7796ec2704f6fcbd8829bc74d0db7a03e94d4165a9a139bc49d023 |
| c2/m1/moved/dark/states-vault-switcher.png | 6a235e5155397552a07f3466c3a5ac5d504237b234e8ebf304826a5ca00000b8 |
| c2/m1/moved/dark/states-wi-fi.png | 4f7eebc2c765e272e7be50e9fab3cca75159671a671909b8d38c83bec5d8a996 |
| c2/m1/moved/dark/vault-new-vault-step-1.png | e3a98384ec313c030d975baadc9c7ad15c8deaf4dfe6675db4230d7066b1da00 |
| c2/m1/moved/dark/vault-new-vault-step-2.png | a72d658a360ee77aba02f29a4fd5bdecd2bab7a6103ed69c8944f7b670c7111a |
| c2/m1/moved/dark/vault-new-vault-step-3.png | a56ff694592707ffd7aa35461c16a653be3920c2af1cbae465fad3b1b4512e40 |
| c2/m1/moved/dark/vault-vault-settings-general.png | f4a5eae3fd429223da5e01bf4504f6268b7f0deca620d4c95f42460a63fab053 |
| c2/m1/moved/dark/w-15-larsal-settings.png | aa96078dfb3be82f6da7a2a3b462139ced9c23559b99ae3c89c4544dc2710d99 |
| c2/m1/moved/dark/w-15-list-approval.png | 6a6b99f290b4a53ec7412fee6546db554a32ca6bb4e847f1471cac1d8951074d |
| c2/m1/moved/dark/w-15-list-banner.png | b66091ce6b55795f82d2c49555dca64d1a9e596117d557b34f34a01e56428c20 |
| c2/m1/moved/dark/w-15-list-inside-share.png | 165517a79ace57b9da138d12bb4211964718ea7b35ff409bfc6abf8d88bbaea5 |
| c2/m1/moved/dark/w-15-sharing-inactive.png | 409731079649db3b5eeda62be6a1c47365f668c37e2cbd7302502301a4b0b2d9 |
| c2/m1/moved/dark/w-15-sharing-sync.png | c8e882dcd6fb2b442512ea91fa9f7da245d799353af86b423f1ffd536daf06aa |
| c2/m1/moved/dark/w-15-vault-settings.png | 183159428a2a25fc1be780deb0a418f5db8bb74c83c0e6a78ca846acfc726a0d |
| c2/m1/moved/dark/w07-dialogs-browser-asks-for-an-entry-form-line.png | 7c23433dcc5b3853fbd9bd713dcd8957bcff9b7ba1e387d65f2f45af9f0ce529 |
| c2/m1/moved/dark/w07-dialogs-connect-a-browser-words.png | 5f62b86ea2fc8898e591f5702a6c0b3550c6d1dc33b74a1f01929f51a5645277 |
| c2/m1/moved/light/dialogs-add-one-time-code.png | 5ebb174ec4ae5c0c572812b1ef2670aac4602890795b3724e6ae3d9a3edd6c66 |
| c2/m1/moved/light/dialogs-browser-asks-for-an-entry.png | a44f980a995c28d68c09cb41055a17c5c4cb0269fd9356a992f35a98393d308d |
| c2/m1/moved/light/dialogs-clone-entry.png | fdc827e9781b4c095642ee7c6825296c4d031b22a6efa55da9a104739fe56af1 |
| c2/m1/moved/light/dialogs-connect-a-browser.png | 5c649db815154f6280347eed3e40a5fdb350148200722d2c98152551855ae229 |
| c2/m1/moved/light/dialogs-create-key-file.png | 9e2d4b13be025131f6611a47fb08fc2beb392e760aa31b71b8eb12be249fe430 |
| c2/m1/moved/light/dialogs-move-to-recycle-bin.png | d7613ccbc6007a166ba216f7fe2f9f07c8403c4ed06b40250a2476bfaf744a3a |
| c2/m1/moved/light/dialogs-new-group.png | 1d4e381652ca225b664a2de6878362c1a3d9a5733a60b41f18d406a519acb422 |
| c2/m1/moved/light/e16-s8-add-server.png | 4fb81bf4e87b96c3c46ee072845a68afea07282f31ba2aff4e9c38f8958be2aa |
| c2/m1/moved/light/e16-s8-kept-for-sync.png | f227d27951759a7cb6b3dc8bfc700c39a892d0f9dfca4b7608438d9d5971544b |
| c2/m1/moved/light/e16-s8-linked-unlock.png | 68b0397b802a5ea488284ff0d2e08e2cbc77ba6a091acb1336196ab1dc6a3976 |
| c2/m1/moved/light/e16-s8-main-status.png | 83af0b04158b021cc149fe7cf3191ec0727f9c5acb70327afe64b3370d935e5d |
| c2/m1/moved/light/e16-s8-vault-sync.png | 9da0704a1fe550fb9739f4eb2824131d97de5c4a902401740ccd949e54c674bc |
| c2/m1/moved/light/e16-s9-other-key-sheet.png | 08b3c67455553c67c4e302e972e04cb679f12a27e454b5a3fd9c5f464263d6c1 |
| c2/m1/moved/light/e21-s1-qr-size.png | a656736d2aef02b78544e63604d44618d4622a133e68550e573fe0530f475ca5 |
| c2/m1/moved/light/e22-s1-manual.png | 9412029d87b41853e536e4b83e06656ff35b8059b4fb3ca362171bbd0a6d3f99 |
| c2/m1/moved/light/e23-s1-empty.png | e65dd4755463e0ca072586147d377bbeabc7e924540fb9edc0d0cf19fee0c0d8 |
| c2/m1/moved/light/e23-s1-list-saveout-uncertain.png | 7395e01cf86688a88387d2ecb04c8f1da0cb03809982863a58702549d7aeb884 |
| c2/m1/moved/light/e23-s1-list-stopping.png | 12b49b4d5163a21383e3c87e21a48d2f1323b01de84f044fb5b57e8c2370cbd9 |
| c2/m1/moved/light/e23-s1-list-uncertain.png | 80ca2b076d141ab6d14bcac4728d4fe8ef25ed8220022ea75d79d34c5a2e29a8 |
| c2/m1/moved/light/e23-s1-list.png | 3290650375ac8df3e87234069bad912d96d19365d8ab7dce16a250290c69a65c |
| c2/m1/moved/light/e24-s1-ssh-generating.png | 499bd7368f95198a31167e3323894246ce0cce3deca802c2900285437072bdac |
| c2/m1/moved/light/e24-s1-ssh-revocation.png | 5fe3e11dacb68a7f49ea26360d687b4980b11af7684c23a7dc2cc7c219370392 |
| c2/m1/moved/light/e24-s1-ssh-save-error.png | 7c1da4b65384b4b9df04ccf7cc0c5623b75d86156dfb1388e3b9b4df4e940ebd |
| c2/m1/moved/light/e24-s1-ssh-unknown.png | 808c289f65dfabcfb964e0e9044010040dca517a4c7b7206329d62abf56b85a8 |
| c2/m1/moved/light/e5-s12-detail-long-title.png | 88ca3470cb35df827507d25b19725eef8b905a685451d6847435825a3a453e2d |
| c2/m1/moved/light/e5-s12-organize-expires-off.png | a1145006d4d49dcad3b27d850427d75dbb58b45dff0ad9aafb5910882c9e6ce9 |
| c2/m1/moved/light/e5-s12-organize-expires-on.png | ce7786776e648998939103d3c8560d80305d3a4c73307847f9adb48e7e679a14 |
| c2/m1/moved/light/e5-s12-sharing-two-line-path.png | 9473b5e7a616a346fe9bf667d6597fcd155e3b373493ae09cd34ba251a353f8a |
| c2/m1/moved/light/e7-s4-unlock-panel.png | e906a348b8267c94a7c6042c7820c74eb889f8dc7146bf56a12e21cbb92d6ece |
| c2/m1/moved/light/e7-s4-vault-picker.png | 38315a565dbec375c915b1bf24c18a1cfa8c4916177e1bede8efa65283d1edea |
| c2/m1/moved/light/e7-s5-panel-vault-picker.png | 42e47f94b983e145af01ede9ed4db65ddbf28e5febac337daaf7026b1877e047 |
| c2/m1/moved/light/e7-s5-verify-panel-busy.png | 35ccf4a282b10a3942ece8eb6d34ebd251c1e2d6d6ca772e38622145d4af78ab |
| c2/m1/moved/light/e7-s5-verify-panel-touch.png | a437b9ec5027b5aa9997406b12f318aafe4b407049aa1e12faba3693178d099c |
| c2/m1/moved/light/e7-s5-verify-panel.png | e12c26f3da4015fb236d93ead1515cb92120def46a7da3f58d6c1e230a575db1 |
| c2/m1/moved/light/editor-editor-advanced.png | dee7d20a5437c2935d9d3834db2d2ddc3041d3ea028cd19b55bec0e4aea481dc |
| c2/m1/moved/light/editor-editor-auto-type.png | 209d2ce7054820ab04af401b66d50e4e6821fbc4cfcfa52f154fab0e1ca5f906 |
| c2/m1/moved/light/editor-editor-browser.png | 85234f74b42754f74d9966edfccf836b04c479e23e3aeb8a5cf9a809edbdabe7 |
| c2/m1/moved/light/editor-editor-entry.png | 4a09f0c5b28b760f7ce71e6f9ae32155fc729c5b1235d6277aa2ae7b8304bd48 |
| c2/m1/moved/light/editor-editor-history.png | fd6af936b7cdcc67928787d95de58faff503dc9ebb1e3889160d12557fde2fd9 |
| c2/m1/moved/light/editor-editor-icon.png | 511b803567d970b56e9961bf2139684dec41b0c2abd8e521272d063b71549398 |
| c2/m1/moved/light/editor-editor-properties.png | b51e92a290b4ab119661a212893620f9ee1011eeecc3f08d2f614fc64946131b |
| c2/m1/moved/light/editor-editor-ssh-agent.png | 2230d5ad53fca92529edf82f5b84b4a379df7334923ee1a75ff4cf554730d338 |
| c2/m1/moved/light/editor-new-entry.png | 5272e446e43639941a8dfb3c70f66e919ae7f73f15266d90bccd85a784fbfa0b |
| c2/m1/moved/light/generator-generator-in-the-window.png | 795b718c589a6853d1930e23bedbc16a465ffbd94dac1001116c3a8defe1a085 |
| c2/m1/moved/light/generator-passphrase.png | 02b3a3c7d746cffec5375cbb78c8e47fb773209e8cd3131d9efa35679b2ec5f6 |
| c2/m1/moved/light/generator-password.png | 8d0c78915d03fa0a2fa25d2b93167a66f095c5e5baf0dbafa11fcb66b9aebf28 |
| c2/m1/moved/light/lock-locked-password-key-file-security-key.png | 1062f2902bfbbb3616859f402c1b9aa519e640429c2dce8faed5e1c4317d63af |
| c2/m1/moved/light/lock-locked-touch-id.png | 187df97967b3a7981a80c725207e252b7bdd30ce6e7c09c0c39a283e188cd836 |
| c2/m1/moved/light/lock-locked-vault-switcher.png | 5110f462ac3c7e1822c3f7d0da244ebec9b915af0919a8478ff48d2d0b3d421b |
| c2/m1/moved/light/lock-still-downloading.png | 4de1de76af7d5752c5e969718b8fa9064952bc49576b37a3821999e4fd78ef22 |
| c2/m1/moved/light/lock-welcome.png | c0ca8c2a86eed73a310de2a5ba9afaec810ab9bdbfa7e17662a0185ac5d3381c |
| c2/m1/moved/light/main-main-window-dark.png | a862acdceccbce790142a54249998e36cf5ad7a36e7ce934c61f1ac64da2ebc7 |
| c2/m1/moved/light/main-main-window-light.png | dc10f823f409a0b84691a6e2f44e9051f8916b613fcade38e156c27dd9368711 |
| c2/m1/moved/light/menubar-auto-type-picker.png | fcb033a89813f544bf354f0ed5e23b655d52e81f7f9774c8543cd0c3d447f760 |
| c2/m1/moved/light/settings-settings-auto-type.png | 4134bfa1a88315eafef133d5e11e2c186180dca50c55f260092e902b47f9ff05 |
| c2/m1/moved/light/states-card.png | 7ed56ace208693ebd49121f79ea5e7bf02dcd7d996415951e87f6e42e25b2d89 |
| c2/m1/moved/light/states-copied.png | 16b43e3844809e6982e3f09bb00e684969369a62a7124c1079bd65f5b866ca70 |
| c2/m1/moved/light/states-delete-as-a-sheet.png | bc73a31b4416a8e8abcf8ae5a33fd5ee3e285516acaed6cb00bca8681e728698 |
| c2/m1/moved/light/states-favorites-tags-open.png | 0cc192aede741bc34f24398049362ab985bac96ffb49c0e5d0afdc8dfda6555a |
| c2/m1/moved/light/states-more-menu.png | a17ba477ad00980d617fba29d746247846931267f0487bffa973728d3eefbfa7 |
| c2/m1/moved/light/states-needs-attention.png | 14bac48bb564b7f1e6e7e2723f4be4538909a97e982eee6c0ec7b7e47a34168d |
| c2/m1/moved/light/states-new-empty-vault.png | 469d339cf6bbf79d7770a5cbb1fa7aa157d44599534c0fdbfd04a5e15344835a |
| c2/m1/moved/light/states-recycle-bin.png | 2b98a58425342ef3fd8e76a1d5084518dbbb20850ee3b0282d77aba99fcad733 |
| c2/m1/moved/light/states-search-tips.png | 6812cd665c5cf2d4c975b56e506bee3123bc7ce145f2e56e9668c4013acf7290 |
| c2/m1/moved/light/states-search-with-no-result.png | df6041a28a6880ee64a6a4108d15e69593bb19b763f11b3dfbfa3a890d96c431 |
| c2/m1/moved/light/states-server-with-ssh-key.png | 6f8484baa51d7b6e72fe2c51d430bb7d1850f71030b35cdf9b8050a9d9c6f776 |
| c2/m1/moved/light/states-sort-menu.png | f03338b5816602a3737246a5901da165bfc54f5edabd75be97fa3efb2153da5c |
| c2/m1/moved/light/states-still-downloading.png | ad918e66dc98ee91fcf1c7d177da7cf145d6264c69379f1ba85f1c3e9c2515ee |
| c2/m1/moved/light/states-unsaved-changes.png | fab65d6b55f12aa2ab52343ef23e102c3f89aaffebdd3c188a5630fd1f98fd9a |
| c2/m1/moved/light/states-vault-switcher.png | eabe0afe424673f418bfc3393ece398e5717fb2b650e424b7c9fca72fc59408e |
| c2/m1/moved/light/states-wi-fi.png | 0a9486e2b3083416457dfa8224a1af26d5a3e36b74447454db33683bf4251391 |
| c2/m1/moved/light/vault-new-vault-step-1.png | a7a27cbea05f82cea27b69b08d1ee77c49ff06dd3575b8734f41afd0a57b7093 |
| c2/m1/moved/light/vault-new-vault-step-2.png | cb03e92c08e5ab61c75af500477cd243a6c70d9debfd545a65d7c6991af59682 |
| c2/m1/moved/light/vault-new-vault-step-3.png | 9182a260184551652f1b51a0e8020014481132c7e91f889d731f7fa49cce5ad4 |
| c2/m1/moved/light/vault-vault-settings-general.png | 6dad825ebf724d26f627f6b8cad9e883863821c7217ee441b5c7a249e6ab5126 |
| c2/m1/moved/light/w-15-larsal-settings.png | ad192257c0a426636202c9d3289fb3f8c9f31aade178303164f1643b7412112d |
| c2/m1/moved/light/w-15-list-approval.png | 1cbf5669fe1a4df2975ed2a8947e7240f1b25413155bf89608509364e6d9654c |
| c2/m1/moved/light/w-15-list-banner.png | a6773640984c8306b3002c348338d187ddaa33a8c6336ea38ec1c1c209b51bb4 |
| c2/m1/moved/light/w-15-list-inside-share.png | 7ba4f0f64a62ce212161a678a0f6bfd9c321c1161eadf684d91b55e5f620ee36 |
| c2/m1/moved/light/w-15-sharing-inactive.png | 1e9ae71148d8ac17d77be05646562f5bf8e2db23d32dc7710a7d8e12a9eadec4 |
| c2/m1/moved/light/w-15-sharing-sync.png | fcf7bd38253d75d4ae3fb9f5e73000a7905b8a3e20158dd330635de2997d0f7a |
| c2/m1/moved/light/w-15-vault-settings.png | b82a3e064102bc467d78453fa602b56b80081bf81cd1b3099c2140736caefa0d |
| c2/m1/moved/light/w07-dialogs-browser-asks-for-an-entry-form-line.png | 3f039f9a116f08249960573fadb961c878b9b427dca21a745b034533477201df |
| c2/m1/moved/light/w07-dialogs-connect-a-browser-words.png | 733f90fe01159d703a55f518159dab1a0c5c470080442cced92c1319077406de |
| c2/probe-1/probe/dark/dialogs-move-to-recycle-bin.png | becc585ecf12c629f5795bc1a51b7ce3f6fd1ab6776994d8dced6b039bfb52bc |
| c2/probe-1/probe/dark/lock-locked-touch-id.png | 3aad03e5073958190632ad0a58cc756f5aacb4ae00125d5441433c67509c27f5 |
| c2/probe-1/probe/light/dialogs-move-to-recycle-bin.png | 0eb4af2294ed9d10ed91ca72c1caf14c63db36215c806b4a8b7f054164181cad |
| c2/probe-1/probe/light/lock-locked-touch-id.png | 27d7b917e306194a5978af911e39a3c3cdd6df112a1160431afc3783d2f66f13 |
| c2/render-try1/probe/light/dialogs-move-to-recycle-bin.png | a0d064cc3eae7c523220a50d229fde12e5a08cb26c0290badc1196ef58561ccf |
| c2/render-try1/probe/light/lock-locked-touch-id.png | e03b32390ab2560a413312515bff1e81f3a048cb6024cb18ad4a023b9762bb28 |
| c2/render3/probe/dark/dialogs-move-to-recycle-bin.png | 3906ab1a5ad15c5b6125527eb3ce524deba2ef554229cdedee2bd69a29bb93d8 |
| c2/render3/probe/dark/lock-locked-touch-id.png | ceef5a825b479236ad12537788d57d05d3678fd793dfc42715e8591086511676 |
| c2/render3/probe/light/dialogs-move-to-recycle-bin.png | a0d064cc3eae7c523220a50d229fde12e5a08cb26c0290badc1196ef58561ccf |
| c2/render3/probe/light/lock-locked-touch-id.png | e03b32390ab2560a413312515bff1e81f3a048cb6024cb18ad4a023b9762bb28 |
| c2/render3/proposals/dark/e16-s8-add-server.png | c113215eba9e4703c609392cf1bcc512cf3d297a936572c44ac37f3951003aa3 |
| c2/render3/proposals/dark/e16-s8-kept-for-sync.png | 7614fa1aa0a881e8a45d42aa6192dbaf1afde47f6953fa06c7611fd9e48afadd |
| c2/render3/proposals/dark/e16-s8-linked-unlock.png | 3003bacca1abea380a21024c02d72e648bb6f05c4b8cf11472f504c110e166a2 |
| c2/render3/proposals/dark/e16-s8-main-status.png | ee70df76ca702c00b6168bc61ff94c708ab0ff4d3e9cc12805955e19fdc9fba1 |
| c2/render3/proposals/dark/e16-s8-messages-sync.png | 98d1779187cb701f6108660876132d26e39848937ac1fc35636e8243a6e178ea |
| c2/render3/proposals/dark/e16-s8-status-states.png | fdc07c24a8dcef989bc558917cc58326740ec63e9a52765db84d10298d7cbe47 |
| c2/render3/proposals/dark/e16-s8-vault-sync.png | bfb2419252c8c54aad99389ffc14e94a30b07b8bee51a01f3e47ff1cf2dae5ea |
| c2/render3/proposals/dark/e21-s1-qr-dense-1x.png | cfa9fa6462d2a738a7fa845c97dd64fc3a86415fc6be98e71e361d219fa28dcb |
| c2/render3/proposals/dark/e21-s1-qr-dense-2x.png | c06df41d329393cd40bcd0040ad82ac318e8f5005106547e5487ed059b62292e |
| c2/render3/proposals/dark/e21-s1-qr-entry.png | e9ac0d9bd01af7b4dcdd52077e51cc95da25b6c8d39b0c7413d79d108da1452d |
| c2/render3/proposals/dark/e21-s1-qr-popup.png | 492c942da3ef769ec9fe40c40c0b173821dc86372edc3303b7f3599bc820454c |
| c2/render3/proposals/dark/e21-s1-qr-save-warning.png | 100258c02c41b8b8cfdd607d8c523e2855f6cfb0f7b0a09419d34b1b38579b5a |
| c2/render3/proposals/dark/e21-s1-qr-share-warning.png | 5e8e09aa10ebd7f4094610640e50cf2777421595a1ccb889d7365f6ce11388f9 |
| c2/render3/proposals/dark/e21-s1-qr-size.png | bf880cbe4276172fb44218caeabb42c2ad20fb8ed24d68799768748cc8a03dc6 |
| c2/render3/proposals/dark/e21-s1-qr-wifi.png | f7794e3bd5f70c1948a8c67732bb7eb2a165c936c4c5e89ff653ce63f8c14b71 |
| c2/render3/proposals/dark/e22-s1-cleanup.png | e146fa680b26a986eba4eff11f7ac97aab968f3a63f69111536123673928bdb2 |
| c2/render3/proposals/dark/e22-s1-collision.png | 2a2ccfc2202619415b5c4d2e388e020b8547df6565afc27e6c8e7566b7e3c90b |
| c2/render3/proposals/dark/e22-s1-complete.png | 197c83f4f98d67391a7b5cad1557a807ee4f88472e69a7dee0e863c8a6562083 |
| c2/render3/proposals/dark/e22-s1-decrypt.png | da8a18cb2f6db491061b8f5054384c5b02fbf6bf10cdd1560d97c90e2af753be |
| c2/render3/proposals/dark/e22-s1-encrypt.png | 95b846e3d470fe8675cd6a6a34e860a2948cf328b2c14a8188c911ae050f3b5d |
| c2/render3/proposals/dark/e22-s1-entry.png | 1f333cffa0327cd4860319dab0943594058a7a67b05e6927aa7154cef97ac2c2 |
| c2/render3/proposals/dark/e22-s1-error.png | d9ee7976908e24a78f11f3375b4c7cf7294d3d6dac9e17a49f1f50ae466fc2c9 |
| c2/render3/proposals/dark/e22-s1-key.png | d9000b80c8e5749619a2009bf0616b53bb02b2f2eaf5e7970852487a4b6aa9a9 |
| c2/render3/proposals/dark/e22-s1-locked.png | 7f643795539c955af240d7b02416bfdda1456f1602f499d9e92ca40807558278 |
| c2/render3/proposals/dark/e22-s1-manual.png | abc69f32072e26fdab6bcd7a9f52e8be142ce4de9e5ac12136e610846949e9b3 |
| c2/render3/proposals/dark/e22-s1-progress.png | 01732f4bdc39a580a49a4e7a3c6926dd89970a3c896e0b1d3e869fb54e6b18fe |
| c2/render3/proposals/dark/e22-s1-recipients-mixed.png | e65009c0b44153bfc6c41366c81b87e0eb2c2360d2e1c7e13b6a7ffd946e8c22 |
| c2/render3/proposals/dark/e22-s1-recipients-quantum.png | f3990cc61d7061edcf34a135306e53fe2b9aae2e293f0eb747745345e5fbb7c4 |
| c2/render3/proposals/dark/e22-s1-recipients.png | 124e75430b76cfaa7a8021d0beae50088666fce5bfae6593b251482ae5a2d75f |
| c2/render3/proposals/dark/e22-s1-unprotected.png | f6a975fd7468153e9657f83bd4af522a225b6d5b984a4ec7cbe07a56d7fdbbc6 |
| c2/render3/proposals/dark/e22-s1-weak.png | aa0cc7527f1dbb07cac9b7c2866131daeb44fd61f95ec602343fcf88cba97538 |
| c2/render3/proposals/dark/e23-s1-add.png | bbdbc20b6ae6921896dd7dd494de2336184b6a2f3aaebceea860e3cc8418e629 |
| c2/render3/proposals/dark/e23-s1-binary.png | e6b9404b9d0e7e78e54b89f76bc488311e7b2abd243e4dadeed390d373e6c181 |
| c2/render3/proposals/dark/e23-s1-complete.png | 8ca9097e5518f0e4712bda4257d835603bbbf4b5a35ceb66664bd4af7b3b71ff |
| c2/render3/proposals/dark/e23-s1-delete.png | 9adf89d1034e657c869c7fa5625f7a9da87c004c4e9b88fe517c42c528e57ab6 |
| c2/render3/proposals/dark/e23-s1-details.png | 34d38b2d4318c21c6083d9fb3dd3c8405e4852d9ad891786afbd8b9b3ecd6071 |
| c2/render3/proposals/dark/e23-s1-empty.png | a9b95f879cca2b8d793013c838fbb306ba1c88578cbbef4c773d84b4437d2145 |
| c2/render3/proposals/dark/e23-s1-error.png | 84f4f02e73f4eb73c492cf0beb3527ddf530d5e04ee6324ebfab5c94735f330d |
| c2/render3/proposals/dark/e23-s1-image.png | 9594baf51c96c40c3eaa490d855f7aa23a6466d2bb01b8358d619244ce3d6141 |
| c2/render3/proposals/dark/e23-s1-list.png | 19b027239d63d092bcd83d0184f67c2844f1eb2a2f08e854028888bd0d2bbe86 |
| c2/render3/proposals/dark/e23-s1-locked.png | 23d425a0935e7436cfa2e0ef92e96778610ac4f8b2ceff363482132526b6fed7 |
| c2/render3/proposals/dark/e23-s1-newfolder.png | a42230cc76d20e60f63f702772a7838b78388594041704e006cb6b61600a34e8 |
| c2/render3/proposals/dark/e23-s1-open.png | 102648b046e4d90717cf67da2d416b3f24f1727a56c93dca2312a88bff94904f |
| c2/render3/proposals/dark/e23-s1-opened.png | 5927a1ccf50145b3329b4bc28ee8f672c4709a1a9f8f2c7dd284e2930ba2c0ec |
| c2/render3/proposals/dark/e23-s1-own.png | ea8ff37765e8353787ccf964983c30fb4f8dd637a828a6bb7b242dd5c6a9c687 |
| c2/render3/proposals/dark/e23-s1-partialadd.png | 4a1f5d4fdcc4b93f6f4fcb9937e12304ae8627b5ffc6dfd523b1ae3fe5316db4 |
| c2/render3/proposals/dark/e23-s1-pdf.png | bfbe45d172aaa8ccf7c8f0501c1d00019bec0867fee1b405eabb0cb52b6567b5 |
| c2/render3/proposals/dark/e23-s1-progress.png | 1378e7a76d21177da6151e1bfacc859258b5673437fbf8aed44129f75cf42470 |
| c2/render3/proposals/dark/e23-s1-rename.png | acd8abd0978c12b17e0da6067ddeeff8eaad4531226f17c2fc0ac5310c3f89ca |
| c2/render3/proposals/dark/e23-s1-saveout.png | 45beed2ea62d510010ef28b225fca1d41d49459dd14fefe9d76f981f6c70249d |
| c2/render3/proposals/dark/e23-s1-unlock.png | f7833ea39c803edee87b024d5daf0aa2094a891fec73955024f5f7a0f6f0b889 |
| c2/render3/proposals/dark/e23-s1-vault.png | 11bf86b12ac37cb499d033f63be2aa6f90d0c3bcec89f159f85eab77ab2a4e5b |
| c2/render3/proposals/dark/e23-s1-weak.png | efe2de22e13eef19ed9859ff2874e39a3bd8486280b84e4f3ba05a254564899e |
| c2/render3/proposals/dark/e24-s1-git-approval.png | 8e188b32b283ee481e46590ea174272c56857bb187b6d6ba3afb315fbd1352a5 |
| c2/render3/proposals/dark/e24-s1-git-error.png | ae8aff460ccaf677d4478fb2e9fc1d72cb108418f8e0628648da156572ce5a4b |
| c2/render3/proposals/dark/e24-s1-git-setup.png | 54eb012f9c887e49a69d08d029e67df7474ffb059f3021f30e0f0c6d41fc3d08 |
| c2/render3/proposals/dark/e24-s1-new-ssh-ecdsa.png | b4ef489658c295e7198b6dcfcd24958f6c0353de215d1ace436d0dcd2581d35d |
| c2/render3/proposals/dark/e24-s1-new-ssh-rsa.png | fe5475cd0de3dee824914ed9a46463eeaceacb075408409980265ec46269350c |
| c2/render3/proposals/dark/e24-s1-new-ssh.png | 2192100adeb709ed3b1538e7a9502550a5d4d95a05ca509a31fa1474a37d1575 |
| c2/render3/proposals/dark/e24-s1-ssh-approval.png | b971c3afbce8e6a83f631e9c6ec69f043ac205196b8262d7f55574e357b5d193 |
| c2/render3/proposals/dark/e24-s1-ssh-created.png | 332f46f3702e5b5a1baa48cd3fdd633d04a0634b294c0fed7bddaac0c252395d |
| c2/render3/proposals/dark/e24-s1-ssh-forwarded.png | e95e3cf9953a5863d6495c7487870940aed07934e40c3c3e430873581793030e |
| c2/render3/proposals/dark/e24-s1-ssh-generating.png | c2868d2a90ba4bb02dd2d9f1b75e74986521e8ba5738933bf39a705e86cd9deb |
| c2/render3/proposals/dark/e24-s1-ssh-once.png | 21e74fcad7e2073d4af9ff433394aa3440d3868b2820db82caf957bb4db197e5 |
| c2/render3/proposals/dark/e24-s1-ssh-revocation.png | b59b41143ad1220b537c1aaa693620a63c6ec04022c3105ac95cf20b4332accf |
| c2/render3/proposals/dark/e24-s1-ssh-save-error.png | c7171df9113c824fea200c96c2470dbc139e7a664e614f983d71c733c1647db8 |
| c2/render3/proposals/dark/e24-s1-ssh-unknown.png | 6d7de918382f6fb6cdd962547914a8481316b3303bc55099c2f03c29ab0b30c1 |
| c2/render3/proposals/dark/e7-s4-group-question.png | 9371eb464b609414337741b910e6a25a80b1c18e1289a5e424a0fb87a6a1f45c |
| c2/render3/proposals/dark/e7-s4-unlock-panel.png | 25ba2ab8514e982e83cad2f62a50ad775f29d45da7c727898a12f6d1316d9b04 |
| c2/render3/proposals/dark/e7-s4-update-question.png | 29fdf0d5a05fbd164f66db55679d49b0bb55754f3cc371a0a7944777e24636f4 |
| c2/render3/proposals/dark/e7-s4-vault-picker.png | 6339c50c73f13c4b71337e5a886a8b16ba59fc04186ef9f441437b3783b0b4e5 |
| c2/render3/proposals/dark/e7-s5-exclude-notice.png | 4a506ccc0ad39d9eade78a2dee5aa044804130b533e23eb6282535397ad67992 |
| c2/render3/proposals/dark/e7-s5-overwrite-question.png | b8c2c5618c07056e5fb5c97bb26a95c0f37437a8b7dc7d123893cc3a980906ef |
| c2/render3/proposals/dark/e7-s5-placement-entry.png | 8b5db5868a3fbc5a12b3234b94a7cef836118382d6759a401263db7796b1283e |
| c2/render3/proposals/dark/e7-s5-placement-vault.png | b40db846a883e4abe4836e855c2c437b46fdb5c90cbb8f82863ab5fffede8ea5 |
| c2/render3/proposals/dark/e7-s5-verify-panel-busy.png | 09d3095926e596afb2a7cc4b16e22413709a75b82dbba47a30fb3fb9781c554c |
| c2/render3/proposals/dark/e7-s5-verify-panel-touch.png | fd6a237a920bc6ce7590cdfd885ba0c8971a06f7b3123146e5c01cf6e5ad8b66 |
| c2/render3/proposals/dark/e7-s5-verify-panel-wrong.png | 7a226fc43798b89df4a2b1e1a502521312b9d23f7c2fb88a5e773e2a869d7f6d |
| c2/render3/proposals/dark/e7-s5-verify-panel.png | 6b7d7aa8697af647ea469dfe2d45818a9eeb3503ca339f179a59a14816f83a5f |
| c2/render3/proposals/dark/w-15-banner-kinds.png | c70a21d14515e24f0d38b3727ed8024c61e0a9e8a1894a98ccfcad4ca06f0def |
| c2/render3/proposals/dark/w-15-larsal-settings.png | 615aeaf1d3868129b350a526701b9f78988d99ec0104ed18ca0fdbf33ad5dd6f |
| c2/render3/proposals/dark/w-15-list-approval.png | 549f9e266c00987a1c0220ae1dd47db832e183f02301570182303c88504bc44c |
| c2/render3/proposals/dark/w-15-list-banner.png | 0f68e7b200e313915bde1652bf5efc285184df3090f353702fb7162e2a0be540 |
| c2/render3/proposals/dark/w-15-list-inside-share.png | 8e64c058af2b397b36a5c2dd9c4de88853f93d460a2332d5e9cdb18c0eafb8c1 |
| c2/render3/proposals/dark/w-15-messages-labels.png | accf14ef984f4e1bd7c3073fce807adbb3f61d45a6231e00a19f07f8e6c591b2 |
| c2/render3/proposals/dark/w-15-sharing-inactive.png | 87a7c63d76a2e71142d3319e2ba679cc88cb0751aaeba9942fe37666b009d5fe |
| c2/render3/proposals/dark/w-15-sharing-sync.png | dd9a8a0e1860adbbdfb74d8226cc95be706e2e43d863912f65285eaec92d3ed3 |
| c2/render3/proposals/dark/w-15-vault-settings.png | 39fcee2595fb4a5d0734ffd730c4e28fb421cf248ee32961b920afeed61f8389 |
| c2/render3/proposals/light/e16-s8-add-server.png | 394ecb5bf3ddb0018f7a5d012f06605b868ca231065a69ebb0471b72ce849044 |
| c2/render3/proposals/light/e16-s8-kept-for-sync.png | 16f35586cef97cb2e90f9b26001203a8f6b8c79fb7f92273a09396cd349d6094 |
| c2/render3/proposals/light/e16-s8-linked-unlock.png | fc16daef6402a1d9511c2e9040702d0369e5d7a31fa117dacafeac6f2985f23b |
| c2/render3/proposals/light/e16-s8-main-status.png | 6ac546344e9d1983345f3422af61fe61cd9c1d28fe645037b71a370181b418ca |
| c2/render3/proposals/light/e16-s8-messages-sync.png | a865cda86b6a700de22788c92f53c5a56a2493238c0f3f3160495b603cd30a76 |
| c2/render3/proposals/light/e16-s8-status-states.png | 5d474f6ab36977c6d0064583eea598797107037c81f4c30977e37e743a4f7a95 |
| c2/render3/proposals/light/e16-s8-vault-sync.png | b954cc80087ffc09bf27c37151ed11c6813c6c2fd0f24ad58bcb0cf0529a277c |
| c2/render3/proposals/light/e21-s1-qr-dense-1x.png | f0cbbf676acb64f57a95cc70100237d2baccf4c27d4035f494ddc0517b56c793 |
| c2/render3/proposals/light/e21-s1-qr-dense-2x.png | 14b3c03d1b7941b4f3d80a7a269996158319ea23aedefd54c78ad2c3ed13f76c |
| c2/render3/proposals/light/e21-s1-qr-entry.png | 3fbaeca5465b87046d923d6069ba59a544446a755d6fd564929d222fc549658b |
| c2/render3/proposals/light/e21-s1-qr-popup.png | 9373b54537e2233bc672205c3fba1ecf90779cf40d1cf775888a58281f90ce3a |
| c2/render3/proposals/light/e21-s1-qr-save-warning.png | f15c3063a6fa1ae9580c74d4bf9b4fa8db4462128570d65a21831dd6e89a1e5b |
| c2/render3/proposals/light/e21-s1-qr-share-warning.png | 12e31254df86c5885788a6114a4c7bb55163aee09c90833b5b81c9a89b158372 |
| c2/render3/proposals/light/e21-s1-qr-size.png | 1174b25b527895ad9c4111da4d837a6ee29ee8bc1feabfd0507ff7d1bfa4d70a |
| c2/render3/proposals/light/e21-s1-qr-wifi.png | 1898b13a9d3e48850c570462244f93cfc8720f2af3163ab4ccd8ded970843899 |
| c2/render3/proposals/light/e22-s1-cleanup.png | c62f46c63a3bbd9f922818a92cb42aad21152ef6d528d66dbf9f09705850a9f7 |
| c2/render3/proposals/light/e22-s1-collision.png | 956c54956abe2ec10760e10cf010938120e49b9795b0b69c9336122fc9e700db |
| c2/render3/proposals/light/e22-s1-complete.png | 9af605acac328605b6c394d9036d725eff16778b990898013bc645ac6947a61a |
| c2/render3/proposals/light/e22-s1-decrypt.png | eddba1f114ab186201207e3393bbb9d5f3c6b4bcce6057ee7ebd12f3e9fb80d2 |
| c2/render3/proposals/light/e22-s1-encrypt.png | 4275ec071abaa5f6ba4f8bf4b5fbd5a73b8c125b549be9906c5aab50e70be30a |
| c2/render3/proposals/light/e22-s1-entry.png | 7e912f4e0fdf67196970e6cd2ffd3bd362ebc7c3ea8d0edf71c23cd40b312cef |
| c2/render3/proposals/light/e22-s1-error.png | 5f8ec9e779555937cd9a56e39096b2b6962ca0169da87e86b967d7707a1173f5 |
| c2/render3/proposals/light/e22-s1-key.png | 7d16fea8e56fbe491e4b5bd27e484222841d0973c24ba70a268abb19d00d241f |
| c2/render3/proposals/light/e22-s1-locked.png | 0687d5d1470c0c2f167f0e7cbdfabfd93d255469f3b3096ffd4d252281cd02c9 |
| c2/render3/proposals/light/e22-s1-manual.png | 647c683173b1cfef4ee858adb20b5dfdc2293e2e1b13245f6ac4b158d254b983 |
| c2/render3/proposals/light/e22-s1-progress.png | fe53fcbbfe82a6d0b6de563f2e4a7322b8185d3791961bf7b3a87849d3837218 |
| c2/render3/proposals/light/e22-s1-recipients-mixed.png | 637e028566967646746e8a9ba71cbd8077c56a63f054a85494ec296644c94c55 |
| c2/render3/proposals/light/e22-s1-recipients-quantum.png | cc6d52a3405b3062c15b9d70d820aa68192d935f13e7ff1222c37dd2800eb4ad |
| c2/render3/proposals/light/e22-s1-recipients.png | b748087b6bcbdd50adc7c8d9a078a68b5bc825399c18c6cd57e2857b934178c3 |
| c2/render3/proposals/light/e22-s1-unprotected.png | dfe68d2f598ddb08dc024a7f47eb44c25ee433bb2ed64548c38474617cb4fa40 |
| c2/render3/proposals/light/e22-s1-weak.png | 9a3db300be24d6c2d5afc878295136dbe548cf657c226c2999cee4dce5bcd6fd |
| c2/render3/proposals/light/e23-s1-add.png | 4bb8dbf88e02b521d0a633414936ed53d175d85eef02500e2759ef5079001cec |
| c2/render3/proposals/light/e23-s1-binary.png | 7df6a724b8acb8f1f50948204285baafe92c52d0e24c31eaa83f2e62f1aaf817 |
| c2/render3/proposals/light/e23-s1-complete.png | 153a584170cc25c516fdca613611a429cca909cea206f6dae4260912ad13212e |
| c2/render3/proposals/light/e23-s1-delete.png | 9e047c83f0442f539ed88ec62e41096c26c7110daf844ec538e2e8383ec6e8b7 |
| c2/render3/proposals/light/e23-s1-details.png | 9e87d6e757db9995ee6ac4c35bc9b2a5077c8ce5101dd8654a8505ada75acf32 |
| c2/render3/proposals/light/e23-s1-empty.png | bcdbbc1eb9e80b846ea69c747701bca333058b5bb60ee767044a66d46d679545 |
| c2/render3/proposals/light/e23-s1-error.png | fe7ce055e0edb425eb524057d7b8bdd8d69db9fc971ed307e1cb7befe484c918 |
| c2/render3/proposals/light/e23-s1-image.png | cd8628500e9441c0158f9664f02785676a19e438801401a2a27528a28325c1bf |
| c2/render3/proposals/light/e23-s1-list.png | 7a22b802fe69df043957201942ce2a218a32e0c2df5b355a15a4fedb89379b09 |
| c2/render3/proposals/light/e23-s1-locked.png | ccd35c2329c0b3fcc6cd54a9debf6a43840e5266a71f9e0dae3a1b96e8f8dcbf |
| c2/render3/proposals/light/e23-s1-newfolder.png | c7b932b6390cedfa59f236885acaeb23e39f1a4d551244f713b092626f3c122e |
| c2/render3/proposals/light/e23-s1-open.png | 320f5fdb3d38754e599659f52acb8dff71ae91ea4776598fd20e8a5a719018a8 |
| c2/render3/proposals/light/e23-s1-opened.png | c9aee2432ebefbd264b1a080f353173aa450b3c89a5aaea92f3e3887cfcf01b4 |
| c2/render3/proposals/light/e23-s1-own.png | 2399a1bac343d282f553fb2f8e6024077913802be918c821987789710d41f039 |
| c2/render3/proposals/light/e23-s1-partialadd.png | f8364ea5742a746e59e52efa55c46e9d5b41f7461f849be7ad1a9277f61eccb4 |
| c2/render3/proposals/light/e23-s1-pdf.png | 707eceb76fbd77977bdea8ca44d40e98f83fdcbb67d75e5f69ef3bab06210423 |
| c2/render3/proposals/light/e23-s1-progress.png | 3b53a3356c7d68d76015904877bbb50e85868282074cc496415a438af28a45a3 |
| c2/render3/proposals/light/e23-s1-rename.png | e167303eb0c53d3801b2cb9c6879c23a9b13aa7d91e28d92b6b35e0505900d26 |
| c2/render3/proposals/light/e23-s1-saveout.png | bed1e79bb630202fd2ff8842f0ae89b267144825237da5a4703003f0d9ffb665 |
| c2/render3/proposals/light/e23-s1-unlock.png | f10ac521ebcf04be92b82b655af9210178c89064b8ea57b363a396dbc55472ce |
| c2/render3/proposals/light/e23-s1-vault.png | 197d717f2f9e06bf039b52a95cd4f5986681dab34abcb030058133e4cb38fc88 |
| c2/render3/proposals/light/e23-s1-weak.png | 0cd1d6b7dbe711f1787d3517ab3f2595d94700d7c2a9eb02c28c25d3155df617 |
| c2/render3/proposals/light/e24-s1-git-approval.png | fcaa7f7eb6cbaef23770bfd8593bc89168d671d4c1f6dd27ef39b0605b160dc6 |
| c2/render3/proposals/light/e24-s1-git-error.png | ad29714d6b608582881928ae98df8ddfa9f63dd3c257fd7aec46a510306e3bb2 |
| c2/render3/proposals/light/e24-s1-git-setup.png | ceb4821d910dabca9b64229794438de752b2f2cfe9d64b381475f882904c169f |
| c2/render3/proposals/light/e24-s1-new-ssh-ecdsa.png | 8f64ffd93e747d3f4bf8a20ea9af56a32e5a152c636e644349d863ec7d7fc14a |
| c2/render3/proposals/light/e24-s1-new-ssh-rsa.png | 49226b796f95d4ca558413c5c42b3896f37b7a2d8619dd0923aab6436d94327f |
| c2/render3/proposals/light/e24-s1-new-ssh.png | 4bf100432ae35d87495f5ec415cd865f71ae50ee796b60e1c63e2088d55a9edf |
| c2/render3/proposals/light/e24-s1-ssh-approval.png | b92f0ae4c0c80100f08474c00dc7d996c40c9e28a2e4ab4b3fa5b3aa92549654 |
| c2/render3/proposals/light/e24-s1-ssh-created.png | 4b625d013e4f105d1623a9eda05a534922bc1531d8b8292763b96c6c02871d68 |
| c2/render3/proposals/light/e24-s1-ssh-forwarded.png | 29355e27eebe8083f0788037133c0af27298f0fc834bf3d05cefdf2997d2182f |
| c2/render3/proposals/light/e24-s1-ssh-generating.png | 74d75ce70d9be5b5b8d58a25056f5ced3beb23f430fa3c3cc977cb06339d1207 |
| c2/render3/proposals/light/e24-s1-ssh-once.png | b6a3dceeafbb2ce3909d7e06e29bbc173478ccd96865b4b3d6f2f97cbab83194 |
| c2/render3/proposals/light/e24-s1-ssh-revocation.png | e203afd7d9f9a501a041688af46ea730797685198e02e23f895a194f50f99b75 |
| c2/render3/proposals/light/e24-s1-ssh-save-error.png | bbcc8d24eb456526b67241fd36cc51ee97b4d98d285412c0a70b99ca706691b1 |
| c2/render3/proposals/light/e24-s1-ssh-unknown.png | f4d7284e5df6b29f3eba68de10ae410bf805fcf2c38aaaa7e2aae110b0e7e3ef |
| c2/render3/proposals/light/e7-s4-group-question.png | 256b742216768db855fdc14eeb99c114aa7b1be770e6f50089a10201efd0edb5 |
| c2/render3/proposals/light/e7-s4-unlock-panel.png | a99f9876151ee3d2c242b229a5ade5c8972a9a51aca4f1b68691ed6e6db0de42 |
| c2/render3/proposals/light/e7-s4-update-question.png | 4b73b33aac3fc519efeda9f166feaca8be962bbe271cea572ab5af31711701e4 |
| c2/render3/proposals/light/e7-s4-vault-picker.png | 229c5cb6a34a792eb1e1796f6196a1529a19a8f2efce254c705d70773e9f56a7 |
| c2/render3/proposals/light/e7-s5-exclude-notice.png | d3fe3a253e78e15ce824ff52bd2b92058d5d2d9e3201576b193c15d22b506eef |
| c2/render3/proposals/light/e7-s5-overwrite-question.png | caa61bc53d2f24168b40b7aab87e11e8723b318c746bd114c4295fc0c7c81d5f |
| c2/render3/proposals/light/e7-s5-placement-entry.png | f325911cf990b93a2cdd22a8b18d9763c52b86442924e7cde480491aaab9fd57 |
| c2/render3/proposals/light/e7-s5-placement-vault.png | da2060fcfc70053eb804f867670b8fe620e52542440e2bc8426b911b254fe12e |
| c2/render3/proposals/light/e7-s5-verify-panel-busy.png | 5974799a281befe485cfef26be20acd805acdf54e7ea474c77d44f8cf1bb4c2d |
| c2/render3/proposals/light/e7-s5-verify-panel-touch.png | b1f76111d7520845e0890848c704d348a0dca3f9a70c84e6c0c9690108769f08 |
| c2/render3/proposals/light/e7-s5-verify-panel-wrong.png | 2ee685725cc7fa37d5e1b3d948207c093e9e08616b72bffd9c9d0a4fdf4fc828 |
| c2/render3/proposals/light/e7-s5-verify-panel.png | d4596c0ea2c501b9e787cd9cd744aed9ddbc28a2ff11dec76c5e94f7ff905cfe |
| c2/render3/proposals/light/w-15-banner-kinds.png | a14c085272aa349e07bd9b47d705c56e0ab6794a4c31c4797d591478a99542e5 |
| c2/render3/proposals/light/w-15-larsal-settings.png | dc88af7f17870449b178d48bc9391b5015b8b4553db663066c700bccdb5d423f |
| c2/render3/proposals/light/w-15-list-approval.png | a502a7d92b9e2198c319c05c4190697e8fbe1b0cd13eed57044880edab866077 |
| c2/render3/proposals/light/w-15-list-banner.png | ed64e338395e1fb3ea7645e46b970c3147f64622c910a120624ccf5d45e21e36 |
| c2/render3/proposals/light/w-15-list-inside-share.png | 740718f84eb10a3563f6895561702e0808b7ba4a128a2c606dbc8908f00c904c |
| c2/render3/proposals/light/w-15-messages-labels.png | 978199e3d8e91efb5570a7e133176916a590d40337d96730d92c849b9c39cba9 |
| c2/render3/proposals/light/w-15-sharing-inactive.png | 8854a72441c484feae4158a770a265ef6ef19c6b14c9f872e4e93d2aee2f0c49 |
| c2/render3/proposals/light/w-15-sharing-sync.png | 6d08d4f028450407d770a0e2d9be218eb891ccf32aa326f1109b56f04db7bc6b |
| c2/render3/proposals/light/w-15-vault-settings.png | ab3f8e1a374b7b5f64818e9844a193fbe0dd104f2c276b12a06b00983fc57ebc |
| run63/shots/dark/dialogs-add-one-time-code.png | fc184a797848c372e737acf880cf1e80a678516925887e10bc507b3177b76e5c |
| run63/shots/dark/dialogs-browser-asks-for-an-entry.png | a82c9d98c95942fadaf8fc2d4cb92c5d66ceb46a06c0f4e9dd828a68e2a4433f |
| run63/shots/dark/dialogs-changed-on-disk.png | c91c86a5c64b8a6a5ff3b37bb7ddae88c3694367f07661dc569104e360094105 |
| run63/shots/dark/dialogs-clone-entry.png | 363beeb47d596ca85c4fa2598e2a26b9b0e74f623c4adb3514111e805be504c2 |
| run63/shots/dark/dialogs-close-with-unsaved-changes.png | 87f0f517375db3c893008e34b30466b84292db918ed5e41d4e7d557d4973ff5c |
| run63/shots/dark/dialogs-connect-a-browser.png | db11eb951f777dc08eb0d3fd378396d1affc189a25404ecac5acc6cde863a4f1 |
| run63/shots/dark/dialogs-create-key-file.png | 8b71f1eb13c5bfd04c3a58cabf41ac804b27ed2207b5333c53b5f35dff5672b8 |
| run63/shots/dark/dialogs-delete-forever.png | ffaec958410febdf2b804cf0a0caad9af641b961c2b75bfc4d2414caeb51d0f2 |
| run63/shots/dark/dialogs-discard-changes.png | 48e1dbf08716041b3e050927bd05834208464f87874f2d5d82107990c6484de8 |
| run63/shots/dark/dialogs-earlier-version.png | b3fca8355859a9077a60077ba6a72ad28295a637f1ffa74c7499ad67d393f4c3 |
| run63/shots/dark/dialogs-empty-recycle-bin.png | ae0fd824bf31926bd0e4a1afc6ea2655e62a99da56274909085165f3a11a2fe8 |
| run63/shots/dark/dialogs-move-to-recycle-bin.png | 0d991d8165dc2463bf3b3ac22c108432c970d528867c0c86764385888cad9536 |
| run63/shots/dark/dialogs-new-group.png | acf4b14cfbabedfc8bac68b9f000897ab91467d73b4005af97cf466c6425d5cb |
| run63/shots/dark/dialogs-one-time-code-as-qr.png | c2fe1556b5e85bc436d54fc343c59f768d1097bdc1858739f460a66a99d55757 |
| run63/shots/dark/dialogs-remove-passkey.png | ea1ce7584749a7ebef12d1a85fd0e7481c28748258d0b88cc7ac75f15850d7f0 |
| run63/shots/dark/dialogs-save-failed.png | 82f2da11eccae9e7ef22c61ffd46d02cc68f71d1bbf1496ccf158da966406abc |
| run63/shots/dark/dialogs-weak-vault-password.png | 164b2259015069d0208736878afc138bab40c8ff46ccc83a7d55b3da42bd335c |
| run63/shots/dark/dialogs-wi-fi-as-qr.png | 4efba9d559c2ae61ca6f9ce5ef2088cc794c5141d1d6e8d7eea03e855cfe5281 |
| run63/shots/dark/e16-s8-add-server.png | 256e4b850732fc2dd96b671a4beac277bc221e49eb1f4e5d2c5fb25947f09f29 |
| run63/shots/dark/e16-s8-kept-for-sync.png | d76898bce9897699b847044e8aeca11d0606b514e156d3f6875895b2f281843e |
| run63/shots/dark/e16-s8-linked-unlock.png | 23b0658bb3199d7c3e6c438dc2cc6a9784f8523ee841fb11f72ef6c5b37aa2dc |
| run63/shots/dark/e16-s8-main-status.png | 556dc2ae3c74abafe4c003fa27415207af6a69e8bf18e6b5d4d6c53528413c14 |
| run63/shots/dark/e16-s8-messages-sync.png | 5dfa631d3b28aefe606016afd11656cf2aaba35a7e759f7993bd4bd828ad8375 |
| run63/shots/dark/e16-s8-status-states.png | f6a50e78130d65b9e878375ff728dbfc5019bcd2f23748faf0d248e6cf7089ec |
| run63/shots/dark/e16-s8-vault-sync.png | 252508292e39904ab5efc3fef0044048f51fac6a8f05c35bbe19cefedde86740 |
| run63/shots/dark/e16-s9-other-key-sheet.png | 7ffdcacd4fcdcd7415373008b07cce68e05b5702b5c7d13f02f23b570212dc39 |
| run63/shots/dark/e21-s1-qr-dense-1x.png | 4a0b297ac34221cdb5e47e7479d4472a82eb76bbb4f2201bf0313529abc25583 |
| run63/shots/dark/e21-s1-qr-dense-2x.png | 892fa358d8a8f778e0f9a5ed0f26d1f43546e2fcc562b36f99809ac41bd3319e |
| run63/shots/dark/e21-s1-qr-entry.png | 086617db1d9b8edbd5156d7e5185f605290578c06f5835056300719acabf73f4 |
| run63/shots/dark/e21-s1-qr-popup.png | 8eb859e239234072c3f7c37ec314ec7881b66688e51d11aa93703f4ac95c0cb9 |
| run63/shots/dark/e21-s1-qr-save-warning.png | e8454d5321a761f9df9e7a7e71a411c3d9f1c8123e2b4cf050510bd1bbd5e054 |
| run63/shots/dark/e21-s1-qr-share-warning.png | 46204481e1b9c294c5375076a798992340810a9a37b3a3139509190f53665253 |
| run63/shots/dark/e21-s1-qr-size.png | 28e9e0c91b9c114237817de418adf0aee202bac7701ffbd5bf3eb66da517fbd6 |
| run63/shots/dark/e21-s1-qr-wifi.png | d5b34b610fa1a52e511a1a5d62c8a712e87df88c17892395e0feccdc2dca3fc2 |
| run63/shots/dark/e22-s1-cleanup.png | db410820768df561508355fecf6ec2ceb45257509d2fcec5f44507b6ab71fdab |
| run63/shots/dark/e22-s1-collision.png | e3c65820d7cc862b4b3cc74c1b0997a37bb1f84d5f237ec321dcc424fbf9b80a |
| run63/shots/dark/e22-s1-complete.png | bbea67304c4b2dc13a584161954c3528d911a899e55b76e0e91094fd3a24e920 |
| run63/shots/dark/e22-s1-decrypt.png | b3347502fd9f3eae137840d33c59e195678fe2430feb9bf6cd6f9154301f9996 |
| run63/shots/dark/e22-s1-encrypt.png | 1beb05514815fe6e203588483d8da09f58f18b066f348d503cef91165c7db2a8 |
| run63/shots/dark/e22-s1-entry.png | de67a7916d78ecb6cdd4860db4880e89df975f81b148ca089f848f97b7a08e02 |
| run63/shots/dark/e22-s1-error.png | 11b6a2f3aeb15e07f1d479b5fe45ffc3fc9707cc44af0ba82f1fdb5affa2d8c8 |
| run63/shots/dark/e22-s1-key.png | 2d075e21fb4854d57cf696655d4347063cf067d6faefd33d09d0a4eacdf57a50 |
| run63/shots/dark/e22-s1-locked.png | ada6a4924e72809b5ffad632a0e6e0989cb03f10cf47d74085f259ee27b77572 |
| run63/shots/dark/e22-s1-manual.png | 8cd9b80e71a31c4f5c40c12746f348a60282d53f8341810fc0b788056b84ede2 |
| run63/shots/dark/e22-s1-progress.png | b8ee550458c01aa8bdab53e65051708d1d09508011af96ce0075bb2752a44e0c |
| run63/shots/dark/e22-s1-recipients-mixed.png | 5acc4e64fda4ccfab7a7dc51aef316e1e830897686894a14954597ab4a34dad1 |
| run63/shots/dark/e22-s1-recipients-quantum.png | 2b678c596f46813be919ae0b8797c1323f46e029a5d19a1cf18749a035e9157d |
| run63/shots/dark/e22-s1-recipients.png | 9632c2d82669741a03521fd45dd546e679552786d2b27563a2e484e7933f28fe |
| run63/shots/dark/e22-s1-unprotected.png | 949cd3b6e15d905b001f711e995df3e8f6f2822716b3f6e3d2ac0a697c4e4494 |
| run63/shots/dark/e22-s1-weak.png | 789d1358c6347da240ce892750c62e958d693b8250c9447e9a3a6e1d558cceb5 |
| run63/shots/dark/e23-s1-add-checking.png | 71e6e37fb066f1a47597930d38aa5d7773c07c879f144ae0f1f0508466b66daf |
| run63/shots/dark/e23-s1-add-input.png | eab7b139c615d847788881c951b6ab25142faef45992dcb7abb0d5e7662fcff0 |
| run63/shots/dark/e23-s1-add.png | b840888ef8bb0b82cb7eab45996249c72fb1c965ba7e5bb70decb332a0ec8391 |
| run63/shots/dark/e23-s1-binary.png | 0dbe17bd308aa89091c6cd1c9c32016aaeb8ac037c3c610418f20a7c8f6d708d |
| run63/shots/dark/e23-s1-complete.png | d461cb179c5f844740122b8d8927ca6518a7a61e17defcbcf75ff10949adef89 |
| run63/shots/dark/e23-s1-delete.png | 6be4044b9a91267341fc7d0d8e7737c9af1dd70e1940eba140c235ecbac99673 |
| run63/shots/dark/e23-s1-details.png | afff58bf4cf3571e95a2f12408b8df4ae157f27d2a338bb1a3f61d6eb4794b6c |
| run63/shots/dark/e23-s1-empty.png | cc51aa484c7ea455d0a528ee60ec1b119b7bc841f4ffc2b5d6d927edc16a0a25 |
| run63/shots/dark/e23-s1-error.png | 98b51ab5a16a086f1400cef7f13ae973ee0bd7ba316ce6c84498e6a0d3d8b940 |
| run63/shots/dark/e23-s1-image.png | c22670b8e8e185e193f7ae625314889257d53b7b6560cc206ed7934c8b861856 |
| run63/shots/dark/e23-s1-list-saveout-uncertain.png | b1be63412dcd30169d22eff350f9542df4ca8869f5e6b971f80eb0a2c0954874 |
| run63/shots/dark/e23-s1-list-stopping.png | c370a0fee192370f29aadbd491ccdd1269c9ee6d8c1facc0cde8f382965b4603 |
| run63/shots/dark/e23-s1-list-uncertain.png | be3b50269f07ff21c2907ade83b37dabd3753589d75e42dbd28d5df688c2460e |
| run63/shots/dark/e23-s1-list.png | 8cc4f34a32ae034f373ba122cdc6df278c74ac3d31dbb785c7aac25a97dd99a9 |
| run63/shots/dark/e23-s1-locked.png | decf586a1085ae397ae5e432affd327c87394940c57137062309cca966caed50 |
| run63/shots/dark/e23-s1-newfolder.png | eb43d1d48f62040ef1033dee68bfdaed1e19483af1f2830793a34f47f98b8be1 |
| run63/shots/dark/e23-s1-open.png | 4b1b51a4738b7a1de456eda986c3289ed27a5113a594cda76960591529b36197 |
| run63/shots/dark/e23-s1-opened.png | 4e3448f6e436863599b45032d2a2b22a9b57ba2d64edb4c647b28391e46a7463 |
| run63/shots/dark/e23-s1-own.png | 800a677dc5f8e441ed6f0f0bf3289eca5eea822a07afbe75c218595cbb26bb67 |
| run63/shots/dark/e23-s1-partialadd-error.png | 2c2da67ed962c5168423595b8e80c138f5618d8a766b3f185c4525342dc89b96 |
| run63/shots/dark/e23-s1-partialadd-uncertain.png | 7cfdd719008616f74a5c8b025c078c15bf85d52a939cbc399544cc65410b5b19 |
| run63/shots/dark/e23-s1-partialadd.png | 6474a313403275ea71195bd467cc8f00c713c67663cbb9d17a63448291ef03e8 |
| run63/shots/dark/e23-s1-pdf.png | d7c66f502c567a0b765cb78bbf1988832e2fd4a35a55fc4cdf94c2f44ab8704f |
| run63/shots/dark/e23-s1-progress-stopping-uncertain.png | c38ed75feb60afd01d204c46418c23c0b5784389d7249ac8b339563fcf405951 |
| run63/shots/dark/e23-s1-progress-stopping.png | 9246529f23697a1dd1bcd571817e0422ddcaed42284c22a2f4648a409f904a50 |
| run63/shots/dark/e23-s1-progress.png | 7540d4332576ab61ea6d0744749d507f572b4dc7fae4cbee0a45a5673c036dcc |
| run63/shots/dark/e23-s1-rename.png | b9983b139984ac58089cb66965e2a47644d95d8d7bb18a88c60cf08f817964eb |
| run63/shots/dark/e23-s1-saveout.png | d5e99b359afda69d2081ffb0709e08afb38fa06c282847cfffa23af5de299c58 |
| run63/shots/dark/e23-s1-unlock.png | 7c4789dbdae17d622953cc0f1f5181dca943ba37412dedcb945a3ab02f755070 |
| run63/shots/dark/e23-s1-vault.png | 05559b11949158f1df919d2591886ae0fe3bbd1ffa488ca61955e1eccaf03a44 |
| run63/shots/dark/e23-s1-weak.png | 0e04d2b64f367cfe0fe482819ff1f5b7401947549039e437c832f2e36d9b95b8 |
| run63/shots/dark/e24-s1-git-approval.png | 3a40146fdc20ec6b4dca63a08900021d01e4158e17c0c7caddbb1c5bce58910d |
| run63/shots/dark/e24-s1-git-error.png | 25e2822a58b4221fffcfa66d857e2047987dbfc041779f38520942cb35dae9f3 |
| run63/shots/dark/e24-s1-git-setup-empty.png | 2b0232e4a4b4567cb94ff073214c1443d9180b5957bbd9a44ecd38201035c10e |
| run63/shots/dark/e24-s1-git-setup.png | 860368f0e3f9d4621c4ac04241700a94e2a8f2a6e3457230ff2efe2bb0755634 |
| run63/shots/dark/e24-s1-new-ssh-ecdsa.png | ac8df22de6c8aced05aba724b4a4bdc62f9078c80e3994eea993029d84162921 |
| run63/shots/dark/e24-s1-new-ssh-rsa.png | 456c524ef616706faa85e3758a1e624be67bce1c11d28e9a7eba07399cb51735 |
| run63/shots/dark/e24-s1-new-ssh.png | a80ee4396d9da095a50508410ce5dd20825a64a1c03c8cb2c026129ff8ec335c |
| run63/shots/dark/e24-s1-ssh-approval.png | b281848e371d7a12b9590e264533ce45bbe79f975e38148c6e154849e3a8e9e7 |
| run63/shots/dark/e24-s1-ssh-created.png | 92239e988ccd7981f3eb0b540e4cf67f6f826be867a7a2d08dabf6275f90263b |
| run63/shots/dark/e24-s1-ssh-forwarded.png | ae25d39b5b6110789cc3d3cc0b57cefed3bc435765928e58bb8fa41f7f10cca2 |
| run63/shots/dark/e24-s1-ssh-generating.png | c2934b654a7bee759b38e9582c0849f8bc88dfdc5839db396df09b22e824cd3e |
| run63/shots/dark/e24-s1-ssh-once.png | e32ef83cccfbd3c38eb08442d10a54eaccc702dc94c34b7915619aca5bfd3378 |
| run63/shots/dark/e24-s1-ssh-revocation.png | e4d3b859b045d406b328fd4f315a757fc46821d34acb4590ca178de3eed6ea7d |
| run63/shots/dark/e24-s1-ssh-save-error.png | aec374e7489e97e792672165a2912a9b0d30205f18ef9f84b1cac87e3b8e0511 |
| run63/shots/dark/e24-s1-ssh-unknown-purpose.png | e895387f5be707d435e4bc8afa4ad9006bd34468559979466c1974e356278f0e |
| run63/shots/dark/e24-s1-ssh-unknown.png | bd5bd7f24fbf89fde301f4c1ddcf831afcb0814765e8531091a9c78af55a4773 |
| run63/shots/dark/e5-s12-detail-long-title.png | 75201a3e5d943721f84a4d569f2b34e2b837abc56b0b7cdca3e40298fe2e3006 |
| run63/shots/dark/e5-s12-dialog-three-lines.png | 1c6ff773bf7f3a8ec1fdf9b1dbe7f051f9ada1b582015d30adcb6c2d24ec2be1 |
| run63/shots/dark/e5-s12-help-three-lines.png | 7717f9445a8544873e1619b679c29f46da994529ade524f883a9726600d0b280 |
| run63/shots/dark/e5-s12-organize-expires-off.png | bc62ede319b205ee46a3a17c0a21457fc2728110a1b6d5438fac0c0ad3bebb0d |
| run63/shots/dark/e5-s12-organize-expires-on.png | c9f92c2df5f53ccf106ceb484e09fe38641011449c00236cf07a19539af51ffd |
| run63/shots/dark/e5-s12-sharing-two-line-path.png | d8be193b0bc02b95a88e8d3ebc3cbd7a5082adbc1d2812b86c076b1037725e35 |
| run63/shots/dark/e7-s4-group-question.png | 7b043a099ab5b9a700378180aa93da3d7cad0bb38542f47d39c6c9d63b33656e |
| run63/shots/dark/e7-s4-unlock-panel.png | ef139e01908f4f99a6b65cc949614485e83a498d4923824719340939d8656ef8 |
| run63/shots/dark/e7-s4-update-question.png | 21256717984fc4267aa53f93265ad0ff800e8bf958c6651ca7c8e74a78021798 |
| run63/shots/dark/e7-s4-vault-picker.png | 651c5cf57ec04d0e6ef6aec13b37510b2c12b5320f7493ff99a75a20fbdd85b7 |
| run63/shots/dark/e7-s5-exclude-notice.png | 34f722b76ff3d7fb0d4c8b1dc1a3480a287b85241b5e6913493ad4459f4273a0 |
| run63/shots/dark/e7-s5-overwrite-question.png | b8888fd5c7ddd94ab5167f929e3bec1d5d71477e1c373420fdb99fb977ccce15 |
| run63/shots/dark/e7-s5-panel-group-question.png | 7d2bca0bf3c4befaabd976aa677647a0289495126e3de8ef870dac4487d322c7 |
| run63/shots/dark/e7-s5-panel-vault-picker.png | a231f981c51922ea355d76901ac473ba0c58923ab48f206352f19b45b790950b |
| run63/shots/dark/e7-s5-placement-entry.png | 602df7081b5203e825916c8f7711060c3b303f07983fc5f96e3d1ec0aac38652 |
| run63/shots/dark/e7-s5-placement-vault.png | e24c40ef5151fd8271ae3c4670685deb2a399ff62e1fca5237871deead6f0a89 |
| run63/shots/dark/e7-s5-verify-panel-busy.png | 0e49ebc65cf5d45a05d0cdc14872c587f22ff44c048f60545704ca375bc2eed7 |
| run63/shots/dark/e7-s5-verify-panel-touch.png | fd1b956c8041bbec9372537425d247c0026750b23151bf8f2940345a96a2d8ef |
| run63/shots/dark/e7-s5-verify-panel-wrong.png | 5f1ff9b376436b4de7642ce468e7d42c0ff5bfc98c875966e3a2f0548d9e121f |
| run63/shots/dark/e7-s5-verify-panel.png | 70521b653c2d79f064df4b15c7d484ed4a2a543009307924d618a2fabf521776 |
| run63/shots/dark/editor-editor-advanced.png | 3242aae84624c79e68665638db1d495a51960876fbba213e66a6dba8159acea2 |
| run63/shots/dark/editor-editor-auto-type.png | 657b39840382c6798238c7e80e387059db6ae5213d56a3ae8282dc3af7ab2191 |
| run63/shots/dark/editor-editor-browser.png | e495a42f9f0ecc83212947b5285f720eb05749c2a74065ba94787e95165cd840 |
| run63/shots/dark/editor-editor-entry.png | 4f1e677962234dce4ae6e734b743ea7bcced31332b1fef763580e12deaf44878 |
| run63/shots/dark/editor-editor-history.png | 7a7713a0ca87a8a3f1959ef6b17338859262c5c5631710be6d71673bb9b52292 |
| run63/shots/dark/editor-editor-icon.png | 74695fb3df8448f65a19901833ca669249c419b217176027636f53684968ceeb |
| run63/shots/dark/editor-editor-properties.png | 5dd6cd30729ae102ad2a98ed1f014acb37c33b8b26a905aa05b94cb80fe9b5c1 |
| run63/shots/dark/editor-editor-ssh-agent.png | 3d568cd3229d6e6c013fd36db27969be49d56f7c104dde5f08f7f1a369be670f |
| run63/shots/dark/editor-new-entry.png | 58696b9bce8e0f4544e4cc2ad3776be312a0b9f0dc7bd6176a22350758a72e4d |
| run63/shots/dark/generator-generator-in-the-window.png | e85c20407966bdceb11ef816738b8d2250e76761ba31c3055d8143c72f37a440 |
| run63/shots/dark/generator-passphrase.png | 0a4e73c51c0d9052255a3ff8ed1cebe99750a772cf7ae7e42269bb9d5d53f223 |
| run63/shots/dark/generator-password.png | 2ab65588f5a1c7b17ee006d24603b5c7b11028f3898719468a57f968f94892a6 |
| run63/shots/dark/lock-locked-password-key-file-security-key.png | fd4a032bec3518f06b1131179056151e92ddf60fd14accfc4892dd4f75ca4857 |
| run63/shots/dark/lock-locked-touch-id.png | e206486004864bd8a04d458d91a827a330787d56761f42321346934d05d35096 |
| run63/shots/dark/lock-locked-vault-switcher.png | 04c32090eb4f39c436d85ba98351f57710eb13321bc504661e61c2793aec09a7 |
| run63/shots/dark/lock-still-downloading.png | f7a8a1a5e4d25d61806dff6b81a331a5191a3f950a0a28be61bf7570ac39626b |
| run63/shots/dark/lock-welcome.png | dbe2bb409a569429e7128c9bd8a062ca1f1eb681103ce4d96deb143b7c688d6c |
| run63/shots/dark/main-main-window-dark.png | 077cbbd66b20ff7db8458eec64339bc07f168f910beaa539cdc69f3df6b329f6 |
| run63/shots/dark/main-main-window-light.png | e9091e670642deb4ad6f027ef2739dc8dadb04781e13be38c9a4f204653a935e |
| run63/shots/dark/menubar-auto-type-picker.png | b2c2a8e97f56210ee17ad270615742a3b4215bf35b46fa53cd3f0a2bda73963f |
| run63/shots/dark/menubar-menu-bar-icon.png | 0a7646763fe33017a5ce8c7ab7272c7169e2bfd819cb8701b3ae693bfc719b11 |
| run63/shots/dark/reports-reports-breach-check.png | d74b29c1854bac429be96b490f4c1d322d76a845960827d6814d0d0761d81108 |
| run63/shots/dark/reports-reports-browser.png | 8840f8952ca856c16af8b1565badabd17beb1dfce161361c133340896aef9dff |
| run63/shots/dark/reports-reports-health-check.png | edd213c0f1275f843a67dbd091c8889d48b5f67c5ee829e97875182ebc7b52e7 |
| run63/shots/dark/reports-reports-passkeys.png | a74d70d998fb10ad7fc8e66a4518874b946852179b978fcd3abda2002bf2557e |
| run63/shots/dark/reports-reports-statistics.png | 2097313d4cb3eb03762cea7ba145e66a6fd26f9a819a9a43b9c282cdce02f84e |
| run63/shots/dark/settings-settings-auto-type.png | e0d1baf8ddabf67fe15fd4ff30b79957f5fddd31032ea19e8ae785136dace415 |
| run63/shots/dark/settings-settings-browser-integration.png | dac2a8a7c9f7f1415798227a1c1a76a09c946b49ea9263bbbdc6657c71bd877d |
| run63/shots/dark/settings-settings-general.png | 5c1f1449558b4710ccadcc50ddc7e3531c33c512fef99937bcf50109c97df52c |
| run63/shots/dark/settings-settings-security.png | ffa49a3e3da5de5cf01e8a6e9cd3f0dd8b7cff84e49c290b56e7097ca6f4d840 |
| run63/shots/dark/settings-settings-shortcuts.png | 7353091f5d94d1ebb71916258d1837f562fdcdfc0aafd9957639a7a8668cc069 |
| run63/shots/dark/settings-settings-ssh-agent.png | cd9699d4304ed8ce327c347706142ddf5bb481eb9418500f3361300e0edad3e7 |
| run63/shots/dark/states-card.png | 67b779724bedee64ac240e73355dbf7fb82d07e1b6e5a06a5597b1ce2d36f395 |
| run63/shots/dark/states-copied.png | f8ee784eec8db28a065ee3d00dc6994151effb75f459054d8c7ce95f079dbaeb |
| run63/shots/dark/states-delete-as-a-sheet.png | bd0b5b4fe7f7554f29d7dcc081ff3344acd3a7d2a40c8a4f8e5ba6a54f7f1ee1 |
| run63/shots/dark/states-favorites-tags-open.png | 8d18c840b32815c82f20b3115a9652939dd8241e49556aad32cbeb5c1fda5344 |
| run63/shots/dark/states-more-menu.png | 39e68be40c51edf9f215adfad8bed0d5d3e107cafd3a02f949e843ea581520a9 |
| run63/shots/dark/states-needs-attention.png | c0f2c01eec641e27eace8792565fc62f6d21759a7fda673cfa05efebfdc707f2 |
| run63/shots/dark/states-new-empty-vault.png | 1fbdb8dda9131b3123bdb5e9ea57bf76e15cd16a9a969346aa5c696ba2f51b40 |
| run63/shots/dark/states-recycle-bin.png | 64c8aaed172ac8bc29616742f5b413d8fc6025934f33f974a2960902eeab92b4 |
| run63/shots/dark/states-search-tips.png | 16474c4725bf5848a881ab01f2f3217c091ecdf8b4875392a6a8c470c85c11ce |
| run63/shots/dark/states-search-with-no-result.png | a5a864c8da217f54ef1eee533b9230a239bebc59ef2349b75b912565f2c3f623 |
| run63/shots/dark/states-server-with-ssh-key.png | b585fe9139fee508c7341791cb3200c4dbec19300eb8880ea403cae353b090da |
| run63/shots/dark/states-sort-menu.png | 40b10ebff15e73254f196a9e1932901aab67207e8329ce0ec4f506b9885ebe48 |
| run63/shots/dark/states-still-downloading.png | b497959ba3a27236480131568511ab3a43954000a89d6148bbb478418e648815 |
| run63/shots/dark/states-unsaved-changes.png | d3e23847cb9d4befdc158437c22558084a3e9f6ec73bcbccf929b83711e4e20c |
| run63/shots/dark/states-vault-switcher.png | b20bce08e83e144542ac0f5c898632a7b9ca6caacd1e4f98c6f9c7c29d8d2704 |
| run63/shots/dark/states-wi-fi.png | b3e029f095daefce947f1aa361e169fa160b15f63bf697138a2bf5873f0b0d5a |
| run63/shots/dark/vault-new-vault-step-1.png | fe78df010d308361ad90320affd2f522c0c3a5c870b05652fd4f73dc016da346 |
| run63/shots/dark/vault-new-vault-step-2.png | cd8f55c1f2a5d3e8b2395dcfbedfd85b46a77e031ed90b94bdbb6dd8f47085b8 |
| run63/shots/dark/vault-new-vault-step-3.png | fc1c5dca0846f9d7554763f79d7e2bba61ba0b6b87a47252696340a20a24ad97 |
| run63/shots/dark/vault-vault-settings-browser-keys.png | 273b057eef905c62ce1dcc0c1675b4459beaa83c7c1d609d7002242e7ef5e991 |
| run63/shots/dark/vault-vault-settings-general.png | de650538047d2ae1eef407dd7680cc13bad0577f0af2b797f04bc458afbf1712 |
| run63/shots/dark/vault-vault-settings-history.png | 75ea92a07e95c5f7e1427981bbd5ee3aa00da5679264c227554264715b9fef53 |
| run63/shots/dark/vault-vault-settings-recycle-bin.png | 540e8f0fbd957d9e2c103702d58fad9bf9e7fee9cd1b626d78b90af651b12080 |
| run63/shots/dark/vault-vault-settings-security.png | 7dda4647388ebaf5035dd1a01e0f347b659ee4401595b55b494775db0ea55e1e |
| run63/shots/dark/w-15-banner-kinds.png | fd6878d5f15c34741bfafe5dd375c76f52a4a010e61e7bb3294646d097ec9bea |
| run63/shots/dark/w-15-larsal-settings.png | d29182572f857b5385674202985d139de6bc0f0159a150dd82871dfa5b212715 |
| run63/shots/dark/w-15-list-approval.png | d06648328e04606d7024ad01d1ff0eee3115766d9e68ddacad5bea490899940f |
| run63/shots/dark/w-15-list-banner.png | e14a8e10ea49be858a3311c8780287967a17dd8c953fc3cfea3eb5907cfaa1b2 |
| run63/shots/dark/w-15-list-inside-share.png | 72087fe17ae95fbeafacdfb83320c176f3da97a0748404a4ea5d92edb1932300 |
| run63/shots/dark/w-15-messages-labels.png | ed73ef15d230ecc2b675efc1834ce24c2a3db28bd5e48cfc273df8bc2a49c11f |
| run63/shots/dark/w-15-sharing-inactive.png | bf6eb982fc381586f831d9553b116e142de1a107d3f2651435d608fd62cda086 |
| run63/shots/dark/w-15-sharing-sync.png | a1a9697b554fe583093b82deb545f561fa768beba28a267e58b0dfbc856f5ad1 |
| run63/shots/dark/w-15-vault-settings.png | c2a91b11f357fb3efe5178027a3ad816c2d95ad331e904acb8b7798981129339 |
| run63/shots/dark/w07-dialogs-browser-asks-for-an-entry-form-line.png | 962d55705f9c199159784dc73aad607261800c27018b383d30e8e53ba3578aef |
| run63/shots/dark/w07-dialogs-connect-a-browser-words.png | 792f4565cf0b7aea3ae9db3a246390b774dab6c7e0014874ea5e2198b1779fe6 |
| run63/shots/light/dialogs-add-one-time-code.png | b88e6f04a1bf70cf9fc73e0cb28baf9cfa68df9bd351bcbb4136416db7d601ab |
| run63/shots/light/dialogs-browser-asks-for-an-entry.png | ab49745f9b2110b6ce234c99265a42a9204c889da853ad418894fc3bf74a846a |
| run63/shots/light/dialogs-changed-on-disk.png | 8a53db96a578fc510d76a74346d193a5c858b277b57848a3a9856d738c8959a4 |
| run63/shots/light/dialogs-clone-entry.png | 504fbd861c29745821667b10fe6009fb50bcebacafacc5166ed78d0ba84419bc |
| run63/shots/light/dialogs-close-with-unsaved-changes.png | 342c6fbf8d427681366bc9b52505ce03b5df5aa3f0c5813c1f16b76803369d05 |
| run63/shots/light/dialogs-connect-a-browser.png | d0412d1019767e619b83e549f57830903e4a40c73b5212b4776aa7a9aaf3a30a |
| run63/shots/light/dialogs-create-key-file.png | acf208bcfc117ffe4b378b81a522c1ae571946422524d5de53c27a3b1ce19202 |
| run63/shots/light/dialogs-delete-forever.png | d2553771af107075a96adb9209aeebd5282d53cbdd481af24e075ef8fd092907 |
| run63/shots/light/dialogs-discard-changes.png | aad765f17bc6f32362f048455f328ac99a07f04c9cf40f26a1da3778a42fa4ef |
| run63/shots/light/dialogs-earlier-version.png | 7a1e20c4c87d565d0eec57ac705d657a9d0cb1649233b954e78c4dcbb4af6f08 |
| run63/shots/light/dialogs-empty-recycle-bin.png | 7e089f51792b626fc7a5d87eb86ab026c65d2482abf179fc3733b33e32b51f17 |
| run63/shots/light/dialogs-move-to-recycle-bin.png | b6f39a63c900353b43046d40c1fb49822cf4fb15374a95f597362ffee295691e |
| run63/shots/light/dialogs-new-group.png | de9fa01fb45a5112786edc68fe735c6ce8f5adb6d88eae308fda247081e609f5 |
| run63/shots/light/dialogs-one-time-code-as-qr.png | 82ea5a51467b47a6b7b32a59259d865ecbc778dfc90c46426862a6550053af31 |
| run63/shots/light/dialogs-remove-passkey.png | 8c4ca5d66b3d38b6566ef20bc774f3145096d34195d22eff22d2132eeb7d487b |
| run63/shots/light/dialogs-save-failed.png | cf72399f90bfd0992bc5c78d496c624013b533fe8137f6465c6c0022da66ecfa |
| run63/shots/light/dialogs-weak-vault-password.png | 0dff1fbfa7b53108375044c10b18f7a3d940d5f2f86d9a37882b2e42c28cfbca |
| run63/shots/light/dialogs-wi-fi-as-qr.png | 65d32c3678ab42a5305b40f359ae4e11186c92df91750171790d12231a094fbe |
| run63/shots/light/e16-s8-add-server.png | 83adcf4232e08fad58687ce019c5a686e05976e8b8e26099d146f670c44e75ab |
| run63/shots/light/e16-s8-kept-for-sync.png | a52d3e9c70a597b83c57093370276f6f6c2708bf77d09dd07ba2218ffb68aae8 |
| run63/shots/light/e16-s8-linked-unlock.png | 83485307be073096f075c480ae3044b1bcf7d6b41dce284c71252230aa5337cf |
| run63/shots/light/e16-s8-main-status.png | 392671bef2b7a016bc52d81e5527b9e76434928c5c995e75c181ded9d7d61601 |
| run63/shots/light/e16-s8-messages-sync.png | 641c8e5775de8f04d98ae8d378eebbb06d1238ae88348038fb81aa8894f4fe9f |
| run63/shots/light/e16-s8-status-states.png | 0d7253a2dacc1d5d32565b0de29f587a8fa54353a4e116ec2655dd449da90a72 |
| run63/shots/light/e16-s8-vault-sync.png | d80afc75e8f4dcebbbe7b4848c23c1b4c69d6a6a9f141b9e30d89cf6edcfa7d8 |
| run63/shots/light/e16-s9-other-key-sheet.png | d26670d386ce15ae8cf3d98d1d1efb7d9b2a1799ad7164c4055c97530362776e |
| run63/shots/light/e21-s1-qr-dense-1x.png | 20b6fe94129f54cf16e2f71f2f25bf79f2d5d3aac5d787fe2ff8291ac9343a4a |
| run63/shots/light/e21-s1-qr-dense-2x.png | 507d263330af1209b85ec4a58ad41adb421d3565788e91550f9c2d391b5ec3db |
| run63/shots/light/e21-s1-qr-entry.png | f9e616491a68a5799b04011aee72c5cc237f6af4269914ef699072212bd068d3 |
| run63/shots/light/e21-s1-qr-popup.png | 7af8f78a281e4fb43254252a46dfae32db8b7e7b98eab011dd232186fb168722 |
| run63/shots/light/e21-s1-qr-save-warning.png | b39be323a3d002c916f6cc188eef411d4823edf8c423cdf914677f85a2d963c1 |
| run63/shots/light/e21-s1-qr-share-warning.png | 6eda48be2e08a2346cb7c49a698088330d0a91b4b57edc5111933b33f830fd1a |
| run63/shots/light/e21-s1-qr-size.png | 74e2c19efa98ec2b22a405bcce4a8d98c962645b8b0e8a15601652bc2ce9cf3c |
| run63/shots/light/e21-s1-qr-wifi.png | 53d7f3d48d97a908090900a6d609c2bf44ddb67b1da715ff7d1b38d1fb66ab50 |
| run63/shots/light/e22-s1-cleanup.png | 00177beefac93f634ced3d0a55b218ea4e6cdfe104efcc77287858317f578323 |
| run63/shots/light/e22-s1-collision.png | c0c70501c41bcefaf0ead191499f5413d06d630a919a1a3af8b31ed19e8dbc10 |
| run63/shots/light/e22-s1-complete.png | d950766237aa8ad884209d04ec0c24f7112fc183c581a7c2d57afa6c33c2c180 |
| run63/shots/light/e22-s1-decrypt.png | 14ca851a4cc1be46a9fb09fa6e91bed945a87e9b7e3f95c11483aa66c41c24ae |
| run63/shots/light/e22-s1-encrypt.png | 3178148ee71739d39a277e87efb5482b6176c4678389c79358e2c4065bb94148 |
| run63/shots/light/e22-s1-entry.png | aeca680e2785e6cea9ecfb7acac3314e13b7ed4216bdc8d22e2784bde92fc3d9 |
| run63/shots/light/e22-s1-error.png | 65fba66edd6c76ec4c35f73e134e39fb79582fe2dc406abe8c2aad8ed4396c61 |
| run63/shots/light/e22-s1-key.png | ac0a08ece029337b202263d59d3ae031cb03080274c1c03edf99287ff09b63e3 |
| run63/shots/light/e22-s1-locked.png | ebda5c1dea4444770e8e528b1051de5438f28280395f89256a9f97ccc3499a24 |
| run63/shots/light/e22-s1-manual.png | efd9d2836a922fb92956ff99e54c0791711137eaf01b960b5ffb36c6674c2f35 |
| run63/shots/light/e22-s1-progress.png | d58d3cd1cec437b8180a2049bcb1bb2b3c59178a2dcc4208368f3f14442bfa8f |
| run63/shots/light/e22-s1-recipients-mixed.png | 50dda5ddeae1c69966c54510deb9eea558faafa16713cf383eb2274980a6f52a |
| run63/shots/light/e22-s1-recipients-quantum.png | cc8e44243b8677b8476721b0dd063108a5e0346dbfeaaabf0c511722b6ab43f0 |
| run63/shots/light/e22-s1-recipients.png | 5488d4e6db4a46b6300b7f872cd3eaeff838aa55f7ce88bb2bff0d3b0a392ae2 |
| run63/shots/light/e22-s1-unprotected.png | bdbd56a9b4c9f2e9912b9d20f9d7daa58875a1571498b122626e949709bf0480 |
| run63/shots/light/e22-s1-weak.png | 6add84584feb1547d1dce546686a29985efc4e1ca137f5fce11d5396e4211895 |
| run63/shots/light/e23-s1-add-checking.png | 9180ae5823187c90b9412e0b6671302736a06aad3815ff032002051e4950dfa4 |
| run63/shots/light/e23-s1-add-input.png | 2d4b2a98d567e8ee0f8ae360c844c676bc42a2c04447c80e6f9373359321a353 |
| run63/shots/light/e23-s1-add.png | 9c22366993a791d78335b7b6245dbe544908e788b1945fa865c732ddec5341a3 |
| run63/shots/light/e23-s1-binary.png | a420cefc6fb54454e96cac02c1c64e743bcb263e9e682b3624656c7f9397d8a8 |
| run63/shots/light/e23-s1-complete.png | 3e7d30bda579f3ee7b4a14237dd28807f9c120b94e09b3d0eeac79762ab16b5b |
| run63/shots/light/e23-s1-delete.png | 03c1044eba9fdfe33d745f55633ad9d32242160988dce0a101a52cae777f08e9 |
| run63/shots/light/e23-s1-details.png | 51f6cd412d20e7f5d36191667a70f4998aa255bac9b178adf69a2fd2cec22f83 |
| run63/shots/light/e23-s1-empty.png | 7518fcccdc5445f8bbc6063ada798fa3a66ca31546a2720d080b1dc193a124c0 |
| run63/shots/light/e23-s1-error.png | 90eb205932e5222a28e93bef5b10a900bfbc5927ab533635940e7231d44284a2 |
| run63/shots/light/e23-s1-image.png | 9b513a24c8376d3fe710c5cc3905e40f93a260491df826460d63c6feff593079 |
| run63/shots/light/e23-s1-list-saveout-uncertain.png | 6628a31c261c391685011d963053f7a9246576e4d68398120db254bced043fba |
| run63/shots/light/e23-s1-list-stopping.png | 1d2fd0cfc2d5beeb6c0ce3a99b760b7c9d4b1901f9ec83cc7e34fb789cea986d |
| run63/shots/light/e23-s1-list-uncertain.png | 23b3eeff7a269962b7a28be2b51cbc17c60a75f1ca830dd2aa48fb09c56eb03f |
| run63/shots/light/e23-s1-list.png | 0ef0165a7ac55037dbd98c2e883d437820210660188752c6d5cc8b5875de5573 |
| run63/shots/light/e23-s1-locked.png | c0e3e43bbd896913b217b5554917217c7c01b7140cd920bb920f3457b671309f |
| run63/shots/light/e23-s1-newfolder.png | 10df3b2933b465619857daa121bb40506b280f07dab435be318e74de68cac64e |
| run63/shots/light/e23-s1-open.png | 5215fd804227b032577004188c0aeb6fd6d48df2dad9baa5c0500a4091ae15a6 |
| run63/shots/light/e23-s1-opened.png | 4e478a0a7653107cdea59d96fb3fac63a399b7f70ec961e77ae7446fe06cf3ec |
| run63/shots/light/e23-s1-own.png | 32eb384997ddacdb1c24c90b4e1038edcb2caddbb29f772face50673a00160e4 |
| run63/shots/light/e23-s1-partialadd-error.png | 3bcc4ad5b98af07953ee06aea2d1cc293001fde8767be59915fba21cc694558e |
| run63/shots/light/e23-s1-partialadd-uncertain.png | c3482d14898526443c134780826678c94df632782706adc8f8e057a3d4a7ba21 |
| run63/shots/light/e23-s1-partialadd.png | ac292c0ac593ee43bb259a87d8959498eb8cb230358d7a8f316fc1b266f8c5d5 |
| run63/shots/light/e23-s1-pdf.png | 18975f60ef0a65ad34811afb127df69a82eb771d191d1c3d7c8daf897801e2ee |
| run63/shots/light/e23-s1-progress-stopping-uncertain.png | e6a91c456b9666488c7686978d14a8613a06c75d828de1a29c4877eba4cd9309 |
| run63/shots/light/e23-s1-progress-stopping.png | df1c31fae78847bbd036970b1dbcb70ef5c09e19b27a38b9b0b375475c4870b8 |
| run63/shots/light/e23-s1-progress.png | d5a0695cc4e63301541e379c7be10d4c23d01e05bbe53b78fdc14217d4d5027f |
| run63/shots/light/e23-s1-rename.png | 477123a065e8a6505a7c9f2093455d4ca2a44f67d0169b91d52f83fb026d36eb |
| run63/shots/light/e23-s1-saveout.png | 86c26939c822550292086abcd1fcec1a5e658215dd2b734fc23e62b7fdd6750c |
| run63/shots/light/e23-s1-unlock.png | a6882dd08a60de61a49a81da9efcc011a0630d093559ffb24e5eacac88dac0e1 |
| run63/shots/light/e23-s1-vault.png | cf03e8cf1f8ee48995cc32d385962d0891c02eee7df42791def5ad168591f9c0 |
| run63/shots/light/e23-s1-weak.png | 397e1ddad1dfe844c9d192966967dc59ae08cbe6486d5a42a4bc412cea294d5d |
| run63/shots/light/e24-s1-git-approval.png | dd3ca01958f72bf7f3e6843e593138213eefc4e06dd740553ee098730e38e33f |
| run63/shots/light/e24-s1-git-error.png | 1b107cf7a56c38fbeea7d50cc72ef26ce38dcd59e2653cbf72e0ca735a193351 |
| run63/shots/light/e24-s1-git-setup-empty.png | c6a2f90b9d8ef062006007f448b48c3b14753a8d0304e65a7f66f6221cc5e491 |
| run63/shots/light/e24-s1-git-setup.png | d8b345316dcda7883508fb93c24051efa98958f0c4a76f6e8992b77e78827232 |
| run63/shots/light/e24-s1-new-ssh-ecdsa.png | b579c6764e58393e8bf196b9b52840f4210205c1eee68f375c937b584b8d63aa |
| run63/shots/light/e24-s1-new-ssh-rsa.png | 9eb2672afcd3651a4b12e1248c1a91eecb43f714935d58fb705bb2a1d7c9554c |
| run63/shots/light/e24-s1-new-ssh.png | 72c8cdd43b6bd3dc18561b5c18442c1683061c47b37d228603cc03a912f0e293 |
| run63/shots/light/e24-s1-ssh-approval.png | f4d017bcabccf11cd2314343e1718e78d57ab79831703aafca2171c7ae3fe85b |
| run63/shots/light/e24-s1-ssh-created.png | bd4e163a5c778de1ed3ba009fd588ec86d0173226deba9b29dd2a80734723392 |
| run63/shots/light/e24-s1-ssh-forwarded.png | 95127327666c7073f8f4315106f951491871c5de9e685a5a19b7d1dffb7f3909 |
| run63/shots/light/e24-s1-ssh-generating.png | afa7cb451b46850cdbcb1157a0a9079bf026396966180dd188db66d95199b0d9 |
| run63/shots/light/e24-s1-ssh-once.png | 35277cb98998fa8e2a29690f732f275d38557bbcd3110838bddb12f718848ced |
| run63/shots/light/e24-s1-ssh-revocation.png | ac3e62d776d0fa1b66bb576a2f639f772bca6180006542964ea32e503306c885 |
| run63/shots/light/e24-s1-ssh-save-error.png | bf555364292348cec1790ea5dad5fd0533b2cbdf0b79700cd7f34fd512b4b423 |
| run63/shots/light/e24-s1-ssh-unknown-purpose.png | 4e6bafd78f815f9cb987873d5cc0f2551fa5ba07c174cd62997d64daabf3468b |
| run63/shots/light/e24-s1-ssh-unknown.png | 74e59dbdb4f3527caf6066dac8ef71f447a7256edba3308c40fc24f3d87991a9 |
| run63/shots/light/e5-s12-detail-long-title.png | 9059dda38140a4d75531efe3628e3d04e847e4951151b9a1c9ff04ed54743e66 |
| run63/shots/light/e5-s12-dialog-three-lines.png | 44d6e23567840701307192733e759ee34e7fd0241f0e4cfb30eac0884a4c20f1 |
| run63/shots/light/e5-s12-help-three-lines.png | a0e2e12ca5d57ae79422a38e8fb3fdb71a67713840e852dbd852cc1567d11139 |
| run63/shots/light/e5-s12-organize-expires-off.png | df2f00a060cc4b87992c57c94d2d9e3533d8d30eede3481fa8b53d54261bf5f1 |
| run63/shots/light/e5-s12-organize-expires-on.png | 884686b933ed41e7f8e39ff2f208febe122e22a3568ea7b56accd13aaaa18721 |
| run63/shots/light/e5-s12-sharing-two-line-path.png | d378c531b1ba914019e6e9c9a5cfea2bec3a936212a50860b7fa29a93facc3c9 |
| run63/shots/light/e7-s4-group-question.png | ee53bc1dba193d4f434f3bc809e35f2cfbbdf332d4fbba16722e02e2984b9bfc |
| run63/shots/light/e7-s4-unlock-panel.png | 74f8b559d0c509e76d1d2431c70dccadf8b16517ab04ad5d1840e6ac532c776e |
| run63/shots/light/e7-s4-update-question.png | 9bc3c64a8c38f3b23570e7abcf94e2374b0f039d43cdd883984ce28505ee4d8d |
| run63/shots/light/e7-s4-vault-picker.png | 4edf0d1812a3445517393574df1b2d6e1111b9596e5f73bd3c163c6b293a7e55 |
| run63/shots/light/e7-s5-exclude-notice.png | 7ff32683df70c1ddf83092865a90865c64964c2e33d3d12ac528995f26c050cb |
| run63/shots/light/e7-s5-overwrite-question.png | 7effe19056349b6fc1cd9fbeffb16f8f9351b1f66e0f3919b2f5d2d3591dfb19 |
| run63/shots/light/e7-s5-panel-group-question.png | 1c7503bb5b0c15da60b5462b1405403ec345e5e023035eb3bae1275b27c7798f |
| run63/shots/light/e7-s5-panel-vault-picker.png | 0636aadcb1cba38bd44af399ec056deead761ad6637ebf8ff4bcec2b94c39363 |
| run63/shots/light/e7-s5-placement-entry.png | a7ca0cacb159e790d4e0436ad21f97d302696c74f4760be6d24f826aaad52985 |
| run63/shots/light/e7-s5-placement-vault.png | f23727e3312bf3b35d3b8b7035dbab7f976305216fa2662b136ad0cdae04167a |
| run63/shots/light/e7-s5-verify-panel-busy.png | 0a7f78130e55b779205964fa00f48ff7f06646edba24a43ee3ab97433160e99b |
| run63/shots/light/e7-s5-verify-panel-touch.png | 828e4d07bb49b435a73df2241df81ec6b0a7cecdf3766778545f620badab938e |
| run63/shots/light/e7-s5-verify-panel-wrong.png | 9e5d7c7a3d60bdb3bb1c1178be6d64f8334e071f4dbc10e413189540bb3933cc |
| run63/shots/light/e7-s5-verify-panel.png | e7b96699a056310ea2c771754a75f0060a3cb0f94529b19e78b1a3fa8e12a449 |
| run63/shots/light/editor-editor-advanced.png | cc25a6e764673e238c4147a8d5725637a5bcb3177af81e6c80cd3a203c22ffd6 |
| run63/shots/light/editor-editor-auto-type.png | b5dcaddb122fd19d1c0aaa9722f78d6ce2e8677a2098bd2194d798e30a61466c |
| run63/shots/light/editor-editor-browser.png | 7de3a288206529ad1df58e13dfd2f9303fd47626902805af1dfa8aa67158fe26 |
| run63/shots/light/editor-editor-entry.png | b8b8681a6ee97dc25e3e7d7cecaeca4c8ad518cda1696eb9ab8b4eded0001fd1 |
| run63/shots/light/editor-editor-history.png | a9bbcad8d394371a0ebe1ac1de20c99803f8b02bf0928be16920879843f735c9 |
| run63/shots/light/editor-editor-icon.png | b8c6d7ac65be17c7896ad4c6fe84c9bd964d1b3abb979ebd5e71990adbd5e65e |
| run63/shots/light/editor-editor-properties.png | fa79c7a8f4b449156ece694c39ca7380b993a994b01e99887706661fc653bd7b |
| run63/shots/light/editor-editor-ssh-agent.png | b3d84cf8ad88d5a1a8834acbf8af5644715025abee9bbc5a82574cbc596a12cd |
| run63/shots/light/editor-new-entry.png | e2873e016d4bb06fc65bc5d0a738bd024b6eb5142ddf05ae4ae9b7fc32aed60c |
| run63/shots/light/generator-generator-in-the-window.png | 48a707703144469fc58671aee5ed5779c139210523a12c50c3c5c347ef29836d |
| run63/shots/light/generator-passphrase.png | 608a54d6dbf154636362c840cf38916906bc4c565db090092db9b4454b69bdbf |
| run63/shots/light/generator-password.png | bc3554d0d6c763e396e0557e3d15c4e0bd26c17f007907b6f21a09ae13972b22 |
| run63/shots/light/lock-locked-password-key-file-security-key.png | f0ac1f8a70ee9a243b23641a086bbb7285ade2941020ab596cda96f48767fab1 |
| run63/shots/light/lock-locked-touch-id.png | e7914582088e6e33e165e12d4a0574418dd0dfe48ba73c966a20b321925a9f7d |
| run63/shots/light/lock-locked-vault-switcher.png | 5044955a854a564ff57676dd6a7d2fb2bdcc132d0998a9f2aceaa71183c9a9da |
| run63/shots/light/lock-still-downloading.png | 96814487ce944fa9c600c3f30060a66e83df1dda70fac099e7a536853d52f0c1 |
| run63/shots/light/lock-welcome.png | fcc147e4fc5483e26ed5bc5cbef6dbdbe66e5aa838d68102649117497da95206 |
| run63/shots/light/main-main-window-dark.png | 4e18342a7c6224b0a32b620e03436d2ed40006da2f635d49bf274c7735cfb607 |
| run63/shots/light/main-main-window-light.png | 5a187a5ff31f52ccd05aa17edcc7692c662adc18817f415da813e872f71c42d0 |
| run63/shots/light/menubar-auto-type-picker.png | 4002d9d73a6a60521796b8b77ac1461779fa69b927a85b2c2f6e19456f079dd5 |
| run63/shots/light/menubar-menu-bar-icon.png | 8427bcfa5019737d6c17e05d3c085209085f4fccc6781cbd12dbdc61e281e8cd |
| run63/shots/light/reports-reports-breach-check.png | 164dae6b9adbc8fe93d2b9169990979e2e5b30f8447a5160ffeaac9c0b4e4b48 |
| run63/shots/light/reports-reports-browser.png | 2c7a491424345ec22c1376ade537e0040a6a852a5d8acd439f986af00990eae5 |
| run63/shots/light/reports-reports-health-check.png | fb686f620e8fb6ab7ddb7edca4c60a1ac4a31f3b3f54a84439a6c9b88a495a64 |
| run63/shots/light/reports-reports-passkeys.png | 8c11fe66957cc97cfffe2df7e7f4176dcbf546a105d2ca3b469092f5f9572344 |
| run63/shots/light/reports-reports-statistics.png | ef9cab125e2e3faa526c5256108ef73018b591f85785c6e52db276802447db5d |
| run63/shots/light/settings-settings-auto-type.png | 7609d00c8471d37bbec0a3e597b0aef089be3d2ba43895df15f5299171e5970a |
| run63/shots/light/settings-settings-browser-integration.png | 4076141eb2c78256c2d5d142435ff5b615a304781be4117f6dde3be39c86e2db |
| run63/shots/light/settings-settings-general.png | 116cd2543443b056994bd6364840e10fb39da8572c62bf0c3d0cc617de85ad4f |
| run63/shots/light/settings-settings-security.png | e4af342e53f7617d5489173e529390a81f96799a869da2841eb33bdc8782ec9a |
| run63/shots/light/settings-settings-shortcuts.png | b79dad7565dd2c528c1930930d941c7ccbf6f8594d57464b5080cb14a741e8d5 |
| run63/shots/light/settings-settings-ssh-agent.png | 6c55273dbecfd6530f379a2cef842600b8a30e0bcac9e47d1745331d064aad3d |
| run63/shots/light/states-card.png | 352b6395027f800acc16cd940e231ebdd8c11cfc4b6247ecfc4fb3685360887f |
| run63/shots/light/states-copied.png | 5a12729e71105fd4a26fcc74de64b8ccfc2759b1371ba0b0d78f3a80b949e2c1 |
| run63/shots/light/states-delete-as-a-sheet.png | f6a8fee929939cba0f5ed47759baa32f54381724edfafc71ce2a5eab8cf037d9 |
| run63/shots/light/states-favorites-tags-open.png | c98c1f417f49cbf76161cb8ea2051054b45dc598d615acdccbfd136bced99540 |
| run63/shots/light/states-more-menu.png | babd9d34513370646c5f27bc8301bc1296ce1f54199a09d03e580dd60bf49048 |
| run63/shots/light/states-needs-attention.png | ede423125e283394ffa916aa5c6169057ee4d9af2d7ecbead00e6a8c1adb1ecf |
| run63/shots/light/states-new-empty-vault.png | d10d8a1943953e44c83cf32adb1266c40ab690c6229661dc4853eca6b83ee824 |
| run63/shots/light/states-recycle-bin.png | 1357d3cbf347f9a3857dae3103526064f3ad617bcc10f118871d78effc9e019a |
| run63/shots/light/states-search-tips.png | 20526a062b11b9ea874ac0078e8e4964d7322b346f1456e85c9f6de98e4d8a6a |
| run63/shots/light/states-search-with-no-result.png | 5f67416b1499ded7b3fb42505ef76f2512901a0a1c6895ed4a920fbbfbfcab3a |
| run63/shots/light/states-server-with-ssh-key.png | a7931d7b95aa9e77bc164489430d33bfbca760d907b8280ab4a10c6497d328ff |
| run63/shots/light/states-sort-menu.png | 496f1b5ce4d53275c9ff832a588b3bf9ce12ec333edac00e720aac5950acf065 |
| run63/shots/light/states-still-downloading.png | ae5daa0a3659c32eb0441d4780fc7b11cc174226e0c7c31f8c9273d7cb5f91b6 |
| run63/shots/light/states-unsaved-changes.png | 4252ab4c365e102b67dccd0f836c91a3a6f126e749d7a82b0fbddfab40aac2da |
| run63/shots/light/states-vault-switcher.png | 3075b506adbb98416aa87d19dd98ded21481ebe2f64ea31ddd7f0ac60c4a5213 |
| run63/shots/light/states-wi-fi.png | 50c72d0a1889ea284c5ffaa64c6080c808655488544148ba2ed483449ef0bb6b |
| run63/shots/light/vault-new-vault-step-1.png | 6b8711ea4d37c692d57aab0060d66ec988a0371071e3492176324d1e8ae9282f |
| run63/shots/light/vault-new-vault-step-2.png | e06cee934727fd3f7a41d3f5ab7039984f5e65a5e82c18180ba6a6e002a8e3fb |
| run63/shots/light/vault-new-vault-step-3.png | 0a70bd5771cff5226ecf1e73c403a189d5872716a5972a07a061b5368c2e2b87 |
| run63/shots/light/vault-vault-settings-browser-keys.png | 023f5763c23630679abfda2d6baaa8c243631eea0fe7158635885d1ab10b1c94 |
| run63/shots/light/vault-vault-settings-general.png | 53aaa9a97776cb6f3edd54fb744fcfd0de4d99f88668c34b4b10099d66d5822c |
| run63/shots/light/vault-vault-settings-history.png | 8c8352371630fc9a42f5021037630dda7db604e1783584e00b46a6e1b860f421 |
| run63/shots/light/vault-vault-settings-recycle-bin.png | 783b353c4b509ee8acd75e38941ddf5465d47502aed9002d1044aa3e1e355eb7 |
| run63/shots/light/vault-vault-settings-security.png | 5caa53fd152ac26cbb0874aaa3bfbfa1f1dbb4715ca7a40aa16035557ce19f6d |
| run63/shots/light/w-15-banner-kinds.png | 264800c9c23853f84ed25255a10951dd723c5b881e9914286dd8f77fb497d9bd |
| run63/shots/light/w-15-larsal-settings.png | bf0b91caf37433d7c8401dc4dbe043367fc52990871940584412ab91cd06921e |
| run63/shots/light/w-15-list-approval.png | 68443ce685424084c030dfe19cbb86318e0c7dd8af737f01af8107d25c1d053b |
| run63/shots/light/w-15-list-banner.png | c42d8b5dbe3176c3ae960defc3e50366560b7e9c31543e71facf29a5b64d939d |
| run63/shots/light/w-15-list-inside-share.png | 2c4ec5ca3ed0a9c214dc569e5af6f1691b98eca1cbc677fd62fe784660d81625 |
| run63/shots/light/w-15-messages-labels.png | 2c40150c45694fb673ce1447a2323e610d52e8fe5057bc39099bc5d6fccf3134 |
| run63/shots/light/w-15-sharing-inactive.png | f05803fb07c1e12a6ddc8165392a8089140a4982929b25fd9687472078f947ef |
| run63/shots/light/w-15-sharing-sync.png | 6929597869430dfc79f91136fdca715b60f887a471d6b357a24d93fbaf482ef8 |
| run63/shots/light/w-15-vault-settings.png | fd5318e608f2d2ed966dc01fc629c4b45b46fe40282bd61a224affd92c83062f |
| run63/shots/light/w07-dialogs-browser-asks-for-an-entry-form-line.png | 118c88e0334e61c1df8c0a7e0b947e27895f64b346a6f50fdc6bbe3ec6be17d8 |
| run63/shots/light/w07-dialogs-connect-a-browser-words.png | 8e1b63936fb006eda815a3284ee0ef4e701186331c68fcdbddecb77a83841a38 |
| run64c/shots/dark/dialogs-add-one-time-code.png | 59c8c43646a5eae55b286b390e9de6d687e06cef0bdbe0d3793e7ccd7a77ecef |
| run64c/shots/dark/dialogs-browser-asks-for-an-entry.png | 82f0330ed8b42e2edfe72c853365f4564206305e8abd28463c181fb27756291d |
| run64c/shots/dark/dialogs-changed-on-disk.png | b470b17a026bb1f52a2d222291bf704a77113982bfe447d8b89f3aba9120993b |
| run64c/shots/dark/dialogs-clone-entry.png | 116c4cd572bea92a153b4d5fb03552cd9494b74a39d1d98611f1acf888f3f520 |
| run64c/shots/dark/dialogs-close-with-unsaved-changes.png | 87f0f517375db3c893008e34b30466b84292db918ed5e41d4e7d557d4973ff5c |
| run64c/shots/dark/dialogs-connect-a-browser.png | c2d4f5161d7ecf81316f845de8cfcc163b63e2584634e614dc717a875943335c |
| run64c/shots/dark/dialogs-create-key-file.png | 40337ecc406e4dd21294726a8896ceb8c97e692742d724fd833673b3c12b22fa |
| run64c/shots/dark/dialogs-delete-forever.png | ffaec958410febdf2b804cf0a0caad9af641b961c2b75bfc4d2414caeb51d0f2 |
| run64c/shots/dark/dialogs-discard-changes.png | 48e1dbf08716041b3e050927bd05834208464f87874f2d5d82107990c6484de8 |
| run64c/shots/dark/dialogs-earlier-version.png | b3fca8355859a9077a60077ba6a72ad28295a637f1ffa74c7499ad67d393f4c3 |
| run64c/shots/dark/dialogs-empty-recycle-bin.png | ae0fd824bf31926bd0e4a1afc6ea2655e62a99da56274909085165f3a11a2fe8 |
| run64c/shots/dark/dialogs-move-to-recycle-bin.png | 899bf02b2bb446c2369dbcaa7510b526a6e6d6d2a37510403ba7811982d18cc6 |
| run64c/shots/dark/dialogs-new-group.png | 999837bf2f87b2029ca4c363cf11f5eb50d32f423fb4511596b6ff2a4b5559d4 |
| run64c/shots/dark/dialogs-one-time-code-as-qr.png | c2fe1556b5e85bc436d54fc343c59f768d1097bdc1858739f460a66a99d55757 |
| run64c/shots/dark/dialogs-remove-passkey.png | ea1ce7584749a7ebef12d1a85fd0e7481c28748258d0b88cc7ac75f15850d7f0 |
| run64c/shots/dark/dialogs-save-failed.png | 82f2da11eccae9e7ef22c61ffd46d02cc68f71d1bbf1496ccf158da966406abc |
| run64c/shots/dark/dialogs-weak-vault-password.png | 164b2259015069d0208736878afc138bab40c8ff46ccc83a7d55b3da42bd335c |
| run64c/shots/dark/dialogs-wi-fi-as-qr.png | de9d5d73a0a0d93b31296c3f0401e0ccdf54c6c727b21e7bef961abbdc9e6945 |
| run64c/shots/dark/e16-s8-add-server.png | 21808152b5d7ed23d8554d812ec64254f745bfac6d9af767802d08bb2b39c3db |
| run64c/shots/dark/e16-s8-kept-for-sync.png | 636cdc218e11feb7f33918352f5f6c7780f534fdbfe29b13d90773cc83974648 |
| run64c/shots/dark/e16-s8-linked-unlock.png | 97ac4d62847c541c7d2123de8f0eb1f1f4e2e8582f89570f05b8d16d1b1ddb99 |
| run64c/shots/dark/e16-s8-main-status.png | 1fba89df4db295debb86b1452e061116ac4436ad2f2a1e4ad4bbc8b4663bd562 |
| run64c/shots/dark/e16-s8-messages-sync.png | 5dfa631d3b28aefe606016afd11656cf2aaba35a7e759f7993bd4bd828ad8375 |
| run64c/shots/dark/e16-s8-status-states.png | 34959060385de059c9f2e7fa683538b62204449cad5f5207d7a120ee6fe53ce0 |
| run64c/shots/dark/e16-s8-vault-sync.png | 099d971f9364d5dc8528140d741b232c2d7cf8f5311793566d7cebbbf282d443 |
| run64c/shots/dark/e16-s9-other-key-sheet.png | 9e2eae80c81c041f9703ff2d1694a337b649a661ed41cf4076759cf8b73225b6 |
| run64c/shots/dark/e21-s1-qr-dense-1x.png | 2edac00ee9c47b36e1a6ca1dff6d271122fee42351f77b0ddf8a7588c487ad37 |
| run64c/shots/dark/e21-s1-qr-dense-2x.png | 320f2361d35c8c20acedc051220c1a5963921b949a59fab5a6cb6330dc47949d |
| run64c/shots/dark/e21-s1-qr-entry.png | 6eb99599cbdbcf23dbe5b70d4097504740f7411d91d2fc7e2a76485be4aac19e |
| run64c/shots/dark/e21-s1-qr-popup.png | 981a03f9d8e997b8117a5e6b40b4f8f66200a900481adeb57690689328ffc210 |
| run64c/shots/dark/e21-s1-qr-save-warning.png | e8454d5321a761f9df9e7a7e71a411c3d9f1c8123e2b4cf050510bd1bbd5e054 |
| run64c/shots/dark/e21-s1-qr-share-warning.png | 2ff63a328a4f86bbd633d9613814f5164e7a95d9cb9c54c445ea76ca2f7cbf4e |
| run64c/shots/dark/e21-s1-qr-size.png | 2b5ebd1d9bbdb9c5629bab9a97a0ae1a8815ca85f4552ff1127a721459d6e688 |
| run64c/shots/dark/e21-s1-qr-wifi.png | 2f40e756be8ad93a174d3f89789932b904a1713f3c3c4d11c8b3994dfaa13357 |
| run64c/shots/dark/e22-s1-cleanup.png | 10f96d14faaac10260f572131449744b90f2dead38fb211faad5b190e7b1a0d5 |
| run64c/shots/dark/e22-s1-collision.png | 689e4a7071fd39dc5c431214a54c8f46a426584d64de4568eed5bbbb5ea1a631 |
| run64c/shots/dark/e22-s1-complete.png | af25ad19748defa06d8e6ea96392729ef7a1cc8b4b6e8d7e6aa3a73459dd8007 |
| run64c/shots/dark/e22-s1-decrypt.png | 56d4d770fb126b7a63abc694ed0dcc4e39f1b912b5d5df97893f926f7185fe66 |
| run64c/shots/dark/e22-s1-encrypt.png | 7ede89e43c7c7a543850aa1bce31fc17cd225f63182b46f3e71793614b2dba4f |
| run64c/shots/dark/e22-s1-entry.png | 2931a7f40e0865b1f5c69278629d768d77bf888fc3122513dafe4d7a80854f49 |
| run64c/shots/dark/e22-s1-error.png | 4b098abd626b5b53038f8ee8cbd1877811cbf2ae4c8af0178b89d4a74d80a62f |
| run64c/shots/dark/e22-s1-key.png | aeeb1ee059ecd73ba02c82349dc8a4c469d617278f64628dc133e3f23ff77c80 |
| run64c/shots/dark/e22-s1-locked.png | a8d025a10eeb32bb4bbd17dd801f43e9edd688c7c9b98a5cd5428fd197dec303 |
| run64c/shots/dark/e22-s1-manual.png | b55466aa88140429fb4ff8130edbb58d586911b647d440561e68697d5fef38f2 |
| run64c/shots/dark/e22-s1-progress.png | 1a58d9e1f242fd2f94d80332775c24d7dac836cadb000704f9f6e0f2431d286f |
| run64c/shots/dark/e22-s1-recipients-mixed.png | bab31c56ab13ad8090e3d32eb93d11be3a02fd2b708567fa35ad7b9cb6e81457 |
| run64c/shots/dark/e22-s1-recipients-quantum.png | 53b6f2197adcde22bd57b10025dc07ff23715504584480e78bee059c4491f35e |
| run64c/shots/dark/e22-s1-recipients.png | 736de9af7e31acfa425f64b968651439587fc79acd6e4f4139a01948567e468f |
| run64c/shots/dark/e22-s1-unprotected.png | b2abd9d4c88e0cd7294bc05be2c54eeb17db6703d5f050b567af1a3b5aee1c82 |
| run64c/shots/dark/e22-s1-weak.png | 3e08a2af9f7995358c98fdc0699648a4e1f3af980f856d837e991431739ed3e6 |
| run64c/shots/dark/e23-s1-add-checking.png | 744a69e77d0010e6163044f0ed9d87e4d8e58db83b1cb354491fa381dce0401a |
| run64c/shots/dark/e23-s1-add-input.png | 43e05c22ea651cbf6c1b892858f67636668a6a4b0092f52077e40051b6cb9156 |
| run64c/shots/dark/e23-s1-add.png | c98fa758080c04f93fc353a0572b7435c300f3dbb5f09a035e5a00cdb4af53ce |
| run64c/shots/dark/e23-s1-binary.png | c046ffcaf203fea83274cd5a1b57bc2cd312a61949e9509be3becd4d2d65774e |
| run64c/shots/dark/e23-s1-complete.png | f330bbcd214fa21ad5fb0778a809bcb5f66b28cff3e1ec3853b665a5a215b3c7 |
| run64c/shots/dark/e23-s1-delete.png | 29313b55a006112f36977b7f2f4220ee61a126d77c3cfc69c88d001134c98a64 |
| run64c/shots/dark/e23-s1-details.png | a591fa89d447589d65c65cbbaaa5e03868d993f3233cc95c1ab7017089d4fdd3 |
| run64c/shots/dark/e23-s1-empty.png | ae98d307d6b03c2117dd4d860ddd26d592ba66ab1a426fbd7a0ff4b174acf42b |
| run64c/shots/dark/e23-s1-error.png | c1f337adfaaf4f2d5c5970dd83f90efa3b6b20cf92377aadaecedbcbc8fd8de9 |
| run64c/shots/dark/e23-s1-image.png | a5136d3d0463397d43024dd20d714416c3b9e62f4cd60c7559bff1c9ef534cb5 |
| run64c/shots/dark/e23-s1-list-saveout-uncertain.png | d0d77c472f477a7f8a7a701b15f25a6bd79a905fa2c60fe1d757ad037900e718 |
| run64c/shots/dark/e23-s1-list-stopping.png | 8ac50e7b9c432cb17f231d0a61b739907c225d5edb58ee4fd4fb6196a6600705 |
| run64c/shots/dark/e23-s1-list-uncertain.png | 15f28dbc2cfbdd8f2e6ed11a8a72cec846a0fc64eb2391b19590b363e460914c |
| run64c/shots/dark/e23-s1-list.png | 7840525e8b07f6085fd5c17c1dd5beb0e7c38ffc0dc5eeb224d9cfc16f0a0b32 |
| run64c/shots/dark/e23-s1-locked.png | a026eca0098befa02255351c3f2ece9bf23bfa59179b02310289c113c034404f |
| run64c/shots/dark/e23-s1-newfolder.png | 4e1a12a4cd12e9b9be6563c6d49a8bce871d86acb9f53a3a63a5971682deb3f1 |
| run64c/shots/dark/e23-s1-open.png | 62563547ee56e5a4e1277de3c09ee75a9efd7dc60c13ec24c1977e8be6f7b19a |
| run64c/shots/dark/e23-s1-opened.png | 5058caf495983b0f2ede6a7d9a8e5b6c7a164339f9f8103e864fe2cd29a78f64 |
| run64c/shots/dark/e23-s1-own.png | e72d29113679f229e7111044690533c29d662ba65736e00f4bb7530f9156258a |
| run64c/shots/dark/e23-s1-partialadd-error.png | cc121591f0ab00f8b16ce1030cf0bbf998ac4b3d50a0317171b62c62bf515006 |
| run64c/shots/dark/e23-s1-partialadd-uncertain.png | 2cf2503a7fd5b9a9165bc3edacc8298446f4c93d398477904a3728b24dd4754c |
| run64c/shots/dark/e23-s1-partialadd.png | 6cd6ea198b72073f4a5620bc4477c22da4e4cec5be567585f24da635b566baed |
| run64c/shots/dark/e23-s1-pdf.png | abf55e63603637e2a5ac0028c56b1de6ead6951191b95e5b69bfc840d77a10d0 |
| run64c/shots/dark/e23-s1-progress-stopping-uncertain.png | 2dcb720559f083626e0f20ee739ba985b65db0439b7bbb2caf69b7b1339e9e42 |
| run64c/shots/dark/e23-s1-progress-stopping.png | 0a46c537f385c00048373fdb39d4859ac0951183f1519302b1b7afd994ae3e3f |
| run64c/shots/dark/e23-s1-progress.png | f9d4c42e00345f1727117e060686a422c001525f634bc290e1b67f0a6b86555a |
| run64c/shots/dark/e23-s1-rename.png | 3b444dc047b8b93fbd492a2b767d176037d028b4a2c609f17a7d1ce9cb0400f1 |
| run64c/shots/dark/e23-s1-saveout.png | f6ccb4a87990938e2330c2063115ce8aa833d7ee03250f848af46242c0fd2501 |
| run64c/shots/dark/e23-s1-unlock.png | fc59818559d41058baa202a585a966d3ebb30da3ef4174a59de1e9001885ce7a |
| run64c/shots/dark/e23-s1-vault.png | 2a7bcfce898aba1282de8cd3e538e9cc42aaffbb42ba2037d3ec7e715526a7d7 |
| run64c/shots/dark/e23-s1-weak.png | 7337a7688b242565196dc6c1186c6749bc3090c28b6ef607ce89bfe8bdefbc0e |
| run64c/shots/dark/e24-s1-git-approval.png | 58b8ad6677e70b16ee4455f770292f78ba9cdc528de7f1457d88d08f6c4b7549 |
| run64c/shots/dark/e24-s1-git-error.png | 7fed0a8352cd14216d312e9d74813c3e1ffc37ed1c3c8c113723675761292e0e |
| run64c/shots/dark/e24-s1-git-setup-empty.png | 1bd1eb5d2335cbda729cb3f0b8bcc9c88854195c9663b828bc600509d2f12885 |
| run64c/shots/dark/e24-s1-git-setup.png | 005fa7bfc2276bc594cf415af52ba58f5280e4e898245c18bdf20ee1a7d86fef |
| run64c/shots/dark/e24-s1-new-ssh-ecdsa.png | fcd62e386d69433bb0a5c61dd273c2b613cbbf4209d0ad3357af3c9b74604af8 |
| run64c/shots/dark/e24-s1-new-ssh-rsa.png | efd3f54124d923c4564e1fa7aff3acf2dfe032b44674fdfb85fb501abc06e53b |
| run64c/shots/dark/e24-s1-new-ssh.png | 0348efaba96284ed0f76bf56fc8783e87479a94fe7209f9108b13ef43137a655 |
| run64c/shots/dark/e24-s1-ssh-approval.png | 82178cd28f0da51fe06d41505b8c23637ca0c4fbd8d3252e8829c9739bbc8d64 |
| run64c/shots/dark/e24-s1-ssh-created.png | 92239e988ccd7981f3eb0b540e4cf67f6f826be867a7a2d08dabf6275f90263b |
| run64c/shots/dark/e24-s1-ssh-forwarded.png | 1d859bde9ec74341e3f8b83490c3c0170cf4c29212f8b6596e6c389c595e1c97 |
| run64c/shots/dark/e24-s1-ssh-generating.png | a28fc2ad771c2a0e7d9853c75c4f63c055e9a515df3b9b68e2908f2ecf58112f |
| run64c/shots/dark/e24-s1-ssh-once.png | 2cc8340e90856e6bcd358628bb3d027bbbb447b84e9f46d489f05442899e10f1 |
| run64c/shots/dark/e24-s1-ssh-revocation.png | 8b6ec7964352035cf24014ab5f8bdf16fb38522067b8ef211ea525fd6fc00996 |
| run64c/shots/dark/e24-s1-ssh-save-error.png | 797004df2d37b96165be9e11113f75c16dabeba2e67fbb51a88eff727e1d3d7c |
| run64c/shots/dark/e24-s1-ssh-unknown-purpose.png | d9b7fc6231cda9fe80df5cf0ca75ab1fe64d2e267141000439f70519bd0b74f4 |
| run64c/shots/dark/e24-s1-ssh-unknown.png | 0210692c9b46fe2cf5e1b9469b1a798523ab366058a681cc6b29c311203070a6 |
| run64c/shots/dark/e5-s12-detail-long-title.png | 9166ccd88040424f35b9e0bef8d4b164a17cc29d0e91b3892753167f8b2ca516 |
| run64c/shots/dark/e5-s12-dialog-three-lines.png | 1c6ff773bf7f3a8ec1fdf9b1dbe7f051f9ada1b582015d30adcb6c2d24ec2be1 |
| run64c/shots/dark/e5-s12-help-three-lines.png | a848b5b3c285403e78647086110844aebd25065431ed9d273df074e5371fc516 |
| run64c/shots/dark/e5-s12-organize-expires-off.png | ed6c53fc7a5907f5dafcea483c78e161b0d0daa596515ed02c25f4abfe2a8559 |
| run64c/shots/dark/e5-s12-organize-expires-on.png | 76e361a9d304f9461fdde2e9ad0b6bbac1ac7eb150033507b42428a403e61410 |
| run64c/shots/dark/e5-s12-sharing-two-line-path.png | 1d04bed612c0f1e16f0cde2f1c9799a9e14d47fd7fa39c91bf745e62da126348 |
| run64c/shots/dark/e7-s4-group-question.png | 7b043a099ab5b9a700378180aa93da3d7cad0bb38542f47d39c6c9d63b33656e |
| run64c/shots/dark/e7-s4-unlock-panel.png | 2d9781ec3e8452431e14784c286a9aa6f212ea4ca96c62def8dcd442df397ece |
| run64c/shots/dark/e7-s4-update-question.png | 21256717984fc4267aa53f93265ad0ff800e8bf958c6651ca7c8e74a78021798 |
| run64c/shots/dark/e7-s4-vault-picker.png | 62ef2a8a4516929d6f319d942b10d7fe6fc6289ebd6116e601a289348bf79104 |
| run64c/shots/dark/e7-s5-exclude-notice.png | 34f722b76ff3d7fb0d4c8b1dc1a3480a287b85241b5e6913493ad4459f4273a0 |
| run64c/shots/dark/e7-s5-overwrite-question.png | b8888fd5c7ddd94ab5167f929e3bec1d5d71477e1c373420fdb99fb977ccce15 |
| run64c/shots/dark/e7-s5-panel-group-question.png | 7d2bca0bf3c4befaabd976aa677647a0289495126e3de8ef870dac4487d322c7 |
| run64c/shots/dark/e7-s5-panel-vault-picker.png | 73c7ddd762f755584c85b81893dda14b6d8e92bff2aabfd2d7e8203538b13a65 |
| run64c/shots/dark/e7-s5-placement-entry.png | 602df7081b5203e825916c8f7711060c3b303f07983fc5f96e3d1ec0aac38652 |
| run64c/shots/dark/e7-s5-placement-vault.png | e24c40ef5151fd8271ae3c4670685deb2a399ff62e1fca5237871deead6f0a89 |
| run64c/shots/dark/e7-s5-verify-panel-busy.png | a5dc8e1d8549a46f5c4e59b43441dff2c661836bfee967c19ad8bdb53ddecc76 |
| run64c/shots/dark/e7-s5-verify-panel-touch.png | 1849116abe53b808e5ba67b815bdc55cd13e60a4d1c7917f6e147133e57fc434 |
| run64c/shots/dark/e7-s5-verify-panel-wrong.png | 9186bbccded8e171ed0624602e2fa58df48338dde3edc10db7bef1a81e7329f7 |
| run64c/shots/dark/e7-s5-verify-panel.png | f18ad36a8c69144bf6017b1b75254c20085361b8865153a258227e9c35df389a |
| run64c/shots/dark/editor-editor-advanced.png | aea5a2a7ec72b16879ca705834adb12b884d864e5f9befd72aadc6f898baad3a |
| run64c/shots/dark/editor-editor-auto-type.png | 992cf8d16b1ce7cea8e8e31c4cdf5b15557f3b5137a6afb43405f419195c6cb6 |
| run64c/shots/dark/editor-editor-browser.png | eade4e921f5bf8131e3a8f12c1dd04812197a682f05fe4b8b365a9a05ca8c4b1 |
| run64c/shots/dark/editor-editor-entry.png | 92cad47813486267a9ad72010bb488cdf688c10e2b5acd5fb8be31f6273eaa61 |
| run64c/shots/dark/editor-editor-history.png | d9fdb6e6c6c388e965bb5166365395e42e6bee8126a92f9697308d0c628a7bad |
| run64c/shots/dark/editor-editor-icon.png | 8ee93420d3d201cea1d4d66b96a71102e84579d2996f2877f9c0a72e4a80232f |
| run64c/shots/dark/editor-editor-properties.png | 68506bcc8823696b7d32e8defb9e811ddf64bac7bcf8f6b523eac7b4960c0064 |
| run64c/shots/dark/editor-editor-ssh-agent.png | 6e8556f9e11a37f927c7837dbd78cea6ece1db0cb07a90dee3976e959285ea34 |
| run64c/shots/dark/editor-new-entry.png | b53679188697c1ba232bd5aa56b213fe3a40b3ca255d16f1526a34d65fbc6e96 |
| run64c/shots/dark/generator-generator-in-the-window.png | f3163cf0013f59eb5c85fd9999c0460df5f1c01c03ee35a6e4c75a2f70977636 |
| run64c/shots/dark/generator-passphrase.png | f9cf95b09e7f792bfe0a45efc62d560fa5d14077c707db451664b985044c0f04 |
| run64c/shots/dark/generator-password.png | 0f8a99fe9ef15b61562508a0127eac490240590e90b51eea71beedbdde5ec12c |
| run64c/shots/dark/lock-locked-password-key-file-security-key.png | 17161498b49ec2e5f02c1df18037e824f15ae896b1e99aab628bb2f6063467f0 |
| run64c/shots/dark/lock-locked-touch-id.png | 051bd2d1347f24f175f952ec0499e981d6c63af63d54d839d7de95a159c3ddd3 |
| run64c/shots/dark/lock-locked-vault-switcher.png | c481984b7afeeb22eb755bef2f234eaa1d6c43f1b9d9a95a23609db47ce2afcd |
| run64c/shots/dark/lock-still-downloading.png | 1801378ac3f02bfbd0ef2257d99ecfc655366f3855f3bd37835f10e9d1a6cb23 |
| run64c/shots/dark/lock-welcome.png | 118e4d65cbe05f9d5fbe9ae098d42c1cda9cc7750e8b18658fb4d138ce8b3298 |
| run64c/shots/dark/main-main-window-dark.png | 3ee73dcf1c8a46ca6524918ebd89dd12477411a6052c310cd70ecab69cb999f2 |
| run64c/shots/dark/main-main-window-light.png | 08a8b4264af655522fe8416ecc0ce85dcac0b861a696f95b52092df43e2addbc |
| run64c/shots/dark/menubar-auto-type-picker.png | 8bd424ec12ca58c910c241344757ba202ae52382f3a3b7604f772e55ce7ea483 |
| run64c/shots/dark/menubar-menu-bar-icon.png | 0a7646763fe33017a5ce8c7ab7272c7169e2bfd819cb8701b3ae693bfc719b11 |
| run64c/shots/dark/reports-reports-breach-check.png | d74b29c1854bac429be96b490f4c1d322d76a845960827d6814d0d0761d81108 |
| run64c/shots/dark/reports-reports-browser.png | 8840f8952ca856c16af8b1565badabd17beb1dfce161361c133340896aef9dff |
| run64c/shots/dark/reports-reports-health-check.png | edd213c0f1275f843a67dbd091c8889d48b5f67c5ee829e97875182ebc7b52e7 |
| run64c/shots/dark/reports-reports-passkeys.png | a74d70d998fb10ad7fc8e66a4518874b946852179b978fcd3abda2002bf2557e |
| run64c/shots/dark/reports-reports-statistics.png | 2097313d4cb3eb03762cea7ba145e66a6fd26f9a819a9a43b9c282cdce02f84e |
| run64c/shots/dark/settings-settings-auto-type.png | 610c0fb75547c97116fa4040c608356821ccc0299cf7e129e0e53a8e9e150a07 |
| run64c/shots/dark/settings-settings-browser-integration.png | dac2a8a7c9f7f1415798227a1c1a76a09c946b49ea9263bbbdc6657c71bd877d |
| run64c/shots/dark/settings-settings-general.png | 5c1f1449558b4710ccadcc50ddc7e3531c33c512fef99937bcf50109c97df52c |
| run64c/shots/dark/settings-settings-security.png | ffa49a3e3da5de5cf01e8a6e9cd3f0dd8b7cff84e49c290b56e7097ca6f4d840 |
| run64c/shots/dark/settings-settings-shortcuts.png | 7353091f5d94d1ebb71916258d1837f562fdcdfc0aafd9957639a7a8668cc069 |
| run64c/shots/dark/settings-settings-ssh-agent.png | cd9699d4304ed8ce327c347706142ddf5bb481eb9418500f3361300e0edad3e7 |
| run64c/shots/dark/states-card.png | 2209fe7f5e66e66f595d0363a8ba0b07b4f2c1b40b838ab61150e93d3900ba51 |
| run64c/shots/dark/states-copied.png | 31814cc6621d048dc4e379838c4e538ec9922a7e05fa412a6a058e88f76e522c |
| run64c/shots/dark/states-delete-as-a-sheet.png | f262b7e454669295179e666923813f1f2b4e6948e53dc035bb9e47d2dce31834 |
| run64c/shots/dark/states-favorites-tags-open.png | d2d9ba971d0f0160d1433f821d41706887456fec37cb2b10ec62baae55a41e8e |
| run64c/shots/dark/states-more-menu.png | f7ef6874f74eb1d4c47cbb67316a7c7da740301380bc563f297d1d218c9dbcd2 |
| run64c/shots/dark/states-needs-attention.png | 0d058932300c3bf0ec36edcf2e632270a59a8b000cea989b16b22956b40199ec |
| run64c/shots/dark/states-new-empty-vault.png | 4142e05b282fac84f56f3b86556a245b1d1a70dce3fd1bec93ce65375d5cdf57 |
| run64c/shots/dark/states-recycle-bin.png | 1c205ec31b25467496a36529159771d2c579dddd6c1a1a6a83dc7567af349bc9 |
| run64c/shots/dark/states-search-tips.png | 4b492fa4fc74734766b835e2fd827cc7799390a9045f6ac3934e52ed80ccc41a |
| run64c/shots/dark/states-search-with-no-result.png | 858488110fd7c6705b8221e721e3257a6a4467006a8030a52becb3ada24efa1b |
| run64c/shots/dark/states-server-with-ssh-key.png | 40b5826199daed092dc4afc55d8b91aa0e457d140baf54df905119e5875e1d3e |
| run64c/shots/dark/states-sort-menu.png | ad072cdb147f450be87e4aa667457720cf457c03c1191c7f9c6b37fabd067e2f |
| run64c/shots/dark/states-still-downloading.png | e9dd278fd2a491cc5e9640383bdd62259102ef1634f1e61320ed97483e265cd6 |
| run64c/shots/dark/states-unsaved-changes.png | d55fc29469c4ff7e7716e2f19400a33203fab1313e94a532956855549e7c10b6 |
| run64c/shots/dark/states-vault-switcher.png | 814bf873605696f997f8a8f75fa9f7f3f1db0f57abd9b776d98604dab7686d33 |
| run64c/shots/dark/states-wi-fi.png | 97b7ec9aeae0d718465cc4c733a1d65750c4459ca18624d965c9372ccd99bae7 |
| run64c/shots/dark/vault-new-vault-step-1.png | 21b8ebfb4bc6eda524a797fd0fde871d4414303297d1bc3f10182fb4ea969e2a |
| run64c/shots/dark/vault-new-vault-step-2.png | a924560a3f17ebd45ea6eec64b4f2525fa2c7f7a0d157de233f18a2eee5f673b |
| run64c/shots/dark/vault-new-vault-step-3.png | e17f84e0273e8539bcce5c1c2a0245c7980902af45866d544d39d722c618b693 |
| run64c/shots/dark/vault-vault-settings-browser-keys.png | 273b057eef905c62ce1dcc0c1675b4459beaa83c7c1d609d7002242e7ef5e991 |
| run64c/shots/dark/vault-vault-settings-general.png | cbd694f006ad5e6946bf583669db83278fa45655e532faf98a157037e452936e |
| run64c/shots/dark/vault-vault-settings-history.png | 75ea92a07e95c5f7e1427981bbd5ee3aa00da5679264c227554264715b9fef53 |
| run64c/shots/dark/vault-vault-settings-recycle-bin.png | 540e8f0fbd957d9e2c103702d58fad9bf9e7fee9cd1b626d78b90af651b12080 |
| run64c/shots/dark/vault-vault-settings-security.png | 7dda4647388ebaf5035dd1a01e0f347b659ee4401595b55b494775db0ea55e1e |
| run64c/shots/dark/w-15-banner-kinds.png | 08289b812a982cb9a80b2a8a40b8ffc23974d664a17c3aba95a55d81de796e85 |
| run64c/shots/dark/w-15-larsal-settings.png | 830d3b69d6b6f798fb58a47259559a29991576e39eefe68d0718c0c714e45902 |
| run64c/shots/dark/w-15-list-approval.png | 1e29409c780b2169d9be772896ef92d7e198766e5c343bee7cae383a325c0c02 |
| run64c/shots/dark/w-15-list-banner.png | ea4fc948ed02caa83a0eab0130a4c321bb968bbb16f56c61a99d9bd605efd1ef |
| run64c/shots/dark/w-15-list-inside-share.png | 405adf29d4e85e210322acb2eb199e9b88dac85aee4b11797fc5822c4d073b83 |
| run64c/shots/dark/w-15-messages-labels.png | 9b3331b598579a634314c474d9b6be4c031bfee1c40afdc007d3ffb6b7cd1e92 |
| run64c/shots/dark/w-15-sharing-inactive.png | 2f59f19c328e63af82ac485bdf8e909c8125355a23e3e837d6045b5ec5aedfad |
| run64c/shots/dark/w-15-sharing-sync.png | d161b638b9d62f9eac32438f2554c5bd384ef58fb01cdb43efffd29c3ac4cf47 |
| run64c/shots/dark/w-15-vault-settings.png | 711f0791036bec977b4b91784c650b0acfb0ae68f322a2fc97a412319e829529 |
| run64c/shots/dark/w07-dialogs-browser-asks-for-an-entry-form-line.png | e6c06cb071c736c3f774ae067934a72cbdf8bf89ebfb0acae8d58723b8a6ddce |
| run64c/shots/dark/w07-dialogs-connect-a-browser-words.png | 13d3d4a6e3be3cc4c750eb6df5b9a2b30abf1fc78abe0c7be7cbd29607edff1b |
| run64c/shots/light/dialogs-add-one-time-code.png | aba94142e2b9f6201565c30d8f2acce2a0abe85daf5aa3586b13763bfde21802 |
| run64c/shots/light/dialogs-browser-asks-for-an-entry.png | 6ad9212040c773e3c9cca1f6a409c2c9c454e14c6379d3f6bc47a1f4ff936bb4 |
| run64c/shots/light/dialogs-changed-on-disk.png | b3617f4d70c49bf83df16e7666a7a7ea715b4d4b02d4648f21f4db9b4349c40d |
| run64c/shots/light/dialogs-clone-entry.png | aac35fa050980d2d860fda4540e421dfcc270ab85f9a5bde2f3fe837a7df1652 |
| run64c/shots/light/dialogs-close-with-unsaved-changes.png | 342c6fbf8d427681366bc9b52505ce03b5df5aa3f0c5813c1f16b76803369d05 |
| run64c/shots/light/dialogs-connect-a-browser.png | 60177ff67caf0ec471838417726f7839ef834f4b18966e636447a56cd6d1502c |
| run64c/shots/light/dialogs-create-key-file.png | f661085d21cc3b8b487fb3e18aab315eadf6308563f9a72be8e3847e5e3ab784 |
| run64c/shots/light/dialogs-delete-forever.png | d2553771af107075a96adb9209aeebd5282d53cbdd481af24e075ef8fd092907 |
| run64c/shots/light/dialogs-discard-changes.png | aad765f17bc6f32362f048455f328ac99a07f04c9cf40f26a1da3778a42fa4ef |
| run64c/shots/light/dialogs-earlier-version.png | 7a1e20c4c87d565d0eec57ac705d657a9d0cb1649233b954e78c4dcbb4af6f08 |
| run64c/shots/light/dialogs-empty-recycle-bin.png | 7e089f51792b626fc7a5d87eb86ab026c65d2482abf179fc3733b33e32b51f17 |
| run64c/shots/light/dialogs-move-to-recycle-bin.png | 3849ff91bdff7b5c82acdebf26a9a7dd334ccc1635006b01bcb213766392fd49 |
| run64c/shots/light/dialogs-new-group.png | 23451f52d339acd58878c348e91f78acf80e24927eb25a672214c66e2bd334a9 |
| run64c/shots/light/dialogs-one-time-code-as-qr.png | 82ea5a51467b47a6b7b32a59259d865ecbc778dfc90c46426862a6550053af31 |
| run64c/shots/light/dialogs-remove-passkey.png | 8c4ca5d66b3d38b6566ef20bc774f3145096d34195d22eff22d2132eeb7d487b |
| run64c/shots/light/dialogs-save-failed.png | cf72399f90bfd0992bc5c78d496c624013b533fe8137f6465c6c0022da66ecfa |
| run64c/shots/light/dialogs-weak-vault-password.png | 0dff1fbfa7b53108375044c10b18f7a3d940d5f2f86d9a37882b2e42c28cfbca |
| run64c/shots/light/dialogs-wi-fi-as-qr.png | d615a114743dd8e690a64c105915821b8a97af13af56cd10f5dcd45ca142eae5 |
| run64c/shots/light/e16-s8-add-server.png | 17bb4af0ace930780d63bec034fb7db8c4e9b191e43b31ba8af00dc906e9ac8a |
| run64c/shots/light/e16-s8-kept-for-sync.png | ed7fa7ffc9828706b5316c5b04ae41e544073f9e01409673fc06c04ce69a6e3f |
| run64c/shots/light/e16-s8-linked-unlock.png | c17f5dc86662a5031e04dece29cbbd928f9b5efee3a6a5f7f817d16c4af7e5d2 |
| run64c/shots/light/e16-s8-main-status.png | 8de2b9636aea2c377338a2a4c1e9231cdfe0d0fbc2011afb5e6620161c25aec8 |
| run64c/shots/light/e16-s8-messages-sync.png | 641c8e5775de8f04d98ae8d378eebbb06d1238ae88348038fb81aa8894f4fe9f |
| run64c/shots/light/e16-s8-status-states.png | b87eaab84e156379801582052c404f076ca944d57989f35b5f5a9e646bcab4de |
| run64c/shots/light/e16-s8-vault-sync.png | 7196f7b8b64f67f4531d45df5e327b914b9f7f64c678b8016237d784485474fc |
| run64c/shots/light/e16-s9-other-key-sheet.png | d870b18dd8b4ca0db0cab0f877fb207d995037bef8f61abdf90e1c6e508fee4d |
| run64c/shots/light/e21-s1-qr-dense-1x.png | f028445d8f052fe3232962f86f9b6d07fe0bb45f9594d31ef51c942eff56e9a8 |
| run64c/shots/light/e21-s1-qr-dense-2x.png | ecaebf0acb28a148bf2f045b14a6856a4e7570964c20d611f1653ce2ce6721e5 |
| run64c/shots/light/e21-s1-qr-entry.png | a5c0ef662b30d83ec3ab96f10c2c823d604cba52ea29adcfd9bdd7848b71f85b |
| run64c/shots/light/e21-s1-qr-popup.png | 67f34d961454f0c2d0b5e8ec2a8762a4f05eb55d6f671323109ad4f16dd6fc5d |
| run64c/shots/light/e21-s1-qr-save-warning.png | b39be323a3d002c916f6cc188eef411d4823edf8c423cdf914677f85a2d963c1 |
| run64c/shots/light/e21-s1-qr-share-warning.png | 27f792fa167177b60c959b82c1f71e27445bc876d90d8838735df58e484aa9dd |
| run64c/shots/light/e21-s1-qr-size.png | aa1f77dd2b461dd90c54b3dc5bbf9a811b9be30c7137b263bdb06ba36ba6b67d |
| run64c/shots/light/e21-s1-qr-wifi.png | 01210ae8d5a6972b386ad1739d3038c3082db6d9d219416cb15ea553f2f0aa08 |
| run64c/shots/light/e22-s1-cleanup.png | a8076c6797d29d31a0321e3619e08a8a5e708dad56d3c88441d3358a0c5b5686 |
| run64c/shots/light/e22-s1-collision.png | 9750fe35cd85f0a9c05364691ae627241c2454d26eb01df66b5e34a548eaee51 |
| run64c/shots/light/e22-s1-complete.png | 9fdaa92c5f3dad759d51104f218bc23f33c2b89599dca509bdf0077792480ba7 |
| run64c/shots/light/e22-s1-decrypt.png | 14b95a63bf86755c1167329aa4ccfd9cd584094080dccf7a80f1496e5cd58a8a |
| run64c/shots/light/e22-s1-encrypt.png | 888f6bd0f8ff8d7a1bfa4250fcc1c634674cf9fb39f0639aba569964e2a5cf3b |
| run64c/shots/light/e22-s1-entry.png | 896d898d7f720527ad9b6d8441b03f4ed7da80c25305ea9de42bccfba74afbfa |
| run64c/shots/light/e22-s1-error.png | 234ec4c56af3e93293caf16d3e33694a90a9fbff16db79a0c047f1a75fb2c610 |
| run64c/shots/light/e22-s1-key.png | 9bf50a7b5696dd3b66ce10f6828b7418c5fcf5eab79052e7bac237f903b068f3 |
| run64c/shots/light/e22-s1-locked.png | ffb742bf2834796aff5ae04857fe118266735d292e3a906a52b27ecdcb8995dd |
| run64c/shots/light/e22-s1-manual.png | 41f7c523318b74491f67ebd9dab8ed04aa5a61a84158310a70e4ab2a65d5ec3f |
| run64c/shots/light/e22-s1-progress.png | 2916d2ae7b37eed377201d84288423da22a14d4501de3ed6848516740959a182 |
| run64c/shots/light/e22-s1-recipients-mixed.png | 2def2ba468c9f6af3f3a87b3e6997cb4aee589b2a9b9bdc43bfa5a14b4ad2a72 |
| run64c/shots/light/e22-s1-recipients-quantum.png | 8a10d754783c9b7366e16c7b19a697e56d448daa88538acf68b6d1fa42a6b103 |
| run64c/shots/light/e22-s1-recipients.png | 15cac7f51b8b13854dade69fce56fec37ce24e6f0493f4a564c3750fe48c01d3 |
| run64c/shots/light/e22-s1-unprotected.png | b02b85ff44dfe626da164adf2c56c1c66092515d688d627ace5de650e02ebb5a |
| run64c/shots/light/e22-s1-weak.png | 2b1cc66d82b975f2a4d38e9a32ff83a88992be588ab9e4171b773cefe49e8287 |
| run64c/shots/light/e23-s1-add-checking.png | 3ec6cf6951a5dc2d0eb6f1b2d47a753ac222b49370f671a750fbc014926c151a |
| run64c/shots/light/e23-s1-add-input.png | 24039b70d920f33454a356430babb559d101876de1bf05a6ff3b68bf8619f99e |
| run64c/shots/light/e23-s1-add.png | 5e382fc140298715ecc476ac2de2c76030891dc96986d61c1619fd1bcb1b006b |
| run64c/shots/light/e23-s1-binary.png | 6767b8d477d2707ef13a74bdc9ad8214027680d19f91578331e2a4f979245650 |
| run64c/shots/light/e23-s1-complete.png | d9a710e4156ac9e5957a227861ad8ae0b66003c2c5ca28f17b3e339a1d436005 |
| run64c/shots/light/e23-s1-delete.png | 7eee173f9b5f6497b9085065c7dbcb658f1ef556d02823078bd9d574fc572307 |
| run64c/shots/light/e23-s1-details.png | a9e6e20aa009b37c8644fd7d337f554dc3d80a0db3dc14caba4c667a0593e1a8 |
| run64c/shots/light/e23-s1-empty.png | 5ba119e527f0d05620f93d430752088eabe8f354ecf689970f6bfa83172f5daf |
| run64c/shots/light/e23-s1-error.png | 8cd17e5f8d277f76ae45383621dbedaa2e74ceb81e767cbf6777fe410a2a3fce |
| run64c/shots/light/e23-s1-image.png | 192ff6fa87e281651dc1133833bb8c8c0233e438f2443e2c0cdc05aa29eb1717 |
| run64c/shots/light/e23-s1-list-saveout-uncertain.png | 88e2f224a91fda6e7737614999565b16a2f25a3a650e75d8f8d13cb57e30ee69 |
| run64c/shots/light/e23-s1-list-stopping.png | 9c157c183e73551d2c4286172c3e3dc7cdf634d9db8b6b6d52635388ddad3cd8 |
| run64c/shots/light/e23-s1-list-uncertain.png | 902f66fe80007892aff69a2973368ee473b59cf22688b9da8eb6d27606c88643 |
| run64c/shots/light/e23-s1-list.png | 96ca8e78c033340cf184777aaed0d5fa9e1ed5b06f2a5bddc986e51f2d3695a8 |
| run64c/shots/light/e23-s1-locked.png | f98631c3c359d442190b4c678579cbb603a59699174b64a965acba1aec8efa71 |
| run64c/shots/light/e23-s1-newfolder.png | e2a098774cb62856ede84d7cdfba1f552bb5bb2c671adc31f40a43550de6ada2 |
| run64c/shots/light/e23-s1-open.png | 8e718678d8df49d5bdd0c2645c1eecbf564d22bb4d27c48b09c80766fd1df60c |
| run64c/shots/light/e23-s1-opened.png | 749e785a2b53c5901d46cc962cb349e3fe9addf48d677da3c3820bfd9d434d39 |
| run64c/shots/light/e23-s1-own.png | 967979df60e850899e0df33e5b63bfc62955fc371272d86cbbdfb15b2d284c31 |
| run64c/shots/light/e23-s1-partialadd-error.png | 978e2c2e83ceb8ccaf0a9632d8f3ee0ed3e028fa4b59dfe613936aeea4f0b7a5 |
| run64c/shots/light/e23-s1-partialadd-uncertain.png | 2142226455217b8df3f1c75956f974df5ba9572df890ac91d464656f29c014f8 |
| run64c/shots/light/e23-s1-partialadd.png | 8acad680f7bb34775410c7266bfcfbfa852a3a9e5dba2ac0c0738c6b8a5cc2ba |
| run64c/shots/light/e23-s1-pdf.png | 1ecd6087dbc6f68c15f3e89c73cbca61705ece147d12ab0a1e8fce9ba9764d1b |
| run64c/shots/light/e23-s1-progress-stopping-uncertain.png | 0b389c67d5943f1ad44523c49de6511082018b557be7f865f614593998aa4d71 |
| run64c/shots/light/e23-s1-progress-stopping.png | 2984375143936ce545720e7ebba12535a398a1d5e7b03614a864e3a31bffc917 |
| run64c/shots/light/e23-s1-progress.png | 174c272a8066c702dbca556d59874bacb3392fa5cce259e5aa40e115dca8e2ff |
| run64c/shots/light/e23-s1-rename.png | 4cd989730311ced4f25de9a582342bdd5c8174e31098180090431bb4ef218ee3 |
| run64c/shots/light/e23-s1-saveout.png | 00da516cae068c5dba90970d38751cdcd5f272511362448f78712e5f3b517d64 |
| run64c/shots/light/e23-s1-unlock.png | 1263f947cd7c15ab2d845230d5d85c62d7898a0df4904d96b4a012f4d7be1715 |
| run64c/shots/light/e23-s1-vault.png | bc39456d8a90d286de24ecbb939d02f6360bdb606be2f3a8353efd4a45cff639 |
| run64c/shots/light/e23-s1-weak.png | 9ae617dd8bc22ed512be1d5a6a00ec0dc1a3a22f7e4adbd6fe97f91af21a38be |
| run64c/shots/light/e24-s1-git-approval.png | ab7630e3472817fba7438a61e55d895f11c945b2ce3c744e6764315de0a795b1 |
| run64c/shots/light/e24-s1-git-error.png | e69d1fdc172e91cf81d6b1a43dce119919c6635912d811d7e59322ce4b550b79 |
| run64c/shots/light/e24-s1-git-setup-empty.png | 85e8b94b572faf6374cc98de53984927a6c88a0f4639f7c4aa27b371756b8525 |
| run64c/shots/light/e24-s1-git-setup.png | c4db42b63ea7246fba1522243be1a38aa53ba935ea78458325700286bbb48928 |
| run64c/shots/light/e24-s1-new-ssh-ecdsa.png | 33e0ee0c5ab2ad28397e5735fb753696755decece7a0faf6ab6bfffdeda4b1b6 |
| run64c/shots/light/e24-s1-new-ssh-rsa.png | 04336e55ef37920a056c42b4acd3063f0377f2fbddb84a1688060afa5434dc4a |
| run64c/shots/light/e24-s1-new-ssh.png | 0ef89fde1121aca1aceab5a79214e0c5484cad5cb7a70453ba7781b945110190 |
| run64c/shots/light/e24-s1-ssh-approval.png | 7e4364cb109c2043ba9ce2ab7879dc768b4f4bacbdc53c230157cfefb39f6260 |
| run64c/shots/light/e24-s1-ssh-created.png | bd4e163a5c778de1ed3ba009fd588ec86d0173226deba9b29dd2a80734723392 |
| run64c/shots/light/e24-s1-ssh-forwarded.png | ad9e5f12753032e73132583fb9ff1149e3408344ae8f812937d1c34cec02cd81 |
| run64c/shots/light/e24-s1-ssh-generating.png | 01082ac1f73f86c405bad861e6b97a09ec458585e337b58cd904aaf84eb8faf9 |
| run64c/shots/light/e24-s1-ssh-once.png | e18e7ac698a12a774b01390b6c8f8ef68e15cc65d1580a359d56fd77611671d2 |
| run64c/shots/light/e24-s1-ssh-revocation.png | 670011ce0ec4e91ec6083597f70fd8499bbc0eb6761d74d91717b8604dcbe108 |
| run64c/shots/light/e24-s1-ssh-save-error.png | 0eb2ed6f6a43cdc83016f434bfb3c3991c41cd34ae372d1e3ae43acc1114896a |
| run64c/shots/light/e24-s1-ssh-unknown-purpose.png | adf0af2de9bc1fa11d2b9620551fdc002b0981048d5b55632a4ec7adb56f8e0a |
| run64c/shots/light/e24-s1-ssh-unknown.png | 1cb2e89942011b8133067a49372cf029d92d5b1be4bb12c34043dbec2ac41940 |
| run64c/shots/light/e5-s12-detail-long-title.png | 3b163ad7447fb5a5435ebe0d09ffbd1fe50985f48b751578947b19c0cce4fe30 |
| run64c/shots/light/e5-s12-dialog-three-lines.png | 44d6e23567840701307192733e759ee34e7fd0241f0e4cfb30eac0884a4c20f1 |
| run64c/shots/light/e5-s12-help-three-lines.png | ac1f5e09cd66fb45d5cf6363c08372f6bd25cfc2a149b8ff049f3264c45fef81 |
| run64c/shots/light/e5-s12-organize-expires-off.png | 41d731d378638f5cbba46ddd6cc3cdc43440e69701b14eb1a8f67c2da5f78f91 |
| run64c/shots/light/e5-s12-organize-expires-on.png | 71879b7ad49c21f7ef862d5d5c2510e3715ab201031a24e8f7c5eed1169a7ac1 |
| run64c/shots/light/e5-s12-sharing-two-line-path.png | 7a5617c3c574115b0ced0de0dc756cd8118727c68a8bc0ab71408f258d06af1a |
| run64c/shots/light/e7-s4-group-question.png | ee53bc1dba193d4f434f3bc809e35f2cfbbdf332d4fbba16722e02e2984b9bfc |
| run64c/shots/light/e7-s4-unlock-panel.png | 37044d998346ef919dd5dad81b645b40deb90a70c208f2ed8e312cd11f75cb9e |
| run64c/shots/light/e7-s4-update-question.png | 9bc3c64a8c38f3b23570e7abcf94e2374b0f039d43cdd883984ce28505ee4d8d |
| run64c/shots/light/e7-s4-vault-picker.png | b5db348501a19547df72f6daecaba32f5215167d1fd771d7857965cb56c4df4a |
| run64c/shots/light/e7-s5-exclude-notice.png | 7ff32683df70c1ddf83092865a90865c64964c2e33d3d12ac528995f26c050cb |
| run64c/shots/light/e7-s5-overwrite-question.png | 7effe19056349b6fc1cd9fbeffb16f8f9351b1f66e0f3919b2f5d2d3591dfb19 |
| run64c/shots/light/e7-s5-panel-group-question.png | 1c7503bb5b0c15da60b5462b1405403ec345e5e023035eb3bae1275b27c7798f |
| run64c/shots/light/e7-s5-panel-vault-picker.png | f693cc5f85455ef95102a61f0da491390e494d78b89d04d1441305cdb27041c2 |
| run64c/shots/light/e7-s5-placement-entry.png | a7ca0cacb159e790d4e0436ad21f97d302696c74f4760be6d24f826aaad52985 |
| run64c/shots/light/e7-s5-placement-vault.png | f23727e3312bf3b35d3b8b7035dbab7f976305216fa2662b136ad0cdae04167a |
| run64c/shots/light/e7-s5-verify-panel-busy.png | 117a22a146ce92517f6db797a209bdc0eeae63bf002ddcacd4150e6c68a0587c |
| run64c/shots/light/e7-s5-verify-panel-touch.png | 74358abeeb2e38b3ec06aafca3781070175e3c0a88f0021a901ab4139f6e0898 |
| run64c/shots/light/e7-s5-verify-panel-wrong.png | 9c1262fec8f28772052c6c28d9cb39fb9d129ba062f476bccade444624814028 |
| run64c/shots/light/e7-s5-verify-panel.png | aae3cc56033b47c887b57f601abeeec247533b0f87dde652d69bf6b40f6c2171 |
| run64c/shots/light/editor-editor-advanced.png | c492abd6bb67980ce3597d2686a8cb31cb469d175f10351ea9aa15c99b5897fd |
| run64c/shots/light/editor-editor-auto-type.png | 424f85a0fc471b90ef921a4da6c75407a6e0edda91b4b26636e46ad5f7c09624 |
| run64c/shots/light/editor-editor-browser.png | 4153d2b72b2b11a19d90608b2b34d8b4ff8e138fdd517b6fba0135e96a1fec13 |
| run64c/shots/light/editor-editor-entry.png | fcd68e4b144f3dee741a5ae5e9c29daa2cc1a9f7d34e4da26a1f705d52d0caee |
| run64c/shots/light/editor-editor-history.png | af912225f64a34f6f1b5b9a90855b3cc273f0470a5ff6a05d8a7e4106176ee2e |
| run64c/shots/light/editor-editor-icon.png | 520a12353862511f1b2baa95005de919b3f34c90352e4959b6a1dc6a3cc39fb2 |
| run64c/shots/light/editor-editor-properties.png | e41264333a3948f7e49534d83dfd9b6c81c85c6325e04139c828e813bc9985ff |
| run64c/shots/light/editor-editor-ssh-agent.png | adb1d8ea15fe01101bafc04e517d2b67853cf416c5c00d7b1529f6cb94b20ca1 |
| run64c/shots/light/editor-new-entry.png | ebe8eca4e8401026a93af2473e5074d5325a34e294a021568bd3bdd16fb3cd0d |
| run64c/shots/light/generator-generator-in-the-window.png | 0b1271401c3285088a26c534aa24f02c5c27557485628b9b48b76ad79a12b56c |
| run64c/shots/light/generator-passphrase.png | 26bde7010f15abc35f32539be5e46d97733860f0139bbc5b67e559b406256b0d |
| run64c/shots/light/generator-password.png | f8591de88f3aab56f69e106bd5eb62a351331cca2f0ff4ffc16aeeacf5a3da7a |
| run64c/shots/light/lock-locked-password-key-file-security-key.png | 6bf4f2f6528e7ed2d27c967d432f6a47a0f7f0acf533591351090f47ea1ba161 |
| run64c/shots/light/lock-locked-touch-id.png | 866434568a95e834980a0899dc11f22dc47c0385924ec5f938f4d55d84b3872c |
| run64c/shots/light/lock-locked-vault-switcher.png | a546b08440203c002a63325efd3c29492f758e1403723f0e2bad1128b4994756 |
| run64c/shots/light/lock-still-downloading.png | 9c17957e96c317897182f80d516aa897d29875734373fab9de5418f0a9c88232 |
| run64c/shots/light/lock-welcome.png | ed8df32a2ee5510ceb202ef07a668e6566a67b497f37a540ab6f2688a00ff691 |
| run64c/shots/light/main-main-window-dark.png | 4ccbb55fac300062d6fb72adb7b37fbe4a35405cefdca126818a288aadf2a462 |
| run64c/shots/light/main-main-window-light.png | 7437a07eba43363fc3dbc0b95f72f6808e0569a81a0c830e4fea153260d7f39d |
| run64c/shots/light/menubar-auto-type-picker.png | f27c6a6f0455311970da88d265b518f1f653a2535026fc356f642eaf9b0f1419 |
| run64c/shots/light/menubar-menu-bar-icon.png | 8427bcfa5019737d6c17e05d3c085209085f4fccc6781cbd12dbdc61e281e8cd |
| run64c/shots/light/reports-reports-breach-check.png | 164dae6b9adbc8fe93d2b9169990979e2e5b30f8447a5160ffeaac9c0b4e4b48 |
| run64c/shots/light/reports-reports-browser.png | 2c7a491424345ec22c1376ade537e0040a6a852a5d8acd439f986af00990eae5 |
| run64c/shots/light/reports-reports-health-check.png | fb686f620e8fb6ab7ddb7edca4c60a1ac4a31f3b3f54a84439a6c9b88a495a64 |
| run64c/shots/light/reports-reports-passkeys.png | 8c11fe66957cc97cfffe2df7e7f4176dcbf546a105d2ca3b469092f5f9572344 |
| run64c/shots/light/reports-reports-statistics.png | ef9cab125e2e3faa526c5256108ef73018b591f85785c6e52db276802447db5d |
| run64c/shots/light/settings-settings-auto-type.png | baf29550aa2a8f452ac6de1f3394e9d3a0e00bf5508b212915e892ddf3b1275a |
| run64c/shots/light/settings-settings-browser-integration.png | 4076141eb2c78256c2d5d142435ff5b615a304781be4117f6dde3be39c86e2db |
| run64c/shots/light/settings-settings-general.png | 116cd2543443b056994bd6364840e10fb39da8572c62bf0c3d0cc617de85ad4f |
| run64c/shots/light/settings-settings-security.png | e4af342e53f7617d5489173e529390a81f96799a869da2841eb33bdc8782ec9a |
| run64c/shots/light/settings-settings-shortcuts.png | b79dad7565dd2c528c1930930d941c7ccbf6f8594d57464b5080cb14a741e8d5 |
| run64c/shots/light/settings-settings-ssh-agent.png | 6c55273dbecfd6530f379a2cef842600b8a30e0bcac9e47d1745331d064aad3d |
| run64c/shots/light/states-card.png | 875d175f8447b8ac550dbdc59e09db0672c55dbb647b3f8026f37a8bd3048e3f |
| run64c/shots/light/states-copied.png | 7fa484de4daeb327e53c5acf14f5ecac74111d2326589a95ad634f4f2a691781 |
| run64c/shots/light/states-delete-as-a-sheet.png | f629ab152655212214228c10c174a5991d898d43400fb3ff14c9aa122b428986 |
| run64c/shots/light/states-favorites-tags-open.png | 85ad065f15d32e8bc7abfc1d40ab563b328c91009d39090f8d2730cea4d7c0d8 |
| run64c/shots/light/states-more-menu.png | 7b17e69cbb337e31a4c8d96aeb3582d574785b8dcdd79f60c2a73c4c6d250a70 |
| run64c/shots/light/states-needs-attention.png | d5149ac1adaf886021f0376d8ebf7900413dc61cf054bae37fa0833bf8047b2d |
| run64c/shots/light/states-new-empty-vault.png | c42057f873774176e57a3b475d08d4109ae96e6e123b0e79082b22b6959df981 |
| run64c/shots/light/states-recycle-bin.png | 554ab8b629cc841f702306c92a708ec626bab78689669eafadf6c636c648a342 |
| run64c/shots/light/states-search-tips.png | a366757402dde4912d8e03fdbbbd135153996c6ba3b383a8ece90eabed329f83 |
| run64c/shots/light/states-search-with-no-result.png | 0aa5b252e0bb7eb07afac92b8ec90ccccc2b4129226bfdf0f25b1108d75749dd |
| run64c/shots/light/states-server-with-ssh-key.png | 8ed4d31dae164f792b7e936926336830a4bbc0c413917f4a7ec6f73d4d6aca6e |
| run64c/shots/light/states-sort-menu.png | 3b946c1f7e6592518ffe864527bc79f26720531d3742fe274281cba3c8104d03 |
| run64c/shots/light/states-still-downloading.png | 9d3e69734ab1cb1fee23ae6641d165ad95ce9df3b2d7be3df928458c5ac78e4d |
| run64c/shots/light/states-unsaved-changes.png | 7d48de0f8edeece9ef0c480058dadcc143658130122a6be515d3ad3fdd8a308b |
| run64c/shots/light/states-vault-switcher.png | 2280f2b6d7495d3b6a82471d39a2fbe070bc62e96d3eb8d3355eaabb5cfc8d24 |
| run64c/shots/light/states-wi-fi.png | 8347060514cb73390b81bb0057ead6f46a1e32caf8ada913eccc1a12715deccc |
| run64c/shots/light/vault-new-vault-step-1.png | e6f8158f8bb20dc0e557eb208ba7732a231bcacc50aa35e0ed1c9f8642fe403d |
| run64c/shots/light/vault-new-vault-step-2.png | 4a1e929f0cb919d76c7425b14ddf411b018056925def4509775c57c3b9f9bc73 |
| run64c/shots/light/vault-new-vault-step-3.png | 678acf6fb773d0331322497abe49e6956d6753f283ac952843f9d140dd965d37 |
| run64c/shots/light/vault-vault-settings-browser-keys.png | 023f5763c23630679abfda2d6baaa8c243631eea0fe7158635885d1ab10b1c94 |
| run64c/shots/light/vault-vault-settings-general.png | 92e3656dae85f8eb91a5a14c05a6104b7c95741c4fb1752b9595924cee9b140d |
| run64c/shots/light/vault-vault-settings-history.png | 8c8352371630fc9a42f5021037630dda7db604e1783584e00b46a6e1b860f421 |
| run64c/shots/light/vault-vault-settings-recycle-bin.png | 783b353c4b509ee8acd75e38941ddf5465d47502aed9002d1044aa3e1e355eb7 |
| run64c/shots/light/vault-vault-settings-security.png | 5caa53fd152ac26cbb0874aaa3bfbfa1f1dbb4715ca7a40aa16035557ce19f6d |
| run64c/shots/light/w-15-banner-kinds.png | 8d1f7b2a0a0608a480ccd13a976fc24abce9be7040d643a6b255cc5fa284f8b9 |
| run64c/shots/light/w-15-larsal-settings.png | 1796b8cfd687b2a1c32939ec944bd2f3d4c2d89118cd1dde9373d9a78de6f83d |
| run64c/shots/light/w-15-list-approval.png | 81de571f8070e7b32be6bf4a9629d85a480cbd77972a7c624b076ebdc4f2ba2f |
| run64c/shots/light/w-15-list-banner.png | 86e333026259aee1ce9d398d4725264890e094baf62cac1823bca877b60ca6ff |
| run64c/shots/light/w-15-list-inside-share.png | 274854d4923aac5ec971cc3aba7482011c071b3dd72de572efd5fe907a2c0bf1 |
| run64c/shots/light/w-15-messages-labels.png | e3af7c37251298877f75d040b912bb268592b7223699803b0557d54bd1cbbf76 |
| run64c/shots/light/w-15-sharing-inactive.png | a7a05247fe3dc385ae6b23c2e4e4fb5404f060000a3fdd4024a9defaaad4ba71 |
| run64c/shots/light/w-15-sharing-sync.png | 9f20d27c7359b235e87d082c2274b18d53feb9e96d98be87ebab47fcc87c41f4 |
| run64c/shots/light/w-15-vault-settings.png | 1985842a6fdad1cce92dfa7b7cbfc1c9bb7c1f164b9e246fe37b6e633106ed21 |
| run64c/shots/light/w07-dialogs-browser-asks-for-an-entry-form-line.png | 91280f5da3db973e3f427784a5c7a0337794aa529d09e608158ed03f41b524b1 |
| run64c/shots/light/w07-dialogs-connect-a-browser-words.png | e5d571da31217297d10f86dd65047cf5dd8f71429a4b4b7b9fec30ad0e67f430 |
| run64d/shots/dark/dialogs-add-one-time-code.png | 59c8c43646a5eae55b286b390e9de6d687e06cef0bdbe0d3793e7ccd7a77ecef |
| run64d/shots/dark/dialogs-browser-asks-for-an-entry.png | 82f0330ed8b42e2edfe72c853365f4564206305e8abd28463c181fb27756291d |
| run64d/shots/dark/dialogs-changed-on-disk.png | b470b17a026bb1f52a2d222291bf704a77113982bfe447d8b89f3aba9120993b |
| run64d/shots/dark/dialogs-clone-entry.png | 116c4cd572bea92a153b4d5fb03552cd9494b74a39d1d98611f1acf888f3f520 |
| run64d/shots/dark/dialogs-close-with-unsaved-changes.png | 87f0f517375db3c893008e34b30466b84292db918ed5e41d4e7d557d4973ff5c |
| run64d/shots/dark/dialogs-connect-a-browser.png | c2d4f5161d7ecf81316f845de8cfcc163b63e2584634e614dc717a875943335c |
| run64d/shots/dark/dialogs-create-key-file.png | 40337ecc406e4dd21294726a8896ceb8c97e692742d724fd833673b3c12b22fa |
| run64d/shots/dark/dialogs-delete-forever.png | ffaec958410febdf2b804cf0a0caad9af641b961c2b75bfc4d2414caeb51d0f2 |
| run64d/shots/dark/dialogs-discard-changes.png | 48e1dbf08716041b3e050927bd05834208464f87874f2d5d82107990c6484de8 |
| run64d/shots/dark/dialogs-earlier-version.png | b3fca8355859a9077a60077ba6a72ad28295a637f1ffa74c7499ad67d393f4c3 |
| run64d/shots/dark/dialogs-empty-recycle-bin.png | ae0fd824bf31926bd0e4a1afc6ea2655e62a99da56274909085165f3a11a2fe8 |
| run64d/shots/dark/dialogs-move-to-recycle-bin.png | 899bf02b2bb446c2369dbcaa7510b526a6e6d6d2a37510403ba7811982d18cc6 |
| run64d/shots/dark/dialogs-new-group.png | 999837bf2f87b2029ca4c363cf11f5eb50d32f423fb4511596b6ff2a4b5559d4 |
| run64d/shots/dark/dialogs-one-time-code-as-qr.png | 64fe1e2be2aa7f1eb7678e1a1ef83515fe4d099fd56f339b9c872f51f0e0de05 |
| run64d/shots/dark/dialogs-remove-passkey.png | ea1ce7584749a7ebef12d1a85fd0e7481c28748258d0b88cc7ac75f15850d7f0 |
| run64d/shots/dark/dialogs-save-failed.png | 82f2da11eccae9e7ef22c61ffd46d02cc68f71d1bbf1496ccf158da966406abc |
| run64d/shots/dark/dialogs-weak-vault-password.png | 164b2259015069d0208736878afc138bab40c8ff46ccc83a7d55b3da42bd335c |
| run64d/shots/dark/dialogs-wi-fi-as-qr.png | de9d5d73a0a0d93b31296c3f0401e0ccdf54c6c727b21e7bef961abbdc9e6945 |
| run64d/shots/dark/e16-s8-add-server.png | 21808152b5d7ed23d8554d812ec64254f745bfac6d9af767802d08bb2b39c3db |
| run64d/shots/dark/e16-s8-kept-for-sync.png | 83916b8f06bdaf89346b0a7de73c3045024d5ea4e5c3fb98196d858f0034b31c |
| run64d/shots/dark/e16-s8-linked-unlock.png | 709868c42cb7b4962393bde6cb71cd521c01eb14c78f0741d24a9a3843cac501 |
| run64d/shots/dark/e16-s8-main-status.png | ff81db2d53304f29d613a00c28f393afe6974b09238d9abb6eb6a665cb3869a0 |
| run64d/shots/dark/e16-s8-messages-sync.png | 5dfa631d3b28aefe606016afd11656cf2aaba35a7e759f7993bd4bd828ad8375 |
| run64d/shots/dark/e16-s8-status-states.png | 34959060385de059c9f2e7fa683538b62204449cad5f5207d7a120ee6fe53ce0 |
| run64d/shots/dark/e16-s8-vault-sync.png | 36fec71a7ee54e0395382902373067b54c59c6111ea3696ceb353cc6dabd7c98 |
| run64d/shots/dark/e16-s9-other-key-sheet.png | b6213307b64d269e12e8a1a4ee0cc75d1d2f26c496ed1ea0e0d96537424e0500 |
| run64d/shots/dark/e21-s1-qr-dense-1x.png | 2edac00ee9c47b36e1a6ca1dff6d271122fee42351f77b0ddf8a7588c487ad37 |
| run64d/shots/dark/e21-s1-qr-dense-2x.png | 320f2361d35c8c20acedc051220c1a5963921b949a59fab5a6cb6330dc47949d |
| run64d/shots/dark/e21-s1-qr-entry.png | 6eb99599cbdbcf23dbe5b70d4097504740f7411d91d2fc7e2a76485be4aac19e |
| run64d/shots/dark/e21-s1-qr-popup.png | 981a03f9d8e997b8117a5e6b40b4f8f66200a900481adeb57690689328ffc210 |
| run64d/shots/dark/e21-s1-qr-save-warning.png | e8454d5321a761f9df9e7a7e71a411c3d9f1c8123e2b4cf050510bd1bbd5e054 |
| run64d/shots/dark/e21-s1-qr-share-warning.png | 2ff63a328a4f86bbd633d9613814f5164e7a95d9cb9c54c445ea76ca2f7cbf4e |
| run64d/shots/dark/e21-s1-qr-size.png | 2b5ebd1d9bbdb9c5629bab9a97a0ae1a8815ca85f4552ff1127a721459d6e688 |
| run64d/shots/dark/e21-s1-qr-wifi.png | 2f40e756be8ad93a174d3f89789932b904a1713f3c3c4d11c8b3994dfaa13357 |
| run64d/shots/dark/e22-s1-cleanup.png | 10f96d14faaac10260f572131449744b90f2dead38fb211faad5b190e7b1a0d5 |
| run64d/shots/dark/e22-s1-collision.png | 689e4a7071fd39dc5c431214a54c8f46a426584d64de4568eed5bbbb5ea1a631 |
| run64d/shots/dark/e22-s1-complete.png | af25ad19748defa06d8e6ea96392729ef7a1cc8b4b6e8d7e6aa3a73459dd8007 |
| run64d/shots/dark/e22-s1-decrypt.png | 56d4d770fb126b7a63abc694ed0dcc4e39f1b912b5d5df97893f926f7185fe66 |
| run64d/shots/dark/e22-s1-encrypt.png | 7ede89e43c7c7a543850aa1bce31fc17cd225f63182b46f3e71793614b2dba4f |
| run64d/shots/dark/e22-s1-entry.png | 2931a7f40e0865b1f5c69278629d768d77bf888fc3122513dafe4d7a80854f49 |
| run64d/shots/dark/e22-s1-error.png | 4b098abd626b5b53038f8ee8cbd1877811cbf2ae4c8af0178b89d4a74d80a62f |
| run64d/shots/dark/e22-s1-key.png | aeeb1ee059ecd73ba02c82349dc8a4c469d617278f64628dc133e3f23ff77c80 |
| run64d/shots/dark/e22-s1-locked.png | a8d025a10eeb32bb4bbd17dd801f43e9edd688c7c9b98a5cd5428fd197dec303 |
| run64d/shots/dark/e22-s1-manual.png | b55466aa88140429fb4ff8130edbb58d586911b647d440561e68697d5fef38f2 |
| run64d/shots/dark/e22-s1-progress.png | 1a58d9e1f242fd2f94d80332775c24d7dac836cadb000704f9f6e0f2431d286f |
| run64d/shots/dark/e22-s1-recipients-mixed.png | bab31c56ab13ad8090e3d32eb93d11be3a02fd2b708567fa35ad7b9cb6e81457 |
| run64d/shots/dark/e22-s1-recipients-quantum.png | 53b6f2197adcde22bd57b10025dc07ff23715504584480e78bee059c4491f35e |
| run64d/shots/dark/e22-s1-recipients.png | 736de9af7e31acfa425f64b968651439587fc79acd6e4f4139a01948567e468f |
| run64d/shots/dark/e22-s1-unprotected.png | b2abd9d4c88e0cd7294bc05be2c54eeb17db6703d5f050b567af1a3b5aee1c82 |
| run64d/shots/dark/e22-s1-weak.png | 3e08a2af9f7995358c98fdc0699648a4e1f3af980f856d837e991431739ed3e6 |
| run64d/shots/dark/e23-s1-add-checking.png | 744a69e77d0010e6163044f0ed9d87e4d8e58db83b1cb354491fa381dce0401a |
| run64d/shots/dark/e23-s1-add-input.png | 43e05c22ea651cbf6c1b892858f67636668a6a4b0092f52077e40051b6cb9156 |
| run64d/shots/dark/e23-s1-add.png | c98fa758080c04f93fc353a0572b7435c300f3dbb5f09a035e5a00cdb4af53ce |
| run64d/shots/dark/e23-s1-binary.png | c046ffcaf203fea83274cd5a1b57bc2cd312a61949e9509be3becd4d2d65774e |
| run64d/shots/dark/e23-s1-complete.png | f330bbcd214fa21ad5fb0778a809bcb5f66b28cff3e1ec3853b665a5a215b3c7 |
| run64d/shots/dark/e23-s1-delete.png | 29313b55a006112f36977b7f2f4220ee61a126d77c3cfc69c88d001134c98a64 |
| run64d/shots/dark/e23-s1-details.png | a591fa89d447589d65c65cbbaaa5e03868d993f3233cc95c1ab7017089d4fdd3 |
| run64d/shots/dark/e23-s1-empty.png | ae98d307d6b03c2117dd4d860ddd26d592ba66ab1a426fbd7a0ff4b174acf42b |
| run64d/shots/dark/e23-s1-error.png | c1f337adfaaf4f2d5c5970dd83f90efa3b6b20cf92377aadaecedbcbc8fd8de9 |
| run64d/shots/dark/e23-s1-image.png | a5136d3d0463397d43024dd20d714416c3b9e62f4cd60c7559bff1c9ef534cb5 |
| run64d/shots/dark/e23-s1-list-saveout-uncertain.png | d0d77c472f477a7f8a7a701b15f25a6bd79a905fa2c60fe1d757ad037900e718 |
| run64d/shots/dark/e23-s1-list-stopping.png | 8ac50e7b9c432cb17f231d0a61b739907c225d5edb58ee4fd4fb6196a6600705 |
| run64d/shots/dark/e23-s1-list-uncertain.png | 15f28dbc2cfbdd8f2e6ed11a8a72cec846a0fc64eb2391b19590b363e460914c |
| run64d/shots/dark/e23-s1-list.png | 7840525e8b07f6085fd5c17c1dd5beb0e7c38ffc0dc5eeb224d9cfc16f0a0b32 |
| run64d/shots/dark/e23-s1-locked.png | a026eca0098befa02255351c3f2ece9bf23bfa59179b02310289c113c034404f |
| run64d/shots/dark/e23-s1-newfolder.png | 4e1a12a4cd12e9b9be6563c6d49a8bce871d86acb9f53a3a63a5971682deb3f1 |
| run64d/shots/dark/e23-s1-open.png | 62563547ee56e5a4e1277de3c09ee75a9efd7dc60c13ec24c1977e8be6f7b19a |
| run64d/shots/dark/e23-s1-opened.png | 5058caf495983b0f2ede6a7d9a8e5b6c7a164339f9f8103e864fe2cd29a78f64 |
| run64d/shots/dark/e23-s1-own.png | e72d29113679f229e7111044690533c29d662ba65736e00f4bb7530f9156258a |
| run64d/shots/dark/e23-s1-partialadd-error.png | cc121591f0ab00f8b16ce1030cf0bbf998ac4b3d50a0317171b62c62bf515006 |
| run64d/shots/dark/e23-s1-partialadd-uncertain.png | 2cf2503a7fd5b9a9165bc3edacc8298446f4c93d398477904a3728b24dd4754c |
| run64d/shots/dark/e23-s1-partialadd.png | 6cd6ea198b72073f4a5620bc4477c22da4e4cec5be567585f24da635b566baed |
| run64d/shots/dark/e23-s1-pdf.png | abf55e63603637e2a5ac0028c56b1de6ead6951191b95e5b69bfc840d77a10d0 |
| run64d/shots/dark/e23-s1-progress-stopping-uncertain.png | 2dcb720559f083626e0f20ee739ba985b65db0439b7bbb2caf69b7b1339e9e42 |
| run64d/shots/dark/e23-s1-progress-stopping.png | 0a46c537f385c00048373fdb39d4859ac0951183f1519302b1b7afd994ae3e3f |
| run64d/shots/dark/e23-s1-progress.png | f9d4c42e00345f1727117e060686a422c001525f634bc290e1b67f0a6b86555a |
| run64d/shots/dark/e23-s1-rename.png | 3b444dc047b8b93fbd492a2b767d176037d028b4a2c609f17a7d1ce9cb0400f1 |
| run64d/shots/dark/e23-s1-saveout.png | f6ccb4a87990938e2330c2063115ce8aa833d7ee03250f848af46242c0fd2501 |
| run64d/shots/dark/e23-s1-unlock.png | fc59818559d41058baa202a585a966d3ebb30da3ef4174a59de1e9001885ce7a |
| run64d/shots/dark/e23-s1-vault.png | 2a7bcfce898aba1282de8cd3e538e9cc42aaffbb42ba2037d3ec7e715526a7d7 |
| run64d/shots/dark/e23-s1-weak.png | 7337a7688b242565196dc6c1186c6749bc3090c28b6ef607ce89bfe8bdefbc0e |
| run64d/shots/dark/e24-s1-git-approval.png | 58b8ad6677e70b16ee4455f770292f78ba9cdc528de7f1457d88d08f6c4b7549 |
| run64d/shots/dark/e24-s1-git-error.png | 7fed0a8352cd14216d312e9d74813c3e1ffc37ed1c3c8c113723675761292e0e |
| run64d/shots/dark/e24-s1-git-setup-empty.png | 1bd1eb5d2335cbda729cb3f0b8bcc9c88854195c9663b828bc600509d2f12885 |
| run64d/shots/dark/e24-s1-git-setup.png | 005fa7bfc2276bc594cf415af52ba58f5280e4e898245c18bdf20ee1a7d86fef |
| run64d/shots/dark/e24-s1-new-ssh-ecdsa.png | fcd62e386d69433bb0a5c61dd273c2b613cbbf4209d0ad3357af3c9b74604af8 |
| run64d/shots/dark/e24-s1-new-ssh-rsa.png | efd3f54124d923c4564e1fa7aff3acf2dfe032b44674fdfb85fb501abc06e53b |
| run64d/shots/dark/e24-s1-new-ssh.png | 0348efaba96284ed0f76bf56fc8783e87479a94fe7209f9108b13ef43137a655 |
| run64d/shots/dark/e24-s1-ssh-approval.png | 82178cd28f0da51fe06d41505b8c23637ca0c4fbd8d3252e8829c9739bbc8d64 |
| run64d/shots/dark/e24-s1-ssh-created.png | 92239e988ccd7981f3eb0b540e4cf67f6f826be867a7a2d08dabf6275f90263b |
| run64d/shots/dark/e24-s1-ssh-forwarded.png | 1d859bde9ec74341e3f8b83490c3c0170cf4c29212f8b6596e6c389c595e1c97 |
| run64d/shots/dark/e24-s1-ssh-generating.png | a28fc2ad771c2a0e7d9853c75c4f63c055e9a515df3b9b68e2908f2ecf58112f |
| run64d/shots/dark/e24-s1-ssh-once.png | 2cc8340e90856e6bcd358628bb3d027bbbb447b84e9f46d489f05442899e10f1 |
| run64d/shots/dark/e24-s1-ssh-revocation.png | 8b6ec7964352035cf24014ab5f8bdf16fb38522067b8ef211ea525fd6fc00996 |
| run64d/shots/dark/e24-s1-ssh-save-error.png | 797004df2d37b96165be9e11113f75c16dabeba2e67fbb51a88eff727e1d3d7c |
| run64d/shots/dark/e24-s1-ssh-unknown-purpose.png | d9b7fc6231cda9fe80df5cf0ca75ab1fe64d2e267141000439f70519bd0b74f4 |
| run64d/shots/dark/e24-s1-ssh-unknown.png | 0210692c9b46fe2cf5e1b9469b1a798523ab366058a681cc6b29c311203070a6 |
| run64d/shots/dark/e5-s12-detail-long-title.png | e544572a2a099871dfd80f3c16033d8f8a72927518b03743e79b3495779b8b3e |
| run64d/shots/dark/e5-s12-dialog-three-lines.png | 1c6ff773bf7f3a8ec1fdf9b1dbe7f051f9ada1b582015d30adcb6c2d24ec2be1 |
| run64d/shots/dark/e5-s12-help-three-lines.png | a848b5b3c285403e78647086110844aebd25065431ed9d273df074e5371fc516 |
| run64d/shots/dark/e5-s12-organize-expires-off.png | f72ef79bc3cb062d3dae524f455a016b6f8a36e9404cd4bbe64114dd5798c2cf |
| run64d/shots/dark/e5-s12-organize-expires-on.png | 61b78e6d33e1202fb3255cf6c3e82095c1512d2a17f15059a4615e0f7f10cf30 |
| run64d/shots/dark/e5-s12-sharing-two-line-path.png | 2d7ff45306fe65d14d57be115d5c68864a5163b202aa0d68017a19f5abd0ffec |
| run64d/shots/dark/e7-s4-group-question.png | 7b043a099ab5b9a700378180aa93da3d7cad0bb38542f47d39c6c9d63b33656e |
| run64d/shots/dark/e7-s4-unlock-panel.png | 08d230059dbb143fe05d799274db7452166979020ccdc3d69ad7cd41eee4005b |
| run64d/shots/dark/e7-s4-update-question.png | 21256717984fc4267aa53f93265ad0ff800e8bf958c6651ca7c8e74a78021798 |
| run64d/shots/dark/e7-s4-vault-picker.png | 62ef2a8a4516929d6f319d942b10d7fe6fc6289ebd6116e601a289348bf79104 |
| run64d/shots/dark/e7-s5-exclude-notice.png | 34f722b76ff3d7fb0d4c8b1dc1a3480a287b85241b5e6913493ad4459f4273a0 |
| run64d/shots/dark/e7-s5-overwrite-question.png | b8888fd5c7ddd94ab5167f929e3bec1d5d71477e1c373420fdb99fb977ccce15 |
| run64d/shots/dark/e7-s5-panel-group-question.png | 7d2bca0bf3c4befaabd976aa677647a0289495126e3de8ef870dac4487d322c7 |
| run64d/shots/dark/e7-s5-panel-vault-picker.png | 73c7ddd762f755584c85b81893dda14b6d8e92bff2aabfd2d7e8203538b13a65 |
| run64d/shots/dark/e7-s5-placement-entry.png | 602df7081b5203e825916c8f7711060c3b303f07983fc5f96e3d1ec0aac38652 |
| run64d/shots/dark/e7-s5-placement-vault.png | e24c40ef5151fd8271ae3c4670685deb2a399ff62e1fca5237871deead6f0a89 |
| run64d/shots/dark/e7-s5-verify-panel-busy.png | 3f07ade31d1f4842bc9e47919e887344f698345e75d84217ac519c25f56a5ed4 |
| run64d/shots/dark/e7-s5-verify-panel-touch.png | 5c3f7ae8e46d40dbf8110df75759f0cb58aeacbea64dd4487af68da901a740ac |
| run64d/shots/dark/e7-s5-verify-panel-wrong.png | 802f9e18e81ce0ec00e63465ef288240f54fe31faac626c1bf4ff20db386d4c4 |
| run64d/shots/dark/e7-s5-verify-panel.png | 75de1f2e0519264890d2d88f881d90147ab62f2cb2e1d340c4dc1db7955b96bd |
| run64d/shots/dark/editor-editor-advanced.png | 4b389eda8c468bb6506c68a8cb29d856352b7130f0c84bf0829160fb14b6c290 |
| run64d/shots/dark/editor-editor-auto-type.png | 0e5207d24a4ff5f0a80799982d0ebcf7c69e52248968adfbe3630690e85ca63b |
| run64d/shots/dark/editor-editor-browser.png | 87706bd20fbedbc72c6f5c5ff9e6e5efc7f52e153d1edda4ac530e22a9380663 |
| run64d/shots/dark/editor-editor-entry.png | 4f7cb3af11493964d7112a5711f84a6b83e5ae6f64fe908f74775ac57cb36e70 |
| run64d/shots/dark/editor-editor-history.png | 69fe817296c8d8fa978687b2ae26638501ec8b24610782d2441284626b9b700c |
| run64d/shots/dark/editor-editor-icon.png | fb7ad7ecf838fb66e11ab0265217f793cb008d72058367aeefb81c7dd1c9dd74 |
| run64d/shots/dark/editor-editor-properties.png | c084be35a5a5d3dc8ae6d03ac38aa2bd3d995743559b8267be5a0f88b0fa2025 |
| run64d/shots/dark/editor-editor-ssh-agent.png | 61479c5822734755c8d611c6dcf3d1353f92a8c6f62daa5907ebdef209c3b132 |
| run64d/shots/dark/editor-new-entry.png | 2591e3a69ae9a9d313338c3eba54542ef01d70cf894d8fb17536a65695081717 |
| run64d/shots/dark/generator-generator-in-the-window.png | 079ceff7c5f2c70454a75f337951d18e84c81543e8609b3102ace5aed03f0490 |
| run64d/shots/dark/generator-passphrase.png | 741ef62a26df8868cdf6abbd1e549432da6022c45446b94936131677b2024c9d |
| run64d/shots/dark/generator-password.png | 9e9452907204154cc7f01637b677ca5697698311afce52cd965157e489f9b04f |
| run64d/shots/dark/lock-locked-password-key-file-security-key.png | 0642bf9ea3da0b026a305c4ade4c950fed72a5a0fdc299665a6d30d33586a46b |
| run64d/shots/dark/lock-locked-touch-id.png | b9b5c5355c3135f26e7fe4ce5cea943dacbbb5c6c2a60dba431d1ac29e47c8cd |
| run64d/shots/dark/lock-locked-vault-switcher.png | 03b8260a302ec72280dd9c2f4fed49aca7bdb257c50e6c1e74f059dd340f13ec |
| run64d/shots/dark/lock-still-downloading.png | c281affa0eea6a897c6315bd4db01243dab7278b15db9daa77ed8281f5238f2d |
| run64d/shots/dark/lock-welcome.png | a31105dc7b0a249689878a3a546c8aa2f956c0dec29f9cc0565a7763ac43dce1 |
| run64d/shots/dark/main-main-window-dark.png | fb89332192386ab679b730fea0b468caa3c3c9c20dbaea92c71f935553b3873d |
| run64d/shots/dark/main-main-window-light.png | a70d751bc09741ac32a35d0a70897d7f514c5cf29b8a000832c96260f564b21a |
| run64d/shots/dark/menubar-auto-type-picker.png | 8bd424ec12ca58c910c241344757ba202ae52382f3a3b7604f772e55ce7ea483 |
| run64d/shots/dark/menubar-menu-bar-icon.png | 0a7646763fe33017a5ce8c7ab7272c7169e2bfd819cb8701b3ae693bfc719b11 |
| run64d/shots/dark/reports-reports-breach-check.png | d74b29c1854bac429be96b490f4c1d322d76a845960827d6814d0d0761d81108 |
| run64d/shots/dark/reports-reports-browser.png | 8840f8952ca856c16af8b1565badabd17beb1dfce161361c133340896aef9dff |
| run64d/shots/dark/reports-reports-health-check.png | edd213c0f1275f843a67dbd091c8889d48b5f67c5ee829e97875182ebc7b52e7 |
| run64d/shots/dark/reports-reports-passkeys.png | a74d70d998fb10ad7fc8e66a4518874b946852179b978fcd3abda2002bf2557e |
| run64d/shots/dark/reports-reports-statistics.png | 2097313d4cb3eb03762cea7ba145e66a6fd26f9a819a9a43b9c282cdce02f84e |
| run64d/shots/dark/settings-settings-auto-type.png | 610c0fb75547c97116fa4040c608356821ccc0299cf7e129e0e53a8e9e150a07 |
| run64d/shots/dark/settings-settings-browser-integration.png | dac2a8a7c9f7f1415798227a1c1a76a09c946b49ea9263bbbdc6657c71bd877d |
| run64d/shots/dark/settings-settings-general.png | 5c1f1449558b4710ccadcc50ddc7e3531c33c512fef99937bcf50109c97df52c |
| run64d/shots/dark/settings-settings-security.png | ffa49a3e3da5de5cf01e8a6e9cd3f0dd8b7cff84e49c290b56e7097ca6f4d840 |
| run64d/shots/dark/settings-settings-shortcuts.png | 7353091f5d94d1ebb71916258d1837f562fdcdfc0aafd9957639a7a8668cc069 |
| run64d/shots/dark/settings-settings-ssh-agent.png | cd9699d4304ed8ce327c347706142ddf5bb481eb9418500f3361300e0edad3e7 |
| run64d/shots/dark/states-card.png | 81280d3f82cb881639063b5248bee94e770e3af06319a2835c991302e9f72488 |
| run64d/shots/dark/states-copied.png | cdd95983985962394f1ae7be535f7f02767cfb771a8f589cb9553fd1a5648091 |
| run64d/shots/dark/states-delete-as-a-sheet.png | 58c72b262d18406dbd4de6e9c16cacde0c0b50403cadc9b65cd41fca7e046604 |
| run64d/shots/dark/states-favorites-tags-open.png | c7c42bb8c0ec9762fb146df2f246d6b3d0eef4497d9e8d3d6bfc7ba8c08b639e |
| run64d/shots/dark/states-more-menu.png | 410bd0d7f7100c0dc8d757490492d9b14305e77e1250b263c7f06f1c555b8c8c |
| run64d/shots/dark/states-needs-attention.png | bd53be60a6c52dee99751feb03cdde177a5f1871c3a9c29492715d182e756520 |
| run64d/shots/dark/states-new-empty-vault.png | 63b99087662fcd968f1dbcd809376b5af183ffd0e249001f1547506218c5b395 |
| run64d/shots/dark/states-recycle-bin.png | b2fb5089479ce5e26873b5e906dcbfc782e15e37b9bf2c9b96c68385ce1d8d27 |
| run64d/shots/dark/states-search-tips.png | 493879d541dc539fa964a9e9703916bdc4e564d3999f512b3fe64b756e76f4d5 |
| run64d/shots/dark/states-search-with-no-result.png | e409b8a1b8c5be90e04dfab184039be59e477f32e149b740f26b50d77aeac4ab |
| run64d/shots/dark/states-server-with-ssh-key.png | a623116c18b475476d179fa65f120002df5ec2e7807a13c016e4f2647299725f |
| run64d/shots/dark/states-sort-menu.png | ccf826d87627a22d2a2726f143e9e4b1ed1b02f1176b98f7f1ac3b14fe3175fe |
| run64d/shots/dark/states-still-downloading.png | 7ef0d4294b29f399a148c499b445883e75aa291e82e3f48587d3f8cc38b42fd1 |
| run64d/shots/dark/states-unsaved-changes.png | 3e0ad32df7530d40bc4a6ba51924b983de59c71a4b835be6660476f6a570ae0e |
| run64d/shots/dark/states-vault-switcher.png | 78823f5b40154e64418ce539528dbdf9f0c626013dc4508edc6775f90e89f16b |
| run64d/shots/dark/states-wi-fi.png | 19595b773f0c6abf0903c27b55272d18d61a3431d2fc33c31a4d55627305b991 |
| run64d/shots/dark/vault-new-vault-step-1.png | 21b8ebfb4bc6eda524a797fd0fde871d4414303297d1bc3f10182fb4ea969e2a |
| run64d/shots/dark/vault-new-vault-step-2.png | a924560a3f17ebd45ea6eec64b4f2525fa2c7f7a0d157de233f18a2eee5f673b |
| run64d/shots/dark/vault-new-vault-step-3.png | e17f84e0273e8539bcce5c1c2a0245c7980902af45866d544d39d722c618b693 |
| run64d/shots/dark/vault-vault-settings-browser-keys.png | 273b057eef905c62ce1dcc0c1675b4459beaa83c7c1d609d7002242e7ef5e991 |
| run64d/shots/dark/vault-vault-settings-general.png | 6df242b381be04ba44d1b956f625b971ed87e716cd240b7f9c72122efd962664 |
| run64d/shots/dark/vault-vault-settings-history.png | 75ea92a07e95c5f7e1427981bbd5ee3aa00da5679264c227554264715b9fef53 |
| run64d/shots/dark/vault-vault-settings-recycle-bin.png | 540e8f0fbd957d9e2c103702d58fad9bf9e7fee9cd1b626d78b90af651b12080 |
| run64d/shots/dark/vault-vault-settings-security.png | 7dda4647388ebaf5035dd1a01e0f347b659ee4401595b55b494775db0ea55e1e |
| run64d/shots/dark/w-15-banner-kinds.png | 08289b812a982cb9a80b2a8a40b8ffc23974d664a17c3aba95a55d81de796e85 |
| run64d/shots/dark/w-15-larsal-settings.png | 830d3b69d6b6f798fb58a47259559a29991576e39eefe68d0718c0c714e45902 |
| run64d/shots/dark/w-15-list-approval.png | 3de819af8c671de9400e54160a5f55bb1244fb6a68821c2bb11f03bf5e8f785c |
| run64d/shots/dark/w-15-list-banner.png | c50f606be51e1ab4c27eca8a5dabc17a770e5ab1116314d34244edc0874554c1 |
| run64d/shots/dark/w-15-list-inside-share.png | 945c46a17ac44a7f8e534b664eef2e962dee9ebc4737718cefe846a5cb97b6f0 |
| run64d/shots/dark/w-15-messages-labels.png | 9b3331b598579a634314c474d9b6be4c031bfee1c40afdc007d3ffb6b7cd1e92 |
| run64d/shots/dark/w-15-sharing-inactive.png | 4b37ed46a61a5d29a69f8143001f8418d308a9033d1deb5672eca084c232e08a |
| run64d/shots/dark/w-15-sharing-sync.png | 7891492e8fced43d7ea4d995872bf4ee17c5e42e6514040ebc717e3e3007b27b |
| run64d/shots/dark/w-15-vault-settings.png | 711f0791036bec977b4b91784c650b0acfb0ae68f322a2fc97a412319e829529 |
| run64d/shots/dark/w07-dialogs-browser-asks-for-an-entry-form-line.png | e6c06cb071c736c3f774ae067934a72cbdf8bf89ebfb0acae8d58723b8a6ddce |
| run64d/shots/dark/w07-dialogs-connect-a-browser-words.png | 13d3d4a6e3be3cc4c750eb6df5b9a2b30abf1fc78abe0c7be7cbd29607edff1b |
| run64d/shots/light/dialogs-add-one-time-code.png | aba94142e2b9f6201565c30d8f2acce2a0abe85daf5aa3586b13763bfde21802 |
| run64d/shots/light/dialogs-browser-asks-for-an-entry.png | 6ad9212040c773e3c9cca1f6a409c2c9c454e14c6379d3f6bc47a1f4ff936bb4 |
| run64d/shots/light/dialogs-changed-on-disk.png | b3617f4d70c49bf83df16e7666a7a7ea715b4d4b02d4648f21f4db9b4349c40d |
| run64d/shots/light/dialogs-clone-entry.png | aac35fa050980d2d860fda4540e421dfcc270ab85f9a5bde2f3fe837a7df1652 |
| run64d/shots/light/dialogs-close-with-unsaved-changes.png | 342c6fbf8d427681366bc9b52505ce03b5df5aa3f0c5813c1f16b76803369d05 |
| run64d/shots/light/dialogs-connect-a-browser.png | 60177ff67caf0ec471838417726f7839ef834f4b18966e636447a56cd6d1502c |
| run64d/shots/light/dialogs-create-key-file.png | f661085d21cc3b8b487fb3e18aab315eadf6308563f9a72be8e3847e5e3ab784 |
| run64d/shots/light/dialogs-delete-forever.png | d2553771af107075a96adb9209aeebd5282d53cbdd481af24e075ef8fd092907 |
| run64d/shots/light/dialogs-discard-changes.png | aad765f17bc6f32362f048455f328ac99a07f04c9cf40f26a1da3778a42fa4ef |
| run64d/shots/light/dialogs-earlier-version.png | 7a1e20c4c87d565d0eec57ac705d657a9d0cb1649233b954e78c4dcbb4af6f08 |
| run64d/shots/light/dialogs-empty-recycle-bin.png | 7e089f51792b626fc7a5d87eb86ab026c65d2482abf179fc3733b33e32b51f17 |
| run64d/shots/light/dialogs-move-to-recycle-bin.png | 3849ff91bdff7b5c82acdebf26a9a7dd334ccc1635006b01bcb213766392fd49 |
| run64d/shots/light/dialogs-new-group.png | 23451f52d339acd58878c348e91f78acf80e24927eb25a672214c66e2bd334a9 |
| run64d/shots/light/dialogs-one-time-code-as-qr.png | 82ea5a51467b47a6b7b32a59259d865ecbc778dfc90c46426862a6550053af31 |
| run64d/shots/light/dialogs-remove-passkey.png | 8c4ca5d66b3d38b6566ef20bc774f3145096d34195d22eff22d2132eeb7d487b |
| run64d/shots/light/dialogs-save-failed.png | cf72399f90bfd0992bc5c78d496c624013b533fe8137f6465c6c0022da66ecfa |
| run64d/shots/light/dialogs-weak-vault-password.png | 0dff1fbfa7b53108375044c10b18f7a3d940d5f2f86d9a37882b2e42c28cfbca |
| run64d/shots/light/dialogs-wi-fi-as-qr.png | d615a114743dd8e690a64c105915821b8a97af13af56cd10f5dcd45ca142eae5 |
| run64d/shots/light/e16-s8-add-server.png | 17bb4af0ace930780d63bec034fb7db8c4e9b191e43b31ba8af00dc906e9ac8a |
| run64d/shots/light/e16-s8-kept-for-sync.png | 1bb602931eaf6ad548a57f93352116100b7cef64b57ec922f0ebb77d6db956cb |
| run64d/shots/light/e16-s8-linked-unlock.png | 18202da7d4963a07c95096ccf3f3473ee9a8ca9b000a4b19800d36fe211aab6a |
| run64d/shots/light/e16-s8-main-status.png | cb0f6843e7daad2c4787f79d06b82861f5eaeed7e6ef324e15616b8f60acbe2b |
| run64d/shots/light/e16-s8-messages-sync.png | 641c8e5775de8f04d98ae8d378eebbb06d1238ae88348038fb81aa8894f4fe9f |
| run64d/shots/light/e16-s8-status-states.png | b87eaab84e156379801582052c404f076ca944d57989f35b5f5a9e646bcab4de |
| run64d/shots/light/e16-s8-vault-sync.png | 109be4638ca083a15be941c7f84d736ae0c91135ffb9e7830578388bd7b63713 |
| run64d/shots/light/e16-s9-other-key-sheet.png | 90ba5dd68fcea2afbc662b80b8b14f33a1b0d8da2b116399287746766662c6d7 |
| run64d/shots/light/e21-s1-qr-dense-1x.png | f028445d8f052fe3232962f86f9b6d07fe0bb45f9594d31ef51c942eff56e9a8 |
| run64d/shots/light/e21-s1-qr-dense-2x.png | ecaebf0acb28a148bf2f045b14a6856a4e7570964c20d611f1653ce2ce6721e5 |
| run64d/shots/light/e21-s1-qr-entry.png | a5c0ef662b30d83ec3ab96f10c2c823d604cba52ea29adcfd9bdd7848b71f85b |
| run64d/shots/light/e21-s1-qr-popup.png | 67f34d961454f0c2d0b5e8ec2a8762a4f05eb55d6f671323109ad4f16dd6fc5d |
| run64d/shots/light/e21-s1-qr-save-warning.png | b39be323a3d002c916f6cc188eef411d4823edf8c423cdf914677f85a2d963c1 |
| run64d/shots/light/e21-s1-qr-share-warning.png | 27f792fa167177b60c959b82c1f71e27445bc876d90d8838735df58e484aa9dd |
| run64d/shots/light/e21-s1-qr-size.png | aa1f77dd2b461dd90c54b3dc5bbf9a811b9be30c7137b263bdb06ba36ba6b67d |
| run64d/shots/light/e21-s1-qr-wifi.png | 01210ae8d5a6972b386ad1739d3038c3082db6d9d219416cb15ea553f2f0aa08 |
| run64d/shots/light/e22-s1-cleanup.png | a8076c6797d29d31a0321e3619e08a8a5e708dad56d3c88441d3358a0c5b5686 |
| run64d/shots/light/e22-s1-collision.png | 9750fe35cd85f0a9c05364691ae627241c2454d26eb01df66b5e34a548eaee51 |
| run64d/shots/light/e22-s1-complete.png | 9fdaa92c5f3dad759d51104f218bc23f33c2b89599dca509bdf0077792480ba7 |
| run64d/shots/light/e22-s1-decrypt.png | 14b95a63bf86755c1167329aa4ccfd9cd584094080dccf7a80f1496e5cd58a8a |
| run64d/shots/light/e22-s1-encrypt.png | 888f6bd0f8ff8d7a1bfa4250fcc1c634674cf9fb39f0639aba569964e2a5cf3b |
| run64d/shots/light/e22-s1-entry.png | 896d898d7f720527ad9b6d8441b03f4ed7da80c25305ea9de42bccfba74afbfa |
| run64d/shots/light/e22-s1-error.png | 234ec4c56af3e93293caf16d3e33694a90a9fbff16db79a0c047f1a75fb2c610 |
| run64d/shots/light/e22-s1-key.png | 9bf50a7b5696dd3b66ce10f6828b7418c5fcf5eab79052e7bac237f903b068f3 |
| run64d/shots/light/e22-s1-locked.png | ffb742bf2834796aff5ae04857fe118266735d292e3a906a52b27ecdcb8995dd |
| run64d/shots/light/e22-s1-manual.png | 41f7c523318b74491f67ebd9dab8ed04aa5a61a84158310a70e4ab2a65d5ec3f |
| run64d/shots/light/e22-s1-progress.png | 2916d2ae7b37eed377201d84288423da22a14d4501de3ed6848516740959a182 |
| run64d/shots/light/e22-s1-recipients-mixed.png | 2def2ba468c9f6af3f3a87b3e6997cb4aee589b2a9b9bdc43bfa5a14b4ad2a72 |
| run64d/shots/light/e22-s1-recipients-quantum.png | 8a10d754783c9b7366e16c7b19a697e56d448daa88538acf68b6d1fa42a6b103 |
| run64d/shots/light/e22-s1-recipients.png | 15cac7f51b8b13854dade69fce56fec37ce24e6f0493f4a564c3750fe48c01d3 |
| run64d/shots/light/e22-s1-unprotected.png | b02b85ff44dfe626da164adf2c56c1c66092515d688d627ace5de650e02ebb5a |
| run64d/shots/light/e22-s1-weak.png | 2b1cc66d82b975f2a4d38e9a32ff83a88992be588ab9e4171b773cefe49e8287 |
| run64d/shots/light/e23-s1-add-checking.png | 3ec6cf6951a5dc2d0eb6f1b2d47a753ac222b49370f671a750fbc014926c151a |
| run64d/shots/light/e23-s1-add-input.png | 24039b70d920f33454a356430babb559d101876de1bf05a6ff3b68bf8619f99e |
| run64d/shots/light/e23-s1-add.png | 5e382fc140298715ecc476ac2de2c76030891dc96986d61c1619fd1bcb1b006b |
| run64d/shots/light/e23-s1-binary.png | 6767b8d477d2707ef13a74bdc9ad8214027680d19f91578331e2a4f979245650 |
| run64d/shots/light/e23-s1-complete.png | d9a710e4156ac9e5957a227861ad8ae0b66003c2c5ca28f17b3e339a1d436005 |
| run64d/shots/light/e23-s1-delete.png | 7eee173f9b5f6497b9085065c7dbcb658f1ef556d02823078bd9d574fc572307 |
| run64d/shots/light/e23-s1-details.png | a9e6e20aa009b37c8644fd7d337f554dc3d80a0db3dc14caba4c667a0593e1a8 |
| run64d/shots/light/e23-s1-empty.png | 5ba119e527f0d05620f93d430752088eabe8f354ecf689970f6bfa83172f5daf |
| run64d/shots/light/e23-s1-error.png | 8cd17e5f8d277f76ae45383621dbedaa2e74ceb81e767cbf6777fe410a2a3fce |
| run64d/shots/light/e23-s1-image.png | 192ff6fa87e281651dc1133833bb8c8c0233e438f2443e2c0cdc05aa29eb1717 |
| run64d/shots/light/e23-s1-list-saveout-uncertain.png | 88e2f224a91fda6e7737614999565b16a2f25a3a650e75d8f8d13cb57e30ee69 |
| run64d/shots/light/e23-s1-list-stopping.png | 9c157c183e73551d2c4286172c3e3dc7cdf634d9db8b6b6d52635388ddad3cd8 |
| run64d/shots/light/e23-s1-list-uncertain.png | 902f66fe80007892aff69a2973368ee473b59cf22688b9da8eb6d27606c88643 |
| run64d/shots/light/e23-s1-list.png | 96ca8e78c033340cf184777aaed0d5fa9e1ed5b06f2a5bddc986e51f2d3695a8 |
| run64d/shots/light/e23-s1-locked.png | f98631c3c359d442190b4c678579cbb603a59699174b64a965acba1aec8efa71 |
| run64d/shots/light/e23-s1-newfolder.png | e2a098774cb62856ede84d7cdfba1f552bb5bb2c671adc31f40a43550de6ada2 |
| run64d/shots/light/e23-s1-open.png | 8e718678d8df49d5bdd0c2645c1eecbf564d22bb4d27c48b09c80766fd1df60c |
| run64d/shots/light/e23-s1-opened.png | 749e785a2b53c5901d46cc962cb349e3fe9addf48d677da3c3820bfd9d434d39 |
| run64d/shots/light/e23-s1-own.png | 967979df60e850899e0df33e5b63bfc62955fc371272d86cbbdfb15b2d284c31 |
| run64d/shots/light/e23-s1-partialadd-error.png | 978e2c2e83ceb8ccaf0a9632d8f3ee0ed3e028fa4b59dfe613936aeea4f0b7a5 |
| run64d/shots/light/e23-s1-partialadd-uncertain.png | 2142226455217b8df3f1c75956f974df5ba9572df890ac91d464656f29c014f8 |
| run64d/shots/light/e23-s1-partialadd.png | 8acad680f7bb34775410c7266bfcfbfa852a3a9e5dba2ac0c0738c6b8a5cc2ba |
| run64d/shots/light/e23-s1-pdf.png | 1ecd6087dbc6f68c15f3e89c73cbca61705ece147d12ab0a1e8fce9ba9764d1b |
| run64d/shots/light/e23-s1-progress-stopping-uncertain.png | 0b389c67d5943f1ad44523c49de6511082018b557be7f865f614593998aa4d71 |
| run64d/shots/light/e23-s1-progress-stopping.png | 2984375143936ce545720e7ebba12535a398a1d5e7b03614a864e3a31bffc917 |
| run64d/shots/light/e23-s1-progress.png | 174c272a8066c702dbca556d59874bacb3392fa5cce259e5aa40e115dca8e2ff |
| run64d/shots/light/e23-s1-rename.png | 4cd989730311ced4f25de9a582342bdd5c8174e31098180090431bb4ef218ee3 |
| run64d/shots/light/e23-s1-saveout.png | 00da516cae068c5dba90970d38751cdcd5f272511362448f78712e5f3b517d64 |
| run64d/shots/light/e23-s1-unlock.png | 1263f947cd7c15ab2d845230d5d85c62d7898a0df4904d96b4a012f4d7be1715 |
| run64d/shots/light/e23-s1-vault.png | bc39456d8a90d286de24ecbb939d02f6360bdb606be2f3a8353efd4a45cff639 |
| run64d/shots/light/e23-s1-weak.png | 9ae617dd8bc22ed512be1d5a6a00ec0dc1a3a22f7e4adbd6fe97f91af21a38be |
| run64d/shots/light/e24-s1-git-approval.png | ab7630e3472817fba7438a61e55d895f11c945b2ce3c744e6764315de0a795b1 |
| run64d/shots/light/e24-s1-git-error.png | e69d1fdc172e91cf81d6b1a43dce119919c6635912d811d7e59322ce4b550b79 |
| run64d/shots/light/e24-s1-git-setup-empty.png | 85e8b94b572faf6374cc98de53984927a6c88a0f4639f7c4aa27b371756b8525 |
| run64d/shots/light/e24-s1-git-setup.png | c4db42b63ea7246fba1522243be1a38aa53ba935ea78458325700286bbb48928 |
| run64d/shots/light/e24-s1-new-ssh-ecdsa.png | 33e0ee0c5ab2ad28397e5735fb753696755decece7a0faf6ab6bfffdeda4b1b6 |
| run64d/shots/light/e24-s1-new-ssh-rsa.png | 04336e55ef37920a056c42b4acd3063f0377f2fbddb84a1688060afa5434dc4a |
| run64d/shots/light/e24-s1-new-ssh.png | 0ef89fde1121aca1aceab5a79214e0c5484cad5cb7a70453ba7781b945110190 |
| run64d/shots/light/e24-s1-ssh-approval.png | 7e4364cb109c2043ba9ce2ab7879dc768b4f4bacbdc53c230157cfefb39f6260 |
| run64d/shots/light/e24-s1-ssh-created.png | bd4e163a5c778de1ed3ba009fd588ec86d0173226deba9b29dd2a80734723392 |
| run64d/shots/light/e24-s1-ssh-forwarded.png | ad9e5f12753032e73132583fb9ff1149e3408344ae8f812937d1c34cec02cd81 |
| run64d/shots/light/e24-s1-ssh-generating.png | 01082ac1f73f86c405bad861e6b97a09ec458585e337b58cd904aaf84eb8faf9 |
| run64d/shots/light/e24-s1-ssh-once.png | e18e7ac698a12a774b01390b6c8f8ef68e15cc65d1580a359d56fd77611671d2 |
| run64d/shots/light/e24-s1-ssh-revocation.png | 670011ce0ec4e91ec6083597f70fd8499bbc0eb6761d74d91717b8604dcbe108 |
| run64d/shots/light/e24-s1-ssh-save-error.png | 0eb2ed6f6a43cdc83016f434bfb3c3991c41cd34ae372d1e3ae43acc1114896a |
| run64d/shots/light/e24-s1-ssh-unknown-purpose.png | adf0af2de9bc1fa11d2b9620551fdc002b0981048d5b55632a4ec7adb56f8e0a |
| run64d/shots/light/e24-s1-ssh-unknown.png | 1cb2e89942011b8133067a49372cf029d92d5b1be4bb12c34043dbec2ac41940 |
| run64d/shots/light/e5-s12-detail-long-title.png | 41662bd9590e9bcace0e51105e1cf542fbdb87c00a28a07a4980a3e869d7ad20 |
| run64d/shots/light/e5-s12-dialog-three-lines.png | 44d6e23567840701307192733e759ee34e7fd0241f0e4cfb30eac0884a4c20f1 |
| run64d/shots/light/e5-s12-help-three-lines.png | ac1f5e09cd66fb45d5cf6363c08372f6bd25cfc2a149b8ff049f3264c45fef81 |
| run64d/shots/light/e5-s12-organize-expires-off.png | 54b236cf2964ee8d3d0604c524eb3d08ecc7f070d6e43dc75b158996cae0a632 |
| run64d/shots/light/e5-s12-organize-expires-on.png | a2a8fc4c2a28ffe178bfd74027d5856c68547ebe38be193b2fae90d50f43f4cc |
| run64d/shots/light/e5-s12-sharing-two-line-path.png | 3527ed90380d7706df1dbcbc5542609a3a1806556bb48442c21758d8b765672a |
| run64d/shots/light/e7-s4-group-question.png | ee53bc1dba193d4f434f3bc809e35f2cfbbdf332d4fbba16722e02e2984b9bfc |
| run64d/shots/light/e7-s4-unlock-panel.png | 81c3dfa2ba8d363bbe8b79a81dc22971c26d3df23cd5aadf543851ebbb20bb68 |
| run64d/shots/light/e7-s4-update-question.png | 9bc3c64a8c38f3b23570e7abcf94e2374b0f039d43cdd883984ce28505ee4d8d |
| run64d/shots/light/e7-s4-vault-picker.png | b5db348501a19547df72f6daecaba32f5215167d1fd771d7857965cb56c4df4a |
| run64d/shots/light/e7-s5-exclude-notice.png | 7ff32683df70c1ddf83092865a90865c64964c2e33d3d12ac528995f26c050cb |
| run64d/shots/light/e7-s5-overwrite-question.png | 7effe19056349b6fc1cd9fbeffb16f8f9351b1f66e0f3919b2f5d2d3591dfb19 |
| run64d/shots/light/e7-s5-panel-group-question.png | 1c7503bb5b0c15da60b5462b1405403ec345e5e023035eb3bae1275b27c7798f |
| run64d/shots/light/e7-s5-panel-vault-picker.png | f693cc5f85455ef95102a61f0da491390e494d78b89d04d1441305cdb27041c2 |
| run64d/shots/light/e7-s5-placement-entry.png | a7ca0cacb159e790d4e0436ad21f97d302696c74f4760be6d24f826aaad52985 |
| run64d/shots/light/e7-s5-placement-vault.png | f23727e3312bf3b35d3b8b7035dbab7f976305216fa2662b136ad0cdae04167a |
| run64d/shots/light/e7-s5-verify-panel-busy.png | 256b1cdc6616f28c3823cd91c2aadd720f9aad068a1781c7744d6bd8b2a3159f |
| run64d/shots/light/e7-s5-verify-panel-touch.png | 02d449f0e676a063bb41678daea3da3aefe2c3e4409f4faf2e75824fb4edcf08 |
| run64d/shots/light/e7-s5-verify-panel-wrong.png | 114612a3bfc5ea968a8f2374c52e7a98c2435a0c5db550adea4ac8cb05e2a360 |
| run64d/shots/light/e7-s5-verify-panel.png | e52a0303861e1b530124fa1d03ca50521a9ac9e9a235faf2bd73f0714b83cc1b |
| run64d/shots/light/editor-editor-advanced.png | 9d1e2a29b95224ca3cdda570960e555e319269b3e62e25d1c4ef218f077884c8 |
| run64d/shots/light/editor-editor-auto-type.png | aafe9a2dae92495b6e7f607bbe7c788946d975c74555fe93c95f281435fddb94 |
| run64d/shots/light/editor-editor-browser.png | 4ec9c53a755c99a5822fe377a782e7ca5710156ba7f76d96cda4a36bb4a5af4d |
| run64d/shots/light/editor-editor-entry.png | 22f9217d7e619e76a6ba3f92408786d4d968043c3ab64d4048cf5366bc9a5da0 |
| run64d/shots/light/editor-editor-history.png | 1fe9dd33dd10b04653676e72a29f40ae754dd44e26f15ee1998216f867d5fda6 |
| run64d/shots/light/editor-editor-icon.png | 06537a9cdeebbb5a812c444155eec766fccb618dd40d11b1cf9673fbc9982871 |
| run64d/shots/light/editor-editor-properties.png | 497775ecf5da7d32eeec62b8d498735c14a235bcc3a3812a0f57e6a7102e7f8f |
| run64d/shots/light/editor-editor-ssh-agent.png | d761443441fd0080e1899a9892b797df87205a220ee1b8ce6d31c78dd1ada41a |
| run64d/shots/light/editor-new-entry.png | d3a34c447932cfe03b817c01afddb4d0bcdec59977ec6b2331e654b29f015f0c |
| run64d/shots/light/generator-generator-in-the-window.png | 798186ecfdaf94d45c272956b624d017c0f1ea7205394f91898b0f965c9e2de9 |
| run64d/shots/light/generator-passphrase.png | e4fc3bdfbc6624e9c46cb901e5efb116a915dab7dd663dd73ca15e4bec874cf0 |
| run64d/shots/light/generator-password.png | 6672ddf8d6f40ed20fefad3df928f307c18f8fbd540634e1d9b2aaf72224c6ff |
| run64d/shots/light/lock-locked-password-key-file-security-key.png | f306b37caaba9f454c4bf7ed4abcc5334cb012562ba57d7d62b7f6ca93e10597 |
| run64d/shots/light/lock-locked-touch-id.png | ca5e0a770ef02ad69ef8dc16c6d474490262e7e97d8aef0e147a1ac14e848c43 |
| run64d/shots/light/lock-locked-vault-switcher.png | 19314c4ef0dff07e341d0543c1d460adbd8e0cca87ea99161f12afe46016fc72 |
| run64d/shots/light/lock-still-downloading.png | 56df59661e24aa471ba214cc6ebcda9895cd9fd9ce4ce0d9ce200b7461717300 |
| run64d/shots/light/lock-welcome.png | 7c2ad2765517ef469a6cc9ed0c7e341d1bc3574b70afb6ca15e8ef534a8c8dea |
| run64d/shots/light/main-main-window-dark.png | 2fbcf47cf1e3764f7d638572db989b129b50153c6dda7fb43fc9c39f210a31b5 |
| run64d/shots/light/main-main-window-light.png | 2081df7af7e302064dad0e6f506d0a438a8a5f2f0af4a8ba6bcb914becbe0fd8 |
| run64d/shots/light/menubar-auto-type-picker.png | f27c6a6f0455311970da88d265b518f1f653a2535026fc356f642eaf9b0f1419 |
| run64d/shots/light/menubar-menu-bar-icon.png | 8427bcfa5019737d6c17e05d3c085209085f4fccc6781cbd12dbdc61e281e8cd |
| run64d/shots/light/reports-reports-breach-check.png | 164dae6b9adbc8fe93d2b9169990979e2e5b30f8447a5160ffeaac9c0b4e4b48 |
| run64d/shots/light/reports-reports-browser.png | 2c7a491424345ec22c1376ade537e0040a6a852a5d8acd439f986af00990eae5 |
| run64d/shots/light/reports-reports-health-check.png | fb686f620e8fb6ab7ddb7edca4c60a1ac4a31f3b3f54a84439a6c9b88a495a64 |
| run64d/shots/light/reports-reports-passkeys.png | 8c11fe66957cc97cfffe2df7e7f4176dcbf546a105d2ca3b469092f5f9572344 |
| run64d/shots/light/reports-reports-statistics.png | ef9cab125e2e3faa526c5256108ef73018b591f85785c6e52db276802447db5d |
| run64d/shots/light/settings-settings-auto-type.png | baf29550aa2a8f452ac6de1f3394e9d3a0e00bf5508b212915e892ddf3b1275a |
| run64d/shots/light/settings-settings-browser-integration.png | 4076141eb2c78256c2d5d142435ff5b615a304781be4117f6dde3be39c86e2db |
| run64d/shots/light/settings-settings-general.png | 116cd2543443b056994bd6364840e10fb39da8572c62bf0c3d0cc617de85ad4f |
| run64d/shots/light/settings-settings-security.png | e4af342e53f7617d5489173e529390a81f96799a869da2841eb33bdc8782ec9a |
| run64d/shots/light/settings-settings-shortcuts.png | b79dad7565dd2c528c1930930d941c7ccbf6f8594d57464b5080cb14a741e8d5 |
| run64d/shots/light/settings-settings-ssh-agent.png | 6c55273dbecfd6530f379a2cef842600b8a30e0bcac9e47d1745331d064aad3d |
| run64d/shots/light/states-card.png | 0cecce1c8b37e2815420cefdac5ab72d910cc43da108bc7084a032d184956a9d |
| run64d/shots/light/states-copied.png | 29c65cd605dea0171990c11e8cab7626264de382d11fa9eecae413b1d5e06051 |
| run64d/shots/light/states-delete-as-a-sheet.png | b529cda736be7f829991fa225882c13ed7e7175cf6c3d39d946637f02a74eadd |
| run64d/shots/light/states-favorites-tags-open.png | abc0df968d535b7da1b6f9b24569d26b45d0c34c6b45711d1c28c49aa2064449 |
| run64d/shots/light/states-more-menu.png | 288943db4c2b844fc4bc7968500aaf6ba6ddae1e848edc3036ecaf5e2cd921bb |
| run64d/shots/light/states-needs-attention.png | b9e8c39625b14f72d1ce762947439dc199fd0fdc89199ad0c91946d6a90d747f |
| run64d/shots/light/states-new-empty-vault.png | 917f959338ce2786bd8ce1dafdb1de9bc46f3f47cefa85b5d4eff873f2ac4dae |
| run64d/shots/light/states-recycle-bin.png | a1fc88a20a615cdf767b27a922bd9c7dc9533a62c3726ccab179db0686616ecb |
| run64d/shots/light/states-search-tips.png | 0d63580515c87d510f1544507b4d5f796560aa018134faa176b33ca4bc8fbf1e |
| run64d/shots/light/states-search-with-no-result.png | 7b50c3ec45a649ad00bd507da309d7a481ca8e4b4f6d2a6b7f7b32356d9aa16a |
| run64d/shots/light/states-server-with-ssh-key.png | f0b187671ec469fb935d49c4e4d983fadad433f31a6998f21d38ecd12bcdab4e |
| run64d/shots/light/states-sort-menu.png | 391e2b0f084c709a0f4adfda7db7940f1397bb76cfdf5dc25a131c657c6e4f8a |
| run64d/shots/light/states-still-downloading.png | c746a5b7686fc3e2c0f7a44910eae870890604280e544c7562b06a4b5c04a4fa |
| run64d/shots/light/states-unsaved-changes.png | fc4e2d4b82ab2d857d11f22746c5a577718ad92aa799f67526b71c5eb66763d2 |
| run64d/shots/light/states-vault-switcher.png | 4dc8d280ae8907f07e4a5c441b5fe14632e96c1d31227aa06973a82ee36c1324 |
| run64d/shots/light/states-wi-fi.png | a76098648827cd5d296e305ac93090037f19e254f6d425a6f3848c16a98d0fb6 |
| run64d/shots/light/vault-new-vault-step-1.png | 54039ffff517432cd76a2f096c85480366d8cacf650e31cdefd422e03ad8b9cf |
| run64d/shots/light/vault-new-vault-step-2.png | 4a1e929f0cb919d76c7425b14ddf411b018056925def4509775c57c3b9f9bc73 |
| run64d/shots/light/vault-new-vault-step-3.png | 678acf6fb773d0331322497abe49e6956d6753f283ac952843f9d140dd965d37 |
| run64d/shots/light/vault-vault-settings-browser-keys.png | 023f5763c23630679abfda2d6baaa8c243631eea0fe7158635885d1ab10b1c94 |
| run64d/shots/light/vault-vault-settings-general.png | 2f1fb7e9cb2e7e8e51f07443817bc5e38cdc018aa50c3e3146830d7071f43a6b |
| run64d/shots/light/vault-vault-settings-history.png | 8c8352371630fc9a42f5021037630dda7db604e1783584e00b46a6e1b860f421 |
| run64d/shots/light/vault-vault-settings-recycle-bin.png | 783b353c4b509ee8acd75e38941ddf5465d47502aed9002d1044aa3e1e355eb7 |
| run64d/shots/light/vault-vault-settings-security.png | 5caa53fd152ac26cbb0874aaa3bfbfa1f1dbb4715ca7a40aa16035557ce19f6d |
| run64d/shots/light/w-15-banner-kinds.png | 8d1f7b2a0a0608a480ccd13a976fc24abce9be7040d643a6b255cc5fa284f8b9 |
| run64d/shots/light/w-15-larsal-settings.png | 1796b8cfd687b2a1c32939ec944bd2f3d4c2d89118cd1dde9373d9a78de6f83d |
| run64d/shots/light/w-15-list-approval.png | 040e46d0598aa9fdcafd8a6be949a9054d1550a9c188a10ccc96de93bd920907 |
| run64d/shots/light/w-15-list-banner.png | c5b8b31f97bc01f9faeec1bad6348d17b8c757f2c25243d677ac4f9ba4cc48f0 |
| run64d/shots/light/w-15-list-inside-share.png | 3f45276e0ce43ce68da32f657a2818441ee53551479d9b87a2f7f711a5d341eb |
| run64d/shots/light/w-15-messages-labels.png | e3af7c37251298877f75d040b912bb268592b7223699803b0557d54bd1cbbf76 |
| run64d/shots/light/w-15-sharing-inactive.png | 0dbc315ac24812cbc93864675aae0a026745ec80715fb72d6455f4ce31f67027 |
| run64d/shots/light/w-15-sharing-sync.png | 06b28366188858d3ea804c0f6a2d33173aaa668ff5a2f1d159e4731d5e4c3833 |
| run64d/shots/light/w-15-vault-settings.png | 1985842a6fdad1cce92dfa7b7cbfc1c9bb7c1f164b9e246fe37b6e633106ed21 |
| run64d/shots/light/w07-dialogs-browser-asks-for-an-entry-form-line.png | 91280f5da3db973e3f427784a5c7a0337794aa529d09e608158ed03f41b524b1 |
| run64d/shots/light/w07-dialogs-connect-a-browser-words.png | e5d571da31217297d10f86dd65047cf5dd8f71429a4b4b7b9fec30ad0e67f430 |

## The rulings in numbers

- **R1, F-217.** `Fonts.line` reads IBM Plex Sans's line from the font once per size: ascent and descent each rounded to a whole point, and the leading: 15 at 12 pt, 17 at 13, 18 at 14, 20 at 16, 23 at 18 (1.3 em gave 15.6, 16.9, 18.2, 20.8 and 23.4). `lineBox` adds the rest of the mockup's line height above and below each line, so each line of a 12-point box is 0.6 pt taller than before, 13 pt 0.1 shorter, 14 pt 0.2 taller, 16 pt 0.8 and 18 pt 0.4 taller; one line, two and three are n times the line height within 0.1 pt (LineBoxTests.lines: 12/16, 12/18, 12/20, 13/18, 14/20, 16/22, 18/24, five faces, run 64d). With 1.3 em back (mutant M1, run 65) LineBoxTests.lines failed 35 times (12/16, 12/18, 12/20, 13/18 and 16/22: SwiftUI rounds a fitted height up to a whole point, which hides 14/20's 0.2 and 18/24's 0.4), and so did SharedPartsShotsTests.longTitleLines (18/24), ShareSnapshotTests w-15-sharing-sync and BrowserAskTests' connect and access dialogs (14/20). Workarounds: `helpRow()` (F-214, GroupEditor.swift) is gone, and W-15's frames still pass ShareSnapshotTests (run 64d); the same-drawing workarounds in Forms.swift (the settings row's detail), NewVaultParts.swift (MarkRow) and Dialogs.swift (title and text) are `lineBox` calls now; the one in LarsalSettingsView.swift (the 12-point help, `lineSpacing(1)` and 0.5 above and below) stays: that file is E17-S4's, and it draws what `lineBox(12, 16)` draws.
- **R2, LD-943 amended, F-955.** Btn's style reads isEnabled once (`BtnDimming`, Controls.swift) and draws a disabled Btn whole at 0.55, every kind and size, light and dark (BtnLookTests.matrix, C3: each kind's and size's CSS ready fill and border, then the disabled pixels at 55 % of the ready ones against the ground, channel sums 0.55 ± 0.05). The app's own dims at FileSheet.swift:70 (.45), EditorEntryPage.swift:196, GroupEditor.swift:181 and QrViews.swift:89 and :93 (.55) are gone; a group dimmed as a whole (`dimmed`: InputBox off, BrowserVerify's busy form, the vault settings' off page) tells its Btns, which are not dimmed again (BtnLookTests.dimmedGroups). The shots say the same (the R2 table above).
- **R3, F-640.** The check box's tick is the CSS one (`.cb::after`: 2-point borders of a 9 by 5 box turned -45 degrees; CheckFieldLookTests.tick, area within 10 % of the mockup's), its and the radio's unchecked border are 1 pt of --control (uncheckedBorders), the marks sit at their rows' tops as `.cb` and `.rb` do (marksAtRowTop, an R5 fix of one line each in Forms.swift and GeneratorPanel.swift), and PlainField's text starts 2 pt in, as the browser's padding of `.inp input` (fieldTextStart). F-640's third part is measured again by Verify E7-S2's method: the app's text ink over the reference's, run 63 and run 64d equal to the digit: connect-a-browser light title and text 1.17, connect-a-browser light the Name label 1.14, connect-a-browser light the field's text 1.35, connect-a-browser light Deny 1.14, connect-a-browser light Connect 1.26, connect-a-browser dark title and text 1.24, connect-a-browser dark the Name label 1.27, connect-a-browser dark the field's text 1.48, connect-a-browser dark Deny 1.25, connect-a-browser dark Connect 1.15, browser-asks-for-an-entry light title and text 1.15, browser-asks-for-an-entry light row 1 text 1.16, browser-asks-for-an-entry light row 2 text 1.16, browser-asks-for-an-entry light the Remember label 1.19, browser-asks-for-an-entry light Deny 1.14, browser-asks-for-an-entry light Allow Selected 1.26, browser-asks-for-an-entry dark title and text 1.22, browser-asks-for-an-entry dark row 1 text 1.24, browser-asks-for-an-entry dark row 2 text 1.25, browser-asks-for-an-entry dark the Remember label 1.33, browser-asks-for-an-entry dark Deny 1.25, browser-asks-for-an-entry dark Allow Selected 1.15. It stays a known difference.
- **R4.** The proposed decisions row (proposed-LD.md) takes the empty-bin, delete-forever and Expires tests off the run-alone list; BinFolderTests holds LD-358's mechanism (red with one shared folder, mutant M6 in run 65). No time limit changed.
- **R5.** Few-line fixes in shared parts: the marks at their rows' tops (above), the detail's title on `lineBox(18, 24)` (RailView.swift, in place of a 24-point minimum: a long title's three lines are 72 pt, as the mockup's, not 69; SharedPartsShotsTests.longTitleLines). Every other difference a frame shows was decided by another row (named in the table of the frames that fail at the base) or is a findings row for part 2 (the open list).

## The open list

Every difference that stays open after this part, with its row and where it goes.

| Item | Row | Goes to |
|---|---|---|
| Show as QR Code beside each password and in the More menu (14 manifest frames; the table of the frames that fail at the base) | LD-337 (1) | the owner's proposal review (LD-363) |
| dialogs-wi-fi-as-qr draws the QR pop-up's "cannot be shared" state | new findings row | part 2 |
| Sync in the settings and vault settings sidebars, the colour and icon line (6 settings frames, vault-vault-settings-general) | SYN-03, MOD-12 (SF-12) | the owner's proposal review (LD-363) |
| The SSH Agent page (settings-settings-ssh-agent) | INT-06.38 | the owner's proposal review (LD-363) |
| The second website row (editor-editor-entry) | INT-03.18 | the owner's proposal review (LD-363) |
| Add… on the unused Security key row (vault-vault-settings-security) | W-19 | the owner's proposal review (LD-363) |
| Strings the tree reads in one element (reports-reports-health-check, -statistics, -passkeys; dialogs-create-key-file dark) and the vault switcher's behind frame | new findings rows | part 2 |
| states-server-with-ssh-key dark: another flow's status line | new findings row | part 2 |
| E22 and E23 frames whose disabled Btn is now 0.55 against the proposal's .45 | one new findings row each (R2) | the owner's proposal review (LD-363) |
| Disabled controls that are not Btns keep the ready look beside dimmed Btns: editor-editor-history's Delete version (an IconButton), the settings' Back and Forward arrows, Less and More (settings-settings-security, vault-vault-settings-recycle-bin), New Vault's Cipher and Key derivation pickers, Check with a downloaded list instead (a LinkAction), Use Touch ID | new findings row (R2) | part 2 |
| A later story's control (`later`, a disabled Btn) now draws at 0.55 where the locked mockup draws it ready (dims.py, light / dark): Type login (Later.autoType; RailView.swift:99; mockup.js:259) 0.549 to 0.55 in generator-generator-in-the-window, main-main-window-dark, main-main-window-light, states-copied, states-favorites-tags-open, states-needs-attention, states-search-tips, states-unsaved-changes, behind the sheet or menu of states-vault-switcher, states-delete-as-a-sheet and the state states-still-downloading, in the proposal frames e16-s8-main-status, w-15-list-banner and w-15-list-inside-share, and in R6's e5-s12-detail-long-title; Load key (Later.sshAgent; RailView.swift:97; mockup.js:259) in states-server-with-ssh-key 0.548 / 0.55; Copy public key (Later.sshAgent; EditorMorePages.swift:192-197; mockup.js:409) in editor-editor-ssh-agent 0.549 / 0.55; Add window (Later.autoTypeWindows; EditorPages.swift:350-355; mockup.js:389) in editor-editor-auto-type 0.549 / 0.55; Change (LarsalSettingsWaits.autoType; LarsalSettingsMorePages.swift:22-27; mockup.js:519) in settings-settings-auto-type 0.541 / 0.553; New Entry (Later.editor; WelcomeView.swift:161-166; mockup.js:323) in states-new-empty-vault 0.548 / 0.549, whose `later` is stale since the editor landed (a Low row) | LD-943 amended (R2); new findings row | part 2; each ends when its story lands (Auto-Type: Type login, Add window, Change; the SSH agent: Load key, Copy public key), New Entry with its Low row |
| editor-editor-history: Show and Restore on the current version's row are disabled (EditorMorePages.swift:377-389, `row.index == nil`) and now draw at 0.55 (Show 0.548 / 0.55, Restore 0.549 / 0.55, light / dark), where the mockup draws them ready on every row (mockup.js:426) | MOD-03.12 (Show, Restore and Delete only for history rows, never for the current row: a card's words over the mockup's); new findings row | part 2, then the owner's proposal review (LD-363) |
| Landed proposal frames that fail checks 1 to 5 (the table of the proposal frames) | LD-268, LD-479 and each family's row | the owner's proposal review (LD-363) |
| F-640's third part: the app's text 14 to 48 % darker | F-640 | part 2 (known difference) |
| Landed proposal frames whose image size differs from the proposal's | LD-479, LD-363 | the owner's proposal review (LD-363) |
| Focus ring and Tab order on a real key window (check 7) | LD-169 | W-08 |
| AT-K05: the app matches Option A, or each difference is approved by the owner | AT-K05 | part 2 |
