# Larsal icon rounds

| Round | Date | File | Result |
|---|---|---|---|
| 1 | 2026-12-04 | round-1/concepts.html | Rejected ("nowhere near it"). Six mascots built on a prop or joke. |
| 2 | 2026-12-04 | round-2/concepts.html | Stopped: the owner asked to settle the idea first, no faces. |
| 3 | 2026-12-04 | round-3/silhouettes.html | Four shell shapes in black and white, then the owner ran prompt 1b in an image tool. Picked the spiral; its realistic look was generic and its colours wrong. |
| 4 | 2026-12-04 | round-4/marks.html | The owner picked A, Chambers. |
| Final | 2026-12-04 | final/AppIcon.icon | Chambers built as an Icon Composer file: background, shell and pearl layers. Shown in every look (final/review/). |
| 5 | 2026-12-04 | round-5/lock-ideas.html | The owner asked to try the shell with a lock or key: A Keyhole Pearl, B Shell Key, C Shell Lock, D Dial, plus an image-tool prompt (round-5/image-prompt.md). The owner liked none, and found the spiral itself too generic. |
| 6 | 2026-12-05 | round-6/image-prompt.md | New shapes, no spiral: six directions for the image tool (big pearl, layers, folded, cowrie, corner, its own idea). Waiting for the picture. |

Round 2 rule: one soft shape, two dot eyes (a smile at most), no props, no padlock, shield, keyhole or key.
Bright and glossy: colour pools inside the shape, a soft inner rim, a crisp outer edge. Checked at 64, 32 and 16 px and in a Dock strip.
Drawn as vectors on the 1024 macOS canvas (tile 824 at 100, corner 186), so the chosen shape becomes the icon's layers directly.

2026-12-04, after round 2: the owner stopped the faces and settled the idea first. See ../IDEA.md: a closed shell holding a pearl, no faces. Rounds 1 and 2 stay as history only.

## The final icon file

- `final/make-layers.mjs` holds the geometry and writes `final/AppIcon.icon` (icon.json, Assets/shell.svg, Assets/pearl.svg). Run: `node design/brand/icon/final/make-layers.mjs`.
- Light: Larsal teal #1b6c80 background (the system adds its soft gradient). Dark: deep teal #0c3540, and the pearl stays white.
- Checked with `actool` (compiles with no errors) and rendered with Icon Composer's `ictool` into final/review/: Light, Dark, Tinted, Clear at 256 pt, Light at 32 and 16 pt.
- The builder copies `AppIcon.icon` into the Mac app and sets CFBundleIconName = AppIcon (an E26 story).
