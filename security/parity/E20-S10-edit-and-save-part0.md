# E20-S10 part 0: Verify (WEB-04 Edit and save on the web, its ten frames and AT-M11)

- Story: E20-S10 Edit and save on the web, part 0: the card `spec/web/WEB-04-edit-and-save.md` (draft), the ten Option A frames of section `e20-s10` in `design/option-a/proposals.html` with `design/option-a/proposals/e20-s10-light.png` and `e20-s10-dark.png`, the card's row in `spec/README.md`, and the attack row AT-M11 in `plan/attacks-and-checks.md`.
- Date: 2026-12-15 (m45). Times from `/bin/date`, +0100.
- Role: Verify, one agent, private root `/private/tmp/larsal-m45v-e20s10f-0xiEkakn` (mode 0700), from a private clone of Main's candidate.
- Result: **signed with limits.** Part 0 lands as picked. The story stays **in work**: the Rust half (larsal-web's edit, merge and save) and the page follow, and they carry the card's test cases and the Checks line of `plan/epics.md`.
- Candidate: `candidate-m45` at `376ff3822c62bc3f6b8e2fecf22dba01b30915f7` (tree `9d725faf78fe5e1ca79b839dc3a2ec505cc77360`), on Main `d797610636ca62eeb7cd4a4b56a5bb81724eb01e`.

## The whole difference

| What | Commit (tree) | Paths | Proof |
|---|---|---|---|
| The approved round 3 | `97e40ea1a4570a3fe0a27db2f94914e9c50c8f57` (tree `7ba9d714239d438fe068b55f94b45b156acde595`) on base `66ad7e4c799bcf8112e12a023222fcbf4d32ed08` | 6 | `fix.patch` SHA-256 `9c191a064d02faf622b5e65d3d920f38557ffed5c28064d80c9fa1b8ba5577ad` applies to the base and gives tree `7ba9d714`; the bundle (`4cc42907…`) holds that head with that tree, and `git diff --binary` base to head hashes to the patch's SHA-256. The source seal (`a4fdd7b7…`) and Checker 1's seal (`6bafd983…`, three copies equal) name the same head and tree. |
| E20-S10's pick | `8e7648f5fdfc4302490fdca3d454564ab0076ee3` (tree `ac86b475`), parent `d3751e91` | 6: `design/option-a/proposals.html`, the two PNGs (new), `plan/attacks-and-checks.md`, `spec/README.md`, `spec/web/WEB-04-edit-and-save.md` (new) | Exactly the approved paths. On each the pick's parent holds the base's blob, and the pick gives the approved blob: `036c81b4`, `99121d1e`, `c15819e7`, `abf0a47f`, `c667298f`, `d11a348a`. The line check of `pick_patch.py` (the changed lines as a multiset per path) is equal on all six. No other m45 commit touches these paths, and nothing touched them between the base and Main `d797610`. |
| The lead's word fix | `287ef744069a3f92edf811e540fe6cd6daf5dd33` (tree `24d367b1`), parent `f9dc7a7a` | 1: WEB-04 | `e20s10f-lead-words.patch` SHA-256 `90395f2287c96f43f3b2d96c9066dc48c17b49bcddd1856d505bb75f9b9d186d` (equal in `builds/records-m45` and `builds/e20s10f/r3`) applies to the parent and gives the commit's tree. Words only: it answers Checker 1's C1-36 to C1-45 (judged below). WEB-04's blob at the top: `2bba930e`. |
| The tables | `376ff3822c62bc3f6b8e2fecf22dba01b30915f7` | 2: `scripts/guarded/tables/pins.json`, `routes.json` | No pinned path lies in `spec/`, `plan/`, `design/` or `security/`, so this part moves no pin. 69 rows, the same keys; every moved pin equals the tree at the top and belongs to a path an m45 pick changed; `reviewed_commit` moved to `287ef744`; no grant added or widened. `routes.json` adds two routes of E20-S5 and moves one of E20-S7, each equal to its target file. `programs.json`, `needs.json` and `native-expected.txt` (`633 19`) unchanged. |

All nine m45 commits: author and committer the owner, no trailer lines, no tool or agent names.

Locked files unchanged from the base to the top: `design/option-a/mockup.html`, `mockup.js`, `app.css`, `extension/manifest.json`, `design/option-a/BUILD-AND-VERIFY.md`. In `design/`, only the pick's three files changed.

## The run of record

The lead's run facts (`builds/m45-verify/run-facts.txt`, SHA-256 `5812aa43…`, first line `RUN PASSED`). Verify read each part's files in its root and in the lead's copies (`builds/m45-run/part1` to `part3`): every copy equals its root file byte for byte.

| Part | Root | Steps | Result | Time (owner cap 3,540 s) | Baseline (`test-names-1bf6717.json`, `8954d89c…`) |
|---|---|---|---|---|---|
| 1 of 3 | `/private/tmp/larsal-gc-376ff38-DA5y` | static | Overall PASS (only static); 19 of 19 steps; names PASS, 12,871 files | 971.0 s, hold 0.0 s | 0 compared |
| 2 of 3 | `/private/tmp/larsal-gc-376ff38-8Fe3` | rust | Overall PASS (only rust); 6,532 passed, 0 failed, 178 ignored, 209 of 209 programs; 3 ignored tests run alone, 3 passed | 2,195.3 s, hold 0.0 s | 6,607 compared, 0 lost, 0 newly ignored, 1 waived, 104 new |
| 3 of 3 | `/private/tmp/larsal-gc-376ff38-Tssa` | native, docs, fuzz | Overall PASS (only native,docs,fuzz); Swift 633 of 633 (log, bundle and database agree); APP-09 19 of 19; docs 26 passed; fuzz 45 routes, all exit 0, fewest runs 1,156 | 1,419.6 s, hold 90.0 s | 678 compared, 0 lost, 0 newly ignored, 0 waived, 0 new |

- Each part names commit `376ff382` and tree `9d725faf`, ran exactly its own steps, and its 23 tool files equal `scripts/guarded` at the commit. Custody changed 0 (19 executables, 23 tool files), tool drift none, grants 69 read and 0 withheld, failures none, new crash reports none.
- The chain: part 2 names part 1 by its `run.json` (`e845cd1d…`) and `summary.json` (`48a26892…`); part 3 names part 1 the same way and part 2 by `run.json` `cffbcff2…` and `summary.json` `dcbd95ed…`. Each SHA-256 equals the file in the root.
- Swift 633 and APP-09 19 equal `native-expected.txt`; the 45 fuzz targets that ran are the 45 of `routes.json`, the same set.
- The one waived name, in part 2: `rust:workspace:larsal-web/deps::e20_s3_b14_larsal_web_names_four_crates`, E20-S8b's rename (`waivers-m45.json`, 1 row, `4cf9ab76…`). Not this story's. None of the 104 new names is this story's (it adds no test).

## The story's tests

Part 0 is documents and pictures. It changes no crate, so no Rust program is its own, and it adds no Swift test (the Swift count does not move). The tests that read its files were all green in the run:

| Test | Part | Reads | Result |
|---|---|---|---|
| `larsal_ffi::e13s8::promise::e13s8_c1_09_r9_promise_places_match_the_table` | 2 (sync lane) | `design/option-a/proposals.html`: every line that holds one of the 16 promise phrases must be a row of `promise.tsv` | ok. Verify's scan of lines 1501 to 1726 (the `e20-s10` section and the end of the file): 0 of the 16 phrases. |
| `BrowserRequestTests` (6 tests) | 3 | `proposals.html`, section `e7-s4` (unchanged) | 6 ok |
| `web02::web02_12_t12_the_page_says_the_cards_words` | 2 | WEB-01 to WEB-03 only | ok |
| The name guard | 1 | the whole tree at the top | PASS, 12,871 files |

## The Checks line (plan/epics.md), one by one

| Check | Where the card puts it | Status |
|---|---|---|
| A web edit and a Mac edit of one vault at once both survive | WEB-04.4, WEB-04.5; T04, T05 | Written and modelled (Checker 1's model, 60,000 runs, 0 broken). Carried to the Rust half and the page. |
| A deletion stays deleted (E15-S2) | WEB-04.7; T10 | Carried to the Rust half. |
| Endless 412 gives 3 tries, then a plain error | WEB-04.5; T06 | Carried to the Rust half and the page. |
| A rolled-back server version is refused | WEB-04.5; T07, T22 | Carried to the Rust half. |
| New vaults, KDF changes, imports, exports and attachment saves are not offered | WEB-04.1 | Carried to the page. |
| The size of `vault.wasm` before and after is in the report | T17 | Carried: part 0 does not change `vault.wasm`. |
| Two Checkers | | Part 0 had one Checker (round 3's Checker 1). The second belongs to the parts with code. |

## The brief's seven points, answered by Verify

1. **True to the other cards.** WEB-04 cites WEB-02.12 and SYN-04.13 of the cards that changed after its base; neither rule changed (the changes are WEB-02.1, .3, .4, .11 and SYN-04.4's flag, E20-S4 in m44). WEB-01's m45 change (E20-S8a: `MSG-WEB-DATE-INVALID` on the `entry` state) agrees with WEB-04.13's `entry` row, which follows WEB-01.23. WEB-04.14 lists every other card that must change when the code lands, now with the lock (C1-45).
2. **True to the code.** larsal-core's merge, edit and recycle code, larsal-format and larsal-sync's `sync.rs` did not change between the base and the top, so Checker 1's reading at the base holds. What changed is outside the card's paths: `history::otp_field` made public for the view, wasm build switches in `lib.rs`, and larsal-sync's sign-in and approvals (`account.rs`, `approval.rs`, `client.rs`), none in an upload, `If-Match` or 412 path.
3. **The attacker's view.** AT-M11 names the server's and the page code's tricks and what must hold. Checker 1's model kept every promise in 60,000 runs and in 4 times 30,000 runs with wrong clocks. The secrets: see below.
4. **Complete for a Builder.** Each operation has its input, reply, kept state and statuses; each state its messages and keys. Checker 1's round 3 found ten gaps (C1-36 to C1-45); the lead's fix closed each. Nothing open blocks the Rust half.
5. **The words.** Verify's word check at the top (Checker 1's tools, paths changed only): 180 messages, 25 states, 0 missing words, 10 frames, 24 sections, the last `e20-s10`, WEB-04's 39 messages all drawn, 463 texts, 0 errors. No em dash or en dash in WEB-04, the `e20-s10` section or AT-M11. Names: the guard passed on the top tree.
6. **The frames.** The committed PNGs equal the lead's render of round 3 (`proof/render-r5`) byte for byte (light `bd02168b…`, dark `7b19273b…`), and its inputs are unchanged at the top (`proposals.html`, `spec/README.md`, the PNGs); its run-end check passed. Verify did not render again (Limits).
7. **Clean.** Identities and trailers as above; the base's tests that read these files are green in the run; the locked files are unchanged; the name guard passed.

## Secrets (the papers have no Checker 2: Verify answers)

- **What this part holds:** no code, so no secret. WEB-04.10 decides what the Rust half keeps.
- **Where each secret lives then:** the identity private key in larsal-web's session from `account_unlock` until `lock`, used by `change_seal` and `device_sign` (`device_sign` once per `recovery_sign`; a second call gives status 7). Today the key is kept only during a kit's add (`signer: Option<SecretBytes>` in `ops/signin.rs`). The open vault's credentials (master password and key-file part) until another vault opens or the lock. Neither crosses to the page's JavaScript (WEB-01.5).
- **What wipes them:** wiping types on drop; `lock` replaces the whole session with a new one (`*s = Session::default()` in `ops.rs`).
- **Which crate does the crypto:** each save derives the key anew with a fresh salt through larsal-format's save (CRY-03); ciphers, hashes and random numbers only through larsal-crypto.
- **Judgement:** keeping the identity key for the whole unlock widens its time in memory. It is the same class as the open vault's keys that browse already keeps. The card says so plainly. The Rust half must prove the wipe at the lock, status 7 on a second `device_sign`, and that no operation signs bytes the user did not make (AT-M11).

## Mutants

| Mutant (Checker 1's table, model of WEB-04 round 3) | Checker 1's result (30,000 runs each) | Verify |
|---|---|---|
| `putback_no_condition`: a put-back field returns without its condition | red: 95 runs broke a promise | not run |
| `before_is_opening` | red: 11 | not run |
| `drop_forgets_end`: `change_drop` forgets an open end | red: 344 | not run |
| `refused_copy_ends` | red: 221 | not run |
| `same_with_open_end` | red: 18 | not run |
| `loss_by_changes` | red: 13,658 | not run |
| `own_counts`: the page counts its own files | red: 6,611 | not run |
| P1 (Verify's own, Rust): one promise phrase put into the `e20-s10` section; `e13s8_c1_09_r9_promise_places_match_the_table` must fail | | not run |

Why not run: the owner's power rule and the queue. Verify queued the model mutants, the render and P1 through the side lane at 16:21. The lane kept them behind older waiting steps (its log: "an older step waits first"), and the Mac ran on battery the whole time, from 25% down to 18% and falling, below the 40% the lane needs for a heavy step. None started. Verify stopped its three waiting jobs at 16:34, by their own PIDs, before sealing. Verify's copy of the model (`model.py`, `2758caa0…`) is the file Checker 1 sealed, so its results stand for the card as written.

## Checker notes judged

Round 3's Checker 1 approved the exact candidate with ten notes, none blocking. Each is closed by the lead's word fix `287ef744`; Verify read the word diff and agrees with each closure. No row.

| Note | Severity | Closed by |
|---|---|---|
| C1-36 status 7 for a move to the bin of an entry others reference | Medium | Status 7 only for a delete for good; a move to the bin is made all the same (MOD-04.6); T10 adds the referenced entry. |
| C1-37 a refused copy and a 200 with the held version untested | Low | T15 (the server serves the page's own file: Saved, no second `PUT`, no lock) and T09 (e). |
| C1-38 the same text in two places reads two ways | Low | One rule: the same text changes nothing only when no other device set the field since; else it goes on top; T09 (d). |
| C1-39 `vault_update`'s reply unclear | Low | It names WEB-04.5 step 4's mark as it stands after this copy, and when that mark ends. |
| C1-40 an older state with a newer change on top | Low | Named as a limit in the edge cases: the next save that changes something sends it; a save with nothing changed, or a lock before, does not. |
| C1-41 no message after an unclear save, then Cancel or Discard | Low | WEB-04.8 and the `browse` row: `MSG-WEB-MAYBE-SAVED`; T09 (g). |
| C1-42 a settled delete outlives a read that opens nothing | nit | `change_drop` also after such a read; the kept delete ends at the next `change_make` or `change_drop`. |
| C1-43 the slow line's limit not in the card | nit | Edge case: over 60 MiB at 0.5 MiB/s each save ends unclear; make the change on the Mac. |
| C1-44 an own discarded try counted as another device's | nit | It counts as the other device's version once that device has taken it in. |
| C1-45 WEB-04.14 misses the lock | nit | WEB-04.14's new item: WEB-01.17's Lock button and step 5, WEB-01.4's rows for statuses 2 and 3. |

Rounds 1 (20 notes) and 2 (15 notes) are closed in the card; Verify agrees with the lead's rows (d) and (e). The lead's E20-S10 block of `builds/records-m45/lead-rows.md` stands as written.

## Open and carried rows

- Two findings rows open (proposed rows): Medium, larsal-core stamps a change with a clock that is behind (C1-27), open to a larsal-core story before the public release; Low, deleted history items come back through the merge, open for the lead. Nothing Critical or High is open.
- Eight decision rows (proposed rows), as round 3 wrote them.
- Card words: none now; WEB-04.14's list waits for the code.
- Carried to the Rust half and the page: the card's test cases T01 to T24, the Checks line, `vault.wasm`'s size (T17), the second Checker, and Verify's mutants and render.

## Verify's own notes (records, none of them this story's, none blocking)

1. The lead's note says the waiver file has no row. `waivers-m45.json` holds one (E20-S8b's rename), and part 2 used it (1 waived). Row 8 of the lead's rows says both 0 waived and 1 waived. The facts: parts 1 and 3 waived 0, part 2 waived 1.
2. `builds/records-m45` has no `picks-check.txt`. Verify ran the pick's line check itself (above).
3. The m45 review text in `pins.json` calls every pick a three-way pick. Some were same-context picks. Words only.

## Limits

1. Part 0 is a card and pictures: its rules are proven by the Rust half and the page, not here.
2. Verify ran no mutant and no render (the power rule, above). The proof for both is Checker 1's sealed model results and the lead's sealed render, whose inputs are unchanged.
3. Verify did not look at the frames' pictures at full size; it relied on the byte equality with the checked render and on the word check.
4. One Checker for this part, as planned for part 0.
5. The run of record is the lead's; Verify read its files and did not run it again.

## Evidence

| File | What | SHA-256 |
|---|---|---|
| `larsal-checkpoints/resume-2026-11-06/builds/m45-verify/run-facts.txt` | the lead's run facts | `5812aa43cb61599d9b98ddf15b6b448b838059d9cdfc70021eb60acbba7257b0` |
| `larsal-checkpoints/resume-2026-11-06/builds/m45-verify/note.txt` | the lead's note | `f6890428d56654b4636dafd115c9da96812821697928c7f51b5d7328f4458dbe` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s10f/r3/fix.patch` | round 3's patch | `9c191a064d02faf622b5e65d3d920f38557ffed5c28064d80c9fa1b8ba5577ad` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s10f/r3/e20s10f-r3.bundle` | round 3's bundle | `4cc429072c3c94ec67d1e2b8521916f7584d7486c6d62f886001b204ecbd31aa` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s10f/r3/source-seal.json` | the source seal | `a4fdd7b7f5b5535446ff16c757018c893cbc3790f777ac7c241dbc874925c3bc` |
| `larsal-checkpoints/resume-2026-11-06/builds/e20s10f/r3/c1/FINAL-SEAL.json` | Checker 1's seal | `6bafd9831485de4d85c46814e59d1ef8f76af51195d6f59b4e27a22634ba4153` |
| `larsal-checkpoints/resume-2026-11-06/builds/records-m45/e20s10f-lead-words.patch` | the lead's word fix | `90395f2287c96f43f3b2d96c9066dc48c17b49bcddd1856d505bb75f9b9d186d` |
| `larsal-checkpoints/resume-2026-11-06/builds/records-m45/waivers-m45.json` | the waivers | `4cf9ab76c2158015a1be89f9e4900f32a4d290ea9721fda51d86ce445d07415a` |
| `larsal-checkpoints/resume-2026-11-06/test-names-1bf6717.json` | the baseline | `8954d89c8d9ef396d4f2d6e1a57af530fc0e4541e1c4235199bd4d838a572a38` |
| `larsal-checkpoints/resume-2026-11-06/builds/records-m45/lead-rows.md` | the lead's rows | `1764405bc82cf994c0eca584603f722c94f22789309f463d6055f314034fed40` |
| `larsal-checkpoints/resume-2026-11-06/builds/m45-run/part1/run.json` | the lead's copy, part1 | `e845cd1dacfb97c9207c6233917d1fab8990a5ed7a0ef8dff32f4e9d9cf2baf2` |
| `larsal-checkpoints/resume-2026-11-06/builds/m45-run/part1/summary.json` | the lead's copy, part1 | `48a268921cd24ba9f13b64b09b6716b7b9f0055334bac0090ec63d9f72a658c7` |
| `larsal-checkpoints/resume-2026-11-06/builds/m45-run/part1/summary.txt` | the lead's copy, part1 | `df7f3c110691ef67cef90a2e0a98ee16ac4df0904f61861e0539a70faae5644b` |
| `larsal-checkpoints/resume-2026-11-06/builds/m45-run/part1/test-names.json` | the lead's copy, part1 | `0d580602f9116c3aa6c7efc0641dc7eb2e5c6cadda1f83d148806fe326371a14` |
| `larsal-checkpoints/resume-2026-11-06/builds/m45-run/part2/run.json` | the lead's copy, part2 | `cffbcff28c9bac193e82a2ba197f3873e58a6434df4fa479994a7eed95f5547f` |
| `larsal-checkpoints/resume-2026-11-06/builds/m45-run/part2/summary.json` | the lead's copy, part2 | `dcbd95edc775e43ac20e37acff9fe1e9761e0410df51dd1236922971e4e834e1` |
| `larsal-checkpoints/resume-2026-11-06/builds/m45-run/part2/summary.txt` | the lead's copy, part2 | `700c6926454a6ab61a0192ef38805e0d801e4df93528a3e2af7531ac600358da` |
| `larsal-checkpoints/resume-2026-11-06/builds/m45-run/part2/test-names.json` | the lead's copy, part2 | `8259924498867c1b099368279515f5d8e85681ebe436a6fceeca266b7c8a2bf3` |
| `larsal-checkpoints/resume-2026-11-06/builds/m45-run/part3/run.json` | the lead's copy, part3 | `cf5a24d73427959c8dc60cbcca6f4d1d9bf7389825db22cfa3611f51dbf1b4da` |
| `larsal-checkpoints/resume-2026-11-06/builds/m45-run/part3/summary.json` | the lead's copy, part3 | `91c492402e5e68eb9685a5dc420fafdd869c812a104c0fcfd621e5363d7ab7f1` |
| `larsal-checkpoints/resume-2026-11-06/builds/m45-run/part3/summary.txt` | the lead's copy, part3 | `21568577acad46a5e8cdaedcea25ff154b76d7f05cfc6c6ebb3e28fcdda9b4c0` |
| `larsal-checkpoints/resume-2026-11-06/builds/m45-run/part3/test-names.json` | the lead's copy, part3 | `eadac6429bf389ce5027514b129d63ac9966c90aaf281191b80bb4cb26c496f0` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/00-start.txt` | Verify's proof | `4ace190d29814853f7d83b811deb379c4b1972d39d47e05bd774219937adfcc5` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/01-identity.txt` | Verify's proof | `42e1d32117f5c42bb8a36645df345f3b59a4038f182da6fe75847d341e7ab55f` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/01-log.txt` | Verify's proof | `77bda8feba262dd864ac61b0aee3f4db84efa6fb603e8aa5ddf16e470d67eb88` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/02-patch-tree.txt` | Verify's proof | `cd81322ef53ccd839395f5321c40f45be41bcd9bff7cfa9395b4da2459382c89` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/03-seals.txt` | Verify's proof | `b95cd41a631482e450ce8bd26bf25b8997f5ec660040ce769ca061489ce4ff9e` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/04-pick.txt` | Verify's proof | `54de0766d716c12a6edaa8343e751e2e5d4ea9d24d49b72d030c7eeca67be8ac` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/05-leadfix.txt` | Verify's proof | `f52591acd3a5451e71244e0d10726fce454d9d9176a6e1d40516d118cd353b61` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/06-others.txt` | Verify's proof | `d5431699f8ab78128f79ca7dd6b4b273b248f280980c618e94fa72e52cf21ce1` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/07-frames-saved.txt` | Verify's proof | `50847c37859d00f8748460a7b487410d5834105556b5f3512fb72d2cc2861025` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/08-check-diff.txt` | Verify's proof | `6b3656a6f0da13c458dde78952c8ba0e9d2a5e4b06a625a41b265b150f72c579` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/08-copied-inputs.sha256` | Verify's proof | `2b03d6f35add3c7a65568f5b08f5942508f4825a9c0951542cb7d52f859769f8` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/08-render-diff.txt` | Verify's proof | `96fda60cc7cab78e91df62a5bed9010400057fb9810d38fa9afc9816c84e9281` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/08-tools-after.sha256` | Verify's proof | `ee4a93ad9c7f4f458a946e90f84f93bb6ba960a8e081a230429738e03888856c` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/08-tools-diff.txt` | Verify's proof | `0cbf91997cdc917e9964610d2a525f43c941c1e58e4fda6b5d5e3156c5474da7` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/09-words-top.txt` | Verify's proof | `f30cc11b1fcd6c97d9a8b5a82ad67486c585aea2cab243ef3397543e1e882ca1` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/10-tables.txt` | Verify's proof | `e1cc44da490f9ea9e7fffde4b11d94b8b37ad7601fa2b208bf90d578954b47f1` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/11-part1.txt` | Verify's proof | `95a3a503bc22775faf31c307714633782657dc90d81b0f928a123c0d2661d598` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/12-cited-code.txt` | Verify's proof | `d9024cdefdeaffdfd3adef4396442e5368221c9a5b9ff73ca0cbc130af324f12` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/13-run-of-record.txt` | Verify's proof | `62404bbb4450482eef735329664b7b383d634a2fa6148f97fde010bf52b975eb` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/13b-native-fuzz.txt` | Verify's proof | `e5bd7094d440f70ed8a8fd15e8edb858063e61ae05e9b1b2d1a50323c99f81d9` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/14-readers.txt` | Verify's proof | `7599afa79bdfd8931262b88de90853c829cc29ebcce161fde57a5a419d82790a` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/15-promise-scan.txt` | Verify's proof | `608470fdcf0d140774bd298d8898c430d69f860cbcd1fbf81e0f1e9abcf8c052` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/16-other-cards.txt` | Verify's proof | `885141c5ff7bd986f1ec229cb2dfbf7473bd2eb4eb43306c4e9db66eb1d32555` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/17-core-changes.txt` | Verify's proof | `6efdb1df8fba99de7e7e888f7a46ae0356fbb6f6b4d2dc9ebed5bfba14f61710` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/18-side-stopped.txt` | Verify's proof | `4fd85bacfda03cdc863514529975e687e58de3c38f3b34aa474509c82eeb353f` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/side-h1.log` | Verify's proof | `f7f0b7807cfafcaafb1b06228458e8cb1e2661d493edb9f96fa43c27e43999f6` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/side-h2.log` | Verify's proof | `74937b5ae3739f2d4eafb329217952eaa6db7c1a856df1c821a80e03ca2c82a2` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof/side-h3.log` | Verify's proof | `7e594aec1c7fafaf538b21bc4a5fab13a907400d424842f1b2cccc3e22b6040f` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/modules/model.py` | Verify's tool | `2758caa072f173cecb93faccecdedfcf729dc141c6357ce3a07d0a0dbb1df547` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/modules/directed2.py` | Verify's tool | `37e5fc45f25728ad866533a421353d88dcaee7d8ac29b21e61fcbceb87df4d23` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/tools/runcheck.py` | Verify's tool | `e6c195928b48f1d409369821781b08f2e420519b4035caf5111e1fba203f2e8c` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/tools/check.sh` | Verify's tool | `38c76f35b4627d2ffc03b2399c77370a7bb5ed22ecbd4086edb98da1f3669ea3` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/tools/words.py` | Verify's tool | `f4fe2c0bd3489bef6edb52208bd8b550d5477a462763e740117e24cd9a583f95` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/tools/check_words.py` | Verify's tool | `6568cd3792afe84f2b9f7b6abd9b67798ff794e1d79b8eae918d48a59c20e1ba` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/tools/run-frames.js` | Verify's tool | `7dbda359fcb3583ea04e8d6210a7ae28d904f550afffb424e949792c888105ca` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/tools/render.py` | Verify's tool | `a390bb2fc9d41ac370a3503253c7b2611626821b8612dd07261a486e0a365cb1` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/profiles/compile.sb` | Verify's tool | `8f7945ab524dea200ccf035a9bb72500bd68970c8ea193886c5cffeb950838ec` |
| `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/profiles/run-key.sb` | Verify's tool | `f2b3a0723554a10ea164b4db6ed56abffb655eecd3a9b06ea68e459c62532868` |

## Report end

- Story: E20-S10 part 0, in work.
- Files changed by Verify in the project: none. Proposed: this page, the rows, the report and the seal.
- Proof: the commands and outputs in `/private/tmp/larsal-m45v-e20s10f-0xiEkakn/proof`, hashed above and in `FINAL-SEAL.json`.
- Open issues: two findings rows (Medium, Low); the carried items above.
- Next step: land the rows; brief the Rust half of E20-S10 with WEB-04 at `2bba930e` and T01 to T24.
