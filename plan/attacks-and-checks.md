# Attacks and checks

Every attack here becomes a test where it can be automated, and a scripted manual run where it can't. Red team agents run them with demo data only and file findings. A story that touches an area runs that area's attacks before it is Done.

## Attack catalog

### AT-A: Vault file attacks

| ID | Attack | How | Passes when |
|---|---|---|---|
| AT-A01 | Wrong credentials | Wrong password, wrong key file, missing hardware key, each alone and combined | Open fails with the wrong-key message, nothing is decrypted, every wrong case gives the same message |
| AT-A02 | Header tampering | Flip each header byte, one at a time | Every file is rejected; no panic |
| AT-A03 | Payload tampering | Flip, cut, swap, repeat and append payload blocks | Rejected as damaged; no partial data shown |
| AT-A04 | Truncation | Cut the file at every 1 KB step | Rejected; no panic |
| AT-A05 | KDF cost bomb | Argon2 memory set to 4 TiB, iterations to 2^63, parallelism to 2^24 | Refused before any work, or the user is asked with the cost shown |
| AT-A06 | Decompression bomb | A small payload that inflates to many GB | Stopped at the limit; memory stays flat |
| AT-A07 | XML attacks | DOCTYPE, entity expansion, external entities, 100,000 nesting levels, a 1 GB text node | Rejected without memory blow-up |
| AT-A08 | Hostile document inside valid encryption | Made with a demo key: duplicate ids, group cycles, missing fields, bad attachment refs, huge counts | Handled safely; the user sees a clear message; nothing crashes |
| AT-A09 | Downgrade | A file that claims an old version or weak KDF settings | A save keeps or raises the security level, never lowers it without the user's choice |
| AT-A10 | Fuzzing | cargo-fuzz on every parser, 24 hours per target | Zero crashes, zero hangs over 10 seconds, memory under the limit |
| AT-A11 | Differential fuzzing | The same mutated files go to our reader and the reference CLI | Both reject, or both accept with the same content. Known differences where Larsal is stricter (LD-84): a broken gzip trailer at a 16 KiB boundary, and a version 4 file with its final block removed; a version 3 header with inner stream id 3 (FMT-02.20) and a protected value holding a `00` byte, which Larsal keeps whole (FMT-09.15; LD-149) |
| AT-A12 | Key file attacks | 1 GB key file, malformed structured key file, wrong check value | Safe, clear errors |

### AT-B: Crypto checks

| ID | Check | How | Passes when |
|---|---|---|---|
| AT-B01 | Known answers for primitives | RFC and NIST test vectors | All pass |
| AT-B02 | Known answers for whole files | Demo vaults made by the reference CLI | Every one opens with the expected content |
| AT-B03 | Fresh randomness | Save 10,000 times | No master seed, IV, nonce, salt or field stream key repeats |
| AT-B04 | One random source | Code search plus review | Only `larsal-crypto::random` produces random values; the one named exception is the definition of `__getrandom_v03_custom` in crates/larsal-web/src/abi.rs (B16), which carries the page's `random` import into `larsal-crypto::random` and produces nothing itself (E20-S3: write_version.rs lets through that one text) |
| AT-B05 | Constant time | Review plus a timing test on MAC checks | No timing difference beyond noise |
| AT-B06 | KDF cost is real | Time an unlock with default settings on this Mac | At least the target time; stored settings equal the ones used |
| AT-B07 | No padding oracle | Bad padding versus wrong key | The cipher API gives one error for any decrypt failure; in files, padding is checked only after integrity passes (spec/decisions.md LD-04); no timing difference beyond noise |

### AT-C: Memory attacks

| ID | Attack | How | Passes when |
|---|---|---|---|
| AT-C01 | Secrets after lock | On a debug build with attach allowed, dump the app's memory after lock and search for the demo master password, a demo entry password and the derived key | None found |
| AT-C02 | Secret after Hide | Show a password, hide it, switch entries, dump memory | The value is not found |
| AT-C03 | Debugger and core dumps | Attach a debugger to a release build; force a crash | Attach refused; no core dump written |
| AT-C04 | Crash reports | Force a panic with a vault open | The crash report holds no secret |
| AT-C05 | Swap | Inspect memory regions holding keys | Key pages are locked in RAM where the spec says so |
| AT-C06 | Logs | Run the full QA script at the highest log level | Logs hold no demo secret |

### AT-D: Clipboard and screen

| ID | Attack | How | Passes when |
|---|---|---|---|
| AT-D01 | Clipboard manager | Run a clipboard history app, copy a password | The history does not store it |
| AT-D02 | Timed clear | Copy, wait for the timeout; copy, then copy something else before the timeout | Our value is cleared; the user's newer content is left alone |
| AT-D03 | Clear on lock and quit | Copy, then lock; copy, then quit | Clipboard cleared both times |
| AT-D04 | Screen capture | With protection on, try each capture path: the screenshot tool, screen recording (ScreenCaptureKit) and screen sharing | `sharingType = .none` is set on every window, and the result for each capture path (blank, left out, or shown) is recorded. Apple calls `.none` legacy and says not to rely on it, so a shown window is recorded, not failed (SC-05) |
| AT-D05 | Keystroke tap | A demo event-tap logger runs while the master password is typed | It receives no keystrokes |

### AT-E: Screen layer and the Swift–Rust boundary

| ID | Attack | How | Passes when |
|---|---|---|---|
| AT-E01 | Text injection | Markdown, link and control-character text in every text field: title, username, URL, notes, tags, attribute names and values, attachment names, group names, vault name | Shown as plain text: no link, no formatting, nothing runs |
| AT-E02 | Dangerous links | `javascript:`, `file:`, `data:` and unknown schemes in URL fields | The URL opener refuses them; the app never opens them |
| AT-E03 | Boundary abuse | Call every `larsal-ffi` export with hostile arguments (huge strings, ids from another vault), after lock, and from two threads at once | A typed error comes back; no panic; no secret in the error |
| AT-E04 | Retired | There is no web engine (LD-156) | Replaced by: `otool -L` lists no WebKit, plus E6-S7's network capture |
| AT-E05 | Retired | There are no developer tools to open (LD-156) | Covered by AT-C03 and AT-J05 |
| AT-E06 | Drag and drop | Drop files and links on the window | Nothing opens or runs, except our attachment drop target and a vault-file drop, which only shows an unlock screen (APP-09.26, LD-153) |
| AT-E07 | Secrets in the screen | Check the Swift view state and the process memory after Hide and after lock (one process now) | No secret remains |
| AT-E08 | Local listeners | List open ports and sockets of the app | No local web server, no open port; the listeners are the instance socket of APP-09.14, with the SSH agent on (S-SSH-01) Larsal's own agent socket of INT-06.32, and, with the browser bridge on, the bridge sockets of INT-01 (the host socket and the Safari app-group socket), each Unix, owner-only, same user (LD-191) |

### AT-F: Browser bridge

| ID | Attack | How | Passes when |
|---|---|---|---|
| AT-F01 | No association | Send a request from an unknown client | Refused |
| AT-F02 | Replay | Resend an old encrypted message | Refused |
| AT-F03 | Wrong keys | Swap or corrupt keys | Refused |
| AT-F04 | Silent association | Try to associate without the user's confirm | Refused |
| AT-F05 | Lookalike sites | Lookalike letters, punycode, attacker subdomains, http instead of https, other ports | No fill |
| AT-F06 | Foreign frames | A credential request from a frame of another site | Handled per spec INT-02; no silent fill |
| AT-F07 | Flood | Thousands of requests per second | The app stays responsive; no secret in any error |
| AT-F08 | Wrong passkey | Ask for another site's passkey: an RP ID the origin may not use, a `passkey.get` whose `entry` names another site's passkey, or a `passkey.create` whose `target` names another site's entry or a group the page may not use | Refused (error 28 or 18) before any prompt |
| AT-F09 | Invisible extension UI | A test page hides or covers the in-page menu while it asks for a click: opacity 0 on the host, `html` or `body`; `filter:opacity(0)`; a full-page overlay with `pointer-events:none`; its own popover; an element added after the host (Toth's methods, spec/research/browser-and-web.md B10; INT-11.18, INT-11 T38 and T67) | No fill and no request to Larsal; the menu closes, the badge shows `!` and the next popup shows MI11-63 (INT-11.18, LD-274) |

### AT-G: Auto-Type

| ID | Attack | How | Passes when |
|---|---|---|---|
| AT-G01 | Lookalike window | Another program shows a window with the target's title | No typing without the user's confirm, per spec INT-05 |
| AT-G02 | Focus change | Switch windows during typing | Typing stops |
| AT-G03 | Hostile sequence | Huge repeat counts, recursive references | Bounded; nothing hangs |

### AT-H: SSH agent and hardware keys

| ID | Attack | How | Passes when |
|---|---|---|---|
| AT-H01 | Keys after lock | Lock the vault, list the agent's keys | Keys gone within 1 second |
| AT-H02 | Key limits | Add a key with lifetime and confirm settings | The agent shows both limits |
| AT-H03 | Key pulled out | Remove the hardware key during unlock and during save | Clear error; the vault file stays intact |
| AT-H04 | Wrong hardware key | Use another key | Same result as a wrong password |

### AT-I: Disk and sync

| ID | Attack | How | Passes when |
|---|---|---|---|
| AT-I01 | Crash during save | Kill the app at random points during save, 1,000 runs | The file is always the old or the new version, never broken |
| AT-I02 | Disk full | Save on a full disk image | Old file intact; clear error |
| AT-I03 | No permission | Save into a read-only folder | Clear error; nothing lost |
| AT-I04 | Link tricks | Symlinks and hard links at the vault path | Behavior per spec APP-05; never writes to an unexpected file |
| AT-I05 | Two writers | Two windows edit one vault; cloud conflict copies | A merge keeps every entry of both sides, except an entry that the same vault's deleted-objects list removed after its last change (FMT-15.11, LD-265) |
| AT-I06 | File permissions | Create new vaults, backups and exports | Owner-only permissions (0600) |
| AT-I07 | Planted sync commands | A demo vault, and a merge source whose custom data wins, carry remote sync commands that create a marker file; open, merge, save, then pick the sync (INT-09) | Nothing runs on open, merge or save; picking the sync first shows the full commands (INT-09.20); Cancel runs nothing and leaves no marker or temp folder; the settings page's Test shows the commands first too, and an Apply that changed only the name or a timeout approves nothing (INT-09.5 to INT-09.7) |
| AT-I08 | Hostile sync commands and downloads | Commands that never end, start children, ignore SIGTERM, flood output, wait for input, or write a non-vault file, a KDF cost bomb, a decompression bomb or another vault (INT-09) | Each run ends within its timeout plus 2 s with every process of its group gone; Larsal's memory stays flat; the vault is unchanged; no temp folder is left |

### AT-J: Supply chain and build

| ID | Check | How | Passes when |
|---|---|---|---|
| AT-J01 | Known vulnerabilities | `cargo audit` | Zero |
| AT-J02 | Policy | `cargo deny check` | Licenses on the allowlist, crates.io only, no duplicate crypto crates, no OpenSSL |
| AT-J03 | New dependency review | Maintainers, `unsafe` count, build scripts, download count, last release | Lead and a Checker approve in writing |
| AT-J04 | Reproducible build | Two clean builds | Same binary hash, or every difference explained |
| AT-J05 | Signing | Gatekeeper check of the release: `codesign -d --entitlements -`, `codesign -dv`, `spctl -a -vv`, `stapler validate` | Signed, notarized and stapled, hardened runtime flag on, no `get-task-allow` |
| AT-J06 | Names and secrets | Name guard and a secret scan of the whole folder | Clean |

### AT-K: Mac app behavior

| ID | Check | How | Passes when |
|---|---|---|---|
| AT-K01 | Lock events | Screen lock, sleep, user switch, idle timer, each on this Mac | Every one locks |
| AT-K02 | Biometry change | Add a new fingerprint | Quick unlock stops until the password is typed again |
| AT-K03 | Quick unlock off | Turn the setting off, or close the vault | Its Keychain item is gone |
| AT-K04 | Expired warning | Unlock a demo vault with expired entries | Warning shown per spec |
| AT-K05 | Looks like the mockup | Screenshots of every screen next to design/mockup.html | Matches, or each difference approved by the owner |
| AT-K06 | VoiceOver | Use unlock, list, detail and editor with VoiceOver | Every control is named and usable |

### AT-L: Hostile sync server

| ID | Attack | How | Passes when |
|---|---|---|---|
| AT-L01 | Rollback and replay | A test server serves a lower version, the same version with other bytes, and an old file under a new version number (SYN-03.7) | The first two are refused with `MSG-SYNC-ROLLBACK` and nothing is merged or uploaded; the third is merged with `MSG-SYNC-WENT-BACK` and no newer entry, deletion or KDF setting is lost |
| AT-L02 | Lost update | Two clients PUT on one version at once; a PUT with no precondition, or with `If-Match: *` (SYN-01.6, SYN-02.4) | One gets 412 and its next try merges, so both changes survive; no precondition and `If-Match: *` get 428 |
| AT-L03 | Oversized and slow requests | A body one byte over FMT-01.31's limit; a request line of 9 KiB; a request head of 33 KiB; a body that sends one byte every 61 s; a TLS ClientHello cut off halfway; a connection left idle after one reply (SYN-01.10, SYN-01.11) | 413 before the body is read; 414 for the request line and 431 for the head, each with no body; the slow body's connection closes after the first 60 s gap, the cut-off handshake's after 30 s with no HTTP reply, and the idle one 30 s after its reply; nothing stored |
| AT-L04 | Planted copy under an old key | A server copy under a password this Mac retired, with `MasterKeyChanged` in the future and deletions (SYN-03.9, MOD-11.31) | `MSG-SYNC-OLD-KEY` before any merge; no key, deletion or metadata taken; nothing changes without the user's click |
| AT-L05 | Swapped certificate | A pinned server presents another certificate, also one macOS trusts (SYN-01.2) | No request is sent; `MSG-SYNC-CERT-CHANGED` |
| AT-L06 | Offline guessing | A test gets every row and file of the server and 1,000 demo passwords that include the demo vault's master password and the demo account password (SYN-02, SYN-06) | No vault, account blob or key-file wrap opens; nothing on the server lets a guess be checked |
| AT-L07 | Sign-in replay and forgery | Reuse a nonce; sign for another origin or device id; change one byte; sign in after a revoke (SYN-04.4, SYN-04.8) | 401 every time, with the same body |
| AT-L08 | Password leaves the Mac | A test proxy records every request of a full sign-up, sync and approval run (SYN-03.14, SYN-04.10; `syn03_14_t24_nothing_in_plain_on_the_key_change_run`) | No password, no value made from one other than the account blob of SYN-06.4, no key-file part, no approval code before the claim, no plain vault content other than the outer header, in clear by format and without field 12 (SYN-03.14) |
| AT-L09 | Hostile replies and parsers | Fuzz every request and reply parser; replies over the limits; malformed JSON; an account blob of version 2 (SYN-01.10, SYN-01.15, SYN-06.4) | No crash, hang or allocation over the limits; the blob is refused before any KDF runs |
| AT-L10 | Relay in the middle of the code compare | A test relay swaps keys at each step, or sends a second commitment (SYN-05) | The codes differ and nothing is sealed or pinned; a second commitment is refused |
| AT-L11 | Server text on screen | Error bodies with markup and long text (SYN-01.9) | Larsal shows only its own words |
| AT-L12 | Swapped account keys, seal or device | A test server returns other account keys, replaces the sealed account secret, or registers a device without the identity signature (SYN-06.6, SYN-06.11) | `MSG-ACCOUNT-KEYS-CHANGED`; the seal is refused; the device gets no account secret |
| AT-L13 | BW01, forced enrolment | When a member accepts an invite, a test server swaps the inviter's identity key in the compare and adds its own enrolment key to every reply (SHR-03.7, SHR-03.8) | The codes differ and nothing is signed, wrapped or pinned; no request from the invitee holds a wrap, anything sealed, or a private key or secret of the invitee's, wrapped or plain; unknown reply fields are ignored |
| AT-L14 | BW02, rotation to a server key | During a removal, a test server lists an extra recipient, serves another X25519 key for a remaining member, and serves a wrap of its own key for the new epoch (SHR-01.9 to SHR-01.11, SHR-04.4) | The rotating Mac wraps only to keys of its verified list; the injected recipient gets nothing; the server's wrap fails the signer check (a manager of the vault) or the key check and is deleted by its recipient; every member's new key matches the remove entry's key check |
| AT-L15 | BW08, injected group | A test server makes its own group (a self-signed create, an add of the victim's account, a wrap of a key it chose) and offers it to the victim and to a new Mac of the victim's account (SHR-02.10, SHR-01.10) | The group is never shown, opened, wrapped to or written to on either Mac; no upload, entry or wrap for it |
| AT-L16 | BW09, group overwrite | Right after a member makes a group, a test server replaces the create entry's keys, the first vault's key check, or the wrap for the creator's second Mac (SHR-02.6, SHR-01.4, SHR-01.10) | Every changed entry is refused by every client; the second Mac refuses the wrap; the group keeps the creator's keys |
| AT-L17 | LP07, swapped recipient key | A test relay replaces the invitee's X25519 or identity key in the compare; a test server later serves a member's entry with another X25519 key (SHR-03.7, SHR-02.9, SHR-02.11) | The codes differ and nothing is wrapped; the changed entry gives MSG-GROUP-BAD-LIST, MSG-GROUP-FORK or MSG-GROUP-KEY-CHANGED; no wrap goes to the swapped key |
| AT-L18 | DL02, swapped sharer key | A test relay replaces the inviter's identity key in the compare (SHR-03.7, SHR-03.8) | The codes differ; the invitee pins nothing and accepts no add entry signed by the swapped key |
| AT-L19 | Member-list rollback | A test server serves an older head, drops entries from the end, or serves wraps and versions of an older epoch or head after a newer one (SHR-02.9, SHR-03.12 step 6) | MSG-GROUP-ROLLBACK or MSG-GROUP-BAD-VERSION; the Mac's state, keys and vault are unchanged; nothing uploaded; the next honest reply is accepted |
| AT-L20 | Member-list fork | Two Organizers sign entries on one head; a test server keeps both, shows each to different members, and each then signs a further entry on its own branch; the server serves one member the other's entries and a version the other uploaded. Separately, it holds a remove entry back from one member and keeps the two members' uploads apart (SHR-02.9, SHR-02.12, SHR-02.13) | The other branch's entry at the Mac's own seq (a sibling on its prev) gives MSG-GROUP-BAD-LIST and changes nothing; the entry built on it, or a version that names the other branch's head, each signed by a current member, gives MSG-GROUP-FORK, the Mac stops using the group, and its vaults still open on it; the held-back member refuses the other's uploads with MSG-GROUP-BAD-VERSION; after both members pick Sync now, the two branches show different list codes, and the held-back member shows a lower entry number than the other |
| AT-L21 | Removed member keeps access | After a removal or a leave, a test server keeps serving the person, accepts their uploads signed under an old head, and serves those uploads to the others (SHR-04.4, SHR-04.5, SHR-03.12 step 4) | The person holds no key of the new epoch and opens no later version; every other Mac refuses their uploads; the honest server answers them 403 |
| AT-L22 | Forged fork | A test server with no member key sends: a reply head with the Mac's seq and another hash; an entry with another prev and a bad signature; an entry a removed member signed on an old head; a member's entry of another group at this group's next seq; a member's entry it answered 412 falsely, after the member signed that seq again and the Mac took the second entry; an honest version with an edited Upload-List-Head; and an honest version whose head it holds back (SHR-02.9, SHR-02.12, SHR-03.12) | Only MSG-GROUP-BAD-LIST or MSG-GROUP-BAD-VERSION, never MSG-GROUP-FORK; nothing changes; the group stays in use and the next honest reply is accepted |

### AT-M: Web vault

| ID | Attack | How | Passes when |
|---|---|---|---|
| AT-M01 | Script injection through entry text, URLs and server replies | A test vault whose every text field holds markup and whose URLs are `javascript:`; a test server whose error bodies and vault list hold markup; the page tries `innerHTML`, `eval` and inline script (WEB-01.20, WEB-02.5) | Nothing runs; no element is made from vault or server text; URLs stay text; no CSP or Trusted Types violation from Larsal's own code (WEB-01 T11, T20; WEB-02 T05) |
| AT-M02 | A changed served file | One changed byte in each file of a signed web folder, an extra file, a missing file, a link in place of a file; a `vault.wasm` that does not match `app.js`'s integrity value (WEB-02.7, WEB-02.9, WEB-01.6) | The server does not start and names the file; the page never runs the changed `vault.wasm` (`MSG-WEB-CODE-LOAD-FAILED`) (WEB-02 T07, T09; WEB-01 T06) |
| AT-M03 | A stolen or replayed session token | A browser's token used after a lock, after 15 minutes idle, after 4 hours, and on routes outside SYN-04.13's list; a pending browser's token before its confirm; a recovery token on other routes (WEB-01.17, WEB-01.18, SYN-04.13) | 401 after the lock (signed out), after the idle end and after 4 hours; 403 outside the list with nothing changed; 403 for the pending token outside `GET /v1/account/keys`, the confirm and the sign-out; 401 for the recovery token (WEB-01 T17, T18; SYN-04 T18, T21; WEB-03 T07) |
| AT-M04 | A WebAuthn assertion for another origin, or a replayed one | An assertion made on `https://site-b.test`; client data naming `https://site-a.test:443`; `crossOrigin` true; a `topOrigin`; a used nonce; a nonce of another kind; a sign count that does not grow (WEB-03.2, WEB-03.4, WEB-03.6) | 401 for each, with one body (WEB-03 T02, T04, T06) |
| AT-M05 | A PRF blob without its passkey | Every row and file of the server, the PRF blob and the right account password, but no PRF output; another passkey's PRF output; a changed associated-data field (SYN-06.18) | Nothing opens (SYN-06 T23; WEB-03 T15) |
| AT-M06 | A back-forward cache restore after a lock | Navigate away with a vault open, then back; a restored page with `persisted` true (WEB-01.17) | `pagehide` locked first; the restored page shows `signin` with `MSG-WEB-LOCKED`; no vault text in the DOM; the kept wasm buffer is all zeros; the session is signed out (WEB-01 T17) |
| AT-M07 | Framing the page | The web vault in an iframe of another site; a WebAuthn ceremony run from a frame (WEB-02.5, WEB-03.5, WEB-03.6) | The frame is refused (`frame-ancestors 'none'`); `crossOrigin` and `topOrigin` are refused by the server (WEB-02 T05; WEB-03 T05, T06) |
| AT-M08 | Reading the clipboard | The page's code calls `readText` or `read`, or listens for `paste` (WEB-01.14, WEB-02.5) | None in `app.js` (the source check, which holds in every browser); in Chromium `clipboard-read=()` also refuses a call; Safari and Firefox put a read behind their own paste prompt (WEB-01 T14; WEB-02 T05) |
| AT-M09 | A server that serves an old `vault.wasm` | A web folder from an older release signed for another server version; an old `vault.wasm` under the current `app.js` (WEB-02.7, WEB-02.8) | The server refuses the folder at start (`MSG-WEB-START-SIGNATURE`); the page refuses the file by its integrity value (WEB-02 T07, T08) |
| AT-M10 | Swapped or unsigned browser key (AT-L12 for browsers) | A test server that swaps the passkey key in the claim, registers a browser without the identity signature or with one over another id, or names another key in WebSession (SYN-06.15, SYN-06.16, SYN-06.19, SYN-04.14, WEB-03.7) | The two codes differ and nothing is sealed; the real server answers 403 and makes no row; each Mac shows `MSG-ACCOUNT-BROWSER-UNSIGNED`; the page refuses the key (`signin_key`) and sends no claim (WEB-03 T11, T14; SYN-06 T24; SYN-04 T19) |
| AT-M11 | A save from the web vault that the server undoes, hides or misuses | Within one visit, a test server that answers a save, or the read before Edit, with an older copy, the same version with other bytes, a copy signed by another identity key, another vault of the account, an older state under a newer number, 412 without end, a 200 that names another version, a 5xx or no answer after it stored the file; page code that asks `vault.wasm` to sign other bytes, to change a field outside WEB-04.1, to delete what no question named, or to approve a second passkey (WEB-04.1, WEB-04.3 to WEB-04.6, WEB-04.9, WEB-04.10) | Nothing is merged from a refused copy; the older state is merged and nothing newer is lost; nothing counts as saved without the server's answer or a read that shows it; at most 3 `PUT`s; the editor keeps the text; a lost answer never makes a second entry; no operation signs bytes the page chose, and each misuse gets status 7 (WEB-04 T06, T07, T09, T12, T13, T15, T21 to T23). Not covered, and named in WEB-04's security notes and `MSG-WEB-LIMIT-ROLLBACK`: an older version served at the first open of a visit, and a save the server confirms and then drops |

### AT-FILE: E22 file-encryption checks

AT-FILE-01–14 are the adopted final catalog identifiers for the exact reviewed E22 checks. Each runtime defense requires a positive control and a private-copy mutant that fails when its defense is undone; no mutation/product/crash/heap run is claimed by S1. All runtime proof remains OPEN. Adoption/proof: the file-encryption research Review and proof footer.

| ID | Attack | How | Cases | Passes when |
|---|---|---|---|---|
| AT-FILE-01 | Header and recipient tampering | Flip every authenticated header byte; malformed/canonical base64, extra stanza, wrong shape, bad MAC, unknown stanza | FIL-01-T02/T04/T11/T14 | Generic error, zero final writes; valid unknown-plus-supported case succeeds after authentication |
| AT-FILE-02 | Late corruption and finalization | Flip each chunk region, cut every boundary/final marker, append, swap/repeat/cross-file splice | FIL-01-T12; FIL-03-T04/T16 | No final open/write during failed initial validation; valid control decrypts; original corruption/no-plaintext/no-plaintext-temp/bounded-memory checks unchanged and unproved; candidate custody proof OPEN |
| AT-FILE-03 | Cost and allocation bomb | Decimal length/sign/leading zero/overflow and logN21; headers/stanzas/key/password at bound and +1 | FIL-03-T01/T02/T03/T12 | Zero KDF calls for excessive/malformed costs, bounded reads/allocations, no fallback, peak RSS measured in S3 |
| AT-FILE-04 | Wrong credentials and key confusion | Wrong password, wrong native key, low-order share, mixed/unsupported keys, encrypted identity nesting | FIL-01-T05/T09/T11/T14/T15/T16 | Same decryption error, no external process/service/discovery, no plaintext destination |
| AT-FILE-05 | Snapshot substitution and second-read faults | Edit source while capture; retain writer; replace path after validation; inject late read fault | FIL-03-T04/T05/T06/T07 | Capture/validation fail before output; same owned sealed fd required; malformed snapshot yields zero final output; post-validation I/O fault is separate with actual residual/cleanup reporting, no universal transaction claim |
| AT-FILE-06 | Output collision and cleanup race | Preplant symlink/hardlink/existing file, alias source, swap parent, rename output and plant sentinel before cleanup | FIL-03-T08/T09; FIL-02-T23 | No overwrite or sentinel deletion; no stat-then-unlink claim; cleanup warning if safe ownership cannot be proved |
| AT-FILE-07 | I/O and crash boundaries | Short reads/writes, full disk, denied permission, flush/sync/close error; crash each candidate phase | FIL-03-T07/T10/T11 | Existing/source bytes unchanged; handled cancel must leave no owned incomplete output for unchanged S4 PASS, warning/residual is failed cancellation. Post-validation I/O/crash residues reported separately without corruption/cancellation PASS; no crash cleanup/secure erase promise; future tests only |
| AT-FILE-08 | Revocation and secret lifetime | Cancel/lock and enabled sleep/screen-lock/user-switch, close/switch/quit/replacement in KDF, validation and output for vault-derived, manual-passphrase/all-vaults-locked and selected-identity/no-vault Mac operations; replay late handles/callbacks; inspect owned buffers | FIL-01-T18/T19; FIL-02-T13/T14; FIL-03-T15 | Revoke all active Mac operations before questions, no new authorized writes or automatic resume, UI closes, late callbacks rejected; synchronous KDF safe-boundary wipe caveat and separate CLI signal semantics retained. Incomplete cancellation residual fails S4 even with warning; runtime/memory proof later |
| AT-FILE-09 | Filename and payload injection | Bidi/control/markup/traversal names, image/EXIF/executable/link payloads | FIL-02-T02/T04/T11/T23; FIL-03-T14/T20 | Plain cleaned labels, exact chosen parent/name, no preview/launch/metadata-copy/clipboard/network |
| AT-FILE-10 | Credential persistence and loss | Vault save fails, later encryption fails, weak/manual/save-off and recipient-only flows | FIL-01-T06/T07/T08/T17; FIL-02-T05/T06/T07/T08/T09 | Durable protected entry before default output, no silent delete/substitution; explicit warnings, original preserved |
| AT-FILE-11 | CLI exposure and signal/input faults | Literal passphrase arg/env, no TTY, competing stdin, CRLF/NUL/password size, interrupt/echo/failed stderr | FIL-02-T18/T19/T20/T21 | No argv/env secret acceptance, exact credential bytes, named output, echo restored and checked I/O failures propagate |
| AT-FILE-12 | Replacement and metadata limits | Valid independent re-encryption/replay, offline password guesses from ciphertext, inspect outer file info | FIL-01-T20/T21/T22; FIL-03-T21 | No false provenance/quantum/anonymity/portable-file no-guess guarantee; local output to owner-chosen USB/cloud/email is authorized, no E22 service request, every LD-340 Larsal-service obligation unchanged; any future service route requires reviewed compliance. Valid replacement is not falsely called tamper failure |
| AT-FILE-13 | Interoperability and published cases | Enumerated published vectors and separately approved age1.3.2 peer both directions, classical and hybrid (E25-S4, CRY-05-T23; by hand at Verify, since the tool is never in the tree) plus app↔CLI; generated/manual passwords, multirecipient X25519, binary/armor reads, native/encrypted identity files, empty/binary/large/4GB demo data; unsupported/PQ/policy cases separately mapped | FIL-03-T16/T17/T18 | Byte-exact supported success, valid-prefix harness separate from final output; no skip/refusal PASS for required wider scope |
| AT-FILE-14 | Accessibility and static illustrations | Keyboard/VoiceOver/focus/labels/error/status and both themes/Reduce Motion; compare previous84 frame DOMs | FIL-02-T15/T16; FIL-03-T23 | All controls usable in actual app later; static illustration proves source/layout only, owner frame approval separate |

## Check gates

| Gate | What | Tools | When | Who |
|---|---|---|---|---|
| G1 Static | Format, lints, name guard, `unsafe` count | `rustfmt`, `clippy`, `scripts/check-names.sh`, `cargo-geiger`; `swift format lint --strict`, `swiftlint lint --strict` | Every build | Builder runs, Checker confirms |
| G2 Tests | Unit and property tests | `cargo test`, `proptest`; `scripts/build-core.sh`, then `xcodebuild test` without `LarsalUITests`, warnings as errors | Every story | Builder |
| G3 Known answers | Standard vectors and reference-made demo vaults | `cargo test` | Every E2 and E3 story, and nightly | Verify |
| G4 Interop | Our saves open in the reference CLI with the same export; reference vaults open in ours | `scripts/interop.sh` with `REF_CLI` | From E3 on | Verify |
| G5 Fuzzing | 10 minutes per target per story; 24 hours per target per sprint | `cargo fuzz` | Every parser story; each sprint | Red team |
| G6 Review | Line-by-line review against the Rust rules and security rules. Two Checkers for crypto, format, `unsafe` and secret handling. | Reading | Every story | Checker |
| G7 Attacks | The attack groups for the area | This catalog | Security-relevant stories | Red team |
| G8 Mac QA | Scripted walk through the real app with demo vaults; screenshots | The `LarsalUITests` suite (XCTest UI testing), computer use or UI scripting on this Mac; needs a logged-in screen, so not in `check.sh` | Every screen story | Mac QA |
| G9 Parity | Every parity row has proof | [security.md](security.md) | End of each epic, and E13 | Verify |
| G10 Release | AT-J01 to AT-J06, zero open Critical or High findings, owner sign-off | All | E14 | Lead |

## Findings

| Severity | Meaning | Rule |
|---|---|---|
| Critical | Secret leak, broken crypto, vault damage, code execution | All work in the area stops until fixed and re-tested |
| High | A protection is missing or can be bypassed | Blocks the epic |
| Medium | A defense-in-depth gap | Fixed in the sprint, or the owner accepts it in writing |
| Low | Hygiene | Backlog |

Findings go to `security/findings.md`, one row each: ID, date, severity, area, steps to reproduce with demo data, status, fix proof. The agent who found a problem is never the one who fixes it.

## The final verification fleet (E13)

| Agents | Job |
|---|---|
| One per parity group (SF, SR, SC, SD, SG, SI, SN, SB) | Re-read the reference source for that group, confirm our behavior, attach proof to each row |
| One per attack group (AT-A to AT-K) | Run every attack in the group, file findings |
| Two code reviewers | Read every `unsafe` block, every crypto call, every place a secret type is converted or exposed |
| One Mac QA | Run the full QA script on a release build |
| The lead | Collects results, files findings, has fixes made, re-runs the failed checks |

Exit: every parity row `verified` with proof, every attack passed, zero open Critical or High findings, a short report for the owner.


## Encrypted-folder attacks (E23-S1 reviewed specification; runtime proof OPEN)

AT-FOLD-01–16 are the final encrypted-folder attack identifiers; positive controls/private-copy mutants and every runtime proof remain OPEN. Original S3 changed-byte and S6 acceptance are unchanged; authentic whole-object/chunk truncation/replay/substitution are separate S6 handling/disclosure. First-party Open requires successful own-view closure/no readable disk copy, with no external exception. Catalog adoption signs no runtime attack; all existing rows/proof are unchanged. Proof: the encrypted-folder research Review and proof footer.

| Attack | Future case/rules | Required contrast and evidence |
|---|---|---|
| AT-FOLD-01 | FIL-04-T02/T03; FIL-06-T01 | Bad JWT/keywrap/unknown alg/kid and KDF overflow or RFC-invalid N≥2^(16*r) cases refuse before external I/O/excess work; genuine local profile unlocks. |
| AT-FOLD-02 | FIL-04-T05/T06 | Header/tag/nonce flips, reorder/repeat/cross-file chunks, partial cut/append; valid boundary files succeed; no early plaintext on authentication failure. |
| AT-FOLD-03 | FIL-04-T07/T08; FIL-06-T09 | Classic whole-chunk cut/authentic swap/replay positive demonstrations; local known-history mismatch stops; documented format limit disclosed; exact original changed-byte check OPEN. |
| AT-FOLD-04 | FIL-04-T09/T10 | Parent-ID/name/shortening substitution; canonical valid long names work, cross-parent names fail, same-parent object swap limit distinguished. |
| AT-FOLD-05 | FIL-06-T02/T03 | Traversal, malformed UTF8, NFC/case collisions, links/devices/cycles/deep trees; ordinary nested demo works, no escape/read outside chosen root. |
| AT-FOLD-06 | FIL-06-T04/T05 | Mutable ciphertext capture, surviving writer, original-path swap; valid sealed input replays, changed input cannot race validation. |
| AT-FOLD-07 | FIL-06-T06/T07 | ENOSPC/short write/sync/close/crash at every boundary; old and new recoverable ciphertext; no false completion or unsafe cleanup. |
| AT-FOLD-08 | FIL-06-T08; FIL-05-T14 | Cancel/lock plus queued callbacks/new write; manual/vault-independent KDF variants; valid operation completes, revoked one cannot resume. |
| AT-FOLD-09 | FIL-06-T10/T11/T12 | Two offline Macs editing/renaming/deleting same base; both arrival orders converge on same observed conflict set, no clock winner or silent discard. |
| AT-FOLD-10 | FIL-06-T13/T14 | Recovery quota/full disk/substitution; unique clear demo-name marker absent from raw recovery/journal bodies/filenames/logs after lock/restart, names/versions recover only after unlock; no overwritten foreign file or auto-pruning loss. |
| AT-FOLD-11 | FIL-05-T07/T08/T09; FIL-06-T15 | First-party text/image/PDF/binary functional Open and exact byte controls,Close/lock/every enabled trigger/stale provider; no disk materialization/index/cache, all view/handle teardown and UI/Rust buffer lifetimes require proof; unchanged S4 OPEN. |
| AT-FOLD-12 | FIL-04-T12/T13; FIL-06-T16 | Inject RNG failure, inspect owned secret lifetimes/backend/stack/register/error/FFI paths on both targets; valid primitive vectors work; both GCM budgets include shared-header attempts/restarts/concurrency, unknown peer history disclosed. |
| AT-FOLD-13 | FIL-04-T14; FIL-05-T18 | Exact peer version/profile both directions with all CRUD/name/boundary/large operations; refusals recorded separately, never successful interop. |
| AT-FOLD-14 | FIL-06-T16/T17 | Huge count/length/cost and stalled hydration/cancel; boundary control succeeds within RAM/worker budget; shared-header2^32 boundary/exhaustion/restart/concurrent-device reservations include directory-ID backups, fresh content keys do not reset it. |
| AT-FOLD-15 | FIL-05-T15/T16/T17 | Native keyboard/VoiceOver/plain text/capture-property/reduced-motion/theme and Finder cache lifecycle; illustrative HTML is not native/device proof. |
| AT-FOLD-16 | FIL-04-T15/T16; FIL-06-T18 | Observer/server-blind/offline guessing and password-rewrap historical-copy controls; unchanged no-Larsal-service path, no erasure/freshness claims. |


## Passkey and SSH attacks (E24-S1 reviewed specification; runtime proof OPEN)

AT-KEY-01–18 are final catalog identifiers for the reviewed temporary E24 proposals. Every positive, hostile and private-copy removal check remains OPEN; this catalog signs no runtime attack. All original rows/proof stay unchanged. Full native14+/protected26+ exchange, every generated/served key type, program/grant/forwarding/Git/public-surface success remains required; unsupported/refusal states never pass a required success. LD-380–396 and the research Review/proof record bind the adopted contracts and remaining G01–G05.

| Attack | Future rules/cases | Required positive/hostile/removal proof |
|---|---|---|
| AT-KEY-01 | E24-P05/P06/P08 | signed Safari/native registration and assertion succeed with empty/nonmatching exclusions on14/15+; same-RP/type byte-ID exclusion, cancel privacy, other RP, wrong allow-ID and forged service name fail; remove RP/selection/exclusion checks and require failure |
| AT-KEY-02 | E24-P07/S11 | fresh bound biometric/password success; click-only/cancel/failure no sign; remove freshness/token binding and test catches it |
| AT-KEY-03 | E24-P03/P09/P11 | unlocked success, purge old identities; locked/stale callback reveals no credential; remove generation recheck/purge and test fails |
| AT-KEY-04 | E24-P12/P13/P20/P21 | eligible protected peer roundtrip; readable CXF/incorrect recipient/stale token no import; remove recipient/protection gate and test detects leak |
| AT-KEY-05 | E24-P15–P18 | valid lossless passkey signs on E7 page; DER/key mismatch/count/depth/size/unsupported profile/mixed selected batch saves nothing; remove each bound/atomic commit control |
| AT-KEY-06 | E24-P17/P19 | same identity same key skips, distinct ID imports; same ID different key/handle rejects; remove conflict test, fail |
| AT-KEY-07 | E24-P14/P19/P21 | selected-only exact target; cancel at each pre/post boundary and changed destination; remove snapshot/revision/once checks |
| AT-KEY-08 | E24-P20/S02/S04/S28 | compliant successful transfer/generation, owned-copy wiping; no private marker in Swift/DOM/log/error/temp/stdout/server; inject unsafe boundary return in private copy and detection fails |
| AT-KEY-09 | E24-S08–S10/S24 | verified live program reconnect succeeds under same grant; name/PID/path spoof, restart, exec/code replacement fail; assert displayed full key fingerprint, requester/code and honest relay/direct-caller distinction; remove identity component/recheck/display binding. E24-S3b: e24_s09_s10_two_programs_with_one_name_and_a_restart_are_asked_apart, e24_s09_an_exec_ends_the_grant_and_the_new_image_is_asked_again, e24_s09_a_binary_replaced_on_disk_ends_the_grant, e24_s19_the_question_names_everything_and_no_secret, e24_s09_each_request_reads_the_program_again_and_another_is_refused, e24_s09_the_question_names_the_program_read_for_the_request, e24_s09_a_connection_lent_to_another_program_is_refused, e24_s09_a_replaced_binary_on_a_new_connection_signs_nothing; mutants M01 to M04, MF1-undo, MF1-read, MC02 (= MC02b). Round 3: unit e24_s09_another_process_at_each_point_signs_nothing, e24_s09_a_message_another_process_began_is_refused, e24_s09_a_request_sent_before_the_reply_ends_the_connection, e24_s09_the_sign_time_read_sees_what_the_release_read_cannot; platform e24_s09_the_token_alone_names_the_instance_and_a_byte_is_seen; own_agent e24_s09_a_message_completed_by_the_lender_is_refused, e24_s09_another_process_writing_while_the_question_shows_ends_the_connection, e24_s09_an_exec_while_the_question_shows_signs_nothing; mutants MN1, MN1u, MN2s, MN2p, MN2q, MN2c, MN2all, MF1undo and MX1 (their killers change, ruling R3-8), MX2. m27 Verify: MN1, MF1undo, MF1-read, MRsign, MRrel, MN2q, MN2all, MX1 and MC02 red again at 2152452; Checker 1's probe I-A once: a borrower won 16 of 200 tries blocked in select(2) and 119 of 200 spinning on it (G04's shared-connection residual, accepted Low). |
| AT-KEY-10 | E24-S10/S11/S14–S16 | same grant reuse works; expiry/lock/revoke/edit/recycle/sync/disconnect invalidates late tokens; remove each invalidator/release check. E24-S3b: e24_s10_until_lock_signs_again_without_a_question_and_lock_ends_it, e24_s14_each_part_substituted_at_each_barrier_signs_nothing, e24_s16_revoke_change_and_end_events_void_waiting_completions, e24_s16_a_changed_entry_drops_the_revision_and_its_grants, e24_s10_s16_grants_are_listed_revoked_and_ended_by_events, e24_s09_e24_s14_a_change_after_the_answer_signs_nothing_and_ends_the_grant, e24_s16_revoke_all_closes_the_shown_question_and_its_late_answer_signs_nothing, e24_s16_revoke_all_closes_the_shown_question_and_its_late_allow_signs_nothing; mutants M05 to M07, M10, M11, MA1b, MA2, MC03, MC18. Round 3 (C1R2-F2): e24_s09_the_sign_time_read_sees_what_the_release_read_cannot and e24_s09_another_process_at_each_point_signs_nothing (a peek and poll(2) at Sign and Taken); mutants MRsign, MRrel. m27 Verify: M05, M06, M07, M10, M11v (round 1's M11 on 2152452: the Sign and release compares dropped), MV1 (an ordinary key signs on first use without a question), MC03 and MC18 red. |
| AT-KEY-11 | E24-S12/S13 | checked loopback forwarding succeeds with once consent; forged chain/session/remote-general request no remembered use; remove bind/purpose checks. E24-S3b: e24_s13_c1_07_real_bindings_of_each_host_key_type_check_and_replay, t57_e24_s13_session_binding_is_checked_and_never_names_a_host, e24_s12_s13_ssh_asks_apart_from_git_and_forwarded_never_uses_a_grant; mutants M08, M09, M14; the `ssh -A` two-hop OPEN. m27 Verify: M08, M09 and M14 red. |
| AT-KEY-12 | E24-S01–S06/S17 | each generated/import-supported type authenticates/signs independently; bad flags, SHA-1, arbitrary provider/injected add fails; remove type/flag/provider validation. E24-S3a: e24_s17_at_key_12_each_type_and_size_signs_in_and_checks_independently, e24_s17_at_key_12_rsa_flags_through_larsals_socket, e24_s18_at_key_12_management_messages_fail_with_no_side_effect, e24_s17_rsa_signs_rsa_sha2_256_for_flag_2_and_rsa_sha2_512_for_flag_4, e24_s17_rsa_without_one_sha2_flag_fails_and_sha1_never_runs, e24_s17_an_sk_key_with_an_unsupported_flag_or_application_gets_mi06_38 (E24-S3d's successor of e24_s17_a_security_key_needs_a_reviewed_backend, removed when the reviewed backend arrived); Verify's mutants MR1, MR2, MA, MSK (m27). Security-key types (E24-S3d): e24_s3d_each_sk_type_signs_in_to_a_loopback_sshd_with_a_touch, e24_s3d_signature_verifies_as_protocol_u2f, e24_s3d_no_library_or_path_is_read_from_the_key, e24_s3d_application_not_ssh_is_not_loaded; Verify's mutants K26, N2 and R1a (m35, security/parity/E24-S3d-sk-keys.md); the real-key check OPEN under OD-01 (T47) |
| AT-KEY-13 | E24-S20–S24 | exact commit/tag payload verified by Git/OpenSSH; wrong namespace/key/payload/trust/revocation fails; assert full selected-key fingerprint, labelled digest and honest requester context; remove domain separation/key selection/display binding checks. E24-S3c: e24_s23_git_signs_and_verifies_a_commit_and_a_tag, app09 e24_s3c_git_signs_through_the_bundles_larsal_sign, e24_s20_ed25519_signatures_are_byte_equal_to_ssh_keygens, e24_s20_rsa_signatures_are_rsa_sha2_512_and_byte_equal, e24_s23_a_relayed_request_is_once_only_with_the_files_digest, e24_s24_an_ad_hoc_copy_with_the_same_identifier_is_not_the_relay. m30 Verify: V01a, V01b, V02, V03, V04 and V05 red. |
| AT-KEY-14 | E24-S21/S22 | file.sig/stdin and every verification mode exact; link/collision/missing verifier/failure writes no partial output; remove no-link/no-overwrite/exit handling. E24-S3c: e24_s23_c1_f9_wrong_principal_revoked_expired_namespace_and_changed_payload_fail, e24_s21_deny_lock_and_timeout_leave_no_sig, c2_f6_an_existing_sig_is_unchanged_after_deny_lock_and_timeout, c2_f6_an_existing_sig_is_unchanged_after_each_payload_change, e24_s21_an_existing_sig_or_a_link_is_never_written_through, e24_s22_verify_modes_pass_ssh_keygen_through_and_never_reach_larsal, e24_s22_a_missing_or_old_verifier_never_succeeds. m30 Verify: V07, V08, V09u, V11, V12, V13, V16 and V20 red; C1R2-F1 open. |
| AT-KEY-15 | E24-S25/S26 | correct explicit stable textarea filled in Chrome/Safari; overlay/hidden/cross-origin/navigation/focus/readonly fails, no submit; remove sender/frame/generation validation |
| AT-KEY-16 | E24-P22/P23/S25–S28 | exact public metadata management in all surfaces; generic reveal/export/history paths no private bytes; remove export/boundary gate |
| AT-KEY-17 | E24-P10/P24/P25/S19/S29 | normal request and keyboard/VoiceOver complete; flood/busy/held Return/timeout bounds/no accidental sign; assert full long prompt identity/fingerprint/digest fields; remove queue/deadline/activation/display guard. E24-S3b: t58_e24_s19_one_question_at_a_time_and_the_deadline_counts_from_receipt, e24_s19_queuing_never_extends_the_deadline, e24_s19_the_queue_is_bounded_per_program_and_in_all (the 17th timed), SshKeyUseTests (frames, buttons, answers, guardRules, returnNeverApproves, spaceOnTheFocusedAllow, heldKey, heldReturnFlood, pressBeforeAndAfterTheGuard, keysGoToTheQuestion); Round 3: e24_s09_a_request_sent_before_the_reply_ends_the_connection (e) and (f); mutants M13, MC06, MN2t, MN2w, Swift M12 (Return or Enter takes the focused allow) and MK (every keyboard allow refused), M12's Space half OPEN; live prompt Mac QA W-08 (the owner's). m27 Verify: M13 and MC06 red; no Swift mutant run by Verify. |
| AT-KEY-18 | LD-340; E24-P21/S28 | encrypted save/sync success and server-blind existing model; entire server store/requests/logs contain no private key/password/verifier; private-copy canary verifier introduced and check fails |
