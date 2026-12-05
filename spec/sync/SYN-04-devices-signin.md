# SYN-04 Devices, sign-in and sessions

Status: reviewed
Epics: E16-S5 (server: accounts, challenges, signature check, sessions, revoke, 401 and 429), E16-S6 (the device key in larsal-platform `device_key.rs`), E16-S7a (the client side), E17-S3 (the device list, revoke, sign out everywhere), E20-S5 and E20-S7 (a browser as a device: SYN-04.12 to SYN-04.15), E20-S9 (the PRF blob's removal with its device)
Parity rows: none in the reference app (it has no server). Larsal's own rows: SV-01 and SV-03 (plan/security.md); AT-L06 to AT-L08, AT-L12 (plan/attacks-and-checks.md); SW-08, AT-M03, AT-M10 (proposed)

## What it does

Each Mac signs in to Larsal's server with its own P-256 key, kept in the Secure Enclave where the Mac has one. The server sends a one-time nonce; the Mac signs it together with a fixed label, the server's origin and its device id; the server checks the signature with the public key it stored and hands out a session token. No password goes to the server, in any form. The server keeps public keys and the SHA-256 of each token only.

Other cards: SYN-01 owns the routes and headers, SYN-06 a new Mac (approval or Recovery Kit) and the account keys, CRY-04 the P-256 check, WEB-03 a browser's passkey sign-in. A browser is a device too: its passkey is its device key (SYN-04.12 to SYN-04.15).

Design and sources: spec/research/sync-server.md P5 (decided: spec/decisions.md LD-263 (4), LD-267 (4), LD-273 (1)).

## Inputs and outputs

- In: the device key (SYN-04.1); the routes of SYN-01.4 marked SYN-04.
- Out: a session token held in memory by the client; device rows on the server.
- Limits: SYN-01.10 and SYN-01.12.

## Rules

SYN-04.1 **The device key** (P5; Apple, "Protecting keys with the Secure Enclave"; TN3137). One P-256 key per Mac per server account, made through `security-framework` in larsal-platform `device_key.rs`:
- with a Secure Enclave: `kSecAttrTokenIDSecureEnclave`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, usage "sign" only;
- without one: a software P-256 key in the data protection keychain, this device only;
- until W-02 gives the keychain entitlement (TN3137: both stores need it): cargo tests use an in-memory software key behind a test seam, never written; the app keeps a software key in the login keychain. The this-device-only checks stay open until W-02.
No call returns the private key's bytes; `device_key.rs` only signs (ECDSA with SHA-256 over the message, X9.62 DER signature) and gives the public key as 65 SEC1 bytes (CRY-04.4).

SYN-04.2 **A new account** (E16-S5). `POST /v1/accounts` with `{"device_public_key":…,"device_name":…}` makes an account row and its first device row and answers 201 with `{"account_id":…,"device_id":…}`, both 16 bytes from larsal-crypto's random source on the server. A public key that is already registered gets 409. A `device_public_key` that is not a valid P-256 point (CRY-04.4) gets 400, and no row is made: such a key could never pass a sign-in (LD-327 (3)). The name is 1 to 64 Unicode scalar values, none of them in the Unicode category Cc (this holds for every `device_name`, also those of SYN-06.11 and SYN-06.12); Larsal fills in "Mac" and never the Mac's computer name, which often holds a person's name. The client then signs in (SYN-04.4). From E17-S1 sign-up also uploads the account keys (SYN-06.6).

SYN-04.3 **Challenge.** `POST /v1/signin/challenge` with `{"device_id":…}` answers `{"nonce":…,"expires":…}`: 32 random bytes, valid 300 s, bound to that device id. 300 s is the default ceremony timeout of WebAuthn Level 3 section 15.1; section 13.4.3 asks for a challenge of at least 16 bytes, valid about as long as the upper limit of that range, 600 s, and Larsal takes the shorter default, because this sign-in asks the user nothing. An unknown or revoked device id gets the same reply, so ids cannot be probed; its sign-in then fails. No count of open challenges per device is kept, so nobody can push out a device's own challenge; the rate limits of SYN-01.12 and the expiry bound them.

SYN-04.4 **Sign-in** (P5). The Mac signs the CRY-04.2 field list (`sync-signin-v1`, origin, nonce, `device_id`) with its device key and sends `POST /v1/signin` with `{"device_id":…,"nonce":…,"signature":…}`. Origin is the server's origin as the client connected to it: `https://`, the host in lower case, `:`, the port in decimal, always written: unlike RFC 6454 section 6.2, which leaves out a scheme's default port, so both sides build the same bytes. The server checks, and any failure gets 401 with one body for every reason:
1. the nonce exists, is unused, not expired and bound to that `device_id`;
2. the device exists and is not revoked;
3. the signature verifies with the stored device public key over the field list built with the server's own origin (its start flag, or `https://127.0.0.1:<bound port>`) (CRY-04.4).
The nonce is deleted at the first sign-in attempt that names it and passes SYN-01.8's body checks, whether the sign-in then passes or fails (one use). A body that fails SYN-01.8 (for example a signature of the wrong length) gets 400 and leaves its nonce, because no signature was checked (LD-327 (3)).

SYN-04.5 **Session** (P5; OWASP Session Management). A passed sign-in makes a 32-byte token from larsal-crypto's random source and answers `{"token":…,"idle_seconds":900,"expires":…}`. The server stores only the token's SHA-256 and looks sessions up by it: an index lookup, with no compare of a token or its hash in Larsal's code, so a timing difference can show only bits of the hash of a 256-bit random value (CRY-04.11 holds; LD-329 (3)). A session ends 15 minutes after its last use (idle) and 8 hours after it was made (absolute), on the server's clock (OWASP: 15 to 30 minutes idle for low-risk applications; 4 to 8 hours absolute for a working day); then it gets 401 and its row is deleted. There are no refresh tokens: the Mac signs in again with its device key, which asks the user nothing.

SYN-04.6 **The client's token.** Larsal keeps the token in memory only: never on disk, in the state file, a log or the pasteboard. On a 401 it signs in again once (SYN-03.10).

SYN-04.7 **Sign out.** `POST /v1/signout` deletes this session's row: 204. The token gets 401 from then on.

SYN-04.8 **Devices** (E17-S3). `GET /v1/devices` lists the account's devices: `{"devices":[{"device_id","name","added","last_seen","this_device"}]}`. `last_seen` is the time of the device's last session use, kept to the minute. `DELETE /v1/devices/{device_id}` revokes a device of this account: its row, its sessions and its open challenges go, and its next call and its next sign-in get 401. A Mac may revoke itself. Revoking the account's last device gets 409 (the account would be reachable only by its Recovery Kit, SYN-06.12, and before E17 not at all). Another account's device id gets 404.

SYN-04.9 **Sign out everywhere** (E17-S3). `POST /v1/devices/signout-everywhere` deletes every session of the account, this one included, and every device but this one: 204. This Mac then signs in again. Each other Mac, at its next contact, gets 401 and then 401 on sign-in; it then drops its cached account data for that server: its device key, the account secret and keys (SYN-06.8), its pinned keys and its sync links (SYN-03.3). It keeps every local vault file unchanged and every key-file part a local vault still needs to open (SYN-03.15); Larsal offers to save each part as a key file (SYN-03.12).

SYN-04.10 **What the server holds and sees** (P5; plan/architecture.md, "What the server sees"). Account ids; device ids, public keys, names, added and last-seen times; the SHA-256 of each session token; open nonces; IP addresses; each uploaded vault's outer header, in clear by format, without field 12 (LD-427, SYN-03.14). Never a password or a value made from one (except the account blob of SYN-06.4, which also needs the account secret, and, until E16-S7b, the uploaded file of a password-only vault, against which a server can test a password guess: SYN-03's route table) or a private key in plain form. A request carries its session token; the server keeps only the token's hash.

SYN-04.11 **A second device.** From E17-S2 a second device joins only by SYN-06.11's approval or SYN-06.12's Recovery Kit, and from E20-S5 and E20-S7 a browser only by SYN-06.15's approval (SYN-06.11's steps, its claim through WEB-03's routes) or SYN-06.16's registration, each with the identity key's signature (SYN-06.19), in tests too: no other route, seam or helper registers a device key. (Until E17-S2 a server test helper did.)

SYN-04.12 **A browser is a device** (E20-S5, E20-S7; B23, B24; WEB-03; SW-08). A browser's device key is its passkey. Its `devices` row has the kind browser (SYN-02.3) and holds the passkey's P-256 public key (65 bytes, SEC1, unique over the store as every device key is), its credential id, its user handle, its sign count, its BE and BS flags (WEB-03.5), the name `Browser`, and the device approval signature with the id it covers (SYN-06.19). A browser signs in only by WEB-03.6's assertion, never by SYN-04.4; a Mac only by SYN-04.4, never by WEB-03.6: `POST /v1/signin` with a browser's device id, and an assertion whose credential id names no browser, get the 401 of their route. The server makes a browser's row only after the identity key's signature verifies (SYN-06.15, SYN-06.16): no browser is listed, syncs or signs in before that (AT-L12, AT-M10).

SYN-04.13 **A browser's session** (LD-274 (5); B20; WEB-03.7; LD-873, AT-M03). As SYN-04.5, with an absolute end 4 hours after it was made (a Mac's stays 8) and the same idle end of 15 minutes; no refresh: the page signs in again with its passkey. The session row names the device, so the server knows the kind. A browser's session serves only the routes the web vault calls: `GET /v1/vaults`, `GET /v1/vaults/{vault_id}`, `GET /v1/vaults/{vault_id}/keypart`, `GET /v1/account/keys`, E17-S3's confirm of its own request (on the route E17-S3 gives it), `POST /v1/web/approvals/claim-existing`, `PUT` and `GET /v1/web/prf`, and `POST /v1/signout`. Every other session route answers a browser's token 403 `forbidden` and does nothing: so a browser cannot list or revoke devices, sign out everywhere, approve a device, or write a vault, a key-file part or the account keys (E20-S10 and later stories add their routes to this list). A pending browser (E17-S3: sealed by E, not yet confirmed) signs in as WEB-03.6 says, and its session serves less. The server judges by the device's state at each request, not at the sign-in: while the device is pending, the session serves only `GET /v1/account/keys`, E17-S3's confirm of its own request and `POST /v1/signout`, and every other route answers 403 `forbidden` and does nothing; once the confirm has made the device active, the same token serves the full list above, with no second sign-in (WEB-03.10 steps 7 to 10). This is E20's own rule. E20 needs two things of E17-S3's confirm (SYN-06.15 step 4): that it accepts a pending browser's session, and that it ends a `claim-existing` request (SYN-06.17, WEB-03.12) under an active browser's session, with no pending device and no device change. SYN-06.16's recovery session is not a device's session: its token serves only the routes WEB-03.8 names for it.

SYN-04.14 **The device list with browsers** (E20-S7; AT-L12). From E20-S7 each item of `GET /v1/devices` has four more fields: `kind` (`"mac"` or `"browser"`) and, for a browser, `public_key`, `device_signature` and `signed_id` (the approval id or registration id the signature covers; each `""` for a Mac). Each Mac verifies every browser item before it shows it: the signature over the field list (`sync-device-v1`, `account_id`, `public_key`, `signed_id`) with the identity key this Mac pinned (CRY-05.6). An item that fails is shown with `MSG-ACCOUNT-BROWSER-UNSIGNED`, and the Mac offers to revoke it; one that passes is shown with `MSG-ACCOUNT-KIND-BROWSER`. Revoking a browser (SYN-04.8) also deletes its PRF blob (SYN-06.18). Revoke, the 409 for the last device, a pending device (E17-S3) and sign out everywhere (SYN-04.9, called from a Mac) treat a browser as any device. A Mac's own item and its fields are unchanged.

SYN-04.15 **What the server holds for a browser** (SYN-04.10; SW-03). Beside SYN-04.10's list: each browser's passkey public key, credential id, user handle (64 random bytes, WEB-03.3), sign count, BE and BS flags, device approval signature and its id; its PRF blob (SYN-06.18), which it cannot open; open sign-in and registration challenges (kinds 2 and 3, SYN-02.3); recovery sessions as the SHA-256 of their tokens; the web origin, the RP ID and the web files (WEB-02). Never a passkey's private key (it stays in the user's passkey provider), a PRF output, or anything that opens the PRF blob or the account blob.

## Edge cases and errors

- A nonce used for a sign-in with another device id: 401, and the nonce is gone for its own device too.
- A sign-in 301 s after its challenge: 401 (expired).
- A signature over the origin `https://localhost:8443` sent to a server whose origin is `https://127.0.0.1:8443`: 401 (another origin).
- A signature with a high S value from the Secure Enclave: accepted (CRY-04.4).
- Revoking a device while its sync run is in the middle of a PUT: the PUT that started before the revoke may finish; the next call gets 401.
- The Mac's clock is wrong: no effect; every expiry is checked on the server's clock.
- A device name of 65 Unicode scalar values, or one with a line feed (U+000A, category Cc): 400.
- An account whose only device left is a browser (its Mac revoked itself): the browser cannot approve or revoke (SYN-04.13), so a new Mac joins by the Recovery Kit (SYN-06.12).
- A browser's passkey synced to the user's phone by the passkey provider signs in from there as the same browser device (WEB-03.15).

## Security notes

- **No password, no verifier (SV-01, AT-L08).** SRP and OPAQUE both leave a record a corrupted server can attack offline (RFC 5054 section 3.3; RFC 9807 section 10.11); Larsal's vaults never depend on the server, so sign-in needs no password at all. The server holds public keys, which cannot be guessed back into anything (P5).
- **Replay and relay (AT-L07).** The nonce is one-time and short-lived, the origin binds the signature to this server, and the device id binds it to this device; a signature captured by another server or replayed later does not sign in.
- **Stolen database (SV-03).** Token hashes cannot be turned back into tokens; a copy of the sessions table signs in nobody.
- **Device names are seen by the server.** Larsal never fills in the computer name, so the default holds no personal data.
- **Rate limits** (SYN-01.12). A signature cannot be guessed, so the rate limits only slow the spraying of nonces and signatures.

## Test cases

| Case | Given | When | Then |
|---|---|---|---|
| T01 SYN-04.1 software key (E16-S6) | The test-seam key | Sign a message through `device_key.rs`; verify with larsal-crypto (CRY-04.4) | Verifies; no function of `device_key.rs` returns 32 private bytes |
| T02 SYN-04.2 new account | Empty server | `POST /v1/accounts` with key K and name "Mac"; again with K; then, each with a new key, a name of 0 characters, one of 65 ASCII letters, "Ma" U+0007 "c", one of 65 "ä" (U+00E4, 130 bytes in UTF-8), one of 64 ASCII letters, and one of 64 "ä" (128 bytes) | 201 with two 32-hex ids; then 409; then 400, 400, 400 and 400, with no row made; then 201 and 201 |
| T03 SYN-04.3 probe | Server with device d1; unknown id d9 | Challenge for d1 and d9 | Both replies have the same fields and sizes |
| T04 SYN-04.4 valid sign-in | d1 with key K | Challenge, sign with K, sign in | 200 with a 43-character token; the `sessions` row holds only its SHA-256 (SYN-02.3) |
| T05 SYN-04.4 each failure (E16-S5) | d1, d2 | Sign in with: a reused nonce; the nonce of d2; another origin; d2's id with d1's signature; one changed byte of the signature; one changed byte of the message; a nonce 301 s old | 401 each time with equal bodies |
| T06 SYN-04.4 one use | d1 | Sign in with a wrong signature, then with the right one on the same nonce | Both 401 |
| T07 SYN-04.5 expiry | Test clock | Use a session at 0 and at 14 min; then wait 16 min; separately use it every 10 min for 8 h 10 min | Works at 14 min; 401 after 16 min idle; 401 after 8 h even with use |
| T08 SYN-04.6 token stays in memory | A client that signed in | Search the state file, logs and the client's files | No token |
| T09 SYN-04.7 sign out | A session | Sign out; then `GET /v1/vaults` | 204; then 401 |
| T10 SYN-04.8 revoke (E16-S5, E17-S3) | d1 and d2 of one account | d1 revokes d2; d2 calls `GET /v1/vaults`; d2 signs in; d1 revokes itself while d2 is gone | 204; 401; 401; 409 (the last device) |
| T11 SYN-04.8 list | d1, d2 | `GET /v1/devices` from d1 | Two items; `this_device` true for d1 only; `last_seen` to the minute |
| T12 SYN-04.9 sign out everywhere (E17-S3) | d1, d2, d3; d2 has vault D linked | d1 signs out everywhere; d2 syncs | d1 signs in again; d2 gets 401 twice, drops its account data and link; D's file on d2 byte-identical and still opens with its password and part; the `sessions` table holds only d1's new session |
| T13 SYN-04.10 no password | A full E16-S7a run | A test proxy reads every request | No password and no value made from one (P5). The test searches every request and reply for the password, its SHA-256 (FMT-04.1), the composite key (FMT-04.5) and the transformed key of each device's last save (FMT-04.11), each raw, as hex and as base64. Keys made from those with a file's random seeds are not searched: each save makes new ones, so a fixed search would prove little. What keeps them out is that larsal-sync's `client.rs` builds every request from file bytes, ids, the public key and a signature, and takes no key |
| T14 SYN-04.11 helper gone (E17-S2), seams only in tests (E16-S9) | A release build of larsal-server; the test build's seams (`TestSeams`, built only with `cfg(any(test, feature = "test-seams"))`) | Look for the helper's route or symbol, and for a seam that writes a device row; list the seams | Absent: a second device joins only by SYN-06.11 or SYN-06.12. The seams are exactly, in order: `set_clock`, `allow_unsigned`, `requests`, `refuse_uploads`, `refuse_sessions`; none opens the store or names a device |
| T15 SYN-04.3 lifetime, no push-out | d1; test rate limit raised to 100 | Get challenge c1; get 20 more challenges for d1; sign in with c1 at 299 s | 200: c1 was not pushed out and had not expired |
| T16 SYN-04.11 browser paths (E20-S7) | A release build of larsal-server | Look for every code path that inserts a `devices` row | Only SYN-04.2's first device, SYN-06.11 step 5's seal (a browser's code path too), SYN-06.12 and SYN-06.16's registration; each of the last three after a signature check |
| T17 SYN-04.12 kinds apart (E20-S5) | A Mac d1 and a browser b1 of one account | `POST /v1/signin` naming b1's device id with any signature; a WebAuthn sign-in whose credential id is unknown; read every browser row after WEB-03's T10 and T12 | 401; 401; each browser row holds the rule's fields, and its signature verifies independently with the identity key (CRY-05's verify) |
| T18 SYN-04.13 browser session (E20-S5) | A browser session; a recovery session; test clock | Use the browser session past 4 h with calls every 10 min; with a fresh one call `GET /v1/devices`, `DELETE /v1/devices/{d1}`, `POST /v1/devices/signout-everywhere`, `POST /v1/approvals`, `PUT /v1/vaults/{v}`, `PUT /v1/vaults/{v}/keypart`, `PUT /v1/account/keys`; then the same with the recovery session's token | 401 after 4 h; 403 for each of the seven and no row changed; 401 for each with the recovery token |
| T19 SYN-04.14 list with browsers (E20-S7) | d1 (Mac) and b1 (browser, PRF blob kept) | d1 lists; a test server that swaps b1's `public_key` in the list; d1 revokes b1 | `kind`, `public_key`, `device_signature`, `signed_id` as the rule says and the check passes (`MSG-ACCOUNT-KIND-BROWSER`); the swap gives `MSG-ACCOUNT-BROWSER-UNSIGNED` with the offer to revoke; after the revoke b1's sessions and PRF blob are gone and its sign-in gets 401 |
| T20 SYN-04.15 server holds (E20-S9) | A full web run with PRF, a test proxy and the store; the virtual authenticator's private key and PRF output, read through CDP | Search every row, file and log for that private key and PRF output, raw, hex and base64 | Not found; the browser's row holds only the rule's values |
| T21 SYN-04.13 a pending browser's session (E20-S7) | WEB-03 T10's run, with a test build of `app.js` that pauses after WEB-03.10 step 8 and makes calls with the pending session | Before the confirm: `GET /v1/account/keys`, `GET /v1/vaults`, `GET /v1/web/prf`, `PUT /v1/web/prf` with a 62-byte blob, `POST /v1/web/approvals/claim-existing`; then the confirm; then `GET /v1/vaults` with the same token | 200; 403, 403, 403 and 403, with no row changed; the confirm makes the device active; then 200 |

## How this was learned

- Public sources only; the reference app has no server.
- spec/research/sync-server.md P5 and sections 4 (SRP, OPAQUE, WebAuthn, the Secure Enclave, TN3137) and 8 (OWASP, NIST).
- Apple, Protecting keys with the Secure Enclave: <https://developer.apple.com/tutorials/data/documentation/security/protecting-keys-with-the-secure-enclave.md>; TN3137: <https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains>.
- OWASP Session Management Cheat Sheet (token entropy, hashed storage, idle 15 to 30 minutes for low-risk applications, absolute 4 to 8 hours): <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html>, read 2026-10-31.
- RFC 6454 (origin serialization): <https://www.rfc-editor.org/rfc/rfc6454.html>. RFC 5054: <https://www.rfc-editor.org/rfc/rfc5054.html>. RFC 9807: <https://www.rfc-editor.org/rfc/rfc9807.html>. Web Authentication Level 3, sections 13.4.3 (a challenge: at least 16 bytes, valid about as long as the upper limit of the ceremony timeout range, 600 s; Larsal takes the shorter default of 300 s, because this sign-in asks the user nothing) and 15.1 (ceremony timeouts: 300,000 to 600,000 ms, default 300,000 ms), read 2026-10-31: <https://www.w3.org/TR/webauthn-3/>.
- Larsal's own value, decided: spec/decisions.md LD-273 (1) (no proven server's default found): a device name of 1 to 64 Unicode scalar values, none in the category Cc (SYN-04.2, SYN-02.3, pinned by T02). Unicode scalar values and the General_Category value Cc (U+0000 to U+001F and U+007F to U+009F), read 2026-10-31: <https://www.unicode.org/glossary/#unicode_scalar_value> and <https://www.unicode.org/reports/tr44/#General_Category_Values>.
- Browsers as devices (SYN-04.11 to SYN-04.15): spec/research/browser-and-web.md B20, B23, B24; WEB-03 and its sources; LD-274 (5) (4 hours, from OWASP's 4 to 8). Added by E20-S1 (2026-11-23); the pending browser's session of SYN-04.13 and T21 added after its second Spec review, and the confirm's two needs after its third (2026-12-04).
- Written by E16-S1 (2026-10-31).
