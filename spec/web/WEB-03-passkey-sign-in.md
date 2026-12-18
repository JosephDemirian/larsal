# WEB-03 Signing in with a passkey and adding a browser

Status: draft (built by E20-S5, on the server: WEB-03.2, WEB-03.4 to WEB-03.7 and the first four routes of WEB-03.8, with T02, T04, T05, T06, T07 and T08 for them; the recovery session's and the registration's rows of T04 and T08 came with E20-S7's second part (`syn06_16_t21_a_recovery_session_and_its_challenge_end_in_time`, `web03_8_t08_t25_methods_limits_and_no_web_vault`), the PRF routes' wait for E20-S9)
Epics: E20-S5 (the WebAuthn reader, the checks, the sign-in routes and the code path's claim on the server), E20-S7 (adding a browser: the page and server sides, the kit path, later visits, the device list), E20-S9 (PRF), E20-S6 (the frames), E20-S11 (attacks)
Parity rows: none in the reference app (it has no server or web vault). Larsal's own rows: SW-03, SW-08 (proposed for plan/security.md); AT-M03, AT-M04, AT-M05, AT-M07, AT-M10 (proposed for plan/attacks-and-checks.md); AT-L12

## What it does

A browser signs in to Larsal's server with a passkey: a WebAuthn credential (ES256, discoverable, with user verification) that the browser's passkey provider keeps. The passkey is the browser's device key: the server stores its public key in a `devices` row of kind browser, sends a one-time nonce as the WebAuthn challenge and checks the assertion as WebAuthn Level 3 section 7.2 says, with Larsal's choices fixed below. No password goes to the server.

A browser is added to an account the way a new Mac is: a Mac that is signed in approves it after both screens show the same code (SYN-05, SYN-06.15), or the user types the Recovery Kit (SYN-06.16). In both, the account's identity key signs the passkey's public key, and the server registers no browser without that signature (AT-L12, LD-860). Where the passkey has PRF, the page keeps the account secret on the server wrapped under a key from the PRF output, so a later visit needs only the passkey and the account password (SYN-06.18); without PRF the browser keeps nothing.

Other cards: WEB-01 owns the pages and what they hold, WEB-02 serving and the web origin, SYN-04 devices and sessions, SYN-05 the compare, SYN-06 the account, the approval and the Recovery Kit, CRY-04 and CRY-05 the crypto.

Design and sources: spec/research/browser-and-web.md B20, B23, B24 (decided: spec/decisions.md LD-274 (2), (5), (7) as amended by LD-860; proposed: LD-860, LD-863, LD-867, LD-868, LD-871, LD-873).

## Inputs and outputs

- In: the web origin and RP ID (WEB-02.2); the user's passkey provider through `navigator.credentials`; an approval code from a Mac, or the Recovery Kit; the account password (WEB-01.7).
- Out: a browser device on the server (SYN-04.12); a session token in the page's memory (WEB-01.18); where PRF works, a PRF blob on the server (SYN-06.18).
- Sizes: nonces and challenges 32 bytes; user handle 64 bytes; credential id 16 to 1,023 bytes; passkey public key 65 bytes (SEC1, CRY-04.4); device approval signature 3,373 bytes (CRY-05.5); PRF input and output 32 bytes; PRF blob 62 bytes. Record limits: WEB-03.8.

## Rules

WEB-03.1 **The passkey** (B23, LD-868; WebAuthn Level 3 section 5.4). The page makes a passkey with `navigator.credentials.create` and exactly these choices:
- `rp`: `{"id": <RP ID>, "name": "Larsal"}`;
- `user`: WEB-03.3's user handle and names;
- `challenge`: a registration challenge (WEB-03.4);
- `pubKeyCredParams`: `[{"type": "public-key", "alg": -7}]` only (ES256: ECDSA on P-256 with SHA-256);
- `authenticatorSelection`: `{"residentKey": "required", "requireResidentKey": true, "userVerification": "required"}`, with no `authenticatorAttachment` (a passkey on this device, a phone or a security key all work);
- `attestation`: `"none"`; no `attestationFormats`, no `excludeCredentials`, no `hints`;
- `timeout`: 300,000 ms (section 15.1's default);
- `extensions`: `{"prf": {}}` (WEB-03.13).
Sign-in uses `navigator.credentials.get` with a sign-in challenge (WEB-03.4), `rpId` = the RP ID, `userVerification: "required"`, an empty `allowCredentials` (the user picks a discoverable passkey), `timeout` 300,000 ms, `extensions: {"prf": {"eval": {"first": <WEB-03.13's input>}}}`, and no `mediation` option (never conditional). Both calls run only inside a click on a Larsal button (WEB-01.20).

WEB-03.2 **Origin and RP ID** (WEB-02.2). Every check below compares `origin` in the client data with the configured web origin, byte for byte, as the browser writes it (no default port), and `rpIdHash` with the SHA-256 of the RP ID. These are not SYN-04.4's origin, which always writes the port and is only for a Mac's sign-in message. An IP host never appears: the server does not start with one (WEB-02.2). Tests: origin `https://site-a.test:<port>`, RP ID `site-a.test` (E7-S7b).

WEB-03.3 **User handle and names** (WebAuthn Level 3 section 14.6.1, "User Handle Contents"; SYN-06.13; LD-868). The server draws a new user handle of 64 random bytes from larsal-crypto's random source for each registration and keeps it with the device; it is never the account id, a device id or anything a person typed. `user.name` and `user.displayName` are both `Larsal ` followed by the first 8 hex digits of the account id in two groups of 4 (`Larsal 3f2a 91c0`), so a person with two accounts can tell their passkeys apart, and no name or email address is ever in a passkey. A fresh handle per registration also means a new passkey never replaces another one of the same account in the provider (section 6.3.2 keys a provider's passkeys by RP ID and user handle).

WEB-03.4 **Challenges** (B23, SYN-04.3; LD-327 (7); WebAuthn Level 3 sections 13.4.3 and 15.1). Each challenge is a nonce of 32 bytes from larsal-crypto's random source, valid 300 s, used once, in SYN-02.3's `challenges` table with its own kind beside kinds 0 and 1:
- kind 2, **sign-in**: `POST /v1/web/signin/challenge` answers `{"nonce","expires"}` to anyone, with no device id and no account id (the user picks a discoverable passkey, so the server learns the device only from the assertion). It is bound to its kind and its expiry only. No count of open sign-in challenges is kept; SYN-01.12's rate limit and the expiry bound them (as SYN-04.3).
- kind 3, **registration**: bound to one approval id (code path, `POST /v1/web/approvals/challenge`) or one registration id (kit path, `POST /v1/web/registration/challenge`). One is open per id: a new one replaces the one before. It also ends with its request, so `expires` is never later than the request's own end. A request that is claimed already gives none: 409 `conflict`, and the request ends, as at a second claim (SYN-06.11).
A nonce of one kind never passes a route of another kind, nor SYN-04.4 or SYN-06.12 (kinds 0 and 1). A sign-in uses up the nonce of its nonce field. A claim whose code is right uses up its request's challenge and the nonce its client data names.

WEB-03.5 **Registration checks** (B23; WebAuthn Level 3 section 7.1, steps as the Recommendation numbers them; LD-868). The server checks a new passkey at `POST /v1/web/approvals/claim` (SYN-06.15) and at `POST /v1/web/registration` (SYN-06.16), with larsal-proto `webauthn.rs` (a CBOR and COSE reader with a fuzz target, SYN-01.15). Steps 1 to 4 run in the page. A failed check gets 400 `bad_request` (409 where the table says so), stores nothing and uses up the challenge, and any other nonce the client data names; the request stays open, so the page may ask for another challenge until the request's 15 minutes end. WebAuthn Level 3's test vectors check the reader and the signature, not this policy: the authenticators they come from do not verify the user (the vector "ES256 Credential with No Attestation" has the flags byte 0x59 at registration and 0x19 at sign-in, so UV is clear in both). So E20-S5's larsal-proto tests parse each vector and verify its assertion's signature with its credential key, and the server then refuses the vector's claim at step 16 (400); the claim that passes is a virtual authenticator's with user verification (T05).

| Section 7.1 step | What it checks | Larsal's choice |
|---|---|---|
| 5, 6 | `clientDataJSON` decoded as UTF-8 and parsed as JSON | Strict UTF-8 (a leading byte order mark is dropped, as UTF-8 decode does); parsed with larsal-model `json.rs`: one object, no duplicate key, at most 4,096 bytes |
| 7 | `type` | Exactly `webauthn.create` |
| 8 | `challenge` | The base64url of an open kind 3 nonce bound to this request's approval id or registration id |
| 9 | `origin` | Exactly the web origin (WEB-03.2) |
| 10 | `crossOrigin` | Absent or `false`; `true` is refused (the page is never framed, WEB-02.5) |
| 11 | `topOrigin` | Absent; present is refused |
| 12 | Hash of `clientDataJSON` | SHA-256, kept for nothing else (attestation `none`) |
| 13 | `attestationObject` decoded as CBOR into `fmt`, `authData`, `attStmt` | CTAP2's canonical form, which section 2.4 says every authenticator and browser must write: definite lengths, the shortest head, no tags, the keys of a map in order and each once; any other form is refused. At most 16,384 bytes, and extension data at most 8 levels deep, its own map counted; the AT flag set; extension data (ED flag) is one map, read past and ignored |
| 14 | `rpIdHash` | The SHA-256 of the RP ID |
| 15 | UP flag | Set (Larsal never uses conditional mediation) |
| 16 | UV flag | Set: user verification is required |
| 17 | BE and BS flags | BS set with BE clear is refused |
| 18, 19 | Backup eligibility and state | Both kinds of passkey are taken (synced and device-bound); BE and BS are stored with the device (WEB-03.15) |
| 20 | The credential public key's algorithm | COSE `kty` 2 (EC2), `alg` -7, `crv` 1 (P-256), `x` and `y` of 32 bytes each, and no other algorithm; the point checked as CRY-04.4 says and kept as its 65-byte SEC1 form |
| 21, 22 | `fmt` and `attStmt` | `fmt` exactly `none` with an empty `attStmt` map; any other format is refused |
| 23, 24 | Attestation trust | None needed: Larsal does not use the authenticator's model; the UV flag is its policy |
| 25 | Credential id length | 16 to 1,023 bytes (16: section 4's least credential id); it equals the `credential_id` field of the request |
| 26 | Credential id not registered | Not the credential id of any device, pending device or open claim; else 409 `conflict`. The public key is also unique over all devices (SYN-02.3); else 409 |
| 27 | The credential record | Credential id, public key, sign count from `authData`, BE, BS, user handle, the kind browser |
| 28 | Extensions | The server does not see client extension results; authenticator extension outputs are ignored |
| 29 | Store | The code path stores the record in the approval's row at the claim and makes the device at the seal (SYN-06.15); the kit path makes the device at once (SYN-06.16) |

WEB-03.6 **Sign-in checks** (B23; WebAuthn Level 3 section 7.2; LD-868). `POST /v1/web/signin` with WebSignIn (WEB-03.8). Every failure gets 401 `unauthorized` with one body for every reason, as SYN-04.4; a body that fails SYN-01.8 gets 400 and leaves its nonce. Steps 1 to 4 run in the page; step 5 does not apply (`allowCredentials` is empty). The steps are numbered as the Recommendation of 25 August 2026 numbers section 7.2, all 25 of them (read 2026-12-14, E20-S5); the editor's draft numbers them the same.

| Section 7.2 step | What it checks | Larsal's choice |
|---|---|---|
| 6 | The device | `credential_id` names a device of kind browser that is not revoked (an active device, or a pending one of E17-S3's open approval, whose session SYN-04.13 limits until the confirm); `user_handle` is present and equals that device's handle |
| 7 to 9 | Decode and parse `clientDataJSON` | As WEB-03.5 steps 5 and 6 |
| 10 | `type` | Exactly `webauthn.get` |
| 11 | `challenge` | The base64url of the request's `nonce`, an open kind 2 nonce |
| 12 | `origin` | Exactly the web origin |
| 13, 14 | `crossOrigin`, `topOrigin` | As WEB-03.5 steps 10 and 11 |
| 15 | `rpIdHash` | The SHA-256 of the RP ID; `authenticator_data` 37 to 4,096 bytes with the AT flag clear (section 6.1 lets only a registration set it), its extension data read past as in WEB-03.5 step 13 |
| 16 | UP flag | Set |
| 17 | UV flag | Set |
| 18 | BE and BS | BS set with BE clear is refused |
| 19 | Backup state against the record | BE must equal the stored BE (a change means another authenticator); BS is stored anew |
| 20, 21 | The signature | ECDSA P-256 over `authenticator_data` followed by the SHA-256 of `client_data_json`, with the device's public key, through larsal-crypto's P-256 verify (CRY-04.4: strict DER, high S accepted) |
| 22 | Sign count | When the stored count and the new one are both 0 (a synced passkey), nothing is checked; when either is not 0, the new count must be greater than the stored one, else 401 (a sign of a cloned authenticator; section 7.2 leaves the reaction to the RP, and Larsal refuses); a greater count is stored |
| 23 | Extensions | Not seen by the server (the PRF results stay in the page) |
| 24, 25 | Update and go on | The device's sign count, BS and `last_seen` (to the minute, SYN-04.8); then the session (WEB-03.7) |

WEB-03.7 **The session** (SYN-04.5, SYN-04.13, LD-274 (5)). A passed sign-in answers WebSession: a 32-byte token as SYN-04.5 makes it, `idle_seconds` 900, `expires` 4 hours after it was made, the `device_id` and `account_id`, and `public_key`, the device's passkey public key. After every passed sign-in, before the page makes any other request with the session, larsal-web checks that this key verifies the assertion the page just made (`signin_key`, WEB-01.3), so the server cannot make the page present a key of the server's choosing (it is N's device key in a later visit's compare, WEB-03.12); a key that fails gives `MSG-WEB-SERVER-ERROR`, and the page locks (WEB-01.17). In WEB-03.11's add, `signin_key` also wipes the account secret unless that sign-in gave a PRF output (WEB-01.3). The page keeps the token as WEB-01.18 says and sends it as `Authorization: Bearer` (SYN-01.5). There is no refresh: after 4 hours, or 15 minutes unused, the page signs in again with the passkey.

WEB-03.8 **Routes** (SYN-01.4). The browser's new routes; every record is one JSON object as SYN-01.8 says (byte strings base64url without padding, ids 32 lowercase hex digits, times whole seconds), and SYN-01.8 lists the records too.

| Method and path | Auth | Body in | Body out | Statuses | Story | Rule |
|---|---|---|---|---|---|---|
| `POST /v1/web/signin/challenge` | none | none | Challenge `{"nonce","expires"}` | 200, 429 | E20-S5 | WEB-03.4 |
| `POST /v1/web/signin` | none | WebSignIn | WebSession | 200, 400, 401, 429 | E20-S5 | WEB-03.6 |
| `POST /v1/web/approvals/challenge` | approval code | none | WebRegistrationChallenge | 200, 401, 409, 429 | E20-S5 | WEB-03.4, SYN-06.15 |
| `POST /v1/web/approvals/claim` | approval code | WebClaim | ApprovalClaimed | 201, 400, 401, 409, 429 | E20-S5 | WEB-03.5, SYN-06.15 |
| `POST /v1/web/approvals/claim-existing` | session of a browser device | WebClaimExisting | ApprovalClaimed | 201, 400, 401, 403, 409, 429 | E20-S7 | SYN-06.17 |
| `POST /v1/web/recovery/signin` | none | WebRecoverySignIn | WebRecoverySession | 200, 400, 401, 429 | E20-S7 | SYN-06.16 |
| `POST /v1/web/registration/challenge` | recovery session | none | WebRegistrationChallenge | 200, 401 | E20-S7 | WEB-03.4, SYN-06.16 |
| `POST /v1/web/registration` | recovery session | WebRegistration | WebRegistered | 201, 400, 401, 403, 409 | E20-S7 | WEB-03.5, SYN-06.16 |
| `PUT /v1/web/prf` | session of a browser device | PrfBlob | none | 204, 400, 401, 403 | E20-S9 | SYN-06.18 |
| `GET /v1/web/prf` | session of a browser device | none | PrfBlob | 200, 401, 403, 404 | E20-S9 | SYN-06.18 |

The records:
- **WebSignIn** `{"nonce","credential_id","client_data_json","authenticator_data","signature","user_handle"}`: nonce 32 bytes; credential id 16 to 1,023; client data 1 to 4,096 (the bytes the browser gave); authenticator data 37 to 4,096; signature 8 to 72 (DER); user handle 64. `user_handle` alone may be missing (the browser's field is null when the authenticator gave none): the record then passes SYN-01.8 and fails WEB-03.6 step 6, so 401, with the nonce used up. One of another length, the empty string too, is 400.
- **WebSession** `{"token","idle_seconds","expires","device_id","account_id","public_key"}`: the public key 65 bytes.
- **WebRegistrationChallenge** `{"id","account_id","challenge","user_handle","expires"}`: `id` the approval id (code path) or the registration id (kit path); challenge 32 bytes; user handle 64; `expires` the first second at which the challenge is refused.
- **WebClaim** `{"device_name","credential_id","client_data_json","attestation_object"}`: device name as SYN-04.2 (the page sends `Browser`); attestation object 1 to 16,384 bytes.
- **WebClaimExisting** `{"code"}`: the approval code as the 26 base32 characters of SYN-06.11 step 2, as a JSON string.
- **WebRecoverySignIn** `{"account_id","nonce","signature"}`: the recovery key's Ed25519 signature, 64 bytes (SYN-06.16).
- **WebRecoverySession** `{"token","expires","registration_id"}`: a 32-byte token, `expires` 15 minutes after it was made, the registration id 16 bytes as 32 hex digits.
- **WebRegistration** `{"device_name","credential_id","client_data_json","attestation_object","device_signature"}`: the device signature 3,373 bytes.
- **WebRegistered** `{"device_id"}`.
- **PrfBlob** `{"blob"}`: exactly 62 bytes (SYN-06.18).
Six of them are SYN-01.12's sign-in routes (10 a minute per IP address): `POST /v1/web/signin/challenge`, `/v1/web/signin`, `/v1/web/approvals/challenge`, `/v1/web/approvals/claim`, `/v1/web/approvals/claim-existing` and `/v1/web/recovery/signin`. A browser's session serves only the routes SYN-04.13 lists and gets 403 at every other session route (LD-873); a Mac's session gets 403 at `claim-existing` and at the two PRF routes (SYN-01.4). A recovery session's token is a Bearer token that only `GET /v1/account/keys`, the two registration routes and `POST /v1/signout` take; every other route answers it 401 as an unknown token (SYN-06.16). The existing routes a browser also calls are unchanged: SYN-06.11's approval routes with the approval code (commit, reveal, the request's GET and DELETE), `POST /v1/recovery/challenge`, `GET /v1/account/keys`, `GET /v1/vaults`, `GET /v1/vaults/{vault_id}`, `GET /v1/vaults/{vault_id}/keypart` and `POST /v1/signout`.

WEB-03.9 **Adding a browser: the choice** (B24). The sign-in screen offers Add this browser (`MSG-WEB-SIGNIN-ADD`), which shows `add-choose`: Use a code from my Mac (WEB-03.10) or Use my Recovery Kit (WEB-03.11). Either way the user types the account password in this browser (P6 unchanged). The browser's device name is `Browser`; Larsal never sends the browser's or the computer's name, or anything from the user agent.

WEB-03.10 **By a code from a Mac: the page's steps** (SYN-06.15, which names SYN-06.11's steps; LD-860).
1. On the Mac, the user picks Add a Browser; the Mac shows `MSG-ACCOUNT-ADD-BROWSER` with the code (SYN-06.15 step 1).
2. In `add-code`, the user types the code; the page reads it case-blind, with spaces, tabs and `-` ignored (SYN-06.11 step 2), and asks for a registration challenge with `Authorization: Approval <code>`.
3. In `add-passkey`, inside the user's click, the page makes the passkey (WEB-03.1) and sends WebClaim with the same code. The server runs WEB-03.5 and takes the passkey's public key as N's device public key of SYN-06.11 step 2.
4. larsal-web makes the one-request X-Wing key pair (SYN-06.14; CRY-05 T31, which LD-670 gives E20-S7) and `n_C`, and the page sends the commitment with the code (SYN-06.11 step 2), with `K_C` = the field list (the passkey's public key, the one-request public key).
5. The page reads the request with the code, at most once a second, until E's `K_R` and `n_R` are there (step 3); it sends the reveal (step 4), and shows the code from larsal-web with `MSG-WEB-COMPARE` (`add-compare`; SYN-05.5: two buttons, neither the default, no way past them).
6. After Codes match, it waits (`add-wait-mac`) and reads the seal with the code. larsal-web checks that the seal's signer is the identity key in `K_R` and opens it with the info it builds itself (step 6).
7. In `add-finish`, inside the user's click, the page signs in with the new passkey (WEB-03.6) as the pending device (E17-S3), asking for PRF. Until step 9 this session serves only SYN-04.13's routes for a pending device.
8. The page reads the account keys with the pending session and asks for the account password (WEB-01.7); larsal-web checks that the unwrapped identity seed gives the identity public key it compared (step 6).
9. The page takes E17-S3's confirm with the pending session (SYN-06.15 step 4): the device is active.
10. With the same session, which now serves SYN-04.13's full list (no second sign-in): where the sign-in gave PRF results, the page keeps the PRF blob (WEB-03.13). Then the vault list (WEB-01.8).
Codes differ on either side, a failed check at steps 6 or 8, a refusal at any step, Cancel, or 15 minutes end the add as WEB-03.16 says: the page sends `DELETE /v1/approvals/{approval_id}` with the code (E17-S3 removes the pending device), signs out the pending session where step 7 made one, and drops the instance after the `lock` operation and the zero-fill, so it holds nothing; Codes differ, a failed check at step 6 and 15 minutes show `MSG-WEB-COMPARE-FAILED` (`add-failed`), a refusal its own message (WEB-03.14), and a failed check at step 8 is WEB-01.7's lock. A wrong account password at step 8 does not end it: it may be typed again while the request is open (15 minutes from step 1).

WEB-03.11 **By the Recovery Kit: the page's steps** (SYN-06.16; ruling LD-860).
1. In `add-kit`, the user types or pastes the kit into one text field (a paste is the user's own act; the page never reads the clipboard, WEB-01.14). larsal-web reads it as SYN-06.7's reader does; a text that does not read gives `MSG-WEB-KIT-UNREADABLE`.
2. The kit's `Server:` line must name this page's origin: same scheme, the same host in lower case and the same port, where an origin without a port means 443. Else `MSG-WEB-KIT-OTHER-SERVER`, naming the kit's server, and nothing is sent. The `Fingerprint:` line is read and not checked: a page cannot see the server's certificate, and the browser checks it with its own trust (WEB-02.3).
3. larsal-web derives the recovery seed (SYN-06.5); the page gets a nonce with `POST /v1/recovery/challenge` and sends WebRecoverySignIn, signed by larsal-web. The reply is a recovery session and a registration id; no device exists yet.
4. The page reads the account keys with the recovery session and asks for the account password (`add-kit-password`). larsal-web unwraps the blob with the kit's account secret and the password and runs SYN-06.6's checks of the record (the receiving key's binding verifies with the identity key; the unwrapped identity private key gives the record's identity public key). A blob that does not open: `MSG-WEB-KIT-FAILED`, the same words for a wrong kit and a wrong password, and the password may be typed again; a failed check of the record: WEB-01.7's lock. From here wasm keeps the account secret until step 6 (for the PRF blob) and the identity private key until the lock (WEB-01.3, WEB-04.10).
5. The page asks for a registration challenge with the recovery session and, inside the user's click (`add-passkey`), makes the passkey (WEB-03.1). larsal-web reads the passkey's public key from the attestation object with larsal-proto's reader, signs the device approval (SYN-06.19) with the identity private key, once for this add. The page sends WebRegistration; the server runs WEB-03.5 and SYN-06.16's checks and answers WebRegistered. The recovery session ends.
6. In `add-finish`, inside the user's click, the page signs in with the new passkey (WEB-03.6), asking for PRF: `prf_keep` takes the PRF output as soon as the assertion returns, and `signin_key` then checks WebSession's key and wipes the account secret unless a PRF output is kept (WEB-01.3). Where one is, `prf_wrap` makes the PRF blob and wipes both, and the page sends it with `PUT /v1/web/prf` (WEB-03.13). Then the vault list.
A kit that does not read or names another server, a refusal at steps 3 to 6 (one at step 5 also uses up the registration id), and Cancel end the add as WEB-03.16 says: the page signs out the recovery session where step 3 made one and drops the instance after the `lock` operation and the zero-fill, so wasm holds neither the account secret nor the identity private key, and shows the end's message in `add-choose` (WEB-03.16); the user starts again with the kit.

WEB-03.12 **Later visits** (SYN-06.17; LD-867). Every visit starts with the passkey sign-in (WEB-03.6). The page then needs the account secret:
- with PRF results from the sign-in and a PRF blob from `GET /v1/web/prf` that opens (SYN-06.18): straight to the account password (WEB-01.7);
- otherwise `known-choose` offers a code from a Mac or the Recovery Kit (`MSG-WEB-KEPT-FAILED` first, when there were PRF results but no blob opened). With a code: the page sends WebClaimExisting with its session (a code whose request is of another account answers 401, as a wrong code does, SYN-06.17: `MSG-WEB-CODE-WRONG`); then WEB-03.10's steps 4 to 6, 8 and 9 run, with this device's passkey public key (from WebSession, checked against this visit's assertion, WEB-03.7) as N's device key in `K_C`; there is no new passkey, no second sign-in and no new device (SYN-06.17), and the confirm in step 9 uses this session. With the kit: WEB-03.11's steps 1 and 2, then the kit's `Account:` line must equal the session's account id (else `MSG-WEB-KIT-OTHER-ACCOUNT`); the page reads the account keys with its session and runs WEB-03.11's step 4; there is no recovery sign-in and no registration.
A try by code or kit that does not succeed ends as WEB-03.16 says: the page signs out, drops the instance and shows `signin` with the end's message; the user signs in again with the passkey.
No later visit makes a second `devices` row for this browser.

WEB-03.13 **PRF on the page** (B24; WebAuthn Level 3 section 10.1.4; SYN-06.18; LD-871). At registration the page asks `prf: {}` and does not depend on its `enabled` answer. At every sign-in it asks `prf: {"eval": {"first": P_in}}` with `P_in` = the SHA-256 of the CRY-04.2 field list (`sync-web-prf-input-v1`), 32 bytes (94953520ce93b515b571c89f7ecebf627bed6a8eebe0a380737d8e2a135ca834 in hex, larsal-proto's `prf::INPUT`), the same for every account and passkey (each passkey's PRF differs anyway, and the browser hashes the input again with the `WebAuthn PRF` prefix before the authenticator sees it). When `results.first` is there, the page copies its 32 bytes into larsal-web (`prf_keep`) as soon as the assertion returns, so before the sign-in request and before `signin_key` (WEB-03.7), and fills its own buffer with zeros at once. Once the account unlock and the sign-in have both run (in WEB-03.11's add the unlock comes first, and the blob is made right after the step-6 sign-in's `signin_key`), when that sign-in gave PRF results and no blob was opened in this visit, larsal-web makes the PRF blob (`prf_wrap`, which wipes the account secret and the PRF output) and the page sends it with `PUT /v1/web/prf`. Without PRF results nothing is kept, and once both have run the page shows `MSG-WEB-NOT-KEPT` once.

WEB-03.14 **What the page shows for each failure** (SYN-01.9: never the server's text). The page maps by its own state:
- `navigator.credentials` or `PublicKeyCredential` missing, or the page not a secure context: `MSG-WEB-NO-WEBAUTHN`.
- A WebAuthn call rejected with `NotAllowedError` (cancelled, timed out, or no passkey for this site; browsers do not tell these apart): `MSG-WEB-PASSKEY-CANCELLED`. Any other rejection (`SecurityError`, `NotSupportedError`, `InvalidStateError`, `ConstraintError`, `UnknownError`): `MSG-WEB-PASSKEY-FAILED`.
- 400 at the claim or the registration (a passkey WEB-03.5 refuses): `MSG-WEB-PASSKEY-UNSUITABLE`.
- 401 at the sign-in: `MSG-WEB-SIGNIN-REFUSED`. 401 at a route with the approval code, or at `claim-existing`: `MSG-WEB-CODE-WRONG`; 409 there: `MSG-WEB-CODE-USED`. 401 at the recovery sign-in or at the registration challenge, 401 or 403 at the registration: `MSG-WEB-KIT-FAILED`.
- 429 at any route: `MSG-WEB-RATE-LIMITED`.
- A failed `fetch` (no connection, TLS failure): `MSG-WEB-NETWORK`. A 5xx, another status, or a reply that fails SYN-01.8 or SYN-01.10: `MSG-WEB-SERVER-ERROR`.
- 401 on any session route after sign-in: the page locks with `MSG-WEB-SESSION-ENDED` (WEB-01.17).
- 403 on a route under a browser device's session: the device is still pending, an add that did not finish (SYN-04.13), and the page locks with `MSG-WEB-ADD-UNFINISHED` (WEB-01.17). (403 at the registration is the recovery session's, above.)
Where a failure ends a try (an add, or a later visit's code or kit), WEB-03.16 says what the page drops and which state shows the message.

WEB-03.15 **Passkeys outside Larsal** (LD-868, LD-872). A synced passkey (BE set) can sign in from every device the user's passkey provider syncs it to; each of those still needs the account secret and the account password, and all of them are one browser device of the account. Once a PRF blob is kept, the passkey's PRF output, which syncs with it, gives each of them the account secret, so only the account password and the vaults' master passwords are then asked (SYN-06.18). Revoking the browser (SYN-04.8) ends its sessions and deletes its PRF blob; the passkey itself stays in the provider, where only the user can delete it, and signing in with it gets `MSG-WEB-SIGNIN-REFUSED`. A passkey made in an add that failed stays there too, unused. The passkey sign-in is classical P-256, as CRY-05.13 says; the web vault's words follow CRY-05.18 and make no claim about it.

WEB-03.16 **The end of a try that does not succeed** (WEB-01.6, WEB-01.17; LD-860, SW-06). A try is an add (WEB-03.10, WEB-03.11) or a later visit's code or kit (WEB-03.12). It ends without success at: a refusal (a reply of its routes other than the route's success status, WEB-03.14); status 1, 3 or 5 from one of its operations (a kit that does not read, a seal or compare check, a version this build does not read); a kit whose `Server:` or `Account:` line does not match; Codes differ on either side; the user's Cancel; or the request's 15 minutes. These do not end it, and the user tries that step again or chooses Cancel, within WEB-01.17's idle lock: a failed `fetch` (`MSG-WEB-NETWORK`); a passkey dialog the browser closed or refused (`MSG-WEB-PASSKEY-CANCELLED`, `MSG-WEB-PASSKEY-FAILED`, `MSG-WEB-NO-WEBAUTHN`); a password or kit that does not open the account blob (status 2 at `account_unlock`, which changes nothing kept, WEB-01.3), or memory the browser cannot give that call (status 4, which changes nothing either). At the end the page, in this order:
1. in the code path, sends `DELETE /v1/approvals/{approval_id}` with the code (E17-S3 removes a pending device);
2. when the try has a session (the kit path's recovery session, the pending session of WEB-03.10 step 7, or a later visit's own), sends `POST /v1/signout` with `keepalive: true` and drops the token; with none, it sends nothing;
3. runs WEB-01.17's steps 3 and 4: the `lock` operation, the whole of `memory.buffer` filled with zeros, the instance dropped (WEB-01.6), every field emptied; so wasm holds no account secret, identity private key, one-request key or PRF output of the try;
4. shows the end's message: `add-failed` with `MSG-WEB-COMPARE-FAILED` for Codes differ, a failed seal or compare check and 15 minutes, whose OK leads on; then, after an add, `add-choose` with the end's own message (WEB-03.14's for a refusal, WEB-01.4's for a status, WEB-03.11's for a kit's lines; none after Cancel, and Cancel in `add-choose` shows `signin`); after a later visit's try, which has signed out, `signin` with that message.
A new try makes a new instance. The end never shows `MSG-WEB-LOCKED-ERROR`. When a trigger of WEB-01.17 comes during a try (idle, `pagehide`, a trap or status 7, a failed key check of WEB-01.7 or WEB-03.7, a 401 or 403 that WEB-03.14 maps to a lock, the Lock button), step 1 runs, then WEB-01.17's lock, which shows `signin` with that trigger's message.

## Messages

Each text the sign-in and add-a-browser states show (WEB-01 lists the states). `<code>` is SYN-05.4's 6 digits in two groups of 3; `<name>` is WEB-03.3's `Larsal xxxx xxxx`; `<server>` is the kit's Server line.

| ID | Words (Larsal's own) | Buttons |
|---|---|---|
| `MSG-WEB-SIGNIN-TITLE` | Sign in to your Larsal account | none |
| `MSG-WEB-SIGNIN-BUTTON` | Sign in with a passkey | (is a button) |
| `MSG-WEB-SIGNIN-ADD` | Add this browser | (is a button) |
| `MSG-WEB-PASSKEY-WAIT` | Waiting for your passkey… | none |
| `MSG-WEB-PASSKEY-CANCELLED` | The passkey was not used. Try again. If this browser has no passkey for Larsal yet, choose Add this browser. | none |
| `MSG-WEB-PASSKEY-FAILED` | Your passkey could not be used here. Try again, or use another passkey. | none |
| `MSG-WEB-PASSKEY-UNSUITABLE` | This passkey can't be used with Larsal. Use a passkey that checks your fingerprint, face or device password. | none |
| `MSG-WEB-NO-WEBAUTHN` | This browser can't use passkeys on this page. Use a browser that supports passkeys, or Larsal on your Mac. | none |
| `MSG-WEB-SIGNIN-REFUSED` | The server did not accept this passkey. If this browser was removed from your account, add it again. | none |
| `MSG-WEB-ADD-UNFINISHED` | Adding this browser did not finish, so it cannot open your vaults. Choose Add this browser to add it again. | none |
| `MSG-WEB-RATE-LIMITED` | Too many tries. Wait a minute, then try again. | none |
| `MSG-WEB-NETWORK` | Larsal could not reach the server. Check your connection, then try again. | none |
| `MSG-WEB-SERVER-ERROR` | The server could not do this. Try again later. | none |
| `MSG-WEB-ADD-TITLE` | Add this browser | none |
| `MSG-WEB-ADD-BODY` | To open your vaults here, this browser needs your account. Get it from a Mac that is signed in to your account, or with your Recovery Kit. You type your account password at every visit. | none |
| `MSG-WEB-ADD-CODE` | Use a code from my Mac | (is a button) |
| `MSG-WEB-ADD-KIT` | Use my Recovery Kit | (is a button) |
| `MSG-WEB-CANCEL` | Cancel | (is a button) |
| `MSG-WEB-CODE-TITLE` | Type the code from your Mac | none |
| `MSG-WEB-CODE-HELP` | On your Mac, open your account in Larsal's settings and choose Add a Browser. The code works for 15 minutes. | none |
| `MSG-WEB-CODE-LABEL` | Code | none |
| `MSG-WEB-CONTINUE` | Continue | (is a button) |
| `MSG-WEB-CODE-WRONG` | This code is not right, or it has expired. Start again on your Mac. | none |
| `MSG-WEB-CODE-USED` | This code was already used. Start again on your Mac. | none |
| `MSG-WEB-PASSKEY-TITLE` | Make a passkey for this browser | none |
| `MSG-WEB-PASSKEY-BODY` | Your browser asks where to save it. It shows as "<name>". Larsal uses it to sign you in here. | none |
| `MSG-WEB-PASSKEY-MAKE` | Make passkey | (is a button) |
| `MSG-WEB-COMPARE-WAIT` | Waiting for your Mac… | none |
| `MSG-WEB-COMPARE` | Check that your Mac shows the same code: <code> | Codes match, Codes differ |
| `MSG-WEB-CODES-MATCH` | Codes match | (is a button) |
| `MSG-WEB-CODES-DIFFER` | Codes differ | (is a button) |
| `MSG-WEB-WAIT-MAC-MATCH` | Waiting for Codes match on your Mac… | none |
| `MSG-WEB-COMPARE-FAILED` | The check did not work. Nothing was shared. Start again on your Mac and in this browser. | OK |
| `MSG-WEB-OK` | OK | (is a button) |
| `MSG-WEB-FINISH-TITLE` | Finish adding this browser | none |
| `MSG-WEB-FINISH-BODY` | Use your new passkey once more to sign in. | none |
| `MSG-WEB-FINISH` | Sign in with the new passkey | (is a button) |
| `MSG-WEB-KIT-TITLE` | Type your Recovery Kit | none |
| `MSG-WEB-KIT-HELP` | Type or paste the lines of your Recovery Kit. This page checks that the kit is for this server. It can't check the Fingerprint line: your browser checks this server's certificate. | none |
| `MSG-WEB-KIT-LABEL` | Recovery Kit | none |
| `MSG-WEB-KIT-UNREADABLE` | Larsal can't read this as a Recovery Kit. Check each line and try again. | none |
| `MSG-WEB-KIT-OTHER-SERVER` | This Recovery Kit is for another server: <server>. Open the web vault of that server. | none |
| `MSG-WEB-KIT-OTHER-ACCOUNT` | This Recovery Kit is for another account than the passkey you signed in with. | none |
| `MSG-WEB-KIT-FAILED` | The Recovery Kit or the account password is not right. | none |
| `MSG-WEB-KNOWN-TITLE` | Get your account key | none |
| `MSG-WEB-KNOWN-BODY` | This browser keeps no key of your account. Get it from a Mac that is signed in to your account, or with your Recovery Kit. | none |
| `MSG-WEB-KEPT-FAILED` | This browser's saved account key could not be used. Get the key from your Mac or with your Recovery Kit. | none |
| `MSG-WEB-NOT-KEPT` | This browser can't keep your account key, so each visit needs your Mac or your Recovery Kit. | OK |

## Edge cases and errors

- The user cancels the passkey dialog at sign-in: `MSG-WEB-PASSKEY-CANCELLED`; the kind 2 nonce simply expires.
- The browser's passkey provider has no passkey for this site: the browser shows its own "no passkey" step; when the user closes it, `MSG-WEB-PASSKEY-CANCELLED`, which points to Add this browser.
- A provider gives a passkey without user verification (UV clear): the claim or registration gets 400 (`MSG-WEB-PASSKEY-UNSUITABLE`); a sign-in gets 401.
- Two browsers try one code: the first claim gets 201, the second 409 (`MSG-WEB-CODE-USED`), as SYN-06.11.
- A Mac claims a code its user meant for a browser (Add a Browser on E, the code typed into a Mac): it works as Add a Mac; E's words said "web vault", nothing else differs.
- A sign-in with the passkey of a revoked browser: 401 (`MSG-WEB-SIGNIN-REFUSED`).
- A hardware security key with a sign count: each sign-in raises the stored count; a key that answers with a lower or equal count is refused until the browser is added again.
- An authenticator that reports `enabled: false` for PRF, or a browser with no PRF: nothing is kept; `MSG-WEB-NOT-KEPT` after unlock; every visit needs a code or the kit.
- The kit's `Server:` line reads `https://site-a.test:443` and the page's origin is `https://site-a.test`: the same server.
- The page locks during an add after E's seal and before its confirm (a reload, say): it keeps nothing, and the browser's device stays pending. A later sign-in with that passkey gets a session that serves only SYN-04.13's routes for a pending device, so the first other route the page calls (`GET /v1/web/prf`, `claim-existing` or, after a kit and the account password, `GET /v1/vaults`) answers 403, and the page locks with `MSG-WEB-ADD-UNFINISHED`. E17-S3 removes the pending device when the request expires (15 minutes from step 1), and the user adds the browser again; the unused passkey stays in the provider (WEB-03.15).

## Security notes

- **Origin binding** (AT-M04). The browser writes the page's origin into the client data and the authenticator binds the RP ID; the server checks both and the one-time nonce, so an assertion made on another site, in a frame, or replayed later does not sign in (WEB-03.6).
- **The swapped passkey key** (AT-L12, AT-M10). In the code path, N's device key is the passkey's public key and is part of `K_C`, so a server that swaps it gives two different codes (SYN-05.7) and E signs nothing; in the kit path, larsal-web signs the key it read from its own `create` result. The server registers no browser without the identity key's signature (SYN-06.19), and a Mac's device list marks a browser whose signature fails (SYN-04.14).
- **A PRF blob without its passkey** (AT-M05). The blob's key comes from the passkey's PRF output, which the server never sees; with every server row and no PRF output, nothing opens (SYN-06.18).
- **The kit in a page.** Typing the kit into the web vault hands it to the page's code, so the served-code limit applies to it as to the account password (WEB-02.12). The page checks that the kit is for this server, so a kit is not typed into another server's page by mistake; it cannot check the certificate fingerprint.
- **Synced passkeys** (WEB-03.15). They let every device of the user's passkey provider sign in as this browser. Once a PRF blob is kept, each of those devices also gets the account secret, because a synced passkey gives the same PRF output on every device it syncs to, and that output opens the blob (SYN-06.18). Then only the account password and each vault's master password are left between such a device and the vaults. The server still holds nothing that opens a vault (LD-340).
- **No password reaches the server** (SV-01, LD-340): the passkey signs a nonce; the account password and the kit stay in the page and in wasm memory.

## Test cases

Headless Chrome through extension/test/driver.py's private Chromium with a throwaway profile and a WebAuthn virtual authenticator (`hasResidentKey`, `hasUserVerification`, `isUserVerified`, `hasPrf` as each case says), against an in-process server on 127.0.0.1:0 with E7-S7b's names; Rust test clients play the Mac; demo data only. Safari and Firefox window runs wait for the owner's go (LD-274 (8)).

| Case | Given | When | Then |
|---|---|---|---|
| T01 WEB-03.1 options | A virtual authenticator with resident keys and UV | Add this browser by code; read the authenticator's credentials (`WebAuthn.getCredentials`); repeat with an authenticator without UV, and one without resident keys | The credential is resident, for RP ID `site-a.test`, an ES256 key; each other authenticator fails the create (`MSG-WEB-PASSKEY-FAILED`) and nothing is claimed |
| T02 WEB-03.2 origin | A browser device on `site-a.test`; the same authenticator also opened by a test page on `https://site-b.test:p` | Send the server an assertion made on site-b's page with site-a's nonce; one whose client data says `https://site-a.test:443`; one with `https://site-a.test:p` | 401, 401, 200 |
| T03 WEB-03.3 handle and names | Two registrations for one account | Read the two create options a test build of `app.js` records, and the server rows | Each user handle is 64 bytes and they differ; neither equals the account id or a device id; both names read `Larsal ` and the first 8 hex digits of the account id in two groups |
| T04 WEB-03.4 kinds and lifetime | An approval; a recovery session | Use a kind 2 nonce as a registration challenge; a kind 3 one at sign-in; a kind 0 one at `POST /v1/web/signin`; a kind 2 one at SYN-04.4's sign-in; a nonce 301 s old; one twice; ask two registration challenges and use the first | 400 at the claim for the first; 401 for each of the next five; the replaced challenge refused at the claim (400) |
| T05 WEB-03.5 registration checks | The WebAuthn Level 3 test vector "ES256 Credential with No Attestation"; a test server set to its RP ID and origin, with its challenge open as a kind 3 nonce; a virtual authenticator with `hasUserVerification` and `isUserVerified` true; then mutations of that authenticator's claim | Read the vector with larsal-proto's reader and check its assertion's signature (a unit test); send the server the vector's claim; claim with the virtual authenticator; then each one: `type` `webauthn.get`; another challenge; another origin; `crossOrigin` true; a `topOrigin`; another `rpIdHash`; UP clear; UV clear; BS set with BE clear; COSE `alg` -8, -257 and `crv` 2; `fmt` `packed`; a non-empty `attStmt`; a credential id of 15 and of 1,024 bytes; `credential_id` unlike the attested one; the AT flag clear; an indefinite-length map; a credential id already registered | The reader takes the vector: flags 0x59 (UP, BE, BS and AT; UV clear) and 0x19, an ES256 key, and the assertion's signature verifies; the server refuses the vector's claim with 400 (UV clear); the virtual authenticator's claim gets 201; each mutation gets 400, the registered one 409; no row changes in any refused case |
| T06 WEB-03.6 sign-in checks | A browser device with stored sign count 0 and BE set | Sign in; then with: `type` `webauthn.create`; another origin; `crossOrigin` true; another `rpIdHash`; UP clear; UV clear; BE clear; a missing `user_handle`; another device's handle; one changed byte of the signature, of `authenticator_data`, of `client_data_json`; a used nonce; sign count 5 then 5 again; sign count 0 after 5 | 200 first; 401 with equal bodies for each failure; the count 5 is taken once, the second 5 and the 0 refused |
| T07 WEB-03.7 session | Test clock | Use a browser session at 0 and at 14 min; then wait 16 min; separately use it every 10 min for 4 h 10 min | Works at 14 min; 401 after 16 min idle; 401 after 4 h even with use |
| T08 WEB-03.8 routes | A server with the web on | Call each route with each wrong method; send each record with a missing field, an extra field, a byte string of the wrong length; use a recovery session token on `GET /v1/vaults`, `GET /v1/devices`, `PUT /v1/web/prf`; use a Mac's session on `claim-existing` and on `GET /v1/web/prf`; send 11 sign-in challenges in one minute | 405 with `Allow`; 400, the extra field ignored (SYN-01.8), 400; 401 three times; 403 twice (WEB-03.8's note); the 11th gets 429 |
| T09 WEB-03.9 choice | The sign-in state | Choose Add this browser; read the claim the page sends | `add-choose` shows `MSG-WEB-ADD-TITLE`, `MSG-WEB-ADD-BODY`, `MSG-WEB-ADD-CODE`, `MSG-WEB-ADD-KIT`, `MSG-WEB-CANCEL`; the claim's device name is `Browser` and no request carries a user agent string in a body |
| T10 WEB-03.10 code path | A test Mac E signed in; demo vault D on the server | Run Add a Browser on E and the code path in the page with Codes match on both | The browser is pending after E's seal, active after the page's confirm; it lists D; the device row has kind browser, the passkey key, E's 3,373-byte signature and the approval id; a test proxy finds the code only in `Authorization: Approval` headers, and the store and the logs never hold it |
| T11 WEB-03.10, WEB-03.16 code path, refusals and the end of a try | As T10, with a test build of `app.js` that keeps a reference to each instance's `memory.buffer` | Codes differ in the page; Codes differ on E; a test server that swaps the passkey key in the claim; a test relay that offers E a 32-byte X25519 one-request key, and a 1,216-byte one whose ML-KEM part fails the modulus check (CRY-05 T31); a wrong account password then the right one within 15 min; the right one after 15 min; after each end, search the ended instance's kept `memory.buffer` for the one-request seed and the demo account secret | Nothing sealed and no device after either Codes differ, each shown as `add-failed` and then `add-choose`; the swap gives two different codes; E seals nothing for either bad key; the retry confirms; after 15 min the confirm is refused (E17-S3) and (devices of the account, approvals) is (1, 0); after every end the one-request seed and the account secret are found 0 times, and `MSG-WEB-LOCKED-ERROR` is never shown |
| T12 WEB-03.11, WEB-03.13 kit path, with and without PRF | A demo account with its kit; no Mac involved; a test build of `app.js` that keeps a reference to `memory.buffer`; two runs: a virtual authenticator with `hasPrf` true, then a new one with `hasPrf` false | In each run type the kit and the account password; make the passkey; finish (the step-6 sign-in); call `device_sign` once more; search `memory.buffer` for the demo account secret after the step-6 sign-in and after `prf_wrap`, and for the demo identity seed after the lock | Each run: a browser device, active, with a signature over the registration id; the recovery session gone; the second `device_sign` gives status 7; the identity seed found 0 times after the lock; the vault list shows the account's vaults. With PRF: a 62-byte PRF blob stored with `PUT /v1/web/prf`, the page does not lock, and the account secret is found 0 times after `prf_wrap`. Without PRF: no `PUT /v1/web/prf`, the account secret found 0 times after the step-6 sign-in, and `MSG-WEB-NOT-KEPT` |
| T13 WEB-03.11, WEB-03.16 kit checks and the end of a try | As T12, with `hasPrf` false, the reference kept to each instance's `memory.buffer` | A kit whose Server line names `https://site-b.test:p`; a kit with one changed Secret character; the right kit with a wrong password, then the right one; a kit with a changed Fingerprint line; a test server that answers 401 to `POST /v1/web/registration/challenge` after the unlock; Cancel in `add-kit-password`; after each end, search the ended instance's kept `memory.buffer` for the demo account secret and identity seed | First: `MSG-WEB-KIT-OTHER-SERVER` in `add-choose` and no request sent; second: `MSG-WEB-KIT-FAILED` in `add-choose` (the recovery sign-in refused); third: the same words in `add-kit-password`, and the right password then goes on; the fourth works (the line is not checked); the 401: `MSG-WEB-KIT-FAILED` in `add-choose`, and the recovery session signed out (its token then gets 401); Cancel: `add-choose` with no message; after every end the account secret and the identity seed are found 0 times, no `devices` row is made, and `MSG-WEB-LOCKED-ERROR` is never shown |
| T14 WEB-03.12 later visit | A browser added in T10 on an authenticator without PRF | New page: sign in; use a code from E; then a new page: sign in; type the kit; then a kit of another account; then a test server whose WebSession names another public key | Both visits reach the vault list; the account has one browser device row throughout, and E's signature in the code visit covers the browser's own key; the other account's kit gets `MSG-WEB-KIT-OTHER-ACCOUNT`; the test server's key fails `signin_key`: `MSG-WEB-SERVER-ERROR`, a lock, and no claim sent |
| T15 WEB-03.13 PRF | A virtual authenticator with PRF; then one without | Add the browser; new page: sign in; then the same with no PRF | With PRF: a 62-byte blob stored after the first unlock, and the second visit asks only for the passkey and the account password; without PRF: no blob, `MSG-WEB-NOT-KEPT`, and the second visit shows `known-choose` |
| T16 WEB-03.14 failures | Test seams in the virtual authenticator and a test server | Make each DOMException of the rule; answer 401, 403, 409, 429, 500, a malformed reply and a reply over 1 MiB at each route; drop the connection | Each gives exactly the rule's message id (403 under a browser device's session: `MSG-WEB-ADD-UNFINISHED` and a lock); no page text holds any of the server's body bytes |
| T17 WEB-03.15 revoked browser | A browser device with PRF | Revoke it from a test Mac (SYN-04.8); sign in again in the page | 401, `MSG-WEB-SIGNIN-REFUSED`; the PRF blob is gone from the store; the virtual authenticator still holds the credential |

## How this was learned

- Public sources only; the reference app has no server or web vault (clean room).
- spec/research/browser-and-web.md B20, B23, B24 and its WebAuthn and PRF sections; spec/research/sync-server.md P5, P6, P10.
- Web Authentication Level 3, W3C Recommendation, read 2026-11-23: <https://www.w3.org/TR/webauthn-3/>. Sections 5.4 (creation options), 6.1 (flags UP, UV, BE, BS, AT, ED), 6.3.2 (a provider keys discoverable credentials by RP ID and user handle), 7.1 (registration, steps 1 to 29), 7.2 (assertion, steps 1 to 25; steps 7 to 25 read in the Recommendation on 2026-12-14, E20-S5), 2.4 (every CBOR item in CTAP2's canonical form), 6.1 (the AT flag clear at an assertion), 16.2 to 16.6 (the ES256 test vectors), 13.4.3 (challenges of at least 16 bytes), 15.1 (timeouts). The editor's draft, read 2026-11-23 for section 7.2's steps 7 to 25, the PRF extension (section 10.1.4: `eval.first`, `results.first`, `enabled`; the client hashes the input with the `WebAuthn PRF` prefix; evaluation at creation is not always possible), the user handle (section 14.6.1: 64 random bytes recommended; no personal data) and the test vectors (an ES256 credential with no attestation): <https://w3c.github.io/webauthn/> and its source <https://raw.githubusercontent.com/w3c/webauthn/main/index.bs>.
- RFC 9052 and RFC 9053 (COSE keys: `kty` 2, `crv` 1, `alg` -7): <https://www.rfc-editor.org/rfc/rfc9053.html>. RFC 8949 (CBOR, definite lengths): <https://www.rfc-editor.org/rfc/rfc8949.html>. RFC 4648 (base64url): <https://www.rfc-editor.org/rfc/rfc4648.html>.
- OWASP Session Management Cheat Sheet (absolute expiry 4 to 8 hours), read 2026-10-31: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html>.
- Bitwarden, Log in with passkeys (PRF keeps the encryption key wrapped on the server per passkey; without PRF the passkey only signs in): <https://bitwarden.com/help/login-with-passkeys/>; Bitwarden, Log in with device (15 minutes): <https://bitwarden.com/help/log-in-with-device/>.
- Written by E20-S1 (2026-11-23); the findings of its first Spec review fixed the same day, and those of its second and third on 2026-12-04.
