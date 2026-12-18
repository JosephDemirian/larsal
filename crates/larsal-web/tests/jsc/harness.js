// larsal-web's jsc harness (E20-S3; B27, WEB-01 T03, T25, T26, LD-864).
// Run by scripts/web-jsc.sh under macOS's jsc, offline, with demo data only:
//   jsc harness.js -- <mode> <vault.wasm> <fixtures dir> <repo root> [args]
// Modes:
//   abi       the release vault.wasm: exactly WEB-01.3's imports and exports
//             (as its stories build them), no test seam, out-of-order status 7.
//   signin    E20-S7's nine operations and E20-S9's three on the release
//             vault.wasm: both adds and the later visits up to an open vault,
//             every refusal and every order, what memory holds after each
//             call, and no secret in any reply. Its SIGNED line is for the
//             native check.
//   browse    E20-S8b's four operations on the release vault.wasm, after a
//             sign-in by the kit: every call of browse.json gives the native
//             operation's status and bytes, FEA-01's queries among them; what
//             a value leaves in memory; the times on 10,000 entries.
//   edit      E20-S10's eight operations on the release vault.wasm: one visit
//             that edits, deletes and adds, call by call as visit.json has it
//             from the native operations (WEB-04 T12); where the kept secrets
//             lie (T13); the times and the memory of a save and of a merge;
//             an edit 500 groups down and the stack it takes. Its SEALED line
//             (each file sealed, each hash a reply gave) is for the native
//             check.
//   selftest  the jsc build: known answers, the listing against the native
//             one entry by entry, vault_open's statuses, a failing random
//             import, a buffer that grew, T26's values, T27c's residue and
//             T27d's depth.
//   kat, listing, random, t25
//             one part of selftest each (known answers; the listing and
//             T26; R2-1's table of the exports that draw, each with a
//             failing random import; T27c and T27d).
//   t10cap    R2-2: WEB-01 T10's test build, linked with a 192 MiB memory
//             maximum, under the default 256 MiB ceiling; and E20-S10's
//             status 10 with less and less memory left.
//   nowipe    a private copy built without the wipe: T27c finds K, and
//             T27d's depths of the work itself.
//   sweep     the Argon2 ceiling: one open per vault named in args, each in a
//             fresh instance, with the ceiling set to its memory.
//   time      the 64 MiB unlock, args[0] runs, each in a fresh instance.
// It supplies its own `random` (B27): a fixed-seed generator, a queue of
// scripted draws, and a failing mode; it records every call's length.
// Prints one "RESULT PASS" or "RESULT FAIL" line last.

"use strict";
const argv = (typeof scriptArgs !== "undefined") ? scriptArgs : arguments;
const [mode, wasmPath, fixtures, repo] = argv;
const extra = argv.slice(4);
let failures = 0;
function check(ok, what) {
    print((ok ? "ok   " : "FAIL ") + what);
    if (!ok) failures++;
}

// ---- bytes -----------------------------------------------------------
function utf8(s) {
    const out = [];
    for (const ch of s) {
        let c = ch.codePointAt(0);
        if (c < 0x80) out.push(c);
        else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
        else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
        else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    }
    return new Uint8Array(out);
}
function text(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return decodeURIComponent(escape(s));
}
function unhex(h) {
    h = h.replace(/\s+/g, "");
    const out = new Uint8Array(h.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(2 * i, 2), 16);
    return out;
}
function hex(b) {
    let s = "";
    for (let i = 0; i < b.length; i++) s += (b[i] < 16 ? "0" : "") + b[i].toString(16);
    return s;
}
function equal(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
}
function concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
}
function fields(list) {
    const parts = [];
    for (const f of list) {
        const b = typeof f === "string" ? utf8(f) : f;
        const n = new Uint8Array(4);
        new DataView(n.buffer).setUint32(0, b.length);
        parts.push(n, b);
    }
    return concat(...parts);
}
// Copies of `needle` in `hay` (both Uint8Array).
function count(hay, needle) {
    let n = 0;
    const first = needle[0], len = needle.length, end = hay.length - len;
    for (let i = hay.indexOf(first); i !== -1 && i <= end; i = hay.indexOf(first, i + 1)) {
        let j = 1;
        while (j < len && hay[i + j] === needle[j]) j++;
        if (j === len) n++;
    }
    return n;
}
function file(name) { return readFile(fixtures + "/" + name, "binary"); }
function json(name) { return JSON.parse(readFile(fixtures + "/" + name)); }

// ---- the instance and its imports -----------------------------------------
// `failAt`: the first call, counted in `lens`, that fails, with every one after
// it (0: none).
const rng = { fail: false, failAt: 0, queue: [], lens: [], state: 0x2545f491 };
let inst = null;
let nowMs = 0; // null: the real clock
function memory() { return new Uint8Array(inst.exports.memory.buffer); }
function random(ptr, len) {
    ptr >>>= 0; len >>>= 0;
    rng.lens.push(len);
    if (rng.fail || (rng.failAt && rng.lens.length >= rng.failAt)) return 1;
    const out = new Uint8Array(inst.exports.memory.buffer, ptr, len);
    if (rng.queue.length) {
        const s = rng.queue.shift();
        if (s.length !== len) throw new Error("scripted draw of " + s.length + " for a call of " + len);
        out.set(s);
        return 0;
    }
    for (let i = 0; i < len; i++) {
        let x = rng.state;
        x ^= x << 13; x ^= x >>> 17; x ^= x << 5;
        rng.state = x >>> 0;
        out[i] = rng.state & 0xff;
    }
    return 0;
}
const imports = {
    larsal: {
        random,
        now_ms: () => nowMs === null ? Date.now() : nowMs,
        // As the page gives it (WEB-01.3); web-jsc.sh sets the zone to Berlin.
        zone_offset: (ms) => -60 * new Date(ms).getTimezoneOffset(),
    },
};
const module = new WebAssembly.Module(readFile(wasmPath, "binary"));
function fresh() { inst = new WebAssembly.Instance(module, imports); return inst; }

// Calls `name` with `list` as WEB-01.4's fields (null: no input; bytes: as
// they are). Returns the status and a copy of the reply (null when there is
// none).
function call(name, list) {
    const ex = inst.exports;
    let ptr = 0, len = 0;
    if (list !== null) {
        const input = list instanceof Uint8Array ? list : fields(list);
        len = input.length;
        if (len) {
            ptr = ex.alloc(len) >>> 0;
            if (!ptr) throw new Error("alloc failed");
            new Uint8Array(ex.memory.buffer, ptr, len).set(input);
        }
    }
    const status = ex[name](ptr, len);
    const rp = ex.reply_ptr() >>> 0, rl = ex.reply_len() >>> 0;
    const reply = rp ? new Uint8Array(ex.memory.buffer.slice(rp, rp + rl)) : null;
    ex.reply_free();
    return { status, reply };
}

// ---- the account and the vaults of the fixtures ---------------------------
const accountFields = (a) => [a.id, unhex(a.identity_public), unhex(a.kem_seed), unhex(a.identity)];
function setAccount(ceiling) {
    const a = json("account.json");
    nowMs = a.now_ms;
    check(call("st_account", accountFields(a)).status === 0, "st_account");
    if (ceiling !== undefined) {
        const c = new Uint8Array(8);
        new DataView(c.buffer).setBigUint64(0, BigInt(ceiling));
        check(call("st_ceiling", [c]).status === 0, "st_ceiling " + ceiling);
    }
    return a;
}
function openInput(name, password) {
    const v = json(name + ".json");
    return {
        v,
        input: [v.vault_id, v.etag, file(name + ".vault"), v.signature, v.signer, v.wrap,
            password === undefined ? v.password : password],
    };
}

// ---- abi ------------------------------------------------------------------
const RELEASE_IMPORTS = ["larsal.now_ms:function", "larsal.random:function", "larsal.zone_offset:function"];
// WEB-01.3's fixed exports and the operations of E20-S3, E20-S7, E20-S8b,
// E20-S9 and E20-S10.
const RELEASE_EXPORTS = ["alloc:function", "free:function", "lock:function", "memory:memory",
    "reply_free:function", "reply_len:function", "reply_ptr:function", "vault_open:function",
    "vault_tree:function"].concat(["account_unlock:function", "compare_code:function",
    "compare_commit:function", "device_sign:function", "kit_read:function", "passkey_key:function",
    "recovery_sign:function", "seal_open:function", "signin_key:function",
    "prf_keep:function", "prf_open:function", "prf_wrap:function"]).concat([
    "vault_search:function", "entry_detail:function", "entry_value:function",
    "otp_code:function"]).concat(["entry_draft:function", "new_draft:function", "delete_ask:function",
    "change_make:function", "change_seal:function", "vault_update:function", "change_done:function",
    "change_drop:function"]).sort();

function abi() {
    const im = WebAssembly.Module.imports(module).map((i) => i.module + "." + i.name + ":" + i.kind).sort();
    const ex = WebAssembly.Module.exports(module).map((e) => e.name + ":" + e.kind).sort();
    print("imports " + JSON.stringify(im));
    print("exports " + JSON.stringify(ex));
    check(JSON.stringify(im) === JSON.stringify(RELEASE_IMPORTS), "WEB-01.3 exactly three imports, from larsal (F-1074: no clock but now_ms)");
    check(JSON.stringify(ex) === JSON.stringify(RELEASE_EXPORTS), "WEB-01.3 exactly the exports, no st_ seam");
    fresh();
    check(call("vault_tree", null).status === 7, "vault_tree with no open vault: 7");
    check(call("vault_open", ["a"]).status === 7, "vault_open with no account (no account_unlock yet): 7");
    const none = "0".repeat(32);
    for (const [op, input] of [["vault_search", ["a"]], ["entry_detail", [none]], ["entry_value", [none, "Password"]], ["otp_code", [none]],
        ["entry_draft", [none]], ["new_draft", null], ["delete_ask", [none]], ["change_make", ["edit", none]], ["change_seal", null],
        ["vault_update", ["a", "\"1\"", "a", none]], ["change_done", ["\"2\""]], ["change_drop", null]]) {
        check(call(op, input).status === 7, op + " with no open vault: 7");
    }
    check(call("lock", null).status === 0, "lock: 0");
    check(call("lock", ["x"]).status === 1, "lock with an input: 1");
    check(inst.exports.alloc(0) === 0, "alloc(0) is 0");
    check(call("vault_tree", null).reply === null, "no reply after a status 7");
    check(rng.lens.length === 0, "no random call in these");
    // R2-1: the release exports that draw, from the table failingRandom
    // asserts on the jsc build (the same code with the seams added).
    const fns = WebAssembly.Module.exports(module).filter((e) => e.kind === "function").map((e) => e.name);
    check(fns.every((n) => n in EXPORT_DRAWS), "e20_s3_r2_1 every release export is in the table of drawing exports");
    const drawing = fns.filter((n) => EXPORT_DRAWS[n]).sort();
    for (const n of drawing) print("DRAWS " + n + ": " + EXPORT_DRAWS[n]);
    check(JSON.stringify(drawing) === JSON.stringify(["account_unlock", "change_make", "change_seal", "compare_commit", "device_sign", "new_draft", "prf_wrap", "vault_open", "vault_update"]), "e20_s3_r2_1 the release exports that draw: " + JSON.stringify(drawing));
}

// ---- known answers -----------------------------------------------------------
const RFC8032 = [
    ["9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"],
    ["4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"],
    ["c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82", "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"],
    ["833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42", "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"],
];
// CRY-04.13's spec vectors (larsal-crypto wrap.rs GCM_SPEC): key, iv, pt, aad, ct, tag.
const GCM_SPEC = [
    ["0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", "", "", "", "530f8afbc74536b9a963b4f1c4cb738b"],
    ["0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", "00000000000000000000000000000000", "", "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919"],
    ["feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888", "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255", "", "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad", "b094dac5d93471bdec1a502270e3cc6c"],
    ["feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888", "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39", "feedfacedeadbeeffeedfacedeadbeefabaddad2", "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662", "76fc6ece0f4e1768cddf8853bb2d551b"],
];

// The NIST CAVP vectors the aes-gcm 0.11.1 copy keeps (tests/aes256gcm.rs).
function nistGcm() {
    const src = readFile(repo + "/vendor/crates-io/aes-gcm-0.11.1/tests/aes256gcm.rs");
    const field = (block, name) => {
        // `&hex!("…")`, over one or more lines and string literals, or `b""`.
        const m = block.match(new RegExp("\\b" + name + ':\\s*(?:&hex!\\(([^)]*)\\)|b"")'));
        if (!m) throw new Error("no " + name);
        return (m[1] || "").replace(/[^"]*"([0-9a-f]*)"[^"]*/g, "$1");
    };
    return src.split("TestVector {").slice(1).map((b) =>
        [field(b, "key"), field(b, "nonce"), field(b, "plaintext"), field(b, "aad"), field(b, "ciphertext"), field(b, "tag")]);
}

// The ML-DSA-65 ACVP key generation vector the pq tests use (tc=26).
function acvp() {
    const line = readFile(repo + "/crates/larsal-crypto/tests/data/pq/mldsa65-acvp.txt").split("\n").find((l) => l.startsWith("keygen tc=26 "));
    const get = (k) => unhex(line.split(" ").find((w) => w.startsWith(k + "=")).slice(k.length + 1));
    return { seed: get("seed"), pk: get("pk"), sk: get("sk") };
}

function kats() {
    fresh();
    const r = call("st_crypto_selftest", null);
    check(r.status === 0 && text(r.reply) === "ok", "larsal-crypto selftest (SHA-256, SHA-512, AES-CBC, AES-KDF, Twofish, Salsa20, ChaCha20, HMAC-SHA-256, Argon2id RFC 9106 5.3): " + (r.reply ? text(r.reply) : r.status));
    let ok = 0;
    for (const [seed, pk, msg, sig] of RFC8032) {
        const r = call("st_ed25519", [unhex(seed), unhex(msg)]);
        if (r.status === 0 && equal(r.reply, concat(unhex(pk), unhex(sig)))) ok++;
    }
    check(ok === RFC8032.length, "RFC 8032 Ed25519: " + ok + " of " + RFC8032.length);
    const gcm = GCM_SPEC.concat(nistGcm());
    ok = 0;
    for (const [key, iv, pt, aad, ct, tag] of gcm) {
        const r = call("st_gcm", [unhex(key), unhex(iv), unhex(aad), unhex(pt)]);
        if (r.status === 0 && equal(r.reply, concat(unhex(ct), unhex(tag)))) ok++;
    }
    check(ok === gcm.length && gcm.length === 4 + 375, "AES-256-GCM (CRY-04.13's 4, NIST CAVP 375): " + ok + " of " + gcm.length);
    // The hybrid HPKE record (pq-6433c8f.json, as larsal-crypto's t02 reads it).
    const records = JSON.parse(readFile(repo + "/vendor/crates-io/hpke-0.14.1/test-vectors/pq-6433c8f.json"));
    const rec = records.find((x) => x.mode === 0 && x.kem_id === 25722 && x.kdf_id === 1 && x.aead_id === 3);
    const [skR, pkR, info, encV, ikmE] = [rec.skRm, rec.pkRm, rec.info, rec.enc, rec.ikmE].map(unhex);
    const pt = unhex(rec.encryptions[0].pt);
    const pub = call("st_xwing_public", [skR]);
    check(pub.status === 0 && equal(pub.reply, pkR), "hybrid HPKE record: Larsal's public key of skRm is pkRm");
    // seal draws 32 bytes for its X25519 check of pkRm (pq::public_key),
    // then the 64 encapsulation bytes: the record's ikmE.
    rng.queue.push(new Uint8Array(32).fill(9), ikmE);
    const sealed = call("st_seal", [pkR, info, pt]);
    const enc = sealed.reply && sealed.reply.slice(0, 1120);
    check(sealed.status === 0 && equal(enc, encV), "hybrid HPKE record: ikmE through the random import gives the record's enc");
    const opened = call("st_open", [skR, enc, info, sealed.reply.slice(1120)]);
    check(opened.status === 0 && equal(opened.reply, pt), "hybrid HPKE record: Larsal's seal opens to the record's plaintext");
    // R2-3: the record's first encryption sealed in wasm with its aad and its
    // ikmE: enc and ct (ChaCha20-Poly1305 with the tag) equal the record's.
    const e0 = rec.encryptions[0];
    const ct0 = unhex(e0.ct);
    const record = call("st_seal_record", [ikmE, pkR, info, unhex(e0.aad), pt]);
    check(record.status === 0 && equal(record.reply, concat(encV, ct0)), "e20_s3_r2_3 hybrid HPKE record: wasm's seal of encryptions[0] with its aad (" + JSON.stringify(text(unhex(e0.aad))) + ") and ikmE gives the record's enc and its " + ct0.length + "-byte ct byte for byte");
    // E20-S8b, WEB-01 T12: FEA-05's estimate, bit for bit the native one, in
    // this UTC year and in 2040.
    for (const [password, at, bits] of json("browse.json").bits) {
        nowMs = at * 1000;
        const r = call("st_bits", [password]);
        check(r.status === 0 && hex(r.reply) === bits, "e20_s8b the estimate of " + password + " in " + new Date(nowMs).getUTCFullYear() + ": " + hex(r.reply) + " (native " + bits + ")");
    }
    const a = acvp();
    rng.queue.push(concat(a.seed, new Uint8Array(32).fill(7)));
    const id = call("st_identity_keypair", null);
    check(id.status === 0 && equal(id.reply.slice(0, 1952), a.pk), "ML-DSA-65 ACVP keyGen tc=26: the identity key's ML-DSA half is the vector's pk");
}

// ---- the listing, vault_open's statuses, T26 -------------------------------
function listing(name, start = () => { fresh(); setAccount(); }) {
    start();
    const { v, input } = openInput(name);
    const t0 = preciseTime();
    const r = call("vault_open", input);
    const ms = Math.round((preciseTime() - t0) * 1000);
    check(r.status === 0, name + ": vault_open status " + r.status + " (" + ms + " ms)");
    const tree = call("vault_tree", null);
    check(tree.status === 0, name + ": vault_tree");
    const got = JSON.parse(text(tree.reply));
    const want = v.listing;
    let same = got.entries.length === want.entries.length && got.groups.length === want.groups.length;
    for (let i = 0; same && i < want.groups.length; i++) {
        const g = got.groups[i], w = want.groups[i];
        same = g.id === w[0] && g.name === w[1] && g.parent === w[2] && g.icon === w[3];
        if (!same) print("  group " + i + " differs: " + JSON.stringify(g) + " vs " + JSON.stringify(w));
    }
    for (let i = 0; same && i < want.entries.length; i++) {
        const e = got.entries[i], w = want.entries[i];
        same = e.id === w[0] && e.group === w[1] && e.title === w[2] && e.username === w[3] && e.icon === w[4] && e.code === w[5] && e.expired === w[6];
        if (!same) print("  entry " + i + " differs: " + JSON.stringify(e) + " vs " + JSON.stringify(w));
    }
    check(same, name + ": the wasm listing equals the native one entry by entry (" + want.groups.length + " groups, " + want.entries.length + " entries, " + got.entries.filter((e) => e.code).length + " with a code, " + got.entries.filter((e) => e.expired).length + " expired)");
    // T26: no value the tree does not show, raw, hex or base64, in any reply.
    // A value that is also text the native listing shows (a URL that is
    // another entry's user name) is not hidden, so it is not searched.
    const replies = [r.reply, tree.reply];
    const replyText = replies.map((b) => text(b)).join("\n");
    const shownText = JSON.stringify(want), shownBytes = utf8(shownText);
    let found = 0, alsoShown = 0;
    for (const s of v.secrets) {
        const [kind, val] = [s.slice(0, 3), s.slice(4)];
        const raw = kind === "raw";
        if (raw ? count(shownBytes, unhex(val)) > 0 : shownText.includes(val)) { alsoShown++; continue; }
        const hit = raw ? replies.some((b) => count(b, unhex(val)) > 0) : replyText.includes(val);
        if (hit) { found++; print("  found a " + kind + " value in a reply (demo data): " + val.slice(0, 64)); }
    }
    check(found === 0, name + ": T26 none of " + (v.secrets.length - alsoShown) + " protected, passkey, one-time password or attachment values (raw, hex, base64) in vault_open's or vault_tree's reply (" + alsoShown + " more are also shown text of the listing)");
    // The master password is in wasm memory once after the open, in the open
    // vault's credentials (WEB-04.10): its input buffer and every other copy are
    // wiped. Mode edit shows that a lock wipes that one too.
    check(count(memory(), utf8(v.password)) === 1, name + ": the master password is in memory.buffer once after vault_open");
    return got;
}

function statuses() {
    fresh();
    setAccount();
    const good = openInput("personal");
    const variants = [
        ["a wrong master password", openInput("personal", "demo-pass-wrong").input, 2],
        ["no Upload-Signature", Object.assign([], good.input, { 3: "" }), 3],
        ["no Upload-Signer", Object.assign([], good.input, { 4: "" }), 3],
        ["another version", Object.assign([], good.input, { 1: "\"2\"" }), 3],
        ["another vault's bytes", Object.assign([], good.input, { 2: file("rich.vault") }), 3],
        ["another vault's wrap", Object.assign([], good.input, { 5: json("rich.json").wrap }), 3],
        ["a weak ETag", Object.assign([], good.input, { 1: "W/\"1\"" }), 1],
    ];
    for (const [what, input, want] of variants) {
        const r = call("vault_open", input);
        check(r.status === want && r.reply === null, "vault_open with " + what + ": status " + r.status + " (want " + want + "), no reply");
    }
    // One byte short.
    const ex = inst.exports, all = fields(good.input), len = all.length - 1;
    const ptr = ex.alloc(len) >>> 0;
    new Uint8Array(ex.memory.buffer, ptr, len).set(all.subarray(0, len));
    check(ex.vault_open(ptr, len) === 1, "vault_open with its fields one byte short: 1");
    check(ex.vault_open(ptr, len) === 1, "a freed input buffer cannot be used again: 1");
    // T10 at the default ceiling, 256 MiB.
    for (const [name, want] of [["t10-256m", 0], ["t10-512m", 4], ["t10-aes", 0], ["t10-64m-t40", 0]]) {
        const before = inst.exports.memory.buffer.byteLength;
        const t0 = preciseTime();
        const r = call("vault_open", openInput(name).input);
        const ms = Math.round((preciseTime() - t0) * 1000);
        const after = inst.exports.memory.buffer.byteLength;
        check(r.status === want, "T10 " + name + ": status " + r.status + " (want " + want + "), " + ms + " ms, memory " + (before >> 20) + " to " + (after >> 20) + " MiB");
        if (want === 4) check(after === before, "T10 " + name + ": memory not grown by the refusal");
    }
    check(call("lock", null).status === 0 && call("vault_tree", null).status === 7, "lock drops the vault");
    check(call("vault_open", good.input).status === 7, "lock drops the account: vault_open 7");
}

// ---- R2-1: every export that draws random --------------------------------
// Read from abi.rs (its exports) and every call path from them to
// larsal_crypto::random, the only door to the `random` import (B16). Every
// function export of the module is here: the path that draws, or null for
// one that never draws. `failingRandom` asserts the table both ways.
const READ_PATH = "ops::vault_open -> larsal_format::open -> document::read: fresh_id (read.rs:719, random::uuid_v4) at read.rs:1292 (a custom icon id seen before), read.rs:1499 (a group with the zero id) and read.rs:1563 (an entry with the zero id); resolve_bins at read.rs:1937 (two attachments of one name, other contents): random::bytes(4)";
const NEW_ID = "larsal_core::edit::new_entry -> random::uuid_v4: random::bytes(16)";
const SEAL_PATH = "pq::seal -> public_key: bridge::Secret::generate (random::bytes(32), the X25519 check of the key), then seal_with: random::bytes(64)";
const EXPORT_DRAWS = {
    // WEB-01.3's fixed exports and E20-S3's operations (release and jsc).
    alloc: null, free: null, reply_ptr: null, reply_len: null, reply_free: null,
    vault_open: READ_PATH,
    vault_tree: null,
    lock: null,
    // E20-S7's operations. A refused check of account_unlock draws one byte
    // more, to tell a failed check from a failed draw (ops/signin.rs refused).
    kit_read: null, recovery_sign: null, passkey_key: null, signin_key: null,
    compare_code: null, seal_open: null,
    compare_commit: "ops::signin::compare_commit -> pq::xwing_keypair: random::bytes(32) (the one-request seed); then compare::Committer::new: random::bytes(32) (n_C)",
    account_unlock: "ops::signin::account_unlock -> unlock::bound -> account::check_kem_binding -> pq::check_public: bridge::Secret::generate (random::bytes(32), the X25519 check of the record's key); then unlock::pinned -> account::pins_match -> pq::check_public: the same",
    device_sign: "ops::signin::device_sign -> pq::composite_sign -> sign_with: random::bytes(32)",
    // E20-S8b's operations.
    vault_search: null, entry_detail: null, entry_value: null, otp_code: null,
    // E20-S10's operations.
    entry_draft: null, delete_ask: null, change_done: null, change_drop: null,
    new_draft: "ops::change::new_draft -> " + NEW_ID,
    change_make: "ops::change::change_make -> Editor::add -> " + NEW_ID + " (the editor's own id takes its place); Question::make -> recycle::delete_entries, a vault's first bin: random::bytes(16)",
    change_seal: "ops::change::change_seal -> larsal_format::save: the header's and the document's random values; then pq::composite_sign -> sign_with: random::bytes(32)",
    vault_update: READ_PATH.replace("vault_open -> larsal_format", "change::vault_update -> unsealed -> larsal_format"),
    // E20-S9's operations.
    prf_keep: null, prf_open: null,
    prf_wrap: "ops::signin::prf::prf_wrap -> prf::seal -> wrap::seal: random::bytes(12) (the blob's nonce)",
    // The jsc build's seams (selftest.rs).
    st_account: null, st_ceiling: null, st_crypto_selftest: null, st_ed25519: null, st_gcm: null,
    st_xwing_public: null, st_bits: null,
    st_seal: "selftest::seal -> " + SEAL_PATH,
    st_seal_record: "selftest::seal_record -> pq::seal_scripted -> public_key: bridge::Secret::generate (random::bytes(32)); its 64 encapsulation bytes are an input",
    st_open: null,
    st_random: "selftest::random -> random::bytes(n)",
    st_identity_keypair: "selftest::identity_keypair -> pq::identity_keypair: random::bytes(64)",
    st_xwing_keypair: "selftest::xwing_keypair -> pq::xwing_keypair: random::bytes(32)",
    st_identity_public: null,
    st_sign: "selftest::sign -> pq::composite_sign -> sign_with: random::bytes(32)",
    st_kept_xwing_public: null,
    st_kept_seal: "selftest::kept_seal -> " + SEAL_PATH,
    st_kept_open: null,
    st_drop_keys: null,
    st_stack_mark: null,
    st_grow: null,
};
// The UUID version 4 that random::uuid_v4 makes of 16 drawn bytes.
function v4(b) { const u = b.slice(); u[6] = (u[6] & 0x0f) | 0x40; u[8] = (u[8] & 0x3f) | 0x80; return u; }
const DRAWN_ID = new Uint8Array(16).fill(0x5a), DRAWN_NAME = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
// vault_open's read-path files (tests/web_open.rs draw_docs): the draw each
// makes, what a scripted draw leaves in the vault, and what zeros would.
const READ_DRAWS = [
    ["draw-none", [], null, null, null],
    ["draw-icon", [16], DRAWN_ID, v4(DRAWN_ID), v4(new Uint8Array(16))],
    ["draw-group", [16], DRAWN_ID, v4(DRAWN_ID), v4(new Uint8Array(16))],
    ["draw-entry", [16], DRAWN_ID, v4(DRAWN_ID), v4(new Uint8Array(16))],
    ["draw-attachment", [4], DRAWN_NAME, utf8("deadbeef_same.txt"), utf8("00000000_same.txt")],
];

// Each export's calls: [what, setup, input, the import call lengths with the
// working import, a call that must give 7 after a failed draw (nothing
// kept)]. The setup runs with the working import; with `input` undefined it
// returns the input. An input is WEB-01.4's fields, null for none, or a
// function that makes the call itself (the fixed exports).
function exportCases() {
    const pk = call("st_xwing_public", [new Uint8Array(32).fill(1)]).reply;
    const records = JSON.parse(readFile(repo + "/vendor/crates-io/hpke-0.14.1/test-vectors/pq-6433c8f.json"));
    const rec = records.find((x) => x.mode === 0 && x.kem_id === 25722 && x.kdf_id === 1 && x.aead_id === 3);
    const a = json("account.json");
    demo = demo || json("signin.json");
    const none = () => {};
    const setup = (name, list) => () => { if (call(name, list).status !== 0) throw new Error("setup " + name); };
    const after = (...ops) => () => { for (const op of ops) if (step(op).status !== 0) throw new Error("setup " + op); };
    const visit = (...ops) => () => { setup("lock", null)(); after(...ops)(); };
    const fixed = (f) => () => { f(); return { status: 0, reply: null }; };
    const ex = () => inst.exports;
    // The first entry `pick` takes of the open demo vault, with `rest`.
    const entry = (name, pick, ...rest) => () => {
        setup("vault_open", openInput(name).input)();
        return [JSON.parse(text(call("vault_tree", null).reply)).entries.find(pick).id, ...rest];
    };
    // The open control vault, after the calls of `ops`; its one entry is `first`.
    const first = "02".repeat(16);
    const opened = (...ops) => () => {
        setup("vault_open", openInput("draw-none").input)();
        for (const [op, input] of ops) if (call(op, Array.isArray(input) || input === null ? input : [input]).status !== 0) throw new Error("setup " + op);
    };
    const EDITED = [["entry_draft", first], ["change_make", ["edit", first, "Title", "x"]]];
    return {
        alloc: [["alloc(16)", none, fixed(() => ex().free(ex().alloc(16), 16)), []]],
        free: [["free(alloc(16))", none, fixed(() => ex().free(ex().alloc(16), 16)), []]],
        reply_ptr: [["after lock", setup("lock", null), fixed(() => ex().reply_ptr()), []]],
        reply_len: [["after lock", setup("lock", null), fixed(() => ex().reply_len()), []]],
        reply_free: [["after lock", setup("lock", null), fixed(() => ex().reply_free()), []]],
        vault_open: READ_DRAWS.map(([name, lens]) => [name, none, openInput(name).input, lens, ["vault_tree", null]]),
        vault_tree: [["after an open", setup("vault_open", openInput("draw-none").input), null, []]],
        lock: [["no input", none, null, []]],
        vault_search: [["after an open", setup("vault_open", openInput("draw-none").input), ["demo is:weak"], []]],
        entry_detail: [["after an open", entry("draw-none", () => true), undefined, []]],
        entry_value: [["a password", entry("personal", () => true, "Password"), undefined, []]],
        otp_code: [["an entry with a code", entry("personal", (e) => e.code), undefined, []]],
        entry_draft: [["after an open", entry("draw-none", () => true), undefined, []]],
        new_draft: [["after an open", opened(), null, [16], ["change_make", ["new", ROOT_ID]]]],
        delete_ask: [["after an open", entry("draw-none", () => true), undefined, []]],
        change_make: [
            ["an edit", opened(["entry_draft", first]), ["edit", first, "Title", "x"], []],
            ["a new entry", opened(["new_draft", null]), ["new", ROOT_ID, "Title", "x"], [16], ["change_seal", null]],
            ["a delete into the vault's first bin", opened(["delete_ask", first]), ["delete", first], [16], ["change_seal", null]]],
        change_seal: [["after an edit", opened(...EDITED), null, SAVE_DRAWS, ["change_done", ["\"2\""]]]],
        change_done: [["after change_seal", opened(...EDITED, ["change_seal", null]), ["\"2\""], []]],
        change_drop: [["after an edit", opened(...EDITED), null, []]],
        vault_update: [["the version it holds", opened(), copyInput("draw-none"), []],
            ["a newer copy with an entry of the zero id", opened(), copyInput("draw-update"), [16]]],
        kit_read: [["the demo kit", none, opInput("kit_read"), []]],
        recovery_sign: [["after kit_read", after("kit_read"), opInput("recovery_sign"), []]],
        passkey_key: [["vector 16.2", none, opInput("passkey_key"), []]],
        signin_key: [["vector 16.2", none, opInput("signin_key"), []]],
        compare_commit: [["after passkey_key", after("passkey_key"), opInput("compare_commit"), [32, 32], ["compare_code", opInput("compare_code")]]],
        compare_code: [["after compare_commit", after("passkey_key", "compare_commit"), opInput("compare_code"), []]],
        seal_open: [["the request's seal", after(...COMPARED), opInput("seal_open"), []]],
        account_unlock: [["after kit_read", after("kit_read"), opInput("account_unlock"), [32, 32], ["account_unlock", opInput("account_unlock")]]],
        device_sign: [["in the kit's add", after(...KITS_ADD.slice(0, 4)), opInput("device_sign"), [32], ["device_sign", opInput("device_sign")]]],
        prf_keep: [["in a new instance", visit(), opInput("prf_keep"), []]],
        prf_open: [["this browser's blob", visit("prf_keep", "signin_key"), opInput("prf_open"), []]],
        // Both secrets stay after a failed draw: `prfNoRandom`.
        prf_wrap: [["in a later visit by kit", visit("prf_keep", "signin_key", "kit_read", "account_unlock"), opInput("prf_wrap"), [12]]],
        st_account: [["the account again", none, accountFields(a), []]],
        st_ceiling: [["256 MiB", none, [new Uint8Array([0, 0, 0, 0, 0x10, 0, 0, 0])], []]],
        st_crypto_selftest: [["the known answers", none, null, []]],
        st_ed25519: [["RFC 8032 vector 1", none, [unhex(RFC8032[0][0]), new Uint8Array(0)], []]],
        st_gcm: [["CRY-04.13 vector 3", none, [unhex(GCM_SPEC[2][0]), unhex(GCM_SPEC[2][1]), new Uint8Array(0), unhex(GCM_SPEC[2][2])], []]],
        st_xwing_public: [["a seed", none, [new Uint8Array(32).fill(1)], []]],
        st_bits: [["a password", none, ["summer2019"], []]],
        st_seal: [["to a public key", none, [pk, "i", "demo"], [32, 64]]],
        st_seal_record: [["the HPKE record", none, [unhex(rec.ikmE), unhex(rec.pkRm), unhex(rec.info), unhex(rec.encryptions[0].aad), unhex(rec.encryptions[0].pt)], [32]]],
        st_open: [["a value sealed to a seed", () => { const r = call("st_seal", [pk, "i", "demo"]).reply; return [new Uint8Array(32).fill(1), r.slice(0, 1120), "i", r.slice(1120)]; }, undefined, []]],
        st_random: [["32 bytes", none, [new Uint8Array([0, 0, 0, 32])], [32]], ["64 KiB", none, [new Uint8Array([0, 1, 0, 0])], [65536]]],
        st_identity_keypair: [["a new key", none, null, [64], ["st_identity_public", null]]],
        st_xwing_keypair: [["a new key", none, null, [32], ["st_kept_xwing_public", null]]],
        st_identity_public: [["the kept key", setup("st_identity_keypair", null), null, []]],
        st_sign: [["with the kept key", setup("st_identity_keypair", null), ["m"], [32]]],
        st_kept_xwing_public: [["the kept key", setup("st_xwing_keypair", null), null, []]],
        st_kept_seal: [["to the kept key", setup("st_xwing_keypair", null), ["i", "demo"], [32, 64]]],
        st_kept_open: [["a value sealed to the kept key", () => { setup("st_xwing_keypair", null)(); const r = call("st_kept_seal", ["i", "demo"]).reply; return [r.slice(0, 1120), "i", r.slice(1120)]; }, undefined, []]],
        st_drop_keys: [["with a kept key", setup("st_xwing_keypair", null), null, []]],
        st_stack_mark: [["no input", none, null, []]],
        st_grow: [["a marker", none, [new Uint8Array(48).fill(7)], []]],
    };
}

// LD-133's realloc (E20-S8b's C1R2-F1): a buffer with a marker 64 bytes in
// grows past a block still in use, so it moves, and the old block went back
// wiped: the marker is nowhere in memory.
function grown() {
    fresh();
    const marker = new Uint8Array(48).map((_, i) => (i * 29 + 7) & 0xff);
    const r = call("st_grow", [marker]);
    const moved = r.status === 0 && r.reply.length === 1 && r.reply[0] === 1, left = count(memory(), marker);
    check(moved && left === 0, "ld133 a buffer that grew past a block in use moved (" + moved + "), and its marker is in memory " + left + " times (want 0)");
}

const ROOT_ID = "01".repeat(16);
// What change_seal draws, call by call: larsal-format's save (the key
// derivation's salt, the master seed, the cipher's nonce, the inner stream's key,
// the padding's length, the padding), then the signature. A pair is a range.
const SAVE_DRAWS = [32, 32, 16, 64, 4, [64, 511], 32];
const sameDraws = (got, want) => got.length === want.length && got.every((n, i) => Array.isArray(want[i]) ? n >= want[i][0] && n <= want[i][1] : n === want[i]);
// The key derivation's salt in a version 4 file's header: the 32 bytes of its
// parameters' entry "S" (type 0x42, the name's length, "S", the value's).
function kdfSalt(bytes) {
    const mark = [0x42, 1, 0, 0, 0, 0x53, 32, 0, 0, 0];
    for (let i = 0; i + mark.length + 32 <= bytes.length; i++) {
        if (mark.every((x, j) => bytes[i + j] === x)) return bytes.slice(i + mark.length, i + mark.length + 32);
    }
    throw new Error("no salt in the header");
}
// The server's copy `name` as vault_update takes it.
function copyInput(name) {
    const v = json(name + ".json");
    return [file(name + ".vault"), v.etag, v.signature, v.signer];
}

// One case in a fresh instance with the demo account: its setup with the
// working import, then the call with the import working or failing (and a
// scripted draw first, if given). Gives the status, the reply and the import
// call lengths of the call alone.
function runCase(name, [, setup, input], fail, scripted) {
    fresh();
    const a = json("account.json");
    nowMs = a.now_ms;
    rng.fail = false;
    rng.queue.length = 0;
    if (call("st_account", accountFields(a)).status !== 0) throw new Error("st_account");
    const made = setup();
    const list = input === undefined ? made : input;
    if (scripted) rng.queue.push(scripted);
    rng.fail = fail;
    rng.lens.length = 0;
    const r = typeof list === "function" ? list() : call(name, list);
    const lens = rng.lens.slice();
    rng.fail = false;
    return { status: r.status, reply: r.reply, lens };
}

// R2-1 (e20_s3_r2_1): with the working import each export draws exactly as
// the table says; with a failing import every call that draws gives 7, no
// reply, nothing kept and no zeros anywhere; a call that draws nothing is
// untouched.
function failingRandom() {
    fresh();
    setAccount();
    const fnExports = WebAssembly.Module.exports(module).filter((e) => e.kind === "function").map((e) => e.name).sort();
    const listed = Object.keys(EXPORT_DRAWS).sort();
    check(JSON.stringify(fnExports) === JSON.stringify(listed), "e20_s3_r2_1 every function export is in the table of drawing exports (" + fnExports.length + ")" + (JSON.stringify(fnExports) === JSON.stringify(listed) ? "" : ": module " + JSON.stringify(fnExports) + " table " + JSON.stringify(listed)));
    for (const name of listed) if (EXPORT_DRAWS[name]) print("DRAWS " + name + ": " + EXPORT_DRAWS[name]);
    const cases = exportCases();
    for (const name of fnExports) {
        const list = cases[name] || [];
        check(list.length > 0, "e20_s3_r2_1 " + name + " has a case");
        let drew = false;
        for (const c of list) {
            const [what, , , lens, keptCheck] = c;
            const ok = runCase(name, c, false);
            drew = drew || ok.lens.length > 0;
            check(ok.status === 0 && sameDraws(ok.lens, lens), "e20_s3_r2_1 " + name + " (" + what + "), import working: status " + ok.status + ", import calls " + JSON.stringify(ok.lens) + " (want 0, " + JSON.stringify(lens) + ")");
            const bad = runCase(name, c, true);
            if (ok.lens.length > 0) {
                let keptOk = true;
                if (keptCheck) keptOk = call(keptCheck[0], keptCheck[1]).status === 7;
                check(bad.status === 7 && bad.reply === null && bad.lens.length > 0 && keptOk, "e20_s3_r2_1 " + name + " (" + what + "), import failing: status " + bad.status + ", " + (bad.reply === null ? "no reply" : "a reply") + ", " + bad.lens.length + " import call(s)" + (keptCheck ? ", then " + keptCheck[0] + " gives 7 (nothing kept): " + keptOk : ""));
            } else {
                check(bad.status === ok.status && bad.lens.length === 0, "e20_s3_r2_1 " + name + " (" + what + "), import failing: untouched, status " + bad.status);
            }
        }
        check(drew === (EXPORT_DRAWS[name] !== null), "e20_s3_r2_1 " + name + (drew ? " draws: it is in the list (" + EXPORT_DRAWS[name] + ")" : " draws nothing: it is not in the list"));
    }
    // vault_open's draws: a scripted draw is the value the vault keeps; a
    // failing import leaves no vault and no zero-made value in memory.
    for (const [name, lens, draw, drawn, zeros] of READ_DRAWS) {
        if (!draw) continue;
        const c = [name, () => {}, openInput(name).input];
        const ok = runCase("vault_open", c, false, draw);
        const tree = call("vault_tree", null);
        let inTree = true;
        if (name === "draw-group" || name === "draw-entry") {
            const t = JSON.parse(text(tree.reply));
            inTree = (name === "draw-group" ? t.groups.map((g) => g.id) : t.entries.map((e) => e.id)).includes(hex(drawn));
        }
        check(ok.status === 0 && count(memory(), drawn) > 0 && inTree && count(memory(), zeros) === 0, "e20_s3_r2_1 vault_open " + name + ": the scripted draw " + hex(draw) + " is the value the vault keeps (" + hex(drawn) + (name === "draw-group" || name === "draw-entry" ? ", in vault_tree" : "") + "), no zero-made value");
        const bad = runCase("vault_open", c, true);
        const after = call("vault_tree", null);
        check(bad.status === 7 && bad.reply === null && after.status === 7 && after.reply === null && count(memory(), zeros) === 0, "e20_s3_r2_1 vault_open " + name + ", import failing: status " + bad.status + ", no reply, vault_tree after it " + after.status + " (no vault kept), no zero-made value (" + hex(zeros) + ") in memory");
    }
    // LD-92: a save whose drawn salt is the one in the open file's header would
    // make the key the vault opened with; larsal-format refuses it, so
    // change_seal gives 7 and no reply, and with the next draw it seals.
    const salt = kdfSalt(file("draw-none.vault"));
    const same = runCase("change_seal", cases.change_seal[0], false, salt);
    const next = call("change_seal", null);
    check(same.status === 7 && same.reply === null && next.status === 0 && next.reply !== null, "web04_ld92 change_seal with the open file's salt drawn again (" + hex(salt.slice(0, 8)) + "...): status " + same.status + ", " + (same.reply === null ? "no reply" : "a reply") + "; with another salt: status " + next.status);
    // The largest call: 65,536, never more (B16), on a draw of 3 MiB.
    fresh();
    rng.lens.length = 0;
    const big = call("st_random", [new Uint8Array([0, 0x30, 0, 0])]);
    check(big.status === 0 && big.reply.length === 0x300000 && Math.max(...rng.lens) === 65536 && rng.lens.length === 48, "a 3 MiB draw takes 48 calls of 65,536 bytes");
}

// ---- T25: CRY-05 T27c and T27d ---------------------------------------------------
const PAINT = 0xa5;
function stackMark() {
    const r = call("st_stack_mark", null);
    return new DataView(r.reply.buffer).getUint32(0, true);
}
// Paints [0, mark) and runs `f`; gives the depth below the mark of the lowest
// byte the call wrote, and that byte's address.
function painted(f) {
    const mark = stackMark();
    memory().fill(PAINT, 0, mark);
    const status = f();
    const m = memory();
    let low = 0;
    while (low < mark && m[low] === PAINT) low++;
    return { status, depth: mark - low, low, mark };
}

// `depths`: those of the operations themselves (signinT25, browseT25),
// checked with these.
function t25(wipe, depths) {
    fresh();
    nowMs = 0;
    const a = acvp();
    const K = a.sk.slice(32, 64);
    const ed = new Uint8Array(32).map((_, i) => (i * 37 + 11) & 0xff);
    const xw = new Uint8Array(32).map((_, i) => (i * 53 + 5) & 0xff);
    const seeds = [xw, a.seed, ed];
    const counts = [];
    const residue = (after) => {
        const m = memory();
        const c = [count(m, K), ...seeds.map((s) => count(m, s))];
        print("RESIDUE after " + after + ": K " + c[0] + ", seeds " + JSON.stringify(c.slice(1)));
        counts.push([after, c]);
    };
    const run = (name, list) => {
        const p = painted(() => call(name, list).status);
        check(p.status === 0, name + " status 0");
        depths[name] = p;
    };
    rng.queue.push(concat(a.seed, ed));
    run("st_identity_keypair", null);
    rng.queue.push(xw);
    run("st_xwing_keypair", null);
    residue("the key pairs");
    run("st_identity_public", null);
    residue("identity_public");
    run("st_sign", ["m"]);
    residue("composite_sign");
    run("st_kept_xwing_public", null);
    const sealed = call("st_kept_seal", ["i", "demo"]);
    const p = painted(() => call("st_kept_seal", ["i", "demo"]).status);
    depths["st_kept_seal"] = p;
    run("st_kept_open", [sealed.reply.slice(0, 1120), "i", sealed.reply.slice(1120)]);
    residue("xwing_public, seal and open");
    for (const [n, d] of Object.entries(depths)) print("DEPTH " + n + " " + d.depth + " (lowest byte written at " + d.low + ", mark " + d.mark + ")");
    if (wipe) {
        for (const [after, c] of counts) check(c[0] === 0 && c[1] === 1 && c[2] === 1 && c[3] === 1, "T27c after " + after + ": K 0 times, each seed once");
        const work = extra[0] ? JSON.parse(readFile(extra[0])) : null;
        for (const [n, d] of Object.entries(depths)) {
            check(d.low > 0, "T27d " + n + ": the wipe stays inside the stack (lowest byte " + d.low + " > 0)");
            if (work) check(d.depth >= Math.ceil(1.25 * work[n]), "T27d " + n + ": wipe reach " + d.depth + " >= 1.25 x the work's " + work[n]);
        }
        check(work !== null, "T27d: the work's depths from the copy without the wipe");
        check(call("st_drop_keys", null).status === 0, "drop the kept keys");
        let m = memory();
        check(seeds.every((s) => count(m, s) === 0) && count(m, K) === 0, "after the keys are dropped: each seed 0 times, K 0 times");
        rng.queue.push(concat(a.seed, ed));
        call("st_identity_keypair", null);
        rng.queue.push(xw);
        call("st_xwing_keypair", null);
        call("lock", null);
        m = memory();
        check(seeds.every((s) => count(m, s) === 0), "after lock: every seed 0 times");
    } else {
        const kFound = counts.reduce((n, [, c]) => n + c[0], 0);
        check(kFound > 0, "without the wipe: K found " + JSON.stringify(counts.map(([w, c]) => c[0])));
        const out = {};
        for (const [n, d] of Object.entries(depths)) out[n] = d.depth;
        print("WORK " + JSON.stringify(out));
    }
}

// ---- R2-2: WEB-01 T10's test build ----------------------------------------------
// The memory section's limits, in 64 KiB pages, read from the wasm file.
function memoryLimits(bytes) {
    const b = new Uint8Array(bytes);
    let at = 8;
    const leb = () => {
        let v = 0, shift = 0, x;
        do { x = b[at++]; v += (x & 0x7f) * 2 ** shift; shift += 7; } while (x & 0x80);
        return v;
    };
    while (at < b.length) {
        const id = b[at++], size = leb(), end = at + size;
        if (id === 5) {
            leb();
            const flags = b[at++], min = leb();
            return { min, max: flags & 1 ? leb() : null };
        }
        at = end;
    }
    return null;
}

// e20_s3_r2_2: vault.wasm's jsc build linked with a 192 MiB memory maximum
// (selftest-192m.wasm), under the default 256 MiB ceiling. The 256 MiB vault
// passes the ceiling, so only WEB-01.10's fallible reservation can refuse it.
function t10cap() {
    const lim = memoryLimits(readFile(wasmPath, "binary"));
    check(lim !== null && lim.max === 3072, "e20_s3_r2_2 the test build's memory maximum: 3,072 pages, 192 MiB (" + JSON.stringify(lim) + ")");
    fresh();
    setAccount();
    const before = inst.exports.memory.buffer.byteLength;
    let r;
    try { r = call("vault_open", openInput("t10-256m").input); } catch (e) { r = { status: "trap: " + e, reply: null }; }
    const after = inst.exports.memory.buffer.byteLength;
    check(r.status === 4 && r.reply !== null && text(r.reply) === "256", "e20_s3_r2_2 t10-256m (Argon2id 256 MiB) under the 192 MiB maximum and the default 256 MiB ceiling: status " + r.status + " (want 4, TOO-COSTLY), no trap, and the reply is its MiB: " + (r.reply && text(r.reply)));
    check(after === before, "e20_s3_r2_2 memory not grown past what it was: " + before + " -> " + after + " bytes");
    // T10's "no lock": the refusal keeps the session, so the same account
    // (no new st_account) opens the 64 MiB demo vault next.
    let kept;
    try { kept = call("vault_open", openInput("personal").input).status; } catch (e) { kept = "trap: " + e; }
    check(kept === 0, "e20_s3_r2_2 no lock: the 64 MiB demo vault (personal) opens right after the refusal with the same account: " + kept);
    let locked;
    try { locked = call("lock", null).status; } catch (e) { locked = "trap: " + e; }
    check(locked === 0, "e20_s3_r2_2 lock after it: " + locked);
    check(call("vault_tree", null).status === 7, "e20_s3_r2_2 lock dropped the vault: vault_tree gives 7");
    setAccount();
    let opened;
    try { opened = call("vault_open", openInput("personal").input).status; } catch (e) { opened = "trap: " + e; }
    check(opened === 0, "e20_s3_r2_2 the 64 MiB demo vault (personal) then opens in the same instance: " + opened);
}

// ---- the sweep and the timing ----------------------------------------------------------
function sweep() {
    for (const name of extra) {
        const v = json(name + ".json");
        fresh();
        setAccount(4294967296); // 4 GiB: the sweep measures what wasm32 can give
        const before = inst.exports.memory.buffer.byteLength;
        const t0 = preciseTime();
        let status;
        try { status = call("vault_open", openInput(name).input).status; } catch (e) { status = "trap: " + e; }
        const s = preciseTime() - t0;
        const after = inst.exports.memory.buffer.byteLength;
        print("SWEEP " + name + " status " + status + " seconds " + s.toFixed(3) + " memory " + before + " -> " + after);
        check(true, "sweep " + name);
    }
}

function timing() {
    const runs = Number(extra[0] || 3);
    const times = [];
    for (let i = 0; i < runs; i++) {
        fresh();
        setAccount();
        const input = openInput("personal").input;
        const t0 = preciseTime();
        const r = call("vault_open", input);
        const ms = (preciseTime() - t0) * 1000;
        check(r.status === 0, "64 MiB unlock run " + (i + 1) + ": " + ms.toFixed(1) + " ms");
        times.push(ms);
    }
    const sorted = times.slice().sort((x, y) => x - y);
    print("TIMES " + JSON.stringify(times.map((t) => +t.toFixed(1))) + " MEDIAN " + sorted[(sorted.length - 1) >> 1].toFixed(1));
}

// ---- E20-S7, E20-S9: sign in, add, unlock, the kept account key (WEB-03.10 to
// WEB-03.13) ---------------------------------------------------------------------
// Mode signin, on the release vault.wasm: no seam. signin.json
// (tests/web_open.rs) holds what the server and the Mac give the page. The
// draws of compare_commit are scripted, so the Mac's answer, its code and its
// seals are for the one-request key made here.
let demo = null;
const given = []; // every reply of the twelve operations

let revealed = false; // n_C is public once compare_code has answered

// A WebAuthn Level 3 vector (sections 16.2 to 16.6) as the page gets it. The
// key is the COSE key's x and y, at the end of the attestation object.
const vectors = {};
function passkey(section) {
    if (!vectors[section]) {
        const file = readFile(repo + "/crates/larsal-proto/testdata/webauthn-l3-vectors.txt");
        const lines = file.split("\n[").find((s) => s.startsWith(section + " ")).split("\n");
        const value = (name) => unhex(lines.find((l) => l.startsWith(name + " = ")).slice(name.length + 3));
        const object = value("registration.attestationObject"), n = object.length;
        vectors[section] = {
            object,
            id: value("registration.credential_id"),
            key: concat(new Uint8Array([4]), object.slice(n - 67, n - 35), object.slice(n - 32)),
            data: value("authentication.authenticatorData"),
            client: value("authentication.clientDataJSON"),
            signature: value("authentication.signature"),
        };
    }
    return vectors[section];
}

// The input `op` gets in its path; `o` names what a case changes.
function opInput(op, o = {}) {
    const c = o.compare || demo.compares[0], p = passkey(o.section || c.section);
    switch (op) {
        case "kit_read": return [demo.kit];
        case "recovery_sign": return [demo.origin, unhex(demo.nonce), demo.id];
        case "passkey_key": return [p.object];
        case "signin_key": return [p.key, p.data, p.client, p.signature];
        case "compare_commit": return [demo.id, demo.approval];
        case "compare_code": return [unhex(c.keys_r), unhex(c.nonce_r)];
        case "seal_open": return [o.seal || demo.seals[0][1]];
        case "account_unlock": return [o.password || demo.password, o.record || demo.records[0][1]];
        case "device_sign": return [demo.id, demo.registration];
        case "prf_keep": return [unhex(demo.prf.output)];
        case "prf_open": return [demo.id, p.id, unhex(demo.prf.blob)];
        case "prf_wrap": return [demo.id, p.id];
    }
    throw new Error("no such operation: " + op);
}

function step(op, o = {}) {
    const c = o.compare || demo.compares[0];
    if (op === "compare_commit") rng.queue.push(unhex(c.seed), unhex(c.nonce_c));
    const r = call(op, o.input === undefined ? opInput(op, o) : o.input);
    rng.queue.length = 0;
    if (op === "compare_code" && r.status === 0) revealed = true;
    if (r.reply) given.push(r.reply);
    return r;
}

// A new instance, then each of `ops` with success.
function steps(ops, o = {}) {
    demo = demo || json("signin.json");
    fresh();
    revealed = false;
    nowMs = json("account.json").now_ms;
    rng.fail = false;
    rng.failAt = 0;
    for (const op of ops) {
        const r = step(op, o);
        if (r.status !== 0) throw new Error(op + " gives status " + r.status);
    }
}
const KITS_ADD = ["kit_read", "recovery_sign", "account_unlock", "passkey_key", "device_sign", "signin_key"];
const CODES_ADD = ["passkey_key", "compare_commit", "compare_code", "seal_open", "signin_key", "account_unlock"];
const COMPARED = CODES_ADD.slice(0, 3);
// E20-S9: the sign-in of a passkey with a PRF, in the kit's add and in a visit.
const PRF_SIGNIN = ["prf_keep", "signin_key"];
const KEPT_ADD = KITS_ADD.slice(0, 5).concat(PRF_SIGNIN);
const KEPT_VISIT = PRF_SIGNIN.concat("prf_open", "account_unlock");
const KIT_VISIT = PRF_SIGNIN.concat("kit_read", "account_unlock");

// F-904, LD-876 (3): all of linear memory, read through the instance's own
// WebAssembly.Memory at each check. A grow detaches the buffer read before it,
// and nothing is found in an empty one.
function whole() {
    const m = memory();
    if (m.byteLength === 0) throw new Error("memory.buffer is detached");
    return m;
}
// Where each secret lies while a value of tests/demo/paths.txt is kept: once,
// in that value's own SecretBytes. Every other secret is nowhere, and K, the
// expanded identity key, never.
const HELD_BY = {
    "account secret": ["kit", "kit-signed", "seal", "blob", "account-secret"],
    "PRF output": ["prf-new", "prf"],
    "identity key, ML-DSA seed": ["identity-key"],
    "identity key, Ed25519 seed": ["identity-key"],
    "receiving seed": ["account"],
    "one-request key": ["asked", "compared"],
    "n_C": ["asked"],
};
function residue(keeps, when) {
    const m = whole(), wrong = [], once = [];
    const K = hex(acvp().sk.slice(32, 64));
    for (const [name, value] of demo.memory.concat([["K", K], ["n_C", demo.compares[0].nonce_c]])) {
        if (name === "n_C" && revealed) continue;
        const want = (HELD_BY[name] || []).filter((v) => keeps.split(" ").includes(v)).length;
        const found = count(m, unhex(value));
        if (found !== want) wrong.push(name + " " + found + " times (want " + want + ")");
        else if (want) once.push(name);
    }
    check(wrong.length === 0, when + ": in " + m.byteLength + " bytes of memory once [" + once.join("; ") + "], no other secret and no K" + (wrong.length ? ": FOUND " + wrong.join("; ") : ""));
}

// C2 to C5: every path of tests/demo/paths.txt. After each step the kept
// secrets are where the table says, and every operation it names gives status
// 7 and no reply with the input its own path gives it; the path then goes on,
// so nothing had changed.
function paths() {
    const table = readFile(repo + "/crates/larsal-web/tests/demo/paths.txt").split("\n== ").slice(1);
    check(table.length === 11, "e20_s7 eleven paths in the table");
    for (const part of table) {
        const [path, ...lines] = part.split("\n");
        steps([]);
        for (const line of lines.filter((l) => l.includes("|"))) {
            const [does, keeps, refused] = line.split("|").map((s) => s.trim());
            const [op, want] = does.split(" "), when = "e20_s7 " + path + ", " + does;
            if (op !== "start") {
                // `prf_open 2`: a blob that another passkey made.
                const other = want && { input: [demo.id, passkey("16.2").id, bit(unhex(demo.prf.blob), 61)] };
                const r = op === "lock" ? call("lock", null) : step(op, other);
                check(r.status === +(want || 0), when + ": status " + r.status);
            }
            residue(keeps, when);
            const wrong = refused.split(" ").filter((name) => {
                const r = step(name);
                return r.status !== 7 || r.reply !== null;
            });
            check(wrong.length === 0, when + ": status 7, no reply: " + refused + (wrong.length ? "; NOT " + wrong : ""));
        }
    }
    // lock after each step of both adds: each kept value goes.
    for (const ops of [KITS_ADD, CODES_ADD]) for (let n = 1; n <= ops.length; n++) {
        steps(ops.slice(0, n));
        check(call("lock", null).status === 0, "e20_s7 lock after " + ops[n - 1]);
        residue("", "e20_s7 lock after " + ops[n - 1]);
    }
}

// WEB-01.17: a lock may come after any step.
function lockAnywhere() {
    for (const path of [KITS_ADD, CODES_ADD]) path.forEach((_, i) => {
        steps(path.slice(0, i + 1));
        call("lock", null);
        residue("", "e20_s7 a lock after " + path.slice(0, i + 1).join(", "));
    });
}

// `b` with one bit of the byte at `at` changed.
function bit(b, at) { const c = b.slice(); c[at] ^= 1; return c; }

// C3: the kit's add, its replies and the two signatures the native side
// checks (web-jsc.sh), up to an open vault; and E20-S9's blob, for it too.
function kitsAdd() {
    const p = passkey("16.2"), signed = {};
    listing("signin-vault", () => {
        steps([]);
        const replies = {};
        for (const op of KITS_ADD) {
            const r = step(op);
            check(r.status === 0, "e20_s7 the kit's add, " + op + ": status " + r.status);
            replies[op] = r.reply;
        }
        check(equal(replies.kit_read, fields([demo.server, demo.id])), "e20_s7 kit_read gives the Server value as written and the account id");
        check(equal(replies.passkey_key, fields([p.key, p.id])), "e20_s7 passkey_key gives the key and the credential id");
        check(replies.recovery_sign.length === 64 && replies.device_sign.length === 3373, "e20_s7 the signatures: 64 and 3,373 bytes");
        check(replies.account_unlock === null && replies.signin_key === null, "e20_s7 account_unlock and signin_key give no reply");
        signed.recovery = hex(replies.recovery_sign);
        signed.device = hex(replies.device_sign);
    });
    steps(KEPT_ADD);
    signed.blob = hex(step("prf_wrap").reply);
    print("SIGNED " + JSON.stringify(signed));
}

// C2: the add by a code; one code on both screens, another when a key or a
// nonce is not the same on both sides; only the request's own seal opens.
function codesAdd() {
    listing("signin-vault", () => {
        steps([]);
        for (const op of CODES_ADD) {
            const r = step(op);
            check(r.status === 0, "e20_s7 the code's add, " + op + ": status " + r.status);
        }
    });
    const again = ["kit_read", "account_unlock"].map((op) => step(op).status).join();
    check(again === "0,0" && call("vault_tree", null).status === 7, "e20_s7 a second unlock takes the first one's place, and its open vault's");
    for (const c of demo.compares) {
        steps(["passkey_key"], { compare: c });
        const commit = step("compare_commit", { compare: c });
        const r = step("compare_code", { compare: c });
        check(equal(commit.reply, unhex(c.commit)), "e20_s7 swapped " + c.what + ": the commitment is SYN-05.1's");
        check(equal(r.reply, fields([unhex(c.keys_c), unhex(c.nonce_c), c.browser])), "e20_s7 swapped " + c.what + ": K_C, n_C and the code " + c.browser);
        check((c.browser === c.mac) === (c.what === "nothing"), "e20_s7 swapped " + c.what + ": the Mac shows " + c.mac);
    }
    // A passkey made after the commitment does not move the request.
    steps(COMPARED);
    const later = step("passkey_key", { section: "16.4" }).status, opened = step("seal_open").status;
    check(later === 0 && opened === 0, "e20_s7 a passkey made after the commitment: the request's seal opens");
    for (const [what, seal, want] of demo.seals) {
        steps(COMPARED);
        const r = step("seal_open", { seal });
        check(r.status === want && r.reply === null, "e20_s7 seal_open, " + what + ": status " + r.status + " (want " + want + "), no reply");
        residue(want ? "passkey" : "passkey seal", "e20_s7 after " + what);
        if (want) check(step("seal_open").status === 7 && step("account_unlock").status === 7, "e20_s7 after " + what + ": seal_open and account_unlock give 7");
    }
}

// C7: WEB-01.7's order and statuses, after a kit and after a seal.
function records() {
    const ways = [["a kit", ["kit_read"], "kit"], ["a seal", CODES_ADD.slice(0, 4), "passkey seal"]];
    demo.records.forEach(([what, record, ...wants]) => ways.forEach(([way, ops, keeps], i) => {
        steps(ops);
        const want = wants[i], before = whole().byteLength;
        const t0 = preciseTime();
        const r = step("account_unlock", { record });
        const ms = ((preciseTime() - t0) * 1000).toFixed(1), grown = whole().byteLength - before;
        const when = "e20_s7 account_unlock after " + way + ", " + what;
        check(r.status === want && r.reply === null, when + ": status " + r.status + " (want " + want + "), no reply, " + ms + " ms, memory grown by " + grown);
        // The Argon2id run takes 64 MiB: none before the version is read.
        if (want === 5 || want === 0) check(want ? grown === 0 : grown >= 1 << 26, when + (want ? ": no Argon2id run" : ": one Argon2id run"));
        const passkeys = i ? "passkey" : "";
        // The account keeps the blob's identity key, which here is not the demo's.
        const identity = what === "another identity key in the blob too" ? "" : "identity-key ";
        residue(want === 0 ? "account " + identity + passkeys : want === 2 ? keeps : passkeys, when);
        if (want === 2) check(step("account_unlock").status === 0, when + ": then the account's record opens");
        else check(step("account_unlock").status === 7, when + ": then 7");
        check(step("device_sign").status === 7, when + ": device_sign gives 7");
    }));
    for (const [way, ops, keeps] of ways) {
        steps(ops);
        for (const password of ["demo-account-pass-8", "x"]) {
            const r = step("account_unlock", { password });
            check(r.status === 2 && r.reply === null, "e20_s7 after " + way + ", a wrong password: status " + r.status);
            residue(keeps, "e20_s7 after " + way + " and a wrong password");
        }
        check(step("account_unlock").status === 0, "e20_s7 after " + way + ", the right password after two wrong ones: 0");
    }
    const times = [1, 2, 3, 4, 5].map(() => {
        steps(["kit_read"]);
        const input = opInput("account_unlock");
        const t0 = preciseTime();
        if (call("account_unlock", input).status !== 0) throw new Error("account_unlock");
        return (preciseTime() - t0) * 1000;
    });
    print("TIME account_unlock (Argon2id 64 MiB, t=3, p=4) ms " + JSON.stringify(times.map((t) => +t.toFixed(1))));
}

// C8: WebAuthn Level 3's vectors.
function webauthn() {
    for (const section of ["16.2", "16.3", "16.4", "16.5", "16.6"]) {
        steps([]);
        const p = passkey(section), made = step("passkey_key", { section });
        // 16.3's attestation is packed: Larsal asks for none and takes none.
        if (section === "16.3") check(made.status === 1 && made.reply === null, "e20_s7 vector 16.3, a packed attestation: " + made.status);
        else check(made.status === 0 && equal(made.reply, fields([p.key, p.id])), "e20_s7 vector " + section + ": its key and its credential id (" + p.id.length + " bytes)");
        check(step("signin_key", { section }).status === 0, "e20_s7 vector " + section + ": its key verifies its assertion");
        check(step("compare_commit").status === 0, "e20_s7 vector " + section + ": the key is kept");
    }
    const p = passkey("16.2"), other = passkey("16.4"), short = passkey("16.3");
    const alg = p.object.findIndex((b, i) => b === 3 && p.object[i + 1] === 0x26 && p.object[i - 1] === 2);
    const eddsa = p.object.slice();
    eddsa[alg + 1] = 0x27;
    for (const [what, op, want, input] of [
        ["another algorithm", "passkey_key", 1, [eddsa]],
        ["a point off the curve", "passkey_key", 1, [bit(p.object, p.object.length - 1)]],
        ["a byte after the object", "passkey_key", 1, [concat(p.object, new Uint8Array(1))]],
        ["no object", "passkey_key", 1, [""]],
        ["another passkey's key", "signin_key", 3, [other.key, p.data, p.client, p.signature]],
        ["a point off the curve", "signin_key", 3, [bit(p.key, 64), p.data, p.client, p.signature]],
        ["changed authenticator data", "signin_key", 3, [p.key, bit(p.data, 36), p.client, p.signature]],
        ["changed client data", "signin_key", 3, [p.key, p.data, bit(p.client, 40), p.signature]],
        ["a changed signature byte", "signin_key", 3, [p.key, p.data, p.client, bit(p.signature, 20)]],
        ["a byte after the signature", "signin_key", 3, [short.key, short.data, short.client, concat(short.signature, new Uint8Array(1))]],
        ["a key of 64 bytes", "signin_key", 1, [p.key.slice(0, 64), p.data, p.client, p.signature]],
        ["a signature over its size", "signin_key", 1, [p.key, p.data, p.client, new Uint8Array(73).fill(0x30)]],
    ]) {
        steps([]);
        const r = step(op, { input });
        check(r.status === want && r.reply === null, "e20_s7 " + op + ", " + what + ": status " + r.status + " (want " + want + ")");
        check(step("compare_commit").status === 7, "e20_s7 " + op + ", " + what + ": no key kept");
    }
}

// C9, WEB-01 T04: hostile input, each with a marker that must be gone from
// memory after the call; [operation, the steps before it, what is kept after].
const HOSTILE = [
    ["kit_read", ["kit_read"], ""],
    ["recovery_sign", ["kit_read"], ""],
    ["passkey_key", [], ""],
    ["signin_key", KITS_ADD.slice(0, 5), "account identity-key passkey"],
    ["compare_commit", COMPARED, "passkey"],
    ["compare_code", COMPARED.slice(0, 2), "passkey"],
    ["seal_open", COMPARED, "passkey"],
    ["account_unlock", ["kit_read"], ""],
    ["device_sign", KITS_ADD.slice(0, 4), "account identity-key passkey account-secret"],
    ["prf_keep", KITS_ADD.slice(0, 5), "account identity-key passkey"],
    ["prf_open", PRF_SIGNIN, "passkey"],
    ["prf_wrap", KIT_VISIT, "account identity-key passkey"],
];
function hostile() {
    const marker = new Uint8Array(32).map((_, i) => (i * 91 + 0x6d) & 0xff);
    const padded = (text, len) => text.slice(0, -1) + " ".repeat(len - text.length) + text.slice(-1);
    for (const [op, before, keeps] of HOSTILE) {
        steps(before);
        const good = opInput(op).map((f) => typeof f === "string" ? utf8(f) : f);
        const last = good[good.length - 1], rest = good.slice(0, -1);
        const p = passkey("16.2"), all = fields(good);
        const inputs = [
            ["one byte short", fields([...rest, concat(last, marker)]).slice(0, -1)],
            ["one field too many", fields([...good, marker])],
            ["a length past the end", concat(all, new Uint8Array([0, 0, 1, 0]), marker)],
            ["a first length of 4 GiB", concat(new Uint8Array([255, 255, 255, 255]), marker, all)],
            ["a field left out", fields(rest)],
        ];
        // Not the kit's server, and not its account: nothing is signed.
        if (op === "recovery_sign") inputs.push(
            ["another origin", fields(["https://vault.example.com", unhex(demo.nonce), demo.id])],
            ["the origin with its default port", fields([demo.origin + ":443", unhex(demo.nonce), demo.id])],
            ["another account", fields([demo.origin, unhex(demo.nonce), demo.approval])]);
        if (op === "device_sign") inputs.push(["another account", fields([demo.approval, demo.registration])]);
        if (op === "compare_code") inputs.push(["a key list one byte short", fields([good[0].slice(1), last])], ["a nonce of 31 bytes", fields([good[0], last.slice(1)])]);
        if (op === "passkey_key") inputs.push(["an object over 16 KiB", fields([concat(new Uint8Array(16385 - 32), marker)])]);
        if (op === "signin_key") inputs.push(
            ["client data over 4 KiB", fields([p.key, p.data, concat(new Uint8Array(4097 - 32), marker), p.signature])],
            ["authenticator data over 4 KiB", fields([p.key, concat(new Uint8Array(4097 - 32), marker), p.client, p.signature])]);
        if (op === "seal_open") inputs.push(["a record of 16 KiB and one byte", fields([padded(demo.seals[0][1], 16385)])]);
        if (op === "account_unlock") inputs.push(["a record of 1 MiB and one byte", fields([demo.password, padded(demo.records[0][1], 1048577)])]);
        if (op === "prf_keep") for (const n of [0, 31, 33, 64]) inputs.push(["a PRF output of " + n + " bytes", fields([concat(marker, marker).slice(0, n)])]);
        if (op === "prf_open" || op === "prf_wrap") inputs.push(
            ["a credential id of 15 bytes", fields([demo.id, p.id.slice(0, 15), ...good.slice(2)])],
            ["a credential id of 1,024 bytes", fields([demo.id, concat(marker, new Uint8Array(1024 - 32)), ...good.slice(2)])],
            ["an account id in capitals", fields([demo.id.toUpperCase(), p.id, ...good.slice(2)])]);
        if (op === "prf_wrap") inputs.push(["another account", fields([demo.approval, p.id])]);
        for (const [what, input] of inputs) {
            steps(before);
            const r = step(op, { input });
            const left = count(whole(), marker.slice(0, 24));
            check(r.status === 1 && r.reply === null && left === 0, "e20_s7 " + op + ", " + what + " (" + input.length + " bytes): status " + r.status + " (want 1), no reply, the input " + left + " times in memory");
            residue(keeps, "e20_s7 " + op + ", " + what);
        }
        // The control: the marker is found while the input is there.
        const ptr = inst.exports.alloc(32) >>> 0;
        new Uint8Array(inst.exports.memory.buffer, ptr, 32).set(marker);
        check(count(whole(), marker.slice(0, 24)) === 1, "e20_s7 " + op + ": the control finds the marker in an input buffer");
        inst.exports.free(ptr, 32);
    }
}

// A kit whose line break before `Secret:` got lost: the Account line holds the
// secret's text, and the reader must leave no copy of it.
function kitInOneLine() {
    steps([]);
    const kit = demo.kit.replace("\nSecret:", " Secret:");
    const secret = utf8(kit.split("Secret:")[1].trim().toLowerCase());
    const r = step("kit_read", { input: fields([kit]) });
    const left = count(whole(), secret);
    check(r.status === 1 && r.reply === null && left === 0, "e20_s7 kit_read, no line break before Secret: status " + r.status + " (want 1), the secret's text " + left + " times in memory");
}

// WEB-01 T03: with a random import that fails at either draw, compare_commit
// gives 7, no reply and no key; account_unlock and device_sign the same.
function noRandom() {
    for (const [op, before, draws, keeps, next] of [
        ["compare_commit", ["passkey_key"], 2, "passkey", "compare_code"],
        ["account_unlock", ["kit_read"], 2, "", "account_unlock"],
        ["device_sign", KITS_ADD.slice(0, 4), 1, "account identity-key passkey account-secret", "device_sign"],
    ]) {
        steps(before);
        rng.lens.length = 0;
        const ok = step(op);
        check(ok.status === 0 && rng.lens.length === draws && rng.lens.every((n) => n === 32), "e20_s7 " + op + ": draws " + JSON.stringify(rng.lens));
        for (let at = 1; at <= draws; at++) {
            steps(before);
            rng.lens.length = 0;
            rng.failAt = at;
            const r = step(op);
            rng.failAt = 0;
            check(r.status === 7 && r.reply === null, "e20_s7 " + op + ", draw " + at + " fails: status " + r.status + ", no reply");
            residue(keeps, "e20_s7 " + op + ", draw " + at + " failed");
            check(step(next).status === 7, "e20_s7 " + op + ", draw " + at + " failed: " + next + " after it gives 7");
        }
    }
}

// ---- E20-S9: the kept account key (SYN-06.18, WEB-03.12, WEB-03.13) ------------
// SYN-06 T23's blob as another program made it (Python's hmac and hashlib, and
// an AES-256-GCM written from NIST SP 800-38D and checked on the published
// vectors): P of 0x11, account id of 0x03, credential id of 0x22, account
// secret of 0x02, nonce of 0x44.
const T23 = "0001444444444444444444444444636a17cd3efffb4f78735cc49a658016e2b4c041498f3e08713b121ddd6d1cb13e815ae8b06c08e2c5696fd260677b4b";

// C1: that blob opens here to its account's secret, and this code makes the
// same 62 bytes of the same nonce.
function knownBlob() {
    const { id, kit, record } = demo.t23, credential = new Uint8Array(16).fill(0x22);
    const all = (calls) => { steps([]); return calls.map(([op, input]) => step(op, { input }).status).join(); };
    const signs = [["prf_keep", [new Uint8Array(32).fill(0x11)]], ["signin_key"]];
    const unlock = ["account_unlock", [demo.password, record]];
    const opened = all([...signs, ["prf_open", [id, credential, unhex(T23)]], unlock]);
    check(opened === "0,0,0,0", "e20_s9 T23 the other program's blob opens, and its account with it: " + opened);
    const kept = all([...signs, ["kit_read", [kit]], unlock]);
    rng.queue.push(new Uint8Array(12).fill(0x44));
    const made = step("prf_wrap", { input: [id, credential] });
    check(kept === "0,0,0,0" && made.status === 0 && hex(made.reply) === T23, "e20_s9 T23 with the nonce of twelve 0x44 the blob here is the other program's, byte for byte");
}

// C1, R7: a blob opens for its own passkey, account and credential id alone.
// Every other gives status 2, no reply and nothing that says why, and keeps
// what was kept; the right one opens after them, up to the open vault.
function otherBlobs() {
    const id = passkey("16.2").id, good = unhex(demo.prf.blob), output = unhex(demo.prf.output);
    const inputs = [...good].map((_, at) => ["byte " + at + " changed", [demo.id, id, bit(good, at)]]).concat([
        ["a byte more", [demo.id, id, concat(good, new Uint8Array(1))]],
        ["a byte fewer", [demo.id, id, good.slice(0, 61)]],
        ["no blob", [demo.id, id, ""]],
        ["another account id", [demo.approval, id, good]],
        ["another credential id", [demo.id, bit(id, 5), good]]]);
    steps(PRF_SIGNIN);
    const wrong = inputs.filter(([, input]) => { const r = step("prf_open", { input }); return r.status !== 2 || r.reply !== null; });
    check(wrong.length === 0, "e20_s9 prf_open, " + inputs.length + " blobs of another passkey, account, version or content: status 2, no reply" + (wrong.length ? "; NOT " + wrong.map(([what]) => what) : ""));
    residue("passkey prf", "e20_s9 after them");
    check(step("prf_open").status === 0 && step("account_unlock").status === 0, "e20_s9 then this browser's blob opens, and the account with it");
    steps([]);
    const other = [step("prf_keep", { input: [bit(output, 31)] }), step("signin_key"), step("prf_open")].map((r) => r.status).join();
    check(other === "0,0,2", "e20_s9 the blob under another passkey's PRF output: " + other);
    listing("signin-vault", () => steps(KEPT_VISIT));
}

// C2, R2: what each path's blob is worth: the next visit opens with it. No two
// are the same (CRY-04.7), and a sign-in that fails ends both secrets.
function keptBlobs() {
    const made = [KEPT_ADD, KIT_VISIT, CODES_ADD.slice(0, 4).concat(PRF_SIGNIN, "account_unlock"),
        PRF_SIGNIN.concat(COMPARED.slice(1), "seal_open", "account_unlock")].map((ops) => {
        steps(ops);
        const blob = step("prf_wrap").reply;
        steps(PRF_SIGNIN);
        const opens = [step("prf_open", { input: [demo.id, passkey("16.2").id, blob] }), step("account_unlock")].map((r) => r.status).join();
        check(blob.length === 62 && opens === "0,0", "e20_s9 a blob after " + ops.join(" ") + ": " + blob.length + " bytes; the next visit: " + opens);
        return hex(blob);
    });
    check(new Set(made.map((b) => b.slice(4, 28))).size === made.length, "e20_s9 " + made.length + " blobs, " + made.length + " nonces");
    const p = passkey("16.2");
    for (const [what, ops, keeps] of [["a new sign-in", ["prf_keep"], ""], ["the kit's add", KEPT_ADD.slice(0, 6), "account identity-key passkey"], ["a visit's unlock", KIT_VISIT, "account identity-key passkey"]]) {
        for (const [want, input] of [[3, [p.key, p.data, p.client, bit(p.signature, 20)]], [1, [p.key.slice(0, 64), p.data, p.client, p.signature]]]) {
            steps(ops);
            const r = step("signin_key", { input });
            check(r.status === want && r.reply === null, "e20_s9 a refused sign-in after " + what + ": status " + r.status + " (want " + want + ")");
            residue(keeps, "e20_s9 a refused sign-in after " + what);
        }
    }
}

// R1, WEB-03.13 (round 1's C1-01): a visit that opened a blob makes none:
// prf_keep is 7 while the blob's secret waits for its unlock, and after the
// unlock no PRF output is left. A kit read after the blob makes the visit the
// kit's, whose end makes a blob.
function noBlobAfterBlob() {
    steps(PRF_SIGNIN.concat("prf_open"));
    const got = ["prf_keep", "signin_key", "account_unlock", "prf_wrap"].map((op) => step(op).status).join();
    check(got === "7,0,0,7", "e20_s9 after a blob opened: prf_keep, signin_key, account_unlock, prf_wrap give " + got + " (want 7,0,0,7)");
    residue("account identity-key passkey", "e20_s9 after a blob opened, a second sign-in and the unlock");
    steps(PRF_SIGNIN.concat("prf_open", "kit_read", "prf_keep", "signin_key", "account_unlock"));
    const made = step("prf_wrap");
    check(made.status === 0 && made.reply.length === 62, "e20_s9 a kit read after the blob, a sign-in and the unlock: prf_wrap gives " + made.status);
}

// C5: a random import that fails at the nonce gives 7 and no reply, and both
// secrets stay as they were, so the same call works once there is randomness.
function prfNoRandom() {
    for (const ops of [KEPT_ADD, KIT_VISIT]) {
        steps(ops);
        rng.lens.length = 0;
        rng.fail = true;
        const r = step("prf_wrap");
        rng.fail = false;
        check(r.status === 7 && r.reply === null && rng.lens.join() === "12", "e20_s9 prf_wrap, its draw of " + rng.lens + " bytes fails: status " + r.status + ", no reply");
        residue("account identity-key passkey account-secret prf", "e20_s9 prf_wrap, its draw failed");
        check(step("prf_wrap").status === 0, "e20_s9 prf_wrap once there is randomness: 0");
        residue("account identity-key passkey", "e20_s9 after prf_wrap");
    }
}

// WEB-01.4: the two secrets JavaScript writes itself are in the input buffer
// before the call and nowhere after it.
function inputsWiped() {
    for (const [op, before, name] of [
        ["kit_read", [], "kit's secret text"],
        ["account_unlock", ["kit_read"], "account password"],
    ]) {
        steps(before);
        const secret = unhex(demo.memory.find(([n]) => n === name)[1]);
        const ex = inst.exports, input = fields(opInput(op));
        const ptr = ex.alloc(input.length) >>> 0;
        new Uint8Array(ex.memory.buffer, ptr, input.length).set(input);
        const had = count(whole(), secret), status = ex[op](ptr, input.length), left = count(whole(), secret);
        check(had === 1 && status === 0 && left === 0, "e20_s7 " + op + ": the " + name + " " + had + " time in memory before the call, " + left + " after it");
    }
}

// C6: no reply of this whole run holds a secret in any form; the control
// finds each one planted in a reply.
function leaks() {
    const bytes = given.reduce((n, r) => n + r.length, 0);
    const found = [], blind = [];
    for (const [what, needle] of demo.leaks) {
        const n = unhex(needle);
        if (given.some((r) => count(r, n) > 0)) found.push(what);
        if (count(concat(given[0], n, given[0]), n) !== 1) blind.push(what);
    }
    check(given.length > 100 && found.length === 0, "e20_s7 " + given.length + " replies, " + bytes + " bytes: none of " + demo.leaks.length + " forms of a secret" + (found.length ? ": FOUND " + found.join("; ") : ""));
    check(blind.length === 0, "e20_s7 the control finds each form planted in a reply");
}

function signin() {
    kitsAdd();
    codesAdd();
    paths();
    lockAnywhere();
    records();
    webauthn();
    hostile();
    kitInOneLine();
    noRandom();
    inputsWiped();
    knownBlob();
    otherBlobs();
    keptBlobs();
    noBlobAfterBlob();
    prfNoRandom();
    leaks();
}

// WEB-01 T25 with the operations themselves, on the jsc build: K after each
// call, and the depth each one writes. In the copy without the wipe K is
// found. Gives the depths of the four that run one of CRY-05.17's calls, for
// T27d; the others' work lies under larsal-crypto's 32 KiB wipe.
function signinT25(wipe) {
    const K = acvp().sk.slice(32, 64), depths = {}, found = {};
    for (const ops of [KITS_ADD, CODES_ADD]) {
        steps([]);
        for (const op of ops) {
            const p = painted(() => step(op).status);
            check(p.status === 0, "e20_s7 T25 " + op + " status 0");
            if (!depths[op] || depths[op].depth < p.depth) depths[op] = p;
            found[op] = count(whole(), K);
            if (wipe) check(found[op] === 0, "e20_s7 T27c after " + op + ": K 0 times");
        }
        call("lock", null);
    }
    print("RESIDUE K after each operation " + JSON.stringify(found));
    // E20-S9, C3: the PRF output, K_prf and the account secret after the two
    // calls that use them: nowhere. Without any stack wipe they are not found
    // either, so the copy without the wipe cannot show this search working:
    // the wasm mutants p-copy, key-copy and secret-copy do, each leaving one
    // copy that `residue` in the mode signin finds.
    const left = {};
    for (const [what, ops] of [["prf_wrap", KIT_VISIT.concat("prf_wrap")], ["prf_open", KEPT_VISIT]]) {
        steps([]);
        for (const op of ops) {
            const p = painted(() => step(op).status);
            if (op.startsWith("prf_")) depths[op] = p;
        }
        for (const [name, value] of demo.memory) if (name.startsWith("PRF") || name === "account secret") left[what + ", " + name] = count(whole(), unhex(value));
        call("lock", null);
    }
    print("RESIDUE of the kept account key " + JSON.stringify(left));
    const sum = Object.values(left).reduce((a, b) => a + b);
    if (wipe) check(sum === 0, "e20_s9 T25 after prf_wrap, and after prf_open and its unlock: no PRF output, K_prf or account secret");
    else print("e20_s9 without the wipe: found " + sum + " times");
    if (!wipe) check(found.account_unlock > 0 && found.device_sign > 0, "e20_s7 without the wipe: K found after account_unlock and device_sign");
    const pq = ["compare_commit", "seal_open", "account_unlock", "device_sign"];
    for (const [n, d] of Object.entries(depths)) if (!pq.includes(n)) print("DEPTH " + n + " " + d.depth);
    return Object.fromEntries(pq.map((n) => [n, depths[n]]));
}

// WEB-01.4's status 4: no 64 MiB for the password's Argon2id run. Nothing
// kept has changed, so the same password works once there is room.
function unlockCap() {
    steps(["kit_read"]);
    const room = 150 << 20, ptr = inst.exports.alloc(room) >>> 0;
    check(ptr !== 0, "e20_s7 150 MiB of the 192 MiB are taken");
    let r;
    try { r = step("account_unlock"); } catch (e) { r = { status: "trap: " + e, reply: null }; }
    check(r.status === 4 && r.reply === null, "e20_s7 account_unlock without its 64 MiB: status " + r.status + " (want 4), no reply");
    residue("kit", "e20_s7 after status 4");
    inst.exports.free(ptr, room);
    check(step("account_unlock").status === 0, "e20_s7 account_unlock with its memory back: 0");
}

// ---- E20-S8b: search, the entry view, values and codes (WEB-01.11 to .15) ----
// Mode browse, on the release vault.wasm: no seam. browse.json
// (tests/web_open.rs) holds an account, and each call with the status and the
// reply the same operation gave natively on the same vault.
function browse() {
    const b = demo = json("browse.json");
    const signIn = () => steps(["kit_read", "account_unlock"], { compare: { section: "16.2" } });
    const names = [...new Set(b.cases.map(([vault]) => vault))];
    check(names.join() === "s1,s2,kept,deep,flags,slow", "e20_s8b the vaults: " + names);
    for (const name of names) {
        listing("browse-" + name, signIn);
        const done = {}, hidden = b.withheld[name];
        let wrong = 0, shown = 0, scanned = 0;
        for (const [, op, input, at, status, reply] of b.cases.filter(([vault]) => vault === name)) {
            nowMs = at * 1000;
            const r = call(op, input);
            done[op] = (done[op] || 0) + 1;
            // WEB-01.5, C7: no reply but a value's or a code's holds a value
            // the view hides (its own flag, the vault's flag, the Password
            // always), a one-time password field or an attachment's bytes,
            // by the rule the fixture writes out, not by the native replies.
            if (r.status === 0 && op !== "entry_value" && op !== "otp_code") {
                scanned++;
                const body = text(r.reply);
                for (const s of hidden) {
                    const [kind, val] = [s.slice(0, 3), s.slice(4)];
                    if (kind === "raw" ? count(r.reply, unhex(val)) > 0 : body.includes(val)) {
                        shown++;
                        print("  " + op + " " + JSON.stringify(input).slice(0, 80) + " holds a hidden " + kind + " value (demo data): " + val.slice(0, 64));
                    }
                }
            }
            if (r.status === status && (r.reply === null ? null : hex(r.reply)) === reply) continue;
            wrong++;
            print("  " + op + " " + JSON.stringify(input).slice(0, 160) + " differs: status " + r.status + " (native " + status + "), " + (r.reply && text(r.reply).slice(0, 300)) + " (native " + (reply && text(unhex(reply)).slice(0, 300)) + ")");
        }
        check(wrong === 0, "e20_s8b " + name + ": every reply is the native operation's, byte for byte: " + JSON.stringify(done));
        check(scanned > 0 && shown === 0, "e20_s8b " + name + ": none of " + hidden.length + " hidden values (raw, hex, base64) in any of " + scanned + " replies but entry_value's and otp_code's");
    }
    const holding = names.filter((n) => b.withheld[n].length > 0).join();
    check(holding === "s1,kept,flags,slow", "e20_s8b the vaults with hidden values of 8 bytes or more (s2's one Password has 7, deep has none): " + holding);
    valuesLeave(signIn);
    weakLeaves(signIn);
    browseTimes(signIn);
}

// WEB-01.4, WEB-01.5: a value is in memory once more while its reply is held,
// and not after reply_free; the vault keeps its own copy until the lock.
function valuesLeave(signIn) {
    signIn();
    const { v, input } = openInput("browse-kept");
    // Its values as bytes, with how often each stands in the module's own
    // data: a reference's name, as {DT_SIMPLE}, is also a word of the code.
    const raw = v.secrets.filter((s) => s.startsWith("raw:")).map((s) => unhex(s.slice(4)));
    const own = raw.map((s) => count(whole(), s));
    const more = () => raw.filter((s, i) => count(whole(), s) > own[i]);
    check(call("vault_open", input).status === 0, "e20_s8b the vault of the passkeys, codes and SSH key opens");
    const id = (n) => n.repeat(16), ex = inst.exports;
    const held = (what, op, list, value, kept) => {
        const needle = utf8(value), before = count(whole(), needle), bytes = fields(list);
        const ptr = ex.alloc(bytes.length) >>> 0;
        new Uint8Array(ex.memory.buffer, ptr, bytes.length).set(bytes);
        const status = ex[op](ptr, bytes.length), during = count(whole(), needle);
        ex.reply_free();
        const after = count(whole(), needle);
        check(status === 0 && before === kept && during === kept + 1 && after === kept, "e20_s8b " + what + ": " + before + " times in memory, " + during + " while the reply is held, " + after + " after reply_free (want " + kept + ", " + (kept + 1) + ", " + kept + ")");
    };
    nowMs = 59000;
    held("a stored password", "entry_value", [id("3a"), "Password"], "demo-ssh-pass", 1);
    held("a password its reference changes", "entry_value", [id("3c"), "Password"], "DEMO-SSH-PASS", 0);
    held("a code through {TOTP}", "entry_value", [id("3c"), "Code"], "287082", 0);
    held("a code", "otp_code", [id("34")], "287082", 0);
    // A search of the passwords and their rating leave no more than was there.
    for (const query of ["pw:demo-ssh", "*pw:^demo", "is:weak"]) {
        const r = call("vault_search", [query]);
        const ssh = count(whole(), utf8("demo-ssh-pass")), back = count(whole(), utf8("ssap-hss-omed"));
        check(r.status === 0 && text(r.reply).includes(id("3a")) && ssh === 1 && back === 0, "e20_s8b after " + query + ", which finds it: the password " + ssh + " time in memory, backwards " + back);
    }
    // All but the note with a U+007F, which no vault file keeps (FMT-12.25).
    const there = more().length;
    check(call("lock", null).status === 0, "e20_s8b lock");
    const left = more();
    check(raw.length > 30 && there >= raw.length - 1 && left.length === 0, "e20_s8b " + raw.length + " values of the vault, " + there + " in memory before the lock, " + left.length + " after it" + (left.length ? ": " + left.map((s) => text(s).slice(0, 40)) : ""));
}

// C2-F2, LD-133 on wasm32: vault.wasm's zeroing allocator wipes every block
// Rust frees, so is:weak's plain copies of a password (zxcvbn's lower-cased,
// reversed and l33t copies and its tokens) leave nothing in linear memory.
// Counted by 10-byte windows of six passwords of 100 characters, and of their
// reverses, since the allocator writes its own words over the first bytes of
// a freed block: none before the open; after it, one copy of each password,
// the vault's own; as many after is:weak and after a search of the passwords;
// none once another vault opens in its place, and none after the lock.
function weakLeaves(signIn) {
    signIn();
    const { v, input } = openInput("browse-slow");
    const slow = v.secrets.filter((s) => s.startsWith("raw:") && s.length === 4 + 200).map((s) => text(unhex(s.slice(4))));
    const windows = new Set();
    for (const p of slow) for (let i = 0; i + 10 <= p.length; i++) windows.add(p.slice(i, i + 10));
    const forward = [...windows].map(utf8), back = [...windows].map((w) => utf8(w.split("").reverse().join("")));
    const sum = (list) => { const m = whole(); return list.reduce((n, w) => n + count(m, w), 0); };
    const left = () => [sum(forward), sum(back)];
    const one = slow.length * (100 - 10 + 1);
    const seen = { before: left() };
    check(call("vault_open", input).status === 0, "e20_s8b the vault of the six slow passwords opens");
    seen.open = left();
    nowMs = 0;
    const weak = call("vault_search", ["is:weak"]);
    seen.weak = left();
    const regex = call("vault_search", ["*pw:^4@8"]);
    seen.regex = left();
    check(call("vault_open", openInput("browse-kept").input).status === 0, "e20_s8b another vault opens in its place");
    seen.switched = left();
    check(call("lock", null).status === 0, "e20_s8b lock");
    seen.locked = left();
    print("WINDOWS " + JSON.stringify(seen));
    const none = (n) => n[0] === 0 && n[1] === 0;
    check(slow.length === 6 && windows.size > 0 && none(seen.before) && seen.open[0] === one && seen.open[1] === 0, "e20_s8b " + windows.size + " windows of 10 bytes of the six passwords: none before the open, " + seen.open[0] + " after it (one copy of each: " + one + "), " + seen.open[1] + " reversed");
    check(weak.status === 0 && regex.status === 0 && seen.weak[0] === one && seen.weak[1] === 0 && seen.regex[0] === one && seen.regex[1] === 0, "e20_s8b after is:weak, which rates all six, and after *pw:^4@8: " + seen.weak + " and " + seen.regex + " (want " + one + ",0)");
    check(none(seen.switched) && none(seen.locked), "e20_s8b no window once another vault opens in its place (" + seen.switched + ") and after the lock (" + seen.locked + ")");
}

// WEB-01 T25 for these four, on the jsc build: the depth of the deepest call
// of each, of all in browse.json, for T27d.
function browseT25() {
    const b = demo = json("browse.json"), depths = {};
    let open = "";
    for (const [vault, op, input, at] of b.cases) {
        if (vault !== open) {
            steps(["kit_read", "account_unlock"], { compare: { section: "16.2" } });
            check(call("vault_open", openInput("browse-" + vault).input).status === 0, "e20_s8b T25 " + vault + " opens");
            open = vault;
        }
        nowMs = at * 1000;
        const p = painted(() => call(op, input).status);
        if (!depths[op] || depths[op].depth < p.depth) depths[op] = { ...p, input };
    }
    for (const [op, d] of Object.entries(depths)) print("DEEPEST " + op + " " + d.depth + " " + JSON.stringify(d.input).slice(0, 80));
    check(Object.keys(depths).sort().join() === "entry_detail,entry_value,otp_code,vault_search,vault_tree", "e20_s8b T25 the operations: " + Object.keys(depths));
    return depths;
}

// WEB-01.2 and FEA-01.34: every call is synchronous, so the page stands still
// for these times. Printed for the report; only the replies are checked.
function browseTimes(signIn) {
    listing("browse-big", signIn);
    const timed = (what, op, list) => {
        const runs = [1, 2, 3].map(() => {
            const t0 = preciseTime(), r = call(op, list);
            if (r.status !== 0) throw new Error(op + " gives status " + r.status);
            timed.reply = r.reply;
            return +((preciseTime() - t0) * 1000).toFixed(1);
        });
        print("TIME " + what + " ms " + JSON.stringify(runs));
        return text(timed.reply);
    };
    const tree = JSON.parse(timed("10,000 entries, vault_tree", "vault_tree", null));
    check(tree.entries.length === 10000, "e20_s8b 10,000 entries in the tree");
    const all = JSON.parse(timed("10,000 entries, *", "vault_search", ["*"]));
    check(all.ids.length === 10000, "e20_s8b * finds them all");
    timed("10,000 entries, a word", "vault_search", ["entry"]);
    timed("10,000 entries, is:weak (the first run rates them all)", "vault_search", ["is:weak"]);
    timed("10,000 entries, FEA-01 T64's query", "vault_search", ["user:alex -tag:work *n:\\d{4} is:weak g:/Vault"]);
    timed("10,000 entries, the last one's entry_detail", "entry_detail", [tree.entries[9999].id]);
    timed("10,000 entries, the last one's entry_value", "entry_value", [tree.entries[9999].id, "Password"]);
    listing("browse-deep", signIn);
    timed("FEA-01.32, *t:(a+)+$ on 40 letters and a !", "vault_search", ["*t:(a+)+$"]);

    // The slowest passwords known (LD-137), with a clock that runs: the rating
    // comes in steps, so no call holds the page for much over one estimate.
    listing("browse-slow", signIn);
    nowMs = null;
    const took = [];
    let r;
    do {
        const t0 = preciseTime();
        r = call("vault_search", ["is:weak"]);
        took.push(Math.round((preciseTime() - t0) * 1000));
    } while (r.status === 0 && JSON.parse(text(r.reply)).more && took.length < 100);
    print("TIME six passwords of 100 l33t characters, is:weak, ms for each call " + JSON.stringify(took));
    nowMs = 0;
    const whole = call("vault_search", ["is:weak"]);
    check(r.status === 0 && took.length > 1 && hex(r.reply) === hex(whole.reply) && !JSON.parse(text(r.reply)).more, "e20_s8b is:weak comes in " + took.length + " calls, the longest " + Math.max(...took) + " ms, and ends as one call that rates nothing does");
}

// ---- E20-S10 part 1: one change and its save (WEB-04) --------------------------
// Mode edit, on the release vault.wasm: no seam. visit.json (tests/web_open.rs)
// holds an account and the calls of one visit, each with the status and the
// reply the same operation gave natively on the same vault.
function split(reply) {
    const out = [], view = new DataView(reply.buffer, reply.byteOffset, reply.length);
    for (let at = 0; at < reply.length;) {
        const len = view.getUint32(at);
        out.push(reply.slice(at + 4, at + 4 + len));
        at += 4 + len;
    }
    return out;
}
const editSignIn = () => {
    demo = json("visit.json");
    steps(["kit_read", "account_unlock"], { compare: { section: "16.2" } });
};
// Runs the visit's calls in the open vault; `f` takes each one's call, and
// gives its status and reply, and `after` sees each result.
function editRun(f, after) {
    let sealed = null;
    for (const [n, [op, list, at, status, reply]] of demo.steps.entries()) {
        nowMs = at * 1000;
        const input = list.map((p) => typeof p === "string" ? p : "file" in p ? file(p.file) : "fill" in p ? new Uint8Array(p.fill).fill(0x78) : sealed[p.sealed]);
        const r = f(op, input, n);
        if (op === "change_seal" && r.reply) sealed = split(r.reply);
        after({ n, op, list, status, reply, r, sealed });
    }
}
// What the open vault keeps (WEB-04.10): the identity key, and the credentials
// it opened with.
const KEPT = { "identity key, ML-DSA seed": 1, "identity key, Ed25519 seed": 1, "the vault's master password": 1, "the vault's key-file part": 1 };
function edit() {
    editSignIn();
    const { input } = openInput("edit");
    const done = {}, files = [], hashes = [], replies = [];
    let wrong = 0, high = 0, saved = false;
    // The file whose bytes the copy held is (E19-S2's Version-Hash names
    // them): a file of the fixtures, or the number of a file sealed here.
    let held = "edit.vault";
    const open = call("vault_open", input);
    const opened = open.status === 0 ? JSON.parse(text(open.reply)) : {};
    check(open.status === 0 && opened.name === demo.name, "e20_s10 the vault opens, and the reply names it: " + JSON.stringify(opened.name));
    hashes.push([opened.hash, held]);
    replies.push(open.reply);
    holds("after the open", KEPT);
    editRun(call, ({ n, op, list, status, reply, r, sealed }) => {
        done[op] = (done[op] || 0) + 1;
        high = Math.max(high, whole().byteLength);
        let got = null;
        if (op === "change_seal" && r.status === 0) {
            const hash = sealed.length === 4 ? text(sealed[3]) : "";
            files.push([hex(sealed[0]), text(sealed[1]), text(sealed[2]), hash]);
            hashes.push([hash, held]);
            got = sealed.length === 4 && sealed[1].length === 4498 && /^[0-9a-f]{64}$/.test(hash) ? text(sealed[2]) : "not a sealed file";
        } else if (r.reply) {
            got = text(r.reply);
            replies.push(r.reply);
        }
        if (op === "vault_update" && r.status === 0) {
            held = "file" in list[0] ? list[0].file : files.length - 1;
            hashes.push([JSON.parse(got).hash, held]);
        }
        if (op === "change_done" && r.status === 0) held = files.length - 1;
        // A new entry's id is drawn: the shape of the reply alone. A hash names
        // a copy's bytes, and a file sealed here is not the one sealed natively:
        // e20_s10_jsc_files checks each hash against its file (SEALED).
        const plain = (s) => {
            if (typeof s !== "string") return s;
            if (op === "change_make" && list[0] === "new") s = s.replace(/"entry":"[0-9a-f]{32}"/, '"entry":"new"');
            return op === "vault_update" ? s.replace(/"hash":"[0-9a-f]{64}"/, '"hash":"its own"') : s;
        };
        if (r.status !== status || plain(got) !== plain(reply)) {
            wrong++;
            print("  step " + n + " " + op + " " + JSON.stringify(list).slice(0, 160) + " differs: status " + r.status + " (native " + status + "), " + String(got).slice(0, 300) + " (native " + String(reply).slice(0, 300) + ")");
        }
        // T13 in the visit: after the first save that is stored, after a
        // change refused once a user name was typed, after the lock.
        if (op === "change_done" && r.status === 0 && !saved) {
            saved = true;
            holds("after a save", KEPT, true);
        }
        if (op === "change_make" && r.status === 7 && list[2] === "UserName") holds("after a change that is refused, with a user name typed", KEPT);
        if (op === "lock") holds("after the lock", {});
    });
    check(wrong === 0 && files.length === demo.files.length && saved, "e20_s10 " + demo.steps.length + " calls give the native operations' statuses and replies: " + JSON.stringify(done));
    print("MEMORY the demo vault (" + (input[2].length >> 10) + " KiB file), every call of the visit: at most " + (high >> 20) + " MiB");
    print("SEALED " + JSON.stringify({ files, hashes }));

    // WEB-04.10: another vault takes the first one's place, the key stays.
    editSignIn();
    const other = openInput("edit-other");
    const keys = { "identity key, ML-DSA seed": 1, "identity key, Ed25519 seed": 1 };
    check(call("vault_open", openInput("edit").input).status === 0 && call("vault_open", other.input).status === 0, "e20_s10 another vault opens after the first");
    holds("after another vault opened", { ...keys, "the other vault's master password": 1 });
    // T21: the kit's device_sign, and one more.
    editSignIn();
    const add = ["kit_read", "recovery_sign", "account_unlock", "passkey_key", "device_sign"];
    demo.origin = json("signin.json").origin;
    demo.nonce = json("signin.json").nonce;
    const ran = add.map((op) => step(op, { compare: { section: "16.2" } }).status).join();
    const again = step("device_sign", { compare: { section: "16.2" } });
    check(ran === "0,0,0,0,0" && again.status === 7 && again.reply === null, "web04_t21 device_sign runs once: " + ran + ", then " + again.status);
    check(call("vault_open", openInput("edit").input).status === 0 && call("entry_draft", ["3a".repeat(16)]).status === 0
        && call("change_make", ["edit", "3a".repeat(16), "Title", "x"]).status === 0 && call("change_seal", null).status === 0, "web04_t21 a save in the visit that added the browser");

    const found = [], blind = [];
    for (const [name, forms] of demo.memory) for (const [form, needle] of forms) {
        const b = unhex(needle);
        if (replies.some((x) => count(x, b) > 0)) found.push(name + ", " + form);
        if (count(concat(replies[0], b, replies[0]), b) !== 1) blind.push(name + ", " + form);
    }
    check(found.length === 0 && blind.length === 0 && replies.length > 10, "web04_t13 no reply of " + replies.length + " holds one of the " + demo.memory.length + " values in any form; the control finds each" + (found.length + blind.length ? ": FOUND " + found + " BLIND " + blind : ""));
    editTimes();
}
// WEB-04 T13: each value of visit.json's memory in the whole memory, raw and
// in each form of hex, base32 and base64: `want` says how often one lies there
// raw, every other value and form 0 times, and K never. Once a change took
// them the open vault holds what was typed: `typedHeld` leaves out their raw
// form alone.
const TYPED_VALUES = ["the typed password", "the typed user name"];
function holds(when, want, typedHeld = false) {
    const m = whole(), K = acvp().sk.slice(32, 64), wrong = [];
    for (const [name, forms] of demo.memory) {
        for (const [form, needle] of forms) {
            if (typedHeld && form === "raw" && TYPED_VALUES.includes(name)) continue;
            const n = count(m, unhex(needle)), right = form === "raw" ? want[name] || 0 : 0;
            if (n !== right) wrong.push(name + ", " + form + " " + n + " times (want " + right + ")");
        }
    }
    const once = Object.keys(want).join("; ") || "none";
    check(wrong.length === 0 && count(m, K) === 0, "web04_t13 " + when + ": in " + m.byteLength + " bytes of memory, raw once: " + once + "; 0 times: the other " + (demo.memory.length - Object.keys(want).length) + " values raw" + (typedHeld ? " (but the typed ones, which the vault holds)" : "") + ", all " + demo.memory.length + " in hex, base32 and base64, and K" + (wrong.length ? ": FOUND " + wrong.join("; ") : ""));
}
// WEB-04 R9: 10,000 entries, under AES-KDF with 1,000 rounds (a real vault's key
// derivation comes on top, mode time), and the highest memory of each step.
function editTimes() {
    for (const name of ["edit", "browse-big"]) {
        if (name === "edit") editSignIn();
        else {
            demo = json("browse.json");
            steps(["kit_read", "account_unlock"], { compare: { section: "16.2" } });
        }
        const { v, input } = openInput(name), times = {}, high = {};
        const timed = (what, op, list) => {
            const t0 = preciseTime(), r = call(op, list);
            if (r.status !== 0) throw new Error(name + " " + op + " gives status " + r.status);
            times[what] = Math.round((preciseTime() - t0) * 1000);
            high[what] = whole().byteLength >> 20;
            return r.reply;
        };
        timed("vault_open", "vault_open", input);
        const tree = JSON.parse(text(timed("vault_tree", "vault_tree", null)));
        const id = tree.entries[tree.entries.length >> 1].id;
        timed("entry_draft", "entry_draft", [id]);
        timed("change_make", "change_make", ["edit", id, "Title", "x"]);
        const [bytes, line, tag] = split(timed("change_seal", "change_seal", null));
        // Its own file comes back as the next version: a whole merge.
        timed("vault_update, a merge", "vault_update", [bytes, "\"2\"", line, v.signer]);
        timed("change_make again", "change_make", ["edit", id, "Title", "y"]);
        timed("change_seal again", "change_seal", null);
        timed("change_done", "change_done", ["\"3\""]);
        check(text(tag) === "\"1\"", "e20_s10 " + name + ": a save with one merge, " + tree.entries.length + " entries, a file of " + input[2].length + " bytes");
        print("TIME " + name + " ms " + JSON.stringify(times));
        print("MEMORY " + name + " MiB " + JSON.stringify(high));
    }
    editDeep();
}
// The entry at the bottom of browse-deep's 500 groups (E20-S8b), edited, sealed
// and its file taken back as the next version, on the release build: each
// call's time, and the stack it took, the bytes below the stack pointer's
// start down to the lowest one it wrote (its work, or the wipe after it).
function editDeep() {
    demo = json("browse.json");
    steps(["kit_read", "account_unlock"], { compare: { section: "16.2" } });
    const { v, input } = openInput("browse-deep"), top = stackTop(readFile(wasmPath, "binary"));
    const times = {}, stack = {};
    const timed = (op, list) => {
        memory().fill(PAINT, 0, top);
        const t0 = preciseTime(), r = call(op, list);
        times[op] = Math.round((preciseTime() - t0) * 1000);
        const m = memory();
        let low = 0;
        while (low < top && m[low] === PAINT) low++;
        stack[op] = top - low;
        if (r.status !== 0) throw new Error("browse-deep " + op + " gives status " + r.status);
        return r.reply;
    };
    timed("vault_open", input);
    const tree = JSON.parse(text(timed("vault_tree", null)));
    const groups = new Map(tree.groups.map((g) => [g.id, g]));
    const bottom = tree.entries.find((e) => e.title === "At the bottom");
    let depth = 0;
    for (let g = groups.get(bottom.group); g.parent !== null; g = groups.get(g.parent)) depth++;
    timed("entry_draft", [bottom.id]);
    const made = JSON.parse(text(timed("change_make", ["edit", bottom.id, "Title", "Edited at the bottom"])));
    const [bytes, line, tag] = split(timed("change_seal", null));
    const back = JSON.parse(text(timed("vault_update", [bytes, "\"2\"", line, v.signer])));
    const after = JSON.parse(text(call("vault_tree", null).reply));
    const edited = after.entries.find((e) => e.id === bottom.id);
    check(depth === 500 && made.result === "made" && text(tag) === "\"1\"" && !back.lost && edited.title === "Edited at the bottom" && edited.group === bottom.group, "e20_s10 browse-deep: the entry " + depth + " groups below the root edited, sealed, and its file taken back as version 2 (" + top + " bytes of stack)");
    print("TIME browse-deep ms " + JSON.stringify(times));
    print("STACK browse-deep, the entry " + depth + " groups down, bytes " + JSON.stringify(stack));
}
// The stack pointer's start: global 0's i32.const in the global section (the
// linker puts the stack first in memory, below the data, and makes global 0
// its pointer).
function stackTop(bytes) {
    const b = new Uint8Array(bytes);
    let at = 8;
    const leb = () => {
        let v = 0, shift = 0, x;
        do { x = b[at++]; v += (x & 0x7f) * 2 ** shift; shift += 7; } while (x & 0x80);
        return v;
    };
    while (at < b.length) {
        const id = b[at++], size = leb(), end = at + size;
        if (id === 6) {
            leb();
            const [type, mutable, op] = [b[at], b[at + 1], b[at + 2]];
            at += 3;
            if (type !== 0x7f || mutable !== 1 || op !== 0x41) break;
            return leb();
        }
        at = end;
    }
    throw new Error("no stack pointer in the module");
}
// WEB-01 T25 for these eight, on the jsc build: K nowhere after any call of the
// visit, and the depth of the deepest call of each. Gives the one that signs,
// for T27d; the others' work lies under larsal-crypto's 32 KiB wipe.
function editT25(wipe) {
    editSignIn();
    check(call("vault_open", openInput("edit").input).status === 0, "e20_s10 T25 the vault opens");
    const K = acvp().sk.slice(32, 64), depths = {};
    let left = 0, seen = 0;
    editRun((op, input) => {
        let r;
        const p = painted(() => { r = call(op, input); return r.status; });
        if (!depths[op] || depths[op].depth < p.depth) depths[op] = p;
        const n = count(whole(), K);
        if (op === "change_seal" && r.status === 0) seen += n;
        left += n;
        return r;
    }, () => {});
    if (wipe) check(left === 0, "e20_s10 T27c after each call of the visit: K 0 times");
    else check(seen > 0, "e20_s10 without the wipe: K found after change_seal");
    for (const [op, d] of Object.entries(depths)) if (op !== "change_seal") print("DEPTH " + op + " " + d.depth);
    return { change_seal: depths.change_seal };
}
// WEB-04.9's status 10 (T12), on the build with a 192 MiB memory maximum: with
// less and less memory left, each of the three steps that need room ends with 0
// or 10, never with a trap, and after a 10 the open vault is as it was and the
// same call works once there is room. For a vault of 10,000 entries, and for one
// whose save takes the most memory for its size.
function editCap() {
    demo = json("browse.json");
    for (const name of ["browse-big", "browse-heavy"]) editRoom(name);
}
function editRoom(name) {
    const BLOCK = 1 << 20;
    let least = null, refused = {}, trapped = [], changed = [];
    const { v, input } = openInput(name);
    for (let left = 0; left <= 176; left += 8) {
        steps(["kit_read", "account_unlock"], { compare: { section: "16.2" } });
        if (call("vault_open", input).status !== 0) throw new Error(name + " does not open");
        const before = hex(call("vault_tree", null).reply).length;
        const entries = JSON.parse(text(call("vault_tree", null).reply)).entries, id = entries[entries.length >> 1].id;
        if (call("entry_draft", [id]).status !== 0) throw new Error("entry_draft");
        const blocks = [];
        for (let p; (p = inst.exports.alloc(BLOCK) >>> 0) !== 0;) blocks.push(p);
        const give = (n) => { while (n-- > 0 && blocks.length) inst.exports.free(blocks.pop(), BLOCK); };
        give(left);
        let file = null, ended = "";
        for (const [op, list] of [["change_make", () => ["edit", id, "Title", "x"]], ["change_seal", () => null], ["vault_update", () => [file[0], "\"2\"", file[1], v.signer]]]) {
            let r;
            try { r = call(op, list()); } catch (e) { trapped.push(op + " with " + left + " MiB: " + e); ended = "trap"; break; }
            if (r.status !== 0 && (r.status !== 10 || r.reply !== null)) { changed.push(op + " with " + left + " MiB: status " + r.status); ended = op; break; }
            if (r.status === 10) {
                refused[op] = left;
                give(1 << 10);
                let again;
                try {
                    if (hex(call("vault_tree", null).reply).length !== before) changed.push(op + " with " + left + " MiB: another tree");
                    again = call(op, list());
                } catch (e) { trapped.push(op + " again after " + left + " MiB: " + e); ended = "trap"; break; }
                if (again.status !== 0) { changed.push(op + " again after " + left + " MiB: status " + again.status); ended = op; break; }
                r = again;
                ended = ended || op;
            }
            if (op === "change_seal") file = split(r.reply);
        }
        print("ROOM " + name + ", " + left + " MiB left beside the open vault: " + (ended ? (ended === "trap" ? ended : "status 10 from " + ended) : "every step ends well"));
        if (!ended && least === null) least = left;
    }
    check(trapped.length === 0, "web04_t12 " + name + ": no step ends in a trap" + (trapped.length ? ": " + trapped.join("; ") : ""));
    check(changed.length === 0 && Object.keys(refused).length > 0, "web04_t12 " + name + ": status 10, no reply, the open vault as before, and the same call works with room: the most memory each refused " + JSON.stringify(refused) + (changed.length ? ": NOT " + changed.join("; ") : ""));
    print("ROOM " + name + ": a save with a merge ends well from " + least + " MiB");
}

try {
    if (mode === "abi") abi();
    else if (mode === "signin") signin();
    else if (mode === "browse") browse();
    else if (mode === "edit") edit();
    else if (mode === "selftest") {
        kats();
        listing("personal");
        listing("rich");
        statuses();
        failingRandom();
        grown();
        t25(true, { ...signinT25(true), ...browseT25(), ...editT25(true) });
    } else if (mode === "kat") kats();
    else if (mode === "listing") { listing("personal"); listing("rich"); }
    else if (mode === "random") failingRandom();
    else if (mode === "t25") t25(true, { ...signinT25(true), ...browseT25(), ...editT25(true) });
    else if (mode === "nowipe") t25(false, { ...signinT25(false), ...browseT25(), ...editT25(false) });
    else if (mode === "t10cap") { t10cap(); unlockCap(); editCap(); }
    else if (mode === "sweep") sweep();
    else if (mode === "time") timing();
    else throw new Error("unknown mode " + mode);
} catch (e) {
    failures++;
    print("FAIL exception: " + e + (e && e.stack ? "\n" + e.stack : ""));
}
print("MAX_RANDOM_CALL " + (rng.lens.length ? Math.max(...rng.lens) : 0));
print(failures ? "RESULT FAIL " + failures : "RESULT PASS");
