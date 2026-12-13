// larsal-web's jsc harness (E20-S3; B27, WEB-01 T03, T25, T26, LD-864).
// Run by scripts/web-jsc.sh under macOS's jsc, offline, with demo data only:
//   jsc harness.js -- <mode> <vault.wasm> <fixtures dir> <repo root> [args]
// Modes:
//   abi       the release vault.wasm: exactly WEB-01.3's imports and exports
//             (as E20-S3 builds them), no test seam, out-of-order status 7.
//   selftest  the jsc build: known answers, the listing against the native
//             one entry by entry, vault_open's statuses, a failing random
//             import, T26's values, T27c's residue and T27d's depth.
//   kat, listing, random, t25
//             one part of selftest each (known answers; the listing and
//             T26; R2-1's table of the exports that draw, each with a
//             failing random import; T27c and T27d).
//   t10cap    R2-2: WEB-01 T10's test build, linked with a 192 MiB memory
//             maximum, under the default 256 MiB ceiling.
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
const rng = { fail: false, queue: [], lens: [], state: 0x2545f491 };
let inst = null;
let nowMs = 0;
function memory() { return new Uint8Array(inst.exports.memory.buffer); }
function random(ptr, len) {
    ptr >>>= 0; len >>>= 0;
    rng.lens.push(len);
    if (rng.fail) return 1;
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
        now_ms: () => nowMs,
        zone_offset: (ms) => 0,
    },
};
const module = new WebAssembly.Module(readFile(wasmPath, "binary"));
function fresh() { inst = new WebAssembly.Instance(module, imports); return inst; }

// Calls `name` with `list` as WEB-01.4's fields (null: no input). Returns
// the status and a copy of the reply (null when there is none).
function call(name, list) {
    const ex = inst.exports;
    let ptr = 0, len = 0;
    if (list !== null) {
        const input = fields(list);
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
function setAccount(ceiling) {
    const a = json("account.json");
    nowMs = a.now_ms;
    check(call("st_account", [a.id, unhex(a.identity_public), unhex(a.kem_seed)]).status === 0, "st_account");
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
// WEB-01.3's fixed exports and E20-S3's operations (the rest of the table
// comes with E20-S7, E20-S8b and E20-S9).
const RELEASE_EXPORTS = ["alloc:function", "free:function", "lock:function", "memory:memory",
    "reply_free:function", "reply_len:function", "reply_ptr:function", "vault_open:function",
    "vault_tree:function"];

function abi() {
    const im = WebAssembly.Module.imports(module).map((i) => i.module + "." + i.name + ":" + i.kind).sort();
    const ex = WebAssembly.Module.exports(module).map((e) => e.name + ":" + e.kind).sort();
    print("imports " + JSON.stringify(im));
    print("exports " + JSON.stringify(ex));
    check(JSON.stringify(im) === JSON.stringify(RELEASE_IMPORTS), "WEB-01.3 exactly three imports, from larsal (F-1074: no clock but now_ms)");
    check(JSON.stringify(ex) === JSON.stringify(RELEASE_EXPORTS), "WEB-01.3 exactly the exports, no st_ seam");
    fresh();
    check(call("vault_tree", null).status === 7, "vault_tree with no open vault: 7");
    check(call("vault_open", ["a"]).status === 7, "vault_open with no account (account_unlock is E20-S7): 7");
    check(call("lock", null).status === 0, "lock: 0");
    check(call("lock", ["x"]).status === 1, "lock with an input: 1");
    check(inst.exports.alloc(0) === 0, "alloc(0) is 0");
    check(call("vault_tree", null).reply === null, "no reply after a status 7");
    check(rng.lens.length === 0, "no random call in these");
    // R2-1: the release exports that draw, from the table failingRandom
    // asserts on the jsc build (the same code with the seams added).
    const fns = WebAssembly.Module.exports(module).filter((e) => e.kind === "function").map((e) => e.name);
    check(fns.every((n) => n in EXPORT_DRAWS), "e20_s3_r2_1 every release export is in the table of drawing exports");
    const drawing = fns.filter((n) => EXPORT_DRAWS[n]);
    for (const n of drawing) print("DRAWS " + n + ": " + EXPORT_DRAWS[n]);
    check(JSON.stringify(drawing) === JSON.stringify(["vault_open"]), "e20_s3_r2_1 the release exports that draw: " + JSON.stringify(drawing));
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
    const a = acvp();
    rng.queue.push(concat(a.seed, new Uint8Array(32).fill(7)));
    const id = call("st_identity_keypair", null);
    check(id.status === 0 && equal(id.reply.slice(0, 1952), a.pk), "ML-DSA-65 ACVP keyGen tc=26: the identity key's ML-DSA half is the vector's pk");
}

// ---- the listing, vault_open's statuses, T26 -------------------------------
function listing(name) {
    fresh();
    setAccount();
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
        same = g.id === w[0] && g.name === w[1] && g.parent === w[2];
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
    // The master password is nowhere in wasm memory after the open (its
    // input buffer and every copy wiped).
    check(count(memory(), utf8(v.password)) === 0, name + ": the master password is not in memory.buffer after vault_open");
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
const SEAL_PATH = "pq::seal -> public_key: bridge::Secret::generate (random::bytes(32), the X25519 check of the key), then seal_with: random::bytes(64)";
const EXPORT_DRAWS = {
    // WEB-01.3's fixed exports and E20-S3's operations (release and jsc).
    alloc: null, free: null, reply_ptr: null, reply_len: null, reply_free: null,
    vault_open: READ_PATH,
    vault_tree: null,
    lock: null,
    // The jsc build's seams (selftest.rs).
    st_account: null, st_ceiling: null, st_crypto_selftest: null, st_ed25519: null, st_gcm: null,
    st_xwing_public: null,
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
    const none = () => {};
    const setup = (name, list) => () => { if (call(name, list).status !== 0) throw new Error("setup " + name); };
    const fixed = (f) => () => { f(); return { status: 0, reply: null }; };
    const ex = () => inst.exports;
    return {
        alloc: [["alloc(16)", none, fixed(() => ex().free(ex().alloc(16), 16)), []]],
        free: [["free(alloc(16))", none, fixed(() => ex().free(ex().alloc(16), 16)), []]],
        reply_ptr: [["after lock", setup("lock", null), fixed(() => ex().reply_ptr()), []]],
        reply_len: [["after lock", setup("lock", null), fixed(() => ex().reply_len()), []]],
        reply_free: [["after lock", setup("lock", null), fixed(() => ex().reply_free()), []]],
        vault_open: READ_DRAWS.map(([name, lens]) => [name, none, openInput(name).input, lens, ["vault_tree", null]]),
        vault_tree: [["after an open", setup("vault_open", openInput("draw-none").input), null, []]],
        lock: [["no input", none, null, []]],
        st_account: [["the account again", none, [a.id, unhex(a.identity_public), unhex(a.kem_seed)], []]],
        st_ceiling: [["256 MiB", none, [new Uint8Array([0, 0, 0, 0, 0x10, 0, 0, 0])], []]],
        st_crypto_selftest: [["the known answers", none, null, []]],
        st_ed25519: [["RFC 8032 vector 1", none, [unhex(RFC8032[0][0]), new Uint8Array(0)], []]],
        st_gcm: [["CRY-04.13 vector 3", none, [unhex(GCM_SPEC[2][0]), unhex(GCM_SPEC[2][1]), new Uint8Array(0), unhex(GCM_SPEC[2][2])], []]],
        st_xwing_public: [["a seed", none, [new Uint8Array(32).fill(1)], []]],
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
    };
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
    if (call("st_account", [a.id, unhex(a.identity_public), unhex(a.kem_seed)]).status !== 0) throw new Error("st_account");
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
            check(ok.status === 0 && JSON.stringify(ok.lens) === JSON.stringify(lens), "e20_s3_r2_1 " + name + " (" + what + "), import working: status " + ok.status + ", import calls " + JSON.stringify(ok.lens) + " (want 0, " + JSON.stringify(lens) + ")");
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

function t25(wipe) {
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
    const depths = {};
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
    check(r.status === 4 && r.reply === null, "e20_s3_r2_2 t10-256m (Argon2id 256 MiB) under the 192 MiB maximum and the default 256 MiB ceiling: status " + r.status + " (want 4, TOO-COSTLY), no trap, no reply");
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

try {
    if (mode === "abi") abi();
    else if (mode === "selftest") {
        kats();
        listing("personal");
        listing("rich");
        statuses();
        failingRandom();
        t25(true);
    } else if (mode === "kat") kats();
    else if (mode === "listing") { listing("personal"); listing("rich"); }
    else if (mode === "random") failingRandom();
    else if (mode === "t25") t25(true);
    else if (mode === "nowipe") t25(false);
    else if (mode === "t10cap") t10cap();
    else if (mode === "sweep") sweep();
    else if (mode === "time") timing();
    else throw new Error("unknown mode " + mode);
} catch (e) {
    failures++;
    print("FAIL exception: " + e + (e && e.stack ? "\n" + e.stack : ""));
}
print("MAX_RANDOM_CALL " + (rng.lens.length ? Math.max(...rng.lens) : 0));
print(failures ? "RESULT FAIL " + failures : "RESULT PASS");
