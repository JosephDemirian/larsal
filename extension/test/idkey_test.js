// idkey.js under macOS's own JavaScript shell (R3-1; INT-11.6, INT-11.43): every call it makes into
// WebCrypto and IndexedDB, recorded by a stand-in for both (no browser, no key is made), in the package
// build.py made. test_safari.SafariPackage copies this file into a package's test/ folder, so
// '../idkey.js' is that package's own file, and runs:
//
//     /System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc -m <package>/test/idkey_test.js
//
// It prints "scheme pair" (the card's CryptoKeyPair) or "scheme wrapped" (the Safari package), one line
// per check, and "idkey: all passed" (exit 0), or throws at the end naming each failed check (exit 3, F-1160).
// The pair checks are the base's idkey.js behaviour, call for call, but for a record of the other shape.

const calls = [];
const store = new Map();
let made = 0;
let hook = null; // runs inside the next generateKey: another call stores its record first
const key = (what, extractable) => ({ fake: what, extractable, id: ++made });

globalThis.crypto = {
  getRandomValues(bytes) {
    calls.push(['getRandomValues', bytes.length]);
    return bytes.fill(9);
  },
  subtle: {
    async generateKey(algorithm, extractable, usages) {
      calls.push(['generateKey', algorithm.name, algorithm.length ?? null, extractable, usages]);
      if (hook) {
        const run = hook;
        hook = null;
        run();
      }
      if (algorithm.name !== 'X25519') return key(algorithm.name, extractable);
      return { privateKey: key('made private', extractable), publicKey: key('made public', true) };
    },
    async wrapKey(format, k, wrapping, algorithm) {
      calls.push(['wrapKey', format, k.fake, k.id, wrapping.fake, algorithm.name, algorithm.iv.length]);
      return new Uint8Array(64).fill(5).buffer;
    },
    async unwrapKey(format, wrapped, wrapping, algorithm, keyAlgorithm, extractable, usages) {
      calls.push(['unwrapKey', format, wrapped.byteLength, wrapping.fake, algorithm.name, algorithm.iv.length,
        keyAlgorithm.name, extractable, usages]);
      return key('unwrapped private', extractable);
    },
    async exportKey(format, k) {
      calls.push(['exportKey', format, k.fake]);
      if (!k.extractable) throw new Error('InvalidAccessError');
      return new Uint8Array(format === 'raw' ? 32 : 48).fill(7).buffer;
    },
    async importKey(format, data, algorithm, extractable, usages) {
      calls.push(['importKey', format, data.length, algorithm.name, extractable, usages]);
      return key('imported public', extractable);
    },
  },
};

// IndexedDB: one database, one store; a request's result and its transaction's end come a turn later.
const later = (f) => Promise.resolve().then(f);
globalThis.indexedDB = {
  open(name, version) {
    const asked = {};
    later(() => {
      asked.result = {
        transaction(name, mode) {
          const t = {};
          const ends = (request, error) =>
            later(() => {
              if (error) {
                t.error = error;
                t.onabort();
              } else {
                t.oncomplete();
              }
            });
          t.objectStore = () => ({
            get(id) {
              calls.push(['get', id]);
              const request = { result: store.get(id) };
              ends(request);
              return request;
            },
            add(value, id) {
              calls.push(['add', id, Object.keys(value).sort()]);
              const request = {};
              const there = store.has(id);
              if (!there) store.set(id, value);
              ends(request, there ? { name: 'ConstraintError' } : null);
              return request;
            },
          });
          return t;
        },
        close() {},
      };
      asked.onsuccess();
    });
    return asked;
  },
};

const failed = [];
const NAMES = Object.getOwnPropertyNames(globalThis); // the module may add none (F-1159, k01)
let identification;
async function check(name, body) {
  calls.length = 0;
  store.clear();
  hook = null;
  try {
    await body();
    print(`ok ${name}`);
  } catch (e) {
    failed.push(name);
    print(`FAIL ${name}: ${e}`);
  }
}
function eq(got, want) {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`got ${g}, want ${w}`);
}
/** Every object reachable from `value`. */
function reach(value, seen = new Set()) {
  if (value && typeof value === 'object' && !seen.has(value) && !ArrayBuffer.isView(value)) {
    seen.add(value);
    for (const v of Object.values(value)) reach(v, seen);
  }
  return seen;
}

async function main() {
  ({ identification } = await import('../idkey.js'));
  // Which scheme this package's idkey.js has: its first key.
  await identification();
  const wrapped = calls.find((c) => c[0] === 'generateKey')[3] === true;
  print(`scheme ${wrapped ? 'wrapped' : 'pair'}`);

  const PAIR_MADE = [['get', 'identification'], ['generateKey', 'X25519', null, false, ['deriveKey']]];
  const WRAP_MADE = [
    ['get', 'identification'],
    ['generateKey', 'X25519', null, true, ['deriveKey']],
    ['generateKey', 'AES-GCM', 256, false, ['wrapKey', 'unwrapKey']],
    ['getRandomValues', 12],
  ];
  const UNWRAP = [
    ['unwrapKey', 'pkcs8', 64, 'AES-GCM', 'AES-GCM', 12, 'X25519', false, ['deriveKey']],
    ['importKey', 'raw', 32, 'X25519', true, []],
  ];
  const PAIR = { privateKey: key('stored private', false), publicKey: key('stored public', true) };
  const RECORD = { wrapping: key('AES-GCM', false), iv: new Uint8Array(12), wrapped: new ArrayBuffer(64),
                   public: new Uint8Array(32) };

  if (!wrapped) {
    await check('pair: no record: one non-extractable X25519 pair, added, read back and returned', async () => {
      const got = await identification();
      eq(calls, [...PAIR_MADE, ['add', 'identification', ['privateKey', 'publicKey']], ['get', 'identification']]);
      if (got !== store.get('identification')) throw new Error('not the stored pair');
    });
    await check('pair: a stored pair is returned as it is, nothing made', async () => {
      store.set('identification', PAIR);
      if ((await identification()) !== PAIR) throw new Error('not the stored pair');
      eq(calls, [['get', 'identification']]);
    });
    await check('pair: another call stores first: add fails, its pair wins', async () => {
      hook = () => store.set('identification', PAIR);
      if ((await identification()) !== PAIR) throw new Error('not the first pair');
      eq(calls, [...PAIR_MADE, ['add', 'identification', ['privateKey', 'publicKey']], ['get', 'identification']]);
    });
    await check('pair: a wrapped record counts as no record (R3-1): null, the record unchanged', async () => {
      store.set('identification', RECORD);
      eq(await identification(), null);
      if (store.get('identification') !== RECORD) throw new Error('the record changed');
      eq(calls.filter((c) => c[0] === 'unwrapKey' || c[0] === 'importKey'), []);
    });
  } else {
    await check('wrapped: no record: made extractable, wrapped at once, only the wrapped form added', async () => {
      const got = await identification();
      const madeKey = calls.find((c) => c[0] === 'wrapKey')[3];
      eq(calls, [
        ...WRAP_MADE,
        ['wrapKey', 'pkcs8', 'made private', madeKey, 'AES-GCM', 'AES-GCM', 12],
        ['exportKey', 'raw', 'made public'],
        ['add', 'identification', ['iv', 'public', 'wrapped', 'wrapping']],
        ['get', 'identification'],
        ...UNWRAP,
      ]);
      const record = store.get('identification');
      // The made private key is in no record, never exported; the record's one key is the non-extractable wrap.
      eq([...reach(record)].filter((o) => o.fake).map((o) => [o.fake, o.extractable]), [['AES-GCM', false]]);
      eq([record.iv.join(), record.public.length, record.wrapped.byteLength], [Array(12).fill(9).join(), 32, 64]); // k02
      eq(Object.getOwnPropertyNames(globalThis).filter((n) => !NAMES.includes(n)), []);
      eq([got.privateKey.fake, got.privateKey.extractable, got.publicKey.fake], ['unwrapped private', false,
        'imported public']);
    });
    await check('wrapped: a stored record is unwrapped non-extractable for deriveKey, nothing made', async () => {
      store.set('identification', RECORD);
      const got = await identification();
      eq(calls, [['get', 'identification'], ...UNWRAP]);
      eq(got.privateKey.extractable, false);
    });
    await check('wrapped: another call stores first: add fails, its record is unwrapped', async () => {
      hook = () => store.set('identification', RECORD);
      await identification();
      eq(calls.slice(0, 4), WRAP_MADE);
      eq(calls.slice(-4), [['add', 'identification', ['iv', 'public', 'wrapped', 'wrapping']],
        ['get', 'identification'], ...UNWRAP]);
      if (store.get('identification') !== RECORD) throw new Error('the first record was replaced');
    });
    await check('wrapped: a stored pair counts as no record (R3-1): null, the record unchanged', async () => {
      store.set('identification', PAIR);
      eq(await identification(), null);
      if (store.get('identification') !== PAIR) throw new Error('the record changed');
      eq(calls.filter((c) => c[0] === 'unwrapKey' || c[0] === 'importKey'), []);
    });
  }

  if (failed.length) throw new Error(`idkey: ${failed.length} failed: ${failed.join('; ')}`);
  print('idkey: all passed');
}

await main();
