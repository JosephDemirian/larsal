// The identification key (INT-11.6, INT-01.28): one X25519 key pair per browser
// profile, made the first time it is needed after a hello, kept as one record in
// IndexedDB (database "bridge", store "keys", key "identification"), written with
// `add`. The key never goes into storage.local, a message to a content script or
// frame, a log or a page.
//
// Two record shapes, one per package: build.py sets WRAPPED (R3-1), and nothing
// at run time chooses (no browser sniffing, no fallback). Every package but
// Safari's keeps the card's pair: a non-extractable CryptoKeyPair, which
// IndexedDB keeps without its bytes ever reaching script. Safari's WebKit gives
// any X25519 CryptoKey back from IndexedDB as null, so the Safari package keeps
// the private key wrapped: made extractable only to be wrapped at once as pkcs8
// under a non-extractable AES-GCM 256 key with a new 12-byte IV, then dropped;
// the record holds the wrapping key, the IV, the wrapped bytes and the public
// key's 32 raw bytes, and each read unwraps a non-extractable private key that
// can only derive. A record of the other shape counts as no record.

import { keyPair } from './channel.js';

const WRAPPED = false; // build.py: true in the Safari package only (R3-1)
const DATABASE = 'bridge';
const STORE = 'keys';
const RECORD = 'identification';
const subtle = crypto.subtle;
const X25519 = { name: 'X25519' };

function database() {
  return new Promise((resolve, reject) => {
    const asked = indexedDB.open(DATABASE, 1);
    asked.onupgradeneeded = () => asked.result.createObjectStore(STORE);
    asked.onsuccess = () => resolve(asked.result);
    asked.onerror = () => reject(asked.error);
  });
}

async function run(mode, act) {
  const db = await database();
  return new Promise((resolve, reject) => {
    const t = db.transaction(STORE, mode);
    const asked = act(t.objectStore(STORE));
    t.oncomplete = () => {
      db.close();
      resolve(asked.result);
    };
    t.onabort = () => {
      db.close();
      reject(t.error);
    };
  });
}

/** Whether `record` has exactly the members of this package's shape. */
function ours(record) {
  const members = WRAPPED ? 'iv,public,wrapped,wrapping' : 'privateKey,publicKey';
  return record !== null && typeof record === 'object' && Object.keys(record).sort().join() === members;
}

/** A new record: the card's pair, or (Safari) the wrapped private key and the public key's bytes. */
async function made() {
  if (!WRAPPED) return keyPair();
  const pair = await subtle.generateKey(X25519, true, ['deriveKey']);
  const wrapping = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return {
    wrapping,
    iv,
    wrapped: await subtle.wrapKey('pkcs8', pair.privateKey, wrapping, { name: 'AES-GCM', iv }),
    public: new Uint8Array(await subtle.exportKey('raw', pair.publicKey)),
  };
}

/** The key pair of a record of this package's shape: the pair itself, or (Safari) unwrapped. */
async function opened(record) {
  if (!WRAPPED) return record;
  const { wrapping, iv, wrapped } = record;
  return {
    privateKey: await subtle.unwrapKey('pkcs8', wrapped, wrapping, { name: 'AES-GCM', iv }, X25519, false, [
      'deriveKey',
    ]),
    publicKey: await subtle.importKey('raw', record.public, X25519, true, []),
  };
}

/** INT-11.40: deletes the identification key after `disconnect`; the next proof makes a new one (INT-11.6). */
export function forget() {
  return run('readwrite', (s) => s.delete(RECORD));
}

/** The identification key pair; made and stored when no record of this package's shape exists. */
export async function identification() {
  const kept = await run('readonly', (s) => s.get(RECORD));
  if (ours(kept)) return opened(kept);
  const record = await made();
  // `add` never writes over a key another call stored first; that one wins.
  await run('readwrite', (s) => s.add(record, RECORD)).catch(() => {});
  const stored = await run('readonly', (s) => s.get(RECORD));
  return ours(stored) ? opened(stored) : null;
}
