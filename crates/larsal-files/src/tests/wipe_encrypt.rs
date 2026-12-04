//! FIL-01-T18, Rust rule 3: the plaintext, file key, wrap key, ephemeral key,
//! passphrase and payload key of an encrypt never stay in a freed block. Inside the crate because
//! only here a test can choose the random draws, and so know the values to look
//! for; decrypts and outputs are looked at from outside, in `tests/wipe.rs`.
//! The hybrid recipient (FIL-01.23, E25-S4, Checker 2's C2-F1) is looked at
//! here both ways, since its file key too is known only here: no freed block
//! holds its seed, its identity text, the file key, header key, payload key,
//! plaintext or a key file's passphrase, at any ending of an encrypt or a
//! decrypt through the calls the app makes.
//!
//! This test binary runs under the probe allocator, so every block any test frees
//! is looked at. The needles here appear in no other test: other tests' frees
//! cannot count as hits. The tests here take turns with the probe's one needle.

use super::hybrid::{LOW_ORDER, low_order_point};
use super::*;
use crate::armor::Source;
use crate::encrypt::encrypt_file_with;
use crate::fsio::watch::Fault;
use crate::header::{self, Stanza};
use crate::{OutputFolder, ScratchRoot, SourceFile};
use larsal_crypto::pq;
use larsal_platform::memory::{Probe, Seen, set_needle};
use std::alloc::System;
use std::hint::black_box;
use std::io::{self, Read, Write};
use std::sync::atomic::Ordering::Relaxed;

static SEEN: Seen = Seen::new();

#[global_allocator]
static ALLOC: Probe<System> = Probe(System, &SEEN);

const FILE_KEY: [u8; 16] = *b"E22-file-key-dem";
const EPHEMERAL: [u8; 32] = *b"E22-ephemeral-key-demo-demo-demo";
const SALT: [u8; 16] = *b"E22-demo-salt-16";
const THE_NONCE: [u8; 16] = *b"E22-demo-nonce16";
const PHRASE: &str = "E22-passphrase-only-for-this-test";
const PLAIN_MARK: [u8; 8] = *b"E22enplt";
/// More than one chunk, the mark in every chunk and in every read.
static MARKED: [u8; 200_000] = marked(PLAIN_MARK);

const fn marked(mark: [u8; 8]) -> [u8; 200_000] {
    let mut bytes = [0x20; 200_000];
    let mut i = 0;
    while i + 8 <= 200_000 {
        let mut j = 0;
        while j < 8 {
            bytes[i + j] = mark[j];
            j += 1;
        }
        i += 4096;
    }
    bytes
}

/// The draws in the order a passphrase or X25519 encryption makes them.
fn draws(
    values: Vec<&'static [u8]>,
) -> impl FnMut(usize) -> Result<SecretBytes, larsal_crypto::Error> {
    let mut values = values.into_iter();
    move |n| {
        let value = values.next().unwrap();
        assert_eq!(value.len(), n);
        Ok(SecretBytes::new(value.to_vec()))
    }
}

fn encrypt_with_passphrase() -> Vec<u8> {
    let phrase = secret(PHRASE);
    let mut out = Vec::new();
    encrypt_stream_with(
        &mut draws(vec![&FILE_KEY[..], &SALT[..], &THE_NONCE[..]]),
        LOW,
        &mut &MARKED[..],
        &mut out,
        &Lock::Passphrase(&phrase),
        &mut keep,
    )
    .unwrap();
    out
}

fn encrypt_to_recipient() -> Vec<u8> {
    let to = [rec(ID_A)];
    let mut out = Vec::new();
    encrypt_stream_with(
        &mut draws(vec![&FILE_KEY[..], &EPHEMERAL[..], &THE_NONCE[..]]),
        LOW,
        &mut &MARKED[..],
        &mut out,
        &Lock::Recipients(&to),
        &mut keep,
    )
    .unwrap();
    out
}

/// The same, with the draw at `fail` failing.
fn draws_failing(
    values: Vec<&'static [u8]>,
    fail: usize,
) -> impl FnMut(usize) -> Result<SecretBytes, larsal_crypto::Error> {
    let mut at = 0;
    let mut rest = draws(values);
    move |n| {
        at += 1;
        if at > fail {
            return Err(larsal_crypto::Error::RandomSource);
        }
        rest(n)
    }
}

/// Takes this many bytes, then fails.
struct FailingWriter(usize);

impl Write for FailingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.0 {
            return Err(io::Error::from(io::ErrorKind::Other));
        }
        self.0 -= bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Gives these bytes, then fails.
struct FailingReader(&'static [u8]);

impl Read for FailingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.0.is_empty() {
            return Err(io::Error::from(io::ErrorKind::Other));
        }
        let n = self.0.read(buf)?;
        Ok(n)
    }
}

/// Every other way an encrypt can end, on the stream road and the file road, with
/// each lock. Each ends with what the card says, or the walk stops.
fn every_other_ending(input: &Path, out: &Path) {
    let phrase = secret(PHRASE);
    let to = [rec(ID_A)];
    let locks: [(Lock<'_>, &'static [u8]); 2] = [
        (Lock::Passphrase(&phrase), &SALT),
        (Lock::Recipients(&to), &EPHEMERAL),
    ];
    let folder = OutputFolder::open(out).unwrap();
    for (lock, second) in &locks {
        let values = || vec![&FILE_KEY[..], *second, &THE_NONCE[..]];
        let stream = |draw: &mut dyn FnMut(usize) -> Result<SecretBytes, larsal_crypto::Error>,
                      input: &mut dyn Read,
                      output: &mut dyn Write,
                      control: crate::Control<'_>| {
            encrypt_stream_with(draw, LOW, input, output, lock, control)
        };
        // The writer fails at the header, then among the chunks.
        for takes in [0, 100_000] {
            let result = stream(
                &mut draws(values()),
                &mut &MARKED[..],
                &mut FailingWriter(takes),
                &mut keep,
            );
            assert_eq!(result, Err(Error::Io));
        }
        // The reader fails, among the chunks.
        let result = stream(
            &mut draws(values()),
            &mut FailingReader(&MARKED[..70_000]),
            &mut Vec::new(),
            &mut keep,
        );
        assert_eq!(result, Err(Error::Io));
        // A cancel, with a whole chunk read ahead.
        let result = stream(
            &mut draws(values()),
            &mut &MARKED[..],
            &mut Vec::new(),
            &mut |_, _| false,
        );
        assert_eq!(result, Err(Error::Cancelled));
        // Each draw fails.
        for fail in 0..3 {
            let result = stream(
                &mut draws_failing(values(), fail),
                &mut &MARKED[..],
                &mut Vec::new(),
                &mut keep,
            );
            assert_eq!(result, Err(Error::Io));
        }

        let file = |draw: &mut dyn FnMut(usize) -> Result<SecretBytes, larsal_crypto::Error>,
                    name: &str,
                    control: crate::Control<'_>| {
            let source = SourceFile::open(input).unwrap();
            encrypt_file_with(draw, LOW, source, &folder, name.as_ref(), lock, control)
        };
        // The whole road.
        let result = file(&mut draws(values()), "demo.age", &mut keep);
        assert_eq!(result, Ok(MARKED.len() as u64));
        fs::remove_file(out.join("demo.age")).unwrap();
        // A cancel.
        let result = file(&mut draws(values()), "demo.age", &mut |_, _| false);
        assert_eq!(result, Err(Error::Cancelled));
        // A taken name.
        assert_eq!(
            file(&mut draws(values()), "taken", &mut keep),
            Err(Error::Exists)
        );
        // The source changes as it is read.
        let mut once = true;
        let result = file(&mut draws(values()), "demo.age", &mut |_, _| {
            if once {
                once = false;
                let mut more = fs::OpenOptions::new().append(true).open(input).unwrap();
                more.write_all(b"x").unwrap();
            }
            true
        });
        assert_eq!(result, Err(Error::Changed));
        let back = fs::OpenOptions::new().write(true).open(input).unwrap();
        back.set_len(MARKED.len() as u64).unwrap();
        // The save cannot be confirmed.
        watch::inject(Fault::OutputSync);
        let result = file(&mut draws(values()), "demo.age", &mut keep);
        watch::clear_faults();
        assert_eq!(result, Err(Error::Uncertain));
        fs::remove_file(out.join("demo.age")).unwrap();
        // Each draw fails.
        for fail in 0..3 {
            assert_eq!(
                file(&mut draws_failing(values(), fail), "demo.age", &mut keep),
                Err(Error::Io)
            );
        }
    }
    // A low-order recipient comes first, with the file key already in hand.
    let low = [Recipient(crate::keys::Key::X25519([0; 32])), rec(ID_A)];
    let result = encrypt_stream_with(
        &mut draws(vec![&FILE_KEY[..], &EPHEMERAL[..]]),
        LOW,
        &mut &MARKED[..],
        &mut Vec::new(),
        &Lock::Recipients(&low),
        &mut keep,
    );
    assert_eq!(result, Err(Error::Recipient));
}

fn first8(bytes: &[u8]) -> [u8; 8] {
    bytes[..8].try_into().unwrap()
}

/// One needle at a time: the tests here share the probe's one needle.
static ONE_NEEDLE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// How many freed blocks held `needle` while `work` ran.
fn hits(needle: [u8; 8], work: impl FnOnce()) -> usize {
    let _one = ONE_NEEDLE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_needle(needle);
    let before = SEEN.with_needle.load(Relaxed);
    work();
    let after = SEEN.with_needle.load(Relaxed);
    set_needle([0; 8]);
    after - before
}

#[test]
fn fil01_t18_encrypt_leaves_no_key_in_a_freed_block() {
    // The probe sees a block that was not wiped.
    assert!(
        hits(*b"E22needl", || drop(black_box(b"E22needle demo".to_vec()))) >= 1,
        "the probe saw nothing where a needle was"
    );

    // Learned from a first run of the same draws.
    let phrase = secret(PHRASE);
    let wrap = derive_wrap_key(&phrase, &SALT, LOW).unwrap();
    let key = SecretBytes::new(FILE_KEY.to_vec());
    let payload = payload_key(&key, &THE_NONCE);
    let header_key = wrap::hkdf_sha256(&[], &key, HEADER_LABEL).unwrap();
    let eph = Secret::from_bytes(SecretBytes::new(EPHEMERAL.to_vec())).unwrap();
    let to = rec(ID_A);
    let shared = eph.agree(&x25519_of(&to)).unwrap();
    let mut salt = eph.public().to_vec();
    salt.extend_from_slice(&x25519_of(&to));
    let x_wrap = wrap::hkdf_sha256(&salt, &shared, X25519_LABEL).unwrap();

    let needles = [
        ("plaintext", PLAIN_MARK),
        ("file key", first8(&FILE_KEY)),
        ("passphrase", first8(PHRASE.as_bytes())),
        ("scrypt wrap key", first8(wrap.expose())),
        ("payload key", first8(payload.expose())),
        ("header key", first8(header_key.expose())),
        ("ephemeral key", first8(&EPHEMERAL)),
        ("shared secret", first8(shared.expose())),
        ("X25519 wrap key", first8(x_wrap.expose())),
    ];
    let t = Temp::new();
    let input = t.file("marked.bin", &MARKED);
    let out = t.sub("out");
    fs::write(out.join("taken"), b"demo").unwrap();
    for (name, needle) in needles {
        let found = hits(needle, || {
            drop(black_box(encrypt_with_passphrase()));
            drop(black_box(encrypt_to_recipient()));
            every_other_ending(&input, &out);
        });
        assert_eq!(found, 0, "{name} stayed in a freed block");
    }

    // The same check on the files themselves: the right keys were in use.
    let keys = ids(ID_A);
    assert_eq!(
        open(&encrypt_to_recipient(), &Unlock::Identities(&keys)).unwrap(),
        MARKED
    );
    assert_eq!(
        open(&encrypt_with_passphrase(), &Unlock::Passphrase(&phrase)).unwrap(),
        MARKED
    );
}

// The hybrid recipient's road, both ways.

const HYBRID_SEED: [u8; 32] = *b"E25seed-hybrid-demo-32-bytes-ok!";
const HYBRID_FILE_KEY: [u8; 16] = *b"E25fkey-hybrid!!";
const HYBRID_NONCE: [u8; 16] = *b"E25nonce-hybrid!";
const HYBRID_MARK: [u8; 8] = *b"E25hyplt";
const HYBRID_PHRASE: &str = "E25phrase-for-a-hybrid-key-file-demo";
static HYBRID_MARKED: [u8; 200_000] = marked(HYBRID_MARK);

fn hybrid_seed() -> SecretBytes {
    SecretBytes::new(HYBRID_SEED.to_vec())
}

fn hybrid_public() -> Vec<u8> {
    pq::xwing_public(&hybrid_seed()).unwrap()
}

fn hybrid_to() -> Recipient {
    Recipient(Key::Hybrid(hybrid_public().into_boxed_slice()))
}

/// A whole hybrid file to the demo file key, with any enc and body, and any
/// stanzas after its own.
fn hybrid_file_of(enc: &[u8], body: &[u8], extra: &[u8]) -> Vec<u8> {
    let file_key = SecretBytes::new(HYBRID_FILE_KEY.to_vec());
    let mut stanzas = raw_stanza(&format!("mlkem768x25519 {}", b64(enc)), body);
    stanzas.extend_from_slice(extra);
    let mut file = sealed_header(&file_key, &stanzas);
    let payload = payload_key(&file_key, &HYBRID_NONCE);
    file.extend(payload_of(&payload, &HYBRID_NONCE, &HYBRID_MARKED[..]));
    file
}

/// Everything the hybrid endings read, made before any needle is set.
struct HybridInputs {
    file: Vec<u8>,
    bad_mac: Vec<u8>,
    bad_chunk: Vec<u8>,
    low_enc: Vec<Vec<u8>>,
    mlkem_bent: Vec<u8>,
    x_bent: Vec<u8>,
    beside_x: Vec<u8>,
    grease: Vec<u8>,
    key_file: Vec<u8>,
    list: SecretBytes,
    upper: SecretString,
    lower: SecretString,
    bad_case: SecretString,
}

fn hybrid_inputs() -> HybridInputs {
    let to = [hybrid_to()];
    let mut file = Vec::new();
    encrypt_stream_with(
        &mut draws(vec![&HYBRID_FILE_KEY[..], &HYBRID_NONCE[..]]),
        LOW,
        &mut &HYBRID_MARKED[..],
        &mut file,
        &Lock::Recipients(&to),
        &mut keep,
    )
    .unwrap();
    // The file's own stanza, so each file below differs from it only where it
    // says.
    let mut src = Source::detect(Cursor::new(&file[..])).unwrap();
    let stanzas = header::read(&mut src).unwrap().stanzas;
    let [Stanza::Hybrid { enc, body }] = &stanzas[..] else {
        panic!("one hybrid stanza");
    };
    let (enc, body) = (enc.to_vec(), body.to_vec());
    assert_eq!(hybrid_file_of(&enc, &body, b""), file);
    let mut bad_mac = file.clone();
    let at = header_end(&file) - 3;
    bad_mac[at] = if bad_mac[at] == b'A' { b'B' } else { b'A' };
    let mut bad_chunk = file.clone();
    *bad_chunk.last_mut().unwrap() ^= 1;
    // Each low-order X25519 share, with and without its top bit.
    let mut low_enc = Vec::new();
    for point in LOW_ORDER {
        for top in [0, 0x80] {
            let mut bent = enc.clone();
            bent[pq::ENC - 32..].copy_from_slice(&low_order_point(point));
            bent[pq::ENC - 1] |= top;
            low_enc.push(hybrid_file_of(&bent, &body, b""));
        }
    }
    // One bit off in the ML-KEM part, and in the X25519 part.
    let bent_at = |at: usize| {
        let mut bent = enc.clone();
        bent[at] ^= 1;
        hybrid_file_of(&bent, &body, b"")
    };
    let (mlkem_bent, x_bent) = (bent_at(75), bent_at(1100));
    let file_key = SecretBytes::new(HYBRID_FILE_KEY.to_vec());
    let beside_x = hybrid_file_of(&enc, &body, &x_stanza(&file_key, &rec(ID_A), 9));
    let grease = hybrid_file_of(&enc, &body, &raw_stanza("e25-grease demo", &[7; 40]));
    let upper =
        larsal_crypto::bech32::encode_upper_secret("AGE-SECRET-KEY-PQ-", &hybrid_seed()).unwrap();
    let lower = SecretString::new(upper.expose().to_ascii_lowercase());
    let mut list = Vec::with_capacity(6 + upper.expose().len());
    list.extend_from_slice(b"# e25\n");
    list.extend_from_slice(upper.expose().as_bytes());
    let list = SecretBytes::new(list);
    let bad_case = SecretString::new(upper.expose().replacen("AGE-", "Age-", 1));
    let mut key_file = Vec::new();
    encrypt_stream_with(
        &mut random::bytes,
        LOW,
        &mut list.expose(),
        &mut key_file,
        &Lock::Passphrase(&secret(HYBRID_PHRASE)),
        &mut keep,
    )
    .unwrap();
    HybridInputs {
        file,
        bad_mac,
        bad_chunk,
        low_enc,
        mlkem_bent,
        x_bent,
        beside_x,
        grease,
        key_file,
        list,
        upper,
        lower,
        bad_case,
    }
}

/// Every way a hybrid encrypt can end, on the stream road and the file road.
fn hybrid_encrypt_endings(input: &Path, out: &Path) {
    let to = [hybrid_to()];
    let lock = Lock::Recipients(&to);
    let values = || vec![&HYBRID_FILE_KEY[..], &HYBRID_NONCE[..]];
    let stream = |draw: &mut dyn FnMut(usize) -> Result<SecretBytes, larsal_crypto::Error>,
                  input: &mut dyn Read,
                  output: &mut dyn Write,
                  control: crate::Control<'_>| {
        encrypt_stream_with(draw, LOW, input, output, &lock, control)
    };
    let len = HYBRID_MARKED.len() as u64;
    let mut whole = Vec::new();
    let result = stream(
        &mut draws(values()),
        &mut &HYBRID_MARKED[..],
        &mut whole,
        &mut keep,
    );
    assert_eq!(result, Ok(len));
    drop(black_box(whole));
    // The writer fails at the header, then among the chunks.
    for takes in [0, 100_000] {
        let result = stream(
            &mut draws(values()),
            &mut &HYBRID_MARKED[..],
            &mut FailingWriter(takes),
            &mut keep,
        );
        assert_eq!(result, Err(Error::Io));
    }
    // The reader fails, among the chunks.
    let result = stream(
        &mut draws(values()),
        &mut FailingReader(&HYBRID_MARKED[..70_000]),
        &mut Vec::new(),
        &mut keep,
    );
    assert_eq!(result, Err(Error::Io));
    // A cancel, with a whole chunk read ahead.
    let result = stream(
        &mut draws(values()),
        &mut &HYBRID_MARKED[..],
        &mut Vec::new(),
        &mut |_, _| false,
    );
    assert_eq!(result, Err(Error::Cancelled));
    // Each draw fails.
    for fail in 0..2 {
        let result = stream(
            &mut draws_failing(values(), fail),
            &mut &HYBRID_MARKED[..],
            &mut Vec::new(),
            &mut keep,
        );
        assert_eq!(result, Err(Error::Io));
    }
    // The file road, whole and cancelled.
    let folder = OutputFolder::open(out).unwrap();
    let file = |control: crate::Control<'_>| {
        let source = SourceFile::open(input).unwrap();
        let name = "hybrid.age".as_ref();
        encrypt_file_with(
            &mut draws(values()),
            LOW,
            source,
            &folder,
            name,
            &lock,
            control,
        )
    };
    assert_eq!(file(&mut keep), Ok(len));
    fs::remove_file(out.join("hybrid.age")).unwrap();
    assert_eq!(file(&mut |_, _| false), Err(Error::Cancelled));
    // A low-order hybrid key handed in directly: the file key is drawn, then
    // the key is refused.
    let mut low = hybrid_public();
    low[pq::PUBLIC_KEY - 32..].fill(0);
    let low = [Recipient(Key::Hybrid(low.into_boxed_slice()))];
    let result = encrypt_stream_with(
        &mut draws(vec![&HYBRID_FILE_KEY[..]]),
        LOW,
        &mut &HYBRID_MARKED[..],
        &mut Vec::new(),
        &Lock::Recipients(&low),
        &mut keep,
    );
    assert_eq!(result, Err(Error::Recipient));
    // A mixed list: refused before any draw.
    let mixed = [hybrid_to(), rec(ID_A)];
    let result = encrypt_stream_with(
        &mut draws(vec![]),
        LOW,
        &mut &HYBRID_MARKED[..],
        &mut Vec::new(),
        &Lock::Recipients(&mixed),
        &mut keep,
    );
    assert_eq!(result, Err(Error::MixedRecipients));
}

/// Every way a hybrid decrypt can end, through the public calls.
fn hybrid_decrypt_endings(inputs: &HybridInputs, root: &ScratchRoot, out: &Path) {
    let by_upper = Identities::single(&inputs.upper).unwrap();
    let by_lower = Identities::single(&inputs.lower).unwrap();
    let by_list = Identities::from_list(inputs.list.expose()).unwrap();
    assert!(Identities::single(&inputs.bad_case).is_err());
    let other = ids(PQ_B);
    let only_x = ids(ID_A);
    let checked = |data: &[u8], keys: &Identities| -> Result<Validated<_>, Error> {
        let snapshot = root.capture_stream(&mut &data[..], &mut keep)?;
        Ok(
            match snapshot
                .unlock(&Unlock::Identities(keys))?
                .validate(&mut keep)?
            {
                Validation::Ready(checked) => checked,
                Validation::Weak(weak) => weak.accept(),
            },
        )
    };
    let road = |data: &[u8], keys: &Identities| -> Result<u64, Error> {
        checked(data, keys)?.write_to(&mut io::sink(), &mut keep)
    };
    let len = HYBRID_MARKED.len() as u64;
    for keys in [&by_upper, &by_lower, &by_list] {
        assert_eq!(road(&inputs.file, keys), Ok(len));
        assert_eq!(road(&inputs.beside_x, keys), Ok(len));
        assert_eq!(road(&inputs.grease, keys), Ok(len));
    }
    assert_eq!(road(&inputs.beside_x, &only_x), Ok(len));
    // Into a new file, then cancelled in the check and in the write.
    let folder = OutputFolder::open(out).unwrap();
    let saved = checked(&inputs.file, &by_upper).unwrap();
    saved
        .save_new(&folder, "hybrid.out".as_ref(), &mut keep)
        .unwrap();
    fs::remove_file(out.join("hybrid.out")).unwrap();
    let snapshot = root
        .capture_stream(&mut &inputs.file[..], &mut keep)
        .unwrap();
    let unlocked = snapshot.unlock(&Unlock::Identities(&by_upper)).unwrap();
    assert_eq!(
        unlocked.validate(&mut |_, _| false).err(),
        Some(Error::Cancelled)
    );
    let cancelled = checked(&inputs.file, &by_upper).unwrap();
    let result = cancelled.save_new(&folder, "hybrid.out".as_ref(), &mut |_, _| false);
    assert_eq!(result, Err(Error::Cancelled));
    // No match, a bad MAC, a bad chunk, a bent enc, a low-order X25519 share.
    assert_eq!(road(&inputs.file, &other), Err(Error::Decrypt));
    assert_eq!(road(&inputs.file, &only_x), Err(Error::Decrypt));
    let bent = [
        &inputs.bad_mac,
        &inputs.bad_chunk,
        &inputs.mlkem_bent,
        &inputs.x_bent,
    ];
    for bad in bent.into_iter().chain(&inputs.low_enc) {
        assert_eq!(road(bad, &by_upper), Err(Error::Decrypt));
    }
    // Key files: the plain list and the passphrase-locked one.
    let phrase = secret(HYBRID_PHRASE);
    assert!(Identities::read_key_file(&mut inputs.list.expose(), None).is_ok());
    let from_key_file = Identities::read_key_file(&mut &inputs.key_file[..], Some(&phrase));
    assert_eq!(road(&inputs.file, &from_key_file.unwrap()), Ok(len));
    let wrong = secret("E25-wrong-demo");
    assert!(Identities::read_key_file(&mut &inputs.key_file[..], Some(&wrong)).is_err());
}

#[test]
fn fil01_t18_cry05_17_hybrid_endings_leave_no_secret_in_a_freed_block() {
    // The probe sees a block that was not wiped.
    assert!(
        hits(*b"E25needl", || drop(black_box(b"E25needle demo".to_vec()))) >= 1,
        "the probe saw nothing where a needle was"
    );
    let inputs = hybrid_inputs();
    // The files are what they say: a low-order share is refused at the header
    // (the crate's check, `pq::check_enc`), a bent enc opens nothing.
    let keys = Identities::single(&inputs.upper).unwrap();
    for file in &inputs.low_enc {
        assert_eq!(refused(file, &Unlock::Identities(&keys)), Failure::Header);
    }
    for file in [&inputs.mlkem_bent, &inputs.x_bent] {
        assert_eq!(refused(file, &Unlock::Identities(&keys)), Failure::NoMatch);
    }
    // No open of the good file here: it would free its plaintext unwiped
    // before the first window, where a later block's spare room could carry
    // it. The windows open it with three identity sets.

    let file_key = SecretBytes::new(HYBRID_FILE_KEY.to_vec());
    let payload = payload_key(&file_key, &HYBRID_NONCE);
    let header_key = wrap::hkdf_sha256(&[], &file_key, HEADER_LABEL).unwrap();
    let needles = [
        ("plaintext", HYBRID_MARK),
        ("hybrid seed", first8(&HYBRID_SEED)),
        (
            "identity text",
            first8(&inputs.upper.expose().as_bytes()[23..]),
        ),
        (
            "identity text, lower case",
            first8(&inputs.lower.expose().as_bytes()[23..]),
        ),
        ("file key", first8(&HYBRID_FILE_KEY)),
        ("header key", first8(header_key.expose())),
        ("payload key", first8(payload.expose())),
        ("key file passphrase", first8(HYBRID_PHRASE.as_bytes())),
    ];
    let t = Temp::new();
    let input = t.file("hybrid-marked.bin", &HYBRID_MARKED);
    let out = t.sub("out");
    let scratch = t.sub("scratch");
    let root = ScratchRoot::open(&scratch).unwrap();
    // Every count is printed before any is checked, so a failure shows them all.
    let mut found = Vec::new();
    for (name, needle) in needles {
        let blocks = hits(needle, || {
            hybrid_encrypt_endings(&input, &out);
            hybrid_decrypt_endings(&inputs, &root, &out);
        });
        println!("HEAP {name}: {blocks} freed blocks held it");
        found.push((name, blocks));
    }
    for (name, blocks) in found {
        assert_eq!(blocks, 0, "{name} stayed in a freed block");
    }
    assert!(
        fs::read_dir(&scratch).unwrap().next().is_none(),
        "no scratch stays"
    );
}
