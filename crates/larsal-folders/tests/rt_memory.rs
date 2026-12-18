//! E23-S6 Red team, run 1, F-411: an independent memory proof on this Mac, by a method
//! other than wipe.rs's walk of freed blocks. After every ending and a lock, the whole of
//! this process's writable memory (live and freed heap, every stack, every mapping) is
//! searched for each secret with `copies_in_memory`. A child process of this program makes
//! the folder and works out its key-encryption key, so this process holds no key but
//! through the code under test; every needle is kept masked. One test only: the search
//! must run alone in its program.
//!
//! What it cannot see, and does not claim: registers, kernel buffers and the page cache,
//! swap, memory that is mapped but not writable, and any target but this Mac's. Nor does it
//! show that a wipe ran: this macOS clears a freed block of up to about 1 KiB itself, so a
//! short secret freed unwiped leaves no copy here either; only the plaintext's larger blocks
//! would (C1-12). That each secret is wiped before its block is freed is what tests/wipe.rs
//! proves.

#![allow(clippy::arithmetic_side_effects)]

mod common;

use common::{CHUNK, ENC, MAC, dir_path, fresh, make_folder, raw_name, seal_with};
use larsal_crypto::secret::SecretString;
use larsal_folders::{Error, Phase, Stores, Vault};
use larsal_platform::memory::copies_in_memory;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

const ROLE: &str = "LARSAL_RT_MEMORY_ROLE";
const MASK: u8 = 0x5a;

const fn masked<const N: usize>(text: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = text[i] ^ MASK;
        i += 1;
    }
    out
}

/// The secrets, masked; only the code under test ever holds them plain.
const PASSWORD: [u8; 27] = masked(b"rt-memory demo password 7Q!");
const NAME: [u8; 27] = masked(b"rt-clear-name-marker-77.bin");
const PHRASE: [u8; 24] = masked(b"RT-plaintext-marker-0042");
const PHRASE_NEW: [u8; 24] = masked(b"RT-new-content-mark-0043");
const CONTENT_KEY: [u8; 32] = masked(b"RT-demo-content-key-RT-demo-ck-1");
const PLAIN_LEN: usize = 2 * CHUNK + 500;

fn unmask(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b ^ MASK).collect()
}

fn mask(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b ^ MASK).collect()
}

/// A string built straight into the secret that wipes it.
fn secret_of(masked: &[u8]) -> SecretString {
    let mut text = String::with_capacity(masked.len());
    for b in masked {
        text.push(char::from(b ^ MASK));
    }
    SecretString::new(text)
}

/// A reader that gives a phrase repeated, unmasked straight into the caller's buffer.
struct Gen {
    phrase: &'static [u8],
    at: usize,
    len: usize,
}

impl Read for Gen {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.len - self.at);
        for (i, b) in buf[..n].iter_mut().enumerate() {
            *b = self.phrase[(self.at + i) % self.phrase.len()] ^ MASK;
        }
        self.at += n;
        Ok(n)
    }
}

/// A sink that checks each byte against a phrase repeated and keeps none.
struct Check {
    phrase: &'static [u8],
    at: usize,
    good: bool,
}

impl Write for Check {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for b in buf {
            self.good &= *b == self.phrase[self.at % self.phrase.len()] ^ MASK;
            self.at += 1;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The child: makes the folder with the demo keys and plants a file with a known content
/// key, then writes the masked key-encryption key for the parent.
fn make(folder: &Path, out: &Path) {
    let password = String::from_utf8(unmask(&PASSWORD)).unwrap();
    make_folder(folder, &password);
    let plain: Vec<u8> = (0..PLAIN_LEN)
        .map(|i| PHRASE[i % PHRASE.len()] ^ MASK)
        .collect();
    let key: [u8; 32] = unmask(&CONTENT_KEY).try_into().unwrap();
    let content = folder.join(dir_path(&ENC, &MAC, b""));
    let name = String::from_utf8(unmask(&NAME)).unwrap();
    fs::write(
        content.join(raw_name(&ENC, &MAC, b"", &name)),
        seal_with(&ENC, &key, &plain, false),
    )
    .unwrap();
    let mut bad = seal_with(&ENC, &key, &plain, false);
    let last = bad.len() - 1;
    bad[last] ^= 1;
    fs::write(content.join(raw_name(&ENC, &MAC, b"", "bad.bin")), bad).unwrap();
    let normal = larsal_crypto::text::nfc_bounded(&password, 1 << 20).unwrap();
    let kek =
        larsal_crypto::kdf::scrypt(normal.expose().as_bytes(), &[0x5A; 16], 4, 8, 1, 32).unwrap();
    fs::write(out, common::hex(&mask(kek.expose()))).unwrap();
}

#[test]
fn fil_rt_f411_no_secret_left_anywhere_in_process_memory_after_every_ending_and_a_lock() {
    if let Ok(role) = std::env::var(ROLE) {
        assert_eq!(role, "make");
        let var = |k: &str| std::env::var(k).unwrap();
        make(
            Path::new(&var("LARSAL_RT_FOLDER")),
            Path::new(&var("LARSAL_RT_OUT")),
        );
        return;
    }
    let top = fresh("rt-memory");
    let folder = top.join("folder");
    let kek_file = top.join("kek");
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "fil_rt_f411_no_secret_left_anywhere_in_process_memory_after_every_ending_and_a_lock",
            "--test-threads=1",
        ])
        .env(ROLE, "make")
        .env("LARSAL_RT_FOLDER", &folder)
        .env("LARSAL_RT_OUT", &kek_file)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "the child made no folder");
    let kek_hex = fs::read_to_string(&kek_file).unwrap();
    let kek: Vec<u8> = (0..kek_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&kek_hex[i..i + 2], 16).unwrap())
        .collect();
    let needles: [(&str, Vec<u8>); 8] = [
        ("password", PASSWORD.to_vec()),
        ("encryption key", mask(&ENC)),
        ("MAC key", mask(&MAC)),
        ("key-encryption key", kek),
        ("content key", CONTENT_KEY.to_vec()),
        ("plaintext", PHRASE.to_vec()),
        ("new plaintext", PHRASE_NEW.to_vec()),
        ("clear name", NAME.to_vec()),
    ];
    let stores = Stores::open(&top.join("stores")).unwrap();
    {
        let password = secret_of(&PASSWORD);
        // A lock during the key derivation: the derived key goes with the cancel.
        let cancelled = Vault::unlock(&folder, &password, &stores, &mut |p, n| {
            !(p == Phase::Kdf && n == 1)
        });
        assert_eq!(cancelled.err(), Some(Error::Cancelled));
        let wrong = secret_of(&mask(b"not the password"));
        assert_eq!(
            Vault::unlock(&folder, &wrong, &stores, &mut |_, _| true).err(),
            Some(Error::Open)
        );
        let vault = Vault::unlock(&folder, &password, &stores, &mut |_, _| true).unwrap();
        drop(password);
        // The positive control: while unlocked, the search finds the live keys.
        assert!(
            copies_in_memory(&mask(&ENC), MASK) >= 1,
            "the search sees live keys"
        );
        let root = vault.root_dir().unwrap();
        let mut listing = vault.open_listing(&root).unwrap();
        let rows = listing.next_page(256).unwrap();
        assert_eq!(rows.len(), 2);
        drop(rows);
        drop(listing);
        let name = secret_of(&NAME);
        let planted = vault.lookup(&root, name.expose()).unwrap().unwrap();
        drop(name);
        // Success: a whole read, and an open file read by ranges.
        let mut sink = Check {
            phrase: &PHRASE,
            at: 0,
            good: true,
        };
        vault
            .read_to(&planted.node, &mut sink, &mut |_, _| true)
            .unwrap();
        assert!(sink.good && sink.at == PLAIN_LEN);
        let opened = vault
            .capture(&planted.node, &mut |_, _| true)
            .unwrap()
            .validate(&mut |_, _| true)
            .unwrap()
            .keep_open();
        for offset in [0u64, CHUNK as u64 - 7, PLAIN_LEN as u64 - 30] {
            let part = vault.read_range(&opened, offset, 64).unwrap();
            let mut check = Check {
                phrase: &PHRASE,
                at: offset as usize,
                good: true,
            };
            check.write_all(part.expose()).unwrap();
            assert!(check.good);
        }
        drop(opened);
        // Success: a new file and new content for it.
        let made = vault
            .create_file(
                &root,
                "new.bin",
                &mut Gen {
                    phrase: &PHRASE_NEW,
                    at: 0,
                    len: PLAIN_LEN,
                },
                PLAIN_LEN as u64,
                &mut |_, _| true,
            )
            .unwrap();
        let base = vault.capture(&made, &mut |_, _| true).unwrap().digest();
        vault
            .update_file(
                &made,
                &base,
                &mut Gen {
                    phrase: &PHRASE_NEW,
                    at: 3,
                    len: PLAIN_LEN,
                },
                (PLAIN_LEN - 3) as u64,
                &mut |_, _| true,
            )
            .unwrap();
        // An error: a bad last tag.
        let bad = vault.lookup(&root, "bad.bin").unwrap().unwrap();
        let mut sink = Check {
            phrase: &PHRASE,
            at: 0,
            good: true,
        };
        assert_eq!(
            vault.read_to(&bad.node, &mut sink, &mut |_, _| true).err(),
            Some(Error::Open)
        );
        // Cancels: in the release pass, and in a create's encryption.
        let mut sink = Check {
            phrase: &PHRASE,
            at: 0,
            good: true,
        };
        assert_eq!(
            vault
                .read_to(&planted.node, &mut sink, &mut |p, _| p != Phase::Write)
                .err(),
            Some(Error::Cancelled)
        );
        let stopped = vault.create_file(
            &root,
            "stopped.bin",
            &mut Gen {
                phrase: &PHRASE_NEW,
                at: 0,
                len: PLAIN_LEN,
            },
            PLAIN_LEN as u64,
            &mut |p, _| p != Phase::Encrypt,
        );
        assert!(stopped.is_err());
        // A lock during a chunk of a read.
        let mut sink = Check {
            phrase: &PHRASE,
            at: 0,
            good: true,
        };
        let locked = vault.read_to(&planted.node, &mut sink, &mut |p, _| {
            if p == Phase::Write {
                vault.revoke();
            }
            true
        });
        assert!(locked.is_err());
        vault.lock();
        drop(vault);
    }
    drop(stores);
    let found: Vec<(&str, usize)> = needles
        .iter()
        .map(|(what, needle)| (*what, copies_in_memory(needle, MASK)))
        .collect();
    println!("copies after the lock: {found:?}");
    assert!(
        found.iter().all(|(_, n)| *n == 0),
        "a secret is left in memory: {found:?}"
    );
    // Only now, with the search done: no plaintext of an opened, read or written file is
    // on the disk, in the folder or the stores.
    for phrase in [&PHRASE[..], &PHRASE_NEW[..]] {
        assert!(
            !common::tree_holds(&top, &unmask(phrase)),
            "plaintext on disk"
        );
    }
}
