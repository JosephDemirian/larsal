//! E23-S6 Red team, run 1 (checks as E22-S6, against FIL-04 and FIL-06): attacks on the
//! format, the names and a hostile folder, through the public API, on folders that the
//! independent writer of `common` makes. Demo data only. Each test is named after its
//! attack. A test that shows a format limit happening (an old authentic file, a swap, a
//! cut at a chunk boundary, a folder's ID link) turns red if the limit is ever closed, on
//! purpose. A defence that does not hold is an ignored test that names its finding.

#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

mod common;

use common::{
    CHUNK, ENC, MAC, PASSWORD, deflated, demo_bytes, dir_path, fresh, make_folder, raw_name,
    raw_tree, seal_with, secret, sha256_hex,
};
use larsal_folders::{Digest, Entry, Error, Kind, Node, Phase, Stores, Vault};
use std::fs;
use std::os::unix::fs::{FileExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The public layout: a 68-byte header, then slots of nonce, payload and tag.
const HEAD: usize = 68;
const SLOT: usize = 12 + CHUNK + 16;

struct Fx {
    top: PathBuf,
    path: PathBuf,
    _stores: Stores,
    vault: Vault,
    root: Node,
}

fn fx(tag: &str) -> Fx {
    let top = fresh(tag);
    let path = top.join("folder");
    make_folder(&path, PASSWORD);
    let stores = Stores::open(&top.join("stores")).unwrap();
    let vault = Vault::unlock(&path, &secret(PASSWORD), &stores, &mut |_, _| true).unwrap();
    let root = vault.root_dir().unwrap();
    Fx {
        top,
        path,
        _stores: stores,
        vault,
        root,
    }
}

impl Fx {
    fn content(&self, id: &[u8]) -> PathBuf {
        self.path.join(dir_path(&ENC, &MAC, id))
    }

    fn raw(&self, parent: &[u8], name: &str) -> PathBuf {
        self.content(parent)
            .join(raw_name(&ENC, &MAC, parent, name))
    }

    /// A folder's directory ID, read from its node's link file.
    fn id_of(&self, parent: &[u8], name: &str) -> Vec<u8> {
        fs::read(self.raw(parent, name).join("dir.c9r")).unwrap()
    }

    fn write(&self, dir: &Node, name: &str, bytes: &[u8]) -> Node {
        self.vault
            .create_file(
                dir,
                name,
                &mut &bytes[..],
                bytes.len() as u64,
                &mut |_, _| true,
            )
            .unwrap()
    }

    /// The whole chain; no plaintext may reach the sink of a read that fails.
    fn read(&self, node: &Node) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        let mut released = false;
        let got = self.vault.read_to(node, &mut out, &mut |p, _| {
            released |= p == Phase::Write;
            true
        });
        match got {
            Ok(n) => {
                assert_eq!(n as usize, out.len());
                Ok(out)
            }
            Err(e) => {
                assert!(out.is_empty(), "plaintext reached the sink before {e:?}");
                assert!(!released, "the release pass began before {e:?}");
                Err(e)
            }
        }
    }

    fn entry(&self, dir: &Node, name: &str) -> Entry {
        self.vault
            .lookup(dir, name)
            .unwrap()
            .unwrap_or_else(|| panic!("no row for {name}"))
    }

    fn read_name(&self, dir: &Node, name: &str) -> Result<Vec<u8>, Error> {
        self.read(&self.entry(dir, name).node)
    }

    fn rows(&self, dir: &Node) -> Vec<Entry> {
        let mut listing = self.vault.open_listing(dir).unwrap();
        let mut all = Vec::new();
        loop {
            let page = listing.next_page(256).unwrap();
            if page.is_empty() {
                return all;
            }
            all.extend(page);
        }
    }

    fn digest(&self, node: &Node) -> Digest {
        self.vault.capture(node, &mut |_, _| true).unwrap().digest()
    }

    /// Another session on new local stores: a second Mac, or this one with its pins lost.
    fn elsewhere(&self, tag: &str) -> (Stores, Vault) {
        let stores = Stores::open(&self.top.join(tag)).unwrap();
        let vault =
            Vault::unlock(&self.path, &secret(PASSWORD), &stores, &mut |_, _| true).unwrap();
        (stores, vault)
    }
}

fn name_of(entry: &Entry) -> Option<String> {
    entry.name.as_ref().map(|n| n.expose().to_owned())
}

// ---------------------------------------------------------------- the format

/// Every byte of a two-chunk file (a whole chunk and a short one) changed, one at a time,
/// through the whole chain with one worker and with four: the one error, no plaintext, no
/// release pass. flip.rs does the same for a one-chunk file only.
#[test]
fn fil_rt_every_byte_of_a_two_chunk_file_flipped_is_refused_with_no_plaintext() {
    let fx = fx("rt-flip2");
    let plain = demo_bytes(CHUNK + 40, 9);
    let node = fx.write(&fx.root, "two.bin", &plain);
    let path = fx.raw(b"", "two.bin");
    let good = fs::read(&path).unwrap();
    assert_eq!(good.len(), HEAD + SLOT + 12 + 40 + 16);
    let file = fs::File::options().write(true).open(&path).unwrap();
    for at in 0..good.len() {
        fx.vault.set_workers(if at % 2 == 0 { 1 } else { 4 });
        let bit = 1u8 << (at % 8);
        file.write_all_at(&[good[at] ^ bit], at as u64).unwrap();
        assert_eq!(fx.read(&node).err(), Some(Error::Open), "byte {at}");
        file.write_all_at(&good[at..=at], at as u64).unwrap();
    }
    assert_eq!(fx.read(&node).unwrap(), plain, "and back");
}

/// A file cut at every length around the header, at both edges of every chunk and inside:
/// only a cut at a chunk boundary opens, shorter and with no signal (FIL-04.7's disclosed
/// limit); every other length is the one error with no plaintext.
#[test]
fn fil_rt_a_file_cut_at_every_edge_and_inside_opens_only_at_a_chunk_boundary() {
    let fx = fx("rt-cut");
    let plain = demo_bytes(2 * CHUNK + 100, 5);
    let node = fx.write(&fx.root, "cut.bin", &plain);
    let path = fx.raw(b"", "cut.bin");
    let good = fs::read(&path).unwrap();
    assert_eq!(good.len(), HEAD + 2 * SLOT + 12 + 100 + 16);
    let mut lengths: Vec<usize> = (0..=HEAD + 40).collect();
    for k in 1..=2 {
        let edge = HEAD + k * SLOT;
        lengths.extend(edge - 30..=edge + 30);
    }
    lengths.extend([HEAD + 100, HEAD + 16_000, HEAD + SLOT + 5_000]);
    lengths.extend((1..=30).map(|back| good.len() - back));
    lengths.sort_unstable();
    lengths.dedup();
    let mut opened = Vec::new();
    for len in lengths {
        fs::write(&path, &good[..len]).unwrap();
        match fx.read(&node) {
            Ok(out) => {
                let k = (len - HEAD) / SLOT;
                assert_eq!((len - HEAD) % SLOT, 0, "length {len} opened");
                assert_eq!(out, plain[..k * CHUNK], "length {len}");
                opened.push(len);
            }
            Err(e) => assert_eq!(e, Error::Open, "length {len}"),
        }
    }
    assert_eq!(
        opened,
        [HEAD, HEAD + SLOT, HEAD + 2 * SLOT],
        "the disclosed limit, exactly"
    );
}

/// Two chunks of one file swapped, and one chunk written twice: the chunk index is bound,
/// so each is refused.
#[test]
fn fil_rt_chunks_swapped_within_a_file_are_refused() {
    let fx = fx("rt-swap-in");
    let plain = demo_bytes(3 * CHUNK + 10, 6);
    let node = fx.write(&fx.root, "three.bin", &plain);
    let path = fx.raw(b"", "three.bin");
    let good = fs::read(&path).unwrap();
    let slot = |k: usize| HEAD + k * SLOT..HEAD + (k + 1) * SLOT;
    for (a, b) in [(0, 1), (1, 2), (0, 2)] {
        let mut bad = good.clone();
        let (sa, sb) = (good[slot(a)].to_vec(), good[slot(b)].to_vec());
        bad[slot(a)].copy_from_slice(&sb);
        bad[slot(b)].copy_from_slice(&sa);
        fs::write(&path, &bad).unwrap();
        assert_eq!(fx.read(&node).err(), Some(Error::Open), "swap {a} {b}");
        let mut twice = good.clone();
        twice[slot(b)].copy_from_slice(&sa);
        fs::write(&path, &twice).unwrap();
        assert_eq!(fx.read(&node).err(), Some(Error::Open), "chunk {a} at {b}");
    }
    fs::write(&path, &good).unwrap();
    assert_eq!(fx.read(&node).unwrap(), plain);
}

/// A chunk of another file at the same index, another file's header over this file's
/// chunks, a chunk of this file's own older version, and the older version's header over
/// the new chunks: each is refused.
#[test]
fn fil_rt_a_chunk_swapped_across_files_is_refused() {
    let fx = fx("rt-swap-across");
    let (pa, pb) = (demo_bytes(2 * CHUNK + 7, 1), demo_bytes(2 * CHUNK + 7, 2));
    let a = fx.write(&fx.root, "a.bin", &pa);
    fx.write(&fx.root, "b.bin", &pb);
    let (path_a, path_b) = (fx.raw(b"", "a.bin"), fx.raw(b"", "b.bin"));
    let (ra, rb) = (fs::read(&path_a).unwrap(), fs::read(&path_b).unwrap());
    let slot = |k: usize| HEAD + k * SLOT..HEAD + (k + 1) * SLOT;
    let mut tries: Vec<(&str, Vec<u8>)> = Vec::new();
    for k in 0..2 {
        let mut bad = ra.clone();
        bad[slot(k)].copy_from_slice(&rb[slot(k)]);
        tries.push(("b's chunk", bad));
    }
    let mut bad = ra.clone();
    bad[..HEAD].copy_from_slice(&rb[..HEAD]);
    tries.push(("b's header", bad));
    // An older version of a itself.
    let base = fx.digest(&a);
    let newer = demo_bytes(2 * CHUNK + 7, 3);
    fx.vault
        .update_file(
            &a,
            &base,
            &mut &newer[..],
            newer.len() as u64,
            &mut |_, _| true,
        )
        .unwrap();
    let rn = fs::read(&path_a).unwrap();
    let mut bad = rn.clone();
    bad[slot(1)].copy_from_slice(&ra[slot(1)]);
    tries.push(("the old version's chunk", bad));
    let mut bad = rn.clone();
    bad[..HEAD].copy_from_slice(&ra[..HEAD]);
    tries.push(("the old version's header", bad));
    for (what, bytes) in tries {
        fs::write(&path_a, &bytes).unwrap();
        assert_eq!(fx.read(&a).err(), Some(Error::Open), "{what}");
    }
    fs::write(&path_a, &rn).unwrap();
    assert_eq!(fx.read(&a).unwrap(), newer);
}

/// FIL-04.8's limit: an older authentic version put back opens as if current, with no
/// signal, on a Mac that has never seen the newer one (first use, or pins lost). The
/// disclosure must say it (fil_rt_details_words_*).
#[test]
fn fil_rt_an_old_authentic_version_put_back_opens_unflagged_without_local_pins() {
    let fx = fx("rt-replay");
    let a = fx.write(&fx.root, "a.txt", b"version one");
    let path = fx.raw(b"", "a.txt");
    let old = fs::read(&path).unwrap();
    let base = fx.digest(&a);
    fx.vault
        .update_file(&a, &base, &mut &b"version two"[..], 11, &mut |_, _| true)
        .unwrap();
    fs::write(&path, &old).unwrap();
    let (_stores, other) = fx.elsewhere("pins-lost");
    let root = other.root_dir().unwrap();
    let row = other.lookup(&root, "a.txt").unwrap().unwrap();
    let mut out = Vec::new();
    other
        .read_to(&row.node, &mut out, &mut |_, _| true)
        .unwrap();
    assert_eq!(out, b"version one", "the limit happens");
    assert!(!other.records_stopped());
}

/// FIL-06.9, F-1199 (cited, not filed again): on the Mac that wrote the newer version, the
/// older one put back is a known older digest; it must stop automatic use (Changed) and
/// keep both. Not built at the base: the read opens the old version silently.
#[test]
fn fil_rt_a_known_older_version_put_back_is_answered_changed() {
    let fx = fx("rt-known-old");
    let a = fx.write(&fx.root, "a.txt", b"version one");
    let path = fx.raw(b"", "a.txt");
    let old = fs::read(&path).unwrap();
    let base = fx.digest(&a);
    fx.vault
        .update_file(&a, &base, &mut &b"version two"[..], 11, &mut |_, _| true)
        .unwrap();
    fs::write(&path, &old).unwrap();
    assert_eq!(fx.read(&a).err(), Some(Error::Changed), "this session");
    assert_eq!(fs::read(&path).unwrap(), old, "nothing repaired");
}

/// FIL-04.7's limit: every whole trailing chunk cut, down to the bare header, opens shorter
/// with no signal.
#[test]
fn fil_rt_whole_trailing_chunks_cut_open_shorter_unflagged() {
    let fx = fx("rt-trail");
    let plain = demo_bytes(3 * CHUNK + 10, 8);
    let node = fx.write(&fx.root, "t.bin", &plain);
    let path = fx.raw(b"", "t.bin");
    let good = fs::read(&path).unwrap();
    for kept in (0..=3).rev() {
        fs::write(&path, &good[..HEAD + kept * SLOT]).unwrap();
        assert_eq!(
            fx.read(&node).unwrap(),
            plain[..kept * CHUNK],
            "{kept} chunks kept"
        );
        let row = fx.entry(&fx.root, "t.bin");
        assert_eq!(row.size, Some((kept * CHUNK) as u64), "the listing agrees");
    }
}

/// FIL-04.8's limit: content is not bound to its name or its folder. One file's bytes
/// under another file's name, in the same folder or in another one, open as that name.
#[test]
fn fil_rt_a_file_moved_under_another_name_or_folder_opens_as_that_name() {
    let fx = fx("rt-move-content");
    fx.write(&fx.root, "a.txt", b"content of a");
    fx.write(&fx.root, "b.txt", b"content of b");
    let sub = fx.vault.make_dir(&fx.root, "sub").unwrap();
    fx.write(&sub, "c.txt", b"content of c");
    let id = fx.id_of(b"", "sub");
    let ra = fs::read(fx.raw(b"", "a.txt")).unwrap();
    fs::write(fx.raw(b"", "b.txt"), &ra).unwrap();
    fs::write(fx.raw(&id, "c.txt"), &ra).unwrap();
    assert_eq!(fx.read_name(&fx.root, "b.txt").unwrap(), b"content of a");
    assert_eq!(fx.read_name(&sub, "c.txt").unwrap(), b"content of a");
}

/// A stored name moved into another folder keeps its encrypted name, which is bound to its
/// parent's ID: the row there is invalid, holds no name, and is never opened.
#[test]
fn fil_rt_a_stored_name_moved_into_another_folder_is_an_invalid_row() {
    let fx = fx("rt-move-name");
    fx.write(&fx.root, "a.txt", b"content of a");
    let sub = fx.vault.make_dir(&fx.root, "sub").unwrap();
    let id = fx.id_of(b"", "sub");
    let from = fx.raw(b"", "a.txt");
    let to = fx.content(&id).join(from.file_name().unwrap());
    fs::rename(&from, &to).unwrap();
    let rows = fx.rows(&sub);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].kind, Kind::Invalid);
    assert!(rows[0].name.is_none());
    assert_eq!(fx.read(&rows[0].node).err(), Some(Error::Open));
    assert!(fx.vault.lookup(&sub, "a.txt").unwrap().is_none());
    assert!(fx.vault.lookup(&fx.root, "a.txt").unwrap().is_none());
    assert!(to.is_file(), "never touched");
}

/// FIL-04.7's limit: a folder's ID link pointed at another authentic folder opens that
/// folder's items under this folder's name, with no signal.
#[test]
fn fil_rt_a_folder_id_link_pointed_at_another_folder_opens_it_unflagged() {
    let fx = fx("rt-link-other");
    let a = fx.vault.make_dir(&fx.root, "a").unwrap();
    let b = fx.vault.make_dir(&fx.root, "b").unwrap();
    fx.write(&a, "in-a.txt", b"in a");
    fx.write(&b, "in-b.txt", b"in b");
    let id_b = fx.id_of(b"", "b");
    fs::write(fx.raw(b"", "a").join("dir.c9r"), &id_b).unwrap();
    let a = fx.entry(&fx.root, "a").node;
    assert_eq!(fx.read_name(&a, "in-b.txt").unwrap(), b"in b");
    assert!(fx.vault.lookup(&a, "in-a.txt").unwrap().is_none());
}

/// A folder's ID link that is no ID (empty, too long, a space, a NUL, a line break, a byte
/// that is not ASCII): an invalid row (its own stored name still opens); a folder delete, a
/// tree delete, a rename and a listing of it are refused, and nothing in the folder changes.
#[test]
fn fil_rt_a_folder_id_link_that_is_no_id_is_an_invalid_row_never_touched() {
    let fx = fx("rt-link-bad");
    fx.vault.make_dir(&fx.root, "a").unwrap();
    let link = fx.raw(b"", "a").join("dir.c9r");
    let bad: [&[u8]; 6] = [
        b"",
        &[b'x'; 37],
        b"with space",
        b"nul\0inside",
        b"line\nbreak",
        "caf\u{e9}".as_bytes(),
    ];
    for id in bad {
        fs::write(&link, id).unwrap();
        let before = raw_tree(&fx.path);
        let rows = fx.rows(&fx.root);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].kind, Kind::Invalid, "{id:?}");
        let node = &rows[0].node;
        assert!(
            fx.vault.delete_dir(node, &mut |_, _| true).is_err(),
            "{id:?}"
        );
        assert!(
            fx.vault.delete_tree(node, &mut |_, _| true).is_err(),
            "{id:?}"
        );
        assert!(fx.vault.rename(node, &fx.root, "b").is_err(), "{id:?}");
        assert!(fx.vault.open_listing(node).is_err(), "{id:?}");
        assert_eq!(raw_tree(&fx.path), before, "{id:?}");
    }
}

/// A folder's ID link pointed at its own parent (a cycle, FIL-06.3): the walk enters each
/// ID once; a move of the parent into it is Inside; a tree delete of it removes nothing of
/// the parent's; every item still opens.
#[test]
fn fil_rt_a_folder_id_link_pointed_at_its_own_parent_is_walked_once() {
    let fx = fx("rt-link-cycle");
    let a = fx.vault.make_dir(&fx.root, "a").unwrap();
    let b = fx.vault.make_dir(&a, "b").unwrap();
    fx.write(&a, "in-a.txt", b"in a");
    fx.write(&fx.root, "top.txt", b"top");
    drop(b);
    let id_a = fx.id_of(b"", "a");
    fs::write(fx.raw(&id_a, "b").join("dir.c9r"), &id_a).unwrap();
    let a = fx.entry(&fx.root, "a").node;
    let b = fx.entry(&a, "b").node;
    let names: Vec<_> = fx.rows(&b).iter().filter_map(name_of).collect();
    assert!(
        names.contains(&"in-a.txt".to_owned()),
        "the link opens a: {names:?}"
    );
    assert_eq!(
        fx.vault.rename(&a, &b, "x").err(),
        Some(Error::Inside),
        "a into itself"
    );
    // Whatever the tree delete of b answers, nothing but b's own node may change.
    let b_node = raw_name(&ENC, &MAC, &id_a, "b");
    let keep = |tree: std::collections::BTreeMap<String, String>| {
        tree.into_iter()
            .filter(|(p, _)| !p.contains(&b_node) && !p.contains(".larsal-staging-"))
            .collect::<Vec<_>>()
    };
    let before = keep(raw_tree(&fx.path));
    let gone = fx.vault.delete_tree(&b, &mut |_, _| true);
    assert_eq!(
        keep(raw_tree(&fx.path)),
        before,
        "the tree delete of b: {gone:?}"
    );
    assert_eq!(fx.read_name(&a, "in-a.txt").unwrap(), b"in a");
    assert_eq!(fx.read_name(&fx.root, "top.txt").unwrap(), b"top");
}

/// The configuration and the key file, found by their content (a JWS has two dots and no
/// brace; the key file is a JSON object).
fn metadata_files(path: &Path) -> (PathBuf, PathBuf) {
    let (mut config, mut key) = (None, None);
    for entry in fs::read_dir(path).unwrap() {
        let p = entry.unwrap().path();
        if !p.is_file() {
            continue;
        }
        let text = fs::read(&p).unwrap();
        if text.first() == Some(&b'{') {
            key = Some(p);
        } else if text.iter().filter(|b| **b == b'.').count() == 2 {
            config = Some(p);
        }
    }
    (config.unwrap(), key.unwrap())
}

/// Every byte of the configuration and of the key file changed, one at a time: no session
/// opens, and the answer is MSG-FOLDER-OPEN or a refused profile.
#[test]
fn fil_rt_every_byte_of_the_key_file_and_the_config_changed_gives_no_session() {
    let top = fresh("rt-meta");
    let path = top.join("folder");
    make_folder(&path, PASSWORD);
    let stores = Stores::open(&top.join("stores")).unwrap();
    let (config, key) = metadata_files(&path);
    let mut opened = Vec::new();
    for file in [&config, &key] {
        let good = fs::read(file).unwrap();
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] ^= 1 << (at % 7);
            fs::write(file, &bad).unwrap();
            match Vault::unlock(&path, &secret(PASSWORD), &stores, &mut |_, _| true) {
                Ok(_) => opened.push((file.file_name().unwrap().len(), at, bad[at])),
                Err(e) => assert!(
                    matches!(e, Error::Open | Error::Profile(_)),
                    "byte {at}: {e:?}"
                ),
            }
        }
        fs::write(file, &good).unwrap();
    }
    assert!(opened.is_empty(), "a changed byte opened: {opened:?}");
    assert!(Vault::unlock(&path, &secret(PASSWORD), &stores, &mut |_, _| true).is_ok());
}

/// A key file that asks for a work factor past the limits, or a salt out of range, or
/// that sends a member twice: refused before any key derivation, at once.
#[test]
fn fil_rt_a_key_file_asking_a_huge_work_factor_is_refused_before_the_kdf() {
    let top = fresh("rt-cost");
    let path = top.join("folder");
    make_folder(&path, PASSWORD);
    let stores = Stores::open(&top.join("stores")).unwrap();
    let (_, key) = metadata_files(&path);
    let good = fs::read_to_string(&key).unwrap();
    let cost = |n: &str, r: &str| {
        good.replacen(
            "\"scryptCostParam\":16",
            &format!("\"scryptCostParam\":{n}"),
            1,
        )
        .replacen(
            "\"scryptBlockSize\":8",
            &format!("\"scryptBlockSize\":{r}"),
            1,
        )
    };
    assert_ne!(cost("32", "8"), good, "the writer's layout");
    let variants = [
        cost("2147483648", "8"),
        cost("2097152", "8"),
        cost("16", "4294967295"),
        cost("16", "33"),
        cost("16", "0"),
        cost("1000", "8"),
        cost("1", "8"),
        cost("18446744073709551615", "8"),
        cost("1e9", "8"),
        cost("-16", "8"),
        good.replacen(
            "\"scryptCostParam\":16",
            "\"scryptCostParam\":16,\"scryptCostParam\":2147483648",
            1,
        ),
        good.replacen(
            "\"scryptCostParam\":16",
            "\"scryptCostParam\":2147483648,\"scryptCostParam\":16",
            1,
        ),
    ];
    for (i, text) in variants.iter().enumerate() {
        fs::write(&key, text).unwrap();
        let started = Instant::now();
        let mut kdf = false;
        let got = Vault::unlock(&path, &secret(PASSWORD), &stores, &mut |p, _| {
            kdf |= p == Phase::Kdf;
            true
        });
        let took = started.elapsed();
        assert!(took < Duration::from_secs(2), "variant {i}: {took:?}");
        // A member sent twice: one value is taken for both the limit and the derivation,
        // so the first (the writer's own 16) may open; the huge one never runs.
        if i >= 10 {
            assert!(matches!(got, Ok(_) | Err(Error::Open)), "variant {i}");
            continue;
        }
        assert_eq!(got.err(), Some(Error::Open), "variant {i}");
        assert!(!kdf, "variant {i}: the key derivation began");
    }
}

/// A key file or a configuration of 3 GiB (sparse): refused at once, without reading it. The
/// time is a bound against a hang; src/tests/bounds.rs proves what is read of each (C2-10).
#[test]
fn fil_rt_an_oversized_key_file_or_config_is_refused_without_reading_it() {
    let top = fresh("rt-big-meta");
    let path = top.join("folder");
    make_folder(&path, PASSWORD);
    let stores = Stores::open(&top.join("stores")).unwrap();
    let (config, key) = metadata_files(&path);
    for file in [&key, &config] {
        let good = fs::read(file).unwrap();
        let f = fs::File::options().write(true).open(file).unwrap();
        f.set_len(3 << 30).unwrap();
        drop(f);
        let started = Instant::now();
        let got = Vault::unlock(&path, &secret(PASSWORD), &stores, &mut |_, _| true);
        assert_eq!(got.err(), Some(Error::Open));
        assert!(started.elapsed() < Duration::from_secs(2));
        fs::write(file, &good).unwrap();
    }
}

// ---------------------------------------------------------------- the words

/// Swift string pieces joined: `"a " + "b"`, also across a line break, reads `"a b"`.
fn joined(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(q) = rest.find('"') {
        out.push_str(&rest[..q]);
        let after = &rest[q + 1..];
        if let Some(next) = after
            .trim_start()
            .strip_prefix('+')
            .and_then(|t| t.trim_start().strip_prefix('"'))
        {
            rest = next;
            continue;
        }
        out.push('"');
        rest = after;
    }
    out.push_str(rest);
    out
}

/// The Swift text of one frame, its string pieces joined, in lower case.
fn frame_text(source: &str, frame: &str) -> String {
    let start = source.find(&format!("struct {frame}")).unwrap();
    let rest = &source[start..];
    let end = rest[1..].find("\nstruct ").map_or(rest.len(), |e| e + 1);
    joined(&rest[..end]).to_lowercase()
}

const DETAILS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../macos/Larsal/FolderEndFrames.swift"
));
const VIEWS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../macos/Larsal/FolderViews.swift"
));

/// F-412, F-437 (a): the limits the tests above show happening (a whole other file, an old
/// version, whole trailing chunks cut) are each named in Details; FIL-05.18's sentence is
/// shown at creation and unlock.
#[test]
fn fil_rt_details_words_name_swap_replay_and_trailing_cuts() {
    let details = frame_text(DETAILS, "FolderDetailsFrame");
    for words in [
        "another valid file can be substituted",
        "an old valid file",
        "replay",
        "trailing-chunk removal",
        "storage can see file counts, sizes, dates",
        "keep an independent backup",
    ] {
        assert!(
            details.contains(words),
            "Details lacks {words:?}: {details}"
        );
    }
    let limits = joined(
        VIEWS
            .split("let folderLimits =")
            .nth(1)
            .unwrap()
            .split("\n\n")
            .next()
            .unwrap(),
    );
    assert!(limits.contains(
        "Names and file contents are encrypted. File counts, sizes and dates are visible to storage. Anyone with the encrypted folder can test password guesses. Keep a backup."
    ));
}

/// F-412, F-437 (a), cited: a folder's ID link and the key file's layout are the two
/// limits the tests show (fil_rt_a_folder_id_link_pointed_at_another_folder_opens_it_unflagged,
/// fil04_t07_the_unauthenticated_representations_itemized) that Details never names.
#[test]
fn fil_rt_details_words_name_the_folder_link_and_the_key_file_layout() {
    let details = frame_text(DETAILS, "FolderDetailsFrame");
    assert!(details.contains("link"), "no folder link limit: {details}");
    assert!(details.contains("key file"), "no key file limit: {details}");
}

// ---------------------------------------------------------------- names

const HOSTILE: [&str; 24] = [
    "",
    ".",
    "..",
    "a/b",
    "/abs",
    "../up",
    "a\\b",
    "a:b",
    "a\0b",
    "a\nb",
    "\u{7}bell",
    "\u{1b}[31mred",
    "a\u{85}b",
    "x.",
    "x ",
    "\u{202e}txt.exe",
    "\u{2066}iso",
    "\u{200f}rlm",
    "CON",
    "con.txt",
    "NUL",
    "aux.c",
    "COM1",
    "lpt9.txt",
];

/// FIL-06.2: every hostile new name is refused on create, on a new folder and on a rename,
/// with MSG-FOLDER-NAME, and nothing in the folder changes. Overlong names too: 256 bytes,
/// 86 three-byte characters, and raw input past 1020 bytes; 255 bytes still work.
#[test]
fn fil_rt_hostile_new_names_are_refused_on_create_make_dir_and_rename() {
    let fx = fx("rt-names-new");
    let file = fx.write(&fx.root, "ok.txt", b"ok");
    let long = "a".repeat(256);
    let wide = "\u{20ac}".repeat(86);
    let raw = "e\u{301}".repeat(400);
    let mut names: Vec<&str> = HOSTILE.to_vec();
    names.extend([long.as_str(), wide.as_str(), raw.as_str()]);
    let before = raw_tree(&fx.path);
    for name in names {
        let got = fx
            .vault
            .create_file(&fx.root, name, &mut &b"x"[..], 1, &mut |_, _| true);
        assert_eq!(got.err(), Some(Error::Name), "create {name:?}");
        assert_eq!(
            fx.vault.make_dir(&fx.root, name).err(),
            Some(Error::Name),
            "mkdir {name:?}"
        );
        assert_eq!(
            fx.vault.rename(&file, &fx.root, name).err(),
            Some(Error::Name),
            "rename {name:?}"
        );
        assert_eq!(fx.vault.lookup(&fx.root, name).err(), Some(Error::Name));
    }
    assert_eq!(raw_tree(&fx.path), before, "nothing changed");
    let fits = "a".repeat(255);
    fx.write(&fx.root, &fits, b"long name");
    assert_eq!(fx.read_name(&fx.root, &fits).unwrap(), b"long name");
    let fits_wide = "\u{20ac}".repeat(85);
    fx.write(&fx.root, &fits_wide, b"wide name");
    assert_eq!(fx.read_name(&fx.root, &fits_wide).unwrap(), b"wide name");
}

/// Plants one foreign item by hand: a short stored name, or a shortened one past the
/// threshold, with its own content.
fn plant(fx: &Fx, parent: &[u8], name: &str, plain: &[u8]) {
    let stored = raw_name(&ENC, &MAC, parent, name);
    let bytes = seal_with(&ENC, &[0x3C; 32], plain, false);
    if stored.len() <= 220 {
        fs::write(fx.content(parent).join(&stored), bytes).unwrap();
    } else {
        let node = fx.content(parent).join(deflated(&stored));
        fs::create_dir(&node).unwrap();
        fs::write(node.join("name.c9s"), &stored).unwrap();
        fs::write(node.join("contents.c9r"), bytes).unwrap();
    }
}

/// FIL-06.2: a foreign name that proves itself but is unsafe here (each hostile name, one
/// not in NFC, one past 255 bytes) is a row marked unsafe; it never answers a lookup.
#[test]
fn fil_rt_hostile_foreign_names_list_as_unsafe_rows() {
    let fx = fx("rt-names-foreign");
    let long = "b".repeat(300);
    let mut names: Vec<&str> = HOSTILE.iter().copied().filter(|n| !n.is_empty()).collect();
    names.extend(["re\u{301}sume\u{301}.txt", long.as_str()]);
    for name in &names {
        plant(&fx, b"", name, b"foreign");
    }
    let rows = fx.rows(&fx.root);
    assert_eq!(rows.len(), names.len());
    for row in &rows {
        assert!(!row.safe, "{:?} listed as safe", name_of(row));
        assert!(
            row.name.is_none() || names.contains(&name_of(row).unwrap().as_str()),
            "{:?}",
            name_of(row)
        );
    }
}

/// FIL-06.2: two names this disk treats as one are refused as a collision; case first.
/// The disk is the oracle: a pair the disk keeps apart is skipped.
fn disk_folds(top: &Path, existing: &str, new: &str) -> bool {
    let probe = top.join("probe");
    let _ = fs::remove_dir_all(&probe);
    fs::create_dir(&probe).unwrap();
    fs::write(probe.join(existing), b"").unwrap();
    let same = probe.join(new).exists();
    fs::remove_dir_all(&probe).unwrap();
    same
}

#[test]
fn fil_rt_case_variants_are_refused_as_a_collision() {
    let fx = fx("rt-fold-case");
    let mut tried = 0;
    for (existing, new) in [
        ("Report.txt", "report.txt"),
        ("REPORT.TXT", "Report.txt"),
        ("\u{212a}elvin.txt", "kelvin.txt"),
        ("\u{c9}t\u{e9}.txt", "\u{e9}T\u{c9}.txt"),
    ] {
        if !disk_folds(&fx.top, existing, new) {
            continue;
        }
        tried += 1;
        let dir = fx.vault.make_dir(&fx.root, &format!("d{tried}")).unwrap();
        fx.write(&dir, existing, b"first");
        let got = fx
            .vault
            .create_file(&dir, new, &mut &b"second"[..], 6, &mut |_, _| true);
        assert_eq!(got.err(), Some(Error::Exists), "{existing:?} then {new:?}");
        assert_eq!(fx.read_name(&dir, existing).unwrap(), b"first");
    }
    assert!(tried >= 2, "this disk folds case");
}

/// FIL-06.2: a foreign name in NFD and the same name typed (NFC) are one name on this disk;
/// the new one must be refused. At the base, the collision check folds case only and never
/// normalizes the stored foreign name, so both stand side by side.
#[test]
fn fil_rt_a_foreign_nfd_name_and_its_nfc_form_are_refused_as_a_collision() {
    let fx = fx("rt-fold-nfd");
    let nfd = "re\u{301}sume\u{301}.txt";
    let nfc = "r\u{e9}sum\u{e9}.txt";
    assert!(disk_folds(&fx.top, nfd, nfc), "this disk folds forms");
    plant(&fx, b"", nfd, b"foreign");
    let got = fx
        .vault
        .create_file(&fx.root, nfc, &mut &b"typed"[..], 5, &mut |_, _| true);
    assert_eq!(got.err(), Some(Error::Exists));
    let file = fx.write(&fx.root, "other.txt", b"other");
    assert_eq!(
        fx.vault.rename(&file, &fx.root, nfc).err(),
        Some(Error::Exists)
    );
}

/// FIL-06.2: names this disk's case folding makes one, which a lower case taken one
/// character at a time keeps apart: the final sigma beside the sigma, and (when this disk
/// folds them) the sharp s beside "ss" and a ligature beside its letters. A capital sigma
/// beside a small one is the control: lower case joins it. The new name must be refused.
#[test]
fn fil_rt_names_the_disk_folds_as_one_are_refused_as_a_collision() {
    let fx = fx("rt-fold-sigma");
    let (mut tried, mut folded, mut stood) = (0, Vec::new(), Vec::new());
    for (existing, new) in [
        ("\u{3b1}\u{3c3}.txt", "\u{391}\u{3a3}.txt"),
        ("\u{3c3}.txt", "\u{3c2}.txt"),
        ("stra\u{df}e.txt", "strasse.txt"),
        ("\u{fb01}le.txt", "file.txt"),
    ] {
        if !disk_folds(&fx.top, existing, new) {
            continue;
        }
        tried += 1;
        folded.push(new);
        let dir = fx.vault.make_dir(&fx.root, &format!("s{tried}")).unwrap();
        fx.write(&dir, existing, b"first");
        let got = fx
            .vault
            .create_file(&dir, new, &mut &b"second"[..], 6, &mut |_, _| true);
        if got.is_ok() {
            stood.push((existing, new));
        }
    }
    println!("pairs this disk folds: {folded:?}");
    assert!(tried > 0, "this disk folds sigma");
    assert!(stood.is_empty(), "both names stand: {stood:?}");
}

/// The encrypted names' own limit: a stored name past 220 characters is shortened. Names
/// of 140 to 152 bytes, on both sides of the edge (146 stays plain, 147 is shortened),
/// are made, listed, read, renamed across the edge both ways and deleted.
#[test]
fn fil_rt_names_across_the_shortening_edge_round_trip() {
    let fx = fx("rt-edge");
    for len in 140..=152 {
        let name = "n".repeat(len);
        let node = fx.write(&fx.root, &name, name.as_bytes());
        let plain = fx.raw(b"", &name);
        assert_eq!(plain.is_file(), len <= 146, "{len}: stored plain");
        assert_eq!(fx.read_name(&fx.root, &name).unwrap(), name.as_bytes());
        let other = "m".repeat(if len <= 146 { 151 } else { 141 });
        let moved = fx.vault.rename(&node, &fx.root, &other).unwrap();
        assert_eq!(fx.read(&moved).unwrap(), name.as_bytes(), "{len}");
        assert!(fx.vault.lookup(&fx.root, &name).unwrap().is_none());
        let base = fx.digest(&moved);
        fx.vault
            .delete_file(&moved, &base, &mut |_, _| true)
            .unwrap();
    }
    assert!(fx.rows(&fx.root).is_empty());
}

/// FIL-06.3, duplicate references: another writer's plain stored name past the edge, and
/// a shortened node that holds a name short enough to be plain (so one clear name has two
/// stored forms): neither may stand as a second safe row of one name.
#[test]
fn fil_rt_a_name_in_two_stored_forms_is_never_two_rows_of_one_name() {
    let fx = fx("rt-dup-forms");
    fx.write(&fx.root, "dup.txt", b"plain form");
    let stored = raw_name(&ENC, &MAC, b"", "dup.txt");
    let node = fx.content(b"").join(deflated(&stored));
    fs::create_dir(&node).unwrap();
    fs::write(node.join("name.c9s"), &stored).unwrap();
    fs::write(
        node.join("contents.c9r"),
        seal_with(&ENC, &[0x3D; 32], b"short form", false),
    )
    .unwrap();
    let long = "w".repeat(160);
    let long_stored = raw_name(&ENC, &MAC, b"", &long);
    assert!(long_stored.len() > 220);
    fs::write(
        fx.content(b"").join(&long_stored),
        seal_with(&ENC, &[0x3E; 32], b"long plain", false),
    )
    .unwrap();
    let rows = fx.rows(&fx.root);
    assert_eq!(rows.len(), 3);
    let safe_dup = rows
        .iter()
        .filter(|r| r.safe && name_of(r).as_deref() == Some("dup.txt"))
        .count();
    assert_eq!(safe_dup, 1, "one clear name, two safe rows");
    let long_row = rows
        .iter()
        .find(|r| name_of(r).as_deref() == Some(long.as_str()));
    assert!(
        long_row.is_none_or(|r| !r.safe),
        "an oversized plain name stood as safe"
    );
    assert_eq!(fx.read_name(&fx.root, "dup.txt").unwrap(), b"plain form");
}

/// Info: invisible format characters and line separators are not in FIL-06.2's list; they
/// are accepted, so two rows can look the same. Shown happening, with no claim.
#[test]
fn fil_rt_invisible_format_characters_are_accepted_in_names() {
    let fx = fx("rt-invisible");
    for name in [
        "a\u{200b}.txt",
        "a\u{2060}.txt",
        "a\u{feff}.txt",
        "a\u{ad}.txt",
        "a\u{2028}b.txt",
        "a\u{2029}b.txt",
    ] {
        fx.write(&fx.root, name, b"x");
    }
    fx.write(&fx.root, "a.txt", b"x");
    assert_eq!(fx.rows(&fx.root).iter().filter(|r| r.safe).count(), 7);
}

// ---------------------------------------------------------------- a hostile folder

fn mkfifo(path: &Path) {
    let status = std::process::Command::new("/usr/bin/mkfifo")
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
}

/// Runs `f` on its own thread and fails if it has not answered within 20 s: a blocking
/// open of a FIFO must never hang an operation.
fn answers<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(20))
        .expect("the operation hung")
}

/// FIL-06.3: a stored file replaced, after its row was listed, by an OS link to a file
/// outside, by a FIFO, or by a second hard link of a file outside: the read, the update and
/// the delete are refused (and the rename, for the link and the FIFO; the hard link's rename
/// is RT-7's test), nothing outside is read or changed, and the row lists as unsupported.
#[test]
fn fil_rt_a_name_turned_into_a_link_fifo_or_hard_link_after_listing_is_never_followed() {
    let fx = std::sync::Arc::new(fx("rt-swapped-in"));
    let outside = fx.top.join("outside");
    fs::create_dir(&outside).unwrap();
    let target = outside.join("target.bin");
    fs::write(
        &target,
        seal_with(&ENC, &[0x55; 32], b"outside bytes", false),
    )
    .unwrap();
    let target_hash = sha256_hex(&fs::read(&target).unwrap());
    for how in ["link", "fifo", "hard"] {
        let name = format!("{how}.txt");
        let node = fx.write(&fx.root, &name, b"inside");
        let base = fx.digest(&node);
        let raw = fx.raw(b"", &name);
        let aside = fx.top.join(format!("aside-{how}"));
        fs::rename(&raw, &aside).unwrap();
        match how {
            "link" => symlink(&target, &raw).unwrap(),
            "fifo" => mkfifo(&raw),
            _ => fs::hard_link(&target, &raw).unwrap(),
        }
        let f = std::sync::Arc::clone(&fx);
        let n = node.clone();
        let read = answers(move || f.read(&n));
        assert!(read.is_err(), "{how}: read {read:?}");
        let f = std::sync::Arc::clone(&fx);
        let n = node.clone();
        let update = answers(move || {
            f.vault
                .update_file(&n, &base, &mut &b"new"[..], 3, &mut |_, _| true)
        });
        assert!(update.is_err(), "{how}: update {update:?}");
        let f = std::sync::Arc::clone(&fx);
        let n = node.clone();
        let delete = answers(move || f.vault.delete_file(&n, &base, &mut |_, _| true));
        assert!(delete.is_err(), "{how}: delete");
        if how != "hard" {
            let f = std::sync::Arc::clone(&fx);
            let n = node.clone();
            let renamed = answers(move || f.vault.rename(&n, &f.root, "moved.txt"));
            assert!(renamed.is_err(), "{how}: rename");
        }
        let row = fx.entry(&fx.root, &name);
        assert_eq!(row.kind, Kind::Unsupported, "{how}");
        assert_eq!(
            sha256_hex(&fs::read(&target).unwrap()),
            target_hash,
            "{how}"
        );
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 1, "{how}");
        let meta = fs::symlink_metadata(&raw).unwrap();
        match how {
            "link" => assert!(meta.file_type().is_symlink()),
            "fifo" => assert!(!meta.is_file() && !meta.is_dir()),
            _ => assert!(meta.is_file()),
        }
        fs::remove_file(&raw).unwrap();
        fs::rename(&aside, &raw).unwrap();
        assert_eq!(fx.read(&node).unwrap(), b"inside", "{how}: whole");
    }
}

/// FIL-06.3: a folder's node, or its content folder, replaced by an OS link to a folder
/// outside that holds a valid copy: never entered, nothing written outside.
#[test]
fn fil_rt_a_folder_node_or_content_folder_turned_into_a_link_is_never_entered() {
    let fx = fx("rt-dir-link");
    let sub = fx.vault.make_dir(&fx.root, "sub").unwrap();
    fx.write(&sub, "in.txt", b"inside");
    let id = fx.id_of(b"", "sub");
    let outside = fx.top.join("outside");
    // The content folder: d/XX/YYY → a copy outside.
    let content = fx.content(&id);
    let copy = outside.join("content");
    fs::create_dir_all(&outside).unwrap();
    fs::rename(&content, &copy).unwrap();
    symlink(&copy, &content).unwrap();
    let before = raw_tree(&outside);
    assert!(
        fx.vault.open_listing(&sub).is_err(),
        "listing through a link"
    );
    assert!(fx.vault.lookup(&sub, "in.txt").is_err());
    let got = fx
        .vault
        .create_file(&sub, "new.txt", &mut &b"n"[..], 1, &mut |_, _| true);
    assert!(got.is_err(), "create through a link");
    assert!(fx.vault.make_dir(&sub, "d").is_err());
    assert_eq!(raw_tree(&outside), before, "nothing outside changed");
    fs::remove_file(&content).unwrap();
    fs::rename(&copy, &content).unwrap();
    // The node itself: <name>.c9r/ → a copy outside with the same link file.
    let node = fx.raw(b"", "sub");
    let node_copy = outside.join("node");
    fs::rename(&node, &node_copy).unwrap();
    symlink(&node_copy, &node).unwrap();
    let before = raw_tree(&outside);
    let row = fx.entry(&fx.root, "sub");
    assert_eq!(row.kind, Kind::Unsupported);
    assert!(fx.vault.delete_dir(&row.node, &mut |_, _| true).is_err());
    assert!(fx.vault.delete_tree(&row.node, &mut |_, _| true).is_err());
    assert!(fx.vault.rename(&row.node, &fx.root, "moved").is_err());
    assert_eq!(raw_tree(&outside), before);
    fs::remove_file(&node).unwrap();
    fs::rename(&node_copy, &node).unwrap();
    let sub = fx.entry(&fx.root, "sub").node;
    assert_eq!(fx.read_name(&sub, "in.txt").unwrap(), b"inside");
}

/// FIL-06.3: a folder's link file that is a FIFO, a shortened name's name file that is a
/// FIFO, and a shortened file's content that is an OS link to a file outside: the listing
/// answers at once, never reads through, and shows each as a row that is never touched.
#[test]
fn fil_rt_fifos_and_links_as_marker_files_never_hang_or_leak_a_listing() {
    let fx = std::sync::Arc::new(fx("rt-markers"));
    fx.vault.make_dir(&fx.root, "d").unwrap();
    let link = fx.raw(b"", "d").join("dir.c9r");
    fs::remove_file(&link).unwrap();
    mkfifo(&link);
    let long = "s".repeat(240);
    plant(&fx, b"", &long, b"short");
    let stored = raw_name(&ENC, &MAC, b"", &long);
    let node = fx.content(b"").join(deflated(&stored));
    fs::remove_file(node.join("name.c9s")).unwrap();
    mkfifo(&node.join("name.c9s"));
    let other = "t".repeat(240);
    plant(&fx, b"", &other, b"other");
    let node2 = fx
        .content(b"")
        .join(deflated(&raw_name(&ENC, &MAC, b"", &other)));
    let outside = fx.top.join("outside.bin");
    fs::write(&outside, seal_with(&ENC, &[0x3C; 32], b"outside", false)).unwrap();
    fs::remove_file(node2.join("contents.c9r")).unwrap();
    symlink(&outside, node2.join("contents.c9r")).unwrap();
    let before = raw_tree(&fx.path);
    let f = std::sync::Arc::clone(&fx);
    let kinds = answers(move || {
        f.rows(&f.root)
            .into_iter()
            .map(|r| (r.kind, r.name.is_some(), r.size))
            .collect::<Vec<_>>()
    });
    assert_eq!(kinds.len(), 3, "{kinds:?}");
    for (kind, _, size) in &kinds {
        assert!(
            matches!(kind, Kind::Unsupported | Kind::Invalid),
            "{kinds:?}"
        );
        assert!(size.is_none());
    }
    assert_eq!(raw_tree(&fx.path), before, "nothing touched");
}

/// FIL-06.3: two stored names that are hard links of one object: both rows unsupported;
/// never read, changed or removed (a rename of one is RT-7's test).
#[test]
fn fil_rt_a_hard_link_inside_the_folder_is_never_read_changed_or_removed() {
    let fx = fx("rt-hard");
    let node = fx.write(&fx.root, "a.txt", b"linked");
    let base = fx.digest(&node);
    fs::hard_link(fx.raw(b"", "a.txt"), fx.raw(b"", "b.txt")).unwrap();
    let before = raw_tree(&fx.path);
    for name in ["a.txt", "b.txt"] {
        let row = fx.entry(&fx.root, name);
        assert_eq!(row.kind, Kind::Unsupported, "{name}");
        assert!(fx.read(&row.node).is_err());
    }
    assert!(fx.read(&node).is_err(), "the old handle");
    assert!(
        fx.vault
            .update_file(&node, &base, &mut &b"x"[..], 1, &mut |_, _| true)
            .is_err()
    );
    assert!(
        fx.vault
            .delete_file(&node, &base, &mut |_, _| true)
            .is_err()
    );
    let all = fx.rows(&fx.root);
    assert!(all.iter().all(|r| r.kind == Kind::Unsupported));
    for row in &all {
        assert!(
            fx.vault
                .delete_file(&row.node, &base, &mut |_, _| true)
                .is_err()
        );
        assert!(fx.vault.delete_tree(&row.node, &mut |_, _| true).is_err());
    }
    assert_eq!(raw_tree(&fx.path), before, "nothing removed or changed");
}

/// FIL-06.3 rejects hard-linked mutable files: a rename of a stored file that is a hard link,
/// whether its other name is in the folder or outside it, is refused like its read, update
/// and delete, and nothing in the folder or outside moves. RT-7: the rename runs and moves
/// the linked node.
#[test]
fn fil_rt_a_rename_of_a_file_that_is_a_hard_link_is_refused() {
    let fx = fx("rt-hard-rename");
    let inside = fx.write(&fx.root, "a.txt", b"linked");
    fs::hard_link(fx.raw(b"", "a.txt"), fx.raw(b"", "b.txt")).unwrap();
    let outside = fx.top.join("outside");
    fs::create_dir(&outside).unwrap();
    let target = outside.join("target.bin");
    fs::write(&target, seal_with(&ENC, &[0x56; 32], b"outside", false)).unwrap();
    let out = fx.write(&fx.root, "out.txt", b"inside");
    fs::remove_file(fx.raw(b"", "out.txt")).unwrap();
    fs::hard_link(&target, fx.raw(b"", "out.txt")).unwrap();
    let before = raw_tree(&fx.path);
    let outside_before = raw_tree(&outside);
    assert!(
        fx.vault.rename(&inside, &fx.root, "c.txt").is_err(),
        "a link of a stored name"
    );
    assert!(
        fx.vault.rename(&out, &fx.root, "moved.txt").is_err(),
        "a link of a file outside"
    );
    assert_eq!(raw_tree(&fx.path), before, "nothing in the folder moved");
    assert_eq!(raw_tree(&outside), outside_before, "nothing outside moved");
}

/// RT-7's edges (C2-10): a file whose object became a hard link after the list is refused by a
/// rename into another folder, to a name that is shortened and from one, and nothing moves.
#[test]
fn fil_rt_a_hard_link_is_refused_by_every_kind_of_rename() {
    let fx = fx("rt-hard-kinds");
    let sub = fx.vault.make_dir(&fx.root, "sub").unwrap();
    let long = |first: char| format!("{first}{}", "n".repeat(200));
    let kinds = [
        ("a.txt".to_owned(), "moved.txt".to_owned(), &sub),
        ("b.txt".to_owned(), long('b'), &fx.root),
        (long('c'), "short.txt".to_owned(), &fx.root),
        (long('d'), long('e'), &sub),
    ];
    for (i, (from, to, dir)) in kinds.iter().enumerate() {
        let node = fx.write(&fx.root, from, b"linked");
        let plain = fx.raw(b"", from);
        let object = if plain.exists() {
            plain
        } else {
            let stored = raw_name(&ENC, &MAC, b"", from);
            fx.content(b"").join(deflated(&stored)).join("contents.c9r")
        };
        fs::hard_link(&object, fx.top.join(format!("other-{i}"))).unwrap();
        let before = raw_tree(&fx.path);
        let got = fx.vault.rename(&node, dir, to).map(drop);
        assert_eq!(got, Err(Error::Open), "kind {i}");
        assert_eq!(raw_tree(&fx.path), before, "kind {i}: nothing moved");
    }
}

/// FIL-06.6: in a folder another user can write (the folder and its content folder at
/// 0777), a change's hidden staging folder is this user's alone (0700) while the change
/// runs, and the change lands whole.
#[test]
fn fil_rt_a_folder_another_user_can_write_gets_a_private_staging_folder() {
    let fx = fx("rt-shared");
    let file = fx.write(&fx.root, "a.txt", b"one");
    for dir in [fx.path.clone(), fx.content(b"")] {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
    }
    let base = fx.digest(&file);
    let mut modes = Vec::new();
    fx.vault
        .update_file(&file, &base, &mut &b"two"[..], 3, &mut |p, _| {
            if p == Phase::Encrypt {
                for e in fs::read_dir(&fx.path).unwrap().flatten() {
                    if e.file_name()
                        .to_string_lossy()
                        .starts_with(".larsal-staging-")
                    {
                        modes.push(e.metadata().unwrap().permissions().mode() & 0o7777);
                    }
                }
            }
            true
        })
        .unwrap();
    assert!(!modes.is_empty(), "no staging folder seen");
    assert!(modes.iter().all(|m| *m == 0o700), "staging modes {modes:?}");
    assert_eq!(fx.read_name(&fx.root, "a.txt").unwrap(), b"two");
}

/// FIL-06.13: local stores another user can write, or with any mode but 0700, are
/// refused; so is a child store with a wider mode.
#[test]
fn fil_rt_local_stores_another_user_can_write_are_refused() {
    let top = fresh("rt-stores");
    let path = top.join("folder");
    make_folder(&path, PASSWORD);
    let place = top.join("stores");
    drop(Stores::open(&place).unwrap());
    for mode in [0o777, 0o770, 0o755, 0o750, 0o701] {
        fs::set_permissions(&place, fs::Permissions::from_mode(mode)).unwrap();
        assert!(Stores::open(&place).is_err(), "mode {mode:o}");
    }
    fs::set_permissions(&place, fs::Permissions::from_mode(0o700)).unwrap();
    let stores = Stores::open(&place).unwrap();
    drop(Vault::unlock(&path, &secret(PASSWORD), &stores, &mut |_, _| true).unwrap());
    let mut children = 0;
    for entry in fs::read_dir(&place).unwrap() {
        let child = entry.unwrap().path();
        if !child.is_dir() {
            continue;
        }
        children += 1;
        fs::set_permissions(&child, fs::Permissions::from_mode(0o777)).unwrap();
        let got = Stores::open(&place)
            .and_then(|s| Vault::unlock(&path, &secret(PASSWORD), &s, &mut |_, _| true));
        assert!(got.is_err(), "{child:?} at 0777");
        fs::set_permissions(&child, fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert!(children > 0);
}

/// FIL-06.4: another thread of this program rewrites a file in place, piece by piece, between
/// two valid versions of one size, as another process could, while this one reads it again and
/// again: every read gives one whole version or an error, never a mix. The writer stops however
/// this thread ends, so a red run ends too (C1-09).
#[test]
fn fil_rt_a_file_rewritten_by_another_thread_during_reads_never_mixes_versions() {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    /// Tells the writer to stop when it goes, at the end or in a panic's unwinding.
    struct Stop<'a>(&'a AtomicBool);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Relaxed);
        }
    }
    let fx = fx("rt-torn");
    let (p1, p2) = (demo_bytes(3 * CHUNK, 21), demo_bytes(3 * CHUNK, 22));
    let node = fx.write(&fx.root, "torn.bin", &p1);
    let path = fx.raw(b"", "torn.bin");
    let v1 = fs::read(&path).unwrap();
    let v2 = seal_with(&ENC, &[0x66; 32], &p2, false);
    assert_eq!(v1.len(), v2.len());
    let stop = AtomicBool::new(false);
    let mut seen = [0usize; 3];
    std::thread::scope(|s| {
        let _stop = Stop(&stop);
        s.spawn(|| {
            let file = fs::File::options().write(true).open(&path).unwrap();
            let mut which = 0;
            while !stop.load(Relaxed) {
                let bytes = if which == 0 { &v2 } else { &v1 };
                for (i, piece) in bytes.chunks(4096).enumerate() {
                    file.write_all_at(piece, (i * 4096) as u64).unwrap();
                }
                which ^= 1;
                std::thread::sleep(Duration::from_millis(3));
            }
        });
        for _ in 0..300 {
            match fx.read(&node) {
                Ok(out) if out == p1 => seen[0] += 1,
                Ok(out) if out == p2 => seen[1] += 1,
                Ok(_) => panic!("a mixed version opened"),
                Err(e) => {
                    assert!(matches!(e, Error::Io | Error::Open), "{e:?}");
                    seen[2] += 1;
                }
            }
        }
    });
    println!(
        "whole v1 {}, whole v2 {}, refused {}",
        seen[0], seen[1], seen[2]
    );
}

/// FIL-06.3: a folder with more items than the limit is a visible refusal, not a part.
#[test]
fn fil_rt_a_folder_far_larger_than_the_limit_is_a_visible_refusal() {
    let fx = fx("rt-wide");
    let content = fx.content(b"");
    for i in 0..=larsal_folders::limits::MAX_CHILDREN {
        fs::write(content.join(format!("{i:05}.c9r")), b"").unwrap();
    }
    assert_eq!(fx.vault.open_listing(&fx.root).err(), Some(Error::Open));
    let got = fx
        .vault
        .create_file(&fx.root, "new.txt", &mut &b"n"[..], 1, &mut |_, _| true);
    assert!(got.is_err(), "a create beside an unbounded folder: {got:?}");
}

/// The largest regular file below `dir`, by its length; 0 when there is none.
fn largest_file(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|e| match fs::symlink_metadata(e.path()) {
            Ok(m) if m.is_dir() => largest_file(&e.path()),
            Ok(m) if m.is_file() => m.len(),
            _ => 0,
        })
        .max()
        .unwrap_or(0)
}

/// FIL-06.4, FIL-06.13: a stored object of 3 TiB (sparse; a legal shape) is larger than
/// the free space of this disk. Capturing it must be refused with MSG-FOLDER-SPACE before
/// the copy begins, as a write's preflight is, not run until the disk is full. The control
/// lets the capture go on only while no byte is in scratch; at the base it is first asked
/// after the first block is copied, and stops it there. A watchdog revokes the session if
/// a scratch copy passes 256 MiB, and ends the program past 1 GiB.
#[test]
fn fil_rt_a_sparse_object_larger_than_the_free_space_is_refused_before_the_copy() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
    let fx = fx("rt-sparse");
    let raw = fx.raw(b"", "huge.bin");
    let file = fs::File::create(&raw).unwrap();
    file.write_all_at(&seal_with(&ENC, &[0x44; 32], b"", true)[..HEAD], 0)
        .unwrap();
    // A legal shape: the header and 10^8 whole chunks, about 2.98 TiB.
    file.set_len((HEAD + 100_000_000 * SLOT) as u64).unwrap();
    drop(file);
    let row = fx.entry(&fx.root, "huge.bin");
    assert_eq!(row.kind, Kind::File);
    assert_eq!(row.size, Some(100_000_000 * CHUNK as u64));
    let scratch = fx.top.join("stores").join("scratch");
    let done = AtomicBool::new(false);
    let biggest = AtomicU64::new(0);
    let got = std::thread::scope(|s| {
        s.spawn(|| {
            while !done.load(Relaxed) {
                let size = largest_file(&scratch);
                biggest.fetch_max(size, Relaxed);
                if size > 1 << 30 {
                    std::process::abort();
                }
                if size > 256 << 20 {
                    fx.vault.revoke();
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let got = fx
            .vault
            .capture(&row.node, &mut |_, _| {
                let size = largest_file(&scratch);
                biggest.fetch_max(size, Relaxed);
                size == 0
            })
            .map(|s| s.digest());
        done.store(true, Relaxed);
        got
    });
    let biggest = biggest.load(Relaxed);
    assert_eq!(
        got.err(),
        Some(Error::Space),
        "refused before the copy; a scratch copy reached {biggest} bytes"
    );
    assert_eq!(biggest, 0, "bytes copied before the refusal");
}

// ---------------------------------------------------------------- the build

const STORE: &str = include_str!("../src/store.rs");
const SEAM: &str = include_str!("../src/seam.rs");

/// F-1296 (C2R15-01): the seam that skips a device flush exists only in this crate's own
/// test build. Each use in store.rs sits right under `#[cfg(test)]`, and its type lives
/// only in seam.rs's `#[cfg(test)] mod on`. The Verify's mutant (the type moved out, the
/// five attributes dropped) builds and passes every other test; here it is red.
#[test]
fn fil_rt_the_flush_skipping_seam_stays_in_the_test_build() {
    let lines: Vec<&str> = STORE.lines().map(str::trim).collect();
    let uses: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].contains("seam::NoFlush"))
        .collect();
    assert_eq!(uses.len(), 5, "the five uses");
    for i in uses {
        assert_eq!(lines[i - 1], "#[cfg(test)]", "store.rs line {}", i + 1);
    }
    let at = SEAM.find("struct NoFlush").unwrap();
    let module = SEAM.find("#[cfg(test)]\nmod on {").unwrap();
    assert!(module < at, "NoFlush outside the test-only module");
    assert_eq!(SEAM.matches("struct NoFlush").count(), 1);
    assert!(
        !SEAM[module..at].contains("\n}\n"),
        "the module closes before NoFlush"
    );
}
