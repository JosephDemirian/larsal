//! E23-S6 Red team, run 1: two Macs on one folder, played by two processes of this
//! program, each with its own local stores (FIL-06.10, FIL-06.11); a writer killed at
//! random points and the next unlock on the same Mac (FIL-06.7); a lock taken while a
//! tree delete runs (FIL-06.8). The oracle is the same everywhere: no version any writer
//! made is lost (it is in the folder or in a recovery copy), no plaintext reaches a disk,
//! and what a stop leaves is answered. Demo data only.

#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

mod common;

use common::{PASSWORD, fresh, make_folder, secret, tree_holds};
use larsal_folders::{
    Error, Kept, Kind, Node, OpKind, OpState, Outcome, RecoveryItem, Stores, Vault,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

const ROLE: &str = "LARSAL_RT_ROLE";
const MARKER: &[u8; 8] = b"RTplain!";
/// The shared file's clear name: unique, so a clear copy of it on a disk would show
/// (FIL-06-T10, FIL-06-T13).
const NAME: &str = "rt-clear-name-two-macs-41.bin";

/// One writer's content for one round: unique, a whole chunk and a short one, the marker
/// every 512 bytes so a plaintext copy on disk would show.
fn content(writer: u32, round: u32) -> Vec<u8> {
    let head = format!("writer {writer} round {round} ");
    let mut out = vec![b'.'; 40_000];
    for at in (0..out.len() - 8).step_by(512) {
        out[at..at + 8].copy_from_slice(MARKER);
    }
    out[8..8 + head.len()].copy_from_slice(head.as_bytes());
    out
}

/// The killed writer's 4 MB version for one round: `content`'s head, then the marker every
/// 4096 bytes.
fn big(round: u32) -> Vec<u8> {
    let mut v = content(9, round);
    v.resize(4 << 20, b'.');
    for at in (40_000..v.len() - 8).step_by(4096) {
        v[at..at + 8].copy_from_slice(MARKER);
    }
    v
}

/// True when the clear content marker or the clear name is anywhere below `root`.
fn holds_clear(root: &Path) -> bool {
    tree_holds(root, MARKER) || tree_holds(root, NAME.as_bytes())
}

fn child(role: &str, folder: &Path, stores: &Path, out: &Path, writer: u32) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "fil_rt_zz_child_role",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ROLE, role)
        .env("LARSAL_RT_FOLDER", folder)
        .env("LARSAL_RT_STORES", stores)
        .env("LARSAL_RT_OUT", out)
        .env("LARSAL_RT_WRITER", writer.to_string())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap()
}

fn read_all(vault: &Vault, node: &Node) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    vault.read_to(node, &mut out, &mut |_, _| true).map(|_| out)
}

/// Waits for a line of the other writer's, at `said`, that begins with `word`.
fn wait_for(said: &Path, word: &str) {
    let began = Instant::now();
    while !lines(said).iter().any(|l| l[0] == word) {
        assert!(began.elapsed() < Duration::from_secs(120), "no {word} line");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The child side; it does nothing unless the parent started this program with a role.
#[test]
fn fil_rt_zz_child_role() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    let var = |k: &str| std::env::var(k).unwrap();
    let folder = PathBuf::from(var("LARSAL_RT_FOLDER"));
    let writer: u32 = var("LARSAL_RT_WRITER").parse().unwrap();
    let said = PathBuf::from(var("LARSAL_RT_OUT"));
    let mut out = fs::File::create(&said).unwrap();
    let stores = Stores::open(Path::new(&var("LARSAL_RT_STORES"))).unwrap();
    let vault = Vault::unlock(&folder, &secret(PASSWORD), &stores, &mut |_, _| true).unwrap();
    let root = vault.root_dir().unwrap();
    writeln!(out, "unlocked").unwrap();
    if role == "capture-hang" {
        let row = vault.lookup(&root, NAME).unwrap().unwrap();
        let _ = vault.capture(&row.node, &mut |_, _| {
            writeln!(out, "copying").unwrap();
            out.flush().unwrap();
            std::thread::sleep(Duration::from_secs(600));
            true
        });
        return;
    }
    let rounds = if role == "update" { 20 } else { u32::MAX };
    // The two writers' first round is in step: the second replaces the version the first
    // starts from before the first saves.
    let other = said.with_file_name(if writer == 1 { "out-2" } else { "out-1" });
    for round in 0..rounds {
        let in_step = |who: u32| role == "update" && round == 0 && writer == who;
        if in_step(2) {
            wait_for(&other, "start");
        }
        let plain = if role == "kill-me" {
            big(round)
        } else {
            content(writer, round)
        };
        let Some(row) = vault.lookup(&root, NAME).unwrap() else {
            writeln!(out, "missing {round}").unwrap();
            std::thread::sleep(Duration::from_millis(20));
            continue;
        };
        let base = match vault.capture(&row.node, &mut |_, _| true) {
            Ok(s) => s.digest(),
            Err(e) => {
                writeln!(out, "base-error {round} {e:?}").unwrap();
                continue;
            }
        };
        writeln!(out, "start {round}").unwrap();
        out.flush().unwrap();
        if in_step(1) {
            wait_for(&other, "saved");
        }
        match vault.update_file(
            &row.node,
            &base,
            &mut &plain[..],
            plain.len() as u64,
            &mut |_, _| true,
        ) {
            Ok(saved) => writeln!(
                out,
                "saved {round} {:?} {} {}",
                saved.outcome,
                base.hex(),
                saved.digest.hex()
            )
            .unwrap(),
            Err(e) => writeln!(out, "error {round} {e:?} {}", base.hex()).unwrap(),
        }
        out.flush().unwrap();
        if in_step(2) {
            wait_for(&other, "saved");
        }
    }
    writeln!(out, "finished").unwrap();
}

/// What a session can see: the digest of each version that is kept, which is a file of the
/// folder or a base copy that opens in this Mac's recovery store, and the plaintext of each
/// recovery copy that opens. The new copy an update leaves in its writer's own store keeps no
/// version for the folder: it is there whatever became of the version since (C2-10).
struct Seen {
    digests: BTreeSet<String>,
    plain: Vec<Vec<u8>>,
    files: Vec<(String, Vec<u8>)>,
}

fn seen(folder: &Path, stores: &Path) -> Seen {
    let stores = Stores::open(stores).unwrap();
    let vault = Vault::unlock(folder, &secret(PASSWORD), &stores, &mut |_, _| true).unwrap();
    let root = vault.root_dir().unwrap();
    let mut s = Seen {
        digests: BTreeSet::new(),
        plain: Vec::new(),
        files: Vec::new(),
    };
    let mut listing = vault.open_listing(&root).unwrap();
    loop {
        let page = listing.next_page(256).unwrap();
        if page.is_empty() {
            break;
        }
        for row in page {
            assert_eq!(row.kind, Kind::File, "only files here");
            let snap = vault.capture(&row.node, &mut |_, _| true).unwrap();
            s.digests.insert(snap.digest().hex());
            let mut out = Vec::new();
            snap.validate(&mut |_, _| true)
                .unwrap()
                .write_to(&mut out, &mut |_, _| true)
                .unwrap();
            s.files.push((row.name.unwrap().expose().to_owned(), out));
        }
    }
    for item in vault.recovery_items().unwrap() {
        assert!(item.proven, "{item:?}");
        for (which, digest) in [(Kept::Base, item.base), (Kept::New, item.new)] {
            let Some(digest) = digest else { continue };
            if let Ok(snap) = vault.capture_recovery(&item.id, which, &mut |_, _| true) {
                let copy = snap.digest();
                let mut out = Vec::new();
                if snap
                    .validate(&mut |_, _| true)
                    .and_then(|v| v.write_to(&mut out, &mut |_, _| true))
                    .is_ok()
                {
                    if which == Kept::Base && copy == digest {
                        s.digests.insert(digest.hex());
                    }
                    s.plain.push(out);
                }
            }
        }
    }
    s
}

fn lines(out: &Path) -> Vec<Vec<String>> {
    fs::read_to_string(out)
        .unwrap_or_default()
        .lines()
        .map(|l| l.split(' ').map(str::to_owned).collect())
        .collect()
}

/// FIL-06.10, FIL-06.11: two Macs (two processes, each its own stores) update one file
/// twenty times each, at once, each from the version it captured; the first saves its first
/// edit only once the second has replaced that version. Afterwards, from either
/// Mac: every version either writer saved opens in the folder or as the base copy of the
/// update that replaced it; no two updates replaced one version; every update answered
/// Uncertain left its new content in that Mac's recovery copies; every file opens; the name
/// holds a version; and no staging folder is left unless a writer was answered
/// Uncertain. A round that finds the name missing waits 20 ms and skips its update, as
/// FIL-06.11 allows: the other's Keep Both takes the name's node out and puts one back in two
/// steps (write.rs admit_steps and remove_duplicate). The swap window itself, which two
/// processes rarely hit, is tested exactly in src/tests/rt_held.rs.
#[test]
fn fil_rt_two_writers_as_two_macs_lose_no_version() {
    let top = fresh("rt-two-macs");
    let folder = top.join("folder");
    make_folder(&folder, PASSWORD);
    {
        let stores = Stores::open(&top.join("stores-0")).unwrap();
        let vault = Vault::unlock(&folder, &secret(PASSWORD), &stores, &mut |_, _| true).unwrap();
        let root = vault.root_dir().unwrap();
        let first = content(0, 0);
        vault
            .create_file(
                &root,
                NAME,
                &mut &first[..],
                first.len() as u64,
                &mut |_, _| true,
            )
            .unwrap();
    }
    let outs = [top.join("out-1"), top.join("out-2")];
    let mut kids: Vec<Child> = (1..=2u32)
        .map(|w| {
            child(
                "update",
                &folder,
                &top.join(format!("stores-{w}")),
                &outs[w as usize - 1],
                w,
            )
        })
        .collect();
    for kid in &mut kids {
        assert!(kid.wait().unwrap().success(), "a writer failed");
    }
    let one = seen(&folder, &top.join("stores-1"));
    let two = seen(&folder, &top.join("stores-2"));
    let all: BTreeSet<&String> = one.digests.iter().chain(&two.digests).collect();
    let kept_plain: Vec<&Vec<u8>> = one
        .plain
        .iter()
        .chain(&two.plain)
        .chain(one.files.iter().map(|(_, p)| p))
        .collect();
    let mut uncertain = false;
    let mut missing = 0;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut replaced = BTreeSet::new();
    for (w, out) in outs.iter().enumerate() {
        let lines = lines(out);
        assert_eq!(lines.last().map(|l| l[0].as_str()), Some("finished"));
        let first = lines.iter().find(|l| l[0] == "saved");
        assert_eq!(
            first.map(|l| l[2].as_str()),
            Some(["KeptBoth", "Replaced"][w]),
            "writer {}",
            w + 1
        );
        for line in &lines {
            match line[0].as_str() {
                "saved" => {
                    *counts.entry(line[2].clone()).or_default() += 1;
                    assert!(
                        all.contains(&line[4]),
                        "writer {} round {}: {line:?} lost",
                        w + 1,
                        line[1]
                    );
                    assert!(
                        line[2] != "Replaced" || replaced.insert(line[3].clone()),
                        "writer {}: {line:?} replaced a version already replaced",
                        w + 1
                    );
                }
                "missing" => missing += 1,
                "error" => {
                    // A writer told of an error still holds its content; an uncertain end
                    // must also have kept it (FIL-06.6).
                    *counts.entry(line[2].clone()).or_default() += 1;
                    if line[2] == "Uncertain" {
                        uncertain = true;
                        let round: u32 = line[1].parse().unwrap();
                        let plain = content(w as u32 + 1, round);
                        assert!(
                            kept_plain.contains(&&plain),
                            "writer {} round {round}: {line:?}, its content is nowhere",
                            w + 1
                        );
                    }
                }
                _ => {}
            }
        }
    }
    println!(
        "outcomes {counts:?}, files {}, rounds that found the name missing {missing}",
        one.files.len()
    );
    assert!(
        uncertain || one.files.iter().any(|(n, _)| n == NAME),
        "the name holds no version"
    );
    let staging = fs::read_dir(&folder)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".larsal-staging-")
        })
        .count();
    assert!(uncertain || staging == 0, "{staging} staging folders left");
    assert!(!holds_clear(&folder), "plaintext in the folder");
    for w in 0..=2 {
        assert!(
            !holds_clear(&top.join(format!("stores-{w}"))),
            "plaintext in stores-{w}"
        );
    }
    let _ = fs::remove_dir_all(&top);
}

/// A tiny seeded generator, so a failing kill point can be run again.
fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

/// FIL-06.7, F-1274, F-1276, F-1281: a writer (a process of its own, on this Mac's
/// stores) is killed at a random point of an endless run of updates of a 4 MB file, thirty
/// times. After each kill, the next unlock on the same stores: never fails; the file opens
/// whole as one version a writer started, or its record is held and listed, Uncertain;
/// no version is lost; no plaintext is on any disk; and the scratch copies a kill left are
/// counted (they hold ciphertext only).
#[test]
fn fil_rt_a_writer_killed_at_random_points_loses_nothing_and_leaves_no_plaintext() {
    let top = fresh("rt-kill");
    let folder = top.join("folder");
    let stores_path = top.join("stores");
    make_folder(&folder, PASSWORD);
    {
        let stores = Stores::open(&stores_path).unwrap();
        let vault = Vault::unlock(&folder, &secret(PASSWORD), &stores, &mut |_, _| true).unwrap();
        let root = vault.root_dir().unwrap();
        let first = big(u32::MAX);
        vault
            .create_file(
                &root,
                NAME,
                &mut &first[..],
                first.len() as u64,
                &mut |_, _| true,
            )
            .unwrap();
    }
    let mut seed = 0x0236_5e23_5eed_u64;
    let mut held = 0;
    let mut left_scratch = 0;
    let mut staging_left = 0;
    let mut most = 0u32;
    let out = top.join("out");
    // One child that is not killed shows how long a round takes.
    let started = Instant::now();
    let mut kid = child("kill-me", &folder, &stores_path, &out, 9);
    while !lines(&out).iter().any(|l| l[0] == "saved") {
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "no round ended"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let round_time = started.elapsed();
    let _ = kid.kill();
    kid.wait().unwrap();
    for line in lines(&out) {
        if line[0] == "start" {
            most = most.max(line[1].parse().unwrap());
        }
    }
    for kill in 0..30 {
        let wait = Duration::from_micros(next(&mut seed) % (round_time.as_micros() as u64 * 2));
        let mut kid = child("kill-me", &folder, &stores_path, &out, 9);
        std::thread::sleep(wait);
        let _ = kid.kill();
        kid.wait().unwrap();
        for line in lines(&out) {
            if line[0] == "start" {
                most = most.max(line[1].parse().unwrap());
            }
        }
        let stores = Stores::open(&stores_path).unwrap();
        let vault = Vault::unlock(&folder, &secret(PASSWORD), &stores, &mut |_, _| true)
            .unwrap_or_else(|e| panic!("kill {kill} after {wait:?}: the next unlock: {e:?}"));
        let root = vault.root_dir().unwrap();
        let row = vault.lookup(&root, NAME).unwrap();
        let whole = row.as_ref().and_then(|r| read_all(&vault, &r.node).ok());
        let items = vault.recovery_items().unwrap();
        match &whole {
            Some(plain) => {
                // The version names its round in its first bytes; it must be that round's
                // whole content, the first version's or one a writer started.
                let head = String::from_utf8_lossy(&plain[8..40]).into_owned();
                let round = head
                    .split(' ')
                    .nth(3)
                    .and_then(|r| r.parse::<u32>().ok())
                    .unwrap_or_else(|| panic!("kill {kill}: {head:?}"));
                assert!(
                    *plain == big(round) && (round == u32::MAX || round <= most),
                    "kill {kill} after {wait:?}: a version no writer made"
                );
            }
            None => {
                held += 1;
                assert!(
                    vault.records_stopped(),
                    "kill {kill} after {wait:?}: the file is gone and nothing is held"
                );
                assert!(!items.is_empty(), "kill {kill}: nothing listed");
            }
        }
        // FIL-06.7 lets a crash leave staging, and no unlock may remove a staging folder no
        // record names (another Mac's live change looks the same). With nothing held, what
        // is left must hold no node: the one such window is between a staging folder's
        // mkdir and the record save that names it.
        if !vault.records_stopped() {
            staging_left = 0;
            for e in fs::read_dir(&folder).unwrap() {
                let e = e.unwrap();
                if e.file_name()
                    .to_string_lossy()
                    .starts_with(".larsal-staging-")
                {
                    staging_left += 1;
                    assert_eq!(
                        fs::read_dir(e.path()).unwrap().count(),
                        0,
                        "kill {kill} after {wait:?}: staging with nothing held holds a node"
                    );
                }
            }
        }
        assert!(
            !holds_clear(&folder),
            "kill {kill}: plaintext in the folder"
        );
        assert!(
            !holds_clear(&stores_path),
            "kill {kill}: plaintext in the stores"
        );
        left_scratch = fs::read_dir(stores_path.join("scratch")).map_or(0, |d| d.count());
        vault.lock();
    }
    println!(
        "30 kills: {held} held, {left_scratch} scratch folders left, \
         {staging_left} empty staging folders left with nothing held"
    );
    let _ = fs::remove_dir_all(&top);
}

/// FIL-06.4, FIL-06.7: a session killed while it copies a file into scratch leaves that
/// copy (ciphertext only) in the local stores. No later unlock, tidy or lock removes it,
/// and no recovery item lists it: each crash during a read keeps a whole copy of a file on
/// the disk for good, out of the user's sight.
#[test]
fn fil_rt_a_scratch_copy_a_killed_session_left_is_removed_by_the_next_session() {
    let top = fresh("rt-scratch-left");
    let folder = top.join("folder");
    let stores_path = top.join("stores");
    make_folder(&folder, PASSWORD);
    {
        let stores = Stores::open(&stores_path).unwrap();
        let vault = Vault::unlock(&folder, &secret(PASSWORD), &stores, &mut |_, _| true).unwrap();
        let root = vault.root_dir().unwrap();
        let mut plain = content(7, 0);
        plain.resize(3 << 20, b'.');
        vault
            .create_file(
                &root,
                NAME,
                &mut &plain[..],
                plain.len() as u64,
                &mut |_, _| true,
            )
            .unwrap();
    }
    let out = top.join("out");
    let mut kid = child("capture-hang", &folder, &stores_path, &out, 7);
    let started = Instant::now();
    while !lines(&out).iter().any(|l| l[0] == "copying") {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the capture never began"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let _ = kid.kill();
    kid.wait().unwrap();
    let left = || fs::read_dir(stores_path.join("scratch")).unwrap().count();
    assert!(left() > 0, "the kill left no scratch copy");
    assert!(!holds_clear(&stores_path), "plaintext in scratch");
    let stores = Stores::open(&stores_path).unwrap();
    let vault = Vault::unlock(&folder, &secret(PASSWORD), &stores, &mut |_, _| true).unwrap();
    let listed = vault.recovery_items().unwrap().len();
    let tidied = vault.tidy();
    vault.lock();
    drop(vault);
    assert_eq!(
        left(),
        0,
        "scratch left after an unlock, a tidy ({tidied:?}) and a lock; {listed} items listed"
    );
}

/// FIL-06.8: a lock taken from another thread at a random point of a tree delete of
/// thirty files, ten times, each point drawn from the time a whole delete took just before
/// (C1-08). Each file afterwards opens whole or is gone, and then its delete is Done and its
/// copy kept; the delete's answer is Ok or Locked, never Uncertain, since nothing else writes
/// here and so what a stop took can go back (C2-10); nothing outside the tree changes.
#[test]
fn fil_rt_a_lock_during_a_tree_delete_leaves_each_file_whole_or_gone() {
    let mut seed = 0x10c_d31e7e_u64;
    let (mut whole, mut met) = (Duration::ZERO, 0);
    // Round 0 takes no lock: it shows how long a whole delete takes.
    for round in 0..=10 {
        let top = fresh("rt-lock-delete");
        let folder = top.join("folder");
        make_folder(&folder, PASSWORD);
        let stores = Stores::open(&top.join("stores")).unwrap();
        let vault = Vault::unlock(&folder, &secret(PASSWORD), &stores, &mut |_, _| true).unwrap();
        let root = vault.root_dir().unwrap();
        let tree = vault.make_dir(&root, "tree").unwrap();
        for i in 0..30u32 {
            let plain = content(i, round);
            vault
                .create_file(
                    &tree,
                    &format!("f{i}.bin"),
                    &mut &plain[..],
                    plain.len() as u64,
                    &mut |_, _| true,
                )
                .unwrap();
        }
        let keep = content(99, round);
        vault
            .create_file(
                &root,
                NAME,
                &mut &keep[..],
                keep.len() as u64,
                &mut |_, _| true,
            )
            .unwrap();
        if round == 0 {
            let began = Instant::now();
            vault.delete_tree(&tree, &mut |_, _| true).unwrap();
            whole = began.elapsed();
            let _ = fs::remove_dir_all(&top);
            continue;
        }
        let wait = Duration::from_micros(next(&mut seed) % whole.as_micros() as u64);
        let answer = std::thread::scope(|s| {
            let worker = s.spawn(|| vault.delete_tree(&tree, &mut |_, _| true));
            std::thread::sleep(wait);
            vault.lock();
            worker.join().unwrap()
        });
        assert!(
            matches!(answer, Ok(()) | Err(Error::Locked)),
            "round {round} after {wait:?}: {answer:?}"
        );
        drop(vault);
        let again = Vault::unlock(&folder, &secret(PASSWORD), &stores, &mut |_, _| true).unwrap();
        let root = again.root_dir().unwrap();
        let kept = again.lookup(&root, NAME).unwrap().unwrap();
        assert_eq!(read_all(&again, &kept.node).unwrap(), keep, "round {round}");
        let mut gone = 30;
        if let Some(tree) = again.lookup(&root, "tree").unwrap() {
            for i in 0..30u32 {
                if let Some(row) = again.lookup(&tree.node, &format!("f{i}.bin")).unwrap() {
                    gone -= 1;
                    match read_all(&again, &row.node) {
                        Ok(plain) => assert_eq!(plain, content(i, round), "round {round} f{i}"),
                        Err(e) => panic!("round {round} after {wait:?}: f{i} does not open: {e:?}"),
                    }
                }
            }
        }
        let mut deleted = again.recovery_items().unwrap();
        deleted.retain(|i| i.kind == Some(OpKind::Delete) && i.state == Some(OpState::Done));
        assert_eq!(
            (gone, recovery_plain(&again).len() >= gone),
            (deleted.len(), true),
            "round {round} after {wait:?}: a file gone with no finished delete"
        );
        met += usize::from((1..30).contains(&gone));
        assert!(!holds_clear(&folder));
        assert!(!holds_clear(&top.join("stores")));
        drop(again);
        drop(stores);
        let _ = fs::remove_dir_all(&top);
    }
    println!("a whole delete took {whole:?}; {met} of 10 locks met one under way");
    assert!(met > 0, "no lock met the delete");
}

/// The plaintext of every recovery copy that opens.
fn recovery_plain(vault: &Vault) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for item in vault.recovery_items().unwrap() {
        for which in [Kept::Base, Kept::New] {
            if let Ok(snap) = vault.capture_recovery(&item.id, which, &mut |_, _| true) {
                let mut bytes = Vec::new();
                if snap
                    .validate(&mut |_, _| true)
                    .and_then(|v| v.write_to(&mut bytes, &mut |_, _| true))
                    .is_ok()
                {
                    out.push(bytes);
                }
            }
        }
    }
    out
}

/// FIL-06.8, FIL-06.7: a lock taken from another thread at a random point of an update of
/// a 2 MiB file, forty times, each point drawn from the time a whole update took just before
/// (C1-08). Replaced means the new version is there; Locked means the folder is as it was
/// before. No other answer comes: nothing else writes here, so what a stop took can go back
/// (C2-10). No plaintext is on any disk.
#[test]
fn fil_rt_a_lock_during_an_update_leaves_the_old_or_the_new_version_whole() {
    let mut seed = 0x0bad_10c5_u64;
    let (mut whole, mut met) = (Duration::ZERO, 0);
    // Round 0 takes no lock: it shows how long a whole update takes.
    for round in 0..=40u32 {
        let top = fresh("rt-lock-update");
        let folder = top.join("folder");
        make_folder(&folder, PASSWORD);
        let stores = Stores::open(&top.join("stores")).unwrap();
        let vault = Vault::unlock(&folder, &secret(PASSWORD), &stores, &mut |_, _| true).unwrap();
        let root = vault.root_dir().unwrap();
        let sized = |w: u32| {
            let mut v = content(w, round);
            v.resize(2 << 20, b'.');
            v
        };
        let (old, new) = (sized(1), sized(2));
        let node = vault
            .create_file(&root, NAME, &mut &old[..], old.len() as u64, &mut |_, _| {
                true
            })
            .unwrap();
        let base = vault.capture(&node, &mut |_, _| true).unwrap().digest();
        let began = Instant::now();
        let wait = match round {
            0 => Duration::ZERO,
            _ => Duration::from_micros(next(&mut seed) % whole.as_micros() as u64),
        };
        let answer = std::thread::scope(|s| {
            let worker = s.spawn(|| {
                vault
                    .update_file(
                        &node,
                        &base,
                        &mut &new[..],
                        new.len() as u64,
                        &mut |_, _| true,
                    )
                    .map(|saved| saved.outcome)
            });
            if round == 0 {
                let saved = worker.join().unwrap();
                whole = began.elapsed();
                return saved;
            }
            std::thread::sleep(wait);
            vault.lock();
            worker.join().unwrap()
        });
        drop(vault);
        let again = Vault::unlock(&folder, &secret(PASSWORD), &stores, &mut |_, _| true).unwrap();
        // Stopped with its new version staged: the lock met the steps that change the folder.
        let stopped = |i: &RecoveryItem| i.state == Some(OpState::Aborted) && i.new.is_some();
        met += usize::from(again.recovery_items().unwrap().iter().any(stopped));
        let root = again.root_dir().unwrap();
        let now = again
            .lookup(&root, NAME)
            .unwrap()
            .and_then(|r| read_all(&again, &r.node).ok());
        let what = |p: &Option<Vec<u8>>| match p {
            Some(p) if *p == old => "old",
            Some(p) if *p == new => "new",
            Some(_) => "a version no one wrote",
            None => "nothing",
        };
        let said = format!(
            "round {round} after {wait:?}: {answer:?}, then {}",
            what(&now)
        );
        match answer {
            Ok(Outcome::Replaced) => assert_eq!(now.as_ref(), Some(&new), "{said}"),
            Err(Error::Locked) => assert_eq!(now.as_ref(), Some(&old), "{said}"),
            _ => panic!("{said}"),
        }
        assert!(!holds_clear(&folder), "{said}: plaintext in the folder");
        assert!(
            !holds_clear(&top.join("stores")),
            "{said}: plaintext in the stores"
        );
        drop(again);
        drop(stores);
        let _ = fs::remove_dir_all(&top);
    }
    println!("a whole update took {whole:?}; {met} of 40 locks met its last steps");
    assert!(met > 0, "no lock met the update's last steps");
}
