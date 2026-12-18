//! C1R7-01 (A): from a revoke to the call's return, a call does only the store call in
//! hand and then its stop's cleanup. By construction every store call goes through the
//! store module, forward work asks the lock before each, and the cleanup of (a) to (d)
//! has its own calls, which ask nothing. These tests drive every lock point of the crate
//! with a revoke from a seam just before it, and look at every event to the return.
//!
//! C1R8-01, C1R8-03 (round 9): each change commits at its Done record, and up to it a
//! stop puts back every change, last first. The sweep decides each stop's end state
//! itself, by the bytes on disk: it never asks the product what it did.

use super::common::{
    CHUNK, CLAIMS, ENC, HEADER, KeySettings, MAC, PASSWORD, deflated, demo_bytes, dir_path, fresh,
    jws, key_file, make_folder_with, raw_name, seal_plain, secret, sha256_hex,
};
use super::{Fx, REVOKE_FIRST, SWAP_UNSUPPORTED, WORK_AFTER, fx};
use crate::keys::MasterKeys;
use crate::recovery::{Journal, read_journal};
use crate::seam::{self, Ev, Mode, OFF_THREAD, Point};
use crate::store::{Fwd, Op};
use crate::{Digest, Error, Kept, Kind, Node, OpKind, OpState, Opened, Vault};
use larsal_crypto::secret::SecretBytes;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::panic::Location;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// The sources a lock point or a cleanup call can sit in, by file name.
const SOURCES: &[(&str, &str)] = &[
    ("write.rs", include_str!("../write.rs")),
    ("vault.rs", include_str!("../vault.rs")),
    ("read.rs", include_str!("../read.rs")),
    ("recovery.rs", include_str!("../recovery.rs")),
    ("budget.rs", include_str!("../budget.rs")),
    ("stores.rs", include_str!("../stores.rs")),
    ("content.rs", include_str!("../content.rs")),
    ("store.rs", include_str!("../store.rs")),
];

fn short(file: &str) -> &str {
    file.rsplit('/').next().unwrap_or(file)
}

fn source(file: &str) -> &'static str {
    SOURCES
        .iter()
        .find(|(name, _)| *name == short(file))
        .unwrap_or_else(|| panic!("no source for {file}"))
        .1
}

/// A file's lines that are code, with their 1-based numbers: comment lines left out.
fn code_lines(text: &str) -> impl Iterator<Item = (u32, &str)> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//"))
        .map(|(i, l)| (u32::try_from(i + 1).unwrap(), l))
}

fn place(at: &Location<'_>) -> String {
    format!("{}:{}", short(at.file()), at.line())
}

/// The named function a call site is in.
fn enclosing(at: &Location<'_>) -> String {
    enclosing_line(at.file(), at.line())
}

/// The named function line `line` of `file` is in.
fn enclosing_line(file: &str, line: u32) -> String {
    let lines: Vec<&str> = source(file).lines().collect();
    let mut i = usize::try_from(line).unwrap();
    while i > 0 {
        i -= 1;
        let t = lines[i].trim_start();
        let t = t
            .strip_prefix("pub(crate) ")
            .or_else(|| t.strip_prefix("pub "))
            .unwrap_or(t);
        if let Some(rest) = t.strip_prefix("fn ") {
            return rest
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .unwrap()
                .to_owned();
        }
    }
    panic!("no function above {file}:{line}");
}

/// The cleanup a stopped call may do, C1R7-01 (a) to (d): each kind of call, with the
/// stop kinds that may make it (the function each is made from). (a), closing the handles
/// the call holds, makes no store call; (e), the free, and (f), an OS call already issued,
/// make none after the revoke either. C1R8-01: the put-back list's runner (`back_one`)
/// puts back each change by the exact inverse of its step, the swap back included.
const CLEANUP: &[(&str, Op, &[&str])] = &[
    (
        "remove",
        Op::Remove,
        &[
            // (b): a record's copies, journal and journal scratch (`remove_own`); staging;
            // the scratch copy; an inner file a put back emptied out of a home (R2).
            "remove_own",
            "close_staging",
            "scratch_copy",
            "empty_in_place",
            "unpublish",
        ],
    ),
    (
        "rmdir",
        Op::Rmdir,
        &[
            "drop_incomplete",
            "close_staging",
            "scratch_copy",
            "remove_content_dir",
            "empty_in_place",
            "unpublish",
        ],
    ),
    (
        "rename back",
        Op::Rename,
        // (c): a change the call made, put back by the exact inverse of its step (a swap
        // back included), each through the cleanup step (R1); R2's inner files out of a
        // home and back; R3's node given back to the folder.
        &["unpublish", "back_one", "empty_in_place", "give_back"],
    ),
    (
        "sync",
        Op::Sync,
        // (b), (c): the folder that cleanup changed.
        &[
            "back_one",
            "empty_in_place",
            "give_back",
            "remove_content_dir",
        ],
    ),
    (
        "listing",
        Op::Read,
        // R1: the cleanup step's proof of a folder's whole listing, right before it acts.
        &[
            "drop_incomplete",
            "close_staging",
            "scratch_copy",
            "unpublish",
            "remove_content_dir",
            "empty_in_place",
        ],
    ),
    // (d): the one Aborted journal.
    ("seal", Op::Journal, &["seal"]),
];

fn demo_keys() -> MasterKeys {
    MasterKeys::new(
        SecretBytes::new(ENC.to_vec()),
        SecretBytes::new(MAC.to_vec()),
    )
    .unwrap()
}

fn recovery_dir(fx: &Fx) -> PathBuf {
    fx.stores_path
        .join("recovery")
        .join(demo_keys().store_id().unwrap())
}

fn records(fx: &Fx) -> BTreeSet<String> {
    std::fs::read_dir(recovery_dir(fx))
        .map(|dir| {
            dir.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with("op-"))
                .collect()
        })
        .unwrap_or_default()
}

/// A record's journal as it is on disk before any unlock, proven with the demo keys.
fn on_disk(fx: &Fx, id: &str) -> Option<Journal> {
    let dir = std::fs::File::open(recovery_dir(fx).join(id)).ok()?;
    read_journal(&demo_keys(), &dir, id, Fwd::setup())
        .ok()
        .flatten()
}

fn stagings(fx: &Fx) -> BTreeSet<String> {
    std::fs::read_dir(&fx.path)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".larsal-staging-"))
        .collect()
}

fn scratch_empty(fx: &Fx) -> bool {
    std::fs::read_dir(fx.stores_path.join("scratch")).map_or(true, |mut d| d.next().is_none())
}

/// The folder as its user sees it: every path, with a file's plaintext digest.
fn view(fx: &Fx) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut todo = vec![(String::new(), fx.root())];
    while let Some((path, dir)) = todo.pop() {
        for row in fx.rows(&dir) {
            let name = row
                .name
                .as_ref()
                .map_or_else(|| "?".to_owned(), |n| n.expose().to_owned());
            let at = format!("{path}/{name}");
            if row.kind == Kind::Dir {
                out.insert(at.clone(), "folder".to_owned());
                todo.push((at, row.node));
            } else {
                // A name that does not read is part of what the user sees (a crash can
                // leave one; the byte check compares the raw files).
                let mut bytes = Vec::new();
                let seen = match fx.vault.read_to(&row.node, &mut bytes, &mut go()) {
                    Ok(_) => sha256_hex(&bytes),
                    Err(e) => format!("does not read: {e:?}"),
                };
                out.insert(at, seen);
            }
        }
    }
    out
}

fn top_raw(fx: &Fx, name: &str) -> PathBuf {
    fx.path
        .join(dir_path(&ENC, &MAC, b""))
        .join(raw_name(&ENC, &MAC, b"", name))
}

fn go() -> impl FnMut(crate::Phase, u64) -> bool {
    |_, _| true
}

/// Three chunks of plaintext.
const LEN: usize = 2 * CHUNK + 1_000;

fn plain(seed: u8) -> Vec<u8> {
    demo_bytes(LEN, seed)
}

fn long_name() -> String {
    format!("{}.bin", "l".repeat(226))
}

/// What a call needs, made before it on the same folder.
#[derive(Default)]
struct Ctx {
    nodes: Vec<Node>,
    base: Option<Digest>,
    raw: Vec<u8>,
    id: String,
    kept: (Option<Digest>, Option<Digest>),
    opened: Option<Opened>,
    /// The folder and its stores, for a call that unlocks again.
    paths: Option<(PathBuf, PathBuf)>,
    /// The ledger's lock file, held from a second handle during the call (C1R8-10, C7).
    held: Option<std::fs::File>,
}

/// What a case's hook changed, read by the hook right after its own change (C6 (a)): each
/// key of [`raw`] with its entry then, `None` for a node that went (with all below it).
type Changes = Vec<(String, Option<String>)>;

/// A case's hook: the named point it runs at, and its change.
type Hook = (&'static str, fn(&Paths) -> Changes);

/// Where a hook finds the folder and the recovery store.
#[derive(Clone)]
struct Paths {
    vault: PathBuf,
    recovery: PathBuf,
}

/// What a case's stops must show (C1R8-01, C1R8-03): the test decides the end state
/// itself, never asking the product.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    /// One record at most, and every stop comes before its commit (the Done record): the
    /// folder and the records that were there are byte for byte as before, a new record
    /// is Aborted on disk, and the next unlock changes no byte.
    U,
    /// The unlock's resume of crash records, asking before each: the next unlock ends
    /// them all as the whole run does.
    R,
    /// A run of calls, one record per item: items done before the revoke stay done, the
    /// one in hand is U.
    Tree,
}

struct Case {
    name: &'static str,
    setup: fn(&mut Fx) -> Ctx,
    call: fn(&Vault, &Ctx) -> Result<(), Error>,
    /// One record at most: a stop ends it Aborted with the folder as before. A tree delete
    /// makes one record per item.
    class: Class,
    /// The seams the call needs on this thread, set just before it.
    arm: fn(),
    /// Another writer's change, at the first time a named point comes.
    hook: Option<Hook>,
    /// The whole run's answer.
    whole: Result<(), Error>,
    /// The shortening threshold of the case's folder, when not the usual one.
    threshold: Option<&'static str>,
}

fn case(
    name: &'static str,
    setup: fn(&mut Fx) -> Ctx,
    call: fn(&Vault, &Ctx) -> Result<(), Error>,
) -> Case {
    Case {
        name,
        setup,
        call,
        class: Class::U,
        arm: || {},
        hook: None,
        whole: Ok(()),
        threshold: None,
    }
}

/// The seams a case set, back to their rest.
fn disarm() {
    SWAP_UNSUPPORTED.with(|s| s.set(false));
    seam::clear();
}

/// A case's folder: the usual one, or one with another shortening threshold.
fn fx_for(case: &Case, tag: &str) -> Fx {
    let Some(threshold) = case.threshold else {
        return fx(tag);
    };
    let top = fresh(tag);
    let path = top.join("folder");
    let stores_path = top.join("stores");
    make_folder_with(
        &path,
        &key_file(PASSWORD, &KeySettings::default()),
        &jws(&ENC, &MAC, HEADER, &CLAIMS.replace("220", threshold)),
    );
    let stores = crate::Stores::open(&stores_path).unwrap();
    let vault = Vault::unlock(&path, &secret(PASSWORD), &stores, &mut go()).unwrap();
    Fx {
        _guard: super::TopGuard(top.clone()),
        top,
        path,
        stores_path,
        stores,
        vault,
    }
}

fn paths(fx: &Fx) -> Paths {
    Paths {
        vault: fx.path.clone(),
        recovery: recovery_dir(fx),
    }
}

fn top(fx: &mut Fx) -> Ctx {
    Ctx {
        nodes: vec![fx.root()],
        ..Ctx::default()
    }
}

fn three_files(fx: &mut Fx) -> Ctx {
    let root = fx.root();
    for i in 0..3u8 {
        fx.write(&root, &format!("t{i}.bin"), &demo_bytes(100, i));
    }
    Ctx {
        nodes: vec![root],
        ..Ctx::default()
    }
}

fn one_file(fx: &mut Fx) -> Ctx {
    named_file(fx, "u.bin")
}

/// `u.bin` whose base the call holds, with another writer's version at its name since,
/// one that sorts above any version the call makes, so every run takes one path.
fn changed_file(fx: &mut Fx) -> Ctx {
    let ctx = one_file(fx);
    std::fs::write(top_raw(fx, "u.bin"), sorted("ffff")).unwrap();
    ctx
}

/// The one content folder that holds nothing but its backup: an empty folder's.
fn only_backup(vault: &std::path::Path) -> PathBuf {
    let mut found = Vec::new();
    for first in std::fs::read_dir(vault.join("d")).unwrap().flatten() {
        for second in std::fs::read_dir(first.path()).unwrap().flatten() {
            let names: Vec<_> = std::fs::read_dir(second.path())
                .unwrap()
                .flatten()
                .map(|e| e.file_name())
                .collect();
            if names == [crate::names::BACKUP] {
                found.push(second.path());
            }
        }
    }
    assert_eq!(found.len(), 1, "one empty folder's content: {found:?}");
    found.remove(0)
}

fn named_file(fx: &mut Fx, name: &str) -> Ctx {
    let root = fx.root();
    let node = fx.write(&root, name, &plain(2));
    let base = fx.digest(&node);
    Ctx {
        nodes: vec![root, node],
        base: Some(base),
        ..Ctx::default()
    }
}

/// A file updated once: a Done record with both copies.
fn one_record(fx: &mut Fx) -> Ctx {
    let mut ctx = one_file(fx);
    let data = plain(3);
    fx.vault
        .update_file(
            &ctx.nodes[1],
            &ctx.base.unwrap(),
            &mut &data[..],
            data.len() as u64,
            &mut go(),
        )
        .unwrap();
    let item = fx
        .vault
        .recovery_items()
        .unwrap()
        .into_iter()
        .find(|i| i.kind == Some(OpKind::Update))
        .unwrap();
    ctx.id = item.id;
    ctx.kept = (item.base, item.new);
    ctx
}

fn admit_raw(v: &Vault, parent: &Node, name: &str, raw: &[u8]) -> Result<(), Error> {
    v.admit_version(parent, name, &mut &raw[..], raw.len() as u64, &mut go())
        .map(drop)
}

/// A sealed version at the name, and another whose digest is below (or above) it.
fn versions(below: bool) -> (Vec<u8>, Vec<u8>) {
    let first = seal_plain(&ENC, &plain(5));
    for seed in 10u8..=250 {
        let raw = seal_plain(&ENC, &plain(seed));
        if (sha256_hex(&raw) < sha256_hex(&first)) == below {
            return (first, raw);
        }
    }
    panic!("no seed gives that order");
}

fn admitted(fx: &mut Fx, below: bool) -> Ctx {
    admitted_as(fx, below, "x.bin")
}

fn admitted_as(fx: &mut Fx, below: bool, name: &str) -> Ctx {
    let (first, then) = versions(below);
    let root = fx.root();
    admit_raw(&fx.vault, &root, name, &first).unwrap();
    Ctx {
        nodes: vec![root],
        raw: then,
        ..Ctx::default()
    }
}

/// A sealed version whose digest begins with `prefix`: another writer's, which sorts
/// below (`0000`) or above (`ffff`) any version the call makes, whatever its random
/// nonces (C1 (3)).
fn sorted(prefix: &'static str) -> Vec<u8> {
    use std::sync::OnceLock;
    static LOW: OnceLock<Vec<u8>> = OnceLock::new();
    static HIGH: OnceLock<Vec<u8>> = OnceLock::new();
    let cell = if prefix == "0000" { &LOW } else { &HIGH };
    cell.get_or_init(|| {
        for seed in 0u8..=255 {
            for len in 1..=1024usize {
                let raw = seal_plain(&ENC, &demo_bytes(len, seed));
                if sha256_hex(&raw).starts_with(prefix) {
                    return raw;
                }
            }
        }
        panic!("no version with the digest prefix {prefix}");
    })
    .clone()
}

/// The raw path of a top-level name, and of its object: itself, or a shortened home's
/// contents.
fn top_object(vault: &std::path::Path, name: &str, short: bool) -> PathBuf {
    let stored = raw_name(&ENC, &MAC, b"", name);
    let dir = vault.join(dir_path(&ENC, &MAC, b""));
    if short {
        dir.join(deflated(&stored)).join("contents.c9r")
    } else {
        dir.join(stored)
    }
}

fn key_of(p: &Paths, path: &std::path::Path) -> String {
    format!("v/{}", path.strip_prefix(&p.vault).unwrap().display())
}

/// Another writer's version at a top-level name, as a hook writes it: its key and entry
/// right after the write.
fn plant_at(p: &Paths, name: &str, short: bool, bytes: &[u8]) -> Changes {
    let at = top_object(&p.vault, name, short);
    std::fs::write(&at, bytes).unwrap();
    vec![(key_of(p, &at), Some(entry_of(&at)))]
}

/// Every first-level folder name the content tree can have (32 × 32), each planted empty
/// where none is, before a new folder (C6 (f)): a stop of the new folder must leave each.
fn every_first_level(fx: &mut Fx) -> Ctx {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let d = fx.path.join("d");
    for a in A {
        for b in A {
            let _ = std::fs::create_dir(d.join(format!("{}{}", char::from(*a), char::from(*b))));
        }
    }
    Ctx {
        nodes: vec![fx.root()],
        ..Ctx::default()
    }
}

/// The ledger's lock file, held from a second handle (C7).
fn ledger_held(fx: &mut Fx) -> Ctx {
    let dir = fx
        .stores_path
        .join("ledger")
        .join(demo_keys().store_id().unwrap());
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("ledger.lock"))
        .unwrap();
    lock.lock().unwrap();
    Ctx {
        nodes: vec![fx.root()],
        held: Some(lock),
        ..Ctx::default()
    }
}

/// A record a crash left at `point` in `call`, for the resume cases (class R).
fn crashed_in(fx: &mut Fx, point: &'static str, call: fn(&mut Fx)) -> Ctx {
    seam::crash_at(point);
    call(fx);
    seam::clear();
    Ctx {
        paths: Some((fx.path.clone(), fx.stores_path.clone())),
        ..Ctx::default()
    }
}

fn update_once(fx: &mut Fx) {
    let ctx = one_file(fx);
    let data = plain(3);
    let _ = fx.vault.update_file(
        &ctx.nodes[1],
        &ctx.base.unwrap(),
        &mut &data[..],
        LEN as u64,
        &mut go(),
    );
}

/// The staging folder a crash left, and the raw object of `u.bin`.
fn staging_of(fx: &Fx) -> PathBuf {
    let name = stagings(fx).into_iter().next().expect("a staging folder");
    fx.path.join(name)
}

/// An update a crash stopped after its old version was proven and taken into staging
/// (Published), then the renames a lock's put back makes, by hand, cut by a crash after
/// `steps` of them (C4): 0, the Swap undone whole (STAGED holds the new version again);
/// 1, the first of the three renames (STAGED to ASIDE); 2, the second (the name to
/// STAGED). No forward path makes these states.
fn put_back_cut(fx: &mut Fx, steps: usize) -> Ctx {
    let ctx = crashed_in(fx, "update.after_old_removed", update_once);
    let (staging, name) = (staging_of(fx), top_object(&fx.path, "u.bin", false));
    let (staged, aside) = (staging.join("new"), staging.join("node"));
    match steps {
        0 => {
            let swap = staging.join("swap");
            std::fs::rename(&name, &swap).unwrap();
            std::fs::rename(&staged, &name).unwrap();
            std::fs::rename(&swap, &staged).unwrap();
        }
        1 => std::fs::rename(&staged, &aside).unwrap(),
        _ => {
            std::fs::rename(&staged, &aside).unwrap();
            std::fs::rename(&name, &staged).unwrap();
        }
    }
    ctx
}

/// A new folder whose step after its publish failed, cut by a crash right after the
/// stop's seal (R4, round 10): an Aborted record with its staging folder and the published
/// node, which the next unlock holds as it is (U1, round 12: no roll back). A failure, not
/// a lock, so the vault stays open for the sweep's look. The seam holds one plan at a time:
/// the crash is planned from the hook once the failure has fired.
fn sealed_new_folder(fx: &mut Fx) -> Ctx {
    seam::fail_at("mkdir.after_link", Error::Io);
    seam::at_every_point(|now| {
        if now == "stop.after_seal" {
            seam::crash_at("stop.after_seal");
        }
    });
    let _ = fx.vault.make_dir(&fx.root(), "d");
    seam::clear();
    Ctx {
        paths: Some((fx.path.clone(), fx.stores_path.clone())),
        ..Ctx::default()
    }
}

/// A folder delete whose step after its node was set aside failed, cut by a crash right
/// after the stop's seal (S4 (c), round 11): an Aborted record with the folder's node in
/// staging, which the next unlock gives back to its own name only as its DIR_FILE proves
/// it the record's (U2, round 12). A failure, not a lock, so the vault stays open for the sweep's look.
fn sealed_folder_delete(fx: &mut Fx) -> Ctx {
    let d = fx.vault.make_dir(&fx.root(), "empty").unwrap();
    seam::fail_at("rmdir.after_aside", Error::Io);
    seam::at_every_point(|now| {
        if now == "stop.after_seal" {
            seam::crash_at("stop.after_seal");
        }
    });
    let _ = fx.vault.delete_dir(&d, &mut |_, _| true);
    seam::clear();
    Ctx {
        paths: Some((fx.path.clone(), fx.stores_path.clone())),
        ..Ctx::default()
    }
}

fn unlock_again(c: &Ctx) -> Result<(), Error> {
    let (path, stores) = c.paths.as_ref().unwrap();
    let stores = crate::Stores::open(stores).unwrap();
    Vault::unlock(path, &secret(PASSWORD), &stores, &mut go()).map(drop)
}

fn update_call(v: &Vault, c: &Ctx) -> Result<(), Error> {
    let data = plain(3);
    v.update_file(
        &c.nodes[1],
        &c.base.unwrap(),
        &mut &data[..],
        LEN as u64,
        &mut go(),
    )
    .map(drop)
}

fn resume(name: &'static str, setup: fn(&mut Fx) -> Ctx) -> Case {
    Case {
        class: Class::R,
        ..case(name, setup, |_, c| unlock_again(c))
    }
}

fn cases() -> Vec<Case> {
    vec![
        case("create", top, |v, c| {
            let data = plain(1);
            v.create_file(
                &c.nodes[0],
                "new.bin",
                &mut &data[..],
                LEN as u64,
                &mut go(),
            )
            .map(drop)
        }),
        case("create shortened", top, |v, c| {
            let data = plain(1);
            v.create_file(
                &c.nodes[0],
                &long_name(),
                &mut &data[..],
                LEN as u64,
                &mut go(),
            )
            .map(drop)
        }),
        // C1R8-01 (d): the Swap and its put back; what came out goes after Done.
        case("update", one_file, update_call),
        // The three renames on a volume without the swap call, each put back.
        Case {
            arm: || {
                SWAP_UNSUPPORTED.with(|s| s.set(true));
                seam::fail_at("update.swap", Error::Io);
            },
            ..case("update without the swap call", one_file, update_call)
        },
        // The swap fails, and the probe asks whether the volume has the call.
        Case {
            arm: || seam::fail_at("update.swap", Error::Io),
            whole: Err(Error::Io),
            ..case("update whose swap fails", one_file, update_call)
        },
        // Another writer's version at the name, the same as a kept copy: what came out is
        // taken into staging, and goes after Done.
        // X sorts above any version the call makes (its digest begins ffff), so the path
        // does not hang on the new version's random nonces: X is published at its kept
        // name, found there, and is the same.
        Case {
            hook: Some(("update.swap", |p| {
                plant_at(p, "x.bin", false, &sorted("ffff"))
            })),
            ..case(
                "update over a version the same as a kept copy",
                |fx| {
                    let root = fx.root();
                    let first = seal_plain(&ENC, &plain(5));
                    admit_raw(&fx.vault, &root, "x.bin", &first).unwrap();
                    admit_raw(&fx.vault, &root, "x.bin", &sorted("ffff")).unwrap();
                    let node = fx.find(&root, "x.bin").node;
                    Ctx {
                        base: Some(fx.digest(&node)),
                        nodes: vec![root, node],
                        ..Ctx::default()
                    }
                },
                update_call,
            )
        },
        // C1 (3): an update under a shortened name over another writer's version X,
        // below the new one: the new one moves to its kept name, X is published at the
        // name; every stop puts X back at the name, byte for byte.
        Case {
            hook: Some(("update.swap", |p| {
                plant_at(p, &long_name(), true, &sorted("0000"))
            })),
            ..case(
                "update a shortened name over a version below",
                |fx| named_file(fx, &long_name()),
                update_call,
            )
        },
        // The same, X above, kept beside under a shortened conflict name (a low
        // threshold).
        Case {
            hook: Some(("update.swap", |p| {
                plant_at(p, &long_name(), true, &sorted("ffff"))
            })),
            threshold: Some("40"),
            ..case(
                "update a shortened name over a version above",
                |fx| named_file(fx, &long_name()),
                update_call,
            )
        },
        case(
            "admit new",
            |fx| Ctx {
                raw: seal_plain(&ENC, &plain(4)),
                ..top(fx)
            },
            |v, c| admit_raw(v, &c.nodes[0], "a.bin", &c.raw),
        ),
        case(
            "admit below: the old moves",
            |fx| admitted(fx, true),
            |v, c| admit_raw(v, &c.nodes[0], "x.bin", &c.raw),
        ),
        case(
            "admit above: kept beside",
            |fx| admitted(fx, false),
            |v, c| admit_raw(v, &c.nodes[0], "x.bin", &c.raw),
        ),
        case(
            "admit below under a shortened name",
            |fx| admitted_as(fx, true, &long_name()),
            |v, c| admit_raw(v, &c.nodes[0], &long_name(), &c.raw),
        ),
        case(
            "admit the same again",
            |fx| {
                let mut ctx = admitted(fx, true);
                ctx.raw = versions(true).0;
                ctx
            },
            |v, c| admit_raw(v, &c.nodes[0], "x.bin", &c.raw),
        ),
        case(
            "admit a kept copy again",
            |fx| {
                let ctx = admitted(fx, false);
                admit_raw(&fx.vault, &ctx.nodes[0], "x.bin", &ctx.raw).unwrap();
                ctx
            },
            |v, c| admit_raw(v, &c.nodes[0], "x.bin", &c.raw),
        ),
        // C1R8-01 (d): the duplicate is taken into staging, and goes after Done.
        case(
            "admit over a duplicate",
            |fx| duplicate(fx, "x.bin", false),
            |v, c| admit_raw(v, &c.nodes[0], "x.bin", &c.raw),
        ),
        case(
            "admit over a shortened duplicate",
            |fx| duplicate(fx, &long_name(), true),
            |v, c| admit_raw(v, &c.nodes[0], &long_name(), &c.raw),
        ),
        case("make a folder", top, |v, c| {
            v.make_dir(&c.nodes[0], "d").map(drop)
        }),
        case("make a shortened folder", top, |v, c| {
            v.make_dir(&c.nodes[0], &long_name()).map(drop)
        }),
        // C6 (f), decision 8: a first-level folder this call did not make stays.
        case(
            "make a folder over every first-level folder",
            every_first_level,
            |v, c| v.make_dir(&c.nodes[0], "g").map(drop),
        ),
        case("rename", one_file, |v, c| {
            v.rename(&c.nodes[1], &c.nodes[0], "moved.bin").map(drop)
        }),
        case("rename to a shortened name", one_file, |v, c| {
            v.rename(&c.nodes[1], &c.nodes[0], &long_name()).map(drop)
        }),
        // Three steps with an old home: the OLD rename and its checks.
        case(
            "rename a shortened file",
            |fx| named_file(fx, &long_name()),
            |v, c| v.rename(&c.nodes[1], &c.nodes[0], "moved.bin").map(drop),
        ),
        case(
            "rename a shortened folder to a plain name",
            |fx| {
                let root = fx.root();
                let d = fx.vault.make_dir(&root, &long_name()).unwrap();
                Ctx {
                    nodes: vec![root, d],
                    ..Ctx::default()
                }
            },
            |v, c| v.rename(&c.nodes[1], &c.nodes[0], "plain").map(drop),
        ),
        case(
            "rename a folder to a shortened name",
            |fx| {
                let root = fx.root();
                let d = fx.vault.make_dir(&root, "p").unwrap();
                Ctx {
                    nodes: vec![root, d],
                    ..Ctx::default()
                }
            },
            |v, c| v.rename(&c.nodes[1], &c.nodes[0], &long_name()).map(drop),
        ),
        // A three-step move whose source goes before its second step: its put back (run_back).
        Case {
            hook: Some(("rename.after_partial", |p| {
                let at = top_object(&p.vault, "u.bin", false);
                std::fs::remove_file(&at).unwrap();
                vec![(key_of(p, &at), None)]
            })),
            whole: Err(Error::Changed),
            ..case("rename whose source goes", one_file, |v, c| {
                v.rename(&c.nodes[1], &c.nodes[0], &long_name()).map(drop)
            })
        },
        case(
            "move a folder into another",
            |fx| {
                let root = fx.root();
                let a = fx.vault.make_dir(&root, "a").unwrap();
                let b = fx.vault.make_dir(&root, "b").unwrap();
                let sub = fx.vault.make_dir(&a, "sub").unwrap();
                fx.write(&sub, "in.bin", b"demo");
                Ctx {
                    nodes: vec![root, a, b],
                    ..Ctx::default()
                }
            },
            |v, c| v.rename(&c.nodes[1], &c.nodes[2], "a").map(drop),
        ),
        case("delete a file", one_file, |v, c| {
            v.delete_file(&c.nodes[1], &c.base.unwrap(), &mut |_, _| true)
        }),
        case(
            "delete a shortened file",
            |fx| named_file(fx, &long_name()),
            |v, c| v.delete_file(&c.nodes[1], &c.base.unwrap(), &mut |_, _| true),
        ),
        // C1R8-01 (d): the CONTENT rename, its check and its re-read.
        case(
            "delete a folder",
            |fx| {
                let root = fx.root();
                let d = fx.vault.make_dir(&root, "empty").unwrap();
                Ctx {
                    nodes: vec![root, d],
                    ..Ctx::default()
                }
            },
            |v, c| v.delete_dir(&c.nodes[1], &mut |_, _| true),
        ),
        case(
            "delete a shortened folder",
            |fx| {
                let root = fx.root();
                let d = fx.vault.make_dir(&root, &long_name()).unwrap();
                Ctx {
                    nodes: vec![root, d],
                    ..Ctx::default()
                }
            },
            |v, c| v.delete_dir(&c.nodes[1], &mut |_, _| true),
        ),
        // C1R8-05: the sites no case ran in the first round 9 sweep, each by behaviour.
        // An update whose name holds another version than its base: kept as a conflict
        // (the Admit route, its record saved again, then Done).
        case(
            "update over another writer's version",
            changed_file,
            update_call,
        ),
        // A delete whose name holds another version than its base: Pending, nothing moves.
        Case {
            whole: Err(Error::DeleteConflict),
            ..case(
                "delete a file over another writer's version",
                changed_file,
                |v, c| v.delete_file(&c.nodes[1], &c.base.unwrap(), &mut |_, _| true),
            )
        },
        // Another writer replaces the file after its base is kept: what went aside is not
        // the base, so it goes back and the delete is Pending.
        Case {
            hook: Some(("delete.after_base", |p| {
                plant_at(p, "u.bin", false, &seal_plain(&ENC, &plain(9)))
            })),
            whole: Err(Error::DeleteConflict),
            ..case("delete a file another writer changes", one_file, |v, c| {
                v.delete_file(&c.nodes[1], &c.base.unwrap(), &mut |_, _| true)
            })
        },
        // An item arrives in the folder's content before its node goes aside: the node
        // goes back, and the delete is Pending (dir_conflict).
        Case {
            hook: Some(("rmdir.before_aside", |p| {
                let at = only_backup(&p.vault).join("planted.c9r");
                std::fs::write(&at, b"another writer's item").unwrap();
                vec![(key_of(p, &at), Some(entry_of(&at)))]
            })),
            whole: Err(Error::DeleteConflict),
            ..case(
                "delete a folder that gets an item",
                |fx| {
                    let root = fx.root();
                    let d = fx.vault.make_dir(&root, "empty").unwrap();
                    Ctx {
                        nodes: vec![root, d],
                        ..Ctx::default()
                    }
                },
                |v, c| v.delete_dir(&c.nodes[1], &mut |_, _| true),
            )
        },
        // A folder node whose ID another folder uses: only the node goes, then Done.
        case(
            "delete a folder whose ID another folder uses",
            |fx| {
                let root = fx.root();
                let a = fx.vault.make_dir(&root, "a").unwrap();
                let twin = top_raw(fx, "b");
                std::fs::create_dir(&twin).unwrap();
                std::fs::write(twin.join("dir.c9r"), a.dir_id.clone().unwrap()).unwrap();
                let b = fx.find(&root, "b").node;
                Ctx {
                    nodes: vec![root, b],
                    ..Ctx::default()
                }
            },
            |v, c| v.delete_dir(&c.nodes[1], &mut |_, _| true),
        ),
        // A three-step move of a folder to a plain name whose source goes before its
        // second step: the plain home it made is removed (its put back, run_back), Changed.
        Case {
            hook: Some(("rename.after_partial", |p| {
                let home = top_object(&p.vault, &long_name(), true)
                    .parent()
                    .unwrap()
                    .to_path_buf();
                std::fs::remove_dir_all(&home).unwrap();
                vec![(key_of(p, &home), None)]
            })),
            whole: Err(Error::Changed),
            ..case(
                "rename a shortened folder whose source goes",
                |fx| {
                    let root = fx.root();
                    let d = fx.vault.make_dir(&root, &long_name()).unwrap();
                    Ctx {
                        nodes: vec![root, d],
                        ..Ctx::default()
                    }
                },
                |v, c| v.rename(&c.nodes[1], &c.nodes[0], "plain").map(drop),
            )
        },
        Case {
            class: Class::Tree,
            ..case(
                "delete a tree",
                |fx| {
                    let root = fx.root();
                    let t = fx.vault.make_dir(&root, "t").unwrap();
                    fx.write(&t, "a.bin", b"demo a");
                    let s = fx.vault.make_dir(&t, "s").unwrap();
                    fx.write(&s, "b.bin", b"demo b");
                    Ctx {
                        nodes: vec![root, t],
                        ..Ctx::default()
                    }
                },
                |v, c| v.delete_tree(&c.nodes[1], &mut |_, _| true),
            )
        },
        case("names free", three_files, |v, c| {
            v.names_free(&c.nodes[0], &["n1.bin", "t1.bin"]).map(drop)
        }),
        case("kept name", three_files, |v, c| {
            v.kept_name(&c.nodes[0], "t1.bin").map(drop)
        }),
        case("listing page", three_files, |v, c| {
            v.open_listing(&c.nodes[0])?.next_page(256).map(drop)
        }),
        case("read a file", one_file, |v, c| {
            let mut out = Vec::new();
            v.read_to(&c.nodes[1], &mut out, &mut go()).map(drop)
        }),
        // C1R8-09: Save Out's copy, its sync the commit, asked under the turn.
        case(
            "save a readable copy",
            |fx| Ctx {
                paths: Some((fx.top.join("copy.bin"), fx.top.clone())),
                ..one_file(fx)
            },
            |v, c| {
                let to = &c.paths.as_ref().unwrap().0;
                let _ = std::fs::remove_file(to);
                let mut out = std::fs::File::create_new(to).map_err(|_| Error::Io)?;
                v.capture(&c.nodes[1], &mut go())?
                    .validate(&mut go())?
                    .save_to(&mut out, &mut go())
                    .map(drop)
            },
        ),
        case(
            "read a range",
            |fx| {
                let mut ctx = one_file(fx);
                ctx.opened = Some(
                    fx.vault
                        .capture(&ctx.nodes[1], &mut go())
                        .unwrap()
                        .validate(&mut go())
                        .unwrap()
                        .keep_open(),
                );
                ctx
            },
            |v, c| {
                v.read_range(c.opened.as_ref().unwrap(), 1_000, LEN)
                    .map(drop)
            },
        ),
        case("read a kept copy", one_record, |v, c| {
            v.capture_recovery(&c.id, Kept::Base, &mut go())?
                .validate(&mut go())
                .map(drop)
        }),
        case("recovery listing", one_record, |v, _| {
            v.recovery_items().map(drop)
        }),
        case("recovery discard", one_record, |v, c| {
            v.recovery_discard(&c.id, c.kept.0, c.kept.1)
        }),
        resume("unlock: the resume", |fx| {
            three_left(fx, LEN);
            Ctx {
                paths: Some((fx.path.clone(), fx.stores_path.clone())),
                ..Ctx::default()
            }
        }),
        resume("unlock: an update's resume", |fx| {
            crashed_in(fx, "update.after_swap", update_once)
        }),
        resume("unlock: a delete's resume", |fx| {
            crashed_in(fx, "delete.after_aside", |fx| {
                let ctx = one_file(fx);
                let _ = fx
                    .vault
                    .delete_file(&ctx.nodes[1], &ctx.base.unwrap(), &mut |_, _| true);
            })
        }),
        // U3 (round 12): a shortened file's node aside, resumed to Done: its name file and
        // its version each proven by the record's bytes before the node goes.
        resume("unlock: a shortened file delete's resume", |fx| {
            crashed_in(fx, "delete.after_aside", |fx| {
                let ctx = named_file(fx, &long_name());
                let _ = fx
                    .vault
                    .delete_file(&ctx.nodes[1], &ctx.base.unwrap(), &mut |_, _| true);
            })
        }),
        resume("unlock: a new folder's resume", |fx| {
            crashed_in(fx, "mkdir.after_content", |fx| {
                let _ = fx.vault.make_dir(&fx.root(), "d");
            })
        }),
        // V1 (round 13): a new folder linked at its name before the crash: the resume
        // proves the node there by its DIR_FILE (the record's ID) before it calls it Done.
        resume("unlock: a new folder's resume after its link", |fx| {
            crashed_in(fx, "mkdir.after_link", |fx| {
                let _ = fx.vault.make_dir(&fx.root(), "d");
            })
        }),
        // W1 (round 14): the same under a shortened name: the resume reads the node's
        // name.c9s (it only narrows) and its DIR_FILE (the unique byte).
        resume(
            "unlock: a new folder's resume after its link, a shortened name",
            |fx| {
                crashed_in(fx, "mkdir.after_link", |fx| {
                    let _ = fx.vault.make_dir(&fx.root(), &long_name());
                })
            },
        ),
        resume("unlock: a folder delete's resume", |fx| {
            crashed_in(fx, "rmdir.after_aside", |fx| {
                let d = fx.vault.make_dir(&fx.root(), "empty").unwrap();
                let _ = fx.vault.delete_dir(&d, &mut |_, _| true);
            })
        }),
        resume("unlock: a folder delete's resume after its content", |fx| {
            crashed_in(fx, "rmdir.after_content", |fx| {
                let d = fx.vault.make_dir(&fx.root(), "empty").unwrap();
                let _ = fx.vault.delete_dir(&d, &mut |_, _| true);
            })
        }),
        resume("unlock: a move's resume", |fx| {
            crashed_in(fx, "rename.after_partial", |fx| {
                let ctx = one_file(fx);
                let _ = fx.vault.rename(&ctx.nodes[1], &ctx.nodes[0], &long_name());
            })
        }),
        resume("unlock: a Keep Both's resume", |fx| {
            crashed_in(fx, "admit.after_move_old", |fx| {
                let ctx = admitted(fx, true);
                let _ = admit_raw(&fx.vault, &ctx.nodes[0], "x.bin", &ctx.raw);
            })
        }),
        // C4: a crash inside a lock's put back, before its seal: the next unlock ends the
        // put back, never the edit.
        resume("unlock: a put back cut after the Swap", |fx| {
            put_back_cut(fx, 0)
        }),
        resume("unlock: a put back cut after its first rename", |fx| {
            put_back_cut(fx, 1)
        }),
        resume("unlock: a put back cut after its second rename", |fx| {
            put_back_cut(fx, 2)
        }),
        // U1 (round 12): a stop cut by a crash after its seal; the next unlock holds the
        // Aborted record as it is.
        resume(
            "unlock: a new folder held after its stop's seal",
            sealed_new_folder,
        ),
        // U2 (round 12): a folder node in staging goes back only as its DIR_FILE proves it.
        resume(
            "unlock: a folder delete's give back after its stop's seal",
            sealed_folder_delete,
        ),
        // C1R8-05: the resume's own branches no case ran. A create whose copy was never
        // whole: its copies go and it ends Aborted.
        resume(
            "unlock: a create's resume before its copy was whole",
            |fx| {
                crashed_in(fx, "write.before_sync", |fx| {
                    let data = plain(1);
                    let _ = fx.vault.create_file(
                        &fx.root(),
                        "new.bin",
                        &mut &data[..],
                        LEN as u64,
                        &mut go(),
                    );
                })
            },
        ),
        // A new folder whose home a crash left in staging, made with its DIR_FILE before
        // its publish: the record ends Aborted and the home stays (U1, round 12).
        resume(
            "unlock: a new folder's resume with its home in staging",
            |fx| {
                let ctx = crashed_in(fx, "mkdir.after_content", |fx| {
                    let _ = fx.vault.make_dir(&fx.root(), "d");
                });
                let home = staging_of(fx).join("home");
                std::fs::create_dir(&home).unwrap();
                std::fs::write(
                    home.join("dir.c9r"),
                    b"00000000-0000-4000-8000-000000000000",
                )
                .unwrap();
                ctx
            },
        ),
        // A delete whose aside object is not the version it kept (another writer's, set
        // aside just before the crash): it stays in staging, Pending (U1, round 12).
        resume(
            "unlock: a delete's resume with another version aside",
            |fx| {
                let ctx = crashed_in(fx, "delete.after_aside", |fx| {
                    let ctx = one_file(fx);
                    let _ = fx
                        .vault
                        .delete_file(&ctx.nodes[1], &ctx.base.unwrap(), &mut |_, _| true);
                });
                std::fs::write(staging_of(fx).join("node"), seal_plain(&ENC, &plain(8))).unwrap();
                ctx
            },
        ),
        // A folder delete whose aside node holds another ID (another writer's folder, set
        // aside just before the crash): back at its free name, Aborted.
        resume(
            "unlock: a folder delete's resume with another node aside",
            |fx| {
                let other = fx.vault.make_dir(&fx.root(), "other").unwrap();
                let ctx = crashed_in(fx, "rmdir.after_aside", |fx| {
                    let d = fx.vault.make_dir(&fx.root(), "empty").unwrap();
                    let _ = fx.vault.delete_dir(&d, &mut |_, _| true);
                });
                std::fs::write(
                    staging_of(fx).join("node").join("dir.c9r"),
                    other.dir_id.unwrap(),
                )
                .unwrap();
                ctx
            },
        ),
        case("budget report", top, |v, _| v.budget_report().map(drop)),
        // Both ledger copies there: each is read under the lock.
        case(
            "create with both ledger copies",
            |fx| {
                fx.vault.budget.set_for_tests(&demo_keys(), 1_000).unwrap();
                top(fx)
            },
            |v, c| {
                let data = plain(1);
                v.create_file(&c.nodes[0], "l.bin", &mut &data[..], LEN as u64, &mut go())
                    .map(drop)
            },
        ),
        // C1R8-10, C7: the ledger held from a second handle during a reservation: the
        // wait's check at the top of each try is driven, and the wait ends Busy.
        Case {
            whole: Err(Error::Busy),
            arm: seam::ledger_without_sleep,
            ..case("create while the ledger is held", ledger_held, |v, c| {
                assert!(c.held.is_some(), "the ledger is held for the call");
                let data = plain(1);
                v.create_file(&c.nodes[0], "h.bin", &mut &data[..], LEN as u64, &mut go())
                    .map(drop)
            })
        },
    ]
}

/// A version at the name the same as its kept copy, as another device puts it back, and a
/// version below it to admit (`short`: the name is shortened).
fn duplicate(fx: &mut Fx, name: &str, short: bool) -> Ctx {
    // X at the name, Y below it: X moves to its kept name. Then another device puts X
    // back at the name: the name and its kept copy are one.
    let (x, y) = versions(true);
    let root = fx.root();
    admit_raw(&fx.vault, &root, name, &x).unwrap();
    admit_raw(&fx.vault, &root, name, &y).unwrap();
    std::fs::write(top_object(&fx.path, name, short), &x).unwrap();
    fx.reopen();
    Ctx { raw: y, ..top(fx) }
}

/// What the sweep saw, for its table and its coverage checks.
#[derive(Default)]
struct Seen {
    /// Every lock point a revoke came at (`file:line`), and each gate's creation site.
    driven: BTreeSet<String>,
    /// Per cleanup kind and the function it came from: how many stops made one.
    cleanup: BTreeMap<(&'static str, String), usize>,
    /// Per case: points, stops driven, the longest run between two lock points, the
    /// longest time from a revoke to the return, and the stop with it.
    rows: Vec<String>,
    /// Every store call site that ran forward in a whole run (`file:line`).
    forward: BTreeSet<String>,
    /// Per stop: its kind (the cleanup it made, by kind and function) and the time from
    /// the revoke to the call's return.
    stops: Vec<(String, Duration)>,
}

struct Ends {
    before: BTreeMap<String, String>,
    after: BTreeMap<String, String>,
}

/// One file's entry in [`raw`]: its size and SHA-256.
fn entry_of(path: &std::path::Path) -> String {
    let bytes = std::fs::read(path).unwrap_or_default();
    format!("{} {}", bytes.len(), sha256_hex(&bytes))
}

/// What is on disk, byte for byte (C1R8-03): every path below the vault folder (`v/`) and
/// the recovery store (`r/`), a folder as `dir`, a file as its size and SHA-256. The
/// ledger is not in it: its reservation is never given back (class W).
fn raw(p: &Paths) -> BTreeMap<String, String> {
    fn walk(dir: &std::path::Path, key: &str, out: &mut BTreeMap<String, String>) {
        let Ok(list) = std::fs::read_dir(dir) else {
            return;
        };
        for e in list.flatten() {
            let k = format!("{key}/{}", e.file_name().to_string_lossy());
            let path = e.path();
            if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                out.insert(k.clone(), "dir".to_owned());
                walk(&path, &k, out);
            } else {
                out.insert(k, entry_of(&path));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(&p.vault, "v", &mut out);
    walk(&p.recovery, "r", &mut out);
    out
}

/// `before` with a hook's changes made, as the hook read them right after (C6 (a)).
fn with_changes(
    before: &BTreeMap<String, String>,
    changes: Option<&Changes>,
) -> BTreeMap<String, String> {
    let mut want = before.clone();
    for (k, v) in changes.into_iter().flatten() {
        let below = format!("{k}/");
        want.retain(|key, _| key != k && !key.starts_with(&below));
        if let Some(v) = v {
            want.insert(k.clone(), v.clone());
        }
    }
    want
}

fn part<'a>(map: &'a BTreeMap<String, String>, prefix: &str) -> BTreeMap<&'a str, &'a str> {
    map.iter()
        .filter(|(k, _)| k.starts_with(prefix))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

/// `after` without each first-level folder (`v/d/XX`) that `before` lacks and that holds
/// nothing: a stopped new folder leaves the one its own mkdir made (F-1264, FIL-04.9).
fn but_new_firsts(
    after: BTreeMap<String, String>,
    before: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let empty_new_first = |k: &String| {
        k.len() == "v/d/XX".len()
            && k.starts_with("v/d/")
            && !before.contains_key(k)
            && !after.keys().any(|o| o.starts_with(&format!("{k}/")))
    };
    let gone: Vec<String> = after
        .keys()
        .filter(|k| empty_new_first(k))
        .cloned()
        .collect();
    let mut after = after;
    for k in gone {
        after.remove(&k);
    }
    after
}

/// A case's call on this thread, with its seams and its hook: the answer, the events,
/// and what the hook changed.
fn run(
    case: &Case,
    fx: &Fx,
    ctx: &Ctx,
    points: impl FnMut(Point, &'static Location<'static>) -> bool + 'static,
) -> (Result<(), Error>, Vec<Ev>, Option<Changes>) {
    let hooked: Rc<RefCell<Option<Changes>>> = Rc::default();
    if let Some((at, change)) = case.hook {
        let (h, p) = (Rc::clone(&hooked), paths(fx));
        seam::at_every_point(move |now| {
            if now == at && h.borrow().is_none() {
                let made = change(&p);
                *h.borrow_mut() = Some(made);
            }
        });
    }
    seam::at_points(points);
    (case.arm)();
    seam::record();
    let got = (case.call)(&fx.vault, ctx);
    let events = seam::take_events();
    disarm();
    let changes = hooked.borrow_mut().take();
    (got, events, changes)
}

/// One stop: a fresh folder, the revoke from the seam just before the lock point `site`
/// (its kind and place, as the whole run listed it) comes for the first time (`nth` 0) or
/// the second. By name, not by index: an unlock resumes its records in the order the store
/// lists them, which differs from one folder to the next, so the k-th point of one run
/// need not be the k-th of another. The test decides the end state itself (C1R8-03): class
/// U stops leave the folder and the records that were there byte for byte as before (as
/// the hook left them, when it ran), a new record Aborted on disk, and the next unlock
/// changes no byte.
fn stop_at(
    case: &Case,
    site: &str,
    nth: usize,
    ends: &Ends,
    seen: &mut Seen,
) -> (Duration, String) {
    let mut fx = fx_for(case, "stop");
    let ctx = (case.setup)(&mut fx);
    let p = paths(&fx);
    let before = raw(&p);
    let had = records(&fx);
    let (all, same) = (Rc::new(Cell::new(0usize)), Rc::new(Cell::new(0usize)));
    let revoked_at: Rc<Cell<Option<Instant>>> = Rc::default();
    let (count, mine, mark, want) = (
        Rc::clone(&all),
        Rc::clone(&same),
        Rc::clone(&revoked_at),
        site.to_owned(),
    );
    let (got, events, changes) = run(case, &fx, &ctx, move |point, at| {
        let stop = mark.get().is_none()
            && format!("{point:?} {}", place(at)) == want
            && mine.replace(mine.get() + 1) == nth;
        if stop {
            mark.set(Some(Instant::now()));
        } else if mark.get().is_none() {
            count.set(count.get() + 1);
        }
        stop
    });
    let back = Instant::now();
    drop(ctx);
    let k = all.get();
    let r = events
        .iter()
        .position(|e| e.mode == Mode::Revoke)
        .unwrap_or_else(|| panic!("{}: {site} (its coming {nth}) never came", case.name));
    let rev: Ev = events[r];
    let label = format!(
        "{} stopped at point {k} ({:?} at {})",
        case.name,
        rev.point,
        place(rev.at)
    );
    seen.driven.insert(place(rev.at));
    if let Some(Point::Gate(made)) = rev.point {
        seen.driven.insert(place(made));
    }
    assert_eq!(got, Err(Error::Locked), "{label}: the lock's answer");
    let (mut seals, mut stops) = (0, 0);
    let mut kinds = Vec::new();
    for e in &events[r + 1..] {
        match e.mode {
            Mode::Forward | Mode::Setup => panic!(
                "{label}: a forward {:?} at {} after the revoke",
                e.op,
                place(e.at)
            ),
            Mode::Revoke => panic!("{label}: a second revoke"),
            // The check in hand sees the revoke; any later one means forward work was
            // asked for after the stop, even one the store module refused.
            Mode::Seen => {
                stops += 1;
                assert!(
                    stops == 1,
                    "{label}: forward work asked at {} after the stop",
                    place(e.at)
                );
            }
            Mode::Undo => {
                let op = e.op.unwrap();
                let from = enclosing(e.at);
                let (kind, _, stops) = CLEANUP.iter().find(|(_, o, _)| *o == op).unwrap();
                assert!(
                    stops.contains(&from.as_str()),
                    "{label}: a {kind} from {from} at {} is no cleanup of (a) to (d)",
                    place(e.at)
                );
                *seen.cleanup.entry((kind, from.clone())).or_default() += 1;
                kinds.push(format!("{kind} ({from})"));
                if op == Op::Journal {
                    seals += 1;
                }
            }
        }
    }
    assert!(
        seals <= 1,
        "{label}: {seals} journal records after the stop"
    );
    // Right after the call, before any unlock: the end state, by bytes.
    let made: Vec<String> = records(&fx).difference(&had).cloned().collect();
    let after = but_new_firsts(raw(&p), &before);
    match case.class {
        Class::U => {
            let want = with_changes(&before, changes.as_ref());
            assert_eq!(
                part(&after, "v/"),
                part(&want, "v/"),
                "{label}: the folder, byte for byte as before"
            );
            for (key, entry) in part(&want, "r/") {
                assert_eq!(
                    after.get(key).map(String::as_str),
                    Some(entry),
                    "{label}: {key} of a record that was there, byte for byte"
                );
            }
            assert!(made.len() <= 1, "{label}: {} records", made.len());
            for key in part(&after, "r/").keys() {
                assert!(
                    want.contains_key(*key)
                        || made.iter().any(|id| key
                            .strip_prefix("r/")
                            .is_some_and(|k| k.starts_with(id.as_str()))),
                    "{label}: {key} belongs to no record"
                );
            }
            for id in &made {
                let j = on_disk(&fx, id).unwrap_or_else(|| panic!("{label}: {id} has no journal"));
                assert_eq!(
                    j.state,
                    OpState::Aborted,
                    "{label}: the record a stop keeps, on disk before any unlock"
                );
            }
        }
        Class::Tree => {
            let mut aborted = 0;
            for id in &made {
                let j = on_disk(&fx, id).unwrap_or_else(|| panic!("{label}: {id} has no journal"));
                assert!(
                    matches!(j.state, OpState::Done | OpState::Aborted),
                    "{label}: an item's record is {:?}",
                    j.state
                );
                aborted += usize::from(j.state == OpState::Aborted);
            }
            assert!(aborted <= 1, "{label}: {aborted} items stopped");
        }
        Class::R => {}
    }
    assert!(scratch_empty(&fx), "{label}: scratch left");
    // The next unlock: it changes no byte after a stop (U, Tree), and ends what a crash
    // left as the whole run does (R).
    let snap = raw(&p);
    fx.reopen();
    let stopped = fx.vault.records_stopped();
    if case.class != Class::R {
        assert_eq!(raw(&p), snap, "{label}: the next unlock changed a byte");
    }
    let items = fx.vault.recovery_items().unwrap();
    let mut done = 0;
    for id in &made {
        let item = items
            .iter()
            .find(|i| &i.id == id)
            .unwrap_or_else(|| panic!("{label}: {id} kept but not listed"));
        let state = item.state.unwrap();
        if case.class == Class::U {
            assert_eq!(
                state,
                OpState::Aborted,
                "{label}: {id} after the next unlock"
            );
        }
        done += usize::from(state == OpState::Done);
    }
    for item in &items {
        let state = item.state.unwrap();
        assert!(
            matches!(state, OpState::Done | OpState::Aborted | OpState::Pending),
            "{label}: {} ended {state:?}",
            item.id
        );
    }
    let now = view(&fx);
    match case.class {
        Class::U if changes.is_none() => {
            assert_eq!(&now, &ends.before, "{label}: the folder as before");
        }
        Class::U => {}
        Class::R => assert_eq!(
            &now, &ends.after,
            "{label}: the folder as the whole run left it"
        ),
        Class::Tree => {
            assert!(
                ends.after.keys().all(|k| now.contains_key(k))
                    && now.keys().all(|k| ends.before.contains_key(k)),
                "{label}: the tree between before and after"
            );
            assert_eq!(
                ends.before.len() - now.len(),
                done,
                "{label}: each item done took one name"
            );
        }
    }
    for id in &made {
        let item = items.iter().find(|i| &i.id == id).unwrap();
        assert_eq!(
            fx.vault.recovery_discard(id, item.base, item.new),
            Ok(()),
            "{label}: the discard of {id} with its digests"
        );
    }
    // U1 (round 12): a held record's staging folder stays (a discard drops the record
    // only), and that unlock said Uncertain.
    assert!(
        fx.no_staging_left() || stopped,
        "{label}: staging after the next unlock"
    );
    let _ = std::fs::remove_dir_all(&fx.top);
    let took = revoked_at
        .get()
        .map_or(Duration::ZERO, |t| back.duration_since(t));
    let what = if kinds.is_empty() {
        "none".to_owned()
    } else {
        kinds.join(", ")
    };
    kinds.sort();
    kinds.dedup();
    let kind = if kinds.is_empty() {
        "no cleanup".to_owned()
    } else {
        kinds.join(" + ")
    };
    seen.stops.push((kind, took));
    (took, format!("{} [{what}]", place(rev.at)))
}

/// Per stop kind: how many stops, and the median and longest time from the revoke to
/// the call's return, as measured.
fn stop_kinds(stops: &[(String, Duration)]) -> Vec<String> {
    let mut by: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
    for (kind, took) in stops {
        by.entry(kind.as_str())
            .or_default()
            .push(took.as_secs_f64() * 1e3);
    }
    by.into_iter()
        .map(|(kind, mut t)| {
            t.sort_by(f64::total_cmp);
            format!(
                "{:>4} stops, median {:>7.2} ms, longest {:>7.2} ms (measured): {kind}",
                t.len(),
                t[t.len() / 2],
                t[t.len() - 1]
            )
        })
        .collect()
}

/// One case: its whole run, then a stop at each lock point (each site's first two).
fn sweep(case: &Case, seen: &mut Seen) {
    let mut fx = fx_for(case, "whole");
    let ctx = (case.setup)(&mut fx);
    let before = view(&fx);
    let points: Rc<RefCell<Vec<(String, Instant)>>> = Rc::default();
    let list = Rc::clone(&points);
    let start = Instant::now();
    let (got, events, _) = run(case, &fx, &ctx, move |point, at| {
        list.borrow_mut()
            .push((format!("{point:?} {}", place(at)), Instant::now()));
        false
    });
    let end = Instant::now();
    for e in events {
        if e.mode == Mode::Forward {
            seen.forward.insert(place(e.at));
        }
    }
    drop(ctx);
    assert_eq!(got, case.whole, "{}: the whole run", case.name);
    let after = view(&fx);
    let _ = std::fs::remove_dir_all(&fx.top);
    let points = points.borrow();
    let mut longest = Duration::ZERO;
    let mut last = start;
    for (_, t) in points.iter() {
        longest = longest.max(t.duration_since(last));
        last = *t;
    }
    longest = longest.max(end.duration_since(last));
    let ends = Ends { before, after };
    let mut times: BTreeMap<&str, usize> = BTreeMap::new();
    let (mut stops, mut worst, mut worst_at) = (0, Duration::ZERO, String::new());
    for (site, _) in points.iter() {
        let n = times.entry(site.as_str()).or_default();
        *n += 1;
        if *n > 2 {
            continue;
        }
        let (took, at) = stop_at(case, site, *n - 1, &ends, seen);
        stops += 1;
        if took >= worst {
            worst = took;
            worst_at = at;
        }
    }
    seen.rows.push(format!(
        "{:<28} {:>4} points {:>4} stops; longest run between two lock points {:>7.2} ms; longest revoke to return {:>7.2} ms at {worst_at} (measured)",
        case.name,
        points.len(),
        stops,
        longest.as_secs_f64() * 1e3,
        worst.as_secs_f64() * 1e3,
    ));
}

/// The lock calls of the crate, per file: the guard below counts each in the file's text,
/// and the sweep must drive each call site (C1R7-01 (A)(6)).
const LOCK_CALLS: &[(&str, &str, usize)] = &[
    ("write.rs", "still_allowed()", 11),
    ("write.rs", "entry_allowed()", 7),
    // The fourth: drop_partial's byte compare (U4, round 12).
    ("write.rs", "block_done()", 4),
    ("write.rs", ".gate(", 4),
    ("write.rs", ".pass(", 1),
    // One for every look at a version (`found_at`); the last: a three-step file move's
    // digest, read before its record (V2, round 13).
    ("write.rs", ".digest_of(", 4),
    ("vault.rs", "entry_allowed()", 1),
    ("read.rs", ".gate(", 4),
    ("read.rs", ".pass(", 1),
    ("content.rs", ".pass(", 2),
    ("content.rs", "!revoked.load(", 1),
    ("budget.rs", "fwd.check()", 2),
    ("store.rs", "self.ask(Op::", 17),
];

/// The forward store calls in the code, by `file:line` where their events land (C1R8-05,
/// C6): a call of the store module's forward kind on a line that names `fwd`, or below
/// one that does; a `Removes` call through `st`; and each call of a `#[track_caller]`
/// wrapper that makes one, whose events carry its caller's line. Every line inside the
/// body of a `#[track_caller]` fn is skipped, found by this scan itself (C6 (d)), and so
/// is every line of `Fwd::setup()`, which no session and no lock can reach.
fn forward_sites() -> BTreeSet<String> {
    const CALLS: &[&str] = &[
        ".create(",
        ".write(",
        ".sync(",
        ".rename(",
        ".rename_new(",
        ".swap(",
        ".remove(",
        ".mkdir(",
        ".rmdir(",
        ".names(",
        ".names_by_path(",
        ".next_name(",
        ".read_into(",
        ".read_exact(",
        ".read_all(",
        ".journal(",
        ".drop_record(",
        ".remove_file(",
        ".remove_folder(",
        ".sync_folder(",
    ];
    const REMOVES: &[&str] = &["st.remove_file(", "st.remove_folder(", "st.sync_folder("];
    let forward_line = |lines: &[&str], i: usize| {
        let line = lines[i];
        let above = if i > 0 { lines[i - 1] } else { "" };
        let named =
            line.contains("fwd") || above.trim_end().ends_with("fwd") || above.contains("fwd()");
        (named && !line.contains("Undo") && CALLS.iter().any(|c| line.contains(c)))
            || REMOVES.iter().any(|c| line.contains(c))
    };
    // The `#[track_caller]` bodies of each file, by name and line range.
    let mut bodies: Vec<(&str, String, usize, usize)> = Vec::new();
    for (file, text) in SOURCES {
        if *file == "store.rs" {
            continue;
        }
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            if l.trim() != "#[track_caller]" {
                continue;
            }
            let Some(j) = (i + 1..lines.len()).find(|&j| lines[j].contains("fn ")) else {
                continue;
            };
            let name = lines[j]
                .split("fn ")
                .nth(1)
                .unwrap()
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .unwrap()
                .to_owned();
            let indent: String = lines[j].chars().take_while(|c| c.is_whitespace()).collect();
            let end = (j + 1..lines.len())
                .find(|&k| lines[k] == format!("{indent}}}"))
                .unwrap();
            bodies.push((file, name, j, end));
        }
    }
    // Those whose body makes a forward call, directly or through another of them.
    let calls = |line: &str, name: &str| {
        line.match_indices(&format!("{name}(")).any(|(at, _)| {
            !line[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
    };
    let mut forward: BTreeSet<String> = BTreeSet::new();
    loop {
        let before = forward.len();
        for (file, name, j, end) in &bodies {
            let text = source(file);
            let lines: Vec<&str> = text.lines().collect();
            let makes = (j + 1..*end).any(|i| {
                !lines[i].trim_start().starts_with("//")
                    && (forward_line(&lines, i) || forward.iter().any(|w| calls(lines[i], w)))
            });
            if makes {
                forward.insert(name.clone());
            }
        }
        if forward.len() == before {
            break;
        }
    }
    let mut out = BTreeSet::new();
    for (file, text) in SOURCES {
        if *file == "store.rs" {
            continue;
        }
        let lines: Vec<&str> = text.lines().collect();
        let inside = |i: usize| {
            bodies
                .iter()
                .any(|(f, _, j, end)| f == file && (*j..=*end).contains(&i))
        };
        for (n, line) in code_lines(text) {
            let i = usize::try_from(n).unwrap() - 1;
            let above = if i > 0 { lines[i - 1] } else { "" };
            let setup = line.contains("Fwd::setup()") || above.trim_end().ends_with("Fwd::setup()");
            if inside(i) || setup {
                continue;
            }
            if forward_line(&lines, i) || forward.iter().any(|w| calls(line, w)) {
                out.insert(format!("{file}:{n}"));
            }
        }
    }
    out
}

/// The forward store call sites no case reaches, each with its reason (C6 (e), (h)): only
/// the rows the ruling names, vault.rs:428, 431, 432 and 433 at c722d0a (fill_new_folder),
/// here at their lines in this head. Each row must still be such a site, in the function
/// named.
const NOT_SWEPT: &[(&str, &str, &str)] = &[
    (
        "vault.rs:475",
        "fill_new_folder",
        "runs inside creating a folder, before the vault is handed out; no lock can reach it",
    ),
    (
        "vault.rs:478",
        "fill_new_folder",
        "runs inside creating a folder, before the vault is handed out; no lock can reach it",
    ),
    (
        "vault.rs:479",
        "fill_new_folder",
        "runs inside creating a folder, before the vault is handed out; no lock can reach it",
    ),
    (
        "vault.rs:480",
        "fill_new_folder",
        "runs inside creating a folder, before the vault is handed out; no lock can reach it",
    ),
];

/// Each line of `file` that holds `pattern`, as `file:line`.
fn sites(file: &str, pattern: &str) -> Vec<String> {
    code_lines(source(file))
        .filter(|(_, l)| l.contains(pattern))
        .map(|(n, _)| format!("{file}:{n}"))
        .collect()
}

/// C1R7-01 (A)(6): a guard on the list of lock calls. Red when one is added or removed
/// without the list (and the sweep's drive of it) following.
#[test]
fn fil05_t14_every_lock_call_is_on_the_list() {
    for (file, pattern, want) in LOCK_CALLS {
        let found: usize = code_lines(source(file))
            .map(|(_, l)| l.matches(pattern).count())
            .sum();
        assert_eq!(
            found, *want,
            "{file}: {found} calls of {pattern}, the list has {want}"
        );
    }
}

/// C1R7-01 (A)(1), C1R8-04: every store call of the crate goes through the store module. A
/// guard on each file's text: red when a create, write, sync, rename, remove, folder make
/// or remove, read or journal save appears outside it, by a method, a trait's path or a
/// free function (U1).
#[test]
fn fil05_t14_every_store_call_goes_through_the_store_module() {
    const CALLS: &[&str] = &[
        "create_in(",
        "remove_in(",
        "rename_in(",
        "rename_new_in(",
        "swap_in(",
        "make_dir_in(",
        "remove_dir_in(",
        "names_in(",
        ".sync_all(",
        ".sync_data(",
        ".write_all(",
        ".write(",
        "write_at(",
        "write_all_at(",
        "read_at(",
        "read_exact_at(",
        ".read(",
        "fs::read(",
        "_vectored(",
        ".bytes()",
        "Read::",
        "Write::",
        "Read>::",
        "Write>::",
        "Seek::",
        "FileExt::",
        "::sync_all(",
        "::sync_data(",
        "io::copy(",
        "read_to_end(",
        "read_to_string(",
        "read_dir(",
        "create_dir",
        "fs::remove_dir",
        "fs::remove_file(",
        "set_permissions(",
        "set_len(",
        "fs::write(",
        "fs::rename(",
        "fs::copy(",
        "File::create(",
        "OpenOptions",
        "hard_link(",
        "symlink(",
    ];
    // The one write that is no store call: plaintext to the caller's own sink.
    const SINK: (&str, &str) = ("read.rs", "out.write_all(plain)");
    // Matches that are no store call, each with why (C1R8-04).
    const SKIP: &[(&str, &str, &str)] = &[
        ("budget.rs", "count.bytes()", "a str's bytes: no store call"),
        ("budget.rs", "tag.bytes()", "a str's bytes: no store call"),
    ];
    let mut found = Vec::new();
    for file in [
        "write.rs",
        "vault.rs",
        "read.rs",
        "recovery.rs",
        "budget.rs",
        "stores.rs",
        "content.rs",
    ] {
        for (n, line) in code_lines(source(file)) {
            for call in CALLS {
                for (i, _) in line.match_indices(call) {
                    let before = &line[..i];
                    let wrapper = before.ends_with("fwd") || before.ends_with("Undo");
                    let sink = file == SINK.0 && line.contains(SINK.1);
                    // The key lock's `read()` and `write()` are no store call.
                    let lock = matches!(*call, ".write(" | ".read(")
                        && line[i + call.len()..].starts_with(')');
                    let skip = SKIP.iter().any(|(f, text, _)| {
                        *f == file && line.contains(text) && call == &".bytes()"
                    });
                    if !wrapper && !sink && !lock && !skip {
                        found.push(format!("{file}:{n} {call} {}", line.trim()));
                    }
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "store calls outside the store module: {found:#?}"
    );
    // And the module holds them: each kind of call is there.
    let module = source("store.rs");
    for call in [
        "create_in(",
        "rename_new_in(",
        "remove_dir_in(",
        "names_in(",
        ".sync_all(",
    ] {
        assert!(module.contains(call), "store.rs makes no {call}");
    }
}

/// FIL-05.14 (C1R8-04): every forward call of the store module asks for the lock before
/// any OS call. A guard on store.rs's text: in each fn of the two `impl Fwd` blocks (but
/// `of`, `setup`, `ask` and `check`) the first statement calls `self.ask(`, and no OS call
/// comes before it on that line. Red on an ask moved below a call (X3) or below a record
/// discard's first removal (D6).
#[test]
fn fil05_t14_every_forward_call_asks_first() {
    const OS: &[&str] = &[
        "create_in(",
        "remove_in(",
        "rename_in(",
        "rename_new_in(",
        "swap_in(",
        "make_dir_in(",
        "remove_dir_in(",
        "names_in(",
        "read_dir(",
        ".sync_all(",
        ".write_all(",
        ".read(",
        "read_exact_at(",
        "read_to_end(",
        "commit(",
    ];
    let lines: Vec<&str> = source("store.rs").lines().collect();
    let (mut blocks, mut asked) = (0, Vec::new());
    let mut i = 0;
    while i < lines.len() {
        if !(lines[i].starts_with("impl<'a> Fwd<'a> {") || lines[i].starts_with("impl Fwd<'_> {")) {
            i += 1;
            continue;
        }
        blocks += 1;
        let end = (i + 1..lines.len()).find(|&k| lines[k] == "}").unwrap();
        let mut j = i + 1;
        while j < end {
            let decl = lines[j]
                .strip_prefix("    pub(crate) fn ")
                .or_else(|| lines[j].strip_prefix("    fn "));
            let Some(rest) = decl else {
                j += 1;
                continue;
            };
            let name = rest
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .unwrap();
            let open = (j..end)
                .find(|&k| lines[k].trim_end().ends_with('{'))
                .unwrap();
            j = open + 1;
            if ["of", "setup", "ask", "check"].contains(&name) {
                continue;
            }
            let first = (open + 1..end)
                .find(|&k| {
                    let t = lines[k].trim();
                    !t.is_empty() && !t.starts_with("//") && !t.starts_with("#[")
                })
                .unwrap();
            let line = lines[first];
            let at = line.find("self.ask(").unwrap_or_else(|| {
                panic!(
                    "store.rs:{} Fwd::{name}: its first statement asks nothing: {}",
                    first + 1,
                    line.trim()
                )
            });
            for call in OS {
                assert!(
                    !line[..at].contains(call),
                    "store.rs:{} Fwd::{name}: {call} before the ask",
                    first + 1
                );
            }
            asked.push(name.to_owned());
        }
        i = end + 1;
    }
    assert_eq!(blocks, 2, "the two impl Fwd blocks");
    assert!(asked.len() >= 17, "forward calls read: {asked:?}");
    println!(
        "C1R8-04: {} forward calls ask first: {asked:?}",
        asked.len()
    );
}

/// FIL-05.14, FIL-06.8, FIL-06.7 (C1R7-01 (A)(6), C1R8-01, C1R8-03, C1R8-05): from the
/// revoke to the call's return, only the call in hand and its stop's cleanup, and a stop
/// before the Done record leaves the folder as before. Every call that changes or reads
/// the folder is run whole, then once per lock point (each site's first two): a revoke
/// from the seam just before that point, and every event to the return is looked at. Red
/// on any forward store call after the revoke, on a cleanup call outside (a) to (d) or
/// from a stop that may not make it, on more than one seal, on a folder or an earlier
/// record that is not byte for byte as before the call, on a record a stop keeps that is
/// not sealed Aborted on disk, and when the next unlock changes any byte or does not list
/// each kept record Aborted and discard it with its digests; for the resume, when the next
/// unlock does not end every record as the whole run does. Before the call is as a case's
/// hook left it, when it has one (C6). Then every lock
/// call on the list must have been driven, every forward store call site in the code run
/// and stopped at (but the NOT_SWEPT rows), and no store call ran on a pipeline worker.
#[test]
fn fil05_t14_from_the_revoke_only_the_call_in_hand_and_its_cleanup() {
    // Three threads, each its own seams (they are per thread), over a third of the cases.
    let seen: Vec<Seen> = std::thread::scope(|scope| {
        let parts: Vec<_> = (0..3)
            .map(|part| {
                scope.spawn(move || {
                    let mut seen = Seen::default();
                    for case in cases()
                        .into_iter()
                        .enumerate()
                        .filter(|(i, _)| i % 3 == part)
                        .map(|(_, c)| c)
                    {
                        sweep(&case, &mut seen);
                    }
                    seen
                })
            })
            .collect();
        parts.into_iter().map(|p| p.join().unwrap()).collect()
    });
    let mut driven = BTreeSet::new();
    let mut cleanup: BTreeMap<(&str, String), usize> = BTreeMap::new();
    let mut forward = BTreeSet::new();
    let mut rows = Vec::new();
    let mut stops = Vec::new();
    for s in seen {
        driven.extend(s.driven);
        forward.extend(s.forward);
        rows.extend(s.rows);
        stops.extend(s.stops);
        for (k, n) in s.cleanup {
            *cleanup.entry(k).or_default() += n;
        }
    }
    rows.sort();
    println!("C1R7-01 sweep, per call:");
    for row in &rows {
        println!("  {row}");
    }
    println!("C1R7-01 sweep, per stop kind (three sweeps at once):");
    for row in stop_kinds(&stops) {
        println!("  {row}");
    }
    println!("C1R7-01 sweep, the cleanup each stop kind made (kind, from, stops):");
    for ((kind, from), n) in &cleanup {
        println!("  {kind:<12} {from:<22} {n}");
    }
    // Every lock call on the list was driven, but the worker's read (the pipeline test).
    let mut missing = Vec::new();
    for (file, pattern, _) in LOCK_CALLS {
        if *pattern == "!revoked.load(" || *pattern == "self.ask(Op::" {
            continue;
        }
        for site in sites(file, pattern) {
            let (f, line) = site.split_once(':').unwrap();
            let line: u32 = line.parse().unwrap();
            let near = [format!("{f}:{line}"), format!("{f}:{}", line + 1)];
            if !near.iter().any(|s| driven.contains(s)) {
                missing.push(site);
            }
        }
    }
    let asks: Vec<_> = driven
        .iter()
        .filter(|d| !d.starts_with("store.rs"))
        .cloned()
        .collect();
    println!(
        "C1R7-01 sweep: {} lock points driven ({} distinct sites); forward store call sites run whole: {}",
        driven.len(),
        asks.len(),
        forward.len()
    );
    // C1R8-05: the coverage, asserted. Three disjoint sets that sum to the sites in the
    // code; any site run but not stopped at, or never run, must be a NOT_SWEPT row.
    let in_code = forward_sites();
    let not_swept: BTreeSet<String> = NOT_SWEPT
        .iter()
        .map(|(site, _, _)| (*site).to_owned())
        .collect();
    for (site, func, why) in NOT_SWEPT {
        assert!(
            in_code.contains(*site),
            "NOT_SWEPT {site} ({why}) is no forward store call site now"
        );
        let (file, line) = site.split_once(':').unwrap();
        assert_eq!(
            enclosing_line(file, line.parse().unwrap()),
            *func,
            "NOT_SWEPT {site} is not in {func}"
        );
    }
    let stopped: BTreeSet<String> = in_code.intersection(&driven).cloned().collect();
    let run_only: BTreeSet<String> = in_code
        .intersection(&forward)
        .filter(|s| !driven.contains(*s))
        .cloned()
        .collect();
    let never: BTreeSet<String> = in_code.difference(&forward).cloned().collect();
    println!(
        "C1R8-05 sweep: forward store call sites in the code {}: run and stopped at {}; run, not stopped at {}: {run_only:?}; never run {}: {never:?}",
        in_code.len(),
        stopped.len(),
        run_only.len(),
        never.len()
    );
    let not_driven: Vec<&String> = forward
        .difference(&driven)
        .filter(|s| !not_swept.contains(*s))
        .collect();
    let loose: Vec<&String> = never.iter().filter(|s| !not_swept.contains(*s)).collect();
    assert!(
        not_driven.is_empty(),
        "forward store call sites run but never stopped at: {not_driven:#?}"
    );
    assert!(
        loose.is_empty(),
        "forward store call sites no case runs: {loose:#?}"
    );
    assert!(missing.is_empty(), "lock calls never driven: {missing:#?}");
    assert_eq!(
        OFF_THREAD.load(Ordering::SeqCst),
        0,
        "store calls on a pipeline worker"
    );
}

/// C1R7-01 (A)(7): the sweep's times on one thread, for the lock words: per call, the
/// longest run between two lock points of its whole run; per stop kind, the time from the
/// revoke to the call's return. Printed, not asserted.
#[test]
#[ignore = "probe: the sweep on one thread"]
fn probe_fil05_t14_the_stop_times_on_one_thread() {
    let mut seen = Seen::default();
    for case in cases() {
        sweep(&case, &mut seen);
    }
    println!("C1R7-01 PROBE, per call (one thread):");
    for row in &seen.rows {
        println!("  {row}");
    }
    println!("C1R7-01 PROBE, per stop kind (one thread):");
    for row in stop_kinds(&seen.stops) {
        println!("  {row}");
    }
}

/// FIL-05.14 (C1R7-01 (A)(3)): a pipeline worker reads the revoked flag before each work
/// call and leaves the job undone once it is set. A worker revokes at the first chunk,
/// from the seam that slows it; from then no work call runs. Red when the worker does not
/// read the flag.
#[test]
fn fil05_t14_a_worker_does_no_work_after_the_revoke() {
    let fx = fx("worker-after");
    let root = fx.root();
    let node = fx.write(&root, "w.bin", &demo_bytes(12 * CHUNK, 9));
    let snapshot = fx.vault.capture(&node, &mut go()).unwrap();
    fx.vault.set_workers(1);
    WORK_AFTER.store(0, Ordering::SeqCst);
    REVOKE_FIRST.store(fx.vault.revoked_addr(), Ordering::SeqCst);
    let got = snapshot.validate(&mut go()).map(drop);
    REVOKE_FIRST.store(0, Ordering::SeqCst);
    assert_eq!(got, Err(Error::Locked), "the lock's answer");
    assert_eq!(
        WORK_AFTER.load(Ordering::SeqCst),
        0,
        "work calls after the revoke"
    );
    assert_eq!(
        OFF_THREAD.load(Ordering::SeqCst),
        0,
        "store calls on a worker"
    );
}

/// Three records a crash left, each a create stopped after its stage, of `len` bytes.
fn three_left(fx: &Fx, len: usize) {
    let root = fx.root();
    for i in 0..3u8 {
        let data = demo_bytes(len, i);
        seam::crash_at("create.after_stage");
        let got = fx.vault.create_file(
            &root,
            &format!("r{i}.bin"),
            &mut &data[..],
            len as u64,
            &mut go(),
        );
        seam::clear();
        assert!(got.is_err(), "crashed");
    }
}

/// Each record's files and its staging's, by path, with their bytes.
fn record_bytes(fx: &Fx) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for id in records(fx) {
        let dir = recovery_dir(fx).join(&id);
        for e in std::fs::read_dir(&dir).unwrap() {
            let e = e.unwrap();
            out.insert(
                format!("{id}/{}", e.file_name().to_string_lossy()),
                std::fs::read(e.path()).unwrap_or_default(),
            );
        }
    }
    for e in std::fs::read_dir(&fx.path).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with(".larsal-staging-") {
            for inner in std::fs::read_dir(e.path()).unwrap() {
                let inner = inner.unwrap();
                out.insert(
                    format!("{name}/{}", inner.file_name().to_string_lossy()),
                    std::fs::read(inner.path()).unwrap_or_default(),
                );
            }
        }
    }
    out
}

/// FIL-06.7, FIL-05.14 (C1R7-01 (A)(4)): an unlock's resume asks for the lock before each
/// record, so a lock stops it there and the records left wait for the next unlock. A revoke
/// from a point inside the first record's resume: the unlock says MSG-FOLDER-LOCKED, and no
/// later record is touched, byte for byte; the next unlock ends all three. Red when the
/// resume does not ask before each record.
#[test]
fn fil05_t14_fil06_t07_a_lock_in_the_resume_leaves_the_later_records() {
    let mut fx = fx("resume-stop");
    three_left(&fx, LEN);
    let before = record_bytes(&fx);
    assert_eq!(records(&fx).len(), 3);
    fx.vault.lock();
    let in_record = Rc::new(Cell::new(0u32));
    let hits = Rc::clone(&in_record);
    seam::at_every_point(move |now| {
        if now == "resume.record" {
            hits.set(hits.get() + 1);
        }
    });
    let seen = Rc::clone(&in_record);
    let fired = Rc::new(Cell::new(false));
    let once = Rc::clone(&fired);
    // The first point after the first record's start: its first store call.
    seam::at_points(move |_, _| {
        let now = seen.get() == 1 && !once.get();
        if now {
            once.set(true);
        }
        now
    });
    seam::record();
    let got = Vault::unlock(&fx.path, &secret(PASSWORD), &fx.stores, &mut go()).map(drop);
    let events = seam::take_events();
    seam::clear();
    assert!(fired.get(), "the revoke came inside the first record");
    assert_eq!(got, Err(Error::Locked), "MSG-FOLDER-LOCKED");
    assert_eq!(in_record.get(), 1, "no later record started after the lock");
    let r = events.iter().position(|e| e.mode == Mode::Revoke).unwrap();
    assert!(
        events[r + 1..].iter().all(|e| e.mode != Mode::Forward),
        "no forward store call after the revoke"
    );
    // The first record is as it was too (its store call was refused); the later two, byte
    // for byte.
    assert_eq!(record_bytes(&fx), before, "no record touched");
    fx.vault = Vault::unlock(&fx.path, &secret(PASSWORD), &fx.stores, &mut go()).unwrap();
    let items = fx.vault.recovery_items().unwrap();
    assert_eq!(items.len(), 3);
    assert!(
        items.iter().all(|i| i.state == Some(OpState::Aborted)),
        "the next unlock ends all three"
    );
}

/// C1R7-01 (A)(4): the longest one-record resume, over records of 4 MiB. Printed, not
/// asserted.
#[test]
#[ignore = "probe: records of 4 MiB"]
fn probe_fil06_t07_the_longest_one_record_resume() {
    let mut fx = fx("resume-probe");
    three_left(&fx, 4 << 20);
    fx.vault.lock();
    let marks: Rc<RefCell<Vec<Instant>>> = Rc::default();
    let m = Rc::clone(&marks);
    seam::at_every_point(move |now| {
        if now == "resume.record" || now == "resume.after_record" {
            m.borrow_mut().push(Instant::now());
        }
    });
    fx.vault = Vault::unlock(&fx.path, &secret(PASSWORD), &fx.stores, &mut go()).unwrap();
    seam::clear();
    let marks = marks.borrow();
    let each: Vec<String> = marks
        .chunks(2)
        .filter(|p| p.len() == 2)
        .map(|p| format!("{:.2}", p[1].duration_since(p[0]).as_secs_f64() * 1e3))
        .collect();
    println!(
        "C1R7-01 (A)(4) PROBE: one-record resumes of a 4 MiB create stopped after its stage: {} ms",
        each.join(", ")
    );
}

/// A lock point chosen by behaviour: the `n`-th (from 1) of kind `p` in the function `f`.
type Want = Box<dyn Fn(Point, &'static Location<'static>) -> bool>;

fn nth(p: Point, f: &'static str, n: usize) -> Want {
    let seen = Cell::new(0usize);
    Box::new(move |q, at| {
        if q == p && enclosing(at) == f {
            seen.set(seen.get() + 1);
            return seen.get() == n;
        }
        false
    })
}

/// One of Checker 1's stops: the revoke at the point `want` names, then the byte check
/// (C1R8-03): the folder and the records that were there byte for byte as before, one new
/// record, Aborted on disk before any unlock; the next unlock changes no byte, and `look`
/// sees the user's folder as before.
fn checker_stop(
    mut fx: Fx,
    what: &str,
    want: Want,
    call: impl FnOnce(&Vault) -> Result<(), Error>,
    look: impl FnOnce(&Fx),
) {
    let p = paths(&fx);
    let before = raw(&p);
    let had = records(&fx);
    let fired = Rc::new(Cell::new(false));
    let f = Rc::clone(&fired);
    seam::at_points(move |q, at| {
        if !f.get() && want(q, at) {
            f.set(true);
            return true;
        }
        false
    });
    let got = call(&fx.vault);
    seam::clear();
    assert!(fired.get(), "{what}: the point came");
    assert_eq!(got, Err(Error::Locked), "{what}: the answer");
    let after = but_new_firsts(raw(&p), &before);
    assert_eq!(
        part(&after, "v/"),
        part(&before, "v/"),
        "{what}: the folder, byte for byte as before"
    );
    for (key, entry) in part(&before, "r/") {
        assert_eq!(
            after.get(key).map(String::as_str),
            Some(entry),
            "{what}: {key} of a record that was there"
        );
    }
    let made: Vec<String> = records(&fx).difference(&had).cloned().collect();
    assert_eq!(made.len(), 1, "{what}: one new record");
    assert_eq!(
        on_disk(&fx, &made[0]).map(|j| j.state),
        Some(OpState::Aborted),
        "{what}: the record on disk before any unlock"
    );
    let snap = raw(&p);
    fx.reopen();
    assert_eq!(raw(&p), snap, "{what}: the next unlock changed a byte");
    look(&fx);
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// FIL-06.7, FIL-06.10, FIL-06.12 (C1R8-01, C1R8-03): Checker 1's round 8 probe of
/// ruling (A), rewritten with asserts on the byte check. Its seven stops are chosen by
/// behaviour, never by line: a move to a shortened name at the new home's mkdir, after
/// its first step (the sync of the folder the new home went into), at its second step
/// (the object's rename) and after it (the sync of where the object went); a Keep Both of
/// a version below before the old version moves (the move's check) and after it moved
/// (the publish's check); a folder delete at its content's move into staging. Each comes
/// before its Done record, so each leaves the folder as before.
#[test]
fn fil06_t07_c1r8_01_checker_stops_leave_the_folder_as_before() {
    for (what, want) in [
        (
            "a move to a shortened name, at the new home's mkdir",
            nth(Point::Ask(Op::Mkdir), "short_home", 1),
        ),
        (
            "a move to a shortened name, after its first step",
            nth(Point::Ask(Op::Sync), "switch_home", 2),
        ),
        (
            "a move to a shortened name, at its second step",
            nth(Point::Ask(Op::Rename), "switch_home", 2),
        ),
        (
            "a move to a shortened name, after its second step",
            nth(Point::Ask(Op::Sync), "switch_home", 4),
        ),
    ] {
        let fx = fx("c1r8-move");
        let root = fx.root();
        let node = fx.write(&root, "u.bin", &plain(2));
        let body = fx.read(&node);
        checker_stop(
            fx,
            what,
            want,
            |v| v.rename(&node, &root, &long_name()).map(drop),
            |fx| {
                let root = fx.root();
                assert_eq!(
                    fx.read(&fx.find(&root, "u.bin").node),
                    body,
                    "{what}: u.bin"
                );
                assert!(
                    fx.vault.lookup(&root, &long_name()).unwrap().is_none(),
                    "{what}: no new name"
                );
            },
        );
    }
    for (what, want) in [
        (
            "Keep Both of a version below, before the old version moves",
            nth(Point::Check("still"), "switch_home", 1),
        ),
        (
            "Keep Both of a version below, after the old version moved",
            nth(Point::Check("still"), "publish", 1),
        ),
    ] {
        let mut fx = fx("c1r8-admit");
        let ctx = admitted(&mut fx, true);
        let (first, _) = versions(true);
        let old = sha256_hex(&first);
        checker_stop(
            fx,
            what,
            want,
            |v| admit_raw(v, &ctx.nodes[0], "x.bin", &ctx.raw),
            |fx| {
                let root = fx.root();
                assert_eq!(
                    fx.names(&root),
                    vec![("x.bin".to_owned(), Kind::File)],
                    "{what}: the names"
                );
                let raw = std::fs::read(top_raw(fx, "x.bin")).unwrap();
                assert_eq!(sha256_hex(&raw), old, "{what}: x.bin holds the old version");
            },
        );
    }
    let fx = fx("c1r8-rmdir");
    let root = fx.root();
    let d = fx.vault.make_dir(&root, "empty").unwrap();
    checker_stop(
        fx,
        "a folder delete, at its content's move into staging",
        nth(Point::Ask(Op::Rename), "delete_dir_steps", 2),
        |v| v.delete_dir(&d, &mut |_, _| true),
        |fx| {
            assert_eq!(
                fx.names(&fx.root()),
                vec![("empty".to_owned(), Kind::Dir)],
                "the folder 'empty' there"
            );
        },
    );
}

/// FIL-06.7 (C1R8-01, the attack's C4): an update a lock stopped after its swap, whose put
/// back a crash cut before its seal (after the swap back, or after one or two of the three
/// renames), is ended by the next unlock as the lock meant it: Aborted, the old version at
/// its name, no Keep Both copy, and the record held with its staging folder, the unlock
/// Uncertain (U1, round 12). Red when the resume finishes the edit or keeps it beside the
/// old version (P7).
#[test]
fn fil06_t07_c1r8_01_c4_a_put_back_cut_by_a_crash_ends_aborted() {
    for steps in 0..3 {
        let mut fx = fx(&format!("c4-cut-{steps}"));
        put_back_cut(&mut fx, steps);
        fx.reopen();
        let root = fx.root();
        assert_eq!(
            fx.names(&root),
            [("u.bin".to_owned(), Kind::File)],
            "{steps}: no Keep Both copy"
        );
        let now = fx.read(&fx.find(&root, "u.bin").node);
        assert!(now == plain(2), "{steps}: the old version at its name");
        let states: Vec<_> = fx
            .vault
            .recovery_items()
            .unwrap()
            .into_iter()
            .filter(|i| i.kind == Some(OpKind::Update))
            .map(|i| i.state)
            .collect();
        assert_eq!(
            states,
            [Some(OpState::Aborted)],
            "{steps}: the update's record"
        );
        // U1 (round 12): the Aborted record is held as it is, with its staging folder.
        assert_eq!(stagings(&fx).len(), 1, "{steps}: the staging folder stays");
        assert!(
            fx.vault.records_stopped(),
            "{steps}: the unlock says Uncertain"
        );
    }
}

/// The ledger's lock held from a second handle on another thread (C1R8-10): let go when
/// the test sends, or after a 30 s deadline, so a wait with no limit ends too (B10).
fn ledger_held_elsewhere(fx: &Fx) -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
    let dir = fx
        .stores_path
        .join("ledger")
        .join(demo_keys().store_id().unwrap());
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("ledger.lock"))
        .unwrap();
    lock.lock().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _ = rx.recv_timeout(Duration::from_secs(30));
        drop(lock);
    });
    (tx, holder)
}

/// A create that must reserve while the ledger is held elsewhere: its answer and every
/// step of its wait, recorded by the seam and never slept; the wall time printed only.
fn held_create(what: &str, fx: &Fx, v: &Vault) -> (Result<(), Error>, Vec<Duration>) {
    let (tx, holder) = ledger_held_elsewhere(fx);
    seam::ledger_without_sleep();
    let root = v.root_dir().unwrap();
    let data = plain(1);
    let start = Instant::now();
    let got = v
        .create_file(&root, "h.bin", &mut &data[..], LEN as u64, &mut go())
        .map(drop);
    let wall = start.elapsed();
    let steps = seam::take_ledger_steps();
    let _ = tx.send(());
    holder.join().unwrap();
    println!(
        "C1R8-10 {what}: {got:?} after {} steps of the wait, {:.2} ms wall (measured)",
        steps.len(),
        wall.as_secs_f64() * 1e3
    );
    (got, steps)
}

/// FIL-06.8 (C1R8-10): each step of the ledger's wait is at most 50 ms, so a lock waits at
/// most for one step, one try and one check. Red when a step is longer (B11) or the wait
/// does not step at all (B10).
#[test]
fn fil05_t14_c1r8_10_each_ledger_step_is_at_most_50_ms() {
    let fx = fx("ledger-steps");
    let (got, steps) = held_create("steps", &fx, &fx.vault);
    seam::clear();
    assert_eq!(got, Err(Error::Busy), "the answer");
    assert!(!steps.is_empty(), "the wait stepped");
    let longest = steps.iter().max().unwrap();
    assert!(
        *longest <= Duration::from_millis(50),
        "a step of {longest:?}"
    );
}

/// FIL-06.8 (C1R8-10): the wait ends MSG-FOLDER-BUSY once its recorded steps sum to 2 s,
/// not before and not one step later.
#[test]
fn fil05_t14_c1r8_10_busy_once_the_steps_sum_to_2_s() {
    let fx = fx("ledger-busy");
    let (got, steps) = held_create("busy", &fx, &fx.vault);
    seam::clear();
    assert_eq!(got, Err(Error::Busy), "the answer");
    let sum: Duration = steps.iter().sum();
    let last = *steps.last().expect("the wait stepped");
    assert!(sum >= Duration::from_secs(2), "Busy after {sum:?} of steps");
    assert!(
        sum - last < Duration::from_secs(2),
        "a step after the steps summed to 2 s: {sum:?}"
    );
}

/// FIL-05.14, FIL-06.8 (C1R8-10, C7): a revoke set in the wait once its steps sum to about
/// 1.1 s ends it MSG-FOLDER-LOCKED at the next check, the one at the top of the next try,
/// with no further step or try.
#[test]
fn fil05_t14_c1r8_10_a_revoke_in_the_ledger_wait_stops_it_at_the_next_check() {
    let fx = fx("ledger-revoke");
    let v = Rc::new(Vault::unlock(&fx.path, &secret(PASSWORD), &fx.stores, &mut go()).unwrap());
    let at: Rc<Cell<Option<usize>>> = Rc::default();
    let (hv, a) = (Rc::clone(&v), Rc::clone(&at));
    seam::at_ledger_step(move |steps| {
        if a.get().is_none() && steps.iter().sum::<Duration>() >= Duration::from_millis(1_100) {
            hv.revoke();
            a.set(Some(steps.len()));
        }
    });
    let checks = Rc::new(Cell::new(0usize));
    let (c, a) = (Rc::clone(&checks), Rc::clone(&at));
    seam::at_points(move |p, _| {
        if p == Point::Check("fwd") && a.get().is_some() {
            c.set(c.get() + 1);
        }
        false
    });
    let (got, steps) = held_create("revoke", &fx, &v);
    seam::clear();
    let at = at.get().expect("the revoke came in the wait");
    assert_eq!(got, Err(Error::Locked), "the answer");
    assert_eq!(steps.len(), at, "no step, and so no try, after the revoke");
    assert_eq!(checks.get(), 1, "the next check saw it");
}

/// FIL-06.13 (E23-S6): a capture no longer flushes its scratch copy (read.rs,
/// `copy_verified`), so the base copy an update keeps is made durable by `keep_base`
/// itself: from the copy's making to the record save that names it, `keep_base` syncs
/// the copy after its last byte, then the record's folder.
#[test]
fn fil06_t13_e23s6_an_update_syncs_its_base_copy_before_its_record_names_it() {
    let mut fx = fx("base-sync");
    let ctx = one_file(&mut fx);
    seam::record();
    let got = update_call(&fx.vault, &ctx);
    let events = seam::take_events();
    seam::clear();
    assert_eq!(got, Ok(()), "the update");
    let forward: Vec<(Op, String)> = events
        .iter()
        .filter(|e| e.mode == Mode::Forward)
        .filter_map(|e| Some((e.op?, enclosing(e.at))))
        .collect();
    let made = forward
        .iter()
        .position(|(op, f)| *op == Op::Create && f == "keep_base")
        .expect("the base copy made");
    let named = made
        + forward[made..]
            .iter()
            .position(|(op, _)| *op == Op::Journal)
            .expect("the record saved after the copy");
    let between = &forward[made..named];
    let syncs: Vec<usize> = (0..between.len())
        .filter(|&i| between[i].0 == Op::Sync)
        .collect();
    let last_byte = between
        .iter()
        .rposition(|(op, f)| *op == Op::Write && f == "copy_verified")
        .expect("the copy's bytes");
    assert_eq!(
        syncs
            .iter()
            .map(|&i| between[i].1.as_str())
            .collect::<Vec<_>>(),
        ["keep_base", "keep_base"],
        "the copy, then the record's folder"
    );
    assert!(
        syncs[0] > last_byte,
        "the copy is synced after its last byte"
    );
}
