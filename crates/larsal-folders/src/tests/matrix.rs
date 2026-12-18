//! S5 (round 11), widened by U6 (round 12): the matrix. Every change kind of Checker 1's P5
//! (round 10), Q7 and P10 (round 11), and a move from a shortened source, stopped by a lock
//! at its Done record's ask; the crash point k (none, or 0 right after the seal to m, after
//! the stop's last put back); the interference (none; another writer's node at the record's
//! name; at the base's and the new version's conflict names; planted in the call's staging
//! folder; inside a folder the call made or moves; at each fixed staging name; named as a
//! made folder's own inner file; at the place the next put back uses); the timing (after
//! the seal; after a crash before the unlock; between two put backs; an unlock cut by a
//! lock, then a second unlock; a crash during the write). Round 11's 433 cells stay. V8
//! (round 13) adds the forward-crash family (a crash at each forward point, then a plant
//! at the source, the target, the made home or moved folder, or in staging at the Done
//! path's `resume.done`), DuringWrite with no plant, and the unlock cut at the resume's
//! first rename (U2's give back or a forward arm); the unbuildable cells are pinned. Each
//! asserts INV-1 to INV-7 and INV-R by bytes on disk and the answers, never asking the
//! product what it did. The cell table goes to stdout, one `S5\t` line a cell, for
//! proof/r12/matrix.tsv.

use super::common::sha256_hex;
use super::common::{
    ENC, MAC, PASSWORD, deflated, demo_bytes, dir_path, raw_name, raw_tree, seal_plain, secret,
};
use super::{Fx, NEXT_PUT_BACK, PROBING, SWAP_UNSUPPORTED, fx};
use crate::limits::MAX_PUT_BACKS;
use crate::seam::{self, Point};
use crate::store::Op;
use crate::{Error, Kind, Node, OpState, Vault};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

fn go() -> impl FnMut(crate::Phase, u64) -> bool {
    |_, _| true
}

fn long_name() -> String {
    format!("{}.bin", "l".repeat(226))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    CreatePlain,
    CreateShort,
    UpdatePlain,
    UpdateShort,
    UpdatePlainNoSwap,
    UpdateShortNoSwap,
    UpdateOverXAbove,
    AdmitKeepBoth,
    DeletePlain,
    DeleteShort,
    DeleteDir,
    MkdirPlain,
    MkdirShort,
    RenamePlain,
    RenameToShort,
    RenameDirToShort,
    AdmitKeepBothTakesName,
    UpdateOverXAboveNoSwap,
    UpdateOverXBelowPlain,
    UpdateOverXBelowShort,
    UpdateOverXBelowPlainNoSwap,
    UpdateOverXBelowShortNoSwap,
    RenameFromShort,
    RenameDirFromShort,
}

const CASES: [Case; 24] = [
    Case::CreatePlain,
    Case::CreateShort,
    Case::UpdatePlain,
    Case::UpdateShort,
    Case::UpdatePlainNoSwap,
    Case::UpdateShortNoSwap,
    Case::UpdateOverXAbove,
    Case::AdmitKeepBoth,
    Case::DeletePlain,
    Case::DeleteShort,
    Case::DeleteDir,
    Case::MkdirPlain,
    Case::MkdirShort,
    Case::RenamePlain,
    Case::RenameToShort,
    Case::RenameDirToShort,
    Case::AdmitKeepBothTakesName,
    Case::UpdateOverXAboveNoSwap,
    Case::UpdateOverXBelowPlain,
    Case::UpdateOverXBelowShort,
    Case::UpdateOverXBelowPlainNoSwap,
    Case::UpdateOverXBelowShortNoSwap,
    Case::RenameFromShort,
    Case::RenameDirFromShort,
];

/// The cells, pinned (U6): the test fails when the count differs. Round 12's 1,983, and V8
/// (round 13): 266 more (the forward-crash family, DuringWrite with no plant, the unlock
/// cut at the resume's first rename). W4 (round 14): 50 more, the unlock cut inside a
/// forward arm (`Timing::ForwardCut`, one cell per kind and forward point).
const CELLS: usize = 2_299;

/// V8 (round 13): the cells that cannot be built, pinned by reason with the count of
/// each: the test fails when a count or a reason differs. 258 of 2,299 (round 14; round
/// 13's 208 of 2,249, W1 and W4 moving the counts marked):
/// - a made folder's inner file (MadeInflated, MadeContents, MadeDirFile) where the call
///   made no node folder, or it is gone at that point (round 12's 96);
/// - inside a folder the call made or moves, where none is there at that point (a create
///   or new folder before its home is made, a plain update; round 12's 6, and 4 forward);
/// - at `resume.done` where the forward crash leaves a record the resume does not finish
///   (Aborted or Pending: no Done path to plant in, 70; round 13's 58, W1: a move's
///   resume no longer finishes a three-step move it cannot prove);
/// - at `resume.done` with no folder (DoneDirFile) or nothing (DoneContents) in staging
///   (the Done path has no node of the call's to prove, 18; round 13's 20);
/// - the update's swap point in a kind without the swap call (never reached, 17: round
///   13's 12 and W4's five ForwardCut cells);
/// - W4 (round 14): the unlock cut at the resume's first store change where that resume
///   makes none (a move's resume decides from bytes and changes nothing; a Done record with
///   nothing to clear, 35);
/// - the unlock cut at the resume's first rename where that resume makes no rename (a
///   give back with its node not in staging, a Done or held end, 10);
/// - another writer's file at a folder move's target where the call's own node is there
///   after its switch (the plant would take the call's node, 2).
const UNBUILT: &[(&str, usize)] = &[
    ("no node folder the call made is there now", 96),
    ("no folder the call made or moves is there now", 10),
    ("the resume does not reach Done", 70),
    ("nothing in staging at resume.done", 18),
    ("the forward point is not reached", 17),
    ("the resume makes no rename", 10),
    ("the resume makes no store change", 35),
    ("the target holds a folder", 2),
];

/// The stop's put backs at the Done record's ask, measured and pinned (S5, U6): a kind
/// whose count differs fails the test, so a new put back cannot hide; every count is at
/// most `MAX_PUT_BACKS` and one reaches it (U9). A Keep Both takes one of two branches by
/// the order of the two digests (`admitted`): AdmitKeepBoth's admitted version goes to its
/// conflict name (one put back); AdmitKeepBothTakesName's takes the name and X goes to its
/// conflict name (two). An update over X: X above the new version is admitted to its own
/// conflict name; X below takes the name and the new version goes to its conflict name
/// (Checker 1's P10 and Q7).
fn m(case: Case) -> usize {
    match case {
        Case::UpdateOverXBelowShortNoSwap => 6,
        Case::UpdateOverXBelowPlainNoSwap => 5,
        Case::UpdateOverXAboveNoSwap | Case::UpdateOverXBelowShort => 4,
        Case::UpdatePlainNoSwap
        | Case::UpdateShortNoSwap
        | Case::RenameDirToShort
        | Case::UpdateOverXBelowPlain
        | Case::RenameDirFromShort => 3,
        Case::UpdateOverXAbove
        | Case::DeleteDir
        | Case::RenameToShort
        | Case::AdmitKeepBothTakesName
        | Case::RenameFromShort => 2,
        _ => 1,
    }
}

/// The kinds with a home or a folder the call makes or moves.
fn in_folder(case: Case) -> bool {
    matches!(
        case,
        Case::CreateShort
            | Case::UpdateShort
            | Case::UpdateShortNoSwap
            | Case::DeleteShort
            | Case::DeleteDir
            | Case::MkdirPlain
            | Case::MkdirShort
            | Case::RenameToShort
            | Case::RenameDirToShort
            | Case::UpdateOverXBelowShort
            | Case::UpdateOverXBelowShortNoSwap
            | Case::RenameFromShort
            | Case::RenameDirFromShort
    )
}

/// The kinds that make a node folder in the user's tree (a home or a folder node).
fn makes(case: Case) -> bool {
    matches!(
        case,
        Case::CreateShort
            | Case::MkdirPlain
            | Case::MkdirShort
            | Case::RenameToShort
            | Case::RenameDirToShort
            | Case::RenameDirFromShort
            | Case::UpdateOverXBelowShort
            | Case::UpdateOverXBelowShortNoSwap
    )
}

/// The kinds whose new version is written whole into staging (`seal_to_staging`).
fn writes(case: Case) -> bool {
    matches!(
        case,
        Case::CreatePlain
            | Case::CreateShort
            | Case::UpdatePlain
            | Case::UpdateShort
            | Case::UpdatePlainNoSwap
            | Case::UpdateShortNoSwap
            | Case::UpdateOverXAbove
            | Case::UpdateOverXAboveNoSwap
            | Case::UpdateOverXBelowPlain
            | Case::UpdateOverXBelowShort
            | Case::UpdateOverXBelowPlainNoSwap
            | Case::UpdateOverXBelowShortNoSwap
    )
}

/// The kinds on a volume without the swap call.
fn no_swap(case: Case) -> bool {
    matches!(
        case,
        Case::UpdatePlainNoSwap
            | Case::UpdateShortNoSwap
            | Case::UpdateOverXAboveNoSwap
            | Case::UpdateOverXBelowPlainNoSwap
            | Case::UpdateOverXBelowShortNoSwap
    )
}

/// Another writer's X put at the name at the swap: above (true) or below the new version.
fn x_of(case: Case) -> Option<bool> {
    match case {
        Case::UpdateOverXAbove | Case::UpdateOverXAboveNoSwap => Some(true),
        Case::UpdateOverXBelowPlain
        | Case::UpdateOverXBelowShort
        | Case::UpdateOverXBelowPlainNoSwap
        | Case::UpdateOverXBelowShortNoSwap => Some(false),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Inter {
    None,
    AtName,
    AtConflicts,
    InStaging,
    InFolder,
    /// A plant at a fixed staging name (U6): new, node and duplicate as a file; content and
    /// old as a folder. A node of the call's there is taken away first (another writer).
    StagingNew,
    StagingNode,
    StagingDuplicate,
    StagingContent,
    StagingOld,
    /// A plant named as a made folder's own inner file, in each node folder the call made.
    MadeInflated,
    MadeContents,
    MadeDirFile,
    /// A plant at the place the next put back uses (U6).
    PutBackPlace,
    /// A plant at staging/new after a crash during the write (U4).
    WritePlant,
    /// V8 (round 13): another writer's node at a move's target name, after a forward
    /// crash (a file there, or in place of the made home's object).
    AtTarget,
    /// V8, V5 (round 13): at `resume.done`, in every folder in the staging folder, a
    /// dir.c9r of another ID (in place of one there, taken away first): the Done path's
    /// dir.c9r proof keeps it.
    DoneDirFile,
    /// V8, V5: at `resume.done`, a contents.c9r of other bytes in every folder in the
    /// staging folder, and other bytes at each file there (each in place of the node
    /// there, taken away first): the Done path's digest proofs keep them.
    DoneContents,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Timing {
    AfterSeal,
    AfterCrash,
    /// After put back j (0: right after the seal), with no crash.
    AfterPutBack(usize),
    /// After the crash, an unlock cut by a lock at the resume's first ask or check, then a
    /// second unlock (Q1).
    UnlockCut,
    /// A crash during the write, before its syncs.
    DuringWrite,
    /// V8 (round 13): a crash at a forward point of the call (no stop), then the plant,
    /// then the next unlock, which finishes the record forward only where it proves it.
    Forward(&'static str),
    /// V8 (round 13): after the crash, an unlock cut by a lock at the resume's first
    /// rename ask (U2's give back, or a forward arm's step), then a second unlock.
    UnlockCutRename,
    /// W4 (round 14; C1R13-04): a crash at a forward point of the call (before any seal),
    /// then an unlock cut by a lock at the resume's first store change (a forward arm's
    /// step, or the Done path's), then a second unlock.
    ForwardCut(&'static str),
}

/// V8 (round 13): the forward crash points of each kind, in the order the call reaches
/// them: each leaves its record before Done, for the next unlock's forward arms.
fn forward_points(case: Case) -> &'static [&'static str] {
    match case {
        Case::CreatePlain | Case::CreateShort => &["create.after_stage", "create.after_publish"],
        Case::UpdatePlain
        | Case::UpdateShort
        | Case::UpdatePlainNoSwap
        | Case::UpdateShortNoSwap
        | Case::UpdateOverXAbove
        | Case::UpdateOverXAboveNoSwap
        | Case::UpdateOverXBelowPlain
        | Case::UpdateOverXBelowShort
        | Case::UpdateOverXBelowPlainNoSwap
        | Case::UpdateOverXBelowShortNoSwap => &["update.after_stage", "update.after_swap"],
        Case::AdmitKeepBoth => &["admit.after_stage"],
        Case::AdmitKeepBothTakesName => &["admit.after_stage", "admit.after_move_old"],
        Case::DeletePlain | Case::DeleteShort => &["delete.after_aside", "delete.after_published"],
        Case::DeleteDir => &["rmdir.after_aside", "rmdir.after_content"],
        Case::MkdirPlain | Case::MkdirShort => &["mkdir.after_content", "mkdir.after_link"],
        Case::RenamePlain => &["rename.before_switch"],
        Case::RenameToShort
        | Case::RenameDirToShort
        | Case::RenameFromShort
        | Case::RenameDirFromShort => &[
            "rename.before_switch",
            "rename.after_partial",
            "rename.after_switch",
        ],
    }
}

type Cell5 = (Case, Option<usize>, Inter, Timing);

fn cells() -> Vec<Cell5> {
    let mut out = Vec::new();
    for case in CASES {
        out.push((case, None, Inter::None, Timing::AfterSeal));
        for k in 0..=m(case) {
            out.push((case, Some(k), Inter::None, Timing::AfterSeal));
        }
        let mut inters = vec![Inter::AtName, Inter::AtConflicts, Inter::InStaging];
        if in_folder(case) {
            inters.push(Inter::InFolder);
        }
        inters.extend([
            Inter::StagingNew,
            Inter::StagingNode,
            Inter::StagingDuplicate,
            Inter::StagingContent,
            Inter::StagingOld,
        ]);
        if makes(case) {
            inters.extend([Inter::MadeInflated, Inter::MadeContents, Inter::MadeDirFile]);
        }
        for inter in inters {
            out.push((case, None, inter, Timing::AfterSeal));
            for k in 0..=m(case) {
                out.push((case, Some(k), inter, Timing::AfterSeal));
                out.push((case, Some(k), inter, Timing::AfterCrash));
            }
        }
        for j in 0..m(case) {
            out.push((case, None, Inter::PutBackPlace, Timing::AfterPutBack(j)));
        }
        for k in 0..=m(case) {
            out.push((case, Some(k), Inter::None, Timing::UnlockCut));
        }
        if writes(case) {
            out.push((case, None, Inter::WritePlant, Timing::DuringWrite));
        }
    }
    // V8 (round 13): the forward-crash family (plants at the source, the target, the made
    // home or moved folder, and the Done path's), DuringWrite with no plant, and the unlock
    // cut at the resume's first rename (U2's give back or a forward arm).
    for case in CASES {
        for &point in forward_points(case) {
            let mut inters = vec![Inter::None, Inter::AtName];
            if target_name(case).is_some() {
                inters.push(Inter::AtTarget);
            }
            if in_folder(case) {
                inters.push(Inter::InFolder);
            }
            inters.extend([Inter::DoneDirFile, Inter::DoneContents]);
            for inter in inters {
                out.push((case, None, inter, Timing::Forward(point)));
            }
        }
        if writes(case) {
            out.push((case, None, Inter::None, Timing::DuringWrite));
        }
        if is_dir_case(case) {
            for k in 0..=m(case) {
                out.push((case, Some(k), Inter::None, Timing::UnlockCutRename));
            }
        }
    }
    // W4 (round 14): the unlock cut inside a forward arm, at each forward point.
    for case in CASES {
        for &point in forward_points(case) {
            out.push((case, None, Inter::None, Timing::ForwardCut(point)));
        }
    }
    out
}

/// The record's own name, and whether it is shortened.
fn record_name(case: Case) -> (String, bool) {
    match case {
        Case::CreatePlain => ("n.bin".to_owned(), false),
        Case::UpdatePlain
        | Case::UpdatePlainNoSwap
        | Case::UpdateOverXAbove
        | Case::UpdateOverXAboveNoSwap
        | Case::UpdateOverXBelowPlain
        | Case::UpdateOverXBelowPlainNoSwap
        | Case::DeletePlain
        | Case::RenamePlain
        | Case::RenameToShort => ("u.bin".to_owned(), false),
        Case::AdmitKeepBoth | Case::AdmitKeepBothTakesName => ("a.bin".to_owned(), false),
        Case::DeleteDir | Case::RenameDirToShort => ("e".to_owned(), false),
        Case::MkdirPlain => ("m".to_owned(), false),
        Case::CreateShort
        | Case::UpdateShort
        | Case::UpdateShortNoSwap
        | Case::UpdateOverXBelowShort
        | Case::UpdateOverXBelowShortNoSwap
        | Case::DeleteShort
        | Case::MkdirShort
        | Case::RenameFromShort
        | Case::RenameDirFromShort => (long_name(), true),
    }
}

/// A move's target name, and whether it is shortened.
fn target_name(case: Case) -> Option<(String, bool)> {
    match case {
        Case::RenamePlain | Case::RenameFromShort => Some(("w.bin".to_owned(), false)),
        Case::RenameToShort | Case::RenameDirToShort => Some((long_name(), true)),
        Case::RenameDirFromShort => Some(("f".to_owned(), false)),
        _ => None,
    }
}

fn is_dir_case(case: Case) -> bool {
    matches!(
        case,
        Case::DeleteDir | Case::RenameDirToShort | Case::RenameDirFromShort
    )
}

fn top_dir(path: &Path) -> PathBuf {
    path.join(dir_path(&ENC, &MAC, b""))
}

/// The node of a top-level name: the entry itself, or a shortened name's home.
fn top_node(path: &Path, name: &str, short: bool) -> PathBuf {
    let stored = raw_name(&ENC, &MAC, b"", name);
    if short {
        top_dir(path).join(deflated(&stored))
    } else {
        top_dir(path).join(stored)
    }
}

/// Where a top-level file's version sits: the entry, or a shortened home's CONTENTS.
fn version_path(path: &Path, name: &str, short: bool) -> PathBuf {
    let node = top_node(path, name, short);
    if short {
        node.join("contents.c9r")
    } else {
        node
    }
}

fn conflict_path(path: &Path, sha: &str) -> PathBuf {
    top_node(path, &format!("conflict-{sha}.bin"), false)
}

fn rel(path: &Path, p: &Path) -> String {
    p.strip_prefix(path).unwrap().to_str().unwrap().to_owned()
}

fn stagings(path: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(path)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".larsal-staging-")
        })
        .map(|e| e.path())
        .collect()
}

/// The user's tree (`d/...`) and every staging folder, by path relative to the vault
/// folder, with each file's SHA-256 and each folder as `path/` (INV-R's snapshot).
fn snapshot(path: &Path) -> BTreeMap<String, String> {
    let mut all: BTreeMap<String, String> = raw_tree(&path.join("d"))
        .into_iter()
        .map(|(k, v)| (format!("d/{k}"), v))
        .collect();
    for s in stagings(path) {
        let name = rel(path, &s);
        all.insert(format!("{name}/"), String::new());
        for (k, v) in raw_tree(&s) {
            all.insert(format!("{name}/{k}"), v);
        }
    }
    all
}

/// Every record folder in the stores now.
fn op_dirs(stores: &Path) -> BTreeSet<PathBuf> {
    let mut all = BTreeSet::new();
    let Ok(stores) = std::fs::read_dir(stores.join("recovery")) else {
        return all;
    };
    for store in stores.filter_map(Result::ok) {
        let Ok(ops) = std::fs::read_dir(store.path()) else {
            continue;
        };
        for op in ops.filter_map(Result::ok) {
            if op.file_name().to_string_lossy().starts_with("op-") {
                all.insert(op.path());
            }
        }
    }
    all
}

/// The record copies of a record folder now, by name, with their SHA-256.
fn copies(op: &Path) -> BTreeMap<String, String> {
    ["base", "new"]
        .into_iter()
        .filter_map(|n| {
            std::fs::read(op.join(n))
                .ok()
                .map(|b| (n.to_owned(), sha256_hex(&b)))
        })
        .collect()
}

/// Every name of the root listing and of each folder in it, with whether it opens (a file
/// reads, a folder lists). Rows with no proven name are no names.
fn opens(fx: &Fx) -> BTreeMap<String, bool> {
    fn rows(fx: &Fx, dir: &Node) -> Vec<crate::Entry> {
        let Ok(mut listing) = fx.vault.open_listing(dir) else {
            return Vec::new();
        };
        let mut all = Vec::new();
        while let Ok(page) = listing.next_page(256) {
            if page.is_empty() {
                break;
            }
            all.extend(page);
        }
        all
    }
    fn open(fx: &Fx, e: &crate::Entry) -> bool {
        match e.kind {
            Kind::File => fx
                .vault
                .read_to(&e.node, &mut Vec::new(), &mut go())
                .is_ok(),
            Kind::Dir => fx
                .vault
                .open_listing(&e.node)
                .and_then(|mut l| l.next_page(1))
                .is_ok(),
            _ => false,
        }
    }
    let mut out = BTreeMap::new();
    let root = fx.root();
    for e in rows(fx, &root) {
        let Some(name) = e.name.as_ref().map(|n| n.expose().to_owned()) else {
            continue;
        };
        out.insert(name.clone(), open(fx, &e));
        if e.kind == Kind::Dir {
            for inner in rows(fx, &e.node) {
                if let Some(n) = inner.name.as_ref() {
                    out.insert(format!("{name}/{}", n.expose()), open(fx, &inner));
                }
            }
        }
    }
    out
}

struct Prep {
    node: Option<Node>,
    base: Option<crate::Digest>,
    /// A Keep Both's admitted version, on the kind's side of X's digest.
    admit: Vec<u8>,
}

/// A version of another writer whose digest is below `of` (it keeps or takes the name) or
/// above it (it goes to its own conflict name): a Keep Both's admitted version beside the
/// user's, the version another writer then puts at its name beside the admitted one, and an
/// update's X beside the new version. `of` is the digest of bytes with a random nonce, or
/// was chosen by one, so the side is chosen in each run. An X fixed before the call (its
/// digest began ff) fell on the other side of up to one new version in 256, and that cell
/// ran as the other kind: the rows rounds 14 and 15 saw change (F-1295).
fn beside(of: &str, below: bool) -> Vec<u8> {
    (0u64..)
        .map(|i| seal_plain(&ENC, &i.to_le_bytes()))
        .find(|raw| {
            let sha = sha256_hex(raw);
            if below { *sha < *of } else { *sha > *of }
        })
        .unwrap()
}

fn prepare(case: Case, fx: &Fx) -> Prep {
    let root = fx.root();
    let (name, _) = record_name(case);
    let (node, base) = match case {
        Case::CreatePlain | Case::CreateShort | Case::MkdirPlain | Case::MkdirShort => (None, None),
        Case::AdmitKeepBoth | Case::AdmitKeepBothTakesName => {
            (Some(fx.write(&root, &name, &demo_bytes(5_000, 32))), None)
        }
        Case::DeleteDir | Case::RenameDirToShort | Case::RenameDirFromShort => {
            (Some(fx.vault.make_dir(&root, &name).unwrap()), None)
        }
        _ => {
            let n = fx.write(&root, &name, &demo_bytes(5_000, 31));
            let b = fx.digest(&n);
            (Some(n), Some(b))
        }
    };
    let admit = match case {
        Case::AdmitKeepBoth | Case::AdmitKeepBothTakesName => beside(
            &fx.digest(node.as_ref().unwrap()).hex(),
            case == Case::AdmitKeepBothTakesName,
        ),
        _ => Vec::new(),
    };
    Prep { node, base, admit }
}

fn perform(case: Case, fx: &Fx, p: &Prep) -> Result<(), Error> {
    let root = fx.root();
    let edit = demo_bytes(4_000, 34);
    let node = || p.node.as_ref().unwrap();
    match case {
        Case::CreatePlain | Case::CreateShort => {
            let (name, _) = record_name(case);
            fx.vault
                .create_file(&root, &name, &mut &edit[..], edit.len() as u64, &mut go())
                .map(drop)
        }
        Case::UpdatePlain
        | Case::UpdateShort
        | Case::UpdatePlainNoSwap
        | Case::UpdateShortNoSwap
        | Case::UpdateOverXAbove
        | Case::UpdateOverXAboveNoSwap
        | Case::UpdateOverXBelowPlain
        | Case::UpdateOverXBelowShort
        | Case::UpdateOverXBelowPlainNoSwap
        | Case::UpdateOverXBelowShortNoSwap => fx
            .vault
            .update_file(
                node(),
                p.base.as_ref().unwrap(),
                &mut &edit[..],
                edit.len() as u64,
                &mut go(),
            )
            .map(drop),
        Case::AdmitKeepBoth | Case::AdmitKeepBothTakesName => {
            let raw = &p.admit;
            fx.vault
                .admit_version(&root, "a.bin", &mut &raw[..], raw.len() as u64, &mut go())
                .map(drop)
        }
        Case::DeletePlain | Case::DeleteShort => {
            fx.vault
                .delete_file(node(), p.base.as_ref().unwrap(), &mut |_, _| true)
        }
        Case::DeleteDir => fx.vault.delete_dir(node(), &mut |_, _| true),
        Case::MkdirPlain | Case::MkdirShort => {
            let (name, _) = record_name(case);
            fx.vault.make_dir(&root, &name).map(drop)
        }
        Case::RenamePlain
        | Case::RenameToShort
        | Case::RenameDirToShort
        | Case::RenameFromShort
        | Case::RenameDirFromShort => {
            let (to, _) = target_name(case).unwrap();
            fx.vault.rename(node(), &root, &to).map(drop)
        }
    }
}

/// W3 (round 14; C1R13-03): whether the bytes after the unlock show the call's change
/// whole, without asking the product what it did: the record's object at its target by its
/// ID or digest, and the source as the call leaves it. A version written (a create, an
/// update, a kept version): the record's NEW copy's bytes at the record's name or at their
/// own conflict name. A file deleted: the user's version nowhere in the user's tree. A
/// folder deleted: its dir.c9r (the ID) and its content folder's backup nowhere in it. A
/// new folder: a node at the name whose dir.c9r names a content folder that is there. A
/// move: the user's version (a file) or the folder's dir.c9r (its ID) at the target place,
/// and no node at the source.
fn done_by_bytes(
    case: Case,
    path: &Path,
    objects: &[(&str, Vec<u8>, Vec<String>, String)],
    new_sha: Option<&str>,
    after: &BTreeMap<String, String>,
) -> bool {
    let (name, short) = record_name(case);
    let node_at = rel(path, &top_node(path, &name, short));
    let in_user = |sha: &str| {
        after
            .iter()
            .any(|(k, v)| k.starts_with("d/") && v.as_str() == sha)
    };
    let object = |what: &str| {
        objects
            .iter()
            .find(|(w, ..)| *w == what)
            .map(|(_, bytes, ..)| sha256_hex(bytes))
    };
    match case {
        Case::DeletePlain | Case::DeleteShort => {
            object("the user's version").is_some_and(|sha| !in_user(&sha))
        }
        Case::DeleteDir => ["the folder's DIR_FILE", "the folder's BACKUP"]
            .iter()
            .all(|what| object(what).is_some_and(|sha| !in_user(&sha))),
        Case::MkdirPlain | Case::MkdirShort => {
            let dir_file = format!("{node_at}/dir.c9r");
            std::fs::read(path.join(&dir_file)).is_ok_and(|id| {
                let backup = path.join(dir_path(&ENC, &MAC, &id)).join("dirid.c9r");
                after.get(&dir_file) == Some(&sha256_hex(&id))
                    && after.contains_key(&rel(path, &backup))
            })
        }
        Case::RenamePlain
        | Case::RenameToShort
        | Case::RenameDirToShort
        | Case::RenameFromShort
        | Case::RenameDirFromShort => {
            let (to, to_short) = target_name(case).unwrap();
            let (what, at) = if is_dir_case(case) {
                (
                    "the folder's DIR_FILE",
                    top_node(path, &to, to_short).join("dir.c9r"),
                )
            } else {
                ("the user's version", version_path(path, &to, to_short))
            };
            let at = rel(path, &at);
            object(what).is_some_and(|sha| after.get(&at) == Some(&sha))
                && !after.keys().any(|k| under(k, &node_at))
        }
        _ => new_sha.is_some_and(|sha| {
            [version_path(path, &name, short), conflict_path(path, sha)]
                .iter()
                .any(|at| after.get(&rel(path, at)).map(String::as_str) == Some(sha))
        }),
    }
}

/// A change of the user's tree (below `d/`) a plant made, for INV-3's expected tree.
enum Change {
    Set(String, String),
    Gone(String),
}

/// One node the test planted: its bytes, and its full path (relative to the vault
/// folder); `alt`, the full path it has when the folder it was planted in goes back to the
/// place that folder left (a taken folder's exact inverse), if that differs.
struct Plant {
    bytes: Vec<u8>,
    at: String,
    alt: Option<String>,
}

/// What a cell's hook needs, shared with the hook.
struct Ctx {
    case: Case,
    path: PathBuf,
    top: PathBuf,
    base: Option<crate::Digest>,
    /// The digest of a Keep Both's admitted version.
    admit: Option<String>,
    dir_id: Option<Vec<u8>>,
    ops_before: BTreeSet<PathBuf>,
    /// The user's tree before the call, for the made folders.
    tree_before: BTreeMap<String, String>,
    seed: u8,
    plants: RefCell<Vec<Plant>>,
    changes: RefCell<Vec<Change>>,
    /// Why the interference could not be built, if it could not.
    unbuilt: RefCell<Option<String>>,
    /// The names whose node holds a plant (INV-5 does not hold them to opening).
    planted_nodes: RefCell<BTreeSet<String>>,
    /// The SHA-256 of each file the test took out of the vault folder (another writer took
    /// the call's node at a staging name).
    taken: RefCell<BTreeSet<String>>,
    /// The call's record copies at the seal.
    sealed: RefCell<Option<(PathBuf, BTreeMap<String, String>)>>,
}

impl Ctx {
    fn next_bytes(&self) -> Vec<u8> {
        let n = self.plants.borrow().len();
        seal_plain(&ENC, &demo_bytes(900 + 37 * n, self.seed))
    }

    /// A plant of `bytes` at `at`, recorded for INV-1 and, in the user's tree, INV-3.
    fn put_bytes(&self, at: &Path, bytes: Vec<u8>, alt: Option<String>) {
        std::fs::write(at, &bytes).unwrap();
        let r = rel(&self.path, at);
        if let Some(d) = r.strip_prefix("d/") {
            self.changes
                .borrow_mut()
                .push(Change::Set(d.to_owned(), sha256_hex(&bytes)));
        }
        self.plants.borrow_mut().push(Plant { bytes, at: r, alt });
    }

    fn put(&self, at: &Path, alt: Option<String>) {
        let bytes = self.next_bytes();
        self.put_bytes(at, bytes, alt);
    }

    fn away(&self, node: &Path) {
        let n = self.plants.borrow().len();
        let r = rel(&self.path, node);
        std::fs::rename(node, self.top.join(format!("moved-away-{n}"))).unwrap();
        if let Some(d) = r.strip_prefix("d/") {
            self.changes
                .borrow_mut()
                .push(Change::Gone(format!("{d}/")));
        }
    }

    /// Another writer takes the call's node at `at` in its staging folder out of the vault
    /// folder; its bytes are kept, outside, by the test.
    fn take_away(&self, at: &Path) {
        let n = self.plants.borrow().len();
        let to = self.top.join(format!("taken-away-{n}"));
        std::fs::rename(at, &to).unwrap();
        let mut taken = self.taken.borrow_mut();
        if to.is_dir() {
            taken.extend(raw_tree(&to).into_values().filter(|v| !v.is_empty()));
        } else {
            taken.insert(sha256_hex(&std::fs::read(&to).unwrap()));
        }
    }

    fn mkdir(&self, at: &Path) {
        std::fs::create_dir(at).unwrap();
        if let Some(d) = rel(&self.path, at).strip_prefix("d/") {
            self.changes
                .borrow_mut()
                .push(Change::Set(format!("{d}/"), String::new()));
        }
    }

    /// The record folder the call made.
    fn op(&self, stores: &Path) -> Option<PathBuf> {
        op_dirs(stores).difference(&self.ops_before).next().cloned()
    }

    fn plant(&self, inter: Inter, stores: &Path) {
        match inter {
            Inter::None | Inter::PutBackPlace => {}
            Inter::AtName => self.at_name(),
            Inter::AtConflicts => self.at_conflicts(stores),
            Inter::InStaging => match stagings(&self.path).pop() {
                Some(s) => self.put(&s.join("planted.c9r"), None),
                None => *self.unbuilt.borrow_mut() = Some("no staging folder".to_owned()),
            },
            Inter::InFolder => self.in_folder(),
            Inter::StagingNew | Inter::WritePlant => self.at_staging("new", false),
            Inter::StagingNode => self.at_staging("node", false),
            Inter::StagingDuplicate => self.at_staging("duplicate", false),
            Inter::StagingContent => self.at_staging("content", true),
            Inter::StagingOld => self.at_staging("old", true),
            Inter::MadeInflated => self.in_made("name.c9s"),
            Inter::MadeContents => self.in_made("contents.c9r"),
            Inter::MadeDirFile => self.in_made("dir.c9r"),
            Inter::AtTarget => self.at_target(),
            // Planted by the unlock's own hook, at `resume.done`.
            Inter::DoneDirFile | Inter::DoneContents => {}
        }
    }

    /// V8 (round 13): another writer's node at a move's target: a file at a plain target
    /// (one there replaced), or another writer's object in the made home at a shortened
    /// target (one there taken away first); a target with no node gets a home of its own.
    fn at_target(&self) {
        let Some((t, short)) = target_name(self.case) else {
            *self.unbuilt.borrow_mut() = Some("no target".to_owned());
            return;
        };
        let node = top_node(&self.path, &t, short);
        if !short {
            if node.is_dir() {
                *self.unbuilt.borrow_mut() = Some("the target holds a folder".to_owned());
                return;
            }
            if node.exists() {
                self.take_away(&node);
            }
            self.put(&node, None);
        } else {
            if !node.is_dir() {
                self.mkdir(&node);
            }
            let object = node.join(if is_dir_case(self.case) {
                "dir.c9r"
            } else {
                "contents.c9r"
            });
            if object.exists() {
                self.take_away(&object);
            }
            self.put(&object, None);
        }
        let mut nodes = self.planted_nodes.borrow_mut();
        nodes.insert(t);
        nodes.insert(record_name(self.case).0);
    }

    /// V8, V5 (round 13): the Done path's plants, at `resume.done`, in the staging folder
    /// the resume is finishing: in each folder there, a dir.c9r of another ID
    /// (`DoneDirFile`) or a contents.c9r of other bytes (`DoneContents`); with
    /// `DoneContents`, other bytes at each file there too. A node there of that name is
    /// taken away first (another writer).
    fn at_done(&self, inter: Inter) {
        let Some(s) = stagings(&self.path).pop() else {
            *self.unbuilt.borrow_mut() = Some("no staging folder at resume.done".to_owned());
            return;
        };
        let mut any = false;
        let mut names: Vec<_> = std::fs::read_dir(&s)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        names.sort();
        for at in names {
            if at.is_dir() {
                let leaf = if inter == Inter::DoneDirFile {
                    "dir.c9r"
                } else {
                    "contents.c9r"
                };
                let file = at.join(leaf);
                if std::fs::symlink_metadata(&file).is_ok() {
                    self.take_away(&file);
                }
                // A folder delete's node, proven the call's own by its ID, goes from `node`
                // to `gone` in one rename before it is cleared (clear_aside): a plant in it
                // goes with its folder, as in a taken folder's exact inverse (INV-1).
                let alt = at
                    .file_name()
                    .is_some_and(|n| n == "node")
                    .then(|| rel(&self.path, &s.join("gone").join(leaf)));
                if inter == Inter::DoneDirFile {
                    let n = self.plants.borrow().len();
                    let id = format!("00000000-0000-4000-8000-00000000d{n:03}");
                    self.put_bytes(&file, id.into_bytes(), alt);
                } else {
                    self.put(&file, alt);
                }
                any = true;
            } else if inter == Inter::DoneContents {
                self.take_away(&at);
                self.put(&at, None);
                any = true;
            }
        }
        if !any {
            *self.unbuilt.borrow_mut() = Some("nothing in staging at resume.done".to_owned());
        }
        let (rname, _) = record_name(self.case);
        let mut nodes = self.planted_nodes.borrow_mut();
        nodes.insert(rname);
        nodes.extend(target_name(self.case).map(|(t, _)| t));
    }

    /// Another writer's node at the record's name: it replaces the file there, or makes
    /// one; a folder there goes away first (another writer moved it out).
    fn at_name(&self) {
        let (name, short) = record_name(self.case);
        let node = top_node(&self.path, &name, short);
        if !short {
            if node.is_dir() {
                self.away(&node);
            } else if node.exists() {
                std::fs::remove_file(&node).unwrap();
            }
            // An admission's resume compares the version at its name with the admitted one,
            // so the plant lies on the side the user's version had (F-1295).
            let bytes = match &self.admit {
                Some(new) => beside(new, self.case == Case::AdmitKeepBoth),
                None => self.next_bytes(),
            };
            self.put_bytes(&node, bytes, None);
            return;
        }
        if node.join("dir.c9r").exists() {
            self.away(&node);
        }
        if !node.is_dir() {
            self.mkdir(&node);
        }
        let inflated = node.join("name.c9s");
        if !inflated.exists() {
            let stored = raw_name(&ENC, &MAC, b"", &name);
            std::fs::write(&inflated, stored.as_bytes()).unwrap();
            if let Some(d) = rel(&self.path, &inflated).strip_prefix("d/") {
                self.changes
                    .borrow_mut()
                    .push(Change::Set(d.to_owned(), sha256_hex(stored.as_bytes())));
            }
        }
        let contents = node.join("contents.c9r");
        if contents.exists() {
            std::fs::remove_file(&contents).unwrap();
        }
        self.put(&contents, None);
    }

    /// Other writers' versions at the base's and the new version's conflict names, each
    /// only where the name is free; a kind with no such version takes a stand-in name.
    fn at_conflicts(&self, stores: &Path) {
        let zeros = "0".repeat(64);
        let base = self.base.as_ref().map_or(zeros.clone(), |b| b.hex());
        let new = self
            .op(stores)
            .and_then(|op| std::fs::read(op.join("new")).ok())
            .map_or(zeros, |b| sha256_hex(&b));
        let mut taken = Vec::new();
        for sha in [base, new] {
            let at = conflict_path(&self.path, &sha);
            if at.exists() {
                taken.push(sha);
                continue;
            }
            self.put(&at, None);
        }
        if self.plants.borrow().is_empty() {
            *self.unbuilt.borrow_mut() = Some(format!("both conflict names taken: {taken:?}"));
        }
    }

    /// Another writer's node inside a folder the call made or moves, wherever it is now;
    /// a folder the call took into staging has its place back in the tree too (`alt`).
    fn in_folder(&self) {
        let (name, short) = record_name(self.case);
        let home = top_node(&self.path, &name, short);
        let staging = stagings(&self.path).pop();
        let in_staging = |n: &str| staging.as_ref().map(|s| s.join(n)).filter(|p| p.is_dir());
        let target = target_name(self.case).map(|(t, s)| top_node(&self.path, &t, s));
        let content_of = |id: &[u8]| self.path.join(dir_path(&ENC, &MAC, id));
        let made_id = || std::fs::read(home.join("dir.c9r")).ok();
        let here = |p: &PathBuf| Some(p.clone()).filter(|p| p.is_dir());
        let (place, back): (Option<PathBuf>, Option<PathBuf>) = match self.case {
            Case::CreateShort => match here(&home) {
                Some(h) => (Some(h), None),
                None => (in_staging("home"), None),
            },
            Case::UpdateShort
            | Case::UpdateShortNoSwap
            | Case::UpdateOverXBelowShort
            | Case::UpdateOverXBelowShortNoSwap => (here(&home), None),
            Case::DeleteShort => match here(&home) {
                Some(h) => (Some(h), None),
                None => (in_staging("node"), Some(home.clone())),
            },
            Case::DeleteDir => {
                let content = self.dir_id.as_deref().map(content_of);
                match content.as_ref().and_then(here) {
                    Some(c) => (Some(c), None),
                    None => (in_staging("content"), content),
                }
            }
            Case::MkdirPlain | Case::MkdirShort => {
                match made_id().map(|id| content_of(&id)).as_ref().and_then(here) {
                    Some(c) => (Some(c), None),
                    None => (here(&home), None),
                }
            }
            Case::RenameToShort => (target.as_ref().and_then(here), None),
            Case::RenameDirToShort | Case::RenameFromShort | Case::RenameDirFromShort => {
                match target.as_ref().and_then(here) {
                    Some(t) => (Some(t), None),
                    None => match here(&home) {
                        Some(h) => (Some(h), None),
                        None => (in_staging("old"), Some(home.clone())),
                    },
                }
            }
            _ => (None, None),
        };
        match place {
            Some(dir) => {
                let alt = back.map(|b| rel(&self.path, &b.join("planted.c9r")));
                self.put(&dir.join("planted.c9r"), alt);
                // The node it is in may not read as the format's now: another writer's.
                let mut nodes = self.planted_nodes.borrow_mut();
                nodes.insert(name);
                nodes.extend(target_name(self.case).map(|(t, _)| t));
            }
            None => {
                *self.unbuilt.borrow_mut() =
                    Some("no folder the call made or moves is there now".to_owned());
            }
        }
    }

    /// A plant at a fixed staging name (U6): a file, or a folder holding a file and a
    /// dir.c9r of another ID. A node of the call's at that name is taken away first.
    fn at_staging(&self, name: &str, folder: bool) {
        let Some(s) = stagings(&self.path).pop() else {
            *self.unbuilt.borrow_mut() = Some("no staging folder".to_owned());
            return;
        };
        let at = s.join(name);
        if std::fs::symlink_metadata(&at).is_ok() {
            self.take_away(&at);
            // The call's object no longer has all its parts: INV-5 does not hold its
            // names to opening.
            let (rname, _) = record_name(self.case);
            let mut nodes = self.planted_nodes.borrow_mut();
            nodes.insert(rname);
            nodes.extend(target_name(self.case).map(|(t, _)| t));
        }
        if folder {
            std::fs::create_dir(&at).unwrap();
            self.put(&at.join("planted.c9r"), None);
            self.put_bytes(&at.join("dir.c9r"), b"another-writers-id".to_vec(), None);
        } else {
            self.put(&at, None);
        }
    }

    /// A plant named `inner` in each node folder the call made in the user's tree: added
    /// under it, or in place of the file of that name, which another writer takes out of
    /// the vault folder first (its bytes kept by the test, as at a staging name).
    fn in_made(&self, inner: &str) {
        let now = raw_tree(&self.path.join("d"));
        let made: Vec<String> = now
            .keys()
            .filter(|k| {
                k.ends_with('/')
                    && !self.tree_before.contains_key(*k)
                    && (k.ends_with(".c9s/") || k.ends_with(".c9r/"))
            })
            .cloned()
            .collect();
        if made.is_empty() {
            *self.unbuilt.borrow_mut() =
                Some("no node folder the call made is there now".to_owned());
            return;
        }
        for dir in made {
            let at = self.path.join("d").join(&dir).join(inner);
            if at.exists() {
                self.take_away(&at);
            }
            self.put(&at, None);
        }
        let (name, _) = record_name(self.case);
        let mut nodes = self.planted_nodes.borrow_mut();
        nodes.insert(name);
        nodes.extend(target_name(self.case).map(|(t, _)| t));
    }

    /// A plant at the place the next put back uses, as the stop shows it (U6): inside the
    /// folder a put back empties; at a name a put back renames to (a node there is
    /// replaced, as another writer).
    fn at_put_back_place(&self) {
        let Some((dir, name, inside)) = NEXT_PUT_BACK.with(|n| n.borrow_mut().take()) else {
            *self.unbuilt.borrow_mut() = Some("no put back left".to_owned());
            return;
        };
        let bytes = self.next_bytes();
        let made = if inside {
            larsal_platform::macos::open_dir_in(&dir, &name)
                .and_then(|home| {
                    larsal_platform::macos::create_in(&home, OsStr::new("planted.c9r"), 0o600)
                })
                .and_then(|mut f| f.write_all(&bytes))
        } else {
            match larsal_platform::macos::info_in(&dir, &name) {
                Ok(i) if i.kind == larsal_platform::macos::NodeType::Dir => {
                    *self.unbuilt.borrow_mut() = Some("the place holds a folder".to_owned());
                    return;
                }
                Ok(_) => larsal_platform::macos::remove_in(&dir, &name),
                Err(_) => Ok(()),
            }
            .and_then(|()| larsal_platform::macos::create_in(&dir, &name, 0o600))
            .and_then(|mut f| f.write_all(&bytes))
        };
        if let Err(e) = made {
            *self.unbuilt.borrow_mut() = Some(format!("the plant failed: {e}"));
            return;
        }
        let want = sha256_hex(&bytes);
        let Some(at) = raw_tree(&self.path)
            .into_iter()
            .find(|(_, v)| *v == want)
            .map(|(k, _)| k)
        else {
            *self.unbuilt.borrow_mut() = Some("the plant is not in the vault folder".to_owned());
            return;
        };
        if let Some(d) = at.strip_prefix("d/") {
            self.changes
                .borrow_mut()
                .push(Change::Set(d.to_owned(), want));
        }
        let (rname, _) = record_name(self.case);
        let mut nodes = self.planted_nodes.borrow_mut();
        nodes.insert(rname);
        nodes.extend(target_name(self.case).map(|(t, _)| t));
        drop(nodes);
        self.plants.borrow_mut().push(Plant {
            bytes,
            at,
            alt: None,
        });
    }
}

/// One cell's row of the table and what it broke.
struct Row {
    line: String,
    bad: Vec<String>,
    put_backs: Option<usize>,
    unbuilt: Option<String>,
}

/// The journal asks of a whole run of `case`: the last is its Done record's.
fn asks_of(case: Case) -> usize {
    let fx = fx("s5n");
    let p = prepare(case, &fx);
    let before = Rc::new(RefCell::new(None));
    arm(
        case,
        &fx,
        &before,
        Rc::new(RefCell::new(Box::new(|_: &str| {}))),
    );
    let n = Rc::new(Cell::new(0usize));
    let c = Rc::clone(&n);
    seam::at_points(move |point, _| {
        if point == Point::Ask(Op::Journal) {
            c.set(c.get() + 1);
        }
        false
    });
    let got = perform(case, &fx, &p);
    seam::clear();
    SWAP_UNSUPPORTED.with(|s| s.set(false));
    assert_eq!(got, Ok(()), "{case:?}: a whole run");
    let _ = std::fs::remove_dir_all(&fx.top);
    n.get()
}

type Hook = Rc<RefCell<Box<dyn FnMut(&str)>>>;

/// The case's own setup for a run: the volume without the swap call, and X put at the
/// name at the swap, on the kind's side of the new version staged there (the tree before
/// the call then holds X).
fn arm(case: Case, fx: &Fx, before: &Rc<RefCell<Option<BTreeMap<String, String>>>>, hook: Hook) {
    let no_swap = no_swap(case);
    if no_swap {
        SWAP_UNSUPPORTED.with(|s| s.set(true));
    }
    let x_at = x_of(case).map(|above| {
        let (name, short) = record_name(case);
        (above, version_path(&fx.path, &name, short))
    });
    let (b, path) = (Rc::clone(before), fx.path.clone());
    seam::at_every_point(move |now| {
        if now == "update.swap" {
            if let Some((above, at)) = &x_at {
                let new = std::fs::read(stagings(&path)[0].join("new")).unwrap();
                std::fs::remove_file(at).unwrap();
                std::fs::write(at, beside(&sha256_hex(&new), !above)).unwrap();
                *b.borrow_mut() = Some(raw_tree(&path.join("d")));
            }
            if no_swap {
                seam::fail_at("update.swap", Error::Io);
            }
        }
        (hook.borrow_mut())(now);
    });
}

/// Whether `p` is `node` or inside it.
fn under(p: &str, node: &str) -> bool {
    p == node || p.starts_with(&format!("{node}/"))
}

#[allow(clippy::too_many_lines)]
fn run_cell(index: usize, cell: Cell5, asks: usize) -> Row {
    let (case, k, inter, timing) = cell;
    let mut fx = fx("s5");
    let p = prepare(case, &fx);
    let (name, short) = record_name(case);
    let tree_before = raw_tree(&fx.path.join("d"));
    let before: Rc<RefCell<Option<BTreeMap<String, String>>>> =
        Rc::new(RefCell::new(Some(tree_before.clone())));
    let opened_before = opens(&fx);
    let ids_before: BTreeSet<String> = fx
        .vault
        .recovery_items()
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    // The user's objects before the call, each with its own places (the record's name, a
    // move's target) and the node of its first place: a version, a folder's DIR_FILE and
    // its content folder's BACKUP. A version FIL-06.10's order puts at its conflict name in
    // a Keep Both cell has that place too (INV-2).
    let mut objects: Vec<(&str, Vec<u8>, Vec<String>, String)> = Vec::new();
    let node_at = rel(&fx.path, &top_node(&fx.path, &name, short));
    let version = version_path(&fx.path, &name, short);
    if version.is_file() && x_of(case).is_none() {
        let bytes = std::fs::read(&version).unwrap();
        let mut at = vec![rel(&fx.path, &version)];
        if case == Case::AdmitKeepBothTakesName {
            at.push(rel(&fx.path, &conflict_path(&fx.path, &sha256_hex(&bytes))));
        }
        if let Some((t, s)) = target_name(case) {
            at.push(rel(&fx.path, &version_path(&fx.path, &t, s)));
        }
        objects.push(("the user's version", bytes, at, node_at.clone()));
    }
    let dir_id = p.node.as_ref().and_then(|n| n.dir_id.clone());
    if let Some(id) = dir_id.as_ref().filter(|_| is_dir_case(case)) {
        let mut at = vec![rel(
            &fx.path,
            &top_node(&fx.path, &name, short).join("dir.c9r"),
        )];
        if let Some((t, s)) = target_name(case) {
            at.push(rel(&fx.path, &top_node(&fx.path, &t, s).join("dir.c9r")));
        }
        objects.push(("the folder's DIR_FILE", id.clone(), at, node_at.clone()));
        let content = fx.path.join(dir_path(&ENC, &MAC, id));
        let backup = content.join("dirid.c9r");
        objects.push((
            "the folder's BACKUP",
            std::fs::read(&backup).unwrap(),
            vec![rel(&fx.path, &backup)],
            rel(&fx.path, &content),
        ));
    }
    let ctx = Rc::new(Ctx {
        case,
        path: fx.path.clone(),
        top: fx.top.clone(),
        base: p.base,
        admit: (!p.admit.is_empty()).then(|| sha256_hex(&p.admit)),
        dir_id,
        ops_before: op_dirs(&fx.stores_path),
        tree_before,
        seed: (index % 251) as u8,
        plants: RefCell::default(),
        changes: RefCell::default(),
        unbuilt: RefCell::default(),
        planted_nodes: RefCell::default(),
        taken: RefCell::default(),
        sealed: RefCell::default(),
    });
    let backs = Rc::new(Cell::new(0usize));
    let (c, bk, stores) = (Rc::clone(&ctx), Rc::clone(&backs), fx.stores_path.clone());
    let hook: Hook = Rc::new(RefCell::new(Box::new(move |now: &str| {
        if now == "stop.after_seal" {
            let op = c.op(&stores);
            *c.sealed.borrow_mut() = op.map(|op| {
                let kept = copies(&op);
                (op, kept)
            });
            if timing == Timing::AfterSeal {
                c.plant(inter, &stores);
            }
            if timing == Timing::AfterPutBack(0) {
                c.at_put_back_place();
            }
            if k == Some(0) {
                seam::crash_at("stop.after_seal");
            }
        }
        if now == "stop.put_back" {
            bk.set(bk.get() + 1);
            if timing == Timing::AfterPutBack(bk.get()) {
                c.at_put_back_place();
            }
            if Some(bk.get()) == k {
                seam::crash_at("stop.put_back");
            }
        }
    })));
    arm(case, &fx, &before, hook);
    if timing == Timing::DuringWrite {
        seam::crash_at("write.before_sync");
    } else if let Timing::Forward(point) | Timing::ForwardCut(point) = timing {
        seam::crash_at(point);
    } else {
        let n = Rc::new(Cell::new(0usize));
        let a = Rc::clone(&n);
        seam::at_points(move |point, _| {
            if point == Point::Ask(Op::Journal) {
                a.set(a.get() + 1);
                return a.get() == asks;
            }
            false
        });
    }
    let got = perform(case, &fx, &p);
    let crashed = seam::crashed();
    seam::clear();
    SWAP_UNSUPPORTED.with(|s| s.set(false));
    super::next_put_back(None);
    let sealed = ctx.sealed.borrow().clone();
    let forward = matches!(timing, Timing::Forward(_) | Timing::ForwardCut(_));
    if forward && !crashed {
        *ctx.unbuilt.borrow_mut() = Some("the forward point is not reached".to_owned());
    }
    // W3 (round 14): a forward cell's plant comes after its crash; a forward point never
    // reached has no such time, and its call's own end is not a crash to judge.
    if matches!(timing, Timing::AfterCrash | Timing::DuringWrite) || (forward && crashed) {
        ctx.plant(inter, &fx.stores_path);
    }
    let staging_named: Vec<String> = stagings(&fx.path)
        .iter()
        .map(|s| rel(&fx.path, s))
        .collect();
    // INV-R's snapshot: the user's tree and the staging folder, as the crash (and a plant
    // after it) left them, before the next unlock.
    let left_by_crash = snapshot(&fx.path);
    let mut cut = false;
    if matches!(
        timing,
        Timing::UnlockCut | Timing::UnlockCutRename | Timing::ForwardCut(_)
    ) {
        let rename = timing == Timing::UnlockCutRename;
        let change = matches!(timing, Timing::ForwardCut(_));
        fx.vault.lock();
        let (armed, hit) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)));
        let (a, h) = (Rc::clone(&armed), Rc::clone(&hit));
        seam::at_every_point(move |now| {
            if now == "resume.record" {
                a.set(true);
            }
        });
        seam::at_points(move |point, _| {
            let at = if rename {
                point == Point::Ask(Op::Rename)
            } else if change {
                matches!(
                    point,
                    Point::Ask(
                        Op::Create | Op::Write | Op::Rename | Op::Remove | Op::Mkdir | Op::Rmdir
                    )
                )
            } else {
                matches!(point, Point::Ask(_) | Point::Check(_))
            };
            // R3-4: the swap probe's calls are passed over, so the cut lands in the
            // resume's own work, as before the probe (its own cut: r3_4's kill test).
            if armed.get() && at && !h.get() && !PROBING.get() {
                h.set(true);
                return true;
            }
            false
        });
        let first = Vault::unlock(&fx.path, &secret(PASSWORD), &fx.stores, &mut go());
        seam::clear();
        cut = hit.get();
        if let Ok(v) = first {
            v.lock();
        }
        if rename && !cut {
            *ctx.unbuilt.borrow_mut() = Some("the resume makes no rename".to_owned());
        }
        if change && !cut && ctx.unbuilt.borrow().is_none() {
            *ctx.unbuilt.borrow_mut() = Some("the resume makes no store change".to_owned());
        }
    }
    // V8, V5 (round 13): the Done path's plants, at `resume.done` during the unlock.
    let done_hit = Rc::new(Cell::new(false));
    if matches!(inter, Inter::DoneDirFile | Inter::DoneContents) {
        let (c, d) = (Rc::clone(&ctx), Rc::clone(&done_hit));
        seam::at_every_point(move |now| {
            if now == "resume.done" && !d.get() {
                d.set(true);
                c.at_done(inter);
            }
        });
    }
    fx.reopen();
    seam::clear();
    if matches!(inter, Inter::DoneDirFile | Inter::DoneContents) && !done_hit.get() {
        *ctx.unbuilt.borrow_mut() = Some("the resume does not reach Done".to_owned());
    }
    let call_uncertain = got == Err(Error::Uncertain);
    let unlock_uncertain = fx.vault.records_stopped();
    let uncertain = call_uncertain || unlock_uncertain;
    let after_unlock = snapshot(&fx.path);
    let tree = raw_tree(&fx.path);
    // F-1264 (FIL-04.9): the first-level folder a stopped new folder's own mkdir made stays,
    // empty, and a reader treats it as nothing.
    let user = super::tree_but_new_firsts(
        raw_tree(&fx.path.join("d")),
        &before.borrow().clone().unwrap_or_default(),
        "",
    );
    let in_staging = |p: &str| staging_named.iter().any(|s| p.starts_with(s.as_str()));
    let places_of = |sha: &str| -> Vec<String> {
        tree.iter()
            .filter(|(_, v)| *v == sha)
            .map(|(k, _)| k.clone())
            .collect()
    };
    let found = |bytes: &[u8]| places_of(&sha256_hex(bytes));
    let plants = ctx.plants.borrow();
    // A plant took the place of `node` (it is at that node or inside it).
    let plant_took = |node: &str| plants.iter().any(|p| under(&p.at, node));
    let taken = ctx.taken.borrow();
    let mut bad = Vec::new();
    let unbuilt = ctx.unbuilt.borrow().clone();
    if sealed.is_none() && timing != Timing::DuringWrite && !forward {
        bad.push("the stop's seal never came".to_owned());
    }
    // INV-1: every planted node byte for byte at its full path; a node planted inside a
    // folder the call took into staging also at the full path that folder's exact inverse
    // gives it. Never by its file name at another path.
    for plant in plants.iter() {
        let at = found(&plant.bytes);
        let ok = at.len() == 1 && (at[0] == plant.at || plant.alt.as_ref() == Some(&at[0]));
        if !ok {
            bad.push(format!("INV-1: planted at {} is at {at:?}", plant.at));
        }
    }
    // A plant takes a put back's place when it is at or in a node a put back acts on (a
    // folder the call made or moves, the next put back's place; in an update without the
    // swap call, staging's `node`, where its first put back renames the staged version
    // back), or when the test took a node of the call's out of staging (S2: that put back
    // cannot run, and nothing after it moves); INV-1's X and INV-7 excuse such a cell, and
    // its row says so.
    let reached = !taken.is_empty()
        || (inter == Inter::StagingNode && no_swap(case))
        || matches!(
            inter,
            Inter::InFolder
                | Inter::PutBackPlace
                | Inter::MadeInflated
                | Inter::MadeContents
                | Inter::MadeDirFile
        );
    // X (another writer's version, put at the name at the swap, when the call reaches its
    // swap): at the name; at its conflict name when X is above the new version (FIL-06.10's
    // order); after a crash, where the crash left it; with no crash and Uncertain, in
    // staging only when a plant took its place or a put back's; or taken away by the test.
    let x_put = before.borrow().as_ref() != Some(&ctx.tree_before);
    if x_put {
        let x_key = rel(&fx.path.join("d"), &version);
        let sha = before.borrow().as_ref().unwrap()[&x_key].clone();
        let at = places_of(&sha);
        let mut places = vec![rel(&fx.path, &version)];
        if x_of(case) == Some(true) {
            places.push(rel(&fx.path, &conflict_path(&fx.path, &sha)));
        }
        let left = left_by_crash
            .iter()
            .filter(|(_, v)| **v == sha)
            .map(|(k, _)| k.clone())
            .collect::<Vec<_>>();
        let ok = at.len() == 1
            && (places.contains(&at[0])
                || (crashed && left.contains(&at[0]))
                || (in_staging(&at[0]) && uncertain && (plant_took(&node_at) || reached)));
        let gone = at.is_empty() && (plant_took(&node_at) || taken.contains(&sha));
        if !ok && !gone {
            bad.push(format!("INV-1: X is at {at:?}"));
        }
    }
    // INV-2: the user's version (and a folder's DIR_FILE and BACKUP) at its own place (a
    // conflict name only where FIL-06.10's order puts it, in a Keep Both cell); after a
    // crash, where the crash left it; or in the record's BASE copy. A folder's parts, which
    // have no copy, may stay in staging only with Uncertain answered when a plant took their
    // place (S2). An object the test took away is the test's. No stop or resume removes a
    // record copy.
    let op_copies: BTreeSet<String> = ctx
        .op(&fx.stores_path)
        .map(|op| copies(&op).into_values().collect())
        .unwrap_or_default();
    // W3 (round 14; C1R13-03): a forward Done is decided from bytes, never from the
    // record's state: the record's object at its target by its ID or digest, and the source
    // as the call leaves it (`done_by_bytes`). Otherwise INV-3 and INV-R apply as for any
    // crash.
    let new_sha = ctx
        .op(&fx.stores_path)
        .and_then(|op| copies(&op).get("new").cloned());
    let done = |tree| done_by_bytes(case, &fx.path, &objects, new_sha.as_deref(), tree);
    // C1R14-03 (F-1290): a move's resume never moves its nodes (W1), so a move is Done
    // only when the crash already left it whole; a move the unlock finished late leaves
    // INV-3, INV-R and INV-5 on, and they see it.
    let forward_done = forward
        && done(if target_name(case).is_some() {
            &left_by_crash
        } else {
            &after_unlock
        });
    // A change the crash already left whole: the unlock may tidy staging only; the user's
    // tree stays byte for byte.
    if forward && done(&left_by_crash) {
        let user_of = |t: &BTreeMap<String, String>| -> BTreeMap<String, String> {
            t.iter()
                .filter(|(k, _)| k.starts_with("d/"))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };
        if user_of(&left_by_crash) != user_of(&after_unlock) {
            bad.push("W3: the unlock changed the user's tree of a change left whole".to_owned());
        }
    }
    let based = |sha: &str| {
        sealed
            .as_ref()
            .and_then(|(_, kept)| kept.get("base"))
            .is_some_and(|b| b == sha)
            || (forward && op_copies.contains(sha))
    };
    // V3 (round 13; C1R12-04): a folder node whose content folder is not in the tree (its
    // BACKUP in staging only, or taken by the test) is not given back: its DIR_FILE stays
    // in staging, with Uncertain answered.
    let content_out = objects
        .iter()
        .find(|(what, ..)| *what == "the folder's BACKUP")
        .is_some_and(|(_, bytes, ..)| found(bytes).iter().all(|p| in_staging(p)));
    for (what, bytes, places, node) in &objects {
        let sha = sha256_hex(bytes);
        let at = found(bytes);
        let left = |p: &String| crashed && left_by_crash.get(p) == Some(&sha);
        let ok = at.iter().any(|p| places.contains(p) && !in_staging(p))
            || at.iter().any(left)
            || based(&sha)
            || (uncertain && plant_took(node) && at.iter().any(|p| in_staging(p)))
            || (at.is_empty() && (taken.contains(&sha) || plant_took(node)))
            || (forward_done && case == Case::DeleteDir)
            || (*what == "the folder's DIR_FILE"
                && uncertain
                && content_out
                && !at.is_empty()
                && at.iter().all(|p| in_staging(p)));
        if !ok {
            bad.push(format!("INV-2: {what} is at {at:?} (places {places:?})"));
        }
    }
    if let Some((op, kept)) = &sealed {
        let now = copies(op);
        if now != *kept {
            bad.push(format!(
                "INV-2: the record copies at the seal {kept:?}, now {now:?}"
            ));
        }
    }
    // INV-3, in every cell: the user's tree as before the call, plus the plants; with
    // Uncertain answered, except the nodes of the put backs that could not run (S2) or a
    // crash left, each named in the row and each accounted for by its bytes: a path gone or
    // changed whose bytes are still in the vault folder, in a record copy or taken by the
    // test; a path added that is a folder, a made node's name.c9s, dir.c9r or its content
    // folder's dirid.c9r, or holds bytes that were in the tree before (before the plants
    // too) or are a record copy. A plant planted in a folder the call took into staging is
    // at the path that folder's exact inverse gives it when the folder went back (`alt`).
    let mut want = before.borrow().clone().unwrap();
    for change in ctx.changes.borrow().iter() {
        match change {
            Change::Set(k, v) => {
                want.insert(k.clone(), v.clone());
            }
            Change::Gone(prefix) => want.retain(|k, _| !k.starts_with(prefix.as_str())),
        }
    }
    for plant in plants.iter() {
        let back = plant
            .alt
            .as_deref()
            .filter(|a| found(&plant.bytes) == [(*a).to_owned()])
            .and_then(|a| a.strip_prefix("d/"));
        if let Some(back) = back {
            want.insert(back.to_owned(), sha256_hex(&plant.bytes));
        }
    }
    let same = user == want;
    let mut s2_left = Vec::new();
    // A forward crash finished Done changes the tree as the whole call does (V8).
    if !same && !forward_done {
        let all: BTreeSet<&String> = tree.values().collect();
        let first = before.borrow().clone().unwrap();
        let was: BTreeSet<&String> = want
            .values()
            .chain(first.values())
            .chain(ctx.tree_before.values())
            .collect();
        let kept = |sha: &String| {
            sha.is_empty() || all.contains(sha) || op_copies.contains(sha) || taken.contains(sha)
        };
        let mut unexplained = Vec::new();
        for (k, v) in &want {
            if user.get(k) != Some(v) {
                s2_left.push(format!("-{k}"));
                if !kept(v) {
                    unexplained.push(format!("gone {k}"));
                }
            }
        }
        for (k, v) in &user {
            if want.get(k) != Some(v) {
                s2_left.push(format!("+{k}"));
                let part = k.ends_with("/name.c9s")
                    || k.ends_with("/dir.c9r")
                    || k.ends_with("/dirid.c9r");
                if !(v.is_empty() || part || was.contains(v) || op_copies.contains(v)) {
                    unexplained.push(format!("added {k}"));
                }
            }
        }
        if !uncertain {
            bad.push(format!(
                "INV-3: the tree changed with no Uncertain: {s2_left:?}"
            ));
        } else if !unexplained.is_empty() {
            bad.push(format!("INV-3: not accounted for: {unexplained:?}"));
        }
    }
    // The row leaves out a first-level folder: a reader treats it as nothing (F-1264), and a
    // new folder's random ID makes one or falls in one already there by chance (F-1295).
    s2_left.retain(|s| s.len() > "+XX/".len());
    // INV-4: no record a stop sealed ends Done.
    let items: Vec<_> = fx
        .vault
        .recovery_items()
        .unwrap()
        .into_iter()
        .filter(|i| !ids_before.contains(&i.id))
        .collect();
    let states: Vec<_> = items.iter().map(|i| i.state).collect();
    if states.is_empty() || (!forward && states.contains(&Some(OpState::Done))) {
        bad.push(format!("INV-4: the call's records end {states:?}"));
    }
    // INV-R: after a crash, the next unlock (or an unlock cut by a lock and the one after
    // it) changes nothing in the user's tree or the staging folder, except U2's give back
    // of a folder node, named in the row; it answers Uncertain; and it lists the record
    // Aborted with BASE and NEW whose digests are the record's.
    let mut u2 = Vec::new();
    // U4 (round 12): a crash during the write with no plant: the unlock removes staging's
    // new (its bytes the record's partial NEW) and the staging folder, and nothing else.
    let u4 = timing == Timing::DuringWrite && inter == Inter::None;
    if crashed && !forward_done {
        let gone: Vec<&String> = left_by_crash
            .iter()
            .filter(|(k, v)| after_unlock.get(*k) != Some(*v))
            .map(|(k, _)| k)
            .collect();
        let added: Vec<&String> = after_unlock
            .iter()
            .filter(|(k, v)| left_by_crash.get(*k) != Some(*v))
            .map(|(k, _)| k)
            .collect();
        // U2: a folder node from staging's node, old or gone to the record's own name,
        // whole: every path gone is under one of those and comes back under the name. V4
        // (round 13; C1R12-05): exactly one such folder, whose dir.c9r holds the record's
        // ID, to its own source place, and nothing else.
        let id_sha = ctx.dir_id.as_deref().map(sha256_hex);
        let roots: BTreeSet<String> = gone
            .iter()
            .filter_map(|g| {
                ["node", "old", "gone"].iter().find_map(|n| {
                    staging_named.iter().find_map(|s| {
                        let root = format!("{s}/{n}");
                        (g.as_str() == root || g.starts_with(&format!("{root}/"))).then_some(root)
                    })
                })
            })
            .collect();
        let one_folder = roots.len() == 1
            && roots.iter().all(|r| {
                left_by_crash.contains_key(&format!("{r}/"))
                    && id_sha.is_some()
                    && left_by_crash.get(&format!("{r}/dir.c9r")) == id_sha.as_ref()
                    && after_unlock.get(&format!("{node_at}/dir.c9r")) == id_sha.as_ref()
            });
        let moved_whole = one_folder
            && gone.iter().all(|g| {
                roots.iter().any(|r| {
                    g.strip_prefix(r.as_str()).is_some_and(|rest| {
                        let back = format!("{node_at}{rest}");
                        after_unlock.get(&back) == left_by_crash.get(*g)
                    })
                })
            })
            && added.iter().all(|a| under(a, &node_at));
        let u4_only = u4
            && added.is_empty()
            && gone.iter().all(|g| {
                staging_named
                    .iter()
                    .any(|s| g.as_str() == format!("{s}/") || g.as_str() == format!("{s}/new"))
            });
        if !gone.is_empty() || !added.is_empty() {
            if u4_only {
                u2.push(format!("U4 {} paths", gone.len()));
            } else if moved_whole && !gone.is_empty() {
                u2.push(format!("U2 {} paths to {node_at}", gone.len()));
            } else {
                bad.push(format!(
                    "INV-R: the unlock changed gone {gone:?}, added {added:?}"
                ));
            }
        }
        if !unlock_uncertain && !u4 {
            bad.push("INV-R: the unlock did not answer Uncertain".to_owned());
        }
        for i in &items {
            let op = op_dirs(&fx.stores_path)
                .into_iter()
                .find(|o| o.ends_with(&i.id));
            let on_disk = op.map(|o| copies(&o)).unwrap_or_default();
            let listed: BTreeMap<String, String> = [("base", i.base), ("new", i.new)]
                .into_iter()
                .filter_map(|(n, d)| d.map(|d| (n.to_owned(), d.hex())))
                .collect();
            let end_ok = if forward {
                matches!(i.state, Some(OpState::Aborted | OpState::Pending))
            } else {
                i.state == Some(OpState::Aborted)
            };
            if !end_ok || listed != on_disk {
                bad.push(format!(
                    "INV-R: the record is {:?}, copies {on_disk:?}, listed {listed:?}",
                    i.state
                ));
            }
        }
    }
    // INV-5: with no crash, every name the listing shows opens, unless it did not before
    // the call (or its node holds a node the test planted); after a crash the listing still
    // answers.
    let planted_name = |key: &str| {
        ctx.planted_nodes
            .borrow()
            .iter()
            .any(|n| key == n || key.starts_with(&format!("{n}/")))
    };
    if crashed && !forward_done {
        let root = fx.root();
        if fx
            .vault
            .open_listing(&root)
            .and_then(|mut l| l.next_page(256))
            .is_err()
        {
            bad.push("INV-5: the listing does not answer".to_owned());
        }
        // V3 (round 13; C1R12-04): a folder U2 gave back opens.
        if u2.iter().any(|u| u.starts_with("U2 ")) && !planted_name(&name) {
            let opened = opens(&fx);
            if opened.get(&name) != Some(&true) {
                bad.push("INV-5: the folder U2 gave back does not open".to_owned());
            }
        }
    } else {
        for (key, open) in opens(&fx) {
            let planted = ctx
                .planted_nodes
                .borrow()
                .iter()
                .any(|n| key == *n || key.starts_with(&format!("{n}/")));
            if !open && opened_before.get(&key) != Some(&false) && !planted {
                let short_key: String = key.chars().take(24).collect();
                bad.push(format!("INV-5: {short_key} does not open"));
            }
        }
    }
    // W3 (round 14): R18's end pinned: a plain move cut before its one step, nothing
    // planted: the move never ran; Aborted, and the unlock answers Uncertain.
    if (case, inter, timing)
        == (
            Case::RenamePlain,
            Inter::None,
            Timing::Forward("rename.before_switch"),
        )
        && (states != [Some(OpState::Aborted)] || !unlock_uncertain)
    {
        bad.push(format!(
            "W3: R18's end is Aborted with Uncertain, not {states:?} {unlock_uncertain}"
        ));
    }
    // INV-6: the staging folder is gone, or Uncertain was answered.
    let left = !fx.no_staging_left();
    if left && !uncertain {
        bad.push("INV-6: staging left without Uncertain".to_owned());
    }
    // INV-7: with no crash, no name of the record is left empty while its object sits in
    // staging or at a conflict name, unless a plant took its place (at or in the object's
    // node, or a put back's, `reached` above) and Uncertain was answered (or the test took
    // the object away); the row names each such excuse.
    if !crashed {
        for (what, bytes, places, node) in &objects {
            let at = found(bytes);
            let empty = !tree.keys().any(|p| under(p, node.trim_end_matches('/')));
            let elsewhere = !at.is_empty() && !at.iter().any(|p| places.contains(p));
            let took = taken.contains(&sha256_hex(bytes));
            let excused = (uncertain && (plant_took(node) || reached)) || took;
            if empty && elsewhere {
                if excused {
                    u2.push(format!(
                        "INV-7 excused: {what} at {} (a put back's place taken)",
                        at.len()
                    ));
                } else {
                    bad.push(format!(
                        "INV-7: {what}'s name is empty, the object at {at:?}"
                    ));
                }
            }
        }
    }
    let built = unbuilt
        .clone()
        .map_or("yes".to_owned(), |why| format!("cannot be built: {why}"));
    let timing_s = match timing {
        Timing::AfterPutBack(j) => format!("AfterPutBack{j}"),
        Timing::UnlockCut => format!("UnlockCut(cut {cut})"),
        Timing::UnlockCutRename => format!("UnlockCutRename(cut {cut})"),
        Timing::Forward(point) => format!("Forward({point})"),
        Timing::ForwardCut(point) => format!("ForwardCut({point}, cut {cut})"),
        t => format!("{t:?}"),
    };
    let line = format!(
        "S5\t{case:?}\t{}\t{inter:?}\t{timing_s}\t{built}\t{got:?}\t{crashed}\t{}\t{states:?}\t{call_uncertain}\t{unlock_uncertain}\t{left}\t{same}\t{}\t{}\t{}",
        k.map_or("none".to_owned(), |k| k.to_string()),
        backs.get(),
        if s2_left.is_empty() {
            "-".to_owned()
        } else {
            s2_left
                .iter()
                .map(|s| s.chars().take(48).collect::<String>())
                .collect::<Vec<_>>()
                .join(" ")
        },
        if u2.is_empty() {
            "-".to_owned()
        } else {
            u2.join(" ")
        },
        if bad.is_empty() {
            "ok".to_owned()
        } else {
            bad.join("; ")
        },
    );
    drop(plants);
    drop(taken);
    let _ = std::fs::remove_dir_all(&fx.top);
    Row {
        line,
        bad,
        put_backs: (k.is_none() && inter == Inter::None && timing == Timing::AfterSeal)
            .then(|| backs.get()),
        unbuilt,
    }
}

/// F-1295 (C1R14-07, C1R15-02): the other writer's version lies on its kind's side whatever
/// the new version's digest. Each one found is the next search's new version, so the bound
/// passes any version fixed before the call.
#[test]
fn fil06_t07_f1295_the_other_version_lies_on_its_kinds_side_of_any_new_one() {
    for below in [false, true] {
        let mut new = sha256_hex(b"a new version");
        for _ in 0..6 {
            let x = sha256_hex(&beside(&new, below));
            assert!(if below { x < new } else { x > new }, "{x} beside {new}");
            new = x;
        }
    }
}

/// F-1295 (C1R14-07, C1R15-02): the four cells the runs of rounds 14 and 15 did not agree
/// on, and the fifth that E23-S6's own runs did not, each with its one outcome: the put
/// backs, whether the tree is as before, and what is gone (-) or added (+). With X on the
/// other side of the new version (mutant XO) the four read as the one run that differed:
/// 0 false +, 3 true, 0 false + and 3 false -+; with the plant at an admission's name on the
/// other side (mutant XA) the fifth reads as the two that did: 0 true.
#[test]
fn fil06_t07_f1295_the_cells_that_changed_have_one_outcome() {
    use Case::{UpdateOverXAbove as Above, UpdateOverXAboveNoSwap as NoSwap};
    let admit = Timing::Forward("admit.after_stage");
    let pinned: [(Cell5, &str); 5] = [
        (
            (Above, Some(1), Inter::StagingNew, Timing::AfterSeal),
            "0 false -++",
        ),
        (
            (Above, None, Inter::StagingOld, Timing::AfterSeal),
            "2 true ",
        ),
        (
            (Above, Some(0), Inter::StagingOld, Timing::AfterCrash),
            "0 false -++",
        ),
        (
            (NoSwap, None, Inter::PutBackPlace, Timing::AfterPutBack(3)),
            "3 true ",
        ),
        (
            (Case::AdmitKeepBoth, None, Inter::AtName, admit),
            "0 false ",
        ),
    ];
    let got = pinned.map(|(cell, _)| {
        let index = cells().iter().position(|c| *c == cell).unwrap();
        let row = run_cell(index, cell, asks_of(cell.0));
        assert!(row.bad.is_empty(), "{cell:?}: {:?}", row.bad);
        let col: Vec<&str> = row.line.split('\t').collect();
        let left: String = col[14]
            .split(' ')
            .filter(|w| *w != "-")
            .filter_map(|w| w.chars().next())
            .collect();
        format!("{} {} {left}", col[8], col[13])
    });
    assert_eq!(got, pinned.map(|(_, outcome)| outcome));
}

/// FIL-06.7, FIL-06.10, FIL-06.11, FIL-06.12 (S5, round 11; U6, round 12): every cell of
/// the stop, its put backs and the next unlock, for every change kind. Runs on three
/// threads (the seams are each thread's own); the table goes to stdout. Pinned: the cell
/// count and each kind's put backs (U6), each at most `MAX_PUT_BACKS` and one at it (U9).
#[test]
fn fil06_t07_s5_every_stop_crash_and_interference_cell() {
    let all = cells();
    assert_eq!(all.len(), CELLS, "the cells pinned (U6)");
    let kept = all
        .iter()
        .filter(|(c, _, i, t)| {
            CASES[..17].contains(c)
                && matches!(
                    i,
                    Inter::None
                        | Inter::AtName
                        | Inter::AtConflicts
                        | Inter::InStaging
                        | Inter::InFolder
                )
                && matches!(t, Timing::AfterSeal | Timing::AfterCrash)
        })
        .count();
    assert_eq!(kept, 408 + 25, "round 11 cells kept (U6)");
    assert!(
        CASES.iter().all(|c| m(*c) <= MAX_PUT_BACKS),
        "a kind's put backs pass MAX_PUT_BACKS"
    );
    assert!(
        CASES.iter().any(|c| m(*c) == MAX_PUT_BACKS),
        "no kind reaches MAX_PUT_BACKS"
    );
    let asks: BTreeMap<String, usize> = CASES
        .iter()
        .map(|c| (format!("{c:?}"), asks_of(*c)))
        .collect();
    let started = std::time::Instant::now();
    let next = AtomicUsize::new(0);
    let rows: Mutex<Vec<(usize, Cell5, Row)>> = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..3 {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(&cell) = all.get(i) else {
                        break;
                    };
                    let asks = asks[&format!("{:?}", cell.0)];
                    let row = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        run_cell(i, cell, asks)
                    }))
                    .unwrap_or_else(|e| {
                        seam::clear();
                        SWAP_UNSUPPORTED.with(|s| s.set(false));
                        super::next_put_back(None);
                        let why = e
                            .downcast_ref::<String>()
                            .cloned()
                            .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                            .unwrap_or_default();
                        Row {
                            line: format!("S5\t{:?}\t{:?}\tpanicked: {why}", cell.0, cell.1),
                            bad: vec![format!("panicked: {why}")],
                            put_backs: None,
                            unbuilt: None,
                        }
                    });
                    rows.lock().unwrap().push((i, cell, row));
                }
            });
        }
    });
    let mut rows = rows.into_inner().unwrap();
    rows.sort_by_key(|(i, _, _)| *i);
    println!(
        "S5\tkind\tk\tinterference\ttiming\tbuilt\tanswer\tcrashed\tput backs\tstates\tUncertain (call)\tUncertain (unlock)\tstaging left\ttree as before\tS2 or crash left\tU2 give back\tresult"
    );
    let mut bad = Vec::new();
    let mut measured = BTreeMap::new();
    for (_, (case, k, inter, timing), row) in &rows {
        println!("{}", row.line);
        if let Some(n) = row.put_backs {
            measured.insert(format!("{case:?}"), n);
            if n != m(*case) {
                bad.push(format!(
                    "{case:?}: {n} put backs, the table says {}",
                    m(*case)
                ));
            }
        }
        for b in &row.bad {
            bad.push(format!("{case:?} k={k:?} {inter:?} {timing:?}: {b}"));
        }
    }
    let unbuilt: Vec<String> = rows
        .iter()
        .filter_map(|(_, (c, k, i, t), r)| {
            r.unbuilt
                .as_ref()
                .map(|why| format!("{c:?} k={k:?} {i:?} {t:?}: {why}"))
        })
        .collect();
    println!(
        "S5 summary: {} cells, {} cannot be built, {} failures, {:.1} s on 3 threads; put backs measured {measured:?}",
        rows.len(),
        unbuilt.len(),
        bad.len(),
        started.elapsed().as_secs_f64()
    );
    for u in &unbuilt {
        println!("S5 unbuilt: {u}");
    }
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    for (_, _, r) in &rows {
        if let Some(why) = &r.unbuilt {
            *reasons.entry(why.clone()).or_default() += 1;
        }
    }
    println!("S5 unbuilt by reason: {reasons:?}");
    let pinned: BTreeMap<String, usize> =
        UNBUILT.iter().map(|(r, n)| ((*r).to_owned(), *n)).collect();
    assert!(bad.is_empty(), "{bad:#?}");
    assert_eq!(
        reasons, pinned,
        "the cells that cannot be built, pinned by reason (V8)"
    );
}

/// U9 (round 12): the stop with the most put backs (`MAX_PUT_BACKS`: an update of a
/// shortened name over a version below, on a volume without the swap call), from the
/// revoke at its Done record's ask to the call's return, five runs on one thread. Printed,
/// not asserted: measured, as a sync has no bound; the count of put backs is asserted.
#[test]
fn fil05_t14_u9_the_longest_put_back_list_measured() {
    let case = Case::UpdateOverXBelowShortNoSwap;
    assert_eq!(
        m(case),
        MAX_PUT_BACKS,
        "the kind that reaches MAX_PUT_BACKS"
    );
    let asks = asks_of(case);
    let mut times = Vec::new();
    for _ in 0..5 {
        let fx = fx("u9");
        let p = prepare(case, &fx);
        let before = Rc::new(RefCell::new(None));
        let backs = Rc::new(Cell::new(0usize));
        let b = Rc::clone(&backs);
        let hook: Hook = Rc::new(RefCell::new(Box::new(move |now: &str| {
            if now == "stop.put_back" {
                b.set(b.get() + 1);
            }
        })));
        arm(case, &fx, &before, hook);
        let revoked: Rc<Cell<Option<std::time::Instant>>> = Rc::new(Cell::new(None));
        let (r, n) = (Rc::clone(&revoked), Rc::new(Cell::new(0usize)));
        seam::at_points(move |point, _| {
            if point == Point::Ask(Op::Journal) {
                n.set(n.get() + 1);
                if n.get() == asks {
                    r.set(Some(std::time::Instant::now()));
                    return true;
                }
            }
            false
        });
        let got = perform(case, &fx, &p);
        let end = std::time::Instant::now();
        seam::clear();
        SWAP_UNSUPPORTED.with(|s| s.set(false));
        super::next_put_back(None);
        assert_eq!(got, Err(Error::Locked), "every put back ran");
        assert_eq!(backs.get(), MAX_PUT_BACKS, "the put backs");
        times.push(end - revoked.get().expect("the revoke"));
        let _ = std::fs::remove_dir_all(&fx.top);
    }
    times.sort();
    println!(
        "U9 measured: a stop of {MAX_PUT_BACKS} put backs, from the revoke to the return, fastest {:.2} ms, median {:.2} ms, slowest {:.2} ms (5 runs)",
        times[0].as_secs_f64() * 1e3,
        times[2].as_secs_f64() * 1e3,
        times[4].as_secs_f64() * 1e3
    );
}
