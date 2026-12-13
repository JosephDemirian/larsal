//! FIL-05 through the bridge: demo folders made by the format's independent test writer
//! (cheap key derivation), the demo vault, and the app's own calls. Demo data only.

use super::*;
use crate::test_dir::TempDir;
use std::sync::Mutex as StdMutex;

#[path = "../../../larsal-folders/tests/common/mod.rs"]
#[allow(clippy::all, clippy::pedantic)]
mod common;

/// The tests share OPEN and PENDING: one at a time.
static SERIAL: StdMutex<()> = StdMutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Demo {
    dir: TempDir,
    s: Arc<Session>,
    v: u64,
}

impl Demo {
    fn new(tag: &str) -> Self {
        let dir = TempDir::new(&format!("folders-{tag}"));
        let path = dir.join("Demo.larsalvault");
        std::fs::copy(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../testdata/option-a-personal.larsalvault"
            ),
            &path,
        )
        .unwrap();
        let s = Session::new();
        let v = s.open(path.to_string_lossy().into_owned()).unwrap();
        s.unlock(v, Some("demo-pass-7".into()), None).unwrap();
        Self { dir, s, v }
    }

    /// A demo folder at `name` with `password`.
    fn folder(&self, name: &str, password: &str) -> String {
        let path = self.dir.join(name);
        common::make_folder(&path, password);
        path.to_string_lossy().into_owned()
    }

    fn file(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_string_lossy().into_owned()
    }

    /// The first entry of the demo vault with a password: its id and the password.
    fn kept(&self) -> (String, String) {
        self.s
            .with_vault(self.v, |v| {
                let e = v
                    .root
                    .all_entries()
                    .find(|e| !e.value("Password").is_empty())
                    .unwrap();
                Ok((crate::views::hex(e.uuid), e.value("Password").to_owned()))
            })
            .unwrap()
    }

    fn unlock(&self, path: &str, password: &str) -> Arc<FolderSession> {
        let typed = FolderTyped::new();
        typed.set(FolderSlot::Password, password.to_owned());
        let job = started(self.s.folder_unlock(path.to_owned(), typed).unwrap());
        assert_eq!(finish(&job), FolderEnd::Done);
        job.take_folder().unwrap()
    }
}

fn started(start: FolderStart) -> Arc<FolderJob> {
    match start {
        FolderStart::Started { job } => job,
        FolderStart::Refused { id, .. } => panic!("refused: {id}"),
    }
}

fn refused_id(start: FolderStart) -> String {
    match start {
        FolderStart::Started { .. } => panic!("started"),
        FolderStart::Refused { id, .. } => id,
    }
}

fn finish(job: &FolderJob) -> FolderEnd {
    let until = Instant::now() + Duration::from_secs(600);
    loop {
        let p = job.progress();
        if p.finished {
            return p.end.unwrap();
        }
        assert!(Instant::now() < until, "the job never ended");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn failed_id(end: FolderEnd) -> String {
    match end {
        FolderEnd::Failed { id, .. } => id,
        FolderEnd::Done => "done".to_owned(),
    }
}

fn rows(f: &FolderSession, dir: u64) -> Vec<(String, FolderKind, Option<u64>)> {
    let mut rows: Vec<_> = f
        .list(dir)
        .unwrap()
        .into_iter()
        .map(|r| (r.name, r.kind, r.size))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

fn item(f: &FolderSession, dir: u64, name: &str) -> u64 {
    f.list(dir)
        .unwrap()
        .into_iter()
        .find(|r| r.name == name)
        .unwrap()
        .item
}

fn add(f: &FolderSession, dir: u64, sources: &[&str]) -> FolderEnd {
    finish(&started(f.add(
        dir,
        sources.iter().map(|s| (*s).to_owned()).collect(),
        false,
    )))
}

fn open(f: &FolderSession, item: u64) -> u64 {
    let job = started(f.open(item));
    assert_eq!(finish(&job), FolderEnd::Done);
    job.view().unwrap()
}

/// Every file name below `root`.
fn listing(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(dir) = std::fs::read_dir(root) {
        for e in dir.flatten() {
            let path = e.path();
            out.push(path.to_string_lossy().into_owned());
            if path.is_dir() {
                out.extend(listing(&path));
            }
        }
    }
    out.sort();
    out
}

/// True when a file below `root` holds `marker`, or a name does. An entry another test
/// removes from a shared folder (the temporary folder) while this walks is skipped.
fn holds_marker(root: &Path, marker: &[u8]) -> bool {
    let has = |bytes: &[u8]| bytes.windows(marker.len()).any(|w| w == marker);
    std::fs::read_dir(root).is_ok_and(|dir| {
        dir.flatten().any(|e| {
            let path = e.path();
            has(e.file_name().as_encoded_bytes())
                || match std::fs::symlink_metadata(&path) {
                    Ok(m) if m.is_dir() => holds_marker(&path, marker),
                    Ok(m) if m.is_file() => std::fs::read(&path).is_ok_and(|b| has(&b)),
                    _ => false,
                }
        })
    })
}

/// FIL-05.2, FIL-05.3, FIL-05-T02, FIL-05-T03: a new folder never takes an existing
/// name; a repeat that does not match and a weak password without consent are refused
/// before any work, and nothing is made.
#[test]
fn fil05_t02_t03_create_refuses_existing_mismatch_and_weak_without_consent() {
    let _one = serial();
    let d = Demo::new("create");
    let parent = d.dir.to_string_lossy().into_owned();
    let typed = FolderTyped::new();
    typed.set(
        FolderSlot::Password,
        "correct horse battery staple 77".into(),
    );
    typed.set(
        FolderSlot::Repeated,
        "correct horse battery staple 78".into(),
    );
    assert_eq!(
        refused_id(
            d.s.folder_create(parent.clone(), "Trips".into(), typed.clone(), false)
                .unwrap()
        ),
        "MSG-FOLDER-REPEAT"
    );
    assert!(!typed.matches(), "the live help says they differ");
    assert_eq!(
        typed.length(FolderSlot::Password),
        31,
        "a refusal keeps the slots the fields still show"
    );
    typed.set(FolderSlot::Password, "abc".into());
    typed.set(FolderSlot::Repeated, "abc".into());
    assert!(
        typed.matches() && typed.weak(),
        "the live help: they match, and it is weak"
    );
    let FolderStart::Refused { id, text } =
        d.s.folder_create(parent.clone(), "Trips".into(), typed.clone(), false)
            .unwrap()
    else {
        panic!("started")
    };
    assert_eq!(
        (id.as_str(), text.as_str()),
        (
            "MSG-FOLDER-WEAK",
            "This password may be easy to guess. Anyone with the encrypted folder can test guesses."
        ),
        "FIL-06's exact words"
    );
    typed.set(FolderSlot::Password, "abc".into());
    typed.set(FolderSlot::Repeated, "abc".into());
    assert_eq!(
        refused_id(
            d.s.folder_create(parent.clone(), "../up".into(), typed.clone(), true)
                .unwrap()
        ),
        "MSG-FOLDER-NAME"
    );
    assert!(!d.dir.join("Trips").exists());
    // An existing folder is never used: its bytes stay.
    std::fs::create_dir(d.dir.join("Existing")).unwrap();
    std::fs::write(d.dir.join("Existing").join("sentinel"), b"stays").unwrap();
    typed.set(FolderSlot::Password, "abc".into());
    typed.set(FolderSlot::Repeated, "abc".into());
    let job = started(
        d.s.folder_create(parent, "Existing".into(), typed.clone(), true)
            .unwrap(),
    );
    assert_eq!(
        typed.length(FolderSlot::Password),
        0,
        "a start clears the slots"
    );
    assert_eq!(failed_id(finish(&job)), "MSG-FOLDER-INPUT");
    assert!(job.take_folder().is_none());
    assert_eq!(
        std::fs::read(d.dir.join("Existing").join("sentinel")).unwrap(),
        b"stays"
    );
}

/// FIL-05.4, FIL-05-T04: a folder unlocks with its own password with no vault in it, or
/// with the password an entry of the unlocked vault keeps, which never crosses; a wrong
/// password opens nothing; the vault's lock locks the folder it opened.
#[test]
fn fil05_t04_unlock_with_own_password_or_one_the_vault_keeps() {
    let _one = serial();
    let d = Demo::new("unlock");
    let own = d.folder("Own", common::PASSWORD);
    let f = d.unlock(&own, common::PASSWORD);
    assert!(rows(&f, f.top().unwrap()).is_empty());

    let typed = FolderTyped::new();
    typed.set(FolderSlot::Password, "not the password".into());
    let job = started(d.s.folder_unlock(own.clone(), typed).unwrap());
    assert_eq!(failed_id(finish(&job)), "MSG-FOLDER-OPEN");
    assert!(job.take_folder().is_none());

    let (entry, password) = d.kept();
    let kept = d.folder("Kept", &password);
    let job = started(
        d.s.folder_unlock_entry(kept.clone(), d.v, entry.clone())
            .unwrap(),
    );
    assert_eq!(finish(&job), FolderEnd::Done);
    let g = job.take_folder().unwrap();
    assert!(!g.locked());
    d.s.lock(d.v).unwrap();
    assert!(g.locked(), "the vault's lock locks the folder it opened");
    assert!(!f.locked(), "a folder with its own password stays open");
    assert!(matches!(
        d.s.folder_unlock_entry(kept.clone(), d.v, entry.clone()),
        Err(LarsalError::Locked)
    ));
    // C2R3-E: a close of that vault locks the folder its entry opened, as its lock does.
    d.s.unlock(d.v, Some("demo-pass-7".into()), None).unwrap();
    let job = started(d.s.folder_unlock_entry(kept, d.v, entry).unwrap());
    assert_eq!(finish(&job), FolderEnd::Done);
    let h = job.take_folder().unwrap();
    assert!(!h.locked());
    d.s.close(d.v).unwrap();
    assert!(h.locked(), "the vault's close locks the folder it opened");
    assert!(!f.locked(), "a folder with its own password stays open");
    f.lock();
}

/// FIL-05.5, FIL-05-T05: rows show names, kinds, sizes and a storage date; an item number
/// that no longer names the node changes nothing.
#[test]
fn fil05_t05_rows_and_a_stale_item_changes_nothing() {
    let _one = serial();
    let d = Demo::new("rows");
    let f = d.unlock(&d.folder("Rows", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    let a = d.file("a.txt", b"alpha");
    assert_eq!(add(&f, top, &[&a]), FolderEnd::Done);
    assert!(matches!(
        f.make_folder(top, "Sub".into()),
        FolderOutcome::Done { .. }
    ));
    assert_eq!(
        rows(&f, top),
        vec![
            ("Sub".to_owned(), FolderKind::Folder, None),
            ("a.txt".to_owned(), FolderKind::File, Some(5)),
        ]
    );
    let listed = f.list(top).unwrap();
    assert!(listed.iter().all(|r| r.stored.is_some_and(|t| t > 0)));
    let old = item(&f, top, "a.txt");
    assert!(matches!(
        f.rename(old, top, "b.txt".into()),
        FolderOutcome::Done { .. }
    ));
    // The old number names a node that is gone: a rename and a delete change nothing.
    assert_eq!(
        f.rename(old, top, "c.txt".into()),
        FolderOutcome::Failed {
            id: "MSG-FOLDER-CHANGED".into(),
            text: Error::Changed.to_string()
        }
    );
    assert_eq!(rows(&f, top)[1].0, "b.txt");
    assert!(matches!(
        f.list(9_999),
        Err(FolderFailure::Failed { id, .. }) if id == "MSG-FOLDER-CHANGED"
    ));
    f.lock();
}

/// FIL-05.6, FIL-05-T06: added bytes are exact and the originals unchanged; a link is
/// refused; a cancel in the middle of a batch keeps the files already in and says so.
#[test]
fn fil05_t06_add_is_exact_refuses_links_and_a_cancel_keeps_what_is_in() {
    let _one = serial();
    let d = Demo::new("add");
    let f = d.unlock(&d.folder("Add", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    let one = common::demo_bytes(common::CHUNK * 3 + 7, 3);
    let a = d.file("one.bin", &one);
    let b = d.file("two.bin", &common::demo_bytes(common::CHUNK * 4, 4));
    let link = d.dir.join("link.bin");
    std::os::unix::fs::symlink(&a, &link).unwrap();
    assert_eq!(
        failed_id(add(&f, top, &[&link.to_string_lossy()])),
        "MSG-FOLDER-INPUT"
    );
    assert!(f.list(top).unwrap().is_empty());
    *lock(&AFTER_FILE) = Some(Box::new(|job: &Job| {
        job.revoked.store(true, Ordering::SeqCst);
    }));
    let job = started(f.add(top, vec![a.clone(), b], false));
    assert_eq!(failed_id(finish(&job)), "MSG-FOLDER-CANCELLED");
    assert_eq!(job.progress().completed, 1);
    assert_eq!(
        rows(&f, top),
        vec![(
            "one.bin".to_owned(),
            FolderKind::File,
            Some(one.len() as u64)
        )]
    );
    assert_eq!(std::fs::read(&a).unwrap(), one, "the original is unchanged");
    let view = open(&f, item(&f, top, "one.bin"));
    assert_eq!(f.view_range(view, 0, u32::MAX).unwrap(), one);
    f.lock();
}

/// FIL-05.7, FIL-05-T07: text, an image, a PDF and bytes open in their own way, with
/// exact bytes at any offset after the whole file was proven; a file with a changed last
/// tag opens nothing.
#[test]
fn fil05_t07_open_shows_text_image_pdf_and_bytes_exactly() {
    let _one = serial();
    let d = Demo::new("open");
    let path = d.folder("Open", common::PASSWORD);
    let f = d.unlock(&path, common::PASSWORD);
    let top = f.top().unwrap();
    let text = "Trip notes, day one.\n".repeat(5_000);
    let png: Vec<u8> = [
        &[0x89, b'P', b'N', b'G', 13, 10, 26, 10][..],
        &common::demo_bytes(5_000, 5),
    ]
    .concat();
    let pdf = [&b"%PDF-1.4\n"[..], &common::demo_bytes(3_000, 6)].concat();
    let mut bin = common::demo_bytes(common::CHUNK + 33, 7);
    bin[1] = 0;
    for (name, bytes) in [
        ("notes.txt", text.as_bytes()),
        ("photo.png", &png[..]),
        ("doc.pdf", &pdf[..]),
        ("data.bin", &bin[..]),
    ] {
        assert_eq!(add(&f, top, &[&d.file(name, bytes)]), FolderEnd::Done);
    }
    let view = open(&f, item(&f, top, "notes.txt"));
    assert_eq!(f.view_kind(view), Some(FolderViewKind::Text));
    let first = f.view_text(view, 0).unwrap();
    assert_eq!(first.text.len() as u64, TEXT_PAGE);
    assert_eq!(first.text, text[..TEXT_PAGE as usize]);
    let second = f.view_text(view, first.next.unwrap()).unwrap();
    assert_eq!(second.text, text[TEXT_PAGE as usize..]);
    assert!(second.next.is_none());

    let view = open(&f, item(&f, top, "photo.png"));
    assert_eq!(f.view_kind(view), Some(FolderViewKind::Image));
    assert_eq!(f.view_range(view, 4_000, 100).unwrap(), png[4_000..4_100]);
    let view = open(&f, item(&f, top, "doc.pdf"));
    assert_eq!(f.view_kind(view), Some(FolderViewKind::Pdf));
    assert_eq!(f.view_size(view), Some(pdf.len() as u64));
    let view = open(&f, item(&f, top, "data.bin"));
    assert_eq!(f.view_kind(view), Some(FolderViewKind::Binary));
    let last = bin.len() as u64 - 1;
    let rows = f.view_bytes(view, last - 16, 4);
    assert_eq!(rows.len(), 2, "none past the end");
    assert_eq!(rows[1].offset, last);
    assert_eq!(rows[1].hex, format!("{:02x}", bin[bin.len() - 1]));
    let first = f.view_bytes(view, 0, 1);
    assert_eq!(first[0].offset, 0);
    assert_eq!(&first[0].hex[3..5], "00");
    assert_eq!(f.open_views(), 4);

    // One changed byte in the last tag: nothing opens.
    let raw = std::path::Path::new(&path)
        .join(common::dir_path(&common::ENC, &common::MAC, b""))
        .join(common::raw_name(
            &common::ENC,
            &common::MAC,
            b"",
            "notes.txt",
        ));
    let mut bytes = std::fs::read(&raw).unwrap();
    let end = bytes.len() - 1;
    bytes[end] ^= 1;
    std::fs::write(&raw, bytes).unwrap();
    let job = started(f.open(item(&f, top, "notes.txt")));
    assert_eq!(failed_id(finish(&job)), "MSG-FOLDER-OPEN");
    assert!(job.view().is_none());
    assert_eq!(f.open_views(), 4);
    f.lock();
}

/// FIL-05.8, FIL-05.9, FIL-05.14, FIL-06.15, FIL-05-T09, FIL-05-T14: an opened file is
/// a nameless proven ciphertext copy and nothing readable on disk, before, while and
/// after it is open; Close ends one view, and Lock Folder ends every view, so a late
/// call for bytes gets none.
#[test]
fn fil05_t09_t14_close_and_lock_leave_no_readable_copy() {
    let _one = serial();
    let d = Demo::new("custody");
    let path = d.folder("Custody", common::PASSWORD);
    let f = d.unlock(&path, common::PASSWORD);
    let top = f.top().unwrap();
    let marker = b"MARKER-e23s4-readable-plaintext";
    let body = [&marker[..], &common::demo_bytes(common::CHUNK * 2, 8)].concat();
    let source = d.file("secret.bin", &body);
    assert_eq!(add(&f, top, &[&source]), FolderEnd::Done);
    std::fs::remove_file(&source).unwrap();
    let stores = d.s.folder_stores();
    let places = [stores.clone(), PathBuf::from(&path), std::env::temp_dir()];
    let holds = || places.iter().any(|p| holds_marker(p, marker));
    let before = listing(&stores);
    assert!(!holds(), "before: no readable copy");
    let a = open(&f, item(&f, top, "secret.bin"));
    let b = open(&f, item(&f, top, "secret.bin"));
    assert_eq!(f.view_range(a, 0, marker.len() as u32).unwrap(), marker);
    let during = listing(&stores);
    assert_eq!(during, before, "during: the copy has no name in the stores");
    assert!(!holds(), "during: no readable copy");
    f.close_view(a);
    assert!(
        f.view_range(a, 0, 8).is_none(),
        "a closed view gives nothing"
    );
    assert_eq!(f.open_views(), 1);
    f.lock();
    assert_eq!(f.open_views(), 0);
    assert!(f.view_range(b, 0, 8).is_none(), "the lock closed it");
    assert!(f.view_text(b, 0).is_none());
    assert!(f.list(top).is_err(), "no number names anything after lock");
    assert_eq!(listing(&stores), before, "after: the stores as before");
    assert!(!holds(), "after: no readable copy");
}

/// FIL-05.10, FIL-05-T10: Save Out writes a new readable file only after the whole file
/// is proven, never over an existing one, and a source that fails leaves no output.
#[test]
fn fil05_t10_save_out_is_exact_new_and_leaves_nothing_on_failure() {
    let _one = serial();
    let d = Demo::new("saveout");
    let path = d.folder("Out", common::PASSWORD);
    let f = d.unlock(&path, common::PASSWORD);
    let top = f.top().unwrap();
    let body = common::demo_bytes(common::CHUNK * 2 + 9, 9);
    assert_eq!(
        add(&f, top, &[&d.file("report.bin", &body)]),
        FolderEnd::Done
    );
    let out = d.dir.join("saved");
    std::fs::create_dir(&out).unwrap();
    let out_s = out.to_string_lossy().into_owned();
    let it = item(&f, top, "report.bin");
    assert_eq!(
        finish(&started(f.save_out(it, out_s.clone(), "copy.bin".into()))),
        FolderEnd::Done
    );
    assert_eq!(std::fs::read(out.join("copy.bin")).unwrap(), body);
    std::fs::write(out.join("sentinel.bin"), b"sentinel").unwrap();
    assert_eq!(
        failed_id(finish(&started(f.save_out(
            it,
            out_s.clone(),
            "sentinel.bin".into()
        )))),
        "MSG-FOLDER-EXISTS"
    );
    assert_eq!(
        std::fs::read(out.join("sentinel.bin")).unwrap(),
        b"sentinel"
    );
    let raw = std::path::Path::new(&path)
        .join(common::dir_path(&common::ENC, &common::MAC, b""))
        .join(common::raw_name(
            &common::ENC,
            &common::MAC,
            b"",
            "report.bin",
        ));
    let mut bytes = std::fs::read(&raw).unwrap();
    bytes[100] ^= 1;
    std::fs::write(&raw, bytes).unwrap();
    assert_eq!(
        failed_id(finish(&started(f.save_out(it, out_s, "bad.bin".into())))),
        "MSG-FOLDER-OPEN"
    );
    assert!(!out.join("bad.bin").exists());
    f.lock();
}

/// FIL-05.11, FIL-05-T11: New Folder, Rename and Delete; a bad name and a name in use are
/// refused; a folder that holds items needs the reviewed tree delete.
#[test]
fn fil05_t11_new_folder_rename_and_delete() {
    let _one = serial();
    let d = Demo::new("change");
    let f = d.unlock(&d.folder("Change", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    let FolderOutcome::Done { item: sub } = f.make_folder(top, "Sub".into()) else {
        panic!("made")
    };
    assert!(
        matches!(f.make_folder(top, "Sub".into()), FolderOutcome::Failed { id, .. } if id == "MSG-FOLDER-EXISTS")
    );
    assert!(
        matches!(f.make_folder(top, "a/b".into()), FolderOutcome::Failed { id, .. } if id == "MSG-FOLDER-NAME")
    );
    assert_eq!(
        add(&f, sub, &[&d.file("in.txt", b"inside")]),
        FolderEnd::Done
    );
    assert!(matches!(
        f.rename(sub, top, "Renamed".into()),
        FolderOutcome::Done { .. }
    ));
    let renamed = item(&f, top, "Renamed");
    assert_eq!(
        failed_id(finish(&started(f.delete(renamed, false)))),
        "MSG-FOLDER-DELETE-CONFLICT"
    );
    assert_eq!(rows(&f, top).len(), 1);
    assert_eq!(finish(&started(f.delete(renamed, true))), FolderEnd::Done);
    assert!(f.list(top).unwrap().is_empty());
    assert_eq!(add(&f, top, &[&d.file("x.txt", b"x")]), FolderEnd::Done);
    assert_eq!(
        finish(&started(f.delete(item(&f, top, "x.txt"), false))),
        FolderEnd::Done
    );
    assert!(f.list(top).unwrap().is_empty());
    f.lock();
}

/// FIL-05.12, FIL-05-T12, F-436: an open goes through its named phases with byte counts
/// up to the file's size, and a cancel is answered with MSG-FOLDER-CANCELLED.
#[test]
fn fil05_t12_phases_and_cancel() {
    let _one = serial();
    let d = Demo::new("phases");
    let f = d.unlock(&d.folder("Phases", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    let body = common::demo_bytes(common::CHUNK * 3, 10);
    assert_eq!(add(&f, top, &[&d.file("big.bin", &body)]), FolderEnd::Done);
    let job = started(f.open(item(&f, top, "big.bin")));
    assert_eq!(finish(&job), FolderEnd::Done);
    let p = job.progress();
    assert_eq!(p.step, FolderStep::Checking, "the last phase of an open");
    assert_eq!(p.done, body.len() as u64);
    *lock(&AFTER_FILE) = Some(Box::new(|job: &Job| {
        job.revoked.store(true, Ordering::SeqCst);
    }));
    let job = started(f.add(
        top,
        vec![d.file("c.bin", b"c"), d.file("e.bin", &body)],
        false,
    ));
    let end = finish(&job);
    assert_eq!(
        end,
        FolderEnd::Failed {
            id: "MSG-FOLDER-CANCELLED".into(),
            text: "Cancelled. Nothing was changed.".into()
        }
    );
    f.lock();
}

/// FIL-05.14, FIL-05-T14: Lock All locks every folder its session opened, its
/// own-password ones too, and a pending unlock opens nothing usable; another session's
/// Lock All locks none of them.
#[test]
fn fil05_t14_lock_all_locks_every_folder() {
    let _one = serial();
    let d = Demo::new("lockall");
    let f = d.unlock(&d.folder("One", common::PASSWORD), common::PASSWORD);
    let g = d.unlock(&d.folder("Two", common::PASSWORD), common::PASSWORD);
    assert!(folders_open() >= 2);
    let typed = FolderTyped::new();
    typed.set(FolderSlot::Password, common::PASSWORD.into());
    let pending = started(
        d.s.folder_unlock(d.folder("Three", common::PASSWORD), typed)
            .unwrap(),
    );
    // Another session's Lock All is not this one's, as for a file job (FIL-02.14).
    Demo::new("lockall-other").s.lock_all();
    assert!(!f.locked() && !g.locked());
    assert!(!pending.job.revoked.load(Ordering::SeqCst));
    d.s.lock_all();
    assert!(f.locked() && g.locked());
    let end = finish(&pending);
    if let Some(h) = pending.take_folder() {
        // It ended before the lock: then the lock locked it.
        assert!(h.locked(), "{end:?}");
    }
    assert_eq!(folders_open(), 0);
    // A Lock All after the key work and before the folder is in OPEN: the unlock reads
    // the revoke under OPEN and opens nothing.
    let s = d.s.clone();
    *lock(&AFTER_KEYS) = Some(Box::new(move |_: &Job| s.lock_all()));
    let typed = FolderTyped::new();
    typed.set(FolderSlot::Password, common::PASSWORD.into());
    let late = started(
        d.s.folder_unlock(d.folder("Four", common::PASSWORD), typed)
            .unwrap(),
    );
    assert_eq!(failed_id(finish(&late)), "MSG-FOLDER-CANCELLED");
    assert!(late.take_folder().is_none());
    assert_eq!(folders_open(), 0);
}

/// The staging folders in a folder's root: what a cancelled write leaves until its
/// cleanup.
fn staging(folder: &str) -> Vec<PathBuf> {
    std::fs::read_dir(folder)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(".larsal-staging-"))
        })
        .collect()
}

/// F-436, FIL-06.8 (C1-01): the bridge answers a cancelled write before any cleanup. The
/// crate's removal waits at a gate this test holds until it read the job finished with
/// MSG-FOLDER-CANCELLED; a removal that runs first waits at the gate before the answer,
/// and the test sees it there (events, not a clock). The copy goes after the answer, when
/// the window asks.
#[test]
fn fil06_t08_a_cancel_is_answered_before_any_cleanup() {
    let _one = serial();
    let d = Demo::new("answer-first");
    let path = d.folder("First", common::PASSWORD);
    let f = d.unlock(&path, common::PASSWORD);
    let top = f.top().unwrap();
    let a = d.file("one.bin", &common::demo_bytes(common::CHUNK + 5, 3));
    let b = d.file("two.bin", &common::demo_bytes(common::CHUNK * 4, 4));
    *lock(&AFTER_FILE) = Some(Box::new(|job: &Job| {
        job.revoked.store(true, Ordering::SeqCst);
    }));
    larsal_folders::tidy_gate::hold();
    let job = started(f.add(top, vec![a, b], false));
    let until = Instant::now() + Duration::from_secs(600);
    let answer = loop {
        let p = job.progress();
        if p.finished {
            break p.end;
        }
        if larsal_folders::tidy_gate::waiting() {
            break None;
        }
        assert!(Instant::now() < until, "neither an answer nor a removal");
        std::thread::yield_now();
    };
    let left = staging(&path);
    larsal_folders::tidy_gate::open();
    let answer = answer.expect("a removal ran before the cancel was answered");
    assert_eq!(failed_id(answer), "MSG-FOLDER-CANCELLED");
    assert_eq!(
        left.len(),
        1,
        "the cancelled copy waits until after the answer"
    );
    assert_eq!(job.progress().completed, 1);
    assert!(
        f.tidy(),
        "the window's tidy removes it: all of it this session's"
    );
    assert!(staging(&path).is_empty());
    f.lock();
}

/// FIL-05.14, C1-08: a lock that lands as an Open ends leaves no view handle in the
/// locked folder, and the Open answers MSG-FOLDER-LOCKED.
#[test]
fn fil05_t14_a_lock_as_an_open_ends_leaves_no_view() {
    let _one = serial();
    let d = Demo::new("open-lock");
    let f = d.unlock(&d.folder("OpenLock", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    assert_eq!(
        add(&f, top, &[&d.file("a.txt", b"open me")]),
        FolderEnd::Done
    );
    let it = item(&f, top, "a.txt");
    let inner = f.inner.clone();
    *lock(&AFTER_VIEW) = Some(Box::new(move |_: &Job| inner.lock()));
    let job = started(f.open(it));
    assert_eq!(failed_id(finish(&job)), "MSG-FOLDER-LOCKED");
    assert_eq!(job.view(), None);
    assert_eq!(f.open_views(), 0, "no handle left in the locked folder");
    assert!(f.locked());
}

/// FIL-05.4 (C1-05, B13): an unlock's start takes the typed password out of the slots;
/// no copy stays there while the key work runs.
#[test]
fn fil05_t04_an_unlock_start_clears_the_typed_slots() {
    let _one = serial();
    let d = Demo::new("typed");
    let path = d.folder("Typed", common::PASSWORD);
    let typed = FolderTyped::new();
    typed.set(FolderSlot::Password, common::PASSWORD.to_owned());
    let job = started(d.s.folder_unlock(path, typed.clone()).unwrap());
    assert_eq!(typed.length(FolderSlot::Password), 0, "the slots are empty");
    assert_eq!(finish(&job), FolderEnd::Done);
    job.take_folder().unwrap().lock();
}

/// FIL-05.7 (C1-05, B10, B11): a GIF opens as an image, and a byte page is 256 rows at
/// most, whatever the call asks.
#[test]
fn fil05_t07_a_gif_is_an_image_and_a_byte_page_is_bounded() {
    let _one = serial();
    let d = Demo::new("gif");
    let f = d.unlock(&d.folder("Gif", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    let gif = [&b"GIF89a"[..], &common::demo_bytes(600, 8)].concat();
    let big = common::demo_bytes(common::CHUNK * 2, 9);
    for (name, bytes) in [("map.gif", &gif[..]), ("big.bin", &big[..])] {
        assert_eq!(add(&f, top, &[&d.file(name, bytes)]), FolderEnd::Done);
    }
    let shown = open(&f, item(&f, top, "map.gif"));
    assert_eq!(f.view_kind(shown), Some(FolderViewKind::Image));
    let view = open(&f, item(&f, top, "big.bin"));
    assert_eq!(f.view_bytes(view, 0, 1_000).len(), 256);
    assert_eq!(f.view_bytes(view, 0, u32::MAX).len(), 256);
    assert_eq!(f.view_bytes(view, 16, 3).len(), 3);
    f.lock();
}

/// FIL-05.6, FIL-05-T06 (C1-04): the preflight names each chosen item's type, size and
/// collision before any copy starts; a taken name stops a plain add with nothing
/// replaced, and Keep Both gives the same next free name each time.
#[test]
fn fil05_t06_preflight_names_each_item_and_keep_both_is_deterministic() {
    let _one = serial();
    let d = Demo::new("preflight");
    let f = d.unlock(&d.folder("Pre", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    assert_eq!(
        add(&f, top, &[&d.file("notes.txt", b"first")]),
        FolderEnd::Done
    );
    std::fs::create_dir(d.dir.join("other")).unwrap();
    let again = d.file("other/notes.txt", b"second one");
    let link = d.dir.join("link.txt");
    std::os::unix::fs::symlink(&again, &link).unwrap();
    let folder = d.dir.join("other").to_string_lossy().into_owned();
    let bad = d.file("a:b.txt", b"x");
    let gone = d.dir.join("gone.bin").to_string_lossy().into_owned();
    let items = f
        .add_check(
            top,
            vec![
                again.clone(),
                link.to_string_lossy().into_owned(),
                folder,
                "/dev/null".to_owned(),
                bad,
                gone,
                d.file("new.txt", b"new"),
            ],
        )
        .unwrap();
    let got: Vec<_> = items
        .iter()
        .map(|i| (i.name.as_str(), i.kind, i.size, i.taken))
        .collect();
    assert_eq!(
        got,
        vec![
            ("notes.txt", FolderAddKind::File, 10, true),
            ("link.txt", FolderAddKind::Link, 0, false),
            ("other", FolderAddKind::Folder, 0, false),
            ("null", FolderAddKind::Special, 0, false),
            ("a:b.txt", FolderAddKind::BadName, 1, false),
            ("gone.bin", FolderAddKind::Missing, 0, false),
            ("new.txt", FolderAddKind::File, 3, false),
        ]
    );
    assert_eq!(rows(&f, top).len(), 1, "a preflight changes nothing");
    let plain = finish(&started(f.add(top, vec![again.clone()], false)));
    assert_eq!(failed_id(plain), "MSG-FOLDER-EXISTS");
    for _ in 0..2 {
        assert_eq!(
            finish(&started(f.add(top, vec![again.clone()], true))),
            FolderEnd::Done
        );
    }
    let names: Vec<_> = rows(&f, top).into_iter().map(|r| r.0).collect();
    assert_eq!(names, ["notes 2.txt", "notes 3.txt", "notes.txt"]);
    let first = open(&f, item(&f, top, "notes.txt"));
    assert_eq!(
        f.view_range(first, 0, 64).unwrap(),
        b"first",
        "nothing replaced"
    );
    let kept = open(&f, item(&f, top, "notes 2.txt"));
    assert_eq!(f.view_range(kept, 0, 64).unwrap(), b"second one");
    f.lock();
}

/// FIL-05.14 (C1-03): what the main window calls before any save or unlock question: a
/// vault's lock, close or switch locks the folders its password opened, and only those;
/// Lock Everything, an automatic lock and quit lock every folder the session opened.
#[test]
fn fil05_t14_the_window_locks_what_a_vault_or_the_session_owns() {
    let _one = serial();
    let d = Demo::new("owned");
    let (entry, password) = d.kept();
    let own = d.unlock(&d.folder("Own", common::PASSWORD), common::PASSWORD);
    let path = d.folder("Kept", &password);
    let job = started(d.s.folder_unlock_entry(path, d.v, entry).unwrap());
    assert_eq!(finish(&job), FolderEnd::Done);
    let kept = job.take_folder().unwrap();
    d.s.folders_lock_vault(d.v + 1);
    assert!(
        !kept.locked() && !own.locked(),
        "another vault owns neither"
    );
    d.s.folders_lock_vault(d.v);
    assert!(kept.locked(), "the vault's own folder locks");
    assert!(!own.locked(), "an own-password folder is the session's");
    Demo::new("owned-other").s.folders_lock_all();
    assert!(!own.locked(), "another session's is not this one's");
    d.s.folders_lock_all();
    assert!(own.locked());
}

/// Two chosen files of one name from two places (`x/` and `y/`).
fn same_pair(d: &Demo, first: &str, second: &str) -> Vec<String> {
    std::fs::create_dir(d.dir.join("x")).unwrap();
    std::fs::create_dir(d.dir.join("y")).unwrap();
    std::fs::write(d.dir.join("x").join(first), b"from x").unwrap();
    std::fs::write(d.dir.join("y").join(second), b"from y").unwrap();
    vec![
        d.dir.join("x").join(first).to_string_lossy().into_owned(),
        d.dir.join("y").join(second).to_string_lossy().into_owned(),
    ]
}

/// FIL-05.6, FIL-06.2 (C1R2-01, Checker 1 plant c2p_c104_preflight_sees_a_collision_
/// inside_the_batch): x/same.txt and y/same.txt: the preflight says the second name is
/// taken by the first, Keep Both gives same.txt and "same 2.txt", and a plain add stops
/// at the second with nothing replaced.
#[test]
fn fil05_t06_the_preflight_sees_a_name_twice_in_one_batch() {
    let _one = serial();
    let d = Demo::new("batch-twice");
    let f = d.unlock(&d.folder("Batch", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    let pair = same_pair(&d, "same.txt", "same.txt");
    let checked = f.add_check(top, pair.clone()).unwrap();
    let taken: Vec<_> = checked.iter().map(|i| (i.kind, i.taken)).collect();
    assert_eq!(
        taken,
        [(FolderAddKind::File, false), (FolderAddKind::File, true)]
    );
    let plain = finish(&started(f.add(top, pair.clone(), false)));
    assert_eq!(failed_id(plain), "MSG-FOLDER-EXISTS");
    assert_eq!(rows(&f, top).len(), 1, "the first only; nothing replaced");
    let g = d.unlock(&d.folder("Batch2", common::PASSWORD), common::PASSWORD);
    let top = g.top().unwrap();
    assert_eq!(finish(&started(g.add(top, pair, true))), FolderEnd::Done);
    let names: Vec<_> = rows(&g, top).into_iter().map(|r| r.0).collect();
    assert_eq!(names, ["same 2.txt", "same.txt"]);
    assert_eq!(
        g.view_range(open(&g, item(&g, top, "same 2.txt")), 0, 64)
            .unwrap(),
        b"from y"
    );
    f.lock();
    g.lock();
}

/// FIL-05.6, FIL-06.2 (C1R2-01, Checker 1 plant c3p_c104_keep_both_with_one_name_twice_in_
/// the_batch): x/Same.txt and y/same.txt are one name to the folder's rule (case folded):
/// the second is taken, and Keep Both gives Same.txt and "same 2.txt".
#[test]
fn fil05_t06_keep_both_with_one_name_twice_in_a_batch_folds_case() {
    let _one = serial();
    let d = Demo::new("batch-case");
    let f = d.unlock(&d.folder("BatchKeep", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    let pair = same_pair(&d, "Same.txt", "same.txt");
    let checked = f.add_check(top, pair.clone()).unwrap();
    assert!(checked.iter().all(|i| i.kind == FolderAddKind::File));
    assert_eq!(
        checked.iter().map(|i| i.taken).collect::<Vec<_>>(),
        [false, true]
    );
    assert_eq!(finish(&started(f.add(top, pair, true))), FolderEnd::Done);
    let names: Vec<_> = rows(&f, top).into_iter().map(|r| r.0).collect();
    assert_eq!(names, ["Same.txt", "same 2.txt"]);
    f.lock();
}

/// FIL-05.12 (C1R2-04): the preflight reads the folder's names once per call, however
/// many items are chosen (counted on this thread, not timed). Red when it reads them per
/// item.
#[test]
fn fil05_t12_the_preflight_reads_its_folder_once() {
    let _one = serial();
    let d = Demo::new("batch-once");
    let f = d.unlock(&d.folder("Once", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    assert_eq!(add(&f, top, &[&d.file("there.txt", b"t")]), FolderEnd::Done);
    let chosen: Vec<_> = (0..5)
        .map(|n| d.file(&format!("new-{n}.txt"), b"n"))
        .collect();
    let before = larsal_folders::test_counts::name_reads();
    let checked = f.add_check(top, chosen).unwrap();
    assert_eq!(checked.len(), 5);
    assert_eq!(
        larsal_folders::test_counts::name_reads() - before,
        1,
        "one read of the folder for five items"
    );
    f.lock();
}

/// FIL-05.14, C1-08 (C1R2-06, Checker 1 plant c3p_c108_lock_before_the_view_is_in_leaves_
/// no_view): the lock lands after Open read its first bytes and before its view is in.
/// Open answers MSG-FOLDER-LOCKED and no view handle is left in the locked folder.
#[test]
fn fil05_t14_a_lock_before_the_view_is_in_leaves_no_view() {
    let _one = serial();
    let d = Demo::new("open-before");
    let f = d.unlock(&d.folder("OpenBefore", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    assert_eq!(
        add(&f, top, &[&d.file("a.txt", b"open me")]),
        FolderEnd::Done
    );
    let it = item(&f, top, "a.txt");
    let inner = f.inner.clone();
    *lock(&BEFORE_VIEW) = Some(Box::new(move |_: &Job| inner.lock()));
    let job = started(f.open(it));
    assert_eq!(failed_id(finish(&job)), "MSG-FOLDER-LOCKED");
    assert_eq!(job.view(), None);
    assert_eq!(f.open_views(), 0, "no handle left in the locked folder");
    assert!(f.locked());
}

/// FIL-05.6 (C1R2-09): Keep Both on a taken 255-byte name ("k" x 251 + ".txt") cuts the
/// stem at a whole character, and the add ends Done.
#[test]
fn fil05_t06_keep_both_on_a_255_byte_name_ends_done() {
    let _one = serial();
    let d = Demo::new("keep-long");
    let f = d.unlock(&d.folder("KeepLong", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    let name = format!("{}.txt", "k".repeat(251));
    std::fs::create_dir(d.dir.join("again")).unwrap();
    let first = d.file(&name, b"first");
    let again = d.file(&format!("again/{name}"), b"again");
    assert_eq!(add(&f, top, &[&first]), FolderEnd::Done);
    assert_eq!(
        finish(&started(f.add(top, vec![again], true))),
        FolderEnd::Done
    );
    let kept = format!("{} 2.txt", "k".repeat(249));
    let names: Vec<_> = rows(&f, top).into_iter().map(|r| r.0).collect();
    assert_eq!(names, [kept.clone(), name]);
    assert_eq!(kept.len(), 255);
    f.lock();
}

/// FIL-05.6 (C1R2-13): Keep Both on a taken ".env" gives ".env 2": a name that starts
/// with its only dot has no extension.
#[test]
fn fil05_t06_keep_both_on_a_dot_name_numbers_the_whole_name() {
    let _one = serial();
    let d = Demo::new("keep-dot");
    let f = d.unlock(&d.folder("KeepDot", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    std::fs::create_dir(d.dir.join("again")).unwrap();
    assert_eq!(add(&f, top, &[&d.file(".env", b"one")]), FolderEnd::Done);
    let again = d.file("again/.env", b"two");
    assert_eq!(
        finish(&started(f.add(top, vec![again], true))),
        FolderEnd::Done
    );
    let names: Vec<_> = rows(&f, top).into_iter().map(|r| r.0).collect();
    assert_eq!(names, [".env", ".env 2"]);
    f.lock();
}

/// FIL-05.12, FIL-05.14 (C1R2-02): a vault or session lock revokes at once on the calling
/// thread, and the keys are wiped on a thread of its own once the chunk in hand ends; the
/// quit waits for that wipe. Red when the wipe runs on the calling thread.
#[test]
fn fil05_t14_a_session_lock_revokes_here_and_wipes_on_its_own_thread() {
    let _one = serial();
    let d = Demo::new("wipe-thread");
    let f = d.unlock(&d.folder("Wipe", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    d.s.folders_lock_all();
    assert!(f.locked(), "revoked before the call returns");
    assert!(f.list(top).is_err(), "no number names anything");
    assert!(folders_wait_wiped(600_000), "the wipe ends");
    assert_eq!(
        larsal_folders::test_counts::last_wipe_thread().as_deref(),
        Some("larsal-folder-lock"),
        "the keys were wiped off the calling thread"
    );
    assert!(folders_wait_wiped(0), "nothing left to wait for");
}

/// FIL-06.7 (C1R2-08): an unlock whose resume stopped a record it cannot prove (an
/// ID-less folder move, made in larsal-folders' own test
/// fil06_t07_a_stopped_folder_move_record_is_said_at_every_unlock) opens the folder and
/// says MSG-FOLDER-UNCERTAIN in the card's words; never silently.
#[test]
fn fil06_t07_an_unlock_says_a_stopped_record_in_the_card_words() {
    let _one = serial();
    let d = Demo::new("stopped");
    let path = d.folder("Stopped", common::PASSWORD);
    let typed = FolderTyped::new();
    typed.set(FolderSlot::Password, common::PASSWORD.to_owned());
    STOPPED.store(true, Ordering::SeqCst);
    let job = started(d.s.folder_unlock(path, typed).unwrap());
    let end = finish(&job);
    STOPPED.store(false, Ordering::SeqCst);
    assert_eq!(
        end,
        FolderEnd::Failed {
            id: "MSG-FOLDER-UNCERTAIN".into(),
            text: "Larsal could not confirm that this change was saved safely. Keep the source \
                   and review the recovery copies."
                .into()
        }
    );
    let f = job.take_folder().expect("the folder opens");
    assert!(f.top().is_ok() && !f.locked());
    f.lock();
}

/// A demo source of `mib` MiB, written once in 1 MiB blocks.
fn big_source(d: &Demo, name: &str, mib: usize) -> String {
    use std::io::Write as _;
    let path = d.dir.join(name);
    let mut out = std::fs::File::create(&path).unwrap();
    let block = common::demo_bytes(1 << 20, 7);
    for _ in 0..mib {
        out.write_all(&block).unwrap();
    }
    out.sync_all().unwrap();
    path.to_string_lossy().into_owned()
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// C1R2-02 probe (Checker 1's, rerun): the session lock the window calls before its
/// questions (`folders_lock_all`), 40 ms into a tree delete of two 1 GiB files; the time
/// the call takes on the calling thread and the time until the keys are wiped. Printed
/// with the load, not asserted (the host is shared).
#[test]
#[ignore = "probe: 2 GiB of demo files"]
fn probe_fil05_t12_lock_wait_during_a_tree_delete() {
    let _one = serial();
    let d = Demo::new("probe-lock-wait");
    let path = d.folder("Wait", common::PASSWORD);
    let big = big_source(&d, "big.bin", 1024);
    for round in 0..3 {
        let f = d.unlock(&path, common::PASSWORD);
        let top = f.top().unwrap();
        let dir = match f.list(top).unwrap().into_iter().find(|r| r.name == "Big") {
            Some(row) => row.item,
            None => {
                let FolderOutcome::Done { item } = f.make_folder(top, "Big".into()) else {
                    panic!("made")
                };
                for keep in [false, true] {
                    let job = started(f.add(item, vec![big.clone()], keep));
                    assert_eq!(finish(&job), FolderEnd::Done);
                }
                item
            }
        };
        let job = started(f.delete(dir, true));
        std::thread::sleep(Duration::from_millis(40));
        let running = !job.progress().finished;
        let t0 = Instant::now();
        d.s.folders_lock_all();
        let call = t0.elapsed();
        assert!(folders_wait_wiped(600_000));
        let wiped = t0.elapsed();
        let end = finish(&job);
        println!(
            "PROBE lock-wait round {round}: delete running at the lock {running}; folders_lock_all \
             returned in {:.3} ms; keys wiped {:.1} ms after the call; delete ended {end:?}",
            ms(call),
            ms(wiped)
        );
    }
}

/// C1R2-04 probe (Checker 1's, rerun): the preflight of 10, 100 and 500 chosen files
/// into a folder of 2,000 items (written straight in the format's test form). Printed,
/// not asserted.
#[test]
#[ignore = "probe: preflight cost"]
fn probe_fil05_t06_preflight_cost_into_2000_items() {
    let _one = serial();
    let d = Demo::new("probe-preflight");
    let path = d.folder("Cost", common::PASSWORD);
    let top_dir = Path::new(&path).join(common::dir_path(&common::ENC, &common::MAC, b""));
    for i in 0..2000 {
        let name = format!("item-{i:04}.txt");
        std::fs::write(
            top_dir.join(common::raw_name(&common::ENC, &common::MAC, b"", &name)),
            common::seal_plain(&common::ENC, b"demo"),
        )
        .unwrap();
    }
    let f = d.unlock(&path, common::PASSWORD);
    let top = f.top().unwrap();
    let t0 = Instant::now();
    let listed = f.list(top).unwrap().len();
    println!(
        "PROBE preflight: list of {listed} rows took {:.0} ms",
        ms(t0.elapsed())
    );
    std::fs::create_dir(d.dir.join("src")).unwrap();
    let sources: Vec<_> = (0..500)
        .map(|i| d.file(&format!("src/new-{i:04}.txt"), b"new"))
        .collect();
    for n in [10usize, 100, 500] {
        let reads = larsal_folders::test_counts::name_reads();
        let t0 = Instant::now();
        let checked = f.add_check(top, sources[..n].to_vec()).unwrap();
        println!(
            "PROBE preflight: {n} chosen into 2,000 items took {:.0} ms, {} folder read(s), {} taken",
            ms(t0.elapsed()),
            larsal_folders::test_counts::name_reads() - reads,
            checked.iter().filter(|i| i.taken).count()
        );
    }
    f.lock();
}

/// FIL-05.10, FIL-06 MSG-FOLDER-CANCELLED (C2R3-B): a Save Out stopped while it writes
/// says MSG-FOLDER-CANCELLED only when the readable file it made is proven gone; when it
/// cannot be removed (its folder read-only from the moment the file is made), a Cancel and
/// a lock both end MSG-FOLDER-UNCERTAIN, never the cancelled words, and the file is left
/// where it was chosen. Counted at a seam, not timed.
#[test]
fn fil05_t10_a_save_out_whose_copy_stays_says_uncertain() {
    use std::os::unix::fs::PermissionsExt as _;
    let _one = serial();
    let d = Demo::new("saveout-left");
    let path = d.folder("Out", common::PASSWORD);
    let body = common::demo_bytes(common::CHUNK * 3, 4);
    let source = d.file("report.bin", &body);
    let out = d.dir.join("saved");
    std::fs::create_dir(&out).unwrap();
    let mode = |m: u32| std::fs::set_permissions(&out, std::fs::Permissions::from_mode(m)).unwrap();
    // (the stop, whether the copy can go)
    for (stop, removable) in [("cancel", true), ("cancel", false), ("lock", false)] {
        let f = d.unlock(&path, common::PASSWORD);
        let top = f.top().unwrap();
        if rows(&f, top).is_empty() {
            assert_eq!(add(&f, top, &[&source]), FolderEnd::Done);
        }
        let it = item(&f, top, "report.bin");
        let (dir, by) = (out.clone(), Arc::clone(&f));
        *lock(&BEFORE_WRITE) = Some(Box::new(move |job: &Job| {
            assert!(dir.join("copy.bin").exists(), "the copy is made");
            if !removable {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            }
            match stop {
                "cancel" => job.revoked.store(true, Ordering::SeqCst),
                _ => {
                    by.inner.revoke();
                }
            }
        }));
        let job = started(f.save_out(it, out.to_string_lossy().into_owned(), "copy.bin".into()));
        let end = finish(&job);
        mode(0o700);
        let copy = out.join("copy.bin");
        if removable {
            assert_eq!(
                failed_id(end),
                "MSG-FOLDER-CANCELLED",
                "{stop}: proven gone"
            );
            assert!(!copy.exists(), "{stop}: the copy went");
        } else {
            assert_eq!(
                end,
                FolderEnd::Failed {
                    id: "MSG-FOLDER-UNCERTAIN".into(),
                    text: "Larsal could not confirm that this change was saved safely. Keep the \
                           source and review the recovery copies."
                        .into()
                },
                "{stop}: not proven gone"
            );
            assert!(copy.exists(), "{stop}: the copy stays at its chosen place");
            std::fs::remove_file(&copy).unwrap();
        }
        f.lock();
    }
}

/// FIL-05.14 (C2R3-G, C1R4-04): Lock Folder's own key wipe counts for quit's wait from
/// before its revoke: held at a seam at the end of the revoke, `folders_wait_wiped` says a
/// wipe is left; once it ends, none is. Red when the wipe is counted after the revoke, or
/// not at all.
#[test]
fn fil05_t14_lock_folder_counts_its_wipe_for_quit() {
    let _one = serial();
    let d = Demo::new("wipe-count");
    let f = d.unlock(&d.folder("Count", common::PASSWORD), common::PASSWORD);
    assert!(folders_wait_wiped(600_000), "earlier wipes end first");
    let barrier = || Arc::new(std::sync::Barrier::new(2));
    let (entered, release) = (barrier(), barrier());
    let (e, r) = (Arc::clone(&entered), Arc::clone(&release));
    *lock(&AFTER_REVOKE) = Some(Box::new(move || {
        e.wait();
        r.wait();
    }));
    let by = Arc::clone(&f);
    let locking = std::thread::spawn(move || by.lock());
    entered.wait();
    let (revoked, counted) = (f.locked(), !folders_wait_wiped(0));
    // Read while held, asserted once released: a red run never leaves the wipe (and the
    // seam's lock) held for the other tests.
    release.wait();
    locking.join().unwrap();
    assert!(revoked, "revoked before the wipe");
    assert!(counted, "the wipe is counted by the end of the revoke");
    assert!(folders_wait_wiped(600_000), "the wipe ends");
    assert!(folders_wait_wiped(0), "nothing left to wait for");
}

/// FIL-05.14 (C2R3-F): a lock drops every item number of the folder. Numbers belong to
/// one unlock: a number from before names nothing in the next one until that unlock
/// lists its own items, numbered afresh.
#[test]
fn fil05_t14_a_lock_drops_every_item_number() {
    let _one = serial();
    let d = Demo::new("numbers");
    let path = d.folder("Numbers", common::PASSWORD);
    let f = d.unlock(&path, common::PASSWORD);
    let top = f.top().unwrap();
    assert_eq!(add(&f, top, &[&d.file("a.txt", b"a")]), FolderEnd::Done);
    let old = item(&f, top, "a.txt");
    assert!(f.inner.items_held() >= 2);
    f.lock();
    assert_eq!(f.inner.items_held(), 0, "the lock dropped every number");
    assert!(
        f.inner.node(old).is_err(),
        "names nothing in the locked folder"
    );
    let g = d.unlock(&path, common::PASSWORD);
    assert!(
        g.inner.node(old).is_err(),
        "names nothing in the next unlock"
    );
    let top = g.top().unwrap();
    assert_eq!(top, 1, "numbered afresh");
    g.lock();
}

/// FIL-05.14 (C1R7-03): Lock All refuses every item number at once and frees their memory
/// on "larsal-folder-lock" after the keys: two folders' numbers leave their lists as Lock
/// All returns, and are freed once, on that thread, holding every number, after the last
/// `Vault::lock` of its batch. Lock Folder frees its own after its wipe. Red when the
/// numbers are freed on the thread that asked for the lock.
#[test]
fn fil05_t14_c1r7_03_numbers_are_freed_on_the_lock_thread_after_the_keys() {
    let _one = serial();
    let d = Demo::new("numbers-free");
    let a = d.unlock(&d.folder("A", common::PASSWORD), common::PASSWORD);
    let b = d.unlock(&d.folder("B", common::PASSWORD), common::PASSWORD);
    for (f, n) in [(&a, 1_000usize), (&b, 500)] {
        let top = f.inner.vault.root_dir().unwrap();
        for _ in 0..n {
            f.inner.item(top.clone());
        }
    }
    let held = a.inner.items_held() + b.inner.items_held();
    assert_eq!(held, 1_500);
    lock(&NUMBER_EVENTS).clear();
    d.s.folders_lock_all();
    assert_eq!(
        a.inner.items_held() + b.inner.items_held(),
        0,
        "refused at once"
    );
    assert!(folders_wait_wiped(60_000), "the wipe ends");
    let events = lock(&NUMBER_EVENTS).clone();
    let on = "larsal-folder-lock".to_owned();
    assert_eq!(
        events,
        vec![
            ("wipe", on.clone(), 1),
            ("wipe", on.clone(), 1),
            ("free", on, held),
        ],
        "one free of every number, on the lock thread, after both keys' wipes"
    );
    let c = d.unlock(&d.folder("C", common::PASSWORD), common::PASSWORD);
    let top = c.inner.vault.root_dir().unwrap();
    for _ in 0..10 {
        c.inner.item(top.clone());
    }
    lock(&NUMBER_EVENTS).clear();
    c.lock();
    let here = std::thread::current().name().unwrap_or("").to_owned();
    assert_eq!(
        lock(&NUMBER_EVENTS).clone(),
        vec![("wipe", here.clone(), 1), ("free", here, 10)],
        "Lock Folder frees its numbers on its own thread, after its wipe"
    );
}

/// C1R7-03: what Lock All costs the thread that asks with many item numbers, and what a
/// revoke and a key wipe wait for while a view call runs. Printed, not asserted.
#[test]
#[ignore = "probe: 1,000,003 item numbers"]
fn probe_fil05_t14_c1r7_03_lock_all_with_many_numbers_and_a_view() {
    let _one = serial();
    let d = Demo::new("probe-numbers");
    let path = d.folder("Numbers", common::PASSWORD);
    for n in [10_003usize, 100_003, 1_000_003] {
        let f = d.unlock(&path, common::PASSWORD);
        let top = f.inner.vault.root_dir().unwrap();
        for _ in 0..n {
            f.inner.item(top.clone());
        }
        let t0 = Instant::now();
        d.s.folders_lock_all();
        let returned = ms(t0.elapsed());
        let t0 = Instant::now();
        let wiped = folders_wait_wiped(60_000);
        let wait = ms(t0.elapsed());
        println!(
            "PROBE C1R7-03: Lock All with {n} item numbers returned in {returned:.2} ms; folders_wait_wiped = {wiped} after {wait:.2} ms (the numbers freed on larsal-folder-lock after the wipe)"
        );
        d.s.unlock(d.v, Some("demo-pass-7".into()), None).unwrap();
    }
    // One view of a file of 4 MiB: each whole view call, under the views lock, and the
    // crate's read_range alone, under a turn. 21 calls each.
    let f = d.unlock(&path, common::PASSWORD);
    let top = f.top().unwrap();
    let big: Vec<u8> = (0..4u32 << 20).map(|i| b'a' + (i % 26) as u8).collect();
    assert_eq!(add(&f, top, &[&d.file("big.txt", &big)]), FolderEnd::Done);
    let view = open(&f, item(&f, top, "big.txt"));
    let opened = |v: u64| {
        let views = lock(&f.inner.views);
        let t0 = Instant::now();
        let got = f
            .inner
            .vault
            .read_range(&views.get(&v).unwrap().opened, 1_000, MAX_RANGE)
            .unwrap();
        assert_eq!(got.expose().len(), MAX_RANGE);
        ms(t0.elapsed())
    };
    let mut rows: Vec<(&str, Vec<f64>)> = vec![
        (
            "read_range of 1 MiB alone (a key wipe waits for this)",
            Vec::new(),
        ),
        (
            "view_range of 1 MiB, whole (a revoke waits for this)",
            Vec::new(),
        ),
        ("view_text of 64 KiB, whole", Vec::new()),
        ("view_bytes of 256 rows, whole", Vec::new()),
    ];
    for _ in 0..21 {
        rows[0].1.push(opened(view));
        let t0 = Instant::now();
        assert!(f.view_range(view, 1_000, u32::MAX).is_some());
        rows[1].1.push(ms(t0.elapsed()));
        let t0 = Instant::now();
        assert!(f.view_text(view, 1_000).is_some());
        rows[2].1.push(ms(t0.elapsed()));
        let t0 = Instant::now();
        assert_eq!(f.view_bytes(view, 1_000, 256).len(), 256);
        rows[3].1.push(ms(t0.elapsed()));
    }
    for (what, mut took) in rows {
        took.sort_by(f64::total_cmp);
        println!(
            "PROBE C1R7-03: {what}: fastest {:.2} ms, median {:.2} ms, slowest {:.2} ms (21 calls)",
            took[0], took[10], took[20]
        );
    }
    f.lock();
}

/// FIL-05.14 (C1R4-03): Lock Folder's wipe counts until `Vault::lock` itself has returned.
/// An add's first chunk is held inside the crate's call, so its turn holds the keys, and
/// the user cancels it there; the lock waits in `Vault::lock` and `folders_wait_wiped` says
/// a wipe is left. Once the chunk goes on, the add stops (cancelled, its copy put off) and
/// the keys go; the lock then waits again, inside the same call, at the crate's tidy gate
/// before it removes that copy, and a wipe is still left. Once Lock Folder returns, none
/// is, and the copy is gone. Events, not a clock; read while held, asserted once released.
/// Red when the count ends before the wipe.
#[test]
fn fil05_t14_lock_folder_counts_its_wipe_until_the_keys_are_gone() {
    let _one = serial();
    let d = Demo::new("wipe-held");
    let path = d.folder("Held", common::PASSWORD);
    let f = d.unlock(&path, common::PASSWORD);
    let top = f.top().unwrap();
    let a = d.file("one.bin", &common::demo_bytes(common::CHUNK * 3, 1));
    assert!(folders_wait_wiped(600_000), "earlier wipes end first");
    let barrier = || Arc::new(std::sync::Barrier::new(2));
    let (entered, release) = (barrier(), barrier());
    let (e, r) = (Arc::clone(&entered), Arc::clone(&release));
    *lock(&AT_CHUNK) = Some(Box::new(move |_: &Job| {
        e.wait();
        r.wait();
    }));
    let job = started(f.add(top, vec![a], false));
    entered.wait();
    // Held inside the add's turn: Cancel, then Lock Folder from another thread.
    larsal_folders::tidy_gate::hold();
    job.revoke();
    let by = Arc::clone(&f);
    let locking = std::thread::Builder::new()
        .name("lock-folder-held".into())
        .spawn(move || by.lock())
        .unwrap();
    let until = Instant::now() + Duration::from_secs(600);
    while !f.locked() && Instant::now() < until {
        std::thread::yield_now();
    }
    let held_by_chunk = (f.locked(), !folders_wait_wiped(0));
    release.wait();
    while !larsal_folders::tidy_gate::waiting() && Instant::now() < until {
        std::thread::yield_now();
    }
    let at_gate = (
        larsal_folders::tidy_gate::waiting(),
        larsal_folders::test_counts::last_wipe_thread(),
        !folders_wait_wiped(0),
    );
    larsal_folders::tidy_gate::open();
    locking.join().unwrap();
    let end = finish(&job);
    assert_eq!(
        held_by_chunk,
        (true, true),
        "revoked; the wipe is left while the chunk holds the keys"
    );
    assert_eq!(
        at_gate,
        (true, Some("lock-folder-held".to_owned()), true),
        "the keys are gone on Lock Folder's thread, inside Vault::lock, and the wipe is still left"
    );
    assert!(
        folders_wait_wiped(0),
        "once Lock Folder returns, no wipe is left"
    );
    assert_ne!(end, FolderEnd::Done, "the add stopped");
    assert!(
        staging(&path).is_empty(),
        "the lock removed the cancelled copy"
    );
}

/// FIL-05.10, FIL-05.14 (C1R4-03, Checker 1's P6): a Save Out a lock stops whose copy is
/// proven gone ends MSG-FOLDER-LOCKED, not MSG-FOLDER-UNCERTAIN, and the copy is gone.
#[test]
fn fil05_t10_t14_a_lock_stopped_save_out_whose_copy_went_says_locked() {
    let _one = serial();
    let d = Demo::new("saveout-lock");
    let path = d.folder("Out", common::PASSWORD);
    let body = common::demo_bytes(common::CHUNK * 3, 4);
    let source = d.file("report.bin", &body);
    let out = d.dir.join("saved");
    std::fs::create_dir(&out).unwrap();
    let f = d.unlock(&path, common::PASSWORD);
    let top = f.top().unwrap();
    assert_eq!(add(&f, top, &[&source]), FolderEnd::Done);
    let it = item(&f, top, "report.bin");
    let by = Arc::clone(&f);
    *lock(&BEFORE_WRITE) = Some(Box::new(move |_job: &Job| {
        by.inner.revoke();
    }));
    let job = started(f.save_out(it, out.to_string_lossy().into_owned(), "copy.bin".into()));
    let end = finish(&job);
    assert_eq!(failed_id(end), "MSG-FOLDER-LOCKED");
    assert!(!out.join("copy.bin").exists(), "the copy went");
    f.lock();
}

/// FIL-05.14 (C1R4-01): quit's hold, through the bridge. The add's preflight reads a
/// target of 9,990 items on one thread; on another, quit's path (the session's Lock All,
/// then `folders_wait_wiped(2000)`) starts 5 ms in. Printed, not asserted: how long Lock
/// All took, how long the wait took and whether the wipe ended within it.
#[test]
#[ignore = "probe: 9,990 items"]
fn probe_fil05_t14_quit_waits_for_a_name_scan() {
    let _one = serial();
    let d = Demo::new("probe-quit");
    let path = d.folder("Quit", common::PASSWORD);
    let top_dir = Path::new(&path).join(common::dir_path(&common::ENC, &common::MAC, b""));
    let sealed = common::seal_plain(&common::ENC, b"demo");
    for i in 0..9_990 {
        let name = format!("f{i:05}.txt");
        std::fs::write(
            top_dir.join(common::raw_name(&common::ENC, &common::MAC, b"", &name)),
            &sealed,
        )
        .unwrap();
    }
    let source = d.file("new.txt", b"new");
    for round in 0..3 {
        let f = d.unlock(&path, common::PASSWORD);
        let top = f.top().unwrap();
        let t0 = Instant::now();
        let alone = f.add_check(top, vec![source.clone()]).map(|c| c.len());
        let alone_ms = ms(t0.elapsed());
        let (tx, rx) = std::sync::mpsc::channel();
        let (by, src) = (Arc::clone(&f), source.clone());
        let scan = std::thread::spawn(move || {
            tx.send(()).unwrap();
            let t0 = Instant::now();
            let got = by.add_check(top, vec![src]).map(|c| c.len());
            (got.is_ok(), ms(t0.elapsed()))
        });
        rx.recv().unwrap();
        std::thread::sleep(Duration::from_millis(5));
        let t0 = Instant::now();
        d.s.lock_all();
        let revoke_ms = ms(t0.elapsed());
        let t0 = Instant::now();
        let wiped = folders_wait_wiped(2_000);
        let wait_ms = ms(t0.elapsed());
        let (ok, scan_ms) = scan.join().unwrap();
        println!(
            "PROBE quit {round}: 9,990 items; preflight alone {alone:?} in {alone_ms:.1} ms; Lock All returned in {revoke_ms:.2} ms; folders_wait_wiped(2000) = {wiped} after {wait_ms:.1} ms; the preflight on its thread ended ok={ok} after {scan_ms:.1} ms"
        );
        assert!(folders_wait_wiped(600_000), "the wipe ends");
        d.s.unlock(d.v, Some("demo-pass-7".into()), None).unwrap();
    }
}

/// A password typed into its slot, as the window does.
fn typed(password: &str) -> Arc<FolderTyped> {
    let typed = FolderTyped::new();
    typed.set(FolderSlot::Password, password.into());
    typed
}

/// Holds the next job that reaches `hook` there: `entered` passes once it is there, and
/// it goes on once `release` passes.
fn hold(hook: &Mutex<Option<Hook>>) -> (Arc<std::sync::Barrier>, Arc<std::sync::Barrier>) {
    let barrier = || Arc::new(std::sync::Barrier::new(2));
    let (entered, release) = (barrier(), barrier());
    let (e, r) = (Arc::clone(&entered), Arc::clone(&release));
    *lock(hook) = Some(Box::new(move |_: &Job| {
        e.wait();
        r.wait();
    }));
    (entered, release)
}

/// A pending unlock of `path` held at `hook`, Lock All `locks` times, and its end: whether
/// quit's wait counted it while held, and the end. Read while held, asserted once
/// released, so a red run never leaves the job held for the other tests.
fn quit_during_a_pending(
    d: &Demo,
    hook: &Mutex<Option<Hook>>,
    path: String,
    locks: usize,
) -> (bool, String) {
    assert!(folders_wait_wiped(600_000), "earlier wipes end first");
    let (entered, release) = hold(hook);
    let pending = started(d.s.folder_unlock(path, typed(common::PASSWORD)).unwrap());
    entered.wait();
    for _ in 0..locks {
        d.s.lock_all();
    }
    let counted = !folders_wait_wiped(0);
    release.wait();
    let end = failed_id(finish(&pending));
    (counted, end)
}

/// FIL-05.14 (C1R5-03, Checker 1's probe c1r5_probe_quit_during_a_pending_unlock): quit's
/// wait counts a pending unlock's keys. Held after its key work (AFTER_KEYS), Lock All
/// revokes it and `folders_wait_wiped(0)` says a wipe is left; let go, the unlock ends
/// MSG-FOLDER-CANCELLED with no folder open, and nothing is left to wait for. Red when a
/// pending job is not counted, or not uncounted when it is cancelled.
#[test]
fn fil05_t14_quit_waits_for_a_pending_unlock_after_its_key_work() {
    let _one = serial();
    let d = Demo::new("pending-keys");
    let path = d.folder("Pending", common::PASSWORD);
    let (counted, end) = quit_during_a_pending(&d, &AFTER_KEYS, path, 1);
    assert!(counted, "the held job counts for quit");
    assert_eq!(end, "MSG-FOLDER-CANCELLED");
    assert_eq!(folders_open(), 0, "no folder open");
    assert!(
        folders_wait_wiped(0),
        "nothing left to wait for once it ended"
    );
}

/// FIL-05.14 (C1R5-03): the same for an unlock held in its key derivation, at the progress
/// call that ends it (AT_CHUNK: the key-encryption key made, the folder keys not yet):
/// counted while held; let go, it stops there with MSG-FOLDER-CANCELLED and nothing is
/// left to wait for.
#[test]
fn fil05_t14_quit_waits_for_a_pending_unlock_in_its_key_derivation() {
    let _one = serial();
    let d = Demo::new("pending-kdf");
    let path = d.folder("Deriving", common::PASSWORD);
    let (counted, end) = quit_during_a_pending(&d, &AT_CHUNK, path, 1);
    assert!(counted, "the held job counts for quit");
    assert_eq!(end, "MSG-FOLDER-CANCELLED");
    assert_eq!(folders_open(), 0, "no folder open");
    assert!(
        folders_wait_wiped(0),
        "nothing left to wait for once it ended"
    );
}

/// FIL-05.14 (C1R5-03): two Lock Alls over one held unlock count it once: once it ends,
/// nothing is left to wait for. Red when each Lock All counts it.
#[test]
fn fil05_t14_two_lock_alls_count_a_pending_unlock_once() {
    let _one = serial();
    let d = Demo::new("pending-twice");
    let path = d.folder("Twice", common::PASSWORD);
    let (counted, end) = quit_during_a_pending(&d, &AFTER_KEYS, path, 2);
    assert!(counted, "the held job counts for quit");
    assert_eq!(end, "MSG-FOLDER-CANCELLED");
    assert!(folders_wait_wiped(0), "counted once, uncounted once");
}

/// FIL-05.14 (C1R5-03): a pending unlock that a lock revokes and that then fails on its
/// own (held before its stores and key work, BEFORE_KEYS; its folder is not there) is
/// counted while held and uncounted at its failure, MSG-FOLDER-INPUT.
#[test]
fn fil05_t14_quit_waits_for_a_pending_unlock_until_it_fails() {
    let _one = serial();
    let d = Demo::new("pending-fails");
    let path = d.dir.join("Not here").to_string_lossy().into_owned();
    let (counted, end) = quit_during_a_pending(&d, &BEFORE_KEYS, path, 1);
    assert!(counted, "the held job counts for quit");
    assert_eq!(end, "MSG-FOLDER-INPUT");
    assert!(
        folders_wait_wiped(0),
        "nothing left to wait for once it failed"
    );
}

/// FIL-05.14 (C1R5-03): an unlock whose folder is in OPEN when Lock All comes, held before
/// its end (AFTER_OPEN): the lock counts the job and locks the folder, whose wipe counts
/// on its own. Let go, the job ends Done with its folder locked; once the folder's wipe
/// ends, nothing is left to wait for.
#[test]
fn fil05_t14_quit_waits_for_an_unlock_that_opened_and_was_locked() {
    let _one = serial();
    let d = Demo::new("pending-opened");
    assert!(folders_wait_wiped(600_000), "earlier wipes end first");
    let (entered, release) = hold(&AFTER_OPEN);
    let pending = started(
        d.s.folder_unlock(
            d.folder("Opened", common::PASSWORD),
            typed(common::PASSWORD),
        )
        .unwrap(),
    );
    entered.wait();
    d.s.lock_all();
    let counted = !folders_wait_wiped(0);
    release.wait();
    let end = finish(&pending);
    let left = pending_counted();
    assert!(counted, "counted while held");
    assert_eq!(end, FolderEnd::Done);
    assert_eq!(left, 0, "the job's own count went at its end");
    let folder = pending.take_folder().expect("its folder");
    assert!(folder.locked(), "the lock locked it");
    assert_eq!(folders_open(), 0, "no folder open");
    assert!(folders_wait_wiped(600_000), "the folder's wipe ends");
    assert!(folders_wait_wiped(0), "nothing left to wait for");
}

/// FIL-05.14 (C1R5-03): Lock All with no job, and with an unlock that already ended (a
/// wrong password, or one a lock stopped), leaves nothing to wait for: an ended job is not
/// pending.
#[test]
fn fil05_t14_quit_counts_no_job_and_no_ended_job() {
    let _one = serial();
    let d = Demo::new("pending-none");
    assert!(folders_wait_wiped(600_000), "earlier wipes end first");
    d.s.lock_all();
    assert!(folders_wait_wiped(0), "no job: nothing to wait for");
    let ended = started(
        d.s.folder_unlock(
            d.folder("Ended", common::PASSWORD),
            typed("not the password"),
        )
        .unwrap(),
    );
    assert_eq!(failed_id(finish(&ended)), "MSG-FOLDER-OPEN", "it ended");
    d.s.lock_all();
    assert!(folders_wait_wiped(0), "an ended job: nothing to wait for");
    let stopped = started(
        d.s.folder_unlock(
            d.folder("Stopped", common::PASSWORD),
            typed(common::PASSWORD),
        )
        .unwrap(),
    );
    d.s.lock_all();
    let _ = finish(&stopped);
    assert!(folders_wait_wiped(600_000), "its wipes end");
    d.s.lock_all();
    assert!(
        folders_wait_wiped(0),
        "a job that ended after a lock: nothing to wait for"
    );
}

/// FIL-05.14 (C1R6-03): a pending unlock that a lock revoked stays counted for quit until
/// its keys are wiped. Held after its key work (AFTER_KEYS) and counted by Lock All, let
/// go, it wipes its keys (its password copy went with its key work), and right after that
/// wipe (AFTER_WIPE) a wipe is still left to wait for, counted once; then it ends
/// MSG-FOLDER-CANCELLED and nothing is left. Red when the count goes before the wipe.
#[test]
fn fil05_t14_a_revoked_unlock_stays_counted_until_its_keys_are_wiped() {
    let _one = serial();
    let d = Demo::new("pending-wiped");
    let path = d.folder("Wiped", common::PASSWORD);
    let at_wipe: Arc<StdMutex<Option<(bool, usize)>>> = Arc::new(StdMutex::new(None));
    let seen = Arc::clone(&at_wipe);
    *lock(&AFTER_WIPE) = Some(Box::new(move |_: &Job| {
        *lock(&seen) = Some((folders_wait_wiped(0), pending_counted()));
    }));
    let (counted, end) = quit_during_a_pending(&d, &AFTER_KEYS, path, 1);
    let unused = lock(&AFTER_WIPE).take().is_some();
    assert!(counted, "the held job counts for quit");
    assert!(!unused, "the job wiped its keys and reached AFTER_WIPE");
    assert_eq!(
        *lock(&at_wipe),
        Some((false, 1)),
        "right after its wipe: still counted, once"
    );
    assert_eq!(end, "MSG-FOLDER-CANCELLED");
    assert!(
        folders_wait_wiped(0),
        "nothing left to wait for once it ended"
    );
}

/// FIL-05.14 (C1R6-03): the end of a job no lock counted never takes another job's count.
/// One unlock is held after its key work (AFTER_KEYS) and counted by its session's Lock
/// All; another session's unlock, which no lock touched, ends before that point (a wrong
/// password, MSG-FOLDER-OPEN), and a wipe is still left to wait for, the held job's; once
/// that one ends, none is. Red when every ended job gives up a count.
#[test]
fn fil05_t14_an_uncounted_end_never_takes_a_count() {
    let _one = serial();
    let d = Demo::new("pending-held");
    let other = Demo::new("pending-other");
    assert!(folders_wait_wiped(600_000), "earlier wipes end first");
    // A held hook keeps its slot's lock while it runs, so the other job must never reach
    // that slot: a wrong password ends before AFTER_KEYS.
    let (entered, release) = hold(&AFTER_KEYS);
    let held = started(
        d.s.folder_unlock(d.folder("Held", common::PASSWORD), typed(common::PASSWORD))
            .unwrap(),
    );
    entered.wait();
    d.s.lock_all();
    let counted = !folders_wait_wiped(0);
    let ended = started(
        other
            .s
            .folder_unlock(
                other.folder("Other", common::PASSWORD),
                typed("not the password"),
            )
            .unwrap(),
    );
    let other_end = failed_id(finish(&ended));
    let still = !folders_wait_wiped(0);
    let left = pending_counted();
    release.wait();
    let end = failed_id(finish(&held));
    assert!(counted, "the held job counts for quit");
    assert_eq!(other_end, "MSG-FOLDER-OPEN", "the other unlock ended");
    assert!(
        still,
        "its end took no count: the held job's wipe is still left"
    );
    assert_eq!(left, 1, "the held job's count stays");
    assert_eq!(end, "MSG-FOLDER-CANCELLED");
    assert!(
        folders_wait_wiped(0),
        "nothing left to wait for once it ended"
    );
}

/// Checker 1's round 5 probe c1r5_probe_quit_hold_with_a_big_add_batch, run again
/// (C1R5-01): quit's path (Lock All, then `folders_wait_wiped(2000)`) while the add's
/// preflight of a big drop runs, at a share of its time alone. Printed, not asserted.
#[test]
#[ignore = "probe: quit with a big add batch"]
fn probe_fil05_t14_quit_hold_with_a_big_add_batch() {
    let _one = serial();
    let d = Demo::new("probe-batch");
    let path = d.folder("Batch", common::PASSWORD);
    for n in [10_000usize, 50_000] {
        let sources: Vec<String> = (0..n)
            .map(|i| d.file(&format!("chosen {n} file {i:06}.txt"), b""))
            .collect();
        for pct in [40u32, 60, 75, 90] {
            let f = d.unlock(&path, common::PASSWORD);
            let top = f.top().unwrap();
            let t0 = Instant::now();
            let alone = f.add_check(top, sources.clone()).map(|c| c.len());
            let alone_ms = ms(t0.elapsed());
            let (tx, rx) = std::sync::mpsc::channel();
            let (by, src) = (Arc::clone(&f), sources.clone());
            let scan = std::thread::spawn(move || {
                tx.send(()).unwrap();
                let t0 = Instant::now();
                let got = by.add_check(top, src).map(|c| c.len());
                (format!("{got:?}"), ms(t0.elapsed()))
            });
            rx.recv().unwrap();
            let offset = alone_ms * f64::from(pct) / 100.0;
            std::thread::sleep(Duration::from_secs_f64(offset / 1000.0));
            let t0 = Instant::now();
            d.s.lock_all();
            let revoke_ms = ms(t0.elapsed());
            let t0 = Instant::now();
            let wiped = folders_wait_wiped(2_000);
            let wait_ms = ms(t0.elapsed());
            let (got, scan_ms) = scan.join().unwrap();
            println!(
                "PROBE quit batch: {n} chosen files into an empty folder; preflight alone {alone:?} in {alone_ms:.1} ms; quit's path {pct}% in ({offset:.1} ms): Lock All returned in {revoke_ms:.2} ms; folders_wait_wiped(2000) = {wiped} after {wait_ms:.2} ms; the preflight ended {got} after {scan_ms:.1} ms"
            );
            assert!(folders_wait_wiped(600_000), "the wipe ends");
            d.s.unlock(d.v, Some("demo-pass-7".into()), None).unwrap();
        }
    }
}

/// C1R5-03: what quit waits for during a pending unlock of a folder made at the create
/// cost (scrypt 2^18, r 8): its key derivation runs to its end, where the lock stops it.
/// Quit's path (Lock All, then `folders_wait_wiped(2000)`) at a share of the unlock's time
/// alone. Printed, not asserted.
#[test]
#[ignore = "probe: quit during a pending unlock at the create cost"]
fn probe_fil05_t14_quit_during_a_pending_unlock_at_the_create_cost() {
    let _one = serial();
    let d = Demo::new("probe-pending");
    let words = "violet engine harbor lantern copper meadow 47";
    let made = FolderTyped::new();
    made.set(FolderSlot::Password, words.into());
    made.set(FolderSlot::Repeated, words.into());
    let parent = d.dir.join("Made");
    std::fs::create_dir(&parent).unwrap();
    let create = started(
        d.s.folder_create(
            parent.to_string_lossy().into_owned(),
            "Costly".into(),
            made,
            true,
        )
        .unwrap(),
    );
    assert_eq!(finish(&create), FolderEnd::Done);
    if let Some(f) = create.take_folder() {
        f.lock();
    }
    let path = parent.join("Costly").to_string_lossy().into_owned();
    for pct in [10u32, 50, 90] {
        assert!(folders_wait_wiped(600_000), "earlier wipes end first");
        let t0 = Instant::now();
        let alone = started(d.s.folder_unlock(path.clone(), typed(words)).unwrap());
        let alone_end = failed_id(finish(&alone));
        let alone_ms = ms(t0.elapsed());
        if let Some(f) = alone.take_folder() {
            f.lock();
        }
        assert!(folders_wait_wiped(600_000), "its wipe ends");
        let pending = started(d.s.folder_unlock(path.clone(), typed(words)).unwrap());
        let offset = alone_ms * f64::from(pct) / 100.0;
        std::thread::sleep(Duration::from_secs_f64(offset / 1000.0));
        let t0 = Instant::now();
        d.s.lock_all();
        let revoke_ms = ms(t0.elapsed());
        let t0 = Instant::now();
        let wiped = folders_wait_wiped(2_000);
        let wait_ms = ms(t0.elapsed());
        let end = failed_id(finish(&pending));
        println!(
            "PROBE quit pending: an unlock at the create cost alone ended {alone_end} in {alone_ms:.1} ms; quit's path {pct}% in ({offset:.1} ms): Lock All returned in {revoke_ms:.2} ms; folders_wait_wiped(2000) = {wiped} after {wait_ms:.1} ms; the unlock ended {end}"
        );
        if let Some(f) = pending.take_folder() {
            f.lock();
        }
        d.s.unlock(d.v, Some("demo-pass-7".into()), None).unwrap();
    }
}

/// FIL-05.14, FIL-06.8 (C1R8-08): a key wipe never waits for a tidy. A cancelled add's
/// leftovers wait for the next change; that change's tidy is held at the crate's gate,
/// before its turn, and Lock Folder from another thread wipes the keys while it is held.
/// The wipe is read as an event (the thread that wiped), with a 30 s deadline; no time is
/// asserted. Red when the tidy runs under the turn: the wipe then waits for it.
#[test]
fn fil05_t14_c1r8_08_a_key_wipe_never_waits_for_a_tidy() {
    const WIPER: &str = "lock-c1r8-08";
    let _one = serial();
    let d = Demo::new("tidy-first");
    let path = d.folder("Tidy", common::PASSWORD);
    let f = d.unlock(&path, common::PASSWORD);
    let top = f.top().unwrap();
    let a = d.file("one.bin", &common::demo_bytes(common::CHUNK + 5, 3));
    let b = d.file("two.bin", &common::demo_bytes(common::CHUNK * 4, 4));
    let c = d.file("three.bin", &common::demo_bytes(100, 5));
    // A cancelled add: its second file's copy is put off for the next change (F-436).
    *lock(&AFTER_FILE) = Some(Box::new(|job: &Job| {
        job.revoked.store(true, Ordering::SeqCst);
    }));
    let cancelled = started(f.add(top, vec![a, b], false));
    assert_eq!(failed_id(finish(&cancelled)), "MSG-FOLDER-CANCELLED");
    assert_eq!(staging(&path).len(), 1, "the cancelled copy waits");
    // The next change's tidy, held at the gate.
    larsal_folders::tidy_gate::hold();
    let job = started(f.add(top, vec![c], false));
    let until = Instant::now() + Duration::from_secs(30);
    while !larsal_folders::tidy_gate::waiting() && Instant::now() < until {
        std::thread::yield_now();
    }
    let held = larsal_folders::tidy_gate::waiting();
    let by = Arc::clone(&f);
    let start = Instant::now();
    let locking = std::thread::Builder::new()
        .name(WIPER.into())
        .spawn(move || by.lock())
        .unwrap();
    let until = Instant::now() + Duration::from_secs(30);
    while larsal_folders::test_counts::last_wipe_thread().as_deref() != Some(WIPER)
        && Instant::now() < until
    {
        std::thread::yield_now();
    }
    let seen = (
        larsal_folders::test_counts::last_wipe_thread(),
        larsal_folders::tidy_gate::waiting(),
    );
    let waited = start.elapsed();
    larsal_folders::tidy_gate::open();
    locking.join().unwrap();
    let _ = finish(&job);
    println!(
        "C1R8-08: the wipe came {:.2} ms after Lock Folder started, the tidy held (measured)",
        waited.as_secs_f64() * 1e3
    );
    assert!(held, "the change's tidy waits at the gate");
    assert_eq!(
        seen,
        (Some(WIPER.to_owned()), true),
        "the keys are wiped while the tidy is still held"
    );
    assert!(staging(&path).is_empty(), "the tidy ran once let go");
}

/// FIL-05.10, FIL-05.14 (C1R8-04, C1R8-09): the bridge makes no sync or flush of its own.
/// Save Out's sync is the crate's `save_to`, asked under the job's turn; any line of
/// folders.rs outside its tests that holds `sync_all(`, `sync_data(` or `flush(` is red.
#[test]
fn fil05_t10_c1r8_09_the_bridge_makes_no_sync_of_its_own() {
    let text = include_str!("../folders.rs");
    let found: Vec<String> = text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//"))
        .filter(|(_, l)| {
            ["sync_all(", "sync_data(", "flush("]
                .iter()
                .any(|p| l.contains(p))
        })
        .map(|(i, l)| format!("folders.rs:{} {}", i + 1, l.trim()))
        .collect();
    assert!(
        found.is_empty(),
        "a sync or flush in the bridge: {found:#?}"
    );
}
