//! FIL-05 through the bridge: demo folders made by the format's independent test writer
//! (cheap key derivation), the demo vault, and the app's own calls. Demo data only.

use super::*;
use crate::test_dir::TempDir;
use std::sync::Mutex as StdMutex;

#[path = "../../../larsal-folders/tests/common/mod.rs"]
#[allow(clippy::all, clippy::pedantic)]
mod common;

/// The tests share OPEN, PENDING and the test hooks: one at a time.
static SERIAL: StdMutex<()> = StdMutex::new(());

/// Each test starts with no hook armed and no flag set, so one that fails midway never
/// stops or hangs the next: a hook it left would run in the next one's job, where a hook
/// that reads the failed test's folder, gone by then, ends that job's thread unfinished.
fn serial() -> MutexGuard<'static, ()> {
    let one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let hooks = [
        &AFTER_FILE,
        &BEFORE_KEYS,
        &AFTER_KEYS,
        &AFTER_OPEN,
        &AFTER_WIPE,
        &AFTER_VIEW,
        &BEFORE_VIEW,
        &BEFORE_WRITE,
        &AT_CHUNK,
        &BETWEEN_LOOKS,
    ];
    for hook in hooks {
        *lock(hook) = None;
    }
    *lock(&WRITE_ENDS) = None;
    *lock(&AFTER_REVOKE) = None;
    *lock(&volume::MEANWHILE) = None;
    for flag in [
        &STOPPED,
        &READ_ONLY,
        &volume::PLACEHOLDER,
        &volume::NO_EXCLUSIVE,
    ] {
        flag.store(false, Ordering::SeqCst);
    }
    one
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

/// The names in `dir`, sorted.
fn names_in(dir: &Path) -> Vec<String> {
    let entries = std::fs::read_dir(dir).unwrap();
    let mut names: Vec<_> = entries
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// True for a Save Out's staged name: what it is and 32 hex digits, nothing of the file.
fn is_staged(name: &str) -> bool {
    name.strip_prefix(".larsal-incomplete-")
        .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b"0123456789abcdef".contains(&b)))
}

/// True when a file below `root` holds `marker`, or a name does. An entry another test
/// removes from a shared folder (the temporary folder) while this walks is skipped. Each
/// file is read up to 64 MiB, far past any copy of a test's file here: another test's
/// sparse file in the shared temporary folder (files::tests' free-space checks, up to 1 PiB)
/// read whole once took 269 GB and the kernel killed the program (E23-S6).
fn holds_marker(root: &Path, marker: &[u8]) -> bool {
    use std::io::Read;
    let has = |bytes: &[u8]| bytes.windows(marker.len()).any(|w| w == marker);
    let head = |path: &Path| {
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|f| f.take(64 << 20).read_to_end(&mut bytes))
            .map(|_| bytes)
    };
    std::fs::read_dir(root).is_ok_and(|dir| {
        dir.flatten().any(|e| {
            let path = e.path();
            has(e.file_name().as_encoded_bytes())
                || match std::fs::symlink_metadata(&path) {
                    Ok(m) if m.is_dir() => holds_marker(&path, marker),
                    Ok(m) if m.is_file() => head(&path).is_ok_and(|b| has(&b)),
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
    *lock(&BEFORE_WRITE) = Some(Box::new(|_: &Job| {}));
    assert_eq!(
        failed_id(finish(&started(f.save_out(
            it,
            out_s.clone(),
            "sentinel.bin".into()
        )))),
        "MSG-FOLDER-EXISTS"
    );
    assert!(
        lock(&BEFORE_WRITE).take().is_some(),
        "a taken name is refused before a file is made"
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
    assert_eq!(names_in(&out), ["copy.bin", "sentinel.bin"]);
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

/// FIL-05.12 (C2-09): Cancel ends a folder delete at its next item. After the tenth of 60
/// files ten are gone, counted in `completed`, and the words say that some went; pressed at
/// once, the words say that nothing changed whenever nothing went. Red when the delete is
/// not given the job's control.
#[test]
fn fil05_t12_c2_09_a_cancelled_folder_delete_says_what_went() {
    fn cancel_after_ten(job: &Job) {
        if job.completed.load(Ordering::SeqCst) < 10 {
            *lock(&AT_CHUNK) = Some(Box::new(cancel_after_ten));
        } else {
            job.revoked.store(true, Ordering::SeqCst);
        }
    }
    let _one = serial();
    let d = Demo::new("delete-cancel");
    let f = d.unlock(&d.folder("Cancel", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    let FolderOutcome::Done { item: tree } = f.make_folder(top, "tree".into()) else {
        panic!("not made")
    };
    let files: Vec<String> = (0..60)
        .map(|i| d.file(&format!("f{i}.bin"), format!("content {i}").as_bytes()))
        .collect();
    let files: Vec<&str> = files.iter().map(String::as_str).collect();
    assert_eq!(add(&f, tree, &files), FolderEnd::Done);
    let mut left = 60;
    for at_once in [true, false] {
        if !at_once {
            *lock(&AT_CHUNK) = Some(Box::new(cancel_after_ten));
        }
        let job = started(f.delete(tree, true));
        if at_once {
            job.revoke();
        }
        let end = finish(&job);
        *lock(&AT_CHUNK) = None;
        let went = job.progress().completed as usize;
        assert!(went == 10 || at_once, "{went} went");
        let (id, text) = match went {
            0 => ("MSG-FOLDER-CANCELLED", "Cancelled. Nothing was changed."),
            _ => (
                "MSG-FOLDER-DELETE-CANCELLED",
                "Cancelled. Some items were already deleted. Their recovery copies are kept.",
            ),
        };
        let (id, text) = (id.to_owned(), text.to_owned());
        assert_eq!(end, FolderEnd::Failed { id, text });
        left -= went;
        assert_eq!(rows(&f, tree).len(), left);
    }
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

/// FIL-05.10, FIL-06 MSG-FOLDER-CANCELLED (C2R3-B, C2-08): a Save Out stopped while it
/// writes, by a Cancel, by a full disk or by a lock, leaves nothing, and says its cause only
/// when the readable file it made is proven gone; when that cannot be removed (its folder
/// read-only from the moment the file is made), a Cancel and a lock both end
/// MSG-FOLDER-UNCERTAIN, never the cancelled words. Until it ends the file is there under
/// its staged name alone, and nothing is at the chosen name. Counted at a seam, not timed.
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
    // A second link to the copy, as a volume that goes on counting one after the unlink
    // (FAT32, exFAT): what is left says whether the copy went, not the count.
    let link = d.dir.join("held-by-a-link");
    // (the stop, its words once the copy went, or none when the copy cannot go)
    for (stop, gone) in [
        ("cancel", Some("MSG-FOLDER-CANCELLED")),
        ("room", Some("MSG-FOLDER-SPACE")),
        ("lock", Some("MSG-FOLDER-LOCKED")),
        ("cancel", None),
        ("room", None),
        ("lock", None),
    ] {
        let f = d.unlock(&path, common::PASSWORD);
        let top = f.top().unwrap();
        if rows(&f, top).is_empty() {
            assert_eq!(add(&f, top, &[&source]), FolderEnd::Done);
        }
        let it = item(&f, top, "report.bin");
        let (dir, by, held) = (out.clone(), Arc::clone(&f), link.clone());
        // Read in the job's thread, asserted here: a panic there would leave the job unended.
        let made = Arc::new(StdMutex::new(Vec::new()));
        let seen = Arc::clone(&made);
        *lock(&BEFORE_WRITE) = Some(Box::new(move |job: &Job| {
            let names = names_in(&dir);
            for name in &names {
                let _ = std::fs::hard_link(dir.join(name), &held);
            }
            *lock(&seen) = names;
            if gone.is_none() {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            }
            match stop {
                "cancel" => job.revoked.store(true, Ordering::SeqCst),
                "room" => *lock(&WRITE_ENDS) = Some(Error::Space),
                _ => {
                    by.inner.revoke();
                }
            }
        }));
        let job = started(f.save_out(it, out.to_string_lossy().into_owned(), "copy.bin".into()));
        let end = finish(&job);
        mode(0o700);
        // C2R2-05: the window names the staged file only while its handle finds it there.
        assert_eq!(job.left_staged(), gone.is_none(), "{stop}: the place named");
        let (left, made) = (names_in(&out), lock(&made).clone());
        assert!(made.len() == 1 && is_staged(&made[0]), "{stop}: {made:?}");
        if let Some(id) = gone {
            assert_eq!(failed_id(end), id, "{stop}: proven gone");
            assert!(left.is_empty(), "{stop}: {left:?}");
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
            assert!(left.len() == 1 && is_staged(&left[0]), "{stop}: {left:?}");
            std::fs::remove_file(out.join(&left[0])).unwrap();
        }
        // "room" ends the write once the whole copy is there.
        let size = std::fs::metadata(&link).unwrap().len();
        assert_eq!(size, 0, "{stop}: emptied first, as FIL-03.9");
        std::fs::remove_file(&link).unwrap();
        f.lock();
    }
}

/// FIL-05.10 (C2-08): a name that comes to exist while a Save Out writes, a file or an OS
/// link that points nowhere, is never replaced or followed: the copy goes and the job ends
/// MSG-FOLDER-EXISTS. A name that another file took right after the copy had it is no
/// proven save: MSG-FOLDER-UNCERTAIN, and that file stays. Red with a rename that replaces.
#[test]
fn fil05_t10_c2_08_a_name_taken_during_a_save_out_is_not_replaced() {
    let _one = serial();
    let d = Demo::new("saveout-taken");
    let f = d.unlock(&d.folder("Out", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    assert_eq!(
        add(&f, top, &[&d.file("report.bin", b"ours")]),
        FolderEnd::Done
    );
    let it = item(&f, top, "report.bin");
    let (out, nowhere) = (d.dir.join("saved"), d.dir.join("nowhere"));
    std::fs::create_dir(&out).unwrap();
    for link in [false, true] {
        let at = out.join("copy.bin");
        let (by, to) = (at.clone(), nowhere.clone());
        *lock(&BEFORE_WRITE) = Some(Box::new(move |_: &Job| match link {
            true => std::os::unix::fs::symlink(to, by).unwrap(),
            false => std::fs::write(by, b"theirs").unwrap(),
        }));
        let job = started(f.save_out(it, out.to_string_lossy().into_owned(), "copy.bin".into()));
        assert_eq!(failed_id(finish(&job)), "MSG-FOLDER-EXISTS", "link {link}");
        assert_eq!(names_in(&out), ["copy.bin"], "link {link}: no staged file");
        assert!(!nowhere.exists(), "nothing is written through the link");
        if !link {
            assert_eq!(std::fs::read(&at).unwrap(), b"theirs");
        }
        std::fs::remove_file(&at).unwrap();
    }
    let at = out.join("copy.bin");
    let (by, late) = (at.clone(), d.file("late.bin", b"theirs"));
    *lock(&AFTER_FILE) = Some(Box::new(move |_: &Job| std::fs::rename(late, by).unwrap()));
    let job = started(f.save_out(it, out.to_string_lossy().into_owned(), "copy.bin".into()));
    assert_eq!(failed_id(finish(&job)), "MSG-FOLDER-UNCERTAIN");
    assert_eq!(std::fs::read(&at).unwrap(), b"theirs");
    f.lock();
}

/// FIL-05.10 (C2-08): a Save Out killed in the middle of a 48 MiB copy leaves nothing at
/// the name the user chose, only its staged file: 0600, its name saying what it is and
/// nothing of the file. A later Save Out to that name goes through. The test is its own
/// child: that process holds its copy past 4 MiB and is killed there, as by a crash.
#[test]
fn fil05_t10_c2_08_a_killed_save_out_leaves_nothing_at_the_chosen_name() {
    use std::io::BufRead as _;
    use std::os::unix::fs::PermissionsExt as _;
    const WHERE: &str = "LARSAL_TEST_SAVE_OUT";
    const HELD: &str = "held in the middle of its copy";
    /// Waits for the kill at the first chunk past 4 MiB of the copy.
    fn hold_midway(job: &Job) {
        if job.step.load(Ordering::SeqCst) == FolderStep::SavingCopy.code()
            && job.done.load(Ordering::SeqCst) > 4 << 20
        {
            println!("{HELD}");
            loop {
                std::thread::park();
            }
        }
        *lock(&AT_CHUNK) = Some(Box::new(hold_midway));
    }
    let text = |p: PathBuf| p.to_string_lossy().into_owned();
    let _one = serial();
    if let Ok(dir) = std::env::var(WHERE) {
        let dir = Path::new(&dir);
        let pending = Session::new().folder_unlock(text(dir.join("Out")), typed(common::PASSWORD));
        let pending = started(pending.unwrap());
        assert_eq!(finish(&pending), FolderEnd::Done);
        let f = pending.take_folder().unwrap();
        let big = item(&f, f.top().unwrap(), "big.bin");
        *lock(&AT_CHUNK) = Some(Box::new(hold_midway));
        let end = finish(&started(f.save_out(
            big,
            text(dir.join("saved")),
            "big.bin".into(),
        )));
        panic!("not killed: {end:?}");
    }
    let d = Demo::new("saveout-kill");
    let path = d.folder("Out", common::PASSWORD);
    let f = d.unlock(&path, common::PASSWORD);
    let big = big_source(&d, "big.bin", 48);
    assert_eq!(add(&f, f.top().unwrap(), &[&big]), FolderEnd::Done);
    f.lock();
    let (out, tmp) = (d.dir.join("saved"), d.dir.join("tmp"));
    std::fs::create_dir(&out).unwrap();
    std::fs::create_dir(&tmp).unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("folders::tests::fil05_t10_c2_08_a_killed_save_out_leaves_nothing_at_the_chosen_name")
        .args(["--nocapture", "--test-threads=1"])
        .env(WHERE, &*d.dir)
        .env("TMPDIR", &tmp)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let held = said.any(|l| l.is_ok_and(|l| l.contains(HELD)));
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(held, "the child never came to the middle of its copy");
    let left = names_in(&out);
    assert!(left.len() == 1 && is_staged(&left[0]), "{left:?}");
    let part = std::fs::metadata(out.join(&left[0])).unwrap();
    assert!(
        part.len() >= 4 << 20 && part.len() < 48 << 20,
        "{}",
        part.len()
    );
    assert_eq!(part.permissions().mode() & 0o777, 0o600);
    let f = d.unlock(&path, common::PASSWORD);
    let it = item(&f, f.top().unwrap(), "big.bin");
    let job = started(f.save_out(it, text(out.clone()), "big.bin".into()));
    assert_eq!(finish(&job), FolderEnd::Done);
    assert!(std::fs::read(out.join("big.bin")).unwrap() == std::fs::read(&big).unwrap());
    assert_eq!(names_in(&out).len(), 2, "the leftover is left alone");
    f.lock();
}

/// Seams for what the volume of a Save Out answers (C1R2-01), off until a test under
/// `serial()` turns one on: FAT32 and exFAT give every empty file one placeholder inode
/// until its first byte (18446744073709551608 on Checker 1's FAT32 image), and exFAT
/// answers 45 (ENOTSUP) to the rename that never replaces. A test can also make a file at
/// a path while the volume is first asked for that rename, as another program would.
pub(super) mod volume {
    use super::{AtomicBool, Mutex, Ordering, OsStr, lock};
    use larsal_platform::macos::{self, NodeInfo, NodeType};
    use std::fs::File;
    use std::io;
    use std::path::PathBuf;

    pub(crate) static PLACEHOLDER: AtomicBool = AtomicBool::new(false);
    pub(crate) static NO_EXCLUSIVE: AtomicBool = AtomicBool::new(false);
    pub(crate) static MEANWHILE: Mutex<Option<PathBuf>> = Mutex::new(None);
    const PLACE: u64 = 18_446_744_073_709_551_608;

    fn ino(size: u64, ino: u64) -> u64 {
        if size == 0 && PLACEHOLDER.load(Ordering::SeqCst) {
            PLACE
        } else {
            ino
        }
    }

    pub(crate) fn info_of(file: &File) -> io::Result<NodeInfo> {
        let mut info = macos::info_of(file)?;
        info.ino = ino(info.size, info.ino);
        Ok(info)
    }

    pub(crate) fn is_file_in(dir: &File, name: &OsStr, file: &File) -> io::Result<bool> {
        if !PLACEHOLDER.load(Ordering::SeqCst) {
            return macos::is_file_in(dir, name, file);
        }
        let (there, open) = (macos::info_in(dir, name)?, info_of(file)?);
        Ok(there.kind == NodeType::File
            && there.dev == open.dev
            && ino(there.size, there.ino) == open.ino)
    }

    pub(crate) fn rename_new_in(
        from_dir: &File,
        from: &OsStr,
        to_dir: &File,
        to: &OsStr,
    ) -> io::Result<()> {
        if let Some(path) = lock(&MEANWHILE).take() {
            std::fs::write(path, b"theirs")?;
        }
        if NO_EXCLUSIVE.load(Ordering::SeqCst) {
            return Err(io::Error::from_raw_os_error(45));
        }
        macos::rename_new_in(from_dir, from, to_dir, to)
    }

    /// A seam on until this goes, so a failed test leaves it off.
    pub(crate) struct On(&'static AtomicBool);

    impl On {
        pub(crate) fn new(seam: &'static AtomicBool) -> Self {
            seam.store(true, Ordering::SeqCst);
            Self(seam)
        }
    }

    impl Drop for On {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }
}

/// Runs `stop` once, at a Save Out's check before the second chunk of its copy: the check
/// comes before each chunk is written (C1R8-02), so the first chunk's bytes are in the copy
/// by then, and a stop there has bytes to leave behind.
fn at_copy(stop: impl Fn(&Job) + Send + Sync + 'static) {
    fn arm(stop: Arc<dyn Fn(&Job) + Send + Sync>) {
        *lock(&AT_CHUNK) = Some(Box::new(move |job: &Job| {
            let copying = job.step.load(Ordering::SeqCst) == FolderStep::SavingCopy.code();
            if copying && job.done.load(Ordering::SeqCst) > common::CHUNK as u64 {
                stop(job);
            } else {
                arm(stop);
            }
        }));
    }
    arm(Arc::new(stop));
}

/// The names in `dir` but the ones macOS gives other volumes' extended attributes.
fn shown_in(dir: &Path) -> Vec<String> {
    names_in(dir)
        .into_iter()
        .filter(|n| !n.starts_with("._"))
        .collect()
}

/// `shown_in` with each file's length.
fn sizes_in(dir: &Path) -> Vec<(String, u64)> {
    shown_in(dir)
        .into_iter()
        .map(|n| {
            let len = std::fs::metadata(dir.join(&n)).map_or(0, |m| m.len());
            (n, len)
        })
        .collect()
}

/// FIL-05-T10's cases into `out`, which starts empty and ends so: a whole save, a Cancel
/// midway, a Cancel before the first byte, and a name another program takes while the
/// volume is asked for its rename. `direct`: the volume has no rename that never
/// replaces, so the copy is written at the chosen name itself (C1R2-01).
fn save_out_cases(f: &FolderSession, it: u64, out: &Path, body: &[u8], direct: bool) {
    let to = out.to_string_lossy().into_owned();
    let save = |name: &str| finish(&started(f.save_out(it, to.clone(), name.into())));
    // The copy at the stop: one file, under its staged name or (direct) the chosen one,
    // holding the first chunk.
    let copy_at_stop = |seen: &[(String, u64)]| {
        seen.len() == 1
            && (seen[0].0 == "copy.bin") == direct
            && (direct || is_staged(&seen[0].0))
            && seen[0].1 == common::CHUNK as u64
    };
    let seen = Arc::new(StdMutex::new(Vec::new()));
    let (dir, at) = (out.to_owned(), Arc::clone(&seen));
    at_copy(move |_| *lock(&at) = sizes_in(&dir));
    assert_eq!(save("copy.bin"), FolderEnd::Done, "{}", out.display());
    assert_eq!(std::fs::read(out.join("copy.bin")).unwrap(), body);
    assert_eq!(shown_in(out), ["copy.bin"]);
    let written = lock(&seen).clone();
    assert!(copy_at_stop(&written[..]), "while written: {written:?}");
    std::fs::remove_file(out.join("copy.bin")).unwrap();
    let (dir, at) = (out.to_owned(), Arc::clone(&seen));
    at_copy(move |job| {
        *lock(&at) = sizes_in(&dir);
        job.revoked.store(true, Ordering::SeqCst);
    });
    assert_eq!(failed_id(save("copy.bin")), "MSG-FOLDER-CANCELLED");
    assert!(lock(&AT_CHUNK).take().is_none(), "stopped midway");
    let stopped = lock(&seen).clone();
    assert!(
        copy_at_stop(&stopped[..]),
        "bytes in the copy at the Cancel: {stopped:?}"
    );
    assert_eq!(shown_in(out), Vec::<String>::new(), "a Cancel midway");
    *lock(&BEFORE_WRITE) = Some(Box::new(|job: &Job| {
        job.revoked.store(true, Ordering::SeqCst)
    }));
    assert_eq!(failed_id(save("copy.bin")), "MSG-FOLDER-CANCELLED");
    assert_eq!(
        shown_in(out),
        Vec::<String>::new(),
        "a Cancel before the first byte"
    );
    *lock(&volume::MEANWHILE) = Some(out.join("copy.bin"));
    assert_eq!(failed_id(save("copy.bin")), "MSG-FOLDER-EXISTS");
    assert!(lock(&volume::MEANWHILE).take().is_none());
    assert_eq!(std::fs::read(out.join("copy.bin")).unwrap(), b"theirs");
    assert_eq!(shown_in(out), ["copy.bin"], "a name taken meanwhile");
    std::fs::remove_file(out.join("copy.bin")).unwrap();
}

/// FIL-05.10 (C1R2-01): on a volume whose empty file has a placeholder identity until its
/// first byte (FAT32 and exFAT; a seam here), Save Out's cases end as on any volume: the
/// copy is judged by its open handle at each look. Red when it is judged by the identity
/// it had while empty (round 2): a whole save then ends MSG-FOLDER-UNCERTAIN.
#[test]
fn fil05_t10_c1r2_01_an_identity_that_changes_at_the_first_byte() {
    let _one = serial();
    let _seam = volume::On::new(&volume::PLACEHOLDER);
    let d = Demo::new("saveout-placeholder");
    let f = d.unlock(&d.folder("Out", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    let body = common::demo_bytes(common::CHUNK * 3, 6);
    assert_eq!(
        add(&f, top, &[&d.file("report.bin", &body)]),
        FolderEnd::Done
    );
    let out = d.dir.join("saved");
    std::fs::create_dir(&out).unwrap();
    save_out_cases(&f, item(&f, top, "report.bin"), &out, &body, false);
    f.lock();
}

/// FIL-05.10 (C1R2-01): on a volume that answers 45 to the rename that never replaces
/// (exFAT; a seam here), Save Out makes its copy at the chosen name itself, made new, so a
/// file another program put there is never replaced, and a stop leaves nothing there. Red
/// when that answer ends the save (round 2: MSG-FOLDER-IO).
#[test]
fn fil05_t10_c1r2_01_a_volume_without_the_rename_that_never_replaces() {
    let _one = serial();
    let _seam = volume::On::new(&volume::NO_EXCLUSIVE);
    let d = Demo::new("saveout-noexcl");
    let f = d.unlock(&d.folder("Out", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    let body = common::demo_bytes(common::CHUNK * 3, 7);
    assert_eq!(
        add(&f, top, &[&d.file("report.bin", &body)]),
        FolderEnd::Done
    );
    let out = d.dir.join("saved");
    std::fs::create_dir(&out).unwrap();
    save_out_cases(&f, item(&f, top, "report.bin"), &out, &body, true);
    f.lock();
}

/// FIL-05.10 (C2R5-01, the lead's ruling L3 of E23-S6 round 5; Checker 2's test, its ignore
/// taken out): Save Out's direct form (a volume without the rename that never replaces) stopped
/// by a Cancel once its first chunk is in, where the chosen name cannot go (the chosen folder
/// made read-only between the stop's two looks): the end is MSG-FOLDER-UNCERTAIN, the copy
/// stays at the chosen name, emptied, and the job names no staged place, so the window tells
/// of no hidden file. Red when the flag that names a staged place is set in the direct form.
#[test]
fn c2r5_f2_a_direct_copy_whose_name_cannot_go() {
    use std::os::unix::fs::PermissionsExt;
    let _one = serial();
    let _seam = volume::On::new(&volume::NO_EXCLUSIVE);
    let d = Demo::new("c2r5-f2");
    let (f, it, out) = one_to_save(&d, 22);
    at_copy(|job| job.revoked.store(true, Ordering::SeqCst));
    let dir = out.clone();
    *lock(&BETWEEN_LOOKS) = Some(Box::new(move |_: &Job| {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    }));
    let job = started(f.save_out(it, out.to_string_lossy().into_owned(), "copy.bin".into()));
    let end = finish(&job);
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755)).unwrap();
    let looked = lock(&BETWEEN_LOOKS).take().is_none();
    let left = sizes_in(&out);
    println!(
        "F2: end {end:?}; the stop looked twice {looked}; left_staged {}; left {left:?}",
        job.left_staged()
    );
    assert!(looked, "the stop looked twice");
    assert_eq!(failed_id(end), "MSG-FOLDER-UNCERTAIN");
    assert!(
        !job.left_staged(),
        "the copy is at the chosen name, not a staged one"
    );
    assert_eq!(left, [("copy.bin".to_owned(), 0)], "emptied, its name kept");
    std::fs::remove_file(out.join("copy.bin")).unwrap();
    f.lock();
}

/// FIL-05.10 (C2R2-01, C2R2-05): a stop empties the copy through its open handle first,
/// wherever it is now, and removes a name only while the handle finds the copy there. A
/// copy another program moved away midway is emptied where it went, and a file that
/// program then put at the staged name stays; the job ends MSG-FOLDER-UNCERTAIN, and the
/// window is told the copy is not under its staged name. Red when the copy is emptied only
/// while the staged name holds it (round 2), or a name goes without that look.
#[test]
fn fil05_t10_c2r2_01_a_stop_empties_the_copy_wherever_it_went() {
    let _one = serial();
    let d = Demo::new("saveout-moved");
    let f = d.unlock(&d.folder("Out", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    let body = common::demo_bytes(common::CHUNK * 3, 8);
    assert_eq!(
        add(&f, top, &[&d.file("report.bin", &body)]),
        FolderEnd::Done
    );
    let it = item(&f, top, "report.bin");
    let out = d.dir.join("saved");
    std::fs::create_dir(&out).unwrap();
    for theirs in [false, true] {
        let dir = out.clone();
        let staged = Arc::new(StdMutex::new((String::new(), 0)));
        let kept = Arc::clone(&staged);
        at_copy(move |job| {
            let name = names_in(&dir)
                .into_iter()
                .find(|n| is_staged(n))
                .unwrap_or_default();
            let _ = std::fs::rename(dir.join(&name), dir.join("moved.bin"));
            let len = std::fs::metadata(dir.join("moved.bin")).map_or(0, |m| m.len());
            if theirs {
                let _ = std::fs::write(dir.join(&name), b"theirs");
            }
            *lock(&kept) = (name, len);
            job.revoked.store(true, Ordering::SeqCst);
        });
        let job = started(f.save_out(it, out.to_string_lossy().into_owned(), "copy.bin".into()));
        assert_eq!(
            failed_id(finish(&job)),
            "MSG-FOLDER-UNCERTAIN",
            "theirs {theirs}"
        );
        let (staged, len) = lock(&staged).clone();
        assert!(is_staged(&staged), "{staged:?}");
        assert_eq!(
            len,
            common::CHUNK as u64,
            "theirs {theirs}: bytes in it when moved"
        );
        let moved = std::fs::metadata(out.join("moved.bin")).unwrap().len();
        assert_eq!(moved, 0, "theirs {theirs}: emptied where it went");
        assert!(!job.left_staged(), "theirs {theirs}: no place named");
        if theirs {
            assert_eq!(std::fs::read(out.join(&staged)).unwrap(), b"theirs");
            std::fs::remove_file(out.join(&staged)).unwrap();
        }
        assert_eq!(names_in(&out), ["moved.bin"], "theirs {theirs}");
        std::fs::remove_file(out.join("moved.bin")).unwrap();
    }
    f.lock();
}

/// FIL-05.10 (C2R2-01) where every empty file has one placeholder identity (FAT32 and
/// exFAT; a seam here): another program moves the copy away midway and leaves an empty file
/// of its own at the staged name. The stop looks at that name before it empties the copy,
/// while the copy's identity is still its own, so that empty file stays, and the moved
/// copy is emptied. Red when the name is looked at only after the emptying: both files then
/// have the placeholder, and the other program's file goes.
#[test]
fn fil05_t10_c2r2_01_a_stop_leaves_an_empty_file_of_theirs() {
    let _one = serial();
    let _seam = volume::On::new(&volume::PLACEHOLDER);
    let d = Demo::new("saveout-theirs-empty");
    let f = d.unlock(&d.folder("Out", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    let body = common::demo_bytes(common::CHUNK * 3, 11);
    assert_eq!(
        add(&f, top, &[&d.file("report.bin", &body)]),
        FolderEnd::Done
    );
    let it = item(&f, top, "report.bin");
    let out = d.dir.join("saved");
    std::fs::create_dir(&out).unwrap();
    let (dir, staged) = (out.clone(), Arc::new(StdMutex::new(String::new())));
    let kept = Arc::clone(&staged);
    at_copy(move |job| {
        let name = names_in(&dir)
            .into_iter()
            .find(|n| is_staged(n))
            .unwrap_or_default();
        let _ = std::fs::rename(dir.join(&name), dir.join("moved.bin"));
        let _ = std::fs::write(dir.join(&name), b"");
        *lock(&kept) = name;
        job.revoked.store(true, Ordering::SeqCst);
    });
    let job = started(f.save_out(it, out.to_string_lossy().into_owned(), "copy.bin".into()));
    assert_eq!(failed_id(finish(&job)), "MSG-FOLDER-UNCERTAIN");
    let staged = lock(&staged).clone();
    assert!(is_staged(&staged), "{staged:?}");
    let len = |name: &str| std::fs::metadata(out.join(name)).map(|m| m.len()).ok();
    assert_eq!(len("moved.bin"), Some(0), "emptied where it went");
    assert_eq!(len(&staged), Some(0), "their empty file stays");
    assert!(!job.left_staged(), "no place named");
    f.lock();
}

/// A demo folder holding report.bin (three chunks), unlocked, with an empty folder `saved`
/// for Save Out's copies: the folder, report.bin's item number and that folder.
fn one_to_save(d: &Demo, seed: u8) -> (Arc<FolderSession>, u64, PathBuf) {
    let f = d.unlock(&d.folder("Out", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    let body = common::demo_bytes(common::CHUNK * 3, seed);
    assert_eq!(
        add(&f, top, &[&d.file("report.bin", &body)]),
        FolderEnd::Done
    );
    let it = item(&f, top, "report.bin");
    let out = d.dir.join("saved");
    std::fs::create_dir(&out).unwrap();
    (f, it, out)
}

/// FIL-05.10 (C1R3-06): a stop's look after the emptying decides too. Between the look
/// before it and the one after, another program moves the copy away and puts a file of its
/// own at the staged name: that file stays, the copy is emptied where it went, and the stop
/// ends MSG-FOLDER-UNCERTAIN with no place named. Red when the name goes on the first look
/// alone (A8: their file goes, MSG-FOLDER-CANCELLED).
#[test]
fn fil05_t10_c1r3_06_a_name_swapped_between_the_stops_two_looks_stays() {
    let _one = serial();
    let d = Demo::new("saveout-between-looks");
    let (f, it, out) = one_to_save(&d, 12);
    let (dir, staged) = (out.clone(), Arc::new(StdMutex::new(String::new())));
    let kept = Arc::clone(&staged);
    at_copy(|job| job.revoked.store(true, Ordering::SeqCst));
    *lock(&BETWEEN_LOOKS) = Some(Box::new(move |_: &Job| {
        let name = names_in(&dir)
            .into_iter()
            .find(|n| is_staged(n))
            .unwrap_or_default();
        let _ = std::fs::rename(dir.join(&name), dir.join("moved.bin"));
        let _ = std::fs::write(dir.join(&name), b"theirs");
        *lock(&kept) = name;
    }));
    let job = started(f.save_out(it, out.to_string_lossy().into_owned(), "copy.bin".into()));
    assert_eq!(failed_id(finish(&job)), "MSG-FOLDER-UNCERTAIN");
    assert!(
        lock(&BETWEEN_LOOKS).take().is_none(),
        "the stop looked twice"
    );
    let staged = lock(&staged).clone();
    assert!(is_staged(&staged), "{staged:?}");
    assert_eq!(
        std::fs::read(out.join(&staged)).unwrap(),
        b"theirs",
        "their file stays"
    );
    let moved = std::fs::metadata(out.join("moved.bin")).unwrap().len();
    assert_eq!(moved, 0, "the copy emptied where it went");
    assert!(!job.left_staged(), "no place named");
    f.lock();
}

/// FIL-05.10 (C1R3-06): a copy whose staged name another program removed before a Cancel
/// has no name left, so it is gone once the stop empties it: nothing is left, no place is
/// named, and the Cancel gives its own words. Red when a copy with no name left is not
/// taken as gone (A12: MSG-FOLDER-UNCERTAIN).
#[test]
fn fil05_t10_c1r3_06_a_cancel_after_the_copys_name_went_says_cancelled() {
    let _one = serial();
    let d = Demo::new("saveout-name-went");
    let (f, it, out) = one_to_save(&d, 13);
    let dir = out.clone();
    at_copy(move |job| {
        for name in names_in(&dir).into_iter().filter(|n| is_staged(n)) {
            let _ = std::fs::remove_file(dir.join(name));
        }
        job.revoked.store(true, Ordering::SeqCst);
    });
    let job = started(f.save_out(it, out.to_string_lossy().into_owned(), "copy.bin".into()));
    assert_eq!(failed_id(finish(&job)), "MSG-FOLDER-CANCELLED");
    assert!(lock(&AT_CHUNK).take().is_none(), "stopped midway");
    assert_eq!(names_in(&out), Vec::<String>::new(), "nothing left");
    assert!(!job.left_staged(), "no place named");
    f.lock();
}

/// FIL-05-T10 on real volumes (C1R2-01). `LARSAL_TEST_VOLUMES` names a folder with private
/// disk images mounted in it as `fat32`, `exfat` and `hfs`, attached as larsal-files'
/// volume tests say (`hdiutil attach -nobrowse -noverify -noautoopen -mountpoint`). Save
/// Out's cases into each: FAT32's empty file has a placeholder identity, exFAT has no
/// rename that never replaces.
fn save_out_on_volumes(base: &Path) {
    let d = Demo::new("saveout-volumes");
    let f = d.unlock(&d.folder("Out", common::PASSWORD), common::PASSWORD);
    let top = f.top().unwrap();
    let body = common::demo_bytes(common::CHUNK * 3, 9);
    assert_eq!(
        add(&f, top, &[&d.file("report.bin", &body)]),
        FolderEnd::Done
    );
    let it = item(&f, top, "report.bin");
    for (volume, direct) in [("fat32", false), ("exfat", true), ("hfs", false)] {
        let mount = base.join(volume);
        assert!(mount.is_dir(), "no volume at {}", mount.display());
        let out = mount.join(format!("saveout-{}", std::process::id()));
        std::fs::create_dir(&out).unwrap();
        save_out_cases(&f, it, &out, &body, direct);
        std::fs::remove_dir_all(&out).unwrap();
    }
    f.lock();
}

#[test]
#[ignore = "needs LARSAL_TEST_VOLUMES, a folder holding mounted private disk images fat32, exfat and hfs; the default run proves these rules through the volume seams above"]
fn fil05_t10_save_out_on_real_volumes() {
    let _one = serial();
    let base = std::env::var_os("LARSAL_TEST_VOLUMES").expect("LARSAL_TEST_VOLUMES is not set");
    save_out_on_volumes(Path::new(&base));
}

#[test]
fn fil05_t10_a_set_volume_folder_runs_or_fails_loudly() {
    let _one = serial();
    if let Some(base) = std::env::var_os("LARSAL_TEST_VOLUMES") {
        save_out_on_volumes(Path::new(&base));
        read_only_on_volumes(Path::new(&base));
        a_record_waits_on_fat32(Path::new(&base));
    }
}

/// R4-4 (C1R3-04): the unlock says what the engine found, no test flag set. A folder copied
/// onto FAT32 while an add of the original holds its first chunk, so with that add's record
/// in this Mac's store: the copy's unlock finds the record to resume and a disk without a
/// real swap, so the record waits and the unlock ends MSG-FOLDER-READ-ONLY; the copy opens
/// and reads. Red when the bridge does not read the engine's `read_only` (C9).
fn a_record_waits_on_fat32(base: &Path) {
    let d = Demo::new("record-on-fat32");
    let path = d.folder("Waits", common::PASSWORD);
    let f = d.unlock(&path, common::PASSWORD);
    let top = f.top().unwrap();
    assert_eq!(add(&f, top, &[&d.file("a.txt", b"kept")]), FolderEnd::Done);
    let source = d.file("one.bin", &common::demo_bytes(common::CHUNK * 3, 14));
    let (entered, release) = hold(&AT_CHUNK);
    let adding = started(f.add(top, vec![source], false));
    entered.wait();
    let at = base
        .join("fat32")
        .join(format!("waits-{}", std::process::id()));
    copy_tree(Path::new(&path), &at);
    // C1R4-02: the copy goes when this ends, a red run too.
    let _gone = Gone(at.clone());
    let job = started(
        d.s.folder_unlock(at.to_string_lossy().into_owned(), typed(common::PASSWORD))
            .unwrap(),
    );
    let end = finish(&job);
    // Asserted once released, so a red run never leaves the add held for the other tests.
    release.wait();
    let added = finish(&adding);
    let copy = job.take_folder();
    assert_eq!(failed_id(end), "MSG-FOLDER-READ-ONLY");
    assert_eq!(added, FolderEnd::Done, "the add of the original ends");
    let copy = copy.expect("the copy opens");
    let it = item(&copy, copy.top().unwrap(), "a.txt");
    let read = started(copy.save_out(it, d.dir.to_string_lossy().into_owned(), "read.txt".into()));
    assert_eq!(finish(&read), FolderEnd::Done, "it reads");
    assert_eq!(std::fs::read(d.dir.join("read.txt")).unwrap(), b"kept");
    copy.lock();
    f.lock();
}

/// A folder that goes when this is dropped, also when a test fails (C1R4-02).
struct Gone(std::path::PathBuf);

impl Drop for Gone {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore = "needs LARSAL_TEST_VOLUMES, a folder holding a mounted private FAT32 disk image fat32; the default run sets READ_ONLY for the bridge's words"]
fn r4_4_an_unlock_on_fat32_says_read_only_by_the_engines_answer() {
    let _one = serial();
    let base = std::env::var_os("LARSAL_TEST_VOLUMES").expect("LARSAL_TEST_VOLUMES is not set");
    a_record_waits_on_fat32(Path::new(&base));
}

/// R3-4 (C1R2-05, LD-1323): an unlock whose resume waits because the folder's disk has no
/// real swap opens the folder and says MSG-FOLDER-READ-ONLY in its proposed words.
#[test]
fn r3_4_an_unlock_says_a_disk_without_a_real_swap() {
    let _one = serial();
    let d = Demo::new("read-only");
    let path = d.folder("Kept", common::PASSWORD);
    let typed = FolderTyped::new();
    typed.set(FolderSlot::Password, common::PASSWORD.to_owned());
    READ_ONLY.store(true, Ordering::SeqCst);
    let job = started(d.s.folder_unlock(path, typed).unwrap());
    let end = finish(&job);
    READ_ONLY.store(false, Ordering::SeqCst);
    assert_eq!(
        end,
        FolderEnd::Failed {
            id: "MSG-FOLDER-READ-ONLY".into(),
            text:
                "This disk cannot replace a file in one safe step, so Larsal does not change this \
                   encrypted folder here. Its files can still be read."
                    .into()
        }
    );
    let f = job.take_folder().expect("the folder opens");
    assert!(f.top().is_ok() && !f.locked());
    f.lock();
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let (from, to) = (e.path(), to.join(e.file_name()));
        if e.file_type().unwrap().is_dir() {
            copy_tree(&from, &to);
        } else {
            std::fs::copy(&from, &to).unwrap();
        }
    }
}

/// R3-4 (C1R2-05, LD-1323) on real volumes: a folder copied onto FAT32 (its swap answers 0
/// and replaces the second name), exFAT and HFS+ (45) opens, lists and reads; add, new
/// folder, rename, move and both deletes are refused with MSG-FOLDER-READ-ONLY, and every
/// byte stays. Round 2 lost the user's bytes on FAT32 here. The changes come before the
/// read, so round 2's head goes red at a change, not at its Save Out (C1R2-01). On FAT32
/// and exFAT macOS keeps a file's extended attributes in a "._" file beside it, and the
/// folder lists each such name as a row it cannot open, as it lists any name that is not
/// its own; a folder whose node holds one lists so too, and takes no change on any disk,
/// so the tree delete is asked where the subfolder lists as a folder (always on HFS+).
#[test]
#[ignore = "needs LARSAL_TEST_VOLUMES, a folder holding mounted private disk images fat32, exfat and hfs; the default run proves these rules through larsal-folders' swap seam"]
fn r3_4_a_folder_on_a_volume_without_a_real_swap_takes_no_change() {
    let _one = serial();
    let base = std::env::var_os("LARSAL_TEST_VOLUMES").expect("LARSAL_TEST_VOLUMES is not set");
    read_only_on_volumes(Path::new(&base));
}

fn read_only_on_volumes(base: &Path) {
    let d = Demo::new("read-only-volumes");
    let path = d.folder("Kept", common::PASSWORD);
    let f = d.unlock(&path, common::PASSWORD);
    let top = f.top().unwrap();
    let body = common::demo_bytes(common::CHUNK * 2, 5);
    assert_eq!(
        add(&f, top, &[&d.file("report.bin", &body)]),
        FolderEnd::Done
    );
    assert!(matches!(
        f.make_folder(top, "Albums".into()),
        FolderOutcome::Done { .. }
    ));
    f.lock();
    let more = d.file("more.bin", b"more");
    let refused = |o: FolderOutcome| matches!(o, FolderOutcome::Failed { id, .. } if id == "MSG-FOLDER-READ-ONLY");
    for volume in ["fat32", "exfat", "hfs"] {
        let at = base
            .join(volume)
            .join(format!("kept-{}", std::process::id()));
        copy_tree(Path::new(&path), &at);
        let before = common::raw_tree(&at);
        let f = d.unlock(&at.to_string_lossy(), common::PASSWORD);
        let top = f.top().unwrap();
        let listed = rows(&f, top);
        println!("{volume}: {listed:?}");
        let named: Vec<_> = listed.iter().filter(|r| !r.0.is_empty()).collect();
        assert_eq!(named.len(), 2, "{volume}: it lists");
        assert_eq!(
            (named[1].0.as_str(), named[1].1, named[1].2),
            ("report.bin", FolderKind::File, Some(body.len() as u64)),
            "{volume}: it lists"
        );
        assert_eq!(named[0].0, "Albums", "{volume}: it lists");
        let a_folder = named[0].1 == FolderKind::Folder;
        assert!(a_folder || volume != "hfs", "{volume}: it lists");
        let (it, albums) = (item(&f, top, "report.bin"), item(&f, top, "Albums"));
        assert!(
            refused(f.make_folder(top, "New".into())),
            "{volume}: new folder"
        );
        assert!(
            refused(f.rename(it, top, "renamed.bin".into())),
            "{volume}: rename"
        );
        assert!(
            refused(f.rename(it, albums, "report.bin".into())),
            "{volume}: move"
        );
        let mut ends = vec![
            add(&f, top, &[&more]),
            finish(&started(f.delete(it, false))),
        ];
        if a_folder {
            ends.push(finish(&started(f.delete(albums, true))));
        }
        for (i, end) in ends.into_iter().enumerate() {
            assert_eq!(
                failed_id(end),
                "MSG-FOLDER-READ-ONLY",
                "{volume}: change {i}"
            );
        }
        let out = format!("read-{volume}.bin");
        let job = started(f.save_out(it, d.dir.to_string_lossy().into_owned(), out.clone()));
        assert_eq!(finish(&job), FolderEnd::Done, "{volume}: it reads");
        assert_eq!(std::fs::read(d.dir.join(&out)).unwrap(), body, "{volume}");
        assert_eq!(rows(&f, top), listed, "{volume}: it still lists");
        f.lock();
        assert_eq!(common::raw_tree(&at), before, "{volume}: every byte stays");
        std::fs::remove_dir_all(&at).unwrap();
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
    assert!(names_in(&out).is_empty(), "the copy went");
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

/// FIL-05.14 (C2-11): the bridge hands an unlock's record resume the job's control: with a
/// change of the same folder held in its first chunk, so with its record in the store, Lock
/// All at the resume's first look ends the unlock there, MSG-FOLDER-CANCELLED with no
/// folder open. Red when a resume asks nothing.
#[test]
fn fil05_t14_c2_11_a_lock_ends_an_unlock_at_its_records() {
    let _one = serial();
    let d = Demo::new("resume-lock");
    let path = d.folder("Resume", common::PASSWORD);
    let f = d.unlock(&path, common::PASSWORD);
    let source = d.file("one.bin", &common::demo_bytes(common::CHUNK * 3, 1));
    let (entered, release) = hold(&AT_CHUNK);
    let adding = started(f.add(f.top().unwrap(), vec![source], false));
    entered.wait();
    let session = Arc::clone(&d.s);
    // The first call ends the key derivation, the second is the resume's first look.
    *lock(&AT_CHUNK) = Some(Box::new(move |_: &Job| {
        *lock(&AT_CHUNK) = Some(Box::new(move |_: &Job| session.folders_lock_all()));
    }));
    let end = finish(&started(
        d.s.folder_unlock(path, typed(common::PASSWORD)).unwrap(),
    ));
    let asked = lock(&AT_CHUNK).take().is_none();
    release.wait();
    let added = finish(&adding);
    assert!(asked, "the resume asked the unlock's control");
    assert_eq!(failed_id(end), "MSG-FOLDER-CANCELLED");
    assert_ne!(added, FolderEnd::Done, "the lock stopped the change too");
    assert_eq!(folders_open(), 0, "no folder open");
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

/// FIL-05.10, FIL-05.14 (C1R8-04, C1R8-09): the bridge syncs no bytes of its own. Save
/// Out's sync is the crate's `save_to`, asked under the job's turn; any line of folders.rs
/// outside its tests that holds `sync_all(`, `sync_data(` or `flush(` is red, but the one
/// that makes the whole copy's name durable after that commit (C2-08), which no answer hangs on.
#[test]
fn fil05_t10_c1r8_09_the_bridge_makes_no_sync_of_its_own() {
    let text = include_str!("../folders.rs");
    let found: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//"))
        .filter(|l| {
            ["sync_all(", "sync_data(", "flush("]
                .iter()
                .any(|p| l.contains(p))
        })
        .collect();
    assert_eq!(
        found,
        ["let _ = dir.sync_all();"],
        "a sync or flush in the bridge"
    );
}

mod rt;
