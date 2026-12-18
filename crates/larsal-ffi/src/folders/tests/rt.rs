//! E23-S6 Red team, run 1: the hostile folders of larsal-folders' tests/rt_attacks.rs,
//! through the folders bridge the window calls (FIL-05, FIL-06.2, FIL-06.3). Demo data
//! only; folders made by the format's independent test writer.

use super::*;
use common::{ENC, MAC, dir_path, raw_name, seal_with};
use std::os::unix::fs::symlink;

fn content_of(path: &str, id: &[u8]) -> PathBuf {
    Path::new(path).join(dir_path(&ENC, &MAC, id))
}

fn plant(path: &str, name: &str, plain: &[u8]) {
    std::fs::write(
        content_of(path, b"").join(raw_name(&ENC, &MAC, b"", name)),
        seal_with(&ENC, &[0x3C; 32], plain, false),
    )
    .unwrap();
}

/// "done", or the refusal's message id, whether it came at once or from the job.
fn end_of(start: FolderStart) -> String {
    match start {
        FolderStart::Started { job } => failed_id(finish(&job)),
        FolderStart::Refused { id, .. } => id,
    }
}

/// FIL-06.2: foreign names that prove themselves but are unsafe here reach the window
/// only as nameless Other rows, with no size; a safe one beside them is a file.
#[test]
fn fil_rt_window_hostile_foreign_names_are_nameless_other_rows() {
    let _one = serial();
    let d = Demo::new("rt-names");
    let path = d.folder("Hostile", "demo folder pw 1");
    let hostile = [
        "..",
        "a/b",
        "/etc",
        "a\\b",
        "a:b",
        "a\0b",
        "a\nb",
        "\u{1b}[31mred",
        "x.",
        "CON",
        "\u{202e}txt.exe",
        "re\u{301}sume\u{301}.txt",
    ];
    for name in hostile {
        plant(&path, name, b"foreign");
    }
    plant(&path, "fine.txt", b"fine");
    let f = d.unlock(&path, "demo folder pw 1");
    let top = f.top().unwrap();
    let all = f.list(top).unwrap();
    assert_eq!(all.len(), hostile.len() + 1);
    for row in &all {
        if row.name == "fine.txt" {
            assert_eq!(row.kind, FolderKind::File);
            continue;
        }
        assert_eq!(row.name, "", "a hostile name reached the window");
        assert_eq!(row.kind, FolderKind::Other);
        assert_eq!(row.size, None);
    }
}

/// FIL-06.3: an OS link to a file outside, a second hard link of it and a FIFO at stored
/// names: Other rows; open, Save Out, delete and rename are refused; nothing outside is
/// read or changed and nothing in the folder moves.
#[test]
fn fil_rt_window_links_hard_links_and_fifos_are_never_opened_moved_or_removed() {
    let _one = serial();
    let d = Demo::new("rt-special");
    let path = d.folder("Special", "demo folder pw 2");
    let content = content_of(&path, b"");
    let outside = d.dir.join("outside.bin");
    std::fs::write(&outside, seal_with(&ENC, &[0x55; 32], b"outside", false)).unwrap();
    let outside_bytes = std::fs::read(&outside).unwrap();
    symlink(
        &outside,
        content.join(raw_name(&ENC, &MAC, b"", "link.txt")),
    )
    .unwrap();
    std::fs::hard_link(
        &outside,
        content.join(raw_name(&ENC, &MAC, b"", "hard.txt")),
    )
    .unwrap();
    let fifo = content.join(raw_name(&ENC, &MAC, b"", "fifo.txt"));
    assert!(
        std::process::Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let out = d.dir.join("saved");
    std::fs::create_dir(&out).unwrap();
    let f = d.unlock(&path, "demo folder pw 2");
    let top = f.top().unwrap();
    let rows = f.list(top).unwrap();
    assert_eq!(rows.len(), 3);
    let before = listing(Path::new(&path));
    for row in &rows {
        assert_eq!(row.kind, FolderKind::Other, "{row:?}");
        assert_ne!(end_of(f.open(row.item)), "done", "open {row:?}");
        assert_ne!(
            end_of(f.save_out(row.item, out.to_string_lossy().into_owned(), "x.bin".into())),
            "done",
            "save out {row:?}"
        );
        assert_ne!(end_of(f.delete(row.item, false)), "done", "delete {row:?}");
        assert_ne!(
            end_of(f.delete(row.item, true)),
            "done",
            "tree delete {row:?}"
        );
        assert!(
            matches!(
                f.rename(row.item, top, "renamed.txt".into()),
                FolderOutcome::Failed { .. }
            ),
            "rename {row:?}"
        );
    }
    assert_eq!(
        listing(Path::new(&path)),
        before,
        "nothing in the folder moved"
    );
    assert_eq!(std::fs::read(&outside).unwrap(), outside_bytes);
    assert_eq!(
        std::fs::read_dir(&out).unwrap().count(),
        0,
        "nothing saved out"
    );
}

/// FIL-06.3: a folder whose ID link names its own parent lists the parent's items; a
/// tree delete of it, whatever it answers, keeps every item of the parent, which still
/// opens.
#[test]
fn fil_rt_window_a_folder_link_to_its_own_parent_and_a_tree_delete_keep_the_parent() {
    let _one = serial();
    let d = Demo::new("rt-cycle");
    let path = d.folder("Cycle", "demo folder pw 3");
    let f = d.unlock(&path, "demo folder pw 3");
    let top = f.top().unwrap();
    let FolderOutcome::Done { item: a } = f.make_folder(top, "a".into()) else {
        panic!("no folder a");
    };
    assert!(matches!(
        f.make_folder(a, "b".into()),
        FolderOutcome::Done { .. }
    ));
    let src = d.file("in-a.txt", b"inside a");
    assert_eq!(add(&f, a, &[&src]), FolderEnd::Done);
    let a_node = content_of(&path, b"").join(raw_name(&ENC, &MAC, b"", "a"));
    let id_a = std::fs::read(a_node.join("dir.c9r")).unwrap();
    let b_node = content_of(&path, &id_a).join(raw_name(&ENC, &MAC, &id_a, "b"));
    std::fs::write(b_node.join("dir.c9r"), &id_a).unwrap();
    let a = item(&f, top, "a");
    let b = item(&f, a, "b");
    let inside: Vec<String> = f.list(b).unwrap().into_iter().map(|r| r.name).collect();
    assert!(inside.contains(&"in-a.txt".to_owned()), "{inside:?}");
    let answer = end_of(f.delete(b, true));
    let a = item(&f, top, "a");
    let view = open(&f, item(&f, a, "in-a.txt"));
    assert_eq!(
        f.view_range(view, 0, 8).unwrap(),
        b"inside a",
        "after the tree delete of b ({answer})"
    );
}

/// FIL-05.6, FIL-06.3: a FIFO, a device and a folder given to Add are each refused at
/// once, with nothing added: the open never waits for a writer.
#[test]
fn fil_rt_window_add_refuses_a_fifo_a_device_and_a_folder_at_once() {
    let _one = serial();
    let d = Demo::new("rt-add");
    let path = d.folder("Add", "demo folder pw 4");
    let fifo = d.dir.join("pipe.bin");
    assert!(
        std::process::Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let plain = d.dir.join("plain-folder");
    std::fs::create_dir(&plain).unwrap();
    let f = d.unlock(&path, "demo folder pw 4");
    let top = f.top().unwrap();
    for source in [fifo, PathBuf::from("/dev/null"), plain] {
        let until = Instant::now() + Duration::from_secs(20);
        let end = match f.add(top, vec![source.to_string_lossy().into_owned()], false) {
            FolderStart::Refused { id, .. } => id,
            FolderStart::Started { job } => loop {
                let p = job.progress();
                if p.finished {
                    break failed_id(p.end.unwrap());
                }
                assert!(Instant::now() < until, "{source:?}: the add hung");
                std::thread::sleep(Duration::from_millis(5));
            },
        };
        assert_ne!(end, "done", "{source:?}");
    }
    assert!(f.list(top).unwrap().is_empty(), "nothing added");
}
