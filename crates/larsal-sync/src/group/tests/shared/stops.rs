//! A stop between every two durable steps of a run, and what else writes V's
//! file around one (SHR-01.4, SHR-01.8, SHR-01.14, SHR-02.9, SYN-03.5,
//! SYN-03.10's last line): V always opens with the account password, the next
//! run goes on, nothing is made twice and no save is lost.
use super::*;

/// How a run is cut after its `k`th durable step: whether the Mac stops
/// there (else the app lives and only the rest of the run failed), and
/// whether its caller writes the state file before the groups file.
const CUTS: [(bool, bool); 4] = [(true, false), (true, true), (false, false), (false, true)];

/// Runs `cut(stop, state_first, k)` for each of [`CUTS`] with `k` from 0 up,
/// until one says the run came to its end before the cut. The number of
/// steps of the whole run.
fn cut_everywhere(mut cut: impl FnMut(bool, bool, usize) -> bool) -> usize {
    let mut steps = Vec::new();
    for (stop, state_first) in CUTS {
        let whole = (0..).find(|k| cut(stop, state_first, *k)).unwrap();
        steps.push(whole - 1);
    }
    assert!(steps.iter().all(|s| *s == steps[0]), "{steps:?}");
    steps[0]
}

/// B's run, cut after each of its durable steps in turn. Before each round
/// `lead` makes what the run meets and gives the new titles. After the cut V
/// opens on B with the account password, B's next run is Synced, and both
/// Macs hold every edit either made. The steps of B's run.
fn cut_bs_run(mut lead: impl FnMut(&mut Mem, &mut Mem, &str) -> Vec<String>) -> usize {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let mut want = Vec::new();
    cut_everywhere(|stop, state_first, k| {
        // The server's limits are per minute.
        net.later();
        let round = format!("{stop} {state_first} {k}");
        want.extend(lead(a, b, &round));
        want.sort();
        let mut disk = b.disk();
        b.power.set(k);
        b.run();
        b.write_down(&mut disk, state_first);
        let whole = b.power.on();
        if stop {
            b.restart(&disk);
        }
        b.power.set(usize::MAX);
        synced(&b.run());
        synced(&a.run());
        assert_eq!((a.titles(), b.titles()), (want.clone(), want.clone()));
        assert!(a.file() == b.file(), "{round}: two files");
        whole
    })
}

/// SHR-01.8, SHR-01.14, SYN-03.5: A moved V to its next epoch and uploaded;
/// B holds an edit of its own. B's run keeps the new key, saves the merge
/// keyed by it, uploads and then its two files are written: five steps.
#[test]
fn shr01_8_v_opens_after_a_stop_anywhere_in_a_merge_over_a_new_epoch() {
    let steps = cut_bs_run(|a, b, round| {
        next_epoch(a, None);
        edit(a, &format!("A {round}"));
        synced(&a.run());
        edit(b, &format!("B {round}"));
        vec![format!("A {round}"), format!("B {round}")]
    });
    assert_eq!(steps, 5);
}

/// SHR-01.16, SHR-03.12 step 6: the same where the server's newest version is
/// one of the epoch before. The merge saved under the new epoch's key moves
/// no epoch in B's state: that is the last accepted version's, so after a
/// stop B still takes the version its merge held.
#[test]
fn shr01_16_a_merge_keyed_past_its_version_moves_no_epoch() {
    let steps = cut_bs_run(|a, b, round| {
        edit(a, &format!("A {round}"));
        synced(&a.run());
        next_epoch(a, None);
        synced(&a.run());
        edit(b, &format!("B {round}"));
        vec![format!("A {round}"), format!("B {round}")]
    });
    assert_eq!(steps, 5);
}

/// SHR-01.8, SHR-01.14: the same for B's own edit alone, which B's run
/// re-keys to the epoch A moved V to: five steps.
#[test]
fn shr01_8_v_opens_after_a_stop_anywhere_in_an_upload_over_a_new_epoch() {
    let steps = cut_bs_run(|a, b, round| {
        next_epoch(a, None);
        synced(&a.run());
        edit(b, &format!("B {round}"));
        vec![format!("B {round}")]
    });
    assert_eq!(steps, 5);
}

/// SYN-03.5: the same in one epoch, where B's run merges A's version with
/// its own edit: the file, the upload, the two files: four steps.
#[test]
fn syn03_5_no_edit_is_lost_by_a_stop_anywhere_in_a_merge() {
    let steps = cut_bs_run(|a, b, round| {
        edit(a, &format!("A {round}"));
        synced(&a.run());
        edit(b, &format!("B {round}"));
        vec![format!("A {round}"), format!("B {round}")]
    });
    assert_eq!(steps, 4);
}

/// SHR-01.13: the same for a member's first version, which a new Mac takes
/// each round: the key, the file, the two files: four steps. B, an Organizer,
/// wraps to nobody here (nobody misses a key).
#[test]
fn shr01_13_a_stop_anywhere_in_a_first_version_goes_on() {
    let steps = cut_bs_run(|_, b, _| {
        b.keep
            .items
            .0
            .lock()
            .unwrap()
            .retain(|l, _| !l.contains(" vault "));
        std::fs::remove_file(&b.sh.link.file).unwrap();
        *b.open.proven.lock().unwrap() = None;
        join(b);
        Vec::new()
    });
    assert_eq!(steps, 4);
}

/// What the app does to make a family with its file at `path`, from what
/// memory holds: `plan`, the link written down, `begin`, the link again, the
/// unlock and the run, whose two files it then writes; what is done already
/// is not done again. `None`: the power went before the run.
fn make_at(a: &mut Mem, disk: &mut Option<Disk>, path: &Path, state_first: bool) -> Option<Report> {
    let up = |a: &Mem| a.power.on().then_some(());
    if Path::new(&a.sh.link.file) != path {
        a.sh = share::plan(&a.c, path).unwrap();
        a.g = Group::new(&a.c.base, a.sh.group);
        *a.open.proven.lock().unwrap() = None;
    }
    if disk.is_none() {
        up(a)?;
        *disk = Some(a.disk());
        a.power.spend();
    }
    let disk = disk.as_mut()?;
    if a.sh.link.saved_sha.is_none() {
        up(a)?;
        share::begin(&a.c, &a.keep, &mut a.sh, "Family").ok()?;
        // Its file is a durable step of its own.
        a.power.spend();
        up(a)?;
        disk.sh = a.sh.clone();
        a.power.spend();
    }
    up(a)?;
    if a.open.proven.lock().unwrap().is_none() {
        a.unlock();
    }
    let r = a.run();
    a.write_down(disk, state_first);
    Some(r)
}

/// SHR-01.4's last line, SHR-01 T19: the making of a family's first vault,
/// cut after each of its ten durable steps in turn (the link, `F_1`, the
/// file, the link again, the `create`, the re-keyed file, version 1, the
/// wrap, the two files). Gone on with, it ends as one never cut: one group,
/// one key drawn, one version, one wrap, and V opens.
#[test]
fn shr01_t19_a_stop_anywhere_in_making_a_vault_goes_on() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-stops");
    let mut families = 0;
    let steps = cut_everywhere(|stop, state_first, k| {
        net.later();
        // An account is in at most four groups (SHR-03.4).
        if families == 4 {
            a = member(&net, "e18s3-stops");
            families = 0;
        }
        let path = a.dir.0.join(format!("{families}.larsalvault"));
        families += 1;
        let mut disk = None;
        a.power.set(k);
        let cut = make_at(&mut a, &mut disk, &path, state_first);
        let whole = cut.is_some() && a.power.on();
        a.power.set(usize::MAX);
        if stop {
            match &disk {
                Some(disk) => a.restart(disk),
                // Nothing was written: the next start knows of no family.
                None => {
                    assert!(!path.exists() && vault_keys(&a).len() == families - 1);
                    a.sh.link.file = String::new();
                }
            }
        }
        synced(&make_at(&mut a, &mut disk, &path, state_first).unwrap());
        made_once(&mut a, families);
        whole
    });
    assert_eq!(steps, 10);
}

// --- Saves that meet a run ---------------------------------------------------

/// SHR-01.14 and SYN-03.5 step 4: what goes up is on disk before its PUT, and
/// no file is written after it. A save the app makes while the PUT is on its
/// way stays in the file, and the next run sends it.
#[test]
fn shr01_14_a_save_while_the_put_is_open_stays_and_goes_up_next() {
    let net = Net::new();
    let mut ms = fam(&net, 1);
    let a = &mut ms[0];
    let v = a.vid();
    let on_server = |a: &mut Mem| {
        let r = a.c.get(&v, 0).unwrap();
        let titles = titles_of(&share::open(&r.body, &a.key(1).unwrap()).unwrap());
        (r.version, titles)
    };
    edit(a, "before the run");
    a.edit_later(Some("PUT"), "during the PUT");
    synced(&a.run());
    let both = ["before the run".to_owned(), "during the PUT".to_owned()];
    assert_eq!(a.titles(), both);
    assert_eq!(on_server(a), (Some(2), vec![both[0].clone()]));
    assert_ne!(hash(&a.file()), a.sh.link.local_sha, "shows as unsent");
    synced(&a.run());
    assert_eq!(a.titles(), both);
    assert_eq!(on_server(a), (Some(3), both.to_vec()));
}

/// SYN-03.5 step 3: the file is read, merged and saved in one step under V's
/// lock. A save the app makes while the version downloads, or right before
/// the run takes the lock, is in the merge; for an upload the same.
#[test]
fn syn03_5_step_3_a_save_just_before_the_merge_is_in_it() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    edit(a, "A's");
    synced(&a.run());
    b.edit_later(Some("GET"), "while it downloads");
    synced(&b.run());
    edit(a, "A's second");
    synced(&a.run());
    b.edit_later(None, "before the lock");
    synced(&b.run());
    edit(b, "for an upload");
    b.edit_later(None, "before its lock");
    synced(&b.run());
    let all = [
        "A's",
        "A's second",
        "before its lock",
        "before the lock",
        "for an upload",
        "while it downloads",
    ];
    assert_eq!(b.titles(), all);
    synced(&a.run());
    assert_eq!(a.titles(), all);
}

/// SYN-03.5 steps 2 (a) and 3: another program writes V's file inside that
/// step, between the run's read and its save: the safe save (APP-05) sees it.
/// `MSG-SYNC-LOCAL-FILE`, the other program's bytes stay, nothing is recorded
/// and nothing goes up. The same for a merge and for an upload.
#[test]
fn syn03_5_step_3_a_file_changed_inside_the_merge_is_not_written_over() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let v = a.vid();
    edit(b, "B's");
    for what in ["an upload", "a merge"] {
        if what == "a merge" {
            edit(a, "A's");
            synced(&a.run());
        }
        let (file, before) = (b.file(), b.sh.clone());
        let puts = b.count("PUT", &vpath(&v));
        let (open, path) = (b.open.clone(), b.sh.link.file.clone());
        // V's keys are asked for inside the step too: V's lock says when.
        *b.keep.on_get.lock().unwrap() = Some(Box::new(move || {
            let inside = open.proven.try_lock().is_err();
            if inside {
                std::fs::write(&path, b"another program's").unwrap();
            }
            inside
        }));
        refused_with(&b.run(), Message::LocalFile);
        assert!(b.keep.on_get.lock().unwrap().is_none(), "{what}: not met");
        assert_eq!(b.file(), b"another program's", "{what}");
        assert_eq!(b.sh, before, "{what}");
        assert_eq!(b.count("PUT", &vpath(&v)), puts, "{what}");
        std::fs::write(&b.sh.link.file, file).unwrap();
    }
    synced(&b.run());
    assert_eq!(b.titles(), ["A's", "B's"]);
}

/// SYN-03.5 steps 2 and 3: the safe save of V fails with nobody else at the
/// file (it is locked against writing): `MSG-SYNC-ERROR`, not "changed on
/// this Mac"; the file stays, nothing is recorded and nothing goes up. The
/// same for an upload and for a merge.
#[test]
fn syn03_5_a_save_that_fails_is_an_error_and_sends_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let v = vpath(&a.vid());
    let path = b.sh.link.file.clone();
    let mode = |m| std::fs::set_permissions(&path, PermissionsExt::from_mode(m)).unwrap();
    edit(b, "B's");
    for what in ["an upload", "a merge"] {
        if what == "a merge" {
            edit(a, "A's");
            synced(&a.run());
        }
        let before = kept(b);
        mode(0o400);
        refused_with(&b.run(), Message::Error);
        mode(0o600);
        assert!(kept(b) == before, "{what}");
        assert_eq!(b.count("PUT", &v), 0, "{what}");
    }
    synced(&b.run());
    assert_eq!(b.titles(), ["A's", "B's"]);
}

/// SYN-03.5 step 2 (a): a file this unlock neither opened nor wrote is not
/// sent and not written over. An older copy of V put back at its path (a
/// backup) ends the run in `MSG-SYNC-LOCAL-FILE`, with a newer version on the
/// server too; so does a file that is gone: none is made in its place. A file
/// the user unlocked again goes on.
#[test]
fn syn03_5_step_2_a_file_this_unlock_did_not_open_is_not_sent() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let v = a.vid();
    let old = b.file();
    edit(a, "A's");
    synced(&a.run());
    synced(&b.run());
    let path = b.sh.link.file.clone();
    let before = b.sh.clone();
    for newer in [false, true] {
        if newer {
            edit(a, "A's second");
            synced(&a.run());
        }
        std::fs::write(&path, &old).unwrap();
        refused_with(&b.run(), Message::LocalFile);
        assert!(b.file() == old, "{newer}: written over");
        std::fs::remove_file(&path).unwrap();
        refused_with(&b.run(), Message::LocalFile);
        assert!(!Path::new(&path).exists(), "{newer}: made again");
        assert_eq!(b.sh, before, "{newer}");
    }
    assert_eq!(b.count("PUT", &vpath(&v)), 0);
    std::fs::write(&path, &old).unwrap();
    b.unlock();
    synced(&b.run());
    assert_eq!(b.titles(), ["A's", "A's second"]);
}

/// SYN-03.4: while V is busy (a save, an unlock) a run touches nothing and
/// ends without a status or a message.
#[test]
fn syn03_4_a_busy_vault_ends_the_run_without_a_status() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let v = a.vid();
    edit(b, "B's");
    for newer in [false, true] {
        if newer {
            edit(a, "A's");
            synced(&a.run());
        }
        let before = kept(b);
        b.open.busy.store(true, std::sync::atomic::Ordering::SeqCst);
        let r = b.run();
        assert_eq!((r.status, r.messages), (None, vec![]), "{newer}");
        assert!(kept(b) == before, "{newer}");
        assert_eq!(b.count("PUT", &vpath(&v)), 0, "{newer}");
        b.open
            .busy
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
    synced(&b.run());
    assert_eq!(b.titles(), ["A's", "B's"]);
}
