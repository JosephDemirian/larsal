//! Three guards round 2 left without a test (R3-6, Checker 2's C2R2-9): a
//! stopped account's run of V asks the server nothing (SYN-06.6), and a
//! file another program puts at V's path, after the look at it and before
//! the write, stays: from `begin` (SHR-01.4) and from a member's first
//! version (SYN-03.5).
use super::*;

/// What another program writes at a path.
const THEIRS: &[u8] = b"another program's";

/// SYN-06.6 (Q21): the account is stopped (`MSG-ACCOUNT-KEYS-CHANGED`) with
/// an edit of B's waiting. The run of V ends with that message before any
/// request: no list, no wraps, no version is asked for or sent.
#[test]
fn syn06_6_r3_6_a_stopped_accounts_shared_run_sends_no_request() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let b = &mut ms[1];
    edit(b, "B's");
    b.c.stopped = true;
    let asked = b.proxy.requests().len();
    let r = b.run();
    assert_eq!(r.status, Some(crate::sync::Status::Error), "{r:?}");
    assert_eq!(r.messages, [Message::KeysChanged]);
    assert_eq!(b.proxy.requests().len(), asked, "a request went out");
}

/// SHR-01.4 step 2 (Q22): another program puts a file at the link's path
/// after `begin` looked and before it wrote V's first file. That file stays
/// as it is, `begin` says `ShareFail::Vault`, the link is as `plan` gave it
/// and the key drawn for it is gone again.
#[test]
fn shr01_4_r3_6_a_file_put_at_the_path_while_begin_writes_stays() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-race-begin");
    let path = a.sh.link.file.clone();
    a.sh = share::plan(&a.c, Path::new(&path)).unwrap();
    let planned = a.sh.clone();
    let theirs = path.clone();
    share::probe::before_new_file(move || std::fs::write(&theirs, THEIRS).unwrap());
    let r = share::begin(&a.c, &a.keep, &mut a.sh, "Family");
    assert_eq!(r, Err(ShareFail::Vault));
    assert_eq!(std::fs::read(&path).unwrap(), THEIRS);
    assert_eq!(a.sh, planned);
    assert!(vault_keys(&a).is_empty(), "{:?}", vault_keys(&a));
}

/// SYN-03.5 step 3 (Q23): B, a member with no file of V yet, takes V's
/// version while another program puts a file at B's path, after the run
/// looked and before it wrote. That file stays as it is, the run ends with
/// `MSG-SYNC-LOCAL-FILE` and B's link is as it was; once that file is
/// gone, the next run writes V.
#[test]
fn syn03_5_r3_6_a_file_put_at_the_path_before_a_first_version_stays() {
    let net = Net::new();
    let mut ms = fam(&net, 1);
    let a = &mut ms[0];
    edit(a, "A's");
    synced(&a.run());
    let mut b = member(&net, "e18s3-race-first");
    add(a, &b, Role::Member, 1);
    synced(&a.run());
    join(&mut b);
    let (path, before) = (b.sh.link.file.clone(), b.sh.clone());
    let theirs = path.clone();
    share::probe::before_new_file(move || std::fs::write(&theirs, THEIRS).unwrap());
    refused_with(&b.run(), Message::LocalFile);
    assert_eq!(std::fs::read(&path).unwrap(), THEIRS);
    assert_eq!(b.sh, before);
    std::fs::remove_file(&path).unwrap();
    synced(&b.run());
    assert_eq!(b.titles(), ["A's"]);
}
