//! SHR-01.7 and SHR-01.8 (R3-1, R3-4): V's key belongs to the account that
//! keeps it. Its device store label names that account by its identity key
//! ([`share::owner`]), each call of a run keeps and reads it under that
//! label, and an unlock reads only the labels of the identity key the
//! account password opened. A state file somebody wrote, a kit somebody
//! made up or another account signed in on this Mac opens V for nobody. A
//! mistyped password says so beside a blob copy of another version.
use super::*;

/// The reads of `m`'s own vault keys in its device store so far.
fn own_reads(m: &Mem) -> usize {
    let mine = format!(" owner {} ", crate::state::hex(&m.owner));
    let log = m.keep.log.lock().unwrap();
    log.iter()
        .filter(|l| l.starts_with("get ") && l.contains(&mine))
        .count()
}

/// SHR-01.8 (R3-1, Checker 2's `c2r2_p`): somebody at B's unlocked Mac,
/// with Larsal locked, writes B's state file (the user's own rights) and
/// reads no item of the device store. X has an account of its own on a
/// server of its own, with its kit and its password, and puts into B's
/// state file (1) its own account and a blob copy it made, (2) only a blob
/// copy it made under B's account id, (3) as (1), after X signed in here to
/// an account of its own. No key of V comes out: X's blob copy opens to
/// X's identity key, whose labels hold nothing (`Missing`), and X's kit
/// for B's link is told before any KDF runs (`WrongPassword`). No label of
/// B's is read, and B's password still opens V.
#[test]
fn shr01_8_r3_1_another_persons_password_opens_nothing() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let b = &mut ms[1];
    let (file, honest) = (b.sh.link.file.clone(), b.state());
    let server = b.sh.link.server.clone();
    let elsewhere = Net::new();
    let x = member(&elsewhere, "e18s3-x");
    let its = SecretString::new("demo-x-own-password".to_owned());
    let dir = scratch("e18s3-planted");
    std::fs::create_dir_all(&dir.0).unwrap();
    let path = dir.0.join("state.json");
    let planted = |account: AccountId| {
        let mut st = honest.clone();
        st.shared[0].account = account;
        let blob = crate::account::make_blob(x.keys(), &account, &its).unwrap();
        st.blobs = vec![crate::state::Blob {
            server: server.clone(),
            account,
            blob,
        }];
        st.save(&path).unwrap();
        SyncState::load(&path).unwrap()
    };
    let before = own_reads(b);
    let one = share::unlock_with_kit(&b.keep, &planted(x.id), &file, &x.kit, &its).err();
    let second = planted(b.id);
    let runs = crate::account::probe::runs();
    let two = share::unlock_with_kit(&b.keep, &second, &file, &x.kit, &its).err();
    assert_eq!(crate::account::probe::runs(), runs, "a KDF ran for X's kit");
    let secrets = crate::account::secrets_label(&server, &x.id);
    b.keep
        .items
        .put(&secrets, &crate::account::kept(x.keys()))
        .unwrap();
    let three = share::unlock_key(&b.keep, &planted(x.id), &file, &its).err();
    assert_eq!(
        [one, two, three],
        [
            Some(Unlock::Missing),
            Some(Unlock::WrongPassword),
            Some(Unlock::Missing)
        ]
    );
    assert_eq!(own_reads(b), before, "a label of B's was read");
    let got = share::unlock_key(&b.keep, &honest, &file, &password()).unwrap();
    assert!(share::open(&b.file(), &got.key).is_some());
}

/// SHR-01.8 (R3-1, Checker 2's `c2r2_k`): every call that gives V's key
/// out, with everything right but the account password, or with a kit
/// somebody made up: B's account id beside the secret of X's own account,
/// with a blob copy X made under B's id and its own password, the case
/// that needs no account of B's at all. Near misses of B's password say
/// `WrongPassword` by the Mac's secrets, by B's kit and by A's; A's kit
/// with B's password is told before any KDF runs; the made-up kit opens
/// X's blob copy and so reads only X's labels, which hold nothing; with no
/// blob copy, `Missing`. No label of B's is read until B's kit and
/// password, which give the key and the honest copy.
#[test]
fn shr01_8_r3_1_no_call_gives_the_key_without_the_account_password() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let mut st = b.state();
    let file = b.sh.link.file.clone();
    let first = own_reads(b);
    let typed = |s: &str| SecretString::new(s.to_owned());
    let near = [
        "",
        " ",
        "demo-group-pw ",
        "Demo-group-pw",
        "demo-group-p",
        "demo-group-pw\0",
    ];
    for p in near.map(typed) {
        for got in [
            share::unlock_key(&b.keep, &st, &file, &p).err(),
            share::unlock_with_kit(&b.keep, &st, &file, &b.kit, &p).err(),
            share::unlock_with_kit(&b.keep, &st, &file, &a.kit, &p).err(),
        ] {
            assert_eq!(got, Some(Unlock::WrongPassword));
        }
    }
    let runs = crate::account::probe::runs();
    let other = share::unlock_with_kit(&b.keep, &st, &file, &a.kit, &password()).err();
    assert_eq!(other, Some(Unlock::WrongPassword));
    assert_eq!(crate::account::probe::runs(), runs, "a KDF ran for A's kit");
    // A kit made up of B's account id and X's secret, and X's blob copy
    // under B's id.
    let elsewhere = Net::new();
    let x = member(&elsewhere, "e18s3-made-up");
    let text = x
        .kit
        .text()
        .expose()
        .replace(&format!("Account: {}", x.id), &format!("Account: {}", b.id));
    let made_up = Kit::read(&SecretString::new(text)).unwrap();
    assert_eq!(made_up.account_id(), b.id);
    let its = typed("demo-x-own-password");
    let honest = st.blobs[0].clone();
    let blob = crate::account::make_blob(x.keys(), &b.id, &its).unwrap();
    st.keep_blob(crate::state::Blob {
        blob,
        ..honest.clone()
    });
    assert_eq!(st.blobs.len(), 2);
    let got = share::unlock_with_kit(&b.keep, &st, &file, &made_up, &its).err();
    assert_eq!(got, Some(Unlock::Missing));
    let mut none = st.clone();
    none.blobs.clear();
    assert_eq!(
        share::unlock_key(&b.keep, &none, &file, &password()).err(),
        Some(Unlock::Missing)
    );
    assert_eq!(
        share::unlock_with_kit(&b.keep, &none, &file, &b.kit, &password()).err(),
        Some(Unlock::Missing)
    );
    assert_eq!(own_reads(b), first, "a label of B's was read");
    let got = share::unlock_with_kit(&b.keep, &st, &file, &b.kit, &password()).unwrap();
    assert_eq!(got.key.expose(), b.key(1).unwrap().expose());
    assert_eq!(got.blob, honest);
}

/// SHR-01.7 (R3-1): every key of V a Mac keeps, reads or takes away is
/// under its own account's label: `F_1` from `begin`, its read for the
/// `create` and `made_here`, the keys A reads to wrap to B and C (`heal`),
/// the keys B and C keep from their wraps (`take_wraps`), the file's key
/// of each run and unlock (`file_key`), and on a fourth Mac the `F_1` a
/// `create` refused for good takes away (`refused`).
#[test]
fn shr01_7_r3_1_every_key_of_v_is_under_its_accounts_label() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (a, b, c) = three(&mut ms);
    next_epoch(a, None);
    edit(a, "A's");
    synced(&a.run());
    for m in [&mut *b, &mut *c] {
        synced(&m.run());
        assert_eq!(m.sh.epoch, 2);
        m.unlock();
    }
    a.unlock();
    let mut d = member(&net, "e18s3-label-d");
    begun(&mut d);
    let f1 = d.label(1);
    d.serve("POST", routes::GROUPS, Response::new(403, b""));
    assert_eq!(d.try_run(), Err(Refused(403)));
    assert!(d.key(1).is_none());
    let seen = |m: &Mem, verb: &str, label: &str| {
        let line = format!("{verb} {label}");
        m.keep.log.lock().unwrap().contains(&line)
    };
    assert!(seen(a, "put", &a.label(1)) && seen(a, "get", &a.label(1)));
    assert!(seen(a, "get", &a.label(2)), "A wrapped no key of epoch 2");
    for m in [&*b, &*c] {
        assert!(seen(m, "put", &m.label(1)) && seen(m, "put", &m.label(2)));
        assert!(seen(m, "get", &m.label(2)));
    }
    assert!(seen(&d, "put", &f1) && seen(&d, "remove", &f1));
    for m in [&*a, &*b, &*c, &d] {
        let mine = format!(" owner {} ", crate::state::hex(&m.owner));
        let log = m.keep.log.lock().unwrap();
        let keys: Vec<&String> = log.iter().filter(|l| l.contains(" vault ")).collect();
        assert!(!keys.is_empty());
        assert!(keys.iter().all(|l| l.contains(&mine)), "{keys:?}");
    }
}

/// SHR-01.4 with SHR-01.7 (R3-1): `begin` keeps `F_1` only for the account
/// of the link `plan` gave. Called with a client that holds another
/// account, it says `ShareFail::Key` and keeps, draws and writes nothing.
#[test]
fn shr01_4_r3_1_begin_keeps_no_key_for_another_accounts_link() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-begin-a");
    let b = member(&net, "e18s3-begin-b");
    let path = a.sh.link.file.clone();
    a.sh = share::plan(&a.c, Path::new(&path)).unwrap();
    let planned = a.sh.clone();
    let r = share::begin(&b.c, &b.keep, &mut a.sh, "Family");
    assert_eq!(r, Err(ShareFail::Key));
    assert!(vault_keys(&a).is_empty() && vault_keys(&b).is_empty());
    assert!(!Path::new(&path).exists());
    assert_eq!(a.sh, planned);
}

/// SHR-01.8 with SHR-01.16 (R3-4, Checker 2's `c2r2_n6`): a server gave B a
/// blob copy with a version byte no Larsal knows, kept beside the good one,
/// before it or after it. A mistyped password says `WrongPassword`, and the
/// right one opens with the good copy; with only copies of another version,
/// `NeedsUpdate` whatever is typed: none could be tried.
#[test]
fn shr01_8_r3_4_a_mistyped_password_says_so_beside_a_blob_of_another_version() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let b = &mut ms[1];
    let mut st = b.state();
    let file = b.sh.link.file.clone();
    let good = st.blobs[0].clone();
    let other = |flip: u8| {
        let mut x = good.clone();
        x.blob[1] ^= flip;
        x
    };
    let (wrong, right) = (SecretString::new("demo-wrong-pw".to_owned()), password());
    for blobs in [[other(0xff), good.clone()], [good.clone(), other(0xff)]] {
        st.blobs = blobs.to_vec();
        let why = share::unlock_key(&b.keep, &st, &file, &wrong).err();
        assert_eq!(why, Some(Unlock::WrongPassword));
        let got = share::unlock_key(&b.keep, &st, &file, &right).unwrap();
        assert_eq!(got.blob, good);
    }
    st.blobs = vec![other(0xff), other(0xfe)];
    for p in [&wrong, &right] {
        let why = share::unlock_key(&b.keep, &st, &file, p).err();
        assert_eq!(why, Some(Unlock::NeedsUpdate));
    }
}
