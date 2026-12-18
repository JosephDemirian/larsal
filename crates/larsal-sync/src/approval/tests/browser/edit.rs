//! E20-S10 part 1 (WEB-04): the web vault's edit, new entry and delete with
//! their saves, against Larsal's server in process and beside a Mac that edits
//! the same vault. The page is played by `page::Web`, which calls larsal-web's
//! own operations. Each test is the wasm half of the case of WEB-04 in its
//! name: what is stored, and which of WEB-04.5's messages the save ends with.
//! What the page shows around them (the questions, the failures' words, the
//! waits, the list) is part 2's, in a browser.

use super::*;
use crate::sync::Message;
use larsal_core::merge::{self, Kind, Options, same_version};
use larsal_core::recycle::{self, References};
use larsal_core::{edit, guard};
use larsal_crypto::sign::field_list;
use larsal_format::document::write::PADDING_KEY;
use larsal_format::header::read_header;
use larsal_format::keyfile::{KeyFileKey, read_key_file};
use larsal_format::keys::Credentials;
use larsal_format::{Opened, Saved, payload};
use larsal_model::json::{self, Value};
use larsal_model::{Attachment, Entry, Field, Group, Icon, Vault};
use larsal_platform::net::Answer;
use larsal_proto::account::upload_message;
use larsal_proto::messages::VaultVersion;
use larsal_web::host::{limits, web_host};
use larsal_web::ops::change::{
    change_done, change_drop, change_make, change_seal, delete_ask, entry_draft, new_draft,
    vault_update,
};
use larsal_web::ops::{Account, Reply as OpReply, Session, Status, fields, vault_open, vault_tree};
use page::*;
use std::collections::VecDeque;
use std::time::Duration;

mod page;

const SAVED: &str = "MSG-WEB-SAVED";
const MERGED: &str = "MSG-WEB-SAVED-MERGED";
const BOTH: &str = "MSG-WEB-SAVED-BOTH";

type End = Result<String, String>;

fn ok(message: &str) -> End {
    Ok(message.to_owned())
}

fn no(why: &str) -> End {
    Err(why.to_owned())
}

/// What `delete_ask` says of a delete.
fn asks(forever: bool, referenced: bool) -> End {
    ok(&format!(
        r#"{{"done":false,"forever":{forever},"referenced":{referenced}}}"#
    ))
}

const DONE: &str = r#"{"done":true}"#;

/// Entry `n` of `v` for a change.
fn live(v: &mut Vault, n: u8) -> &mut Entry {
    fn find(g: &mut Group, of: Uuid) -> Option<&mut Entry> {
        if let Some(at) = g.entries.iter().position(|e| e.uuid == of) {
            return Some(&mut g.entries[at]);
        }
        g.groups.iter_mut().find_map(|g| find(g, of))
    }
    find(&mut v.root, id(n)).unwrap()
}

/// Without the two items that a save writes new each time: its time and its
/// padding (FMT-14.18 (c)).
fn without_save_stamp(mut v: Vault) -> Vault {
    let own = [PADDING_KEY, b"_LAST_MODIFIED".as_slice()];
    let items = &mut v.meta.custom_data.items;
    items.retain(|i| !own.contains(&i.key.as_bytes()));
    v
}

/// The newest item of entry `n`'s history.
fn last_item(v: &Vault, n: u8) -> &Entry {
    held(v, n).history.last().unwrap()
}

/// Never two entries with one title, and never a newest history item that is
/// the live version (T09).
fn assert_whole(v: &Vault) {
    let entries: Vec<&Entry> = v.root.all_entries().collect();
    for (at, e) in entries.iter().enumerate() {
        let title = e.value("Title");
        let same = entries[at + 1..]
            .iter()
            .any(|o| o.value("Title") == title || o.uuid == e.uuid);
        assert!(!same, "two entries {title}");
        assert!(
            e.history.last().is_none_or(|h| !same_version(h, e)),
            "{title}: the live version is in its history too"
        );
    }
}

/// T01, C6: an edit stores what was typed and leaves everything else as it was,
/// under the vault's own cipher, key derivation and compression with fresh
/// random values; no reply holds the old password or the protected note. (Part
/// 2: which inputs count, and what the page fills in.)
#[test]
fn web04_t01_an_edit_stores_what_was_typed_alone() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    let (_, first, want) = site.stored();
    let mut want = without_save_stamp(want);
    let draft = web.edits(FULL).unwrap();
    assert_eq!(
        draft.to_string(),
        concat!(
            r#"{"fields":[{"filled":true,"name":"Title","protected":false,"text":"Full"},"#,
            r#"{"filled":true,"name":"UserName","protected":false,"text":"demo-user"},"#,
            r#"{"filled":true,"name":"URL","protected":false,"text":"https://full.example"},"#,
            r#"{"filled":true,"name":"Notes","protected":true,"text":null}],"#,
            r#""password":true,"tags":["one","two"]}"#
        )
    );
    let mut version = 1;
    let mut saves = |typed: &[&str], change: &dyn Fn(&mut Entry)| {
        web.now += 60;
        web.edits(FULL).unwrap();
        assert_eq!(web.edit(FULL, typed), ok(SAVED));
        let e = live(&mut want, FULL);
        let before = e.duplicate(false);
        change(e);
        e.times.last_modification = at(web.now);
        e.times.last_access = at(web.now);
        e.history.push(before);
        version += 1;
        let (stored, file, vault) = site.stored();
        let vault = without_save_stamp(vault);
        assert_eq!(stored, version);
        assert!(vault == want, "{typed:?}");
        assert!(web.vault().root == want.root, "the page holds the same");
        site.mac.syncs();
        assert!(site.mac.vault().root == want.root, "the Mac too");
        file
    };
    let typed = [
        "Title",
        "Full two",
        "Notes",
        "a new note",
        "Tags",
        "two; new",
    ];
    let file = saves(&typed, &|e| {
        e.set_field("Title".into(), field("Full two", false));
        e.set_field("Notes".into(), field("a new note", true));
        e.set_tags(vec!["two".into(), "new".into()]);
    });
    saves(&["Password", "demo-new-pass"], &|e| {
        e.set_field("Password".into(), field("demo-new-pass", true));
    });
    // Only a new website takes the remembered command choice away (MOD-01.10).
    saves(&["URL", "https://new.example"], &|e| {
        assert_eq!(e.value("_EXEC_CMD"), "1");
        e.set_field("URL".into(), field("https://new.example", false));
        e.remove_field("_EXEC_CMD");
    });
    assert_eq!(web.puts, 3);
    let holds = |r: &[u8], s: &str| encoded(s.as_bytes()).iter().any(|s| has(r, s));
    for (name, secret) in [("old password", OLD), ("protected note", HIDDEN_NOTE)] {
        let in_one = |r: &Vec<u8>| holds(r, secret);
        assert!(!web.replies.iter().any(in_one), "{name}");
    }
    for typed in ["Full two", "a new note", "demo-new-pass", "new.example"] {
        assert!(!holds(&site.stored().1, typed), "{typed} in the file sent");
    }

    let [before, after] = [&first, &file].map(|f| read_header(f, &limits()).unwrap());
    assert_eq!(
        (before.cipher, before.compression),
        (after.cipher, after.compression)
    );
    assert_eq!((before.major, before.minor), (after.major, after.minor));
    assert_ne!(before.master_seed, after.master_seed);
    assert_ne!(before.iv, after.iv);
    assert_ne!(
        format!("{:?}", before.kdf),
        format!("{:?}", after.kdf),
        "a fresh salt"
    );
}

/// T02: a new entry goes into the group of the list with that group's icon, and
/// into the root group when that group is in the bin or gone by the save. The
/// bin is the group the vault names, whatever it is called. The default user
/// name comes as it is stored, also where the vault protects user names, and
/// may be cleared. (Part 2: New Entry off in the bin, `MSG-WEB-NEW-IN`.)
#[test]
fn web04_t02_a_new_entry_in_the_group_of_the_list() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    let tree = vault_tree(&web.s, &[], Duration::from_secs(NOW)).unwrap();
    let tree = json::from_slice(tree.unwrap().expose()).unwrap();
    assert_eq!(tree["bin"].as_str(), Some(&text(BIN)[..]));
    let user = |v: &Vault, title: &str| {
        let e = v.root.all_entries().find(|e| e.value("Title") == title);
        e.unwrap().value("UserName").to_owned()
    };
    let group_of = |v: &Vault, title: &str| {
        let groups = v.root.subtree().into_iter();
        let here = |g: &&Group| g.entries.iter().any(|e| e.value("Title") == title);
        let found: Vec<(Uuid, Icon)> = groups
            .filter(here)
            .map(|g| {
                let e = g.entries.iter().find(|e| e.value("Title") == title);
                (g.uuid, e.unwrap().icon)
            })
            .collect();
        assert_eq!(found.len(), 1, "{title}");
        found[0]
    };
    let plain = Icon::Standard(0);
    for (n, (group, to, icon)) in [
        (WORK, WORK, Icon::Standard(1)),
        (ROOT, ROOT, plain),
        (NAMESAKE, NAMESAKE, plain),
        (BIN, ROOT, plain),
        (IN_BIN, ROOT, plain),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(web.news(), "demo-default");
        let title = format!("New {n}");
        assert_eq!(web.add(group, &title, &["Notes", "typed"]), ok(SAVED));
        let (_, _, v) = site.stored();
        assert_eq!(group_of(&v, &title), (id(to), icon), "{title}");
        assert_eq!(user(&v, &title), "demo-default");
        assert_eq!(web.entry.len(), 32);
        let e = v.root.all_entries().find(|e| e.value("Title") == title);
        let e = e.unwrap();
        assert_eq!(hex(&e.uuid.0), web.entry);
        assert!(e.history.is_empty());
        assert_eq!(e.times.creation, at(NOW));
        assert!(e.field("Password").unwrap().protected);
    }
    web.news();
    assert_eq!(web.add(ROOT, "No user", &["UserName", ""]), ok(SAVED));
    assert_eq!(user(&site.stored().2, "No user"), "");
    web.news();
    site.mac.syncs();
    site.mac.change(NOW + 60, |v, now| {
        for _ in 0..2 {
            recycle::delete_group(v, id(NAMESAKE), now).unwrap();
        }
    });
    site.mac.syncs();
    web.now += 120;
    assert_eq!(web.add(NAMESAKE, "Group gone", &[]), ok(MERGED));
    assert_eq!(group_of(&site.stored().2, "Group gone"), (id(ROOT), plain));

    let mut v = demo();
    v.meta.memory_protection.user_name = true;
    let site = Site::new(v);
    assert_eq!(Web::opens(&site).news(), "demo-default");
}

/// T03: a save that alters nothing sends nothing. Text typed after a title with
/// a line break in it stores one space for the break, and the notes keep theirs.
/// (Part 2: that such a title fills its input without counting as changed.)
#[test]
fn web04_t03_nothing_changed_sends_nothing() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    let (_, file, _) = site.stored();
    for n in [A, LINES] {
        web.edits(n).unwrap();
        assert_eq!(web.edit(n, &[]), ok(SAVED));
    }
    assert_eq!((web.puts, site.stored().1), (0, file));
    let draft = web.edits(LINES).unwrap();
    let title = draft["fields"].as_array().unwrap()[0]["text"].as_str();
    assert_eq!(title, Some("one\r\ntwo"));
    assert_eq!(web.edit(LINES, &["Title", "one two three"]), ok(SAVED));
    let (_, _, v) = site.stored();
    assert_eq!(value(&v, LINES, "Title"), "one two three");
    assert_eq!(value(&v, LINES, "Notes"), "first\r\nsecond");
    web.edits(LINES).unwrap();
    assert_eq!(web.edit(LINES, &["Title", "a\r\nb\nc\rd"]), ok(SAVED));
    assert_eq!(value(&site.stored().2, LINES, "Title"), "a b c d");
}

/// T04: the Mac changes one entry and the page another: one 412, one read, and
/// the second `PUT` holds both. (Part 2: a file of some MiB, which a browser is
/// still sending when the 412 comes.)
#[test]
fn web04_t04_edits_of_two_entries_both_stand() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    web.edits(B).unwrap();
    site.mac.sets(NOW + 60, A, "Notes", "from the Mac");
    site.mac.syncs();
    web.now += 120;
    let sent = (web.puts, web.gets);
    assert_eq!(web.edit(B, &["Notes", "from the page"]), ok(MERGED));
    assert_eq!((web.puts, web.gets), (sent.0 + 2, sent.1 + 1));
    let (version, _, v) = site.stored();
    assert_eq!(version, 3);
    site.mac.syncs();
    for v in [&v, web.vault(), &site.mac.vault()] {
        assert_eq!(value(v, A, "Notes"), "from the Mac");
        assert_eq!(value(v, B, "Notes"), "from the page");
        assert_whole(v);
    }
}

/// T05: both change one entry. The fields typed in the page stand, the others
/// are as the Mac left them, and the Mac's version is the newest in the
/// history; also with the Mac's clock ahead; in a vault that keeps no history
/// the message says so. With the Mac's clock behind its own version loses, and
/// the save says only that another device's changes came in. (Part 2: the page
/// shows each of these messages, and `MSG-WEB-WENT-BACK` from the read on where
/// the Mac's clock is behind.)
#[test]
fn web04_t05_both_change_one_entry() {
    let end = |site: &mut Site, web: &mut Web, notes: &str, message: &str| {
        assert_eq!(web.edit(A, &["Notes", notes]), ok(message));
        assert!(!web.lost);
        let (_, _, v) = site.stored();
        assert_eq!(value(&v, A, "Notes"), notes);
        assert_whole(&v);
        assert!(site.mac.syncs().is_empty());
        assert!(site.mac.vault().root == v.root);
        v
    };
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    // The Mac its password, then the notes, then the notes by a clock 2
    // minutes ahead.
    for (n, (name, stamp)) in [("Password", 60), ("Notes", 60), ("Notes", 180)]
        .into_iter()
        .enumerate()
    {
        web.edits(A).unwrap();
        let mac = format!("of the Mac {n}");
        site.mac.sets(web.now + stamp, A, name, &mac);
        site.mac.syncs();
        web.now += 120;
        let v = end(&mut site, &mut web, &format!("of the page {n}"), BOTH);
        assert_eq!(last_item(&v, A).value(name), mac);
        if name == "Password" {
            assert_eq!(value(&v, A, name), mac);
        }
        web.now += 120;
    }

    let mut v = demo();
    v.meta.history_max_items = 0;
    let mut site = Site::new(v);
    let mut web = Web::opens(&site);
    web.edits(A).unwrap();
    site.mac.sets(NOW + 60, A, "Password", "of the Mac");
    site.mac.syncs();
    web.now += 120;
    let v = end(
        &mut site,
        &mut web,
        "of the page",
        "MSG-WEB-SAVED-BOTH-NO-HISTORY",
    );
    assert_eq!(value(&v, A, "Password"), "of the Mac");
    assert!(held(&v, A).history.is_empty());

    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    web.now += 600;
    web.edits(A).unwrap();
    assert_eq!(web.edit(A, &["Password", "of the page"]), ok(SAVED));
    site.mac.syncs();
    web.edits(A).unwrap();
    site.mac.sets(NOW + 540, A, "Password", "of the Mac");
    site.mac.syncs();
    web.now += 120;
    let mut read = web.read();
    assert_eq!((read, web.lost), (Ok(()), true), "MSG-WEB-WENT-BACK");
    let v = end(&mut site, &mut web, "late", MERGED);
    assert_eq!(value(&v, A, "Password"), "of the page");
    let mac = |h: &Entry| h.value("Password") == "of the Mac";
    assert!(held(&v, A).history.iter().any(mac));
    read = web.read();
    assert_eq!((read, web.lost), (Ok(()), false));
}

/// T06: a server that has a newer copy for each `PUT`: after the third the open
/// vault is without the change, the editor goes on, and the next save ends as
/// saved. After a 412 whose read brings no copy the same change goes out again
/// and no key is derived for a copy. (Part 2: three `PUT`s and no more, the
/// waits, `MSG-WEB-SAVE-BUSY`.)
#[test]
fn web04_t06_a_412_each_time() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    web.edits(A).unwrap();
    let change = ["edit", &text(A), "Notes", "typed"];
    for n in 0..3 {
        if n > 0 {
            web.read().unwrap();
        }
        let message = if n == 0 { SAVED } else { MERGED };
        assert_eq!(web.make(&change), Ok(("made".into(), message.into())));
        web.now += 60;
        site.mac
            .sets(web.now, B, "Notes", &format!("of the Mac {n}"));
        site.mac.syncs();
        assert_eq!(web.put(), Ok(Put::Conflict));
    }
    assert_eq!(value(web.vault(), A, "Notes"), "");
    assert_eq!(value(web.vault(), B, "Notes"), "of the Mac 1");
    web.now += 60;
    assert_eq!(web.save(&change), ok(MERGED));
    let (_, _, v) = site.stored();
    assert_eq!(value(&v, A, "Notes"), "typed");
    assert_eq!(value(&v, B, "Notes"), "of the Mac 2");
    assert_eq!(held(&v, A).history.len(), 1);

    web.edits(A).unwrap();
    derived();
    assert_eq!(web.edit(A, &["Notes", "one"]), ok(SAVED));
    let one = derived();
    web.edits(A).unwrap();
    web.ways.push_back(Way::Refused(412));
    let sent = web.puts;
    assert_eq!(web.edit(A, &["Notes", "two"]), ok(SAVED));
    assert_eq!((web.puts, derived()), (sent + 2, 2 * one));
}

/// T07: after a 412 a read gives an older version, the version the page holds
/// with other bytes, a copy signed by another key, and another vault under this
/// one's name: no merge and no other `PUT`, the first three with no key
/// derivation. An older copy with its true signature is refused at the next
/// Edit and at a new unlock too. (Part 2: the messages.)
#[test]
fn web04_t07_refused_copies() {
    let site = Site::new(demo());
    let mut web = Web::opens(&site);
    let first = web.server();
    web.edits(A).unwrap();
    assert_eq!(web.edit(A, &["Notes", "stored"]), ok(SAVED));
    let keys = Keys::new(MASTER);
    let other = AccountKeys::new().unwrap();
    let mut renamed = demo();
    let again = keys.save(&mut renamed);
    renamed.root.uuid = id(0x77);
    let elsewhere = keys.save(&mut renamed);
    for (what, copy, status, opened) in [
        ("an older version", first.clone(), "Older", 0),
        ("other bytes", site.signed(2, &again, None), "Older", 0),
        (
            "another key",
            site.signed(3, &again, Some(&other)),
            "BadSignature",
            0,
        ),
        (
            "another vault",
            site.signed(3, &elsewhere, None),
            "Unreadable",
            1,
        ),
    ] {
        web.edits(B).unwrap();
        let before = web.vault().duplicate();
        assert_eq!(
            web.make(&["edit", &text(B), "Notes", "x"]).unwrap().0,
            "made"
        );
        web.ways.push_back(Way::Refused(412));
        assert_eq!(web.put(), Ok(Put::Conflict));
        web.reads.push_back(Read::Gives(copy));
        derived();
        assert_eq!(web.read(), Err(status.into()), "{what}");
        assert_eq!(derived(), opened, "{what}");
        assert!(*web.vault() == before, "{what}");
        assert_eq!(web.etag, "\"2\"", "{what}");
    }
    web.reads.push_back(Read::Gives(first.clone()));
    assert_eq!(web.edits(A).map(|_| ()), Err("Older".into()));
    assert_eq!(value(web.vault(), A, "Notes"), "stored");
    derived();
    assert_eq!(web.unlocks(&first, MASTER), Err(Status::Older));
    assert_eq!(derived(), 0);
    let now = web.server();
    assert_eq!(web.unlocks(&now, MASTER), Ok(()));
    assert_eq!(value(web.vault(), A, "Notes"), "stored");
}

/// T08: the Mac changed the master password meanwhile: the copy does not open
/// with the kept credentials and nothing is stored; after an unlock with the new
/// password an edit is saved under it. (Part 2: `MSG-WEB-VAULT-OTHER-KEY` with
/// `MSG-WEB-NOT-SAVED`, and the way to Vaults and the unlock.)
#[test]
fn web04_t08_another_master_password() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    web.edits(A).unwrap();
    site.mac.open.keys = Keys::new("demo-web-pass-2");
    site.mac
        .change(NOW + 60, |v, now| v.meta.master_key_changed = now);
    site.mac.syncs();
    web.now += 120;
    let before = web.vault().duplicate();
    assert_eq!(web.edit(A, &["Notes", "typed"]), no("WrongSecret"));
    assert!(*web.vault() == before);
    assert_eq!((web.puts, site.stored().0), (1, 2));
    let now = web.server();
    assert_eq!(web.unlocks(&now, MASTER), Err(Status::WrongSecret));
    assert_eq!(web.unlocks(&now, "demo-web-pass-2"), Ok(()));
    web.edits(A).unwrap();
    assert_eq!(web.edit(A, &["Notes", "typed"]), ok(SAVED));
    let (version, _, v) = site.stored();
    assert_eq!((version, value(&v, A, "Notes")), (3, "typed"));
}

/// T09 (a), T23: the server stores the `PUT`, and the page reads no answer, a
/// 500, a 200 that names another version or one whose body does not read: one
/// read finds the page's own file, the same text alters nothing more, and no
/// message names another device. The server has one version more each time.
/// (Part 2: `MSG-WEB-SAVED` by itself, the silent server's wait of 60 s and one
/// second more for each MiB, and the wait of 1 to 3 s before the read.)
#[test]
fn web04_t09a_t23_an_unclear_answer_is_found_by_one_read() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    let mut version = 1;
    for (n, way) in [
        Way::Lost,
        Way::Says(500, "", b""),
        Way::Says(200, "\"99\"", br#"{"id":"x"}"#),
        Way::Says(200, "", b"not a record"),
    ]
    .into_iter()
    .enumerate()
    {
        web.now += 60;
        let notes = format!("typed {n}");
        web.edits(A).unwrap();
        web.ways.push_back(way);
        let sent = (web.puts, web.gets);
        assert_eq!(web.edit(A, &["Notes", &notes]), ok(SAVED));
        assert_eq!((web.puts, web.gets), (sent.0 + 1, sent.1 + 1));
        version += 1;
        let (stored, _, v) = site.stored();
        assert_eq!((stored, value(&v, A, "Notes")), (version, &notes[..]));
        assert_eq!(held(&v, A).history.len(), n + 1);
        assert_whole(&v);
        assert!(!web.open_end);
    }
    web.news();
    web.ways.push_back(Way::Lost);
    let sent = web.puts;
    assert_eq!(web.add(WORK, "New", &["Password", "demo-x"]), ok(SAVED));
    assert_eq!(web.puts, sent + 1);
    let (stored, _, v) = site.stored();
    assert_eq!(stored, version + 1);
    assert_whole(&v);
    // Its editor is closed: the next one has an id of its own.
    let first = web.entry.clone();
    web.news();
    assert_eq!(web.add(WORK, "New 2", &[]), ok(SAVED));
    assert_ne!(web.entry, first);
    assert_whole(&site.stored().2);
}

/// A save whose `PUT` is stored with no answer, and the read after it has none
/// either (T09's proxy B).
fn lost(web: &mut Web, n: u8, typed: &[&str]) {
    web.ways.push_back(Way::Lost);
    web.reads.push_back(Read::NoAnswer);
    assert_eq!(web.edit(n, typed), no("no answer"));
    assert!(web.open_end);
}

/// T09 (b), (c): after such a save the same text alters nothing more; other text
/// changes that same entry; text put back, or a typed password emptied again,
/// gives the field back what it held when the editor opened. (Part 2:
/// `MSG-WEB-NETWORK`, `MSG-WEB-MAYBE-SAVED` and `MSG-WEB-TRY-AGAIN`, and the
/// editor that keeps what was typed.)
#[test]
fn web04_t09bc_the_change_made_again() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    let old = value(web.vault(), A, "Password").to_owned();
    for (typed, again, notes, password, puts) in [
        (["Notes", "one"], &["Notes", "one"][..], "one", &old[..], 1),
        (["Notes", "two"], &["Notes", "three"], "three", &old, 2),
        (["Notes", "four"], &[], "three", &old, 2),
        (["Password", "demo-typed"], &[], "three", &old, 2),
    ] {
        web.now += 60;
        web.edits(A).unwrap();
        let sent = web.puts;
        lost(&mut web, A, &typed);
        web.now += 60;
        assert_eq!(web.edit(A, again), ok(SAVED), "{typed:?} {again:?}");
        assert_eq!(web.puts, sent + puts, "{typed:?} {again:?}");
        let (_, _, v) = site.stored();
        assert_eq!(value(&v, A, "Notes"), notes);
        assert_eq!(value(&v, A, "Password"), password);
        assert_whole(&v);
    }
}

/// T09 (d): a lost try, and then the Mac sets the same field. Emptied again in
/// the page the Mac's value stays, whether the try was stored or not; left as
/// typed it goes on top, and the message says so. Where the Mac had set it
/// before that try, it is what comes back. (Part 2: the input emptied or left as
/// typed, and `MSG-WEB-SAVED-BOTH` on the page.)
#[test]
fn web04_t09d_the_mac_sets_the_field_after_the_try() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    for (stored, again, of_the_mac, password, message) in [
        (true, &[][..], "Mac 1", "Mac 1", MERGED),
        (false, &[], "Mac 2", "Mac 2", MERGED),
        (true, &["Password", "typed"], "Mac 3", "typed", BOTH),
    ] {
        web.now += 60;
        web.edits(A).unwrap();
        if stored {
            lost(&mut web, A, &["Password", "typed"]);
        } else {
            web.ways.push_back(Way::Held);
            web.reads.push_back(Read::NoAnswer);
            assert_eq!(web.edit(A, &["Password", "typed"]), no("no answer"));
        }
        site.mac.syncs();
        web.now += 60;
        site.mac.sets(web.now, A, "Password", of_the_mac);
        site.mac.syncs();
        web.now += 60;
        assert_eq!(web.edit(A, again), ok(message), "{stored} {again:?}");
        let (_, _, v) = site.stored();
        assert_eq!(value(&v, A, "Password"), password, "{stored} {again:?}");
        assert_whole(&v);
        if message == BOTH {
            assert_eq!(last_item(&v, A).value("Password"), of_the_mac);
        }
        web.releases();
        site.mac.syncs();
    }

    web.now += 60;
    web.edits(A).unwrap();
    site.mac.sets(web.now, A, "Password", "before the try");
    site.mac.syncs();
    web.now += 60;
    // The first `PUT` gets 412, the second is stored and its answer lost.
    web.ways.extend([Way::Refused(412), Way::Lost]);
    assert_eq!(
        web.make(&["edit", &text(A), "Password", "typed two"])
            .unwrap()
            .0,
        "made"
    );
    assert_eq!(web.put(), Ok(Put::Conflict));
    web.read().unwrap();
    assert_eq!(
        web.make(&["edit", &text(A), "Password", "typed two"])
            .unwrap()
            .1,
        BOTH
    );
    assert_eq!(web.put(), Ok(Put::Unclear));
    assert_eq!(value(&site.stored().2, A, "Password"), "typed two");
    web.now += 60;
    assert_eq!(web.edit(A, &[]), ok(MERGED));
    let (_, _, v) = site.stored();
    assert_eq!(value(&v, A, "Password"), "before the try");
    assert_whole(&v);
}

/// T09 (e): three `PUT`s that wait on their way. With the old text back the save
/// sends the vault as it is, so each of the three gets 412 when it comes; also
/// where the read before that save gives the version the page holds already.
/// (Part 2: `MSG-WEB-MAYBE-SAVED` with `MSG-WEB-TRY-AGAIN` after the third
/// `PUT`.)
#[test]
fn web04_t09e_late_puts_are_refused() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    for (n, same_copy) in [false, true].into_iter().enumerate() {
        web.now += 60;
        web.edits(A).unwrap();
        web.ways.extend([Way::Held, Way::Held, Way::Held]);
        assert_eq!(web.edit(A, &["Notes", "typed"]), no("Unclear"));
        assert!(web.open_end);
        if same_copy {
            let copy = web.server();
            web.reads.push_back(Read::Gives(copy));
        }
        let sent = web.puts;
        assert_eq!(web.edit(A, &[]), ok(SAVED));
        assert_eq!(web.puts, sent + 1);
        assert_eq!(web.releases(), [412, 412, 412]);
        let (version, _, v) = site.stored();
        assert_eq!(version, u64::try_from(n).unwrap() + 2);
        assert_eq!(value(&v, A, "Notes"), "");
        assert!(held(&v, A).history.is_empty());
    }
}

/// T09 (f): the first `PUT` reaches the server between the page's read and its
/// second one, which gets 412; the page then reads its own file. (Part 2:
/// `MSG-WEB-SAVED` on the page.)
#[test]
fn web04_t09f_the_first_put_arrives_before_the_second() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    web.edits(A).unwrap();
    web.ways.extend([Way::Held, Way::Last]);
    assert_eq!(web.edit(A, &["Notes", "typed"]), ok(SAVED));
    assert_eq!(web.puts, 2);
    let (version, _, v) = site.stored();
    assert_eq!((version, value(&v, A, "Notes")), (2, "typed"));
    assert_eq!(held(&v, A).history.len(), 1);
    assert_whole(&v);
}

/// T09 (g), (h): a way out of an editor with such a try: after the read the text
/// as sent has nothing left to save, and changed text would. Discarded, the open
/// vault stays as it was read, and a new entry saved next reads this page's own
/// file with no word of another device. (Part 2: the questions.)
#[test]
fn web04_t09gh_out_of_an_editor_with_an_open_end() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    web.edits(A).unwrap();
    lost(&mut web, A, &["Notes", "typed"]);
    web.read().unwrap();
    let same = Ok(("same".to_owned(), SAVED.to_owned()));
    assert_eq!(web.make(&["edit", &text(A), "Notes", "typed"]), same);

    web.now += 60;
    web.edits(A).unwrap();
    lost(&mut web, A, &["Notes", "typed more"]);
    web.read().unwrap();
    let made = web.make(&["edit", &text(A), "Notes", "other"]).unwrap();
    assert_eq!(made.0, "made");
    assert_eq!(change_drop(&mut web.s, &[]).map(|r| r.is_none()), Ok(true));
    assert_eq!(value(web.vault(), A, "Notes"), "typed more");

    web.now += 60;
    web.edits(A).unwrap();
    lost(&mut web, A, &["Notes", "last"]);
    assert!(change_drop(&mut web.s, &[]).is_ok());
    web.news();
    assert_eq!(web.add(ROOT, "New", &[]), ok(SAVED));
    let (_, _, v) = site.stored();
    assert_eq!(value(&v, A, "Notes"), "last");
    assert_whole(&v);
}

/// T10: what a delete says it would do, and what it does: into the bin, for good
/// from the bin or in a vault that keeps none, and nothing for good while other
/// entries refer to the entry. A Mac that syncs an older open vault brings
/// nothing back. (Part 2: the questions, Cancel.)
#[test]
fn web04_t10_deletes() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    for (n, forever, referenced) in [(A, false, false), (KEY, false, true), (BINNED, true, false)] {
        web.now += 60;
        assert_eq!(web.asks(n), asks(forever, referenced));
        assert_eq!(web.delete(n), ok(SAVED));
    }
    web.now += 60;
    assert_eq!(web.asks(KEY), asks(true, true));
    assert_eq!(web.delete(KEY), no("Other"));
    assert_eq!(web.puts, 3);
    let own = site.stored().2;
    assert!([A, KEY].iter().all(|n| held(&own, *n).history.is_empty()));
    site.mac.syncs();
    for v in [&own, &site.stored().2, &site.mac.vault()] {
        for n in [A, KEY] {
            assert_eq!(found(v, n).unwrap().1, id(BIN));
            assert_eq!(held(v, n).previous_parent, Some(id(ROOT)));
        }
        assert!(found(v, BINNED).is_none());
        assert_eq!(v.deleted_objects.len(), 1);
        assert_eq!(v.deleted_objects[0].uuid, id(BINNED));
    }

    let mut v = demo();
    recycle::set_bin_enabled(&mut v, false, false, at(NOW - 60)).unwrap();
    let mut site = Site::new(v);
    let mut web = Web::opens(&site);
    assert_eq!(web.asks(KEY), asks(true, true));
    assert_eq!(web.delete(KEY), no("Other"));
    assert_eq!(web.asks(A), asks(true, false));
    assert_eq!(web.delete(A), ok(SAVED));
    site.mac.syncs();
    let v = site.stored().2;
    assert!(found(&v, A).is_none() && found(&site.mac.vault(), A).is_none());
    assert!(found(&v, KEY).is_some());
}

/// T10 with T09's proxy B: a delete whose end the page does not know is done
/// once a read shows it, to the bin and for good, and for the next question
/// alone: the entry in the bin is then like any other. (Part 2: `MSG-WEB-SAVED`
/// with no question and with no editor, then `MSG-WEB-DELETE-FOREVER-ASK`.)
#[test]
fn web04_t10_a_delete_with_an_open_end() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    for (n, forever) in [(A, false), (BINNED, true), (B, false)] {
        web.now += 60;
        assert_eq!(web.asks(n), asks(forever, false));
        web.ways.push_back(Way::Lost);
        web.reads.push_back(Read::NoAnswer);
        assert_eq!(web.delete(n), no("no answer"));
        // Delete or Edit: `delete_ask` comes first either way.
        assert_eq!(web.asks(n), ok(DONE));
    }
    assert_eq!(web.puts, 3);
    assert_eq!(web.asks(B), asks(true, false));
    let (version, _, v) = site.stored();
    assert_eq!(version, 4);
    assert!(found(&v, BINNED).is_none());
    // One that never arrived is asked again.
    assert_eq!(web.asks(REFERS), asks(false, false));
    web.ways.push_back(Way::Held);
    web.reads.push_back(Read::NoAnswer);
    assert_eq!(web.delete(REFERS), no("no answer"));
    assert_eq!(web.asks(REFERS), asks(false, false));
    web.now += 60;
    assert_eq!(web.delete(REFERS), ok(SAVED));
    assert_eq!(web.releases(), [412]);
}

/// T15, the part wasm decides: the answer to a `PUT` is lost and the server then
/// gives a copy under another password. The refused copy ends nothing: the
/// page's own file is still known when it comes, and nothing is sent twice; the
/// same for a delete for good. (Part 2: each row's message, here
/// `MSG-WEB-VAULT-OTHER-KEY` and then `MSG-WEB-MAYBE-SAVED` with no
/// `MSG-WEB-TRY-AGAIN`, and no lock.)
#[test]
fn web04_t15_a_refused_copy_ends_no_open_end() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    let file = Keys::new("demo-web-pass-2").save(&mut demo());
    for (n, change) in [(A, "edit"), (BINNED, "delete")] {
        web.now += 60;
        if change == "edit" {
            web.edits(n).unwrap();
        } else {
            assert_eq!(web.asks(n), asks(true, false));
        }
        let of = text(n);
        let mut change = vec![change, &of];
        if n == A {
            change.extend(["Notes", "typed"]);
        }
        let sent = web.puts;
        web.ways.push_back(Way::Lost);
        let copy = site.signed(90, &file, None);
        web.reads.push_back(Read::Gives(copy.clone()));
        assert_eq!(web.save(&change), no("WrongSecret"));
        web.reads.push_back(Read::Gives(copy));
        assert_eq!(web.save(&change), no("WrongSecret"));
        assert!(web.open_end);
        assert_eq!(web.save(&change), ok(SAVED));
        assert_eq!(web.puts, sent + 1);
    }
    let (version, _, v) = site.stored();
    assert_eq!(version, 3);
    assert_eq!(value(&v, A, "Notes"), "typed");
    assert!(found(&v, BINNED).is_none());
}

/// T18: Edit and Delete read first: no newer copy derives no key; a newer one
/// gives the editor the Mac's text; an entry the Mac deleted opens nothing, and
/// one it moved to the bin can only be deleted for good. (Part 2: the failed
/// reads, the list.)
#[test]
fn web04_t18_the_newest_copy_first() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    derived();
    web.edits(A).unwrap();
    assert_eq!(web.asks(A), asks(false, false));
    assert_eq!(derived(), 0);
    site.mac.sets(NOW + 60, A, "Notes", "of the Mac");
    site.mac.syncs();
    web.now += 120;
    let draft = web.edits(A).unwrap();
    let notes = draft["fields"].as_array().unwrap()[3]["text"].as_str();
    assert_eq!(notes, Some("of the Mac"));
    assert_eq!(web.edit(A, &["Notes", "typed"]), ok(SAVED));
    site.mac.syncs();
    site.mac.erases(NOW + 180, A);
    site.mac.deletes(NOW + 180, B);
    site.mac.syncs();
    web.now += 120;
    assert_eq!(web.edits(A).map(|_| ()), Err("Other".into()));
    assert_eq!(web.asks_again(A), no("Other"));
    assert_eq!(web.edits(B).map(|_| ()), Err("Other".into()));
    assert_eq!(web.asks(B), asks(true, false));
}

/// T19: the Mac deletes the entry that is open in the editor, or moves it to the
/// bin: the edit is not made. Nor is a new entry's once the Mac has taken it in
/// and deleted it. (Part 2: `MSG-WEB-ENTRY-GONE` with `MSG-WEB-NOT-SAVED`, and
/// the text still in the editor.)
#[test]
fn web04_t19_an_edit_of_an_entry_that_went() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    for (n, for_good) in [(A, true), (B, false)] {
        web.now += 60;
        web.edits(n).unwrap();
        site.mac.syncs();
        match for_good {
            true => site.mac.erases(web.now, n),
            false => site.mac.deletes(web.now, n),
        }
        site.mac.syncs();
        web.now += 60;
        let sent = web.puts;
        assert_eq!(web.edit(n, &["Notes", "typed"]), no("gone"));
        assert_eq!(web.puts, sent + 1);
        // The editor is still there: nothing was dropped.
        assert_eq!(web.edit(n, &["Notes", "typed"]), no("gone"));
    }
    for for_good in [true, false] {
        web.now += 60;
        web.news();
        web.ways.push_back(Way::Lost);
        web.reads.push_back(Read::NoAnswer);
        assert_eq!(web.add(WORK, "New", &[]), no("no answer"));
        site.mac.syncs();
        let of = site.mac.vault();
        let of = of.root.all_entries().find(|e| e.value("Title") == "New");
        let of = of.unwrap().uuid;
        web.now += 60;
        site.mac.change(web.now, |v, now| {
            for _ in 0..1 + usize::from(for_good) {
                recycle::delete_entries(v, &[of], now, |_, _| References::Skip).unwrap();
            }
        });
        site.mac.syncs();
        web.now += 60;
        assert_eq!(web.add(WORK, "New", &[]), no("gone"), "{for_good}");
    }
}

/// T19: a delete whose entry changed or moved since the question is asked again
/// and then deletes the entry as the Mac left it; one whose entry is already
/// where it would go ends as saved; one that would now break a reference is not
/// made. (Part 2: the question again with `MSG-WEB-DELETE-CHANGED`,
/// `MSG-WEB-SAVED-MERGED`, and `MSG-WEB-DELETE-REFERENCED` with no lock.)
#[test]
fn web04_t19_a_delete_and_the_mac_cross() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    for (n, moves) in [(A, false), (B, true)] {
        web.now += 60;
        assert_eq!(web.asks(n), asks(false, false));
        site.mac.syncs();
        match moves {
            true => site.mac.moves(web.now, n, WORK),
            false => site.mac.sets(web.now, n, "Notes", "of the Mac"),
        }
        site.mac.syncs();
        web.now += 60;
        assert_eq!(web.delete(n), no("ask"));
        assert_eq!(web.asks_again(n), asks(false, false));
        assert_eq!(web.delete(n), ok(SAVED));
        let (_, _, v) = site.stored();
        let (e, group) = found(&v, n).unwrap();
        assert_eq!(group, id(BIN));
        if moves {
            assert_eq!(e.previous_parent, Some(id(WORK)));
        } else {
            assert_eq!(e.value("Notes"), "of the Mac");
        }
    }

    web.now += 60;
    assert_eq!(web.asks(LINES), asks(false, false));
    site.mac.syncs();
    site.mac.erases(web.now, LINES);
    site.mac.syncs();
    web.now += 60;
    let sent = web.puts;
    assert_eq!(web.delete(LINES), ok(MERGED));
    assert_eq!(web.puts, sent + 1);

    web.now += 60;
    assert_eq!(web.asks(BINNED), asks(true, false));
    let reference = format!("{{REF:P@I:{}}}", text(BINNED).to_uppercase());
    site.mac.sets(web.now, REFERS, "Notes", &reference);
    site.mac.syncs();
    web.now += 60;
    assert_eq!(web.delete(BINNED), no("ask"));
    assert_eq!(web.asks_again(BINNED), asks(true, true));
    assert!(found(&site.stored().2, BINNED).is_some());
}

/// T20: the browser's clock is 2 minutes behind the Mac, which has just changed
/// the entries and moved one of them: an edit, a move to the bin and a delete
/// for good stand after the Mac's next run; so does the first move to a bin in
/// a vault the Mac has just made. (Part 2: nothing.)
#[test]
fn web04_t20_a_clock_that_is_behind() {
    let mut site = Site::new(demo());
    let mut web = Web::opens(&site);
    for n in [A, B, BINNED] {
        site.mac.sets(NOW + 120, n, "Notes", "of the Mac");
    }
    // A move of its own at the Mac's time, which the move to the bin follows.
    site.mac.moves(NOW + 120, B, WORK);
    site.mac.syncs();
    web.edits(A).unwrap();
    assert_eq!(web.edit(A, &["Notes", "typed"]), ok(SAVED));
    assert_eq!(web.asks(B), asks(false, false));
    assert_eq!(web.delete(B), ok(SAVED));
    assert_eq!(web.asks(BINNED), asks(true, false));
    assert_eq!(web.delete(BINNED), ok(SAVED));
    // The Mac's vault is the older one, under its own clock.
    site.mac.sets(NOW + 130, FULL, "Title", "of the Mac");
    site.mac.syncs();
    for v in [&site.stored().2, &site.mac.vault()] {
        assert_eq!(value(v, A, "Notes"), "typed");
        assert_eq!(found(v, B).unwrap().1, id(BIN));
        assert!(found(v, BINNED).is_none());
        assert_eq!(value(v, FULL, "Title"), "of the Mac");
    }

    let mut v = demo();
    recycle::delete_group(&mut v, id(BIN), at(NOW - DAY)).unwrap();
    assert!(recycle::bin_id(&v).is_none());
    v.meta.recycle_bin_changed = at(NOW + 120);
    let mut site = Site::new(v);
    let mut web = Web::opens(&site);
    assert_eq!(web.asks(A), asks(false, false));
    assert_eq!(web.delete(A), ok(SAVED));
    site.mac.sets(NOW + 130, B, "Notes", "of the Mac");
    site.mac.syncs();
    for v in [&site.stored().2, &site.mac.vault()] {
        let bin = recycle::bin_id(v).expect("the new bin is the bin");
        assert_eq!(found(v, A).unwrap().1, bin);
    }
}

/// T22, AT-L01's third case: the server gives the file before two saves under
/// the next number. The open vault keeps both saves, the read says that the copy
/// lost something, and the next save stores them again, also one with no input
/// changed; a move by the Mac is no such loss. A lower key derivation setting in
/// that file shows on the Mac. (Part 2: `MSG-WEB-WENT-BACK` from the read until
/// the save.)
#[test]
fn web04_t22_an_older_state_under_a_newer_number() {
    let mut v = demo();
    let argon = |memory_kib| Kdf::Argon2 {
        kind: Argon2Kind::Id,
        iterations: 1,
        memory_kib,
        lanes: 1,
    };
    v.encryption.kdf = argon(1_024);
    let mut weaker = v.duplicate();
    weaker.encryption.kdf = argon(512);
    let mut site = Site::new(v);
    let mut web = Web::opens(&site);
    let (_, first, _) = site.stored();
    for (n, notes) in [(A, "one"), (B, "two")] {
        web.now += 60;
        web.edits(n).unwrap();
        assert_eq!(web.edit(n, &["Notes", notes]), ok(SAVED));
    }
    site.mac.syncs();
    let weaker = Keys::new(MASTER).save(&mut weaker);
    for (file, typed, shown) in [
        (&first, &["Title", "Full two"][..], false),
        (&first, &[], false),
        (&weaker, &["Title", "Full three"], true),
    ] {
        site.takes(file);
        web.now += 60;
        web.edits(FULL).unwrap();
        assert!(web.lost, "{typed:?}");
        assert_eq!(value(web.vault(), A, "Notes"), "one");
        let sent = web.puts;
        assert_eq!(web.edit(FULL, typed), ok(SAVED), "{typed:?}");
        assert_eq!((web.puts, web.lost), (sent + 1, false));
        let (_, _, v) = site.stored();
        assert_eq!(value(&v, A, "Notes"), "one");
        assert_eq!(value(&v, B, "Notes"), "two");
        let title = value(&v, FULL, "Title").to_owned();
        assert_eq!(title, typed.last().copied().unwrap_or("Full two"));
        assert_whole(&v);
        let says = site.mac.syncs();
        let weaker = says.iter().any(|m| matches!(m, Message::Weaker(_)));
        assert_eq!(weaker, shown, "{says:?}");
    }
    site.mac.moves(web.now + 60, A, WORK);
    site.mac.syncs();
    web.now += 120;
    web.edits(A).unwrap();
    assert!(!web.lost);
}
