//! The gate of SHR-02.11 wherever a run reads the list, each step of
//! SHR-03.12's check of a downloaded version on its own, SHR-01.3's header,
//! and what a run says and waits for (SYN-03.7, SYN-03.10).
use super::*;

/// A version B must not open. B holds X's true keys (an earlier compare); the
/// server gave A other keys for X, so A signed X's `add` with them: the entry
/// blocks G on B (SHR-02.11). The version is signed with those other keys.
/// With `hidden` the server holds the entry back from the read at the start
/// of B's run and gives it when SHR-03.12 step 2 asks.
fn swapped_keys(net: &Net, a: &Mem, b: &mut Mem, hidden: bool) {
    let x = member(net, "e18s3-x");
    let pin = (
        x.keys().identity_public_key().to_vec(),
        x.keys().kem_public_key().to_vec(),
    );
    b.pins.0.insert(x.id, pin);
    let fake = AccountKeys::new().unwrap();
    let e = add_k(&a.g.state, &a.id, &x.id, &fake, Role::Member, 9);
    let e = sign(e, a.keys()).unwrap();
    let body = with_entry(a, &a.opener(), "the server's");
    if hidden {
        hide_entries(b);
    }
    let path = path_of(&a.gid(), b.g.state.seq() + 1);
    b.serve("GET", &path, json_reply(&reply_of(&[&e], head_of(&e))));
    let named = Named {
        group: a.gid(),
        epoch: 1,
        head: head_of(&e),
    };
    let v = a.vid();
    let reply = version_reply((&x.id, &fake), &v, 2, &body, &named);
    b.serve("GET", &vpath(&v), reply);
}

/// SHR-02.11, AT-L17: "After each verified entry, Larsal compares the pins":
/// the gate is asked again after the list read inside the check. The entry
/// that blocks G on B comes with that very read: the version is not opened,
/// nothing of it is merged into B's unsent edit and nothing of B's goes up.
#[test]
fn shr02_11_a_group_blocked_inside_a_run_opens_and_sends_nothing() {
    let net = Net::new();
    for unsent in [false, true] {
        let mut ms = fam(&net, 2);
        let (a, b) = two(&mut ms);
        if unsent {
            edit(b, "B's unsent edit");
        }
        swapped_keys(&net, a, b, true);
        let before = kept(b);
        let r = b.run();
        assert!(b.queue.lock().unwrap().is_empty(), "the version came");
        refused_with(&r, Message::GroupBadList);
        assert_eq!(b.g.status, Status::Blocked);
        assert!(kept(b) == before, "{unsent}: a version was opened");
        assert_eq!(b.count("PUT", &vpath(&b.vid())), 0, "{unsent}");
    }
}

/// SHR-02.9 and SHR-02.11: in a group that is blocked, by an entry or a pin
/// met at the start of the run or before it, or that stopped after a fork,
/// the run opens no version and no wrap and wraps and uploads nothing: B asks
/// for none of them, though B holds no key, a wrap and a version wait, and B
/// has an edit of its own. After a fork it asks for nothing at all.
#[test]
fn shr02_11_a_stopped_group_asks_for_no_version_and_no_wrap() {
    let net = Net::new();
    for (stop, status, message) in [
        ("an entry", Status::Blocked, Message::GroupBadList),
        ("a pin", Status::Blocked, Message::GroupBadList),
        ("a fork", Status::Error, Message::GroupFork),
    ] {
        let mut ms = fam(&net, 2);
        let (a, b) = two(&mut ms);
        let g = a.gid();
        edit(a, "A's");
        synced(&a.run());
        edit(b, "B's");
        match stop {
            "an entry" => swapped_keys(&net, a, b, false),
            "a pin" => {
                let other = AccountKeys::new().unwrap();
                let pin = (
                    other.identity_public_key().to_vec(),
                    other.kem_public_key().to_vec(),
                );
                b.pins.0.insert(a.id, pin);
            }
            _ => b.g.status = Status::Error,
        }
        let before = kept(b);
        b.keep.items.remove(&b.label(1)).unwrap();
        let asked = |b: &Mem| {
            (
                b.under(&wraps_path(&g)),
                b.under(&vpath(&b.vid())),
                b.under(&format!("{}/{g}/vaults", routes::GROUPS)),
            )
        };
        let (first, all) = (asked(b), b.proxy.requests().len());
        refused_with(&b.run(), message);
        assert_eq!((b.g.status, asked(b)), (status, first), "{stop}");
        assert!(b.key(1).is_none(), "{stop}: a wrap was opened");
        if status == Status::Error {
            assert_eq!(b.proxy.requests().len(), all, "{stop}");
        }
        assert!((b.file(), b.sh.clone()) == (before.0, before.2), "{stop}");
    }
}

/// SHR-02.14, SHR-01.16: "The head only moves forward", also on a Mac whose
/// copy of the group is lost (its groups file is gone) or older than its
/// state, which names head 3. The server shows B the list as it was before the
/// rotate (`MSG-GROUP-ROLLBACK`), then one it made itself under A's id, with
/// B's own key and consent and its own key for V (`MSG-GROUP-BAD-LIST`). B
/// takes neither, keeps nothing of them, also when the server goes away
/// halfway, asks for no wrap and no version and sends nothing: B's edit would
/// go up under a key a removed member, or the server, has. A fork still stops
/// the group for good. The honest list is taken and the edit goes up.
#[test]
fn shr02_14_a_list_without_the_head_b_named_is_not_taken() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    let older = b.g.clone();
    next_epoch(a, None);
    edit(a, "A's");
    synced(&a.run());
    synced(&b.run());
    assert_eq!((older.state.seq(), b.sh.head.0, b.sh.epoch), (2, 3, 2));
    edit(b, "B's");
    let list = a.c.call(Method::Get, &path_of(&g, 1), &[], LIMIT).unwrap();
    let honest = read_entries(&list.body).unwrap().entries;
    let honest: Vec<Entry> = honest.into_iter().map(Result::unwrap).collect();
    let server = AccountKeys::new().unwrap();
    let mut made = Vec::new();
    let mut s = State::new(g);
    for n in 0..3 {
        let e = match n {
            0 => create_k(g, &a.id, &server, v, 1),
            1 => add_k(&s, &a.id, &b.id, b.keys(), Role::Member, 1),
            _ => rotate_v(&s, &a.id, v, 2),
        };
        let e = sign(e, &server).unwrap();
        s.accept(&e, &Family).unwrap();
        made.push(e);
    }
    let mut fork = honest[2].clone();
    fork.prev = [9; HASH];
    let fork = sign(fork, a.keys()).unwrap();
    let lost = Group::new(&b.c.base, g);
    let shown = |entries: &[Entry], head: &Entry| {
        let entries: Vec<&Entry> = entries.iter().collect();
        json_reply(&reply_of(&entries, head_of(head)))
    };
    let before = kept(b);
    let asked = |b: &Mem| (b.under(&wraps_path(&g)), b.under(routes::VAULTS));
    let first = asked(b);
    for (what, copy, reply, message, status) in [
        (
            "an older list",
            &lost,
            shown(&honest[..2], &honest[1]),
            Message::GroupRollback,
            Status::Refused,
        ),
        (
            "nothing new",
            &older,
            shown(&[], &honest[1]),
            Message::GroupRollback,
            Status::Refused,
        ),
        (
            "another list",
            &lost,
            shown(&made, &made[2]),
            Message::GroupBadList,
            Status::Refused,
        ),
        (
            "a fork",
            &older,
            shown(std::slice::from_ref(&fork), &fork),
            Message::GroupFork,
            Status::Error,
        ),
    ] {
        (b.g, b.pins) = (copy.clone(), Pins::default());
        b.serve("GET", &path_of(&g, copy.state.seq() + 1), reply);
        refused_with(&b.run(), message);
        assert!(b.queue.lock().unwrap().is_empty(), "{what}: not asked for");
        assert_eq!((&b.g.state, b.g.status), (&copy.state, status), "{what}");
        assert!(b.pins.0.is_empty(), "{what}: its keys are pinned");
        assert_eq!(asked(b), first, "{what}");
        assert!(kept(b) == before, "{what}");
    }
    let all = b.proxy.requests().len();
    refused_with(&b.run(), Message::GroupFork);
    assert_eq!((b.g.status, b.proxy.requests().len()), (Status::Error, all));
    b.g = lost.clone();
    b.serve("GET", &path_of(&g, 1), shown(&made[..2], &made[2]));
    b.serve("GET", &path_of(&g, 3), Response::new(503, b""));
    assert_eq!(b.run().status, Some(crate::sync::Status::Offline));
    assert!(b.queue.lock().unwrap().is_empty(), "not asked for");
    assert!(b.g == lost && b.pins.0.is_empty(), "half of another list");
    synced(&b.run());
    synced(&a.run());
    assert_eq!(a.titles(), ["A's", "B's"]);
}

/// SHR-03.12 on a Mac, one step at a time with everything else right: step 5
/// (an epoch the named head does not have: the old one or a next one at the
/// current head, the new one at an old head), step 1 (each header left out,
/// malformed or given twice), step 2 (the signature over another version
/// number or other bytes), step 6 (the named head goes down, with the epoch
/// and without it) and step 7 (an older number, the last number with other
/// bytes, the honest version 1 again). Each is refused and moves nothing.
#[test]
fn shr03_12_each_step_alone_refuses_and_moves_nothing() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (a, b, c) = three(&mut ms);
    let (g, v, c_id) = (a.gid(), a.vid(), c.id);
    let f1 = a.key(1).unwrap();
    let first = a.c.get(&v, 0).unwrap();
    // B holds version 1 of epoch 1; V's epoch is 2 since head 4.
    let f2 = next_epoch(a, None);
    synced(&a.run());
    synced(&b.run());
    assert_eq!((b.sh.epoch, b.g.state.seq()), (1, 4));
    let at = |m: &Mem, seq| (seq, m.g.state.hash_at(seq).unwrap());
    let head = at(b, 4);
    let named = |epoch, head| Named {
        group: g,
        epoch,
        head,
    };
    let under1 = with_entry(a, &f1, "planted");
    let under2 = with_entry(a, &f2, "planted");
    for (what, body, names) in [
        ("the old epoch at the new head", &under1, named(1, head)),
        ("epoch 3 at the new head", &under2, named(3, head)),
        ("epoch 2 at the old head", &under2, named(2, at(b, 3))),
    ] {
        let reply = version_reply(a.me(), &v, 2, body, &names);
        refuses(b, &format!("step 5, {what}"), reply);
    }
    let good = version_reply(a.me(), &v, 2, &under2, &named(2, head));
    let names = [
        "upload-signer",
        "upload-signature",
        "upload-epoch",
        "upload-list-head",
    ];
    for name in names {
        let mut r = good.clone();
        r.headers.retain(|(n, _)| n != name);
        refuses(b, &format!("step 1, no {name}"), r);
    }
    for name in &names[1..] {
        let mut r = good.clone();
        let line = r.headers.iter().find(|(n, _)| n == name).unwrap().clone();
        r.headers.push(line);
        refuses(b, &format!("step 1, {name} twice"), r);
    }
    let value = wire::head_value(&head);
    for (name, value) in [
        ("upload-epoch", "02".to_owned()),
        ("upload-epoch", "+2".to_owned()),
        ("upload-epoch", "18446744073709551618".to_owned()),
        ("upload-list-head", value.to_uppercase()),
        ("upload-list-head", value.replace(':', "::")),
        ("upload-list-head", format!("{value}0")),
        ("upload-signer", a.id.to_string().to_uppercase()),
    ] {
        let mut r = good.clone();
        for h in &mut r.headers {
            if h.0 == name {
                h.1.clone_from(&value);
            }
        }
        if r.headers != good.headers {
            refuses(b, &format!("step 1, {name}: {value}"), r);
        }
    }
    let mut r = good.clone();
    for h in &mut r.headers {
        if h.0 == "etag" {
            h.1 = routes::etag(3);
        }
    }
    refuses(b, "step 2, another version number", r);
    let mut r = good;
    r.body.clone_from(&under1);
    refuses(b, "step 2, other bytes", r);
    // B takes version 2 (epoch 2, head 4), then version 3 at head 5.
    edit(a, "A at head 4");
    synced(&a.run());
    synced(&b.run());
    append_m(a, &|s, me| role_u(s, me, c_id, Role::Organizer));
    edit(a, "A at head 5");
    synced(&a.run());
    synced(&b.run());
    assert_eq!((b.sh.link.highest, b.sh.epoch, b.sh.head.0), (3, 2, 5));
    for (what, version, body, names) in [
        ("step 6, epoch 1 at head 3", 4, &under1, named(1, at(b, 3))),
        ("step 6, epoch 2 at head 4", 4, &under2, named(2, at(b, 4))),
        ("step 7, an older number", 2, &under2, named(2, at(b, 5))),
        ("step 7, other bytes", 3, &under2, named(2, at(b, 5))),
    ] {
        refuses(b, what, version_reply(a.me(), &v, version, body, &names));
    }
    let names = named(first.epoch.unwrap(), first.head.unwrap());
    let signature = first.signature.unwrap();
    for version in [1, 4] {
        let reply = signed_reply(&a.id, version, &first.body, &signature, &names);
        refuses(b, &format!("the first version as {version}"), reply);
    }
    synced(&b.run());
}

/// SHR-03.12 step 5's state at the named head is replayed from the entries
/// this Mac holds, each by its hash: A signed two entries 4 (the answer to
/// the first was lost), the rotate that moved V to epoch 2 and a `role` that
/// left it at 1. For a version of epoch 1 that names head 4 the server gives
/// the `role` in the rotate's place: refused, and nothing moves.
#[test]
fn shr03_12_step_5_a_replay_with_another_entry_is_refused() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (a, b, c) = three(&mut ms);
    let (g, v, c_id) = (a.gid(), a.vid(), c.id);
    let sibling = role_u(&a.g.state, &a.id, c_id, Role::Organizer);
    let sibling = sign(sibling, a.keys()).unwrap();
    next_epoch(a, None);
    append_m(a, &|s, me| role_u(s, me, c_id, Role::Organizer));
    synced(&b.run());
    assert_eq!((b.g.state.seq(), b.sh.epoch), (5, 1));
    let named = Named {
        group: g,
        epoch: 1,
        head: (4, b.g.state.hash_at(4).unwrap()),
    };
    let reply = version_reply(a.me(), &v, 2, &b.file(), &named);
    refuses(b, "the entries the server holds", reply.clone());
    let path = path_of(&g, 1);
    let list = a.c.call(Method::Get, &path, &[], LIMIT).unwrap();
    let mut entries = read_entries(&list.body).unwrap().entries;
    entries.truncate(3);
    let mut entries: Vec<Entry> = entries.into_iter().map(Result::unwrap).collect();
    entries.push(sibling);
    let all: Vec<&Entry> = entries.iter().collect();
    let replay = json_reply(&reply_of(&all, b.g.state.head()));
    b.serve("GET", &path, replay);
    let reads = b.count("GET", &path);
    refuses(b, "another entry 4", reply);
    assert_eq!(b.count("GET", &path), reads + 1, "the replay was not read");
}

/// SHR-03.11 with SHR-01 T22's store, from B's Mac, each PUT over version 1
/// with everything else right and signed by B: an old head, a head of the
/// right `seq` with another hash, a head above the server's, and the right
/// head with another epoch than V's get 412, whoever signed them (step 4
/// comes before step 5); another member's signature and one over another
/// group's id, 403; each of the three headers left out, 400;
/// `If-None-Match: *` for a vault the store holds, 412. None of them is
/// stored; the right one is (200).
#[test]
fn shr03_11_the_servers_write_check_stores_nothing_it_refuses() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (a, b, c) = three(&mut ms);
    let (g, v, c_id) = (a.gid(), a.vid(), c.id);
    append_m(a, &|s, me| role_u(s, me, c_id, Role::Organizer));
    assert_eq!(b.c.update(&mut b.g, &mut b.pins).unwrap(), Updated::Done);
    let head = b.g.state.head();
    let old = (3, b.g.state.hash_at(3).unwrap());
    let body = with_entry(b, &b.opener(), "B's");
    let named = |group, epoch, head| Named { group, epoch, head };
    let signed = |by: &Mem, n: &Named| {
        let message = wire::upload_message(&v, 2, &hash(&body), n).unwrap();
        let signature = pq::composite_sign(by.keys().identity_private_key(), &message).unwrap();
        base64::encode(Form::Url, &signature)
    };
    let right = named(g, 1, head);
    for (what, names, want) in [
        ("an old head", named(g, 1, old), 412),
        ("another hash", named(g, 1, (head.0, [9; HASH])), 412),
        ("a head above", named(g, 1, (head.0 + 1, head.1)), 412),
        ("another epoch", named(g, 2, head), 412),
        (
            "another group",
            named(Id::from_bytes([0x55; 16]), 1, head),
            403,
        ),
    ] {
        for signature in [signed(b, &names), signed(a, &names)] {
            let r = put_raw(b, &v, &body, 1, &names, &signature);
            assert_eq!(r.status, want, "{what}");
        }
    }
    let signature = signed(a, &right);
    let r = put_raw(b, &v, &body, 1, &right, &signature);
    assert_eq!(r.status, 403, "A's signature");
    let signature = signed(b, &right);
    let value = wire::head_value(&head);
    let all = [
        ("upload-epoch", "1"),
        ("upload-list-head", value.as_str()),
        (UPLOAD_SIGNATURE, signature.as_str()),
    ];
    let put = Method::Put(&body);
    for skip in all {
        let mut h = vec![("if-match", "\"1\"")];
        h.extend(all.into_iter().filter(|x| *x != skip));
        let r = b.c.call(put, &vpath(&v), &h, LIMIT).unwrap();
        assert_eq!(r.status, 400, "no {}", skip.0);
    }
    let mut h = vec![("if-none-match", "*")];
    h.extend(all);
    let r = b.c.call(put, &vpath(&v), &h, LIMIT).unwrap();
    assert_eq!(r.status, 412, "version 1 again");
    let now = a.c.get(&v, 0).unwrap();
    assert_eq!((now.version, &now.body), (Some(1), &a.file()), "stored");
    let r = put_raw(b, &v, &body, 1, &right, &signature);
    assert_eq!((r.status, r.version), (200, Some(2)));
    synced(&a.run());
    assert_eq!(a.titles(), ["B's"]);
}

/// SHR-03.12 step 1 with the epoch unchanged since the last version B took,
/// so no later step could tell that `Upload-Epoch` was missing. The same
/// reply with its four headers is taken.
#[test]
fn shr03_12_step_1_a_missing_header_is_never_the_last_value() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let v = a.vid();
    let named = Named {
        group: a.gid(),
        epoch: 1,
        head: b.g.state.head(),
    };
    let body = with_entry(a, &a.opener(), "planted");
    let good = version_reply(a.me(), &v, 2, &body, &named);
    for name in [
        "upload-signer",
        "upload-signature",
        "upload-epoch",
        "upload-list-head",
    ] {
        let mut r = good.clone();
        r.headers.retain(|(n, _)| n != name);
        refuses(b, &format!("no {name}"), r);
    }
    b.serve("GET", &vpath(&v), good);
    synced(&b.run());
    assert_eq!(b.titles(), ["planted"]);
}

/// SHR-03.12 step 6's epoch half on its own: B's state says it accepted a
/// version of epoch 2 at head 3; a version of epoch 1 at that same head,
/// right in every other step, is refused.
#[test]
fn shr03_12_step_6_an_epoch_below_the_last_accepted_is_refused() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let v = a.vid();
    let head = b.g.state.head();
    let named = Named {
        group: a.gid(),
        epoch: 1,
        head,
    };
    let body = with_entry(a, &a.opener(), "planted");
    let reply = version_reply(a.me(), &v, 2, &body, &named);
    (b.sh.epoch, b.sh.head) = (2, head);
    refuses(b, "epoch 1 after 2", reply.clone());
    b.sh.epoch = 1;
    b.serve("GET", &vpath(&v), reply);
    synced(&b.run());
}

/// SHR-01.3: "when they are not exactly the settings of SHR-01.2": the
/// version, the passes, the lanes, the memory and the kind, each alone in a
/// version that passes SHR-03.12: refused with no KDF run.
#[test]
fn shr01_3_each_kdf_setting_is_compared() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let v = a.vid();
    let body = a.file();
    let h = larsal_format::header::read_header(&body, &Limits::DEFAULT).unwrap();
    let KdfParams::Argon2 { salt, .. } = h.kdf.clone() else {
        panic!("not Argon2");
    };
    let with = |kind, iterations, memory_kib, lanes| {
        let kdf = KdfParams::Argon2 {
            kind,
            version: 0x13,
            iterations,
            memory_kib,
            lanes,
            salt: salt.clone(),
        };
        let mut bytes = larsal_format::header::write_header(
            h.minor,
            h.cipher,
            h.compression,
            &h.master_seed,
            &h.iv,
            &kdf,
            &h.public_custom_data,
        )
        .unwrap();
        bytes.extend_from_slice(&body[h.len..]);
        bytes
    };
    assert!(with(Argon2Type::Id, 1, 1024, 1) == body, "the control");
    // The writer writes version 0x13 only, so 0x10 goes in by hand: the
    // settings map's `V` item (name length, name, value length, value).
    let item = [1, 0, 0, 0, b'V', 4, 0, 0, 0, 0x13, 0, 0, 0];
    let at = body.windows(item.len()).position(|w| w == item).unwrap();
    let mut old_version = body.clone();
    old_version[at + 9] = 0x10;
    let named = Named {
        group: a.gid(),
        epoch: 1,
        head: a.g.state.head(),
    };
    for (what, bytes) in [
        ("version 0x10", old_version),
        ("2 passes", with(Argon2Type::Id, 2, 1024, 1)),
        ("2 lanes", with(Argon2Type::Id, 1, 1024, 2)),
        ("2 MiB", with(Argon2Type::Id, 1, 2048, 1)),
        ("Argon2d", with(Argon2Type::D, 1, 1024, 1)),
    ] {
        assert!(bytes != body, "{what}");
        let reply = version_reply(b.me(), &v, 2, &bytes, &named);
        a.serve("GET", &vpath(&v), reply);
        let before = share::probe::kdf_runs();
        refused_with(&a.run(), Message::GroupBadVersion);
        assert_eq!(share::probe::kdf_runs(), before, "{what}: a KDF ran");
        assert_eq!(a.sh.link.highest, 1, "{what}");
    }
}

// --- What a run says and waits for ----------------------------------------------

/// SYN-03.10: a server that answers the list reads of SHR-03.12's steps 2
/// and 5 with a 5xx is away: the run is Offline, with no message and never
/// "a bad version". One that answers step 5's with a 429 is asked again after
/// its `Retry-After`, and the version is taken.
#[test]
fn syn03_10_a_server_away_during_the_check_is_offline() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let (g, b_id) = (a.gid(), b.id);
    let offline = |r: &Report| {
        assert_eq!(r.status, Some(crate::sync::Status::Offline), "{r:?}");
        assert!(r.messages.is_empty(), "{r:?}");
    };
    append_m(a, &|s, me| role_u(s, me, b_id, Role::Organizer));
    edit(a, "A after the role");
    synced(&a.run());
    let next = path_of(&g, b.g.state.seq() + 1);
    for status in [500, 503] {
        hide_entries(b);
        b.serve("GET", &next, Response::new(status, b""));
        offline(&b.run());
    }
    // Step 5: the version names an older head than B holds by now.
    append_m(a, &|s, me| role_u(s, me, b_id, Role::Member));
    for status in [500, 503] {
        b.serve("GET", &path_of(&g, 1), Response::new(status, b""));
        offline(&b.run());
    }
    let busy = Response::new(429, b"").with("retry-after", "7");
    b.serve("GET", &path_of(&g, 1), busy);
    synced(&b.run());
    assert_eq!(b.clock.waits(), [7_000]);
    assert_eq!(b.titles(), ["A after the role"]);
}

/// SYN-03.10: after a 429 to any request of a run (the list, the wraps, the
/// missing ones, the GET and the PUT of V; a wrap's PUT and DELETE: the next
/// test) it waits `Retry-After` on its clock and tries again, as a personal
/// vault's run.
#[test]
fn syn03_10_a_429_waits_and_tries_again() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let (g, v) = (a.gid(), vpath(&a.vid()));
    let list = path_of(&g, a.g.state.seq() + 1);
    let asked = [
        ("GET", list),
        ("GET", wraps_path(&g)),
        ("GET", format!("{}/missing", wraps_path(&g))),
        ("GET", v.clone()),
        ("PUT", v),
    ];
    let edits: Vec<String> = (0..asked.len()).map(|n| format!("edit {n}")).collect();
    for (n, (method, path)) in asked.iter().enumerate() {
        edit(a, &edits[n]);
        let busy = Response::new(429, b"").with("retry-after", "7");
        a.serve(method, path, busy);
        synced(&a.run());
        assert_eq!(a.clock.waits(), vec![7_000; n + 1], "{method} {path}");
    }
    synced(&b.run());
    assert_eq!(b.titles(), edits);
}

/// SYN-03.10 (R3-7): the same for the two writes of wraps, B's DELETE of one
/// that does not open and A's PUT of the one B misses then. A 429 is waited
/// out and asked again in the same run; a 5xx ends the run Offline, with no
/// message, and the next run asks again.
#[test]
fn syn03_10_r3_7_a_429_or_a_5xx_to_a_wraps_delete_or_put_is_a_failed_try() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    let path = wpath(&g, &v, 1, &b.id);
    let held = b.c.wraps(&g).unwrap();
    let mut junk = held[0].as_ref().unwrap().wrap.clone().unwrap();
    junk.ct[0] ^= 1;
    let body = wire::wraps_reply(&[(v, 1, to_json(&junk))]);
    let offline = |r: &Report| {
        assert_eq!(r.status, Some(crate::sync::Status::Offline), "{r:?}");
        assert!(r.messages.is_empty(), "{r:?}");
    };
    for status in [500, 503] {
        b.serve("GET", &wraps_path(&g), json_reply(&body));
        b.serve("DELETE", &path, Response::new(status, b""));
        offline(&b.run());
    }
    for _ in 0..2 {
        b.serve("GET", &wraps_path(&g), json_reply(&body));
    }
    let busy = || Response::new(429, b"").with("retry-after", "7");
    b.serve("DELETE", &path, busy());
    let r = b.run();
    assert_eq!(r.messages, [Message::GroupBadKey], "{r:?}");
    assert_eq!(b.clock.waits(), [7_000]);
    assert_eq!(replies(b, "DELETE", &path), [500, 503, 429, 204]);
    let puts = replies(a, "PUT", &path).len();
    a.serve("PUT", &path, Response::new(503, b""));
    offline(&a.run());
    a.serve("PUT", &path, busy());
    synced(&a.run());
    assert_eq!(a.clock.waits(), [7_000]);
    assert_eq!(replies(a, "PUT", &path)[puts..], [503, 429, 204]);
    assert_eq!(b.c.wraps(&g).unwrap().len(), 1);
}

/// SYN-03.10 (SYN-03 T20) for a shared vault: the server has V no more (404
/// to a Mac that took a version of it): `MSG-SYNC-GONE`, B's file, edit and
/// link stay, and no version 1 goes up in its place. A 304 to a Mac that
/// holds no version yet, so it named none, is no answer: `MSG-SYNC-ERROR`.
#[test]
fn syn03_10_a_vault_the_server_has_no_more_is_gone() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let mut c = member(&net, "e18s3-first");
    let (a, b) = two(&mut ms);
    let v = vpath(&a.vid());
    edit(b, "B's");
    let before = kept(b);
    b.serve("GET", &v, Response::new(404, b""));
    refused_with(&b.run(), Message::Gone);
    assert!(kept(b) == before);
    assert_eq!(b.count("PUT", &v), 0);
    add(a, &c, Role::Member, 2);
    synced(&a.run());
    join(&mut c);
    let before = c.sh.clone();
    c.serve("GET", &v, Response::new(304, b""));
    refused_with(&c.run(), Message::Error);
    assert_eq!(c.sh, before);
    synced(&b.run());
    synced(&c.run());
    assert_eq!(c.titles(), ["B's"]);
}

/// SHR-01.13: "this Mac holds no `F_e` for that epoch: it reads its wraps and
/// opens them". A's rotate, wrap and version 2 come between B's read of the
/// list and its read of V: the check reads the new entries, so the wraps are
/// read again and the version opens in the same run.
#[test]
fn shr01_13_a_wrap_that_came_with_the_new_entries_is_used() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    next_epoch(a, None);
    edit(a, "A at epoch 2");
    synced(&a.run());
    hide_entries(b);
    let reads = b.count("GET", &wraps_path(&b.gid()));
    synced(&b.run());
    assert_eq!((b.sh.epoch, b.titles()), (2, vec!["A at epoch 2".into()]));
    assert_eq!(b.count("GET", &wraps_path(&b.gid())), reads + 2);
}

/// SYN-03.3 and SYN-03.7's last line: the link's kept values (the newest
/// change time among them) follow each version this Mac uploads or accepts.
#[test]
fn syn03_7_the_links_kept_values_follow_each_version() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let mut last = (a.sh.link.seen, b.sh.link.seen);
    assert_ne!(last.0.newest, Time::default(), "A's first version");
    for n in 1..=2 {
        edit_with(a, |v| v.meta.name_changed = in_seconds(60 * n));
        synced(&a.run());
        synced(&b.run());
        let seen = (a.sh.link.seen, b.sh.link.seen);
        assert!(seen.0.newest > last.0.newest, "{n}: A, which uploaded it");
        assert!(seen.1.newest > last.1.newest, "{n}: B, which took it");
        last = seen;
    }
}

/// The time `seconds` from now.
fn in_seconds(seconds: i64) -> Time {
    Time::from_unix(i64::try_from(now_seconds()).unwrap() + seconds).unwrap()
}

/// SYN-03.7, which SYN-03.5's last line keeps for a shared vault: A puts V
/// back as it was before its last edit (a backup) and uploads that. B, which
/// took the edit, says `MSG-SYNC-WENT-BACK`, keeps the edit and sends the
/// merge, so A has it again.
#[test]
fn syn03_7_a_version_that_went_back_is_said_and_heals() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let old = a.file();
    edit_with(a, |v| {
        add_titled(v, "A's edit");
        v.meta.name_changed = in_seconds(60);
    });
    synced(&a.run());
    synced(&b.run());
    std::fs::write(&a.sh.link.file, &old).unwrap();
    a.unlock();
    synced(&a.run());
    assert!(a.titles().is_empty());
    let r = b.run();
    assert!(matches!(r.status, Some(crate::sync::Status::Synced(_))));
    assert_eq!(r.messages, [Message::WentBack]);
    assert_eq!(
        (b.titles(), b.sh.link.highest),
        (vec!["A's edit".into()], 4)
    );
    synced(&a.run());
    assert_eq!(a.titles(), ["A's edit"]);
}

/// SYN-03.5 step 4: a PUT answered with a version that is not the next one
/// records nothing: `MSG-SYNC-ERROR`, and the edit goes up with the next run.
/// Only the file moved, before the PUT (SHR-01.14).
#[test]
fn syn03_5_step_4_a_put_answered_with_another_version_records_nothing() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let b = &mut ms[1];
    let v = b.vid();
    edit(b, "B's edit");
    let recorded = |m: &Mem| {
        let mut sh = m.sh.clone();
        sh.link.saved_sha = None;
        (sh, m.titles())
    };
    let before = recorded(b);
    for etag in [Some("\"1\""), Some("\"9\""), None] {
        let mut reply = Response::new(200, b"{}");
        if let Some(etag) = etag {
            reply = reply.with("etag", etag);
        }
        b.serve("PUT", &vpath(&v), reply);
        refused_with(&b.run(), Message::Error);
        assert!(recorded(b) == before, "{etag:?}");
    }
    synced(&b.run());
    assert_eq!(b.sh.link.highest, 2);
}

/// SYN-03.5 step 3: the merge is the server sync's (MOD-11): the open vault
/// is its source and the newer key change is taken without a question
/// (LD-264), which the command line tool's merge leaves.
#[test]
fn syn03_5_step_3_the_merge_is_the_server_syncs() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let later = in_seconds(60);
    edit_with(b, |v| v.meta.master_key_changed = later);
    edit(a, "A's edit");
    synced(&a.run());
    synced(&b.run());
    synced(&a.run());
    for m in [&*a, &*b] {
        let v = share::open(&m.file(), &m.opener()).unwrap();
        assert_eq!(v.meta.master_key_changed, later);
        assert_eq!(titles_of(&v), ["A's edit"]);
    }
}
