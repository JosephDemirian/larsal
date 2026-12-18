//! Wraps on a Mac (SHR-01.5, SHR-01.10 to SHR-01.13, SHR-03.4): which key
//! counts, who gets a wrap, which wrap is left alone, and what a reply of
//! junk or of doubles costs.
use super::*;

/// SHR-01.11: "in each sync run of a vault, a Mac whose account may manage it
/// reads the missing wraps": a Mac's first run of V too. D, an Organizer
/// whose Mac never took V, wraps `F_1` to B, who then opens V.
#[test]
fn shr01_11_a_first_run_heals_too() {
    let net = Net::new();
    let mut ms = fam(&net, 1);
    let mut d = member(&net, "e18s3-d");
    let mut b = member(&net, "e18s3-b");
    let a = &mut ms[0];
    let (g, v) = (a.gid(), a.vid());
    add(a, &d, Role::Organizer, 1);
    synced(&a.run());
    add(a, &b, Role::Member, 2);
    join(&mut d);
    join(&mut b);
    assert_eq!(d.sh.epoch, 0);
    synced(&d.run());
    assert_eq!(d.count("GET", &format!("{}/missing", wraps_path(&g))), 1);
    assert_eq!(replies(&d, "PUT", &wpath(&g, &v, 1, &b.id)), [204]);
    synced(&b.run());
    assert_eq!(b.titles(), a.titles());
}

/// SHR-01.11: a manager wraps only for "each reader listed whom its own
/// verified state also shows as a reader", for V and its current epoch. The
/// server's list names a stranger, a removed member, D, a reader too, only
/// for an older epoch, a later one and another vault, and B three times: B
/// gets one wrap, nobody else any.
#[test]
fn shr01_11_heal_wraps_once_and_only_to_readers_of_this_macs_list() {
    let net = Net::new();
    let mut ms = fam(&net, 4);
    let x = member(&net, "e18s3-x");
    let d_id = ms[3].id;
    let (a, b, c) = three(&mut ms);
    let (g, v, c_id) = (a.gid(), a.vid(), c.id);
    next_epoch(a, Some(c_id));
    synced(&a.run());
    let other = Id::from_bytes([0x66; 16]);
    let items: Vec<wire::MissingItem> = [
        (v, 2, x.id),
        (v, 2, c_id),
        (v, 1, d_id),
        (v, 3, d_id),
        (other, 2, d_id),
        (v, 2, b.id),
        (v, 2, b.id),
        (v, 2, b.id),
    ]
    .into_iter()
    .map(|(vault_id, epoch, member_id)| wire::MissingItem {
        vault_id,
        epoch,
        member_id,
    })
    .collect();
    let path = format!("{}/missing", wraps_path(&g));
    a.serve("GET", &path, json_reply(&wire::missing_reply(&items)));
    let puts = |a: &Mem| -> Vec<String> {
        a.proxy
            .requests()
            .iter()
            .filter(|q| q.method == "PUT" && q.path.contains("/wraps/"))
            .map(|q| q.path.clone())
            .collect()
    };
    let before = puts(a).len();
    synced(&a.run());
    assert_eq!(puts(a).split_off(before), [wpath(&g, &v, 2, &b.id)]);
}

/// SHR-02.9, SHR-02.11: a stopped group's Mac wraps no key, whoever calls.
#[test]
fn shr02_11_a_stopped_group_wraps_nothing() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    assert_eq!(b.c.delete_wrap(&g, (&v, 1), &b.id).unwrap(), 204);
    let asked = a.proxy.requests().len();
    for status in [Status::Blocked, Status::Error, Status::Refused] {
        a.g.status = status;
        assert_eq!(a.c.heal(&a.g, &v, &a.keep), Ok(0), "{status:?}");
    }
    assert_eq!(a.proxy.requests().len(), asked);
    a.g.status = Status::InUse;
    assert_eq!(a.c.heal(&a.g, &v, &a.keep), Ok(1));
}

/// SHR-01.12, SHR-01.13: the server keeps one wrap per vault, epoch and
/// reader, so a reply that names one path 120 times with junk costs one
/// DELETE. The key this Mac holds stays and V goes on.
#[test]
fn shr01_13_a_junk_wraps_reply_costs_one_delete() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let b = &mut ms[1];
    let (g, v) = (b.gid(), b.vid());
    let item = format!("{{\"vault_id\":\"{v}\",\"epoch\":1,\"wrap\":0}}");
    let body = format!("{{\"wraps\":[{}]}}", vec![item; 120].join(","));
    b.serve("GET", &wraps_path(&g), json_reply(body.as_bytes()));
    let r = b.run();
    assert_eq!(r.messages, [Message::GroupBadKey], "{r:?}");
    assert_eq!(replies(b, "DELETE", &wpath(&g, &v, 1, &b.id)), [204]);
    assert!(b.key(1).is_some());
}

/// SHR-01.12, SHR-01.13: a server keeps the wraps of a vault's current and
/// previous epoch, so a Mac judges no others. With V at epoch 3 a junk wrap
/// of epoch 2 or 3 is shown and deleted; one of epoch 1 or 4 is neither.
#[test]
fn shr01_12_only_wraps_of_the_current_and_the_previous_epoch_are_judged() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    next_epoch(a, None);
    next_epoch(a, None);
    synced(&a.run());
    synced(&b.run());
    for (epoch, judged) in [(1, false), (2, true), (3, true), (4, false)] {
        let item = format!("{{\"vault_id\":\"{v}\",\"epoch\":{epoch},\"wrap\":0}}");
        let body = format!("{{\"wraps\":[{item}]}}");
        b.serve("GET", &wraps_path(&g), json_reply(body.as_bytes()));
        let r = b.run();
        assert_eq!(
            r.messages == [Message::GroupBadKey],
            judged,
            "{epoch}: {r:?}"
        );
        let deletes = b.count("DELETE", &wpath(&g, &v, epoch, &b.id));
        assert_eq!(deletes, usize::from(judged), "{epoch}");
    }
}

/// SHR-03.4 with SHR-01.17: 100 vaults of two epochs give an account at most
/// 200 wraps, so a Mac asks no more of a reply: A's honest wrap as the 200th
/// item gives B its key, as the 201st it is not looked at.
#[test]
fn shr03_4_no_wraps_reply_asks_for_more_than_200() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let g = a.gid();
    let stored = b.c.call(Method::Get, &wraps_path(&g), &[], LIMIT).unwrap();
    let text = String::from_utf8(stored.body).unwrap();
    let honest = text
        .strip_prefix("{\"wraps\":[")
        .and_then(|t| t.strip_suffix("]}"))
        .unwrap();
    let elsewhere = Id::from_bytes([0x66; 16]);
    let junk = format!("{{\"vault_id\":\"{elsewhere}\",\"epoch\":1,\"wrap\":0}}");
    for (before, given) in [(200, false), (199, true)] {
        b.keep.items.remove(&b.label(1)).unwrap();
        let mut items = vec![junk.as_str(); before];
        items.push(honest);
        let body = format!("{{\"wraps\":[{}]}}", items.join(","));
        b.serve("GET", &wraps_path(&g), json_reply(body.as_bytes()));
        synced(&b.run());
        assert_eq!(b.key(1).is_some(), given, "{before} before it");
        b.keep.items.put(&b.label(1), &a.key(1).unwrap()).unwrap();
    }
}

/// SHR-01.5, SHR-01.10: "A key is the key of (V, e) only when its check
/// equals the one in the verified list". B, an Organizer, kept a key it drew
/// for epoch 2 and lost that epoch to A's rotate. A's wrap of the key the
/// list names replaces it, and B takes A's version in the same run.
#[test]
fn shr01_5_the_key_the_list_names_replaces_another() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let b_id = b.id;
    append_m(a, &|s, me| role_u(s, me, b_id, Role::Organizer));
    synced(&b.run());
    let lost = random::bytes(32).unwrap();
    b.keep.items.put(&b.label(2), &lost).unwrap();
    let f2 = next_epoch(a, None);
    edit(a, "A at epoch 2");
    synced(&a.run());
    synced(&b.run());
    assert_eq!(b.key(2).unwrap().expose(), f2.expose());
    assert_eq!((b.sh.epoch, b.titles()), (2, vec!["A at epoch 2".into()]));
}

/// SHR-01.5, SHR-01.14: the same with no wrap of the new epoch there yet.
/// B holds only the key the list does not name: B's own edit is not keyed by
/// it and not sent, nor wrapped for anybody (`MSG-GROUP-WAITING-KEY`); once
/// A's wrap is there it goes up under the key the list names.
#[test]
fn shr01_5_nothing_goes_up_under_a_key_the_list_does_not_name() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let (g, v, b_id) = (a.gid(), a.vid(), b.id);
    append_m(a, &|s, me| role_u(s, me, b_id, Role::Organizer));
    synced(&b.run());
    let lost = random::bytes(32).unwrap();
    b.keep.items.put(&b.label(2), &lost).unwrap();
    let f2 = next_epoch(a, None);
    edit(b, "B's edit");
    let before = kept(b);
    let sent = (
        b.count("PUT", &vpath(&v)),
        b.under(&wpath(&g, &v, 2, &a.id)),
    );
    refused_with(&b.run(), Message::GroupWaitingKey);
    assert!(kept(b) == before, "the file was keyed anew");
    let now = (
        b.count("PUT", &vpath(&v)),
        b.under(&wpath(&g, &v, 2, &a.id)),
    );
    assert_eq!(now, sent);
    synced(&a.run());
    synced(&b.run());
    let r = a.c.get(&v, 0).unwrap();
    assert_eq!((r.version, r.epoch), (Some(2), Some(2)));
    let there = share::open(&r.body, &f2).unwrap();
    assert_eq!(titles_of(&there), ["B's edit"]);
}

/// SHR-01.13, SHR-01.10: everybody is honest. A wrapped `F_1` to C, made B
/// an Organizer, and became a Member, or left. C holds `F_1` and its wrap
/// opens but for its signer's right: no message, no DELETE, the wrap stays.
/// One byte changed in it is still refused, shown and deleted, and so is the
/// untouched one on a Mac that does not hold the key.
#[test]
fn shr01_13_an_honest_change_of_organizer_raises_no_key_alarm() {
    let net = Net::new();
    for leaves in [false, true] {
        let mut ms = fam(&net, 3);
        let (a, b, c) = three(&mut ms);
        let (g, v) = (a.gid(), a.vid());
        let (a_id, b_id) = (a.id, b.id);
        append_m(a, &|s, me| role_u(s, me, b_id, Role::Organizer));
        synced(&b.run());
        if leaves {
            append_m(a, &leave_u);
        } else {
            append_m(b, &|s, me| role_u(s, me, a_id, Role::Member));
        }
        let path = wpath(&g, &v, 1, &c.id);
        synced(&c.run());
        assert_eq!(c.count("DELETE", &path), 0, "{leaves}");
        let wraps = c.c.wraps(&g).unwrap();
        assert_eq!(wraps.len(), 1, "{leaves}");
        let mut changed = wraps[0].as_ref().unwrap().wrap.clone().unwrap();
        changed.ct[0] ^= 1;
        let body = wire::wraps_reply(&[(v, 1, to_json(&changed))]);
        c.serve("GET", &wraps_path(&g), json_reply(&body));
        let r = c.run();
        assert_eq!(r.messages, [Message::GroupBadKey], "{leaves}: {r:?}");
        assert_eq!(replies(c, "DELETE", &path), [204], "{leaves}");
        let whole = wraps[0].as_ref().unwrap().wrap.as_ref().unwrap();
        let body = wire::wraps_reply(&[(v, 1, to_json(whole))]);
        c.serve("GET", &wraps_path(&g), json_reply(&body));
        let f1 = c.key(1).unwrap();
        c.keep.items.remove(&c.label(1)).unwrap();
        let r = c.run();
        assert!(
            r.messages.contains(&Message::GroupBadKey),
            "{leaves}: {r:?}"
        );
        assert_eq!(replies(c, "DELETE", &path).len(), 2, "{leaves}");
        assert!(c.key(1).is_none(), "{leaves}: its key was taken");
        c.keep.items.put(&c.label(1), &f1).unwrap();
    }
}
