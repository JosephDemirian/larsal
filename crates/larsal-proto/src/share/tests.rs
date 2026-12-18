// Rust rule 4 exempts tests; clippy.toml has no test switch for this lint.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use larsal_crypto::pq::{identity_keypair, xwing_keypair};
use larsal_crypto::wrap_record::make;

fn key(b: u8) -> SecretBytes {
    SecretBytes::new(vec![b; 32])
}

/// SHR-01 T04 (SHR-01.5, ruling (3)): the key check of group 16 × 0x01,
/// vault 16 × 0x02, e = 3, F 32 × 0x04 equals the SHA-256 that Python's
/// hashlib computes over the CRY-04.2 field list the test script writes out
/// (proof/t04/t04_python.txt; `shasum -a 256` gives the same).
#[test]
fn shr01_t04_key_check_known_value() {
    let check = key_check(
        &Id::from_bytes([1; 16]),
        &Id::from_bytes([2; 16]),
        3,
        &key(4),
    )
    .unwrap();
    let hex: String = check.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "63540c85cf861b92114daf05c1b405bb4e957d0bab28763f418524f20cb5c0d5"
    );
    // The check is never the composite key SHA256(F) (SHR-01.5).
    assert_ne!(&check[..], sha256(&[key(4).expose()]).expose());
    // Each input changes it.
    for (g, v, e, f) in [(9, 2, 3, 4), (1, 9, 3, 4), (1, 2, 4, 4), (1, 2, 3, 9)] {
        let other = key_check(
            &Id::from_bytes([g; 16]),
            &Id::from_bytes([v; 16]),
            e,
            &key(f),
        );
        assert_ne!(other.unwrap(), check);
    }
    assert_eq!(
        key_check(
            &Id::from_bytes([1; 16]),
            &Id::from_bytes([2; 16]),
            3,
            &SecretBytes::new(vec![4; 31])
        ),
        Err(Error::Invalid("key"))
    );
}

/// SHR-01.9: the info names the purpose, the group, the vault, the epoch and
/// the member, each as its own field (CRY-04.2), so no two differ only in
/// where one field ends.
#[test]
fn shr01_9_wrap_info_fields() {
    let (g, v, m) = (
        Id::from_bytes([1; 16]),
        Id::from_bytes([2; 16]),
        Id::from_bytes([3; 16]),
    );
    let info = wrap_info(&g, &v, 2, &m).unwrap();
    let want = field_list(&[
        b"sync-wrap-info-v1",
        b"vault-key",
        &[1; 16],
        &[2; 16],
        &2u64.to_be_bytes(),
        &[3; 16],
    ])
    .unwrap();
    assert_eq!(info, want);
    assert_ne!(wrap_info(&g, &v, 3, &m).unwrap(), info);
    assert_ne!(wrap_info(&g, &m, 2, &v).unwrap(), info);
}

/// SHR-03.10: the shared upload's field list, and its label differs from
/// SYN-01.7's, so neither signature reads as the other (SHR-03 T16).
#[test]
fn shr03_10_upload_message_and_label() {
    let v = Id::from_bytes([2; 16]);
    let named = Named {
        group: Id::from_bytes([1; 16]),
        epoch: 3,
        head: (5, [7; 32]),
    };
    let m = upload_message(&v, 9, &[8; 32], &named).unwrap();
    let want = field_list(&[
        b"sync-share-upload-v1",
        &[2; 16],
        &9u64.to_be_bytes(),
        &[8; 32],
        &[1; 16],
        &3u64.to_be_bytes(),
        &5u64.to_be_bytes(),
        &[7; 32],
    ])
    .unwrap();
    assert_eq!(m, want);
    let personal = crate::account::upload_message(&v, 9, &[8; 32]).unwrap();
    assert_ne!(personal, m);
    assert!(!m.starts_with(&personal[..18]));
}

/// SHR-03.10, SYN-01.15: the two new headers read only their one form.
#[test]
fn shr03_10_epoch_and_head_headers() {
    assert_eq!(read_epoch(&[b"3"]), Some(3));
    assert_eq!(read_epoch(&[b"18446744073709551615"]), Some(u64::MAX));
    for bad in [
        &b"0"[..],
        b"03",
        b"+3",
        b"-3",
        b" 3",
        b"3 ",
        b"",
        b"x",
        b"18446744073709551616",
    ] {
        assert_eq!(read_epoch(&[bad]), None, "{bad:?}");
    }
    assert_eq!(read_epoch(&[]), None);
    assert_eq!(read_epoch(&[b"3", b"3"]), None);
    let head = (5u64, [0xab; 32]);
    let value = head_value(&head);
    assert_eq!(value, format!("5:{}", "ab".repeat(32)));
    assert_eq!(read_head(&[value.as_bytes()]), Some(head));
    for bad in [
        format!("5:{}", "AB".repeat(32)),
        format!("5:{}", "ab".repeat(31)),
        format!("5:{}0", "ab".repeat(32)),
        format!("05:{}", "ab".repeat(32)),
        format!("0:{}", "ab".repeat(32)),
        format!("5;{}", "ab".repeat(32)),
        format!(":{}", "ab".repeat(32)),
        format!("5:{}g", "ab".repeat(31) + "a"),
        "5".to_owned(),
    ] {
        assert_eq!(read_head(&[bad.as_bytes()]), None, "{bad}");
    }
    assert_eq!(read_head(&[value.as_bytes(), value.as_bytes()]), None);
}

/// SHR-01.12, SHR-01.17: the wraps reply round-trips; an item that does not
/// read is its own error; a reply over 4 MiB is refused before it is parsed,
/// one of exactly 4 MiB is read (LD-671).
#[test]
fn shr01_17_wraps_reply_and_its_4_mib_limit() {
    let (_, public) = xwing_keypair().unwrap();
    let (identity, _) = identity_keypair().unwrap();
    let record = make(&public, b"info", &[5; 32], [6; 16], &identity).unwrap();
    let v = Id::from_bytes([2; 16]);
    let body = wraps_reply(&[
        (v, 1, crate::wrap::to_json(&record)),
        (v, 2, b"{}".to_vec()),
    ]);
    let items = read_wraps(&body).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(
        items[0],
        Ok(WrapItem {
            vault_id: v,
            epoch: 1,
            wrap: Ok(record.clone())
        })
    );
    assert_eq!(
        items[1],
        Ok(WrapItem {
            vault_id: v,
            epoch: 2,
            wrap: Err(Error::Missing("suite"))
        })
    );
    let json = String::from_utf8(crate::wrap::to_json(&record)).unwrap();
    let no_epoch =
        format!("{{\"wraps\":[{{\"vault_id\":\"{v}\",\"epoch\":\"1\",\"wrap\":{json}}}]}}");
    assert!(read_wraps(no_epoch.as_bytes()).unwrap()[0].is_err());
    // Pad with spaces to exactly 4 MiB: read; one byte more: too large.
    let mut padded = body.clone();
    let end = padded.pop().unwrap();
    padded.resize(MAX_WRAPS_REPLY - 1, b' ');
    padded.push(end);
    assert_eq!(padded.len(), 4 * 1024 * 1024);
    assert_eq!(read_wraps(&padded).unwrap().len(), 2);
    let end = padded.pop().unwrap();
    padded.push(b' ');
    padded.push(end);
    assert_eq!(read_wraps(&padded), Err(Error::TooLarge));
    assert_eq!(read_wraps(b"{}"), Err(Error::Missing("wraps")));
}

#[test]
fn shr01_12_missing_reply_round_trip() {
    let items = [MissingItem {
        vault_id: Id::from_bytes([2; 16]),
        epoch: 1,
        member_id: Id::from_bytes([3; 16]),
    }];
    assert_eq!(read_missing(&missing_reply(&items)).unwrap(), items);
    assert_eq!(
        read_missing(b"{\"missing\":[{}]}"),
        Err(Error::Missing("vault_id"))
    );
}
