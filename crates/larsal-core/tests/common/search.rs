//! Demo vaults S1 and S2 of card FEA-01 and the card's clock: for
//! tests/fea01.rs, and for larsal-web's `jsc` run of the card's queries
//! (WEB-01 T12).

use super::at;
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_model::{Attachment, Entry, Field, Group, Switch, Time, Uuid, Vault};
use std::sync::Arc;

pub fn uid(b: u8) -> Uuid {
    Uuid([b; 16])
}

pub fn set(e: &mut Entry, name: &str, value: &str, protected: bool) {
    e.set_field(
        name.to_owned(),
        Field {
            value: SecretString::new(value.to_owned()),
            protected,
        },
    );
}

pub fn ent(
    b: u8,
    title: &str,
    user: &str,
    pw: &str,
    url: &str,
    notes: &str,
    tags: &[&str],
) -> Entry {
    let mut e = Entry::new(uid(b), at(2026, 1, 1, 0, 0, 0));
    set(&mut e, "Title", title, false);
    set(&mut e, "UserName", user, false);
    set(&mut e, "Password", pw, true);
    set(&mut e, "URL", url, false);
    set(&mut e, "Notes", notes, false);
    e.set_tags(tags.iter().map(|t| (*t).to_owned()).collect());
    e
}

pub fn group(b: u8, name: &str, searching: Switch) -> Group {
    let mut g = Group::new(uid(b), name.into(), at(2026, 1, 1, 0, 0, 0));
    g.searching = searching;
    g
}

/// Demo vault S1 of the card.
pub fn s1() -> Vault {
    let mut root = group(0x01, "Vault", Switch::Inherit);
    root.entries.push(ent(
        0x11,
        "GitHub",
        "alex@example.com",
        "Tr0ub4dor&3",
        "https://github.com/login",
        "Work account\nrecovery codes in safe",
        &["work", "dev"],
    ));
    root.entries.push(ent(
        0x12,
        "Gmail",
        "alex.personal",
        "hunter2",
        "https://mail.google.com",
        "",
        &["personal"],
    ));
    let mut banking = group(0x02, "Banking", Switch::Inherit);
    let mut e3 = ent(
        0x13,
        "Big Bank",
        "alex99",
        "hunter2",
        "https://bigbank.example",
        "PIN is not here",
        &[],
    );
    set(&mut e3, "Account No", "12345678", false);
    set(&mut e3, "Security answer", "blue whale", true);
    e3.attachments.push(Attachment {
        name: "statement.pdf".into(),
        data: Arc::new(SecretBytes::new(b"demo".to_vec())),
    });
    banking.entries.push(e3);
    let mut cards = group(0x03, "Cards", Switch::Inherit);
    let mut e4 = ent(
        0x14,
        "Visa Card",
        "",
        "4111-1111",
        "",
        "expires soon",
        &["finance"],
    );
    e4.times.expires = true;
    e4.times.expiry = at(2026, 1, 1, 0, 0, 0);
    cards.entries.push(e4);
    banking.groups.push(cards);
    let mut archive = group(0x04, "Archive", Switch::Off);
    archive.entries.push(ent(
        0x15,
        "Old GitHub",
        "alex",
        "oldpass",
        "https://github.com",
        "",
        &["work"],
    ));
    let mut bin = group(0x05, "Recycle Bin", Switch::Off);
    bin.entries.push(ent(
        0x16,
        "Deleted GitHub",
        "alex",
        "",
        "https://github.com/old",
        "",
        &[],
    ));
    let mut dev = group(0x06, "Dev & Ops", Switch::Inherit);
    let mut e7 = ent(
        0x17,
        "Build server",
        "{REF:U@I:11111111111111111111111111111111}",
        "s3rver!",
        "ssh://build.example:22",
        "Uses key",
        &["dev", "ops"],
    );
    set(
        &mut e7,
        "otp",
        "otpauth://totp/demo?secret=JBSWY3DPEHPK3PXP",
        true,
    );
    dev.entries.push(e7);
    root.groups.extend([banking, archive, bin, dev]);
    let mut v = Vault::new(root, at(2026, 1, 1, 0, 0, 0));
    v.meta.recycle_bin = Some(uid(0x05));
    v
}

/// Demo vault S2 of the card.
pub fn s2() -> Vault {
    let mut root = group(0x01, "Root", Switch::Inherit);
    let mut add = |b: u8, title: &str| {
        let e = ent(b, title, "", "", "", "", &[]);
        root.entries.push(e);
    };
    add(0x21, "Éclair Café");
    add(0x22, "trail\n");
    add(0x23, "Ref test");
    add(0x24, "Straße");
    add(0x25, "Soon");
    add(0x26, "Later");
    add(0x27, "Notes ref");
    add(0xab, "Hexy");
    add(0x29, "Emoji 🔑 key");
    add(0x2a, "c++ notes");
    for entry in &mut root.entries {
        match entry.uuid.0[0] {
            0x21 => set(entry, "UserName", "chef", false),
            0x22 => set(entry, "Notes", "hello\n", false),
            0x23 => {
                set(entry, "UserName", "{PASSWORD}", false);
                set(entry, "Password", "zebra42", true);
            }
            0x25 => {
                entry.times.expires = true;
                entry.times.expiry = at(2026, 10, 30, 12, 0, 0);
            }
            0x26 => {
                entry.times.expires = true;
                entry.times.expiry = at(2026, 11, 30, 12, 0, 0);
            }
            0x27 => set(entry, "Notes", "{TITLE}", false),
            0x2a => set(entry, "Notes", "-5 degrees", false),
            _ => {}
        }
    }
    Vault::new(root, at(2026, 1, 1, 0, 0, 0))
}

/// The card's clock.
pub fn now() -> Time {
    at(2026, 10, 25, 12, 0, 0)
}
