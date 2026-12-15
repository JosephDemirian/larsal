//! E20-S8b: the demo vault of the browse page's checks (WEB-01 T11, T15 and
//! T26), for the unit tests of `ops::browse` and the `jsc` fixtures. It
//! holds what must not leave wasm: passkeys P1 and P2 (card INT-04), one-time
//! password settings of each form and each error state, an SSH key entry
//! with its attachments (card INT-06), hidden titles and user names, an old
//! password in the history; and text that tries to get one out: references,
//! placeholders, names close to a hidden one, markup. Demo data only.
#![allow(dead_code)]

use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_model::{Attachment, Entry, Field, Group, Icon, Time, Uuid, Vault};
use std::sync::Arc;

/// 2026-10-25T12:00:00Z, FEA-01's clock: the day Berlin's summer time ends.
pub const NOW: i64 = 1_792_929_600;

/// RFC 6238's and RFC 4226's SHA-1 secret (`12345678901234567890`).
pub const OTP_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
/// The password of the entry [`SSH`], which other entries refer to.
pub const SSH_PASSWORD: &str = "demo-ssh-pass";

pub const P1: u8 = 0x31;
pub const P2: u8 = 0x32;
pub const FOREIGN: u8 = 0x33;
pub const OTP: u8 = 0x34;
pub const STEAM: u8 = 0x35;
pub const HOTP: u8 = 0x36;
pub const BAD_KEY: u8 = 0x37;
pub const BAD_STEP: u8 = 0x38;
pub const BAD_DIGITS: u8 = 0x39;
pub const SSH: u8 = 0x3a;
pub const MARKUP: u8 = 0x3b;
pub const REFS: u8 = 0x3c;
pub const HIDDEN: u8 = 0x3d;
pub const NAMES: u8 = 0x3e;
pub const BINNED: u8 = 0x3f;

const K1: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFO0mBiERh5J1d0+Z
GtQqZRub8OxZ2f2ES/PiR8GdzBmhRANCAAS6B148QyqG2wZnYQS6trlr6Z5GLMH8
QrizCy9u7t9LQw48eo88I5vZRshTQUzcJGCcuQ5FKOfhfj447uQxVgK7
-----END PRIVATE KEY-----
";
const K2: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJz4DANKB5wE/aun9YNvMxcb01J08p7XHSBBA11G5GlI
-----END PRIVATE KEY-----
";
const SSH_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAXBQ6tk+9cBEQnipP+gWQhhyC3TUJgLfuhlQjm1wPZhgAAAJCFFnN8hRZz
fAAAAAtzc2gtZWQyNTUxOQAAACAXBQ6tk+9cBEQnipP+gWQhhyC3TUJgLfuhlQjm1wPZhg
AAAEBFcbeDr4WGNkaX3X0F79RKibjugiw6qJhq2wgi7SoGGRcFDq2T71wERCeKk/6BZCGH
ILdNQmAt+6GVCObXA9mGAAAACGRlbW9AYXBwAQIDBAU=
-----END OPENSSH PRIVATE KEY-----
";
/// The passkey user name other apps write (INT-04.4) and the name of the SSH
/// settings attachment (INT-06.2), as bytes (the name rule).
pub const FOREIGN_USER: [u8; 21] = [
    0x4B, 0x50, 0x58, 0x43, 0x5F, 0x50, 0x41, 0x53, 0x53, 0x4B, 0x45, 0x59, 0x5F, 0x55, 0x53, 0x45,
    0x52, 0x4E, 0x41, 0x4D, 0x45,
];
pub const SSH_SETTINGS: [u8; 17] = [
    0x4B, 0x65, 0x65, 0x41, 0x67, 0x65, 0x6E, 0x74, 0x2E, 0x73, 0x65, 0x74, 0x74, 0x69, 0x6E, 0x67,
    0x73,
];

pub fn uuid(n: u8) -> Uuid {
    Uuid([n; 16])
}

pub fn time(unix: i64) -> Time {
    Time::from_unix(unix).unwrap()
}

pub fn field(value: &str, protected: bool) -> Field {
    Field {
        value: SecretString::new(value.to_owned()),
        protected,
    }
}

/// An entry with title and user name, and `rest` as `(name, value,
/// protected)`.
fn entry(n: u8, title: &str, user: &str, rest: &[(&str, &str, bool)]) -> Entry {
    let mut e = Entry::new(uuid(n), time(NOW - 86_400));
    e.times.last_modification = time(NOW - 3_600);
    e.set_field("Title".into(), field(title, false));
    e.set_field("UserName".into(), field(user, false));
    for (name, value, protected) in rest {
        e.set_field((*name).to_owned(), field(value, *protected));
    }
    e
}

fn attachment(name: &str, data: &str) -> Attachment {
    Attachment {
        name: name.to_owned(),
        data: Arc::new(SecretBytes::new(data.as_bytes().to_vec())),
    }
}

pub fn vault() -> Vault {
    let foreign = String::from_utf8(FOREIGN_USER.to_vec()).unwrap();
    let otp = format!("otpauth://totp/Demo:demo-user?secret={OTP_SECRET}");
    let steam = format!("otpauth://totp/Demo?secret={OTP_SECRET}&encoder=steam");
    let hotp = format!("otpauth://hotp/Demo?secret={OTP_SECRET}&counter=1");
    let passkey = |rp, user, id, handle, key| {
        [
            ("KPEX_PASSKEY_RELYING_PARTY", rp, false),
            ("KPEX_PASSKEY_USERNAME", user, false),
            ("KPEX_PASSKEY_CREDENTIAL_ID", id, true),
            ("KPEX_PASSKEY_USER_HANDLE", handle, true),
            ("KPEX_PASSKEY_PRIVATE_KEY_PEM", key, true),
        ]
    };

    let mut p1 = entry(
        P1,
        "Example (Passkey)",
        "alice",
        &passkey(
            "example.com",
            "alice",
            "oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3uLm6u7y9vr8",
            "ZGVtby11c2VyLTE",
            K1,
        ),
    );
    p1.set_field("URL".into(), field("https://example.com", false));
    p1.set_field("KPEX_PASSKEY_FLAG_BE".into(), field("1", false));
    p1.set_field("KPEX_PASSKEY_FLAG_BS".into(), field("1", false));
    p1.set_tags(vec!["Passkey".into(), "Favorite".into()]);
    let p2 = entry(
        P2,
        "Shop (Passkey)",
        "bob",
        &passkey(
            "shop.example",
            "bob",
            "wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t8",
            "ZGVtby11c2VyLTI",
            K2,
        ),
    );
    let mut other = entry(FOREIGN, "Foreign user name", "carol", &[]);
    other.set_field(
        "KPEX_PASSKEY_RELYING_PARTY".into(),
        field("a.example", false),
    );
    other.set_field("KPEX_PASSKEY_USERNAME".into(), field("carol", false));
    other.set_field(foreign, field("carol-elsewhere", false));

    let mut code = entry(OTP, "One-time code", "demo-user", &[("otp", &otp, true)]);
    code.set_field("Password".into(), field("demo-otp-entry-pass", true));
    code.icon = Icon::Standard(12);
    code.times.expires = true;
    code.times.expiry = time(NOW - 60);
    let in_four = |length, period| {
        [
            ("TimeOtp-Secret-Base32", OTP_SECRET, true),
            ("TimeOtp-Length", length, false),
            ("TimeOtp-Period", period, false),
        ]
    };
    let codes = [
        entry(STEAM, "Steam code", "", &[("otp", &steam, true)]),
        entry(HOTP, "Counter code", "", &[("otp", &hotp, true)]),
        entry(BAD_KEY, "Bad key", "", &[("otp", "key=ABC", true)]),
        entry(BAD_STEP, "Bad step", "", &in_four("6", "0")),
        entry(BAD_DIGITS, "Bad digits", "", &in_four("0", "30")),
    ];

    let mut ssh = entry(
        SSH,
        "SSH key",
        "demo",
        &[
            ("Password", SSH_PASSWORD, true),
            ("Host", "demo.example", false),
        ],
    );
    ssh.icon = Icon::Custom(uuid(0x99));
    let mut old = ssh.duplicate(false);
    old.set_field("Password".into(), field("demo-old-ssh-pass", true));
    ssh.history.push(old);
    ssh.attachments.push(attachment("id_demo", SSH_KEY));
    ssh.attachments.push(attachment(
        std::str::from_utf8(&SSH_SETTINGS).unwrap(),
        "<EntrySettings><AllowUseOfSshKey>true</AllowUseOfSshKey></EntrySettings>",
    ));

    let markup = entry(
        MARKUP,
        "<img src=x onerror=alert(1)>",
        "\"><script>",
        &[
            ("URL", "javascript:alert(1)", false),
            ("Notes", "line 1\nline 2 \u{2028}\u{7f}\u{1F511}", false),
            ("<b>name</b>", "", false),
        ],
    );

    let of = |what: &str, n: u8| format!("{{REF:{what}@I:{}}}", format!("{n:02X}").repeat(16));
    let loud = format!("{{T-CONV:/{}/Upper/}}", of("P", SSH));
    let mut refs = entry(
        REFS,
        &format!("to {}", of("P", SSH)),
        &of("P", SSH),
        &[
            (
                "URL",
                &format!("https://example.com/{}", of("U", SSH)),
                false,
            ),
            ("Notes", "{PASSWORD} {TOTP}", false),
            ("Password", &loud, true),
            ("Code", "{TOTP}", true),
            ("Day", "{DT_SIMPLE}", true),
            ("Folder", "{DB_DIR}|", true),
            ("Key", "{S:otp}{S:KPEX_PASSKEY_PRIVATE_KEY_PEM}|", true),
            ("Loop", "{S:Loop}", true),
            ("otp", &otp, true),
        ],
    );
    refs.set_tags(vec!["refs".into()]);

    // Both by the fields' own flag; the vault's flag is a test's own.
    let mut hidden = entry(HIDDEN, "", "", &[("URL", "https://hidden.example", true)]);
    hidden.set_field("Title".into(), field("demo-hidden-title", true));
    hidden.set_field("UserName".into(), field("demo-hidden-user", true));

    // Names that are close to a hidden or an offered one.
    let names = entry(
        NAMES,
        "Names",
        "dana",
        &[
            ("password", "lower-case-name", false),
            ("Password ", "space-after-name", true),
            (" otp", "space-before-name", true),
            ("kpex_passkey_private_key_pem", "lower-case-key", true),
            ("Empty", "", true),
        ],
    );
    let binned = entry(
        BINNED,
        "Deleted",
        "erin",
        &[("Password", "demo-binned-pass", true)],
    );

    let mut root = Group::new(uuid(1), "Vault".into(), time(NOW - 86_400));
    root.entries.extend([p1, p2, other]);
    let mut work = Group::new(uuid(2), "Work".into(), time(NOW - 86_400));
    work.icon = Icon::Standard(1);
    work.entries.push(code);
    work.entries.extend(codes);
    let mut deep = Group::new(uuid(3), "Servers".into(), time(NOW - 86_400));
    deep.entries.extend([ssh, markup, refs, hidden, names]);
    work.groups.push(deep);
    let mut bin = Group::new(uuid(4), "Recycle Bin".into(), time(NOW - 86_400));
    bin.entries.push(binned);
    root.groups.extend([work, bin]);
    let mut v = Vault::new(root, time(NOW - 86_400));
    v.meta.recycle_bin = Some(uuid(4));
    v.meta.name = "Browse demo".into();
    v
}
