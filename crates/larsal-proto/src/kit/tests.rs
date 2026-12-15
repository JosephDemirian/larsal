//! E20-S7: the Recovery Kit's text as both callers read it (SYN-06.7,
//! SYN-06 T06 through larsal-sync's `Kit`). A demo secret only.

use super::*;

const ACCOUNT: AccountId = AccountId::from_bytes([0xa3; 16]);

fn kit() -> String {
    let secret = SecretBytes::new((0..32).collect());
    text("https://127.0.0.1:8443", &[0xab; 32], &ACCOUNT, &secret)
        .expose()
        .to_owned()
}

/// WEB-01.3, WEB-03.11 step 2: the `Server:` value comes back as written
/// beside its canonical address; labels, the account and the secret read in
/// either case, the secret with any spaces and hyphens.
#[test]
fn syn06_7_reads_its_own_text_and_gives_the_server_as_written() {
    let text = kit();
    let k = read(&text).unwrap();
    assert_eq!(k.server, "https://127.0.0.1:8443");
    assert_eq!(k.address, "https://127.0.0.1:8443");
    assert_eq!(k.pin, [0xab; 32]);
    assert_eq!(k.account, ACCOUNT);
    assert_eq!(k.secret.expose(), (0..32).collect::<Vec<u8>>());

    for (written, address) in [
        ("https://Sync.Example/", "https://sync.example:443"),
        ("https://sync.example:443", "https://sync.example:443"),
        ("https://LocalHost:8443", "https://localhost:8443"),
    ] {
        let typed = text.replace("https://127.0.0.1:8443", written);
        let k = read(&typed).unwrap();
        assert_eq!((k.server, k.address.as_str()), (written, address));
    }
    let lower = text.to_ascii_lowercase().replace('-', " ");
    assert_eq!(read(&lower).unwrap().secret.expose(), k.secret.expose());
}

/// SYN-06.7: each of the five lines once, format 1, the one canonical form
/// of the secret; anything else does not read.
#[test]
fn syn06_7_refuses_a_text_that_is_not_one_whole_kit() {
    let text = kit();
    for at in 1..6 {
        let without: String = text
            .lines()
            .enumerate()
            .filter(|(i, _)| *i != at)
            .map(|(_, l)| format!("{l}\n"))
            .collect();
        assert!(read(&without).is_none(), "line {at} missing");
        let line = text.lines().nth(at).unwrap();
        assert!(
            read(&format!("{text}{line}\n")).is_none(),
            "line {at} twice"
        );
    }
    // 32 bytes are 51 characters and one bit: the last character is `A` or
    // `Q`, its 4 unused bits zero.
    let secret = text.trim_end().strip_suffix('Q').unwrap();
    let bad = [
        text.replace("Format: 1", "Format: 2"),
        text.replace("https://", "http://"),
        text.replace("ABABABAB", "ABABABA"),
        text.replace("a3a3", "a3"),
        format!("{secret}R\n"),
        format!("{secret}QA\n"),
        format!("{secret}\n"),
        String::new(),
    ];
    for (i, b) in bad.iter().enumerate() {
        assert!(read(b).is_none(), "case {i}");
    }
}
