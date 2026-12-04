//! E9-S1's key reading, with demo keys made by `ssh-keygen` in
//! `CARGO_TARGET_TMPDIR`. Test names carry the case IDs of spec INT-06
//! (T-numbers) or the rule. E24-S3a (LD-385): the tests of Larsal as a client
//! of the system agent went with that client; the tests of Larsal's own
//! agent are in `own_agent.rs`.

mod common;

use common::*;
use larsal_sshagent::messages::Names;
use larsal_sshagent::{Error, SshKey};
use std::time::{Duration, Instant};

// ------------------------------------------------------------------ keys

#[test]
fn t14_size_limits_before_parsing() {
    let big = vec![b'a'; 1_048_577];
    assert_eq!(SshKey::read(&big).unwrap_err(), Error::TooLarge);
    assert_eq!(SshKey::read(b"").unwrap_err(), Error::Empty);
    let names = Names {
        name: "id_big",
        ..Names::default()
    };
    assert_eq!(
        Error::TooLarge.message(&names),
        "id_big is over 1 MiB, so it can't be an SSH key."
    );
}

#[test]
fn t16_old_forms_dsa_and_text_are_refused() {
    let k = keys();
    assert_eq!(SshKey::read(&k.bytes("kp")).unwrap_err(), Error::OldFormat);
    assert_eq!(SshKey::read(&k.bytes("k8")).unwrap_err(), Error::OldFormat);
    let putty = b"PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n";
    assert_eq!(SshKey::read(putty).unwrap_err(), Error::OldFormat);
    assert_eq!(SshKey::read(&dsa_key()).unwrap_err(), Error::Dsa);
    assert_eq!(
        SshKey::read(b"just some notes\n").unwrap_err(),
        Error::NotAKey
    );
    let names = Names {
        name: "id_rsa",
        file: "/tmp/id_rsa",
        ..Names::default()
    };
    assert_eq!(
        Error::OldFormat.message(&names),
        "id_rsa uses an older key format. Convert a copy with \"ssh-keygen -p -f /tmp/id_rsa\", then use the converted file."
    );
}

#[test]
fn t17_type_names_and_fingerprints() {
    let k = keys();
    for (file, label) in [
        ("k1", "ED25519"),
        ("k2", "ECDSA"),
        ("kr", "RSA 3072"),
        ("k384", "ECDSA P-384"),
        ("k521", "ECDSA P-521"),
    ] {
        let key = k.key(file);
        assert_eq!(key.type_label(), label);
        // INT-06.7: the fingerprint `ssh-keygen -l` prints.
        let out = tool("ssh-keygen", &k.0)
            .args(["-l", "-E", "sha256", "-f"])
            .arg(k.path(&format!("{file}.pub")))
            .output()
            .unwrap();
        let line = String::from_utf8(out.stdout).unwrap();
        assert_eq!(line.split(' ').nth(1), Some(key.fingerprint()), "{file}");
    }
    assert_eq!(
        SshKey::read(&sk_ed25519()).unwrap().type_label(),
        "ED25519-SK"
    );
    assert_eq!(SshKey::read(&sk_ecdsa()).unwrap().type_label(), "ECDSA-SK");
}

#[test]
fn t18_protected_key_shows_public_parts_without_passphrase() {
    let key = keys().key("k1e");
    assert!(key.is_encrypted());
    assert_eq!(key.type_label(), "ED25519");
    assert_eq!(key.fingerprint(), K1_FINGERPRINT);
    assert_eq!(key.comment(), None);
    assert_eq!(key.public_line(), K1_PUBLIC);
    let plain = SshKey::read(K1.as_bytes()).unwrap();
    assert_eq!(plain.public_line(), format!("{K1_PUBLIC} demo@app"));
    assert_eq!(plain.public_blob(), key.public_blob());
}

#[test]
fn t21_empty_and_wrong_passphrase() {
    let key = keys().key("k1e");
    let t0 = Instant::now();
    assert_eq!(key.unlock(&pass("")).unwrap_err(), Error::NoPassphrase);
    assert!(t0.elapsed() < Duration::from_millis(50), "no KDF ran");
    assert_eq!(
        key.unlock(&pass("wrong-pass")).unwrap_err(),
        Error::WrongPassphrase
    );
}

#[test]
fn t22_rounds_over_1000_refused_before_any_work() {
    let key = keys().key("k1big");
    let t0 = Instant::now();
    let err = key.unlock(&pass(PASS)).unwrap_err();
    assert!(
        t0.elapsed() < Duration::from_millis(50),
        "{:?}",
        t0.elapsed()
    );
    assert_eq!(err, Error::TooManyRounds(1001));
    let names = Names {
        file: "/tmp/k",
        ..Names::default()
    };
    assert!(
        err.message(&names)
            .contains("uses 1001 rounds; Larsal allows at most 1,000")
    );
}

#[test]
fn int06_9_ciphers_ssh_keygen_offers() {
    let k = keys();
    let plain = k1_unlocked();
    for file in ["k1e", "k1gcm", "k1chacha", "k1cbc"] {
        let unlocked = k.key(file).unlock(&pass(PASS)).unwrap();
        assert_eq!(unlocked.fields(), plain.fields(), "{file}");
        assert_eq!(unlocked.comment(), "demo@app");
    }
    assert_eq!(
        k.key("k13des").unlock(&pass(PASS)).unwrap_err(),
        Error::Unsupported("3des-cbc".into())
    );
}
