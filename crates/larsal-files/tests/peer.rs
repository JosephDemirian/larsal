//! FIL-01-T01, FIL-03-T18, story check 2: files made by the published reference
//! command line tool open here, and Larsal's open in it, in both modes. CRY-05-T23,
//! FIL-01-T23 (E25-S4), in two checks of their own: the same both ways for age's
//! hybrid recipient, binary and armored from the tool, binary from Larsal (its only
//! write form). A default run
//! shows the check as ignored, with its reason. A set path always runs, so a mistyped
//! one fails.
//!
//! Point `LARSAL_AGE_TOOL` at the binary of a private copy of the tool, by its whole
//! path, with `age-keygen` and `age-plugin-batchpass` from the same archive beside it.
//! The tool is never installed and never committed. The demo keys are fixed here.
//! The passphrase route needs no terminal: `-j batchpass` is the tool's own plugin
//! route, and it takes the passphrase from `AGE_PASSPHRASE`. The test puts the tool's
//! folder on the tool's `PATH` for that and clears the rest of its environment.
//! This test starts a process because that is what a peer check is: no product code
//! ever starts one.

mod common;

use common::open_all;
use larsal_crypto::secret::SecretString;
use larsal_files::{Error, Identities, Lock, Recipient, Unlock, encrypt_stream};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

const ID: &str = "AGE-SECRET-KEY-1QYPQXPQ9QCRSSZG2PVXQ6RS0ZQG3YYC5Z5TPWXQERGD3C8G7RUSQGPQYEE";
const RECIPIENT: &str = "age1q73he0q5yzfu3d64msd3p6rvksnrwjk3d2598mgtmlqt9wrdr37q2vrn72";
const PHRASE: &str = "demo passphrase for the peer check";
/// A hybrid demo key, made once with the tool's `age-keygen -pq` (E25-S4).
const PQ_ID: &str = "AGE-SECRET-KEY-PQ-1AN9RMTF6X8HZWEKJCW88E002R667LR663JCKAJGHQSLTQEF0PTCQATEAR8";

/// A line of the run's record, on a stream the test harness does not capture.
fn say(line: &str) {
    std::io::stderr()
        .write_all(format!("peer: {line}\n").as_bytes())
        .unwrap();
}

fn demo_payloads() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("empty", Vec::new()),
        ("binary", (0..=255u8).cycle().take(70_000).collect()),
        ("image-like", b"\xFF\xD8\xFF\xE1Exif\0\0demo".repeat(5000)),
        ("exact chunk", vec![0x5A; 65_536]),
    ]
}

fn command(tool: &Path, args: &[&str], dir: &Path, phrase: Option<&str>) -> Command {
    let mut command = Command::new(tool);
    command
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", tool.parent().unwrap());
    if let Some(phrase) = phrase {
        command.env("AGE_PASSPHRASE", phrase);
    }
    command
}

fn run(tool: &Path, args: &[&str], dir: &Path, phrase: Option<&str>) {
    let status = command(tool, args, dir, phrase).status().unwrap();
    assert!(status.success(), "the tool failed on {args:?}");
}

/// The SHA-256 of `bytes`, for the run's record.
fn sum(bytes: &[u8]) -> String {
    larsal_crypto::hash::sha256(&[bytes])
        .expose()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn seal(plain: &[u8], lock: &Lock<'_>) -> Vec<u8> {
    let mut sealed = Vec::new();
    encrypt_stream(&mut &*plain, &mut sealed, lock, &mut |_, _| true).unwrap();
    sealed
}

#[test]
#[ignore = "needs LARSAL_AGE_TOOL, a private copy of the published tool with age-keygen and age-plugin-batchpass beside it, never committed; story check 2 is shown only by that run; tests/peer.rs says how"]
fn fil01_t01_fil03_t18_files_open_both_ways_with_the_reference_tool() {
    let tool = std::env::var_os("LARSAL_AGE_TOOL").expect("LARSAL_AGE_TOOL is not set");
    both_ways(Path::new(&tool), "asked");
}

#[test]
fn fil03_t18_a_set_tool_path_runs_or_fails_loudly() {
    if let Some(tool) = std::env::var_os("LARSAL_AGE_TOOL") {
        both_ways(Path::new(&tool), "set");
    }
}

#[test]
#[ignore = "needs LARSAL_AGE_TOOL, as the check above; CRY-05-T23 is shown only by that run; tests/peer.rs says how"]
fn cry05_t23_fil01_t23_hybrid_files_open_both_ways_with_the_reference_tool() {
    let tool = std::env::var_os("LARSAL_AGE_TOOL").expect("LARSAL_AGE_TOOL is not set");
    hybrid_run(Path::new(&tool), "hybrid-asked");
}

#[test]
fn cry05_t23_a_set_tool_path_runs_the_hybrid_check_or_fails_loudly() {
    if let Some(tool) = std::env::var_os("LARSAL_AGE_TOOL") {
        hybrid_run(Path::new(&tool), "hybrid-set");
    }
}

/// The run's own folder, owner only, once the tool path is checked.
fn private_dir(tool: &Path, run_name: &str) -> std::path::PathBuf {
    assert!(tool.is_file(), "no tool at {}", tool.display());
    let dir = std::env::temp_dir().join(format!(
        "larsal-files-peer-{run_name}-{}",
        std::process::id()
    ));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

/// CRY-05-T23 in a folder of its own.
fn hybrid_run(tool: &Path, run_name: &str) {
    let dir = private_dir(tool, run_name);
    hybrid_both_ways(tool, &dir);
    fs::remove_dir_all(&dir).unwrap();
}

fn both_ways(tool: &Path, run_name: &str) {
    let dir = private_dir(tool, run_name);
    let key_file = dir.join("demo.key");
    fs::write(&key_file, format!("{ID}\n")).unwrap();
    let key_path = key_file.to_str().unwrap();
    let keys = Identities::single(&SecretString::from(ID)).unwrap();
    let to = [Recipient::parse(RECIPIENT).unwrap()];
    let phrase = SecretString::from(PHRASE);
    let by_phrase = Unlock::Passphrase(&phrase);

    for (name, plain) in demo_payloads() {
        let plain_path = dir.join(format!("{name}.plain"));
        fs::write(&plain_path, &plain).unwrap();
        let plain_text = plain_path.to_str().unwrap();

        for (form, extra) in [("binary", &[][..]), ("armor", &["--armor"][..])] {
            // The tool writes to a recipient; Larsal reads, binary and armor.
            let sealed = dir.join(format!("{name}.{form}.age"));
            let mut args = vec!["--encrypt", "--recipient", RECIPIENT];
            args.extend_from_slice(extra);
            args.extend_from_slice(&["-o", sealed.to_str().unwrap(), plain_text]);
            run(tool, &args, &dir, None);
            let opened = open_all(&fs::read(&sealed).unwrap(), &Unlock::Identities(&keys)).unwrap();
            assert_eq!(opened.expose(), &plain[..], "{name} {form} from the tool");

            // The tool writes under a passphrase; Larsal reads, binary and armor.
            let sealed = dir.join(format!("{name}.{form}.phrase.age"));
            let mut args = vec!["--encrypt", "-j", "batchpass"];
            args.extend_from_slice(extra);
            args.extend_from_slice(&["-o", sealed.to_str().unwrap(), plain_text]);
            run(tool, &args, &dir, Some(PHRASE));
            let opened = open_all(&fs::read(&sealed).unwrap(), &by_phrase).unwrap();
            assert_eq!(opened.expose(), &plain[..], "{name} {form} phrase, tool");
        }

        // Larsal writes to a recipient; the tool reads.
        let ours = dir.join(format!("{name}.larsal.age"));
        fs::write(&ours, seal(&plain, &Lock::Recipients(&to))).unwrap();
        let back = dir.join(format!("{name}.back"));
        let (ours_text, back_text) = (ours.to_str().unwrap(), back.to_str().unwrap());
        run(
            tool,
            &[
                "--decrypt",
                "--identity",
                key_path,
                "-o",
                back_text,
                ours_text,
            ],
            &dir,
            None,
        );
        assert_eq!(fs::read(&back).unwrap(), plain, "{name} to the tool");

        // Larsal writes under a passphrase, at the cost new files get; the tool reads.
        let ours = dir.join(format!("{name}.larsal.phrase.age"));
        fs::write(&ours, seal(&plain, &Lock::Passphrase(&phrase))).unwrap();
        let back = dir.join(format!("{name}.phrase.back"));
        let (ours_text, back_text) = (ours.to_str().unwrap(), back.to_str().unwrap());
        run(
            tool,
            &["--decrypt", "-j", "batchpass", "-o", back_text, ours_text],
            &dir,
            Some(PHRASE),
        );
        assert_eq!(
            fs::read(&back).unwrap(),
            plain,
            "{name} phrase, to the tool"
        );
    }

    two_recipients(tool, &dir, &keys, to[0].clone());
    key_files(tool, &dir);
    fs::remove_dir_all(&dir).unwrap();
}

/// CRY-05-T23: age's hybrid recipient, both ways, for every demo payload.
fn hybrid_both_ways(tool: &Path, dir: &Path) {
    let key_file = dir.join("demo-pq.key");
    fs::write(&key_file, format!("{PQ_ID}\n")).unwrap();
    let key_path = key_file.to_str().unwrap();
    // The tool's own text for the fixed key is the text Larsal writes for it.
    let text = public_of(tool, dir, &key_file);
    let recipient = Recipient::parse(&text).unwrap();
    assert!(recipient.is_hybrid());
    assert_eq!(
        recipient.to_text().unwrap(),
        text,
        "Larsal writes the tool's text"
    );
    say(&format!(
        "age-keygen -y demo-pq.key: {}... ({} characters, sha256 {})",
        &text[..20],
        text.len(),
        sum(text.as_bytes())
    ));
    let keys = Identities::single(&SecretString::from(PQ_ID)).unwrap();
    for (name, plain) in demo_payloads() {
        let plain_path = dir.join(format!("{name}.pq.plain"));
        fs::write(&plain_path, &plain).unwrap();
        for (form, extra) in [("binary", &[][..]), ("armor", &["--armor"][..])] {
            // The tool writes to the hybrid recipient; Larsal reads.
            let sealed = dir.join(format!("{name}.{form}.pq.age"));
            let mut args = vec!["--encrypt", "--recipient", text.as_str()];
            args.extend_from_slice(extra);
            args.extend_from_slice(&["-o", sealed.to_str().unwrap(), plain_path.to_str().unwrap()]);
            run(tool, &args, dir, None);
            let data = fs::read(&sealed).unwrap();
            let opened = open_all(&data, &Unlock::Identities(&keys)).unwrap();
            assert_eq!(
                opened.expose(),
                &plain[..],
                "{name} {form} from the tool, hybrid"
            );
            say(&format!(
                "age -e -r age1pq1... {extra:?} {name}: {} bytes; Larsal opened {} bytes, sha256 {}",
                data.len(),
                opened.len(),
                sum(opened.expose())
            ));
        }
        // Larsal writes to the hybrid recipient: one `mlkem768x25519` stanza; the
        // tool reads.
        let sealed = seal(&plain, &Lock::Recipients(std::slice::from_ref(&recipient)));
        let footer = sealed.windows(5).position(|w| w == b"\n--- ").unwrap();
        let head = &sealed[..footer];
        assert!(
            head.starts_with(b"age-encryption.org/v1\n-> mlkem768x25519 "),
            "{name}: the hybrid stanza first"
        );
        assert_eq!(
            head.windows(4).filter(|w| *w == b"\n-> ").count(),
            1,
            "and alone"
        );
        let ours = dir.join(format!("{name}.larsal.pq.age"));
        fs::write(&ours, &sealed).unwrap();
        let back = dir.join(format!("{name}.pq.back"));
        let (ours_text, back_text) = (ours.to_str().unwrap(), back.to_str().unwrap());
        run(
            tool,
            &[
                "--decrypt",
                "--identity",
                key_path,
                "-o",
                back_text,
                ours_text,
            ],
            dir,
            None,
        );
        assert_eq!(
            fs::read(&back).unwrap(),
            plain,
            "{name} to the tool, hybrid"
        );
        say(&format!(
            "Larsal -> age -d -i demo-pq.key {name}: {} bytes; the tool wrote sha256 {}",
            sealed.len(),
            sum(&fs::read(&back).unwrap())
        ));
    }

    // A key the tool makes now, with `age-keygen -pq`: its key file and its
    // recipient read here, and two hybrid recipients open both ways.
    let fresh_key = dir.join("fresh-pq.key");
    let keygen = tool.with_file_name("age-keygen");
    run(
        &keygen,
        &["-pq", "-o", fresh_key.to_str().unwrap()],
        dir,
        None,
    );
    let fresh = Recipient::parse(&public_of(tool, dir, &fresh_key)).unwrap();
    assert!(fresh.is_hybrid());
    let fresh_keys =
        Identities::read_key_file(&mut fs::File::open(&fresh_key).unwrap(), None).unwrap();
    let plain = b"demo for two hybrid recipients\n";
    let plain_path = dir.join("two.pq.plain");
    fs::write(&plain_path, plain).unwrap();
    let sealed = dir.join("two.tool.pq.age");
    run(
        tool,
        &[
            "--encrypt",
            "--recipient",
            &text,
            "--recipient",
            &fresh.to_text().unwrap(),
            "-o",
            sealed.to_str().unwrap(),
            plain_path.to_str().unwrap(),
        ],
        dir,
        None,
    );
    let data = fs::read(&sealed).unwrap();
    for each in [&keys, &fresh_keys] {
        let opened = open_all(&data, &Unlock::Identities(each)).unwrap();
        assert_eq!(
            opened.expose(),
            plain,
            "two hybrid recipients, from the tool"
        );
    }
    let ours = dir.join("two.larsal.pq.age");
    let both = [recipient.clone(), fresh];
    fs::write(&ours, seal(plain, &Lock::Recipients(&both))).unwrap();
    for (round, key) in [key_file.clone(), fresh_key].iter().enumerate() {
        let back = dir.join(format!("two.pq.back.{round}"));
        run(
            tool,
            &[
                "--decrypt",
                "--identity",
                key.to_str().unwrap(),
                "-o",
                back.to_str().unwrap(),
                ours.to_str().unwrap(),
            ],
            dir,
            None,
        );
        assert_eq!(
            fs::read(&back).unwrap(),
            plain,
            "two hybrid recipients, to the tool"
        );
    }
    say("two hybrid recipients, both ways: each key opens the file");

    // Larsal never mixes the two kinds (W-QS-07): nothing is written.
    let classical = Recipient::parse(RECIPIENT).unwrap();
    let mut out = Vec::new();
    assert_eq!(
        encrypt_stream(
            &mut &b"demo"[..],
            &mut out,
            &Lock::Recipients(&[recipient, classical]),
            &mut |_, _| true
        ),
        Err(Error::MixedRecipients)
    );
    assert!(out.is_empty());

    low_order_refused_both_ways(tool, dir, &text);
}

/// The seven low-order X25519 encodings of the unit tests (RFC 7748 section
/// 6.1's list and its non-canonical forms).
const LOW_ORDER: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

/// FIL-01.11: the demo key `text` with each low-order X25519 part, and the
/// key of 1,216 zero bytes. Larsal refuses each one when it is read; the tool
/// refuses the same text, with no file, and its words are recorded beside.
fn low_order_refused_both_ways(tool: &Path, dir: &Path, text: &str) {
    let good = larsal_crypto::bech32::decode_long(text).unwrap();
    let mut keys = vec![("1,216 zero bytes".to_string(), vec![0u8; good.len()])];
    for point in LOW_ORDER {
        let mut key = good.clone();
        let at = key.len() - 32;
        for (i, byte) in key[at..].iter_mut().enumerate() {
            *byte = u8::from_str_radix(&point[2 * i..2 * i + 2], 16).unwrap();
        }
        keys.push((format!("X25519 part {point}"), key));
    }
    let plain_path = dir.join("low.pq.plain");
    fs::write(&plain_path, b"demo").unwrap();
    for (what, key) in keys {
        let bad = larsal_crypto::bech32::encode_long_lower(&key).unwrap();
        assert_eq!(Recipient::parse(&bad), Err(Error::Recipient), "{what}");
        let sealed = dir.join("low.pq.age");
        let args = [
            "--encrypt",
            "--recipient",
            bad.as_str(),
            "-o",
            sealed.to_str().unwrap(),
            plain_path.to_str().unwrap(),
        ];
        let out = command(tool, &args, dir, None).output().unwrap();
        let written = fs::metadata(&sealed).is_ok_and(|m| m.len() > 0);
        let words = String::from_utf8_lossy(&out.stderr);
        say(&format!(
            "FIL-01.11 {what}: Larsal refuses it when read (MSG-FILE-RECIPIENT); the tool exits {:?}, file written {written}: {}",
            out.status.code(),
            words.lines().next().unwrap_or("")
        ));
        assert!(!out.status.success(), "the tool took {what}");
        assert!(!written, "the tool wrote a file for {what}");
        let _ = fs::remove_file(&sealed);
    }
}

/// The recipient text the tool's key maker prints for a key file.
fn public_of(tool: &Path, dir: &Path, key: &Path) -> String {
    let keygen = tool.with_file_name("age-keygen");
    let out = command(&keygen, &["-y", key.to_str().unwrap()], dir, None)
        .output()
        .unwrap();
    assert!(out.status.success(), "age-keygen -y");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// Two recipients, both ways: each key opens the file. The second key is the tool's.
fn two_recipients(tool: &Path, dir: &Path, keys: &Identities, first: Recipient) {
    let (second_key_path, second) = new_key(tool, dir, "second");
    let second_keys =
        Identities::read_key_file(&mut fs::File::open(&second_key_path).unwrap(), None).unwrap();
    let plain = b"demo for two recipients\n";
    let plain_path = dir.join("two.plain");
    fs::write(&plain_path, plain).unwrap();

    let sealed = dir.join("two.tool.age");
    run(
        tool,
        &[
            "--encrypt",
            "--recipient",
            &first.to_text().unwrap(),
            "--recipient",
            &second.to_text().unwrap(),
            "-o",
            sealed.to_str().unwrap(),
            plain_path.to_str().unwrap(),
        ],
        dir,
        None,
    );
    let data = fs::read(&sealed).unwrap();
    for each in [keys, &second_keys] {
        let opened = open_all(&data, &Unlock::Identities(each)).unwrap();
        assert_eq!(opened.expose(), plain, "two recipients, from the tool");
    }

    let ours = dir.join("two.larsal.age");
    fs::write(&ours, seal(plain, &Lock::Recipients(&[first, second]))).unwrap();
    let first_key = dir.join("demo.key");
    for (round, key) in [first_key, second_key_path].iter().enumerate() {
        let back = dir.join(format!("two.back.{round}"));
        run(
            tool,
            &[
                "--decrypt",
                "--identity",
                key.to_str().unwrap(),
                "-o",
                back.to_str().unwrap(),
                ours.to_str().unwrap(),
            ],
            dir,
            None,
        );
        assert_eq!(
            fs::read(&back).unwrap(),
            plain,
            "two recipients, to the tool"
        );
    }
}

/// A new key made by the tool's own key maker, and its recipient.
fn new_key(tool: &Path, dir: &Path, name: &str) -> (std::path::PathBuf, Recipient) {
    let keygen = tool.with_file_name("age-keygen");
    assert!(keygen.is_file(), "no age-keygen beside the tool");
    let key = dir.join(format!("{name}.key"));
    run(&keygen, &["-o", key.to_str().unwrap()], dir, None);
    let out = command(&keygen, &["-y", key.to_str().unwrap()], dir, None)
        .output()
        .unwrap();
    assert!(out.status.success(), "age-keygen -y");
    let text = String::from_utf8(out.stdout).unwrap();
    (key, Recipient::parse(text.trim()).unwrap())
}

/// The tool's key file as it comes, and the same file under a passphrase.
fn key_files(tool: &Path, dir: &Path) {
    let (key, recipient) = new_key(tool, dir, "made");
    let plain = b"demo for a key file\n";
    let sealed = seal(plain, &Lock::Recipients(&[recipient]));

    let keys = Identities::read_key_file(&mut fs::File::open(&key).unwrap(), None).unwrap();
    let opened = open_all(&sealed, &Unlock::Identities(&keys)).unwrap();
    assert_eq!(opened.expose(), plain, "the tool's key file");

    let locked = dir.join("made.key.age");
    run(
        tool,
        &[
            "--encrypt",
            "-j",
            "batchpass",
            "-o",
            locked.to_str().unwrap(),
            key.to_str().unwrap(),
        ],
        dir,
        Some(PHRASE),
    );
    let phrase = SecretString::from(PHRASE);
    let keys =
        Identities::read_key_file(&mut fs::File::open(&locked).unwrap(), Some(&phrase)).unwrap();
    assert!(!keys.from_weak_file());
    let opened = open_all(&sealed, &Unlock::Identities(&keys)).unwrap();
    assert_eq!(
        opened.expose(),
        plain,
        "the tool's key file under a passphrase"
    );
}
