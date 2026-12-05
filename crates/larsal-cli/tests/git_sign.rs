//! E24-S3c (spec INT-06.E24.20 to INT-06.E24.24, LD-391): `larsal-sign`,
//! git's SSH signing program, run as git runs it against Larsal's agent,
//! started in this test process with a scripted question (larsal-sshagent,
//! a dev-dependency only), in a throwaway HOME under TMPDIR. Demo keys
//! only (INT-06's K1 and K2s, and an RSA key `ssh-keygen` makes here).
//! git is Xcode's, by its full path, with the repository's own config only
//! (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`); `ssh-keygen`,
//! `codesign` and `mkfifo` are /usr/bin's. Never the user's agent, git
//! config or `~/.ssh`. Test names carry the case IDs.

#[path = "../../larsal-sshagent/tests/common/mod.rs"]
mod common;

use common::{K1, K1_PUBLIC, K2S, K2S_PUBLIC, k1_unlocked, s};
use larsal_crypto::base64::{Form, decode};
use larsal_crypto::secret::SecretBytes;
use larsal_model::{Attachment, Entry, Group, Time, Uuid, Vault};
use larsal_sshagent::{
    Asker, Decision, EntryKey, Keyring, Kind, Options, OwnAgent, Question, Session, Settings,
    Source,
};
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const SIGN: &str = env!("CARGO_BIN_EXE_larsal-sign");
const GIT: &str = "/Applications/Xcode.app/Contents/Developer/usr/bin/git";
const KEYGEN: &str = "/usr/bin/ssh-keygen";
const MAX_SOCKET: usize = 104;

const DENIED: &str =
    "larsal-sign: Signature could not be made. No new signature file was written.\n";
const CHANGED: &str =
    "larsal-sign: the file changed while it was being signed; no signature was written.\n";
const EXISTS: &str =
    "larsal-sign: the signature file exists or could not be written; nothing was changed.\n";
const NOT_SERVED: &str =
    "larsal-sign: Larsal's SSH agent does not hold this key; nothing was signed.\n";
const BAD_KEY: &str =
    "larsal-sign: the key file is not one OpenSSH public key line; nothing was signed.\n";
const NO_HOME: &str = "larsal-sign: HOME is not an absolute folder; nothing was signed.\n";
const PARENT: &str =
    "larsal-sign: the program that asked for the signature ended; nothing was signed.\n";
const NO_AGENT: &str = "larsal-sign: Larsal's SSH agent is not running; nothing was signed.\n";

// ---------------------------------------------------------------- helpers

/// A test's HOME: a short folder in TMPDIR (Larsal's socket path under it
/// stays below macOS's 104 bytes), removed on drop.
struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let tmp = std::env::temp_dir().canonicalize().unwrap();
        let dir = tmp.join(format!("g{:x}{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("Library/Application Support")).unwrap();
        fs::create_dir_all(dir.join("t")).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }
    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn socket(&self) -> PathBuf {
        self.join("Library/Application Support/Larsal/agent.sock")
    }
    /// The names in `dir` (relative to HOME), sorted.
    fn names(&self, dir: &str) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.join(dir))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What the scripted question answers.
#[derive(Clone, Copy, Debug)]
enum Say {
    Once,
    UntilLock,
    Deny,
    /// Never answers; once cancelled, says Allow Once (to be ignored).
    Never,
}

type Hook = Box<dyn FnMut(&Question) + Send>;

/// A copy of own_agent.rs's scripted question: each question takes the
/// next answer (Deny when none is left); `hook` runs while it shows.
#[derive(Default)]
struct Script {
    answers: Mutex<VecDeque<Say>>,
    asked: Mutex<Vec<Question>>,
    cancelled: Mutex<Vec<u64>>,
    notices: Mutex<Vec<Question>>,
    hook: Mutex<Option<Hook>>,
}

impl Script {
    fn say(&self, a: Say) {
        self.answers.lock().unwrap().push_back(a);
    }
    fn asked(&self) -> Vec<Question> {
        self.asked.lock().unwrap().clone()
    }
    fn on_ask(&self, hook: impl FnMut(&Question) + Send + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(hook));
    }
    fn wait_asked(&self, n: usize) -> Question {
        let t0 = Instant::now();
        loop {
            if let Some(q) = self.asked.lock().unwrap().get(n - 1) {
                return q.clone();
            }
            assert!(t0.elapsed() < Duration::from_secs(20), "no question");
            thread::sleep(Duration::from_millis(5));
        }
    }
    fn cancelled(&self, id: u64) -> bool {
        self.cancelled.lock().unwrap().contains(&id)
    }
}

impl Asker for Script {
    fn ask(&self, q: &Question) -> Decision {
        self.asked.lock().unwrap().push(q.clone());
        if let Some(hook) = self.hook.lock().unwrap().as_mut() {
            hook(q);
        }
        let next = self
            .answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Say::Deny);
        match next {
            Say::Once => Decision::AllowOnce,
            Say::UntilLock => Decision::AllowUntilLock,
            Say::Deny => Decision::Deny,
            Say::Never => {
                let t0 = Instant::now();
                while !self.cancelled(q.id) && t0.elapsed() < Duration::from_secs(70) {
                    thread::sleep(Duration::from_millis(5));
                }
                Decision::AllowOnce
            }
        }
    }
    fn cancel(&self, id: u64) {
        self.cancelled.lock().unwrap().push(id);
    }
    fn notice(&self, q: &Question) {
        self.notices.lock().unwrap().push(q.clone());
    }
}

/// Larsal's agent at the socket of `home`, with `relay` as the bundle's
/// larsal-sign (this build's), the keys `pems` loaded (vault session 1, 2,
/// …), and a scripted question.
struct Larsal {
    home: Home,
    agent: Option<OwnAgent>,
    keyring: Arc<Keyring>,
    script: Arc<Script>,
    blobs: Vec<Vec<u8>>,
}

fn larsal_with(pems: &[&[u8]], time: Duration, relay: Option<&Path>) -> Larsal {
    let home = Home::new();
    assert!(
        home.socket().as_os_str().len() < MAX_SOCKET,
        "socket path {} bytes",
        home.socket().as_os_str().len()
    );
    let keyring = Arc::new(Keyring::new());
    let blobs = pems
        .iter()
        .enumerate()
        .map(|(i, pem)| load(&keyring, pem, u8::try_from(i + 1).unwrap()))
        .collect();
    let script = Arc::new(Script::default());
    let options = Options {
        socket: home.socket(),
        question_time: time,
        relay: relay.map(Path::to_path_buf),
    };
    let agent = OwnAgent::start(options, Arc::clone(&keyring), script.clone()).unwrap();
    Larsal {
        home,
        agent: Some(agent),
        keyring,
        script,
        blobs,
    }
}

fn larsal(pems: &[&[u8]]) -> Larsal {
    larsal_with(pems, Duration::from_secs(60), Some(Path::new(SIGN)))
}

impl Drop for Larsal {
    fn drop(&mut self) {
        if let Some(a) = self.agent.take() {
            a.stop();
        }
    }
}

/// Loads `pem` from a demo entry of vault session `n` (attachment `k`).
fn load(keyring: &Keyring, pem: &[u8], n: u8) -> Vec<u8> {
    let mut e = Entry::new(Uuid([n; 16]), Time(0));
    e.attachments.push(Attachment {
        name: "k".into(),
        data: Arc::new(SecretBytes::new(pem.to_vec())),
    });
    let v = Vault::new(Group::new(Uuid([200; 16]), "R".into(), Time(0)), Time(0));
    let settings = Settings {
        source: Source::Attachment,
        attachment_name: "k".into(),
        ..Settings::default()
    };
    let root = Path::new("/");
    let key = EntryKey::read_with(&v, &e, settings, root, root, &|_| None).unwrap();
    let unlocked = key.unlock(&v, &e, root).unwrap();
    let session = Session {
        id: u64::from(n),
        name: format!("V{n}"),
    };
    keyring.load(&session, &key, unlocked).unwrap();
    key.key().public_blob().to_vec()
}

/// A file in `home` with `bytes`, owner-only.
fn put(home: &Home, name: &str, bytes: &[u8]) -> PathBuf {
    let p = home.join(name);
    fs::write(&p, bytes).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    p
}

/// `larsal-sign` (or `program`) as git starts it: HOME, PATH, nothing else.
fn sign_cmd(program: &Path, home: &Home, args: &[&OsStr]) -> Command {
    let mut c = Command::new(program);
    c.env_clear()
        .env("HOME", &home.0)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&home.0)
        .args(args)
        .stdin(Stdio::null());
    c
}

fn os(s: &str) -> &OsStr {
    OsStr::new(s)
}

/// `larsal-sign -Y sign -n git -f key FILE` in `home`.
fn sign_file(home: &Home, key: &Path, file: &Path) -> Output {
    let args = [
        os("-Y"),
        os("sign"),
        os("-n"),
        os("git"),
        os("-f"),
        key.as_os_str(),
        file.as_os_str(),
    ];
    sign_cmd(Path::new(SIGN), home, &args).output().unwrap()
}

/// `larsal-sign -Y sign -n git -f key -` with `payload` on stdin.
fn sign_stdin(home: &Home, key: &Path, payload: &[u8]) -> Output {
    let args = [
        os("-Y"),
        os("sign"),
        os("-n"),
        os("git"),
        os("-f"),
        key.as_os_str(),
        os("-"),
    ];
    let mut child = sign_cmd(Path::new(SIGN), home, &args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload).unwrap();
    child.wait_with_output().unwrap()
}

/// `/usr/bin/ssh-keygen` with a cleared environment (no agent), in `home`.
fn keygen(home: &Home) -> Command {
    let mut c = Command::new(KEYGEN);
    c.env_clear()
        .env("HOME", &home.0)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&home.0)
        .stdin(Stdio::null());
    c
}

/// `ssh-keygen -Y sign -n git -f private` over `payload`: the file mode's
/// `.sig` bytes and the stdin mode's output.
fn keygen_signs(home: &Home, private: &Path, payload: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let file = put(home, "kg-payload", payload);
    let _ = fs::remove_file(home.join("kg-payload.sig"));
    let out = keygen(home)
        .args(["-Y", "sign", "-n", "git", "-f"])
        .arg(private)
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sig = fs::read(home.join("kg-payload.sig")).unwrap();
    let mut child = keygen(home)
        .args(["-Y", "sign", "-n", "git", "-f"])
        .arg(private)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    (sig, out.stdout)
}

/// The payloads of lead ruling (1): NUL, CR and LF, one with no final
/// newline, one empty.
const PAYLOADS: [&[u8]; 4] = [
    b"tree 4b825dc6\0\r\nauthor Demo <demo@example.com>\r\n\nmessage\n",
    b"no final newline\r\nhere",
    b"\n",
    b"",
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha512_hex(bytes: &[u8]) -> String {
    hex(larsal_crypto::hash::sha512(&[bytes]).expose())
}

/// The armor's SSHSIG blob, decoded.
fn unarmor(sig: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(sig).unwrap();
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    decode(Form::Padded, &body).unwrap()
}

fn take<'a>(rest: &mut &'a [u8]) -> &'a [u8] {
    let (len, tail) = rest.split_first_chunk::<4>().unwrap();
    let len = u32::from_be_bytes(*len) as usize;
    let (s, tail) = tail.split_at(len);
    *rest = tail;
    s
}

fn public_blob(line: &str) -> Vec<u8> {
    decode(Form::Padded, line.split(' ').nth(1).unwrap()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// The `.sig` and temporary names left in `home`'s top folder.
fn sig_names(home: &Home) -> Vec<String> {
    home.names(".")
        .into_iter()
        .filter(|n| n.contains(".sig"))
        .collect()
}

/// A failure as larsal-sign must end one: exit 1, its one fixed line,
/// nothing on stdout.
fn failed(o: &Output, line: &str) {
    assert_eq!(o.status.code(), Some(1), "{}", stderr(o));
    assert!(o.stdout.is_empty(), "stdout");
    assert_eq!(stderr(o), line);
}

/// The demo keys as files: K1 (private, for ssh-keygen's known answer)
/// and its public line.
fn k1_files(home: &Home) -> (PathBuf, PathBuf) {
    (
        put(home, "k1", K1.as_bytes()),
        put(home, "k1.pub", format!("{K1_PUBLIC} demo@app\n").as_bytes()),
    )
}

/// An RSA demo key made by `ssh-keygen` (3072 bits), its PEM and paths.
fn rsa_key(home: &Home) -> (Vec<u8>, PathBuf, PathBuf) {
    let out = keygen(home)
        .args([
            "-q",
            "-t",
            "rsa",
            "-b",
            "3072",
            "-N",
            "",
            "-C",
            "demo-rsa@app",
            "-f",
            "rsa",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    (
        fs::read(home.join("rsa")).unwrap(),
        home.join("rsa"),
        home.join("rsa.pub"),
    )
}

// ---------------------------------------------------------------- E24-S20 wire

/// E24-S20 (INT-06.E24.20, lead ruling (1)): for Ed25519, larsal-sign's
/// `.sig` and its stdin output are byte for byte `ssh-keygen -Y sign -n
/// git`'s, for payloads with NUL, CR and LF, one with no final newline and
/// an empty one: SSHSIG v1, namespace git, empty reserved field, sha512,
/// the 70-column armor and the final LF.
#[test]
fn e24_s20_ed25519_signatures_are_byte_equal_to_ssh_keygens() {
    let app = larsal(&[K1.as_bytes()]);
    let (private, public) = k1_files(&app.home);
    for (n, payload) in PAYLOADS.iter().enumerate() {
        let (want_file, want_stdin) = keygen_signs(&app.home, &private, payload);
        let file = put(&app.home, &format!("p{n}"), payload);
        app.script.say(Say::Once);
        let out = sign_file(&app.home, &public, &file);
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(out.stdout.is_empty() && out.stderr.is_empty(), "silent");
        let got = fs::read(app.home.join(&format!("p{n}.sig"))).unwrap();
        assert_eq!(got, want_file, "payload {n}: file mode");
        app.script.say(Say::Once);
        let out = sign_stdin(&app.home, &public, payload);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(out.stdout, want_stdin, "payload {n}: stdin mode");
    }
    assert_eq!(app.script.asked().len(), 2 * PAYLOADS.len());
}

/// E24-S20 (INT-06.E24.20, LD-724): an RSA key signs with `rsa-sha2-512`
/// only, byte for byte as `ssh-keygen -Y sign` does, in both modes.
#[test]
fn e24_s20_rsa_signatures_are_rsa_sha2_512_and_byte_equal() {
    let maker = Home::new();
    let (pem, private, public) = rsa_key(&maker);
    let app = larsal(&[&pem]);
    let public = {
        let p = app.home.join("rsa.pub");
        fs::copy(&public, &p).unwrap();
        p
    };
    for (n, payload) in PAYLOADS.iter().enumerate().take(2) {
        let (want_file, want_stdin) = keygen_signs(&maker, &private, payload);
        let file = put(&app.home, &format!("r{n}"), payload);
        app.script.say(Say::Once);
        let out = sign_file(&app.home, &public, &file);
        assert!(out.status.success(), "{}", stderr(&out));
        let got = fs::read(app.home.join(&format!("r{n}.sig"))).unwrap();
        assert_eq!(got, want_file, "payload {n}: file mode");
        let blob = unarmor(&got);
        let mut rest = &blob[10..];
        let _key = take(&mut rest);
        let _ns = take(&mut rest);
        let _reserved = take(&mut rest);
        let _hash = take(&mut rest);
        let mut sig = take(&mut rest);
        assert_eq!(take(&mut sig), b"rsa-sha2-512", "never ssh-rsa (SHA-1)");
        app.script.say(Say::Once);
        let out = sign_stdin(&app.home, &public, payload);
        assert_eq!(out.stdout, want_stdin, "payload {n}: stdin mode");
    }
}

/// E24-S20 (INT-06.E24.20): ECDSA signatures are not deterministic, so
/// each field of the SSHSIG blob is compared with fixed bytes, and
/// `ssh-keygen -Y check-novalidate` and `-Y verify` accept it.
#[test]
fn e24_s20_ecdsa_fields_are_fixed_and_ssh_keygen_verifies() {
    let app = larsal(&[K2S.as_bytes()]);
    let public = put(
        &app.home,
        "k2s.pub",
        format!("{K2S_PUBLIC} short@app\n").as_bytes(),
    );
    let payload = PAYLOADS[0];
    let file = put(&app.home, "e", payload);
    app.script.say(Say::Once);
    let out = sign_file(&app.home, &public, &file);
    assert!(out.status.success(), "{}", stderr(&out));
    let armor = fs::read(app.home.join("e.sig")).unwrap();
    let text = std::str::from_utf8(&armor).unwrap();
    assert!(text.starts_with("-----BEGIN SSH SIGNATURE-----\n"));
    assert!(text.ends_with("\n-----END SSH SIGNATURE-----\n"));
    assert!(text.lines().all(|l| l.len() <= 70));
    let blob = unarmor(&armor);
    assert_eq!(&blob[..6], b"SSHSIG");
    assert_eq!(&blob[6..10], &1u32.to_be_bytes());
    let mut rest = &blob[10..];
    assert_eq!(take(&mut rest), public_blob(K2S_PUBLIC));
    assert_eq!(take(&mut rest), b"git");
    assert_eq!(take(&mut rest), b"");
    assert_eq!(take(&mut rest), b"sha512");
    let mut sig = take(&mut rest);
    assert!(rest.is_empty());
    assert_eq!(take(&mut sig), b"ecdsa-sha2-nistp256");
    let mut inner = take(&mut sig);
    assert!(sig.is_empty());
    let (r, sv) = (take(&mut inner), take(&mut inner));
    assert!(inner.is_empty() && r.len() <= 33 && sv.len() <= 33);
    let check = |args: &[&str]| {
        let mut c = keygen(&app.home)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(payload).unwrap();
        c.wait().unwrap().success()
    };
    assert!(check(&[
        "-Y",
        "check-novalidate",
        "-n",
        "git",
        "-s",
        "e.sig"
    ]));
    fs::write(
        app.home.join("allowed"),
        format!("demo@example.com namespaces=\"git\" {K2S_PUBLIC}\n"),
    )
    .unwrap();
    let verify = [
        "-Y",
        "verify",
        "-f",
        "allowed",
        "-I",
        "demo@example.com",
        "-n",
        "git",
        "-s",
        "e.sig",
    ];
    assert!(check(&verify));
}

// ---------------------------------------------------------------- E24-S21 helper

/// E24-S21 (INT-06.E24.21): file mode writes `FILE.sig`, owner-only, and
/// nothing else (no temporary file left); stdout and stderr stay empty.
#[test]
fn e24_s21_file_mode_writes_only_the_sig_owner_only() {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let file = put(&app.home, "p", b"payload\n");
    app.script.say(Say::Once);
    let out = sign_file(&app.home, &public, &file);
    assert!(out.status.success() && out.stdout.is_empty() && out.stderr.is_empty());
    assert_eq!(sig_names(&app.home), ["p.sig"]);
    let mode = fs::metadata(app.home.join("p.sig"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// E24-S21 (INT-06.E24.21, INT-06.E24.29): Deny, a lock while the question
/// shows and the question's deadline each end with exit 1, the one fixed
/// line, an empty stdout, and no `.sig` or temporary file, in both modes.
#[test]
fn e24_s21_deny_lock_and_timeout_leave_no_sig() {
    let app = larsal_with(
        &[K1.as_bytes()],
        Duration::from_secs(2),
        Some(Path::new(SIGN)),
    );
    let (_, public) = k1_files(&app.home);
    let file = put(&app.home, "p", b"payload\n");
    app.script.say(Say::Deny);
    failed(&sign_file(&app.home, &public, &file), DENIED);
    app.script.say(Say::Deny);
    failed(&sign_stdin(&app.home, &public, b"payload\n"), DENIED);
    // The deadline.
    app.script.say(Say::Never);
    let t0 = Instant::now();
    failed(&sign_file(&app.home, &public, &file), DENIED);
    assert!(t0.elapsed() < Duration::from_secs(30));
    assert!(sig_names(&app.home).is_empty());
    // A lock while the question shows.
    app.script.say(Say::Never);
    let keyring = Arc::clone(&app.keyring);
    app.script.on_ask(move |_| {
        let k = Arc::clone(&keyring);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            k.lock(1);
        });
    });
    failed(&sign_file(&app.home, &public, &file), DENIED);
    assert!(
        sig_names(&app.home).is_empty(),
        "{:?}",
        sig_names(&app.home)
    );
}

/// E24-S21 (INT-06.E24.21): an existing `FILE.sig` is never replaced, and
/// one that is a link is never followed: both stay as they were, and the
/// payload given as a link is refused before any question.
#[test]
fn e24_s21_an_existing_sig_or_a_link_is_never_written_through() {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let file = put(&app.home, "p", b"payload\n");
    put(&app.home, "p.sig", b"theirs\n");
    app.script.say(Say::Once);
    failed(&sign_file(&app.home, &public, &file), EXISTS);
    assert_eq!(fs::read(app.home.join("p.sig")).unwrap(), b"theirs\n");
    let target = put(&app.home, "target", b"untouched\n");
    fs::remove_file(app.home.join("p.sig")).unwrap();
    std::os::unix::fs::symlink(&target, app.home.join("p.sig")).unwrap();
    app.script.say(Say::Once);
    failed(&sign_file(&app.home, &public, &file), EXISTS);
    assert_eq!(fs::read(&target).unwrap(), b"untouched\n");
    assert!(
        fs::symlink_metadata(app.home.join("p.sig"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(sig_names(&app.home), ["p.sig"], "no temporary file left");
    let asked = app.script.asked().len();
    std::os::unix::fs::symlink(&file, app.home.join("link")).unwrap();
    let out = sign_file(&app.home, &public, &app.home.join("link"));
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        app.script.asked().len(),
        asked,
        "a linked payload is not asked about"
    );
}

/// C2-F1: a payload in a folder whose last part is a link signs, and the
/// `.sig` lands in the real folder, owner-only; the link stays a link.
#[test]
fn c2_f1_a_payload_in_a_linked_folder_signs() {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let real = app.home.join("real");
    fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, app.home.join("lt")).unwrap();
    fs::write(real.join("p"), b"payload\n").unwrap();
    app.script.say(Say::Once);
    let out = sign_file(&app.home, &public, &app.home.join("lt/p"));
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(out.stdout.is_empty() && out.stderr.is_empty());
    assert_eq!(app.home.names("real"), ["p", "p.sig"]);
    let mode = fs::symlink_metadata(real.join("p.sig")).unwrap();
    assert!(mode.is_file());
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);
    assert!(
        fs::symlink_metadata(app.home.join("lt"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

/// C2-F1: in a linked folder, a `p.sig` that is a dangling link or a link
/// to another file is never written through: refused as before, the link
/// stays, its target stays absent or unchanged, no temporary file is left.
#[test]
fn c2_f1_a_sig_link_in_a_linked_folder_is_not_followed() {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let real = app.home.join("real");
    fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, app.home.join("lt")).unwrap();
    fs::write(real.join("p"), b"payload\n").unwrap();
    let file = app.home.join("lt/p");
    std::os::unix::fs::symlink(real.join("missing"), real.join("p.sig")).unwrap();
    app.script.say(Say::Once);
    failed(&sign_file(&app.home, &public, &file), EXISTS);
    assert!(!real.join("missing").exists());
    assert_eq!(app.home.names("real"), ["p", "p.sig"]);
    fs::remove_file(real.join("p.sig")).unwrap();
    fs::write(real.join("other"), b"untouched\n").unwrap();
    std::os::unix::fs::symlink(real.join("other"), real.join("p.sig")).unwrap();
    app.script.say(Say::Once);
    failed(&sign_file(&app.home, &public, &file), EXISTS);
    assert_eq!(fs::read(real.join("other")).unwrap(), b"untouched\n");
    assert!(
        fs::symlink_metadata(real.join("p.sig"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(app.home.names("real"), ["other", "p", "p.sig"]);
}

/// E24-S21 (INT-06.E24.21): only the key the public key file names signs,
/// never the first key; a key Larsal does not serve, a private key file
/// and a file of two lines sign nothing and ask nothing.
#[test]
fn e24_s21_only_the_named_key_signs_never_the_first() {
    let app = larsal(&[K1.as_bytes(), K2S.as_bytes()]);
    let second = put(&app.home, "k2s.pub", format!("{K2S_PUBLIC}\n").as_bytes());
    let file = put(&app.home, "p", b"payload\n");
    app.script.say(Say::Once);
    let out = sign_file(&app.home, &second, &file);
    assert!(out.status.success(), "{}", stderr(&out));
    let blob = unarmor(&fs::read(app.home.join("p.sig")).unwrap());
    let mut rest = &blob[10..];
    assert_eq!(take(&mut rest), app.blobs[1].as_slice(), "the named key");
    let q = app.script.asked().pop().unwrap();
    assert_eq!(q.fingerprint, common::K2S_FINGERPRINT);
    let asked = app.script.asked().len();
    let other = put(
        &app.home,
        "other.pub",
        b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEuUTHnUzzhz+6FuB9vqTNnwG0wyRoyYfyaXw8oCPzNF other\n",
    );
    failed(&sign_file(&app.home, &other, &file), NOT_SERVED);
    let private = put(&app.home, "k1", K1.as_bytes());
    failed(&sign_file(&app.home, &private, &file), BAD_KEY);
    let two = put(
        &app.home,
        "two.pub",
        format!("{K1_PUBLIC}\n{K2S_PUBLIC}\n").as_bytes(),
    );
    failed(&sign_file(&app.home, &two, &file), BAD_KEY);
    assert_eq!(app.script.asked().len(), asked, "nothing asked");
}

/// E24-S21 (INT-06.E24.21, lead ruling (2)): HOME unset, empty or not
/// absolute is an error before any connection; the password database is
/// never the fallback.
#[test]
fn e24_s21_home_must_be_set_and_absolute() {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let file = put(&app.home, "p", b"payload\n");
    let args = [
        os("-Y"),
        os("sign"),
        os("-n"),
        os("git"),
        os("-f"),
        public.as_os_str(),
        file.as_os_str(),
    ];
    for home in [None, Some(""), Some("relative/home")] {
        let mut c = sign_cmd(Path::new(SIGN), &app.home, &args);
        c.env_remove("HOME");
        if let Some(h) = home {
            c.env("HOME", h);
        }
        failed(&c.output().unwrap(), NO_HOME);
    }
    assert!(app.script.asked().is_empty());
    assert!(sig_names(&app.home).is_empty());
}

/// E24-S21 (lead ruling (5)): Larsal's socket under a test HOME stays below
/// macOS's 104-byte limit.
#[test]
fn e24_s21_the_socket_path_is_under_104_bytes() {
    let home = Home::new();
    let len = home.socket().as_os_str().len();
    println!("socket path: {len} bytes");
    assert!(len < MAX_SOCKET);
}

/// E24-S21 (lead ruling (5)): a payload and a key with spaces in their names.
#[test]
fn e24_s21_names_with_spaces() {
    let app = larsal(&[K1.as_bytes()]);
    let public = put(&app.home, "my key.pub", format!("{K1_PUBLIC}\n").as_bytes());
    let file = put(&app.home, "commit message.txt", b"payload\n");
    app.script.say(Say::Once);
    let out = sign_file(&app.home, &public, &file);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(app.home.join("commit message.txt.sig").exists());
}

/// E24-S21 (lead ruling (5)): a payload whose name starts with a dash,
/// after `--`, as a file (never an option).
#[test]
fn e24_s21_a_dash_named_file_after_double_dash() {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    put(&app.home, "-U", b"payload\n");
    app.script.say(Say::Once);
    let args = [
        os("-Y"),
        os("sign"),
        os("-n"),
        os("git"),
        os("-f"),
        public.as_os_str(),
        os("--"),
        os("-U"),
    ];
    let out = sign_cmd(Path::new(SIGN), &app.home, &args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(app.home.join("-U.sig").exists());
    let without = [
        os("-Y"),
        os("sign"),
        os("-n"),
        os("git"),
        os("-f"),
        public.as_os_str(),
        os("-U"),
    ];
    let out = sign_cmd(Path::new(SIGN), &app.home, &without)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "-U alone is the option, no file"
    );
}

/// E24-S21 (lead ruling (5)): non-ASCII names.
#[test]
fn e24_s21_non_ascii_names() {
    let app = larsal(&[K1.as_bytes()]);
    let public = put(
        &app.home,
        "anahtar-ğüş.pub",
        format!("{K1_PUBLIC}\n").as_bytes(),
    );
    let file = put(&app.home, "işlem-日本-ü.txt", b"payload\n");
    app.script.say(Say::Once);
    let out = sign_file(&app.home, &public, &file);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(app.home.join("işlem-日本-ü.txt.sig").exists());
}

/// A payload changed by `change` while the question shows, then allowed:
/// refused with the fixed line, and no new `.sig`. With `existing`, a
/// `p.sig` that was there before stays byte for byte as it was (C2-F6).
fn changed_while_asked(change: fn(&Path), existing: bool) {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let file = put(&app.home, "p", b"payload one\n");
    if existing {
        put(&app.home, "p.sig", b"theirs\n");
    }
    let target = file.clone();
    app.script.on_ask(move |_| change(&target));
    app.script.say(Say::Once);
    failed(&sign_file(&app.home, &public, &file), CHANGED);
    let left: &[&str] = if existing { &["p.sig"] } else { &[] };
    assert_eq!(sig_names(&app.home), left);
    if existing {
        assert_eq!(fs::read(app.home.join("p.sig")).unwrap(), b"theirs\n");
    }
}

fn grow(p: &Path) {
    fs::OpenOptions::new()
        .append(true)
        .open(p)
        .unwrap()
        .write_all(b"x")
        .unwrap();
}

fn cut(p: &Path) {
    fs::OpenOptions::new()
        .write(true)
        .open(p)
        .unwrap()
        .set_len(3)
        .unwrap();
}

fn rewrite(p: &Path) {
    thread::sleep(Duration::from_millis(20));
    fs::OpenOptions::new()
        .write(true)
        .open(p)
        .unwrap()
        .write_all(b"PAYLOAD")
        .unwrap();
}

fn replace(p: &Path) {
    let other = p.with_file_name("other");
    fs::write(&other, b"payload one\n").unwrap();
    fs::rename(&other, p).unwrap();
}

/// E24-S21 (lead ruling (5)(a)): the payload grown by an append.
#[test]
fn e24_s21_a_payload_grown_by_append_is_refused() {
    changed_while_asked(grow, false);
}

/// E24-S21 (lead ruling (5)(a)): the payload cut by `ftruncate`.
#[test]
fn e24_s21_a_payload_cut_by_ftruncate_is_refused() {
    changed_while_asked(cut, false);
}

/// E24-S21 (lead ruling (5)(a)): the payload rewritten in place, same size.
#[test]
fn e24_s21_a_payload_rewritten_in_place_is_refused() {
    changed_while_asked(rewrite, false);
}

/// E24-S21 (lead ruling (5)(a)): the payload replaced by a rename.
#[test]
fn e24_s21_a_payload_replaced_by_rename_is_refused() {
    changed_while_asked(replace, false);
}

/// C2-F6 and C1-F9 (lead ruling (5)): each of the four payload changes,
/// with a `p.sig` already there: refused, and that `p.sig` holds
/// `theirs\n` byte for byte after it, with no temporary file left.
#[test]
fn c2_f6_an_existing_sig_is_unchanged_after_each_payload_change() {
    for change in [grow, cut, rewrite, replace] {
        changed_while_asked(change, true);
    }
}

/// C2-F6 and C1-F9 (lead ruling (5)): Deny, the question's deadline and a
/// lock while the question shows leave an existing `q.sig` byte for byte as
/// it was, and add no `.sig` or temporary file.
#[test]
fn c2_f6_an_existing_sig_is_unchanged_after_deny_lock_and_timeout() {
    let app = larsal_with(
        &[K1.as_bytes()],
        Duration::from_secs(2),
        Some(Path::new(SIGN)),
    );
    let (_, public) = k1_files(&app.home);
    let file = put(&app.home, "q", b"payload\n");
    put(&app.home, "q.sig", b"theirs\n");
    let kept = |when: &str| {
        assert_eq!(
            fs::read(app.home.join("q.sig")).unwrap(),
            b"theirs\n",
            "{when}"
        );
        assert_eq!(sig_names(&app.home), ["q.sig"], "{when}");
    };
    app.script.say(Say::Deny);
    failed(&sign_file(&app.home, &public, &file), DENIED);
    kept("Deny");
    app.script.say(Say::Never);
    failed(&sign_file(&app.home, &public, &file), DENIED);
    kept("the deadline");
    app.script.say(Say::Never);
    let keyring = Arc::clone(&app.keyring);
    app.script.on_ask(move |_| {
        let k = Arc::clone(&keyring);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            k.lock(1);
        });
    });
    failed(&sign_file(&app.home, &public, &file), DENIED);
    kept("a lock");
}

/// C1-F3 (`Watched::same`'s lstat half, mutant K15): only the path
/// changes. While the question shows, the payload's folder is moved away
/// and a new folder with a copy of the same bytes takes its name: the open
/// file itself is untouched, so only the path's `lstat` sees it. Refused,
/// and no `.sig` in either folder.
#[test]
fn c1_f3_only_the_path_changes_a_swapped_folder_is_refused() {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let folder = app.home.join("d");
    fs::create_dir(&folder).unwrap();
    let file = folder.join("p");
    fs::write(&file, b"payload one\n").unwrap();
    let moved = app.home.join("d-old");
    let (f, m) = (folder.clone(), moved.clone());
    app.script.on_ask(move |_| {
        fs::rename(&f, &m).unwrap();
        fs::create_dir(&f).unwrap();
        fs::copy(m.join("p"), f.join("p")).unwrap();
    });
    app.script.say(Say::Once);
    failed(&sign_file(&app.home, &public, &file), CHANGED);
    assert_eq!(app.home.names("d"), ["p"]);
    assert_eq!(app.home.names("d-old"), ["p"]);
}

/// C1-F3 (the socket length check, mutant K20): a HOME whose socket path
/// is 104 bytes or more is refused with the fixed line before anything is
/// read (the key file named here does not exist); at 103 bytes the key file
/// is read and refused. Neither connects anywhere.
#[test]
fn c1_f3_a_socket_path_of_104_bytes_is_refused_before_any_read() {
    let home = Home::new();
    let tail = "/Library/Application Support/Larsal/agent.sock".len();
    let args = [
        os("-Y"),
        os("sign"),
        os("-n"),
        os("git"),
        os("-f"),
        os("missing.pub"),
        os("missing"),
    ];
    for (socket, line) in [(103, BAD_KEY), (104, NO_AGENT), (150, NO_AGENT)] {
        // A HOME that need not exist: nothing is made or read under it.
        let long = format!("/{}", "h".repeat(socket - tail - 1));
        assert_eq!(long.len() + tail, socket);
        let mut c = sign_cmd(Path::new(SIGN), &home, &args);
        c.env("HOME", &long);
        failed(&c.output().unwrap(), line);
    }
}

/// E24-S21 (lead ruling (5)(b)): an agent that answers with a valid
/// signature of the key over another digest than the one asked for (and
/// shown): larsal-sign checks the signature over its own signed data
/// first, so nothing is written.
#[test]
fn e24_s21_b_a_signature_over_another_digest_writes_nothing() {
    let home = Home::new();
    fs::create_dir_all(home.join("Library/Application Support/Larsal")).unwrap();
    let listener = UnixListener::bind(home.socket()).unwrap();
    let blob = public_blob(K1_PUBLIC);
    let served = blob.clone();
    let fake = thread::spawn(move || {
        let (mut c, _) = listener.accept().unwrap();
        for _ in 0..2 {
            let mut len = [0; 4];
            c.read_exact(&mut len).unwrap();
            let mut body = vec![0; u32::from_be_bytes(len) as usize];
            c.read_exact(&mut body).unwrap();
            let reply = if body[0] == 11 {
                [
                    vec![12],
                    1u32.to_be_bytes().to_vec(),
                    s(&served),
                    s(b"demo@app"),
                ]
                .concat()
            } else {
                let mut other = b"SSHSIG".to_vec();
                other.extend_from_slice(&[s(b"git"), s(b""), s(b"sha512"), s(&[7; 64])].concat());
                let sig = k1_unlocked().sign(&other, 0).unwrap();
                [vec![14], s(&sig)].concat()
            };
            c.write_all(&(reply.len() as u32).to_be_bytes()).unwrap();
            c.write_all(&reply).unwrap();
        }
    });
    let (_, public) = k1_files(&home);
    let file = put(&home, "p", b"payload\n");
    failed(&sign_file(&home, &public, &file), DENIED);
    fake.join().unwrap();
    assert!(sig_names(&home).is_empty());
    let _ = blob;
}

/// E24-S21 (lead ruling (2)): larsal-sign killed while the question shows
/// leaves no `.sig` and no temporary file, and the agent ends the question
/// (its client hung up).
#[test]
fn e24_s21_a_kill_while_the_question_shows_leaves_nothing() {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let file = put(&app.home, "p", b"payload\n");
    app.script.say(Say::Never);
    let args = [
        os("-Y"),
        os("sign"),
        os("-n"),
        os("git"),
        os("-f"),
        public.as_os_str(),
        file.as_os_str(),
    ];
    let mut child = sign_cmd(Path::new(SIGN), &app.home, &args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let q = app.script.wait_asked(1);
    child.kill().unwrap();
    child.wait().unwrap();
    let t0 = Instant::now();
    while !app.script.cancelled(q.id) {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "the question stayed"
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert!(sig_names(&app.home).is_empty());
}

/// E24-S21 (lead ruling (2)), debug builds: killed at the hold point
/// between the write and the rename, larsal-sign leaves no `.sig`, only
/// its own `<name>.sig.tmp-<random>` (never read); let through the hold,
/// it renames, and no temporary file stays.
#[cfg(debug_assertions)]
#[test]
fn e24_s21_a_kill_at_the_hold_point_leaves_no_sig() {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let file = put(&app.home, "p", b"payload\n");
    let fifo = app.home.join("hold");
    assert!(
        Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let start = || {
        let args = [
            os("-Y"),
            os("sign"),
            os("-n"),
            os("git"),
            os("-f"),
            public.as_os_str(),
            file.as_os_str(),
        ];
        sign_cmd(Path::new(SIGN), &app.home, &args)
            .env("LARSAL_TEST_INSTANCE_DIR", &app.home.0)
            .env("LARSAL_TEST_SIGN_HOLD", &fifo)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let held = |child: &mut Child| {
        let t0 = Instant::now();
        while !sig_names(&app.home)
            .iter()
            .any(|n| n.starts_with("p.sig.tmp-"))
        {
            assert!(child.try_wait().unwrap().is_none(), "ended before the hold");
            assert!(t0.elapsed() < Duration::from_secs(20), "never held");
            thread::sleep(Duration::from_millis(10));
        }
    };
    app.script.say(Say::Once);
    let mut child = start();
    held(&mut child);
    thread::sleep(Duration::from_millis(100));
    child.kill().unwrap();
    child.wait().unwrap();
    let left = sig_names(&app.home);
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(left[0].starts_with("p.sig.tmp-") && left[0].len() == "p.sig.tmp-".len() + 16);
    fs::remove_file(app.home.join(&left[0])).unwrap();
    app.script.say(Say::Once);
    let mut child = start();
    held(&mut child);
    fs::OpenOptions::new()
        .write(true)
        .open(&fifo)
        .unwrap()
        .write_all(b"x")
        .unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(sig_names(&app.home), ["p.sig"]);
}

/// E24-S21 (lead ruling (2)), release builds (`cargo test --release`): the
/// hold point is not in the program, so both variables are ignored and the
/// FIFO is never opened.
#[cfg(not(debug_assertions))]
#[test]
fn e24_s21_release_larsal_sign_ignores_the_hold_variables() {
    let bytes = fs::read(SIGN).unwrap();
    let has = |w: &[u8]| bytes.windows(w.len()).any(|x| x == w);
    assert!(!has(b"LARSAL_TEST_SIGN_HOLD") && !has(b"LARSAL_TEST_INSTANCE_DIR"));
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let file = put(&app.home, "p", b"payload\n");
    let fifo = app.home.join("hold");
    assert!(
        Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    app.script.say(Say::Once);
    let args = [
        os("-Y"),
        os("sign"),
        os("-n"),
        os("git"),
        os("-f"),
        public.as_os_str(),
        file.as_os_str(),
    ];
    let mut child = sign_cmd(Path::new(SIGN), &app.home, &args)
        .env("LARSAL_TEST_INSTANCE_DIR", &app.home.0)
        .env("LARSAL_TEST_SIGN_HOLD", &fifo)
        .spawn()
        .unwrap();
    let t0 = Instant::now();
    while child.try_wait().unwrap().is_none() {
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "held in a release build"
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(sig_names(&app.home), ["p.sig"]);
}

// ---------------------------------------------------------------- E24-S22 verify

/// E24-S22 (INT-06.E24.22, lead ruling (3)): the three verify modes go to
/// `/usr/bin/ssh-keygen` with no connection to Larsal: a listener at
/// Larsal's socket is never called, and stdout, stderr and the exit code
/// are ssh-keygen's own, for a good and a bad signature.
#[test]
fn e24_s22_verify_modes_pass_ssh_keygen_through_and_never_reach_larsal() {
    let home = Home::new();
    fs::create_dir_all(home.join("Library/Application Support/Larsal")).unwrap();
    let listener = UnixListener::bind(home.socket()).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (private, _) = k1_files(&home);
    let payload = put(&home, "p", b"payload\n");
    assert!(
        keygen(&home)
            .args(["-Y", "sign", "-n", "git", "-f"])
            .arg(&private)
            .arg(&payload)
            .output()
            .unwrap()
            .status
            .success()
    );
    fs::write(
        home.join("allowed"),
        format!("demo@example.com namespaces=\"git\" {K1_PUBLIC}\n"),
    )
    .unwrap();
    fs::write(home.join("bad"), b"other payload\n").unwrap();
    let modes: [&[&str]; 4] = [
        &[
            "-Y",
            "find-principals",
            "-f",
            "allowed",
            "-s",
            "p.sig",
            "-Overify-time=20261205120000",
        ],
        &[
            "-Y",
            "verify",
            "-n",
            "git",
            "-f",
            "allowed",
            "-I",
            "demo@example.com",
            "-s",
            "p.sig",
            "-Overify-time=20261205120000",
        ],
        &[
            "-Y",
            "check-novalidate",
            "-n",
            "git",
            "-s",
            "p.sig",
            "-Overify-time=20261205120000",
        ],
        &[
            "-Y",
            "verify",
            "-n",
            "git",
            "-f",
            "allowed",
            "-I",
            "other@example.com",
            "-s",
            "p.sig",
        ],
    ];
    for args in modes {
        for input in ["p", "bad"] {
            let run = |program: &Path| {
                let mut c = sign_cmd(
                    program,
                    &home,
                    &args.iter().map(OsStr::new).collect::<Vec<_>>(),
                );
                c.stdin(fs::File::open(home.join(input)).unwrap())
                    .output()
                    .unwrap()
            };
            let ours = run(Path::new(SIGN));
            let theirs = run(Path::new(KEYGEN));
            assert_eq!(ours.status.code(), theirs.status.code(), "{args:?} {input}");
            assert_eq!(ours.stdout, theirs.stdout, "{args:?} {input}");
            assert_eq!(ours.stderr, theirs.stderr, "{args:?} {input}");
        }
    }
    assert!(listener.accept().is_err(), "Larsal's socket was called");
}

// ---------------------------------------------------------------- E24-S23/S24 relay

/// E24-S23 and E24-S24 (INT-06.E24.23, INT-06.E24.24, lead ruling (6)): a
/// request from the bundle's larsal-sign is frame git-approval: the
/// question's digest line is the SHA-512 of the file in lowercase hex, it
/// is once only (Allow Until Lock is never offered and, answered anyway,
/// signs nothing), no grant is made, and each request is asked.
#[test]
fn e24_s23_a_relayed_request_is_once_only_with_the_files_digest() {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let payload = PAYLOADS[0];
    let file = put(&app.home, "p", payload);
    app.script.say(Say::Once);
    assert!(sign_file(&app.home, &public, &file).status.success());
    let q = app.script.asked().pop().unwrap();
    assert_eq!((q.kind, q.until_lock), (Kind::Git, false));
    assert_eq!(
        q.digest.as_deref(),
        Some(&*format!("SHA-512 payload digest: {}", sha512_hex(payload)))
    );
    assert_eq!(q.fingerprint, common::K1_FINGERPRINT);
    assert_eq!(q.text(), "Local relay · direct caller unknown");
    assert!(app.keyring.grants().is_empty());
    fs::remove_file(app.home.join("p.sig")).unwrap();
    app.script.say(Say::UntilLock);
    failed(&sign_file(&app.home, &public, &file), DENIED);
    assert!(app.keyring.grants().is_empty(), "never remembered");
    app.script.say(Say::Once);
    assert!(sign_file(&app.home, &public, &file).status.success());
    assert_eq!(app.script.asked().len(), 3, "each request is asked");
    assert!(app.script.notices.lock().unwrap().is_empty());
}

/// E24-S24 (lead ruling (2), R2): an ad hoc copy of larsal-sign signed
/// again with the same signing identifier is other code, so it is no
/// relay: its git request gets E24-S3b's question (Allow Until Lock
/// offered for this program instance) with the hex digest line.
#[test]
fn e24_s24_an_ad_hoc_copy_with_the_same_identifier_is_not_the_relay() {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let shown = Command::new("/usr/bin/codesign")
        .args(["-dv", SIGN])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&shown.stderr).into_owned();
    let id = text
        .lines()
        .find_map(|l| l.strip_prefix("Identifier="))
        .unwrap()
        .to_owned();
    let copy = app.home.join("larsal-sign");
    fs::copy(SIGN, &copy).unwrap();
    let signed = Command::new("/usr/bin/codesign")
        .args(["-f", "-s", "-", "-i", &id])
        .arg(&copy)
        .output()
        .unwrap();
    assert!(signed.status.success(), "{}", stderr(&signed));
    let file = put(&app.home, "p", b"payload\n");
    app.script.say(Say::Deny);
    let args = [
        os("-Y"),
        os("sign"),
        os("-n"),
        os("git"),
        os("-f"),
        public.as_os_str(),
        file.as_os_str(),
    ];
    let out = sign_cmd(&copy, &app.home, &args).output().unwrap();
    failed(&out, DENIED);
    let q = app.script.asked().pop().unwrap();
    assert_eq!((q.kind, q.until_lock), (Kind::Approval, true), "{q:?}");
    assert_eq!(
        q.digest.as_deref(),
        Some(&*format!(
            "SHA-512 payload digest: {}",
            sha512_hex(b"payload\n")
        ))
    );
    assert!(q.code.starts_with(&format!(
        "Code: {id} · Not signed by a known developer (ad hoc)"
    )));
    assert!(!q.verified);
}

/// E24-S24 (INT-06.E24.24, lead ruling (6)): the program that started
/// larsal-sign ends while the question shows. larsal-sign sees its parent
/// change, closes the connection (the agent ends the question), writes
/// nothing and ends with its fixed line.
#[test]
fn e24_s24_the_parent_ends_while_the_question_shows() {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let file = put(&app.home, "p", b"payload\n");
    let err = app.home.join("err");
    app.script.say(Say::Never);
    let mut parent = Command::new("/bin/sh")
        .args([
            "-c",
            "\"$1\" -Y sign -n git -f \"$2\" \"$3\" 2>\"$4\" </dev/null & read line",
        ])
        .arg("sh")
        .arg(SIGN)
        .arg(&public)
        .arg(&file)
        .arg(&err)
        .env_clear()
        .env("HOME", &app.home.0)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&app.home.0)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let q = app.script.wait_asked(1);
    parent.stdin.take().unwrap().write_all(b"go\n").unwrap();
    assert!(parent.wait().unwrap().success());
    let t0 = Instant::now();
    while fs::read_to_string(&err).unwrap_or_default() != PARENT {
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "{:?}",
            fs::read_to_string(&err)
        );
        thread::sleep(Duration::from_millis(20));
    }
    let t0 = Instant::now();
    while !app.script.cancelled(q.id) {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "the question stayed"
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert!(sig_names(&app.home).is_empty());
}

// ---------------------------------------------------------------- git

/// Xcode's git, never /usr/bin/git, with the repository's config only.
fn git(home: &Home, repo: &Path) -> Command {
    let mut c = Command::new(GIT);
    c.env_clear()
        .env("HOME", &home.0)
        .env("TMPDIR", home.join("t"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("PATH", "/usr/bin:/bin")
        .current_dir(repo)
        .stdin(Stdio::null());
    c
}

fn git_ok(home: &Home, repo: &Path, args: &[&str]) -> Output {
    let out = git(home, repo).args(args).output().unwrap();
    assert!(out.status.success(), "git {args:?}: {}", stderr(&out));
    out
}

fn git_fails(home: &Home, repo: &Path, args: &[&str]) -> Output {
    let out = git(home, repo).args(args).output().unwrap();
    assert!(
        !out.status.success(),
        "git {args:?} passed: {}",
        stderr(&out)
    );
    out
}

/// A recording stand-in for gpg.ssh.program: logs its argv (NUL between
/// words, LF after each call) and runs larsal-sign with it.
fn recorder(home: &Home) -> (PathBuf, PathBuf) {
    let log = home.join("argv.log");
    let script = home.join("rec.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s\\0' \"$@\" >> '{}'\nprintf '\\n' >> '{}'\nexec '{SIGN}' \"$@\"\n",
            log.display(),
            log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    (script, log)
}

fn calls(log: &Path) -> Vec<Vec<String>> {
    fs::read_to_string(log)
        .unwrap_or_default()
        .split('\n')
        .filter(|c| !c.is_empty())
        .map(|c| {
            c.split('\0')
                .filter(|w| !w.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .collect()
}

/// A repository in `home` set up by the recipe (INT-06.E24.23): its own
/// config only.
fn repo(home: &Home, program: &Path, public: &Path) -> PathBuf {
    let repo = home.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git_ok(home, &repo, &["init", "-q"]);
    for (k, v) in [
        ("user.name", "Demo"),
        ("user.email", "demo@example.com"),
        ("gpg.format", "ssh"),
        ("gpg.ssh.program", program.to_str().unwrap()),
        ("user.signingkey", public.to_str().unwrap()),
        ("commit.gpgsign", "true"),
        ("tag.gpgsign", "true"),
    ] {
        git_ok(home, &repo, &["config", k, v]);
    }
    fs::write(repo.join("a.txt"), b"demo\n").unwrap();
    git_ok(home, &repo, &["add", "a.txt"]);
    repo
}

/// E24-S23 (INT-06.E24.20 to INT-06.E24.23, lead ruling (5)): git signs a
/// commit and an annotated tag through larsal-sign (first through a
/// recording stand-in, then larsal-sign itself), and `git verify-commit`,
/// `git verify-tag` and `ssh-keygen -Y verify` accept them with an
/// allowed-signers file. The argv git passes is logged: Xcode's git 2.54.0
/// passes the words of P14's git 2.56 call (`-U` with a `key::` key, see
/// e24_s23_the_recipe_as_given_signs_through_a_key_literal_with_minus_u).
/// A Deny leaves no commit and no `.sig`.
#[test]
fn e24_s23_git_signs_and_verifies_a_commit_and_a_tag() {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let version = git_ok(&app.home, &app.home.0, &["--version"]);
    println!("{}", String::from_utf8_lossy(&version.stdout).trim());
    let (rec, log) = recorder(&app.home);
    let repo = repo(&app.home, &rec, &public);
    app.script.say(Say::Once);
    git_ok(
        &app.home,
        &repo,
        &["commit", "-q", "-m", "signed by Larsal"],
    );
    app.script.say(Say::Once);
    git_ok(&app.home, &repo, &["tag", "-s", "-m", "v1", "v1"]);
    // An allowed-signers file without this key: git finds no principal and
    // checks the signature with check-novalidate only.
    let allowed = app.home.join("allowed_signers");
    fs::write(
        &allowed,
        format!("demo@example.com namespaces=\"git\" {K2S_PUBLIC}\n"),
    )
    .unwrap();
    git_ok(
        &app.home,
        &repo,
        &[
            "config",
            "gpg.ssh.allowedSignersFile",
            allowed.to_str().unwrap(),
        ],
    );
    let shown = git(&app.home, &repo)
        .args(["log", "--show-signature", "-1"])
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&shown.stdout),
        stderr(&shown)
    );
    assert!(text.contains("Good \"git\" signature"), "{text}");
    git_fails(&app.home, &repo, &["verify-commit", "HEAD"]);
    fs::write(
        &allowed,
        format!("demo@example.com namespaces=\"git\" {K1_PUBLIC}\n"),
    )
    .unwrap();
    git_ok(&app.home, &repo, &["verify-commit", "HEAD"]);
    git_ok(&app.home, &repo, &["verify-tag", "v1"]);
    let logged = calls(&log);
    for c in &logged {
        println!("git called: {c:?}");
    }
    let modes: Vec<&str> = logged.iter().map(|c| c[1].as_str()).collect();
    for m in ["sign", "find-principals", "verify", "check-novalidate"] {
        assert!(modes.contains(&m), "{m} not called: {modes:?}");
    }
    for c in logged.iter().filter(|c| c[1] == "sign") {
        // P14: -Y sign -n git -f PUBLIC_KEY [-U] PAYLOAD_FILE.
        assert_eq!(
            &c[..6],
            ["-Y", "sign", "-n", "git", "-f", public.to_str().unwrap()]
        );
        assert_eq!(c.len(), 7, "{c:?}");
        assert!(c[6].starts_with(app.home.join("t").to_str().unwrap()));
    }
    let asked = app.script.asked();
    assert_eq!(asked.len(), 2);
    assert!(asked.iter().all(|q| q.kind == Kind::Git && !q.until_lock));
    // larsal-sign itself, then a Deny.
    git_ok(&app.home, &repo, &["config", "gpg.ssh.program", SIGN]);
    fs::write(repo.join("a.txt"), b"demo 2\n").unwrap();
    git_ok(&app.home, &repo, &["add", "a.txt"]);
    app.script.say(Say::Once);
    git_ok(&app.home, &repo, &["commit", "-q", "-m", "second"]);
    git_ok(&app.home, &repo, &["verify-commit", "HEAD"]);
    let head = git_ok(&app.home, &repo, &["rev-parse", "HEAD"]).stdout;
    fs::write(repo.join("a.txt"), b"demo 3\n").unwrap();
    git_ok(&app.home, &repo, &["add", "a.txt"]);
    app.script.say(Say::Deny);
    git_fails(&app.home, &repo, &["commit", "-q", "-m", "denied"]);
    assert_eq!(
        git_ok(&app.home, &repo, &["rev-parse", "HEAD"]).stdout,
        head,
        "no commit"
    );
    let left: Vec<String> = app
        .home
        .names("t")
        .into_iter()
        .filter(|n| n.contains(".sig"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    // ssh-keygen -Y verify on a file larsal-sign signed.
    let file = put(&app.home, "p", b"payload\n");
    app.script.say(Say::Once);
    assert!(sign_file(&app.home, &public, &file).status.success());
    let verify = |args: &[&str], payload: &[u8]| {
        let mut c = keygen(&app.home)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(payload).unwrap();
        c.wait().unwrap().success()
    };
    let good = [
        "-Y",
        "verify",
        "-f",
        "allowed_signers",
        "-I",
        "demo@example.com",
        "-n",
        "git",
        "-s",
        "p.sig",
    ];
    assert!(verify(&good, b"payload\n"));
}

/// E24-S23 (INT-06.E24.23, lead ruling (5)): what must fail does. A wrong
/// principal, a revoked key (a key list and a KRL that `ssh-keygen -k`
/// made), a key outside its validity, a wrong namespace and a changed
/// payload: git and ssh-keygen refuse each. C1-F9: a revoked or expired
/// key is refused for its reason, read in git's and ssh-keygen's words
/// ("Could not verify signature.", "key has expired"), not by the exit
/// code only.
#[test]
fn e24_s23_c1_f9_wrong_principal_revoked_expired_namespace_and_changed_payload_fail() {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let repo = repo(&app.home, Path::new(SIGN), &public);
    app.script.say(Say::Once);
    git_ok(&app.home, &repo, &["commit", "-q", "-m", "signed"]);
    let file = put(&app.home, "p", b"payload\n");
    app.script.say(Say::Once);
    assert!(sign_file(&app.home, &public, &file).status.success());
    let allowed = app.home.join("allowed_signers");
    let set = |line: String| fs::write(&allowed, line).unwrap();
    let a = allowed.to_str().unwrap();
    git_ok(
        &app.home,
        &repo,
        &["config", "gpg.ssh.allowedSignersFile", a],
    );
    // ssh-keygen's verdict and its words (stdout and stderr).
    let says = |args: &[&str], payload: &[u8]| {
        let mut c = keygen(&app.home)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(payload).unwrap();
        let out = c.wait_with_output().unwrap();
        let words = format!("{}{}", String::from_utf8_lossy(&out.stdout), stderr(&out));
        (out.status.success(), words)
    };
    let verify = |args: &[&str], payload: &[u8]| says(args, payload).0;
    // git's words for a refusal.
    let git_says = |args: &[&str]| {
        let out = git_fails(&app.home, &repo, args);
        format!("{}{}", String::from_utf8_lossy(&out.stdout), stderr(&out))
    };
    const REVOKED: &str = "Could not verify signature.";
    const EXPIRED: &str = "key has expired";
    let base = |id: &'static str, ns: &'static str| {
        [
            "-Y",
            "verify",
            "-f",
            "allowed_signers",
            "-I",
            id,
            "-n",
            ns,
            "-s",
            "p.sig",
        ]
    };
    set(format!("demo@example.com namespaces=\"git\" {K1_PUBLIC}\n"));
    git_ok(&app.home, &repo, &["verify-commit", "HEAD"]);
    assert!(
        verify(&base("demo@example.com", "git"), b"payload\n"),
        "control"
    );
    // A wrong principal; for git, a key no principal is allowed to use.
    assert!(!verify(&base("other@example.com", "git"), b"payload\n"));
    set(format!(
        "demo@example.com namespaces=\"git\" {K2S_PUBLIC}\n"
    ));
    git_fails(&app.home, &repo, &["verify-commit", "HEAD"]);
    // A wrong namespace.
    set(format!(
        "demo@example.com namespaces=\"file\" {K1_PUBLIC}\n"
    ));
    git_fails(&app.home, &repo, &["verify-commit", "HEAD"]);
    set(format!("demo@example.com namespaces=\"git\" {K1_PUBLIC}\n"));
    assert!(!verify(&base("demo@example.com", "file"), b"payload\n"));
    // A changed payload.
    assert!(!verify(&base("demo@example.com", "git"), b"payload!\n"));
    // A revoked key: a key list, then a KRL made by ssh-keygen -k.
    let revoked = app.home.join("revoked");
    fs::write(&revoked, format!("{K1_PUBLIC}\n")).unwrap();
    git_ok(
        &app.home,
        &repo,
        &[
            "config",
            "gpg.ssh.revocationFile",
            revoked.to_str().unwrap(),
        ],
    );
    let said = git_says(&["verify-commit", "HEAD"]);
    assert!(said.contains(REVOKED), "{said}");
    let r = [
        "-Y",
        "verify",
        "-f",
        "allowed_signers",
        "-I",
        "demo@example.com",
        "-n",
        "git",
        "-s",
        "p.sig",
        "-r",
        "revoked",
    ];
    let (ok, said) = says(&r, b"payload\n");
    assert!(!ok && said.contains(REVOKED), "{said}");
    let krl = keygen(&app.home)
        .args(["-k", "-f", "krl", "k1.pub"])
        .output()
        .unwrap();
    assert!(krl.status.success(), "{}", stderr(&krl));
    git_ok(
        &app.home,
        &repo,
        &[
            "config",
            "gpg.ssh.revocationFile",
            app.home.join("krl").to_str().unwrap(),
        ],
    );
    let said = git_says(&["verify-commit", "HEAD"]);
    assert!(said.contains(REVOKED), "{said}");
    let r = [
        "-Y",
        "verify",
        "-f",
        "allowed_signers",
        "-I",
        "demo@example.com",
        "-n",
        "git",
        "-s",
        "p.sig",
        "-r",
        "krl",
    ];
    let (ok, said) = says(&r, b"payload\n");
    assert!(!ok && said.contains(REVOKED), "{said}");
    git_ok(
        &app.home,
        &repo,
        &["config", "--unset", "gpg.ssh.revocationFile"],
    );
    git_ok(&app.home, &repo, &["verify-commit", "HEAD"]);
    // A key outside its validity: valid-before passed, at the commit's
    // time (git) and at the time given (-Overify-time).
    set(format!(
        "demo@example.com namespaces=\"git\",valid-before=\"20200101\" {K1_PUBLIC}\n"
    ));
    let said = git_says(&["verify-commit", "HEAD"]);
    assert!(said.contains(EXPIRED), "{said}");
    let t = [
        "-Y",
        "verify",
        "-f",
        "allowed_signers",
        "-I",
        "demo@example.com",
        "-n",
        "git",
        "-s",
        "p.sig",
        "-Overify-time=20261205120000",
    ];
    let (ok, said) = says(&t, b"payload\n");
    assert!(!ok && said.contains(EXPIRED), "{said}");
}

/// E24-S23 (INT-06.E24.23, lead ruling (4)): frame git-setup's recipe is git
/// config file syntax that git reads back as written, with a bundle path
/// that holds a space, a double quote, `#` and `;`; the same value written
/// by `git config --file` reads back the same. The public key and the
/// allowed-signers example (an explicit principal, `namespaces="git"`).
#[test]
fn e24_s23_the_recipe_reads_back_in_git_with_a_spaced_quoted_path() {
    let home = Home::new();
    let program = format!(
        "{}/My \"Apps\" #1;/Larsal.app/Contents/MacOS/larsal-sign",
        home.0.display()
    );
    let r = larsal_ffi::ssh::git_recipe(&program, &public_blob(K1_PUBLIC), "demo@app");
    fs::write(home.join("recipe"), format!("{}{}", r.recipe, r.tag)).unwrap();
    let get = |file: &str, key: &str| {
        let out = git_ok(&home, &home.0, &["config", "--file", file, "--get", key]);
        String::from_utf8(out.stdout).unwrap()
    };
    assert_eq!(get("recipe", "gpg.ssh.program"), format!("{program}\n"));
    assert_eq!(get("recipe", "gpg.format"), "ssh\n");
    assert_eq!(
        get("recipe", "user.signingkey"),
        format!("key::{K1_PUBLIC}\n")
    );
    assert_eq!(get("recipe", "commit.gpgsign"), "true\n");
    assert_eq!(get("recipe", "tag.gpgsign"), "true\n");
    git_ok(
        &home,
        &home.0,
        &["config", "--file", "written", "gpg.ssh.program", &program],
    );
    assert_eq!(get("written", "gpg.ssh.program"), format!("{program}\n"));
    assert_eq!(r.public_key, format!("{K1_PUBLIC} demo@app"));
    assert_eq!(
        r.allowed_signers,
        format!("you@example.com namespaces=\"git\" {K1_PUBLIC}")
    );
    assert_eq!(larsal_ffi::ssh::git_config_value("ssh"), "ssh");
    assert_eq!(
        larsal_ffi::ssh::git_config_value("a\\b\"c"),
        "\"a\\\\b\\\"c\""
    );
}

/// E24-S23 (INT-06.E24.21, INT-06.E24.23): the recipe exactly as frame
/// git-setup gives it, with `user.signingkey = "key::<public key>"`: git
/// writes that key to a temporary file of its own and calls larsal-sign
/// with `-U` (P14's form `-Y sign -n git -f KEY -U FILE`), the agent asks
/// once, and the commit verifies. git removes its temporary files.
#[test]
fn e24_s23_the_recipe_as_given_signs_through_a_key_literal_with_minus_u() {
    let app = larsal(&[K1.as_bytes()]);
    let (rec, log) = recorder(&app.home);
    let r = larsal_ffi::ssh::git_recipe(rec.to_str().unwrap(), &public_blob(K1_PUBLIC), "demo@app");
    let repo = app.home.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git_ok(&app.home, &repo, &["init", "-q"]);
    let config = repo.join(".git/config");
    let mut text = fs::read_to_string(&config).unwrap();
    text.push_str(&r.recipe);
    text.push_str("[user]\n\tname = Demo\n\temail = demo@example.com\n");
    fs::write(&config, text).unwrap();
    fs::write(repo.join("a.txt"), b"demo\n").unwrap();
    git_ok(&app.home, &repo, &["add", "a.txt"]);
    app.script.say(Say::Once);
    git_ok(
        &app.home,
        &repo,
        &["commit", "-q", "-m", "signed by the recipe"],
    );
    let allowed = app.home.join("allowed_signers");
    fs::write(
        &allowed,
        format!("demo@example.com namespaces=\"git\" {K1_PUBLIC}\n"),
    )
    .unwrap();
    git_ok(
        &app.home,
        &repo,
        &[
            "config",
            "gpg.ssh.allowedSignersFile",
            allowed.to_str().unwrap(),
        ],
    );
    git_ok(&app.home, &repo, &["verify-commit", "HEAD"]);
    let signs: Vec<Vec<String>> = calls(&log).into_iter().filter(|c| c[1] == "sign").collect();
    assert_eq!(signs.len(), 1, "{signs:?}");
    let c = &signs[0];
    println!("git called: {c:?}");
    assert_eq!(&c[..5], ["-Y", "sign", "-n", "git", "-f"]);
    assert_eq!((c.len(), c[6].as_str()), (8, "-U"), "{c:?}");
    let asked = app.script.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!((asked[0].kind, asked[0].until_lock), (Kind::Git, false));
    assert!(app.home.names("t").is_empty(), "{:?}", app.home.names("t"));
}

/// E24-S21 (lead ruling (2)): larsal-sign reads only HOME (its socket), TZ
/// (handed to ssh-keygen's verify modes) and, inside the debug-only hold
/// point, the two test switches; never the password database. The same
/// automated read of the code as int10_16_a's for larsal.
#[test]
fn e24_s21_larsal_sign_reads_only_home_tz_and_the_debug_switches() {
    let code =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/sign.rs")).unwrap();
    let hold = code.find("fn hold()").unwrap();
    let mut read = Vec::new();
    for (i, _) in code.match_indices("env::var") {
        let call = &code[i..code[i..].find(')').map_or(code.len(), |e| i + e)];
        let name = [
            "HOME",
            "TZ",
            "LARSAL_TEST_INSTANCE_DIR",
            "LARSAL_TEST_SIGN_HOLD",
        ]
        .into_iter()
        .find(|n| call.contains(&format!("\"{n}\"")));
        let name = name.unwrap_or_else(|| panic!("{call}"));
        if name.starts_with("LARSAL_TEST_") {
            assert!(i > hold, "{name} is read outside the hold point");
        }
        read.push(name);
    }
    read.sort_unstable();
    assert_eq!(
        read,
        [
            "HOME",
            "LARSAL_TEST_INSTANCE_DIR",
            "LARSAL_TEST_SIGN_HOLD",
            "TZ"
        ]
    );
    for other in ["home_dir", "getpw", "getuid", "SSH_AUTH_SOCK\")"] {
        assert!(!code.contains(other), "{other}");
    }
}

/// C2-F1: git writes its buffer in TMPDIR (in /tmp, a link to private/tmp
/// on macOS, when TMPDIR is unset). A TMPDIR whose last part is a link to a
/// real folder of this test, given as `…/lt` and as `…/lt/`, signs: one
/// question each, the commit verifies, git exits 0, and nothing (no `.sig`,
/// no `.sig.tmp-*`) is left in the real folder. The link stands for /tmp:
/// git and larsal-sign never run with TMPDIR unset or under /tmp here.
#[test]
fn c2_f1_a_linked_tmpdir_signs() {
    let app = larsal(&[K1.as_bytes()]);
    let (_, public) = k1_files(&app.home);
    let repo = repo(&app.home, Path::new(SIGN), &public);
    let real = app.home.join("lt-real");
    fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, app.home.join("lt")).unwrap();
    let allowed = put(
        &app.home,
        "allowed_signers",
        format!("demo@example.com namespaces=\"git\" {K1_PUBLIC}\n").as_bytes(),
    );
    git_ok(
        &app.home,
        &repo,
        &[
            "config",
            "gpg.ssh.allowedSignersFile",
            allowed.to_str().unwrap(),
        ],
    );
    for tmpdir in ["lt", "lt/"] {
        let asked = app.script.asked().len();
        app.script.say(Say::Once);
        let out = git(&app.home, &repo)
            .env("TMPDIR", format!("{}/{tmpdir}", app.home.0.display()))
            .args(["commit", "-q", "--allow-empty", "-m", tmpdir])
            .output()
            .unwrap();
        assert!(out.status.success(), "{tmpdir}: {}", stderr(&out));
        assert_eq!(
            app.script.asked().len(),
            asked + 1,
            "{tmpdir}: one question"
        );
        git_ok(&app.home, &repo, &["verify-commit", "HEAD"]);
        assert!(
            app.home.names("lt-real").is_empty(),
            "{tmpdir}: {:?}",
            app.home.names("lt-real")
        );
    }
}

/// C1-F5 (mutant K31): a recipe value that holds `#` or `;` and nothing
/// else to quote is written in double quotes (git would read the rest as
/// a comment) and reads back exact through `git config --file`.
#[test]
fn c1_f5_a_value_with_hash_or_semicolon_is_quoted_and_reads_back() {
    let home = Home::new();
    for value in [
        "/Apps/Larsal#2.app/Contents/MacOS/larsal-sign",
        "/Apps/Larsal;2.app/Contents/MacOS/larsal-sign",
    ] {
        let quoted = larsal_ffi::ssh::git_config_value(value);
        assert_eq!(quoted, format!("\"{value}\""));
        fs::write(
            home.join("config"),
            format!("[gpg \"ssh\"]\n\tprogram = {quoted}\n"),
        )
        .unwrap();
        let out = git_ok(
            &home,
            &home.0,
            &["config", "--file", "config", "--get", "gpg.ssh.program"],
        );
        assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("{value}\n"));
    }
}
