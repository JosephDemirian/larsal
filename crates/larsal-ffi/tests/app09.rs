//! APP-09 cases that run the built Mac app, `Larsal.app/Contents/MacOS/Larsal`, as
//! check.sh builds it (Debug, `target/xcode`). Not part of `cargo test
//! --workspace`, which runs before the app is built: check.sh runs
//! `cargo test -p larsal-ffi --test app09` after `xcodebuild test`.
//!
//! Debug builds only: each test sets its own instance folder through the
//! debug-only test variable (a release build reads no environment variable,
//! LD-48), so every lock and socket here has the debug names of APP-09.29.
//! Every app a test starts is stopped when the test ends, and runs hidden
//! (`HIDDEN_VARIABLE`): no window, never the active app. Tests that start a
//! primary run one at a time.
#![cfg(debug_assertions)]

use larsal_ffi::instance::{
    HIDDEN_VARIABLE, LOCKED, NO_ANSWER, NOT_RUNNING, PASSED_ON, TEST_DIR_VARIABLE,
};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const APP: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/xcode/Build/Products/Debug/Larsal.app/Contents/MacOS/Larsal"
);
const PROBE: &[u8] = b"{\"v\":1,\"cmd\":\"lock\"}\n"; // answered, and raises no window

static WINDOWS: Mutex<()> = Mutex::new(());

fn one_at_a_time() -> MutexGuard<'static, ()> {
    WINDOWS.lock().unwrap_or_else(|e| e.into_inner())
}

struct Dir(PathBuf);

impl Dir {
    fn new(case: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("a09-{}-{case}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .unwrap();
        }
        Self(dir)
    }
    fn lock(&self) -> PathBuf {
        self.0.join("app.larsal.desktop-debug.lock")
    }
    fn socket(&self) -> PathBuf {
        self.0.join("app.larsal.desktop-debug.sock")
    }
    /// A demo file (not a vault: nothing opens files before E5-S2).
    fn file(&self, name: &str) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, b"demo").unwrap();
        path.to_str().unwrap().to_string()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn app(dir: &Dir) -> Command {
    assert!(
        std::path::Path::new(APP).exists(),
        "no {APP}: run scripts/build-core.sh and xcodebuild first (check.sh G2)"
    );
    let mut command = Command::new(APP);
    // No window, never active: these launches must not take the screen.
    command
        .env(TEST_DIR_VARIABLE, &dir.0)
        .env(HIDDEN_VARIABLE, "1")
        .stdin(Stdio::null());
    command
}

/// A launch that must end by itself: exit code, stdout, stderr.
fn run(dir: &Dir, args: &[&str]) -> (Option<i32>, String, String) {
    let mut child = app(dir)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the launch {args:?} did not end");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
    (out.status.code(), text(out.stdout), text(out.stderr))
}

/// One request line on the channel; the answer, or `None` when the primary
/// closed without one.
fn ask(dir: &Dir, line: &[u8]) -> Option<String> {
    let mut stream = UnixStream::connect(dir.socket()).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let _ = stream.write_all(line); // a refused long line may break the pipe
    let mut answer = String::new();
    match stream.read_to_string(&mut answer) {
        Ok(_) if !answer.is_empty() => Some(answer),
        _ => None,
    }
}

/// A primary started by the test, stopped (and continued first) when dropped.
struct Primary(Child);

impl Primary {
    fn start(dir: &Dir) -> Self {
        let child = app(dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self::answering(dir, child)
    }
    /// Waits until the primary answers on its channel (the window exists then).
    fn answering(dir: &Dir, child: Child) -> Self {
        let primary = Self(child);
        let deadline = Instant::now() + Duration::from_secs(30);
        while ask(dir, PROBE).as_deref() != Some("{\"ok\":true}\n") {
            assert!(Instant::now() < deadline, "the primary did not start");
            std::thread::sleep(Duration::from_millis(100));
        }
        primary
    }
    fn signal(&self, name: &str) {
        let status = Command::new("/bin/kill")
            .args([format!("-{name}"), self.0.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }
    /// The exit code once it ends, waiting at most 10 seconds.
    fn exit_code(&mut self) -> Option<i32> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status.code();
            }
            assert!(Instant::now() < deadline, "the primary did not quit");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Primary {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            self.signal("CONT");
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[test]
fn app09_2_a_unknown_flag_leaves_the_primary_alone() {
    let _one = one_at_a_time();
    let dir = Dir::new("2a");
    let _primary = Primary::start(&dir);
    let (code, out, err) = run(&dir, &["--bogus"]);
    assert_eq!(code, Some(1));
    assert_eq!(
        err,
        "Unknown flag: --bogus. Run Larsal --help for the list of flags.\n"
    );
    assert!(out.is_empty());
    assert_eq!(ask(&dir, PROBE).as_deref(), Some("{\"ok\":true}\n"));
}

#[test]
fn app09_2_b_key_file_without_value() {
    let dir = Dir::new("2b");
    let (code, _, err) = run(&dir, &["--key-file"]);
    assert_eq!(code, Some(1));
    assert_eq!(
        err,
        "The flag --key-file needs a value. Run Larsal --help for the list of flags.\n"
    );
    assert!(!dir.lock().exists(), "the instance check ran");
}

#[test]
fn app09_3_a_help_lists_the_flags_and_exits() {
    let dir = Dir::new("3a");
    let (code, out, err) = run(&dir, &["--help"]);
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert_eq!(out, larsal_ffi::cli::HELP);
    assert!(!dir.lock().exists(), "the instance check ran");
}

#[test]
fn app09_3_b_version_wins_over_help() {
    let dir = Dir::new("3b");
    for args in [&["--version"][..], &["-v", "--help"][..]] {
        let (code, out, _) = run(&dir, args);
        assert_eq!(code, Some(0));
        assert_eq!(out, format!("Larsal {}\n", env!("CARGO_PKG_VERSION")));
    }
}

#[test]
fn app09_4_a_debug_info_names_no_path() {
    let dir = Dir::new("4a");
    let (code, out, _) = run(&dir, &["--debug-info"]);
    assert_eq!(code, Some(0));
    for line in [
        "Larsal ",
        "Build type: debug",
        "Shell: SwiftUI (native)",
        "Web engine: none",
        "Operating system: macOS ",
        "CPU architecture: ",
        "Kernel: Darwin ",
        "Features built in: ",
        "Crypto crates: aes ",
    ] {
        assert!(out.contains(line), "{line}\n{out}");
    }
    assert!(!out.contains('/'), "{out}");
    assert!(!dir.lock().exists(), "the instance check ran");
}

#[test]
fn app09_8_a_after_kill_9_the_next_launch_is_primary() {
    let _one = one_at_a_time();
    let dir = Dir::new("8a");
    let mut first = Primary::start(&dir);
    first.signal("KILL");
    let _ = first.exit_code();
    assert!(dir.socket().exists(), "a leftover socket file");
    let _second = Primary::start(&dir);
    let (code, _, err) = run(&dir, &[]);
    assert_eq!((code, err), (Some(0), format!("{PASSED_ON}\n")));
}

#[test]
fn app09_8_b_folder_at_the_lock_path_refuses_to_start() {
    let dir = Dir::new("8b");
    std::fs::create_dir(dir.lock()).unwrap();
    let a = dir.file("a.larsalvault");
    let (code, _, err) = run(&dir, &[&a]);
    assert_eq!(code, Some(1));
    let want = format!(
        "Larsal cannot start: the instance lock {} could not be created (Is a directory",
        dir.lock().display()
    );
    assert!(err.starts_with(&want), "{err}");
    assert!(!dir.socket().exists());
}

#[test]
fn app09_9_a_stopped_primary_gives_m09_05() {
    let _one = one_at_a_time();
    let dir = Dir::new("9a");
    let primary = Primary::start(&dir);
    primary.signal("STOP");
    let a = dir.file("a.larsalvault");
    let started = Instant::now();
    let (code, _, err) = run(&dir, &[&a]);
    assert_eq!((code, err), (Some(1), format!("{NO_ANSWER}\n")));
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn app09_10_c_second_launch_activates_the_primary() {
    let _one = one_at_a_time();
    let dir = Dir::new("10c");
    let _primary = Primary::start(&dir);
    let (code, out, err) = run(&dir, &[]);
    assert_eq!(
        (code, out, err),
        (Some(0), String::new(), format!("{PASSED_ON}\n"))
    );
}

#[test]
fn app09_10_ab_open_is_passed_on_and_stdin_is_not_read() {
    let _one = one_at_a_time();
    let dir = Dir::new("10ab");
    let _primary = Primary::start(&dir);
    let b = dir.file("b.larsalvault");
    // 10-a: a file goes to the primary as an open request.
    let (code, out, err) = run(&dir, &[&b]);
    assert_eq!(
        (code, out, err),
        (Some(0), String::new(), format!("{PASSED_ON}\n"))
    );
    // 10-b: with F06 a secondary prints no M09-08 and passes no password on.
    let (code, out, err) = run(&dir, &["--password-stdin", &b]);
    assert_eq!(
        (code, out, err),
        (Some(0), String::new(), format!("{PASSED_ON}\n"))
    );
}

#[test]
fn app09_16_a_the_primary_reads_one_password_line_per_file() {
    let _one = one_at_a_time();
    let dir = Dir::new("16a");
    let a = dir.file("a.larsalvault");
    let mut child = app(&dir)
        .args(["--password-stdin", &a])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"demo-pass-a\n")
        .unwrap();
    let mut out = child.stdout.take().unwrap();
    let _primary = Primary::answering(&dir, child);
    // M09-08 before the line, then nothing: the password is never printed.
    let mut prompt = [0; 16];
    out.read_exact(&mut prompt).unwrap();
    assert_eq!(&prompt, b"Vault password: ");
}

#[test]
fn app09_12_a_lock_request_is_delivered() {
    let _one = one_at_a_time();
    let dir = Dir::new("10l");
    let _primary = Primary::start(&dir);
    let b = dir.file("b.larsalvault");
    let (code, _, err) = run(&dir, &["--lock", &b]);
    assert_eq!((code, err), (Some(0), format!("{LOCKED}\n")));
}

#[test]
fn app09_11_a_lock_without_an_instance() {
    let dir = Dir::new("11a");
    let (code, _, err) = run(&dir, &["--lock"]);
    assert_eq!((code, err), (Some(0), format!("{NOT_RUNNING}\n")));
    assert!(!dir.socket().exists(), "a window started");
}

#[test]
fn app09_11_b_lock_with_a_stopped_primary_gives_m09_05() {
    let _one = one_at_a_time();
    let dir = Dir::new("11b");
    let primary = Primary::start(&dir);
    primary.signal("STOP");
    let (code, _, err) = run(&dir, &["--lock"]);
    assert_eq!((code, err), (Some(1), format!("{NO_ANSWER}\n")));
}

#[test]
fn app09_13_abc_channel_limits() {
    let _one = one_at_a_time();
    let dir = Dir::new("13");
    let _primary = Primary::start(&dir);
    // 13-a: a 70,000-byte line is closed without an answer.
    let mut long = b"{\"v\":1,\"cmd\":\"activate\",\"x\":\"".to_vec();
    long.resize(69_999, b'a');
    long.push(b'\n');
    assert_eq!(ask(&dir, &long), None);
    // 13-b: a relative path is closed without an answer.
    assert_eq!(
        ask(
            &dir,
            b"{\"v\":1,\"cmd\":\"open\",\"paths\":[\"a.larsalvault\"]}\n"
        ),
        None
    );
    // 13-c: activate is answered.
    assert_eq!(
        ask(&dir, b"{\"v\":1,\"cmd\":\"activate\"}\n").as_deref(),
        Some("{\"ok\":true}\n")
    );
}

#[test]
fn app09_27_a_int_term_quit_end_with_exit_code_0() {
    let _one = one_at_a_time();
    for signal in ["INT", "TERM", "QUIT"] {
        let dir = Dir::new(&format!("27a-{signal}"));
        let mut primary = Primary::start(&dir);
        primary.signal(signal);
        assert_eq!(primary.exit_code(), Some(0), "SIG{signal}");
    }
}

#[test]
fn app09_27_b_hangup_is_ignored() {
    let _one = one_at_a_time();
    let dir = Dir::new("27b");
    let mut primary = Primary::start(&dir);
    primary.signal("HUP");
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        primary.0.try_wait().unwrap().is_none(),
        "SIGHUP ended the app"
    );
    assert_eq!(ask(&dir, PROBE).as_deref(), Some("{\"ok\":true}\n"));
}

/// APP-09.20 a (APP-01.17): the start reopens the vaults open at the last
/// quit, locked, in the saved order, then the one shown last; the file
/// argument opens after them (APP-09.1 steps 11 and 12).
#[test]
fn app09_20_a_start_reopens_the_previous_vaults_then_the_file_argument() {
    let _one = one_at_a_time();
    let dir = Dir::new("20a");
    let demo = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/option-a-personal.larsalvault"
    );
    let vault = |name: &str| {
        let path = dir.0.join(name);
        std::fs::copy(demo, &path).unwrap();
        path.to_str().unwrap().to_string()
    };
    let (a, b, k) = (
        vault("a.larsalvault"),
        vault("b.larsalvault"),
        vault("k.larsalvault"),
    );
    let settings = dir.0.join("settings");
    std::fs::create_dir_all(&settings).unwrap();
    let state = settings.join("state_debug.json");
    let saved = larsal_model::json!({"state.open_at_quit": [a, b.clone()], "state.last_active": b});
    std::fs::write(&state, saved.to_string()).unwrap();
    let child = app(&dir)
        .arg(&k)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _primary = Primary::answering(&dir, child);
    let recent = || -> Vec<String> {
        let text = std::fs::read(&state).unwrap_or_default();
        let value = larsal_model::json::from_slice(&text).unwrap_or_default();
        value["state.recent"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p.as_str()?.rsplit('/').next().map(str::to_string))
            .collect()
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    while recent().len() < 3 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        recent(),
        ["k.larsalvault", "b.larsalvault", "a.larsalvault"]
    );
}

// E24-S3c (lead ruling (2), (5), (7)): git signs through the larsal-sign
// inside this debug Larsal.app, answered through the debug-only SSH
// question seam (`ssh_seam.rs`). Demo data only: a key ssh-keygen makes
// here, a vault made here, a throwaway repository and HOME under TMPDIR.

const GIT: &str = "/Applications/Xcode.app/Contents/Developer/usr/bin/git";
const SIGN_PASS: &str = "demo-sign-pass";

/// The demo vault in `dir`: one entry whose key the agent offers.
fn sign_vault(dir: &std::path::Path, key: Vec<u8>) -> String {
    use larsal_crypto::kdf::Host;
    use larsal_crypto::secret::{SecretBytes, SecretString};
    use larsal_format::keys::Credentials;
    use larsal_format::limits::Limits;
    use larsal_format::{Saved, save};
    use larsal_model::entry::Field;
    use larsal_model::{Argon2Kind, Attachment, Encryption, Entry, Group, Kdf, Time, Uuid, Vault};
    use larsal_sshagent::{SETTINGS_NAME, Settings, Source};
    use std::sync::Arc;
    let now = Time::from_unix(1_700_000_000).unwrap();
    let settings = Settings {
        allow: true,
        add_at_open: true,
        source: Source::Attachment,
        attachment_name: "id_key".into(),
        ..Settings::default()
    };
    let mut e = Entry::new(Uuid([7; 16]), now);
    e.set_field(
        "Title".to_owned(),
        Field {
            value: SecretString::new("Git demo key".to_owned()),
            protected: false,
        },
    );
    let att = |name: &str, bytes: Vec<u8>| Attachment {
        name: name.into(),
        data: Arc::new(SecretBytes::new(bytes)),
    };
    e.attachments = vec![
        att("id_key", key),
        att(
            std::str::from_utf8(&SETTINGS_NAME).unwrap(),
            settings.write().unwrap(),
        ),
    ];
    let mut root = Group::new(Uuid([1; 16]), "Demo".to_owned(), now);
    root.entries = vec![e];
    let mut vault = Vault::new(root, now);
    vault.encryption = Encryption {
        kdf: Kdf::Argon2 {
            kind: Argon2Kind::Id,
            iterations: 2,
            memory_kib: 1024,
            lanes: 1,
        },
        ..Encryption::default()
    };
    let password = SecretString::new(SIGN_PASS.to_owned());
    let credentials = Credentials {
        password: Some(&password),
        key_file: None,
        hardware_key: None,
    };
    let mut host = Host {
        physical_memory: 8 << 30,
        logical_processors: 4,
        argon2_record: None,
        aes_record: None,
    };
    let Ok(Saved::File(saved)) = save(
        &vault,
        &credentials,
        None,
        &mut host,
        &Limits::DEFAULT,
        None,
        larsal_platform::macos::unix_time,
    ) else {
        panic!("save the demo vault");
    };
    let path = dir.join("git-demo.larsalvault");
    std::fs::write(&path, &saved.bytes).unwrap();
    path.to_str().unwrap().to_owned()
}

/// A tool by full path, with only `home`'s variables.
fn tool_in(program: &str, home: &std::path::Path) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("TMPDIR", home.join("t"))
        .env("XDG_CONFIG_HOME", home.join("xdg"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::null());
    command
}

fn ok(command: &mut Command) -> String {
    let out = command.output().unwrap();
    assert!(out.status.success(), "{command:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// The app's standard output, line by line (the seam's lines; F06's
/// prompt shares the first line).
struct Lines(std::sync::mpsc::Receiver<String>);

impl Lines {
    fn new(out: std::process::ChildStdout) -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self(rx)
    }
    /// The words from `start` on, on the next line that holds it.
    fn next(&self, start: &str) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self.0.recv_timeout(left).expect("no seam line in time");
            if let Some(at) = line.find(start) {
                return line[at..].split(' ').map(str::to_owned).collect();
            }
        }
    }
}

/// True once Larsal's agent at `sock` lists one key.
fn offers_one_key(sock: &std::path::Path) -> bool {
    let Ok(mut stream) = UnixStream::connect(sock) else {
        return false;
    };
    let mut head = [0u8; 9];
    stream.write_all(&[0, 0, 0, 1, 11]).is_ok()
        && stream.read_exact(&mut head).is_ok()
        && head[4] == 12
        && head[5..9] == [0, 0, 0, 1]
}

fn lower_hex(text: &str) -> bool {
    text.len() == 128
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// E24-S3c (lead ruling (2), (5), (7)): `git commit -S` with
/// `gpg.ssh.program` set to the debug Larsal.app's own
/// `Contents/MacOS/larsal-sign` asks git-approval with the key's full
/// fingerprint and the payload's SHA-512 in lowercase hex; Allow Once with
/// the vault password signs, and git verify-commit passes. A direct
/// larsal-sign run shows the digest of the very file; a wrong password and
/// Deny sign nothing and leave no `.sig`.
#[test]
fn e24_s3c_git_signs_through_the_bundles_larsal_sign() {
    let _one = one_at_a_time();
    let dir = Dir::new("sign");
    // A short HOME of its own: the agent socket's path stays under 104
    // bytes, and git and larsal-sign read nothing of the owner's.
    let home = std::env::temp_dir().join(format!("s{:x}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    for sub in ["t", "xdg", "repo"] {
        std::fs::create_dir_all(home.join(sub)).unwrap();
    }
    let sock = home.join("Library/Application Support/Larsal/agent.sock");
    assert!(sock.as_os_str().len() < 104, "{}", sock.display());
    ok(tool_in("/usr/bin/ssh-keygen", &home)
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "git-demo", "-f"])
        .arg(home.join("k")));
    let public = std::fs::read_to_string(home.join("k.pub")).unwrap();
    let listed = ok(tool_in("/usr/bin/ssh-keygen", &home)
        .arg("-lf")
        .arg(home.join("k.pub")));
    let fingerprint = listed.split(' ').nth(1).unwrap().to_owned();
    let vault = sign_vault(&dir.0, std::fs::read(home.join("k")).unwrap());
    std::fs::remove_file(home.join("k")).unwrap();
    std::fs::create_dir_all(dir.0.join("settings")).unwrap();
    std::fs::write(
        dir.0.join("settings/settings_debug.json"),
        br#"{"ssh.enabled": true}"#,
    )
    .unwrap();
    let mut child = app(&dir)
        .env("HOME", &home)
        .env("LARSAL_TEST_AGENT_LINES", "1")
        .args(["--password-stdin", &vault])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input
        .write_all(format!("{SIGN_PASS}\n").as_bytes())
        .unwrap();
    let lines = Lines::new(child.stdout.take().unwrap());
    let _primary = Primary::answering(&dir, child);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !offers_one_key(&sock) {
        assert!(Instant::now() < deadline, "the key was never offered");
        std::thread::sleep(Duration::from_millis(100));
    }
    let sign = std::path::Path::new(APP).with_file_name("larsal-sign");
    let program = sign.to_str().unwrap();
    let repo = home.join("repo");
    let git = |args: &[&str]| {
        let mut c = tool_in(GIT, &home);
        c.current_dir(&repo).args(args);
        c
    };
    ok(&mut git(&["init", "-q"]));
    std::fs::write(
        home.join("allowed"),
        format!("you@example.com namespaces=\"git\" {public}"),
    )
    .unwrap();
    let key_file = home.join("k.pub");
    let allowed = home.join("allowed");
    for (key, value) in [
        ("user.name", "Demo"),
        ("user.email", "you@example.com"),
        ("gpg.format", "ssh"),
        ("gpg.ssh.program", program),
        ("user.signingkey", key_file.to_str().unwrap()),
        ("gpg.ssh.allowedSignersFile", allowed.to_str().unwrap()),
    ] {
        ok(&mut git(&["config", key, value]));
    }
    // A signed commit, allowed once with the vault password.
    let commit = git(&["commit", "-q", "-S", "--allow-empty", "-m", "demo"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let asked = lines.next("question ");
    assert_eq!(asked[2], "git", "{asked:?}");
    assert!(lower_hex(&asked[3]), "{asked:?}");
    assert_eq!(asked[4], fingerprint, "the key's full fingerprint");
    input
        .write_all(format!("allow {}\n{SIGN_PASS}\n", asked[1]).as_bytes())
        .unwrap();
    assert_eq!(lines.next("answered "), ["answered", &asked[1], "true"]);
    let made = commit.wait_with_output().unwrap();
    assert!(made.status.success(), "git signed: {made:?}");
    let checked = git(&["verify-commit", "HEAD"]).output().unwrap();
    assert!(checked.status.success(), "{checked:?}");
    assert!(
        String::from_utf8_lossy(&checked.stderr)
            .contains("Good \"git\" signature for you@example.com"),
        "{checked:?}"
    );
    // larsal-sign run directly: the digest shown is the file's own SHA-512.
    let payload = home.join("t/payload");
    std::fs::write(&payload, b"tree 0\n\nE24-S3c\0demo\r\n").unwrap();
    let summed = ok(tool_in("/usr/bin/shasum", &home)
        .args(["-a", "512"])
        .arg(&payload));
    let file_hex = summed.split(' ').next().unwrap().to_owned();
    for (answer, signed) in [("wrong", false), ("deny", false), ("right", true)] {
        let run = tool_in(program, &home)
            .args(["-Y", "sign", "-n", "git", "-f"])
            .arg(&key_file)
            .arg(&payload)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let asked = lines.next("question ");
        assert_eq!(
            (asked[3].as_str(), asked[4].as_str()),
            (file_hex.as_str(), fingerprint.as_str())
        );
        let reply = match answer {
            "wrong" => format!("allow {}\ndemo-wrong-pass\n", asked[1]),
            "deny" => format!("deny {}\n", asked[1]),
            _ => format!("allow {}\n{SIGN_PASS}\n", asked[1]),
        };
        input.write_all(reply.as_bytes()).unwrap();
        let out = run.wait_with_output().unwrap();
        assert_eq!(out.status.success(), signed, "{answer}: {out:?}");
        assert!(out.stdout.is_empty(), "file mode writes nothing to stdout");
        assert_eq!(home.join("t/payload.sig").exists(), signed, "{answer}");
    }
    let verified = tool_in("/usr/bin/ssh-keygen", &home)
        .args(["-Y", "verify", "-n", "git", "-I", "you@example.com", "-f"])
        .arg(&allowed)
        .arg("-s")
        .arg(home.join("t/payload.sig"))
        .stdin(std::fs::File::open(&payload).unwrap())
        .output()
        .unwrap();
    assert!(verified.status.success(), "{verified:?}");
    drop(input);
    let _ = std::fs::remove_dir_all(&home);
}
