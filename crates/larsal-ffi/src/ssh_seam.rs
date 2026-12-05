//! E24-S3c (proposed LD row): Larsal.app's SSH question seam for the git
//! test that runs the built app (`crates/larsal-ffi/tests/app09.rs`). It
//! exists only in debug builds (the `cfg` in lib.rs) and works only in a
//! launch started by a test (`LARSAL_TEST_INSTANCE_DIR`,
//! [`instance::started_by_test`]) that also sets
//! `LARSAL_TEST_AGENT_LINES=1`, as LD-556's browser seam does. Standard
//! output gets `question <id> git <digest hex> <fingerprint>` when a
//! git-approval question shows (`question <id> other` for any other
//! frame) and `notice <id> git-error` for frame git-error; standard input
//! takes `allow <id>` followed by the vault password on the next line, sent
//! as the window's field sends it (the check of
//! [`Session::ssh_password_typed`], then [`Session::answer_ssh_question`]
//! with Allow Once and no password, so Rust's fresh check decides: a wrong
//! or missing password is Deny), and `deny <id>`. Each answer is told back
//! as `answered <id> true|false`, anything else as `unknown`, never with the
//! input in it. Demo data only: every line is read unbuffered into a wiped
//! string, the password goes into the field's secret, and it is never told
//! back. F06 (`--password-stdin`) has read its own line, unbuffered, before
//! the agent and this seam start.

use crate::cli::read_password_line;
use crate::instance;
use crate::session::Session;
use crate::ssh::{SshChoice, SshQuestion, SshQuestionKind};
use larsal_crypto::secret::SecretString;
use std::io::{Read, Write};
use std::sync::{Arc, Once};
use std::time::Duration;

/// The switch next to the test instance folder.
pub const LINES_VARIABLE: &str = "LARSAL_TEST_AGENT_LINES";

/// True in a debug launch started by a test that asked for the seam.
#[must_use]
pub fn on() -> bool {
    instance::started_by_test() && std::env::var_os(LINES_VARIABLE).is_some_and(|v| v == "1")
}

fn say(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

/// The line that tells `q`, a question or a notice.
pub(crate) fn told(q: &SshQuestion) -> String {
    match q.kind {
        SshQuestionKind::Git => {
            let digest = q
                .digest
                .as_deref()
                .and_then(|d| d.rsplit_once(": "))
                .map_or("", |(_, hex)| hex);
            format!("question {} git {digest} {}", q.id, q.fingerprint)
        }
        SshQuestionKind::GitError => format!("notice {} git-error", q.id),
        _ => format!("question {} other", q.id),
    }
}

/// One input line answered in `session` (`next` gives the line after it,
/// an allow's password); the reply line, which never holds input (C2-F2).
/// An allow line takes the next line as its password whether or not its
/// id parses: with a bad id that password is wiped unused, so a password
/// line is never read as a command.
fn answer(
    session: &Session,
    input: &str,
    next: &mut dyn FnMut() -> Option<SecretString>,
) -> String {
    let words: Vec<&str> = input.split(' ').collect();
    let (id, choice, password) = match words.as_slice() {
        ["allow", rest @ ..] => {
            let password = next();
            let [id] = rest else {
                return "unknown".to_owned();
            };
            (id.parse::<u64>(), SshChoice::AllowOnce, password)
        }
        ["deny", id] => (id.parse::<u64>(), SshChoice::Deny, None),
        _ => return "unknown".to_owned(),
    };
    let Ok(id) = id else {
        return "unknown".to_owned();
    };
    if let Some(password) = password {
        session.password_typed(id, password);
    }
    format!(
        "answered {id} {}",
        session.answer_ssh_question(id, choice, None)
    )
}

/// Counts the bytes read, to tell the end of input from an empty line.
struct Counted<R> {
    input: R,
    count: usize,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.input.read(buf)?;
        self.count = self.count.saturating_add(n);
        Ok(n)
    }
}

/// Answers each line of `input` until it ends. Each line is read one byte
/// at a time into a wiped buffer (cli.rs's [`read_password_line`], F06's
/// reader), so no line waits in a reader's buffer and every line, a
/// password too, is a [`SecretString`] (C2-F3).
pub(crate) fn serve(session: &Session, input: impl Read, out: &dyn Fn(&str)) {
    let mut input = Counted { input, count: 0 };
    let mut line = || {
        let before = input.count;
        let text = read_password_line(&mut input).ok()?;
        (input.count != before).then_some(text)
    };
    while let Some(text) = line() {
        let reply = answer(session, text.expose(), &mut line);
        out(&reply);
    }
}

/// Starts the seam's two threads over `session`'s questions, once.
pub fn start(session: Arc<Session>) {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let watched = Arc::clone(&session);
        std::thread::spawn(move || {
            let (mut question, mut notice) = (None, None);
            loop {
                if let Some(q) = watched.ssh_question()
                    && question != Some(q.id)
                {
                    question = Some(q.id);
                    say(&told(&q));
                }
                if let Some(n) = watched.ssh_notice()
                    && notice != Some(n.id)
                {
                    notice = Some(n.id);
                    say(&told(&n));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        // C2-F3: an unbuffered handle, as F06's reader (cli.rs): std's
        // stdin buffer would keep the password lines unwiped.
        std::thread::spawn(move || {
            if let Ok(stdin) = std::fs::File::open("/dev/stdin") {
                serve(&session, stdin, &say);
            }
        });
    });
}
