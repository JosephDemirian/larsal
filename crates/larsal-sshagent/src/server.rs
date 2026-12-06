//! Larsal's own agent (INT-06.32 to INT-06.36, R06-2, R06-3;
//! E24-S3a: INT-06.E24.07, INT-06.E24.08, INT-06.E24.15, INT-06.E24.18,
//! LD-385, LD-387, LD-390; E24-S3b: INT-06.E24.09 to INT-06.E24.14,
//! INT-06.E24.16, INT-06.E24.19, LD-386, LD-388; draft-ietf-sshm-ssh-agent).
//!
//! The only place Larsal serves its keys from. It answers on its own socket
//! and never connects anywhere: no message is forwarded, no list is merged
//! with another agent's and no key is added to another agent.
//!
//! E24-S3b: every signature needs the user's approval for the verified
//! program instance asking ([`Question`], [`Decision`]): Allow Once, or for
//! an ordinary key and a known purpose, Allow Until Lock (a grant in memory
//! only). A request is bound to its exact data, key revision, vault session,
//! connection, program instance, purpose and original deadline; all of it is
//! checked again before the key signs and right before the signature leaves.
//! The program instance is read from the connection at accept, at the
//! first byte of each message (the audit token alone), after the whole
//! message and at each of those checks: macOS names the last process that
//! entered a call on the connection, not the one that opened it, and keeps
//! no sender for each message. So one request at a time: a byte waiting
//! when Larsal is about to show a request's question or write its reply
//! ends the request with 5, ends the grants of the instance verified at
//! accept and closes the connection.
//!
//! E24-S3d (INT-06.E24.17, LD-389): a key on a security key signs only on
//! the security key, through the [`SkSigner`] the app passes at start
//! (Larsal's own FIDO client); no software stands in and nothing is read
//! from the key to choose a library or a path. While the key waits for a
//! touch, the request's connection, the vault lock, the request's grant and
//! the key's entry are looked at every 100 ms (on the signer's clock); any
//! change ends the wait with CTAPHID_CANCEL and signs nothing.

use crate::agent::{
    EXTENSION, FAILURE, IDENTITIES_ANSWER, REMOVE_ALL_IDENTITIES, REMOVE_IDENTITY,
    REQUEST_IDENTITIES, SIGN_REQUEST, SIGN_RESPONSE, SUCCESS, put_string, read_full, take_string,
    take_u32, write_full, write_now,
};
use crate::keyring::{Answer, Keyring, OwnKey, Ticket};
use crate::purpose::{Binding, Bound, Purpose, Scope, add_binding, purpose_of};
use crate::{MAX_REPLY, MAX_SOCKET_PATH, TIMEOUT};
use larsal_crypto::secret::SecretBytes;
use larsal_platform::macos::{FileCode, PeerIdentity, Signer};
use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// A request's deadline from its receipt (INT-06.E24.19): waiting in the
/// queue counts; nothing extends it. No answer by then is Deny.
pub const QUESTION_TIME: Duration = Duration::from_secs(60);
/// Requests waiting for a question at once, the shown one included
/// (INT-06.E24.19); one more fails at once.
pub const MAX_PENDING: usize = 16;
/// Requests of one program instance waiting at once.
pub const MAX_PENDING_PER_PEER: usize = 4;
/// Clients served at once; one more is closed at once. One per `ssh` or
/// `git` in flight; more means something is wrong.
pub const MAX_CLIENTS: usize = 32;
/// How long a client may stay silent between messages before Larsal closes
/// it. Once a message started, all of it must arrive within [`TIMEOUT`].
pub const IDLE: Duration = Duration::from_secs(600);
/// How often the accept loop wakes to stop or drop keys whose lifetime
/// ended, and how often a waiting request looks at its client.
const TICK: Duration = Duration::from_millis(50);
const SESSION_BIND: &[u8] = b"session-bind@openssh.com";

/// The user's answer (INT-06.E24.10, INT-06.E24.11). Deny is the default:
/// no answer, a closed dialog, Escape and a failed verification are Deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Nothing is signed.
    Deny,
    /// This one request is signed.
    AllowOnce,
    /// This request, and later ones of the same verified program instance
    /// for the same key revision and purpose, until the vault locks
    /// ([`Question::until_lock`] only).
    AllowUntilLock,
}

/// Asks the user before a signature (INT-06.E24.11, INT-06.E24.19). The Mac
/// app's dialog implements it, with the fresh verification of the vault
/// password before any Allow.
pub trait Asker: Send + Sync {
    /// Shows the question and blocks until the user answers. Called on a
    /// thread of its own, one question at a time. Deny is focused and the
    /// default; Return and Escape deny; an allow works only by a deliberate
    /// focused activation on its key-up, at least one second after the
    /// question shows and with no key held from before (lead ruling (E)).
    fn ask(&self, question: &Question) -> Decision;
    /// The question ended without the user's answer (its deadline passed,
    /// its client left, the key's vault locked, the key left Larsal's agent,
    /// or Larsal's agent stopped): close the dialog. Its later answer is
    /// ignored.
    fn cancel(&self, id: u64);
    /// Larsal did not sign because the program's identity could not be
    /// checked (frame ssh-unknown; [`Kind::Unverified`]), or a security key
    /// made no signature ([`Kind::SecurityKey`]). Never blocks.
    fn notice(&self, _question: &Question) {}
    /// E24-S3d: `true` when a key on a security key starts waiting for the
    /// user's touch (MI06-40, M06-35's words): the request asking for
    /// presence has gone to the device, so never while the request waits
    /// for the device; `false` when that wait ends in any way. Called
    /// whether or not a question was shown, once each per wait, from the
    /// request's own thread: two requests' waits may overlap, so a shower
    /// counts them. Never blocks.
    fn touch(&self, _waiting: bool) {}
}

/// E24-S3d: one signature by a key on a security key, for an [`SkSigner`].
/// The handle is secret and stays in [`SecretBytes`].
pub struct SkRequest<'a> {
    /// `true` for `sk-ssh-ed25519@openssh.com`, `false` for
    /// `sk-ecdsa-sha2-nistp256@openssh.com`.
    pub ed25519: bool,
    /// The key's application (FIDO rpId).
    pub application: &'a str,
    /// The key handle (credential id).
    pub handle: &'a SecretBytes,
    /// The key's flags byte.
    pub flags: u8,
    /// The data to sign.
    pub data: &'a [u8],
    /// The time left until the request's deadline (receipt plus
    /// [`QUESTION_TIME`]); the signer never waits longer.
    pub left: Duration,
}

/// What the security key returned: PROTOCOL.u2f's parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkSignature {
    /// Ed25519: 64 bytes; ECDSA: X9.62 DER.
    pub signature: Vec<u8>,
    /// The authenticator's flags byte.
    pub flags: u8,
    /// The signature counter.
    pub counter: u32,
}

/// Why a security key made no signature. Holds no handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkFailure {
    /// No security key connected, or it was removed (MI06-41).
    Missing,
    /// Not touched before the request's deadline (MI06-42).
    TimedOut,
    /// No connected key holds the credential, or the key asks for user
    /// verification (MI06-43).
    Refused,
    /// A reply that broke the rules (MI06-43).
    Malformed,
    /// The cancel signal ended the wait.
    Cancelled,
    /// Another device operation held the device until the deadline (MI06-43).
    Busy,
    /// Any other device failure (MI06-43).
    Failed,
}

/// E24-S3d: signs for keys on a security key. The app fills it with
/// Larsal's own FIDO client (larsal-hwkey) on the IOKit bus; tests with the
/// simulated authenticator.
pub trait SkSigner: Send + Sync {
    /// Asks the security key to sign `request`, with the user's touch.
    /// `cancel` is asked at least every 100 ms while it waits; when it says
    /// so, the wait ends (CTAPHID_CANCEL) as [`SkFailure::Cancelled`]; the
    /// request's own deadline ends it as [`SkFailure::TimedOut`]. `touch`
    /// hears `true` when the device waits for the touch and `false` when
    /// that wait ends ([`Asker::touch`]).
    ///
    /// # Errors
    /// [`SkFailure`].
    fn sign(
        &self,
        request: &SkRequest,
        cancel: &dyn Fn() -> bool,
        touch: &dyn Fn(bool),
    ) -> Result<SkSignature, SkFailure>;
}

/// Which question it is (the frames of INT-06.E24.19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// ssh-approval: an ordinary key and a known purpose on a direct
    /// connection: Deny, Allow Once, Allow Until Lock.
    Approval,
    /// ssh-once: the key asks before each use: Deny, Verify and Allow Once.
    Once,
    /// ssh-forwarded: any request on a forwarded connection: Deny, Verify
    /// and Allow Once.
    Forwarded,
    /// An unknown purpose: Deny, Allow Once.
    Unknown,
    /// git-approval (E24-S3c, lead ruling (6)): a git signature asked for
    /// through the larsal-sign of the running Larsal.app, whose caller is
    /// unknown: Deny, Verify and Allow Once; never remembered.
    Git,
    /// git-error (E24-S3c, INT-06.E24.29): a git signature request ended
    /// without a signature, not by the user's Deny. Only shown
    /// ([`Asker::notice`]), never asked.
    GitError,
    /// ssh-unknown: the program's identity could not be checked; Larsal did
    /// not sign. Only shown ([`Asker::notice`]), never asked.
    Unverified,
    /// E24-S3d: a key on a security key made no signature (heading MI06-43);
    /// the reason line (MI06-41, MI06-42, or none) is in [`Question::purpose`]. Only shown
    /// ([`Asker::notice`]), never asked.
    SecurityKey,
}

/// What the question shows (INT-06.E24.19). Public data only: no private
/// key material, no signed data except the git payload digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// Unique per question and rising, across Larsal's agents too, for
    /// [`Asker::cancel`].
    pub id: u64,
    /// The keyring session (vault generation) of the key: whose vault
    /// password the fresh check asks for.
    pub session: u64,
    /// Which frame.
    pub kind: Kind,
    /// What the dialog calls the key: the entry title, or for a protected
    /// one the key's comment or fingerprint ([`crate::EntryKey::question_name`]).
    pub title: String,
    /// The key's comment.
    pub comment: String,
    /// The key's full `SHA256:` fingerprint.
    pub fingerprint: String,
    /// The verified program's name, from its executable path or signing
    /// identifier: a hint only.
    pub program: String,
    /// The code line: signing identifier, signer class and code directory
    /// hash (E24-S3c ruling R2), labelled "Verified code" only for Apple's
    /// or a Developer ID's code.
    pub code: String,
    /// The signer class is Apple's or a Developer ID's (ruling R2): only
    /// then does the question say "verified".
    pub verified: bool,
    /// The executable path, a hint only; empty when unknown.
    pub path: String,
    /// The purpose as shown.
    pub purpose: String,
    /// The destination as shown, or Unknown.
    pub destination: String,
    /// Git: the payload digest line, `SHA-512 payload digest: <hex>` (or
    /// SHA-256): the hash field H(message) of the SSHSIG signed data, in
    /// lowercase hex (E24-S3c lead ruling (6)).
    pub digest: Option<String>,
    /// A binding on this connection is for forwarding: the program is the
    /// local relay.
    pub forwarded: bool,
    /// The key asks before each use.
    pub asks_first: bool,
    /// Allow Until Lock is offered.
    pub until_lock: bool,
    /// How long until the request's deadline when it is shown.
    pub expires_in: Duration,
}

impl Question {
    /// The dialog title.
    #[must_use]
    pub fn heading(&self) -> String {
        match self.kind {
            Kind::Approval => format!("Allow this program to use {}?", self.title),
            Kind::Once | Kind::Unknown => format!("Allow one use of {}?", self.title),
            Kind::Forwarded => "Allow this forwarded request?".to_owned(),
            Kind::Git => format!("Allow git signing with {}?", self.title),
            Kind::GitError | Kind::SecurityKey => "Signature could not be made".to_owned(),
            Kind::Unverified => "Program identity could not be checked".to_owned(),
        }
    }

    /// "verified local program" for Apple's or a Developer ID's code; for
    /// any other code the word "verified" is never shown (ruling R2).
    fn local(&self) -> &'static str {
        if self.verified {
            "verified local program"
        } else {
            "local program"
        }
    }

    /// The line under the title.
    #[must_use]
    pub fn text(&self) -> String {
        match self.kind {
            Kind::Approval => format!("{} · {} instance", self.program, self.local()),
            Kind::Once => "Ask before each use is on.".to_owned(),
            Kind::Forwarded => format!(
                "{} is the local relay. The remote program is unknown.",
                self.program
            ),
            Kind::Unknown => format!("{} · {}", self.program, self.local()),
            Kind::Git => "Local relay · direct caller unknown".to_owned(),
            Kind::GitError => "No new signature file was written.".to_owned(),
            Kind::Unverified => "Larsal did not sign.".to_owned(),
            Kind::SecurityKey => self.purpose.clone(),
        }
    }

    /// The panel's lines.
    #[must_use]
    pub fn panel(&self) -> Vec<String> {
        match self.kind {
            Kind::Approval => vec![
                format!("Purpose: {}", self.purpose),
                format!("Destination: {}", self.destination),
            ],
            Kind::Once => vec![
                format!("{} · {}", self.program, self.local()),
                format!(
                    "{} · destination {}",
                    self.purpose,
                    lower(&self.destination)
                ),
            ],
            // Frame ssh-forwarded's two lines; a purpose line would only
            // repeat the first.
            Kind::Forwarded => vec![
                "Forwarded connection · checked host-key chain".to_owned(),
                "Destination hostname unknown".to_owned(),
            ],
            Kind::Unknown => vec![
                format!("Purpose: {}", self.purpose),
                format!("Destination: {}", self.destination),
            ],
            // Frame git-approval's four labelled parts. git's words name no
            // repository, so none is claimed (INT-06.E24.24).
            Kind::Git => vec![
                format!(
                    "Requester / code hint: {} · Larsal bundle relay; direct caller unknown",
                    self.program
                ),
                "Namespace / repository: git · Unknown repository".to_owned(),
                format!("Selected key: {}", self.fingerprint),
                self.digest.clone().unwrap_or_default(),
            ],
            Kind::GitError | Kind::Unverified | Kind::SecurityKey => Vec::new(),
        }
    }

    /// The note under the fingerprint.
    #[must_use]
    pub fn note(&self) -> String {
        match self.kind {
            Kind::Approval => "Allow Until Lock applies only to this program instance, key and purpose. It ends on lock, restart, key changes or Revoke.",
            Kind::Once => "Confirm your identity for this request. This key never remembers program approval.",
            Kind::Forwarded => "Local program approval does not authorize this remote request. This decision allows one exact authentication request.",
            Kind::Unknown => "Larsal cannot tell what this signature is for, so it is allowed once at most and never remembered.",
            Kind::Git => "Once only: the direct caller is unknown. Signing does not mean you reviewed the commit or prove a hosting account identity.",
            Kind::GitError => "The request was denied, expired, changed or the vault locked. Existing files are unchanged. Start a new signing request.",
            Kind::Unverified => "A process name or path alone cannot prove which program is asking. Close the request and start again.",
            Kind::SecurityKey => "Larsal did not sign and sent nothing. Start the request again.",
        }
        .to_owned()
    }
}

fn lower(text: &str) -> String {
    let mut c = text.chars();
    c.next()
        .map(|f| f.to_lowercase().chain(c).collect())
        .unwrap_or_default()
}

/// Where Larsal's agent lives and how long a request may wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The socket (INT-06.32).
    pub socket: PathBuf,
    /// [`QUESTION_TIME`]; shorter in tests.
    pub question_time: Duration,
    /// E24-S3c (lead ruling (2)): the larsal-sign of the running Larsal.app.
    /// Its code is read from the file through the Security framework when
    /// the agent starts; a peer that runs exactly that code is Larsal's git
    /// relay, whose own caller is unknown (frame git-approval). `None`: no
    /// peer is the relay.
    pub relay: Option<PathBuf>,
}

impl Options {
    /// The card's place for the user whose home folder is `home`:
    /// `~/Library/Application Support/Larsal/agent.sock`. Nothing under
    /// `~/.ssh` is read (LD-388).
    #[must_use]
    pub fn for_home(home: &Path) -> Self {
        Self {
            socket: home.join("Library/Application Support/Larsal/agent.sock"),
            question_time: QUESTION_TIME,
            relay: None,
        }
    }
}

/// The line the settings row copies for `~/.ssh/config` (INT-06.36,
/// MI06-32): `IdentityAgent "<socket>"`, with `%` doubled (ssh_config
/// tokens) and `\` and `"` escaped by a backslash (its quoting).
#[must_use]
pub fn setup_line(socket: &Path) -> String {
    let path = socket
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    format!("IdentityAgent \"{path}\"")
}

/// A request waiting for its question: its ticket number and its program
/// instance (process id and version).
struct Waiting {
    number: u64,
    peer: (i32, i32),
}

struct Shared {
    keyring: Arc<Keyring>,
    asker: Arc<dyn Asker>,
    question_time: Duration,
    /// The relay's code ([`Options::relay`]), read once at start.
    relay: Option<FileCode>,
    /// E24-S3d: the signer for keys on a security key; `None`: they get 5.
    sk: Option<Arc<dyn SkSigner>>,
    stop: AtomicBool,
    clients: Mutex<HashMap<u64, UnixStream>>,
    /// The bounded queue (INT-06.E24.19); the front one is shown.
    queue: Mutex<(u64, VecDeque<Waiting>)>,
    turn: Condvar,
    /// Tests hold a request at a [`Point`] while something else runs.
    #[cfg(test)]
    hold: Mutex<Option<Hold>>,
    /// Tests change what macOS says of the connection's program.
    #[cfg(test)]
    peer_hold: Mutex<Option<PeerHold>>,
}

/// A test's hold at a [`Point`]: it may change the request's view of
/// itself ([`Consent`]) to substitute one part.
#[cfg(test)]
type Hold = Arc<dyn Fn(Point, &mut Consent) + Send + Sync>;

/// A test's change of the program instance read from the connection: at
/// [`Point::Read`] for the request, [`Point::Sign`] after the answer and
/// [`Point::Signed`] right before release, as when another process entered
/// a call on the connection, the program ran `exec` or its file changed.
#[cfg(test)]
type PeerHold = Arc<dyn Fn(Point, &mut Option<PeerIdentity>) + Send + Sync>;

/// Where a test holds a request (INT-06.E24.14's and INT-06.E24.15's order
/// points).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Point {
    /// A message's first byte was read and the audit token with it; the
    /// rest of the message was not read yet.
    Begun,
    /// The request was read; nothing was looked up yet.
    Read,
    /// The request was looked up and bound; no question shown yet.
    Approval,
    /// Approved (or under a grant); nothing taken or signed yet.
    Sign,
    /// The key was taken for signing; nothing was signed yet.
    Taken,
    /// The signature was made; nothing was sent yet.
    Signed,
    /// The accept loop is idle and about to drop the keys whose lifetime
    /// ended.
    Tick,
}

/// Question ids: unique and rising in the process, across Larsal's agents too,
/// because the [`Asker`] and the keyring outlive one agent (a turn-off and
/// a turn-on start a new one).
static QUESTION_IDS: AtomicU64 = AtomicU64::new(1);

impl Shared {
    fn queue(&self) -> MutexGuard<'_, (u64, VecDeque<Waiting>)> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn clients(&self) -> MutexGuard<'_, HashMap<u64, UnixStream>> {
        self.clients.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    fn at(&self, point: Point, consent: &mut Consent) {
        let hold = self
            .hold
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hold) = hold {
            hold(point, consent);
        }
    }

    #[cfg(test)]
    fn peer_at(&self, point: Point, mut peer: Option<PeerIdentity>) -> Option<PeerIdentity> {
        let hold = self
            .peer_hold
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hold) = hold {
            hold(point, &mut peer);
        }
        peer
    }
}

/// Larsal's own agent: a Unix socket server for every key of Larsal's
/// [`Keyring`] (INT-06.E24.07).
///
/// Guarantees: the socket is mode 0600 in a folder of mode 0700 and only
/// the current user's processes are served (peer user id); it lists, signs
/// with and removes the keys Larsal's agent holds, nothing else; a key signs
/// only for a program whose identity macOS verified, after the [`Asker`]'s
/// Allow for that request or under a grant for that very instance, key
/// revision, vault session and purpose (E24-S3b); a request is bound to its
/// exact data, key revision, session, connection, instance, purpose and
/// deadline, and every part is checked again before signing and right
/// before release; no signature is sent once its key left Larsal's agent
/// or the request's approval ended ([`Keyring::release`]); it never
/// connects to another agent, so no message is forwarded (LD-385); nothing
/// under `~/.ssh` is read (LD-388); a message that adds a key, adds or
/// removes a smartcard key, locks or unlocks, an unknown extension and an
/// unknown message get failure and change nothing (INT-06.E24.18); messages
/// over 256 KiB, slow clients and more than [`MAX_CLIENTS`] are closed; no
/// input panics. Stopping (or dropping) removes the socket.
pub struct OwnAgent {
    shared: Arc<Shared>,
    accept: Option<JoinHandle<()>>,
    socket: PathBuf,
    id: (u64, u64),
}

impl std::fmt::Debug for OwnAgent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OwnAgent({})", self.socket.display())
    }
}

impl OwnAgent {
    /// Starts Larsal's agent (INT-06.32): makes the socket's folder (mode
    /// 0700; it must belong to the user), removes a stale file of the
    /// socket's name only when it is a socket of the user, binds the socket
    /// (mode 0600) and serves it on threads of its own. A path over 103
    /// bytes, a folder or file of another user, or anything else in the way
    /// is an error and nothing is served.
    pub fn start(
        options: Options,
        keyring: Arc<Keyring>,
        asker: Arc<dyn Asker>,
    ) -> io::Result<Self> {
        Self::start_with_sk(options, keyring, asker, None)
    }

    /// [`OwnAgent::start`] with the signer for keys on a security key
    /// (E24-S3d): the app passes Larsal's own FIDO client on the IOKit bus,
    /// tests the simulated authenticator. Without one, such a key's sign
    /// request gets 5.
    pub fn start_with_sk(
        options: Options,
        keyring: Arc<Keyring>,
        asker: Arc<dyn Asker>,
        sk: Option<Arc<dyn SkSigner>>,
    ) -> io::Result<Self> {
        let socket = options.socket;
        let refuse = |what: &str| io::Error::new(ErrorKind::PermissionDenied, what.to_owned());
        if socket.as_os_str().len() > MAX_SOCKET_PATH {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "socket path too long",
            ));
        }
        let own = larsal_platform::macos::effective_uid();
        let folder = socket.parent().ok_or_else(|| refuse("no folder"))?;
        std::fs::create_dir_all(folder)?;
        let meta = std::fs::symlink_metadata(folder)?;
        if !meta.is_dir() || meta.uid() != own {
            return Err(refuse("the folder is not the user's"));
        }
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700))?;
        if let Ok(old) = std::fs::symlink_metadata(&socket) {
            if !old.file_type().is_socket() || old.uid() != own {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    "something else is there",
                ));
            }
            std::fs::remove_file(&socket)?;
        }
        let listener = UnixListener::bind(&socket)?;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
        let meta = std::fs::symlink_metadata(&socket)?;
        let id = (meta.dev(), meta.ino());
        listener.set_nonblocking(true)?;
        let shared = Arc::new(Shared {
            keyring,
            asker,
            question_time: options.question_time,
            relay: options
                .relay
                .as_deref()
                .and_then(larsal_platform::macos::file_code),
            sk,
            stop: AtomicBool::new(false),
            clients: Mutex::new(HashMap::new()),
            queue: Mutex::new((0, VecDeque::new())),
            turn: Condvar::new(),
            #[cfg(test)]
            hold: Mutex::new(None),
            #[cfg(test)]
            peer_hold: Mutex::new(None),
        });
        let worker = Arc::clone(&shared);
        let accept = thread::Builder::new()
            .name("larsal-agent".into())
            .spawn(move || accept_loop(&worker, &listener))
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&socket);
            })?;
        Ok(Self {
            shared,
            accept: Some(accept),
            socket,
            id,
        })
    }

    /// The socket path.
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// [`setup_line`] for this socket.
    #[must_use]
    pub fn setup_line(&self) -> String {
        setup_line(&self.socket)
    }

    /// Stops serving: ends an open question as Deny, closes every client,
    /// removes the socket (only while it is still this one). The keys stay
    /// in the [`Keyring`]; [`Keyring::turn_off`] drops them.
    pub fn stop(mut self) {
        self.shutdown();
    }

    /// Tests: every request runs `hold` at each [`Point`] it passes.
    #[cfg(test)]
    fn hold_at(&self, hold: impl Fn(Point, &mut Consent) + Send + Sync + 'static) {
        *self
            .shared
            .hold
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(hold));
    }

    /// Tests: every read of the connection's program runs `hold` ([`PeerHold`]).
    #[cfg(test)]
    fn peer_hold_at(
        &self,
        hold: impl Fn(Point, &mut Option<PeerIdentity>) + Send + Sync + 'static,
    ) {
        *self
            .shared
            .peer_hold
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(hold));
    }

    fn shutdown(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.keyring.cancel_question();
        self.shared.turn.notify_all();
        for stream in self.shared.clients().values() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
        if std::fs::symlink_metadata(&self.socket).is_ok_and(|m| (m.dev(), m.ino()) == self.id) {
            let _ = std::fs::remove_file(&self.socket);
        }
    }
}

impl Drop for OwnAgent {
    fn drop(&mut self) {
        if self.accept.is_some() {
            self.shutdown();
        }
    }
}

fn accept_loop(shared: &Arc<Shared>, listener: &UnixListener) {
    let mut next = 0u64;
    while !shared.stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                next = next.wrapping_add(1);
                admit(shared, stream, next);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => {
                #[cfg(test)]
                shared.at(Point::Tick, &mut Consent::default());
                shared.keyring.purge();
                thread::sleep(TICK);
            }
        }
    }
}

/// INT-06.32: only the user's processes, at most [`MAX_CLIENTS`]; others
/// are closed at once.
fn admit(shared: &Arc<Shared>, stream: UnixStream, id: u64) {
    // Accepted sockets inherit the listener's non-blocking mode on macOS.
    if stream.set_nonblocking(false).is_err()
        || !same_user(
            larsal_platform::macos::peer_uid(&stream),
            larsal_platform::macos::effective_uid(),
        )
    {
        return;
    }
    {
        let mut clients = shared.clients();
        if clients.len() >= MAX_CLIENTS {
            return;
        }
        let Ok(copy) = stream.try_clone() else {
            return;
        };
        clients.insert(id, copy);
    }
    let worker = Arc::clone(shared);
    let started = thread::Builder::new()
        .name("larsal-agent-client".into())
        .spawn(move || {
            serve(&worker, stream, id);
            worker.clients().remove(&id);
        });
    if started.is_err() {
        shared.clients().remove(&id);
    }
}

/// INT-06.32: the peer runs as this user; an unreadable peer is refused.
fn same_user(peer: io::Result<u32>, own: u32) -> bool {
    peer.is_ok_and(|uid| uid == own)
}

/// One client connection's state (R06-2, INT-06.E24.09, INT-06.E24.13),
/// kept on this connection only.
struct Conn {
    /// Unique per connection in this agent.
    id: u64,
    /// The peer's verified program instance, read at accept; `None` when
    /// macOS could not verify it (no signature is made then). Every message
    /// on the connection must name this same instance again, at its first
    /// byte ([`read_message`]) and once it is whole ([`handle`]).
    peer: Option<PeerIdentity>,
    /// The checked session bindings, in order.
    chain: Vec<Binding>,
}

/// INT-06.E24.14: everything one approval is bound to. The request's view
/// of itself is built again before signing and before release and must
/// equal the approved one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Consent {
    digest: Vec<u8>,
    len: usize,
    blob: Vec<u8>,
    flags: u32,
    revision: u64,
    session: u64,
    connection: u64,
    peer: Option<larsal_platform::macos::Instance>,
    purpose: Option<Purpose>,
    deadline: Option<Instant>,
}

/// What a request gets back.
enum Reply {
    /// Sent as it is.
    Plain(Vec<u8>),
    /// A signature, sent only through [`Keyring::release`] after the last
    /// checks: a lock, remove, revoke, change or lifetime end that came first
    /// keeps it in Larsal (INT-06.E24.14, INT-06.E24.15).
    Signature(Box<Release>),
    /// A byte came while a security key waited (ruling R3-3): see
    /// [`overlap`].
    Overlap,
}

/// A made signature on its way out.
struct Release {
    ticket: Ticket,
    own: OwnKey,
    /// The program instance the request was read from and approved for.
    peer: PeerIdentity,
    consent: Consent,
    data: Vec<u8>,
    /// The whole message, length first.
    framed: Vec<u8>,
}

fn serve(shared: &Shared, mut stream: UnixStream, id: u64) {
    let mut conn = Conn {
        id,
        peer: larsal_platform::macos::peer_identity(&stream),
        chain: Vec::new(),
    };
    while !shared.stop.load(Ordering::SeqCst) {
        let Some((msg, begun)) = read_message(shared, &mut stream, conn.peer.as_ref()) else {
            return;
        };
        #[cfg(test)]
        shared.at(Point::Read, &mut Consent::default());
        let reply = match handle(shared, &mut conn, &stream, begun, msg.expose()) {
            Reply::Plain(reply) => reply,
            Reply::Overlap => return overlap(shared, &conn, &mut stream),
            Reply::Signature(out) => match release(shared, &conn, &stream, &out) {
                Released::Sent => continue,
                Released::Lost => return,
                Released::Refused => {
                    // E24-S3c: frame git-error for a git signature kept in Larsal.
                    if matches!(out.consent.purpose, Some(Purpose::Git { .. })) && !gone(&stream) {
                        shared.asker.notice(&git_error(&out.own));
                    }
                    vec![FAILURE]
                }
                Released::Overlap => return overlap(shared, &conn, &mut stream),
            },
        };
        // INT-06.E24.09 (ruling R3-3): one request at a time.
        if more(&stream) {
            return overlap(shared, &conn, &mut stream);
        }
        if !send(&mut stream, &reply) {
            return;
        }
    }
}

/// INT-06.E24.09 (ruling R3-3): a byte waiting from the client while its
/// request is in flight (from the request's last byte read until its reply
/// is written). macOS keeps no sender for bytes that wait, and the verified
/// program's own later calls would put its name back on the connection, so
/// they are never read: see [`overlap`].
fn more(stream: &UnixStream) -> bool {
    larsal_platform::macos::peer_waiting(stream) == larsal_platform::macos::Waiting::Byte
}

/// A byte came while a request was in flight ([`more`]): nothing is signed,
/// the grants of the instance verified at accept end, the request gets 5
/// and the connection closes with the waiting bytes unread.
fn overlap(shared: &Shared, conn: &Conn, stream: &mut UnixStream) {
    if let Some(accepted) = &conn.peer {
        shared.keyring.end_instance(&accepted.instance());
    }
    let _ = send(stream, &[FAILURE]);
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

/// What became of a made signature ([`release`]).
enum Released {
    /// Written.
    Sent,
    /// Writing failed: the connection ends.
    Lost,
    /// Not written: the request gets 5.
    Refused,
    /// Not written: a byte waited at the last check ([`overlap`]).
    Overlap,
}

/// INT-06.E24.09, INT-06.E24.14, INT-06.E24.16: right before the signature
/// leaves, with no keyring lock: the key revision is still what its entry
/// holds; the connection's audit token, read again now, names the very
/// program instance the request was approved for, running the same valid
/// code (another process's call on the connection, an exec, a quit or a
/// changed file refuses it and ends that instance's grants); and the request
/// is still the approved one: the compare with [`view`] covers its digest,
/// length, connection and peer only, because [`view`] copies the revision,
/// session, purpose, flags, blob and deadline from the approved consent;
/// [`Keyring::current`] here and the ticket's `stands` in
/// [`Keyring::release`] check those (E24-S3b round 3, ruling R5). Then
/// [`Keyring::release`] sends it under the state lock while the ticket
/// stands, unless a byte is waiting at that last check (ruling R3-3:
/// [`Released::Overlap`]).
fn release(shared: &Shared, conn: &Conn, stream: &UnixStream, out: &Release) -> Released {
    let again = larsal_platform::macos::peer_identity(stream);
    #[cfg(test)]
    let again = shared.peer_at(Point::Signed, again);
    let now = view(&out.data, &out.consent, conn.id, again.as_ref());
    #[cfg(test)]
    let now = {
        let mut now = now;
        shared.at(Point::Signed, &mut now);
        now
    };
    if !shared.keyring.current(&out.own) {
        return Released::Refused;
    }
    if !again.is_some_and(|a| out.peer.same(&a)) {
        shared.keyring.end_instance(&out.peer.instance());
        return Released::Refused;
    }
    // Digest, length, connection and peer (ruling R5); `current` above and
    // `stands` in `Keyring::release` check the rest.
    if now != out.consent {
        return Released::Refused;
    }
    // The last look, under the state lock, right before the write: the
    // grants end after the lock is let go ([`overlap`]).
    let waited = Cell::new(false);
    let sent = shared.keyring.release(&out.ticket, || {
        if more(stream) {
            waited.set(true);
            return false;
        }
        write_now(stream, &out.framed)
    });
    match sent {
        _ if waited.get() => Released::Overlap,
        Some(true) => Released::Sent,
        Some(false) => Released::Lost,
        None => Released::Refused,
    }
}

/// The request's view of itself now: the same consent with the digest and
/// length of `data`, its connection, and the program instance just read
/// again from the connection (`None`: it could not be read).
fn view(data: &[u8], approved: &Consent, connection: u64, peer: Option<&PeerIdentity>) -> Consent {
    Consent {
        digest: larsal_crypto::hash::sha256(&[data]).expose().to_vec(),
        len: data.len(),
        connection,
        peer: peer.map(PeerIdentity::instance),
        ..approved.clone()
    }
}

/// Writes one message, length first, all of it within [`TIMEOUT`].
fn send(stream: &mut UnixStream, reply: &[u8]) -> bool {
    let (Ok(len), Some(deadline)) = (
        u32::try_from(reply.len()),
        Instant::now().checked_add(TIMEOUT),
    ) else {
        return false;
    };
    write_full(stream, &len.to_be_bytes(), deadline).is_ok()
        && write_full(stream, reply, deadline).is_ok()
}

/// What the audit token named at a message's first byte ([`read_message`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Begun {
    /// The instance verified at accept, or the connection has none.
    Same,
    /// Another instance.
    Other,
    /// No token could be read.
    Unread,
}

/// One message: the first byte within [`IDLE`], the rest within
/// [`TIMEOUT`]; empty or over [`MAX_REPLY`] ends the connection. Held in a
/// wiped buffer: an add sent to Larsal's socket carries a private key (it
/// is refused, INT-06.E24.18). INT-06.E24.09 (ruling R3-2): right after the
/// first byte, the audit token alone is compared with `accepted`, the
/// instance verified at accept: a message another process began names it
/// now, before the verified program's next call on the connection can put
/// its own name back.
fn read_message(
    shared: &Shared,
    stream: &mut UnixStream,
    accepted: Option<&PeerIdentity>,
) -> Option<(SecretBytes, Begun)> {
    let mut len = [0u8; 4];
    stream.set_read_timeout(Some(IDLE)).ok()?;
    loop {
        match stream.read(len.get_mut(..1)?) {
            Ok(0) => return None,
            Ok(_) => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    let begun = match accepted.map(|a| a.named_by(stream)) {
        None | Some(Some(true)) => Begun::Same,
        Some(Some(false)) => Begun::Other,
        Some(None) => Begun::Unread,
    };
    #[cfg(test)]
    shared.at(Point::Begun, &mut Consent::default());
    #[cfg(not(test))]
    let _ = shared;
    let deadline = Instant::now().checked_add(TIMEOUT)?;
    read_full(stream, len.get_mut(1..)?, deadline).ok()?;
    let len = usize::try_from(u32::from_be_bytes(len)).ok()?;
    if len == 0 || len > MAX_REPLY {
        return None;
    }
    let mut msg = SecretBytes::zeroed(len);
    read_full(stream, msg.expose_mut(), deadline).ok()?;
    Some((msg, begun))
}

/// One request (INT-06.E24.08, INT-06.E24.18): list, sign, remove one and
/// remove all act on Larsal's own keys only; a session binding is checked
/// and kept on this connection; anything else is failure and changes
/// nothing. Nothing is forwarded (LD-385). On a connection verified at
/// accept, every request must come from that same instance (INT-06.E24.09):
/// at its first byte (`begun`) and once it is whole.
fn handle(
    shared: &Shared,
    conn: &mut Conn,
    stream: &UnixStream,
    begun: Begun,
    msg: &[u8],
) -> Reply {
    let Some((&kind, body)) = msg.split_first() else {
        return Reply::Plain(vec![FAILURE]);
    };
    // INT-06.E24.09: macOS names the last process that entered a call on
    // the connection, so its audit token is read again, with every check,
    // for each request (and alone at its first byte, in `read_message`).
    // Another instance than the one verified at accept (a connection
    // handed or left to another process, or an exec) is refused with no
    // question and ends that instance's grants; one that cannot be read is
    // refused too, and a signature request gets the notice.
    let peer = match conn.peer.as_ref() {
        None => None,
        Some(accepted) => {
            let now = match begun {
                Begun::Same => larsal_platform::macos::peer_identity(stream),
                Begun::Other | Begun::Unread => None,
            };
            #[cfg(test)]
            let now = shared.peer_at(Point::Read, now);
            if !now.as_ref().is_some_and(|n| accepted.same(n)) {
                shared.keyring.end_instance(&accepted.instance());
                if now.is_some() || begun == Begun::Other || kind != SIGN_REQUEST {
                    return Reply::Plain(vec![FAILURE]);
                }
            }
            now
        }
    };
    let mut rest = body;
    let reply = match kind {
        REQUEST_IDENTITIES => list(shared),
        SIGN_REQUEST => return sign(shared, conn, peer.as_ref(), stream, body),
        // R06-3, LD-390: Larsal's loaded keys only; their grants end too.
        REMOVE_IDENTITY => match take_string(&mut rest) {
            Some(blob) if shared.keyring.remove_own(blob) => vec![SUCCESS],
            _ => vec![FAILURE],
        },
        REMOVE_ALL_IDENTITIES => {
            shared.keyring.remove_all_own();
            vec![SUCCESS]
        }
        EXTENSION if take_string(&mut rest) == Some(SESSION_BIND) => bind(conn, rest),
        // The adds (17, 25), the smartcard adds and remove (20, 26, 21),
        // lock and unlock (22, 23), other extensions, unknown messages.
        _ => vec![FAILURE],
    };
    Reply::Plain(reply)
}

/// 11: the keys Larsal's agent holds now, as many as fit in one message.
fn list(shared: &Shared) -> Vec<u8> {
    let mut body = Vec::new();
    let mut count = 0u32;
    for (blob, comment) in shared.keyring.own_list() {
        let size = body
            .len()
            .saturating_add(blob.len())
            .saturating_add(comment.len())
            .saturating_add(13);
        if size > MAX_REPLY {
            break;
        }
        put_string(&mut body, &blob);
        put_string(&mut body, comment.as_bytes());
        count = count.saturating_add(1);
    }
    let mut out = vec![IDENTITIES_ANSWER];
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// 13 (INT-06.E24.07, INT-06.E24.09 to INT-06.E24.14, INT-06.E24.17): a
/// key Larsal's agent holds signs for a verified program after the user's
/// Allow for this request, or under a grant for that very program
/// instance, key revision, vault session and purpose. `peer` is the
/// instance read for this request ([`handle`]): the question, the consent
/// and the grant name it. Forwarded requests, unknown purposes and keys
/// that ask first are asked every time. The flags pick the RSA hash and are
/// 0 for other keys ([`AgentKey::sign`]). Every failure is failure (5) and
/// signs nothing.
///
/// [`AgentKey::sign`]: larsal_crypto::ssh::AgentKey::sign
fn sign(
    shared: &Shared,
    conn: &Conn,
    peer: Option<&PeerIdentity>,
    stream: &UnixStream,
    body: &[u8],
) -> Reply {
    let failure = || Reply::Plain(vec![FAILURE]);
    let received = Instant::now();
    let mut rest = body;
    let (Some(blob), Some(data), Some(flags)) = (
        take_string(&mut rest),
        take_string(&mut rest),
        take_u32(&mut rest),
    ) else {
        return failure();
    };
    let Some(own) = shared.keyring.own_key(blob) else {
        return failure();
    };
    let Some(deadline) = received.checked_add(shared.question_time) else {
        return failure();
    };
    // INT-06.E24.09: no verified identity, no signature, and the user is told.
    let Some(peer) = peer else {
        shared.asker.notice(&unverified(&own, shared.question_time));
        return failure();
    };
    // INT-06.E24.16: a changed entry drops this revision first.
    if !shared.keyring.current(&own) {
        return failure();
    }
    let Ok(purpose) = purpose_of(data, blob, &own.algorithm, flags, &conn.chain) else {
        return failure();
    };
    let forwarded = conn.chain.iter().any(|b| b.forwarded);
    let mut ticket = Ticket {
        blob: blob.to_vec(),
        key: own.key.clone(),
        revision: own.revision,
        session: own.session,
        epoch: shared.keyring.epoch(),
        grant: None,
        deadline,
    };
    let approved = Consent {
        digest: larsal_crypto::hash::sha256(&[data]).expose().to_vec(),
        len: data.len(),
        blob: blob.to_vec(),
        flags,
        revision: own.revision,
        session: own.session,
        connection: conn.id,
        peer: Some(peer.instance()),
        purpose: Some(purpose.clone()),
        deadline: Some(deadline),
    };
    // E24-S3c (lead rulings (2), (6)): the larsal-sign of the running
    // Larsal.app relays for a caller it cannot name, so nothing it asks for
    // is remembered or signed under a grant; its git request gets frame
    // git-approval.
    let relay = shared.relay.as_ref().is_some_and(|code| peer.runs(code));
    let relayed = relay && matches!(purpose, Purpose::Git { .. });
    // INT-06.E24.10 to INT-06.E24.13, INT-06.E24.24: what may be
    // remembered.
    let scope = purpose
        .scope()
        .filter(|_| !own.asks && !forwarded && !relay);
    let now = approved.clone();
    #[cfg(test)]
    let now = {
        let mut now = now;
        shared.at(Point::Approval, &mut now);
        now
    };
    if now != approved {
        return failure();
    }
    // INT-06.E24.29 (frame git-error): a git request asked or granted that
    // ends without a signature, not by the user's Deny, is told in the
    // app; a client that left needs no telling.
    let git_failure = || {
        if matches!(purpose, Purpose::Git { .. }) && !gone(stream) {
            shared.asker.notice(&git_error(&own));
        }
        failure()
    };
    let under = scope.and_then(|s| shared.keyring.grant_for(&peer.instance(), &own, blob, s));
    if let Some(grant) = under {
        ticket.grant = Some(grant);
    } else {
        let q = question(
            &own,
            peer,
            &purpose,
            forwarded,
            relayed,
            scope.is_some(),
            deadline,
        );
        match (ask(shared, stream, &q, &ticket, peer), scope) {
            (Some(Decision::AllowOnce), _) => {}
            (Some(Decision::AllowUntilLock), Some(s)) => {
                let Some(grant) = shared
                    .keyring
                    .add_grant(&ticket, peer, &program_of(peer), s)
                else {
                    return git_failure();
                };
                ticket.grant = Some(grant);
            }
            // No answer from the user: the deadline, a lock or revoke, a
            // stop, a full queue.
            (None, _) => return git_failure(),
            // Deny, and Allow Until Lock where it is not offered.
            _ => return failure(),
        }
        // After the dialog: the entry and the program again.
        if !shared.keyring.current(&own) {
            return git_failure();
        }
    }
    // The connection's audit token read again: still this very instance,
    // running the same valid code.
    let again = larsal_platform::macos::peer_identity(stream);
    #[cfg(test)]
    let again = shared.peer_at(Point::Sign, again);
    if !again.as_ref().is_some_and(|a| peer.same(a)) {
        shared.keyring.end_instance(&peer.instance());
        return git_failure();
    }
    let now = view(data, &approved, conn.id, again.as_ref());
    #[cfg(test)]
    let now = {
        let mut now = now;
        shared.at(Point::Sign, &mut now);
        now
    };
    if now != approved {
        return git_failure();
    }
    // The only strong reference outside Larsal's agent, for the signature only.
    let Some(key) = shared.keyring.take_for_signing(&ticket) else {
        return git_failure();
    };
    #[cfg(test)]
    shared.at(Point::Taken, &mut now.clone());
    let signature = if let Some(sk) = key.sk() {
        // E24-S3d: the security key signs; no strong reference to the key
        // is held while it waits for the touch.
        drop(key);
        match on_security_key(shared, stream, &ticket, &own, blob, data, &sk) {
            Ok(signature) => signature,
            Err(reply) => return reply,
        }
    } else {
        let signed = key.sign(data, flags);
        drop(key);
        let Ok(signature) = signed else {
            return git_failure();
        };
        signature
    };
    let mut reply = vec![SIGN_RESPONSE];
    put_string(&mut reply, &signature);
    let Ok(len) = u32::try_from(reply.len()) else {
        return failure();
    };
    let mut framed = len.to_be_bytes().to_vec();
    framed.extend_from_slice(&reply);
    Reply::Signature(Box::new(Release {
        ticket,
        own,
        peer: peer.clone(),
        consent: approved,
        data: data.to_vec(),
        framed,
    }))
}

/// What ended a security key's wait from Larsal's side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// A byte waits on the request's connection (ruling R3-3).
    Byte,
    /// The client hung up.
    HungUp,
    /// A lock, Revoke or Revoke All, the key's entry changed, its lifetime
    /// ended, or Larsal's agent stopped.
    Request,
}

/// E24-S3d (INT-06.E24.17, LD-389): the signature of a key on a security
/// key, through the [`SkSigner`], with the user's touch. The wait ends at
/// the request's deadline (receipt plus the question time, never later).
/// Every 100 ms the signer asks [`cancel`]: a byte waiting on the request's
/// connection (it ends as [`overlap`]), a hang-up, a lock (INT-06.E24.15),
/// Revoke or Revoke All of the request's grant, a change to the key's entry
/// (INT-06.E24.16) or a stop each end it, with CTAPHID_CANCEL, and nothing
/// is signed; the request's own deadline ends it as a timeout, told with
/// MI06-42. The reply's signature is checked against the key before it is
/// written in PROTOCOL.u2f's form (larsal-crypto). The signer starts the
/// touch notice once the device waits for the touch and ends it with that
/// wait, whether or not a question was shown; a failure the user did not
/// cause by leaving is told ([`Kind::SecurityKey`]).
fn on_security_key(
    shared: &Shared,
    stream: &UnixStream,
    ticket: &Ticket,
    own: &OwnKey,
    blob: &[u8],
    data: &[u8],
    sk: &larsal_crypto::ssh::SkKey,
) -> Result<Vec<u8>, Reply> {
    let failure = |why: SkFailure| {
        let line = match why {
            SkFailure::Missing => crate::messages::text("MI06-41"),
            SkFailure::TimedOut => crate::messages::text("MI06-42"),
            SkFailure::Cancelled => None,
            // MI06-43 is the notice's heading: no line repeats it.
            _ => Some(""),
        };
        if let Some(line) = line.filter(|_| !gone(stream)) {
            shared.asker.notice(&Question {
                kind: Kind::SecurityKey,
                purpose: line.to_owned(),
                ..unverified(own, Duration::ZERO)
            });
        }
        Reply::Plain(vec![FAILURE])
    };
    let Some(signer) = shared.sk.as_ref() else {
        return Err(failure(SkFailure::Failed));
    };
    let ended = Cell::new(None);
    // R1: the request's own deadline is the signer's (TimedOut, MI06-42),
    // never a cancel: a ticket that no longer stands only because its
    // deadline passed does not cancel. `stands` is read first and the
    // clock after it, so a ticket that fell on its deadline is never taken
    // for a lock or a revoke.
    let cancel = || {
        let why = match larsal_platform::macos::peer_waiting(stream) {
            larsal_platform::macos::Waiting::Byte => Some(Ended::Byte),
            larsal_platform::macos::Waiting::HungUp => Some(Ended::HungUp),
            larsal_platform::macos::Waiting::Nothing => (shared.stop.load(Ordering::SeqCst)
                || (!shared.keyring.stands(ticket) && Instant::now() < ticket.deadline)
                || !shared.keyring.current(own))
            .then_some(Ended::Request),
        };
        if why.is_some() {
            ended.set(why);
        }
        why.is_some()
    };
    let request = SkRequest {
        ed25519: sk.ed25519,
        application: &sk.application,
        handle: &sk.handle,
        flags: sk.flags,
        data,
        left: ticket.deadline.saturating_duration_since(Instant::now()),
    };
    let got = signer.sign(&request, &cancel, &|waiting| shared.asker.touch(waiting));
    match (got, ended.get()) {
        (_, Some(Ended::Byte)) => Err(Reply::Overlap),
        (Ok(made), None) if made.flags & 0x01 != 0 => {
            larsal_crypto::ssh::sk_signature(blob, data, &made.signature, made.flags, made.counter)
                .map_err(|_| failure(SkFailure::Malformed))
        }
        (Ok(_), None) => Err(failure(SkFailure::Malformed)),
        (_, Some(_)) => Err(failure(SkFailure::Cancelled)),
        (Err(why), None) => Err(failure(why)),
    }
}

/// The program as the question names it: the executable's file name, else
/// the signing identifier. A hint only.
fn program_of(peer: &PeerIdentity) -> String {
    peer.path
        .as_deref()
        .and_then(|p| Path::new(p).file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| peer.identifier.clone())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// The code line as the question shows it (E24-S3c ruling R2): the signing
/// identifier, the signer class that a code requirement check of the
/// running code gave (never the identifier) and the first 20 hex digits of
/// the code directory hash. "Verified code" only for Apple's or a
/// Developer ID's code.
fn code_of(peer: &PeerIdentity) -> String {
    let hash = hex(peer.cdhash.get(..10).unwrap_or(&peer.cdhash));
    let (label, class) = match &peer.signer {
        Signer::Apple => ("Verified code", "Apple system program".to_owned()),
        Signer::DeveloperId(team) => ("Verified code", format!("Developer ID: {team}")),
        Signer::Unknown => (
            "Code",
            "Not signed by a known developer (ad hoc)".to_owned(),
        ),
    };
    format!("{label}: {} · {class} · code {hash}", peer.identifier)
}

/// The git-error notice (frame git-error, INT-06.E24.29).
fn git_error(own: &OwnKey) -> Question {
    Question {
        kind: Kind::GitError,
        purpose: "Git signature (SSHSIG, namespace git)".to_owned(),
        ..unverified(own, Duration::ZERO)
    }
}

fn question(
    own: &OwnKey,
    peer: &PeerIdentity,
    purpose: &Purpose,
    forwarded: bool,
    relayed: bool,
    until_lock: bool,
    deadline: Instant,
) -> Question {
    let (purpose_text, destination, digest) = match purpose {
        Purpose::Ssh { .. } if forwarded => (
            "SSH authentication · checked host-key chain".to_owned(),
            "Unknown".to_owned(),
            None,
        ),
        Purpose::Ssh { .. } => (
            "SSH authentication · checked session".to_owned(),
            "Host key checked · hostname unknown".to_owned(),
            None,
        ),
        // Lead ruling (6): the payload digest, H(message) of the signed
        // data, in lowercase hex; never a hash of the whole SSHSIG data.
        Purpose::Git { hash, digest } => (
            "Git signature (SSHSIG, namespace git)".to_owned(),
            "None: a signature over data".to_owned(),
            Some(format!("{hash} payload digest: {}", hex(digest))),
        ),
        Purpose::Unknown => ("Unknown purpose".to_owned(), "Unknown".to_owned(), None),
    };
    let kind = if forwarded {
        Kind::Forwarded
    } else if relayed {
        Kind::Git
    } else if own.asks {
        Kind::Once
    } else if until_lock {
        Kind::Approval
    } else {
        Kind::Unknown
    };
    Question {
        id: QUESTION_IDS.fetch_add(1, Ordering::Relaxed),
        session: own.session,
        kind,
        title: own.title.clone(),
        comment: own.comment.clone(),
        fingerprint: own.fingerprint.clone(),
        program: program_of(peer),
        code: code_of(peer),
        verified: peer.signer != Signer::Unknown,
        path: peer.path.clone().unwrap_or_default(),
        purpose: purpose_text,
        destination,
        digest,
        forwarded,
        asks_first: own.asks,
        until_lock: until_lock && !forwarded && !own.asks && !relayed,
        expires_in: deadline.saturating_duration_since(Instant::now()),
    }
}

/// The ssh-unknown notice: no identity could be read for the program.
fn unverified(own: &OwnKey, time: Duration) -> Question {
    Question {
        id: QUESTION_IDS.fetch_add(1, Ordering::Relaxed),
        session: own.session,
        kind: Kind::Unverified,
        title: own.title.clone(),
        comment: own.comment.clone(),
        fingerprint: own.fingerprint.clone(),
        program: String::new(),
        code: String::new(),
        verified: false,
        path: String::new(),
        purpose: "Unknown purpose".to_owned(),
        destination: "Unknown".to_owned(),
        digest: None,
        forwarded: false,
        asks_first: own.asks,
        until_lock: false,
        expires_in: time,
    }
}

/// True when the client hung up, or sent a byte while its request waits
/// (INT-06.E24.19, INT-06.E24.09, ruling R3-3). Either ends its question;
/// the byte is never read and the connection closes.
fn gone(stream: &UnixStream) -> bool {
    larsal_platform::macos::peer_waiting(stream) != larsal_platform::macos::Waiting::Nothing
}

/// One question at a time, in arrival order, at most [`MAX_PENDING`]
/// waiting and [`MAX_PENDING_PER_PEER`] per program instance; one more is
/// Deny at once (INT-06.E24.19). The deadline counts from receipt and
/// queuing never extends it; a client that hangs up, a lock, a key change or
/// a stop while it waits is Deny. Holds no strong reference to the key.
/// `None` when the request ended without the user's answer (E24-S3c: the
/// git-error notice tells those apart from the user's Deny).
fn ask(
    shared: &Shared,
    stream: &UnixStream,
    question: &Question,
    ticket: &Ticket,
    peer: &PeerIdentity,
) -> Option<Decision> {
    let who = (peer.pid, peer.pid_version);
    let number = {
        let mut q = shared.queue();
        if q.1.len() >= MAX_PENDING
            || q.1.iter().filter(|w| w.peer == who).count() >= MAX_PENDING_PER_PEER
        {
            return None;
        }
        let n = q.0;
        q.0 = n.wrapping_add(1);
        q.1.push_back(Waiting {
            number: n,
            peer: who,
        });
        n
    };
    let mut decision = None;
    let mut q = shared.queue();
    loop {
        if shared.stop.load(Ordering::SeqCst) || Instant::now() >= ticket.deadline {
            break;
        }
        if q.1.front().is_some_and(|w| w.number == number) {
            drop(q);
            if shared.keyring.stands(ticket) && !gone(stream) {
                decision = put_question(shared, stream, question, ticket);
            }
            q = shared.queue();
            break;
        }
        q = shared
            .turn
            .wait_timeout(q, TICK)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
        drop(q);
        let lost = gone(stream) || !shared.keyring.stands(ticket);
        q = shared.queue();
        if lost {
            break;
        }
    }
    q.1.retain(|w| w.number != number);
    drop(q);
    shared.turn.notify_all();
    decision
}

/// Shows the question only while the ticket stands, checked and registered
/// in one step, so a lock always ends a question it shows; waits for the
/// answer until the request's deadline, the client's hang-up or a stop;
/// `None` when it ended without the user's answer.
fn put_question(
    shared: &Shared,
    stream: &UnixStream,
    question: &Question,
    ticket: &Ticket,
) -> Option<Decision> {
    let (tx, rx) = mpsc::channel();
    if !shared
        .keyring
        .open_question(question.id, ticket, tx.clone())
    {
        return None;
    }
    let asker = Arc::clone(&shared.asker);
    let mut shown = question.clone();
    shown.expires_in = ticket.deadline.saturating_duration_since(Instant::now());
    let asked = thread::Builder::new()
        .name("larsal-agent-question".into())
        .spawn(move || {
            let answer = asker.ask(&shown);
            let _ = tx.send(Answer::User(answer));
        });
    let mut answer = None;
    if asked.is_ok() {
        loop {
            let left = ticket.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || shared.stop.load(Ordering::SeqCst) {
                break;
            }
            match rx.recv_timeout(left.min(TICK)) {
                Ok(a) => {
                    answer = Some(a);
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if gone(stream) {
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    }
    shared.keyring.close_question(question.id);
    match answer {
        Some(Answer::User(d)) if Instant::now() < ticket.deadline => Some(d),
        _ => {
            shared.asker.cancel(question.id);
            None
        }
    }
}

/// 27 `session-bind@openssh.com` (R06-2, INT-06.E24.13, INT-06.E24.18),
/// checked and kept on this connection, never passed on. Success only for a
/// binding whose host key signature checks (Ed25519, ECDSA P-256, P-384,
/// P-521, RSA with SHA-2) and that the chain's rules take
/// ([`add_binding`]); a bad signature, a key Larsal cannot check, a
/// conflicting or late binding, and a 17th are refused and change nothing.
/// A binding proves the connection's host-key chain, not the remote program
/// or host name.
fn bind(conn: &mut Conn, body: &[u8]) -> Vec<u8> {
    let mut rest = body;
    let (Some(host_key), Some(session), Some(signature)) = (
        take_string(&mut rest),
        take_string(&mut rest),
        take_string(&mut rest),
    ) else {
        return vec![FAILURE];
    };
    let Some((&forwarded, tail)) = rest.split_first() else {
        return vec![FAILURE];
    };
    if !tail.is_empty() || forwarded > 1 || session.is_empty() {
        return vec![FAILURE];
    }
    if larsal_crypto::ssh::verify(host_key, session, signature) != Some(true) {
        return vec![FAILURE];
    }
    let new = Binding {
        host_key: host_key.to_vec(),
        session: session.to_vec(),
        forwarded: forwarded == 1,
    };
    match add_binding(&mut conn.chain, new) {
        Bound::Added | Bound::Repeat => vec![SUCCESS],
        Bound::Refused => vec![FAILURE],
    }
}

/// The scope as Settings names it.
#[must_use]
pub fn scope_name(scope: Scope) -> &'static str {
    match scope {
        Scope::Ssh => "SSH authentication",
        Scope::Git => "Git signing",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EntryKey, Session, Settings, Source};
    use larsal_crypto::ssh::AgentKey;
    use larsal_model::{Attachment, Entry, Group, Time, Uuid, Vault};
    use larsal_platform::macos::{Touch, touch};
    use std::io::Write;
    use std::sync::Barrier;
    use std::sync::mpsc::TryRecvError;

    /// Demo key K1 of spec INT-06 and a second Ed25519 demo key (`demo2@app`),
    /// both made by `ssh-keygen`.
    const K1: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAXBQ6tk+9cBEQnipP+gWQhhyC3TUJgLfuhlQjm1wPZhgAAAJCFFnN8hRZz
fAAAAAtzc2gtZWQyNTUxOQAAACAXBQ6tk+9cBEQnipP+gWQhhyC3TUJgLfuhlQjm1wPZhg
AAAEBFcbeDr4WGNkaX3X0F79RKibjugiw6qJhq2wgi7SoGGRcFDq2T71wERCeKk/6BZCGH
ILdNQmAt+6GVCObXA9mGAAAACGRlbW9AYXBwAQIDBAU=
-----END OPENSSH PRIVATE KEY-----
";
    const K3: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACDcaRZLjdHcFa/M29ofFvFwHt1Lt/7BfzfCxOB7JnA22wAAAJCbrZuTm62b
kwAAAAtzc2gtZWQyNTUxOQAAACDcaRZLjdHcFa/M29ofFvFwHt1Lt/7BfzfCxOB7JnA22w
AAAEA6VmJ6Phcz9/N9jqRz+S6mE68katEIixUD97Ki4ub20txpFkuN0dwVr8zb2h8W8XAe
3Uu3/sF/N8LE4HsmcDbbAAAACWRlbW8yQGFwcAECAwQ=
-----END OPENSSH PRIVATE KEY-----
";

    /// Loads `pem` for `session`; `asks` makes it ask before each use.
    fn load(keyring: &Keyring, pem: &str, session: u64, asks: bool) -> Vec<u8> {
        let settings = Settings {
            allow: true,
            confirm: asks,
            source: Source::Attachment,
            attachment_name: "k".into(),
            ..Settings::default()
        };
        load_with(keyring, pem, session, settings)
    }

    /// Loads `pem` for `session` with `settings` (attachment `k`).
    fn load_with(keyring: &Keyring, pem: &str, session: u64, settings: Settings) -> Vec<u8> {
        let mut e = Entry::new(Uuid([1; 16]), Time(0));
        e.attachments.push(Attachment {
            name: "k".into(),
            data: Arc::new(SecretBytes::new(pem.as_bytes().to_vec())),
        });
        let v = Vault::new(Group::new(Uuid([2; 16]), "R".into(), Time(0)), Time(0));
        let root = Path::new("/");
        let key = EntryKey::read_with(&v, &e, settings, root, root, &|_| None).unwrap();
        let unlocked = key.unlock(&v, &e, root).unwrap();
        let session = Session {
            id: session,
            name: format!("V{session}"),
        };
        keyring.load(&session, &key, unlocked).unwrap();
        key.key().public_blob().to_vec()
    }

    /// A scripted answer for every question, recorded; `None` never
    /// answers and, once cancelled, says Allow Once (to be ignored).
    struct Says {
        answer: Mutex<Option<Decision>>,
        asked: Mutex<Vec<Question>>,
        cancelled: Mutex<Vec<u64>>,
        notices: Mutex<Vec<Question>>,
        /// While set, a question is held unanswered.
        held: AtomicBool,
    }

    impl Says {
        fn new(answer: Option<Decision>) -> Arc<Self> {
            Arc::new(Self {
                answer: Mutex::new(answer),
                asked: Mutex::new(Vec::new()),
                cancelled: Mutex::new(Vec::new()),
                notices: Mutex::new(Vec::new()),
                held: AtomicBool::new(false),
            })
        }
        fn asked(&self) -> Vec<Question> {
            self.asked.lock().unwrap().clone()
        }
        fn set(&self, a: Option<Decision>) {
            *self.answer.lock().unwrap() = a;
        }
    }

    impl Asker for Says {
        fn ask(&self, q: &Question) -> Decision {
            self.asked.lock().unwrap().push(q.clone());
            let t0 = Instant::now();
            while self.held.load(Ordering::SeqCst) && t0.elapsed() < Duration::from_secs(30) {
                thread::sleep(Duration::from_millis(5));
            }
            let answer = *self.answer.lock().unwrap();
            match answer {
                Some(a) => a,
                None => {
                    while !self.cancelled.lock().unwrap().contains(&q.id)
                        && t0.elapsed() < Duration::from_secs(30)
                    {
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

    fn until(what: &str, done: impl Fn() -> bool) {
        let t0 = Instant::now();
        while !done() {
            assert!(t0.elapsed() < Duration::from_secs(10), "{what}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn sign_body(blob: &[u8], data: &[u8]) -> Vec<u8> {
        let mut body = vec![SIGN_REQUEST];
        put_string(&mut body, blob);
        put_string(&mut body, data);
        body.extend_from_slice(&[0; 4]);
        body
    }

    fn call(c: &mut UnixStream, body: &[u8]) -> Vec<u8> {
        c.write_all(&u32::try_from(body.len()).unwrap().to_be_bytes())
            .unwrap();
        c.write_all(body).unwrap();
        let mut len = [0; 4];
        c.read_exact(&mut len).unwrap();
        let mut reply = vec![0; u32::from_be_bytes(len) as usize];
        c.read_exact(&mut reply).unwrap();
        reply
    }

    fn sign_data_on(socket: &Path, blob: &[u8], data: &[u8]) -> thread::JoinHandle<Vec<u8>> {
        let socket = socket.to_path_buf();
        let body = sign_body(blob, data);
        thread::spawn(move || {
            let mut c = UnixStream::connect(socket).unwrap();
            call(&mut c, &body)
        })
    }

    fn sign_on(socket: &Path, blob: &[u8]) -> thread::JoinHandle<Vec<u8>> {
        sign_data_on(socket, blob, b"data")
    }

    /// A git SSHSIG payload (PROTOCOL.sshsig): a known purpose without a
    /// session binding.
    fn git(n: u8) -> Vec<u8> {
        let mut d = b"SSHSIG".to_vec();
        put_string(&mut d, b"git");
        put_string(&mut d, b"");
        put_string(&mut d, b"sha512");
        put_string(&mut d, &[n; 64]);
        d
    }

    /// A test's /tmp folder, removed on drop (also when the test fails).
    struct Tmp(PathBuf);

    impl Tmp {
        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The tests that start an agent share the class's two folder names,
    /// so they run one at a time.
    fn serial() -> MutexGuard<'static, ()> {
        static SERIAL: Mutex<()> = Mutex::new(());
        SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The guarded runner's finite class for this program allows only
    /// `/tmp/e9s2u-<pid>-wait` and `-silent`; every test that uses one holds
    /// [`serial`], so they never share it at the same time.
    fn tmp(tag: &str) -> Tmp {
        let dir = PathBuf::from(format!("/tmp/e9s2u-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Tmp(dir)
    }

    /// Starts Larsal's agent in `dir` for `keyring` with `asker`.
    fn start_with(
        dir: &Tmp,
        keyring: &Arc<Keyring>,
        asker: Arc<dyn Asker>,
        time: Duration,
    ) -> OwnAgent {
        let options = Options {
            socket: dir.join("Larsal/agent.sock"),
            question_time: time,
            relay: None,
        };
        OwnAgent::start(options, Arc::clone(keyring), asker).unwrap()
    }

    /// [`start_with`] with this test program as the git relay: its own
    /// requests are relayed ones (E24-S3c).
    fn start_relay(
        dir: &Tmp,
        keyring: &Arc<Keyring>,
        asker: Arc<dyn Asker>,
        time: Duration,
    ) -> OwnAgent {
        let options = Options {
            socket: dir.join("Larsal/agent.sock"),
            question_time: time,
            relay: Some(std::env::current_exe().unwrap()),
        };
        OwnAgent::start(options, Arc::clone(keyring), asker).unwrap()
    }

    fn start(dir: &Tmp, keyring: &Arc<Keyring>, asker: Arc<dyn Asker>) -> OwnAgent {
        start_with(dir, keyring, asker, Duration::from_secs(20))
    }

    /// LD-203 (1): a request waiting behind another vault's question holds
    /// no strong reference, so the lock of its vault frees its key at once;
    /// when its turn comes, no question shows and it fails.
    #[test]
    fn ld203_1_lock_while_a_question_waits_frees_the_key_at_once() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, true);
        let k3 = load(&keyring, K3, 2, true);
        let asker = Says::new(None);
        let agent = start(&dir, &keyring, asker.clone());
        let first = sign_on(agent.socket(), &k3);
        until("the first question", || asker.asked().len() == 1);
        let second = sign_on(agent.socket(), &k1);
        until("the second request waits", || {
            agent.shared.queue().1.len() == 2
        });
        let weak = keyring.own_key(&k1).unwrap().key;
        keyring.lock(1);
        assert!(weak.upgrade().is_none(), "INT-06.31: freed at once");
        keyring.lock(2);
        assert_eq!(first.join().unwrap(), [FAILURE]);
        assert_eq!(second.join().unwrap(), [FAILURE]);
        assert_eq!(asker.asked().len(), 1, "no question for a gone key");
        agent.stop();
    }

    fn ticket_of(keyring: &Keyring, blob: &[u8]) -> Ticket {
        let own = keyring.own_key(blob).unwrap();
        Ticket {
            blob: blob.to_vec(),
            key: own.key,
            revision: own.revision,
            session: own.session,
            epoch: keyring.epoch(),
            grant: None,
            deadline: Instant::now().checked_add(Duration::from_secs(60)).unwrap(),
        }
    }

    /// LD-203 (1): the question is registered only while the key is held,
    /// in one step; a lock just before it leaves nothing open, also when
    /// the same key was loaded again meanwhile.
    #[test]
    fn ld203_1_no_question_opens_for_a_key_gone_before_it_shows() {
        let keyring = Keyring::new();
        let k1 = load(&keyring, K1, 1, true);
        let ticket = ticket_of(&keyring, &k1);
        keyring.lock(1);
        let (tx, rx) = mpsc::channel();
        assert!(!keyring.open_question(7, &ticket, tx));
        assert!(
            matches!(rx.try_recv(), Err(TryRecvError::Disconnected)),
            "nothing registered"
        );
        load(&keyring, K1, 3, true);
        let (tx, rx) = mpsc::channel();
        assert!(!keyring.open_question(8, &ticket, tx), "not the same key");
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Disconnected)));
        assert!(keyring.take_for_signing(&ticket).is_none());
    }

    /// INT-06.E24.15's barrier: one sign request with K1 (it does not ask;
    /// the user allows it once) is held at `point`; with `lock`, the vault
    /// of session 1 locks while it is held, and the lock returns before the
    /// request goes on. The reply, and whether K1 still lives once the
    /// request ended.
    fn held_at(point: Point, lock: bool) -> (Vec<u8>, bool) {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let weak = keyring.own_key(&k1).unwrap().key;
        let agent = start(&dir, &keyring, Says::new(Some(Decision::AllowOnce)));
        let gate = Arc::new(Barrier::new(2));
        let held = Arc::clone(&gate);
        agent.hold_at(move |at, _| {
            if at == point {
                held.wait(); // reached
                held.wait(); // let go
            }
        });
        let request = sign_on(agent.socket(), &k1);
        gate.wait();
        if lock {
            keyring.lock(1);
            assert!(!keyring.is_loaded(&k1), "{point:?}: gone at once");
            assert!(keyring.own_list().is_empty(), "{point:?}: nothing listed");
        }
        gate.wait();
        let reply = request.join().unwrap();
        let alive = weak.upgrade().is_some();
        agent.stop();
        (reply, alive)
    }

    /// E24-S15 control: a request held at each point signs when nothing
    /// locks, so the holds alone fail nothing.
    #[test]
    fn e24_s15_a_held_request_signs_when_nothing_locks() {
        for point in [
            Point::Read,
            Point::Approval,
            Point::Sign,
            Point::Taken,
            Point::Signed,
        ] {
            let (reply, alive) = held_at(point, false);
            assert_eq!(reply.first(), Some(&SIGN_RESPONSE), "{point:?}");
            assert!(alive, "{point:?}: still loaded");
        }
    }

    /// E24-S15 (INT-06.E24.15): a request read before the lock, not yet
    /// looked up, finds no key after it.
    #[test]
    fn e24_s15_lock_fails_a_request_read_before_it() {
        let (reply, alive) = held_at(Point::Read, true);
        assert_eq!(reply, [FAILURE]);
        assert!(!alive, "wiped");
    }

    /// E24-S15: a key taken for signing before the lock leaves Larsal's
    /// agent at once; the signature made with it is never sent, and the key
    /// is wiped when the signature ends.
    #[test]
    fn e24_s15_lock_keeps_a_signature_in_progress_in_larsal() {
        let (reply, alive) = held_at(Point::Taken, true);
        assert_eq!(reply, [FAILURE]);
        assert!(!alive, "wiped once the signature ended");
    }

    /// E24-S15: a signature made before the lock started is never sent
    /// after it.
    #[test]
    fn e24_s15_lock_keeps_a_finished_signature_in_larsal() {
        let (reply, alive) = held_at(Point::Signed, true);
        assert_eq!(reply, [FAILURE]);
        assert!(!alive, "wiped");
    }

    /// K1 with a lifetime far longer than any test: only
    /// [`Keyring::end_lifetime`] ends it, so no result depends on time.
    fn with_lifetime() -> Settings {
        Settings {
            allow: true,
            use_lifetime: true,
            lifetime: 3600,
            source: Source::Attachment,
            attachment_name: "k".into(),
            ..Settings::default()
        }
    }

    /// E24-S15 (INT-06.E24.15: the lifetime is checked again at release): a
    /// key whose lifetime ends after its signature was made is never sent.
    /// Only release's own check can stop it: the accept loop's timed purge
    /// is held at its tick from before the lifetime ends until the reply
    /// came, and nothing else reads the keyring in between.
    #[test]
    fn e24_s15_a_lifetime_that_ends_during_the_signature_keeps_it_in_larsal() {
        let _serial = serial();
        let dir = tmp("silent");
        let keyring = Arc::new(Keyring::new());
        let k1 = load_with(&keyring, K1, 1, with_lifetime());
        let agent = start(&dir, &keyring, Says::new(Some(Decision::AllowOnce)));
        let (signed, tick) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        let hold_tick = Arc::new(AtomicBool::new(false));
        let (s, t, h) = (
            Arc::clone(&signed),
            Arc::clone(&tick),
            Arc::clone(&hold_tick),
        );
        agent.hold_at(move |at, _| match at {
            Point::Signed => {
                s.wait(); // made, not sent
                s.wait(); // let go
            }
            Point::Tick if h.load(Ordering::SeqCst) => {
                t.wait(); // the loop waits before its purge
                t.wait(); // let go
            }
            _ => {}
        });
        let request = sign_on(agent.socket(), &k1);
        signed.wait();
        hold_tick.store(true, Ordering::SeqCst);
        tick.wait();
        keyring.end_lifetime(&k1);
        signed.wait();
        // The loop goes on before any assert, so a failure never hangs the stop.
        let reply = request.join();
        hold_tick.store(false, Ordering::SeqCst);
        tick.wait();
        agent.stop();
        assert_eq!(reply.unwrap(), [FAILURE], "sent after its lifetime ended");
    }

    /// E24-S15 (INT-06.E24.15; Checker 1's gap test, adopted): no agent
    /// runs, so nothing else purges; release itself checks the lifetime. A
    /// key taken within its lifetime and released after it is never sent.
    #[test]
    fn e24_s15_release_checks_the_lifetime_itself() {
        let keyring = Keyring::new();
        let k1 = load_with(&keyring, K1, 1, with_lifetime());
        let ticket = ticket_of(&keyring, &k1);
        let key = keyring
            .take_for_signing(&ticket)
            .expect("taken within its lifetime");
        keyring.end_lifetime(&k1);
        assert_eq!(
            keyring.release(&ticket, || true),
            None,
            "sent after the lifetime"
        );
        drop(key);
    }

    /// E24-S08 and E24-S15 (INT-06.E24.08 lists only live keys; Checker 1's
    /// gap test, adopted): no agent runs; the list itself leaves out a key
    /// whose lifetime ended.
    #[test]
    fn e24_s08_s15_the_list_itself_leaves_out_an_ended_lifetime() {
        let keyring = Keyring::new();
        let k1 = load_with(&keyring, K1, 1, with_lifetime());
        assert_eq!(keyring.own_list().len(), 1, "listed within its lifetime");
        keyring.end_lifetime(&k1);
        assert!(keyring.own_list().is_empty(), "listed after the lifetime");
    }

    /// E24-S15: an open question about a key of the locking vault ends as
    /// Deny at once, and no signature follows.
    #[test]
    fn e24_s15_lock_ends_an_open_question_as_deny() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, true);
        let asker = Says::new(None);
        let agent = start(&dir, &keyring, asker.clone());
        let request = sign_on(agent.socket(), &k1);
        until("the question", || asker.asked().len() == 1);
        keyring.lock(1);
        assert_eq!(request.join().unwrap(), [FAILURE]);
        let id = asker.asked()[0].id;
        assert!(asker.cancelled.lock().unwrap().contains(&id));
        agent.stop();
    }

    /// E24-S15 (LD-387): a load for a vault that already locked adds
    /// nothing; another vault still loads.
    #[test]
    fn e24_s15_a_load_after_the_lock_adds_nothing() {
        let keyring = Keyring::new();
        keyring.lock(1);
        let k1 = load(&keyring, K1, 1, false);
        assert!(!keyring.is_loaded(&k1));
        let k3 = load(&keyring, K3, 2, false);
        assert!(keyring.is_loaded(&k3));
        keyring.lock(2);
        assert!(!keyring.is_loaded(&k3));
    }

    /// T52 (the part a test without a second user can reach): the peer
    /// check refuses another user id and a peer that cannot be read.
    #[test]
    fn t52_peer_of_another_user_is_refused() {
        assert!(same_user(Ok(501), 501));
        assert!(!same_user(Ok(502), 501));
        assert!(!same_user(Ok(0), 501));
        assert!(!same_user(Err(io::Error::other("no peer")), 501));
    }

    #[test]
    fn t72_setup_line_quotes_and_escapes() {
        assert_eq!(
            setup_line(Path::new(
                "/Users/a/Library/Application Support/Larsal/agent.sock"
            )),
            "IdentityAgent \"/Users/a/Library/Application Support/Larsal/agent.sock\""
        );
        assert_eq!(
            setup_line(Path::new("/tmp/50%\\x\"y")),
            "IdentityAgent \"/tmp/50%%\\\\x\\\"y\""
        );
    }

    // ------------------------------------------------------------ E24-S3b

    /// E24-S11 (INT-06.E24.11): an ordinary key's first use asks; Deny signs
    /// nothing and the retry asks again (no deny cache turns into allow);
    /// Allow Once signs exactly that request, and the next asks again.
    #[test]
    fn e24_s11_first_use_asks_deny_signs_nothing_and_retry_asks_again() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::Deny));
        let agent = start(&dir, &keyring, asker.clone());
        assert_eq!(sign_on(agent.socket(), &k1).join().unwrap(), [FAILURE]);
        assert_eq!(asker.asked().len(), 1, "the first use asks");
        assert_eq!(sign_on(agent.socket(), &k1).join().unwrap(), [FAILURE]);
        assert_eq!(asker.asked().len(), 2, "a retry asks again");
        asker.set(Some(Decision::AllowOnce));
        assert_eq!(
            sign_on(agent.socket(), &k1).join().unwrap()[0],
            SIGN_RESPONSE
        );
        assert_eq!(
            sign_on(agent.socket(), &k1).join().unwrap()[0],
            SIGN_RESPONSE
        );
        assert_eq!(asker.asked().len(), 4, "Allow Once is one request");
        for n in 1..3 {
            assert_eq!(
                sign_data_on(agent.socket(), &k1, &git(n)).join().unwrap()[0],
                SIGN_RESPONSE
            );
        }
        assert_eq!(
            asker.asked().len(),
            6,
            "Allow Once of a git signature is one request too"
        );
        assert!(keyring.grants().is_empty(), "Allow Once leaves no grant");
        let q = &asker.asked()[0];
        assert_eq!(q.kind, Kind::Unknown, "arbitrary data: unknown purpose");
        assert!(!q.until_lock, "unknown is never remembered");
        agent.stop();
    }

    /// E24-S10 (INT-06.E24.10): Allow Until Lock for a git signature; the
    /// same verified program instance signs again, on new connections,
    /// without a question; the lock ends the grant and a new unlock asks
    /// again. The grant is listed with public metadata only.
    #[test]
    fn e24_s10_until_lock_signs_again_without_a_question_and_lock_ends_it() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::AllowUntilLock));
        let agent = start(&dir, &keyring, asker.clone());
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap()[0],
            SIGN_RESPONSE
        );
        let q = asker.asked().pop().unwrap();
        assert_eq!((q.kind, q.until_lock), (Kind::Approval, true));
        // E24-S3c lead ruling (6): H(message) in lowercase hex, here 64 ones.
        assert_eq!(
            q.digest.as_deref(),
            Some(&*format!("SHA-512 payload digest: {}", "01".repeat(64))),
            "{q:?}"
        );
        asker.set(Some(Decision::Deny));
        for n in 2..5 {
            assert_eq!(
                sign_data_on(agent.socket(), &k1, &git(n)).join().unwrap()[0],
                SIGN_RESPONSE
            );
        }
        assert_eq!(asker.asked().len(), 1, "no second question");
        let grants = keyring.grants();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].scope, Scope::Git);
        assert!(grants[0].fingerprint.starts_with("SHA256:"));
        keyring.lock(1);
        assert!(keyring.grants().is_empty(), "the lock ends it");
        let k1 = load(&keyring, K1, 2, false);
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(9)).join().unwrap(),
            [FAILURE]
        );
        assert_eq!(asker.asked().len(), 2, "a new unlock asks again");
        agent.stop();
    }

    /// E24-S12 (INT-06.E24.12): a git grant never signs other data and an
    /// answer of Allow Until Lock for an unknown purpose is Deny; unknown
    /// data asks every time.
    #[test]
    fn e24_s12_a_git_grant_never_signs_other_data_and_unknown_is_never_remembered() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::AllowUntilLock));
        let agent = start(&dir, &keyring, asker.clone());
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap()[0],
            SIGN_RESPONSE
        );
        assert_eq!(
            sign_on(agent.socket(), &k1).join().unwrap(),
            [FAILURE],
            "until lock for unknown is deny"
        );
        assert_eq!(sign_on(agent.socket(), &k1).join().unwrap(), [FAILURE]);
        assert_eq!(asker.asked().len(), 3, "unknown asks every time");
        assert_eq!(keyring.grants().len(), 1, "only the git grant");
        agent.stop();
    }

    /// E24-S11 (INT-06.E24.11): a key that asks first offers only Deny and
    /// Allow Once and never gets a grant, even when the dialog says Allow
    /// Until Lock.
    #[test]
    fn e24_s11_ask_first_offers_only_once_and_never_remembers() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, true);
        let asker = Says::new(Some(Decision::AllowUntilLock));
        let agent = start(&dir, &keyring, asker.clone());
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap(),
            [FAILURE]
        );
        let q = asker.asked().pop().unwrap();
        assert_eq!(
            (q.kind, q.until_lock, q.asks_first),
            (Kind::Once, false, true)
        );
        assert!(keyring.grants().is_empty());
        asker.set(Some(Decision::AllowOnce));
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap()[0],
            SIGN_RESPONSE
        );
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap()[0],
            SIGN_RESPONSE
        );
        assert_eq!(asker.asked().len(), 3, "every use asks");
        agent.stop();
    }

    /// Host key K3 binds `session` on `c` (forwarded or not); `true` on success.
    fn bind_on(c: &mut UnixStream, session: &[u8], forwarded: bool) -> Vec<u8> {
        let (host, host_blob) = host_key();
        let mut body = vec![EXTENSION];
        put_string(&mut body, SESSION_BIND);
        put_string(&mut body, &host_blob);
        put_string(&mut body, session);
        put_string(&mut body, &host.sign(session, 0).unwrap());
        body.push(u8::from(forwarded));
        call(c, &body)
    }

    fn host_key() -> (AgentKey, Vec<u8>) {
        let key = crate::SshKey::read(K3.as_bytes()).unwrap();
        let unlocked = key
            .unlock(&larsal_crypto::secret::SecretString::new(String::new()))
            .unwrap();
        (unlocked, key.public_blob().to_vec())
    }

    /// An RFC 4252 sign-in for `key` to `session`.
    fn login(session: &[u8], key: &[u8]) -> Vec<u8> {
        let mut d = Vec::new();
        put_string(&mut d, session);
        d.push(50);
        put_string(&mut d, b"demo");
        put_string(&mut d, b"ssh-connection");
        put_string(&mut d, b"publickey");
        d.push(1);
        put_string(&mut d, b"ssh-ed25519");
        put_string(&mut d, key);
        d
    }

    /// E24-S12 and E24-S13: a git grant is not reused for a checked SSH
    /// sign-in, which asks with its own purpose; a forwarded connection
    /// never uses a local grant, asks Allow Once every time and offers no
    /// Allow Until Lock; a sign-in to another session than the bound one is
    /// refused without a question.
    #[test]
    fn e24_s12_s13_ssh_asks_apart_from_git_and_forwarded_never_uses_a_grant() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::AllowUntilLock));
        let agent = start(&dir, &keyring, asker.clone());
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap()[0],
            SIGN_RESPONSE
        );
        let mut c = UnixStream::connect(agent.socket()).unwrap();
        assert_eq!(bind_on(&mut c, b"sid-1", false), [SUCCESS]);
        assert_eq!(
            call(&mut c, &sign_body(&k1, &login(b"sid-1", &k1)))[0],
            SIGN_RESPONSE
        );
        let q = asker.asked().pop().unwrap();
        assert_eq!((q.kind, q.until_lock), (Kind::Approval, true));
        assert_eq!(q.purpose, "SSH authentication · checked session");
        assert_eq!(q.destination, "Host key checked · hostname unknown");
        assert_eq!(asker.asked().len(), 2, "SSH asked apart from git");
        // Another session than the bound one: refused, no question.
        assert_eq!(
            call(&mut c, &sign_body(&k1, &login(b"sid-0", &k1))),
            [FAILURE]
        );
        assert_eq!(asker.asked().len(), 2);
        // A forwarded chain: relay binding, then the remote one.
        let mut f = UnixStream::connect(agent.socket()).unwrap();
        assert_eq!(bind_on(&mut f, b"hop-1", true), [SUCCESS]);
        assert_eq!(bind_on(&mut f, b"hop-2", false), [SUCCESS]);
        assert_eq!(
            call(&mut f, &sign_body(&k1, &login(b"hop-2", &k1))),
            [FAILURE],
            "until lock offered nowhere"
        );
        let q = asker.asked().pop().unwrap();
        assert_eq!(
            (q.kind, q.until_lock, q.forwarded),
            (Kind::Forwarded, false, true)
        );
        assert_eq!(
            q.panel(),
            [
                "Forwarded connection · checked host-key chain",
                "Destination hostname unknown"
            ],
            "frame ssh-forwarded: the purpose is not repeated (lead ruling (F))"
        );
        asker.set(Some(Decision::AllowOnce));
        assert_eq!(
            call(&mut f, &sign_body(&k1, &login(b"hop-2", &k1)))[0],
            SIGN_RESPONSE
        );
        assert_eq!(
            call(&mut f, &sign_body(&k1, &login(b"hop-2", &k1)))[0],
            SIGN_RESPONSE
        );
        assert_eq!(asker.asked().len(), 5, "every forwarded use asks");
        assert_eq!(keyring.grants().len(), 2, "git and SSH, nothing forwarded");
        agent.stop();
    }

    /// E24-S13 (INT-06.E24.13): a binding with a bad signature, another
    /// session's signature, a conflict, a late binding after an
    /// authentication binding and a trailing byte are refused and change
    /// nothing; a repeat is success.
    #[test]
    fn e24_s13_forged_and_conflicting_bindings_are_refused() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let agent = start(&dir, &keyring, Says::new(Some(Decision::Deny)));
        let (host, host_blob) = host_key();
        let mut c = UnixStream::connect(agent.socket()).unwrap();
        let mut forged = vec![EXTENSION];
        put_string(&mut forged, SESSION_BIND);
        put_string(&mut forged, &host_blob);
        put_string(&mut forged, b"sid-a");
        put_string(&mut forged, &host.sign(b"sid-b", 0).unwrap());
        forged.push(0);
        assert_eq!(
            call(&mut c, &forged),
            [FAILURE],
            "another session's signature"
        );
        let mut long = forged.clone();
        long.push(0);
        assert_eq!(call(&mut c, &long), [FAILURE], "trailing byte");
        assert_eq!(bind_on(&mut c, b"sid-a", true), [SUCCESS]);
        assert_eq!(bind_on(&mut c, b"sid-a", true), [SUCCESS], "a repeat");
        assert_eq!(bind_on(&mut c, b"sid-a", false), [FAILURE], "a conflict");
        assert_eq!(bind_on(&mut c, b"sid-b", false), [SUCCESS]);
        assert_eq!(
            bind_on(&mut c, b"sid-c", true),
            [FAILURE],
            "after authentication"
        );
        agent.stop();
    }

    /// E24-S14 (INT-06.E24.14): one part of the approved request is changed
    /// at a barrier: before the question, before signing, before release.
    /// Every change signs nothing; the control signs.
    #[test]
    fn e24_s14_each_part_substituted_at_each_barrier_signs_nothing() {
        type Change = fn(&mut Consent);
        let changes: [(&str, Change); 10] = [
            ("digest", |c| c.digest[0] ^= 1),
            ("length", |c| c.len += 1),
            ("key", |c| c.blob[0] ^= 1),
            ("flags", |c| c.flags = 2),
            ("revision", |c| c.revision += 1),
            ("vault generation", |c| c.session += 1),
            ("connection", |c| c.connection += 1),
            ("peer", |c| c.peer = None),
            ("purpose", |c| c.purpose = Some(Purpose::Unknown)),
            ("deadline", |c| {
                c.deadline = c.deadline.map(|d| d + Duration::from_secs(1))
            }),
        ];
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::AllowOnce));
        let agent = start(&dir, &keyring, asker.clone());
        let pick: Arc<Mutex<Option<(Point, Change)>>> = Arc::new(Mutex::new(None));
        let p = Arc::clone(&pick);
        agent.hold_at(move |at, consent| {
            if let Some((point, change)) = *p.lock().unwrap()
                && point == at
            {
                change(consent);
            }
        });
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap()[0],
            SIGN_RESPONSE,
            "control"
        );
        for point in [Point::Approval, Point::Sign, Point::Signed] {
            for (name, change) in changes {
                *pick.lock().unwrap() = Some((point, change));
                let reply = sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap();
                assert_eq!(reply, [FAILURE], "{name} at {point:?}");
            }
        }
        *pick.lock().unwrap() = None;
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap()[0],
            SIGN_RESPONSE,
            "control after"
        );
        agent.stop();
    }

    /// E24-S14 and E24-S16: a request under a grant is held before signing
    /// and before release while the grant is revoked, the key changes in
    /// its entry, or the program approvals end (sleep, user switch, quit):
    /// nothing is sent, and the next request asks again.
    #[test]
    fn e24_s16_revoke_change_and_end_events_void_waiting_completions() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let changed = Arc::new(AtomicBool::new(false));
        let c = Arc::clone(&changed);
        keyring.set_current(Arc::new(move |_, _, _| !c.load(Ordering::SeqCst)));
        let asker = Says::new(Some(Decision::AllowUntilLock));
        let agent = start(&dir, &keyring, asker.clone());
        let gate = Arc::new(Barrier::new(2));
        let at_point: Arc<Mutex<Option<Point>>> = Arc::new(Mutex::new(None));
        let (g, a) = (Arc::clone(&gate), Arc::clone(&at_point));
        agent.hold_at(move |at, _| {
            if *a.lock().unwrap() == Some(at) {
                g.wait();
                g.wait();
            }
        });
        type Event = fn(&Keyring, &AtomicBool);
        let events: [(&str, Event); 3] = [
            ("revoke", |k, _| {
                let id = k.grants()[0].id;
                assert!(k.revoke(id));
            }),
            ("end event", |k, _| k.revoke_all()),
            ("key change", |_, c| c.store(true, Ordering::SeqCst)),
        ];
        for point in [Point::Sign, Point::Signed] {
            for (name, event) in events {
                changed.store(false, Ordering::SeqCst);
                let k1 = if keyring.is_loaded(&k1) {
                    k1.clone()
                } else {
                    load(&keyring, K1, 1, false)
                };
                asker.set(Some(Decision::AllowUntilLock));
                *at_point.lock().unwrap() = None;
                assert_eq!(
                    sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap()[0],
                    SIGN_RESPONSE
                );
                assert_eq!(keyring.grants().len(), 1, "{name}: granted");
                let asked = asker.asked().len();
                *at_point.lock().unwrap() = Some(point);
                let request = sign_data_on(agent.socket(), &k1, &git(2));
                gate.wait();
                event(&keyring, &changed);
                gate.wait();
                assert_eq!(request.join().unwrap(), [FAILURE], "{name} at {point:?}");
                assert_eq!(
                    asker.asked().len(),
                    asked,
                    "{name}: signed under the grant, not asked"
                );
                *at_point.lock().unwrap() = None;
                asker.set(Some(Decision::Deny));
                changed.store(false, Ordering::SeqCst);
                let k1 = if keyring.is_loaded(&k1) {
                    k1.clone()
                } else {
                    load(&keyring, K1, 1, false)
                };
                assert_eq!(
                    sign_data_on(agent.socket(), &k1, &git(3)).join().unwrap(),
                    [FAILURE]
                );
                assert_eq!(asker.asked().len(), asked + 1, "{name}: asks again");
                keyring.revoke_all();
            }
        }
        agent.stop();
    }

    /// E24-S16 (INT-06.E24.16): an entry change seen before the question
    /// drops the loaded revision and its grants at once; nothing is asked.
    #[test]
    fn e24_s16_a_changed_entry_drops_the_revision_and_its_grants() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let k3 = load(&keyring, K3, 1, false);
        let changed = Arc::new(AtomicBool::new(false));
        let c = Arc::clone(&changed);
        let k1_entry = keyring.own_key(&k1).unwrap().stamp;
        keyring.set_current(Arc::new(move |_, _, stamp| {
            !(c.load(Ordering::SeqCst) && *stamp == k1_entry)
        }));
        let asker = Says::new(Some(Decision::AllowUntilLock));
        let agent = start(&dir, &keyring, asker.clone());
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap()[0],
            SIGN_RESPONSE
        );
        assert_eq!(
            sign_data_on(agent.socket(), &k3, &git(1)).join().unwrap()[0],
            SIGN_RESPONSE
        );
        assert_eq!(keyring.grants().len(), 2);
        changed.store(true, Ordering::SeqCst);
        let asked = asker.asked().len();
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(2)).join().unwrap(),
            [FAILURE]
        );
        assert!(!keyring.is_loaded(&k1), "the old revision is gone");
        assert_eq!(
            keyring.grants().len(),
            1,
            "only the unrelated key's grant stays"
        );
        assert_eq!(asker.asked().len(), asked, "nothing asked");
        assert_eq!(
            sign_data_on(agent.socket(), &k3, &git(2)).join().unwrap()[0],
            SIGN_RESPONSE,
            "unrelated keys stay"
        );
        agent.stop();
    }

    /// E24-S09 (INT-06.E24.09, INT-06.E24.29): a connection whose program
    /// identity macOS could not verify signs nothing, asks nothing, and the
    /// user is told ("Program identity could not be checked").
    #[test]
    fn e24_s09_no_verified_identity_signs_nothing_and_says_so() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::AllowOnce));
        let agent = start(&dir, &keyring, asker.clone());
        let (a, _b) = UnixStream::pair().unwrap();
        let mut conn = Conn {
            id: 99,
            peer: None,
            chain: Vec::new(),
        };
        let reply = handle(
            &agent.shared,
            &mut conn,
            &a,
            Begun::Same,
            &sign_body(&k1, &git(1)),
        );
        assert!(matches!(reply, Reply::Plain(r) if r == [FAILURE]));
        assert!(asker.asked().is_empty());
        let notices = asker.notices.lock().unwrap().clone();
        assert_eq!(notices.len(), 1);
        assert_eq!(
            notices[0].heading(),
            "Program identity could not be checked"
        );
        assert_eq!(notices[0].text(), "Larsal did not sign.");
        agent.stop();
    }

    /// A change of what macOS says of the connection's program.
    type PeerChange = fn(&mut Option<PeerIdentity>);

    /// Another process entered a call on the connection (another process
    /// id), the program ran `exec` (another process id version), its code
    /// changed (another code directory hash, another identifier), or nothing
    /// can be read.
    fn peer_changes() -> [(&'static str, PeerChange); 5] {
        [
            ("another process", |p| {
                if let Some(p) = p {
                    p.pid ^= 1;
                }
            }),
            ("an exec", |p| {
                if let Some(p) = p {
                    p.pid_version ^= 1;
                }
            }),
            ("other code", |p| {
                if let Some(p) = p {
                    p.cdhash[0] ^= 1;
                }
            }),
            ("another identifier", |p| {
                if let Some(p) = p {
                    p.identifier.push('x');
                }
            }),
            ("unreadable", |p| *p = None),
        ]
    }

    /// E24-S09 and E24-S14 (INT-06.E24.09, lead rulings (A) and R3-1): macOS
    /// names the last process that entered a call on a connection, so each
    /// request reads the program again. A request that names another
    /// instance than the one verified at accept, other code, or none is
    /// refused with no question and no grant used, and ends the grants of
    /// the instance verified at accept; only the unreadable one gets the
    /// notice. A list is refused too. The same instance again is asked anew.
    #[test]
    fn e24_s09_each_request_reads_the_program_again_and_another_is_refused() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::AllowUntilLock));
        let agent = start(&dir, &keyring, asker.clone());
        let pick: Arc<Mutex<Option<PeerChange>>> = Arc::new(Mutex::new(None));
        let p = Arc::clone(&pick);
        agent.peer_hold_at(move |at, peer| {
            if let Some(change) = *p.lock().unwrap()
                && at == Point::Read
            {
                change(peer);
            }
        });
        for (name, change) in peer_changes() {
            let mut c = UnixStream::connect(agent.socket()).unwrap();
            assert_eq!(call(&mut c, &sign_body(&k1, &git(1)))[0], SIGN_RESPONSE);
            assert_eq!(keyring.grants().len(), 1, "{name}: granted");
            let asked = asker.asked().len();
            let told = asker.notices.lock().unwrap().len();
            *pick.lock().unwrap() = Some(change);
            assert_eq!(call(&mut c, &sign_body(&k1, &git(2))), [FAILURE], "{name}");
            assert_eq!(asker.asked().len(), asked, "{name}: nothing asked");
            assert!(keyring.grants().is_empty(), "{name}: the grant ended");
            assert_eq!(
                asker.notices.lock().unwrap().len() - told,
                usize::from(name == "unreadable"),
                "{name}: the notice only when nothing can be read"
            );
            assert_eq!(
                call(&mut c, &[REQUEST_IDENTITIES]),
                [FAILURE],
                "{name}: a list"
            );
            *pick.lock().unwrap() = None;
            assert_eq!(
                call(&mut c, &sign_body(&k1, &git(3)))[0],
                SIGN_RESPONSE,
                "{name}: the instance verified at accept again"
            );
            assert_eq!(asker.asked().len(), asked + 1, "{name}: asked anew");
            keyring.revoke_all();
        }
        agent.stop();
    }

    /// E24-S09 (INT-06.E24.09, lead ruling (A)): the question names the
    /// program as read for this request, not a copy kept from the accept:
    /// here the same instance and code under another path, a hint only.
    #[test]
    fn e24_s09_the_question_names_the_program_read_for_the_request() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::AllowOnce));
        let agent = start(&dir, &keyring, asker.clone());
        let mut c = UnixStream::connect(agent.socket()).unwrap();
        assert_eq!(call(&mut c, &sign_body(&k1, &git(1)))[0], SIGN_RESPONSE);
        agent.peer_hold_at(|at, peer| {
            if at == Point::Read
                && let Some(p) = peer
            {
                p.path = Some("/elsewhere/renamed".to_owned());
            }
        });
        assert_eq!(call(&mut c, &sign_body(&k1, &git(2)))[0], SIGN_RESPONSE);
        let asked = asker.asked();
        assert_eq!(asked.len(), 2);
        assert_ne!(asked[0].path, "/elsewhere/renamed");
        assert_eq!(
            (&*asked[1].program, &*asked[1].path),
            ("renamed", "/elsewhere/renamed")
        );
        agent.stop();
    }

    /// E24-S09 and E24-S14 (INT-06.E24.09, INT-06.E24.14, lead rulings (A)
    /// and (D)): after the answer, the program is read again before the key
    /// signs and right before release. A change at either point (another
    /// process, an exec, other code, another identifier, or nothing to read)
    /// signs nothing, and the grant the answer made ends. The control signs.
    #[test]
    fn e24_s09_e24_s14_a_change_after_the_answer_signs_nothing_and_ends_the_grant() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::AllowUntilLock));
        let agent = start(&dir, &keyring, asker.clone());
        let pick: Arc<Mutex<Option<(Point, PeerChange)>>> = Arc::new(Mutex::new(None));
        let p = Arc::clone(&pick);
        agent.peer_hold_at(move |at, peer| {
            if let Some((point, change)) = *p.lock().unwrap()
                && point == at
            {
                change(peer);
            }
        });
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap()[0],
            SIGN_RESPONSE,
            "control"
        );
        assert_eq!(keyring.grants().len(), 1);
        keyring.revoke_all();
        for point in [Point::Sign, Point::Signed] {
            for (name, change) in peer_changes() {
                *pick.lock().unwrap() = Some((point, change));
                let asked = asker.asked().len();
                assert_eq!(
                    sign_data_on(agent.socket(), &k1, &git(2)).join().unwrap(),
                    [FAILURE],
                    "{name} at {point:?}"
                );
                assert_eq!(asker.asked().len(), asked + 1, "{name} at {point:?}");
                assert!(
                    keyring.grants().is_empty(),
                    "{name} at {point:?}: the answer's grant ended"
                );
            }
        }
        *pick.lock().unwrap() = None;
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(3)).join().unwrap()[0],
            SIGN_RESPONSE,
            "control after"
        );
        agent.stop();
    }

    /// E24-S16 (INT-06.E24.16, lead ruling (G)): Revoke All while a question
    /// shows ends it (cancelled: the app takes it off the screen as Deny),
    /// and its late answer, Allow Once, signs nothing.
    #[test]
    fn e24_s16_revoke_all_closes_the_shown_question_and_its_late_answer_signs_nothing() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(None);
        let agent = start(&dir, &keyring, asker.clone());
        let request = sign_data_on(agent.socket(), &k1, &git(1));
        until("the question", || asker.asked().len() == 1);
        let id = asker.asked()[0].id;
        keyring.revoke_all();
        until("closed by Revoke All", || {
            asker.cancelled.lock().unwrap().contains(&id)
        });
        assert_eq!(request.join().unwrap(), [FAILURE]);
        agent.stop();
    }

    /// E24-S19 (INT-06.E24.19): at most 4 requests of one program instance
    /// wait at once (the shown one included), and at most 16 in all; one
    /// more fails at once without a question: the 17th is refused within a
    /// second (lead ruling (C)), not at its 20-second deadline.
    #[test]
    fn e24_s19_the_queue_is_bounded_per_program_and_in_all() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(None);
        let agent = start(&dir, &keyring, asker.clone());
        let waiting: Vec<_> = (0..MAX_PENDING_PER_PEER)
            .map(|_| sign_on(agent.socket(), &k1))
            .collect();
        until("four waiting", || {
            agent.shared.queue().1.len() == MAX_PENDING_PER_PEER
        });
        assert_eq!(
            sign_on(agent.socket(), &k1).join().unwrap(),
            [FAILURE],
            "a fifth of one program"
        );
        assert_eq!(asker.asked().len(), 1, "one question at a time");
        // Others fill the queue to 16 (stand-ins for other programs).
        {
            let mut q = agent.shared.queue();
            for n in 0..(MAX_PENDING - MAX_PENDING_PER_PEER) {
                q.1.push_back(Waiting {
                    number: u64::MAX - n as u64,
                    peer: (-1, n as i32),
                });
            }
        }
        keyring.lock(1);
        for w in waiting {
            assert_eq!(w.join().unwrap(), [FAILURE]);
        }
        let k1 = load(&keyring, K1, 2, false);
        {
            let mut q = agent.shared.queue();
            while q.1.len() < MAX_PENDING {
                let n = q.1.len();
                q.1.push_back(Waiting {
                    number: u64::MAX - 100 - n as u64,
                    peer: (-2, n as i32),
                });
            }
        }
        let before = asker.asked().len();
        let t0 = Instant::now();
        assert_eq!(
            sign_on(agent.socket(), &k1).join().unwrap(),
            [FAILURE],
            "the 17th in all"
        );
        let took = t0.elapsed();
        assert!(
            took < Duration::from_secs(1),
            "the 17th took {took:?}: refused at its deadline, not at once"
        );
        assert_eq!(asker.asked().len(), before, "no question");
        agent.shared.queue().1.clear();
        agent.stop();
    }

    /// E24-S19: the deadline counts from receipt and queuing never extends
    /// it: a request that waited behind a question shown until its own
    /// deadline is never given a new one. It is not shown, or shown with
    /// only what was left of its own time; and it ends within its own
    /// deadline, not one counted from its turn.
    #[test]
    fn e24_s19_queuing_never_extends_the_deadline() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::Deny));
        asker.held.store(true, Ordering::SeqCst);
        let time = Duration::from_secs(3);
        let agent = start_with(&dir, &keyring, asker.clone(), time);
        let before = Instant::now();
        let first = sign_on(agent.socket(), &k1);
        until("the first question", || asker.asked().len() == 1);
        let second = sign_on(agent.socket(), &k1);
        until("the second is read", || {
            agent.shared.queue().1.len() == 2 || first.is_finished()
        });
        // No wall-clock bound: the first was read after `before`, the second
        // before `read`, and the second shows only once the first deadline
        // has passed. Its own deadline counts from its receipt, so what is
        // left of it when it shows is at most `read - before`; a deadline
        // the queue restarts leaves it the whole `time`.
        let read = Instant::now();
        assert_eq!(first.join().unwrap(), [FAILURE], "the first runs out");
        assert_eq!(second.join().unwrap(), [FAILURE]);
        asker.held.store(false, Ordering::SeqCst);
        let asked = asker.asked();
        assert!(
            asked.len() == 1 || asked[1].expires_in <= read - before,
            "queuing gave it {:?} of {time:?}, read {:?} after the first",
            asked.get(1).map(|q| q.expires_in),
            read - before
        );
        agent.stop();
    }

    /// E24-S19: a client that hangs up while its question shows closes its
    /// question (cancelled), and nothing is signed.
    #[test]
    fn e24_s19_a_client_that_hangs_up_closes_its_question() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(None);
        let agent = start(&dir, &keyring, asker.clone());
        let mut c = UnixStream::connect(agent.socket()).unwrap();
        let body = sign_body(&k1, b"data");
        c.write_all(&u32::try_from(body.len()).unwrap().to_be_bytes())
            .unwrap();
        c.write_all(&body).unwrap();
        until("the question", || asker.asked().len() == 1);
        drop(c);
        let id = asker.asked()[0].id;
        until("cancelled", || {
            asker.cancelled.lock().unwrap().contains(&id)
        });
        agent.stop();
    }

    /// E24-S19: the question shows the full fingerprint, the program and its
    /// code, the purpose, the destination and the grant's length; no private
    /// material.
    #[test]
    fn e24_s19_the_question_names_everything_and_no_secret() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::Deny));
        let agent = start(&dir, &keyring, asker.clone());
        sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap();
        let q = asker.asked().pop().unwrap();
        let fp = keyring.own_key(&k1).unwrap().fingerprint;
        assert_eq!(q.fingerprint, fp);
        assert!(
            q.fingerprint.starts_with("SHA256:") && q.fingerprint.len() == 50,
            "the full fingerprint: {}",
            q.fingerprint
        );
        assert!(!q.program.is_empty() && q.code.contains("code "), "{q:?}");
        assert_eq!(
            q.heading(),
            format!("Allow this program to use {}?", q.title)
        );
        assert_eq!(
            q.panel()[0],
            "Purpose: Git signature (SSHSIG, namespace git)"
        );
        assert!(
            q.note()
                .contains("Allow Until Lock applies only to this program instance")
        );
        let shown = format!(
            "{q:?}{}{}{:?}{}",
            q.heading(),
            q.text(),
            q.panel(),
            q.note()
        );
        for secret in ["BEGIN OPENSSH", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU"] {
            assert!(!shown.contains(secret));
        }
        agent.stop();
    }

    // ------------------- E24-S3b round 3: other processes on one connection

    /// What another process does on its copy of a connection ([`other`]).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Act {
        /// Writes one byte.
        Write,
        /// Peeks: `recv` of one byte with `MSG_PEEK | MSG_DONTWAIT`.
        Peek,
        /// `poll(2)` for input, timeout 0.
        Poll,
        /// `select(2)` for input, timeout 0.
        Select,
        /// Writes the bytes it is given.
        Bytes,
    }

    /// Another real process that holds a copy of a test connection's client
    /// end; stopped and waited for when dropped.
    struct Other(std::process::Child);

    impl Drop for Other {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Starts another process that makes `act` once on a copy of `c` (with
    /// `bytes` for [`Act::Bytes`]), and returns once it said so; it stays
    /// alive, so macOS can still name it. A write of one byte is Checker
    /// 1's `/bin/sh`, whose stdout is the copy (writing is its job); every
    /// other act is [`e24_s09_other_process_role`], a copy of this test
    /// binary that gets the copy as stdin, never as stdout or stderr, where
    /// the test harness prints.
    fn other(c: &UnixStream, act: Act, bytes: &[u8]) -> Other {
        use std::io::BufRead as _;
        use std::os::fd::OwnedFd;
        use std::process::{Command, Stdio};
        let copy = Stdio::from(OwnedFd::from(c.try_clone().unwrap()));
        let mut cmd = if act == Act::Write {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", "printf x; echo did >&2; read _"])
                .stdout(copy)
                .stdin(Stdio::piped());
            cmd
        } else {
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.args([
                "--exact",
                "server::tests::e24_s09_other_process_role",
                "--nocapture",
                "--test-threads",
                "1",
            ])
            .env("LARSAL_E24_ACT", format!("{act:?}"))
            .env("LARSAL_E24_BYTES", hex(bytes))
            .stdin(copy)
            .stdout(Stdio::null());
            cmd
        };
        let mut child = cmd
            .env("PATH", "/usr/bin:/bin")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let err = child.stderr.take().unwrap();
        let other = Other(child);
        let mut lines = std::io::BufReader::new(err);
        loop {
            let mut line = String::new();
            assert!(lines.read_line(&mut line).unwrap() > 0, "{act:?}: ended");
            if line == "did\n" {
                return other;
            }
        }
    }

    /// The other process of [`other`]: one act on the copy it was given as
    /// stdin, "did" on stderr, then it waits to be stopped (a minute at
    /// most). Without `LARSAL_E24_ACT` (every ordinary run) it does nothing.
    #[test]
    fn e24_s09_other_process_role() {
        use std::os::fd::AsFd;
        let Ok(act) = std::env::var("LARSAL_E24_ACT") else {
            return;
        };
        let fd = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
        let mut s = UnixStream::from(fd);
        match act.as_str() {
            "Peek" => {
                let _ = touch(&s, Touch::Peek, Duration::ZERO);
            }
            "Poll" => {
                let _ = touch(&s, Touch::Poll, Duration::ZERO);
            }
            "Select" => {
                let _ = touch(&s, Touch::Select, Duration::ZERO);
            }
            "Bytes" => {
                let text = std::env::var("LARSAL_E24_BYTES").unwrap();
                let bytes: Vec<u8> = (0..text.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                    .collect();
                s.write_all(&bytes).unwrap();
            }
            other => panic!("act {other}"),
        }
        eprintln!("did");
        thread::sleep(Duration::from_secs(60));
    }

    /// `body` with its length first.
    fn framed(body: &[u8]) -> Vec<u8> {
        [&u32::try_from(body.len()).unwrap().to_be_bytes()[..], body].concat()
    }

    /// Waits for a reply in select(2), which does not take the connection's
    /// record of its last accessor (a peek, a poll or a read would: this
    /// process would then hide another's call), then reads it.
    fn reply_quietly(c: &mut UnixStream) -> Vec<u8> {
        assert!(touch(c, Touch::Select, Duration::from_secs(60)), "no reply");
        let mut len = [0; 4];
        c.read_exact(&mut len).unwrap();
        let mut reply = vec![0; u32::from_be_bytes(len) as usize];
        c.read_exact(&mut reply).unwrap();
        reply
    }

    /// The connection is closed (end of file within a second) when
    /// `closed`; otherwise it is open: a list gets 12. True when it is as
    /// said.
    fn as_said(c: &mut UnixStream, closed: bool) -> bool {
        if closed {
            // macOS refuses a new timeout (EINVAL) on a socket whose peer
            // shut it down, so the second is waited for in select(2).
            if !touch(c, Touch::Select, Duration::from_secs(1)) {
                return false;
            }
            return match c.read(&mut [0u8; 1]) {
                Ok(n) => n == 0,
                Err(e) => e.kind() == ErrorKind::ConnectionReset,
            };
        }
        if c.set_read_timeout(Some(Duration::from_secs(60))).is_err() {
            return false;
        }
        let mut len = [0u8; 4];
        if c.write_all(&framed(&[REQUEST_IDENTITIES])).is_err() || c.read_exact(&mut len).is_err() {
            return false;
        }
        let mut reply = vec![0; u32::from_be_bytes(len) as usize];
        c.read_exact(&mut reply).is_ok() && reply.first() == Some(&IDENTITIES_ANSWER)
    }

    /// Runs [`other`]'s act from the agent's hold at a [`Point`], once.
    type Plan = Arc<Mutex<Option<(Point, Act, UnixStream)>>>;

    /// An agent whose hold runs the [`Plan`]; the processes it started stay
    /// in the returned list until it is cleared.
    fn planned(agent: &OwnAgent) -> (Plan, Arc<Mutex<Vec<Other>>>) {
        let plan: Plan = Arc::new(Mutex::new(None));
        let others = Arc::new(Mutex::new(Vec::new()));
        let (p, o) = (Arc::clone(&plan), Arc::clone(&others));
        agent.hold_at(move |at, _| {
            let mut slot = p.lock().unwrap();
            if slot.as_ref().is_some_and(|(point, _, _)| *point == at) {
                let (_, act, copy) = slot.take().unwrap();
                o.lock().unwrap().push(other(&copy, act, &[]));
            }
        });
        (plan, others)
    }

    /// E24-S09 (INT-06.E24.09, lead rulings R3-1 to R3-3 and R3-5; Checker
    /// 1's probe `c1r2_probe_a_real_writer_at_each_point`): another real
    /// process that holds a copy of the connection makes one call on it at
    /// one point of a request, under Allow Until Lock. Only macOS's own reads
    /// decide (no `peer_hold`), and this process, the verified program,
    /// waits for its reply in select(2). A write leaves a byte: nothing is
    /// signed, 5, the grants end and the connection closes; a byte there
    /// before the question shows means no question. A peek or poll(2) makes
    /// the other the connection's last accessor: refused with 5 at every
    /// read up to the one right before release, the grant ends and the
    /// connection stays; after that read (Signed) it signs, residual (2) of
    /// the limit row. select(2) makes nobody the last accessor: at Sign it
    /// signs. Each case 10 times.
    #[test]
    fn e24_s09_another_process_at_each_point_signs_nothing() {
        use Point::{Approval, Read, Sign, Signed, Taken};
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::AllowUntilLock));
        let agent = start(&dir, &keyring, asker.clone());
        let (plan, others) = planned(&agent);
        let mut c = UnixStream::connect(agent.socket()).unwrap();
        assert_eq!(call(&mut c, &sign_body(&k1, &git(1)))[0], SIGN_RESPONSE);
        keyring.revoke_all();
        let (no, yes) = (FAILURE, SIGN_RESPONSE);
        // The act, where, then the reply, questions, grants after, closed.
        let mut cases = vec![
            (Act::Write, Read, no, 0, 0, true),
            (Act::Write, Approval, no, 0, 0, true),
            (Act::Write, Sign, no, 1, 0, true),
            (Act::Write, Taken, no, 1, 0, true),
            (Act::Write, Signed, no, 1, 0, true),
        ];
        for act in [Act::Peek, Act::Poll] {
            cases.extend([
                (act, Read, no, 0, 0, false),
                (act, Approval, no, 1, 0, false),
                (act, Sign, no, 1, 0, false),
                (act, Taken, no, 1, 0, false),
                (act, Signed, yes, 1, 1, false),
            ]);
        }
        cases.push((Act::Select, Sign, yes, 1, 1, false));
        for round in 0..10 {
            for &(act, point, reply, asked, grants, closed) in &cases {
                let mut c = UnixStream::connect(agent.socket()).unwrap();
                let before = asker.asked().len();
                *plan.lock().unwrap() = Some((point, act, c.try_clone().unwrap()));
                c.write_all(&framed(&sign_body(&k1, &git(2)))).unwrap();
                let got = reply_quietly(&mut c);
                let seen = (got[0], asker.asked().len() - before, keyring.grants().len());
                assert_eq!(
                    seen,
                    (reply, asked, grants),
                    "{act:?} at {point:?}, round {round}"
                );
                assert!(
                    as_said(&mut c, closed),
                    "{act:?} at {point:?}, round {round}: closed {closed}"
                );
                keyring.revoke_all();
                others.lock().unwrap().clear();
            }
        }
        agent.stop();
    }

    /// E24-S09 (INT-06.E24.09, lead rulings R3-2 and R3-5): another process
    /// writes all of a sign request but its last byte on a copy of the
    /// connection, and the verified program, this test process, writes
    /// that byte once Larsal has read the first one (`Point::Begun`). Every
    /// read after the first byte names this process, and its grant (Allow
    /// Until Lock) covers the key and purpose; the token read alone at the
    /// first byte named the other, so the request is refused with no
    /// question, the grant ends and the connection stays open. Nothing is
    /// left waiting, so ruling R3-3 cannot see this case. 10 times.
    #[test]
    fn e24_s09_a_message_another_process_began_is_refused() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::AllowUntilLock));
        let agent = start(&dir, &keyring, asker.clone());
        let tail: Arc<Mutex<Option<(UnixStream, u8)>>> = Arc::new(Mutex::new(None));
        let t = Arc::clone(&tail);
        agent.hold_at(move |at, _| {
            if at == Point::Begun
                && let Some((mut c, last)) = t.lock().unwrap().take()
            {
                c.write_all(&[last]).unwrap();
            }
        });
        for round in 0..10 {
            let mut c = UnixStream::connect(agent.socket()).unwrap();
            assert_eq!(call(&mut c, &sign_body(&k1, &git(1)))[0], SIGN_RESPONSE);
            assert_eq!(keyring.grants().len(), 1, "round {round}: granted");
            let asked = asker.asked().len();
            let msg = framed(&sign_body(&k1, &git(2)));
            let (head, last) = msg.split_at(msg.len() - 1);
            *tail.lock().unwrap() = Some((c.try_clone().unwrap(), last[0]));
            let _other = other(&c, Act::Bytes, head);
            let got = reply_quietly(&mut c);
            let seen = (got[0], asker.asked().len() - asked, keyring.grants().len());
            assert_eq!(seen, (FAILURE, 0, 0), "round {round}");
            assert!(tail.lock().unwrap().is_none(), "round {round}: completed");
            assert!(as_said(&mut c, false), "round {round}: open");
        }
        agent.stop();
    }

    /// E24-S09 and E24-S19 (INT-06.E24.09, INT-06.E24.19, lead rulings R3-3
    /// and R3-5): one request at a time on a connection. A byte waiting when
    /// Larsal is about to show a request's question or write its reply ends
    /// the request with 5, ends the grants of the instance verified at
    /// accept and closes the connection, the byte unread: (a) a second sign
    /// request sent with one under a grant; (b) with one that would ask (no
    /// question); (c) a sign request behind a list (5, not 12); (e) a second
    /// one while the question shows, which is withdrawn within a second;
    /// (f) a second one while the first waits behind another connection's
    /// question, which stays. Controls: (d) 20 requests, each after the
    /// reply before it; (g) a list and then a half-close: 12. Each case 10
    /// times.
    #[test]
    fn e24_s09_a_request_sent_before_the_reply_ends_the_connection() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::AllowUntilLock));
        let agent = start(&dir, &keyring, asker.clone());
        let sign = |n: u8| framed(&sign_body(&k1, &git(n)));
        let list = framed(&[REQUEST_IDENTITIES]);
        let connect = || {
            let c = UnixStream::connect(agent.socket()).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
            c
        };
        let read_reply = |c: &mut UnixStream| {
            let mut len = [0; 4];
            c.read_exact(&mut len).unwrap();
            let mut reply = vec![0; u32::from_be_bytes(len) as usize];
            c.read_exact(&mut reply).unwrap();
            reply
        };
        for round in 0..10 {
            // (a)
            keyring.revoke_all();
            let mut c = connect();
            assert_eq!(call(&mut c, &sign_body(&k1, &git(1)))[0], SIGN_RESPONSE);
            let asked = asker.asked().len();
            c.write_all(&[sign(2), sign(3)].concat()).unwrap();
            assert_eq!(read_reply(&mut c), [FAILURE], "(a) {round}");
            assert!(as_said(&mut c, true), "(a) {round}: closed");
            assert_eq!(asker.asked().len(), asked, "(a) {round}: no question");
            assert!(keyring.grants().is_empty(), "(a) {round}: the grant ended");
            // (b)
            keyring.revoke_all();
            let mut c = connect();
            c.write_all(&[sign(2), sign(3)].concat()).unwrap();
            assert_eq!(read_reply(&mut c), [FAILURE], "(b) {round}");
            assert!(as_said(&mut c, true), "(b) {round}: closed");
            assert_eq!(asker.asked().len(), asked, "(b) {round}: no question");
            assert!(keyring.grants().is_empty(), "(b) {round}");
            // (c)
            let mut c = connect();
            c.write_all(&[list.clone(), sign(2)].concat()).unwrap();
            assert_eq!(read_reply(&mut c), [FAILURE], "(c) {round}: 5, not 12");
            assert!(as_said(&mut c, true), "(c) {round}: closed");
            // (d)
            let mut c = connect();
            for n in 0..20u8 {
                let (body, answer) = if n % 2 == 0 {
                    (list.clone(), IDENTITIES_ANSWER)
                } else {
                    (sign(n), SIGN_RESPONSE)
                };
                c.write_all(&body).unwrap();
                assert_eq!(read_reply(&mut c)[0], answer, "(d) {round}: {n}");
            }
            assert!(as_said(&mut c, false), "(d) {round}: open");
            // (g)
            let mut c = connect();
            c.write_all(&list).unwrap();
            c.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(read_reply(&mut c)[0], IDENTITIES_ANSWER, "(g) {round}");
            // (e)
            keyring.revoke_all();
            asker.set(None);
            let asked = asker.asked().len();
            let mut c = connect();
            c.write_all(&sign(2)).unwrap();
            until("(e) the question", || asker.asked().len() == asked + 1);
            let id = asker.asked()[asked].id;
            let t0 = Instant::now();
            c.write_all(&sign(3)).unwrap();
            until("(e) withdrawn", || {
                asker.cancelled.lock().unwrap().contains(&id)
            });
            let took = t0.elapsed();
            assert!(took < Duration::from_secs(1), "(e) {round}: took {took:?}");
            assert_eq!(read_reply(&mut c), [FAILURE], "(e) {round}");
            assert!(as_said(&mut c, true), "(e) {round}: closed");
            assert_eq!(asker.asked().len(), asked + 1, "(e) {round}");
            assert!(keyring.grants().is_empty(), "(e) {round}");
            // (f)
            let mut x = connect();
            x.write_all(&sign(2)).unwrap();
            until("(f) X's question", || asker.asked().len() == asked + 2);
            let shown = asker.asked()[asked + 1].id;
            let mut y = connect();
            y.write_all(&sign(3)).unwrap();
            until("(f) Y waits", || agent.shared.queue().1.len() == 2);
            y.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let t0 = Instant::now();
            y.write_all(&sign(4)).unwrap();
            assert_eq!(read_reply(&mut y), [FAILURE], "(f) {round}");
            let took = t0.elapsed();
            assert!(took < Duration::from_secs(1), "(f) {round}: took {took:?}");
            assert!(as_said(&mut y, true), "(f) {round}: Y closed");
            assert!(
                !asker.cancelled.lock().unwrap().contains(&shown),
                "(f) {round}: X's question stays"
            );
            assert_eq!(asker.asked().len(), asked + 2, "(f) {round}");
            drop(x);
            until("(f) X gone", || {
                asker.cancelled.lock().unwrap().contains(&shown)
            });
            until("(f) queue empty", || agent.shared.queue().1.is_empty());
            asker.set(Some(Decision::AllowUntilLock));
        }
        agent.stop();
    }

    /// E24-S09 (INT-06.E24.09, lead rulings (A) and R3-5; C1R2-F2): the read
    /// after the answer, before the key signs, has a case of its own.
    /// Another process peeks at the connection before the question shows, so
    /// it is the last to have entered a call there; after the answer, at
    /// `Point::Taken`, this process, the verified program, peeks at its own
    /// end, so the read right before release names it again. Only the read
    /// before signing saw the other: 5, the grant the answer made ends, the
    /// connection stays. 10 times.
    #[test]
    fn e24_s09_the_sign_time_read_sees_what_the_release_read_cannot() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::AllowUntilLock));
        let agent = start(&dir, &keyring, asker.clone());
        let own: Arc<Mutex<Option<UnixStream>>> = Arc::new(Mutex::new(None));
        let plan: Plan = Arc::new(Mutex::new(None));
        let others = Arc::new(Mutex::new(Vec::new()));
        let (p, o, mine) = (Arc::clone(&plan), Arc::clone(&others), Arc::clone(&own));
        agent.hold_at(move |at, _| {
            if at == Point::Taken
                && let Some(c) = mine.lock().unwrap().take()
            {
                let _ = touch(&c, Touch::Peek, Duration::ZERO);
            }
            let mut slot = p.lock().unwrap();
            if slot.as_ref().is_some_and(|(point, _, _)| *point == at) {
                let (_, act, copy) = slot.take().unwrap();
                o.lock().unwrap().push(other(&copy, act, &[]));
            }
        });
        for round in 0..10 {
            let mut c = UnixStream::connect(agent.socket()).unwrap();
            let before = asker.asked().len();
            *own.lock().unwrap() = Some(c.try_clone().unwrap());
            *plan.lock().unwrap() = Some((Point::Approval, Act::Peek, c.try_clone().unwrap()));
            c.write_all(&framed(&sign_body(&k1, &git(2)))).unwrap();
            let got = reply_quietly(&mut c);
            let seen = (got[0], asker.asked().len() - before, keyring.grants().len());
            assert_eq!(seen, (FAILURE, 1, 0), "round {round}");
            assert!(as_said(&mut c, false), "round {round}: open");
            *own.lock().unwrap() = None;
            keyring.revoke_all();
            others.lock().unwrap().clear();
        }
        agent.stop();
    }

    /// E24-S23 (INT-06.E24.23, INT-06.E24.24, lead ruling (6)): a git
    /// request relayed by the larsal-sign of the running Larsal.app gets
    /// frame git-approval. It is asked each time, never offers Allow Until
    /// Lock, makes no grant and signs under none, also under a grant this
    /// very instance holds from before; Allow Until Lock, never offered,
    /// signs nothing. Its words claim no direct caller and no repository,
    /// and show the full key fingerprint and the payload digest.
    #[test]
    fn e24_s23_a_relayed_git_request_is_once_only_and_never_remembered() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        // A grant this test program earned while it was not the relay.
        let asker = Says::new(Some(Decision::AllowUntilLock));
        let agent = start(&dir, &keyring, asker.clone());
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(9)).join().unwrap()[0],
            SIGN_RESPONSE
        );
        agent.stop();
        assert_eq!(keyring.grants().len(), 1, "control: granted");
        let asker = Says::new(Some(Decision::AllowOnce));
        let agent = start_relay(&dir, &keyring, asker.clone(), Duration::from_secs(20));
        for n in 1..4 {
            assert_eq!(
                sign_data_on(agent.socket(), &k1, &git(n)).join().unwrap()[0],
                SIGN_RESPONSE
            );
        }
        let asked = asker.asked();
        assert_eq!(asked.len(), 3, "each relayed request is asked");
        assert_eq!(keyring.grants().len(), 1, "no new grant");
        let q = &asked[0];
        assert_eq!((q.kind, q.until_lock), (Kind::Git, false));
        assert_eq!(q.heading(), format!("Allow git signing with {}?", q.title));
        assert_eq!(q.text(), "Local relay · direct caller unknown");
        assert!(q.fingerprint.starts_with("SHA256:") && q.fingerprint.len() == 50);
        assert_eq!(
            q.panel(),
            [
                format!(
                    "Requester / code hint: {} · Larsal bundle relay; direct caller unknown",
                    q.program
                ),
                "Namespace / repository: git · Unknown repository".to_owned(),
                format!("Selected key: {}", q.fingerprint),
                format!("SHA-512 payload digest: {}", "01".repeat(64)),
            ]
        );
        assert_eq!(
            q.note(),
            "Once only: the direct caller is unknown. Signing does not mean you reviewed the commit or prove a hosting account identity."
        );
        asker.set(Some(Decision::AllowUntilLock));
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(4)).join().unwrap(),
            [FAILURE],
            "Allow Until Lock is not offered, so it signs nothing"
        );
        assert_eq!(keyring.grants().len(), 1);
        // Another purpose from the relay is once only too.
        asker.set(Some(Decision::AllowOnce));
        assert_eq!(
            sign_on(agent.socket(), &k1).join().unwrap()[0],
            SIGN_RESPONSE
        );
        let q = asker.asked().pop().unwrap();
        assert_eq!((q.kind, q.until_lock), (Kind::Unknown, false));
        assert_eq!(asker.asked().len(), 5);
        assert!(asker.notices.lock().unwrap().is_empty(), "nothing to tell");
        agent.stop();
    }

    /// E24-S23 (INT-06.E24.29, frame git-error): a git request that ends
    /// without a signature is told in the app (the deadline, a lock), but
    /// not the user's own Deny.
    #[test]
    fn e24_s23_git_error_is_told_unless_the_user_denied() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::Deny));
        let agent = start_relay(&dir, &keyring, asker.clone(), Duration::from_millis(300));
        let notices = || asker.notices.lock().unwrap().clone();
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap(),
            [FAILURE]
        );
        assert!(notices().is_empty(), "the user's own Deny");
        asker.set(None);
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(2)).join().unwrap(),
            [FAILURE]
        );
        until("the deadline's notice", || notices().len() == 1);
        let n = &notices()[0];
        assert_eq!(n.kind, Kind::GitError);
        assert_eq!(n.heading(), "Signature could not be made");
        assert_eq!(n.text(), "No new signature file was written.");
        assert_eq!(
            n.note(),
            "The request was denied, expired, changed or the vault locked. Existing files are unchanged. Start a new signing request."
        );
        agent.stop();
        let agent = start_relay(&dir, &keyring, asker.clone(), Duration::from_secs(20));
        let request = sign_data_on(agent.socket(), &k1, &git(3));
        until("asked", || asker.asked().len() == 3);
        keyring.lock(1);
        assert_eq!(request.join().unwrap(), [FAILURE]);
        until("the lock's notice", || notices().len() == 2);
        assert_eq!(notices()[1].kind, Kind::GitError);
        agent.stop();
    }

    /// C1-F2 (Checker 1's mutant K35): a git request whose entry changed
    /// while its question showed (the key's revision is no longer current
    /// after the answer) is refused, and frame git-error is told once.
    #[test]
    fn c1_f2_a_changed_entry_after_the_question_tells_git_error() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let changed = Arc::new(AtomicBool::new(false));
        let c = Arc::clone(&changed);
        keyring.set_current(Arc::new(move |_, _, _| !c.load(Ordering::SeqCst)));
        let asker = Says::new(Some(Decision::AllowOnce));
        let agent = start(&dir, &keyring, asker.clone());
        let c = Arc::clone(&changed);
        agent.hold_at(move |at, _| {
            if at == Point::Approval {
                c.store(true, Ordering::SeqCst);
            }
        });
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap(),
            [FAILURE]
        );
        assert_eq!(asker.asked().len(), 1, "asked, then the entry changed");
        let notices = || asker.notices.lock().unwrap().clone();
        until("the notice", || !notices().is_empty());
        let kinds: Vec<Kind> = notices().iter().map(|n| n.kind).collect();
        assert_eq!(kinds, [Kind::GitError]);
        agent.stop();
    }

    /// C1-F2 (Checker 1's mutant K33): a git request whose signed data
    /// differs, after the answer, from what the question showed is refused,
    /// and frame git-error is told once.
    #[test]
    fn c1_f2_a_changed_digest_after_the_question_tells_git_error() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::AllowOnce));
        let agent = start(&dir, &keyring, asker.clone());
        agent.hold_at(move |at, consent| {
            if at == Point::Sign
                && let Some(b) = consent.digest.first_mut()
            {
                *b ^= 1;
            }
        });
        assert_eq!(
            sign_data_on(agent.socket(), &k1, &git(1)).join().unwrap(),
            [FAILURE]
        );
        assert_eq!(asker.asked().len(), 1, "asked, then the digest changed");
        let notices = || asker.notices.lock().unwrap().clone();
        until("the notice", || !notices().is_empty());
        let kinds: Vec<Kind> = notices().iter().map(|n| n.kind).collect();
        assert_eq!(kinds, [Kind::GitError]);
        agent.stop();
    }

    /// E24-S3c ruling R2: the question says "verified" only for Apple's or
    /// a Developer ID's code as the code requirement check found it. This
    /// test program is ad hoc, so its own question never says it; the same
    /// request read as Apple's or a Developer ID's code does.
    #[test]
    fn r2_verified_is_said_only_for_apple_or_developer_id_code() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let asker = Says::new(Some(Decision::AllowOnce));
        let agent = start(&dir, &keyring, asker.clone());
        let signer: Arc<Mutex<Signer>> = Arc::new(Mutex::new(Signer::Unknown));
        let s = Arc::clone(&signer);
        agent.peer_hold_at(move |at, peer| {
            if at == Point::Read
                && let Some(p) = peer
            {
                p.signer = s.lock().unwrap().clone();
            }
        });
        let cases = [
            (
                Signer::Unknown,
                false,
                "Code: ",
                "Not signed by a known developer (ad hoc)",
            ),
            (
                Signer::Apple,
                true,
                "Verified code: ",
                "Apple system program",
            ),
            (
                Signer::DeveloperId("ABCDE12345".to_owned()),
                true,
                "Verified code: ",
                "Developer ID: ABCDE12345",
            ),
        ];
        for (class, verified, label, words) in cases {
            *signer.lock().unwrap() = class.clone();
            assert_eq!(
                sign_on(agent.socket(), &k1).join().unwrap()[0],
                SIGN_RESPONSE
            );
            let q = asker.asked().pop().unwrap();
            assert_eq!(q.verified, verified, "{class:?}");
            assert!(q.code.starts_with(label), "{class:?}: {}", q.code);
            assert!(
                q.code.contains(&format!(" · {words} · code ")),
                "{}",
                q.code
            );
            let local = if verified {
                "verified local program"
            } else {
                "local program"
            };
            assert_eq!(q.text(), format!("{} · {local}", q.program));
            assert_eq!(
                q.text().contains("verified") || q.code.contains("Verified"),
                verified,
                "{class:?}"
            );
        }
        agent.stop();
    }

    /// E24-S3b ruling R3 (E24-S3c): an Allow Once waiting to complete holds
    /// no grant, so the keyring's epoch alone voids it. Revoke All, a sleep
    /// and a user switch (each the keyring's `revoke_all`, as the app's
    /// `ssh_event` calls it) and the Revoke of another key's grant, met at
    /// the sign and at the release, each sign nothing.
    #[test]
    fn r3_an_allow_once_waiting_to_complete_signs_nothing_after_an_end() {
        let _serial = serial();
        let dir = tmp("wait");
        let keyring = Arc::new(Keyring::new());
        let k1 = load(&keyring, K1, 1, false);
        let k3 = load(&keyring, K3, 2, false);
        let asker = Says::new(None);
        let agent = start(&dir, &keyring, asker.clone());
        let gate = Arc::new(Barrier::new(2));
        let at_point: Arc<Mutex<Option<Point>>> = Arc::new(Mutex::new(None));
        let (g, a) = (Arc::clone(&gate), Arc::clone(&at_point));
        agent.hold_at(move |at, _| {
            if *a.lock().unwrap() == Some(at) {
                g.wait();
                g.wait();
            }
        });
        type End = fn(&Keyring);
        let ends: [(&str, End); 4] = [
            ("Revoke All", Keyring::revoke_all),
            ("sleep", Keyring::revoke_all),
            ("user switch", Keyring::revoke_all),
            ("Revoke of another grant", |k| {
                let id = k.grants()[0].id;
                assert!(k.revoke(id));
            }),
        ];
        for point in [Point::Sign, Point::Signed] {
            for (name, end) in ends {
                asker.set(Some(Decision::AllowUntilLock));
                assert_eq!(
                    sign_data_on(agent.socket(), &k3, &git(1)).join().unwrap()[0],
                    SIGN_RESPONSE
                );
                assert_eq!(keyring.grants().len(), 1, "{name}: another key's grant");
                asker.set(Some(Decision::AllowOnce));
                *at_point.lock().unwrap() = Some(point);
                let request = sign_data_on(agent.socket(), &k1, &git(2));
                gate.wait();
                end(&keyring);
                gate.wait();
                assert_eq!(request.join().unwrap(), [FAILURE], "{name} at {point:?}");
                *at_point.lock().unwrap() = None;
                assert_eq!(
                    sign_data_on(agent.socket(), &k1, &git(3)).join().unwrap()[0],
                    SIGN_RESPONSE,
                    "{name}: control, a new Allow Once"
                );
                keyring.revoke_all();
            }
        }
        agent.stop();
    }
}
