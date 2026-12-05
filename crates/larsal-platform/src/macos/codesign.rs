//! The code signature of a Unix socket's peer (INT-01.7, D-INT01-8): the
//! peer's audit token from the kernel (`LOCAL_PEERTOKEN`), the running code
//! it names (`SecCodeCopyGuestWithAttributes`), and macOS's own check of
//! that code against a code requirement (`SecCodeCheckValidity`). Linked
//! from the Security framework, no crate, as `trust.rs`. The audit token,
//! not the process id, names the peer, so a process id that is reused after
//! the peer quits cannot pass for it (Apple's advice for peer checks).
//!
//! E24-S3b (INT-06.E24.09, gate G04): [`peer_identity`] reads the verified
//! program instance on a connection now. Larsal's agent reads it at accept,
//! again for every request, after the answer and right before a signature
//! leaves, and [`PeerIdentity::same`] compares the reads; at the first byte
//! of each message it reads the audit token alone
//! ([`PeerIdentity::named_by`]). The guarantees each call gives, from the
//! SDK headers (Security.framework `SecCode.h`, `CSCommon.h`, `sys/un.h`,
//! `bsm/libbsm.h`) and, where Apple says nothing, from the kernel's source
//! and what was measured:
//!
//! - `LOCAL_PEERTOKEN` gives an audit token that the kernel makes: the peer
//!   cannot write it. Apple's words: `sys/un.h` says only "retrieve peer
//!   audit token"; `unix(4)` describes only `LOCAL_PEERCRED`, whose
//!   credentials are "those of the client when it called connect(2)";
//!   Apple DTS says the identity is captured "When the peer connects" and,
//!   for a descriptor inherited or passed to another process, "No. ...
//!   there's nothing you can do.", then "Having said that, I took a look at
//!   the code in xnu and it seems that somewhere along the line we made an
//!   effort to at least update this on the descriptor passing path." What
//!   the kernel does (xnu-12377.121.6: `sys/socketvar.h`,
//!   `kern/uipc_usrreq.c`, `kern/uipc_socket.c`): every process that holds
//!   the client end shares one record, the "pid of most recent accessor". A
//!   process takes it when it enters a send or a receive on that end, a peek
//!   or a receive that finds nothing included, or poll(2) or a kevent
//!   registration on it; also connect(2), even one that fails on the
//!   connected end, and bind, listen, accept, connectx, sendmsg_x and
//!   recvmsg_x. A call already blocked does not take it when it wakes;
//!   select(2) and Larsal's own calls on its end do not take it. The token
//!   is made when Larsal asks, from the live process with that pid: after
//!   `exec` it shows the new process id version; if that process quit there
//!   is none. No sender is kept for each message. Measured on macOS 26.7.2
//!   (25G332) by E24-S3b Checker 1's probes (a write, a peek, a blocked
//!   receive), and on macOS 26.7.4 (25G422) by larsal-sshagent's
//!   `e24_s09_another_process_at_each_point_signs_nothing` (a write, a
//!   peek, poll(2), select(2)). So Larsal reads it at accept, at the first
//!   byte of each message, after the whole message, after the answer and
//!   right before a signature leaves, and serves one request at a time on a
//!   connection.
//! - `audit_token_to_euid`, `_pid` and `_pidversion` read the token's
//!   effective user, process id and process id version.
//! - `SecCodeCopyGuestWithAttributes` with `kSecGuestAttributeAudit` and the
//!   kernel as host names the running code of exactly that token;
//!   `errSecCSNoSuchCode` ("host has no guest with the requested
//!   attributes") when it names none, which Larsal's tests show for a peer
//!   that quit or replaced its image with `exec` (larsal-sshagent
//!   `tests/own_agent.rs`, the `e24_s09_` tests).
//! - `SecCodeCheckValidity` "checks the SecCode's dynamic validity status as
//!   reported by its host" and "is secure against attempts to modify the file
//!   system source of the SecCode"; `errSecCSStaticCodeChanged` is "the code
//!   on disk does not match what is running".
//! - `SecCodeCopySigningInformation`, called only after that check passed (the
//!   header: "To ensure that only valid data is returned ... you must
//!   successfully call one of the CheckValidity functions on the code before
//!   calling CopySigningInformation"), gives `kSecCodeInfoUnique` ("uniquely
//!   identifies the static code in question ... (and none other)"), the
//!   signing identifier, the team and the designated requirement.
//!
//! What this does not give, and Larsal does not claim: the sender of given
//! bytes. On a connection that more than one process holds (a fork that
//! did not exec, a dup, a passed descriptor), another holder's request
//! passes as the verified program's when that program enters a call on the
//! connection after the other's first byte and before Larsal's token read
//! at that first byte; and a holder that enters a call after Larsal's last
//! read, or waits in select(2), can read a reply. A sender for each message
//! exists only for XPC, which ssh clients do not speak (finding row,
//! E24-S3b: G04 narrowed, not closed).

use std::ffi::{c_char, c_void};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::ptr::{self, NonNull};

type CfIndex = isize;

/// `kCFStringEncodingUTF8`.
const UTF8: u32 = 0x0800_0100;
/// `audit_token_t`: eight 32-bit words.
const TOKEN: usize = 8;

/// `CFDictionaryKeyCallBacks`; Larsal only passes the address of the system's own.
#[repr(C)]
struct KeyCallBacks {
    version: CfIndex,
    retain: *const c_void,
    release: *const c_void,
    copy_description: *const c_void,
    equal: *const c_void,
    hash: *const c_void,
}

/// `CFDictionaryValueCallBacks`; only the system's own is passed.
#[repr(C)]
struct ValueCallBacks {
    version: CfIndex,
    retain: *const c_void,
    release: *const c_void,
    copy_description: *const c_void,
    equal: *const c_void,
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeDictionaryKeyCallBacks: KeyCallBacks;
    static kCFTypeDictionaryValueCallBacks: ValueCallBacks;
    fn CFDataCreate(alloc: *const c_void, bytes: *const u8, len: CfIndex) -> *const c_void;
    fn CFStringCreateWithBytes(
        alloc: *const c_void,
        bytes: *const u8,
        len: CfIndex,
        encoding: u32,
        external: u8,
    ) -> *const c_void;
    fn CFDictionaryCreate(
        alloc: *const c_void,
        keys: *const *const c_void,
        values: *const *const c_void,
        count: CfIndex,
        key_callbacks: *const KeyCallBacks,
        value_callbacks: *const ValueCallBacks,
    ) -> *const c_void;
    fn CFRelease(object: *const c_void);
    fn CFDictionaryGetValue(dict: *const c_void, key: *const c_void) -> *const c_void;
    fn CFGetTypeID(object: *const c_void) -> usize;
    fn CFDataGetTypeID() -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFURLGetTypeID() -> usize;
    fn CFDataGetLength(data: *const c_void) -> CfIndex;
    fn CFDataGetBytePtr(data: *const c_void) -> *const u8;
    fn CFStringGetLength(text: *const c_void) -> CfIndex;
    fn CFStringGetMaximumSizeForEncoding(len: CfIndex, encoding: u32) -> CfIndex;
    fn CFStringGetCString(
        text: *const c_void,
        buffer: *mut c_char,
        size: CfIndex,
        encoding: u32,
    ) -> u8;
    fn CFURLCopyFileSystemPath(url: *const c_void, style: CfIndex) -> *const c_void;
    fn CFURLCreateFromFileSystemRepresentation(
        alloc: *const c_void,
        buffer: *const u8,
        len: CfIndex,
        is_directory: u8,
    ) -> *const c_void;
}

/// `audit_token_t`, passed by value to libbsm.
#[repr(C)]
#[derive(Clone, Copy)]
struct AuditToken {
    val: [u32; TOKEN],
}

#[link(name = "bsm")]
unsafe extern "C" {
    fn audit_token_to_euid(token: AuditToken) -> u32;
    fn audit_token_to_pid(token: AuditToken) -> i32;
    fn audit_token_to_pidversion(token: AuditToken) -> i32;
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecGuestAttributeAudit: *const c_void;
    fn SecCodeCopyGuestWithAttributes(
        host: *const c_void,
        attributes: *const c_void,
        flags: u32,
        guest: *mut *const c_void,
    ) -> i32;
    fn SecRequirementCreateWithString(
        text: *const c_void,
        flags: u32,
        requirement: *mut *const c_void,
    ) -> i32;
    fn SecCodeCheckValidity(code: *const c_void, flags: u32, requirement: *const c_void) -> i32;
    static kSecCodeInfoUnique: *const c_void;
    static kSecCodeInfoIdentifier: *const c_void;
    static kSecCodeInfoTeamIdentifier: *const c_void;
    static kSecCodeInfoDesignatedRequirement: *const c_void;
    static kSecCodeInfoMainExecutable: *const c_void;
    fn SecCodeCopySigningInformation(
        code: *const c_void,
        flags: u32,
        info: *mut *const c_void,
    ) -> i32;
    fn SecRequirementCopyString(
        requirement: *const c_void,
        flags: u32,
        text: *mut *const c_void,
    ) -> i32;
    fn SecStaticCodeCreateWithPath(
        path: *const c_void,
        flags: u32,
        code: *mut *const c_void,
    ) -> i32;
    fn SecStaticCodeCheckValidity(
        code: *const c_void,
        flags: u32,
        requirement: *const c_void,
    ) -> i32;
}

/// `kSecCSSigningInformation | kSecCSRequirementInformation` (`SecCode.h`).
const SIGNING_AND_REQUIREMENT: u32 = (1 << 1) | (1 << 2);
/// `kCFURLPOSIXPathStyle`.
const POSIX_PATH: CfIndex = 0;

/// A Core Foundation object Larsal owns (from a Create or Copy call);
/// released when dropped.
struct Cf(NonNull<c_void>);

impl Cf {
    fn new(raw: *const c_void) -> Option<Self> {
        NonNull::new(raw.cast_mut()).map(Self)
    }

    fn ptr(&self) -> *const c_void {
        self.0.as_ptr()
    }
}

impl Drop for Cf {
    fn drop(&mut self) {
        // SAFETY: Larsal owns this reference (Create or Copy rule) and drops it once.
        unsafe { CFRelease(self.ptr()) }
    }
}

/// True only when the process at the other end of `stream` is validly
/// signed code that meets `requirement` (Apple's code requirement
/// language). Anything that cannot be read or checked (no audit token, no
/// such running code, a requirement that does not parse) is false.
#[must_use]
pub fn peer_meets(stream: &UnixStream, requirement: &str) -> bool {
    let Some(token) = peer_token(stream) else {
        return false;
    };
    let Some(code) = guest(&token) else {
        return false;
    };
    let Some(requirement) = parse_requirement(requirement) else {
        return false;
    };
    // SAFETY: both are live objects Larsal owns; flags 0 is kSecCSDefaultFlags.
    unsafe { SecCodeCheckValidity(code.ptr(), 0, requirement.ptr()) == 0 }
}

/// What waits on a connection now ([`peer_waiting`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waiting {
    /// Nothing: the peer is there and sent nothing more.
    Nothing,
    /// At least one byte the peer sent.
    Byte,
    /// The peer hung up (an orderly close or a reset).
    HungUp,
}

/// INT-06.E24.19, INT-06.E24.09: what the client at the other end of
/// `stream` left waiting. One byte is peeked without being taken and
/// without waiting (`MSG_PEEK`, `MSG_DONTWAIT`): the bytes stay for the next
/// read. A call on this end never changes the client end's record of its
/// last accessor (see the module notes).
#[must_use]
pub fn peer_waiting(stream: &UnixStream) -> Waiting {
    let mut byte = 0u8;
    // SAFETY: the descriptor stays open while `stream` is borrowed and
    // `byte` is valid for one byte of writes.
    let n = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            (&raw mut byte).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    match n {
        0 => Waiting::HungUp,
        n if n > 0 => Waiting::Byte,
        _ if matches!(
            std::io::Error::last_os_error().kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
        ) =>
        {
            Waiting::Nothing
        }
        _ => Waiting::HungUp,
    }
}

/// INT-06.E24.19: true when the client at the other end of `stream` hung up
/// (an orderly close or a reset), so its waiting request ends. One byte is
/// peeked without being taken ([`peer_waiting`]): a client that sent more is
/// still there and its bytes stay for the next read.
#[must_use]
pub fn peer_hung_up(stream: &UnixStream) -> bool {
    peer_waiting(stream) == Waiting::HungUp
}

/// Tests only (larsal-platform's `test-touch` feature, E24-S3c ruling R6:
/// never in a product build). One call a test makes, as another process that holds a copy of a
/// connection's client end, to show what the kernel records of it (E24-S3b
/// round 3; the module notes). Larsal's product code never makes these.
#[cfg(any(test, feature = "test-touch"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Touch {
    /// `recv` of one byte with `MSG_PEEK | MSG_DONTWAIT`: nothing is taken.
    Peek,
    /// `poll(2)` for input.
    Poll,
    /// `select(2)` for input.
    Select,
}

/// Makes `call` once on `stream`, waiting at most `wait` for input (`Peek`
/// never waits). True when input (or the end of the stream) is there. For
/// tests (see [`Touch`]).
#[cfg(any(test, feature = "test-touch"))]
#[must_use]
pub fn touch(stream: &UnixStream, call: Touch, wait: std::time::Duration) -> bool {
    let fd = stream.as_raw_fd();
    match call {
        Touch::Peek => peer_waiting(stream) != Waiting::Nothing,
        Touch::Poll => {
            let mut wanted = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ms = libc::c_int::try_from(wait.as_millis()).unwrap_or(libc::c_int::MAX);
            // SAFETY: `wanted` is one valid pollfd for the whole call.
            unsafe { libc::poll(&raw mut wanted, 1, ms) > 0 }
        }
        Touch::Select => {
            if !usize::try_from(fd).is_ok_and(|f| f < libc::FD_SETSIZE) {
                return false;
            }
            let mut time = libc::timeval {
                tv_sec: libc::time_t::try_from(wait.as_secs()).unwrap_or(libc::time_t::MAX),
                tv_usec: libc::suseconds_t::try_from(wait.subsec_micros()).unwrap_or(0),
            };
            // SAFETY: `set` is a zeroed fd_set (an empty set) and `fd` is
            // below FD_SETSIZE; every pointer is valid for the whole call.
            unsafe {
                let mut set: libc::fd_set = std::mem::zeroed();
                libc::FD_SET(fd, &raw mut set);
                libc::select(
                    fd + 1,
                    &raw mut set,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &raw mut time,
                ) > 0
                    && libc::FD_ISSET(fd, &raw const set)
            }
        }
    }
}

/// The peer's audit token now: the process that last entered a call on the
/// client end, made when this runs (see the module notes).
fn peer_token(stream: &UnixStream) -> Option<[u32; TOKEN]> {
    let mut token = [0u32; TOKEN];
    let mut len = libc::socklen_t::try_from(size_of_val(&token)).ok()?;
    // SAFETY: the descriptor stays open while `stream` is borrowed; `token`
    // is valid for writes of `len` bytes and `len` for one write.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            token.as_mut_ptr().cast(),
            &mut len,
        )
    };
    (rc == 0 && usize::try_from(len).ok() == Some(size_of_val(&token))).then_some(token)
}

/// The running code the audit token names (the kernel is the host).
fn guest(token: &[u32; TOKEN]) -> Option<Cf> {
    let bytes: Vec<u8> = token.iter().flat_map(|w| w.to_ne_bytes()).collect();
    let len = CfIndex::try_from(bytes.len()).ok()?;
    // SAFETY: `bytes` is valid for `len` bytes, which CFDataCreate copies.
    let data = Cf::new(unsafe { CFDataCreate(ptr::null(), bytes.as_ptr(), len) })?;
    // SAFETY: the key is the Security framework's constant string.
    let keys = [unsafe { kSecGuestAttributeAudit }];
    let values = [data.ptr()];
    // SAFETY: one key and one value, both live; the callbacks are the
    // system's own, so the dictionary retains them for its lifetime.
    let attributes = Cf::new(unsafe {
        CFDictionaryCreate(
            ptr::null(),
            keys.as_ptr(),
            values.as_ptr(),
            1,
            &raw const kCFTypeDictionaryKeyCallBacks,
            &raw const kCFTypeDictionaryValueCallBacks,
        )
    })?;
    let mut code = ptr::null();
    // SAFETY: a null host is the kernel (Apple docs); `attributes` is live
    // and `code` is valid for one write; Larsal owns what is written there.
    let status =
        unsafe { SecCodeCopyGuestWithAttributes(ptr::null(), attributes.ptr(), 0, &mut code) };
    let code = Cf::new(code);
    if status == 0 { code } else { None }
}

/// A socket peer's verified program instance (INT-06.E24.09): the process
/// the kernel names on the connection, and which code it runs, as macOS
/// checked it ([`peer_identity`]); a grant binds [`PeerIdentity::instance`].
#[derive(Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    token: [u32; TOKEN],
    /// The effective user id in the audit token.
    pub uid: u32,
    /// The process id in the audit token.
    pub pid: i32,
    /// The process id version in the audit token: a new process, and the
    /// same process after `exec`, have another.
    pub pid_version: i32,
    /// `kSecCodeInfoUnique` of the validated running code (its code
    /// directory hash).
    pub cdhash: Vec<u8>,
    /// The signing identifier sealed into the signature.
    pub identifier: String,
    /// The team identifier; `None` for ad hoc and platform code.
    pub team: Option<String>,
    /// The designated requirement, in the requirement language.
    pub requirement: Option<String>,
    /// The main executable's path, for display only: never part of a match.
    pub path: Option<String>,
    /// Who signed the code, from a code requirement check of the running
    /// code itself, never from its identifier (E24-S3c ruling R2).
    pub signer: Signer,
}

/// Who signed a program's code (E24-S3c ruling R2, finding C2R3-F1): read by
/// `SecCodeCheckValidity` of the running code against a requirement, so a
/// program cannot claim a class by its signing identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signer {
    /// `anchor apple` holds: Apple's own code (`/usr/bin/ssh-keygen`).
    Apple,
    /// Apple's Developer ID requirement holds for this team.
    DeveloperId(String),
    /// Neither: ad hoc code, or a certificate Larsal does not name.
    Unknown,
}

/// Apple's Developer ID requirement for `team` (Apple's code signing
/// requirement language, `csreq(1)`): the leaf has the Developer ID
/// application extension, its issuer the Developer ID CA's, and its
/// subject's OU is the team. `None` for a team that is not 10 letters and
/// digits, so no text from a signature reaches the requirement unchecked.
fn developer_id(team: &str) -> Option<String> {
    (team.len() == 10 && team.bytes().all(|b| b.is_ascii_alphanumeric())).then(|| {
        format!(
            "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
             and certificate leaf[field.1.2.840.113635.100.6.1.13] exists \
             and certificate leaf[subject.OU] = \"{team}\""
        )
    })
}

/// The class of validated `code` with signing team `team`.
fn signer_of(code: &Cf, team: Option<&str>) -> Signer {
    let meets = |text: &str| {
        parse_requirement(text).is_some_and(|r| {
            // SAFETY: both are live objects Larsal owns; flags 0 is
            // kSecCSDefaultFlags.
            unsafe { SecCodeCheckValidity(code.ptr(), 0, r.ptr()) == 0 }
        })
    };
    if meets("anchor apple") {
        return Signer::Apple;
    }
    match team.and_then(|t| developer_id(t).map(|r| (t, r))) {
        Some((t, r)) if meets(&r) => Signer::DeveloperId(t.to_owned()),
        _ => Signer::Unknown,
    }
}

/// A program file's code as macOS checked it on disk (E24-S3c, lead ruling
/// (2)): the code directory hash, signing identifier and team that a
/// running copy of it shows ([`file_code`], [`PeerIdentity::runs`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileCode {
    /// `kSecCodeInfoUnique`: its code directory hash.
    pub cdhash: Vec<u8>,
    /// The signing identifier.
    pub identifier: String,
    /// The team; `None` for ad hoc and platform code.
    pub team: Option<String>,
}

/// The code of the program file at `path`, after macOS's static check of
/// its signature (`SecStaticCodeCreateWithPath`, `SecStaticCodeCheckValidity`,
/// then `SecCodeCopySigningInformation`). `None` when the file is missing,
/// unsigned, invalid or unreadable.
#[must_use]
pub fn file_code(path: &std::path::Path) -> Option<FileCode> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    let len = CfIndex::try_from(bytes.len()).ok()?;
    // SAFETY: `bytes` is valid for `len` bytes, which the call copies.
    let url = Cf::new(unsafe {
        CFURLCreateFromFileSystemRepresentation(ptr::null(), bytes.as_ptr(), len, 0)
    })?;
    let mut code = ptr::null();
    // SAFETY: `url` is live; `code` is valid for one write and Larsal owns
    // what is written there.
    let status = unsafe { SecStaticCodeCreateWithPath(url.ptr(), 0, &mut code) };
    let code = Cf::new(code);
    if status != 0 {
        return None;
    }
    let code = code?;
    // SAFETY: `code` is live; flags 0 is kSecCSDefaultFlags and a null
    // requirement adds none.
    if unsafe { SecStaticCodeCheckValidity(code.ptr(), 0, ptr::null()) } != 0 {
        return None;
    }
    let mut info = ptr::null();
    // SAFETY: `code` is live and checked; `info` is valid for one write and
    // Larsal owns what is written there.
    let status =
        unsafe { SecCodeCopySigningInformation(code.ptr(), SIGNING_AND_REQUIREMENT, &mut info) };
    let info = Cf::new(info);
    if status != 0 {
        return None;
    }
    let info = info?;
    // SAFETY: the keys are the Security framework's constant strings.
    let (unique, identifier, team) = unsafe {
        (
            kSecCodeInfoUnique,
            kSecCodeInfoIdentifier,
            kSecCodeInfoTeamIdentifier,
        )
    };
    let cdhash = data_of(value(&info, unique)?)?;
    let identifier = string_of(value(&info, identifier)?)?;
    (!cdhash.is_empty() && !identifier.is_empty()).then(|| FileCode {
        cdhash,
        identifier,
        team: value(&info, team).and_then(string_of),
    })
}

impl core::fmt::Debug for PeerIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PeerIdentity")
            .field("uid", &self.uid)
            .field("pid", &self.pid)
            .field("pid_version", &self.pid_version)
            .field("identifier", &self.identifier)
            .field("team", &self.team)
            .finish_non_exhaustive()
    }
}

/// What a grant binds of a [`PeerIdentity`]: user, process instance and
/// code. Names and paths are not in it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Instance {
    /// Effective user id.
    pub uid: u32,
    /// Process id.
    pub pid: i32,
    /// Process id version.
    pub pid_version: i32,
    /// Code directory hash of the validated running code.
    pub cdhash: Vec<u8>,
}

impl PeerIdentity {
    /// The instance a grant binds.
    #[must_use]
    pub fn instance(&self) -> Instance {
        Instance {
            uid: self.uid,
            pid: self.pid,
            pid_version: self.pid_version,
            cdhash: self.cdhash.clone(),
        }
    }

    /// `now`, a later read, is this very instance running the same code: the
    /// same user, process instance, code directory hash, signing identifier
    /// and team (INT-06.E24.09). Names and paths are not compared.
    #[must_use]
    pub fn same(&self, now: &Self) -> bool {
        now.instance() == self.instance()
            && now.identifier == self.identifier
            && now.team == self.team
    }

    /// INT-06.E24.09 (E24-S3b round 3): the audit token on `stream` now, read
    /// alone (`LOCAL_PEERTOKEN`, no Security framework call): `Some(true)`
    /// when it names this instance's effective user, process id and process
    /// id version, `Some(false)` when it names another, `None` when there is
    /// none (the process it would name quit).
    #[must_use]
    pub fn named_by(&self, stream: &UnixStream) -> Option<bool> {
        let (uid, pid, pid_version) = owner(&peer_token(stream)?);
        Some(uid == self.uid && pid == self.pid && pid_version == self.pid_version)
    }

    /// This identity's own audit token still names running code that macOS's
    /// dynamic check finds valid and that is [`PeerIdentity::same`] (Settings
    /// drops the grants of an instance that ended). False when the process
    /// quit, replaced its image with `exec`, or anything cannot be read.
    #[must_use]
    pub fn still_running(&self) -> bool {
        read_identity(&self.token).is_some_and(|now| self.same(&now))
    }

    /// This verified running code is `file`'s: the same code directory
    /// hash, signing identifier and team (E24-S3c lead ruling (2), the relay
    /// label).
    #[must_use]
    pub fn runs(&self, file: &FileCode) -> bool {
        self.cdhash == file.cdhash && self.identifier == file.identifier && self.team == file.team
    }
}

/// The verified program instance at the other end of `stream`, or `None`
/// when any part cannot be read or checked: no audit token, no running code
/// for it, code that fails macOS's validity check, or no signing identity.
/// Larsal then refuses ("Program identity could not be checked") and never
/// falls back to a name or a path.
#[must_use]
pub fn peer_identity(stream: &UnixStream) -> Option<PeerIdentity> {
    read_identity(&peer_token(stream)?)
}

fn read_identity(token: &[u32; TOKEN]) -> Option<PeerIdentity> {
    let code = guest(token)?;
    // SAFETY: `code` is a live object Larsal owns; flags 0 is
    // kSecCSDefaultFlags and a null requirement adds none.
    if unsafe { SecCodeCheckValidity(code.ptr(), 0, ptr::null()) } != 0 {
        return None;
    }
    let mut info = ptr::null();
    // SAFETY: `code` is live; `info` is valid for one write and Larsal owns
    // what is written there.
    let status =
        unsafe { SecCodeCopySigningInformation(code.ptr(), SIGNING_AND_REQUIREMENT, &mut info) };
    let info = Cf::new(info);
    if status != 0 {
        return None;
    }
    let info = info?;
    // SAFETY: the keys are the Security framework's constant strings.
    let (unique, identifier, team, requirement, main) = unsafe {
        (
            kSecCodeInfoUnique,
            kSecCodeInfoIdentifier,
            kSecCodeInfoTeamIdentifier,
            kSecCodeInfoDesignatedRequirement,
            kSecCodeInfoMainExecutable,
        )
    };
    let cdhash = data_of(value(&info, unique)?)?;
    let identifier = string_of(value(&info, identifier)?)?;
    if cdhash.is_empty() || identifier.is_empty() {
        return None;
    }
    let team = value(&info, team).and_then(string_of);
    let requirement = value(&info, requirement).and_then(requirement_text);
    let path = value(&info, main).and_then(path_of);
    let signer = signer_of(&code, team.as_deref());
    let (uid, pid, pid_version) = owner(token);
    Some(PeerIdentity {
        token: *token,
        uid,
        pid,
        pid_version,
        cdhash,
        identifier,
        team,
        requirement,
        path,
        signer,
    })
}

/// The effective user, process id and process id version in `token`.
fn owner(token: &[u32; TOKEN]) -> (u32, i32, i32) {
    let t = AuditToken { val: *token };
    // SAFETY: plain value reads of a token passed by value.
    unsafe {
        (
            audit_token_to_euid(t),
            audit_token_to_pid(t),
            audit_token_to_pidversion(t),
        )
    }
}

/// A value of `dict` (borrowed: the dictionary keeps it alive), or `None`.
fn value(dict: &Cf, key: *const c_void) -> Option<*const c_void> {
    // SAFETY: `dict` is a live dictionary Larsal owns; `key` a constant.
    let v = unsafe { CFDictionaryGetValue(dict.ptr(), key) };
    (!v.is_null()).then_some(v)
}

fn data_of(v: *const c_void) -> Option<Vec<u8>> {
    // SAFETY: `v` is a live CF object borrowed from a dictionary Larsal owns.
    if unsafe { CFGetTypeID(v) != CFDataGetTypeID() } {
        return None;
    }
    // SAFETY: `v` is a CFData; its bytes are valid for its length while the
    // dictionary lives, and they are copied at once.
    unsafe {
        let len = usize::try_from(CFDataGetLength(v)).ok()?;
        let bytes = CFDataGetBytePtr(v);
        if bytes.is_null() {
            return None;
        }
        Some(std::slice::from_raw_parts(bytes, len).to_vec())
    }
}

fn string_of(v: *const c_void) -> Option<String> {
    // SAFETY: `v` is a live CF object borrowed from an object Larsal owns.
    if unsafe { CFGetTypeID(v) != CFStringGetTypeID() } {
        return None;
    }
    // SAFETY: `v` is a CFString; the buffer is as large as the call says the
    // text can need in UTF-8, plus the terminating zero.
    unsafe {
        let len = CFStringGetLength(v);
        let size = CFStringGetMaximumSizeForEncoding(len, UTF8).checked_add(1)?;
        let mut buffer = vec![0u8; usize::try_from(size).ok()?];
        if CFStringGetCString(v, buffer.as_mut_ptr().cast(), size, UTF8) == 0 {
            return None;
        }
        let end = buffer.iter().position(|b| *b == 0)?;
        buffer.truncate(end);
        String::from_utf8(buffer).ok()
    }
}

fn requirement_text(v: *const c_void) -> Option<String> {
    let mut text = ptr::null();
    // SAFETY: `v` is the designated requirement borrowed from the info
    // dictionary; `text` is valid for one write, owned by Larsal after it.
    let status = unsafe { SecRequirementCopyString(v, 0, &mut text) };
    let text = Cf::new(text);
    if status != 0 {
        return None;
    }
    string_of(text?.ptr())
}

fn path_of(v: *const c_void) -> Option<String> {
    // SAFETY: `v` is a live CF object borrowed from a dictionary Larsal owns.
    if unsafe { CFGetTypeID(v) != CFURLGetTypeID() } {
        return None;
    }
    // SAFETY: `v` is a CFURL; the copy is owned by Larsal.
    let path = Cf::new(unsafe { CFURLCopyFileSystemPath(v, POSIX_PATH) })?;
    string_of(path.ptr())
}

fn parse_requirement(text: &str) -> Option<Cf> {
    let len = CfIndex::try_from(text.len()).ok()?;
    // SAFETY: `text` is valid for `len` bytes, which the call copies
    // (`external` 0: not kept).
    let text =
        Cf::new(unsafe { CFStringCreateWithBytes(ptr::null(), text.as_ptr(), len, UTF8, 0) })?;
    let mut requirement = ptr::null();
    // SAFETY: `text` is live; `requirement` is valid for one write, and Larsal
    // owns what is written there.
    let status = unsafe { SecRequirementCreateWithString(text.ptr(), 0, &mut requirement) };
    let requirement = Cf::new(requirement);
    if status == 0 { requirement } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The peer of a socket pair is this test process: linker-signed ad
    /// hoc code, valid, with no team. "always" and "never" are the
    /// requirement language's two constants.
    #[test]
    fn int01_7_peer_code_is_found_by_its_audit_token_and_checked() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert!(peer_token(&a).is_some(), "no audit token");
        assert!(
            peer_meets(&a, "always"),
            "this process's code was not found or not valid"
        );
        assert!(!peer_meets(&a, "never"));
    }

    /// E24-S09 (INT-06.E24.09): this test process, as its own socket peer,
    /// has a verified identity: this user, this process, a code directory
    /// hash and a signing identifier, and no team (linker-signed ad hoc). A
    /// second read is the same instance and code, and a changed part of the
    /// instance or code is not (a path is a hint only). It is still running
    /// when checked again, and a changed part fails the match (the real
    /// other processes: larsal-sshagent `tests/own_agent.rs`, the `e24_s09_`
    /// tests).
    #[test]
    fn e24_s09_this_process_has_a_verified_identity_that_rechecks() {
        let (a, _b) = UnixStream::pair().unwrap();
        let id = peer_identity(&a).expect("this process's identity");
        assert_eq!(id.uid, super::super::effective_uid());
        assert_eq!(id.pid, i32::try_from(std::process::id()).unwrap());
        assert!(!id.cdhash.is_empty());
        assert!(!id.identifier.is_empty());
        assert_eq!(id.team, None);
        let again = peer_identity(&a).expect("read again");
        assert!(id.same(&again), "a second read names the same instance");
        let changes: [fn(&mut PeerIdentity); 6] = [
            |p| p.uid ^= 1,
            |p| p.pid ^= 1,
            |p| p.pid_version ^= 1,
            |p| p.cdhash[0] ^= 1,
            |p| p.identifier.push('x'),
            |p| p.team = Some("ABCDE12345".to_owned()),
        ];
        for (n, change) in changes.iter().enumerate() {
            let mut other = again.clone();
            change(&mut other);
            assert!(!id.same(&other), "change {n}");
        }
        let mut moved = again;
        moved.path = Some("/elsewhere/prog".to_owned());
        moved.signer = Signer::Apple;
        assert!(id.same(&moved), "a path is a hint only");
        assert!(id.still_running());
        let mut other = id.clone();
        other.cdhash[0] ^= 1;
        assert!(!other.still_running(), "another code directory hash");
        let mut other = id.clone();
        other.identifier.push('x');
        assert!(!other.still_running(), "another identifier");
        let mut other = id.clone();
        other.token[7] = other.token[7].wrapping_add(1);
        assert!(!other.still_running(), "another process id version");
        let mut other = id;
        other.token[5] = other.token[5].wrapping_add(1_000_000);
        assert!(!other.still_running(), "another process id");
    }

    /// E24-S19 (INT-06.E24.19): a peer that sent more has not hung up and
    /// its bytes stay; one that closed has.
    #[test]
    fn e24_s19_a_hang_up_is_seen_and_sent_bytes_stay() {
        use std::io::{Read as _, Write as _};
        let (a, mut b) = UnixStream::pair().unwrap();
        assert!(!peer_hung_up(&a));
        b.write_all(b"x").unwrap();
        assert!(!peer_hung_up(&a));
        let mut got = [0u8; 1];
        (&a).read_exact(&mut got).unwrap();
        assert_eq!(&got, b"x", "the peeked byte was not taken");
        drop(b);
        assert!(peer_hung_up(&a));
    }

    /// E24-S09 (INT-06.E24.09, E24-S3b round 3): the token read alone names
    /// this process's own instance, and not one with another user, process
    /// id or process id version; what waits on a connection is nothing, a
    /// byte (left for the next read) or a hang-up; and a test's touch sees
    /// input as it comes (the other processes: larsal-sshagent
    /// `e24_s09_another_process_at_each_point_signs_nothing`).
    #[test]
    fn e24_s09_the_token_alone_names_the_instance_and_a_byte_is_seen() {
        use std::io::{Read as _, Write as _};
        use std::time::Duration;
        let (a, mut b) = UnixStream::pair().unwrap();
        let id = peer_identity(&a).expect("this process's identity");
        assert_eq!(id.named_by(&a), Some(true));
        let changes: [fn(&mut PeerIdentity); 3] =
            [|p| p.uid ^= 1, |p| p.pid ^= 1, |p| p.pid_version ^= 1];
        for (n, change) in changes.iter().enumerate() {
            let mut other = id.clone();
            change(&mut other);
            assert_eq!(other.named_by(&a), Some(false), "change {n}");
        }
        assert_eq!(peer_waiting(&a), Waiting::Nothing);
        for call in [Touch::Peek, Touch::Poll, Touch::Select] {
            assert!(!touch(&a, call, Duration::ZERO), "{call:?}: nothing yet");
        }
        b.write_all(b"x").unwrap();
        assert_eq!(peer_waiting(&a), Waiting::Byte);
        for call in [Touch::Peek, Touch::Poll, Touch::Select] {
            assert!(touch(&a, call, Duration::from_secs(1)), "{call:?}");
        }
        let mut got = [0u8; 1];
        (&a).read_exact(&mut got).unwrap();
        assert_eq!(&got, b"x", "the peeked byte was not taken");
        drop(b);
        assert_eq!(peer_waiting(&a), Waiting::HungUp);
    }

    /// E24-S24 (lead ruling (2)) and ruling R2: this test program, read as
    /// its own socket peer, runs the code of its own file and not that of
    /// `/usr/bin/ssh-keygen`; its signer class is Unknown (linker-signed ad
    /// hoc), whatever its identifier says; a missing file has no code; a
    /// team that is not 10 letters and digits makes no requirement.
    #[test]
    fn e24_s24_a_peer_runs_its_own_file_code_and_its_class_is_checked() {
        let (a, _b) = UnixStream::pair().unwrap();
        let id = peer_identity(&a).expect("this process's identity");
        let own = file_code(&std::env::current_exe().unwrap()).expect("own file code");
        assert!(id.runs(&own));
        assert_eq!(id.signer, Signer::Unknown);
        let keygen = file_code(std::path::Path::new("/usr/bin/ssh-keygen")).expect("ssh-keygen");
        assert_eq!(keygen.identifier, "com.apple.ssh-keygen");
        assert_eq!(keygen.team, None);
        assert!(!id.runs(&keygen));
        let mut other = own.clone();
        other.cdhash[0] ^= 1;
        assert!(!id.runs(&other), "another code directory hash");
        assert_eq!(
            file_code(std::path::Path::new("/nonexistent/larsal-sign")),
            None
        );
        assert!(developer_id("ABCDE12345").is_some());
        assert_eq!(developer_id("ABCDE\" or 1"), None);
        assert_eq!(developer_id("ABC"), None);
    }

    /// INT-01.7: an ad hoc build (no team) never meets a team requirement,
    /// and a requirement that does not parse never passes.
    #[test]
    fn int01_7_unsigned_peer_fails_a_team_requirement() {
        let (a, _b) = UnixStream::pair().unwrap();
        let team = r#"anchor apple generic and certificate leaf[subject.OU] = "ABCDE12345""#;
        assert!(!peer_meets(&a, team));
        assert!(!peer_meets(&a, "this is not a requirement ("));
    }
}
