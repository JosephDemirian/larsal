//! `larsal-sign`, git's SSH signing program (E24-S3c; spec INT-06.E24.20 to
//! INT-06.E24.24, LD-391).
//!
//! git calls it as `gpg.ssh.program`. Signing (`-Y sign -n git -f
//! PUBLIC_KEY [-U] [--] FILE`, `-` for standard input) makes an OpenSSH
//! SSHSIG version 1 signature through Larsal's own agent and its question;
//! git's three verify modes go to `/usr/bin/ssh-keygen` unchanged.
//!
//! Guarantees:
//! - only the public key file it is given is read (16 KiB at most, one
//!   OpenSSH public key line), and it signs only with the one key of
//!   Larsal's agent whose public blob is that line's: never the first key,
//!   never a private key file, never `~/.ssh`;
//! - Larsal's agent is the only one it talks to, at
//!   `$HOME/Library/Application Support/Larsal/agent.sock` (larsal-sshagent
//!   `Options::for_home`); HOME unset, empty or not absolute is an error and
//!   the password database is never read; it sends nothing about its
//!   caller, the repository or the branch, and one request at a time;
//! - the signed data is PROTOCOL.sshsig's: `"SSHSIG"`, namespace `git`, an
//!   empty reserved field, `sha512` and the SHA-512 of the exact payload
//!   (streamed through larsal-crypto, never held whole); the agent's
//!   signature is checked before anything is written, and RSA signs only
//!   with `rsa-sha2-512`;
//! - the armor is byte for byte what `/usr/bin/ssh-keygen -Y sign` writes:
//!   `-----BEGIN SSH SIGNATURE-----`, standard base64 in lines of 70, the
//!   END line and a final LF;
//! - a payload file that changed after it was opened (replaced, grown, cut
//!   or rewritten in place) is refused, also when the agent already signed;
//! - file mode writes `FILE.sig` only after success, as a new owner-only
//!   file made in the same folder and renamed only if the name is free
//!   (`renamex_np` with `RENAME_EXCL`): no link is followed, an existing
//!   file is never replaced, stdout stays empty; standard input mode writes
//!   the armor to stdout only;
//! - Deny, a lock, a timeout, an ended parent and every error exit 1 with
//!   one fixed line on stderr that holds no payload byte, and leave no new
//!   or partial file;
//! - the verify modes run `/usr/bin/ssh-keygen` by its fixed path, argv
//!   without a shell, with no `SSH_AUTH_SOCK` and no connection to Larsal;
//!   its stdout, stderr and exit code pass back unchanged. It never signs.
#![forbid(unsafe_code)]

use larsal_crypto::base64::{Form, encode};
use larsal_crypto::hash::{Algorithm, Hasher};
use larsal_platform::macos::{
    NodeInfo, create_in, info_of, open_dir, open_regular_nofollow, remove_in, rename_new_in,
};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// SR-07 (LD-133), as `larsal`: every block Rust frees is zeroed.
#[global_allocator]
static ALLOC: larsal_platform::memory::Zeroing<std::alloc::System> =
    larsal_platform::memory::Zeroing(std::alloc::System);

/// The verifier git's verify modes go to (INT-06.E24.22).
const KEYGEN: &str = "/usr/bin/ssh-keygen";
/// The public key file is read to at most this.
const MAX_PUBLIC: u64 = 16 * 1024;
/// The agent's question deadline (INT-06.E24.19) plus 5 seconds.
const REPLY_TIME: Duration = Duration::from_secs(65);
/// The macOS Unix socket path limit, less its final zero (INT-06.32).
const MAX_SOCKET: usize = 103;
/// git's verify modes pass a handful of words; more is refused.
const MAX_WORDS: usize = 32;
const MAX_WORD: usize = 4096;
/// `ssh-keygen` writes its armor in lines of this many characters.
const WRAP: usize = 70;
/// SSH agent messages (RFC 9987).
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
/// `SSH_AGENT_RSA_SHA2_512`.
const RSA_SHA2_512: u32 = 4;
/// Largest agent reply read (the agent's own message limit).
const MAX_REPLY: usize = 256 * 1024;

/// Every way signing ends without a signature: one fixed line each, with no
/// payload byte, path or key in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fail {
    Usage,
    Home,
    PublicKey,
    Payload,
    Changed,
    NoAgent,
    NotServed,
    NotSigned,
    Late,
    ParentGone,
    Output,
}

impl Fail {
    fn line(self) -> &'static str {
        match self {
            Self::Usage => {
                "larsal-sign: usage: larsal-sign -Y sign -n git -f PUBLIC_KEY [-U] [--] FILE"
            }
            Self::Home => "larsal-sign: HOME is not an absolute folder; nothing was signed.",
            Self::PublicKey => {
                "larsal-sign: the key file is not one OpenSSH public key line; nothing was signed."
            }
            Self::Payload => "larsal-sign: the data to sign could not be read; nothing was signed.",
            Self::Changed => {
                "larsal-sign: the file changed while it was being signed; no signature was written."
            }
            Self::NoAgent => "larsal-sign: Larsal's SSH agent is not running; nothing was signed.",
            Self::NotServed => {
                "larsal-sign: Larsal's SSH agent does not hold this key; nothing was signed."
            }
            Self::NotSigned => {
                "larsal-sign: Signature could not be made. No new signature file was written."
            }
            Self::Late => {
                "larsal-sign: no answer from Larsal's SSH agent in time; nothing was signed."
            }
            Self::ParentGone => {
                "larsal-sign: the program that asked for the signature ended; nothing was signed."
            }
            Self::Output => {
                "larsal-sign: the signature file exists or could not be written; nothing was changed."
            }
        }
    }
}

/// Where the payload comes from.
#[derive(Debug, PartialEq, Eq)]
enum Input {
    Stdin,
    File(PathBuf),
}

/// What git asked for.
#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Sign { key: PathBuf, input: Input },
    Verify,
}

fn main() -> ExitCode {
    larsal_platform::hardening::harden();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match parse(&args) {
        Ok(Mode::Verify) => verify(Path::new(KEYGEN), &args),
        Ok(Mode::Sign { key, input }) => match sign(&key, &input) {
            Ok(()) => ExitCode::SUCCESS,
            Err(fail) => {
                eprintln!("{}", fail.line());
                ExitCode::from(1)
            }
        },
        Err(fail) => {
            eprintln!("{}", fail.line());
            ExitCode::from(1)
        }
    }
}

/// INT-06.E24.21, INT-06.E24.22: `-Y sign -n git -f PUBLIC_KEY [-U] [--]
/// FILE` exactly (each option once, one file, `-` for standard input), or
/// one of git's verify modes with the options git passes. Anything else is
/// the usage line.
fn parse(args: &[OsString]) -> Result<Mode, Fail> {
    let word = |i: usize| args.get(i).map(|a| a.as_bytes());
    if word(0) != Some(b"-Y") {
        return Err(Fail::Usage);
    }
    match word(1) {
        Some(b"sign") => {}
        Some(b"find-principals" | b"verify" | b"check-novalidate") => {
            return verify_words(args.get(2..).unwrap_or_default())
                .then_some(Mode::Verify)
                .ok_or(Fail::Usage);
        }
        _ => return Err(Fail::Usage),
    }
    let (mut namespace, mut key, mut agent, mut file) = (None, None, false, None);
    let mut rest = args.iter().skip(2);
    while let Some(a) = rest.next() {
        match a.as_bytes() {
            b"-n" if namespace.is_none() => namespace = rest.next(),
            b"-f" if key.is_none() => key = rest.next(),
            b"-U" if !agent => agent = true,
            b"--" => {
                file = rest.next();
                if rest.next().is_some() {
                    return Err(Fail::Usage);
                }
                break;
            }
            b if b.len() > 1 && b.first() == Some(&b'-') => return Err(Fail::Usage),
            _ => {
                file = Some(a);
                if rest.next().is_some() {
                    return Err(Fail::Usage);
                }
                break;
            }
        }
    }
    let (Some(namespace), Some(key), Some(file)) = (namespace, key, file) else {
        return Err(Fail::Usage);
    };
    if namespace.as_bytes() != b"git" || key.is_empty() || file.is_empty() {
        return Err(Fail::Usage);
    }
    let input = if file.as_bytes() == b"-" {
        Input::Stdin
    } else {
        Input::File(PathBuf::from(file))
    };
    Ok(Mode::Sign {
        key: PathBuf::from(key),
        input,
    })
}

/// The words after a verify mode: git's options only, each with its value
/// (`-f`, `-s`, `-n`, `-I`, `-r`, and `-O` alone or joined to its value),
/// at most [`MAX_WORDS`] words of at most [`MAX_WORD`] bytes.
fn verify_words(words: &[OsString]) -> bool {
    if words.len() > MAX_WORDS || words.iter().any(|w| w.len() > MAX_WORD) {
        return false;
    }
    let mut rest = words.iter();
    while let Some(w) = rest.next() {
        match w.as_bytes() {
            b"-f" | b"-s" | b"-n" | b"-I" | b"-r" | b"-O" => {
                if rest.next().is_none() {
                    return false;
                }
            }
            b if b.starts_with(b"-O") && b.len() > 2 => {}
            _ => return false,
        }
    }
    true
}

/// INT-06.E24.22: the verify modes go to `keygen` (`/usr/bin/ssh-keygen`)
/// with git's words unchanged, no shell, no agent and no Larsal; its
/// output and exit code pass back as they are. A verifier that cannot run
/// is a failure with a fixed line, never a verdict.
fn verify(keygen: &Path, args: &[OsString]) -> ExitCode {
    let mut command = std::process::Command::new(keygen);
    command.args(args).env_clear().env("PATH", "/usr/bin:/bin");
    if let Some(tz) = std::env::var_os("TZ") {
        command.env("TZ", tz);
    }
    match command.status() {
        Ok(status) => match status.code() {
            Some(0) => ExitCode::SUCCESS,
            Some(code) => {
                ExitCode::from(u8::try_from(code).ok().filter(|c| *c != 0).unwrap_or(255))
            }
            None => ExitCode::from(255),
        },
        Err(_) => {
            eprintln!("larsal-sign: {KEYGEN} could not run, so nothing was verified.");
            ExitCode::from(255)
        }
    }
}

/// `$HOME/Library/Application Support/Larsal/agent.sock`, as larsal-sshagent's
/// `Options::for_home` builds it, from the HOME variable only.
fn socket_path() -> Result<PathBuf, Fail> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| h.is_absolute())
        .ok_or(Fail::Home)?;
    let socket = home.join("Library/Application Support/Larsal/agent.sock");
    if socket.as_os_str().len() > MAX_SOCKET {
        return Err(Fail::NoAgent);
    }
    Ok(socket)
}

/// SSH `string`.
fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn take_string<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, tail) = rest.split_first_chunk::<4>()?;
    let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    if tail.len() < len {
        return None;
    }
    let (s, tail) = tail.split_at(len);
    *rest = tail;
    Some(s)
}

/// The public key blob of the one OpenSSH public key line in the file at
/// `path`: `type base64 [comment]`, one line, at most [`MAX_PUBLIC`] bytes;
/// the blob's own type must be the line's. A link is not followed.
fn public_blob(path: &Path) -> Result<Vec<u8>, Fail> {
    let file = open_regular_nofollow(path).map_err(|_| Fail::PublicKey)?;
    let mut text = Vec::new();
    file.take(MAX_PUBLIC + 1)
        .read_to_end(&mut text)
        .map_err(|_| Fail::PublicKey)?;
    parse_public(&text).ok_or(Fail::PublicKey)
}

fn parse_public(text: &[u8]) -> Option<Vec<u8>> {
    if u64::try_from(text.len()).ok()? > MAX_PUBLIC {
        return None;
    }
    let line = text.strip_suffix(b"\n").unwrap_or(text);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.iter().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
        return None;
    }
    let mut parts = line.splitn(3, |b| *b == b' ');
    let kind = parts.next().filter(|k| !k.is_empty())?;
    let blob = larsal_crypto::base64::decode(Form::Padded, parts.next()?).ok()?;
    let mut rest = blob.as_slice();
    (take_string(&mut rest)? == kind).then_some(blob)
}

/// The flags the agent signs `blob`'s key with, and the signature algorithm
/// it must answer with: RSA only `rsa-sha2-512` (never SHA-1); every other
/// type its own name.
fn algorithm(blob: &[u8]) -> Option<(u32, Vec<u8>)> {
    let mut rest = blob;
    let kind = take_string(&mut rest)?;
    Some(if kind == b"ssh-rsa" {
        (RSA_SHA2_512, b"rsa-sha2-512".to_vec())
    } else {
        (0, kind.to_vec())
    })
}

/// What `fstat(2)` and `lstat(2)` say of the payload file and must keep
/// saying (lead ruling (5)(a)): device, inode, size, and the modified and
/// changed times in nanoseconds.
type Stamp = (u64, u64, u64, (i64, i64), (i64, i64));

fn stamp(info: &NodeInfo) -> Stamp {
    (info.dev, info.ino, info.size, info.modified, info.changed)
}

/// The payload file, open since before it was read.
struct Watched {
    path: PathBuf,
    file: File,
    at: Stamp,
}

impl Watched {
    /// Opens `path` (a regular file, no link followed) and records its stamp.
    fn open(path: &Path) -> Result<Self, Fail> {
        let file = open_regular_nofollow(path).map_err(|_| Fail::Payload)?;
        let at = stamp(&info_of(&file).map_err(|_| Fail::Payload)?);
        Ok(Self {
            path: path.to_path_buf(),
            file,
            at,
        })
    }

    /// The file still is what was opened: its own `fstat` and the path's
    /// `lstat` both equal the stamp taken at the open.
    fn same(&self) -> Result<(), Fail> {
        let now = info_of(&self.file).map_err(|_| Fail::Changed)?;
        let path = std::fs::symlink_metadata(&self.path).map_err(|_| Fail::Changed)?;
        let path = (
            path.dev(),
            path.ino(),
            path.size(),
            (path.mtime(), path.mtime_nsec()),
            (path.ctime(), path.ctime_nsec()),
        );
        if stamp(&now) == self.at && path == self.at {
            Ok(())
        } else {
            Err(Fail::Changed)
        }
    }
}

/// SHA-512 of everything `input` gives, read in pieces; the byte count too.
fn digest(input: &mut impl Read) -> Result<(Vec<u8>, u64), Fail> {
    let mut hasher = Hasher::new(Algorithm::Sha512);
    let mut buf = vec![0u8; 64 * 1024];
    let mut count = 0u64;
    loop {
        match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(buf.get(..n).ok_or(Fail::Payload)?);
                count = count.saturating_add(u64::try_from(n).map_err(|_| Fail::Payload)?);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Fail::Payload),
        }
    }
    Ok((hasher.finalize().expose().to_vec(), count))
}

/// PROTOCOL.sshsig's signed data: `"SSHSIG"`, `string` namespace `git`,
/// `string` reserved (empty), `string` `sha512`, `string` the payload's
/// SHA-512.
fn signed_data(hash: &[u8]) -> Vec<u8> {
    let mut data = b"SSHSIG".to_vec();
    put_string(&mut data, b"git");
    put_string(&mut data, b"");
    put_string(&mut data, b"sha512");
    put_string(&mut data, hash);
    data
}

/// The SSHSIG blob: `"SSHSIG"`, `uint32` 1, `string` public key, `string`
/// namespace, `string` reserved, `string` hash name, `string` signature.
fn sshsig(blob: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut out = b"SSHSIG".to_vec();
    out.extend_from_slice(&1u32.to_be_bytes());
    put_string(&mut out, blob);
    put_string(&mut out, b"git");
    put_string(&mut out, b"");
    put_string(&mut out, b"sha512");
    put_string(&mut out, signature);
    out
}

/// The armor `/usr/bin/ssh-keygen -Y sign` writes.
fn armor(sig: &[u8]) -> Vec<u8> {
    let text = encode(Form::Padded, sig);
    let mut out = b"-----BEGIN SSH SIGNATURE-----\n".to_vec();
    for line in text.as_bytes().chunks(WRAP) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END SSH SIGNATURE-----\n");
    out
}

/// INT-06.E24.24, lead ruling (6): the program that started this one. A
/// thread reads the parent again; once it changed (the parent ended and
/// this process was handed to another), the agent connection closes, so
/// the agent ends the question as for a hang-up, and nothing is written.
struct Parent(Arc<AtomicBool>);

impl Parent {
    fn watch(stream: &UnixStream) -> Result<Self, Fail> {
        let first = std::os::unix::process::parent_id();
        // Already handed to launchd: the program that asked is gone.
        if first == 1 {
            return Err(Fail::ParentGone);
        }
        let gone = Arc::new(AtomicBool::new(false));
        let closer = stream.try_clone().map_err(|_| Fail::NoAgent)?;
        let flag = Arc::clone(&gone);
        std::thread::Builder::new()
            .name("larsal-sign-parent".into())
            .spawn(move || {
                while std::os::unix::process::parent_id() == first {
                    std::thread::sleep(Duration::from_millis(50));
                }
                flag.store(true, Ordering::SeqCst);
                let _ = closer.shutdown(std::net::Shutdown::Both);
            })
            .map_err(|_| Fail::NoAgent)?;
        Ok(Self(gone))
    }

    fn gone(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// One whole agent message, length first, then its reply, all by
/// `deadline`. One request at a time on the connection (ruling R3-3).
fn call(stream: &mut UnixStream, body: &[u8], deadline: Instant) -> Result<Vec<u8>, Fail> {
    let len = u32::try_from(body.len()).map_err(|_| Fail::NotSigned)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| Fail::NoAgent)?;
    stream
        .write_all(&[&len.to_be_bytes()[..], body].concat())
        .map_err(|_| Fail::NotSigned)?;
    let mut head = [0u8; 4];
    read_by(stream, &mut head, deadline)?;
    let len = usize::try_from(u32::from_be_bytes(head)).map_err(|_| Fail::NotSigned)?;
    if len == 0 || len > MAX_REPLY {
        return Err(Fail::NotSigned);
    }
    let mut reply = vec![0u8; len];
    read_by(stream, &mut reply, deadline)?;
    Ok(reply)
}

fn read_by(stream: &mut UnixStream, buf: &mut [u8], deadline: Instant) -> Result<(), Fail> {
    let mut done = 0;
    while done < buf.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Fail::Late);
        }
        stream
            .set_read_timeout(Some(left))
            .map_err(|_| Fail::NotSigned)?;
        match stream.read(buf.get_mut(done..).ok_or(Fail::NotSigned)?) {
            Ok(0) => return Err(Fail::NotSigned),
            Ok(n) => done = done.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(Fail::Late);
            }
            Err(_) => return Err(Fail::NotSigned),
        }
    }
    Ok(())
}

/// True when the identities answer `reply` lists `blob` exactly.
fn listed(reply: &[u8], blob: &[u8]) -> bool {
    let Some((&IDENTITIES_ANSWER, mut rest)) = reply.split_first() else {
        return false;
    };
    let Some((count, tail)) = rest.split_first_chunk::<4>() else {
        return false;
    };
    rest = tail;
    for _ in 0..u32::from_be_bytes(*count) {
        let (Some(key), Some(_comment)) = (take_string(&mut rest), take_string(&mut rest)) else {
            return false;
        };
        if key == blob {
            return true;
        }
    }
    false
}

/// INT-06.E24.21: the agent at `socket` holds the key `blob`, and signs
/// `data` with it after its question; the signature, checked.
fn agent_sign(socket: &Path, blob: &[u8], data: &[u8]) -> Result<(Vec<u8>, Parent), Fail> {
    let (flags, alg) = algorithm(blob).ok_or(Fail::PublicKey)?;
    let mut stream = UnixStream::connect(socket).map_err(|_| Fail::NoAgent)?;
    let parent = Parent::watch(&stream)?;
    let deadline = Instant::now()
        .checked_add(REPLY_TIME)
        .ok_or(Fail::NotSigned)?;
    let gone = |e: Fail| if parent.gone() { Fail::ParentGone } else { e };
    let list = call(&mut stream, &[REQUEST_IDENTITIES], deadline).map_err(gone)?;
    if !listed(&list, blob) {
        return Err(Fail::NotServed);
    }
    let mut request = vec![SIGN_REQUEST];
    put_string(&mut request, blob);
    put_string(&mut request, data);
    request.extend_from_slice(&flags.to_be_bytes());
    let reply = call(&mut stream, &request, deadline).map_err(gone)?;
    let _ = stream.shutdown(std::net::Shutdown::Both);
    if parent.gone() {
        return Err(Fail::ParentGone);
    }
    let signature = match reply.split_first() {
        Some((&SIGN_RESPONSE, mut rest)) => take_string(&mut rest)
            .filter(|_| rest.is_empty())
            .ok_or(Fail::NotSigned)?,
        // 5 (Deny, a lock, a deadline, any refusal) and anything else.
        _ => return Err(Fail::NotSigned),
    };
    let mut parts = signature;
    if take_string(&mut parts) != Some(alg.as_slice())
        || larsal_crypto::ssh::verify(blob, data, signature) != Some(true)
    {
        return Err(Fail::NotSigned);
    }
    Ok((signature.to_vec(), parent))
}

/// INT-06.E24.20, INT-06.E24.21: signs the payload of `input` with the key
/// named by the public key file `key`.
fn sign(key: &Path, input: &Input) -> Result<(), Fail> {
    let socket = socket_path()?;
    let blob = public_blob(key)?;
    let (hash, watched) = match input {
        Input::Stdin => (digest(&mut io::stdin().lock())?.0, None),
        Input::File(path) => {
            let watched = Watched::open(path)?;
            let (hash, count) = digest(&mut &watched.file)?;
            if count != watched.at.2 {
                return Err(Fail::Changed);
            }
            watched.same()?;
            (hash, Some(watched))
        }
    };
    let data = signed_data(&hash);
    let (signature, parent) = agent_sign(&socket, &blob, &data)?;
    if let Some(w) = &watched {
        w.same()?;
    }
    let out = armor(&sshsig(&blob, &signature));
    if parent.gone() {
        return Err(Fail::ParentGone);
    }
    match input {
        Input::Stdin => {
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(&out)
                .and_then(|()| stdout.flush())
                .map_err(|_| Fail::Output)
        }
        Input::File(path) => write_new(path, &out),
    }
}

/// `path` with `.sig` added: written to a new owner-only file in the same
/// folder (`O_CREAT|O_EXCL|O_NOFOLLOW`), synced, then given its name only if
/// nothing has it. Every failure removes the new file. A kill leaves either
/// no `.sig` or the whole one, and at most `<name>.sig.tmp-<random>` (never
/// read).
fn write_new(path: &Path, armor: &[u8]) -> Result<(), Fail> {
    let folder = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let name = path.file_name().ok_or(Fail::Output)?;
    let mut sig = name.to_os_string();
    sig.push(".sig");
    let random = larsal_crypto::random::bytes(8).map_err(|_| Fail::Output)?;
    let mut tmp = sig.clone();
    tmp.push(".tmp-");
    for b in random.expose() {
        tmp.push(format!("{b:02x}"));
    }
    // C2-F1: the folder's own last part may be a link (git's TMPDIR, or /tmp,
    // a link to private/tmp). It is followed as the payload's path follows
    // it, so the `.sig` goes beside the file the path names; the new file
    // and the `.sig` itself never follow a link.
    let dir = open_dir(&folder.join(".")).map_err(|_| Fail::Output)?;
    let mut file = create_in(&dir, &tmp, 0o600).map_err(|_| Fail::Output)?;
    let written = file.write_all(armor).and_then(|()| file.sync_all());
    drop(file);
    if written.is_err() {
        let _ = remove_in(&dir, &tmp);
        return Err(Fail::Output);
    }
    #[cfg(debug_assertions)]
    hold();
    if rename_new_in(&dir, &tmp, &dir, &sig).is_err() {
        let _ = remove_in(&dir, &tmp);
        return Err(Fail::Output);
    }
    Ok(())
}

/// Tests only (debug builds; a release build has no such code): in a run
/// started by a test (`LARSAL_TEST_INSTANCE_DIR`, larsal-ffi's
/// `instance::started_by_test` rule) whose `LARSAL_TEST_SIGN_HOLD` names a
/// FIFO in that folder, waits here, between the new file's write and its
/// rename, until one byte comes through the FIFO, so a test can kill this
/// process there.
#[cfg(debug_assertions)]
fn hold() {
    use std::os::unix::fs::FileTypeExt;
    let (Some(dir), Some(fifo)) = (
        std::env::var_os("LARSAL_TEST_INSTANCE_DIR").filter(|d| !d.is_empty()),
        std::env::var_os("LARSAL_TEST_SIGN_HOLD"),
    ) else {
        return;
    };
    let fifo = PathBuf::from(fifo);
    let inside = fifo.starts_with(&dir)
        && !fifo
            .components()
            .any(|c| c == std::path::Component::ParentDir);
    if !inside || !std::fs::symlink_metadata(&fifo).is_ok_and(|m| m.file_type().is_fifo()) {
        return;
    }
    if let Ok(mut f) = File::open(&fifo) {
        let _ = f.read(&mut [0u8; 1]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(w: &[&str]) -> Vec<OsString> {
        w.iter().map(OsString::from).collect()
    }

    /// E24-S21 (INT-06.E24.21): git's sign words, with and without -U and
    /// --, a dash-named file after --, and standard input; the rest is the
    /// usage line: another namespace, a second -f, -n or -U, an unknown
    /// option, two files, no file, no key.
    #[test]
    fn e24_s21_the_sign_words_are_exactly_gits() {
        let sign = |w: &[&str]| parse(&words(w));
        let file = |k: &str, f: &str| {
            Ok(Mode::Sign {
                key: k.into(),
                input: Input::File(f.into()),
            })
        };
        assert_eq!(
            sign(&["-Y", "sign", "-n", "git", "-f", "k.pub", "p"]),
            file("k.pub", "p")
        );
        assert_eq!(
            sign(&["-Y", "sign", "-n", "git", "-f", "k.pub", "-U", "p"]),
            file("k.pub", "p")
        );
        assert_eq!(
            sign(&[
                "-Y", "sign", "-n", "git", "-f", "k b.pub", "-U", "--", "-p q"
            ]),
            file("k b.pub", "-p q")
        );
        assert_eq!(
            sign(&["-Y", "sign", "-n", "git", "-f", "k.pub", "-"]),
            Ok(Mode::Sign {
                key: "k.pub".into(),
                input: Input::Stdin
            })
        );
        for bad in [
            &["-Y", "sign", "-n", "file", "-f", "k.pub", "p"][..],
            &["-Y", "sign", "-n", "git", "-f", "k.pub", "-f", "j.pub", "p"],
            &["-Y", "sign", "-n", "git", "-n", "git", "-f", "k.pub", "p"],
            &["-Y", "sign", "-n", "git", "-f", "k.pub", "-U", "-U", "p"],
            &[
                "-Y",
                "sign",
                "-n",
                "git",
                "-f",
                "k.pub",
                "-O",
                "hashalg=sha256",
                "p",
            ],
            &["-Y", "sign", "-n", "git", "-f", "k.pub", "-x", "p"],
            &["-Y", "sign", "-n", "git", "-f", "k.pub", "-x"],
            &["-Y", "sign", "-n", "git", "-f", "k.pub", "-U", "-O"],
            &["-Y", "sign", "-n", "git", "-f", "k.pub", "p", "q"],
            &["-Y", "sign", "-n", "git", "-f", "k.pub", "--", "p", "q"],
            &["-Y", "sign", "-n", "git", "-f", "k.pub"],
            &["-Y", "sign", "-n", "git", "p"],
            &["-Y", "sign", "-f", "k.pub", "p"],
            &["-Y", "sign", "-n", "git", "-f", "", "p"],
            &["sign", "-n", "git", "-f", "k.pub", "p"],
            &["-Y", "check", "-n", "git"],
            &[],
        ] {
            assert_eq!(sign(bad), Err(Fail::Usage), "{bad:?}");
        }
    }

    /// E24-S22 (INT-06.E24.22): git's verify words pass; an unknown
    /// option, a missing value or too many words do not.
    #[test]
    fn e24_s22_the_verify_words_are_gits() {
        let ok = |w: &[&str]| parse(&words(w)) == Ok(Mode::Verify);
        assert!(ok(&[
            "-Y",
            "find-principals",
            "-f",
            "a s",
            "-s",
            "x.sig",
            "-Overify-time=1700000000"
        ]));
        assert!(ok(&[
            "-Y", "verify", "-n", "git", "-f", "as", "-I", "me", "-s", "x.sig", "-r", "krl"
        ]));
        assert!(ok(&[
            "-Y",
            "check-novalidate",
            "-n",
            "git",
            "-s",
            "x.sig",
            "-O",
            "verify-time=1"
        ]));
        assert!(!ok(&["-Y", "verify", "-n", "git", "-x"]));
        assert!(!ok(&["-Y", "verify", "-n"]));
        assert!(!ok(&["-Y", "verify", "plain"]));
        let many: Vec<&str> = std::iter::repeat_n("-Ox", 40).collect();
        assert!(!ok(&[&["-Y", "verify"][..], &many].concat()));
    }

    /// E24-S22 (INT-06.E24.22): a missing verifier fails with exit 255 and
    /// never a verdict; an old one that does not know the mode passes its
    /// failure back unchanged; a verifier's success and failure codes pass
    /// back as they are. Product builds have no other verifier path than
    /// `/usr/bin/ssh-keygen`.
    #[test]
    fn e24_s22_a_missing_or_old_verifier_never_succeeds() {
        let args = words(&["-Y", "find-principals", "-f", "a", "-s", "b"]);
        assert_eq!(
            verify(Path::new("/nonexistent/ssh-keygen"), &args),
            ExitCode::from(255)
        );
        // An "old" verifier: a program that does not know these words.
        assert_eq!(
            verify(Path::new("/usr/bin/false"), &args),
            ExitCode::from(1)
        );
        assert_eq!(verify(Path::new("/usr/bin/true"), &args), ExitCode::SUCCESS);
        assert_eq!(verify(Path::new("/bin/sh"), &args), ExitCode::from(2));
    }

    /// The verifier of c1_f3_the_verifier_gets_only_path_and_tz, which runs
    /// this test again in a child of this test program with planted
    /// variables: a shell prints the environment `verify` handed it (PATH,
    /// TZ and the shell's own; public words only).
    #[test]
    fn c1_f3_child_prints_the_verifiers_environment() {
        let script = words(&["-c", "echo ENV-BEGIN; /usr/bin/env; echo ENV-END"]);
        assert_eq!(verify(Path::new("/bin/sh"), &script), ExitCode::SUCCESS);
    }

    /// C1-F3 (mutant K01, Checker 2's M12): the verify modes clear the
    /// environment. A copy of this test program runs with HOME,
    /// SSH_AUTH_SOCK and a marker planted; the verifier it starts sees PATH
    /// (`/usr/bin:/bin`) and TZ only, besides what the shell itself sets.
    #[test]
    fn c1_f3_the_verifier_gets_only_path_and_tz() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::c1_f3_child_prints_the_verifiers_environment",
                "--test-threads=1",
            ])
            .env("HOME", "/planted-home")
            .env("SSH_AUTH_SOCK", "/planted.sock")
            .env("LARSAL_C1F3_MARKER", "planted")
            .env("TZ", "UTC")
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{text}");
        let env = text
            .split_once("ENV-BEGIN\n")
            .and_then(|(_, rest)| rest.split_once("ENV-END\n"))
            .map(|(env, _)| env)
            .unwrap();
        let mut names: Vec<&str> = env
            .lines()
            .filter_map(|l| l.split_once('=').map(|(n, _)| n))
            .filter(|n| !matches!(*n, "PWD" | "SHLVL" | "_" | "OLDPWD"))
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["PATH", "TZ"], "{env}");
        assert!(env.contains("PATH=/usr/bin:/bin\n") && env.contains("TZ=UTC\n"));
        assert!(!env.contains("planted"), "{env}");
    }

    /// C1-F3 (mutant K02): larsal-sign waits for the agent's reply at most
    /// the agent's question deadline plus 5 seconds.
    #[test]
    fn c1_f3_the_reply_deadline_is_the_agents_plus_5_seconds() {
        assert_eq!(
            REPLY_TIME,
            larsal_sshagent::QUESTION_TIME + Duration::from_secs(5)
        );
    }

    /// E24-S20 (INT-06.E24.20): one public key line, its type the blob's.
    #[test]
    fn e24_s20_one_public_key_line_only() {
        let line =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBcFDq2T71wERCeKk/6BZCGHILdNQmAt+6GVCObXA9mG";
        assert!(parse_public(line.as_bytes()).is_some());
        assert!(parse_public(format!("{line} demo@app with spaces\n").as_bytes()).is_some());
        for bad in [
            format!("{line}\n{line}\n"),
            format!("ssh-rsa {}", &line[12..]),
            format!("{line}\0"),
            "-----BEGIN OPENSSH PRIVATE KEY-----\n".to_owned(),
            String::new(),
            " AAAA".to_owned(),
            format!("{line}{}", " ".repeat(17 * 1024)),
        ] {
            assert!(parse_public(bad.as_bytes()).is_none(), "{bad:.40}");
        }
    }

    /// E24-S20 (INT-06.E24.20): the armor's lines are 70 characters, the
    /// END line ends with a line feed (ssh-keygen's own form).
    #[test]
    fn e24_s20_the_armor_is_ssh_keygens() {
        let a = String::from_utf8(armor(&[7u8; 200])).unwrap();
        let lines: Vec<&str> = a.lines().collect();
        assert_eq!(lines[0], "-----BEGIN SSH SIGNATURE-----");
        assert_eq!(*lines.last().unwrap(), "-----END SSH SIGNATURE-----");
        assert!(a.ends_with("-----\n"));
        assert_eq!(lines[1].len(), 70);
        assert!(lines[1..lines.len() - 1].iter().all(|l| l.len() <= 70));
    }
}
