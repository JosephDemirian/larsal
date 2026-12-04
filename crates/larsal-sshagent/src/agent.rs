//! The SSH agent protocol's wire format (draft-ietf-sshm-ssh-agent), as
//! Larsal's own agent serves it (INT-06.32, INT-06.E24.08). E24-S3a (LD-385):
//! Larsal is never a client of another agent, so nothing here connects
//! anywhere.

use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// Longest message Larsal's agent reads or writes, in bytes: the OpenSSH
/// agent's own limit (INT-06.E24.08).
pub const MAX_REPLY: usize = 262_144;
/// Time for the whole of one message once its first byte arrived, and for
/// one reply (INT-06.E24.08).
pub const TIMEOUT: Duration = Duration::from_secs(2);
/// Longest socket path, in bytes (the macOS limit is 104 with the final zero).
pub const MAX_SOCKET_PATH: usize = 103;
/// Largest key lifetime, in seconds (INT-06.20, INT-06.35).
pub const MAX_LIFETIME: u32 = 999_999_999;

// Message numbers (draft-ietf-sshm-ssh-agent). Every other number, the adds
// (17, 25), the smartcard adds and remove (20, 26, 21) and the agent lock
// and unlock (22, 23) among them, is answered with failure (INT-06.E24.18).
pub(crate) const FAILURE: u8 = 5;
pub(crate) const SUCCESS: u8 = 6;
pub(crate) const REQUEST_IDENTITIES: u8 = 11;
pub(crate) const IDENTITIES_ANSWER: u8 = 12;
pub(crate) const SIGN_REQUEST: u8 = 13;
pub(crate) const SIGN_RESPONSE: u8 = 14;
pub(crate) const REMOVE_IDENTITY: u8 = 18;
pub(crate) const REMOVE_ALL_IDENTITIES: u8 = 19;
pub(crate) const EXTENSION: u8 = 27;

/// Why a read or write ended early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The time ran out.
    Timeout,
    /// The other end closed, or the socket failed.
    Closed,
}

/// The time left until `deadline`; none left is a timeout.
fn left(deadline: Instant) -> Result<Duration, Failure> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(Failure::Timeout)
}

fn io_failure(e: &std::io::Error) -> Failure {
    match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => Failure::Timeout,
        _ => Failure::Closed,
    }
}

/// Fills `buf` from `stream`, all of it before `deadline`.
pub(crate) fn read_full(
    stream: &mut UnixStream,
    mut buf: &mut [u8],
    deadline: Instant,
) -> Result<(), Failure> {
    while !buf.is_empty() {
        stream
            .set_read_timeout(Some(left(deadline)?))
            .map_err(|_| Failure::Closed)?;
        match stream.read(buf) {
            Ok(0) => return Err(Failure::Closed),
            Ok(n) => {
                buf = std::mem::take(&mut buf)
                    .get_mut(n..)
                    .ok_or(Failure::Closed)?
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(io_failure(&e)),
        }
    }
    Ok(())
}

/// Writes all of `buf` to `stream` before `deadline`.
pub(crate) fn write_full(
    stream: &mut UnixStream,
    mut buf: &[u8],
    deadline: Instant,
) -> Result<(), Failure> {
    while !buf.is_empty() {
        stream
            .set_write_timeout(Some(left(deadline)?))
            .map_err(|_| Failure::Closed)?;
        match stream.write(buf) {
            Ok(0) => return Err(Failure::Closed),
            Ok(n) => buf = buf.get(n..).ok_or(Failure::Closed)?,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(io_failure(&e)),
        }
    }
    Ok(())
}

/// Appends an SSH `string`: `uint32` length, then the bytes. Callers keep
/// lengths far below 4 GiB (agent messages are at most [`MAX_REPLY`]).
pub(crate) fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

pub(crate) fn take_u32(rest: &mut &[u8]) -> Option<u32> {
    let (head, tail) = rest.split_first_chunk::<4>()?;
    *rest = tail;
    Some(u32::from_be_bytes(*head))
}

pub(crate) fn take_string<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::try_from(take_u32(rest)?).ok()?;
    let (head, tail) = rest.split_at_checked(len)?;
    *rest = tail;
    Some(head)
}

/// Writes all of `buf` now or not at all (LD-387, INT-06.E24.15): the socket
/// is switched to non-blocking for this write only, so a caller holding a
/// lock never waits on a client. `false` when the socket cannot take all of
/// it at once; the caller then closes the connection, so the bytes that went
/// are never completed.
pub(crate) fn write_now(stream: &UnixStream, mut buf: &[u8]) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let mut writer = stream;
    let all = loop {
        if buf.is_empty() {
            break true;
        }
        match writer.write(buf) {
            Ok(0) => break false,
            Ok(n) => match buf.get(n..) {
                Some(rest) => buf = rest,
                None => break false,
            },
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => break false,
        }
    };
    stream.set_nonblocking(false).is_ok() && all
}
