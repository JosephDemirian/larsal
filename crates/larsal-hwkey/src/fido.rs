//! Larsal's own FIDO client (E24-S3d, INT-06.E24.17, LD-389): signs for an
//! `sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com` key
//! with CTAP2 authenticatorGetAssertion over CTAPHID, or, for an sk-ecdsa
//! key on a CTAP1-only device, with U2F authenticate. No outside library,
//! no middleware, no setting: this is the only provider.
//!
//! Guarantees:
//! - user presence is always asked (`up` true, U2F control byte `03`);
//! - one device operation at a time in the process (INT-07.13); the wait
//!   for the device ends at the request's deadline, with nothing sent;
//! - the touch wait ends at the deadline the caller gives (counted on
//!   [`Bus::now`](crate::Bus::now)); KEEPALIVE never extends it; when it ends, or the
//!   caller's cancel signal is raised, CTAPHID_CANCEL goes out and at most
//!   1,000 ms more are read;
//! - a write step is at most 1,150 ms, the start of a reply at most
//!   1,000 ms (INT-07.12);
//! - every device with a FIDO interface (usage page `F1D0`, usage `01`) is
//!   asked, of any vendor, in bus order, at most 8; no model name is used;
//! - the touch notice starts (`touch(true)`) when a request asking for
//!   presence has gone to a device, so only after the device is ours, and
//!   ends (`touch(false)`) however the wait ends (E24-S3d round 2, R6);
//! - the key handle and every buffer that carries it stay in
//!   [`SecretBytes`] and in no error: the request is wiped once sent, each
//!   packet read goes into one wiped buffer and is wiped once taken (R9);
//! - a reply is used only when its credential is the handle asked, its
//!   rpIdHash is SHA-256 of the application and its UP flag is set.

use crate::ctaphid::{self, Assembly, Step};
use crate::{FidoBus, FidoDevice, Reason, cbor};
use larsal_crypto::hash::sha256;
use larsal_crypto::secret::{SecretBytes, ct_eq};
use std::cell::Cell;
use std::time::Duration;

/// How long one read waits before the cancel signal is checked again.
pub const POLL: Duration = Duration::from_millis(100);
/// How long Larsal reads after CTAPHID_CANCEL.
pub const AFTER_CANCEL: Duration = Duration::from_millis(1_000);
const WRITE_STEP: Duration = Duration::from_millis(1_150);
const REPLY_START: Duration = Duration::from_millis(1_000);
const MAX_DEVICES: usize = 8;

/// authenticatorGetAssertion.
const GET_ASSERTION: u8 = 0x02;
/// CTAP2 status: no credential for this rpId and allowList.
const NO_CREDENTIALS: u8 = 0x2E;
/// CTAP2 status: user action timeout.
const ACTION_TIMEOUT: u8 = 0x2F;
/// U2F status words.
const SW_OK: u16 = 0x9000;
const SW_TOUCH: u16 = 0x6985;
const SW_WRONG_HANDLE: u16 = 0x6A80;
/// Key flag (PROTOCOL.u2f): user verification required; Larsal has no PIN
/// flow (carried open).
pub const FLAG_UV_REQUIRED: u8 = 0x04;
/// authData flag: user present.
const UP: u8 = 0x01;

/// The two sk key types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkKind {
    /// `sk-ssh-ed25519@openssh.com`: CTAP2 only.
    Ed25519,
    /// `sk-ecdsa-sha2-nistp256@openssh.com`: CTAP2, or U2F on a CTAP1-only
    /// device.
    EcdsaP256,
}

/// One signature request.
pub struct SkAsk<'a> {
    /// The key type.
    pub kind: SkKind,
    /// The key's application, which is the rpId.
    pub application: &'a str,
    /// The key handle (credential id).
    pub handle: &'a SecretBytes,
    /// The key's flags byte.
    pub flags: u8,
    /// The data to sign; its SHA-256 is the clientDataHash.
    pub data: &'a [u8],
    /// The time left until the request's deadline.
    pub left: Duration,
}

/// What the authenticator returned, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkAnswer {
    /// Ed25519: 64 bytes; ECDSA: X9.62 DER.
    pub signature: Vec<u8>,
    /// The authenticator's flags byte (UP set).
    pub flags: u8,
    /// The signature counter.
    pub counter: u32,
}

/// Why no signature was made. Holds no handle and no reply byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkError {
    /// No device with a FIDO interface, or it was removed (M06-17).
    Missing,
    /// The deadline passed while the device waited for a touch (M06-18).
    TimedOut,
    /// No device holds the credential for this application, or the key
    /// asks for user verification.
    Refused,
    /// A reply broke the rules.
    Malformed,
    /// The caller's cancel signal ended the wait.
    Cancelled,
    /// Another device operation held the device until the deadline;
    /// nothing was sent.
    Busy,
    /// Any other device failure.
    Failed,
}

impl From<Reason> for SkError {
    fn from(reason: Reason) -> Self {
        match reason {
            Reason::Missing => SkError::Missing,
            _ => SkError::Failed,
        }
    }
}

/// Signs `ask` with the first device that holds its credential. `touch`
/// hears `true` once a request asking for presence has gone to a device
/// (never while this waits for the device), and `false` when that wait
/// ends, however it ends.
///
/// # Errors
/// [`SkError`]: see each reason.
pub fn sk_sign<B: FidoBus>(
    bus: &B,
    ask: &SkAsk,
    cancel: &dyn Fn() -> bool,
    touch: &dyn Fn(bool),
) -> Result<SkAnswer, SkError> {
    let deadline = bus.now() + ask.left;
    if ask.flags & FLAG_UV_REQUIRED != 0 {
        return Err(SkError::Refused);
    }
    let _one = crate::turn_before(bus, deadline, cancel)?;
    let raised = Cell::new(false);
    let asked = || {
        if !raised.replace(true) {
            touch(true);
        }
    };
    let got = each_device(bus, ask, deadline, cancel, &asked);
    if raised.get() {
        touch(false);
    }
    got
}

/// The devices with a FIDO interface in bus order, at most 8, until one
/// signs or every one refused.
fn each_device<B: FidoBus>(
    bus: &B,
    ask: &SkAsk,
    deadline: Duration,
    cancel: &dyn Fn() -> bool,
    asked: &dyn Fn(),
) -> Result<SkAnswer, SkError> {
    let mut list = bus.list()?;
    list.retain(|d| d.fido);
    list.truncate(MAX_DEVICES);
    let mut outcome = SkError::Missing;
    for info in list {
        let Ok(mut device) = bus.open_fido(&info) else {
            continue;
        };
        let mut client = Client {
            bus,
            device: &mut device,
            deadline,
            cancel,
            asked,
            packet: SecretBytes::zeroed(ctaphid::PACKET),
        };
        match client.sign(ask) {
            Err(SkError::Refused) => outcome = SkError::Refused,
            done => return done,
        }
    }
    Err(outcome)
}

struct Client<'a, B: FidoBus> {
    bus: &'a B,
    device: &'a mut B::Fido,
    deadline: Duration,
    cancel: &'a dyn Fn() -> bool,
    /// A request asking for presence went to the device.
    asked: &'a dyn Fn(),
    /// Every packet read lands here and is wiped once taken (R9).
    packet: SecretBytes,
}

impl<B: FidoBus> Client<'_, B> {
    fn sign(&mut self, ask: &SkAsk) -> Result<SkAnswer, SkError> {
        let (cid, capabilities) = self.init()?;
        let rp_hash = sha256(&[ask.application.as_bytes()]);
        let client_data_hash = sha256(&[ask.data]);
        if capabilities & ctaphid::CAPABILITY_CBOR != 0 {
            self.get_assertion(cid, ask, &rp_hash, &client_data_hash)
        } else if ask.kind == SkKind::EcdsaP256 {
            self.authenticate(cid, ask, &rp_hash, &client_data_hash)
        } else {
            // Ed25519 needs CTAP2: this device cannot hold the credential.
            Err(SkError::Refused)
        }
    }

    fn send(&mut self, cid: u32, command: u8, data: &[u8]) -> Result<(), SkError> {
        for packet in ctaphid::packets(cid, command, data).ok_or(SkError::Failed)? {
            let report: &[u8; ctaphid::PACKET] =
                packet.expose().try_into().map_err(|_| SkError::Failed)?;
            let start = self.bus.now();
            self.device.write(report)?;
            if self.bus.now().saturating_sub(start) > WRITE_STEP {
                return Err(SkError::Failed);
            }
        }
        Ok(())
    }

    /// CTAPHID_INIT on the broadcast channel: a fresh channel and the
    /// device's capabilities.
    fn init(&mut self) -> Result<(u32, u8), SkError> {
        let mut nonce = [0u8; 8];
        larsal_crypto::random::fill(&mut nonce).map_err(|_| SkError::Failed)?;
        self.send(ctaphid::BROADCAST, ctaphid::INIT, &nonce)?;
        let start_by = self.bus.now() + REPLY_START;
        let mut assembly = Assembly::new(ctaphid::BROADCAST);
        loop {
            let now = self.bus.now();
            if now >= start_by.min(self.deadline) {
                return Err(if now >= self.deadline {
                    SkError::TimedOut
                } else {
                    SkError::Failed
                });
            }
            let Some(step) = self.next(&mut assembly, start_by.min(self.deadline) - now)? else {
                continue;
            };
            if step == Step::Done(ctaphid::INIT) {
                let data = assembly.data();
                if data.len() >= 17 && data[..8] == nonce {
                    let cid = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
                    if cid == 0 || cid == ctaphid::BROADCAST {
                        return Err(SkError::Malformed);
                    }
                    return Ok((cid, data[16]));
                }
                // A reply to another program's INIT: keep reading.
                assembly = Assembly::new(ctaphid::BROADCAST);
            }
        }
    }

    /// Reads one packet within `wait` into the wiped buffer, gives it to
    /// `assembly` and wipes it again; `None` when none came.
    fn next(&mut self, assembly: &mut Assembly, wait: Duration) -> Result<Option<Step>, SkError> {
        let buffer: &mut [u8; ctaphid::PACKET] = self
            .packet
            .expose_mut()
            .try_into()
            .map_err(|_| SkError::Failed)?;
        if !self.device.read(buffer, wait.min(POLL))? {
            return Ok(None);
        }
        let step = assembly.feed(buffer);
        buffer.fill(0);
        Ok(Some(step))
    }

    /// Waits for the reply to `command` on `cid`, checking the cancel
    /// signal and the deadline between reads of at most 100 ms. Ends a
    /// pending request with CTAPHID_CANCEL.
    fn reply(&mut self, cid: u32, command: u8) -> Result<SecretBytes, SkError> {
        let mut started = false;
        let mut start_by = self.bus.now() + REPLY_START;
        let mut assembly = Assembly::new(cid);
        loop {
            if (self.cancel)() {
                return Err(self.cancel_pending(cid, SkError::Cancelled));
            }
            let now = self.bus.now();
            if now >= self.deadline {
                return Err(self.cancel_pending(cid, SkError::TimedOut));
            }
            if !started && now >= start_by {
                return Err(self.cancel_pending(cid, SkError::Failed));
            }
            let limit = if started {
                self.deadline
            } else {
                start_by.min(self.deadline)
            };
            let Some(step) = self.next(&mut assembly, limit - now)? else {
                continue;
            };
            match step {
                Step::Ignored => {}
                Step::Keepalive(_) => started = true,
                Step::More => {
                    // Each continuation must start within 1,000 ms too.
                    started = false;
                    start_by = self.bus.now() + REPLY_START;
                }
                Step::Error(_) => return Err(SkError::Failed),
                Step::Broken => return Err(self.cancel_pending(cid, SkError::Malformed)),
                Step::Done(got) if got == command => {
                    return Ok(SecretBytes::new(assembly.data().to_vec()));
                }
                Step::Done(_) => return Err(SkError::Malformed),
            }
        }
    }

    /// CTAPHID_CANCEL, then at most 1,000 ms of reads for the request's
    /// end; gives `why` whatever comes.
    fn cancel_pending(&mut self, cid: u32, why: SkError) -> SkError {
        if self.send(cid, ctaphid::CANCEL, &[]).is_err() {
            return why;
        }
        let until = self.bus.now() + AFTER_CANCEL;
        let mut assembly = Assembly::new(cid);
        loop {
            let now = self.bus.now();
            if now >= until {
                return why;
            }
            match self.next(&mut assembly, until - now) {
                Ok(Some(step)) => {
                    if matches!(step, Step::Done(_) | Step::Error(_) | Step::Broken) {
                        return why;
                    }
                }
                Ok(None) => {}
                Err(_) => return why,
            }
        }
    }

    fn get_assertion(
        &mut self,
        cid: u32,
        ask: &SkAsk,
        rp_hash: &SecretBytes,
        client_data_hash: &SecretBytes,
    ) -> Result<SkAnswer, SkError> {
        let handle = ask.handle.expose();
        // Sized up front so the buffer holding the handle never moves.
        let mut out = Vec::with_capacity(ask.application.len() + handle.len() + 96);
        cbor::Writer(&mut out)
            .uint(usize::from(GET_ASSERTION))
            .map(4)
            .uint(1)
            .text(ask.application)
            .uint(2)
            .bytes(client_data_hash.expose())
            .uint(3)
            .array(1)
            .map(2)
            .text("id")
            .bytes(handle)
            .text("type")
            .text("public-key")
            .uint(5)
            .map(1)
            .text("up")
            .boolean(true);
        let request = SecretBytes::new(out);
        // The command byte is a uint head: 0x02 is the byte itself.
        self.send(cid, ctaphid::CBOR, request.expose())?;
        // Sent: the request and its packets are wiped before the wait.
        drop(request);
        (self.asked)();
        let reply = self.reply(cid, ctaphid::CBOR)?;
        let (&status, body) = reply.expose().split_first().ok_or(SkError::Malformed)?;
        match status {
            0 => {}
            NO_CREDENTIALS => return Err(SkError::Refused),
            ACTION_TIMEOUT => return Err(SkError::TimedOut),
            _ => return Err(SkError::Failed),
        }
        let map = cbor::read(body).map_err(|_| SkError::Malformed)?;
        if let Some(credential) = map.get(1) {
            let id = credential.get_text("id").and_then(cbor::Value::bytes);
            if !id.is_some_and(|id| ct_eq(id, handle)) {
                return Err(SkError::Malformed);
            }
        }
        let auth = map
            .get(2)
            .and_then(cbor::Value::bytes)
            .ok_or(SkError::Malformed)?;
        let signature = map
            .get(3)
            .and_then(cbor::Value::bytes)
            .ok_or(SkError::Malformed)?;
        let (flags, counter) = auth_data(auth, rp_hash)?;
        check_signature(ask.kind, signature)?;
        Ok(SkAnswer {
            signature: signature.to_vec(),
            flags,
            counter,
        })
    }

    /// U2F authenticate with "enforce user presence" (control byte `03`),
    /// asked again every 100 ms while the device answers `6985`, until the
    /// deadline.
    fn authenticate(
        &mut self,
        cid: u32,
        ask: &SkAsk,
        rp_hash: &SecretBytes,
        client_data_hash: &SecretBytes,
    ) -> Result<SkAnswer, SkError> {
        let handle = ask.handle.expose();
        let Ok(handle_len) = u8::try_from(handle.len()) else {
            return Err(SkError::Refused);
        };
        let lc = 65 + handle.len();
        let mut out = Vec::with_capacity(lc + 9);
        out.extend_from_slice(&[0x00, 0x02, 0x03, 0x00, 0x00]);
        out.extend_from_slice(
            &u16::try_from(lc)
                .map_err(|_| SkError::Refused)?
                .to_be_bytes(),
        );
        out.extend_from_slice(client_data_hash.expose());
        out.extend_from_slice(rp_hash.expose());
        out.push(handle_len);
        out.extend_from_slice(handle);
        out.extend_from_slice(&[0x00, 0x00]);
        let apdu = SecretBytes::new(out);
        loop {
            self.send(cid, ctaphid::MSG, apdu.expose())?;
            (self.asked)();
            let reply = self.reply(cid, ctaphid::MSG)?;
            let r = reply.expose();
            let (body, sw) = r
                .split_at_checked(r.len().wrapping_sub(2))
                .ok_or(SkError::Malformed)?;
            match u16::from_be_bytes([sw[0], sw[1]]) {
                SW_OK => {
                    let (&flags, rest) = body.split_first().ok_or(SkError::Malformed)?;
                    let (counter, signature) =
                        rest.split_at_checked(4).ok_or(SkError::Malformed)?;
                    if flags & UP == 0 {
                        return Err(SkError::Malformed);
                    }
                    check_signature(ask.kind, signature)?;
                    return Ok(SkAnswer {
                        signature: signature.to_vec(),
                        flags,
                        counter: u32::from_be_bytes([
                            counter[0], counter[1], counter[2], counter[3],
                        ]),
                    });
                }
                SW_TOUCH => self.pause()?,
                SW_WRONG_HANDLE => return Err(SkError::Refused),
                _ => return Err(SkError::Failed),
            }
        }
    }

    /// The pause between two U2F polls, bounded like the CTAP2 wait. The
    /// deadline is read after the sleep (R3-2): at or past it the wait ends
    /// as a timeout and no further authenticate goes out (nothing is
    /// pending, so no CANCEL).
    fn pause(&mut self) -> Result<(), SkError> {
        if (self.cancel)() {
            return Err(SkError::Cancelled);
        }
        self.bus
            .sleep(POLL.min(self.deadline.saturating_sub(self.bus.now())));
        if self.bus.now() >= self.deadline {
            return Err(SkError::TimedOut);
        }
        Ok(())
    }
}

/// The 37 bytes of authData: rpIdHash, flags, counter (no attested
/// credential, no extensions). Gives the flags and the counter.
fn auth_data(auth: &[u8], rp_hash: &SecretBytes) -> Result<(u8, u32), SkError> {
    let [rest @ .., flags, c0, c1, c2, c3] = auth else {
        return Err(SkError::Malformed);
    };
    if rest.len() != 32 || !ct_eq(rest, rp_hash.expose()) || flags & UP == 0 || flags & 0xC0 != 0 {
        return Err(SkError::Malformed);
    }
    Ok((*flags, u32::from_be_bytes([*c0, *c1, *c2, *c3])))
}

/// The shape of the signature: 64 bytes for Ed25519, a DER sequence of at
/// most 72 bytes for ECDSA (larsal-crypto checks the rest).
fn check_signature(kind: SkKind, signature: &[u8]) -> Result<(), SkError> {
    let ok = match kind {
        SkKind::Ed25519 => signature.len() == 64,
        SkKind::EcdsaP256 => (8..=72).contains(&signature.len()) && signature[0] == 0x30,
    };
    if ok { Ok(()) } else { Err(SkError::Malformed) }
}
