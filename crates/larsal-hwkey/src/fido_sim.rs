//! The simulated FIDO authenticator of E24-S3d (OD-01), for tests only (the
//! `test-fido-sim` feature, turned on by dev-dependencies alone). It sits
//! behind [`Bus`] and speaks CTAPHID, CTAP2 authenticatorGetAssertion and
//! CTAP1 (U2F) authenticate. Its credentials sign through larsal-crypto:
//! `ed25519_sign` for Ed25519 and `P256TestKey` for P-256; it has no signer
//! of its own.
//!
//! Faithful where Larsal's checks depend on it: a credential is bound to
//! its rpId (another rpId or handle gets `2E`, or U2F `6A80`); rpIdHash is
//! SHA-256 of the request's rpId and the signature covers the request's
//! clientDataHash; `up` false and U2F control byte `08` sign at once with UP
//! clear; the counter starts above 1000 and rises by one per assertion; U2F
//! answers `6985` until touched; CANCEL makes a pending CTAP2 request
//! answer `2D`. Scripts: when the touch comes (or never), the device ending
//! its own touch wait with `2F` after KEEPALIVE, KEEPALIVE while waiting,
//! removal when a request arrives, another credential in the reply, flags
//! `05`.
//!
//! CTAPHID as a real key checks it (E24-S3d round 2, R4): anything but
//! INIT on the broadcast channel, and any command on a channel it did not
//! allocate, gets ERR_INVALID_CHANNEL (`0B`); a CANCEL ends only the
//! request pending on its own channel; an unknown command gets
//! ERR_INVALID_CMD (`01`), an INIT whose nonce is not 8 bytes or a message
//! longer than it takes ERR_INVALID_LEN (`03`), a continuation out of
//! order ERR_INVALID_SEQ (`04`). A getAssertion map that is not CTAP2
//! canonical CBOR gets CTAP2_ERR_INVALID_CBOR (`12`); an allowList
//! descriptor whose type is not "public-key" is skipped, so its credential
//! is not found (`2E`).

use crate::cbor::{self, Value, Writer};
use crate::ctaphid::{self, Assembly, Step};
use crate::fido::SkKind;
use crate::{Bus, Change, Device, DeviceInfo, FidoBus, FidoDevice, Interface, Reason};
use larsal_crypto::hash::sha256;
use larsal_crypto::secret::SecretBytes;
use larsal_crypto::sign::{P256TestKey, ed25519_public, ed25519_sign};
use std::collections::VecDeque;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// When the simulated user touches the device, counted from the moment a
/// request starts waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Touch {
    /// This long after the wait starts.
    After(Duration),
    /// Never.
    Never,
    /// Never; this long after the wait starts the device ends it itself
    /// with CTAP2_ERR_USER_ACTION_TIMEOUT (`2F`), as a real key does (CTAP
    /// 2.1, authenticatorGetAssertion). U2F answers `6985` all along.
    TimesOut(Duration),
}

/// What the device saw or did, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// CTAPHID_INIT.
    Init,
    /// A getAssertion request.
    GetAssertion,
    /// A U2F authenticate request.
    Authenticate,
    /// CTAPHID_CANCEL.
    Cancel,
    /// A KEEPALIVE sent.
    Keepalive,
    /// A CTAP2 status, or a U2F status word, sent.
    Reply(u16),
    /// A CTAPHID_ERROR sent, with its code.
    Error(u8),
    /// The device left the bus.
    Removed,
}

/// The last sign request, as the device read it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    /// CTAP2 rpId; empty for U2F.
    pub rp_id: String,
    /// CTAP2 clientDataHash, or the U2F challenge parameter.
    pub client_data_hash: Vec<u8>,
    /// The U2F application parameter; empty for CTAP2.
    pub app_hash: Vec<u8>,
    /// The allowList's ids, or the U2F key handle.
    pub allow: Vec<Vec<u8>>,
    /// The `up` option as sent (`None`: absent).
    pub up: Option<bool>,
    /// The U2F control byte; 0 for CTAP2.
    pub control: u8,
    /// The message's data exactly as received: CTAP2's command byte and
    /// CBOR, or the U2F APDU.
    pub raw: Vec<u8>,
}

enum Key {
    Ed25519(SecretBytes),
    P256(P256TestKey),
}

struct Credential {
    rp_id: String,
    handle: Vec<u8>,
    key: Key,
}

/// A credential as made: what goes into the demo key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// The key type.
    pub kind: SkKind,
    /// Ed25519: 32 bytes; P-256: 65 SEC1 bytes.
    pub public: Vec<u8>,
    /// The key handle.
    pub handle: Vec<u8>,
    /// The application (rpId).
    pub application: String,
}

struct Pending {
    cid: u32,
    credential: usize,
    rp_hash: Vec<u8>,
    client_data_hash: Vec<u8>,
    since: Duration,
    keepalive_at: Option<Duration>,
}

/// One simulated authenticator.
pub struct Authenticator {
    /// USB vendor id (any vendor: the sk path never looks at it).
    pub vendor: u16,
    /// USB product id.
    pub product: u16,
    /// Lists a FIDO interface (usage page F1D0, usage 01); false: only a
    /// keyboard interface, which the sk path never opens.
    pub fido: bool,
    /// Speaks CTAP2; false: a CTAP1-only (U2F) device.
    pub ctap2: bool,
    /// Script: when the touch comes.
    pub touch: Touch,
    /// Script: KEEPALIVE (UPNEEDED) every 100 ms while a request waits.
    pub keepalive: bool,
    /// Script: leaves the bus as soon as a sign request arrives.
    pub remove_on_request: bool,
    /// Script: the reply names another credential (and signs with it).
    pub other_credential: bool,
    /// Script: the reply's flags are `05` (UP and UV).
    pub uv_flags: bool,
    /// Script: CANCEL ends a pending request without any answer (a device
    /// that never answers it): Larsal's read after CANCEL runs its full
    /// 1,000 ms.
    pub silent_on_cancel: bool,
    /// Script: takes every packet and never answers anything.
    pub mute: bool,
    /// Script: how long each 64-byte write takes on the bus clock.
    pub write_takes: Duration,
    /// Script: signs at once with UP clear although presence was asked
    /// (`up` true, control byte `03`): a reply Larsal must refuse.
    pub no_presence: bool,
    /// Script: the reply's authData carries the rpIdHash of another rpId
    /// (and the signature covers it): a reply Larsal must refuse.
    pub other_rp_hash: bool,
    /// Script: each INIT reply is preceded by one for another program's
    /// INIT (another nonce, a channel this device never gave out).
    pub stray_init: bool,
    /// Reads whose buffer held a byte that was not zero when the read
    /// began: an earlier packet left in the client's buffer (R9).
    pub dirty_reads: usize,
    /// The signature counter: the next assertion gets this plus one.
    pub counter: u32,
    /// Sign requests received (getAssertion or U2F authenticate).
    pub requests: usize,
    /// Assertions made.
    pub signed: usize,
    /// Everything seen, with the bus time and the real time.
    pub log: Vec<(Duration, Instant, Seen)>,
    /// The last sign request.
    pub last: Option<Request>,
    /// Off the bus.
    pub removed: bool,
    /// FIDO interfaces opened.
    pub opens: usize,
    credentials: Vec<Credential>,
    channels: u32,
    incoming: Option<Assembly>,
    pending: Option<Pending>,
    u2f_since: Option<Duration>,
    out: VecDeque<[u8; ctaphid::PACKET]>,
}

impl Authenticator {
    /// A CTAP2 device that is touched 300 ms after a request starts
    /// waiting and sends KEEPALIVE while it waits.
    #[must_use]
    pub fn new() -> Authenticator {
        Authenticator {
            vendor: 0x1209,
            product: 0x0001,
            fido: true,
            ctap2: true,
            touch: Touch::After(Duration::from_millis(300)),
            keepalive: true,
            remove_on_request: false,
            other_credential: false,
            uv_flags: false,
            silent_on_cancel: false,
            mute: false,
            write_takes: Duration::ZERO,
            no_presence: false,
            other_rp_hash: false,
            stray_init: false,
            dirty_reads: 0,
            counter: 1_000,
            requests: 0,
            signed: 0,
            log: Vec::new(),
            last: None,
            removed: false,
            opens: 0,
            credentials: Vec::new(),
            channels: 0,
            incoming: None,
            pending: None,
            u2f_since: None,
            out: VecDeque::new(),
        }
    }

    /// Makes a credential of `kind` for `rp_id`, its key from larsal-crypto.
    ///
    /// # Panics
    /// When the random source fails (tests only).
    pub fn make(&mut self, kind: SkKind, rp_id: &str) -> Made {
        let handle = larsal_crypto::random::bytes(64)
            .expect("random")
            .expose()
            .to_vec();
        let (key, public) = match kind {
            SkKind::Ed25519 => {
                let seed = larsal_crypto::random::bytes(32).expect("random");
                let public = ed25519_public(&seed).expect("seed").to_vec();
                (Key::Ed25519(seed), public)
            }
            SkKind::EcdsaP256 => {
                let key = P256TestKey::new().expect("random");
                let public = key.public();
                (Key::P256(key), public)
            }
        };
        self.credentials.push(Credential {
            rp_id: rp_id.to_owned(),
            handle: handle.clone(),
            key,
        });
        Made {
            kind,
            public,
            handle,
            application: rp_id.to_owned(),
        }
    }

    /// What was seen, without the times.
    #[must_use]
    pub fn seen(&self) -> Vec<Seen> {
        self.log.iter().map(|(_, _, s)| *s).collect()
    }

    fn note(&mut self, now: Duration, seen: Seen) {
        self.log.push((now, Instant::now(), seen));
    }

    fn queue(&mut self, cid: u32, command: u8, data: &[u8]) {
        for p in ctaphid::packets(cid, command, data).expect("short reply") {
            self.out.push_back(p.expose().try_into().expect("64 bytes"));
        }
    }

    fn write(&mut self, now: Duration, packet: &[u8; 64]) -> Result<(), Reason> {
        if self.removed {
            return Err(Reason::Missing);
        }
        if self.mute {
            return Ok(());
        }
        let cid = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
        if packet[4] & 0x80 != 0 {
            if usize::from(u16::from_be_bytes([packet[5], packet[6]])) > ctaphid::MAX_MESSAGE {
                self.incoming = None;
                self.error(now, cid, ERR_INVALID_LEN);
                return Ok(());
            }
            self.incoming = Some(Assembly::new(cid));
        }
        let Some(assembly) = self.incoming.as_mut() else {
            return Ok(());
        };
        match assembly.feed(packet) {
            Step::Done(command) => {
                let data = assembly.data().to_vec();
                self.incoming = None;
                self.message(now, cid, command, &data);
            }
            Step::Broken => {
                self.incoming = None;
                self.error(now, cid, ERR_INVALID_SEQ);
            }
            _ => {}
        }
        Ok(())
    }

    fn error(&mut self, now: Duration, cid: u32, code: u8) {
        self.note(now, Seen::Error(code));
        self.queue(cid, ctaphid::ERROR, &[code]);
    }

    fn message(&mut self, now: Duration, cid: u32, command: u8, data: &[u8]) {
        let given = cid > CHANNELS && cid <= CHANNELS + self.channels;
        if (cid == ctaphid::BROADCAST && command != ctaphid::INIT)
            || (cid != ctaphid::BROADCAST && !given)
        {
            return self.error(now, cid, ERR_INVALID_CHANNEL);
        }
        match command {
            ctaphid::INIT if data.len() != 8 => self.error(now, cid, ERR_INVALID_LEN),
            ctaphid::INIT => {
                self.note(now, Seen::Init);
                let capabilities = if self.ctap2 { 0x05 } else { 0x01 };
                if self.stray_init {
                    let mut stray: Vec<u8> = data.iter().map(|b| !b).collect();
                    stray.extend_from_slice(&0x0F0F_0F0Fu32.to_be_bytes());
                    stray.extend_from_slice(&[2, 1, 0, 0, capabilities]);
                    self.queue(cid, ctaphid::INIT, &stray);
                }
                self.channels += 1;
                let mut reply = data.to_vec();
                reply.extend_from_slice(&(CHANNELS + self.channels).to_be_bytes());
                reply.extend_from_slice(&[2, 1, 0, 0, capabilities]);
                self.queue(cid, ctaphid::INIT, &reply);
            }
            ctaphid::CBOR if self.ctap2 => self.cbor(now, cid, data),
            ctaphid::MSG => self.u2f(now, cid, data),
            ctaphid::CANCEL => {
                self.note(now, Seen::Cancel);
                // Only the request pending on this channel ends.
                if self.pending.as_ref().is_some_and(|p| p.cid == cid)
                    && let Some(p) = self.pending.take()
                    && !self.silent_on_cancel
                {
                    self.reply(now, p.cid, &[0x2D]);
                }
            }
            _ => self.error(now, cid, ERR_INVALID_CMD),
        }
    }

    fn reply(&mut self, now: Duration, cid: u32, data: &[u8]) {
        self.note(now, Seen::Reply(u16::from(data[0])));
        self.queue(cid, ctaphid::CBOR, data);
    }

    fn cbor(&mut self, now: Duration, cid: u32, data: &[u8]) {
        let parsed = match data.split_first() {
            // CTAP2 canonical CBOR only, as a real key reads it.
            Some((0x02, body)) => cbor::read(body).ok().filter(|v| {
                let mut again = Vec::new();
                canonical(v, &mut again);
                again == body
            }),
            _ => None,
        };
        let Some(map) = parsed else {
            return self.reply(now, cid, &[0x12]);
        };
        self.requests += 1;
        self.note(now, Seen::GetAssertion);
        let text = |v: Option<&Value>| match v {
            Some(Value::Text(t)) => Some(t.clone()),
            _ => None,
        };
        // A descriptor of another type than "public-key" is skipped.
        let allow: Vec<Vec<u8>> = match map.get(3) {
            Some(Value::Array(items)) => items
                .iter()
                .filter(|d| matches!(d.get_text("type"), Some(Value::Text(t)) if t == "public-key"))
                .filter_map(|d| d.get_text("id").and_then(Value::bytes).map(<[u8]>::to_vec))
                .collect(),
            _ => Vec::new(),
        };
        let up = match map.get(5).and_then(|o| o.get_text("up")) {
            Some(Value::Bool(b)) => Some(*b),
            _ => None,
        };
        let request = Request {
            rp_id: text(map.get(1)).unwrap_or_default(),
            client_data_hash: map
                .get(2)
                .and_then(Value::bytes)
                .unwrap_or_default()
                .to_vec(),
            allow,
            up,
            raw: data.to_vec(),
            ..Request::default()
        };
        self.last = Some(request.clone());
        if self.remove_on_request {
            self.removed = true;
            self.note(now, Seen::Removed);
            return;
        }
        let found = self
            .credentials
            .iter()
            .position(|c| c.rp_id == request.rp_id && request.allow.contains(&c.handle));
        let (Some(credential), 32) = (found, request.client_data_hash.len()) else {
            return self.reply(now, cid, &[0x2E]);
        };
        let rp_id = if self.other_rp_hash {
            "ssh:another-rp"
        } else {
            &request.rp_id
        };
        let rp_hash = sha256(&[rp_id.as_bytes()]).expose().to_vec();
        if up == Some(false) || self.no_presence {
            let data = self.assertion(credential, &rp_hash, &request.client_data_hash, false);
            return self.reply(now, cid, &data);
        }
        self.pending = Some(Pending {
            cid,
            credential,
            rp_hash,
            client_data_hash: request.client_data_hash,
            since: now,
            keepalive_at: None,
        });
    }

    /// Signs authData ‖ clientDataHash and gives the CTAP2 reply.
    fn assertion(
        &mut self,
        credential: usize,
        rp_hash: &[u8],
        client_data_hash: &[u8],
        present: bool,
    ) -> Vec<u8> {
        let (auth, signature) = self.sign(credential, rp_hash, client_data_hash, present);
        let id = if self.other_credential {
            vec![0xEE; 64]
        } else {
            self.credentials[credential].handle.clone()
        };
        let mut out = vec![0x00];
        Writer(&mut out)
            .map(3)
            .uint(1)
            .map(2)
            .text("id")
            .bytes(&id)
            .text("type")
            .text("public-key")
            .uint(2)
            .bytes(&auth)
            .uint(3)
            .bytes(&signature);
        out
    }

    /// authData (the request's rpIdHash ‖ flags ‖ counter) and the
    /// signature over authData ‖ the request's clientDataHash.
    fn sign(
        &mut self,
        credential: usize,
        rp_hash: &[u8],
        client_data_hash: &[u8],
        present: bool,
    ) -> (Vec<u8>, Vec<u8>) {
        self.counter += 1;
        self.signed += 1;
        let c = &self.credentials[credential];
        let mut flags = u8::from(present);
        if self.uv_flags {
            flags |= 0x04;
        }
        let mut auth = rp_hash.to_vec();
        auth.push(flags);
        auth.extend_from_slice(&self.counter.to_be_bytes());
        let message = [&auth[..], client_data_hash].concat();
        let signature = match &c.key {
            Key::Ed25519(seed) => ed25519_sign(seed, &message).expect("sign").to_vec(),
            Key::P256(key) => key.sign(&message),
        };
        (auth, signature)
    }

    fn u2f(&mut self, now: Duration, cid: u32, apdu: &[u8]) {
        let sw = |s: &mut Self, word: u16, body: &[u8]| {
            s.note(now, Seen::Reply(word));
            let mut out = body.to_vec();
            out.extend_from_slice(&word.to_be_bytes());
            s.queue(cid, ctaphid::MSG, &out);
        };
        // 00 02 P1 00 00 Lc Lc ‖ challenge ‖ application ‖ L ‖ handle ‖ 00 00
        let parsed = (apdu.len() >= 7 && apdu[..2] == [0x00, 0x02]).then(|| {
            let lc = usize::from(u16::from_be_bytes([apdu[5], apdu[6]]));
            let data = apdu.get(7..7 + lc)?;
            let (challenge, rest) = data.split_at_checked(32)?;
            let (app, rest) = rest.split_at_checked(32)?;
            let (&len, handle) = rest.split_first()?;
            (handle.len() == usize::from(len))
                .then(|| (challenge.to_vec(), app.to_vec(), handle.to_vec()))
        });
        let Some(Some((challenge, app, handle))) = parsed else {
            return sw(self, 0x6700, &[]);
        };
        self.requests += 1;
        self.note(now, Seen::Authenticate);
        let control = apdu[2];
        self.last = Some(Request {
            client_data_hash: challenge.clone(),
            app_hash: app.clone(),
            allow: vec![handle.clone()],
            control,
            raw: apdu.to_vec(),
            ..Request::default()
        });
        if self.remove_on_request {
            self.removed = true;
            self.note(now, Seen::Removed);
            return;
        }
        let found = self.credentials.iter().position(|c| {
            matches!(c.key, Key::P256(_))
                && c.handle == handle
                && sha256(&[c.rp_id.as_bytes()]).expose() == &app[..]
        });
        let Some(credential) = found else {
            return sw(self, 0x6A80, &[]);
        };
        let present = match control {
            0x08 => false,
            0x03 if self.no_presence => false,
            0x03 => {
                let since = *self.u2f_since.get_or_insert(now);
                if !touched(self.touch, now.saturating_sub(since)) {
                    return sw(self, 0x6985, &[]);
                }
                self.u2f_since = None;
                true
            }
            _ => return sw(self, 0x6985, &[]),
        };
        let (auth, signature) = self.sign(credential, &app, &challenge, present);
        // presence ‖ counter ‖ signature
        let mut body = auth[32..].to_vec();
        body.extend_from_slice(&signature);
        sw(self, 0x9000, &body);
    }

    fn read(&mut self, now: Duration) -> Result<Option<[u8; 64]>, Reason> {
        if self.removed {
            return Err(Reason::Missing);
        }
        if self.out.is_empty()
            && let Some(p) = self.pending.take()
        {
            let waited = now.saturating_sub(p.since);
            if touched(self.touch, waited) {
                let data = self.assertion(p.credential, &p.rp_hash, &p.client_data_hash, true);
                self.reply(now, p.cid, &data);
            } else if matches!(self.touch, Touch::TimesOut(t) if waited >= t) {
                self.reply(now, p.cid, &[USER_ACTION_TIMEOUT]);
            } else {
                let due = p
                    .keepalive_at
                    .is_none_or(|at| now.saturating_sub(at) >= Duration::from_millis(100));
                let cid = p.cid;
                self.pending = Some(Pending {
                    keepalive_at: if self.keepalive && due {
                        Some(now)
                    } else {
                        p.keepalive_at
                    },
                    ..p
                });
                if self.keepalive && due {
                    self.note(now, Seen::Keepalive);
                    self.queue(cid, ctaphid::KEEPALIVE, &[ctaphid::UPNEEDED]);
                }
            }
        }
        Ok(self.out.pop_front())
    }
}

impl Default for Authenticator {
    fn default() -> Self {
        Self::new()
    }
}

fn touched(touch: Touch, waited: Duration) -> bool {
    matches!(touch, Touch::After(t) if waited >= t)
}

/// The channels this device gives out are `CHANNELS + n`.
const CHANNELS: u32 = 0x0100_0000;
/// CTAPHID error codes (CTAP 2.1 section 11.2.9.1.6).
const ERR_INVALID_CMD: u8 = 0x01;
const ERR_INVALID_LEN: u8 = 0x03;
const ERR_INVALID_SEQ: u8 = 0x04;
const ERR_INVALID_CHANNEL: u8 = 0x0B;
/// CTAP2_ERR_USER_ACTION_TIMEOUT (CTAP 2.1 section 8.2).
const USER_ACTION_TIMEOUT: u8 = 0x2F;

/// `v` in CTAP2 canonical CBOR (CTAP 2.1 section 8): definite lengths,
/// shortest heads, each map's keys by major type, then length, then bytes.
fn canonical(v: &Value, out: &mut Vec<u8>) {
    let mut w = Writer(out);
    match v {
        Value::Uint(n) => w.head(0, usize::try_from(*n).unwrap_or(usize::MAX)),
        Value::Negative(n) => w.head(1, usize::try_from(*n).unwrap_or(usize::MAX)),
        Value::Bytes(b) => {
            w.bytes(b);
        }
        Value::Text(t) => {
            w.text(t);
        }
        Value::Array(items) => {
            w.array(items.len());
            for item in items {
                canonical(item, out);
            }
        }
        Value::Map(entries) => {
            w.map(entries.len());
            let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = entries
                .iter()
                .map(|(k, v)| {
                    let (mut key, mut value) = (Vec::new(), Vec::new());
                    canonical(k, &mut key);
                    canonical(v, &mut value);
                    (key, value)
                })
                .collect();
            pairs.sort_by(|(a, _), (b, _)| (a[0] >> 5, a.len(), a).cmp(&(b[0] >> 5, b.len(), b)));
            for (key, value) in pairs {
                out.extend_from_slice(&key);
                out.extend_from_slice(&value);
            }
        }
        Value::Bool(b) => {
            w.boolean(*b);
        }
        Value::Null => out.push(0xF6),
    }
}

enum Clock {
    /// Moves only when the bus sleeps or a read finds nothing.
    Fake(Duration),
    /// Real time, for tests where another thread acts during a wait.
    Real(Instant),
}

struct Inner {
    clock: Clock,
    devices: Vec<Authenticator>,
}

impl Inner {
    fn now(&self) -> Duration {
        match &self.clock {
            Clock::Fake(t) => *t,
            Clock::Real(start) => start.elapsed(),
        }
    }
}

/// The simulated bus: authenticators in bus order and one clock. Clones
/// share it.
#[derive(Clone)]
pub struct FidoSim(Arc<Mutex<Inner>>);

/// One authenticator of the bus, for a test to read or change; hold it
/// only within one statement while the bus is in use.
pub struct DevRef<'a>(MutexGuard<'a, Inner>, usize);

impl Deref for DevRef<'_> {
    type Target = Authenticator;
    fn deref(&self) -> &Authenticator {
        &self.0.devices[self.1]
    }
}

impl DerefMut for DevRef<'_> {
    fn deref_mut(&mut self) -> &mut Authenticator {
        &mut self.0.devices[self.1]
    }
}

impl FidoSim {
    /// A bus on a fake clock.
    #[must_use]
    pub fn with(devices: Vec<Authenticator>) -> FidoSim {
        FidoSim(Arc::new(Mutex::new(Inner {
            clock: Clock::Fake(Duration::ZERO),
            devices,
        })))
    }

    /// A bus on the real clock: a read that finds nothing waits for real.
    #[must_use]
    pub fn real_time(devices: Vec<Authenticator>) -> FidoSim {
        FidoSim(Arc::new(Mutex::new(Inner {
            clock: Clock::Real(Instant::now()),
            devices,
        })))
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Authenticator `i`.
    #[must_use]
    pub fn dev(&self, i: usize) -> DevRef<'_> {
        DevRef(self.inner(), i)
    }

    /// Takes authenticator `i` off the bus.
    pub fn pull_out(&self, i: usize) {
        let mut inner = self.inner();
        let now = inner.now();
        let d = &mut inner.devices[i];
        d.removed = true;
        d.note(now, Seen::Removed);
    }

    /// Sign requests received by all authenticators.
    #[must_use]
    pub fn requests(&self) -> usize {
        self.inner().devices.iter().map(|d| d.requests).sum()
    }
}

/// The sim speaks no challenge-response: there is never such a device.
pub enum NoFrames {}

impl Device for NoFrames {
    fn read(&mut self, _: &mut [u8; 8]) -> Result<(), Reason> {
        match *self {}
    }
    fn write(&mut self, _: &[u8; 8]) -> Result<(), Reason> {
        match *self {}
    }
}

impl FidoBus for FidoSim {
    type Fido = SimFido;

    fn open_fido(&self, info: &DeviceInfo) -> Result<SimFido, Reason> {
        let mut inner = self.inner();
        let index = usize::try_from(info.id).map_err(|_| Reason::Missing)?;
        let d = inner.devices.get_mut(index).ok_or(Reason::Missing)?;
        if d.removed {
            return Err(Reason::Missing);
        }
        d.opens += 1;
        if !d.fido {
            return Err(Reason::Failed);
        }
        Ok(SimFido {
            bus: self.clone(),
            index,
        })
    }
}

impl Bus for FidoSim {
    type Device = NoFrames;
    type Watch = ();

    fn list(&self) -> Result<Vec<DeviceInfo>, Reason> {
        Ok(self
            .inner()
            .devices
            .iter()
            .zip(0u64..)
            .filter(|(d, _)| !d.removed)
            .map(|(d, id)| DeviceInfo {
                id,
                vendor: d.vendor,
                product: d.product,
                fido: d.fido,
                keyboard: !d.fido,
            })
            .collect())
    }

    fn open(&self, _: &DeviceInfo, _: Interface) -> Result<NoFrames, Reason> {
        Err(Reason::Missing)
    }

    fn now(&self) -> Duration {
        self.inner().now()
    }

    fn sleep(&self, pause: Duration) {
        let mut inner = self.inner();
        match &mut inner.clock {
            Clock::Fake(t) => *t += pause,
            Clock::Real(_) => {
                drop(inner);
                std::thread::sleep(pause);
            }
        }
    }

    fn watch(&self, _: Box<dyn Fn(Change) + Send>) -> Result<(), Reason> {
        Ok(())
    }
}

/// An opened simulated FIDO interface.
pub struct SimFido {
    bus: FidoSim,
    index: usize,
}

impl FidoDevice for SimFido {
    fn write(&mut self, report: &[u8; 64]) -> Result<(), Reason> {
        let mut inner = self.bus.inner();
        let now = inner.now();
        let takes = inner.devices[self.index].write_takes;
        inner.devices[self.index].write(now, report)?;
        drop(inner);
        self.bus.sleep(takes);
        Ok(())
    }

    fn read(&mut self, report: &mut [u8; 64], wait: Duration) -> Result<bool, Reason> {
        let mut inner = self.bus.inner();
        let now = inner.now();
        if report.iter().any(|b| *b != 0) {
            inner.devices[self.index].dirty_reads += 1;
        }
        if let Some(packet) = inner.devices[self.index].read(now)? {
            *report = packet;
            return Ok(true);
        }
        drop(inner);
        // Nothing to read: the wait passes.
        self.bus.sleep(wait);
        Ok(false)
    }
}
