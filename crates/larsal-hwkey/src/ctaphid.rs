//! CTAPHID packets (CTAP 2.1 section 11.2, E24-S3d): 64-byte reports, an
//! initialization packet with the command and the length, then continuation
//! packets numbered 0 to 127. Pure: building and reassembling only; the
//! FIDO client sends and reads them. Packets that may carry the key handle
//! are built in [`SecretBytes`].

use larsal_crypto::secret::SecretBytes;

/// The size of every report.
pub const PACKET: usize = 64;
/// The broadcast channel, for INIT.
pub const BROADCAST: u32 = 0xFFFF_FFFF;
/// CTAPHID_MSG: a CTAP1 (U2F) APDU.
pub const MSG: u8 = 0x03;
/// CTAPHID_INIT.
pub const INIT: u8 = 0x06;
/// CTAPHID_CBOR: a CTAP2 command.
pub const CBOR: u8 = 0x10;
/// CTAPHID_CANCEL.
pub const CANCEL: u8 = 0x11;
/// CTAPHID_KEEPALIVE: one status byte.
pub const KEEPALIVE: u8 = 0x3B;
/// CTAPHID_ERROR: one error code.
pub const ERROR: u8 = 0x3F;
/// KEEPALIVE status: the authenticator waits for the user's presence.
pub const UPNEEDED: u8 = 0x02;
/// INIT capability: the device speaks CTAP2 (CTAPHID_CBOR).
pub const CAPABILITY_CBOR: u8 = 0x04;
/// The longest reply Larsal reassembles: a status byte and at most 1,024
/// bytes of CBOR.
pub const MAX_MESSAGE: usize = 1 + crate::cbor::MAX_REPLY;

const INIT_DATA: usize = PACKET - 7;
const CONT_DATA: usize = PACKET - 5;
/// The most a CTAPHID message can carry: one INIT and 128 continuation packets.
pub(crate) const MAX_SENT: usize = INIT_DATA + 128 * CONT_DATA;

/// The packets of one message on channel `cid`, each 64 bytes in
/// [`SecretBytes`]; `None` when `data` is longer than CTAPHID can carry.
#[must_use]
pub fn packets(cid: u32, command: u8, data: &[u8]) -> Option<Vec<SecretBytes>> {
    if data.len() > MAX_SENT {
        return None;
    }
    let len = u16::try_from(data.len()).ok()?;
    let (first, rest) = data.split_at(data.len().min(INIT_DATA));
    let mut out = Vec::new();
    let mut p = SecretBytes::zeroed(PACKET);
    let b = p.expose_mut();
    b[..4].copy_from_slice(&cid.to_be_bytes());
    b[4] = 0x80 | command;
    b[5..7].copy_from_slice(&len.to_be_bytes());
    b[7..7 + first.len()].copy_from_slice(first);
    out.push(p);
    for (seq, part) in (0u8..).zip(rest.chunks(CONT_DATA)) {
        let mut p = SecretBytes::zeroed(PACKET);
        let b = p.expose_mut();
        b[..4].copy_from_slice(&cid.to_be_bytes());
        b[4] = seq;
        b[5..5 + part.len()].copy_from_slice(part);
        out.push(p);
    }
    Some(out)
}

/// What one received packet meant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Another channel's packet, or a stray continuation: not ours.
    Ignored,
    /// More packets are needed.
    More,
    /// A KEEPALIVE with its status byte.
    Keepalive(u8),
    /// A CTAPHID_ERROR with its code.
    Error(u8),
    /// A whole message: its command, and its data.
    Done(u8),
    /// A packet that breaks the rules (a wrong sequence number, a length
    /// past [`MAX_MESSAGE`], an INIT in the middle of a message).
    Broken,
}

/// Reassembles one reply on one channel into secret memory.
pub struct Assembly {
    cid: u32,
    command: u8,
    need: usize,
    next: u8,
    started: bool,
    data: SecretBytes,
}

impl Assembly {
    /// Waits for a reply on channel `cid`.
    #[must_use]
    pub fn new(cid: u32) -> Assembly {
        Assembly {
            cid,
            command: 0,
            need: 0,
            next: 0,
            started: false,
            data: SecretBytes::zeroed(0),
        }
    }

    /// The data of a [`Step::Done`] message.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        self.data.expose()
    }

    /// Takes one 64-byte packet.
    pub fn feed(&mut self, packet: &[u8; PACKET]) -> Step {
        let (cid, rest) = packet.split_at(4);
        if cid != self.cid.to_be_bytes() {
            return Step::Ignored;
        }
        let (kind, rest) = (rest[0], &rest[1..]);
        if kind & 0x80 != 0 {
            if self.started {
                return Step::Broken;
            }
            let command = kind & 0x7F;
            let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
            let body = &rest[2..];
            match command {
                KEEPALIVE => return Step::Keepalive(body[0]),
                ERROR => return Step::Error(body[0]),
                _ => {}
            }
            if len > MAX_MESSAGE {
                return Step::Broken;
            }
            let mut data = SecretBytes::zeroed(len);
            let here = len.min(body.len());
            data.expose_mut()[..here].copy_from_slice(&body[..here]);
            self.data = data;
            self.command = command;
            self.need = len - here;
            self.next = 0;
            self.started = true;
        } else {
            if !self.started {
                return Step::Ignored;
            }
            if kind != self.next {
                return Step::Broken;
            }
            let have = self.data.len() - self.need;
            let here = self.need.min(rest.len());
            self.data.expose_mut()[have..have + here].copy_from_slice(&rest[..here]);
            self.need -= here;
            self.next = self.next.wrapping_add(1);
        }
        if self.need == 0 {
            self.started = false;
            Step::Done(self.command)
        } else {
            Step::More
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arr(p: &SecretBytes) -> [u8; PACKET] {
        p.expose().try_into().unwrap()
    }

    #[test]
    fn e24_s3d_ctaphid_packets_round_trip() {
        for len in [0, 1, 57, 58, 116, 117, 500, MAX_MESSAGE] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let ps = packets(0x0102_0304, CBOR, &data).unwrap();
            assert_eq!(ps.len(), 1 + len.saturating_sub(57).div_ceil(59));
            let mut a = Assembly::new(0x0102_0304);
            let mut last = Step::More;
            for p in &ps {
                last = a.feed(&arr(p));
            }
            assert_eq!(last, Step::Done(CBOR), "{len}");
            assert_eq!(a.data(), &data[..]);
        }
        assert!(packets(1, CBOR, &vec![0; MAX_SENT + 1]).is_none());
    }

    #[test]
    fn e24_s3d_ctaphid_refuses_broken_sequences() {
        let data = vec![7u8; 200];
        let ps = packets(9, CBOR, &data).unwrap();
        // Another channel is ignored.
        assert_eq!(Assembly::new(8).feed(&arr(&ps[0])), Step::Ignored);
        // A skipped continuation breaks the message.
        let mut a = Assembly::new(9);
        assert_eq!(a.feed(&arr(&ps[0])), Step::More);
        assert_eq!(a.feed(&arr(&ps[2])), Step::Broken);
        // An INIT in the middle breaks it.
        let mut a = Assembly::new(9);
        a.feed(&arr(&ps[0]));
        assert_eq!(a.feed(&arr(&ps[0])), Step::Broken);
        // A length past the bound is refused before anything is kept.
        let mut p = arr(&ps[0]);
        p[5..7].copy_from_slice(&u16::try_from(MAX_MESSAGE + 1).unwrap().to_be_bytes());
        assert_eq!(Assembly::new(9).feed(&p), Step::Broken);
        // KEEPALIVE and ERROR.
        let k = packets(9, KEEPALIVE, &[UPNEEDED]).unwrap();
        assert_eq!(Assembly::new(9).feed(&arr(&k[0])), Step::Keepalive(2));
        let e = packets(9, ERROR, &[0x06]).unwrap();
        assert_eq!(Assembly::new(9).feed(&arr(&e[0])), Step::Error(6));
    }
}
