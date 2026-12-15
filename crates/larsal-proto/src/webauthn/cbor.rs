//! The CBOR (RFC 8949) WebAuthn Level 3 writes, in its one form: CTAP2's
//! canonical form, which section 2.4 says every authenticator and browser
//! must write and a reader should insist on. Definite lengths, the shortest
//! head, no tag, the keys of a map in order and each once. Encoding only, not
//! crypto.
//!
//! Every method reads from the front of untrusted bytes and is `None` for
//! anything else: it never panics and allocates nothing, so a length in a
//! head is only ever compared with the bytes that are there.

use crate::limits::MAX_CBOR_DEPTH;

/// The bytes not read yet.
pub(super) struct Cbor<'a>(pub(super) &'a [u8]);

impl<'a> Cbor<'a> {
    /// The next `n` bytes as they are.
    pub(super) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(taken)
    }

    /// The next `N` bytes as they are.
    pub(super) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    /// One head (RFC 8949 section 3): the major type and its argument, in
    /// the shortest form. An indefinite length and the reserved forms are
    /// `None`.
    fn head(&mut self) -> Option<(u8, u64)> {
        let [first] = self.array()?;
        let (major, info) = (first >> 5, first & 0x1f);
        // The bytes of the argument, and the least one that needs so many.
        let (n, least) = match info {
            0..=23 => return Some((major, u64::from(info))),
            24 => (1, 24),
            25 => (2, 1 << 8),
            26 => (4, 1 << 16),
            27 => (8, 1 << 32),
            _ => return None,
        };
        let bytes = self.take(n)?;
        let argument = bytes.iter().fold(0, |a, b| (a << 8) | u64::from(*b));
        // Major type 7 holds a float as it was written, or a simple value,
        // which has a byte of its own from 32 on (section 3.3).
        let shortest = match major {
            7 => n > 1 || argument >= 32,
            _ => argument >= least,
        };
        shortest.then_some((major, argument))
    }

    /// The argument of the next head, which must have the major type `major`.
    fn argument(&mut self, major: u8) -> Option<usize> {
        let (found, argument) = self.head()?;
        usize::try_from(argument).ok().filter(|_| found == major)
    }

    /// An integer: unsigned, or negative, which is written as -1 - n.
    pub(super) fn int(&mut self) -> Option<i128> {
        match self.head()? {
            (0, n) => Some(i128::from(n)),
            (1, n) => Some(!i128::from(n)),
            _ => None,
        }
    }

    /// A byte string.
    pub(super) fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.argument(2)?;
        self.take(len)
    }

    /// A text string.
    pub(super) fn text(&mut self) -> Option<&'a str> {
        let len = self.argument(3)?;
        std::str::from_utf8(self.take(len)?).ok()
    }

    /// The head of a map: how many pairs follow.
    pub(super) fn map(&mut self) -> Option<usize> {
        self.argument(5)
    }

    /// Reads past a map of any keys and values (an authenticator's extension
    /// outputs): its form is checked, what it says is not used.
    pub(super) fn skip_map(&mut self) -> Option<()> {
        let major = self.0.first()? >> 5;
        (major == 5).then(|| self.skip(MAX_CBOR_DEPTH))?
    }

    /// Reads past one item of any type with everything in it; arrays and
    /// maps nest at most `depth` levels deep.
    // ponytail: recursive, bounded by MAX_CBOR_DEPTH.
    fn skip(&mut self, depth: usize) -> Option<()> {
        let (major, argument) = self.head()?;
        let len = usize::try_from(argument).ok();
        match major {
            0 | 1 | 7 => {}
            2 => drop(self.take(len?)?),
            3 => drop(std::str::from_utf8(self.take(len?)?).ok()?),
            4 => {
                let inner = depth.checked_sub(1)?;
                for _ in 0..len? {
                    self.skip(inner)?;
                }
            }
            5 => {
                let inner = depth.checked_sub(1)?;
                let mut last = None;
                for _ in 0..len? {
                    let rest = self.0;
                    self.skip(inner)?;
                    let key = rest.get(..rest.len().checked_sub(self.0.len())?)?;
                    // CTAP2's order: the major type, then the shorter key,
                    // then byte by byte; an equal key is a second one.
                    let order = Some((key.first()? >> 5, key.len(), key));
                    if last >= order {
                        return None;
                    }
                    last = order;
                    self.skip(inner)?;
                }
            }
            _ => return None,
        }
        Some(())
    }
}
