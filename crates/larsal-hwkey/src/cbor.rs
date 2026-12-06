//! The smallest canonical CBOR (RFC 8949) CTAP2 needs (E24-S3d): Larsal
//! writes the request of authenticatorGetAssertion and reads its reply. Not
//! crypto: encoding only.
//!
//! Writing: definite lengths, the shortest head (RFC 8949 section 4.2.1),
//! map keys in CTAP2's canonical order, which the caller gives.
//! Reading: one data item of definite length, any key order, nesting at most
//! [`MAX_DEPTH`] deep, at most [`MAX_REPLY`] bytes, nothing after it. Unsigned
//! and negative integers, byte and text strings, arrays, maps, `false`,
//! `true` and `null`. Anything else (indefinite lengths, tags, floats, other
//! simple values, a duplicate map key, text that is not UTF-8, a head that
//! is not the shortest) is refused.

/// The longest reply Larsal reads.
pub const MAX_REPLY: usize = 1_024;
/// The deepest nesting Larsal reads: a map in a map in a map in a map.
pub const MAX_DEPTH: usize = 4;

/// One data item as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Major type 0.
    Uint(u64),
    /// Major type 1: the value is `-1 - n`.
    Negative(u64),
    /// Major type 2.
    Bytes(Vec<u8>),
    /// Major type 3.
    Text(String),
    /// Major type 4.
    Array(Vec<Value>),
    /// Major type 5, in the order read.
    Map(Vec<(Value, Value)>),
    /// Simple value 20 or 21.
    Bool(bool),
    /// Simple value 22.
    Null,
}

impl Value {
    /// The value of map key `key` (an unsigned integer key).
    #[must_use]
    pub fn get(&self, key: u64) -> Option<&Value> {
        self.find(&Value::Uint(key))
    }

    /// The value of map key `key` (a text key).
    #[must_use]
    pub fn get_text(&self, key: &str) -> Option<&Value> {
        self.find(&Value::Text(key.to_owned()))
    }

    fn find(&self, key: &Value) -> Option<&Value> {
        match self {
            Value::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The bytes of a byte string.
    #[must_use]
    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }
}

/// Why a reply was refused. Holds no reply byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

/// Reads exactly one data item filling `bytes`.
///
/// # Errors
/// [`Refused`] for anything outside the subset above.
pub fn read(bytes: &[u8]) -> Result<Value, Refused> {
    if bytes.len() > MAX_REPLY {
        return Err(Refused);
    }
    let mut rest = bytes;
    let value = item(&mut rest, 0)?;
    if rest.is_empty() {
        Ok(value)
    } else {
        Err(Refused)
    }
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8], Refused> {
    let (head, tail) = rest.split_at_checked(n).ok_or(Refused)?;
    *rest = tail;
    Ok(head)
}

/// A head: major type and argument, refusing indefinite lengths and any head
/// longer than needed.
fn head(rest: &mut &[u8]) -> Result<(u8, u64), Refused> {
    let first = *take(rest, 1)?.first().ok_or(Refused)?;
    let (major, info) = (first >> 5, first & 0x1F);
    let (value, least) = match info {
        0..=23 => return Ok((major, u64::from(info))),
        24 => (u64::from(*take(rest, 1)?.first().ok_or(Refused)?), 24),
        25 => (
            u64::from(u16::from_be_bytes(
                take(rest, 2)?.try_into().map_err(|_| Refused)?,
            )),
            0x100,
        ),
        26 => (
            u64::from(u32::from_be_bytes(
                take(rest, 4)?.try_into().map_err(|_| Refused)?,
            )),
            0x1_0000,
        ),
        27 => (
            u64::from_be_bytes(take(rest, 8)?.try_into().map_err(|_| Refused)?),
            0x1_0000_0000,
        ),
        _ => return Err(Refused),
    };
    if value < least {
        return Err(Refused);
    }
    Ok((major, value))
}

fn item(rest: &mut &[u8], depth: usize) -> Result<Value, Refused> {
    let (major, arg) = head(rest)?;
    let len = || usize::try_from(arg).map_err(|_| Refused);
    Ok(match major {
        0 => Value::Uint(arg),
        1 => Value::Negative(arg),
        2 => Value::Bytes(take(rest, len()?)?.to_vec()),
        3 => Value::Text(String::from_utf8(take(rest, len()?)?.to_vec()).map_err(|_| Refused)?),
        4 | 5 => {
            if depth >= MAX_DEPTH {
                return Err(Refused);
            }
            let n = len()?;
            // Each item is at least one byte: a count past what is left is
            // refused before anything is kept.
            if n > rest.len() {
                return Err(Refused);
            }
            if major == 4 {
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(item(rest, depth + 1)?);
                }
                Value::Array(items)
            } else {
                let mut entries: Vec<(Value, Value)> = Vec::with_capacity(n);
                for _ in 0..n {
                    let key = item(rest, depth + 1)?;
                    if entries.iter().any(|(k, _)| *k == key) {
                        return Err(Refused);
                    }
                    let value = item(rest, depth + 1)?;
                    entries.push((key, value));
                }
                Value::Map(entries)
            }
        }
        7 => match arg {
            20 => Value::Bool(false),
            21 => Value::Bool(true),
            22 => Value::Null,
            _ => return Err(Refused),
        },
        _ => return Err(Refused),
    })
}

/// Writes canonical CBOR into a buffer the caller sized: every head is the
/// shortest one; map keys go in the order the caller writes them, which
/// must be CTAP2's canonical order (shorter keys first, then bytewise).
pub struct Writer<'a>(pub &'a mut Vec<u8>);

impl Writer<'_> {
    pub(crate) fn head(&mut self, major: u8, arg: usize) {
        let m = major << 5;
        let arg = arg as u64;
        if arg < 24 {
            self.0.push(m | arg as u8);
        } else if arg <= 0xFF {
            self.0.extend_from_slice(&[m | 24, arg as u8]);
        } else if arg <= 0xFFFF {
            self.0.push(m | 25);
            self.0.extend_from_slice(&(arg as u16).to_be_bytes());
        } else if arg <= 0xFFFF_FFFF {
            self.0.push(m | 26);
            self.0.extend_from_slice(&(arg as u32).to_be_bytes());
        } else {
            self.0.push(m | 27);
            self.0.extend_from_slice(&arg.to_be_bytes());
        }
    }

    /// An unsigned integer.
    pub fn uint(&mut self, n: usize) -> &mut Self {
        self.head(0, n);
        self
    }

    /// A byte string.
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.head(2, b.len());
        self.0.extend_from_slice(b);
        self
    }

    /// A text string.
    pub fn text(&mut self, t: &str) -> &mut Self {
        self.head(3, t.len());
        self.0.extend_from_slice(t.as_bytes());
        self
    }

    /// An array of `n` items; the items follow.
    pub fn array(&mut self, n: usize) -> &mut Self {
        self.head(4, n);
        self
    }

    /// A map of `n` pairs; the pairs follow, keys in canonical order.
    pub fn map(&mut self, n: usize) -> &mut Self {
        self.head(5, n);
        self
    }

    /// `true` or `false`.
    pub fn boolean(&mut self, b: bool) -> &mut Self {
        self.0.push(if b { 0xF5 } else { 0xF4 });
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8949 appendix A's examples Larsal reads, and the shortest-head
    /// rule.
    #[test]
    fn e24_s3d_cbor_reads_rfc8949_examples() {
        assert_eq!(read(&hex("00")), Ok(Value::Uint(0)));
        assert_eq!(read(&hex("1903e8")), Ok(Value::Uint(1000)));
        assert_eq!(read(&hex("1bffffffffffffffff")), Ok(Value::Uint(u64::MAX)));
        assert_eq!(read(&hex("3863")), Ok(Value::Negative(99)));
        assert_eq!(read(&hex("4401020304")), Ok(Value::Bytes(vec![1, 2, 3, 4])));
        assert_eq!(read(&hex("6449455446")), Ok(Value::Text("IETF".into())));
        assert_eq!(read(&hex("f5")), Ok(Value::Bool(true)));
        assert_eq!(read(&hex("f6")), Ok(Value::Null));
        let m = read(&hex("a201020304")).unwrap();
        assert_eq!(m.get(1), Some(&Value::Uint(2)));
        assert_eq!(m.get(3), Some(&Value::Uint(4)));
        // Any key order is read.
        let m = read(&hex("a203040102")).unwrap();
        assert_eq!(m.get(1), Some(&Value::Uint(2)));
    }

    #[test]
    fn e24_s3d_cbor_refuses_what_is_outside_the_subset() {
        for bad in [
            "",                   // nothing
            "1817",               // 23 in a longer head
            "5f42010243030405ff", // indefinite bytes
            "9fff",               // indefinite array
            "825f00",             // indefinite bytes as an array's first item
            "1c",                 // reserved additional information
            "c11a514b67b0",       // a tag
            "f97c00",             // a float
            "f7",                 // undefined
            "a201020103",         // duplicate key 1
            "62c328",             // text that is not UTF-8
            "0000",               // something after the item
            "45010203",           // a string past the end
            "9a7fffffff",         // a count past the end
            "8181818181818100",   // five levels deep
        ] {
            assert_eq!(read(&hex(bad)), Err(Refused), "{bad}");
        }
        assert_eq!(read(&vec![0x40; MAX_REPLY + 1]), Err(Refused));
        // Four levels are read.
        assert!(read(&hex("8181818100")).is_ok());
    }

    #[test]
    fn e24_s3d_cbor_writes_the_shortest_heads() {
        let mut out = Vec::new();
        Writer(&mut out)
            .uint(23)
            .uint(24)
            .uint(256)
            .bytes(&[0xAA; 2])
            .text("up")
            .boolean(true)
            .map(1)
            .array(2);
        assert_eq!(out, hex("17181819010042aaaa627570f5a182"));
    }
}
