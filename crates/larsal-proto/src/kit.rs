//! The Recovery Kit's text (SYN-06.7; E17-S1, moved here from larsal-sync by
//! E20-S7): the Mac writes and reads it, the web vault reads it with the
//! same reader. With it the server address and the certificate fingerprint
//! as the kit holds them (SYN-01.2).
//!
//! The secret is base32 (RFC 4648 section 6) in upper case, without
//! padding, 52 characters in 13 groups of 4; it is read case-blind, with
//! hyphens and spaces ignored, and only in its one canonical form (the last
//! character's 4 unused bits are zero). `S_acct` is only in `SecretBytes`
//! and the text only in a `SecretString`, both wiped on drop; a refusal
//! gives no detail.

use crate::messages::AccountId;
use crate::{base32, signin};
use larsal_crypto::secret::{SecretBytes, SecretString};

/// `S_acct`'s bytes.
pub const SECRET: usize = 32;
/// `S_acct` in the kit: 52 characters, 12 hyphens.
const SECRET_TEXT: usize = 64;

/// What a kit's text holds (SYN-06.7), from [`read`].
pub struct Kit<'a> {
    /// The `Server:` value as the kit has it.
    pub server: &'a str,
    /// The server's address from it, `https://<host>:<port>`.
    pub address: String,
    /// The server certificate's SHA-256.
    pub pin: [u8; 32],
    /// The account's id.
    pub account: AccountId,
    /// `S_acct`.
    pub secret: SecretBytes,
}

/// The kit's text, built in one buffer of its final size, so it never moves
/// and leaves no unwiped copy:
///
/// ```text
/// Larsal Recovery Kit
/// Format: 1
/// Server: https://127.0.0.1:8443
/// Fingerprint: <64 hex digits in 8 groups of 8>
/// Account: <32 hex digits>
/// Secret: <52 base32 characters in 13 groups of 4>
/// ```
#[must_use]
pub fn text(
    address: &str,
    pin: &[u8; 32],
    account: &AccountId,
    secret: &SecretBytes,
) -> SecretString {
    let head = format!(
        "Larsal Recovery Kit\nFormat: 1\nServer: {address}\nFingerprint: {}\nAccount: {account}\nSecret: ",
        printed(pin),
    );
    let mut text = String::with_capacity(head.len().saturating_add(SECRET_TEXT + 1));
    text.push_str(&head);
    base32::push(&mut text, secret.expose(), true);
    text.push('\n');
    SecretString::new(text)
}

/// Reads a kit's text as a user types it: labels and base32 in either case,
/// hyphens and spaces in the secret ignored, lines without a known label
/// (the title) skipped. Each of the five lines must be there once; `None`
/// for anything else.
#[must_use]
pub fn read(text: &str) -> Option<Kit<'_>> {
    let mut fields: [Option<&str>; 5] = [None; 5];
    for line in text.lines() {
        let Some((label, value)) = line.split_once(':') else {
            continue;
        };
        let at = ["format", "server", "fingerprint", "account", "secret"]
            .iter()
            .position(|l| label.trim().eq_ignore_ascii_case(l));
        if let Some(slot) = at.and_then(|i| fields.get_mut(i)) {
            if slot.is_some() {
                return None;
            }
            *slot = Some(value.trim());
        }
    }
    let [format, server, fingerprint, account, secret] = fields;
    if format? != "1" {
        return None;
    }
    let server = server?;
    let (address, _) = parse_address(server)?;
    Some(Kit {
        server,
        address,
        pin: read_printed(fingerprint?)?,
        account: account
            .filter(|a| a.len() == 32 && a.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|a| AccountId::parse(&a.to_ascii_lowercase()))?,
        secret: base32::read(secret?, SECRET)?,
    })
}

/// `address` as `(base URL, origin)`: `https://`, a host of letters,
/// digits, dots and dashes (an IPv4 address included), an optional port
/// (443 when left out) and an optional `/`. The origin is SYN-04.4's, with
/// the port always written.
#[must_use]
pub fn parse_address(address: &str) -> Option<(String, String)> {
    let rest = address.strip_prefix("https://")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port) = match rest.rsplit_once(':') {
        Some((host, port)) => {
            let digits = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
            (host, digits.then(|| port.parse::<u16>().ok()).flatten()?)
        }
        None => (rest, 443),
    };
    let ok = |b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'-';
    if host.is_empty() || host.len() > 253 || !host.bytes().all(ok) || port == 0 {
        return None;
    }
    let host = host.to_ascii_lowercase();
    Some((
        format!("https://{host}:{port}"),
        signin::origin(&host, port),
    ))
}

/// SYN-01.2's printed form: 64 uppercase hex digits in 8 groups of 8.
#[must_use]
pub fn printed(pin: &[u8; 32]) -> String {
    let hex: Vec<String> = pin.iter().map(|b| format!("{b:02X}")).collect();
    hex.chunks(4)
        .map(<[String]>::concat)
        .collect::<Vec<_>>()
        .join(" ")
}

/// [`printed`] read back, spaces ignored and either case taken.
#[must_use]
pub fn read_printed(text: &str) -> Option<[u8; 32]> {
    let digits = || text.bytes().filter(|b| *b != b' ');
    if digits().count() != 64 || !digits().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let hex: Vec<u8> = digits().collect();
    let mut pin = [0u8; 32];
    for (byte, pair) in pin.iter_mut().zip(hex.chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(pin)
}

#[cfg(test)]
mod tests;
