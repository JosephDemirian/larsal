//! What a sign request is for (E24-S3b: INT-06.E24.12, INT-06.E24.13;
//! RFC 4252 section 7, OpenSSH PROTOCOL.agent and PROTOCOL.sshsig).
//!
//! The whole payload is parsed before a purpose is named, and the key and
//! flags it names must be the request's own: a caller's words never raise a
//! purpose. A sign-in is checked SSH authentication only on a connection
//! whose last checked session binding is that very session; on an unbound
//! connection it is unknown.

use crate::agent::take_string;
use larsal_crypto::ssh::{RSA_SHA2_256, RSA_SHA2_512};

/// The most session bindings one connection keeps (INT-06.E24.13); one more
/// is refused.
pub(crate) const MAX_BINDINGS: usize = 16;

/// The remembered scope of a grant (INT-06.E24.12). Unknown use has none:
/// it is never remembered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// A checked SSH sign-in.
    Ssh,
    /// A git SSHSIG signature (namespace `git`).
    Git,
}

/// What a request is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// An RFC 4252 `publickey` sign-in for this key, to the session of the
    /// connection's last checked binding (`host_key` is that binding's).
    Ssh { host_key: Vec<u8> },
    /// An SSHSIG with namespace `git`: the hash name and the digest of the
    /// signed message, shown on the question.
    Git { hash: &'static str, digest: Vec<u8> },
    /// Anything else, an SSHSIG of another namespace, or a sign-in on an
    /// unbound connection.
    Unknown,
}

impl Purpose {
    pub(crate) fn scope(&self) -> Option<Scope> {
        match self {
            Self::Ssh { .. } => Some(Scope::Ssh),
            Self::Git { .. } => Some(Scope::Git),
            Self::Unknown => None,
        }
    }
}

/// One checked `session-bind@openssh.com` (OpenSSH PROTOCOL.agent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Binding {
    pub(crate) host_key: Vec<u8>,
    pub(crate) session: Vec<u8>,
    pub(crate) forwarded: bool,
}

/// Why a binding is refused, or that it is a repeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bound {
    /// Recorded.
    Added,
    /// The same session, host key and flag again: success, not recorded twice.
    Repeat,
    /// Refused; the chain is unchanged.
    Refused,
}

/// Adds a binding whose signature already checked to `chain`, by
/// OpenSSH's rules: the same session again must name the same host key and
/// flag; after a binding for authentication (not forwarding) no new session
/// may be bound; at most [`MAX_BINDINGS`].
pub(crate) fn add_binding(chain: &mut Vec<Binding>, new: Binding) -> Bound {
    if let Some(old) = chain.iter().find(|b| b.session == new.session) {
        return if *old == new {
            Bound::Repeat
        } else {
            Bound::Refused
        };
    }
    if chain.last().is_some_and(|b| !b.forwarded) || chain.len() >= MAX_BINDINGS {
        return Bound::Refused;
    }
    chain.push(new);
    Bound::Added
}

/// The purpose of signing `data` with the key `key_blob` (its type is
/// `key_type`) and `flags`, on a connection with `chain`. `Err(())` when the
/// request is a sign-in that the connection's bindings contradict (another
/// session, another host key, or a last binding that is for forwarding):
/// it is refused without a question.
pub(crate) fn purpose_of(
    data: &[u8],
    key_blob: &[u8],
    key_type: &str,
    flags: u32,
    chain: &[Binding],
) -> Result<Purpose, ()> {
    if let Some(login) = sign_in(data, key_blob, key_type, flags) {
        let Some(last) = chain.last() else {
            return Ok(Purpose::Unknown);
        };
        let host_ok = login.host_key.is_none_or(|k| k == last.host_key);
        if last.forwarded || login.session != last.session || !host_ok {
            return Err(());
        }
        return Ok(Purpose::Ssh {
            host_key: last.host_key.clone(),
        });
    }
    if let Some((namespace, hash, digest)) = sshsig(data)
        && namespace == b"git"
    {
        return Ok(Purpose::Git { hash, digest });
    }
    Ok(Purpose::Unknown)
}

struct Login<'a> {
    session: &'a [u8],
    host_key: Option<&'a [u8]>,
}

/// RFC 4252 section 7: `string` session id, `byte` 50, `string` user,
/// `string` service, `string` "publickey" (or OpenSSH's host-bound form,
/// with the server's host key after the key), `boolean` TRUE, `string`
/// algorithm, `string` key, and nothing after. The key must be the
/// request's own and the algorithm the one this key signs with these flags.
fn sign_in<'a>(data: &'a [u8], key_blob: &[u8], key_type: &str, flags: u32) -> Option<Login<'a>> {
    const USERAUTH_REQUEST: u8 = 50;
    let mut rest = data;
    let session = take_string(&mut rest)?;
    let (&kind, tail) = rest.split_first()?;
    rest = tail;
    let _user = take_string(&mut rest)?;
    let service = take_string(&mut rest)?;
    let method = take_string(&mut rest)?;
    let (&with_signature, tail) = rest.split_first()?;
    rest = tail;
    let algorithm = take_string(&mut rest)?;
    let key = take_string(&mut rest)?;
    let host_key = match method {
        b"publickey" => None,
        b"publickey-hostbound-v00@openssh.com" => Some(take_string(&mut rest)?),
        _ => return None,
    };
    let algorithm_ok = match (key_type, flags) {
        ("ssh-rsa", RSA_SHA2_256) => algorithm == b"rsa-sha2-256",
        ("ssh-rsa", RSA_SHA2_512) => algorithm == b"rsa-sha2-512",
        ("ssh-rsa", _) => false,
        (_, 0) => algorithm == key_type.as_bytes(),
        _ => false,
    };
    (kind == USERAUTH_REQUEST
        && with_signature == 1
        && service == b"ssh-connection"
        && !session.is_empty()
        && key == key_blob
        && algorithm_ok
        && rest.is_empty())
    .then_some(Login { session, host_key })
}

/// PROTOCOL.sshsig's signed data: `byte[6]` "SSHSIG", `string` namespace,
/// `string` reserved (empty), `string` hash algorithm (`sha256` or
/// `sha512`), `string` the message's hash at that algorithm's length, and
/// nothing after.
fn sshsig(data: &[u8]) -> Option<(&[u8], &'static str, Vec<u8>)> {
    let mut rest = data.strip_prefix(b"SSHSIG")?;
    let namespace = take_string(&mut rest)?;
    let reserved = take_string(&mut rest)?;
    let hash = take_string(&mut rest)?;
    let digest = take_string(&mut rest)?;
    let (name, len) = match hash {
        b"sha256" => ("SHA-256", 32),
        b"sha512" => ("SHA-512", 64),
        _ => return None,
    };
    (!namespace.is_empty() && reserved.is_empty() && digest.len() == len && rest.is_empty())
        .then(|| (namespace, name, digest.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::put_string;

    const KEY: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn login(session: &[u8], key: &[u8], alg: &[u8], host: Option<&[u8]>) -> Vec<u8> {
        let mut d = Vec::new();
        put_string(&mut d, session);
        d.push(50);
        put_string(&mut d, b"demo");
        put_string(&mut d, b"ssh-connection");
        put_string(
            &mut d,
            if host.is_some() {
                b"publickey-hostbound-v00@openssh.com"
            } else {
                b"publickey"
            },
        );
        d.push(1);
        put_string(&mut d, alg);
        put_string(&mut d, key);
        if let Some(h) = host {
            put_string(&mut d, h);
        }
        d
    }

    fn sig(namespace: &[u8], hash: &[u8], len: usize) -> Vec<u8> {
        let mut d = b"SSHSIG".to_vec();
        put_string(&mut d, namespace);
        put_string(&mut d, b"");
        put_string(&mut d, hash);
        put_string(&mut d, &vec![7u8; len]);
        d
    }

    fn bound(session: &[u8], forwarded: bool) -> Binding {
        Binding {
            host_key: b"host".to_vec(),
            session: session.to_vec(),
            forwarded,
        }
    }

    /// E24-S12: a sign-in to the bound session is checked SSH; the same
    /// sign-in unbound is unknown; another session, another host key or a
    /// last binding for forwarding is refused; a wrong key, algorithm,
    /// flag, service or a trailing byte is not a sign-in at all.
    #[test]
    fn e24_s12_a_sign_in_is_ssh_only_when_whole_and_bound() {
        let chain = [bound(b"sid", false)];
        let ok = login(b"sid", KEY, b"ssh-ed25519", None);
        assert!(matches!(
            purpose_of(&ok, KEY, "ssh-ed25519", 0, &chain),
            Ok(Purpose::Ssh { .. })
        ));
        assert_eq!(
            purpose_of(&ok, KEY, "ssh-ed25519", 0, &[]),
            Ok(Purpose::Unknown)
        );
        let hb = login(b"sid", KEY, b"ssh-ed25519", Some(b"host"));
        assert!(
            purpose_of(&hb, KEY, "ssh-ed25519", 0, &chain).is_ok_and(|p| p != Purpose::Unknown)
        );
        let other_host = login(b"sid", KEY, b"ssh-ed25519", Some(b"evil"));
        assert_eq!(
            purpose_of(&other_host, KEY, "ssh-ed25519", 0, &chain),
            Err(())
        );
        let other_session = login(b"old", KEY, b"ssh-ed25519", None);
        assert_eq!(
            purpose_of(&other_session, KEY, "ssh-ed25519", 0, &chain),
            Err(())
        );
        let fwd_last = [bound(b"sid", true)];
        assert_eq!(purpose_of(&ok, KEY, "ssh-ed25519", 0, &fwd_last), Err(()));
        let mut trailing = ok.clone();
        trailing.push(0);
        let wrong_key = login(b"sid", b"other", b"ssh-ed25519", None);
        let wrong_alg = login(b"sid", KEY, b"ecdsa-sha2-nistp256", None);
        for not_login in [trailing, wrong_key, wrong_alg] {
            assert_eq!(
                purpose_of(&not_login, KEY, "ssh-ed25519", 0, &chain),
                Ok(Purpose::Unknown)
            );
        }
        // A flag on a key that is not RSA, and RSA's algorithm and flag.
        assert_eq!(
            purpose_of(&ok, KEY, "ssh-ed25519", 2, &chain),
            Ok(Purpose::Unknown)
        );
        let rsa = login(b"sid", KEY, b"rsa-sha2-512", None);
        assert!(matches!(
            purpose_of(&rsa, KEY, "ssh-rsa", RSA_SHA2_512, &chain),
            Ok(Purpose::Ssh { .. })
        ));
        assert_eq!(
            purpose_of(&rsa, KEY, "ssh-rsa", RSA_SHA2_256, &chain),
            Ok(Purpose::Unknown)
        );
        let sha1 = login(b"sid", KEY, b"ssh-rsa", None);
        assert_eq!(
            purpose_of(&sha1, KEY, "ssh-rsa", 0, &chain),
            Ok(Purpose::Unknown)
        );
    }

    /// E24-S12: SSHSIG with namespace git and a whole, well-formed body is
    /// Git; another namespace, a bad hash name or length, reserved data or
    /// a trailing byte is unknown.
    #[test]
    fn e24_s12_git_is_a_whole_sshsig_in_namespace_git() {
        assert!(matches!(
            purpose_of(&sig(b"git", b"sha512", 64), KEY, "ssh-ed25519", 0, &[]),
            Ok(Purpose::Git {
                hash: "SHA-512",
                ..
            })
        ));
        assert!(matches!(
            purpose_of(&sig(b"git", b"sha256", 32), KEY, "ssh-ed25519", 0, &[]),
            Ok(Purpose::Git {
                hash: "SHA-256",
                ..
            })
        ));
        let mut trailing = sig(b"git", b"sha512", 64);
        trailing.push(1);
        for other in [
            sig(b"file", b"sha512", 64),
            sig(b"git", b"sha1", 20),
            sig(b"git", b"sha512", 32),
            sig(b"gitx", b"sha512", 64),
            trailing,
        ] {
            assert_eq!(
                purpose_of(&other, KEY, "ssh-ed25519", 0, &[]),
                Ok(Purpose::Unknown)
            );
        }
    }

    /// E24-S13: the chain keeps OpenSSH's rules: a repeat is success and not
    /// kept twice; the same session with another key or flag is refused;
    /// nothing binds after a binding for authentication; at most 16.
    #[test]
    fn e24_s13_bindings_follow_the_chain_rules() {
        let mut chain = Vec::new();
        assert_eq!(add_binding(&mut chain, bound(b"one", true)), Bound::Added);
        assert_eq!(add_binding(&mut chain, bound(b"one", true)), Bound::Repeat);
        assert_eq!(
            add_binding(&mut chain, bound(b"one", false)),
            Bound::Refused
        );
        assert_eq!(add_binding(&mut chain, bound(b"two", false)), Bound::Added);
        assert_eq!(
            add_binding(&mut chain, bound(b"three", true)),
            Bound::Refused
        );
        assert_eq!(chain.len(), 2);
        let mut long = Vec::new();
        for i in 0..MAX_BINDINGS {
            assert_eq!(
                add_binding(&mut long, bound(&[i as u8], true)),
                Bound::Added
            );
        }
        assert_eq!(add_binding(&mut long, bound(b"x", true)), Bound::Refused);
    }
}
