//! The demo certificate and TLS (SYN-01.1, SYN-01.2; P17, P20).
//!
//! At the first start the server makes a self-signed certificate with rcgen:
//! a P-256 key, subject names `localhost` and `127.0.0.1`. It keeps the
//! certificate and its key in `tls/cert.der` and `tls/key.der` (mode 0600,
//! SYN-02.1) and loads them at every later start, so the fingerprint a user
//! compared stays the same. With the web vault on (WEB-02.3) it presents the
//! certificate given at its start instead ([`Certificate::given`]) and leaves
//! those two files alone. TLS is rustls on ring, TLS 1.3 and 1.2 only,
//! with the key exchange groups of CRY-05.11 ([`groups`]): Larsal's own
//! X25519MLKEM768 from larsal-crypto first. The certificate and its pin
//! are unchanged by them (CRY-05.13, U10).
//!
//! The key's bytes live in a `SecretBytes` and reach rustls only borrowed;
//! the parsed key that ring and rcgen keep is theirs (the TLS exception of
//! P20). The key is never printed or logged.

use crate::Error;
use crate::data::DataFolder;
use larsal_crypto::base64::{self, Form};
use larsal_crypto::secret::SecretBytes;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;
use tokio_rustls::rustls::crypto::ring::{default_provider, kx_group, sign::any_supported_type};
use tokio_rustls::rustls::crypto::{CryptoProvider, SupportedKxGroup};
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::sign::{CertifiedKey, SingleCertAndKey};
use tokio_rustls::rustls::{NamedGroup, ServerConfig, version};

/// CRY-05.11: the key exchange groups the server offers, in this order:
/// X25519MLKEM768 (0x11EC, RFC 10024), Larsal's own from larsal-crypto, then
/// ring's X25519 and secp256r1 for clients that offer only classical groups
/// (and for TLS 1.2, which has no hybrid group). rustls picks the first group
/// of the client's own list that is here.
#[must_use]
pub fn groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![
        larsal_crypto::tls::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
    ]
}

/// rustls's ring provider with [`groups`] only; its cipher suites and
/// signature algorithms as they come.
fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: groups(),
        ..default_provider()
    }
}

/// CRY-05.11: the log line of a handshake that did not agree
/// X25519MLKEM768, or `None` for one that did. It names the group only, from
/// rustls's list, never anything about the client (SYN-01.13). A `group` of
/// `None` is rustls's answer for a resumed TLS 1.2 session, which has no key
/// exchange of its own.
#[must_use]
pub fn classical_line(group: Option<NamedGroup>) -> Option<String> {
    match group {
        Some(NamedGroup::X25519MLKEM768) => None,
        Some(group) => Some(format!("classical TLS key exchange: {group:?}")),
        None => Some("classical TLS key exchange: none (resumed TLS 1.2 session)".to_owned()),
    }
}

/// The server's certificate and its key.
pub struct Certificate {
    der: CertificateDer<'static>,
    /// The certificates that follow `der` in a given chain; none of its own.
    chain: Vec<CertificateDer<'static>>,
    key: SecretBytes,
}

impl std::fmt::Debug for Certificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificate")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl Certificate {
    /// Loads `tls/cert.der` and `tls/key.der`, or makes and stores them
    /// when neither exists (the first start).
    ///
    /// # Errors
    /// Only one of the two files exists, a file cannot be read or written,
    /// or the key does not belong to the certificate.
    pub fn load_or_make(folder: &DataFolder) -> Result<Self, Error> {
        let dir = folder.tls();
        let (cert_path, key_path) = (dir.join("cert.der"), dir.join("key.der"));
        let cert = match (
            fs::symlink_metadata(&cert_path),
            fs::symlink_metadata(&key_path),
        ) {
            (Ok(_), Ok(_)) => Self {
                der: CertificateDer::from(read(&cert_path)?),
                chain: Vec::new(),
                key: SecretBytes::new(read(&key_path)?),
            },
            (Err(_), Err(_)) => {
                let made = make()?;
                // The key first: a start that stops in between finds no
                // certificate and refuses, never a certificate without its key.
                write_new(&key_path, made.key.expose())?;
                write_new(&cert_path, &made.der)?;
                made
            }
            _ => {
                return Err(Error::new(format!(
                    "{} holds only one of cert.der and key.der; delete both to make a new \
                     certificate (its fingerprint changes, so every Mac must compare it again)",
                    dir.display()
                )));
            }
        };
        cert.certified_key()?;
        Ok(cert)
    }

    /// The certificate and key given at start for the web vault (WEB-02.3):
    /// PEM files (RFC 7468), the server's own certificate first in its chain,
    /// the key as PKCS#8, SEC1 or PKCS#1. `None` when a file cannot be read,
    /// when the group or others can read or write the key file (SYN-02.1), or
    /// when the key is not the certificate's.
    #[must_use]
    pub fn given(cert: &Path, key: &Path) -> Option<Self> {
        if fs::metadata(key).ok()?.mode() & 0o066 != 0 {
            return None;
        }
        let key = key_der(&SecretBytes::new(read(key).ok()?))?;
        let chain: Result<Vec<_>, _> = CertificateDer::pem_file_iter(cert).ok()?.collect();
        let mut chain = chain.ok()?.into_iter();
        let cert = Self {
            der: chain.next()?,
            chain: chain.collect(),
            key,
        };
        cert.certified_key().ok()?;
        Some(cert)
    }

    /// The certificate's DER bytes, as the server presents them.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The SHA-256 of the certificate's DER bytes as 64 uppercase hex
    /// digits in 8 groups of 8, as the server prints it (SYN-01.2).
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let hash = larsal_crypto::hash::sha256(&[self.der.as_ref()]);
        let hex: Vec<String> = hash.expose().iter().map(|b| format!("{b:02X}")).collect();
        hex.chunks(4)
            .map(|group| group.concat())
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn certified_key(&self) -> Result<CertifiedKey, Error> {
        let der = PrivateKeyDer::try_from(self.key.expose())
            .map_err(|e| Error::new(format!("tls/key.der is not a usable key: {e}")))?;
        let key = any_supported_type(&der)
            .map_err(|e| Error::new(format!("tls/key.der is not a usable key: {e}")))?;
        let chain = std::iter::once(&self.der).chain(&self.chain).cloned();
        let certified = CertifiedKey::new(chain.collect(), key);
        certified
            .keys_match()
            .map_err(|_| Error::new("tls/key.der does not belong to tls/cert.der"))?;
        Ok(certified)
    }

    /// The rustls configuration: ring with [`groups`], TLS 1.3 and 1.2 only,
    /// HTTP/1.1 by ALPN, no client certificates (SYN-01.1, CRY-05.11).
    ///
    /// # Errors
    /// The key does not fit rustls.
    pub fn server_config(&self) -> Result<Arc<ServerConfig>, Error> {
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider()))
            .with_protocol_versions(&[&version::TLS13, &version::TLS12])
            .map_err(|e| Error::new(format!("cannot set up TLS: {e}")))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(self.certified_key()?)));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }
}

fn make() -> Result<Certificate, Error> {
    let failed = |e: rcgen::Error| Error::new(format!("cannot make the certificate: {e}"));
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(failed)?;
    let mut params = CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .map_err(failed)?;
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "Larsal sync server (demo)");
    params.distinguished_name = name;
    let cert = params.self_signed(&key).map_err(failed)?;
    Ok(Certificate {
        der: cert.der().clone(),
        chain: Vec::new(),
        key: SecretBytes::new(key.serialize_der()),
    })
}

/// The DER bytes of the first private key of a PEM text (RFC 7468). Every
/// copy is in a buffer that is wiped, which rustls's own PEM reader does not do.
fn key_der(pem: &SecretBytes) -> Option<SecretBytes> {
    let text = std::str::from_utf8(pem.expose()).ok()?;
    let (_, body) = text.split_once("PRIVATE KEY-----")?;
    let (body, _) = body.split_once("-----END ")?;
    let mut joined = SecretBytes::zeroed(body.len());
    let mut len = 0usize;
    let kept = body.bytes().filter(|b| !b.is_ascii_whitespace());
    for (to, b) in joined.expose_mut().iter_mut().zip(kept) {
        *to = b;
        len = len.saturating_add(1);
    }
    base64::decode_secret(Form::Padded, joined.expose().get(..len)?).ok()
}

fn read(path: &Path) -> Result<Vec<u8>, Error> {
    fs::read(path).map_err(|e| Error::new(format!("cannot read {}: {e}", path.display())))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let failed = |e: std::io::Error| Error::new(format!("cannot write {}: {e}", path.display()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(failed)?;
    file.write_all(bytes).map_err(failed)?;
    file.sync_all().map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::open;
    use crate::data::tests::{Scratch, block_on};
    use std::os::unix::fs::MetadataExt;
    use tokio_rustls::rustls::crypto::{ActiveKeyExchange, SharedSecret};
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_rustls::rustls::{
        self, ClientConfig, ClientConnection, PeerMisbehaved, ProtocolVersion, RootCertStore,
        ServerConnection,
    };

    #[test]
    fn syn01_2_first_start_makes_files_second_loads_them() {
        let scratch = Scratch::new();
        let root = scratch.0.join("data");
        let folder = block_on(open(&root)).unwrap();
        let first = Certificate::load_or_make(&folder).unwrap();
        for file in ["cert.der", "key.der"] {
            let meta = fs::metadata(folder.tls().join(file)).unwrap();
            assert_eq!(meta.mode() & 0o7777, 0o600, "{file}");
        }
        assert_eq!(
            fs::read(folder.tls().join("cert.der")).unwrap(),
            first.der()
        );
        drop(folder);
        let again = Certificate::load_or_make(&block_on(open(&root)).unwrap()).unwrap();
        assert_eq!(again.der(), first.der());
        assert_eq!(again.fingerprint(), first.fingerprint());
        again.server_config().unwrap();
    }

    #[test]
    fn syn01_2_fingerprint_is_sha256_of_der_in_8_groups() {
        let cert = make().unwrap();
        let print = cert.fingerprint();
        let groups: Vec<&str> = print.split(' ').collect();
        assert_eq!(groups.len(), 8, "{print}");
        for g in &groups {
            assert_eq!(g.len(), 8);
            assert!(
                g.bytes()
                    .all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(&c))
            );
        }
        // The same digest written another way.
        let hash = larsal_crypto::hash::sha256(&[cert.der()]);
        let mut want = String::new();
        for b in hash.expose() {
            want.push_str(&format!("{b:02x}"));
        }
        assert_eq!(groups.concat(), want.to_uppercase());
    }

    #[test]
    fn syn01_2_key_and_certificate_are_p256() {
        let cert = make().unwrap();
        // The certificate's key names prime256v1 (1.2.840.10045.3.1.7).
        let p256 = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        assert!(cert.der().windows(p256.len()).any(|w| w == p256));
        let key = KeyPair::try_from(cert.key.expose()).unwrap();
        assert_eq!(key.algorithm(), &PKCS_ECDSA_P256_SHA256);
    }

    #[test]
    fn syn01_2_one_file_missing_or_wrong_key_refused() {
        let scratch = Scratch::new();
        let root = scratch.0.join("data");
        let folder = block_on(open(&root)).unwrap();
        Certificate::load_or_make(&folder).unwrap();
        let key = folder.tls().join("key.der");
        let saved = fs::read(&key).unwrap();
        fs::remove_file(&key).unwrap();
        let err = Certificate::load_or_make(&folder).unwrap_err().to_string();
        assert!(err.contains("only one of cert.der and key.der"), "{err}");
        // Another key in place of the certificate's own.
        write_new(&key, make().unwrap().key.expose()).unwrap();
        let err = Certificate::load_or_make(&folder).unwrap_err().to_string();
        assert_eq!(err, "tls/key.der does not belong to tls/cert.der");
        fs::remove_file(&key).unwrap();
        write_new(&key, &saved).unwrap();
        Certificate::load_or_make(&folder).unwrap();
    }

    /// CRY-05.11 (E25-S5): the server's configuration offers X25519MLKEM768
    /// (0x11EC, Larsal's own group from larsal-crypto), X25519 and
    /// secp256r1, in this order, with ring's own cipher suites. rustls takes
    /// the first group of the client's list that is here, so this order is
    /// the configuration's; T19 (syn01.rs) shows the choice on the wire.
    #[test]
    fn cry05_11_server_offers_x25519mlkem768_then_x25519_then_secp256r1() {
        let config = make().unwrap().server_config().unwrap();
        let provider: &CryptoProvider = config.crypto_provider();
        let groups: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups,
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1
            ]
        );
        assert_eq!(u16::from(groups[0]), 0x11EC);
        assert_eq!(format!("{:?}", provider.kx_groups[0]), "X25519MLKEM768");
        let suites =
            |p: &CryptoProvider| -> Vec<_> { p.cipher_suites.iter().map(|s| s.suite()).collect() };
        assert_eq!(suites(provider), suites(&default_provider()));
    }

    /// CRY-05.11, SYN-01.13: a classical handshake's log line names its
    /// group only, as rustls names it; the hybrid group gets no line.
    #[test]
    fn cry05_11_classical_handshake_log_line_names_the_group_only() {
        assert_eq!(classical_line(Some(NamedGroup::X25519MLKEM768)), None);
        for (group, name) in [
            (NamedGroup::X25519, "X25519"),
            (NamedGroup::secp256r1, "secp256r1"),
            (NamedGroup::secp384r1, "secp384r1"),
        ] {
            let want = format!("classical TLS key exchange: {name}");
            assert_eq!(classical_line(Some(group)), Some(want));
        }
        let resumed = "classical TLS key exchange: none (resumed TLS 1.2 session)";
        assert_eq!(classical_line(None).as_deref(), Some(resumed));
    }

    // --- CRY-05.11: the group's refusals on the wire ---------------------------

    /// A client's X25519MLKEM768 that sends `self.0` as its key share (a
    /// broken or lying client; tests only).
    #[derive(Debug)]
    struct Sends(Vec<u8>);

    impl SupportedKxGroup for Sends {
        fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
            Ok(Box::new(Sent(self.0.clone())))
        }

        fn name(&self) -> NamedGroup {
            NamedGroup::X25519MLKEM768
        }

        fn usable_for_version(&self, version: ProtocolVersion) -> bool {
            version == ProtocolVersion::TLSv1_3
        }
    }

    struct Sent(Vec<u8>);

    impl ActiveKeyExchange for Sent {
        fn complete(self: Box<Self>, _: &[u8]) -> Result<SharedSecret, rustls::Error> {
            Err(rustls::Error::General("a client's share only".into()))
        }

        fn pub_key(&self) -> &[u8] {
            &self.0
        }

        fn group(&self) -> NamedGroup {
            NamedGroup::X25519MLKEM768
        }
    }

    /// The product's server configuration `config` against a client whose
    /// X25519MLKEM768 share is `share`, in memory (no socket): what the
    /// server made of the ClientHello, and every byte it wrote.
    fn server_answer(
        config: &Arc<ServerConfig>,
        share: Vec<u8>,
    ) -> (Result<(), rustls::Error>, Vec<u8>) {
        let group: &'static dyn SupportedKxGroup = Box::leak(Box::new(Sends(share)));
        let provider = CryptoProvider {
            kx_groups: vec![group],
            ..default_provider()
        };
        let client = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let name = ServerName::IpAddress(std::net::Ipv4Addr::LOCALHOST.into());
        let mut client = ClientConnection::new(Arc::new(client), name).unwrap();
        let mut server = ServerConnection::new(config.clone()).unwrap();
        let mut hello = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut hello).unwrap();
        }
        let mut from_client = hello.as_slice();
        while !from_client.is_empty() {
            server.read_tls(&mut from_client).unwrap();
        }
        let got = server.process_new_packets().map(|_| ());
        let mut sent = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut sent).unwrap();
        }
        (got, sent)
    }

    /// One fatal `illegal_parameter` alert (RFC 8446 6, 6.2) and nothing
    /// else: one record of type 21 with level 2 and description 47.
    fn one_fatal_alert(sent: &[u8]) -> bool {
        matches!(sent, [21, _, _, 0, 2, 2, 47])
    }

    fn refused() -> Result<(), rustls::Error> {
        Err(rustls::Error::PeerMisbehaved(
            PeerMisbehaved::InvalidKeyShare,
        ))
    }

    /// The share of Larsal's own client: ML-KEM-768's key (1,184 bytes),
    /// then X25519's (32).
    fn good_share() -> Vec<u8> {
        let client = larsal_crypto::tls::X25519MLKEM768.start().unwrap();
        client.pub_key().to_vec()
    }

    /// The ek of each invalid `encaps` case of the Wycheproof ML-KEM-768 file
    /// in larsal-crypto (its README maps mlkem_768_encaps_test.json there),
    /// read after the file's SHA-256 is checked.
    fn wycheproof_invalid_keys() -> Vec<Vec<u8>> {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../larsal-crypto/tests/data/pq/mlkem768-wycheproof.txt"
        );
        let file = fs::read(path).unwrap();
        let sha: String = larsal_crypto::hash::sha256(&[&file])
            .expose()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let pinned = "d1da45e27e10ad0a5f51499b43a07b9ffb65a25f986af8a23211c7118eabdfa2";
        assert_eq!(sha, pinned, "the vector file changed");
        let text = String::from_utf8(file).unwrap();
        let keys: Vec<Vec<u8>> = text
            .lines()
            .filter(|l| l.starts_with("encaps ") && l.ends_with(" result=invalid"))
            .map(|l| {
                let ek = l.split(' ').find_map(|f| f.strip_prefix("ek=")).unwrap();
                let (pairs, odd) = ek.as_bytes().as_chunks::<2>();
                assert!(odd.is_empty(), "odd hex");
                pairs
                    .iter()
                    .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
                    .collect()
            })
            .collect();
        assert_eq!(keys.len(), 132);
        keys
    }

    /// CRY-05.11 (E25-S5): the server refuses a client's X25519MLKEM768 share
    /// of any length but 1,216 bytes, Wycheproof's 20 invalid ML-KEM-768 keys
    /// of other lengths among them (each with a good X25519 key): one fatal
    /// alert and nothing else, so no ServerHello. The control, a good share,
    /// gets the ServerHello.
    #[test]
    fn cry05_11_server_refuses_a_share_of_any_other_length_with_one_fatal_alert() {
        let config = make().unwrap().server_config().unwrap();
        let good = good_share();
        let (got, sent) = server_answer(&config, good.clone());
        assert_eq!(got, Ok(()));
        assert_eq!(sent.first(), Some(&22), "a ServerHello first");
        let x25519 = &good[1184..];
        let mut shares: Vec<Vec<u8>> = [1, 32, 1088, 1120, 1184, 1215, 1217, 1248, 2432]
            .iter()
            .map(|&n| good.iter().copied().cycle().take(n).collect())
            .collect();
        let other: Vec<Vec<u8>> = wycheproof_invalid_keys()
            .into_iter()
            .filter(|k| k.len() != 1184)
            .collect();
        assert_eq!(other.len(), 20);
        shares.extend(other.iter().map(|k| [k.as_slice(), x25519].concat()));
        for share in shares {
            let n = share.len();
            let (got, sent) = server_answer(&config, share);
            println!("CRY-05.11 server, client share of {n} bytes: {got:?}, sent {sent:02X?}");
            assert_eq!(got, refused(), "{n}");
            assert!(one_fatal_alert(&sent), "{n}: {sent:02X?}");
        }
    }

    /// CRY-05.11 (E25-S5): the server refuses each of Wycheproof's 112
    /// invalid ML-KEM-768 encapsulation keys of 1,184 bytes (FIPS 203
    /// section 7.2's modulus check, ml-kem's checked read), each sent with a
    /// good X25519 key through the server's path: one fatal alert and
    /// nothing else.
    #[test]
    fn cry05_11_server_refuses_an_encapsulation_key_that_fails_fips203_7_2_with_one_fatal_alert() {
        let config = make().unwrap().server_config().unwrap();
        let x25519 = good_share().split_off(1184);
        let keys: Vec<Vec<u8>> = wycheproof_invalid_keys()
            .into_iter()
            .filter(|k| k.len() == 1184)
            .collect();
        for (i, ek) in keys.iter().enumerate() {
            let (got, sent) = server_answer(&config, [ek.as_slice(), &x25519].concat());
            assert_eq!(got, refused(), "key {i}");
            assert!(one_fatal_alert(&sent), "key {i}: {sent:02X?}");
        }
        println!(
            "CRY-05.11 server: {} Wycheproof keys of 1,184 bytes, each refused with one fatal alert",
            keys.len()
        );
        assert_eq!(keys.len(), 112);
    }

    /// CRY-05.11 (E25-S5, RFC 8446 7.4.2): the server refuses a client share
    /// whose X25519 key gives a result of all zeros: one fatal alert and
    /// nothing else.
    #[test]
    fn cry05_11_server_refuses_an_all_zero_x25519_result_with_one_fatal_alert() {
        let config = make().unwrap().server_config().unwrap();
        let mut ek = good_share();
        ek.truncate(1184);
        // RFC 7748 low-order points: 0, 1 and p + 1 (2^255 - 18, not reduced).
        let one: [u8; 32] = core::array::from_fn(|i| u8::from(i == 0));
        let mut p_plus_1 = [0xff; 32];
        p_plus_1[0] = 0xee;
        p_plus_1[31] = 0x7f;
        for point in [[0u8; 32], one, p_plus_1] {
            let (got, sent) = server_answer(&config, [ek.as_slice(), &point].concat());
            let key = &point[..4];
            println!(
                "CRY-05.11 server, low-order X25519 key {key:02X?}..: {got:?}, sent {sent:02X?}"
            );
            assert_eq!(got, refused(), "{key:02X?}");
            assert!(one_fatal_alert(&sent), "{sent:02X?}");
        }
    }

    /// WEB-02.3: the given key is read from PEM as PKCS#8 and as SEC1 (with
    /// the curve's block before it, as openssl writes it), and the given
    /// chain is presented whole, the server's own certificate first. A key
    /// that the group or others can read or write, another certificate's
    /// key, a missing file and a file with no key are refused.
    #[test]
    fn web02_3_given_chain_and_key_forms() {
        use std::os::unix::fs::PermissionsExt as _;
        let scratch = Scratch::new();
        let (cert, key) = (scratch.0.join("cert.pem"), scratch.0.join("key.pem"));
        let pem = |label: &str, der: &[u8]| {
            let text = base64::encode(Form::Padded, der);
            format!("-----BEGIN {label}-----\n{text}\n-----END {label}-----\n")
        };
        let mode = |bits| fs::set_permissions(&key, fs::Permissions::from_mode(bits)).unwrap();
        let (made, issuer) = (make().unwrap(), make().unwrap());
        let chain = [&made, &issuer].map(|c| pem("CERTIFICATE", c.der()));
        fs::write(&cert, chain.concat()).unwrap();
        // A P-256 PKCS#8 key ends with its SEC1 form, 109 bytes (RFC 5915).
        let pkcs8 = made.key.expose();
        let sec1 = pkcs8.last_chunk::<109>().unwrap();
        let curve = pem("EC PARAMETERS", &[0x06, 0x01, 0x00]);
        for good in [
            pem("PRIVATE KEY", pkcs8),
            curve + &pem("EC PRIVATE KEY", sec1),
        ] {
            fs::write(&key, &good).unwrap();
            mode(0o600);
            let given = Certificate::given(&cert, &key).unwrap();
            assert_eq!(given.fingerprint(), made.fingerprint());
            let sent: Vec<Vec<u8>> = given
                .certified_key()
                .unwrap()
                .cert
                .iter()
                .map(|c| c.to_vec())
                .collect();
            assert_eq!(sent, [made.der(), issuer.der()]);
            for bits in [0o640, 0o604, 0o620, 0o602] {
                mode(bits);
                assert!(Certificate::given(&cert, &key).is_none(), "{bits:o}");
            }
        }
        for bad in [pem("PRIVATE KEY", issuer.key.expose()), chain.concat()] {
            fs::write(&key, &bad).unwrap();
            mode(0o600);
            assert!(Certificate::given(&cert, &key).is_none(), "{bad}");
        }
        assert!(Certificate::given(&cert, &scratch.0.join("none")).is_none());
        fs::write(&key, pem("PRIVATE KEY", pkcs8)).unwrap();
        assert!(Certificate::given(&cert, &key).is_some());
        assert!(Certificate::given(&scratch.0.join("none"), &key).is_none());
        assert!(Certificate::given(&key, &key).is_none());
    }

    #[test]
    fn syn01_2_debug_shows_no_key() {
        let cert = make().unwrap();
        let text = format!("{cert:?}");
        assert!(text.contains(&cert.fingerprint()));
        let key_hex: String = cert
            .key
            .expose()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(!text.to_lowercase().contains(&key_hex[..16]));
        assert!(!text.contains("key"));
    }
}
