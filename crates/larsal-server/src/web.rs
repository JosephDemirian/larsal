//! The web vault's files (E20-S4; spec WEB-02): started with its settings,
//! larsal-server serves Larsal's web page from one folder, beside its API.
//!
//! Guarantees: the server starts only when the folder holds exactly the
//! files its release manifest lists, each with the manifest's SHA-256, and
//! the manifest is signed by Larsal's release key for this server's own
//! version ([`check`], WEB-02.8, WEB-02.9). It reads the folder once, before
//! the store and the port are opened, and serves those bytes from memory
//! (WEB-02.10). With the web vault on, every reply Larsal writes has the
//! header fields of WEB-02.5 ([`protect`]). The server makes this check
//! itself, so it stops a changed or older folder, never the person who runs
//! the server (WEB-02.12).

use crate::Error;
use crate::http::{self, Body};
use crate::tls::Certificate;
use http_body_util::{Either, Full};
use hyper::body::Bytes;
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::{Method, Response, StatusCode};
use larsal_crypto::{hash, pq, sign};
use larsal_proto::messages::ErrorCode;
use larsal_proto::signin;
use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};

/// The label of a release manifest's signature (CRY-05.20). No other
/// signature of Larsal's has it, so none can be read as one.
const LABEL: &[u8] = b"larsal-release-manifest-v1";

/// Larsal's release public key (CRY-05.20). Test builds hold the TEST release
/// key, whose private half is demo test data beside it (tests/data/web); E14
/// replaces it with the real one (D7). Until then a release build holds no
/// key, so it refuses every manifest (WEB-02.8): no signature verifies with
/// an empty key.
#[cfg(any(test, feature = "test-seams"))]
const RELEASE_KEY: &[u8] = include_bytes!("../tests/data/web/test-release-key.pub");
#[cfg(not(any(test, feature = "test-seams")))]
const RELEASE_KEY: &[u8] = &[];

const MANIFEST: &str = "release-manifest.txt";
const SIGNATURE: &str = "release-manifest.sig";

/// The most the manifest may hold.
const MAX_MANIFEST: u64 = 64 * 1024;
/// The most `vault.wasm` may hold, then every other file, then all of them.
const MAX_WASM: u64 = 32 * 1024 * 1024;
const MAX_FILE: u64 = 1024 * 1024;
const MAX_SET: u64 = 40 * 1024 * 1024;

/// Every file the web vault can serve with its `Content-Type` (WEB-02.4), in
/// byte order: the four files of the page, Option A's seven fonts and their
/// two licence texts.
const SERVED: [(&str, &str); 13] = [
    ("app.css", "text/css; charset=utf-8"),
    ("app.js", "text/javascript; charset=utf-8"),
    ("fonts/IBM-Plex-OFL.txt", "text/plain; charset=utf-8"),
    ("fonts/Phosphor-Fill.woff2", "font/woff2"),
    ("fonts/Phosphor-LICENSE.txt", "text/plain; charset=utf-8"),
    ("fonts/Phosphor.woff2", "font/woff2"),
    ("fonts/ibm-plex-mono-latin-400-normal.woff2", "font/woff2"),
    ("fonts/ibm-plex-mono-latin-500-normal.woff2", "font/woff2"),
    ("fonts/ibm-plex-sans-latin-400-normal.woff2", "font/woff2"),
    ("fonts/ibm-plex-sans-latin-500-normal.woff2", "font/woff2"),
    ("fonts/ibm-plex-sans-latin-600-normal.woff2", "font/woff2"),
    ("index.html", "text/html; charset=utf-8"),
    ("vault.wasm", "application/wasm"),
];

/// The files of the page; the fonts follow from `app.css` ([`fonts_match`]).
const PAGE: [&str; 4] = ["app.css", "app.js", "index.html", "vault.wasm"];

/// The header fields of every reply while the web vault is on (WEB-02.5).
const HEADERS: [(&str, &str); 9] = [
    (
        "content-security-policy",
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; \
         font-src 'self'; img-src 'self'; connect-src 'self'; worker-src 'none'; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'; \
         require-trusted-types-for 'script'; trusted-types 'none'",
    ),
    ("integrity-policy", "blocked-destinations=(script)"),
    ("strict-transport-security", "max-age=31536000"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    (
        "permissions-policy",
        "publickey-credentials-get=(self), publickey-credentials-create=(self), \
         clipboard-write=(self), clipboard-read=(), camera=(), microphone=(), \
         geolocation=(), display-capture=(), usb=(), hid=(), serial=(), bluetooth=(), \
         payment=(), web-share=(), fullscreen=(), autoplay=(), midi=(), \
         accelerometer=(), gyroscope=(), magnetometer=(), screen-wake-lock=(), \
         idle-detection=(), local-fonts=(), otp-credentials=(), \
         identity-credentials-get=(), storage-access=(), browsing-topics=(), \
         picture-in-picture=(), encrypted-media=(), xr-spatial-tracking=(), \
         window-management=()",
    ),
    ("cache-control", "no-store"),
];

/// The start settings of the web vault (WEB-02.1): all four, or none of
/// them for a server without it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    /// The web folder.
    pub folder: Option<PathBuf>,
    /// The web origin, as a browser writes it (WEB-02.2).
    pub origin: Option<String>,
    /// The certificate chain to present, a PEM file (WEB-02.3).
    pub cert: Option<PathBuf>,
    /// The certificate's private key, a PEM file with mode 0600.
    pub key: Option<PathBuf>,
}

/// One file the server serves, in memory.
pub(crate) struct Served {
    name: &'static str,
    kind: &'static str,
    bytes: Bytes,
}

/// The checked files of the web folder.
pub(crate) struct Site(Vec<Served>);

impl Site {
    /// The file at a request path (WEB-02.4), compared byte for byte.
    pub(crate) fn file(&self, path: &str) -> Option<&Served> {
        let name = match path.strip_prefix('/')? {
            "" => "index.html",
            name => name,
        };
        self.0.iter().find(|f| f.name == name)
    }
}

/// The reply for a served file: its bytes to a GET, 405 to anything else
/// (WEB-02.4).
pub(crate) fn reply(file: &Served, method: &Method) -> Response<Body> {
    let (mut r, field, value) = if method == Method::GET {
        let mut r = http::reply(StatusCode::OK, Vec::new());
        *r.body_mut() = Either::Left(Full::new(file.bytes.clone()));
        (r, header::CONTENT_TYPE, file.kind)
    } else {
        let refused = http::error(StatusCode::METHOD_NOT_ALLOWED, ErrorCode::MethodNotAllowed);
        (refused, header::ALLOW, "GET")
    };
    r.headers_mut()
        .insert(field, HeaderValue::from_static(value));
    r
}

/// The reply with WEB-02.5's header fields, each once; with the web vault off
/// (`None`), the reply as it is.
pub(crate) fn protect(web: Option<&Site>, mut r: Response<Body>) -> Response<Body> {
    if web.is_some() {
        for (name, value) in HEADERS {
            let name = HeaderName::from_static(name);
            r.headers_mut()
                .insert(name, HeaderValue::from_static(value));
        }
    }
    r
}

/// A refused start: the message's id, then its words (WEB-02.9).
fn refused(words: impl fmt::Display) -> Error {
    Error::new(format!("MSG-WEB-START-{words} The server did not start."))
}

fn bad_setting(setting: &str) -> Error {
    refused(format_args!(
        "SETTINGS: The web vault settings are not valid: {setting}."
    ))
}

fn bad_manifest() -> Error {
    refused("MANIFEST: The web vault's release manifest is missing or cannot be read.")
}

/// The check at start (WEB-02.9), in the card's order and before the store
/// and the port are opened: `None` with the web vault off, else the
/// certificate to present and the files to serve. `sign_in` is this server's
/// sign-in origin (SYN-04.4), with its port written.
///
/// # Errors
/// The first failure, as its message of the card.
pub(crate) fn check(web: &Settings, sign_in: &str) -> Result<Option<(Certificate, Site)>, Error> {
    if *web == Settings::default() {
        return Ok(None);
    }
    check_origin(web.origin.as_deref().unwrap_or_default(), sign_in).map_err(bad_setting)?;
    let folder = web.folder.as_deref().filter(|f| fs::read_dir(f).is_ok());
    let folder = folder.ok_or_else(|| bad_setting("the web folder is missing"))?;
    let (Some(cert), Some(key)) = (&web.cert, &web.key) else {
        return Err(bad_setting("a certificate and a key are both needed"));
    };
    let certificate = Certificate::given(cert, key).ok_or_else(|| {
        refused(
            "CERT: The web vault's certificate or its key cannot be read, or the key file can \
             be read by other users.",
        )
    })?;

    let manifest = read(&folder.join(MANIFEST), MAX_MANIFEST).ok_or_else(bad_manifest)?;
    let listed = parse(&manifest).ok_or_else(bad_manifest)?;
    let signature = read(&folder.join(SIGNATURE), MAX_MANIFEST).unwrap_or_default();
    let version = env!("CARGO_PKG_VERSION").as_bytes();
    sign::field_list(&[LABEL, version, &manifest])
        .and_then(|signed| pq::composite_verify(RELEASE_KEY, &signed, &signature))
        .map_err(|_| {
            refused(
                "SIGNATURE: The web vault's release manifest is not signed by Larsal's release \
                 key for this server version.",
            )
        })?;

    check_entries(folder, &listed)?;
    let mut site = Site(Vec::new());
    let mut left = MAX_SET;
    for file in &listed {
        let limit = if file.name == "vault.wasm" {
            MAX_WASM
        } else {
            MAX_FILE
        };
        let bytes = read(&folder.join(file.name), limit.min(left))
            .filter(|bytes| hex(hash::sha256(&[bytes]).expose()) == file.sha256)
            .ok_or_else(|| {
                refused(format_args!(
                    "FILE: The web vault file \"{}\" does not match its signed release manifest.",
                    file.name
                ))
            })?;
        left = left.saturating_sub(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        site.0.push(Served {
            name: file.name,
            kind: file.kind,
            bytes: Bytes::from(bytes),
        });
    }
    if !fonts_match(&site) {
        return Err(bad_manifest());
    }
    Ok(Some((certificate, site)))
}

/// SYN-04.4's form of the origin a sign-in signs: `https://`, a host name or
/// IPv4 address in lower case, `:` and the port, always written.
pub(crate) fn is_sign_in_origin(text: &str) -> bool {
    let rest = text.strip_prefix("https://");
    let Some((host, port)) = rest.and_then(|rest| rest.rsplit_once(':')) else {
        return false;
    };
    let name = |b: u8| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-');
    !host.is_empty()
        && host.bytes().all(name)
        && port
            .parse()
            .is_ok_and(|n: u16| n != 0 && signin::origin(host, n) == text)
}

/// WEB-02.2: the web origin is this server's sign-in origin as a browser
/// writes it, which leaves out the port 443; its host is a name. So an
/// upper-case letter, a path, a query, user information or a written `:443`
/// is refused as another origin is.
fn check_origin(web: &str, sign_in: &str) -> Result<(), &'static str> {
    let rest = web
        .strip_prefix("https://")
        .ok_or("the web origin must start with https://")?;
    let host = rest.split([':', '/', '?', '#']).next().unwrap_or_default();
    // A browser reads a host as an IPv4 address when its last label is a
    // number (the URL Standard's "ends in a number").
    let last = host.rsplit('.').next().unwrap_or_default();
    let number = match last.strip_prefix("0x") {
        Some(digits) => digits.bytes().all(|b| b.is_ascii_hexdigit()),
        None => last.bytes().all(|b| b.is_ascii_digit()),
    };
    if number || rest.starts_with('[') {
        return Err("the web origin must name a host, not an IP address");
    }
    if web != sign_in.strip_suffix(":443").unwrap_or(sign_in) {
        return Err("the web origin must name this server's host and port");
    }
    Ok(())
}

/// One line of the manifest: a row of [`SERVED`] and its SHA-256 in hex.
struct Listed<'a> {
    name: &'static str,
    kind: &'static str,
    sha256: &'a str,
}

/// The lines of a manifest, or `None` when it is not exactly WEB-02.8's form
/// or lists other paths than WEB-02.4's.
fn parse(manifest: &[u8]) -> Option<Vec<Listed<'_>>> {
    let text = std::str::from_utf8(manifest).ok()?.strip_suffix('\n')?;
    // The rows are in byte order and each search goes on behind the last hit,
    // so a path out of order, twice or not served finds no row.
    let mut rows = SERVED.iter();
    let mut listed = Vec::new();
    for line in text.split('\n') {
        let (sha256, path) = line.split_once("  ")?;
        let digit = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
        if sha256.len() != 64 || !sha256.bytes().all(digit) {
            return None;
        }
        let (name, kind) = *rows.find(|(name, _)| *name == path)?;
        listed.push(Listed { name, kind, sha256 });
    }
    let all = PAGE
        .iter()
        .all(|page| listed.iter().any(|l| l.name == *page));
    all.then_some(listed)
}

/// WEB-02.9 (4): the folder holds the listed files, the manifest, its
/// signature and nothing else. An entry is judged by what it is itself: a
/// link is never followed. The first other entry in byte order is named.
fn check_entries(folder: &Path, listed: &[Listed<'_>]) -> Result<(), Error> {
    let extra = |path: &str| {
        refused(format_args!(
            "EXTRA: The web vault folder holds \"{}\", which its release manifest does not list.",
            printable(path)
        ))
    };
    let fonts = listed.iter().any(|l| l.name.starts_with("fonts/"));
    let (mut found, mut others) = (BTreeSet::new(), BTreeSet::new());
    let mut todo = vec![""];
    while let Some(dir) = todo.pop() {
        for entry in fs::read_dir(folder.join(dir)).map_err(|_| extra(dir))? {
            let entry = entry.map_err(|_| extra(dir))?;
            let path = format!("{dir}{}", entry.file_name().to_string_lossy());
            let kind = entry.file_type().map_err(|_| extra(&path))?;
            let known =
                path == MANIFEST || path == SIGNATURE || listed.iter().any(|l| l.name == path);
            if fonts && path == "fonts" && kind.is_dir() {
                todo.push("fonts/");
            } else if known && kind.is_file() {
                found.insert(path);
            } else {
                others.insert(path);
            }
        }
    }
    if let Some(path) = others.first() {
        return Err(extra(path));
    }
    match listed.iter().find(|l| !found.contains(l.name)) {
        None => Ok(()),
        Some(missing) => Err(refused(format_args!(
            "MISSING: The web vault file \"{}\" is missing.",
            missing.name
        ))),
    }
}

/// WEB-02.4: a font is served when `app.css` names its file, and a licence
/// text when a font of its family is.
fn fonts_match(site: &Site) -> bool {
    let css = site.file("/app.css").map(|f| f.bytes.as_ref());
    let css = String::from_utf8_lossy(css.unwrap_or_default());
    SERVED.iter().all(|(name, _)| {
        let due = match *name {
            "fonts/IBM-Plex-OFL.txt" => css.contains("fonts/ibm-plex-"),
            "fonts/Phosphor-LICENSE.txt" => css.contains("fonts/Phosphor"),
            font if font.starts_with("fonts/") => css.contains(font),
            _ => true,
        };
        due == site.0.iter().any(|f| f.name == *name)
    })
}

/// The bytes of a regular file of at most `limit` bytes, `None` for any
/// other: nothing of a longer file is read, and no link is followed. Every
/// read of a file in the web folder goes through here.
fn read(path: &Path, limit: u64) -> Option<Vec<u8>> {
    #[cfg(test)]
    tests::READS.with_borrow_mut(|reads| reads.push(path.to_path_buf()));
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > limit {
        return None;
    }
    let mut bytes = Vec::new();
    let file = File::open(path).ok()?;
    file.take(limit).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A name from the folder with every character outside printable ASCII as
/// `\u{…}`, so a file name cannot add a line to the log (WEB-02.9).
fn printable(name: &str) -> String {
    let shown = |c: char| match c {
        ' '..='~' => c.to_string(),
        _ => c.escape_unicode().to_string(),
    };
    name.chars().map(shown).collect()
}

#[cfg(test)]
#[path = "../tests/common/web.rs"]
mod demo;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::tests::Scratch;
    use std::cell::RefCell;

    thread_local! {
        /// The files this thread's [`read`] was asked for, in order.
        pub(super) static READS: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    /// WEB-02 T08, CRY-05 T30's manifest cases: a signature by anything but
    /// the release key's two halves over this label, this server version and
    /// this manifest is refused as a missing one is, and the manifest and the
    /// signature are then the only files read. The control: with the right
    /// signature every listed file is read once, in the manifest's order.
    #[test]
    fn web02_8_t08_a_bad_signature_is_refused_before_any_other_file_is_read() {
        let scratch = Scratch::new();
        let folder = scratch.0.join("web");
        let files = demo::files();
        demo::write(&folder, &files);
        let key = rcgen::KeyPair::generate().unwrap();
        let tls = demo::certificate(&scratch.0, "a", &key);
        let settings = Settings {
            folder: Some(folder.clone()),
            origin: Some("https://site-a.test:8443".to_owned()),
            cert: Some(tls.cert),
            key: Some(tls.key),
        };
        let reads = || -> Vec<String> {
            let name = |p: PathBuf| p.strip_prefix(&folder).unwrap().display().to_string();
            READS.take().into_iter().map(name).collect()
        };
        let checked = || check(&settings, "https://site-a.test:8443").map(|site| site.is_some());

        let (label, version) = ("larsal-release-manifest-v1", env!("CARGO_PKG_VERSION"));
        let release = demo::release_key();
        let manifest = demo::manifest(&files);
        let good = demo::signature(&manifest);
        assert_eq!(good.len(), pq::SIGNATURE);
        let account = larsal_crypto::account::AccountKeys::new().unwrap();
        let account = account.identity_private_key();
        // The ML-DSA-65 half is FIPS 204's 3,309 bytes, then Ed25519's 64.
        let (ml_dsa, ed25519) = good.split_at(3309);
        let other = demo::signature(b"another manifest");
        let (other_ml_dsa, other_ed25519) = other.split_at(3309);
        let by_another_key = demo::signature_by(account, label, version, &manifest);
        let bad = [
            ("Ed25519 alone", ed25519.to_vec()),
            ("ML-DSA-65 alone", ml_dsa.to_vec()),
            ("ML-DSA-65 zeroed", [&[0; 3309], ed25519].concat()),
            ("Ed25519 zeroed", [ml_dsa, &[0; 64]].concat()),
            (
                "over a license's label",
                demo::signature_by(&release, "larsal-license-v1", version, &manifest),
            ),
            (
                "for another server version",
                demo::signature_by(&release, label, "0.0.0", &manifest),
            ),
            ("by an account's identity key", by_another_key.clone()),
            (
                "Ed25519 from another manifest",
                [ml_dsa, other_ed25519].concat(),
            ),
            (
                "ML-DSA-65 from another manifest",
                [other_ml_dsa, ed25519].concat(),
            ),
            (
                "Ed25519 from another key",
                [ml_dsa, &by_another_key[3309..]].concat(),
            ),
            ("a byte more", [&good[..], &[0]].concat()),
            ("empty", Vec::new()),
        ];
        let signature = folder.join(SIGNATURE);
        reads();
        for (what, bytes) in bad {
            fs::write(&signature, bytes).unwrap();
            let refused = checked().unwrap_err().to_string();
            assert_eq!(
                refused,
                "MSG-WEB-START-SIGNATURE: The web vault's release manifest is not signed by \
                 Larsal's release key for this server version. The server did not start.",
                "{what}"
            );
            assert_eq!(reads(), [MANIFEST, SIGNATURE], "{what}");
        }
        fs::remove_file(&signature).unwrap();
        assert!(checked().is_err(), "no signature file");
        assert_eq!(reads(), [MANIFEST, SIGNATURE]);

        fs::write(&signature, &good).unwrap();
        assert_eq!(checked(), Ok(true));
        let mut all = vec![MANIFEST, SIGNATURE];
        all.extend(files.keys().map(String::as_str));
        assert_eq!(reads(), all);
    }

    /// The public key built into test builds is the demo private key's.
    #[test]
    fn web02_8_the_test_release_key_is_the_demo_keys_public_half() {
        let public = pq::identity_public(&demo::release_key()).unwrap();
        assert_eq!(RELEASE_KEY, public);
    }

    /// WEB-02.2: a host that a browser reads as an IP address in any of its
    /// forms is refused as one, and the port 443 is left out of the web
    /// origin and written in the sign-in origin (SYN-04.4).
    #[test]
    fn web02_2_web_origin_and_sign_in_origin_forms() {
        for host in [
            "127.0.0.1",
            "127.1",
            "2130706433",
            "0x7f000001",
            "1.0x",
            "[::1]",
            "",
        ] {
            let web = format!("https://{host}:8443");
            let why = check_origin(&web, &web).unwrap_err();
            assert_eq!(
                why, "the web origin must name a host, not an IP address",
                "{web}"
            );
        }
        for (web, sign_in, good) in [
            ("https://site-a.test", "https://site-a.test:443", true),
            ("https://site-a.test:443", "https://site-a.test:443", false),
            ("https://site-a.test", "https://site-a.test:8443", false),
            ("https://a.1b", "https://a.1b:443", true),
        ] {
            assert_eq!(check_origin(web, sign_in).is_ok(), good, "{web} {sign_in}");
        }
        for good in ["https://site-a.test:443", "https://127.0.0.1:8443"] {
            assert!(is_sign_in_origin(good), "{good}");
        }
        for bad in [
            "https://site-a.test",
            "http://site-a.test:8443",
            "https://Site-A.test:8443",
            "https://site-a.test:0",
            "https://site-a.test:08443",
            "https://site-a.test:65536",
            "https://site-a.test:8443/",
            "https://user@site-a.test:8443",
            "https://[::1]:8443",
            "https://:8443",
        ] {
            assert!(!is_sign_in_origin(bad), "{bad}");
        }
    }
}
