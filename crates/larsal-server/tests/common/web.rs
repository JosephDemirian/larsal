//! A demo web folder, its certificate and the TEST release key, for the tests
//! of WEB-02 (E20-S4): shared by `web02.rs` and by the tests inside `web.rs`.
#![allow(dead_code)]

use larsal_crypto::base64::{Form, encode};
use larsal_crypto::secret::SecretBytes;
use larsal_crypto::{hash, pq, sign};
use rcgen::{CertificateParams, KeyPair};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

/// The TEST release key (CRY-05.20): demo test data, made once with
/// `pq::identity_keypair`. E14 replaces it with the real one, whose private
/// key never enters this repository (D7).
pub fn release_key() -> SecretBytes {
    let text = include_str!("../data/web/test-release-key.hex");
    let hex = text.lines().find(|l| !l.starts_with('#')).unwrap();
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    let byte = |pair: &[u8; 2]| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16);
    SecretBytes::new(pairs.iter().map(|p| byte(p).unwrap()).collect())
}

/// A web folder's files by path; a `BTreeMap` holds them in byte order, the
/// manifest's order.
pub type Files = BTreeMap<String, Vec<u8>>;

/// Every path of WEB-02.4 with demo bytes: an `app.css` that names Option A's
/// seven fonts, and the smallest WebAssembly module.
pub fn files() -> Files {
    let fonts = [
        "Phosphor",
        "Phosphor-Fill",
        "ibm-plex-mono-latin-400-normal",
        "ibm-plex-mono-latin-500-normal",
        "ibm-plex-sans-latin-400-normal",
        "ibm-plex-sans-latin-500-normal",
        "ibm-plex-sans-latin-600-normal",
    ];
    let face =
        |f: &&str| format!("@font-face {{ font-family: {f}; src: url(\"fonts/{f}.woff2\"); }}\n");
    let css: String = fonts.iter().map(face).collect();
    let mut files: Files = [
        ("app.css", css.as_str()),
        ("app.js", "export {};\n"),
        ("fonts/IBM-Plex-OFL.txt", "a demo licence text\n"),
        ("fonts/Phosphor-LICENSE.txt", "another demo licence text\n"),
        ("index.html", "<!doctype html>\n<title>Demo</title>\n"),
        ("vault.wasm", "\0asm\u{1}\0\0\0"),
    ]
    .map(|(path, text)| (path.to_owned(), text.as_bytes().to_vec()))
    .into();
    for f in fonts {
        files.insert(format!("fonts/{f}.woff2"), format!("demo font {f}").into());
    }
    files
}

/// The manifest of `files` in WEB-02.8's form.
pub fn manifest(files: &Files) -> Vec<u8> {
    let line = |(path, bytes): (&String, &Vec<u8>)| {
        let sha256 = hash::sha256(&[bytes]);
        let hex: String = sha256.expose().iter().map(|b| format!("{b:02x}")).collect();
        format!("{hex}  {path}\n")
    };
    files.iter().map(line).collect::<String>().into_bytes()
}

/// `key`'s composite signature of `manifest` under `label` for the server
/// version `version` (WEB-02.8).
pub fn signature_by(key: &SecretBytes, label: &str, version: &str, manifest: &[u8]) -> Vec<u8> {
    let signed = sign::field_list(&[label.as_bytes(), version.as_bytes(), manifest]).unwrap();
    pq::composite_sign(key, &signed).unwrap()
}

/// The release signature of `manifest`, by the TEST release key.
pub fn signature(manifest: &[u8]) -> Vec<u8> {
    let version = env!("CARGO_PKG_VERSION");
    signature_by(
        &release_key(),
        "larsal-release-manifest-v1",
        version,
        manifest,
    )
}

/// Writes `files`, their manifest and its signature to a new folder `at`.
pub fn write(at: &Path, files: &Files) {
    for (path, bytes) in files {
        let path = at.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }
    sign_folder(at, &manifest(files));
}

/// Writes `manifest` and its signature to the folder `at`.
pub fn sign_folder(at: &Path, manifest: &[u8]) {
    fs::write(at.join("release-manifest.txt"), manifest).unwrap();
    fs::write(at.join("release-manifest.sig"), signature(manifest)).unwrap();
}

/// A certificate for E7-S7b's test names with its key, as PEM files.
pub struct TestCertificate {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub der: Vec<u8>,
}

/// Writes a certificate for `site-a.test`, `site-b.test` and
/// `sub.site-a.test` with the key `key` to the folder `at`, its files named
/// after `name`: a second one for the same key is its renewal.
pub fn certificate(at: &Path, name: &str, key: &KeyPair) -> TestCertificate {
    let names = ["site-a.test", "site-b.test", "sub.site-a.test"];
    let mut params = CertificateParams::new(names.map(str::to_owned)).unwrap();
    params.serial_number = Some(name.as_bytes().to_vec().into());
    let der = params.self_signed(key).unwrap().der().to_vec();
    let made = TestCertificate {
        cert: at.join(format!("{name}-cert.pem")),
        key: at.join(format!("{name}-key.pem")),
        der,
    };
    fs::write(&made.cert, pem("CERTIFICATE", &made.der)).unwrap();
    fs::write(&made.key, pem("PRIVATE KEY", &key.serialize_der())).unwrap();
    fs::set_permissions(&made.key, fs::Permissions::from_mode(0o600)).unwrap();
    made
}

/// `der` as a PEM block (RFC 7468).
pub fn pem(label: &str, der: &[u8]) -> String {
    let text = encode(Form::Padded, der);
    format!("-----BEGIN {label}-----\n{text}\n-----END {label}-----\n")
}
