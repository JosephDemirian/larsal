//! Larsal's sync server (E16; spec SYN-01, SYN-02): one binary that stores
//! locked vault files for Larsal's clients and never opens them (P16).
//!
//! E16-S3 is the skeleton: [`data`] opens the data folder (SYN-02.1),
//! [`tls`] makes the demo certificate at the first start and gives its
//! fingerprint (SYN-01.2, P17), and [`http`] serves HTTPS on 127.0.0.1 with
//! the head and body limits, the timeouts and the health route (SYN-01.1,
//! SYN-01.3, SYN-01.9 to SYN-01.11, SYN-01.13, SYN-01.14). E16-S4 adds the
//! SQLite store (`store.rs`, SYN-02.2, SYN-02.3), the content-addressed
//! vault files with the compare-and-swap commit and the sweep at start
//! (`blobs.rs`, SYN-02.4 to SYN-02.8) and the vault routes (`vaults.rs`,
//! SYN-01.6). E16-S5 adds accounts, devices, the one-time challenge, the
//! signature check, sessions, revoke, 401 and 429 (`accounts.rs`,
//! `auth.rs`; SYN-04, SYN-01.5, SYN-01.12) and the request log line
//! (SYN-01.13). E17-S1 adds the account keys, the key-file part wraps and
//! the recovery sign-in (`keys.rs`; SYN-06.6, SYN-06.9, SYN-06.12) and the
//! upload signature of every vault version (`vaults.rs`, SYN-01.7). E17-S2
//! adds a new Mac by approval (`approvals.rs`; SYN-06.11, SYN-05), which
//! replaces SYN-04.11's test helper. E17-S3 adds the device list and sign
//! out everywhere (`accounts.rs`; SYN-04.8, SYN-04.9), the pending device
//! an approval's seal registers until N confirms, and the sweep of the
//! requests past their 15 minutes at the start. E18-S2 adds the signed
//! member list's routes (`groups.rs`; SHR-02.7, SHR-02.8, SHR-02.15).
//!
//! E20-S4 serves the web vault, off unless its start settings are given
//! ([`web`]; WEB-02): the files of one folder, checked at the start against
//! their signed release manifest and served from memory, with the certificate
//! given at the start and strict headers on every reply.
//!
//! E20-S5 lets a browser sign in to the web vault with its passkey
//! (`webauthn.rs`; WEB-03): a new one joins by an approval code as a Mac does
//! (SYN-06.15), and its session serves a short list of routes (SYN-04.13).
//! E20-S7 (`webauthn/join.rs`) lets one join by the Recovery Kit with no Mac
//! (SYN-06.16) and one that has joined claim a code with its own session
//! (SYN-06.17); the device list gives each browser's proof (SYN-04.14).
//!
//! Guarantees: the server listens on 127.0.0.1 only (architecture "Rules for
//! this part" 5); every request is untrusted, and no reply holds text from
//! a request. Its network and TLS code is the exception of P20 (LD-263 (18)):
//! tokio-rustls, rustls, ring, and rcgen for the TLS certificate and key
//! only; the X25519MLKEM768 key exchange group of its TLS is larsal-crypto's
//! (CRY-05.11, E25-S5). Every other hash comes from larsal-crypto.
#![forbid(unsafe_code)]
// Rust rule 4: requests come from the network. Test code is exempt via clippy.toml.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![deny(missing_docs)]

pub mod web;

mod accounts;
mod approvals;
mod auth;
mod blobs;
pub mod data;
mod groups;
pub mod http;
mod keys;
mod store;
pub mod tls;
mod vaults;
mod webauthn;
mod wraps;

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpListener;

/// Why the server cannot start, in plain words. It never holds a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// One line of the server's log, on standard error (LD-321 (4): no
/// tracing crate). Callers give counts, statuses, route names, vault ids
/// and their own words only: never a header, a token, a nonce, a
/// signature, a code or request bytes (SYN-01.13).
// ponytail: plain stderr lines, no levels or filter; add them when a
// hosted server needs them (E19).
pub(crate) fn log(line: fmt::Arguments<'_>) {
    #[cfg(any(test, feature = "test-seams"))]
    LOGGED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(line.to_string());
    eprintln!("larsal-server: {line}");
}

/// Tests only: every line [`log`] wrote in this process
/// ([`TestSeams::log_lines`]).
// ponytail: one list for every server of the process, never emptied; a
// list of each server's own when a test needs only those.
#[cfg(any(test, feature = "test-seams"))]
static LOGGED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// A server ready to serve: its data folder is open, its certificate
/// loaded and its port bound on 127.0.0.1.
pub struct Server {
    listener: TcpListener,
    certificate: tls::Certificate,
    config: Arc<http::Config>,
    blobs: Arc<blobs::Blobs>,
    auth: Arc<auth::Auth>,
    web: Option<Arc<web::Site>>,
}

impl Server {
    /// Opens the data folder at `data` (made at the first start, SYN-02.1),
    /// locks it for this server, opens the store and sweeps what a crash
    /// left (SYN-02.2, SYN-02.6), loads or makes the demo certificate
    /// (SYN-01.2) and binds 127.0.0.1:`port` (0 asks the system for a free
    /// port). A sign-in signs the origin `https://127.0.0.1:<bound port>`
    /// (SYN-04.4).
    ///
    /// # Errors
    /// The folder is not safe or cannot be read or written, another server
    /// uses it, the store is from a newer server or fails, the certificate
    /// files are damaged, or the port cannot be bound.
    pub async fn start(
        data: &std::path::Path,
        port: u16,
        config: http::Config,
    ) -> Result<Self, Error> {
        Self::start_web(data, port, config, None, &web::Settings::default()).await
    }

    /// [`Server::start`] with the origin a sign-in signs (`sign_in`, SYN-04.4;
    /// `None` is the one of `start`) and the web vault's settings (WEB-02.1).
    /// With the web vault on, its folder, its manifest and its certificate are
    /// checked first, before the data folder and the port are touched
    /// (WEB-02.9), and the server presents the certificate given to it.
    ///
    /// # Errors
    /// As `start`; `sign_in` is not `https://<host>:<port>`; or the first
    /// failed check of WEB-02.9, with its message's id and words.
    pub async fn start_web(
        data: &std::path::Path,
        port: u16,
        config: http::Config,
        sign_in: Option<&str>,
        web: &web::Settings,
    ) -> Result<Self, Error> {
        if sign_in.is_some_and(|origin| !web::is_sign_in_origin(origin)) {
            return Err(Error::new(
                "the sign-in origin must be https://<host>:<port>, the host in lower case and the port written",
            ));
        }
        let local = larsal_proto::signin::origin("127.0.0.1", port);
        let (given, site) = web::check(web, sign_in.unwrap_or(&local))?.unzip();
        let folder = data::open(data).await?;
        let blobs = Arc::new(blobs::Blobs::open(&folder)?);
        let certificate = match given {
            Some(given) => given,
            None => tls::Certificate::load_or_make(&folder)?,
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .map_err(|e| Error::new(format!("cannot listen on 127.0.0.1:{port}: {e}")))?;
        let bound = listener
            .local_addr()
            .map_err(|e| Error::new(format!("cannot read the bound address: {e}")))?;
        let origin = larsal_proto::signin::origin(&bound.ip().to_string(), bound.port());
        let origin = sign_in.map_or(origin, str::to_owned);
        let mut auth = auth::Auth::new(origin)?;
        let web_origin = web.origin.as_deref();
        auth.web = web_origin.map(webauthn::WebOrigin::of).transpose()?;
        let auth = Arc::new(auth);
        // E17-S3 (ruling (10) (f)): every approval request past its 15
        // minutes ends at the start, with the pending device it registered.
        blobs.store(|db| store::sweep(db, auth.now()))?;
        Ok(Self {
            listener,
            certificate,
            config: Arc::new(config),
            blobs,
            auth,
            web: site.map(Arc::new),
        })
    }

    /// The address the server listens on.
    ///
    /// # Errors
    /// The system cannot tell the bound address.
    pub fn address(&self) -> Result<SocketAddr, Error> {
        self.listener
            .local_addr()
            .map_err(|e| Error::new(format!("cannot read the bound address: {e}")))
    }

    /// The certificate the server presents.
    #[must_use]
    pub fn certificate(&self) -> &tls::Certificate {
        &self.certificate
    }

    /// Serves until the process ends.
    ///
    /// # Errors
    /// The certificate's key does not fit rustls.
    pub async fn serve(self) -> Result<(), Error> {
        let tls = self.certificate.server_config()?;
        let web = self.web;
        http::serve(self.listener, tls, self.config, self.blobs, self.auth, web).await;
        Ok(())
    }

    /// The test seams of this server ([`TestSeams`]).
    #[cfg(any(test, feature = "test-seams"))]
    #[must_use]
    pub fn test_seams(&self) -> TestSeams {
        TestSeams {
            blobs: self.blobs.clone(),
            auth: self.auth.clone(),
        }
    }
}

/// Tests only: built with the `test-seams` feature, which only larsal-server's
/// own tests and larsal-sync's test server turn on, so a release server has
/// none of this. Seven seams: the test clock (`set_clock`), the switch that
/// lets an account with no keys row upload unsigned (`allow_unsigned`, E16's
/// tests), the request log (`requests`), the refused uploads
/// (`refuse_uploads`) and the refused sessions (`refuse_sessions`), these
/// three E16-S9's, the web vault's challenge with a known nonce
/// (`open_challenge`, E20-S5) and the log's lines (`log_lines`, E20-S7). No
/// seam writes a device row: a second device joins
/// only by approval (SYN-06.11) or by Recovery Kit (SYN-06.12), as on a
/// release server (E17-S2's ruling (7)).
#[cfg(any(test, feature = "test-seams"))]
#[derive(Clone)]
pub struct TestSeams {
    blobs: Arc<blobs::Blobs>,
    auth: Arc<auth::Auth>,
}

#[cfg(any(test, feature = "test-seams"))]
impl TestSeams {
    /// Sets the server's clock to `seconds` since 1970; 0 gives the system
    /// clock back. Every expiry and rate limit window reads this clock.
    pub fn set_clock(&self, seconds: u64) {
        self.auth
            .fixed
            .store(seconds, std::sync::atomic::Ordering::SeqCst);
    }

    /// SYN-01.7 for the tests of E16 only: with `on`, an account with no
    /// keys row may upload with no `Upload-Signature`, as before E17-S1, and
    /// the version is stored with no signature. An account with keys must
    /// sign whatever this says. Off when the server starts.
    pub fn allow_unsigned(&self, on: bool) {
        self.blobs
            .unsigned
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// E16-S9: this server's request log lines (SYN-01.13) in order, and the
    /// connections it accepted, a handshake with no request among them.
    #[must_use]
    pub fn requests(&self) -> (Vec<String>, u64) {
        self.auth
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// E16-S9: the next `count` uploads answer 412, as if another Mac had
    /// committed first (SYN-03.6).
    pub fn refuse_uploads(&self, count: u32) {
        self.blobs
            .refuse
            .store(count, std::sync::atomic::Ordering::SeqCst);
    }

    /// E16-S9 round 2 (C1-04): with `on`, every session route and every
    /// sign-in (the challenge and the sign-in) answers 401, logged as any
    /// request, as for a session the server no longer accepts (SYN-03.10);
    /// off serves them again. Off when the server starts.
    pub fn refuse_sessions(&self, on: bool) {
        self.auth
            .refused
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// E20-S5: opens a challenge of the web vault with the nonce a test
    /// names, in all else as the routes do (WEB-03.4), so an answer a browser
    /// once gave can be sent again: a sign-in's, or with `registration` (the
    /// approval's id and the user handle) a new passkey's.
    ///
    /// # Errors
    /// The challenge cannot be stored.
    pub fn open_challenge(
        &self,
        nonce: &[u8; 32],
        registration: Option<(larsal_proto::messages::Id, [u8; 64])>,
    ) -> Result<(), Error> {
        webauthn::open_challenge(&self.blobs, &self.auth, nonce, registration)
    }

    /// E20-S7 round 2 (C2-6): every line the log took in this process, of
    /// every server in it, in order: what a test searches for a secret, more
    /// than the request lines of `requests`.
    #[must_use]
    pub fn log_lines(&self) -> Vec<String> {
        LOGGED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[cfg(test)]
mod tests {
    /// P22, LD-303 (4): SQLite is built from libsqlite3-sys's bundled
    /// source, not taken from macOS: the library that runs is the version
    /// of the bundled header.
    #[test]
    fn p22_sqlite_is_built_from_its_bundled_source() {
        assert_eq!(
            rusqlite::version_number(),
            rusqlite::ffi::SQLITE_VERSION_NUMBER
        );
        assert_eq!(rusqlite::version(), "3.53.2");
    }

    /// SYN-04 T14 as E17-S2 rewrites it (ruling (7)), with E16-S9's seams:
    /// no seam writes a device row. The seams are, in order, the clock
    /// (set_clock), the unsigned switch (allow_unsigned), the request log
    /// (requests), the refused uploads (refuse_uploads), the refused
    /// sessions (refuse_sessions), from E20-S5, the web vault's challenge
    /// with a known nonce (open_challenge) and, from E20-S7, the log's lines
    /// (log_lines), and none opens the store or names a
    /// device; the store writes a device row in one place, which only
    /// sign-up, the recovery sign-in, the approval's seal and, from E20-S7, a
    /// browser's registration call.
    #[test]
    fn syn04_t14_no_seam_writes_a_device_row() {
        let lib = include_str!("lib.rs");
        let seams = lib
            .split("impl TestSeams {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .unwrap();
        let names: Vec<&str> = seams
            .split("pub fn ")
            .skip(1)
            .map(|f| f.split('(').next().unwrap_or(""))
            .collect();
        assert_eq!(
            names,
            [
                "set_clock",
                "allow_unsigned",
                "requests",
                "refuse_uploads",
                "refuse_sessions",
                "open_challenge",
                "log_lines"
            ],
            "the seams"
        );
        for word in [
            "store(|",
            "store::",
            "INSERT",
            "insert_device",
            "add_device",
            "device",
        ] {
            assert!(!seams.contains(word), "a seam names {word}");
        }
        let store = include_str!("store.rs");
        let web = include_str!("store/web.rs");
        assert_eq!(store.matches("INSERT INTO devices").count(), 1);
        assert_eq!(web.matches("INSERT INTO devices").count(), 0);
        let callers = |file: &'static str| -> Vec<&str> {
            file.split("\npub(crate) fn ")
                .filter(|f| f.contains("insert_device(&tx"))
                .map(|f| f.split('(').next().unwrap_or(""))
                .collect()
        };
        assert_eq!(
            (callers(store), callers(web)),
            (
                vec!["create_account", "recover_device", "seal_approval"],
                vec!["register"]
            ),
            "the only writers of a device row"
        );
    }
}
