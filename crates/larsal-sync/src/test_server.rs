//! Tests only (the `test-server` feature; larsal-sync's own tests and
//! larsal-ffi's turn it on, never a product build): servers on 127.0.0.1 for
//! the sync tests, and a clock that moves only when told.
//!
//! - [`larsal_server`]: Larsal's own server in process on 127.0.0.1:0 with its
//!   first-start certificate and its test clock (LD-327 (6)). It lets an
//!   account with no keys row upload unsigned, as E16's callers do
//!   (`TestSeams::allow_unsigned`); [`larsal_server_strict`] keeps a release
//!   server's rule (E17-S1). No seam writes a device row (E17-S2): a second
//!   device comes only through the approval ([`approve`], SYN-06.11) or the
//!   Recovery Kit.
//! - [`Memory`]: the device store of `account.rs` as a map, never a
//!   keychain (LD-317 (2)).
//! - [`Scripted`]: a TLS server on 127.0.0.1:0 with its own self-signed
//!   certificate that answers each request as the test says, for the
//!   replies Larsal's server never gives (endless 412, a rolled-back
//!   version, 429); it answers `GET /v1/account/keys` with 404 unless the
//!   script says otherwise, as an account of E16 without keys. As
//!   [`Scripted::proxy`] it passes every request on to an [`LarsalServer`]
//!   and keeps each request and reply as read: the test proxy of SYN-04 T13
//!   and SYN-03 T24. As [`Scripted::relay`] it may change a request's or a
//!   reply's body on the way: the relay in the middle of SYN-05 T03 and T04
//!   and SYN-06 T10 (E17-S2). [`Scripted::with_tls`] offers only the
//!   groups and versions a test names, and [`Scripted::tap`] holds
//!   Larsal's own TLS configuration in front of an [`LarsalServer`];
//!   [`Scripted::agreed`] reads from rustls what each connection agreed
//!   (CRY-05 T20). Every one offers Larsal's X25519MLKEM768 group from
//!   larsal-crypto first, on rustls's ring provider (CRY-05.11, E25-S5).
//! - [`Hellos`]: a server that records each ClientHello and closes the
//!   connection unanswered (CRY-05 T20).
//! - [`approve`]: SYN-06.11 between two clients, both users choosing Codes
//!   match after comparing the codes (E17-S2).
//!
//! Every socket is on 127.0.0.1; nothing reaches another host.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use crate::account::{AccountFail, Keep};
use crate::approval::{NSealed, Polled};
use crate::client::{Server, Signer};
use crate::sync::Clock;
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_proto::messages::DeviceId;
use rustls::crypto::ring::default_provider;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    SupportedProtocolVersion,
};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// What [`Scripted::agreed`] names, for callers without their own rustls.
pub use rustls::{NamedGroup, ProtocolVersion};

/// A clock that moves only when told or slept on; it keeps every wait.
#[derive(Debug, Default)]
pub struct TestClock {
    now: AtomicU64,
    pub waits: Mutex<Vec<u64>>,
}

impl TestClock {
    pub fn at(ms: u64) -> Arc<Self> {
        let c = Arc::new(Self::default());
        c.now.store(ms, Ordering::SeqCst);
        c
    }

    pub fn advance(&self, ms: u64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }

    pub fn waits(&self) -> Vec<u64> {
        self.waits.lock().unwrap().clone()
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn sleep_ms(&self, ms: u64) {
        self.waits.lock().unwrap().push(ms);
        self.advance(ms);
    }
}

/// A data folder, deleted on drop.
pub struct Scratch(pub PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A fresh folder name under the system's temp folder.
pub fn scratch(tag: &str) -> Scratch {
    let mut name = [0u8; 8];
    larsal_crypto::random::fill(&mut name).unwrap();
    let hex: String = name.iter().map(|b| format!("{b:02x}")).collect();
    Scratch(std::env::temp_dir().join(format!("larsal-sync-{tag}-{hex}")))
}

/// Larsal's server, serving on its own thread until the test process ends.
pub struct LarsalServer {
    pub port: u16,
    pub der: Vec<u8>,
    pub pin: [u8; 32],
    pub seams: larsal_server::TestSeams,
    /// The server's own TLS configuration (its certificate, key and key
    /// exchange groups), for [`Scripted::tap`].
    pub tls: Arc<ServerConfig>,
    pub _data: Scratch,
}

impl LarsalServer {
    pub fn address(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }
}

/// Starts larsal-server on 127.0.0.1:0 with a fresh data folder and its
/// first-start certificate; an account with no keys row may upload with no
/// signature (E16's tests, which make no account keys).
pub fn larsal_server() -> LarsalServer {
    let s = larsal_server_strict();
    s.seams.allow_unsigned(true);
    s
}

/// [`larsal_server`] with a release server's rule: every vault upload is
/// signed by the account's identity key (SYN-01.7, E17-S1).
pub fn larsal_server_strict() -> LarsalServer {
    larsal_server_with(
        larsal_server::http::Config::default(),
        larsal_server::web::Settings::default(),
    )
}

/// [`larsal_server_strict`] with these limits and this web vault (WEB-02.1;
/// E20-S7): with one, a Mac signs for the web origin ([`Server::sign_for`]).
pub fn larsal_server_with(
    config: larsal_server::http::Config,
    web: larsal_server::web::Settings,
) -> LarsalServer {
    let data = scratch("server");
    let root = data.0.clone();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let origin = web.origin.as_deref();
            let server = larsal_server::Server::start_web(&root, 0, config, origin, &web)
                .await
                .unwrap();
            let cert = server.certificate();
            let started = (
                server.address().unwrap().port(),
                cert.der().to_vec(),
                server.test_seams(),
                cert.server_config().unwrap(),
            );
            tx.send(started).unwrap();
            server.serve().await.unwrap();
        });
    });
    let (port, der, seams, tls) = rx.recv_timeout(Duration::from_secs(30)).unwrap();
    let pin = sha256(&der);
    LarsalServer {
        port,
        der,
        pin,
        seams,
        tls,
        _data: data,
    }
}

/// E16-S9: Larsal's server in process on 127.0.0.1 for the app's own tests
/// (larsal-ffi's `test-seams`): its data folder, and so its first-start
/// certificate, under the test's own folder `data`. Unlike
/// [`larsal_server`] it stops: [`Demo::stop`] closes its port (offline) and
/// [`Demo::start_again`] serves the same folder on the same port.
pub struct Demo {
    data: PathBuf,
    port: u16,
    fingerprint: String,
    /// The running server's; they hold its store, and so its folder's lock.
    seams: Option<larsal_server::TestSeams>,
    running: Option<(tokio::sync::oneshot::Sender<()>, thread::JoinHandle<()>)>,
}

impl Demo {
    /// Starts the server on 127.0.0.1 with a free port and the folder `data`.
    ///
    /// # Errors
    /// The server does not start, in its own words.
    pub fn start(data: &std::path::Path) -> Result<Self, String> {
        Self::serve(data.to_path_buf(), 0)
    }

    fn serve(data: PathBuf, port: u16) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let root = data.clone();
        let thread = thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                let _ = tx.send(Err("no runtime".to_owned()));
                return;
            };
            runtime.block_on(async move {
                let config = larsal_server::http::Config::default();
                let server = match larsal_server::Server::start(&root, port, config).await {
                    Ok(server) => server,
                    Err(e) => {
                        let _ = tx.send(Err(e.to_string()));
                        return;
                    }
                };
                let bound = server.address().map(|a| a.port()).unwrap_or(0);
                let printed = server.certificate().fingerprint();
                let _ = tx.send(Ok((bound, printed, server.test_seams())));
                let serving = tokio::spawn(server.serve());
                let _ = stopped.await;
                serving.abort();
            });
            // The runtime ends here: every connection with it, and the port closes.
        });
        let (port, fingerprint, seams) = rx
            .recv_timeout(Duration::from_secs(30))
            .map_err(|e| e.to_string())??;
        Ok(Self {
            data,
            port,
            fingerprint,
            seams: Some(seams),
            running: Some((stop, thread)),
        })
    }

    /// The server's port on 127.0.0.1.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The fingerprint the server printed at its start (SYN-01.2).
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The running server's test seams; none while it is stopped.
    #[must_use]
    pub fn seams(&self) -> Option<&larsal_server::TestSeams> {
        self.seams.as_ref()
    }

    /// Whether the server serves now.
    #[must_use]
    pub fn running(&self) -> bool {
        self.running.is_some()
    }

    /// Stops the server: its port closes and every connection ends.
    pub fn stop(&mut self) {
        if let Some((stop, thread)) = self.running.take() {
            let _ = stop.send(());
            let _ = thread.join();
        }
        self.seams = None;
    }

    /// Serves the same folder on the same port again; `fresh_certificate`
    /// first deletes the certificate, so the server makes another one.
    ///
    /// # Errors
    /// The server does not start, in its own words.
    pub fn start_again(&mut self, fresh_certificate: bool) -> Result<(), String> {
        self.stop();
        if fresh_certificate {
            for file in ["cert.der", "key.der"] {
                std::fs::remove_file(self.data.join("tls").join(file))
                    .map_err(|e| e.to_string())?;
            }
        }
        let next = Self::serve(self.data.clone(), self.port)?;
        *self = next;
        Ok(())
    }
}

impl Drop for Demo {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    crate::sync::hash(bytes)
}

/// `account.rs`'s device store as a map (LD-317 (2)): every value is a
/// `SecretBytes`, wiped on drop.
#[derive(Default)]
pub struct Memory(pub Mutex<std::collections::BTreeMap<String, SecretBytes>>);

impl Keep for Memory {
    fn put(&self, label: &str, secret: &SecretBytes) -> Result<(), AccountFail> {
        let copy = SecretBytes::new(secret.expose().to_vec());
        self.0.lock().unwrap().insert(label.to_owned(), copy);
        Ok(())
    }

    fn get(&self, label: &str) -> Option<SecretBytes> {
        let map = self.0.lock().unwrap();
        map.get(label)
            .map(|s| SecretBytes::new(s.expose().to_vec()))
    }

    fn remove(&self, label: &str) -> Result<(), AccountFail> {
        self.0.lock().unwrap().remove(label);
        Ok(())
    }
}

/// One request as the server read it.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    /// Names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The bytes as they came: head and body.
    pub raw: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// One reply a script gives.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(status: u16, body: &[u8]) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.to_vec(),
        }
    }

    pub fn with(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {} X\r\n", self.status).into_bytes();
        for (n, v) in &self.headers {
            out.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
        }
        if self.status != 304 && self.status != 204 {
            out.extend_from_slice(format!("Content-Length: {}\r\n", self.body.len()).as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }
}

/// Every request read, in order, with the raw reply sent.
pub type Seen = Arc<Mutex<Vec<(Request, Vec<u8>)>>>;

type Script = dyn Fn(&Request) -> Response + Send + Sync;

/// What each connection's handshake agreed, read from rustls on the server's
/// side: the TLS version and the key exchange group, in order.
pub type Agreed = Arc<Mutex<Vec<(Option<ProtocolVersion>, Option<NamedGroup>)>>>;

/// A scripted server on 127.0.0.1:0 with its own self-signed certificate.
pub struct Scripted {
    pub port: u16,
    pub pin: [u8; 32],
    /// Every request read, in order, with the raw reply sent.
    pub seen: Seen,
    /// What each connection that sent a request agreed.
    pub agreed: Agreed,
}

impl Scripted {
    pub fn address(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    /// The requests read so far.
    pub fn requests(&self) -> Vec<Request> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|(r, _)| r.clone())
            .collect()
    }

    /// The requests read so far with this method, but for the account
    /// routes of E17: `PUT /v1/account/keys` (SYN-06.1) and
    /// `PUT …/keypart` (SYN-06.9). E16's counts are of the vault uploads,
    /// and since E17-S2 larsal-ffi's test Macs get account keys at sign-up
    /// and pass a vault's part through the server.
    pub fn count(&self, method: &str) -> usize {
        self.requests()
            .iter()
            .filter(|r| {
                r.method == method && r.path != "/v1/account/keys" && !r.path.ends_with("/keypart")
            })
            .count()
    }

    /// What each connection that sent a request agreed, in order.
    pub fn agreed(&self) -> Vec<(Option<ProtocolVersion>, Option<NamedGroup>)> {
        self.agreed.lock().unwrap().clone()
    }

    /// A server whose every reply is `script`'s, except `GET
    /// /v1/account/keys`, which is 404 (an account without keys, as E16's;
    /// E17-S2's fail-closed download asks for it).
    pub fn new(script: impl Fn(&Request) -> Response + Send + Sync + 'static) -> Self {
        Self::with_tls(groups(), rustls::DEFAULT_VERSIONS, script)
    }

    /// [`Scripted::new`] on a server that offers only `groups`, at
    /// `versions` only.
    pub fn with_tls(
        groups: Vec<&'static dyn SupportedKxGroup>,
        versions: &[&'static SupportedProtocolVersion],
        script: impl Fn(&Request) -> Response + Send + Sync + 'static,
    ) -> Self {
        let script: Arc<Script> = Arc::new(script);
        let (config, pin) = self_signed(groups, versions);
        Self::serve(config, pin, move |request: &Request| {
            if request.method == "GET" && request.path == "/v1/account/keys" {
                return Ok(Response::new(404, br#"{"error":"not_found"}"#).bytes());
            }
            let reply = script(request).bytes();
            Ok(reply)
        })
    }

    /// The test proxy: every request goes on to `to` unchanged, over its
    /// own TLS connection that trusts only `to`'s certificate; the client
    /// pins this proxy's certificate.
    pub fn proxy(to: &LarsalServer) -> Self {
        Self::proxy_with(to, |_| None)
    }

    /// [`Scripted::proxy`], except that a request `answer` answers gets
    /// that reply and does not reach `to` (a server that lies, E17-S1).
    pub fn proxy_with(
        to: &LarsalServer,
        answer: impl Fn(&Request) -> Option<Response> + Send + Sync + 'static,
    ) -> Self {
        let tls = self_signed(groups(), rustls::DEFAULT_VERSIONS);
        Self::through(to, tls, answer)
    }

    /// E18-S3: [`Scripted::proxy_with`] whose `lost` may drop the reply (its
    /// head) to a request `to` took: the connection closes with nothing sent.
    pub fn losing(
        to: &LarsalServer,
        answer: impl Fn(&Request) -> Option<Response> + Send + Sync + 'static,
        lost: impl Fn(&Request, &[u8]) -> bool + Send + Sync + 'static,
    ) -> Self {
        let config = trusting(to);
        let port = to.port;
        let (tls, pin) = self_signed(groups(), rustls::DEFAULT_VERSIONS);
        Self::serve(tls, pin, move |request: &Request| {
            if let Some(reply) = answer(request) {
                return Ok(reply.bytes());
            }
            let (mut reply, body) = forward(&config, port, &request.raw)?;
            if lost(request, &reply) {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            reply.extend_from_slice(&body);
            Ok(reply)
        })
    }

    /// CRY-05 T20: [`Scripted::proxy`] with Larsal's own TLS configuration
    /// (`to`'s certificate, key and groups), so a client pinned to `to`
    /// takes it for Larsal's server, and [`Scripted::agreed`] reads what
    /// Larsal's server agrees with it.
    pub fn tap(to: &LarsalServer) -> Self {
        Self::through(to, (to.tls.clone(), to.pin), |_| None)
    }

    fn through(
        to: &LarsalServer,
        (tls, pin): (Arc<ServerConfig>, [u8; 32]),
        answer: impl Fn(&Request) -> Option<Response> + Send + Sync + 'static,
    ) -> Self {
        let config = trusting(to);
        let port = to.port;
        Self::serve(tls, pin, move |request: &Request| {
            if let Some(reply) = answer(request) {
                return Ok(reply.bytes());
            }
            let (head, body) = forward(&config, port, &request.raw)?;
            let mut reply = head;
            reply.extend_from_slice(&body);
            Ok(reply)
        })
    }

    /// E17-S2: a relay in the middle. `request` may give a request a new
    /// body before it goes on to `to`; `reply` may give the reply a new body
    /// before the client reads it (status and other fields as `to` sent
    /// them). Each request and reply is kept as the client sent and read it.
    pub fn relay(
        to: &LarsalServer,
        request: impl Fn(&Request) -> Option<Vec<u8>> + Send + Sync + 'static,
        reply: impl Fn(&Request, &[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> Self {
        let config = trusting(to);
        let port = to.port;
        let (tls, pin) = self_signed(groups(), rustls::DEFAULT_VERSIONS);
        Self::serve(tls, pin, move |q: &Request| {
            let raw = match request(q) {
                Some(body) => with_body(&q.raw[..q.raw.len() - q.body.len()], &body),
                None => q.raw.clone(),
            };
            let (head, body) = forward(&config, port, &raw)?;
            Ok(match reply(q, &body) {
                Some(body) => with_body(&head, &body),
                None => {
                    let mut out = head;
                    out.extend_from_slice(&body);
                    out
                }
            })
        })
    }

    fn serve(
        config: Arc<ServerConfig>,
        pin: [u8; 32],
        answer: impl Fn(&Request) -> io::Result<Vec<u8>> + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let agreed: Agreed = Arc::default();
        let (log, deals) = (seen.clone(), agreed.clone());
        let answer = Arc::new(answer);
        thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let (config, log, answer) = (config.clone(), log.clone(), answer.clone());
                let deals = deals.clone();
                thread::spawn(move || {
                    let Ok(conn) = ServerConnection::new(config) else {
                        return;
                    };
                    let mut s = StreamOwned::new(conn, tcp);
                    let mut first = true;
                    // A closed connection or a refused handshake ends it.
                    while let Ok(request) = read_request(&mut s) {
                        if first {
                            let group = s.conn.negotiated_key_exchange_group();
                            let deal = (s.conn.protocol_version(), group.map(|g| g.name()));
                            deals.lock().unwrap().push(deal);
                            first = false;
                        }
                        let Ok(reply) = answer(&request) else {
                            return;
                        };
                        log.lock().unwrap().push((request, reply.clone()));
                        if s.write_all(&reply).and_then(|()| s.flush()).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Self {
            port,
            pin,
            seen,
            agreed,
        }
    }
}

/// The key exchange groups of every test server here (CRY-05.11, E25-S5):
/// Larsal's X25519MLKEM768 from larsal-crypto first, as Larsal's server
/// offers it, then rustls's ring groups.
fn groups() -> Vec<&'static dyn SupportedKxGroup> {
    let ring = default_provider().kx_groups;
    [vec![larsal_crypto::tls::X25519MLKEM768], ring].concat()
}

/// A self-signed certificate for 127.0.0.1 as a server config that offers
/// only `groups` at `versions`, with the certificate's pin.
fn self_signed(
    groups: Vec<&'static dyn SupportedKxGroup>,
    versions: &[&'static SupportedProtocolVersion],
) -> (Arc<ServerConfig>, [u8; 32]) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Larsal test server");
    let cert = params.self_signed(&key).unwrap();
    let der = cert.der().clone();
    let pin = sha256(&der);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let provider = CryptoProvider {
        kx_groups: groups,
        ..default_provider()
    };
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .unwrap();
    (Arc::new(config), pin)
}

/// The parts of one ClientHello that CRY-05.11 names, as their numbers:
/// `supported_versions` (extension 0x002b), `supported_groups` (0x000a) and
/// the groups of `key_share` (0x0033), in the order sent (RFC 8446 4.1.2,
/// 4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub versions: Vec<u16>,
    pub groups: Vec<u16>,
    pub shares: Vec<u16>,
}

/// CRY-05 T20: a server on 127.0.0.1:0 that reads each connection's
/// ClientHello, keeps its bytes and closes the connection with no answer,
/// so the client's handshake fails before it can send anything else.
pub struct Hellos {
    pub port: u16,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Hellos {
    pub fn record() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let log = seen.clone();
        thread::spawn(move || {
            for mut tcp in listener.incoming().flatten() {
                if let Ok(hello) = read_client_hello(&mut tcp) {
                    log.lock().unwrap().push(hello);
                }
            }
        });
        Self { port, seen }
    }

    pub fn address(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    /// Each ClientHello read so far, parsed.
    pub fn hellos(&self) -> Vec<Hello> {
        let seen = self.seen.lock().unwrap();
        seen.iter().map(|h| parse_hello(h).unwrap()).collect()
    }

    /// The bytes of extensions 0x002b, 0x000a and 0x0033 of each
    /// ClientHello read so far, as they were sent.
    pub fn extension_bytes(&self) -> Vec<Vec<(usize, Vec<u8>)>> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .map(|h| {
                extensions(h)
                    .unwrap()
                    .into_iter()
                    .filter(|(kind, _)| matches!(kind, 0x002b | 0x000a | 0x0033))
                    .map(|(kind, data)| (kind, data.to_vec()))
                    .collect()
            })
            .collect()
    }
}

/// The handshake bytes of one ClientHello: TLS records (type 22) read until
/// the message's own length is in.
fn read_client_hello(s: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut message = Vec::new();
    loop {
        let mut header = [0u8; 5];
        s.read_exact(&mut header)?;
        if header[0] != 22 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut fragment = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        s.read_exact(&mut fragment)?;
        message.extend_from_slice(&fragment);
        if let [_, a, b, c, ..] = message[..] {
            let length = (usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c);
            if message.len() >= 4 + length {
                return Ok(message);
            }
        }
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes([
        *b.get(at)?,
        *b.get(at + 1)?,
    ])))
}

/// The extensions of a ClientHello message (type 1), each as its type and
/// its bytes, read as RFC 8446 4.1.2 lays the message out.
fn extensions(m: &[u8]) -> Option<Vec<(usize, &[u8])>> {
    if *m.first()? != 1 {
        return None;
    }
    // Type and length (4), legacy_version (2), random (32).
    let mut at = 4 + 2 + 32;
    at += 1 + usize::from(*m.get(at)?); // legacy_session_id
    at += 2 + u16_at(m, at)?; // cipher_suites
    at += 1 + usize::from(*m.get(at)?); // legacy_compression_methods
    let end = at + 2 + u16_at(m, at)?;
    at += 2;
    let mut out = Vec::new();
    while at + 4 <= end {
        let (kind, length) = (u16_at(m, at)?, u16_at(m, at + 2)?);
        out.push((kind, m.get(at + 4..at + 4 + length)?));
        at += 4 + length;
    }
    Some(out)
}

/// The parts of a ClientHello that CRY-05.11 names.
fn parse_hello(m: &[u8]) -> Option<Hello> {
    fn list(b: &[u8]) -> Vec<u16> {
        let (pairs, _) = b.as_chunks::<2>();
        pairs.iter().map(|c| u16::from_be_bytes(*c)).collect()
    }
    let mut hello = Hello {
        versions: Vec::new(),
        groups: Vec::new(),
        shares: Vec::new(),
    };
    for (kind, data) in extensions(m)? {
        match kind {
            0x002b => hello.versions = list(data.get(1..)?),
            0x000a => hello.groups = list(data.get(2..)?),
            0x0033 => {
                let mut i = 2;
                while i + 4 <= data.len() {
                    hello
                        .shares
                        .push(u16::from_be_bytes([data[i], data[i + 1]]));
                    i += 4 + u16_at(data, i + 2)?;
                }
            }
            _ => {}
        }
    }
    Some(hello)
}

/// A TLS client that trusts only `to`'s certificate, as Larsal's own client
/// (CRY-05.11): Larsal's X25519MLKEM768 alone, TLS 1.3 alone, so Larsal's
/// server logs no classical handshake for what goes through a proxy.
fn trusting(to: &LarsalServer) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(to.der.clone())).unwrap();
    let provider = Arc::new(CryptoProvider {
        kx_groups: vec![larsal_crypto::tls::X25519MLKEM768],
        ..default_provider()
    });
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Sends `raw` to 127.0.0.1:`port` over a new TLS connection: the reply's
/// head and body.
fn forward(config: &Arc<ClientConfig>, port: u16, raw: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let name = ServerName::try_from("127.0.0.1").unwrap();
    let conn = ClientConnection::new(config.clone(), name).map_err(io::Error::other)?;
    let tcp = TcpStream::connect(("127.0.0.1", port))?;
    let mut tls = StreamOwned::new(conn, tcp);
    tls.write_all(raw)?;
    tls.flush()?;
    let (head, _) = read_head(&mut tls)?;
    let text = String::from_utf8_lossy(&head).into_owned();
    let status: u16 = text
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let length = if status == 304 || status == 204 {
        0
    } else {
        content_length(&text)
    };
    let mut body = vec![0u8; length];
    tls.read_exact(&mut body)?;
    Ok((head, body))
}

/// `head` (a request's or a reply's, ending in an empty line) with its
/// `Content-Length` set for `body`, then `body`.
fn with_body(head: &[u8], body: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(head).into_owned();
    let mut out = String::new();
    for line in text.trim_end_matches("\r\n").split("\r\n") {
        if !line.to_ascii_lowercase().starts_with("content-length:") {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

/// SYN-06.11 between `e` (holding the account's keys) and `n` (a client of
/// the same server with no device): N claims with the code E shows for
/// the device `key`, both poll until the codes are in, the codes are
/// compared (they must be equal), both users choose Codes match, E seals,
/// and N opens the seal. N's device is `n`'s from then on; N has not yet
/// read the account keys.
pub fn approve_to_seal<K1: Signer, K2: Signer>(
    e: &mut Server<K1>,
    n: &mut Server<K2>,
    key: K2,
    clock: &dyn Clock,
) -> Result<NSealed, AccountFail> {
    let approver = e.approval_start(clock)?;
    let typed = approver.code();
    let claimant = n.approval_claim(&typed, key, clock)?;
    drop(typed);
    // E answers the commitment; N reveals; E checks the reveal.
    let Polled::Waiting(approver) = approver.poll(e, clock)? else {
        panic!("E had a code before N revealed");
    };
    let Polled::Ready(n_compared) = claimant.poll(n, clock)? else {
        panic!("N saw no message (2)");
    };
    let Polled::Ready(e_compared) = approver.poll(e, clock)? else {
        panic!("E saw no reveal");
    };
    assert_eq!(
        e_compared.code(),
        n_compared.code(),
        "both screens show one code"
    );
    e_compared.codes_match().seal(e, clock)?;
    match n_compared.codes_match().poll(n, clock)? {
        Polled::Ready(sealed) => Ok(sealed),
        Polled::Waiting(_) => panic!("N saw no seal"),
    }
}

/// [`approve_to_seal`], then N's last step with `password` and `keep`
/// (SYN-06.11 step 6): N's device id.
pub fn approve<K1: Signer, K2: Signer>(
    e: &mut Server<K1>,
    n: &mut Server<K2>,
    key: K2,
    clock: &dyn Clock,
    password: &SecretString,
    keep: &dyn Keep,
) -> Result<DeviceId, AccountFail> {
    let mut sealed = approve_to_seal(e, n, key, clock)?;
    sealed.finish(n, password, keep)?;
    Ok(sealed.device_id())
}

fn read_head(s: &mut impl Read) -> io::Result<(Vec<u8>, ())> {
    let mut head = Vec::new();
    let mut byte = [0u8];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut byte)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        head.push(byte[0]);
        if head.len() > 64 * 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    Ok((head, ()))
}

fn content_length(head: &str) -> usize {
    head.lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse().ok())
        .unwrap_or(0)
}

fn read_request(s: &mut impl Read) -> io::Result<Request> {
    let (head, ()) = read_head(s)?;
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let method = first.next().unwrap_or("").to_owned();
    let path = first.next().unwrap_or("").to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let mut body = vec![0u8; content_length(&text)];
    s.read_exact(&mut body)?;
    let mut raw = head;
    raw.extend_from_slice(&body);
    Ok(Request {
        method,
        path,
        headers,
        body,
        raw,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{self, Fail};

    /// E16-S9 (SYN-01.2, SYN-01.13, the demo server of the app's tests): a
    /// fingerprint read is one connection and no request in the server's own
    /// log; the health check is its first line. Stopped, the port is offline;
    /// started again it is the same server at the same place; with a fresh
    /// certificate there, the old pin is refused before any request.
    #[test]
    fn e16s9_demo_logs_its_requests_stops_and_starts_again() {
        let data = scratch("demo");
        let mut demo = Demo::start(&data.0).unwrap();
        let address = format!("https://127.0.0.1:{}", demo.port());
        let pin = client::fingerprint(&address).unwrap();
        assert_eq!(client::printed(&pin), demo.fingerprint());
        assert_eq!(demo.seams().unwrap().requests(), (Vec::new(), 1));
        let c =
            client::Server::<larsal_platform::device_key::DeviceKey>::new(&address, pin).unwrap();
        assert!(c.health().unwrap());
        let (lines, _) = demo.seams().unwrap().requests();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("GET health 200 "), "{lines:?}");
        let port = demo.port();
        demo.stop();
        assert!(!demo.running());
        assert_eq!(client::fingerprint(&address), Err(Fail::Offline));
        demo.start_again(false).unwrap();
        assert_eq!(
            (demo.port(), client::fingerprint(&address).unwrap()),
            (port, pin)
        );
        assert!(c.health().unwrap());
        demo.start_again(true).unwrap();
        assert_eq!(demo.port(), port);
        assert_ne!(client::fingerprint(&address).unwrap(), pin);
        assert_eq!(c.health(), Err(Fail::CertChanged));
        assert!(
            demo.seams().unwrap().requests().0.is_empty(),
            "no request reached it"
        );
    }
}
