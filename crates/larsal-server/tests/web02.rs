//! WEB-02 checks of E20-S4: the web vault's settings, its check at start, its
//! served files and the header fields of every reply, against an in-process
//! server and the server binary on 127.0.0.1. The folders, certificates and
//! the release key are demo data (`common/web.rs`). The web origin is
//! E7-S7b's `https://site-a.test:<port>`; every client connects to 127.0.0.1
//! with that name in its handshake. The bad signatures of T08 are in
//! `web.rs`, what a browser does with the page in the story's browser run.

mod common;
#[path = "common/web.rs"]
mod demo;

use common::{Reply, Running, Scratch, block_on, client, read_all, request, scratch};
use larsal_server::http::{Config, RateLimits};
use larsal_server::web::Settings;
use larsal_server::{Server, TestSeams};
use rcgen::KeyPair;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, BufReader, Read as _};
use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt as _;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::version;

/// WEB-02.5's table.
const HEADERS: [(&str, &str); 9] = [
    (
        "content-security-policy",
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; worker-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'",
    ),
    ("integrity-policy", "blocked-destinations=(script)"),
    ("strict-transport-security", "max-age=31536000"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    (
        "permissions-policy",
        "publickey-credentials-get=(self), publickey-credentials-create=(self), clipboard-write=(self), clipboard-read=(), camera=(), microphone=(), geolocation=(), display-capture=(), usb=(), hid=(), serial=(), bluetooth=(), payment=(), web-share=(), fullscreen=(), autoplay=(), midi=(), accelerometer=(), gyroscope=(), magnetometer=(), screen-wake-lock=(), idle-detection=(), local-fonts=(), otp-credentials=(), identity-credentials-get=(), storage-access=(), browsing-topics=(), picture-in-picture=(), encrypted-media=(), xr-spatial-tracking=(), window-management=()",
    ),
    ("cache-control", "no-store"),
];

/// A port of 127.0.0.1 that was free a moment ago. The web origin names the
/// port, so it is known before the server starts.
fn free_port() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.local_addr().unwrap().port()
}

fn origin(port: u16) -> String {
    format!("https://site-a.test:{port}")
}

/// A signed demo web folder (`web/`) and its certificate, in one temp folder.
struct Demo {
    root: Scratch,
    tls: demo::TestCertificate,
}

impl Demo {
    fn new() -> Self {
        Self::of(&demo::files())
    }

    fn of(files: &demo::Files) -> Self {
        let root = scratch();
        demo::write(&root.0.join("web"), files);
        let tls = demo::certificate(&root.0, "a", &KeyPair::generate().unwrap());
        Self { root, tls }
    }

    fn file(&self, path: &str) -> std::path::PathBuf {
        self.root.0.join("web").join(path)
    }

    fn settings(&self, port: u16) -> Settings {
        Settings {
            folder: Some(self.root.0.join("web")),
            origin: Some(origin(port)),
            cert: Some(self.tls.cert.clone()),
            key: Some(self.tls.key.clone()),
        }
    }
}

/// A web vault served on this runtime.
struct Web {
    port: u16,
    cert: CertificateDer<'static>,
    seams: TestSeams,
    demo: Demo,
}

/// Starts the demo web vault on a free port.
async fn start_web(demo: Demo, config: Config) -> Web {
    let data = demo.root.0.join("data");
    loop {
        let port = free_port();
        let (sign_in, settings) = (origin(port), demo.settings(port));
        let start = Server::start_web(&data, port, config.clone(), Some(&sign_in), &settings);
        let server = match start.await {
            // Another process took the port in between.
            Err(e) if e.to_string().starts_with("cannot listen") => continue,
            server => server.unwrap(),
        };
        assert_eq!(server.address().unwrap().port(), port);
        let web = Web {
            port,
            cert: CertificateDer::from(server.certificate().der().to_vec()),
            seams: server.test_seams(),
            demo,
        };
        tokio::spawn(async move { server.serve().await.unwrap() });
        return web;
    }
}

/// Sends one request to `https://site-a.test:<port>`, trusting the given
/// certificate only: the reply and the certificates the server presented.
async fn send(web: &Web, request: &[u8]) -> (Reply, Vec<CertificateDer<'static>>) {
    let tcp = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, web.port));
    let name = ServerName::try_from("site-a.test").unwrap();
    let client = client(&web.cert, &version::TLS13);
    let mut tls = client.connect(name, tcp.await.unwrap()).await.unwrap();
    let presented = tls.get_ref().1.peer_certificates().unwrap().to_vec();
    tls.write_all(request).await.unwrap();
    tls.flush().await.unwrap();
    (Reply::parse(&read_all(&mut tls).await), presented)
}

async fn get(web: &Web, path: &str) -> Reply {
    send(web, &request("GET", path, "", b"")).await.0
}

/// WEB-02 T05 (its part without a browser) and T13: the reply has each header
/// field of WEB-02.5 once, with exactly its value, no other field than the
/// ones a reply of this server needs, and no 3xx status.
fn assert_protected(r: &Reply) {
    for (name, value) in HEADERS {
        let got: Vec<&str> = r
            .headers
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(got, [value], "{name} in {r:?}");
    }
    let others = [
        "allow",
        "connection",
        "content-length",
        "content-type",
        "date",
        "retry-after",
        "www-authenticate",
    ];
    for (name, _) in &r.headers {
        let known = others.contains(&name.as_str()) || HEADERS.iter().any(|(h, _)| h == name);
        assert!(known, "{name} in {r:?}");
    }
    assert!(!(300..400).contains(&r.status), "{r:?}");
}

/// WEB-02 T01, off: the paths outside `/v1/` get 404, and a reply has the
/// header fields it had before the web vault, no field of WEB-02.5 beside
/// `Cache-Control`.
#[test]
fn web02_1_t01_without_the_settings_nothing_changes() {
    block_on(async {
        let s = common::start_bare(Config::default()).await;
        for (path, status) in [("/", 404), ("/app.js", 404), ("/v1/health", 200)] {
            let r = common::exchange(&s, &request("GET", path, "", b"")).await;
            assert_eq!(r.status, status, "{path}");
            let mut names: Vec<&str> = r.headers.iter().map(|(k, _)| k.as_str()).collect();
            names.sort_unstable();
            let today = [
                "cache-control",
                "connection",
                "content-length",
                "content-type",
                "date",
            ];
            assert_eq!(names, today, "{path}");
        }
    });
}

/// Starts a server that must refuse its settings: the error's text. Neither
/// the data folder nor the port was touched.
fn refused(port: u16, sign_in: &str, settings: &Settings) -> String {
    let data = scratch();
    let start = Server::start_web(&data.0, port, Config::default(), Some(sign_in), settings);
    let refused = block_on(start).map(|_| ()).unwrap_err().to_string();
    assert!(!data.0.exists(), "{refused}");
    refused
}

/// `MSG-WEB-START-SETTINGS` for `setting`, as the card words it.
fn settings_message(setting: &str) -> String {
    format!(
        "MSG-WEB-START-SETTINGS: The web vault settings are not valid: {setting}. \
         The server did not start."
    )
}

/// WEB-02 T01, partly on: each of the 14 ways to give some of the four
/// settings is refused, with the first one that is missing.
#[test]
fn web02_1_t01_some_of_the_settings_are_refused() {
    let demo = Demo::new();
    let port = free_port();
    let all = demo.settings(port);
    for given in 1..15u8 {
        let has = |bit: u8| given & bit != 0;
        let some = Settings {
            origin: all.origin.clone().filter(|_| has(1)),
            folder: all.folder.clone().filter(|_| has(2)),
            cert: all.cert.clone().filter(|_| has(4)),
            key: all.key.clone().filter(|_| has(8)),
        };
        let setting = match (has(1), has(2)) {
            (false, _) => "the web origin must start with https://",
            (true, false) => "the web folder is missing",
            (true, true) => "a certificate and a key are both needed",
        };
        let text = refused(port, &origin(port), &some);
        assert_eq!(text, settings_message(setting), "{some:?}");
    }
    // Without `--origin` sign-ins sign https://127.0.0.1:<port>, which no web
    // origin may name.
    let data = demo.root.0.join("data");
    let start = Server::start_web(&data, port, Config::default(), None, &all);
    let text = block_on(start).map(|_| ()).unwrap_err().to_string();
    let setting = "the web origin must name this server's host and port";
    assert_eq!(text, settings_message(setting));
}

/// WEB-02 T02 (the browser run reads the RP ID's hash): the seven bad web
/// origins, a folder that is not there and a sign-in origin out of SYN-04.4's
/// form are refused; the right origin starts.
#[test]
fn web02_2_t02_web_origin() {
    let demo = Demo::new();
    let p = free_port();
    let scheme = "the web origin must start with https://";
    let address = "the web origin must name a host, not an IP address";
    let other = "the web origin must name this server's host and port";
    for (web, sign_in, setting) in [
        (format!("http://site-a.test:{p}"), origin(p), scheme),
        (format!("https://127.0.0.1:{p}"), origin(p), address),
        (format!("https://[::1]:{p}"), origin(p), address),
        (format!("https://Site-A.test:{p}"), origin(p), other),
        (format!("https://site-a.test:{p}/x"), origin(p), other),
        (format!("https://site-b.test:{p}"), origin(p), other),
        ("https://site-a.test:443".to_owned(), origin(443), other),
    ] {
        let settings = Settings {
            origin: Some(web.clone()),
            ..demo.settings(p)
        };
        let text = refused(p, &sign_in, &settings);
        assert_eq!(text, settings_message(setting), "{web}");
    }
    let gone = Settings {
        folder: Some(demo.file("no such folder")),
        ..demo.settings(p)
    };
    let text = refused(p, &origin(p), &gone);
    assert_eq!(text, settings_message("the web folder is missing"));
    let text = refused(p, "https://site-a.test", &demo.settings(p));
    assert!(text.starts_with("the sign-in origin must be"), "{text}");

    block_on(async {
        let web = start_web(demo, Config::default()).await;
        assert_eq!(get(&web, "/").await.status, 200);
    });
}

/// SYN-04.4 with the start flag `--origin`: a sign-in signs the origin given
/// at the start, the one that WEB-02.2 compares the web origin with, and no
/// longer the server's own address.
#[test]
fn web02_2_a_sign_in_signs_the_origin_given_at_the_start() {
    block_on(async {
        let (data, off) = (scratch(), Settings::default());
        let given = "https://site-a.test:8443";
        let server = Server::start_web(&data.0, 0, Config::default(), Some(given), &off);
        let server = server.await.unwrap();
        let s = Running {
            addr: server.address().unwrap(),
            cert: CertificateDer::from(server.certificate().der().to_vec()),
            data,
            seams: None,
            auth: String::new(),
            sent: std::sync::Arc::default(),
        };
        tokio::spawn(async move { server.serve().await.unwrap() });
        let device = common::sign_up(&s).await;
        for (origin, status) in [(common::origin(&s), 401), (given.to_owned(), 200)] {
            let nonce = common::challenge(&s, &device.id).await.nonce;
            let record = common::signed(&device, &origin, &nonce);
            let r = common::post_sign_in(&s, &record).await;
            assert_eq!(r.status, status, "{origin}: {r:?}");
        }
    });
}

/// WEB-02 T03 (the browser run opens the page): every connection is given the
/// certificate of the settings, so a client that adds the server pins that
/// one, and SYN-01.2's own two files stay as they are. A key that others can
/// read, and another certificate's key, are refused.
#[test]
fn web02_3_t03_given_certificate() {
    block_on(async {
        let demo = Demo::new();
        // An earlier start with the web vault off makes SYN-01.2's files.
        let data = demo.root.0.join("data");
        drop(Server::start(&data, 0, Config::default()).await.unwrap());
        let own = ["cert.der", "key.der"].map(|f| data.join("tls").join(f));
        let before = own.clone().map(|f| std::fs::read(f).unwrap());

        let web = start_web(demo, Config::default()).await;
        let given = web.demo.tls.der.clone();
        for path in ["/", "/v1/health"] {
            let (r, presented) = send(&web, &request("GET", path, "", b"")).await;
            assert_eq!(r.status, 200);
            let presented: Vec<&[u8]> = presented.iter().map(AsRef::as_ref).collect();
            assert_eq!(presented, [given.as_slice()]);
        }
        assert_eq!(own.map(|f| std::fs::read(f).unwrap()), before);
    });

    let demo = Demo::new();
    let port = free_port();
    let message = "MSG-WEB-START-CERT: The web vault's certificate or its key cannot be read, \
                   or the key file can be read by other users. The server did not start.";
    let other = demo::certificate(&demo.root.0, "b", &KeyPair::generate().unwrap());
    let another_key = Settings {
        key: Some(other.key),
        ..demo.settings(port)
    };
    assert_eq!(refused(port, &origin(port), &another_key), message);
    let readable = std::os::unix::fs::PermissionsExt::from_mode(0o644);
    std::fs::set_permissions(&demo.tls.key, readable).unwrap();
    assert_eq!(refused(port, &origin(port), &demo.settings(port)), message);
}

/// WEB-02 T04 and T06: each row of WEB-02.4's table with its content type and
/// the folder's bytes, the query ignored; every other path gets 404, another
/// method 405. No reply is cacheable or names a version of the file, and no
/// line of the log names a path (SYN-01.13).
#[test]
fn web02_4_t04_t06_paths_types_and_bytes() {
    block_on(async {
        let web = start_web(Demo::new(), Config::default()).await;
        let mut rows = vec![("/".to_owned(), "index.html".to_owned())];
        rows.extend(demo::files().into_keys().map(|f| (format!("/{f}"), f)));
        assert_eq!(rows.len(), 14);
        for (path, file) in rows {
            let kind = match file.rsplit_once('.').unwrap().1 {
                "html" => "text/html; charset=utf-8",
                "js" => "text/javascript; charset=utf-8",
                "css" => "text/css; charset=utf-8",
                "wasm" => "application/wasm",
                "woff2" => "font/woff2",
                "txt" => "text/plain; charset=utf-8",
                other => panic!("{other}"),
            };
            let bytes = std::fs::read(web.demo.file(&file)).unwrap();
            let cached = "If-None-Match: *\r\nIf-Modified-Since: Fri, 01 Jan 2027 00:00:00 GMT\r\n";
            for query in ["", "?x=1"] {
                let ask = request("GET", &format!("{path}{query}"), cached, b"");
                let (r, _) = send(&web, &ask).await;
                assert_eq!(r.status, 200, "{path}{query}");
                assert_eq!(r.header("content-type"), Some(kind), "{path}");
                assert_eq!(r.body, bytes, "{path}");
                assert_protected(&r);
            }
            for method in ["POST", "PUT", "DELETE", "OPTIONS"] {
                let (r, _) = send(&web, &request(method, &path, "", b"")).await;
                r.assert_error(405, "method_not_allowed");
                assert_eq!(r.header("allow"), Some("GET"), "{method} {path}");
                assert_protected(&r);
            }
        }
        for path in [
            "/nothing",
            "/fonts",
            "/fonts/",
            "/fonts/../app.js",
            "/%61pp.js",
            "/APP.JS",
            "/app.js/",
            "//app.js",
            "/release-manifest.txt",
            "/release-manifest.sig",
            "/web/app.js",
            "/v1/app.js",
        ] {
            let r = get(&web, path).await;
            r.assert_error(404, "not_found");
            assert_protected(&r);
        }
        let (log, _) = web.seams.requests();
        let routes: BTreeSet<&str> = log.iter().map(|l| l.split(' ').nth(1).unwrap()).collect();
        assert_eq!(routes, BTreeSet::from(["not_found", "web"]), "{log:?}");
    });
}

/// WEB-02 T05 (its part without a browser) and T13: each kind of reply that
/// Larsal writes has the header fields, the API's replies, the errors and
/// Larsal's own head replies among them. A served file counts against the
/// limit of reads like any other GET (SYN-01.12).
#[test]
fn web02_5_t05_t13_every_kind_of_reply_has_the_header_fields() {
    block_on(async {
        let config = Config {
            max_body: 10,
            rate: RateLimits {
                signin: 1,
                reads: 6,
                ..RateLimits::default()
            },
            ..Config::default()
        };
        let web = start_web(Demo::new(), config).await;
        // One minute for the whole test, so no limit ends in between.
        web.seams.set_clock(1_800_000_000);
        let long = "a".repeat(8 * 1024);
        let challenge = || request("POST", "/v1/signin/challenge", "", b"{}");
        for (ask, status) in [
            (request("GET", "/", "", b""), 200),
            (request("GET", "/app.js", "", b""), 200),
            (request("GET", "/v1/health", "", b""), 200),
            (request("GET", "/fonts", "", b""), 404),
            (request("GET", "/v1/nothing", "", b""), 404),
            (request("POST", "/app.js", "", b""), 405),
            (request("HEAD", "/app.js", "", b""), 405),
            (request("DELETE", "/v1/health", "", b""), 405),
            (request("GET", "/v1/vaults", "", b""), 401),
            (request("POST", "/app.js", "", b"eleven byte"), 413),
            (request("GET", &format!("/{long}"), "", b""), 414),
            (request("GET", "/", &format!("X: {long}\r\n"), b""), 431),
            (challenge(), 400),
            (challenge(), 429),
            (request("GET", "/", "", b""), 429),
        ] {
            let (r, _) = send(&web, &ask).await;
            assert_eq!(r.status, status, "{r:?}");
            assert_protected(&r);
        }
    });
}

/// WEB-02 T10: with every file of the folder changed, and then the folder
/// gone, the server still serves the bytes it checked.
#[test]
fn web02_10_t10_served_from_memory() {
    block_on(async {
        let web = start_web(Demo::new(), Config::default()).await;
        let files = demo::files();
        for path in files.keys() {
            std::fs::write(web.demo.file(path), b"changed on disk").unwrap();
        }
        for gone in [false, true] {
            for (path, bytes) in &files {
                let r = get(&web, &format!("/{path}")).await;
                assert_eq!(&r.body, bytes, "{path}");
            }
            if !gone {
                std::fs::remove_dir_all(web.demo.file("")).unwrap();
            }
        }
    });
}

/// Ends the server process it holds, by its own PID.
struct Stop(Child);

impl Drop for Stop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The server binary with the web vault of `demo` on `port`.
fn binary(demo: &Demo, tls: &demo::TestCertificate, port: u16) -> Stop {
    let mut command = Command::new(env!("CARGO_BIN_EXE_larsal-server"));
    command
        .args(["--port", &port.to_string()])
        .args(["--origin", &origin(port), "--web-origin", &origin(port)])
        .arg("--data")
        .arg(demo.root.0.join("data"))
        .arg("--web")
        .arg(demo.file(""))
        .arg("--web-cert")
        .arg(&tls.cert)
        .arg("--web-key")
        .arg(&tls.key);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    Stop(command.spawn().unwrap())
}

/// Starts the binary on a folder it must refuse: what it wrote on standard
/// error. It ends by itself with a nonzero status and no other word, and makes
/// no data folder. A process that has ended listens on no port; to connect to
/// it here could meet another test's [`free_port`].
fn refused_by_the_binary(demo: &Demo) -> String {
    let port = free_port();
    let mut server = binary(demo, &demo.tls, port);
    let start = Instant::now();
    let status = loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            break status;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "it started");
        std::thread::sleep(Duration::from_millis(5));
    };
    let (mut out, mut err) = (String::new(), String::new());
    let (stdout, stderr) = (server.0.stdout.take(), server.0.stderr.take());
    stdout.unwrap().read_to_string(&mut out).unwrap();
    stderr.unwrap().read_to_string(&mut err).unwrap();
    assert!(!status.success() && out.is_empty(), "{status} {out}{err}");
    assert!(!demo.root.0.join("data").exists(), "{err}");
    err
}

const MANIFEST_MESSAGE: &str = "MSG-WEB-START-MANIFEST: The web vault's release manifest is \
                                missing or cannot be read. The server did not start.\n";

/// WEB-02 T09: the binary refuses each changed folder with its one message,
/// on one line: a changed byte in each served file, an unlisted file, link or
/// folder, a missing file and each fault in the manifest's form.
#[test]
fn web02_9_t09_the_check_at_start_refuses_a_changed_folder() {
    let files = demo::files();
    let web = || Demo::new();
    let extra = |path: &str| {
        format!(
            "MSG-WEB-START-EXTRA: The web vault folder holds \"{path}\", which its release \
             manifest does not list. The server did not start.\n"
        )
    };

    for (path, bytes) in &files {
        for changed in [0, bytes.len() - 1] {
            let demo = web();
            let mut bytes = bytes.clone();
            bytes[changed] ^= 1;
            std::fs::write(demo.file(path), bytes).unwrap();
            assert_eq!(
                refused_by_the_binary(&demo),
                format!(
                    "MSG-WEB-START-FILE: The web vault file \"{path}\" does not match its \
                     signed release manifest. The server did not start.\n"
                )
            );
        }
    }

    for (path, shown) in [
        ("x.txt", "x.txt"),
        (".DS_Store", ".DS_Store"),
        ("fonts/x.woff2", "fonts/x.woff2"),
        (
            "a\nMSG-WEB-START-FILE: b\u{1b}é",
            "a\\u{a}MSG-WEB-START-FILE: b\\u{1b}\\u{e9}",
        ),
    ] {
        let demo = web();
        std::fs::write(demo.file(path), b"x").unwrap();
        assert_eq!(refused_by_the_binary(&demo), extra(shown));
    }
    let demo = web();
    std::fs::create_dir(demo.file("empty")).unwrap();
    assert_eq!(refused_by_the_binary(&demo), extra("empty"));
    // A link is refused even to the file's own bytes, and so are a linked
    // `fonts` folder and a linked manifest, which is not read.
    for (path, message) in [
        ("app.css", extra("app.css")),
        ("fonts", extra("fonts")),
        ("release-manifest.txt", MANIFEST_MESSAGE.to_owned()),
    ] {
        let demo = web();
        let away = demo.root.0.join("moved");
        std::fs::rename(demo.file(path), &away).unwrap();
        std::os::unix::fs::symlink(&away, demo.file(path)).unwrap();
        assert_eq!(refused_by_the_binary(&demo), message);
    }

    let demo = web();
    std::fs::remove_file(demo.file("app.css")).unwrap();
    assert_eq!(
        refused_by_the_binary(&demo),
        "MSG-WEB-START-MISSING: The web vault file \"app.css\" is missing. The server did not \
         start.\n"
    );

    let good = String::from_utf8(demo::manifest(&files)).unwrap();
    let lines: Vec<&str> = good.split_inclusive('\n').collect();
    let first = |line: String| [line, lines[1..].concat()].concat();
    let sha256 = &lines[0][..64];
    for (fault, manifest) in [
        ("two lines swapped", {
            let mut lines = lines.clone();
            lines.swap(1, 2);
            lines.concat()
        }),
        ("a line twice", [lines[0], &good].concat()),
        (
            "upper-case digits",
            first(format!("{}  app.css\n", sha256.to_uppercase())),
        ),
        (
            "a digest one digit short",
            first(format!("{}  app.css\n", &sha256[1..])),
        ),
        ("a carriage return", first(lines[0].replace('\n', "\r\n"))),
        ("a blank line", first(format!("{}\n", lines[0]))),
        ("no last line feed", good.trim_end().to_owned()),
        ("one space", first(lines[0].replace("  ", " "))),
        ("a comment", format!("# demo\n{good}")),
        ("a file of the page not listed", lines[1..].concat()),
        (
            "a path the server does not serve",
            good.replace("Phosphor.woff2", "extra.woff2"),
        ),
        (
            "a path outside the folder",
            first(format!("{sha256}  ../app.css\n")),
        ),
        ("an empty manifest", String::new()),
    ] {
        let demo = web();
        demo::sign_folder(&demo.file(""), manifest.as_bytes());
        assert_eq!(refused_by_the_binary(&demo), MANIFEST_MESSAGE, "{fault}");
    }
    let demo = web();
    std::fs::remove_file(demo.file("release-manifest.txt")).unwrap();
    assert_eq!(refused_by_the_binary(&demo), MANIFEST_MESSAGE);

    // Two faults at once: the certificate counts before the manifest, and the
    // signature before the folder's entries.
    std::fs::write(&demo.tls.key, b"x").unwrap();
    let err = refused_by_the_binary(&demo);
    assert!(err.starts_with("MSG-WEB-START-CERT: "), "{err}");
    let demo = web();
    std::fs::write(demo.file("x.txt"), b"x").unwrap();
    std::fs::write(demo.file("release-manifest.sig"), b"x").unwrap();
    let err = refused_by_the_binary(&demo);
    assert!(err.starts_with("MSG-WEB-START-SIGNATURE: "), "{err}");
}

/// WEB-02.4, WEB-02.9 (2): the manifest lists the fonts that `app.css` names
/// and their licence texts, no fewer and no more. A folder with no font
/// starts and serves none.
#[test]
fn web02_4_the_fonts_are_those_app_css_names() {
    let files = demo::files();
    for path in [
        "fonts/Phosphor.woff2",
        "fonts/IBM-Plex-OFL.txt",
        "fonts/Phosphor-LICENSE.txt",
    ] {
        let mut fewer = files.clone();
        fewer.remove(path).unwrap();
        let refused = refused_by_the_binary(&Demo::of(&fewer));
        assert_eq!(refused, MANIFEST_MESSAGE, "{path}");
    }
    let mut no_font = files;
    no_font.insert("app.css".to_owned(), b"main {}".to_vec());
    let refused = refused_by_the_binary(&Demo::of(&no_font));
    assert_eq!(
        refused, MANIFEST_MESSAGE,
        "fonts that app.css does not name"
    );
    no_font.retain(|path, _| !path.starts_with("fonts/"));
    block_on(async {
        let web = start_web(Demo::of(&no_font), Config::default()).await;
        assert_eq!(get(&web, "/vault.wasm").await.status, 200);
        assert_eq!(get(&web, "/fonts/Phosphor.woff2").await.status, 404);
    });
}

/// WEB-02.4: the repo's `web/` holds exactly the files that the server serves
/// but `vault.wasm`, which `scripts/repro-build.sh --web` builds; its fonts
/// and their licence texts are the extension's and Option A's, byte for byte;
/// and `app.js` ends with its start, so no line of a browser test is in it.
#[test]
fn web02_4_the_web_folder_is_the_served_files() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let names = |folder: &str| -> Vec<String> {
        let entries = std::fs::read_dir(repo.join(folder)).unwrap();
        entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            // repro-build.sh leaves the Finder's own file out too.
            .filter(|name| name != ".DS_Store")
            .map(|name| format!("{folder}/{name}"))
            .collect()
    };
    let mut found = BTreeSet::from_iter(names("web"));
    found.extend(names("web/fonts"));
    let mut served: BTreeSet<String> = demo::files().keys().map(|p| format!("web/{p}")).collect();
    served.remove("web/vault.wasm");
    served.insert("web/fonts".to_owned());
    assert_eq!(found, served);

    let read = |path: &str| std::fs::read(repo.join(path)).unwrap();
    for font in names("web/fonts") {
        let name = font.strip_prefix("web/fonts/").unwrap();
        let mut from = format!("extension/popup/fonts/{name}");
        if !repo.join(&from).exists() {
            from = format!("design/option-a/vendor/fonts/{name}");
        }
        assert!(read(&font) == read(&from), "{font} is not {from}");
    }
    let script = String::from_utf8(read("web/app.js")).unwrap();
    let last = script.lines().last().unwrap();
    assert!(last.starts_with("show(await load()"), "{last}");
    for handed_out in ["globalThis", ".larsal"] {
        assert!(!script.contains(handed_out), "{handed_out}");
    }
    let page = String::from_utf8(read("web/index.html")).unwrap();
    for line in [
        // A browser's page translation would send the vault's texts away.
        r#"<html lang="en" translate="no">"#,
        r#"<meta name="viewport" content="width=device-width, initial-scale=1">"#,
        "<title>Larsal</title>",
    ] {
        assert!(page.contains(&format!("\n{line}\n")), "{line}");
    }
}

/// WEB-02.4: the repo's `web/app.css` and `web/fonts/` name each other: each
/// `url()` of `app.css` names a file in `web/fonts/`, and each font there (not
/// its licence texts) is named by a `url()`. The server serves a font only
/// when `app.css` names it (`fonts_match`, at start); this holds the repo's
/// own files to each other before a build.
#[test]
fn web02_4_the_repos_fonts_are_those_its_app_css_names() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let css = std::fs::read_to_string(repo.join("web/app.css")).unwrap();
    let named: BTreeSet<String> = css
        .split("url(")
        .skip(1)
        .map(|rest| rest.split_once(')').unwrap().0)
        .map(|url| url.trim_matches(['"', '\'', ' ']).to_owned())
        .collect();
    let fonts = std::fs::read_dir(repo.join("web/fonts")).unwrap();
    let shipped: BTreeSet<String> = fonts
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        // The licence texts go with their fonts; repro-build.sh leaves the
        // Finder's own file out.
        .filter(|name| !name.ends_with(".txt") && name != ".DS_Store")
        .map(|name| format!("fonts/{name}"))
        .collect();
    assert_eq!(
        named, shipped,
        "the url()s of web/app.css, the fonts of web/fonts"
    );
}

/// WEB-02 T12, the Messages tables of WEB-01, WEB-02 and WEB-03 and
/// FEA-04.10's state texts: `web/app.js` and `web/index.html` hold each
/// message once, in its card's exact words, and no other; and the sign-in
/// screen shows MSG-WEB-SERVED-CODE, the web vault's main limit, above the
/// limits that a click opens, which are all there. The browser checks read the
/// same on the drawn page.
#[test]
fn web02_12_t12_the_page_says_the_cards_words() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |path: &str| std::fs::read_to_string(repo.join(path)).unwrap();
    let cards = ["WEB-01-pages", "WEB-02-serving", "WEB-03-passkey-sign-in"]
        .map(|card| read(&format!("spec/web/{card}.md")))
        .concat();
    let codes = read("spec/features/FEA-04-one-time-passwords.md");
    let mut wanted = BTreeMap::new();
    for line in cards.lines() {
        // `| `MSG-WEB-<id>` | <words> | <buttons> |`
        let row = line
            .strip_prefix("| `MSG-")
            .and_then(|row| row.split_once("` | "));
        if let Some((id, rest)) = row {
            wanted.insert(id, rest.split_once(" | ").expect(id).0.to_owned());
        }
    }
    // larsal-server prints these itself.
    wanted.retain(|id, _| !id.starts_with("WEB-START-"));
    for line in codes.lines() {
        // `| <kind> | <when> | `MSG-OTP-<id>` "<words>" |`
        let cell = line
            .strip_suffix("\" |")
            .and_then(|row| row.rsplit_once(" | `MSG-"));
        if let Some((id, words)) = cell.and_then(|(_, cell)| cell.split_once("` \"")) {
            wanted.insert(id, words.to_owned());
        }
    }
    // This cell names two forms: `Vault <id> · <size> (once opened: <vault> ·
    // <size>)`. app.js makes the first out of the second.
    let cell = wanted["WEB-VAULT-ROW"].clone();
    let (_, opened) = cell.split_once("(once opened: ").unwrap();
    wanted.insert("WEB-VAULT-ROW", opened.trim_end_matches(')').to_owned());

    let (script, page) = (read("web/app.js"), read("web/index.html"));
    let mut said = BTreeMap::new();
    for line in script.lines().chain(page.lines()) {
        // app.js:     `  "MSG-<id>": "<words>",`
        // index.html: `data-m="MSG-<id>"><words></p>`
        let in_script = line
            .strip_prefix("  \"MSG-")
            .and_then(|rest| rest.strip_suffix("\",")?.split_once("\": \""));
        let in_page = line
            .split_once("data-m=\"MSG-")
            .and_then(|(_, rest)| rest.split_once("</p>")?.0.split_once("\">"));
        if let Some((id, words)) = in_script.or(in_page) {
            let twice = said.insert(id, words.replace("\\\"", "\""));
            assert!(twice.is_none(), "{id} stands twice");
        }
    }
    for id in wanted.keys().chain(said.keys()) {
        assert_eq!(said.get(id), wanted.get(id), "{id}: the page, the card");
    }
    // The other form of that cell, and the list of the limits.
    let (row, _) = cell.split_once(" · ").unwrap();
    assert!(script.contains(&format!("\n  \"MSG-WEB-VAULT-ROW/id\": \"{row}\",")));
    let limits = script.lines().find(|l| l.starts_with("const LIMITS = "));
    for id in wanted.keys().filter_map(|id| id.strip_prefix("WEB-LIMIT-")) {
        assert!(limits.unwrap().contains(&format!("\"{id}\"")), "{id}");
    }
    let (_, signin) = script.split_once("\n  signin: ").unwrap();
    let at = |text: &str| signin.find(text).unwrap();
    assert!(at("\"MSG-WEB-SERVED-CODE\"") < at("\"details\""));
}

/// The limits of WEB-02's inputs: a file over its limit, or the file that
/// takes the set over 40 MiB, is refused as a changed one is, though the
/// signed manifest lists its SHA-256. At the limits the server starts.
#[test]
fn web02_9_a_file_over_its_limit_is_refused() {
    const MIB: usize = 1 << 20;
    let refused = |path: &str, files: &demo::Files| {
        let err = refused_by_the_binary(&Demo::of(files));
        let start = format!("MSG-WEB-START-FILE: The web vault file \"{path}\" does not match");
        assert!(err.starts_with(&start), "{err}");
    };
    for (path, limit) in [("app.js", MIB), ("vault.wasm", 32 * MIB)] {
        let mut files = demo::files();
        files.insert(path.to_owned(), vec![b' '; limit + 1]);
        refused(path, &files);
    }
    // Twelve files of 1 MiB leave 28 to vault.wasm, the manifest's last.
    let mut files = demo::files();
    for (path, bytes) in &mut files {
        let size = if path == "vault.wasm" { 28 } else { 1 };
        bytes.resize(size * MIB, b' ');
    }
    block_on(start_web(Demo::of(&files), Config::default()));
    files.get_mut("vault.wasm").unwrap().push(b' ');
    refused("vault.wasm", &files);
}

/// The first `lines` lines the binary prints on standard output.
fn printed(server: &mut Stop, lines: usize) -> Vec<String> {
    let out = BufReader::new(server.0.stdout.take().unwrap());
    out.lines().take(lines).map(Result::unwrap).collect()
}

/// WEB-02 T14, the server's part (LD-875): started again with a renewed
/// certificate for the same names and the same key, the server prints the new
/// one's fingerprint as SYN-01.2 prints its own.
#[test]
fn web02_3_t14_a_renewed_certificate_prints_its_fingerprint() {
    let demo = Demo::new();
    let key = KeyPair::generate().unwrap();
    let mut seen = Vec::new();
    for name in ["a", "b"] {
        let tls = demo::certificate(&demo.root.0, name, &key);
        let sha256 = larsal_crypto::hash::sha256(&[&tls.der]);
        let hex: Vec<String> = sha256
            .expose()
            .chunks(4)
            .map(|group| group.iter().map(|b| format!("{b:02X}")).collect())
            .collect();
        let fingerprint = format!("Certificate fingerprint (SHA-256): {}", hex.join(" "));
        let port = free_port();
        let lines = printed(&mut binary(&demo, &tls, port), 2);
        let address = format!("Larsal sync server (demo): https://127.0.0.1:{port}");
        assert_eq!(lines, [address, fingerprint.clone()]);
        seen.push(fingerprint);
    }
    assert_ne!(seen[0], seen[1]);
}

/// The signing step of WEB-02.8 with the TEST release key, apart from the
/// build (WEB-02.11): signs the manifest in the folder that
/// `scripts/repro-build.sh --web` made, so a server of a test build takes it.
#[test]
#[ignore = "writes a signature to the web folder LARSAL_WEB_SIGN: run by hand with --ignored"]
fn web02_8_sign_a_built_web_folder() {
    let folder = std::env::var_os("LARSAL_WEB_SIGN").expect("LARSAL_WEB_SIGN");
    let folder = Path::new(&folder);
    let manifest = std::fs::read(folder.join("release-manifest.txt")).unwrap();
    demo::sign_folder(folder, &manifest);
}
