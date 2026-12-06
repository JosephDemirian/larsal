//! E16-S9: the Swift tests' demo server (LD-317 (4)). It exists only with the
//! `test-seams` feature, which scripts/build-core.sh turns on for the debug
//! core alone, and starts only in a launch a test started
//! ([`instance::started_by_test`]). It is Larsal's own server, in this process
//! on 127.0.0.1 (larsal-sync's `test_server::Demo`), with its first-start
//! demo certificate made in the test's own folder. The test reads the server's
//! own request log (SYN-01.13) and turns it off and on, or makes it refuse
//! uploads, through it. Demo data only; nothing reaches another host.

use crate::instance;
use crate::session::{LarsalError, Session};
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_format::keys::Credentials;
use larsal_format::limits::Limits;
use larsal_format::{Opened, Saved};
use larsal_model::{Kdf, Time, Vault};
use larsal_platform::device_key::DeviceKey;
use larsal_sync::client::{self, Server};
use larsal_sync::sync::{Clock, SystemClock};
use larsal_sync::test_server::{Demo, Memory, approve};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

/// The words of every seam outside a launch a test started.
const TEST_ONLY: &str = "The demo server runs only in a test.";

/// The demo account password of the seams' account keys (SYN-06.2).
const ACCOUNT_PASSWORD: &str = "demo-account-pw";

/// The demo server of one test.
#[derive(uniffi::Object)]
pub struct DemoServer {
    demo: Mutex<Demo>,
    /// The log lines of the servers stopped before this one.
    earlier: Mutex<(Vec<String>, u64)>,
}

fn refused(e: impl Into<String>) -> LarsalError {
    LarsalError::Refused(e.into())
}

#[uniffi::export]
impl DemoServer {
    /// Starts Larsal's server on 127.0.0.1 with its data folder at `folder`.
    ///
    /// # Errors
    /// `Refused` outside a launch a test started, or when the server does not
    /// start.
    #[uniffi::constructor]
    pub fn start(folder: String) -> Result<Arc<Self>, LarsalError> {
        if !instance::started_by_test() {
            return Err(refused(TEST_ONLY));
        }
        let demo = Demo::start(std::path::Path::new(&folder)).map_err(refused)?;
        unsigned(&demo);
        Ok(Arc::new(Self {
            demo: Mutex::new(demo),
            earlier: Mutex::new((Vec::new(), 0)),
        }))
    }

    /// The server's address, `https://127.0.0.1:<port>`.
    pub fn address(&self) -> String {
        format!("https://127.0.0.1:{}", self.lock().port())
    }

    /// The fingerprint the server printed at its start (SYN-01.2).
    pub fn fingerprint(&self) -> String {
        self.lock().fingerprint().to_owned()
    }

    /// The server's own request log lines so far (SYN-01.13), over its
    /// starts, in order.
    pub fn requests(&self) -> Vec<String> {
        let mut lines = self.earlier().0;
        if let Some(seams) = self.lock().seams() {
            lines.extend(seams.requests().0);
        }
        lines
    }

    /// The connections the server accepted so far, over its starts.
    pub fn connections(&self) -> u64 {
        let now = self.lock().seams().map_or(0, |s| s.requests().1);
        self.earlier().1.saturating_add(now)
    }

    /// The next `count` uploads answer 412 (SYN-03.6).
    pub fn refuse_uploads(&self, count: u32) {
        if let Some(seams) = self.lock().seams() {
            seams.refuse_uploads(count);
        }
    }

    /// E16-S9 round 2 (C1-04): with `on`, the server answers 401 to every
    /// session request and every sign-in, logged as any request, as for a
    /// session it no longer accepts (SYN-03.10); off serves them again.
    pub fn refuse_sessions(&self, on: bool) {
        if let Some(seams) = self.lock().seams() {
            seams.refuse_sessions(on);
        }
    }

    /// Takes the server offline: its port closes.
    pub fn stop(&self) {
        let mut demo = self.lock();
        if demo.running() {
            self.keep(&demo);
            demo.stop();
        }
    }

    /// Serves again on the same port; `fresh_certificate` makes the server
    /// show another certificate there (SYN-01 T03).
    ///
    /// # Errors
    /// `Refused` when the server does not start.
    pub fn start_again(&self, fresh_certificate: bool) -> Result<(), LarsalError> {
        let mut demo = self.lock();
        if demo.running() {
            self.keep(&demo);
        }
        demo.start_again(fresh_certificate).map_err(refused)?;
        unsigned(&demo);
        Ok(())
    }

    /// E16-S9 (R3, SYN-01.7): the keys of `app`'s account on this server
    /// (SYN-06.1 to SYN-06.7), made on its cached client with a memory keep, as
    /// sign-up will make them once the app holds account keys (E17-S4). From
    /// then on its uploads are signed and it can approve another Mac
    /// (SYN-06.11). The server stores them through its own route.
    ///
    /// # Errors
    /// `Refused` outside a launch a test started, or when they are not made.
    pub fn account_keys(&self, app: Arc<Session>) -> Result<(), LarsalError> {
        if !instance::started_by_test() {
            return Err(refused(TEST_ONLY));
        }
        let (client, entry) = app.sync_seam_client(&self.address())?;
        let password = SecretString::new(ACCOUNT_PASSWORD.to_owned());
        client
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sign_up_account(&entry.account, &password, &Memory::default())
            .map(drop)
            .map_err(|_| refused("The account keys were not made."))
    }

    /// E16-S9 (R3): another Mac of `app`'s account, in this process, for the
    /// open vault `vault`. A new client of this server is approved by `app`'s
    /// client with the code compare (`test_server::approve`, SYN-06.11); `app`'s
    /// client wraps the vault's key-file part to the account and the new one
    /// opens it (SYN-06.9). The new Mac downloads the vault, opens it with
    /// `password` and the part, makes `change` and uploads the result signed
    /// (SYN-01.7). `change` is a set-up of SYN-03's tests: `edit` (the
    /// description, at this time), `password:<new>` (the master password
    /// becomes `<new>` at this time, as T13 and T18), `weaker` (one key
    /// derivation pass fewer, MOD-11.19, T12), `old:<path>` (the vault file at
    /// `<path>`, opened with `password`, under this vault's keys: an old file
    /// under a new number, T11). Nothing of `app` changes.
    ///
    /// # Errors
    /// `Refused` outside a launch a test started, or when a step fails.
    pub fn other_mac(
        &self,
        app: Arc<Session>,
        vault: u64,
        password: String,
        change: String,
    ) -> Result<(), LarsalError> {
        if !instance::started_by_test() {
            return Err(refused(TEST_ONLY));
        }
        let address = self.address();
        let (server, id, part) = app.sync_seam_link(vault)?;
        if server != address {
            return Err(refused("This vault is on another server."));
        }
        let (e, _) = app.sync_seam_client(&address)?;
        let pin = client::read_printed(&self.fingerprint()).ok_or_else(|| refused("No pin."))?;
        let mut n = Server::new(&address, pin).map_err(|_| refused("No client."))?;
        let key = DeviceKey::test_seam().map_err(|_| refused("No test key."))?;
        let account = SecretString::new(ACCOUNT_PASSWORD.to_owned());
        let keep = Memory::default();
        {
            let mut e = e.lock().unwrap_or_else(PoisonError::into_inner);
            approve(&mut *e, &mut n, key, &SystemClock, &account, &keep)
                .map_err(|_| refused("The other Mac was not approved."))?;
            e.put_keypart(&id, &part)
                .map_err(|_| refused("The key-file part did not go up."))?;
        }
        let got = n
            .get_keypart(&id, &keep)
            .map_err(|_| refused("The other Mac got no key-file part."))?;
        let reply = n
            .get(&id, 0)
            .map_err(|_| refused("The other Mac got no copy."))?;
        let version = reply.version.filter(|_| reply.status == 200);
        let version = version.ok_or_else(|| refused("The other Mac got no copy."))?;
        let bytes = changed(&reply.body, &password, &got, &change)?;
        let up = n
            .put(&id, &bytes, Some(version))
            .map_err(|_| refused("The other Mac's upload failed."))?;
        if up.status == 200 {
            Ok(())
        } else {
            Err(refused(format!(
                "The other Mac's upload got {}.",
                up.status
            )))
        }
    }
}

/// E16-S9 (R3): each start of the demo server lets an account with no keys
/// row upload unsigned (E16's callers; `TestSeams::allow_unsigned`).
fn unsigned(demo: &Demo) {
    if let Some(seams) = demo.seams() {
        seams.allow_unsigned(true);
    }
}

/// The other Mac's change (R3): `bytes` opened with `password` and `part`,
/// changed as `change` says, saved under the keys `change` gives.
fn changed(
    bytes: &[u8],
    password: &str,
    part: &SecretBytes,
    change: &str,
) -> Result<Vec<u8>, LarsalError> {
    let part = larsal_format::keyfile::read_key_file(
        std::io::Cursor::new(part.expose()),
        &Limits::DEFAULT,
    )
    .map_err(|_| refused("The key-file part does not read."))?;
    let given = SecretString::new(password.to_owned());
    let now = Time::from_unix(i64::try_from(SystemClock.now_ms() / 1_000).unwrap_or(0))
        .ok_or_else(|| refused("No time."))?;
    let (source, read_part) = match change.strip_prefix("old:") {
        Some(path) => (
            std::fs::read(path).map_err(|_| refused("The old file does not read."))?,
            None,
        ),
        None => (bytes.to_vec(), Some(&part)),
    };
    let read = Credentials {
        password: Some(&given),
        key_file: read_part,
        hardware_key: None,
    };
    let session = Session::new();
    let mut host = session.host.lock().unwrap_or_else(PoisonError::into_inner);
    let mut approval = None;
    let mut v: Vault = loop {
        match larsal_format::open(
            &source,
            &read,
            &mut host,
            &Limits::DEFAULT,
            approval.as_ref(),
            larsal_platform::macos::unix_time,
        ) {
            Ok(Opened::Vault(o)) => break o.vault,
            Ok(Opened::Ask(r)) => approval = Some(r),
            Err(_) => return Err(refused("The other Mac could not open the copy.")),
        }
    };
    v.public_custom_data.clear();
    let mut new_password = given;
    match change {
        "edit" => {
            v.meta.description = "Changed on the other Mac".to_owned();
            v.meta.description_changed = now;
        }
        "weaker" => {
            v.encryption.kdf = match v.encryption.kdf {
                Kdf::Argon2 {
                    kind,
                    iterations,
                    memory_kib,
                    lanes,
                } if iterations > 1 => Kdf::Argon2 {
                    kind,
                    iterations: iterations - 1,
                    memory_kib,
                    lanes,
                },
                Kdf::Argon2 {
                    kind,
                    iterations,
                    memory_kib,
                    lanes,
                } => Kdf::Argon2 {
                    kind,
                    iterations,
                    memory_kib: memory_kib / 2,
                    lanes,
                },
                Kdf::AesKdf { rounds } => Kdf::AesKdf { rounds: rounds / 2 },
            };
            v.meta.settings_changed = now;
        }
        _ if change.starts_with("old:") => {}
        _ => match change.strip_prefix("password:") {
            Some(next) => {
                new_password = SecretString::new(next.to_owned());
                v.meta.master_key_changed = now;
            }
            None => return Err(refused("No such change.")),
        },
    }
    let write = Credentials {
        password: Some(&new_password),
        key_file: Some(&part),
        hardware_key: None,
    };
    let mut approval = None;
    loop {
        match larsal_format::save(
            &v,
            &write,
            None,
            &mut host,
            &Limits::DEFAULT,
            approval.as_ref(),
            larsal_platform::macos::unix_time,
        ) {
            Ok(Saved::File(f)) => return Ok(f.bytes),
            Ok(Saved::Ask(r)) => approval = Some(r),
            Err(_) => return Err(refused("The other Mac could not save the copy.")),
        }
    }
}

impl DemoServer {
    fn lock(&self) -> std::sync::MutexGuard<'_, Demo> {
        self.demo.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn earlier(&self) -> (Vec<String>, u64) {
        self.earlier
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn keep(&self, demo: &Demo) {
        let Some(seams) = demo.seams() else {
            return;
        };
        let (lines, connections) = seams.requests();
        let mut earlier = self.earlier.lock().unwrap_or_else(PoisonError::into_inner);
        earlier.0.extend(lines);
        earlier.1 = earlier.1.saturating_add(connections);
    }
}

/// Whether the waits between tries are held, and their wake-up.
static HELD: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

/// C1-03: the sessions whose ticks a test holds after their runs (by address),
/// and their wake-up.
static TICKS: (Mutex<Vec<usize>>, Condvar) = (Mutex::new(Vec::new()), Condvar::new());

/// C1-03: a tick of a session a test holds waits here after its runs, before
/// it reads the states it gives.
pub(crate) fn after_runs(session: &Session) {
    let me = std::ptr::from_ref(session) as usize;
    let (held, go) = &TICKS;
    let mut now = held.lock().unwrap_or_else(PoisonError::into_inner);
    while now.contains(&me) {
        now = go.wait(now).unwrap_or_else(PoisonError::into_inner);
    }
}

/// The system's clock, `ahead` ms ahead (C1-02), whose waits between a run's
/// tries (SYN-03.6) do not end while [`HELD`] holds: a test sees a run open
/// and a 60-second tick come due without a wall clock.
struct HeldClock {
    ahead: u64,
}

impl Clock for HeldClock {
    fn now_ms(&self) -> u64 {
        SystemClock.now_ms().saturating_add(self.ahead)
    }

    fn sleep_ms(&self, ms: u64) {
        let (held, go) = &HELD;
        let mut now = held.lock().unwrap_or_else(PoisonError::into_inner);
        while *now {
            now = go.wait(now).unwrap_or_else(PoisonError::into_inner);
        }
        drop(now);
        SystemClock.sleep_ms(ms);
    }
}

#[uniffi::export]
impl Session {
    /// E16-S9's Swift tests: `true` holds the waits between the tries of this
    /// session's runs until `false` lets them go. Nothing outside a launch a
    /// test started.
    pub fn sync_hold_waits(&self, held: bool) {
        if !instance::started_by_test() {
            return;
        }
        self.sync.set_clock(Arc::new(HeldClock {
            ahead: self.sync_ahead(),
        }));
        let (now, go) = &HELD;
        *now.lock().unwrap_or_else(PoisonError::into_inner) = held;
        go.notify_all();
    }

    /// E16-S9 round 2 (C1-03): `true` holds this session's ticks after their
    /// runs, before they read the states they give, until `false` lets them go:
    /// a test reads the states in between, as the app's 250 ms watch does.
    /// Nothing outside a launch a test started.
    pub fn sync_hold_tick(&self, held: bool) {
        if !instance::started_by_test() {
            return;
        }
        let me = std::ptr::from_ref(self) as usize;
        let (ticks, go) = &TICKS;
        let mut ticks = ticks.lock().unwrap_or_else(PoisonError::into_inner);
        ticks.retain(|t| *t != me);
        if held {
            ticks.push(me);
        }
        go.notify_all();
    }

    /// E16-S9 round 2 (C1-02): this session's sync clock moves `ms` further
    /// ahead of the system's, so a 60-second tick comes due without a wall
    /// clock (SYN-03 T18). Nothing outside a launch a test started.
    pub fn sync_clock_ahead(&self, ms: u64) {
        if !instance::started_by_test() {
            return;
        }
        self.sync.set_clock(Arc::new(HeldClock {
            ahead: self.sync_ahead().saturating_add(ms),
        }));
    }
}

impl Session {
    /// How far this session's sync clock is ahead of the system's.
    fn sync_ahead(&self) -> u64 {
        self.sync.now_ms().saturating_sub(SystemClock.now_ms())
    }
}
