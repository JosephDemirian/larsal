//! E16-S9 round 2 (C1-01): a build of larsal-ffi without its `test-seams`
//! feature (every release core, and the debug core of a build with no network
//! code) has the same exported surface as one with it; this module stands in
//! for sync_seam.rs there, with each export's signature and words as they are
//! in sync_seam.rs (scripts/check-ffi-surface.sh, G1, proves it). It links
//! nothing of larsal-sync or larsal-server: [`DemoServer::start`] is refused,
//! every other call answers nothing or is refused, and the session seams do
//! nothing.
#![allow(
    unused_variables,
    clippy::needless_pass_by_value,
    clippy::unused_self,
    clippy::unnecessary_wraps
)]

use crate::session::{LarsalError, Session};
use std::sync::Arc;

/// The words of every seam in a build without them.
const TEST_ONLY: &str = "The demo server runs only in a test.";

fn no_sync() -> LarsalError {
    LarsalError::Refused(TEST_ONLY.to_owned())
}

/// The demo server of one test.
#[derive(uniffi::Object)]
pub struct DemoServer;

#[uniffi::export]
impl DemoServer {
    /// Starts Larsal's server on 127.0.0.1 with its data folder at `folder`.
    ///
    /// # Errors
    /// `Refused` outside a launch a test started, or when the server does not
    /// start.
    #[uniffi::constructor]
    pub fn start(folder: String) -> Result<Arc<Self>, LarsalError> {
        Err(no_sync())
    }

    /// The server's address, `https://127.0.0.1:<port>`.
    pub fn address(&self) -> String {
        String::new()
    }

    /// The fingerprint the server printed at its start (SYN-01.2).
    pub fn fingerprint(&self) -> String {
        String::new()
    }

    /// The server's own request log lines so far (SYN-01.13), over its
    /// starts, in order.
    pub fn requests(&self) -> Vec<String> {
        Vec::new()
    }

    /// The connections the server accepted so far, over its starts.
    pub fn connections(&self) -> u64 {
        0
    }

    /// The next `count` uploads answer 412 (SYN-03.6).
    pub fn refuse_uploads(&self, count: u32) {}

    /// E16-S9 round 2 (C1-04): with `on`, the server answers 401 to every
    /// session request and every sign-in, logged as any request, as for a
    /// session it no longer accepts (SYN-03.10); off serves them again.
    pub fn refuse_sessions(&self, on: bool) {}

    /// Takes the server offline: its port closes.
    pub fn stop(&self) {}

    /// Serves again on the same port; `fresh_certificate` makes the server
    /// show another certificate there (SYN-01 T03).
    ///
    /// # Errors
    /// `Refused` when the server does not start.
    pub fn start_again(&self, fresh_certificate: bool) -> Result<(), LarsalError> {
        Err(no_sync())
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
        Err(no_sync())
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
        Err(no_sync())
    }
}

#[uniffi::export]
impl Session {
    /// E16-S9's Swift tests: `true` holds the waits between the tries of this
    /// session's runs until `false` lets them go. Nothing outside a launch a
    /// test started.
    pub fn sync_hold_waits(&self, held: bool) {}

    /// E16-S9 round 2 (C1-03): `true` holds this session's ticks after their
    /// runs, before they read the states they give, until `false` lets them go:
    /// a test reads the states in between, as the app's 250 ms watch does.
    /// Nothing outside a launch a test started.
    pub fn sync_hold_tick(&self, held: bool) {}

    /// E16-S9 round 2 (C1-02): this session's sync clock moves `ms` further
    /// ahead of the system's, so a 60-second tick comes due without a wall
    /// clock (SYN-03 T18). Nothing outside a launch a test started.
    pub fn sync_clock_ahead(&self, ms: u64) {}
}
