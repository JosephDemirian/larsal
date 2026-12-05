//! E16-S9 round 2 (C1-01, SN-05): a build of larsal-ffi without its `sync`
//! feature (scripts/build-core.sh --no-net) has the same exported surface as
//! one with it, so the same Swift files build over it; this module stands in
//! for sync.rs there, with each export's signature and words as they are in
//! sync.rs (scripts/check-ffi-surface.sh, G1, proves it). It links nothing of
//! larsal-sync. Nothing runs: `sync_start` and `sync_tick` do nothing, every
//! server or link action is refused with [`NO_SYNC`], and every read answers
//! that nothing is linked. [`core_has_sync`] answers false, as
//! `core_has_network` does without `net`, and the app then shows no part of
//! sync.
#![allow(
    unused_variables,
    clippy::needless_pass_by_value,
    clippy::unused_self,
    clippy::unnecessary_wraps
)]

use crate::session::{LarsalError, Session};
use crate::wizard::Outcome;

/// The one sentence of every sync action in a build with no network code, in
/// the words of `NO_NETWORK` (icon_fetch.rs).
pub(crate) const NO_SYNC: &str =
    "This build of Larsal has no network code, so it cannot sync with a server.";

fn no_sync() -> LarsalError {
    LarsalError::Refused(NO_SYNC.to_owned())
}

/// Whether this build syncs with a Larsal server (E16-S9, C1-01): false in a
/// build with no network code (SN-05), and the app shows no part of sync then.
#[uniffi::export]
#[must_use]
pub fn core_has_sync() -> bool {
    cfg!(feature = "sync")
}

/// A link's status for the screens (SYN-03.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncStatus {
    /// The last run ended well (`synced_at`).
    Synced,
    /// A run is open.
    Syncing,
    /// No connection; the next trigger tries again, with no message box.
    Offline,
    /// The server copy opens with other credentials (SYN-03.8).
    NeedsPassword,
    /// The server copy uses a key this Mac replaced (SYN-03.9, E16-S7b).
    ReplacedPassword,
    /// Signed out of the server (`MSG-SYNC-SIGNED-OUT`).
    SignedOut,
    /// The last run failed; its message says why.
    Error,
}

/// One message of SYN-03 in Larsal's words.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncMessage {
    /// The message id, `MSG-SYNC-…`.
    pub id: String,
    /// The words of SYN-03's table.
    pub text: String,
}

/// The sync state of one open, linked vault.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncState {
    /// The open vault.
    pub vault: u64,
    /// The server it is linked to (the Server row of Vault Settings › Sync).
    pub server: String,
    /// SYN-03.13's status.
    pub status: SyncStatus,
    /// The time of the last run that ended well (ms since 1970).
    pub synced_at: Option<u64>,
    /// The last run's messages, in order.
    pub messages: Vec<SyncMessage>,
    /// SYN-03.8: show the unlock sheet for the server copy, with
    /// `sync_open_copy`. True once from [`Session::sync_tick`] after the first
    /// run that needs a password and after a run the user asked for: never for
    /// a 60-second tick (T18).
    pub ask_key: bool,
    /// C1-03: the number of the run this state's report came from, from one
    /// counter of the session that only moves up (0: no run yet). The app
    /// shows each run's alert once by this number.
    pub run: u64,
    /// SYN-03.10, SYN-03.13 (E16-S9 round 3, R1): this run's message box
    /// shows: the run has a message and the user asked for it, or its
    /// messages differ from the run before. A timer's or a save's run that
    /// ends the same way again shows its words in the status line only.
    pub alert: bool,
}

/// A linked file as this Mac keeps it (SYN-03.3, LD-355): its path where it
/// last resolved and the app's security-scoped bookmark of it (empty: none).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncBookmark {
    /// The path.
    pub file: String,
    /// The bookmark's bytes, opaque to the core.
    pub bookmark: Vec<u8>,
}

/// A vault on a server (`GET /v1/vaults`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncServerVault {
    /// The `vault_id`, 32 hex digits.
    pub id: String,
    /// The server's current version.
    pub version: u64,
    /// The size in bytes.
    pub size: u64,
    /// Linked to a vault on this Mac.
    pub linked: bool,
}

#[uniffi::export]
impl Session {
    /// SYN-01.2: the fingerprint of the certificate the server at
    /// `address` shows, as 8 groups of 8 hex digits, for
    /// `MSG-SYNC-FINGERPRINT`. One handshake; no request is sent.
    ///
    /// # Errors
    /// `Refused` for an address Larsal cannot use or no handshake.
    pub fn sync_fingerprint(&self, address: String) -> Result<String, LarsalError> {
        Err(no_sync())
    }

    /// SYN-01.2, SYN-01.14: after "They match", pins `fingerprint` for the
    /// server at `address` and asks `GET /v1/health`; only a Larsal sync
    /// server is stored.
    ///
    /// # Errors
    /// `Refused` with `MSG-SYNC-NOT-SERVER`, `MSG-SYNC-CERT-CHANGED` or a
    /// plain reason; nothing is stored then.
    pub fn sync_add_server(&self, address: String, fingerprint: String) -> Result<(), LarsalError> {
        Err(no_sync())
    }

    /// E16-S9 round 2 (C1-11), SYN-01.2, SYN-04.2: Add a server's Cancel
    /// after a failed sign-up. Removes the server at `address` that this Mac
    /// added and has no account or link on: its pin and its client go, so
    /// nothing is left half added.
    ///
    /// # Errors
    /// `Refused` when no server is at `address`, or this Mac has an account
    /// or a link there.
    pub fn sync_remove_server(&self, address: String) -> Result<(), LarsalError> {
        Err(no_sync())
    }

    /// SYN-04.2, LD-325 (5) (a): a new account on the server at `address`
    /// with a new device key under a random label; the account, the
    /// device, the label and the public key go into the state.
    ///
    /// # Errors
    /// `Refused` when the server is not added, already has this Mac's
    /// account, or refuses.
    pub fn sync_sign_up(&self, address: String) -> Result<(), LarsalError> {
        Err(no_sync())
    }

    /// SYN-03.1: gives the saved vault `vault` its key-file part (P7) and takes
    /// its field 12 away (LD-427), saving it when either changed it, then
    /// uploads it to the server at `address` with `If-None-Match: *` under a new
    /// `vault_id`, and links it. Runs the KDF: call it off the main thread. A
    /// failed upload leaves the vault with its part, in the device store: it
    /// opens as before, and the next try sends the same part.
    ///
    /// # Errors
    /// `Refused` when the vault has unsaved changes or is linked, its file
    /// fails SYN-03.5 step 2 (`MSG-SYNC-LOCAL-FILE`, `MSG-SYNC-SAVE-FIRST`):
    /// nothing changed then; when the device store or the state refuses the
    /// part, or the upload failed: nothing is linked then.
    pub fn sync_put_vault(&self, vault: u64, address: String) -> Result<SyncState, LarsalError> {
        Err(no_sync())
    }

    /// SYN-03.2, SYN-03.7: the vaults of this Mac's account on the server
    /// at `address`. A linked vault listed with a version lower than this
    /// Mac has seen is refused (`MSG-SYNC-ROLLBACK` on its open vault).
    ///
    /// # Errors
    /// `Refused` when the list fails.
    pub fn sync_server_vaults(&self, address: String) -> Result<Vec<SyncServerVault>, LarsalError> {
        Err(no_sync())
    }

    /// SYN-03.2: downloads the server vault `vault_id` to `path`, which the
    /// save panel gave; never over an existing file (mode 0600). Its link and
    /// its key-file part's pointer are written to the state at once, so the file
    /// opens after a restart too; the link takes the vault's root at the first
    /// run after an unlock of the downloaded bytes (F-288). A download whose
    /// bytes have more than the file's frame (SYN-03 T64) gets the pointer only:
    /// it opens and is not linked.
    ///
    /// # Errors
    /// `Refused` when the download fails or the file exists.
    pub fn sync_download(
        &self,
        address: String,
        vault_id: String,
        path: String,
    ) -> Result<(), LarsalError> {
        Err(no_sync())
    }

    /// Sync now (SYN-03.4): the next tick runs the vault's sync; nothing
    /// while it is locked.
    ///
    /// # Errors
    /// `UnknownVault`.
    pub fn sync_now(&self, vault: u64) -> Result<(), LarsalError> {
        Err(no_sync())
    }

    /// SYN-03.8, the sheet's Open: the next tick's run opens the server copy with
    /// `password` and this vault's key-file part and hardware key. Its status
    /// and messages say what came of it: `MSG-SYNC-OTHER-KEY` again,
    /// `MSG-SYNC-OLD-KEY`, `MSG-SYNC-OTHER-VAULT`, or Synced. The password goes
    /// into a secret type at once and lives until that run ends or the vault
    /// locks. Cancel calls nothing.
    ///
    /// # Errors
    /// `UnknownVault`, `Locked`, `TooLong`.
    pub fn sync_open_copy(&self, vault: u64, password: String) -> Result<(), LarsalError> {
        Err(no_sync())
    }

    /// SYN-03.9, the answer to `MSG-SYNC-OLD-KEY`. Skip (`merge_anyway` false)
    /// takes nothing of the copy; Merge anyway runs the content merge and saves.
    /// Either way the vault keeps this Mac's key, and the next tick's run uploads
    /// the vault over that copy's version. Runs the KDF with Merge anyway: call
    /// it off the main thread.
    ///
    /// # Errors
    /// `UnknownVault`, `Locked`; `Refused` when no copy waits, the vault is not
    /// linked, or the merge or its save failed: nothing goes up then.
    pub fn sync_old_key(&self, vault: u64, merge_anyway: bool) -> Result<(), LarsalError> {
        Err(no_sync())
    }

    /// SYN-03.12: Save as key file. Writes the key-file part of a vault that is
    /// linked or has a part kept for sync (a first upload that failed) at
    /// `path` from the save panel, in the XML 2.0 layout of FMT-18.20, mode
    /// 0400, never over a file (FMT-18.22), and reads it back (FMT-18.23).
    ///
    /// # Errors
    /// `UnknownVault`, `Locked`, `TooLong`; `Refused` when the vault has no
    /// part kept for sync.
    pub fn sync_save_part(&self, vault: u64, path: String) -> Result<Outcome, LarsalError> {
        Err(no_sync())
    }

    /// SYN-03.2: connects the device store for the unlocks of linked vaults. Call
    /// it once at launch, before the first unlock; the first
    /// [`Session::sync_tick`] does it too. Before it, a linked vault does not open.
    pub fn sync_start(&self) {}

    /// Runs every run that is due now (SYN-03.4), one after another, and
    /// gives every linked open vault's state. Call it off the main thread,
    /// about once a second.
    pub fn sync_tick(&self) -> Vec<SyncState> {
        Vec::new()
    }

    /// The sync state of vault `vault`; `None` when it is not linked or
    /// has not run.
    #[must_use]
    pub fn sync_state(&self, vault: u64) -> Option<SyncState> {
        None
    }

    /// The server the unlocked vault `vault` is linked to (Vault Settings ›
    /// Sync); `nil` when it is not linked.
    pub fn sync_server(&self, vault: u64) -> Option<String> {
        None
    }

    /// SYN-03.12, SYN-03.2: whether the open vault's file is linked or has a
    /// key-file part kept for sync, locked or not: Vault Settings shows
    /// "Kept for sync" and the unlock form "Key part kept for sync".
    pub fn sync_kept(&self, vault: u64) -> bool {
        false
    }

    /// The servers this Mac added, by address (Settings › Sync).
    pub fn sync_servers(&self) -> Vec<String> {
        Vec::new()
    }

    /// SYN-03.3, LD-355: from now on a link runs only after this launch
    /// resolved its bookmark (or the user chose its file in this launch, at a
    /// put or a download). The app calls it once at launch; a path alone never
    /// stands in for a bookmark.
    pub fn sync_require_bookmarks(&self) {}

    /// SYN-03.3, LD-355: every link's file and bookmark, for the app to resolve.
    pub fn sync_bookmarks(&self) -> Vec<SyncBookmark> {
        Vec::new()
    }

    /// SYN-03.3, LD-355: the app resolved the bookmark of the link at `file` to
    /// the path `now` (where the file is now, moved or renamed or not) and gives
    /// `bookmark`: the same bytes, a fresh one for a stale bookmark, or the first
    /// one after a put or a download. Kept in the state, and the file's part
    /// pointer follows it; the link runs from `now` from here on.
    ///
    /// C1-15: the way back from `MSG-SYNC-FILE-UNAVAILABLE` is the user's
    /// choice of the file again (the status line's Choose File...); the
    /// launch's follow of a moved file gives a new place too. A place other
    /// than `file` must hold this vault's own file: its SHA-256 equals the
    /// bytes this unlock last opened or wrote (while the vault at `file` is
    /// unlocked), the bytes the link last synced, or the bytes Larsal last
    /// saved to it (E16-S9 round 3, R2). Another vault's file, an older or
    /// changed copy and a file that does not read are refused, and the link
    /// stays as it was. The check covers a new place only: at the link's own
    /// path (`now` is `file`) nothing is compared here, and the run's check
    /// of SYN-03.5 step 2 is the guard, so a file there that is not this
    /// vault sends nothing (R3).
    ///
    /// # Errors
    /// `Refused` when no link names `file`, `bookmark` is empty or too long,
    /// another link names `now`, or the file at `now` is not this vault's.
    pub fn sync_keep_bookmark(
        &self,
        file: String,
        now: String,
        bookmark: Vec<u8>,
    ) -> Result<(), LarsalError> {
        Err(no_sync())
    }

    /// SYN-03.3, LD-355: macOS did not resolve the bookmark of the link at
    /// `file` (the file is gone, or its access was revoked): it does not run in
    /// this launch, and its open vault's status says so (`MSG-SYNC-FILE-UNAVAILABLE`).
    pub fn sync_bookmark_unavailable(&self, file: String) {}

    /// SYN-03.15 (T25): Stop syncing. Removes this Mac's link of the open vault
    /// `vault` and nothing else: the vault keeps its key, its key-file part
    /// stays in the device store with its pointer, and the server copy stays.
    ///
    /// # Errors
    /// `UnknownVault`, `Locked`; `Refused` when the vault is not linked.
    pub fn sync_stop(&self, vault: u64) -> Result<(), LarsalError> {
        Err(no_sync())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_seam::DemoServer;

    /// C1-01, SN-05: without sync, `core_has_sync` says so, nothing runs, every
    /// server or link action is refused with the one sentence, every read
    /// answers that nothing is linked, and the demo server does not start.
    #[test]
    fn c1_01_no_sync_build_refuses_every_action_and_reads_nothing() {
        let refused = |got: Result<(), LarsalError>| {
            assert!(
                matches!(&got, Err(LarsalError::Refused(m)) if m == NO_SYNC),
                "{got:?}"
            );
        };
        assert!(!core_has_sync());
        let s = Session::new();
        s.sync_start();
        assert!(s.sync_tick().is_empty());
        let a = "https://127.0.0.1:8443".to_owned();
        refused(s.sync_fingerprint(a.clone()).map(drop));
        refused(s.sync_add_server(a.clone(), "00".into()));
        refused(s.sync_sign_up(a.clone()));
        refused(s.sync_remove_server(a.clone()));
        refused(s.sync_put_vault(1, a.clone()).map(drop));
        refused(s.sync_server_vaults(a.clone()).map(drop));
        refused(
            s.sync_download(a.clone(), "00".into(), "/x".into())
                .map(drop),
        );
        refused(s.sync_now(1));
        refused(s.sync_open_copy(1, "demo-pass-7".into()));
        refused(s.sync_old_key(1, true));
        refused(s.sync_save_part(1, "/x".into()).map(drop));
        refused(s.sync_keep_bookmark("/x".into(), "/x".into(), vec![1]));
        refused(s.sync_stop(1));
        assert_eq!((s.sync_state(1), s.sync_server(1)), (None, None));
        assert!(!s.sync_kept(1));
        assert!(s.sync_servers().is_empty() && s.sync_bookmarks().is_empty());
        s.sync_require_bookmarks();
        s.sync_bookmark_unavailable("/x".into());
        let demo = DemoServer::start("/x".into());
        assert!(
            matches!(&demo, Err(LarsalError::Refused(m)) if m == "The demo server runs only in a test."),
            "the demo server starts only with its seams"
        );
    }
}
