// E17-S4: the account screens' bridge in the sync layer (SYN-04.8, SYN-04.9,
// SYN-05.5, SYN-06.2 to SYN-06.12). Each export is a thin call into
// larsal-sync's account, approval and device API (E17-S1 to E17-S3): no
// account rule lives in Swift, and every state a screen shows comes from
// here.
//
// Guarantees:
// - The account password, a typed approval code and a typed Recovery Kit
//   stay in Rust (APP-06's path, LD-546): each field sends its whole text to
//   `AccountTyped` at each change, and the call that uses one takes it from
//   there into a `SecretString` (R2-3). Nothing returns them.
// - Two values leave Rust (LD-220): the Recovery Kit, from Create Account
//   ([`Session::sync_create_account`]) while it is due (R3-1: from the first
//   save of this Mac's account entry until Done, [`Session::sync_kit_done`]);
//   and the approval code, from the call that drew it
//   ([`Session::sync_add_mac`]), for the approving Mac's screen. `S_acct`,
//   the account keys and the one-request keys never do.
// - A request (SYN-06.11, SYN-06.12) lives in this session's memory, one per
//   server, for its 15 minutes; one that takes another's place ends that one
//   (R4-2). A side acts on the other's keys only after its own user chose
//   Codes match (SYN-05.5): E seals in [`Session::sync_approval_answer`] and
//   N opens the seal only after it.
// - The new Mac's side of a request runs on a client of its own (R2-1, R2-6;
//   R3-7: so a kit sign-in revoked at its end leaves the server's client as
//   it was). Only a join or restore that works replaces the server's client
//   and this Mac's account entry, so a failed one keeps the stop (SYN-06.6,
//   LD-683), and R3-5 puts back a stop a restore lifted when its entry does
//   not reach the disk. Create Account on a stopped Mac sends nothing (R5-1).
// - R3-7: a device key made for a sign-up, a join or a restore that does not
//   keep it is removed; a kit sign-in's device is revoked first. A removal
//   or a revoke that fails leaves what was there.
// - Every refusal comes back as its card's id and words (R2-5).
// - Lock order as sync.rs: a request is taken out under the sync lock, used
//   under its server's client lock alone, and put back under the sync lock.

// Names sync.rs does not import already (this file shares its scope).
use larsal_crypto::secret::ct_eq;
use larsal_sync::account::{AccountFail, Keep, Kit};
use larsal_sync::approval::{
    Approver, Claimant, ECompared, LIFE_MS, NCompared, NMatched, NSealed, Polled,
};
use larsal_sync::client::Revoked;
use larsal_sync::state::{AccountId, DeviceId};

/// R2-5: the ids of `AccountTyped`'s refusals (`MSG-ACCOUNT-SHORT-PASSWORD`
/// is proposed; M07-20 is APP-07's).
const SHORT_ID: &str = "MSG-ACCOUNT-SHORT-PASSWORD";
const DIFFERENT_ID: &str = "M07-20";

/// E17-S4: this Mac's account on one server, for Settings › Sync (SYN-04.8,
/// SYN-06.6, SYN-04.9).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncAccount {
    /// The server's address, `https://host:port`.
    pub address: String,
    /// Its pinned certificate's fingerprint, 8 groups of 8 hex digits
    /// (SYN-01.2, SYN-03.3).
    pub fingerprint: String,
    /// The account's id, 32 hex digits (SYN-06.7); `None` when this Mac has
    /// no account there: none yet, or its account data was dropped (SYN-04.9).
    pub account_id: Option<String>,
    /// This Mac holds the account's keys (SYN-06.8), so it can add a Mac.
    pub has_keys: bool,
    /// The account is stopped by `MSG-ACCOUNT-KEYS-CHANGED` (SYN-06.6).
    pub stopped: bool,
    /// SYN-04.9: with no account there, the files whose key-file part this
    /// Mac keeps for that server, each one to save as a key file.
    pub kept_files: Vec<String>,
    /// R3-1 (SYN-06.7): the Recovery Kit Create Account made here has not
    /// reached Done; Create Account gives it again for the account password.
    pub kit_due: bool,
}

/// E17-S4: one Mac of the account (SYN-04.8).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncDevice {
    /// Its id, 32 hex digits, for [`Session::sync_revoke`].
    pub device_id: String,
    /// Its name: "Mac" (SYN-04.2).
    pub name: String,
    /// When it was added, in seconds since 1970.
    pub added: u64,
    /// The minute it was last seen, in seconds since 1970.
    pub last_seen: u64,
    /// The device of this Mac.
    pub this_device: bool,
}

/// E17-S4: the Recovery Kit (SYN-06.7), from Create Account only (LD-220),
/// while it is due (R3-1): the kit screen shows it, prints it or saves it as
/// a PDF until Done, and after Done nothing gives it again.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncKit {
    /// SYN-06.7's six lines, for Print and Save as PDF.
    pub text: String,
    /// The server's address, `https://host:port`.
    pub server: String,
    /// The certificate's fingerprint, 8 groups of 8 hex digits.
    pub fingerprint: String,
    /// The account's id, 32 hex digits.
    pub account: String,
    /// The account secret, 52 base32 characters in 13 groups of 4 joined by
    /// spaces.
    pub secret: String,
}

/// E17-S4 (R2-5): Create Account's answer.
#[derive(Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncCreated {
    /// The Recovery Kit, the one time it leaves Rust (LD-220).
    Kit {
        /// SYN-06.7's kit.
        kit: SyncKit,
    },
    /// Refused, and no kit: the card's id and words.
    Refused {
        /// Why (`MSG-ACCOUNT-ALREADY`, `MSG-SYNC-UNREACHABLE`, …).
        message: SyncMessage,
    },
}

/// E17-S4: one request's state for its sheets (SYN-05.5, SYN-06.11,
/// SYN-06.12). `left_ms` is the time to its end on the session's clock.
#[derive(Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncApproval {
    /// On the Mac that approves: the code to type on the new Mac
    /// (`MSG-ACCOUNT-ADD-MAC`), from the call that drew it only.
    Code {
        /// 16 bytes as base32 in groups of 4 (SYN-06.11 step 1).
        code: String,
        /// The time left.
        left_ms: u64,
    },
    /// Waiting for the other Mac.
    Waiting {
        /// The time left.
        left_ms: u64,
    },
    /// `MSG-CODE-COMPARE` on both Macs (SYN-05.5).
    Compare {
        /// 6 digits in two groups of 3.
        code: String,
        /// The time left.
        left_ms: u64,
    },
    /// The new Mac asks for the account password (SYN-06.11 step 6,
    /// SYN-06.12).
    Password,
    /// Done: the new Mac is in the account.
    Done,
    /// The request ended with nothing sealed, registered or kept.
    Ended {
        /// Why, in the card's words (`MSG-CODE-FAILED`, …).
        message: SyncMessage,
    },
    /// R2-5: refused before anything changed; a request that was open stays
    /// as it was.
    Refused {
        /// Why: the card's id and words.
        message: SyncMessage,
    },
}

/// E17-S4 (R2-6): Use your Recovery Kit from Add a Server: the kit's server
/// and the request's state.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncKitStart {
    /// The kit's server, `https://host:port`; empty when the kit does not
    /// read.
    pub address: String,
    /// `Password`, or why not.
    pub shown: SyncApproval,
}

/// A request of one server, in this session's memory only.
struct Live {
    step: Step,
    /// The session clock's time the request ends (SYN-06.11: 15 minutes).
    ends: u64,
    /// A restore's own client (R2-1, R2-6); `None`: the server's.
    own: Option<Own>,
}

/// R2-1, R2-6, R3-7: the new Mac's own client, apart from the server's until
/// the join or restore works.
struct Own {
    client: Box<Client>,
    /// The server's pinned certificate: the entry's, or the kit's (R2-6).
    pin: [u8; 32],
    /// The account entry the restore replaces (R2-1); `None` when this Mac
    /// has no account there.
    old: Option<Account>,
    /// R3-5: that account was stopped (SYN-06.6) when the request began.
    stopped: bool,
}

/// Where a request is. Each step owns larsal-sync's value for it.
enum Step {
    /// E: the code is out; waiting for N's claim and reveal.
    Approving(Box<Approver>),
    /// E: the codes are shown; the user has not chosen.
    ECompare(Box<ECompared>),
    /// N: claimed for its new device key; waiting for E's message (2).
    Claimed(Box<Joining<Claimant<DeviceKey>>>),
    /// N: the codes are shown; the user has not chosen.
    NCompare(Box<Joining<NCompared<DeviceKey>>>),
    /// N: Codes match; waiting for E's seal.
    NMatched(Box<Joining<NMatched<DeviceKey>>>),
    /// N: the seal is open; the account password finishes it.
    NSealed(Box<Joining<NSealed>>),
    /// N by Recovery Kit, signed in; the account password finishes it.
    Recovered(Box<Joining<(Kit, AccountId, DeviceId)>>),
}

/// N's step with its new device key's label and public key, for the state's
/// account entry once it finishes (LD-325 (5) (a)).
struct Joining<T> {
    step: T,
    label: String,
    public_key: [u8; 65],
}

/// A message of a card: its id and words.
fn card(id: &str, text: impl Into<String>) -> SyncMessage {
    SyncMessage {
        id: id.to_owned(),
        text: text.into(),
    }
}

/// R2-5: a refusal, as a request's sheets show it.
fn refusal(message: SyncMessage) -> SyncApproval {
    SyncApproval::Refused { message }
}

fn add_first() -> SyncMessage {
    card("MSG-ACCOUNT-ADD-SERVER-FIRST", "Add this server first.")
}

fn already() -> SyncMessage {
    card(
        "MSG-ACCOUNT-ALREADY",
        "This Mac already has an account on this server.",
    )
}

fn short() -> SyncMessage {
    card(SHORT_ID, SHORT)
}

fn no_key() -> SyncMessage {
    card(
        "MSG-ACCOUNT-NO-SIGN-IN-KEY",
        "macOS could not make this Mac's sign-in key.",
    )
}

/// SYN-06 T14's edge case: the kit names another server or certificate.
fn other_server(kit: &Kit) -> SyncMessage {
    card(
        "MSG-ACCOUNT-KIT-OTHER-SERVER",
        format!(
            "This Recovery Kit is for the server \"{}\". Add that server first.",
            kit.address()
        ),
    )
}

/// R2-5: `AccountTyped`'s refusals (SYN-06.2's floor, M07-20) under their ids.
fn typed_refusal(e: &LarsalError) -> SyncMessage {
    match e {
        LarsalError::Refused(text) if text == DIFFERENT => card(DIFFERENT_ID, DIFFERENT),
        _ => short(),
    }
}

/// R2-5: a refusal of sync.rs's calls (E16-S9, E17-S3) with its card's id,
/// found by its words; words that have no card keep `MSG-SYNC-ERROR`'s look.
fn with_id(e: &LarsalError, address: &str) -> SyncMessage {
    let text = e.to_string();
    let cards = [
        message(&Message::CertChanged, "", address),
        message(&Message::SignedOut, "", address),
        message(&Message::NotServer, "", address),
        said(AccountFail::Net(Fail::Offline), address),
        add_first(),
        already(),
        no_key(),
    ];
    cards
        .into_iter()
        .find(|m| m.text == text)
        .unwrap_or_else(|| card("MSG-SYNC-ERROR", text))
}

/// The address as larsal-sync keeps it (`https://host:port`).
fn base_of(address: &str) -> Result<String, SyncMessage> {
    client::parse_address(address)
        .map(|(base, _)| base)
        .ok_or_else(|| with_id(&failure(Fail::Address, address), address))
}

/// An account failure in the card's words.
fn said(f: AccountFail, address: &str) -> SyncMessage {
    if let AccountFail::Net(Fail::Offline | Fail::Limited(_)) = f {
        return SyncMessage {
            id: "MSG-SYNC-UNREACHABLE".to_owned(),
            text: format!("The server \"{address}\" cannot be reached. Try again later."),
        };
    }
    let m = f.message();
    SyncMessage {
        id: m.id().to_owned(),
        text: m.text("", address),
    }
}

/// R2-5: an account failure as its card, SYN-06.2's floor under its own id.
fn refused_by(f: AccountFail, address: &str) -> SyncMessage {
    if let AccountFail::ShortPassword = f {
        return short();
    }
    said(f, address)
}

fn ended(f: AccountFail, address: &str) -> SyncApproval {
    SyncApproval::Ended {
        message: said(f, address),
    }
}

/// MSG-CODE-FAILED: what a request that ended without its user shows.
fn code_failed(address: &str) -> SyncApproval {
    ended(AccountFail::CodeFailed, address)
}

/// The kit's fields for its screen, from SYN-06.7's text.
fn kit_record(kit: &Kit) -> SyncKit {
    let text = kit.text();
    let secret = text
        .expose()
        .lines()
        .find_map(|l| l.strip_prefix("Secret: "))
        .unwrap_or_default()
        .replace('-', " ");
    SyncKit {
        text: text.expose().to_owned(),
        server: kit.address().to_owned(),
        fingerprint: client::printed(&kit.pin()),
        account: kit.account_id().to_string(),
        secret,
    }
}

impl Session {
    /// The request of `base`, taken out (the sync lock is a leaf).
    fn account_take(&self, base: &str) -> Option<Live> {
        self.sync_with(|i| i.requests.remove(base))
    }

    /// Puts the request of `base` back, or in. R4-2: one already there (a
    /// new sheet's, put in while a left sheet's call held this one) ends on
    /// both sides as `end` ends it; it is never dropped with its key.
    fn account_put(&self, base: &str, live: Live) {
        let replaced = self.sync_with(|i| i.requests.insert(base.to_owned(), live));
        if let Some(Live { step, mut own, .. }) = replaced {
            self.on_client(base, &mut own, |c| end(step, c));
        }
    }

    fn account_clock(&self) -> Arc<dyn Clock> {
        self.sync_with(|i| i.clock.clone())
    }

    /// Runs `f` on the client of a request: its own (`own`), or the
    /// server's under its lock; `None` when the server's is not there.
    fn on_client<R>(
        &self,
        base: &str,
        own: &mut Option<Own>,
        f: impl FnOnce(&mut Client) -> R,
    ) -> Option<R> {
        if let Some(own) = own {
            return Some(f(&mut own.client));
        }
        let client = self.sync_client(base).ok()?;
        let mut c = client.lock().unwrap_or_else(PoisonError::into_inner);
        Some(f(&mut c))
    }

    /// Ends the request of `base` on both sides, if any, on its client.
    fn account_end(&self, base: &str) {
        if let Some(live) = self.account_take(base) {
            let Live { step, mut own, .. } = live;
            self.on_client(base, &mut own, |c| end(step, c));
        }
    }

    /// A new device key for N under a random label (LD-325 (5) (a)).
    fn account_key(&self) -> Result<(String, DeviceKey, [u8; 65]), SyncMessage> {
        let label = random_hex().map_err(|e| with_id(&e, ""))?;
        let key = make_key(&label).map_err(|_| no_key())?;
        let public_key = key.public_key().map_err(|_| no_key())?;
        Ok((label, key, public_key))
    }

    /// R2-1, R3-7: the new Mac's own client on the server at `base`, for a
    /// Mac with no account there, or whose account there is stopped
    /// (SYN-06.6) or holds no keys (the restore that lifts the stop);
    /// refused when it holds the keys.
    fn account_opening(&self, base: &str) -> Result<Own, SyncMessage> {
        let entry = self
            .sync_with(|i| i.state.server(base).cloned())
            .ok_or_else(add_first)?;
        let (keys, stopped) = match entry.account {
            Some(_) => self.sync_client(base).map_or((false, false), |c| {
                let c = c.lock().unwrap_or_else(PoisonError::into_inner);
                (c.account_id().is_some(), c.stopped())
            }),
            None => (false, false),
        };
        if keys && !stopped {
            return Err(already());
        }
        let client = Client::new(base, entry.pin).map_err(|f| said(AccountFail::Net(f), base))?;
        Ok(Own {
            client: Box::new(client),
            pin: entry.pin,
            old: entry.account,
            stopped,
        })
    }

    /// The new Mac's account entry, once it holds the account's keys. Its
    /// own client becomes the server's then, and the server is added with
    /// the kit's pin where this Mac had none (R2-6); the device the restore
    /// replaced in the same account is revoked and its key removed (R2-1;
    /// SYN-04.8: a Mac may revoke itself). An entry that does not reach the
    /// disk keeps nothing of the new one: its device is revoked and its key
    /// removed (R3-7), and a stop it lifted is kept again (R3-5).
    fn account_keep(&self, base: &str, account: Account, own: Own) -> Result<(), SyncMessage> {
        let new = account.account;
        let mine = (account.device, account.label.clone(), account.public_key);
        let Own {
            client,
            pin,
            old,
            stopped,
        } = own;
        let kept = self.sync_with(|i| {
            let before = i.state.clone();
            if let Some(s) = i.state.server_mut(base) {
                s.account = Some(account);
            } else {
                i.state.servers.push(larsal_sync::state::Server {
                    address: base.to_owned(),
                    pin,
                    account: Some(account),
                });
            }
            // F-325 (R5): an entry that did not reach the disk is not kept,
            // nor its client.
            match i.saved_or(before) {
                Ok(()) => {
                    i.servers
                        .insert(base.to_owned(), Arc::new(Mutex::new(*client)));
                    Ok(())
                }
                Err(e) => Err((e, client)),
            }
        });
        if let Err((e, mut client)) = kept {
            let (device, label, public) = mine;
            if let Ok(Revoked::Done | Revoked::NotFound) = client.revoke(&device) {
                remove_key(&label, &public);
            }
            if stopped && let Some(old) = old.filter(|o| o.account == new) {
                // larsal-sync's stop label (SYN-06.6, E17-S2): [1] stopped.
                let label = format!("{base} account {} stopped", old.account);
                let _ = DropStore(self).put(&label, &SecretBytes::new(vec![1]));
            }
            return Err(with_id(&e, base));
        }
        if let Some(old) = old.filter(|o| o.account == new) {
            let gone = self.sync_client(base).ok().map(|c| {
                c.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .revoke(&old.device)
            });
            if let Some(Ok(Revoked::Done | Revoked::NotFound)) = gone {
                remove_key(&old.label, &old.public_key);
            }
        }
        Ok(())
    }

    /// SYN-06.12's first half on `own`'s client: the kit's recovery sign-in
    /// for a new device key; the account password finishes it.
    fn recover_on(&self, base: &str, kit: Kit, mut own: Own) -> Result<SyncApproval, SyncMessage> {
        let (label, key, public_key) = self.account_key()?;
        let clock = self.account_clock();
        self.account_end(base);
        let made = match own.client.recover(&kit, key) {
            Ok(made) => made,
            Err(f) => {
                // R3-7: no device of the account is made without the sign-in.
                remove_key(&label, &public_key);
                return Err(match f {
                    AccountFail::OtherServer => other_server(&kit),
                    f => refused_by(f, base),
                });
            }
        };
        let joining = Joining {
            step: (kit, made.account_id, made.device_id),
            label,
            public_key,
        };
        let ends = clock.now_ms().saturating_add(LIFE_MS);
        let step = Step::Recovered(Box::new(joining));
        let own = Some(own);
        self.account_put(base, Live { step, ends, own });
        Ok(SyncApproval::Password)
    }

    /// E17-S4, SYN-04.2, SYN-06.1 to SYN-06.8: Create Account's steps.
    /// R3-1: the kit is due from the first save of this Mac's account entry
    /// until Done; while it is, the sign-up runs again with the keys kept
    /// before its PUT (a PUT that never arrived: 201; a reply lost: 412,
    /// and the server's blob must open with this password). R5-1: a stopped
    /// account answers `MSG-ACCOUNT-KEYS-CHANGED` and nothing is sent.
    fn create_account(&self, address: &str, typed: &AccountTyped) -> Result<SyncKit, SyncMessage> {
        let password = typed
            .account_password(true)
            .map_err(|e| typed_refusal(&e))?;
        // SYN-03.2: the device store connected before the keys are read
        // (and E17-S3: a recorded drop ends first).
        self.sync_start();
        let base = base_of(address)?;
        let entry = self
            .sync_with(|i| i.state.server(&base).cloned())
            .ok_or_else(add_first)?;
        let due = match &entry.account {
            // R3-1: the mark is in the save that first writes the entry.
            None => {
                self.sign_up_entry(&base, entry.pin, true)
                    .map_err(|e| with_id(&e, &base))?;
                true
            }
            Some(a) => a.kit_due,
        };
        let account = self
            .sync_with(|i| i.state.server(&base).and_then(|s| s.account.clone()))
            .ok_or_else(add_first)?;
        let client = self.sync_client(&base).map_err(|e| with_id(&e, &base))?;
        // R5-1 (SYN-06.6, LD-683): only a restore that works lifts a stop;
        // a stopped Mac's sign-up would lift it at its PUT, so nothing is sent.
        if client.lock().unwrap_or_else(PoisonError::into_inner).stopped() {
            return Err(said(AccountFail::KeysChanged, &base));
        }
        if !due {
            let keys = client
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .account_id()
                .is_some();
            if keys {
                // SYN-06.7: past Done, a Mac with the keys makes no kit.
                return Err(already());
            }
            // An entry signed up before Create Account: due from here on.
            self.kit_mark(&base, true)
                .map_err(|e| with_id(&e, &base))?;
        }
        let kit = client
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sign_up_account(&account.account, &password, &DropStore(self))
            .map_err(|f| refused_by(f, &base))?;
        Ok(kit_record(&kit))
    }

    /// R3-1: this Mac's account entry at `base` marked with its kit due, or
    /// not, and saved; a save that fails changes nothing (F-325).
    fn kit_mark(&self, base: &str, due: bool) -> Result<(), LarsalError> {
        self.sync_with(|i| {
            let before = i.state.clone();
            match i.state.server_mut(base).and_then(|s| s.account.as_mut()) {
                Some(a) if a.kit_due != due => a.kit_due = due,
                _ => return Ok(()),
            }
            i.saved_or(before)
        })
    }

    /// E17-S4, SYN-06.11 step 1: Add a Mac's steps.
    fn add_mac(&self, address: &str) -> Result<SyncApproval, SyncMessage> {
        // SYN-03.2: the device store connected before the keys are read.
        self.sync_start();
        let base = base_of(address)?;
        let client = self.sync_client(&base).map_err(|e| with_id(&e, &base))?;
        let clock = self.account_clock();
        self.account_end(&base);
        let approver = client
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .approval_start(&*clock);
        self.sync_drop_if_told(&base, &client);
        let approver = approver.map_err(|f| refused_by(f, &base))?;
        let code = approver.code().expose().to_owned();
        let ends = clock.now_ms().saturating_add(LIFE_MS);
        let step = Step::Approving(Box::new(approver));
        self.account_put(
            &base,
            Live {
                step,
                ends,
                own: None,
            },
        );
        Ok(SyncApproval::Code {
            code,
            left_ms: LIFE_MS,
        })
    }

    /// E17-S4, SYN-06.11 step 2: Add this Mac's steps, with the code taken
    /// from its slot.
    fn join_account(
        &self,
        address: &str,
        code: &SecretString,
    ) -> Result<SyncApproval, SyncMessage> {
        // SYN-03.2: the device store connected before the keys are read.
        self.sync_start();
        let base = base_of(address)?;
        let mut own = self.account_opening(&base)?;
        let (label, key, public_key) = self.account_key()?;
        let clock = self.account_clock();
        self.account_end(&base);
        Ok(match own.client.approval_claim(code, key, &*clock) {
            Ok(step) => {
                let joining = Joining {
                    step,
                    label,
                    public_key,
                };
                let ends = clock.now_ms().saturating_add(LIFE_MS);
                let step = Step::Claimed(Box::new(joining));
                let own = Some(own);
                self.account_put(&base, Live { step, ends, own });
                SyncApproval::Waiting { left_ms: LIFE_MS }
            }
            Err(f) => {
                // R3-7: a claim that does not work keeps no key.
                remove_key(&label, &public_key);
                ended(f, &base)
            }
        })
    }

    /// E17-S4, SYN-06.12's first half on a server this Mac added, with the
    /// kit taken from its slot.
    fn recover_account(
        &self,
        address: &str,
        text: &SecretString,
    ) -> Result<SyncApproval, SyncMessage> {
        // SYN-03.2: the device store connected before the keys are read.
        self.sync_start();
        let base = base_of(address)?;
        let kit = Kit::read(text).map_err(|f| refused_by(f, &base))?;
        let pin = self
            .sync_with(|i| i.state.server(&base).map(|s| s.pin))
            .ok_or_else(add_first)?;
        // SYN-06 T14: a kit that names another server or certificate is
        // refused before any request is sent.
        if kit.address() != base || !ct_eq(&kit.pin(), &pin) {
            return Err(other_server(&kit));
        }
        let own = self.account_opening(&base)?;
        self.recover_on(&base, kit, own)
    }

    /// R2-6, SYN-06.12: the kit's own path. A Mac that pins the kit's server
    /// keeps its pin (T14: another fingerprint is refused before any
    /// request); else N pins the server by the kit's fingerprint (the kit is
    /// the user's own record), and adds it only when the restore works.
    fn kit_first(&self, base: &str, kit: Kit) -> Result<SyncApproval, SyncMessage> {
        if let Some(pin) = self.sync_with(|i| i.state.server(base).map(|s| s.pin)) {
            if !ct_eq(&kit.pin(), &pin) {
                return Err(other_server(&kit));
            }
            let own = self.account_opening(base)?;
            return self.recover_on(base, kit, own);
        }
        let pin = kit.pin();
        let client = Client::new(base, pin).map_err(|f| said(AccountFail::Net(f), base))?;
        let own = Own {
            client: Box::new(client),
            pin,
            old: None,
            stopped: false,
        };
        self.recover_on(base, kit, own)
    }

    /// E17-S4, SYN-06.11 step 6, SYN-06.12's second half: the account
    /// unlock's steps.
    fn finish_account(
        &self,
        address: &str,
        typed: &AccountTyped,
    ) -> Result<SyncApproval, SyncMessage> {
        // R2-5: fewer than 8 characters are refused before anything is sent.
        let password = typed
            .account_password(false)
            .map_err(|e| typed_refusal(&e))?;
        // SYN-03.2: the device store connected before the keys are read.
        self.sync_start();
        let base = base_of(address)?;
        let live = self
            .account_take(&base)
            .ok_or_else(|| said(AccountFail::CodeFailed, &base))?;
        if !matches!(live.step, Step::NSealed(_) | Step::Recovered(_)) {
            self.account_put(&base, live);
            return Err(card(
                "MSG-ACCOUNT-COMPARE-FIRST",
                "Compare the codes first.",
            ));
        }
        let Live { step, ends, own } = live;
        // The new Mac's steps run on a client of their own (R3-7).
        let Some(mut own) = own else {
            return Err(said(AccountFail::CodeFailed, &base));
        };
        match finish_step(step, &mut own.client, &password, &DropStore(self)) {
            Ok(account) => {
                self.account_keep(&base, account, own)?;
                Ok(SyncApproval::Done)
            }
            Err((AccountFail::RestoreFailed, step)) => {
                let own = Some(own);
                self.account_put(&base, Live { step, ends, own });
                Err(refused_by(AccountFail::RestoreFailed, &base))
            }
            Err((f, step)) => {
                end(step, &mut own.client);
                Ok(ended(f, &base))
            }
        }
    }
}

/// Ends the request at `step` on the server: Codes differ, Escape, Cancel,
/// closing the sheet and a failure all come here. R3-7: the new Mac's device
/// key goes with it; a kit's sign-in is a device of the account already, so
/// that device is revoked first (SYN-04.8), and a revoke that fails keeps
/// the key.
fn end(step: Step, c: &mut Client) {
    let key = match step {
        Step::Approving(a) => {
            a.cancel(c);
            None
        }
        Step::ECompare(e) => {
            e.codes_differ(c);
            None
        }
        Step::Claimed(j) => {
            let j = *j;
            j.step.cancel(c);
            Some((j.label, j.public_key))
        }
        Step::NCompare(j) => {
            let j = *j;
            j.step.codes_differ(c);
            Some((j.label, j.public_key))
        }
        // ponytail: N after its own Codes match holds no handle that ends the
        // request; it ends at its 15 minutes and its pending device with it
        // (SYN-04.8), which the device list never shows.
        Step::NMatched(j) => Some((j.label, j.public_key)),
        Step::NSealed(j) => Some((j.label, j.public_key)),
        Step::Recovered(j) => {
            let gone = c.revoke(&j.step.2);
            matches!(gone, Ok(Revoked::Done | Revoked::NotFound)).then_some((j.label, j.public_key))
        }
    };
    if let Some((label, public_key)) = key {
        remove_key(&label, &public_key);
    }
}

/// One look at the request at `step` on the client `c` (SYN-06.11 steps 3
/// to 6): the step to keep, if any, and what the sheet shows.
fn poll_step(
    step: Step,
    c: &mut Client,
    clock: &dyn Clock,
    left_ms: u64,
    base: &str,
) -> (Option<Step>, SyncApproval) {
    let waiting_on_user = matches!(step, Step::ECompare(_) | Step::NCompare(_));
    if waiting_on_user && left_ms == 0 {
        // SYN-06.11: 15 minutes end it on both Macs.
        end(step, c);
        return (None, code_failed(base));
    }
    match step {
        Step::Approving(a) => match a.poll(c, clock) {
            Ok(Polled::Waiting(a)) => (
                Some(Step::Approving(Box::new(a))),
                SyncApproval::Waiting { left_ms },
            ),
            Ok(Polled::Ready(e)) => {
                let code = e.code();
                (
                    Some(Step::ECompare(Box::new(e))),
                    SyncApproval::Compare { code, left_ms },
                )
            }
            Err(f) => (None, ended(f, base)),
        },
        Step::ECompare(e) => {
            let code = e.code();
            (
                Some(Step::ECompare(e)),
                SyncApproval::Compare { code, left_ms },
            )
        }
        Step::Claimed(j) => {
            let j = *j;
            match j.step.poll(c, clock) {
                Ok(Polled::Waiting(w)) => (
                    Some(Step::Claimed(Box::new(Joining {
                        step: w,
                        label: j.label,
                        public_key: j.public_key,
                    }))),
                    SyncApproval::Waiting { left_ms },
                ),
                Ok(Polled::Ready(n)) => {
                    let code = n.code();
                    let joining = Joining {
                        step: n,
                        label: j.label,
                        public_key: j.public_key,
                    };
                    (
                        Some(Step::NCompare(Box::new(joining))),
                        SyncApproval::Compare { code, left_ms },
                    )
                }
                Err(f) => {
                    // R3-7: the request ended; its key goes.
                    remove_key(&j.label, &j.public_key);
                    (None, ended(f, base))
                }
            }
        }
        Step::NCompare(j) => {
            let code = j.step.code();
            (
                Some(Step::NCompare(j)),
                SyncApproval::Compare { code, left_ms },
            )
        }
        Step::NMatched(j) => {
            let j = *j;
            match j.step.poll(c, clock) {
                Ok(Polled::Waiting(w)) => (
                    Some(Step::NMatched(Box::new(Joining {
                        step: w,
                        label: j.label,
                        public_key: j.public_key,
                    }))),
                    SyncApproval::Waiting { left_ms },
                ),
                Ok(Polled::Ready(sealed)) => {
                    let joining = Joining {
                        step: sealed,
                        label: j.label,
                        public_key: j.public_key,
                    };
                    (
                        Some(Step::NSealed(Box::new(joining))),
                        SyncApproval::Password,
                    )
                }
                Err(f) => {
                    // R3-7: the request ended; its key goes.
                    remove_key(&j.label, &j.public_key);
                    (None, ended(f, base))
                }
            }
        }
        step @ (Step::NSealed(_) | Step::Recovered(_)) => (Some(step), SyncApproval::Password),
    }
}

/// The user's choice at `step` on the client `c` (SYN-05.5): the step to
/// keep, if any, and what the sheet shows.
fn answer_step(
    step: Step,
    c: &mut Client,
    clock: &dyn Clock,
    left_ms: u64,
    codes_match: bool,
    base: &str,
) -> (Option<Step>, SyncApproval) {
    match step {
        // R2-4: the 15 minutes are EMatched::seal's own guard, on this clock.
        Step::ECompare(e) if codes_match => match e.codes_match().seal(c, clock) {
            Ok(()) => (None, SyncApproval::Done),
            Err(f) => (None, ended(f, base)),
        },
        Step::NCompare(j) if codes_match && left_ms > 0 => {
            let j = *j;
            let joining = Joining {
                step: j.step.codes_match(),
                label: j.label,
                public_key: j.public_key,
            };
            (
                Some(Step::NMatched(Box::new(joining))),
                SyncApproval::Waiting { left_ms },
            )
        }
        step @ (Step::ECompare(_) | Step::NCompare(_)) => {
            end(step, c);
            (None, code_failed(base))
        }
        // No compare is shown: the choice changes nothing.
        step => (Some(step), SyncApproval::Waiting { left_ms }),
    }
}

/// The account unlock at `step` on the client `c`: the new account entry,
/// or the failure with the step to keep for another try.
fn finish_step(
    step: Step,
    c: &mut Client,
    password: &SecretString,
    keep: &dyn Keep,
) -> Result<Account, (AccountFail, Step)> {
    match step {
        Step::NSealed(mut j) => match j.step.finish(c, password, keep) {
            Ok(()) => Ok(Account {
                account: j.step.account_id(),
                device: j.step.device_id(),
                label: j.label,
                public_key: j.public_key,
                kit_due: false,
            }),
            Err(f) => Err((f, Step::NSealed(j))),
        },
        Step::Recovered(j) => match c.restore(&j.step.0, password, keep) {
            Ok(()) => Ok(Account {
                account: j.step.1,
                device: j.step.2,
                label: j.label,
                public_key: j.public_key,
                kit_due: false,
            }),
            Err(f) => Err((f, Step::Recovered(j))),
        },
        // `finish_account` passes only these two steps.
        step => Err((AccountFail::CodeFailed, step)),
    }
}

#[uniffi::export]
impl Session {
    /// E17-S4 (Settings › Sync): this Mac's account on the server at
    /// `address`; `None` when the server is not added. Reads the device
    /// store once per launch, through the server's client: call it off the
    /// main thread.
    pub fn sync_account(&self, address: String) -> Option<SyncAccount> {
        // SYN-03.2: the device store connected before the keys are read.
        self.sync_start();
        let base = base_of(&address).ok()?;
        let entry = self.sync_with(|i| i.state.server(&base).cloned())?;
        let (has_keys, stopped) = match &entry.account {
            Some(_) => self.sync_client(&base).map_or((false, false), |c| {
                let c = c.lock().unwrap_or_else(PoisonError::into_inner);
                (c.account_id().is_some(), c.stopped())
            }),
            None => (false, false),
        };
        let kept_files = match &entry.account {
            Some(_) => Vec::new(),
            None => self.sync_with(|i| {
                i.state
                    .parts
                    .iter()
                    .filter(|p| {
                        p.label
                            .strip_prefix(base.as_str())
                            .and_then(|rest| rest.strip_prefix(' '))
                            .is_some_and(|id| VaultId::parse(id).is_some())
                    })
                    .map(|p| p.file.clone())
                    .collect()
            }),
        };
        Some(SyncAccount {
            fingerprint: client::printed(&entry.pin),
            kit_due: entry.account.as_ref().is_some_and(|a| a.kit_due),
            account_id: entry.account.map(|a| a.account.to_string()),
            address: base,
            has_keys,
            stopped,
            kept_files,
        })
    }

    /// E17-S4, SYN-04.2, SYN-06.1 to SYN-06.8: Create an account on the
    /// server at `address` with the account password the user typed in
    /// `typed` (read here, in Rust; Swift keeps no copy, LD-546). This Mac's
    /// device is signed up first unless an earlier try did, its account
    /// entry saved with the kit due (R3-1); the account's secrets go into
    /// the device store. Gives the Recovery Kit (LD-220), again for the
    /// account password while it is due, until
    /// [`Session::sync_kit_done`]. Runs Argon2id: call it off the main
    /// thread. Refused (R2-5, each with its card's id) for fewer than 8
    /// characters or a repeat that differs, before anything is sent; when
    /// the server is not added; when the account is stopped, due or not,
    /// before anything is sent (`MSG-ACCOUNT-KEYS-CHANGED`, R5-1); when
    /// this Mac holds the account's keys and the kit is not due
    /// (`MSG-ACCOUNT-ALREADY`); with
    /// `MSG-ACCOUNT-OTHER-PASSWORD` (the kit stays due),
    /// `MSG-ACCOUNT-KEYS-CHANGED` or a network failure's card.
    pub fn sync_create_account(
        &self,
        address: String,
        typed: std::sync::Arc<AccountTyped>,
    ) -> SyncCreated {
        match self.create_account(&address, &typed) {
            Ok(kit) => SyncCreated::Kit { kit },
            Err(message) => SyncCreated::Refused { message },
        }
    }

    /// E17-S4 R3-1, SYN-06.7: Done on the Recovery Kit. This Mac's account
    /// entry on the server at `address` is no longer due, saved; from then
    /// on Create Account is refused there (`MSG-ACCOUNT-ALREADY`) and no
    /// route gives the kit again. Closing the sheet, a lock and a quit leave
    /// it due.
    ///
    /// # Errors
    /// `Refused` for an address that does not read, or when the state does
    /// not reach the disk: the kit stays due.
    pub fn sync_kit_done(&self, address: String) -> Result<(), LarsalError> {
        let base = base_of(&address).map_err(|m| refused(m.text))?;
        self.kit_mark(&base, false)
    }

    /// E17-S4, SYN-06.11 step 1 on the Mac that approves: Add a Mac. Draws
    /// the approval code and starts the request (15 minutes); an older
    /// request of this server ends first. Gives the code, the one time it
    /// leaves Rust (LD-220), for `MSG-ACCOUNT-ADD-MAC`. `Refused` (R2-5)
    /// when this Mac holds no account keys there, the account is stopped
    /// (`MSG-ACCOUNT-KEYS-CHANGED`), it is signed out
    /// (`MSG-SYNC-SIGNED-OUT`), or the request is not made.
    pub fn sync_add_mac(&self, address: String) -> SyncApproval {
        self.add_mac(&address).unwrap_or_else(refusal)
    }

    /// E17-S4, SYN-06.11 step 2 on the new Mac: Add this Mac to your account
    /// with the code typed in `typed`'s code slot (R2-3: taken from it here,
    /// never kept or returned), for a new device key. On a Mac whose account
    /// there is stopped or holds no keys (R2-1), this is the restore that
    /// lifts the stop: it runs apart until it works. `Refused` (R2-5) when
    /// the server is not added, this Mac holds the account's keys there, or
    /// the key is not made. A code that does not work is `Ended` with
    /// `MSG-CODE-FAILED`.
    pub fn sync_join_account(
        &self,
        address: String,
        typed: std::sync::Arc<AccountTyped>,
    ) -> SyncApproval {
        let code = typed.take_slot(AccountSlot::Code);
        self.join_account(&address, &code).unwrap_or_else(refusal)
    }

    /// E17-S4, SYN-06.12's first half: Use your Recovery Kit on a server
    /// this Mac added. Reads the kit typed in `typed`'s kit slot (R2-3:
    /// taken from it here, never kept or returned) and signs in with it for
    /// a new device key; the account password finishes it
    /// ([`Session::sync_finish_account`]). On a Mac whose account there is
    /// stopped or holds no keys (R2-1), this is the restore that lifts the
    /// stop. `Refused` (R2-5) with `MSG-ACCOUNT-RESTORE-FAILED` for a kit
    /// that does not read or that the server refuses; before any request,
    /// when the kit names another server or certificate (SYN-06 T14); when
    /// the server is not added or this Mac holds the account's keys there.
    pub fn sync_recover_account(
        &self,
        address: String,
        typed: std::sync::Arc<AccountTyped>,
    ) -> SyncApproval {
        let text = typed.take_slot(AccountSlot::Kit);
        self.recover_account(&address, &text)
            .unwrap_or_else(refusal)
    }

    /// E17-S4 (R2-6), SYN-06.12: Use your Recovery Kit from Add a Server.
    /// Reads the kit typed in `typed`'s kit slot (taken from it here) and
    /// its Server and Fingerprint lines: on a server this Mac added, as
    /// [`Session::sync_recover_account`] (another fingerprint is refused
    /// before any request); else the server is pinned by the kit's
    /// fingerprint, and added only when the account unlock works. A server
    /// that shows another certificate gives `MSG-SYNC-CERT-CHANGED`.
    pub fn sync_recover_by_kit(&self, typed: std::sync::Arc<AccountTyped>) -> SyncKitStart {
        let text = typed.take_slot(AccountSlot::Kit);
        // SYN-03.2: the device store connected before the keys are read.
        self.sync_start();
        let kit = match Kit::read(&text) {
            Ok(kit) => kit,
            Err(f) => {
                return SyncKitStart {
                    address: String::new(),
                    shown: refusal(refused_by(f, "")),
                };
            }
        };
        let address = kit.address().to_owned();
        let shown = self.kit_first(&address, kit).unwrap_or_else(refusal);
        SyncKitStart { address, shown }
    }

    /// E17-S4: one look at the request of the server at `address`
    /// (SYN-06.11 steps 3 to 6). Call it about once a second, off the main
    /// thread, while its sheet is open.
    pub fn sync_approval_poll(&self, address: String) -> SyncApproval {
        let Ok(base) = base_of(&address) else {
            return code_failed(&address);
        };
        let Some(live) = self.account_take(&base) else {
            return code_failed(&base);
        };
        let clock = self.account_clock();
        let left_ms = live.ends.saturating_sub(clock.now_ms());
        let Live {
            step,
            ends,
            mut own,
        } = live;
        let Some((next, shown)) = self.on_client(&base, &mut own, |c| {
            poll_step(step, c, &*clock, left_ms, &base)
        }) else {
            return code_failed(&base);
        };
        if let Some(step) = next {
            self.account_put(&base, Live { step, ends, own });
        }
        shown
    }

    /// E17-S4, SYN-05.5: the user's choice on the compare sheet of the
    /// server at `address`: Codes match (`codes_match`) or Codes differ.
    /// Only here does a side act on the other's keys: E seals `S_acct` and
    /// signs N's device after its own Codes match; N opens the seal only
    /// after its own. Codes differ ends the request on both Macs. Off the
    /// main thread.
    pub fn sync_approval_answer(&self, address: String, codes_match: bool) -> SyncApproval {
        let Ok(base) = base_of(&address) else {
            return code_failed(&address);
        };
        let Some(live) = self.account_take(&base) else {
            return code_failed(&base);
        };
        let clock = self.account_clock();
        let left_ms = live.ends.saturating_sub(clock.now_ms());
        let Live {
            step,
            ends,
            mut own,
        } = live;
        let shared = own.is_none();
        let Some((next, shown)) = self.on_client(&base, &mut own, |c| {
            answer_step(step, c, &*clock, left_ms, codes_match, &base)
        }) else {
            return code_failed(&base);
        };
        if let Some(step) = next {
            self.account_put(&base, Live { step, ends, own });
        } else if shared && let Ok(client) = self.sync_client(&base) {
            self.sync_drop_if_told(&base, &client);
        }
        shown
    }

    /// E17-S4, SYN-05.5: Cancel, Escape or closing a request's sheet: the
    /// request of the server at `address` ends on both Macs, with nothing
    /// sealed, signed or registered, and the new Mac's key goes (R3-7);
    /// nothing happens when no request is open (R3-3).
    pub fn sync_approval_cancel(&self, address: String) {
        if let Ok(base) = base_of(&address) {
            self.account_end(&base);
        }
    }

    /// E17-S4, SYN-06.11 step 6, SYN-06.12's second half: the account unlock
    /// on the new Mac with the account password the user typed in `typed`
    /// (read here, in Rust; Swift keeps no copy, LD-546). Opens the account
    /// blob on this Mac and only then keeps the secrets (SYN-06.8) and this
    /// Mac's account entry; a restore (R2-1, R2-6) becomes the server's
    /// client then, which lifts a stop. Runs Argon2id: off the main thread.
    /// `Refused` (R2-5) for fewer than 8 characters, before anything is
    /// sent; with `MSG-ACCOUNT-RESTORE-FAILED` for a wrong password or kit:
    /// the request stays, for another try. Any other failure is `Ended`.
    pub fn sync_finish_account(
        &self,
        address: String,
        typed: std::sync::Arc<AccountTyped>,
    ) -> SyncApproval {
        self.finish_account(&address, &typed)
            .unwrap_or_else(refusal)
    }

    /// E17-S4, SYN-04.8: the Macs of this Mac's account on the server at
    /// `address`, this Mac's marked. Off the main thread.
    ///
    /// # Errors
    /// `Refused` with the failure's words; a revoked Mac drops its account
    /// data for that server (SYN-04.9).
    pub fn sync_devices(&self, address: String) -> Result<Vec<SyncDevice>, LarsalError> {
        let base = base_of(&address).map_err(|m| refused(m.text))?;
        let client = self.sync_client(&base)?;
        let got = client
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .devices();
        self.sync_drop_if_told(&base, &client);
        Ok(got
            .map_err(|f| failure(f, &base))?
            .into_iter()
            .map(|(d, _)| SyncDevice {
                device_id: d.device_id.to_string(),
                name: d.name,
                added: d.added,
                last_seen: d.last_seen,
                this_device: d.this_device,
            })
            .collect())
    }

    /// E17-S4, SYN-04.8: Remove… revokes the Mac `device_id` (32 hex
    /// digits) of the account on the server at `address`: its sessions go,
    /// and it signs in again only after an approval. This Mac's own device
    /// drops this Mac's account data for that server (SYN-04.9). Off the
    /// main thread.
    ///
    /// # Errors
    /// `Refused` for an id that does not read, the account's last Mac, or
    /// the failure's words.
    pub fn sync_revoke(&self, address: String, device_id: String) -> Result<(), LarsalError> {
        let base = base_of(&address).map_err(|m| refused(m.text))?;
        let id = DeviceId::parse(&device_id)
            .ok_or_else(|| refused("This is not a Mac of this account."))?;
        let client = self.sync_client(&base)?;
        let got = client
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .revoke(&id);
        self.sync_drop_if_told(&base, &client);
        match got.map_err(|f| failure(f, &base))? {
            Revoked::Done | Revoked::NotFound => Ok(()),
            Revoked::Last => Err(refused(
                "This is the last Mac of your account, so it stays.",
            )),
        }
    }

    /// E17-S4, SYN-04.9: Sign Out Everywhere… on the server at `address`:
    /// every other Mac is signed out and removed from the account, and this
    /// Mac signs in again. Off the main thread.
    ///
    /// # Errors
    /// `Refused` with the failure's words.
    pub fn sync_sign_out_everywhere(&self, address: String) -> Result<(), LarsalError> {
        let base = base_of(&address).map_err(|m| refused(m.text))?;
        let client = self.sync_client(&base)?;
        let got = client
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sign_out_everywhere();
        self.sync_drop_if_told(&base, &client);
        got.map_err(|f| failure(f, &base))
    }

    /// E17-S4, SYN-04.9 with SYN-03.12: after this Mac's account data for a
    /// server was dropped, saves the key-file part this Mac keeps for the
    /// file `file` as a key file at `path` from the save panel: FMT-18.20's
    /// XML 2.0 layout, mode 0400, never over a file (FMT-18.22), read back
    /// (FMT-18.23).
    ///
    /// # Errors
    /// `TooLong`; `Refused` when no part is kept for `file` or it does not
    /// read.
    pub fn sync_save_kept_part(&self, file: String, path: String) -> Result<Outcome, LarsalError> {
        // SYN-03.2: the device store connected before the keys are read.
        self.sync_start();
        if path.len() > 4096 {
            return Err(LarsalError::TooLong);
        }
        let label = self
            .sync_with(|i| {
                i.state
                    .parts
                    .iter()
                    .find(|p| p.file == file)
                    .map(|p| p.label.clone())
            })
            .ok_or_else(|| refused("No key-file part is kept for this file."))?;
        let part = self
            .part_get(&label)
            .and_then(|p| part_key(&p))
            .ok_or_else(|| refused("The key part could not be read."))?;
        let bytes: &[u8; 32] = part
            .key()
            .expose()
            .try_into()
            .map_err(|_| refused("The key part could not be read."))?;
        Ok(
            match wizard::write_key_file(Path::new(&path), Some(bytes)) {
                Ok((written, _)) if ct_eq(written.key().expose(), part.key().expose()) => {
                    Outcome::Done
                }
                Ok(_) => {
                    let _ = std::fs::remove_file(&path);
                    wizard::refused("M07-25", "The key file did not read back the same.")
                }
                Err(outcome) => outcome,
            },
        )
    }
}

/// The account requests of a session, by server (sync.rs's `Inner`).
type Requests = BTreeMap<String, Live>;
