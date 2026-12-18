// E17-S4: the account password's fields, in Rust from the first keystroke
// (SYN-06.2; the wizard's pattern, APP-07.11, LD-546). This file is in
// sync.rs's scope in a build with sync and in sync_off.rs's without, so its
// items are defined once and are the same in every build. Paths are written
// in full: the two scopes import different names.

/// SYN-06.2's floor, larsal-sync's `MIN_PASSWORD` (a test compares them).
const ACCOUNT_MIN: usize = 8;

/// SYN-06.2's floor, in the sign-up frame's words.
const SHORT: &str = "At least 8 characters.";

/// M07-20's words, for a repeat that differs (APP-07.11's pair).
const DIFFERENT: &str = "The two passwords are different.";

/// E17-S4 (R2-3): a field of the new Mac's account sheet whose text stays in
/// Rust (LD-546, LD-220): Swift keeps only whether it is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AccountSlot {
    /// Add this Mac: the approval code from the other Mac (SYN-06.11 step 2).
    Code,
    /// Use your Recovery Kit: the kit's six lines (SYN-06.12).
    Kit,
}

/// E17-S4: the sign-up form's meter and checks (SYN-06.2, FEA-05), from the
/// fields' text in [`AccountTyped`]; no text comes back.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncPasswordCheck {
    /// The meter (FEA-05.7); `None` while the field is empty.
    pub rating: Option<crate::views::Rating>,
    /// At least 8 characters (SYN-06.2).
    pub long_enough: bool,
    /// The repeat is the same text, compared in constant time.
    pub matches: bool,
}

/// E17-S4: what the user types in the account password fields (the
/// sign-up's two, SYN-06.2; the account unlock's one, SYN-06.11 step 6,
/// SYN-06.12) and, on the new Mac, the approval code and the Recovery Kit
/// ([`AccountSlot`], R2-3), here from the first keystroke: Swift keeps no
/// copy (the wizard's pattern, APP-07.11; LD-546). Wiped when set again,
/// taken by the call that uses it, cleared or dropped.
#[derive(Default, uniffi::Object)]
pub struct AccountTyped {
    pair: std::sync::Mutex<crate::wizard::Pair>,
    slots: std::sync::Mutex<[Option<larsal_crypto::secret::SecretString>; 2]>,
}

#[uniffi::export]
impl AccountTyped {
    /// Empty fields.
    #[uniffi::constructor]
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::default())
    }

    /// The account password field's whole text after a keystroke; the meter
    /// and the checks come back.
    ///
    /// # Errors
    /// `TooLong` for a text over 64 KiB.
    pub fn set_password(&self, text: String) -> Result<SyncPasswordCheck, LarsalError> {
        let mut pair = self.held();
        pair.set_password(text)?;
        Ok(account_check(&pair))
    }

    /// The repeat field's whole text after a keystroke.
    ///
    /// # Errors
    /// `TooLong` for a text over 64 KiB.
    pub fn set_repeat(&self, text: String) -> Result<SyncPasswordCheck, LarsalError> {
        let mut pair = self.held();
        pair.set_repeat(text)?;
        Ok(account_check(&pair))
    }

    /// Show (APP-07.11): the account password field's text, the one value
    /// the user asked for (LD-220).
    #[must_use]
    pub fn password(&self) -> String {
        self.held().shown(false)
    }

    /// FEA-02.17: a value made with the generator's saved options fills both
    /// fields; returned to be shown, the one value the user asked for.
    ///
    /// # Errors
    /// `Refused` when the generator's options make no value.
    pub fn generate(&self, session: std::sync::Arc<Session>) -> Result<String, LarsalError> {
        let options = session.generator_options(None);
        let (value, _) = crate::generator::make(&options).map_err(LarsalError::Refused)?;
        let mut pair = self.held();
        pair.set_password(value.expose().to_owned())?;
        pair.set_repeat(value.expose().to_owned())?;
        Ok(value.expose().to_owned())
    }

    /// R2-3: the code or kit field's whole text after a change; true when
    /// it is not empty. The text before it is wiped. R5-3: a text over
    /// 64 KiB is as empty, and wiped, as the password pair refuses it.
    pub fn set_slot(&self, slot: AccountSlot, text: String) -> bool {
        let text = larsal_crypto::secret::SecretString::new(text);
        let kept = (!text.is_empty() && text.len() <= crate::session::MAX_TEXT).then_some(text);
        let filled = kept.is_some();
        self.slots_held()[slot as usize] = kept;
        filled
    }

    /// R2-3: whether the slot holds text (the tests of the sheet's wipes).
    #[must_use]
    pub fn filled(&self, slot: AccountSlot) -> bool {
        self.slots_held()[slot as usize].is_some()
    }

    /// Every field and slot goes (Continue, Cancel, a closed sheet, a lock,
    /// a quit).
    pub fn clear(&self) {
        *self.held() = crate::wizard::Pair::default();
        *self.slots_held() = Default::default();
    }
}

impl AccountTyped {
    fn held(&self) -> std::sync::MutexGuard<'_, crate::wizard::Pair> {
        self.pair
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn slots_held(
        &self,
    ) -> std::sync::MutexGuard<'_, [Option<larsal_crypto::secret::SecretString>; 2]> {
        self.slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// R2-3: the slot's text, taken out at Continue: the slot is empty after.
    #[cfg_attr(not(feature = "sync"), allow(dead_code))]
    fn take_slot(&self, slot: AccountSlot) -> larsal_crypto::secret::SecretString {
        self.slots_held()[slot as usize]
            .take()
            .unwrap_or_else(|| larsal_crypto::secret::SecretString::new(String::new()))
    }

    /// The account password, copied into a new wiping buffer, when the
    /// fields pass SYN-06.2's floor; `want_repeat` also asks the repeat to
    /// be the same (the sign-up; the account unlock has no repeat).
    #[cfg_attr(not(feature = "sync"), allow(dead_code))]
    fn account_password(
        &self,
        want_repeat: bool,
    ) -> Result<larsal_crypto::secret::SecretString, LarsalError> {
        let pair = self.held();
        let typed = larsal_crypto::secret::SecretString::new(pair.shown(false));
        if typed.expose().chars().count() < ACCOUNT_MIN {
            return Err(LarsalError::Refused(SHORT.to_owned()));
        }
        if want_repeat && !pair.matches() {
            return Err(LarsalError::Refused(DIFFERENT.to_owned()));
        }
        Ok(typed)
    }
}

/// The meter and the two checks of the fields in `pair`.
fn account_check(pair: &crate::wizard::Pair) -> SyncPasswordCheck {
    let typed = larsal_crypto::secret::SecretString::new(pair.shown(false));
    SyncPasswordCheck {
        rating: crate::wizard::rate_master(typed.expose()),
        long_enough: typed.expose().chars().count() >= ACCOUNT_MIN,
        matches: !typed.is_empty() && pair.matches(),
    }
}
