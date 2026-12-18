//! E17-S3 (SYN-04.9 with SYN-06.8 and SYN-03.3; the lead's ruling (4)):
//! this Mac drops its cached account data for one server, when
//! [`Server::must_drop`](crate::client::Server::must_drop) says so.
//!
//! What goes, for that server only: the device key, the account's secrets
//! (`S_acct`, the identity and receiving keys: the device store item
//! `<address> account <account_id>`), the account's stop
//! (`… stopped`), the state's account entry (the account and device ids,
//! the device key's label and public key) and every link of that server.
//! What stays: every local vault file, byte for byte (nothing here opens
//! one), every key-file part and its pointer, the server's address and
//! pin, and every retired-key record. [`begin`] gives the pointers of the
//! files whose part stays, for Save as key file.
//!
//! E18-S3: of a shared vault everything stays too: its file, its keys, its
//! link and the account blob copies. It is signed out until this Mac is in
//! the account again ([`Unlock::SignedOut`](crate::share::Unlock)). Its keys
//! are never offered as a key file: one alone opens the file, past the
//! account password (SHR-01.8).
//!
//! Order (a kill between any two steps leaves nothing behind after the next
//! start's [`finish`]): [`begin`] takes the account entry and the links out
//! of the state and records what to remove ([`Dropping`]); [`finish`]
//! writes that state (atomic), removes the items by exact label, never by
//! prefix, then writes the state without the record. Every start, and every
//! request to a server, runs [`finish`] first.

use crate::account::{Keep, secrets_label, stop_label};
use crate::state::{Dropping, Part, State, part_label};

/// Takes this Mac's account data for the server at `address` out of
/// `state`: its account entry and every link of that server; records what
/// the device store still holds for it ([`State::dropping`]). The server's
/// address and pin, the parts and the retired keys stay. Gives the part
/// pointers of the files that were linked to that server: their key-file
/// parts stay, for Save as key file. Nothing is written here.
pub fn begin(state: &mut State, address: &str) -> Vec<Part> {
    let labels: Vec<String> = state
        .links
        .iter()
        .filter(|l| l.server == address)
        .map(|l| part_label(address, l.vault_id))
        .collect();
    let kept = state
        .parts
        .iter()
        .filter(|p| labels.contains(&p.label))
        .cloned()
        .collect();
    state.links.retain(|l| l.server != address);
    let account = state.server_mut(address).and_then(|s| s.account.take());
    if let Some(a) = account {
        state.dropping.push(Dropping {
            server: address.to_owned(),
            labels: vec![
                secrets_label(address, &a.account),
                stop_label(address, &a.account),
            ],
            key: Some((a.label, a.public_key)),
        });
    }
    kept
}

/// Finishes every drop `state` records, for every server: writes the state
/// with `save` (the account entries already gone), removes each recorded
/// item from `keep` and the device key with `remove_key` (its label and the
/// public key the state held), then writes the state without the record.
/// Stops at the first write or removal that fails, the record kept, so the
/// next call starts again: a removal of an item that is gone is no error.
/// True when nothing is left to drop.
pub fn finish(
    state: &mut State,
    save: &mut dyn FnMut(&State) -> bool,
    keep: &dyn Keep,
    remove_key: &dyn Fn(&str, &[u8; 65]) -> bool,
) -> bool {
    if state.dropping.is_empty() {
        return true;
    }
    if !save(state) {
        return false;
    }
    while let Some(d) = state.dropping.first().cloned() {
        if d.labels.iter().any(|label| keep.remove(label).is_err()) {
            return false;
        }
        if let Some((label, public)) = &d.key
            && !remove_key(label, public)
        {
            return false;
        }
        state.dropping.remove(0);
    }
    save(state)
}

#[cfg(test)]
mod tests;
