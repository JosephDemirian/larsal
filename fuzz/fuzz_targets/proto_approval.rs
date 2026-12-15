//! Fuzz target `proto_approval` (E17-S3, the lead's ruling (10)(d); SYN-01.15,
//! SYN-04, SYN-06.11, AT-L09): larsal-proto's account and approval readers
//! on arbitrary bytes, as a hostile client or server gives them: the
//! records of account.rs (the account keys, the recovery challenge request,
//! the recovery sign-in and its reply) and of approval.rs (every approval
//! and compare record and the request's state), the key lists `K_C` and
//! `K_R`, the `Authorization: Approval` reader on field lines (the input
//! split at newlines), the approval code and base32 readers, and the device
//! list of SYN-04.8. Must never panic or hang. Each record that reads is
//! written back and reads back the same; a code or a key list that reads is
//! written back to the same bytes.
#![no_main]

use larsal_proto::account::{AccountKeys, Recovered, RecoveryChallengeRequest, RecoverySignIn};
use larsal_proto::approval::{
    self, ApprovalClaim, ApprovalClaimed, ApprovalCreate, ApprovalSeal, ApprovalStart,
    ApprovalState, CODE_BYTES, CompareCommit, CompareKeys, KEYS_C, KEYS_R,
};
use larsal_proto::base32;
use larsal_proto::messages::{AccountId, Verdict, device_list, read_device_list};
use libfuzzer_sys::fuzz_target;

/// A record that reads reads back the same once written.
macro_rules! round_trip {
    ($data:expr, $($kind:ty),+) => {$(
        if let Ok(r) = <$kind>::read($data) {
            assert_eq!(<$kind>::read(&r.to_json()), Ok(r));
        }
    )+};
}

fuzz_target!(|data: &[u8]| {
    round_trip!(
        data,
        AccountKeys,
        RecoveryChallengeRequest,
        RecoverySignIn,
        ApprovalCreate,
        ApprovalStart,
        ApprovalClaim,
        ApprovalClaimed,
        CompareCommit,
        ApprovalSeal,
        ApprovalState
    );
    for len in [KEYS_C, KEYS_R] {
        if let Ok(r) = CompareKeys::read(data, len) {
            assert_eq!(CompareKeys::read(&r.to_json(), len), Ok(r));
        }
    }
    if let Ok(r) = Recovered::read(data) {
        let again = Recovered::read(&r.to_json()).unwrap();
        assert_eq!(again.device_id, r.device_id);
        assert_eq!(again.session.token.expose(), r.session.token.expose());
        assert_eq!(
            (again.session.idle_seconds, again.session.expires),
            (r.session.idle_seconds, r.session.expires)
        );
    }
    if let Some((device, xwing)) = approval::split_keys_c(data) {
        assert_eq!(approval::keys_c(&device, &xwing).unwrap(), data);
    }
    if let Some((identity, device)) = approval::split_keys_r(data) {
        assert_eq!(approval::keys_r(&identity, &device).unwrap(), data);
    }
    if let Ok(items) = read_device_list(data) {
        for item in &items {
            // E20-S7: no signature here is this identity key's.
            let verdict = item.verdict(&AccountId::from_bytes([2; 16]), &[7; 1984]);
            assert_ne!(verdict, Verdict::SignedBrowser);
        }
        assert_eq!(read_device_list(&device_list(&items)), Ok(items));
    }

    // The field lines of `Authorization`: one per newline.
    let lines: Vec<&[u8]> = data.split(|b| *b == b'\n').collect();
    if let Some(code) = approval::approval(&lines) {
        assert_eq!(lines.len(), 1, "exactly one line");
        let header = approval::authorization(&code);
        let again = approval::approval(&[header.expose().as_bytes()]).unwrap();
        assert_eq!(again.expose(), code.expose());
    }
    let text = String::from_utf8_lossy(data);
    if let Some(code) = approval::read_code(&text) {
        assert_eq!(code.expose().len(), CODE_BYTES);
        let shown = approval::code_shown(&code);
        assert_eq!(
            approval::read_code(shown.expose()).unwrap().expose(),
            code.expose()
        );
    }
    // base32 with a length from the first byte, on the text after it.
    if let Some((first, rest)) = data.split_first() {
        let len = usize::from(*first % 64);
        let text = String::from_utf8_lossy(rest);
        if let Some(bytes) = base32::read(&text, len) {
            assert_eq!(bytes.expose().len(), len);
            for grouped in [false, true] {
                let again = base32::read(base32::encode(bytes.expose(), grouped).expose(), len);
                assert_eq!(again.unwrap().expose(), bytes.expose());
            }
        }
    }
});
