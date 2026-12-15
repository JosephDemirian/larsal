//! E20-S7: the compare's two roles and the seal's opening as both callers
//! run them (larsal-sync's approval tests run them through the server;
//! larsal-web's through vault.wasm). Demo keys only.

use super::*;
use crate::approval::{ctx, keys_c, keys_r, seal_info};
use larsal_crypto::pq;

const ACCOUNT: AccountId = AccountId::from_bytes([3; 16]);
const APPROVAL: Id = Id::from_bytes([4; 16]);

/// N's device key, N's one-request seed and `K_C`; E's identity key pair and
/// `K_R`.
struct Sides {
    device: [u8; DEVICE_KEY],
    seed: SecretBytes,
    xwing: Vec<u8>,
    keys_c: Vec<u8>,
    private: SecretBytes,
    identity: Vec<u8>,
    keys_r: Vec<u8>,
}

fn sides() -> Sides {
    let device = [0x22; DEVICE_KEY];
    let (seed, xwing) = pq::xwing_keypair().unwrap();
    let (private, identity) = pq::identity_keypair().unwrap();
    Sides {
        device,
        keys_c: keys_c(&device, &xwing).unwrap(),
        seed,
        xwing,
        keys_r: keys_r(&identity, &[0x33; DEVICE_KEY]).unwrap(),
        private,
        identity,
    }
}

/// SYN-05.1 to SYN-05.4: one code on both sides, each side's key list at the
/// other, and nothing of a value in `Debug`; another device key, one-request
/// key, identity key, nonce or request gives another code.
#[test]
fn syn05_both_roles_give_one_code_for_one_exchange() {
    let s = sides();
    let request = ctx(&ACCOUNT, &APPROVAL).unwrap();
    let c = Committer::new(request.clone(), s.keys_c.clone()).unwrap();
    assert_eq!(format!("{c:?}"), "[hidden]");
    let commit = c.commit().unwrap();
    assert_eq!(
        commit.as_slice(),
        wire::commitment(&request, &s.keys_c, c.nonce.expose())
            .unwrap()
            .expose()
    );
    let (r, to_c) = Responder::answer(request.clone(), s.keys_r.clone(), &commit).unwrap();
    assert_eq!(format!("{r:?}"), "[hidden]");
    let (to_r, at_c) = c.reveal(&to_c.keys, &to_c.nonce).unwrap();
    let at_r = r.check(&to_r.keys, &to_r.nonce).unwrap();
    assert_eq!(at_c.code(), at_r.code());
    assert_eq!(at_c.other_keys(), s.keys_r);
    assert_eq!(at_r.other_keys(), s.keys_c);

    let code = |ctx: &[u8], kr: &[u8], kc: &[u8], nr: &[u8], nc: &[u8]| {
        wire::shown(wire::code(ctx, kr, kc, nr, nc).unwrap())
    };
    let (nr, nc) = (to_c.nonce, to_r.nonce);
    assert_eq!(code(&request, &s.keys_r, &s.keys_c, &nr, &nc), at_c.code());
    // One in 1,000,000 pairs agree by chance: at most one of the five may.
    let other = sides();
    let changed = [
        code(
            &ctx(&ACCOUNT, &Id::from_bytes([5; 16])).unwrap(),
            &s.keys_r,
            &s.keys_c,
            &nr,
            &nc,
        ),
        code(&request, &other.keys_r, &s.keys_c, &nr, &nc),
        code(
            &request,
            &s.keys_r,
            &keys_c(&[0x23; DEVICE_KEY], &s.xwing).unwrap(),
            &nr,
            &nc,
        ),
        code(&request, &s.keys_r, &other.keys_c, &nr, &nc),
        code(&request, &s.keys_r, &s.keys_c, &[9; NONCE], &nc),
    ];
    let same = changed.iter().filter(|c| **c == at_c.code()).count();
    assert!(same <= 1, "{same} of 5 changed values give the same code");
}

/// SYN-05.3: a reveal that is not the committed one (a changed key list, a
/// changed nonce, another commitment) gives no code; nor does a `K_R` of
/// another length.
#[test]
fn syn05_3_only_the_committed_reveal_gives_a_code() {
    let s = sides();
    let run = |change: &dyn Fn(&mut [u8; 32], &mut CompareKeys)| {
        let c = Committer::new(b"ctx".to_vec(), s.keys_c.clone()).unwrap();
        let mut commit = c.commit().unwrap();
        let mut none = CompareKeys {
            keys: Vec::new(),
            nonce: [0; NONCE],
        };
        change(&mut commit, &mut none);
        let (r, to_c) = Responder::answer(b"ctx".to_vec(), s.keys_r.clone(), &commit).unwrap();
        let (mut to_r, _) = c.reveal(&to_c.keys, &to_c.nonce).unwrap();
        change(&mut [0; 32], &mut to_r);
        r.check(&to_r.keys, &to_r.nonce).is_some()
    };
    assert!(run(&|_, _| {}), "the control");
    assert!(!run(&|commit, _| commit[31] ^= 1));
    assert!(!run(&|_, m| m.nonce[0] ^= 1));
    assert!(!run(&|_, m| {
        if let Some(b) = m.keys.last_mut() {
            *b ^= 1;
        }
    }));
    for len in [0, KEYS_R - 1, KEYS_R + 1] {
        let c = Committer::new(b"ctx".to_vec(), s.keys_c.clone()).unwrap();
        assert!(c.reveal(&vec![1; len], &[7; NONCE]).is_none(), "{len}");
    }
}

/// SYN-06.11 step 6, CRY-05.4: the seal opens only for this account, this
/// request and N's own device key, with the compared identity key and N's
/// one-request seed; another signer, info, suite or byte is refused.
#[test]
fn syn06_11_open_seal_takes_only_the_compared_request() {
    let s = sides();
    let secret = [0x5a; 32];
    let info = seal_info(&ACCOUNT, &APPROVAL, &s.device).unwrap();
    let make = |info: &[u8], plain: &[u8], signer: [u8; 16], by: &SecretBytes| {
        wrap_record::make(&s.xwing, info, plain, signer, by).unwrap()
    };
    let open = |seal: &WrapRecord| {
        open_seal(seal, &ACCOUNT, &APPROVAL, &s.device, &s.identity, &s.seed)
            .map(|b| b.expose().to_vec())
    };
    let good = make(&info, &secret, [3; 16], &s.private);
    assert_eq!(open(&good).as_deref(), Some(&secret[..]), "the control");

    // Another signer id, even with the right key under it.
    assert!(open(&make(&info, &secret, [9; 16], &s.private)).is_none());
    // Another identity key's signature.
    let (stranger, strange_public) = pq::identity_keypair().unwrap();
    let forged = make(&info, &secret, [3; 16], &stranger);
    assert!(open(&forged).is_none());
    // The info of another request, device or account: whole records, well
    // signed, that a reader of the record's own info would open.
    for (account, approval, device) in [
        (ACCOUNT, Id::from_bytes([5; 16]), s.device),
        (ACCOUNT, APPROVAL, [0x23; DEVICE_KEY]),
        (AccountId::from_bytes([9; 16]), APPROVAL, s.device),
    ] {
        let info = seal_info(&account, &approval, &device).unwrap();
        let other = make(&info, &secret, [3; 16], &s.private);
        assert!(
            wrap_record::open(&other, &s.identity, &other.info, &s.seed).is_ok(),
            "it opens with its own info"
        );
        assert!(open(&other).is_none());
    }
    // Another suite, a changed byte of each part, a secret of 31 bytes.
    let mut suite = good.clone();
    suite.suite = [0x0020, 1, 3];
    assert!(open(&suite).is_none());
    for part in 0..4 {
        let mut bad = good.clone();
        let bytes = match part {
            0 => &mut bad.enc,
            1 => &mut bad.ct,
            2 => &mut bad.info,
            _ => &mut bad.signature,
        };
        bytes[0] ^= 1;
        assert!(open(&bad).is_none(), "part {part}");
    }
    assert!(open(&make(&info, &secret[..31], [3; 16], &s.private)).is_none());
    // Another one-request seed, and the stranger's key as the compared one.
    let (other_seed, _) = pq::xwing_keypair().unwrap();
    assert!(
        open_seal(
            &good,
            &ACCOUNT,
            &APPROVAL,
            &s.device,
            &s.identity,
            &other_seed
        )
        .is_none()
    );
    assert!(
        open_seal(
            &good,
            &ACCOUNT,
            &APPROVAL,
            &s.device,
            &strange_public,
            &s.seed
        )
        .is_none()
    );
}
