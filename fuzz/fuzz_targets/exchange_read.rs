//! Fuzz target `exchange_read` (E24-S5, INT-04.E24.16, lead ruling (2)): a
//! credential exchange fed to larsal-core's bounded reader one call at a
//! time, as the OS adapter feeds it, from arbitrary bytes. It must never
//! panic, hang or allocate from an unchecked length (a value's length is
//! checked against the caps before its buffer exists). A batch that reads
//! is reviewed against a demo vault and committed: every new passkey or
//! nothing, and a refused commit leaves the vault as it was. Seeds in
//! corpus/exchange_read/.
//!
//! Bytes: an op byte (mod 9), then its operands: 0 open, 1 close, 2 other,
//! 3 passkey (three texts, each a length byte then bytes), 4 unsupported,
//! 5 value (part byte, u32 length LE, shift byte: length << shift % 33),
//! 6 word (8 bytes), 7 bytes (part byte, u16 length LE, bytes), 8 finish.
#![no_main]

use larsal_core::exchange::{Part, Reader, Target, VERSION};
use larsal_model::{Group, Time, Uuid, Vault};
use libfuzzer_sys::fuzz_target;

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn byte(&mut self) -> u8 {
        match self.0.split_first() {
            Some((b, rest)) => {
                self.0 = rest;
                *b
            }
            None => 0,
        }
    }
    fn more(&self) -> bool {
        !self.0.is_empty()
    }
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(n.min(self.0.len()));
        self.0 = rest;
        head
    }
    fn text(&mut self) -> String {
        let n = usize::from(self.byte() % 64);
        String::from_utf8_lossy(self.take(n)).into_owned()
    }
    fn part(&mut self) -> Part {
        match self.byte() % 3 {
            0 => Part::CredentialId,
            1 => Part::UserHandle,
            _ => Part::Key,
        }
    }
}

fn demo() -> Vault {
    let t = Time::from_unix(1_793_178_720).expect("a time");
    Vault::new(Group::new(Uuid([1; 16]), "Root".into(), t), t)
}

fuzz_target!(|data: &[u8]| {
    let Ok(mut r) = Reader::new(VERSION) else {
        return;
    };
    let mut input = Input(data);
    while input.more() {
        let step = match input.byte() % 9 {
            0 => r.open(),
            1 => r.close(),
            2 => r.other(),
            3 => {
                let (rp, user, display) = (input.text(), input.text(), input.text());
                r.passkey(&rp, &user, &display)
            }
            4 => r.unsupported(),
            5 => {
                let part = input.part();
                let len =
                    u32::from_le_bytes([input.byte(), input.byte(), input.byte(), input.byte()]);
                let shift = u32::from(input.byte() % 33);
                r.value(part, u64::from(len) << shift)
            }
            6 => {
                let mut w = [0u8; 8];
                let got = input.take(8);
                w[..got.len()].copy_from_slice(got);
                r.word(u64::from_le_bytes(w))
            }
            7 => {
                let part = input.part();
                let n = usize::from(u16::from_le_bytes([input.byte(), input.byte()]));
                let bytes = input.take(n);
                r.bytes(part, bytes)
            }
            _ => break,
        };
        if step.is_err() {
            // The first refusal sticks.
            assert_eq!(r.open(), step);
            return;
        }
    }
    let Ok(staged) = r.finish() else {
        return;
    };
    let mut vault = demo();
    let before = vault.duplicate();
    let t = Time::from_unix(1_793_178_800).expect("a time");
    let Ok(review) = staged.review(&vault, t) else {
        return;
    };
    match staged.commit(&mut vault, Target::Imported, review, t) {
        Ok(done) => assert_eq!(
            done.entries.len(),
            usize::try_from(review.new).expect("fits")
        ),
        Err(_) => assert!(vault == before, "a refused commit changes nothing"),
    }
});
