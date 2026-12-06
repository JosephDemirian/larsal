//! The fuzz targets' way in (E24-S3d): only with the `fuzz-door` feature,
//! which only fuzz/Cargo.toml turns on.

use crate::cbor::{self, Value, Writer};
use crate::ctaphid::{self, Assembly, Step};

/// Reads `data` as one CTAP2 reply (fuzz/fuzz_targets/hwkey_cbor.rs). What
/// is read has one form: written back, it is the same bytes. Whatever is
/// read can be looked up without a panic.
///
/// # Panics
/// When a read value writes back to other bytes.
pub fn cbor(data: &[u8]) {
    let Ok(value) = cbor::read(data) else {
        return;
    };
    let mut out = Vec::new();
    write(&mut Writer(&mut out), &value);
    assert_eq!(out, data, "one form");
    let _ = value.get(1);
    let _ = value.get_text("id").and_then(Value::bytes);
}

fn write(w: &mut Writer, value: &Value) {
    let len = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
    match value {
        Value::Uint(n) => w.head(0, len(*n)),
        Value::Negative(n) => w.head(1, len(*n)),
        Value::Bytes(b) => drop(w.bytes(b)),
        Value::Text(t) => drop(w.text(t)),
        Value::Array(items) => {
            w.array(items.len());
            for item in items {
                write(w, item);
            }
        }
        Value::Map(pairs) => {
            w.map(pairs.len());
            for (key, item) in pairs {
                write(w, key);
                write(w, item);
            }
        }
        Value::Bool(b) => drop(w.boolean(*b)),
        Value::Null => w.0.push(0xF6),
    }
}

/// CTAPHID (fuzz/fuzz_targets/hwkey_ctaphid.rs), after a mode byte. Even:
/// the rest is one message, which comes back whole from its own packets.
/// Odd: the rest is 64-byte packets fed on channel 1 and on the broadcast
/// channel; a whole CBOR reply is read.
///
/// # Panics
/// When a message does not come back whole.
pub fn ctaphid(data: &[u8]) {
    let Some((mode, rest)) = data.split_first() else {
        return;
    };
    if mode % 2 == 0 {
        let Some(packets) = ctaphid::packets(1, ctaphid::CBOR, rest) else {
            assert!(rest.len() > ctaphid::MAX_SENT, "a message that fits is cut");
            return;
        };
        let mut a = Assembly::new(1);
        let steps: Vec<Step> = packets
            .iter()
            .map(|p| {
                let p = <&[u8; ctaphid::PACKET]>::try_from(p.expose()).expect("64-byte packets");
                a.feed(p)
            })
            .collect();
        if rest.len() <= ctaphid::MAX_MESSAGE {
            assert_eq!(
                steps.last(),
                Some(&Step::Done(ctaphid::CBOR)),
                "the message ends"
            );
            assert_eq!(a.data(), rest, "the message comes back whole");
        } else {
            assert_eq!(
                steps.first(),
                Some(&Step::Broken),
                "a longer reply is refused"
            );
            assert!(
                !steps.contains(&Step::Done(ctaphid::CBOR)),
                "and never ends"
            );
        }
        return;
    }
    let mut ours = Assembly::new(1);
    let mut broadcast = Assembly::new(ctaphid::BROADCAST);
    for packet in rest.as_chunks::<{ ctaphid::PACKET }>().0 {
        for assembly in [&mut ours, &mut broadcast] {
            if assembly.feed(packet) == Step::Done(ctaphid::CBOR) {
                let _ = cbor::read(assembly.data().get(1..).unwrap_or_default());
            }
        }
    }
}
