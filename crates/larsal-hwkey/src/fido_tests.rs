//! E24-S3d: the FIDO client against the simulated authenticator (OD-01).
//! No real USB call is made (T47: the usb module is not in this binary).

use crate::ctaphid::{self, Assembly, Step};
use crate::fido::{AFTER_CANCEL, SkAnswer, SkAsk, SkError, SkKind, sk_sign};
use crate::fido_sim::{Authenticator, FidoSim, Made, Seen, SimFido, Touch};
use crate::sim::{Sim, SimBus};
use crate::{Bus, FidoBus, FidoDevice, HardwareKey, KeyChoice, Slot, cbor};
use larsal_crypto::hash::sha256;
use larsal_crypto::secret::SecretBytes;
use larsal_crypto::sign::{ed25519_verify, p256_verify};
use std::time::{Duration, Instant};

const APP: &str = "ssh:";
const DATA: &[u8] = b"demo session data to sign";

fn never() -> bool {
    false
}

/// A touch notice nobody shows.
fn quiet(_: bool) {}

fn ask<'a>(made: &'a Made, handle: &'a SecretBytes, left: Duration) -> SkAsk<'a> {
    SkAsk {
        kind: made.kind,
        application: &made.application,
        handle,
        flags: 0x01,
        data: DATA,
        left,
    }
}

/// One device with one credential of `kind` for `app`.
fn one(kind: SkKind, app: &str, script: impl FnOnce(&mut Authenticator)) -> (FidoSim, Made) {
    let mut a = Authenticator::new();
    script(&mut a);
    let made = a.make(kind, app);
    (FidoSim::with(vec![a]), made)
}

fn sign(bus: &FidoSim, made: &Made) -> Result<SkAnswer, SkError> {
    let handle = SecretBytes::new(made.handle.clone());
    sk_sign(
        bus,
        &ask(made, &handle, Duration::from_secs(60)),
        &never,
        &quiet,
    )
}

/// PROTOCOL.u2f's signed data, checked with larsal-crypto's verifiers.
fn verifies(made: &Made, answer: &SkAnswer) -> bool {
    let message = [
        sha256(&[made.application.as_bytes()]).expose(),
        &[answer.flags],
        &answer.counter.to_be_bytes(),
        sha256(&[DATA]).expose(),
    ]
    .concat();
    match made.kind {
        SkKind::Ed25519 => ed25519_verify(&made.public, &message, &answer.signature).is_ok(),
        SkKind::EcdsaP256 => p256_verify(&made.public, &message, &answer.signature).is_ok(),
    }
}

#[test]
fn e24_s3d_get_assertion_asks_presence_for_the_rp_id_and_client_data_hash() {
    for kind in [SkKind::Ed25519, SkKind::EcdsaP256] {
        let (bus, made) = one(kind, APP, |_| {});
        let answer = sign(&bus, &made).unwrap();
        let dev = bus.dev(0);
        let request = dev.last.clone().unwrap();
        assert_eq!(request.rp_id, APP);
        assert_eq!(request.client_data_hash, sha256(&[DATA]).expose());
        assert_eq!(request.allow, vec![made.handle.clone()]);
        assert_eq!(request.up, Some(true), "user presence is always asked");
        // Any vendor: 1209 is none of INT-07.6's.
        assert_eq!(dev.vendor, 0x1209);
        assert_eq!((dev.requests, dev.signed), (1, 1));
        assert_eq!(answer.flags, 0x01);
        assert_eq!(answer.counter, 1_001, "the counter starts above 1000");
        assert!(verifies(&made, &answer), "{kind:?}");
        drop(dev);
        // The counter rises by one per assertion.
        assert_eq!(sign(&bus, &made).unwrap().counter, 1_002);
    }
}

#[test]
fn e24_s3d_no_touch_ends_at_the_deadline_with_cancel() {
    let (bus, made) = one(SkKind::Ed25519, APP, |a| a.touch = Touch::Never);
    let handle = SecretBytes::new(made.handle.clone());
    let left = Duration::from_secs(5);
    let start = bus.now();
    let got = sk_sign(&bus, &ask(&made, &handle, left), &never, &quiet);
    assert_eq!(got, Err(SkError::TimedOut));
    let end = bus.now();
    let dev = bus.dev(0);
    let deadline = start + left;
    let cancel = dev
        .log
        .iter()
        .find(|(_, _, s)| *s == Seen::Cancel)
        .map(|(t, _, _)| *t)
        .expect("CTAPHID_CANCEL sent");
    // KEEPALIVE came all along and never moved the deadline.
    assert!(dev.seen().iter().filter(|s| **s == Seen::Keepalive).count() > 10);
    assert!(
        cancel >= deadline && cancel < deadline + Duration::from_millis(100),
        "{cancel:?}"
    );
    assert!(end <= cancel + AFTER_CANCEL, "{end:?}");
    // The device answered the cancel with 2D.
    assert!(dev.seen().contains(&Seen::Reply(0x2D)));
    assert_eq!(dev.signed, 0);
}

#[test]
fn e24_s3d_another_handle_or_rp_id_is_refused() {
    let (bus, made) = one(SkKind::Ed25519, APP, |_| {});
    let other = SecretBytes::new(vec![0x42; 64]);
    assert_eq!(
        sk_sign(
            &bus,
            &ask(&made, &other, Duration::from_secs(5)),
            &never,
            &quiet
        ),
        Err(SkError::Refused)
    );
    let handle = SecretBytes::new(made.handle.clone());
    let mut elsewhere = ask(&made, &handle, Duration::from_secs(5));
    elsewhere.application = "ssh:larsal-demo";
    assert_eq!(
        sk_sign(&bus, &elsewhere, &never, &quiet),
        Err(SkError::Refused)
    );
    assert_eq!(
        bus.dev(0)
            .seen()
            .iter()
            .filter(|s| **s == Seen::Reply(0x2E))
            .count(),
        2
    );
    assert_eq!(bus.dev(0).signed, 0);
}

#[test]
fn e24_s3d_a_removed_device_is_missing() {
    let (bus, made) = one(SkKind::EcdsaP256, APP, |a| a.remove_on_request = true);
    assert_eq!(sign(&bus, &made), Err(SkError::Missing));
    assert_eq!(bus.dev(0).signed, 0);
    // No device at all.
    assert_eq!(sign(&FidoSim::with(vec![]), &made), Err(SkError::Missing));
}

#[test]
fn e24_s3d_two_devices_sign_once_on_the_second() {
    let mut first = Authenticator::new();
    let _elsewhere = first.make(SkKind::Ed25519, APP);
    let mut second = Authenticator::new();
    let made = second.make(SkKind::Ed25519, APP);
    let bus = FidoSim::with(vec![first, second]);
    let answer = sign(&bus, &made).unwrap();
    assert!(verifies(&made, &answer));
    assert_eq!(bus.dev(0).seen().last(), Some(&Seen::Reply(0x2E)));
    assert_eq!(bus.dev(0).signed, 0);
    assert_eq!(bus.dev(1).signed, 1);
    assert_eq!(bus.requests(), 2);
}

/// INT-07.8 (E24-S3d): the sk path opens only FIDO interfaces, of any
/// vendor: a device listed with only a keyboard interface is never opened,
/// and a vendor none of INT-07.6's models names still signs.
#[test]
fn e24_s3d_only_fido_interfaces_of_any_vendor_are_opened() {
    let mut keyboard = Authenticator::new();
    keyboard.fido = false;
    let _held = keyboard.make(SkKind::Ed25519, APP);
    let mut fido = Authenticator::new();
    let made = fido.make(SkKind::Ed25519, APP);
    let bus = FidoSim::with(vec![keyboard, fido]);
    let answer = sign(&bus, &made).unwrap();
    assert!(verifies(&made, &answer));
    assert_eq!(bus.dev(0).opens, 0, "a keyboard interface is never opened");
    assert_eq!(bus.dev(0).requests, 0);
    assert_eq!(bus.dev(1).opens, 1);
    let (vendor, product) = {
        let dev = bus.dev(1);
        (dev.vendor, dev.product)
    };
    assert_eq!(crate::model(vendor, product, 0), None);
}

#[test]
fn e24_s3d_ctap1_device_is_polled_until_touched() {
    let (bus, made) = one(SkKind::EcdsaP256, APP, |a| a.ctap2 = false);
    let answer = sign(&bus, &made).unwrap();
    assert!(verifies(&made, &answer));
    assert_eq!(answer.flags, 0x01);
    let dev = bus.dev(0);
    assert_eq!(
        dev.last.as_ref().unwrap().control,
        0x03,
        "presence enforced"
    );
    let touch_needed = dev
        .seen()
        .iter()
        .filter(|s| **s == Seen::Reply(0x6985))
        .count();
    assert!(touch_needed >= 2, "{touch_needed}");
    assert_eq!(dev.seen().last(), Some(&Seen::Reply(0x9000)));
    drop(dev);
    // The same bound: no touch ends at the deadline.
    let (bus, made) = one(SkKind::EcdsaP256, APP, |a| {
        a.ctap2 = false;
        a.touch = Touch::Never;
    });
    let handle = SecretBytes::new(made.handle.clone());
    let start = bus.now();
    let got = sk_sign(
        &bus,
        &ask(&made, &handle, Duration::from_secs(3)),
        &never,
        &quiet,
    );
    assert_eq!(got, Err(SkError::TimedOut));
    assert!(bus.now() <= start + Duration::from_secs(3) + Duration::from_millis(100));
    // Ed25519 needs CTAP2.
    let (bus, made) = one(SkKind::Ed25519, APP, |a| a.ctap2 = false);
    assert_eq!(sign(&bus, &made), Err(SkError::Refused));
    assert_eq!(bus.dev(0).requests, 0);
}

#[test]
fn e24_s3d_a_reply_for_another_credential_is_refused() {
    let (bus, made) = one(SkKind::Ed25519, APP, |a| a.other_credential = true);
    assert_eq!(sign(&bus, &made), Err(SkError::Malformed));
}

#[test]
fn e24_s3d_cancel_signal_sends_cancel_and_the_device_answers_2d() {
    let (bus, made) = one(SkKind::Ed25519, APP, |a| a.touch = Touch::Never);
    let handle = SecretBytes::new(made.handle.clone());
    let probe = bus.clone();
    let cancel = move || probe.now() >= Duration::from_secs(1);
    let got = sk_sign(
        &bus,
        &ask(&made, &handle, Duration::from_secs(60)),
        &cancel,
        &quiet,
    );
    assert_eq!(got, Err(SkError::Cancelled));
    let seen = bus.dev(0).seen();
    let at = seen
        .iter()
        .position(|s| *s == Seen::Cancel)
        .expect("cancel");
    assert_eq!(seen[at + 1..], [Seen::Reply(0x2D)]);
    assert!(bus.now() < Duration::from_millis(1_200));
}

/// E24-S3d: after CTAPHID_CANCEL Larsal reads at most 1,000 ms more; a
/// device that never answers the cancel is left then.
#[test]
fn e24_s3d_a_device_silent_after_cancel_is_left_after_1_s() {
    let (bus, made) = one(SkKind::Ed25519, APP, |a| {
        a.touch = Touch::Never;
        a.silent_on_cancel = true;
    });
    let handle = SecretBytes::new(made.handle.clone());
    let got = sk_sign(
        &bus,
        &ask(&made, &handle, Duration::from_secs(2)),
        &never,
        &quiet,
    );
    assert_eq!(got, Err(SkError::TimedOut));
    let end = bus.now();
    let dev = bus.dev(0);
    let cancel = dev
        .log
        .iter()
        .find(|(_, _, s)| *s == Seen::Cancel)
        .map(|(t, _, _)| *t)
        .expect("CTAPHID_CANCEL sent");
    assert!(!dev.seen().contains(&Seen::Reply(0x2D)));
    assert!(
        end >= cancel + AFTER_CANCEL && end <= cancel + AFTER_CANCEL + Duration::from_millis(100),
        "{cancel:?} {end:?}"
    );
}

/// E24-S3d: a reply must start within 1,000 ms, to CTAPHID_INIT and to the
/// request (a device waiting for the touch sends KEEPALIVE): a device that
/// stays silent fails long before the request's deadline.
#[test]
fn e24_s3d_a_reply_must_start_within_1_s() {
    let (bus, made) = one(SkKind::Ed25519, APP, |a| a.mute = true);
    assert_eq!(sign(&bus, &made), Err(SkError::Failed));
    assert!(bus.now() <= Duration::from_millis(1_100), "{:?}", bus.now());
    assert_eq!(bus.dev(0).requests, 0);
    let (bus, made) = one(SkKind::Ed25519, APP, |a| {
        a.touch = Touch::Never;
        a.keepalive = false;
    });
    assert_eq!(sign(&bus, &made), Err(SkError::Failed));
    assert!(bus.now() <= Duration::from_millis(2_100), "{:?}", bus.now());
    assert_eq!(bus.dev(0).requests, 1);
    assert!(bus.dev(0).seen().contains(&Seen::Cancel));
}

/// E24-S3d: each 64-byte write must end within 1,150 ms.
#[test]
fn e24_s3d_a_write_over_1150_ms_fails() {
    let (bus, made) = one(SkKind::Ed25519, APP, |a| {
        a.write_takes = Duration::from_millis(1_200);
    });
    assert_eq!(sign(&bus, &made), Err(SkError::Failed));
    assert_eq!(bus.dev(0).requests, 0);
    let (bus, made) = one(SkKind::Ed25519, APP, |a| {
        a.write_takes = Duration::from_millis(1_100);
    });
    assert!(verifies(&made, &sign(&bus, &made).unwrap()));
}

#[test]
fn e24_s3d_flags_05_are_passed_on() {
    let (bus, made) = one(SkKind::EcdsaP256, "ssh:larsal-demo", |a| a.uv_flags = true);
    let answer = sign(&bus, &made).unwrap();
    assert_eq!(answer.flags, 0x05);
    assert!(verifies(&made, &answer));
}

#[test]
fn e24_s3d_a_key_asking_user_verification_sends_nothing() {
    let (bus, made) = one(SkKind::Ed25519, APP, |_| {});
    let handle = SecretBytes::new(made.handle.clone());
    let mut uv = ask(&made, &handle, Duration::from_secs(5));
    uv.flags = 0x05;
    assert_eq!(sk_sign(&bus, &uv, &never, &quiet), Err(SkError::Refused));
    assert_eq!(bus.dev(0).opens, 0);
}

/// The tests that time the device turn on the real clock run one at a time:
/// the turn is process-wide, and a real-time sk wait of another test would
/// lengthen theirs (the fake-clock tests take it for microseconds).
fn real_time_alone() -> std::sync::MutexGuard<'static, ()> {
    static ALONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Looks every 5 ms, at most 6,000 times: a wait that never ends fails
/// instead of hanging (R3-3).
fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..6_000 {
        if done() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("{what} never came");
}

/// Asks again while another test of this binary holds the device.
fn until_turn(mut f: impl FnMut() -> Result<SkAnswer, SkError>) -> Result<SkAnswer, SkError> {
    loop {
        match f() {
            Err(SkError::Busy) => {}
            done => return done,
        }
    }
}

/// INT-07.13: one device operation at a time; a second sk request waits for
/// the device until its own deadline, then fails with nothing sent. The
/// first holds the device until the test touches it (R3-3: events, no
/// margin).
#[test]
fn e24_s3d_one_device_operation_at_a_time() {
    let _alone = real_time_alone();
    let (bus_a, made_a) = one(SkKind::Ed25519, APP, |a| a.touch = Touch::Never);
    let bus_a = FidoSim::real_time(vec![std::mem::take(&mut *bus_a.dev(0))]);
    let probe = bus_a.clone();
    let first = std::thread::spawn(move || {
        let handle = SecretBytes::new(made_a.handle.clone());
        let got = until_turn(|| {
            sk_sign(
                &bus_a,
                &ask(&made_a, &handle, Duration::from_secs(60)),
                &never,
                &quiet,
            )
        });
        (got, Instant::now())
    });
    until("the first request", || probe.dev(0).requests == 1);
    let (bus_b, made_b) = one(SkKind::Ed25519, APP, |_| {});
    let bus_b = FidoSim::real_time(vec![std::mem::take(&mut *bus_b.dev(0))]);
    let handle = SecretBytes::new(made_b.handle.clone());
    let touches = std::cell::RefCell::new(Vec::new());
    let got = sk_sign(
        &bus_b,
        &ask(&made_b, &handle, Duration::from_millis(300)),
        &never,
        &|waiting| touches.borrow_mut().push(waiting),
    );
    assert_eq!(got, Err(SkError::Busy));
    assert_eq!(bus_b.dev(0).opens, 0, "nothing sent");
    // R6: waiting for the device never turns the touch notice on.
    assert!(touches.borrow().is_empty());
    assert!(!first.is_finished(), "the first still holds the device");
    // The user touches the first device now; with time enough, the second
    // waits its turn and then signs.
    probe.dev(0).touch = Touch::After(Duration::ZERO);
    let got = sk_sign(
        &bus_b,
        &ask(&made_b, &handle, Duration::from_secs(10)),
        &never,
        &quiet,
    );
    let after = Instant::now();
    let (first_got, first_end) = first.join().unwrap();
    assert!(first_got.is_ok());
    assert!(got.is_ok());
    assert!(after > first_end);
}

/// INT-07.13: a vault-unlock challenge during an sk wait waits at most until
/// that wait ends.
#[test]
fn e24_s3d_challenge_response_waits_for_the_sk_wait_to_end() {
    let _alone = real_time_alone();
    let (bus, made) = one(SkKind::Ed25519, APP, |a| a.touch = Touch::Never);
    let bus = FidoSim::real_time(vec![std::mem::take(&mut *bus.dev(0))]);
    let probe = bus.clone();
    let sk = std::thread::spawn(move || {
        let handle = SecretBytes::new(made.handle.clone());
        let got = until_turn(|| {
            sk_sign(
                &bus,
                &ask(&made, &handle, Duration::from_millis(800)),
                &never,
                &quiet,
            )
        });
        (got, Instant::now())
    });
    until("the sk request", || probe.dev(0).requests == 1);
    let key = HardwareKey {
        bus: SimBus::with(vec![Sim::y5()]),
        choice: KeyChoice {
            serial: 0,
            slot: Slot::Two,
        },
        needs_touch: false,
        events: None,
    };
    let answer = key.ask(&[0; 64]);
    let (sk_got, _) = sk.join().unwrap();
    assert_eq!(sk_got, Err(SkError::TimedOut));
    assert!(answer.is_ok());
    // Event order on the devices: the sk wait's last report (its answer to
    // CANCEL) comes before the challenge's first read.
    let (_, sk_last, seen) = *probe.dev(0).log.last().unwrap();
    assert_eq!(seen, Seen::Reply(0x2D));
    let first_read = key.bus.dev(0).read_times[0];
    assert!(first_read > sk_last, "the challenge waited for the sk wait");
}

/// Authenticator 0 of `bus`, opened as no Larsal code would drive it.
fn open0(bus: &FidoSim) -> SimFido {
    let info = bus.list().unwrap().remove(0);
    bus.open_fido(&info).unwrap()
}

/// Writes the packets of one message on `cid`.
fn put(dev: &mut SimFido, cid: u32, command: u8, data: &[u8]) {
    for p in ctaphid::packets(cid, command, data).unwrap() {
        dev.write(p.expose().try_into().unwrap()).unwrap();
    }
}

/// The first answer on `cid` that is not a KEEPALIVE: its step and data.
/// At most 20 s of the fake clock (200 reads of 100 ms).
fn answer(dev: &mut SimFido, cid: u32) -> (Step, Vec<u8>) {
    let mut a = Assembly::new(cid);
    for _ in 0..200 {
        let mut packet = [0u8; ctaphid::PACKET];
        if dev.read(&mut packet, Duration::from_millis(100)).unwrap() {
            match a.feed(&packet) {
                Step::Ignored | Step::More | Step::Keepalive(_) => {}
                step => return (step, a.data().to_vec()),
            }
        }
    }
    panic!("no answer within 20 s");
}

fn exchange(dev: &mut SimFido, cid: u32, command: u8, data: &[u8]) -> (Step, Vec<u8>) {
    put(dev, cid, command, data);
    answer(dev, cid)
}

/// A fresh channel from CTAPHID_INIT on the broadcast channel.
fn channel(dev: &mut SimFido) -> u32 {
    let (step, init) = exchange(dev, ctaphid::BROADCAST, ctaphid::INIT, &[7; 8]);
    assert_eq!(step, Step::Done(ctaphid::INIT));
    u32::from_be_bytes(init[8..12].try_into().unwrap())
}

/// One CTAPHID exchange with authenticator 0 of `bus`: INIT, then
/// `command` with `data` on the new channel; the reply's data.
fn raw(bus: &FidoSim, command: u8, data: &[u8]) -> Vec<u8> {
    let mut dev = open0(bus);
    let cid = channel(&mut dev);
    let (step, reply) = exchange(&mut dev, cid, command, data);
    assert_eq!(step, Step::Done(command));
    reply
}

/// A getAssertion request written here, as a test may want it to differ
/// from Larsal's: `kind` is the descriptor's type, `id_first` puts its
/// "id" before "type" (canonical) or after.
fn get_assertion(made: &Made, up: bool, kind: &str, id_first: bool) -> Vec<u8> {
    let cdh = sha256(&[DATA]).expose().to_vec();
    let mut request = vec![0x02];
    let mut w = cbor::Writer(&mut request);
    w.map(4)
        .uint(1)
        .text(&made.application)
        .uint(2)
        .bytes(&cdh)
        .uint(3)
        .array(1)
        .map(2);
    if id_first {
        w.text("id").bytes(&made.handle).text("type").text(kind);
    } else {
        w.text("type").text(kind).text("id").bytes(&made.handle);
    }
    w.uint(5).map(1).text("up").boolean(up);
    request
}

/// The simulator's faithfulness where no Larsal request goes (ruling (3)):
/// a CTAP2 request with up=false and a U2F request with control byte 08
/// sign at once without a touch, with UP clear, over the request's rpIdHash
/// and clientDataHash; a U2F request for another handle gets 6A80.
#[test]
fn e24_s3d_the_simulator_signs_without_a_touch_only_when_presence_is_not_asked() {
    let cdh = sha256(&[DATA]).expose().to_vec();
    let (bus, made) = one(SkKind::Ed25519, APP, |a| a.touch = Touch::Never);
    let request = get_assertion(&made, false, "public-key", true);
    let reply = raw(&bus, ctaphid::CBOR, &request);
    assert_eq!(reply[0], 0, "signed without a touch");
    let map = cbor::read(&reply[1..]).unwrap();
    let auth = map.get(2).and_then(cbor::Value::bytes).unwrap();
    let signature = map.get(3).and_then(cbor::Value::bytes).unwrap();
    assert_eq!(&auth[..32], sha256(&[APP.as_bytes()]).expose());
    assert_eq!(auth[32] & 0x01, 0, "UP clear");
    assert!(ed25519_verify(&made.public, &[auth, &cdh[..]].concat(), signature).is_ok());

    let (bus, made) = one(SkKind::EcdsaP256, APP, |a| {
        a.ctap2 = false;
        a.touch = Touch::Never;
    });
    let app = sha256(&[APP.as_bytes()]).expose().to_vec();
    let apdu = |control: u8, handle: &[u8]| {
        let lc = u16::try_from(65 + handle.len()).unwrap().to_be_bytes();
        [
            &[0x00, 0x02, control, 0x00, 0x00, lc[0], lc[1]][..],
            &cdh,
            &app,
            &[u8::try_from(handle.len()).unwrap()],
            handle,
            &[0, 0],
        ]
        .concat()
    };
    let reply = raw(&bus, ctaphid::MSG, &apdu(0x08, &made.handle));
    let (body, sw) = reply.split_at(reply.len() - 2);
    assert_eq!(sw, [0x90, 0x00], "signed without a touch");
    assert_eq!(body[0] & 0x01, 0, "UP clear");
    let message = [&app[..], &body[..5], &cdh].concat();
    assert!(p256_verify(&made.public, &message, &body[5..]).is_ok());
    let reply = raw(&bus, ctaphid::MSG, &apdu(0x03, &[0x42; 64]));
    assert_eq!(reply, [0x6A, 0x80], "another handle");
    assert_eq!(bus.dev(0).signed, 1);
}

// ------------------------------------------------ E24-S3d round 2 (R2 to R9)

/// R3 (Checker 1's probe, adopted): the getAssertion request, byte for
/// byte, for both key types and the key flags 01, 00, 21 and 20: command
/// 02, then {1: rpId, 2: clientDataHash, 3: [{"id": handle, "type":
/// "public-key"}], 5: {"up": true}} in CTAP2 canonical CBOR (CTAP 2.1
/// sections 6.2 and 8). Presence is asked whatever the key's flags say.
#[test]
fn e24_s3d_get_assertion_request_is_exact_canonical_cbor() {
    for (kind, rp) in [
        (SkKind::Ed25519, "ssh:"),
        (SkKind::EcdsaP256, "ssh:larsal-demo"),
    ] {
        for flags in [0x01, 0x00, 0x21, 0x20] {
            let (bus, made) = one(kind, rp, |_| {});
            let handle = SecretBytes::new(made.handle.clone());
            let mut a = ask(&made, &handle, Duration::from_secs(60));
            a.flags = flags;
            let got = sk_sign(&bus, &a, &never, &quiet);
            assert!(got.is_ok(), "{kind:?} {flags:#x}: {got:?}");
            let mut want = vec![0x02, 0xA4, 0x01, 0x60 | u8::try_from(rp.len()).unwrap()];
            want.extend_from_slice(rp.as_bytes());
            want.extend_from_slice(&[0x02, 0x58, 0x20]);
            want.extend_from_slice(sha256(&[DATA]).expose());
            want.extend_from_slice(&[0x03, 0x81, 0xA2, 0x62, b'i', b'd', 0x58, 0x40]);
            want.extend_from_slice(&made.handle);
            want.extend_from_slice(&[0x64, b't', b'y', b'p', b'e', 0x6A]);
            want.extend_from_slice(b"public-key");
            want.extend_from_slice(&[0x05, 0xA1, 0x62, b'u', b'p', 0xF5]);
            let sent = bus.dev(0).last.clone().unwrap().raw;
            assert_eq!(sent, want, "{kind:?} flags {flags:#x}");
        }
    }
}

/// R3 (Checker 1's probe, adopted): U2F authenticate, byte for byte (FIDO
/// U2F raw message format): 00 02 03 00, extended Lc, the challenge
/// (SHA-256 of the data), the application (SHA-256 of the rpId), L, the
/// handle, Le 00 00. Control byte 03 whatever the key's flags say.
#[test]
fn e24_s3d_u2f_authenticate_apdu_is_exact() {
    for flags in [0x01, 0x00] {
        let (bus, made) = one(SkKind::EcdsaP256, APP, |a| a.ctap2 = false);
        let handle = SecretBytes::new(made.handle.clone());
        let mut a = ask(&made, &handle, Duration::from_secs(60));
        a.flags = flags;
        assert!(sk_sign(&bus, &a, &never, &quiet).is_ok());
        let lc = u16::try_from(65 + made.handle.len()).unwrap();
        let mut want = vec![0x00, 0x02, 0x03, 0x00, 0x00];
        want.extend_from_slice(&lc.to_be_bytes());
        want.extend_from_slice(sha256(&[DATA]).expose());
        want.extend_from_slice(sha256(&[APP.as_bytes()]).expose());
        want.push(u8::try_from(made.handle.len()).unwrap());
        want.extend_from_slice(&made.handle);
        want.extend_from_slice(&[0x00, 0x00]);
        assert_eq!(
            bus.dev(0).last.clone().unwrap().raw,
            want,
            "flags {flags:#x}"
        );
    }
}

/// R2: a device that signs at once with UP clear although presence was
/// asked (CTAP2 `up` true, U2F control byte 03): Larsal refuses the reply
/// (Malformed); the device did sign, Larsal passes nothing on.
#[test]
fn e24_s3d_a_reply_without_user_presence_is_refused() {
    for (kind, ctap2) in [
        (SkKind::Ed25519, true),
        (SkKind::EcdsaP256, true),
        (SkKind::EcdsaP256, false),
    ] {
        let (bus, made) = one(kind, APP, |a| {
            a.no_presence = true;
            a.ctap2 = ctap2;
        });
        assert_eq!(
            sign(&bus, &made),
            Err(SkError::Malformed),
            "{kind:?} {ctap2}"
        );
        let dev = bus.dev(0);
        assert_eq!(dev.signed, 1, "the device signed without presence");
        let last = dev.last.clone().unwrap();
        assert!(
            last.up == Some(true) || last.control == 0x03,
            "presence was asked"
        );
    }
}

/// R2 (Checker 1's probe, adopted): a reply whose authData carries the
/// rpIdHash of another rpId is refused (Malformed), for both key types.
#[test]
fn e24_s3d_a_reply_for_another_rp_id_hash_is_refused() {
    for kind in [SkKind::Ed25519, SkKind::EcdsaP256] {
        let (bus, made) = one(kind, APP, |a| a.other_rp_hash = true);
        assert_eq!(sign(&bus, &made), Err(SkError::Malformed), "{kind:?}");
        assert_eq!(bus.dev(0).signed, 1, "the device signed for another rpId");
    }
}

/// R4 (CTAP 2.1 section 11.2): the simulator answers ERR_INVALID_CHANNEL
/// (0B) to anything but INIT on the broadcast channel and to any command
/// on a channel it did not give out; the channel INIT gave works.
#[test]
fn e24_s3d_the_simulator_refuses_other_channels() {
    let (bus, made) = one(SkKind::Ed25519, APP, |_| {});
    let mut dev = open0(&bus);
    let request = get_assertion(&made, true, "public-key", true);
    for command in [ctaphid::CBOR, ctaphid::CANCEL, ctaphid::MSG] {
        let (step, _) = exchange(&mut dev, ctaphid::BROADCAST, command, &request);
        assert_eq!(
            step,
            Step::Error(0x0B),
            "{command:#x} on the broadcast channel"
        );
    }
    let (step, _) = exchange(&mut dev, 0x0102_0304, ctaphid::CBOR, &request);
    assert_eq!(step, Step::Error(0x0B), "a channel never given out");
    assert_eq!(bus.dev(0).requests, 0);
    let cid = channel(&mut dev);
    let (step, reply) = exchange(&mut dev, cid, ctaphid::CBOR, &request);
    assert_eq!((step, reply[0]), (Step::Done(ctaphid::CBOR), 0));
    assert!(!bus.dev(0).seen().contains(&Seen::Cancel));
}

/// R4: a CANCEL on another channel does not end the request pending on
/// this one; a CANCEL on its own channel does (2D).
#[test]
fn e24_s3d_the_simulator_cancel_on_another_channel_leaves_the_request() {
    let (bus, made) = one(SkKind::Ed25519, APP, |a| {
        a.touch = Touch::After(Duration::from_secs(1));
    });
    let mut dev = open0(&bus);
    let mine = channel(&mut dev);
    let other = channel(&mut dev);
    let request = get_assertion(&made, true, "public-key", true);
    put(&mut dev, mine, ctaphid::CBOR, &request);
    put(&mut dev, other, ctaphid::CANCEL, &[]);
    let (step, reply) = answer(&mut dev, mine);
    assert_eq!(
        (step, reply[0]),
        (Step::Done(ctaphid::CBOR), 0),
        "signed after the touch"
    );
    assert!(!bus.dev(0).seen().contains(&Seen::Reply(0x2D)));
    put(&mut dev, mine, ctaphid::CBOR, &request);
    put(&mut dev, mine, ctaphid::CANCEL, &[]);
    let (step, reply) = answer(&mut dev, mine);
    assert_eq!((step, reply), (Step::Done(ctaphid::CBOR), vec![0x2D]));
    assert_eq!(bus.dev(0).signed, 1);
}

/// R4: an allowList descriptor whose type is not "public-key" is skipped,
/// so the credential is not found (2E); nothing is signed.
#[test]
fn e24_s3d_the_simulator_skips_a_descriptor_that_is_not_public_key() {
    let (bus, made) = one(SkKind::Ed25519, APP, |_| {});
    let reply = raw(
        &bus,
        ctaphid::CBOR,
        &get_assertion(&made, true, "public_key", true),
    );
    assert_eq!(reply, [0x2E]);
    assert_eq!(bus.dev(0).signed, 0);
}

/// R4: a getAssertion map that is not CTAP2 canonical CBOR (a descriptor's
/// "type" before its "id", or the top map's keys out of order) gets
/// CTAP2_ERR_INVALID_CBOR (12).
#[test]
fn e24_s3d_the_simulator_refuses_cbor_that_is_not_canonical() {
    let (bus, made) = one(SkKind::Ed25519, APP, |_| {});
    let reply = raw(
        &bus,
        ctaphid::CBOR,
        &get_assertion(&made, true, "public-key", false),
    );
    assert_eq!(reply, [0x12]);
    let cdh = sha256(&[DATA]).expose().to_vec();
    let mut swapped = vec![0x02];
    cbor::Writer(&mut swapped)
        .map(2)
        .uint(2)
        .bytes(&cdh)
        .uint(1)
        .text(APP);
    assert_eq!(raw(&bus, ctaphid::CBOR, &swapped), [0x12]);
    assert_eq!(bus.dev(0).requests, 0);
}

/// R4: ERR_INVALID_CMD (01) for a command the device does not know (and
/// CTAPHID_CBOR on a CTAP1-only device), ERR_INVALID_LEN (03) for an INIT
/// whose nonce is not 8 bytes and a message longer than it takes,
/// ERR_INVALID_SEQ (04) for a continuation out of order.
#[test]
fn e24_s3d_the_simulator_answers_ctaphid_errors() {
    let (bus, made) = one(SkKind::Ed25519, APP, |_| {});
    let mut dev = open0(&bus);
    let cid = channel(&mut dev);
    assert_eq!(exchange(&mut dev, cid, 0x30, &[1]).0, Step::Error(0x01));
    let (step, _) = exchange(&mut dev, ctaphid::BROADCAST, ctaphid::INIT, &[7; 4]);
    assert_eq!(step, Step::Error(0x03));
    let mut long = [0u8; ctaphid::PACKET];
    long[..4].copy_from_slice(&cid.to_be_bytes());
    long[4] = 0x80 | ctaphid::CBOR;
    long[5..7].copy_from_slice(&2_000u16.to_be_bytes());
    dev.write(&long).unwrap();
    assert_eq!(answer(&mut dev, cid).0, Step::Error(0x03));
    let request = get_assertion(&made, true, "public-key", true);
    let ps = ctaphid::packets(cid, ctaphid::CBOR, &request).unwrap();
    let mut skipped: [u8; ctaphid::PACKET] = ps[1].expose().try_into().unwrap();
    skipped[4] = 1;
    dev.write(ps[0].expose().try_into().unwrap()).unwrap();
    dev.write(&skipped).unwrap();
    assert_eq!(answer(&mut dev, cid).0, Step::Error(0x04));
    assert_eq!(bus.dev(0).requests, 0);
    let (bus, _) = one(SkKind::EcdsaP256, APP, |a| a.ctap2 = false);
    let mut dev = open0(&bus);
    let cid = channel(&mut dev);
    assert_eq!(
        exchange(&mut dev, cid, ctaphid::CBOR, &request).0,
        Step::Error(0x01)
    );
}

/// R7 (CTAP 2.1 section 11.2.9.1.3): a reply to another program's INIT
/// (another nonce, another channel) is skipped; Larsal uses the channel
/// its own INIT got, and every request goes there.
#[test]
fn e24_s3d_a_reply_to_another_programs_init_is_skipped() {
    let (bus, made) = one(SkKind::Ed25519, APP, |a| a.stray_init = true);
    assert!(verifies(&made, &sign(&bus, &made).unwrap()));
    let seen = bus.dev(0).seen();
    assert!(
        !seen.iter().any(|s| matches!(s, Seen::Error(_))),
        "{seen:?}"
    );
}

/// R7 (INT-07.15's bound, ruling (2)): at most 8 devices are asked, in bus
/// order; a ninth that holds the credential is never opened.
#[test]
fn e24_s3d_at_most_8_devices_are_asked() {
    let mut devices: Vec<Authenticator> = (0..8)
        .map(|_| {
            let mut a = Authenticator::new();
            a.make(SkKind::Ed25519, APP);
            a
        })
        .collect();
    let mut ninth = Authenticator::new();
    let made = ninth.make(SkKind::Ed25519, APP);
    devices.push(ninth);
    let bus = FidoSim::with(devices);
    assert_eq!(sign(&bus, &made), Err(SkError::Refused));
    for i in 0..8 {
        assert_eq!(bus.dev(i).requests, 1, "device {i}");
    }
    assert_eq!(bus.dev(8).opens, 0, "a ninth device is never asked");
}

/// R9: each packet read lands in one buffer of the client that is wiped
/// once the packet is taken: no read starts on a buffer holding an earlier
/// packet (the reply carries the key handle).
#[test]
fn e24_s3d_each_packet_read_is_wiped_before_the_next_read() {
    for (kind, ctap2) in [(SkKind::Ed25519, true), (SkKind::EcdsaP256, false)] {
        let (bus, made) = one(kind, APP, |a| a.ctap2 = ctap2);
        assert!(verifies(&made, &sign(&bus, &made).unwrap()));
        assert_eq!(bus.dev(0).dirty_reads, 0, "{kind:?}");
    }
}

/// R6: the touch notice starts once a request asking for presence has gone
/// to a device and ends with the wait, however it ends; a key asking user
/// verification and a bus with no device never turn it on.
#[test]
fn e24_s3d_the_touch_notice_follows_the_request_sent() {
    let notice = |bus: &FidoSim, made: &Made, flags: u8| {
        let seen = std::cell::RefCell::new(Vec::new());
        let handle = SecretBytes::new(made.handle.clone());
        let mut a = ask(made, &handle, Duration::from_secs(5));
        a.flags = flags;
        let got = sk_sign(bus, &a, &never, &|w| seen.borrow_mut().push(w));
        (got.map(|_| ()), seen.into_inner())
    };
    let (bus, made) = one(SkKind::Ed25519, APP, |_| {});
    assert_eq!(notice(&bus, &made, 0x01), (Ok(()), vec![true, false]));
    assert_eq!(notice(&bus, &made, 0x05), (Err(SkError::Refused), vec![]));
    let (bus, made) = one(SkKind::EcdsaP256, APP, |a| {
        a.ctap2 = false;
        a.touch = Touch::Never;
    });
    assert_eq!(
        notice(&bus, &made, 0x01),
        (Err(SkError::TimedOut), vec![true, false])
    );
    let empty = FidoSim::with(vec![]);
    assert_eq!(notice(&empty, &made, 0x01), (Err(SkError::Missing), vec![]));
}

/// R3-1 (CTAP 2.1, CTAP2_ERR_USER_ACTION_TIMEOUT): a real key ends its own
/// wait for the touch with `2F`, often before the request's deadline. After
/// KEEPALIVE (UPNEEDED), the `2F` is a timeout (MI06-42 in the agent), the
/// touch notice ends, and no CANCEL is sent (nothing is pending).
#[test]
fn e24_s3d_a_device_timing_out_its_own_touch_wait_is_a_timeout() {
    let (bus, made) = one(SkKind::Ed25519, APP, |a| {
        a.touch = Touch::TimesOut(Duration::from_secs(30));
    });
    let handle = SecretBytes::new(made.handle.clone());
    let touches = std::cell::RefCell::new(Vec::new());
    let got = sk_sign(
        &bus,
        &ask(&made, &handle, Duration::from_secs(60)),
        &never,
        &|w| touches.borrow_mut().push(w),
    );
    assert_eq!(got, Err(SkError::TimedOut));
    assert_eq!(touches.into_inner(), [true, false]);
    let seen = bus.dev(0).seen();
    assert_eq!(seen.get(2), Some(&Seen::Keepalive), "KEEPALIVE first");
    let events: Vec<Seen> = seen.into_iter().filter(|s| *s != Seen::Keepalive).collect();
    assert_eq!(
        events,
        [Seen::Init, Seen::GetAssertion, Seen::Reply(0x2F)],
        "no CANCEL: nothing pending"
    );
    assert!(bus.now() < Duration::from_secs(60), "before the deadline");
}

/// R3-2 (Checker 1's probe): on a CTAP1-only device with no touch, nothing
/// goes to the device once the request's deadline has come: no U2F
/// authenticate at or after it, and no CTAPHID_CANCEL (none is pending
/// between two polls).
#[test]
fn e24_s3d_u2f_sends_nothing_at_or_after_the_deadline() {
    let (bus, made) = one(SkKind::EcdsaP256, APP, |a| {
        a.ctap2 = false;
        a.touch = Touch::Never;
    });
    let handle = SecretBytes::new(made.handle.clone());
    let start = bus.now();
    let left = Duration::from_secs(3);
    let got = sk_sign(&bus, &ask(&made, &handle, left), &never, &quiet);
    assert_eq!(got, Err(SkError::TimedOut));
    let dev = bus.dev(0);
    let polls = dev
        .seen()
        .iter()
        .filter(|s| **s == Seen::Authenticate)
        .count();
    assert!(polls > 10, "{polls}");
    let late: Vec<(Duration, Seen)> = dev
        .log
        .iter()
        .filter(|(t, _, s)| *t >= start + left && *s == Seen::Authenticate)
        .map(|(t, _, s)| (*t - start, *s))
        .collect();
    assert!(
        late.is_empty(),
        "an authenticate at or after the deadline: {late:?}"
    );
    assert!(!dev.seen().contains(&Seen::Cancel), "CANCEL sent");
}
