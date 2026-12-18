//! Fuzz target `proto_share` (E18-S3, SHR-01.12, SHR-01.17, SHR-03.10,
//! SYN-01.15): larsal-proto's shared vault readers on arbitrary bytes, as a
//! hostile server or client gives them: the wrap routes of the route match
//! (the wrap DELETE path among them), `Upload-Epoch` and `Upload-List-Head`,
//! the wraps reply and the missing reply. Must never panic or hang. The
//! input splits at newlines: the method, the path, then one header value;
//! each reply reader reads the whole input. A wrap route names only the
//! canonical spelling of its ids and a decimal epoch from 1; a header value
//! that reads is written back as it came, and two lines never read; a wraps
//! reply over 4 MiB is refused before it is parsed; a wraps or missing
//! reply that reads writes back and reads back the same.
#![no_main]

use larsal_proto::Error;
use larsal_proto::limits::{MAX_JSON, MAX_WRAPS_REPLY};
use larsal_proto::routes::{self, Match, Route};
use larsal_proto::share::{
    head_value, missing_reply, read_epoch, read_head, read_missing, read_wraps, wraps_reply,
};
use larsal_proto::wrap::to_json;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut lines = data.split(|b| *b == b'\n');
    let method = String::from_utf8_lossy(lines.next().unwrap_or_default());
    let path = String::from_utf8_lossy(lines.next().unwrap_or_default());
    let groups = routes::GROUPS;
    match routes::find(&method, &path) {
        Match::Route(Route::WrapPut(g, v, e, m) | Route::WrapDelete(g, v, e, m)) => {
            assert!(e >= 1);
            assert_eq!(format!("{groups}/{g}/vaults/{v}/wraps/{e}/{m}"), path);
        }
        Match::Route(Route::Wraps(g)) => assert_eq!(format!("{groups}/{g}/wraps"), path),
        Match::Route(Route::WrapsMissing(g)) => {
            assert_eq!(format!("{groups}/{g}/wraps/missing"), path);
        }
        _ => {}
    }
    let value = lines.next().unwrap_or_default();
    if let Some(e) = read_epoch(&[value]) {
        assert!(e >= 1);
        assert_eq!(e.to_string().as_bytes(), value);
    }
    if let Some(head) = read_head(&[value]) {
        assert!(head.0 >= 1);
        assert_eq!(head_value(&head).as_bytes(), value);
    }
    assert_eq!(read_epoch(&[value, value]), None);
    assert_eq!(read_head(&[value, value]), None);
    if data.len() > MAX_WRAPS_REPLY {
        assert_eq!(read_wraps(data), Err(Error::TooLarge));
    }
    if let Ok(items) = read_wraps(data) {
        let read: Vec<(_, u64, Vec<u8>)> = items
            .iter()
            .flatten()
            .filter_map(|i| {
                i.wrap
                    .as_ref()
                    .ok()
                    .map(|w| (i.vault_id, i.epoch, to_json(w)))
            })
            .collect();
        let again = wraps_reply(&read);
        if read.len() == items.len() && again.len() <= MAX_WRAPS_REPLY {
            assert_eq!(read_wraps(&again), Ok(items));
        }
    }
    if let Ok(missing) = read_missing(data) {
        let again = missing_reply(&missing);
        if again.len() <= MAX_JSON {
            assert_eq!(read_missing(&again), Ok(missing));
        }
    }
});
