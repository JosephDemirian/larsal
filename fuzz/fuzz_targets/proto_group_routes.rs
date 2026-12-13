//! Fuzz target `proto_group_routes` (E18-S2, SHR-02.8, SYN-01.15): the
//! group routes of larsal-proto's route match, the `from` segment and the
//! `If-Match` of an append, on arbitrary bytes as a hostile client sends
//! them. Must never panic or hang. The input splits at newlines: the
//! method, the path, then the `If-Match` lines up to an empty line, then
//! the `If-None-Match` lines. A group route names only the canonical
//! spelling of its id and of `from`, a decimal from 1; a `from` segment
//! that reads is that decimal; an `If-Match` that names a head reads back
//! from that head's ETag, and an append never goes on without `If-Match`.
#![no_main]

use larsal_proto::routes::{self, Match, PreconditionError, Route};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut lines = data.split(|b| *b == b'\n');
    let method = String::from_utf8_lossy(lines.next().unwrap_or_default());
    let raw_path = lines.next().unwrap_or_default();
    let path = String::from_utf8_lossy(raw_path);
    match routes::find(&method, &path) {
        Match::Route(Route::GroupEntries(g, from)) => {
            assert!(from >= 1);
            assert_eq!(format!("{}/{g}/entries/{from}", routes::GROUPS), path);
        }
        Match::Route(Route::GroupAppend(g)) => {
            assert_eq!(format!("{}/{g}/entries", routes::GROUPS), path);
        }
        Match::Route(Route::GroupCreate | Route::Groups) => assert_eq!(path, routes::GROUPS),
        _ => {}
    }
    if let Some(from) = routes::from_segment(raw_path) {
        assert!(from >= 1);
        assert_eq!(from.to_string().as_bytes(), raw_path);
    }
    let rest: Vec<&[u8]> = lines.collect();
    let (if_match, after) =
        rest.split_at(rest.iter().position(|l| l.is_empty()).unwrap_or(rest.len()));
    let if_none_match = after.get(1..).unwrap_or_default();
    match routes::entry_precondition(if_match, if_none_match) {
        Ok(Some(seq)) => {
            assert!(!if_match.is_empty() && if_none_match.is_empty());
            let tag = routes::etag(seq);
            assert_eq!(
                routes::entry_precondition(&[tag.as_bytes()], &[]),
                Ok(Some(seq))
            );
        }
        Ok(None) => assert!(!if_match.is_empty() && if_none_match.is_empty()),
        Err(PreconditionError::Required) => {}
        Err(PreconditionError::Bad) => assert!(!if_match.is_empty() || !if_none_match.is_empty()),
    }
    if if_match.is_empty() {
        assert!(routes::entry_precondition(if_match, if_none_match).is_err());
    }
});
