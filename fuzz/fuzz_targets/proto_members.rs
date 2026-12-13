//! Fuzz target `proto_members` (E18-S2, SHR-02.4, SHR-02.8, SHR-02 T18,
//! SYN-01.15): larsal-proto's member-list readers on arbitrary bytes, as a
//! hostile server or client gives them: an entry's record, the `{"entry"}`
//! body of a POST, the `entries` reply, the group list and an append's
//! reply. Must never panic or hang. An entry over 32 KiB is refused before
//! it is parsed, and a reply of more than 30 entries before any entry is
//! read; each record that reads is written back and reads back the same;
//! an entry that reads goes through SHR-02.6 on an empty list with the
//! family policy, and a refused one leaves the list as it was.
#![no_main]

use larsal_proto::Error;
use larsal_proto::limits::{MAX_ENTRIES, MAX_ENTRY, MAX_JSON};
use larsal_proto::members::{
    Appended, Entry, Family, State, entries_reply, entry_body, group_list, read_entries,
    read_entry_body, read_group_list,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_ENTRY {
        assert_eq!(Entry::read(data), Err(Error::TooLarge));
    }
    if let Ok(e) = Entry::read(data) {
        assert_eq!(Entry::read(&e.to_json()), Ok(e.clone()));
        assert_eq!(read_entry_body(&entry_body(&e)), Ok(e.clone()));
        let _ = e.hash();
        let mut s = State::new(e.group_id);
        let before = s.clone();
        if s.accept(&e, &Family).is_err() {
            assert_eq!(s, before, "a refused entry changes nothing");
        }
    }
    if let Ok(e) = read_entry_body(data) {
        assert_eq!(read_entry_body(&entry_body(&e)), Ok(e));
    }
    if let Ok(r) = read_entries(data) {
        assert!(data.len() <= MAX_JSON && r.entries.len() <= MAX_ENTRIES);
        if r.entries.iter().all(Result::is_ok) {
            let records: Vec<Vec<u8>> = r.entries.iter().flatten().map(Entry::to_json).collect();
            assert_eq!(read_entries(&entries_reply(&records, r.head)), Ok(r));
        }
    }
    if let Ok(list) = read_group_list(data) {
        assert_eq!(read_group_list(&group_list(&list)), Ok(list));
    }
    if let Ok(a) = Appended::read(data) {
        assert_eq!(Appended::read(&a.to_json()), Ok(a));
    }
});
