//! Rounds 10 and 11: every cleanup step goes through `custody::step`, which proves the node
//! it acts on in place, right before it acts (R1); a folder leaves the tree only empty
//! (R2); a taken node goes back only by the exact inverse of its step, to the place it
//! left, and when that cannot run nothing more moves (S1, S2); a stop seals its record
//! Aborted before its first put back, and the next unlock moves and removes nothing of it
//! but a folder node its ID proves (U1, U2, round 12). The guard (R5, S6) and the forward
//! list (U8, round 12) keep every other caller out; the probes (R6) are
//! Checker 1's round 9 probes, named for their card rows, with round 11's end states, and
//! the focused tests that kill PD2, PI, PL and PF, the step's re-read, a put back after a
//! failed seal and a resume's publish of a version the record does not prove; those of PC,
//! PG, R9b, R9c and G8, whose sites are on R1's paths and which only the sweep killed or
//! none did; and round 11's (S1, S2, S4, S7, S8): C1R10-01 (Checker 1's P9 and P2,
//! shortened), C1R10-02's Keep Both cut after its seal, C1R10-03 (Checker 1's P4,
//! shortened), CN16, C1R10-04 (Checker 1's P3), and the round 10 rows the S rulings left
//! without a focused kill: CN15 and CN21. CN13 and CN17 are retired in round 12: their
//! sites (restore_inner, roll_back_mkdir) are deleted by U1.

use super::common::{
    ENC, MAC, deflated, demo_bytes, dir_path, raw_name, raw_tree, seal_plain, sha256_hex,
};
use super::{Fx, SWAP_UNSUPPORTED, fx};
use crate::seam::{self, Point};
use crate::store::Op;
use crate::{Error, Kept, Kind, OpKind, OpState};
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// The crate's sources the guard reads, by file name.
const SOURCES: &[(&str, &str)] = &[
    ("write.rs", include_str!("../write.rs")),
    ("vault.rs", include_str!("../vault.rs")),
    ("read.rs", include_str!("../read.rs")),
    ("recovery.rs", include_str!("../recovery.rs")),
    ("budget.rs", include_str!("../budget.rs")),
    ("stores.rs", include_str!("../stores.rs")),
    ("content.rs", include_str!("../content.rs")),
    ("custody.rs", include_str!("../custody.rs")),
];

/// Every function that is a stop, a put back, a staging folder's close, a removal, a
/// move's old or made home, the tidy, or a resume arm (R1): none of them makes a store
/// call that moves or removes a node but through `custody::step`.
const CLEANUP_FNS: &[&str] = &[
    // The stop and its put backs.
    "stop",
    "settle",
    "run_back",
    "back_one",
    "empty_in_place",
    "step_as",
    "sync_as",
    "dir_conflict",
    "unpublish",
    // Staging, records, scratch.
    "close_staging",
    "drop_incomplete",
    "remove_own",
    "clear_journal_scratch",
    "scratch_copy",
    // RT-6: a killed session's scratch copy, at the next unlock.
    "sweep_scratch",
    "put_off",
    "tidy",
    "tidy_now",
    // A removal, a move's old and made home.
    "remove_content_dir",
    "take_old_home",
    "kept",
    "backup_of",
    // The resume.
    "resume_records",
    "resume_one",
    "resume_version",
    "resume_delete",
    "resume_rmdir",
    "resume_rename",
    "staging_of",
    "version_at",
    "clear_known",
    "aside_id",
    "clear_aside",
    "clear_proven",
    "hold",
    "drop_partial",
    "drop_look",
    "give_back_folder",
    "give_back_node",
    "proven_node",
];

/// The store calls that move or remove a node, as methods.
const MOVES: &[&str] = &[".rename(", ".rename_new(", ".swap(", ".remove(", ".rmdir("];

/// The same calls by path (`Steps::rename(Undo, ..)`, `<Undo as Steps>::remove(..)`).
const PATH_MOVES: &[&str] = &[
    "::rename(",
    "::rename_new(",
    "::swap(",
    "::remove(",
    "::rmdir(",
];

/// The calls whose result a cleanup must use (R1): the step itself and every function
/// made of it.
const RESULTS: &[&str] = &[
    "custody::step(",
    "custody::sync(",
    "empty_in_place(",
    "run_back(",
    "back_one(",
    "step_as(",
    "sync_as(",
    "give_back_node(",
    "give_back_folder(",
    "hold(",
    "close_staging(",
    "remove_content_dir(",
    "take_old_home(",
    "remove_own(",
    "clear_journal_scratch(",
    "clear_known(",
    "clear_aside(",
    "clear_proven(",
    "drop_partial(",
    "drop_look(",
    "unpublish(",
];

/// Matches that are no cleanup step outside `custody::step`, each with the lead's ruling
/// (R5): none.
const SKIP: &[(&str, &str, &str)] = &[];

/// The calls in a cleanup function named as a move that are no store call: the tidy's
/// atomic flag (`AtomicBool::swap`).
const NOT_STORE: &[&str] = &["self.unproven.swap("];

/// S6 (round 11): every non-test source of the crate but `custody.rs`, for the stopped
/// call's handle `Undo`.
const ALL: &[(&str, &str)] = &[
    ("write.rs", include_str!("../write.rs")),
    ("vault.rs", include_str!("../vault.rs")),
    ("read.rs", include_str!("../read.rs")),
    ("recovery.rs", include_str!("../recovery.rs")),
    ("budget.rs", include_str!("../budget.rs")),
    ("stores.rs", include_str!("../stores.rs")),
    ("content.rs", include_str!("../content.rs")),
    ("store.rs", include_str!("../store.rs")),
    ("seam.rs", include_str!("../seam.rs")),
    ("format.rs", include_str!("../format.rs")),
    ("names.rs", include_str!("../names.rs")),
    ("keys.rs", include_str!("../keys.rs")),
    ("limits.rs", include_str!("../limits.rs")),
    ("error.rs", include_str!("../error.rs")),
    ("lib.rs", include_str!("../lib.rs")),
    ("fuzz_door.rs", include_str!("../fuzz_door.rs")),
    ("test_counts.rs", include_str!("../test_counts.rs")),
    ("tidy_gate.rs", include_str!("../tidy_gate.rs")),
];

/// The lines of `store.rs` that define `Undo` (the type, its own methods, its seam event,
/// its `Steps`): the only other `Undo` names there.
const UNDO_DEFINED: &[&str] = &[
    "pub(crate) struct Undo;",
    "impl Undo {",
    "crate::seam::event(crate::seam::Mode::Undo, op, std::panic::Location::caller());",
    "Undo::note(Op::Journal);",
    "impl Steps for Undo {",
];

/// S6 (round 11; CN9c): each `Undo` name in `files` that is neither the first argument of
/// `custody::step` or `custody::sync`, nor an import that does not rename it, nor one of
/// `store.rs`'s own definitions. `seam.rs`'s test module (the event's `Mode::Undo`) is
/// test code, so it is left out.
fn undo_names(files: &[(&str, &str)]) -> Vec<String> {
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let mut found = Vec::new();
    for (file, text) in files {
        let text = text.split("#[cfg(test)]\nmod on").next().unwrap_or(text);
        let code: String = code_lines(text)
            .into_iter()
            .map(|(_, l)| format!("{l}\n"))
            .collect();
        for (at, _) in code.match_indices("Undo") {
            if word(code[..at].chars().next_back()) || word(code[at + 4..].chars().next()) {
                continue;
            }
            let start = code[..at].rfind('\n').map_or(0, |i| i + 1);
            let line = code[start..].lines().next().unwrap_or("").trim();
            let before = code[..at].trim_end();
            let argument = before.ends_with("custody::step(") || before.ends_with("custody::sync(");
            let import = line.starts_with("use ") && !line.contains(" as ");
            let defined = *file == "store.rs" && UNDO_DEFINED.contains(&line);
            if !(argument || import || defined) {
                found.push(format!("{file}: {line}"));
            }
        }
    }
    found
}

/// A file's code lines with their 1-based numbers: comment lines left out.
fn code_lines(text: &str) -> Vec<(usize, &str)> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//"))
        .map(|(i, l)| (i + 1, l))
        .collect()
}

/// The named function each line of `text` is in (`""` above the first).
fn functions(text: &str) -> Vec<String> {
    let mut now = String::new();
    text.lines()
        .map(|l| {
            let t = l.trim_start();
            let t = t
                .strip_prefix("pub(crate) ")
                .or_else(|| t.strip_prefix("pub "))
                .unwrap_or(t);
            if let Some(rest) = t.strip_prefix("fn ") {
                now = rest
                    .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .next()
                    .unwrap()
                    .to_owned();
            }
            now.clone()
        })
        .collect()
}

/// The receiver of a method call at byte `at` of `line`, or of the line above when the
/// call starts its line.
fn receiver<'a>(line: &'a str, above: &'a str, at: usize) -> &'a str {
    let before = line[..at].trim();
    if before.is_empty() {
        above.trim()
    } else {
        before
    }
}

/// FIL-06.7, R5 (round 10): a guard on the crate's text, built as the store-call guard.
/// Red on a rename, swap, remove or rmdir through `Undo` or a cleanup step's handle
/// (`by`) anywhere but in `custody::step`; on any such store call, through any handle, in
/// a cleanup or resume function; on a function that calls the cleanup step and is not on
/// the cleanup list; and on a cleanup step's result thrown away (`let _`, `.ok()`,
/// `.is_ok()`, `drop(`). Its skip list starts empty.
#[test]
fn fil06_t07_r5_every_cleanup_step_goes_through_the_custody_step() {
    let mut found = Vec::new();
    for (file, text) in SOURCES {
        let names = functions(text);
        let lines: Vec<&str> = text.lines().collect();
        for (n, line) in code_lines(text) {
            let func = names[n - 1].as_str();
            let above = if n > 1 { lines[n - 2] } else { "" };
            let calls = MOVES
                .iter()
                .flat_map(|c| {
                    line.match_indices(c)
                        .map(|(at, _)| (receiver(line, above, at), false))
                })
                .chain(PATH_MOVES.iter().flat_map(|c| {
                    line.match_indices(c)
                        .map(|(at, _)| (line[..at].trim(), true))
                }));
            for (by, path) in calls {
                let step = if path {
                    by.ends_with("Steps") || by.ends_with("Steps>") || by.ends_with("Undo")
                } else {
                    by.ends_with("Undo") || by.ends_with("by") || by.contains("Steps::")
                };
                let in_cleanup = CLEANUP_FNS.contains(&func);
                // Round 11 (R5r): in a cleanup or resume function, a move through any
                // handle, whatever its name, is a store call; only the tidy's atomic flag
                // swaps there.
                let store = step
                    || by.ends_with("fwd")
                    || by.ends_with("fwd()")
                    || (path && by.ends_with("Fwd"))
                    || (in_cleanup && !NOT_STORE.iter().any(|t| line.contains(t)));
                let in_step = *file == "custody.rs" && func == "step";
                let skip = SKIP
                    .iter()
                    .any(|(f, text, _)| f == file && line.contains(text));
                if store && !in_step && !skip && (step || in_cleanup) {
                    found.push(format!("{file}:{n} {func}: {}", line.trim()));
                }
            }
            if (line.contains("custody::step(") || line.contains("custody::sync("))
                && *file != "custody.rs"
                && !CLEANUP_FNS.contains(&func)
            {
                found.push(format!(
                    "{file}:{n} {func} is no cleanup function: {}",
                    line.trim()
                ));
            }
        }
        // Each statement that holds a cleanup call: its result is used.
        let code: String = code_lines(text)
            .into_iter()
            .map(|(_, l)| format!("{l}\n"))
            .collect();
        for statement in code.split(';') {
            if !RESULTS.iter().any(|c| statement.contains(c)) {
                continue;
            }
            for thrown in ["let _", ".ok()", ".is_ok()", "drop("] {
                if statement.contains(thrown) {
                    found.push(format!(
                        "{file}: a cleanup step's result thrown away ({thrown}): {}",
                        statement.trim()
                    ));
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "cleanup steps outside custody::step: {found:#?}"
    );
    // S6 (round 11): the stopped call's handle is named only as a step's first argument.
    let named = undo_names(ALL);
    assert!(
        named.is_empty(),
        "Undo named but as custody::step's or custody::sync's first argument: {named:#?}"
    );
    // The list names only functions there are (so none is checked under an old name).
    let all: Vec<String> = SOURCES.iter().flat_map(|(_, t)| functions(t)).collect();
    for name in CLEANUP_FNS {
        assert!(all.iter().any(|f| f == name), "no function {name}");
    }
    // And the step is where it says: `custody::step` makes each kind of move.
    let custody = SOURCES.iter().find(|(f, _)| *f == "custody.rs").unwrap().1;
    for call in ["by.rename(", "by.swap(", "by.remove(", "by.rmdir("] {
        assert!(custody.contains(call), "custody.rs makes no {call}");
    }
}

/// U8 (round 12; C1R11-08): the functions of the crate's non-test code, outside custody.rs
/// and store.rs, that make a store call through `Fwd` that changes the store, each with its
/// card row: the forward path (a resume's own steps go through `custody::step`; V1, round
/// 13: no resume arm calls `switch_home` any more).
/// Deny by default: a new helper with such a call fails the guard until it is named here,
/// with its row.
const FORWARD: &[(&str, &str, &str)] = &[
    (
        "budget.rs",
        "locked_high",
        "FIL-06.16 the header budget's ledger",
    ),
    (
        "budget.rs",
        "write_copy",
        "FIL-06.16 the header budget's ledger copy",
    ),
    (
        "read.rs",
        "copy_verified",
        "FIL-06.13 the verified recovery copy",
    ),
    ("read.rs", "save_to", "FIL-02.13 Save Out's commit"),
    (
        "read.rs",
        "scratch_copy",
        "FIL-06.6 the private scratch copy",
    ),
    ("recovery.rs", "save", "FIL-06.7 the journal record"),
    (
        "stores.rs",
        "private_child",
        "FIL-06.13 a private local store",
    ),
    (
        "vault.rs",
        "fill_new_folder",
        "FIL-04.10 a new folder's first parts",
    ),
    (
        "vault.rs",
        "make_content_dir",
        "FIL-04.10 a directory's content folder",
    ),
    ("vault.rs", "write_new", "FIL-04.10 a new small file"),
    (
        "write.rs",
        "new_staging",
        "FIL-06.7 the private staging folder",
    ),
    ("write.rs", "begin", "FIL-06.7 the record before any change"),
    ("write.rs", "seal_to_staging", "FIL-04.5 a new whole file"),
    ("write.rs", "publish", "FIL-06.7 the exclusive publish"),
    ("write.rs", "short_home", "FIL-04.1 a shortened name's home"),
    ("write.rs", "swap_in_new", "FIL-06.6 an update's swap"),
    (
        "write.rs",
        "swap_unsupported",
        "FIL-06.6 the swap call's probe",
    ),
    (
        "write.rs",
        "swap_probe_call",
        "FIL-06.6 the swap probe (R3-4)",
    ),
    ("write.rs", "keep_base", "FIL-06.13 the base copy"),
    (
        "write.rs",
        "remove_duplicate",
        "FIL-06.10 Keep Both's duplicate",
    ),
    ("write.rs", "admit_copy", "FIL-06.11 an admitted version"),
    ("write.rs", "make_dir_steps", "FIL-04.10 a new folder"),
    (
        "write.rs",
        "switch_home",
        "FIL-06.7 a move; FIL-06.10 Keep Both's move",
    ),
    ("write.rs", "delete_steps", "FIL-06.12 a file delete"),
    ("write.rs", "delete_dir_steps", "FIL-06.12 a folder delete"),
    ("write.rs", "rmdir_look", "FIL-06.12 a folder delete's look"),
    (
        "write.rs",
        "recovery_discard",
        "FIL-06.14 the reviewed discard",
    ),
];

/// The `Fwd` calls that change the store (U8).
const FWD_CHANGES: &[&str] = &[
    "create",
    "write",
    "sync",
    "rename",
    "rename_new",
    "swap",
    "remove",
    "mkdir",
    "rmdir",
    "journal",
    "drop_record",
];

/// The identifier that ends at byte `end` of `text`.
fn word_before(text: &str, end: usize) -> &str {
    let start = text[..end]
        .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
        .map_or(0, |i| i + 1);
    &text[start..end]
}

/// What stands before each `Fwd` with `after` behind it, its path left out however it is
/// written: `fwd:` of `fwd: crate::store::Fwd<` (C1-10, mutant G2).
fn before_fwd<'a>(text: &'a str, after: &'a str) -> impl Iterator<Item = &'a str> {
    let path = |c: char| c.is_alphanumeric() || matches!(c, '_' | ':');
    text.match_indices(after)
        .filter_map(|(at, _)| text[..at].strip_suffix("Fwd"))
        .map(move |head| head.trim_end_matches(path).trim_end())
}

/// The methods of `files` that give a `Fwd`: `fwd` itself and any wrapper of it, however short,
/// by the last word of its return type (C1R14-05, mutant N8b; C1-10).
fn fwd_givers(files: &[(&str, &str)]) -> Vec<String> {
    let mut givers: Vec<String> = Vec::new();
    for (_, text) in files {
        for head in before_fwd(text, "<").filter(|head| head.ends_with("->")) {
            let Some(f) = head.rfind("fn ") else {
                continue;
            };
            let word = |c: &char| c.is_alphanumeric() || *c == '_';
            givers.push(head[f + 3..].chars().take_while(word).collect());
        }
    }
    givers.sort();
    givers.dedup();
    givers
}

/// The names `text` binds to a `Fwd`: `name: Fwd<`, `let name = Fwd::`, and (W4, round 14;
/// C1R13-06, mutant N8) `let name =` a call of a method of `givers`.
fn fwd_names(text: &str, givers: &[String]) -> Vec<String> {
    let mut names: Vec<&str> = Vec::new();
    let typed = before_fwd(text, "<").filter_map(|head| head.strip_suffix(':'));
    names.extend(typed.map(|head| word_before(head, head.len())));
    let mut given: Vec<&str> = before_fwd(text, "::").collect();
    for giver in givers {
        for form in ["self.", "Self::", "Vault::"] {
            let call = format!("{form}{giver}(");
            given.extend(
                text.match_indices(&call)
                    .map(|(at, _)| text[..at].trim_end()),
            );
        }
    }
    for head in given {
        let Some(head) = head.strip_suffix('=').map(str::trim_end) else {
            continue;
        };
        let name = word_before(head, head.len());
        if head[..head.len() - name.len()].trim_end().ends_with("let") {
            names.push(name);
        }
    }
    names.retain(|n| !n.is_empty());
    names.into_iter().map(str::to_owned).collect()
}

/// U8: each store call through `Fwd` that changes the store, by file, line and function.
fn fwd_calls(files: &[(&str, &str)]) -> Vec<(String, usize, String, String)> {
    let mut found = Vec::new();
    let givers = fwd_givers(files);
    for (file, text) in files {
        if matches!(*file, "custody.rs" | "store.rs") {
            continue;
        }
        let text = text.split("#[cfg(test)]\nmod ").next().unwrap_or(text);
        let bound = fwd_names(text, &givers);
        let names = functions(text);
        let lines: Vec<&str> = text.lines().collect();
        for (n, line) in code_lines(text) {
            let above = if n > 1 { lines[n - 2] } else { "" };
            for call in FWD_CHANGES {
                for (at, _) in line.match_indices(&format!(".{call}(")) {
                    let by = receiver(line, above, at);
                    let last = by.rsplit(['.', ' ', '(', '&', '!']).next().unwrap_or("");
                    let given = by.strip_suffix("()").or(by.strip_suffix("(self)"));
                    let giver = given.map_or("", |g| word_before(g, g.len()));
                    if givers.iter().any(|g| g == giver) || bound.iter().any(|b| b == last) {
                        found.push((file.to_string(), n, names[n - 1].clone(), call.to_string()));
                    }
                }
                if line.contains(&format!("Fwd::{call}(")) {
                    found.push((file.to_string(), n, names[n - 1].clone(), call.to_string()));
                }
            }
        }
    }
    found
}

/// FIL-06.7, U8 (round 12; C1R11-08): deny by default. Every store call through `Fwd` that
/// changes the store (create, write, sync, every rename and swap, remove, mkdir, rmdir, the
/// journal save, drop_record) in the crate's non-test code outside custody.rs and store.rs
/// is in a function of FORWARD, named there with its card row; a new helper with such a
/// call is red until it is added by name, with its row (mutants M8all, M13). And each
/// FORWARD row names a function that makes such a call, so no row stays for a function
/// gone.
#[test]
fn fil06_t07_u8_every_fwd_store_change_is_on_the_forward_list() {
    let calls = fwd_calls(ALL);
    let outside: Vec<_> = calls
        .iter()
        .filter(|(f, _, func, _)| !FORWARD.iter().any(|(ff, fn_, _)| ff == f && fn_ == func))
        .map(|(f, n, func, call)| format!("{f}:{n} {func}: .{call}("))
        .collect();
    assert!(
        outside.is_empty(),
        "Fwd store calls outside the FORWARD list: {outside:#?}"
    );
    for (file, func, row) in FORWARD {
        assert!(
            calls.iter().any(|(f, _, fn_, _)| f == file && fn_ == func),
            "FORWARD names {file} {func} ({row}), which makes no Fwd store change"
        );
    }
    // scratch_copy is on both by its two halves: it writes the private scratch copy
    // forward (FIL-06.6) and removes its own partial copy through the cleanup step.
    const BOTH: &[&str] = &["scratch_copy"];
    assert!(
        !CLEANUP_FNS
            .iter()
            .filter(|c| !BOTH.contains(*c))
            .any(|c| FORWARD.iter().any(|(_, f, _)| f == c)),
        "a function on both lists"
    );
}

/// U8 (C1-10): a method gives a `Fwd` by the last word of its return type, however its path is
/// written, also from another file, and what it gives is bound whether a `let` names it or the
/// call is made on it at once. Each helper below removes a node outside the FORWARD list.
#[test]
fn fil06_t07_u8_a_fwd_is_bound_however_its_path_is_written() {
    let wrapper = "fn quiet(&self) -> crate::store::Fwd<'_> {\n    self.fwd()\n}\n";
    for body in [
        "fn helper(&self) {\n    let by = self.quiet();\n    by.remove(dir, name);\n}\n",
        "fn helper(&self) {\n    self.quiet().remove(dir, name);\n}\n",
        "fn helper(by: crate::store::Fwd<'_>) {\n    by.remove(dir, name);\n}\n",
        "fn helper() {\n    let by = crate::store::Fwd::of(flag);\n    by.remove(dir, name);\n}\n",
    ] {
        let calls = fwd_calls(&[("read.rs", wrapper), ("write.rs", body)]);
        let found: Vec<_> = calls
            .iter()
            .map(|(f, _, func, call)| (&f[..], &func[..], &call[..]))
            .collect();
        assert_eq!(found, [("write.rs", "helper", "remove")], "{body}");
    }
}

/// V6 (round 13; C1R12-07, mutant V9g): the `Steps` trait is named only in custody.rs and
/// store.rs, so no helper elsewhere is generic over it (`impl Steps`, `S: Steps`, `dyn
/// Steps`, an alias): a store change outside them goes through `custody::step`, `Undo` (S6)
/// or a `Fwd` the U8 guard binds by name.
#[test]
fn fil06_t07_v6_no_helper_elsewhere_is_generic_over_steps() {
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let mut found = Vec::new();
    for (file, text) in ALL {
        if matches!(*file, "custody.rs" | "store.rs") {
            continue;
        }
        let text = text.split("#[cfg(test)]\nmod ").next().unwrap_or(text);
        for (n, line) in code_lines(text) {
            for (at, _) in line.match_indices("Steps") {
                if !word(line[..at].chars().next_back()) && !word(line[at + 5..].chars().next()) {
                    found.push(format!("{file}:{n}: {}", line.trim()));
                }
            }
        }
    }
    // W4 (round 14; C1R13-05, mutant N21): nor does custody.rs or store.rs give it another
    // name: no `pub use` of Steps (an alias) and no trait built on it (a sub-trait).
    let own = [
        ("custody.rs", include_str!("../custody.rs")),
        ("store.rs", include_str!("../store.rs")),
    ];
    for (file, text) in own {
        let text = text.split("#[cfg(test)]\nmod ").next().unwrap_or(text);
        for (n, line) in code_lines(text) {
            let l = line.trim_start();
            let alias = l.starts_with("pub") && l.contains("use ") && l.contains("Steps");
            let sub = l.contains("trait ") && l.contains("Steps") && !l.contains("trait Steps");
            if alias || sub {
                found.push(format!("{file}:{n}: {}", line.trim()));
            }
        }
        // C1R14-05 (mutants N21b, N21c): each `use` and each trait's head whole, however
        // many lines it takes: a public `use` that names Steps, a trait built on it.
        let code: String = code_lines(text)
            .into_iter()
            .map(|(_, l)| format!("{l}\n"))
            .collect();
        let one = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
        for (at, _) in code.match_indices("use ") {
            let before = code[..at].trim_end();
            let item = &code[at..];
            let item = one(&item[..item.find(';').unwrap_or(item.len())]);
            if (before.ends_with("pub") || before.ends_with(')')) && item.contains("Steps") {
                found.push(format!("{file}: pub {item}"));
            }
        }
        for (at, _) in code.match_indices("trait ") {
            let item = &code[at..];
            let item = one(&item[..item.find(['{', ';']).unwrap_or(item.len())]);
            if item.contains("Steps") && !item.starts_with("trait Steps") {
                found.push(format!("{file}: {item}"));
            }
        }
    }
    assert!(
        found.is_empty(),
        "Steps named outside custody.rs and store.rs: {found:#?}"
    );
}

fn go() -> impl FnMut(crate::Phase, u64) -> bool {
    |_, _| true
}

fn long_name() -> String {
    format!("{}.bin", "l".repeat(226))
}

/// The raw path of a top-level name: the node itself (a shortened name's home).
fn top_node(fx: &Fx, name: &str, short: bool) -> PathBuf {
    let stored = raw_name(&ENC, &MAC, b"", name);
    let dir = fx.path.join(dir_path(&ENC, &MAC, b""));
    if short {
        dir.join(deflated(&stored))
    } else {
        dir.join(stored)
    }
}

/// The staging folders in the vault folder now.
pub(super) fn stagings(path: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(path)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".larsal-staging-")
        })
        .map(|e| e.path())
        .collect()
}

/// Every file below the vault folder whose bytes are `bytes`, by path relative to it.
fn where_is(fx: &Fx, bytes: &[u8]) -> Vec<String> {
    let want = sha256_hex(bytes);
    raw_tree(&fx.path)
        .into_iter()
        .filter(|(_, v)| *v == want)
        .map(|(k, _)| k)
        .collect()
}

/// Replaces the file at `at` by another node with `bytes`: a new inode, as another writer.
fn replace_file(at: &Path, bytes: &[u8]) {
    std::fs::remove_file(at).unwrap();
    std::fs::write(at, bytes).unwrap();
}

/// Arms a stop: once `armed` is set (by a hook), the next journal save's ask first runs
/// `plant`, then revokes.
fn stop_at_next_journal(armed: &Rc<Cell<bool>>, plant: impl FnOnce() + 'static) {
    let (a, mut plant) = (Rc::clone(armed), Some(plant));
    seam::at_points(move |p, _| {
        if a.get()
            && p == Point::Ask(Op::Journal)
            && let Some(plant) = plant.take()
        {
            plant();
            return true;
        }
        false
    });
}

/// Sets `armed` at the named point `at`.
fn arm_at(armed: &Rc<Cell<bool>>, at: &'static str) {
    let a = Rc::clone(armed);
    seam::at_every_point(move |now| {
        if now == at {
            a.set(true);
        }
    });
}

/// The states of the records of `kind`, as the store lists them now.
fn states(fx: &Fx, kind: OpKind) -> Vec<Option<OpState>> {
    fx.vault
        .recovery_items()
        .unwrap()
        .into_iter()
        .filter(|i| i.kind == Some(kind))
        .map(|i| i.state)
        .collect()
}

/// FIL-06.7, FIL-06.11 (C1R9-01, R1, R2): a shortened create's put back finds another
/// writer's version in the published home as its CONTENTS. The put back proves CONTENTS
/// in place before anything moves, so nothing moves: the home stays at the name with the
/// other writer's version and its INFLATED, the staging folder stays (S2, round 11), and
/// the answer is Uncertain; the next unlock says Uncertain too (S4).
#[test]
fn fil06_t07_fil06_t11_c1r9_01_a_short_put_back_leaves_another_writers_contents() {
    let mut fx = fx("r10-short");
    let root = fx.root();
    let home = top_node(&fx, &long_name(), true);
    let theirs = b"another writer's version under the shortened name".to_vec();
    let armed = Rc::new(Cell::new(false));
    arm_at(&armed, "create.after_publish");
    let (h, t) = (home.clone(), theirs.clone());
    stop_at_next_journal(&armed, move || replace_file(&h.join("contents.c9r"), &t));
    let data = demo_bytes(5_000, 3);
    let got = fx
        .vault
        .create_file(
            &root,
            &long_name(),
            &mut &data[..],
            data.len() as u64,
            &mut go(),
        )
        .map(drop);
    seam::clear();
    assert!(armed.get(), "the plant was made");
    assert_eq!(got, Err(Error::Uncertain), "the answer");
    assert_eq!(
        std::fs::read(home.join("contents.c9r")).unwrap(),
        theirs,
        "the other writer's version stays at the name (it is at {:?})",
        where_is(&fx, &theirs)
    );
    assert!(home.join("name.c9s").is_file(), "with its INFLATED");
    assert_eq!(where_is(&fx, &theirs).len(), 1, "nowhere else");
    assert!(
        !fx.no_staging_left(),
        "S2: a put back that cannot run keeps the staging folder"
    );
    fx.reopen();
    assert!(
        fx.vault.records_stopped(),
        "S4: the next unlock says Uncertain"
    );
    assert_eq!(states(&fx, OpKind::Create), vec![Some(OpState::Aborted)]);
    assert_eq!(std::fs::read(home.join("contents.c9r")).unwrap(), theirs);
}

/// FIL-06.7 (C1R9-02, R2): a three-step move's made home holds another writer's node when
/// the stop comes. The object goes back to its place; the home leaves the tree only empty,
/// so it stays, with the other writer's node and its INFLATED, readable by its name after
/// the next unlock; the staging folder stays (S2, round 11); the answer is Uncertain, and
/// the next unlock says Uncertain (S4).
#[test]
fn fil06_t07_c1r9_02_a_made_home_with_another_writers_node_stays_readable() {
    let mut fx = fx("r10-made");
    let root = fx.root();
    let node = fx.write(&root, "u.bin", &demo_bytes(5_000, 5));
    let object = std::fs::read(top_node(&fx, "u.bin", false)).unwrap();
    let target = top_node(&fx, &long_name(), true);
    let theirs = b"another writer's node inside the new home".to_vec();
    let armed = Rc::new(Cell::new(false));
    let (a, t, b) = (Rc::clone(&armed), target.clone(), theirs.clone());
    seam::at_every_point(move |now| {
        if now == "rename.after_partial" && !a.get() {
            std::fs::write(t.join("planted.c9r"), &b).unwrap();
            a.set(true);
        }
    });
    stop_at_next_journal(&armed, || {});
    let got = fx.vault.rename(&node, &root, &long_name()).map(drop);
    seam::clear();
    assert!(armed.get(), "the plant was made");
    assert_eq!(got, Err(Error::Uncertain), "the answer");
    assert_eq!(
        std::fs::read(target.join("planted.c9r")).unwrap(),
        theirs,
        "the other writer's node stays in the tree"
    );
    assert!(
        target.join("name.c9s").is_file(),
        "the home keeps its INFLATED"
    );
    assert_eq!(
        std::fs::read(top_node(&fx, "u.bin", false)).unwrap(),
        object,
        "the object is back at its place"
    );
    assert!(
        !fx.no_staging_left(),
        "S2: a put back that cannot run keeps the staging folder"
    );
    fx.reopen();
    assert!(
        fx.vault.records_stopped(),
        "S4: the next unlock says Uncertain"
    );
    assert_eq!(states(&fx, OpKind::Rename), vec![Some(OpState::Aborted)]);
    let names = fx.names(&fx.root());
    assert!(
        names.iter().any(|(n, _)| *n == long_name()),
        "the home reads by its name: {names:?}"
    );
    assert!(names.contains(&("u.bin".to_owned(), Kind::File)));
}

/// A valid child item `name` in the content folder `content` of directory `id`.
fn plant_child(content: &Path, id: &[u8], name: &str, bytes: &[u8]) {
    std::fs::write(
        content.join(raw_name(&ENC, &MAC, id, name)),
        seal_plain(&ENC, bytes),
    )
    .unwrap();
}

/// FIL-06.7 (C1R9-03, R2): a new folder stopped at its Done record while another writer's
/// item sits in its content folder. The content folder leaves the tree only empty, so it
/// stays with its BACKUP, the node stays with it, the staging folder stays (S2, round 11),
/// and the answer is Uncertain, never Locked; the next unlock says Uncertain (S4), and
/// after it the item is listed by its name.
#[test]
fn fil06_t07_c1r9_03_a_stopped_new_folder_keeps_another_writers_child() {
    let mut fx = fx("r10-mkdir");
    let root = fx.root();
    let node_at = top_node(&fx, "d", false);
    let armed = Rc::new(Cell::new(false));
    let content: Rc<std::cell::RefCell<Option<PathBuf>>> = Rc::default();
    let (a, c, n, p) = (
        Rc::clone(&armed),
        Rc::clone(&content),
        node_at.clone(),
        fx.path.clone(),
    );
    seam::at_every_point(move |now| {
        if now == "mkdir.after_link" && !a.get() {
            let id = std::fs::read(n.join("dir.c9r")).unwrap();
            let at = p.join(dir_path(&ENC, &MAC, &id));
            plant_child(&at, &id, "child.bin", b"another writer's child");
            *c.borrow_mut() = Some(at);
            a.set(true);
        }
    });
    stop_at_next_journal(&armed, || {});
    let got = fx.vault.make_dir(&root, "d").map(drop);
    seam::clear();
    assert!(armed.get(), "the plant was made");
    assert_eq!(got, Err(Error::Uncertain), "Uncertain, not Locked");
    let content = content.borrow().clone().unwrap();
    assert!(node_at.join("dir.c9r").is_file(), "the node stays");
    assert!(content.join("dirid.c9r").is_file(), "its BACKUP stays");
    assert!(
        !fx.no_staging_left(),
        "S2: a put back that cannot run keeps the staging folder"
    );
    fx.reopen();
    assert!(
        fx.vault.records_stopped(),
        "S4: the next unlock says Uncertain"
    );
    assert_eq!(states(&fx, OpKind::Mkdir), vec![Some(OpState::Aborted)]);
    let d = fx.find(&fx.root(), "d").node;
    assert_eq!(
        fx.names(&d),
        vec![("child.bin".to_owned(), Kind::File)],
        "the child is listed by its name"
    );
}

/// FIL-06.7 (C1R9-03, R2, R4; U1, round 12): the same with a crash right after the stop's
/// seal: the next unlock moves and removes nothing of the Aborted record, so the content
/// folder, the node and the staging folder stay as the crash left them; the unlock says
/// Uncertain. And a crash before the node is published, with the item already in the
/// content folder: the resume's Mkdir branch keeps that content folder, item and BACKUP
/// byte for byte, and says Uncertain.
#[test]
fn fil06_t07_c1r9_03_a_crashed_new_folder_keeps_another_writers_child() {
    for after_seal in [true, false] {
        let mut fx = fx("r10-mkdir-crash");
        let root = fx.root();
        let node_at = top_node(&fx, "d", false);
        let had = content_folders(&fx.path);
        let armed = Rc::new(Cell::new(false));
        let content: Rc<std::cell::RefCell<Option<PathBuf>>> = Rc::default();
        let (a, c, n, p) = (
            Rc::clone(&armed),
            Rc::clone(&content),
            node_at.clone(),
            fx.path.clone(),
        );
        seam::at_every_point(move |now| {
            if after_seal && now == "mkdir.after_link" && !a.get() {
                let id = std::fs::read(n.join("dir.c9r")).unwrap();
                let at = p.join(dir_path(&ENC, &MAC, &id));
                plant_child(&at, &id, "child.bin", b"another writer's child");
                *c.borrow_mut() = Some(at);
                a.set(true);
            }
            if !after_seal && now == "mkdir.after_content" && !a.get() {
                // The content folder this call just made: the one new `d/XX/YYYY`.
                let at = content_folders(&p).difference(&had).next().unwrap().clone();
                std::fs::write(at.join("child-planted.c9r"), b"another writer's child").unwrap();
                *c.borrow_mut() = Some(at);
                a.set(true);
            }
        });
        let point = if after_seal {
            stop_at_next_journal(&armed, || seam::crash_at("stop.after_seal"));
            "stop.after_seal"
        } else {
            seam::crash_at("mkdir.after_content");
            "mkdir.after_content"
        };
        let got = fx.vault.make_dir(&root, "d").map(drop);
        let crashed = seam::crashed();
        seam::clear();
        assert!(armed.get(), "{point}: the plant was made");
        assert!(crashed, "{point}: the crash came ({got:?})");
        let content = content.borrow().clone().unwrap();
        let before = raw_tree(&content);
        let left = vault_tree(&fx.path);
        fx.reopen();
        assert!(
            fx.vault.records_stopped(),
            "{point}: the unlock says Uncertain"
        );
        assert_eq!(states(&fx, OpKind::Mkdir), vec![Some(OpState::Aborted)]);
        assert_eq!(raw_tree(&content), before, "{point}: item and BACKUP kept");
        assert!(content.join("dirid.c9r").is_file(), "{point}: its BACKUP");
        if after_seal {
            let d = fx.find(&fx.root(), "d").node;
            assert_eq!(
                fx.names(&d),
                vec![("child.bin".to_owned(), Kind::File)],
                "{point}: the child is listed by its name"
            );
        }
        // U1 (round 12): the next unlock moves and removes nothing of the record (it made
        // no folder node to give back): the tree and the staging folder as the crash left
        // them.
        assert_eq!(vault_tree(&fx.path), left, "{point}: nothing moved or went");
    }
}

/// The user's tree and every staging folder, by path relative to the vault folder, each
/// file with its SHA-256 and each folder as `path/` (U1's snapshot).
fn vault_tree(path: &Path) -> std::collections::BTreeMap<String, String> {
    raw_tree(path)
        .into_iter()
        .filter(|(k, _)| k.starts_with("d/") || k.starts_with(".larsal-staging-"))
        .collect()
}

/// Every content folder `d/XX/YYYY` below the vault folder now.
fn content_folders(path: &Path) -> std::collections::BTreeSet<PathBuf> {
    let mut all = std::collections::BTreeSet::new();
    for first in std::fs::read_dir(path.join("d"))
        .unwrap()
        .filter_map(Result::ok)
    {
        for second in std::fs::read_dir(first.path())
            .unwrap()
            .filter_map(Result::ok)
        {
            all.insert(second.path());
        }
    }
    all
}

/// A version of `u.bin` below the new one (its digest begins 0000), as another writer's.
pub(super) fn x_below() -> Vec<u8> {
    for seed in 0u8..=255 {
        for len in 1..=1024usize {
            let raw = seal_plain(&ENC, &demo_bytes(len, seed));
            if sha256_hex(&raw).starts_with("0000") {
                return raw;
            }
        }
    }
    panic!("no low version")
}

/// An update of `u.bin` over another writer's version X (below the new one) put at the
/// name at the swap, stopped by a lock at its Done record's ask: the stop seals the record
/// Aborted, then puts back last first; a crash comes after the `crash_after`-th put back.
/// Returns the fx (not yet unlocked again), X, and the name's raw path.
fn update_over_x_crash(tag: &str, no_swap: bool, crash_after: usize) -> (Fx, Vec<u8>, PathBuf) {
    let fx = fx(tag);
    let root = fx.root();
    let node = fx.write(&root, "u.bin", &demo_bytes(5_000, 6));
    let base = fx.digest(&node);
    let at = top_node(&fx, "u.bin", false);
    let x = x_below();
    let (planted, swapped) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)));
    let backs = Rc::new(Cell::new(0usize));
    let (p, s, k, xa, xb) = (
        Rc::clone(&planted),
        Rc::clone(&swapped),
        Rc::clone(&backs),
        at.clone(),
        x.clone(),
    );
    seam::at_every_point(move |now| {
        if now == "update.swap" && !p.get() {
            std::fs::write(&xa, &xb).unwrap();
            p.set(true);
        }
        if now == "update.after_swap" {
            s.set(true);
        }
        if now == "stop.put_back" {
            k.set(k.get() + 1);
            if k.get() == crash_after {
                seam::crash_at("stop.put_back");
            }
        }
    });
    if no_swap {
        SWAP_UNSUPPORTED.with(|s| s.set(true));
        seam::fail_at("update.swap", Error::Io);
    }
    // After the swap: Published (1), then the Done record (2), where the lock comes.
    let (s2, asks) = (Rc::clone(&swapped), Rc::new(Cell::new(0usize)));
    let n = Rc::clone(&asks);
    seam::at_points(move |point, _| {
        if s2.get() && point == Point::Ask(Op::Journal) {
            n.set(n.get() + 1);
            return n.get() == 2;
        }
        false
    });
    let edit = demo_bytes(4_000, 7);
    let got = fx
        .vault
        .update_file(&node, &base, &mut &edit[..], edit.len() as u64, &mut go())
        .map(drop);
    let crashed = seam::crashed();
    seam::clear();
    SWAP_UNSUPPORTED.with(|s| s.set(false));
    assert!(planted.get(), "{tag}: X was put at the name");
    assert!(
        crashed,
        "{tag}: the crash came after put back {crash_after} ({got:?}, {} put backs)",
        backs.get()
    );
    (fx, x, at)
}

/// The end state an update over X stopped and cut by a crash among its put backs reaches
/// (U1, round 12): the next unlock moves and removes nothing (an update takes no folder
/// node): the tree and the staging folder as the crash left them, X where the crash left
/// it, the Update listed Aborted, and the unlock says Uncertain.
fn held_as_left(mut fx: Fx, x: &[u8], label: &str) {
    let staged = stagings(&fx.path);
    assert_eq!(
        staged.len(),
        1,
        "{label}: the crash left its staging folder"
    );
    let left = vault_tree(&fx.path);
    let x_at = where_is(&fx, x);
    assert_eq!(x_at.len(), 1, "{label}: X once, where the crash left it");
    fx.reopen();
    assert!(
        fx.vault.records_stopped(),
        "{label}: the unlock says Uncertain"
    );
    assert_eq!(
        states(&fx, OpKind::Update),
        vec![Some(OpState::Aborted)],
        "{label}: the Update stays Aborted and listed"
    );
    assert_eq!(vault_tree(&fx.path), left, "{label}: nothing moved or went");
    assert_eq!(where_is(&fx, x), x_at, "{label}: X where the crash left it");
}

/// FIL-06.7, FIL-06.11 (C1R9-04, R4; U1, round 12): an update over X stopped at its Done
/// record, a crash after the stop's first put back (X's publish undone) or its second (the
/// new version back from its conflict name): the next unlock moves and removes nothing,
/// says Uncertain, and lists the Update Aborted.
#[test]
fn fil06_t07_fil06_t11_c1r9_04_update_over_x_crash_after_its_first_or_second_put_back() {
    for crash_after in [1, 2] {
        let label = format!("c4x-{crash_after}");
        let (fx, x, _) = update_over_x_crash(&label, false, crash_after);
        held_as_left(fx, &x, &label);
    }
}

/// FIL-06.7, FIL-06.11 (C1R9-05, R4, D3; U1, round 12): the same on a volume without the
/// swap call, a crash in the three renames' put back (after its first rename, STAGED
/// holding X back to ASIDE, and after its second): the next unlock moves and removes
/// nothing, says Uncertain, and lists the Update Aborted.
#[test]
fn fil06_t07_fil06_t11_c1r9_05_update_over_x_without_swap_crash_in_the_three_renames_put_back() {
    for crash_after in [3, 4] {
        let label = format!("c4x3-{crash_after}");
        let (fx, x, _) = update_over_x_crash(&label, true, crash_after);
        held_as_left(fx, &x, &label);
    }
}

/// FIL-06.7 (the control of C1R9's probes): a plain create's put back finds another
/// writer's file at the name. It stays, the staging folder stays (S2, round 11), and the
/// answer is Uncertain.
#[test]
fn fil06_t07_c1r9_plain_put_back_with_a_replacement() {
    let fx = fx("r10-plain");
    let root = fx.root();
    let at = top_node(&fx, "n.bin", false);
    let theirs = b"another writer's file at the name".to_vec();
    let armed = Rc::new(Cell::new(false));
    arm_at(&armed, "create.after_publish");
    let (x, t) = (at.clone(), theirs.clone());
    stop_at_next_journal(&armed, move || replace_file(&x, &t));
    let data = demo_bytes(5_000, 4);
    let got = fx
        .vault
        .create_file(&root, "n.bin", &mut &data[..], data.len() as u64, &mut go())
        .map(drop);
    seam::clear();
    assert_eq!(got, Err(Error::Uncertain));
    assert_eq!(std::fs::read(&at).unwrap(), theirs);
    assert!(
        !fx.no_staging_left(),
        "S2: a put back that cannot run keeps the staging folder"
    );
}

/// FIL-06.7 (C1R9-07 PI, R1): a move's old home is taken into staging only when it is the
/// home the object left. Another writer's folder at the old name, holding only the same
/// INFLATED, put there after the object left, is never taken: it stays where it is, the
/// move is whole and ends Done, and the answer is Uncertain.
#[test]
fn fil06_t07_c1r9_07_pi_a_planted_old_home_is_never_taken() {
    let mut fx = fx("r10-pi");
    let root = fx.root();
    let body = demo_bytes(5_000, 11);
    let node = fx.write(&root, &long_name(), &body);
    let old = top_node(&fx, &long_name(), true);
    let away = fx.top.join("old-home-away");
    let (o, w) = (old.clone(), away.clone());
    seam::at_every_point(move |now| {
        if now == "rename.after_switch" {
            let inflated = std::fs::read(o.join("name.c9s")).unwrap();
            std::fs::rename(&o, &w).unwrap();
            std::fs::create_dir(&o).unwrap();
            std::fs::write(o.join("name.c9s"), inflated).unwrap();
        }
    });
    let got = fx.vault.rename(&node, &root, "moved.bin").map(drop);
    seam::clear();
    assert_eq!(got, Err(Error::Uncertain), "the old home is not proven");
    assert!(old.join("name.c9s").is_file(), "the planted home stays");
    assert_eq!(
        std::fs::read_dir(&old).unwrap().count(),
        1,
        "byte for byte as planted"
    );
    assert_eq!(fx.read(&fx.find(&root, "moved.bin").node), body);
    assert!(fx.no_staging_left(), "nothing in staging");
    fx.reopen();
    assert_eq!(states(&fx, OpKind::Rename), vec![Some(OpState::Done)]);
}

/// FIL-06.12 (C1R9-07 PL, R1): a folder delete reads its content folder again after it
/// moved it into staging. An item planted there meanwhile makes it a conflict: the content
/// folder and the node go back, the item is in the tree, listed by its name.
#[test]
fn fil06_t12_c1r9_07_pl_a_child_planted_after_the_content_moved_stays_in_the_tree() {
    let fx = fx("r10-pl");
    let root = fx.root();
    let folder = fx.vault.make_dir(&root, "empty").unwrap();
    let id = folder.dir_id.clone().unwrap();
    let (p, i) = (fx.path.clone(), id.clone());
    seam::at_every_point(move |now| {
        if now == "rmdir.after_content" {
            let content = stagings(&p).pop().unwrap().join("content");
            plant_child(&content, &i, "child.bin", b"another writer's child");
        }
    });
    let got = fx.vault.delete_dir(&folder, &mut |_, _| true);
    seam::clear();
    assert_eq!(got, Err(Error::DeleteConflict), "the answer");
    assert_eq!(fx.names(&root), vec![("empty".to_owned(), Kind::Dir)]);
    let folder = fx.find(&root, "empty").node;
    assert_eq!(
        fx.names(&folder),
        vec![("child.bin".to_owned(), Kind::File)],
        "the item is in the tree"
    );
    assert!(fx.no_staging_left(), "nothing in staging");
}

/// FIL-06.12, FIL-06.7 (C1R9-07 PF, R3, R4): a file delete that fails, not by a lock, after
/// its Published record and before its Done record: nothing it took goes before the Done
/// record; the record is sealed Aborted, and the file is back at its name, byte for byte.
#[test]
fn fil06_t12_c1r9_07_pf_a_failure_after_published_gives_the_file_back() {
    let mut fx = fx("r10-pf");
    let root = fx.root();
    let body = demo_bytes(5_000, 12);
    let node = fx.write(&root, "a.bin", &body);
    let raw = std::fs::read(top_node(&fx, "a.bin", false)).unwrap();
    let base = fx.digest(&node);
    seam::fail_at("delete.after_published", Error::Io);
    let got = fx.vault.delete_file(&node, &base, &mut |_, _| true);
    seam::clear();
    assert_eq!(got, Err(Error::Io), "the cause");
    assert_eq!(std::fs::read(top_node(&fx, "a.bin", false)).unwrap(), raw);
    assert_eq!(fx.read(&fx.find(&root, "a.bin").node), body);
    assert!(fx.no_staging_left(), "nothing in staging");
    fx.reopen();
    assert_eq!(states(&fx, OpKind::Delete), vec![Some(OpState::Aborted)]);
}

/// FIL-06.7 (R1): the cleanup step reads the node again at its new name after a rename.
/// A move's old home is proven in place; then, before the rename (here at the proof's own
/// listing read), another writer's folder takes its name. The folder that lands in
/// staging is not the one proven, so it goes straight back to its name: the move is whole
/// and ends Done, and the answer is Uncertain.
#[test]
fn fil06_t07_r1_a_folder_swapped_in_after_the_proof_goes_straight_back() {
    let mut fx = fx("r10-reread");
    let root = fx.root();
    let body = demo_bytes(5_000, 13);
    let node = fx.write(&root, &long_name(), &body);
    let old = top_node(&fx, &long_name(), true);
    let away = fx.top.join("old-home-away");
    let armed = Rc::new(Cell::new(false));
    arm_at(&armed, "rename.after_switch");
    let (a, o, w) = (Rc::clone(&armed), old.clone(), away.clone());
    seam::at_points(move |p, _| {
        if a.get() && p == Point::Ask(Op::Read) {
            a.set(false);
            let inflated = std::fs::read(o.join("name.c9s")).unwrap();
            std::fs::rename(&o, &w).unwrap();
            std::fs::create_dir(&o).unwrap();
            std::fs::write(o.join("name.c9s"), inflated).unwrap();
        }
        false
    });
    let got = fx.vault.rename(&node, &root, "moved.bin").map(drop);
    seam::clear();
    assert!(away.is_dir(), "the plant was made");
    assert_eq!(
        got,
        Err(Error::Uncertain),
        "the landed folder is not the one proven"
    );
    assert!(
        old.join("name.c9s").is_file(),
        "the other writer's folder is back at its name"
    );
    assert_eq!(std::fs::read_dir(&old).unwrap().count(), 1, "as planted");
    assert_eq!(fx.read(&fx.find(&root, "moved.bin").node), body);
    assert!(fx.no_staging_left(), "nothing in staging");
    fx.reopen();
    assert_eq!(states(&fx, OpKind::Rename), vec![Some(OpState::Done)]);
}

/// FIL-06.7 (C1R9-07 PD2, R1, R2): a shortened create's put back proves the home itself in
/// place, not only its CONTENTS. Another writer moves the home away and puts a folder of
/// its own at the name, with the call's CONTENTS and INFLATED moved into it: that folder is
/// not the home the call made, so nothing moves. It stays at the name with both, the
/// staging folder stays (S2, round 11), and the answer is Uncertain.
#[test]
fn fil06_t07_c1r9_07_pd2_a_replaced_short_home_stays() {
    let fx = fx("r10-pd2");
    let root = fx.root();
    let home = top_node(&fx, &long_name(), true);
    let away = fx.top.join("home-away");
    let armed = Rc::new(Cell::new(false));
    arm_at(&armed, "create.after_publish");
    let (h, w) = (home.clone(), away.clone());
    stop_at_next_journal(&armed, move || {
        std::fs::rename(&h, &w).unwrap();
        std::fs::create_dir(&h).unwrap();
        for n in ["contents.c9r", "name.c9s"] {
            std::fs::rename(w.join(n), h.join(n)).unwrap();
        }
    });
    let data = demo_bytes(5_000, 14);
    let got = fx
        .vault
        .create_file(
            &root,
            &long_name(),
            &mut &data[..],
            data.len() as u64,
            &mut go(),
        )
        .map(drop);
    seam::clear();
    assert!(armed.get(), "the plant was made");
    assert_eq!(
        got,
        Err(Error::Uncertain),
        "the folder at the name is not the call's home"
    );
    assert!(home.join("contents.c9r").is_file(), "it keeps the CONTENTS");
    assert!(home.join("name.c9s").is_file(), "and the INFLATED");
    assert!(
        !fx.no_staging_left(),
        "S2: a put back that cannot run keeps the staging folder"
    );
}

/// FIL-06.7 (R4, D2): a stop whose seal fails runs no put back. Another writer's file at
/// the record's journal scratch name makes the seal fail: the folder stays as the call left
/// it, with the created file at its name, which the unsealed record matches; the answer is
/// Uncertain, and the next unlock resumes the record as after a crash.
#[test]
fn fil06_t07_r4_a_stop_whose_seal_fails_puts_nothing_back() {
    let mut fx = fx("r10-seal");
    let root = fx.root();
    let at = top_node(&fx, "n.bin", false);
    let recovery = fx.stores_path.join("recovery");
    let armed = Rc::new(Cell::new(false));
    arm_at(&armed, "create.after_publish");
    stop_at_next_journal(&armed, move || {
        for store in std::fs::read_dir(&recovery).unwrap().filter_map(Result::ok) {
            for op in std::fs::read_dir(store.path())
                .unwrap()
                .filter_map(Result::ok)
            {
                if op.file_name().to_string_lossy().starts_with("op-") {
                    std::fs::write(op.path().join("journal.new"), b"another writer's").unwrap();
                }
            }
        }
    });
    let data = demo_bytes(5_000, 15);
    let got = fx
        .vault
        .create_file(&root, "n.bin", &mut &data[..], data.len() as u64, &mut go())
        .map(drop);
    seam::clear();
    assert!(armed.get(), "the plant was made");
    assert_eq!(got, Err(Error::Uncertain), "the seal failed");
    let published = std::fs::read(&at).expect("the created file stays at its name");
    fx.reopen();
    assert_eq!(
        std::fs::read(&at).unwrap(),
        published,
        "and after the next unlock"
    );
    assert_eq!(fx.read(&fx.find(&fx.root(), "n.bin").node), data);
}

/// FIL-06.7, FIL-06.11 (R4; S1, S4, round 11): an update cut by a crash after its Staged
/// record, with another writer's version X put in its staged copy's place. A resume
/// publishes only a node the record proves its new version: the Update ends Aborted and
/// the base stays at the name. X is no version the call took from the name, and the name
/// is not free, so it has no place to go back to: it stays in staging, with the staging
/// folder, and the unlock says Uncertain.
#[test]
fn fil06_t07_fil06_t11_r4_a_resume_never_publishes_another_writers_staged_version() {
    let mut fx = fx("r10-staged-x");
    let root = fx.root();
    let node = fx.write(&root, "u.bin", &demo_bytes(5_000, 16));
    let base = fx.digest(&node);
    let at = top_node(&fx, "u.bin", false);
    let before = std::fs::read(&at).unwrap();
    let x = x_below();
    let (p, xb) = (fx.path.clone(), x.clone());
    seam::at_every_point(move |now| {
        if now == "update.after_stage" {
            replace_file(&stagings(&p).pop().unwrap().join("new"), &xb);
        }
    });
    seam::crash_at("update.after_stage");
    let edit = demo_bytes(4_000, 17);
    let got = fx
        .vault
        .update_file(&node, &base, &mut &edit[..], edit.len() as u64, &mut go())
        .map(drop);
    let crashed = seam::crashed();
    seam::clear();
    assert!(crashed, "the crash came ({got:?})");
    fx.reopen();
    assert!(fx.vault.records_stopped(), "the unlock says Uncertain");
    assert_eq!(states(&fx, OpKind::Update), vec![Some(OpState::Aborted)]);
    assert_eq!(
        std::fs::read(&at).unwrap(),
        before,
        "the base stays at the name"
    );
    let x_at = where_is(&fx, &x);
    assert_eq!(x_at.len(), 1, "X once: {x_at:?}");
    assert!(
        x_at[0].starts_with(".larsal-staging-") && x_at[0].ends_with("/new"),
        "X stays in staging: {x_at:?}"
    );
    assert_eq!(
        fx.names(&fx.root()),
        vec![("u.bin".to_owned(), Kind::File)],
        "no conflict name"
    );
    assert!(!fx.no_staging_left(), "the staging folder stays, with X");
}

/// FIL-06.7 (C1R9-07 PI, R1): the old home's own identity is proven, not only its whole
/// listing. Another writer's folder at the old name whose one entry is a second link to
/// the old home's own INFLATED (the same file, so the listing proves) is never taken: it
/// stays where it is, the move is whole and ends Done, and the answer is Uncertain.
#[test]
fn fil06_t07_c1r9_07_pi_a_home_linking_the_old_inflated_is_never_taken() {
    let mut fx = fx("r10-pi-link");
    let root = fx.root();
    let body = demo_bytes(5_000, 13);
    let node = fx.write(&root, &long_name(), &body);
    let old = top_node(&fx, &long_name(), true);
    let away = fx.top.join("old-home-linked");
    let (o, w) = (old.clone(), away.clone());
    seam::at_every_point(move |now| {
        if now == "rename.after_switch" {
            std::fs::rename(&o, &w).unwrap();
            std::fs::create_dir(&o).unwrap();
            std::fs::hard_link(w.join("name.c9s"), o.join("name.c9s")).unwrap();
        }
    });
    let got = fx.vault.rename(&node, &root, "moved.bin").map(drop);
    seam::clear();
    assert_eq!(got, Err(Error::Uncertain), "the old home is not proven");
    assert!(old.join("name.c9s").is_file(), "the planted home stays");
    assert_eq!(
        std::fs::read_dir(&old).unwrap().count(),
        1,
        "as it was planted"
    );
    assert_eq!(fx.read(&fx.find(&root, "moved.bin").node), body);
    assert!(fx.no_staging_left(), "nothing in staging");
    fx.reopen();
    assert_eq!(states(&fx, OpKind::Rename), vec![Some(OpState::Done)]);
}

/// FIL-06.7 (C1R9-07 PC, R1, R2): a made home's put back proves the home's own identity,
/// the one recorded when the move made it, not only its listing. Another writer's folder
/// put at the target name after the first step, holding a second link to the made home's
/// INFLATED, stays when a stop comes: the object goes back to its place, and the answer
/// is Uncertain.
#[test]
fn fil06_t07_c1r9_07_pc_a_home_linking_the_made_inflated_stays() {
    let mut fx = fx("r10-pc-link");
    let root = fx.root();
    let node = fx.write(&root, "u.bin", &demo_bytes(5_000, 14));
    let object = std::fs::read(top_node(&fx, "u.bin", false)).unwrap();
    let target = top_node(&fx, &long_name(), true);
    let away = fx.top.join("made-home-linked");
    let armed = Rc::new(Cell::new(false));
    let (a, t, w) = (Rc::clone(&armed), target.clone(), away.clone());
    seam::at_every_point(move |now| {
        if now == "rename.after_partial" && !a.get() {
            std::fs::rename(&t, &w).unwrap();
            std::fs::create_dir(&t).unwrap();
            std::fs::hard_link(w.join("name.c9s"), t.join("name.c9s")).unwrap();
            a.set(true);
        }
    });
    stop_at_next_journal(&armed, || {});
    let got = fx.vault.rename(&node, &root, &long_name()).map(drop);
    seam::clear();
    assert!(armed.get(), "the plant was made");
    assert_eq!(got, Err(Error::Uncertain), "the answer");
    assert!(
        target.join("name.c9s").is_file(),
        "the planted home stays at the name"
    );
    assert_eq!(
        std::fs::read_dir(&target).unwrap().count(),
        1,
        "as it was planted"
    );
    assert_eq!(
        std::fs::read(top_node(&fx, "u.bin", false)).unwrap(),
        object,
        "the object is back at its place"
    );
    fx.reopen();
    assert_eq!(states(&fx, OpKind::Rename), vec![Some(OpState::Aborted)]);
}

/// FIL-06.7 (C1R9-07 R9c, R1): a move's emptied old home goes into staging until the Done
/// record, never out of the folder before it. A stop right before that record puts the
/// object and its old home back: the folder byte for byte as before, nothing in staging,
/// and the answer is Locked.
#[test]
fn fil06_t07_c1r9_07_r9c_a_stop_before_done_puts_the_old_home_back() {
    let fx = fx("r10-r9c");
    let root = fx.root();
    let node = fx.write(&root, &long_name(), &demo_bytes(5_000, 15));
    let before = raw_tree(&fx.path);
    let armed = Rc::new(Cell::new(false));
    arm_at(&armed, "rename.after_switch");
    stop_at_next_journal(&armed, || {});
    let got = fx.vault.rename(&node, &root, "moved.bin").map(drop);
    seam::clear();
    assert!(armed.get(), "armed after the switch");
    assert_eq!(got, Err(Error::Locked), "the answer");
    assert_eq!(
        raw_tree(&fx.path),
        before,
        "the folder byte for byte as before"
    );
    assert!(fx.no_staging_left(), "nothing in staging");
}

/// FIL-06.7 (C1R9-07 G8; the lead's decision 8 of round 9; F-1264): a stopped new folder
/// removes its content folder and leaves the first-level folder above it, made by this call
/// or not. With every first-level folder there before the call, a stop at its Done record leaves
/// each of them, and the folder is byte for byte as before.
#[test]
fn fil06_t07_c1r9_07_g8_a_stopped_new_folder_keeps_the_first_level_it_found() {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let fx = fx("r10-g8");
    let root = fx.root();
    let d = fx.path.join("d");
    for a in A {
        for b in A {
            let _ = std::fs::create_dir(d.join(format!("{}{}", char::from(*a), char::from(*b))));
        }
    }
    let firsts = |p: &Path| std::fs::read_dir(p.join("d")).unwrap().count();
    assert_eq!(firsts(&fx.path), 1024, "every first-level folder planted");
    let before = raw_tree(&fx.path);
    let armed = Rc::new(Cell::new(false));
    arm_at(&armed, "mkdir.after_link");
    stop_at_next_journal(&armed, || {});
    let got = fx.vault.make_dir(&root, "d").map(drop);
    seam::clear();
    assert!(armed.get(), "armed after the link");
    assert_eq!(got, Err(Error::Locked), "the answer");
    assert_eq!(firsts(&fx.path), 1024, "every first-level folder stays");
    assert_eq!(
        raw_tree(&fx.path),
        before,
        "the folder byte for byte as before"
    );
    assert!(fx.no_staging_left(), "nothing in staging");
}

/// FIL-06.7 (C1R9-07 PG, R1): each inner file of a node the cleanup clears is proven right
/// before its own removal, not only by the folder's listing a step earlier. A delete of a
/// shortened file is cut by a crash with its node aside; while the next unlock clears that
/// node, another writer puts its own file at the node's contents.c9r after the folder's
/// proof (at the first inner removal's ask): that file stays, and the unlock says
/// Uncertain.
#[test]
fn fil06_t07_c1r9_07_pg_an_inner_file_replaced_after_the_listing_proof_stays() {
    let mut fx = fx("r10-pg");
    let root = fx.root();
    let node = fx.write(&root, &long_name(), &demo_bytes(5_000, 16));
    let base = fx.digest(&node);
    seam::crash_at("delete.after_aside");
    let got = fx.vault.delete_file(&node, &base, &mut |_, _| true);
    let crashed = seam::crashed();
    seam::clear();
    assert!(crashed, "the crash came ({got:?})");
    let aside = stagings(&fx.path)[0].join("node");
    assert!(aside.join("name.c9s").is_file() && aside.join("contents.c9r").is_file());
    let planted: &'static [u8] = b"another writer's contents";
    let done = Rc::new(Cell::new(false));
    let last: Rc<Cell<Option<Point>>> = Rc::default();
    let (a, d, l) = (aside.clone(), Rc::clone(&done), Rc::clone(&last));
    seam::at_points(move |p, _| {
        // The folder's proof reads its names (Read); its first inner removal asks next.
        if p == Point::Ask(Op::Remove)
            && l.get() == Some(Point::Ask(Op::Read))
            && !d.get()
            && a.join("name.c9s").is_file()
            && a.join("contents.c9r").is_file()
        {
            replace_file(&a.join("contents.c9r"), planted);
            d.set(true);
        }
        l.set(Some(p));
        false
    });
    fx.reopen();
    seam::clear();
    assert!(done.get(), "the plant was made");
    assert!(fx.vault.records_stopped(), "the unlock says Uncertain");
    assert_eq!(
        where_is(&fx, planted).len(),
        1,
        "the other writer's file stays"
    );
}

/// FIL-06.10, FIL-06.7 (C1R9-07 R9b, R3): an admit that keeps both finds the version at
/// the name already kept under its conflict name, so it takes that duplicate into staging,
/// where it goes only after the Done record. A stop at that record puts the duplicate
/// back at its name: the folder byte for byte as before, nothing in staging, and the
/// answer is Locked.
#[test]
fn fil06_t07_c1r9_07_r9b_a_stop_before_done_puts_the_duplicate_back() {
    let mut fx = fx("r10-r9b");
    let x = seal_plain(&ENC, &demo_bytes(3_000, 17));
    let y = (18u8..=250)
        .map(|seed| seal_plain(&ENC, &demo_bytes(3_000, seed)))
        .find(|y| sha256_hex(y) < sha256_hex(&x))
        .unwrap();
    let admit = |fx: &Fx, raw: &[u8]| {
        let root = fx.root();
        let len = raw.len() as u64;
        fx.vault
            .admit_version(&root, "x.bin", &mut &raw[..], len, &mut go())
            .map(drop)
    };
    // X at the name, then Y below it: X moves to its conflict name. Another device puts
    // X back at the name: the name and its kept copy are one.
    admit(&fx, &x).unwrap();
    admit(&fx, &y).unwrap();
    std::fs::write(top_node(&fx, "x.bin", false), &x).unwrap();
    fx.reopen();
    let before = raw_tree(&fx.path);
    let armed = Rc::new(Cell::new(false));
    arm_at(&armed, "admit.after_move_old");
    stop_at_next_journal(&armed, || {});
    let got = admit(&fx, &y);
    seam::clear();
    assert!(armed.get(), "armed after the duplicate was taken");
    assert_eq!(got, Err(Error::Locked), "the answer");
    assert_eq!(
        raw_tree(&fx.path),
        before,
        "the folder byte for byte as before"
    );
    assert!(fx.no_staging_left(), "nothing in staging");
}

/// X, another writer's version, with its plaintext. Its digest begins ff, so it lies above a
/// new version's random digest all but at most one time in 256.
fn x_above() -> (Vec<u8>, Vec<u8>) {
    for seed in 0u8..=255 {
        for len in 1..=2048usize {
            let plain = demo_bytes(len, seed);
            let raw = seal_plain(&ENC, &plain);
            if sha256_hex(&raw).starts_with("ff") {
                return (raw, plain);
            }
        }
    }
    panic!("no high version")
}

/// The journal asks of a whole run of `call` on a fresh folder made by `setup`: the last
/// is its Done record's.
fn journal_asks(setup: impl Fn(&Fx), call: impl Fn(&Fx) -> Result<(), Error>) -> usize {
    let fx = fx("r11-asks");
    setup(&fx);
    let n = Rc::new(Cell::new(0usize));
    let m = Rc::clone(&n);
    seam::at_points(move |point, _| {
        if point == Point::Ask(Op::Journal) {
            m.set(m.get() + 1);
        }
        false
    });
    let got = call(&fx);
    seam::clear();
    SWAP_UNSUPPORTED.with(|s| s.set(false));
    assert_eq!(got, Ok(()), "a whole run");
    n.get()
}

/// FIL-06.10, FIL-06.7 (C1R10-02; S4, round 11): a Keep Both whose stop at its Done record
/// is cut by a crash right after the seal (k = 0): an update over another writer's X, above
/// the new version all but at most one time in 256 (P8), with the swap call and without it
/// (P10), and an admit of a version below the user's (P8). The resume moves nothing the
/// record does not prove: the lower digest stays at the name (the new version, all but at
/// most one update in 256 and one admit in 65,536) and the other version at its conflict
/// name (the Keep Both state, both read), the record stays Aborted, and the unlock says
/// Uncertain.
#[test]
fn fil06_t10_fil06_t07_c1r10_02_s4_a_keep_both_cut_after_its_seal_stays_kept_both() {
    let user = demo_bytes(5_000, 51);
    let edit = demo_bytes(4_000, 52);
    let (x, x_plain) = x_above();
    let below_plain = (0u8..=255)
        .flat_map(|seed| (1..=1024usize).map(move |len| demo_bytes(len, seed)))
        .find(|p| sha256_hex(&seal_plain(&ENC, p)).starts_with("0000"))
        .unwrap();
    let below = seal_plain(&ENC, &below_plain);
    for case in [
        "update-over-x-above",
        "update-over-x-above-no-swap",
        "admit-below",
    ] {
        let update = case != "admit-below";
        let no_swap = case.ends_with("no-swap");
        let name = if update { "u.bin" } else { "a.bin" };
        let setup = |fx: &Fx| {
            fx.write(&fx.root(), name, &user);
        };
        let arm = |fx: &Fx, extra: Box<dyn Fn(&str)>| {
            let (at, xb) = (top_node(fx, name, false), x.clone());
            seam::at_every_point(move |now| {
                if update && now == "update.swap" {
                    std::fs::remove_file(&at).unwrap();
                    std::fs::write(&at, &xb).unwrap();
                    if no_swap {
                        seam::fail_at("update.swap", Error::Io);
                    }
                }
                extra(now);
            });
            if no_swap {
                SWAP_UNSUPPORTED.with(|s| s.set(true));
            }
        };
        let call = |fx: &Fx| -> Result<(), Error> {
            let root = fx.root();
            if update {
                let node = fx.find(&root, name).node;
                let base = fx.digest(&node);
                fx.vault
                    .update_file(&node, &base, &mut &edit[..], edit.len() as u64, &mut go())
                    .map(drop)
            } else {
                fx.vault
                    .admit_version(&root, name, &mut &below[..], below.len() as u64, &mut go())
                    .map(drop)
            }
        };
        let asks = journal_asks(setup, |fx| {
            arm(fx, Box::new(|_| {}));
            call(fx)
        });
        let mut fx = fx("r11-c1r10-02");
        setup(&fx);
        arm(
            &fx,
            Box::new(|now| {
                if now == "stop.after_seal" {
                    seam::crash_at("stop.after_seal");
                }
            }),
        );
        let n = Rc::new(Cell::new(0usize));
        let m = Rc::clone(&n);
        seam::at_points(move |point, _| {
            if point == Point::Ask(Op::Journal) {
                m.set(m.get() + 1);
                return m.get() == asks;
            }
            false
        });
        let got = call(&fx);
        let crashed = seam::crashed();
        seam::clear();
        SWAP_UNSUPPORTED.with(|s| s.set(false));
        assert!(crashed, "{case}: the crash after the seal came ({got:?})");
        fx.reopen();
        assert!(
            fx.vault.records_stopped(),
            "{case}: the unlock says Uncertain"
        );
        let kind = if update {
            OpKind::Update
        } else {
            OpKind::Admit
        };
        assert_eq!(states(&fx, kind), vec![Some(OpState::Aborted)], "{case}");
        let root = fx.root();
        let names = fx.names(&root);
        let read: Vec<Vec<u8>> = names
            .iter()
            .map(|(n, _)| fx.read(&fx.find(&root, n).node))
            .collect();
        let (new, other) = if update {
            (edit.clone(), x_plain.clone())
        } else {
            (below_plain.clone(), user.clone())
        };
        assert_eq!(names.len(), 2, "{case}: the name and one conflict name");
        // Keep Both puts the lower digest at the name (FIL-06.10). The store seals the
        // update's new version, and in setup the user's version, with a fresh content key,
        // so their digests are random, while X and `below` are the test's own ciphertexts,
        // stored as they are: X (it begins ff) lies above the new version all but at most
        // one time in 256, and the user's version lies above `below` (it begins 0000) all but
        // at most one time in 65,536. So the order comes from the two stored digests.
        let digests: Vec<_> = names
            .iter()
            .map(|(n, _)| fx.digest(&fx.find(&root, n).node))
            .collect();
        let new_at = read
            .iter()
            .position(|r| *r == new)
            .expect("the new version reads");
        let (low, high) = if digests[new_at] < digests[1 - new_at] {
            (new, other)
        } else {
            (other, new)
        };
        let at_name = names.iter().position(|(n, _)| n == name).unwrap();
        assert_eq!(read[at_name], low, "{case}: the lower version at the name");
        assert!(
            names[1 - at_name].0.starts_with("conflict-"),
            "{case}: the other at its conflict name"
        );
        assert_eq!(read[1 - at_name], high, "{case}: the other version reads");
        let _ = std::fs::remove_dir_all(&fx.top);
    }
}

/// FIL-06.7, FIL-06.11 (C1R10-06, S7; mutant CN16): the cleanup step proves both nodes
/// again right after a swap. An update stopped by a lock at its Done record swaps its old
/// version back; right after that swap another writer moves the old version away and puts
/// its own file at the name. The step's re-proof sees it and swaps straight back, so the
/// stop says Uncertain: the other writer's file waits in staging, byte for byte, and the
/// next unlock says Uncertain too.
#[test]
fn fil06_t07_fil06_t11_s7_cn16_a_swap_back_whose_node_is_replaced_after_it_says_uncertain() {
    let mut fx = fx("r11-cn16");
    let root = fx.root();
    let node = fx.write(&root, "u.bin", &demo_bytes(5_000, 72));
    let base = fx.digest(&node);
    let at = top_node(&fx, "u.bin", false);
    let theirs = b"another writer's file put at the name after the swap back".to_vec();
    let away = fx.top.join("old-version-away");
    let (armed, replaced) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)));
    let (a, r, x, w, t) = (
        Rc::clone(&armed),
        Rc::clone(&replaced),
        at.clone(),
        away.clone(),
        theirs.clone(),
    );
    seam::at_every_point(move |now| {
        if now == "update.after_old_removed" {
            a.set(true);
        }
        if now == "custody.after_swap" && !r.get() {
            std::fs::rename(&x, &w).unwrap();
            std::fs::write(&x, &t).unwrap();
            r.set(true);
        }
    });
    stop_at_next_journal(&armed, || {});
    let edit = demo_bytes(4_000, 73);
    let got = fx
        .vault
        .update_file(&node, &base, &mut &edit[..], edit.len() as u64, &mut go())
        .map(drop);
    seam::clear();
    assert!(
        replaced.get(),
        "the other writer came right after the swap back"
    );
    assert_eq!(got, Err(Error::Uncertain), "the re-proof failed");
    let staged = where_is(&fx, &theirs);
    assert_eq!(staged.len(), 1, "their file once: {staged:?}");
    assert!(
        staged[0].starts_with(".larsal-staging-"),
        "their file waits in staging: {staged:?}"
    );
    assert!(
        away.is_file(),
        "the old version where the other writer put it"
    );
    fx.reopen();
    assert!(fx.vault.records_stopped(), "the next unlock says Uncertain");
    assert_eq!(where_is(&fx, &theirs).len(), 1, "and their file stays");
}

/// FIL-06.7, FIL-06.12 (C1R10-04, S8; Checker 1's P3): a new folder stopped by a lock at its
/// Done record, where the call made the first level of its content folder's path and
/// another writer's content folder appeared there. The call's own content folder goes; the
/// first level is shared now and stays, which is no failed put back; the node goes. The
/// answer is the lock's (every put back ran), nothing is left in staging, and after the
/// next unlock the tree is as before the call plus the other writer's folder.
#[test]
fn fil06_t07_fil06_t12_s8_c1r10_04_a_stopped_new_folder_leaves_a_shared_first_level() {
    for _attempt in 0..4 {
        let mut fx = fx("r11-p3");
        let root = fx.root();
        let node_at = top_node(&fx, "d", false);
        let before = raw_tree(&fx.path.join("d"));
        let had: std::collections::BTreeSet<PathBuf> = std::fs::read_dir(fx.path.join("d"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        let made_first = Rc::new(Cell::new(false));
        let armed = Rc::new(Cell::new(false));
        let content: Rc<std::cell::RefCell<Option<PathBuf>>> = Rc::default();
        let (a, m, c, n, p) = (
            Rc::clone(&armed),
            Rc::clone(&made_first),
            Rc::clone(&content),
            node_at.clone(),
            fx.path.clone(),
        );
        seam::at_every_point(move |now| {
            if now == "mkdir.after_link" && !a.get() {
                let id = std::fs::read(n.join("dir.c9r")).unwrap();
                let at = p.join(dir_path(&ENC, &MAC, &id));
                let first = at.parent().unwrap().to_path_buf();
                m.set(!had.contains(&first));
                let theirs = first.join("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ");
                std::fs::create_dir(&theirs).unwrap();
                std::fs::write(theirs.join("dirid.c9r"), b"another writer's folder backup")
                    .unwrap();
                *c.borrow_mut() = Some(at);
                a.set(true);
            }
        });
        stop_at_next_journal(&armed, || {});
        let got = fx.vault.make_dir(&root, "d").map(drop);
        seam::clear();
        if !made_first.get() {
            continue;
        }
        let content = content.borrow().clone().unwrap();
        let first = content.parent().unwrap().to_path_buf();
        assert_eq!(
            got,
            Err(Error::Locked),
            "every put back ran: the lock's answer"
        );
        assert!(!node_at.exists(), "the node went");
        assert!(!content.exists(), "the call's content folder went");
        assert!(
            first
                .join("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ/dirid.c9r")
                .is_file(),
            "the shared first level stays with the other writer's folder"
        );
        assert!(fx.no_staging_left(), "nothing in staging");
        fx.reopen();
        assert!(fx.names(&fx.root()).is_empty(), "no new name");
        let mut now = raw_tree(&fx.path.join("d"));
        now.retain(|k, _| !k.starts_with(first.file_name().unwrap().to_str().unwrap()));
        let mut want = before.clone();
        want.retain(|k, _| !k.starts_with(first.file_name().unwrap().to_str().unwrap()));
        assert_eq!(now, want, "the tree as before, but the shared first level");
        return;
    }
    panic!("no attempt made its own first level");
}

/// The path of `p` relative to the vault folder, as `where_is` gives it.
fn rel_to(fx: &Fx, p: &Path) -> String {
    p.strip_prefix(&fx.path)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

/// The names in the folder `dir` now, sorted.
fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// FIL-06.11, FIL-06.7 (C1R10-01; S1, S2, S3, round 11): a shortened update's old version
/// has one way back, the swap back into its own home's CONTENTS, and no other place. Stopped
/// by a failure after the old version came out (Checker 1's P9), every put back runs: the
/// home holds its CONTENTS (the old version) and its INFLATED only, no conflict name is
/// made, the answer is the failure's own, nothing is left in staging, and the name reads as
/// the old version after the next unlock. Stopped by a lock at its Done record after another
/// writer put X at the home's CONTENTS (Checker 1's P2), the swap back cannot run, so nothing
/// more moves: X stays, the old version stays in staging (never in the home), the answer is
/// Uncertain, and the next unlock says Uncertain and leaves both where they are.
#[test]
fn fil06_t11_fil06_t07_c1r10_01_s1_a_shortened_old_version_goes_back_only_into_its_own_home() {
    // Checker 1's P9: a failure after the old version came out of the name.
    let mut fx = fx("r11-c1r10-01-p9");
    let root = fx.root();
    let name = long_name();
    let plain = demo_bytes(5_000, 21);
    let node = fx.write(&root, &name, &plain);
    let base = fx.digest(&node);
    let home = top_node(&fx, &name, true);
    let contents = home.join("contents.c9r");
    let old = std::fs::read(&contents).unwrap();
    let conflict = top_node(&fx, &format!("conflict-{}.bin", base.hex()), false);
    seam::fail_at("update.after_old_removed", Error::Io);
    let edit = demo_bytes(4_000, 22);
    let got = fx
        .vault
        .update_file(&node, &base, &mut &edit[..], edit.len() as u64, &mut go())
        .map(drop);
    seam::clear();
    assert_eq!(
        got,
        Err(Error::Io),
        "S3: the failure's own answer, every put back ran"
    );
    assert_eq!(
        where_is(&fx, &old),
        vec![rel_to(&fx, &contents)],
        "the old version is back as its own home's CONTENTS, once"
    );
    assert_eq!(
        listing(&home),
        ["contents.c9r", "name.c9s"],
        "no stray node in the home"
    );
    assert!(!conflict.exists(), "S1: no conflict name is made");
    assert!(fx.no_staging_left(), "every put back ran: staging goes");
    fx.reopen();
    assert!(
        !fx.vault.records_stopped(),
        "no Uncertain: every put back ran"
    );
    assert_eq!(states(&fx, OpKind::Update), vec![Some(OpState::Aborted)]);
    assert_eq!(
        fx.names(&fx.root()),
        vec![(name.clone(), Kind::File)],
        "it reads as a file"
    );
    assert_eq!(where_is(&fx, &old), vec![rel_to(&fx, &contents)]);

    // Checker 1's P2: a lock at the Done record after another writer put X at the CONTENTS.
    let mut fx = super::fx("r11-c1r10-01-p2");
    let root = fx.root();
    let node = fx.write(&root, &name, &plain);
    let base = fx.digest(&node);
    let home = top_node(&fx, &name, true);
    let contents = home.join("contents.c9r");
    let old = std::fs::read(&contents).unwrap();
    let x = seal_plain(&ENC, b"another writer's version X");
    let armed = Rc::new(Cell::new(false));
    arm_at(&armed, "update.after_old_removed");
    let (c, xb) = (contents.clone(), x.clone());
    stop_at_next_journal(&armed, move || replace_file(&c, &xb));
    let got = fx
        .vault
        .update_file(&node, &base, &mut &edit[..], edit.len() as u64, &mut go())
        .map(drop);
    seam::clear();
    assert!(armed.get(), "the stop came at the Done record");
    assert_eq!(got, Err(Error::Uncertain), "S2: the swap back cannot run");
    assert_eq!(
        std::fs::read(&contents).unwrap(),
        x,
        "X stays at the CONTENTS"
    );
    assert_eq!(
        listing(&home),
        ["contents.c9r", "name.c9s"],
        "no stray node in the home"
    );
    let at = where_is(&fx, &old);
    assert_eq!(at.len(), 1, "the old version once: {at:?}");
    assert!(at[0].starts_with(".larsal-staging-"), "in staging: {at:?}");
    assert!(!fx.no_staging_left(), "S2: the staging folder stays");
    fx.reopen();
    assert!(
        fx.vault.records_stopped(),
        "S4: the next unlock says Uncertain"
    );
    assert_eq!(
        where_is(&fx, &old),
        at,
        "S4 (b): its name is taken, so it stays"
    );
    assert_eq!(std::fs::read(&contents).unwrap(), x);
    assert_eq!(states(&fx, OpKind::Update), vec![Some(OpState::Aborted)]);
}

/// FIL-06.7, FIL-06.13 (C1R10-03; S1, S2, round 11): a shortened delete stopped by a lock at
/// its Done record, whose name another writer took between the seal and the put back
/// (Checker 1's P4). The way back cannot run, so nothing more moves: the user's file stays
/// in the staging folder (its node's CONTENTS), the other writer's node stays at the name,
/// and the answer is Uncertain. After the next unlock, which says Uncertain and moves
/// nothing, the record is listed Aborted with its BASE copy, which holds the user's file.
#[test]
fn fil06_t07_fil06_t13_c1r10_03_s2_a_shortened_delete_whose_name_is_taken_keeps_the_file_in_staging()
 {
    let mut fx = fx("r11-c1r10-03");
    let root = fx.root();
    let name = long_name();
    let plain = demo_bytes(5_000, 25);
    let node = fx.write(&root, &name, &plain);
    let base = fx.digest(&node);
    let home = top_node(&fx, &name, true);
    let object = std::fs::read(home.join("contents.c9r")).unwrap();
    let theirs = seal_plain(&ENC, b"another writer's node at the name");
    let armed = Rc::new(Cell::new(false));
    let (a, h, t) = (Rc::clone(&armed), home.clone(), theirs.clone());
    seam::at_every_point(move |now| {
        if now == "delete.after_published" {
            a.set(true);
        }
        if now == "stop.after_seal" {
            std::fs::create_dir(&h).unwrap();
            std::fs::write(h.join("contents.c9r"), &t).unwrap();
        }
    });
    stop_at_next_journal(&armed, || {});
    let got = fx.vault.delete_file(&node, &base, &mut |_, _| true);
    seam::clear();
    assert!(armed.get(), "the stop came at the Done record");
    assert_eq!(got, Err(Error::Uncertain), "S2: the put back cannot run");
    let at = where_is(&fx, &object);
    assert_eq!(at.len(), 1, "the user's file once: {at:?}");
    assert!(
        at[0].starts_with(".larsal-staging-") && at[0].ends_with("/node/contents.c9r"),
        "in staging, in its node: {at:?}"
    );
    assert_eq!(
        std::fs::read(home.join("contents.c9r")).unwrap(),
        theirs,
        "the other writer's node stays at the name"
    );
    assert!(!fx.no_staging_left(), "S2: the staging folder stays");
    fx.reopen();
    assert!(
        fx.vault.records_stopped(),
        "S4: the next unlock says Uncertain"
    );
    assert_eq!(
        where_is(&fx, &object),
        at,
        "the name is taken: the unlock moves nothing"
    );
    let item = fx
        .vault
        .recovery_items()
        .unwrap()
        .into_iter()
        .find(|i| i.kind == Some(OpKind::Delete))
        .expect("the record is listed");
    assert_eq!(item.state, Some(OpState::Aborted));
    assert_eq!(item.base, Some(base));
    let mut kept = Vec::new();
    fx.vault
        .capture_recovery(&item.id, Kept::Base, &mut go())
        .unwrap()
        .validate(&mut go())
        .unwrap()
        .write_to(&mut kept, &mut go())
        .unwrap();
    assert_eq!(kept, plain, "the record's BASE copy holds the user's file");
}

/// FIL-06.7 (R1, R2; Checker 1's CN21, round 11): a shortened create stopped by a lock at its
/// Done record, whose published home another writer replaced right after the seal by a new
/// folder holding the same inner files (the home moved out, a new folder made at its name,
/// both inner files moved into it). The put back empties only the home it made, proven by
/// its identity on the handle it opened: this is another folder, so nothing moves. The new
/// folder stays at the name with both inner files, never moved: their change times are as
/// the other writer left them (the inner files' own proofs and the rmdir's would put them
/// back after a move out and in again, so only their change times show it). The answer is
/// Uncertain, and the staging folder stays (S2).
#[test]
fn fil06_t07_cn21_a_replaced_home_holding_the_same_inner_files_stays() {
    use std::os::unix::fs::MetadataExt;
    let fx = fx("r11-cn21");
    let root = fx.root();
    let name = long_name();
    let home = top_node(&fx, &name, true);
    let away = fx.top.join("home-moved-away");
    let armed = Rc::new(Cell::new(false));
    let changed = |p: &Path| {
        let m = std::fs::symlink_metadata(p).unwrap();
        (m.ino(), m.ctime(), m.ctime_nsec())
    };
    let left = Rc::new(RefCell::new(Vec::new()));
    let (a, h, w, l) = (
        Rc::clone(&armed),
        home.clone(),
        away.clone(),
        Rc::clone(&left),
    );
    seam::at_every_point(move |now| {
        if now == "create.after_publish" {
            a.set(true);
        }
        if now == "stop.after_seal" {
            std::fs::rename(&h, &w).unwrap();
            std::fs::create_dir(&h).unwrap();
            for inner in ["contents.c9r", "name.c9s"] {
                std::fs::rename(w.join(inner), h.join(inner)).unwrap();
                l.borrow_mut().push(changed(&h.join(inner)));
            }
        }
    });
    stop_at_next_journal(&armed, || {});
    let data = demo_bytes(5_000, 41);
    let got = fx
        .vault
        .create_file(&root, &name, &mut &data[..], data.len() as u64, &mut go())
        .map(drop);
    seam::clear();
    assert!(armed.get(), "the stop came at the Done record");
    assert_eq!(
        got,
        Err(Error::Uncertain),
        "the put back cannot prove the home"
    );
    assert_eq!(
        listing(&home),
        ["contents.c9r", "name.c9s"],
        "the other writer's folder stays at the name, whole"
    );
    let now: Vec<_> = ["contents.c9r", "name.c9s"]
        .iter()
        .map(|inner| changed(&home.join(inner)))
        .collect();
    assert_eq!(
        now,
        *left.borrow(),
        "the other writer's inner files never moved (inode and change time as it left them)"
    );
    assert!(
        listing(&away).is_empty(),
        "the home the call made, moved out, is empty"
    );
    assert!(!fx.no_staging_left(), "S2: the staging folder stays");
}

/// FIL-06.7 (R1, R4; Checker 1's CN15, round 11): the resume of a create a crash cut before
/// its copy was whole, whose staging folder another writer put a node in before the next
/// unlock. The resume removes only the call's own partial copies; the staging folder does
/// not go (it holds the other writer's node), and that failed step is said: the unlock
/// answers Uncertain, the other writer's node stays where it was put, and the record ends
/// Aborted.
#[test]
fn fil06_t07_cn15_a_resume_step_that_fails_says_uncertain() {
    let mut fx = fx("r11-cn15");
    let root = fx.root();
    seam::crash_at("write.before_sync");
    let data = demo_bytes(5_000, 43);
    let _ = fx.vault.create_file(
        &root,
        "new.bin",
        &mut &data[..],
        data.len() as u64,
        &mut go(),
    );
    seam::clear();
    let staging = stagings(&fx.path)
        .pop()
        .expect("the crash left a staging folder");
    let theirs = seal_plain(&ENC, b"another writer's node in the staging folder");
    std::fs::write(staging.join("planted.c9r"), &theirs).unwrap();
    fx.reopen();
    assert!(
        fx.vault.records_stopped(),
        "the failed step is said: Uncertain"
    );
    assert_eq!(
        where_is(&fx, &theirs),
        vec![rel_to(&fx, &staging.join("planted.c9r"))],
        "the other writer's node stays"
    );
    assert_eq!(states(&fx, OpKind::Create), vec![Some(OpState::Aborted)]);
}

/// The first-level folder above the content folder of the folder at `node`.
fn first_level(fx: &Fx, node: &crate::Node) -> PathBuf {
    let id = node.dir_id.as_ref().unwrap();
    let content = fx.path.join(dir_path(&ENC, &MAC, id));
    content.parent().unwrap().to_path_buf()
}

/// F-1264, FIL-06.12 (the lead's ruling (7) (a); C1R14-01's first-level half): a folder
/// delete cut by a crash once its node is aside is finished at the next unlock: its content
/// folder goes, and the first-level folder above it stays, emptied, as the live delete
/// leaves it (LD-1312). The mutant that puts the resume's first-level rmdir back is red.
#[test]
fn fil06_t12_f1264_a_resumed_folder_delete_leaves_its_emptied_first_level() {
    let mut fx = fx("f1264-resume");
    let root = fx.root();
    let mut found = None;
    for n in 0..64 {
        let e = fx.vault.make_dir(&root, &format!("e{n}")).unwrap();
        let first = first_level(&fx, &e);
        // A first level its content folder alone holds: not the top folder's, nor another's.
        if first != first_level(&fx, &root) && std::fs::read_dir(&first).unwrap().count() == 1 {
            found = Some((e, first));
            break;
        }
    }
    let (e, first) = found.expect("a folder with a first level of its own");
    let content = fx
        .path
        .join(dir_path(&ENC, &MAC, e.dir_id.as_ref().unwrap()));
    seam::crash_at("rmdir.after_aside");
    let _ = fx.vault.delete_dir(&e, &mut |_, _| true);
    assert!(seam::crashed());
    seam::clear();
    assert!(content.is_dir(), "the content folder waits for the resume");
    fx.reopen();
    assert!(!content.exists(), "the resume finished the delete");
    assert!(first.is_dir(), "F-1264: the first-level folder stays");
    assert_eq!(std::fs::read_dir(&first).unwrap().count(), 0, "emptied");
    assert_eq!(states(&fx, OpKind::Rmdir), vec![Some(OpState::Done)]);
    assert!(!fx.vault.records_stopped());
}

/// F-1264, FIL-06.7 (the lead's ruling (7) (b), amending LD-1312's "only when its own mkdir
/// made it"): a new folder stopped by a lock at its Done record, whose own mkdir made the
/// first-level folder of its content folder's path: its content folder and its node go, and
/// that first-level folder stays, empty. The mutant that puts the stop's rmdir back is red.
#[test]
fn fil06_t07_f1264_a_stopped_new_folder_leaves_the_first_level_it_made() {
    for _attempt in 0..8 {
        let fx = fx("f1264-stop");
        let root = fx.root();
        let node_at = top_node(&fx, "d", false);
        let had: std::collections::BTreeSet<PathBuf> = std::fs::read_dir(fx.path.join("d"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        let first: Rc<RefCell<Option<PathBuf>>> = Rc::default();
        let armed = Rc::new(Cell::new(false));
        let (a, f, n, p) = (
            Rc::clone(&armed),
            Rc::clone(&first),
            node_at.clone(),
            fx.path.clone(),
        );
        seam::at_every_point(move |now| {
            if now == "mkdir.after_link" && !a.get() {
                let id = std::fs::read(n.join(crate::names::DIR_FILE)).unwrap();
                let at = p.join(dir_path(&ENC, &MAC, &id));
                *f.borrow_mut() = Some(at.parent().unwrap().to_path_buf());
                a.set(true);
            }
        });
        stop_at_next_journal(&armed, || {});
        let got = fx.vault.make_dir(&root, "d").map(drop);
        seam::clear();
        let first = first.borrow().clone().expect("armed after the link");
        if had.contains(&first) {
            continue;
        }
        assert_eq!(got, Err(Error::Locked), "every put back ran");
        assert!(!node_at.exists(), "the node went");
        assert!(
            first.is_dir(),
            "F-1264: the first level this call made stays"
        );
        assert_eq!(std::fs::read_dir(&first).unwrap().count(), 0, "empty");
        assert!(fx.no_staging_left(), "nothing in staging");
        return;
    }
    panic!("no attempt made its own first level");
}
