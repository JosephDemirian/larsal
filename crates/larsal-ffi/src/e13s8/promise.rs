//! C1-09, ruling R9 (the brief's ruling (5b)): the places that may state the
//! security promise, read from the source tree; every line holding one of
//! the promise's words is in the committed table `promise.tsv` (place, line,
//! states the promise, says zero-knowledge, makes end-to-end the main claim),
//! and every row of the table still matches a line. A new or moved line, or
//! a row taken out, turns the test red until the table is read again.

use super::forms;
use std::collections::BTreeMap;
use std::path::Path;

/// The table: one row a line, tab-separated; `#` lines are notes.
const TABLE: &str = include_str!("promise.tsv");

/// The claim words, and the words a sentence states the promise with
/// ("never leave" since round 3, C1R2-03).
const PHRASES: [&str; 16] = [
    "zero-knowledge",
    "zero knowledge",
    "end-to-end",
    "end to end",
    "nobody can",
    "never leaves",
    "never leave",
    "can't read",
    "can\u{2019}t read",
    "cannot read",
    "not even",
    "only you can",
    "cannot open",
    "can't open",
    "can\u{2019}t open",
    "only you hold",
];

/// Ruling (5b)'s places under the source tree's root `root`, as relative
/// paths: README.md and ABOUT.md, the website's page and its scripts, the
/// option-a mockup (its page and script) and proposals, every Swift file and
/// string catalog of macos/Larsal, every file of extension/ and of web/
/// (absent at this base).
fn places(root: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    for rel in [
        "README.md",
        "ABOUT.md",
        "design/website/index.html",
        "design/option-a/mockup.html",
        "design/option-a/mockup.js",
        "design/option-a/proposals.html",
    ] {
        let bytes = std::fs::read(root.join(rel)).map_err(|e| format!("{rel}: {e}"))?;
        out.push((rel.to_owned(), bytes));
    }
    let site = root.join("design/website");
    for e in std::fs::read_dir(&site)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.ends_with(".js") {
            out.push((
                format!("design/website/{name}"),
                std::fs::read(e.path()).map_err(|e| e.to_string())?,
            ));
        }
    }
    let walk = |dir: &str, keep: &dyn Fn(&str) -> bool| -> Vec<(String, Vec<u8>)> {
        let base = root.join(dir);
        forms::files(&base)
            .into_iter()
            .filter(|(p, _)| keep(&p.to_string_lossy()))
            .map(|(p, b)| {
                let rel = p.strip_prefix(root).unwrap_or(&p).display().to_string();
                (rel, b)
            })
            .collect()
    };
    out.extend(walk("macos/Larsal", &|p: &str| {
        p.ends_with(".swift") || p.ends_with(".xcstrings") || p.ends_with(".strings")
    }));
    out.extend(walk("extension", &|_: &str| true));
    out.extend(walk("web", &|_: &str| true));
    out.sort();
    Ok(out)
}

/// The lines holding a promise word: (place, line) to (says zero-knowledge,
/// says end-to-end).
fn found(places: &[(String, Vec<u8>)]) -> BTreeMap<(String, usize), (bool, bool)> {
    let mut out = BTreeMap::new();
    for (rel, bytes) in places {
        let Ok(text) = std::str::from_utf8(bytes) else {
            continue;
        };
        for (i, line) in text.lines().enumerate() {
            let lower = line.to_lowercase();
            if PHRASES.iter().any(|p| lower.contains(p)) {
                let zk = lower.contains("zero-knowledge") || lower.contains("zero knowledge");
                let e2e = lower.contains("end-to-end") || lower.contains("end to end");
                out.insert((rel.clone(), i + 1), (zk, e2e));
            }
        }
    }
    out
}

fn yes(word: &str) -> Option<bool> {
    match word {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

/// C1-09, ruling R9: every line of ruling (5b)'s places that holds a promise
/// word is classified in promise.tsv, and every row of it matches a line;
/// web/ is absent at this base.
#[test]
fn e13s8_c1_09_r9_promise_places_match_the_table() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let places = places(&root).unwrap();
    let found = found(&places);
    let mut wrong = Vec::new();
    let mut rows = 0;
    for row in TABLE
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<&str> = row.split('\t').collect();
        let [place, line, promise, zk, e2e, ..] = f[..] else {
            wrong.push(format!("not a row: {row}"));
            continue;
        };
        rows += 1;
        let line: usize = line.parse().unwrap_or(0);
        let (Some(_), Some(zk), Some(e2e)) = (yes(promise), yes(zk), yes(e2e)) else {
            wrong.push(format!("{place}:{line}: yes or no in each column"));
            continue;
        };
        match found.get(&(place.to_owned(), line)) {
            None => wrong.push(format!("{place}:{line}: the row matches no line")),
            Some((says_zk, says_e2e)) => {
                if *says_zk != zk {
                    wrong.push(format!("{place}:{line}: says zero-knowledge {says_zk}"));
                }
                if e2e && !says_e2e {
                    wrong.push(format!("{place}:{line}: end-to-end is not there"));
                }
            }
        }
    }
    let listed: Vec<(String, usize)> = TABLE
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .filter_map(|l| {
            let mut f = l.split('\t');
            Some((f.next()?.to_owned(), f.next()?.parse().ok()?))
        })
        .collect();
    for key in found.keys() {
        if !listed.contains(key) {
            wrong.push(format!("{}:{}: not in promise.tsv", key.0, key.1));
        }
    }
    assert!(
        !root.join("web").exists(),
        "web/ is there: E20 added it, so its rows are due"
    );
    assert!(
        rows > 0 && places.len() > 6,
        "{rows} rows, {} places",
        places.len()
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// C1R2-03, ruling (5b), LD-340: a line that says "never leave" alone (not
/// "never leaves") holds a promise word, so the survey classifies it.
#[test]
fn e13s8_ld340_5b_c1r2_03_never_leave_alone_is_a_promise_word() {
    let place = [(
        "fixture".to_owned(),
        b"Breach checks.\nYour passwords never leave your Mac.\n".to_vec(),
    )];
    let found = found(&place);
    assert_eq!(
        found.keys().collect::<Vec<_>>(),
        [&("fixture".to_owned(), 2)]
    );
}
