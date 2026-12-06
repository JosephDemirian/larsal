//! E13-S8 (LD-340): the zero-knowledge proof run, run 1 (after E17-S2). One
//! command reruns it all, this part and larsal-server's `tests/e13s8.rs`
//! (revoke and sign-out): `cargo test --offline --locked -p larsal-ffi
//! -p larsal-server --features larsal-ffi/sync e13s8`, with
//! `E13S8_PROOF=<folder>` to keep the tables there:
//!
//! - [`flow`] runs ruling (1)'s client flows in a child test process
//!   ([`child_flow`], started with `current_exe`, `--exact`, the test's
//!   name and `--nocapture`, its stdout and stderr piped to files under the proof
//!   folder), so the server's whole log is that child's stderr. Every client
//!   is larsal-sync's, pinned to `Scripted::proxy` in front of Larsal's
//!   server in process; the child keeps every request and reply the proxy
//!   saw, a snapshot of the server's whole data folder after each step, and
//!   the needle list (ruling (2)), which lives here in the harness;
//! - [`proof`] searches all of it (ruling (3)), plants the controls, runs the
//!   offline guessing of ruling (4) and writes the tables under the proof
//!   folder; the tests below each check one rule, named by its card row (or,
//!   from round 2, by Checker 1's finding and the lead's ruling);
//! - [`promise`] reads ruling (5b)'s places from the tree against the
//!   committed table `e13s8/promise.tsv` (ruling R9); `e13s8/not-run.tsv`
//!   holds what run 1 cannot run and the run that covers it (ruling R8).
//!
//! The proof folder is `$E13S8_PROOF`, or `$TMPDIR/e13s8-proof-<pid>`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines
)]

#[path = "../../larsal-server/tests/e13s8/forms.rs"]
mod forms;

mod flow;
mod promise;
mod proof;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// What a needle is, for its forms and its allowed places (ruling (2b)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// UTF-8 text: its UTF-16, JSON and CRLF forms too. A text the harness
    /// writes is a word and 8 random hex characters, at least 12 bytes and
    /// unique to the run (ruling R11).
    Text,
    /// A text of a fixed fixture (the demo file's own password, the demo
    /// vault's strings): searched as a text, but not run-unique, so ruling
    /// R11's rule does not count it.
    Fixture,
    /// A text short by design: an approval's 6-digit compare code (ruling
    /// (2b)); searched as a text, not counted by ruling R11's rule.
    Short,
    /// Bytes.
    Bin,
    /// An approval code's 16 bytes: allowed only in N's `Authorization:
    /// Approval` line and, as its SHA-256, in `POST /v1/approvals`'s body,
    /// `approvals.code_hash` and store.sqlite's and -wal's bytes.
    Code,
}

impl Kind {
    fn tag(self) -> &'static str {
        match self {
            Kind::Text => "text",
            Kind::Fixture => "fixture",
            Kind::Short => "short",
            Kind::Bin => "bin",
            Kind::Code => "code",
        }
    }

    fn read(tag: &str) -> Option<Self> {
        match tag {
            "text" => Some(Kind::Text),
            "fixture" => Some(Kind::Fixture),
            "short" => Some(Kind::Short),
            "bin" => Some(Kind::Bin),
            "code" => Some(Kind::Code),
            _ => None,
        }
    }

    /// Searched with the text forms (UTF-16, JSON, CRLF).
    fn is_text(self) -> bool {
        matches!(self, Kind::Text | Kind::Fixture | Kind::Short)
    }
}

/// The needle list (ruling (2)): kind, name, value.
#[derive(Default)]
struct Needles(Vec<(Kind, String, Vec<u8>)>);

impl Needles {
    fn text(&mut self, name: &str, value: &str) {
        self.push(Kind::Text, name, value.as_bytes());
    }

    fn fixture(&mut self, name: &str, value: &str) {
        self.push(Kind::Fixture, name, value.as_bytes());
    }

    fn short(&mut self, name: &str, value: &str) {
        self.push(Kind::Short, name, value.as_bytes());
    }

    /// Ruling R1: a private key's PEM text, and each line of its body (64 or
    /// 70 characters; the last too when it has 12 bytes or more), each a text
    /// needle of its own, named `<name>: PEM line <k>`.
    fn pem(&mut self, name: &str, text: &str) {
        self.text(name, text);
        let body = text
            .lines()
            .filter(|l| !l.starts_with("-----") && l.len() >= 12);
        for (k, line) in body.enumerate() {
            self.text(&format!("{name}: PEM line {k}"), line);
        }
    }

    fn bin(&mut self, name: &str, value: &[u8]) {
        self.push(Kind::Bin, name, value);
    }

    fn code(&mut self, name: &str, value: &[u8]) {
        self.push(Kind::Code, name, value);
    }

    fn push(&mut self, kind: Kind, name: &str, value: &[u8]) {
        assert!(!name.contains(['\t', '\n']), "{name}");
        assert!(!value.is_empty(), "{name} is empty");
        self.0.push((kind, name.to_owned(), value.to_vec()));
    }

    fn write(&self, path: &Path) {
        let mut out = String::new();
        for (kind, name, value) in &self.0 {
            out.push_str(&format!("{}\t{name}\t{}\n", kind.tag(), forms::hex(value)));
        }
        std::fs::write(path, out).unwrap();
    }

    fn read(path: &Path) -> Self {
        let text = std::fs::read_to_string(path).unwrap();
        Self(
            text.lines()
                .map(|l| {
                    let mut f = l.split('\t');
                    let kind = Kind::read(f.next().unwrap()).unwrap();
                    let name = f.next().unwrap().to_owned();
                    (kind, name, forms::unhex(f.next().unwrap()).unwrap())
                })
                .collect(),
        )
    }
}

/// The proof folder.
fn proof_dir() -> PathBuf {
    std::env::var_os("E13S8_PROOF")
        .filter(|p| !p.is_empty())
        .map_or_else(
            || std::env::temp_dir().join(format!("e13s8-proof-{}", std::process::id())),
            PathBuf::from,
        )
}

/// The one proof of this process: the child run and the whole search, once.
fn the_proof() -> &'static proof::Proof {
    static PROOF: OnceLock<proof::Proof> = OnceLock::new();
    PROOF.get_or_init(|| proof::Proof::make(&proof_dir()))
}

/// The child: ruling (1)'s flows. Only the parent starts it, with
/// `E13S8_CHILD` naming the work folder; else it does nothing and passes
/// (not `#[ignore]`: the guarded tool fails a newly ignored test).
#[test]
fn child_flow() {
    let Some(work) = std::env::var_os("E13S8_CHILD").filter(|w| !w.is_empty()) else {
        return;
    };
    flow::child(Path::new(&work));
}

fn check(name: &str) {
    let p = the_proof();
    let failed = p.failures(name);
    assert!(
        failed.is_empty(),
        "{name}: {} (proof folder {})\n{}",
        failed.len(),
        p.dir.display(),
        failed.join("\n")
    );
}

/// Ruling (1): the child ran every flow to its end (each flow's own checks
/// are in it: Codes match with N signed in and synced, Codes differ, expiry
/// on the server's clock, N cancelling, the recovery sign-in and restore,
/// the uploads with their parts, the 412 merge, field 12 refused).
#[test]
fn e13s8_ld340_r1_every_flow_of_run_1_ran() {
    check("flows");
}

/// Ruling (1): the 21 routes the client flows reach, each in the recording
/// and in the log (revoke and sign-out: larsal-server tests/e13s8.rs).
#[test]
fn e13s8_ld340_r1_syn01_13_every_client_route_reached_and_logged() {
    check("routes");
}

/// Ruling (3): the proxy's recording equals the log's request lines in
/// count, route names and order; every `larsal-server:` line is a request,
/// sweep or route-failed line; no log line holds a session token or any of
/// LD-321's log needles.
#[test]
fn e13s8_ld340_ld321_seen_equals_log_and_log_holds_no_secret() {
    check("log");
}

/// Rulings (2), (2b), (3), AT-L08, SV-01: no needle, in any form, in any
/// searched place but its allowed ones.
#[test]
fn e13s8_ld340_at_l08_sv01_no_needle_outside_its_allowed_places() {
    check("needles");
}

/// Ruling (3): the search saw what it must: every snapshot, every table with
/// rows in some snapshot, the uploaded vault bytes in blobs/, the codes'
/// SHA-256 in their allowed places.
#[test]
fn e13s8_ld340_r3_the_search_sees_every_place() {
    check("sanity");
}

/// Ruling (4), AT-L06, SV-03, SYN-03 T01: 1,000 guesses open nothing, are
/// refused alike, and none of their P, T or A (or SHA-256) is stored.
#[test]
fn e13s8_at_l06_sv03_syn03_t01_offline_guessing_finds_nothing() {
    check("guesses");
}

/// LD-427: a field 12 present before the link is gone from every searched
/// byte, and a field-12 copy gives MSG-SYNC-SAVE-FIRST with no PUT.
#[test]
fn e13s8_ld427_field_12_never_reaches_the_server() {
    check("field12");
}

/// C1-01, ruling R1: every private key's PEM, planted raw, as JSON with `\n`
/// and with CRLF (the passkey's) and as JSON (each SSH key file), is found
/// through its own body-line needles and through its whole text's `raw`,
/// `json-short` or `crlf` form, never only through the key's comment.
#[test]
fn e13s8_c1_01_r1_pem_lines_and_json_forms_find_every_private_key() {
    check("pem");
}

/// C1-02, C1-10, rulings R2 and R10: the planted control, in every form,
/// planted into a snapshot file, a table value, the log, a request, a reply
/// and the child's stdout, is found through the main search in every form
/// and class (planted.tsv's counts all above zero) and nowhere in the run's
/// own bytes; the literal control's forms (ruling R3) each at its place.
#[test]
fn e13s8_c1_02_r2_planted_control_found_through_the_main_search() {
    check("planted");
}

/// C1-04, ruling R4: a needle inside a longer byte string at byte offsets 1
/// and 2, encoded whole as base64url (mixed alphabet) and as base32 (mixed
/// case), so no direct form appears, is found, and only by the decoded-run
/// search.
#[test]
fn e13s8_c1_04_r4_the_decoded_run_search_finds_an_encoded_needle() {
    check("decoded");
}

/// C1-05, ruling R5, LD-264: E16-S7b's master-password key change ran and
/// synced, with syn03_14_t24's key-change needles in the list.
#[test]
fn e13s8_c1_05_r5_ld264_the_key_change_ran_with_its_needles() {
    check("keychange");
}

/// C1-08, rulings R8, B2 and R14: what run 1 cannot run at its base, in the
/// committed table `e13s8/not-run.tsv`: each with the run that covers it or
/// "no run named yet"; every "no run named yet" flow a Low, open findings row,
/// not a card row; E25-S5's hybrid TLS named for run 2; C1-14's carried limit
/// an Info row for run 2.
#[test]
fn e13s8_c1_08_r8_flows_not_run_name_their_run_and_record() {
    let rows: Vec<Vec<&str>> = include_str!("e13s8/not-run.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').collect())
        .collect();
    let mut wrong = Vec::new();
    for r in &rows {
        let [flow, _, run, record] = r[..] else {
            wrong.push(format!("not a row: {r:?}"));
            continue;
        };
        let named = run
            .strip_prefix("run ")
            .and_then(|t| t.get(..1))
            .and_then(|d| d.parse::<u8>().ok())
            .is_some_and(|n| (2..=5).contains(&n));
        if run == "no run named yet" {
            if record != "proposed-findings.md (Low, open)" {
                wrong.push(format!("{flow}: no run named yet, but in {record}"));
            }
        } else if !named {
            wrong.push(format!("{flow}: run {run:?}"));
        }
    }
    let story = |s: &str| rows.iter().find(|r| r.get(1) == Some(&s));
    for s in ["E22, E23", "E17-S5 to E17-S7", "E18-S6"] {
        if story(s).is_none_or(|r| r[2] != "no run named yet") {
            wrong.push(format!("{s}: not a no-run-named-yet row"));
        }
    }
    if story("E25-S5").is_none_or(|r| r[2] != "run 2 (its base holds it)") {
        wrong.push("E25-S5: not named for run 2 (B2)".to_owned());
    }
    if story("C1-14").is_none_or(|r| r[2] != "run 2" || r[3] != "proposed-findings.md (Info, open)")
    {
        wrong.push("C1-14: not an Info row for run 2 (R14)".to_owned());
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// C1-11, ruling R11: every text needle the harness writes is at least 12
/// bytes and once in the needle list; fixtures and short codes are classed
/// apart.
#[test]
fn e13s8_c1_11_r11_text_needles_are_run_unique() {
    check("unique");
}

/// C1-12, ruling R12: the guesses ran against every uploaded vault body,
/// keyed by path and upload index (as many as the recording's vault PUTs).
#[test]
fn e13s8_c1_12_r12_guesses_try_every_uploaded_body() {
    check("bodies");
}

/// C1-13, ruling R13: a snapshot of every approval at created, claimed and
/// ended, and at compared and sealed where its flow has them.
#[test]
fn e13s8_c1_13_r13_a_snapshot_at_every_approval_stage() {
    check("stages");
}
