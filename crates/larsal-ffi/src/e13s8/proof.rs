//! E13-S8 (LD-340), rulings (2) to (4): the parent's half. It starts the
//! child, then searches every place the child left: each request and reply
//! the proxy saw, the server's log (the child's stderr), and each snapshot
//! of the server's data folder, raw (every file) and value by value (every
//! column of the 8 tables and sqlite_master, read by /usr/bin/sqlite3 on a
//! copy with the WAL applied). Each place is searched for every form of
//! every needle, and its base64url and base32 runs, decoded, for the raw
//! forms. It plants controls into copies of each kind of place, as hays of
//! the same list the main search reads (round 2, ruling R2), runs 1,000
//! guesses, and writes its tables into the proof folder.

use super::forms::{self, Index, hex};
use super::{Kind, Needles};
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_format::limits::Limits;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

/// The checks, each one test of e13s8.rs.
const CHECKS: [&str; 14] = [
    "flows",
    "routes",
    "log",
    "needles",
    "sanity",
    "planted",
    "guesses",
    "field12",
    "pem",
    "decoded",
    "keychange",
    "unique",
    "bodies",
    "stages",
];

/// The 8 tables of the server's store (schema 3).
const TABLES: [&str; 8] = [
    "accounts",
    "devices",
    "challenges",
    "sessions",
    "vaults",
    "vault_versions",
    "keyparts",
    "approvals",
];

/// The routes N's `Authorization: Approval` line goes on (ruling (2b)).
const APPROVAL_LINE_ROUTES: [&str; 5] = [
    "approval_claim",
    "approval_commit",
    "approval_reveal",
    "approval_get",
    "approval_delete",
];

/// Where a searched byte string came from.
#[derive(Clone)]
enum Class {
    /// A request: its route, its `Authorization: Approval` line (start,
    /// end) and where its body starts.
    Request {
        route: &'static str,
        approval_line: Option<(usize, usize)>,
        body: usize,
    },
    Reply,
    Log,
    /// The child's stdout (ruling R14).
    Stdout,
    /// A file of a snapshot; its name.
    File(String),
    /// A value of a snapshot's store: table and column.
    Value(String, String),
}

struct Hay {
    place: String,
    class: Class,
    bytes: Vec<u8>,
    /// A planted copy (ruling R2), not one of the run's own places.
    planted: bool,
}

impl Class {
    /// The place class of planted.tsv (ruling R10).
    fn name(&self) -> &'static str {
        match self {
            Class::Request { .. } => "request",
            Class::Reply => "reply",
            Class::Log => "log",
            Class::Stdout => "child stdout",
            Class::File(_) => "snapshot file",
            Class::Value(..) => "table value",
        }
    }
}

/// One request and its reply, as the proxy saw them.
struct Exchange {
    method: String,
    path: String,
    route: &'static str,
    request: Vec<u8>,
    reply: Vec<u8>,
}

impl Exchange {
    fn head_end(&self) -> usize {
        self.request
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map_or(self.request.len(), |p| p + 4)
    }

    fn body(&self) -> &[u8] {
        &self.request[self.head_end()..]
    }

    fn reply_body(&self) -> &[u8] {
        let at = self
            .reply
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map_or(self.reply.len(), |p| p + 4);
        &self.reply[at..]
    }

    /// The `Authorization: Approval` line's start and end in the request.
    fn approval_line(&self) -> Option<(usize, usize)> {
        let head = &self.request[..self.head_end()];
        let lower = head.to_ascii_lowercase();
        let at = lower
            .windows(24)
            .position(|w| w == b"authorization: approval ")?;
        let end = head[at..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map_or(head.len(), |p| at + p);
        Some((at, end))
    }

    fn hay(&self, n: usize) -> [Hay; 2] {
        [
            Hay {
                place: format!("request {n:04} {} {}", self.method, self.route),
                class: Class::Request {
                    route: self.route,
                    approval_line: self.approval_line(),
                    body: self.head_end(),
                },
                bytes: self.request.clone(),
                planted: false,
            },
            Hay {
                place: format!("reply {n:04} {} {}", self.method, self.route),
                class: Class::Reply,
                bytes: self.reply.clone(),
                planted: false,
            },
        ]
    }
}

/// A hit: needle, form, place (its index in the hay list and its name),
/// where it starts, and the allowed place it is in, if any.
struct Hit {
    needle: usize,
    form: String,
    hay: usize,
    place: String,
    at: usize,
    len: usize,
    allowed: Option<&'static str>,
}

/// Ruling (2b)'s allowed place of an approval code's SHA-256 in a request.
const BODY: &str = "its SHA-256 in POST /v1/approvals's body";

/// C1R2-07: the client sends the code's SHA-256 in one form only,
/// [`forms::SENT_FORM`]; of `hits` (one hay's), a body hit outside a span of
/// that form loses its allowance ([`forms::sent_form_only`]).
fn sent_form_only(hits: &mut [Hit]) {
    let body: Vec<(usize, &str, usize, usize)> = hits
        .iter()
        .filter(|h| h.allowed == Some(BODY))
        .map(|h| (h.needle, h.form.as_str(), h.at, h.at + h.len))
        .collect();
    let keep = forms::sent_form_only(&body);
    for (h, keep) in hits
        .iter_mut()
        .filter(|h| h.allowed == Some(BODY))
        .zip(keep)
    {
        if !keep {
            h.allowed = None;
        }
    }
}

/// Ruling (2b): the allowed places of an approval code; every other needle
/// has none. `at..at + len` is where the hit lies (a decoded run's span).
fn allowed(kind: Kind, form: &str, class: &Class, at: usize, len: usize) -> Option<&'static str> {
    if kind != Kind::Code {
        return None;
    }
    let hash = form.starts_with("sha256:");
    match class {
        Class::Request {
            route,
            approval_line,
            body,
        } => {
            if let Some((start, end)) = approval_line
                && !hash
                && at >= *start
                && at + len <= *end
                && APPROVAL_LINE_ROUTES.contains(route)
            {
                return Some("N's Authorization: Approval line");
            }
            (hash && *route == "approvals" && at >= *body).then_some(BODY)
        }
        Class::File(name)
            if form == "sha256:raw" && (name == "store.sqlite" || name == "store.sqlite-wal") =>
        {
            Some("its SHA-256 in store.sqlite / store.sqlite-wal")
        }
        Class::Value(table, column)
            if form == "sha256:raw" && table == "approvals" && column == "code_hash" =>
        {
            Some("its SHA-256 in approvals.code_hash")
        }
        _ => None,
    }
}

/// The indexes of `needles`: every form of each, and the raw forms alone
/// (for the decoded runs).
fn indexes(needles: &[(Kind, String, Vec<u8>)]) -> (Index, Index) {
    let mut all = Vec::new();
    let mut raw = Vec::new();
    for (i, (kind, _, value)) in needles.iter().enumerate() {
        for (form, bytes) in forms::all_forms(value, kind.is_text()) {
            if bytes.len() < 6 {
                continue;
            }
            let n = forms::Needle {
                secret: i,
                form: form.clone(),
                bytes,
            };
            if form == "raw" || form == "sha256:raw" {
                raw.push(n.clone());
            }
            all.push(n);
        }
    }
    (Index::new(all), Index::new(raw))
}

/// Every hit of `all` in `hay` (the `h`th of the list), and of `raw` in its
/// decoded runs. The one search of the run's own places and the planted ones.
fn search(h: usize, hay: &Hay, kinds: &[Kind], all: &Index, raw: &Index, out: &mut Vec<Hit>) {
    let first = out.len();
    let mut push = |i: usize, index: &Index, at: usize, len: usize, run: bool| {
        let n = &index.needles[i];
        out.push(Hit {
            needle: n.secret,
            form: if run {
                format!("{} (decoded run)", n.form)
            } else {
                n.form.clone()
            },
            hay: h,
            place: hay.place.clone(),
            at,
            len,
            allowed: allowed(kinds[n.secret], &n.form, &hay.class, at, len),
        });
    };
    all.search(&hay.bytes, |i, at| {
        let len = all.needles[i].bytes.len();
        push(i, all, at, len, false);
    });
    for (start, end, decoded) in forms::runs(&hay.bytes) {
        raw.search(&decoded, |i, _| push(i, raw, start, end - start, true));
    }
    sent_form_only(&mut out[first..]);
}

/// One value of a store: (table, column, row, bytes).
type Value = (String, String, usize, Vec<u8>);

/// The rows of every table and of sqlite_master of the store in `snap`, read
/// by /usr/bin/sqlite3 on a copy in `scratch` (the WAL applied; never
/// `immutable=1`): (table, column, row, bytes).
fn values(snap: &Path, scratch: &Path) -> Result<Vec<Value>, String> {
    let _ = fs::remove_dir_all(scratch);
    fs::create_dir_all(scratch).map_err(|e| e.to_string())?;
    for name in ["store.sqlite", "store.sqlite-wal", "store.sqlite-shm"] {
        if snap.join(name).exists() {
            fs::copy(snap.join(name), scratch.join(name)).map_err(|e| e.to_string())?;
        }
    }
    let db = scratch.join("store.sqlite");
    if !db.exists() {
        return Err(format!("{}: no store.sqlite", snap.display()));
    }
    let sql = |q: &str| -> Result<String, String> {
        let out = Command::new("/usr/bin/sqlite3")
            .arg("-batch")
            .arg("-bail")
            .arg(&db)
            .arg(q)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).into_owned());
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let mut columns: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in sql(
        "SELECT m.name, p.name FROM sqlite_master m, pragma_table_info(m.name) p \
         WHERE m.type = 'table' ORDER BY m.name, p.cid;",
    )?
    .lines()
    {
        let (t, c) = line.split_once('|').ok_or(line.to_owned())?;
        columns.entry(t.to_owned()).or_default().push(c.to_owned());
    }
    columns.insert(
        "sqlite_master".to_owned(),
        ["type", "name", "tbl_name", "rootpage", "sql"]
            .map(str::to_owned)
            .to_vec(),
    );
    let mut q = String::new();
    for (t, cs) in &columns {
        let list: Vec<String> = cs.iter().map(|c| format!("hex(\"{c}\")")).collect();
        let _ = write!(q, "SELECT '{t}', {} FROM \"{t}\";", list.join(", "));
    }
    let mut rows: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = Vec::new();
    for line in sql(&q)?.lines() {
        let mut f = line.split('|');
        let t = f.next().unwrap_or("").to_owned();
        let row = *rows.entry(t.clone()).or_default();
        *rows.get_mut(&t).unwrap() += 1;
        let cs = columns.get(&t).ok_or(format!("table {t}"))?;
        for (c, h) in cs.iter().zip(f) {
            out.push((
                t.clone(),
                c.clone(),
                row,
                forms::unhex(h).ok_or(format!("hex of {t}.{c}"))?,
            ));
        }
        if cs.is_empty() {
            out.push((t.clone(), String::new(), row, Vec::new()));
        }
    }
    Ok(out)
}

/// The value of `"key":"…"` in a flat JSON body.
fn json_value(body: &[u8], key: &str) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let at = text.find(&format!("\"{key}\":\""))? + key.len() + 4;
    let rest = text.get(at..)?;
    Some(rest[..rest.find('"')?].to_owned())
}

fn b64url(text: &str) -> Option<Vec<u8>> {
    larsal_crypto::base64::decode(larsal_crypto::base64::Form::Url, text).ok()
}

/// A wrap record of a `PUT …/keypart` or `POST …/seal` body.
fn wrap_record(body: &[u8]) -> Option<larsal_crypto::wrap_record::WrapRecord> {
    let signer: [u8; 16] = forms::unhex(&json_value(body, "signer")?)?
        .try_into()
        .ok()?;
    Some(larsal_crypto::wrap_record::WrapRecord {
        suite: larsal_crypto::wrap_record::SUITE,
        enc: b64url(&json_value(body, "enc")?)?,
        ct: b64url(&json_value(body, "ct")?)?,
        info: b64url(&json_value(body, "info")?)?,
        signer,
        signature: b64url(&json_value(body, "signature")?)?,
    })
}

/// The `/bin/date` time, for the report (ruling: times from /bin/date only).
fn date() -> String {
    Command::new("/bin/date")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default()
}

/// The proof: every check's failures, and where its tables went.
pub(super) struct Proof {
    pub dir: PathBuf,
    failures: BTreeMap<&'static str, Vec<String>>,
}

impl Proof {
    pub fn failures(&self, name: &str) -> Vec<String> {
        self.failures
            .get(name)
            .cloned()
            .unwrap_or_else(|| vec![format!("the check {name} did not run")])
    }

    fn fail(&mut self, check: &'static str, what: String) {
        self.failures.entry(check).or_default().push(what);
    }

    /// `check` ran to its end (with or without failures); a check that never
    /// gets here fails as "did not run".
    fn ran(&mut self, check: &'static str) {
        self.failures.entry(check).or_default();
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.dir.join(name), text).unwrap();
    }

    /// Starts the child, then searches what it left.
    pub fn make(dir: &Path) -> Self {
        let _ = fs::remove_dir_all(dir);
        fs::create_dir_all(dir).unwrap();
        let mut p = Self {
            dir: dir.to_path_buf(),
            failures: BTreeMap::new(),
        };
        let work = dir.join("work");
        let started = date();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "e13s8::child_flow",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("E13S8_CHILD", &work)
            .stdout(fs::File::create(dir.join("child-stdout.txt")).unwrap())
            .stderr(fs::File::create(dir.join("child-stderr.txt")).unwrap())
            .status()
            .unwrap();
        let ended = date();
        let child_out = fs::read_to_string(dir.join("child-stdout.txt")).unwrap_or_default();
        let failed =
            format!("the child failed ({status}): see child-stdout.txt and child-stderr.txt");
        if !work.join("needles.tsv").exists() {
            for c in CHECKS {
                p.fail(c, failed.clone());
            }
            return p;
        }
        if !status.success() || !child_out.contains("test result: ok. 1 passed;") {
            // What it recorded before the failing step is still searched.
            p.fail("flows", failed);
        }
        let mut summary = format!("child: {started} to {ended}, {status}\n");
        let searched = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            p.search_all(&work, &mut summary);
        }));
        if let Err(e) = searched {
            let text = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|t| (*t).to_owned()))
                .unwrap_or_default();
            let _ = writeln!(summary, "the search stopped: {text}");
        }
        for c in CHECKS {
            if !p.failures.contains_key(c) {
                p.fail(
                    c,
                    "did not run (summary.txt says where the search stopped)".to_owned(),
                );
            }
        }
        let mut t = String::from("check\tresult\tfailures (first 20)\n");
        for c in CHECKS {
            let f = &p.failures[c];
            let _ = writeln!(
                t,
                "{c}\t{}\t{}",
                if f.is_empty() { "green" } else { "red" },
                f.iter().take(20).cloned().collect::<Vec<_>>().join(" | ")
            );
        }
        p.write("checks.tsv", &t);
        p.write("summary.txt", &summary);
        p
    }

    fn search_all(&mut self, work: &Path, summary: &mut String) {
        // The encoder's known answers (ruling R3): published vectors and the
        // literal control; an encoder that drops or breaks a form fails.
        match forms::check_forms() {
            Ok(n) => {
                let _ = writeln!(
                    summary,
                    "forms: {n} forms a text, known answers right (RFC 4648, FIPS 180, UTF-16, the JSON escapes, the literal control's {} forms)",
                    forms::LITERAL_FORMS.len()
                );
            }
            Err(e) => self.fail("sanity", format!("the encoder: {e}")),
        }
        let needles = Needles::read(&work.join("needles.tsv")).0;
        let facts: Vec<Vec<String>> = fs::read_to_string(work.join("facts.tsv"))
            .unwrap()
            .lines()
            .map(|l| l.split('\t').map(str::to_owned).collect())
            .collect();
        let fact = |k: &str| facts.iter().find(|f| f[0] == k).map(|f| f[1].clone());
        let steps: Vec<(String, usize)> = fs::read_to_string(work.join("steps.tsv"))
            .unwrap()
            .lines()
            .map(|l| {
                let (a, b) = l.split_once('\t').unwrap();
                (a.to_owned(), b.parse().unwrap())
            })
            .collect();
        let flows = fs::read_to_string(work.join("flows.tsv")).unwrap();
        self.write("flows.tsv", &flows);
        if flows.lines().count() < 10 {
            self.fail("flows", format!("{} flows ended", flows.lines().count()));
        }
        for f in facts.iter().filter(|f| f[0].ends_with("_failed")) {
            self.fail(
                "flows",
                format!("{}: {}", f[0], f.get(1).cloned().unwrap_or_default()),
            );
        }
        self.ran("flows");

        // The recording.
        let mut seen: Vec<Exchange> = Vec::new();
        for i in 0.. {
            let q = work.join(format!("seen/{i:04}.req"));
            let Ok(request) = fs::read(&q) else { break };
            let reply = fs::read(work.join(format!("seen/{i:04}.rep"))).unwrap();
            let line = String::from_utf8_lossy(
                &request[..request.iter().position(|&b| b == b'\r').unwrap_or(0)],
            )
            .into_owned();
            let mut w = line.split(' ');
            let method = w.next().unwrap_or("").to_owned();
            let path = w.next().unwrap_or("").to_owned();
            let route = forms::route_name(&method, &path);
            seen.push(Exchange {
                method,
                path,
                route,
                request,
                reply,
            });
        }
        let log = fs::read(self.dir.join("child-stderr.txt")).unwrap();
        let log_text = String::from_utf8_lossy(&log).into_owned();
        let stdout = fs::read(self.dir.join("child-stdout.txt")).unwrap_or_default();
        self.check_log(&seen, &log, &log_text, summary);
        self.ran("log");
        self.check_routes(&seen, &log_text, summary);
        self.ran("routes");
        self.check_unique(&needles, summary);
        self.ran("unique");
        self.check_stages(&steps, summary);
        self.ran("stages");

        // The controls, needles of the main search like every other: the
        // planted control (its forms from the encoder), the literal control
        // (its forms planted from LITERAL_FORMS, ruling R3) and the
        // decoded-run control (ruling R4). They are found where planted and
        // nowhere in the run's own bytes.
        let control = format!(
            "control-{}",
            hex(larsal_crypto::random::bytes(8).unwrap().expose())
        );
        let decoded = decoded_control();
        let mut all_needles = needles.clone();
        let control_at = all_needles.len();
        all_needles.push((
            Kind::Text,
            "the planted control".to_owned(),
            control.clone().into_bytes(),
        ));
        all_needles.push((
            Kind::Text,
            "the literal control".to_owned(),
            forms::LITERAL_CONTROL.as_bytes().to_vec(),
        ));
        all_needles.push((
            Kind::Bin,
            "the decoded-run control".to_owned(),
            decoded.clone(),
        ));
        let controls = Controls {
            control: control_at,
            literal: control_at + 1,
            decoded: control_at + 2,
        };
        let all_kinds: Vec<Kind> = all_needles.iter().map(|n| n.0).collect();
        let (all, raw) = indexes(&all_needles);

        // Every place of the run.
        let mut hays: Vec<Hay> = Vec::new();
        for (i, x) in seen.iter().enumerate() {
            hays.extend(x.hay(i));
        }
        hays.push(Hay {
            place: "the server's log (the child's stderr)".to_owned(),
            class: Class::Log,
            bytes: log.clone(),
            planted: false,
        });
        hays.push(Hay {
            place: "the child's stdout".to_owned(),
            class: Class::Stdout,
            bytes: stdout.clone(),
            planted: false,
        });
        let snaps = work.join("snap");
        let mut tables: BTreeMap<String, Vec<String>> = TABLES
            .iter()
            .map(|t| ((*t).to_owned(), Vec::new()))
            .collect();
        let mut snap_files = 0;
        for (label, _) in &steps {
            let dir = snaps.join(label);
            let files = forms::files(&dir);
            if !files.iter().any(|(p, _)| p.ends_with("store.sqlite")) {
                self.fail("sanity", format!("snapshot {label} has no store.sqlite"));
            }
            snap_files += files.len();
            hays.extend(file_hays(&format!("snapshot {label}"), &dir, files, false));
            match values(&dir, &work.join("values")) {
                Ok(rows) => {
                    let mut counts: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
                    for (t, c, row, bytes) in rows {
                        counts.entry(t.clone()).or_default().insert(row);
                        hays.push(Hay {
                            place: format!("snapshot {label}: value {t}.{c} row {row}"),
                            class: Class::Value(t, c),
                            bytes,
                            planted: false,
                        });
                    }
                    for (t, rows) in counts {
                        if let Some(l) = tables.get_mut(&t) {
                            l.push(format!("{label} ({})", rows.len()));
                        }
                    }
                }
                Err(e) => self.fail("sanity", format!("snapshot {label}: sqlite3: {e}")),
            }
        }
        let mut t = String::from("table\tsnapshots holding rows (rows)\n");
        for (table, list) in &tables {
            let _ = writeln!(t, "{table}\t{}", list.join(", "));
            if list.is_empty() {
                self.fail("sanity", format!("table {table} holds rows in no snapshot"));
            }
        }
        self.write("tables.tsv", &t);
        let own = hays.len();

        // The planted places (ruling R2): copies of each kind of place, in
        // the same list.
        let plan = self.plant(
            &mut hays,
            &control,
            &needles,
            &decoded,
            &steps,
            &seen,
            (&log, &stdout),
            work,
        );

        // The search: one loop, one function and one index over the run's
        // own places and the planted ones.
        let mut hits = Vec::new();
        let started = Instant::now();
        for (h, hay) in hays.iter().enumerate() {
            search(h, hay, &all_kinds, &all, &raw, &mut hits);
        }
        let bytes: usize = hays.iter().map(|h| h.bytes.len()).sum();
        let planted_places = hays.iter().filter(|h| h.planted).count();
        let _ = writeln!(
            summary,
            "search: {} needles (3 controls among them), {} needle forms, {} places of the hay list: {} the run's own ({} exchanges as request and reply, 1 log, 1 stdout, {} snapshots: {snap_files} files and their values) and {planted_places} planted, {bytes} bytes, {:.1} s",
            all_needles.len(),
            all.needles.len(),
            hays.len(),
            hays.len() - planted_places,
            seen.len(),
            steps.len(),
            started.elapsed().as_secs_f64()
        );
        if hays.len() - planted_places != own {
            self.fail(
                "planted",
                "a planted place counted as the run's own".to_owned(),
            );
        }
        let (own_hits, planted_hits): (Vec<Hit>, Vec<Hit>) =
            hits.into_iter().partition(|h| !hays[h.hay].planted);
        self.report_hits(&all_needles, &own_hits, &hays, &all, summary);
        self.ran("needles");

        // Sanity: the vault bytes in blobs/, the codes' SHA-256 where allowed.
        let first_put = seen
            .iter()
            .find(|x| x.method == "PUT" && x.route == "vault_put")
            .map(|x| x.body().to_vec())
            .unwrap_or_default();
        let in_blobs = hays.iter().any(|h| {
            !h.planted
                && h.place.contains(": blobs/")
                && h.bytes
                    .windows(first_put.len().max(1))
                    .any(|w| w == first_put.as_slice())
        });
        if first_put.is_empty() || !in_blobs {
            self.fail(
                "sanity",
                "the first uploaded vault's bytes are in no snapshot's blobs/".to_owned(),
            );
        }
        for (i, (kind, name, _)) in needles.iter().enumerate() {
            if *kind != Kind::Code {
                continue;
            }
            for place in [
                "its SHA-256 in POST /v1/approvals's body",
                "its SHA-256 in approvals.code_hash",
                "its SHA-256 in store.sqlite / store.sqlite-wal",
                "N's Authorization: Approval line",
            ] {
                if !own_hits
                    .iter()
                    .any(|h| h.needle == i && h.allowed == Some(place))
                {
                    self.fail(
                        "sanity",
                        format!("{name}: never seen in its allowed place: {place}"),
                    );
                }
            }
        }
        self.ran("sanity");

        // LD-427.
        if fact("field12_gone_at_link").as_deref() != Some("true") {
            self.fail(
                "field12",
                "field 12 not gone from V1's file at the link".to_owned(),
            );
        }
        match fact("field12_refused_from").and_then(|f| f.parse::<usize>().ok()) {
            Some(from) if seen.len() >= from => {
                if seen[from..].iter().any(|x| x.method == "PUT") {
                    self.fail("field12", "a PUT after the field-12 copy".to_owned());
                }
            }
            _ => self.fail("field12", "the field-12 copy's run did not end".to_owned()),
        }
        for (i, (_, name, _)) in needles.iter().enumerate() {
            if name.contains("field 12") {
                let n = own_hits.iter().filter(|h| h.needle == i).count();
                if n > 0 {
                    self.fail("field12", format!("{name}: {n} hits"));
                }
            }
        }
        if !flows.contains("MSG-SYNC-SAVE-FIRST, no PUT") {
            self.fail("field12", "the child's LD-427 flow did not end".to_owned());
        }
        self.ran("field12");

        self.check_planted(&hays, &own_hits, &planted_hits, &controls, summary);
        self.ran("planted");
        self.check_pem(&all_needles, &hays, &planted_hits, &plan.pem);
        self.ran("pem");
        self.check_decoded(&hays, &planted_hits, &plan.decoded, controls.decoded);
        self.ran("decoded");
        self.check_keychange(&needles, &facts, &flows);
        self.ran("keychange");
        self.guesses(&needles, &facts, &seen, &hays[..own], summary);
        self.ran("guesses");
        self.ran("bodies");
    }

    fn report_hits(
        &mut self,
        needles: &[(Kind, String, Vec<u8>)],
        hits: &[Hit],
        hays: &[Hay],
        all: &Index,
        summary: &mut String,
    ) {
        let mut forms_of: BTreeMap<usize, usize> = BTreeMap::new();
        let mut searched_forms: BTreeMap<String, usize> = BTreeMap::new();
        for n in &all.needles {
            *forms_of.entry(n.secret).or_default() += 1;
            *searched_forms.entry(n.form.clone()).or_default() += 1;
        }
        let mut form_hits: BTreeMap<String, usize> = BTreeMap::new();
        for h in hits {
            *form_hits
                .entry(h.form.trim_end_matches(" (decoded run)").to_owned())
                .or_default() += 1;
        }
        let mut t = String::from(
            "kind\tneedle\tbytes\tforms searched\tfound outside allowed places\tfound in allowed places\n",
        );
        let mut allowed_rows: BTreeMap<(String, &'static str), usize> = BTreeMap::new();
        for (i, (kind, name, value)) in needles.iter().enumerate() {
            let outside = hits
                .iter()
                .filter(|h| h.needle == i && h.allowed.is_none())
                .count();
            let inside = hits
                .iter()
                .filter(|h| h.needle == i && h.allowed.is_some())
                .count();
            let _ = writeln!(
                t,
                "{}\t{name}\t{}\t{}\t{outside}\t{inside}",
                kind.tag(),
                value.len(),
                forms_of.get(&i).copied().unwrap_or(0)
            );
            for h in hits.iter().filter(|h| h.needle == i) {
                if let Some(a) = h.allowed {
                    *allowed_rows.entry((name.clone(), a)).or_default() += 1;
                }
            }
        }
        self.write("needles.tsv", &t);
        let mut t = String::from("needle\tallowed place (ruling (2b))\tcount\n");
        for ((n, a), c) in &allowed_rows {
            let _ = writeln!(t, "{n}\t{a}\t{c}");
        }
        self.write("allowed.tsv", &t);
        let mut t = String::from("form\tneedle forms searched\thits (the run's own places)\n");
        for (f, n) in &searched_forms {
            let _ = writeln!(t, "{f}\t{n}\t{}", form_hits.get(f).copied().unwrap_or(0));
        }
        self.write("forms.tsv", &t);
        let mut by_place: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for h in hits {
            let e = by_place.entry(h.place.as_str()).or_default();
            if h.allowed.is_none() {
                e.0 += 1;
            } else {
                e.1 += 1;
            }
        }
        let mut t = String::from(
            "place\tclass\tplanted\tbytes\thits outside allowed places\thits in allowed places\n",
        );
        for h in hays {
            let (o, a) = by_place.get(h.place.as_str()).copied().unwrap_or_default();
            let _ = writeln!(
                t,
                "{}\t{}\t{}\t{}\t{o}\t{a}",
                h.place,
                h.class.name(),
                if h.planted { "planted" } else { "own" },
                h.bytes.len()
            );
        }
        self.write("places.tsv", &t);
        let mut t = String::from("needle\tform\tplace\n");
        let mut outside = 0;
        for h in hits.iter().filter(|h| h.allowed.is_none()) {
            outside += 1;
            let _ = writeln!(t, "{}\t{}\t{}", needles[h.needle].1, h.form, h.place);
            if outside <= 200 {
                self.fail(
                    "needles",
                    format!("{} as {} in {}", needles[h.needle].1, h.form, h.place),
                );
            }
        }
        if outside > 200 {
            self.fail("needles", format!("{outside} hits in all: outside.tsv"));
        }
        self.write("outside.tsv", &t);
        let _ = writeln!(
            summary,
            "hits: {outside} outside allowed places, {} in allowed places",
            hits.len() - outside
        );
    }

    fn check_log(&mut self, seen: &[Exchange], log: &[u8], text: &str, summary: &mut String) {
        let server: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("larsal-server:"))
            .collect();
        let others: Vec<&str> = text
            .lines()
            .filter(|l| !l.starts_with("larsal-server:") && !l.trim().is_empty())
            .collect();
        let mut logged = Vec::new();
        for l in &server {
            if forms::is_request_line(l) {
                let w: Vec<&str> = l.split(' ').collect();
                logged.push((w[1].to_owned(), w[2].to_owned()));
            } else if !forms::is_other_server_line(l) {
                self.fail(
                    "log",
                    format!("not a request, sweep or route-failed line: {l}"),
                );
            }
        }
        let recorded: Vec<(String, String)> = seen
            .iter()
            .map(|x| {
                let m = if ["GET", "POST", "PUT", "DELETE"].contains(&x.method.as_str()) {
                    x.method.clone()
                } else {
                    "other".to_owned()
                };
                (m, x.route.to_owned())
            })
            .collect();
        if logged != recorded {
            let first = logged
                .iter()
                .zip(&recorded)
                .position(|(a, b)| a != b)
                .unwrap_or(logged.len().min(recorded.len()));
            self.fail(
                "log",
                format!(
                    "the recording ({} requests) and the log ({} request lines) differ from line {first}",
                    recorded.len(),
                    logged.len()
                ),
            );
        }
        // LD-321 (4), T20's log needles: the words, every token, code and
        // upload signature, every body and every JSON string value of 8
        // characters or more.
        let mut secrets: Vec<(String, Vec<u8>)> = vec![
            ("the word Authorization".into(), b"Authorization".to_vec()),
            ("the word Bearer".into(), b"Bearer".to_vec()),
        ];
        let mut tokens = 0;
        for (i, x) in seen.iter().enumerate() {
            let head = String::from_utf8_lossy(&x.request[..x.head_end()]).into_owned();
            for line in head.split("\r\n") {
                let lower = line.to_ascii_lowercase();
                for (label, prefix) in [
                    ("a session token", "authorization: bearer "),
                    ("an approval code line", "authorization: approval "),
                    ("an upload signature", "upload-signature: "),
                ] {
                    if lower.starts_with(prefix) {
                        tokens += usize::from(label == "a session token");
                        secrets.push((
                            format!("{label} of request {i}"),
                            line.as_bytes()[prefix.len()..].to_vec(),
                        ));
                    }
                }
            }
            let reply_body = x.reply_body();
            let reply_body: &[u8] = if reply_body.starts_with(b"{\"error\":") {
                b""
            } else {
                reply_body
            };
            for bytes in [x.body(), reply_body] {
                if bytes.len() >= 6 {
                    secrets.push((format!("a body of exchange {i}"), bytes.to_vec()));
                }
                let t = String::from_utf8_lossy(bytes);
                for value in t.split('"').skip(1).step_by(2) {
                    if value.len() >= 8 && !value.contains(':') {
                        secrets.push((
                            format!("a JSON value of exchange {i}"),
                            value.as_bytes().to_vec(),
                        ));
                    }
                }
            }
        }
        let index = Index::new(
            secrets
                .iter()
                .enumerate()
                .map(|(i, (_, b))| forms::Needle {
                    secret: i,
                    form: "raw".to_owned(),
                    bytes: b.clone(),
                })
                .collect(),
        );
        let mut found = BTreeSet::new();
        index.search(log, |i, _| {
            found.insert(index.needles[i].secret);
        });
        for i in found {
            self.fail("log", format!("the log holds {}", secrets[i].0));
        }
        if tokens == 0 || logged.is_empty() {
            self.fail(
                "log",
                "no session token or no request line to check".to_owned(),
            );
        }
        self.write(
            "log-check.txt",
            &format!(
                "larsal-server lines: {}\nrequest lines: {}\nrecorded requests: {}\nsweep and route-failed lines: {}\nother stderr lines (not the server's): {}\n{}\nLD-321 log needles: {} ({tokens} session tokens)\n",
                server.len(),
                logged.len(),
                recorded.len(),
                server.len() - logged.len(),
                others.len(),
                others.join("\n"),
                secrets.len()
            ),
        );
        let _ = writeln!(
            summary,
            "log: {} request lines for {} recorded requests, {} LD-321 log needles",
            logged.len(),
            recorded.len(),
            secrets.len()
        );
    }

    fn check_routes(&mut self, seen: &[Exchange], log: &str, summary: &mut String) {
        let mut t = String::from("route\tin the recording\tin the log\n");
        let mut reached = 0;
        for route in forms::ROUTES {
            let recorded = seen.iter().filter(|x| x.route == route).count();
            let logged = log
                .lines()
                .filter(|l| forms::is_request_line(l) && l.split(' ').nth(2) == Some(route))
                .count();
            let _ = writeln!(t, "{route}\t{recorded}\t{logged}");
            let server_part = route == "device_delete" || route == "signout";
            if recorded > 0 && logged > 0 {
                reached += 1;
            } else if !server_part {
                self.fail(
                    "routes",
                    format!("{route}: {recorded} recorded, {logged} logged"),
                );
            }
        }
        for other in ["not_found", "method_not_allowed"] {
            let n = seen.iter().filter(|x| x.route == other).count();
            let _ = writeln!(t, "({other})\t{n}\t-");
        }
        self.write("routes.tsv", &t);
        let _ = writeln!(
            summary,
            "routes: {reached} of 23 reached here (device_delete and signout: the server part)"
        );
    }

    /// Ruling R11: every text needle the harness writes is at least 12 bytes
    /// and once in the needle list (fixtures and the short compare codes are
    /// classed apart and not counted).
    fn check_unique(&mut self, needles: &[(Kind, String, Vec<u8>)], summary: &mut String) {
        let mut count: BTreeMap<&[u8], usize> = BTreeMap::new();
        for (_, _, v) in needles {
            *count.entry(v.as_slice()).or_default() += 1;
        }
        let mut by_kind: BTreeMap<&str, usize> = BTreeMap::new();
        for (kind, name, value) in needles {
            *by_kind.entry(kind.tag()).or_default() += 1;
            if *kind != Kind::Text {
                continue;
            }
            if value.len() < 12 {
                self.fail("unique", format!("{name}: {} bytes", value.len()));
            }
            if count[value.as_slice()] != 1 {
                self.fail(
                    "unique",
                    format!("{name}: {} times in the list", count[value.as_slice()]),
                );
            }
        }
        if by_kind.get("text").copied().unwrap_or(0) == 0 {
            self.fail("unique", "no text needle".to_owned());
        }
        let _ = writeln!(
            summary,
            "needle kinds (ruling R11): {by_kind:?}; every text needle at least 12 bytes and once in the list"
        );
    }

    /// Ruling R13: a snapshot of each approval at created, claimed and ended,
    /// and at compared and sealed where its flow has them (larsal-sync's
    /// approval_claim claims and commits in one call, so "claimed" is after
    /// both).
    fn check_stages(&mut self, steps: &[(String, usize)], summary: &mut String) {
        let wanted: [(usize, &[&str]); 4] = [
            (1, &["created", "claimed", "compared", "sealed", "ended"]),
            (2, &["created", "claimed", "compared", "ended"]),
            (3, &["created", "claimed", "ended"]),
            (4, &["created", "claimed", "cancelled", "ended"]),
        ];
        let mut found = 0;
        for (i, stages) in wanted {
            for stage in stages {
                let tail = format!("-a{i}-{stage}");
                if steps.iter().any(|(l, _)| l.ends_with(&tail)) {
                    found += 1;
                } else {
                    self.fail("stages", format!("approval {i}: no snapshot {stage}"));
                }
            }
        }
        let _ = writeln!(summary, "approval stages snapshot: {found} of 16");
    }

    /// Ruling R2's planted places: copies of each kind of the run's places,
    /// pushed onto the hay list the main search reads. A snapshot's files
    /// (store.sqlite, its -wal, a file of blobs/, a file of tmp/ and
    /// tls/cert.der, read back by the same `files`), a table value (the BLOB
    /// of a copied overflowing accounts row, written and read through SQLite
    /// by the same `values`), the log with one line more, a request head, a
    /// request body, a reply, and the child's stdout. Each holds the planted
    /// control in every form the encoder makes and the literal control in
    /// every form LITERAL_FORMS writes. tmp/ also gets ruling R1's private
    /// keys (raw, as JSON, with CRLF) and ruling R4's encoded needle, one
    /// file each.
    #[allow(clippy::too_many_arguments)]
    fn plant(
        &mut self,
        hays: &mut Vec<Hay>,
        control: &str,
        needles: &[(Kind, String, Vec<u8>)],
        decoded: &[u8],
        steps: &[(String, usize)],
        seen: &[Exchange],
        (log, stdout): (&[u8], &[u8]),
        work: &Path,
    ) -> Plan {
        let mut planted = forms::planted(control.as_bytes());
        planted.extend_from_slice(&forms::literal_planted().0);
        let mut plan = Plan::default();
        let last = work.join("snap").join(&steps.last().unwrap().0);
        let root = work.join("planted");
        let _ = fs::remove_dir_all(&root);
        let copy = root.join("files");
        forms::snapshot(&last, &copy);
        let append = |path: &Path| {
            let mut b = fs::read(path).unwrap_or_default();
            b.extend_from_slice(&planted);
            fs::write(path, b).unwrap();
        };
        let blob = forms::files(&copy.join("blobs"))
            .into_iter()
            .next()
            .map_or_else(|| copy.join("blobs/planted"), |(p, _)| p);
        for path in [
            copy.join("store.sqlite"),
            copy.join("store.sqlite-wal"),
            blob,
            copy.join("tmp/planted"),
            copy.join("tls/cert.der"),
        ] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            append(&path);
        }
        // Ruling R1: each private key as a client could leak it, written
        // here by hand (not by forms.rs): the passkey's PEM raw, as JSON
        // with `\n` and with CRLF; each SSH key file as JSON.
        let esc = |t: &str| {
            format!(
                "\"{}\"",
                t.replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n")
            )
        };
        for (kind, name, value) in needles {
            if *kind != Kind::Text {
                continue;
            }
            let text = String::from_utf8_lossy(value).into_owned();
            let file = |plan: &mut Plan, tag: &str, bytes: String, form: &'static str| {
                let rel = format!("tmp/r1-{}-{tag}", plan.pem.len());
                fs::write(copy.join(&rel), bytes).unwrap();
                plan.pem.push((rel, name.clone(), form));
            };
            if name == "the passkey's KPEX_PASSKEY_PRIVATE_KEY_PEM" {
                file(&mut plan, "passkey-pem-raw", text.clone(), "raw");
                file(&mut plan, "passkey-pem-json", esc(&text), "json-short");
                file(
                    &mut plan,
                    "passkey-pem-crlf",
                    text.replace('\n', "\r\n"),
                    "crlf",
                );
            } else if name.ends_with(": the private key file") {
                file(&mut plan, "ssh-key-json", esc(&text), "json-short");
            }
        }
        // Ruling R4: the decoded-run control in longer encoded strings.
        for (tag, bytes) in r4_plants(decoded) {
            let rel = format!("tmp/{tag}");
            fs::write(copy.join(&rel), bytes).unwrap();
            plan.decoded.push(rel);
        }
        hays.extend(file_hays(
            "planted: a copy of the last snapshot",
            &copy,
            forms::files(&copy),
            true,
        ));
        // A copied row whose BLOB overflows, written through SQLite.
        let row = root.join("row");
        forms::snapshot(&last, &row);
        let mut big = planted.clone();
        big.resize(planted.len().max(9_000), b'.');
        let sql = format!(
            "INSERT INTO accounts SELECT randomblob(16), created, identity_public_key, kem_public_key, kem_signature, recovery_public_key, X'{}' FROM accounts LIMIT 1;",
            hex(&big)
        );
        let ok = Command::new("/usr/bin/sqlite3")
            .arg("-batch")
            .arg("-bail")
            .arg(row.join("store.sqlite"))
            .arg(&sql)
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            self.fail(
                "planted",
                "the overflowing row could not be written".to_owned(),
            );
        }
        match values(&row, &root.join("row-values")) {
            Ok(v) => {
                for (t, c, r, bytes) in v {
                    if t == "accounts" && c == "blob" && bytes.len() >= 9_000 {
                        hays.push(Hay {
                            place: format!(
                                "planted: a copy of the last snapshot, an overflowing row: value {t}.{c} row {r}"
                            ),
                            class: Class::Value(t, c),
                            bytes,
                            planted: true,
                        });
                    }
                }
            }
            Err(e) => self.fail("planted", format!("the row's copy: {e}")),
        }
        // The log, a request head, a request body, a reply, the stdout.
        let mut lines = log.to_vec();
        lines.extend_from_slice(b"larsal-server: ");
        lines.extend_from_slice(&planted);
        lines.push(b'\n');
        hays.push(Hay {
            place: "planted: a copy of the server's log with one line more".to_owned(),
            class: Class::Log,
            bytes: lines,
            planted: true,
        });
        let x = seen.iter().find(|x| x.body().len() > 6).unwrap();
        let head_end = x.head_end();
        let mut head = x.request[..head_end - 2].to_vec();
        head.extend_from_slice(b"X-Planted: ");
        head.extend_from_slice(&planted);
        head.extend_from_slice(b"\r\n\r\n");
        head.extend_from_slice(x.body());
        let mut body = x.request.clone();
        body.extend_from_slice(&planted);
        let mut reply = x.reply.clone();
        reply.extend_from_slice(&planted);
        for (what, request, reply) in [
            ("its head", head, Vec::new()),
            ("its body", body, Vec::new()),
            ("its reply", x.request.clone(), reply),
        ] {
            let copy = Exchange {
                method: x.method.clone(),
                path: x.path.clone(),
                route: x.route,
                request,
                reply,
            };
            for mut h in copy.hay(9_999) {
                if h.bytes == x.request || h.bytes.is_empty() {
                    continue;
                }
                h.place = format!("planted: a copy of {} ({what})", h.place);
                h.planted = true;
                hays.push(h);
            }
        }
        let mut out = stdout.to_vec();
        out.extend_from_slice(&planted);
        hays.push(Hay {
            place: "planted: a copy of the child's stdout".to_owned(),
            class: Class::Stdout,
            bytes: out,
            planted: true,
        });
        plan
    }

    /// Rulings R2, R3 and R10: in each place class the planted control is
    /// found in every form, and the literal control in every form at the
    /// place it was planted; none of the three controls is in the run's own
    /// bytes. planted.tsv: one row per form and place class.
    fn check_planted(
        &mut self,
        hays: &[Hay],
        own: &[Hit],
        planted: &[Hit],
        c: &Controls,
        summary: &mut String,
    ) {
        let classes = [
            "snapshot file",
            "table value",
            "log",
            "request",
            "reply",
            "child stdout",
        ];
        let mut required = forms::form_names(true);
        required.extend(
            forms::form_names(false)
                .into_iter()
                .map(|f| format!("sha256:{f}")),
        );
        let (block, offsets) = forms::literal_planted();
        let mut count: BTreeMap<(String, &str), usize> = BTreeMap::new();
        let mut literal: BTreeSet<(String, &str)> = BTreeSet::new();
        let mut places: BTreeMap<&str, usize> = BTreeMap::new();
        for (h, hay) in hays.iter().enumerate().filter(|(_, h)| h.planted) {
            let class = hay.class.name();
            let Some(base) = hay
                .bytes
                .windows(block.len())
                .position(|w| w == block.as_slice())
            else {
                continue;
            };
            *places.entry(class).or_default() += 1;
            for hit in planted.iter().filter(|x| x.hay == h) {
                if hit.needle == c.control {
                    *count.entry((hit.form.clone(), class)).or_default() += 1;
                }
                if hit.needle == c.literal
                    && offsets
                        .iter()
                        .any(|(n, o)| *n == hit.form && base + o == hit.at)
                {
                    literal.insert((hit.form.clone(), class));
                }
            }
        }
        let own_count = |needle: usize, form: &str| {
            own.iter()
                .filter(|x| x.needle == needle && x.form.trim_end_matches(" (decoded run)") == form)
                .count()
        };
        let mut t = String::from(
            "form\tplace class\tplanted control hits\tliteral control found at its place\tplanted control in the run's own bytes\tliteral control in the run's own bytes\n",
        );
        for class in classes {
            if places.get(class).copied().unwrap_or(0) == 0 {
                self.fail("planted", format!("no planted place of class {class}"));
            }
            for f in &required {
                let n = count.get(&(f.clone(), class)).copied().unwrap_or(0);
                let lit = literal.contains(&(f.clone(), class));
                let _ = writeln!(
                    t,
                    "{f}\t{class}\t{n}\t{}\t{}\t{}",
                    if lit { "yes" } else { "no" },
                    own_count(c.control, f),
                    own_count(c.literal, f)
                );
                if n == 0 {
                    self.fail("planted", format!("{class}: the form {f} not found"));
                }
                if !lit {
                    self.fail(
                        "planted",
                        format!("{class}: the literal form {f} not found at its place"),
                    );
                }
            }
        }
        self.write("planted.tsv", &t);
        for (needle, what) in [
            (c.control, "the planted control"),
            (c.literal, "the literal control"),
            (c.decoded, "the decoded-run control"),
        ] {
            let stray: Vec<&Hit> = own.iter().filter(|x| x.needle == needle).collect();
            let _ = writeln!(
                summary,
                "{what} in the run's own bytes: {} hits",
                stray.len()
            );
            for x in stray.iter().take(20) {
                self.fail("planted", format!("{what} as {} in {}", x.form, x.place));
            }
        }
        let _ = writeln!(
            summary,
            "planted: {} places in {} classes {places:?}, {} forms each",
            places.values().sum::<usize>(),
            places.len(),
            required.len()
        );
    }

    /// Ruling R1: each planted private key is found through its own body
    /// lines and through its whole text's expected form (raw, json-short,
    /// crlf), never only through a comment. pem.tsv names every needle that
    /// hit.
    fn check_pem(
        &mut self,
        needles: &[(Kind, String, Vec<u8>)],
        hays: &[Hay],
        planted: &[Hit],
        plan: &[(String, String, &'static str)],
    ) {
        let mut t = String::from(
            "plant\tkey\twhole text found as\tbody-line needles found\tevery needle that hit (name: form)\n",
        );
        if plan.len() < 9 {
            self.fail(
                "pem",
                format!(
                    "{} key plants (the passkey's 3, an SSH key's 6)",
                    plan.len()
                ),
            );
        }
        for (rel, key, form) in plan {
            let Some(h) = hays
                .iter()
                .position(|x| x.planted && x.place.ends_with(&format!(": {rel}")))
            else {
                self.fail("pem", format!("{rel}: not a place of the list"));
                continue;
            };
            let here: Vec<&Hit> = planted.iter().filter(|x| x.hay == h).collect();
            let line = format!("{key}: PEM line ");
            let lines: BTreeSet<&str> = here
                .iter()
                .map(|x| needles[x.needle].1.as_str())
                .filter(|n| n.starts_with(&line))
                .collect();
            let whole = here
                .iter()
                .any(|x| needles[x.needle].1 == *key && x.form == *form);
            let names: BTreeSet<String> = here
                .iter()
                .map(|x| format!("{}: {}", needles[x.needle].1, x.form))
                .collect();
            let _ = writeln!(
                t,
                "{rel}\t{key}\t{}\t{}\t{}",
                if whole { *form } else { "not found" },
                lines.len(),
                names.into_iter().collect::<Vec<_>>().join("; ")
            );
            if lines.is_empty() {
                self.fail("pem", format!("{rel}: no body line of {key} found"));
            }
            if !whole {
                self.fail("pem", format!("{rel}: {key} not found as {form}"));
            }
        }
        self.write("pem.tsv", &t);
    }

    /// Ruling R4: the decoded-run control, inside longer strings encoded as
    /// base64url (mixed alphabet) and base32 (mixed case), is found in each,
    /// and only by the decoded-run search.
    fn check_decoded(&mut self, hays: &[Hay], planted: &[Hit], plan: &[String], decoded: usize) {
        let mut t = String::from("plant\thits\tdecoded-run hits\tforms\n");
        if plan.len() != 4 {
            self.fail("decoded", format!("{} plants, not 4", plan.len()));
        }
        for rel in plan {
            let Some(h) = hays
                .iter()
                .position(|x| x.planted && x.place.ends_with(&format!(": {rel}")))
            else {
                self.fail("decoded", format!("{rel}: not a place of the list"));
                continue;
            };
            let here: Vec<&Hit> = planted
                .iter()
                .filter(|x| x.hay == h && x.needle == decoded)
                .collect();
            let runs = here
                .iter()
                .filter(|x| x.form.ends_with("(decoded run)"))
                .count();
            let forms: BTreeSet<&str> = here.iter().map(|x| x.form.as_str()).collect();
            let _ = writeln!(t, "{rel}\t{}\t{runs}\t{forms:?}", here.len());
            if runs == 0 {
                self.fail(
                    "decoded",
                    format!("{rel}: not found by the decoded-run search"),
                );
            }
            if runs != here.len() {
                self.fail("decoded", format!("{rel}: a direct form found: {forms:?}"));
            }
        }
        self.write("decoded.tsv", &t);
    }

    /// Ruling R5: the key change ran and synced, and its needles are in the
    /// list: the new master password, the part after the change, each
    /// upload's keys under the new key, the new part wrap's KEM shared
    /// secret; the guesses try the old and the new master password.
    fn check_keychange(
        &mut self,
        needles: &[(Kind, String, Vec<u8>)],
        facts: &[Vec<String>],
        flows: &str,
    ) {
        if !flows.contains("LD-264 key change with sync\t") {
            self.fail("keychange", "the key change's flow did not end".to_owned());
        }
        // C1R2-05: the key change's own result (Vault Settings said Done).
        if !facts
            .iter()
            .any(|f| f[0] == "key_change_ran" && f.get(1).map(String::as_str) == Some("true"))
        {
            self.fail("keychange", "the key change did not say Done".to_owned());
        }
        let has = |p: &dyn Fn(&str) -> bool| needles.iter().filter(|n| p(&n.1)).count();
        for (what, n) in [
            (
                "the new master password",
                has(&|n: &str| n == "V1's new master password (LD-264)"),
            ),
            (
                "the part after the change",
                has(&|n: &str| n == "V1's part F after the key change (LD-264)"),
            ),
            (
                "an upload's P under the new key",
                has(&|n: &str| n.ends_with(", key 2: P")),
            ),
            (
                "an upload's C under the new key",
                has(&|n: &str| n.ends_with(", key 2: C")),
            ),
            (
                "an upload's T under the new key",
                has(&|n: &str| n.ends_with(", key 2: T")),
            ),
            (
                "an upload's K_enc under the new key",
                has(&|n: &str| n.ends_with(", key 2: K_enc")),
            ),
            (
                "an upload's K_mac under the new key",
                has(&|n: &str| n.ends_with(", key 2: K_mac")),
            ),
            (
                "the new part wrap's KEM shared secret",
                has(&|n: &str| n.contains("/keypart (3): its KEM shared secret")),
            ),
        ] {
            if n == 0 {
                self.fail("keychange", format!("no needle: {what}"));
            }
        }
        let masters = facts.iter().filter(|f| f[0] == "master_password").count();
        let vaults = facts.iter().filter(|f| f[0] == "vault").count();
        if masters < 4 || vaults < 3 {
            self.fail(
                "keychange",
                format!("{masters} master passwords and {vaults} vault keys guessed against"),
            );
        }
    }

    /// Ruling (4): 1,000 guesses against everything stored and sent; every
    /// uploaded vault body is guessed against, keyed by path and upload index
    /// (ruling R12).
    fn guesses(
        &mut self,
        needles: &[(Kind, String, Vec<u8>)],
        facts: &[Vec<String>],
        seen: &[Exchange],
        hays: &[Hay],
        summary: &mut String,
    ) {
        let started = Instant::now();
        let began = date();
        let get = |k: &str| {
            facts
                .iter()
                .find(|f| f[0] == k)
                .map(|f| f[1].clone())
                .unwrap()
        };
        let account: [u8; 16] = forms::unhex(&get("account")).unwrap().try_into().unwrap();
        let account_password = get("account_password");
        let s_acct = SecretBytes::new(forms::unhex(&get("s_acct")).unwrap());
        let mut guesses: Vec<String> = vec![account_password.clone()];
        for f in facts.iter().filter(|f| f[0] == "master_password") {
            guesses.push(f[1].clone());
        }
        let right = guesses.len();
        let mut i = 0;
        while guesses.len() < 1_000 {
            i += 1;
            guesses.push(format!("demo-guess-{i:04}"));
        }
        // The stored things a guess might open.
        let keys = seen
            .iter()
            .find(|x| x.method == "PUT" && x.route == "keys_put")
            .unwrap();
        let blob = b64url(&json_value(keys.body(), "blob").unwrap()).unwrap();
        let identity = b64url(&json_value(keys.body(), "identity_public_key").unwrap()).unwrap();
        let version: [u8; 2] = blob[..2].try_into().unwrap();
        let salt: [u8; 32] = blob[2..34].try_into().unwrap();
        let aad =
            larsal_crypto::sign::field_list(&[b"sync-account-blob-v1", &account, &version, &salt])
                .unwrap();
        let sealed = &blob[34..];
        let wraps: Vec<(String, larsal_crypto::wrap_record::WrapRecord)> = seen
            .iter()
            .enumerate()
            .filter(|(_, x)| x.route == "keypart_put" || x.route == "approval_seal")
            .map(|(n, x)| {
                (
                    format!("request {n:04} {} {}", x.method, x.path),
                    wrap_record(x.body()).unwrap(),
                )
            })
            .collect();
        // Ruling R12: every uploaded body, by path and upload index.
        let mut copies: Vec<(String, String, Vec<u8>)> = Vec::new();
        let mut headers = Vec::new();
        for (n, x) in seen
            .iter()
            .enumerate()
            .filter(|(_, x)| x.route == "vault_put")
        {
            copies.push((
                format!("upload {} (request {n:04}) of {}", copies.len() + 1, x.path),
                x.path.clone(),
                x.body().to_vec(),
            ));
            match larsal_format::header::read_header(x.body(), &Limits::DEFAULT) {
                Ok(h) => headers.push(h),
                Err(e) => self.fail(
                    "guesses",
                    format!(
                        "upload {} (request {n:04}): no vault header: {e:?}",
                        copies.len()
                    ),
                ),
            }
        }
        let puts = seen.iter().filter(|x| x.route == "vault_put").count();
        if wraps.is_empty() || copies.is_empty() {
            self.fail(
                "guesses",
                format!("{} wraps, {} vault copies", wraps.len(), copies.len()),
            );
        }

        // The positive controls: each copy opens with exactly one of its
        // vault's keys (V1 has two: LD-264's key change).
        let s = crate::session::Session::new();
        let mut host = s.host.lock().unwrap();
        let open = |host: &mut larsal_crypto::kdf::Host,
                    bytes: &[u8],
                    password: &str,
                    part: Option<&[u8]>| {
            let pw = SecretString::new(password.to_owned());
            let key = part.map(|p| {
                larsal_format::keyfile::read_key_file(
                    std::io::Cursor::new(p.to_vec()),
                    &Limits::DEFAULT,
                )
                .unwrap()
            });
            let c = larsal_format::keys::Credentials {
                password: Some(&pw),
                key_file: key.as_ref(),
                hardware_key: None,
            };
            larsal_format::open(
                bytes,
                &c,
                host,
                &Limits::DEFAULT,
                None,
                larsal_platform::macos::unix_time,
            )
            .map(|o| matches!(o, larsal_format::Opened::Vault(_)))
            .map_err(|e| format!("{e:?}"))
        };
        let mut controls = Vec::new();
        for (label, path, bytes) in &copies {
            let keys: Vec<&Vec<String>> = facts
                .iter()
                .filter(|f| f[0] == "vault" && *path == format!("/v1/vaults/{}", f[1]))
                .collect();
            let opened: Vec<usize> = keys
                .iter()
                .enumerate()
                .filter(|(_, f)| {
                    let part = forms::unhex(&f[3]).unwrap();
                    open(&mut host, bytes, &f[2], Some(&part)) == Ok(true)
                })
                .map(|(k, _)| k + 1)
                .collect();
            if opened.len() == 1 {
                controls.push(format!(
                    "positive control: {label} opens with its master password and part (key {} of {})",
                    opened[0],
                    keys.len()
                ));
            } else {
                self.fail(
                    "guesses",
                    format!("{label}: opens with {opened:?} of its {} keys", keys.len()),
                );
            }
        }
        let k = larsal_crypto::wrap::account_key(
            &SecretString::new(account_password.clone()),
            &salt,
            &s_acct,
            &account,
        )
        .unwrap();
        let plaintext = needles
            .iter()
            .find(|n| n.1 == "the blob's plaintext")
            .unwrap()
            .2
            .clone();
        match larsal_crypto::wrap::open(&k, &aad, sealed) {
            Ok(p) if p.expose() == plaintext.as_slice() => controls.push(
                "positive control: the account blob opens with the account password and S_acct"
                    .to_owned(),
            ),
            other => self.fail(
                "guesses",
                format!(
                    "the right password and S_acct do not open the blob: {:?}",
                    other.err()
                ),
            ),
        }

        // Each guess: nothing opens, every refusal alike; P, T and A kept.
        let mut refusals: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut tried: BTreeSet<usize> = BTreeSet::new();
        let mut values: Vec<(Kind, String, Vec<u8>)> = Vec::new();
        let zero = SecretBytes::new(vec![0; 32]);
        let mut argon = 0.0;
        for (gi, g) in guesses.iter().enumerate() {
            let p = larsal_format::keys::password_part(&SecretString::new(g.clone()));
            values.push((Kind::Bin, format!("guess {gi}'s P"), p.expose().to_vec()));
            let c = larsal_format::keys::composite_key(Some(&p), None, None);
            for (hi, h) in headers.iter().enumerate() {
                if let Ok(larsal_crypto::kdf::Verdict::Run(cl)) =
                    larsal_crypto::kdf::assess(&h.kdf, &mut host, &Limits::DEFAULT.kdf, None)
                {
                    let t = larsal_crypto::kdf::derive(&c, &cl).unwrap();
                    values.push((
                        Kind::Bin,
                        format!("guess {gi}'s T at upload {}", hi + 1),
                        t.expose().to_vec(),
                    ));
                } else {
                    self.fail(
                        "guesses",
                        format!("upload {}'s KDF is not the lowest cost", hi + 1),
                    );
                }
            }
            let at = Instant::now();
            let a = larsal_crypto::kdf::import_argon2id(
                &SecretBytes::new(g.as_bytes().to_vec()),
                &salt,
                3,
                64,
                4,
                32,
            )
            .unwrap();
            argon += at.elapsed().as_secs_f64();
            values.push((Kind::Bin, format!("guess {gi}'s A"), a.expose().to_vec()));
            for (ci, (label, _, bytes)) in copies.iter().enumerate() {
                tried.insert(ci);
                let r = open(&mut host, bytes, g, None);
                let what = match r {
                    Ok(true) => "opened".to_owned(),
                    Ok(false) => "asked".to_owned(),
                    Err(e) => e,
                };
                refusals
                    .entry(format!("vault copy {label}"))
                    .or_default()
                    .insert(what);
            }
            // Without S_acct the guess has no K_wrap; its best try is A with a zero S_acct.
            let mut ikm = zero.expose().to_vec();
            ikm.extend_from_slice(a.expose());
            let k = larsal_crypto::wrap::hkdf_sha256(
                &account,
                &SecretBytes::new(ikm),
                b"sync-account-key-v1",
            )
            .unwrap();
            let r = larsal_crypto::wrap::open(&k, &aad, sealed)
                .map(|_| ())
                .map_err(|e| format!("{e:?}"));
            refusals
                .entry("the account blob".to_owned())
                .or_default()
                .insert(format!("{r:?}"));
            for (what, rec) in &wraps {
                let r = larsal_crypto::wrap_record::open(rec, &identity, &rec.info, &a)
                    .map(|_| ())
                    .map_err(|e| format!("{e:?}"));
                refusals
                    .entry(format!("the wrap of {what}"))
                    .or_default()
                    .insert(format!("{r:?}"));
            }
        }
        drop(host);
        // Ruling R12: as many bodies guessed as the recording's vault PUTs.
        if tried.len() != puts {
            self.fail(
                "bodies",
                format!(
                    "{} bodies guessed against, {puts} vault PUT bodies in the recording",
                    tried.len()
                ),
            );
        }
        let mut t = format!(
            "guesses: {} (the right account password and the {} right master passwords among them)\nguessed bodies: {} (vault PUT bodies in the recording: {puts})\n",
            guesses.len(),
            right - 1,
            tried.len()
        );
        for c in &controls {
            let _ = writeln!(t, "{c}");
        }
        for (target, answers) in &refusals {
            let _ = writeln!(t, "{target}: {answers:?}");
            if answers.len() != 1 || answers.iter().any(|a| a == "opened" || a.starts_with("Ok")) {
                self.fail("guesses", format!("{target}: {answers:?}"));
            }
        }
        let (all, raw) = indexes(&values);
        let kinds: Vec<Kind> = values.iter().map(|v| v.0).collect();
        let mut hits = Vec::new();
        for (h, hay) in hays.iter().enumerate() {
            search(h, hay, &kinds, &all, &raw, &mut hits);
        }
        for h in &hits {
            self.fail(
                "guesses",
                format!("{} as {} in {}", values[h.needle].1, h.form, h.place),
            );
        }
        let ended = date();
        let _ = writeln!(
            t,
            "values searched: {} (P, T at each upload's KDF, A), {} forms each with their SHA-256, in {} places; hits: {}\nArgon2id (A) time: {argon:.1} s; whole guessing: {:.1} s; {began} to {ended}",
            values.len(),
            all.needles.len() / values.len().max(1),
            hays.len(),
            hits.len(),
            started.elapsed().as_secs_f64()
        );
        self.write("guesses.txt", &t);
        let _ = writeln!(summary, "guesses: {:.1} s", started.elapsed().as_secs_f64());
    }
}

/// The three controls' places in the needle list.
struct Controls {
    control: usize,
    literal: usize,
    decoded: usize,
}

/// What [`Proof::plant`] planted for rulings R1 and R4: each private-key
/// plant (its file under the copy, the key's needle name and the form its
/// whole text must be found as) and each encoded-needle plant.
#[derive(Default)]
struct Plan {
    pem: Vec<(String, String, &'static str)>,
    decoded: Vec<String>,
}

/// The hays of `files` (the copy in `dir`), each named `<prefix>: <path>`.
fn file_hays(prefix: &str, dir: &Path, files: Vec<(PathBuf, Vec<u8>)>, planted: bool) -> Vec<Hay> {
    files
        .into_iter()
        .map(|(path, bytes)| {
            let rel = path.strip_prefix(dir).unwrap().display().to_string();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            Hay {
                place: format!("{prefix}: {rel}"),
                class: Class::File(name),
                bytes,
                planted,
            }
        })
        .collect()
}

/// Ruling R4's plants: the needle `d` after 1 and 2 lead bytes (1 and 2 mod
/// 3, and mod 5) in a longer string, encoded whole as base64url with `-`
/// written `+` (both mean 62, so neither alphabet holds the run whole) and
/// as base32 in alternating case.
fn r4_plants(d: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for lead in [1usize, 2] {
        let mut s = vec![0x5a; lead];
        s.extend_from_slice(d);
        s.extend_from_slice(&[0x5a; 7]);
        let b64 = larsal_crypto::base64::encode(larsal_crypto::base64::Form::Url, &s)
            .trim_end_matches('=')
            .replace('-', "+");
        out.push((format!("r4-b64url-mixed-offset-{lead}"), b64.into_bytes()));
        let b32: String = forms::base32(&s)
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect();
        out.push((format!("r4-b32-mixed-offset-{lead}"), b32.into_bytes()));
    }
    out
}

/// Ruling R4's needle: 60 random bytes, drawn again until no direct form of
/// it (any form of the table, 6 bytes or more) is in any of its plants.
fn decoded_control() -> Vec<u8> {
    for _ in 0..10_000 {
        let d = larsal_crypto::random::bytes(60).unwrap().expose().to_vec();
        let plants = r4_plants(&d);
        let direct = forms::all_forms(&d, false).into_iter().any(|(_, f)| {
            f.len() >= 6
                && plants
                    .iter()
                    .any(|(_, p)| p.windows(f.len()).any(|w| w == f.as_slice()))
        });
        if !direct {
            return d;
        }
    }
    panic!("no decoded-run control in 10,000 draws");
}

/// C1R2-07, ruling (2b), AT-L08: in `POST /v1/approvals`'s body only the
/// form the client sends ([`forms::SENT_FORM`]) of an approval code's
/// SHA-256 is allowed, with its core and its decoded run; the same digest
/// there in another form (hex, standard base64 padded) is a needle hit.
#[test]
fn e13s8_at_l08_2b_c1r2_07_only_the_sent_sha256_form_is_allowed_in_the_approvals_body() {
    let code = larsal_crypto::random::bytes(16).unwrap().expose().to_vec();
    let (all, raw) = indexes(&[(Kind::Code, "a code".to_owned(), code.clone())]);
    let form = |name: &str| {
        forms::all_forms(&code, false)
            .into_iter()
            .find(|(n, _)| n == name)
            .unwrap()
            .1
    };
    let head = b"POST /v1/approvals HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n";
    let hits = |digest: &[u8]| {
        let mut bytes = head.to_vec();
        bytes.extend_from_slice(b"{\"code_hash\":\"");
        bytes.extend_from_slice(digest);
        bytes.extend_from_slice(b"\"}");
        let hay = Hay {
            place: "request".to_owned(),
            class: Class::Request {
                route: "approvals",
                approval_line: None,
                body: head.len(),
            },
            bytes,
            planted: false,
        };
        let mut out = Vec::new();
        search(0, &hay, &[Kind::Code], &all, &raw, &mut out);
        out
    };
    let sent = hits(&form(forms::SENT_FORM));
    assert!(
        sent.iter().any(|h| h.form == forms::SENT_FORM)
            && sent.iter().all(|h| h.allowed == Some(BODY)),
        "the sent form: {:?}",
        sent.iter()
            .map(|h| (&h.form, h.allowed))
            .collect::<Vec<_>>()
    );
    for other in ["sha256:hex", "sha256:b64-a0-pad"] {
        let found = hits(&form(other));
        assert!(
            found.iter().any(|h| h.form == other && h.allowed.is_none()),
            "{other}: {:?}",
            found
                .iter()
                .map(|h| (&h.form, h.allowed))
                .collect::<Vec<_>>()
        );
    }
}
