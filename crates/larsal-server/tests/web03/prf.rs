//! E20-S9's checks on the same site: the PRF blob (SYN-06.18), 62 bytes that
//! a browser keeps beside its own device and takes back at a later visit.
//! The server reads none of them; that only the passkey's PRF output opens
//! them is larsal-proto's `prf/tests.rs`.

use super::*;
use larsal_crypto::secret::SecretBytes;
use larsal_proto::prf::{self, BLOB_LEN, PrfBlob};

const PRF: &str = "/v1/web/prf";

impl Site {
    async fn keep(&self, auth: &str, blob: [u8; BLOB_LEN]) -> Reply {
        let body = PrfBlob { blob }.to_json();
        self.call("PUT", PRF, auth, &body).await
    }

    /// The blob that the session of `auth` reads, `None` at its 404.
    async fn kept(&self, auth: &str) -> Option<[u8; BLOB_LEN]> {
        let r = self.call("GET", PRF, auth, b"").await;
        if r.status == 404 {
            r.assert_error(404, "not_found");
            return None;
        }
        assert_eq!(r.status, 200, "{r:?}");
        Some(PrfBlob::read(&r.body).unwrap().blob)
    }

    /// The first byte of each blob in the store, in order.
    fn blobs(&self) -> Vec<u8> {
        let mut first: Vec<u8> = values(&self.s, &[])
            .into_iter()
            .filter(|(name, _)| name == "devices.prf_blob")
            .filter_map(|(_, value)| match value {
                Value::Blob(bytes) => Some(bytes[0]),
                _ => None,
            })
            .collect();
        first.sort_unstable();
        first
    }
}

/// SYN-06.18: a browser's blob stands in its own `devices` row and changes
/// nothing else; it reads back as it was sent, also at a later visit, and
/// the next one takes its place. Two browsers of one account never read or
/// write each other's.
#[test]
fn syn06_18_each_browser_keeps_and_reads_its_own_blob() {
    block_on(async {
        let site = Site::new().await;
        let (a, at_a) = site.browser().await;
        let (_, at_b) = site.browser().await;
        assert_eq!(site.kept(&at_a).await, None);
        let before = values(&site.s, &[]);
        let r = site.keep(&at_a, [0xa1; BLOB_LEN]).await;
        assert_eq!((r.status, &r.body[..]), (204, &b""[..]), "{r:?}");
        let row = device_row(&site.s, &a.public_key());
        let kept = Value::Blob(vec![0xa1; BLOB_LEN]);
        assert_eq!(row[11], ("prf_blob".to_owned(), kept.clone()));
        let after = values(&site.s, &[]);
        assert_eq!(before.len(), after.len());
        let changed = before.into_iter().zip(after).filter(|(x, y)| x != y);
        let name = || "devices.prf_blob".to_owned();
        let want = ((name(), Value::Null), (name(), kept));
        assert_eq!(changed.collect::<Vec<_>>(), [want]);

        assert_eq!(site.kept(&at_b).await, None);
        assert_eq!(site.keep(&at_b, [0xb2; BLOB_LEN]).await.status, 204);
        assert_eq!(site.kept(&at_a).await, Some([0xa1; BLOB_LEN]));
        assert_eq!(site.keep(&at_a, [0xa3; BLOB_LEN]).await.status, 204);
        assert_eq!(site.blobs(), [0xa3, 0xb2]);
        let later = bearer(&site.signed_in(&a).await.session);
        for auth in [&at_a, &later] {
            assert_eq!(site.kept(auth).await, Some([0xa3; BLOB_LEN]));
        }
        assert_eq!(site.kept(&at_b).await, Some([0xb2; BLOB_LEN]));
    });
}

/// SYN-06 T23, WEB-03 T08: a body that is no record with 62 bytes gets 400,
/// and the blob before it stays; a field more is ignored.
#[test]
fn syn06_18_t23_only_62_bytes_are_a_blob() {
    block_on(async {
        let site = Site::new().await;
        let (_, auth) = site.browser().await;
        let blob = [5; BLOB_LEN];
        assert_eq!(site.keep(&auth, blob).await.status, 204);
        let record = PrfBlob {
            blob: [6; BLOB_LEN],
        }
        .to_json();
        let mut bodies: Vec<Vec<u8>> = [0, 1, 61, 63, 4096]
            .map(|length| edit(&record, "blob", Some(&b64(&vec![6; length]))))
            .to_vec();
        bodies.push(edit(&record, "blob", Some(&format!("{}=", b64(&blob)))));
        bodies.push(edit(&record, "blob", None));
        bodies.extend([&b""[..], b"[]", b"{}", &record[..record.len() - 1]].map(<[u8]>::to_vec));
        for body in bodies {
            let r = site.call("PUT", PRF, &auth, &body).await;
            let text = String::from_utf8_lossy(&body);
            assert_eq!(r.status, 400, "{text}");
            r.assert_error(400, "bad_request");
            assert_eq!(site.kept(&auth).await, Some(blob), "{text}");
        }
        let more = swap(&record, b"{", br#"{"later":[1],"#);
        let r = site.call("PUT", PRF, &auth, &more).await;
        assert_eq!(r.status, 204, "{r:?}");
        assert_eq!(site.kept(&auth).await, Some([6; BLOB_LEN]));
    });
}

/// SYN-04 T21's two PRF rows and SYN-06 T23's: both routes are an active
/// browser's alone. A Mac's session and a pending browser's get 403; no
/// session, one that nobody has, one that ended and a code get 401, and no
/// row changes (a recovery session's 401 is `join.rs`'s table). The confirm
/// makes the pending browser one that keeps a blob.
#[test]
fn syn04_13_t21_only_an_active_browser_has_the_two_routes() {
    block_on(async {
        let site = Site::new().await;
        let (p, active) = site.browser().await;
        assert_eq!(site.keep(&active, [1; BLOB_LEN]).await.status, 204);
        let ended = bearer(&site.signed_in(&p).await.session);
        let r = site.call("POST", "/v1/signout", &ended, b"").await;
        assert_eq!(r.status, 204, "{r:?}");
        let (ask, waiting) = site.pending().await;
        let pending = bearer(&site.signed_in(&waiting).await.session);
        let nobody = format!("Authorization: Bearer {}\r\n", b64(&[7; 32]));
        let blob = PrfBlob {
            blob: [2; BLOB_LEN],
        };
        let before = values(&site.s, &[]);
        for (who, auth, status) in [
            ("a Mac", &site.s.auth, 403),
            ("a pending browser", &pending, 403),
            ("none", &String::new(), 401),
            ("nobody's", &nobody, 401),
            ("one that ended", &ended, 401),
            ("a code", &ask.line, 401),
        ] {
            for (method, body) in [("GET", vec![]), ("PUT", blob.to_json())] {
                let r = site.call(method, PRF, auth, &body).await;
                assert_eq!(r.status, status, "{who} {method}: {r:?}");
                match status {
                    403 => r.assert_error(403, "forbidden"),
                    _ => r.assert_unauthorized(),
                }
            }
        }
        assert_eq!(values(&site.s, &[]), before);
        let own = format!("/v1/approvals/{}", ask.id);
        let r = site.call("GET", &own, &pending, b"").await;
        assert_eq!(r.status, 200, "{r:?}");
        assert_eq!(site.kept(&pending).await, None);
        assert_eq!(site.keep(&pending, blob.blob).await.status, 204);
        assert_eq!(site.kept(&pending).await, Some(blob.blob));
    });
}

/// SYN-04 T19's end and SYN-06 T23's (SYN-04.8, SYN-04.9, SYN-04.14,
/// SYN-06.11), read from the store: the blob goes with its browser's row when
/// a Mac revokes the browser, when a request ends before the browser
/// confirmed it, and at sign out everywhere. No other browser's goes with it.
#[test]
fn syn04_14_t19_a_blob_ends_with_its_browser() {
    block_on(async {
        let site = Site::new().await;
        let (a, at_a) = site.browser().await;
        let (_, at_b) = site.browser().await;
        for (auth, first) in [(&at_a, 0xa1), (&at_b, 0xb2)] {
            assert_eq!(site.keep(auth, [first; BLOB_LEN]).await.status, 204);
        }
        let path = format!("/v1/devices/{}", session_device(&site, &a));
        let r = site.call("DELETE", &path, &site.s.auth, b"").await;
        assert_eq!(r.status, 204, "{r:?}");
        assert_eq!(site.blobs(), [0xb2]);
        for method in ["GET", "PUT"] {
            let r = site.call(method, PRF, &at_a, b"").await;
            r.assert_unauthorized();
        }

        // No route gives a pending browser a blob: the test writes it.
        let (_, late) = site.pending().await;
        let written = store(&site.s)
            .execute(
                "UPDATE devices SET prf_blob = ?1 WHERE public_key = ?2",
                rusqlite::params![[0xc3_u8; BLOB_LEN], late.public_key()],
            )
            .unwrap();
        assert_eq!((written, site.blobs()), (1, vec![0xb2, 0xc3]));
        for second in [600, 900] {
            set_clock(&site.s, T0 + second);
            let r = site.call("GET", "/v1/devices", &site.s.auth, b"").await;
            assert_eq!(r.status, 200, "{r:?}");
        }
        let r = site.sign_in(&late.sign_in(&get(site.nonce().await))).await;
        r.assert_unauthorized();
        assert_eq!(site.blobs(), [0xb2]);

        let everywhere = "/v1/devices/signout-everywhere";
        let r = site.call("POST", everywhere, &site.s.auth, b"").await;
        assert_eq!(r.status, 204, "{r:?}");
        assert_eq!(site.blobs(), [0u8; 0]);
    });
}

/// SYN-02 T18 and SYN-04 T20's store half (SYN-02.10, SYN-04.15): a browser
/// keeps a blob of the account's own secret, reads it, keeps a new one and
/// comes back. The last one opens under the passkey's PRF output, and no
/// row, file or log line holds that output or the secret, raw, hex or base64.
#[test]
fn syn02_10_t18_the_store_holds_the_blob_and_nothing_that_opens_it() {
    block_on(async {
        let site = Site::new().await;
        let (p, auth) = site.browser().await;
        let output = random::bytes(32).unwrap();
        let (account, secret) = (&site.mac.account, site.keys.account_secret());
        let seal = || prf::seal(&output, account, &p.credential_id, secret).unwrap();
        assert_eq!(site.keep(&auth, seal()).await.status, 204);
        assert!(site.kept(&auth).await.is_some());
        let last = seal();
        assert_eq!(site.keep(&auth, last).await.status, 204);
        let later = bearer(&site.signed_in(&p).await.session);
        let blob = site.kept(&later).await.unwrap();
        assert_eq!(blob, last);
        let opened = prf::open(&output, account, &p.credential_id, &blob).unwrap();
        assert!(opened.expose() == secret.expose());

        let mut places: Vec<(String, Vec<u8>)> = values(&site.s, &[])
            .into_iter()
            .filter_map(|(name, value)| match value {
                Value::Blob(bytes) => Some((name, bytes)),
                Value::Text(text) => Some((name, text.into_bytes())),
                _ => None,
            })
            .collect();
        let of_blob = |(_, bytes): &&(String, Vec<u8>)| bytes[..] == blob[..];
        let rows: Vec<_> = places.iter().filter(of_blob).map(|(n, _)| &**n).collect();
        assert_eq!(rows, ["devices.prf_blob"]);
        for file in ["store.sqlite", "store.sqlite-wal"] {
            let bytes = std::fs::read(site.s.data.0.join(file)).unwrap();
            places.push((file.to_owned(), bytes));
        }
        let (log, _) = site.s.seams.as_ref().unwrap().requests();
        for line in ["web_prf_put 204", "web_prf_get 200"] {
            assert!(log.iter().any(|l| l.contains(line)), "{line}: {log:?}");
        }
        places.push(("the log".to_owned(), log.join("\n").into_bytes()));
        let holds = |bytes: &[u8]| {
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            let forms = [bytes.to_vec(), hex.into_bytes(), b64(bytes).into_bytes()];
            let found = |text: &[u8]| {
                let holds = |form: &Vec<u8>| text.windows(form.len()).any(|w| w == form);
                forms.iter().any(holds)
            };
            let names = places.iter().filter(|(_, text)| found(text));
            names.map(|(name, _)| name.clone()).collect::<Vec<_>>()
        };
        let in_files = holds(&blob);
        assert!(
            in_files.contains(&"store.sqlite-wal".to_owned())
                && !in_files.contains(&"the log".to_owned()),
            "{in_files:?}"
        );
        let secrets: [(&str, &SecretBytes); 2] =
            [("the PRF output", &output), ("the account secret", secret)];
        for (what, bytes) in secrets {
            assert_eq!(holds(bytes.expose()), [""; 0], "{what}");
        }
    });
}

/// WEB-03 T08 and SYN-01 T25 for E20-S9's route: every other method is 405
/// with `Allow: GET, PUT`; a PUT counts among a minute's 60 writes and a GET
/// does not; without a web vault there is no such route.
#[test]
fn web03_8_t08_t25_the_prf_routes_methods_limits_and_no_web_vault() {
    block_on(async {
        let site = Site::at(ORIGIN, Config::default()).await;
        for method in ["POST", "DELETE", "PATCH", "OPTIONS"] {
            let r = site.call(method, PRF, &site.s.auth, b"").await;
            r.assert_error(405, "method_not_allowed");
            assert_eq!(r.header("allow"), Some("GET, PUT"), "{method}");
        }
        set_clock(&site.s, T0 + 60);
        for n in 1..=60 {
            let r = site.call("PUT", PRF, "", b"").await;
            assert_eq!(r.status, 401, "{n}");
        }
        let r = site.call("PUT", PRF, "", b"").await;
        r.assert_error(429, "rate_limited");
        assert_eq!(r.header("retry-after"), Some("60"));
        assert_eq!(site.call("GET", PRF, "", b"").await.status, 401);

        let s = start_bare(Config::default()).await;
        for method in ["GET", "PUT", "POST"] {
            let r = exchange(&s, &request(method, PRF, "", b"")).await;
            r.assert_error(404, "not_found");
        }
    });
}
