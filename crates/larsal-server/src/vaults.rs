//! The vault routes (SYN-01.6; P1, P3): `GET /v1/vaults`, and `GET` and
//! `PUT /v1/vaults/{vault_id}` with the ETag rules of RFC 9110, on the
//! files and rows of [`Blobs`]. The server never reads the bytes beyond
//! their length (P16). Each runs for the caller's account (E16-S5): a
//! vault of another account is one that does not exist (404 on a GET, 412
//! on a PUT), and the list holds only the caller's vaults.
//!
//! A PUT, in this order: no `Content-Length` (none, or a chunked body)
//! gets 411; then the precondition (428 or 400,
//! [`routes::put_precondition`]); a browser's session that asks for a new
//! vault gets 403 (WEB-04.11); then `Upload-Signature` (SYN-01.7): none,
//! or one that is not 4,498 base64url characters, gets 400 before the store
//! is asked; then a cheap look at the current version, so a stale upload
//! gets 412 before one body byte is read; then the body streams into a temp
//! file, counted and hashed as it arrives, and is flushed to the device;
//! then the signature must verify with the account's identity key over
//! (`sync-upload-v1`, the vault id, the new version, the body's SHA-256),
//! else 403 and nothing is stored (an account with no keys row has no key,
//! so it cannot upload); then the commit's compare-and-swap decides
//! (SYN-02.4) and keeps the signature with the version (SYN-02.3). A body
//! cut off, timed out or longer than it said stores nothing. Each store
//! call runs on tokio's blocking pool, so the one writer lock never stops
//! the event loop. A GET of a signed version returns `Upload-Signature`
//! and `Upload-Signer` (SYN-01.7).
//!
//! E18-S3: a group's vault (the first vault its `create` names) answers its
//! members instead of one account. A GET: 404 for an account the member
//! index never named, 403 for a former member (SHR-04.5), else the version
//! with `Upload-Epoch` and `Upload-List-Head` too (SHR-03.10). A PUT, after
//! the 411, the precondition and WEB-04.11's 403 for a browser's new vault,
//! runs SHR-03.11 on the state the stored list gives at the server's head:
//! (1) a caller it does not list gets the
//! 412 of a vault it may not see, a former member 403; (2) a caller who may
//! not edit, 403; (3) a missing or malformed `Upload-Epoch`,
//! `Upload-List-Head` or `Upload-Signature`, 400; (4) a head or epoch that
//! is not the server's, 412; (6) `If-None-Match: *` only while the store
//! holds no version, and `If-Match` only on the current one, else 412;
//! then the body; then (5) the signature must verify with the caller's
//! identity key from the list over SHR-03.10's field list, else 403; then
//! the commit, which stores the version only while the group's head is
//! still the one it names (`store::cas`). A signature made with SYN-01.7's
//! label never verifies here, nor a shared one on a personal vault (SHR-03
//! T16). A personal `If-None-Match: *` on the id of a group's vault gets
//! 412: no account can take that id (m42 lead row 14 (d) (2)).

use crate::Error;
use crate::blobs::Blobs;
use crate::groups::{self, Membership};
use crate::http::{Body, blocking, error, failed, reply};
use crate::store::{self, Caller, Cas, Signed};
use http_body_util::{BodyExt, Either};
use hyper::body::{Body as _, Bytes, Frame, Incoming, SizeHint};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Response, StatusCode};
use larsal_crypto::hash::{Algorithm, Hasher};
use larsal_proto::account::{UPLOAD_SIGNATURE, UPLOAD_SIGNER, upload_message, upload_signature};
use larsal_proto::messages::{AccountId, ErrorCode, Id, VaultId, VaultVersion, vault_list};
use larsal_proto::routes::{self, Precondition, PreconditionError};
use larsal_proto::share::{self, Named, UPLOAD_EPOCH, UPLOAD_LIST_HEAD};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};

/// `r` with the strong `ETag` of `version` (SYN-01.6).
pub(crate) fn with_etag(mut r: Response<Body>, version: u64) -> Response<Body> {
    if let Ok(tag) = HeaderValue::from_str(&routes::etag(version)) {
        r.headers_mut().insert(header::ETAG, tag);
    }
    r
}

/// Every field line of `name`, as bytes.
fn lines<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Vec<&'a [u8]> {
    headers
        .get_all(name)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect()
}

/// `GET /v1/vaults`: `{"vaults":[{"id":…,"version":…,"size":…}]}`, the
/// account's vaults sorted by id.
// ponytail: the list is not checked against SYN-01.10's 1 MiB reply limit;
// it holds 11,000 vaults, and quotas come with E19 (LD-321 (7)).
pub(crate) async fn list(blobs: &Arc<Blobs>, account: AccountId) -> Response<Body> {
    let b = blobs.clone();
    match blocking(move || b.list(&account)).await {
        Ok(vaults) => reply(StatusCode::OK, vault_list(&vaults)),
        Err(e) => failed(&e),
    }
}

/// `GET /v1/vaults/{vault_id}`: 200 with the bytes as uploaded, or 304
/// when `If-None-Match` names the current version; 404 for an unknown id
/// and for another account's vault alike.
pub(crate) async fn get(
    headers: &HeaderMap,
    id: VaultId,
    account: AccountId,
    blobs: &Arc<Blobs>,
) -> Response<Body> {
    let b = blobs.clone();
    let reader = blocking(move || {
        b.store(|db| match store::vault_group(db, &id)? {
            Some(group) => groups::membership(db, &group, &account).map(Some),
            None => Ok(None),
        })
    })
    .await;
    let group_vault = match reader {
        Ok(None) => false,
        Ok(Some(Membership::Member)) => true,
        Ok(Some(m)) => return groups::answer(groups::outsider(m).unwrap_or(groups::NOT_FOUND)),
        Err(e) => return failed(&e),
    };
    let b = blobs.clone();
    let (row, file) = match blocking(move || b.read(&id)).await {
        Ok(Some(found)) if group_vault || found.0.account == account => found,
        Ok(_) => return error(StatusCode::NOT_FOUND, ErrorCode::NotFound),
        Err(e) => return failed(&e),
    };
    if routes::not_modified(&lines(headers, &header::IF_NONE_MATCH), row.version) {
        return with_etag(reply(StatusCode::NOT_MODIFIED, Vec::new()), row.version);
    }
    let mut r = Response::new(Either::Right(FileBody {
        file: tokio::fs::File::from_std(file),
        left: row.size,
        buf: vec![0u8; CHUNK].into_boxed_slice(),
    }));
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(row.size));
    if let Some(signed) = &row.signed {
        let sig =
            larsal_crypto::base64::encode(larsal_crypto::base64::Form::Url, &signed.signature);
        if let (Ok(sig), Ok(signer)) = (
            HeaderValue::from_str(&sig),
            HeaderValue::from_str(&signed.uploader.to_string()),
        ) {
            h.insert(HeaderName::from_static(UPLOAD_SIGNATURE), sig);
            h.insert(HeaderName::from_static(UPLOAD_SIGNER), signer);
        }
        if let Some(named) = &signed.shared {
            h.insert(
                HeaderName::from_static(UPLOAD_EPOCH),
                HeaderValue::from(named.epoch),
            );
            if let Ok(head) = HeaderValue::from_str(&share::head_value(&named.head)) {
                h.insert(HeaderName::from_static(UPLOAD_LIST_HEAD), head);
            }
        }
    }
    with_etag(r, row.version)
}

/// `PUT /v1/vaults/{vault_id}`: 201 for a new vault, 200 for an update,
/// each with the new `ETag` and `{"id":…,"version":…,"size":…}`.
pub(crate) async fn put(
    headers: &HeaderMap,
    body: &mut Incoming,
    id: VaultId,
    caller: Caller,
    blobs: &Arc<Blobs>,
) -> Response<Body> {
    let account = caller.account;
    // 411 first: without the preconditions the reply would be 411 too
    // (RFC 9110 section 13.2.1). hyper reads a request with neither header
    // as a body of 0 bytes (RFC 9112 section 6.3), so the header itself
    // must be there; hyper drops a `Content-Length` sent with
    // `Transfer-Encoding: chunked`, so that body fails this check too.
    let (true, Some(length)) = (
        headers.contains_key(header::CONTENT_LENGTH),
        body.size_hint().exact(),
    ) else {
        return error(StatusCode::LENGTH_REQUIRED, ErrorCode::LengthRequired);
    };
    let want = match routes::put_precondition(
        &lines(headers, &header::IF_MATCH),
        &lines(headers, &header::IF_NONE_MATCH),
    ) {
        Ok(want) => want,
        Err(PreconditionError::Required) => {
            return error(
                StatusCode::PRECONDITION_REQUIRED,
                ErrorCode::PreconditionRequired,
            );
        }
        Err(PreconditionError::Bad) => {
            return error(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
        }
    };
    // WEB-04.11: a browser makes no vault.
    if caller.browser && matches!(want, Precondition::Create) {
        return error(StatusCode::FORBIDDEN, ErrorCode::Forbidden);
    }
    let b = blobs.clone();
    match blocking(move || b.store(|db| store::vault_group(db, &id))).await {
        Ok(Some(group)) => {
            let upload = Upload {
                id,
                account,
                group,
                want,
                length,
            };
            return put_shared(headers, body, upload, blobs).await;
        }
        Ok(None) => {}
        Err(e) => return failed(&e),
    }
    // SYN-01.7: read before the store is asked; a field that does not read
    // is refused like a missing one.
    let sig_name = HeaderName::from_static(UPLOAD_SIGNATURE);
    let signature = upload_signature(&lines(headers, &sig_name));
    if signature.is_none() && (headers.contains_key(&sig_name) || !blobs.allows_unsigned()) {
        return error(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    }
    let b = blobs.clone();
    let now = match blocking(move || b.current(&id)).await {
        Ok(row) => row,
        Err(e) => return failed(&e),
    };
    // A new vault needs an id no account has; an update, this account's
    // vault at the named version.
    let may = match (want, now) {
        (Precondition::Create, row) => row.is_none(),
        (Precondition::Update(version), Some(row)) => {
            row.account == account && version == Some(row.version)
        }
        (Precondition::Update(_), None) => false,
    };
    #[cfg(any(test, feature = "test-seams"))]
    let may = may
        && blobs
            .refuse
            .try_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |n| n.checked_sub(1),
            )
            .is_err();
    if !may {
        return precondition_failed();
    }
    let (temp, hash) = match receive(body, length, blobs).await {
        Ok(Some(done)) => done,
        Ok(None) => return error(StatusCode::BAD_REQUEST, ErrorCode::BadRequest),
        Err(e) => return failed(&e),
    };
    // The version this upload makes: the If-Match version plus 1, or 1.
    let new = match want {
        Precondition::Create => Some(1),
        Precondition::Update(old) => old.and_then(|v| v.checked_add(1)),
    };
    let b = blobs.clone();
    let signed = match blocking(move || {
        b.store(|db| signed(db, &account, &id, new, &hash, signature))
    })
    .await
    {
        Ok(Ok(signed)) => signed,
        Ok(Err(status)) => return error(status, code(status)),
        Err(e) => return failed(&e),
    };
    let b = blobs.clone();
    match blocking(move || b.commit(&id, &account, want, temp, hash, length, signed.as_ref())).await
    {
        Ok(Cas::Done(version)) => {
            let status = match want {
                Precondition::Create => StatusCode::CREATED,
                Precondition::Update(_) => StatusCode::OK,
            };
            let made = VaultVersion {
                id,
                version,
                size: length,
            };
            with_etag(reply(status, made.to_json()), version)
        }
        Ok(Cas::Conflict) => precondition_failed(),
        Err(e) => failed(&e),
    }
}

/// SYN-01.7: the uploader and signature the version is stored with, or why
/// not: 403 when the account has no identity key (no keys row) or the
/// signature does not verify with it over this vault, version `new` and
/// `hash`; 400 for no signature from an account with keys. `None` only for
/// no signature from an account with no keys row, which [`put`] lets
/// through only under `TestSeams::allow_unsigned`.
fn signed(
    db: &mut rusqlite::Connection,
    account: &AccountId,
    vault: &VaultId,
    new: Option<u64>,
    hash: &[u8; 32],
    signature: Option<Vec<u8>>,
) -> Result<Result<Option<Signed>, StatusCode>, Error> {
    let key = store::account_keys(db, account)?.map(|k| k.identity_public_key);
    Ok(match (key, signature) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(StatusCode::BAD_REQUEST),
        (None, Some(_)) => Err(StatusCode::FORBIDDEN),
        (Some(key), Some(signature)) => {
            let good = new
                .and_then(|new| upload_message(vault, new, hash).ok())
                .is_some_and(|m| larsal_crypto::pq::composite_verify(&key, &m, &signature).is_ok());
            if good {
                Ok(Some(Signed {
                    uploader: *account,
                    signature,
                    shared: None,
                }))
            } else {
                Err(StatusCode::FORBIDDEN)
            }
        }
    })
}

/// A PUT of a group's vault, after its 411 and precondition checks.
#[derive(Debug, Clone, Copy)]
struct Upload {
    id: VaultId,
    account: AccountId,
    group: Id,
    want: Precondition,
    length: u64,
}

/// What SHR-03.11 steps 1 to 4 and 6 found before the body is read: the
/// uploader's identity key from the list, the named values and the vault's
/// account (the account its version 1 was stored under).
struct Checked {
    key: Vec<u8>,
    named: Named,
    owner: AccountId,
}

/// SHR-03.11 steps 1 to 4 and 6 on the state the stored list gives at the
/// server's head (see the module's words).
fn check_shared(
    db: &mut rusqlite::Connection,
    u: &Upload,
    epoch: Option<u64>,
    head: Option<(u64, [u8; 32])>,
    signed: bool,
) -> Result<Result<Checked, StatusCode>, Error> {
    let Some(state) = groups::stored(db, &u.group)? else {
        return Ok(Err(StatusCode::PRECONDITION_FAILED));
    };
    let Some(member) = state.members.get(&u.account) else {
        return Ok(Err(if state.former(&u.account).is_some() {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::PRECONDITION_FAILED
        }));
    };
    if !share::may_edit(&state, &u.account, &u.id) {
        return Ok(Err(StatusCode::FORBIDDEN));
    }
    let (Some(epoch), Some(head), true) = (epoch, head, signed) else {
        return Ok(Err(StatusCode::BAD_REQUEST));
    };
    let current = state.vaults.get(&u.id).map(|v| v.epoch());
    let (seq, hash) = state.head();
    let same_head = head.0 == seq && larsal_crypto::secret::ct_eq(&head.1, &hash);
    if !same_head || current != Some(epoch) {
        return Ok(Err(StatusCode::PRECONDITION_FAILED));
    }
    let now = store::current(db, &u.id)?;
    let fits = match (u.want, &now) {
        (Precondition::Create, None) => true,
        (Precondition::Update(version), Some(row)) => version == Some(row.version),
        _ => false,
    };
    if !fits {
        return Ok(Err(StatusCode::PRECONDITION_FAILED));
    }
    Ok(Ok(Checked {
        key: member.identity_key.clone(),
        named: Named {
            group: u.group,
            epoch,
            head,
        },
        owner: now.map_or(u.account, |row| row.account),
    }))
}

/// `PUT /v1/vaults/{vault_id}` of a group's vault (SHR-03.10, SHR-03.11).
async fn put_shared(
    headers: &HeaderMap,
    body: &mut Incoming,
    u: Upload,
    blobs: &Arc<Blobs>,
) -> Response<Body> {
    let epoch = share::read_epoch(&lines(headers, &HeaderName::from_static(UPLOAD_EPOCH)));
    let head = share::read_head(&lines(headers, &HeaderName::from_static(UPLOAD_LIST_HEAD)));
    let signature = upload_signature(&lines(headers, &HeaderName::from_static(UPLOAD_SIGNATURE)));
    let signed = signature.is_some();
    let b = blobs.clone();
    let checked =
        match blocking(move || b.store(|db| check_shared(db, &u, epoch, head, signed))).await {
            Ok(Ok(checked)) => checked,
            Ok(Err(status)) if status == StatusCode::PRECONDITION_FAILED => {
                return precondition_failed();
            }
            Ok(Err(status)) => return error(status, code(status)),
            Err(e) => return failed(&e),
        };
    let Some(signature) = signature else {
        return error(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    let (temp, hash) = match receive(body, u.length, blobs).await {
        Ok(Some(done)) => done,
        Ok(None) => return error(StatusCode::BAD_REQUEST, ErrorCode::BadRequest),
        Err(e) => return failed(&e),
    };
    let new = match u.want {
        Precondition::Create => Some(1),
        Precondition::Update(old) => old.and_then(|v| v.checked_add(1)),
    };
    let good = new
        .and_then(|new| share::upload_message(&u.id, new, &hash, &checked.named).ok())
        .is_some_and(|m| larsal_crypto::pq::composite_verify(&checked.key, &m, &signature).is_ok());
    if !good {
        return error(StatusCode::FORBIDDEN, ErrorCode::Forbidden);
    }
    let signed = Signed {
        uploader: u.account,
        signature,
        shared: Some(checked.named),
    };
    let b = blobs.clone();
    let owner = checked.owner;
    let (id, want, length) = (u.id, u.want, u.length);
    match blocking(move || b.commit(&id, &owner, want, temp, hash, length, Some(&signed))).await {
        Ok(Cas::Done(version)) => {
            let status = match want {
                Precondition::Create => StatusCode::CREATED,
                Precondition::Update(_) => StatusCode::OK,
            };
            let made = VaultVersion {
                id,
                version,
                size: length,
            };
            with_etag(reply(status, made.to_json()), version)
        }
        Ok(Cas::Conflict) => precondition_failed(),
        Err(e) => failed(&e),
    }
}

fn code(status: StatusCode) -> ErrorCode {
    if status == StatusCode::FORBIDDEN {
        ErrorCode::Forbidden
    } else {
        ErrorCode::BadRequest
    }
}

fn precondition_failed() -> Response<Body> {
    error(
        StatusCode::PRECONDITION_FAILED,
        ErrorCode::PreconditionFailed,
    )
}

/// SYN-02.4 steps 1 and 2: streams the body into a new temp file, counting
/// and hashing as the bytes arrive, then flushes it to the device (std's
/// `sync_all` is `F_FULLFSYNC` on macOS). `Ok(None)` when the body was cut
/// off, timed out, or did not have `length` bytes; the temp file is then
/// deleted (dropped).
async fn receive(
    body: &mut Incoming,
    length: u64,
    blobs: &Arc<Blobs>,
) -> Result<Option<(crate::blobs::Temp, [u8; 32])>, Error> {
    let b = blobs.clone();
    let (temp, file) = blocking(move || b.temp()).await?;
    let mut file = tokio::fs::File::from_std(file);
    let written = |e: io::Error| Error::new(format!("cannot write a vault file: {e}"));
    let mut hasher = Hasher::new(Algorithm::Sha256);
    let mut count = 0u64;
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            return Ok(None);
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        count = count.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        if count > length {
            return Ok(None);
        }
        hasher.update(&data);
        file.write_all(&data).await.map_err(written)?;
    }
    if count != length {
        return Ok(None);
    }
    file.flush().await.map_err(written)?;
    file.sync_all().await.map_err(written)?;
    let digest = hasher.finalize();
    let hash = <[u8; 32]>::try_from(digest.expose())
        .map_err(|_| Error::new("a SHA-256 that is not 32 bytes"))?;
    Ok(Some((temp, hash)))
}

/// The bytes a GET streams per frame.
const CHUNK: usize = 64 * 1024;

/// A vault file streamed from its open handle (SYN-02.7): exactly the row's
/// size, so a later commit that deletes the file's name does not cut it.
pub(crate) struct FileBody {
    file: tokio::fs::File,
    left: u64,
    buf: Box<[u8]>,
}

impl hyper::body::Body for FileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = self.get_mut();
        let want = usize::try_from(this.left)
            .unwrap_or(usize::MAX)
            .min(this.buf.len());
        let Some(space) = this.buf.get_mut(..want).filter(|s| !s.is_empty()) else {
            return Poll::Ready(None);
        };
        let mut read = ReadBuf::new(space);
        match Pin::new(&mut this.file).poll_read(cx, &mut read) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(e))),
            Poll::Ready(Ok(())) if read.filled().is_empty() => {
                Poll::Ready(Some(Err(io::ErrorKind::UnexpectedEof.into())))
            }
            Poll::Ready(Ok(())) => {
                let got = read.filled();
                this.left = this
                    .left
                    .saturating_sub(u64::try_from(got.len()).unwrap_or(u64::MAX));
                Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(got)))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left)
    }
}
