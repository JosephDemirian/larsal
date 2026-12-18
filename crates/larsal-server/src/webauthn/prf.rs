//! The kept account key (E20-S9; SYN-06.18): `PUT` and `GET /v1/web/prf`, the
//! PRF blob of the browser that asks.
//!
//! Guarantees: each reaches only the row of its session's own device, an
//! active browser's ([`super::serves`]), and the blob goes wherever that row
//! goes: a revoke, sign out everywhere, the end of its account. The server
//! checks the blob's length and nothing else of it, and can open none: it
//! never sees a PRF output (WEB-03.13).

use crate::accounts::{bad_request, read_json};
use crate::auth::unauthorized;
use crate::blobs::Blobs;
use crate::http::{Body, blocking, error, failed, reply};
use crate::store::Caller;
use crate::store::web as rows;
use hyper::body::Incoming;
use hyper::{Response, StatusCode};
use larsal_proto::messages::ErrorCode;
use larsal_proto::prf::PrfBlob;
use std::sync::Arc;

/// `PUT /v1/web/prf`: keeps the blob in place of the one before: 204; 400 for
/// a body that is no [`PrfBlob`].
pub(crate) async fn put(body: &mut Incoming, caller: Caller, blobs: &Arc<Blobs>) -> Response<Body> {
    let Some(record) = read_json(body).await.and_then(|b| PrfBlob::read(&b).ok()) else {
        return bad_request();
    };
    let b = blobs.clone();
    match blocking(move || b.store(|db| rows::keep_prf(db, &caller.device, &record))).await {
        Ok(true) => reply(StatusCode::NO_CONTENT, Vec::new()),
        // The browser was revoked after this request's session was read.
        Ok(false) => unauthorized(),
        Err(e) => failed(&e),
    }
}

/// `GET /v1/web/prf`: 200 with the blob; 404 when none is kept.
pub(crate) async fn get(caller: Caller, blobs: &Arc<Blobs>) -> Response<Body> {
    let b = blobs.clone();
    match blocking(move || b.store(|db| rows::prf(db, &caller.device))).await {
        Ok(Some(record)) => reply(StatusCode::OK, record.to_json()),
        Ok(None) => error(StatusCode::NOT_FOUND, ErrorCode::NotFound),
        Err(e) => failed(&e),
    }
}
