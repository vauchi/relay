// allow(large_file)
// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! HTTP API v2 Endpoints
//!
//! REST API for the relay protocol v2. Coexists with WebSocket v1
//! during transition. All endpoints are prefixed with `/v2/`.

use std::sync::Arc;

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, FromRequest, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine;
use parking_lot::RwLock;
use serde::Deserialize;
use vauchi_protocol::v2::{
    V2AckRequest, V2ExchangeClaimRequest, V2ExchangeCompleteRequest, V2ExchangeOfferRequest,
    V2FetchRequest, V2GuardianDeleteRequest, V2GuardianQueryRequest, V2GuardianStoreRequest,
    V2PurgeRequest, V2RecoveryQueryRequest, V2RecoveryStoreRequest, V2RegisterRequest,
    V2SendRequest,
};

use crate::escrow::EscrowStore;
use crate::exchange_broker::ExchangeBroker;
use crate::forwarding_hints::ForwardingHintStore;
use crate::guardian_storage::GuardianStore;
use crate::handler::NonceTracker;
use crate::http::security_headers_middleware;
use crate::metrics::RelayMetrics;
use crate::ohttp_gateway::OhttpGateway;
use crate::rate_limit::RateLimiter;
use crate::recovery_storage::RecoveryProofStore;
use crate::storage::{BlobHeader, BlobStore, StoredBlob};
use crate::version_policy::{VersionEnforcement, VersionPolicyState};

/// Per-recipient quota limits for v2 API.
#[derive(Debug, Clone, Copy)]
pub struct V2QuotaLimits {
    pub max_blobs: usize,
    pub max_bytes: usize,
}

/// Shared state for v2 HTTP API handlers.
#[derive(Clone)]
pub struct HttpApiState {
    pub storage: Arc<dyn BlobStore>,
    pub blob_ttl: std::time::Duration,
    pub unix_clock: crate::ohttp_gateway::UnixClock,
    pub rate_limiter: Arc<RateLimiter>,
    /// Stricter limiter for recovery-proof store and query (anti-enumeration).
    pub recovery_rate_limiter: Arc<RateLimiter>,
    pub metrics: RelayMetrics,
    pub quota: V2QuotaLimits,
    /// When `Some`, the OHTTP gateway endpoints are enabled.
    pub ohttp_gateway: Option<Arc<OhttpGateway>>,
    /// Exchange broker for short-code mediated contact exchange.
    pub exchange_broker: Arc<ExchangeBroker>,
    /// Nonce tracker for purge replay protection (shared with WebSocket handler).
    pub nonce_tracker: Arc<NonceTracker>,
    /// The ceiling on OHTTP-routed exchange and escrow requests, one bucket
    /// per action shared by every client: OHTTP hides who is asking.
    pub ohttp_exchange_rate_limiter: Arc<RateLimiter>,
    /// One bucket per exchange code or escrow gate, so one conversation
    /// cannot use up the ceiling for the others (vauchi/private#945).
    pub ohttp_token_rate_limiter: Arc<RateLimiter>,
    /// Escrow store for gated blob exchange (Link mode + relay fallback).
    pub escrow_store: Arc<EscrowStore>,
    /// Version policy state for client compatibility enforcement.
    pub version_policy: Arc<RwLock<VersionPolicyState>>,
    /// Recovery proof storage for contact recovery.
    pub recovery_storage: Arc<dyn RecoveryProofStore>,
    /// Guardian entry storage for social recovery.
    pub guardian_storage: Arc<dyn GuardianStore>,
    /// Hints to blobs offloaded to peer relays; a purge removes its own.
    pub forwarding_hints: Arc<dyn ForwardingHintStore>,
    /// Serves CDN content over OHTTP (vauchi/private#733 D11); `None`
    /// answers the `content` action with an error.
    pub content_proxy: Option<Arc<crate::content_proxy::ContentProxy>>,
    /// Mailbox cohorts (ADR-081, proposed); `None` answers the cohort
    /// actions with `not_enabled`, as every deployment does for now.
    pub cohort_store: Option<Arc<crate::cohort::CohortStore>>,
}

/// Envelope used inside an OHTTP request body.
///
/// The client encapsulates a JSON object with this shape and the relay
/// dispatches to the appropriate v2 handler based on `action`.
#[derive(Debug, Deserialize)]
pub struct OhttpInnerRequest {
    /// Protocol version — must be 2. Prevents version confusion if v3 is added.
    pub version: u8,
    /// The client's compatibility version. It rides inside the request
    /// because the outer hop forwards no client header; absent counts as
    /// 0, older than any minimum (vauchi/private#107).
    #[serde(default)]
    pub compat_version: Option<u16>,
    pub action: String,
    #[serde(flatten)]
    pub payload: serde_json::Value,
}

/// Creates the v2 HTTP API router.
///
/// Applies a 128 KiB body size limit to all endpoints. This is a transport-layer
/// defense against memory exhaustion — the broker enforces tighter per-field limits
/// (e.g., 64 KiB for exchange payloads).
///
/// All endpoints pass through `version_check_middleware` which enforces the
/// version policy based on the `X-App-Compat-Version` request header.
pub fn create_v2_router(state: HttpApiState) -> Router {
    Router::new()
        .route("/v2/health", get(health_handler))
        .route("/v2/send", post(send_handler))
        .route("/v2/fetch", post(fetch_handler))
        .route("/v2/ack", post(ack_handler))
        .route("/v2/register", post(register_handler))
        .route("/v2/purge", post(purge_handler))
        .route("/v2/exchange/offer", post(exchange_offer_handler))
        .route("/v2/exchange/claim", post(exchange_claim_handler))
        .route("/v2/exchange/complete", post(exchange_complete_handler))
        .route("/v2/recovery/store", post(recovery_store_handler))
        .route("/v2/recovery/query", post(recovery_query_handler))
        .route("/v2/guardian/store", post(guardian_store_handler))
        .route("/v2/guardian/query", post(guardian_query_handler))
        .route("/v2/guardian/delete", post(guardian_delete_handler))
        .route("/v2/ohttp-key-signed", get(ohttp_key_signed_handler))
        .route(
            "/v2/ohttp-anchor-rollover",
            get(ohttp_anchor_rollover_handler),
        )
        .route("/v2/ohttp", post(ohttp_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            version_check_middleware,
        ))
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(DefaultBodyLimit::max(128 * 1024))
        .with_state(state)
}

/// The OHTTP gateway's routes alone, for the listener an OHTTP relay on
/// another host reaches (#30): the main HTTP listener also serves
/// `/metrics` and the rest of `/v2`, which must stay inside this host.
/// Same layers as [`create_v2_router`].
pub fn create_gateway_router(state: HttpApiState) -> Router {
    Router::new()
        .route("/v2/ohttp-key-signed", get(ohttp_key_signed_handler))
        .route(
            "/v2/ohttp-anchor-rollover",
            get(ohttp_anchor_rollover_handler),
        )
        .route("/v2/ohttp", post(ohttp_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            version_check_middleware,
        ))
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(DefaultBodyLimit::max(128 * 1024))
        .with_state(state)
}

async fn version_check_middleware(
    State(state): State<HttpApiState>,
    request: axum::http::Request<Body>,
    next: Next,
) -> Response {
    // The outer hop strips every client header, so an OHTTP request would
    // always read as version 0 here. Its version is inside the
    // encapsulated request and is checked there (`ohttp_handler`); the key
    // and rollover records must stay fetchable for a client to learn it
    // has to upgrade at all (vauchi/private#107).
    if request.uri().path().starts_with("/v2/ohttp") {
        return next.run(request).await;
    }

    let client_version: Option<u16> = request
        .headers()
        .get("X-App-Compat-Version")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u16>().ok());

    let enforcement = {
        let policy = state.version_policy.read();
        policy.enforce_now(client_version)
    };

    match enforcement {
        VersionEnforcement::Rejected { min_version } => {
            let body = serde_json::json!({
                "error": "upgrade_required",
                "min_version": min_version,
            });
            let mut response = (
                StatusCode::UPGRADE_REQUIRED,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&body).unwrap_or_default(),
            )
                .into_response();
            // The header is what clients read on every other answer.
            if let Ok(v) = HeaderValue::from_str(&min_version.to_string()) {
                response.headers_mut().insert("X-Min-Version", v);
            }
            response
        }
        VersionEnforcement::AllowedWithDeadline {
            min_version,
            warn_version,
            deadline,
        } => {
            let mut response = next.run(request).await;
            let headers = response.headers_mut();
            if let Ok(v) = HeaderValue::from_str(&min_version.to_string()) {
                headers.insert("X-Min-Version", v);
            }
            if let Ok(v) = HeaderValue::from_str(&warn_version.to_string()) {
                headers.insert("X-Warn-Version", v);
            }
            if let Ok(v) = HeaderValue::from_str(&deadline.to_string()) {
                headers.insert("X-Upgrade-Deadline", v);
            }
            response
        }
        VersionEnforcement::Allowed {
            min_version,
            warn_version,
        } => {
            let mut response = next.run(request).await;
            let headers = response.headers_mut();
            if let Ok(v) = HeaderValue::from_str(&min_version.to_string()) {
                headers.insert("X-Min-Version", v);
            }
            if let Ok(v) = HeaderValue::from_str(&warn_version.to_string()) {
                headers.insert("X-Warn-Version", v);
            }
            response
        }
    }
}

/// JSON body extractor that pins a deserialize failure to 400 Bad Request.
///
/// axum's `JsonDataError` status changed 400→422 across a version; forwarding
/// `rejection.status()` would let an axum bump silently flip this public API
/// status (the exact regression a bumped Cargo.lock surfaced in
/// `test_guardian_store_too_many_entries`). Pin the 422 case to 400 so relay's
/// contract survives dependency bumps; other rejections (415 wrong
/// content-type, 413 too large) keep their specific status.
struct JsonBadRequest<T>(T);

fn json_bad_request_message(rejection: &axum::extract::rejection::JsonRejection) -> String {
    let detail = rejection.body_text();
    let guardian_limit = format!(
        "too many items (max {})",
        vauchi_protocol::v2::MAX_GUARDIAN_ENTRIES
    );
    if detail.contains(&guardian_limit) {
        return format!(
            "too many entries (max {})",
            vauchi_protocol::v2::MAX_GUARDIAN_ENTRIES
        );
    }
    let mailbox_limit = format!(
        "too many items (max {})",
        vauchi_protocol::v2::MAX_MAILBOX_TOKENS
    );
    if detail.contains(&mailbox_limit) {
        return format!(
            "too many mailbox_tokens: {} (max {})",
            vauchi_protocol::v2::MAX_MAILBOX_TOKENS + 1,
            vauchi_protocol::v2::MAX_MAILBOX_TOKENS
        );
    }
    format!("invalid request: {rejection}")
}

#[axum::async_trait]
impl<S, T> FromRequest<S> for JsonBadRequest<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = (StatusCode, Json<serde_json::Value>);

    async fn from_request(
        req: axum::http::Request<axum::body::Body>,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(JsonBadRequest(value)),
            Err(rejection) => {
                let message = json_bad_request_message(&rejection);
                let status = if rejection.status() == StatusCode::UNPROCESSABLE_ENTITY {
                    StatusCode::BAD_REQUEST
                } else {
                    rejection.status()
                };
                Err((
                    status,
                    Json(serde_json::json!({
                        "status": "error",
                        "error": message
                    })),
                ))
            }
        }
    }
}

/// Health check — returns 200 with JSON status.
async fn health_handler() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
}

/// Typed result from `*_logic` handler functions.
///
/// Replaces the previous `serde_json::Value` return type to avoid
/// string-based error detection in `logic_response()`.
enum ApiResult {
    /// Successful response — body is the JSON value to return.
    Ok(serde_json::Value),
    /// Request rate exceeded. Maps to 429.
    RateLimited,
    /// Per-recipient storage quota exceeded. Maps to 429.
    QuotaExceeded,
    /// Unauthorized request (purge signature failure). Maps to 401.
    Unauthorized(String),
    /// Client error (bad input, validation failure). Maps to 400.
    BadRequest(String),
    /// The database did not accept a write. Maps to 500 with a generic
    /// message; the cause is logged, never sent (DC-05).
    StorageFailed,
}

impl ApiResult {
    /// Convenience: create a successful JSON response.
    fn ok(body: serde_json::Value) -> Self {
        Self::Ok(body)
    }

    /// Convenience: create a bad-request error.
    fn bad_request(msg: impl Into<String>) -> Self {
        Self::BadRequest(msg.into())
    }

    /// Convenience: create an unauthorized error.
    fn unauthorized(msg: impl Into<String>) -> Self {
        Self::Unauthorized(msg.into())
    }

    /// Convert to JSON value (for OHTTP responses that bypass `logic_response`).
    fn into_json(self) -> serde_json::Value {
        match self {
            Self::Ok(body) => body,
            Self::RateLimited => {
                serde_json::json!({ "status": "error", "error": "rate limit exceeded" })
            }
            Self::QuotaExceeded => {
                serde_json::json!({ "status": "error", "error": "quota exceeded for recipient" })
            }
            Self::Unauthorized(msg) => {
                serde_json::json!({ "status": "error", "error": msg })
            }
            Self::BadRequest(msg) => {
                serde_json::json!({ "status": "error", "error": msg })
            }
            Self::StorageFailed => {
                serde_json::json!({ "status": "error", "error": "storage unavailable" })
            }
        }
    }
}

/// Map an `ApiResult` to an HTTP response with appropriate status code.
/// Rate-limited responses include a `Retry-After` header (RFC 6585 §4).
fn logic_response(
    result: ApiResult,
) -> (
    StatusCode,
    [(axum::http::header::HeaderName, &'static str); 1],
    Json<serde_json::Value>,
) {
    match result {
        ApiResult::Ok(body) => (StatusCode::OK, [(header::RETRY_AFTER, "")], Json(body)),
        ApiResult::RateLimited => (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "10")],
            Json(serde_json::json!({
                "status": "error",
                "error": "rate limit exceeded"
            })),
        ),
        ApiResult::QuotaExceeded => (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "10")],
            Json(serde_json::json!({
                "status": "error",
                "error": "quota exceeded for recipient"
            })),
        ),
        ApiResult::Unauthorized(msg) => (
            StatusCode::UNAUTHORIZED,
            [(header::RETRY_AFTER, "")],
            Json(serde_json::json!({
                "status": "error",
                "error": msg
            })),
        ),
        ApiResult::BadRequest(msg) => (
            StatusCode::BAD_REQUEST,
            [(header::RETRY_AFTER, "")],
            Json(serde_json::json!({
                "status": "error",
                "error": msg
            })),
        ),
        ApiResult::StorageFailed => (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(header::RETRY_AFTER, "")],
            Json(serde_json::json!({
                "status": "error",
                "error": "storage unavailable"
            })),
        ),
    }
}

/// Store an encrypted update for a recipient.
async fn send_handler(
    State(state): State<HttpApiState>,
    JsonBadRequest(req): JsonBadRequest<V2SendRequest>,
) -> impl IntoResponse {
    logic_response(handle_send_logic(&state, req))
}

/// Fetch pending blobs for one or more mailbox tokens.
async fn fetch_handler(
    State(state): State<HttpApiState>,
    JsonBadRequest(req): JsonBadRequest<V2FetchRequest>,
) -> impl IntoResponse {
    logic_response(handle_fetch_logic(&state, req))
}

/// Acknowledge receipt of a blob (removes it from storage).
async fn ack_handler(
    State(state): State<HttpApiState>,
    JsonBadRequest(req): JsonBadRequest<V2AckRequest>,
) -> impl IntoResponse {
    logic_response(handle_ack_logic(&state, req))
}

/// Register mailbox tokens (informational under HTTP transport).
///
/// HTTP transport uses pull-by-token semantics: `POST /v2/fetch`
/// is the load-bearing operation and consumes the token list at
/// request time. `/v2/register` validates input shape (token
/// count + hex format) and acknowledges; it does not persist
/// tokens, gate later fetches, or maintain a `MailboxRegistry`.
/// See ADR-029 addendum 2026-05-22 for the design decision and
/// the WebSocket-transport future this preserves.
async fn register_handler(
    JsonBadRequest(req): JsonBadRequest<V2RegisterRequest>,
) -> impl IntoResponse {
    logic_response(handle_register_logic(req))
}

/// Purge all blobs for a recipient.
async fn purge_handler(
    State(state): State<HttpApiState>,
    JsonBadRequest(req): JsonBadRequest<V2PurgeRequest>,
) -> impl IntoResponse {
    logic_response(handle_purge_logic(&state, req))
}

/// Store a recovery proof.
async fn recovery_store_handler(
    State(state): State<HttpApiState>,
    JsonBadRequest(req): JsonBadRequest<V2RecoveryStoreRequest>,
) -> impl IntoResponse {
    logic_response(handle_recovery_store_logic(&state, req))
}

/// Query recovery proofs by key hashes.
async fn recovery_query_handler(
    State(state): State<HttpApiState>,
    JsonBadRequest(req): JsonBadRequest<V2RecoveryQueryRequest>,
) -> impl IntoResponse {
    logic_response(handle_recovery_query_logic(&state, req))
}

/// Store guardian entries (atomic replace).
async fn guardian_store_handler(
    State(state): State<HttpApiState>,
    JsonBadRequest(req): JsonBadRequest<V2GuardianStoreRequest>,
) -> impl IntoResponse {
    logic_response(handle_guardian_store_logic(&state, req))
}

/// Query guardian entries by hash.
async fn guardian_query_handler(
    State(state): State<HttpApiState>,
    JsonBadRequest(req): JsonBadRequest<V2GuardianQueryRequest>,
) -> impl IntoResponse {
    logic_response(handle_guardian_query_logic(&state, req))
}

/// Delete all guardian entries for a hash.
async fn guardian_delete_handler(
    State(state): State<HttpApiState>,
    JsonBadRequest(req): JsonBadRequest<V2GuardianDeleteRequest>,
) -> impl IntoResponse {
    logic_response(handle_guardian_delete_logic(&state, req))
}

/// Create an exchange offer and return a 6-digit code.
async fn exchange_offer_handler(
    State(state): State<HttpApiState>,
    JsonBadRequest(req): JsonBadRequest<V2ExchangeOfferRequest>,
) -> impl IntoResponse {
    logic_response(handle_exchange_offer_logic(&state, req))
}

/// Claim an exchange offer by code. Returns the initiator's payload.
async fn exchange_claim_handler(
    State(state): State<HttpApiState>,
    JsonBadRequest(req): JsonBadRequest<V2ExchangeClaimRequest>,
) -> impl IntoResponse {
    logic_response(handle_exchange_claim_logic(&state, req))
}

/// Complete an exchange — initiator retrieves the responder's payload.
async fn exchange_complete_handler(
    State(state): State<HttpApiState>,
    JsonBadRequest(req): JsonBadRequest<V2ExchangeCompleteRequest>,
) -> impl IntoResponse {
    logic_response(handle_exchange_complete_logic(&state, req))
}

/// The current window's KeyConfig with its anchor signature chain (#288).
///
/// The relay's `no-store` policy still applies; an outer relay derives its
/// cache lifetime from the window inside the record. Fails closed with 503
/// when no signed record exists: clients accept nothing unsigned, so nothing
/// unsigned is offered in its place.
async fn ohttp_key_signed_handler(State(state): State<HttpApiState>) -> axum::response::Response {
    let Some(gw) = &state.ohttp_gateway else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(record) = gw.signed_key_record() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/vnd.vauchi.ohttp-key-signed",
        )],
        record,
    )
        .into_response()
}

/// `GET /v2/ohttp-anchor-rollover` (#288): the anchor rollover chain, or
/// 404 while the relay's anchor has never been replaced.
async fn ohttp_anchor_rollover_handler(
    State(state): State<HttpApiState>,
) -> axum::response::Response {
    let Some(chain) = state
        .ohttp_gateway
        .as_ref()
        .and_then(|gw| gw.anchor_rollover_record())
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/vnd.vauchi.ohttp-anchor-rollover",
        )],
        chain,
    )
        .into_response()
}

/// Receive an OHTTP-encapsulated request, route it to the correct v2
/// handler, and return an OHTTP-encapsulated response.
///
/// Content-type of successful response: `message/ohttp-res` (RFC 9458 §3.3).
#[tracing::instrument(level = "debug", skip_all, fields(in_len = body.len()), name = "relay.ohttp")]
async fn ohttp_handler(State(state): State<HttpApiState>, body: Bytes) -> axum::response::Response {
    let Some(gw) = &state.ohttp_gateway else {
        return build_ohttp_error(StatusCode::NOT_FOUND, "ohttp not enabled");
    };

    let (plaintext, srv_response) = match gw.decapsulate(&body) {
        Ok(pair) => pair,
        Err(e) => {
            // Log the failure so e2e/dev tests can diagnose stale-key
            // and protocol drift without rebuilding the relay. Body
            // length only (no plaintext to leak); error type comes
            // from `ohttp` crate.
            tracing::warn!(
                in_len = body.len(),
                error = %e,
                "OHTTP decapsulate failed"
            );
            return build_ohttp_error(StatusCode::BAD_REQUEST, "failed to decapsulate request");
        }
    };

    let plaintext = match crate::padding::unpad(&plaintext) {
        Some(p) => p,
        None => {
            tracing::warn!(
                plaintext_len = plaintext.len(),
                "OHTTP unpad failed (plaintext is not a recognised bucket size)"
            );
            return build_ohttp_error(StatusCode::BAD_REQUEST, "invalid padding in OHTTP request");
        }
    };

    let inner: OhttpInnerRequest = match serde_json::from_slice(&plaintext) {
        Ok(r) => r,
        Err(e) => {
            return build_ohttp_error(
                StatusCode::BAD_REQUEST,
                &format!("invalid inner request JSON: {e}"),
            );
        }
    };

    if inner.version != 2 {
        let v = inner.version;
        let err = serde_json::json!({ "status": "error", "error": format!("unsupported protocol version: {v}") });
        let resp_bytes = serde_json::to_vec(&err).unwrap_or_default();
        let padded_bytes = crate::padding::pad(&resp_bytes);
        return match srv_response.encapsulate(&padded_bytes) {
            Ok(enc) => (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "message/ohttp-res")],
                enc,
            )
                .into_response(),
            Err(_) => build_ohttp_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to encapsulate response",
            ),
        };
    }

    let action = inner.action.clone();
    let refused_below = match state
        .version_policy
        .read()
        .enforce_now(inner.compat_version)
    {
        VersionEnforcement::Rejected { min_version } => Some(min_version),
        _ => None,
    };
    // Sealed and padded like the action's own answer, so the outer hop
    // cannot tell a refusal from a served request.
    let response_json = match refused_below {
        Some(min_version) => serde_json::json!({
            "status": "error",
            "error": "upgrade_required",
            "min_version": min_version,
        }),
        None => dispatch_ohttp_action(&state, &inner.action, inner.payload).await,
    };

    // OHTTP-08: Padding prevents action-type leakage via response size.
    let resp_bytes = serde_json::to_vec(&response_json).unwrap_or_default();
    let padded_bytes = match action.as_str() {
        "fetch" => crate::padding::pad_fetch(&resp_bytes),
        "content" if response_json["encoding"] == "gzip" => {
            crate::padding::pad_compressed_content(&resp_bytes)
        }
        "content" => crate::padding::pad_content(&resp_bytes),
        _ => crate::padding::pad(&resp_bytes),
    };
    match srv_response.encapsulate(&padded_bytes) {
        Ok(enc) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "message/ohttp-res")],
            enc,
        )
            .into_response(),
        Err(_) => build_ohttp_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to encapsulate response",
        ),
    }
}

/// Build a plain (non-encapsulated) error response for OHTTP failures that
/// occur before a valid `ServerResponse` token is available.
fn build_ohttp_error(status: StatusCode, message: &str) -> axum::response::Response {
    let body = serde_json::json!({ "status": "error", "error": message });
    let bytes = serde_json::to_vec(&body).unwrap_or_default();
    (status, [(header::CONTENT_TYPE, "application/json")], bytes).into_response()
}

/// Route the decapsulated inner request to the correct v2 handler.
///
/// Returns a `serde_json::Value` that will be encapsulated as the response.
// TODO(PFC): dispatch_ohttp_action duplicated JSON parsing — see 2026-07-06-relay-pfc-violations R5
async fn dispatch_ohttp_action(
    state: &HttpApiState,
    action: &str,
    payload: serde_json::Value,
) -> serde_json::Value {
    if crate::cohort_api::is_cohort_action(action) {
        return crate::cohort_api::cohort_action(
            state.cohort_store.as_deref(),
            action,
            payload,
            (state.unix_clock)(),
        );
    }
    match action {
        "content" => {
            crate::content_proxy::content_action(state.content_proxy.as_deref(), payload).await
        }
        "send" => {
            let req: V2SendRequest = match serde_json::from_value(payload) {
                Ok(r) => r,
                Err(e) => {
                    return serde_json::json!({ "status": "error", "error": format!("bad send payload: {e}") });
                }
            };
            handle_send_logic(state, req).into_json()
        }
        "fetch" => {
            let req: V2FetchRequest = match serde_json::from_value(payload) {
                Ok(r) => r,
                Err(e) => {
                    return serde_json::json!({ "status": "error", "error": format!("bad fetch payload: {e}") });
                }
            };
            handle_fetch_logic(state, req).into_json()
        }
        "ack" => {
            let req: V2AckRequest = match serde_json::from_value(payload) {
                Ok(r) => r,
                Err(e) => {
                    return serde_json::json!({ "status": "error", "error": format!("bad ack payload: {e}") });
                }
            };
            handle_ack_logic(state, req).into_json()
        }
        "register" => {
            let req: V2RegisterRequest = match serde_json::from_value(payload) {
                Ok(r) => r,
                Err(e) => {
                    return serde_json::json!({ "status": "error", "error": format!("bad register payload: {e}") });
                }
            };
            handle_register_logic(req).into_json()
        }
        "purge" => {
            let req: V2PurgeRequest = match serde_json::from_value(payload) {
                Ok(r) => r,
                Err(e) => {
                    return serde_json::json!({ "status": "error", "error": format!("bad purge payload: {e}") });
                }
            };
            handle_purge_logic(state, req).into_json()
        }
        "exchange_offer" => {
            let req: V2ExchangeOfferRequest = match serde_json::from_value(payload) {
                Ok(r) => r,
                Err(e) => {
                    return serde_json::json!({ "status": "error", "error": format!("bad exchange_offer payload: {e}") });
                }
            };
            // OHTTP-05: Use separate OHTTP rate limiter for exchange actions
            if !state
                .ohttp_exchange_rate_limiter
                .consume("ohttp_exchange_offer")
            {
                return serde_json::json!({ "status": "error", "error": "rate limit exceeded" });
            }
            handle_ohttp_exchange_offer_logic(state, req).into_json()
        }
        "exchange_claim" => {
            let req: V2ExchangeClaimRequest = match serde_json::from_value(payload) {
                Ok(r) => r,
                Err(e) => {
                    return serde_json::json!({ "status": "error", "error": format!("bad exchange_claim payload: {e}") });
                }
            };
            if !ohttp_token_may_proceed(state, "ohttp_exchange_claim", "code", &req.code) {
                return serde_json::json!({ "status": "error", "error": "rate limit exceeded" });
            }
            handle_ohttp_exchange_claim_logic(state, req).into_json()
        }
        "exchange_complete" => {
            let req: V2ExchangeCompleteRequest = match serde_json::from_value(payload) {
                Ok(r) => r,
                Err(e) => {
                    return serde_json::json!({ "status": "error", "error": format!("bad exchange_complete payload: {e}") });
                }
            };
            if !ohttp_token_may_proceed(state, "ohttp_exchange_complete", "code", &req.code) {
                return serde_json::json!({ "status": "error", "error": "rate limit exceeded" });
            }
            handle_ohttp_exchange_complete_logic(state, req).into_json()
        }
        "escrow" => {
            let mut payload = payload;
            if let Some(escrow_action) = payload.get_mut("escrow_action") {
                payload["action"] = escrow_action.take();
            }
            let msg: vauchi_protocol::escrow::EscrowMessage = match serde_json::from_value(payload)
            {
                Ok(m) => m,
                Err(e) => {
                    return serde_json::json!({ "status": "error", "error": format!("bad escrow payload: {e}") });
                }
            };
            if let Err(errors) = msg.validate() {
                let detail: Vec<String> = errors.iter().map(|e| e.to_string()).collect();
                return serde_json::json!({ "status": "error", "error": detail.join("; ") });
            }
            if !ohttp_token_may_proceed(state, "ohttp_escrow", "gate", escrow_gate(&msg)) {
                return serde_json::json!({ "status": "error", "error": "rate limit exceeded" });
            }
            let resp = state.escrow_store.handle(msg);
            serde_json::to_value(resp).unwrap_or_else(
                |e| serde_json::json!({ "status": "error", "error": format!("serialize: {e}") }),
            )
        }
        "recovery_store" => {
            let req: V2RecoveryStoreRequest = match serde_json::from_value(payload) {
                Ok(r) => r,
                Err(e) => {
                    return serde_json::json!({ "status": "error", "error": format!("bad recovery_store payload: {e}") });
                }
            };
            handle_recovery_store_logic(state, req).into_json()
        }
        "recovery_query" => {
            let req: V2RecoveryQueryRequest = match serde_json::from_value(payload) {
                Ok(r) => r,
                Err(e) => {
                    return serde_json::json!({ "status": "error", "error": format!("bad recovery_query payload: {e}") });
                }
            };
            handle_recovery_query_logic(state, req).into_json()
        }
        "guardian_store" => {
            let req: V2GuardianStoreRequest = match serde_json::from_value(payload) {
                Ok(r) => r,
                Err(e) => {
                    return serde_json::json!({ "status": "error", "error": format!("bad guardian_store payload: {e}") });
                }
            };
            handle_guardian_store_logic(state, req).into_json()
        }
        "guardian_query" => {
            let req: V2GuardianQueryRequest = match serde_json::from_value(payload) {
                Ok(r) => r,
                Err(e) => {
                    return serde_json::json!({ "status": "error", "error": format!("bad guardian_query payload: {e}") });
                }
            };
            handle_guardian_query_logic(state, req).into_json()
        }
        "guardian_delete" => {
            let req: V2GuardianDeleteRequest = match serde_json::from_value(payload) {
                Ok(r) => r,
                Err(e) => {
                    return serde_json::json!({ "status": "error", "error": format!("bad guardian_delete payload: {e}") });
                }
            };
            handle_guardian_delete_logic(state, req).into_json()
        }
        unknown => {
            serde_json::json!({ "status": "error", "error": format!("unknown action: {unknown}") })
        }
    }
}

/// Randomized hash for rate limiting keys. Uses SipHash with per-process
/// random seed — collision-resistant against targeted attacks.
// TODO(PFC): rate_limit_hash uses global LazyLock — see 2026-07-06-relay-pfc-violations R13
fn rate_limit_hash(s: &str) -> u64 {
    use std::hash::BuildHasher;
    use std::sync::LazyLock;
    static HASHER_FACTORY: LazyLock<std::collections::hash_map::RandomState> =
        LazyLock::new(std::collections::hash_map::RandomState::new);
    HASHER_FACTORY.hash_one(s)
}

/// Validates an exchange code is exactly 6 ASCII digits.
fn is_valid_exchange_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

/// Verify Ed25519 signature on a v2 purge request and check nonce replay.
///
/// Delegates to the shared `verify_purge_ed25519` in `handler/verify.rs`
/// (same implementation used by the WebSocket purge handler).
fn verify_purge_signature(
    req: &V2PurgeRequest,
    nonce_tracker: &NonceTracker,
    now: u64,
) -> Result<Vec<u8>, ApiResult> {
    let unauthorized = ApiResult::unauthorized;
    let pk_bytes = hex::decode(&req.public_key)
        .map_err(|e| unauthorized(format!("invalid public_key hex: {e}")))?;
    let sig_bytes = hex::decode(&req.signature)
        .map_err(|e| unauthorized(format!("invalid signature hex: {e}")))?;
    let token_bytes = hex::decode(&req.purge_token)
        .map_err(|e| unauthorized(format!("invalid purge_token hex: {e}")))?;

    crate::handler::verify::verify_purge_ed25519_at(
        &pk_bytes,
        &token_bytes,
        &sig_bytes,
        req.timestamp,
        req.erase_guardian_set,
        now,
    )
    .map_err(unauthorized)?;

    // OHTTP-04: Replay protection — reject if purge_token was already used
    admit_signed_nonce(
        nonce_tracker,
        &pk_bytes,
        &token_bytes,
        "purge token replay detected",
    )?;

    Ok(pk_bytes)
}

/// Verify Ed25519 auth on a guardian store/delete request and check replay.
///
/// The signature is the replay token. Returns the validated 32-byte
/// guardian hash on success.
fn verify_guardian_signature(
    domain: &[u8],
    guardian_hash: &str,
    designator_pk: &str,
    timestamp: u64,
    signature: &str,
    nonce_tracker: &NonceTracker,
) -> Result<[u8; 32], ApiResult> {
    let hash = crate::handler::verify::verify_guardian_ed25519(
        domain,
        designator_pk,
        guardian_hash,
        timestamp,
        signature,
    )
    .map_err(ApiResult::unauthorized)?;
    let sig_bytes = hex::decode(signature)
        .map_err(|e| ApiResult::unauthorized(format!("invalid signature hex: {e}")))?;
    admit_signed_nonce(
        nonce_tracker,
        designator_pk.as_bytes(),
        &sig_bytes,
        "guardian signature replay detected",
    )?;
    Ok(hash)
}

/// Remembers the nonce of a request whose signature by `signer` verified.
///
/// A replay is refused as unauthorized. A signer at its share of the
/// table, or a full table, is told to retry: neither is a replay, and
/// answering one signer's flood must not cost the others their requests
/// (vauchi/private#945).
fn admit_signed_nonce(
    nonce_tracker: &NonceTracker,
    signer: &[u8],
    nonce: &[u8],
    replay: &str,
) -> Result<(), ApiResult> {
    use crate::handler::NonceVerdict;
    match nonce_tracker.admit(signer, nonce) {
        NonceVerdict::Fresh => Ok(()),
        NonceVerdict::Replayed => Err(ApiResult::unauthorized(replay)),
        NonceVerdict::SignerAtLimit | NonceVerdict::TableFull => Err(ApiResult::RateLimited),
    }
}

#[tracing::instrument(level = "debug", skip_all, fields(ct_b64_len = req.ciphertext.len()), name = "relay.send")]
fn handle_send_logic(state: &HttpApiState, req: V2SendRequest) -> ApiResult {
    let Some(recipient_id) = crate::handler::normalized_client_id(&req.recipient_id) else {
        return ApiResult::bad_request("recipient_id must be 64 hex characters");
    };
    let req = V2SendRequest {
        recipient_id,
        ..req
    };
    if !state.rate_limiter.consume(&req.recipient_id) {
        return ApiResult::RateLimited;
    }
    let ciphertext = match base64::engine::general_purpose::STANDARD.decode(&req.ciphertext) {
        Ok(d) => d,
        Err(_) => {
            return ApiResult::bad_request("ciphertext must be valid base64");
        }
    };
    if (state.quota.max_blobs > 0
        && state.storage.blob_count_for(&req.recipient_id) >= state.quota.max_blobs)
        || (state.quota.max_bytes > 0
            && state
                .storage
                .storage_size_for(&req.recipient_id)
                .saturating_add(ciphertext.len())
                > state.quota.max_bytes)
    {
        return ApiResult::QuotaExceeded;
    }
    let blob =
        StoredBlob::new_at(ciphertext, (state.unix_clock)()).with_origin_hint(req.origin_hint);
    let fetch = fetch_response_json(vec![fetch_blob_json(&req.recipient_id, &blob)], false);
    // An accepted blob must fit through the same padded return path as a fetch.
    if fetch.to_string().len().saturating_add(4) > crate::padding::FETCH_LADDER[2] {
        return ApiResult::bad_request("ciphertext exceeds fetch delivery limit");
    }
    let blob_id = blob.id.clone();
    if let Err(e) = state.storage.store(&req.recipient_id, blob) {
        tracing::error!("blob not stored: {e}");
        return ApiResult::StorageFailed;
    }
    state.metrics.blobs_created.inc();
    state
        .metrics
        .blobs_stored
        .set(state.storage.blob_count() as i64);
    ApiResult::ok(serde_json::json!({ "status": "ok", "blob_id": blob_id }))
}

/// Response byte budget for a single `/v2/fetch` page.
///
/// The OHTTP relay refuses to forward a gateway response exceeding
/// `OHTTP_RELAY_MAX_RESPONSE_BYTES` (128 KiB; `ohttp-relay/src/config.rs`). A
/// six-device F4 mailbox can exceed that (device registries + per-device
/// sessions + genesis cards fan out per linked device). Cap each page well
/// under the limit — leaving margin for the JSON wrapper and OHTTP/HPKE
/// encapsulation — and flag `truncated` so the client drains the rest across
/// re-fetches. 96 KiB keeps ~32 KiB headroom under the 128 KiB cap.
///
/// Every fetch, including its JSON wrapper and length prefix, fits the top rung.
const MAX_PADDED_FETCH_BYTES: usize = crate::padding::FETCH_LADDER[2];
const FETCH_LENGTH_PREFIX_BYTES: usize = 4;
const MAX_UNDELIVERABLE_DETAILS: usize = 2;

#[tracing::instrument(level = "debug", skip_all, fields(token_count = req.mailbox_tokens.len()), name = "relay.fetch")]
fn handle_fetch_logic(state: &HttpApiState, req: V2FetchRequest) -> ApiResult {
    let req = V2FetchRequest {
        mailbox_tokens: req
            .mailbox_tokens
            .iter()
            .map(|token| token.to_ascii_lowercase())
            .collect(),
    };
    if let Some(first) = req.mailbox_tokens.first()
        && !state.rate_limiter.consume(first)
    {
        return ApiResult::RateLimited;
    }
    if req.mailbox_tokens.is_empty() || req.mailbox_tokens.len() > 100 {
        return ApiResult::bad_request("mailbox_tokens must contain 1-100 entries");
    }
    let token_refs: Vec<&str> = req.mailbox_tokens.iter().map(String::as_str).collect();
    // Headers first: the page is chosen from sizes alone, and only its
    // blobs are then read (vauchi/private#945).
    let headers = state.storage.peek_many_headers(&token_refs);
    let mut on_the_page = Vec::new();
    let mut used_bytes = fetch_response_json(Vec::new(), false)
        .to_string()
        .len()
        .saturating_add(FETCH_LENGTH_PREFIX_BYTES);
    let empty_page_bytes = used_bytes;
    let mut truncated = false;
    let mut undeliverable_count = 0usize;
    let mut undeliverable_details = Vec::new();
    let now = (state.unix_clock)();
    let ttl = state.blob_ttl.as_secs();
    for (token, blob) in headers.iter().filter(|(_, blob)| {
        now.checked_sub(blob.created_at_secs)
            .is_none_or(|age| age < ttl)
    }) {
        let entry_bytes = fetch_entry_bytes(token, blob);
        if empty_page_bytes.saturating_add(entry_bytes) > MAX_PADDED_FETCH_BYTES {
            undeliverable_count += 1;
            if undeliverable_details.len() < MAX_UNDELIVERABLE_DETAILS {
                undeliverable_details.push(serde_json::json!({
                    "blob_id": blob.id,
                    "mailbox_token": token,
                    "reason": "exceeds_fetch_delivery_limit",
                }));
            }
            continue;
        }
        if truncated {
            continue;
        }
        let separator_bytes = usize::from(!on_the_page.is_empty());
        let next_bytes = used_bytes
            .saturating_add(entry_bytes)
            .saturating_add(separator_bytes);
        if next_bytes > MAX_PADDED_FETCH_BYTES {
            truncated = true;
            continue;
        }
        used_bytes = next_bytes;
        on_the_page.push((token, blob));
    }
    // A blob acked or expired since its header was read is left out.
    let blob_data: Vec<serde_json::Value> = on_the_page
        .into_iter()
        .filter_map(|(token, blob)| {
            let data = state.storage.blob_data(&blob.id)?;
            Some(fetch_entry_json(
                token,
                &blob.id,
                blob.created_at_secs,
                &blob.origin_hint,
                &data,
            ))
        })
        .collect();
    let mut response = fetch_response_json(blob_data, truncated);
    if undeliverable_count > 0 {
        add_undeliverable_details(&mut response, undeliverable_count, undeliverable_details);
    }
    ApiResult::ok(response)
}

fn add_undeliverable_details(
    response: &mut serde_json::Value,
    count: usize,
    details: Vec<serde_json::Value>,
) {
    response["undeliverable"] = serde_json::json!({
        "count": count,
        "details_truncated": count > details.len(),
        "blobs": details,
    });
    while response
        .to_string()
        .len()
        .saturating_add(FETCH_LENGTH_PREFIX_BYTES)
        > MAX_PADDED_FETCH_BYTES
    {
        let blobs = response["blobs"]
            .as_array_mut()
            .expect("fetch blobs are an array");
        if blobs.len() <= 1 {
            // Deliver a full healthy blob first; its ACK leaves room for diagnostics next time.
            response
                .as_object_mut()
                .expect("fetch response is an object")
                .remove("undeliverable");
            break;
        }
        blobs.pop();
        response["truncated"] = serde_json::json!(true);
    }
}

/// Whether an OHTTP request for one exchange code or escrow gate may go
/// ahead: its own bucket has room, and so has the action's ceiling.
///
/// OHTTP hides the client, so the ceiling is shared by everyone; the
/// per-token bucket keeps one conversation from spending it. The ceiling
/// is looked at before the token's bucket is touched, so requests refused
/// at the ceiling create no bucket, and a token over its own limit takes
/// nothing from the ceiling (vauchi/private#945).
fn ohttp_token_may_proceed(state: &HttpApiState, action: &str, kind: &str, token: &str) -> bool {
    state.ohttp_exchange_rate_limiter.check(action)
        && state
            .ohttp_token_rate_limiter
            .consume(&format!("{kind}:{token}"))
        && state.ohttp_exchange_rate_limiter.consume(action)
}

fn escrow_gate(message: &vauchi_protocol::escrow::EscrowMessage) -> &str {
    use vauchi_protocol::escrow::EscrowMessage::{Count, Get, Put};
    match message {
        Put { gate_hash, .. } | Get { gate_hash, .. } | Count { gate_hash } => gate_hash,
    }
}

fn fetch_blob_json(token: &str, blob: &StoredBlob) -> serde_json::Value {
    fetch_entry_json(
        token,
        &blob.id,
        blob.created_at_secs,
        &blob.origin_hint,
        &blob.data,
    )
}

fn fetch_entry_json(
    token: &str,
    blob_id: &str,
    created_at_secs: u64,
    origin_hint: &Option<String>,
    data: &[u8],
) -> serde_json::Value {
    serde_json::json!({
        "blob_id": blob_id,
        "ciphertext": base64::engine::general_purpose::STANDARD.encode(data),
        "created_at": created_at_secs,
        "mailbox_token": token,
        "origin_hint": origin_hint,
    })
}

/// The serialized length of a blob's fetch entry, from its header alone:
/// the entry with no data, plus what padded base64 makes of `data_len`
/// bytes, which needs no JSON escaping.
fn fetch_entry_bytes(token: &str, blob: &BlobHeader) -> usize {
    let without_data = fetch_entry_json(
        token,
        &blob.id,
        blob.created_at_secs,
        &blob.origin_hint,
        &[],
    );
    without_data
        .to_string()
        .len()
        .saturating_add(blob.data_len.div_ceil(3).saturating_mul(4))
}

fn fetch_response_json(blobs: Vec<serde_json::Value>, truncated: bool) -> serde_json::Value {
    serde_json::json!({ "status": "ok", "blobs": blobs, "truncated": truncated })
}

#[tracing::instrument(level = "debug", skip_all, name = "relay.ack")]
fn handle_ack_logic(state: &HttpApiState, req: V2AckRequest) -> ApiResult {
    let recipient_id = req.recipient_id.to_ascii_lowercase();
    if !state.rate_limiter.consume(&recipient_id) {
        return ApiResult::RateLimited;
    }
    let removed = state.storage.acknowledge(&recipient_id, &req.blob_id);
    if removed {
        state
            .metrics
            .blobs_stored
            .set(state.storage.blob_count() as i64);
    }
    ApiResult::ok(serde_json::json!({ "status": "ok", "acknowledged": removed }))
}

/// Maximum mailbox tokens per `/v2/register` request.
///
/// ADR-029 sized batch registration to cover 30-day catch-up
/// with a 20,000-token spec cap, but that figure was for the
/// envisioned WebSocket transport. Under HTTP transport the
/// relay-wide `DefaultBodyLimit::max(128 * 1024)` (line 121)
/// caps a register request at roughly 1,955 64-hex tokens
/// (`(128 KiB - JSON wrapper) / 67 bytes-per-token`). We
/// reject earlier — at 1,900 — to keep ~4 KiB headroom for
/// future wire-shape additions, so the rejection path is the
/// handler's `400` and not the framework's `413`. The 20K
/// spec cap is preserved for the WebSocket transport future
/// (see ADR-029 addendum 2026-05-22).
const MAX_MAILBOX_TOKENS_PER_REQUEST: usize = 1_900;

/// `/v2/register` is informational under HTTP transport (see
/// `register_handler` doc-comment and ADR-029 addendum
/// 2026-05-22). This validates input shape and acknowledges;
/// no relay-side state is mutated.
fn handle_register_logic(req: V2RegisterRequest) -> ApiResult {
    if req.mailbox_tokens.len() > MAX_MAILBOX_TOKENS_PER_REQUEST {
        return ApiResult::bad_request(format!(
            "too many mailbox_tokens: {} (max {})",
            req.mailbox_tokens.len(),
            MAX_MAILBOX_TOKENS_PER_REQUEST
        ));
    }
    for (i, token) in req.mailbox_tokens.iter().enumerate() {
        if !crate::handler::validate_client_id(token) {
            return ApiResult::bad_request(format!(
                "mailbox_tokens[{i}] must be 64 hex characters"
            ));
        }
    }
    ApiResult::ok(serde_json::json!({
        "status": "ok",
        "accepted": req.mailbox_tokens.len(),
    }))
}

fn handle_purge_logic(state: &HttpApiState, req: V2PurgeRequest) -> ApiResult {
    // Verify signature + nonce replay BEFORE rate limiting — prevents
    // unauthenticated attackers from exhausting the rate limit for legitimate users.
    let public_key = match verify_purge_signature(&req, &state.nonce_tracker, (state.unix_clock)())
    {
        Ok(pk) => pk,
        Err(refusal) => return refusal,
    };
    // The mailbox is the signing key's own; the body's `recipient_id` let
    // any key pair empty any mailbox whose token it held (#944).
    let mailbox = hex::encode(&public_key);
    if !state.rate_limiter.consume(&mailbox) {
        return ApiResult::RateLimited;
    }
    let deleted = state.storage.delete_all_for(&mailbox);
    state.forwarding_hints.delete_all_for(&mailbox);
    if let Ok(owner) = <[u8; 32]>::try_from(public_key.as_slice()) {
        state.recovery_storage.delete_owned_by(&owner);
        if req.erase_guardian_set {
            state
                .guardian_storage
                .remove(&crate::handler::verify::guardian_hash_of(&owner));
        }
    }
    state
        .metrics
        .blobs_stored
        .set(state.storage.blob_count() as i64);
    ApiResult::ok(serde_json::json!({ "status": "ok", "blobs_deleted": deleted }))
}

/// Maximum recovery proof data size (4 KiB).
const MAX_RECOVERY_PROOF_SIZE: usize = 4096;
/// Maximum number of key hashes per query.
const MAX_RECOVERY_QUERY_HASHES: usize = 50;

fn handle_recovery_store_logic(state: &HttpApiState, req: V2RecoveryStoreRequest) -> ApiResult {
    if !crate::handler::validate_client_id(&req.key_hash) {
        return ApiResult::bad_request("key_hash must be 64 hex characters (32 bytes)");
    }

    let proof_bytes = base64::engine::general_purpose::STANDARD
        .decode(&req.proof_data)
        .map_err(|_| "invalid base64 in proof_data");
    let proof_bytes = match proof_bytes {
        Ok(b) => b,
        Err(e) => return ApiResult::bad_request(e),
    };

    if proof_bytes.len() > MAX_RECOVERY_PROOF_SIZE {
        return ApiResult::bad_request(format!(
            "proof_data exceeds {} byte limit",
            MAX_RECOVERY_PROOF_SIZE
        ));
    }

    let rate_key = format!("recovery:{}", req.key_hash.to_ascii_lowercase());
    if !state.recovery_rate_limiter.consume(&rate_key) {
        return ApiResult::RateLimited;
    }

    let key_hash = match hex_to_32bytes(&req.key_hash) {
        Some(h) => h,
        None => return ApiResult::bad_request("invalid key_hash hex"),
    };

    // Only the proof's new key may hold a slot (vauchi/private#927), so an
    // unsigned upload has no one to bind it to.
    let owner = match (&req.owner_pk, req.timestamp, &req.signature) {
        (Some(owner_pk), Some(timestamp), Some(signature)) => {
            match crate::handler::verify::verify_recovery_owner_ed25519(
                owner_pk,
                &key_hash,
                &proof_bytes,
                timestamp,
                signature,
            ) {
                Ok(owner) => owner,
                Err(e) => return ApiResult::unauthorized(e),
            }
        }
        (None, None, None) => {
            return ApiResult::unauthorized(
                "recovery proof upload must be signed by the proof's new key",
            );
        }
        _ => {
            return ApiResult::bad_request(
                "owner_pk, timestamp and signature must be sent together",
            );
        }
    };

    let header = match crate::recovery_proof_header::RecoveryProofHeader::parse(&proof_bytes) {
        Ok(header) => header,
        Err(e) => return ApiResult::bad_request(e.to_string()),
    };
    if header.new_pk != owner {
        return ApiResult::unauthorized("owner_pk is not the proof's new key");
    }

    let proof = crate::recovery_storage::StoredRecoveryProof::new(key_hash, proof_bytes, owner);
    match state.recovery_storage.store_in_free_slot(proof) {
        Ok(crate::recovery_storage::SlotOutcome::Stored) => {}
        Ok(crate::recovery_storage::SlotOutcome::Full) => return ApiResult::QuotaExceeded,
        Err(e) => {
            tracing::error!("recovery proof not stored: {e}");
            return ApiResult::StorageFailed;
        }
    }

    ApiResult::ok(serde_json::json!({ "status": "ok" }))
}

fn handle_recovery_query_logic(state: &HttpApiState, req: V2RecoveryQueryRequest) -> ApiResult {
    if req.key_hashes.len() > MAX_RECOVERY_QUERY_HASHES {
        return ApiResult::bad_request(format!(
            "too many key_hashes (max {})",
            MAX_RECOVERY_QUERY_HASHES
        ));
    }

    let mut key_hashes = Vec::with_capacity(req.key_hashes.len());
    for hex in &req.key_hashes {
        match hex_to_32bytes(hex) {
            Some(h) => key_hashes.push(h),
            None => return ApiResult::bad_request(format!("invalid key_hash: {}", hex)),
        }
    }

    // Keyed per probed identity: the HTTP/OHTTP path has no client identity,
    // and one shared bucket would let anyone block every user's recovery
    // (vauchi/private#289).
    let all_allowed = req.key_hashes.iter().all(|hex| {
        state
            .recovery_rate_limiter
            .consume(&format!("recovery_query:{}", hex.to_ascii_lowercase()))
    });
    if !all_allowed {
        return ApiResult::RateLimited;
    }

    let results = state.recovery_storage.batch_get(&key_hashes);

    let proofs: Vec<serde_json::Value> = results
        .into_iter()
        .map(|p| {
            let key_hex: String = p.key_hash.iter().map(|b| format!("{:02x}", b)).collect();
            serde_json::json!({
                "key_hash": key_hex,
                "proof_data": base64::engine::general_purpose::STANDARD.encode(&p.proof_data),
                "created_at": p.created_at_secs,
                "expires_at": p.expires_at_secs,
            })
        })
        .collect();

    ApiResult::ok(serde_json::json!({ "status": "ok", "proofs": proofs }))
}

/// One sealed guardian token: a 32-byte ephemeral key, a 24-byte nonce, the
/// postcard token (129 bytes, 133 once the timestamp varint needs five) and
/// a 16-byte tag, so 205 today; nothing pads it (vauchi/private#929). Nine
/// of them stay under `MAX_GUARDIAN_TOTAL_SIZE`.
const MAX_GUARDIAN_ENTRY_SIZE: usize = 256;

fn handle_guardian_store_logic(state: &HttpApiState, req: V2GuardianStoreRequest) -> ApiResult {
    if req.guardian_hash.len() != 64 || !req.guardian_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return ApiResult::bad_request("guardian_hash must be 64 hex characters (32 bytes)");
    }

    // Authenticate the owner before any work, so an attacker cannot
    // overwrite/poison a victim's guardian set (guardian_hash is public).
    if let Err(refusal) = verify_guardian_signature(
        b"guardian-store",
        &req.guardian_hash,
        &req.designator_pk,
        req.timestamp,
        &req.signature,
        &state.nonce_tracker,
    ) {
        return refusal;
    }

    if req.entries.len() > crate::guardian_storage::MAX_GUARDIAN_ENTRIES {
        return ApiResult::bad_request(format!(
            "too many entries (max {})",
            crate::guardian_storage::MAX_GUARDIAN_ENTRIES
        ));
    }

    let mut decoded_entries = Vec::with_capacity(req.entries.len());
    let mut total_size = 0usize;
    for entry in &req.entries {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&entry.data)
            .map_err(|_| "invalid base64 in entry data");
        let bytes = match bytes {
            Ok(b) => b,
            Err(e) => return ApiResult::bad_request(e),
        };
        if bytes.len() > MAX_GUARDIAN_ENTRY_SIZE {
            return ApiResult::bad_request(format!(
                "entry exceeds {} byte limit",
                MAX_GUARDIAN_ENTRY_SIZE
            ));
        }
        total_size += bytes.len();
        decoded_entries.push(bytes);
    }

    if total_size > crate::guardian_storage::MAX_GUARDIAN_TOTAL_SIZE {
        return ApiResult::bad_request(format!(
            "total entries exceed {} byte limit",
            crate::guardian_storage::MAX_GUARDIAN_TOTAL_SIZE
        ));
    }

    let rate_key = format!("guardian:{}", &req.guardian_hash);
    if !state.rate_limiter.consume(&rate_key) {
        return ApiResult::RateLimited;
    }

    let guardian_hash = match hex_to_32bytes(&req.guardian_hash) {
        Some(h) => h,
        None => return ApiResult::bad_request("invalid guardian_hash hex"),
    };

    let set = crate::guardian_storage::StoredGuardianSet::new(guardian_hash, decoded_entries);
    if let Err(e) = state.guardian_storage.store(set) {
        tracing::error!("guardian set not stored: {e}");
        return ApiResult::StorageFailed;
    }

    ApiResult::ok(serde_json::json!({ "status": "ok" }))
}

fn handle_guardian_query_logic(state: &HttpApiState, req: V2GuardianQueryRequest) -> ApiResult {
    let guardian_hash = match hex_to_32bytes(&req.guardian_hash) {
        Some(h) => h,
        None => {
            return ApiResult::bad_request("guardian_hash must be 64 hex characters (32 bytes)");
        }
    };

    match state.guardian_storage.get(&guardian_hash) {
        Some(set) => {
            let entries: Vec<serde_json::Value> = set
                .entries
                .iter()
                .map(|e| {
                    serde_json::json!({
                        "data": base64::engine::general_purpose::STANDARD.encode(e)
                    })
                })
                .collect();
            ApiResult::ok(serde_json::json!({ "status": "ok", "guardians": entries }))
        }
        None => ApiResult::ok(serde_json::json!({ "status": "ok", "guardians": [] })),
    }
}

fn handle_guardian_delete_logic(state: &HttpApiState, req: V2GuardianDeleteRequest) -> ApiResult {
    if req.guardian_hash.len() != 64 || !req.guardian_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return ApiResult::bad_request("guardian_hash must be 64 hex characters (32 bytes)");
    }

    // Authenticate before rate limiting so an attacker cannot exhaust a
    // victim's bucket with unsigned requests (mirrors /v2/purge).
    let guardian_hash = match verify_guardian_signature(
        b"guardian-delete",
        &req.guardian_hash,
        &req.designator_pk,
        req.timestamp,
        &req.signature,
        &state.nonce_tracker,
    ) {
        Ok(h) => h,
        Err(refusal) => return refusal,
    };

    let rate_key = format!("guardian_delete:{}", &req.guardian_hash);
    if !state.rate_limiter.consume(&rate_key) {
        return ApiResult::RateLimited;
    }

    let deleted = state.guardian_storage.remove(&guardian_hash);
    ApiResult::ok(serde_json::json!({ "status": "ok", "deleted": deleted }))
}

/// Decode a 64-char hex string to a 32-byte array.
fn hex_to_32bytes(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex::decode(hex).ok()?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Some(arr)
}

fn handle_exchange_offer_logic(state: &HttpApiState, req: V2ExchangeOfferRequest) -> ApiResult {
    // S3: Global rate limit on offer creation prevents a single attacker from
    // exhausting the code namespace with many distinct payloads.
    if !state.rate_limiter.consume("exchange_offer_global") {
        return ApiResult::RateLimited;
    }
    // Per-payload rate limit to prevent the same offer from being resubmitted.
    let key = format!("exchange_offer:{:x}", rate_limit_hash(&req.payload));
    if !state.rate_limiter.consume(&key) {
        return ApiResult::RateLimited;
    }
    match state
        .exchange_broker
        .create_offer(req.payload, req.expires_secs)
    {
        Ok(code) => ApiResult::ok(serde_json::json!({ "status": "ok", "code": code })),
        Err(e) => ApiResult::bad_request(e.to_string()),
    }
}

fn handle_exchange_claim_logic(state: &HttpApiState, req: V2ExchangeClaimRequest) -> ApiResult {
    if !is_valid_exchange_code(&req.code) {
        return ApiResult::bad_request("code must be exactly 6 digits");
    }
    // S6: Global rate limit on claim attempts prevents distributed brute-force
    // across many codes. An attacker trying random codes is throttled globally,
    // not just per-code.
    if !state.rate_limiter.consume("exchange_claim_global") {
        return ApiResult::RateLimited;
    }
    if !state
        .rate_limiter
        .consume(&format!("exchange:{}", req.code))
    {
        return ApiResult::RateLimited;
    }
    match state.exchange_broker.claim_offer(&req.code, req.response) {
        Ok(payload) => ApiResult::ok(serde_json::json!({ "status": "ok", "payload": payload })),
        Err(e) => ApiResult::bad_request(e.to_string()),
    }
}

fn handle_exchange_complete_logic(
    state: &HttpApiState,
    req: V2ExchangeCompleteRequest,
) -> ApiResult {
    if !is_valid_exchange_code(&req.code) {
        return ApiResult::bad_request("code must be exactly 6 digits");
    }
    // S6: Global rate limit on complete (same bucket as claim — both guess codes).
    if !state.rate_limiter.consume("exchange_claim_global") {
        return ApiResult::RateLimited;
    }
    if !state
        .rate_limiter
        .consume(&format!("exchange:{}", req.code))
    {
        return ApiResult::RateLimited;
    }
    match state.exchange_broker.complete_offer(&req.code) {
        Ok(response) => ApiResult::ok(serde_json::json!({ "status": "ok", "response": response })),
        Err(e) => ApiResult::bad_request(e.to_string()),
    }
}

// ── OHTTP-specific exchange handlers (OHTTP-05) ────────────────────
//
// These skip the global rate limiter (already checked by the separate
// OHTTP exchange rate limiter in dispatch_ohttp_action). Per-code rate
// limits still apply to prevent brute-force.

// TODO(PFC): duplicate OHTTP exchange handlers — see 2026-07-06-relay-pfc-violations R6
fn handle_ohttp_exchange_offer_logic(
    state: &HttpApiState,
    req: V2ExchangeOfferRequest,
) -> ApiResult {
    match state
        .exchange_broker
        .create_offer(req.payload, req.expires_secs)
    {
        Ok(code) => ApiResult::ok(serde_json::json!({ "status": "ok", "code": code })),
        Err(e) => ApiResult::bad_request(e.to_string()),
    }
}

fn handle_ohttp_exchange_claim_logic(
    state: &HttpApiState,
    req: V2ExchangeClaimRequest,
) -> ApiResult {
    if !is_valid_exchange_code(&req.code) {
        return ApiResult::bad_request("code must be exactly 6 digits");
    }
    if !state
        .rate_limiter
        .consume(&format!("exchange:{}", req.code))
    {
        return ApiResult::RateLimited;
    }
    match state.exchange_broker.claim_offer(&req.code, req.response) {
        Ok(payload) => ApiResult::ok(serde_json::json!({ "status": "ok", "payload": payload })),
        Err(e) => ApiResult::bad_request(e.to_string()),
    }
}

fn handle_ohttp_exchange_complete_logic(
    state: &HttpApiState,
    req: V2ExchangeCompleteRequest,
) -> ApiResult {
    if !is_valid_exchange_code(&req.code) {
        return ApiResult::bad_request("code must be exactly 6 digits");
    }
    if !state
        .rate_limiter
        .consume(&format!("exchange:{}", req.code))
    {
        return ApiResult::RateLimited;
    }
    match state.exchange_broker.complete_offer(&req.code) {
        Ok(response) => ApiResult::ok(serde_json::json!({ "status": "ok", "response": response })),
        Err(e) => ApiResult::bad_request(e.to_string()),
    }
}

// Tests moved to tests/http_api_tests.rs
