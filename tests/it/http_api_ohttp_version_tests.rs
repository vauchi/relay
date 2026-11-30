// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The minimum-version signal through OHTTP (vauchi/private#107, SC-48).
//!
//! The outer hop forwards no client header, so the gateway cannot read a
//! version from one: the client states its compatibility version inside
//! the encapsulated request, and the answer comes back inside it too.

use crate::common;

use common::http_helpers::{create_test_state_with_ohttp, ohttp_key_bytes, send_ohttp_action};
use vauchi_relay::http_api::create_v2_router;
use vauchi_relay::version_policy::{VersionPolicyConfig, VersionPolicyState};

/// A relay whose minimum compatibility version is `minimum`, past its
/// grace period, with its OHTTP key.
async fn relay_requiring(minimum: u16) -> (axum::Router, Vec<u8>) {
    let state = create_test_state_with_ohttp();
    *state.version_policy.write() = VersionPolicyState::new_manual(
        VersionPolicyConfig::new(minimum, minimum, 1).unwrap(),
        Some(0),
    );
    let app = create_v2_router(state);
    let key = ohttp_key_bytes(&app).await;
    (app, key)
}

/// The relay's answer to an exchange offer from a client stating `compat`.
async fn offer_from(app: &axum::Router, key: &[u8], compat: Option<u16>) -> serde_json::Value {
    let mut offer = serde_json::json!({ "payload": "YQ==", "expires_secs": 300 });
    if let Some(compat) = compat {
        offer["compat_version"] = serde_json::json!(compat);
    }
    send_ohttp_action(app, key, "exchange_offer", offer).await
}

fn upgrade_required(minimum: u16) -> serde_json::Value {
    serde_json::json!({ "status": "error", "error": "upgrade_required", "min_version": minimum })
}

// @internal
#[tokio::test]
async fn an_up_to_date_client_is_served_through_ohttp_when_a_minimum_is_set() {
    let (app, key) = relay_requiring(2).await;

    let at_the_minimum = offer_from(&app, &key, Some(2)).await;
    let above_it = offer_from(&app, &key, Some(3)).await;

    assert_eq!(
        (&at_the_minimum["status"], &above_it["status"]),
        (&serde_json::json!("ok"), &serde_json::json!("ok")),
        "at the minimum: {at_the_minimum}, above it: {above_it}"
    );
}

// @internal
#[tokio::test]
async fn an_outdated_client_is_told_to_upgrade_inside_the_ohttp_answer() {
    let (app, key) = relay_requiring(2).await;

    let below_the_minimum = offer_from(&app, &key, Some(1)).await;
    let stating_no_version = offer_from(&app, &key, None).await;

    assert_eq!(
        (below_the_minimum, stating_no_version),
        (upgrade_required(2), upgrade_required(2))
    );
}

// @internal
#[tokio::test]
async fn a_relay_with_no_minimum_serves_a_client_that_states_no_version() {
    let (app, key) = relay_requiring(0).await;

    let answer = offer_from(&app, &key, None).await;

    assert_eq!(answer["status"], "ok", "answer: {answer}");
}

/// The status and `X-Min-Version` header a direct (non-OHTTP) request gets
/// from a relay requiring version 2, for a client sending `compat`.
async fn direct_request(compat: &str) -> (u16, Option<String>) {
    use tower::ServiceExt;
    let (app, _) = relay_requiring(2).await;
    let response = app
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/v2/health")
                .header("X-App-Compat-Version", compat)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    (
        response.status().as_u16(),
        response
            .headers()
            .get("X-Min-Version")
            .map(|value| value.to_str().unwrap().to_string()),
    )
}

// @internal
#[tokio::test]
async fn a_direct_refusal_names_the_minimum_in_the_header_the_client_reads() {
    assert_eq!(
        (direct_request("1").await, direct_request("2").await.0),
        ((426, Some("2".to_string())), 200)
    );
}
