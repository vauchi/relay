// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Exchange offer, claim and complete through the OHTTP gateway (OHTTP-05).

use crate::common;

use base64::Engine;

use vauchi_relay::http_api::create_v2_router;
use vauchi_relay::rate_limit::RateLimiter;

use common::http_helpers::{create_test_state_with_ohttp, ohttp_key_bytes, send_ohttp_action};

// @internal
#[tokio::test]
async fn test_ohttp_exchange_flow_offer_claim_complete() {
    let app = create_v2_router(create_test_state_with_ohttp());
    let key = ohttp_key_bytes(&app).await;
    let alice = base64::engine::general_purpose::STANDARD.encode(b"alice-payload");
    let bob = base64::engine::general_purpose::STANDARD.encode(b"bob-payload");

    let offer = send_ohttp_action(
        &app,
        &key,
        "exchange_offer",
        serde_json::json!({ "payload": alice, "expires_secs": 300 }),
    )
    .await;
    assert_eq!(offer["status"], "ok", "offer failed: {offer}");
    let code = offer["code"].as_str().unwrap().to_string();
    let claim = send_ohttp_action(
        &app,
        &key,
        "exchange_claim",
        serde_json::json!({ "code": code, "response": bob }),
    )
    .await;
    let complete = send_ohttp_action(
        &app,
        &key,
        "exchange_complete",
        serde_json::json!({ "code": code }),
    )
    .await;

    assert_eq!(claim["status"], "ok", "claim failed: {claim}");
    assert_eq!(claim["payload"], alice);
    assert_eq!(complete["status"], "ok", "complete failed: {complete}");
    assert_eq!(complete["response"], bob);
}

// @internal
#[tokio::test]
async fn test_ohttp_exchange_claim_and_complete_reject_malformed_code() {
    let app = create_v2_router(create_test_state_with_ohttp());
    let key = ohttp_key_bytes(&app).await;

    let claim = send_ohttp_action(
        &app,
        &key,
        "exchange_claim",
        serde_json::json!({ "code": "12345", "response": "cg==" }),
    )
    .await;
    let complete = send_ohttp_action(
        &app,
        &key,
        "exchange_complete",
        serde_json::json!({ "code": "12345a" }),
    )
    .await;

    assert_eq!(claim["status"], "error", "claim accepted: {claim}");
    assert_eq!(complete["status"], "error", "complete accepted: {complete}");
}

// @internal
#[tokio::test]
async fn test_ohttp_exchange_actions_are_limited_by_the_ohttp_exchange_limiter() {
    let mut state = create_test_state_with_ohttp();
    state.ohttp_exchange_rate_limiter = std::sync::Arc::new(RateLimiter::new(1));
    let app = create_v2_router(state);
    let key = ohttp_key_bytes(&app).await;
    let offer = serde_json::json!({ "payload": "YQ==", "expires_secs": 300 });

    let first = send_ohttp_action(&app, &key, "exchange_offer", offer.clone()).await;
    let second = send_ohttp_action(&app, &key, "exchange_offer", offer).await;

    assert_eq!(first["status"], "ok", "first offer failed: {first}");
    assert_eq!(second["error"], "rate limit exceeded");
}

/// A relay whose per-token bucket holds `per_token` requests a minute under
/// a ceiling of `ceiling`.
async fn relay_limited_to(per_token: u32, ceiling: u32) -> (axum::Router, Vec<u8>) {
    let mut state = create_test_state_with_ohttp();
    state.ohttp_token_rate_limiter = std::sync::Arc::new(RateLimiter::new(per_token));
    state.ohttp_exchange_rate_limiter = std::sync::Arc::new(RateLimiter::new(ceiling));
    let app = create_v2_router(state);
    let key = ohttp_key_bytes(&app).await;
    (app, key)
}

/// Whether the relay answered with its rate-limit refusal.
fn refused_for_rate(answer: &serde_json::Value) -> bool {
    answer["error"] == "rate limit exceeded"
}

// @internal
#[tokio::test]
async fn global_ohttp_rate_buckets_are_per_token() {
    let (app, key) = relay_limited_to(2, 100).await;
    let complete = |code: &'static str| {
        let (app, key) = (app.clone(), key.clone());
        async move {
            let answer = send_ohttp_action(
                &app,
                &key,
                "exchange_complete",
                serde_json::json!({ "code": code }),
            )
            .await;
            refused_for_rate(&answer)
        }
    };

    let one_code = [
        complete("aaaaa1").await,
        complete("aaaaa1").await,
        complete("aaaaa1").await,
    ];
    let another_code = complete("bbbbb2").await;

    assert_eq!((one_code, another_code), ([false, false, true], false));
}

// @internal
#[tokio::test]
async fn one_escrow_gate_at_its_limit_leaves_another_gate_served() {
    let (app, key) = relay_limited_to(1, 100).await;
    let count = |gate: String| {
        let (app, key) = (app.clone(), key.clone());
        async move {
            send_ohttp_action(
                &app,
                &key,
                "escrow",
                serde_json::json!({ "escrow_action": "Count", "gate_hash": gate }),
            )
            .await
        }
    };

    let first = count("a".repeat(64)).await;
    let second = count("a".repeat(64)).await;
    let another_gate = count("b".repeat(64)).await;

    assert_eq!(
        (
            first["error"].is_null(),
            refused_for_rate(&second),
            another_gate["error"].is_null()
        ),
        (true, true, true),
        "first: {first}, second: {second}, another gate: {another_gate}"
    );
}

// @internal
#[tokio::test]
async fn a_code_at_its_limit_does_not_use_up_the_ceiling() {
    let (app, key) = relay_limited_to(1, 3).await;
    let complete = |code: &'static str| {
        let (app, key) = (app.clone(), key.clone());
        async move {
            let answer = send_ohttp_action(
                &app,
                &key,
                "exchange_complete",
                serde_json::json!({ "code": code }),
            )
            .await;
            refused_for_rate(&answer)
        }
    };

    for _ in 0..5 {
        complete("aaaaa1").await;
    }
    let others = [complete("bbbbb2").await, complete("ccccc3").await];

    assert_eq!(others, [false, false]);
}

// @internal
#[tokio::test]
async fn fresh_codes_are_still_stopped_by_the_ceiling() {
    let (app, key) = relay_limited_to(100, 2).await;
    let mut refused = Vec::new();
    for code in ["aaaaa1", "bbbbb2", "ccccc3"] {
        let answer = send_ohttp_action(
            &app,
            &key,
            "exchange_complete",
            serde_json::json!({ "code": code }),
        )
        .await;
        refused.push(refused_for_rate(&answer));
    }

    assert_eq!(refused, [false, false, true]);
}

/// The relay never learns a client's address: the outer hop removes it,
/// and limits clients per address (IPv6 per /64, ohttp-relay's test of
/// the same name). So an address a request claims for itself must open no
/// bucket of its own here (vauchi/private#945).
// @internal
#[tokio::test]
async fn ipv6_rate_limit_is_per_64() {
    use tower::ServiceExt;
    let (app, key) = relay_limited_to(100, 2).await;
    let mut refused = Vec::new();
    for claimed_address in ["2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:9:9::1"] {
        let inner = serde_json::json!({
            "version": 2,
            "action": "exchange_offer",
            "payload": "YQ==",
            "expires_secs": 300,
        });
        let (request, answer_key) = common::ohttp_helpers::ohttp_encrypt(&key, &inner);
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v2/ohttp")
                    .header("content-type", "message/ohttp-req")
                    .header("x-forwarded-for", claimed_address)
                    .header("forwarded", format!("for=\"[{claimed_address}]\""))
                    .header("x-real-ip", claimed_address)
                    .body(axum::body::Body::from(request))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), 256 * 1024)
            .await
            .unwrap();
        let answer = common::ohttp_helpers::ohttp_decrypt(answer_key, &body);
        refused.push(refused_for_rate(&answer));
    }

    assert_eq!(refused, [false, false, true]);
}
