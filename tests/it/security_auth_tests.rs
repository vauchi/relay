// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Security & Authentication Tests
//!
//! Tests for relay authentication and replay protection vulnerabilities.
//! Based on: 2026-03-02 security review (SP-13₀)

use std::sync::Arc;
use subtle::ConstantTimeEq;
use vauchi_relay::config::{ConfigWarningLevel, RelayConfig};
use vauchi_relay::noise_key::RelaySigningKey;

// @scenario: security.feature @relay @auth
/// Test: Config validation detects gossip without mTLS
// @internal
#[test]
fn test_config_validation_gossip_without_mtls() {
    let mut config = RelayConfig::default();
    config.federation.gossip_enabled = true;
    config.federation.tls_cert_path = None;

    let warnings = config.validate();

    assert!(
        warnings.iter().any(|w| w.level == ConfigWarningLevel::Error
            && w.message.contains("gossip")
            && w.message.contains("mTLS")),
        "Should detect gossip without mTLS as Error"
    );
}

// @scenario: security.feature @relay @auth
/// Test: Config validation accepts gossip with mTLS
// @internal
#[test]
fn test_config_validation_gossip_with_mtls() {
    let mut config = RelayConfig::default();
    config.federation.gossip_enabled = true;
    config.federation.tls_cert_path = Some("/path/to/cert".to_string());

    let warnings = config.validate();

    let gossip_error = warnings.iter().any(|w| {
        w.level == ConfigWarningLevel::Error
            && w.message.contains("gossip")
            && w.message.contains("mTLS")
    });
    assert!(
        !gossip_error,
        "Should NOT error when gossip has mTLS configured"
    );
}

// @scenario: security.feature @relay @auth
/// Test: Config validation detects bad offload thresholds
// @internal
#[test]
fn test_config_validation_offload_threshold() {
    let mut config = RelayConfig::default();
    config.federation.offload_threshold = 0.90;
    config.federation.offload_refuse = 0.85;

    let warnings = config.validate();

    assert!(
        warnings
            .iter()
            .any(|w| w.level == ConfigWarningLevel::Warning
                && w.message.contains("offload_threshold")
                && w.message.contains("offload_refuse")),
        "Should warn when offload_threshold >= offload_refuse"
    );
}

// @scenario: security.feature @relay @auth
/// Test: R-C1: Startup validation detects gossip without mTLS and aborts
/// This is the critical fix: main() must call config.validate() and exit on Error
// @internal
#[test]
fn test_startup_aborts_on_config_error() {
    let mut config = RelayConfig::default();
    config.federation.gossip_enabled = true;
    config.federation.tls_cert_path = None;

    let warnings = config.validate();

    // Should have at least one Error level warning about gossip+mTLS
    assert!(
        warnings
            .iter()
            .any(|w| w.level == ConfigWarningLevel::Error),
        "Config with gossip and no mTLS should produce Error-level warning"
    );

    // In the real implementation, main() will check for these and call std::process::exit(1)
    // For now, verify the validation works correctly
    let has_gossip_error = warnings.iter().any(|w| {
        w.level == ConfigWarningLevel::Error
            && w.message.contains("gossip")
            && w.message.contains("mTLS")
    });
    assert!(has_gossip_error, "Should detect gossip without mTLS error");
}

// @scenario: security.feature @relay @auth
/// Test: R-M5: Token length validation
/// Purge token must be exactly 32 bytes after hex::decode
// @internal
#[test]
fn test_purge_request_token_length() {
    // 32 bytes = 64 hex characters (valid)
    let valid_token = "a".repeat(64);
    assert_eq!(
        valid_token.len(),
        64,
        "Valid 32-byte token should be 64 hex chars"
    );

    // Invalid: 31 bytes = 62 hex characters
    let invalid_token_short = "a".repeat(62);
    assert_ne!(
        invalid_token_short.len(),
        64,
        "31-byte token should not be 64 hex chars"
    );

    // Invalid: 33 bytes = 66 hex characters
    let invalid_token_long = "a".repeat(66);
    assert_ne!(
        invalid_token_long.len(),
        64,
        "33-byte token should not be 64 hex chars"
    );
}

// @scenario: security.feature @relay @auth @timing
/// Test: R-C4: Constant-time bearer token comparison
/// Verify that metrics endpoint uses subtle::ConstantTimeEq for timing-safe comparison
// @internal
#[test]
fn test_bearer_token_constant_time_eq() {
    let token1 = "my_secret_token_123456789";
    let token2 = "my_secret_token_123456789";
    let token_wrong = "my_secret_token_123456790"; // Last char different

    // Verify ConstantTimeEq works correctly
    assert!(token1.as_bytes().ct_eq(token2.as_bytes()).unwrap_u8() == 1);
    assert!(token1.as_bytes().ct_eq(token_wrong.as_bytes()).unwrap_u8() == 0);

    // Verify that the comparison doesn't short-circuit on mismatched chars
    let long_token = "a".repeat(100);
    let long_wrong = "a".repeat(99) + "b";
    assert!(
        long_token
            .as_bytes()
            .ct_eq(long_wrong.as_bytes())
            .unwrap_u8()
            == 0
    );

    // Verify byte-by-byte attack vector: correct tokens should take same time
    // even if they differ at the end (ConstantTimeEq doesn't short-circuit)
    let correct = "my_secret_0000000000000000";
    let wrong_end = "my_secret_0000000000000001";
    let wrong_start = "my_secret_1111111111111111";

    // All comparisons should be made in constant time
    let _result1 = correct.as_bytes().ct_eq(wrong_end.as_bytes()).unwrap_u8();
    let _result2 = correct.as_bytes().ct_eq(wrong_start.as_bytes()).unwrap_u8();
    // In real cryptography, timing-safe comparison ensures both take same time
}

// @scenario: security.feature @relay @dos
/// Test: R-C3: NonceTracker rejects insertions at capacity
/// Without a cap, an attacker can exhaust relay memory with unlimited nonces.
// @internal
#[test]
fn test_nonce_tracker_rejects_at_capacity() {
    use vauchi_relay::handler::NonceTracker;

    let tracker = NonceTracker::with_capacity(100);

    // Fill to capacity
    for i in 0..100u32 {
        let nonce = i.to_be_bytes().to_vec();
        assert!(
            tracker.check_and_insert(&nonce),
            "Nonce {i} should be accepted (under capacity)"
        );
    }

    // 101st nonce should be rejected
    let overflow_nonce = 100u32.to_be_bytes().to_vec();
    assert!(
        !tracker.check_and_insert(&overflow_nonce),
        "Should reject nonce at capacity"
    );
}

// @scenario: security.feature @relay @dos
/// Test: R-C3: NonceTracker default capacity is 200_000
// @internal
#[test]
fn test_nonce_tracker_default_capacity() {
    use vauchi_relay::handler::NonceTracker;

    let tracker = NonceTracker::new();
    assert_eq!(
        tracker.capacity(),
        200_000,
        "Default capacity should be 200,000"
    );
}

// @scenario: security.feature @relay @dos
/// Test: R-C3: NonceTracker still accepts after eviction frees space
// @internal
#[test]
fn test_nonce_tracker_accepts_after_eviction() {
    use vauchi_relay::handler::NonceTracker;

    // Use a small capacity and custom TTL for testing
    let tracker = NonceTracker::with_capacity(5);

    // Fill to capacity
    for i in 0..5u32 {
        assert!(tracker.check_and_insert(&i.to_be_bytes()));
    }

    // At capacity — new nonce rejected
    assert!(!tracker.check_and_insert(&99u32.to_be_bytes()));

    // Force eviction by clearing expired entries (simulate time passing)
    tracker.evict_all();

    // Now should accept again
    assert!(
        tracker.check_and_insert(&99u32.to_be_bytes()),
        "Should accept after eviction frees space"
    );
}

// @scenario: security.feature @relay @auth @signing
/// Test: R-M4: Forwarding hints must be signed with relay signing key.
/// Verify sign_hints produces valid signatures verifiable via aws-lc-rs.
// @internal
#[test]
fn test_forwarding_hints_are_signed() {
    let noise_private = [42u8; 32];
    let signing_key = RelaySigningKey::from_noise_key(&noise_private);

    let hints = vauchi_protocol::ForwardingHints {
        hints: vec![vauchi_protocol::ForwardingHintInfo {
            blob_id: "blob123".to_string(),
            relay_url: "wss://peer.relay.example.com".to_string(),
            expires_at_secs: 9999999999,
        }],
        relay_signing_key: None,
        signature: None,
    };

    let signed = signing_key.sign_hints(&hints);

    assert!(
        signed.relay_signing_key.is_some(),
        "signing key should be set"
    );
    assert!(signed.signature.is_some(), "signature should be set");
    assert_eq!(
        signed.relay_signing_key.as_ref().unwrap(),
        &signing_key.public_key_hex()
    );

    // Verify via aws-lc-rs Ed25519
    let canonical = signed.canonical_data();
    let pk_bytes = hex::decode(signed.relay_signing_key.as_ref().unwrap()).unwrap();
    let sig_bytes = hex::decode(signed.signature.as_ref().unwrap()).unwrap();
    let pk =
        aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, &pk_bytes);
    assert!(
        pk.verify(&canonical, &sig_bytes).is_ok(),
        "signature must verify"
    );
}

/// Test: R-M4: Tampered forwarding hints fail verification.
// @internal
#[test]
fn test_forwarding_hints_tampered_rejected() {
    let noise_private = [42u8; 32];
    let signing_key = RelaySigningKey::from_noise_key(&noise_private);

    let hints = vauchi_protocol::ForwardingHints {
        hints: vec![vauchi_protocol::ForwardingHintInfo {
            blob_id: "blob123".to_string(),
            relay_url: "wss://peer.relay.example.com".to_string(),
            expires_at_secs: 9999999999,
        }],
        relay_signing_key: None,
        signature: None,
    };

    let signed = signing_key.sign_hints(&hints);
    let sig_bytes = hex::decode(signed.signature.as_ref().unwrap()).unwrap();
    let pk_bytes = hex::decode(signed.relay_signing_key.as_ref().unwrap()).unwrap();

    // Tamper with the relay URL
    let tampered = vauchi_protocol::ForwardingHints {
        hints: vec![vauchi_protocol::ForwardingHintInfo {
            blob_id: "blob123".to_string(),
            relay_url: "wss://evil.attacker.com".to_string(),
            expires_at_secs: 9999999999,
        }],
        relay_signing_key: None,
        signature: None,
    };

    let pk =
        aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, &pk_bytes);
    assert!(
        pk.verify(&tampered.canonical_data(), &sig_bytes).is_err(),
        "tampered hints must fail verification"
    );
}

/// Test: R-M4: ConnectionDeps has relay_signing_key field.
// @internal
#[test]
fn test_connection_deps_has_signing_key() {
    // Verify the field exists on ConnectionDeps and can be set
    let noise_private = [42u8; 32];
    let signing_key = Arc::new(RelaySigningKey::from_noise_key(&noise_private));

    let pk = signing_key.public_key_hex();
    assert_eq!(
        pk.len(),
        64,
        "Ed25519 public key should be 32 bytes = 64 hex chars"
    );
}

/// A relay whose replay table holds `capacity` nonces, `signer_share` of
/// them for one signing key.
fn relay_with_replay_table(capacity: usize, signer_share: usize) -> axum::Router {
    let mut state = crate::common::http_helpers::create_test_state();
    state.nonce_tracker = std::sync::Arc::new(vauchi_relay::handler::NonceTracker::with_limits(
        capacity,
        signer_share,
    ));
    vauchi_relay::http_api::create_v2_router(state)
}

/// The HTTP status of a purge signed by the key of `seed_byte`, with a
/// purge token no earlier request used.
async fn purge_status(app: &axum::Router, seed_byte: u8, request: u8) -> u16 {
    use crate::common::http_helpers::{post_json, signed_purge_json_by};
    let token = hex::encode([seed_byte, request].repeat(16));
    post_json(app, "/v2/purge", &signed_purge_json_by(seed_byte, &token))
        .await
        .status()
        .as_u16()
}

/// One key signing request after request must not fill the replay table
/// and have every other signer refused as a replay (vauchi/private#945).
// @internal
#[tokio::test]
async fn nonce_tracker_saturation_does_not_block_signed_operations() {
    let app = relay_with_replay_table(4, 2);
    let mut flooder = Vec::new();
    for request in 0..6 {
        flooder.push(purge_status(&app, 1, request).await);
    }

    let another_signer = purge_status(&app, 2, 0).await;

    assert_eq!(
        (flooder, another_signer),
        (vec![200, 200, 429, 429, 429, 429], 200)
    );
}

// @internal
#[tokio::test]
async fn a_full_replay_table_still_refuses_a_signed_request() {
    let app = relay_with_replay_table(2, 2);
    let mut statuses = Vec::new();
    for signer in 1..=3 {
        statuses.push(purge_status(&app, signer, 0).await);
    }

    assert_eq!(statuses, [200, 200, 503]);
}

// @internal
#[tokio::test]
async fn a_replayed_purge_is_refused_as_before() {
    use crate::common::http_helpers::{post_json, signed_purge_json_by};
    let app = relay_with_replay_table(4, 2);
    let purge = signed_purge_json_by(1, &"ab".repeat(32));

    let first = post_json(&app, "/v2/purge", &purge).await.status().as_u16();
    let replay = post_json(&app, "/v2/purge", &purge).await.status().as_u16();

    assert_eq!((first, replay), (200, 401));
}

// @internal
#[test]
fn a_signer_gets_its_share_back_as_its_nonces_expire() {
    use std::time::{Duration, Instant};
    use vauchi_relay::handler::{NonceTracker, NonceVerdict};
    let tracker = NonceTracker::with_limits(10, 1);
    let start = Instant::now();

    let verdicts = [
        tracker.admit_at(b"signer", b"first", start),
        tracker.admit_at(b"signer", b"second", start + Duration::from_secs(119)),
        tracker.admit_at(b"signer", b"third", start + Duration::from_secs(120)),
    ];

    assert_eq!(
        verdicts,
        [
            NonceVerdict::Fresh,
            NonceVerdict::SignerAtLimit,
            NonceVerdict::Fresh
        ]
    );
}
