// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Consolidated integration test binary for vauchi-relay.

#[allow(dead_code)]
mod cohort_batch_tests;
mod cohort_expiry_membership_tests;
mod cohort_expiry_records_tests;
mod cohort_expiry_store_tests;
mod cohort_ohttp_tests;
mod common;
mod config_tests;
mod content_proxy_tests;
mod contract_protocol_tests;
mod e2e_test_clock_tests;
mod error_messages_tests;
mod escrow_store_tests;
mod exchange_adversarial_tests;
mod exchange_broker_tests;
mod federation_connector_tests;
mod federation_handshake_tests;
mod federation_http_tests;
mod federation_offload_core_tests;
mod federation_two_process_e2e;
mod fetch_memory_bound_tests;
mod http_api_exchange_tests;
mod http_api_gateway_listener_tests;
mod http_api_guardian_tests;
mod http_api_hex_case_tests;
mod http_api_limits_tests;
mod http_api_ohttp_exchange_tests;
mod http_api_ohttp_rollover_tests;
mod http_api_ohttp_signed_tests;
mod http_api_ohttp_tests;
mod http_api_ohttp_version_tests;
mod http_api_owned_recovery_tests;
mod http_api_purge_tests;
mod http_api_recovery_slot_tests;
mod http_api_recovery_tests;
mod http_api_retention_tests;
mod http_api_tests;
mod installer_contract_tests;
mod maintenance_tests;
mod ohttp_anchor_cli_tests;
mod ohttp_anchor_install_tests;
mod ohttp_anchor_rollover_cli_tests;
mod ohttp_fetch_size_ladder_tests;
mod ohttp_legacy_blob_tests;
mod ohttp_self_anchor_tests;
mod ohttp_signer_tests;
mod ohttp_window_keys_tests;
mod ohttp_windowed_gateway_tests;
mod rate_limit_cap_tests;
mod rate_limit_ux;
mod relay_integration_test;
mod relay_load_test;
mod retention_tests;
mod security_auth_tests;
mod security_resource_tests;
mod startup_tests;
mod storage_write_error_tests;
mod tls_key_exchange_tests;
mod version_policy_tests;
mod websocket_upgrade_process_tests;
