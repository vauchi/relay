// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The relay's own TLS connections offer the hybrid post-quantum
//! key-exchange group first and send its key share in the first flight
//! (vauchi/private#1564). The content proxy's ClientHello is read as a CDN
//! would receive it; no certificate is needed to read it, and the fetch
//! then fails.

use std::time::Duration;

use rustls::NamedGroup;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use vauchi_relay::content_proxy::{ContentProxy, ContentProxyError};

/// How a TLS 1.3 key share for X25519MLKEM768 starts: the group's number
/// (0x11EC) and the length of a client's share, 1216 bytes, ML-KEM-768's
/// 1184-byte key and X25519's 32 (draft-ietf-tls-ecdhe-mlkem).
const HYBRID_KEY_SHARE: [u8; 4] = [0x11, 0xEC, 0x04, 0xC0];

/// The next TLS client to connect: the groups its ClientHello offers, in
/// its order, and whether it carries a hybrid key share.
async fn client_hello(listener: TcpListener) -> (Vec<NamedGroup>, bool) {
    let (mut stream, _) = listener.accept().await.expect("a connection");
    let mut received = Vec::new();
    let mut acceptor = rustls::server::Acceptor::default();
    loop {
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).await.expect("TLS bytes");
        assert!(read > 0, "the client closed before its ClientHello");
        received.extend_from_slice(&chunk[..read]);
        let mut rest = &chunk[..read];
        while !rest.is_empty() {
            acceptor.read_tls(&mut rest).expect("TLS bytes taken");
            if let Some(accepted) = acceptor.accept().expect("a ClientHello") {
                let offered = accepted
                    .client_hello()
                    .named_groups()
                    .expect("the supported groups extension")
                    .to_vec();
                let sends_hybrid_share = received
                    .windows(HYBRID_KEY_SHARE.len())
                    .any(|window| window == HYBRID_KEY_SHARE);
                return (offered, sends_hybrid_share);
            }
        }
    }
}

// @internal
#[tokio::test]
async fn the_content_proxy_offers_the_hybrid_group_first_and_sends_its_key_share() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let port = listener.local_addr().expect("its address").port();
    let cdn = tokio::spawn(client_hello(listener));
    let proxy = ContentProxy::new(
        &format!("https://localhost:{port}"),
        Duration::from_secs(600),
        64 * 1024,
    )
    .expect("a proxy");

    let fetched = proxy.fetch("manifest.json").await;

    let (offered, sends_hybrid_share) = cdn.await.expect("the CDN task");
    assert_eq!(
        (
            offered.first().copied(),
            sends_hybrid_share,
            offered.contains(&NamedGroup::X25519),
            fetched.map(|_| ()),
        ),
        (
            Some(NamedGroup::X25519MLKEM768),
            true,
            true,
            Err(ContentProxyError::Unavailable)
        ),
        "(the first group offered, a hybrid key share sent, X25519 still offered, the \
         fetch); offered {offered:?}"
    );
}
