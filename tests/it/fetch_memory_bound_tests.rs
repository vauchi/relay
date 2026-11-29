// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A fetch reads from storage only the blob data it returns. Mailboxes may
//! hold up to their quota, and one fetch names up to 100 of them: loading
//! every blob to return one page let a single request hold gigabytes
//! (vauchi/private#945, SC-23).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::common;
use common::http_helpers::{create_test_state, post_json};
use vauchi_relay::http_api::create_v2_router;
use vauchi_relay::storage::{BlobStore, SqliteBlobStore, StorageWriteError, StoredBlob};

const KIB: usize = 1024;
const ONE_FETCH_PAGE: usize = 96 * KIB;

/// A blob store that counts the blob data bytes it hands out.
struct CountingStore {
    inner: SqliteBlobStore,
    data_bytes_read: AtomicUsize,
}

impl CountingStore {
    fn counted(&self, blobs: Vec<(String, StoredBlob)>) -> Vec<(String, StoredBlob)> {
        let bytes: usize = blobs.iter().map(|(_, blob)| blob.data.len()).sum();
        self.data_bytes_read.fetch_add(bytes, Ordering::SeqCst);
        blobs
    }
}

impl BlobStore for CountingStore {
    fn store(&self, recipient_id: &str, blob: StoredBlob) -> Result<(), StorageWriteError> {
        self.inner.store(recipient_id, blob)
    }
    fn peek(&self, recipient_id: &str) -> Vec<StoredBlob> {
        self.inner.peek(recipient_id)
    }
    fn peek_many(&self, tokens: &[&str]) -> Vec<(String, StoredBlob)> {
        self.counted(self.inner.peek_many(tokens))
    }
    fn take(&self, recipient_id: &str) -> Vec<StoredBlob> {
        self.inner.take(recipient_id)
    }
    fn acknowledge(&self, recipient_id: &str, blob_id: &str) -> bool {
        self.inner.acknowledge(recipient_id, blob_id)
    }
    fn cleanup_expired(&self, ttl: Duration) -> usize {
        self.inner.cleanup_expired(ttl)
    }
    fn blob_count(&self) -> usize {
        self.inner.blob_count()
    }
    fn recipient_count(&self) -> usize {
        self.inner.recipient_count()
    }
    fn storage_size_bytes(&self) -> usize {
        self.inner.storage_size_bytes()
    }
    fn blob_count_for(&self, recipient_id: &str) -> usize {
        self.inner.blob_count_for(recipient_id)
    }
    fn storage_size_for(&self, recipient_id: &str) -> usize {
        self.inner.storage_size_for(recipient_id)
    }
    fn delete_all_for(&self, recipient_id: &str) -> usize {
        self.inner.delete_all_for(recipient_id)
    }
    fn get_oldest_blobs(&self, limit: usize) -> Vec<(String, StoredBlob)> {
        self.inner.get_oldest_blobs(limit)
    }
    fn remove_blob(&self, blob_id: &str) -> bool {
        self.inner.remove_blob(blob_id)
    }
    fn all_blob_ids(&self) -> Vec<String> {
        self.inner.all_blob_ids()
    }
    fn set_config(&self, key: &str, value: &str) {
        self.inner.set_config(key, value)
    }
    fn get_config(&self, key: &str) -> Option<String> {
        self.inner.get_config(key)
    }
}

/// What one fetch of `tokens` returned and read, with `blobs_per_mailbox`
/// blobs of `blob_bytes` each waiting in every mailbox.
struct OneFetch {
    blobs_returned: usize,
    truncated: bool,
    data_bytes_read: usize,
}

async fn one_fetch(mailboxes: usize, blobs_per_mailbox: usize, blob_bytes: usize) -> OneFetch {
    let store = Arc::new(CountingStore {
        inner: SqliteBlobStore::in_memory().unwrap(),
        data_bytes_read: AtomicUsize::new(0),
    });
    let tokens: Vec<String> = (0..mailboxes).map(|i| format!("{i:064x}")).collect();
    for token in &tokens {
        for _ in 0..blobs_per_mailbox {
            store
                .store(token, StoredBlob::new(vec![7; blob_bytes]))
                .unwrap();
        }
    }
    let mut state = create_test_state();
    state.storage = store.clone();
    let app = create_v2_router(state);

    let response = post_json(
        &app,
        "/v2/fetch",
        &serde_json::json!({ "mailbox_tokens": tokens }),
    )
    .await;
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 4 * 1024 * KIB)
            .await
            .unwrap(),
    )
    .unwrap();

    OneFetch {
        blobs_returned: body["blobs"].as_array().map_or(0, Vec::len),
        truncated: body["truncated"] == true,
        data_bytes_read: store.data_bytes_read.load(Ordering::SeqCst),
    }
}

// @internal
#[tokio::test]
async fn peek_many_is_bounded() {
    // 10 mailboxes of 20 blobs of 60 KiB: 12 MiB waiting, one blob a page.
    let fetch = one_fetch(10, 20, 60 * KIB).await;

    assert_eq!((fetch.blobs_returned, fetch.truncated), (1, true));
    assert!(
        fetch.data_bytes_read <= ONE_FETCH_PAGE,
        "one fetch read {} bytes of blob data from storage, more than the {} a page holds",
        fetch.data_bytes_read,
        ONE_FETCH_PAGE
    );
}

// @internal
#[tokio::test]
async fn a_fetch_that_returns_everything_reads_exactly_what_it_returns() {
    let fetch = one_fetch(3, 2, 1000).await;

    assert_eq!(
        (fetch.blobs_returned, fetch.truncated, fetch.data_bytes_read),
        (6, false, 6000)
    );
}
