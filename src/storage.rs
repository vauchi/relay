// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Blob Storage
//!
//! SQLite-backed storage for encrypted blobs awaiting delivery.
//! Use `SqliteBlobStore::in_memory()` for testing.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;

use rusqlite::{Connection, params};

/// A stored encrypted blob.
#[derive(Debug, Clone)]
pub struct StoredBlob {
    /// Unique blob ID.
    pub id: String,
    /// The encrypted data (opaque to the relay).
    pub data: Vec<u8>,
    /// When the blob was stored (Unix timestamp in seconds).
    pub created_at_secs: u64,
    /// Number of federation hops. 0 = stored locally (original), ≥1 = offloaded from peer.
    /// Internal field — never exposed in client protocol messages.
    pub hop_count: u8,
    /// Opaque base64 origin-device hint the sender attached, stored and
    /// returned verbatim (never decoded — ADR-004). Lets the recipient resolve
    /// the sender device before decrypting. `None` for legacy senders.
    pub origin_hint: Option<String>,
}

impl StoredBlob {
    /// Creates a new stored blob with hop_count 0 (locally stored).
    // TODO(PFC): StoredBlob::new calls SystemTime::now() — see 2026-07-06-relay-pfc-violations R7
    pub fn new(data: Vec<u8>) -> Self {
        let created_at_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self::new_at(data, created_at_secs)
    }

    /// Creates a new locally stored blob stamped at `created_at_secs`, the
    /// time on the clock that later expires it.
    pub fn new_at(data: Vec<u8>, created_at_secs: u64) -> Self {
        StoredBlob {
            id: uuid::Uuid::new_v4().to_string(),
            data,
            created_at_secs,
            hop_count: 0,
            origin_hint: None,
        }
    }

    /// Attaches an opaque origin-device hint, returning the updated blob.
    pub fn with_origin_hint(mut self, origin_hint: Option<String>) -> Self {
        self.origin_hint = origin_hint;
        self
    }

    /// Creates a blob with specific metadata (for received offloaded blobs).
    /// Generates a new UUID but preserves the original created_at and hop_count.
    pub fn with_metadata(data: Vec<u8>, created_at_secs: u64, hop_count: u8) -> Self {
        StoredBlob {
            id: uuid::Uuid::new_v4().to_string(),
            data,
            created_at_secs,
            hop_count,
            origin_hint: None,
        }
    }

    /// Checks if the blob has expired.
    pub fn is_expired(&self, ttl: Duration) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let age = now.saturating_sub(self.created_at_secs);
        // Use >= so that TTL of 0 means immediately expired
        age >= ttl.as_secs()
    }
}

/// What a fetch needs to know about a stored blob to place it on a page:
/// everything but its data, whose size it carries instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobHeader {
    pub id: String,
    pub data_len: usize,
    pub created_at_secs: u64,
    /// As [`StoredBlob::origin_hint`].
    pub origin_hint: Option<String>,
}

pub use crate::storage_error::StorageWriteError;

/// Trait for blob storage backends.
#[allow(dead_code)]
pub trait BlobStore: Send + Sync {
    /// Stores a blob for a recipient.
    fn store(&self, recipient_id: &str, blob: StoredBlob) -> Result<(), StorageWriteError>;

    /// Retrieves all pending blobs for a recipient (without removing them).
    fn peek(&self, recipient_id: &str) -> Vec<StoredBlob>;

    /// The header of every stored blob matching any of the given recipient
    /// tokens, oldest first, without its data: mailboxes hold up to their
    /// quota each, and a fetch returns one page (vauchi/private#945).
    ///
    /// Returns `(token, header)` pairs. The token is the registered mailbox
    /// token the blob arrived for; clients use it to attribute blobs back
    /// to a specific contact in O(1) without exposing anything new to the
    /// relay (the relay already has the token; the recipient computed it).
    fn peek_many_headers(&self, tokens: &[&str]) -> Vec<(String, BlobHeader)>;

    /// The data of one stored blob, or `None` once it is gone.
    fn blob_data(&self, blob_id: &str) -> Option<Vec<u8>>;

    /// Retrieves and removes all pending blobs for a recipient.
    fn take(&self, recipient_id: &str) -> Vec<StoredBlob>;

    /// Acknowledges receipt of a specific blob (removes it).
    fn acknowledge(&self, recipient_id: &str, blob_id: &str) -> bool;

    /// Removes all expired blobs. Returns the number removed.
    fn cleanup_expired(&self, ttl: Duration) -> usize;

    /// Returns the total number of stored blobs.
    fn blob_count(&self) -> usize;

    /// Returns the number of recipients with pending blobs.
    fn recipient_count(&self) -> usize;

    /// Returns the total logical size of stored blobs in bytes (sum of
    /// payload + id + per-row overhead), consistent with `storage_size_for`.
    /// Used for monitoring and federation offload decisions.
    fn storage_size_bytes(&self) -> usize;

    /// Returns the number of blobs stored for a specific recipient.
    fn blob_count_for(&self, recipient_id: &str) -> usize;

    /// Returns the total storage size in bytes for a specific recipient.
    fn storage_size_for(&self, recipient_id: &str) -> usize;

    /// Deletes all blobs for a recipient. Returns the number removed.
    fn delete_all_for(&self, recipient_id: &str) -> usize;

    /// Returns the oldest blobs with hop_count=0 (candidates for federation offload).
    /// Returns (routing_id, blob) pairs, ordered by created_at_secs ASC.
    fn get_oldest_blobs(&self, limit: usize) -> Vec<(String, StoredBlob)>;

    /// Removes a specific blob by its primary key. Returns true if found and removed.
    fn remove_blob(&self, blob_id: &str) -> bool;

    /// Returns all blob IDs currently in storage.
    /// Used for garbage-collecting ephemeral maps (e.g., blob_sender_map).
    fn all_blob_ids(&self) -> Vec<String>;

    /// Sets a global configuration value (key/value store).
    fn set_config(&self, key: &str, value: &str);

    /// Retrieves a global configuration value.
    fn get_config(&self, key: &str) -> Option<String>;

    /// Performs shutdown cleanup (WAL checkpoint for SQLite backends).
    fn shutdown(&self) {}
}

/// SQLite-backed persistent storage for blobs.
pub struct SqliteBlobStore {
    conn: Mutex<Connection>,
}

impl SqliteBlobStore {
    /// Opens or creates a SQLite database at the given path.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(path)?;

        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA cache_size=10000;",
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS blobs (
                id TEXT PRIMARY KEY,
                recipient_id TEXT NOT NULL,
                data BLOB NOT NULL,
                created_at_secs INTEGER NOT NULL,
                hop_count INTEGER NOT NULL DEFAULT 0,
                origin_hint TEXT
            )",
            [],
        )?;

        // Idempotent migration for databases created before the origin_hint
        // column existed. SQLite has no ADD COLUMN IF NOT EXISTS, so gate on
        // pragma_table_info; the ALTER runs once and is a no-op thereafter.
        let has_origin_hint: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('blobs') WHERE name = 'origin_hint'",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);
        if has_origin_hint == 0 {
            conn.execute("ALTER TABLE blobs ADD COLUMN origin_hint TEXT", [])?;
        }

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_blobs_recipient ON blobs(recipient_id)",
            [],
        )?;

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_blobs_created ON blobs(created_at_secs)",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )",
            [],
        )?;

        Ok(SqliteBlobStore {
            conn: Mutex::new(conn),
        })
    }

    /// Creates an in-memory SQLite database (for testing).
    pub fn in_memory() -> Result<Self, rusqlite::Error> {
        Self::open(":memory:")
    }

    /// Removes blobs at least `ttl` old as of the supplied Unix timestamp.
    pub fn cleanup_expired_at(&self, ttl: Duration, now_secs: u64) -> usize {
        let Some(cutoff) = now_secs.checked_sub(ttl.as_secs()) else {
            return 0;
        };
        let cutoff = i64::try_from(cutoff).unwrap_or(i64::MAX);
        self.conn
            .lock()
            .execute(
                "DELETE FROM blobs WHERE created_at_secs <= ?1",
                params![cutoff],
            )
            .unwrap_or(0)
    }
}

impl BlobStore for SqliteBlobStore {
    fn store(&self, recipient_id: &str, blob: StoredBlob) -> Result<(), StorageWriteError> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO blobs (id, recipient_id, data, created_at_secs, hop_count, origin_hint)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                blob.id,
                recipient_id,
                blob.data,
                blob.created_at_secs as i64,
                blob.hop_count as i64,
                blob.origin_hint,
            ],
        )?;
        Ok(())
    }

    fn peek(&self, recipient_id: &str) -> Vec<StoredBlob> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, data, created_at_secs, hop_count, origin_hint
                 FROM blobs WHERE recipient_id = ?1
                 ORDER BY created_at_secs ASC",
            )
            .expect("peek SQL must be valid");

        stmt.query_map(params![recipient_id], |row| {
            Ok(StoredBlob {
                id: row.get(0)?,
                data: row.get(1)?,
                created_at_secs: row.get::<_, i64>(2)? as u64,
                hop_count: row.get::<_, i64>(3)? as u8,
                origin_hint: row.get(4)?,
            })
        })
        .expect("peek query must succeed")
        .filter_map(|r| r.ok())
        .collect()
    }

    // TODO(PFC): manual IN (...) SQL construction — see 2026-07-06-relay-pfc-violations R20
    fn peek_many_headers(&self, tokens: &[&str]) -> Vec<(String, BlobHeader)> {
        if tokens.is_empty() {
            return Vec::new();
        }
        let conn = self.conn.lock();
        let placeholders: String = tokens.iter().map(|_| "?").collect::<Vec<_>>().join(",");
        let sql = format!(
            "SELECT id, length(data), created_at_secs, recipient_id, origin_hint FROM blobs WHERE recipient_id IN ({}) ORDER BY created_at_secs ASC",
            placeholders
        );
        let mut stmt = conn
            .prepare(&sql)
            .expect("peek_many_headers SQL must be valid");
        let params: Vec<&dyn rusqlite::types::ToSql> = tokens
            .iter()
            .map(|t| t as &dyn rusqlite::types::ToSql)
            .collect();
        stmt.query_map(rusqlite::params_from_iter(params), |row| {
            Ok((
                row.get::<_, String>(3)?,
                BlobHeader {
                    id: row.get(0)?,
                    data_len: row.get::<_, i64>(1)? as usize,
                    created_at_secs: row.get::<_, i64>(2)? as u64,
                    origin_hint: row.get(4)?,
                },
            ))
        })
        .expect("peek_many_headers query must succeed")
        .filter_map(|r| r.ok())
        .collect()
    }

    fn blob_data(&self, blob_id: &str) -> Option<Vec<u8>> {
        let conn = self.conn.lock();
        conn.query_row("SELECT data FROM blobs WHERE id = ?1", [blob_id], |row| {
            row.get(0)
        })
        .ok()
    }

    fn take(&self, recipient_id: &str) -> Vec<StoredBlob> {
        // R-H5: Single lock acquisition for SELECT + DELETE (fixes TOCTOU race)
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, data, created_at_secs, hop_count, origin_hint FROM blobs WHERE recipient_id = ?1",
            )
            .expect("take SQL must be valid");
        let blobs: Vec<StoredBlob> = stmt
            .query_map(params![recipient_id], |row| {
                Ok(StoredBlob {
                    id: row.get(0)?,
                    data: row.get(1)?,
                    created_at_secs: row.get::<_, i64>(2)? as u64,
                    hop_count: row.get::<_, i64>(3)? as u8,
                    origin_hint: row.get(4)?,
                })
            })
            .expect("take query must succeed")
            .filter_map(|r| r.ok())
            .collect();
        let _ = conn.execute(
            "DELETE FROM blobs WHERE recipient_id = ?1",
            params![recipient_id],
        );
        blobs
    }

    fn acknowledge(&self, recipient_id: &str, blob_id: &str) -> bool {
        let conn = self.conn.lock();
        let changes = conn
            .execute(
                "DELETE FROM blobs WHERE id = ?1 AND recipient_id = ?2",
                params![blob_id, recipient_id],
            )
            .unwrap_or(0);
        changes > 0
    }

    fn cleanup_expired(&self, ttl: Duration) -> usize {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.cleanup_expired_at(ttl, now)
    }

    fn blob_count(&self) -> usize {
        let conn = self.conn.lock();
        conn.query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get::<_, i64>(0))
            .unwrap_or(0) as usize
    }

    fn recipient_count(&self) -> usize {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT COUNT(DISTINCT recipient_id) FROM blobs",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0) as usize
    }

    fn storage_size_bytes(&self) -> usize {
        // Logical stored-blob bytes, consistent with `storage_size_for` (just
        // without the recipient filter). The previous `page_count * page_size`
        // measured the SQLite file size, which counts schema/free-page overhead
        // and never shrinks after DELETE (SQLite reuses pages) — so federation
        // offload threshold/refuse ratios were driven by file growth, not real
        // data, and an empty relay falsely read as ~28 KB "used".
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT COALESCE(SUM(LENGTH(data) + LENGTH(id) + 8), 0) FROM blobs",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0) as usize
    }

    fn blob_count_for(&self, recipient_id: &str) -> usize {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT COUNT(*) FROM blobs WHERE recipient_id = ?1",
            params![recipient_id],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0) as usize
    }

    fn storage_size_for(&self, recipient_id: &str) -> usize {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT COALESCE(SUM(LENGTH(data) + LENGTH(id) + 8), 0) FROM blobs WHERE recipient_id = ?1",
            params![recipient_id],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0) as usize
    }

    fn delete_all_for(&self, recipient_id: &str) -> usize {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM blobs WHERE recipient_id = ?1",
            params![recipient_id],
        )
        .unwrap_or(0)
    }

    fn get_oldest_blobs(&self, limit: usize) -> Vec<(String, StoredBlob)> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, recipient_id, data, created_at_secs, hop_count, origin_hint
                 FROM blobs WHERE hop_count = 0
                 ORDER BY created_at_secs ASC
                 LIMIT ?1",
            )
            .expect("get_oldest_blobs SQL must be valid");

        stmt.query_map(params![limit as i64], |row| {
            let blob = StoredBlob {
                id: row.get(0)?,
                data: row.get(2)?,
                created_at_secs: row.get::<_, i64>(3)? as u64,
                hop_count: row.get::<_, i64>(4)? as u8,
                origin_hint: row.get(5)?,
            };
            let recipient_id: String = row.get(1)?;
            Ok((recipient_id, blob))
        })
        .expect("get_oldest_blobs query must succeed")
        .filter_map(|r| r.ok())
        .collect()
    }

    fn remove_blob(&self, blob_id: &str) -> bool {
        let conn = self.conn.lock();
        let changes = conn
            .execute("DELETE FROM blobs WHERE id = ?1", params![blob_id])
            .unwrap_or(0);
        changes > 0
    }

    fn all_blob_ids(&self) -> Vec<String> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT id FROM blobs")
            .expect("all_blob_ids SQL must be valid");
        stmt.query_map([], |row| row.get(0))
            .expect("all_blob_ids query must succeed")
            .filter_map(|r| r.ok())
            .collect()
    }

    fn set_config(&self, key: &str, value: &str) {
        let conn = self.conn.lock();
        let _ = conn.execute(
            "INSERT OR REPLACE INTO config (key, value) VALUES (?1, ?2)",
            params![key, value],
        );
    }

    fn get_config(&self, key: &str) -> Option<String> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT value FROM config WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .ok()
    }

    fn shutdown(&self) {
        let conn = self.conn.lock();
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }
}

/// Storage backend type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StorageBackend {
    /// SQLite in-memory storage (lost on restart, for testing/dev).
    Memory,
    /// SQLite persistent storage.
    #[default]
    Sqlite,
}

/// Creates a blob store based on the backend type.
pub fn create_blob_store(backend: StorageBackend, data_dir: Option<&Path>) -> Box<dyn BlobStore> {
    match backend {
        StorageBackend::Memory => Box::new(
            SqliteBlobStore::in_memory().expect("Failed to create in-memory SQLite database"),
        ),
        StorageBackend::Sqlite => {
            let path = data_dir
                .map(|d| d.join("blobs.db"))
                .unwrap_or_else(|| std::path::PathBuf::from("blobs.db"));

            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }

            Box::new(SqliteBlobStore::open(&path).expect("Failed to open SQLite database"))
        }
    }
}

// INLINE_TEST_REQUIRED: Binary crate without lib.rs - tests cannot be external
#[cfg(test)]
mod tests {
    use super::*;

    fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    // @internal
    #[test]
    fn test_blob_is_expired_once_its_age_reaches_the_ttl() {
        let blob = StoredBlob::with_metadata(vec![1], unix_now() - 100, 0);

        assert!(blob.is_expired(Duration::from_secs(50)));
        assert!(!blob.is_expired(Duration::from_secs(1000)));
    }

    // @internal
    #[test]
    fn test_shutdown_checkpoints_the_wal_into_the_database_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteBlobStore::open(dir.path().join("blobs.db")).unwrap();
        store
            .store("recipient-1", StoredBlob::new(vec![1, 2, 3]))
            .unwrap();
        let wal_len = || {
            std::fs::metadata(dir.path().join("blobs.db-wal"))
                .unwrap()
                .len()
        };
        assert!(wal_len() > 0, "the write should sit in the WAL first");

        store.shutdown();

        assert_eq!(wal_len(), 0);
    }

    fn test_store_impl(store: &dyn BlobStore) {
        let blob = StoredBlob::new(vec![1, 2, 3]);
        let blob_id = blob.id.clone();

        store.store("recipient-1", blob).unwrap();

        let peeked = store.peek("recipient-1");
        assert_eq!(peeked.len(), 1);
        assert_eq!(peeked[0].id, blob_id);
        assert_eq!(peeked[0].data, vec![1, 2, 3]);

        // Peek doesn't remove
        let peeked_again = store.peek("recipient-1");
        assert_eq!(peeked_again.len(), 1);
    }

    fn test_take_impl(store: &dyn BlobStore) {
        store
            .store("recipient-1", StoredBlob::new(vec![1]))
            .unwrap();
        store
            .store("recipient-1", StoredBlob::new(vec![2]))
            .unwrap();

        let taken = store.take("recipient-1");
        assert_eq!(taken.len(), 2);

        // Take removes all
        let taken_again = store.take("recipient-1");
        assert!(taken_again.is_empty());
    }

    // @internal
    #[test]
    fn origin_hint_roundtrips_through_peek_take_and_peek_many() {
        let store = SqliteBlobStore::in_memory().unwrap();
        let hint = "bm9uY2V8Y2lwaGVydGV4dA==".to_string();
        store
            .store(
                "recipient-hint",
                StoredBlob::new(vec![9]).with_origin_hint(Some(hint.clone())),
            )
            .unwrap();

        assert_eq!(
            store.peek("recipient-hint")[0].origin_hint.as_ref(),
            Some(&hint)
        );
        let many = store.peek_many_headers(&["recipient-hint"]);
        assert_eq!(many[0].1.origin_hint.as_ref(), Some(&hint));
        assert_eq!(
            store.take("recipient-hint")[0].origin_hint.as_ref(),
            Some(&hint)
        );
    }

    // @internal
    #[test]
    fn legacy_blob_without_origin_hint_reads_as_none() {
        let store = SqliteBlobStore::in_memory().unwrap();
        store
            .store("recipient-legacy", StoredBlob::new(vec![1]))
            .unwrap();
        assert_eq!(store.peek("recipient-legacy")[0].origin_hint, None);
    }

    // @internal
    #[test]
    fn open_migrates_a_pre_origin_hint_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blobs.db");

        // Simulate a database created before the origin_hint column existed.
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute(
                "CREATE TABLE blobs (
                    id TEXT PRIMARY KEY,
                    recipient_id TEXT NOT NULL,
                    data BLOB NOT NULL,
                    created_at_secs INTEGER NOT NULL,
                    hop_count INTEGER NOT NULL DEFAULT 0
                )",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO blobs (id, recipient_id, data, created_at_secs, hop_count)
                 VALUES ('legacy-1', 'recipient-legacy', X'01', 100, 0)",
                [],
            )
            .unwrap();
        }

        // Opening runs the idempotent ALTER: the legacy blob survives and reads
        // as None, and a new hinted blob roundtrips.
        let store = SqliteBlobStore::open(&path).expect("open migrates the column");
        let legacy = store.peek("recipient-legacy");
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].origin_hint, None);

        store
            .store(
                "recipient-new",
                StoredBlob::new(vec![2]).with_origin_hint(Some("aGludA==".to_string())),
            )
            .unwrap();
        assert_eq!(
            store.peek("recipient-new")[0].origin_hint.as_deref(),
            Some("aGludA==")
        );

        // Re-open once more to prove the ALTER is a no-op the second time.
        let reopened = SqliteBlobStore::open(&path).expect("second open is idempotent");
        assert_eq!(reopened.blob_count(), 2);
    }

    fn test_acknowledge_impl(store: &dyn BlobStore) {
        let blob1 = StoredBlob::new(vec![1]);
        let blob2 = StoredBlob::new(vec![2]);
        let blob1_id = blob1.id.clone();

        store.store("recipient-1", blob1).unwrap();
        store.store("recipient-1", blob2).unwrap();

        let removed = store.acknowledge("recipient-1", &blob1_id);
        assert!(removed);

        let remaining = store.peek("recipient-1");
        assert_eq!(remaining.len(), 1);
        assert_ne!(remaining[0].id, blob1_id);
    }

    fn test_cleanup_impl(store: &dyn BlobStore) {
        store
            .store("recipient-1", StoredBlob::new(vec![1]))
            .unwrap();

        // With a long TTL, nothing should be removed
        let removed = store.cleanup_expired(Duration::from_secs(3600));
        assert_eq!(removed, 0);
        assert_eq!(store.blob_count(), 1);

        // With zero TTL, everything should be removed
        let removed = store.cleanup_expired(Duration::ZERO);
        assert_eq!(removed, 1);
        assert_eq!(store.blob_count(), 0);
    }

    // SQLite backend tests
    #[test]
    fn test_sqlite_store_and_peek() {
        // allow(zero_assertions): delegate to shared test helper
        test_store_impl(&SqliteBlobStore::in_memory().unwrap());
    }

    #[test]
    fn test_sqlite_take() {
        // allow(zero_assertions): delegate to shared test helper
        test_take_impl(&SqliteBlobStore::in_memory().unwrap());
    }

    #[test]
    fn test_sqlite_acknowledge() {
        // allow(zero_assertions): delegate to shared test helper
        test_acknowledge_impl(&SqliteBlobStore::in_memory().unwrap());
    }

    #[test]
    fn test_sqlite_cleanup() {
        // allow(zero_assertions): delegate to shared test helper
        test_cleanup_impl(&SqliteBlobStore::in_memory().unwrap());
    }

    #[test]
    fn test_sqlite_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");

        // Store some blobs
        {
            let store = SqliteBlobStore::open(&db_path).unwrap();
            store
                .store("recipient-1", StoredBlob::new(vec![1, 2, 3]))
                .unwrap();
            store
                .store("recipient-2", StoredBlob::new(vec![4, 5, 6]))
                .unwrap();
            assert_eq!(store.blob_count(), 2);
        }

        // Reopen and verify data persisted
        {
            let store = SqliteBlobStore::open(&db_path).unwrap();
            assert_eq!(store.blob_count(), 2);
            assert_eq!(store.recipient_count(), 2);

            let blobs = store.peek("recipient-1");
            assert_eq!(blobs.len(), 1);
            assert_eq!(blobs[0].data, vec![1, 2, 3]);
        }
    }

    #[test]
    fn test_blob_count() {
        let store = SqliteBlobStore::in_memory().unwrap();

        assert_eq!(store.blob_count(), 0);

        store
            .store("recipient-1", StoredBlob::new(vec![1]))
            .unwrap();
        store
            .store("recipient-1", StoredBlob::new(vec![2]))
            .unwrap();
        store
            .store("recipient-2", StoredBlob::new(vec![3]))
            .unwrap();

        assert_eq!(store.blob_count(), 3);
        assert_eq!(store.recipient_count(), 2);
    }

    #[test]
    fn test_acknowledge_nonexistent() {
        let store = SqliteBlobStore::in_memory().unwrap();

        store
            .store("recipient-1", StoredBlob::new(vec![1]))
            .unwrap();

        let removed = store.acknowledge("recipient-1", "nonexistent-id");
        assert!(!removed);

        let removed = store.acknowledge("nonexistent-recipient", "any-id");
        assert!(!removed);
    }

    #[test]
    fn test_peek_nonexistent_recipient() {
        let store = SqliteBlobStore::in_memory().unwrap();
        let peeked = store.peek("nonexistent");
        assert!(peeked.is_empty());
    }

    #[test]
    fn test_stored_blob_has_no_sender_metadata() {
        let blob = StoredBlob::new(vec![1, 2, 3]);
        // StoredBlob must not contain any sender-identifying information.
        // The relay is oblivious: it only knows recipient routing IDs and opaque ciphertext.
        assert!(!blob.id.is_empty());
        assert_eq!(blob.data, vec![1, 2, 3]);
        assert!(blob.created_at_secs > 0);
    }

    #[test]
    fn test_blob_count_for_recipient() {
        let store = SqliteBlobStore::in_memory().unwrap();

        assert_eq!(store.blob_count_for("recipient-1"), 0);

        store
            .store("recipient-1", StoredBlob::new(vec![1]))
            .unwrap();
        store
            .store("recipient-1", StoredBlob::new(vec![2]))
            .unwrap();
        store
            .store("recipient-2", StoredBlob::new(vec![3]))
            .unwrap();

        assert_eq!(store.blob_count_for("recipient-1"), 2);
        assert_eq!(store.blob_count_for("recipient-2"), 1);
        assert_eq!(store.blob_count_for("nonexistent"), 0);
    }

    #[test]
    fn test_storage_size_for_recipient() {
        let store = SqliteBlobStore::in_memory().unwrap();

        assert_eq!(store.storage_size_for("recipient-1"), 0);

        store
            .store("recipient-1", StoredBlob::new(vec![0u8; 100]))
            .unwrap();
        store
            .store("recipient-1", StoredBlob::new(vec![0u8; 200]))
            .unwrap();

        let size = store.storage_size_for("recipient-1");
        // Each blob: data_len + id_len (UUID ~36 chars) + 8 bytes overhead
        assert!(size >= 300, "Expected at least 300 bytes, got {}", size);

        assert_eq!(store.storage_size_for("nonexistent"), 0);
    }

    #[test]
    fn test_sqlite_wal_mode_enabled() {
        let store = SqliteBlobStore::in_memory().unwrap();
        let conn = store.conn.lock();

        // Check WAL mode is enabled
        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        // Note: in-memory databases use "memory" journal mode, not "wal"
        // For file-based DBs, this should be "wal"
        assert!(
            journal_mode == "wal" || journal_mode == "memory",
            "Expected WAL or memory mode, got: {}",
            journal_mode
        );
    }

    #[test]
    fn test_sqlite_wal_mode_on_file() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("wal_test.db");

        let store = SqliteBlobStore::open(&db_path).unwrap();
        let conn = store.conn.lock();

        // Check WAL mode is enabled for file-based database
        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            journal_mode, "wal",
            "WAL mode should be enabled for file-based database"
        );
    }

    #[test]
    fn test_delete_all_for() {
        let store = SqliteBlobStore::in_memory().unwrap();

        store
            .store("recipient-1", StoredBlob::new(vec![1]))
            .unwrap();
        store
            .store("recipient-1", StoredBlob::new(vec![2]))
            .unwrap();
        store
            .store("recipient-2", StoredBlob::new(vec![3]))
            .unwrap();

        let removed = store.delete_all_for("recipient-1");
        assert_eq!(removed, 2);
        assert_eq!(store.blob_count(), 1);
        assert!(store.peek("recipient-1").is_empty());
        assert_eq!(store.peek("recipient-2").len(), 1);
    }

    #[test]
    fn test_delete_all_for_nonexistent() {
        let store = SqliteBlobStore::in_memory().unwrap();
        let removed = store.delete_all_for("nonexistent");
        assert_eq!(removed, 0);
    }

    // @scenario: version_policy :: config key-value store round-trips and overwrites
    #[test]
    fn test_config_persistence() {
        let store = SqliteBlobStore::in_memory().unwrap();
        assert!(store.get_config("key1").is_none());

        store.set_config("key1", "value1");
        assert_eq!(store.get_config("key1"), Some("value1".to_string()));

        store.set_config("key1", "value2");
        assert_eq!(store.get_config("key1"), Some("value2".to_string()));
    }

    // ============================================================================
    // Tests: hop_count, get_oldest_blobs, remove_blob
    // ============================================================================

    #[test]
    fn test_new_blob_has_hop_count_zero() {
        let blob = StoredBlob::new(vec![1, 2, 3]);
        assert_eq!(blob.hop_count, 0);
    }

    #[test]
    fn test_with_metadata_preserves_fields() {
        let blob = StoredBlob::with_metadata(vec![1, 2, 3], 42, 2);
        assert_eq!(blob.created_at_secs, 42);
        assert_eq!(blob.hop_count, 2);
        assert_eq!(blob.data, vec![1, 2, 3]);
        assert!(!blob.id.is_empty());
    }

    #[test]
    fn test_get_oldest_blobs_respects_limit() {
        let store = SqliteBlobStore::in_memory().unwrap();
        for i in 0..5u8 {
            let mut blob = StoredBlob::new(vec![i]);
            blob.created_at_secs = 1000 + i as u64;
            store.store("r1", blob).unwrap();
        }
        let oldest = store.get_oldest_blobs(3);
        assert_eq!(oldest.len(), 3);
        assert_eq!(oldest[0].1.created_at_secs, 1000);
        assert_eq!(oldest[2].1.created_at_secs, 1002);
    }

    #[test]
    fn test_get_oldest_blobs_skips_hop_count() {
        let store = SqliteBlobStore::in_memory().unwrap();
        // hop_count=0 (should be included)
        let mut b1 = StoredBlob::new(vec![1]);
        b1.created_at_secs = 100;
        store.store("r1", b1).unwrap();
        // hop_count=1 (should be skipped)
        let b2 = StoredBlob::with_metadata(vec![2], 50, 1);
        store.store("r1", b2).unwrap();

        let oldest = store.get_oldest_blobs(10);
        assert_eq!(oldest.len(), 1);
        assert_eq!(oldest[0].1.data, vec![1]);
    }

    #[test]
    fn test_get_oldest_blobs_order() {
        let store = SqliteBlobStore::in_memory().unwrap();
        let mut b1 = StoredBlob::new(vec![1]);
        b1.created_at_secs = 300;
        store.store("r1", b1).unwrap();
        let mut b2 = StoredBlob::new(vec![2]);
        b2.created_at_secs = 100;
        store.store("r2", b2).unwrap();
        let mut b3 = StoredBlob::new(vec![3]);
        b3.created_at_secs = 200;
        store.store("r1", b3).unwrap();

        let oldest = store.get_oldest_blobs(10);
        assert_eq!(oldest.len(), 3);
        assert_eq!(oldest[0].1.created_at_secs, 100);
        assert_eq!(oldest[1].1.created_at_secs, 200);
        assert_eq!(oldest[2].1.created_at_secs, 300);
    }

    #[test]
    fn test_remove_blob() {
        let store = SqliteBlobStore::in_memory().unwrap();
        let blob = StoredBlob::new(vec![1]);
        let id = blob.id.clone();
        store.store("r1", blob).unwrap();
        store.store("r1", StoredBlob::new(vec![2])).unwrap();

        assert!(store.remove_blob(&id));
        assert_eq!(store.blob_count(), 1);
        assert!(!store.remove_blob("nonexistent"));
    }

    #[test]
    fn test_sqlite_hop_count_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("hop_test.db");

        {
            let store = SqliteBlobStore::open(&db_path).unwrap();
            let blob = StoredBlob::with_metadata(vec![1, 2, 3], 999, 2);
            store.store("r1", blob).unwrap();
        }

        {
            let store = SqliteBlobStore::open(&db_path).unwrap();
            let blobs = store.peek("r1");
            assert_eq!(blobs.len(), 1);
            assert_eq!(blobs[0].hop_count, 2);
            assert_eq!(blobs[0].created_at_secs, 999);
        }
    }

    // ========================================================================
    // Tests: peek_many (SP-33 multi-token delivery)
    // ========================================================================

    #[test]
    fn test_peek_many_returns_matching_blobs() {
        let store = SqliteBlobStore::in_memory().unwrap();
        let b1 = StoredBlob::new(vec![1, 2, 3]);
        let b2 = StoredBlob::new(vec![4, 5, 6]);
        let b3 = StoredBlob::new(vec![7, 8, 9]);
        let id1 = b1.id.clone();
        let id3 = b3.id.clone();
        store.store("token_a", b1).unwrap();
        store.store("token_b", b2).unwrap();
        store.store("token_c", b3).unwrap();

        let results = store.peek_many_headers(&["token_a", "token_c"]);
        assert_eq!(results.len(), 2);
        let ids: Vec<&str> = results.iter().map(|(_, b)| b.id.as_str()).collect();
        assert!(ids.contains(&id1.as_str()));
        assert!(ids.contains(&id3.as_str()));

        // Each returned blob must be paired with the token it arrived for.
        for (token, blob) in &results {
            if blob.id == id1 {
                assert_eq!(token, "token_a");
            } else if blob.id == id3 {
                assert_eq!(token, "token_c");
            } else {
                panic!("unexpected blob id: {}", blob.id);
            }
        }
    }

    // @internal
    #[test]
    fn test_peek_many_attributes_blobs_to_their_token() {
        let store = SqliteBlobStore::in_memory().unwrap();
        store
            .store("alice_token", StoredBlob::new(vec![1]))
            .unwrap();
        store
            .store("alice_token", StoredBlob::new(vec![2]))
            .unwrap();
        store.store("bob_token", StoredBlob::new(vec![3])).unwrap();

        let results = store.peek_many_headers(&["alice_token", "bob_token"]);
        assert_eq!(results.len(), 3);
        let alice_count = results.iter().filter(|(t, _)| t == "alice_token").count();
        let bob_count = results.iter().filter(|(t, _)| t == "bob_token").count();
        assert_eq!(alice_count, 2);
        assert_eq!(bob_count, 1);
    }

    #[test]
    fn test_peek_many_empty_tokens() {
        let store = SqliteBlobStore::in_memory().unwrap();
        store
            .store("token_a", StoredBlob::new(vec![1, 2, 3]))
            .unwrap();

        let results = store.peek_many_headers(&[]);
        assert!(results.is_empty());
    }

    #[test]
    fn test_peek_many_no_matches() {
        let store = SqliteBlobStore::in_memory().unwrap();
        store
            .store("token_a", StoredBlob::new(vec![1, 2, 3]))
            .unwrap();

        let results = store.peek_many_headers(&["nonexistent"]);
        assert!(results.is_empty());
    }

    #[test]
    fn test_peek_many_single_token_matches_multiple_blobs() {
        let store = SqliteBlobStore::in_memory().unwrap();
        store.store("token_a", StoredBlob::new(vec![1])).unwrap();
        store.store("token_a", StoredBlob::new(vec![2])).unwrap();
        store.store("token_b", StoredBlob::new(vec![3])).unwrap();

        let results = store.peek_many_headers(&["token_a"]);
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn test_peek_many_does_not_remove_blobs() {
        let store = SqliteBlobStore::in_memory().unwrap();
        store.store("token_a", StoredBlob::new(vec![1])).unwrap();

        let first = store.peek_many_headers(&["token_a"]);
        assert_eq!(first.len(), 1);
        let second = store.peek_many_headers(&["token_a"]);
        assert_eq!(second.len(), 1);
    }

    // ========================================================================
    // Property-Based Tests (CC-04)
    // ========================================================================

    mod proptests {
        use super::*;
        use proptest::prelude::*;

        /// Strategy for valid recipient IDs (non-empty hex-like strings).
        fn recipient_id_strategy() -> impl Strategy<Value = String> {
            "[a-f0-9]{1,64}"
        }

        proptest! {
            /// store→peek roundtrip: any data stored for a recipient is
            /// retrievable with identical content and byte length.
            #[test]
            fn prop_store_peek_roundtrip(
                data in proptest::collection::vec(any::<u8>(), 0..1024),
                recipient in recipient_id_strategy(),
            ) {
                let store = SqliteBlobStore::in_memory().unwrap();
                let blob = StoredBlob::new(data.clone());
                let blob_id = blob.id.clone();

                store.store(&recipient, blob).unwrap();
                let peeked = store.peek(&recipient);

                prop_assert_eq!(peeked.len(), 1);
                prop_assert_eq!(&peeked[0].data, &data);
                prop_assert_eq!(&peeked[0].id, &blob_id);
            }

            /// store→take roundtrip: take returns the data and empties the store.
            #[test]
            fn prop_store_take_roundtrip(
                data in proptest::collection::vec(any::<u8>(), 0..512),
                recipient in recipient_id_strategy(),
            ) {
                let store = SqliteBlobStore::in_memory().unwrap();
                store.store(&recipient, StoredBlob::new(data.clone())).unwrap();

                let taken = store.take(&recipient);
                prop_assert_eq!(taken.len(), 1);
                prop_assert_eq!(&taken[0].data, &data);

                let after = store.peek(&recipient);
                prop_assert!(after.is_empty());
            }

            /// Multiple recipients are isolated: storing for one recipient
            /// does not affect another.
            #[test]
            fn prop_recipient_isolation(
                data_a in proptest::collection::vec(any::<u8>(), 1..256),
                data_b in proptest::collection::vec(any::<u8>(), 1..256),
            ) {
                let store = SqliteBlobStore::in_memory().unwrap();
                store.store("recipient-a", StoredBlob::new(data_a.clone())).unwrap();
                store.store("recipient-b", StoredBlob::new(data_b.clone())).unwrap();

                let a = store.peek("recipient-a");
                let b = store.peek("recipient-b");
                prop_assert_eq!(a.len(), 1);
                prop_assert_eq!(b.len(), 1);
                prop_assert_eq!(&a[0].data, &data_a);
                prop_assert_eq!(&b[0].data, &data_b);
            }

            /// blob_count equals the number of blobs stored minus those taken.
            #[test]
            fn prop_blob_count_consistent(
                n in 1usize..20,
                recipient in recipient_id_strategy(),
            ) {
                let store = SqliteBlobStore::in_memory().unwrap();
                for _ in 0..n {
                    store.store(&recipient, StoredBlob::new(vec![1])).unwrap();
                }
                prop_assert_eq!(store.blob_count(), n);
                prop_assert_eq!(store.blob_count_for(&recipient), n);

                store.take(&recipient);
                prop_assert_eq!(store.blob_count(), 0);
            }

            /// acknowledge removes exactly one blob.
            #[test]
            fn prop_acknowledge_removes_one(
                n in 2usize..10,
                recipient in recipient_id_strategy(),
            ) {
                let store = SqliteBlobStore::in_memory().unwrap();
                let mut ids = Vec::new();
                for _ in 0..n {
                    let blob = StoredBlob::new(vec![42]);
                    ids.push(blob.id.clone());
                    store.store(&recipient, blob).unwrap();
                }

                let removed = store.acknowledge(&recipient, &ids[0]);
                prop_assert!(removed);
                prop_assert_eq!(store.blob_count(), n - 1);
            }

            /// with_metadata preserves hop_count and created_at_secs.
            #[test]
            fn prop_with_metadata_preserves_fields(
                data in proptest::collection::vec(any::<u8>(), 0..256),
                created_at in any::<u64>(),
                hop_count in any::<u8>(),
            ) {
                let blob = StoredBlob::with_metadata(data.clone(), created_at, hop_count);
                prop_assert_eq!(&blob.data, &data);
                prop_assert_eq!(blob.created_at_secs, created_at);
                prop_assert_eq!(blob.hop_count, hop_count);
                prop_assert!(!blob.id.is_empty());
            }
        }
    }
}
