// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Nonce tracking for replay prevention.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

/// Nonces expire after 120 seconds (2× the ±60s timestamp window).
pub(super) const NONCE_TTL: Duration = Duration::from_secs(120);
/// R-C3: Default maximum nonce entries to prevent memory exhaustion.
const DEFAULT_NONCE_CAPACITY: usize = 200_000;

/// Live nonces one signing key may hold. A signer's own traffic is a few
/// signed requests in two minutes; without a share, one key could fill the
/// table and have every other signer refused (vauchi/private#945).
const DEFAULT_SIGNER_SHARE: usize = 32;

/// Cleanup interval: only run `retain` every N insertions to amortize cost.
pub(super) const CLEANUP_INTERVAL: usize = 1000;

/// What the tracker decided about a signed request's nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonceVerdict {
    /// Not seen before; it is now remembered.
    Fresh,
    /// Seen before: a replay.
    Replayed,
    /// The signer already holds its share of live nonces.
    SignerAtLimit,
    /// The table is full.
    TableFull,
}

#[derive(Default)]
struct Seen {
    nonces: HashMap<Vec<u8>, Instant>,
    live_by_signer: HashMap<Vec<u8>, Vec<Instant>>,
    /// Counter for amortized cleanup (OHTTP-10).
    ops_since_cleanup: usize,
}

/// Tracks recently seen nonces to prevent replay attacks.
///
/// Uses a HashMap for O(1) membership checks instead of O(n) linear scan.
/// Nonces older than `TTL` are evicted every `CLEANUP_INTERVAL` insertions
/// (OHTTP-10: amortized O(n/1000) instead of O(n) per call). Shared via
/// `Arc` across all connections handled by a single relay instance.
pub struct NonceTracker {
    seen: Mutex<Seen>,
    /// R-C3: Maximum number of nonces to track before rejecting new ones.
    max_capacity: usize,
    signer_share: usize,
}

impl Default for NonceTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl NonceTracker {
    /// Creates a new empty nonce tracker with the default capacity (200,000).
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_NONCE_CAPACITY)
    }

    /// Creates a new empty nonce tracker with a custom capacity limit.
    pub fn with_capacity(max_capacity: usize) -> Self {
        Self::with_limits(max_capacity, DEFAULT_SIGNER_SHARE)
    }

    /// A tracker holding at most `max_capacity` nonces, of which one signer
    /// may hold `signer_share`.
    pub fn with_limits(max_capacity: usize, signer_share: usize) -> Self {
        NonceTracker {
            seen: Mutex::new(Seen::default()),
            max_capacity,
            signer_share,
        }
    }

    /// Returns the configured capacity limit.
    pub fn capacity(&self) -> usize {
        self.max_capacity
    }

    /// Checks if a nonce has been seen before. If not, inserts it and returns `true`.
    /// Returns `false` if the nonce is a replay or if the tracker is at capacity.
    ///
    /// OHTTP-10: Eviction runs every `CLEANUP_INTERVAL` insertions instead of
    /// on every call, amortizing the O(n) retain cost.
    pub fn check_and_insert(&self, nonce: &[u8]) -> bool {
        self.check_and_insert_at(nonce, Instant::now())
    }

    /// [`Self::check_and_insert`] as of `now`, so the decision is a pure
    /// function of its inputs (relay-pfc-violations).
    pub fn check_and_insert_at(&self, nonce: &[u8], now: Instant) -> bool {
        self.decide(None, nonce, now) == NonceVerdict::Fresh
    }

    /// Remembers `nonce` for a request `signer` signed, unless it is a
    /// replay, the signer holds its share already, or the table is full.
    ///
    /// Call it only after the signature verified: the share then counts
    /// what the key's holder sent, and nobody else can spend it.
    pub fn admit(&self, signer: &[u8], nonce: &[u8]) -> NonceVerdict {
        self.admit_at(signer, nonce, Instant::now())
    }

    /// [`Self::admit`] as of `now`.
    pub fn admit_at(&self, signer: &[u8], nonce: &[u8], now: Instant) -> NonceVerdict {
        self.decide(Some(signer), nonce, now)
    }

    fn decide(&self, signer: Option<&[u8]>, nonce: &[u8], now: Instant) -> NonceVerdict {
        let mut seen = self.seen.lock();

        if seen.nonces.contains_key(nonce) {
            return NonceVerdict::Replayed;
        }

        let live = |at: &Instant| now.saturating_duration_since(*at) < NONCE_TTL;
        seen.ops_since_cleanup += 1;
        if seen.ops_since_cleanup >= CLEANUP_INTERVAL {
            seen.nonces.retain(|_, at| live(at));
            seen.live_by_signer.retain(|_, held| {
                held.retain(live);
                !held.is_empty()
            });
            seen.ops_since_cleanup = 0;
        }

        // The amortized cleanup may not have run: a signer's own expired
        // nonces must not count against it until then.
        if let Some(held) = signer.and_then(|signer| seen.live_by_signer.get_mut(signer)) {
            held.retain(live);
            if held.len() >= self.signer_share {
                return NonceVerdict::SignerAtLimit;
            }
        }

        // R-C3: Reject if at capacity after potential cleanup
        if seen.nonces.len() >= self.max_capacity {
            return NonceVerdict::TableFull;
        }

        seen.nonces.insert(nonce.to_vec(), now);
        if let Some(signer) = signer {
            seen.live_by_signer
                .entry(signer.to_vec())
                .or_default()
                .push(now);
        }
        NonceVerdict::Fresh
    }

    /// Evicts all entries. Intended for testing; in production entries expire via TTL.
    pub fn evict_all(&self) {
        *self.seen.lock() = Seen::default();
    }
}
